//! Index building and following.
//!
//! Blocks are fetched by walking backwards inside a window: the hash of the window's top block
//! comes from one `getblockhash`, every other hash is the `prev_block_hash` of the block above
//! it. That costs one RPC token per block (a batch of `getblockhash` plus a batch of `getblock`
//! would cost two). Windows are indexed in ascending order while the next one is fetched.
//! The first block of a window must extend the stored header below it; if it does not, the
//! chain changed and the fork is searched.
//!
//! The chain is defined by the node's best block and its `prev` links, never by the node's height
//! lookup (`getblockhash`), which can be inconsistent with them right after a reorganisation.
//! The fork search therefore walks back from the best hash by header, until a hash equals a
//! header the index has stored; the blocks above it are then fetched by hash from that walk.

use crate::block::{block_facts, from_display_hex, header_hash, parse_block, prev_hash, to_display_hex};
use crate::chain::{ChainEvent, Core, Header};
use crate::mempool;
use crate::rpc::RpcError;
use crate::status::Phase;
use anyhow::{Context, Result, anyhow, bail};
use blvm_protocol::Hash;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

#[derive(Debug, Clone)]
pub struct SyncTuning {
    /// How often the node tip is polled when idle.
    pub poll: Duration,
    pub mempool_every: Duration,
    /// Most blocks fetched per window.
    pub window_max: usize,
    /// Target raw bytes per window (decides the window size once block sizes are known).
    pub window_bytes: usize,
    /// A fork deeper than this is not repaired by the gateway.
    pub max_reorg: u64,
    pub error_wait: Duration,
    /// Wait after a fatal error (the index must be rebuilt): the node is asked only rarely.
    pub fatal_wait: Duration,
    /// Become ready even while the node itself reports initial block download.
    pub serve_during_node_sync: bool,
    /// First wait, and the cap of the growing wait, while the node lacks a block below its own
    /// count (it fills such holes later).
    pub missing_wait_min: Duration,
    pub missing_wait_max: Duration,
    /// How long a block stays missing on a node that is not syncing before it is an error.
    pub missing_error_after: Duration,
}

impl Default for SyncTuning {
    fn default() -> Self {
        Self {
            poll: Duration::from_secs(3),
            mempool_every: Duration::from_secs(5),
            window_max: 64,
            window_bytes: 24 * 1024 * 1024,
            max_reorg: 1000,
            error_wait: Duration::from_secs(10),
            fatal_wait: Duration::from_secs(60),
            serve_during_node_sync: false,
            missing_wait_min: Duration::from_secs(5),
            missing_wait_max: Duration::from_secs(60),
            missing_error_after: Duration::from_secs(30 * 60),
        }
    }
}

/// An error the gateway cannot get out of by itself (the index must be rebuilt). The listener
/// closes and the state is `error`; an unreachable node, by contrast, only pauses sync.
#[derive(Debug)]
pub struct FatalSync(pub String);

impl std::fmt::Display for FatalSync {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FatalSync {}

/// The node answered "block not found" (-5) for a height at or below its own block count: it
/// does not have that block yet. Not an error of the gateway; the round waits and tries again.
#[derive(Debug)]
pub struct MissingBlock(pub u64);

impl std::fmt::Display for MissingBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the node does not have block {} yet", self.0)
    }
}

impl std::error::Error for MissingBlock {}

#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// A block the node does not have yet blocks the index; look again after this wait.
    Waiting(Duration),
    /// Blocks were indexed or a reorg was handled; look again at once.
    Worked,
    /// At the node's tip; nothing to do.
    Idle,
}

pub struct Syncer {
    core: Arc<Core>,
    stop: Arc<AtomicBool>,
    tuning: SyncTuning,
    state: std::sync::Mutex<Timers>,
}

struct Timers {
    last_mempool: Option<Instant>,
    last_flush: Instant,
    last_log: Instant,
    last_window: Instant,
    /// The block the node lacks, if the index is waiting for one.
    hole: Option<Hole>,
    /// The last wait given for a hole; zero after a block was indexed.
    hole_wait: Duration,
    /// The last wait given after a round that did not move the tip; zero after progress.
    stall_wait: Duration,
    stall_log: Option<Instant>,
    /// The last round only found the index already at the node's best block.
    caught_up_once: bool,
}

struct Hole {
    height: u64,
    /// Since when the node has reported that it is not syncing while this block is missing.
    quiet_since: Option<Instant>,
    last_log: Option<Instant>,
}

/// Most often a missing block is logged.
const HOLE_LOG_EVERY: Duration = Duration::from_secs(300);

/// First wait, and the cap of the growing wait, after rounds that moved nothing.
const STALL_WAIT_MIN: Duration = Duration::from_secs(2);
const STALL_WAIT_MAX: Duration = Duration::from_secs(30);
/// Most often a stalled round is logged.
const STALL_LOG_EVERY: Duration = Duration::from_secs(300);

/// How a round of `sync_round` ended (the tip is compared by the caller).
#[derive(Debug, PartialEq, Eq)]
enum Round {
    /// The index already was at the best block.
    CaughtUp,
    Moved,
}

/// How `fetch_and_index` ended.
enum Flow {
    Done,
    /// A window did not extend the stored chain.
    Reorg,
}

/// The tip as (height, hash).
type TipId = Option<(u64, Hash)>;

enum WindowOutcome {
    Done {
        count: usize,
        last_height: u64,
        last_header: Header,
        changed: Vec<Hash>,
        txids: Vec<Hash>,
    },
    /// The first block does not extend the stored chain.
    Reorg,
    Stopped,
}

struct Window {
    start: u64,
    blocks: Vec<Vec<u8>>,
}

/// Replace runs of 32 or more hex digits (hashes, ids) so they never reach logs or the status.
pub fn scrub(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.len() >= 32 {
            out.push_str("<hash>");
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for c in text.chars() {
        if c.is_ascii_hexdigit() {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

impl Syncer {
    pub fn new(core: Arc<Core>, stop: Arc<AtomicBool>, tuning: SyncTuning) -> Syncer {
        let now = Instant::now();
        Syncer {
            core,
            stop,
            tuning,
            state: std::sync::Mutex::new(Timers {
                last_mempool: None,
                last_flush: now,
                last_log: now,
                last_window: now,
                hole: None,
                hole_wait: Duration::ZERO,
                stall_wait: Duration::ZERO,
                stall_log: None,
                caught_up_once: false,
            }),
        }
    }

    /// Unconfirmed transactions live in memory only, so a new process starts with none; this
    /// makes sure of it. The first mempool refresh fetches what the node still has.
    pub fn start_clean(&self) {
        mempool::reset(&self.core);
    }

    /// Run until the task is dropped.
    pub async fn run(&self) {
        self.start_clean();
        if let Ok(Some((height, _))) = self.core.store.tip() {
            self.core.shared.update(|p| p.indexed_height = Some(height));
        }
        let mut first = true;
        let mut force_mempool = false;
        loop {
            let wait = match self.step(first, force_mempool).await {
                Ok(Step::Worked) => {
                    first = false;
                    force_mempool = false;
                    continue;
                }
                Ok(Step::Waiting(wait)) => wait,
                Ok(Step::Idle) => {
                    first = false;
                    force_mempool = false;
                    self.tuning.poll
                }
                Err(e) => {
                    self.report(&e);
                    first = true;
                    if e.downcast_ref::<FatalSync>().is_some() {
                        self.tuning.fatal_wait
                    } else {
                        match e.downcast_ref::<RpcError>() {
                            Some(RpcError::Unreachable(_) | RpcError::Auth) => self.tuning.poll,
                            _ => self.tuning.error_wait,
                        }
                    }
                }
            };
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = self.core.poke.notified() => { force_mempool = true; }
            }
        }
    }

    pub fn report(&self, e: &anyhow::Error) {
        let text = scrub(&format!("{e:#}"));
        let unreachable = matches!(
            e.downcast_ref::<RpcError>(),
            Some(RpcError::Unreachable(_) | RpcError::Auth)
        );
        let fatal = e.downcast_ref::<FatalSync>().is_some();
        tracing::warn!("sync: {text}");
        self.core.shared.update(|p| {
            p.error = Some(text);
            p.hole_failed = false;
            if fatal {
                // Wallets must not be served from an index that does not match the node.
                p.ready_latched = false;
            }
            if unreachable {
                p.node_reachable = false;
                p.phase = Phase::WaitingForNode;
            } else {
                p.phase = Phase::Error;
            }
        });
    }

    /// One look at the node: poll the tip, index what is missing, or refresh the mempool.
    pub async fn step(&self, first: bool, force_mempool: bool) -> Result<Step> {
        let core = &self.core;
        let mut hint = None;
        if !first {
            let best = self.node_hash("getbestblockhash", json!([])).await?;
            hint = Some(best);
            let local = core.store.tip()?;
            if let Some((height, header)) = local {
                if header_hash(&header) == best {
                    let allow = self.may_become_ready().await;
                    self.clear_hole(None);
                    self.reset_stall();
                    core.shared.update(|p| {
                        p.node_reachable = true;
                        p.error = None;
                        p.node_height = height;
                        p.target_height = height;
                        p.indexed_height = Some(height);
                        p.phase = Phase::Following;
                        if allow {
                            p.ready_latched = true;
                        }
                    });
                    if self.maybe_mempool(force_mempool).await? {
                        // Transactions are still waiting to be fetched: come back at once.
                        return Ok(Step::Worked);
                    }
                    return Ok(Step::Idle);
                }
            }
        }
        let before = self.tip_id()?;
        match self.sync_round(hint).await {
            Ok(round) => {
                if self.tip_id()? != before {
                    self.reset_stall();
                    Ok(Step::Worked)
                } else if round == Round::CaughtUp && !self.note_caught_up() {
                    // The next look finds the index at the best block and goes idle.
                    Ok(Step::Worked)
                } else {
                    Ok(self.stalled())
                }
            }
            Err(e) => match e.downcast_ref::<MissingBlock>() {
                Some(missing) => {
                    let step = self.on_missing(missing.0).await;
                    if core.shared.snapshot().ready_latched {
                        // Wallets are being served: keep unconfirmed payments flowing while the
                        // index waits. An error here never replaces the waiting state.
                        if let Err(me) = self.maybe_mempool(force_mempool).await {
                            tracing::debug!("sync: mempool refresh while waiting: {}", scrub(&format!("{me:#}")));
                        }
                    }
                    step
                }
                None => Err(e),
            },
        }
    }

    fn tip_id(&self) -> Result<TipId> {
        Ok(self.core.store.tip()?.map(|(h, header)| (h, header_hash(&header))))
    }

    fn reset_stall(&self) {
        let mut timers = self.state.lock().unwrap_or_else(|p| p.into_inner());
        timers.stall_wait = Duration::ZERO;
        timers.caught_up_once = false;
    }

    /// Records a round that only found the index at the best block. `true` when the one before
    /// it was the same (the index is not at the best block after all: that is a stall).
    fn note_caught_up(&self) -> bool {
        let mut timers = self.state.lock().unwrap_or_else(|p| p.into_inner());
        std::mem::replace(&mut timers.caught_up_once, true)
    }

    /// A round that moved nothing: wait 2 s, growing to 30 s while nothing changes, and say so
    /// once (then at most every 5 minutes). Never a tight loop against the node.
    fn stalled(&self) -> Step {
        let (wait, log) = {
            let mut timers = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let wait = if timers.stall_wait.is_zero() {
                STALL_WAIT_MIN
            } else {
                (timers.stall_wait * 2).min(STALL_WAIT_MAX)
            };
            timers.stall_wait = wait;
            let log = timers.stall_log.is_none_or(|t| t.elapsed() >= STALL_LOG_EVERY);
            if log {
                timers.stall_log = Some(Instant::now());
            }
            (wait, log)
        };
        if log {
            tracing::info!("sync: no progress; looking again in {} s (growing to 30 s)", wait.as_secs());
        }
        Step::Waiting(wait)
    }

    /// Forget the block the index was waiting for: all of it, or only when `indexed` reached it.
    fn clear_hole(&self, indexed: Option<u64>) {
        {
            let mut timers = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if let (Some(hole), Some(height)) = (&timers.hole, indexed) {
                if hole.height > height {
                    return;
                }
            }
            timers.hole = None;
            timers.hole_wait = Duration::ZERO;
        }
        self.core.shared.update(|p| {
            p.waiting_block = None;
            if p.hole_failed {
                p.hole_failed = false;
                p.error = None;
            }
        });
    }

    /// The node does not have block `height` although its own count says it should: it is still
    /// filling its chain. Wait (5 s growing to 60 s) and ask again; it becomes an error only
    /// when the block stays missing for a long time on a node that is not syncing.
    async fn on_missing(&self, height: u64) -> Result<Step> {
        let syncing = match self.core.rpc.call("getblockchaininfo", json!([])).await {
            Ok(info) => Some(node_is_syncing(&info, None, unix_now())),
            Err(_) => None,
        };
        let (wait, log, failed) = {
            let mut timers = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if timers.hole.as_ref().is_none_or(|h| h.height != height) {
                timers.hole = Some(Hole { height, quiet_since: None, last_log: None });
            }
            let wait = if timers.hole_wait.is_zero() {
                self.tuning.missing_wait_min
            } else {
                (timers.hole_wait * 2).min(self.tuning.missing_wait_max)
            };
            timers.hole_wait = wait;
            let hole = timers.hole.as_mut().expect("set above");
            match syncing {
                Some(true) => hole.quiet_since = None,
                Some(false) => {
                    hole.quiet_since.get_or_insert_with(Instant::now);
                }
                None => {}
            }
            let failed = hole.quiet_since.is_some_and(|t| t.elapsed() >= self.tuning.missing_error_after);
            let log = hole.last_log.is_none_or(|t| t.elapsed() >= HOLE_LOG_EVERY);
            if log {
                hole.last_log = Some(Instant::now());
            }
            (wait, log, failed)
        };
        if log {
            tracing::info!("waiting for the node to supply block {height}");
        }
        self.core.shared.update(|p| {
            p.node_reachable = true;
            p.waiting_block = Some(height);
            if let Some(s) = syncing {
                p.node_syncing = s;
            }
            if failed {
                p.hole_failed = true;
                p.error = Some(format!(
                    "the node does not have block {height}. If the node is pruned, wallet connections cannot work."
                ));
                p.phase = Phase::Error;
            } else {
                p.hole_failed = false;
                p.error = None;
                if p.phase == Phase::Error {
                    // The phase it would have without the hole (same rule as `sync_round`).
                    let behind = p.node_height.saturating_sub(p.indexed_height.map_or(0, |h| h + 1)) + 1;
                    p.phase = if behind > 3 { Phase::Backfill } else { Phase::Following };
                }
            }
        });
        Ok(Step::Waiting(wait))
    }

    /// While a block is known to be missing: one `getblock` for it, so a retry does not fetch a
    /// whole window just to find the hole again.
    async fn probe_missing(&self, height: u64) -> Result<()> {
        let hash = self.node_hash("getblockhash", json!([height])).await?;
        let (method, params) = if height == 0 {
            ("getblockheader", json!([to_display_hex(&hash), false]))
        } else {
            ("getblock", json!([to_display_hex(&hash), 0]))
        };
        match self.core.rpc.call(method, params).await {
            Err(RpcError::Node(o)) if o.code == NODE_BLOCK_NOT_FOUND => Err(MissingBlock(height).into()),
            Err(e) => Err(e.into()),
            Ok(_) => Ok(()),
        }
    }

    /// Refresh the mempool when due. `true` when unfetched transactions remain.
    async fn maybe_mempool(&self, force: bool) -> Result<bool> {
        let backlog = self.core.mempool.read().unwrap_or_else(|p| p.into_inner()).backlog;
        let due = {
            let timers = self.state.lock().unwrap_or_else(|p| p.into_inner());
            force
                || backlog
                || timers.last_mempool.is_none_or(|t| t.elapsed() >= self.tuning.mempool_every)
        };
        if !due {
            return Ok(false);
        }
        let changed = mempool::refresh(&self.core).await?;
        self.state.lock().unwrap_or_else(|p| p.into_inner()).last_mempool = Some(Instant::now());
        if !changed.is_empty() {
            self.core.emit(ChainEvent::ScriptsChanged(changed));
        }
        Ok(self.core.mempool.read().unwrap_or_else(|p| p.into_inner()).backlog)
    }

    /// May the index be declared ready? Not while the node itself is still syncing (its own
    /// chain is incomplete then), unless `serve_during_node_sync` is set. See `node_is_syncing`
    /// for the rule (headers lead, age of the tip header; the node's own flag only decides when
    /// `blocks` or `headers` is missing). A failed call does not hold readiness back. Asked only
    /// until the first time the index is ready, and only when the index is at the node's tip.
    async fn may_become_ready(&self) -> bool {
        if self.core.shared.snapshot().ready_latched {
            return true;
        }
        let syncing = match self.core.rpc.call("getblockchaininfo", json!([])).await {
            Ok(info) => {
                // Called only once the index is at the node's best block, so our tip header is
                // the node's best block header.
                let tip_time = self.core.store.tip().ok().flatten().map(|(_, header)| header_time(&header));
                node_is_syncing(&info, tip_time, unix_now())
            }
            Err(_) => false,
        };
        self.core.shared.update(|p| p.node_syncing = syncing);
        !syncing || self.tuning.serve_during_node_sync
    }

    async fn node_hash(&self, method: &str, params: Value) -> Result<Hash> {
        let value = self.core.rpc.call(method, params).await?;
        value
            .as_str()
            .and_then(from_display_hex)
            .ok_or_else(|| anyhow!("{method} returned no hash"))
    }

    /// One round towards the node's best block. The chain is the best block and its `prev`
    /// links: `getblockcount` only gives the height the best block is expected at, and the
    /// node's height lookup is asked only for window tops while far behind (a window that does
    /// not then extend the stored chain sends the round to the fork search by hash).
    async fn sync_round(&self, hint: Option<Hash>) -> Result<Round> {
        let core = &self.core;
        let count = core
            .rpc
            .call("getblockcount", json!([]))
            .await?
            .as_u64()
            .context("getblockcount returned no number")?;
        let best = match hint {
            Some(best) => best,
            None => self.node_hash("getbestblockhash", json!([])).await?,
        };
        let local = core.store.tip()?;
        core.shared.update(|p| {
            p.node_reachable = true;
            if !p.hole_failed {
                p.error = None;
            }
            p.node_height = count;
            p.target_height = count;
            p.indexed_height = local.as_ref().map(|(h, _)| *h);
        });
        let start = match &local {
            None => 0,
            Some((th, header)) => {
                if header_hash(header) == best {
                    return self.caught_up(*th).await;
                }
                if *th >= count {
                    // The node's chain is not longer than ours and ends elsewhere.
                    return self.follow_best(best, count, local).await;
                }
                th + 1
            }
        };
        let behind = count - start + 1;
        core.shared.update(|p| {
            if !p.hole_failed {
                p.phase = if behind > 3 { Phase::Backfill } else { Phase::Following };
            }
        });
        let known_hole = {
            let mut timers = self.state.lock().unwrap_or_else(|p| p.into_inner());
            timers.last_window = Instant::now();
            timers.hole.as_ref().map(|h| h.height)
        };
        if known_hole == Some(start) {
            self.probe_missing(start).await?;
        }
        match self.fetch_and_index(start, count, best, None).await? {
            Flow::Done => Ok(Round::Moved),
            Flow::Reorg => {
                tracing::info!("chain changed while syncing; checking for a fork");
                self.follow_best(best, count, local).await
            }
        }
    }

    /// The index is at the node's best block at `height`.
    async fn caught_up(&self, height: u64) -> Result<Round> {
        let allow = self.may_become_ready().await;
        self.clear_hole(None);
        self.core.shared.update(|p| {
            p.phase = Phase::Following;
            if allow {
                p.ready_latched = true;
            }
            p.node_height = height;
            p.target_height = height;
            p.indexed_height = Some(height);
        });
        Ok(Round::CaughtUp)
    }

    /// Find where the stored chain leaves the node's best chain, drop the rows above it, and
    /// index the best chain from there, every block fetched by the hash the walk found.
    async fn follow_best(&self, best: Hash, count: u64, local: Option<(u64, Header)>) -> Result<Round> {
        let tip = local.as_ref().map(|(h, header)| (*h, header_hash(header)));
        // A walk may reach back to our tip however far the node is ahead, plus the reorg limit.
        let reach = tip.map_or(0, |(th, _)| count.saturating_sub(th));
        let (fork, hashes) = self.find_fork(best, count, tip, self.tuning.max_reorg + reach).await?;
        let end = fork + hashes.len() as u64;
        if let Some((th, _)) = tip {
            if fork < th {
                self.roll_back(fork)?;
            }
        }
        if hashes.is_empty() {
            return self.caught_up(fork).await;
        }
        let behind = hashes.len() as u64;
        self.core.shared.update(|p| {
            p.target_height = end;
            if !p.hole_failed {
                p.phase = if behind > 3 { Phase::Backfill } else { Phase::Following };
            }
        });
        let known = Arc::new(hashes);
        match self.fetch_and_index(fork + 1, end, best, Some(known)).await? {
            Flow::Done => {}
            Flow::Reorg => tracing::info!("chain changed again while syncing"),
        }
        Ok(Round::Moved)
    }

    /// Walk back from `best` (expected at height `count`) by header until a block the index
    /// has stored is met: the fork height, and the hashes of the blocks above it, ascending.
    /// Heights come from the fork plus the distance, not from the node. At most `limit` blocks
    /// are walked.
    async fn find_fork(&self, best: Hash, count: u64, tip: TipId, limit: u64) -> Result<(u64, Vec<Hash>)> {
        let core = &self.core;
        let mut above: Vec<Hash> = Vec::new();
        let mut hash = best;
        let mut height = count;
        let fork = loop {
            if let Some(stored) = core.store.header(height)? {
                if header_hash(&stored) == hash {
                    break height;
                }
            }
            // The expected height may be off (the node's count moved): our tip is a known block.
            if let Some((th, tip_hash)) = tip {
                if tip_hash == hash {
                    break th;
                }
            }
            if above.len() as u64 >= limit {
                return Err(FatalSync(format!(
                    "reorganization deeper than {} blocks: rebuild the index",
                    self.tuning.max_reorg
                ))
                .into());
            }
            if height == 0 {
                return Err(FatalSync("the index does not match the node chain: rebuild the index".into()).into());
            }
            let answer = core.rpc.call("getblockheader", json!([to_display_hex(&hash), false])).await?;
            let raw = hex::decode(answer.as_str().context("node returned no hex")?)?;
            if raw.len() < 80 || header_hash(&raw[..80]) != hash {
                bail!("the node returned a different header than asked for");
            }
            above.push(hash);
            hash = prev_hash(&raw).context("short header")?;
            height -= 1;
        };
        above.reverse();
        Ok((fork, above))
    }

    /// Drop the rows above `fork` and tell the watchers.
    fn roll_back(&self, fork: u64) -> Result<()> {
        let core = &self.core;
        // Bump the generation before the rows go, so a resolution that sees a vanished header
        // is repeated by its caller; the full invalidation below follows.
        core.watch.invalidate(&[]);
        core.store.rollback_to(fork)?;
        mempool::reset(core);
        core.forget_blocks();
        // Reorganisations are rare: every cached state goes and every watched script is told.
        core.watch.invalidate_all();
        let changed = core.watch.all();
        tracing::info!("reorg: rolled back to height {fork}");
        core.shared.update(|p| p.indexed_height = Some(fork));
        if let Some(header) = core.store.header(fork)? {
            core.emit(ChainEvent::NewTip { height: fork, header });
        }
        if !changed.is_empty() {
            core.emit(ChainEvent::ScriptsChanged(changed));
        }
        Ok(())
    }

    /// Index `[start, end]`. `known` holds the hashes of those blocks (ascending) when a fork
    /// walk found them; otherwise the top of each window is asked of the node by height.
    async fn fetch_and_index(
        &self,
        start: u64,
        end: u64,
        end_hash: Hash,
        known: Option<Arc<Vec<Hash>>>,
    ) -> Result<Flow> {
        let core = &self.core;
        let (tx, mut rx) = mpsc::channel::<Result<Window>>(1);
        let fetcher = tokio::spawn(fetch_windows(
            core.clone(),
            start,
            end,
            end_hash,
            known,
            self.tuning.clone(),
            tx,
        ));
        let outcome = async {
            while let Some(window) = rx.recv().await {
                let window = window?;
                if self.stop.load(Ordering::Relaxed) {
                    return Ok(Flow::Done);
                }
                let flush = {
                    let mut timers = self.state.lock().unwrap_or_else(|p| p.into_inner());
                    let due = timers.last_flush.elapsed() >= Duration::from_secs(10);
                    if due {
                        timers.last_flush = Instant::now();
                    }
                    due
                };
                let track = !core.mempool.read().unwrap_or_else(|p| p.into_inner()).is_empty();
                let work = core.clone();
                let stop = self.stop.clone();
                let outcome = tokio::task::spawn_blocking(move || {
                    index_window(&work, window, track, flush, &stop)
                })
                .await??;
                match outcome {
                    WindowOutcome::Stopped => return Ok(Flow::Done),
                    WindowOutcome::Reorg => return Ok(Flow::Reorg),
                    WindowOutcome::Done { count, last_height, last_header, changed, txids } => {
                        self.after_window(count, last_height, last_header, changed, txids).await;
                    }
                }
            }
            Ok::<Flow, anyhow::Error>(Flow::Done)
        }
        .await;
        fetcher.abort();
        outcome
    }

    async fn after_window(
        &self,
        count: usize,
        last_height: u64,
        last_header: Header,
        mut changed: Vec<Hash>,
        txids: Vec<Hash>,
    ) {
        let core = &self.core;
        // The block rows are written: cached states of the scripts it touched are stale.
        core.watch.invalidate(&changed);
        if !txids.is_empty() {
            // Confirmed transactions leave the unconfirmed set; tracked children of theirs are
            // listed differently now (see `mempool::after_block`).
            changed.extend(mempool::after_block(core, &txids));
            changed.sort_unstable();
            changed.dedup();
        }
        // A block was indexed: the wait for a missing one starts again at its shortest.
        self.state.lock().unwrap_or_else(|p| p.into_inner()).hole_wait = Duration::ZERO;
        self.clear_hole(Some(last_height));
        let reaches_tip = last_height >= core.shared.snapshot().target_height;
        let allow = reaches_tip && self.may_become_ready().await;
        let (log_line, ready) = {
            let mut timers = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let seconds = timers.last_window.elapsed().as_secs_f64().max(0.001);
            timers.last_window = Instant::now();
            let sample = count as f64 / seconds;
            let log_due = timers.last_log.elapsed() >= Duration::from_secs(30);
            if log_due {
                timers.last_log = Instant::now();
            }
            let snapshot = core.shared.update(|p| {
                p.indexed_height = Some(last_height);
                p.blocks_per_s = if p.blocks_per_s <= 0.0 { sample } else { 0.7 * p.blocks_per_s + 0.3 * sample };
                if last_height >= p.target_height {
                    if allow {
                        p.ready_latched = true;
                    }
                    p.phase = Phase::Following;
                }
                p.clone()
            });
            let line = log_due.then(|| {
                let pct = last_height as f64 / snapshot.target_height.max(1) as f64 * 100.0;
                format!(
                    "indexed {last_height}/{} ({pct:.1}%), {:.1} blocks/s; rpc requests {}, retries {}, rate-limited {}, connections {}",
                    snapshot.target_height,
                    snapshot.blocks_per_s,
                    core.rpc.stats.requests.load(Ordering::Relaxed),
                    core.rpc.stats.retries.load(Ordering::Relaxed),
                    core.rpc.stats.rate_limited.load(Ordering::Relaxed),
                    core.rpc.connections(),
                )
            });
            (line, snapshot.ready_latched)
        };
        if let Some(line) = log_line {
            tracing::info!("{line}");
        }
        if ready {
            core.emit(ChainEvent::NewTip { height: last_height, header: last_header });
            if !changed.is_empty() {
                core.emit(ChainEvent::ScriptsChanged(changed));
            }
        }
    }
}

/// Fetch `[start, end]` in windows, oldest window first, and send them to the indexer.
async fn fetch_windows(
    core: Arc<Core>,
    start: u64,
    end: u64,
    end_hash: Hash,
    known: Option<Arc<Vec<Hash>>>,
    tuning: SyncTuning,
    tx: mpsc::Sender<Result<Window>>,
) {
    if let Err(e) = fetch_loop(&core, start, end, end_hash, known.as_deref().map(|v| v.as_slice()), &tuning, &tx).await {
        let _ = tx.send(Err(e)).await;
    }
}

async fn fetch_loop(
    core: &Core,
    start: u64,
    end: u64,
    end_hash: Hash,
    known: Option<&[Hash]>,
    tuning: &SyncTuning,
    tx: &mpsc::Sender<Result<Window>>,
) -> Result<()> {
    let mut a = start;
    let mut average = 0usize;
    // Highest block this window may reach: lowered when a block turns out to be missing.
    let mut limit = end;
    'window: while a <= end {
        let count = if average == 0 {
            16
        } else {
            (tuning.window_bytes / average).clamp(1, tuning.window_max)
        } as u64;
        let count = count.min(tuning.window_max as u64);
        let b = end.min(a + count - 1).min(limit);
        let mut hash = if b == end {
            end_hash
        } else if let Some(known) = known {
            *known.get((b - start) as usize).context("fork walk gave too few hashes")?
        } else {
            let text = core.rpc.call("getblockhash", json!([b])).await?;
            text.as_str().and_then(from_display_hex).context("getblockhash returned no hash")?
        };
        let mut blocks = Vec::with_capacity((b - a + 1) as usize);
        let mut bytes = 0usize;
        for height in (a..=b).rev() {
            // The node keeps no body for the genesis block, only its header. Its coinbase is not
            // spendable, so the genesis block is indexed as a header with no transactions.
            let (method, params) = if height == 0 {
                ("getblockheader", json!([to_display_hex(&hash), false]))
            } else {
                ("getblock", json!([to_display_hex(&hash), 0]))
            };
            let answer = match core.rpc.call(method, params).await {
                Ok(answer) => answer,
                // The node's own count says it has this block, but it does not yet. Blocks
                // below it in the window are fetched by height; the hole itself is reported
                // once nothing below it is left.
                Err(RpcError::Node(o)) if o.code == NODE_BLOCK_NOT_FOUND => {
                    if height > a {
                        limit = height - 1;
                        continue 'window;
                    }
                    return Err(MissingBlock(height).into());
                }
                Err(e) => return Err(e.into()),
            };
            let raw = hex::decode(answer.as_str().context("node returned no hex")?)?;
            if raw.len() < 80 || (height != 0 && raw.len() < 81) || header_hash(&raw[..80]) != hash {
                bail!("the node returned a different block than asked for");
            }
            hash = prev_hash(&raw).context("short block")?;
            bytes += raw.len();
            blocks.push(raw);
        }
        blocks.reverse();
        average = (bytes / blocks.len()).max(1);
        if tx.send(Ok(Window { start: a, blocks })).await.is_err() {
            return Ok(());
        }
        a = b + 1;
        limit = end;
    }
    Ok(())
}

/// JSON-RPC code of the node's "Block not found".
const NODE_BLOCK_NOT_FOUND: i64 = -5;

/// How far `headers` may lead `blocks` in `getblockchaininfo` before the node counts as syncing.
const NODE_HEADERS_LEAD: u64 = 6;

/// How old (seconds) the time field of the node's best block may be, against the system clock,
/// before the node counts as syncing: 6 hours. Bitcoin Core's own `initialblockdownload` flag is
/// not used when `blocks` and `headers` are given, because it was seen stuck at `true` on a fully
/// synced node and at `false` while far behind.
const NODE_TIP_MAX_AGE_SECS: u64 = 6 * 60 * 60;

/// The time field (bytes 68..72, little-endian seconds) of an 80-byte block header.
fn header_time(header: &Header) -> u64 {
    u32::from_le_bytes(header[68..72].try_into().expect("4 bytes")) as u64
}

/// Seconds since the epoch by the system clock.
fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Is the node still syncing, by its `getblockchaininfo` answer? With both `blocks` and `headers`
/// given: yes when `headers` is more than `NODE_HEADERS_LEAD` above `blocks`, or when `tip_time`
/// (the time of the node's best block, `None` if not known) is more than `NODE_TIP_MAX_AGE_SECS`
/// before `now`; the `initialblockdownload` flag is ignored. Otherwise the flag decides, and a
/// missing flag means not syncing.
fn node_is_syncing(info: &Value, tip_time: Option<u64>, now: u64) -> bool {
    match (info.get("blocks").and_then(Value::as_u64), info.get("headers").and_then(Value::as_u64)) {
        (Some(blocks), Some(headers)) => {
            headers > blocks.saturating_add(NODE_HEADERS_LEAD)
                || tip_time.is_some_and(|t| now.saturating_sub(t) > NODE_TIP_MAX_AGE_SECS)
        }
        _ => info.get("initialblockdownload").and_then(Value::as_bool) == Some(true),
    }
}

/// Index one window on a blocking thread.
fn index_window(
    core: &Core,
    window: Window,
    track_txids: bool,
    flush: bool,
    stop: &AtomicBool,
) -> Result<WindowOutcome> {
    let store = &core.store;
    if window.start > 0 {
        let below = store.header(window.start - 1)?;
        let first_prev = prev_hash(&window.blocks[0]);
        if below.map(|h| header_hash(&h)) != first_prev {
            return Ok(WindowOutcome::Reorg);
        }
    }
    let mut changed = Vec::new();
    let mut txids = Vec::new();
    let mut last_header = [0u8; 80];
    let mut count = 0;
    for (i, raw) in window.blocks.iter().enumerate() {
        if stop.load(Ordering::Relaxed) {
            return Ok(WindowOutcome::Stopped);
        }
        let parsed = parse_block(raw)?;
        let facts = block_facts(&parsed);
        last_header.copy_from_slice(&raw[..80]);
        store.put_block(window.start + i as u64, &last_header, &facts)?;
        // Watched scripts this block pays or spends from. Asked after the rows are written: a
        // script watched from now on is resolved after this block, one watched before is in the
        // answer. The caller drops their cached states once the window is done.
        changed.extend(core.watch.affected(facts.scripts.iter(), facts.spends.iter()));
        if track_txids {
            txids.extend(parsed.txids);
        }
        count += 1;
    }
    if flush {
        store.flush()?;
    }
    changed.sort_unstable();
    changed.dedup();
    Ok(WindowOutcome::Done {
        count,
        last_height: window.start + count as u64 - 1,
        last_header,
        changed,
        txids,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::to_display_hex;
    use crate::chain::{Chain, TxState};
    use crate::status::Shared;
    use crate::store::SledStore;
    use crate::testutil::*;
    use std::collections::HashSet;
    use tempfile::TempDir;

    struct Rig {
        node: Arc<FakeNode>,
        core: Arc<Core>,
        syncer: Syncer,
        chain: Chain,
        _dir: TempDir,
    }

    fn rig(blocks: Vec<Vec<u8>>) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let node = FakeNode::new(blocks);
        let store = Arc::new(SledStore::open(dir.path()).unwrap());
        let core = Core::new(store, node.client(), Arc::new(Shared::new()));
        let tuning = SyncTuning {
            window_max: 2,
            ..SyncTuning::default()
        };
        let syncer = Syncer::new(core.clone(), Arc::new(AtomicBool::new(false)), tuning);
        let chain = Chain::new(core.clone());
        Rig { node, core, syncer, chain, _dir: dir }
    }

    fn base(n: u64) -> Vec<Vec<u8>> {
        extend([0; 32], 0, n, 0)
    }

    #[tokio::test]
    async fn builds_then_follows_the_tip() {
        let r = rig(base(6));
        assert_eq!(r.syncer.step(true, false).await.unwrap(), Step::Worked);
        let (height, header) = r.chain.tip().unwrap().unwrap();
        assert_eq!(height, 5);
        assert_eq!(header.to_vec(), r.node.chain.lock().unwrap()[5][..80].to_vec());
        assert_eq!(r.chain.balance(&sh(S0)).await.unwrap(), (250, 0), "genesis has no body, so no coinbase");
        assert_eq!(r.chain.headers(2, 10).unwrap().len(), 4);
        assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Idle);
        assert!(r.chain.is_ready());
        let prev = block_hash(&r.node.chain.lock().unwrap()[5]);
        for raw in extend(prev, 6, 2, 0) {
            r.node.push(raw);
        }
        assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Worked);
        assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Idle);
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 7);
        assert_eq!(r.chain.balance(&sh(S0)).await.unwrap().0, 350);
        let snapshot = r.core.shared.snapshot();
        assert_eq!((snapshot.indexed_height, snapshot.state()), (Some(7), "ready"));
    }

    #[tokio::test]
    async fn resumes_after_an_interrupted_run() {
        let r = rig(base(6));
        // A previous run indexed three blocks and stopped.
        for (h, raw) in r.node.chain.lock().unwrap().iter().take(3).enumerate() {
            let raw = if h == 0 { &raw[..80] } else { &raw[..] };
            let parsed = parse_block(raw).unwrap();
            r.core.store.put_block(h as u64, &raw[..80].try_into().unwrap(), &block_facts(&parsed)).unwrap();
        }
        r.syncer.step(true, false).await.unwrap();
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 5);
        assert_eq!(r.chain.balance(&sh(S0)).await.unwrap().0, 250);
    }

    #[tokio::test]
    async fn follows_a_reorg_to_a_longer_fork() {
        let mut blocks = base(6);
        // Old block 4 also pays S3; the fork will not contain it.
        let prev = block_hash(&blocks[3]);
        blocks[4] = mk_block(prev, 4, vec![tx(4, &[], &[(50, S0), (7, S3)])]);
        let fix = mk_block(block_hash(&blocks[4]), 5, vec![tx(5, &[], &[(50, S0)])]);
        blocks[5] = fix;
        let r = rig(blocks);
        r.syncer.step(true, false).await.unwrap();
        assert_eq!(r.chain.balance(&sh(S3)).await.unwrap().0, 7);
        let mut events = r.chain.subscribe();

        let fork_base = block_hash(&r.node.chain.lock().unwrap()[3]);
        r.node.reorg(4, extend(fork_base, 4, 4, 9));
        assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Worked);
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 7);
        let node_tip = r.node.chain.lock().unwrap()[7][..80].to_vec();
        assert_eq!(r.chain.tip().unwrap().unwrap().1.to_vec(), node_tip);
        assert_eq!(r.chain.balance(&sh(S3)).await.unwrap(), (0, 0));
        assert_eq!(r.chain.balance(&sh(S0)).await.unwrap().0, 7 * 50);
        assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Idle);
        let mut saw_tip = false;
        while let Ok(event) = events.try_recv() {
            if let ChainEvent::NewTip { height, .. } = event {
                saw_tip |= height == 7;
            }
        }
        assert!(saw_tip);
    }

    /// Heights 0..=4 are common; at height 5 the competing blocks Q (stale) and P, and B on P.
    fn stale_blocks() -> (Vec<Vec<u8>>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let common = base(5);
        let prev = block_hash(&common[4]);
        let q = mk_block(prev, 500, vec![tx(500, &[], &[(50, S0), (8, S2)])]);
        let p = mk_block(prev, 501, vec![tx(501, &[], &[(50, S0), (7, S3)])]);
        let b = mk_block(block_hash(&p), 502, vec![tx(502, &[], &[(50, S0)])]);
        (common, q, p, b)
    }

    fn calls(r: &Rig, method: &str) -> usize {
        r.node.methods.lock().unwrap().iter().filter(|m| *m == method).count()
    }

    /// The index holds Q at height 5; the node's best chain is P, B and its height lookup for 5
    /// still answers Q.
    async fn stale_lookup_over_a_stale_tip() -> (Rig, Vec<u8>, Vec<u8>, Vec<u8>) {
        let (common, q, p, b) = stale_blocks();
        let mut chain = common;
        chain.push(q.clone());
        let r = rig(chain);
        r.syncer.step(true, false).await.unwrap();
        assert_eq!(r.chain.tip().unwrap().unwrap().1.to_vec(), q[..80].to_vec());
        assert_eq!(r.chain.balance(&sh(S2)).await.unwrap().0, 8);
        r.node.reorg(5, vec![p.clone(), b.clone()]);
        r.node.height_override.lock().unwrap().insert(5, q.clone());
        r.node.methods.lock().unwrap().clear();
        (r, q, p, b)
    }

    #[tokio::test]
    async fn a_stale_height_lookup_below_the_best_block_is_walked_around() {
        let (r, _q, _p, b) = stale_lookup_over_a_stale_tip().await;
        // One round: the walk from the best hash finds the fork at 4, indexes P and B.
        assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Worked);
        let (height, header) = r.chain.tip().unwrap().unwrap();
        assert_eq!((height, header.to_vec()), (6, b[..80].to_vec()));
        let used = r.node.methods.lock().unwrap().len();
        assert!(used <= 12, "bounded node calls, saw {used}");
        assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Idle);
        assert!(r.chain.is_ready());
        let status = status_for(&r);
        assert_eq!((status["state"].clone(), status["error"].clone()), (json!("ready"), Value::Null));
        assert_eq!(status["index"]["state"], "following");
        assert_eq!(r.chain.balance(&sh(S2)).await.unwrap(), (0, 0));
        assert_eq!(r.chain.balance(&sh(S3)).await.unwrap().0, 7);
        // The mempool refresh works again at the best block.
        let (id, raw) = free_tx(1);
        r.node.mempool.lock().unwrap().push((id, raw));
        r.chain.watch(&sh(S1));
        r.syncer.step(false, true).await.unwrap();
        assert_eq!(r.chain.mempool_entries(&sh(S1)).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_stale_height_lookup_with_our_chain_already_right_just_indexes_the_best_block() {
        let (common, q, p, b) = stale_blocks();
        let mut chain = common;
        chain.push(p.clone());
        let r = rig(chain);
        r.syncer.step(true, false).await.unwrap();
        r.node.push(b.clone());
        r.node.height_override.lock().unwrap().insert(5, q);
        r.node.methods.lock().unwrap().clear();
        assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Worked);
        assert_eq!(r.chain.tip().unwrap().unwrap().1.to_vec(), b[..80].to_vec());
        assert_eq!(calls(&r, "getblockhash"), 0, "no height lookup was needed");
        assert_eq!(r.chain.header(5).unwrap().unwrap().to_vec(), p[..80].to_vec());
        assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Idle);
        assert!(r.chain.is_ready());
    }

    #[tokio::test]
    async fn reads_use_our_chain_never_the_node_height_lookup() {
        let (r, q, p, _b) = stale_lookup_over_a_stale_tip().await;
        r.syncer.step(false, false).await.unwrap();
        // The node's lookup for height 5 still says Q; our reads fetch the block of our header.
        let ids = r.chain.block_txids(5).await.unwrap().unwrap();
        assert_eq!(ids, parse_block(&p).unwrap().txids);
        assert_ne!(ids, parse_block(&q).unwrap().txids);
        let history = r.chain.confirmed_history(&sh(S3)).await.unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].height, 5);
        assert_eq!(r.chain.tx_height(&parse_block(&p).unwrap().txids[0]).await.unwrap(), Some(5));
        assert!(r.chain.confirmed_history(&sh(S2)).await.unwrap().is_empty());
        // A block the node dropped: no answer for the block read, an error for a lookup, as before.
        let coinbase = parse_block(&p).unwrap().txids[0];
        r.node.stale.lock().unwrap().clear();
        r.node.chain.lock().unwrap().truncate(5);
        r.core.forget_blocks();
        assert_eq!(r.chain.block_txids(5).await.unwrap(), None);
        assert!(r.chain.raw_transaction(&coinbase).await.is_err());
    }

    #[tokio::test]
    async fn rounds_that_move_nothing_wait_two_seconds_growing_to_thirty() {
        let r = rig(base(4));
        let stop = Arc::new(AtomicBool::new(false));
        let tuning = SyncTuning { window_max: 2, ..SyncTuning::default() };
        let syncer = Syncer::new(r.core.clone(), stop.clone(), tuning);
        syncer.step(true, false).await.unwrap();
        syncer.step(false, false).await.unwrap();
        let prev = block_hash(&r.node.chain.lock().unwrap()[3]);
        for raw in extend(prev, 4, 2, 0) {
            r.node.push(raw);
        }
        // Indexing is stopped: every round ends with the tip where it was.
        stop.store(true, Ordering::Relaxed);
        r.node.methods.lock().unwrap().clear();
        let mut now = Duration::ZERO;
        let mut waits = Vec::new();
        let mut rounds = 0;
        while now < Duration::from_secs(120) {
            rounds += 1;
            assert!(rounds < 40, "a round that moves nothing must not repeat at once");
            match syncer.step(false, false).await.unwrap() {
                Step::Waiting(w) => {
                    waits.push(w.as_secs());
                    now += w;
                }
                Step::Idle => now += Duration::from_secs(3),
                Step::Worked => {}
            }
        }
        assert_eq!(waits, [2, 4, 8, 16, 30, 30, 30]);
        let used = r.node.methods.lock().unwrap().len();
        assert!(used <= 7 * 8, "120 simulated seconds cost {used} node calls");
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 3);
        // Progress resets the wait.
        stop.store(false, Ordering::Relaxed);
        assert_eq!(syncer.step(false, false).await.unwrap(), Step::Worked);
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 5);
    }

    #[tokio::test]
    async fn node_that_loses_blocks_rolls_the_index_back() {
        let r = rig(base(6));
        r.syncer.step(true, false).await.unwrap();
        r.node.chain.lock().unwrap().truncate(4);
        r.syncer.step(false, false).await.unwrap();
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 3);
        assert_eq!(r.chain.balance(&sh(S0)).await.unwrap().0, 150);
    }

    #[tokio::test]
    async fn mempool_fee_chain_confirmation_and_reads() {
        let r = rig(base(3));
        r.syncer.step(true, false).await.unwrap();
        r.syncer.step(false, false).await.unwrap();
        let cb1 = txid(&parse_block(&r.node.chain.lock().unwrap()[1]).unwrap().block.transactions[0]);
        let t1 = tx(100, &[(cb1, 0)], &[(30, S1), (19, S2)]);
        let t2 = tx(101, &[(txid(&t1), 0)], &[(29, S3)]);
        {
            let mut pool = r.node.mempool.lock().unwrap();
            pool.push((txid(&t1), raw_tx(&t1)));
            pool.push((txid(&t2), raw_tx(&t2)));
        }
        // Sessions would have subscribed to these; the registry reports changes for them only.
        for script in [S0, S3] {
            r.chain.watch(&sh(script));
        }
        r.chain.confirmed_history(&sh(S0)).await.unwrap();
        let mut events = r.chain.subscribe();
        r.syncer.step(false, true).await.unwrap();

        let e1 = r.chain.mempool_entries(&sh(S1)).await.unwrap();
        assert_eq!(e1.len(), 2, "creating tx and the child that spends it");
        let by_id = |id: Hash| e1.iter().find(|e| e.txid == id).cloned().unwrap();
        assert_eq!((by_id(txid(&t1)).fee, by_id(txid(&t1)).has_unconfirmed_inputs), (1, false));
        assert_eq!((by_id(txid(&t2)).fee, by_id(txid(&t2)).has_unconfirmed_inputs), (1, true));
        assert_eq!(r.chain.balance(&sh(S0)).await.unwrap(), (100, -50));
        assert_eq!(r.chain.unspent(&sh(S0)).await.unwrap().len(), 1);
        assert_eq!(r.chain.balance(&sh(S1)).await.unwrap(), (0, 0));
        assert_eq!(r.chain.balance(&sh(S2)).await.unwrap(), (0, 19));
        let s3 = r.chain.unspent(&sh(S3)).await.unwrap();
        assert_eq!((s3.len(), s3[0].value, s3[0].height), (1, 29, 0));
        assert_eq!(
            r.chain.tx_state(&txid(&t2)).await.unwrap(),
            Some(TxState::Mempool { has_unconfirmed_inputs: true })
        );
        assert_eq!(r.chain.raw_transaction(&txid(&t1)).await.unwrap(), Some(raw_tx(&t1)));
        let mut changed = HashSet::new();
        while let Ok(ChainEvent::ScriptsChanged(list)) = events.try_recv() {
            changed.extend(list);
        }
        assert!(changed.contains(&sh(S0)) && changed.contains(&sh(S3)));

        // The child leaves the node's mempool.
        r.node.mempool.lock().unwrap().retain(|(id, _)| *id != txid(&t2));
        r.syncer.step(false, true).await.unwrap();
        assert!(r.chain.mempool_entries(&sh(S3)).await.unwrap().is_empty());
        assert_eq!(r.chain.balance(&sh(S1)).await.unwrap(), (0, 30));

        // A block confirms T1 and T2.
        let prev = block_hash(&r.node.chain.lock().unwrap()[2]);
        r.node.push(mk_block(prev, 77, vec![tx(77, &[], &[(50, S0)]), t1.clone(), t2.clone()]));
        r.node.mempool.lock().unwrap().clear();
        assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Worked);
        assert!(r.chain.mempool_entries(&sh(S1)).await.unwrap().is_empty());
        assert_eq!(r.chain.tx_height(&txid(&t1)).await.unwrap(), Some(3));
        assert_eq!(r.chain.balance(&sh(S3)).await.unwrap(), (29, 0));
        assert!(r.core.mempool.read().unwrap().txs.is_empty());
        // Confirmed transactions are cut out of their block (fetched once, then cached).
        assert_eq!(r.chain.raw_transaction(&txid(&t2)).await.unwrap(), Some(raw_tx(&t2)));
        let ids = r.chain.block_txids(3).await.unwrap().unwrap();
        assert_eq!(ids.len(), 3);
        assert_eq!(ids[2], txid(&t2));
    }

    #[tokio::test]
    async fn broadcast_passes_the_node_error_through() {
        let r = rig(base(2));
        assert!(r.chain.broadcast("00ff").await.is_ok());
        assert_eq!(r.chain.broadcast("bad").await.unwrap_err(), "bad-txns-inputs-missingorspent");
        assert_eq!(r.chain.estimate_fee(2).await.unwrap(), Some(0.0001));
        assert_eq!(r.node.sent.lock().unwrap().as_slice(), ["00ff"]);
    }

    #[tokio::test]
    async fn unreachable_node_sets_the_state() {
        struct Down;
        #[async_trait::async_trait]
        impl crate::rpc::Transport for Down {
            async fn post(&self, _: &[u8]) -> Result<crate::rpc::HttpReply, crate::rpc::TransportError> {
                Err(crate::rpc::TransportError::Io("refused".into()))
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let rpc = Arc::new(crate::rpc::RpcClient::new(
            Box::new(Down),
            crate::rpc::RpcTuning {
                rate: 1e5,
                burst: 1e5,
                base_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(1),
                max_attempts: 2,
            },
        ));
        let core = Core::new(Arc::new(SledStore::open(dir.path()).unwrap()), rpc, Arc::new(Shared::new()));
        let syncer = Syncer::new(core.clone(), Arc::new(AtomicBool::new(false)), SyncTuning::default());
        let e = syncer.step(true, false).await.unwrap_err();
        syncer.report(&e);
        assert_eq!(core.shared.snapshot().state(), "node_unreachable");
    }

    /// A chain with one coinbase output `value` to S1 in a mempool transaction: the tx has no
    /// real inputs, so its fee is known at once.
    fn free_tx(n: u64) -> (Hash, Vec<u8>) {
        let t = tx(1000 + n, &[], &[(10, S1)]);
        (txid(&t), raw_tx(&t))
    }

    fn changed_scripts(events: &mut tokio::sync::broadcast::Receiver<ChainEvent>) -> HashSet<Hash> {
        let mut changed = HashSet::new();
        while let Ok(event) = events.try_recv() {
            if let ChainEvent::ScriptsChanged(list) = event {
                changed.extend(list);
            }
        }
        changed
    }

    async fn synced(blocks: usize) -> Rig {
        let r = rig(base(blocks as u64));
        r.syncer.step(true, false).await.unwrap();
        r.syncer.step(false, false).await.unwrap();
        r
    }

    fn coinbase_of(r: &Rig, height: usize) -> Hash {
        parse_block(&r.node.chain.lock().unwrap()[height]).unwrap().txids[0]
    }

    #[tokio::test]
    async fn a_restarted_service_does_not_show_a_mempool_transaction_that_is_gone() {
        let r = synced(3).await;
        let t1 = tx(100, &[(coinbase_of(&r, 1), 0)], &[(30, S1), (19, S2)]);
        r.node.mempool.lock().unwrap().push((txid(&t1), raw_tx(&t1)));
        r.syncer.step(false, true).await.unwrap();
        assert_eq!(r.chain.mempool_entries(&sh(S1)).await.unwrap().len(), 1);

        // The gateway restarts (new memory, same database) and the node has dropped the tx:
        // nothing about unconfirmed transactions is stored, so nothing outlives the restart.
        r.node.mempool.lock().unwrap().clear();
        let core = Core::new(r.core.store.clone(), r.node.client(), Arc::new(Shared::new()));
        let chain = Chain::new(core.clone());
        let syncer = Syncer::new(core.clone(), Arc::new(AtomicBool::new(false)), SyncTuning::default());
        assert!(chain.mempool_entries(&sh(S1)).await.unwrap().is_empty());
        assert_eq!(r.chain.mempool_entries(&sh(S1)).await.unwrap().len(), 1, "the old process still has it");
        syncer.step(true, false).await.unwrap();
        syncer.step(false, true).await.unwrap();
        syncer.start_clean();
        assert!(chain.mempool_entries(&sh(S1)).await.unwrap().is_empty());
        assert!(chain.mempool_entries(&sh(S2)).await.unwrap().is_empty());
        assert_eq!(chain.balance(&sh(S1)).await.unwrap(), (0, 0));
    }

    #[tokio::test]
    async fn child_of_a_confirmed_parent_stays_in_the_owner_history() {
        let r = synced(3).await;
        let t1 = tx(100, &[(coinbase_of(&r, 1), 0)], &[(30, S1), (19, S2)]);
        let t2 = tx(101, &[(txid(&t1), 0)], &[(29, S3)]);
        {
            let mut pool = r.node.mempool.lock().unwrap();
            pool.push((txid(&t1), raw_tx(&t1)));
            pool.push((txid(&t2), raw_tx(&t2)));
        }
        for script in [S1, S3] {
            r.chain.watch(&sh(script));
        }
        r.syncer.step(false, true).await.unwrap();
        let before = crate::electrum::History::read(&r.chain, &sh(S1), 100, true).await.unwrap();
        assert_eq!(before.mempool.len(), 2);
        let height_of = |id: &Hash| before.mempool.iter().find(|e| e.0 == to_display_hex(id)).map(|e| e.1);
        assert_eq!((height_of(&txid(&t1)), height_of(&txid(&t2))), (Some(0), Some(-1)));

        // T1 confirms, T2 stays in the mempool.
        let prev = block_hash(&r.node.chain.lock().unwrap()[2]);
        r.node.push(mk_block(prev, 77, vec![tx(77, &[], &[(50, S0)]), t1.clone()]));
        r.node.mempool.lock().unwrap().retain(|(id, _)| *id == txid(&t2));
        let mut events = r.chain.subscribe();
        assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Worked);

        let history = crate::electrum::History::read(&r.chain, &sh(S1), 100, true).await.unwrap();
        assert_eq!(history.confirmed, vec![(to_display_hex(&txid(&t1)), 3)]);
        assert_eq!(history.mempool.len(), 1, "the child is listed under the parent owner");
        assert_eq!((history.mempool[0].0.clone(), history.mempool[0].1), (to_display_hex(&txid(&t2)), 0));
        assert_eq!(r.chain.balance(&sh(S1)).await.unwrap(), (30, -30));
        assert!(r.chain.unspent(&sh(S1)).await.unwrap().is_empty());
        let s3 = r.chain.unspent(&sh(S3)).await.unwrap();
        assert_eq!((s3.len(), s3[0].value, s3[0].height), (1, 29, 0));
        let changed = changed_scripts(&mut events);
        assert!(changed.contains(&sh(S1)), "the owner is told: the child moved from -1 to 0");
        assert!(changed.contains(&sh(S3)));
    }

    #[tokio::test]
    async fn dropped_child_of_an_unconfirmed_parent_notifies_the_parent_owner() {
        let r = synced(3).await;
        let t1 = tx(100, &[(coinbase_of(&r, 1), 0)], &[(30, S1), (19, S2)]);
        let t2 = tx(101, &[(txid(&t1), 0)], &[(29, S3)]);
        {
            let mut pool = r.node.mempool.lock().unwrap();
            pool.push((txid(&t1), raw_tx(&t1)));
            pool.push((txid(&t2), raw_tx(&t2)));
        }
        for script in [S1, S3] {
            r.chain.watch(&sh(script));
        }
        r.syncer.step(false, true).await.unwrap();
        let mut events = r.chain.subscribe();
        r.node.mempool.lock().unwrap().retain(|(id, _)| *id != txid(&t2));
        r.syncer.step(false, true).await.unwrap();
        let changed = changed_scripts(&mut events);
        assert!(changed.contains(&sh(S1)), "S1 owned the spent output");
        assert!(changed.contains(&sh(S3)));
        assert_eq!(r.chain.mempool_entries(&sh(S1)).await.unwrap().len(), 1);

        // The parent goes while a child stays (a replaced parent): the child's scripts are told.
        r.node.mempool.lock().unwrap().push((txid(&t2), raw_tx(&t2)));
        r.syncer.step(false, true).await.unwrap();
        let _ = changed_scripts(&mut events);
        r.node.mempool.lock().unwrap().retain(|(id, _)| *id == txid(&t2));
        r.syncer.step(false, true).await.unwrap();
        let changed = changed_scripts(&mut events);
        assert!(changed.contains(&sh(S3)), "the child lost its unconfirmed parent");
    }

    #[tokio::test]
    async fn a_transient_node_error_does_not_skip_a_transaction() {
        let r = synced(3).await;
        let (id, raw) = free_tx(1);
        r.node.mempool.lock().unwrap().push((id, raw));
        r.node.forced.lock().unwrap().insert("getrawtransaction".into(), (-32603, "internal".into()));
        r.syncer.step(false, true).await.unwrap();
        {
            let state = r.core.mempool.read().unwrap();
            assert!(!state.txs.contains_key(&id) && !state.skipped.contains(&id));
        }
        r.node.forced.lock().unwrap().clear();
        r.syncer.step(false, true).await.unwrap();
        assert!(r.core.mempool.read().unwrap().txs.contains_key(&id), "asked again and indexed");

        // "No such transaction" is final for as long as the node lists it.
        let (id2, raw2) = free_tx(2);
        r.node.mempool.lock().unwrap().push((id2, raw2));
        r.node.forced.lock().unwrap().insert("getrawtransaction".into(), (-5, "No such mempool transaction".into()));
        r.syncer.step(false, true).await.unwrap();
        assert!(r.core.mempool.read().unwrap().skipped.contains(&id2));
    }

    #[tokio::test]
    async fn a_backlog_is_fetched_in_several_batches_per_cycle() {
        let r = synced(2).await;
        for n in 0..25 {
            let (id, raw) = free_tx(n);
            r.node.mempool.lock().unwrap().push((id, raw));
        }
        assert_eq!(r.syncer.step(false, true).await.unwrap(), Step::Idle);
        assert_eq!(r.core.mempool.read().unwrap().txs.len(), 25, "more than the old 20 per cycle");
        for n in 25..175 {
            let (id, raw) = free_tx(n);
            r.node.mempool.lock().unwrap().push((id, raw));
        }
        assert_eq!(r.syncer.step(false, true).await.unwrap(), Step::Worked, "unfetched ones remain");
        assert_eq!(r.core.mempool.read().unwrap().txs.len(), 125, "ten batches of ten");
        assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Idle, "the backlog brought the next round forward");
        assert_eq!(r.core.mempool.read().unwrap().txs.len(), 175);
    }

    #[tokio::test]
    async fn a_broadcast_transaction_is_indexed_at_once() {
        let r = synced(3).await;
        let t1 = tx(100, &[(coinbase_of(&r, 1), 0)], &[(30, S1)]);
        r.chain.watch(&sh(S1));
        let mut events = r.chain.subscribe();
        let id = r.chain.broadcast(&hex::encode(raw_tx(&t1))).await.unwrap();
        assert_eq!(id, to_display_hex(&txid(&t1)));
        assert_eq!(r.chain.tx_state(&txid(&t1)).await.unwrap(), Some(TxState::Mempool { has_unconfirmed_inputs: false }));
        assert_eq!(r.chain.mempool_entries(&sh(S1)).await.unwrap().len(), 1);
        assert!(changed_scripts(&mut events).contains(&sh(S1)));
    }

    #[tokio::test]
    async fn broadcast_is_never_retried_and_knows_duplicates() {
        let r = synced(3).await;
        let t1 = tx(100, &[(coinbase_of(&r, 1), 0)], &[(30, S1)]);
        let raw = hex::encode(raw_tx(&t1));
        r.node.methods.lock().unwrap().clear();

        // The connection drops: one attempt, an error, no repeat.
        r.node.dropped.lock().unwrap().insert("sendrawtransaction".into());
        let error = r.chain.broadcast(&raw).await.unwrap_err();
        assert!(error.contains("may or may not"), "{error}");
        let sends = r.node.methods.lock().unwrap().iter().filter(|m| *m == "sendrawtransaction").count();
        assert_eq!(sends, 1);
        r.node.dropped.lock().unwrap().clear();

        // The node already has it: success with the id worked out from the bytes.
        r.node.forced.lock().unwrap().insert("sendrawtransaction".into(), (-26, "txn-already-in-mempool".into()));
        assert_eq!(r.chain.broadcast(&raw).await, Ok(to_display_hex(&txid(&t1))));
        r.node.forced.lock().unwrap().insert("sendrawtransaction".into(), (-26, "txn-already-known".into()));
        assert_eq!(r.chain.broadcast(&raw).await, Ok(to_display_hex(&txid(&t1))));
        // Other rejections, and unparseable bytes, stay errors.
        r.node.forced.lock().unwrap().insert("sendrawtransaction".into(), (-26, "bad-txns-inputs-missingorspent".into()));
        assert_eq!(r.chain.broadcast(&raw).await.unwrap_err(), "bad-txns-inputs-missingorspent");
        r.node.forced.lock().unwrap().insert("sendrawtransaction".into(), (-26, "txn-already-in-mempool".into()));
        assert!(r.chain.broadcast("00ff").await.is_err());
    }

    #[tokio::test]
    async fn a_node_without_the_block_is_an_error_never_no_such_transaction() {
        let r = synced(4).await;
        let id = coinbase_of(&r, 3);
        r.node.forced.lock().unwrap().insert("getblock".into(), (-32603, "internal".into()));
        let error = r.chain.raw_transaction(&id).await.unwrap_err();
        assert_eq!(error.to_string(), "node error");
        r.node.forced.lock().unwrap().insert("getblock".into(), (-5, "Block not found".into()));
        // The index knows the block, so the node lacking it is a failure, not an answer.
        assert!(r.chain.raw_transaction(&id).await.is_err());
        r.node.forced.lock().unwrap().clear();
        assert!(r.chain.raw_transaction(&id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn wallet_block_fetches_queue_and_share_one_fetch() {
        let r = synced(4).await;
        r.node.methods.lock().unwrap().clear();
        r.node.slow.store(true, Ordering::Relaxed);
        let (a, b) = tokio::join!(r.chain.block_txids(3), r.chain.block_txids(3));
        assert_eq!(a.unwrap().unwrap().len(), 1);
        assert_eq!(b.unwrap().unwrap().len(), 1);
        let fetches = r.node.methods.lock().unwrap().iter().filter(|m| *m == "getblock").count();
        assert_eq!(fetches, 1, "the second caller waited its turn and found the block cached");
    }

    fn status_for(r: &Rig) -> Value {
        let config = crate::config::Config::parse(
            "network=\"testnet4\"\ndata_dir=\"/d\"\nstatus_file=\"/s\"\n[node]\nrpc_url=\"http://h:1\"\nrpc_user=\"u\"\nrpc_password=\"p\"\n",
        )
        .unwrap();
        crate::status::status_json(&r.core.shared.snapshot(), &config, 1)
    }

    #[tokio::test]
    async fn not_ready_while_the_node_is_in_initial_block_download() {
        let r = rig(base(5));
        *r.node.ibd.lock().unwrap() = Some(true);
        r.syncer.step(true, false).await.unwrap();
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 4, "the index caught up with the node");
        assert!(!r.chain.is_ready());
        let status = status_for(&r);
        assert_eq!(status["state"], "syncing");
        assert_eq!(status["index"]["state"], "waiting_for_node");
        assert_eq!(status["node"]["syncing"], true);
        assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Idle);
        assert!(!r.chain.is_ready());

        *r.node.ibd.lock().unwrap() = Some(false);
        r.syncer.step(false, false).await.unwrap();
        assert!(r.chain.is_ready());
        let status = status_for(&r);
        assert_eq!((status["state"].clone(), status["node"]["syncing"].clone()), (json!("ready"), json!(false)));
        assert_eq!(status["index"]["state"], "following");
    }

    #[tokio::test]
    async fn the_node_flag_missing_or_the_switch_set_does_not_hold_readiness_back() {
        // No getblockchaininfo answer: ready as before.
        let r = rig(base(3));
        r.syncer.step(true, false).await.unwrap();
        assert!(r.chain.is_ready());
        // The node says it is syncing, and the switch is on: ready, the flag is still reported.
        let r = rig(base(3));
        *r.node.ibd.lock().unwrap() = Some(true);
        let tuning = SyncTuning { serve_during_node_sync: true, ..SyncTuning::default() };
        let syncer = Syncer::new(r.core.clone(), Arc::new(AtomicBool::new(false)), tuning);
        syncer.step(true, false).await.unwrap();
        assert!(r.chain.is_ready());
        assert_eq!(status_for(&r)["node"]["syncing"], true);
    }

    #[tokio::test]
    async fn not_ready_while_headers_are_far_above_blocks_even_if_the_node_says_false() {
        let r = rig(base(5));
        *r.node.ibd.lock().unwrap() = Some(false);
        *r.node.info_blocks.lock().unwrap() = Some(124_378);
        *r.node.info_headers.lock().unwrap() = Some(160_709);
        r.syncer.step(true, false).await.unwrap();
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 4);
        assert!(!r.chain.is_ready());
        let status = status_for(&r);
        assert_eq!(status["index"]["state"], "waiting_for_node");
        assert_eq!(status["node"]["syncing"], true);

        // Exactly 6 above is within the margin: ready.
        *r.node.info_blocks.lock().unwrap() = Some(160_703);
        r.syncer.step(false, false).await.unwrap();
        assert!(r.chain.is_ready());
        assert_eq!(status_for(&r)["node"]["syncing"], false);
    }

    #[tokio::test]
    async fn headers_within_six_of_blocks_is_ready() {
        let r = rig(base(3));
        *r.node.ibd.lock().unwrap() = Some(false);
        *r.node.info_blocks.lock().unwrap() = Some(1000);
        *r.node.info_headers.lock().unwrap() = Some(1003);
        r.syncer.step(true, false).await.unwrap();
        assert!(r.chain.is_ready());
        assert_eq!(status_for(&r)["node"]["syncing"], false);
    }

    #[tokio::test]
    async fn headers_far_above_blocks_with_the_switch_set_or_headers_missing() {
        // The switch skips the gate; the flag is still reported.
        let r = rig(base(3));
        *r.node.ibd.lock().unwrap() = Some(false);
        *r.node.info_blocks.lock().unwrap() = Some(10);
        *r.node.info_headers.lock().unwrap() = Some(500);
        let tuning = SyncTuning { serve_during_node_sync: true, ..SyncTuning::default() };
        let syncer = Syncer::new(r.core.clone(), Arc::new(AtomicBool::new(false)), tuning);
        syncer.step(true, false).await.unwrap();
        assert!(r.chain.is_ready());
        assert_eq!(status_for(&r)["node"]["syncing"], true);
        // `blocks` without `headers` (and the reverse) behaves as before: ready.
        let r = rig(base(3));
        *r.node.ibd.lock().unwrap() = Some(false);
        *r.node.info_blocks.lock().unwrap() = Some(10);
        r.syncer.step(true, false).await.unwrap();
        assert!(r.chain.is_ready());
        let r = rig(base(3));
        *r.node.ibd.lock().unwrap() = Some(false);
        *r.node.info_headers.lock().unwrap() = Some(500);
        r.syncer.step(true, false).await.unwrap();
        assert!(r.chain.is_ready());
    }

    #[tokio::test]
    async fn caught_up_with_a_fresh_tip_is_ready_although_the_node_flag_says_syncing() {
        // The real Testnet4 case: blocks 160738, headers 160739, flag stuck at true.
        let r = rig(base(5));
        *r.node.ibd.lock().unwrap() = Some(true);
        *r.node.info_blocks.lock().unwrap() = Some(160_738);
        *r.node.info_headers.lock().unwrap() = Some(160_739);
        r.syncer.step(true, false).await.unwrap();
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 4);
        assert!(r.chain.is_ready());
        let status = status_for(&r);
        assert_eq!((status["state"].clone(), status["node"]["syncing"].clone()), (json!("ready"), json!(false)));
    }

    #[tokio::test]
    async fn a_tip_older_than_six_hours_is_not_ready_even_with_headers_level_and_flag_false() {
        let old = unix_now() - 10 * 3600;
        let r = rig(extend_at([0; 32], 0, 5, 0, old));
        *r.node.ibd.lock().unwrap() = Some(false);
        *r.node.info_blocks.lock().unwrap() = Some(160_738);
        *r.node.info_headers.lock().unwrap() = Some(160_739);
        r.syncer.step(true, false).await.unwrap();
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 4);
        assert!(!r.chain.is_ready());
        let status = status_for(&r);
        assert_eq!(status["index"]["state"], "waiting_for_node");
        assert_eq!(status["node"]["syncing"], true);
        // The switch skips the gate for a test against an old or frozen chain.
        let r = rig(extend_at([0; 32], 0, 5, 0, old));
        let tuning = SyncTuning { serve_during_node_sync: true, ..SyncTuning::default() };
        let syncer = Syncer::new(r.core.clone(), Arc::new(AtomicBool::new(false)), tuning);
        *r.node.info_blocks.lock().unwrap() = Some(100);
        *r.node.info_headers.lock().unwrap() = Some(100);
        *r.node.ibd.lock().unwrap() = Some(false);
        syncer.step(true, false).await.unwrap();
        assert!(r.chain.is_ready());
    }

    #[tokio::test]
    async fn a_tip_five_hours_old_is_still_within_the_limit() {
        let r = rig(extend_at([0; 32], 0, 5, 0, unix_now() - 5 * 3600));
        *r.node.ibd.lock().unwrap() = Some(true);
        *r.node.info_blocks.lock().unwrap() = Some(500);
        *r.node.info_headers.lock().unwrap() = Some(500);
        r.syncer.step(true, false).await.unwrap();
        assert!(r.chain.is_ready());
    }

    #[test]
    fn the_syncing_rule_by_fields() {
        let now = 1_000_000_000;
        let fresh = Some(now - 60);
        let old = Some(now - NODE_TIP_MAX_AGE_SECS - 1);
        let info = |ibd: Option<bool>, blocks: Option<u64>, headers: Option<u64>| {
            let mut v = json!({});
            if let Some(b) = ibd {
                v["initialblockdownload"] = json!(b);
            }
            if let Some(b) = blocks {
                v["blocks"] = json!(b);
            }
            if let Some(h) = headers {
                v["headers"] = json!(h);
            }
            v
        };
        // Both counts given: the flag is ignored.
        assert!(!node_is_syncing(&info(Some(true), Some(100), Some(101)), fresh, now));
        assert!(!node_is_syncing(&info(Some(true), Some(100), Some(106)), fresh, now));
        assert!(node_is_syncing(&info(Some(false), Some(100), Some(107)), fresh, now));
        assert!(node_is_syncing(&info(Some(false), Some(100), Some(101)), old, now));
        assert!(node_is_syncing(&info(None, Some(100), Some(100)), old, now));
        assert!(!node_is_syncing(&info(None, Some(100), Some(100)), Some(now - NODE_TIP_MAX_AGE_SECS), now));
        assert!(!node_is_syncing(&info(Some(true), Some(100), Some(100)), None, now));
        // A tip time in the future is not old.
        assert!(!node_is_syncing(&info(None, Some(100), Some(100)), Some(now + 5_000), now));
        // A count missing: the flag decides; no flag, not syncing.
        assert!(node_is_syncing(&info(Some(true), Some(100), None), fresh, now));
        assert!(node_is_syncing(&info(Some(true), None, Some(100)), old, now));
        assert!(!node_is_syncing(&info(Some(false), None, None), old, now));
        assert!(!node_is_syncing(&info(None, Some(100), None), old, now));
        assert!(!node_is_syncing(&info(None, None, None), old, now));
    }

    #[tokio::test]
    async fn a_fatal_sync_error_clears_readiness_but_an_unreachable_node_does_not() {
        let r = synced(6).await;
        assert!(r.chain.is_ready());
        // The node stops answering: still ready, state says unreachable.
        r.node.dropped.lock().unwrap().insert("getbestblockhash".into());
        let e = r.syncer.step(false, false).await.unwrap_err();
        r.syncer.report(&e);
        assert!(e.downcast_ref::<FatalSync>().is_none());
        assert!(r.chain.is_ready());
        assert_eq!(r.core.shared.snapshot().state(), "node_unreachable");
        r.node.dropped.lock().unwrap().clear();

        // The node now follows a chain that shares nothing with the index.
        *r.node.chain.lock().unwrap() = extend([0; 32], 0, 6, 5);
        let e = r.syncer.step(false, false).await.unwrap_err();
        assert!(e.downcast_ref::<FatalSync>().is_some(), "{e:#}");
        r.syncer.report(&e);
        assert!(!r.chain.is_ready());
        assert_eq!(r.core.shared.snapshot().state(), "error");
    }

    fn secs(n: u64) -> Step {
        Step::Waiting(Duration::from_secs(n))
    }

    #[tokio::test]
    async fn a_hole_below_the_node_count_while_it_syncs_waits_without_an_error() {
        let r = rig(base(12));
        *r.node.ibd.lock().unwrap() = Some(true);
        r.node.missing_heights.lock().unwrap().insert(7);
        // Heights 0..=6 are indexed, the hole at 7 is not an error.
        assert_eq!(r.syncer.step(true, false).await.unwrap(), secs(5));
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 6);
        let status = status_for(&r);
        assert_eq!(status["state"], "syncing");
        assert_eq!(status["index"]["state"], "waiting_for_node");
        assert_eq!(status["error"], Value::Null);
        assert_eq!(status["node"]["syncing"], true);
        // The wait grows to its cap and stays there.
        for expected in [10, 20, 40, 60, 60] {
            assert_eq!(r.syncer.step(false, false).await.unwrap(), secs(expected));
            assert_eq!(status_for(&r)["error"], Value::Null);
        }
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 6);
        // The node fills the hole: indexing goes on and the wait is forgotten.
        r.node.missing_heights.lock().unwrap().clear();
        assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Worked);
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 11);
        assert_eq!(r.core.shared.snapshot().waiting_block, None);
        assert_eq!(status_for(&r)["error"], Value::Null);
        assert!(!r.chain.is_ready(), "the node is still syncing");
        assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Idle);
    }

    #[tokio::test]
    async fn the_mempool_is_refreshed_while_a_ready_service_waits_for_a_missing_block() {
        let r = synced(3).await;
        assert!(r.chain.is_ready());
        // The node's count is 4 but block 3 answers -5.
        let prev = block_hash(&r.node.chain.lock().unwrap()[2]);
        for raw in extend(prev, 3, 1, 0) {
            r.node.push(raw);
        }
        r.node.missing_heights.lock().unwrap().insert(3);
        r.chain.watch(&sh(S1));
        let (id, raw) = free_tx(1);
        r.node.mempool.lock().unwrap().push((id, raw));
        let mut events = r.chain.subscribe();
        assert_eq!(r.syncer.step(false, true).await.unwrap(), secs(5));
        assert_eq!(r.core.shared.snapshot().waiting_block, Some(3));
        assert_eq!(r.chain.mempool_entries(&sh(S1)).await.unwrap().len(), 1);
        assert!(changed_scripts(&mut events).contains(&sh(S1)));
        // A failing mempool call does not replace the waiting state.
        r.node.forced.lock().unwrap().insert("getrawmempool".into(), (-32603, "internal".into()));
        assert_eq!(r.syncer.step(false, true).await.unwrap(), secs(10));
        assert_eq!(r.core.shared.snapshot().waiting_block, Some(3));
    }

    #[tokio::test]
    async fn the_wait_for_a_missing_block_starts_again_once_a_block_is_indexed() {
        let r = rig(base(12));
        *r.node.ibd.lock().unwrap() = Some(true);
        r.node.missing_heights.lock().unwrap().insert(5);
        assert_eq!(r.syncer.step(true, false).await.unwrap(), secs(5));
        assert_eq!(r.syncer.step(false, false).await.unwrap(), secs(10));
        // Hole 5 is filled, a new one appears at 9: 5..=8 are indexed, so the wait resets.
        {
            let mut missing = r.node.missing_heights.lock().unwrap();
            missing.clear();
            missing.insert(9);
        }
        assert_eq!(r.syncer.step(false, false).await.unwrap(), secs(5));
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 8);
        assert_eq!(r.core.shared.snapshot().waiting_block, Some(9));
        assert_eq!(r.syncer.step(false, false).await.unwrap(), secs(10));
    }

    #[tokio::test]
    async fn a_hole_on_a_node_that_is_not_syncing_is_an_error_only_after_the_long_period() {
        let r = rig(base(8));
        *r.node.ibd.lock().unwrap() = Some(false);
        let tuning = SyncTuning {
            window_max: 2,
            missing_error_after: Duration::from_millis(200),
            ..SyncTuning::default()
        };
        let syncer = Syncer::new(r.core.clone(), Arc::new(AtomicBool::new(false)), tuning);
        syncer.step(true, false).await.unwrap();
        assert!(r.chain.is_ready());
        let prev = block_hash(&r.node.chain.lock().unwrap()[7]);
        for raw in extend(prev, 8, 4, 0) {
            r.node.push(raw);
        }
        r.node.missing_heights.lock().unwrap().insert(10);
        assert_eq!(syncer.step(false, false).await.unwrap(), secs(5));
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 9);
        let status = status_for(&r);
        assert_eq!(status["error"], Value::Null, "not yet: the period has not passed");
        assert_eq!(status["index"]["state"], "waiting_for_node");
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(syncer.step(false, false).await.unwrap(), secs(10));
        let status = status_for(&r);
        assert_eq!(status["state"], "error");
        assert_eq!(status["error"], "the node does not have block 10. If the node is pruned, wallet connections cannot work.");
        assert!(r.chain.is_ready(), "the error alone does not clear the ready latch");
        // Still retried; when the block arrives the error goes away.
        assert_eq!(syncer.step(false, false).await.unwrap(), secs(20));
        assert_eq!(status_for(&r)["state"], "error");
        // The node reports syncing again: the error goes, and the hole 2 blocks below the tip
        // does not turn the phase into a backfill.
        *r.node.ibd.lock().unwrap() = Some(true);
        assert_eq!(syncer.step(false, false).await.unwrap(), secs(40));
        assert_eq!(r.core.shared.snapshot().phase, Phase::Following);
        r.node.missing_heights.lock().unwrap().clear();
        assert_eq!(syncer.step(false, false).await.unwrap(), Step::Worked);
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 11);
        let status = status_for(&r);
        assert_eq!((status["state"].clone(), status["error"].clone()), (json!("ready"), Value::Null));
    }

    #[tokio::test]
    async fn other_node_errors_during_a_fetch_keep_their_handling() {
        let r = rig(base(6));
        r.node.forced.lock().unwrap().insert("getblock".into(), (-32603, "internal".into()));
        let e = r.syncer.step(true, false).await.unwrap_err();
        assert!(e.downcast_ref::<MissingBlock>().is_none());
        assert!(format!("{e:#}").contains("-32603"));
    }

    #[test]
    fn scrub_hides_hashes() {
        let id = "ab".repeat(32);
        assert_eq!(scrub(&format!("Block not found: {id} at 12")), "Block not found: <hash> at 12");
        assert_eq!(scrub("height 12abc"), "height 12abc");
    }
}
