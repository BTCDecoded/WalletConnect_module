//! Index building and following.
//!
//! Blocks are fetched by walking backwards inside a window: the hash of the window's top block
//! comes from one `getblockhash`, every other hash is the `prev_block_hash` of the block above
//! it. That costs one RPC token per block (a batch of `getblockhash` plus a batch of `getblock`
//! would cost two). Windows are indexed in ascending order while the next one is fetched.
//! The first block of a window must extend the stored header below it; if it does not, the
//! chain changed and the round starts again with a fork search.

use crate::block::{from_display_hex, header_hash, parse_block, prev_hash, to_display_hex};
use crate::chain::{ChainEvent, Core, Header};
use crate::mempool;
use crate::rpc::{MAX_BATCH, RpcError};
use crate::status::Phase;
use anyhow::{Context, Result, anyhow, bail};
use blvm_protocol::Hash;
use blvm_wallet_index::{
    header_at_with, header_tip_with, index_block_with, rollback_from_with,
};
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
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Step {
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
}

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
            }),
        }
    }

    /// Run until the task is dropped.
    pub async fn run(&self) {
        if let Ok(Some((height, _))) = header_tip_with(&*self.core.store) {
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
                Ok(Step::Idle) => {
                    first = false;
                    force_mempool = false;
                    self.tuning.poll
                }
                Err(e) => {
                    self.report(&e);
                    first = true;
                    match e.downcast_ref::<RpcError>() {
                        Some(RpcError::Unreachable(_) | RpcError::Auth) => self.tuning.poll,
                        _ => self.tuning.error_wait,
                    }
                }
            };
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = self.core.poke.notified() => { force_mempool = true; }
            }
        }
    }

    fn report(&self, e: &anyhow::Error) {
        let text = scrub(&format!("{e:#}"));
        let unreachable = matches!(
            e.downcast_ref::<RpcError>(),
            Some(RpcError::Unreachable(_) | RpcError::Auth)
        );
        tracing::warn!("sync: {text}");
        self.core.shared.update(|p| {
            p.error = Some(text);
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
        if !first {
            let best = self.node_hash("getbestblockhash", json!([])).await?;
            let local = header_tip_with(&*core.store)?;
            if let Some((height, header)) = local {
                if header_hash(&header) == best {
                    core.shared.update(|p| {
                        p.node_reachable = true;
                        p.error = None;
                        p.node_height = height;
                        p.target_height = height;
                        p.indexed_height = Some(height);
                        p.phase = Phase::Following;
                        p.ready_latched = true;
                    });
                    self.maybe_mempool(force_mempool).await?;
                    return Ok(Step::Idle);
                }
            }
        }
        self.sync_round().await?;
        Ok(Step::Worked)
    }

    async fn maybe_mempool(&self, force: bool) -> Result<()> {
        let due = {
            let timers = self.state.lock().unwrap_or_else(|p| p.into_inner());
            force || timers.last_mempool.is_none_or(|t| t.elapsed() >= self.tuning.mempool_every)
        };
        if !due {
            return Ok(());
        }
        let changed = mempool::refresh(&self.core).await?;
        self.state.lock().unwrap_or_else(|p| p.into_inner()).last_mempool = Some(Instant::now());
        if !changed.is_empty() {
            self.core.emit(ChainEvent::ScriptsChanged(changed));
        }
        Ok(())
    }

    async fn node_hash(&self, method: &str, params: Value) -> Result<Hash> {
        let value = self.core.rpc.call(method, params).await?;
        value
            .as_str()
            .and_then(from_display_hex)
            .ok_or_else(|| anyhow!("{method} returned no hash"))
    }

    async fn sync_round(&self) -> Result<()> {
        let core = &self.core;
        let height = core
            .rpc
            .call("getblockcount", json!([]))
            .await?
            .as_u64()
            .context("getblockcount returned no number")?;
        let tip_hash = self.node_hash("getblockhash", json!([height])).await?;
        let local = header_tip_with(&*core.store)?;
        core.shared.update(|p| {
            p.node_reachable = true;
            p.error = None;
            p.node_height = height;
            p.target_height = height;
            p.indexed_height = local.as_ref().map(|(h, _)| *h);
        });
        let start = match local {
            None => 0,
            Some((th, header)) => {
                let ours = header_hash(&header);
                let on_chain = if th == height {
                    ours == tip_hash
                } else if th < height {
                    self.node_hash("getblockhash", json!([th])).await? == ours
                } else {
                    false
                };
                if on_chain {
                    th + 1
                } else {
                    self.handle_reorg(th.min(height)).await?
                }
            }
        };
        if start > height {
            core.shared.update(|p| {
                p.phase = Phase::Following;
                p.ready_latched = true;
                p.indexed_height = Some(start - 1);
            });
            return Ok(());
        }
        let behind = height - start + 1;
        core.shared.update(|p| {
            p.phase = if behind > 3 { Phase::Backfill } else { Phase::Following };
        });
        self.state.lock().unwrap_or_else(|p| p.into_inner()).last_window = Instant::now();
        self.fetch_and_index(start, height, tip_hash).await
    }

    /// The stored tip is not on the node's chain. Find the highest common height, drop the rows
    /// above it, and return the height to continue from.
    async fn handle_reorg(&self, from: u64) -> Result<u64> {
        let core = &self.core;
        let mut top = from;
        let fork = loop {
            let low = top.saturating_sub(MAX_BATCH as u64 - 1);
            let heights: Vec<u64> = (low..=top).rev().collect();
            let calls: Vec<(&str, Value)> =
                heights.iter().map(|h| ("getblockhash", json!([h]))).collect();
            let answers = core.rpc.batch(&calls).await?;
            let mut found = None;
            for (h, answer) in heights.iter().zip(answers) {
                let Ok(Value::String(text)) = answer else { continue };
                let (Some(node), Some(stored)) =
                    (from_display_hex(&text), header_at_with(&*core.store, *h)?)
                else {
                    continue;
                };
                if header_hash(&stored) == node {
                    found = Some(*h);
                    break;
                }
            }
            if let Some(h) = found {
                break h;
            }
            if low == 0 {
                bail!("the index does not match the node chain: rebuild the index");
            }
            if from - low >= self.tuning.max_reorg {
                bail!("reorganization deeper than {} blocks: rebuild the index", self.tuning.max_reorg);
            }
            top = low - 1;
        };
        let (removed, mut changed) = rollback_from_with(&*core.store, fork + 1)?;
        changed.extend(mempool::reset(core)?);
        core.forget_blocks();
        tracing::info!("reorg: rolled back to height {fork} ({removed} rows)");
        core.shared.update(|p| p.indexed_height = Some(fork));
        if let Some(header) = header_at_with(&*core.store, fork)? {
            if let Ok(header) = Header::try_from(header) {
                core.emit(ChainEvent::NewTip { height: fork, header });
            }
        }
        if !changed.is_empty() {
            changed.sort_unstable();
            changed.dedup();
            core.emit(ChainEvent::ScriptsChanged(changed));
        }
        Ok(fork + 1)
    }

    async fn fetch_and_index(&self, start: u64, end: u64, end_hash: Hash) -> Result<()> {
        let core = &self.core;
        let (tx, mut rx) = mpsc::channel::<Result<Window>>(1);
        let fetcher = tokio::spawn(fetch_windows(
            core.clone(),
            start,
            end,
            end_hash,
            self.tuning.clone(),
            tx,
        ));
        let outcome = async {
            while let Some(window) = rx.recv().await {
                let window = window?;
                if self.stop.load(Ordering::Relaxed) {
                    return Ok(());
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
                let store = core.store.clone();
                let stop = self.stop.clone();
                let outcome = tokio::task::spawn_blocking(move || {
                    index_window(&store, window, track, flush, &stop)
                })
                .await??;
                match outcome {
                    WindowOutcome::Stopped => return Ok(()),
                    WindowOutcome::Reorg => {
                        tracing::info!("chain changed while syncing; checking for a fork");
                        return Ok(());
                    }
                    WindowOutcome::Done { count, last_height, last_header, changed, txids } => {
                        self.after_window(count, last_height, last_header, changed, txids);
                    }
                }
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        fetcher.abort();
        outcome
    }

    fn after_window(
        &self,
        count: usize,
        last_height: u64,
        last_header: Header,
        changed: Vec<Hash>,
        txids: Vec<Hash>,
    ) {
        let core = &self.core;
        if !txids.is_empty() {
            core.mempool.write().unwrap_or_else(|p| p.into_inner()).on_block(&txids);
        }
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
                    p.ready_latched = true;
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
    tuning: SyncTuning,
    tx: mpsc::Sender<Result<Window>>,
) {
    if let Err(e) = fetch_loop(&core, start, end, end_hash, &tuning, &tx).await {
        let _ = tx.send(Err(e)).await;
    }
}

async fn fetch_loop(
    core: &Core,
    start: u64,
    end: u64,
    end_hash: Hash,
    tuning: &SyncTuning,
    tx: &mpsc::Sender<Result<Window>>,
) -> Result<()> {
    let mut a = start;
    let mut average = 0usize;
    while a <= end {
        let count = if average == 0 {
            16
        } else {
            (tuning.window_bytes / average).clamp(1, tuning.window_max)
        } as u64;
        let count = count.min(tuning.window_max as u64);
        let b = end.min(a + count - 1);
        let mut hash = if b == end {
            end_hash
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
            let answer = core.rpc.call(method, params).await?;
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
    }
    Ok(())
}

/// Index one window on a blocking thread.
fn index_window(
    store: &crate::store::SledStore,
    window: Window,
    track_txids: bool,
    flush: bool,
    stop: &AtomicBool,
) -> Result<WindowOutcome> {
    if window.start > 0 {
        let below = header_at_with(store, window.start - 1)?;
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
        let (_, scripts) = index_block_with(store, &parsed.block, window.start + i as u64)?;
        changed.extend(scripts);
        if track_txids {
            txids.extend(parsed.txids);
        }
        last_header.copy_from_slice(&raw[..80]);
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
        assert_eq!(r.chain.balance(&sh(S0)).unwrap(), (250, 0), "genesis has no body, so no coinbase");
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
        assert_eq!(r.chain.balance(&sh(S0)).unwrap().0, 350);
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
            index_block_with(&*r.core.store, &parsed.block, h as u64).unwrap();
        }
        r.syncer.step(true, false).await.unwrap();
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 5);
        assert_eq!(r.chain.balance(&sh(S0)).unwrap().0, 250);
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
        assert_eq!(r.chain.balance(&sh(S3)).unwrap().0, 7);
        let mut events = r.chain.subscribe();

        let fork_base = block_hash(&r.node.chain.lock().unwrap()[3]);
        r.node.reorg(4, extend(fork_base, 4, 4, 9));
        assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Worked);
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 7);
        let node_tip = r.node.chain.lock().unwrap()[7][..80].to_vec();
        assert_eq!(r.chain.tip().unwrap().unwrap().1.to_vec(), node_tip);
        assert_eq!(r.chain.balance(&sh(S3)).unwrap(), (0, 0));
        assert_eq!(r.chain.balance(&sh(S0)).unwrap().0, 7 * 50);
        assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Idle);
        let mut saw_tip = false;
        while let Ok(event) = events.try_recv() {
            if let ChainEvent::NewTip { height, .. } = event {
                saw_tip |= height == 7;
            }
        }
        assert!(saw_tip);
    }

    #[tokio::test]
    async fn node_that_loses_blocks_rolls_the_index_back() {
        let r = rig(base(6));
        r.syncer.step(true, false).await.unwrap();
        r.node.chain.lock().unwrap().truncate(4);
        r.syncer.step(false, false).await.unwrap();
        assert_eq!(r.chain.tip().unwrap().unwrap().0, 3);
        assert_eq!(r.chain.balance(&sh(S0)).unwrap().0, 150);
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
        let mut events = r.chain.subscribe();
        r.syncer.step(false, true).await.unwrap();

        let e1 = r.chain.mempool_entries(&sh(S1)).unwrap();
        assert_eq!(e1.len(), 2, "creating tx and the child that spends it");
        let by_id = |id: Hash| e1.iter().find(|e| e.txid == id).cloned().unwrap();
        assert_eq!((by_id(txid(&t1)).fee, by_id(txid(&t1)).has_unconfirmed_inputs), (1, false));
        assert_eq!((by_id(txid(&t2)).fee, by_id(txid(&t2)).has_unconfirmed_inputs), (1, true));
        assert_eq!(r.chain.balance(&sh(S0)).unwrap(), (100, -50));
        assert_eq!(r.chain.unspent(&sh(S0)).unwrap().len(), 1);
        assert_eq!(r.chain.balance(&sh(S1)).unwrap(), (0, 0));
        assert_eq!(r.chain.balance(&sh(S2)).unwrap(), (0, 19));
        let s3 = r.chain.unspent(&sh(S3)).unwrap();
        assert_eq!((s3.len(), s3[0].value, s3[0].height), (1, 29, 0));
        assert_eq!(
            r.chain.tx_state(&txid(&t2)).unwrap(),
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
        assert!(r.chain.mempool_entries(&sh(S3)).unwrap().is_empty());
        assert_eq!(r.chain.balance(&sh(S1)).unwrap(), (0, 30));

        // A block confirms T1 and T2.
        let prev = block_hash(&r.node.chain.lock().unwrap()[2]);
        r.node.push(mk_block(prev, 77, vec![tx(77, &[], &[(50, S0)]), t1.clone(), t2.clone()]));
        r.node.mempool.lock().unwrap().clear();
        assert_eq!(r.syncer.step(false, false).await.unwrap(), Step::Worked);
        assert!(r.chain.mempool_entries(&sh(S1)).unwrap().is_empty());
        assert_eq!(r.chain.tx_height(&txid(&t1)).unwrap(), Some(3));
        assert_eq!(r.chain.balance(&sh(S3)).unwrap(), (29, 0));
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

    #[test]
    fn scrub_hides_hashes() {
        let id = "ab".repeat(32);
        assert_eq!(scrub(&format!("Block not found: {id} at 12")), "Block not found: <hash> at 12");
        assert_eq!(scrub("height 12abc"), "height 12abc");
    }
}
