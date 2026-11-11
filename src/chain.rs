//! Read API of the gateway, used by the Electrum part.
//!
//! Hash conventions: a script hash is `sha256(scriptPubKey)` byte-reversed, so the hex string an
//! Electrum client sends and receives is simply `hex::encode(hash)`. A transaction id is in
//! internal digest order; the Electrum/RPC form is the reversed bytes (`block::to_display_hex`).
//!
//! The confirmed index only says "something for this prefix happened at this height" (see
//! `store.rs`). A question about a script is answered by reading those heights' blocks from the
//! node (through a bytes-capped cache of raw blocks) and checking them: the full script hash of
//! each output, the exact spent outpoint of each input. That makes stale rows of abandoned
//! blocks and prefix collisions harmless false candidates.
//!
//! Resolved states are cached only for script hashes a session has subscribed to (`watch.rs`);
//! any other question is computed fresh, and repeats are cheap because of the block cache.
//! Unconfirmed transactions live in memory only (`mempool.rs`). No lock is held across a request.

use crate::block::{
    ParsedBlock, from_display_hex, header_hash, parse_block, parse_transaction, script_hash,
    scan_tx, to_display_hex,
};
use crate::electrum::MAX_HISTORY;
use crate::mempool::MempoolState;
use crate::rpc::{RpcClient, RpcError};
use crate::status::Shared;
use crate::store::SledStore;
use crate::watch::Watch;
use anyhow::{Context, Result, anyhow};
use blvm_protocol::Hash;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ops::Range;
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::{Notify, Semaphore, broadcast};

/// An 80-byte block header.
pub type Header = [u8; 80];

/// A script paid at more heights than this (or than the history limit, if lower) is refused as
/// "history too large" before any block is fetched.
pub const CANDIDATE_CAP: usize = 5000;
/// Blocks looked at for one transaction id prefix (a prefix shared by many ids is not real).
const LOCATE_CAP: usize = 32;
/// Default size of the raw block cache.
pub const DEFAULT_BLOCK_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// A script has more history than the server answers for.
#[derive(Debug)]
pub struct HistoryTooLarge;

impl std::fmt::Display for HistoryTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("history too large")
    }
}

impl std::error::Error for HistoryTooLarge {}

#[derive(Debug, Clone)]
pub enum ChainEvent {
    /// The indexed tip changed (a block was added; after a reorg, the new tip).
    NewTip { height: u64, header: Header },
    /// Watched script hashes whose history changed (confirmed or unconfirmed).
    ScriptsChanged(Vec<Hash>),
}

/// One confirmed transaction touching a script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryTx {
    pub txid: Hash,
    pub height: u64,
}

/// One unconfirmed transaction touching a script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MempoolEntry {
    pub txid: Hash,
    pub fee: u64,
    /// Spends an output of another unconfirmed transaction (Electrum height -1 instead of 0).
    pub has_unconfirmed_inputs: bool,
}

/// An output a wallet can spend. `height` is 0 for an unconfirmed output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Utxo {
    pub txid: Hash,
    pub vout: u32,
    pub value: i64,
    pub height: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxState {
    Confirmed(u64),
    Mempool { has_unconfirmed_inputs: bool },
}

/// A block fetched on demand: the raw bytes, where each transaction sits, the transaction ids.
pub struct CachedBlock {
    pub raw: Vec<u8>,
    pub ranges: Vec<Range<usize>>,
    pub txids: Vec<Hash>,
}

impl CachedBlock {
    fn weight(&self) -> usize {
        self.raw.len() + self.ranges.len() * 16 + self.txids.len() * 32
    }

    fn tx(&self, position: usize) -> Option<&[u8]> {
        self.ranges.get(position).map(|r| &self.raw[r.clone()])
    }
}

/// Raw blocks by hash, least recently used out first, capped by bytes.
pub struct BlockCache {
    entries: VecDeque<(Hash, Arc<CachedBlock>)>,
    bytes: usize,
    cap: usize,
}

impl BlockCache {
    pub fn new(cap: usize) -> BlockCache {
        BlockCache { entries: VecDeque::new(), bytes: 0, cap }
    }

    fn get(&mut self, hash: &Hash) -> Option<Arc<CachedBlock>> {
        let at = self.entries.iter().position(|(h, _)| h == hash)?;
        let entry = self.entries.remove(at)?;
        let block = entry.1.clone();
        self.entries.push_front(entry);
        Some(block)
    }

    fn put(&mut self, hash: Hash, block: Arc<CachedBlock>) {
        if let Some(at) = self.entries.iter().position(|(h, _)| *h == hash) {
            if let Some((_, old)) = self.entries.remove(at) {
                self.bytes = self.bytes.saturating_sub(old.weight());
            }
        }
        self.bytes += block.weight();
        self.entries.push_front((hash, block));
        // The newest block always stays, even when it alone is above the cap.
        while self.bytes > self.cap && self.entries.len() > 1 {
            if let Some((_, old)) = self.entries.pop_back() {
                self.bytes = self.bytes.saturating_sub(old.weight());
            }
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Where one spent output was spent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendAt {
    pub txid: Hash,
    pub height: u64,
    pub position: u32,
}

/// One confirmed output paying a script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Funding {
    pub txid: Hash,
    pub height: u64,
    pub position: u32,
    pub vout: u32,
    pub value: i64,
    pub spent: Option<SpendAt>,
}

/// What the confirmed chain says about one script hash.
#[derive(Debug, Default)]
pub struct ScriptState {
    /// Every confirmed output of the script, ordered by height, position, output index.
    pub funding: Vec<Funding>,
    /// Distinct confirmed transactions that pay or spend it, by height then position.
    pub history: Vec<HistoryTx>,
}

impl ScriptState {
    pub fn unspent(&self) -> impl Iterator<Item = &Funding> {
        self.funding.iter().filter(|f| f.spent.is_none())
    }

    pub fn unspent_outpoints(&self) -> Vec<(Hash, u32)> {
        self.unspent().map(|f| (f.txid, f.vout)).collect()
    }

    pub fn confirmed_balance(&self) -> i64 {
        self.unspent().map(|f| f.value).sum()
    }

    #[cfg(test)]
    pub fn with_unspent(outpoints: Vec<(Hash, u32)>) -> ScriptState {
        ScriptState {
            funding: outpoints
                .into_iter()
                .map(|(txid, vout)| Funding { txid, height: 1, position: 0, vout, value: 1, spent: None })
                .collect(),
            history: Vec::new(),
        }
    }
}

/// A confirmed transaction found through the `T` rows.
pub struct Located {
    pub height: u64,
    pub position: usize,
    pub block: Arc<CachedBlock>,
}

/// Everything the sync loop, the mempool tracker and the read API share.
pub struct Core {
    pub store: Arc<SledStore>,
    pub rpc: Arc<RpcClient>,
    pub shared: Arc<Shared>,
    pub events: broadcast::Sender<ChainEvent>,
    pub mempool: RwLock<MempoolState>,
    pub watch: Watch,
    blocks: Mutex<BlockCache>,
    /// One wallet-triggered block fetch at a time (a session handles one request at a time, so
    /// this is also at most one per session), so wallets cannot crowd the sync loop out of the
    /// shared RPC pacer. Waiting callers queue here and find the block cached when their turn
    /// comes. The sync loop does not use it and keeps priority.
    block_fetch: Semaphore,
    /// Wakes the sync loop early (after a broadcast).
    pub poke: Notify,
}

impl Core {
    pub fn new(store: Arc<SledStore>, rpc: Arc<RpcClient>, shared: Arc<Shared>) -> Arc<Core> {
        Self::with_block_cache(store, rpc, shared, DEFAULT_BLOCK_CACHE_BYTES)
    }

    pub fn with_block_cache(
        store: Arc<SledStore>,
        rpc: Arc<RpcClient>,
        shared: Arc<Shared>,
        block_cache_bytes: usize,
    ) -> Arc<Core> {
        let (events, _) = broadcast::channel(1024);
        Arc::new(Core {
            store,
            rpc,
            shared,
            events,
            mempool: RwLock::new(MempoolState::default()),
            watch: Watch::default(),
            blocks: Mutex::new(BlockCache::new(block_cache_bytes)),
            block_fetch: Semaphore::new(1),
            poke: Notify::new(),
        })
    }

    pub fn emit(&self, event: ChainEvent) {
        // No receiver is fine.
        let _ = self.events.send(event);
    }

    /// Drop cached blocks (after a reorg).
    pub fn forget_blocks(&self) {
        let mut blocks = self.blocks.lock().unwrap_or_else(|p| p.into_inner());
        *blocks = BlockCache::new(blocks.cap);
    }

    #[cfg(test)]
    pub fn cached_blocks(&self) -> usize {
        self.blocks.lock().unwrap().len()
    }

    fn cached_block(&self, hash: &Hash) -> Option<Arc<CachedBlock>> {
        self.blocks.lock().unwrap_or_else(|p| p.into_inner()).get(hash)
    }

    /// The block with this hash, from the cache or the node. `None` when the node says it has
    /// no such block; any other node problem is an error.
    pub async fn fetch_block(&self, hash: &Hash) -> Result<Option<Arc<CachedBlock>>> {
        if let Some(block) = self.cached_block(hash) {
            return Ok(Some(block));
        }
        let _turn = self.block_fetch.acquire().await.context("block fetch queue closed")?;
        // Someone ahead of us in the queue may have fetched it.
        if let Some(block) = self.cached_block(hash) {
            return Ok(Some(block));
        }
        let answer = match self.rpc.call("getblock", json!([to_display_hex(hash), 0])).await {
            Ok(v) => v,
            // Only "no such block" means the block is not there; anything else is a node problem.
            Err(RpcError::Node(e)) if is_not_found(&e) => return Ok(None),
            Err(RpcError::Node(_)) => anyhow::bail!("node error"),
            Err(e) => return Err(e.into()),
        };
        let text = answer.as_str().context("getblock returned no hex")?.to_string();
        // Hex decoding and parsing a block is real work: keep it off the async threads.
        let block = tokio::task::spawn_blocking(move || -> Result<CachedBlock> {
            let raw = hex::decode(text)?;
            let ParsedBlock { ranges, txids, .. } = parse_block(&raw)?;
            Ok(CachedBlock { raw, ranges, txids })
        })
        .await
        .context("block parser stopped")??;
        let block = Arc::new(block);
        self.blocks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .put(*hash, block.clone());
        Ok(Some(block))
    }

    /// The block on the indexed chain at `height`. `None` when the index has no header there
    /// or the node has no such block.
    pub async fn block_at(&self, height: u64) -> Result<Option<Arc<CachedBlock>>> {
        let Some(header) = self.store.header(height)? else {
            return Ok(None);
        };
        self.fetch_block(&header_hash(&header)).await
    }

    /// Like [`Core::block_at`], for a candidate height of a resolution: no header is "above
    /// the tip" (`None`), but a block the node does not have is an error, not a silent gap.
    async fn candidate_block(&self, height: u32) -> Result<Option<Arc<CachedBlock>>> {
        let Some(header) = self.store.header(u64::from(height))? else {
            return Ok(None);
        };
        match self.fetch_block(&header_hash(&header)).await? {
            Some(block) => Ok(Some(block)),
            None => Err(anyhow!("the node does not have a block the index knows")),
        }
    }

    /// Find a confirmed transaction: the `T` rows give candidate heights, the blocks that are on
    /// the chain at those heights say which one really holds it.
    pub async fn locate(&self, txid: &Hash) -> Result<Option<Located>> {
        let store = self.store.clone();
        let wanted = *txid;
        let heights = tokio::task::spawn_blocking(move || store.tx_heights(&wanted, LOCATE_CAP))
            .await
            .context("index reader stopped")??;
        for height in heights {
            let Some(block) = self.block_at(u64::from(height)).await? else {
                continue;
            };
            if let Some(position) = block.txids.iter().position(|t| t == txid) {
                return Ok(Some(Located { height: u64::from(height), position, block }));
            }
        }
        Ok(None)
    }

    /// Value of one confirmed output (for the fee of a mempool transaction).
    pub async fn output_value(&self, txid: &Hash, vout: u32) -> Result<Option<i64>> {
        let Some(found) = self.locate(txid).await? else {
            return Ok(None);
        };
        let tx = found.block.tx(found.position).context("transaction range")?;
        let io = scan_tx(tx)?;
        Ok(io.outputs.get(vout as usize).map(|(value, _)| *value))
    }

    /// Work out what the confirmed chain says about one script (see the module comment).
    async fn resolve_script(&self, script: &Hash, max_entries: usize) -> Result<ScriptState> {
        let cap = max_entries.min(CANDIDATE_CAP);
        let store = self.store.clone();
        let wanted = *script;
        let heights = tokio::task::spawn_blocking(move || store.script_heights(&wanted, cap + 1))
            .await
            .context("index reader stopped")??;
        if heights.len() > cap {
            return Err(HistoryTooLarge.into());
        }

        // Outputs that pay the script.
        let mut funding: Vec<Funding> = Vec::new();
        for height in heights {
            let Some(block) = self.candidate_block(height).await? else {
                continue;
            };
            let wanted = *script;
            let found = tokio::task::spawn_blocking(move || scan_outputs(&block, u64::from(height), &wanted))
                .await
                .context("block scanner stopped")??;
            funding.extend(found);
        }
        funding.sort_by_key(|f| (f.height, f.position, f.vout));

        // Where each of them was spent: candidate heights from the `S` rows, checked in the blocks.
        let store = self.store.clone();
        let outpoints: Vec<(Hash, u32, u64)> = funding.iter().map(|f| (f.txid, f.vout, f.height)).collect();
        let candidates = tokio::task::spawn_blocking(move || -> Result<BTreeMap<u32, HashSet<(Hash, u32)>>> {
            let mut by_height: BTreeMap<u32, HashSet<(Hash, u32)>> = BTreeMap::new();
            for (txid, vout, funded_at) in outpoints {
                for height in store.spend_heights(&txid, vout)? {
                    if u64::from(height) >= funded_at {
                        by_height.entry(height).or_default().insert((txid, vout));
                    }
                }
            }
            Ok(by_height)
        })
        .await
        .context("index reader stopped")??;
        let position: HashMap<(Hash, u32), usize> =
            funding.iter().enumerate().map(|(i, f)| ((f.txid, f.vout), i)).collect();
        for (height, wanted) in candidates {
            let Some(block) = self.candidate_block(height).await? else {
                continue;
            };
            let spends = tokio::task::spawn_blocking(move || scan_spends(&block, u64::from(height), &wanted))
                .await
                .context("block scanner stopped")??;
            for (outpoint, spend) in spends {
                if let Some(at) = position.get(&outpoint) {
                    funding[*at].spent.get_or_insert(spend);
                }
            }
        }

        // History: distinct transactions by height, then position in the block.
        let mut touched: Vec<(u64, u32, Hash)> = Vec::with_capacity(funding.len());
        for f in &funding {
            touched.push((f.height, f.position, f.txid));
            if let Some(spend) = &f.spent {
                touched.push((spend.height, spend.position, spend.txid));
            }
        }
        touched.sort();
        let mut seen = HashSet::new();
        let history: Vec<HistoryTx> = touched
            .into_iter()
            .filter(|(_, _, txid)| seen.insert(*txid))
            .map(|(height, _, txid)| HistoryTx { txid, height })
            .collect();
        if history.len() > max_entries {
            return Err(HistoryTooLarge.into());
        }
        Ok(ScriptState { funding, history })
    }
}

/// The outputs of `block` (at `height`) that pay `script`.
fn scan_outputs(block: &CachedBlock, height: u64, script: &Hash) -> Result<Vec<Funding>> {
    let mut out = Vec::new();
    for (position, range) in block.ranges.iter().enumerate() {
        let tx = &block.raw[range.clone()];
        let io = scan_tx(tx)?;
        for (vout, (value, at)) in io.outputs.iter().enumerate() {
            if script_hash(&tx[at.clone()]) == *script {
                out.push(Funding {
                    txid: block.txids[position],
                    height,
                    position: position as u32,
                    vout: vout as u32,
                    value: *value,
                    spent: None,
                });
            }
        }
    }
    Ok(out)
}

/// Inputs of `block` (at `height`) that spend one of the `wanted` outpoints.
fn scan_spends(
    block: &CachedBlock,
    height: u64,
    wanted: &HashSet<(Hash, u32)>,
) -> Result<Vec<((Hash, u32), SpendAt)>> {
    let mut out = Vec::new();
    for (position, range) in block.ranges.iter().enumerate() {
        let io = scan_tx(&block.raw[range.clone()])?;
        for outpoint in io.inputs {
            if wanted.contains(&outpoint) {
                out.push((
                    outpoint,
                    SpendAt { txid: block.txids[position], height, position: position as u32 },
                ));
            }
        }
    }
    Ok(out)
}

/// Cloneable handle to the index and the node.
#[derive(Clone)]
pub struct Chain {
    core: Arc<Core>,
    max_history: usize,
}

/// A script's resolved confirmed state and its unconfirmed transactions.
pub struct ScriptView {
    pub state: Arc<ScriptState>,
    pub mempool: Vec<MempoolEntry>,
}

impl Chain {
    pub fn new(core: Arc<Core>) -> Chain {
        Chain { core, max_history: MAX_HISTORY }
    }

    /// The most history entries one script may have before it is refused.
    pub fn with_max_history(mut self, max_history: usize) -> Chain {
        self.max_history = max_history;
        self
    }

    /// True once the index has reached the node's tip in this run. Wallets are accepted only
    /// after this; it stays true while a block or two behind.
    pub fn is_ready(&self) -> bool {
        self.core.shared.update(|p| p.ready_latched)
    }

    /// Indexed tip height and its 80-byte header; `None` for an empty index.
    pub fn tip(&self) -> Result<Option<(u64, Header)>> {
        self.core.store.tip()
    }

    pub fn header(&self, height: u64) -> Result<Option<Header>> {
        self.core.store.header(height)
    }

    /// Up to `count` consecutive headers from `start`, stopping at the indexed tip.
    pub fn headers(&self, start: u64, count: u32) -> Result<Vec<Header>> {
        let mut out = Vec::new();
        for height in start..start.saturating_add(count as u64) {
            match self.header(height)? {
                Some(header) => out.push(header),
                None => break,
            }
        }
        Ok(out)
    }

    /// Start keeping the state of a script (a session subscribed to it). Pair with `unwatch`.
    pub fn watch(&self, script: &Hash) {
        self.core.watch.watch(script);
        // Outputs of tracked mempool transactions that already pay it, so a later spend is seen.
        let outputs: Vec<(Hash, u32)> = {
            let state = self.core.mempool.read().unwrap_or_else(|p| p.into_inner());
            let mut found = Vec::new();
            for txid in state.by_script.get(script).into_iter().flatten() {
                if let Some(tracked) = state.txs.get(txid) {
                    for (index, (_, owner)) in tracked.outs.iter().enumerate() {
                        if owner == script {
                            found.push((*txid, index as u32));
                        }
                    }
                }
            }
            found
        };
        for outpoint in outputs {
            self.core.watch.add_mempool_output(script, outpoint);
        }
    }

    pub fn unwatch(&self, script: &Hash) {
        self.core.watch.unwatch(script);
    }

    /// The confirmed state of a script: cached when watched, otherwise computed now.
    async fn state(&self, script: &Hash) -> Result<Arc<ScriptState>> {
        if let Some(state) = self.core.watch.cached(script) {
            if state.history.len() > self.max_history {
                return Err(HistoryTooLarge.into());
            }
            return Ok(state);
        }
        let generation = self.core.watch.generation();
        let state = Arc::new(self.core.resolve_script(script, self.max_history).await?);
        self.core.watch.record(script, generation, state.clone());
        Ok(state)
    }

    /// Confirmed history, ordered by height then position in the block.
    pub async fn confirmed_history(&self, script: &Hash) -> Result<Vec<HistoryTx>> {
        Ok(self.state(script).await?.history.clone())
    }

    /// Unconfirmed transactions that pay the script or spend one of its outputs. Fees are worked
    /// out here (and remembered) only when `with_fees` is set.
    pub async fn view(&self, script: &Hash, with_fees: bool) -> Result<ScriptView> {
        let state = self.state(script).await?;
        let listing = self.mempool_listing(script, &state);
        let mut mempool = Vec::with_capacity(listing.len());
        for (txid, fee, has_unconfirmed_inputs) in listing {
            let fee = match fee {
                Some(fee) => fee,
                None if with_fees => crate::mempool::fee_of(&self.core, &txid).await,
                None => 0,
            };
            mempool.push(MempoolEntry { txid, fee, has_unconfirmed_inputs });
        }
        Ok(ScriptView { state, mempool })
    }

    pub async fn mempool_entries(&self, script: &Hash) -> Result<Vec<MempoolEntry>> {
        Ok(self.view(script, true).await?.mempool)
    }

    /// Tracked transactions that pay the script or spend one of its outputs (confirmed ones
    /// from `state`, or outputs of other tracked transactions): `(txid, known fee, height -1)`.
    fn mempool_listing(&self, script: &Hash, state: &ScriptState) -> Vec<(Hash, Option<u64>, bool)> {
        let pool = self.core.mempool.read().unwrap_or_else(|p| p.into_inner());
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut add = |txid: &Hash| {
            if let Some(tracked) = pool.txs.get(txid) {
                if seen.insert(*txid) {
                    out.push((*txid, tracked.fee, pool.has_unconfirmed_inputs(txid)));
                }
            }
        };
        let paying: &[Hash] = pool.by_script.get(script).map_or(&[], |v| v.as_slice());
        for txid in paying {
            add(txid);
        }
        for funding in state.unspent() {
            if let Some(spender) = pool.spent.get(&(funding.txid, funding.vout)) {
                add(spender);
            }
        }
        for txid in paying {
            let Some(tracked) = pool.txs.get(txid) else { continue };
            for (index, (_, owner)) in tracked.outs.iter().enumerate() {
                if owner == script {
                    if let Some(spender) = pool.spent.get(&(*txid, index as u32)) {
                        add(spender);
                    }
                }
            }
        }
        out
    }

    /// Spendable outputs: confirmed minus those spent in the mempool, plus mempool outputs.
    pub async fn unspent(&self, script: &Hash) -> Result<Vec<Utxo>> {
        Ok(self.unspent_parts(script).await?.0)
    }

    /// `(confirmed, unconfirmed)` balance in satoshis. The unconfirmed part is the change the
    /// mempool makes (it can be negative).
    pub async fn balance(&self, script: &Hash) -> Result<(i64, i64)> {
        let (_, confirmed, from_mempool, spent_value) = self.unspent_parts(script).await?;
        Ok((confirmed, from_mempool - spent_value))
    }

    /// The unspent list, the confirmed balance, the value of unspent mempool outputs in the
    /// list, and the value of confirmed outputs the mempool spends.
    async fn unspent_parts(&self, script: &Hash) -> Result<(Vec<Utxo>, i64, i64, i64)> {
        let state = self.state(script).await?;
        let pool = self.core.mempool.read().unwrap_or_else(|p| p.into_inner());
        let mut out = Vec::new();
        let mut spent_value = 0;
        let mut from_mempool = 0;
        for f in state.unspent() {
            if pool.spent.contains_key(&(f.txid, f.vout)) {
                spent_value += f.value;
            } else {
                out.push(Utxo { txid: f.txid, vout: f.vout, value: f.value, height: f.height });
            }
        }
        if let Some(paying) = pool.by_script.get(script) {
            // A block can land between the state read and the mempool read: an output that is
            // already confirmed is not counted twice.
            let confirmed: HashSet<&Hash> = state.history.iter().map(|h| &h.txid).collect();
            let mut mempool_outputs = Vec::new();
            for txid in paying.iter().filter(|t| !confirmed.contains(t)) {
                let Some(tracked) = pool.txs.get(txid) else { continue };
                for (index, (value, owner)) in tracked.outs.iter().enumerate() {
                    if owner == script && !pool.spent.contains_key(&(*txid, index as u32)) {
                        from_mempool += value;
                        mempool_outputs.push(Utxo { txid: *txid, vout: index as u32, value: *value, height: 0 });
                    }
                }
            }
            mempool_outputs.sort_by_key(|u| (u.txid, u.vout));
            out.extend(mempool_outputs);
        }
        Ok((out, state.confirmed_balance(), from_mempool, spent_value))
    }

    pub async fn tx_state(&self, txid: &Hash) -> Result<Option<TxState>> {
        {
            let state = self.core.mempool.read().unwrap_or_else(|p| p.into_inner());
            if state.txs.contains_key(txid) {
                return Ok(Some(TxState::Mempool { has_unconfirmed_inputs: state.has_unconfirmed_inputs(txid) }));
            }
        }
        Ok(self.core.locate(txid).await?.map(|l| TxState::Confirmed(l.height)))
    }

    /// Height of a confirmed transaction (`tx_state` tells mempool apart).
    pub async fn tx_height(&self, txid: &Hash) -> Result<Option<u64>> {
        Ok(self.core.locate(txid).await?.map(|l| l.height))
    }

    /// Raw transaction bytes: from the mempool, else cut out of its block (the node has no
    /// transaction index, so this fetches the block; recent blocks are cached).
    pub async fn raw_transaction(&self, txid: &Hash) -> Result<Option<Vec<u8>>> {
        {
            let state = self.core.mempool.read().unwrap_or_else(|p| p.into_inner());
            if let Some(tracked) = state.txs.get(txid) {
                return Ok(Some(tracked.raw.clone()));
            }
        }
        let Some(found) = self.core.locate(txid).await? else {
            return Ok(None);
        };
        Ok(found.block.tx(found.position).map(<[u8]>::to_vec))
    }

    /// Transaction ids of the block at `height`, in block order (for merkle proofs).
    pub async fn block_txids(&self, height: u64) -> Result<Option<Vec<Hash>>> {
        Ok(self.core.block_at(height).await?.map(|b| b.txids.clone()))
    }

    /// Submit a raw transaction (hex). `Ok` is the transaction id in display form; `Err` carries
    /// the node's own error text. The call is sent once and never repeated automatically: on a
    /// timeout or a reset the wallet gets the error and decides. A node that already has the
    /// transaction ("already in mempool", "already known") counts as success.
    pub async fn broadcast(&self, raw_hex: &str) -> std::result::Result<String, String> {
        match self.core.rpc.call_once("sendrawtransaction", json!([raw_hex])).await {
            Ok(Value::String(txid)) => {
                self.after_accept(&txid).await;
                Ok(txid)
            }
            Ok(_) => Err("node returned no transaction id".into()),
            Err(RpcError::Node(e)) if is_already_known(&e) => {
                match hex::decode(raw_hex).ok().and_then(|raw| parse_transaction(&raw).ok()) {
                    Some((_, id)) => {
                        let txid = to_display_hex(&id);
                        self.after_accept(&txid).await;
                        Ok(txid)
                    }
                    None => Err(e.message),
                }
            }
            Err(RpcError::Node(e)) => Err(e.message),
            Err(RpcError::Unreachable(_)) => {
                Err("no answer from the node; the transaction may or may not have been sent".into())
            }
            Err(e) => Err(e.to_string()),
        }
    }

    /// The node took a transaction: track it now instead of at the next mempool cycle.
    async fn after_accept(&self, txid: &str) {
        self.core.poke.notify_one();
        let Some(id) = from_display_hex(txid) else {
            return;
        };
        match crate::mempool::fetch_now(&self.core, &id).await {
            Ok(changed) if !changed.is_empty() => self.core.emit(ChainEvent::ScriptsChanged(changed)),
            Ok(_) => {}
            Err(e) => tracing::debug!("fetching a broadcast transaction: {e}"),
        }
    }

    /// Estimated fee rate in BTC per kB for confirmation within `blocks`; `None` when the node
    /// has no estimate.
    pub async fn estimate_fee(&self, blocks: u32) -> Result<Option<f64>> {
        match self.core.rpc.call("estimatesmartfee", json!([blocks])).await {
            Ok(v) => Ok(v.get("feerate").and_then(Value::as_f64)),
            Err(RpcError::Node(_)) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ChainEvent> {
        self.core.events.subscribe()
    }

    /// Follows [`Chain::is_ready`]; the listener opens and closes with it.
    pub fn ready_watch(&self) -> tokio::sync::watch::Receiver<bool> {
        self.core.shared.ready_watch()
    }
}

fn is_not_found(e: &crate::rpc::RpcErrorObj) -> bool {
    e.code == -5 || e.message.to_ascii_lowercase().contains("not found")
}

/// The node's "I already have that transaction" answers.
fn is_already_known(e: &crate::rpc::RpcErrorObj) -> bool {
    let text = e.message.to_ascii_lowercase().replace('-', " ");
    text.contains("already in mempool") || text.contains("already known")
}
