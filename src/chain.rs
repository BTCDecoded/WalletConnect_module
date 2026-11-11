//! Read API of the gateway, used by the Electrum part.
//!
//! Hash conventions: every `Hash` (transaction id, script hash) is in the index library's byte
//! order. A script hash is `sha256(scriptPubKey)` byte-reversed, so the hex string an Electrum
//! client sends and receives is simply `hex::encode(hash)`. A transaction id is in internal digest
//! order; the Electrum/RPC form is the reversed bytes (`block::to_display_hex`).
//!
//! The index and the unconfirmed set are read without any lock held across a request. The
//! database reads are synchronous (sled); callers that serve many clients may wrap long scans in
//! `spawn_blocking`.

use crate::block::{
    ParsedBlock, from_display_hex, header_hash, parse_block, parse_transaction, to_display_hex,
};
use crate::mempool::MempoolState;
use crate::rpc::{RpcClient, RpcError};
use crate::status::Shared;
use crate::store::SledStore;
use anyhow::{Context, Result};
use blvm_protocol::Hash;
use blvm_wallet_index::{
    HistoryTx, PrefixScan, confirmed_balance, confirmed_history, header_at_with, header_tip_with,
    mempool_for_with, tx_location, unspent_outputs,
};
use serde_json::{Value, json};
use std::collections::{HashSet, VecDeque};
use std::ops::Range;
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::{Notify, Semaphore, broadcast};

/// An 80-byte block header.
pub type Header = [u8; 80];

#[derive(Debug, Clone)]
pub enum ChainEvent {
    /// The indexed tip changed (a block was added; after a reorg, the new tip).
    NewTip { height: u64, header: Header },
    /// Script hashes whose history changed (confirmed or unconfirmed).
    ScriptsChanged(Vec<Hash>),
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

/// A block fetched on demand, kept briefly.
pub struct CachedBlock {
    pub raw: Vec<u8>,
    pub ranges: Vec<Range<usize>>,
    pub txids: Vec<Hash>,
}

const CACHE_MAX_ENTRIES: usize = 8;
const CACHE_MAX_BYTES: usize = 48 * 1024 * 1024;

#[derive(Default)]
struct BlockCache {
    entries: VecDeque<(Hash, Arc<CachedBlock>)>,
    bytes: usize,
}

impl BlockCache {
    fn get(&mut self, hash: &Hash) -> Option<Arc<CachedBlock>> {
        let at = self.entries.iter().position(|(h, _)| h == hash)?;
        let entry = self.entries.remove(at)?;
        let block = entry.1.clone();
        self.entries.push_front(entry);
        Some(block)
    }

    fn put(&mut self, hash: Hash, block: Arc<CachedBlock>) {
        self.bytes += block.raw.len();
        self.entries.push_front((hash, block));
        while self.entries.len() > CACHE_MAX_ENTRIES
            || (self.bytes > CACHE_MAX_BYTES && self.entries.len() > 1)
        {
            if let Some((_, old)) = self.entries.pop_back() {
                self.bytes = self.bytes.saturating_sub(old.raw.len());
            }
        }
    }
}

/// Everything the sync loop, the mempool tracker and the read API share.
pub struct Core {
    pub store: Arc<SledStore>,
    pub rpc: Arc<RpcClient>,
    pub shared: Arc<Shared>,
    pub events: broadcast::Sender<ChainEvent>,
    pub mempool: RwLock<MempoolState>,
    blocks: Mutex<BlockCache>,
    /// One wallet-triggered block fetch at a time (a session handles one request at a time, so
    /// this is also at most one per session), so wallets cannot crowd the sync loop out of the
    /// shared RPC pacer. Waiting callers queue here and find the block cached when their turn
    /// comes.
    block_fetch: Semaphore,
    /// Wakes the sync loop early (after a broadcast).
    pub poke: Notify,
}

impl Core {
    pub fn new(store: Arc<SledStore>, rpc: Arc<RpcClient>, shared: Arc<Shared>) -> Arc<Core> {
        let (events, _) = broadcast::channel(1024);
        Arc::new(Core {
            store,
            rpc,
            shared,
            events,
            mempool: RwLock::new(MempoolState::default()),
            blocks: Mutex::new(BlockCache::default()),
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
        *self.blocks.lock().unwrap_or_else(|p| p.into_inner()) = BlockCache::default();
    }
}

/// Cloneable handle to the index and the node.
#[derive(Clone)]
pub struct Chain {
    core: Arc<Core>,
}

fn to_header(bytes: Vec<u8>) -> Result<Header> {
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("stored header has the wrong length"))
}

impl Chain {
    pub fn new(core: Arc<Core>) -> Chain {
        Chain { core }
    }

    /// True once the index has reached the node's tip in this run. Wallets are accepted only
    /// after this; it stays true while a block or two behind.
    pub fn is_ready(&self) -> bool {
        self.core.shared.update(|p| p.ready_latched)
    }

    /// Indexed tip height and its 80-byte header; `None` for an empty index.
    pub fn tip(&self) -> Result<Option<(u64, Header)>> {
        match header_tip_with(&*self.core.store)? {
            Some((height, header)) => Ok(Some((height, to_header(header)?))),
            None => Ok(None),
        }
    }

    pub fn header(&self, height: u64) -> Result<Option<Header>> {
        header_at_with(&*self.core.store, height)?.map(to_header).transpose()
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

    /// Confirmed history, ordered by height then position in the block.
    pub fn confirmed_history(&self, script_hash: &Hash) -> Result<Vec<HistoryTx>> {
        confirmed_history(&*self.core.store, script_hash)
    }

    /// Unconfirmed transactions that create or spend an output of the script.
    pub fn mempool_entries(&self, script_hash: &Hash) -> Result<Vec<MempoolEntry>> {
        let rows = mempool_for_with(&*self.core.store, script_hash)?;
        let state = self.core.mempool.read().unwrap_or_else(|p| p.into_inner());
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut add = |txid: Hash, fee: u64, state: &MempoolState| {
            if seen.insert(txid) {
                out.push(MempoolEntry {
                    txid,
                    fee,
                    has_unconfirmed_inputs: state.has_unconfirmed_inputs(&txid),
                });
            }
        };
        for row in &rows {
            add(row.txid, row.fee_sats, &state);
        }
        // A mempool transaction that spends an unconfirmed output of this script.
        for row in &rows {
            let Some(tracked) = state.txs.get(&row.txid) else {
                continue;
            };
            for (index, (_, owner)) in tracked.outs.iter().enumerate() {
                if owner != script_hash {
                    continue;
                }
                if let Some(spender) = state.spent.get(&(row.txid, index as u32)) {
                    let fee = state.txs.get(spender).map_or(0, |t| t.fee);
                    add(*spender, fee, &state);
                }
            }
        }
        Ok(out)
    }

    /// Spendable outputs: confirmed minus those spent in the mempool, plus mempool outputs.
    pub fn unspent(&self, script_hash: &Hash) -> Result<Vec<Utxo>> {
        Ok(self.unspent_parts(script_hash)?.0)
    }

    /// `(confirmed, unconfirmed)` balance in satoshis. The unconfirmed part is the change the
    /// mempool makes (it can be negative).
    pub fn balance(&self, script_hash: &Hash) -> Result<(i64, i64)> {
        let confirmed = confirmed_balance(&*self.core.store, script_hash)?;
        let (_, from_mempool, spent_value) = self.unspent_parts(script_hash)?;
        Ok((confirmed, from_mempool - spent_value))
    }

    /// The unspent list, the value of unspent mempool outputs in it, and the value of confirmed
    /// outputs the mempool spends.
    fn unspent_parts(&self, script_hash: &Hash) -> Result<(Vec<Utxo>, i64, i64)> {
        let confirmed = unspent_outputs(&*self.core.store, script_hash)?;
        let rows = mempool_for_with(&*self.core.store, script_hash)?;
        let state = self.core.mempool.read().unwrap_or_else(|p| p.into_inner());
        let mut out = Vec::with_capacity(confirmed.len());
        let mut spent_value = 0;
        let mut from_mempool = 0;
        for u in confirmed {
            if state.spent.contains_key(&(u.txid, u.vout)) {
                spent_value += u.value;
            } else {
                out.push(Utxo {
                    txid: u.txid,
                    vout: u.vout,
                    value: u.value,
                    height: u.height,
                });
            }
        }
        for row in &rows {
            let Some(tracked) = state.txs.get(&row.txid) else {
                continue;
            };
            for (index, (value, owner)) in tracked.outs.iter().enumerate() {
                if owner == script_hash && !state.spent.contains_key(&(row.txid, index as u32)) {
                    from_mempool += value;
                    out.push(Utxo {
                        txid: row.txid,
                        vout: index as u32,
                        value: *value,
                        height: 0,
                    });
                }
            }
        }
        Ok((out, from_mempool, spent_value))
    }

    pub fn tx_state(&self, txid: &Hash) -> Result<Option<TxState>> {
        if let Some(location) = tx_location(&*self.core.store, txid)? {
            return Ok(Some(TxState::Confirmed(location.height)));
        }
        let state = self.core.mempool.read().unwrap_or_else(|p| p.into_inner());
        Ok(state.txs.contains_key(txid).then(|| TxState::Mempool {
            has_unconfirmed_inputs: state.has_unconfirmed_inputs(txid),
        }))
    }

    /// Height of a confirmed transaction (`tx_state` tells mempool apart).
    pub fn tx_height(&self, txid: &Hash) -> Result<Option<u64>> {
        Ok(tx_location(&*self.core.store, txid)?.map(|l| l.height))
    }

    /// Raw transaction bytes: from the mempool, else cut out of its block (the node has no
    /// transaction index, so this fetches the block; a few recent blocks are cached).
    pub async fn raw_transaction(&self, txid: &Hash) -> Result<Option<Vec<u8>>> {
        {
            let state = self.core.mempool.read().unwrap_or_else(|p| p.into_inner());
            if let Some(tracked) = state.txs.get(txid) {
                return Ok(Some(tracked.raw.clone()));
            }
        }
        let Some(location) = tx_location(&*self.core.store, txid)? else {
            return Ok(None);
        };
        let Some(block) = self.block_at(location.height).await? else {
            return Ok(None);
        };
        let position = location.position as usize;
        if block.txids.get(position) != Some(txid) {
            return Ok(None);
        }
        Ok(Some(block.raw[block.ranges[position].clone()].to_vec()))
    }

    /// Transaction ids of the block at `height`, in block order (for merkle proofs).
    pub async fn block_txids(&self, height: u64) -> Result<Option<Vec<Hash>>> {
        Ok(self.block_at(height).await?.map(|b| b.txids.clone()))
    }

    fn cached_block(&self, hash: &Hash) -> Option<Arc<CachedBlock>> {
        self.core.blocks.lock().unwrap_or_else(|p| p.into_inner()).get(hash)
    }

    async fn block_at(&self, height: u64) -> Result<Option<Arc<CachedBlock>>> {
        let Some(header) = self.header(height)? else {
            return Ok(None);
        };
        let hash = header_hash(&header);
        if let Some(block) = self.cached_block(&hash) {
            return Ok(Some(block));
        }
        let _turn = self.core.block_fetch.acquire().await.context("block fetch queue closed")?;
        // Someone ahead of us in the queue may have fetched it.
        if let Some(block) = self.cached_block(&hash) {
            return Ok(Some(block));
        }
        let answer = match self
            .core
            .rpc
            .call("getblock", json!([to_display_hex(&hash), 0]))
            .await
        {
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
        self.core
            .blocks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .put(hash, block.clone());
        Ok(Some(block))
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

    /// The node took a transaction: index it now instead of at the next mempool cycle.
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

    /// True when the script has more than `limit` created or spent rows. Reads at most
    /// `limit + 1` keys, so a script with a huge history costs nothing to refuse.
    pub fn script_rows_exceed(&self, script_hash: &Hash, limit: usize) -> Result<bool> {
        let mut rows = 0usize;
        for tag in [b's', b'd'] {
            let mut prefix = [0u8; 33];
            prefix[0] = tag;
            prefix[1..].copy_from_slice(script_hash);
            for item in self.core.store.scan_prefix(&prefix) {
                item?;
                rows += 1;
                if rows > limit {
                    return Ok(true);
                }
            }
        }
        Ok(false)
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
