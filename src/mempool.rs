//! Unconfirmed transactions: diff the node mempool, fetch what is new, index it.
//!
//! The index library stores the script rows of mempool transactions; this module keeps the raw
//! bytes and the small facts the wallet protocol needs (fee, inputs, outputs) in memory.

use crate::block::{from_display_hex, parse_transaction, to_display_hex};
use crate::chain::Core;
use crate::rpc::{MAX_BATCH, RpcError};
use anyhow::{Result, anyhow};
use blvm_protocol::{Hash, Transaction};
use blvm_wallet_index::{
    index_mempool_with, lookup_outpoint, remove_mempool_with, script_hash,
};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

/// Do not track more than this many transactions, or this many raw bytes.
pub const MAX_TRACKED: usize = 20_000;
pub const MAX_RAW_BYTES: usize = 64 * 1024 * 1024;
/// Fetch batches (of 10) run per refresh while transactions wait to be fetched. The RPC pacer
/// still sets the real speed; this only bounds how long one refresh holds the sync loop.
const FETCH_BATCHES: usize = 10;
/// A transaction whose inputs cannot be resolved is indexed with fee 0 after this many tries.
const MAX_ATTEMPTS: u8 = 3;

pub struct Tracked {
    pub raw: Vec<u8>,
    pub ins: Vec<(Hash, u32)>,
    /// Value and script hash of each output.
    pub outs: Vec<(i64, Hash)>,
    pub fee: u64,
}

struct Pending {
    raw: Vec<u8>,
    tx: Transaction,
    attempts: u8,
}

#[derive(Default)]
pub struct MempoolState {
    pub txs: HashMap<Hash, Tracked>,
    /// Outpoint -> the tracked transaction that spends it.
    pub spent: HashMap<(Hash, u32), Hash>,
    raw_bytes: usize,
    pending: HashMap<Hash, Pending>,
    /// Transactions the node said it does not have (or sent bytes that are not that transaction);
    /// forgotten when they leave its mempool. A transient node error is not recorded here.
    pub(crate) skipped: HashSet<Hash>,
    /// Listed transactions were left unfetched by the last refresh.
    pub(crate) backlog: bool,
}

impl MempoolState {
    pub fn is_empty(&self) -> bool {
        self.txs.is_empty() && self.pending.is_empty()
    }

    fn insert(&mut self, txid: Hash, tracked: Tracked) {
        for (prev, index) in tracked.ins.iter() {
            self.spent.insert((*prev, *index), txid);
        }
        self.raw_bytes += tracked.raw.len();
        self.txs.insert(txid, tracked);
    }

    pub fn remove(&mut self, txid: &Hash) -> bool {
        self.pending.remove(txid);
        let Some(tracked) = self.txs.remove(txid) else {
            return false;
        };
        for outpoint in &tracked.ins {
            if self.spent.get(outpoint) == Some(txid) {
                self.spent.remove(outpoint);
            }
        }
        self.raw_bytes = self.raw_bytes.saturating_sub(tracked.raw.len());
        true
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    /// Script hashes whose unconfirmed history changes when `txid` leaves the set, beyond the
    /// rows the index holds for it: owners of the unconfirmed outputs it spends, and the outputs
    /// of tracked children that lose their unconfirmed parent.
    fn scripts_touched_by_removal(&self, txid: &Hash) -> Vec<Hash> {
        let Some(tracked) = self.txs.get(txid) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (prev, index) in &tracked.ins {
            if let Some((_, owner)) = self.txs.get(prev).and_then(|p| p.outs.get(*index as usize)) {
                out.push(*owner);
            }
        }
        for index in 0..tracked.outs.len() {
            if let Some(child) = self.spent.get(&(*txid, index as u32)).and_then(|c| self.txs.get(c)) {
                out.extend(child.outs.iter().map(|(_, owner)| *owner));
            }
        }
        out
    }

    /// Tracked transactions (not in `confirmed`) that spend an output of a transaction in
    /// `confirmed`: `(txid, raw, fee)`.
    fn children_of(&self, confirmed: &HashSet<Hash>) -> Vec<(Hash, Vec<u8>, u64)> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for ((prev, _), child) in &self.spent {
            if confirmed.contains(prev) && !confirmed.contains(child) && seen.insert(*child) {
                if let Some(tracked) = self.txs.get(child) {
                    out.push((*child, tracked.raw.clone(), tracked.fee));
                }
            }
        }
        out
    }

    /// True when a tracked transaction spends an output of another tracked transaction.
    pub fn has_unconfirmed_inputs(&self, txid: &Hash) -> bool {
        self.txs
            .get(txid)
            .is_some_and(|t| t.ins.iter().any(|(prev, _)| self.txs.contains_key(prev)))
    }

    /// A block was indexed: its transactions are no longer unconfirmed.
    pub fn on_block(&mut self, txids: &[Hash]) {
        for txid in txids {
            self.remove(txid);
        }
    }
}

fn dedup(mut hashes: Vec<Hash>) -> Vec<Hash> {
    hashes.sort_unstable();
    hashes.dedup();
    hashes
}

/// One refresh cycle. Returns the script hashes whose mempool picture changed.
pub async fn refresh(core: &Core) -> Result<Vec<Hash>> {
    let listing = match core.rpc.call("getrawmempool", json!([false])).await {
        Ok(Value::Array(items)) => items,
        Ok(_) => return Err(anyhow!("getrawmempool returned no list")),
        Err(e) => return Err(e.into()),
    };
    let listed: Vec<Hash> = listing
        .iter()
        .filter_map(|v| v.as_str().and_then(from_display_hex))
        .collect();
    let listed_set: HashSet<Hash> = listed.iter().copied().collect();
    let mut changed = Vec::new();
    let mut tried: HashSet<Hash> = HashSet::new();

    // Removals.
    {
        let mut state = core.mempool.write().unwrap_or_else(|p| p.into_inner());
        let gone: Vec<Hash> = state
            .txs
            .keys()
            .filter(|id| !listed_set.contains(*id))
            .copied()
            .collect();
        for txid in gone {
            changed.extend(state.scripts_touched_by_removal(&txid));
            changed.extend(remove_mempool_with(&*core.store, &txid)?);
            state.remove(&txid);
        }
        state.pending.retain(|id, _| listed_set.contains(id));
        state.skipped.retain(|id| listed_set.contains(id));
    }

    // Fetch what is new, in several batches while a backlog lasts.
    for _ in 0..FETCH_BATCHES {
        let to_fetch: Vec<Hash> = {
            let mut state = core.mempool.write().unwrap_or_else(|p| p.into_inner());
            let (batch, more) = {
                let mut wanted = listed.iter().filter(|id| {
                    !state.txs.contains_key(*id)
                        && !state.pending.contains_key(*id)
                        && !state.skipped.contains(*id)
                        && !tried.contains(*id)
                });
                let batch: Vec<Hash> = wanted.by_ref().take(MAX_BATCH).copied().collect();
                (batch, wanted.next().is_some())
            };
            state.backlog = more;
            batch
        };
        if to_fetch.is_empty() {
            break;
        }
        tried.extend(to_fetch.iter().copied());
        let params: Vec<String> = to_fetch.iter().map(to_display_hex).collect();
        let calls: Vec<(&str, Value)> = params
            .iter()
            .map(|id| ("getrawtransaction", json!([id, false])))
            .collect();
        let answers = core.rpc.batch(&calls).await.map_err(anyhow::Error::from)?;
        {
            let mut state = core.mempool.write().unwrap_or_else(|p| p.into_inner());
            for (txid, answer) in to_fetch.iter().zip(answers) {
                match answer {
                    Ok(value) => match decode_answer(&value, txid) {
                        Some((raw, tx)) => {
                            state.pending.insert(*txid, Pending { raw, tx, attempts: 0 });
                        }
                        // Bytes that are not that transaction: do not ask again.
                        None => {
                            state.skipped.insert(*txid);
                        }
                    },
                    // The node does not have it (any more).
                    Err(e) if e.code == NOT_FOUND => {
                        state.skipped.insert(*txid);
                    }
                    // Anything else may pass: it is asked for again in the next round or cycle.
                    Err(_) => {}
                }
            }
        }
        changed.extend(resolve_pending(core)?);
    }

    changed.extend(resolve_pending(core)?);
    Ok(dedup(changed))
}

/// RPC error code for "no such transaction".
const NOT_FOUND: i64 = -5;

/// The transaction in a `getrawtransaction` answer, if it is the one asked for.
fn decode_answer(value: &Value, txid: &Hash) -> Option<(Vec<u8>, Transaction)> {
    let raw = value.as_str().and_then(|s| hex::decode(s).ok())?;
    let (tx, id) = parse_transaction(&raw).ok()?;
    (id == *txid).then_some((raw, tx))
}

/// Fetch one transaction the node has just accepted (after a broadcast) and index it at once.
/// Returns the script hashes whose history changed. Quiet when the node does not have it.
pub async fn fetch_now(core: &Core, txid: &Hash) -> Result<Vec<Hash>> {
    {
        let state = core.mempool.read().unwrap_or_else(|p| p.into_inner());
        if state.txs.contains_key(txid) || state.pending.contains_key(txid) {
            return Ok(Vec::new());
        }
    }
    let answer = match core.rpc.call("getrawtransaction", json!([to_display_hex(txid), false])).await {
        Ok(value) => value,
        Err(RpcError::Node(_)) => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let Some((raw, tx)) = decode_answer(&answer, txid) else {
        return Ok(Vec::new());
    };
    core.mempool
        .write()
        .unwrap_or_else(|p| p.into_inner())
        .pending
        .insert(*txid, Pending { raw, tx, attempts: 0 });
    Ok(dedup(resolve_pending(core)?))
}

/// A block was indexed. Its transactions are no longer unconfirmed; tracked transactions that
/// spend its outputs are indexed again, because the owner of such an output has a script row for
/// the spend only now that the output is confirmed. Returns the script hashes that changed
/// (the children's scripts, the owners of the outputs they spend).
pub fn after_block(core: &Core, txids: &[Hash]) -> Result<Vec<Hash>> {
    let confirmed: HashSet<Hash> = txids.iter().copied().collect();
    let children = {
        let mut state = core.mempool.write().unwrap_or_else(|p| p.into_inner());
        let children = state.children_of(&confirmed);
        state.on_block(txids);
        children
    };
    let mut changed = Vec::new();
    for (_, raw, fee) in children {
        let Ok((tx, _)) = parse_transaction(&raw) else {
            continue;
        };
        changed.extend(index_mempool_with(&*core.store, &tx, fee)?);
    }
    Ok(dedup(changed))
}

/// Compute fees for pending transactions (parents first) and index them.
fn resolve_pending(core: &Core) -> Result<Vec<Hash>> {
    let mut state = core.mempool.write().unwrap_or_else(|p| p.into_inner());
    let mut changed = Vec::new();
    loop {
        let ids: Vec<Hash> = state.pending.keys().copied().collect();
        let mut progress = false;
        for txid in ids {
            let Some(fee) = fee_of(core, &state, &state.pending[&txid].tx)? else {
                continue;
            };
            let Some(pending) = state.pending.remove(&txid) else {
                continue;
            };
            changed.extend(track(core, &mut state, txid, pending, fee)?);
            progress = true;
        }
        if !progress {
            break;
        }
    }
    // What is still unresolved gets another chance next cycle, then goes in with fee 0.
    let stuck: Vec<Hash> = state.pending.keys().copied().collect();
    for txid in stuck {
        let give_up = {
            let pending = state.pending.get_mut(&txid).expect("listed above");
            pending.attempts += 1;
            pending.attempts >= MAX_ATTEMPTS
        };
        if give_up {
            if let Some(pending) = state.pending.remove(&txid) {
                changed.extend(track(core, &mut state, txid, pending, 0)?);
            }
        }
    }
    Ok(changed)
}

/// Fee in satoshis when every input value is known; `None` while a parent is unknown.
fn fee_of(core: &Core, state: &MempoolState, tx: &Transaction) -> Result<Option<u64>> {
    let mut total_in: i64 = 0;
    for input in tx.inputs.iter() {
        if input.prevout.index == 0xffff_ffff {
            return Ok(Some(0));
        }
        let (prev, index) = (input.prevout.hash, input.prevout.index);
        if let Some(parent) = state.txs.get(&prev) {
            match parent.outs.get(index as usize) {
                Some((value, _)) => total_in += value,
                None => return Ok(None),
            }
        } else if let Some(info) = lookup_outpoint(&*core.store, &prev, index)? {
            total_in += info.value;
        } else {
            return Ok(None);
        }
    }
    let total_out: i64 = tx.outputs.iter().map(|o| o.value).sum();
    Ok(Some((total_in - total_out).max(0) as u64))
}

fn track(
    core: &Core,
    state: &mut MempoolState,
    txid: Hash,
    pending: Pending,
    fee: u64,
) -> Result<Vec<Hash>> {
    if state.txs.len() >= MAX_TRACKED || state.raw_bytes + pending.raw.len() > MAX_RAW_BYTES {
        state.skipped.insert(txid);
        return Ok(Vec::new());
    }
    let tx = &pending.tx;
    let mut changed = index_mempool_with(&*core.store, tx, fee)?;
    let ins: Vec<(Hash, u32)> = tx
        .inputs
        .iter()
        .filter(|i| i.prevout.index != 0xffff_ffff)
        .map(|i| (i.prevout.hash, i.prevout.index))
        .collect();
    // The library records spends of confirmed outputs only; a spend of a mempool output still
    // changes the history of the script that owns that output.
    for (prev, index) in &ins {
        if let Some((_, sh)) = state.txs.get(prev).and_then(|p| p.outs.get(*index as usize)) {
            changed.push(*sh);
        }
    }
    let outs = tx
        .outputs
        .iter()
        .map(|o| (o.value, script_hash(&o.script_pubkey)))
        .collect();
    state.insert(
        txid,
        Tracked {
            raw: pending.raw,
            ins,
            outs,
            fee,
        },
    );
    Ok(changed)
}

/// Drop everything (after a reorg); the next refresh refills it.
pub fn reset(core: &Core) -> Result<Vec<Hash>> {
    let changed = blvm_wallet_index::clear_mempool_with(&*core.store)?;
    core.mempool.write().unwrap_or_else(|p| p.into_inner()).clear();
    Ok(changed)
}
