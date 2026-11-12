//! Unconfirmed transactions: diff the node mempool, fetch what is new, track it in memory.
//!
//! Nothing here is written to the database (rows that outlived a restart showed transactions
//! that were gone). The tracker keeps the raw bytes and the small facts the wallet protocol
//! needs: the outpoints each transaction spends, the value and script hash of each output. The
//! fee is worked out lazily, only when a transaction is listed for a script.
//!
//! Change detection: a transaction that arrives or leaves marks the watched script hashes it
//! pays or spends from (`watch.rs`) as changed; the caller emits them.

use crate::block::{from_display_hex, parse_transaction, script_hash, to_display_hex};
use crate::chain::Core;
use crate::rpc::{MAX_BATCH, RpcError};
use anyhow::{Result, anyhow};
use blvm_protocol::{Hash, Transaction};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

/// Do not track more than this many transactions, or this many raw bytes.
pub const MAX_TRACKED: usize = 20_000;
pub const MAX_RAW_BYTES: usize = 64 * 1024 * 1024;
/// Fetch batches (of 10) run per refresh while transactions wait to be fetched. The RPC pacer
/// still sets the real speed; this only bounds how long one refresh holds the sync loop.
const FETCH_BATCHES: usize = 10;
/// A fee that cannot be worked out (an input is unknown) is retried this many times when the
/// transaction is listed, then taken as 0.
const MAX_FEE_TRIES: u8 = 3;
/// Most inputs of one transaction looked up in blocks per call; above that the fee is reported as 0.
const MAX_FEE_LOOKUPS: usize = 50;

pub struct Tracked {
    pub raw: Vec<u8>,
    /// Outpoints it spends (coinbase-style inputs left out).
    pub ins: Vec<(Hash, u32)>,
    /// Value and script hash of each output.
    pub outs: Vec<(i64, Hash)>,
    /// Known once every input value was found; remembered then.
    pub fee: Option<u64>,
    fee_tries: u8,
}

#[derive(Default)]
pub struct MempoolState {
    pub txs: HashMap<Hash, Tracked>,
    /// Outpoint -> the tracked transaction that spends it.
    pub spent: HashMap<(Hash, u32), Hash>,
    /// Script hash -> tracked transactions that pay it.
    pub by_script: HashMap<Hash, Vec<Hash>>,
    raw_bytes: usize,
    /// Transactions the node said it does not have (or sent bytes that are not that transaction);
    /// forgotten when they leave its mempool. A transient node error is not recorded here.
    pub(crate) skipped: HashSet<Hash>,
    /// Listed transactions were left unfetched by the last refresh.
    pub(crate) backlog: bool,
}

impl MempoolState {
    pub fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }

    fn insert(&mut self, txid: Hash, tracked: Tracked) {
        for (prev, index) in tracked.ins.iter() {
            self.spent.insert((*prev, *index), txid);
        }
        let mut paying: Vec<Hash> = tracked.outs.iter().map(|(_, owner)| *owner).collect();
        paying.sort_unstable();
        paying.dedup();
        for owner in paying {
            self.by_script.entry(owner).or_default().push(txid);
        }
        self.raw_bytes += tracked.raw.len();
        self.txs.insert(txid, tracked);
    }

    /// Take a transaction out; returns it.
    fn take(&mut self, txid: &Hash) -> Option<Tracked> {
        let tracked = self.txs.remove(txid)?;
        for outpoint in &tracked.ins {
            if self.spent.get(outpoint) == Some(txid) {
                self.spent.remove(outpoint);
            }
        }
        for (_, owner) in &tracked.outs {
            if let Some(list) = self.by_script.get_mut(owner) {
                list.retain(|t| t != txid);
                if list.is_empty() {
                    self.by_script.remove(owner);
                }
            }
        }
        self.raw_bytes = self.raw_bytes.saturating_sub(tracked.raw.len());
        Some(tracked)
    }

    /// Tracked transactions that spend an output of `txid`.
    fn children_of_tx(&self, txid: &Hash, outputs: usize) -> Vec<Hash> {
        let mut out: Vec<Hash> = (0..outputs as u32)
            .filter_map(|index| self.spent.get(&(*txid, index)).copied())
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// True when a tracked transaction spends an output of another tracked transaction.
    pub fn has_unconfirmed_inputs(&self, txid: &Hash) -> bool {
        self.txs
            .get(txid)
            .is_some_and(|t| t.ins.iter().any(|(prev, _)| self.txs.contains_key(prev)))
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

fn dedup(mut hashes: Vec<Hash>) -> Vec<Hash> {
    hashes.sort_unstable();
    hashes.dedup();
    hashes
}

/// Watched scripts whose picture changes with this transaction: the watched scripts it pays and
/// the owners of the watched outpoints it spends. The pending scripts are not in it: an entry
/// point that saw any change adds them once (see [`with_pending`]).
fn touched(core: &Core, tracked: &Tracked) -> Vec<Hash> {
    core.watch.affected_direct(tracked.outs.iter().map(|(_, owner)| owner), tracked.ins.iter())
}

/// Add every pending script to `changed` when `active` (a transaction came or went in this
/// cycle). `before` is the pending set read at the start of the cycle: a script resolved
/// meanwhile was still unknown to the transactions seen early in it, so it is named too.
fn with_pending(core: &Core, mut changed: Vec<Hash>, before: Vec<Hash>, active: bool) -> Vec<Hash> {
    if active {
        changed.extend(before);
        changed.extend(core.watch.pending());
    }
    dedup(changed)
}

/// A transaction leaves the tracker (dropped by the node, or confirmed). Returns the watched
/// scripts whose picture changes: its own, and those of the tracked children that lose their
/// unconfirmed parent. Call with the mempool write lock held.
fn forget(core: &Core, state: &mut MempoolState, txid: &Hash) -> Vec<Hash> {
    let Some(outputs) = state.txs.get(txid).map(|t| t.outs.len()) else {
        return Vec::new();
    };
    let mut changed = Vec::new();
    for child in state.children_of_tx(txid, outputs) {
        if let Some(tracked) = state.txs.get(&child) {
            changed.extend(touched(core, tracked));
        }
    }
    let Some(tracked) = state.take(txid) else {
        return changed;
    };
    changed.extend(touched(core, &tracked));
    for index in 0..tracked.outs.len() {
        core.watch.remove_mempool_output(&(*txid, index as u32));
    }
    changed
}

/// One refresh cycle. Returns the watched script hashes whose mempool picture changed.
pub async fn refresh(core: &Core) -> Result<Vec<Hash>> {
    refresh_with(core, true).await
}

/// One refresh cycle. With `drop_gone` false only new transactions are added: tracked ones the
/// node no longer lists stay (used while the index waits for a block the node already has
/// connected, whose transactions have left the node's mempool but are not indexed yet).
pub async fn refresh_with(core: &Core, drop_gone: bool) -> Result<Vec<Hash>> {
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
    let pending_before = core.watch.pending();
    let mut active = false;

    // Removals.
    if drop_gone {
        let mut state = core.mempool.write().unwrap_or_else(|p| p.into_inner());
        let gone: Vec<Hash> = state
            .txs
            .keys()
            .filter(|id| !listed_set.contains(*id))
            .copied()
            .collect();
        active |= !gone.is_empty();
        for txid in gone {
            changed.extend(forget(core, &mut state, &txid));
        }
        state.skipped.retain(|id| listed_set.contains(id));
    }

    // Fetch what is new, in several batches while a backlog lasts.
    for _ in 0..FETCH_BATCHES {
        let to_fetch: Vec<Hash> = {
            let mut state = core.mempool.write().unwrap_or_else(|p| p.into_inner());
            let (batch, more) = {
                let mut wanted = listed.iter().filter(|id| {
                    !state.txs.contains_key(*id) && !state.skipped.contains(*id) && !tried.contains(*id)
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
        let mut state = core.mempool.write().unwrap_or_else(|p| p.into_inner());
        for (txid, answer) in to_fetch.iter().zip(answers) {
            match answer {
                Ok(value) => match decode_answer(&value, txid) {
                    Some((raw, tx)) => {
                        active = true;
                        changed.extend(track(core, &mut state, *txid, raw, &tx));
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
    Ok(with_pending(core, changed, pending_before, active))
}

/// RPC error code for "no such transaction".
const NOT_FOUND: i64 = -5;

/// The transaction in a `getrawtransaction` answer, if it is the one asked for.
fn decode_answer(value: &Value, txid: &Hash) -> Option<(Vec<u8>, Transaction)> {
    let raw = value.as_str().and_then(|s| hex::decode(s).ok())?;
    let (tx, id) = parse_transaction(&raw).ok()?;
    (id == *txid).then_some((raw, tx))
}

/// Fetch one transaction the node has just accepted (after a broadcast) and track it at once.
/// Returns the watched script hashes whose history changed. Quiet when the node does not have it.
pub async fn fetch_now(core: &Core, txid: &Hash) -> Result<Vec<Hash>> {
    if core.mempool.read().unwrap_or_else(|p| p.into_inner()).txs.contains_key(txid) {
        return Ok(Vec::new());
    }
    let answer = match core.rpc.call("getrawtransaction", json!([to_display_hex(txid), false])).await {
        Ok(value) => value,
        Err(RpcError::Node(_)) => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let Some((raw, tx)) = decode_answer(&answer, txid) else {
        return Ok(Vec::new());
    };
    let before = core.watch.pending();
    let mut state = core.mempool.write().unwrap_or_else(|p| p.into_inner());
    Ok(with_pending(core, track(core, &mut state, *txid, raw, &tx), before, true))
}

/// A block was indexed. Its transactions are no longer unconfirmed. Tracked transactions that
/// spend its outputs stay, but they lose their "unconfirmed input" marker, which changes what
/// the scripts they touch list. Returns the watched script hashes that changed that way.
pub fn after_block(core: &Core, txids: &[Hash]) -> Vec<Hash> {
    let confirmed: HashSet<Hash> = txids.iter().copied().collect();
    let pending_before = core.watch.pending();
    let mut state = core.mempool.write().unwrap_or_else(|p| p.into_inner());
    let mut changed = Vec::new();
    // Children first: while the parents' outputs and spends are still known.
    let mut children: HashSet<Hash> = HashSet::new();
    for ((prev, _), child) in &state.spent {
        if confirmed.contains(prev) && !confirmed.contains(child) {
            children.insert(*child);
        }
    }
    let active = !children.is_empty();
    for child in children {
        if let Some(tracked) = state.txs.get(&child) {
            changed.extend(touched(core, tracked));
        }
    }
    for txid in txids {
        if let Some(tracked) = state.take(txid) {
            for index in 0..tracked.outs.len() {
                core.watch.remove_mempool_output(&(*txid, index as u32));
            }
        }
    }
    with_pending(core, changed, pending_before, active)
}

/// Fee in satoshis, worked out on demand and remembered. A parent that is tracked gives its
/// output value at once; any other input is looked up through the index and its block. When an
/// input cannot be found the answer is 0 for now, and after [`MAX_FEE_TRIES`] listings 0 for good.
pub async fn fee_of(core: &Core, txid: &Hash) -> u64 {
    let (ins, total_out, known) = {
        let state = core.mempool.read().unwrap_or_else(|p| p.into_inner());
        let Some(tracked) = state.txs.get(txid) else {
            return 0;
        };
        if let Some(fee) = tracked.fee {
            return fee;
        }
        let mut known = 0i64;
        let mut unknown = Vec::new();
        for (prev, index) in &tracked.ins {
            match state.txs.get(prev) {
                Some(parent) => match parent.outs.get(*index as usize) {
                    Some((value, _)) => known += value,
                    None => unknown.push((*prev, u32::MAX)),
                },
                None => unknown.push((*prev, *index)),
            }
        }
        (unknown, tracked.outs.iter().map(|(value, _)| value).sum::<i64>(), known)
    };
    if ins.len() > MAX_FEE_LOOKUPS {
        return 0;
    }
    let mut total_in = known;
    let mut complete = true;
    for (prev, index) in ins {
        match core.output_value(&prev, index).await {
            Ok(Some(value)) => total_in += value,
            // The session used up its block reads: not the transaction's fault, try again later.
            Err(e) if e.is::<crate::chain::FetchBudgetExceeded>() => return 0,
            // A transient node error or an unknown input: not remembered as a failure of the
            // transaction, only counted.
            _ => {
                complete = false;
                break;
            }
        }
    }
    let mut state = core.mempool.write().unwrap_or_else(|p| p.into_inner());
    let Some(tracked) = state.txs.get_mut(txid) else {
        return 0;
    };
    if complete {
        let fee = (total_in - total_out).max(0) as u64;
        tracked.fee = Some(fee);
        return fee;
    }
    tracked.fee_tries += 1;
    if tracked.fee_tries >= MAX_FEE_TRIES {
        tracked.fee = Some(0);
    }
    0
}

/// Track one fetched transaction. Returns the watched scripts whose picture changed.
/// Call with the mempool write lock held.
fn track(core: &Core, state: &mut MempoolState, txid: Hash, raw: Vec<u8>, tx: &Transaction) -> Vec<Hash> {
    if state.txs.contains_key(&txid) {
        return Vec::new();
    }
    if state.txs.len() >= MAX_TRACKED || state.raw_bytes + raw.len() > MAX_RAW_BYTES {
        state.skipped.insert(txid);
        return Vec::new();
    }
    let ins: Vec<(Hash, u32)> = tx
        .inputs
        .iter()
        .filter(|i| i.prevout.index != 0xffff_ffff)
        .map(|i| (i.prevout.hash, i.prevout.index))
        .collect();
    let outs: Vec<(i64, Hash)> = tx
        .outputs
        .iter()
        .map(|o| (o.value, script_hash(&o.script_pubkey)))
        .collect();
    state.insert(txid, Tracked { raw, ins, outs, fee: None, fee_tries: 0 });
    let tracked = &state.txs[&txid];
    // Inserted first, registered and checked after: a reader that sees the watch sees the tx.
    for (index, (_, owner)) in tracked.outs.iter().enumerate() {
        core.watch.add_mempool_output(owner, (txid, index as u32));
    }
    let mut changed = touched(core, tracked);
    // A child that was tracked before its parent is now marked as having an unconfirmed input.
    for child in state.children_of_tx(&txid, tracked.outs.len()) {
        if let Some(child) = state.txs.get(&child) {
            changed.extend(touched(core, child));
        }
    }
    changed
}

/// Drop everything (after a reorg or at start); the next refresh refills it. Returns the
/// watched script hashes the tracked transactions touched.
pub fn reset(core: &Core) -> Vec<Hash> {
    let before = core.watch.pending();
    let mut state = core.mempool.write().unwrap_or_else(|p| p.into_inner());
    let mut changed = Vec::new();
    for tracked in state.txs.values() {
        changed.extend(touched(core, tracked));
    }
    let active = !state.txs.is_empty();
    state.clear();
    core.watch.clear_mempool_outputs();
    with_pending(core, changed, before, active)
}
