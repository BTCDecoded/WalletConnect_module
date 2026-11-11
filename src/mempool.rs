//! Unconfirmed transactions: diff the node mempool, fetch what is new, index it.
//!
//! The index library stores the script rows of mempool transactions; this module keeps the raw
//! bytes and the small facts the wallet protocol needs (fee, inputs, outputs) in memory.

use crate::block::{from_display_hex, parse_transaction, to_display_hex};
use crate::chain::Core;
use crate::rpc::MAX_BATCH;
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
/// Transactions fetched per refresh (batches of 10).
const FETCH_BATCHES: usize = 2;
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
    /// Transactions the node would not give us; forgotten when they leave its mempool.
    skipped: HashSet<Hash>,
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

    // Removals, and the ids still to fetch.
    let to_fetch: Vec<Hash> = {
        let mut state = core.mempool.write().unwrap_or_else(|p| p.into_inner());
        let gone: Vec<Hash> = state
            .txs
            .keys()
            .filter(|id| !listed_set.contains(*id))
            .copied()
            .collect();
        for txid in gone {
            changed.extend(remove_mempool_with(&*core.store, &txid)?);
            state.remove(&txid);
        }
        state.pending.retain(|id, _| listed_set.contains(id));
        state.skipped.retain(|id| listed_set.contains(id));
        listed
            .iter()
            .filter(|id| {
                !state.txs.contains_key(*id)
                    && !state.pending.contains_key(*id)
                    && !state.skipped.contains(*id)
            })
            .take(FETCH_BATCHES * MAX_BATCH)
            .copied()
            .collect()
    };

    if !to_fetch.is_empty() {
        let params: Vec<String> = to_fetch.iter().map(to_display_hex).collect();
        let calls: Vec<(&str, Value)> = params
            .iter()
            .map(|id| ("getrawtransaction", json!([id, false])))
            .collect();
        let answers = core.rpc.batch(&calls).await.map_err(anyhow::Error::from)?;
        let mut state = core.mempool.write().unwrap_or_else(|p| p.into_inner());
        for (txid, answer) in to_fetch.iter().zip(answers) {
            let parsed = answer
                .ok()
                .and_then(|v| v.as_str().and_then(|s| hex::decode(s).ok()))
                .and_then(|raw| {
                    parse_transaction(&raw)
                        .ok()
                        .filter(|(_, id)| id == txid)
                        .map(|(tx, _)| (raw, tx))
                });
            match parsed {
                Some((raw, tx)) => {
                    state.pending.insert(*txid, Pending { raw, tx, attempts: 0 });
                }
                None => {
                    state.skipped.insert(*txid);
                }
            }
        }
    }

    changed.extend(resolve_pending(core)?);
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
