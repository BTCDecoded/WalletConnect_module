//! A fake node for tests: hand-built blocks served through the `Transport` trait.

use crate::block::{from_display_hex, header_hash, sha256d, to_display_hex};
use crate::rpc::{HttpReply, RpcClient, RpcTuning, Transport, TransportError};
use async_trait::async_trait;
use blvm_protocol::block::calculate_tx_id;
use blvm_protocol::serialization::{serialize_block, serialize_transaction};
use blvm_protocol::{
    Block, BlockHeader, Hash, OutPoint, Transaction, TransactionInput, TransactionOutput,
};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const S0: &[u8] = &[0x51];
pub const S1: &[u8] = &[0x52];
pub const S2: &[u8] = &[0x53];
pub const S3: &[u8] = &[0x54];

pub fn sh(script: &[u8]) -> Hash {
    crate::block::script_hash(script)
}

pub fn tx(lock_time: u64, spends: &[(Hash, u32)], outputs: &[(i64, &[u8])]) -> Transaction {
    let inputs: Vec<TransactionInput> = if spends.is_empty() {
        vec![TransactionInput {
            prevout: OutPoint { hash: [0; 32], index: 0xffff_ffff },
            script_sig: Vec::new(),
            sequence: 0xffff_ffff,
        }]
    } else {
        spends
            .iter()
            .map(|(hash, index)| TransactionInput {
                prevout: OutPoint { hash: *hash, index: *index },
                script_sig: Vec::new(),
                sequence: 0xffff_ffff,
            })
            .collect()
    };
    Transaction {
        version: 2,
        inputs: inputs.into(),
        outputs: outputs
            .iter()
            .map(|(value, script)| TransactionOutput { value: *value, script_pubkey: script.to_vec() })
            .collect::<Vec<_>>()
            .into(),
        lock_time,
    }
}

pub fn raw_tx(tx: &Transaction) -> Vec<u8> {
    serialize_transaction(tx)
}

pub fn txid(tx: &Transaction) -> Hash {
    calculate_tx_id(tx)
}

/// The time the fake node's blocks carry by default: ten minutes before the first call in this
/// test process, so the same inputs always give the same block and a chain looks freshly mined.
/// `nonce` seconds are added on top (a block's time grows with its height).
pub fn fresh_time() -> u64 {
    static BASE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *BASE.get_or_init(|| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_700_000_000);
        now - 600
    })
}

/// A raw block extending `prev` (internal-order hash) with the given transactions; its time is
/// `fresh_time() + nonce`.
pub fn mk_block(prev: Hash, nonce: u64, txs: Vec<Transaction>) -> Vec<u8> {
    mk_block_at(prev, nonce, txs, fresh_time() + nonce)
}

/// Like `mk_block`, with the header time (seconds since the epoch) given.
pub fn mk_block_at(prev: Hash, nonce: u64, txs: Vec<Transaction>, timestamp: u64) -> Vec<u8> {
    let header = BlockHeader {
        version: 1,
        prev_block_hash: prev,
        merkle_root: [0; 32],
        timestamp,
        bits: 0x1d00ffff,
        nonce,
    };
    serialize_block(&Block::from_parts(header, txs.into_boxed_slice()))
}

pub fn block_hash(raw: &[u8]) -> Hash {
    header_hash(&raw[..80])
}

/// Blocks `from..from+count` on top of `prev`; each coinbase pays 50 to S0. `tag` makes forks
/// differ. Returns the raw blocks.
pub fn extend(prev: Hash, from: u64, count: u64, tag: u64) -> Vec<Vec<u8>> {
    extend_at(prev, from, count, tag, fresh_time())
}

/// Like `extend`, with block `h` carrying the time `time_base + h + tag * 1_000_000`.
pub fn extend_at(prev: Hash, from: u64, count: u64, tag: u64, time_base: u64) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut prev = prev;
    for h in from..from + count {
        let cb = tx(h + tag * 1_000_000, &[], &[(50, S0)]);
        let nonce = h + tag * 1_000_000;
        let raw = mk_block_at(prev, nonce, vec![cb], time_base + nonce);
        prev = block_hash(&raw);
        out.push(raw);
    }
    out
}

#[derive(Default)]
pub struct FakeNode {
    pub chain: Mutex<Vec<Vec<u8>>>,
    /// Old blocks still served by hash after a reorg.
    pub stale: Mutex<Vec<Vec<u8>>>,
    pub mempool: Mutex<Vec<(Hash, Vec<u8>)>>,
    pub sent: Mutex<Vec<String>>,
    pub methods: Mutex<Vec<String>>,
    /// Methods that answer with this node error (code, message) instead of their normal result.
    pub forced: Mutex<HashMap<String, (i64, String)>>,
    /// Methods whose request never gets an answer (a dropped connection).
    pub dropped: Mutex<HashSet<String>>,
    /// `getblockchaininfo` answers with this `initialblockdownload` value (unknown method if unset).
    pub ibd: Mutex<Option<bool>>,
    /// `getblockchaininfo` also answers `blocks` and `headers` with these values (each left out if unset).
    pub info_blocks: Mutex<Option<u64>>,
    pub info_headers: Mutex<Option<u64>>,
    /// Yield to the scheduler before answering, so concurrent callers interleave.
    pub slow: AtomicBool,
    /// Called (once per call, before the answer) when a `getblock` arrives: lets a test make a
    /// block land or the chain change in the middle of a resolution.
    pub on_getblock: Mutex<Option<Box<dyn FnMut() + Send>>>,
    /// Milliseconds a single `getblock` request waits before it is answered.
    pub getblock_delay_ms: std::sync::atomic::AtomicU64,
    /// When set, every `getblock` answers with these bytes whatever hash was asked for.
    pub getblock_override: Mutex<Option<Vec<u8>>>,
    /// Heights of the current chain for which `getblock` answers -5 "Block not found" while
    /// `getblockhash` still answers (a node that is still filling its chain).
    pub missing_heights: Mutex<HashSet<usize>>,
    /// Heights for which `getblockhash` answers the hash of this block instead of the one on
    /// the chain (a height index that is inconsistent with the best chain after a tip reorg).
    pub height_override: Mutex<HashMap<usize, Vec<u8>>>,
    /// Heights for which `getblockhash` answers an internal error (-32603).
    pub hash_fail_heights: Mutex<HashSet<usize>>,
    /// Applied once, right after the next `getbestblockhash` was answered: `reorg(height, blocks)`
    /// (a block that arrives, or a reorganisation, between two calls of a round).
    pub after_best: Mutex<Option<(usize, Vec<Vec<u8>>)>>,
    /// Added to the `height` a verbose `getblockheader` reports (a node whose height is off by one).
    pub height_shift: std::sync::atomic::AtomicI64,
}

impl FakeNode {
    pub fn new(chain: Vec<Vec<u8>>) -> Arc<FakeNode> {
        Arc::new(FakeNode { chain: Mutex::new(chain), ..Default::default() })
    }

    pub fn client(self: &Arc<Self>) -> Arc<RpcClient> {
        Arc::new(RpcClient::new(
            Box::new(self.clone()),
            RpcTuning {
                rate: 100_000.0,
                burst: 100_000.0,
                base_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(2),
                max_attempts: 2,
            },
        ))
    }

    /// Replace everything from `height` up with `blocks` (old ones stay available by hash).
    pub fn reorg(&self, height: usize, blocks: Vec<Vec<u8>>) {
        let mut chain = self.chain.lock().unwrap();
        let old = chain.split_off(height);
        self.stale.lock().unwrap().extend(old);
        chain.extend(blocks);
    }

    pub fn push(&self, raw: Vec<u8>) {
        self.chain.lock().unwrap().push(raw);
    }

    fn handle(&self, request: &Value) -> Value {
        let answer = self.answer(request);
        if request["method"].as_str() == Some("getbestblockhash") {
            if let Some((height, blocks)) = self.after_best.lock().unwrap().take() {
                self.reorg(height, blocks);
            }
        }
        answer
    }

    /// Height of a known block by hash: its place on the chain, or for a stale block, the place
    /// of its first ancestor on the chain plus the distance.
    fn height_of(chain: &[Vec<u8>], stale: &[Vec<u8>], hash: Hash) -> Option<usize> {
        let mut hash = hash;
        let mut distance = 0;
        loop {
            if let Some(i) = chain.iter().position(|raw| block_hash(raw) == hash) {
                return Some(i + distance);
            }
            let raw = stale.iter().find(|raw| block_hash(raw) == hash)?;
            hash = raw[4..36].try_into().unwrap();
            distance += 1;
        }
    }

    fn answer(&self, request: &Value) -> Value {
        let id = request["id"].clone();
        let method = request["method"].as_str().unwrap_or("").to_string();
        self.methods.lock().unwrap().push(method.clone());
        let params = &request["params"];
        if method == "getblock" {
            if let Some(hook) = self.on_getblock.lock().unwrap().as_mut() {
                hook();
            }
        }
        let ok = |result: Value| json!({"jsonrpc":"2.0","result":result,"id":id});
        let err = |code: i64, message: &str| {
            json!({"jsonrpc":"2.0","error":{"code":code,"message":message},"id":id})
        };
        if let Some((code, message)) = self.forced.lock().unwrap().get(&method) {
            return err(*code, message);
        }
        if method == "getblockchaininfo" {
            return match *self.ibd.lock().unwrap() {
                Some(ibd) => {
                    let mut info = json!({"initialblockdownload": ibd});
                    if let Some(b) = *self.info_blocks.lock().unwrap() {
                        info["blocks"] = json!(b);
                    }
                    if let Some(h) = *self.info_headers.lock().unwrap() {
                        info["headers"] = json!(h);
                    }
                    ok(info)
                }
                None => err(-32601, "Method not found"),
            };
        }
        let chain = self.chain.lock().unwrap();
        match method.as_str() {
            "getblockcount" => ok(json!(chain.len() - 1)),
            "getbestblockhash" => {
                ok(json!(to_display_hex(&block_hash(chain.last().expect("chain")))))
            }
            "getblockhash" => {
                let height = params[0].as_u64().map(|h| h as usize);
                if height.is_some_and(|h| self.hash_fail_heights.lock().unwrap().contains(&h)) {
                    return err(-32603, "internal");
                }
                if let Some(raw) = height.and_then(|h| self.height_override.lock().unwrap().get(&h).cloned()) {
                    return ok(json!(to_display_hex(&block_hash(&raw))));
                }
                match height.and_then(|h| chain.get(h)) {
                    Some(raw) => ok(json!(to_display_hex(&block_hash(raw)))),
                    None => err(-5, "Block not found"),
                }
            }
            "getblock" => {
                if let Some(raw) = self.getblock_override.lock().unwrap().as_ref() {
                    return ok(json!(hex::encode(raw)));
                }
                let wanted = params[0].as_str().and_then(from_display_hex);
                let stale = self.stale.lock().unwrap();
                let found = chain
                    .iter()
                    .chain(stale.iter())
                    .enumerate()
                    .find(|(_, raw)| Some(sha256d(&raw[..80])) == wanted);
                match found {
                    Some((i, _)) if i < chain.len() && self.missing_heights.lock().unwrap().contains(&i) => {
                        err(-5, "Block not found")
                    }
                    // Like the real node: no body for the genesis block.
                    Some((_, raw)) if wanted != Some(block_hash(&chain[0])) => ok(json!(hex::encode(raw))),
                    _ => err(-5, "Block not found"),
                }
            }
            "getblockheader" => {
                let wanted = params[0].as_str().and_then(from_display_hex);
                let stale = self.stale.lock().unwrap();
                let found = chain.iter().chain(stale.iter()).find(|raw| Some(sha256d(&raw[..80])) == wanted);
                match found {
                    // Like the real node: verbose unless `false` is given.
                    Some(raw) if params[1].as_bool() != Some(false) => {
                        let hash = block_hash(raw);
                        let height = Self::height_of(&chain, &stale, hash)
                            .map(|h| (h as i64 + self.height_shift.load(Ordering::Relaxed)).max(0) as u64);
                        let time = u32::from_le_bytes(raw[68..72].try_into().unwrap());
                        ok(json!({
                            "hash": to_display_hex(&hash),
                            "height": height,
                            "time": time,
                            "previousblockhash": to_display_hex(&raw[4..36].try_into().unwrap()),
                        }))
                    }
                    Some(raw) => ok(json!(hex::encode(&raw[..80]))),
                    None => err(-5, "Block not found"),
                }
            }
            "getrawmempool" => ok(json!(
                self.mempool.lock().unwrap().iter().map(|(id, _)| to_display_hex(id)).collect::<Vec<_>>()
            )),
            "getrawtransaction" => {
                let wanted = params[0].as_str().and_then(from_display_hex);
                let pool = self.mempool.lock().unwrap();
                match pool.iter().find(|(id, _)| Some(*id) == wanted) {
                    Some((_, raw)) => ok(json!(hex::encode(raw))),
                    None => err(-5, "No such mempool transaction"),
                }
            }
            "sendrawtransaction" => {
                let text = params[0].as_str().unwrap_or("").to_string();
                if text == "bad" {
                    return err(-26, "bad-txns-inputs-missingorspent");
                }
                self.sent.lock().unwrap().push(text.clone());
                // A real transaction enters the node's mempool and comes back under its own id.
                let parsed = hex::decode(&text).ok().and_then(|raw| crate::block::parse_transaction(&raw).ok());
                match parsed {
                    Some((_, id)) => {
                        let raw = hex::decode(&text).unwrap();
                        self.mempool.lock().unwrap().push((id, raw));
                        ok(json!(to_display_hex(&id)))
                    }
                    None => ok(json!("ab".repeat(32))),
                }
            }
            "estimatesmartfee" => ok(json!({"feerate": 0.0001, "blocks": 2})),
            _ => err(-32601, "Method not found"),
        }
    }
}

#[async_trait]
impl Transport for Arc<FakeNode> {
    async fn post(&self, body: &[u8]) -> Result<HttpReply, TransportError> {
        let request: Value = serde_json::from_slice(body).map_err(|e| TransportError::Io(e.to_string()))?;
        if self.slow.load(Ordering::Relaxed) {
            tokio::task::yield_now().await;
        }
        if let Some(call) = request.as_object().and_then(|c| c.get("method")).and_then(Value::as_str) {
            if self.dropped.lock().unwrap().contains(call) {
                self.methods.lock().unwrap().push(call.to_string());
                return Err(TransportError::Io("connection reset".into()));
            }
        }
        let delay = self.getblock_delay_ms.load(Ordering::Relaxed);
        if delay > 0 && request.get("method").and_then(Value::as_str) == Some("getblock") {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        let answer = match &request {
            Value::Array(items) => Value::Array(items.iter().map(|r| self.handle(r)).collect()),
            single => self.handle(single),
        };
        Ok(HttpReply { status: 200, body: serde_json::to_vec(&answer).unwrap() })
    }
}

/// A core over a fresh database and the fake node.
pub fn new_core(node: &Arc<FakeNode>) -> (Arc<crate::chain::Core>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(crate::store::SledStore::open(dir.path()).unwrap());
    let core = crate::chain::Core::new(store, node.client(), Arc::new(crate::status::Shared::new()));
    (core, dir)
}
