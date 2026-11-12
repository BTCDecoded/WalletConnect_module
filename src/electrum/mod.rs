//! The Electrum protocol 1.4 over plain TCP: newline-delimited JSON-RPC 2.0.
//!
//! Script hashes arrive and leave as 64 hex characters, which is `hex::encode` of the index
//! byte-reversed `sha256(scriptPubKey)` (see `chain.rs`); transaction ids and merkle
//! branch hashes use the display (reversed) hex. Nothing here logs addresses, script hashes,
//! transaction ids, request bodies or peer addresses.

pub mod merkle;
pub mod methods;
pub mod protocol;
pub mod session;

use crate::block::to_display_hex;
use crate::chain::{Chain, Header};
use crate::status::{ClientInfo, Shared, unix_now};
use blvm_protocol::Hash;
use protocol::RpcError;
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub const MAX_LINE: usize = 4 * 1024 * 1024;
pub const MAX_SUBSCRIPTIONS: usize = 20_000;
pub const MAX_HEADERS: u64 = 2016;
/// Most history entries (confirmed plus unconfirmed) one script hash may have before the server
/// refuses to answer for it (`get_history`, `get_mempool`, `listunspent`, `get_balance`,
/// `subscribe`).
pub const MAX_HISTORY: usize = 20_000;
/// Longest batch of requests in one line; a longer one gets a single error.
pub const MAX_BATCH_ITEMS: usize = 100;
/// A session may name a different `cp_height` this often per minute.
pub const CP_CHANGES_PER_MINUTE: usize = 6;
/// Merkle trees over the headers kept for checkpoint proofs.
const TREE_CACHE: usize = 3;
pub const IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);

/// Where a peer connects from, for the client list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Device,
    Lan,
    Other,
}

impl Origin {
    pub fn as_str(self) -> &'static str {
        match self {
            Origin::Device => "device",
            Origin::Lan => "lan",
            Origin::Other => "other",
        }
    }
}

/// A cached merkle tree over the header hashes `0..=cp_height`.
struct TreeCache {
    cp_height: u64,
    cp_hash: Hash,
    levels: Arc<Vec<Vec<Hash>>>,
}

struct Registry {
    next_id: u64,
    clients: Vec<ClientInfo>,
}

/// State shared by all connections.
pub struct Hub {
    pub chain: Chain,
    shared: Arc<Shared>,
    max_clients: usize,
    registry: Mutex<Registry>,
    listening: AtomicBool,
    /// Newest first, at most [`TREE_CACHE`].
    trees: Mutex<VecDeque<TreeCache>>,
    /// History entries per script hash (see [`MAX_HISTORY`]).
    pub max_history: usize,
}

impl Hub {
    pub fn new(chain: Chain, shared: Arc<Shared>, max_clients: usize) -> Arc<Hub> {
        Self::with_max_history(chain, shared, max_clients, MAX_HISTORY)
    }

    pub fn with_max_history(
        chain: Chain,
        shared: Arc<Shared>,
        max_clients: usize,
        max_history: usize,
    ) -> Arc<Hub> {
        Arc::new(Hub {
            chain: chain.with_max_history(max_history),
            shared,
            max_clients,
            registry: Mutex::new(Registry { next_id: 1, clients: Vec::new() }),
            listening: AtomicBool::new(false),
            trees: Mutex::new(VecDeque::new()),
            max_history,
        })
    }

    fn registry(&self) -> std::sync::MutexGuard<'_, Registry> {
        self.registry.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn publish(&self, registry: &Registry) {
        self.shared
            .set_electrum(self.listening.load(Ordering::Relaxed), registry.clients.clone());
    }

    pub fn set_listening(&self, listening: bool) {
        self.listening.store(listening, Ordering::Relaxed);
        let registry = self.registry();
        self.publish(&registry);
    }

    /// Register a connection; `None` when `max_clients` is reached.
    pub fn add_client(&self, from: Origin) -> Option<u64> {
        let mut registry = self.registry();
        if registry.clients.len() >= self.max_clients {
            return None;
        }
        let id = registry.next_id;
        registry.next_id += 1;
        registry.clients.push(ClientInfo {
            id,
            client: "unknown".into(),
            from: from.as_str().into(),
            since: unix_now(),
        });
        self.publish(&registry);
        Some(id)
    }

    pub fn rename_client(&self, id: u64, name: &str) {
        let mut registry = self.registry();
        if let Some(client) = registry.clients.iter_mut().find(|c| c.id == id) {
            client.client = name.to_string();
        }
        self.publish(&registry);
    }

    pub fn client_name(&self, id: u64) -> String {
        let registry = self.registry();
        registry
            .clients
            .iter()
            .find(|c| c.id == id)
            .map_or_else(String::new, |c| c.client.clone())
    }

    pub fn remove_client(&self, id: u64) {
        let mut registry = self.registry();
        registry.clients.retain(|c| c.id != id);
        self.publish(&registry);
    }

    pub fn client_count(&self) -> usize {
        self.registry().clients.len()
    }

    /// Levels of the merkle tree over header hashes `0..=cp_height` (the last few trees are
    /// cached). Blocking: reads every header the first time. The tree is built without any lock
    /// held, so a slow build does not stop other sessions.
    pub fn header_tree(&self, cp_height: u64) -> Result<Arc<Vec<Vec<Hash>>>, RpcError> {
        let cp_header = self
            .chain
            .header(cp_height)
            .map_err(index_err)?
            .ok_or_else(|| RpcError::bad_request(format!("cp_height {cp_height} is above the indexed tip")))?;
        let cp_hash = crate::block::header_hash(&cp_header);
        {
            let cache = self.trees.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = cache.iter().find(|e| e.cp_height == cp_height && e.cp_hash == cp_hash) {
                return Ok(entry.levels.clone());
            }
        }
        let mut leaves = Vec::with_capacity(cp_height as usize + 1);
        for height in 0..=cp_height {
            let header = self
                .chain
                .header(height)
                .map_err(index_err)?
                .ok_or_else(|| RpcError::internal("header missing from the index"))?;
            leaves.push(crate::block::header_hash(&header));
        }
        let levels = Arc::new(merkle::levels(&leaves));
        let mut cache = self.trees.lock().unwrap_or_else(|p| p.into_inner());
        cache.retain(|e| !(e.cp_height == cp_height && e.cp_hash == cp_hash));
        cache.push_front(TreeCache { cp_height, cp_hash, levels: levels.clone() });
        cache.truncate(TREE_CACHE);
        Ok(levels)
    }

    #[cfg(test)]
    pub fn cached_trees(&self) -> Vec<u64> {
        self.trees.lock().unwrap().iter().map(|e| e.cp_height).collect()
    }
}

pub fn index_err(e: anyhow::Error) -> RpcError {
    if e.downcast_ref::<crate::chain::HistoryTooLarge>().is_some() {
        return history_too_large();
    }
    chain_err(&e, "index read failed")
}

/// An error of a read that goes to the node: a session over its block-read budget gets a plain
/// refusal (the connection stays), anything else the given internal error.
pub fn chain_err(e: &anyhow::Error, fallback: &'static str) -> RpcError {
    if e.is::<crate::chain::FetchBudgetExceeded>() {
        return RpcError::bad_request("too many block reads; slow down");
    }
    RpcError::internal(fallback)
}

/// Run a blocking read or CPU-heavy job off the async runtime.
pub async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, RpcError> + Send + 'static,
) -> Result<T, RpcError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| RpcError::internal("internal error"))?
}

pub fn header_json(height: u64, header: &Header) -> serde_json::Value {
    serde_json::json!({"height": height, "hex": hex::encode(header)})
}

/// The history of one script as Electrum reports it.
pub struct History {
    /// `(tx_hash, height)` in index order.
    pub confirmed: Vec<(String, u64)>,
    /// `(tx_hash, height 0 or -1, fee)` sorted by `tx_hash`.
    pub mempool: Vec<(String, i64, u64)>,
}

pub fn history_too_large() -> RpcError {
    RpcError::bad_request("history too large")
}

pub fn is_history_too_large(error: &RpcError) -> bool {
    let want = history_too_large();
    error.code == want.code && error.message == want.message
}

impl History {
    /// Read the history of a script. A script with more than `max_entries` entries (or one that
    /// is paid at too many heights to look at) is refused with "history too large" without
    /// fetching thousands of blocks. Fees are worked out only when `with_fees` is set (listing
    /// calls); a status hash does not need them.
    pub async fn read(
        chain: &Chain,
        script_hash: &Hash,
        max_entries: usize,
        with_fees: bool,
    ) -> Result<History, RpcError> {
        let view = chain.view(script_hash, with_fees).await.map_err(index_err)?;
        let confirmed: Vec<(String, u64)> = view
            .state
            .history
            .iter()
            .map(|h| (to_display_hex(&h.txid), h.height))
            .collect();
        let known: HashSet<&str> = confirmed.iter().map(|(t, _)| t.as_str()).collect();
        let mut mempool: Vec<(String, i64, u64)> = view
            .mempool
            .iter()
            .map(|e| (to_display_hex(&e.txid), if e.has_unconfirmed_inputs { -1 } else { 0 }, e.fee))
            // A block can land between the two reads: do not list a transaction twice.
            .filter(|(tx, _, _)| !known.contains(tx.as_str()))
            .collect();
        mempool.sort();
        if confirmed.len() + mempool.len() > max_entries {
            return Err(history_too_large());
        }
        Ok(History { confirmed, mempool })
    }

    /// Hex SHA-256 of `"<tx_hash>:<height>:"` for every entry; `None` for an empty history.
    pub fn status(&self) -> Option<String> {
        if self.confirmed.is_empty() && self.mempool.is_empty() {
            return None;
        }
        let mut hasher = Sha256::new();
        for (tx, height) in &self.confirmed {
            hasher.update(format!("{tx}:{height}:").as_bytes());
        }
        for (tx, height, _) in &self.mempool {
            hasher.update(format!("{tx}:{height}:").as_bytes());
        }
        Some(hex::encode(hasher.finalize()))
    }

    pub fn mempool_json(&self) -> Vec<serde_json::Value> {
        self.mempool
            .iter()
            .map(|(tx, height, fee)| serde_json::json!({"tx_hash": tx, "height": height, "fee": fee}))
            .collect()
    }

    pub fn full_json(&self) -> serde_json::Value {
        let mut out: Vec<serde_json::Value> = self
            .confirmed
            .iter()
            .map(|(tx, height)| serde_json::json!({"tx_hash": tx, "height": height}))
            .collect();
        out.extend(self.mempool_json());
        serde_json::Value::Array(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripthash_vector_from_the_protocol_documentation() {
        let script = hex::decode("76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac").unwrap();
        // The byte-reversed digest; its plain hex is the wire form.
        assert_eq!(
            hex::encode(crate::block::script_hash(&script)),
            "8b01df4e368ea28f8dc0423bcf7a4923e3a12d307c875e47a0cfbf90b5c39161"
        );
    }

    #[test]
    fn status_hash_of_a_hand_made_history() {
        let t1 = "aa".repeat(32);
        let t2 = "bb".repeat(32);
        let t3 = "cc".repeat(32);
        let history = History {
            confirmed: vec![(t1.clone(), 100), (t2.clone(), 101)],
            mempool: vec![(t3.clone(), -1, 250)],
        };
        let text = format!("{t1}:100:{t2}:101:{t3}:-1:");
        assert_eq!(history.status(), Some(hex::encode(Sha256::digest(text.as_bytes()))));
        let empty = History { confirmed: vec![], mempool: vec![] };
        assert_eq!(empty.status(), None);
        let json = history.full_json();
        assert_eq!(json[1]["height"], 101);
        assert_eq!(json[2], serde_json::json!({"tx_hash": t3, "height": -1, "fee": 250}));
    }
}
