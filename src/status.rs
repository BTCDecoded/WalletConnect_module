//! Shared progress and the status file (contract v1).
//!
//! The status file never holds addresses, script hashes, transaction ids, client addresses or
//! credentials.

use crate::config::Config;
use anyhow::Result;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const INDEX_ENGINE: &str = "compact-index 2";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Starting,
    Backfill,
    Following,
    WaitingForNode,
    Error,
}

#[derive(Debug, Clone)]
pub struct ClientInfo {
    pub id: u64,
    pub client: String,
    /// `device`, `lan` or `other`.
    pub from: String,
    pub since: u64,
}

#[derive(Debug, Clone)]
pub struct Progress {
    pub phase: Phase,
    pub node_reachable: bool,
    /// The node reports initial block download (last check, made when the index caught up).
    pub node_syncing: bool,
    pub node_height: u64,
    pub indexed_height: Option<u64>,
    pub target_height: u64,
    /// Smoothed blocks per second.
    pub blocks_per_s: f64,
    pub error: Option<String>,
    /// The node does not have this block yet (it is below the node's own block count); the
    /// index waits for it.
    pub waiting_block: Option<u64>,
    /// The missing block has been missing long enough on a node that is not syncing: `error`
    /// holds the plain message and `phase` is `Error`.
    pub hole_failed: bool,
    /// Index reached the node's tip at least once in this run.
    pub ready_latched: bool,
    pub db_bytes: u64,
    pub electrum_listening: bool,
    pub clients: Vec<ClientInfo>,
}

impl Progress {
    fn new() -> Self {
        Self {
            phase: Phase::Starting,
            node_reachable: false,
            node_syncing: false,
            node_height: 0,
            indexed_height: None,
            target_height: 0,
            blocks_per_s: 0.0,
            error: None,
            waiting_block: None,
            hole_failed: false,
            ready_latched: false,
            db_bytes: 0,
            electrum_listening: false,
            clients: Vec::new(),
        }
    }

    fn behind(&self) -> u64 {
        match self.indexed_height {
            Some(h) => self.target_height.saturating_sub(h),
            None => self.target_height + 1,
        }
    }

    /// Top-level `state` of the contract.
    pub fn state(&self) -> &'static str {
        match self.phase {
            Phase::Error => "error",
            Phase::WaitingForNode => "node_unreachable",
            Phase::Starting => "starting",
            Phase::Backfill | Phase::Following => {
                if self.ready_latched && self.behind() <= 3 {
                    "ready"
                } else {
                    "syncing"
                }
            }
        }
    }
}

/// Progress shared between the sync loop, the status writer and the Electrum part.
pub struct Shared {
    inner: Mutex<Progress>,
    pub started: Instant,
    /// Follows `ready_latched`; the Electrum listener opens and closes with it.
    ready: tokio::sync::watch::Sender<bool>,
    /// Fired when the top-level state changes (the status writer writes at once).
    pub changed: tokio::sync::Notify,
}

impl Default for Shared {
    fn default() -> Self {
        Self::new()
    }
}

impl Shared {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Progress::new()),
            started: Instant::now(),
            ready: tokio::sync::watch::channel(false).0,
            changed: tokio::sync::Notify::new(),
        }
    }

    pub fn update<R>(&self, f: impl FnOnce(&mut Progress) -> R) -> R {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let before = guard.state();
        let was_ready = guard.ready_latched;
        let result = f(&mut guard);
        if guard.ready_latched != was_ready {
            self.ready.send_replace(guard.ready_latched);
        }
        if guard.state() != before {
            self.changed.notify_one();
        }
        result
    }

    /// A receiver that follows `ready_latched`.
    pub fn ready_watch(&self) -> tokio::sync::watch::Receiver<bool> {
        self.ready.subscribe()
    }

    pub fn snapshot(&self) -> Progress {
        self.update(|p| p.clone())
    }

    /// For the Electrum listener: whether it accepts wallets, and the connected clients.
    pub fn set_electrum(&self, listening: bool, clients: Vec<ClientInfo>) {
        self.update(|p| {
            p.electrum_listening = listening;
            p.clients = clients;
        });
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Build the status document.
pub fn status_json(progress: &Progress, config: &Config, now: u64) -> Value {
    let behind = progress.behind();
    let eta = if progress.blocks_per_s > 0.01 && behind > 0 {
        Some((behind as f64 / progress.blocks_per_s).round() as u64)
    } else if behind == 0 {
        Some(0)
    } else {
        None
    };
    let pct = match progress.indexed_height {
        _ if progress.target_height == 0 && progress.indexed_height.is_some() => 100.0,
        Some(h) if progress.target_height > 0 => {
            (h as f64 / progress.target_height as f64 * 100.0).min(100.0)
        }
        _ => 0.0,
    };
    let index_state = match progress.phase {
        Phase::WaitingForNode | Phase::Starting | Phase::Error => "waiting_for_node",
        // The node's own chain has a hole the index waits for.
        _ if progress.waiting_block.is_some() => "waiting_for_node",
        // Caught up with what the node has, but the node itself is still syncing.
        _ if behind <= 3 && progress.node_syncing && !progress.ready_latched => "waiting_for_node",
        _ if behind > 3 => "backfill",
        _ => "following",
    };
    let clients: Vec<Value> = progress
        .clients
        .iter()
        .map(|c| json!({"id": c.id, "client": c.client, "from": c.from, "since": c.since}))
        .collect();
    json!({
        "v": 1,
        "version": VERSION,
        "index_engine": INDEX_ENGINE,
        "pid": std::process::id(),
        "updated": now,
        "state": progress.state(),
        "error": progress.error,
        "node": {
            "reachable": progress.node_reachable,
            "height": progress.node_height,
            "syncing": progress.node_syncing,
        },
        "index": {
            "indexed_height": progress.indexed_height.unwrap_or(0),
            "target_height": progress.target_height,
            "state": index_state,
            "pct": (pct * 10.0).round() / 10.0,
            "blocks_per_s": (progress.blocks_per_s * 10.0).round() / 10.0,
            "eta_s": eta,
            "db_bytes": progress.db_bytes,
        },
        "electrum": {
            "listening": progress.electrum_listening,
            "listen": config.electrum.listen,
            "scope": config.electrum.scope.as_str(),
            "max_clients": config.electrum.max_clients,
            "clients": clients,
        },
    })
}

/// Write `value` to `path` through a temp file and a rename.
pub fn write_atomic(path: &Path, value: &Value) -> Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(value)?)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config::parse(
            "network=\"testnet4\"\ndata_dir=\"/d\"\nstatus_file=\"/s\"\n[node]\nrpc_url=\"http://h:1\"\nrpc_user=\"u\"\nrpc_password=\"p\"\n",
        )
        .unwrap()
    }

    #[test]
    fn shape_matches_the_contract() {
        let shared = Shared::new();
        shared.update(|p| {
            p.phase = Phase::Backfill;
            p.node_reachable = true;
            p.node_height = 1000;
            p.target_height = 1000;
            p.indexed_height = Some(100);
            p.blocks_per_s = 50.0;
            p.db_bytes = 77;
        });
        let v = status_json(&shared.snapshot(), &config(), 1731360000);
        assert_eq!(v["v"], 1);
        assert_eq!(v["state"], "syncing");
        assert_eq!(v["error"], Value::Null);
        assert_eq!(v["index"]["state"], "backfill");
        assert_eq!(v["index"]["pct"], 10.0);
        assert_eq!(v["index"]["eta_s"], 18);
        assert_eq!(v["index"]["db_bytes"], 77);
        assert_eq!(v["electrum"]["listening"], false);
        assert_eq!(v["electrum"]["clients"], json!([]));
        assert_eq!(v["electrum"]["scope"], "lan");
        assert_eq!(v["node"]["syncing"], false);
        for key in ["pid", "updated", "index_engine", "version", "node"] {
            assert!(v.get(key).is_some(), "{key}");
        }
    }

    #[test]
    fn ready_needs_the_latch_and_a_small_gap() {
        let shared = Shared::new();
        shared.update(|p| {
            p.phase = Phase::Following;
            p.target_height = 50;
            p.indexed_height = Some(50);
        });
        assert_eq!(shared.snapshot().state(), "syncing");
        shared.update(|p| p.ready_latched = true);
        assert_eq!(shared.snapshot().state(), "ready");
        shared.update(|p| p.phase = Phase::WaitingForNode);
        assert_eq!(shared.snapshot().state(), "node_unreachable");
    }

    #[test]
    fn atomic_write_replaces_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("status.json");
        write_atomic(&path, &json!({"a": 1})).unwrap();
        write_atomic(&path, &json!({"a": 2})).unwrap();
        let back: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(back["a"], 2);
        assert!(!dir.path().join("status.json.tmp").exists());
    }
}
