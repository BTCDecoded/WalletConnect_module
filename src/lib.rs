//! blvm-wallet-gateway: reads a node over JSON-RPC, keeps a compact address index (tiny
//! prefix-and-height rows; details are read back from the node's blocks) and exposes it
//! through [`Chain`].
//!
//! It never creates wallets and never touches private keys, seeds or signing.

pub mod block;
pub mod chain;
pub mod config;
pub mod electrum;
pub mod mempool;
pub mod rpc;
pub mod server;
pub mod status;
pub mod store;
pub mod sync;
pub mod watch;

#[cfg(test)]
mod index_tests;
#[cfg(test)]
mod testutil;

pub use chain::{Chain, ChainEvent, Header, HistoryTx, MempoolEntry, TxState, Utxo};
pub use config::Config;

use anyhow::Result;
use chain::Core;
use rpc::RpcClient;
use status::{Shared, status_json, unix_now, write_atomic};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use store::SledStore;
use sync::{SyncTuning, Syncer};
use tokio::task::JoinHandle;

/// A running gateway core: sync loop and status writer.
pub struct Gateway {
    config: Arc<Config>,
    core: Arc<Core>,
    stop: Arc<AtomicBool>,
    tasks: Vec<JoinHandle<()>>,
}

impl Gateway {
    /// Open the database and start the sync loop and the status writer.
    pub fn start(config: Config) -> Result<Gateway> {
        std::fs::create_dir_all(&config.data_dir)?;
        if let Some(parent) = config.status_file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let shared = Arc::new(Shared::new());
        let store = match SledStore::open_with_cache(&config.data_dir.join("index"), config.index.cache_mb) {
            Ok(store) => Arc::new(store),
            Err(e) => {
                // An index in another format is never touched: say so in the status file (state
                // `error`) and stop. The user deletes the index folder and starts again.
                if e.downcast_ref::<store::IndexFormatChanged>().is_some()
                    || e.downcast_ref::<store::IndexDamaged>().is_some()
                {
                    let text = e.to_string();
                    shared.update(|p| {
                        p.phase = status::Phase::Error;
                        p.error = Some(text);
                    });
                    let doc = status_json(&shared.snapshot(), &config, unix_now());
                    if let Err(w) = write_atomic(&config.status_file, &doc) {
                        tracing::warn!("status file: {w}");
                    }
                }
                return Err(e);
            }
        };
        let (client, _) = RpcClient::from_config(&config.node)?;
        let core = Core::with_block_cache(
            store,
            Arc::new(client),
            shared,
            (config.index.block_cache_mb as usize).saturating_mul(1024 * 1024),
        );
        let stop = Arc::new(AtomicBool::new(false));
        let config = Arc::new(config);
        let tuning = SyncTuning {
            serve_during_node_sync: config.electrum.serve_during_node_sync,
            ..SyncTuning::default()
        };
        let syncer = Syncer::new(core.clone(), stop.clone(), tuning);
        let sync_task = tokio::spawn(async move { syncer.run().await });
        let status_task = tokio::spawn(status_loop(core.clone(), config.clone()));
        Ok(Gateway {
            config,
            core,
            stop,
            tasks: vec![sync_task, status_task],
        })
    }

    pub fn chain(&self) -> Chain {
        Chain::new(self.core.clone())
    }

    /// Progress and status shared with the Electrum part (`set_electrum`).
    pub fn shared(&self) -> Arc<Shared> {
        self.core.shared.clone()
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Stop the tasks, flush the database and write a last status file.
    pub async fn shutdown(self) {
        self.stop.store(true, Ordering::Relaxed);
        for task in &self.tasks {
            task.abort();
        }
        if let Err(e) = self.core.store.flush() {
            tracing::warn!("flush on shutdown failed: {e}");
        }
        write_status(&self.core, &self.config);
    }
}

fn write_status(core: &Core, config: &Config) {
    let progress = core.shared.snapshot();
    let doc = status_json(&progress, config, unix_now());
    if let Err(e) = write_atomic(&config.status_file, &doc) {
        tracing::warn!("status file: {e}");
    }
}

async fn status_loop(core: Arc<Core>, config: Arc<Config>) {
    let mut last_size: Option<Instant> = None;
    loop {
        if last_size.is_none_or(|t| t.elapsed() >= Duration::from_secs(10)) {
            let store = core.store.clone();
            let bytes = tokio::task::spawn_blocking(move || store.size_on_disk())
                .await
                .unwrap_or(0);
            core.shared.update(|p| p.db_bytes = bytes);
            last_size = Some(Instant::now());
        }
        write_status(&core, &config);
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            _ = core.shared.changed.notified() => { tokio::time::sleep(Duration::from_millis(100)).await; }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_index_in_the_old_format_stops_the_start_with_an_error_status() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        {
            // What the sled engine left behind.
            std::fs::create_dir_all(data.join("index")).unwrap();
            std::fs::write(data.join("index/conf"), b"segment_size: 524288").unwrap();
            std::fs::write(data.join("index/db"), [7u8; 64]).unwrap();
        }
        let config = Config::parse(&format!(
            "network=\"testnet4\"\ndata_dir=\"{}\"\nstatus_file=\"{}\"\n[node]\nrpc_url=\"http://127.0.0.1:1\"\nrpc_user=\"u\"\nrpc_password=\"p\"\n",
            data.display(),
            dir.path().join("status.json").display()
        ))
        .unwrap();
        let error = Gateway::start(config).err().expect("refused at start");
        assert!(error.to_string().contains("index format changed, rebuild the index"), "{error:#}");
        let status: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.path().join("status.json")).unwrap()).unwrap();
        assert_eq!(status["state"], "error");
        assert_eq!(status["index_engine"], "compact-index 2");
        assert!(status["error"].as_str().unwrap().contains("rebuild the index"));
        // Nothing was deleted.
        let mut names: Vec<_> =
            std::fs::read_dir(data.join("index")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        assert_eq!(names, ["conf", "db"]);
    }
}
