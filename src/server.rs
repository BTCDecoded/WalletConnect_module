//! The Electrum TCP listener: access scope, client limit, one task per connection.
//!
//! Peer addresses are used to decide admission and the `device`/`lan`/`other` label, and are
//! never stored or logged.

use crate::chain::Chain;
use crate::config::{ElectrumConfig, Scope};
use crate::electrum::{Hub, Origin, session};
use crate::status::Shared;
use anyhow::{Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

fn v4_is_lan(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private() // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local() // 169.254/16
        || (o[0] == 100 && (o[1] & 0xc0) == 0x40) // 100.64.0.0/10
}

fn v6_is_lan(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    (first & 0xfe00) == 0xfc00 // unique-local fc00::/7
        || (first & 0xffc0) == 0xfe80 // link-local fe80::/10
}

/// Where a peer address counts as coming from.
pub fn classify(ip: IpAddr) -> Origin {
    match ip.to_canonical() {
        ip if ip.is_loopback() => Origin::Device,
        IpAddr::V4(v4) if v4_is_lan(v4) => Origin::Lan,
        IpAddr::V6(v6) if v6_is_lan(v6) => Origin::Lan,
        _ => Origin::Other,
    }
}

/// May a peer from `origin` connect under `scope`?
pub fn allowed(scope: Scope, origin: Origin) -> bool {
    match scope {
        Scope::Device => origin == Origin::Device,
        Scope::Lan => origin != Origin::Other,
        Scope::Anywhere => true,
    }
}

/// A running listener (it opens the port only once the index is ready).
pub struct ElectrumServer {
    hub: Arc<Hub>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl ElectrumServer {
    /// Wait for the index, bind `config.listen` and serve until [`ElectrumServer::stop`].
    pub fn spawn(chain: Chain, shared: Arc<Shared>, config: ElectrumConfig) -> ElectrumServer {
        Self::spawn_with(chain, shared, config, None, None)
    }

    fn spawn_with(
        chain: Chain,
        shared: Arc<Shared>,
        config: ElectrumConfig,
        listener: Option<TcpListener>,
        peer_override: Option<IpAddr>,
    ) -> ElectrumServer {
        let hub = Hub::new(chain.clone(), shared, config.max_clients);
        let (stop, stop_rx) = watch::channel(false);
        let task_hub = hub.clone();
        let task = tokio::spawn(async move {
            if let Err(e) = serve(chain, task_hub, config, listener, peer_override, stop_rx).await {
                tracing::error!("electrum listener: {e:#}");
            }
        });
        ElectrumServer { hub, stop, task }
    }

    pub fn client_count(&self) -> usize {
        self.hub.client_count()
    }

    /// Close the listener and every connection, and report not listening.
    pub async fn stop(self) {
        let _ = self.stop.send(true);
        self.task.abort();
        self.hub.set_listening(false);
    }
}

/// Wait until the ready flag is `want`; `false` when the flag's source is gone.
async fn until(ready: &mut watch::Receiver<bool>, want: bool) -> bool {
    ready.wait_for(|r| *r == want).await.is_ok()
}

async fn serve(
    chain: Chain,
    hub: Arc<Hub>,
    config: ElectrumConfig,
    listener: Option<TcpListener>,
    peer_override: Option<IpAddr>,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let mut ready = chain.ready_watch();
    let mut first_listener = listener;
    // One round per time the index is ready: the port is open only while it is. When the index
    // stops being ready (it no longer matches the node) the port closes and every client is
    // dropped; it opens again once the index is ready again.
    loop {
        // A half-built index would show wrong balances: wait until it has reached the tip.
        tokio::select! {
            alive = until(&mut ready, true) => { if !alive { return Ok(()); } }
            _ = stop.changed() => return Ok(()),
        }
        let listener = match first_listener.take() {
            Some(l) => l,
            None => TcpListener::bind(&config.listen)
                .await
                .with_context(|| format!("binding {}", config.listen))?,
        };
        // Sessions of this round end when this sender is dropped or fires.
        let (round_tx, round_rx) = watch::channel(false);
        hub.set_listening(true);
        tracing::info!("electrum server listening (scope {})", config.scope.as_str());
        loop {
            let (stream, peer) = tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!("accept failed: {}", e.kind());
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                },
                alive = until(&mut ready, false) => {
                    if !alive {
                        return Ok(());
                    }
                    break;
                }
                _ = stop.changed() => return Ok(()),
            };
            let origin = classify(peer_override.unwrap_or_else(|| peer.ip()));
            if !allowed(config.scope, origin) {
                continue; // dropped at once, no reply
            }
            let Some(id) = hub.add_client(origin) else {
                continue; // at max_clients
            };
            tracing::info!("client connected from {}", origin.as_str());
            tokio::spawn(session::run(stream, hub.clone(), id, round_rx.clone()));
        }
        drop(listener);
        let _ = round_tx.send(true);
        hub.set_listening(false);
        tracing::warn!("electrum server closed: the index is not ready");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::Core;
    use crate::status::Shared;
    use crate::store::SledStore;
    use crate::sync::{Step, SyncTuning, Syncer};
    use crate::testutil::*;
    use serde_json::{Value, json};
    use std::sync::atomic::AtomicBool;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn scope_classification_table() {
        use Origin::*;
        let table = [
            ("127.0.0.1", Device),
            ("127.9.9.9", Device),
            ("::1", Device),
            ("::ffff:127.0.0.1", Device),
            ("10.1.2.3", Lan),
            ("172.16.0.1", Lan),
            ("172.31.255.255", Lan),
            ("192.168.1.20", Lan),
            ("169.254.7.7", Lan),
            ("100.64.0.1", Lan),
            ("100.127.255.254", Lan),
            ("fd12:3456::1", Lan),
            ("fe80::1", Lan),
            ("::ffff:192.168.0.5", Lan),
            ("172.32.0.1", Other),
            ("172.15.0.1", Other),
            ("100.63.255.255", Other),
            ("100.128.0.1", Other),
            ("8.8.8.8", Other),
            ("2001:db8::1", Other),
            ("192.169.0.1", Other),
        ];
        for (text, expected) in table {
            assert_eq!(classify(ip(text)), expected, "{text}");
        }
        assert!(allowed(Scope::Device, Device) && !allowed(Scope::Device, Lan));
        assert!(allowed(Scope::Lan, Device) && allowed(Scope::Lan, Lan) && !allowed(Scope::Lan, Other));
        assert!(allowed(Scope::Anywhere, Other));
    }

    struct Client {
        reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
        writer: tokio::net::tcp::OwnedWriteHalf,
        next: u64,
    }

    impl Client {
        async fn connect(addr: std::net::SocketAddr) -> Client {
            let (r, w) = TcpStream::connect(addr).await.unwrap().into_split();
            Client { reader: BufReader::new(r), writer: w, next: 1 }
        }

        async fn line(&mut self) -> Option<Value> {
            let mut text = String::new();
            let read = tokio::time::timeout(Duration::from_secs(10), self.reader.read_line(&mut text))
                .await
                .expect("timed out waiting for a line")
                .unwrap();
            (read > 0).then(|| serde_json::from_str(&text).unwrap())
        }

        /// Send a request and return its answer (notifications in between are skipped).
        async fn call(&mut self, method: &str, params: Value) -> Value {
            let id = self.next;
            self.next += 1;
            let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
            self.writer.write_all(format!("{request}\n").as_bytes()).await.unwrap();
            loop {
                let answer = self.line().await.expect("connection closed");
                if answer["id"] == id {
                    return answer;
                }
            }
        }

        async fn notification(&mut self, method: &str) -> Value {
            loop {
                let line = self.line().await.expect("connection closed");
                if line["method"] == method {
                    return line["params"].clone();
                }
            }
        }
    }

    struct Rig {
        node: Arc<FakeNode>,
        syncer: Syncer,
        chain: Chain,
        shared: Arc<Shared>,
        _dir: tempfile::TempDir,
    }

    fn rig(blocks: Vec<Vec<u8>>) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let node = FakeNode::new(blocks);
        let store = Arc::new(SledStore::open(dir.path()).unwrap());
        let shared = Arc::new(Shared::new());
        let core = Core::new(store, node.client(), shared.clone());
        let syncer = Syncer::new(core.clone(), Arc::new(AtomicBool::new(false)), SyncTuning::default());
        Rig { node, syncer, chain: Chain::new(core), shared, _dir: dir }
    }

    async fn serve_on(r: &Rig, scope: Scope, max_clients: usize, peer: Option<IpAddr>) -> (ElectrumServer, std::net::SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = ElectrumConfig { listen: addr.to_string(), scope, max_clients, ..ElectrumConfig::default() };
        let server = ElectrumServer::spawn_with(r.chain.clone(), r.shared.clone(), config, Some(listener), peer);
        (server, addr)
    }

    async fn wait_listening(shared: &Shared) {
        for _ in 0..200 {
            if shared.snapshot().electrum_listening {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the server never started listening");
    }

    #[tokio::test]
    async fn serves_a_wallet_end_to_end() {
        let r = rig(extend([0; 32], 0, 4, 0));
        // Not ready yet: nothing listens.
        let (server, addr) = serve_on(&r, Scope::Device, 2, None).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!r.shared.snapshot().electrum_listening);
        assert_eq!(r.syncer.step(true, false).await.unwrap(), Step::Worked);
        r.syncer.step(false, false).await.unwrap();
        wait_listening(&r.shared).await;

        let mut c = Client::connect(addr).await;
        let v = c.call("server.version", json!(["Test Wallet\u{7}", ["1.4", "1.4.2"]])).await;
        assert_eq!(v["result"], json!([format!("blvm-wallet-gateway {}", crate::status::VERSION), "1.4"]));
        let clients = r.shared.snapshot().clients;
        assert_eq!((clients.len(), clients[0].client.as_str(), clients[0].from.as_str()), (1, "Test Wallet", "device"));
        let features = c.call("server.features", json!([])).await;
        let genesis = crate::block::to_display_hex(&block_hash(&r.node.chain.lock().unwrap()[0]));
        assert_eq!(features["result"]["genesis_hash"], genesis);
        assert_eq!(c.call("blockchain.nope", json!([])).await["error"]["code"], -32601);
        assert_eq!(c.call("blockchain.scripthash.get_history", json!(["zz"])).await["error"]["code"], -32602);
        assert_eq!(c.call("server.ping", json!([])).await["result"], Value::Null);

        let tip = c.call("blockchain.headers.subscribe", json!([])).await;
        assert_eq!(tip["result"]["height"], 3);

        // Watch S1; a block that pays it (and spends a coinbase, so it has two transactions).
        let s1 = hex::encode(sh(S1));
        assert_eq!(c.call("blockchain.scripthash.subscribe", json!([s1])).await["result"], Value::Null);
        let prev = block_hash(r.node.chain.lock().unwrap().last().unwrap());
        let coinbase = tx(4, &[], &[(50, S0)]);
        let pay = tx(9, &[([7; 32], 0)], &[(40, S1)]);
        let pay_id = crate::block::to_display_hex(&txid(&pay));
        let raw = mk_block(prev, 4, vec![coinbase, pay.clone()]);
        r.node.push(raw);
        r.syncer.step(false, false).await.unwrap();

        let header_note = c.notification("blockchain.headers.subscribe").await;
        assert_eq!(header_note[0]["height"], 4);
        let script_note = c.notification("blockchain.scripthash.subscribe").await;
        assert_eq!(script_note[0], s1);
        let status = script_note[1].as_str().unwrap().to_string();
        assert_eq!(status.len(), 64);

        let history = c.call("blockchain.scripthash.get_history", json!([s1])).await["result"].clone();
        assert_eq!(history, json!([{"tx_hash": pay_id, "height": 4}]));
        let expect = hex::encode(sha2::Sha256::digest(format!("{pay_id}:4:").as_bytes()));
        assert_eq!(status, expect);
        assert_eq!(c.call("blockchain.scripthash.get_balance", json!([s1])).await["result"], json!({"confirmed": 40, "unconfirmed": 0}));
        let unspent = c.call("blockchain.scripthash.listunspent", json!([s1])).await["result"].clone();
        assert_eq!(unspent, json!([{"tx_hash": pay_id, "tx_pos": 0, "height": 4, "value": 40}]));
        let raw_hex = c.call("blockchain.transaction.get", json!([pay_id])).await["result"].clone();
        assert_eq!(raw_hex, json!(hex::encode(raw_tx(&pay))));
        assert!(c.call("blockchain.transaction.get", json!([pay_id, true])).await["error"].is_object());
        let proof = c.call("blockchain.transaction.get_merkle", json!([pay_id, 4])).await["result"].clone();
        assert_eq!((proof["block_height"].clone(), proof["pos"].clone()), (json!(4), json!(1)));
        let branch: Vec<Hash> = proof["merkle"].as_array().unwrap().iter()
            .map(|h| crate::block::from_display_hex(h.as_str().unwrap()).unwrap()).collect();
        let txids = vec![txid(&tx(4, &[], &[(50, S0)])), txid(&pay)];
        let root = crate::electrum::merkle::root(&crate::electrum::merkle::levels(&txids));
        assert_eq!(crate::electrum::merkle::root_from_branch(txid(&pay), &branch, 1), root);
        let at = c.call("blockchain.transaction.id_from_pos", json!([4, 1])).await;
        assert_eq!(at["result"], json!(pay_id));
        // Header checkpoint proof: the branch for header 2 leads to the same root as for header 3.
        let h2 = c.call("blockchain.block.header", json!([2, 4])).await["result"].clone();
        let h3 = c.call("blockchain.block.header", json!([3, 4])).await["result"].clone();
        assert_eq!(h2["root"], h3["root"]);
        let many = c.call("blockchain.block.headers", json!([1, 3, 4])).await["result"].clone();
        assert_eq!(many["count"], 3);
        assert_eq!(many["hex"].as_str().unwrap().len(), 3 * 160);
        assert_eq!(many["root"], h2["root"]);
        assert_eq!(c.call("blockchain.estimatefee", json!([2])).await["result"], json!(0.0001));
        assert_eq!(c.call("blockchain.transaction.broadcast", json!(["bad"])).await["error"]["code"], -32602);

        // Unsubscribed: no more notifications for S1 (a later ping answers first).
        assert_eq!(c.call("blockchain.scripthash.unsubscribe", json!([s1])).await["result"], true);

        // Bad protocol version: error, then the connection closes.
        let mut old = Client::connect(addr).await;
        let refusal = old.call("server.version", json!(["Old", ["1.1", "1.2"]])).await;
        assert!(refusal["error"].is_object());
        assert!(old.line().await.is_none(), "closed after the version error");

        // Batch.
        c.writer
            .write_all(b"[{\"id\":10,\"method\":\"server.ping\"},{\"id\":11,\"method\":\"server.banner\"}]\n")
            .await
            .unwrap();
        let batch = loop {
            let line = c.line().await.unwrap();
            if line.is_array() { break line; }
        };
        assert_eq!(batch.as_array().unwrap().len(), 2);

        drop(c);
        server.stop().await;
        assert!(!r.shared.snapshot().electrum_listening);
    }

    use blvm_protocol::Hash;
    use sha2::Digest;

    async fn expect_closed(addr: std::net::SocketAddr) -> bool {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let _ = stream.write_all(b"{\"id\":1,\"method\":\"server.ping\"}\n").await;
        let mut reader = BufReader::new(stream);
        let mut text = String::new();
        matches!(
            tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut text)).await,
            Ok(Ok(0)) | Ok(Err(_))
        )
    }

    #[tokio::test]
    async fn a_fatal_index_error_closes_the_port_and_drops_clients() {
        let r = rig(extend([0; 32], 0, 6, 0));
        r.syncer.step(true, false).await.unwrap();
        r.syncer.step(false, false).await.unwrap();
        let (server, addr) = serve_on(&r, Scope::Device, 4, None).await;
        wait_listening(&r.shared).await;
        let mut c = Client::connect(addr).await;
        assert_eq!(c.call("server.ping", json!([])).await["result"], Value::Null);

        // The node now follows a chain that shares nothing with the index.
        *r.node.chain.lock().unwrap() = extend([0; 32], 0, 6, 5);
        let e = r.syncer.step(false, false).await.unwrap_err();
        r.syncer.report(&e);
        assert!(c.line().await.is_none(), "the client is dropped");
        for _ in 0..200 {
            if !r.shared.snapshot().electrum_listening {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(!r.shared.snapshot().electrum_listening);
        assert!(TcpStream::connect(addr).await.is_err(), "the port is closed");
        assert_eq!(r.shared.snapshot().state(), "error");
        server.stop().await;
    }

    #[tokio::test]
    async fn a_stop_ends_a_request_that_is_still_running() {
        let r = rig(extend([0; 32], 0, 6, 0));
        r.syncer.step(true, false).await.unwrap();
        r.syncer.step(false, false).await.unwrap();
        let (server, addr) = serve_on(&r, Scope::Device, 4, None).await;
        wait_listening(&r.shared).await;
        let mut c = Client::connect(addr).await;
        assert_eq!(c.call("server.ping", json!([])).await["result"], Value::Null);
        // A history request that needs five slow block reads.
        r.node.getblock_delay_ms.store(3000, std::sync::atomic::Ordering::Relaxed);
        let request = json!({"jsonrpc": "2.0", "id": 9, "method": "blockchain.scripthash.get_history",
                             "params": [hex::encode(sh(S0))]});
        c.writer.write_all(format!("{request}\n").as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        server.stop().await;
        let line = tokio::time::timeout(Duration::from_millis(1500), c.line()).await.expect("closed in time");
        assert!(line.is_none(), "no answer is sent after the stop");
    }

    #[tokio::test]
    async fn refuses_outside_the_scope_and_holds_max_clients() {
        let r = rig(extend([0; 32], 0, 3, 0));
        r.syncer.step(true, false).await.unwrap();
        r.syncer.step(false, false).await.unwrap();

        // A public peer under scope lan is closed without a reply.
        let (server, addr) = serve_on(&r, Scope::Lan, 4, Some(ip("8.8.8.8"))).await;
        wait_listening(&r.shared).await;
        assert!(expect_closed(addr).await);
        assert_eq!(server.client_count(), 0);
        server.stop().await;

        // A private peer is welcome; the third connection exceeds max_clients = 2.
        let (server, addr) = serve_on(&r, Scope::Lan, 2, Some(ip("192.168.1.9"))).await;
        wait_listening(&r.shared).await;
        let mut a = Client::connect(addr).await;
        let mut b = Client::connect(addr).await;
        assert_eq!(a.call("server.ping", json!([])).await["result"], Value::Null);
        assert_eq!(b.call("server.ping", json!([])).await["result"], Value::Null);
        assert_eq!(r.shared.snapshot().clients[0].from, "lan");
        assert!(expect_closed(addr).await, "third client refused");
        assert_eq!(server.client_count(), 2);
        drop(a);
        for _ in 0..100 {
            if server.client_count() == 1 { break; }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(server.client_count(), 1, "a closed connection frees its slot");
        assert_eq!(b.call("server.ping", json!([])).await["result"], Value::Null);
        server.stop().await;
    }
}
