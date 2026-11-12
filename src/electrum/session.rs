//! One client connection: reading request lines, answering, and pushing notifications.

use super::protocol::{
    Incoming, Item, Request, RpcError, error_response, invalid_request, notification, ok_response,
    parse_line,
};
use super::{
    CP_CHANGES_PER_MINUTE, Hub, IDLE_TIMEOUT, MAX_BATCH_ITEMS, MAX_LINE, History, header_json,
    is_history_too_large, methods,
};
use crate::chain::{ChainEvent, FETCH_BLOCKS_PER_MINUTE, FETCH_BUDGET, FetchBudget};
use blvm_protocol::Hash;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc, watch};

const QUEUE_MESSAGES: usize = 512;
const QUEUE_BYTES: usize = 32 * 1024 * 1024;
const RATE_PER_S: f64 = 200.0;
const RATE_BURST: f64 = 1000.0;
/// One write to the client may take this long; a client that stops reading is dropped.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// A batch answer stops growing here (half the outbox, so the whole line still fits it).
const BATCH_ANSWER_LIMIT: usize = QUEUE_BYTES / 2;

/// First wait before a script whose refresh failed is read again; it doubles per failure.
const RETRY_FIRST: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(300);

/// A subscribed script whose last refresh failed: when it is tried again by the session's
/// timer and the wait after the next failure.
pub struct Retry {
    pub next: Instant,
    pub delay: Duration,
}

/// A subscribed script hash: the text the client used and the status last sent.
pub struct Sub {
    pub text: String,
    pub status: Option<String>,
}

pub struct Session {
    pub id: u64,
    pub hub: Arc<Hub>,
    pub subs: HashMap<Hash, Sub>,
    pub headers_sub: bool,
    /// Close the connection after the current answer is sent.
    pub close: bool,
    /// The `cp_height` last used and when it was changed recently (checkpoint proofs rebuild a
    /// tree over all headers, so changing it is limited).
    cp_last: Option<u64>,
    cp_changes: VecDeque<Instant>,
    /// Block reads from the node this session may cause (see [`FETCH_BLOCKS_PER_MINUTE`]).
    pub budget: Arc<FetchBudget>,
    /// Subscribed scripts whose refresh failed and that this session reads again on a timer
    /// (see [`Session::on_retry`]). Only subscribed scripts are in it, so it is bounded by the
    /// subscription cap; it goes with the session.
    pub retry: HashMap<Hash, Retry>,
}

/// Bounded queue to the writer task. A client that does not read fills it and is dropped.
struct Outbox {
    tx: mpsc::Sender<String>,
    queued: Arc<AtomicUsize>,
}

impl Outbox {
    fn send(&self, line: String) -> bool {
        let size = line.len();
        if self.queued.fetch_add(size, Ordering::Relaxed) + size > QUEUE_BYTES {
            return false;
        }
        self.tx.try_send(line).is_ok()
    }
}

/// Simple token bucket.
pub struct Bucket {
    tokens: f64,
    last: Instant,
    rate: f64,
    burst: f64,
}

impl Bucket {
    pub fn new(rate: f64, burst: f64) -> Bucket {
        Bucket { tokens: burst, last: Instant::now(), rate, burst }
    }

    pub fn take(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * self.rate).min(self.burst);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

enum LineRead {
    Complete,
    Eof,
    TooLong,
}

/// Read up to a newline into `buf` (cancel safe: partial data stays in `buf`).
async fn read_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> io::Result<LineRead> {
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(LineRead::Eof);
        }
        match chunk.iter().position(|b| *b == b'\n') {
            Some(at) => {
                if buf.len() + at > max {
                    return Ok(LineRead::TooLong);
                }
                buf.extend_from_slice(&chunk[..at]);
                reader.consume(at + 1);
                return Ok(LineRead::Complete);
            }
            None => {
                let n = chunk.len();
                if buf.len() + n > max {
                    return Ok(LineRead::TooLong);
                }
                buf.extend_from_slice(chunk);
                reader.consume(n);
            }
        }
    }
}

impl Drop for Session {
    /// The connection is gone: its subscriptions no longer keep any script watched.
    fn drop(&mut self) {
        for hash in self.subs.keys() {
            self.hub.chain.unwatch(hash);
        }
    }
}

impl Session {
    pub fn new(id: u64, hub: Arc<Hub>) -> Session {
        Session {
            id,
            hub,
            subs: HashMap::new(),
            headers_sub: false,
            close: false,
            cp_last: None,
            cp_changes: VecDeque::new(),
            budget: Arc::new(FetchBudget::new(FETCH_BLOCKS_PER_MINUTE)),
            retry: HashMap::new(),
        }
    }

    /// Count a use of `cp_height` (0 = none). Naming a different one than last time more than
    /// [`CP_CHANGES_PER_MINUTE`] times a minute is refused.
    pub fn check_cp(&mut self, cp: u64, now: Instant) -> Result<(), RpcError> {
        if cp == 0 || self.cp_last == Some(cp) {
            return Ok(());
        }
        while self.cp_changes.front().is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60)) {
            self.cp_changes.pop_front();
        }
        if self.cp_changes.len() >= CP_CHANGES_PER_MINUTE {
            return Err(RpcError::bad_request("cp_height changes too often; use one checkpoint"));
        }
        self.cp_changes.push_back(now);
        self.cp_last = Some(cp);
        Ok(())
    }

    async fn run_item(&mut self, item: Item, bucket: &mut Bucket) -> Option<Value> {
        match item {
            Item::Bad(id) => Some(error_response(&id, &invalid_request())),
            Item::Call(Request { id, method, params }) => {
                let result = if bucket.take() {
                    let budget = self.budget.clone();
                    FETCH_BUDGET.scope(budget, methods::dispatch(self, &method, params)).await
                } else {
                    Err(RpcError::bad_request("request rate limit exceeded; slow down"))
                };
                let id = id?;
                Some(match result {
                    Ok(value) => ok_response(&id, value),
                    Err(error) => error_response(&id, &error),
                })
            }
        }
    }

    /// Answer one request line; `None` when nothing is to be sent back.
    pub async fn handle_line(&mut self, line: &[u8], bucket: &mut Bucket) -> Option<String> {
        match parse_line(line) {
            Incoming::Reject(answer) => Some(answer.to_string()),
            Incoming::Single(item) => self.run_item(item, bucket).await.map(|v| v.to_string()),
            Incoming::Batch(items) if items.len() > MAX_BATCH_ITEMS => {
                let error = RpcError::bad_request(format!("batch too long; at most {MAX_BATCH_ITEMS} requests"));
                Some(error_response(&Value::Null, &error).to_string())
            }
            Incoming::Batch(items) => self.run_batch(items, bucket, BATCH_ANSWER_LIMIT).await,
        }
    }

    /// Run a batch. Once the answers so far are larger than `limit` bytes, the remaining
    /// requests get an error instead of being run.
    async fn run_batch(&mut self, items: Vec<Item>, bucket: &mut Bucket, limit: usize) -> Option<String> {
        let mut parts: Vec<String> = Vec::with_capacity(items.len());
        let mut bytes = 2usize;
        for item in items {
            if bytes > limit {
                let id = match &item {
                    Item::Call(Request { id, .. }) => id.clone(),
                    Item::Bad(id) => Some(id.clone()),
                };
                if let Some(id) = id {
                    let error = RpcError::bad_request("the answer to this batch is too large; send fewer requests");
                    parts.push(error_response(&id, &error).to_string());
                }
                continue;
            }
            if let Some(answer) = self.run_item(item, bucket).await {
                let text = answer.to_string();
                bytes += text.len() + 1;
                parts.push(text);
            }
        }
        (!parts.is_empty()).then(|| format!("[{}]", parts.join(",")))
    }

    /// Recompute the status of `hashes` and notify the changed ones. `false` if the client
    /// cannot take more output. Unless `forced`, a script that waits for its retry time is
    /// skipped (the retry timer reads it). A read that fails is not silent: the script becomes
    /// pending in the registry and is read again by this session after a growing wait; one
    /// whose history is too large is given up until it is subscribed again.
    async fn refresh(&mut self, hashes: Vec<Hash>, out: &Outbox, now: Instant, forced: bool) -> bool {
        if hashes.is_empty() {
            return true;
        }
        let max = self.hub.max_history;
        let mut computed = Vec::with_capacity(hashes.len());
        for h in hashes {
            if !forced && self.retry.get(&h).is_some_and(|r| r.next > now) {
                continue;
            }
            let read = History::read(&self.hub.chain, &h, max, false);
            match FETCH_BUDGET.scope(self.budget.clone(), read).await {
                Ok(history) => {
                    self.retry.remove(&h);
                    computed.push((h, history.status()));
                }
                Err(error) => self.read_failed(h, &error, now),
            }
        }
        for (hash, status) in computed {
            let Some(sub) = self.subs.get_mut(&hash) else { continue };
            if sub.status == status {
                continue;
            }
            sub.status = status.clone();
            let params = serde_json::json!([sub.text, status]);
            if !out.send(notification("blockchain.scripthash.subscribe", params).to_string()) {
                return false;
            }
        }
        true
    }

    pub(super) fn read_failed(&mut self, hash: Hash, error: &RpcError, now: Instant) {
        if !self.subs.contains_key(&hash) {
            self.retry.remove(&hash);
            return;
        }
        if is_history_too_large(error) {
            // The wallet got this error when it subscribed; nothing more is read for it.
            self.hub.chain.mark_too_large(&hash);
            self.retry.remove(&hash);
            return;
        }
        self.hub.chain.mark_pending(&hash);
        let delay = match self.retry.get(&hash) {
            Some(r) => (r.delay * 2).min(RETRY_MAX),
            None => RETRY_FIRST,
        };
        self.retry.insert(hash, Retry { next: now + delay, delay });
    }

    /// When the retry timer should fire next; `None` when no script waits.
    pub fn next_retry(&self) -> Option<Instant> {
        self.retry.values().map(|r| r.next).min()
    }

    /// Read again the scripts whose retry time has come, under the session's block budget.
    async fn on_retry(&mut self, now: Instant, out: &Outbox) -> bool {
        self.retry.retain(|h, _| self.subs.contains_key(h));
        let due: Vec<Hash> = self.retry.iter().filter(|(_, r)| r.next <= now).map(|(h, _)| *h).collect();
        self.refresh(due, out, now, true).await
    }

    async fn on_event(&mut self, event: Result<ChainEvent, broadcast::error::RecvError>, out: &Outbox) -> bool {
        match event {
            Ok(ChainEvent::NewTip { height, header }) => {
                !self.headers_sub
                    || out.send(
                        notification("blockchain.headers.subscribe", serde_json::json!([header_json(height, &header)]))
                            .to_string(),
                    )
            }
            Ok(ChainEvent::ScriptsChanged(changed)) => {
                let wanted: Vec<Hash> = changed.into_iter().filter(|h| self.subs.contains_key(h)).collect();
                self.refresh(wanted, out, Instant::now(), false).await
            }
            Err(broadcast::error::RecvError::Lagged(_)) => {
                // Events were missed: bring the client up to date.
                if self.headers_sub {
                    if let Ok(Some((height, header))) = self.hub.chain.tip() {
                        let params = serde_json::json!([header_json(height, &header)]);
                        if !out.send(notification("blockchain.headers.subscribe", params).to_string()) {
                            return false;
                        }
                    }
                }
                let all: Vec<Hash> = self.subs.keys().copied().collect();
                self.refresh(all, out, Instant::now(), false).await
            }
            Err(broadcast::error::RecvError::Closed) => false,
        }
    }
}

/// Send queued lines to the client. A write that takes longer than `timeout` ends the loop (the
/// queue closes, the session ends).
async fn write_loop<W: AsyncWrite + Unpin>(
    mut rx: mpsc::Receiver<String>,
    queued: Arc<AtomicUsize>,
    mut out: W,
    timeout: Duration,
) {
    while let Some(line) = rx.recv().await {
        queued.fetch_sub(line.len(), Ordering::Relaxed);
        let mut bytes = line.into_bytes();
        bytes.push(b'\n');
        if !matches!(tokio::time::timeout(timeout, out.write_all(&bytes)).await, Ok(Ok(()))) {
            break;
        }
    }
    let _ = tokio::time::timeout(timeout, out.shutdown()).await;
}

/// Sleep until `at`; never wakes when there is nothing to retry.
async fn retry_timer(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await,
        None => std::future::pending::<()>().await,
    }
}

/// Serve one connection until it ends. The client is already registered under `id`.
pub async fn run(stream: TcpStream, hub: Arc<Hub>, id: u64, mut stop: watch::Receiver<bool>) {
    let _ = stream.set_nodelay(true);
    let (read_half, write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let (tx, rx) = mpsc::channel::<String>(QUEUE_MESSAGES);
    let queued = Arc::new(AtomicUsize::new(0));
    let outbox = Outbox { tx, queued: queued.clone() };
    let mut writer = tokio::spawn(write_loop(rx, queued, write_half, WRITE_TIMEOUT));

    let mut session = Session::new(id, hub.clone());
    let mut events = hub.chain.subscribe();
    let mut bucket = Bucket::new(RATE_PER_S, RATE_BURST);
    let mut buf: Vec<u8> = Vec::new();
    let idle = tokio::time::sleep(IDLE_TIMEOUT);
    tokio::pin!(idle);

    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            _ = outbox.tx.closed() => break,
            _ = &mut idle => break,
            event = events.recv() => {
                // Not answering from an index that was declared invalid: a stop ends the work.
                let keep = tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    keep = session.on_event(event, &outbox) => keep,
                };
                if !keep {
                    break;
                }
            }
            _ = retry_timer(session.next_retry()) => {
                let keep = tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    keep = session.on_retry(Instant::now(), &outbox) => keep,
                };
                if !keep {
                    break;
                }
            }
            read = read_line(&mut reader, &mut buf, MAX_LINE) => {
                match read {
                    Ok(LineRead::Complete) => {
                        idle.as_mut().reset(tokio::time::Instant::now() + IDLE_TIMEOUT);
                        if buf.last() == Some(&b'\r') {
                            buf.pop();
                        }
                        let answer = if buf.iter().all(u8::is_ascii_whitespace) {
                            None
                        } else {
                            // A long request must not delay the close, nor answer after it.
                            tokio::select! {
                                biased;
                                _ = stop.changed() => break,
                                answer = session.handle_line(&buf, &mut bucket) => answer,
                            }
                        };
                        buf.clear();
                        if let Some(answer) = answer {
                            if !outbox.send(answer) {
                                break;
                            }
                        }
                        if session.close {
                            break;
                        }
                    }
                    Ok(LineRead::TooLong) => {
                        let error = error_response(&Value::Null, &RpcError::bad_request("request line is too long"));
                        outbox.send(error.to_string());
                        break;
                    }
                    Ok(LineRead::Eof) | Err(_) => break,
                }
            }
        }
    }

    let name = hub.client_name(id);
    hub.remove_client(id);
    drop(outbox);
    // Let queued answers (such as a version error) leave before the socket closes.
    if tokio::time::timeout(Duration::from_secs(2), &mut writer).await.is_err() {
        // The client does not read: do not keep the task (and the socket) alive.
        writer.abort();
    }
    tracing::info!("client disconnected: {name}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_allows_a_burst_then_refuses() {
        let mut bucket = Bucket::new(0.0, 3.0);
        assert!([bucket.take(), bucket.take(), bucket.take(), bucket.take()] == [true, true, true, false]);
    }

    struct Rig {
        node: std::sync::Arc<crate::testutil::FakeNode>,
        core: Arc<crate::chain::Core>,
        syncer: crate::sync::Syncer,
        session: Session,
        _dir: tempfile::TempDir,
    }

    /// A session over a fake node whose chain was synced; `max_history` as given.
    async fn rig(blocks: usize, max_history: usize) -> Rig {
        use crate::chain::Chain;
        use crate::status::Shared;
        use crate::sync::{SyncTuning, Syncer};
        use crate::testutil::*;
        let node = FakeNode::new(extend([0; 32], 0, blocks as u64, 0));
        let (core, dir) = new_core(&node);
        let syncer = Syncer::new(core.clone(), Arc::new(std::sync::atomic::AtomicBool::new(false)), SyncTuning::default());
        syncer.step(true, false).await.unwrap();
        let shared: Arc<Shared> = core.shared.clone();
        let hub = Hub::with_max_history(Chain::new(core.clone()), shared, 4, max_history);
        Rig { node, core, syncer, session: Session::new(1, hub), _dir: dir }
    }

    async fn ask(s: &mut Session, method: &str, params: Value) -> Value {
        let line = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let mut bucket = Bucket::new(1e6, 1e6);
        let answer = s.handle_line(line.to_string().as_bytes(), &mut bucket).await.unwrap();
        serde_json::from_str(&answer).unwrap()
    }

    #[tokio::test]
    async fn big_histories_are_refused_everywhere() {
        use crate::testutil::*;
        // S0 has five confirmed transactions (the genesis block has no body).
        for (cap, why) in [(4, "five heights against a cap of four"), (1, "five heights against a cap of one")] {
            let mut r = rig(6, cap).await;
            let s0 = hex::encode(sh(S0));
            let mut methods = vec![
                "blockchain.scripthash.get_history",
                "blockchain.scripthash.get_mempool",
                "blockchain.scripthash.listunspent",
                "blockchain.scripthash.subscribe",
            ];
            // The balance is a single number, but it needs the same resolution: guarded too.
            methods.push("blockchain.scripthash.get_balance");
            for method in methods {
                let answer = ask(&mut r.session, method, serde_json::json!([s0])).await;
                assert_eq!(answer["error"]["message"], "history too large", "{method} ({why})");
            }
            let quiet = ask(&mut r.session, "blockchain.scripthash.get_history", serde_json::json!([hex::encode(sh(S2))])).await;
            assert_eq!(quiet["result"], serde_json::json!([]));
        }
        // Under the cap everything works.
        let mut r = rig(6, 5).await;
        let ok = ask(&mut r.session, "blockchain.scripthash.get_history", serde_json::json!([hex::encode(sh(S0))])).await;
        assert_eq!(ok["result"].as_array().unwrap().len(), 5);
    }

    #[tokio::test]
    async fn a_session_over_its_block_budget_gets_an_error_and_stays_connected() {
        let mut r = rig(6, 100).await;
        r.session.budget = Arc::new(FetchBudget::new(2));
        let s0 = hex::encode(crate::testutil::sh(crate::testutil::S0));
        let answer = ask(&mut r.session, "blockchain.scripthash.get_history", serde_json::json!([s0])).await;
        assert_eq!(answer["error"]["message"], "too many block reads; slow down");
        let ping = ask(&mut r.session, "server.ping", serde_json::json!([])).await;
        assert!(ping.get("error").is_none());
    }

    #[tokio::test]
    async fn batches_are_capped_in_length_and_in_answer_size() {
        let mut r = rig(2, 100).await;
        let mut bucket = Bucket::new(1e6, 1e6);
        let batch = |n: usize| {
            let items: Vec<Value> = (0..n).map(|i| serde_json::json!({"id": i, "method": "server.ping"})).collect();
            Value::Array(items).to_string()
        };
        let long = r.session.handle_line(batch(MAX_BATCH_ITEMS + 1).as_bytes(), &mut bucket).await.unwrap();
        let long: Value = serde_json::from_str(&long).unwrap();
        assert!(long.is_object(), "one error, not a list");
        assert!(long["error"]["message"].as_str().unwrap().contains("batch too long"));
        let fine = r.session.handle_line(batch(MAX_BATCH_ITEMS).as_bytes(), &mut bucket).await.unwrap();
        assert_eq!(serde_json::from_str::<Value>(&fine).unwrap().as_array().unwrap().len(), MAX_BATCH_ITEMS);

        // Answers of about 90 bytes each and a limit of 100: two fit, the rest get an error.
        let items: Vec<Item> = (1..=5)
            .map(|i| Item::Call(Request { id: Some(serde_json::json!(i)), method: "server.banner".into(), params: Value::Null }))
            .collect();
        let answer = r.session.run_batch(items, &mut bucket, 100).await.unwrap();
        let answers: Vec<Value> = serde_json::from_str(&answer).unwrap();
        assert_eq!(answers.len(), 5);
        assert_eq!(answers.iter().filter(|a| a.get("result").is_some()).count(), 2);
        for (i, a) in answers.iter().enumerate().skip(2) {
            assert_eq!(a["id"], i + 1);
            assert!(a["error"]["message"].as_str().unwrap().contains("too large"));
        }
        let _ = &r.node;
    }

    fn outbox() -> (Outbox, mpsc::Receiver<String>) {
        let (tx, rx) = mpsc::channel(64);
        (Outbox { tx, queued: Arc::new(AtomicUsize::new(0)) }, rx)
    }

    fn notified(rx: &mut mpsc::Receiver<String>) -> Vec<Value> {
        let mut out = Vec::new();
        while let Ok(line) = rx.try_recv() {
            out.push(serde_json::from_str(&line).unwrap());
        }
        out
    }

    #[tokio::test]
    async fn a_mempool_change_whose_read_failed_is_delivered_by_the_retry_alone() {
        use crate::testutil::*;
        let mut r = rig(6, 100).await;
        let (out, mut rx) = outbox();
        let s0 = sh(S0);
        let before = ask(&mut r.session, "blockchain.scripthash.subscribe", serde_json::json!([hex::encode(s0)])).await;
        assert!(before.get("error").is_none());
        // The cached state is gone (evicted) and the node cannot serve blocks right now.
        r.core.watch.forget_state(&s0);
        r.core.forget_blocks();
        r.node.forced.lock().unwrap().insert("getblock".into(), (-1, "boom".into()));
        assert!(r.core.watch.pending().is_empty(), "nothing is pending: a mempool-only change");
        let paying = tx(77, &[], &[(5, S0)]);
        r.node.mempool.lock().unwrap().push((txid(&paying), raw_tx(&paying)));
        let changed = crate::mempool::refresh(&r.core).await.unwrap();
        assert_eq!(changed, vec![s0]);

        let t0 = Instant::now();
        assert!(r.session.refresh(changed, &out, t0, false).await);
        assert!(notified(&mut rx).is_empty(), "the read failed: nothing to say yet");
        assert_eq!(r.core.watch.pending(), vec![s0], "pending in the registry");
        assert_eq!(r.session.retry.get(&s0).unwrap().delay, RETRY_FIRST);
        assert_eq!(r.session.next_retry(), Some(t0 + RETRY_FIRST));

        // Another event inside the wait does not read it again.
        let calls = r.node.methods.lock().unwrap().len();
        assert!(r.session.refresh(vec![s0], &out, t0 + Duration::from_secs(1), false).await);
        assert_eq!(r.node.methods.lock().unwrap().len(), calls, "skipped while it waits");

        // The node is back; no chain event comes, only the timer.
        r.node.forced.lock().unwrap().clear();
        assert!(r.session.on_retry(t0 + Duration::from_secs(2), &out).await);
        assert!(notified(&mut rx).is_empty(), "not due yet");
        assert!(r.session.on_retry(t0 + RETRY_FIRST, &out).await);
        let sent = notified(&mut rx);
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(sent[0]["method"], "blockchain.scripthash.subscribe");
        assert_eq!(sent[0]["params"][0], hex::encode(s0));
        assert!(sent[0]["params"][1].is_string());
        assert!(r.session.retry.is_empty());
        assert!(r.core.watch.pending().is_empty(), "the read recorded its state");
    }

    #[tokio::test]
    async fn a_repeated_subscribe_that_fails_puts_the_script_into_the_retry_set() {
        use crate::testutil::*;
        let mut r = rig(6, 100).await;
        let s0 = sh(S0);
        let params = serde_json::json!([hex::encode(s0)]);
        let first = ask(&mut r.session, "blockchain.scripthash.subscribe", params.clone()).await;
        assert!(first["result"].is_string());
        r.core.watch.forget_state(&s0);
        r.core.forget_blocks();
        r.node.forced.lock().unwrap().insert("getblock".into(), (-1, "boom".into()));
        let again = ask(&mut r.session, "blockchain.scripthash.subscribe", params).await;
        assert!(again.get("error").is_some(), "{again}");
        assert!(r.session.retry.contains_key(&s0), "the failed repeat is retried");
        assert_eq!(r.core.watch.pending(), vec![s0]);
        assert!(r.session.next_retry().is_some());
    }

    #[tokio::test]
    async fn a_script_that_became_too_large_is_given_up_until_it_is_subscribed_again() {
        use crate::testutil::*;
        let mut r = rig(6, 5).await;
        let (out, mut rx) = outbox();
        let s0 = sh(S0);
        let mut events = r.session.hub.chain.subscribe();
        let ok = ask(&mut r.session, "blockchain.scripthash.subscribe", serde_json::json!([hex::encode(s0)])).await;
        assert!(ok["result"].is_string(), "five heights fit a cap of five");
        // A sixth block pays it: the history is now over the cap.
        let tip = r.node.chain.lock().unwrap().last().unwrap().clone();
        let block = mk_block(block_hash(&tip), 900, vec![tx(900, &[], &[(1, S0)])]);
        r.node.push(block);
        r.syncer.step(false, false).await.unwrap();
        let mut seen = false;
        while let Ok(event) = events.try_recv() {
            seen |= matches!(&event, ChainEvent::ScriptsChanged(l) if l.contains(&s0));
            assert!(r.session.on_event(Ok(event), &out).await);
        }
        assert!(seen, "the block named the script");
        assert!(notified(&mut rx).is_empty());
        assert!(r.core.watch.is_too_large(&s0));
        assert!(r.session.retry.is_empty(), "no retry for a terminal result");
        assert!(!r.core.watch.affected(std::iter::empty(), std::iter::empty()).contains(&s0));

        // Later blocks, even one that pays the script, do not name it or read it again.
        let tip = r.node.chain.lock().unwrap().last().unwrap().clone();
        let block = mk_block(block_hash(&tip), 901, vec![tx(901, &[], &[(1, S0)])]);
        r.node.push(block);
        r.syncer.step(false, false).await.unwrap();
        while let Ok(event) = events.try_recv() {
            if let ChainEvent::ScriptsChanged(list) = &event {
                assert!(!list.contains(&s0), "not named: {list:?}");
            }
            assert!(r.session.on_event(Ok(event), &out).await);
        }
        assert!(r.core.watch.is_too_large(&s0));

        // A later subscribe tries again (and gives up again, with the error).
        let again = ask(&mut r.session, "blockchain.scripthash.subscribe", serde_json::json!([hex::encode(s0)])).await;
        assert_eq!(again["error"]["message"], "history too large");
        assert!(r.core.watch.is_too_large(&s0));
        assert!(r.session.subs.contains_key(&s0));
    }

    #[tokio::test]
    async fn a_script_that_keeps_failing_backs_off_up_to_five_minutes() {
        use crate::testutil::*;
        let mut r = rig(6, 100).await;
        let (out, mut rx) = outbox();
        let s0 = sh(S0);
        ask(&mut r.session, "blockchain.scripthash.subscribe", serde_json::json!([hex::encode(s0)])).await;
        r.core.watch.forget_state(&s0);
        r.core.forget_blocks();
        r.node.forced.lock().unwrap().insert("getblock".into(), (-1, "boom".into()));
        let mut now = Instant::now();
        r.session.refresh(vec![s0], &out, now, false).await;
        let mut delays = vec![r.session.retry[&s0].delay.as_secs()];
        for _ in 0..8 {
            now = r.session.next_retry().unwrap();
            r.session.on_retry(now, &out).await;
            delays.push(r.session.retry[&s0].delay.as_secs());
        }
        assert_eq!(delays, vec![5, 10, 20, 40, 80, 160, 300, 300, 300]);
        assert!(notified(&mut rx).is_empty());
        // Unsubscribing drops the retry.
        let gone = ask(&mut r.session, "blockchain.scripthash.unsubscribe", serde_json::json!([hex::encode(s0)])).await;
        assert_eq!(gone["result"], true);
        assert!(r.session.retry.is_empty());
    }

    #[tokio::test]
    async fn checkpoint_changes_are_limited_per_minute() {
        let mut r = rig(2, 100).await;
        let t0 = Instant::now();
        // The same checkpoint again and again costs nothing.
        for _ in 0..50 {
            r.session.check_cp(7, t0).unwrap();
        }
        for cp in 8..8 + (CP_CHANGES_PER_MINUTE as u64 - 1) {
            r.session.check_cp(cp, t0).unwrap();
        }
        assert!(r.session.check_cp(99, t0).is_err());
        assert!(r.session.check_cp(0, t0).is_ok(), "no checkpoint at all is always fine");
        assert!(r.session.check_cp(99, t0 + Duration::from_secs(61)).is_ok(), "a minute later");
    }

    #[tokio::test]
    async fn header_trees_are_cached_a_few_at_a_time() {
        let r = rig(8, 100).await;
        let hub = r.session.hub.clone();
        for cp in [2, 3, 4] {
            hub.header_tree(cp).unwrap();
        }
        assert_eq!(hub.cached_trees(), vec![4, 3, 2]);
        let again = hub.header_tree(3).unwrap();
        assert!(Arc::ptr_eq(&again, &hub.header_tree(3).unwrap()), "served from the cache");
        hub.header_tree(5).unwrap();
        assert_eq!(hub.cached_trees(), vec![5, 4, 3], "the oldest tree is dropped");
        assert!(hub.header_tree(50).is_err(), "above the tip");
    }

    #[tokio::test]
    async fn writer_gives_up_on_a_client_that_does_not_read() {
        let (_client, server) = tokio::io::duplex(64);
        let (tx, rx) = mpsc::channel(4);
        tx.send("x".repeat(4000)).await.unwrap();
        let queued = Arc::new(AtomicUsize::new(4000));
        let task = tokio::spawn(write_loop(rx, queued, server, Duration::from_millis(100)));
        tokio::time::timeout(Duration::from_secs(5), task).await.expect("the writer ends").unwrap();
        assert!(tx.is_closed(), "the queue closes with the writer, so the session ends");
    }

    #[tokio::test]
    async fn line_reader_splits_and_caps() {
        let data: &[u8] = b"abc\ndef\nxxxxxxxxxx\n";
        let mut reader = BufReader::new(data);
        let mut buf = Vec::new();
        assert!(matches!(read_line(&mut reader, &mut buf, 8).await.unwrap(), LineRead::Complete));
        assert_eq!(buf, b"abc");
        buf.clear();
        assert!(matches!(read_line(&mut reader, &mut buf, 8).await.unwrap(), LineRead::Complete));
        buf.clear();
        assert!(matches!(read_line(&mut reader, &mut buf, 8).await.unwrap(), LineRead::TooLong));
    }
}
