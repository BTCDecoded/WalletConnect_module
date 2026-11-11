//! One client connection: reading request lines, answering, and pushing notifications.

use super::protocol::{
    Incoming, Item, Request, RpcError, error_response, invalid_request, notification, ok_response,
    parse_line,
};
use super::{Hub, IDLE_TIMEOUT, MAX_LINE, History, blocking, header_json, methods};
use crate::chain::ChainEvent;
use blvm_protocol::Hash;
use serde_json::Value;
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc, watch};

const QUEUE_MESSAGES: usize = 512;
const QUEUE_BYTES: usize = 32 * 1024 * 1024;
const RATE_PER_S: f64 = 200.0;
const RATE_BURST: f64 = 1000.0;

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

impl Session {
    pub fn new(id: u64, hub: Arc<Hub>) -> Session {
        Session { id, hub, subs: HashMap::new(), headers_sub: false, close: false }
    }

    async fn run_item(&mut self, item: Item, bucket: &mut Bucket) -> Option<Value> {
        match item {
            Item::Bad(id) => Some(error_response(&id, &invalid_request())),
            Item::Call(Request { id, method, params }) => {
                let result = if bucket.take() {
                    methods::dispatch(self, &method, params).await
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
            Incoming::Batch(items) => {
                let mut answers = Vec::with_capacity(items.len());
                for item in items {
                    if let Some(answer) = self.run_item(item, bucket).await {
                        answers.push(answer);
                    }
                }
                (!answers.is_empty()).then(|| Value::Array(answers).to_string())
            }
        }
    }

    /// Recompute the status of `hashes` and notify the changed ones. `false` if the client
    /// cannot take more output.
    async fn refresh(&mut self, hashes: Vec<Hash>, out: &Outbox) -> bool {
        if hashes.is_empty() {
            return true;
        }
        let chain = self.hub.chain.clone();
        let computed = blocking(move || {
            Ok(hashes
                .into_iter()
                .filter_map(|h| History::read(&chain, &h).ok().map(|history| (h, history.status())))
                .collect::<Vec<_>>())
        })
        .await
        .unwrap_or_default();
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
                self.refresh(wanted, out).await
            }
            Err(broadcast::error::RecvError::Lagged(_)) => {
                // Events were missed: bring the client up to date.
                if self.headers_sub {
                    let chain = self.hub.chain.clone();
                    if let Ok(Some((height, header))) = blocking(move || {
                        chain.tip().map_err(super::index_err)
                    })
                    .await
                    {
                        let params = serde_json::json!([header_json(height, &header)]);
                        if !out.send(notification("blockchain.headers.subscribe", params).to_string()) {
                            return false;
                        }
                    }
                }
                let all: Vec<Hash> = self.subs.keys().copied().collect();
                self.refresh(all, out).await
            }
            Err(broadcast::error::RecvError::Closed) => false,
        }
    }
}

/// Serve one connection until it ends. The client is already registered under `id`.
pub async fn run(stream: TcpStream, hub: Arc<Hub>, id: u64, mut stop: watch::Receiver<bool>) {
    let _ = stream.set_nodelay(true);
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let (tx, mut rx) = mpsc::channel::<String>(QUEUE_MESSAGES);
    let queued = Arc::new(AtomicUsize::new(0));
    let outbox = Outbox { tx, queued: queued.clone() };
    let writer = tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            queued.fetch_sub(line.len(), Ordering::Relaxed);
            let mut bytes = line.into_bytes();
            bytes.push(b'\n');
            if write_half.write_all(&bytes).await.is_err() {
                break;
            }
        }
        let _ = write_half.shutdown().await;
    });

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
                if !session.on_event(event, &outbox).await {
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
                            session.handle_line(&buf, &mut bucket).await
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
    let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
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
