//! Node JSON-RPC client over one persistent HTTP/1.1 connection.
//!
//! The node limits new connections per source address, and requests per user (a batch costs
//! `min(calls, 10)`, and a batch holds at most 10 calls). So: one keep-alive connection, a token
//! pacer in front of every request, exponential backoff on resets, 429 and timeouts.

use crate::config::{NodeConfig, RpcEndpoint};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// Largest batch the node accepts.
pub const MAX_BATCH: usize = 10;

/// One HTTP answer.
#[derive(Debug)]
pub struct HttpReply {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub enum TransportError {
    Io(String),
    Timeout,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Io(e) => write!(f, "connection error: {e}"),
            TransportError::Timeout => write!(f, "request timed out"),
        }
    }
}

/// Sends one JSON body, returns the HTTP answer. Replaceable in tests.
#[async_trait]
pub trait Transport: Send + Sync {
    async fn post(&self, body: &[u8]) -> Result<HttpReply, TransportError>;
    /// Like `post`, but the body is never sent twice by the transport itself (no silent resend
    /// on a reused connection). For calls that must not be repeated.
    async fn post_once(&self, body: &[u8]) -> Result<HttpReply, TransportError> {
        self.post(body).await
    }
    /// Called after a 401. Returns true when the credentials changed (cookie re-read).
    async fn refresh_auth(&self) -> bool {
        false
    }
    /// Connections opened so far (for the log).
    fn connections(&self) -> u64 {
        0
    }
}

/// A JSON-RPC error object from the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcErrorObj {
    pub code: i64,
    pub message: String,
}

#[derive(Debug)]
pub enum RpcError {
    /// The node answered with an error object.
    Node(RpcErrorObj),
    /// No usable answer after all retries.
    Unreachable(String),
    /// The node rejected the credentials.
    Auth,
    /// The answer was not valid JSON-RPC.
    Malformed(String),
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RpcError::Node(e) => write!(f, "node error {}: {}", e.code, e.message),
            RpcError::Unreachable(e) => write!(f, "node unreachable: {e}"),
            RpcError::Auth => write!(f, "node rejected the RPC credentials"),
            RpcError::Malformed(e) => write!(f, "bad RPC answer: {e}"),
        }
    }
}

impl std::error::Error for RpcError {}

#[derive(Debug, Clone)]
pub struct RpcTuning {
    /// Token units per second, on average.
    pub rate: f64,
    /// Token units that may be spent at once.
    pub burst: f64,
    pub base_backoff: Duration,
    pub max_backoff: Duration,
    pub max_attempts: u32,
}

impl Default for RpcTuning {
    fn default() -> Self {
        Self {
            rate: 5.0,
            burst: 30.0,
            base_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
            max_attempts: 6,
        }
    }
}

/// Token bucket. `reserve` returns how long the caller must wait before sending.
pub struct Pacer {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl Pacer {
    pub fn new(rate: f64, burst: f64, now: Instant) -> Self {
        Self {
            rate,
            burst,
            tokens: burst,
            last: now,
        }
    }

    pub fn reserve(&mut self, cost: f64, now: Instant) -> Duration {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        self.last = now;
        self.tokens -= cost;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-self.tokens / self.rate)
        }
    }
}

/// Delay before retry number `attempt` (1 = first retry): base, 2x, 4x, ... capped.
pub fn backoff(base: Duration, max: Duration, attempt: u32) -> Duration {
    let factor = 1u32.checked_shl(attempt.saturating_sub(1).min(16)).unwrap_or(u32::MAX);
    base.saturating_mul(factor).min(max)
}

#[derive(Default)]
pub struct RpcStats {
    pub requests: AtomicU64,
    pub retries: AtomicU64,
    pub rate_limited: AtomicU64,
}

pub struct RpcClient {
    transport: Box<dyn Transport>,
    pacer: std::sync::Mutex<Pacer>,
    tuning: RpcTuning,
    next_id: AtomicU64,
    pub stats: RpcStats,
}

type CallResult = Result<Value, RpcErrorObj>;

impl RpcClient {
    pub fn new(transport: Box<dyn Transport>, tuning: RpcTuning) -> Self {
        Self {
            pacer: std::sync::Mutex::new(Pacer::new(tuning.rate, tuning.burst, Instant::now())),
            transport,
            tuning,
            next_id: AtomicU64::new(1),
            stats: RpcStats::default(),
        }
    }

    pub fn from_config(node: &NodeConfig) -> anyhow::Result<(Self, std::sync::Arc<HttpTransport>)> {
        let transport = std::sync::Arc::new(HttpTransport::new(node)?);
        let mut tuning = RpcTuning::default();
        if let Some(rate) = node.rpc_rate {
            tuning.rate = rate;
        }
        let client = Self::new(Box::new(SharedTransport(transport.clone())), tuning);
        Ok((client, transport))
    }

    async fn pace(&self, cost: f64) {
        let wait = {
            let mut pacer = self.pacer.lock().unwrap_or_else(|p| p.into_inner());
            pacer.reserve(cost, Instant::now())
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }

    /// Send one body with pacing, retries and credential refresh.
    async fn exchange(&self, body: &[u8], cost: f64) -> Result<HttpReply, RpcError> {
        let mut attempt = 0u32;
        let mut refreshed = false;
        loop {
            self.pace(cost).await;
            self.stats.requests.fetch_add(1, Ordering::Relaxed);
            let failure = match self.transport.post(body).await {
                Ok(reply) if reply.status == 401 => {
                    if !refreshed && self.transport.refresh_auth().await {
                        refreshed = true;
                        continue;
                    }
                    return Err(RpcError::Auth);
                }
                Ok(reply) if matches!(reply.status, 429 | 502 | 503 | 504) => {
                    self.stats.rate_limited.fetch_add(1, Ordering::Relaxed);
                    format!("HTTP {}", reply.status)
                }
                Ok(reply) => return Ok(reply),
                Err(e) => e.to_string(),
            };
            attempt += 1;
            if attempt >= self.tuning.max_attempts {
                return Err(RpcError::Unreachable(failure));
            }
            self.stats.retries.fetch_add(1, Ordering::Relaxed);
            tracing::debug!("rpc retry {attempt}: {failure}");
            tokio::time::sleep(backoff(self.tuning.base_backoff, self.tuning.max_backoff, attempt))
                .await;
        }
    }

    /// Send one body exactly once: no retry on a reset, a timeout or an overloaded node (the
    /// request may already have been processed). Only a rejected login is tried again, with a
    /// re-read cookie, because the node did not look at the request then.
    async fn exchange_once(&self, body: &[u8], cost: f64) -> Result<HttpReply, RpcError> {
        let mut refreshed = false;
        loop {
            self.pace(cost).await;
            self.stats.requests.fetch_add(1, Ordering::Relaxed);
            match self.transport.post_once(body).await {
                Ok(reply) if reply.status == 401 => {
                    if !refreshed && self.transport.refresh_auth().await {
                        refreshed = true;
                        continue;
                    }
                    return Err(RpcError::Auth);
                }
                Ok(reply) if matches!(reply.status, 429 | 502 | 503 | 504) => {
                    self.stats.rate_limited.fetch_add(1, Ordering::Relaxed);
                    return Err(RpcError::Unreachable(format!("HTTP {}", reply.status)));
                }
                Ok(reply) => return Ok(reply),
                Err(e) => return Err(RpcError::Unreachable(e.to_string())),
            }
        }
    }

    /// One call that is never retried automatically (`sendrawtransaction`).
    pub async fn call_once(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let id = self.id();
        let body = serde_json::to_vec(&json!({"jsonrpc":"1.0","id":id,"method":method,"params":params}))
            .map_err(|e| RpcError::Malformed(e.to_string()))?;
        let reply = self.exchange_once(&body, 1.0).await?;
        match parse_single(&reply.body)? {
            Ok(value) => Ok(value),
            Err(e) => Err(RpcError::Node(e)),
        }
    }

    pub fn connections(&self) -> u64 {
        self.transport.connections()
    }

    fn id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// One call. An error object from the node comes back as `RpcError::Node`.
    pub async fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let id = self.id();
        let body = serde_json::to_vec(&json!({"jsonrpc":"1.0","id":id,"method":method,"params":params}))
            .map_err(|e| RpcError::Malformed(e.to_string()))?;
        let reply = self.exchange(&body, 1.0).await?;
        match parse_single(&reply.body)? {
            Ok(value) => Ok(value),
            Err(e) => Err(RpcError::Node(e)),
        }
    }

    /// Many calls, sent in batches of at most [`MAX_BATCH`]. Results are in call order; each is
    /// the node's value or its error object.
    pub async fn batch(&self, calls: &[(&str, Value)]) -> Result<Vec<CallResult>, RpcError> {
        let mut out = Vec::with_capacity(calls.len());
        for chunk in calls.chunks(MAX_BATCH) {
            let first = self.next_id.fetch_add(chunk.len() as u64, Ordering::Relaxed);
            let requests: Vec<Value> = chunk
                .iter()
                .enumerate()
                .map(|(i, (method, params))| {
                    json!({"jsonrpc":"1.0","id":first + i as u64,"method":method,"params":params})
                })
                .collect();
            let body =
                serde_json::to_vec(&requests).map_err(|e| RpcError::Malformed(e.to_string()))?;
            let reply = self.exchange(&body, chunk.len().min(MAX_BATCH) as f64).await?;
            out.extend(parse_batch(&reply.body, first, chunk.len())?);
        }
        Ok(out)
    }
}

fn parse_entry(entry: &mut Value) -> CallResult {
    if let Some(error) = entry.get("error").filter(|e| !e.is_null()) {
        return Err(RpcErrorObj {
            code: error.get("code").and_then(Value::as_i64).unwrap_or(0),
            message: error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        });
    }
    Ok(entry.get_mut("result").map(Value::take).unwrap_or(Value::Null))
}

/// Parse the answer to one call. Outer `Err` = not valid JSON-RPC; inner `Err` = node error.
pub fn parse_single(body: &[u8]) -> Result<CallResult, RpcError> {
    let mut value: Value = serde_json::from_slice(body)
        .map_err(|e| RpcError::Malformed(format!("not JSON ({e})")))?;
    if !value.is_object() {
        return Err(RpcError::Malformed("not an object".into()));
    }
    Ok(parse_entry(&mut value))
}

/// Parse the answer to a batch sent with ids `first..first+count`; results in id order.
pub fn parse_batch(body: &[u8], first: u64, count: usize) -> Result<Vec<CallResult>, RpcError> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|e| RpcError::Malformed(format!("not JSON ({e})")))?;
    let mut entries = match value {
        Value::Array(entries) => entries,
        // The node refuses a whole batch with one error object.
        mut other => {
            return match parse_entry(&mut other) {
                Err(e) => Err(RpcError::Node(e)),
                Ok(_) => Err(RpcError::Malformed("batch answer is not an array".into())),
            };
        }
    };
    let mut slots: Vec<Option<CallResult>> = (0..count).map(|_| None).collect();
    for entry in entries.iter_mut() {
        let Some(id) = entry.get("id").and_then(Value::as_u64) else {
            continue;
        };
        if id < first || id >= first + count as u64 {
            continue;
        }
        slots[(id - first) as usize] = Some(parse_entry(entry));
    }
    slots
        .into_iter()
        .map(|slot| slot.ok_or_else(|| RpcError::Malformed("batch answer misses a call".into())))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// HTTP transport

enum AuthSource {
    Cookie(PathBuf),
    Fixed,
}

struct AuthState {
    source: AuthSource,
    header: String,
}

/// Hand-written HTTP/1.1 keep-alive client for the node RPC (plain HTTP, `Content-Length` or
/// chunked answers).
pub struct HttpTransport {
    endpoint: RpcEndpoint,
    auth: std::sync::Mutex<AuthState>,
    conn: tokio::sync::Mutex<Option<BufReader<TcpStream>>>,
    connects: std::sync::Mutex<VecDeque<Instant>>,
    timeout: Duration,
    pub connect_count: AtomicU64,
}

/// New connections allowed per minute (the node allows 10).
const CONNECTS_PER_MINUTE: usize = 8;

impl HttpTransport {
    pub fn new(node: &NodeConfig) -> anyhow::Result<Self> {
        let endpoint = node.endpoint()?;
        let auth = match (&node.rpc_cookie_file, &node.rpc_user, &node.rpc_password) {
            (_, Some(user), Some(password)) => AuthState {
                source: AuthSource::Fixed,
                header: basic(&format!("{user}:{password}")),
            },
            (Some(path), _, _) => AuthState {
                source: AuthSource::Cookie(path.clone()),
                // A missing cookie is not fatal at start: the node may still be starting.
                header: std::fs::read_to_string(path)
                    .map(|c| basic(c.trim()))
                    .unwrap_or_default(),
            },
            _ => anyhow::bail!("no RPC credentials"),
        };
        Ok(Self {
            endpoint,
            auth: std::sync::Mutex::new(auth),
            conn: tokio::sync::Mutex::new(None),
            connects: std::sync::Mutex::new(VecDeque::new()),
            timeout: Duration::from_secs(120),
            connect_count: AtomicU64::new(0),
        })
    }

    async fn throttle_connect(&self) {
        loop {
            let wait = {
                let mut times = self.connects.lock().unwrap_or_else(|p| p.into_inner());
                let now = Instant::now();
                while times
                    .front()
                    .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
                {
                    times.pop_front();
                }
                if times.len() < CONNECTS_PER_MINUTE {
                    times.push_back(now);
                    return;
                }
                Duration::from_secs(60) - now.duration_since(times[0])
            };
            tokio::time::sleep(wait + Duration::from_millis(50)).await;
        }
    }

    async fn connect(&self) -> Result<BufReader<TcpStream>, TransportError> {
        self.throttle_connect().await;
        self.connect_count.fetch_add(1, Ordering::Relaxed);
        let target = (self.endpoint.host.as_str(), self.endpoint.port);
        let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(target))
            .await
            .map_err(|_| TransportError::Timeout)?
            .map_err(|e| TransportError::Io(e.to_string()))?;
        let _ = stream.set_nodelay(true);
        Ok(BufReader::with_capacity(64 * 1024, stream))
    }

    fn request_bytes(&self, body: &[u8]) -> Vec<u8> {
        let auth = self.auth.lock().unwrap_or_else(|p| p.into_inner()).header.clone();
        let mut request = format!(
            "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n",
            self.endpoint.path,
            self.endpoint.host,
            self.endpoint.port,
            body.len()
        )
        .into_bytes();
        if !auth.is_empty() {
            request.extend_from_slice(format!("Authorization: Basic {auth}\r\n").as_bytes());
        }
        request.extend_from_slice(b"\r\n");
        request.extend_from_slice(body);
        request
    }
}

fn basic(credentials: &str) -> String {
    base64(credentials.as_bytes())
}

/// Standard base64 with padding.
pub fn base64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = (chunk[0] as u32) << 16
            | (*chunk.get(1).unwrap_or(&0) as u32) << 8
            | *chunk.get(2).unwrap_or(&0) as u32;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { TABLE[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[n as usize & 63] as char } else { '=' });
    }
    out
}

fn io_err(e: impl fmt::Display) -> TransportError {
    TransportError::Io(e.to_string())
}

/// Send one request on `conn` and read the whole answer. Second value: connection stays usable.
async fn exchange_http(
    conn: &mut BufReader<TcpStream>,
    request: &[u8],
) -> Result<(HttpReply, bool), TransportError> {
    conn.get_mut().write_all(request).await.map_err(io_err)?;
    let mut line = String::new();
    if conn.read_line(&mut line).await.map_err(io_err)? == 0 {
        return Err(TransportError::Io("connection closed".into()));
    }
    let status: u16 = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| TransportError::Io("bad status line".into()))?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut keep = !line.starts_with("HTTP/1.0");
    loop {
        line.clear();
        if conn.read_line(&mut line).await.map_err(io_err)? == 0 {
            return Err(TransportError::Io("connection closed in headers".into()));
        }
        let header = line.trim_end();
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            let value = value.trim();
            match name.to_ascii_lowercase().as_str() {
                "content-length" => content_length = value.parse().ok(),
                "transfer-encoding" => chunked = value.to_ascii_lowercase().contains("chunked"),
                "connection" => keep = !value.eq_ignore_ascii_case("close"),
                _ => {}
            }
        }
    }
    let mut body = Vec::new();
    if chunked {
        loop {
            line.clear();
            conn.read_line(&mut line).await.map_err(io_err)?;
            let size = usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16)
                .map_err(|_| TransportError::Io("bad chunk size".into()))?;
            if size == 0 {
                // Trailer lines until the blank one.
                loop {
                    line.clear();
                    conn.read_line(&mut line).await.map_err(io_err)?;
                    if line.trim().is_empty() {
                        break;
                    }
                }
                break;
            }
            let start = body.len();
            body.resize(start + size, 0);
            conn.read_exact(&mut body[start..]).await.map_err(io_err)?;
            let mut crlf = [0u8; 2];
            conn.read_exact(&mut crlf).await.map_err(io_err)?;
        }
    } else if let Some(length) = content_length {
        body.resize(length, 0);
        conn.read_exact(&mut body).await.map_err(io_err)?;
    } else {
        conn.read_to_end(&mut body).await.map_err(io_err)?;
        keep = false;
    }
    Ok((HttpReply { status, body }, keep))
}

impl HttpTransport {
    /// `resend`: after a failure on a reused connection, send the request once more on a new one.
    async fn post_inner(&self, body: &[u8], resend: bool) -> Result<HttpReply, TransportError> {
        let request = self.request_bytes(body);
        let mut guard = self.conn.lock().await;
        for attempt in 0..2 {
            let reused = guard.is_some();
            if guard.is_none() {
                *guard = Some(self.connect().await?);
            }
            let conn = guard.as_mut().expect("connection was just opened");
            match tokio::time::timeout(self.timeout, exchange_http(conn, &request)).await {
                Ok(Ok((reply, keep))) => {
                    if !keep {
                        *guard = None;
                    }
                    return Ok(reply);
                }
                Ok(Err(e)) => {
                    *guard = None;
                    // An idle connection the node closed: reconnect once without a backoff.
                    if resend && reused && attempt == 0 {
                        continue;
                    }
                    return Err(e);
                }
                Err(_) => {
                    *guard = None;
                    return Err(TransportError::Timeout);
                }
            }
        }
        Err(TransportError::Io("connection kept failing".into()))
    }
}

#[async_trait]
impl Transport for HttpTransport {
    async fn post(&self, body: &[u8]) -> Result<HttpReply, TransportError> {
        self.post_inner(body, true).await
    }

    async fn post_once(&self, body: &[u8]) -> Result<HttpReply, TransportError> {
        self.post_inner(body, false).await
    }

    async fn refresh_auth(&self) -> bool {
        let path = {
            let auth = self.auth.lock().unwrap_or_else(|p| p.into_inner());
            match &auth.source {
                AuthSource::Cookie(path) => path.clone(),
                AuthSource::Fixed => return false,
            }
        };
        let Ok(content) = tokio::fs::read_to_string(&path).await else {
            return false;
        };
        let header = basic(content.trim());
        let mut auth = self.auth.lock().unwrap_or_else(|p| p.into_inner());
        if auth.header == header {
            return false;
        }
        auth.header = header;
        true
    }

    fn connections(&self) -> u64 {
        self.connect_count.load(Ordering::Relaxed)
    }
}

/// Lets the client own a `Box<dyn Transport>` while the caller keeps an `Arc` for statistics.
struct SharedTransport(std::sync::Arc<HttpTransport>);

#[async_trait]
impl Transport for SharedTransport {
    async fn post(&self, body: &[u8]) -> Result<HttpReply, TransportError> {
        self.0.post(body).await
    }
    async fn post_once(&self, body: &[u8]) -> Result<HttpReply, TransportError> {
        self.0.post_once(body).await
    }
    async fn refresh_auth(&self) -> bool {
        self.0.refresh_auth().await
    }
    fn connections(&self) -> u64 {
        self.0.connections()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Fake {
        replies: Mutex<VecDeque<Result<HttpReply, TransportError>>>,
        sent: Mutex<Vec<Vec<u8>>>,
        refresh: Mutex<Vec<bool>>,
    }

    impl Fake {
        fn new(replies: Vec<Result<HttpReply, TransportError>>) -> Self {
            Self {
                replies: Mutex::new(replies.into()),
                sent: Mutex::new(Vec::new()),
                refresh: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl Transport for std::sync::Arc<Fake> {
        async fn post(&self, body: &[u8]) -> Result<HttpReply, TransportError> {
            self.sent.lock().unwrap().push(body.to_vec());
            self.replies.lock().unwrap().pop_front().expect("no reply left")
        }
        async fn refresh_auth(&self) -> bool {
            self.refresh.lock().unwrap().pop().unwrap_or(false)
        }
    }

    fn ok(body: &str) -> Result<HttpReply, TransportError> {
        Ok(HttpReply {
            status: 200,
            body: body.as_bytes().to_vec(),
        })
    }

    fn quick() -> RpcTuning {
        RpcTuning {
            rate: 1000.0,
            burst: 1000.0,
            base_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(4),
            max_attempts: 3,
        }
    }

    #[test]
    fn parses_single_and_error() {
        let ok = parse_single(br#"{"jsonrpc":"2.0","result":124378,"id":1}"#).unwrap().unwrap();
        assert_eq!(ok, json!(124378));
        let err = parse_single(br#"{"error":{"code":-5,"message":"nope"},"id":1}"#).unwrap().unwrap_err();
        assert_eq!((err.code, err.message.as_str()), (-5, "nope"));
        assert!(parse_single(b"<html>").is_err());
    }

    #[test]
    fn batch_is_reordered_by_id_and_checked() {
        let body = br#"[{"id":11,"result":"b"},{"id":10,"result":"a"},{"id":12,"error":{"code":-5,"message":"x"}}]"#;
        let out = parse_batch(body, 10, 3).unwrap();
        assert_eq!(out[0], Ok(json!("a")));
        assert_eq!(out[1], Ok(json!("b")));
        assert_eq!(out[2].as_ref().unwrap_err().code, -5);
        assert!(parse_batch(br#"[{"id":10,"result":1}]"#, 10, 2).is_err());
        let refused = br#"{"error":{"code":-32600,"message":"cap"},"id":null}"#;
        assert!(matches!(parse_batch(refused, 1, 2), Err(RpcError::Node(_))));
    }

    #[test]
    fn pacer_spends_burst_then_waits() {
        let t0 = Instant::now();
        let mut p = Pacer::new(5.0, 20.0, t0);
        assert_eq!(p.reserve(10.0, t0), Duration::ZERO);
        assert_eq!(p.reserve(10.0, t0), Duration::ZERO);
        let wait = p.reserve(10.0, t0);
        assert!((wait.as_secs_f64() - 2.0).abs() < 1e-6, "{wait:?}");
        // After 2 s of real time the debt is paid; one more unit waits 0.2 s.
        let wait = p.reserve(1.0, t0 + Duration::from_secs(2));
        assert!((wait.as_secs_f64() - 0.2).abs() < 1e-6, "{wait:?}");
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let b = |n| backoff(Duration::from_millis(500), Duration::from_secs(30), n);
        assert_eq!(b(1), Duration::from_millis(500));
        assert_eq!(b(2), Duration::from_secs(1));
        assert_eq!(b(4), Duration::from_secs(4));
        assert_eq!(b(30), Duration::from_secs(30));
    }

    #[test]
    fn base64_matches_known_values() {
        assert_eq!(base64(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(base64(b"a"), "YQ==");
    }

    #[tokio::test]
    async fn retries_then_succeeds_and_gives_up() {
        let fake = std::sync::Arc::new(Fake::new(vec![
            Err(TransportError::Io("reset".into())),
            Ok(HttpReply { status: 429, body: vec![] }),
            ok(r#"{"result":7,"id":1}"#),
        ]));
        let client = RpcClient::new(Box::new(fake.clone()), quick());
        assert_eq!(client.call("getblockcount", json!([])).await.unwrap(), json!(7));
        assert_eq!(client.stats.retries.load(Ordering::Relaxed), 2);
        assert_eq!(client.stats.rate_limited.load(Ordering::Relaxed), 1);

        let fake = std::sync::Arc::new(Fake::new(vec![
            Err(TransportError::Timeout),
            Err(TransportError::Timeout),
            Err(TransportError::Timeout),
        ]));
        let client = RpcClient::new(Box::new(fake), quick());
        assert!(matches!(
            client.call("x", json!([])).await,
            Err(RpcError::Unreachable(_))
        ));
    }

    #[tokio::test]
    async fn call_once_never_retries() {
        for failure in [
            Err(TransportError::Timeout),
            Err(TransportError::Io("reset".into())),
            Ok(HttpReply { status: 503, body: vec![] }),
        ] {
            let fake = std::sync::Arc::new(Fake::new(vec![failure, ok(r#"{"result":1,"id":1}"#)]));
            let client = RpcClient::new(Box::new(fake.clone()), quick());
            let error = client.call_once("sendrawtransaction", json!(["00"])).await.unwrap_err();
            assert!(matches!(error, RpcError::Unreachable(_)), "{error}");
            assert_eq!(fake.sent.lock().unwrap().len(), 1, "sent exactly once");
            assert_eq!(client.stats.retries.load(Ordering::Relaxed), 0);
        }
        // A node error object still comes back as one.
        let fake = std::sync::Arc::new(Fake::new(vec![ok(r#"{"error":{"code":-26,"message":"no"},"id":1}"#)]));
        let client = RpcClient::new(Box::new(fake), quick());
        assert!(matches!(client.call_once("x", json!([])).await, Err(RpcError::Node(_))));
    }

    #[tokio::test]
    async fn auth_failure_refreshes_once() {
        let fake = std::sync::Arc::new(Fake::new(vec![
            Ok(HttpReply { status: 401, body: vec![] }),
            ok(r#"{"result":1,"id":1}"#),
            Ok(HttpReply { status: 401, body: vec![] }),
            Ok(HttpReply { status: 401, body: vec![] }),
        ]));
        fake.refresh.lock().unwrap().extend([true]);
        let client = RpcClient::new(Box::new(fake.clone()), quick());
        assert!(client.call("a", json!([])).await.is_ok());
        // Cookie unchanged: a 401 is final.
        assert!(matches!(client.call("a", json!([])).await, Err(RpcError::Auth)));
    }

    #[tokio::test]
    async fn batches_are_cut_into_tens() {
        let ids = |first: u64, n: u64| {
            let items: Vec<String> =
                (first..first + n).map(|i| format!(r#"{{"id":{i},"result":{i}}}"#)).collect();
            ok(&format!("[{}]", items.join(",")))
        };
        let fake = std::sync::Arc::new(Fake::new(vec![ids(1, 10), ids(11, 5)]));
        let client = RpcClient::new(Box::new(fake.clone()), quick());
        let calls: Vec<(&str, Value)> = (0..15).map(|i| ("getblockhash", json!([i]))).collect();
        let out = client.batch(&calls).await.unwrap();
        assert_eq!(out.len(), 15);
        assert_eq!(out[14], Ok(json!(15)));
        assert_eq!(fake.sent.lock().unwrap().len(), 2);
    }
}
