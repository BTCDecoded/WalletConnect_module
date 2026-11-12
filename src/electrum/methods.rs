//! The Electrum method table.

use super::protocol::{Params, RpcError};
use super::session::{Session, Sub};
use super::{
    History, MAX_HEADERS, MAX_SUBSCRIPTIONS, blocking, header_json, chain_err, history_too_large, index_err,
    merkle,
};
use crate::block::{from_display_hex, header_hash, to_display_hex};
use crate::status::VERSION;
use blvm_protocol::Hash;
use serde_json::{Value, json};

pub const PROTOCOL: &str = "1.4";

fn parse_version(text: &str) -> Option<[u32; 3]> {
    let mut out = [0u32; 3];
    let mut count = 0;
    for part in text.split('.') {
        if count == 3 {
            return None;
        }
        out[count] = part.trim().parse().ok()?;
        count += 1;
    }
    (count > 0).then_some(out)
}

/// Is protocol 1.4 inside what the client offers (a string, or `[min, max]`)?
pub fn accepts_version(offer: Option<&Value>) -> Result<bool, RpcError> {
    let bad = || RpcError::invalid_params("protocol_version must be a string or [min, max]");
    let ours = parse_version(PROTOCOL).expect("constant");
    let (min, max) = match offer {
        None => return Ok(true),
        // One version string: `1.4` or `1.4.x` (some wallets send `1.4.2`) is ours.
        Some(Value::String(v)) => {
            let v = parse_version(v).ok_or_else(bad)?;
            return Ok(v[0] == ours[0] && v[1] == ours[1]);
        }
        Some(Value::Array(pair)) if pair.len() == 2 => {
            let min = parse_version(pair[0].as_str().ok_or_else(bad)?).ok_or_else(bad)?;
            let max = parse_version(pair[1].as_str().ok_or_else(bad)?).ok_or_else(bad)?;
            (min, max)
        }
        Some(_) => return Err(bad()),
    };
    Ok(min <= ours && ours <= max)
}

/// Printable ASCII only, at most 32 characters.
pub fn clean_client_name(raw: &str) -> String {
    raw.chars().filter(|c| (' '..='~').contains(c)).take(32).collect::<String>().trim().to_string()
}

fn scripthash(params: &Params, index: usize) -> Result<(Hash, String), RpcError> {
    let text = params.string(index, "scripthash")?;
    if text.len() != 64 {
        return Err(RpcError::invalid_params("scripthash must be 64 hex characters"));
    }
    let bytes = hex::decode(text).map_err(|_| RpcError::invalid_params("scripthash is not hex"))?;
    let hash: Hash = bytes.try_into().map_err(|_| RpcError::invalid_params("scripthash length"))?;
    Ok((hash, text.to_string()))
}

fn tx_hash(params: &Params, index: usize) -> Result<Hash, RpcError> {
    let text = params.string(index, "tx_hash")?;
    if text.len() != 64 {
        return Err(RpcError::invalid_params("tx_hash must be 64 hex characters"));
    }
    from_display_hex(text).ok_or_else(|| RpcError::invalid_params("tx_hash is not hex"))
}

fn display_branch(branch: &[Hash]) -> Vec<String> {
    branch.iter().map(to_display_hex).collect()
}

pub async fn dispatch(s: &mut Session, method: &str, params: Value) -> Result<Value, RpcError> {
    let p = Params::from_value(params)?;
    match method {
        "server.version" => server_version(s, &p),
        "server.banner" => Ok(json!("blvm-wallet-gateway: wallets served by your own node")),
        "server.donation_address" => Ok(json!("")),
        "server.ping" => Ok(Value::Null),
        "server.peers.subscribe" => Ok(json!([])),
        "server.add_peer" => Ok(json!(false)),
        "server.features" => server_features(s).await,
        "blockchain.headers.subscribe" => headers_subscribe(s).await,
        "blockchain.block.header" => block_header(s, &p).await,
        "blockchain.block.headers" => block_headers(s, &p).await,
        "blockchain.estimatefee" => estimate_fee(s, &p).await,
        "blockchain.relayfee" => Ok(json!(0.00001)),
        "mempool.get_fee_histogram" => Ok(json!([])),
        "blockchain.scripthash.get_history" => {
            let (hash, _) = scripthash(&p, 0)?;
            Ok(read_history(s, hash, true).await?.full_json())
        }
        "blockchain.scripthash.get_mempool" => {
            let (hash, _) = scripthash(&p, 0)?;
            Ok(Value::Array(read_history(s, hash, true).await?.mempool_json()))
        }
        "blockchain.scripthash.get_balance" => {
            let (hash, _) = scripthash(&p, 0)?;
            let (confirmed, unconfirmed) = s.hub.chain.balance(&hash).await.map_err(index_err)?;
            Ok(json!({"confirmed": confirmed, "unconfirmed": unconfirmed}))
        }
        "blockchain.scripthash.listunspent" => {
            let (hash, _) = scripthash(&p, 0)?;
            let list = s.hub.chain.unspent(&hash).await.map_err(index_err)?;
            if list.len() > s.hub.max_history {
                return Err(history_too_large());
            }
            Ok(Value::Array(
                list.iter()
                    .map(|u| {
                        json!({"tx_hash": to_display_hex(&u.txid), "tx_pos": u.vout,
                               "height": u.height, "value": u.value})
                    })
                    .collect(),
            ))
        }
        "blockchain.scripthash.subscribe" => scripthash_subscribe(s, &p).await,
        "blockchain.scripthash.unsubscribe" => {
            let (hash, _) = scripthash(&p, 0)?;
            let removed = s.subs.remove(&hash).is_some();
            s.retry.remove(&hash);
            if removed {
                s.hub.chain.unwatch(&hash);
            }
            Ok(json!(removed))
        }
        "blockchain.transaction.get" => transaction_get(s, &p).await,
        "blockchain.transaction.broadcast" => transaction_broadcast(s, &p).await,
        "blockchain.transaction.get_merkle" => transaction_get_merkle(s, &p).await,
        "blockchain.transaction.id_from_pos" => transaction_id_from_pos(s, &p).await,
        _ => Err(RpcError::method_not_found(method)),
    }
}

fn server_version(s: &mut Session, p: &Params) -> Result<Value, RpcError> {
    if let Some(name) = p.get(0).and_then(Value::as_str) {
        let name = clean_client_name(name);
        if !name.is_empty() {
            s.hub.rename_client(s.id, &name);
        }
    }
    if !accepts_version(p.get(1))? {
        s.close = true;
        return Err(RpcError::bad_request(format!(
            "unsupported protocol version; this server speaks {PROTOCOL}"
        )));
    }
    Ok(json!([format!("blvm-wallet-gateway {VERSION}"), PROTOCOL]))
}

async fn server_features(s: &Session) -> Result<Value, RpcError> {
    let genesis = s.hub.chain.header(0).map_err(index_err)?
        .ok_or_else(|| RpcError::internal("the index has no genesis header yet"))?;
    Ok(json!({
        "genesis_hash": to_display_hex(&header_hash(&genesis)),
        "hosts": {},
        "protocol_max": PROTOCOL,
        "protocol_min": PROTOCOL,
        "pruning": null,
        "server_version": format!("blvm-wallet-gateway {VERSION}"),
        "hash_function": "sha256",
    }))
}

async fn headers_subscribe(s: &mut Session) -> Result<Value, RpcError> {
    let (height, header) = s.hub.chain.tip().map_err(index_err)?
        .ok_or_else(|| RpcError::internal("the index is empty"))?;
    s.headers_sub = true;
    Ok(header_json(height, &header))
}

async fn block_header(s: &mut Session, p: &Params) -> Result<Value, RpcError> {
    let height = p.uint(0, "height")?;
    let cp = p.opt_uint(1, "cp_height", 0)?;
    s.check_cp(cp, std::time::Instant::now())?;
    let hub = s.hub.clone();
    blocking(move || {
        let header = hub
            .chain
            .header(height)
            .map_err(index_err)?
            .ok_or_else(|| RpcError::bad_request(format!("height {height} is out of range")))?;
        if cp == 0 {
            return Ok(json!(hex::encode(header)));
        }
        if height > cp {
            return Err(RpcError::bad_request(format!("height {height} must be <= cp_height {cp}")));
        }
        let tree = hub.header_tree(cp)?;
        let branch = merkle::branch(&tree, height as usize);
        Ok(json!({"header": hex::encode(header), "branch": display_branch(&branch),
                  "root": to_display_hex(&merkle::root(&tree))}))
    })
    .await
}

async fn block_headers(s: &mut Session, p: &Params) -> Result<Value, RpcError> {
    let start = p.uint(0, "start_height")?;
    let count = p.uint(1, "count")?.min(MAX_HEADERS);
    let cp = p.opt_uint(2, "cp_height", 0)?;
    s.check_cp(cp, std::time::Instant::now())?;
    let hub = s.hub.clone();
    blocking(move || {
        let headers = hub.chain.headers(start, count as u32).map_err(index_err)?;
        let mut hex_all = String::with_capacity(headers.len() * 160);
        for header in &headers {
            hex_all.push_str(&hex::encode(header));
        }
        let mut out = json!({"count": headers.len(), "hex": hex_all, "max": MAX_HEADERS});
        if cp > 0 && !headers.is_empty() {
            let last = start + headers.len() as u64 - 1;
            if last > cp {
                return Err(RpcError::bad_request(format!("end height {last} must be <= cp_height {cp}")));
            }
            let tree = hub.header_tree(cp)?;
            out["root"] = json!(to_display_hex(&merkle::root(&tree)));
            out["branch"] = json!(display_branch(&merkle::branch(&tree, last as usize)));
        }
        Ok(out)
    })
    .await
}

async fn estimate_fee(s: &Session, p: &Params) -> Result<Value, RpcError> {
    let blocks = p.uint(0, "number")?.clamp(1, 1008) as u32;
    match s.hub.chain.estimate_fee(blocks).await {
        Ok(Some(rate)) if rate > 0.0 => Ok(json!(rate)),
        Ok(_) => Ok(json!(-1)),
        Err(_) => Err(RpcError::internal("the node could not estimate a fee")),
    }
}

async fn read_history(s: &Session, hash: Hash, with_fees: bool) -> Result<History, RpcError> {
    History::read(&s.hub.chain, &hash, s.hub.max_history, with_fees).await
}

async fn scripthash_subscribe(s: &mut Session, p: &Params) -> Result<Value, RpcError> {
    let (hash, text) = scripthash(p, 0)?;
    if !s.subs.contains_key(&hash) && s.subs.len() >= MAX_SUBSCRIPTIONS {
        return Err(RpcError::bad_request("too many subscriptions on this connection"));
    }
    // The registry keeps the script's state and watches it for changes from here on: watch
    // first, then read, so nothing between the two is missed.
    let new = !s.subs.contains_key(&hash);
    if new {
        s.hub.chain.watch(&hash);
    } else {
        // A repeated subscribe tries a script that was given up as too large again.
        s.hub.chain.retry(&hash);
    }
    let status = match read_history(s, hash, false).await {
        Ok(history) => {
            s.retry.remove(&hash);
            history.status()
        }
        Err(e) => {
            if new {
                s.hub.chain.unwatch(&hash);
            } else {
                // Already subscribed: too large is given up, anything else is retried.
                s.read_failed(hash, &e, std::time::Instant::now());
            }
            return Err(e);
        }
    };
    s.subs.insert(hash, Sub { text, status: status.clone() });
    Ok(status.map_or(Value::Null, Value::String))
}

async fn transaction_get(s: &Session, p: &Params) -> Result<Value, RpcError> {
    let txid = tx_hash(p, 0)?;
    if p.opt_bool(1, "verbose")? {
        return Err(RpcError::bad_request(
            "verbose transactions are not supported by this server; request the raw hex",
        ));
    }
    match s.hub.chain.raw_transaction(&txid).await {
        Ok(Some(raw)) => Ok(json!(hex::encode(raw))),
        Ok(None) => Err(RpcError::bad_request("no such mempool or blockchain transaction")),
        Err(e) => Err(chain_err(&e, "the node or the index could not provide the transaction")),
    }
}

async fn transaction_broadcast(s: &Session, p: &Params) -> Result<Value, RpcError> {
    let raw = p.string(0, "raw_tx")?;
    if raw.is_empty() || raw.len() % 2 != 0 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RpcError::invalid_params("raw_tx must be hex"));
    }
    match s.hub.chain.broadcast(raw).await {
        Ok(txid) => Ok(json!(txid)),
        Err(message) => Err(RpcError::bad_request(format!(
            "the transaction was rejected by network rules.\n\n{message}"
        ))),
    }
}

async fn block_txids(s: &Session, height: u64) -> Result<Vec<Hash>, RpcError> {
    match s.hub.chain.block_txids(height).await {
        Ok(Some(txids)) if !txids.is_empty() => Ok(txids),
        Ok(_) => Err(RpcError::bad_request(format!("no block with transactions at height {height}"))),
        Err(e) => Err(chain_err(&e, "the node or the index could not provide the block")),
    }
}

async fn transaction_get_merkle(s: &Session, p: &Params) -> Result<Value, RpcError> {
    let txid = tx_hash(p, 0)?;
    let height = p.uint(1, "height")?;
    let txids = block_txids(s, height).await?;
    let pos = txids
        .iter()
        .position(|t| *t == txid)
        .ok_or_else(|| RpcError::bad_request(format!("transaction is not in the block at height {height}")))?;
    let tree = merkle::levels(&txids);
    Ok(json!({"block_height": height, "merkle": display_branch(&merkle::branch(&tree, pos)), "pos": pos}))
}

async fn transaction_id_from_pos(s: &Session, p: &Params) -> Result<Value, RpcError> {
    let height = p.uint(0, "height")?;
    let pos = p.uint(1, "tx_pos")? as usize;
    let with_merkle = p.opt_bool(2, "merkle")?;
    let txids = block_txids(s, height).await?;
    let txid = txids
        .get(pos)
        .ok_or_else(|| RpcError::bad_request(format!("no transaction at position {pos} in block {height}")))?;
    if !with_merkle {
        return Ok(json!(to_display_hex(txid)));
    }
    let tree = merkle::levels(&txids);
    Ok(json!({"tx_hash": to_display_hex(txid), "merkle": display_branch(&merkle::branch(&tree, pos))}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_negotiation() {
        assert!(accepts_version(Some(&json!("1.4"))).unwrap());
        assert!(accepts_version(Some(&json!(["1.4", "1.4.2"]))).unwrap());
        assert!(accepts_version(Some(&json!(["1.1", "1.5"]))).unwrap());
        assert!(accepts_version(Some(&json!(["1.4.0", "2"]))).unwrap());
        assert!(!accepts_version(Some(&json!(["1.1", "1.3"]))).unwrap());
        assert!(!accepts_version(Some(&json!(["1.5", "1.6"]))).unwrap());
        assert!(!accepts_version(Some(&json!("1.2"))).unwrap());
        // A single version string: 1.4 or 1.4.x. Lists stay as they are.
        for ok in ["1.4", "1.4.0", "1.4.2", "1.4.10"] {
            assert!(accepts_version(Some(&json!(ok))).unwrap(), "{ok}");
        }
        for no in ["1.5", "1.3.9", "2.4", "1", "1.4.2.1"] {
            assert!(!accepts_version(Some(&json!(no))).unwrap_or(false), "{no}");
        }
        assert!(accepts_version(Some(&json!(7))).is_err());
        assert!(accepts_version(Some(&json!(["x", "1.4"]))).is_err());
        assert_eq!(clean_client_name("Spar\u{7}row \u{e9}1.2"), "Sparrow 1.2");
        assert_eq!(clean_client_name(&"a".repeat(80)).len(), 32);
    }
}
