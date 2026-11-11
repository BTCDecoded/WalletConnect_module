//! Block parsing by byte offsets, and hash helpers.
//!
//! Hash byte order: a `Hash` here is the internal digest order, the same order `calculate_tx_id`
//! uses. Node RPC and Electrum show hashes reversed; see [`to_display_hex`].

use anyhow::{Result, anyhow, bail};
use blvm_protocol::block::calculate_tx_id;
use blvm_protocol::serialization::{
    decode_varint, deserialize_block_header, deserialize_transaction_with_offset,
};
use blvm_protocol::{Block, Hash};
use sha2::{Digest, Sha256};
use std::ops::Range;

/// Double SHA-256, internal digest order.
pub fn sha256d(data: &[u8]) -> Hash {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

/// Hash of an 80-byte header (internal digest order; display form is the reverse).
pub fn header_hash(header: &[u8]) -> Hash {
    sha256d(header)
}

/// Hash as the node RPC and Electrum print it: byte-reversed, hex.
pub fn to_display_hex(hash: &Hash) -> String {
    let mut display = *hash;
    display.reverse();
    hex::encode(display)
}

/// Inverse of [`to_display_hex`].
pub fn from_display_hex(text: &str) -> Option<Hash> {
    let bytes = hex::decode(text.trim()).ok()?;
    let mut hash: Hash = bytes.try_into().ok()?;
    hash.reverse();
    Some(hash)
}

/// SHA-256 of a scriptPubKey, byte-reversed: the script hash in the form the Electrum protocol
/// sends (its plain hex is the wire string). Rows and the watch registry use the same form.
pub fn script_hash(script: &[u8]) -> Hash {
    let digest = Sha256::digest(script);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out.reverse();
    out
}

/// Outputs that can never be spent (a script starting with OP_RETURN) get no index row.
pub fn is_unspendable(script: &[u8]) -> bool {
    script.first() == Some(&0x6a)
}

/// What the index writes for one block: output script hashes (spendable outputs only),
/// spent outpoints (coinbase inputs left out) and transaction ids.
#[derive(Default)]
pub struct BlockFacts {
    pub scripts: Vec<Hash>,
    pub spends: Vec<(Hash, u32)>,
    pub txids: Vec<Hash>,
}

pub fn block_facts(parsed: &ParsedBlock) -> BlockFacts {
    let mut facts = BlockFacts { txids: parsed.txids.clone(), ..BlockFacts::default() };
    for tx in parsed.block.transactions.iter() {
        for output in tx.outputs.iter() {
            if !is_unspendable(&output.script_pubkey) {
                facts.scripts.push(script_hash(&output.script_pubkey));
            }
        }
        for input in tx.inputs.iter() {
            if input.prevout.index != 0xffff_ffff {
                facts.spends.push((input.prevout.hash, input.prevout.index));
            }
        }
    }
    facts
}

/// Inputs and outputs of one raw transaction, read straight from its bytes.
pub struct TxIo {
    /// Previous output of each input (all of them, a coinbase input included).
    pub inputs: Vec<(Hash, u32)>,
    /// Value and the script's byte range inside the transaction bytes, per output.
    pub outputs: Vec<(i64, Range<usize>)>,
}

fn take<'a>(raw: &'a [u8], at: &mut usize, n: usize) -> Result<&'a [u8]> {
    let end = at.checked_add(n).filter(|end| *end <= raw.len()).ok_or_else(|| anyhow!("transaction is cut short"))?;
    let out = &raw[*at..end];
    *at = end;
    Ok(out)
}

fn varint(raw: &[u8], at: &mut usize) -> Result<usize> {
    let (value, used) = decode_varint(raw.get(*at..).unwrap_or(&[])).map_err(|e| anyhow!("varint: {e}"))?;
    *at += used;
    usize::try_from(value).map_err(|_| anyhow!("length too large"))
}

/// Read the inputs and outputs of a raw transaction (witness form or not) without building a
/// transaction object.
pub fn scan_tx(raw: &[u8]) -> Result<TxIo> {
    let mut at = 0usize;
    take(raw, &mut at, 4)?;
    let segwit = raw.get(4) == Some(&0) && raw.get(5).is_some_and(|flag| *flag != 0);
    if segwit {
        at = 6;
    }
    let n_in = varint(raw, &mut at)?;
    if n_in > raw.len() {
        bail!("bad input count");
    }
    // Every input takes at least 41 bytes: do not reserve more than the rest can hold.
    let mut inputs = Vec::with_capacity(n_in.min(raw.len().saturating_sub(at) / 41));
    for _ in 0..n_in {
        let hash: Hash = take(raw, &mut at, 32)?.try_into().expect("32 bytes");
        let index = u32::from_le_bytes(take(raw, &mut at, 4)?.try_into().expect("4 bytes"));
        let script_len = varint(raw, &mut at)?;
        take(raw, &mut at, script_len)?;
        take(raw, &mut at, 4)?;
        inputs.push((hash, index));
    }
    let n_out = varint(raw, &mut at)?;
    if n_out > raw.len() {
        bail!("bad output count");
    }
    // Every output takes at least 9 bytes.
    let mut outputs = Vec::with_capacity(n_out.min(raw.len().saturating_sub(at) / 9));
    for _ in 0..n_out {
        let value = i64::from_le_bytes(take(raw, &mut at, 8)?.try_into().expect("8 bytes"));
        let script_len = varint(raw, &mut at)?;
        let start = at;
        take(raw, &mut at, script_len)?;
        outputs.push((value, start..at));
    }
    // The witness data and the lock time are not needed.
    Ok(TxIo { inputs, outputs })
}

/// A block parsed from wire bytes, with where each transaction sits in those bytes.
pub struct ParsedBlock {
    pub block: Block,
    /// Byte range of each transaction (witness data included) inside the raw block.
    pub ranges: Vec<Range<usize>>,
    /// Transaction ids, internal digest order.
    pub txids: Vec<Hash>,
}

/// Parse a raw block. Transactions are cut out by offsets, never re-serialized.
pub fn parse_block(raw: &[u8]) -> Result<ParsedBlock> {
    if raw.len() == 80 {
        // A bare header (the genesis block, which the node serves without a body).
        let header = deserialize_block_header(raw).map_err(|e| anyhow!("header: {e}"))?;
        return Ok(ParsedBlock {
            block: Block::from_parts(header, Vec::new().into_boxed_slice()),
            ranges: Vec::new(),
            txids: Vec::new(),
        });
    }
    if raw.len() < 81 {
        bail!("block is too short");
    }
    let header = deserialize_block_header(&raw[..80]).map_err(|e| anyhow!("header: {e}"))?;
    let (count, used) = decode_varint(&raw[80..]).map_err(|e| anyhow!("tx count: {e}"))?;
    if count == 0 || count > raw.len() as u64 {
        bail!("bad transaction count");
    }
    let mut offset = 80 + used;
    // A transaction takes at least 60 bytes: do not reserve more than the rest can hold.
    let reserve = (count as usize).min((raw.len() - offset) / 60);
    let mut transactions = Vec::with_capacity(reserve);
    let mut ranges = Vec::with_capacity(reserve);
    let mut txids = Vec::with_capacity(reserve);
    for _ in 0..count {
        let (tx, consumed) = deserialize_transaction_with_offset(&raw[offset..])
            .map_err(|e| anyhow!("transaction: {e}"))?;
        txids.push(calculate_tx_id(&tx));
        ranges.push(offset..offset + consumed);
        offset += consumed;
        transactions.push(tx);
    }
    Ok(ParsedBlock {
        block: Block::from_parts(header, transactions.into_boxed_slice()),
        ranges,
        txids,
    })
}

/// Parse one raw transaction; returns it with its id. Rejects trailing bytes.
pub fn parse_transaction(raw: &[u8]) -> Result<(blvm_protocol::Transaction, Hash)> {
    let (tx, consumed) =
        deserialize_transaction_with_offset(raw).map_err(|e| anyhow!("transaction: {e}"))?;
    if consumed != raw.len() {
        bail!("trailing bytes after transaction");
    }
    let txid = calculate_tx_id(&tx);
    Ok((tx, txid))
}

/// `prev_block_hash` field (internal order) of a raw block or header.
pub fn prev_hash(raw: &[u8]) -> Option<Hash> {
    raw.get(4..36)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use blvm_protocol::serialization::{serialize_block_with_witnesses, serialize_transaction_with_witness};
    use crate::testutil::*;

    #[test]
    fn offsets_cut_out_witness_transactions_exactly() {
        let cb = tx(1, &[], &[(50, S0)]);
        let spend = tx(2, &[([7; 32], 0)], &[(40, S1)]);
        let witness = vec![vec![vec![1u8, 2, 3], vec![4u8; 33]]];
        let with = serialize_transaction_with_witness(&spend, &witness).unwrap();
        assert_ne!(with, raw_tx(&spend), "witness form differs from the stripped form");
        let header = mk_block([0; 32], 1, vec![cb.clone()]);
        let mut raw = header[..80].to_vec();
        raw.push(2);
        raw.extend_from_slice(&raw_tx(&cb));
        raw.extend_from_slice(&with);
        let parsed = parse_block(&raw).unwrap();
        assert_eq!(parsed.txids, vec![txid(&cb), txid(&spend)], "ids ignore witness data");
        assert_eq!(&raw[parsed.ranges[1].clone()], with.as_slice());
        assert_eq!(parsed.ranges[1].end, raw.len());
        let (_, id) = parse_transaction(&with).unwrap();
        assert_eq!(id, txid(&spend));
        // Re-serializing the parsed block with its witnesses gives the same bytes.
        let (block, witnesses) =
            blvm_protocol::serialization::deserialize_block_with_witnesses(&raw).unwrap();
        assert_eq!(serialize_block_with_witnesses(&block, &witnesses, true), raw);
    }

    /// A real Testnet4 block (height 5500, three transactions, witness data) saved from the node.
    #[test]
    fn real_testnet4_block_parses_and_round_trips() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/testnet4-block-5500.json")).unwrap();
        let raw = hex::decode(fixture["raw"].as_str().unwrap()).unwrap();
        let parsed = parse_block(&raw).unwrap();
        let expected: Vec<String> = fixture["txids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let got: Vec<String> = parsed.txids.iter().map(to_display_hex).collect();
        assert_eq!(got, expected, "transaction ids match the node");
        assert_eq!(to_display_hex(&header_hash(&raw[..80])), fixture["hash"].as_str().unwrap());
        assert_eq!(parsed.ranges.last().unwrap().end, raw.len());
        // Each cut-out slice is one whole transaction with the same id.
        for (range, id) in parsed.ranges.iter().zip(&parsed.txids) {
            assert_eq!(parse_transaction(&raw[range.clone()]).unwrap().1, *id);
        }
        // Parse, then re-serialize with witnesses: exact bytes.
        let (block, witnesses) =
            blvm_protocol::serialization::deserialize_block_with_witnesses(&raw).unwrap();
        assert_eq!(serialize_block_with_witnesses(&block, &witnesses, true), raw);
    }

    #[test]
    fn scan_tx_agrees_with_the_full_parser_on_a_real_block() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/testnet4-block-5500.json")).unwrap();
        let raw = hex::decode(fixture["raw"].as_str().unwrap()).unwrap();
        let parsed = parse_block(&raw).unwrap();
        let mut witness_seen = false;
        for (range, tx) in parsed.ranges.iter().zip(parsed.block.transactions.iter()) {
            let bytes = &raw[range.clone()];
            witness_seen |= bytes.get(4) == Some(&0);
            let io = scan_tx(bytes).unwrap();
            let inputs: Vec<(Hash, u32)> = tx.inputs.iter().map(|i| (i.prevout.hash, i.prevout.index)).collect();
            assert_eq!(io.inputs, inputs);
            assert_eq!(io.outputs.len(), tx.outputs.len());
            for ((value, script), output) in io.outputs.iter().zip(tx.outputs.iter()) {
                assert_eq!(*value, output.value);
                assert_eq!(&bytes[script.clone()], output.script_pubkey.as_slice());
            }
        }
        assert!(witness_seen, "the fixture has witness transactions");
        assert!(scan_tx(&raw[parsed.ranges[1].start..parsed.ranges[1].start + 30]).is_err());
    }

    #[test]
    fn facts_skip_op_return_and_coinbase_inputs() {
        let cb = tx(1, &[], &[(50, S0), (0, &[0x6a, 0x01, 0x02])]);
        let spend = tx(2, &[([7; 32], 3)], &[(40, S1)]);
        let raw = mk_block([0; 32], 1, vec![cb.clone(), spend.clone()]);
        let facts = block_facts(&parse_block(&raw).unwrap());
        assert_eq!(facts.scripts, vec![script_hash(S0), script_hash(S1)]);
        assert_eq!(facts.spends, vec![([7; 32], 3)]);
        assert_eq!(facts.txids, vec![txid(&cb), txid(&spend)]);
    }

    #[test]
    fn display_hex_round_trips() {
        let h: Hash = std::array::from_fn(|i| i as u8);
        let text = to_display_hex(&h);
        assert!(text.starts_with("1f1e"));
        assert_eq!(from_display_hex(&text), Some(h));
        assert_eq!(from_display_hex("zz"), None);
    }
}
