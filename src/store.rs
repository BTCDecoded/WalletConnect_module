//! The compact index, in sled (all numbers big-endian).
//!
//! Rows are tiny and only say that something happened at a height; the details are read back
//! from the node's blocks when a wallet asks (see `chain.rs`):
//!
//! | key                                       | value    | meaning                                 |
//! |-------------------------------------------|----------|-----------------------------------------|
//! | `H` height(4)                             | header   | the 80-byte header at that height       |
//! | `F` script hash[..8] height(4)            | (empty)  | a script was paid at this height        |
//! | `S` spent txid[..8] vout(4) height(4)     | (empty)  | this outpoint was spent at this height  |
//! | `T` txid[..8] height(4)                   | (empty)  | a transaction is in the block there     |
//! | `M` `schema`                              | marker   | `compact-1`                             |
//! | `M` `tip`                                 | h + hdr  | indexed tip: height(4) and its header   |
//!
//! No values, scripts or full hashes are stored. Rows of blocks that a reorganisation dropped may
//! stay: every candidate height is checked against the block that is on the chain at that height
//! now, so they only cost a wasted look.

use crate::block::BlockFacts;
use crate::chain::Header;
use anyhow::{Context, Result, bail};
use blvm_protocol::Hash;
use std::path::Path;

/// Marker of the row layout above.
pub const SCHEMA: &[u8] = b"compact-1";
/// Tree name of the previous (library) index; a folder that has it is the old format.
const OLD_TREE: &str = "script_history";
const TREE: &str = "compact";
const SCHEMA_KEY: &[u8] = b"Mschema";
const TIP_KEY: &[u8] = b"Mtip";

/// The data folder holds an index in another format. Never repaired in place: the user deletes
/// the folder (the console offers that) and the index is rebuilt.
#[derive(Debug)]
pub struct IndexFormatChanged;

impl std::fmt::Display for IndexFormatChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("index format changed, rebuild the index")
    }
}

impl std::error::Error for IndexFormatChanged {}

fn header_key(height: u32) -> [u8; 5] {
    let mut key = [b'H', 0, 0, 0, 0];
    key[1..].copy_from_slice(&height.to_be_bytes());
    key
}

fn script_key(script_hash: &Hash, height: u32) -> [u8; 13] {
    let mut key = [0u8; 13];
    key[0] = b'F';
    key[1..9].copy_from_slice(&script_hash[..8]);
    key[9..].copy_from_slice(&height.to_be_bytes());
    key
}

fn spend_key(txid: &Hash, vout: u32, height: u32) -> [u8; 17] {
    let mut key = [0u8; 17];
    key[0] = b'S';
    key[1..9].copy_from_slice(&txid[..8]);
    key[9..13].copy_from_slice(&vout.to_be_bytes());
    key[13..].copy_from_slice(&height.to_be_bytes());
    key
}

fn tx_key(txid: &Hash, height: u32) -> [u8; 13] {
    let mut key = [0u8; 13];
    key[0] = b'T';
    key[1..9].copy_from_slice(&txid[..8]);
    key[9..].copy_from_slice(&height.to_be_bytes());
    key
}

fn tip_value(height: u32, header: &Header) -> [u8; 84] {
    let mut value = [0u8; 84];
    value[..4].copy_from_slice(&height.to_be_bytes());
    value[4..].copy_from_slice(header);
    value
}

fn height32(height: u64) -> Result<u32> {
    u32::try_from(height).context("block height does not fit the index")
}

pub struct SledStore {
    db: sled::Db,
    tree: sled::Tree,
}

impl SledStore {
    /// Open with the default page cache (128 MiB).
    pub fn open(dir: &Path) -> Result<Self> {
        Self::open_with_cache(dir, 128)
    }

    /// Open (or create) the database in `dir` with a page cache of `cache_mb` MiB. A folder in
    /// the old library format, or with another schema marker, is refused with
    /// [`IndexFormatChanged`]; nothing is changed in it.
    pub fn open_with_cache(dir: &Path, cache_mb: u64) -> Result<Self> {
        let db = sled::Config::new()
            .path(dir)
            .cache_capacity(cache_mb.saturating_mul(1024 * 1024))
            .open()?;
        if db.tree_names().iter().any(|name| name.as_ref() == OLD_TREE.as_bytes()) {
            return Err(IndexFormatChanged.into());
        }
        let tree = db.open_tree(TREE)?;
        match tree.get(SCHEMA_KEY)? {
            Some(marker) if marker.as_ref() == SCHEMA => {}
            Some(_) => return Err(IndexFormatChanged.into()),
            None if tree.is_empty() => {
                tree.insert(SCHEMA_KEY, SCHEMA)?;
            }
            None => return Err(IndexFormatChanged.into()),
        }
        Ok(Self { db, tree })
    }

    pub fn flush(&self) -> Result<()> {
        self.db.flush()?;
        Ok(())
    }

    pub fn size_on_disk(&self) -> u64 {
        self.db.size_on_disk().unwrap_or(0)
    }

    pub fn header(&self, height: u64) -> Result<Option<Header>> {
        let Ok(height) = u32::try_from(height) else {
            return Ok(None);
        };
        match self.tree.get(header_key(height))? {
            Some(bytes) => Ok(Some(
                bytes.as_ref().try_into().map_err(|_| anyhow::anyhow!("stored header has the wrong length"))?,
            )),
            None => Ok(None),
        }
    }

    /// Indexed tip height and header; `None` for an empty index.
    pub fn tip(&self) -> Result<Option<(u64, Header)>> {
        let Some(value) = self.tree.get(TIP_KEY)? else {
            return Ok(None);
        };
        if value.len() != 84 {
            bail!("stored tip has the wrong length");
        }
        let height = u32::from_be_bytes(value[..4].try_into().expect("4 bytes")) as u64;
        let header: Header = value[4..].try_into().expect("80 bytes");
        Ok(Some((height, header)))
    }

    /// Write the rows of one block in one batch; the tip moves to it when it is not below.
    pub fn put_block(&self, height: u64, header: &Header, facts: &BlockFacts) -> Result<()> {
        let height = height32(height)?;
        let mut batch = sled::Batch::default();
        batch.insert(&header_key(height), header.as_slice());
        for script in &facts.scripts {
            batch.insert(&script_key(script, height), &[]);
        }
        for (txid, vout) in &facts.spends {
            batch.insert(&spend_key(txid, *vout, height), &[]);
        }
        for txid in &facts.txids {
            batch.insert(&tx_key(txid, height), &[]);
        }
        if self.tip()?.is_none_or(|(tip, _)| u64::from(height) >= tip) {
            batch.insert(TIP_KEY, tip_value(height, header).as_slice());
        }
        self.tree.apply_batch(batch)?;
        Ok(())
    }

    /// The chain forked at `fork` (the highest common height): the header rows above it go, the
    /// tip is the stored header at `fork`. The other rows of the dropped blocks stay.
    pub fn rollback_to(&self, fork: u64) -> Result<()> {
        let Some((tip, _)) = self.tip()? else {
            return Ok(());
        };
        if fork >= tip {
            return Ok(());
        }
        let header = self.header(fork)?.context("no stored header at the fork height")?;
        let mut batch = sled::Batch::default();
        for height in fork + 1..=tip {
            batch.remove(&header_key(height32(height)?));
        }
        batch.insert(TIP_KEY, tip_value(height32(fork)?, &header).as_slice());
        self.tree.apply_batch(batch)?;
        Ok(())
    }

    fn heights(&self, prefix: &[u8], limit: usize) -> Result<Vec<u32>> {
        let mut out = Vec::new();
        for item in self.tree.scan_prefix(prefix) {
            let (key, _) = item?;
            let Some(tail) = key.len().checked_sub(4).map(|at| &key[at..]) else {
                continue;
            };
            out.push(u32::from_be_bytes(tail.try_into().expect("4 bytes")));
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    /// Heights (ascending) where a script with this hash prefix was paid; at most `limit`.
    pub fn script_heights(&self, script_hash: &Hash, limit: usize) -> Result<Vec<u32>> {
        let mut prefix = [0u8; 9];
        prefix[0] = b'F';
        prefix[1..].copy_from_slice(&script_hash[..8]);
        self.heights(&prefix, limit)
    }

    /// Heights (ascending) where an outpoint with this txid prefix and index was spent; at most `limit`.
    pub fn spend_heights(&self, txid: &Hash, vout: u32, limit: usize) -> Result<Vec<u32>> {
        let mut prefix = [0u8; 13];
        prefix[0] = b'S';
        prefix[1..9].copy_from_slice(&txid[..8]);
        prefix[9..].copy_from_slice(&vout.to_be_bytes());
        self.heights(&prefix, limit)
    }

    /// Heights (ascending) of blocks that hold a transaction with this txid prefix; at most `limit`.
    pub fn tx_heights(&self, txid: &Hash, limit: usize) -> Result<Vec<u32>> {
        let mut prefix = [0u8; 9];
        prefix[0] = b'T';
        prefix[1..].copy_from_slice(&txid[..8]);
        self.heights(&prefix, limit)
    }

    /// Number of rows whose key starts with `prefix` (tests).
    #[cfg(test)]
    pub fn count_prefix(&self, prefix: &[u8]) -> usize {
        self.tree.scan_prefix(prefix).count()
    }

    /// Write one raw row (tests: craft stale rows and prefix collisions).
    #[cfg(test)]
    pub fn put_raw(&self, key: &[u8], value: &[u8]) {
        self.tree.insert(key, value).unwrap();
    }

    #[cfg(test)]
    pub fn script_row(script_hash: &Hash, height: u32) -> [u8; 13] {
        script_key(script_hash, height)
    }

    #[cfg(test)]
    pub fn spend_row(txid: &Hash, vout: u32, height: u32) -> [u8; 17] {
        spend_key(txid, vout, height)
    }

    #[cfg(test)]
    pub fn tx_row(txid: &Hash, height: u32) -> [u8; 13] {
        tx_key(txid, height)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(scripts: &[Hash], spends: &[(Hash, u32)], txids: &[Hash]) -> BlockFacts {
        BlockFacts { scripts: scripts.to_vec(), spends: spends.to_vec(), txids: txids.to_vec() }
    }

    #[test]
    fn rows_are_tiny_and_found_by_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let store = SledStore::open(dir.path()).unwrap();
        let (a, b, t) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let header = [9u8; 80];
        store.put_block(5, &header, &facts(&[a, a, b], &[(t, 1)], &[t])).unwrap();
        store.put_block(7, &header, &facts(&[a], &[(t, 1), (t, 2)], &[])).unwrap();
        assert_eq!(store.script_heights(&a, 10).unwrap(), vec![5, 7]);
        assert_eq!(store.script_heights(&a, 1).unwrap(), vec![5]);
        assert_eq!(store.script_heights(&b, 10).unwrap(), vec![5]);
        assert_eq!(store.spend_heights(&t, 1, usize::MAX).unwrap(), vec![5, 7]);
        assert_eq!(store.spend_heights(&t, 2, usize::MAX).unwrap(), vec![7]);
        assert_eq!(store.tx_heights(&t, 10).unwrap(), vec![5]);
        assert_eq!(store.header(5).unwrap(), Some(header));
        assert_eq!(store.tip().unwrap(), Some((7, header)));
        // No value on any row but the header and the meta rows.
        for key in [b'F', b'S', b'T'] {
            for item in store.tree.scan_prefix([key]) {
                assert!(item.unwrap().1.is_empty());
            }
        }
        // A lower block does not move the tip.
        store.put_block(6, &[8u8; 80], &facts(&[], &[], &[])).unwrap();
        assert_eq!(store.tip().unwrap().unwrap().0, 7);
    }

    #[test]
    fn rollback_drops_headers_and_keeps_the_other_rows() {
        let dir = tempfile::tempdir().unwrap();
        let store = SledStore::open(dir.path()).unwrap();
        let a = [1u8; 32];
        for h in 0..6u64 {
            store.put_block(h, &[h as u8; 80], &facts(&[a], &[], &[])).unwrap();
        }
        store.rollback_to(3).unwrap();
        assert_eq!(store.tip().unwrap(), Some((3, [3u8; 80])));
        assert_eq!(store.header(4).unwrap(), None);
        assert_eq!(store.header(3).unwrap(), Some([3u8; 80]));
        assert_eq!(store.script_heights(&a, 100).unwrap().len(), 6, "stale rows stay");
        store.rollback_to(10).unwrap();
        assert_eq!(store.tip().unwrap().unwrap().0, 3);
    }

    #[test]
    fn data_survives_a_restart_and_the_marker_is_checked() {
        let dir = tempfile::tempdir().unwrap();
        {
            let store = SledStore::open(dir.path()).unwrap();
            store.put_block(1, &[1u8; 80], &facts(&[[4u8; 32]], &[], &[])).unwrap();
            store.flush().unwrap();
        }
        let store = SledStore::open(dir.path()).unwrap();
        assert_eq!(store.tip().unwrap().unwrap().0, 1);
        store.tree.insert(SCHEMA_KEY, b"compact-2".as_slice()).unwrap();
        store.flush().unwrap();
        drop(store);
        let error = SledStore::open(dir.path()).err().expect("unknown marker is refused");
        assert!(error.downcast_ref::<IndexFormatChanged>().is_some());
        assert!(error.to_string().contains("rebuild the index"));
    }

    #[test]
    fn a_folder_in_the_old_format_is_refused_and_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        {
            // What the previous engine left: its own tree with long rows.
            let db = sled::open(dir.path()).unwrap();
            let tree = db.open_tree(OLD_TREE).unwrap();
            tree.insert(b"s-some-row", b"x").unwrap();
            db.flush().unwrap();
        }
        let error = SledStore::open(dir.path()).err().expect("refused");
        assert!(error.downcast_ref::<IndexFormatChanged>().is_some());
        let db = sled::open(dir.path()).unwrap();
        assert_eq!(db.open_tree(OLD_TREE).unwrap().len(), 1, "nothing was deleted");
        assert!(db.tree_names().iter().all(|n| n.as_ref() != TREE.as_bytes()), "nothing was written");
    }
}
