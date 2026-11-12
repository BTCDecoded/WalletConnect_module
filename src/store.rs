//! The compact index, in RocksDB (all numbers big-endian).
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
//! | `M` `schema`                              | marker   | `compact-2`                             |
//! | `M` `tip`                                 | h + hdr  | indexed tip: height(4) and its header   |
//!
//! No values, scripts or full hashes are stored. Rows of blocks that a reorganisation dropped may
//! stay: every candidate height is checked against the block that is on the chain at that height
//! now, so they only cost a wasted look.

use crate::block::BlockFacts;
use crate::chain::Header;
use anyhow::{Context, Result, bail};
use blvm_protocol::Hash;
use rocksdb::{
    BlockBasedOptions, Cache, DB, DBCompressionType, Direction, IteratorMode, Options, ReadOptions, WriteBatch,
};
use std::path::Path;

/// Marker of the row layout above.
pub const SCHEMA: &[u8] = b"compact-2";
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

/// The index folder has RocksDB data files (a write-ahead log or a manifest) but no `CURRENT`
/// file: it is damaged. It is left untouched; the user rebuilds the index.
#[derive(Debug)]
pub struct IndexDamaged;

impl std::fmt::Display for IndexDamaged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("index folder is damaged, rebuild the index")
    }
}

impl std::error::Error for IndexDamaged {}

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

/// The index store. (The type keeps its historical name; the engine is RocksDB, a log-structured
/// merge tree: random-key bulk inserts and prefix scans over tiny rows are what it is built for,
/// and its memory is bounded by the options in `open_with_cache`.)
pub struct SledStore {
    db: DB,
}

/// Upper bound of a prefix scan: the prefix with its last non-0xFF byte incremented. `None` when
/// the prefix is all 0xFF (no bound).
fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut end = prefix.to_vec();
    while let Some(last) = end.pop() {
        if last != 0xFF {
            end.push(last + 1);
            return Some(end);
        }
    }
    None
}

/// File names RocksDB (or the Finder) leaves in a folder that never got a `CURRENT` file and
/// that hold no data: such a folder counts as empty.
fn is_engine_leftover(name: &str) -> bool {
    matches!(name, "LOCK" | "LOG" | "IDENTITY" | ".DS_Store")
        || name.starts_with("LOG.old.")
        || name.starts_with("OPTIONS-")
}

/// RocksDB data files: a write-ahead log (`*.log`) or a manifest.
fn is_engine_data(name: &str) -> bool {
    name.starts_with("MANIFEST-") || name.ends_with(".log")
}

#[derive(Debug, PartialEq, Eq)]
enum Folder {
    /// Missing, empty, only leftovers, or a RocksDB database (`CURRENT` present).
    Usable,
    /// Files of another engine or anything unknown (the previous engines left `conf` and `db`).
    Foreign,
    /// RocksDB data files without `CURRENT`.
    Damaged,
}

/// What the index folder holds, looked at before anything is opened, so nothing is written. A
/// folder that cannot be read is an error of its own, not a format change.
fn inspect_folder(dir: &Path) -> Result<Folder> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Folder::Usable),
        Err(e) => return Err(anyhow::Error::new(e).context("cannot read the index folder")),
    };
    let (mut foreign, mut data) = (false, false);
    for entry in entries {
        let name = entry.context("cannot read the index folder")?.file_name();
        let name = name.to_string_lossy();
        if name == "CURRENT" {
            return Ok(Folder::Usable);
        }
        if is_engine_data(&name) {
            data = true;
        } else {
            foreign |= !is_engine_leftover(&name);
        }
    }
    Ok(if foreign {
        Folder::Foreign
    } else if data {
        Folder::Damaged
    } else {
        Folder::Usable
    })
}

impl SledStore {
    /// Open with the default cache (128 MiB).
    pub fn open(dir: &Path) -> Result<Self> {
        Self::open_with_cache(dir, 128)
    }

    /// Open (or create) the database in `dir` with a block cache of `cache_mb` MiB. A folder in
    /// the old (sled) format, or with another schema marker, is refused with
    /// [`IndexFormatChanged`]; a sled folder is not written to at all.
    ///
    /// Memory: one shared LRU block cache (`cache_mb`, it also holds the index and filter blocks),
    /// at most two write buffers of 32 MiB, 256 open files, no memory-mapped reads.
    pub fn open_with_cache(dir: &Path, cache_mb: u64) -> Result<Self> {
        match inspect_folder(dir)? {
            Folder::Usable => {}
            Folder::Foreign => return Err(IndexFormatChanged.into()),
            Folder::Damaged => return Err(IndexDamaged.into()),
        }
        let cache = Cache::new_lru_cache(usize::try_from(cache_mb.saturating_mul(1024 * 1024)).unwrap_or(usize::MAX));
        let mut table = BlockBasedOptions::default();
        table.set_block_cache(&cache);
        table.set_cache_index_and_filter_blocks(true);
        table.set_pin_l0_filter_and_index_blocks_in_cache(true);
        table.set_block_size(16 * 1024);

        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.set_block_based_table_factory(&table);
        opts.set_write_buffer_size(32 * 1024 * 1024);
        opts.set_max_write_buffer_number(2);
        opts.set_max_open_files(256);
        opts.set_max_background_jobs(2);
        opts.set_allow_mmap_reads(false);
        opts.set_allow_mmap_writes(false);
        opts.set_level_compaction_dynamic_level_bytes(true);
        opts.set_compression_type(DBCompressionType::Lz4);
        opts.set_bottommost_compression_type(DBCompressionType::Zstd);
        opts.set_keep_log_file_num(4);
        opts.set_max_log_file_size(8 * 1024 * 1024);

        let db = DB::open(&opts, dir)?;
        let store = Self { db };
        match store.db.get(SCHEMA_KEY)? {
            Some(marker) if marker.as_slice() == SCHEMA => {}
            Some(_) => return Err(IndexFormatChanged.into()),
            None => match store.db.iterator(IteratorMode::Start).next() {
                None => store.db.put(SCHEMA_KEY, SCHEMA)?,
                // A read error is a read error, not a changed format.
                Some(Err(e)) => return Err(anyhow::Error::new(e).context("cannot read the index")),
                Some(Ok(_)) => return Err(IndexFormatChanged.into()),
            },
        }
        Ok(store)
    }

    /// Sync the write-ahead log to disk (the memtables are flushed by the engine as they fill; a
    /// block batch is atomic through the log either way).
    pub fn flush(&self) -> Result<()> {
        self.db.flush_wal(true)?;
        Ok(())
    }

    /// Bytes the database folder takes on disk (tables, log, manifests).
    pub fn size_on_disk(&self) -> u64 {
        let Ok(entries) = std::fs::read_dir(self.db.path()) else {
            return 0;
        };
        entries.flatten().filter_map(|e| e.metadata().ok()).filter(|m| m.is_file()).map(|m| m.len()).sum()
    }

    pub fn header(&self, height: u64) -> Result<Option<Header>> {
        let Ok(height) = u32::try_from(height) else {
            return Ok(None);
        };
        match self.db.get(header_key(height))? {
            Some(bytes) => Ok(Some(
                bytes.as_slice().try_into().map_err(|_| anyhow::anyhow!("stored header has the wrong length"))?,
            )),
            None => Ok(None),
        }
    }

    /// Indexed tip height and header; `None` for an empty index.
    pub fn tip(&self) -> Result<Option<(u64, Header)>> {
        let Some(value) = self.db.get(TIP_KEY)? else {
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
        let mut batch = WriteBatch::default();
        batch.put(header_key(height), header.as_slice());
        for script in &facts.scripts {
            batch.put(script_key(script, height), []);
        }
        for (txid, vout) in &facts.spends {
            batch.put(spend_key(txid, *vout, height), []);
        }
        for txid in &facts.txids {
            batch.put(tx_key(txid, height), []);
        }
        if self.tip()?.is_none_or(|(tip, _)| u64::from(height) >= tip) {
            batch.put(TIP_KEY, tip_value(height, header).as_slice());
        }
        self.db.write(batch)?;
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
        let mut batch = WriteBatch::default();
        for height in fork + 1..=tip {
            batch.delete(header_key(height32(height)?));
        }
        batch.put(TIP_KEY, tip_value(height32(fork)?, &header).as_slice());
        self.db.write(batch)?;
        Ok(())
    }

    /// Keys that start with `prefix`, ascending, through an iterator with an upper bound.
    fn scan_prefix<'a>(&'a self, prefix: &[u8]) -> impl Iterator<Item = Result<(Box<[u8]>, Box<[u8]>)>> + 'a {
        let mut read = ReadOptions::default();
        if let Some(end) = prefix_end(prefix) {
            read.set_iterate_upper_bound(end);
        }
        read.fill_cache(true);
        self.db
            .iterator_opt(IteratorMode::From(prefix, Direction::Forward), read)
            .map(|item| item.map_err(anyhow::Error::from))
    }

    fn heights(&self, prefix: &[u8], limit: usize) -> Result<Vec<u32>> {
        let mut out = Vec::new();
        for item in self.scan_prefix(prefix) {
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
        self.scan_prefix(prefix).count()
    }

    /// Write one raw row (tests: craft stale rows and prefix collisions).
    #[cfg(test)]
    pub fn put_raw(&self, key: &[u8], value: &[u8]) {
        self.db.put(key, value).unwrap();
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
            for item in store.scan_prefix(&[key]) {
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
        store.db.put(SCHEMA_KEY, b"compact-9".as_slice()).unwrap();
        store.flush().unwrap();
        drop(store);
        let error = SledStore::open(dir.path()).err().expect("unknown marker is refused");
        assert!(error.downcast_ref::<IndexFormatChanged>().is_some());
        assert!(error.to_string().contains("rebuild the index"));
    }

    /// What the sled engine leaves in a folder: `conf`, `db` and snapshot files.
    fn sled_folder(dir: &Path) -> Vec<(String, Vec<u8>)> {
        let files = [("conf", b"segment_size: 524288".to_vec()), ("db", vec![7u8; 4096]), ("snap.0000000000000010", vec![1, 2, 3])];
        for (name, bytes) in &files {
            std::fs::write(dir.join(name), bytes).unwrap();
        }
        files.into_iter().map(|(n, b)| (n.to_string(), b)).collect()
    }

    fn folder_contents(dir: &Path) -> Vec<(String, Vec<u8>)> {
        let mut out: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (e.file_name().to_string_lossy().into_owned(), std::fs::read(e.path()).unwrap())
            })
            .collect();
        out.sort();
        out
    }

    #[test]
    fn a_folder_in_the_old_format_is_refused_and_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let mut before = sled_folder(dir.path());
        before.sort();
        let error = SledStore::open(dir.path()).err().expect("refused");
        assert!(error.downcast_ref::<IndexFormatChanged>().is_some());
        assert!(error.to_string().contains("rebuild the index"));
        assert_eq!(folder_contents(dir.path()), before, "nothing was written, nothing was deleted");
    }

    #[test]
    fn a_folder_with_only_engine_leftovers_is_an_empty_index() {
        for names in [
            vec!["LOCK", "LOG", "LOG.old.1700000000", "OPTIONS-000007", "IDENTITY"],
            vec![".DS_Store"],
        ] {
            let dir = tempfile::tempdir().unwrap();
            for name in &names {
                std::fs::write(dir.path().join(name), b"x").unwrap();
            }
            let store = SledStore::open(dir.path()).unwrap_or_else(|e| panic!("{names:?}: {e:#}"));
            store.put_block(1, &[1u8; 80], &facts(&[[4u8; 32]], &[], &[])).unwrap();
            assert_eq!(store.tip().unwrap().unwrap().0, 1);
        }
        // A write-ahead log or a manifest without `CURRENT`: damaged, refused, left untouched.
        for names in [vec!["000005.log"], vec!["MANIFEST-000004"], vec!["LOCK", "LOG", "MANIFEST-000004", "000005.log"]] {
            let dir = tempfile::tempdir().unwrap();
            for name in &names {
                std::fs::write(dir.path().join(name), b"x").unwrap();
            }
            let before = folder_contents(dir.path());
            assert_eq!(inspect_folder(dir.path()).unwrap(), Folder::Damaged, "{names:?}");
            let error = SledStore::open(dir.path()).err().expect("refused");
            assert!(error.downcast_ref::<IndexDamaged>().is_some(), "{error:#}");
            assert_eq!(error.to_string(), "index folder is damaged, rebuild the index");
            assert_eq!(folder_contents(dir.path()), before, "{names:?}: nothing written or deleted");
        }
        // Anything unknown beside them still refuses, untouched.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("LOCK"), b"").unwrap();
        std::fs::write(dir.path().join("000009.sst"), b"data").unwrap();
        let mut before = folder_contents(dir.path());
        before.sort();
        let error = SledStore::open(dir.path()).err().expect("refused");
        assert!(error.downcast_ref::<IndexFormatChanged>().is_some());
        assert_eq!(folder_contents(dir.path()), before);
    }

    #[test]
    fn a_folder_that_cannot_be_read_is_not_a_format_change() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("not-a-folder");
        std::fs::write(&file, b"x").unwrap();
        let error = inspect_folder(&file).err().expect("read_dir of a file fails");
        assert!(error.downcast_ref::<IndexFormatChanged>().is_none());
        assert!(error.to_string().contains("cannot read the index folder"));
        assert_eq!(inspect_folder(&dir.path().join("missing")).unwrap(), Folder::Usable, "a missing folder is created later");
    }

    #[test]
    fn an_unclean_drop_keeps_the_last_block_and_the_tip_together() {
        let dir = tempfile::tempdir().unwrap();
        {
            let store = SledStore::open(dir.path()).unwrap();
            for h in 0..20u64 {
                store.put_block(h, &[h as u8; 80], &facts(&[[5u8; 32]], &[([6u8; 32], 0)], &[[7u8; 32]])).unwrap();
            }
            // No flush: the store is simply dropped.
        }
        let store = SledStore::open(dir.path()).unwrap();
        assert_eq!(store.tip().unwrap(), Some((19, [19u8; 80])));
        assert_eq!(store.header(19).unwrap(), Some([19u8; 80]));
        assert_eq!(store.script_heights(&[5u8; 32], 100).unwrap().last(), Some(&19));
        assert_eq!(store.spend_heights(&[6u8; 32], 0, 100).unwrap().last(), Some(&19));
        assert_eq!(store.tx_heights(&[7u8; 32], 100).unwrap().last(), Some(&19));
    }

    #[test]
    fn prefix_scans_stop_at_the_upper_bound() {
        assert_eq!(prefix_end(b"F\x01"), Some(b"F\x02".to_vec()));
        assert_eq!(prefix_end(b"F\xff"), Some(b"G".to_vec()));
        assert_eq!(prefix_end(&[0xff, 0xff]), None);
        let dir = tempfile::tempdir().unwrap();
        let store = SledStore::open(dir.path()).unwrap();
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        a[7] = 0xff; // last prefix byte is 0xff: the bound carries over
        b[7] = 0xff;
        b[0] = 1;
        store.put_block(1, &[1u8; 80], &facts(&[a, b], &[], &[])).unwrap();
        store.put_block(2, &[2u8; 80], &facts(&[a], &[], &[])).unwrap();
        assert_eq!(store.script_heights(&a, 10).unwrap(), vec![1, 2]);
        assert_eq!(store.script_heights(&b, 10).unwrap(), vec![1]);
    }
}
