//! sled-backed store for the index library: `Tree` + `PrefixScan`, with a real atomic `batch()`.

use anyhow::Result;
use blvm_node::storage::database::{BatchWriter, Tree};
use blvm_wallet_index::{PrefixScan, TREE_NAME};
use std::path::Path;

type Row = (Vec<u8>, Vec<u8>);

pub struct SledStore {
    db: sled::Db,
    tree: sled::Tree,
}

impl SledStore {
    /// Open with the default page cache (128 MiB).
    pub fn open(dir: &Path) -> Result<Self> {
        Self::open_with_cache(dir, 128)
    }

    /// Open (or create) the database in `dir` with a page cache of `cache_mb` MiB.
    pub fn open_with_cache(dir: &Path, cache_mb: u64) -> Result<Self> {
        let db = sled::Config::new()
            .path(dir)
            .cache_capacity(cache_mb.saturating_mul(1024 * 1024))
            .open()?;
        let tree = db.open_tree(TREE_NAME)?;
        Ok(Self { db, tree })
    }

    pub fn flush(&self) -> Result<()> {
        self.db.flush()?;
        Ok(())
    }

    pub fn size_on_disk(&self) -> u64 {
        self.db.size_on_disk().unwrap_or(0)
    }
}

impl Tree for SledStore {
    fn insert(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.tree.insert(key, value)?;
        Ok(())
    }
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.tree.get(key)?.map(|v| v.to_vec()))
    }
    fn remove(&self, key: &[u8]) -> Result<()> {
        self.tree.remove(key)?;
        Ok(())
    }
    fn contains_key(&self, key: &[u8]) -> Result<bool> {
        Ok(self.tree.contains_key(key)?)
    }
    fn clear(&self) -> Result<()> {
        self.tree.clear()?;
        Ok(())
    }
    fn len(&self) -> Result<usize> {
        Ok(self.tree.len())
    }
    fn iter(&self) -> Box<dyn Iterator<Item = Result<Row>> + '_> {
        Box::new(self.tree.iter().map(|item| {
            item.map(|(k, v)| (k.to_vec(), v.to_vec()))
                .map_err(anyhow::Error::from)
        }))
    }
    fn batch(&self) -> Result<Box<dyn BatchWriter + '_>> {
        Ok(Box::new(SledBatch {
            tree: &self.tree,
            batch: sled::Batch::default(),
            ops: 0,
        }))
    }
}

impl PrefixScan for SledStore {
    fn scan_prefix(&self, prefix: &[u8]) -> Box<dyn Iterator<Item = Result<Row>> + '_> {
        Box::new(self.tree.scan_prefix(prefix).map(|item| {
            item.map(|(k, v)| (k.to_vec(), v.to_vec()))
                .map_err(anyhow::Error::from)
        }))
    }
}

struct SledBatch<'a> {
    tree: &'a sled::Tree,
    batch: sled::Batch,
    ops: usize,
}

impl BatchWriter for SledBatch<'_> {
    fn put(&mut self, key: &[u8], value: &[u8]) {
        self.batch.insert(key, value);
        self.ops += 1;
    }
    fn delete(&mut self, key: &[u8]) {
        self.batch.remove(key);
        self.ops += 1;
    }
    fn commit(self: Box<Self>) -> Result<()> {
        self.tree.apply_batch(self.batch)?;
        Ok(())
    }
    fn len(&self) -> usize {
        self.ops
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blvm_wallet_index::MemoryStore;

    fn exercise(store: &dyn PrefixScan) -> Vec<Row> {
        store.insert(b"a1", b"1").unwrap();
        store.insert(b"a2", b"2").unwrap();
        store.insert(b"b1", b"3").unwrap();
        let mut batch = store.batch().unwrap();
        batch.put(b"a3", b"4");
        batch.delete(b"a1");
        // Not visible before commit.
        assert!(store.contains_key(b"a1").unwrap());
        assert!(!store.contains_key(b"a3").unwrap());
        batch.commit().unwrap();
        assert_eq!(store.get(b"a3").unwrap(), Some(b"4".to_vec()));
        assert_eq!(store.get(b"a1").unwrap(), None);
        store.remove(b"b1").unwrap();
        store.scan_prefix(b"a").map(|r| r.unwrap()).collect()
    }

    #[test]
    fn sled_behaves_like_the_memory_store() {
        let dir = tempfile::tempdir().unwrap();
        let sled = SledStore::open(dir.path()).unwrap();
        let memory = MemoryStore::new();
        let rows = exercise(&sled);
        assert_eq!(rows, exercise(&memory));
        assert_eq!(rows.len(), 2);
        sled.flush().unwrap();
        assert_eq!(sled.len().unwrap(), 2);
    }

    #[test]
    fn index_library_runs_on_sled() {
        use blvm_protocol::{Block, BlockHeader, OutPoint, Transaction, TransactionInput, TransactionOutput};
        let dir = tempfile::tempdir().unwrap();
        let store = SledStore::open(dir.path()).unwrap();
        let tx = Transaction {
            version: 2,
            inputs: vec![TransactionInput {
                prevout: OutPoint { hash: [0; 32], index: 0xffff_ffff },
                script_sig: vec![],
                sequence: 0xffff_ffff,
            }]
            .into(),
            outputs: vec![TransactionOutput { value: 50, script_pubkey: vec![0x51] }].into(),
            lock_time: 0,
        };
        let block = Block::from_parts(BlockHeader::default(), vec![tx].into_boxed_slice());
        blvm_wallet_index::index_block_with(&store, &block, 0).unwrap();
        let sh = blvm_wallet_index::script_hash(&[0x51]);
        assert_eq!(blvm_wallet_index::confirmed_balance(&store, &sh).unwrap(), 50);
        assert_eq!(blvm_wallet_index::header_tip_with(&store).unwrap().unwrap().0, 0);
    }
}
