//! Bitcoin-style merkle trees (an odd level repeats its last hash) for block header checkpoints
//! and transaction proofs. All hashes are in internal digest order here.

use crate::block::sha256d;
use blvm_protocol::Hash;

/// Every level of the tree, leaves first, root level (one hash) last. `leaves` must not be empty.
pub fn levels(leaves: &[Hash]) -> Vec<Vec<Hash>> {
    let mut levels = vec![leaves.to_vec()];
    while levels.last().map_or(0, Vec::len) > 1 {
        let current = levels.last().expect("a level");
        let mut next = Vec::with_capacity(current.len().div_ceil(2));
        for pair in current.chunks(2) {
            let right = pair.get(1).unwrap_or(&pair[0]);
            let mut joined = [0u8; 64];
            joined[..32].copy_from_slice(&pair[0]);
            joined[32..].copy_from_slice(right);
            next.push(sha256d(&joined));
        }
        levels.push(next);
    }
    levels
}

pub fn root(levels: &[Vec<Hash>]) -> Hash {
    levels.last().expect("a level")[0]
}

/// Sibling hashes from the leaf at `index` up to (not including) the root.
pub fn branch(levels: &[Vec<Hash>], index: usize) -> Vec<Hash> {
    let mut out = Vec::new();
    let mut index = index;
    for level in &levels[..levels.len() - 1] {
        let sibling = if index ^ 1 < level.len() { index ^ 1 } else { index };
        out.push(level[sibling]);
        index >>= 1;
    }
    out
}

/// Fold a leaf up a branch: the root it proves.
pub fn root_from_branch(leaf: Hash, branch: &[Hash], index: usize) -> Hash {
    let mut hash = leaf;
    let mut index = index;
    for sibling in branch {
        let mut joined = [0u8; 64];
        if index & 1 == 0 {
            joined[..32].copy_from_slice(&hash);
            joined[32..].copy_from_slice(sibling);
        } else {
            joined[..32].copy_from_slice(sibling);
            joined[32..].copy_from_slice(&hash);
        }
        hash = sha256d(&joined);
        index >>= 1;
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::{parse_block, to_display_hex};

    #[test]
    fn branches_lead_to_the_root_for_every_size_and_index() {
        for n in 1..=9usize {
            let leaves: Vec<Hash> = (0..n).map(|i| sha256d(&[i as u8])).collect();
            let tree = levels(&leaves);
            for (i, leaf) in leaves.iter().enumerate() {
                assert_eq!(root_from_branch(*leaf, &branch(&tree, i), i), root(&tree), "n={n} i={i}");
            }
        }
    }

    /// The real Testnet4 block: a branch for each transaction leads to the header's merkle root.
    #[test]
    fn real_block_branches_match_the_header_merkle_root() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/testnet4-block-5500.json")).unwrap();
        let raw = hex::decode(fixture["raw"].as_str().unwrap()).unwrap();
        let parsed = parse_block(&raw).unwrap();
        assert!(parsed.txids.len() >= 3);
        let header_root: Hash = raw[36..68].try_into().unwrap();
        let tree = levels(&parsed.txids);
        assert_eq!(root(&tree), header_root);
        for (i, txid) in parsed.txids.iter().enumerate() {
            let b = branch(&tree, i);
            assert_eq!(root_from_branch(*txid, &b, i), header_root, "tx {i}");
            // The wire form is display (reversed) hex; undoing it gives the same proof.
            let wire: Vec<String> = b.iter().map(to_display_hex).collect();
            let back: Vec<Hash> =
                wire.iter().map(|h| crate::block::from_display_hex(h).unwrap()).collect();
            assert_eq!(root_from_branch(*txid, &back, i), header_root);
        }
    }
}
