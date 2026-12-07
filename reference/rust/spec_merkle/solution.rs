//! RFC 6962 Merkle tree hash and audit-path verification (reference; RFC 9162 2.1.3.2 algorithm).
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

fn leaf_hash(data: &[u8]) -> Vec<u8> {
    Sha256::new().chain_update([0x00]).chain_update(data).finalize().to_vec()
}

fn node_hash(left: &[u8], right: &[u8]) -> Vec<u8> {
    Sha256::new().chain_update([0x01]).chain_update(left).chain_update(right).finalize().to_vec()
}

fn tree_hash(leaves: &[Vec<u8>]) -> Vec<u8> {
    match leaves.len() {
        0 => Sha256::digest(b"").to_vec(),
        1 => leaf_hash(&leaves[0]),
        n => {
            let mut k = 1;
            while k * 2 < n {
                k *= 2;
            }
            node_hash(&tree_hash(&leaves[..k]), &tree_hash(&leaves[k..]))
        }
    }
}

/// Merkle Tree Hash of the leaves.
pub fn root(leaves: Vec<Vec<u8>>) -> Result<Vec<u8>, String> {
    Ok(tree_hash(&leaves))
}

/// Verify an audit path.
pub fn verify_inclusion(root: Vec<u8>, leaf: Vec<u8>, index: i64, tree_size: i64, proof: Vec<Vec<u8>>) -> Result<bool, String> {
    if index < 0 || index >= tree_size {
        return Ok(false);
    }
    let (mut f_n, mut s_n, mut r) = (index as u64, (tree_size - 1) as u64, leaf_hash(&leaf));
    for p in &proof {
        if s_n == 0 {
            return Ok(false);
        }
        if f_n & 1 == 1 || f_n == s_n {
            r = node_hash(p, &r);
            if f_n & 1 == 0 {
                while f_n & 1 == 0 && f_n != 0 {
                    f_n >>= 1;
                    s_n >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        f_n >>= 1;
        s_n >>= 1;
    }
    Ok(s_n == 0 && bool::from(r.as_slice().ct_eq(root.as_slice())))
}
