//! Merkle commitment to the key set.
//!
//! ```text
//! leaf  = SHA256(tag(LEAF_TAG) || scheme_id:u16le || key_index:u16le || SHA256(pk))
//! node  = SHA256(tag(NODE_TAG) || left || right)
//! empty = [0u8; 32]          (unused leaves)
//! ```
//!
//! `tag(t)` is `len(t):u8 || t` ([`crate::tag_len`]). Tags are distinct so a leaf can never be reinterpreted as an inner node.
//! A leaf's position carries no meaning: the leaf hash itself binds the
//! scheme and key index, so the prover supplies the position with the proof.
//! The tree has fixed height [`TREE_HEIGHT`]; a proof is exactly
//! `TREE_HEIGHT` siblings, ordered from the leaf upwards.

use {
    crate::{
        scheme::{SchemeId, TREE_HEIGHT},
        tag_len,
    },
    solana_sha256_hasher::hashv,
};

pub type Hash32 = [u8; 32];

pub const LEAF_TAG: &[u8] = b"pq-key-registry/v1/leaf";
pub const NODE_TAG: &[u8] = b"pq-key-registry/v1/node";

/// Value of an unused leaf.
pub const EMPTY_LEAF: Hash32 = [0u8; 32];

/// Root value meaning "no keys" / revoked.
pub const ZERO_ROOT: Hash32 = [0u8; 32];

pub type MerkleProof = [Hash32; TREE_HEIGHT];

pub fn public_key_hash(public_key: &[u8]) -> Hash32 {
    hashv(&[public_key]).to_bytes()
}

pub fn leaf_hash(scheme: SchemeId, key_index: u16, public_key_hash: &Hash32) -> Hash32 {
    hashv(&[
        &tag_len(LEAF_TAG),
        LEAF_TAG,
        &scheme.to_u16().to_le_bytes(),
        &key_index.to_le_bytes(),
        public_key_hash,
    ])
    .to_bytes()
}

pub fn node_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    hashv(&[&tag_len(NODE_TAG), NODE_TAG, left, right]).to_bytes()
}

/// Recomputes the root from a leaf, its index and its sibling path.
pub fn root_from_proof(leaf: &Hash32, leaf_index: usize, proof: &MerkleProof) -> Hash32 {
    let mut acc = *leaf;
    let mut idx = leaf_index;
    for sibling in proof {
        acc = if idx & 1 == 0 {
            node_hash(&acc, sibling)
        } else {
            node_hash(sibling, &acc)
        };
        idx >>= 1;
    }
    acc
}

pub fn verify_proof(root: &Hash32, leaf: &Hash32, leaf_index: usize, proof: &MerkleProof) -> bool {
    leaf_index < (1 << TREE_HEIGHT) && root_from_proof(leaf, leaf_index, proof) == *root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_level_proof() {
        // Hand-build the path for leaf 1: sibling 0 at level 0, then
        // arbitrary siblings above.
        let l0 = [1u8; 32];
        let l1 = leaf_hash(SchemeId::MlDsa44, 1, &public_key_hash(b"pk"));
        let mut proof = [[7u8; 32]; TREE_HEIGHT];
        proof[0] = l0;
        let mut expected = node_hash(&l0, &l1);
        for sib in &proof[1..] {
            expected = node_hash(&expected, sib);
        }
        assert!(verify_proof(&expected, &l1, 1, &proof));
        assert!(!verify_proof(&expected, &l1, 0, &proof));
        assert!(!verify_proof(&expected, &l1, 1 << TREE_HEIGHT, &proof));
    }

    /// The tags are length-prefixed: computed independently with Python's
    /// `hashlib`.
    #[cfg(feature = "std")]
    #[test]
    fn hashes_use_length_prefixed_tags() {
        let hex = |h: Hash32| h.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(node_hash(&[0; 32], &[0; 32])),
            "017e5dde44a4396b84db91dbbcdb424cc45e52fcab84ee20dccf47516bd838fc"
        );
        assert_eq!(
            hex(leaf_hash(SchemeId::FnDsaR3_512, 3, &[9; 32])),
            "7601d644a3a4748fbd7b42a22355fba4bb82804f19169e124bb1e730c7367cd7"
        );
    }

    #[test]
    fn leaf_binds_scheme_and_index() {
        let pk = public_key_hash(b"pk");
        assert_ne!(
            leaf_hash(SchemeId::MlDsa44, 0, &pk),
            leaf_hash(SchemeId::MlDsa65, 0, &pk)
        );
        assert_ne!(
            leaf_hash(SchemeId::MlDsa44, 0, &pk),
            leaf_hash(SchemeId::MlDsa44, 1, &pk)
        );
    }
}
