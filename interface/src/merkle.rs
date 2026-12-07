//! Merkle commitment to the key set.
//!
//! ```text
//! leaf      = SHA256(tag(LEAF_TAG) || scheme_id:u16le || key_index:u16le || SHA256(pk))
//! node      = SHA256(tag(NODE_TAG) || left || right)
//! empty     = [0u8; 32]          (unused leaves)
//! tree_root = the node at level TREE_HEIGHT
//! root      = SHA256(tag(ROOT_TAG) || wallet || key_set || tree_root)
//! ```
//!
//! `tag(t)` is `len(t):u8 || t` ([`crate::tag_len`]). Tags are distinct, so a
//! leaf can never be reinterpreted as an inner node. `root` is the value
//! registered on chain: it binds the wallet, so it is valid for one wallet
//! only, and the [encoded key set](crate::key_set), so it fixes which key
//! sits at each leaf and that every other leaf is empty. The tree has fixed
//! height [`TREE_HEIGHT`]; a proof is exactly `TREE_HEIGHT` siblings, ordered
//! from the leaf upwards.

use {
    crate::{
        key_set::EncodedKeySet,
        scheme::{SchemeId, TREE_HEIGHT},
        tag_len,
    },
    solana_sha256_hasher::hashv,
};

pub type Hash32 = [u8; 32];

pub const LEAF_TAG: &[u8] = b"pq-key-registry/v1/leaf";
pub const NODE_TAG: &[u8] = b"pq-key-registry/v1/node";
pub const ROOT_TAG: &[u8] = b"pq-key-registry/v1/root";

/// Value of an unused leaf.
pub const EMPTY_LEAF: Hash32 = [0u8; 32];

/// The all-zero root, which `Create` and `Update` reject. It means nothing
/// to the runtime: a real root is a hash output, so the check only catches a
/// client that sends an unset buffer.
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

/// The registered root of a tree: binds the wallet and the encoded key set.
pub fn registered_root(wallet: &[u8; 32], key_set: &EncodedKeySet, tree_root: &Hash32) -> Hash32 {
    hashv(&[
        &tag_len(ROOT_TAG),
        ROOT_TAG,
        wallet,
        key_set.as_bytes(),
        tree_root,
    ])
    .to_bytes()
}

/// Recomputes the tree root from a leaf, its index and its sibling path.
pub fn tree_root_from_proof(leaf: &Hash32, leaf_index: usize, proof: &MerkleProof) -> Hash32 {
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

/// The check the patched runtime makes before accepting a key for `wallet`:
/// the key set commits to `(scheme, key_index)`, and the key's leaf, at the
/// index the key set assigns it, leads through `proof` to a tree whose
/// registered root is `root`.
pub fn verify_key(
    root: &Hash32,
    wallet: &[u8; 32],
    key_set: &EncodedKeySet,
    scheme: SchemeId,
    key_index: u16,
    public_key_hash: &Hash32,
    proof: &MerkleProof,
) -> bool {
    let Some(leaf_index) = key_set.leaf_index(scheme, key_index) else {
        return false;
    };
    let leaf = leaf_hash(scheme, key_index, public_key_hash);
    let tree_root = tree_root_from_proof(&leaf, leaf_index, proof);
    registered_root(wallet, key_set, &tree_root) == *root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_verification() {
        // Two ML-DSA-44 keys: leaf 1 is (MlDsa44, 1). Hand-build its path:
        // sibling leaf 0 at level 0, then arbitrary siblings above.
        let set = [1, 1, 1, 2];
        let set = EncodedKeySet::parse(&set).unwrap();
        let wallet = [5; 32];
        let pk = public_key_hash(b"pk");
        let l0 = [1u8; 32];
        let l1 = leaf_hash(SchemeId::MlDsa44, 1, &pk);
        let mut proof = [[7u8; 32]; TREE_HEIGHT];
        proof[0] = l0;
        let mut tree_root = node_hash(&l0, &l1);
        for sib in &proof[1..] {
            tree_root = node_hash(&tree_root, sib);
        }
        assert_eq!(tree_root_from_proof(&l1, 1, &proof), tree_root);
        let root = registered_root(&wallet, &set, &tree_root);
        assert!(verify_key(
            &root,
            &wallet,
            &set,
            SchemeId::MlDsa44,
            1,
            &pk,
            &proof
        ));
        // Another wallet, key, scheme or key set does not verify.
        assert!(!verify_key(
            &root,
            &[6; 32],
            &set,
            SchemeId::MlDsa44,
            1,
            &pk,
            &proof
        ));
        let other_pk = public_key_hash(b"other");
        assert!(!verify_key(
            &root,
            &wallet,
            &set,
            SchemeId::MlDsa44,
            1,
            &other_pk,
            &proof
        ));
        assert!(!verify_key(
            &root,
            &wallet,
            &set,
            SchemeId::MlDsa44,
            0,
            &pk,
            &proof
        ));
        assert!(!verify_key(
            &root,
            &wallet,
            &set,
            SchemeId::MlDsa44,
            2,
            &pk,
            &proof
        ));
        assert!(!verify_key(
            &root,
            &wallet,
            &set,
            SchemeId::MlDsa65,
            1,
            &pk,
            &proof
        ));
        let bigger = [1, 1, 1, 3];
        let bigger = EncodedKeySet::parse(&bigger).unwrap();
        assert!(!verify_key(
            &root,
            &wallet,
            &bigger,
            SchemeId::MlDsa44,
            1,
            &pk,
            &proof
        ));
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
        let set = [3, 1, 1, 1, 1, 2, 1, 1, 3, 1];
        assert_eq!(
            hex(registered_root(
                &[1; 32],
                &EncodedKeySet::parse(&set).unwrap(),
                &[2; 32]
            )),
            "d7b55281f542dbf74afd0816ef6055e75578878376c067af4f9fc335ffdcc1df"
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
