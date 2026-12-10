//! Building the key tree and the offline self-check.

use {
    crate::{backend::SignatureBackend, derive::WalletSeed, keyset::KeySet, Error},
    solana_pq_key_registry_interface::{
        merkle::{
            leaf_hash, node_hash, public_key_hash, registered_root, Hash32, MerkleProof, EMPTY_LEAF,
        },
        scheme::{SchemeId, NUM_LEAVES, TREE_HEIGHT},
    },
};

/// Message signed during the self-check.
pub const SELF_CHECK_MESSAGE: &[u8] = b"solana-pq-key-registry/v1/self-check";

/// A full binary Merkle tree over [`NUM_LEAVES`] leaves.
pub struct KeyTree {
    /// `layers[0]` are the leaves, `layers[TREE_HEIGHT]` is `[tree_root]`.
    layers: Vec<Vec<Hash32>>,
}

impl KeyTree {
    pub fn from_leaves(leaves: Vec<Hash32>) -> Self {
        assert_eq!(leaves.len(), NUM_LEAVES);
        let mut layers = vec![leaves];
        while layers.last().unwrap().len() > 1 {
            let next = layers
                .last()
                .unwrap()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| node_hash(&p[0], &p[1]))
                .collect();
            layers.push(next);
        }
        Self { layers }
    }

    /// The tree root; the registered root also binds the wallet and key set.
    pub fn tree_root(&self) -> Hash32 {
        self.layers[TREE_HEIGHT][0]
    }

    pub fn leaf(&self, index: usize) -> Hash32 {
        self.layers[0][index]
    }

    pub fn proof(&self, index: usize) -> MerkleProof {
        let mut proof = [[0u8; 32]; TREE_HEIGHT];
        let mut idx = index;
        for (level, p) in proof.iter_mut().enumerate() {
            *p = self.layers[level][idx ^ 1];
            idx >>= 1;
        }
        proof
    }
}

/// One committed public key and where it sits in the tree.
pub struct CommittedKey {
    pub scheme: SchemeId,
    pub key_index: u16,
    pub leaf_index: usize,
    pub public_key: Vec<u8>,
}

/// The output of [`checked_commitment`]: the tree and every committed key.
pub struct Commitment {
    /// The wallet address the keys belong to.
    pub wallet: [u8; 32],
    pub key_set: KeySet,
    pub tree: KeyTree,
    pub keys: Vec<CommittedKey>,
}

impl Commitment {
    /// The root to register: binds the wallet, the key set and the tree.
    pub fn root(&self) -> Hash32 {
        root_of(&self.wallet, &self.key_set, &self.tree)
    }
}

/// The registered root of `tree` for `wallet` and `key_set`.
pub fn root_of(wallet: &[u8; 32], key_set: &KeySet, tree: &KeyTree) -> Hash32 {
    registered_root(wallet, &key_set.encoded(), &tree.tree_root())
}

/// Re-derives every key in `key_set`, checks its public-key length, signs
/// and verifies [`SELF_CHECK_MESSAGE`] with it, and returns the resulting
/// tree and public keys. Only a root obtained this way may be registered.
pub fn checked_commitment(
    backend: &impl SignatureBackend,
    wallet: &WalletSeed,
    key_set: &KeySet,
) -> Result<Commitment, Error> {
    let mut leaves = vec![EMPTY_LEAF; NUM_LEAVES];
    let mut keys = Vec::with_capacity(key_set.len());
    for (i, scheme, k) in key_set.leaves() {
        let seed = wallet.keygen_seed(scheme, k);
        let kp = backend.keypair_from_seed(scheme, &seed)?;
        if kp.public_key.len() != scheme.public_key_len() {
            return Err(Error::SelfCheckFailed {
                scheme,
                key_index: k,
            });
        }
        let sig = backend.sign(scheme, &kp.secret_key, SELF_CHECK_MESSAGE)?;
        if !backend.verify(scheme, &kp.public_key, SELF_CHECK_MESSAGE, &sig) {
            return Err(Error::SelfCheckFailed {
                scheme,
                key_index: k,
            });
        }
        leaves[i] = leaf_hash(scheme, k, &public_key_hash(&kp.public_key));
        keys.push(CommittedKey {
            scheme,
            key_index: k,
            leaf_index: i,
            public_key: kp.public_key,
        });
    }
    Ok(Commitment {
        wallet: wallet.address(),
        key_set: key_set.clone(),
        tree: KeyTree::from_leaves(leaves),
        keys,
    })
}

#[cfg(test)]
mod tests {
    use {
        super::*, crate::test_util::MockBackend,
        solana_pq_key_registry_interface::merkle::verify_key,
    };

    #[test]
    fn proofs_and_wallet_separation() {
        let wallet = WalletSeed::new([42; 32]);
        let set = KeySet::uniform(&SchemeId::ALL, 2).unwrap();
        let c = checked_commitment(&MockBackend, &wallet, &set).unwrap();
        let root = c.root();

        let idx = set.leaf_index(SchemeId::FnDsaR3_512, 1).unwrap();
        assert!(verify_key(
            &root,
            &wallet.address(),
            &set.encoded(),
            SchemeId::FnDsaR3_512,
            1,
            &public_key_hash(&c.keys[idx].public_key),
            &c.tree.proof(idx)
        ));
        assert_eq!(c.keys[idx].leaf_index, idx);
        // Leaves past the key set stay empty.
        assert_eq!(c.tree.leaf(set.len()), EMPTY_LEAF);

        // Deterministic, and each wallet has its own tree.
        assert_eq!(
            checked_commitment(&MockBackend, &wallet, &set)
                .unwrap()
                .root(),
            root
        );
        assert_ne!(
            checked_commitment(&MockBackend, &WalletSeed::new([43; 32]), &set)
                .unwrap()
                .root(),
            root
        );
        // The root binds the wallet and the key set, not just the tree.
        assert_ne!(root_of(&[1; 32], &set, &c.tree), root);
        let more = KeySet::uniform(&SchemeId::ALL, 2)
            .unwrap()
            .entries()
            .map(|(s, n)| (s, n + u8::from(s == SchemeId::MlDsa44)))
            .collect::<Vec<_>>();
        let more = KeySet::new(more).unwrap();
        assert_ne!(root_of(&wallet.address(), &more, &c.tree), root);
    }

    #[test]
    fn dropping_a_scheme_keeps_other_leaves_valid() {
        // Deprecating Falcon is just a smaller key set: the remaining keys
        // are the same leaves, packed into new positions, under a new root.
        let wallet = WalletSeed::new([42; 32]);
        let full = KeySet::uniform(&SchemeId::ALL, 2).unwrap();
        let without_falcon = KeySet::new(
            full.entries()
                .filter(|(s, _)| !matches!(s, SchemeId::FnDsaR3_512 | SchemeId::FnDsaR3_1024)),
        )
        .unwrap();
        let a = checked_commitment(&MockBackend, &wallet, &full).unwrap();
        let b = checked_commitment(&MockBackend, &wallet, &without_falcon).unwrap();
        assert_ne!(a.root(), b.root());
        let ia = full.leaf_index(SchemeId::SlhDsaSha2_128s, 1).unwrap();
        let ib = without_falcon
            .leaf_index(SchemeId::SlhDsaSha2_128s, 1)
            .unwrap();
        assert_ne!(ia, ib);
        assert_eq!(a.tree.leaf(ia), b.tree.leaf(ib));
        assert!(verify_key(
            &b.root(),
            &wallet.address(),
            &without_falcon.encoded(),
            SchemeId::SlhDsaSha2_128s,
            1,
            &public_key_hash(&b.keys[ib].public_key),
            &b.tree.proof(ib)
        ));
    }

    #[test]
    fn default_key_set_self_checks_with_real_backend() {
        use crate::backend::RustCryptoBackend;
        let wallet = WalletSeed::new([7; 32]);
        let set = KeySet::default();
        let c = checked_commitment(&RustCryptoBackend, &wallet, &set).unwrap();
        assert_eq!(c.keys.len(), 3);
        assert_ne!(
            checked_commitment(&RustCryptoBackend, &WalletSeed::new([8; 32]), &set)
                .unwrap()
                .root(),
            c.root()
        );
    }
}
