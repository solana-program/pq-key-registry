//! Building the key tree and the offline self-check.

use {
    crate::{backend::SignatureBackend, derive::MasterSecret, keyset::KeySet, Error},
    pq_key_registry_interface::{
        merkle::{leaf_hash, node_hash, public_key_hash, Hash32, MerkleProof, EMPTY_LEAF},
        scheme::{SchemeId, NUM_LEAVES, TREE_HEIGHT},
    },
};

/// Message signed during the self-check.
pub const SELF_CHECK_MESSAGE: &[u8] = b"pq-key-registry/v1/self-check";

/// A full binary Merkle tree over [`NUM_LEAVES`] leaves.
pub struct KeyTree {
    /// `layers[0]` are the leaves, `layers[TREE_HEIGHT]` is `[root]`.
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

    pub fn root(&self) -> Hash32 {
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
    pub account_index: u32,
    pub key_set: KeySet,
    pub tree: KeyTree,
    pub keys: Vec<CommittedKey>,
}

impl Commitment {
    pub fn root(&self) -> Hash32 {
        self.tree.root()
    }
}

/// Re-derives every key in `key_set`, checks its public-key length, signs
/// and verifies [`SELF_CHECK_MESSAGE`] with it, and returns the resulting
/// tree and public keys. Only a root obtained this way may be registered.
pub fn checked_commitment(
    backend: &impl SignatureBackend,
    master: &MasterSecret,
    account_index: u32,
    key_set: &KeySet,
) -> Result<Commitment, Error> {
    let mut leaves = vec![EMPTY_LEAF; NUM_LEAVES];
    let mut keys = Vec::with_capacity(key_set.len());
    for (i, scheme, k) in key_set.leaves() {
        let seed = master.keygen_seed(account_index, scheme, k);
        let kp = backend.keypair_from_seed(scheme, &seed)?;
        if kp.public_key.len() != scheme.public_key_len() {
            return Err(Error::SelfCheckFailed {
                scheme,
                key_index: k,
            });
        }
        let sig = backend.sign(scheme, &kp.secret_key, SELF_CHECK_MESSAGE)?;
        if !backend.verify(scheme, &kp.public_key, SELF_CHECK_MESSAGE, &sig)? {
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
        account_index,
        key_set: key_set.clone(),
        tree: KeyTree::from_leaves(leaves),
        keys,
    })
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::backend::KeyPair,
        pq_key_registry_interface::merkle::verify_proof,
        sha2::{Digest, Sha256},
        zeroize::Zeroizing,
    };

    /// Insecure stand-in so tree/self-check logic can be tested without a
    /// real PQ backend. pk = H("pk"||seed) padded to length; sig = H(sk||msg).
    struct MockBackend;

    fn h(parts: &[&[u8]]) -> [u8; 32] {
        let mut d = Sha256::new();
        for p in parts {
            d.update(p);
        }
        d.finalize().into()
    }

    impl SignatureBackend for MockBackend {
        fn keypair_from_seed(&self, scheme: SchemeId, seed: &[u8]) -> Result<KeyPair, Error> {
            let sk = h(&[b"sk", seed]).to_vec();
            let mut pk = h(&[b"pk", &sk]).repeat(scheme.public_key_len().div_ceil(32));
            pk.truncate(scheme.public_key_len());
            Ok(KeyPair {
                public_key: pk,
                secret_key: Zeroizing::new(sk),
            })
        }
        fn sign(&self, _: SchemeId, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
            Ok(h(&[&h(&[b"pk", sk]), msg]).to_vec())
        }
        fn verify(&self, _: SchemeId, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, Error> {
            Ok(h(&[&pk[..32.min(pk.len())], msg]).as_slice() == sig)
        }
    }

    /// The tree of `checked_commitment` under the mock backend.
    fn mock_tree(master: &MasterSecret, account_index: u32, set: &KeySet) -> KeyTree {
        checked_commitment(&MockBackend, master, account_index, set)
            .unwrap()
            .tree
    }

    #[test]
    fn proofs_and_account_separation() {
        let master = MasterSecret::from_bytes(&[42u8; 64]).unwrap();
        let set = KeySet::uniform(&SchemeId::ALL, 2).unwrap();
        let c = checked_commitment(&MockBackend, &master, 0, &set).unwrap();
        let root = c.root();

        let idx = set.leaf_index(SchemeId::FnDsaR3_512, 1).unwrap();
        assert!(verify_proof(
            &root,
            &c.tree.leaf(idx),
            idx,
            &c.tree.proof(idx)
        ));
        assert_eq!(c.keys[idx].leaf_index, idx);
        // Leaves past the key set stay empty.
        assert_eq!(c.tree.leaf(set.len()), EMPTY_LEAF);

        // Deterministic, and each account index has its own tree.
        assert_eq!(mock_tree(&master, 0, &set).root(), root);
        assert_ne!(mock_tree(&master, 1, &set).root(), root);
    }

    #[test]
    fn dropping_a_scheme_keeps_other_leaves_valid() {
        // Deprecating Falcon is just a smaller key set: the remaining keys
        // are the same leaves, packed into new positions, under a new root.
        let master = MasterSecret::from_bytes(&[42u8; 64]).unwrap();
        let full = KeySet::uniform(&SchemeId::ALL, 2).unwrap();
        let without_falcon = KeySet::new(
            full.entries()
                .iter()
                .copied()
                .filter(|(s, _)| !matches!(s, SchemeId::FnDsaR3_512 | SchemeId::FnDsaR3_1024)),
        )
        .unwrap();
        let a = mock_tree(&master, 0, &full);
        let b = mock_tree(&master, 0, &without_falcon);
        assert_ne!(a.root(), b.root());
        let ia = full.leaf_index(SchemeId::SlhDsaSha2_128s, 1).unwrap();
        let ib = without_falcon
            .leaf_index(SchemeId::SlhDsaSha2_128s, 1)
            .unwrap();
        assert_ne!(ia, ib);
        assert_eq!(a.leaf(ia), b.leaf(ib));
        assert!(verify_proof(&b.root(), &b.leaf(ib), ib, &b.proof(ib)));
    }

    #[test]
    fn default_key_set_self_checks_with_real_backend() {
        use crate::backend::RustCryptoBackend;
        let master = MasterSecret::from_bytes(&[7u8; 32]).unwrap();
        let set = KeySet::default();
        let c = checked_commitment(&RustCryptoBackend, &master, 0, &set).unwrap();
        assert_eq!(c.keys.len(), 3);
        assert_ne!(
            checked_commitment(&RustCryptoBackend, &master, 1, &set)
                .unwrap()
                .root(),
            c.root()
        );
    }

    #[test]
    fn key_file_roundtrip_and_tamper_detection() {
        use crate::keyfile::KeyFile;
        let master = MasterSecret::from_bytes(&[3u8; 32]).unwrap();
        let set: KeySet = "0x0101=2,0x0201=1,0x0301=3".parse().unwrap();
        let c = checked_commitment(&MockBackend, &master, 4, &set).unwrap();
        let file = KeyFile::from_commitment(&c, Some("Wallet1111".into()));
        let parsed = KeyFile::from_json(&file.to_json()).unwrap();
        assert_eq!(parsed, file);
        assert_eq!(parsed.wallet.as_deref(), Some("Wallet1111"));
        // Without a wallet, the field is left out, and such files still parse.
        let anonymous = KeyFile::from_commitment(&c, None);
        assert!(!anonymous.to_json().contains("\"wallet\""));
        assert_eq!(KeyFile::from_json(&anonymous.to_json()).unwrap(), anonymous);
        assert_eq!(parsed.root().unwrap(), c.root());
        let e = parsed.entry(SchemeId::SlhDsaSha2_128s, 2).unwrap();
        assert_eq!(e.leaf_index, 5);

        let mut t = file.clone();
        let flipped = if t.keys[1].public_key.starts_with("00") {
            "01"
        } else {
            "00"
        };
        t.keys[1].public_key.replace_range(0..2, flipped);
        assert!(t.verify().is_err());
        let mut t = file.clone();
        t.keys[0].proof[3] = hex::encode([0u8; 32]);
        assert!(t.verify().is_err());
        let mut t = file.clone();
        t.keys.swap(0, 1);
        assert!(t.verify().is_err());
        let mut t = file;
        t.keys.pop();
        assert!(t.verify().is_err());
    }
}
