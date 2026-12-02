//! The key file: a JSON record of every committed public key and its Merkle
//! path.
//!
//! It holds no secrets, so it can be shared, for example with a service
//! that checks it against the chain. With it, a wallet can build a post-Q-day spend
//! (`scheme, key_index, leaf_index, pk, proof`) for any committed key without
//! re-deriving the tree, and it records the key set, so a custom key set
//! needs no separate backup. Signing still needs the master secret.
//!
//! ```json
//! {
//!   "format": "pq-key-registry/v1/keys",
//!   "wallet": "<base58 address>",
//!   "account_index": 0,
//!   "key_set": "0x0101=1,0x0201=1,0x0301=1",
//!   "root": "<hex>",
//!   "keys": [
//!     {
//!       "scheme_id": "0x0101", "scheme": "MlDsa44",
//!       "key_index": 0, "leaf_index": 0,
//!       "public_key": "<hex>", "leaf": "<hex>",
//!       "proof": ["<hex>", ... 5 sibling hashes, leaf upwards]
//!     }
//!   ]
//! }
//! ```
//!
//! [`KeyFile::verify`] checks a file on its own: every leaf hash, every
//! proof against the root, and that the keys are exactly the key set.

use {
    crate::{keyset::KeySet, tree::Commitment, Error},
    pq_key_registry_interface::{
        merkle::{leaf_hash, public_key_hash, verify_proof, Hash32, MerkleProof},
        scheme::{SchemeId, TREE_HEIGHT},
    },
    serde::{Deserialize, Serialize},
};

pub const KEY_FILE_FORMAT: &str = "pq-key-registry/v1/keys";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyFile {
    pub format: String,
    /// The wallet address (base58) the root is registered for. Absent when
    /// the file was written without one (e.g. by `root`); checked against
    /// the chain, not by [`KeyFile::verify`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet: Option<String>,
    pub account_index: u32,
    pub key_set: String,
    pub root: String,
    pub keys: Vec<KeyEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyEntry {
    pub scheme_id: String,
    /// Informational; `scheme_id` is authoritative.
    pub scheme: String,
    pub key_index: u16,
    pub leaf_index: u16,
    pub public_key: String,
    pub leaf: String,
    pub proof: Vec<String>,
}

fn bad(msg: impl Into<String>) -> Error {
    Error::InvalidKeyFile(msg.into())
}

fn decode_hash(s: &str, what: &str) -> Result<Hash32, Error> {
    hex::decode(s)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| bad(format!("{what} must be 32 bytes hex")))
}

impl KeyFile {
    /// The key file of `c`, for `wallet` (base58) if known.
    pub fn from_commitment(c: &Commitment, wallet: Option<String>) -> Self {
        Self {
            format: KEY_FILE_FORMAT.into(),
            wallet,
            account_index: c.account_index,
            key_set: c.key_set.to_string(),
            root: hex::encode(c.root()),
            keys: c
                .keys
                .iter()
                .map(|k| KeyEntry {
                    scheme_id: k.scheme.to_string(),
                    scheme: k.scheme.name().into(),
                    key_index: k.key_index,
                    leaf_index: k.leaf_index as u16,
                    public_key: hex::encode(&k.public_key),
                    leaf: hex::encode(c.tree.leaf(k.leaf_index)),
                    proof: c.tree.proof(k.leaf_index).iter().map(hex::encode).collect(),
                })
                .collect(),
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("key file serializes")
    }

    /// Parses and [verifies](Self::verify) a key file.
    pub fn from_json(json: &str) -> Result<Self, Error> {
        let f: Self = serde_json::from_str(json).map_err(|e| bad(e.to_string()))?;
        f.verify()?;
        Ok(f)
    }

    pub fn root(&self) -> Result<Hash32, Error> {
        decode_hash(&self.root, "root")
    }

    /// Checks the file without any secret: the format tag, that the keys are
    /// exactly the key set in canonical order, and for every key its length,
    /// leaf hash and Merkle proof against `root`.
    pub fn verify(&self) -> Result<(), Error> {
        if self.format != KEY_FILE_FORMAT {
            return Err(bad(format!("unknown format {:?}", self.format)));
        }
        let key_set: KeySet = self.key_set.parse()?;
        let root = self.root()?;
        if self.keys.len() != key_set.len() {
            return Err(bad(format!(
                "{} keys listed, key set has {}",
                self.keys.len(),
                key_set.len()
            )));
        }
        for (entry, (leaf_index, scheme, key_index)) in self.keys.iter().zip(key_set.leaves()) {
            let at = format!("{} key {key_index}", scheme.name());
            if entry.scheme_id != scheme.to_string()
                || entry.key_index != key_index
                || entry.leaf_index as usize != leaf_index
            {
                return Err(bad(format!("entry for {at} is out of order or mislabeled")));
            }
            let pk = hex::decode(&entry.public_key).map_err(|_| bad(format!("{at}: bad hex")))?;
            if pk.len() != scheme.public_key_len() {
                return Err(bad(format!("{at}: wrong public key length")));
            }
            let leaf = leaf_hash(scheme, key_index, &public_key_hash(&pk));
            if decode_hash(&entry.leaf, "leaf")? != leaf {
                return Err(bad(format!("{at}: leaf does not match public key")));
            }
            if entry.proof.len() != TREE_HEIGHT {
                return Err(bad(format!("{at}: proof must have {TREE_HEIGHT} hashes")));
            }
            let mut proof: MerkleProof = [[0; 32]; TREE_HEIGHT];
            for (p, h) in proof.iter_mut().zip(&entry.proof) {
                *p = decode_hash(h, "proof hash")?;
            }
            if !verify_proof(&root, &leaf, leaf_index, &proof) {
                return Err(bad(format!("{at}: proof does not lead to root")));
            }
        }
        Ok(())
    }

    /// The entry for `(scheme, key_index)`, if committed.
    pub fn entry(&self, scheme: SchemeId, key_index: u16) -> Option<&KeyEntry> {
        let id = scheme.to_string();
        self.keys
            .iter()
            .find(|e| e.scheme_id == id && e.key_index == key_index)
    }
}
