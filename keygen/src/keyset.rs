//! Which keys a tree commits to, and in what order.
//!
//! A [`KeySet`] is a list of `(scheme, count)` entries: for each scheme, keys
//! `0..count` are committed. Leaves are packed from index 0 in canonical order
//! (by scheme ID, then key index), and the rest of the tree is padded with
//! empty leaves.
//!
//! The registered root commits to the key set's [encoding](KeySet::encode),
//! so it fixes which key sits at each leaf and that the rest are empty.
//! Adding a new scheme or dropping a broken one is just a different key set
//! (and a new root), not a protocol change.
//!
//! The root is a function of `(wallet_seed, key_set)`, so the
//! key set is needed to rebuild it. [`KeySet::default`] is the recommended
//! choice for that reason.

use {
    crate::Error,
    solana_pq_key_registry_interface::{
        key_set::EncodedKeySet,
        scheme::{SchemeId, NUM_LEAVES},
    },
    std::{fmt, str::FromStr},
};

/// The default key set: one key from each family, at NIST level 1-2.
/// Falcon gives the smallest signatures, ML-DSA is the main FIPS lattice
/// scheme, and SLH-DSA is the hash-based fallback if lattices fall.
pub const DEFAULT_KEY_SET: [(SchemeId, u16); 3] = [
    (SchemeId::MlDsa44, 1),
    (SchemeId::FnDsaR3_512, 1),
    (SchemeId::SlhDsaSha2_128s, 1),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySet {
    /// Sorted by scheme ID, schemes unique, counts non-zero.
    entries: Vec<(SchemeId, u16)>,
}

impl KeySet {
    /// Builds a key set. Input order does not matter; the result is canonical.
    /// Rejects duplicate schemes, zero counts, an empty set, and sets larger
    /// than the tree.
    pub fn new(entries: impl IntoIterator<Item = (SchemeId, u16)>) -> Result<Self, Error> {
        let mut entries: Vec<_> = entries.into_iter().collect();
        entries.sort_by_key(|(s, _)| s.to_u16());
        if entries.is_empty() {
            return Err(Error::InvalidKeySet("key set is empty".into()));
        }
        if let Some(w) = entries.windows(2).find(|w| w[0].0 == w[1].0) {
            return Err(Error::InvalidKeySet(format!("{:?} listed twice", w[0].0)));
        }
        if let Some((s, _)) = entries.iter().find(|(_, n)| *n == 0) {
            return Err(Error::InvalidKeySet(format!("{s:?} has zero keys")));
        }
        let total: usize = entries.iter().map(|(_, n)| *n as usize).sum();
        if total > NUM_LEAVES {
            return Err(Error::InvalidKeySet(format!(
                "{total} keys exceed the tree's {NUM_LEAVES} leaves"
            )));
        }
        Ok(Self { entries })
    }

    /// `count` keys for every scheme in `schemes`.
    pub fn uniform(schemes: &[SchemeId], count: u16) -> Result<Self, Error> {
        Self::new(schemes.iter().map(|s| (*s, count)))
    }

    pub fn entries(&self) -> &[(SchemeId, u16)] {
        &self.entries
    }

    /// Total number of committed keys.
    pub fn len(&self) -> usize {
        self.entries.iter().map(|(_, n)| *n as usize).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// `(leaf_index, scheme, key_index)` for every committed key, in leaf
    /// order.
    pub fn leaves(&self) -> impl Iterator<Item = (usize, SchemeId, u16)> + '_ {
        self.entries
            .iter()
            .flat_map(|(s, n)| (0..*n).map(move |k| (*s, k)))
            .enumerate()
            .map(|(i, (s, k))| (i, s, k))
    }

    /// The canonical encoding the registered root commits to:
    /// `n:u8 || n × (scheme_id:u16le || count:u8)`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 3 * self.entries.len());
        out.push(self.entries.len() as u8);
        for (s, n) in &self.entries {
            out.extend_from_slice(&s.to_u16().to_le_bytes());
            // `new` caps the total at NUM_LEAVES, so every count fits.
            out.push(*n as u8);
        }
        debug_assert!(EncodedKeySet::parse(&out).is_some());
        out
    }

    /// Leaf index of `(scheme, key_index)`, if the set commits to it.
    pub fn leaf_index(&self, scheme: SchemeId, key_index: u16) -> Option<usize> {
        let mut offset = 0;
        for (s, n) in &self.entries {
            if *s == scheme {
                return (key_index < *n).then_some(offset + key_index as usize);
            }
            offset += *n as usize;
        }
        None
    }
}

impl Default for KeySet {
    /// [`DEFAULT_KEY_SET`].
    fn default() -> Self {
        Self::new(DEFAULT_KEY_SET).expect("default key set is valid")
    }
}

/// `0x0101=4,0x0201=8`: comma-separated `scheme_id=count`, IDs in hex.
impl fmt::Display for KeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (s, n)) in self.entries.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{s}={n}")?;
        }
        Ok(())
    }
}

impl FromStr for KeySet {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        let bad = |msg: String| Error::InvalidKeySet(msg);
        let entries = s
            .split(',')
            .map(|item| {
                let (id, count) = item
                    .trim()
                    .split_once('=')
                    .ok_or_else(|| bad(format!("expected scheme_id=count, got {item:?}")))?;
                let id = id.trim();
                let scheme: SchemeId = id
                    .parse()
                    .map_err(|_| bad(format!("unknown scheme ID {id:?}")))?;
                let count = count
                    .trim()
                    .parse()
                    .map_err(|_| bad(format!("invalid count {count:?}")))?;
                Ok((scheme, count))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        Self::new(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_order_and_indices() {
        let a = KeySet::new([(SchemeId::FnDsaR3_512, 2), (SchemeId::MlDsa44, 3)]).unwrap();
        let b: KeySet = "0x0201=2, 0x0101=3".parse().unwrap();
        assert_eq!(a, b);
        assert_eq!(a.to_string(), "0x0101=3,0x0201=2");
        assert_eq!(a.leaf_index(SchemeId::MlDsa44, 2), Some(2));
        assert_eq!(a.leaf_index(SchemeId::FnDsaR3_512, 0), Some(3));
        assert_eq!(a.leaf_index(SchemeId::FnDsaR3_512, 2), None);
        assert_eq!(a.leaf_index(SchemeId::MlDsa65, 0), None);
        let leaves: Vec<_> = a.leaves().collect();
        assert_eq!(leaves.len(), 5);
        assert_eq!(leaves[3], (3, SchemeId::FnDsaR3_512, 0));
    }

    #[test]
    fn rejects_invalid() {
        assert!(KeySet::new([]).is_err());
        assert!(KeySet::new([(SchemeId::MlDsa44, 0)]).is_err());
        assert!(KeySet::new([(SchemeId::MlDsa44, 1), (SchemeId::MlDsa44, 2)]).is_err());
        assert!(KeySet::new([(SchemeId::MlDsa44, 33)]).is_err());
        assert!(KeySet::new([(SchemeId::MlDsa44, 32)]).is_ok());
        assert!("0x9999=1".parse::<KeySet>().is_err());
        assert!("0x0101".parse::<KeySet>().is_err());
    }

    #[test]
    fn default_set() {
        let d = KeySet::default();
        assert_eq!(d.len(), 3);
        assert_eq!(d.to_string(), "0x0101=1,0x0201=1,0x0301=1");
        assert_eq!(d.encode(), [3, 1, 1, 1, 1, 2, 1, 1, 3, 1]);
    }

    #[test]
    fn encoding_agrees_with_the_interface() {
        let set = KeySet::uniform(&SchemeId::ALL, 2).unwrap();
        let bytes = set.encode();
        let encoded = EncodedKeySet::parse(&bytes).unwrap();
        assert_eq!(encoded.len(), set.len());
        for (i, s, k) in set.leaves() {
            assert_eq!(encoded.leaf_index(s, k), Some(i));
        }
    }
}
