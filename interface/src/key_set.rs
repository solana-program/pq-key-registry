//! The encoded key set the registered root commits to.
//!
//! ```text
//! key_set = n:u8 || n × (scheme_id:u16le || count:u8)     (sorted by scheme_id)
//! ```
//!
//! For each entry, keys `0..count` of that scheme are committed. Leaves are
//! packed from index 0 in canonical order (by scheme ID, then key index), so
//! the key set fixes which key sits at each leaf and that every other leaf is
//! empty. The default key set encodes to `03 | 01 01 01 | 01 02 01 | 01 03 01`.

use crate::scheme::{SchemeId, NUM_LEAVES};

/// Bytes per entry: `scheme_id:u16le || count:u8`.
pub const ENTRY_LEN: usize = 3;

/// The longest encoding: every scheme once.
pub const MAX_ENCODED_LEN: usize = 1 + ENTRY_LEN * SchemeId::ALL.len();

/// `(scheme_id, count)` of one encoded entry.
fn entry(e: &[u8]) -> (u16, u8) {
    (u16::from_le_bytes([e[0], e[1]]), e[2])
}

/// A key set in its canonical encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodedKeySet<'a>(&'a [u8]);

impl<'a> EncodedKeySet<'a> {
    /// Accepts only the canonical encoding: at least one entry, known
    /// schemes in strictly increasing ID order, non-zero counts, and at most
    /// [`NUM_LEAVES`] keys in all.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (&n, entries) = bytes.split_first()?;
        if n == 0 || entries.len() != n as usize * ENTRY_LEN {
            return None;
        }
        let mut prev = 0u16;
        let mut total = 0usize;
        // `chunks`, not `as_chunks`: the SBF toolchain's rustc may predate it.
        // The length check above makes every chunk a full entry.
        for e in entries.chunks(ENTRY_LEN) {
            let (id, count) = entry(e);
            SchemeId::from_u16(id)?;
            if id <= prev || count == 0 {
                return None;
            }
            prev = id;
            total += count as usize;
        }
        (total <= NUM_LEAVES).then_some(Self(bytes))
    }

    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// `(scheme, count)` for every entry, in order.
    pub fn entries(&self) -> impl Iterator<Item = (SchemeId, u8)> + 'a {
        self.0[1..].chunks(ENTRY_LEN).map(|e| {
            let (id, count) = entry(e);
            (SchemeId::from_u16(id).expect("checked by parse"), count)
        })
    }

    /// Total number of committed keys.
    pub fn len(&self) -> usize {
        self.entries().map(|(_, n)| n as usize).sum()
    }

    /// Never true: a key set has at least one key.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// The leaf index of `(scheme, key_index)`, if the key set commits to it.
    pub fn leaf_index(&self, scheme: SchemeId, key_index: u16) -> Option<usize> {
        let mut offset = 0;
        for (s, n) in self.entries() {
            if s == scheme {
                return (key_index < n as u16).then_some(offset + key_index as usize);
            }
            offset += n as usize;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT: [u8; 10] = [3, 1, 1, 1, 1, 2, 1, 1, 3, 1];

    #[test]
    fn default_key_set() {
        let k = EncodedKeySet::parse(&DEFAULT).unwrap();
        assert_eq!(k.len(), 3);
        assert_eq!(k.leaf_index(SchemeId::MlDsa44, 0), Some(0));
        assert_eq!(k.leaf_index(SchemeId::FnDsaR3_512, 0), Some(1));
        assert_eq!(k.leaf_index(SchemeId::SlhDsaSha2_128s, 0), Some(2));
        assert_eq!(k.leaf_index(SchemeId::SlhDsaSha2_128s, 1), None);
        assert_eq!(k.leaf_index(SchemeId::MlDsa65, 0), None);
    }

    #[test]
    fn rejects_non_canonical() {
        for bad in [
            &[][..],
            &[0],
            &[1, 1, 1],              // truncated
            &[1, 1, 1, 1, 0],        // trailing byte
            &[1, 1, 1, 0],           // zero count
            &[1, 0x99, 0x99, 1],     // unknown scheme
            &[2, 1, 2, 1, 1, 1, 1],  // out of order
            &[2, 1, 1, 1, 1, 1, 1],  // duplicate
            &[2, 1, 1, 30, 1, 2, 3], // 33 keys
        ] {
            assert_eq!(EncodedKeySet::parse(bad), None, "{bad:?}");
        }
        assert!(EncodedKeySet::parse(&[2, 1, 1, 30, 1, 2, 2]).is_some());
    }
}
