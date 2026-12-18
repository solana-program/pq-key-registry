//! Authorization of `Update` and `Close`.
//!
//! Both need, on top of the wallet's ed25519 signature, a signature by the
//! ML-DSA-44 key of the registered root, so a forged ed25519 signature alone
//! cannot change or delete a registered root. Every key set has exactly one
//! ML-DSA-44 key, at leaf 0 ([`crate::key_set`]). The instruction carries
//! the public key, the key set and [compact Merkle proof](crate::merkle) that
//! show the key is in the root, and the signature of:
//!
//! ```text
//! update  = tag(UPDATE_TAG) || program_id || wallet || created_slot:u64le || sequence:u64le || root || new_root
//! close   = tag(CLOSE_TAG)  || program_id || wallet || created_slot:u64le || sequence:u64le || root || destination
//! ```
//!
//! signed as in FIPS 204 `ML-DSA.Sign` with an empty context. `tag(t)` is
//! `len(t):u8 || t` ([`crate::tag_len`]). `created_slot`, `sequence` and
//! `root` are the registry's when the instruction runs. The message names
//! everything the instruction does, so a signature cannot be used for another
//! root, destination, wallet or program. `Update` increments `sequence`, and
//! `Close` refuses a registry created in the current slot, so a registry
//! created again has a later `created_slot`: a signature is good once.

#[cfg(feature = "wincode")]
use wincode::{SchemaRead, SchemaWrite};
use {
    crate::{
        key_set::EncodedKeySet,
        merkle::{expand_proof, public_key_hash, verify_key},
        scheme::SchemeId,
        state::Registry,
        tag_len,
    },
    solana_hash::Hash,
};

pub const UPDATE_TAG: &[u8] = b"solana-pq-key-registry/v1/update";
pub const CLOSE_TAG: &[u8] = b"solana-pq-key-registry/v1/close";

/// The scheme of the key that authorizes: every key set has one such key,
/// at leaf 0.
pub const SCHEME: SchemeId = SchemeId::MlDsa44;
/// The leaf of the key that authorizes: ML-DSA-44 is the first scheme of
/// every key set.
pub const LEAF_INDEX: usize = 0;
pub const PUBLIC_KEY_LEN: usize = SCHEME.public_key_len();
pub const SIGNATURE_LEN: usize = SCHEME.max_signature_len();

/// What `Update` and `Close` carry to authorize them, followed in the
/// instruction data by the encoded [key set](crate::key_set) of the
/// registered root and the [compact proof](crate::merkle::compact_proof) of
/// the key's leaf.
#[repr(C)]
#[derive(Clone)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct Authorization {
    pub public_key: [u8; PUBLIC_KEY_LEN],
    /// The key's signature of [`update_message`] or [`close_message`].
    pub signature: [u8; SIGNATURE_LEN],
}

impl Authorization {
    /// Whether `public_key` is the ML-DSA-44 key of the root registered in
    /// `registry`, whose key set is `key_set`, as the compact proof `proof`
    /// of its leaf shows.
    pub fn key_is_registered(
        &self,
        registry: &Registry,
        key_set: &EncodedKeySet,
        proof: &[u8],
    ) -> bool {
        let Some(proof) = expand_proof(LEAF_INDEX, key_set.len(), proof) else {
            return false;
        };
        verify_key(
            &registry.root,
            &registry.wallet,
            key_set,
            SCHEME,
            &public_key_hash(&self.public_key),
            &proof,
        )
    }
}

/// The parts of a message, to be concatenated.
pub type Message<'a> = [&'a [u8]; 8];

fn message<'a>(
    tag: &'static [u8],
    tag_len: &'static [u8; 1],
    program_id: &'a [u8; 32],
    registry: &'a Registry,
    argument: &'a [u8; 32],
) -> Message<'a> {
    [
        tag_len,
        tag,
        program_id,
        &registry.wallet,
        &registry.created_slot,
        &registry.sequence,
        registry.root.as_ref(),
        argument,
    ]
}

/// The message that authorizes an `Update` of `registry` to `new_root`.
pub fn update_message<'a>(
    program_id: &'a [u8; 32],
    registry: &'a Registry,
    new_root: &'a Hash,
) -> Message<'a> {
    const TAG_LEN: &[u8; 1] = &tag_len(UPDATE_TAG);
    message(
        UPDATE_TAG,
        TAG_LEN,
        program_id,
        registry,
        new_root.as_bytes(),
    )
}

/// The message that authorizes a `Close` of `registry` that sends its
/// lamports to `destination`.
pub fn close_message<'a>(
    program_id: &'a [u8; 32],
    registry: &'a Registry,
    destination: &'a [u8; 32],
) -> Message<'a> {
    const TAG_LEN: &[u8; 1] = &tag_len(CLOSE_TAG);
    message(CLOSE_TAG, TAG_LEN, program_id, registry, destination)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> Registry {
        Registry {
            account_version: 1,
            bump: 255,
            wallet: [2; 32],
            root: Hash::new_from_array([3; 32]),
            created_slot: 4u64.to_le_bytes(),
            sequence: 5u64.to_le_bytes(),
        }
    }

    #[test]
    fn messages_are_fixed_and_distinct() {
        let reg = registry();
        let argument = Hash::new_from_array([6; 32]);
        let update = update_message(&[1; 32], &reg, &argument).concat();
        let mut expected = alloc::vec![32];
        expected.extend_from_slice(b"solana-pq-key-registry/v1/update");
        expected.extend_from_slice(&[1; 32]);
        expected.extend_from_slice(&[2; 32]);
        expected.extend_from_slice(&[4, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0]);
        expected.extend_from_slice(&[3; 32]);
        expected.extend_from_slice(&[6; 32]);
        assert_eq!(update, expected);

        // The same argument as a destination is another message.
        let close = close_message(&[1; 32], &reg, argument.as_bytes()).concat();
        assert_eq!(close[0], 31);
        assert_eq!(&close[1..32], b"solana-pq-key-registry/v1/close");
        assert_eq!(close[32..], update[33..]);
    }

    #[test]
    fn sizes() {
        assert_eq!((PUBLIC_KEY_LEN, SIGNATURE_LEN), (1312, 2420));
        assert_eq!(core::mem::size_of::<Authorization>(), 3732);
    }
}
