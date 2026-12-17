//! The update lock.
//!
//! `Update` and `Close` need, on top of the wallet's ed25519 signature, a
//! secret that only the holder of the wallet seed can derive, so a forged
//! ed25519 signature alone cannot change or delete a registered root:
//!
//! ```text
//! unlock = HKDF-Expand(PRK, info = tag(UNLOCK_TAG) || lock_nonce:[16], L = 32)   (off chain)
//! lock   = SHA256(tag(LOCK_TAG) || unlock)
//! ```
//!
//! The registry stores `lock_nonce` and `lock`. `Create` sets them; `Update`
//! reveals the current unlock and stores the next nonce and lock; `Close`
//! reveals the current unlock. Wallets pick a fresh random nonce every time,
//! so they never set a lock whose unlock has been revealed.
//!
//! A revealed unlock is public, so a reveal carries nothing else: what it
//! does was fixed earlier by a [commitment](crate::commit).

use {crate::tag_len, solana_hash::Hash, solana_sha256_hasher::hashv};

pub const UNLOCK_TAG: &[u8] = b"solana-pq-key-registry/v1/unlock";
pub const LOCK_TAG: &[u8] = b"solana-pq-key-registry/v1/lock";

/// The nonce an unlock is derived from.
pub type LockNonce = [u8; 16];

/// The all-zero lock, which `Create` and `Update` refuse to store. No unlock
/// is known to open it, so storing it would lose `Update` and `Close`: like
/// [`ZERO_ROOT`](crate::merkle::ZERO_ROOT), the check catches a client that
/// sends an unset buffer.
pub const ZERO_LOCK: Hash = Hash::new_from_array([0u8; 32]);

/// The lock that `unlock` opens.
///
/// Takes a raw byte array to allow for proper zeroizing from clients.
pub fn lock_of(unlock: &[u8; 32]) -> Hash {
    hashv(&[&tag_len(LOCK_TAG), LOCK_TAG, unlock])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Computed independently with Python's `hashlib`.
    #[test]
    fn vector() {
        let mut unlock = [0u8; 32];
        hex::decode_to_slice(
            "619cbffa15038e72694654973437a7a7c70a428bcf0da992e1b81b8db4c5563b",
            &mut unlock,
        )
        .unwrap();
        assert_eq!(
            hex::encode(lock_of(&unlock)),
            "9a08104f66c8bfdc4b2ef92710cdcaa9ceaeb68ecaf6e0bdb402f21cf4df69ae"
        );
    }
}
