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

use {
    crate::{merkle::Hash32, tag_len},
    solana_sha256_hasher::hashv,
};

pub const UNLOCK_TAG: &[u8] = b"solana-pq-key-registry/v1/unlock";
pub const LOCK_TAG: &[u8] = b"solana-pq-key-registry/v1/lock";

/// The nonce an unlock is derived from.
pub type LockNonce = [u8; 16];

/// The all-zero lock, which `Create` and `Update` refuse to store. No unlock
/// is known to open it, so storing it would lose `Update` and `Close`: like
/// [`ZERO_ROOT`](crate::merkle::ZERO_ROOT), the check catches a client that
/// sends an unset buffer.
pub const ZERO_LOCK: Hash32 = [0u8; 32];

/// The lock that `unlock` opens.
pub fn lock_of(unlock: &Hash32) -> Hash32 {
    hashv(&[&tag_len(LOCK_TAG), LOCK_TAG, unlock]).to_bytes()
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    /// Computed independently with Python's `hashlib`.
    #[test]
    fn vector() {
        let unlock: Hash32 = [
            0x61, 0x9c, 0xbf, 0xfa, 0x15, 0x03, 0x8e, 0x72, 0x69, 0x46, 0x54, 0x97, 0x34, 0x37,
            0xa7, 0xa7, 0xc7, 0x0a, 0x42, 0x8b, 0xcf, 0x0d, 0xa9, 0x92, 0xe1, 0xb8, 0x1b, 0x8d,
            0xb4, 0xc5, 0x56, 0x3b,
        ];
        let hex: String = lock_of(&unlock)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hex,
            "9a08104f66c8bfdc4b2ef92710cdcaa9ceaeb68ecaf6e0bdb402f21cf4df69ae"
        );
    }
}
