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

pub const UNLOCK_TAG: &[u8] = b"pq-key-registry/v1/unlock";
pub const LOCK_TAG: &[u8] = b"pq-key-registry/v1/lock";

/// The nonce an unlock is derived from.
pub type LockNonce = [u8; 16];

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
            0xdb, 0x7a, 0x18, 0xb7, 0x06, 0x19, 0x9e, 0x26, 0xdf, 0x46, 0x1c, 0x7f, 0x7a, 0x90,
            0x42, 0xcc, 0xc0, 0x65, 0x4b, 0xff, 0x82, 0x2a, 0x8f, 0x52, 0x8c, 0x14, 0x02, 0x78,
            0xde, 0x0c, 0x12, 0xe1,
        ];
        let hex: String = lock_of(&unlock)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hex,
            "1364b47b2e0522aef759d9aff1f47286d2d3780e0d9586aac057499bae29529e"
        );
    }
}
