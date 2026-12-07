//! Hardened derivation of per-key seeds from the wallet's ed25519 seed.
//!
//! ```text
//! PRK  = HKDF-Extract(salt = tag(SALT), IKM = wallet_seed)
//! seed = HKDF-Expand(PRK,
//!                    info = tag(INFO_PREFIX) || scheme_id:u16le || key_index:u16le,
//!                    L    = scheme.keygen_seed_len())
//! ```
//!
//! `tag(t)` is `len(t):u8 || t` ([`solana_pq_key_registry_interface::tag_len`]).
//! The same PRK also gives the [update lock](solana_pq_key_registry_interface::lock):
//!
//! ```text
//! unlock = HKDF-Expand(PRK, info = tag(UNLOCK_TAG) || lock_nonce:[16], L = 32)
//! ```
//!
//! `wallet_seed` is the wallet's 32-byte ed25519 secret seed: the value
//! RFC 8032 hashes to get the signing scalar, and the first 32 bytes of a
//! Solana keypair file. Every wallet has one, whatever its derivation path,
//! so each address gets its own tree, and whatever backs up the wallet backs
//! up its PQ keys.
//!
//! Derivation starts from the seed, never from the scalar: a quantum attacker
//! recovers the scalar from the wallet address, but the scalar is a one-way
//! hash of the seed. There is no public (non-hardened) derivation: every key
//! needs the seed.

use {
    hkdf::Hkdf,
    sha2::Sha256,
    solana_keypair::Keypair,
    solana_pq_key_registry_interface::{
        lock::{lock_of, LockNonce, UNLOCK_TAG},
        merkle::Hash32,
        scheme::SchemeId,
        tag_len,
    },
    solana_signer::Signer,
    zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing},
};

pub const SALT: &[u8] = b"solana-pq-key-registry/v1/master";
pub const INFO_PREFIX: &[u8] = b"solana-pq-key-registry/v1/keygen";

/// A wallet's ed25519 seed and the address it controls. Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct WalletSeed {
    seed: [u8; 32],
    address: [u8; 32],
}

impl WalletSeed {
    /// The wallet of a 32-byte ed25519 seed.
    pub fn new(seed: [u8; 32]) -> Self {
        Self::from_keypair(&Keypair::new_from_array(seed))
    }

    /// The seed of a Solana keypair.
    pub fn from_keypair(keypair: &Keypair) -> Self {
        Self {
            seed: *keypair.secret_bytes(),
            address: keypair.pubkey().to_bytes(),
        }
    }

    /// The wallet address: the ed25519 public key of the seed.
    pub fn address(&self) -> [u8; 32] {
        self.address
    }

    fn hkdf(&self) -> Hkdf<Sha256> {
        // The salt is a public constant: nothing to zeroize.
        let salt = [&tag_len(SALT)[..], SALT].concat();
        Hkdf::<Sha256>::new(Some(&salt), &self.seed)
    }

    /// Derives the seed fed to `scheme`'s deterministic key generation.
    pub fn keygen_seed(&self, scheme: SchemeId, key_index: u16) -> Zeroizing<Vec<u8>> {
        let mut info = Vec::with_capacity(1 + INFO_PREFIX.len() + 4);
        info.extend_from_slice(&tag_len(INFO_PREFIX));
        info.extend_from_slice(INFO_PREFIX);
        info.extend_from_slice(&scheme.to_u16().to_le_bytes());
        info.extend_from_slice(&key_index.to_le_bytes());
        let mut out = Zeroizing::new(vec![0u8; scheme.keygen_seed_len()]);
        self.hkdf()
            .expand(&info, &mut out)
            .expect("seed lengths are far below the HKDF-SHA256 limit");
        out
    }

    /// The unlock of the lock set with `nonce`.
    pub fn unlock(&self, nonce: &LockNonce) -> Zeroizing<Hash32> {
        let info = [&tag_len(UNLOCK_TAG)[..], UNLOCK_TAG, nonce].concat();
        let mut out = Zeroizing::new([0u8; 32]);
        self.hkdf()
            .expand(&info, &mut out[..])
            .expect("32 bytes is far below the HKDF-SHA256 limit");
        out
    }

    /// The lock set with `nonce`: what `Create` and `Update` store.
    pub fn lock(&self, nonce: &LockNonce) -> Hash32 {
        lock_of(&self.unlock(nonce))
    }
}

/// A fresh random lock nonce, from the operating system's CSPRNG. Every
/// `Create` and `Update` needs a new one: an unlock is public once sent.
pub fn new_lock_nonce() -> LockNonce {
    let mut nonce = [0u8; 16];
    crate::backend::os_random(&mut nonce);
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Expected values computed independently with Python's `hmac`,
    /// `hashlib` and `cryptography` (for the ed25519 public key).
    #[test]
    fn vectors() {
        let w = WalletSeed::new([7; 32]);
        assert_eq!(
            hex(&w.address()),
            "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c"
        );
        assert_eq!(
            hex(&w.keygen_seed(SchemeId::MlDsa44, 0)),
            "7581ba9ff3fc0791b0f53b2ea30c649d445fd05d8897026811f0c653fb76b7db"
        );
        assert_eq!(
            hex(&w.keygen_seed(SchemeId::SlhDsaSha2_128s, 2)),
            "b78da648659bec6ba1c83a1a2d4dd12367bb9cb4c161ebfa4faba4060e1d25af\
             31be92b6dbe4dadd637a8faa481b7a03"
        );
        let nonce: LockNonce = core::array::from_fn(|i| i as u8);
        assert_eq!(
            hex(&*w.unlock(&nonce)),
            "619cbffa15038e72694654973437a7a7c70a428bcf0da992e1b81b8db4c5563b"
        );
        assert_eq!(
            hex(&w.lock(&nonce)),
            "9a08104f66c8bfdc4b2ef92710cdcaa9ceaeb68ecaf6e0bdb402f21cf4df69ae"
        );
    }

    #[test]
    fn locks_depend_on_the_nonce_and_the_wallet() {
        let w = WalletSeed::new([7; 32]);
        assert_ne!(w.lock(&[0; 16]), w.lock(&[1; 16]));
        assert_ne!(w.lock(&[0; 16]), WalletSeed::new([8; 32]).lock(&[0; 16]));
        assert_ne!(new_lock_nonce(), new_lock_nonce());
    }

    #[test]
    fn seeds_are_deterministic_and_domain_separated() {
        let w = WalletSeed::new([7; 32]);
        let a = w.keygen_seed(SchemeId::MlDsa44, 0);
        assert_eq!(*a, *w.keygen_seed(SchemeId::MlDsa44, 0));
        assert_eq!(a.len(), 32);
        assert_ne!(
            *a,
            *WalletSeed::new([8; 32]).keygen_seed(SchemeId::MlDsa44, 0)
        );
        assert_ne!(*a, *w.keygen_seed(SchemeId::MlDsa44, 1));
        assert_ne!(*a, w.keygen_seed(SchemeId::MlDsa65, 0)[..]);
        assert_eq!(w.keygen_seed(SchemeId::SlhDsaShake256s, 0).len(), 96);
    }
}
