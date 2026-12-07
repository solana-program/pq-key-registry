//! Hardened derivation of per-key seeds from a master secret.
//!
//! ```text
//! PRK  = HKDF-Extract(salt = tag(SALT), IKM = master_secret)
//! seed = HKDF-Expand(PRK,
//!                    info = tag(INFO_PREFIX) || account_index:u32le
//!                                       || scheme_id:u16le || key_index:u16le,
//!                    L    = scheme.keygen_seed_len())
//! ```
//!
//! `tag(t)` is `len(t):u8 || t` ([`pq_key_registry_interface::tag_len`]).
//!
//! There is no public (non-hardened) derivation: every key needs the master
//! secret. `account_index` gives each wallet address its own key tree, so
//! revealing a key for one address reveals nothing about another.
//!
//! The master secret normally comes from the wallet's BIP39 mnemonic, so it
//! needs no separate backup:
//!
//! ```text
//! bip39_seed    = BIP39 seed(mnemonic, passphrase)          (64 bytes)
//! master_secret = HMAC-SHA512(key = BIP39_KEY, bip39_seed)  (64 bytes)
//! ```
//!
//! It is derived from the BIP39 seed, never from the wallet's ed25519 key: a
//! quantum attacker recovers the ed25519 scalar from the wallet address, but
//! not the seed it was derived from. By convention, `account_index` `i` is the
//! key tree of the wallet at Solana path `m/44'/501'/i'/0'`.

use {
    crate::Error,
    hkdf::Hkdf,
    hmac::{Hmac, KeyInit, Mac},
    pq_key_registry_interface::{scheme::SchemeId, tag_len},
    sha2::{Sha256, Sha512},
    zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing},
};

pub const SALT: &[u8] = b"pq-key-registry/v1/master";
pub const INFO_PREFIX: &[u8] = b"pq-key-registry/v1/keygen";
/// HMAC key that turns a BIP39 seed into a master secret.
pub const BIP39_KEY: &[u8] = b"pq-key-registry/v1/bip39";

/// Minimum master secret length in bytes.
pub const MIN_MASTER_SECRET_LEN: usize = 32;

/// The root secret all keys are derived from. Zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterSecret(Vec<u8>);

impl MasterSecret {
    /// The master secret of a BIP39 mnemonic (English word list) and
    /// optional passphrase (`""` if none). See the module docs.
    pub fn from_mnemonic(mnemonic: &str, passphrase: &str) -> Result<Self, Error> {
        let m = bip39::Mnemonic::parse_in(bip39::Language::English, mnemonic)
            .map_err(|e| Error::InvalidMnemonic(e.to_string()))?;
        let seed = Zeroizing::new(m.to_seed(passphrase));
        Ok(Self::from_bip39_seed(&seed))
    }

    /// The master secret of a 64-byte BIP39 seed.
    pub fn from_bip39_seed(seed: &[u8; 64]) -> Self {
        let mut mac = Hmac::<Sha512>::new_from_slice(BIP39_KEY).expect("HMAC takes any key");
        mac.update(seed);
        Self(mac.finalize().into_bytes().to_vec())
    }

    /// A fresh 32-byte master secret from the operating system's CSPRNG, for
    /// wallets without a BIP39 mnemonic. It must be backed up separately.
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; MIN_MASTER_SECRET_LEN]);
        crate::backend::os_random(&mut bytes[..]);
        Self(bytes.to_vec())
    }

    /// The raw secret bytes, e.g. to back them up.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Wraps raw secret bytes. Must be at least [`MIN_MASTER_SECRET_LEN`]
    /// bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        (bytes.len() >= MIN_MASTER_SECRET_LEN).then(|| Self(bytes.to_vec()))
    }

    /// Derives the seed fed to `scheme`'s deterministic key generation.
    pub fn keygen_seed(
        &self,
        account_index: u32,
        scheme: SchemeId,
        key_index: u16,
    ) -> Zeroizing<Vec<u8>> {
        let hk = Hkdf::<Sha256>::new(Some(&[&tag_len(SALT)[..], SALT].concat()), &self.0);
        let mut info = Vec::with_capacity(1 + INFO_PREFIX.len() + 8);
        info.extend_from_slice(&tag_len(INFO_PREFIX));
        info.extend_from_slice(INFO_PREFIX);
        info.extend_from_slice(&account_index.to_le_bytes());
        info.extend_from_slice(&scheme.to_u16().to_le_bytes());
        info.extend_from_slice(&key_index.to_le_bytes());
        let mut out = Zeroizing::new(vec![0u8; scheme.keygen_seed_len()]);
        hk.expand(&info, &mut out)
            .expect("seed lengths are far below the HKDF-SHA256 limit");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_short_secret() {
        assert!(MasterSecret::from_bytes(&[0u8; 31]).is_none());
        assert!(MasterSecret::from_bytes(&[0u8; 32]).is_some());
    }

    /// BIP39 test vector (mnemonic `abandon ×11 about`, passphrase
    /// `TREZOR`); the master secret was computed independently with Python's
    /// `hmac` and `hashlib`.
    #[test]
    fn bip39_vector() {
        let words = "abandon abandon abandon abandon abandon abandon \
                     abandon abandon abandon abandon abandon about";
        let m = MasterSecret::from_mnemonic(words, "TREZOR").unwrap();
        assert_eq!(
            hex::encode(m.as_bytes()),
            "71a5f1941be7371d99dcadc447dd1accac2b8eb04b00b79e08dde3953bf8e785\
             7b97ac10ca340f4206e6e4cf5609ab98acbf9e9896bc7a2eeb384d6605e5bae6"
        );
        let seed = hex::decode(
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553\
             1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
        )
        .unwrap();
        assert_eq!(
            MasterSecret::from_bip39_seed(&seed.try_into().unwrap()).as_bytes(),
            m.as_bytes()
        );
        // The passphrase matters, and a bad checksum is rejected.
        assert_ne!(
            MasterSecret::from_mnemonic(words, "").unwrap().as_bytes(),
            m.as_bytes()
        );
        assert!(MasterSecret::from_mnemonic(&words.replace("about", "abandon"), "").is_err());
    }

    #[test]
    fn seeds_are_deterministic_and_domain_separated() {
        let m = MasterSecret::from_bytes(&[7u8; 64]).unwrap();
        let a = m.keygen_seed(0, SchemeId::MlDsa44, 0);
        assert_eq!(*a, *m.keygen_seed(0, SchemeId::MlDsa44, 0));
        assert_eq!(a.len(), 32);
        assert_ne!(*a, *m.keygen_seed(1, SchemeId::MlDsa44, 0));
        assert_ne!(*a, *m.keygen_seed(0, SchemeId::MlDsa44, 1));
        assert_ne!(*a, m.keygen_seed(0, SchemeId::MlDsa65, 0)[..]);
        assert_eq!(m.keygen_seed(0, SchemeId::SlhDsaShake256s, 0).len(), 96);
    }
}
