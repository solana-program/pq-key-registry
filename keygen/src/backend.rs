//! Signature scheme backends.

use {
    crate::Error,
    pq_key_registry_interface::scheme::SchemeId,
    rand_core::{CryptoRng, OsRng, RngCore},
    zeroize::Zeroizing,
};

pub struct KeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: Zeroizing<Vec<u8>>,
}

/// A provider of post-quantum signature schemes.
///
/// `keypair_from_seed` must be a pure function of `(scheme, seed)`: the
/// registry commits to its output, and the same master secret must reproduce
/// the same public keys years later, possibly on a different backend.
pub trait SignatureBackend {
    fn keypair_from_seed(&self, scheme: SchemeId, seed: &[u8]) -> Result<KeyPair, Error>;
    fn sign(&self, scheme: SchemeId, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, Error>;
    fn verify(
        &self,
        scheme: SchemeId,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, Error>;
}

/// Pure-Rust backend: RustCrypto `ml-dsa` and `slh-dsa`, and `fn-dsa` for
/// FN-DSA-R3.
///
/// EXPERIMENTAL: these crates are pre-1.0 or pre-release and unaudited.
/// TODO: implement our own Falcon (FN-DSA-R3) and replace every RustCrypto PQ
/// dependency with a backend that passes [`crate::kat::check_all`] unchanged.
/// Crate versions are pinned exactly in `Cargo.toml`, and
/// [`crate::kat::check`] pins their output.
///
/// - ML-DSA: `KeyGen_internal(ξ)` (FIPS 204). The secret key is `ξ`.
///   Signatures: pure ML-DSA, empty context, deterministic variant.
/// - SLH-DSA: `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` (FIPS 205).
///   Signatures: pure SLH-DSA, empty context, deterministic variant.
/// - FN-DSA-R3: `fn-dsa` 0.4.0 keygen with the 32-byte seed as its only
///   randomness. Round-3 Falcon key and signature *encodings* (key header
///   `0x00 + logn`, signature header `0x30 + logn`, 40-byte nonce), but
///   `fn-dsa`'s message hashing, which round-3 Falcon verifiers reject:
///
///   ```text
///   mu = SHAKE256(SHAKE256(pk)[..64] || 0x00 || 0x00 || msg)[..64]
///   c  = HashToPoint(SHAKE256(nonce || mu)), 16-bit samples little-endian
///   ```
///
///   (raw-message mode, empty context). This is what the runtime must
///   verify for `0x0201`/`0x0202`.
#[derive(Default)]
pub struct RustCryptoBackend;

fn bad(what: &str) -> Error {
    Error::Backend(what.into())
}

/// One parameter set of [`RustCryptoBackend`].
trait SchemeOps {
    fn keypair(&self, seed: &[u8]) -> Result<KeyPair, Error>;
    fn sign(&self, secret_key: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error>;
    fn verify(&self, public_key: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, Error>;
}

/// The implementation of each scheme: the only place that maps scheme IDs to
/// parameter sets.
fn ops(scheme: SchemeId) -> &'static dyn SchemeOps {
    use {
        core::marker::PhantomData as P, falcon::Falcon, mldsa::MlDsa, slh_dsa::*, slhdsa::SlhDsa,
        SchemeId as S,
    };
    match scheme {
        S::MlDsa44 => &MlDsa::<ml_dsa::MlDsa44>(P),
        S::MlDsa65 => &MlDsa::<ml_dsa::MlDsa65>(P),
        S::MlDsa87 => &MlDsa::<ml_dsa::MlDsa87>(P),
        S::FnDsaR3_512 => &Falcon(fn_dsa::FN_DSA_LOGN_512),
        S::FnDsaR3_1024 => &Falcon(fn_dsa::FN_DSA_LOGN_1024),
        S::SlhDsaSha2_128s => &SlhDsa::<Sha2_128s>(P),
        S::SlhDsaShake128s => &SlhDsa::<Shake128s>(P),
        S::SlhDsaSha2_192s => &SlhDsa::<Sha2_192s>(P),
        S::SlhDsaShake192s => &SlhDsa::<Shake192s>(P),
        S::SlhDsaSha2_256s => &SlhDsa::<Sha2_256s>(P),
        S::SlhDsaShake256s => &SlhDsa::<Shake256s>(P),
    }
}

mod mldsa {
    use {
        super::*,
        core::marker::PhantomData,
        ml_dsa::{
            signature::Keypair, EncodedSignature, EncodedVerifyingKey, MlDsaParams, Seed,
            Signature, SigningKey, VerifyingKey,
        },
    };

    pub struct MlDsa<P>(pub PhantomData<P>);

    impl<P: MlDsaParams> SchemeOps for MlDsa<P> {
        fn keypair(&self, seed: &[u8]) -> Result<KeyPair, Error> {
            let xi = Seed::try_from(seed).map_err(|_| bad("ML-DSA seed length"))?;
            let sk = SigningKey::<P>::from_seed(&xi);
            Ok(KeyPair {
                public_key: sk.verifying_key().encode().to_vec(),
                secret_key: Zeroizing::new(seed.to_vec()),
            })
        }

        fn sign(&self, secret_key: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
            let xi = Seed::try_from(secret_key).map_err(|_| bad("ML-DSA secret key length"))?;
            let sig = SigningKey::<P>::from_seed(&xi)
                .expanded_key()
                .sign_deterministic(msg, b"")
                .map_err(|_| bad("ML-DSA signing failed"))?;
            Ok(sig.encode().to_vec())
        }

        fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, Error> {
            let Ok(pk) = EncodedVerifyingKey::<P>::try_from(pk) else {
                return Ok(false);
            };
            let Some(sig) = EncodedSignature::<P>::try_from(sig)
                .ok()
                .and_then(|s| Signature::<P>::decode(&s))
            else {
                return Ok(false);
            };
            Ok(VerifyingKey::<P>::decode(&pk).verify_with_context(msg, b"", &sig))
        }
    }
}

mod slhdsa {
    use {
        super::*,
        core::marker::PhantomData,
        slh_dsa::{signature::Keypair, ParameterSet, Signature, SigningKey, VerifyingKey},
    };

    pub struct SlhDsa<P>(pub PhantomData<P>);

    impl<P: ParameterSet> SchemeOps for SlhDsa<P> {
        fn keypair(&self, seed: &[u8]) -> Result<KeyPair, Error> {
            if !seed.len().is_multiple_of(3) {
                return Err(bad("SLH-DSA seed length"));
            }
            let n = seed.len() / 3;
            let sk =
                SigningKey::<P>::slh_keygen_internal(&seed[..n], &seed[n..2 * n], &seed[2 * n..]);
            Ok(KeyPair {
                public_key: sk.verifying_key().to_bytes().to_vec(),
                secret_key: Zeroizing::new(sk.to_bytes().to_vec()),
            })
        }

        fn sign(&self, secret_key: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
            let sk =
                SigningKey::<P>::try_from(secret_key).map_err(|_| bad("SLH-DSA secret key"))?;
            let sig = sk
                .try_sign_with_context(msg, b"", None)
                .map_err(|_| bad("SLH-DSA signing failed"))?;
            Ok(sig.to_bytes().to_vec())
        }

        fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, Error> {
            let (Ok(pk), Ok(sig)) = (
                VerifyingKey::<P>::try_from(pk),
                Signature::<P>::try_from(sig),
            ) else {
                return Ok(false);
            };
            Ok(pk.try_verify_with_context(msg, b"", &sig).is_ok())
        }
    }
}

mod falcon {
    use {
        super::*,
        fn_dsa::{
            sign_key_size, signature_size, vrfy_key_size, KeyPairGenerator,
            KeyPairGeneratorStandard, SigningKey, SigningKeyStandard, VerifyingKey,
            VerifyingKeyStandard, DOMAIN_NONE, HASH_ID_RAW,
        },
    };

    /// Hands out the bytes of a fixed seed, then refuses. `fn-dsa` keygen
    /// draws exactly 32 bytes and derives everything else from them, so this
    /// makes keygen a pure function of the seed. Drawing more panics rather
    /// than silently changing the keys.
    struct SeedRng<'a>(&'a [u8]);

    impl RngCore for SeedRng<'_> {
        fn next_u32(&mut self) -> u32 {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            u32::from_le_bytes(b)
        }
        fn next_u64(&mut self) -> u64 {
            let mut b = [0u8; 8];
            self.fill_bytes(&mut b);
            u64::from_le_bytes(b)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            assert!(
                dest.len() <= self.0.len(),
                "Falcon keygen drew more than the seed"
            );
            let (head, rest) = self.0.split_at(dest.len());
            dest.copy_from_slice(head);
            self.0 = rest;
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl CryptoRng for SeedRng<'_> {}

    /// FN-DSA-R3 with degree `2^logn`.
    pub struct Falcon(pub u32);

    impl SchemeOps for Falcon {
        fn keypair(&self, seed: &[u8]) -> Result<KeyPair, Error> {
            let logn = self.0;
            let mut sk = Zeroizing::new(vec![0u8; sign_key_size(logn)]);
            let mut vk = vec![0u8; vrfy_key_size(logn)];
            let mut rng = SeedRng(seed);
            KeyPairGeneratorStandard::default().keygen(logn, &mut rng, &mut sk, &mut vk);
            if !rng.0.is_empty() {
                return Err(bad("Falcon keygen did not use the whole seed"));
            }
            Ok(KeyPair {
                public_key: vk,
                secret_key: sk,
            })
        }

        fn sign(&self, secret_key: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
            let mut sk =
                SigningKeyStandard::decode(secret_key).ok_or_else(|| bad("Falcon secret key"))?;
            let mut sig = vec![0u8; signature_size(sk.get_logn())];
            sk.sign(&mut OsRng, &DOMAIN_NONE, &HASH_ID_RAW, msg, &mut sig)
                .ok_or_else(|| bad("Falcon signing failed"))?;
            Ok(sig)
        }

        fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, Error> {
            let Some(vk) = VerifyingKeyStandard::decode(pk) else {
                return Ok(false);
            };
            Ok(vk.verify(sig, &DOMAIN_NONE, &HASH_ID_RAW, msg))
        }
    }
}

impl SignatureBackend for RustCryptoBackend {
    fn keypair_from_seed(&self, scheme: SchemeId, seed: &[u8]) -> Result<KeyPair, Error> {
        if seed.len() != scheme.keygen_seed_len() {
            return Err(bad("wrong keygen seed length"));
        }
        ops(scheme).keypair(seed)
    }

    fn sign(&self, scheme: SchemeId, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
        ops(scheme).sign(sk, msg)
    }

    fn verify(&self, scheme: SchemeId, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, Error> {
        ops(scheme).verify(pk, msg, sig)
    }
}

/// Fills `out` from the operating system's CSPRNG.
pub fn os_random(out: &mut [u8]) {
    OsRng.fill_bytes(out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_scheme_roundtrips_with_correct_sizes() {
        let b = RustCryptoBackend;
        for s in SchemeId::ALL {
            let seed: Vec<u8> = (0..s.keygen_seed_len() as u8).collect();
            let kp = b.keypair_from_seed(s, &seed).unwrap();
            assert_eq!(kp.public_key.len(), s.public_key_len(), "{s:?}");
            // Deterministic.
            assert_eq!(
                b.keypair_from_seed(s, &seed).unwrap().public_key,
                kp.public_key
            );
            // Skip signing the slow 192s/256s sets here; self-check covers them.
            if matches!(
                s,
                SchemeId::SlhDsaSha2_192s
                    | SchemeId::SlhDsaShake192s
                    | SchemeId::SlhDsaSha2_256s
                    | SchemeId::SlhDsaShake256s
            ) {
                continue;
            }
            let sig = b.sign(s, &kp.secret_key, b"msg").unwrap();
            assert!(sig.len() <= s.max_signature_len(), "{s:?}");
            assert!(b.verify(s, &kp.public_key, b"msg", &sig).unwrap(), "{s:?}");
            assert!(
                !b.verify(s, &kp.public_key, b"other", &sig).unwrap(),
                "{s:?}"
            );
        }
    }
}
