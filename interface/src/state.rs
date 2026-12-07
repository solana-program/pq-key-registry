//! Registry account layout.
//!
//! One registry account per wallet, at PDA `[REGISTRY_SEED, wallet]`. The
//! account exists only while the wallet has a registered root: closing it
//! removes the registration and refunds the rent.
//!
//! ```text
//! off  size  field
//!   0     1  account_version  (= ACCOUNT_VERSION; 0 = uninitialized)
//!   1     1  bump
//!   2    32  wallet
//!  34    32  root
//!  66    16  lock_nonce
//!  82    32  lock
//! ```
//!
//! `lock_nonce` and `lock` are the [update lock](crate::lock).
//!
//! Every field is a byte or byte array, so there is no alignment padding.

use crate::{lock::LockNonce, merkle::Hash32};

pub const ACCOUNT_VERSION: u8 = 1;
pub const ACCOUNT_LEN: usize = 114;

#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registry {
    pub account_version: u8,
    pub bump: u8,
    pub wallet: [u8; 32],
    pub root: Hash32,
    pub lock_nonce: LockNonce,
    pub lock: Hash32,
}

// Every field is a byte or byte array, so the in-memory layout is exactly
// the account layout.
const _: () = assert!(core::mem::size_of::<Registry>() == ACCOUNT_LEN);

impl Registry {
    pub fn unpack(data: &[u8]) -> Option<Self> {
        let d: &[u8; ACCOUNT_LEN] = data.try_into().ok()?;
        Some(Self {
            account_version: d[0],
            bump: d[1],
            wallet: d[2..34].try_into().unwrap(),
            root: d[34..66].try_into().unwrap(),
            lock_nonce: d[66..82].try_into().unwrap(),
            lock: d[82..114].try_into().unwrap(),
        })
    }

    /// Writes the account into `data`, which must be exactly
    /// [`ACCOUNT_LEN`] bytes.
    pub fn pack(&self, data: &mut [u8]) -> Option<()> {
        let d: &mut [u8; ACCOUNT_LEN] = data.try_into().ok()?;
        d[0] = self.account_version;
        d[1] = self.bump;
        d[2..34].copy_from_slice(&self.wallet);
        d[34..66].copy_from_slice(&self.root);
        d[66..82].copy_from_slice(&self.lock_nonce);
        d[82..114].copy_from_slice(&self.lock);
        Some(())
    }

    /// Unpacks a registry that `Create` initialized: exactly
    /// [`ACCOUNT_LEN`] bytes at [`ACCOUNT_VERSION`].
    pub fn unpack_initialized(data: &[u8]) -> Option<Self> {
        Self::unpack(data).filter(|r| r.account_version == ACCOUNT_VERSION)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let r = Registry {
            account_version: ACCOUNT_VERSION,
            bump: 254,
            wallet: [1; 32],
            root: [2; 32],
            lock_nonce: [3; 16],
            lock: [4; 32],
        };
        let mut buf = [0xffu8; ACCOUNT_LEN];
        r.pack(&mut buf).unwrap();
        assert_eq!(Registry::unpack(&buf), Some(r.clone()));
        assert_eq!(Registry::unpack_initialized(&buf), Some(r));
        assert_eq!(&buf[2..34], &[1; 32]);
        assert_eq!(Registry::unpack(&buf[..ACCOUNT_LEN - 1]), None);
        buf[0] = 0;
        assert!(Registry::unpack(&buf).is_some());
        assert_eq!(Registry::unpack_initialized(&buf), None);
    }
}
