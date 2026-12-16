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

use {crate::lock::LockNonce, solana_hash::Hash};

pub const ACCOUNT_VERSION: u8 = 1;
pub const ACCOUNT_LEN: usize = 114;

#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registry {
    pub account_version: u8,
    pub bump: u8,
    pub wallet: [u8; 32],
    pub root: Hash,
    pub lock_nonce: LockNonce,
    pub lock: Hash,
}

// Every field is a byte or byte array (`Hash` is a transparent `[u8; 32]`),
// so the in-memory layout is exactly the account layout.
const _: () = assert!(core::mem::size_of::<Registry>() == ACCOUNT_LEN);

/// Field offsets, as in the table above.
mod offset {
    use core::ops::Range;

    pub const ACCOUNT_VERSION: usize = 0;
    pub const BUMP: usize = 1;
    pub const WALLET: Range<usize> = 2..34;
    pub const ROOT: Range<usize> = 34..66;
    pub const LOCK_NONCE: Range<usize> = 66..82;
    pub const LOCK: Range<usize> = 82..super::ACCOUNT_LEN;
}

impl Registry {
    pub fn unpack(data: &[u8]) -> Option<Self> {
        let d: &[u8; ACCOUNT_LEN] = data.try_into().ok()?;
        Some(Self {
            account_version: d[offset::ACCOUNT_VERSION],
            bump: d[offset::BUMP],
            wallet: d[offset::WALLET].try_into().unwrap(),
            root: Hash::new_from_array(d[offset::ROOT].try_into().unwrap()),
            lock_nonce: d[offset::LOCK_NONCE].try_into().unwrap(),
            lock: Hash::new_from_array(d[offset::LOCK].try_into().unwrap()),
        })
    }

    /// Writes the account into `data`, which must be exactly
    /// [`ACCOUNT_LEN`] bytes.
    pub fn pack(&self, data: &mut [u8]) -> Option<()> {
        let d: &mut [u8; ACCOUNT_LEN] = data.try_into().ok()?;
        d[offset::ACCOUNT_VERSION] = self.account_version;
        d[offset::BUMP] = self.bump;
        d[offset::WALLET].copy_from_slice(&self.wallet);
        d[offset::ROOT].copy_from_slice(self.root.as_ref());
        d[offset::LOCK_NONCE].copy_from_slice(&self.lock_nonce);
        d[offset::LOCK].copy_from_slice(self.lock.as_ref());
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
            root: Hash::new_from_array([2; 32]),
            lock_nonce: [3; 16],
            lock: Hash::new_from_array([4; 32]),
        };
        let mut buf = [0xffu8; ACCOUNT_LEN];
        r.pack(&mut buf).unwrap();
        assert_eq!(Registry::unpack(&buf), Some(r.clone()));
        assert_eq!(Registry::unpack_initialized(&buf), Some(r));
        // Each field at its documented offset.
        assert_eq!((buf[0], buf[1]), (ACCOUNT_VERSION, 254));
        assert_eq!(&buf[2..34], &[1; 32]);
        assert_eq!(&buf[34..66], &[2; 32]);
        assert_eq!(&buf[66..82], &[3; 16]);
        assert_eq!(&buf[82..114], &[4; 32]);
        assert_eq!(Registry::unpack(&buf[..ACCOUNT_LEN - 1]), None);
        buf[0] = 0;
        assert!(Registry::unpack(&buf).is_some());
        assert_eq!(Registry::unpack_initialized(&buf), None);
    }
}
