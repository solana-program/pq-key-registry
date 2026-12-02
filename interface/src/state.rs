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
//!   2     6  reserved
//!   8    32  wallet
//!  40    32  root
//! ```

use crate::merkle::Hash32;

pub const ACCOUNT_VERSION: u8 = 1;
pub const ACCOUNT_LEN: usize = 72;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registry {
    pub account_version: u8,
    pub bump: u8,
    pub wallet: [u8; 32],
    pub root: Hash32,
}

impl Registry {
    pub fn unpack(data: &[u8]) -> Option<Self> {
        let d: &[u8; ACCOUNT_LEN] = data.try_into().ok()?;
        Some(Self {
            account_version: d[0],
            bump: d[1],
            wallet: d[8..40].try_into().unwrap(),
            root: d[40..72].try_into().unwrap(),
        })
    }

    /// Writes the account into `data`, which must be exactly
    /// [`ACCOUNT_LEN`] bytes. Reserved bytes are zeroed.
    pub fn pack(&self, data: &mut [u8]) -> Option<()> {
        let d: &mut [u8; ACCOUNT_LEN] = data.try_into().ok()?;
        d.fill(0);
        d[0] = self.account_version;
        d[1] = self.bump;
        d[8..40].copy_from_slice(&self.wallet);
        d[40..72].copy_from_slice(&self.root);
        Some(())
    }

    pub fn is_initialized(&self) -> bool {
        self.account_version != 0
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
        };
        let mut buf = [0xffu8; ACCOUNT_LEN];
        r.pack(&mut buf).unwrap();
        assert_eq!(Registry::unpack(&buf), Some(r));
        assert!(buf[2..8].iter().all(|b| *b == 0));
        assert_eq!(Registry::unpack(&buf[..71]), None);
    }
}
