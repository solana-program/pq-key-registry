//! Account layouts.
//!
//! # Registry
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
//!
//! # Commitment
//!
//! One account per [commitment](crate::commit), at PDA
//! `[COMMIT_SEED, wallet, commit_id]`, from `Commit` until the `Update` or
//! `Close` that opens it.
//!
//! ```text
//! off  size  field
//!   0     1  account_version  (= COMMIT_VERSION; 0 = uninitialized)
//!   1     1  bump
//!   2     8  slot             (little-endian; the slot of `Commit`)
//!  10    32  binding
//!  42    81  action
//! ```

#[cfg(feature = "wincode")]
use wincode::{SchemaRead, SchemaWrite};
use {
    crate::{
        commit::{Action, ACTION_LEN},
        lock::LockNonce,
    },
    solana_hash::Hash,
};

pub const ACCOUNT_VERSION: u8 = 1;
pub const ACCOUNT_LEN: usize = 114;

#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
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

pub const COMMIT_VERSION: u8 = 1;
pub const COMMIT_LEN: usize = 123;

#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
pub struct Commit {
    pub account_version: u8,
    pub bump: u8,
    /// The slot `Commit` ran in, little-endian: see [`Commit::slot`].
    pub slot: [u8; 8],
    pub binding: Hash,
    /// The encoded action: see [`Commit::action`].
    pub action: [u8; ACTION_LEN],
}

// Every field is a byte or byte array, the slot included, so the in-memory
// layout is exactly the account layout.
const _: () = assert!(core::mem::size_of::<Commit>() == COMMIT_LEN);

impl Commit {
    /// The slot `Commit` ran in.
    pub fn slot(&self) -> u64 {
        u64::from_le_bytes(self.slot)
    }

    /// The committed action, or `None` if the account does not hold one:
    /// the program writes nothing else.
    pub fn action(&self) -> Option<Action> {
        Action::unpack(&self.action)
    }
}

#[cfg(test)]
mod tests {
    use {super::*, wincode::ZeroCopy};

    #[test]
    fn commit_layout() {
        let action = Action::Close {
            destination: [6; 32],
        };
        let c = Commit {
            account_version: COMMIT_VERSION,
            bump: 253,
            slot: 0x0102_0304_0506_0708u64.to_le_bytes(),
            binding: Hash::new_from_array([5; 32]),
            action: action.pack(),
        };
        let buf = wincode::serialize(&c).unwrap();
        assert_eq!(buf.len(), COMMIT_LEN);
        // Each field at its documented offset.
        assert_eq!((buf[0], buf[1]), (COMMIT_VERSION, 253));
        assert_eq!(buf[2..10], [8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(buf[10..42], [5; 32]);
        assert_eq!((buf[42], buf[43], buf[74], buf[75]), (2, 6, 6, 0));
        let read = Commit::from_bytes(&buf).unwrap();
        assert_eq!(read, &c);
        assert_eq!(read.slot(), 0x0102_0304_0506_0708);
        assert_eq!(read.action(), Some(action));
        assert!(Commit::from_bytes(&buf[..COMMIT_LEN - 1]).is_err());
        // A registry is not a commitment, by its length alone.
        assert_ne!(COMMIT_LEN, ACCOUNT_LEN);
    }
}
