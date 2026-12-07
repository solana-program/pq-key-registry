//! Instruction encoding: a one-byte discriminator followed by fixed-layout
//! fields. See `docs/PROTOCOL.md` for the account lists.
//!
//! With the `std` feature, [`create`], [`update`] and [`close`] build the
//! complete instructions, with the account lists the program expects.

use crate::{lock::LockNonce, merkle::Hash32};
#[cfg(feature = "std")]
use {
    crate::{find_registry_address, SYSTEM_PROGRAM_ID},
    solana_instruction::{AccountMeta, Instruction},
    solana_pubkey::Pubkey,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryInstruction {
    /// `[0, root:[32], lock_nonce:[16], lock:[32]]`. Creates the registry and
    /// stores a non-zero root and the first update lock. Moves no lamports:
    /// the registry must already hold the rent-exempt minimum, from a System
    /// Program transfer earlier in the transaction.
    ///
    /// Accounts: `[s] wallet`, `[w] registry`, `[] system_program`.
    Create {
        root: Hash32,
        lock_nonce: LockNonce,
        lock: Hash32,
    },

    /// `[1, new_root:[32], unlock:[32], next_lock_nonce:[16], next_lock:[32]]`.
    /// Checks `unlock` against the stored lock, then replaces the root
    /// (non-zero) and the lock immediately.
    ///
    /// Accounts: `[s] wallet`, `[w] registry`.
    Update {
        new_root: Hash32,
        unlock: Hash32,
        next_lock_nonce: LockNonce,
        next_lock: Hash32,
    },

    /// `[2, unlock:[32]]`. Checks `unlock` against the stored lock, then
    /// deletes the registry and sends its lamports to `destination`.
    ///
    /// Accounts: `[s] wallet`, `[w] registry`, `[w] destination`.
    Close { unlock: Hash32 },
}

pub mod tag {
    pub const CREATE: u8 = 0;
    pub const UPDATE: u8 = 1;
    pub const CLOSE: u8 = 2;
}

/// Splits fixed-size fields off the front of instruction data.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }

    /// `Some(())` if every byte was consumed.
    fn finish(self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

impl RegistryInstruction {
    pub fn unpack(data: &[u8]) -> Option<Self> {
        let (&t, rest) = data.split_first()?;
        let mut r = Reader(rest);
        let ix = match t {
            tag::CREATE => Self::Create {
                root: r.take()?,
                lock_nonce: r.take()?,
                lock: r.take()?,
            },
            tag::UPDATE => Self::Update {
                new_root: r.take()?,
                unlock: r.take()?,
                next_lock_nonce: r.take()?,
                next_lock: r.take()?,
            },
            tag::CLOSE => Self::Close { unlock: r.take()? },
            _ => return None,
        };
        r.finish()?;
        Some(ix)
    }

    #[cfg(feature = "std")]
    pub fn pack(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(113);
        match self {
            Self::Create {
                root,
                lock_nonce,
                lock,
            } => {
                v.push(tag::CREATE);
                v.extend_from_slice(root);
                v.extend_from_slice(lock_nonce);
                v.extend_from_slice(lock);
            }
            Self::Update {
                new_root,
                unlock,
                next_lock_nonce,
                next_lock,
            } => {
                v.push(tag::UPDATE);
                v.extend_from_slice(new_root);
                v.extend_from_slice(unlock);
                v.extend_from_slice(next_lock_nonce);
                v.extend_from_slice(next_lock);
            }
            Self::Close { unlock } => {
                v.push(tag::CLOSE);
                v.extend_from_slice(unlock);
            }
        }
        v
    }
}

/// `Create`: registers `root` for `wallet`, with the first update lock. The
/// registry must already hold the rent-exempt minimum when this instruction
/// runs.
#[cfg(feature = "std")]
pub fn create(
    program_id: &Pubkey,
    wallet: &Pubkey,
    root: Hash32,
    lock_nonce: LockNonce,
    lock: Hash32,
) -> Instruction {
    Instruction::new_with_bytes(
        *program_id,
        &RegistryInstruction::Create {
            root,
            lock_nonce,
            lock,
        }
        .pack(),
        vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
    )
}

/// `Update`: opens `wallet`'s lock with `unlock`, then replaces its root with
/// `new_root` and its lock with `next_lock`.
#[cfg(feature = "std")]
pub fn update(
    program_id: &Pubkey,
    wallet: &Pubkey,
    new_root: Hash32,
    unlock: Hash32,
    next_lock_nonce: LockNonce,
    next_lock: Hash32,
) -> Instruction {
    Instruction::new_with_bytes(
        *program_id,
        &RegistryInstruction::Update {
            new_root,
            unlock,
            next_lock_nonce,
            next_lock,
        }
        .pack(),
        vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
        ],
    )
}

/// `Close`: opens `wallet`'s lock with `unlock`, then deletes its registry
/// and sends its lamports to `destination`.
#[cfg(feature = "std")]
pub fn close(
    program_id: &Pubkey,
    wallet: &Pubkey,
    destination: &Pubkey,
    unlock: Hash32,
) -> Instruction {
    Instruction::new_with_bytes(
        *program_id,
        &RegistryInstruction::Close { unlock }.pack(),
        vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
            AccountMeta::new(*destination, false),
        ],
    )
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        for ix in [
            RegistryInstruction::Create {
                root: [9; 32],
                lock_nonce: [1; 16],
                lock: [2; 32],
            },
            RegistryInstruction::Update {
                new_root: [8; 32],
                unlock: [3; 32],
                next_lock_nonce: [4; 16],
                next_lock: [5; 32],
            },
            RegistryInstruction::Close { unlock: [6; 32] },
        ] {
            assert_eq!(RegistryInstruction::unpack(&ix.pack()), Some(ix));
        }
    }

    #[test]
    fn layout() {
        let create = RegistryInstruction::Create {
            root: [9; 32],
            lock_nonce: [1; 16],
            lock: [2; 32],
        }
        .pack();
        assert_eq!(create.len(), 81);
        assert_eq!((create[0], create[1], create[33], create[49]), (0, 9, 1, 2));
        let update = RegistryInstruction::Update {
            new_root: [8; 32],
            unlock: [3; 32],
            next_lock_nonce: [4; 16],
            next_lock: [5; 32],
        }
        .pack();
        assert_eq!(update.len(), 113);
        assert_eq!(
            (update[0], update[1], update[33], update[65], update[81]),
            (1, 8, 3, 4, 5)
        );
        assert_eq!(
            RegistryInstruction::Close { unlock: [6; 32] }.pack(),
            [&[2u8][..], &[6; 32]].concat()
        );
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!(RegistryInstruction::unpack(&[tag::CLOSE]), None);
        assert_eq!(RegistryInstruction::unpack(&[tag::CLOSE; 34]), None);
        assert_eq!(RegistryInstruction::unpack(&[tag::UPDATE; 112]), None);
        assert_eq!(RegistryInstruction::unpack(&[tag::UPDATE; 114]), None);
        assert_eq!(RegistryInstruction::unpack(&[tag::CREATE; 80]), None);
        assert_eq!(RegistryInstruction::unpack(&[tag::CREATE; 82]), None);
        assert_eq!(RegistryInstruction::unpack(&[3]), None);
        assert_eq!(RegistryInstruction::unpack(&[]), None);
    }
}
