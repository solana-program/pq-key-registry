//! Instruction encoding: a one-byte discriminator followed by fixed-layout
//! fields. See [`docs/PROTOCOL.md`](https://github.com/solana-program/pq-key-registry/blob/main/docs/PROTOCOL.md#instructions) for the account lists.
//!
//! With the `std` feature, [`create`], [`update`] and [`close`] build the
//! complete instructions, with the account lists the program expects, and
//! [`create_with_deposit`] adds the deposit transfer that `Create` needs.

use crate::{lock::LockNonce, merkle::Hash32};
#[cfg(feature = "std")]
use {
    crate::{find_registry_address, SYSTEM_PROGRAM_ID},
    solana_instruction::{AccountMeta, Instruction},
    solana_pubkey::Pubkey,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryInstruction {
    /// `[0, root:[32], lock_nonce:[16], lock:[32]]`. Creates the registry and
    /// stores a non-zero root and the first (non-zero) update lock. Moves no lamports:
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
    /// Checks `unlock` against the stored lock, then replaces the root and
    /// the lock, both non-zero, immediately. The next lock must differ from
    /// the one `unlock` opens.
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

/// Encoded instruction lengths, discriminator included.
pub mod len {
    pub const CREATE: usize = 1 + 32 + 16 + 32;
    pub const UPDATE: usize = 1 + 32 + 32 + 16 + 32;
    pub const CLOSE: usize = 1 + 32;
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
        let mut v = Vec::with_capacity(len::UPDATE); // the longest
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

/// The instructions that register `root` for `wallet`, in order: a System
/// Program transfer of `deposit` lamports from `payer` to the registry, then
/// [`create`]. `deposit` is what the registry still lacks of the rent-exempt
/// minimum for [`ACCOUNT_LEN`](crate::state::ACCOUNT_LEN) bytes: lamports
/// already at the PDA count toward it.
#[cfg(feature = "std")]
pub fn create_with_deposit(
    program_id: &Pubkey,
    payer: &Pubkey,
    wallet: &Pubkey,
    deposit: u64,
    root: Hash32,
    lock_nonce: LockNonce,
    lock: Hash32,
) -> [Instruction; 2] {
    let registry = find_registry_address(program_id, wallet).0;
    [
        solana_system_interface::instruction::transfer(payer, &registry, deposit),
        create(program_id, wallet, root, lock_nonce, lock),
    ]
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
        assert_eq!(create.len(), len::CREATE);
        assert_eq!((create[0], create[1], create[33], create[49]), (0, 9, 1, 2));
        let update = RegistryInstruction::Update {
            new_root: [8; 32],
            unlock: [3; 32],
            next_lock_nonce: [4; 16],
            next_lock: [5; 32],
        }
        .pack();
        assert_eq!(update.len(), len::UPDATE);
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
        for (t, n) in [
            (tag::CREATE, len::CREATE),
            (tag::UPDATE, len::UPDATE),
            (tag::CLOSE, len::CLOSE),
        ] {
            assert!(RegistryInstruction::unpack(&vec![t; n]).is_some());
            assert_eq!(RegistryInstruction::unpack(&vec![t; n - 1]), None);
            assert_eq!(RegistryInstruction::unpack(&vec![t; n + 1]), None);
        }
        assert_eq!(RegistryInstruction::unpack(&[tag::CLOSE]), None);
        assert_eq!(RegistryInstruction::unpack(&[3]), None);
        assert_eq!(RegistryInstruction::unpack(&[]), None);
    }

    #[test]
    fn create_with_deposit_funds_the_registry_first() {
        let (program_id, payer, wallet) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let [transfer, create_ix] =
            create_with_deposit(&program_id, &payer, &wallet, 42, [1; 32], [2; 16], [3; 32]);
        let registry = find_registry_address(&program_id, &wallet).0;
        assert_eq!(
            transfer,
            solana_system_interface::instruction::transfer(&payer, &registry, 42)
        );
        assert_eq!(
            create_ix,
            create(&program_id, &wallet, [1; 32], [2; 16], [3; 32])
        );
    }
}
