//! Instruction encoding: a one-byte discriminator followed by fixed-layout
//! fields. See [`docs/PROTOCOL.md`](https://github.com/solana-program/pq-key-registry/blob/main/docs/PROTOCOL.md#instructions) for the account lists.

use {crate::lock::LockNonce, solana_hash::Hash};
#[cfg(feature = "alloc")]
use {
    crate::{find_registry_address, SYSTEM_PROGRAM_ID},
    alloc::vec::Vec,
    solana_address::Address,
    solana_instruction::{AccountMeta, Instruction},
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
        root: Hash,
        lock_nonce: LockNonce,
        lock: Hash,
    },

    /// `[1, new_root:[32], unlock:[32], next_lock_nonce:[16], next_lock:[32]]`.
    /// Checks `unlock` against the stored lock, then replaces the root and
    /// the lock, both non-zero, immediately. The next lock must differ from
    /// the one `unlock` opens.
    ///
    /// Accounts: `[s] wallet`, `[w] registry`.
    Update {
        new_root: Hash,
        unlock: Hash,
        next_lock_nonce: LockNonce,
        next_lock: Hash,
    },

    /// `[2, unlock:[32]]`. Checks `unlock` against the stored lock, then
    /// deletes the registry and sends its lamports to `destination`.
    ///
    /// Accounts: `[s] wallet`, `[w] registry`, `[w] destination`.
    Close { unlock: Hash },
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

    fn hash(&mut self) -> Option<Hash> {
        self.take().map(Hash::new_from_array)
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
                root: r.hash()?,
                lock_nonce: r.take()?,
                lock: r.hash()?,
            },
            tag::UPDATE => Self::Update {
                new_root: r.hash()?,
                unlock: r.hash()?,
                next_lock_nonce: r.take()?,
                next_lock: r.hash()?,
            },
            tag::CLOSE => Self::Close { unlock: r.hash()? },
            _ => return None,
        };
        r.finish()?;
        Some(ix)
    }

    #[cfg(feature = "alloc")]
    pub fn pack(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(len::UPDATE); // the longest
        match self {
            Self::Create {
                root,
                lock_nonce,
                lock,
            } => {
                v.push(tag::CREATE);
                v.extend_from_slice(root.as_ref());
                v.extend_from_slice(lock_nonce);
                v.extend_from_slice(lock.as_ref());
            }
            Self::Update {
                new_root,
                unlock,
                next_lock_nonce,
                next_lock,
            } => {
                v.push(tag::UPDATE);
                v.extend_from_slice(new_root.as_ref());
                v.extend_from_slice(unlock.as_ref());
                v.extend_from_slice(next_lock_nonce);
                v.extend_from_slice(next_lock.as_ref());
            }
            Self::Close { unlock } => {
                v.push(tag::CLOSE);
                v.extend_from_slice(unlock.as_ref());
            }
        }
        v
    }
}

/// `Create`: registers `root` for `wallet`, with the first update lock. The
/// registry must already hold the rent-exempt minimum when this instruction
/// runs.
#[cfg(feature = "alloc")]
pub fn create(
    program_id: &Address,
    wallet: &Address,
    root: Hash,
    lock_nonce: LockNonce,
    lock: Hash,
) -> Instruction {
    Instruction::new_with_bytes(
        *program_id,
        &RegistryInstruction::Create {
            root,
            lock_nonce,
            lock,
        }
        .pack(),
        alloc::vec![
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
#[cfg(feature = "alloc")]
pub fn create_with_deposit(
    program_id: &Address,
    payer: &Address,
    wallet: &Address,
    deposit: u64,
    root: Hash,
    lock_nonce: LockNonce,
    lock: Hash,
) -> [Instruction; 2] {
    let registry = find_registry_address(program_id, wallet).0;
    [
        solana_system_interface::instruction::transfer(payer, &registry, deposit),
        create(program_id, wallet, root, lock_nonce, lock),
    ]
}

/// `Update`: opens `wallet`'s lock with `unlock`, then replaces its root with
/// `new_root` and its lock with `next_lock`.
#[cfg(feature = "alloc")]
pub fn update(
    program_id: &Address,
    wallet: &Address,
    new_root: Hash,
    unlock: Hash,
    next_lock_nonce: LockNonce,
    next_lock: Hash,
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
        alloc::vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
        ],
    )
}

/// `Close`: opens `wallet`'s lock with `unlock`, then deletes its registry
/// and sends its lamports to `destination`.
#[cfg(feature = "alloc")]
pub fn close(
    program_id: &Address,
    wallet: &Address,
    destination: &Address,
    unlock: Hash,
) -> Instruction {
    Instruction::new_with_bytes(
        *program_id,
        &RegistryInstruction::Close { unlock }.pack(),
        alloc::vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
            AccountMeta::new(*destination, false),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(b: u8) -> Hash {
        Hash::new_from_array([b; 32])
    }

    #[test]
    fn roundtrip() {
        for ix in [
            RegistryInstruction::Create {
                root: h(9),
                lock_nonce: [1; 16],
                lock: h(2),
            },
            RegistryInstruction::Update {
                new_root: h(8),
                unlock: h(3),
                next_lock_nonce: [4; 16],
                next_lock: h(5),
            },
            RegistryInstruction::Close { unlock: h(6) },
        ] {
            assert_eq!(RegistryInstruction::unpack(&ix.pack()), Some(ix));
        }
    }

    #[test]
    fn layout() {
        let create = RegistryInstruction::Create {
            root: h(9),
            lock_nonce: [1; 16],
            lock: h(2),
        }
        .pack();
        assert_eq!(create.len(), len::CREATE);
        assert_eq!((create[0], create[1], create[33], create[49]), (0, 9, 1, 2));
        let update = RegistryInstruction::Update {
            new_root: h(8),
            unlock: h(3),
            next_lock_nonce: [4; 16],
            next_lock: h(5),
        }
        .pack();
        assert_eq!(update.len(), len::UPDATE);
        assert_eq!(
            (update[0], update[1], update[33], update[65], update[81]),
            (1, 8, 3, 4, 5)
        );
        assert_eq!(
            RegistryInstruction::Close { unlock: h(6) }.pack(),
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
            assert!(RegistryInstruction::unpack(&alloc::vec![t; n]).is_some());
            assert_eq!(RegistryInstruction::unpack(&alloc::vec![t; n - 1]), None);
            assert_eq!(RegistryInstruction::unpack(&alloc::vec![t; n + 1]), None);
        }
        assert_eq!(RegistryInstruction::unpack(&[tag::CLOSE]), None);
        assert_eq!(RegistryInstruction::unpack(&[3]), None);
        assert_eq!(RegistryInstruction::unpack(&[]), None);
    }

    #[test]
    fn create_with_deposit_funds_the_registry_first() {
        let (program_id, payer, wallet) = (
            Address::new_unique(),
            Address::new_unique(),
            Address::new_unique(),
        );
        let [transfer, create_ix] =
            create_with_deposit(&program_id, &payer, &wallet, 42, h(1), [2; 16], h(3));
        let registry = find_registry_address(&program_id, &wallet).0;
        assert_eq!(
            transfer,
            solana_system_interface::instruction::transfer(&payer, &registry, 42)
        );
        assert_eq!(create_ix, create(&program_id, &wallet, h(1), [2; 16], h(3)));
    }
}
