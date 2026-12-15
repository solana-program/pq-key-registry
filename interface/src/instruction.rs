//! Instruction encoding: a one-byte discriminator followed by fixed-layout
//! fields. See [`docs/PROTOCOL.md`](https://github.com/solana-program/pq-key-registry/blob/main/docs/PROTOCOL.md#instructions) for the account lists.

#[cfg(feature = "wincode")]
use wincode::{SchemaRead, SchemaWrite};
#[cfg(feature = "alloc")]
use {
    crate::find_registry_address,
    alloc::vec::Vec,
    solana_address::Address,
    solana_instruction::{AccountMeta, Instruction},
    wincode::config::DefaultConfig,
};
use {crate::lock::LockNonce, solana_hash::Hash};

#[cfg(feature = "alloc")]
const SYSTEM_PROGRAM_ID: solana_address::Address = solana_address::Address::new_from_array([0; 32]);

#[repr(u8)]
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(tag_encoding = "u8"))]
pub enum RegistryInstruction {
    /// `[0, root:[32], lock_nonce:[16], lock:[32]]`. Creates the registry and
    /// stores a non-zero root and the first (non-zero) update lock. Moves no lamports:
    /// the registry must already hold the rent-exempt minimum, from a System
    /// Program transfer earlier in the transaction.
    ///
    /// Accounts: `[s] wallet`, `[w] registry`, `[] system_program`.
    ///
    /// Instruction data: [`CreateData`]
    Create,

    /// `[1, new_root:[32], unlock:[32], next_lock_nonce:[16], next_lock:[32]]`.
    /// Checks `unlock` against the stored lock, then replaces the root and
    /// the lock, both non-zero, immediately. The next lock must differ from
    /// the one `unlock` opens.
    ///
    /// Accounts: `[s] wallet`, `[w] registry`.
    ///
    /// Instruction data: [`UpdateData`]
    Update,

    /// `[2, unlock:[32]]`. Checks `unlock` against the stored lock, then
    /// deletes the registry and sends its lamports to `destination`.
    ///
    /// Accounts: `[s] wallet`, `[w] registry`, `[w] destination`.
    ///
    /// Instruction data: [`CloseData`]
    Close,
}

#[repr(C)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct CreateData {
    pub root: Hash,
    pub lock_nonce: LockNonce,
    pub lock: Hash,
}

#[repr(C)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct UpdateData {
    pub new_root: Hash,
    pub unlock: Hash,
    pub next_lock_nonce: LockNonce,
    pub next_lock: Hash,
}

#[repr(C)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct CloseData {
    pub unlock: Hash,
}

#[cfg(all(feature = "alloc", feature = "wincode"))]
fn encode_instruction<
    E: SchemaWrite<DefaultConfig, Src = E>,
    D: SchemaWrite<DefaultConfig, Src = D>,
>(
    discriminant: E,
    data: &D,
) -> Vec<u8> {
    let mut instruction_data =
        Vec::with_capacity(1usize.checked_add(core::mem::size_of::<D>()).unwrap());
    wincode::serialize_into(&mut instruction_data, &discriminant).unwrap();
    wincode::serialize_into(&mut instruction_data, data).unwrap();
    instruction_data
}

/// `Create`: registers `root` for `wallet`, with the first update lock. The
/// registry must already hold the rent-exempt minimum when this instruction
/// runs.
#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn create(
    program_id: &Address,
    wallet: &Address,
    root: Hash,
    lock_nonce: LockNonce,
    lock: Hash,
) -> Instruction {
    Instruction {
        program_id: *program_id,
        data: encode_instruction(
            RegistryInstruction::Create,
            &CreateData {
                root,
                lock_nonce,
                lock,
            },
        ),
        accounts: alloc::vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
    }
}

/// The instructions that register `root` for `wallet`, in order: a System
/// Program transfer of `deposit` lamports from `payer` to the registry, then
/// [`create`]. `deposit` is what the registry still lacks of the rent-exempt
/// minimum for [`ACCOUNT_LEN`](crate::state::ACCOUNT_LEN) bytes: lamports
/// already at the PDA count toward it.
#[cfg(all(feature = "alloc", feature = "wincode"))]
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
#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn update(
    program_id: &Address,
    wallet: &Address,
    new_root: Hash,
    unlock: Hash,
    next_lock_nonce: LockNonce,
    next_lock: Hash,
) -> Instruction {
    Instruction {
        program_id: *program_id,
        data: encode_instruction(
            RegistryInstruction::Update,
            &UpdateData {
                new_root,
                unlock,
                next_lock_nonce,
                next_lock,
            },
        ),
        accounts: alloc::vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
        ],
    }
}

/// `Close`: opens `wallet`'s lock with `unlock`, then deletes its registry
/// and sends its lamports to `destination`.
#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn close(
    program_id: &Address,
    wallet: &Address,
    destination: &Address,
    unlock: Hash,
) -> Instruction {
    Instruction {
        program_id: *program_id,
        data: encode_instruction(RegistryInstruction::Close, &CloseData { unlock }),
        accounts: alloc::vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new(find_registry_address(program_id, wallet).0, false),
            AccountMeta::new(*destination, false),
        ],
    }
}

#[cfg(test)]
mod tests {
    use {super::*, wincode::ZeroCopy};

    fn h(b: u8) -> Hash {
        Hash::new_from_array([b; 32])
    }

    #[test]
    fn roundtrip() {
        for (i, ix) in [
            RegistryInstruction::Create,
            RegistryInstruction::Update,
            RegistryInstruction::Close,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(i as u8, ix as u8);
        }
    }

    #[test]
    fn layout() {
        let create = CreateData {
            root: h(9),
            lock_nonce: [1; 16],
            lock: h(2),
        };
        assert_eq!(
            wincode::serialized_size(&create).unwrap(),
            core::mem::size_of::<CreateData>() as u64
        );
        let data = wincode::serialize(&create).unwrap();
        assert_eq!((data[0], data[32], data[48]), (9, 1, 2));
        let deserialized = CreateData::from_bytes(&data).unwrap();
        assert_eq!(&create, deserialized);

        let update = UpdateData {
            new_root: h(8),
            unlock: h(3),
            next_lock_nonce: [4; 16],
            next_lock: h(5),
        };
        assert_eq!(
            wincode::serialized_size(&update).unwrap(),
            core::mem::size_of::<UpdateData>() as u64
        );
        let data = wincode::serialize(&update).unwrap();
        assert_eq!((data[0], data[32], data[64], data[80]), (8, 3, 4, 5));
        let deserialized = UpdateData::from_bytes(&data).unwrap();
        assert_eq!(&update, deserialized);

        let close = CloseData { unlock: h(6) };
        assert_eq!(
            wincode::serialized_size(&close).unwrap(),
            core::mem::size_of::<CloseData>() as u64
        );
        let data = wincode::serialize(&close).unwrap();
        assert_eq!(data, &[6; 32]);
        let deserialized = CloseData::from_bytes(&data).unwrap();
        assert_eq!(&close, deserialized);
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
