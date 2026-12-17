//! Instruction encoding: a one-byte discriminator followed by fixed-layout
//! fields. See [`docs/PROTOCOL.md`](https://github.com/solana-program/pq-key-registry/blob/main/docs/PROTOCOL.md#instructions) for the account lists.

#[cfg(feature = "wincode")]
use wincode::{SchemaRead, SchemaWrite};
use {
    crate::{commit::ACTION_LEN, lock::LockNonce},
    solana_hash::Hash,
};
#[cfg(feature = "alloc")]
use {
    crate::{
        commit::{commit_id_of, find_commit_address, Action},
        find_registry_address,
    },
    alloc::vec::Vec,
    solana_address::Address,
    solana_instruction::{AccountMeta, Instruction},
    wincode::config::DefaultConfig,
};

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

    /// `[1, unlock:[32], index:u8]`. Checks `unlock` against the stored
    /// lock, then opens the commitment made with it at `index`, which must
    /// be an [`Action::Update`](crate::commit::Action::Update): replaces the
    /// root and the lock with the committed ones, deletes the commitment and
    /// sends its lamports to the wallet. Every commitment account below
    /// `index` must exist and not be bound to `unlock`; they are left as
    /// they are.
    ///
    /// Accounts: `[s, w] wallet`, `[w] registry`, `[w] commit`, then the
    /// `[]` commitment accounts at the indexes 0 to `index - 1`.
    ///
    /// Instruction data: [`RevealData`]
    Update,

    /// `[2, unlock:[32], index:u8]`. Checks `unlock` against the stored
    /// lock, then opens the commitment made with it at `index`, which must
    /// be an [`Action::Close`](crate::commit::Action::Close) to
    /// `destination`: deletes the registry and the commitment and sends
    /// their lamports to `destination`. The commitment accounts below
    /// `index` are checked as in `Update`.
    ///
    /// Accounts: `[s] wallet`, `[w] registry`, `[w] commit`,
    /// `[w] destination`, then the `[]` commitment accounts at the indexes
    /// 0 to `index - 1`.
    ///
    /// Instruction data: [`RevealData`]
    Close,

    /// `[3, commit_id:[32], binding:[32], action:[81]]`. Creates the
    /// commitment of the wallet's current lock, which a later `Update` or
    /// `Close` opens with the unlock. Moves no lamports: the commitment
    /// account must already hold the rent-exempt minimum, as for `Create`.
    ///
    /// Accounts: `[s] wallet`, `[] registry`, `[w] commit`,
    /// `[] system_program`.
    ///
    /// Instruction data: [`CommitData`]
    Commit,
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

/// The data of `Update` and of `Close`: what they do is in the commitment.
#[repr(C)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct RevealData {
    pub unlock: Hash,
    /// The index of the commitment to open, below
    /// [`MAX_COMMITS`](crate::commit::MAX_COMMITS).
    pub index: u8,
}

#[repr(C)]
#[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct CommitData {
    pub commit_id: Hash,
    pub binding: Hash,
    /// The encoded [`Action`](crate::commit::Action).
    pub action: [u8; ACTION_LEN],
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

/// `Commit`: commits `wallet`'s current lock to `action`, under the
/// [`commit_id`](crate::commit::commit_id_of) and
/// [`binding`](crate::commit::binding_of) of that lock's unlock. The
/// commitment account must already hold the rent-exempt minimum when this
/// instruction runs.
#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn commit(
    program_id: &Address,
    wallet: &Address,
    commit_id: Hash,
    binding: Hash,
    action: &Action,
) -> Instruction {
    let commit = find_commit_address(program_id, wallet, &commit_id).0;
    Instruction {
        program_id: *program_id,
        data: encode_instruction(
            RegistryInstruction::Commit,
            &CommitData {
                commit_id,
                binding,
                action: action.pack(),
            },
        ),
        accounts: alloc::vec![
            AccountMeta::new_readonly(*wallet, true),
            AccountMeta::new_readonly(find_registry_address(program_id, wallet).0, false),
            AccountMeta::new(commit, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
    }
}

/// The instructions that commit `wallet`'s current lock to `action`, in
/// order: a System Program transfer of `deposit` lamports from `payer` to
/// the commitment account, then [`commit`]. `deposit` is what the account
/// still lacks of the rent-exempt minimum for
/// [`COMMIT_LEN`](crate::state::COMMIT_LEN) bytes. The reveal refunds it: to
/// the wallet for `Update`, to the destination for `Close`.
#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn commit_with_deposit(
    program_id: &Address,
    payer: &Address,
    wallet: &Address,
    deposit: u64,
    commit_id: Hash,
    binding: Hash,
    action: &Action,
) -> [Instruction; 2] {
    let commit_address = find_commit_address(program_id, wallet, &commit_id).0;
    [
        solana_system_interface::instruction::transfer(payer, &commit_address, deposit),
        commit(program_id, wallet, commit_id, binding, action),
    ]
}

/// The accounts of a reveal of the commitment at `index`: the wallet, its
/// registry, that commitment, `destination` if there is one, and the
/// commitment accounts below `index`.
#[cfg(feature = "alloc")]
fn reveal_accounts(
    program_id: &Address,
    wallet: AccountMeta,
    destination: Option<&Address>,
    unlock: &Hash,
    index: u8,
) -> Vec<AccountMeta> {
    let address = wallet.pubkey;
    let registry = find_registry_address(program_id, &address).0;
    let commit = |index: u8| {
        find_commit_address(
            program_id,
            &address,
            &commit_id_of(unlock.as_bytes(), index),
        )
        .0
    };
    let mut accounts = alloc::vec![
        wallet,
        AccountMeta::new(registry, false),
        AccountMeta::new(commit(index), false),
    ];
    accounts.extend(destination.map(|d| AccountMeta::new(*d, false)));
    accounts.extend((0..index).map(|i| AccountMeta::new_readonly(commit(i), false)));
    accounts
}

/// `Update`: opens `wallet`'s lock with `unlock`, then replaces its root and
/// lock with those of the commitment made with `unlock` at `index`.
#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn update(program_id: &Address, wallet: &Address, unlock: Hash, index: u8) -> Instruction {
    Instruction {
        program_id: *program_id,
        accounts: reveal_accounts(
            program_id,
            AccountMeta::new(*wallet, true),
            None,
            &unlock,
            index,
        ),
        data: encode_instruction(RegistryInstruction::Update, &RevealData { unlock, index }),
    }
}

/// `Close`: opens `wallet`'s lock with `unlock`, then deletes its registry
/// and sends its lamports to `destination`, which the commitment made with
/// `unlock` at `index` must name.
#[cfg(all(feature = "alloc", feature = "wincode"))]
pub fn close(
    program_id: &Address,
    wallet: &Address,
    destination: &Address,
    unlock: Hash,
    index: u8,
) -> Instruction {
    Instruction {
        program_id: *program_id,
        accounts: reveal_accounts(
            program_id,
            AccountMeta::new_readonly(*wallet, true),
            Some(destination),
            &unlock,
            index,
        ),
        data: encode_instruction(RegistryInstruction::Close, &RevealData { unlock, index }),
    }
}

#[cfg(test)]
mod tests {
    use {super::*, wincode::ZeroCopy};

    fn h(b: u8) -> Hash {
        Hash::new_from_array([b; 32])
    }

    fn update_action() -> Action {
        Action::Update {
            new_root: h(8),
            next_lock_nonce: [4; 16],
            next_lock: h(5),
        }
    }

    #[test]
    fn roundtrip() {
        for (i, ix) in [
            RegistryInstruction::Create,
            RegistryInstruction::Update,
            RegistryInstruction::Close,
            RegistryInstruction::Commit,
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

        let reveal = RevealData {
            unlock: h(3),
            index: 2,
        };
        assert_eq!(
            wincode::serialized_size(&reveal).unwrap(),
            core::mem::size_of::<RevealData>() as u64
        );
        let data = wincode::serialize(&reveal).unwrap();
        assert_eq!(data, [&[3; 32][..], &[2]].concat());
        let deserialized = RevealData::from_bytes(&data).unwrap();
        assert_eq!(&reveal, deserialized);

        let commit = CommitData {
            commit_id: h(6),
            binding: h(7),
            action: update_action().pack(),
        };
        assert_eq!(
            wincode::serialized_size(&commit).unwrap(),
            core::mem::size_of::<CommitData>() as u64
        );
        let data = wincode::serialize(&commit).unwrap();
        assert_eq!((data[0], data[32]), (6, 7));
        assert_eq!(data[64..], update_action().pack());
        let deserialized = CommitData::from_bytes(&data).unwrap();
        assert_eq!(&commit, deserialized);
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

    #[test]
    fn commit_with_deposit_funds_the_commitment_first() {
        let (program_id, payer, wallet) = (
            Address::new_unique(),
            Address::new_unique(),
            Address::new_unique(),
        );
        let [transfer, commit_ix] = commit_with_deposit(
            &program_id,
            &payer,
            &wallet,
            42,
            h(6),
            h(7),
            &update_action(),
        );
        let address = find_commit_address(&program_id, &wallet, &h(6)).0;
        assert_eq!(
            transfer,
            solana_system_interface::instruction::transfer(&payer, &address, 42)
        );
        assert_eq!(
            commit_ix,
            commit(&program_id, &wallet, h(6), h(7), &update_action())
        );
        assert_eq!(commit_ix.accounts[2], AccountMeta::new(address, false));
        assert_eq!(commit_ix.data[0], RegistryInstruction::Commit as u8);
    }

    /// A reveal names the commitment of its unlock at its index, then the
    /// destination of `Close`, then the commitment accounts below the index.
    /// `Update` refunds the deposit of its commitment to the wallet, so it is
    /// writable. The accounts below the index are only read.
    #[test]
    fn reveals_name_the_commitments_of_their_unlock() {
        let (program_id, wallet, dest) = (
            Address::new_unique(),
            Address::new_unique(),
            Address::new_unique(),
        );
        let registry = AccountMeta::new(find_registry_address(&program_id, &wallet).0, false);
        let address =
            |index| find_commit_address(&program_id, &wallet, &commit_id_of(&[3; 32], index)).0;
        let commit = |index| AccountMeta::new(address(index), false);
        let lower = |index| AccountMeta::new_readonly(address(index), false);
        assert_eq!(
            update(&program_id, &wallet, h(3), 0).accounts,
            [AccountMeta::new(wallet, true), registry.clone(), commit(0)]
        );
        let update = update(&program_id, &wallet, h(3), 2);
        assert_eq!(
            update.accounts,
            [
                AccountMeta::new(wallet, true),
                registry.clone(),
                commit(2),
                lower(0),
                lower(1),
            ]
        );
        assert_eq!(update.data, [&[1u8][..], &[3; 32], &[2]].concat());
        let close = close(&program_id, &wallet, &dest, h(3), 1);
        assert_eq!(
            close.accounts,
            [
                AccountMeta::new_readonly(wallet, true),
                registry,
                commit(1),
                AccountMeta::new(dest, false),
                lower(0),
            ]
        );
        assert_eq!(close.data, [&[2u8][..], &[3; 32], &[1]].concat());
    }
}
