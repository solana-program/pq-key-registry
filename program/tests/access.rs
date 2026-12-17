//! Who may call `Commit`, `Update` and `Close`: top-level calls only, the owner, the unlock, and the right accounts.

mod common;

use {
    common::*,
    mollusk_svm::{
        program::{create_program_account_loader_v3, keyed_account_for_system_program},
        result::ProgramResult,
    },
    solana_account::Account,
    solana_address::Address,
    solana_instruction::{AccountMeta, Instruction},
    solana_pq_key_registry_interface::{error::RegistryError, state::ACCOUNT_VERSION},
    solana_program_error::ProgramError,
};

#[test]
fn instructions_must_be_top_level() {
    let mut env = setup();
    // A program the wallet signs a transaction for. It sends a registry
    // instruction on through CPI with the wallet's signature, which carries
    // into the CPI.
    let caller = Address::new_unique();
    env.mollusk
        .add_program(&caller, "solana_pq_key_registry_cpi_caller");
    let program = (
        env.program_id,
        create_program_account_loader_v3(&env.program_id),
    );
    let via_cpi = |ix: &Instruction| {
        let mut accounts = ix.accounts.clone();
        accounts.push(AccountMeta::new_readonly(ix.program_id, false));
        Instruction {
            program_id: caller,
            accounts,
            data: ix.data.clone(),
        }
    };

    // `Create`.
    let r = env.mollusk.process_instruction(
        &via_cpi(&env.create_ix(env.wallet, h(7))),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, env.funded()),
            keyed_account_for_system_program(),
            program.clone(),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::NotTopLevel));
    let acct = r.get_account(&env.registry).unwrap();
    assert_eq!(acct.owner, solana_system_interface::program::id());
    assert!(acct.data.is_empty());

    // `Commit`: it would take a commitment account of the wallet's lock.
    let registered = env.registered(h(7));
    let commit = env.commit_address(UNLOCK_0);
    let r = env.mollusk.process_instruction(
        &via_cpi(&env.commit_ix(env.wallet, UNLOCK_0, update_to(h(8)))),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, registered.clone()),
            (commit, env.commit_funded()),
            keyed_account_for_system_program(),
            program.clone(),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::NotTopLevel));
    assert_eq!(r.get_account(&commit).unwrap(), &env.commit_funded());

    // `Update` and `Close` with the right unlock and commitment.
    let updating = env.committed(&registered, UNLOCK_0, update_to(h(8)));
    let dest = Address::new_unique();
    let closing = env.committed(&registered, UNLOCK_0, close_to(dest));
    let r = env.mollusk.process_instruction(
        &via_cpi(&env.update_ix(env.wallet, UNLOCK_0)),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, registered.clone()),
            (commit, updating.clone()),
            program.clone(),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::NotTopLevel));
    assert_eq!(r.get_account(&env.registry).unwrap(), &registered);

    let r = env.mollusk.process_instruction(
        &via_cpi(&env.close_ix(env.wallet, dest, UNLOCK_0)),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, registered.clone()),
            (commit, closing.clone()),
            (dest, system_account(5)),
            program,
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::NotTopLevel));
    assert_eq!(r.get_account(&env.registry).unwrap(), &registered);

    // The same instructions as instructions of the transaction.
    let r = env.update(&registered, &updating, UNLOCK_0);
    assert_eq!(r.program_result, ProgramResult::Success);
    let r = env.close(&registered, &closing, dest, UNLOCK_0);
    assert_eq!(r.program_result, ProgramResult::Success);
}

#[test]
fn update_and_close_check_ownership() {
    let mut env = setup();
    let acct = env.registered(h(7));
    let updating = env.committed(&acct, UNLOCK_0, update_to(h(9)));
    let commit = env.commit_address(UNLOCK_0);
    let other = Address::new_unique();

    // Another wallet cannot update or close this registry.
    let mut ix = env.update_ix(other, UNLOCK_0);
    ix.accounts[1].pubkey = env.registry;
    ix.accounts[2].pubkey = commit;
    let r = env.mollusk.process_instruction(
        &ix,
        &[
            (other, system_account(SOL)),
            (env.registry, acct.clone()),
            (commit, updating.clone()),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::WalletMismatch));
    let mut ix = env.close_ix(other, other, UNLOCK_0);
    ix.accounts[1].pubkey = env.registry;
    ix.accounts[2].pubkey = commit;
    let r = env.mollusk.process_instruction(
        &ix,
        &[
            (other, system_account(SOL)),
            (env.registry, acct.clone()),
            (commit, updating.clone()),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::WalletMismatch));

    // No registration.
    let r = env.update(&Account::default(), &updating, UNLOCK_0);
    assert_eq!(r.program_result, custom(RegistryError::Uninitialized));

    // Valid-looking registry data at an address that is not the PDA.
    let fake = Address::new_unique();
    let mut ix = env.update_ix(env.wallet, UNLOCK_0);
    ix.accounts[1].pubkey = fake;
    let r = env.mollusk.process_instruction(
        &ix,
        &[
            (env.wallet, system_account(SOL)),
            (fake, acct.clone()),
            (commit, updating.clone()),
        ],
    );
    assert_eq!(
        r.program_result,
        custom(RegistryError::InvalidRegistryAddress)
    );

    // An account owned by another program.
    let mut foreign = acct;
    foreign.owner = Address::new_unique();
    let r = env.update(&foreign, &updating, UNLOCK_0);
    assert_eq!(
        r.program_result,
        ProgramResult::Failure(ProgramError::IllegalOwner)
    );
}

#[test]
fn update_and_close_need_the_unlock() {
    let mut env = setup();
    let acct = env.registered(h(7));
    // Commitments that someone who can sign as the wallet, but does not hold
    // the unlock of its lock, makes with an unlock of their own.
    let wrong = h(0x99);
    let dest = Address::new_unique();
    let updating = env.committed(&acct, wrong, update_to(h(8)));
    let r = env.update(&acct, &updating, wrong);
    assert_eq!(r.program_result, custom(RegistryError::WrongUnlock));
    let closing = env.committed(&acct, wrong, close_to(dest));
    let r = env.close(&acct, &closing, dest, wrong);
    assert_eq!(r.program_result, custom(RegistryError::WrongUnlock));
}

#[test]
fn update_and_close_need_the_signature_and_accounts() {
    let mut env = setup();
    let acct = env.registered(h(7));
    let dest = Address::new_unique();
    let commit = env.commit_address(UNLOCK_0);
    let update_accounts = [
        (env.wallet, system_account(SOL)),
        (env.registry, acct.clone()),
        (commit, env.committed(&acct, UNLOCK_0, update_to(h(8)))),
    ];
    let close_accounts = [
        (env.wallet, system_account(SOL)),
        (env.registry, acct.clone()),
        (commit, env.committed(&acct, UNLOCK_0, close_to(dest))),
        (dest, system_account(5)),
    ];
    let failure = |e| ProgramResult::Failure(e);

    // The wallet did not sign.
    let mut ix = env.update_ix(env.wallet, UNLOCK_0);
    ix.accounts[0].is_signer = false;
    let r = env.mollusk.process_instruction(&ix, &update_accounts);
    assert_eq!(
        r.program_result,
        failure(ProgramError::MissingRequiredSignature)
    );
    let mut ix = env.close_ix(env.wallet, dest, UNLOCK_0);
    ix.accounts[0].is_signer = false;
    let r = env.mollusk.process_instruction(&ix, &close_accounts);
    assert_eq!(
        r.program_result,
        failure(ProgramError::MissingRequiredSignature)
    );

    // The wallet, which gets the commitment's deposit back, the registry or
    // the commitment is not writable.
    for account in 0..3 {
        let mut ix = env.update_ix(env.wallet, UNLOCK_0);
        ix.accounts[account].is_writable = false;
        let r = env.mollusk.process_instruction(&ix, &update_accounts);
        assert_eq!(r.program_result, failure(ProgramError::InvalidArgument));
    }

    // The commitment or the destination is not writable.
    for account in [2, 3] {
        let mut ix = env.close_ix(env.wallet, dest, UNLOCK_0);
        ix.accounts[account].is_writable = false;
        let r = env.mollusk.process_instruction(&ix, &close_accounts);
        assert_eq!(r.program_result, failure(ProgramError::InvalidArgument));
    }

    // Too few accounts.
    let mut ix = env.close_ix(env.wallet, dest, UNLOCK_0);
    ix.accounts.pop();
    let r = env.mollusk.process_instruction(&ix, &close_accounts[..3]);
    assert_eq!(
        r.program_result,
        failure(ProgramError::NotEnoughAccountKeys)
    );

    // Data that is not an instruction.
    let mut ix = env.update_ix(env.wallet, UNLOCK_0);
    ix.data.pop();
    let r = env.mollusk.process_instruction(&ix, &update_accounts);
    assert_eq!(
        r.program_result,
        failure(ProgramError::InvalidInstructionData)
    );
}

#[test]
fn update_and_close_reject_malformed_registry_data() {
    let mut env = setup();
    let registered = env.registered(h(7));
    let program_owned = |data: Vec<u8>| Account {
        data,
        ..registered.clone()
    };
    let with_version = |version: u8| {
        let mut data = registered.data.clone();
        data[0] = version;
        program_owned(data)
    };
    let mut shorter = registered.data.clone();
    shorter.pop();
    // Owned by the program and at the PDA, but not a registry that `Create`
    // initialized.
    for acct in [
        program_owned(Vec::new()),
        program_owned(shorter),
        with_version(0),
        with_version(ACCOUNT_VERSION + 1),
    ] {
        assert_eq!(
            env.update_and_close(env.registry, &acct, |_| ()),
            [
                ProgramResult::Failure(ProgramError::InvalidAccountData),
                ProgramResult::Failure(ProgramError::InvalidAccountData)
            ]
        );
    }
}

#[test]
fn close_checks_the_registry_like_update() {
    let mut env = setup();
    let registered = env.registered(h(7));
    let fail = |e: ProgramError| [ProgramResult::Failure(e.clone()), ProgramResult::Failure(e)];

    // No registration.
    let funded = env.funded();
    assert_eq!(
        env.update_and_close(env.registry, &funded, |_| ()),
        [
            custom(RegistryError::Uninitialized),
            custom(RegistryError::Uninitialized)
        ]
    );
    // An account owned by another program.
    let foreign = Account {
        owner: Address::new_unique(),
        ..registered.clone()
    };
    assert_eq!(
        env.update_and_close(env.registry, &foreign, |_| ()),
        fail(ProgramError::IllegalOwner)
    );
    // Valid-looking registry data at an address that is not the PDA.
    assert_eq!(
        env.update_and_close(Address::new_unique(), &registered, |_| ()),
        [
            custom(RegistryError::InvalidRegistryAddress),
            custom(RegistryError::InvalidRegistryAddress)
        ]
    );
    // The registry is not writable.
    assert_eq!(
        env.update_and_close(env.registry, &registered, |m| m.is_writable = false),
        fail(ProgramError::InvalidArgument)
    );
}

#[test]
fn create_and_update_need_their_accounts() {
    let env = setup();
    // `Create` without the System Program, `Update` without the commitment.
    let mut create = env.create_ix(env.wallet, h(7));
    create.accounts.pop();
    let mut update = env.update_ix(env.wallet, UNLOCK_0);
    update.accounts.pop();
    for ix in [create, update] {
        let r = env.mollusk.process_instruction(
            &ix,
            &[
                (env.wallet, system_account(SOL)),
                (env.registry, env.funded()),
            ],
        );
        assert_eq!(
            r.program_result,
            ProgramResult::Failure(ProgramError::NotEnoughAccountKeys)
        );
    }
}
