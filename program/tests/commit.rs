//! `Commit`, and what `Update` and `Close` open: only the first commitment
//! that the holder of the unlock made, and not before it has aged.

mod common;

use {
    common::*,
    mollusk_svm::{
        program::keyed_account_for_system_program,
        result::{types::TransactionProgramResult, ProgramResult},
    },
    solana_account::Account,
    solana_address::Address,
    solana_hash::Hash,
    solana_pq_key_registry_interface::{
        commit::{binding_of, commit_id_of, Action, MAX_COMMITS, MIN_COMMIT_AGE_SLOTS},
        error::RegistryError,
        instruction,
        lock::lock_of,
        state::{Commit, Registry, COMMIT_LEN, COMMIT_VERSION},
    },
    solana_program_error::ProgramError,
    wincode::ZeroCopy,
};

#[test]
fn commit_stores_the_binding_the_action_and_the_slot() {
    let mut env = setup();
    let acct = env.registered(h(7));
    env.age(5);
    let ix = env.commit_ix(env.wallet, UNLOCK_0, update_to(h(8)));
    let r = env.run_commit(&ix, &acct, env.commit_funded());
    assert_eq!(r.program_result, ProgramResult::Success);
    // The registry is only read.
    assert_eq!(r.get_account(&env.registry).unwrap(), &acct);
    let commit = r.get_account(&env.commit_address(UNLOCK_0)).unwrap();
    assert_eq!(commit.owner, env.program_id);
    assert_eq!(commit.lamports, env.commit_rent());
    assert_eq!(commit.data.len(), COMMIT_LEN);
    let stored = Commit::from_bytes(&commit.data).unwrap();
    assert_eq!(
        (stored.account_version, stored.slot(), stored.binding),
        (
            COMMIT_VERSION,
            env.mollusk.sysvars().clock.slot,
            binding_of(UNLOCK_0.as_bytes(), &update_to(h(8)))
        )
    );
    assert_eq!(stored.action(), Some(update_to(h(8))));
}

#[test]
fn commit_needs_the_deposit_at_the_commitment() {
    let env = setup();
    let acct = env.registered(h(7));
    let ix = env.commit_ix(env.wallet, UNLOCK_0, update_to(h(8)));
    for lamports in [0, env.commit_rent() - 1] {
        let r = env.run_commit(&ix, &acct, system_account(lamports));
        assert_eq!(
            r.program_result,
            ProgramResult::Failure(ProgramError::AccountNotRentExempt)
        );
    }

    // The deposit comes with a transfer earlier in the transaction, on top
    // of what the account already holds.
    let payer = Address::new_unique();
    let rent = env.commit_rent();
    let ixs = instruction::commit_with_deposit(
        &env.program_id,
        &payer,
        &env.wallet,
        rent - 1,
        commit_id_of(UNLOCK_0.as_bytes(), 0),
        binding_of(UNLOCK_0.as_bytes(), &update_to(h(8))),
        &update_to(h(8)),
    );
    let r = env.transaction(
        &ixs,
        &[
            (payer, system_account(SOL)),
            (env.wallet, system_account(SOL)),
            (env.registry, acct),
            (env.commit_address(UNLOCK_0), system_account(1)),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(r.program_result, TransactionProgramResult::Success);
    let commit = r.get_account(&env.commit_address(UNLOCK_0)).unwrap();
    assert_eq!((commit.owner, commit.lamports), (env.program_id, rent));
    assert_eq!(r.get_account(&payer).unwrap().lamports, SOL - (rent - 1));
}

#[test]
fn commit_rejects_what_its_reveal_would() {
    let env = setup();
    let acct = env.registered(h(7));
    let commit = env.commit_address(UNLOCK_0);
    let update = |new_root: Hash, next_lock: Hash| Action::Update {
        new_root,
        next_lock_nonce: NONCE_1,
        next_lock,
    };
    for (action, error) in [
        (update(h(0), h(5)), RegistryError::ZeroRoot),
        (update(h(8), h(0)), RegistryError::ZeroLock),
        // The lock that the reveal opens.
        (
            update(h(8), lock_of(UNLOCK_0.as_bytes())),
            RegistryError::LockReused,
        ),
        // `Close` deletes both accounts.
        (close_to(env.registry), RegistryError::InvalidDestination),
        (close_to(commit), RegistryError::InvalidDestination),
    ] {
        let ix = env.commit_ix(env.wallet, UNLOCK_0, action);
        let r = env.run_commit(&ix, &acct, env.commit_funded());
        assert_eq!(r.program_result, custom(error));
        // The index is still free.
        assert_eq!(r.get_account(&commit).unwrap(), &env.commit_funded());
    }
}

#[test]
fn commit_checks_the_registry_and_its_accounts() {
    let env = setup();
    let acct = env.registered(h(7));
    let ix = env.commit_ix(env.wallet, UNLOCK_0, update_to(h(8)));
    let failure = |e| ProgramResult::Failure(e);

    // No registration, and a registry owned by another program.
    let r = env.run_commit(&ix, &env.funded(), env.commit_funded());
    assert_eq!(r.program_result, custom(RegistryError::Uninitialized));
    let foreign = Account {
        owner: Address::new_unique(),
        ..acct.clone()
    };
    let r = env.run_commit(&ix, &foreign, env.commit_funded());
    assert_eq!(r.program_result, failure(ProgramError::IllegalOwner));

    // Another wallet's registry.
    let other = Address::new_unique();
    let mut theirs = env.commit_ix(other, UNLOCK_0, update_to(h(8)));
    theirs.accounts[1].pubkey = env.registry;
    let r = env.mollusk.process_instruction(
        &theirs,
        &[
            (other, system_account(SOL)),
            (env.registry, acct.clone()),
            (theirs.accounts[2].pubkey, env.commit_funded()),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::WalletMismatch));

    // The wallet did not sign.
    let mut unsigned = ix.clone();
    unsigned.accounts[0].is_signer = false;
    let r = env.run_commit(&unsigned, &acct, env.commit_funded());
    assert_eq!(
        r.program_result,
        failure(ProgramError::MissingRequiredSignature)
    );

    // The commitment account is not writable.
    let mut readonly = ix.clone();
    readonly.accounts[2].is_writable = false;
    let r = env.run_commit(&readonly, &acct, env.commit_funded());
    assert_eq!(r.program_result, failure(ProgramError::InvalidArgument));

    // An account that is not the PDA of the commit ID.
    let mut elsewhere = ix.clone();
    elsewhere.accounts[2].pubkey = Address::new_unique();
    let r = env.run_commit(&elsewhere, &acct, env.commit_funded());
    assert_eq!(
        r.program_result,
        custom(RegistryError::InvalidCommitAddress)
    );

    // Another account in place of the System Program.
    let not_system = Address::new_unique();
    let mut wrong_program = ix.clone();
    wrong_program.accounts[3].pubkey = not_system;
    let r = env.mollusk.process_instruction(
        &wrong_program,
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct.clone()),
            (env.commit_address(UNLOCK_0), env.commit_funded()),
            (not_system, system_account(0)),
        ],
    );
    assert_eq!(r.program_result, failure(ProgramError::IncorrectProgramId));

    // Too few accounts.
    let mut short = ix;
    short.accounts.pop();
    let r = env.mollusk.process_instruction(
        &short,
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct),
            (env.commit_address(UNLOCK_0), env.commit_funded()),
        ],
    );
    assert_eq!(
        r.program_result,
        failure(ProgramError::NotEnoughAccountKeys)
    );
}

/// Whoever reads the unlock from the reveal, and can sign as the wallet,
/// cannot replace the commitment with one of their own.
#[test]
fn a_commitment_is_never_replaced() {
    let mut env = setup();
    let acct = env.registered(h(7));
    let mine = env.committed(&acct, UNLOCK_0, update_to(h(8)));
    let attacker_lock = lock_of(&[0x66; 32]);
    let theirs = env.commit_ix(
        env.wallet,
        UNLOCK_0,
        Action::Update {
            new_root: h(0x66),
            next_lock_nonce: [0x66; 16],
            next_lock: attacker_lock,
        },
    );
    let r = env.run_commit(&theirs, &acct, mine.clone());
    assert_eq!(r.program_result, custom(RegistryError::CommitAlreadyExists));
    assert_eq!(r.get_account(&env.commit_address(UNLOCK_0)).unwrap(), &mine);

    // The reveal carries the unlock only, so it does what was committed
    // whoever sends it.
    let r = env.update(&acct, &mine, UNLOCK_0);
    assert_eq!(r.program_result, ProgramResult::Success);
    let reg = Registry::from_bytes(&r.get_account(&env.registry).unwrap().data).unwrap();
    assert_eq!((reg.root, reg.lock), (h(8), lock_of(UNLOCK_1.as_bytes())));
}

/// Someone who can sign as the wallet sees `Commit` before it lands and
/// takes its address first, with the same commit ID and an action of their
/// own. Without the unlock they cannot bind it, so it opens nothing.
#[test]
fn a_commitment_made_without_the_unlock_opens_nothing() {
    let mut env = setup();
    let acct = env.registered(h(7));
    let dest = Address::new_unique();
    for (action, guess) in [
        (update_to(h(0x66)), h(0x99)),
        // The owner's binding, copied onto another action.
        (
            update_to(h(0x66)),
            binding_of(UNLOCK_0.as_bytes(), &update_to(h(8))),
        ),
        (close_to(dest), h(0x99)),
    ] {
        let ix = instruction::commit(
            &env.program_id,
            &env.wallet,
            commit_id_of(UNLOCK_0.as_bytes(), 0),
            guess,
            &action,
        );
        let r = env.run_commit(&ix, &acct, env.commit_funded());
        assert_eq!(r.program_result, ProgramResult::Success);
        let squatted = r.get_account(&env.commit_address(UNLOCK_0)).unwrap();
        env.age(MIN_COMMIT_AGE_SLOTS);
        let update = env.update(&acct, squatted, UNLOCK_0);
        assert_eq!(update.program_result, custom(RegistryError::WrongCommit));
        assert_eq!(update.get_account(&env.registry).unwrap(), &acct);
        let close = env.close(&acct, squatted, dest, UNLOCK_0);
        assert_eq!(close.program_result, custom(RegistryError::WrongCommit));
        assert_eq!(close.get_account(&env.registry).unwrap(), &acct);
    }
}

#[test]
fn a_reveal_does_only_what_was_committed() {
    let mut env = setup();
    let acct = env.registered(h(7));
    let dest = Address::new_unique();

    // `Update` does not open a commitment to `Close`, nor `Close` one to
    // `Update`.
    let closing = env.committed(&acct, UNLOCK_0, close_to(dest));
    let r = env.update(&acct, &closing, UNLOCK_0);
    assert_eq!(r.program_result, custom(RegistryError::WrongCommit));
    let updating = env.committed(&acct, UNLOCK_0, update_to(h(8)));
    let r = env.close(&acct, &updating, dest, UNLOCK_0);
    assert_eq!(r.program_result, custom(RegistryError::WrongCommit));

    // `Close` pays the committed destination only.
    let r = env.close(&acct, &closing, Address::new_unique(), UNLOCK_0);
    assert_eq!(r.program_result, custom(RegistryError::WrongCommit));
    let r = env.close(&acct, &closing, dest, UNLOCK_0);
    assert_eq!(r.program_result, ProgramResult::Success);
}

#[test]
fn a_commitment_must_age_before_it_is_opened() {
    let mut env = setup();
    let acct = env.registered(h(7));
    env.age(1000);
    let ix = env.commit_ix(env.wallet, UNLOCK_0, update_to(h(8)));
    let r = env.run_commit(&ix, &acct, env.commit_funded());
    let commit = r
        .get_account(&env.commit_address(UNLOCK_0))
        .unwrap()
        .clone();

    // In the slot of the commitment, and one slot short.
    let r = env.update(&acct, &commit, UNLOCK_0);
    assert_eq!(r.program_result, custom(RegistryError::CommitTooRecent));
    env.age(MIN_COMMIT_AGE_SLOTS - 1);
    let r = env.update(&acct, &commit, UNLOCK_0);
    assert_eq!(r.program_result, custom(RegistryError::CommitTooRecent));
    assert_eq!(r.get_account(&env.registry).unwrap(), &acct);
    env.age(1);
    let r = env.update(&acct, &commit, UNLOCK_0);
    assert_eq!(r.program_result, ProgramResult::Success);
}

/// A commitment and its reveal in one transaction would be the old `Update`
/// again, which whoever sees it can outrun with the unlock it carries.
#[test]
fn commit_and_reveal_do_not_fit_one_transaction() {
    let env = setup();
    let acct = env.registered(h(7));
    let r = env.transaction(
        &[
            env.commit_ix(env.wallet, UNLOCK_0, update_to(h(8))),
            env.update_ix(env.wallet, UNLOCK_0),
        ],
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct.clone()),
            (env.commit_address(UNLOCK_0), env.commit_funded()),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(
        r.program_result,
        TransactionProgramResult::Failure(
            1,
            ProgramError::Custom(RegistryError::CommitTooRecent as u32)
        )
    );
    assert_eq!(r.get_account(&env.registry).unwrap(), &acct);
}

#[test]
fn update_and_close_check_the_commitment_account() {
    let mut env = setup();
    let acct = env.registered(h(7));
    let commit = env.committed(&acct, UNLOCK_0, update_to(h(8)));
    let failure = |e| ProgramResult::Failure(e);

    // No commitment: nothing at the address, or only lamports.
    for empty in [Account::default(), env.commit_funded()] {
        let r = env.update(&acct, &empty, UNLOCK_0);
        assert_eq!(r.program_result, custom(RegistryError::NoCommit));
        let r = env.close(&acct, &empty, Address::new_unique(), UNLOCK_0);
        assert_eq!(r.program_result, custom(RegistryError::NoCommit));
    }

    // An account owned by another program.
    let foreign = Account {
        owner: Address::new_unique(),
        ..commit.clone()
    };
    let r = env.update(&acct, &foreign, UNLOCK_0);
    assert_eq!(r.program_result, failure(ProgramError::IllegalOwner));

    // Owned by the program, but not a commitment: the registry itself, or
    // another version.
    let mut versioned = commit.clone();
    versioned.data[0] = COMMIT_VERSION + 1;
    for malformed in [acct.clone(), versioned] {
        let r = env.update(&acct, &malformed, UNLOCK_0);
        assert_eq!(r.program_result, failure(ProgramError::InvalidAccountData));
    }

    // The commitment of another unlock, in place of this one's.
    let other = env.committed(&acct, h(0x55), update_to(h(8)));
    let mut ix = env.update_ix(env.wallet, UNLOCK_0);
    ix.accounts[2].pubkey = env.commit_address(h(0x55));
    let r = env.mollusk.process_instruction(
        &ix,
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct),
            (env.commit_address(h(0x55)), other),
        ],
    );
    assert_eq!(
        r.program_result,
        custom(RegistryError::InvalidCommitAddress)
    );
}

/// `Commit` cannot tell which lock a commitment is for, so the reveal checks
/// the action against the lock it opens.
#[test]
fn the_reveal_checks_the_action_against_its_own_lock() {
    let mut env = setup();
    let acct = env.registered(h(7));
    // Made while the first lock is registered, for the second: it would
    // store the second lock again.
    let early = env.committed(&acct, UNLOCK_1, update_to(h(9)));
    let commit = env.committed(&acct, UNLOCK_0, update_to(h(8)));
    let r = env.update(&acct, &commit, UNLOCK_0);
    assert_eq!(r.program_result, ProgramResult::Success);
    let acct = r.get_account(&env.registry).unwrap().clone();
    let r = env.update(&acct, &early, UNLOCK_1);
    assert_eq!(r.program_result, custom(RegistryError::LockReused));
}

/// Someone who can sign as the wallet takes the commitment accounts that the
/// wallet's `Commit`s name, one after the other. The wallet commits at the
/// next index and reveals there, above the accounts that open nothing.
#[test]
fn the_wallet_commits_above_accounts_made_without_the_unlock() {
    let mut env = setup();
    let acct = env.registered(h(7));
    let blocked = [
        env.blocked_at(&acct, UNLOCK_0, 0),
        env.blocked_at(&acct, UNLOCK_0, 1),
    ];
    let mine = env.committed_at(&acct, UNLOCK_0, 2, update_to(h(8)));
    let r = env.update_above(&acct, &blocked, &mine, UNLOCK_0);
    assert_eq!(r.program_result, ProgramResult::Success);
    let reg = Registry::from_bytes(&r.get_account(&env.registry).unwrap().data).unwrap();
    assert_eq!((reg.root, reg.lock), (h(8), lock_of(UNLOCK_1.as_bytes())));
    // The wallet gets the deposit of its own commitment. The other accounts
    // stay, with theirs: blocking an index is not free.
    assert_eq!(
        r.get_account(&env.wallet).unwrap().lamports,
        SOL + env.commit_rent()
    );
    assert_eq!(
        r.get_account(&env.commit_address_at(UNLOCK_0, 2)).unwrap(),
        &Account::default()
    );
    for (index, account) in (0..).zip(&blocked) {
        let address = env.commit_address_at(UNLOCK_0, index);
        assert_eq!(r.get_account(&address).unwrap(), account);
    }

    let dest = Address::new_unique();
    let closing = env.committed_at(&acct, UNLOCK_0, 1, close_to(dest));
    let r = env.close_above(&acct, &blocked[..1], &closing, dest, UNLOCK_0);
    assert_eq!(r.program_result, ProgramResult::Success);
    assert_eq!(
        r.get_account(&dest).unwrap().lamports,
        5 + env.rent() + env.commit_rent()
    );
    assert_eq!(r.get_account(&env.registry).unwrap(), &Account::default());
}

/// The reveal makes the unlock public. Whoever reads it, and can sign as the
/// wallet, can then make commitments with it, but only above the wallet's
/// own, and a reveal opens the lowest one.
#[test]
fn a_reveal_opens_the_lowest_commitment_made_with_the_unlock() {
    let mut env = setup();
    let acct = env.registered(h(7));
    let blocked = env.blocked_at(&acct, UNLOCK_0, 0);
    let mine = env.committed_at(&acct, UNLOCK_0, 1, update_to(h(8)));
    let dest = Address::new_unique();
    let theirs = env.committed_at(&acct, UNLOCK_0, 2, close_to(dest));
    let lower = [blocked.clone(), mine.clone()];
    let r = env.close_above(&acct, &lower, &theirs, dest, UNLOCK_0);
    assert_eq!(r.program_result, custom(RegistryError::LowerCommitUsable));
    assert_eq!(r.get_account(&env.registry).unwrap(), &acct);

    // Nor can they open one above an index that nobody has committed at:
    // the wallet would have used it.
    for empty in [Account::default(), env.commit_funded()] {
        let r = env.close_above(&acct, &[blocked.clone(), empty], &theirs, dest, UNLOCK_0);
        assert_eq!(r.program_result, custom(RegistryError::LowerCommitUsable));
    }

    let r = env.update_above(&acct, &[blocked], &mine, UNLOCK_0);
    assert_eq!(r.program_result, ProgramResult::Success);
}

#[test]
fn a_reveal_checks_the_accounts_below_its_index() {
    let mut env = setup();
    let acct = env.registered(h(7));
    let blocked = [
        env.blocked_at(&acct, UNLOCK_0, 0),
        env.blocked_at(&acct, UNLOCK_0, 1),
    ];
    let mine = env.committed_at(&acct, UNLOCK_0, 2, update_to(h(8)));
    let failure = |e| ProgramResult::Failure(e);

    let ix = instruction::update(&env.program_id, &env.wallet, UNLOCK_0, 2);
    let accounts = [
        (env.wallet, system_account(SOL)),
        (env.registry, acct.clone()),
        (env.commit_address_at(UNLOCK_0, 2), mine.clone()),
        (env.commit_address_at(UNLOCK_0, 0), blocked[0].clone()),
        (env.commit_address_at(UNLOCK_0, 1), blocked[1].clone()),
    ];

    // The accounts below the index in another order: each is checked
    // against the address of its own index.
    let mut swapped = ix.clone();
    swapped.accounts.swap(3, 4);
    let r = env.mollusk.process_instruction(&swapped, &accounts);
    assert_eq!(
        r.program_result,
        custom(RegistryError::InvalidCommitAddress)
    );

    // One owned by another program, and one of the program that is not a
    // commitment.
    let foreign = Account {
        owner: Address::new_unique(),
        ..blocked[1].clone()
    };
    let r = env.update_above(&acct, &[blocked[0].clone(), foreign], &mine, UNLOCK_0);
    assert_eq!(r.program_result, failure(ProgramError::IllegalOwner));
    let r = env.update_above(&acct, &[blocked[0].clone(), acct.clone()], &mine, UNLOCK_0);
    assert_eq!(r.program_result, failure(ProgramError::InvalidAccountData));

    // Fewer accounts than the index needs.
    let mut short = ix.clone();
    short.accounts.pop();
    let r = env.mollusk.process_instruction(&short, &accounts);
    assert_eq!(
        r.program_result,
        failure(ProgramError::NotEnoughAccountKeys)
    );

    // An index that no lock has.
    let mut beyond = ix;
    *beyond.data.last_mut().unwrap() = MAX_COMMITS;
    let r = env.mollusk.process_instruction(&beyond, &accounts);
    assert_eq!(
        r.program_result,
        failure(ProgramError::InvalidInstructionData)
    );
}

/// The last index works like the others.
#[test]
fn a_reveal_can_open_the_last_index() {
    let mut env = setup();
    let acct = env.registered(h(7));
    let blocked: Vec<Account> = (0..MAX_COMMITS - 1)
        .map(|index| env.blocked_at(&acct, UNLOCK_0, index))
        .collect();
    let mine = env.committed_at(&acct, UNLOCK_0, MAX_COMMITS - 1, update_to(h(8)));
    let r = env.update_above(&acct, &blocked, &mine, UNLOCK_0);
    assert_eq!(r.program_result, ProgramResult::Success);
}
