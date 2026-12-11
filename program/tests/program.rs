//! Runs the compiled program under Mollusk, which finds
//! `solana_pq_key_registry_program.so` in `SBF_OUT_DIR` (`target/deploy`, set
//! in `.cargo/config.toml`). Build it first: `cargo build-sbf --manifest-path
//! program/Cargo.toml`, and for the CPI test `cargo build-sbf --manifest-path
//! program/tests/fixtures/cpi-caller/Cargo.toml`.

use {
    mollusk_svm::{
        program::{create_program_account_loader_v3, keyed_account_for_system_program},
        result::ProgramResult,
        Mollusk,
    },
    solana_account::Account,
    solana_instruction::{AccountMeta, Instruction},
    solana_pq_key_registry_interface::{
        error::RegistryError,
        find_registry_address, instruction,
        lock::{lock_of, LockNonce},
        state::{Registry, ACCOUNT_LEN, ACCOUNT_VERSION},
        SYSTEM_PROGRAM_ID,
    },
    solana_program_error::ProgramError,
    solana_pubkey::Pubkey,
};

const SOL: u64 = 1_000_000_000;

/// The lock `Create` sets in these tests, and the unlock that opens it.
const NONCE_0: LockNonce = [0x22; 16];
const UNLOCK_0: [u8; 32] = [0x11; 32];
/// The lock `Update` sets in these tests, and the unlock that opens it.
const NONCE_1: LockNonce = [0x44; 16];
const UNLOCK_1: [u8; 32] = [0x33; 32];

struct Env {
    mollusk: Mollusk,
    program_id: Pubkey,
    wallet: Pubkey,
    registry: Pubkey,
    bump: u8,
}

fn setup() -> Env {
    let program_id = Pubkey::new_unique();
    let mollusk = Mollusk::new(&program_id, "solana_pq_key_registry_program");
    let wallet = Pubkey::new_unique();
    let (registry, bump) = find_registry_address(&program_id, &wallet);
    Env {
        mollusk,
        program_id,
        wallet,
        registry,
        bump,
    }
}

fn system_account(lamports: u64) -> Account {
    Account::empty(lamports, &SYSTEM_PROGRAM_ID)
}

fn custom(e: RegistryError) -> ProgramResult {
    ProgramResult::Failure(ProgramError::Custom(e as u32))
}

impl Env {
    fn rent(&self) -> u64 {
        self.mollusk.sysvars().rent.minimum_balance(ACCOUNT_LEN)
    }

    /// `Create` with the lock opened by [`UNLOCK_0`].
    fn create_ix(&self, wallet: Pubkey, root: [u8; 32]) -> Instruction {
        instruction::create(&self.program_id, &wallet, root, NONCE_0, lock_of(&UNLOCK_0))
    }

    /// `Update` with `unlock`, setting the lock opened by [`UNLOCK_1`].
    fn update_ix(&self, wallet: Pubkey, new_root: [u8; 32], unlock: [u8; 32]) -> Instruction {
        instruction::update(
            &self.program_id,
            &wallet,
            new_root,
            unlock,
            NONCE_1,
            lock_of(&UNLOCK_1),
        )
    }

    fn close_ix(&self, wallet: Pubkey, destination: Pubkey, unlock: [u8; 32]) -> Instruction {
        instruction::close(&self.program_id, &wallet, &destination, unlock)
    }

    /// Runs `Create` against a registry account in state `registry_account`
    /// and returns the result and the resulting registry account.
    fn create(&self, registry_account: Account, root: [u8; 32]) -> (ProgramResult, Account) {
        let r = self.mollusk.process_instruction(
            &self.create_ix(self.wallet, root),
            &[
                (self.wallet, system_account(SOL)),
                (self.registry, registry_account),
                keyed_account_for_system_program(),
            ],
        );
        let acct = r.get_account(&self.registry).unwrap().clone();
        (r.program_result, acct)
    }

    /// The registry PDA funded with the rent-exempt minimum, as the client's
    /// transfer before `Create` leaves it.
    fn funded(&self) -> Account {
        system_account(self.rent())
    }

    /// A registry account as `Create` leaves it.
    fn registered(&self, root: [u8; 32]) -> Account {
        let (r, acct) = self.create(self.funded(), root);
        assert_eq!(r, ProgramResult::Success);
        acct
    }
}

#[test]
fn create_update_close() {
    let env = setup();

    // Create.
    let acct = env.registered([7; 32]);
    assert_eq!(acct.owner, env.program_id);
    assert_eq!(acct.lamports, env.rent());
    assert_eq!(
        Registry::unpack(&acct.data).unwrap(),
        Registry {
            account_version: ACCOUNT_VERSION,
            bump: env.bump,
            wallet: env.wallet.to_bytes(),
            root: [7; 32],
            lock_nonce: NONCE_0,
            lock: lock_of(&UNLOCK_0),
        }
    );

    // Update: opens the first lock and sets the next.
    let r = env.mollusk.process_instruction(
        &env.update_ix(env.wallet, [8; 32], UNLOCK_0),
        &[(env.wallet, system_account(SOL)), (env.registry, acct)],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    let acct = r.get_account(&env.registry).unwrap().clone();
    let reg = Registry::unpack(&acct.data).unwrap();
    assert_eq!(
        (reg.root, reg.lock_nonce, reg.lock),
        ([8; 32], NONCE_1, lock_of(&UNLOCK_1))
    );

    // The revealed unlock no longer opens anything.
    let dest = Pubkey::new_unique();
    let r = env.mollusk.process_instruction(
        &env.close_ix(env.wallet, dest, UNLOCK_0),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct.clone()),
            (dest, system_account(5)),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::WrongUnlock));

    // Close.
    let r = env.mollusk.process_instruction(
        &env.close_ix(env.wallet, dest, UNLOCK_1),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct),
            (dest, system_account(5)),
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    assert_eq!(r.get_account(&dest).unwrap().lamports, 5 + env.rent());
    let closed = r.get_account(&env.registry).unwrap();
    assert_eq!(closed.lamports, 0);
    assert!(closed.data.is_empty());
    assert_eq!(closed.owner, SYSTEM_PROGRAM_ID);
}

#[test]
fn create_needs_the_deposit_at_the_registry() {
    let env = setup();
    // Not funded, or funded below the rent-exempt minimum.
    for lamports in [0, env.rent() - 1] {
        assert_eq!(
            env.create(system_account(lamports), [7; 32]).0,
            ProgramResult::Failure(ProgramError::AccountNotRentExempt)
        );
    }
    // More than the minimum: everything stays in the registry.
    let (r, acct) = env.create(system_account(env.rent() + 1), [7; 32]);
    assert_eq!(r, ProgramResult::Success);
    assert_eq!(acct.owner, env.program_id);
    assert_eq!(acct.lamports, env.rent() + 1);
    assert_eq!(Registry::unpack(&acct.data).unwrap().root, [7; 32]);
}

#[test]
fn create_rejects_bad_input() {
    let env = setup();
    assert_eq!(
        env.create(env.funded(), [0; 32]).0,
        custom(RegistryError::ZeroRoot)
    );
    assert_eq!(
        env.create(env.registered([7; 32]), [9; 32]).0,
        custom(RegistryError::AlreadyInitialized)
    );

    // The zero lock.
    let r = env.mollusk.process_instruction(
        &instruction::create(&env.program_id, &env.wallet, [7; 32], NONCE_0, [0; 32]),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, env.funded()),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::ZeroLock));

    // The registry of another wallet.
    let other = Pubkey::new_unique();
    let mut ix = env.create_ix(other, [7; 32]);
    ix.accounts[1].pubkey = env.registry;
    let r = env.mollusk.process_instruction(
        &ix,
        &[
            (other, system_account(SOL)),
            (env.registry, env.funded()),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(
        r.program_result,
        custom(RegistryError::InvalidRegistryAddress)
    );

    // The wallet did not sign.
    let mut ix = env.create_ix(env.wallet, [7; 32]);
    ix.accounts[0].is_signer = false;
    let r = env.mollusk.process_instruction(
        &ix,
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, env.funded()),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(
        r.program_result,
        ProgramResult::Failure(ProgramError::MissingRequiredSignature)
    );

    // The registry is not writable.
    let mut ix = env.create_ix(env.wallet, [7; 32]);
    ix.accounts[1].is_writable = false;
    let r = env.mollusk.process_instruction(
        &ix,
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, env.funded()),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(
        r.program_result,
        ProgramResult::Failure(ProgramError::InvalidArgument)
    );

    // Another account in place of the System Program.
    let not_system = Pubkey::new_unique();
    let mut ix = env.create_ix(env.wallet, [7; 32]);
    ix.accounts[2].pubkey = not_system;
    let r = env.mollusk.process_instruction(
        &ix,
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, env.funded()),
            (not_system, system_account(0)),
        ],
    );
    assert_eq!(
        r.program_result,
        ProgramResult::Failure(ProgramError::IncorrectProgramId)
    );
}

#[test]
fn instructions_must_be_top_level() {
    let mut env = setup();
    // A program the wallet signs a transaction for. It sends a registry
    // instruction on through CPI with the wallet's signature, which carries
    // into the CPI.
    let caller = Pubkey::new_unique();
    env.mollusk
        .add_program(&caller, "solana_pq_key_registry_cpi_caller");
    let program = (
        env.program_id,
        create_program_account_loader_v3(&env.program_id),
    );
    let via_cpi = |ix: &Instruction| {
        let mut accounts = ix.accounts.clone();
        accounts.push(AccountMeta::new_readonly(env.program_id, false));
        Instruction {
            program_id: caller,
            accounts,
            data: ix.data.clone(),
        }
    };

    // `Create`.
    let r = env.mollusk.process_instruction(
        &via_cpi(&env.create_ix(env.wallet, [7; 32])),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, env.funded()),
            keyed_account_for_system_program(),
            program.clone(),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::NotTopLevel));
    let acct = r.get_account(&env.registry).unwrap();
    assert_eq!(acct.owner, SYSTEM_PROGRAM_ID);
    assert!(acct.data.is_empty());

    // `Update` and `Close` with the right unlock, as one leaked by an expired
    // or dropped transaction.
    let registered = env.registered([7; 32]);
    let r = env.mollusk.process_instruction(
        &via_cpi(&env.update_ix(env.wallet, [8; 32], UNLOCK_0)),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, registered.clone()),
            program.clone(),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::NotTopLevel));
    assert_eq!(r.get_account(&env.registry).unwrap(), &registered);

    let dest = Pubkey::new_unique();
    let r = env.mollusk.process_instruction(
        &via_cpi(&env.close_ix(env.wallet, dest, UNLOCK_0)),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, registered.clone()),
            (dest, system_account(5)),
            program,
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::NotTopLevel));
    assert_eq!(r.get_account(&env.registry).unwrap(), &registered);

    // The same instructions as instructions of the transaction.
    let r = env.mollusk.process_instruction(
        &env.update_ix(env.wallet, [8; 32], UNLOCK_0),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, registered),
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    let r = env.mollusk.process_instruction(
        &env.close_ix(env.wallet, dest, UNLOCK_1),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, r.get_account(&env.registry).unwrap().clone()),
            (dest, system_account(5)),
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
}

#[test]
fn update_and_close_check_ownership() {
    let env = setup();
    let acct = env.registered([7; 32]);
    let other = Pubkey::new_unique();

    // Another wallet cannot update or close this registry.
    let mut ix = env.update_ix(other, [9; 32], UNLOCK_0);
    ix.accounts[1].pubkey = env.registry;
    let r = env.mollusk.process_instruction(
        &ix,
        &[(other, system_account(SOL)), (env.registry, acct.clone())],
    );
    assert_eq!(r.program_result, custom(RegistryError::WalletMismatch));
    let mut ix = env.close_ix(other, other, UNLOCK_0);
    ix.accounts[1].pubkey = env.registry;
    let r = env.mollusk.process_instruction(
        &ix,
        &[(other, system_account(SOL)), (env.registry, acct.clone())],
    );
    assert_eq!(r.program_result, custom(RegistryError::WalletMismatch));

    // Zero root.
    let r = env.mollusk.process_instruction(
        &env.update_ix(env.wallet, [0; 32], UNLOCK_0),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct.clone()),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::ZeroRoot));

    // Zero next lock.
    let r = env.mollusk.process_instruction(
        &instruction::update(
            &env.program_id,
            &env.wallet,
            [9; 32],
            UNLOCK_0,
            NONCE_1,
            [0; 32],
        ),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct.clone()),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::ZeroLock));

    // The lock being opened, whose unlock this Update reveals.
    let r = env.mollusk.process_instruction(
        &instruction::update(
            &env.program_id,
            &env.wallet,
            [9; 32],
            UNLOCK_0,
            NONCE_0,
            lock_of(&UNLOCK_0),
        ),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct.clone()),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::LockReused));

    // Closing into the registry itself.
    let r = env.mollusk.process_instruction(
        &env.close_ix(env.wallet, env.registry, UNLOCK_0),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct.clone()),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::InvalidDestination));

    // No registration.
    let r = env.mollusk.process_instruction(
        &env.update_ix(env.wallet, [9; 32], UNLOCK_0),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, Account::default()),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::Uninitialized));

    // Valid-looking registry data at an address that is not the PDA.
    let fake = Pubkey::new_unique();
    let mut ix = env.update_ix(env.wallet, [9; 32], UNLOCK_0);
    ix.accounts[1].pubkey = fake;
    let r = env.mollusk.process_instruction(
        &ix,
        &[(env.wallet, system_account(SOL)), (fake, acct.clone())],
    );
    assert_eq!(
        r.program_result,
        custom(RegistryError::InvalidRegistryAddress)
    );

    // An account owned by another program.
    let mut foreign = acct;
    foreign.owner = Pubkey::new_unique();
    let r = env.mollusk.process_instruction(
        &env.update_ix(env.wallet, [9; 32], UNLOCK_0),
        &[(env.wallet, system_account(SOL)), (env.registry, foreign)],
    );
    assert_eq!(
        r.program_result,
        ProgramResult::Failure(ProgramError::IllegalOwner)
    );
}

#[test]
fn update_and_close_need_the_unlock() {
    let env = setup();
    let acct = env.registered([7; 32]);
    let wrong = [0x99; 32];
    let r = env.mollusk.process_instruction(
        &env.update_ix(env.wallet, [8; 32], wrong),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct.clone()),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::WrongUnlock));
    let dest = Pubkey::new_unique();
    let r = env.mollusk.process_instruction(
        &env.close_ix(env.wallet, dest, wrong),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct),
            (dest, system_account(5)),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::WrongUnlock));
}

#[test]
fn update_and_close_need_the_signature_and_accounts() {
    let env = setup();
    let acct = env.registered([7; 32]);
    let dest = Pubkey::new_unique();
    let update_accounts = [
        (env.wallet, system_account(SOL)),
        (env.registry, acct.clone()),
    ];
    let close_accounts = [
        (env.wallet, system_account(SOL)),
        (env.registry, acct.clone()),
        (dest, system_account(5)),
    ];
    let failure = |e| ProgramResult::Failure(e);

    // The wallet did not sign.
    let mut ix = env.update_ix(env.wallet, [8; 32], UNLOCK_0);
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

    // The registry is not writable.
    let mut ix = env.update_ix(env.wallet, [8; 32], UNLOCK_0);
    ix.accounts[1].is_writable = false;
    let r = env.mollusk.process_instruction(&ix, &update_accounts);
    assert_eq!(r.program_result, failure(ProgramError::InvalidArgument));

    // The destination is not writable.
    let mut ix = env.close_ix(env.wallet, dest, UNLOCK_0);
    ix.accounts[2].is_writable = false;
    let r = env.mollusk.process_instruction(&ix, &close_accounts);
    assert_eq!(r.program_result, failure(ProgramError::InvalidArgument));

    // Too few accounts.
    let mut ix = env.close_ix(env.wallet, dest, UNLOCK_0);
    ix.accounts.pop();
    let r = env.mollusk.process_instruction(&ix, &update_accounts);
    assert_eq!(
        r.program_result,
        failure(ProgramError::NotEnoughAccountKeys)
    );

    // Data that is not an instruction.
    let mut ix = env.update_ix(env.wallet, [8; 32], UNLOCK_0);
    ix.data.pop();
    let r = env.mollusk.process_instruction(&ix, &update_accounts);
    assert_eq!(
        r.program_result,
        failure(ProgramError::InvalidInstructionData)
    );
}
