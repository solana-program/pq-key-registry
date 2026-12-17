//! Runs the compiled program under Mollusk, which finds
//! `solana_pq_key_registry_program.so` in `SBF_OUT_DIR` (`target/deploy`, set
//! in `.cargo/config.toml`). Build it first: `cargo build-sbf --manifest-path
//! program/Cargo.toml`, and for the CPI test `cargo build-sbf --manifest-path
//! program/tests/fixtures/cpi-caller/Cargo.toml`.

#![allow(dead_code)]

use {
    mollusk_svm::{
        program::keyed_account_for_system_program,
        result::{types::TransactionResult, InstructionResult, ProgramResult},
        Mollusk,
    },
    solana_account::Account,
    solana_address::Address,
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction},
    solana_pq_key_registry_interface::{
        commit::{binding_of, commit_id_of, find_commit_address, Action, MIN_COMMIT_AGE_SLOTS},
        error::RegistryError,
        find_registry_address, instruction,
        lock::{lock_of, LockNonce},
        state::{ACCOUNT_LEN, COMMIT_LEN},
    },
    solana_program_error::ProgramError,
};

pub const SOL: u64 = 1_000_000_000;

/// The lock `Create` sets in these tests, and the unlock that opens it.
pub const NONCE_0: LockNonce = [0x22; 16];
pub const UNLOCK_0: Hash = h(0x11);
/// The lock `Update` sets in these tests, and the unlock that opens it.
pub const NONCE_1: LockNonce = [0x44; 16];
pub const UNLOCK_1: Hash = h(0x33);

/// The hash whose 32 bytes are all `b`.
pub const fn h(b: u8) -> Hash {
    Hash::new_from_array([b; 32])
}

/// The committed `Update` of these tests: to `new_root`, with the lock
/// opened by [`UNLOCK_1`].
pub fn update_to(new_root: Hash) -> Action {
    Action::Update {
        new_root,
        next_lock_nonce: NONCE_1,
        next_lock: lock_of(UNLOCK_1.as_bytes()),
    }
}

/// The committed `Close` to `destination`.
pub fn close_to(destination: Address) -> Action {
    Action::Close {
        destination: destination.to_bytes(),
    }
}

pub struct Env {
    pub mollusk: Mollusk,
    pub program_id: Address,
    pub wallet: Address,
    pub registry: Address,
    pub bump: u8,
}

pub fn setup() -> Env {
    let program_id = Address::new_unique();
    let mollusk = Mollusk::new(&program_id, "solana_pq_key_registry_program");
    let wallet = Address::new_unique();
    let (registry, bump) = find_registry_address(&program_id, &wallet);
    Env {
        mollusk,
        program_id,
        wallet,
        registry,
        bump,
    }
}

pub fn system_account(lamports: u64) -> Account {
    Account::empty(lamports, &solana_system_interface::program::id())
}

pub fn custom(e: RegistryError) -> ProgramResult {
    ProgramResult::Failure(ProgramError::Custom(e as u32))
}

impl Env {
    pub fn rent(&self) -> u64 {
        self.mollusk.sysvars().rent.minimum_balance(ACCOUNT_LEN)
    }

    /// `Create` with the lock opened by [`UNLOCK_0`].
    pub fn create_ix(&self, wallet: Address, root: Hash) -> Instruction {
        instruction::create(
            &self.program_id,
            &wallet,
            root,
            NONCE_0,
            lock_of(UNLOCK_0.as_bytes()),
        )
    }

    /// The commitment account of `unlock` at index 0, for this wallet.
    pub fn commit_address(&self, unlock: Hash) -> Address {
        self.commit_address_at(unlock, 0)
    }

    /// The commitment account of `unlock` at `index`, for this wallet.
    pub fn commit_address_at(&self, unlock: Hash, index: u8) -> Address {
        find_commit_address(
            &self.program_id,
            &self.wallet,
            &commit_id_of(unlock.as_bytes(), index),
        )
        .0
    }

    pub fn commit_rent(&self) -> u64 {
        self.mollusk.sysvars().rent.minimum_balance(COMMIT_LEN)
    }

    /// The commitment account funded with the rent-exempt minimum, as the
    /// client's transfer before `Commit` leaves it.
    pub fn commit_funded(&self) -> Account {
        system_account(self.commit_rent())
    }

    /// `Commit` to `action` at index 0, as the holder of `unlock` makes it.
    pub fn commit_ix(&self, wallet: Address, unlock: Hash, action: Action) -> Instruction {
        self.commit_ix_at(wallet, unlock, 0, action)
    }

    /// `Commit` to `action` at `index`, as the holder of `unlock` makes it.
    pub fn commit_ix_at(
        &self,
        wallet: Address,
        unlock: Hash,
        index: u8,
        action: Action,
    ) -> Instruction {
        instruction::commit(
            &self.program_id,
            &wallet,
            commit_id_of(unlock.as_bytes(), index),
            binding_of(unlock.as_bytes(), &action),
            &action,
        )
    }

    /// `Update` that opens the commitment at index 0.
    pub fn update_ix(&self, wallet: Address, unlock: Hash) -> Instruction {
        instruction::update(&self.program_id, &wallet, unlock, 0)
    }

    /// `Close` that opens the commitment at index 0.
    pub fn close_ix(&self, wallet: Address, destination: Address, unlock: Hash) -> Instruction {
        instruction::close(&self.program_id, &wallet, &destination, unlock, 0)
    }

    /// Runs `ix`, a `Commit` of this wallet for `unlock`, against a registry
    /// in state `registry_account` and a commitment account in state
    /// `commit_account`.
    pub fn run_commit(
        &self,
        ix: &Instruction,
        registry_account: &Account,
        commit_account: Account,
    ) -> InstructionResult {
        self.mollusk.process_instruction(
            ix,
            &[
                (self.wallet, system_account(SOL)),
                (self.registry, registry_account.clone()),
                (ix.accounts[2].pubkey, commit_account),
                keyed_account_for_system_program(),
            ],
        )
    }

    /// A commitment account as `Commit` to `action` with `unlock` leaves it
    /// at index 0, now old enough to be opened: the clock moves on.
    pub fn committed(
        &mut self,
        registry_account: &Account,
        unlock: Hash,
        action: Action,
    ) -> Account {
        self.committed_at(registry_account, unlock, 0, action)
    }

    /// Like [`Env::committed`], at `index`.
    pub fn committed_at(
        &mut self,
        registry_account: &Account,
        unlock: Hash,
        index: u8,
        action: Action,
    ) -> Account {
        let ix = self.commit_ix_at(self.wallet, unlock, index, action);
        self.aged_commit(&ix, registry_account)
    }

    /// A commitment account at `index` of `unlock` as someone without the
    /// unlock leaves it: they read the commit ID from the wallet's `Commit`
    /// and can sign as the wallet, but cannot bind an action.
    pub fn blocked_at(&mut self, registry_account: &Account, unlock: Hash, index: u8) -> Account {
        let ix = instruction::commit(
            &self.program_id,
            &self.wallet,
            commit_id_of(unlock.as_bytes(), index),
            h(0x99),
            &update_to(h(0x66)),
        );
        self.aged_commit(&ix, registry_account)
    }

    /// The account that `ix`, a `Commit`, makes, once it is old enough to
    /// be opened.
    fn aged_commit(&mut self, ix: &Instruction, registry_account: &Account) -> Account {
        let r = self.run_commit(ix, registry_account, self.commit_funded());
        assert_eq!(r.program_result, ProgramResult::Success);
        self.age(MIN_COMMIT_AGE_SLOTS);
        r.get_account(&ix.accounts[2].pubkey).unwrap().clone()
    }

    /// Moves the clock on by `slots`.
    pub fn age(&mut self, slots: u64) {
        let slot = self.mollusk.sysvars().clock.slot;
        self.mollusk.warp_to_slot(slot.saturating_add(slots));
    }

    /// Runs `Update` with `unlock`, on the commitment at index 0.
    pub fn update(
        &self,
        registry_account: &Account,
        commit_account: &Account,
        unlock: Hash,
    ) -> InstructionResult {
        self.update_above(registry_account, &[], commit_account, unlock)
    }

    /// Runs `Update` with `unlock`, on the commitment above the accounts in
    /// `lower`, which are those at the indexes from 0.
    pub fn update_above(
        &self,
        registry_account: &Account,
        lower: &[Account],
        commit_account: &Account,
        unlock: Hash,
    ) -> InstructionResult {
        let index = lower.len() as u8;
        self.mollusk.process_instruction(
            &instruction::update(&self.program_id, &self.wallet, unlock, index),
            &self.reveal_accounts(registry_account, lower, commit_account, unlock),
        )
    }

    /// Runs `Close` to `destination`, which holds 5 lamports, with `unlock`,
    /// on the commitment at index 0.
    pub fn close(
        &self,
        registry_account: &Account,
        commit_account: &Account,
        destination: Address,
        unlock: Hash,
    ) -> InstructionResult {
        self.close_above(registry_account, &[], commit_account, destination, unlock)
    }

    /// Like [`Env::close`], on the commitment above the accounts in `lower`.
    pub fn close_above(
        &self,
        registry_account: &Account,
        lower: &[Account],
        commit_account: &Account,
        destination: Address,
        unlock: Hash,
    ) -> InstructionResult {
        let index = lower.len() as u8;
        let mut accounts = self.reveal_accounts(registry_account, lower, commit_account, unlock);
        if destination != self.wallet {
            accounts.push((destination, system_account(5)));
        }
        self.mollusk.process_instruction(
            &instruction::close(&self.program_id, &self.wallet, &destination, unlock, index),
            &accounts,
        )
    }

    /// The accounts of a reveal with `unlock` of the commitment above those
    /// in `lower`, but for the destination of `Close`.
    fn reveal_accounts(
        &self,
        registry_account: &Account,
        lower: &[Account],
        commit_account: &Account,
        unlock: Hash,
    ) -> Vec<(Address, Account)> {
        let mut accounts = vec![
            (self.wallet, system_account(SOL)),
            (self.registry, registry_account.clone()),
        ];
        for (index, account) in lower.iter().chain([commit_account]).enumerate() {
            accounts.push((self.commit_address_at(unlock, index as u8), account.clone()));
        }
        accounts
    }

    /// Runs `Create` against a registry account in state `registry_account`
    /// and returns the result and the resulting registry account.
    pub fn create(&self, registry_account: Account, root: Hash) -> (ProgramResult, Account) {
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
    pub fn funded(&self) -> Account {
        system_account(self.rent())
    }

    /// A registry account as `Create` leaves it.
    pub fn registered(&self, root: Hash) -> Account {
        let (r, acct) = self.create(self.funded(), root);
        assert_eq!(r, ProgramResult::Success);
        acct
    }

    /// Runs `Update` and `Close` (to a fresh destination) with [`UNLOCK_0`]
    /// against a registry account in state `registry_account`, each with the
    /// commitment it needs, with the registry's account meta changed by
    /// `meta`, and returns both results.
    pub fn update_and_close(
        &mut self,
        registry: Address,
        registry_account: &Account,
        meta: impl Fn(&mut AccountMeta),
    ) -> [ProgramResult; 2] {
        let dest = Address::new_unique();
        let registered = self.registered(h(7));
        let commit = self.commit_address(UNLOCK_0);
        let mut update = self.update_ix(self.wallet, UNLOCK_0);
        let mut close = self.close_ix(self.wallet, dest, UNLOCK_0);
        for ix in [&mut update, &mut close] {
            ix.accounts[1].pubkey = registry;
            meta(&mut ix.accounts[1]);
        }
        let updating = self.committed(&registered, UNLOCK_0, update_to(h(8)));
        let closing = self.committed(&registered, UNLOCK_0, close_to(dest));
        [
            self.mollusk
                .process_instruction(
                    &update,
                    &[
                        (self.wallet, system_account(SOL)),
                        (registry, registry_account.clone()),
                        (commit, updating),
                    ],
                )
                .program_result,
            self.mollusk
                .process_instruction(
                    &close,
                    &[
                        (self.wallet, system_account(SOL)),
                        (registry, registry_account.clone()),
                        (commit, closing),
                        (dest, system_account(5)),
                    ],
                )
                .program_result,
        ]
    }

    /// Runs `instructions` as one transaction.
    pub fn transaction(
        &self,
        instructions: &[Instruction],
        accounts: &[(Address, Account)],
    ) -> TransactionResult {
        self.mollusk
            .process_transaction_instructions(instructions, accounts, None)
    }
}
