#![cfg_attr(any(target_os = "solana", target_arch = "bpf"), no_std)]

//! PQ key registry program.
//!
//! Binds a wallet address to a Merkle root committing to post-quantum public
//! keys. See [`docs/PROTOCOL.md`](https://github.com/solana-program/pq-key-registry/blob/main/docs/PROTOCOL.md) for the protocol.
//!
//! The program never sees public keys or Merkle proofs: it only stores the
//! root. Proofs are checked by the patched runtime after Q-day. `Update` and
//! `Close` also need the unlock of the stored update lock, so a forged
//! ed25519 signature alone cannot change or delete a registered root. They
//! carry the unlock and no action: what they do was fixed by an earlier
//! `Commit`, so reading the unlock from a broadcast transaction gains
//! nothing.

use {
    pinocchio::{
        cpi::{Seed, Signer},
        error::ProgramError,
        program_entrypoint,
        sysvars::{clock::Clock, rent::Rent, Sysvar},
        AccountView, Address, ProgramResult,
    },
    pinocchio_system::instructions::CreateAccountAllowPrefund,
    solana_hash::Hash,
    solana_pq_key_registry_interface::{
        commit::{
            binding_of, commit_id_of, Action, COMMIT_SEED, MAX_COMMITS, MIN_COMMIT_AGE_SLOTS,
        },
        error::RegistryError,
        instruction::{CommitData, CreateData, RegistryInstruction, RevealData},
        lock::{lock_of, LockNonce, ZERO_LOCK},
        merkle::ZERO_ROOT,
        state::{Commit, Registry, ACCOUNT_LEN, ACCOUNT_VERSION, COMMIT_LEN, COMMIT_VERSION},
        REGISTRY_SEED,
    },
    wincode::ZeroCopy,
};

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::no_allocator!();
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::nostd_panic_handler!();
program_entrypoint!(process_instruction);

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    // The wallet's signature carries into CPI, so without this any program
    // the wallet signs a transaction for could register its own root and
    // lock for the wallet, or take the commitment accounts of its lock, in
    // an inner instruction that wallet previews may not show.
    if stack_height() != TRANSACTION_LEVEL_STACK_HEIGHT {
        return Err(err(RegistryError::NotTopLevel));
    }
    let (discriminant, rest) = instruction_data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    let instruction_discriminant =
        wincode::deserialize(&[*discriminant]).map_err(|_| ProgramError::InvalidInstructionData)?;
    match instruction_discriminant {
        RegistryInstruction::Create => {
            let CreateData {
                root,
                lock_nonce,
                lock,
            } = CreateData::from_bytes(rest).map_err(|_| ProgramError::InvalidInstructionData)?;
            process_create(program_id, accounts, root, lock_nonce, lock)
        }
        RegistryInstruction::Update => {
            let data =
                RevealData::from_bytes(rest).map_err(|_| ProgramError::InvalidInstructionData)?;
            process_update(program_id, accounts, data)
        }
        RegistryInstruction::Close => {
            let data =
                RevealData::from_bytes(rest).map_err(|_| ProgramError::InvalidInstructionData)?;
            process_close(program_id, accounts, data)
        }
        RegistryInstruction::Commit => {
            let data =
                CommitData::from_bytes(rest).map_err(|_| ProgramError::InvalidInstructionData)?;
            process_commit(program_id, accounts, data)
        }
    }
}

fn err(e: RegistryError) -> ProgramError {
    ProgramError::Custom(e.into())
}

/// The stack height of an instruction of the transaction itself; each CPI
/// adds one.
const TRANSACTION_LEVEL_STACK_HEIGHT: u64 = 1;

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
fn stack_height() -> u64 {
    // SAFETY: The syscall takes no arguments and only returns a value.
    unsafe { pinocchio::syscalls::sol_get_stack_height() }
}

/// Off-chain builds never run an instruction.
#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
fn stack_height() -> u64 {
    0
}

/// Checks that `wallet` signed and that `registry` is an account of this
/// program.
fn check_registry_account(
    program_id: &Address,
    wallet: &AccountView,
    registry: &AccountView,
) -> Result<(), ProgramError> {
    if !wallet.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !registry.owned_by(program_id) {
        return Err(if registry.owned_by(&pinocchio_system::ID) {
            err(RegistryError::Uninitialized)
        } else {
            ProgramError::IllegalOwner
        });
    }
    Ok(())
}

/// Checks that `registry_data`, the data of the account at
/// `registry_address`, is `wallet`'s initialized registry, and returns it.
fn load<'r>(
    registry_address: &Address,
    registry_data: &'r [u8],
    program_id: &Address,
    wallet: &AccountView,
) -> Result<&'r Registry, ProgramError> {
    let reg = Registry::from_bytes(registry_data).map_err(|_| ProgramError::InvalidAccountData)?;
    if reg.account_version != ACCOUNT_VERSION {
        return Err(ProgramError::InvalidAccountData);
    }
    if reg.wallet != wallet.address().to_bytes() {
        return Err(err(RegistryError::WalletMismatch));
    }
    // The program only ever writes accounts at their PDA, so this cannot fail
    // for an account it owns. Checked anyway: it is cheap (one SHA-256).
    let expected = Address::derive_address(
        &[REGISTRY_SEED, wallet.address().as_ref()],
        Some(reg.bump),
        program_id,
    );
    if *registry_address != expected {
        return Err(err(RegistryError::InvalidRegistryAddress));
    }
    Ok(reg)
}

/// Refuses an action that its reveal must not carry out, for a registry
/// under `lock`. `Commit` checks it so that the lock's commitment is not
/// one that can never be opened. The reveal checks it again: `Commit` cannot tell which lock
/// a commitment is for.
fn check_action(
    action: &Action,
    lock: &Hash,
    registry: &Address,
    commit: &Address,
) -> ProgramResult {
    match action {
        Action::Update {
            new_root,
            next_lock,
            ..
        } => {
            if *new_root == ZERO_ROOT {
                return Err(err(RegistryError::ZeroRoot));
            }
            if *next_lock == ZERO_LOCK {
                return Err(err(RegistryError::ZeroLock));
            }
            // The reveal makes the unlock of the current lock public, so
            // that lock no longer protects anything.
            if next_lock == lock {
                return Err(err(RegistryError::LockReused));
            }
        }
        // Both accounts are deleted by `Close`.
        Action::Close { destination } => {
            if *destination == registry.to_bytes() || *destination == commit.to_bytes() {
                return Err(err(RegistryError::InvalidDestination));
            }
        }
    }
    Ok(())
}

/// Allocates `account`, a PDA of `seeds`, with `len` bytes and assigns it to
/// the program, with one System Program `CreateAccountAllowPrefund` CPI,
/// which needs the runtime feature `create_account_allow_prefund`.
///
/// Moves no lamports: the client funds the account with a System Program
/// transfer earlier in the transaction (any account can pay). Lamports
/// already at the PDA count, so pre-funding cannot block the instruction.
fn allocate(
    program_id: &Address,
    account: &AccountView,
    seeds: &[Seed],
    len: usize,
) -> ProgramResult {
    if account.lamports() < Rent::get()?.try_minimum_balance(len)? {
        return Err(ProgramError::AccountNotRentExempt);
    }
    CreateAccountAllowPrefund {
        to: account,
        space: len as u64,
        owner: program_id,
        funding: None,
    }
    .invoke_signed(&[Signer::from(seeds)])
}

/// Deletes `from` and sends its lamports to `to`.
fn close_into(from: &mut AccountView, to: &mut AccountView) -> ProgramResult {
    let total = to
        .lamports()
        .checked_add(from.lamports())
        .ok_or(ProgramError::ArithmeticOverflow)?;
    to.set_lamports(total);
    // Zeroes the account's lamports, owner (back to the system program) and
    // data length; the runtime zeroes the data.
    from.close()
}

/// Accounts: `[s] wallet`, `[w] registry`, `[] system_program`.
fn process_create(
    program_id: &Address,
    accounts: &mut [AccountView],
    root: &Hash,
    lock_nonce: &LockNonce,
    lock: &Hash,
) -> ProgramResult {
    let [wallet, registry, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !wallet.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !registry.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    if *root == ZERO_ROOT {
        return Err(err(RegistryError::ZeroRoot));
    }
    if *lock == ZERO_LOCK {
        return Err(err(RegistryError::ZeroLock));
    }
    // The runtime lets a program invoke only programs passed to it, and the
    // allocation below is a System Program CPI.
    if system_program.address() != &pinocchio_system::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (expected, bump) =
        Address::derive_program_address(&[REGISTRY_SEED, wallet.address().as_ref()], program_id)
            .ok_or(ProgramError::InvalidSeeds)?;
    if *registry.address() != expected {
        return Err(err(RegistryError::InvalidRegistryAddress));
    }
    // Only an empty, system-owned account can be created. Anything else at
    // the PDA (in practice, an existing registration) is refused.
    if !registry.owned_by(&pinocchio_system::ID) || !registry.is_data_empty() {
        return Err(err(RegistryError::AlreadyInitialized));
    }

    let seeds = [
        Seed::from(REGISTRY_SEED),
        Seed::from(wallet.address().as_ref()),
        Seed::from(core::slice::from_ref(&bump)),
    ];
    allocate(program_id, registry, &seeds, ACCOUNT_LEN)?;

    let mut registry_data = registry.try_borrow_mut()?;
    let reg = Registry::from_bytes_mut(&mut registry_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    reg.account_version = ACCOUNT_VERSION;
    reg.bump = bump;
    reg.wallet = wallet.address().to_bytes();
    reg.root = *root;
    reg.lock_nonce = *lock_nonce;
    reg.lock = *lock;
    Ok(())
}

/// Accounts: `[s] wallet`, `[] registry`, `[w] commit`, `[] system_program`.
///
/// The commitment account is funded and allocated like the registry in
/// `Create`. Nothing ties `commit_id` to the registry's lock: only the
/// unlock does, in the reveal. A commitment made without the unlock is
/// never opened.
fn process_commit(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &CommitData,
) -> ProgramResult {
    let [wallet, registry, commit, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !commit.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    let action = Action::unpack(&data.action).ok_or(ProgramError::InvalidInstructionData)?;
    check_registry_account(program_id, wallet, registry)?;
    {
        let registry_data = registry.try_borrow()?;
        let reg = load(registry.address(), &registry_data, program_id, wallet)?;
        check_action(&action, &reg.lock, registry.address(), commit.address())?;
    }
    if system_program.address() != &pinocchio_system::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (expected, bump) = Address::derive_program_address(
        &[
            COMMIT_SEED,
            wallet.address().as_ref(),
            data.commit_id.as_ref(),
        ],
        program_id,
    )
    .ok_or(ProgramError::InvalidSeeds)?;
    if *commit.address() != expected {
        return Err(err(RegistryError::InvalidCommitAddress));
    }
    // A commitment is never replaced: whoever reads the unlock from a reveal
    // finds every address up to the revealed one taken.
    if !commit.owned_by(&pinocchio_system::ID) || !commit.is_data_empty() {
        return Err(err(RegistryError::CommitAlreadyExists));
    }

    let seeds = [
        Seed::from(COMMIT_SEED),
        Seed::from(wallet.address().as_ref()),
        Seed::from(data.commit_id.as_ref()),
        Seed::from(core::slice::from_ref(&bump)),
    ];
    allocate(program_id, commit, &seeds, COMMIT_LEN)?;

    let slot = Clock::get()?.slot;
    let mut commit_data = commit.try_borrow_mut()?;
    let c =
        Commit::from_bytes_mut(&mut commit_data).map_err(|_| ProgramError::InvalidAccountData)?;
    c.account_version = COMMIT_VERSION;
    c.bump = bump;
    c.slot = slot.to_le_bytes();
    c.binding = data.binding;
    c.action = data.action;
    Ok(())
}

/// A commitment account, as [`load_commit`] reads it.
struct Loaded {
    action: Action,
    /// The slot of the `Commit` that made it.
    slot: u64,
    /// Whether it was made with the unlock.
    bound: bool,
}

/// Reads `commit`, checked to be `wallet`'s commitment account at `index`
/// for `unlock`. `None` if nothing was committed there.
fn load_commit(
    program_id: &Address,
    wallet: &AccountView,
    commit: &AccountView,
    unlock: &Hash,
    index: u8,
) -> Result<Option<Loaded>, ProgramError> {
    if !commit.owned_by(program_id) {
        return if commit.owned_by(&pinocchio_system::ID) {
            Ok(None)
        } else {
            Err(ProgramError::IllegalOwner)
        };
    }
    let commit_data = commit.try_borrow()?;
    let c = Commit::from_bytes(&commit_data).map_err(|_| ProgramError::InvalidAccountData)?;
    if c.account_version != COMMIT_VERSION {
        return Err(ProgramError::InvalidAccountData);
    }
    let action = c.action().ok_or(ProgramError::InvalidAccountData)?;
    let expected = Address::derive_address(
        &[
            COMMIT_SEED,
            wallet.address().as_ref(),
            commit_id_of(unlock.as_bytes(), index).as_ref(),
        ],
        Some(c.bump),
        program_id,
    );
    if *commit.address() != expected {
        return Err(err(RegistryError::InvalidCommitAddress));
    }
    Ok(Some(Loaded {
        // Anyone who can sign as the wallet can put a commitment at this
        // address once `Commit` is broadcast, but only the holder of the
        // unlock can bind one.
        bound: binding_of(unlock.as_bytes(), &action) == c.binding,
        slot: c.slot(),
        action,
    }))
}

/// What `Update` and `Close` share: checks that `wallet` signed, that the
/// unlock opens the lock of its `registry`, and that `commit` is the lock's
/// commitment, old enough to be opened. Returns the committed action.
///
/// The lock's commitment is the one at the lowest index that was made with
/// the unlock, so `lower` must be the accounts at every index below the
/// revealed one, in order, and each must hold a commitment that was not
/// made with the unlock. An empty one is refused too: whoever reads the
/// unlock from a reveal could otherwise commit at an index the wallet never
/// used and open that instead.
fn reveal(
    program_id: &Address,
    wallet: &AccountView,
    registry: &AccountView,
    commit: &AccountView,
    lower: &[AccountView],
    data: &RevealData,
) -> Result<Action, ProgramError> {
    let RevealData { unlock, index } = data;
    if *index >= MAX_COMMITS {
        return Err(ProgramError::InvalidInstructionData);
    }
    let lower = lower
        .get(..usize::from(*index))
        .ok_or(ProgramError::NotEnoughAccountKeys)?;
    if !registry.is_writable() || !commit.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    check_registry_account(program_id, wallet, registry)?;
    let registry_data = registry.try_borrow()?;
    let reg = load(registry.address(), &registry_data, program_id, wallet)?;
    if lock_of(unlock.as_bytes()) != reg.lock {
        return Err(err(RegistryError::WrongUnlock));
    }
    for (i, account) in (0..*index).zip(lower) {
        match load_commit(program_id, wallet, account, unlock, i)? {
            Some(Loaded { bound: false, .. }) => {}
            _ => return Err(err(RegistryError::LowerCommitUsable)),
        }
    }
    let Loaded {
        action,
        slot,
        bound,
    } = load_commit(program_id, wallet, commit, unlock, *index)?
        .ok_or(err(RegistryError::NoCommit))?;
    if !bound {
        return Err(err(RegistryError::WrongCommit));
    }
    if Clock::get()?.slot.saturating_sub(slot) < MIN_COMMIT_AGE_SLOTS {
        return Err(err(RegistryError::CommitTooRecent));
    }
    check_action(&action, &reg.lock, registry.address(), commit.address())?;
    Ok(action)
}

/// Accounts: `[s, w] wallet`, `[w] registry`, `[w] commit`, then the `[]`
/// commitment accounts below the revealed index.
fn process_update(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &RevealData,
) -> ProgramResult {
    let [wallet, registry, commit, lower @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let Action::Update {
        new_root,
        next_lock_nonce,
        next_lock,
    } = reveal(program_id, wallet, registry, commit, lower, data)?
    else {
        return Err(err(RegistryError::WrongCommit));
    };
    if !wallet.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    {
        let mut registry_data = registry.try_borrow_mut()?;
        let reg = Registry::from_bytes_mut(&mut registry_data)
            .map_err(|_| ProgramError::InvalidAccountData)?;
        reg.root = new_root;
        reg.lock_nonce = next_lock_nonce;
        reg.lock = next_lock;
    }
    // The deposit of the commitment goes to the wallet, whoever paid it:
    // a recipient named here could be replaced by whoever reads the unlock.
    // The accounts in `lower` keep theirs: refunding them to a wallet that
    // their maker can sign for would make blocking an index free.
    close_into(commit, wallet)
}

/// Accounts: `[s] wallet`, `[w] registry`, `[w] commit`, `[w] destination`,
/// then the `[]` commitment accounts below the revealed index.
fn process_close(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &RevealData,
) -> ProgramResult {
    let [wallet, registry, commit, destination, lower @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let action = reveal(program_id, wallet, registry, commit, lower, data)?;
    if action
        != (Action::Close {
            destination: destination.address().to_bytes(),
        })
    {
        return Err(err(RegistryError::WrongCommit));
    }
    if !destination.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    close_into(registry, destination)?;
    close_into(commit, destination)
}
