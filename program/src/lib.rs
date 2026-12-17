#![cfg_attr(any(target_os = "solana", target_arch = "bpf"), no_std)]

//! PQ key registry program.
//!
//! Binds a wallet address to a Merkle root committing to post-quantum public
//! keys. See [`docs/PROTOCOL.md`](https://github.com/solana-program/pq-key-registry/blob/main/docs/PROTOCOL.md) for the protocol.
//!
//! The program never sees public keys or Merkle proofs: it only stores the
//! root. Proofs are checked by the patched runtime after Q-day. `Update` and
//! `Close` also need the unlock of the stored update lock, so a forged
//! ed25519 signature alone cannot change or delete a registered root.

use {
    pinocchio::{
        cpi::{Seed, Signer},
        error::ProgramError,
        program_entrypoint,
        sysvars::{rent::Rent, Sysvar},
        AccountView, Address, ProgramResult,
    },
    pinocchio_system::instructions::CreateAccountAllowPrefund,
    solana_hash::Hash,
    solana_pq_key_registry_interface::{
        error::RegistryError,
        instruction::{CloseData, CreateData, RegistryInstruction, UpdateData},
        lock::{lock_of, LockNonce, ZERO_LOCK},
        merkle::ZERO_ROOT,
        state::{Registry, ACCOUNT_LEN, ACCOUNT_VERSION},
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
    // lock for the wallet, in an inner instruction that wallet previews may
    // not show, or use an unlock leaked by an expired or dropped transaction
    // to replace the root or close the registry.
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
            let UpdateData {
                new_root,
                unlock,
                next_lock_nonce,
                next_lock,
            } = UpdateData::from_bytes(rest).map_err(|_| ProgramError::InvalidInstructionData)?;
            process_update(
                program_id,
                accounts,
                new_root,
                unlock,
                next_lock_nonce,
                next_lock,
            )
        }
        RegistryInstruction::Close => {
            let CloseData { unlock } =
                CloseData::from_bytes(rest).map_err(|_| ProgramError::InvalidInstructionData)?;
            process_close(program_id, accounts, unlock)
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

fn check_registry_account(
    program_id: &Address,
    wallet: &AccountView,
    registry: &AccountView,
) -> Result<(), ProgramError> {
    if !wallet.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !registry.is_writable() {
        return Err(ProgramError::InvalidArgument);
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

/// Checks that `registry` is `wallet`'s initialized registry, that `wallet`
/// signed and that `unlock` opens the registry's lock, and returns its
/// contents.
fn load<'r>(
    registry_address: &Address,
    registry_data: &'r mut [u8],
    program_id: &Address,
    wallet: &AccountView,
    unlock: &Hash,
) -> Result<&'r mut Registry, ProgramError> {
    let reg =
        Registry::from_bytes_mut(registry_data).map_err(|_| ProgramError::InvalidAccountData)?;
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
    if lock_of(unlock.as_bytes()) != reg.lock {
        return Err(err(RegistryError::WrongUnlock));
    }
    Ok(reg)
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

/// Accounts: `[s] wallet`, `[w] registry`.
fn process_update(
    program_id: &Address,
    accounts: &mut [AccountView],
    new_root: &Hash,
    unlock: &Hash,
    next_lock_nonce: &LockNonce,
    next_lock: &Hash,
) -> ProgramResult {
    let [wallet, registry, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_registry_account(program_id, wallet, registry)?;
    let registry_address = *registry.address();
    let mut registry_data = registry.try_borrow_mut()?;
    let reg = load(
        &registry_address,
        &mut registry_data,
        program_id,
        wallet,
        unlock,
    )?;
    if *new_root == ZERO_ROOT {
        return Err(err(RegistryError::ZeroRoot));
    }
    if *next_lock == ZERO_LOCK {
        return Err(err(RegistryError::ZeroLock));
    }
    // This transaction makes `unlock` public, so its lock no longer protects
    // anything.
    if *next_lock == reg.lock {
        return Err(err(RegistryError::LockReused));
    }
    reg.root = *new_root;
    reg.lock_nonce = *next_lock_nonce;
    reg.lock = *next_lock;
    Ok(())
}

/// Accounts: `[s] wallet`, `[w] registry`, `[w] destination`.
fn process_close(
    program_id: &Address,
    accounts: &mut [AccountView],
    unlock: &Hash,
) -> ProgramResult {
    let [wallet, registry, destination, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_registry_account(program_id, wallet, registry)?;
    {
        let registry_address = *registry.address();
        let mut registry_data = registry.try_borrow_mut()?;
        load(
            &registry_address,
            &mut registry_data,
            program_id,
            wallet,
            unlock,
        )?;
    }
    if !destination.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    if destination.address() == registry.address() {
        return Err(err(RegistryError::InvalidDestination));
    }
    close_into(registry, destination)
}
