#![cfg_attr(any(target_os = "solana", target_arch = "bpf"), no_std)]

//! PQ key registry program.
//!
//! Binds a wallet address to a Merkle root committing to post-quantum public
//! keys. See `docs/PROTOCOL.md` in the repository for the protocol.
//!
//! The program never sees public keys or Merkle proofs: it only stores the
//! root. Proofs are checked by the patched runtime after Q-day.

use {
    pinocchio::{
        cpi::{Seed, Signer},
        error::ProgramError,
        program_entrypoint,
        sysvars::{rent::Rent, Sysvar},
        AccountView, Address, ProgramResult,
    },
    pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer},
    pq_key_registry_interface::{
        error::RegistryError,
        instruction::RegistryInstruction,
        merkle::{Hash32, ZERO_ROOT},
        state::{Registry, ACCOUNT_LEN, ACCOUNT_VERSION},
        REGISTRY_SEED,
    },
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
    let ix = RegistryInstruction::unpack(instruction_data)
        .ok_or(ProgramError::InvalidInstructionData)?;
    match ix {
        RegistryInstruction::Create { root } => process_create(program_id, accounts, &root),
        RegistryInstruction::Update { new_root } => process_update(program_id, accounts, &new_root),
        RegistryInstruction::Close => process_close(program_id, accounts),
    }
}

fn err(e: RegistryError) -> ProgramError {
    ProgramError::Custom(e.into())
}

/// Checks that `registry` is `wallet`'s initialized registry and that
/// `wallet` signed, and returns its contents.
fn load(
    program_id: &Address,
    wallet: &AccountView,
    registry: &AccountView,
) -> Result<Registry, ProgramError> {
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
    let reg = Registry::unpack(&registry.try_borrow()?).ok_or(ProgramError::InvalidAccountData)?;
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
    if *registry.address() != expected {
        return Err(err(RegistryError::InvalidRegistryAddress));
    }
    Ok(reg)
}

/// Accounts: `[s] wallet`, `[sw] payer`, `[w] registry`, `[] system_program`.
fn process_create(
    program_id: &Address,
    accounts: &mut [AccountView],
    root: &Hash32,
) -> ProgramResult {
    let [wallet, payer, registry, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !wallet.is_signer() || !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if *root == ZERO_ROOT {
        return Err(err(RegistryError::ZeroRoot));
    }
    if system_program.address() != &pinocchio_system::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (expected, bump) =
        Address::find_program_address(&[REGISTRY_SEED, wallet.address().as_ref()], program_id);
    if *registry.address() != expected {
        return Err(err(RegistryError::InvalidRegistryAddress));
    }
    // Only an empty, system-owned account can be created. Anything else at
    // the PDA (in practice, an existing registration) is refused.
    if !registry.owned_by(&pinocchio_system::ID) || !registry.is_data_empty() {
        return Err(err(RegistryError::AlreadyInitialized));
    }

    let bump_seed = [bump];
    let seeds = [
        Seed::from(REGISTRY_SEED),
        Seed::from(wallet.address().as_ref()),
        Seed::from(&bump_seed),
    ];
    let signer = Signer::from(&seeds);
    let space = ACCOUNT_LEN as u64;
    let rent = Rent::get()?.try_minimum_balance(ACCOUNT_LEN)?;

    if registry.lamports() == 0 {
        CreateAccount {
            from: payer,
            to: registry,
            lamports: rent,
            space,
            owner: program_id,
        }
        .invoke_signed(&[signer])?;
    } else {
        // Anyone can send lamports to the PDA before it exists, and
        // `create_account` refuses an account that holds lamports. Top it up
        // to the rent-exempt minimum and allocate and assign it instead, so
        // pre-funding cannot block registration.
        let shortfall = rent.saturating_sub(registry.lamports());
        if shortfall > 0 {
            Transfer {
                from: payer,
                to: registry,
                lamports: shortfall,
            }
            .invoke()?;
        }
        Allocate {
            account: registry,
            space,
        }
        .invoke_signed(core::slice::from_ref(&signer))?;
        Assign {
            account: registry,
            owner: program_id,
        }
        .invoke_signed(&[signer])?;
    }

    Registry {
        account_version: ACCOUNT_VERSION,
        bump,
        wallet: wallet.address().to_bytes(),
        root: *root,
    }
    .pack(&mut registry.try_borrow_mut()?)
    .ok_or(ProgramError::InvalidAccountData)
}

/// Accounts: `[s] wallet`, `[w] registry`.
fn process_update(
    program_id: &Address,
    accounts: &mut [AccountView],
    new_root: &Hash32,
) -> ProgramResult {
    let [wallet, registry, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let mut reg = load(program_id, wallet, registry)?;
    if *new_root == ZERO_ROOT {
        return Err(err(RegistryError::ZeroRoot));
    }
    reg.root = *new_root;
    reg.pack(&mut registry.try_borrow_mut()?)
        .ok_or(ProgramError::InvalidAccountData)
}

/// Accounts: `[s] wallet`, `[w] registry`, `[w] destination`.
fn process_close(program_id: &Address, accounts: &mut [AccountView]) -> ProgramResult {
    let [wallet, registry, destination, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    load(program_id, wallet, registry)?;
    if destination.address() == registry.address() {
        return Err(err(RegistryError::InvalidDestination));
    }
    let lamports = registry.lamports();
    let total = destination
        .lamports()
        .checked_add(lamports)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    destination.set_lamports(total);
    registry.set_lamports(0);
    // Zeroes the owner (back to the system program), lamports and data
    // length; the runtime zeroes the data.
    registry.close()
}
