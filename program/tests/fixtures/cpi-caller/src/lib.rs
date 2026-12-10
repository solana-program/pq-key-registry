#![cfg_attr(any(target_os = "solana", target_arch = "bpf"), no_std)]

//! Test fixture: a program that forwards an instruction through CPI.
//!
//! Accounts: three accounts for the callee, then the callee program. Invokes
//! the callee with this instruction's data and the three accounts, keeping
//! their signer and writable flags. The registry program tests use it to send
//! `Create` through CPI with the wallet's signature, as any program a wallet
//! signs a transaction for could.

use pinocchio::{
    cpi::invoke,
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    program_entrypoint, AccountView, Address, ProgramResult,
};

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::no_allocator!();
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::nostd_panic_handler!();
program_entrypoint!(process_instruction);

pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    let [a, b, c, callee] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let metas = [&*a, &*b, &*c]
        .map(|acct| InstructionAccount::new(acct.address(), acct.is_writable(), acct.is_signer()));
    invoke(
        &InstructionView {
            program_id: callee.address(),
            data: instruction_data,
            accounts: &metas,
        },
        &[&*a, &*b, &*c],
    )
}
