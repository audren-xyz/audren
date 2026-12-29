//! Mock external sBPFv3 caller verifying `audren-cpi` (`cpi_deposit_sol`, `cpi_deposit_token` and their `_attested` forms) end-to-end.

#![no_std]

use audren_cpi::audren_core::{SELF_BACKUP_LEN, VIEW_TAG_LEN};
use audren_cpi::cpi::{cpi_deposit_sol, cpi_deposit_sol_attested, cpi_deposit_token, cpi_deposit_token_attested};
use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};

pinocchio::program_entrypoint!(process);
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

/// Forwards an Audren `0x03 DepositMasp` CPI. Accounts: `[audren_program, deposit accounts.., (memo_page), (attester)]`.
/// Data: `[mode(1: bit 0 = SPL/T22 instead of SOL, bit 1 = attested) | gross_amount(8) | owner_pk(32) | rho(32) |
/// optional (vt(3) + sb55(55))]`. Like a careless integrator, it forwards whatever program address it is given.
pub fn process(_program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 73 && data.len() != 73 + VIEW_TAG_LEN + SELF_BACKUP_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (token, attested) = match data[0] {
        mode @ 0..=3 => (mode & 1 != 0, mode & 2 != 0),
        _ => return Err(ProgramError::InvalidInstructionData),
    };
    let amount = u64::from_le_bytes(data[1..9].try_into().unwrap());
    let owner_pk: &[u8; 32] = data[9..41].try_into().unwrap();
    let rho: &[u8; 32] = data[41..73].try_into().unwrap();
    let sb = if data.len() > 73 {
        let vt: &[u8; VIEW_TAG_LEN] = data[73..76].try_into().unwrap();
        let b: &[u8; SELF_BACKUP_LEN] = data[76..76 + SELF_BACKUP_LEN].try_into().unwrap();
        Some((vt, b))
    } else {
        None
    };

    let base = if token { 13 } else { 9 };
    if accounts.len() < base + usize::from(sb.is_some()) + usize::from(attested) {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let a = &*accounts;
    let program = a[0].address();
    let mp = sb.map(|_| &a[base]);
    let attester = attested.then(|| &a[base + usize::from(sb.is_some())]);
    match (token, attester) {
        (false, None) => cpi_deposit_sol(
            program, &a[1], &a[2], &a[3], &a[4], &a[5], &a[6], &a[7], &a[8], mp, amount, owner_pk, rho, sb, &[],
        ),
        (false, Some(att)) => cpi_deposit_sol_attested(
            program, &a[1], &a[2], &a[3], &a[4], &a[5], &a[6], &a[7], &a[8], mp, att, amount, owner_pk, rho, sb, &[],
        ),
        (true, None) => cpi_deposit_token(
            program, &a[1], &a[2], &a[3], &a[4], &a[5], &a[6], &a[7], &a[8], &a[9], &a[10], &a[11], &a[12], mp, amount,
            owner_pk, rho, sb, &[],
        ),
        (true, Some(att)) => cpi_deposit_token_attested(
            program, &a[1], &a[2], &a[3], &a[4], &a[5], &a[6], &a[7], &a[8], &a[9], &a[10], &a[11], &a[12], mp, att, amount,
            owner_pk, rho, sb, &[],
        ),
    }
}
