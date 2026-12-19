//! Mock external sBPFv3 caller verifying `audren-cpi` (`cpi_deposit_sol` & `cpi_deposit_token`) end-to-end.

#![no_std]

use audren_cpi::audren_core::{SELF_BACKUP_LEN, VIEW_TAG_LEN};
use audren_cpi::cpi::{cpi_deposit_sol, cpi_deposit_token};
use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};

pinocchio::program_entrypoint!(process);
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

/// Forwards an Audren `0x03 DepositMasp` CPI (`accounts[0] = audren_program`, `accounts[1..] = deposit accounts`).
/// Data: `[mode(1: 0=SOL, 1=SPL/T22) | gross_amount(8) | owner_pk(32) | rho(32) | optional (vt(3) + sb55(55))]`.
pub fn process(_program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 73 && data.len() != 73 + VIEW_TAG_LEN + SELF_BACKUP_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mode = data[0];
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

    if mode == 0 {
        if accounts.len() < 9 + usize::from(sb.is_some()) {
            return Err(ProgramError::NotEnoughAccountKeys);
        }
        let mp = if sb.is_some() { Some(&accounts[9]) } else { None };
        cpi_deposit_sol(
            accounts[0].address(),
            &accounts[1],
            &accounts[2],
            &accounts[3],
            &accounts[4],
            &accounts[5],
            &accounts[6],
            &accounts[7],
            &accounts[8],
            mp,
            amount,
            owner_pk,
            rho,
            sb,
            &[],
        )
    } else if mode == 1 {
        if accounts.len() < 13 + usize::from(sb.is_some()) {
            return Err(ProgramError::NotEnoughAccountKeys);
        }
        let mp = if sb.is_some() { Some(&accounts[13]) } else { None };
        cpi_deposit_token(
            accounts[0].address(),
            &accounts[1],
            &accounts[2],
            &accounts[3],
            &accounts[4],
            &accounts[5],
            &accounts[6],
            &accounts[7],
            &accounts[8],
            &accounts[9],
            &accounts[10],
            &accounts[11],
            &accounts[12],
            mp,
            amount,
            owner_pk,
            rho,
            sb,
            &[],
        )
    } else {
        Err(ProgramError::InvalidInstructionData)
    }
}
