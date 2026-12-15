//! Mock external sBPFv3 caller verifying `audren-cpi` (`cpi_deposit_simple` + `SEPARATE_RENT_PAYER`) end-to-end.

#![no_std]

use audren_cpi::audren_core::COMPACT_DEP_MEMO_LEN;
use audren_cpi::cpi::cpi_deposit_simple;
use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};

pinocchio::program_entrypoint!(process);
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

/// Forwards an Audren `0x02 Deposit` CPI (`accounts[0] = audren_program`, `accounts[1..] = deposit accounts`).
/// Data: `[flags(1) | st(32) | bl4(16) | gross_amount(8) | memo21(21)]` (`78 B`).
pub fn process(_program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 9 || data.len() != 78 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let flags = data[0];
    let st: &[u8; 32] = data[1..33].try_into().unwrap();
    let bl4: &[u8; 16] = data[33..49].try_into().unwrap();
    let amount = u64::from_le_bytes(data[49..57].try_into().unwrap());
    let memo21: &[u8; COMPACT_DEP_MEMO_LEN] = data[57..78].try_into().unwrap();
    let rp = if accounts.len() >= 10 { Some(&accounts[9]) } else { None };
    cpi_deposit_simple(
        accounts[0].address(),
        &accounts[1],
        &accounts[2],
        &accounts[3],
        &accounts[4],
        &accounts[5],
        &accounts[6],
        &accounts[7],
        &accounts[8],
        rp,
        flags,
        st,
        bl4,
        amount,
        memo21,
        &[],
    )
}
