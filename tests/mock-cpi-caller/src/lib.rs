//! Minimal Pinocchio sBPFv3 external smart contract verifying real CPI composability via
//! `audren-cpi`:
//! - Tag 0: 0-lamport read-only PDA signer executing `audren_cpi::pinocchio_cpi::deposit`
//!   with `DEPOSIT_FLAG_SEPARATE_RENT_PAYER`, optional `DEPOSIT_FLAG_DYNAMIC_MEMO`,
//!   and optional `TransferHook` trailing accounts.
//! - Tag 1: CPI into `audren_cpi::pinocchio_cpi::transact` (public withdraw into any recipient).
//! - Tag 2: CPI into `audren_cpi::pinocchio_cpi::archive_root` followed immediately by on-chain
//!   `audren_cpi::pinocchio_cpi::verify_root_checkpoint` assertion.

#![no_std]
#![allow(unexpected_cfgs)]

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
extern crate std;

use audren_cpi::{
    audren_core::{
        instruction::{
            ASSET_MODE_PUBLIC, DEPOSIT_FLAG_DYNAMIC_MEMO, DEPOSIT_FLAG_SEPARATE_RENT_PAYER,
            GROTH16_PROOF_LEN, WITHDRAW_FLAG_UNWRAP_WSOL,
        },
        layout::{read_u32, read_u64, MEMO_ENTRY_WIRE_LEN},
    },
    pinocchio_cpi::{
        archive_root, deposit, transact, verify_root_checkpoint, ArchiveRootAccounts,
        DepositAccounts, DepositParams, TransactAccounts, TransactPublicOutflowAccounts,
    },
    wire::{TransactWireParams, TRANSACT_FIXED_WIRE_LEN},
};
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    AccountView, Address, ProgramResult,
};

pinocchio::program_entrypoint_with_r2!(process);
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

pub const VAULT_PDA_SEED: &[u8] = b"mock_cpi_vault";

pub const MOCK_CPI_TAG_PDA_DEPOSIT: u8 = 0;
pub const MOCK_CPI_TAG_TRANSACT_PUBLIC: u8 = 1;
pub const MOCK_CPI_TAG_ARCHIVE_AND_VERIFY: u8 = 2;

pub fn process(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    match data[0] {
        MOCK_CPI_TAG_PDA_DEPOSIT => ix_pda_deposit(program_id, accounts, &data[1..]),
        MOCK_CPI_TAG_TRANSACT_PUBLIC => ix_transact_public(accounts, &data[1..]),
        MOCK_CPI_TAG_ARCHIVE_AND_VERIFY => ix_archive_and_verify(accounts, &data[1..]),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// Accounts:
///   0: `audren_program` (r)
///   1: `pda_depositor` (r — 0-lamport read-only PDA derived from `[VAULT_PDA_SEED, &[vault_id]]`)
///   2: `pool` (r)
///   3: `roots` (w)
///   4: `vault_auth` (r)
///   5: `mint` (r)
///   6: `source_ata` (w)
///   7: `vault_ata` (w)
///   8: `token_prog` (r)
///   9: `lane` (w)
///  10: `lane_rent_vault` (w)
///  11: `subtree` (w)
///  12: `subroot` (w)
///  13: `memo` (w)
///  14: `sys_prog` (r)
///  15: `rent_payer` (w, s)
///  16..: optional `[next_subtree (w)]`, `[next_memo (w)]`, `[...hook_accounts]`
///
/// Data (`185 B` after tag):
///   `vault_id(1) || pool_id(4) || lane_id(1) || flags(1) || amount(8) || stealth_owner(32) || blinding(32) || memo_106(106)`
#[inline(never)]
fn ix_pda_deposit(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    const BODY_LEN: usize = 1 + 4 + 1 + 1 + 8 + 32 + 32 + MEMO_ENTRY_WIRE_LEN;
    if data.len() != BODY_LEN || accounts.len() < 16 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let vault_id = data[0];
    let pool_id = read_u32(data, 1);
    let lane_id = data[5];
    let flags = data[6];
    let amount = read_u64(data, 7);
    let stealth_owner: &[u8; 32] = data[15..47].try_into().unwrap();
    let blinding: &[u8; 32] = data[47..79].try_into().unwrap();
    let memo_106: &[u8; MEMO_ENTRY_WIRE_LEN] = data[79..BODY_LEN].try_into().unwrap();

    if (flags & DEPOSIT_FLAG_SEPARATE_RENT_PAYER) == 0 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let has_next_sub = (flags & 1) != 0;
    let has_next_memo = (flags & 2) != 0;
    let dynamic_memo = (flags & DEPOSIT_FLAG_DYNAMIC_MEMO) != 0;

    let (expected_pda, bump) =
        Address::find_program_address(&[VAULT_PDA_SEED, &[vault_id]], program_id);
    if accounts[1].address() != &expected_pda {
        return Err(ProgramError::InvalidSeeds);
    }
    // Assert 0-lamport read-only PDA property explicitly!
    if accounts[1].lamports() != 0 || accounts[1].is_writable() {
        return Err(ProgramError::InvalidAccountData);
    }

    let mut cursor = 16usize;
    let next_subtree = if has_next_sub {
        if cursor >= accounts.len() {
            return Err(ProgramError::NotEnoughAccountKeys);
        }
        let a = &accounts[cursor];
        cursor += 1;
        Some(a)
    } else {
        None
    };
    let next_memo = if has_next_memo {
        if cursor >= accounts.len() {
            return Err(ProgramError::NotEnoughAccountKeys);
        }
        let a = &accounts[cursor];
        cursor += 1;
        Some(a)
    } else {
        None
    };
    let hook_accounts = &accounts[cursor..];

    let vault_id_arr = [vault_id];
    let bump_arr = [bump];
    let pda_seeds = [
        Seed::from(VAULT_PDA_SEED),
        Seed::from(&vault_id_arr),
        Seed::from(&bump_arr),
    ];
    let signer = Signer::from(&pda_seeds);

    let dep_accounts = DepositAccounts {
        depositor: &accounts[1],
        pool: &accounts[2],
        roots: &accounts[3],
        vault_auth: &accounts[4],
        mint: &accounts[5],
        source_account: &accounts[6],
        vault_ata: &accounts[7],
        token_program: &accounts[8],
        lane: &accounts[9],
        lane_rent_vault: &accounts[10],
        subtree: &accounts[11],
        subroot: &accounts[12],
        memo: &accounts[13],
        system_program: &accounts[14],
        next_subtree,
        next_memo,
        rent_payer: Some(&accounts[15]),
        hook_accounts,
    };
    let dep_params = DepositParams {
        pool_id,
        lane_id,
        amount,
        stealth_owner,
        blinding,
        memo_or_dynamic_input_106: memo_106,
        native_sol: false,
        fee_from_amount: false,
        dynamic_memo,
    };
    deposit(accounts[0].address(), &dep_accounts, &dep_params, &[signer])
}

/// Forward a full public `Transact` (`Tag 5`) payload via `audren_cpi::pinocchio_cpi::transact`.
/// Accounts: `0: audren_program (r)`, `1..: exact Transact account order`.
/// Data: exact `Transact` body after tag byte (`>= 379 B`).
#[inline(never)]
fn ix_transact_public(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    const BODY_FIXED: usize = TRANSACT_FIXED_WIRE_LEN - 1;
    if data.len() < BODY_FIXED || accounts.len() < 13 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let pool_id = read_u32(data, 0);
    let vk_id = data[4];
    let out_lane_id = data[5];
    let output_mask = data[6];
    let asset_mode = data[7];
    let rollover_flags = data[8];
    let root_ring_kind = data[9];
    let root_ring_idx = data[10];
    let proof_192: &[u8; GROTH16_PROOF_LEN] = data[11..11 + GROTH16_PROOF_LEN].try_into().unwrap();
    let nf0: &[u8; 32] = data[203..235].try_into().unwrap();
    let nf1: &[u8; 32] = data[235..267].try_into().unwrap();
    let cm0: &[u8; 32] = data[267..299].try_into().unwrap();
    let cm1: &[u8; 32] = data[299..331].try_into().unwrap();
    let cm2: &[u8; 32] = data[331..363].try_into().unwrap();
    let public_amount_out = read_u64(data, 363);
    let relayer_fee_amount = read_u64(data, 371);

    let num_outputs = (output_mask & 1).count_ones() as usize
        + ((output_mask >> 1) & 1).count_ones() as usize
        + ((output_mask >> 2) & 1).count_ones() as usize;
    if num_outputs > 3 || data.len() != BODY_FIXED + num_outputs * MEMO_ENTRY_WIRE_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut memos_arr = [[0u8; MEMO_ENTRY_WIRE_LEN]; 3];
    for (i, slot) in memos_arr.iter_mut().enumerate().take(num_outputs) {
        let off = BODY_FIXED + i * MEMO_ENTRY_WIRE_LEN;
        slot.copy_from_slice(&data[off..off + MEMO_ENTRY_WIRE_LEN]);
    }

    let unwrap_wsol = (rollover_flags & WITHDRAW_FLAG_UNWRAP_WSOL) != 0;
    let mut cursor = 13usize;
    let public_outflow = if asset_mode == ASSET_MODE_PUBLIC {
        let need = if unwrap_wsol { 8 } else { 7 };
        if accounts.len() < cursor + need {
            return Err(ProgramError::NotEnoughAccountKeys);
        }
        let po = TransactPublicOutflowAccounts {
            vault_auth: &accounts[cursor],
            mint: &accounts[cursor + 1],
            vault_ata: &accounts[cursor + 2],
            token_program: &accounts[cursor + 3],
            recipient: &accounts[cursor + 4],
            relayer_fee_account: &accounts[cursor + 5],
            vault_guard: &accounts[cursor + 6],
            unwrap_pda: if unwrap_wsol {
                Some(&accounts[cursor + 7])
            } else {
                None
            },
        };
        cursor += need;
        Some(po)
    } else {
        None
    };

    let next_subtree = if (rollover_flags & 1) != 0 {
        let a = accounts.get(cursor).ok_or(ProgramError::NotEnoughAccountKeys)?;
        cursor += 1;
        Some(a)
    } else {
        None
    };
    let next_memo = if (rollover_flags & 2) != 0 {
        let a = accounts.get(cursor).ok_or(ProgramError::NotEnoughAccountKeys)?;
        cursor += 1;
        Some(a)
    } else {
        None
    };
    let next_nf = if (rollover_flags & 4) != 0 {
        let a = accounts.get(cursor).ok_or(ProgramError::NotEnoughAccountKeys)?;
        cursor += 1;
        Some(a)
    } else {
        None
    };
    let hook_accounts = &accounts[cursor..];

    let tx_accounts = TransactAccounts {
        payer: &accounts[1],
        pool: &accounts[2],
        roots: &accounts[3],
        nf0: &accounts[4],
        nf1_or_system: &accounts[5],
        lane: &accounts[6],
        lane_rent_vault: &accounts[7],
        subtree: &accounts[8],
        subroot: &accounts[9],
        memo: &accounts[10],
        nf_page: &accounts[11],
        system_program: &accounts[12],
        public_outflow,
        next_subtree,
        next_memo,
        next_nf,
        hook_accounts,
    };
    let tx_params = TransactWireParams {
        pool_id,
        vk_id,
        out_lane_id,
        output_mask,
        asset_mode,
        rollover_flags,
        root_ring_kind,
        root_ring_idx,
        proof_192,
        nf0,
        nf1,
        cm0,
        cm1,
        cm2,
        public_amount_out,
        relayer_fee_amount,
        memos: &memos_arr[..num_outputs],
    };
    transact(accounts[0].address(), &tx_accounts, &tx_params, &[])
}

/// CPI into `ArchiveRoot` (`Tag 10`) and immediately assert on-chain `verify_root_checkpoint`.
/// Accounts: `0: audren_program (r)`, `1: payer (w,s)`, `2: roots (r)`, `3: checkpoint (w)`, `4: sys_prog (r)`.
/// Data (`38 B`): `pool_id(4) || ring_kind(1) || ring_idx(1) || expected_super_root(32)`.
#[inline(never)]
fn ix_archive_and_verify(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 38 || accounts.len() < 5 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let pool_id = read_u32(data, 0);
    let ring_kind = data[4];
    let ring_idx = data[5];
    let expected_super_root: &[u8; 32] = data[6..38].try_into().unwrap();

    let ar_accounts = ArchiveRootAccounts {
        payer: &accounts[1],
        roots: &accounts[2],
        checkpoint: &accounts[3],
        system_program: &accounts[4],
    };
    archive_root(
        accounts[0].address(),
        &ar_accounts,
        pool_id,
        ring_kind,
        ring_idx,
        expected_super_root,
        &[],
    )?;

    let cp = verify_root_checkpoint(
        accounts[0].address(),
        &accounts[3],
        pool_id,
        expected_super_root,
    )?;
    if cp.pool_id != pool_id || &cp.super_root != expected_super_root {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(())
}
