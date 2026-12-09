//! Minimal Pinocchio sBPFv3 external smart contract verifying real CPI composability via
//! `audren-cpi` v2 (unified `H = 26` global pool):
//! - Tag 0: 0-lamport read-only PDA signer executing `audren_cpi::pinocchio_cpi::deposit`
//!   with `DEPOSIT_FLAG_SEPARATE_RENT_PAYER`, optional `DEPOSIT_FLAG_DYNAMIC_MEMO`,
//!   optional `DEPOSIT_FLAG_KEM_CAPSULE` (`1,120 B` X-Wing), rollover pages, and `TransferHook` accounts.
//! - Tag 1: CPI into `audren_cpi::pinocchio_cpi::transact` (private or public withdraw, 0..=2 KEMs).
//! - Tag 2: CPI into `audren_cpi::pinocchio_cpi::archive_root` followed immediately by on-chain
//!   `audren_cpi::pinocchio_cpi::verify_root_checkpoint` assertion on BOTH `A_global` & `sha256_root`.

#![no_std]
#![allow(unexpected_cfgs)]

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
extern crate std;

use audren_cpi::{
    audren_core::{
        instruction::{
            ASSET_MODE_PUBLIC, CHECKPOINT_SEED_DOMAIN, DEPOSIT_FLAG_DYNAMIC_MEMO,
            DEPOSIT_FLAG_KEM_CAPSULE, DEPOSIT_FLAG_NEXT_BUNDLE, DEPOSIT_FLAG_NEXT_KEM,
            DEPOSIT_FLAG_NEXT_MEMO, DEPOSIT_FLAG_SEPARATE_RENT_PAYER, GROTH16_PROOF_LEN,
            TRANSACT_FLAG_NEXT_BUNDLE, TRANSACT_FLAG_NEXT_KEM, TRANSACT_FLAG_NEXT_MEMO,
            TRANSACT_FLAG_NEXT_NF, TRANSACT_FLAG_NEXT_SIBLING, WITHDRAW_FLAG_UNWRAP_WSOL,
        },
        layout::{read_u32, read_u64, MEMO_ENTRY_WIRE_LEN, RT_OFF_VK_ID},
        XWING_CT_LEN,
    },
    pinocchio_cpi::{
        archive_root, deposit, transact, verify_root_checkpoint_with_vk, ArchiveRootAccounts,
        DepositAccounts, DepositParams, TransactAccounts, TransactPublicOutflowAccounts,
        AUDREN_PROGRAM_ADDRESS,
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

fn sha256_v(slices: &[&[u8]]) -> [u8; 32] {
    #[cfg(any(target_os = "solana", target_arch = "bpf"))]
    {
        let mut out = [0u8; 32];
        unsafe {
            pinocchio::syscalls::sol_sha256(
                slices.as_ptr() as *const u8,
                slices.len() as u64,
                out.as_mut_ptr(),
            );
        }
        out
    }
    #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
    {
        let _ = slices;
        [0u8; 32]
    }
}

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
///   9: `tree` (w)
///  10: `rent_vault` (w)
///  11: `bundle` (w)
///  12: `subroot` (w)
///  13: `memo` (w)
///  14: `sys_prog` (r)
///  15..: `[kem_page?]`, `[next_bundle?]`, `[next_memo?]`, `[next_kem?]`, `rent_payer (w, s)`, `[...hook_accounts]`
///
/// Data (`152 B` base or `1,272 B` with KEM after tag):
///   `vault_id(1) || pool_id(4) || flags(1) || amount(8) || user_pre(32) || memo_106(106) [|| xwing_ct(1,120)]`
#[inline(never)]
fn ix_pda_deposit(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    const BASE_LEN: usize = 1 + 4 + 1 + 8 + 32 + MEMO_ENTRY_WIRE_LEN; // 152 B
    if data.len() < BASE_LEN || accounts.len() < 16 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let vault_id = data[0];
    let pool_id = read_u32(data, 1);
    let flags = data[5];
    let amount = read_u64(data, 6);
    let user_pre: &[u8; 32] = data[14..46].try_into().unwrap();
    let memo_106: &[u8; MEMO_ENTRY_WIRE_LEN] = data[46..BASE_LEN].try_into().unwrap();

    if (flags & DEPOSIT_FLAG_SEPARATE_RENT_PAYER) == 0 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let has_next_bundle = (flags & DEPOSIT_FLAG_NEXT_BUNDLE) != 0;
    let has_next_memo = (flags & DEPOSIT_FLAG_NEXT_MEMO) != 0;
    let dynamic_memo = (flags & DEPOSIT_FLAG_DYNAMIC_MEMO) != 0;
    let has_kem = (flags & DEPOSIT_FLAG_KEM_CAPSULE) != 0;
    let has_next_kem = (flags & DEPOSIT_FLAG_NEXT_KEM) != 0;

    let expected_len = BASE_LEN + if has_kem { XWING_CT_LEN } else { 0 };
    if data.len() != expected_len {
        return Err(ProgramError::InvalidInstructionData);
    }
    let kem_ct: Option<&[u8; XWING_CT_LEN]> = if has_kem {
        Some(data[BASE_LEN..expected_len].try_into().unwrap())
    } else {
        None
    };

    let (expected_pda, bump) =
        Address::find_program_address(&[VAULT_PDA_SEED, &[vault_id]], program_id);
    if accounts[1].address() != &expected_pda {
        return Err(ProgramError::InvalidSeeds);
    }
    if accounts[1].lamports() != 0 || accounts[1].is_writable() {
        return Err(ProgramError::InvalidAccountData);
    }

    let mut cursor = 15usize;
    let kem_page = if has_kem {
        let a = accounts.get(cursor).ok_or(ProgramError::NotEnoughAccountKeys)?;
        cursor += 1;
        Some(a)
    } else {
        None
    };
    let next_bundle = if has_next_bundle {
        let a = accounts.get(cursor).ok_or(ProgramError::NotEnoughAccountKeys)?;
        cursor += 1;
        Some(a)
    } else {
        None
    };
    let next_memo = if has_next_memo {
        let a = accounts.get(cursor).ok_or(ProgramError::NotEnoughAccountKeys)?;
        cursor += 1;
        Some(a)
    } else {
        None
    };
    let next_kem = if has_next_kem {
        let a = accounts.get(cursor).ok_or(ProgramError::NotEnoughAccountKeys)?;
        cursor += 1;
        Some(a)
    } else {
        None
    };
    let rent_payer = accounts.get(cursor).ok_or(ProgramError::NotEnoughAccountKeys)?;
    cursor += 1;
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
        tree: &accounts[9],
        rent_vault: &accounts[10],
        bundle: &accounts[11],
        subroot: &accounts[12],
        memo: &accounts[13],
        system_program: &accounts[14],
        kem_page,
        next_bundle,
        next_memo,
        next_kem,
        rent_payer: Some(rent_payer),
        hook_accounts,
    };
    let dep_params = DepositParams {
        pool_id,
        amount,
        user_pre,
        memo_or_dynamic_input_106: memo_106,
        kem_ct,
        native_sol: false,
        fee_from_amount: false,
        dynamic_memo,
    };
    if accounts[0].address() != &AUDREN_PROGRAM_ADDRESS {
        return Err(ProgramError::IncorrectProgramId);
    }
    deposit(&AUDREN_PROGRAM_ADDRESS, &dep_accounts, &dep_params, &[signer])
}

/// Forward a full `Transact` (`0x14`) payload via `audren_cpi::pinocchio_cpi::transact`.
/// Accounts: `0: audren_program (r)`, `1..: exact Transact account order`.
/// Data: exact `Transact` body after tag byte (`>= 411 B`).
#[inline(never)]
fn ix_transact_public(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    const BODY_FIXED: usize = TRANSACT_FIXED_WIRE_LEN - 1; // 411 B
    if data.len() < BODY_FIXED || accounts.len() < 14 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let pool_id = read_u32(data, 0);
    let vk_id = data[4];
    let output_mask = data[5];
    let asset_mode = data[6];
    let rollover_flags = data[7];
    let kem_mask = data[8];
    let root_ring_kind = data[9];
    let root_ring_idx = data[10];
    let proof_192: &[u8; GROTH16_PROOF_LEN] = data[11..11 + GROTH16_PROOF_LEN].try_into().unwrap();
    let nf0: &[u8; 32] = data[203..235].try_into().unwrap();
    let nf1: &[u8; 32] = data[235..267].try_into().unwrap();
    let cm0: &[u8; 32] = data[267..299].try_into().unwrap();
    let cm1: &[u8; 32] = data[299..331].try_into().unwrap();
    let cm2: &[u8; 32] = data[331..363].try_into().unwrap();
    let b_inner: &[u8; 32] = data[363..395].try_into().unwrap();
    let public_amount_out = read_u64(data, 395);
    let relayer_fee_amount = read_u64(data, 403);

    let num_outputs = output_mask.count_ones() as usize;
    let num_kems = kem_mask.count_ones() as usize;
    if num_outputs > 3
        || num_kems > 2
        || data.len() != BODY_FIXED + num_outputs * MEMO_ENTRY_WIRE_LEN + num_kems * XWING_CT_LEN
    {
        return Err(ProgramError::InvalidInstructionData);
    }

    let mut memos_arr = [[0u8; MEMO_ENTRY_WIRE_LEN]; 3];
    for (i, slot) in memos_arr.iter_mut().enumerate().take(num_outputs) {
        let off = BODY_FIXED + i * MEMO_ENTRY_WIRE_LEN;
        slot.copy_from_slice(&data[off..off + MEMO_ENTRY_WIRE_LEN]);
    }
    let kems_off = BODY_FIXED + num_outputs * MEMO_ENTRY_WIRE_LEN;
    let mut kems_arr = [[0u8; XWING_CT_LEN]; 2];
    for (i, slot) in kems_arr.iter_mut().enumerate().take(num_kems) {
        let off = kems_off + i * XWING_CT_LEN;
        slot.copy_from_slice(&data[off..off + XWING_CT_LEN]);
    }

    let unwrap_wsol = (rollover_flags & WITHDRAW_FLAG_UNWRAP_WSOL) != 0;
    let mut cursor = 14usize;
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

    let kem_page = if num_kems > 0 {
        let a = accounts.get(cursor).ok_or(ProgramError::NotEnoughAccountKeys)?;
        cursor += 1;
        Some(a)
    } else {
        None
    };
    let next_bundle = if (rollover_flags & TRANSACT_FLAG_NEXT_BUNDLE) != 0 {
        let a = accounts.get(cursor).ok_or(ProgramError::NotEnoughAccountKeys)?;
        cursor += 1;
        Some(a)
    } else {
        None
    };
    let next_sibling = if (rollover_flags & TRANSACT_FLAG_NEXT_SIBLING) != 0 {
        let a = accounts.get(cursor).ok_or(ProgramError::NotEnoughAccountKeys)?;
        cursor += 1;
        Some(a)
    } else {
        None
    };
    let next_memo = if (rollover_flags & TRANSACT_FLAG_NEXT_MEMO) != 0 {
        let a = accounts.get(cursor).ok_or(ProgramError::NotEnoughAccountKeys)?;
        cursor += 1;
        Some(a)
    } else {
        None
    };
    let next_kem = if (rollover_flags & TRANSACT_FLAG_NEXT_KEM) != 0 {
        let a = accounts.get(cursor).ok_or(ProgramError::NotEnoughAccountKeys)?;
        cursor += 1;
        Some(a)
    } else {
        None
    };
    let next_nf = if (rollover_flags & TRANSACT_FLAG_NEXT_NF) != 0 {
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
        tree: &accounts[6],
        rent_vault: &accounts[7],
        bundle: &accounts[8],
        sibling: &accounts[9],
        subroot: &accounts[10],
        memo: &accounts[11],
        nf_page: &accounts[12],
        system_program: &accounts[13],
        public_outflow,
        kem_page,
        next_bundle,
        next_sibling,
        next_memo,
        next_kem,
        next_nf,
        hook_accounts,
    };
    let tx_params = TransactWireParams {
        pool_id,
        vk_id,
        output_mask,
        asset_mode,
        rollover_flags,
        kem_mask,
        root_ring_kind,
        root_ring_idx,
        proof_192,
        nf0,
        nf1,
        cm0,
        cm1,
        cm2,
        b_inner,
        public_amount_out,
        relayer_fee_amount,
        memos: &memos_arr[..num_outputs],
        kem_capsules: &kems_arr[..num_kems],
    };
    if accounts[0].address() != &AUDREN_PROGRAM_ADDRESS {
        return Err(ProgramError::IncorrectProgramId);
    }
    transact(&AUDREN_PROGRAM_ADDRESS, &tx_accounts, &tx_params, &[])
}

/// CPI into `ArchiveRoot` (`0x19`) and immediately assert on-chain `verify_root_checkpoint`.
/// Accounts: `0: audren_program (r)`, `1: payer (w,s)`, `2: roots (r)`, `3: checkpoint (w)`, `4: sys_prog (r)`.
/// Data (`86 B`): `pool_id(4) || ring_kind(1) || ring_idx(1) || expected_a_global(48) || expected_sha256_root(32)`.
#[inline(never)]
fn ix_archive_and_verify(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 86 || accounts.len() < 5 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let pool_id = read_u32(data, 0);
    let ring_kind = data[4];
    let ring_idx = data[5];
    let expected_a_global: &[u8; 48] = data[6..54].try_into().unwrap();
    let expected_sha256_root: &[u8; 32] = data[54..86].try_into().unwrap();

    if accounts[0].address() != &AUDREN_PROGRAM_ADDRESS {
        return Err(ProgramError::IncorrectProgramId);
    }
    let roots_vk_id = {
        let rd = accounts[2].try_borrow()?;
        if rd.len() <= RT_OFF_VK_ID {
            return Err(ProgramError::InvalidAccountData);
        }
        rd[RT_OFF_VK_ID]
    };
    let ar_accounts = ArchiveRootAccounts {
        payer: &accounts[1],
        roots: &accounts[2],
        checkpoint: &accounts[3],
        system_program: &accounts[4],
    };
    archive_root(
        &AUDREN_PROGRAM_ADDRESS,
        &ar_accounts,
        pool_id,
        ring_kind,
        ring_idx,
        expected_a_global,
        expected_sha256_root,
        &[],
    )?;

    let cp_seed_hash = sha256_v(&[
        CHECKPOINT_SEED_DOMAIN,
        &[roots_vk_id],
        expected_a_global,
        expected_sha256_root,
    ]);
    let cp = verify_root_checkpoint_with_vk(
        &AUDREN_PROGRAM_ADDRESS,
        &accounts[3],
        pool_id,
        &cp_seed_hash,
        expected_a_global,
        expected_sha256_root,
        Some(roots_vk_id),
    )?;
    if cp.pool_id != pool_id
        || &cp.a_global != expected_a_global
        || &cp.sha256_root != expected_sha256_root
    {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(())
}
