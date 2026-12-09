//! Audren v2 On-Chain Solana Program (Zero-BN254 BLS12-381 Groth16 + Hybrid PQ X-Wing, Pinocchio `#![no_std]`, sBPFv3).
//!
//! 10 unified v2 instructions (`PROTOCOL_VERSION = 2`, tags `0x10..=0x19`, unified `H = 26`
//! Regular Redundant Binary Forest with `52` uncompressed peaks and `100,663,295` bundle capacity;
//! legacy v1 tags `0x00..=0x0A` fail closed with `AudrenError::InvalidInstruction`):
//!   0x10: InitPool            — Atomically initializes PoolState (256 B) + GlobalRootHistory (10,144 B) + TreeState (4,816 B) + RentVault (16 B) + all 6 page 0s
//!   0x11: OpenPage            — Unified, idempotent, sequence-bounded, RentVault-subsidized opener (6 page kinds)
//!   0x12: Deposit             — Unified Native SOL / SPL / Token-2022 deposit (`user_pre`, optional `1,120 B` X-Wing KEM, `0x10` separate rent payer, `0x20` `AUDQDYN1` dynamic memo, full rollover safety) + inline `A_global` & `sha256_root` update
//!   0x13: RegisterKemKey      — Permissionless, idempotent `1,248 B` `KemKeyRegistry` (`audren_pq1_kemkey`) for `1,216 B` X-Wing pk
//!   0x14: Transact            — 2-in -> 0..=3-out private transfer / public withdraw (0..=2 X-Wing KEM capsules, verified `192 B` `SiblingRecord`, all 5 rollover pages, `PAUSE_SOFT` full-exit bypass, atomic WSOL unwrap, mandatory `VaultGuard`)
//!   0x15: ExecViaEscrow       — Protocol-neutral DeFi CPI behind `WatchedEscrowBuf` firewall (verified `exec_pre`/`out_pre`/`rfd_pre`, optional `1,120 B` X-Wing output capsule, relayer-safe rollovers, lossless `AUDQRFD1` refund, T22 TransferHook isolation, `VaultGuard`)
//!   0x16: SetPaused           — Authority pause/freeze/unpause (`0=open, 1=soft, 2=hard_freeze`; unpause selectively timelocked when `timelock_delay_slots > 0`) or escalation-only `PoolGuardian`
//!   0x17: UpdatePool          — Fee params (`note/nf/kem`), 2-step authority transfer / renounce (`paused == 0`), `PoolGuardian`, per-mint `VaultGuard` (loosening selectively timelocked), and timelock delay/queue/cancel
//!   0x18: TripSoundnessCanary — Permissionless cryptographic circuit breaker: valid BLS12-381 Groth16 proof with `canary_flag = 1` immediately forces `PAUSE_HARD_FREEZE = 2`
//!   0x19: ArchiveRoot         — Permissionless, pause-exempt `128 B` `RootCheckpoint` (`AUDQCP01`) committing both `A_global` (48 B) and `sha256_root` (32 B) with read-only `GlobalRootHistory`

#![no_std]
#![allow(unexpected_cfgs)]

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
extern crate std;

mod custody;
mod forest;
mod poseidon;
mod state;
mod verifier;
mod vk_generated;
#[cfg(feature = "test-vk-rotation")]
mod vk_rotation_test;

use pinocchio::{
    cpi::{invoke_signed, Seed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::{clock::Clock, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};

use crate::{
    custody::*,
    forest::{
        append_bundle_in_place, init_root_history_account_v2, rotate_root_history_vk_v2,
        update_global_root_history_v2, verify_and_load_global_root_v2, verify_roots_pda_v2,
    },
    poseidon::{compute_deposit_bundle, compute_exec_bundle, ensure_canonical_fr},
    state::*,
    verifier::{is_supported_vk_id, verify_joinsplit_proof_192, verify_soundness_canary_192},
};

#[cfg(not(feature = "no-entrypoint"))]
pinocchio::program_entrypoint_with_r2!(process);
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::no_allocator!();
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::nostd_panic_handler!();

/// Embedded Neodyme `security.txt` V1 section (zero runtime CU; complements canonical
/// Solana Program Metadata `security` account).
#[cfg(not(feature = "no-entrypoint"))]
#[cfg_attr(any(target_os = "solana", target_arch = "bpf"), link_section = ".security.txt")]
#[allow(dead_code)]
#[used]
#[no_mangle]
pub static SECURITY_TXT: &str = concat!(
    "=======BEGIN SECURITY.TXT V1=======\0",
    "name\0Audren\0",
    "project_url\0https://audren.xyz\0",
    "contacts\0email:security@audren.xyz\0",
    "policy\0https://github.com/audren-xyz/audren/blob/main/SECURITY.md\0",
    "preferred_languages\0en\0",
    "source_code\0https://github.com/audren-xyz/audren\0",
    "source_release\0v",
    env!("CARGO_PKG_VERSION"),
    "\0",
    "=======END SECURITY.TXT V1=======\0"
);

const SOUNDNESS_CANARY_DOMAIN_PQ1: &[u8] = b"audren/pq1/canary";

pub(crate) fn sha256_v(slices: &[&[u8]]) -> [u8; 32] {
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
        solana_sha256_hasher::hashv(slices).to_bytes()
    }
}

#[inline]
fn derive_asset_id(mint_32: &[u8; 32]) -> [u8; 32] {
    mask_to_fr_be(sha256_v(&[ASSET_ID_DOMAIN, mint_32]))
}

#[inline]
fn verify_kem_binding(memo_entry_106: &[u8], kem_ct: &[u8]) -> ProgramResult {
    ensure(
        memo_entry_106.len() >= DYN_MEMO_HEAD_LEN && kem_ct.len() == XWING_CT_LEN,
        AudrenError::InvalidKemBinding,
    )?;
    let kem_id = sha256_v(&[KEM_ID_DOMAIN, kem_ct]);
    ensure(memo_entry_106[2..DYN_MEMO_HEAD_LEN] == kem_id, AudrenError::InvalidKemBinding)
}

#[inline]
fn timelock_hash_unpause(program_id: &Address, pool_id: u32, target_pause: u8) -> [u8; 32] {
    let pool_le = pool_id.to_le_bytes();
    sha256_v(&[
        TIMELOCK_ACTION_DOMAIN,
        program_id.as_ref(),
        &pool_le,
        &[TIMELOCK_KIND_UNPAUSE, target_pause],
    ])
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn timelock_hash_loosen_vault_guard(
    program_id: &Address,
    pool_id: u32,
    mint: &Address,
    enabled: u8,
    max_outflow: u64,
    window_slots: u64,
    max_single_tx: u64,
    reset_used: u8,
) -> [u8; 32] {
    let pool_le = pool_id.to_le_bytes();
    sha256_v(&[
        TIMELOCK_ACTION_DOMAIN,
        program_id.as_ref(),
        &pool_le,
        &[TIMELOCK_KIND_LOOSEN_VAULT_GUARD],
        mint.as_ref(),
        &[enabled],
        &max_outflow.to_le_bytes(),
        &window_slots.to_le_bytes(),
        &max_single_tx.to_le_bytes(),
        &[reset_used],
    ])
}

#[inline]
fn timelock_hash_reduce_delay(program_id: &Address, pool_id: u32, new_delay: u64) -> [u8; 32] {
    let pool_le = pool_id.to_le_bytes();
    sha256_v(&[
        TIMELOCK_ACTION_DOMAIN,
        program_id.as_ref(),
        &pool_le,
        &[TIMELOCK_KIND_REDUCE_DELAY],
        &new_delay.to_le_bytes(),
    ])
}

#[inline]
fn timelock_hash_rotate_vk(program_id: &Address, pool_id: u32, new_vk_id: u8) -> [u8; 32] {
    let pool_le = pool_id.to_le_bytes();
    sha256_v(&[
        TIMELOCK_ACTION_DOMAIN,
        program_id.as_ref(),
        &pool_le,
        &[TIMELOCK_KIND_ROTATE_VK, new_vk_id],
    ])
}

#[inline]
fn timelock_hash_set_guardian(
    program_id: &Address,
    pool_id: u32,
    new_guardian: &[u8; 32],
) -> [u8; 32] {
    let pool_le = pool_id.to_le_bytes();
    sha256_v(&[
        TIMELOCK_ACTION_DOMAIN,
        program_id.as_ref(),
        &pool_le,
        &[TIMELOCK_KIND_SET_GUARDIAN],
        new_guardian,
    ])
}

#[inline]
fn timelock_hash_accept_authority(
    program_id: &Address,
    pool_id: u32,
    new_authority: &[u8; 32],
) -> [u8; 32] {
    let pool_le = pool_id.to_le_bytes();
    sha256_v(&[
        TIMELOCK_ACTION_DOMAIN,
        program_id.as_ref(),
        &pool_le,
        &[TIMELOCK_KIND_ACCEPT_AUTHORITY],
        new_authority,
    ])
}

#[inline]
fn timelock_hash_renounce_authority(program_id: &Address, pool_id: u32) -> [u8; 32] {
    let pool_le = pool_id.to_le_bytes();
    sha256_v(&[
        TIMELOCK_ACTION_DOMAIN,
        program_id.as_ref(),
        &pool_le,
        &[TIMELOCK_KIND_RENOUNCE_AUTHORITY],
    ])
}

#[inline]
fn clear_timelock_fields(pd: &mut [u8]) {
    pd[PL_OFF_TIMELOCK_PENDING_KIND] = TIMELOCK_KIND_NONE;
    pd[PL_OFF_TIMELOCK_ETA_SLOT..PL_OFF_TIMELOCK_ETA_SLOT + 8].fill(0);
    pd[PL_OFF_TIMELOCK_ACTION_HASH..PL_OFF_TIMELOCK_ACTION_HASH + 32].fill(0);
}

#[inline]
fn verify_and_consume_timelock(
    pool_acc: &mut AccountView,
    cfg: &PoolConfig,
    expected_kind: u8,
    expected_hash: [u8; 32],
    now: u64,
) -> ProgramResult {
    if cfg.timelock_delay_slots == 0 {
        return Ok(());
    }
    ensure(pool_acc.is_writable(), AudrenError::InvalidAccount)?;
    ensure(
        cfg.timelock_pending_kind == expected_kind && cfg.timelock_action_hash == expected_hash,
        AudrenError::TimelockMismatch,
    )?;
    ensure(now >= cfg.timelock_eta_slot, AudrenError::TimelockActive)?;
    let mut pd = pool_acc.try_borrow_mut()?;
    clear_timelock_fields(&mut pd);
    Ok(())
}

/// Verify an optional `PoolGuardian` PDA matches `signer` and the pool's current `authority_epoch`.
fn verify_active_guardian(
    program_id: &Address,
    pool_id: u32,
    cfg: &PoolConfig,
    signer: &Address,
    guardian_acc: &AccountView,
) -> ProgramResult {
    check_owned_and_magic(guardian_acc, program_id, GUARDIAN_LEN, &GUARDIAN_MAGIC)?;
    let gd = guardian_acc.try_borrow()?;
    let g = PoolGuardian::decode(&gd).ok_or_else(|| err(AudrenError::InvalidAccount))?;
    ensure(g.pool_id == pool_id, AudrenError::InvalidAccount)?;
    let pool_le = pool_id.to_le_bytes();
    let exp_gd = Address::create_program_address(&[GUARDIAN_SEED, &pool_le, &[g.bump]], program_id)
        .map_err(|_| err(AudrenError::InvalidPda))?;
    ensure(guardian_acc.address() == &exp_gd, AudrenError::InvalidPda)?;
    let guardian_addr = Address::new_from_array(g.guardian);
    ensure(
        guardian_addr != ZERO_ADDRESS
            && signer == &guardian_addr
            && g.authority_epoch == cfg.authority_epoch,
        AudrenError::Unauthorized,
    )
}

pub fn process(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    ensure(!data.is_empty(), AudrenError::InvalidInstruction)?;
    match data[0] {
        TAG_INIT_POOL => ix_init_pool(program_id, accounts, &data[1..]),
        TAG_OPEN_PAGE => ix_open_page(program_id, accounts, &data[1..]),
        TAG_DEPOSIT => ix_deposit(program_id, accounts, &data[1..]),
        TAG_REGISTER_KEM_KEY => ix_register_kem_key(program_id, accounts, &data[1..]),
        TAG_TRANSACT => ix_transact(program_id, accounts, &data[1..]),
        TAG_EXEC_VIA_ESCROW => ix_exec_via_escrow(program_id, accounts, &data[1..]),
        TAG_SET_PAUSED => ix_set_paused(program_id, accounts, &data[1..]),
        TAG_UPDATE_POOL => ix_update_pool(program_id, accounts, &data[1..]),
        TAG_TRIP_SOUNDNESS_CANARY => ix_trip_soundness_canary(program_id, accounts, &data[1..]),
        TAG_ARCHIVE_ROOT => ix_archive_root(program_id, accounts, &data[1..]),
        _ => Err(err(AudrenError::InvalidInstruction)),
    }
}

// =============================================================================
// 0x10 InitPool (Atomic unified pool creation: PoolState + GlobalRootHistory + TreeState + RentVault + 6 page 0s)
// =============================================================================

#[inline(never)]
fn ix_init_pool(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    // pool_id(4) + authority(32) + root_epoch_interval(8) + note_rent_fee(8)
    // + nf_rent_fee(8) + kem_rent_fee(8) + timelock_delay_slots(8) = 76 B
    ensure(data.len() == 76, AudrenError::InvalidInstruction)?;
    let [fee_payer, pool_acc, roots_acc, tree_acc, rent_vault, bundle0, sibling0, subroot0, memo0, kem0, nf0, sys_prog, tail @ ..] =
        accounts
    else {
        return Err(err(AudrenError::InvalidInstruction));
    };
    ensure(fee_payer.is_signer() && fee_payer.is_writable(), AudrenError::Unauthorized)?;
    ensure(
        pool_acc.is_writable()
            && roots_acc.is_writable()
            && tree_acc.is_writable()
            && rent_vault.is_writable()
            && sys_prog.address() == &SYSTEM_PROGRAM_ID,
        AudrenError::InvalidAccount,
    )?;

    let pool_id = read_u32(data, 0);
    let authority = read_32(data, 4);
    let root_epoch_interval = read_u64(data, 36);
    let note_rent_fee = read_u64(data, 44);
    let nf_rent_fee = read_u64(data, 52);
    let kem_rent_fee = read_u64(data, 60);
    let timelock_delay_slots = read_u64(data, 68);

    // Reserve canonical Pool #0 against post-deploy front-running:
    // Fail closed unless `program_acc` is owned by `BPFLoaderUpgradeab1e` and the program's
    // current `ProgramData` upgrade authority signs (`fee_payer` or optional trailing signer).
    if pool_id == 0 {
        let Some(program_acc) = tail.first() else {
            return Err(err(AudrenError::Unauthorized));
        };
        ensure(
            program_acc.address() == program_id
                && program_acc.owned_by(&BPF_LOADER_UPGRADEABLE_ID),
            AudrenError::InvalidAccount,
        )?;
        let Some(program_data_acc) = tail.get(1) else {
            return Err(err(AudrenError::Unauthorized));
        };
        let prog_data_addr = {
            let prd = program_acc.try_borrow()?;
            ensure(prd.len() >= 36 && read_u32(&prd, 0) == 2, AudrenError::InvalidAccount)?;
            Address::new_from_array(read_32(&prd, 4))
        };
        ensure(
            program_data_acc.address() == &prog_data_addr
                && program_data_acc.owned_by(&BPF_LOADER_UPGRADEABLE_ID),
            AudrenError::InvalidAccount,
        )?;
        let upgrade_auth = {
            let pdd = program_data_acc.try_borrow()?;
            ensure(
                pdd.len() >= 45 && read_u32(&pdd, 0) == 3 && pdd[12] == 1,
                AudrenError::Unauthorized,
            )?;
            Address::new_from_array(read_32(&pdd, 13))
        };
        let fee_payer_ok = fee_payer.address() == &upgrade_auth;
        let extra_signer_ok = tail
            .get(2)
            .is_some_and(|s| s.is_signer() && s.address() == &upgrade_auth);
        ensure(fee_payer_ok || extra_signer_ok, AudrenError::Unauthorized)?;
    }

    ensure(
        authority != [0u8; 32]
            && (1..=MAX_ROOT_EPOCH_INTERVAL).contains(&root_epoch_interval)
            && timelock_delay_slots <= MAX_TIMELOCK_DELAY_SLOTS,
        AudrenError::InvalidInstruction,
    )?;

    let (expected_pool, pool_bump) = pool_pda(program_id, pool_id);
    ensure(pool_acc.address() == &expected_pool, AudrenError::InvalidPda)?;
    let (_, va_bump) = vault_auth_pda(program_id, pool_id);
    let (exp_rv, rvb) = rent_vault_pda(program_id, pool_id);
    ensure(rent_vault.address() == &exp_rv, AudrenError::InvalidPda)?;
    let (exp_tree, tb) = tree_pda(program_id, pool_id);
    ensure(tree_acc.address() == &exp_tree, AudrenError::InvalidPda)?;

    let pool_le = pool_id.to_le_bytes();
    let now = Clock::get()?.slot;
    let init_epoch_id = now / root_epoch_interval;
    let rent = RentParams::get()?;

    // 1. PoolState (256 B)
    let pb = [pool_bump];
    create_pda_safe_with_rent(
        fee_payer,
        pool_acc,
        sys_prog,
        POOL_STATE_LEN,
        program_id,
        &[Seed::from(POOL_SEED), Seed::from(&pool_le), Seed::from(&pb)],
        rent,
    )?;
    {
        let mut pd = pool_acc.try_borrow_mut()?;
        pd[PL_OFF_MAGIC..PL_OFF_MAGIC + 8].copy_from_slice(&POOL_MAGIC);
        pd[PL_OFF_VERSION] = PROTOCOL_VERSION;
        pd[PL_OFF_BUMP] = pool_bump;
        pd[PL_OFF_PAUSED] = PAUSE_OPEN;
        pd[PL_OFF_RESERVED_11] = 0;
        pd[PL_OFF_POOL_ID..PL_OFF_POOL_ID + 4].copy_from_slice(&pool_le);
        pd[PL_OFF_ROOT_EPOCH_INTERVAL..PL_OFF_ROOT_EPOCH_INTERVAL + 8]
            .copy_from_slice(&root_epoch_interval.to_le_bytes());
        pd[PL_OFF_VK_ID] = VK_ID_DEFAULT;
        pd[PL_OFF_VAULT_AUTH_BUMP] = va_bump;
        pd[PL_OFF_TIMELOCK_PENDING_KIND] = TIMELOCK_KIND_NONE;
        pd[PL_OFF_RENT_VAULT_BUMP] = rvb;
        pd[PL_OFF_AUTHORITY_EPOCH..PL_OFF_AUTHORITY_EPOCH + 4].fill(0);
        pd[PL_OFF_AUTHORITY..PL_OFF_AUTHORITY + 32].copy_from_slice(&authority);
        pd[PL_OFF_PENDING_AUTHORITY..PL_OFF_PENDING_AUTHORITY + 32].fill(0);
        pd[PL_OFF_NOTE_RENT_FEE..PL_OFF_NOTE_RENT_FEE + 8]
            .copy_from_slice(&note_rent_fee.to_le_bytes());
        pd[PL_OFF_NF_RENT_FEE..PL_OFF_NF_RENT_FEE + 8].copy_from_slice(&nf_rent_fee.to_le_bytes());
        pd[PL_OFF_KEM_RENT_FEE..PL_OFF_KEM_RENT_FEE + 8]
            .copy_from_slice(&kem_rent_fee.to_le_bytes());
        pd[PL_OFF_TIMELOCK_DELAY_SLOTS..PL_OFF_TIMELOCK_DELAY_SLOTS + 8]
            .copy_from_slice(&timelock_delay_slots.to_le_bytes());
        pd[PL_OFF_TIMELOCK_ETA_SLOT..PL_OFF_TIMELOCK_ETA_SLOT + 8].fill(0);
        pd[PL_OFF_TIMELOCK_ACTION_HASH..PL_OFF_TIMELOCK_ACTION_HASH + 32].fill(0);
    }

    // 2. GlobalRootHistory (10,144 B)
    init_root_history_account_v2(
        program_id,
        pool_id,
        root_epoch_interval,
        now,
        fee_payer,
        roots_acc,
        sys_prog,
        rent,
    )?;

    // 3. RentVault sentinel (16 B)
    let rvb_arr = [rvb];
    create_pda_safe_with_rent(
        fee_payer,
        rent_vault,
        sys_prog,
        SENTINEL_LEN,
        program_id,
        &[Seed::from(RENT_VAULT_SEED), Seed::from(&pool_le), Seed::from(&rvb_arr)],
        rent,
    )?;
    {
        let mut rd = rent_vault.try_borrow_mut()?;
        rd[SN_OFF_MAGIC..SN_OFF_MAGIC + 8].copy_from_slice(&RENT_VAULT_MAGIC);
        rd[SN_OFF_POOL_ID..SN_OFF_POOL_ID + 4].copy_from_slice(&pool_le);
        rd[SN_OFF_BUMP] = rvb;
    }

    // 4. Unified TreeState (4,816 B)
    let tb_arr = [tb];
    create_pda_safe_with_rent(
        fee_payer,
        tree_acc,
        sys_prog,
        TREE_STATE_LEN,
        program_id,
        &[Seed::from(TREE_SEED), Seed::from(&pool_le), Seed::from(&tb_arr)],
        rent,
    )?;
    {
        let mut td = tree_acc.try_borrow_mut()?;
        td[TR_OFF_MAGIC..TR_OFF_MAGIC + 8].copy_from_slice(&TREE_MAGIC);
        td[TR_OFF_VERSION] = PROTOCOL_VERSION;
        td[TR_OFF_BUMP] = tb;
        td[TR_OFF_RENT_BUMP] = rvb;
        td[TR_OFF_PAD0] = 0;
        td[TR_OFF_POOL_ID..TR_OFF_POOL_ID + 4].copy_from_slice(&pool_le);
        td[TR_OFF_STABLE_EPOCH_ID..TR_OFF_STABLE_EPOCH_ID + 8]
            .copy_from_slice(&init_epoch_id.to_le_bytes());
    }

    // 5..10. Page 0 of Bundle, Sibling, Subroot, Memo, Kem, Nullifier
    let seq0 = 0u64.to_le_bytes();
    init_page_zero(program_id, fee_payer, bundle0, sys_prog, rent, BUNDLE_SEED, BUNDLE_MAGIC, BUNDLE_PAGE_LEN, &pool_le, &seq0, now)?;
    init_page_zero(program_id, fee_payer, sibling0, sys_prog, rent, SIBLING_SEED, SIBLING_MAGIC, SIBLING_PAGE_LEN, &pool_le, &seq0, now)?;
    init_page_zero(program_id, fee_payer, subroot0, sys_prog, rent, SUBROOT_SEED, SUBROOT_MAGIC, SUBROOT_PAGE_LEN, &pool_le, &seq0, now)?;
    init_page_zero(program_id, fee_payer, memo0, sys_prog, rent, MEMO_SEED, MEMO_MAGIC, MEMO_PAGE_LEN, &pool_le, &seq0, now)?;
    init_page_zero(program_id, fee_payer, kem0, sys_prog, rent, KEM_SEED, KEM_PAGE_MAGIC, KEM_PAGE_LEN, &pool_le, &seq0, now)?;
    init_page_zero(program_id, fee_payer, nf0, sys_prog, rent, NF_PAGE_SEED, NF_PAGE_MAGIC, NF_PAGE_LEN, &pool_le, &seq0, now)
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn init_page_zero(
    program_id: &Address,
    payer: &AccountView,
    page_acc: &mut AccountView,
    sys_prog: &AccountView,
    rent: RentParams,
    seed: &[u8],
    magic: [u8; 8],
    space: usize,
    pool_le: &[u8; 4],
    seq0: &[u8; 8],
    slot: u64,
) -> ProgramResult {
    let (exp, bump) = Address::find_program_address(&[seed, pool_le, seq0], program_id);
    ensure(page_acc.address() == &exp, AudrenError::InvalidPda)?;
    let b_arr = [bump];
    create_pda_safe_with_rent(
        payer,
        page_acc,
        sys_prog,
        space,
        program_id,
        &[
            Seed::from(seed),
            Seed::from(pool_le),
            Seed::from(seq0),
            Seed::from(&b_arr),
        ],
        rent,
    )?;
    let mut d = page_acc.try_borrow_mut()?;
    d[PG_OFF_MAGIC..PG_OFF_MAGIC + 8].copy_from_slice(&magic);
    d[PG_OFF_VERSION] = PROTOCOL_VERSION;
    d[PG_OFF_BUMP] = bump;
    d[PG_OFF_POOL_ID..PG_OFF_POOL_ID + 4].copy_from_slice(pool_le);
    d[PG_OFF_PAGE_SEQ..PG_OFF_PAGE_SEQ + 8].copy_from_slice(seq0);
    d[PG_OFF_CREATED_SLOT..PG_OFF_CREATED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
    Ok(())
}

// =============================================================================
// 0x11 OpenPage (idempotent, sequence-bounded, self-funded via RentVault, pause-exempt)
// =============================================================================

#[inline(never)]
fn ix_open_page(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    // page_kind(1) + pool_id(4) + page_seq(8) + max_payer_deficit(8) = 21 B
    ensure(data.len() == OPEN_PAGE_DATA_LEN, AudrenError::InvalidInstruction)?;
    let [payer, pool_acc, tree_acc, rent_vault, page_acc, sys_prog, ..] = accounts else {
        return Err(err(AudrenError::InvalidInstruction));
    };
    ensure(
        payer.is_signer() && sys_prog.address() == &SYSTEM_PROGRAM_ID,
        AudrenError::InvalidAccount,
    )?;

    let page_kind = data[0];
    let pool_id = read_u32(data, 1);
    let page_seq = read_u64(data, 5);
    let max_payer_deficit = read_u64(data, 13);

    let _cfg = load_and_verify_pool(program_id, pool_id, pool_acc)?;
    let rent_bump = verify_tree_pda(program_id, pool_id, tree_acc)?;
    verify_rent_vault(program_id, pool_id, rent_bump, rent_vault)?;

    let (next_bundle, next_sibling, subroot_count, next_memo, next_kem, nf_count) = {
        let td = tree_acc.try_borrow()?;
        (
            read_u64(&td, TR_OFF_NEXT_BUNDLE),
            read_u64(&td, TR_OFF_NEXT_SIBLING),
            read_u64(&td, TR_OFF_SUBROOT_COUNT),
            read_u64(&td, TR_OFF_NEXT_MEMO),
            read_u64(&td, TR_OFF_NEXT_KEM),
            read_u64(&td, TR_OFF_NF_COUNT),
        )
    };

    let (seed, magic, space, cur_seq, cur_slot, lookahead_threshold, (exp, bump)) =
        match page_kind {
            OPEN_PAGE_KIND_BUNDLE => (
                BUNDLE_SEED,
                BUNDLE_MAGIC,
                BUNDLE_PAGE_LEN,
                next_bundle / (BUNDLES_PER_PAGE as u64),
                next_bundle % (BUNDLES_PER_PAGE as u64),
                OPEN_PAGE_BUNDLE_LOOKAHEAD_SLOT,
                bundle_pda(program_id, pool_id, page_seq),
            ),
            OPEN_PAGE_KIND_SIBLING => (
                SIBLING_SEED,
                SIBLING_MAGIC,
                SIBLING_PAGE_LEN,
                next_sibling / (SIBLINGS_PER_PAGE as u64),
                next_sibling % (SIBLINGS_PER_PAGE as u64),
                OPEN_PAGE_SIBLING_LOOKAHEAD_SLOT,
                sibling_pda(program_id, pool_id, page_seq),
            ),
            OPEN_PAGE_KIND_SUBROOT => (
                SUBROOT_SEED,
                SUBROOT_MAGIC,
                SUBROOT_PAGE_LEN,
                subroot_count / (SUBROOTS_PER_PAGE as u64),
                subroot_count % (SUBROOTS_PER_PAGE as u64),
                OPEN_PAGE_SUBROOT_LOOKAHEAD_SLOT,
                subroot_pda(program_id, pool_id, page_seq),
            ),
            OPEN_PAGE_KIND_MEMO => (
                MEMO_SEED,
                MEMO_MAGIC,
                MEMO_PAGE_LEN,
                next_memo / (MEMO_NOTES_PER_PAGE as u64),
                next_memo % (MEMO_NOTES_PER_PAGE as u64),
                OPEN_PAGE_MEMO_LOOKAHEAD_SLOT,
                memo_pda(program_id, pool_id, page_seq),
            ),
            OPEN_PAGE_KIND_KEM => (
                KEM_SEED,
                KEM_PAGE_MAGIC,
                KEM_PAGE_LEN,
                next_kem / (KEMS_PER_PAGE as u64),
                next_kem % (KEMS_PER_PAGE as u64),
                OPEN_PAGE_KEM_LOOKAHEAD_SLOT,
                kem_pda(program_id, pool_id, page_seq),
            ),
            OPEN_PAGE_KIND_NULLIFIER => (
                NF_PAGE_SEED,
                NF_PAGE_MAGIC,
                NF_PAGE_LEN,
                nf_count / (NF_PER_PAGE as u64),
                nf_count % (NF_PER_PAGE as u64),
                OPEN_PAGE_NF_LOOKAHEAD_SLOT,
                nf_page_pda(program_id, pool_id, page_seq),
            ),
            _ => return Err(err(AudrenError::InvalidInstruction)),
        };

    let allowed = page_seq <= cur_seq
        || (cur_seq.checked_add(1) == Some(page_seq) && cur_slot >= lookahead_threshold);
    ensure(allowed, AudrenError::PageSeqOutOfRange)?;
    ensure(page_acc.address() == &exp, AudrenError::InvalidPda)?;

    // Idempotent fast path
    if page_acc.owned_by(program_id) {
        let d = page_acc.try_borrow()?;
        ensure(
            d.len() == space
                && d[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] == magic
                && d[PG_OFF_VERSION] == PROTOCOL_VERSION
                && read_u32(&d, PG_OFF_POOL_ID) == pool_id
                && read_u64(&d, PG_OFF_PAGE_SEQ) == page_seq,
            AudrenError::InvalidAccount,
        )?;
        return Ok(());
    }

    ensure(
        page_acc.is_writable()
            && page_acc.owned_by(&SYSTEM_PROGRAM_ID)
            && page_acc.is_data_empty(),
        AudrenError::InvalidAccount,
    )?;

    let rent = RentParams::get()?;
    let min_vault = rent.minimum_balance(SENTINEL_LEN)?.max(1);
    let page_rent = rent.minimum_balance(space)?.max(1);
    let available = rent_vault.lamports().saturating_sub(min_vault);
    let needed = page_rent.saturating_sub(page_acc.lamports());
    let subsidy = available.min(needed);
    let payer_deficit = needed.saturating_sub(subsidy);
    ensure(payer_deficit <= max_payer_deficit, AudrenError::InsufficientVaultBalance)?;
    if subsidy > 0 {
        ensure(rent_vault.is_writable(), AudrenError::InvalidAccount)?;
    }

    let pool_le = pool_id.to_le_bytes();
    let seq_le = page_seq.to_le_bytes();
    let bump_b = [bump];
    let page_seeds = [
        Seed::from(seed),
        Seed::from(&pool_le),
        Seed::from(&seq_le),
        Seed::from(&bump_b),
    ];

    if subsidy == 0 && page_acc.lamports() == 0 {
        CreateAccount {
            from: payer,
            to: page_acc,
            lamports: payer_deficit,
            space: space as u64,
            owner: program_id,
        }
        .invoke_signed(&[Signer::from(&page_seeds)])?;
    } else {
        if payer_deficit > 0 {
            Transfer {
                from: payer,
                to: page_acc,
                lamports: payer_deficit,
            }
            .invoke()?;
        }
        Allocate {
            account: page_acc,
            space: space as u64,
        }
        .invoke_signed(&[Signer::from(&page_seeds)])?;
        Assign {
            account: page_acc,
            owner: program_id,
        }
        .invoke_signed(&[Signer::from(&page_seeds)])?;
    }

    if subsidy > 0 {
        let new_vault = rent_vault
            .lamports()
            .checked_sub(subsidy)
            .ok_or_else(|| err(AudrenError::Overflow))?;
        let new_page = page_acc
            .lamports()
            .checked_add(subsidy)
            .ok_or_else(|| err(AudrenError::Overflow))?;
        rent_vault.set_lamports(new_vault);
        page_acc.set_lamports(new_page);
    }

    let slot = Clock::get()?.slot;
    let mut d = page_acc.try_borrow_mut()?;
    d[PG_OFF_MAGIC..PG_OFF_MAGIC + 8].copy_from_slice(&magic);
    d[PG_OFF_VERSION] = PROTOCOL_VERSION;
    d[PG_OFF_BUMP] = bump;
    d[PG_OFF_POOL_ID..PG_OFF_POOL_ID + 4].copy_from_slice(&pool_le);
    d[PG_OFF_PAGE_SEQ..PG_OFF_PAGE_SEQ + 8].copy_from_slice(&seq_le);
    d[PG_OFF_CREATED_SLOT..PG_OFF_CREATED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
    Ok(())
}

// =============================================================================
// 0x12 Deposit (Unified Native SOL / SPL / Token-2022 + `user_pre` + optional X-Wing KEM + rollovers)
// =============================================================================

#[inline(never)]
fn ix_deposit(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    // pool_id(4) + flags(1) + amount(8) + user_pre(32) + memo(106) [+ xwing_ct(1,120)]
    const BASE_LEN: usize = 4 + 1 + 8 + 32 + MEMO_ENTRY_WIRE_LEN; // 151 B (152 B w/ tag)
    ensure(data.len() >= BASE_LEN && accounts.len() >= 14, AudrenError::InvalidInstruction)?;

    let (head, tail) = accounts.split_at_mut(14);
    let [depositor, pool_acc, roots_acc, vault_auth, mint_acc, source_account, vault_ata, token_prog, tree_acc, rent_vault, bundle_acc, subroot_acc, memo_acc, sys_prog] =
        head
    else {
        return Err(err(AudrenError::InvalidInstruction));
    };

    ensure(
        depositor.is_signer() && sys_prog.address() == &SYSTEM_PROGRAM_ID,
        AudrenError::InvalidAccount,
    )?;

    let pool_id = read_u32(data, 0);
    let flags = data[4];
    let amount = read_u64(data, 5);
    let user_pre = read_32(data, 13);
    let memo_entry = &data[45..BASE_LEN];

    let has_next_bundle = (flags & DEPOSIT_FLAG_NEXT_BUNDLE) != 0;
    let has_next_memo = (flags & DEPOSIT_FLAG_NEXT_MEMO) != 0;
    let fee_from_amount = (flags & DEPOSIT_FLAG_FEE_FROM_AMOUNT) != 0;
    let native_sol = (flags & DEPOSIT_FLAG_NATIVE_SOL) != 0;
    let separate_rent_payer = (flags & DEPOSIT_FLAG_SEPARATE_RENT_PAYER) != 0;
    let dynamic_memo = (flags & DEPOSIT_FLAG_DYNAMIC_MEMO) != 0;
    let has_kem = (flags & DEPOSIT_FLAG_KEM_CAPSULE) != 0;
    let has_next_kem = (flags & DEPOSIT_FLAG_NEXT_KEM) != 0;

    let expected_len = BASE_LEN + if has_kem { XWING_CT_LEN } else { 0 };
    ensure(
        data.len() == expected_len
            && (!has_next_kem || has_kem)
            && !(separate_rent_payer && fee_from_amount)
            && amount > 0
            && user_pre != [0u8; 32],
        AudrenError::InvalidInstruction,
    )?;
    ensure_canonical_fr(&user_pre)?;

    if dynamic_memo {
        let epk = &memo_entry[2..DYN_MEMO_HEAD_LEN];
        let dyn_mask = &memo_entry[DYN_MEMO_HEAD_LEN..MEMO_ENTRY_WIRE_LEN];
        ensure(
            epk != [0u8; 32] && dyn_mask.iter().any(|&b| b != 0),
            AudrenError::InvalidInstruction,
        )?;
    }

    let kem_ct_opt: Option<&[u8]> = if has_kem {
        let ct = &data[BASE_LEN..expected_len];
        verify_kem_binding(memo_entry, ct)?;
        Some(ct)
    } else {
        None
    };

    let cfg = load_and_verify_pool(program_id, pool_id, pool_acc)?;
    ensure(cfg.paused == PAUSE_OPEN, AudrenError::PoolPaused)?;
    ensure(roots_acc.is_writable(), AudrenError::InvalidAccount)?;
    let (_, epoch_interval, roots_stable_epoch_id) =
        verify_roots_pda_v2(program_id, pool_id, roots_acc)?;

    let pool_le = pool_id.to_le_bytes();
    let exp_va = Address::create_program_address(
        &[VAULT_AUTH_SEED, &pool_le, &[cfg.vault_auth_bump]],
        program_id,
    )
    .map_err(|_| err(AudrenError::InvalidPda))?;
    ensure(vault_auth.address() == &exp_va, AudrenError::InvalidPda)?;
    let rent_bump = verify_tree_pda(program_id, pool_id, tree_acc)?;
    verify_rent_vault(program_id, pool_id, rent_bump, rent_vault)?;

    // Tail order matches `audren-cpi`:
    //   [kem_page?, next_bundle?, next_memo?, next_kem?, rent_payer?, hook_accounts...]
    let extra_cnt = usize::from(has_kem)
        + usize::from(has_next_bundle)
        + usize::from(has_next_memo)
        + usize::from(has_next_kem)
        + usize::from(separate_rent_payer);
    ensure(tail.len() >= extra_cnt, AudrenError::InvalidInstruction)?;
    let (kem_slot, t1) = tail.split_at_mut(usize::from(has_kem));
    let (next_bundle_slot, t2) = t1.split_at_mut(usize::from(has_next_bundle));
    let (next_memo_slot, t3) = t2.split_at_mut(usize::from(has_next_memo));
    let (next_kem_slot, t4) = t3.split_at_mut(usize::from(has_next_kem));
    let (rent_payer_slot, hook_candidates) = t4.split_at_mut(usize::from(separate_rent_payer));

    let rent_payer_acc: &AccountView = if separate_rent_payer {
        let rp = &rent_payer_slot[0];
        ensure(
            rp.is_signer()
                && rp.is_writable()
                && rp.owned_by(&SYSTEM_PROGRAM_ID)
                && rp.is_data_empty()
                && rp.address() != rent_vault.address(),
            AudrenError::InvalidAccount,
        )?;
        rp
    } else {
        depositor
    };

    let mint_info = load_mint_info(mint_acc, token_prog.address())?;
    ensure(!mint_info.has_permanent_delegate, AudrenError::InvalidTokenAccount)?;
    let vault_before = validate_canonical_ata(
        vault_ata,
        token_prog.address(),
        mint_acc.address(),
        vault_auth.address(),
    )?;

    let committed_amount = if native_sol {
        ensure(
            mint_acc.address() == &WSOL_MINT && token_prog.address() == &SPL_TOKEN_ID,
            AudrenError::InvalidTokenAccount,
        )?;
        ensure(source_account.address() == depositor.address(), AudrenError::InvalidAccount)?;

        let net_sol = if fee_from_amount {
            // `fee_from_amount` deducts live rent fees on-chain; require `DEPOSIT_FLAG_DYNAMIC_MEMO`
            // so the stored memo always carries the exact on-chain `committed_amount` even if pool
            // fees or Rent sysvar change while the transaction is in flight.
            ensure(dynamic_memo, AudrenError::InvalidInstruction)?;
            let fee = deterministic_deposit_rent_fee(&cfg, has_kem)?;
            let net = amount
                .checked_sub(fee)
                .ok_or_else(|| err(AudrenError::InvalidInstruction))?;
            ensure(net > 0, AudrenError::InvalidInstruction)?;
            if fee > 0 {
                Transfer {
                    from: depositor,
                    to: rent_vault,
                    lamports: fee,
                }
                .invoke()?;
            }
            net
        } else {
            amount
        };

        let pre_lamports = vault_ata.lamports();
        Transfer {
            from: depositor,
            to: vault_ata,
            lamports: net_sol,
        }
        .invoke()?;

        let sync_data = [TOKEN_IX_SYNC_NATIVE];
        let sync_metas = [InstructionAccount::writable(vault_ata.address())];
        let sync_ix = InstructionView {
            program_id: token_prog.address(),
            accounts: &sync_metas,
            data: &sync_data,
        };
        invoke_signed(&sync_ix, &[&*vault_ata], &[])?;

        let vault_after = validate_token_account(
            vault_ata,
            token_prog.address(),
            mint_acc.address(),
            vault_auth.address(),
            true,
        )?;
        let expected_lamports = pre_lamports
            .checked_add(net_sol)
            .ok_or_else(|| err(AudrenError::Overflow))?;
        let min_vault_after = vault_before
            .checked_add(net_sol)
            .ok_or_else(|| err(AudrenError::Overflow))?;
        ensure(
            vault_ata.lamports() == expected_lamports && vault_after >= min_vault_after,
            AudrenError::CustodyInvariantViolated,
        )?;

        if !fee_from_amount {
            collect_rent_fee(rent_payer_acc, rent_vault, &cfg, 1, 0, u64::from(has_kem))?;
        }
        net_sol
    } else {
        ensure(!fee_from_amount, AudrenError::InvalidInstruction)?;
        // Note: all program-owned PDAs are also filtered automatically inside `invoke_token_transfer_checked`.
        let blocked = [
            pool_acc.address(),
            roots_acc.address(),
            vault_auth.address(),
            tree_acc.address(),
            rent_vault.address(),
            rent_payer_acc.address(),
        ];
        invoke_token_transfer_checked(
            program_id,
            vault_auth.address(),
            token_prog,
            source_account,
            mint_acc,
            vault_ata,
            depositor,
            amount,
            mint_info,
            hook_candidates,
            &blocked,
            &[],
        )?;

        let vault_after = validate_token_account(
            vault_ata,
            token_prog.address(),
            mint_acc.address(),
            vault_auth.address(),
            true,
        )?;
        ensure(vault_after > vault_before, AudrenError::CustodyInvariantViolated)?;
        let net_received = vault_after - vault_before;

        // A static memo encrypts `amount` off-chain; if a Token-2022 mint deducted a TransferFee
        // (`net_received != amount`), committing `net_received` with a static memo would make the
        // deposited note unrecoverable on wallet scan. Fee-on-transfer mints MUST set
        // `DEPOSIT_FLAG_DYNAMIC_MEMO` so on-chain `AUD1DYN1 || net_received || mint` stamping runs.
        if !dynamic_memo {
            ensure(net_received == amount, AudrenError::SlippageExceeded)?;
        }

        collect_rent_fee(rent_payer_acc, rent_vault, &cfg, 1, 0, u64::from(has_kem))?;
        net_received
    };

    let now = Clock::get()?.slot;
    let target_stable_epoch_id = (now / epoch_interval).max(roots_stable_epoch_id);
    let bundle_index = {
        let td = tree_acc.try_borrow()?;
        read_u64(&td, TR_OFF_NEXT_BUNDLE)
    };
    ensure(bundle_index < MAX_BUNDLES, AudrenError::PoolFull)?;

    let mut mint_32 = [0u8; 32];
    mint_32.copy_from_slice(mint_acc.address().as_ref());
    let asset_id = derive_asset_id(&mint_32);
    let bundle_leaf = compute_deposit_bundle(&user_pre, &asset_id, committed_amount, bundle_index)?;

    let forest_res = append_bundle_in_place(
        program_id,
        pool_id,
        target_stable_epoch_id,
        tree_acc,
        bundle_acc,
        next_bundle_slot.first_mut(),
        subroot_acc,
        &bundle_leaf,
        now,
    )?;

    let kem_index = if let Some(ct) = kem_ct_opt {
        append_kem_capsule(
            program_id,
            pool_id,
            tree_acc,
            &mut kem_slot[0],
            next_kem_slot.first_mut(),
            ct,
            now,
        )?
    } else {
        MEMO_INDEX_NONE
    };

    let mut stamped_buf = [0u8; MEMO_ENTRY_WIRE_LEN];
    let final_memo: &[u8] = if dynamic_memo {
        stamped_buf[0..DYN_MEMO_HEAD_LEN].copy_from_slice(&memo_entry[0..DYN_MEMO_HEAD_LEN]);
        stamped_buf[DYN_MEMO_HEAD_LEN..DYN_MEMO_HEAD_LEN + 8].copy_from_slice(&DYN_MEMO_MAGIC);
        stamped_buf[DYN_MEMO_HEAD_LEN + 8..DYN_MEMO_HEAD_LEN + 16]
            .copy_from_slice(&committed_amount.to_le_bytes());
        stamped_buf[DYN_MEMO_HEAD_LEN + 16..DYN_MEMO_HEAD_LEN + 48].copy_from_slice(&mint_32);
        let mut i = 0;
        while i < MEMO_CT_LEN {
            stamped_buf[DYN_MEMO_HEAD_LEN + i] ^= memo_entry[DYN_MEMO_HEAD_LEN + i];
            i += 1;
        }
        &stamped_buf
    } else {
        memo_entry
    };

    let meta_flags = (if dynamic_memo { MEMO_META_FLAG_DYNAMIC } else { 0 })
        | (if has_kem { MEMO_META_FLAG_HAS_KEM } else { 0 });
    let meta = MemoMeta {
        bundle_index: u32::try_from(forest_res.bundle_index)
            .map_err(|_| err(AudrenError::Overflow))?,
        sibling_index: MEMO_INDEX_NONE,
        kem_index,
        bundle_kind: BUNDLE_KIND_DEPOSIT,
        slot_in_bundle: 0,
        flags: meta_flags,
        reserved: 0,
    };
    append_memo_with_meta(
        program_id,
        pool_id,
        tree_acc,
        memo_acc,
        next_memo_slot.first_mut(),
        final_memo,
        meta,
        now,
    )?;

    update_global_root_history_v2(
        program_id,
        pool_id,
        cfg.vk_id,
        roots_acc,
        &forest_res,
        now,
        None,
    )
}

// =============================================================================
// 0x13 RegisterKemKey (Permissionless, idempotent, pause-exempt 1,248 B KemKeyRegistry)
// =============================================================================

/// Validate FIPS 203 ML-KEM-768 encapsulation key (`data[0..1184]`, 768 12-bit coeffs < 3329,
/// non-zero 32 B seed) and RFC 7748 contributory X25519 public key (`data[1184..1216]`, rejecting
/// all Curve25519 small-order points after masking bit 255).
#[inline(never)]
fn validate_xwing_pk_onchain(pk: &[u8]) -> ProgramResult {
    // 1. FIPS 203 §7.2 ML-KEM-768 encapsulation key modulus check: all 768 12-bit coeffs < 3329
    let mut i = 0usize;
    while i < 1_152 {
        let b0 = pk[i] as u16;
        let b1 = pk[i + 1] as u16;
        let b2 = pk[i + 2] as u16;
        let c0 = b0 | ((b1 & 0x0f) << 8);
        let c1 = (b1 >> 4) | (b2 << 4);
        ensure(c0 < 3_329 && c1 < 3_329, AudrenError::InvalidInstruction)?;
        i += 3;
    }
    // Non-zero ML-KEM matrix seed `rho` (`1152..1184`)
    ensure(pk[1_152..1_184].iter().any(|&b| b != 0), AudrenError::InvalidInstruction)?;

    // 2. X25519 contributory point check (`1184..1216`): reject all 7 masked small-order points
    let mut x = [0u8; 32];
    x.copy_from_slice(&pk[1_184..1_216]);
    x[31] &= 0x7f;
    const LOW_ORDER_X25519: [[u8; 32]; 7] = [
        [0u8; 32],
        [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
    ];
    let mut k = 0usize;
    while k < LOW_ORDER_X25519.len() {
        ensure(x != LOW_ORDER_X25519[k], AudrenError::InvalidInstruction)?;
        k += 1;
    }
    Ok(())
}

#[inline(never)]
fn ix_register_kem_key(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    ensure(data.len() == REGISTER_KEM_KEY_DATA_LEN, AudrenError::InvalidInstruction)?;
    let [payer, registry_acc, sys_prog, ..] = accounts else {
        return Err(err(AudrenError::InvalidInstruction));
    };
    ensure(
        payer.is_signer()
            && payer.is_writable()
            && registry_acc.is_writable()
            && sys_prog.address() == &SYSTEM_PROGRAM_ID,
        AudrenError::InvalidAccount,
    )?;

    // Reject malformed ML-KEM-768 keys or non-contributory X25519 trailing 32-byte keys
    validate_xwing_pk_onchain(data)?;

    let pk_hash = sha256_v(&[data]);
    let (exp_pda, bump) = kem_key_registry_pda(program_id, &pk_hash);
    ensure(registry_acc.address() == &exp_pda, AudrenError::InvalidPda)?;

    // Idempotent fast path
    if registry_acc.owned_by(program_id) {
        let d = registry_acc.try_borrow()?;
        ensure(
            d.len() == KEM_KEY_REGISTRY_LEN
                && d[KR_OFF_MAGIC..KR_OFF_MAGIC + 8] == KEM_KEY_MAGIC
                && d[KR_OFF_VERSION] == PROTOCOL_VERSION
                && d[KR_OFF_BUMP] == bump
                && &d[KR_OFF_XWING_PK..KEM_KEY_REGISTRY_LEN] == data,
            AudrenError::InvalidAccount,
        )?;
        return Ok(());
    }

    let b_arr = [bump];
    create_pda_safe(
        payer,
        registry_acc,
        sys_prog,
        KEM_KEY_REGISTRY_LEN,
        program_id,
        &[Seed::from(KEM_KEY_SEED), Seed::from(&pk_hash), Seed::from(&b_arr)],
    )?;

    let mut d = registry_acc.try_borrow_mut()?;
    d[KR_OFF_MAGIC..KR_OFF_MAGIC + 8].copy_from_slice(&KEM_KEY_MAGIC);
    d[KR_OFF_VERSION] = PROTOCOL_VERSION;
    d[KR_OFF_BUMP] = bump;
    d[KR_OFF_XWING_PK..KEM_KEY_REGISTRY_LEN].copy_from_slice(data);
    Ok(())
}

// =============================================================================
// 0x14 Transact (2-in -> 0..=3-out, 0..=2 X-Wing KEMs, verified SiblingRecord, all 5 rollovers, WSOL unwrap)
// =============================================================================

struct TransactOutflowCtx {
    public_asset_id: [u8; 32],
    recipient_key: [u8; 32],
    relayer_fee_key: [u8; 32],
    spl_mint_info: Option<MintInfo>,
    vault_before: u64,
    unwrap_bump: Option<u8>,
}

#[inline(never)]
fn ix_transact(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    // Fixed body (411 B, 412 B w/ tag):
    //   pool_id(4) + vk_id(1) + output_mask(1) + asset_mode(1)
    //   + rollover_flags(1) + kem_mask(1) + root_ring_kind(1) + root_ring_idx(1)
    //   + proof_192(192) + nf0(32) + nf1(32) + cm0(32) + cm1(32) + cm2(32) + b_inner(32)
    //   + public_amount_out(8) + relayer_fee_amount(8)
    // Trailing:
    //   + memos(num_outputs * 106) + kem_capsules(num_kems * 1,120)
    const FIXED_LEN: usize = 11 + GROTH16_PROOF_LEN + 32 * 6 + 8 + 8; // 411 B
    const _: () = assert!(FIXED_LEN == 411);
    ensure(data.len() >= FIXED_LEN && accounts.len() >= 13, AudrenError::InvalidInstruction)?;

    let (head, tail) = accounts.split_at_mut(13);
    let [payer, pool_acc, roots_acc, nf0_acc, nf1_acc, tree_acc, rent_vault, bundle_acc, sibling_acc, subroot_acc, memo_acc, nf_page_acc, sys_prog] =
        head
    else {
        return Err(err(AudrenError::InvalidInstruction));
    };

    ensure(
        payer.is_signer() && sys_prog.address() == &SYSTEM_PROGRAM_ID,
        AudrenError::InvalidAccount,
    )?;

    let pool_id = read_u32(data, 0);
    let vk_id = data[4];
    let output_mask = data[5];
    let asset_mode = data[6];
    let rollover_flags = data[7];
    let kem_mask = data[8];
    let root_ring_kind = data[9];
    let root_ring_idx = data[10];
    let proof_192: &[u8; GROTH16_PROOF_LEN] =
        data[11..11 + GROTH16_PROOF_LEN].try_into().unwrap();
    let nf0 = read_32(data, 203);
    let nf1 = read_32(data, 235);
    let cm0 = read_32(data, 267);
    let cm1 = read_32(data, 299);
    let cm2 = read_32(data, 331);
    let b_inner = read_32(data, 363);
    let public_amount_out = read_u64(data, 395);
    let relayer_fee_amount = read_u64(data, 403);

    let has_next_memo = (rollover_flags & TRANSACT_FLAG_NEXT_MEMO) != 0;
    let has_next_kem = (rollover_flags & TRANSACT_FLAG_NEXT_KEM) != 0;
    let has_next_nf = (rollover_flags & TRANSACT_FLAG_NEXT_NF) != 0;
    let unwrap_wsol = (rollover_flags & WITHDRAW_FLAG_UNWRAP_WSOL) != 0;
    let has_next_bundle = (rollover_flags & TRANSACT_FLAG_NEXT_BUNDLE) != 0;
    let has_next_sibling = (rollover_flags & TRANSACT_FLAG_NEXT_SIBLING) != 0;

    let num_outputs = output_mask.count_ones() as usize;
    let num_kems = kem_mask.count_ones() as usize;
    let memos_len = num_outputs * MEMO_ENTRY_WIRE_LEN;
    let kems_len = num_kems * XWING_CT_LEN;

    ensure(
        (output_mask & !0b111) == 0
            && (kem_mask & !output_mask) == 0
            && num_kems <= 2
            && (rollover_flags & !TRANSACT_ALLOWED_FLAGS) == 0
            && (!has_next_kem || num_kems >= 1)
            && (output_mask != 0
                || (!has_next_memo && !has_next_kem && !has_next_bundle && !has_next_sibling))
            && (!unwrap_wsol || (asset_mode == ASSET_MODE_PUBLIC && public_amount_out > 0))
            && nf0 != [0u8; 32]
            && data.len() == FIXED_LEN + memos_len + kems_len,
        AudrenError::InvalidInstruction,
    )?;

    let cms = [cm0, cm1, cm2];
    for (idx, cm) in cms.iter().enumerate() {
        let active = (output_mask & (1 << idx)) != 0;
        ensure(active == (*cm != [0u8; 32]), AudrenError::InvalidInstruction)?;
    }
    ensure((output_mask != 0) == (b_inner != [0u8; 32]), AudrenError::InvalidInstruction)?;

    ensure_canonical_fr(&nf0)?;
    ensure_canonical_fr(&nf1)?;
    ensure_canonical_fr(&cm0)?;
    ensure_canonical_fr(&cm1)?;
    ensure_canonical_fr(&cm2)?;
    ensure_canonical_fr(&b_inner)?;

    let memos_bytes = &data[FIXED_LEN..FIXED_LEN + memos_len];
    let kems_bytes = &data[FIXED_LEN + memos_len..];

    if num_kems > 0 {
        let mut m_cursor = 0usize;
        let mut k_cursor = 0usize;
        for idx in 0..3 {
            if (output_mask & (1 << idx)) != 0 {
                let memo = &memos_bytes[m_cursor..m_cursor + MEMO_ENTRY_WIRE_LEN];
                m_cursor += MEMO_ENTRY_WIRE_LEN;
                if (kem_mask & (1 << idx)) != 0 {
                    let ct = &kems_bytes[k_cursor..k_cursor + XWING_CT_LEN];
                    k_cursor += XWING_CT_LEN;
                    verify_kem_binding(memo, ct)?;
                }
            }
        }
    }

    let cfg = load_and_verify_pool(program_id, pool_id, pool_acc)?;
    let is_full_public_exit =
        asset_mode == ASSET_MODE_PUBLIC && output_mask == 0 && public_amount_out > 0;
    ensure(
        cfg.paused == PAUSE_OPEN || (cfg.paused == PAUSE_SOFT && is_full_public_exit),
        AudrenError::PoolPaused,
    )?;
    ensure(vk_id == cfg.vk_id, AudrenError::InvalidVkId)?;
    if num_outputs > 0 {
        ensure(roots_acc.is_writable(), AudrenError::InvalidAccount)?;
    }

    let now = Clock::get()?.slot;
    ensure(vk_id == cfg.vk_id, AudrenError::InvalidVkId)?;
    let a_global_48 = verify_and_load_global_root_v2(
        program_id,
        pool_id,
        vk_id,
        roots_acc,
        root_ring_kind,
        root_ring_idx,
    )?;
    let (_, epoch_interval, roots_stable_epoch_id) =
        verify_roots_pda_v2(program_id, pool_id, roots_acc)?;
    let rent_bump = verify_tree_pda(program_id, pool_id, tree_acc)?;
    verify_rent_vault(program_id, pool_id, rent_bump, rent_vault)?;
    let pool_le = pool_id.to_le_bytes();

    // Split tail in exact `audren-cpi` order:
    //   outflow(0|7|8) || kem_page? || next_bundle? || next_sibling? || next_memo? || next_kem? || next_nf? || hooks
    let outflow_len = match asset_mode {
        ASSET_MODE_PRIVATE => 0usize,
        ASSET_MODE_PUBLIC => {
            if unwrap_wsol { 8 } else { 7 }
        }
        _ => return Err(err(AudrenError::InvalidInstruction)),
    };
    let has_kem_page = num_kems > 0;
    let roll_cnt = usize::from(has_kem_page)
        + usize::from(has_next_bundle)
        + usize::from(has_next_sibling)
        + usize::from(has_next_memo)
        + usize::from(has_next_kem)
        + usize::from(has_next_nf);
    ensure(tail.len() >= outflow_len + roll_cnt, AudrenError::InvalidInstruction)?;
    let (outflow_tail, after_outflow) = tail.split_at_mut(outflow_len);
    let (kem_and_roll, hook_candidates) = after_outflow.split_at_mut(roll_cnt);

    let has_nf1 = nf1 != [0u8; 32];
    let total_outflow = public_amount_out
        .checked_add(relayer_fee_amount)
        .ok_or_else(|| err(AudrenError::Overflow))?;

    let TransactOutflowCtx {
        public_asset_id,
        recipient_key,
        relayer_fee_key,
        spl_mint_info,
        vault_before,
        unwrap_bump,
    } = validate_transact_outflow(
        program_id,
        pool_id,
        &cfg,
        asset_mode,
        unwrap_wsol,
        public_amount_out,
        relayer_fee_amount,
        total_outflow,
        has_nf1,
        &nf0,
        nf0_acc,
        nf1_acc,
        outflow_tail,
        now,
    )?;

    let raw_ctx = sha256_v(&[
        CTX_DOMAIN_TRANSACT,
        program_id.as_ref(),
        &pool_le,
        &[vk_id, output_mask, kem_mask, asset_mode, u8::from(unwrap_wsol)],
        &recipient_key,
        &relayer_fee_key,
        &public_asset_id,
        &public_amount_out.to_le_bytes(),
        &relayer_fee_amount.to_le_bytes(),
        memos_bytes,
    ]);
    let ctx_hash = mask_to_fr_be(raw_ctx);

    let mut direct_scalars = [[0u8; 32]; DIRECT_SCALAR_INPUTS];
    direct_scalars[0] = nf0;
    direct_scalars[1] = nf1;
    direct_scalars[2] = cm0;
    direct_scalars[3] = cm1;
    direct_scalars[4] = cm2;
    direct_scalars[5] = b_inner;
    direct_scalars[9] = public_asset_id;
    direct_scalars[14] = pack_public_amounts_mode_be32(public_amount_out, relayer_fee_amount, false);
    direct_scalars[15] = ctx_hash;

    verify_joinsplit_proof_192(vk_id, proof_192, &a_global_48, &direct_scalars)?;

    create_nullifier_pda(program_id, payer, nf0_acc, sys_prog, pool_id, &nf0)?;
    if has_nf1 {
        create_nullifier_pda(program_id, payer, nf1_acc, sys_prog, pool_id, &nf1)?;
    }

    let (kem_page_slot, r1) = kem_and_roll.split_at_mut(usize::from(has_kem_page));
    let (bundle_roll_slot, r2) = r1.split_at_mut(usize::from(has_next_bundle));
    let (sib_roll_slot, r3) = r2.split_at_mut(usize::from(has_next_sibling));
    let (memo_roll_slot, r4) = r3.split_at_mut(usize::from(has_next_memo));
    let (kem_roll_slot, nf_roll_slot) = r4.split_at_mut(usize::from(has_next_kem));

    append_nullifier_prefix(
        program_id,
        pool_id,
        tree_acc,
        nf_page_acc,
        if has_next_nf { nf_roll_slot.first_mut() } else { None },
        &nf0,
        now,
    )?;
    if has_nf1 {
        append_nullifier_prefix(
            program_id,
            pool_id,
            tree_acc,
            nf_page_acc,
            if has_next_nf { nf_roll_slot.first_mut() } else { None },
            &nf1,
            now,
        )?;
    }

    if num_outputs > 0 {
        let sib_rec = SiblingRecord::Transact { cm0, cm1, cm2, nf0 };
        let sibling_index = append_sibling_record(
            program_id,
            pool_id,
            tree_acc,
            sibling_acc,
            sib_roll_slot.first_mut(),
            &sib_rec,
            now,
        )?;
        let target_stable_epoch_id = (now / epoch_interval).max(roots_stable_epoch_id);
        let forest_res = append_bundle_in_place(
            program_id,
            pool_id,
            target_stable_epoch_id,
            tree_acc,
            bundle_acc,
            bundle_roll_slot.first_mut(),
            subroot_acc,
            &b_inner,
            now,
        )?;
        let bundle_index_u32 = u32::try_from(forest_res.bundle_index)
            .map_err(|_| err(AudrenError::Overflow))?;

        let mut m_cursor = 0usize;
        let mut k_cursor = 0usize;
        for idx in 0..3 {
            if (output_mask & (1 << idx)) != 0 {
                let memo_entry = &memos_bytes[m_cursor..m_cursor + MEMO_ENTRY_WIRE_LEN];
                m_cursor += MEMO_ENTRY_WIRE_LEN;
                let has_slot_kem = (kem_mask & (1 << idx)) != 0;
                let kem_index = if has_slot_kem {
                    let ct = &kems_bytes[k_cursor..k_cursor + XWING_CT_LEN];
                    k_cursor += XWING_CT_LEN;
                    append_kem_capsule(
                        program_id,
                        pool_id,
                        tree_acc,
                        &mut kem_page_slot[0],
                        if has_next_kem { kem_roll_slot.first_mut() } else { None },
                        ct,
                        now,
                    )?
                } else {
                    MEMO_INDEX_NONE
                };
                let meta = MemoMeta {
                    bundle_index: bundle_index_u32,
                    sibling_index,
                    kem_index,
                    bundle_kind: BUNDLE_KIND_TRANSACT,
                    slot_in_bundle: idx as u8,
                    flags: MEMO_META_FLAG_HAS_SIBLING
                        | (if has_slot_kem { MEMO_META_FLAG_HAS_KEM } else { 0 }),
                    reserved: 0,
                };
                append_memo_with_meta(
                    program_id,
                    pool_id,
                    tree_acc,
                    memo_acc,
                    if has_next_memo { memo_roll_slot.first_mut() } else { None },
                    memo_entry,
                    meta,
                    now,
                )?;
            }
        }

        update_global_root_history_v2(
            program_id,
            pool_id,
            cfg.vk_id,
            roots_acc,
            &forest_res,
            now,
            if root_ring_kind == ROOT_RING_SLOT {
                Some(root_ring_idx)
            } else {
                None
            },
        )?;
    }

    if cfg.paused == PAUSE_OPEN {
        let num_nfs = if has_nf1 { 2u64 } else { 1u64 };
        collect_rent_fee(
            payer,
            rent_vault,
            &cfg,
            num_outputs as u64,
            num_nfs,
            num_kems as u64,
        )?;
    }

    if asset_mode == ASSET_MODE_PUBLIC {
        let vault_auth = &outflow_tail[0];
        let mint_acc = &outflow_tail[1];
        let vault_ata = &outflow_tail[2];
        let token_prog = &outflow_tail[3];
        let recipient_acc = &outflow_tail[4];
        let relayer_fee_acc = &outflow_tail[5];
        let vault_guard_acc = &outflow_tail[6];
        let vab = [cfg.vault_auth_bump];
        let va_seeds = [Seed::from(VAULT_AUTH_SEED), Seed::from(&pool_le), Seed::from(&vab)];
        if unwrap_wsol {
            let unwrap_acc = &outflow_tail[7];
            let ub = unwrap_bump.ok_or_else(|| err(AudrenError::InvalidPda))?;
            unwrap_wsol_and_payout(
                pool_id,
                &nf0,
                ub,
                payer,
                sys_prog,
                vault_auth,
                mint_acc,
                vault_ata,
                recipient_acc,
                relayer_fee_acc,
                token_prog,
                unwrap_acc,
                public_amount_out,
                relayer_fee_amount,
                &[Signer::from(&va_seeds)],
            )?;
        } else {
            let mi = spl_mint_info.unwrap();
            let blocked = [
                payer.address(),
                pool_acc.address(),
                roots_acc.address(),
                nf0_acc.address(),
                if has_nf1 { nf1_acc.address() } else { nf0_acc.address() },
                tree_acc.address(),
                rent_vault.address(),
                vault_auth.address(),
                vault_guard_acc.address(),
            ];
            invoke_token_transfer_checked(
                program_id,
                vault_auth.address(),
                token_prog,
                vault_ata,
                mint_acc,
                recipient_acc,
                vault_auth,
                public_amount_out,
                mi,
                hook_candidates,
                &blocked,
                &[Signer::from(&va_seeds)],
            )?;
            if relayer_fee_amount > 0 {
                invoke_token_transfer_checked(
                    program_id,
                    vault_auth.address(),
                    token_prog,
                    vault_ata,
                    mint_acc,
                    relayer_fee_acc,
                    vault_auth,
                    relayer_fee_amount,
                    mi,
                    hook_candidates,
                    &blocked,
                    &[Signer::from(&va_seeds)],
                )?;
            }
            let vault_after = validate_token_account(
                vault_ata,
                token_prog.address(),
                mint_acc.address(),
                vault_auth.address(),
                true,
            )?;
            ensure(
                vault_before.checked_sub(vault_after) == Some(total_outflow),
                AudrenError::CustodyInvariantViolated,
            )?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn validate_transact_outflow(
    program_id: &Address,
    pool_id: u32,
    cfg: &PoolConfig,
    asset_mode: u8,
    unwrap_wsol: bool,
    public_amount_out: u64,
    relayer_fee_amount: u64,
    total_outflow: u64,
    has_nf1: bool,
    nf0: &[u8; 32],
    nf0_acc: &AccountView,
    nf1_acc: &AccountView,
    outflow_tail: &mut [AccountView],
    now: u64,
) -> Result<TransactOutflowCtx, ProgramError> {
    let pool_le = pool_id.to_le_bytes();
    match asset_mode {
        ASSET_MODE_PRIVATE => {
            ensure(total_outflow == 0, AudrenError::InvalidInstruction)?;
            Ok(TransactOutflowCtx {
                public_asset_id: [0u8; 32],
                recipient_key: [0u8; 32],
                relayer_fee_key: [0u8; 32],
                spl_mint_info: None,
                vault_before: 0,
                unwrap_bump: None,
            })
        }
        ASSET_MODE_PUBLIC => {
            ensure(public_amount_out > 0, AudrenError::InvalidInstruction)?;
            let (mint_key, bal, mi) = {
                let vault_auth = &outflow_tail[0];
                let mint_acc = &outflow_tail[1];
                let vault_ata = &outflow_tail[2];
                let token_prog = &outflow_tail[3];
                let exp_va = Address::create_program_address(
                    &[VAULT_AUTH_SEED, &pool_le, &[cfg.vault_auth_bump]],
                    program_id,
                )
                .map_err(|_| err(AudrenError::InvalidPda))?;
                ensure(vault_auth.address() == &exp_va, AudrenError::InvalidPda)?;
                let mi = load_mint_info(mint_acc, token_prog.address())?;
                let bal = validate_canonical_ata(
                    vault_ata,
                    token_prog.address(),
                    mint_acc.address(),
                    vault_auth.address(),
                )?;
                ensure(bal >= total_outflow, AudrenError::InsufficientVaultBalance)?;
                (*mint_acc.address(), bal, mi)
            };
            check_and_record_vault_guard(
                program_id,
                pool_id,
                &mint_key,
                &mut outflow_tail[6],
                total_outflow,
                now,
            )?;
            let vault_auth = &outflow_tail[0];
            let mint_acc = &outflow_tail[1];
            let vault_ata = &outflow_tail[2];
            let token_prog = &outflow_tail[3];
            let recipient_acc = &outflow_tail[4];
            let relayer_fee_acc = &outflow_tail[5];
            let vault_guard_acc = &outflow_tail[6];
            ensure(
                recipient_acc.address() != vault_ata.address()
                    && recipient_acc.address() != vault_auth.address()
                    && recipient_acc.address() != vault_guard_acc.address()
                    && recipient_acc.address() != nf0_acc.address()
                    && (!has_nf1 || recipient_acc.address() != nf1_acc.address())
                    && recipient_acc.address() != program_id
                    && !recipient_acc.owned_by(program_id),
                AudrenError::InvalidAccount,
            )?;
            let unwrap_bump = if unwrap_wsol {
                ensure(
                    mint_acc.address() == &WSOL_MINT && token_prog.address() == &SPL_TOKEN_ID,
                    AudrenError::InvalidTokenAccount,
                )?;
                let unwrap_acc = &outflow_tail[7];
                let (exp_unwrap, bump) = unwrap_pda(program_id, pool_id, nf0);
                ensure(unwrap_acc.address() == &exp_unwrap, AudrenError::InvalidPda)?;
                ensure(
                    unwrap_acc.is_writable()
                        && unwrap_acc.owned_by(&SYSTEM_PROGRAM_ID)
                        && unwrap_acc.is_data_empty(),
                    AudrenError::InvalidAccount,
                )?;
                ensure(
                    recipient_acc.is_writable() && recipient_acc.address() != unwrap_acc.address(),
                    AudrenError::InvalidAccount,
                )?;
                if let Some(rec_snap) = token_account_security(recipient_acc) {
                    ensure(
                        rec_snap.owner != *vault_auth.address(),
                        AudrenError::InvalidAccount,
                    )?;
                }
                if relayer_fee_amount > 0 {
                    ensure(
                        relayer_fee_acc.is_writable()
                            && relayer_fee_acc.address() != unwrap_acc.address()
                            && relayer_fee_acc.address() != vault_auth.address()
                            && relayer_fee_acc.address() != vault_ata.address()
                            && relayer_fee_acc.address() != vault_guard_acc.address()
                            && relayer_fee_acc.address() != nf0_acc.address()
                            && (!has_nf1 || relayer_fee_acc.address() != nf1_acc.address())
                            && relayer_fee_acc.address() != program_id
                            && !relayer_fee_acc.owned_by(program_id),
                        AudrenError::InvalidAccount,
                    )?;
                    if let Some(fee_snap) = token_account_security(relayer_fee_acc) {
                        ensure(
                            fee_snap.owner != *vault_auth.address(),
                            AudrenError::InvalidAccount,
                        )?;
                    }
                }
                Some(bump)
            } else {
                let rec_snap = token_account_security(recipient_acc)
                    .ok_or_else(|| err(AudrenError::InvalidTokenAccount))?;
                ensure(
                    recipient_acc.is_writable()
                        && rec_snap.token_program == *token_prog.address()
                        && rec_snap.mint == *mint_acc.address()
                        && rec_snap.owner != *vault_auth.address(),
                    AudrenError::InvalidAccount,
                )?;
                ensure(!rec_snap.is_frozen, AudrenError::InvalidTokenAccount)?;
                if relayer_fee_amount > 0 {
                    ensure(
                        relayer_fee_acc.address() != vault_ata.address()
                            && relayer_fee_acc.address() != vault_auth.address()
                            && relayer_fee_acc.address() != vault_guard_acc.address()
                            && relayer_fee_acc.address() != nf0_acc.address()
                            && (!has_nf1 || relayer_fee_acc.address() != nf1_acc.address())
                            && relayer_fee_acc.address() != program_id
                            && !relayer_fee_acc.owned_by(program_id),
                        AudrenError::InvalidAccount,
                    )?;
                    let fee_snap = token_account_security(relayer_fee_acc)
                        .ok_or_else(|| err(AudrenError::InvalidTokenAccount))?;
                    ensure(
                        relayer_fee_acc.is_writable()
                            && fee_snap.token_program == *token_prog.address()
                            && fee_snap.mint == *mint_acc.address()
                            && fee_snap.owner != *vault_auth.address(),
                        AudrenError::InvalidAccount,
                    )?;
                    ensure(!fee_snap.is_frozen, AudrenError::InvalidTokenAccount)?;
                }
                None
            };
            let mut m32 = [0u8; 32];
            m32.copy_from_slice(mint_acc.address().as_ref());
            let mut rk = [0u8; 32];
            rk.copy_from_slice(recipient_acc.address().as_ref());
            let mut fk = [0u8; 32];
            if relayer_fee_amount > 0 {
                fk.copy_from_slice(relayer_fee_acc.address().as_ref());
            }
            Ok(TransactOutflowCtx {
                public_asset_id: derive_asset_id(&m32),
                recipient_key: rk,
                relayer_fee_key: fk,
                spl_mint_info: Some(mi),
                vault_before: bal,
                unwrap_bump,
            })
        }
        _ => Err(err(AudrenError::InvalidInstruction)),
    }
}

// =============================================================================
// 0x15 ExecViaEscrow (Protocol-Neutral DeFi CPI Firewall + Verified Exec Bundle + Relayer-Safe Rollovers + Optional X-Wing)
// =============================================================================

#[inline(never)]
fn ix_exec_via_escrow(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    // Base header (622 B, 623 B w/ tag):
    //   pool_id(4) + vk_id(1) + escrow_shard(1) + change_mask(1) + flags(1)
    //   + root_ring_kind(1) + root_ring_idx(1)
    //   + proof(192) + nf0(32) + nf1(32) + cm0(32) + cm1(32) + exec_pre(32) + out_pre(32) + rfd_pre(32)
    //   + amount_in(8) + min_amount_out(8) + relayer_fee_amount(8)
    //   + out_stealth_owner(32) + out_blinding(32) + dyn_memo_head(34) + dyn_mask_72(72)
    //   + router_ix_len(2)
    // Optional extension suffix (iff EXEC_FLAG_EXTENDED):
    //   + ext_flags(1) [+ router_accounts_count(1) iff EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS]
    // Trailing:
    //   + router_ix_data(router_ix_len) + change_memos(num_changes * 106) [+ out_kem_ct(1,120)]
    const HEADER_LEN: usize =
        10 + GROTH16_PROOF_LEN + 32 * 7 + 8 * 3 + 32 + 32 + DYN_MEMO_HEAD_LEN + MEMO_CT_LEN + 2;
    const _: () = assert!(HEADER_LEN == 622);
    ensure(accounts.len() >= 15 && data.len() >= HEADER_LEN, AudrenError::InvalidInstruction)?;

    let (head, rest) = accounts.split_at_mut(15);
    let [payer, pool_acc, roots_acc, nf0_acc, nf1_acc, tree_acc, rent_vault, bundle_acc, sibling_acc, subroot_acc, memo_acc, nf_page_acc, escrow_acc, router_prog, sys_prog] =
        head
    else {
        return Err(err(AudrenError::InvalidInstruction));
    };

    ensure(
        payer.is_signer() && sys_prog.address() == &SYSTEM_PROGRAM_ID,
        AudrenError::InvalidAccount,
    )?;

    let pool_id = read_u32(data, 0);
    let vk_id = data[4];
    let escrow_shard = data[5];
    let change_mask = data[6];
    let flags = data[7];
    let root_ring_kind = data[8];
    let root_ring_idx = data[9];
    let proof_192: &[u8; GROTH16_PROOF_LEN] =
        data[10..10 + GROTH16_PROOF_LEN].try_into().unwrap();
    let nf0 = read_32(data, 202);
    let nf1 = read_32(data, 234);
    let cm0 = read_32(data, 266);
    let cm1 = read_32(data, 298);
    let exec_pre = read_32(data, 330);
    let out_pre = read_32(data, 362);
    let rfd_pre = read_32(data, 394);
    let amount_in = read_u64(data, 426);
    let min_amount_out = read_u64(data, 434);
    let relayer_fee_amount = read_u64(data, 442);
    let out_stealth_owner = read_32(data, 450);
    let out_blinding = read_32(data, 482);
    let dyn_memo_head = &data[514..514 + DYN_MEMO_HEAD_LEN];
    let dyn_mask_72 = &data[548..548 + MEMO_CT_LEN];
    let router_ix_len = read_u16(data, 620) as usize;

    let num_changes = (change_mask & 1).count_ones() as usize
        + ((change_mask >> 1) & 1).count_ones() as usize;
    let has_next_memo = (flags & EXEC_FLAG_NEXT_MEMO) != 0;
    let has_out_kem = (flags & EXEC_FLAG_OUT_KEM_CAPSULE) != 0;
    let has_next_nf = (flags & EXEC_FLAG_NEXT_NF) != 0;
    let fee_on_output = (flags & EXEC_FLAG_FEE_ON_OUTPUT) != 0;
    let refund_leftover = (flags & EXEC_FLAG_REFUND_LEFTOVER) != 0;
    let zero_output = (flags & EXEC_FLAG_ZERO_OUTPUT) != 0;
    let native_sol_in = (flags & EXEC_FLAG_NATIVE_SOL_IN) != 0;
    let has_extended = (flags & EXEC_FLAG_EXTENDED) != 0;

    let mut payload_off = HEADER_LEN;
    let ext_flags = if has_extended {
        ensure(data.len() > payload_off, AudrenError::InvalidInstruction)?;
        let ef = data[payload_off];
        payload_off += 1;
        ensure(ef != 0 && (ef & !EXEC_EXT_ALLOWED_FLAGS) == 0, AudrenError::InvalidInstruction)?;
        ef
    } else {
        0u8
    };
    let native_sol_out = (ext_flags & EXEC_EXT_FLAG_NATIVE_SOL_OUT) != 0;
    let separate_hook_accounts = (ext_flags & EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS) != 0;
    let has_next_bundle = (ext_flags & EXEC_EXT_FLAG_NEXT_BUNDLE) != 0;
    let has_next_sibling = (ext_flags & EXEC_EXT_FLAG_NEXT_SIBLING) != 0;
    let has_next_kem = (ext_flags & EXEC_EXT_FLAG_NEXT_KEM) != 0;
    let explicit_router_acc_count = if separate_hook_accounts {
        ensure(data.len() > payload_off, AudrenError::InvalidInstruction)?;
        let rc = data[payload_off] as usize;
        payload_off += 1;
        Some(rc)
    } else {
        None
    };

    let needs_root_write = !(zero_output && change_mask == 0 && !refund_leftover);
    let kem_bytes_len = if has_out_kem { XWING_CT_LEN } else { 0 };
    ensure((escrow_shard as usize) < NUM_ESCROW_SHARDS, AudrenError::InvalidEscrowShard)?;
    ensure(
        (change_mask & !0b11) == 0
            && ((change_mask & 1) != 0) == (cm0 != [0u8; 32])
            && ((change_mask & 2) != 0) == (cm1 != [0u8; 32])
            && exec_pre != [0u8; 32]
            && out_pre != [0u8; 32]
            && rfd_pre != [0u8; 32]
            && (!has_next_kem || has_out_kem)
            && (needs_root_write
                || (!has_next_bundle && !has_next_sibling && !has_next_memo && !has_next_kem))
            && (!fee_on_output || (relayer_fee_amount > 0 && !zero_output))
            && (!zero_output || (min_amount_out == 0 && !native_sol_out && !has_out_kem))
            && amount_in > 0
            && nf0 != [0u8; 32]
            && ((zero_output && !refund_leftover) || out_blinding != [0u8; 32])
            && data.len()
                == payload_off + router_ix_len + num_changes * MEMO_ENTRY_WIRE_LEN + kem_bytes_len,
        AudrenError::InvalidInstruction,
    )?;

    ensure_canonical_fr(&nf0)?;
    ensure_canonical_fr(&nf1)?;
    ensure_canonical_fr(&cm0)?;
    ensure_canonical_fr(&cm1)?;
    ensure_canonical_fr(&exec_pre)?;
    ensure_canonical_fr(&out_pre)?;
    ensure_canonical_fr(&rfd_pre)?;
    ensure_canonical_fr(&out_stealth_owner)?;
    ensure_canonical_fr(&out_blinding)?;

    let router_ix_data = &data[payload_off..payload_off + router_ix_len];
    let change_memos_end = payload_off + router_ix_len + num_changes * MEMO_ENTRY_WIRE_LEN;
    let change_memos = &data[payload_off + router_ix_len..change_memos_end];
    let out_kem_ct_opt: Option<&[u8]> = if has_out_kem {
        let ct = &data[change_memos_end..];
        verify_kem_binding(dyn_memo_head, ct)?;
        Some(ct)
    } else {
        None
    };

    let cfg = load_and_verify_pool(program_id, pool_id, pool_acc)?;
    ensure(cfg.paused == PAUSE_OPEN, AudrenError::PoolPaused)?;
    if needs_root_write {
        ensure(roots_acc.is_writable(), AudrenError::InvalidAccount)?;
    }

    let now = Clock::get()?.slot;
    ensure(vk_id == cfg.vk_id, AudrenError::InvalidVkId)?;
    let a_global_48 = verify_and_load_global_root_v2(
        program_id,
        pool_id,
        vk_id,
        roots_acc,
        root_ring_kind,
        root_ring_idx,
    )?;
    let (_, epoch_interval, roots_stable_epoch_id) =
        verify_roots_pda_v2(program_id, pool_id, roots_acc)?;
    let rent_bump = verify_tree_pda(program_id, pool_id, tree_acc)?;
    verify_rent_vault(program_id, pool_id, rent_bump, rent_vault)?;
    let pool_le = pool_id.to_le_bytes();

    // Strict escrow PDA & target program denylist
    let (exp_escrow, escrow_bump) = escrow_pda(program_id, pool_id, escrow_shard);
    ensure(escrow_acc.address() == &exp_escrow, AudrenError::InvalidPda)?;
    ensure(
        escrow_acc.owned_by(&SYSTEM_PROGRAM_ID) && escrow_acc.is_data_empty(),
        AudrenError::EscrowAuthorityAltered,
    )?;
    if native_sol_in || native_sol_out {
        ensure(escrow_acc.is_writable(), AudrenError::InvalidAccount)?;
    }
    ensure(
        router_prog.executable()
            && router_prog.address() != program_id
            && router_prog.address() != &SYSTEM_PROGRAM_ID
            && router_prog.address() != &SPL_TOKEN_ID
            && router_prog.address() != &TOKEN_2022_ID
            && router_prog.address() != &ATA_PROGRAM_ID
            && router_prog.address() != &ELGAMAL_REGISTRY_ID,
        AudrenError::InvalidTargetProgram,
    )?;

    let exp_va = Address::create_program_address(
        &[VAULT_AUTH_SEED, &pool_le, &[cfg.vault_auth_bump]],
        program_id,
    )
    .map_err(|_| err(AudrenError::InvalidPda))?;

    // Tail order: in_leg(6|7) || out_leg(5|6) || kem_page? || next_bundle? || next_sibling? || next_memo? || next_kem? || next_nf? || router_accounts || [hooks]
    let has_fee = relayer_fee_amount > 0;
    let has_in_fee = has_fee && !fee_on_output;
    let has_out_fee = has_fee && fee_on_output;
    let in_cnt = 6 + usize::from(has_in_fee);
    let out_cnt = 5 + usize::from(has_out_fee);
    let kem_cnt = usize::from(has_out_kem);
    let roll_cnt = usize::from(has_next_bundle)
        + usize::from(has_next_sibling)
        + usize::from(has_next_memo)
        + usize::from(has_next_kem)
        + usize::from(has_next_nf);
    ensure(rest.len() > in_cnt + out_cnt + kem_cnt + roll_cnt, AudrenError::InvalidInstruction)?;

    let (in_leg, rest2) = rest.split_at_mut(in_cnt);
    let (out_leg, rest3) = rest2.split_at_mut(out_cnt);
    let (kem_leg, rest4) = rest3.split_at_mut(kem_cnt);
    let (roll_leg, trailing_accounts) = rest4.split_at_mut(roll_cnt);
    let (router_accounts, hook_accounts): (&[AccountView], &[AccountView]) =
        if let Some(rc) = explicit_router_acc_count {
            ensure(
                (1..=MAX_ROUTER_CPI_ACCOUNTS).contains(&rc)
                    && trailing_accounts.len() >= rc
                    && trailing_accounts.len() - rc <= MAX_HOOK_CPI_ACCOUNTS - 4,
                AudrenError::InvalidAccount,
            )?;
            trailing_accounts.split_at(rc)
        } else {
            ensure(
                !trailing_accounts.is_empty() && trailing_accounts.len() <= MAX_ROUTER_CPI_ACCOUNTS,
                AudrenError::InvalidAccount,
            )?;
            (trailing_accounts, trailing_accounts)
        };

    let circuit_relayer_fee = if fee_on_output { 0 } else { relayer_fee_amount };
    let total_in_outflow = amount_in
        .checked_add(circuit_relayer_fee)
        .ok_or_else(|| err(AudrenError::Overflow))?;
    let has_nf1 = nf1 != [0u8; 32];

    let mut forbidden_keys: [Address; 6] = [ZERO_ADDRESS; 6];
    let mut forbidden_len = 0usize;
    forbidden_keys[forbidden_len] = exp_va;
    forbidden_len += 1;

    let mut relayer_fee_key = [0u8; 32];
    let (
        asset_in,
        mint_in_32,
        in_mint_info,
        pre_vault_in_spl,
        pre_escrow_in_spl,
        pre_escrow_in_lamports,
        unwrap_in_bump,
    ) = {
        let (mi, v_bal, mint_in_addr) = {
            let va_in = &in_leg[0];
            let mint_in = &in_leg[1];
            let vault_in_ata = &in_leg[2];
            let token_prog_in = &in_leg[4];
            ensure(va_in.address() == &exp_va, AudrenError::InvalidPda)?;
            let mi = load_mint_info(mint_in, token_prog_in.address())?;
            let v_bal = validate_canonical_ata(
                vault_in_ata,
                token_prog_in.address(),
                mint_in.address(),
                va_in.address(),
            )?;
            ensure(v_bal >= total_in_outflow, AudrenError::InsufficientVaultBalance)?;
            (mi, v_bal, *mint_in.address())
        };
        check_and_record_vault_guard(
            program_id,
            pool_id,
            &mint_in_addr,
            &mut in_leg[5],
            total_in_outflow,
            now,
        )?;
        let mint_in = &in_leg[1];
        let vault_in_ata = &in_leg[2];
        let escrow_in_slot = &in_leg[3];
        let token_prog_in = &in_leg[4];
        let vault_guard_in_acc = &in_leg[5];
        let (e_bal, e_lamports, u_bump) = if native_sol_in {
            ensure(
                mint_in.address() == &WSOL_MINT && token_prog_in.address() == &SPL_TOKEN_ID,
                AudrenError::InvalidTokenAccount,
            )?;
            let (exp_unwrap, ub) = unwrap_pda(program_id, pool_id, &nf0);
            ensure(
                escrow_in_slot.address() == &exp_unwrap
                    && escrow_in_slot.is_writable()
                    && escrow_in_slot.owned_by(&SYSTEM_PROGRAM_ID)
                    && escrow_in_slot.is_data_empty(),
                AudrenError::InvalidAccount,
            )?;
            forbidden_keys[forbidden_len] = exp_unwrap;
            forbidden_len += 1;
            (0u64, 0u64, ub)
        } else {
            let bal = validate_canonical_ata(
                escrow_in_slot,
                token_prog_in.address(),
                mint_in.address(),
                escrow_acc.address(),
            )?;
            (bal, escrow_in_slot.lamports(), 0u8)
        };
        forbidden_keys[forbidden_len] = *vault_in_ata.address();
        forbidden_len += 1;
        forbidden_keys[forbidden_len] = *vault_guard_in_acc.address();
        forbidden_len += 1;
        if has_in_fee {
            let fee_ata = &in_leg[6];
            ensure(
                fee_ata.address() != vault_in_ata.address()
                    && fee_ata.address() != escrow_in_slot.address()
                    && fee_ata.address() != vault_guard_in_acc.address()
                    && fee_ata.address() != &exp_va
                    && fee_ata.address() != &exp_escrow
                    && fee_ata.address() != nf0_acc.address()
                    && (!has_nf1 || fee_ata.address() != nf1_acc.address())
                    && fee_ata.address() != program_id
                    && !fee_ata.owned_by(program_id),
                AudrenError::InvalidAccount,
            )?;
            let fee_snap = token_account_security(fee_ata)
                .ok_or_else(|| err(AudrenError::InvalidTokenAccount))?;
            ensure(
                fee_ata.is_writable()
                    && fee_snap.token_program == *token_prog_in.address()
                    && fee_snap.mint == *mint_in.address()
                    && fee_snap.owner != exp_va
                    && fee_snap.owner != exp_escrow,
                AudrenError::InvalidAccount,
            )?;
            ensure(!fee_snap.is_frozen, AudrenError::InvalidTokenAccount)?;
            forbidden_keys[forbidden_len] = *fee_ata.address();
            forbidden_len += 1;
            relayer_fee_key.copy_from_slice(fee_ata.address().as_ref());
        }
        let mut m32 = [0u8; 32];
        m32.copy_from_slice(mint_in.address().as_ref());
        (derive_asset_id(&m32), m32, mi, v_bal, e_bal, e_lamports, u_bump)
    };

    let (asset_out, mint_out_32, out_mint_info, pre_escrow_out_spl, pre_escrow_out_lamports) = {
        let va_out = &out_leg[0];
        let mint_out = &out_leg[1];
        let vault_out_ata = &out_leg[2];
        let escrow_out_slot = &out_leg[3];
        let token_prog_out = &out_leg[4];
        ensure(va_out.address() == &exp_va, AudrenError::InvalidPda)?;
        let mi = load_mint_info(mint_out, token_prog_out.address())?;
        ensure(!mi.has_permanent_delegate, AudrenError::InvalidTokenAccount)?;
        let _ = validate_canonical_ata(
            vault_out_ata,
            token_prog_out.address(),
            mint_out.address(),
            va_out.address(),
        )?;
        let (e_bal, e_lamports) = if native_sol_out {
            ensure(
                mint_out.address() == &WSOL_MINT && token_prog_out.address() == &SPL_TOKEN_ID,
                AudrenError::InvalidTokenAccount,
            )?;
            ensure(escrow_out_slot.address() == &exp_escrow, AudrenError::InvalidAccount)?;
            (0u64, 0u64)
        } else if zero_output && native_sol_in && mint_out.address() == in_leg[1].address() {
            ensure(
                escrow_out_slot.address() == in_leg[3].address()
                    || escrow_out_slot.address() == &exp_escrow,
                AudrenError::InvalidAccount,
            )?;
            (0u64, 0u64)
        } else {
            let bal = validate_canonical_ata(
                escrow_out_slot,
                token_prog_out.address(),
                mint_out.address(),
                escrow_acc.address(),
            )?;
            (bal, escrow_out_slot.lamports())
        };
        if vault_out_ata.address() != in_leg[2].address() {
            forbidden_keys[forbidden_len] = *vault_out_ata.address();
            forbidden_len += 1;
        }
        if has_out_fee {
            let fee_ata = &out_leg[5];
            ensure(
                fee_ata.address() != vault_out_ata.address()
                    && fee_ata.address() != in_leg[2].address()
                    && fee_ata.address() != escrow_out_slot.address()
                    && fee_ata.address() != in_leg[3].address()
                    && fee_ata.address() != in_leg[5].address()
                    && fee_ata.address() != &exp_va
                    && fee_ata.address() != &exp_escrow
                    && fee_ata.address() != nf0_acc.address()
                    && (!has_nf1 || fee_ata.address() != nf1_acc.address())
                    && fee_ata.address() != program_id
                    && !fee_ata.owned_by(program_id),
                AudrenError::InvalidAccount,
            )?;
            let fee_snap = token_account_security(fee_ata)
                .ok_or_else(|| err(AudrenError::InvalidTokenAccount))?;
            ensure(
                fee_ata.is_writable()
                    && fee_snap.token_program == *token_prog_out.address()
                    && fee_snap.mint == *mint_out.address()
                    && fee_snap.owner != exp_va
                    && fee_snap.owner != exp_escrow,
                AudrenError::InvalidAccount,
            )?;
            ensure(!fee_snap.is_frozen, AudrenError::InvalidTokenAccount)?;
            forbidden_keys[forbidden_len] = *fee_ata.address();
            forbidden_len += 1;
            relayer_fee_key.copy_from_slice(fee_ata.address().as_ref());
        }
        let mut m32 = [0u8; 32];
        m32.copy_from_slice(mint_out.address().as_ref());
        (derive_asset_id(&m32), m32, mi, e_bal, e_lamports)
    };

    let same_mint = asset_in == asset_out;
    let escrow_aliases = same_mint && (native_sol_in == native_sol_out);
    ensure(!(escrow_aliases && !zero_output && refund_leftover), AudrenError::InvalidInstruction)?;

    let rfd_blinding = if zero_output && !refund_leftover {
        [0u8; 32]
    } else {
        mask_to_fr_be(sha256_v(&[KDF_DOMAIN_REFUND_BLIND, &out_blinding]))
    };

    let router_accs_hash = hash_router_accounts_arena(router_accounts)?;
    // Rollover flags & `EXEC_FLAG_EXTENDED` wrapper bit are intentionally excluded from `ctx_hash`
    // so relayers can attach burst rollover pages dynamically without invalidating the user's proof.
    let bound_flags = flags & !(EXEC_FLAG_NEXT_MEMO | EXEC_FLAG_NEXT_NF | EXEC_FLAG_EXTENDED);
    let bound_ext_flags = ext_flags & EXEC_EXT_CTX_BOUND_MASK;
    let flags_buf = [vk_id, escrow_shard, change_mask, bound_flags, bound_ext_flags];

    let raw_ctx = sha256_v(&[
        CTX_DOMAIN_EXEC_VIA_ESCROW,
        program_id.as_ref(),
        &pool_le,
        &flags_buf,
        &asset_in,
        &amount_in.to_le_bytes(),
        &relayer_fee_amount.to_le_bytes(),
        &relayer_fee_key,
        &asset_out,
        &min_amount_out.to_le_bytes(),
        router_prog.address().as_ref(),
        &router_accs_hash,
        &out_stealth_owner,
        &out_blinding,
        &rfd_blinding,
        dyn_memo_head,
        dyn_mask_72,
        &(router_ix_len as u16).to_le_bytes(),
        router_ix_data,
        change_memos,
    ]);
    let ctx_hash = mask_to_fr_be(raw_ctx);

    let mut direct_scalars = [[0u8; 32]; DIRECT_SCALAR_INPUTS];
    direct_scalars[0] = nf0;
    direct_scalars[1] = nf1;
    direct_scalars[2] = cm0;
    direct_scalars[3] = cm1;
    direct_scalars[6] = exec_pre;
    direct_scalars[7] = out_pre;
    direct_scalars[8] = rfd_pre;
    direct_scalars[9] = asset_in;
    direct_scalars[10] = asset_out;
    direct_scalars[11] = out_stealth_owner;
    direct_scalars[12] = out_blinding;
    direct_scalars[13] = rfd_blinding;
    direct_scalars[14] = pack_public_amounts_mode_be32(amount_in, circuit_relayer_fee, true);
    direct_scalars[15] = ctx_hash;

    verify_joinsplit_proof_192(vk_id, proof_192, &a_global_48, &direct_scalars)?;

    // Nullifier-first ordering (prevents re-entrancy / replay)
    create_nullifier_pda(program_id, payer, nf0_acc, sys_prog, pool_id, &nf0)?;
    if has_nf1 {
        create_nullifier_pda(program_id, payer, nf1_acc, sys_prog, pool_id, &nf1)?;
    }

    let (bundle_roll_slot, r1) = roll_leg.split_at_mut(usize::from(has_next_bundle));
    let (sib_roll_slot, r2) = r1.split_at_mut(usize::from(has_next_sibling));
    let (memo_slot, r3) = r2.split_at_mut(usize::from(has_next_memo));
    let (kem_roll_slot, nf_slot) = r3.split_at_mut(usize::from(has_next_kem));
    append_nullifier_prefix(
        program_id,
        pool_id,
        tree_acc,
        nf_page_acc,
        if has_next_nf { nf_slot.first_mut() } else { None },
        &nf0,
        now,
    )?;
    if has_nf1 {
        append_nullifier_prefix(
            program_id,
            pool_id,
            tree_acc,
            nf_page_acc,
            if has_next_nf { nf_slot.first_mut() } else { None },
            &nf1,
            now,
        )?;
    }

    // WatchedEscrowBuf firewall + escrow funding + router CPI + post-CPI audit
    let shard_b = [escrow_shard];
    let eb_b = [escrow_bump];
    let escrow_seeds = [
        Seed::from(ESCROW_SEED),
        Seed::from(&pool_le),
        Seed::from(&shard_b),
        Seed::from(&eb_b),
    ];
    let vab = [cfg.vault_auth_bump];
    let va_seeds = [Seed::from(VAULT_AUTH_SEED), Seed::from(&pool_le), Seed::from(&vab)];
    let escrow_in_key = *in_leg[3].address();
    let in_guard_key = *in_leg[5].address();
    let escrow_out_key = *out_leg[3].address();
    let blocked_hook = [
        payer.address(),
        pool_acc.address(),
        roots_acc.address(),
        nf0_acc.address(),
        if has_nf1 { nf1_acc.address() } else { nf0_acc.address() },
        tree_acc.address(),
        rent_vault.address(),
        &exp_va,
        &in_guard_key,
        if native_sol_in { &escrow_in_key } else { nf0_acc.address() },
    ];

    let escrow_sol_baseline = escrow_acc.lamports();
    let mut funded_in_delta: u64 = 0;
    WatchedEscrowBuf::with_buf(|watched_escrow_accs| -> ProgramResult {
        let mut pre_token_mask: u128 = 0;
        for (idx, acc) in router_accounts.iter().enumerate() {
            let a = acc.address();
            ensure(
                a != program_id
                    && !acc.owned_by(program_id)
                    && a != &ELGAMAL_REGISTRY_ID
                    && !acc.owned_by(&ELGAMAL_REGISTRY_ID),
                AudrenError::ForbiddenRouterAccount,
            )?;
            for fk in &forbidden_keys[..forbidden_len] {
                ensure(a != fk, AudrenError::ForbiddenRouterAccount)?;
            }
            let pre_snap = token_account_security(acc);
            if let Some(ref snap) = pre_snap {
                ensure(snap.owner != exp_va, AudrenError::ForbiddenRouterAccount)?;
            }
            if !acc.is_writable() {
                continue;
            }
            if let Some(snap) = pre_snap {
                pre_token_mask |= 1u128 << idx;
                if snap.owner == exp_escrow {
                    ensure(
                        !snap.is_frozen
                            && !snap.has_delegate
                            && !snap.has_close_authority
                            && !snap.has_restrictive_ext,
                        AudrenError::EscrowAccountAltered,
                    )?;
                    watched_escrow_accs.push(
                        idx,
                        snap.token_program,
                        snap.mint,
                        snap.amount,
                        acc.lamports(),
                        snap.data_len,
                    )?;
                }
            }
        }

        let va_in = &in_leg[0];
        let mint_in = &in_leg[1];
        let vault_in_ata = &in_leg[2];
        let escrow_in_slot = &in_leg[3];
        let token_prog_in = &in_leg[4];
        if native_sol_in {
            unwrap_wsol_into_escrow(
                pool_id,
                &nf0,
                unwrap_in_bump,
                payer,
                sys_prog,
                va_in,
                mint_in,
                vault_in_ata,
                escrow_in_slot,
                token_prog_in,
                escrow_acc,
                if has_in_fee { Some(&in_leg[6]) } else { None },
                amount_in,
                relayer_fee_amount,
                &[Signer::from(&va_seeds)],
            )?;
            funded_in_delta = amount_in;
        } else {
            invoke_token_transfer_checked(
                program_id,
                va_in.address(),
                token_prog_in,
                vault_in_ata,
                mint_in,
                escrow_in_slot,
                va_in,
                amount_in,
                in_mint_info,
                hook_accounts,
                &blocked_hook,
                &[Signer::from(&va_seeds)],
            )?;
            if has_in_fee {
                invoke_token_transfer_checked(
                    program_id,
                    va_in.address(),
                    token_prog_in,
                    vault_in_ata,
                    mint_in,
                    &in_leg[6],
                    va_in,
                    relayer_fee_amount,
                    in_mint_info,
                    hook_accounts,
                    &blocked_hook,
                    &[Signer::from(&va_seeds)],
                )?;
            }
            let vault_in_after = validate_token_account(
                vault_in_ata,
                token_prog_in.address(),
                mint_in.address(),
                va_in.address(),
                true,
            )?;
            ensure(
                pre_vault_in_spl.checked_sub(vault_in_after) == Some(total_in_outflow),
                AudrenError::CustodyInvariantViolated,
            )?;
            let funded_escrow_in = validate_token_account(
                escrow_in_slot,
                token_prog_in.address(),
                mint_in.address(),
                escrow_acc.address(),
                true,
            )?;
            funded_in_delta = funded_escrow_in.saturating_sub(pre_escrow_in_spl);
            ensure(funded_in_delta > 0, AudrenError::CustodyInvariantViolated)?;
        }

        invoke_router_cpi_arena(
            router_prog.address(),
            router_ix_data,
            router_accounts,
            escrow_acc.address(),
            &[Signer::from(&escrow_seeds)],
        )?;

        ensure(
            escrow_acc.owned_by(&SYSTEM_PROGRAM_ID)
                && escrow_acc.is_data_empty()
                && escrow_acc.lamports() >= escrow_sol_baseline,
            AudrenError::EscrowAuthorityAltered,
        )?;

        for entry in watched_escrow_accs.as_slice() {
            let acc = &router_accounts[entry.idx as usize];
            let Some(snap) = token_account_security(acc) else {
                return Err(err(AudrenError::EscrowAccountAltered));
            };
            ensure(
                snap.token_program == entry.token_program
                    && snap.owner == exp_escrow
                    && snap.mint == entry.mint
                    && !snap.is_frozen
                    && !snap.has_delegate
                    && !snap.has_close_authority
                    && !snap.has_restrictive_ext
                    && snap.data_len == entry.data_len,
                AudrenError::EscrowAccountAltered,
            )?;
            let key = acc.address();
            let is_active_in = !native_sol_in && key == &escrow_in_key;
            let is_active_out = !native_sol_out && !zero_output && key == &escrow_out_key;
            if !is_active_in && !is_active_out {
                ensure(
                    snap.amount >= entry.amount && acc.lamports() >= entry.lamports,
                    AudrenError::EscrowAccountAltered,
                )?;
            }
        }

        for (idx, acc) in router_accounts.iter().enumerate() {
            if !acc.is_writable() || (pre_token_mask & (1u128 << idx)) != 0 {
                continue;
            }
            if let Some(post_snap) = token_account_security(acc) {
                let is_escrow_owned = post_snap.owner == exp_escrow;
                let is_canonical_escrow_ata = acc.address()
                    == &expected_ata(&exp_escrow, &post_snap.token_program, &post_snap.mint);
                if is_escrow_owned || is_canonical_escrow_ata {
                    ensure(
                        is_escrow_owned
                            && !post_snap.is_frozen
                            && !post_snap.has_delegate
                            && !post_snap.has_close_authority
                            && !post_snap.has_restrictive_ext,
                        AudrenError::EscrowAccountAltered,
                    )?;
                }
            }
        }
        Ok(())
    })?;

    // Input drain, bounded dust sweep, and lossless dynamic refund
    let mut refund_net_amount: u64 = 0;
    if !escrow_aliases || zero_output {
        let leftover_in = if native_sol_in {
            escrow_acc.lamports() - escrow_sol_baseline
        } else {
            let post_escrow_in = validate_token_account(
                &in_leg[3],
                in_leg[4].address(),
                in_leg[1].address(),
                escrow_acc.address(),
                true,
            )?;
            ensure(
                post_escrow_in >= pre_escrow_in_spl
                    && in_leg[3].lamports() >= pre_escrow_in_lamports,
                AudrenError::EscrowNotDrained,
            )?;
            post_escrow_in - pre_escrow_in_spl
        };

        if leftover_in > 0 {
            ensure(leftover_in < funded_in_delta, AudrenError::EscrowNotDrained)?;
            if !refund_leftover {
                let max_dust = EXEC_MAX_DUST_SWEEP_ABS
                    .max(funded_in_delta / (10_000 / EXEC_MAX_DUST_SWEEP_BPS))
                    .min(funded_in_delta / 20);
                ensure(leftover_in <= max_dust, AudrenError::EscrowNotDrained)?;
            }

            let net_refund = if native_sol_in {
                let vb = validate_token_account(
                    &in_leg[2],
                    in_leg[4].address(),
                    in_leg[1].address(),
                    in_leg[0].address(),
                    true,
                )?;
                wrap_escrow_sol_to_wsol_ata(
                    escrow_acc,
                    &in_leg[2],
                    &in_leg[4],
                    leftover_in,
                    &[Signer::from(&escrow_seeds)],
                )?;
                let va = validate_token_account(
                    &in_leg[2],
                    in_leg[4].address(),
                    in_leg[1].address(),
                    in_leg[0].address(),
                    true,
                )?;
                let min_after = vb
                    .checked_add(leftover_in)
                    .ok_or_else(|| err(AudrenError::Overflow))?;
                ensure(
                    escrow_acc.lamports() == escrow_sol_baseline && va >= min_after,
                    AudrenError::EscrowNotDrained,
                )?;
                leftover_in
            } else {
                let vb = validate_token_account(
                    &in_leg[2],
                    in_leg[4].address(),
                    in_leg[1].address(),
                    in_leg[0].address(),
                    true,
                )?;
                invoke_token_transfer_checked(
                    program_id,
                    in_leg[0].address(),
                    &in_leg[4],
                    &in_leg[3],
                    &in_leg[1],
                    &in_leg[2],
                    escrow_acc,
                    leftover_in,
                    in_mint_info,
                    hook_accounts,
                    &blocked_hook,
                    &[Signer::from(&escrow_seeds)],
                )?;
                let post_sweep_escrow_in = validate_token_account(
                    &in_leg[3],
                    in_leg[4].address(),
                    in_leg[1].address(),
                    escrow_acc.address(),
                    true,
                )?;
                ensure(
                    post_sweep_escrow_in == pre_escrow_in_spl
                        && in_leg[3].lamports() >= pre_escrow_in_lamports,
                    AudrenError::EscrowNotDrained,
                )?;
                let va = validate_token_account(
                    &in_leg[2],
                    in_leg[4].address(),
                    in_leg[1].address(),
                    in_leg[0].address(),
                    true,
                )?;
                va.saturating_sub(vb)
            };

            if net_refund > 0 {
                credit_vault_guard_atomic_refund(
                    program_id,
                    &mut in_leg[5],
                    net_refund.min(total_in_outflow),
                )?;
            }
            if refund_leftover {
                // Positive `leftover_in` in `REFUND_LEFTOVER` mode MUST produce a strictly positive
                // net shielded refund note (never silently swallowed to 0 by a Token-2022 transfer fee).
                ensure(net_refund > 0, AudrenError::SlippageExceeded)?;
                refund_net_amount = net_refund;
            }
        }
    }

    // Sweep actual output from isolated escrow -> unified output vault
    let actual_out_opt: Option<u64> = if !zero_output {
        let va_out = &out_leg[0];
        let mint_out = &out_leg[1];
        let vault_out_ata = &out_leg[2];
        let escrow_out_slot = &out_leg[3];
        let token_prog_out = &out_leg[4];

        let actual_out = if native_sol_out {
            let post_escrow_lamports = escrow_acc.lamports();
            ensure(post_escrow_lamports > escrow_sol_baseline, AudrenError::SlippageExceeded)?;
            let gross_out = post_escrow_lamports - escrow_sol_baseline;
            let user_gross_out = if has_out_fee {
                let rem = gross_out
                    .checked_sub(relayer_fee_amount)
                    .ok_or_else(|| err(AudrenError::SlippageExceeded))?;
                ensure(rem > 0, AudrenError::SlippageExceeded)?;
                wrap_escrow_sol_to_wsol_ata(
                    escrow_acc,
                    &out_leg[5],
                    token_prog_out,
                    relayer_fee_amount,
                    &[Signer::from(&escrow_seeds)],
                )?;
                rem
            } else {
                gross_out
            };
            let vb = validate_token_account(
                vault_out_ata,
                token_prog_out.address(),
                mint_out.address(),
                va_out.address(),
                true,
            )?;
            wrap_escrow_sol_to_wsol_ata(
                escrow_acc,
                vault_out_ata,
                token_prog_out,
                user_gross_out,
                &[Signer::from(&escrow_seeds)],
            )?;
            let va = validate_token_account(
                vault_out_ata,
                token_prog_out.address(),
                mint_out.address(),
                va_out.address(),
                true,
            )?;
            let min_va = vb
                .checked_add(user_gross_out)
                .ok_or_else(|| err(AudrenError::Overflow))?;
            ensure(
                escrow_acc.lamports() == escrow_sol_baseline && va >= min_va,
                AudrenError::CustodyInvariantViolated,
            )?;
            ensure(user_gross_out >= min_amount_out, AudrenError::SlippageExceeded)?;
            user_gross_out
        } else {
            let post_escrow_out = validate_token_account(
                escrow_out_slot,
                token_prog_out.address(),
                mint_out.address(),
                escrow_acc.address(),
                true,
            )?;
            ensure(post_escrow_out > pre_escrow_out_spl, AudrenError::SlippageExceeded)?;
            let gross_out = post_escrow_out - pre_escrow_out_spl;
            let user_gross_out = if has_out_fee {
                let rem = gross_out
                    .checked_sub(relayer_fee_amount)
                    .ok_or_else(|| err(AudrenError::SlippageExceeded))?;
                ensure(rem > 0, AudrenError::SlippageExceeded)?;
                invoke_token_transfer_checked(
                    program_id,
                    va_out.address(),
                    token_prog_out,
                    escrow_out_slot,
                    mint_out,
                    &out_leg[5],
                    escrow_acc,
                    relayer_fee_amount,
                    out_mint_info,
                    hook_accounts,
                    &blocked_hook,
                    &[Signer::from(&escrow_seeds)],
                )?;
                rem
            } else {
                gross_out
            };
            let vb = validate_token_account(
                vault_out_ata,
                token_prog_out.address(),
                mint_out.address(),
                va_out.address(),
                true,
            )?;
            invoke_token_transfer_checked(
                program_id,
                va_out.address(),
                token_prog_out,
                escrow_out_slot,
                mint_out,
                vault_out_ata,
                escrow_acc,
                user_gross_out,
                out_mint_info,
                hook_accounts,
                &blocked_hook,
                &[Signer::from(&escrow_seeds)],
            )?;
            let post_sweep_escrow_out = validate_token_account(
                escrow_out_slot,
                token_prog_out.address(),
                mint_out.address(),
                escrow_acc.address(),
                true,
            )?;
            ensure(
                post_sweep_escrow_out == pre_escrow_out_spl
                    && escrow_out_slot.lamports() >= pre_escrow_out_lamports,
                AudrenError::CustodyInvariantViolated,
            )?;
            let va = validate_token_account(
                vault_out_ata,
                token_prog_out.address(),
                mint_out.address(),
                va_out.address(),
                true,
            )?;
            ensure(va > vb, AudrenError::CustodyInvariantViolated)?;
            let net_out = va - vb;
            ensure(net_out >= min_amount_out, AudrenError::SlippageExceeded)?;
            net_out
        };
        Some(actual_out)
    } else {
        if !same_mint {
            let post_escrow_out = validate_token_account(
                &out_leg[3],
                out_leg[4].address(),
                out_leg[1].address(),
                escrow_acc.address(),
                true,
            )?;
            ensure(
                post_escrow_out == pre_escrow_out_spl
                    && out_leg[3].lamports() >= pre_escrow_out_lamports,
                AudrenError::CustodyInvariantViolated,
            )?;
        }
        None
    };

    // Emit unified verified `ExecViaEscrow` bundle (`1` Poseidon2 hash + `1` SiblingRecord + 1..4 memos)
    let total_nfs = if has_nf1 { 2u64 } else { 1u64 };
    exec_emit_outputs_and_root(
        program_id,
        pool_id,
        root_ring_kind,
        root_ring_idx,
        epoch_interval,
        roots_stable_epoch_id,
        &cfg,
        payer,
        roots_acc,
        tree_acc,
        rent_vault,
        bundle_acc,
        bundle_roll_slot.first_mut(),
        sibling_acc,
        sib_roll_slot.first_mut(),
        subroot_acc,
        memo_acc,
        if has_next_memo { memo_slot.first_mut() } else { None },
        kem_leg.first_mut(),
        if has_next_kem { kem_roll_slot.first_mut() } else { None },
        change_mask,
        &cm0,
        &cm1,
        &exec_pre,
        &out_pre,
        &rfd_pre,
        &nf0,
        &mint_in_32,
        &mint_out_32,
        actual_out_opt,
        refund_net_amount,
        change_memos,
        dyn_memo_head,
        dyn_mask_72,
        out_kem_ct_opt,
        total_nfs,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn exec_emit_outputs_and_root(
    program_id: &Address,
    pool_id: u32,
    root_ring_kind: u8,
    root_ring_idx: u8,
    epoch_interval: u64,
    roots_stable_epoch_id: u64,
    cfg: &PoolConfig,
    payer: &AccountView,
    roots_acc: &mut AccountView,
    tree_acc: &mut AccountView,
    rent_vault: &AccountView,
    bundle_acc: &mut AccountView,
    next_bundle_opt: Option<&mut AccountView>,
    sibling_acc: &mut AccountView,
    next_sibling_opt: Option<&mut AccountView>,
    subroot_acc: &mut AccountView,
    memo_acc: &mut AccountView,
    mut next_memo_opt: Option<&mut AccountView>,
    kem_page_opt: Option<&mut AccountView>,
    next_kem_opt: Option<&mut AccountView>,
    change_mask: u8,
    cm0: &[u8; 32],
    cm1: &[u8; 32],
    exec_pre: &[u8; 32],
    out_pre: &[u8; 32],
    rfd_pre: &[u8; 32],
    nf0: &[u8; 32],
    mint_in_32: &[u8; 32],
    mint_out_32: &[u8; 32],
    actual_out_opt: Option<u64>,
    refund_net_amount: u64,
    change_memos: &[u8],
    dyn_memo_head: &[u8],
    dyn_mask_72: &[u8],
    out_kem_ct_opt: Option<&[u8]>,
    total_nfs: u64,
    now: u64,
) -> ProgramResult {
    let num_changes =
        (change_mask & 1).count_ones() as u64 + ((change_mask >> 1) & 1).count_ones() as u64;
    let has_out = actual_out_opt.is_some();
    let has_rfd = refund_net_amount > 0;
    let total_notes = num_changes + u64::from(has_out) + u64::from(has_rfd);

    collect_rent_fee(
        payer,
        rent_vault,
        cfg,
        total_notes,
        total_nfs,
        u64::from(out_kem_ct_opt.is_some()),
    )?;

    if total_notes == 0 {
        return Ok(());
    }

    let actual_out = actual_out_opt.unwrap_or(0);
    let bundle_index = {
        let td = tree_acc.try_borrow()?;
        read_u64(&td, TR_OFF_NEXT_BUNDLE)
    };
    ensure(bundle_index < MAX_BUNDLES, AudrenError::PoolFull)?;

    let bundle_leaf = compute_exec_bundle(exec_pre, actual_out, refund_net_amount, bundle_index)?;

    let sib_flags = change_mask
        | (if has_out { 1 << 2 } else { 0 })
        | (if has_rfd { 1 << 3 } else { 0 });
    let sib_rec = SiblingRecord::ExecViaEscrow {
        cm0: *cm0,
        cm1: *cm1,
        out_pre: *out_pre,
        rfd_pre: *rfd_pre,
        nf0: *nf0,
        actual_out,
        net_refund: refund_net_amount,
        bundle_index,
        flags: sib_flags,
    };
    let sibling_index = append_sibling_record(
        program_id,
        pool_id,
        tree_acc,
        sibling_acc,
        next_sibling_opt,
        &sib_rec,
        now,
    )?;

    let target_stable_epoch_id = (now / epoch_interval).max(roots_stable_epoch_id);
    let forest_res = append_bundle_in_place(
        program_id,
        pool_id,
        target_stable_epoch_id,
        tree_acc,
        bundle_acc,
        next_bundle_opt,
        subroot_acc,
        &bundle_leaf,
        now,
    )?;
    let bundle_index_u32 =
        u32::try_from(forest_res.bundle_index).map_err(|_| err(AudrenError::Overflow))?;

    // Append change memos (slots 0 & 1)
    let mut cm_cursor = 0usize;
    if (change_mask & 1) != 0 {
        let m = &change_memos[cm_cursor..cm_cursor + MEMO_ENTRY_WIRE_LEN];
        cm_cursor += MEMO_ENTRY_WIRE_LEN;
        append_memo_with_meta(
            program_id,
            pool_id,
            tree_acc,
            memo_acc,
            next_memo_opt.as_deref_mut(),
            m,
            MemoMeta {
                bundle_index: bundle_index_u32,
                sibling_index,
                kem_index: MEMO_INDEX_NONE,
                bundle_kind: BUNDLE_KIND_EXEC,
                slot_in_bundle: 0,
                flags: MEMO_META_FLAG_HAS_SIBLING,
                reserved: 0,
            },
            now,
        )?;
    }
    if (change_mask & 2) != 0 {
        let m = &change_memos[cm_cursor..cm_cursor + MEMO_ENTRY_WIRE_LEN];
        append_memo_with_meta(
            program_id,
            pool_id,
            tree_acc,
            memo_acc,
            next_memo_opt.as_deref_mut(),
            m,
            MemoMeta {
                bundle_index: bundle_index_u32,
                sibling_index,
                kem_index: MEMO_INDEX_NONE,
                bundle_kind: BUNDLE_KIND_EXEC,
                slot_in_bundle: 1,
                flags: MEMO_META_FLAG_HAS_SIBLING,
                reserved: 0,
            },
            now,
        )?;
    }

    // Append dynamic swap output memo (slot 2) + optional X-Wing KEM capsule
    let mut out_kem_idx = MEMO_INDEX_NONE;
    if has_out {
        out_kem_idx = if let (Some(ct), Some(kp)) = (out_kem_ct_opt, kem_page_opt) {
            append_kem_capsule(program_id, pool_id, tree_acc, kp, next_kem_opt, ct, now)?
        } else {
            MEMO_INDEX_NONE
        };
        let mut plain_72 = [0u8; MEMO_CT_LEN];
        plain_72[0..8].copy_from_slice(&DYN_MEMO_MAGIC);
        plain_72[8..16].copy_from_slice(&actual_out.to_le_bytes());
        plain_72[16..48].copy_from_slice(mint_out_32);
        let mut stamped = [0u8; MEMO_ENTRY_WIRE_LEN];
        stamped[0..DYN_MEMO_HEAD_LEN].copy_from_slice(dyn_memo_head);
        let mut i = 0;
        while i < MEMO_CT_LEN {
            stamped[DYN_MEMO_HEAD_LEN + i] = plain_72[i] ^ dyn_mask_72[i];
            i += 1;
        }
        append_memo_with_meta(
            program_id,
            pool_id,
            tree_acc,
            memo_acc,
            next_memo_opt.as_deref_mut(),
            &stamped,
            MemoMeta {
                bundle_index: bundle_index_u32,
                sibling_index,
                kem_index: out_kem_idx,
                bundle_kind: BUNDLE_KIND_EXEC,
                slot_in_bundle: 2,
                flags: MEMO_META_FLAG_DYNAMIC
                    | MEMO_META_FLAG_HAS_SIBLING
                    | (if out_kem_ct_opt.is_some() { MEMO_META_FLAG_HAS_KEM } else { 0 }),
                reserved: 0,
            },
            now,
        )?;
    }

    // Append lossless dynamic refund memo (slot 3)
    if has_rfd {
        let m0 = sha256_v(&[KDF_DOMAIN_REFUND_MASK_0, dyn_mask_72]);
        let m1 = sha256_v(&[KDF_DOMAIN_REFUND_MASK_1, dyn_mask_72]);
        let m2 = sha256_v(&[KDF_DOMAIN_REFUND_MASK_2, dyn_mask_72]);
        let mut plain_72 = [0u8; MEMO_CT_LEN];
        plain_72[0..8].copy_from_slice(&DYN_REFUND_MAGIC);
        plain_72[8..16].copy_from_slice(&refund_net_amount.to_le_bytes());
        plain_72[16..48].copy_from_slice(mint_in_32);
        let mut stamped = [0u8; MEMO_ENTRY_WIRE_LEN];
        stamped[0..DYN_MEMO_HEAD_LEN].copy_from_slice(dyn_memo_head);
        for i in 0..32 {
            stamped[DYN_MEMO_HEAD_LEN + i] = plain_72[i] ^ m0[i];
            stamped[DYN_MEMO_HEAD_LEN + 32 + i] = plain_72[32 + i] ^ m1[i];
        }
        for i in 0..8 {
            stamped[DYN_MEMO_HEAD_LEN + 64 + i] = plain_72[64 + i] ^ m2[i];
        }
        append_memo_with_meta(
            program_id,
            pool_id,
            tree_acc,
            memo_acc,
            next_memo_opt,
            &stamped,
            MemoMeta {
                bundle_index: bundle_index_u32,
                sibling_index,
                kem_index: out_kem_idx,
                bundle_kind: BUNDLE_KIND_EXEC,
                slot_in_bundle: 3,
                flags: MEMO_META_FLAG_DYNAMIC
                    | MEMO_META_FLAG_HAS_SIBLING
                    | MEMO_META_FLAG_REFUND
                    | (if out_kem_idx != MEMO_INDEX_NONE { MEMO_META_FLAG_HAS_KEM } else { 0 }),
                reserved: 0,
            },
            now,
        )?;
    }

    update_global_root_history_v2(
        program_id,
        pool_id,
        cfg.vk_id,
        roots_acc,
        &forest_res,
        now,
        if root_ring_kind == ROOT_RING_SLOT {
            Some(root_ring_idx)
        } else {
            None
        },
    )
}

// =============================================================================
// 0x16 SetPaused (Instant Escalation; Selectively Timelocked Unpause)
// =============================================================================

#[inline(never)]
fn ix_set_paused(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    // pool_id(4) + pause_level(1) = 5 B
    ensure(data.len() == 5, AudrenError::InvalidInstruction)?;
    let [signer, pool_acc, rest @ ..] = accounts else {
        return Err(err(AudrenError::InvalidInstruction));
    };
    ensure(signer.is_signer(), AudrenError::Unauthorized)?;
    ensure(pool_acc.is_writable(), AudrenError::InvalidAccount)?;

    let pool_id = read_u32(data, 0);
    let pause_level = data[4];
    ensure(pause_level <= PAUSE_HARD_FREEZE, AudrenError::InvalidInstruction)?;

    let cfg = load_and_verify_pool(program_id, pool_id, pool_acc)?;
    ensure(cfg.authority != ZERO_ADDRESS, AudrenError::Unauthorized)?;

    if signer.address() != &cfg.authority {
        let [guardian_acc, ..] = rest else {
            return Err(err(AudrenError::Unauthorized));
        };
        verify_active_guardian(program_id, pool_id, &cfg, signer.address(), guardian_acc)?;
        // Guardian is strictly escalation-only (`0 -> 1`, `0 -> 2`, `1 -> 2`)
        ensure(pause_level > cfg.paused, AudrenError::Unauthorized)?;
    } else if pause_level < cfg.paused {
        // Lowering pause level (unpausing) requires selective timelock when `timelock_delay_slots > 0`
        let now = Clock::get()?.slot;
        let expected_hash = timelock_hash_unpause(program_id, pool_id, pause_level);
        verify_and_consume_timelock(pool_acc, &cfg, TIMELOCK_KIND_UNPAUSE, expected_hash, now)?;
    }

    let mut pd = pool_acc.try_borrow_mut()?;
    pd[PL_OFF_PAUSED] = pause_level;
    // Clear any stale pre-queued timelock approval whenever pause level escalates so a new
    // freeze can never inherit a pre-queued Unpause/Loosen/RotateVk — EXCEPT `SET_GUARDIAN`,
    // which remains immune so a compromised guardian cannot indefinitely block its own replacement.
    if pause_level > cfg.paused && cfg.timelock_pending_kind != TIMELOCK_KIND_SET_GUARDIAN {
        clear_timelock_fields(&mut pd);
    }
    Ok(())
}

// =============================================================================
// 0x17 UpdatePool (Params, 2-step Authority, Guardian, VaultGuard, Selective Timelock, RotateVk)
// =============================================================================

#[inline(never)]
fn ix_update_pool(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    ensure(data.len() >= 5 && accounts.len() >= 2, AudrenError::InvalidInstruction)?;
    ensure(accounts[0].is_signer(), AudrenError::Unauthorized)?;
    let signer_addr = *accounts[0].address();

    let pool_id = read_u32(data, 0);
    let action = data[4];
    let cfg = load_and_verify_pool(program_id, pool_id, &accounts[1])?;

    match action {
        UPDATE_POOL_PARAMS => {
            // pool_id(4) + action(1) + note_rent_fee(8) + nf_rent_fee(8) + kem_rent_fee(8) = 29 B
            ensure(data.len() == 29, AudrenError::InvalidInstruction)?;
            let pool_acc = &mut accounts[1];
            ensure(pool_acc.is_writable(), AudrenError::InvalidAccount)?;
            ensure(
                cfg.authority != ZERO_ADDRESS && signer_addr == cfg.authority,
                AudrenError::Unauthorized,
            )?;
            let note_rent_fee = read_u64(data, 5);
            let nf_rent_fee = read_u64(data, 13);
            let kem_rent_fee = read_u64(data, 21);
            let mut pd = pool_acc.try_borrow_mut()?;
            pd[PL_OFF_NOTE_RENT_FEE..PL_OFF_NOTE_RENT_FEE + 8]
                .copy_from_slice(&note_rent_fee.to_le_bytes());
            pd[PL_OFF_NF_RENT_FEE..PL_OFF_NF_RENT_FEE + 8]
                .copy_from_slice(&nf_rent_fee.to_le_bytes());
            pd[PL_OFF_KEM_RENT_FEE..PL_OFF_KEM_RENT_FEE + 8]
                .copy_from_slice(&kem_rent_fee.to_le_bytes());
            Ok(())
        }
        UPDATE_POOL_PROPOSE_AUTHORITY => {
            ensure(data.len() == 37, AudrenError::InvalidInstruction)?;
            let pool_acc = &mut accounts[1];
            ensure(pool_acc.is_writable(), AudrenError::InvalidAccount)?;
            ensure(
                cfg.authority != ZERO_ADDRESS && signer_addr == cfg.authority,
                AudrenError::Unauthorized,
            )?;
            let mut pd = pool_acc.try_borrow_mut()?;
            pd[PL_OFF_PENDING_AUTHORITY..PL_OFF_PENDING_AUTHORITY + 32]
                .copy_from_slice(&data[5..37]);
            // Changing pending_authority invalidates any queued AcceptAuthority approval so a
            // B -> C -> B sequence can never reuse B's prior timelock ETA.
            if cfg.timelock_pending_kind == TIMELOCK_KIND_ACCEPT_AUTHORITY {
                clear_timelock_fields(&mut pd);
            }
            Ok(())
        }
        UPDATE_POOL_ACCEPT_AUTHORITY => {
            ensure(data.len() == 5, AudrenError::InvalidInstruction)?;
            let pool_acc = &mut accounts[1];
            ensure(pool_acc.is_writable(), AudrenError::InvalidAccount)?;
            ensure(
                cfg.authority != ZERO_ADDRESS
                    && cfg.pending_authority != ZERO_ADDRESS
                    && signer_addr == cfg.pending_authority,
                AudrenError::Unauthorized,
            )?;
            // Accepting authority increments `authority_epoch` (rotating out any prior-epoch
            // guardian). When `timelock_delay_slots > 0`, gate `AcceptAuthority` behind
            // `TIMELOCK_KIND_ACCEPT_AUTHORITY` so a compromised authority cannot instantly bypass
            // an active `PoolGuardian` via self-handoff (`A -> B` or `A -> A`).
            let now = Clock::get()?.slot;
            let mut pending_32 = [0u8; 32];
            pending_32.copy_from_slice(cfg.pending_authority.as_ref());
            let expected_hash = timelock_hash_accept_authority(program_id, pool_id, &pending_32);
            verify_and_consume_timelock(
                pool_acc,
                &cfg,
                TIMELOCK_KIND_ACCEPT_AUTHORITY,
                expected_hash,
                now,
            )?;
            let next_epoch = cfg
                .authority_epoch
                .checked_add(1)
                .ok_or_else(|| err(AudrenError::Overflow))?;
            let mut pd = pool_acc.try_borrow_mut()?;
            pd[PL_OFF_AUTHORITY..PL_OFF_AUTHORITY + 32]
                .copy_from_slice(cfg.pending_authority.as_ref());
            pd[PL_OFF_PENDING_AUTHORITY..PL_OFF_PENDING_AUTHORITY + 32].fill(0);
            pd[PL_OFF_AUTHORITY_EPOCH..PL_OFF_AUTHORITY_EPOCH + 4]
                .copy_from_slice(&next_epoch.to_le_bytes());
            clear_timelock_fields(&mut pd);
            Ok(())
        }
        UPDATE_POOL_RENOUNCE_AUTHORITY => {
            ensure(data.len() == 5, AudrenError::InvalidInstruction)?;
            let pool_acc = &mut accounts[1];
            ensure(pool_acc.is_writable(), AudrenError::InvalidAccount)?;
            ensure(
                cfg.authority != ZERO_ADDRESS && signer_addr == cfg.authority,
                AudrenError::Unauthorized,
            )?;
            ensure(cfg.paused == PAUSE_OPEN, AudrenError::PoolPaused)?;
            // Renouncing authority disables any active `PoolGuardian`; gate behind selective
            // timelock (`TIMELOCK_KIND_RENOUNCE_AUTHORITY`) whenever `timelock_delay_slots > 0`.
            let now = Clock::get()?.slot;
            let expected_hash = timelock_hash_renounce_authority(program_id, pool_id);
            verify_and_consume_timelock(
                pool_acc,
                &cfg,
                TIMELOCK_KIND_RENOUNCE_AUTHORITY,
                expected_hash,
                now,
            )?;
            let mut pd = pool_acc.try_borrow_mut()?;
            pd[PL_OFF_AUTHORITY..PL_OFF_AUTHORITY + 32].fill(0);
            pd[PL_OFF_PENDING_AUTHORITY..PL_OFF_PENDING_AUTHORITY + 32].fill(0);
            clear_timelock_fields(&mut pd);
            Ok(())
        }
        UPDATE_POOL_SET_GUARDIAN => {
            ix_update_pool_set_guardian(program_id, pool_id, &cfg, accounts, data)
        }
        UPDATE_POOL_SET_VAULT_GUARD => {
            ix_update_pool_set_vault_guard(program_id, pool_id, &cfg, accounts, data)
        }
        UPDATE_POOL_SET_TIMELOCK_DELAY => {
            // pool_id(4) + action(1) + new_delay_slots(8) = 13 B
            ensure(data.len() == 13, AudrenError::InvalidInstruction)?;
            let pool_acc = &mut accounts[1];
            ensure(pool_acc.is_writable(), AudrenError::InvalidAccount)?;
            ensure(
                cfg.authority != ZERO_ADDRESS && signer_addr == cfg.authority,
                AudrenError::Unauthorized,
            )?;
            let new_delay = read_u64(data, 5);
            ensure(new_delay <= MAX_TIMELOCK_DELAY_SLOTS, AudrenError::InvalidInstruction)?;
            if new_delay < cfg.timelock_delay_slots {
                let now = Clock::get()?.slot;
                let expected_hash = timelock_hash_reduce_delay(program_id, pool_id, new_delay);
                verify_and_consume_timelock(
                    pool_acc,
                    &cfg,
                    TIMELOCK_KIND_REDUCE_DELAY,
                    expected_hash,
                    now,
                )?;
            }
            let mut pd = pool_acc.try_borrow_mut()?;
            pd[PL_OFF_TIMELOCK_DELAY_SLOTS..PL_OFF_TIMELOCK_DELAY_SLOTS + 8]
                .copy_from_slice(&new_delay.to_le_bytes());
            // Raising the timelock delay clears any pre-queued approval stamped under a shorter
            // delay so an authority cannot pre-queue at delay=0 and raise the delay afterward.
            if new_delay > cfg.timelock_delay_slots {
                clear_timelock_fields(&mut pd);
            }
            Ok(())
        }
        UPDATE_POOL_QUEUE_TIMELOCK => {
            // pool_id(4) + action(1) + kind(1: 1..=7) + action_hash(32) = 38 B
            ensure(data.len() == 38, AudrenError::InvalidInstruction)?;
            let pool_acc = &mut accounts[1];
            ensure(pool_acc.is_writable(), AudrenError::InvalidAccount)?;
            ensure(
                cfg.authority != ZERO_ADDRESS && signer_addr == cfg.authority,
                AudrenError::Unauthorized,
            )?;
            let kind = data[5];
            let action_hash = read_32(data, 6);
            ensure(
                (TIMELOCK_KIND_UNPAUSE..=TIMELOCK_KIND_RENOUNCE_AUTHORITY).contains(&kind)
                    && action_hash != [0u8; 32],
                AudrenError::InvalidInstruction,
            )?;
            let now = Clock::get()?.slot;
            let eta = now
                .checked_add(cfg.timelock_delay_slots)
                .ok_or_else(|| err(AudrenError::Overflow))?;
            let mut pd = pool_acc.try_borrow_mut()?;
            pd[PL_OFF_TIMELOCK_PENDING_KIND] = kind;
            pd[PL_OFF_TIMELOCK_ETA_SLOT..PL_OFF_TIMELOCK_ETA_SLOT + 8]
                .copy_from_slice(&eta.to_le_bytes());
            pd[PL_OFF_TIMELOCK_ACTION_HASH..PL_OFF_TIMELOCK_ACTION_HASH + 32]
                .copy_from_slice(&action_hash);
            Ok(())
        }
        UPDATE_POOL_CANCEL_TIMELOCK => {
            // pool_id(4) + action(1) = 5 B (authority OR active guardian may defensively cancel)
            ensure(data.len() == 5, AudrenError::InvalidInstruction)?;
            ensure(accounts[1].is_writable(), AudrenError::InvalidAccount)?;
            ensure(cfg.authority != ZERO_ADDRESS, AudrenError::Unauthorized)?;
            if signer_addr != cfg.authority {
                ensure(accounts.len() >= 3, AudrenError::Unauthorized)?;
                verify_active_guardian(program_id, pool_id, &cfg, &signer_addr, &accounts[2])?;
                // A guardian may defensively cancel Unpause/Loosen/ReduceDelay/RotateVk/Accept/Renounce,
                // but NEVER `TIMELOCK_KIND_SET_GUARDIAN` (prevents infinite self-preservation veto).
                ensure(
                    cfg.timelock_pending_kind != TIMELOCK_KIND_SET_GUARDIAN,
                    AudrenError::Unauthorized,
                )?;
            }
            let mut pd = accounts[1].try_borrow_mut()?;
            clear_timelock_fields(&mut pd);
            Ok(())
        }
        UPDATE_POOL_ROTATE_VK => {
            // pool_id(4) + action(1) + new_vk_id(1) = 6 B
            // Accounts: [authority, pool_acc, tree_acc, roots_acc]
            ensure(data.len() == 6, AudrenError::InvalidInstruction)?;
            let [authority, pool_acc, tree_acc, roots_acc, ..] = accounts else {
                return Err(err(AudrenError::InvalidInstruction));
            };
            ensure(
                cfg.authority != ZERO_ADDRESS && authority.address() == &cfg.authority,
                AudrenError::Unauthorized,
            )?;
            ensure(pool_acc.is_writable(), AudrenError::InvalidAccount)?;
            let new_vk_id = data[5];
            ensure(
                new_vk_id != cfg.vk_id && is_supported_vk_id(new_vk_id),
                AudrenError::InvalidVkId,
            )?;
            let now = Clock::get()?.slot;
            let expected_hash = timelock_hash_rotate_vk(program_id, pool_id, new_vk_id);
            verify_and_consume_timelock(
                pool_acc,
                &cfg,
                TIMELOCK_KIND_ROTATE_VK,
                expected_hash,
                now,
            )?;
            rotate_root_history_vk_v2(program_id, pool_id, new_vk_id, tree_acc, roots_acc, now)?;
            let mut pd = pool_acc.try_borrow_mut()?;
            pd[PL_OFF_VK_ID] = new_vk_id;
            Ok(())
        }
        _ => Err(err(AudrenError::InvalidInstruction)),
    }
}

#[inline(never)]
fn ix_update_pool_set_guardian(
    program_id: &Address,
    pool_id: u32,
    cfg: &PoolConfig,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    // pool_id(4) + action(1) + guardian(32) = 37 B
    // Accounts: [authority, pool_acc, guardian_acc, sys_prog, (optional rent_payer)]
    ensure(data.len() == 37, AudrenError::InvalidInstruction)?;
    let [authority, pool_acc, guardian_acc, sys_prog, tail @ ..] = accounts else {
        return Err(err(AudrenError::InvalidInstruction));
    };
    ensure(
        cfg.authority != ZERO_ADDRESS && authority.address() == &cfg.authority,
        AudrenError::Unauthorized,
    )?;
    ensure(
        guardian_acc.is_writable() && sys_prog.address() == &SYSTEM_PROGRAM_ID,
        AudrenError::InvalidAccount,
    )?;
    let rent_payer: &AccountView = if let Some(rp) = tail.first() {
        ensure(rp.is_signer() && rp.is_writable(), AudrenError::InvalidAccount)?;
        rp
    } else {
        ensure(authority.is_writable(), AudrenError::InvalidAccount)?;
        authority
    };

    let (exp_gd, gd_bump) = guardian_pda(program_id, pool_id);
    ensure(guardian_acc.address() == &exp_gd, AudrenError::InvalidPda)?;
    let pool_le = pool_id.to_le_bytes();
    let new_guardian = read_32(data, 5);

    if guardian_acc.owned_by(&SYSTEM_PROGRAM_ID) && guardian_acc.is_data_empty() {
        let gb = [gd_bump];
        create_pda_safe(
            rent_payer,
            guardian_acc,
            sys_prog,
            GUARDIAN_LEN,
            program_id,
            &[Seed::from(GUARDIAN_SEED), Seed::from(&pool_le), Seed::from(&gb)],
        )?;
        let mut gd = guardian_acc.try_borrow_mut()?;
        gd[GD_OFF_MAGIC..GD_OFF_MAGIC + 8].copy_from_slice(&GUARDIAN_MAGIC);
        gd[GD_OFF_VERSION] = PROTOCOL_VERSION;
        gd[GD_OFF_BUMP] = gd_bump;
        gd[GD_OFF_POOL_ID..GD_OFF_POOL_ID + 4].copy_from_slice(&pool_le);
        gd[GD_OFF_GUARDIAN..GD_OFF_GUARDIAN + 32].copy_from_slice(&new_guardian);
        gd[GD_OFF_AUTHORITY_EPOCH..GD_OFF_AUTHORITY_EPOCH + 4]
            .copy_from_slice(&cfg.authority_epoch.to_le_bytes());
        Ok(())
    } else {
        check_owned_and_magic(guardian_acc, program_id, GUARDIAN_LEN, &GUARDIAN_MAGIC)?;
        let needs_timelock = {
            let gd = guardian_acc.try_borrow()?;
            ensure(
                gd[GD_OFF_VERSION] == PROTOCOL_VERSION && read_u32(&gd, GD_OFF_POOL_ID) == pool_id,
                AudrenError::InvalidAccount,
            )?;
            let prev_guardian = read_32(&gd, GD_OFF_GUARDIAN);
            let prev_epoch = read_u32(&gd, GD_OFF_AUTHORITY_EPOCH);
            prev_guardian != [0u8; 32]
                && prev_epoch == cfg.authority_epoch
                && prev_guardian != new_guardian
        };
        // Replacing or removing an active guardian requires selective timelock so a compromised
        // authority cannot silently swap the guardian and bypass cancellation protection.
        if needs_timelock {
            let now = Clock::get()?.slot;
            let expected_hash = timelock_hash_set_guardian(program_id, pool_id, &new_guardian);
            verify_and_consume_timelock(
                pool_acc,
                cfg,
                TIMELOCK_KIND_SET_GUARDIAN,
                expected_hash,
                now,
            )?;
        }
        let mut gd = guardian_acc.try_borrow_mut()?;
        gd[GD_OFF_GUARDIAN..GD_OFF_GUARDIAN + 32].copy_from_slice(&new_guardian);
        gd[GD_OFF_AUTHORITY_EPOCH..GD_OFF_AUTHORITY_EPOCH + 4]
            .copy_from_slice(&cfg.authority_epoch.to_le_bytes());
        Ok(())
    }
}

#[inline(never)]
fn ix_update_pool_set_vault_guard(
    program_id: &Address,
    pool_id: u32,
    cfg: &PoolConfig,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    // pool_id(4) + action(1) + enabled(1) + max_outflow(8) + window_slots(8)
    // + max_single_tx(8) + reset_used(1) = 31 B
    // Accounts: [authority, pool_acc, guard_acc, mint_acc, sys_prog, (optional rent_payer)]
    ensure(data.len() == 31, AudrenError::InvalidInstruction)?;
    let [authority, pool_acc, guard_acc, mint_acc, sys_prog, tail @ ..] = accounts else {
        return Err(err(AudrenError::InvalidInstruction));
    };
    ensure(
        cfg.authority != ZERO_ADDRESS && authority.address() == &cfg.authority,
        AudrenError::Unauthorized,
    )?;
    ensure(
        guard_acc.is_writable() && sys_prog.address() == &SYSTEM_PROGRAM_ID,
        AudrenError::InvalidAccount,
    )?;
    let rent_payer: &AccountView = if let Some(rp) = tail.first() {
        ensure(rp.is_signer() && rp.is_writable(), AudrenError::InvalidAccount)?;
        rp
    } else {
        ensure(authority.is_writable(), AudrenError::InvalidAccount)?;
        authority
    };

    let mint_owner = if mint_acc.owned_by(&SPL_TOKEN_ID) {
        &SPL_TOKEN_ID
    } else if mint_acc.owned_by(&TOKEN_2022_ID) {
        &TOKEN_2022_ID
    } else {
        return Err(err(AudrenError::InvalidTokenAccount));
    };
    let _ = load_mint_info(mint_acc, mint_owner)?;

    let enabled = data[5];
    let max_outflow = read_u64(data, 6);
    let window_slots = read_u64(data, 14);
    let max_single_tx = read_u64(data, 22);
    let reset_used = data[30];
    ensure(enabled <= 1 && reset_used <= 1, AudrenError::InvalidInstruction)?;
    if enabled == 1 {
        ensure(
            max_outflow > 0
                && window_slots > 0
                && window_slots <= MAX_VAULT_GUARD_WINDOW_SLOTS
                && (max_single_tx == 0 || max_single_tx <= max_outflow),
            AudrenError::InvalidInstruction,
        )?;
    }

    let (exp_guard, vg_bump) = vault_guard_pda(program_id, pool_id, mint_acc.address());
    ensure(guard_acc.address() == &exp_guard, AudrenError::InvalidPda)?;
    let pool_le = pool_id.to_le_bytes();
    let now = Clock::get()?.slot;

    let old_vg_opt: Option<VaultGuard> =
        if guard_acc.owned_by(&SYSTEM_PROGRAM_ID) && guard_acc.is_data_empty() {
            let vb = [vg_bump];
            create_pda_safe(
                rent_payer,
                guard_acc,
                sys_prog,
                VAULT_GUARD_LEN,
                program_id,
                &[
                    Seed::from(VAULT_GUARD_SEED),
                    Seed::from(&pool_le),
                    Seed::from(mint_acc.address().as_ref()),
                    Seed::from(&vb),
                ],
            )?;
            None
        } else {
            check_owned_and_magic(guard_acc, program_id, VAULT_GUARD_LEN, &VAULT_GUARD_MAGIC)?;
            let gd = guard_acc.try_borrow()?;
            let prev = VaultGuard::decode(&gd).ok_or_else(|| err(AudrenError::InvalidAccount))?;
            ensure(
                prev.pool_id == pool_id && prev.mint == *mint_acc.address().as_ref(),
                AudrenError::InvalidAccount,
            )?;
            Some(prev)
        };

    // Selective timelock: loosening an active VaultGuard OR wiping non-zero debt requires timelock
    if let Some(prev) = old_vg_opt {
        let loosens = prev.is_loosening_to(enabled == 1, max_outflow, window_slots, max_single_tx)
            || (prev.enabled && reset_used == 1 && prev.decayed_used(now) > 0);
        if loosens {
            let expected_hash = timelock_hash_loosen_vault_guard(
                program_id,
                pool_id,
                mint_acc.address(),
                enabled,
                max_outflow,
                window_slots,
                max_single_tx,
                reset_used,
            );
            verify_and_consume_timelock(
                pool_acc,
                cfg,
                TIMELOCK_KIND_LOOSEN_VAULT_GUARD,
                expected_hash,
                now,
            )?;
        }
    }

    let mut gd = guard_acc.try_borrow_mut()?;
    let next_used = if let Some(prev) = old_vg_opt {
        if reset_used == 1 {
            0u64
        } else {
            let settled = prev.decayed_used(now);
            if enabled == 1 {
                settled.min(max_outflow)
            } else {
                settled
            }
        }
    } else {
        gd[VG_OFF_MAGIC..VG_OFF_MAGIC + 8].copy_from_slice(&VAULT_GUARD_MAGIC);
        gd[VG_OFF_VERSION] = PROTOCOL_VERSION;
        gd[VG_OFF_BUMP] = vg_bump;
        gd[VG_OFF_POOL_ID..VG_OFF_POOL_ID + 4].copy_from_slice(&pool_le);
        gd[VG_OFF_MINT..VG_OFF_MINT + 32].copy_from_slice(mint_acc.address().as_ref());
        0u64
    };

    gd[VG_OFF_ENABLED] = enabled;
    gd[VG_OFF_MAX_OUTFLOW..VG_OFF_MAX_OUTFLOW + 8].copy_from_slice(&max_outflow.to_le_bytes());
    gd[VG_OFF_WINDOW_SLOTS..VG_OFF_WINDOW_SLOTS + 8].copy_from_slice(&window_slots.to_le_bytes());
    gd[VG_OFF_MAX_SINGLE_TX..VG_OFF_MAX_SINGLE_TX + 8]
        .copy_from_slice(&max_single_tx.to_le_bytes());
    gd[VG_OFF_USED_OUTFLOW..VG_OFF_USED_OUTFLOW + 8].copy_from_slice(&next_used.to_le_bytes());
    gd[VG_OFF_LAST_SLOT..VG_OFF_LAST_SLOT + 8].copy_from_slice(&now.to_le_bytes());
    Ok(())
}

// =============================================================================
// 0x18 TripSoundnessCanary (Provably Unsatisfiable BLS12-381 Circuit Breaker)
// =============================================================================

#[inline(never)]
fn ix_trip_soundness_canary(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    // pool_id(4) + vk_id(1) + proof_192(192) = 197 B
    ensure(data.len() == 5 + GROTH16_PROOF_LEN, AudrenError::InvalidInstruction)?;
    let [pool_acc, ..] = accounts else {
        return Err(err(AudrenError::InvalidInstruction));
    };
    ensure(pool_acc.is_writable(), AudrenError::InvalidAccount)?;

    let pool_id = read_u32(data, 0);
    let vk_id = data[4];
    let proof_192: &[u8; GROTH16_PROOF_LEN] = data[5..5 + GROTH16_PROOF_LEN].try_into().unwrap();

    let cfg = load_and_verify_pool(program_id, pool_id, pool_acc)?;
    ensure(cfg.paused < PAUSE_HARD_FREEZE, AudrenError::PoolPaused)?;
    ensure(vk_id == cfg.vk_id, AudrenError::InvalidVkId)?;

    let pool_le = pool_id.to_le_bytes();
    let canary_ctx = mask_to_fr_be(sha256_v(&[
        SOUNDNESS_CANARY_DOMAIN_PQ1,
        program_id.as_ref(),
        &pool_le,
        &[vk_id],
    ]));
    verify_soundness_canary_192(vk_id, proof_192, canary_ctx)?;

    let mut pd = pool_acc.try_borrow_mut()?;
    pd[PL_OFF_PAUSED] = PAUSE_HARD_FREEZE;
    if cfg.timelock_pending_kind != TIMELOCK_KIND_SET_GUARDIAN {
        clear_timelock_fields(&mut pd);
    }
    Ok(())
}

// =============================================================================
// 0x19 ArchiveRoot (Pause-Exempt Permanent 128 B RootCheckpoint: A_global + sha256_root)
// =============================================================================

#[inline(never)]
fn ix_archive_root(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    // pool_id(4) + ring_kind(1) + ring_idx(1) + expected_a_global(48) + expected_sha256_root(32) = 86 B
    ensure(
        data.len() == ARCHIVE_ROOT_DATA_LEN && accounts.len() >= 4,
        AudrenError::InvalidInstruction,
    )?;
    let [payer, roots_acc, checkpoint_acc, sys_prog, ..] = accounts else {
        return Err(err(AudrenError::InvalidInstruction));
    };
    ensure(
        payer.is_signer()
            && payer.is_writable()
            && checkpoint_acc.is_writable()
            && sys_prog.address() == &SYSTEM_PROGRAM_ID,
        AudrenError::InvalidAccount,
    )?;

    let pool_id = read_u32(data, 0);
    let ring_kind = data[4];
    let ring_idx = data[5];
    let expected_a_global = read_48(data, 6);
    let expected_sha256_root = read_32(data, 54);

    ensure(ring_kind <= ROOT_RING_EPOCH, AudrenError::InvalidRootRing)?;
    let max_ring_len = if ring_kind == ROOT_RING_SLOT {
        SLOT_RING_LEN
    } else {
        EPOCH_RING_LEN
    };
    ensure((ring_idx as usize) < max_ring_len, AudrenError::RootIndexOutOfBounds)?;
    ensure((expected_a_global[0] & 0x80) != 0, AudrenError::InvalidFieldElement)?;

    // Pause-exempt & read-only GlobalRootHistory
    let (roots_vk_id, _, _) = verify_roots_pda_v2(program_id, pool_id, roots_acc)?;

    let cp_seed_hash = sha256_v(&[
        CHECKPOINT_SEED_DOMAIN,
        &[roots_vk_id],
        &expected_a_global,
        &expected_sha256_root,
    ]);
    let (exp_cp, cp_bump) = root_checkpoint_pda(program_id, pool_id, &cp_seed_hash);
    ensure(checkpoint_acc.address() == &exp_cp, AudrenError::InvalidPda)?;

    // Idempotent fast path BEFORE ring lookup
    if checkpoint_acc.owned_by(program_id) {
        let cd = checkpoint_acc.try_borrow()?;
        let cp = RootCheckpoint::decode(&cd).ok_or_else(|| err(AudrenError::InvalidAccount))?;
        ensure(
            cp.bump == cp_bump
                && cp.pool_id == pool_id
                && cp.vk_id == roots_vk_id
                && cp.a_global == expected_a_global
                && cp.sha256_root == expected_sha256_root,
            AudrenError::InvalidAccount,
        )?;
        return Ok(());
    }

    // Match against requested ring entry (or fallback scan across latest tip + all epoch_ring entries)
    let (matched_ring_kind, root_slot) = {
        let rd = roots_acc.try_borrow()?;
        let slot_cursor = read_u16(&rd, RT_OFF_SLOT_CURSOR) as usize;
        let slot_count = read_u16(&rd, RT_OFF_SLOT_COUNT) as usize;
        let epoch_count = read_u16(&rd, RT_OFF_EPOCH_COUNT) as usize;
        ensure(
            (1..=SLOT_RING_LEN).contains(&slot_count)
                && slot_cursor < slot_count
                && (1..=EPOCH_RING_LEN).contains(&epoch_count),
            AudrenError::RootHistoryMismatch,
        )?;

        let tip_off = RT_OFF_SLOT_RING + slot_cursor * SLOT_ENTRY_LEN;
        let tip_matches = rd[tip_off..tip_off + 48] == expected_a_global
            && rd[RT_OFF_LATEST_SHA256_ROOT..RT_OFF_LATEST_SHA256_ROOT + 32]
                == expected_sha256_root;

        let mut found: Option<(u8, u64)> = None;

        if ring_kind == ROOT_RING_SLOT && (ring_idx as usize) == slot_cursor && tip_matches {
            found = Some((ROOT_RING_SLOT, read_u64(&rd, tip_off + 48)));
        } else if ring_kind == ROOT_RING_EPOCH && (ring_idx as usize) < epoch_count {
            let e_off = RT_OFF_EPOCH_RING + (ring_idx as usize) * EPOCH_ENTRY_LEN;
            if rd[e_off..e_off + 48] == expected_a_global
                && rd[e_off + 48..e_off + 80] == expected_sha256_root
            {
                found = Some((ROOT_RING_EPOCH, read_u64(&rd, e_off + 80)));
            }
        }

        if found.is_none() && tip_matches {
            found = Some((ROOT_RING_SLOT, read_u64(&rd, tip_off + 48)));
        }

        if found.is_none() {
            let mut j = 0usize;
            while j < epoch_count {
                let e_off = RT_OFF_EPOCH_RING + j * EPOCH_ENTRY_LEN;
                if rd[e_off..e_off + 48] == expected_a_global
                    && rd[e_off + 48..e_off + 80] == expected_sha256_root
                {
                    found = Some((ROOT_RING_EPOCH, read_u64(&rd, e_off + 80)));
                    break;
                }
                j += 1;
            }
        }
        found.ok_or_else(|| err(AudrenError::RootHistoryMismatch))?
    };

    let archived_slot = Clock::get()?.slot;
    ensure(archived_slot >= root_slot, AudrenError::RootHistoryMismatch)?;

    let pool_le = pool_id.to_le_bytes();
    let bump_arr = [cp_bump];
    create_pda_safe(
        payer,
        checkpoint_acc,
        sys_prog,
        ROOT_CHECKPOINT_LEN,
        program_id,
        &[
            Seed::from(ROOT_CHECKPOINT_SEED),
            Seed::from(&pool_le),
            Seed::from(&cp_seed_hash),
            Seed::from(&bump_arr),
        ],
    )?;

    let mut cd = checkpoint_acc.try_borrow_mut()?;
    cd[CP_OFF_MAGIC..CP_OFF_MAGIC + 8].copy_from_slice(&ROOT_CHECKPOINT_MAGIC);
    cd[CP_OFF_VERSION] = PROTOCOL_VERSION;
    cd[CP_OFF_VK_ID] = roots_vk_id;
    cd[CP_OFF_RING_KIND] = matched_ring_kind;
    cd[CP_OFF_BUMP] = cp_bump;
    cd[CP_OFF_POOL_ID..CP_OFF_POOL_ID + 4].copy_from_slice(&pool_le);
    cd[CP_OFF_ROOT_SLOT..CP_OFF_ROOT_SLOT + 8].copy_from_slice(&root_slot.to_le_bytes());
    cd[CP_OFF_A_GLOBAL..CP_OFF_A_GLOBAL + 48].copy_from_slice(&expected_a_global);
    cd[CP_OFF_SHA256_ROOT..CP_OFF_SHA256_ROOT + 32].copy_from_slice(&expected_sha256_root);
    cd[CP_OFF_ARCHIVED_SLOT..CP_OFF_ARCHIVED_SLOT + 8]
        .copy_from_slice(&archived_slot.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verifier::{g1_compress_be, BLS12_381_FQ_HALF_BE};

    #[cfg(not(feature = "no-entrypoint"))]
    #[test]
    fn embedded_security_txt_matches_package_version() {
        let ver = concat!("source_release\0v", env!("CARGO_PKG_VERSION"), "\0");
        assert!(SECURITY_TXT.contains(ver));
        assert!(SECURITY_TXT.contains("email:security@audren.xyz"));
    }

    #[test]
    fn asset_id_is_canonical_and_distinct() {
        let wsol = derive_asset_id(&audren_core::WSOL_MINT);
        let usdc_mock = derive_asset_id(&[0x11u8; 32]);
        assert!(audren_core::is_canonical_fr(&wsol));
        assert!(audren_core::is_canonical_fr(&usdc_mock));
        assert_ne!(wsol, usdc_mock);
    }

    #[test]
    fn canonical_v2_pda_derivation_is_distinct() {
        let prog = Address::new_from_array(audren_core::AUDREN_PROGRAM_ID);
        let (p0, _) = pool_pda(&prog, 0);
        let (va0, _) = vault_auth_pda(&prog, 0);
        let (rt0, _) = roots_pda(&prog, 0);
        assert_ne!(p0, va0);
        assert_ne!(p0, rt0);
        assert_ne!(va0, rt0);
        // Must NEVER collide with retired v1 Pool #0 PDAs!
        let v1_pool0 = Address::new_from_array(audren_core::decode_base58(
            "5Bvt5f5QMfsVb9TyX8bzkRMvAX6JSWwRtnymGveF9U3G",
        ));
        assert_ne!(p0, v1_pool0);
    }

    #[test]
    fn g1_compress_identity_and_sign_bit_exact() {
        assert_eq!(g1_compress_be(&[0u8; 96]), BLS12_381_G1_IDENTITY_COMPRESSED);
        let mut p = [0u8; 96];
        p[0] = 0x12;
        p[48..96].copy_from_slice(&BLS12_381_FQ_HALF_BE);
        // y == (q-1)/2 -> NOT lexicographically largest (sign bit 0x20 == 0)
        let c_lo = g1_compress_be(&p);
        assert_eq!(c_lo[0], 0x80 | 0x12);
        // y == (q+1)/2 -> lexicographically largest (sign bit 0x20 == 1)
        p[95] += 1;
        let c_hi = g1_compress_be(&p);
        assert_eq!(c_hi[0], 0x80 | 0x20 | 0x12);
    }

    #[test]
    fn rent_minimum_balance_pure_integer_ieee754() {
        const LPBY: u64 = 3_480;
        assert_eq!(compute_rent_minimum_balance(LPBY, 2.0f64.to_bits(), 0).unwrap(), 890_880);
        assert_eq!(
            compute_rent_minimum_balance(LPBY, 2.0f64.to_bits(), POOL_STATE_LEN).unwrap(),
            2_672_640
        );
        assert_eq!(compute_rent_minimum_balance(LPBY, 1.0f64.to_bits(), 0).unwrap(), 445_440);
        assert_eq!(
            compute_rent_minimum_balance(LPBY, f64::NAN.to_bits(), 0),
            Err(ProgramError::UnsupportedSysvar)
        );
    }

    #[test]
    fn token_account_security_detects_frozen_and_confidential_transfer_ext() {
        let mint = [0x11u8; 32];
        let owner = [0x22u8; 32];
        let make_base = |state: u8| -> [u8; SPL_ACCOUNT_LEN] {
            let mut buf = [0u8; SPL_ACCOUNT_LEN];
            buf[0..32].copy_from_slice(&mint);
            buf[32..64].copy_from_slice(&owner);
            buf[64..72].copy_from_slice(&42u64.to_le_bytes());
            buf[108] = state;
            buf
        };
        let init_snap = parse_token_account_security(&SPL_TOKEN_ID, &make_base(1)).unwrap();
        assert!(!init_snap.is_frozen && !init_snap.has_restrictive_ext);
        let frozen_snap = parse_token_account_security(&SPL_TOKEN_ID, &make_base(2)).unwrap();
        assert!(frozen_snap.is_frozen);

        let mut t22_ct = make_base(1).to_vec();
        t22_ct.push(TOKEN_2022_ACCOUNT_TYPE_ACCOUNT);
        t22_ct.extend_from_slice(&TOKEN_2022_EXT_CONFIDENTIAL_TRANSFER_ACCOUNT.to_le_bytes());
        t22_ct.extend_from_slice(&4u16.to_le_bytes());
        t22_ct.extend_from_slice(&[0u8; 4]);
        let ct_snap = parse_token_account_security(&TOKEN_2022_ID, &t22_ct).unwrap();
        assert!(ct_snap.has_restrictive_ext);
    }
}
