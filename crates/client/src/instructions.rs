//! Builders for all 10 unified Audren v2 instructions (`0x10..=0x19`), exact `ctx_hash`
//! transcripts, selective timelock action hashes, zero-crank `OpenPage` planning across all 6 page
//! kinds, and calibrated Compute Unit budget helpers.

use std::collections::{BTreeMap, BTreeSet};

use ark_bls12_381::Fr;
use ark_ff::PrimeField;
use audren_circuits::poseidon::fr_from_be_bytes_strict;
use audren_core::{
    instruction::{
        ARCHIVE_ROOT_WIRE_LEN, ASSET_MODE_PRIVATE, ASSET_MODE_PUBLIC, CTX_DOMAIN_EXEC_VIA_ESCROW,
        CTX_DOMAIN_ROUTER_ACCOUNTS, CTX_DOMAIN_TRANSACT, DEPOSIT_FLAG_DYNAMIC_MEMO,
        DEPOSIT_FLAG_FEE_FROM_AMOUNT, DEPOSIT_FLAG_KEM_CAPSULE, DEPOSIT_FLAG_NATIVE_SOL,
        DEPOSIT_FLAG_NEXT_BUNDLE, DEPOSIT_FLAG_NEXT_KEM, DEPOSIT_FLAG_NEXT_MEMO,
        DEPOSIT_FLAG_SEPARATE_RENT_PAYER, EXEC_EXT_CTX_BOUND_MASK, EXEC_EXT_FLAG_NATIVE_SOL_OUT,
        EXEC_EXT_FLAG_NEXT_BUNDLE, EXEC_EXT_FLAG_NEXT_KEM, EXEC_EXT_FLAG_NEXT_SIBLING,
        EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS, EXEC_FLAG_EXTENDED, EXEC_FLAG_FEE_ON_OUTPUT,
        EXEC_FLAG_NATIVE_SOL_IN, EXEC_FLAG_NEXT_MEMO, EXEC_FLAG_NEXT_NF, EXEC_FLAG_OUT_KEM_CAPSULE,
        EXEC_FLAG_REFUND_LEFTOVER, EXEC_FLAG_ZERO_OUTPUT, GROTH16_PROOF_LEN,
        OPEN_PAGE_BUNDLE_LOOKAHEAD_SLOT, OPEN_PAGE_KEM_LOOKAHEAD_SLOT, OPEN_PAGE_KIND_BUNDLE,
        OPEN_PAGE_KIND_KEM, OPEN_PAGE_KIND_MEMO, OPEN_PAGE_KIND_NULLIFIER, OPEN_PAGE_KIND_SIBLING,
        OPEN_PAGE_KIND_SUBROOT, OPEN_PAGE_MEMO_LOOKAHEAD_SLOT, OPEN_PAGE_NF_LOOKAHEAD_SLOT,
        OPEN_PAGE_SIBLING_LOOKAHEAD_SLOT, OPEN_PAGE_SUBROOT_LOOKAHEAD_SLOT, OPEN_PAGE_WIRE_LEN,
        PAUSE_HARD_FREEZE, SOUNDNESS_CANARY_DOMAIN, TAG_ARCHIVE_ROOT, TAG_DEPOSIT,
        TAG_EXEC_VIA_ESCROW, TAG_INIT_POOL, TAG_OPEN_PAGE, TAG_REGISTER_KEM_KEY, TAG_SET_PAUSED,
        TAG_TRANSACT, TAG_TRIP_SOUNDNESS_CANARY, TAG_UPDATE_POOL, TIMELOCK_ACTION_DOMAIN,
        TIMELOCK_KIND_ACCEPT_AUTHORITY, TIMELOCK_KIND_LOOSEN_VAULT_GUARD,
        TIMELOCK_KIND_REDUCE_DELAY, TIMELOCK_KIND_RENOUNCE_AUTHORITY, TIMELOCK_KIND_ROTATE_VK,
        TIMELOCK_KIND_SET_GUARDIAN, TIMELOCK_KIND_UNPAUSE, TRANSACT_FLAG_NEXT_BUNDLE, TRANSACT_FLAG_NEXT_KEM,
        TRANSACT_FLAG_NEXT_MEMO, TRANSACT_FLAG_NEXT_NF, TRANSACT_FLAG_NEXT_SIBLING,
        UPDATE_POOL_ACCEPT_AUTHORITY, UPDATE_POOL_CANCEL_TIMELOCK, UPDATE_POOL_PARAMS,
        UPDATE_POOL_PROPOSE_AUTHORITY, UPDATE_POOL_QUEUE_TIMELOCK, UPDATE_POOL_RENOUNCE_AUTHORITY,
        UPDATE_POOL_ROTATE_VK, UPDATE_POOL_SET_GUARDIAN, UPDATE_POOL_SET_TIMELOCK_DELAY,
        UPDATE_POOL_SET_VAULT_GUARD, WITHDRAW_FLAG_UNWRAP_WSOL,
    },
    layout::{
        TreeStateHeader, BUNDLES_PER_PAGE, DYN_MEMO_HEAD_LEN, KEMS_PER_PAGE, MEMO_CT_LEN,
        MEMO_ENTRY_WIRE_LEN, MEMO_NOTES_PER_PAGE, NF_PER_PAGE, SIBLINGS_PER_PAGE,
        SUBROOTS_PER_PAGE, SUBROOT_CHUNK_BUNDLES,
    },
    CLASSIC_TOKEN_PROGRAM_ID, CU_LIMIT_ARCHIVE_ROOT, CU_LIMIT_DEPOSIT, CU_LIMIT_DEPOSIT_HOOK,
    CU_LIMIT_EXEC_VIA_ESCROW_BASE, CU_LIMIT_INIT_POOL, CU_LIMIT_OPEN_PAGE,
    CU_LIMIT_REGISTER_KEM_KEY, CU_LIMIT_TRANSACT_FULL_EXIT, CU_LIMIT_TRANSACT_PRIVATE,
    CU_LIMIT_TRANSACT_WITHDRAW, CU_LIMIT_TRANSACT_WITHDRAW_HOOK, CU_LIMIT_TRIP_SOUNDNESS_CANARY,
    EPOCH_RING_LEN, MAX_ROOT_EPOCH_INTERVAL, MAX_TIMELOCK_DELAY_SLOTS,
    MAX_VAULT_GUARD_WINDOW_SLOTS, NUM_ESCROW_SHARDS, ROOT_RING_EPOCH, ROOT_RING_SLOT,
    SLOT_RING_LEN, SYSTEM_PROGRAM_ID, WSOL_MINT, XWING_CT_LEN, XWING_PK_LEN,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use solana_address::Address;

use crate::{
    keys::compute_kem_key_hash,
    pda::{
        derive_bundle_pda, derive_escrow_pda, derive_guardian_pda, derive_kem_key_registry_pda,
        derive_kem_pda, derive_memo_pda, derive_nf_page_pda, derive_nullifier_pda, derive_pool_pda,
        derive_rent_vault_pda, derive_root_checkpoint_pda, derive_roots_pda, derive_sibling_pda,
        derive_subroot_pda, derive_tree_pda, derive_unwrap_pda, derive_vault_auth_pda,
        derive_vault_guard_pda,
    },
    ClientError,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudrenAccountMeta {
    pub pubkey: [u8; 32],
    pub is_signer: bool,
    pub is_writable: bool,
}

impl AudrenAccountMeta {
    pub fn writable(addr: Address, is_signer: bool) -> Self {
        Self {
            pubkey: addr.to_bytes(),
            is_signer,
            is_writable: true,
        }
    }

    pub fn readonly(addr: Address, is_signer: bool) -> Self {
        Self {
            pubkey: addr.to_bytes(),
            is_signer,
            is_writable: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudrenInstruction {
    pub program_id: [u8; 32],
    pub accounts: Vec<AudrenAccountMeta>,
    pub data: Vec<u8>,
}

/// Governance actions accepted by `UpdatePool` (`TAG_UPDATE_POOL = 0x17`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdatePoolAction {
    UpdateParams {
        note_rent_fee: u64,
        nf_rent_fee: u64,
        kem_rent_fee: u64,
    },
    ProposeAuthority {
        pending_authority: Address,
    },
    AcceptAuthority,
    RenounceAuthority,
    SetGuardian {
        guardian: Address,
        /// Optional separate fee/rent payer when authority is a multisig PDA.
        rent_payer: Option<Address>,
    },
    SetVaultGuard {
        mint: Address,
        enabled: bool,
        max_outflow: u64,
        window_slots: u64,
        max_single_tx: u64,
        reset_used: bool,
        /// Optional separate fee/rent payer when authority is a multisig PDA.
        rent_payer: Option<Address>,
    },
    SetTimelockDelay {
        new_delay_slots: u64,
    },
    QueueTimelock {
        kind: u8,
        action_hash: [u8; 32],
    },
    CancelTimelock {
        /// Pass `true` when an active `PoolGuardian` cancels a queued timelock.
        as_guardian: bool,
    },
    /// Selectively timelocked in-place Groth16 verifying-key rotation (`vk_id` -> `new_vk_id`),
    /// recomputing `A_global_live` & `A_global_stable` directly from `TreeState` peaks in one tx.
    RotateVk {
        new_vk_id: u8,
    },
}

/// Single `OpenPage` (`TAG_OPEN_PAGE = 0x11`) candidate planned for zero-crank auto-opening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AutoOpenPageSpec {
    pub page_kind: u8,
    pub page_seq: u64,
    pub pda: Address,
    pub mandatory: bool,
}

/// Optional writable account context for `ExecViaEscrow` `ctx_hash` writability promotion,
/// ensuring 100% parity with Solana's instruction-wide writability merge in `try_build_exec_via_escrow`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExecCtxWritableAccounts {
    pub payer: Option<Address>,
    pub escrow_in_ata: Option<Address>,
    pub escrow_out_ata: Option<Address>,
    pub vault_in_ata: Option<Address>,
    pub vault_out_ata: Option<Address>,
    /// Additional transaction-wide writable accounts (e.g. writable Token-2022 `hook_accounts`
    /// or writable accounts from sibling instructions in the same transaction) that Solana
    /// promotes to writable across `router_accounts`.
    pub extra_writable: Vec<Address>,
}

impl ExecCtxWritableAccounts {
    /// Append every writable account from `hook_accounts` into `extra_writable` so `ctx_hash`
    /// matches Solana's transaction-wide writability promotion identically with
    /// [`try_build_exec_via_escrow`].
    pub fn with_hook_accounts(mut self, hook_accounts: &[AudrenAccountMeta]) -> Self {
        for h in hook_accounts {
            if h.is_writable {
                self.extra_writable.push(Address::new_from_array(h.pubkey));
            }
        }
        self
    }
}

/// Protocol-neutral `ExecViaEscrow` (`TAG_EXEC_VIA_ESCROW = 0x15`) execution mode flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecViaEscrowOptions {
    pub fee_on_output: bool,
    pub refund_leftover: bool,
    pub zero_output: bool,
    pub native_sol_in: bool,
    pub native_sol_out: bool,
    pub separate_hook_accounts: bool,
}

impl ExecViaEscrowOptions {
    pub fn bound_ext_flags(&self) -> u8 {
        (if self.native_sol_out {
            EXEC_EXT_FLAG_NATIVE_SOL_OUT
        } else {
            0
        }) | (if self.separate_hook_accounts {
            EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS
        } else {
            0
        })
    }

    pub fn bound_exec_flags(&self, has_out_kem: bool) -> u8 {
        (if has_out_kem {
            EXEC_FLAG_OUT_KEM_CAPSULE
        } else {
            0
        }) | (if self.fee_on_output {
            EXEC_FLAG_FEE_ON_OUTPUT
        } else {
            0
        }) | (if self.refund_leftover {
            EXEC_FLAG_REFUND_LEFTOVER
        } else {
            0
        }) | (if self.zero_output {
            EXEC_FLAG_ZERO_OUTPUT
        } else {
            0
        }) | (if self.native_sol_in {
            EXEC_FLAG_NATIVE_SOL_IN
        } else {
            0
        })
    }
}

/// Selective timelock action hash for lowering `PoolState.paused` (`SetPaused`).
pub fn timelock_hash_unpause(program_id: &Address, pool_id: u32, target_pause: u8) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TIMELOCK_ACTION_DOMAIN);
    h.update(program_id.as_ref());
    h.update(pool_id.to_le_bytes());
    h.update([TIMELOCK_KIND_UNPAUSE, target_pause]);
    h.finalize().into()
}

/// Selective timelock action hash for loosening an active `VaultGuard` or resetting non-zero debt.
#[allow(clippy::too_many_arguments)]
pub fn timelock_hash_loosen_vault_guard(
    program_id: &Address,
    pool_id: u32,
    mint: &Address,
    enabled: bool,
    max_outflow: u64,
    window_slots: u64,
    max_single_tx: u64,
    reset_used: bool,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TIMELOCK_ACTION_DOMAIN);
    h.update(program_id.as_ref());
    h.update(pool_id.to_le_bytes());
    h.update([TIMELOCK_KIND_LOOSEN_VAULT_GUARD]);
    h.update(mint.as_ref());
    h.update([u8::from(enabled)]);
    h.update(max_outflow.to_le_bytes());
    h.update(window_slots.to_le_bytes());
    h.update(max_single_tx.to_le_bytes());
    h.update([u8::from(reset_used)]);
    h.finalize().into()
}

/// Selective timelock action hash for reducing `PoolState.timelock_delay_slots`.
pub fn timelock_hash_reduce_delay(
    program_id: &Address,
    pool_id: u32,
    new_delay_slots: u64,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TIMELOCK_ACTION_DOMAIN);
    h.update(program_id.as_ref());
    h.update(pool_id.to_le_bytes());
    h.update([TIMELOCK_KIND_REDUCE_DELAY]);
    h.update(new_delay_slots.to_le_bytes());
    h.finalize().into()
}

/// Selective timelock action hash for in-place Groth16 VK rotation (`UPDATE_POOL_ROTATE_VK`).
pub fn timelock_hash_rotate_vk(program_id: &Address, pool_id: u32, new_vk_id: u8) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TIMELOCK_ACTION_DOMAIN);
    h.update(program_id.as_ref());
    h.update(pool_id.to_le_bytes());
    h.update([TIMELOCK_KIND_ROTATE_VK, new_vk_id]);
    h.finalize().into()
}

/// Selective timelock action hash for replacing or disabling an active `PoolGuardian`.
pub fn timelock_hash_set_guardian(
    program_id: &Address,
    pool_id: u32,
    new_guardian: &Address,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TIMELOCK_ACTION_DOMAIN);
    h.update(program_id.as_ref());
    h.update(pool_id.to_le_bytes());
    h.update([TIMELOCK_KIND_SET_GUARDIAN]);
    h.update(new_guardian.as_ref());
    h.finalize().into()
}

/// Selective timelock action hash for accepting a proposed pool authority (`UPDATE_POOL_ACCEPT_AUTHORITY`).
pub fn timelock_hash_accept_authority(
    program_id: &Address,
    pool_id: u32,
    new_authority: &Address,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TIMELOCK_ACTION_DOMAIN);
    h.update(program_id.as_ref());
    h.update(pool_id.to_le_bytes());
    h.update([TIMELOCK_KIND_ACCEPT_AUTHORITY]);
    h.update(new_authority.as_ref());
    h.finalize().into()
}

/// Selective timelock action hash for permanently renouncing pool authority (`UPDATE_POOL_RENOUNCE_AUTHORITY`).
pub fn timelock_hash_renounce_authority(program_id: &Address, pool_id: u32) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TIMELOCK_ACTION_DOMAIN);
    h.update(program_id.as_ref());
    h.update(pool_id.to_le_bytes());
    h.update([TIMELOCK_KIND_RENOUNCE_AUTHORITY]);
    h.finalize().into()
}

/// Validate `(root_ring_kind, root_ring_idx)` against v2 `GlobalRootHistory` ring capacities.
pub fn validate_root_ring(root_ring_kind: u8, root_ring_idx: u8) -> Result<(), ClientError> {
    match root_ring_kind {
        ROOT_RING_SLOT => {
            if (root_ring_idx as usize) >= SLOT_RING_LEN {
                return Err(ClientError::InvalidEncoding(
                    "root_ring_idx out of range for slot ring",
                ));
            }
        }
        ROOT_RING_EPOCH => {
            if (root_ring_idx as usize) >= EPOCH_RING_LEN {
                return Err(ClientError::InvalidEncoding(
                    "root_ring_idx out of range for epoch ring",
                ));
            }
        }
        _ => {
            return Err(ClientError::InvalidEncoding(
                "invalid root_ring_kind (expected 0 for slot ring or 1 for epoch ring)",
            ));
        }
    }
    Ok(())
}

// =============================================================================
// Calibrated Compute Unit Budget Helpers
// =============================================================================

pub const MAX_TX_CU_LIMIT: u32 = 1_400_000;
pub const CU_PER_PDA_BUMP_ITERATION: u32 = 1_500;
pub const CU_LIMIT_CREATE_ATA_CLASSIC: u32 = 30_000;
pub const CU_LIMIT_CREATE_ATA_TOKEN_2022: u32 = 45_000;
pub const CU_LIMIT_EXEC_VIA_ESCROW_T22_LEG: u32 = 30_000;

const fn saturating_usize_to_u32(n: usize) -> u32 {
    if n > u32::MAX as usize {
        u32::MAX
    } else {
        n as u32
    }
}

const fn clamp_tx_cu(cu: u32) -> u32 {
    if cu > MAX_TX_CU_LIMIT {
        MAX_TX_CU_LIMIT
    } else {
        cu
    }
}

pub const fn compute_bump_cu_margin(bumps: &[u8]) -> u32 {
    let mut total: u32 = 0;
    let mut i = 0;
    while i < bumps.len() {
        let delta = ((255u8 - bumps[i]) as u32).saturating_mul(CU_PER_PDA_BUMP_ITERATION);
        total = total.saturating_add(delta);
        if total >= MAX_TX_CU_LIMIT {
            return MAX_TX_CU_LIMIT;
        }
        i += 1;
    }
    total
}

pub const fn recommended_cu_limit_init_pool() -> u32 {
    CU_LIMIT_INIT_POOL
}

pub const fn recommended_cu_limit_register_kem_key() -> u32 {
    CU_LIMIT_REGISTER_KEM_KEY
}

pub const fn recommended_cu_limit_archive_root() -> u32 {
    CU_LIMIT_ARCHIVE_ROOT
}

pub const fn recommended_cu_limit_trip_soundness_canary() -> u32 {
    CU_LIMIT_TRIP_SOUNDNESS_CANARY
}

pub const fn recommended_cu_limit_open_page(open_page_count: usize) -> u32 {
    clamp_tx_cu(CU_LIMIT_OPEN_PAGE.saturating_mul(saturating_usize_to_u32(open_page_count)))
}

pub const fn recommended_cu_limit_create_ata(
    classic_ata_count: usize,
    token_2022_ata_count: usize,
) -> u32 {
    let classic =
        CU_LIMIT_CREATE_ATA_CLASSIC.saturating_mul(saturating_usize_to_u32(classic_ata_count));
    let t22 = CU_LIMIT_CREATE_ATA_TOKEN_2022
        .saturating_mul(saturating_usize_to_u32(token_2022_ata_count));
    clamp_tx_cu(classic.saturating_add(t22))
}

pub const fn recommended_cu_limit_deposit(has_transfer_hook: bool, open_page_count: usize) -> u32 {
    recommended_cu_limit_deposit_with_atas(has_transfer_hook, open_page_count, 0, 0)
}

pub const fn recommended_cu_limit_deposit_with_atas(
    has_transfer_hook: bool,
    open_page_count: usize,
    create_ata_count: usize,
    create_token_2022_ata_count: usize,
) -> u32 {
    let base = if has_transfer_hook {
        CU_LIMIT_DEPOSIT_HOOK
    } else {
        CU_LIMIT_DEPOSIT
    };
    clamp_tx_cu(
        base.saturating_add(recommended_cu_limit_open_page(open_page_count))
            .saturating_add(recommended_cu_limit_create_ata(
                create_ata_count,
                create_token_2022_ata_count,
            )),
    )
}

pub const fn recommended_cu_limit_transact(
    is_public_withdraw: bool,
    output_mask: u8,
    has_transfer_hook: bool,
    open_page_count: usize,
    create_ata_count: usize,
) -> u32 {
    recommended_cu_limit_transact_with_atas(
        is_public_withdraw,
        output_mask,
        has_transfer_hook,
        open_page_count,
        create_ata_count,
        0,
    )
}

pub const fn recommended_cu_limit_transact_with_atas(
    is_public_withdraw: bool,
    output_mask: u8,
    has_transfer_hook: bool,
    open_page_count: usize,
    create_ata_count: usize,
    create_token_2022_ata_count: usize,
) -> u32 {
    let base = if !is_public_withdraw {
        CU_LIMIT_TRANSACT_PRIVATE
    } else if has_transfer_hook {
        CU_LIMIT_TRANSACT_WITHDRAW_HOOK
    } else if output_mask == 0 {
        CU_LIMIT_TRANSACT_FULL_EXIT
    } else {
        CU_LIMIT_TRANSACT_WITHDRAW
    };
    clamp_tx_cu(
        base.saturating_add(recommended_cu_limit_open_page(open_page_count))
            .saturating_add(recommended_cu_limit_create_ata(
                create_ata_count,
                create_token_2022_ata_count,
            )),
    )
}

pub const fn recommended_cu_limit_exec_via_escrow(
    router_cu_estimate: u32,
    open_page_count: usize,
    create_ata_count: usize,
) -> u32 {
    recommended_cu_limit_exec_via_escrow_with_atas(
        router_cu_estimate,
        false,
        open_page_count,
        create_ata_count,
        0,
    )
}

pub const fn recommended_cu_limit_exec_via_escrow_with_atas(
    router_cu_estimate: u32,
    has_token_2022_leg: bool,
    open_page_count: usize,
    create_ata_count: usize,
    create_token_2022_ata_count: usize,
) -> u32 {
    let leg_cu = if has_token_2022_leg {
        CU_LIMIT_EXEC_VIA_ESCROW_T22_LEG
    } else {
        0
    };
    clamp_tx_cu(
        CU_LIMIT_EXEC_VIA_ESCROW_BASE
            .saturating_add(leg_cu)
            .saturating_add(router_cu_estimate)
            .saturating_add(recommended_cu_limit_open_page(open_page_count))
            .saturating_add(recommended_cu_limit_create_ata(
                create_ata_count,
                create_token_2022_ata_count,
            )),
    )
}

// =============================================================================
// Rent Fee & Unified 6-Page Rollover / Auto-Open Planning
// =============================================================================

fn sys_id() -> Address {
    Address::new_from_array(SYSTEM_PROGRAM_ID)
}

fn mask_to_fr(digest: &[u8; 32]) -> Fr {
    let m = audren_core::mask_to_fr_be(*digest);
    Fr::from_be_bytes_mod_order(&m)
}

/// Deterministic `Deposit` (`DEPOSIT_FLAG_FEE_FROM_AMOUNT`) rent fee matching
/// `program/src/custody.rs::deterministic_deposit_rent_fee` bit-for-bit.
pub fn deterministic_deposit_rent_fee(
    note_rent_fee_cap: u64,
    kem_rent_fee_cap: u64,
    has_kem: bool,
    page_10k_rent: u64,
    memo_rent: u64,
    kem_rent: u64,
) -> u64 {
    if note_rent_fee_cap == 0 && (!has_kem || kem_rent_fee_cap == 0) {
        return 0;
    }
    let p10 = page_10k_rent.max(1);
    let live_per_note = p10
        .div_ceil(BUNDLES_PER_PAGE as u64)
        .saturating_add(p10.div_ceil(SIBLINGS_PER_PAGE as u64))
        .saturating_add(p10.div_ceil(SUBROOT_CHUNK_BUNDLES * (SUBROOTS_PER_PAGE as u64)))
        .saturating_add(memo_rent.max(1).div_ceil(MEMO_NOTES_PER_PAGE as u64));
    let note_fee = note_rent_fee_cap.min(live_per_note);
    let kem_fee = if has_kem && kem_rent_fee_cap > 0 {
        kem_rent_fee_cap.min(kem_rent.max(1).div_ceil(KEMS_PER_PAGE as u64))
    } else {
        0
    };
    note_fee.saturating_add(kem_fee)
}

/// Primary page sequences and atomic rollover page sequences across all 6 unified v2 page types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageRolloverPlan {
    pub bundle_seq: u64,
    pub sibling_seq: u64,
    pub subroot_seq: u64,
    pub memo_seq: u64,
    pub kem_seq: u64,
    pub nf_seq: u64,
    pub next_bundle_seq: Option<u64>,
    pub next_sibling_seq: Option<u64>,
    pub next_memo_seq: Option<u64>,
    pub next_kem_seq: Option<u64>,
    pub next_nf_seq: Option<u64>,
}

/// Compute primary & atomic rollover page sequences matching `program/src/` for a given `TreeStateHeader`.
///
/// Setting `include_burst_lookahead = true` attaches `cur_seq + 1` whenever the current page is
/// within `burst_margin` entries of rolling over, preventing concurrent same-slot burst races.
#[allow(clippy::too_many_arguments)]
pub fn compute_page_rollovers(
    tree: &TreeStateHeader,
    num_bundles: usize,
    num_siblings: usize,
    num_memos: usize,
    num_kems: usize,
    num_nfs: usize,
    include_burst_lookahead: bool,
) -> PageRolloverPlan {
    let b_cap = BUNDLES_PER_PAGE as u64;
    let s_cap = SIBLINGS_PER_PAGE as u64;
    let sr_cap = SUBROOTS_PER_PAGE as u64;
    let m_cap = MEMO_NOTES_PER_PAGE as u64;
    let k_cap = KEMS_PER_PAGE as u64;
    let n_cap = NF_PER_PAGE as u64;

    let bundle_seq = tree.next_bundle_index / b_cap;
    let sibling_seq = tree.next_sibling_index / s_cap;
    let subroot_seq = tree.subroot_count / sr_cap;
    let memo_seq = tree.next_memo_index / m_cap;
    let kem_seq = tree.next_kem_index / k_cap;
    let nf_seq = tree.nf_count / n_cap;

    let rollover_for = |cur: u64, count: usize, cap: u64, lookahead: u64| -> Option<u64> {
        if count == 0 {
            return None;
        }
        let seq = cur / cap;
        let slot = cur % cap;
        let last_seq = cur.saturating_add((count - 1) as u64) / cap;
        if last_seq > seq || (include_burst_lookahead && slot >= lookahead) {
            Some(seq + 1)
        } else {
            None
        }
    };

    PageRolloverPlan {
        bundle_seq,
        sibling_seq,
        subroot_seq,
        memo_seq,
        kem_seq,
        nf_seq,
        next_bundle_seq: rollover_for(
            tree.next_bundle_index,
            num_bundles,
            b_cap,
            OPEN_PAGE_BUNDLE_LOOKAHEAD_SLOT,
        ),
        next_sibling_seq: rollover_for(
            tree.next_sibling_index,
            num_siblings,
            s_cap,
            OPEN_PAGE_SIBLING_LOOKAHEAD_SLOT,
        ),
        next_memo_seq: rollover_for(
            tree.next_memo_index,
            num_memos,
            m_cap,
            OPEN_PAGE_MEMO_LOOKAHEAD_SLOT,
        ),
        next_kem_seq: rollover_for(
            tree.next_kem_index,
            num_kems,
            k_cap,
            OPEN_PAGE_KEM_LOOKAHEAD_SLOT,
        ),
        next_nf_seq: rollover_for(
            tree.nf_count,
            num_nfs,
            n_cap,
            OPEN_PAGE_NF_LOOKAHEAD_SLOT,
        ),
    }
}

/// Plan zero-crank idempotent `OpenPage` (`0x11`) specs across all 6 unified v2 page kinds at
/// exact rollover (mandatory) and per-kind on-chain lookahead thresholds (`286/318` bundle &
/// subroot, `47/53` sibling, `72/80` memo, `540/600` nullifier, `6/9` KEM; `max_payer_deficit = 0`).
#[allow(clippy::too_many_arguments)]
pub fn plan_auto_open_pages(
    program_id: &Address,
    pool_id: u32,
    tree: &TreeStateHeader,
    num_bundles: usize,
    num_siblings: usize,
    num_memos: usize,
    num_kems: usize,
    num_nfs: usize,
    existing_pages: &BTreeSet<Address>,
) -> Vec<AutoOpenPageSpec> {
    let mut specs: Vec<AutoOpenPageSpec> = Vec::new();
    let mut seen: BTreeMap<(u8, u64), usize> = BTreeMap::new();

    let mut maybe_push = |page_kind: u8, page_seq: u64, pda: Address, mandatory: bool| {
        if existing_pages.contains(&pda) {
            return;
        }
        if let Some(&idx) = seen.get(&(page_kind, page_seq)) {
            if mandatory {
                specs[idx].mandatory = true;
            }
            return;
        }
        seen.insert((page_kind, page_seq), specs.len());
        specs.push(AutoOpenPageSpec {
            page_kind,
            page_seq,
            pda,
            mandatory,
        });
    };

    let mut check_kind = |kind: u8,
                          cur: u64,
                          adds: usize,
                          cap: u64,
                          lookahead: u64,
                          derive_fn: fn(&Address, u32, u64) -> (Address, u8)| {
        if adds == 0 {
            return;
        }
        let cur_seq = cur / cap;
        let slot = cur % cap;
        let rem = cap - slot;
        if cur_seq > 0 && slot == 0 {
            maybe_push(kind, cur_seq, derive_fn(program_id, pool_id, cur_seq).0, true);
        }
        let mandatory_next = rem < (adds as u64);
        if mandatory_next || slot >= lookahead {
            if let Some(next_seq) = cur_seq.checked_add(1) {
                maybe_push(
                    kind,
                    next_seq,
                    derive_fn(program_id, pool_id, next_seq).0,
                    mandatory_next,
                );
            }
        }
    };

    check_kind(
        OPEN_PAGE_KIND_BUNDLE,
        tree.next_bundle_index,
        num_bundles,
        BUNDLES_PER_PAGE as u64,
        OPEN_PAGE_BUNDLE_LOOKAHEAD_SLOT,
        derive_bundle_pda,
    );
    check_kind(
        OPEN_PAGE_KIND_SIBLING,
        tree.next_sibling_index,
        num_siblings,
        SIBLINGS_PER_PAGE as u64,
        OPEN_PAGE_SIBLING_LOOKAHEAD_SLOT,
        derive_sibling_pda,
    );
    check_kind(
        OPEN_PAGE_KIND_MEMO,
        tree.next_memo_index,
        num_memos,
        MEMO_NOTES_PER_PAGE as u64,
        OPEN_PAGE_MEMO_LOOKAHEAD_SLOT,
        derive_memo_pda,
    );
    check_kind(
        OPEN_PAGE_KIND_KEM,
        tree.next_kem_index,
        num_kems,
        KEMS_PER_PAGE as u64,
        OPEN_PAGE_KEM_LOOKAHEAD_SLOT,
        derive_kem_pda,
    );
    check_kind(
        OPEN_PAGE_KIND_NULLIFIER,
        tree.nf_count,
        num_nfs,
        NF_PER_PAGE as u64,
        OPEN_PAGE_NF_LOOKAHEAD_SLOT,
        derive_nf_page_pda,
    );
    let _ = check_kind;
    if num_bundles > 0 {
        // Codex R10 #11: Simulate each sequential bundle append through the Regular Redundant Binary
        // Forest digit state (matching `program/src/forest.rs:252-302`) so multi-bundle batches whose
        // 2nd+ append carries at h=7 across a SubrootPage boundary emit the mandatory SubrootPage target.
        let sr_cap = SUBROOTS_PER_PAGE as u64;
        let mut sim_digits = tree.digits;
        let mut sim_sr_count = tree.subroot_count;
        for _ in 0..num_bundles {
            if let Some(h) = sim_digits.iter().position(|&d| d == 2) {
                sim_digits[h] = 0;
                if h + 1 < sim_digits.len() {
                    sim_digits[h + 1] = sim_digits[h + 1].saturating_add(1);
                }
                if h == 7 {
                    let sr_seq = sim_sr_count / sr_cap;
                    let sr_slot = sim_sr_count % sr_cap;
                    if sr_seq > 0 && sr_slot == 0 {
                        maybe_push(
                            OPEN_PAGE_KIND_SUBROOT,
                            sr_seq,
                            derive_subroot_pda(program_id, pool_id, sr_seq).0,
                            true,
                        );
                    }
                    sim_sr_count = sim_sr_count.saturating_add(1);
                }
            }
            sim_digits[0] = sim_digits[0].saturating_add(1);
        }
        // Codex R10 #4: Check proactive SubrootPage lookahead against the PRE-append
        // `tree.subroot_count` (matching on-chain `program/src/lib.rs:596-597, 631-632`), NOT the
        // post-append `sim_sr_count`, so prepended `OpenPage(Subroot, cur_seq + 1)` is never
        // rejected with `PageSeqOutOfRange` at boundaries like `next_bundle = 73,343` (`subroot = 285`).
        let cur_sr_seq = tree.subroot_count / sr_cap;
        let cur_sr_slot = tree.subroot_count % sr_cap;
        if cur_sr_slot >= OPEN_PAGE_SUBROOT_LOOKAHEAD_SLOT {
            maybe_push(
                OPEN_PAGE_KIND_SUBROOT,
                cur_sr_seq + 1,
                derive_subroot_pda(program_id, pool_id, cur_sr_seq + 1).0,
                false,
            );
        }
    }

    specs
}

#[allow(clippy::too_many_arguments)]
pub fn build_auto_open_page_ixs_with_options(
    program_id: Address,
    payer: Address,
    pool_id: u32,
    tree: &TreeStateHeader,
    num_bundles: usize,
    num_siblings: usize,
    num_memos: usize,
    num_kems: usize,
    num_nfs: usize,
    existing_pages: &BTreeSet<Address>,
    include_proactive: bool,
    mandatory_max_payer_deficit: u64,
) -> Result<Vec<AudrenInstruction>, ClientError> {
    plan_auto_open_pages(
        &program_id,
        pool_id,
        tree,
        num_bundles,
        num_siblings,
        num_memos,
        num_kems,
        num_nfs,
        existing_pages,
    )
    .into_iter()
    .filter(|s| s.mandatory || include_proactive)
    .map(|s| {
        let max_deficit = if s.mandatory {
            mandatory_max_payer_deficit
        } else {
            0
        };
        try_build_open_page(program_id, payer, s.page_kind, pool_id, s.page_seq, max_deficit)
    })
    .collect()
}

// =============================================================================
// Exact `ctx_hash` & Canary Context Transcripts
// =============================================================================

/// Exact `Transact` (`0x14`) `ctx_hash` matching `program/src/lib.rs` bit-for-bit.
#[allow(clippy::too_many_arguments)]
pub fn try_compute_transact_ctx_hash(
    program_id: &Address,
    pool_id: u32,
    vk_id: u8,
    output_mask: u8,
    kem_mask: u8,
    asset_mode: u8,
    unwrap_wsol: bool,
    recipient_key: &[u8; 32],
    relayer_fee_key: &[u8; 32],
    public_asset_id: &[u8; 32],
    public_amount_out: u64,
    relayer_fee_amount: u64,
    memos_bytes: &[u8],
) -> Result<Fr, ClientError> {
    if (output_mask & !0b111) != 0 || (kem_mask & !output_mask) != 0 || kem_mask.count_ones() > 2 {
        return Err(ClientError::InvalidEncoding("invalid output_mask or kem_mask"));
    }
    if asset_mode != ASSET_MODE_PRIVATE && asset_mode != ASSET_MODE_PUBLIC {
        return Err(ClientError::InvalidEncoding("invalid asset_mode"));
    }
    if relayer_fee_amount == 0 && relayer_fee_key != &[0u8; 32] {
        return Err(ClientError::InvalidEncoding(
            "relayer_fee_key must be zero when relayer_fee_amount == 0",
        ));
    }
    if relayer_fee_amount > 0 && relayer_fee_key == &[0u8; 32] {
        return Err(ClientError::InvalidEncoding(
            "relayer_fee_key must be non-zero when relayer_fee_amount > 0",
        ));
    }
    if asset_mode == ASSET_MODE_PUBLIC && public_amount_out == 0 {
        return Err(ClientError::InvalidEncoding(
            "public Transact requires public_amount_out > 0",
        ));
    }
    if asset_mode == ASSET_MODE_PRIVATE
        && (unwrap_wsol
            || recipient_key != &[0u8; 32]
            || public_asset_id != &[0u8; 32]
            || public_amount_out != 0
            || relayer_fee_amount != 0)
    {
        return Err(ClientError::InvalidEncoding(
            "private Transact requires zero public outflow fields",
        ));
    }
    if memos_bytes.len() != (output_mask.count_ones() as usize) * MEMO_ENTRY_WIRE_LEN {
        return Err(ClientError::InvalidEncoding("memos_bytes length mismatch"));
    }
    let mut h = Sha256::new();
    h.update(CTX_DOMAIN_TRANSACT);
    h.update(program_id.as_ref());
    h.update(pool_id.to_le_bytes());
    h.update([vk_id, output_mask, kem_mask, asset_mode, u8::from(unwrap_wsol)]);
    h.update(recipient_key);
    h.update(relayer_fee_key);
    h.update(public_asset_id);
    h.update(public_amount_out.to_le_bytes());
    h.update(relayer_fee_amount.to_le_bytes());
    h.update(memos_bytes);
    let digest: [u8; 32] = h.finalize().into();
    Ok(mask_to_fr(&digest))
}

/// Hash `router_accounts` with Solana's instruction-wide writability promotion matching
/// `program/src/custody.rs::hash_router_accounts_arena` bit-for-bit.
pub fn try_hash_router_accounts_for_ctx(
    router_accounts: &[AudrenAccountMeta],
    escrow_pda: &Address,
    escrow_writable: bool,
    relayer_fee_recipient: Option<&Address>,
    writable_ctx: &ExecCtxWritableAccounts,
) -> Result<[u8; 32], ClientError> {
    if router_accounts.is_empty() || router_accounts.len() > 64 {
        return Err(ClientError::InvalidEncoding("router_accounts count must be 1..=64"));
    }
    let mut promoted: BTreeSet<[u8; 32]> = BTreeSet::new();
    for m in router_accounts {
        if m.is_writable {
            promoted.insert(m.pubkey);
        }
    }
    if escrow_writable {
        promoted.insert(escrow_pda.to_bytes());
    }
    if let Some(f) = relayer_fee_recipient {
        promoted.insert(f.to_bytes());
    }
    for a in [
        writable_ctx.payer,
        writable_ctx.escrow_in_ata,
        writable_ctx.escrow_out_ata,
        writable_ctx.vault_in_ata,
        writable_ctx.vault_out_ata,
    ]
    .into_iter()
    .flatten()
    {
        promoted.insert(a.to_bytes());
    }
    for extra in &writable_ctx.extra_writable {
        promoted.insert(extra.to_bytes());
    }

    let mut h = Sha256::new();
    h.update(CTX_DOMAIN_ROUTER_ACCOUNTS);
    h.update((router_accounts.len() as u16).to_le_bytes());
    for m in router_accounts {
        h.update(m.pubkey);
        h.update([u8::from(m.is_writable || promoted.contains(&m.pubkey))]);
    }
    Ok(h.finalize().into())
}

/// Exact relayer-safe `ExecViaEscrow` (`0x15`) `ctx_hash` matching `program/src/lib.rs` bit-for-bit.
///
/// Notice that rollover page flags (`NEXT_BUNDLE`, `NEXT_SIBLING`, `NEXT_MEMO`, `NEXT_KEM`, `NEXT_NF`,
/// and the `EXEC_FLAG_EXTENDED` wrapper bit) are excluded from `ctx_hash` so relayers can attach
/// rollover pages dynamically at broadcast time without invalidating the user's BLS12-381 proof.
#[allow(clippy::too_many_arguments)]
pub fn try_compute_exec_ctx_hash(
    program_id: &Address,
    pool_id: u32,
    vk_id: u8,
    escrow_shard: u8,
    change_mask: u8,
    options: ExecViaEscrowOptions,
    has_out_kem: bool,
    asset_in: &[u8; 32],
    amount_in: u64,
    relayer_fee_amount: u64,
    relayer_fee_key: &[u8; 32],
    asset_out: &[u8; 32],
    min_amount_out: u64,
    router_prog: &Address,
    router_accounts: &[AudrenAccountMeta],
    writable_ctx: &ExecCtxWritableAccounts,
    out_stealth_owner: &[u8; 32],
    out_blinding: &[u8; 32],
    rfd_blinding: &[u8; 32],
    dyn_memo_head: &[u8; DYN_MEMO_HEAD_LEN],
    dyn_mask_72: &[u8; MEMO_CT_LEN],
    router_ix_data: &[u8],
    change_memos: &[u8],
) -> Result<Fr, ClientError> {
    if (escrow_shard as usize) >= NUM_ESCROW_SHARDS {
        return Err(ClientError::InvalidEncoding("escrow_shard out of range"));
    }
    if (change_mask & !0b11) != 0 {
        return Err(ClientError::InvalidEncoding("change_mask must be in 0..=3"));
    }
    if amount_in == 0 {
        return Err(ClientError::InvalidEncoding("amount_in must be > 0"));
    }
    if options.fee_on_output && (relayer_fee_amount == 0 || options.zero_output) {
        return Err(ClientError::InvalidEncoding(
            "fee_on_output requires relayer_fee_amount > 0 and zero_output == false",
        ));
    }
    if options.zero_output && (min_amount_out != 0 || options.native_sol_out || has_out_kem) {
        return Err(ClientError::InvalidEncoding(
            "zero_output requires min_amount_out == 0, native_sol_out == false, and no out_kem_ct",
        ));
    }
    if relayer_fee_amount == 0 && relayer_fee_key != &[0u8; 32] {
        return Err(ClientError::InvalidEncoding(
            "relayer_fee_key must be zero when relayer_fee_amount == 0",
        ));
    }
    if relayer_fee_amount > 0 && relayer_fee_key == &[0u8; 32] {
        return Err(ClientError::InvalidEncoding(
            "relayer_fee_key must be non-zero when relayer_fee_amount > 0",
        ));
    }
    let expected_rfd_blinding = if options.zero_output && !options.refund_leftover {
        [0u8; 32]
    } else {
        crate::keys::derive_refund_blinding(out_blinding)
    };
    if rfd_blinding != &expected_rfd_blinding {
        return Err(ClientError::InvalidEncoding(
            "rfd_blinding must match canonical on-chain derivation",
        ));
    }
    let num_changes = (change_mask.count_ones()) as usize;
    if change_memos.len() != num_changes * MEMO_ENTRY_WIRE_LEN {
        return Err(ClientError::InvalidEncoding("change_memos length mismatch"));
    }
    let router_ix_len_u16 = u16::try_from(router_ix_data.len())
        .map_err(|_| ClientError::InvalidEncoding("router_ix_data exceeds u16"))?;

    let (escrow_pda, _) = derive_escrow_pda(program_id, pool_id, escrow_shard);
    let fee_addr = (*relayer_fee_key != [0u8; 32]).then(|| Address::new_from_array(*relayer_fee_key));
    let router_accs_hash = try_hash_router_accounts_for_ctx(
        router_accounts,
        &escrow_pda,
        options.native_sol_in || options.native_sol_out,
        fee_addr.as_ref(),
        writable_ctx,
    )?;

    let bound_flags = options.bound_exec_flags(has_out_kem)
        & !(EXEC_FLAG_NEXT_MEMO | EXEC_FLAG_NEXT_NF | EXEC_FLAG_EXTENDED);
    let bound_ext_flags = options.bound_ext_flags() & EXEC_EXT_CTX_BOUND_MASK;

    let mut h = Sha256::new();
    h.update(CTX_DOMAIN_EXEC_VIA_ESCROW);
    h.update(program_id.as_ref());
    h.update(pool_id.to_le_bytes());
    h.update([vk_id, escrow_shard, change_mask, bound_flags, bound_ext_flags]);
    h.update(asset_in);
    h.update(amount_in.to_le_bytes());
    h.update(relayer_fee_amount.to_le_bytes());
    h.update(relayer_fee_key);
    h.update(asset_out);
    h.update(min_amount_out.to_le_bytes());
    h.update(router_prog.as_ref());
    h.update(router_accs_hash);
    h.update(out_stealth_owner);
    h.update(out_blinding);
    h.update(rfd_blinding);
    h.update(dyn_memo_head);
    h.update(dyn_mask_72);
    h.update(router_ix_len_u16.to_le_bytes());
    h.update(router_ix_data);
    h.update(change_memos);
    let digest: [u8; 32] = h.finalize().into();
    Ok(mask_to_fr(&digest))
}

/// Exact `TripSoundnessCanary` (`0x18`) `ctx_hash` scalar (`32 B` BE) matching `program/src/lib.rs`.
pub fn compute_soundness_canary_ctx(program_id: &Address, pool_id: u32, vk_id: u8) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SOUNDNESS_CANARY_DOMAIN);
    h.update(program_id.as_ref());
    h.update(pool_id.to_le_bytes());
    h.update([vk_id]);
    audren_core::mask_to_fr_be(h.finalize().into())
}

// =============================================================================
// 0x10 InitPool
// =============================================================================

#[allow(clippy::too_many_arguments)]
fn try_build_init_pool_inner(
    program_id: Address,
    fee_payer: Address,
    pool_id: u32,
    authority: Address,
    root_epoch_interval: u64,
    note_rent_fee: u64,
    nf_rent_fee: u64,
    kem_rent_fee: u64,
    timelock_delay_slots: u64,
) -> Result<AudrenInstruction, ClientError> {
    if authority.to_bytes() == [0u8; 32] {
        return Err(ClientError::InvalidEncoding("pool authority must be non-zero"));
    }
    if !(1..=MAX_ROOT_EPOCH_INTERVAL).contains(&root_epoch_interval) {
        return Err(ClientError::InvalidEncoding("root_epoch_interval must be in 1..=256"));
    }
    if timelock_delay_slots > MAX_TIMELOCK_DELAY_SLOTS {
        return Err(ClientError::InvalidEncoding("timelock_delay_slots exceeds maximum"));
    }

    let (pool_pda, _) = derive_pool_pda(&program_id, pool_id);
    let (roots_pda, _) = derive_roots_pda(&program_id, pool_id);
    let (tree_pda, _) = derive_tree_pda(&program_id, pool_id);
    let (rent_vault_pda, _) = derive_rent_vault_pda(&program_id, pool_id);
    let (bundle0, _) = derive_bundle_pda(&program_id, pool_id, 0);
    let (sibling0, _) = derive_sibling_pda(&program_id, pool_id, 0);
    let (subroot0, _) = derive_subroot_pda(&program_id, pool_id, 0);
    let (memo0, _) = derive_memo_pda(&program_id, pool_id, 0);
    let (kem0, _) = derive_kem_pda(&program_id, pool_id, 0);
    let (nf0, _) = derive_nf_page_pda(&program_id, pool_id, 0);

    let mut data = Vec::with_capacity(77);
    data.push(TAG_INIT_POOL);
    data.extend_from_slice(&pool_id.to_le_bytes());
    data.extend_from_slice(authority.as_ref());
    data.extend_from_slice(&root_epoch_interval.to_le_bytes());
    data.extend_from_slice(&note_rent_fee.to_le_bytes());
    data.extend_from_slice(&nf_rent_fee.to_le_bytes());
    data.extend_from_slice(&kem_rent_fee.to_le_bytes());
    data.extend_from_slice(&timelock_delay_slots.to_le_bytes());

    let mut accounts = vec![
        AudrenAccountMeta::writable(fee_payer, true),
        AudrenAccountMeta::writable(pool_pda, false),
        AudrenAccountMeta::writable(roots_pda, false),
        AudrenAccountMeta::writable(tree_pda, false),
        AudrenAccountMeta::writable(rent_vault_pda, false),
        AudrenAccountMeta::writable(bundle0, false),
        AudrenAccountMeta::writable(sibling0, false),
        AudrenAccountMeta::writable(subroot0, false),
        AudrenAccountMeta::writable(memo0, false),
        AudrenAccountMeta::writable(kem0, false),
        AudrenAccountMeta::writable(nf0, false),
        AudrenAccountMeta::readonly(sys_id(), false),
    ];
    if pool_id == 0 {
        accounts.push(AudrenAccountMeta::readonly(program_id, false));
    }

    Ok(AudrenInstruction {
        program_id: program_id.to_bytes(),
        accounts,
        data,
    })
}

/// Build `InitPool` for secondary pools (`pool_id >= 1`).
/// Canonical Pool `#0` requires BPF-Loader-Upgradeable `ProgramData` + `upgrade_authority` signer;
/// use [`try_build_init_pool_upgradeable`] for `pool_id == 0`.
#[allow(clippy::too_many_arguments)]
pub fn try_build_init_pool(
    program_id: Address,
    fee_payer: Address,
    pool_id: u32,
    authority: Address,
    root_epoch_interval: u64,
    note_rent_fee: u64,
    nf_rent_fee: u64,
    kem_rent_fee: u64,
    timelock_delay_slots: u64,
) -> Result<AudrenInstruction, ClientError> {
    if pool_id == 0 {
        return Err(ClientError::InvalidEncoding(
            "pool_id == 0 requires ProgramData; use try_build_init_pool_upgradeable",
        ));
    }
    try_build_init_pool_inner(
        program_id,
        fee_payer,
        pool_id,
        authority,
        root_epoch_interval,
        note_rent_fee,
        nf_rent_fee,
        kem_rent_fee,
        timelock_delay_slots,
    )
}

/// Build `InitPool` for canonical Pool `#0` on a live BPF-Loader-Upgradeable deployment,
/// attaching `program_id`, its `ProgramData` account, and an optional separate
/// `upgrade_authority_signer` when `fee_payer != upgrade_authority`.
#[allow(clippy::too_many_arguments)]
pub fn try_build_init_pool_upgradeable(
    program_id: Address,
    fee_payer: Address,
    pool_id: u32,
    authority: Address,
    root_epoch_interval: u64,
    note_rent_fee: u64,
    nf_rent_fee: u64,
    kem_rent_fee: u64,
    timelock_delay_slots: u64,
    program_data: Address,
    upgrade_authority_signer: Option<Address>,
) -> Result<AudrenInstruction, ClientError> {
    let mut ix = try_build_init_pool_inner(
        program_id,
        fee_payer,
        pool_id,
        authority,
        root_epoch_interval,
        note_rent_fee,
        nf_rent_fee,
        kem_rent_fee,
        timelock_delay_slots,
    )?;
    if pool_id == 0 {
        ix.accounts.push(AudrenAccountMeta::readonly(program_data, false));
        if let Some(ua) = upgrade_authority_signer {
            if ua != fee_payer {
                ix.accounts.push(AudrenAccountMeta::readonly(ua, true));
            }
        }
    }
    Ok(ix)
}

// =============================================================================
// 0x11 OpenPage
// =============================================================================

pub fn try_build_open_page(
    program_id: Address,
    payer: Address,
    page_kind: u8,
    pool_id: u32,
    page_seq: u64,
    max_payer_deficit: u64,
) -> Result<AudrenInstruction, ClientError> {
    let page_pda = match page_kind {
        OPEN_PAGE_KIND_BUNDLE => derive_bundle_pda(&program_id, pool_id, page_seq).0,
        OPEN_PAGE_KIND_SIBLING => derive_sibling_pda(&program_id, pool_id, page_seq).0,
        OPEN_PAGE_KIND_SUBROOT => derive_subroot_pda(&program_id, pool_id, page_seq).0,
        OPEN_PAGE_KIND_MEMO => derive_memo_pda(&program_id, pool_id, page_seq).0,
        OPEN_PAGE_KIND_KEM => derive_kem_pda(&program_id, pool_id, page_seq).0,
        OPEN_PAGE_KIND_NULLIFIER => derive_nf_page_pda(&program_id, pool_id, page_seq).0,
        _ => return Err(ClientError::InvalidEncoding("invalid OpenPage kind")),
    };
    let (pool_pda, _) = derive_pool_pda(&program_id, pool_id);
    let (tree_pda, _) = derive_tree_pda(&program_id, pool_id);
    let (rent_vault_pda, _) = derive_rent_vault_pda(&program_id, pool_id);

    let mut data = Vec::with_capacity(OPEN_PAGE_WIRE_LEN);
    data.push(TAG_OPEN_PAGE);
    data.push(page_kind);
    data.extend_from_slice(&pool_id.to_le_bytes());
    data.extend_from_slice(&page_seq.to_le_bytes());
    data.extend_from_slice(&max_payer_deficit.to_le_bytes());

    Ok(AudrenInstruction {
        program_id: program_id.to_bytes(),
        accounts: vec![
            if max_payer_deficit > 0 {
                AudrenAccountMeta::writable(payer, true)
            } else {
                AudrenAccountMeta::readonly(payer, true)
            },
            AudrenAccountMeta::readonly(pool_pda, false),
            AudrenAccountMeta::readonly(tree_pda, false),
            AudrenAccountMeta::writable(rent_vault_pda, false),
            AudrenAccountMeta::writable(page_pda, false),
            AudrenAccountMeta::readonly(sys_id(), false),
        ],
        data,
    })
}

// =============================================================================
// 0x12 Deposit
// =============================================================================

#[derive(Clone, Debug)]
pub struct DepositParams {
    pub program_id: Address,
    pub depositor: Address,
    pub pool_id: u32,
    pub mint: Address,
    pub source_account: Address,
    pub vault_ata: Address,
    pub token_program: Address,
    pub amount: u64,
    pub user_pre: [u8; 32],
    pub memo_106: [u8; MEMO_ENTRY_WIRE_LEN],
    pub kem_ct: Option<[u8; XWING_CT_LEN]>,
    pub native_sol: bool,
    pub fee_from_amount: bool,
    pub dynamic_memo: bool,
    pub separate_rent_payer: Option<Address>,
    pub bundle_seq: u64,
    pub subroot_seq: u64,
    pub memo_seq: u64,
    pub kem_seq: Option<u64>,
    pub next_bundle_seq: Option<u64>,
    pub next_memo_seq: Option<u64>,
    pub next_kem_seq: Option<u64>,
    pub hook_accounts: Vec<AudrenAccountMeta>,
}

pub fn try_build_deposit(params: &DepositParams) -> Result<AudrenInstruction, ClientError> {
    if params.amount == 0 {
        return Err(ClientError::InvalidEncoding("deposit amount must be > 0"));
    }
    if params.user_pre == [0u8; 32] || fr_from_be_bytes_strict(&params.user_pre).is_none() {
        return Err(ClientError::InvalidFieldElement);
    }
    if params.fee_from_amount
        && (!params.native_sol || params.separate_rent_payer.is_some() || !params.dynamic_memo)
    {
        return Err(ClientError::InvalidEncoding(
            "fee_from_amount requires native_sol + dynamic_memo and excludes separate_rent_payer",
        ));
    }
    if params.native_sol
        && (params.mint.to_bytes() != WSOL_MINT
            || params.token_program.to_bytes() != CLASSIC_TOKEN_PROGRAM_ID
            || params.source_account != params.depositor)
    {
        return Err(ClientError::InvalidEncoding(
            "native_sol deposit requires WSOL mint, Classic SPL Token program, and source_account == depositor",
        ));
    }
    if params.next_kem_seq.is_some() && params.kem_ct.is_none() {
        return Err(ClientError::InvalidEncoding(
            "next_kem_seq requires kem_ct",
        ));
    }

    let has_kem = params.kem_ct.is_some();
    let flags = (if params.next_bundle_seq.is_some() { DEPOSIT_FLAG_NEXT_BUNDLE } else { 0 })
        | (if params.next_memo_seq.is_some() { DEPOSIT_FLAG_NEXT_MEMO } else { 0 })
        | (if params.fee_from_amount { DEPOSIT_FLAG_FEE_FROM_AMOUNT } else { 0 })
        | (if params.native_sol { DEPOSIT_FLAG_NATIVE_SOL } else { 0 })
        | (if params.separate_rent_payer.is_some() { DEPOSIT_FLAG_SEPARATE_RENT_PAYER } else { 0 })
        | (if params.dynamic_memo { DEPOSIT_FLAG_DYNAMIC_MEMO } else { 0 })
        | (if has_kem { DEPOSIT_FLAG_KEM_CAPSULE } else { 0 })
        | (if params.next_kem_seq.is_some() { DEPOSIT_FLAG_NEXT_KEM } else { 0 });

    let mut data = Vec::with_capacity(152 + if has_kem { XWING_CT_LEN } else { 0 });
    data.push(TAG_DEPOSIT);
    data.extend_from_slice(&params.pool_id.to_le_bytes());
    data.push(flags);
    data.extend_from_slice(&params.amount.to_le_bytes());
    data.extend_from_slice(&params.user_pre);
    data.extend_from_slice(&params.memo_106);
    if let Some(ref ct) = params.kem_ct {
        data.extend_from_slice(ct);
    }

    let pid = &params.program_id;
    let pool_id = params.pool_id;
    let (pool_pda, _) = derive_pool_pda(pid, pool_id);
    let (roots_pda, _) = derive_roots_pda(pid, pool_id);
    let (vault_auth, _) = derive_vault_auth_pda(pid, pool_id);
    let (tree_pda, _) = derive_tree_pda(pid, pool_id);
    let (rent_vault, _) = derive_rent_vault_pda(pid, pool_id);
    let (bundle_pda, _) = derive_bundle_pda(pid, pool_id, params.bundle_seq);
    let (subroot_pda, _) = derive_subroot_pda(pid, pool_id, params.subroot_seq);
    let (memo_pda, _) = derive_memo_pda(pid, pool_id, params.memo_seq);

    let depositor_writable = params.separate_rent_payer.is_none() || params.native_sol;
    let mut accounts = vec![
        if depositor_writable {
            AudrenAccountMeta::writable(params.depositor, true)
        } else {
            AudrenAccountMeta::readonly(params.depositor, true)
        },
        AudrenAccountMeta::readonly(pool_pda, false),
        AudrenAccountMeta::writable(roots_pda, false),
        AudrenAccountMeta::readonly(vault_auth, false),
        AudrenAccountMeta::readonly(params.mint, false),
        AudrenAccountMeta::writable(params.source_account, params.source_account == params.depositor),
        AudrenAccountMeta::writable(params.vault_ata, false),
        AudrenAccountMeta::readonly(params.token_program, false),
        AudrenAccountMeta::writable(tree_pda, false),
        AudrenAccountMeta::writable(rent_vault, false),
        AudrenAccountMeta::writable(bundle_pda, false),
        AudrenAccountMeta::writable(subroot_pda, false),
        AudrenAccountMeta::writable(memo_pda, false),
        AudrenAccountMeta::readonly(sys_id(), false),
    ];

    if has_kem {
        let kseq = params.kem_seq.ok_or(ClientError::InvalidEncoding("kem_seq required when kem_ct is Some"))?;
        accounts.push(AudrenAccountMeta::writable(
            derive_kem_pda(pid, pool_id, kseq).0,
            false,
        ));
    }
    if let Some(nb) = params.next_bundle_seq {
        accounts.push(AudrenAccountMeta::writable(derive_bundle_pda(pid, pool_id, nb).0, false));
    }
    if let Some(nm) = params.next_memo_seq {
        accounts.push(AudrenAccountMeta::writable(derive_memo_pda(pid, pool_id, nm).0, false));
    }
    if let Some(nk) = params.next_kem_seq {
        accounts.push(AudrenAccountMeta::writable(derive_kem_pda(pid, pool_id, nk).0, false));
    }
    if let Some(rp) = params.separate_rent_payer {
        accounts.push(AudrenAccountMeta::writable(rp, true));
    }
    for h in &params.hook_accounts {
        accounts.push(AudrenAccountMeta {
            pubkey: h.pubkey,
            is_signer: false,
            is_writable: h.is_writable,
        });
    }

    Ok(AudrenInstruction {
        program_id: pid.to_bytes(),
        accounts,
        data,
    })
}

// =============================================================================
// 0x13 RegisterKemKey
// =============================================================================

pub fn try_build_register_kem_key(
    program_id: Address,
    payer: Address,
    xwing_pk: &[u8; XWING_PK_LEN],
) -> Result<AudrenInstruction, ClientError> {
    crate::xwing::validate_xwing_public_key(xwing_pk)?;
    let pk_hash = compute_kem_key_hash(xwing_pk);
    let (registry_pda, _) = derive_kem_key_registry_pda(&program_id, &pk_hash);

    let mut data = Vec::with_capacity(1 + XWING_PK_LEN);
    data.push(TAG_REGISTER_KEM_KEY);
    data.extend_from_slice(xwing_pk);

    Ok(AudrenInstruction {
        program_id: program_id.to_bytes(),
        accounts: vec![
            AudrenAccountMeta::writable(payer, true),
            AudrenAccountMeta::writable(registry_pda, false),
            AudrenAccountMeta::readonly(sys_id(), false),
        ],
        data,
    })
}

// =============================================================================
// 0x14 Transact
// =============================================================================

#[derive(Clone, Debug)]
pub struct TransactPublicOutflow {
    pub mint: Address,
    pub vault_ata: Address,
    pub token_program: Address,
    pub recipient: Address,
    pub relayer_fee_recipient: Address,
    pub unwrap_wsol: bool,
}

#[derive(Clone, Debug)]
pub struct TransactParams {
    pub program_id: Address,
    pub payer: Address,
    pub pool_id: u32,
    pub vk_id: u8,
    pub output_mask: u8,
    pub kem_mask: u8,
    pub root_ring_kind: u8,
    pub root_ring_idx: u8,
    pub proof_192: [u8; GROTH16_PROOF_LEN],
    pub nf0: [u8; 32],
    pub nf1: [u8; 32],
    pub cm0: [u8; 32],
    pub cm1: [u8; 32],
    pub cm2: [u8; 32],
    pub b_inner: [u8; 32],
    pub public_amount_out: u64,
    pub relayer_fee_amount: u64,
    pub memos: Vec<[u8; MEMO_ENTRY_WIRE_LEN]>,
    pub kem_cts: Vec<[u8; XWING_CT_LEN]>,
    pub bundle_seq: u64,
    pub sibling_seq: u64,
    pub subroot_seq: u64,
    pub memo_seq: u64,
    pub nf_page_seq: u64,
    pub kem_seq: Option<u64>,
    pub next_bundle_seq: Option<u64>,
    pub next_sibling_seq: Option<u64>,
    pub next_memo_seq: Option<u64>,
    pub next_kem_seq: Option<u64>,
    pub next_nf_seq: Option<u64>,
    pub public_outflow: Option<TransactPublicOutflow>,
    pub hook_accounts: Vec<AudrenAccountMeta>,
}

pub fn try_build_transact(params: &TransactParams) -> Result<AudrenInstruction, ClientError> {
    validate_root_ring(params.root_ring_kind, params.root_ring_idx)?;
    if (params.output_mask & !0b111) != 0
        || (params.kem_mask & !params.output_mask) != 0
        || params.kem_mask.count_ones() > 2
    {
        return Err(ClientError::InvalidEncoding("invalid output_mask or kem_mask"));
    }
    let num_outputs = params.output_mask.count_ones() as usize;
    let num_kems = params.kem_mask.count_ones() as usize;
    if params.memos.len() != num_outputs || params.kem_cts.len() != num_kems {
        return Err(ClientError::InvalidEncoding("memos or kem_cts count mismatch"));
    }
    if params.next_kem_seq.is_some() && num_kems == 0 {
        return Err(ClientError::InvalidEncoding("next_kem_seq requires kem_mask != 0"));
    }
    if num_outputs == 0
        && (params.next_bundle_seq.is_some()
            || params.next_sibling_seq.is_some()
            || params.next_memo_seq.is_some()
            || params.next_kem_seq.is_some())
    {
        return Err(ClientError::InvalidEncoding(
            "output-page rollovers are forbidden on full exits (output_mask == 0)",
        ));
    }

    let asset_mode = if let Some(ref out) = params.public_outflow {
        if params.public_amount_out == 0 {
            return Err(ClientError::InvalidEncoding(
                "public Transact requires public_amount_out > 0",
            ));
        }
        if params.relayer_fee_amount > 0 && out.relayer_fee_recipient == Address::default() {
            return Err(ClientError::InvalidEncoding(
                "public Transact with relayer_fee_amount > 0 requires non-zero relayer_fee_recipient",
            ));
        }
        ASSET_MODE_PUBLIC
    } else {
        if params.public_amount_out != 0 || params.relayer_fee_amount != 0 {
            return Err(ClientError::InvalidEncoding(
                "private Transact requires public_amount_out == 0 and relayer_fee_amount == 0",
            ));
        }
        ASSET_MODE_PRIVATE
    };
    let unwrap_wsol = params.public_outflow.as_ref().is_some_and(|o| o.unwrap_wsol);
    let rollover_flags = (if params.next_memo_seq.is_some() { TRANSACT_FLAG_NEXT_MEMO } else { 0 })
        | (if params.next_kem_seq.is_some() { TRANSACT_FLAG_NEXT_KEM } else { 0 })
        | (if params.next_nf_seq.is_some() { TRANSACT_FLAG_NEXT_NF } else { 0 })
        | (if unwrap_wsol { WITHDRAW_FLAG_UNWRAP_WSOL } else { 0 })
        | (if params.next_bundle_seq.is_some() { TRANSACT_FLAG_NEXT_BUNDLE } else { 0 })
        | (if params.next_sibling_seq.is_some() { TRANSACT_FLAG_NEXT_SIBLING } else { 0 });

    let mut data = Vec::with_capacity(
        412 + num_outputs * MEMO_ENTRY_WIRE_LEN + num_kems * XWING_CT_LEN,
    );
    data.push(TAG_TRANSACT);
    data.extend_from_slice(&params.pool_id.to_le_bytes());
    data.push(params.vk_id);
    data.push(params.output_mask);
    data.push(asset_mode);
    data.push(rollover_flags);
    data.push(params.kem_mask);
    data.push(params.root_ring_kind);
    data.push(params.root_ring_idx);
    data.extend_from_slice(&params.proof_192);
    data.extend_from_slice(&params.nf0);
    data.extend_from_slice(&params.nf1);
    data.extend_from_slice(&params.cm0);
    data.extend_from_slice(&params.cm1);
    data.extend_from_slice(&params.cm2);
    data.extend_from_slice(&params.b_inner);
    data.extend_from_slice(&params.public_amount_out.to_le_bytes());
    data.extend_from_slice(&params.relayer_fee_amount.to_le_bytes());
    for m in &params.memos {
        data.extend_from_slice(m);
    }
    for k in &params.kem_cts {
        data.extend_from_slice(k);
    }

    let pid = &params.program_id;
    let pool_id = params.pool_id;
    let (pool_pda, _) = derive_pool_pda(pid, pool_id);
    let (roots_pda, _) = derive_roots_pda(pid, pool_id);
    let (nf0_pda, _) = derive_nullifier_pda(pid, pool_id, &params.nf0);
    let nf1_meta = if params.nf1 != [0u8; 32] {
        AudrenAccountMeta::writable(derive_nullifier_pda(pid, pool_id, &params.nf1).0, false)
    } else {
        AudrenAccountMeta::readonly(sys_id(), false)
    };
    let (tree_pda, _) = derive_tree_pda(pid, pool_id);
    let (rent_vault, _) = derive_rent_vault_pda(pid, pool_id);
    let (bundle_pda, _) = derive_bundle_pda(pid, pool_id, params.bundle_seq);
    let (sibling_pda, _) = derive_sibling_pda(pid, pool_id, params.sibling_seq);
    let (subroot_pda, _) = derive_subroot_pda(pid, pool_id, params.subroot_seq);
    let (memo_pda, _) = derive_memo_pda(pid, pool_id, params.memo_seq);
    let (nf_page_pda, _) = derive_nf_page_pda(pid, pool_id, params.nf_page_seq);

    let writes_outputs = num_outputs > 0;
    let mut accounts = vec![
        AudrenAccountMeta::writable(params.payer, true),
        AudrenAccountMeta::readonly(pool_pda, false),
        if writes_outputs {
            AudrenAccountMeta::writable(roots_pda, false)
        } else {
            AudrenAccountMeta::readonly(roots_pda, false)
        },
        AudrenAccountMeta::writable(nf0_pda, false),
        nf1_meta,
        AudrenAccountMeta::writable(tree_pda, false),
        AudrenAccountMeta::writable(rent_vault, false),
        if writes_outputs {
            AudrenAccountMeta::writable(bundle_pda, false)
        } else {
            AudrenAccountMeta::readonly(bundle_pda, false)
        },
        if writes_outputs {
            AudrenAccountMeta::writable(sibling_pda, false)
        } else {
            AudrenAccountMeta::readonly(sibling_pda, false)
        },
        if writes_outputs {
            AudrenAccountMeta::writable(subroot_pda, false)
        } else {
            AudrenAccountMeta::readonly(subroot_pda, false)
        },
        if writes_outputs {
            AudrenAccountMeta::writable(memo_pda, false)
        } else {
            AudrenAccountMeta::readonly(memo_pda, false)
        },
        AudrenAccountMeta::writable(nf_page_pda, false),
        AudrenAccountMeta::readonly(sys_id(), false),
    ];

    if let Some(ref out) = params.public_outflow {
        let (vault_auth, _) = derive_vault_auth_pda(pid, pool_id);
        let (vault_guard, _) = derive_vault_guard_pda(pid, pool_id, &out.mint);
        accounts.push(AudrenAccountMeta::readonly(vault_auth, false));
        accounts.push(AudrenAccountMeta::readonly(out.mint, false));
        accounts.push(AudrenAccountMeta::writable(out.vault_ata, false));
        accounts.push(AudrenAccountMeta::readonly(out.token_program, false));
        accounts.push(AudrenAccountMeta::writable(out.recipient, false));
        accounts.push(if params.relayer_fee_amount > 0 {
            AudrenAccountMeta::writable(out.relayer_fee_recipient, false)
        } else {
            AudrenAccountMeta::readonly(out.relayer_fee_recipient, false)
        });
        accounts.push(AudrenAccountMeta::writable(vault_guard, false));
        if out.unwrap_wsol {
            accounts.push(AudrenAccountMeta::writable(
                derive_unwrap_pda(pid, pool_id, &params.nf0).0,
                false,
            ));
        }
    }

    if num_kems > 0 {
        let kseq = params.kem_seq.ok_or(ClientError::InvalidEncoding("kem_seq required when kem_mask != 0"))?;
        accounts.push(AudrenAccountMeta::writable(derive_kem_pda(pid, pool_id, kseq).0, false));
    }
    if let Some(nb) = params.next_bundle_seq {
        accounts.push(AudrenAccountMeta::writable(derive_bundle_pda(pid, pool_id, nb).0, false));
    }
    if let Some(ns) = params.next_sibling_seq {
        accounts.push(AudrenAccountMeta::writable(derive_sibling_pda(pid, pool_id, ns).0, false));
    }
    if let Some(nm) = params.next_memo_seq {
        accounts.push(AudrenAccountMeta::writable(derive_memo_pda(pid, pool_id, nm).0, false));
    }
    if let Some(nk) = params.next_kem_seq {
        accounts.push(AudrenAccountMeta::writable(derive_kem_pda(pid, pool_id, nk).0, false));
    }
    if let Some(nn) = params.next_nf_seq {
        accounts.push(AudrenAccountMeta::writable(derive_nf_page_pda(pid, pool_id, nn).0, false));
    }
    for h in &params.hook_accounts {
        accounts.push(AudrenAccountMeta {
            pubkey: h.pubkey,
            is_signer: false,
            is_writable: h.is_writable,
        });
    }

    Ok(AudrenInstruction {
        program_id: pid.to_bytes(),
        accounts,
        data,
    })
}

// =============================================================================
// 0x15 ExecViaEscrow
// =============================================================================

#[derive(Clone)]
pub struct ExecViaEscrowParams {
    pub program_id: Address,
    pub payer: Address,
    pub pool_id: u32,
    pub vk_id: u8,
    pub escrow_shard: u8,
    pub change_mask: u8,
    pub options: ExecViaEscrowOptions,
    pub root_ring_kind: u8,
    pub root_ring_idx: u8,
    pub proof_192: [u8; GROTH16_PROOF_LEN],
    pub nf0: [u8; 32],
    pub nf1: [u8; 32],
    pub cm0: [u8; 32],
    pub cm1: [u8; 32],
    pub exec_pre: [u8; 32],
    pub out_pre: [u8; 32],
    pub rfd_pre: [u8; 32],
    pub amount_in: u64,
    pub min_amount_out: u64,
    pub relayer_fee_amount: u64,
    pub out_stealth_owner: [u8; 32],
    pub out_blinding: [u8; 32],
    pub dyn_memo_head: [u8; DYN_MEMO_HEAD_LEN],
    pub dyn_mask_72: [u8; MEMO_CT_LEN],
    pub router_program: Address,
    pub router_ix_data: Vec<u8>,
    pub router_accounts: Vec<AudrenAccountMeta>,
    pub hook_accounts: Vec<AudrenAccountMeta>,
    pub change_memos: Vec<[u8; MEMO_ENTRY_WIRE_LEN]>,
    pub out_kem_ct: Option<[u8; XWING_CT_LEN]>,
    pub mint_in: Address,
    pub vault_in_ata: Address,
    pub escrow_in_slot: Address,
    pub token_prog_in: Address,
    pub fee_in_ata: Option<Address>,
    pub mint_out: Address,
    pub vault_out_ata: Address,
    pub escrow_out_slot: Address,
    pub token_prog_out: Address,
    pub fee_out_ata: Option<Address>,
    pub bundle_seq: u64,
    pub sibling_seq: u64,
    pub subroot_seq: u64,
    pub memo_seq: u64,
    pub nf_page_seq: u64,
    pub kem_seq: Option<u64>,
    pub next_bundle_seq: Option<u64>,
    pub next_sibling_seq: Option<u64>,
    pub next_memo_seq: Option<u64>,
    pub next_kem_seq: Option<u64>,
    pub next_nf_seq: Option<u64>,
}

impl core::fmt::Debug for ExecViaEscrowParams {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExecViaEscrowParams")
            .field("program_id", &self.program_id)
            .field("payer", &self.payer)
            .field("pool_id", &self.pool_id)
            .field("vk_id", &self.vk_id)
            .field("escrow_shard", &self.escrow_shard)
            .field("change_mask", &self.change_mask)
            .field("amount_in", &self.amount_in)
            .field("min_amount_out", &self.min_amount_out)
            .field("relayer_fee_amount", &self.relayer_fee_amount)
            .field("router_program", &self.router_program)
            .field("mint_in", &self.mint_in)
            .field("mint_out", &self.mint_out)
            .field("out_blinding", &"<REDACTED>")
            .field("dyn_mask_72", &"<REDACTED>")
            .field("change_memos", &"<REDACTED>")
            .finish()
    }
}

pub fn try_build_exec_via_escrow(params: &ExecViaEscrowParams) -> Result<AudrenInstruction, ClientError> {
    validate_root_ring(params.root_ring_kind, params.root_ring_idx)?;
    if (params.escrow_shard as usize) >= NUM_ESCROW_SHARDS {
        return Err(ClientError::InvalidEncoding("escrow_shard out of range"));
    }
    if (params.change_mask & !0b11) != 0 {
        return Err(ClientError::InvalidEncoding("change_mask must be in 0..=3"));
    }
    let num_changes = params.change_mask.count_ones() as usize;
    if params.change_memos.len() != num_changes {
        return Err(ClientError::InvalidEncoding("change_memos count mismatch"));
    }
    let router_ix_len_u16 = u16::try_from(params.router_ix_data.len())
        .map_err(|_| ClientError::InvalidEncoding("router_ix_data exceeds u16"))?;
    let has_out_kem = params.out_kem_ct.is_some();
    if params.amount_in == 0 {
        return Err(ClientError::InvalidEncoding("amount_in must be > 0"));
    }
    if params.options.fee_on_output && (params.relayer_fee_amount == 0 || params.options.zero_output)
    {
        return Err(ClientError::InvalidEncoding(
            "fee_on_output requires relayer_fee_amount > 0 and zero_output == false",
        ));
    }
    if params.options.zero_output
        && (params.min_amount_out != 0 || params.options.native_sol_out || has_out_kem)
    {
        return Err(ClientError::InvalidEncoding(
            "zero_output requires min_amount_out == 0, native_sol_out == false, and no out_kem_ct",
        ));
    }
    if params.mint_in == params.mint_out
        && (params.options.native_sol_in == params.options.native_sol_out)
        && !params.options.zero_output
        && params.options.refund_leftover
    {
        return Err(ClientError::InvalidEncoding(
            "same-mint ExecViaEscrow with matching native-SOL mode cannot combine positive output with refund_leftover",
        ));
    }
    if params.next_kem_seq.is_some() && !has_out_kem {
        return Err(ClientError::InvalidEncoding("next_kem_seq requires out_kem_ct"));
    }

    let ext_flags = params.options.bound_ext_flags()
        | (if params.next_bundle_seq.is_some() { EXEC_EXT_FLAG_NEXT_BUNDLE } else { 0 })
        | (if params.next_sibling_seq.is_some() { EXEC_EXT_FLAG_NEXT_SIBLING } else { 0 })
        | (if params.next_kem_seq.is_some() { EXEC_EXT_FLAG_NEXT_KEM } else { 0 });

    let flags = params.options.bound_exec_flags(has_out_kem)
        | (if params.next_memo_seq.is_some() { EXEC_FLAG_NEXT_MEMO } else { 0 })
        | (if params.next_nf_seq.is_some() { EXEC_FLAG_NEXT_NF } else { 0 })
        | (if ext_flags != 0 { EXEC_FLAG_EXTENDED } else { 0 });

    let mut data = Vec::with_capacity(
        625 + params.router_ix_data.len()
            + num_changes * MEMO_ENTRY_WIRE_LEN
            + if has_out_kem { XWING_CT_LEN } else { 0 },
    );
    data.push(TAG_EXEC_VIA_ESCROW);
    data.extend_from_slice(&params.pool_id.to_le_bytes());
    data.push(params.vk_id);
    data.push(params.escrow_shard);
    data.push(params.change_mask);
    data.push(flags);
    data.push(params.root_ring_kind);
    data.push(params.root_ring_idx);
    data.extend_from_slice(&params.proof_192);
    data.extend_from_slice(&params.nf0);
    data.extend_from_slice(&params.nf1);
    data.extend_from_slice(&params.cm0);
    data.extend_from_slice(&params.cm1);
    data.extend_from_slice(&params.exec_pre);
    data.extend_from_slice(&params.out_pre);
    data.extend_from_slice(&params.rfd_pre);
    data.extend_from_slice(&params.amount_in.to_le_bytes());
    data.extend_from_slice(&params.min_amount_out.to_le_bytes());
    data.extend_from_slice(&params.relayer_fee_amount.to_le_bytes());
    data.extend_from_slice(&params.out_stealth_owner);
    data.extend_from_slice(&params.out_blinding);
    data.extend_from_slice(&params.dyn_memo_head);
    data.extend_from_slice(&params.dyn_mask_72);
    data.extend_from_slice(&router_ix_len_u16.to_le_bytes());
    if ext_flags != 0 {
        data.push(ext_flags);
        if params.options.separate_hook_accounts {
            let rc = u8::try_from(params.router_accounts.len())
                .map_err(|_| ClientError::InvalidEncoding("router_accounts exceeds u8"))?;
            data.push(rc);
        }
    }
    data.extend_from_slice(&params.router_ix_data);
    for m in &params.change_memos {
        data.extend_from_slice(m);
    }
    if let Some(ref ct) = params.out_kem_ct {
        data.extend_from_slice(ct);
    }

    let pid = &params.program_id;
    let pool_id = params.pool_id;
    let (pool_pda, _) = derive_pool_pda(pid, pool_id);
    let (roots_pda, _) = derive_roots_pda(pid, pool_id);
    let (nf0_pda, _) = derive_nullifier_pda(pid, pool_id, &params.nf0);
    let nf1_meta = if params.nf1 != [0u8; 32] {
        AudrenAccountMeta::writable(derive_nullifier_pda(pid, pool_id, &params.nf1).0, false)
    } else {
        AudrenAccountMeta::readonly(sys_id(), false)
    };
    let (tree_pda, _) = derive_tree_pda(pid, pool_id);
    let (rent_vault, _) = derive_rent_vault_pda(pid, pool_id);
    let (bundle_pda, _) = derive_bundle_pda(pid, pool_id, params.bundle_seq);
    let (sibling_pda, _) = derive_sibling_pda(pid, pool_id, params.sibling_seq);
    let (subroot_pda, _) = derive_subroot_pda(pid, pool_id, params.subroot_seq);
    let (memo_pda, _) = derive_memo_pda(pid, pool_id, params.memo_seq);
    let (nf_page_pda, _) = derive_nf_page_pda(pid, pool_id, params.nf_page_seq);
    let (escrow_pda, _) = derive_escrow_pda(pid, pool_id, params.escrow_shard);
    let (vault_auth, _) = derive_vault_auth_pda(pid, pool_id);
    let (vault_guard_in, _) = derive_vault_guard_pda(pid, pool_id, &params.mint_in);

    let needs_root_write = !(params.options.zero_output
        && params.change_mask == 0
        && !params.options.refund_leftover);
    let escrow_writable = params.options.native_sol_in || params.options.native_sol_out;

    let mut accounts = vec![
        AudrenAccountMeta::writable(params.payer, true),
        AudrenAccountMeta::readonly(pool_pda, false),
        if needs_root_write {
            AudrenAccountMeta::writable(roots_pda, false)
        } else {
            AudrenAccountMeta::readonly(roots_pda, false)
        },
        AudrenAccountMeta::writable(nf0_pda, false),
        nf1_meta,
        AudrenAccountMeta::writable(tree_pda, false),
        AudrenAccountMeta::writable(rent_vault, false),
        if needs_root_write {
            AudrenAccountMeta::writable(bundle_pda, false)
        } else {
            AudrenAccountMeta::readonly(bundle_pda, false)
        },
        if needs_root_write {
            AudrenAccountMeta::writable(sibling_pda, false)
        } else {
            AudrenAccountMeta::readonly(sibling_pda, false)
        },
        if needs_root_write {
            AudrenAccountMeta::writable(subroot_pda, false)
        } else {
            AudrenAccountMeta::readonly(subroot_pda, false)
        },
        if needs_root_write {
            AudrenAccountMeta::writable(memo_pda, false)
        } else {
            AudrenAccountMeta::readonly(memo_pda, false)
        },
        AudrenAccountMeta::writable(nf_page_pda, false),
        if escrow_writable {
            AudrenAccountMeta::writable(escrow_pda, false)
        } else {
            AudrenAccountMeta::readonly(escrow_pda, false)
        },
        AudrenAccountMeta::readonly(params.router_program, false),
        AudrenAccountMeta::readonly(sys_id(), false),
    ];

    // in_leg (6 | 7)
    accounts.push(AudrenAccountMeta::readonly(vault_auth, false));
    accounts.push(AudrenAccountMeta::readonly(params.mint_in, false));
    accounts.push(AudrenAccountMeta::writable(params.vault_in_ata, false));
    accounts.push(AudrenAccountMeta::writable(params.escrow_in_slot, false));
    accounts.push(AudrenAccountMeta::readonly(params.token_prog_in, false));
    accounts.push(AudrenAccountMeta::writable(vault_guard_in, false));
    if params.relayer_fee_amount > 0 && !params.options.fee_on_output {
        let fee_in = params
            .fee_in_ata
            .ok_or(ClientError::InvalidEncoding("fee_in_ata required when fee_on_output == false"))?;
        accounts.push(AudrenAccountMeta::writable(fee_in, false));
    }

    // out_leg (5 | 6)
    accounts.push(AudrenAccountMeta::readonly(vault_auth, false));
    accounts.push(AudrenAccountMeta::readonly(params.mint_out, false));
    accounts.push(AudrenAccountMeta::writable(params.vault_out_ata, false));
    accounts.push(AudrenAccountMeta::writable(params.escrow_out_slot, false));
    accounts.push(AudrenAccountMeta::readonly(params.token_prog_out, false));
    if params.relayer_fee_amount > 0 && params.options.fee_on_output {
        let fee_out = params
            .fee_out_ata
            .ok_or(ClientError::InvalidEncoding("fee_out_ata required when fee_on_output == true"))?;
        accounts.push(AudrenAccountMeta::writable(fee_out, false));
    }

    // kem_page?
    if has_out_kem {
        let kseq = params
            .kem_seq
            .ok_or(ClientError::InvalidEncoding("kem_seq required when out_kem_ct is Some"))?;
        accounts.push(AudrenAccountMeta::writable(derive_kem_pda(pid, pool_id, kseq).0, false));
    }

    // roll_leg: next_bundle?, next_sibling?, next_memo?, next_kem?, next_nf?
    if let Some(nb) = params.next_bundle_seq {
        accounts.push(AudrenAccountMeta::writable(derive_bundle_pda(pid, pool_id, nb).0, false));
    }
    if let Some(ns) = params.next_sibling_seq {
        accounts.push(AudrenAccountMeta::writable(derive_sibling_pda(pid, pool_id, ns).0, false));
    }
    if let Some(nm) = params.next_memo_seq {
        accounts.push(AudrenAccountMeta::writable(derive_memo_pda(pid, pool_id, nm).0, false));
    }
    if let Some(nk) = params.next_kem_seq {
        accounts.push(AudrenAccountMeta::writable(derive_kem_pda(pid, pool_id, nk).0, false));
    }
    if let Some(nn) = params.next_nf_seq {
        accounts.push(AudrenAccountMeta::writable(derive_nf_page_pda(pid, pool_id, nn).0, false));
    }

    if !params.options.separate_hook_accounts && !params.hook_accounts.is_empty() {
        return Err(ClientError::InvalidEncoding(
            "hook_accounts requires options.separate_hook_accounts = true",
        ));
    }
    // Strip escrow signer flag on router_accounts (forbid non-escrow router CPI signers!)
    // and promote writability for keys also marked writable in `hook_accounts`.
    let escrow_bytes = escrow_pda.to_bytes();
    let mut hook_writable: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
    if params.options.separate_hook_accounts {
        for h in &params.hook_accounts {
            if h.is_writable {
                hook_writable.insert(h.pubkey);
            }
        }
    }
    for m in &params.router_accounts {
        if m.is_signer && m.pubkey != escrow_bytes {
            return Err(ClientError::InvalidEncoding(
                "router_accounts may not require a non-escrow CPI signer",
            ));
        }
        accounts.push(AudrenAccountMeta {
            pubkey: m.pubkey,
            is_signer: false,
            is_writable: m.is_writable || hook_writable.contains(&m.pubkey),
        });
    }
    if params.options.separate_hook_accounts {
        for h in &params.hook_accounts {
            // Clear any stray outer signer bit on TransferHook trailing accounts.
            accounts.push(AudrenAccountMeta {
                pubkey: h.pubkey,
                is_signer: false,
                is_writable: h.is_writable,
            });
        }
    }
    let mut distinct_tx_keys: BTreeSet<[u8; 32]> = BTreeSet::new();
    distinct_tx_keys.insert(pid.to_bytes());
    for m in &accounts {
        distinct_tx_keys.insert(m.pubkey);
    }
    if distinct_tx_keys.len() > 64 {
        return Err(ClientError::InvalidEncoding(
            "ExecViaEscrow instruction exceeds Solana 64-account distinct transaction ceiling",
        ));
    }

    Ok(AudrenInstruction {
        program_id: pid.to_bytes(),
        accounts,
        data,
    })
}

// =============================================================================
// 0x16 SetPaused
// =============================================================================

pub fn try_build_set_paused(
    program_id: Address,
    signer: Address,
    pool_id: u32,
    pause_level: u8,
    as_guardian: bool,
) -> Result<AudrenInstruction, ClientError> {
    if pause_level > PAUSE_HARD_FREEZE {
        return Err(ClientError::InvalidEncoding("pause_level must be 0..=2"));
    }
    let (pool_pda, _) = derive_pool_pda(&program_id, pool_id);
    let mut data = Vec::with_capacity(6);
    data.push(TAG_SET_PAUSED);
    data.extend_from_slice(&pool_id.to_le_bytes());
    data.push(pause_level);

    let mut accounts = vec![
        AudrenAccountMeta::readonly(signer, true),
        AudrenAccountMeta::writable(pool_pda, false),
    ];
    if as_guardian {
        accounts.push(AudrenAccountMeta::readonly(
            derive_guardian_pda(&program_id, pool_id).0,
            false,
        ));
    }
    Ok(AudrenInstruction {
        program_id: program_id.to_bytes(),
        accounts,
        data,
    })
}

// =============================================================================
// 0x17 UpdatePool
// =============================================================================

pub fn try_build_update_pool(
    program_id: Address,
    signer: Address,
    pool_id: u32,
    action: UpdatePoolAction,
) -> Result<AudrenInstruction, ClientError> {
    let (pool_pda, _) = derive_pool_pda(&program_id, pool_id);
    let mut data = Vec::with_capacity(40);
    data.push(TAG_UPDATE_POOL);
    data.extend_from_slice(&pool_id.to_le_bytes());

    let mut accounts = vec![
        AudrenAccountMeta::readonly(signer, true),
        AudrenAccountMeta::writable(pool_pda, false),
    ];

    match action {
        UpdatePoolAction::UpdateParams {
            note_rent_fee,
            nf_rent_fee,
            kem_rent_fee,
        } => {
            data.push(UPDATE_POOL_PARAMS);
            data.extend_from_slice(&note_rent_fee.to_le_bytes());
            data.extend_from_slice(&nf_rent_fee.to_le_bytes());
            data.extend_from_slice(&kem_rent_fee.to_le_bytes());
        }
        UpdatePoolAction::ProposeAuthority { pending_authority } => {
            data.push(UPDATE_POOL_PROPOSE_AUTHORITY);
            data.extend_from_slice(pending_authority.as_ref());
        }
        UpdatePoolAction::AcceptAuthority => {
            data.push(UPDATE_POOL_ACCEPT_AUTHORITY);
        }
        UpdatePoolAction::RenounceAuthority => {
            data.push(UPDATE_POOL_RENOUNCE_AUTHORITY);
        }
        UpdatePoolAction::SetGuardian {
            guardian,
            rent_payer,
        } => {
            data.push(UPDATE_POOL_SET_GUARDIAN);
            data.extend_from_slice(guardian.as_ref());
            if rent_payer.is_none() {
                accounts[0].is_writable = true;
            }
            accounts.push(AudrenAccountMeta::writable(
                derive_guardian_pda(&program_id, pool_id).0,
                false,
            ));
            accounts.push(AudrenAccountMeta::readonly(sys_id(), false));
            if let Some(rp) = rent_payer {
                accounts.push(AudrenAccountMeta::writable(rp, true));
            }
        }
        UpdatePoolAction::SetVaultGuard {
            mint,
            enabled,
            max_outflow,
            window_slots,
            max_single_tx,
            reset_used,
            rent_payer,
        } => {
            if enabled
                && (max_outflow == 0
                    || window_slots == 0
                    || window_slots > MAX_VAULT_GUARD_WINDOW_SLOTS
                    || (max_single_tx > 0 && max_single_tx > max_outflow))
            {
                return Err(ClientError::InvalidEncoding("invalid VaultGuard bounds"));
            }
            data.push(UPDATE_POOL_SET_VAULT_GUARD);
            data.push(u8::from(enabled));
            data.extend_from_slice(&max_outflow.to_le_bytes());
            data.extend_from_slice(&window_slots.to_le_bytes());
            data.extend_from_slice(&max_single_tx.to_le_bytes());
            data.push(u8::from(reset_used));
            if rent_payer.is_none() {
                accounts[0].is_writable = true;
            }
            accounts.push(AudrenAccountMeta::writable(
                derive_vault_guard_pda(&program_id, pool_id, &mint).0,
                false,
            ));
            accounts.push(AudrenAccountMeta::readonly(mint, false));
            accounts.push(AudrenAccountMeta::readonly(sys_id(), false));
            if let Some(rp) = rent_payer {
                accounts.push(AudrenAccountMeta::writable(rp, true));
            }
        }
        UpdatePoolAction::SetTimelockDelay { new_delay_slots } => {
            if new_delay_slots > MAX_TIMELOCK_DELAY_SLOTS {
                return Err(ClientError::InvalidEncoding("timelock delay exceeds maximum"));
            }
            data.push(UPDATE_POOL_SET_TIMELOCK_DELAY);
            data.extend_from_slice(&new_delay_slots.to_le_bytes());
        }
        UpdatePoolAction::QueueTimelock { kind, action_hash } => {
            if !(TIMELOCK_KIND_UNPAUSE..=TIMELOCK_KIND_RENOUNCE_AUTHORITY).contains(&kind)
                || action_hash == [0u8; 32]
            {
                return Err(ClientError::InvalidEncoding("invalid timelock kind or zero hash"));
            }
            data.push(UPDATE_POOL_QUEUE_TIMELOCK);
            data.push(kind);
            data.extend_from_slice(&action_hash);
        }
        UpdatePoolAction::CancelTimelock { as_guardian } => {
            data.push(UPDATE_POOL_CANCEL_TIMELOCK);
            if as_guardian {
                accounts.push(AudrenAccountMeta::readonly(
                    derive_guardian_pda(&program_id, pool_id).0,
                    false,
                ));
            }
        }
        UpdatePoolAction::RotateVk { new_vk_id } => {
            data.push(UPDATE_POOL_ROTATE_VK);
            data.push(new_vk_id);
            accounts.push(AudrenAccountMeta::readonly(
                derive_tree_pda(&program_id, pool_id).0,
                false,
            ));
            accounts.push(AudrenAccountMeta::writable(
                derive_roots_pda(&program_id, pool_id).0,
                false,
            ));
        }
    }

    Ok(AudrenInstruction {
        program_id: program_id.to_bytes(),
        accounts,
        data,
    })
}

// =============================================================================
// 0x18 TripSoundnessCanary
// =============================================================================

pub fn try_build_trip_soundness_canary(
    program_id: Address,
    pool_id: u32,
    vk_id: u8,
    proof_192: [u8; GROTH16_PROOF_LEN],
) -> Result<AudrenInstruction, ClientError> {
    let (pool_pda, _) = derive_pool_pda(&program_id, pool_id);
    let mut data = Vec::with_capacity(6 + GROTH16_PROOF_LEN);
    data.push(TAG_TRIP_SOUNDNESS_CANARY);
    data.extend_from_slice(&pool_id.to_le_bytes());
    data.push(vk_id);
    data.extend_from_slice(&proof_192);
    Ok(AudrenInstruction {
        program_id: program_id.to_bytes(),
        accounts: vec![AudrenAccountMeta::writable(pool_pda, false)],
        data,
    })
}

// =============================================================================
// 0x19 ArchiveRoot
// =============================================================================

#[allow(clippy::too_many_arguments)]
pub fn try_build_archive_root(
    program_id: Address,
    payer: Address,
    pool_id: u32,
    vk_id: u8,
    ring_kind: u8,
    ring_idx: u8,
    expected_a_global: [u8; 48],
    expected_sha256_root: [u8; 32],
) -> Result<AudrenInstruction, ClientError> {
    validate_root_ring(ring_kind, ring_idx)?;
    if (expected_a_global[0] & 0x80) == 0 {
        return Err(ClientError::InvalidFieldElement);
    }
    let (roots_pda, _) = derive_roots_pda(&program_id, pool_id);
    let (checkpoint_pda, _) = derive_root_checkpoint_pda(
        &program_id,
        pool_id,
        vk_id,
        &expected_a_global,
        &expected_sha256_root,
    );

    let mut data = Vec::with_capacity(ARCHIVE_ROOT_WIRE_LEN);
    data.push(TAG_ARCHIVE_ROOT);
    data.extend_from_slice(&pool_id.to_le_bytes());
    data.push(ring_kind);
    data.push(ring_idx);
    data.extend_from_slice(&expected_a_global);
    data.extend_from_slice(&expected_sha256_root);
    debug_assert_eq!(data.len(), ARCHIVE_ROOT_WIRE_LEN);

    Ok(AudrenInstruction {
        program_id: program_id.to_bytes(),
        accounts: vec![
            AudrenAccountMeta::writable(payer, true),
            AudrenAccountMeta::readonly(roots_pda, false),
            AudrenAccountMeta::writable(checkpoint_pda, false),
            AudrenAccountMeta::readonly(sys_id(), false),
        ],
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_instruction_wire_lengths_and_relayer_safe_exec_ctx_hash() {
        let prog = Address::new_from_array(audren_core::AUDREN_PROGRAM_ID);
        let payer = Address::new_from_array([0x11u8; 32]);
        let auth = Address::new_from_array([0x22u8; 32]);

        let pd = Address::new_from_array([0x33u8; 32]);
        assert!(try_build_init_pool(prog, payer, 0, auth, 64, 5_000, 1_000, 10_000, 0).is_err());
        let init_ix = try_build_init_pool_upgradeable(
            prog, payer, 0, auth, 64, 5_000, 1_000, 10_000, 0, pd, Some(auth),
        )
        .unwrap();
        assert_eq!(init_ix.data.len(), 77);
        assert_eq!(init_ix.accounts.len(), 15); // program_acc + program_data + upgrade_authority
        assert_eq!(init_ix.data[0], TAG_INIT_POOL);
        let init_ix_p1 = try_build_init_pool(prog, payer, 1, auth, 64, 5_000, 1_000, 10_000, 0).unwrap();
        assert_eq!(init_ix_p1.accounts.len(), 12);

        let open_ix = try_build_open_page(prog, payer, OPEN_PAGE_KIND_KEM, 0, 1, 0).unwrap();
        assert_eq!(open_ix.data.len(), OPEN_PAGE_WIRE_LEN);
        assert!(!open_ix.accounts[0].is_writable);

        let router_prog = Address::new_from_array([0x99u8; 32]);
        let r_accs = vec![AudrenAccountMeta::writable(Address::new_from_array([0x88u8; 32]), false)];
        let opts = ExecViaEscrowOptions {
            refund_leftover: true,
            ..Default::default()
        };
        let out_blind = [0x04u8; 32];
        let rfd_blind = crate::keys::derive_refund_blinding(&out_blind);
        let ctx_a = try_compute_exec_ctx_hash(
            &prog,
            0,
            0,
            0,
            0,
            opts,
            false,
            &[0x01u8; 32],
            1000,
            0,
            &[0u8; 32],
            &[0x02u8; 32],
            500,
            &router_prog,
            &r_accs,
            &ExecCtxWritableAccounts::default(),
            &[0x03u8; 32],
            &out_blind,
            &rfd_blind,
            &[0x06u8; DYN_MEMO_HEAD_LEN],
            &[0x07u8; MEMO_CT_LEN],
            &[1, 2, 3, 4],
            &[],
        )
        .unwrap();
        // Same semantic options -> identical ctx_hash regardless of rollover pages attached at build time
        assert_ne!(ctx_a, Fr::from(0u64));
        // Mismatched rfd_blinding must be rejected before proving
        assert!(try_compute_exec_ctx_hash(
            &prog,
            0,
            0,
            0,
            0,
            opts,
            false,
            &[0x01u8; 32],
            1000,
            0,
            &[0u8; 32],
            &[0x02u8; 32],
            500,
            &router_prog,
            &r_accs,
            &ExecCtxWritableAccounts::default(),
            &[0x03u8; 32],
            &out_blind,
            &[0x05u8; 32],
            &[0x06u8; DYN_MEMO_HEAD_LEN],
            &[0x07u8; MEMO_CT_LEN],
            &[1, 2, 3, 4],
            &[],
        )
        .is_err());
    }

    #[test]
    fn subroot_proactive_lookahead_uses_pre_append_count() {
        let prog = Address::new_from_array([7u8; 32]);
        let existing = BTreeSet::new();
        // Reachable state: `next_bundle = 73_343`, `subroot_count = 285` (< lookahead 286),
        // with `digits[7] == 2` so the next append will carry at h=7 and produce subroot 286.
        // Prepending `OpenPage(Subroot, 1)` BEFORE the append would fail on-chain with PageSeqOutOfRange.
        let mut digits = [0u8; 26];
        digits[0] = 1;
        digits[1] = 1;
        digits[2] = 1;
        digits[3] = 1;
        digits[4] = 1;
        digits[5] = 1;
        digits[6] = 1;
        digits[7] = 2;
        let tree_285 = TreeStateHeader {
            version: audren_core::PROTOCOL_VERSION,
            bump: 255,
            rent_bump: 254,
            pool_id: 0,
            next_bundle_index: 73_343,
            next_sibling_index: 0,
            subroot_count: 285,
            next_memo_index: 0,
            next_kem_index: 0,
            nf_count: 0,
            stable_epoch_id: 0,
            stable_bundle_index: 0,
            digits,
            stable_digits: [0u8; 26],
        };
        let specs_285 = plan_auto_open_pages(&prog, 0, &tree_285, 1, 0, 0, 0, 0, &existing);
        assert!(
            !specs_285.iter().any(|s| s.page_kind == OPEN_PAGE_KIND_SUBROOT),
            "must NOT schedule proactive SubrootPage[1] when pre-append subroot_count=285 < 286"
        );

        let tree_286 = TreeStateHeader {
            subroot_count: 286,
            ..tree_285
        };
        let specs_286 = plan_auto_open_pages(&prog, 0, &tree_286, 1, 0, 0, 0, 0, &existing);
        assert!(
            specs_286
                .iter()
                .any(|s| s.page_kind == OPEN_PAGE_KIND_SUBROOT && s.page_seq == 1 && !s.mandatory),
            "must schedule proactive SubrootPage[1] once pre-append subroot_count=286 >= 286"
        );
    }

    #[test]
    fn exec_via_escrow_rejects_unusable_zero_output_and_fee_on_output_combinations() {
        let prog = Address::new_from_array([7u8; 32]);
        let router = Address::new_from_array([9u8; 32]);
        let payer = Address::new_from_array([1u8; 32]);
        let mint = Address::new_from_array([2u8; 32]);
        let wctx = ExecCtxWritableAccounts::default();
        let zero_opts = ExecViaEscrowOptions {
            zero_output: true,
            ..Default::default()
        };
        // zero_output + min_amount_out > 0 must fail closed before proving
        assert!(try_compute_exec_ctx_hash(
            &prog,
            0,
            0,
            0,
            0,
            zero_opts,
            false,
            &[0x01u8; 32],
            1_000,
            0,
            &[0u8; 32],
            &[0x01u8; 32],
            1,
            &router,
            &[],
            &wctx,
            &[0x02u8; 32],
            &[0x03u8; 32],
            &[0u8; 32],
            &[0x04u8; DYN_MEMO_HEAD_LEN],
            &[0x05u8; MEMO_CT_LEN],
            &[1, 2, 3, 4],
            &[],
        )
        .is_err());

        // fee_on_output with relayer_fee_amount == 0 must fail closed
        assert!(try_compute_exec_ctx_hash(
            &prog,
            0,
            0,
            0,
            0,
            ExecViaEscrowOptions {
                fee_on_output: true,
                ..Default::default()
            },
            false,
            &[0x01u8; 32],
            1_000,
            0,
            &[0u8; 32],
            &[0x02u8; 32],
            100,
            &router,
            &[],
            &wctx,
            &[0x02u8; 32],
            &[0x03u8; 32],
            &crate::keys::derive_refund_blinding(&[0x03u8; 32]),
            &[0x04u8; DYN_MEMO_HEAD_LEN],
            &[0x05u8; MEMO_CT_LEN],
            &[1, 2, 3, 4],
            &[],
        )
        .is_err());

        // try_build_exec_via_escrow must also reject zero_output + min_amount_out > 0
        let bad_params = ExecViaEscrowParams {
            program_id: prog,
            payer,
            pool_id: 0,
            vk_id: 0,
            escrow_shard: 0,
            change_mask: 0,
            options: zero_opts,
            root_ring_kind: ROOT_RING_SLOT,
            root_ring_idx: 0,
            proof_192: [0u8; 192],
            nf0: [1u8; 32],
            nf1: [0u8; 32],
            cm0: [0u8; 32],
            cm1: [0u8; 32],
            exec_pre: [2u8; 32],
            out_pre: [3u8; 32],
            rfd_pre: [4u8; 32],
            amount_in: 1_000,
            min_amount_out: 1,
            relayer_fee_amount: 0,
            out_stealth_owner: [5u8; 32],
            out_blinding: [6u8; 32],
            dyn_memo_head: [7u8; DYN_MEMO_HEAD_LEN],
            dyn_mask_72: [8u8; MEMO_CT_LEN],
            router_ix_data: vec![1, 2, 3, 4],
            change_memos: vec![],
            out_kem_ct: None,
            bundle_seq: 0,
            sibling_seq: 0,
            subroot_seq: 0,
            memo_seq: 0,
            kem_seq: None,
            nf_page_seq: 0,
            next_bundle_seq: None,
            next_sibling_seq: None,
            next_memo_seq: None,
            next_kem_seq: None,
            next_nf_seq: None,
            mint_in: mint,
            vault_in_ata: mint,
            escrow_in_slot: mint,
            token_prog_in: Address::new_from_array(CLASSIC_TOKEN_PROGRAM_ID),
            fee_in_ata: None,
            mint_out: mint,
            vault_out_ata: mint,
            escrow_out_slot: mint,
            token_prog_out: Address::new_from_array(CLASSIC_TOKEN_PROGRAM_ID),
            fee_out_ata: None,
            router_program: router,
            router_accounts: vec![],
            hook_accounts: vec![],
        };
        assert!(try_build_exec_via_escrow(&bad_params).is_err());
    }
}
