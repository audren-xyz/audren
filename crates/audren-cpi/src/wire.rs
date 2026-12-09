//! Runtime-independent, zero-allocation `#![no_std]` wire encoders and account-meta layouts
//! for Audren v2's Tier-1 CPI instructions (`OpenPage`, `Deposit`, `RegisterKemKey`, `Transact`,
//! `ArchiveRoot`) on the unified `H = 26` global pool (`0x10..=0x19`).

use audren_core::{
    instruction::{
        ARCHIVE_ROOT_WIRE_LEN, ASSET_MODE_PRIVATE, ASSET_MODE_PUBLIC, DEPOSIT_FLAG_DYNAMIC_MEMO,
        DEPOSIT_FLAG_FEE_FROM_AMOUNT, DEPOSIT_FLAG_KEM_CAPSULE, DEPOSIT_FLAG_NATIVE_SOL,
        DEPOSIT_FLAG_NEXT_BUNDLE, DEPOSIT_FLAG_NEXT_KEM, DEPOSIT_FLAG_NEXT_MEMO,
        DEPOSIT_FLAG_SEPARATE_RENT_PAYER, GROTH16_PROOF_LEN, OPEN_PAGE_WIRE_LEN,
        REGISTER_KEM_KEY_WIRE_LEN, TAG_ARCHIVE_ROOT, TAG_DEPOSIT, TAG_OPEN_PAGE,
        TAG_REGISTER_KEM_KEY, TAG_TRANSACT, TRANSACT_ALLOWED_FLAGS, TRANSACT_FLAG_NEXT_BUNDLE,
        TRANSACT_FLAG_NEXT_KEM, TRANSACT_FLAG_NEXT_MEMO, TRANSACT_FLAG_NEXT_NF,
        TRANSACT_FLAG_NEXT_SIBLING, WITHDRAW_FLAG_UNWRAP_WSOL,
    },
    layout::MEMO_ENTRY_WIRE_LEN,
    Bytes32, Bytes48, XWING_CT_LEN, XWING_PK_LEN,
};

/// Base wire byte length of `Deposit` (`0x12`, without KEM capsule): `152 B`.
pub const DEPOSIT_BASE_WIRE_LEN: usize = 1 + 4 + 1 + 8 + 32 + MEMO_ENTRY_WIRE_LEN;

/// Maximum wire byte length of `Deposit` (`0x12`, with 1 X-Wing KEM capsule): `1,272 B`.
pub const DEPOSIT_MAX_WIRE_LEN: usize = DEPOSIT_BASE_WIRE_LEN + XWING_CT_LEN;

/// Fixed prefix byte length of `Transact` (`0x14`, before memos & KEM capsules): `412 B`.
pub const TRANSACT_FIXED_WIRE_LEN: usize =
    1 + 4 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + GROTH16_PROOF_LEN + 32 * 6 + 8 + 8;

/// Maximum wire byte length of `Transact` (`0x14`, with 3 memos + 2 X-Wing KEM capsules): `2,970 B`.
pub const TRANSACT_MAX_WIRE_LEN: usize =
    TRANSACT_FIXED_WIRE_LEN + 3 * MEMO_ENTRY_WIRE_LEN + 2 * XWING_CT_LEN;

const _: () = assert!(DEPOSIT_BASE_WIRE_LEN == 152);
const _: () = assert!(DEPOSIT_MAX_WIRE_LEN == 1_272);
const _: () = assert!(TRANSACT_FIXED_WIRE_LEN == 412);
const _: () = assert!(TRANSACT_MAX_WIRE_LEN == 2_970);
const _: () = assert!(OPEN_PAGE_WIRE_LEN == 22);
const _: () = assert!(REGISTER_KEM_KEY_WIRE_LEN == 1_217);
const _: () = assert!(ARCHIVE_ROOT_WIRE_LEN == 87);

/// Minimal runtime-agnostic account-meta descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpiAccountMeta {
    pub pubkey: Bytes32,
    pub is_writable: bool,
    pub is_signer: bool,
}

impl CpiAccountMeta {
    #[inline(always)]
    pub const fn readonly(pubkey: Bytes32) -> Self {
        Self {
            pubkey,
            is_writable: false,
            is_signer: false,
        }
    }

    #[inline(always)]
    pub const fn writable(pubkey: Bytes32) -> Self {
        Self {
            pubkey,
            is_writable: true,
            is_signer: false,
        }
    }

    #[inline(always)]
    pub const fn readonly_signer(pubkey: Bytes32) -> Self {
        Self {
            pubkey,
            is_writable: false,
            is_signer: true,
        }
    }

    #[inline(always)]
    pub const fn writable_signer(pubkey: Bytes32) -> Self {
        Self {
            pubkey,
            is_writable: true,
            is_signer: true,
        }
    }
}

/// Typed `Deposit` (`0x12`) flags builder preventing contradictory flag combinations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DepositFlags {
    pub next_bundle: bool,
    pub next_memo: bool,
    pub fee_from_amount: bool,
    pub native_sol: bool,
    pub separate_rent_payer: bool,
    pub dynamic_memo: bool,
    pub kem_capsule: bool,
    pub next_kem: bool,
}

impl DepositFlags {
    /// Encode into the wire `flags` byte (`data[5]`), returning `None` for invalid combinations
    /// (`fee_from_amount` requires `native_sol` + `dynamic_memo` and excludes `separate_rent_payer`;
    /// `next_kem` requires `kem_capsule`).
    #[inline]
    pub const fn encode(self) -> Option<u8> {
        if self.fee_from_amount
            && (!self.native_sol || self.separate_rent_payer || !self.dynamic_memo)
        {
            return None;
        }
        if self.next_kem && !self.kem_capsule {
            return None;
        }
        let mut f = 0u8;
        if self.next_bundle {
            f |= DEPOSIT_FLAG_NEXT_BUNDLE;
        }
        if self.next_memo {
            f |= DEPOSIT_FLAG_NEXT_MEMO;
        }
        if self.fee_from_amount {
            f |= DEPOSIT_FLAG_FEE_FROM_AMOUNT;
        }
        if self.native_sol {
            f |= DEPOSIT_FLAG_NATIVE_SOL;
        }
        if self.separate_rent_payer {
            f |= DEPOSIT_FLAG_SEPARATE_RENT_PAYER;
        }
        if self.dynamic_memo {
            f |= DEPOSIT_FLAG_DYNAMIC_MEMO;
        }
        if self.kem_capsule {
            f |= DEPOSIT_FLAG_KEM_CAPSULE;
        }
        if self.next_kem {
            f |= DEPOSIT_FLAG_NEXT_KEM;
        }
        Some(f)
    }
}

/// Encode `OpenPage` (`0x11`, `22 B`) instruction data on the stack.
#[inline]
pub fn encode_open_page_data(
    page_kind: u8,
    pool_id: u32,
    page_seq: u64,
    max_payer_deficit: u64,
) -> [u8; OPEN_PAGE_WIRE_LEN] {
    let mut out = [0u8; OPEN_PAGE_WIRE_LEN];
    out[0] = TAG_OPEN_PAGE;
    out[1] = page_kind;
    out[2..6].copy_from_slice(&pool_id.to_le_bytes());
    out[6..14].copy_from_slice(&page_seq.to_le_bytes());
    out[14..22].copy_from_slice(&max_payer_deficit.to_le_bytes());
    out
}

/// Encode `RegisterKemKey` (`0x13`, `1,217 B`) instruction data into `buf`.
#[inline]
pub fn encode_register_kem_key_data(
    xwing_pk: &[u8; XWING_PK_LEN],
    buf: &mut [u8],
) -> Option<usize> {
    if buf.len() < REGISTER_KEM_KEY_WIRE_LEN {
        return None;
    }
    buf[0] = TAG_REGISTER_KEM_KEY;
    buf[1..REGISTER_KEM_KEY_WIRE_LEN].copy_from_slice(xwing_pk);
    Some(REGISTER_KEM_KEY_WIRE_LEN)
}

/// Encode `Deposit` (`0x12`, `152 B` or `1,272 B`) into caller-provided `buf`.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn encode_deposit_data(
    pool_id: u32,
    flags: u8,
    amount: u64,
    user_pre: &Bytes32,
    memo_or_dynamic_input_106: &[u8; MEMO_ENTRY_WIRE_LEN],
    kem_ct: Option<&[u8; XWING_CT_LEN]>,
    buf: &mut [u8],
) -> Option<usize> {
    let has_kem = (flags & DEPOSIT_FLAG_KEM_CAPSULE) != 0;
    if has_kem != kem_ct.is_some() {
        return None;
    }
    if (flags & DEPOSIT_FLAG_NEXT_KEM) != 0 && !has_kem {
        return None;
    }
    if (flags & DEPOSIT_FLAG_FEE_FROM_AMOUNT) != 0
        && ((flags & DEPOSIT_FLAG_NATIVE_SOL) == 0
            || (flags & DEPOSIT_FLAG_SEPARATE_RENT_PAYER) != 0
            || (flags & DEPOSIT_FLAG_DYNAMIC_MEMO) == 0)
    {
        return None;
    }
    let total = DEPOSIT_BASE_WIRE_LEN + if has_kem { XWING_CT_LEN } else { 0 };
    if buf.len() < total {
        return None;
    }
    buf[0] = TAG_DEPOSIT;
    buf[1..5].copy_from_slice(&pool_id.to_le_bytes());
    buf[5] = flags;
    buf[6..14].copy_from_slice(&amount.to_le_bytes());
    buf[14..46].copy_from_slice(user_pre);
    buf[46..DEPOSIT_BASE_WIRE_LEN].copy_from_slice(memo_or_dynamic_input_106);
    if let Some(ct) = kem_ct {
        buf[DEPOSIT_BASE_WIRE_LEN..total].copy_from_slice(ct);
    }
    Some(total)
}

/// Encode `ArchiveRoot` (`0x19`, `87 B`) instruction data on the stack.
#[inline]
pub fn encode_archive_root_data(
    pool_id: u32,
    ring_kind: u8,
    ring_idx: u8,
    expected_a_global: &Bytes48,
    expected_sha256_root: &Bytes32,
) -> [u8; ARCHIVE_ROOT_WIRE_LEN] {
    let mut out = [0u8; ARCHIVE_ROOT_WIRE_LEN];
    out[0] = TAG_ARCHIVE_ROOT;
    out[1..5].copy_from_slice(&pool_id.to_le_bytes());
    out[5] = ring_kind;
    out[6] = ring_idx;
    out[7..55].copy_from_slice(expected_a_global);
    out[55..ARCHIVE_ROOT_WIRE_LEN].copy_from_slice(expected_sha256_root);
    out
}

/// Parameters for encoding `Transact` (`0x14`) instruction data.
#[derive(Clone, Copy, Debug)]
pub struct TransactWireParams<'a> {
    pub pool_id: u32,
    pub vk_id: u8,
    pub output_mask: u8,
    pub asset_mode: u8,
    pub rollover_flags: u8,
    pub kem_mask: u8,
    pub root_ring_kind: u8,
    pub root_ring_idx: u8,
    pub proof_192: &'a [u8; GROTH16_PROOF_LEN],
    pub nf0: &'a Bytes32,
    pub nf1: &'a Bytes32,
    pub cm0: &'a Bytes32,
    pub cm1: &'a Bytes32,
    pub cm2: &'a Bytes32,
    pub b_inner: &'a Bytes32,
    pub public_amount_out: u64,
    pub relayer_fee_amount: u64,
    pub memos: &'a [[u8; MEMO_ENTRY_WIRE_LEN]],
    pub kem_capsules: &'a [[u8; XWING_CT_LEN]],
}

/// Encode `Transact` (`0x14`, `412..=2,970 B`) into caller-provided `buf`.
#[inline]
pub fn encode_transact_data(params: &TransactWireParams<'_>, buf: &mut [u8]) -> Option<usize> {
    if (params.output_mask & !0b111) != 0 {
        return None;
    }
    if params.asset_mode == ASSET_MODE_PUBLIC && params.public_amount_out == 0 {
        return None;
    }
    if params.asset_mode == ASSET_MODE_PRIVATE
        && (params.public_amount_out != 0 || params.relayer_fee_amount != 0)
    {
        return None;
    }
    if (params.kem_mask & !params.output_mask) != 0 {
        return None;
    }
    let num_kems = params.kem_mask.count_ones() as usize;
    if num_kems > 2 || params.kem_capsules.len() != num_kems {
        return None;
    }
    if params.asset_mode != ASSET_MODE_PRIVATE && params.asset_mode != ASSET_MODE_PUBLIC {
        return None;
    }
    if !((params.root_ring_kind == audren_core::ROOT_RING_SLOT
        && (params.root_ring_idx as usize) < audren_core::SLOT_RING_LEN)
        || (params.root_ring_kind == audren_core::ROOT_RING_EPOCH
            && (params.root_ring_idx as usize) < audren_core::EPOCH_RING_LEN))
    {
        return None;
    }
    if (params.rollover_flags & !TRANSACT_ALLOWED_FLAGS) != 0 {
        return None;
    }
    if (params.rollover_flags & TRANSACT_FLAG_NEXT_KEM) != 0 && num_kems == 0 {
        return None;
    }
    if params.output_mask == 0
        && (params.rollover_flags
            & (TRANSACT_FLAG_NEXT_MEMO
                | TRANSACT_FLAG_NEXT_KEM
                | TRANSACT_FLAG_NEXT_BUNDLE
                | TRANSACT_FLAG_NEXT_SIBLING))
            != 0
    {
        return None;
    }
    let unwrap_wsol = (params.rollover_flags & WITHDRAW_FLAG_UNWRAP_WSOL) != 0;
    if unwrap_wsol && (params.asset_mode != ASSET_MODE_PUBLIC || params.public_amount_out == 0) {
        return None;
    }
    let num_outputs = params.output_mask.count_ones() as usize;
    if params.memos.len() != num_outputs {
        return None;
    }
    let total_len =
        TRANSACT_FIXED_WIRE_LEN + num_outputs * MEMO_ENTRY_WIRE_LEN + num_kems * XWING_CT_LEN;
    if buf.len() < total_len {
        return None;
    }

    buf[0] = TAG_TRANSACT;
    buf[1..5].copy_from_slice(&params.pool_id.to_le_bytes());
    buf[5] = params.vk_id;
    buf[6] = params.output_mask;
    buf[7] = params.asset_mode;
    buf[8] = params.rollover_flags;
    buf[9] = params.kem_mask;
    buf[10] = params.root_ring_kind;
    buf[11] = params.root_ring_idx;
    buf[12..12 + GROTH16_PROOF_LEN].copy_from_slice(params.proof_192);
    buf[204..236].copy_from_slice(params.nf0);
    buf[236..268].copy_from_slice(params.nf1);
    buf[268..300].copy_from_slice(params.cm0);
    buf[300..332].copy_from_slice(params.cm1);
    buf[332..364].copy_from_slice(params.cm2);
    buf[364..396].copy_from_slice(params.b_inner);
    buf[396..404].copy_from_slice(&params.public_amount_out.to_le_bytes());
    buf[404..412].copy_from_slice(&params.relayer_fee_amount.to_le_bytes());

    let mut off = TRANSACT_FIXED_WIRE_LEN;
    let mut i = 0;
    while i < num_outputs {
        buf[off..off + MEMO_ENTRY_WIRE_LEN].copy_from_slice(&params.memos[i]);
        off += MEMO_ENTRY_WIRE_LEN;
        i += 1;
    }
    let mut k = 0;
    while k < num_kems {
        buf[off..off + XWING_CT_LEN].copy_from_slice(&params.kem_capsules[k]);
        off += XWING_CT_LEN;
        k += 1;
    }
    Some(total_len)
}

/// Canonical `ArchiveRoot` (`0x19`) 4-account meta array (keeps `GlobalRootHistory` read-only).
#[inline]
pub const fn archive_root_account_metas(
    payer: Bytes32,
    roots_pda: Bytes32,
    checkpoint_pda: Bytes32,
    system_program: Bytes32,
) -> [CpiAccountMeta; 4] {
    [
        CpiAccountMeta::writable_signer(payer),
        CpiAccountMeta::readonly(roots_pda),
        CpiAccountMeta::writable(checkpoint_pda),
        CpiAccountMeta::readonly(system_program),
    ]
}

/// Canonical `OpenPage` (`0x11`) 6-account meta array.
/// Pass `payer_is_writable = max_payer_deficit > 0` (`false` when fully subsidized by `RentVault`).
#[inline]
pub const fn open_page_account_metas_with_deficit(
    payer: Bytes32,
    payer_is_writable: bool,
    pool_pda: Bytes32,
    tree_pda: Bytes32,
    rent_vault: Bytes32,
    page_pda: Bytes32,
    system_program: Bytes32,
) -> [CpiAccountMeta; 6] {
    let payer_meta = if payer_is_writable {
        CpiAccountMeta::writable_signer(payer)
    } else {
        CpiAccountMeta::readonly_signer(payer)
    };
    [
        payer_meta,
        CpiAccountMeta::readonly(pool_pda),
        CpiAccountMeta::readonly(tree_pda),
        CpiAccountMeta::writable(rent_vault),
        CpiAccountMeta::writable(page_pda),
        CpiAccountMeta::readonly(system_program),
    ]
}

/// Canonical `OpenPage` (`0x11`) 6-account meta array (writable payer, e.g. `max_payer_deficit > 0`).
#[inline]
pub const fn open_page_account_metas(
    payer: Bytes32,
    pool_pda: Bytes32,
    tree_pda: Bytes32,
    rent_vault: Bytes32,
    page_pda: Bytes32,
    system_program: Bytes32,
) -> [CpiAccountMeta; 6] {
    open_page_account_metas_with_deficit(
        payer,
        true,
        pool_pda,
        tree_pda,
        rent_vault,
        page_pda,
        system_program,
    )
}

/// Canonical `RegisterKemKey` (`0x13`) 3-account meta array.
#[inline]
pub const fn register_kem_key_account_metas(
    payer: Bytes32,
    kem_key_registry_pda: Bytes32,
    system_program: Bytes32,
) -> [CpiAccountMeta; 3] {
    [
        CpiAccountMeta::writable_signer(payer),
        CpiAccountMeta::writable(kem_key_registry_pda),
        CpiAccountMeta::readonly(system_program),
    ]
}

/// Required 14 head accounts for `Deposit` (`0x12`).
#[derive(Clone, Copy, Debug)]
pub struct DepositHeadKeys {
    pub depositor: Bytes32,
    pub pool_pda: Bytes32,
    pub roots_pda: Bytes32,
    pub vault_auth_pda: Bytes32,
    pub mint: Bytes32,
    pub source_account: Bytes32,
    pub vault_ata: Bytes32,
    pub token_program: Bytes32,
    pub tree_pda: Bytes32,
    pub rent_vault: Bytes32,
    pub bundle_pda: Bytes32,
    pub subroot_pda: Bytes32,
    pub memo_pda: Bytes32,
    pub system_program: Bytes32,
}

/// Optional rollover & tail accounts for `Deposit` (`0x12`).
#[derive(Clone, Copy, Debug, Default)]
pub struct DepositTailKeys {
    pub kem_page: Option<Bytes32>,
    pub next_bundle: Option<Bytes32>,
    pub next_memo: Option<Bytes32>,
    pub next_kem: Option<Bytes32>,
    pub rent_payer: Option<Bytes32>,
}

/// Build canonical `Deposit` (`0x12`) account metas into `out`.
#[inline]
pub fn write_deposit_account_metas(
    head: &DepositHeadKeys,
    native_sol: bool,
    tail: &DepositTailKeys,
    hook_accounts: &[CpiAccountMeta],
    out: &mut [CpiAccountMeta],
) -> Option<usize> {
    if native_sol && head.source_account != head.depositor {
        return None;
    }
    if tail.next_kem.is_some() && tail.kem_page.is_none() {
        return None;
    }
    let total = 14
        + usize::from(tail.kem_page.is_some())
        + usize::from(tail.next_bundle.is_some())
        + usize::from(tail.next_memo.is_some())
        + usize::from(tail.next_kem.is_some())
        + usize::from(tail.rent_payer.is_some())
        + hook_accounts.len();
    if out.len() < total {
        return None;
    }
    let depositor_writable = native_sol || tail.rent_payer.is_none();
    out[0] = if depositor_writable {
        CpiAccountMeta::writable_signer(head.depositor)
    } else {
        CpiAccountMeta::readonly_signer(head.depositor)
    };
    out[1] = CpiAccountMeta::readonly(head.pool_pda);
    out[2] = CpiAccountMeta::writable(head.roots_pda);
    out[3] = CpiAccountMeta::readonly(head.vault_auth_pda);
    out[4] = CpiAccountMeta::readonly(head.mint);
    out[5] = if native_sol {
        CpiAccountMeta::writable_signer(head.source_account)
    } else {
        CpiAccountMeta::writable(head.source_account)
    };
    out[6] = CpiAccountMeta::writable(head.vault_ata);
    out[7] = CpiAccountMeta::readonly(head.token_program);
    out[8] = CpiAccountMeta::writable(head.tree_pda);
    out[9] = CpiAccountMeta::writable(head.rent_vault);
    out[10] = CpiAccountMeta::writable(head.bundle_pda);
    out[11] = CpiAccountMeta::writable(head.subroot_pda);
    out[12] = CpiAccountMeta::writable(head.memo_pda);
    out[13] = CpiAccountMeta::readonly(head.system_program);

    let mut idx = 14;
    if let Some(kp) = tail.kem_page {
        out[idx] = CpiAccountMeta::writable(kp);
        idx += 1;
    }
    if let Some(nb) = tail.next_bundle {
        out[idx] = CpiAccountMeta::writable(nb);
        idx += 1;
    }
    if let Some(nm) = tail.next_memo {
        out[idx] = CpiAccountMeta::writable(nm);
        idx += 1;
    }
    if let Some(nk) = tail.next_kem {
        out[idx] = CpiAccountMeta::writable(nk);
        idx += 1;
    }
    if let Some(rp) = tail.rent_payer {
        out[idx] = CpiAccountMeta::writable_signer(rp);
        idx += 1;
    }
    let mut h = 0;
    while h < hook_accounts.len() {
        let ha = hook_accounts[h];
        // Clear any stray signer bit on trailing TransferHook accounts (program always clears it on CPI).
        out[idx] = CpiAccountMeta {
            pubkey: ha.pubkey,
            is_writable: ha.is_writable,
            is_signer: false,
        };
        idx += 1;
        h += 1;
    }
    Some(idx)
}

/// Required 13 head accounts for `Transact` (`0x14`).
#[derive(Clone, Copy, Debug)]
pub struct TransactHeadKeys {
    pub payer: Bytes32,
    pub pool_pda: Bytes32,
    pub roots_pda: Bytes32,
    pub nf0_pda: Bytes32,
    pub nf1_or_system: Bytes32,
    pub tree_pda: Bytes32,
    pub rent_vault: Bytes32,
    pub bundle_pda: Bytes32,
    pub sibling_pda: Bytes32,
    pub subroot_pda: Bytes32,
    pub memo_pda: Bytes32,
    pub nf_page_pda: Bytes32,
    pub system_program: Bytes32,
}

/// Public outflow accounts for `Transact` (`0x14`, `ASSET_MODE_PUBLIC`).
#[derive(Clone, Copy, Debug)]
pub struct TransactPublicOutflowKeys {
    pub vault_auth_pda: Bytes32,
    pub mint: Bytes32,
    pub vault_ata: Bytes32,
    pub token_program: Bytes32,
    pub recipient: Bytes32,
    pub relayer_fee_account: Bytes32,
    pub vault_guard_pda: Bytes32,
    pub unwrap_pda: Option<Bytes32>,
}

/// Optional KEM & rollover pages for `Transact` (`0x14`).
#[derive(Clone, Copy, Debug, Default)]
pub struct TransactRolloverKeys {
    pub kem_page: Option<Bytes32>,
    pub next_bundle: Option<Bytes32>,
    pub next_sibling: Option<Bytes32>,
    pub next_memo: Option<Bytes32>,
    pub next_kem: Option<Bytes32>,
    pub next_nf: Option<Bytes32>,
}

/// Build canonical `Transact` (`0x14`) account metas into `out`.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn write_transact_account_metas(
    head: &TransactHeadKeys,
    output_mask: u8,
    has_nf1: bool,
    asset_mode: u8,
    rollover_flags: u8,
    kem_mask: u8,
    relayer_fee_amount: u64,
    public_outflow: Option<&TransactPublicOutflowKeys>,
    roll: &TransactRolloverKeys,
    hook_accounts: &[CpiAccountMeta],
    out: &mut [CpiAccountMeta],
) -> Option<usize> {
    if (output_mask & !0b111) != 0 || (kem_mask & !output_mask) != 0 || kem_mask.count_ones() > 2 {
        return None;
    }
    if (rollover_flags & !TRANSACT_ALLOWED_FLAGS) != 0 {
        return None;
    }
    let unwrap_wsol = (rollover_flags & WITHDRAW_FLAG_UNWRAP_WSOL) != 0;
    if roll.kem_page.is_some() != (kem_mask != 0)
        || roll.next_bundle.is_some() != ((rollover_flags & TRANSACT_FLAG_NEXT_BUNDLE) != 0)
        || roll.next_sibling.is_some() != ((rollover_flags & TRANSACT_FLAG_NEXT_SIBLING) != 0)
        || roll.next_memo.is_some() != ((rollover_flags & TRANSACT_FLAG_NEXT_MEMO) != 0)
        || roll.next_kem.is_some() != ((rollover_flags & TRANSACT_FLAG_NEXT_KEM) != 0)
        || roll.next_nf.is_some() != ((rollover_flags & TRANSACT_FLAG_NEXT_NF) != 0)
    {
        return None;
    }
    if roll.next_kem.is_some() && kem_mask == 0 {
        return None;
    }
    let outflow_len = if asset_mode == ASSET_MODE_PUBLIC {
        let po = public_outflow?;
        if unwrap_wsol != po.unwrap_pda.is_some() {
            return None;
        }
        if unwrap_wsol { 8 } else { 7 }
    } else if asset_mode == ASSET_MODE_PRIVATE {
        if public_outflow.is_some() || unwrap_wsol {
            return None;
        }
        0
    } else {
        return None;
    };
    let total = 13
        + outflow_len
        + usize::from(roll.kem_page.is_some())
        + usize::from(roll.next_bundle.is_some())
        + usize::from(roll.next_sibling.is_some())
        + usize::from(roll.next_memo.is_some())
        + usize::from(roll.next_kem.is_some())
        + usize::from(roll.next_nf.is_some())
        + hook_accounts.len();
    if out.len() < total {
        return None;
    }

    let has_outputs = output_mask != 0;
    out[0] = CpiAccountMeta::writable_signer(head.payer);
    out[1] = CpiAccountMeta::readonly(head.pool_pda);
    out[2] = if has_outputs {
        CpiAccountMeta::writable(head.roots_pda)
    } else {
        CpiAccountMeta::readonly(head.roots_pda)
    };
    out[3] = CpiAccountMeta::writable(head.nf0_pda);
    out[4] = if has_nf1 {
        CpiAccountMeta::writable(head.nf1_or_system)
    } else {
        CpiAccountMeta::readonly(head.nf1_or_system)
    };
    out[5] = CpiAccountMeta::writable(head.tree_pda);
    out[6] = CpiAccountMeta::writable(head.rent_vault);
    out[7] = if has_outputs {
        CpiAccountMeta::writable(head.bundle_pda)
    } else {
        CpiAccountMeta::readonly(head.bundle_pda)
    };
    out[8] = if has_outputs {
        CpiAccountMeta::writable(head.sibling_pda)
    } else {
        CpiAccountMeta::readonly(head.sibling_pda)
    };
    out[9] = if has_outputs {
        CpiAccountMeta::writable(head.subroot_pda)
    } else {
        CpiAccountMeta::readonly(head.subroot_pda)
    };
    out[10] = if has_outputs {
        CpiAccountMeta::writable(head.memo_pda)
    } else {
        CpiAccountMeta::readonly(head.memo_pda)
    };
    out[11] = CpiAccountMeta::writable(head.nf_page_pda);
    out[12] = CpiAccountMeta::readonly(head.system_program);

    let mut idx = 13;
    if let Some(po) = public_outflow {
        if relayer_fee_amount > 0 && po.relayer_fee_account == [0u8; 32] {
            return None;
        }
        out[idx] = CpiAccountMeta::readonly(po.vault_auth_pda);
        out[idx + 1] = CpiAccountMeta::readonly(po.mint);
        out[idx + 2] = CpiAccountMeta::writable(po.vault_ata);
        out[idx + 3] = CpiAccountMeta::readonly(po.token_program);
        out[idx + 4] = CpiAccountMeta::writable(po.recipient);
        out[idx + 5] = if relayer_fee_amount > 0 {
            CpiAccountMeta::writable(po.relayer_fee_account)
        } else {
            CpiAccountMeta::readonly(po.relayer_fee_account)
        };
        out[idx + 6] = CpiAccountMeta::writable(po.vault_guard_pda);
        idx += 7;
        if let Some(unwrap) = po.unwrap_pda {
            out[idx] = CpiAccountMeta::writable(unwrap);
            idx += 1;
        }
    }
    if let Some(kp) = roll.kem_page {
        out[idx] = CpiAccountMeta::writable(kp);
        idx += 1;
    }
    if let Some(nb) = roll.next_bundle {
        out[idx] = CpiAccountMeta::writable(nb);
        idx += 1;
    }
    if let Some(ns) = roll.next_sibling {
        out[idx] = CpiAccountMeta::writable(ns);
        idx += 1;
    }
    if let Some(nm) = roll.next_memo {
        out[idx] = CpiAccountMeta::writable(nm);
        idx += 1;
    }
    if let Some(nk) = roll.next_kem {
        out[idx] = CpiAccountMeta::writable(nk);
        idx += 1;
    }
    if let Some(nn) = roll.next_nf {
        out[idx] = CpiAccountMeta::writable(nn);
        idx += 1;
    }
    let mut h = 0;
    while h < hook_accounts.len() {
        let ha = hook_accounts[h];
        // Clear any stray signer bit on trailing TransferHook accounts (program always clears it on CPI).
        out[idx] = CpiAccountMeta {
            pubkey: ha.pubkey,
            is_writable: ha.is_writable,
            is_signer: false,
        };
        idx += 1;
        h += 1;
    }
    Some(idx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_unified_cpi_wire_encoders_and_metas() {
        let mut dep_buf = [0u8; DEPOSIT_MAX_WIRE_LEN];
        let flags = DepositFlags {
            next_bundle: true,
            separate_rent_payer: true,
            dynamic_memo: true,
            kem_capsule: true,
            next_kem: true,
            ..Default::default()
        }
        .encode()
        .unwrap();
        let ct = [0xAAu8; XWING_CT_LEN];
        assert_eq!(
            encode_deposit_data(0, flags, 500, &[1u8; 32], &[2u8; 106], Some(&ct), &mut dep_buf),
            Some(DEPOSIT_MAX_WIRE_LEN)
        );
        assert_eq!(dep_buf[0], TAG_DEPOSIT);
        assert!(encode_deposit_data(0, flags, 500, &[1u8; 32], &[2u8; 106], None, &mut dep_buf).is_none());

        let ar = encode_archive_root_data(0, 1, 3, &[0x80u8; 48], &[0x33u8; 32]);
        assert_eq!(ar.len(), ARCHIVE_ROOT_WIRE_LEN);
        assert_eq!(ar[0], TAG_ARCHIVE_ROOT);

        let mut tx_buf = [0u8; TRANSACT_MAX_WIRE_LEN];
        let params = TransactWireParams {
            pool_id: 0,
            vk_id: 0,
            output_mask: 0b111,
            asset_mode: ASSET_MODE_PRIVATE,
            rollover_flags: TRANSACT_FLAG_NEXT_KEM | TRANSACT_FLAG_NEXT_BUNDLE | TRANSACT_FLAG_NEXT_SIBLING,
            kem_mask: 0b101,
            root_ring_kind: 1,
            root_ring_idx: 0,
            proof_192: &[0x11u8; GROTH16_PROOF_LEN],
            nf0: &[0x22u8; 32],
            nf1: &[0x33u8; 32],
            cm0: &[0x44u8; 32],
            cm1: &[0x55u8; 32],
            cm2: &[0x66u8; 32],
            b_inner: &[0x77u8; 32],
            public_amount_out: 0,
            relayer_fee_amount: 0,
            memos: &[[0x88u8; 106]; 3],
            kem_capsules: &[[0x99u8; XWING_CT_LEN]; 2],
        };
        assert_eq!(encode_transact_data(&params, &mut tx_buf), Some(TRANSACT_MAX_WIRE_LEN));
        assert_eq!(tx_buf[0], TAG_TRANSACT);
    }
}
