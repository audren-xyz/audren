//! Runtime-independent, zero-allocation `#![no_std]` wire encoders and account-meta layouts
//! for Audren's Tier-1 frozen CPI instructions (`OpenPage`, `Deposit`, `Transact`, `ArchiveRoot`).

use audren_core::{
    instruction::{
        ARCHIVE_ROOT_WIRE_LEN, ASSET_MODE_PRIVATE, ASSET_MODE_PUBLIC, DEPOSIT_FLAG_DYNAMIC_MEMO,
        DEPOSIT_FLAG_FEE_FROM_AMOUNT, DEPOSIT_FLAG_NATIVE_SOL, DEPOSIT_FLAG_SEPARATE_RENT_PAYER,
        GROTH16_PROOF_LEN, OPEN_PAGE_WIRE_LEN, TAG_ARCHIVE_ROOT, TAG_DEPOSIT, TAG_OPEN_PAGE,
        TAG_TRANSACT, WITHDRAW_FLAG_UNWRAP_WSOL,
    },
    layout::MEMO_ENTRY_WIRE_LEN,
    Bytes32,
};

/// Exact wire byte length of `Deposit` (`Tag 3`, including 1-byte tag): `185 B`.
pub const DEPOSIT_WIRE_LEN: usize = 1 + 4 + 1 + 1 + 8 + 32 + 32 + MEMO_ENTRY_WIRE_LEN;

/// Fixed prefix byte length of `Transact` (`Tag 5`, including 1-byte tag, before `0..=3` memos): `380 B`.
pub const TRANSACT_FIXED_WIRE_LEN: usize =
    1 + 4 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + GROTH16_PROOF_LEN + 32 * 5 + 8 + 8;

/// Maximum wire byte length of `Transact` (`Tag 5`, with 3 output memos): `698 B`.
pub const TRANSACT_MAX_WIRE_LEN: usize = TRANSACT_FIXED_WIRE_LEN + 3 * MEMO_ENTRY_WIRE_LEN;

const _: () = assert!(DEPOSIT_WIRE_LEN == 185);
const _: () = assert!(TRANSACT_FIXED_WIRE_LEN == 380);
const _: () = assert!(TRANSACT_MAX_WIRE_LEN == 698);
const _: () = assert!(OPEN_PAGE_WIRE_LEN == 23);
const _: () = assert!(ARCHIVE_ROOT_WIRE_LEN == 39);

/// Minimal runtime-agnostic account-meta descriptor (maps 1:1 to Pinocchio `InstructionAccount`,
/// `solana_program::instruction::AccountMeta`, or `solana_instruction::AccountMeta`).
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

/// Typed `Deposit` (`Tag 3`) flags builder preventing contradictory flag combinations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DepositFlags {
    pub has_next_subtree: bool,
    pub has_next_memo: bool,
    pub fee_from_amount: bool,
    pub native_sol: bool,
    pub separate_rent_payer: bool,
    pub dynamic_memo: bool,
}

impl DepositFlags {
    /// Encode into the wire `flags` byte (`data[5]`), returning `None` for invalid combinations
    /// (`fee_from_amount` requires `native_sol` and is mutually exclusive with `separate_rent_payer`).
    #[inline]
    pub const fn encode(self) -> Option<u8> {
        if self.fee_from_amount && (!self.native_sol || self.separate_rent_payer) {
            return None;
        }
        let mut f = 0u8;
        if self.has_next_subtree {
            f |= 1 << 0;
        }
        if self.has_next_memo {
            f |= 1 << 1;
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
        Some(f)
    }
}

/// Encode `OpenPage` (`Tag 2`, `23 B`) instruction data on the stack.
#[inline]
pub fn encode_open_page_data(
    page_kind: u8,
    pool_id: u32,
    lane_id: u8,
    page_seq: u64,
    max_payer_deficit: u64,
) -> [u8; OPEN_PAGE_WIRE_LEN] {
    let mut out = [0u8; OPEN_PAGE_WIRE_LEN];
    out[0] = TAG_OPEN_PAGE;
    out[1] = page_kind;
    out[2..6].copy_from_slice(&pool_id.to_le_bytes());
    out[6] = lane_id;
    out[7..15].copy_from_slice(&page_seq.to_le_bytes());
    out[15..23].copy_from_slice(&max_payer_deficit.to_le_bytes());
    out
}

/// Encode `Deposit` (`Tag 3`, `185 B`) instruction data on the stack.
#[inline]
pub fn encode_deposit_data(
    pool_id: u32,
    lane_id: u8,
    flags: u8,
    amount: u64,
    stealth_owner: &Bytes32,
    blinding: &Bytes32,
    memo_or_dynamic_input_106: &[u8; MEMO_ENTRY_WIRE_LEN],
) -> [u8; DEPOSIT_WIRE_LEN] {
    let mut out = [0u8; DEPOSIT_WIRE_LEN];
    out[0] = TAG_DEPOSIT;
    out[1..5].copy_from_slice(&pool_id.to_le_bytes());
    out[5] = lane_id;
    out[6] = flags;
    out[7..15].copy_from_slice(&amount.to_le_bytes());
    out[15..47].copy_from_slice(stealth_owner);
    out[47..79].copy_from_slice(blinding);
    out[79..DEPOSIT_WIRE_LEN].copy_from_slice(memo_or_dynamic_input_106);
    out
}

/// Encode `ArchiveRoot` (`Tag 10`, `39 B`) instruction data on the stack.
#[inline]
pub fn encode_archive_root_data(
    pool_id: u32,
    ring_kind: u8,
    ring_idx: u8,
    expected_super_root: &Bytes32,
) -> [u8; ARCHIVE_ROOT_WIRE_LEN] {
    let mut out = [0u8; ARCHIVE_ROOT_WIRE_LEN];
    out[0] = TAG_ARCHIVE_ROOT;
    out[1..5].copy_from_slice(&pool_id.to_le_bytes());
    out[5] = ring_kind;
    out[6] = ring_idx;
    out[7..ARCHIVE_ROOT_WIRE_LEN].copy_from_slice(expected_super_root);
    out
}

/// Parameters for encoding `Transact` (`Tag 5`) instruction data.
#[derive(Clone, Copy, Debug)]
pub struct TransactWireParams<'a> {
    pub pool_id: u32,
    pub vk_id: u8,
    pub out_lane_id: u8,
    pub output_mask: u8,
    pub asset_mode: u8,
    pub rollover_flags: u8,
    pub root_ring_kind: u8,
    pub root_ring_idx: u8,
    pub proof_192: &'a [u8; GROTH16_PROOF_LEN],
    pub nf0: &'a Bytes32,
    pub nf1: &'a Bytes32,
    pub cm0: &'a Bytes32,
    pub cm1: &'a Bytes32,
    pub cm2: &'a Bytes32,
    pub public_amount_out: u64,
    pub relayer_fee_amount: u64,
    pub memos: &'a [[u8; MEMO_ENTRY_WIRE_LEN]],
}

/// Encode `Transact` (`Tag 5`, `380..=698 B`) into caller-provided `buf`, returning exact byte length
/// or `None` if parameters violate on-chain `ix_transact` wire validation (`output_mask`,
/// `asset_mode`, `rollover_flags`, `unwrap_wsol`, `memos.len()`) or `buf` is too small.
#[inline]
pub fn encode_transact_data(params: &TransactWireParams<'_>, buf: &mut [u8]) -> Option<usize> {
    if (params.output_mask & !0b111) != 0 {
        return None;
    }
    if params.asset_mode != ASSET_MODE_PRIVATE && params.asset_mode != ASSET_MODE_PUBLIC {
        return None;
    }
    if (params.rollover_flags & !(0b111 | WITHDRAW_FLAG_UNWRAP_WSOL)) != 0 {
        return None;
    }
    let unwrap_wsol = (params.rollover_flags & WITHDRAW_FLAG_UNWRAP_WSOL) != 0;
    if unwrap_wsol && (params.asset_mode != ASSET_MODE_PUBLIC || params.public_amount_out == 0) {
        return None;
    }
    let num_outputs = (params.output_mask & 1).count_ones() as usize
        + ((params.output_mask >> 1) & 1).count_ones() as usize
        + ((params.output_mask >> 2) & 1).count_ones() as usize;
    if params.memos.len() != num_outputs {
        return None;
    }
    let total_len = TRANSACT_FIXED_WIRE_LEN + num_outputs * MEMO_ENTRY_WIRE_LEN;
    if buf.len() < total_len {
        return None;
    }

    buf[0] = TAG_TRANSACT;
    buf[1..5].copy_from_slice(&params.pool_id.to_le_bytes());
    buf[5] = params.vk_id;
    buf[6] = params.out_lane_id;
    buf[7] = params.output_mask;
    buf[8] = params.asset_mode;
    buf[9] = params.rollover_flags;
    buf[10] = params.root_ring_kind;
    buf[11] = params.root_ring_idx;
    buf[12..12 + GROTH16_PROOF_LEN].copy_from_slice(params.proof_192);
    buf[204..236].copy_from_slice(params.nf0);
    buf[236..268].copy_from_slice(params.nf1);
    buf[268..300].copy_from_slice(params.cm0);
    buf[300..332].copy_from_slice(params.cm1);
    buf[332..364].copy_from_slice(params.cm2);
    buf[364..372].copy_from_slice(&params.public_amount_out.to_le_bytes());
    buf[372..380].copy_from_slice(&params.relayer_fee_amount.to_le_bytes());

    let mut off = TRANSACT_FIXED_WIRE_LEN;
    let mut i = 0;
    while i < num_outputs {
        buf[off..off + MEMO_ENTRY_WIRE_LEN].copy_from_slice(&params.memos[i]);
        off += MEMO_ENTRY_WIRE_LEN;
        i += 1;
    }
    Some(total_len)
}

/// Canonical `ArchiveRoot` (`Tag 10`) 4-account meta array (keeps `GlobalRootHistory` read-only).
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

/// Canonical `OpenPage` (`Tag 2`) 6-account meta array.
#[inline]
pub const fn open_page_account_metas(
    payer: Bytes32,
    pool_pda: Bytes32,
    lane_pda: Bytes32,
    lane_rent_vault: Bytes32,
    page_pda: Bytes32,
    system_program: Bytes32,
) -> [CpiAccountMeta; 6] {
    [
        CpiAccountMeta::writable_signer(payer),
        CpiAccountMeta::readonly(pool_pda),
        CpiAccountMeta::readonly(lane_pda),
        CpiAccountMeta::writable(lane_rent_vault),
        CpiAccountMeta::writable(page_pda),
        CpiAccountMeta::readonly(system_program),
    ]
}

/// Required 14 head accounts for `Deposit` (`Tag 3`).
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
    pub lane_pda: Bytes32,
    pub lane_rent_vault: Bytes32,
    pub subtree_pda: Bytes32,
    pub subroot_pda: Bytes32,
    pub memo_pda: Bytes32,
    pub system_program: Bytes32,
}

/// Build canonical `Deposit` (`Tag 3`) account metas into `out`, returning total count.
/// Marks `depositor` read-only signer when `!native_sol && rent_payer.is_some()` (enabling
/// 0-lamport PDA signers and sponsored-rent wallets without writable-account conflicts).
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn write_deposit_account_metas(
    head: &DepositHeadKeys,
    native_sol: bool,
    next_subtree: Option<Bytes32>,
    next_memo: Option<Bytes32>,
    rent_payer: Option<Bytes32>,
    hook_accounts: &[CpiAccountMeta],
    out: &mut [CpiAccountMeta],
) -> Option<usize> {
    if native_sol && head.source_account != head.depositor {
        return None;
    }
    let total = 14
        + usize::from(next_subtree.is_some())
        + usize::from(next_memo.is_some())
        + usize::from(rent_payer.is_some())
        + hook_accounts.len();
    if out.len() < total {
        return None;
    }
    let depositor_writable = native_sol || rent_payer.is_none();
    let depositor_meta = if depositor_writable {
        CpiAccountMeta::writable_signer(head.depositor)
    } else {
        CpiAccountMeta::readonly_signer(head.depositor)
    };
    let source_meta = if native_sol {
        CpiAccountMeta::writable_signer(head.source_account)
    } else {
        CpiAccountMeta::writable(head.source_account)
    };
    out[0] = depositor_meta;
    out[1] = CpiAccountMeta::readonly(head.pool_pda);
    out[2] = CpiAccountMeta::writable(head.roots_pda);
    out[3] = CpiAccountMeta::readonly(head.vault_auth_pda);
    out[4] = CpiAccountMeta::readonly(head.mint);
    out[5] = source_meta;
    out[6] = CpiAccountMeta::writable(head.vault_ata);
    out[7] = CpiAccountMeta::readonly(head.token_program);
    out[8] = CpiAccountMeta::writable(head.lane_pda);
    out[9] = CpiAccountMeta::writable(head.lane_rent_vault);
    out[10] = CpiAccountMeta::writable(head.subtree_pda);
    out[11] = CpiAccountMeta::writable(head.subroot_pda);
    out[12] = CpiAccountMeta::writable(head.memo_pda);
    out[13] = CpiAccountMeta::readonly(head.system_program);

    let mut idx = 14;
    if let Some(ns) = next_subtree {
        out[idx] = CpiAccountMeta::writable(ns);
        idx += 1;
    }
    if let Some(nm) = next_memo {
        out[idx] = CpiAccountMeta::writable(nm);
        idx += 1;
    }
    if let Some(rp) = rent_payer {
        out[idx] = CpiAccountMeta::writable_signer(rp);
        idx += 1;
    }
    let mut h = 0;
    while h < hook_accounts.len() {
        out[idx] = hook_accounts[h];
        idx += 1;
        h += 1;
    }
    Some(idx)
}

/// Required 12 head accounts for `Transact` (`Tag 5`).
#[derive(Clone, Copy, Debug)]
pub struct TransactHeadKeys {
    pub payer: Bytes32,
    pub pool_pda: Bytes32,
    pub roots_pda: Bytes32,
    pub nf0_pda: Bytes32,
    /// `nf1_pda` when `has_nf1 == true`, or `SYSTEM_PROGRAM_ID` in economy 1-input mode (`nf1 == 0`).
    pub nf1_or_system: Bytes32,
    pub lane_pda: Bytes32,
    pub lane_rent_vault: Bytes32,
    pub subtree_pda: Bytes32,
    pub subroot_pda: Bytes32,
    pub memo_pda: Bytes32,
    pub nf_page_pda: Bytes32,
    pub system_program: Bytes32,
}

/// Public outflow accounts for `Transact` (`Tag 5`, `ASSET_MODE_PUBLIC`).
#[derive(Clone, Copy, Debug)]
pub struct TransactPublicOutflowKeys {
    pub vault_auth_pda: Bytes32,
    pub mint: Bytes32,
    pub vault_ata: Bytes32,
    pub token_program: Bytes32,
    pub recipient: Bytes32,
    pub relayer_fee_account: Bytes32,
    pub vault_guard_pda: Bytes32,
    /// Required iff `WITHDRAW_FLAG_UNWRAP_WSOL` is set.
    pub unwrap_pda: Option<Bytes32>,
}

/// Build canonical `Transact` (`Tag 5`) account metas into `out`, returning total count.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn write_transact_account_metas(
    head: &TransactHeadKeys,
    output_mask: u8,
    has_nf1: bool,
    asset_mode: u8,
    rollover_flags: u8,
    relayer_fee_amount: u64,
    public_outflow: Option<&TransactPublicOutflowKeys>,
    next_subtree: Option<Bytes32>,
    next_memo: Option<Bytes32>,
    next_nf: Option<Bytes32>,
    hook_accounts: &[CpiAccountMeta],
    out: &mut [CpiAccountMeta],
) -> Option<usize> {
    if (output_mask & !0b111) != 0 {
        return None;
    }
    if (rollover_flags & !(0b111 | WITHDRAW_FLAG_UNWRAP_WSOL)) != 0 {
        return None;
    }
    let unwrap_wsol = (rollover_flags & WITHDRAW_FLAG_UNWRAP_WSOL) != 0;
    if next_subtree.is_some() != ((rollover_flags & 1) != 0)
        || next_memo.is_some() != ((rollover_flags & 2) != 0)
        || next_nf.is_some() != ((rollover_flags & 4) != 0)
    {
        return None;
    }
    let outflow_len = if asset_mode == ASSET_MODE_PUBLIC {
        let po = public_outflow?;
        if unwrap_wsol && po.unwrap_pda.is_none() {
            return None;
        }
        if !unwrap_wsol && po.unwrap_pda.is_some() {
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
    let total = 12
        + outflow_len
        + usize::from(next_subtree.is_some())
        + usize::from(next_memo.is_some())
        + usize::from(next_nf.is_some())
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
    out[5] = CpiAccountMeta::writable(head.lane_pda);
    out[6] = CpiAccountMeta::writable(head.lane_rent_vault);
    out[7] = if has_outputs {
        CpiAccountMeta::writable(head.subtree_pda)
    } else {
        CpiAccountMeta::readonly(head.subtree_pda)
    };
    out[8] = if has_outputs {
        CpiAccountMeta::writable(head.subroot_pda)
    } else {
        CpiAccountMeta::readonly(head.subroot_pda)
    };
    out[9] = if has_outputs {
        CpiAccountMeta::writable(head.memo_pda)
    } else {
        CpiAccountMeta::readonly(head.memo_pda)
    };
    out[10] = CpiAccountMeta::writable(head.nf_page_pda);
    out[11] = CpiAccountMeta::readonly(head.system_program);

    let mut idx = 12;
    if let Some(po) = public_outflow {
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
    if let Some(ns) = next_subtree {
        out[idx] = CpiAccountMeta::writable(ns);
        idx += 1;
    }
    if let Some(nm) = next_memo {
        out[idx] = CpiAccountMeta::writable(nm);
        idx += 1;
    }
    if let Some(nn) = next_nf {
        out[idx] = CpiAccountMeta::writable(nn);
        idx += 1;
    }
    let mut h = 0;
    while h < hook_accounts.len() {
        out[idx] = hook_accounts[h];
        idx += 1;
        h += 1;
    }
    Some(idx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deposit_flags_reject_contradictory_combos() {
        assert!(DepositFlags {
            fee_from_amount: true,
            native_sol: false,
            ..Default::default()
        }
        .encode()
        .is_none());
        assert!(DepositFlags {
            fee_from_amount: true,
            native_sol: true,
            separate_rent_payer: true,
            ..Default::default()
        }
        .encode()
        .is_none());
        assert_eq!(
            DepositFlags {
                separate_rent_payer: true,
                dynamic_memo: true,
                ..Default::default()
            }
            .encode(),
            Some(DEPOSIT_FLAG_SEPARATE_RENT_PAYER | DEPOSIT_FLAG_DYNAMIC_MEMO)
        );
    }

    #[test]
    fn archive_root_and_open_page_wire_lengths_and_metas() {
        let sr = [0x11u8; 32];
        let ar = encode_archive_root_data(7, 1, 5, &sr);
        assert_eq!(ar.len(), ARCHIVE_ROOT_WIRE_LEN);
        assert_eq!(ar[0], TAG_ARCHIVE_ROOT);
        assert_eq!(&ar[1..5], &7u32.to_le_bytes());
        assert_eq!(ar[5], 1);
        assert_eq!(ar[6], 5);
        assert_eq!(&ar[7..39], &sr);

        let metas = archive_root_account_metas([1u8; 32], [2u8; 32], [3u8; 32], [0u8; 32]);
        assert!(metas[0].is_writable && metas[0].is_signer);
        assert!(!metas[1].is_writable && !metas[1].is_signer); // GlobalRootHistory READ-ONLY
        assert!(metas[2].is_writable && !metas[2].is_signer);
        assert!(!metas[3].is_writable && !metas[3].is_signer);

        let op = encode_open_page_data(2, 0, 3, 9, 0);
        assert_eq!(op.len(), OPEN_PAGE_WIRE_LEN);
        assert_eq!(op[0], TAG_OPEN_PAGE);
    }

    #[test]
    fn deposit_metas_mark_spl_depositor_readonly_when_separate_rent_payer_set() {
        let head = DepositHeadKeys {
            depositor: [1u8; 32],
            pool_pda: [2u8; 32],
            roots_pda: [3u8; 32],
            vault_auth_pda: [4u8; 32],
            mint: [5u8; 32],
            source_account: [6u8; 32],
            vault_ata: [7u8; 32],
            token_program: [8u8; 32],
            lane_pda: [9u8; 32],
            lane_rent_vault: [10u8; 32],
            subtree_pda: [11u8; 32],
            subroot_pda: [12u8; 32],
            memo_pda: [13u8; 32],
            system_program: [0u8; 32],
        };
        let mut metas = [CpiAccountMeta::readonly([0u8; 32]); 20];
        let n = write_deposit_account_metas(
            &head,
            false,
            None,
            None,
            Some([99u8; 32]),
            &[],
            &mut metas,
        )
        .unwrap();
        assert_eq!(n, 15);
        assert!(metas[0].is_signer && !metas[0].is_writable);
        assert!(metas[14].is_signer && metas[14].is_writable && metas[14].pubkey == [99u8; 32]);

        // G.2: native_sol requires source_account == depositor
        assert!(write_deposit_account_metas(&head, true, None, None, None, &[], &mut metas).is_none());
        let mut native_head = head;
        native_head.source_account = native_head.depositor;
        assert_eq!(
            write_deposit_account_metas(&native_head, true, None, None, None, &[], &mut metas),
            Some(14)
        );
    }

    #[test]
    fn transact_wire_and_metas_mirror_on_chain_validation() {
        let proof = [0x11u8; GROTH16_PROOF_LEN];
        let nf0 = [0x22u8; 32];
        let nf1 = [0x33u8; 32];
        let cm = [0x44u8; 32];
        let mut buf = [0u8; TRANSACT_MAX_WIRE_LEN];

        let base_params = TransactWireParams {
            pool_id: 0,
            vk_id: 0,
            out_lane_id: 0,
            output_mask: 0,
            asset_mode: ASSET_MODE_PUBLIC,
            rollover_flags: 0,
            root_ring_kind: 1,
            root_ring_idx: 0,
            proof_192: &proof,
            nf0: &nf0,
            nf1: &nf1,
            cm0: &cm,
            cm1: &cm,
            cm2: &cm,
            public_amount_out: 1_000,
            relayer_fee_amount: 0,
            memos: &[],
        };
        assert_eq!(encode_transact_data(&base_params, &mut buf), Some(TRANSACT_FIXED_WIRE_LEN));

        // Unknown rollover_flags bits rejected
        let mut bad_flags = base_params;
        bad_flags.rollover_flags = 0x10;
        assert!(encode_transact_data(&bad_flags, &mut buf).is_none());
        bad_flags.rollover_flags = 0x80;
        assert!(encode_transact_data(&bad_flags, &mut buf).is_none());

        // Unknown asset_mode rejected
        let mut bad_mode = base_params;
        bad_mode.asset_mode = 2;
        assert!(encode_transact_data(&bad_mode, &mut buf).is_none());

        // unwrap_wsol requires ASSET_MODE_PUBLIC and public_amount_out > 0
        let mut unwrap_zero = base_params;
        unwrap_zero.rollover_flags = WITHDRAW_FLAG_UNWRAP_WSOL;
        unwrap_zero.public_amount_out = 0;
        assert!(encode_transact_data(&unwrap_zero, &mut buf).is_none());

        let mut unwrap_priv = base_params;
        unwrap_priv.asset_mode = ASSET_MODE_PRIVATE;
        unwrap_priv.rollover_flags = WITHDRAW_FLAG_UNWRAP_WSOL;
        assert!(encode_transact_data(&unwrap_priv, &mut buf).is_none());

        let mut unwrap_ok = base_params;
        unwrap_ok.rollover_flags = WITHDRAW_FLAG_UNWRAP_WSOL;
        assert_eq!(encode_transact_data(&unwrap_ok, &mut buf), Some(TRANSACT_FIXED_WIRE_LEN));

        // Account metas validation
        let head = TransactHeadKeys {
            payer: [1u8; 32],
            pool_pda: [2u8; 32],
            roots_pda: [3u8; 32],
            nf0_pda: [4u8; 32],
            nf1_or_system: [5u8; 32],
            lane_pda: [6u8; 32],
            lane_rent_vault: [7u8; 32],
            subtree_pda: [8u8; 32],
            subroot_pda: [9u8; 32],
            memo_pda: [10u8; 32],
            nf_page_pda: [11u8; 32],
            system_program: [0u8; 32],
        };
        let po_no_unwrap = TransactPublicOutflowKeys {
            vault_auth_pda: [20u8; 32],
            mint: [21u8; 32],
            vault_ata: [22u8; 32],
            token_program: [23u8; 32],
            recipient: [24u8; 32],
            relayer_fee_account: [25u8; 32],
            vault_guard_pda: [26u8; 32],
            unwrap_pda: None,
        };
        let po_with_unwrap = TransactPublicOutflowKeys {
            unwrap_pda: Some([27u8; 32]),
            ..po_no_unwrap
        };
        let mut metas = [CpiAccountMeta::readonly([0u8; 32]); 24];

        // output_mask with upper bits rejected
        assert!(write_transact_account_metas(
            &head, 0b1000, true, ASSET_MODE_PUBLIC, 0, 0, Some(&po_no_unwrap), None, None, None, &[], &mut metas
        ).is_none());
        // unknown rollover_flags bits rejected
        assert!(write_transact_account_metas(
            &head, 0, true, ASSET_MODE_PUBLIC, 0x10, 0, Some(&po_no_unwrap), None, None, None, &[], &mut metas
        ).is_none());
        // invalid asset_mode rejected
        assert!(write_transact_account_metas(
            &head, 0, true, 2, 0, 0, None, None, None, None, &[], &mut metas
        ).is_none());
        // po.unwrap_pda.is_some() when !unwrap_wsol rejected
        assert!(write_transact_account_metas(
            &head, 0, true, ASSET_MODE_PUBLIC, 0, 0, Some(&po_with_unwrap), None, None, None, &[], &mut metas
        ).is_none());
        // unwrap_wsol with ASSET_MODE_PRIVATE rejected
        assert!(write_transact_account_metas(
            &head, 0, true, ASSET_MODE_PRIVATE, WITHDRAW_FLAG_UNWRAP_WSOL, 0, None, None, None, None, &[], &mut metas
        ).is_none());
        // Valid public withdraw with unwrap_wsol succeeds (12 + 8 = 20 metas)
        assert_eq!(
            write_transact_account_metas(
                &head, 0, true, ASSET_MODE_PUBLIC, WITHDRAW_FLAG_UNWRAP_WSOL, 0, Some(&po_with_unwrap), None, None, None, &[], &mut metas
            ),
            Some(20)
        );
    }
}
