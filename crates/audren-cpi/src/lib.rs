//! `audren-cpi` — Zero-Allocation `#![no_std]` Solana Program CPI Crate for **Audren** (`PROTOCOL_VERSION = 1`).
//!
//! Works both:
//! - With default `pinocchio` feature: direct zero-alloc CPI helpers (`cpi_open_page`, `cpi_deposit`, `cpi_register_kem_key`)
//! - With `--no-default-features`: pure `#![no_std]` zero-dependency stack wire encoders for Anchor / native Solana programs.

#![no_std]
#![forbid(unsafe_code)]

pub use audren_core;

use audren_core::{
    IxTag, COMPACT_DEP_MEMO_LEN, DEP_FLAG_DYNAMIC_MEMO, DEP_FLAG_HAS_KEM, XWING_CT_LEN,
    XWING_PK_LEN,
};

/// Stack-encoded `0x03 OpenPage(kind, target_seq)` payload (`6 B`).
#[inline]
pub fn encode_open_page(kind: u8, target_seq: u32) -> [u8; 6] {
    let mut out = [0u8; 6];
    out[0] = IxTag::OpenPage as u8;
    out[1] = kind;
    out[2..6].copy_from_slice(&target_seq.to_le_bytes());
    out
}

/// Stack-encoded `0x02 Deposit` header (`79 B`, without optional `dyn_mask` or `1,120 B` X-Wing KEM).
#[inline]
pub fn encode_deposit_fixed(
    flags: u8,
    stealth_pk: &[u8; 32],
    blind4: &[u8; 16],
    gross_amount: u64,
    compact_memo21: &[u8; COMPACT_DEP_MEMO_LEN],
) -> [u8; 79] {
    let mut out = [0u8; 79];
    out[0] = IxTag::Deposit as u8;
    out[1] = flags & !(DEP_FLAG_DYNAMIC_MEMO | DEP_FLAG_HAS_KEM);
    out[2..34].copy_from_slice(stealth_pk);
    out[34..50].copy_from_slice(blind4);
    out[50..58].copy_from_slice(&gross_amount.to_le_bytes());
    out[58..79].copy_from_slice(compact_memo21);
    out
}

/// Stack-encoded `0x02 Deposit` with `DEP_FLAG_DYNAMIC_MEMO` (`87 B`, for Token-2022 `TransferFeeConfig` mints).
#[inline]
pub fn encode_deposit_dynamic(
    flags: u8,
    stealth_pk: &[u8; 32],
    blind4: &[u8; 16],
    gross_amount: u64,
    compact_memo21: &[u8; COMPACT_DEP_MEMO_LEN],
    dyn_mask: u64,
) -> [u8; 87] {
    let mut out = [0u8; 87];
    let base = encode_deposit_fixed(flags, stealth_pk, blind4, gross_amount, compact_memo21);
    out[0..79].copy_from_slice(&base);
    out[1] = (flags | DEP_FLAG_DYNAMIC_MEMO) & !DEP_FLAG_HAS_KEM;
    out[79..87].copy_from_slice(&dyn_mask.to_le_bytes());
    out
}

/// Encode `0x02 Deposit` with optional `dyn_mask` and `1,120 B` X-Wing KEM capsule into a caller-supplied buffer.
/// Returns the exact written byte length, or `None` if `dst` is too small.
#[allow(clippy::too_many_arguments)]
pub fn encode_deposit_into(
    flags: u8,
    stealth_pk: &[u8; 32],
    blind4: &[u8; 16],
    gross_amount: u64,
    compact_memo21: &[u8; COMPACT_DEP_MEMO_LEN],
    dyn_mask: Option<u64>,
    xwing_ct: Option<&[u8; XWING_CT_LEN]>,
    dst: &mut [u8],
) -> Option<usize> {
    let need = 79 + usize::from(dyn_mask.is_some()) * 8 + usize::from(xwing_ct.is_some()) * XWING_CT_LEN;
    if dst.len() < need {
        return None;
    }
    let mut eff_flags = flags & !(DEP_FLAG_DYNAMIC_MEMO | DEP_FLAG_HAS_KEM);
    if dyn_mask.is_some() {
        eff_flags |= DEP_FLAG_DYNAMIC_MEMO;
    }
    if xwing_ct.is_some() {
        eff_flags |= DEP_FLAG_HAS_KEM;
    }
    dst[0] = IxTag::Deposit as u8;
    dst[1] = eff_flags;
    dst[2..34].copy_from_slice(stealth_pk);
    dst[34..50].copy_from_slice(blind4);
    dst[50..58].copy_from_slice(&gross_amount.to_le_bytes());
    dst[58..79].copy_from_slice(compact_memo21);
    let mut p = 79usize;
    if let Some(m) = dyn_mask {
        dst[p..p + 8].copy_from_slice(&m.to_le_bytes());
        p += 8;
    }
    if let Some(ct) = xwing_ct {
        dst[p..p + XWING_CT_LEN].copy_from_slice(ct);
        p += XWING_CT_LEN;
    }
    Some(p)
}

/// Stack-encoded `0x0E RegisterKemKey` (`1,217 B`).
#[inline]
pub fn encode_register_kem_key(xwing_pk: &[u8; XWING_PK_LEN]) -> [u8; 1 + XWING_PK_LEN] {
    let mut out = [0u8; 1 + XWING_PK_LEN];
    out[0] = IxTag::RegisterKemKey as u8;
    out[1..].copy_from_slice(xwing_pk);
    out
}

#[cfg(feature = "pinocchio")]
pub mod cpi {
    use pinocchio::{
        cpi::{invoke_signed, Signer},
        instruction::{InstructionAccount, InstructionView},
        AccountView, Address, ProgramResult,
    };

    use crate::{encode_deposit_fixed, encode_open_page, encode_register_kem_key};
    use audren_core::{COMPACT_DEP_MEMO_LEN, XWING_PK_LEN};

    /// Zero-alloc CPI into Audren `0x03 OpenPage`.
    #[allow(clippy::too_many_arguments)]
    pub fn cpi_open_page(
        audren_program: &Address,
        payer: &AccountView,
        pool: &AccountView,
        cur_page: &AccountView,
        target_page: &AccountView,
        sys_prog: &AccountView,
        kind: u8,
        target_seq: u32,
        signers: &[Signer],
    ) -> ProgramResult {
        let data = encode_open_page(kind, target_seq);
        let metas = [
            InstructionAccount::writable_signer(payer.address()),
            InstructionAccount::readonly(pool.address()),
            InstructionAccount::readonly(cur_page.address()),
            InstructionAccount::writable(target_page.address()),
            InstructionAccount::readonly(sys_prog.address()),
        ];
        let ix = InstructionView { program_id: audren_program, accounts: &metas, data: &data };
        invoke_signed(&ix, &[payer, pool, cur_page, target_page, sys_prog], signers)
    }

    /// Zero-alloc CPI into Audren `0x02 Deposit` (standard 8-account Native SOL or SPL deposit,
    /// supporting optional `SEPARATE_RENT_PAYER` for 0-lamport PDA depositors).
    #[allow(clippy::too_many_arguments)]
    pub fn cpi_deposit_simple(
        audren_program: &Address,
        depositor: &AccountView,
        pool: &AccountView,
        src_ata_or_sys: &AccountView,
        mint: &AccountView,
        vault_ata: &AccountView,
        token_prog: &AccountView,
        ledger_cur: &AccountView,
        sys_prog: &AccountView,
        rent_payer: Option<&AccountView>,
        flags: u8,
        stealth_pk: &[u8; 32],
        blind4: &[u8; 16],
        gross_amount: u64,
        compact_memo21: &[u8; COMPACT_DEP_MEMO_LEN],
        signers: &[Signer],
    ) -> ProgramResult {
        let data = encode_deposit_fixed(flags, stealth_pk, blind4, gross_amount, compact_memo21);
        if let Some(rp) = rent_payer {
            let metas = [
                InstructionAccount::writable_signer(depositor.address()),
                InstructionAccount::writable(pool.address()),
                InstructionAccount::writable(src_ata_or_sys.address()),
                InstructionAccount::readonly(mint.address()),
                InstructionAccount::writable(vault_ata.address()),
                InstructionAccount::readonly(token_prog.address()),
                InstructionAccount::writable(ledger_cur.address()),
                InstructionAccount::readonly(sys_prog.address()),
                InstructionAccount::writable_signer(rp.address()),
            ];
            let ix = InstructionView { program_id: audren_program, accounts: &metas, data: &data };
            invoke_signed(
                &ix,
                &[depositor, pool, src_ata_or_sys, mint, vault_ata, token_prog, ledger_cur, sys_prog, rp],
                signers,
            )
        } else {
            let metas = [
                InstructionAccount::writable_signer(depositor.address()),
                InstructionAccount::writable(pool.address()),
                InstructionAccount::writable(src_ata_or_sys.address()),
                InstructionAccount::readonly(mint.address()),
                InstructionAccount::writable(vault_ata.address()),
                InstructionAccount::readonly(token_prog.address()),
                InstructionAccount::writable(ledger_cur.address()),
                InstructionAccount::readonly(sys_prog.address()),
            ];
            let ix = InstructionView { program_id: audren_program, accounts: &metas, data: &data };
            invoke_signed(
                &ix,
                &[depositor, pool, src_ata_or_sys, mint, vault_ata, token_prog, ledger_cur, sys_prog],
                signers,
            )
        }
    }

    /// Zero-alloc CPI into Audren `0x0E RegisterKemKey`.
    pub fn cpi_register_kem_key(
        audren_program: &Address,
        payer: &AccountView,
        kem_reg: &AccountView,
        sys_prog: &AccountView,
        xwing_pk: &[u8; XWING_PK_LEN],
        signers: &[Signer],
    ) -> ProgramResult {
        let data = encode_register_kem_key(xwing_pk);
        let metas = [
            InstructionAccount::writable_signer(payer.address()),
            InstructionAccount::writable(kem_reg.address()),
            InstructionAccount::readonly(sys_prog.address()),
        ];
        let ix = InstructionView { program_id: audren_program, accounts: &metas, data: &data };
        invoke_signed(&ix, &[payer, kem_reg, sys_prog], signers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use audren_core::{DEP_FLAG_NATIVE_SOL, OPEN_PAGE_LEDGER};

    #[test]
    fn golden_wire_conformance() {
        let op = encode_open_page(OPEN_PAGE_LEDGER, 7);
        assert_eq!(op, [0x03, 0x00, 7, 0, 0, 0]);

        let st = [0x11u8; 32];
        let bl = [0x22u8; 16];
        let m = [0x33u8; COMPACT_DEP_MEMO_LEN];
        let dep = encode_deposit_fixed(DEP_FLAG_NATIVE_SOL, &st, &bl, 1_000_000_000, &m);
        assert_eq!(dep.len(), 79);
        assert_eq!(dep[0], 0x02);
        assert_eq!(dep[1], DEP_FLAG_NATIVE_SOL);
        assert_eq!(u64::from_le_bytes(dep[50..58].try_into().unwrap()), 1_000_000_000);

        let dyn_dep = encode_deposit_dynamic(0, &st, &bl, 500, &m, 0xDEADBEEF);
        assert_eq!(dyn_dep.len(), 87);
        assert_eq!(dyn_dep[1] & DEP_FLAG_DYNAMIC_MEMO, DEP_FLAG_DYNAMIC_MEMO);
        assert_eq!(u64::from_le_bytes(dyn_dep[79..87].try_into().unwrap()), 0xDEADBEEF);

        let mut big = [0u8; 1300];
        let ct = [0x44u8; XWING_CT_LEN];
        let n = encode_deposit_into(0, &st, &bl, 42, &m, Some(99), Some(&ct), &mut big).unwrap();
        assert_eq!(n, 79 + 8 + XWING_CT_LEN);
        assert_eq!(big[1], DEP_FLAG_DYNAMIC_MEMO | DEP_FLAG_HAS_KEM);

        let reg = encode_register_kem_key(&[0x55u8; XWING_PK_LEN]);
        assert_eq!(reg.len(), 1 + XWING_PK_LEN);
        assert_eq!(reg[0], 0x0E);
    }
}
