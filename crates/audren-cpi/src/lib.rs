//! `audren-cpi` — Zero-Allocation `#![no_std]` Solana Program CPI Crate for **Audren** (`PROTOCOL_VERSION = 1`).
//!
//! Works both:
//! - With default `pinocchio` feature: direct zero-alloc CPI helpers (`cpi_deposit_sol`, `cpi_deposit_token`, `cpi_deposit_sol_defi_dst`, `cpi_deposit_token_defi_dst`, `cpi_init_leaf_page`, `cpi_init_memo_or_ct_page`, `cpi_register_stealth_dir`, `cpi_pin_checkpoint`) alongside stack encoders (`encode_register_asset_vault`, `encode_deposit_bare`, `encode_deposit_with_sb55`, `encode_deposit_with_defi_dst`, `encode_deposit_defi_dst_into`, etc.)
//! - With `--no-default-features`: pure `#![no_std]` zero-dependency stack wire encoders for Anchor / native Solana programs.

#![no_std]
#![forbid(unsafe_code)]

pub use audren_core::{self, is_valid_mlkem768_pk};

use audren_core::{
    IxTag, DEP_DEFI_DST_MEMO_LEN, DEP_FLAG_HAS_DEFI_DST, DEP_FLAG_HAS_SB55, DEP_FLAG_HAS_XWING,
    KB_P, KEM_MODE_XWING, MLKEM768_EK_LEN, SELF_BACKUP_LEN, STEALTH_XWING_MAIL_LEN, VIEW_TAG_LEN,
    XWING_PK_LEN,
};

/// Stack-encoded `0x02 RegisterAssetVault` payload (`83 B`).
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn encode_register_asset_vault(
    epoch: u32,
    asset_kind: u8,
    vault_bump: u8,
    va_bump: u8,
    vata_bump: u8,
    guard_enabled: u8,
    allow_freezable: u8,
    min_deposit: u64,
    guard_max_outflow: u64,
    guard_max_single: u64,
    guard_window_slots: u64,
    vault_tvl_cap: u64,
    deposit_attester: &[u8; 32],
) -> [u8; 83] {
    let mut out = [0u8; 83];
    out[0] = IxTag::RegisterAssetVault as u8;
    out[1..5].copy_from_slice(&epoch.to_le_bytes());
    out[5] = asset_kind;
    out[6] = vault_bump;
    out[7] = va_bump;
    out[8] = vata_bump;
    out[9] = guard_enabled;
    out[10] = allow_freezable;
    out[11..19].copy_from_slice(&min_deposit.to_le_bytes());
    out[19..27].copy_from_slice(&guard_max_outflow.to_le_bytes());
    out[27..35].copy_from_slice(&guard_max_single.to_le_bytes());
    out[35..43].copy_from_slice(&guard_window_slots.to_le_bytes());
    out[43..51].copy_from_slice(&vault_tvl_cap.to_le_bytes());
    out[51..83].copy_from_slice(deposit_attester);
    out
}

/// Stack-encoded `0x03 DepositMasp` header without memos (`74 B`).
#[inline]
pub fn encode_deposit_bare(gross_amount: u64, owner_pk: &[u8; 32], rho: &[u8; 32]) -> [u8; 74] {
    let mut out = [0u8; 74];
    out[0] = IxTag::DepositMasp as u8;
    out[1] = 0;
    out[2..10].copy_from_slice(&gross_amount.to_le_bytes());
    out[10..42].copy_from_slice(owner_pk);
    out[42..74].copy_from_slice(rho);
    out
}

/// Stack-encoded `0x03 DepositMasp` with `55 B` encrypted self-backup + `3 B` view tag (`132 B`).
#[inline]
pub fn encode_deposit_with_sb55(
    gross_amount: u64,
    owner_pk: &[u8; 32],
    rho: &[u8; 32],
    view_tag: &[u8; VIEW_TAG_LEN],
    sb55: &[u8; SELF_BACKUP_LEN],
) -> [u8; 74 + VIEW_TAG_LEN + SELF_BACKUP_LEN] {
    let mut out = [0u8; 74 + VIEW_TAG_LEN + SELF_BACKUP_LEN];
    out[0] = IxTag::DepositMasp as u8;
    out[1] = DEP_FLAG_HAS_SB55;
    out[2..10].copy_from_slice(&gross_amount.to_le_bytes());
    out[10..42].copy_from_slice(owner_pk);
    out[42..74].copy_from_slice(rho);
    out[74..77].copy_from_slice(view_tag);
    out[77..77 + SELF_BACKUP_LEN].copy_from_slice(sb55);
    out
}

/// Stack-encoded `0x03 DepositMasp` with `31 B` dynamic DeFi destination memo (`DEP_FLAG_HAS_DEFI_DST = 0x04`, `105 B`).
/// Audren computes `MEMO_FLAG_DEFI_DST = 2` on-chain over exact post-transfer-fee `net_credit`!
#[inline]
pub fn encode_deposit_with_defi_dst(
    gross_amount: u64,
    owner_pk: &[u8; 32],
    rho: &[u8; 32],
    defi_nonce: &[u8; 12],
    view_tag: &[u8; VIEW_TAG_LEN],
    mask_16: &[u8; 16],
) -> [u8; 74 + DEP_DEFI_DST_MEMO_LEN] {
    let mut out = [0u8; 74 + DEP_DEFI_DST_MEMO_LEN];
    out[0] = IxTag::DepositMasp as u8;
    out[1] = DEP_FLAG_HAS_DEFI_DST;
    out[2..10].copy_from_slice(&gross_amount.to_le_bytes());
    out[10..42].copy_from_slice(owner_pk);
    out[42..74].copy_from_slice(rho);
    out[74..86].copy_from_slice(defi_nonce);
    out[86..89].copy_from_slice(view_tag);
    out[89..105].copy_from_slice(mask_16);
    out
}

/// Encode `0x03 DepositMasp` with `31 B` dynamic DeFi destination memo (`DEP_FLAG_HAS_DEFI_DST = 0x04`)
/// and optional `1,166 B` Hybrid X-Wing stealth mail (`0x06` combined) into `dst`.
/// Returns the exact written byte length, or `None` if `dst` is too small.
#[allow(clippy::too_many_arguments)]
pub fn encode_deposit_defi_dst_into(
    gross_amount: u64,
    owner_pk: &[u8; 32],
    rho: &[u8; 32],
    defi_nonce: &[u8; 12],
    view_tag: &[u8; VIEW_TAG_LEN],
    mask_16: &[u8; 16],
    xwing_mail: Option<&[u8; STEALTH_XWING_MAIL_LEN]>,
    dst: &mut [u8],
) -> Option<usize> {
    let need = 74
        + DEP_DEFI_DST_MEMO_LEN
        + usize::from(xwing_mail.is_some()) * STEALTH_XWING_MAIL_LEN;
    if dst.len() < need {
        return None;
    }
    let mut flags = DEP_FLAG_HAS_DEFI_DST;
    if xwing_mail.is_some() {
        flags |= DEP_FLAG_HAS_XWING;
    }
    dst[0] = IxTag::DepositMasp as u8;
    dst[1] = flags;
    dst[2..10].copy_from_slice(&gross_amount.to_le_bytes());
    dst[10..42].copy_from_slice(owner_pk);
    dst[42..74].copy_from_slice(rho);
    dst[74..86].copy_from_slice(defi_nonce);
    dst[86..89].copy_from_slice(view_tag);
    dst[89..105].copy_from_slice(mask_16);
    let mut p = 74 + DEP_DEFI_DST_MEMO_LEN;
    if let Some(mail) = xwing_mail {
        dst[p..p + STEALTH_XWING_MAIL_LEN].copy_from_slice(mail);
        p += STEALTH_XWING_MAIL_LEN;
    }
    Some(p)
}

/// Encode `0x03 DepositMasp` with optional `55 B` self-backup and/or `1,166 B` Hybrid X-Wing stealth mail into `dst`.
/// Returns the exact written byte length, or `None` if `dst` is too small.
pub fn encode_deposit_into(
    gross_amount: u64,
    owner_pk: &[u8; 32],
    rho: &[u8; 32],
    sb55: Option<(&[u8; VIEW_TAG_LEN], &[u8; SELF_BACKUP_LEN])>,
    xwing_mail: Option<&[u8; STEALTH_XWING_MAIL_LEN]>,
    dst: &mut [u8],
) -> Option<usize> {
    let need = 74
        + usize::from(sb55.is_some()) * (VIEW_TAG_LEN + SELF_BACKUP_LEN)
        + usize::from(xwing_mail.is_some()) * STEALTH_XWING_MAIL_LEN;
    if dst.len() < need {
        return None;
    }
    let mut flags = 0u8;
    if sb55.is_some() {
        flags |= DEP_FLAG_HAS_SB55;
    }
    if xwing_mail.is_some() {
        flags |= DEP_FLAG_HAS_XWING;
    }
    dst[0] = IxTag::DepositMasp as u8;
    dst[1] = flags;
    dst[2..10].copy_from_slice(&gross_amount.to_le_bytes());
    dst[10..42].copy_from_slice(owner_pk);
    dst[42..74].copy_from_slice(rho);
    let mut p = 74usize;
    if let Some((vt, sb)) = sb55 {
        dst[p..p + VIEW_TAG_LEN].copy_from_slice(vt);
        p += VIEW_TAG_LEN;
        dst[p..p + SELF_BACKUP_LEN].copy_from_slice(sb);
        p += SELF_BACKUP_LEN;
    }
    if let Some(mail) = xwing_mail {
        dst[p..p + STEALTH_XWING_MAIL_LEN].copy_from_slice(mail);
        p += STEALTH_XWING_MAIL_LEN;
    }
    Some(p)
}

/// Stack-encoded `0x06 RegisterStealthDir` (`1,251 B`).
#[inline]
pub fn encode_register_stealth_dir(
    bump: u8,
    owner_pk: &[u8; 32],
    xwing_pk: &[u8; XWING_PK_LEN],
) -> [u8; 35 + XWING_PK_LEN] {
    let mut out = [0u8; 35 + XWING_PK_LEN];
    out[0] = IxTag::RegisterStealthDir as u8;
    out[1] = KEM_MODE_XWING;
    out[2] = bump;
    out[3..35].copy_from_slice(owner_pk);
    out[35..35 + XWING_PK_LEN].copy_from_slice(xwing_pk);
    out
}

/// Checked stack-encoded `0x06 RegisterStealthDir` (`1,251 B`) enforcing canonical nonzero
/// `owner_pk` (8 LE KoalaBear limbs `< KB_P`), whole-`1,216 B` nonzero `xwing_pk`, and
/// FIPS 203 §7.2 `EncapsulationKeyCheck` over `xwing_pk[0..1184]`.
pub fn try_encode_register_stealth_dir(
    bump: u8,
    owner_pk: &[u8; 32],
    xwing_pk: &[u8; XWING_PK_LEN],
) -> Result<[u8; 35 + XWING_PK_LEN], &'static str> {
    if owner_pk.iter().all(|&b| b == 0) {
        return Err("owner_pk must be non-zero");
    }
    let mut off = 0usize;
    while off < 32 {
        let limb = u32::from_le_bytes([owner_pk[off], owner_pk[off + 1], owner_pk[off + 2], owner_pk[off + 3]]);
        if limb >= KB_P {
            return Err("non-canonical owner_pk digest limb");
        }
        off += 4;
    }
    if xwing_pk.iter().all(|&b| b == 0) {
        return Err("xwing_pk must be non-zero");
    }
    if !is_valid_mlkem768_pk(&xwing_pk[..MLKEM768_EK_LEN]) {
        return Err("invalid ML-KEM-768 encapsulation key (FIPS 203 §7.2 coefficient >= 3329)");
    }
    Ok(encode_register_stealth_dir(bump, owner_pk, xwing_pk))
}

/// Stack-encoded page initializer (`10 B`): works for `0x07 InitCiphertextPage`, `0x08 InitCompactMemoPage`, or `0x0B InitLeafPage`.
#[inline]
pub fn encode_init_page(tag: IxTag, epoch: u32, page_id: u32, bump: u8) -> [u8; 10] {
    let mut out = [0u8; 10];
    out[0] = tag as u8;
    out[1..5].copy_from_slice(&epoch.to_le_bytes());
    out[5..9].copy_from_slice(&page_id.to_le_bytes());
    out[9] = bump;
    out
}

/// Stack-encoded `0x16 PinCheckpoint` payload (`1 B`).
#[inline]
pub fn encode_pin_checkpoint() -> [u8; 1] {
    [IxTag::PinCheckpoint as u8]
}

#[cfg(feature = "pinocchio")]
pub mod cpi {
    use pinocchio::{
        cpi::{invoke_signed, Signer},
        instruction::{InstructionAccount, InstructionView},
        AccountView, Address, ProgramResult,
    };

    use crate::{
        encode_deposit_bare, encode_deposit_with_defi_dst, encode_deposit_with_sb55,
        encode_init_page, encode_pin_checkpoint, encode_register_stealth_dir,
    };
    use audren_core::{IxTag, SELF_BACKUP_LEN, VIEW_TAG_LEN, XWING_PK_LEN};

    /// Zero-alloc CPI into Audren `0x0B InitLeafPage` (idempotent).
    #[allow(clippy::too_many_arguments)]
    pub fn cpi_init_leaf_page(
        audren_program: &Address,
        payer: &AccountView,
        leaf_page: &AccountView,
        sys_prog: &AccountView,
        epoch: u32,
        page_id: u32,
        bump: u8,
        signers: &[Signer],
    ) -> ProgramResult {
        let data = encode_init_page(IxTag::InitLeafPage, epoch, page_id, bump);
        let metas = [
            InstructionAccount::writable_signer(payer.address()),
            InstructionAccount::writable(leaf_page.address()),
            InstructionAccount::readonly(sys_prog.address()),
        ];
        let ix = InstructionView { program_id: audren_program, accounts: &metas, data: &data };
        invoke_signed(&ix, &[payer, leaf_page, sys_prog], signers)
    }

    /// Zero-alloc CPI into Audren `0x08 InitCompactMemoPage` or `0x07 InitCiphertextPage` (idempotent).
    #[allow(clippy::too_many_arguments)]
    pub fn cpi_init_memo_or_ct_page(
        audren_program: &Address,
        payer: &AccountView,
        pool_config: &AccountView,
        page: &AccountView,
        sys_prog: &AccountView,
        tag: IxTag,
        epoch: u32,
        page_id: u32,
        bump: u8,
        signers: &[Signer],
    ) -> ProgramResult {
        let data = encode_init_page(tag, epoch, page_id, bump);
        let metas = [
            InstructionAccount::writable_signer(payer.address()),
            InstructionAccount::readonly(pool_config.address()),
            InstructionAccount::writable(page.address()),
            InstructionAccount::readonly(sys_prog.address()),
        ];
        let ix = InstructionView { program_id: audren_program, accounts: &metas, data: &data };
        invoke_signed(&ix, &[payer, pool_config, page, sys_prog], signers)
    }

    /// Zero-alloc CPI into Audren `0x03 DepositMasp` for Native SOL (optional `55 B` encrypted self-backup).
    #[allow(clippy::too_many_arguments)]
    pub fn cpi_deposit_sol(
        audren_program: &Address,
        depositor: &AccountView,
        masp_pool: &AccountView,
        root_hist: &AccountView,
        pool_config: &AccountView,
        asset_vault: &AccountView,
        vault_auth: &AccountView,
        sys_prog: &AccountView,
        leaf_page: &AccountView,
        memo_page: Option<&AccountView>,
        gross_amount: u64,
        owner_pk: &[u8; 32],
        rho: &[u8; 32],
        sb55: Option<(&[u8; VIEW_TAG_LEN], &[u8; SELF_BACKUP_LEN])>,
        signers: &[Signer],
    ) -> ProgramResult {
        match crate::validate_optional_memo_pair(memo_page, sb55)
            .map_err(|_| pinocchio::error::ProgramError::InvalidArgument)?
        {
            Some((mp, (vt, sb))) => {
                let data = encode_deposit_with_sb55(gross_amount, owner_pk, rho, vt, sb);
                let metas = [
                    InstructionAccount::writable_signer(depositor.address()),
                    InstructionAccount::writable(masp_pool.address()),
                    InstructionAccount::writable(root_hist.address()),
                    InstructionAccount::writable(pool_config.address()),
                    InstructionAccount::writable(asset_vault.address()),
                    InstructionAccount::writable(vault_auth.address()),
                    InstructionAccount::readonly(sys_prog.address()),
                    InstructionAccount::writable(leaf_page.address()),
                    InstructionAccount::writable(mp.address()),
                ];
                let ix = InstructionView { program_id: audren_program, accounts: &metas, data: &data };
                invoke_signed(
                    &ix,
                    &[depositor, masp_pool, root_hist, pool_config, asset_vault, vault_auth, sys_prog, leaf_page, mp],
                    signers,
                )
            }
            None => {
                let data = encode_deposit_bare(gross_amount, owner_pk, rho);
                let metas = [
                    InstructionAccount::writable_signer(depositor.address()),
                    InstructionAccount::writable(masp_pool.address()),
                    InstructionAccount::writable(root_hist.address()),
                    InstructionAccount::readonly(pool_config.address()),
                    InstructionAccount::writable(asset_vault.address()),
                    InstructionAccount::writable(vault_auth.address()),
                    InstructionAccount::readonly(sys_prog.address()),
                    InstructionAccount::writable(leaf_page.address()),
                ];
                let ix = InstructionView { program_id: audren_program, accounts: &metas, data: &data };
                invoke_signed(
                    &ix,
                    &[depositor, masp_pool, root_hist, pool_config, asset_vault, vault_auth, sys_prog, leaf_page],
                    signers,
                )
            }
        }
    }

    /// Zero-alloc CPI into Audren `0x03 DepositMasp` for SPL / Token-2022 (optional `55 B` encrypted self-backup).
    #[allow(clippy::too_many_arguments)]
    pub fn cpi_deposit_token(
        audren_program: &Address,
        depositor: &AccountView,
        masp_pool: &AccountView,
        root_hist: &AccountView,
        pool_config: &AccountView,
        asset_vault: &AccountView,
        vault_auth: &AccountView,
        sys_prog: &AccountView,
        user_ata: &AccountView,
        vault_ata: &AccountView,
        mint: &AccountView,
        token_prog: &AccountView,
        leaf_page: &AccountView,
        memo_page: Option<&AccountView>,
        gross_amount: u64,
        owner_pk: &[u8; 32],
        rho: &[u8; 32],
        sb55: Option<(&[u8; VIEW_TAG_LEN], &[u8; SELF_BACKUP_LEN])>,
        signers: &[Signer],
    ) -> ProgramResult {
        match crate::validate_optional_memo_pair(memo_page, sb55)
            .map_err(|_| pinocchio::error::ProgramError::InvalidArgument)?
        {
            Some((mp, (vt, sb))) => {
                let data = encode_deposit_with_sb55(gross_amount, owner_pk, rho, vt, sb);
                let metas = [
                    InstructionAccount::writable_signer(depositor.address()),
                    InstructionAccount::writable(masp_pool.address()),
                    InstructionAccount::writable(root_hist.address()),
                    InstructionAccount::writable(pool_config.address()),
                    InstructionAccount::writable(asset_vault.address()),
                    InstructionAccount::readonly(vault_auth.address()),
                    InstructionAccount::readonly(sys_prog.address()),
                    InstructionAccount::writable(user_ata.address()),
                    InstructionAccount::writable(vault_ata.address()),
                    InstructionAccount::readonly(mint.address()),
                    InstructionAccount::readonly(token_prog.address()),
                    InstructionAccount::writable(leaf_page.address()),
                    InstructionAccount::writable(mp.address()),
                ];
                let ix = InstructionView { program_id: audren_program, accounts: &metas, data: &data };
                invoke_signed(
                    &ix,
                    &[
                        depositor, masp_pool, root_hist, pool_config, asset_vault, vault_auth, sys_prog,
                        user_ata, vault_ata, mint, token_prog, leaf_page, mp,
                    ],
                    signers,
                )
            }
            None => {
                let data = encode_deposit_bare(gross_amount, owner_pk, rho);
                let metas = [
                    InstructionAccount::writable_signer(depositor.address()),
                    InstructionAccount::writable(masp_pool.address()),
                    InstructionAccount::writable(root_hist.address()),
                    InstructionAccount::readonly(pool_config.address()),
                    InstructionAccount::writable(asset_vault.address()),
                    InstructionAccount::readonly(vault_auth.address()),
                    InstructionAccount::readonly(sys_prog.address()),
                    InstructionAccount::writable(user_ata.address()),
                    InstructionAccount::writable(vault_ata.address()),
                    InstructionAccount::readonly(mint.address()),
                    InstructionAccount::readonly(token_prog.address()),
                    InstructionAccount::writable(leaf_page.address()),
                ];
                let ix = InstructionView { program_id: audren_program, accounts: &metas, data: &data };
                invoke_signed(
                    &ix,
                    &[
                        depositor, masp_pool, root_hist, pool_config, asset_vault, vault_auth, sys_prog,
                        user_ata, vault_ata, mint, token_prog, leaf_page,
                    ],
                    signers,
                )
            }
        }
    }

    /// Zero-alloc CPI into Audren `0x03 DepositMasp` for Native SOL with dynamic DeFi memo (`DEP_FLAG_HAS_DEFI_DST = 0x04`),
    /// with optional `deposit_attester` co-signer for attested vaults.
    #[allow(clippy::too_many_arguments)]
    pub fn cpi_deposit_sol_defi_dst(
        audren_program: &Address,
        depositor: &AccountView,
        masp_pool: &AccountView,
        root_hist: &AccountView,
        pool_config: &AccountView,
        asset_vault: &AccountView,
        vault_auth: &AccountView,
        sys_prog: &AccountView,
        leaf_page: &AccountView,
        memo_page: &AccountView,
        deposit_attester: Option<&AccountView>,
        gross_amount: u64,
        owner_pk: &[u8; 32],
        rho: &[u8; 32],
        defi_nonce: &[u8; 12],
        view_tag: &[u8; VIEW_TAG_LEN],
        mask_16: &[u8; 16],
        signers: &[Signer],
    ) -> ProgramResult {
        let data = encode_deposit_with_defi_dst(
            gross_amount, owner_pk, rho, defi_nonce, view_tag, mask_16,
        );
        if let Some(att) = deposit_attester {
            let metas = [
                InstructionAccount::writable_signer(depositor.address()),
                InstructionAccount::writable(masp_pool.address()),
                InstructionAccount::writable(root_hist.address()),
                InstructionAccount::writable(pool_config.address()),
                InstructionAccount::writable(asset_vault.address()),
                InstructionAccount::writable(vault_auth.address()),
                InstructionAccount::readonly(sys_prog.address()),
                InstructionAccount::writable(leaf_page.address()),
                InstructionAccount::writable(memo_page.address()),
                InstructionAccount::readonly_signer(att.address()),
            ];
            let ix = InstructionView { program_id: audren_program, accounts: &metas, data: &data };
            invoke_signed(
                &ix,
                &[
                    depositor, masp_pool, root_hist, pool_config, asset_vault, vault_auth,
                    sys_prog, leaf_page, memo_page, att,
                ],
                signers,
            )
        } else {
            let metas = [
                InstructionAccount::writable_signer(depositor.address()),
                InstructionAccount::writable(masp_pool.address()),
                InstructionAccount::writable(root_hist.address()),
                InstructionAccount::writable(pool_config.address()),
                InstructionAccount::writable(asset_vault.address()),
                InstructionAccount::writable(vault_auth.address()),
                InstructionAccount::readonly(sys_prog.address()),
                InstructionAccount::writable(leaf_page.address()),
                InstructionAccount::writable(memo_page.address()),
            ];
            let ix = InstructionView { program_id: audren_program, accounts: &metas, data: &data };
            invoke_signed(
                &ix,
                &[
                    depositor, masp_pool, root_hist, pool_config, asset_vault, vault_auth,
                    sys_prog, leaf_page, memo_page,
                ],
                signers,
            )
        }
    }

    /// Zero-alloc CPI into Audren `0x03 DepositMasp` for SPL / Token-2022 with dynamic DeFi memo (`DEP_FLAG_HAS_DEFI_DST = 0x04`),
    /// with optional `deposit_attester` co-signer for attested vaults.
    #[allow(clippy::too_many_arguments)]
    pub fn cpi_deposit_token_defi_dst(
        audren_program: &Address,
        depositor: &AccountView,
        masp_pool: &AccountView,
        root_hist: &AccountView,
        pool_config: &AccountView,
        asset_vault: &AccountView,
        vault_auth: &AccountView,
        sys_prog: &AccountView,
        user_ata: &AccountView,
        vault_ata: &AccountView,
        mint: &AccountView,
        token_prog: &AccountView,
        leaf_page: &AccountView,
        memo_page: &AccountView,
        deposit_attester: Option<&AccountView>,
        gross_amount: u64,
        owner_pk: &[u8; 32],
        rho: &[u8; 32],
        defi_nonce: &[u8; 12],
        view_tag: &[u8; VIEW_TAG_LEN],
        mask_16: &[u8; 16],
        signers: &[Signer],
    ) -> ProgramResult {
        let data = encode_deposit_with_defi_dst(
            gross_amount, owner_pk, rho, defi_nonce, view_tag, mask_16,
        );
        if let Some(att) = deposit_attester {
            let metas = [
                InstructionAccount::writable_signer(depositor.address()),
                InstructionAccount::writable(masp_pool.address()),
                InstructionAccount::writable(root_hist.address()),
                InstructionAccount::writable(pool_config.address()),
                InstructionAccount::writable(asset_vault.address()),
                InstructionAccount::readonly(vault_auth.address()),
                InstructionAccount::readonly(sys_prog.address()),
                InstructionAccount::writable(user_ata.address()),
                InstructionAccount::writable(vault_ata.address()),
                InstructionAccount::readonly(mint.address()),
                InstructionAccount::readonly(token_prog.address()),
                InstructionAccount::writable(leaf_page.address()),
                InstructionAccount::writable(memo_page.address()),
                InstructionAccount::readonly_signer(att.address()),
            ];
            let ix = InstructionView { program_id: audren_program, accounts: &metas, data: &data };
            invoke_signed(
                &ix,
                &[
                    depositor, masp_pool, root_hist, pool_config, asset_vault, vault_auth,
                    sys_prog, user_ata, vault_ata, mint, token_prog, leaf_page, memo_page, att,
                ],
                signers,
            )
        } else {
            let metas = [
                InstructionAccount::writable_signer(depositor.address()),
                InstructionAccount::writable(masp_pool.address()),
                InstructionAccount::writable(root_hist.address()),
                InstructionAccount::writable(pool_config.address()),
                InstructionAccount::writable(asset_vault.address()),
                InstructionAccount::readonly(vault_auth.address()),
                InstructionAccount::readonly(sys_prog.address()),
                InstructionAccount::writable(user_ata.address()),
                InstructionAccount::writable(vault_ata.address()),
                InstructionAccount::readonly(mint.address()),
                InstructionAccount::readonly(token_prog.address()),
                InstructionAccount::writable(leaf_page.address()),
                InstructionAccount::writable(memo_page.address()),
            ];
            let ix = InstructionView { program_id: audren_program, accounts: &metas, data: &data };
            invoke_signed(
                &ix,
                &[
                    depositor, masp_pool, root_hist, pool_config, asset_vault, vault_auth,
                    sys_prog, user_ata, vault_ata, mint, token_prog, leaf_page, memo_page,
                ],
                signers,
            )
        }
    }

    /// Zero-alloc CPI into Audren `0x06 RegisterStealthDir`.
    #[allow(clippy::too_many_arguments)]
    pub fn cpi_register_stealth_dir(
        audren_program: &Address,
        owner: &AccountView,
        stealth_dir: &AccountView,
        sys_prog: &AccountView,
        bump: u8,
        owner_pk: &[u8; 32],
        xwing_pk: &[u8; XWING_PK_LEN],
        signers: &[Signer],
    ) -> ProgramResult {
        let data = encode_register_stealth_dir(bump, owner_pk, xwing_pk);
        let metas = [
            InstructionAccount::writable_signer(owner.address()),
            InstructionAccount::writable(stealth_dir.address()),
            InstructionAccount::readonly(sys_prog.address()),
        ];
        let ix = InstructionView { program_id: audren_program, accounts: &metas, data: &data };
        invoke_signed(&ix, &[owner, stealth_dir, sys_prog], signers)
    }

    /// Zero-alloc CPI into Audren `0x16 PinCheckpoint` (permissionless time-spaced active-peaks pin).
    pub fn cpi_pin_checkpoint(
        audren_program: &Address,
        masp_pool: &AccountView,
        pool_config: &AccountView,
        ckpt_ring: &AccountView,
    ) -> ProgramResult {
        let data = encode_pin_checkpoint();
        let metas = [
            InstructionAccount::readonly(masp_pool.address()),
            InstructionAccount::readonly(pool_config.address()),
            InstructionAccount::writable(ckpt_ring.address()),
        ];
        let ix = InstructionView { program_id: audren_program, accounts: &metas, data: &data };
        invoke_signed(&ix, &[masp_pool, pool_config, ckpt_ring], &[])
    }
}

/// Returned when a CPI caller supplies only one half of an optional `(memo_page, sb55)` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncompleteMemoPairError;

/// Validate optional `(memo_page, sb55)` CPI pairing: both must be `Some` or both `None`.
#[inline]
pub fn validate_optional_memo_pair<A, B>(
    memo_page: Option<A>,
    sb55: Option<B>,
) -> Result<Option<(A, B)>, IncompleteMemoPairError> {
    match (memo_page, sb55) {
        (Some(p), Some(s)) => Ok(Some((p, s))),
        (None, None) => Ok(None),
        _ => Err(IncompleteMemoPairError),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_wire_conformance() {
        let reg_v = encode_register_asset_vault(0, 1, 254, 253, 252, 0, 1, 1, 0, 0, 0, 0, &[0u8; 32]);
        assert_eq!(reg_v.len(), 83);
        assert_eq!(reg_v[0], 0x02);
        assert_eq!(reg_v[8], 252);

        let lp = encode_init_page(IxTag::InitLeafPage, 0, 7, 255);
        assert_eq!(lp, [0x0B, 0, 0, 0, 0, 7, 0, 0, 0, 255]);
        assert_eq!(encode_pin_checkpoint(), [0x16]);

        let pk = [0x11u8; 32];
        let rho = [0x22u8; 32];
        let dep_bare = encode_deposit_bare(1_000_000_000, &pk, &rho);
        assert_eq!(dep_bare.len(), 74);
        assert_eq!(dep_bare[0], 0x03);
        assert_eq!(dep_bare[1], 0);
        assert_eq!(u64::from_le_bytes(dep_bare[2..10].try_into().unwrap()), 1_000_000_000);

        let vt = [0xAA, 0xBB, 0xCC];
        let sb = [0x33u8; SELF_BACKUP_LEN];
        let dep_sb = encode_deposit_with_sb55(500, &pk, &rho, &vt, &sb);
        assert_eq!(dep_sb.len(), 132);
        assert_eq!(dep_sb[1], DEP_FLAG_HAS_SB55);

        let dn = [0x66u8; 12];
        let mk = [0x77u8; 16];
        let dep_defi = encode_deposit_with_defi_dst(777, &pk, &rho, &dn, &vt, &mk);
        assert_eq!(dep_defi.len(), 105);
        assert_eq!(dep_defi[0], 0x03);
        assert_eq!(dep_defi[1], DEP_FLAG_HAS_DEFI_DST);
        assert_eq!(&dep_defi[74..86], &dn);
        assert_eq!(&dep_defi[86..89], &vt);
        assert_eq!(&dep_defi[89..105], &mk);

        let mut big_defi = [0u8; 1310];
        let mail = [0x44u8; STEALTH_XWING_MAIL_LEN];
        let n_defi =
            encode_deposit_defi_dst_into(42, &pk, &rho, &dn, &vt, &mk, Some(&mail), &mut big_defi)
                .unwrap();
        assert_eq!(n_defi, 74 + DEP_DEFI_DST_MEMO_LEN + STEALTH_XWING_MAIL_LEN);
        assert_eq!(big_defi[1], DEP_FLAG_HAS_DEFI_DST | DEP_FLAG_HAS_XWING);

        let mut big = [0u8; 1310];
        let n = encode_deposit_into(42, &pk, &rho, Some((&vt, &sb)), Some(&mail), &mut big).unwrap();
        assert_eq!(n, 74 + 3 + SELF_BACKUP_LEN + STEALTH_XWING_MAIL_LEN);
        assert_eq!(big[1], DEP_FLAG_HAS_SB55 | DEP_FLAG_HAS_XWING);

        let dir = encode_register_stealth_dir(251, &pk, &[0x55u8; XWING_PK_LEN]);
        assert_eq!(dir.len(), 35 + XWING_PK_LEN);
        assert_eq!(dir[0], 0x06);
        assert_eq!(dir[1], KEM_MODE_XWING);

        // Half-specified optional memo pairs MUST fail closed (matching cpi_deposit_sol / cpi_deposit_token)
        assert_eq!(validate_optional_memo_pair(Some(1u8), Some(2u8)), Ok(Some((1, 2))));
        assert_eq!(validate_optional_memo_pair::<u8, u8>(None, None), Ok(None));
        assert_eq!(validate_optional_memo_pair::<u8, u8>(Some(1), None), Err(IncompleteMemoPairError));
        assert_eq!(validate_optional_memo_pair::<u8, u8>(None, Some(2)), Err(IncompleteMemoPairError));
    }

    #[test]
    fn fips203_encapsulation_key_check_all_768_positions() {
        let mut pk_owner = [0u8; 32];
        pk_owner[0] = 1;
        // All 768 coefficients == 3328 (max valid) must pass
        let mut xw_max = [0u8; XWING_PK_LEN];
        for g in 0..384 {
            let a: u16 = 3328;
            let b: u16 = 3328;
            xw_max[g * 3] = (a & 0xff) as u8;
            xw_max[g * 3 + 1] = (((a >> 8) & 0x0f) | ((b & 0x0f) << 4)) as u8;
            xw_max[g * 3 + 2] = (b >> 4) as u8;
        }
        assert!(is_valid_mlkem768_pk(&xw_max[..MLKEM768_EK_LEN]));
        assert!(try_encode_register_stealth_dir(255, &pk_owner, &xw_max).is_ok());

        // Every single one of the 768 positions (including index 767) set to 3329 must fail
        for pos in 0..768 {
            let mut xw = xw_max;
            let g = pos / 2;
            let (a, b) = if pos % 2 == 0 { (3329u16, 3328u16) } else { (3328u16, 3329u16) };
            xw[g * 3] = (a & 0xff) as u8;
            xw[g * 3 + 1] = (((a >> 8) & 0x0f) | ((b & 0x0f) << 4)) as u8;
            xw[g * 3 + 2] = (b >> 4) as u8;
            assert!(!is_valid_mlkem768_pk(&xw[..MLKEM768_EK_LEN]), "pos {pos} == 3329 must fail");
            assert!(try_encode_register_stealth_dir(255, &pk_owner, &xw).is_err());
        }

        // All-zero xwing_pk and all-zero / non-canonical owner_pk must fail
        assert!(try_encode_register_stealth_dir(255, &[0u8; 32], &xw_max).is_err());
        assert!(try_encode_register_stealth_dir(255, &pk_owner, &[0u8; XWING_PK_LEN]).is_err());
        let mut bad_owner = pk_owner;
        bad_owner[0..4].copy_from_slice(&KB_P.to_le_bytes());
        assert!(try_encode_register_stealth_dir(255, &bad_owner, &xw_max).is_err());

        // Zero ML-KEM coefficients + nonzero rho/x25519 is valid under FIPS 203 + Audren nonzero policy
        let mut xw_tail = [0u8; XWING_PK_LEN];
        xw_tail[MLKEM768_EK_LEN] = 1;
        assert!(try_encode_register_stealth_dir(255, &pk_owner, &xw_tail).is_ok());
    }
}
