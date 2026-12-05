//! Zero-allocation `pinocchio` CPI wrappers, canonical PDA derivation helpers, and on-chain
//! `RootCheckpoint` verifier for calling Audren from Solana sBPFv3 programs.

use core::mem::MaybeUninit;

use audren_core::{
    instruction::{
        ARCHIVE_ROOT_WIRE_LEN, ASSET_MODE_PRIVATE, ASSET_MODE_PUBLIC, DEPOSIT_FLAG_DYNAMIC_MEMO,
        DEPOSIT_FLAG_FEE_FROM_AMOUNT, DEPOSIT_FLAG_NATIVE_SOL, DEPOSIT_FLAG_SEPARATE_RENT_PAYER,
        OPEN_PAGE_WIRE_LEN, WITHDRAW_FLAG_UNWRAP_WSOL,
    },
    layout::{RootCheckpoint, MEMO_ENTRY_WIRE_LEN},
    AudrenError, ASSOCIATED_TOKEN_PROGRAM_ID, ESCROW_SEED, GUARDIAN_SEED, LANE_RENT_SEED,
    LANE_SEED, MEMO_SEED, NF_PAGE_SEED, NULLIFIER_SEED, POOL_SEED, ROOTS_SEED,
    ROOT_CHECKPOINT_SEED, SUBROOT_SEED, SUBTREE_SEED, UNWRAP_SEED, VAULT_AUTH_SEED,
    VAULT_GUARD_SEED,
};
use pinocchio::{
    cpi::{invoke_signed, invoke_signed_unchecked, CpiAccount, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    AccountView, Address, ProgramResult,
};

use crate::wire::{
    encode_archive_root_data, encode_deposit_data, encode_open_page_data, encode_transact_data,
    DepositFlags, TransactWireParams, DEPOSIT_WIRE_LEN, TRANSACT_MAX_WIRE_LEN,
};

/// Maximum CPI accounts supported by stack-allocated `deposit` / `transact` CPI helpers.
pub const MAX_CPI_ACCOUNTS: usize = 36;

/// Canonical Audren Program ID as a `pinocchio::Address`.
pub const AUDREN_PROGRAM_ADDRESS: Address = Address::new_from_array(audren_core::AUDREN_PROGRAM_ID);

/// Associated Token Account Program ID as a `pinocchio::Address`.
pub const ATA_PROGRAM_ADDRESS: Address = Address::new_from_array(ASSOCIATED_TOKEN_PROGRAM_ID);

// =============================================================================
// Canonical 15 PDA derivation helpers + canonical ATA
// =============================================================================

#[inline]
pub fn pool_pda(program_id: &Address, pool_id: u32) -> (Address, u8) {
    Address::find_program_address(&[POOL_SEED, &pool_id.to_le_bytes()], program_id)
}

#[inline]
pub fn vault_auth_pda(program_id: &Address, pool_id: u32) -> (Address, u8) {
    Address::find_program_address(&[VAULT_AUTH_SEED, &pool_id.to_le_bytes()], program_id)
}

#[inline]
pub fn lane_pda(program_id: &Address, pool_id: u32, lane_id: u8) -> (Address, u8) {
    Address::find_program_address(&[LANE_SEED, &pool_id.to_le_bytes(), &[lane_id]], program_id)
}

#[inline]
pub fn lane_rent_pda(program_id: &Address, pool_id: u32, lane_id: u8) -> (Address, u8) {
    Address::find_program_address(
        &[LANE_RENT_SEED, &pool_id.to_le_bytes(), &[lane_id]],
        program_id,
    )
}

#[inline]
pub fn subtree_pda(program_id: &Address, pool_id: u32, lane_id: u8, page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[
            SUBTREE_SEED,
            &pool_id.to_le_bytes(),
            &[lane_id],
            &page_seq.to_le_bytes(),
        ],
        program_id,
    )
}

#[inline]
pub fn subroot_pda(
    program_id: &Address,
    pool_id: u32,
    lane_id: u8,
    root_page_seq: u64,
) -> (Address, u8) {
    Address::find_program_address(
        &[
            SUBROOT_SEED,
            &pool_id.to_le_bytes(),
            &[lane_id],
            &root_page_seq.to_le_bytes(),
        ],
        program_id,
    )
}

#[inline]
pub fn memo_pda(program_id: &Address, pool_id: u32, lane_id: u8, page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[
            MEMO_SEED,
            &pool_id.to_le_bytes(),
            &[lane_id],
            &page_seq.to_le_bytes(),
        ],
        program_id,
    )
}

#[inline]
pub fn nf_page_pda(program_id: &Address, pool_id: u32, lane_id: u8, page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[
            NF_PAGE_SEED,
            &pool_id.to_le_bytes(),
            &[lane_id],
            &page_seq.to_le_bytes(),
        ],
        program_id,
    )
}

#[inline]
pub fn nullifier_pda(program_id: &Address, pool_id: u32, nf: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[NULLIFIER_SEED, &pool_id.to_le_bytes(), nf], program_id)
}

#[inline]
pub fn roots_pda(program_id: &Address, pool_id: u32) -> (Address, u8) {
    Address::find_program_address(&[ROOTS_SEED, &pool_id.to_le_bytes()], program_id)
}

#[inline]
pub fn escrow_pda(program_id: &Address, pool_id: u32, shard: u8) -> (Address, u8) {
    Address::find_program_address(&[ESCROW_SEED, &pool_id.to_le_bytes(), &[shard]], program_id)
}

#[inline]
pub fn unwrap_pda(program_id: &Address, pool_id: u32, nf0: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[UNWRAP_SEED, &pool_id.to_le_bytes(), nf0], program_id)
}

#[inline]
pub fn guardian_pda(program_id: &Address, pool_id: u32) -> (Address, u8) {
    Address::find_program_address(&[GUARDIAN_SEED, &pool_id.to_le_bytes()], program_id)
}

#[inline]
pub fn vault_guard_pda(program_id: &Address, pool_id: u32, mint: &Address) -> (Address, u8) {
    Address::find_program_address(
        &[VAULT_GUARD_SEED, &pool_id.to_le_bytes(), mint.as_ref()],
        program_id,
    )
}

#[inline]
pub fn root_checkpoint_pda(
    program_id: &Address,
    pool_id: u32,
    super_root: &[u8; 32],
) -> (Address, u8) {
    Address::find_program_address(
        &[ROOT_CHECKPOINT_SEED, &pool_id.to_le_bytes(), super_root],
        program_id,
    )
}

#[inline]
pub fn canonical_ata(owner: &Address, token_program: &Address, mint: &Address) -> Address {
    Address::find_program_address(
        &[owner.as_ref(), token_program.as_ref(), mint.as_ref()],
        &ATA_PROGRAM_ADDRESS,
    )
    .0
}

// =============================================================================
// On-chain account verification helpers
// =============================================================================

/// Verify that `checkpoint_acc` is a genuine, Audren-owned `RootCheckpoint` (`AUD1CP01`) PDA for
/// `(pool_id, expected_super_root)` and return its decoded `RootCheckpoint`.
#[inline]
pub fn verify_root_checkpoint(
    audren_program_id: &Address,
    checkpoint_acc: &AccountView,
    pool_id: u32,
    expected_super_root: &[u8; 32],
) -> Result<RootCheckpoint, ProgramError> {
    if !checkpoint_acc.owned_by(audren_program_id) {
        return Err(ProgramError::Custom(AudrenError::InvalidAccount as u32));
    }
    let (exp_pda, exp_bump) = root_checkpoint_pda(audren_program_id, pool_id, expected_super_root);
    if checkpoint_acc.address() != &exp_pda {
        return Err(ProgramError::Custom(AudrenError::InvalidPda as u32));
    }
    let data = checkpoint_acc.try_borrow()?;
    let cp = RootCheckpoint::decode(&data)
        .ok_or(ProgramError::Custom(AudrenError::InvalidAccount as u32))?;
    if cp.bump != exp_bump || cp.pool_id != pool_id || &cp.super_root != expected_super_root {
        return Err(ProgramError::Custom(AudrenError::InvalidAccount as u32));
    }
    Ok(cp)
}

// =============================================================================
// Internal dynamic-length stack CPI invoker (`#[inline(never)]` keeps caller stack lean)
// =============================================================================

#[inline(never)]
fn invoke_dynamic<'a>(
    program_id: &Address,
    ix_data: &[u8],
    accounts: &[(&'a AccountView, bool, bool)],
    signers: &[Signer],
) -> ProgramResult {
    const _: () = assert!(
        core::mem::size_of::<[MaybeUninit<InstructionAccount<'static>>; MAX_CPI_ACCOUNTS]>()
            + core::mem::size_of::<[MaybeUninit<CpiAccount<'static>>; MAX_CPI_ACCOUNTS]>()
            <= 3_584,
        "invoke_dynamic stack buffers exceed sBPF 4 KiB stack frame budget"
    );
    let n = accounts.len();
    if n > MAX_CPI_ACCOUNTS {
        return Err(ProgramError::Custom(AudrenError::InvalidAccount as u32));
    }
    let mut metas: [MaybeUninit<InstructionAccount<'a>>; MAX_CPI_ACCOUNTS] =
        [const { MaybeUninit::uninit() }; MAX_CPI_ACCOUNTS];
    let mut cpi_buf: [MaybeUninit<CpiAccount<'a>>; MAX_CPI_ACCOUNTS] =
        [const { MaybeUninit::uninit() }; MAX_CPI_ACCOUNTS];

    let mut i = 0;
    while i < n {
        let (acc, is_writable, is_signer) = accounts[i];
        if is_writable {
            acc.check_borrow_mut()?;
        } else {
            acc.check_borrow()?;
        }
        metas[i].write(InstructionAccount::new(
            acc.address(),
            is_writable,
            is_signer,
        ));
        CpiAccount::init_from_account_view(acc, &mut cpi_buf[i]);
        i += 1;
    }

    unsafe {
        let meta_slice =
            core::slice::from_raw_parts(metas.as_ptr() as *const InstructionAccount<'a>, n);
        let cpi_slice = core::slice::from_raw_parts(cpi_buf.as_ptr() as *const CpiAccount<'a>, n);
        let ix = InstructionView {
            program_id,
            accounts: meta_slice,
            data: ix_data,
        };
        invoke_signed_unchecked(&ix, cpi_slice, signers);
    }
    Ok(())
}

// =============================================================================
// Tier-1 Frozen CPI Wrappers (`OpenPage`, `ArchiveRoot`, `Deposit`, `Transact`)
// =============================================================================

/// Accounts for `OpenPage` (`Tag 2`) CPI.
pub struct OpenPageAccounts<'a> {
    pub payer: &'a AccountView,
    pub pool: &'a AccountView,
    pub lane: &'a AccountView,
    pub lane_rent_vault: &'a AccountView,
    pub page: &'a AccountView,
    pub system_program: &'a AccountView,
}

/// Invoke `OpenPage` (`Tag 2`) via CPI.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn open_page(
    audren_program_id: &Address,
    accounts: &OpenPageAccounts<'_>,
    page_kind: u8,
    pool_id: u32,
    lane_id: u8,
    page_seq: u64,
    max_payer_deficit: u64,
    signers: &[Signer],
) -> ProgramResult {
    let data: [u8; OPEN_PAGE_WIRE_LEN] =
        encode_open_page_data(page_kind, pool_id, lane_id, page_seq, max_payer_deficit);
    let payer_meta = if max_payer_deficit == 0 && !accounts.payer.is_writable() {
        InstructionAccount::readonly_signer(accounts.payer.address())
    } else {
        InstructionAccount::writable_signer(accounts.payer.address())
    };
    let metas = [
        payer_meta,
        InstructionAccount::readonly(accounts.pool.address()),
        InstructionAccount::readonly(accounts.lane.address()),
        InstructionAccount::writable(accounts.lane_rent_vault.address()),
        InstructionAccount::writable(accounts.page.address()),
        InstructionAccount::readonly(accounts.system_program.address()),
    ];
    let ix = InstructionView {
        program_id: audren_program_id,
        accounts: &metas,
        data: &data,
    };
    invoke_signed(
        &ix,
        &[
            accounts.payer,
            accounts.pool,
            accounts.lane,
            accounts.lane_rent_vault,
            accounts.page,
            accounts.system_program,
        ],
        signers,
    )
}

/// Accounts for `ArchiveRoot` (`Tag 10`) CPI (`roots` is read-only).
pub struct ArchiveRootAccounts<'a> {
    pub payer: &'a AccountView,
    pub roots: &'a AccountView,
    pub checkpoint: &'a AccountView,
    pub system_program: &'a AccountView,
}

/// Invoke `ArchiveRoot` (`Tag 10`) via CPI (permissionless, pause-exempt, read-only `GlobalRootHistory`).
#[inline(never)]
pub fn archive_root(
    audren_program_id: &Address,
    accounts: &ArchiveRootAccounts<'_>,
    pool_id: u32,
    ring_kind: u8,
    ring_idx: u8,
    expected_super_root: &[u8; 32],
    signers: &[Signer],
) -> ProgramResult {
    let data: [u8; ARCHIVE_ROOT_WIRE_LEN] =
        encode_archive_root_data(pool_id, ring_kind, ring_idx, expected_super_root);
    let metas = [
        InstructionAccount::writable_signer(accounts.payer.address()),
        InstructionAccount::readonly(accounts.roots.address()),
        InstructionAccount::writable(accounts.checkpoint.address()),
        InstructionAccount::readonly(accounts.system_program.address()),
    ];
    let ix = InstructionView {
        program_id: audren_program_id,
        accounts: &metas,
        data: &data,
    };
    invoke_signed(
        &ix,
        &[
            accounts.payer,
            accounts.roots,
            accounts.checkpoint,
            accounts.system_program,
        ],
        signers,
    )
}

/// Accounts for `Deposit` (`Tag 3`) CPI.
pub struct DepositAccounts<'a> {
    pub depositor: &'a AccountView,
    pub pool: &'a AccountView,
    pub roots: &'a AccountView,
    pub vault_auth: &'a AccountView,
    pub mint: &'a AccountView,
    pub source_account: &'a AccountView,
    pub vault_ata: &'a AccountView,
    pub token_program: &'a AccountView,
    pub lane: &'a AccountView,
    pub lane_rent_vault: &'a AccountView,
    pub subtree: &'a AccountView,
    pub subroot: &'a AccountView,
    pub memo: &'a AccountView,
    pub system_program: &'a AccountView,
    pub next_subtree: Option<&'a AccountView>,
    pub next_memo: Option<&'a AccountView>,
    /// Optional separate writable System-owned signer paying `LaneRentVault` fee
    /// (enables 0-lamport read-only PDA `depositor` on SPL / Token-2022 deposits).
    pub rent_payer: Option<&'a AccountView>,
    /// Optional trailing Token-2022 `TransferHook` accounts (passed non-signer).
    pub hook_accounts: &'a [AccountView],
}

/// Parameters for `Deposit` (`Tag 3`) CPI.
pub struct DepositParams<'a> {
    pub pool_id: u32,
    pub lane_id: u8,
    pub amount: u64,
    pub stealth_owner: &'a [u8; 32],
    pub blinding: &'a [u8; 32],
    /// Either a pre-encrypted `106 B` SoA memo (`dynamic_memo == false`) or
    /// `dyn_memo_head[34] || dyn_mask_72[72]` (`dynamic_memo == true`).
    pub memo_or_dynamic_input_106: &'a [u8; MEMO_ENTRY_WIRE_LEN],
    pub native_sol: bool,
    pub fee_from_amount: bool,
    pub dynamic_memo: bool,
}

/// Invoke `Deposit` (`Tag 3`) via CPI (supports 0-lamport read-only PDA `depositor` when
/// `!native_sol && accounts.rent_payer.is_some()` and on-chain `AUD1DYN1` dynamic memo stamping).
#[inline(never)]
pub fn deposit<'a>(
    audren_program_id: &Address,
    accounts: &DepositAccounts<'a>,
    params: &DepositParams<'_>,
    signers: &[Signer],
) -> ProgramResult {
    if params.native_sol && accounts.source_account.address() != accounts.depositor.address() {
        return Err(ProgramError::Custom(AudrenError::InvalidAccount as u32));
    }
    let flags_spec = DepositFlags {
        has_next_subtree: accounts.next_subtree.is_some(),
        has_next_memo: accounts.next_memo.is_some(),
        fee_from_amount: params.fee_from_amount,
        native_sol: params.native_sol,
        separate_rent_payer: accounts.rent_payer.is_some(),
        dynamic_memo: params.dynamic_memo,
    };
    let flags = flags_spec
        .encode()
        .ok_or(ProgramError::Custom(AudrenError::InvalidInstruction as u32))?;
    // Sanity check flag bits align with expected constants
    debug_assert_eq!(
        (flags & DEPOSIT_FLAG_SEPARATE_RENT_PAYER) != 0,
        accounts.rent_payer.is_some()
    );
    debug_assert_eq!((flags & DEPOSIT_FLAG_DYNAMIC_MEMO) != 0, params.dynamic_memo);
    debug_assert_eq!((flags & DEPOSIT_FLAG_NATIVE_SOL) != 0, params.native_sol);
    debug_assert_eq!(
        (flags & DEPOSIT_FLAG_FEE_FROM_AMOUNT) != 0,
        params.fee_from_amount
    );

    let data: [u8; DEPOSIT_WIRE_LEN] = encode_deposit_data(
        params.pool_id,
        params.lane_id,
        flags,
        params.amount,
        params.stealth_owner,
        params.blinding,
        params.memo_or_dynamic_input_106,
    );

    let depositor_writable = params.native_sol || accounts.rent_payer.is_none();
    let mut list: [(&'a AccountView, bool, bool); MAX_CPI_ACCOUNTS] =
        [(accounts.system_program, false, false); MAX_CPI_ACCOUNTS];
    list[0] = (accounts.depositor, depositor_writable, true);
    list[1] = (accounts.pool, false, false);
    list[2] = (accounts.roots, true, false);
    list[3] = (accounts.vault_auth, false, false);
    list[4] = (accounts.mint, false, false);
    list[5] = (accounts.source_account, true, params.native_sol);
    list[6] = (accounts.vault_ata, true, false);
    list[7] = (accounts.token_program, false, false);
    list[8] = (accounts.lane, true, false);
    list[9] = (accounts.lane_rent_vault, true, false);
    list[10] = (accounts.subtree, true, false);
    list[11] = (accounts.subroot, true, false);
    list[12] = (accounts.memo, true, false);
    list[13] = (accounts.system_program, false, false);

    let mut n = 14usize;
    if let Some(ns) = accounts.next_subtree {
        list[n] = (ns, true, false);
        n += 1;
    }
    if let Some(nm) = accounts.next_memo {
        list[n] = (nm, true, false);
        n += 1;
    }
    if let Some(rp) = accounts.rent_payer {
        list[n] = (rp, true, true);
        n += 1;
    }
    let mut h = 0usize;
    while h < accounts.hook_accounts.len() {
        if n >= MAX_CPI_ACCOUNTS {
            return Err(ProgramError::Custom(AudrenError::InvalidAccount as u32));
        }
        let ha = &accounts.hook_accounts[h];
        list[n] = (ha, ha.is_writable(), false);
        n += 1;
        h += 1;
    }
    invoke_dynamic(audren_program_id, &data, &list[..n], signers)
}

/// Public outflow accounts for `Transact` (`Tag 5`, `ASSET_MODE_PUBLIC`) CPI.
pub struct TransactPublicOutflowAccounts<'a> {
    pub vault_auth: &'a AccountView,
    pub mint: &'a AccountView,
    pub vault_ata: &'a AccountView,
    pub token_program: &'a AccountView,
    pub recipient: &'a AccountView,
    pub relayer_fee_account: &'a AccountView,
    pub vault_guard: &'a AccountView,
    pub unwrap_pda: Option<&'a AccountView>,
}

/// Accounts for `Transact` (`Tag 5`) CPI.
pub struct TransactAccounts<'a> {
    pub payer: &'a AccountView,
    pub pool: &'a AccountView,
    pub roots: &'a AccountView,
    pub nf0: &'a AccountView,
    pub nf1_or_system: &'a AccountView,
    pub lane: &'a AccountView,
    pub lane_rent_vault: &'a AccountView,
    pub subtree: &'a AccountView,
    pub subroot: &'a AccountView,
    pub memo: &'a AccountView,
    pub nf_page: &'a AccountView,
    pub system_program: &'a AccountView,
    pub public_outflow: Option<TransactPublicOutflowAccounts<'a>>,
    pub next_subtree: Option<&'a AccountView>,
    pub next_memo: Option<&'a AccountView>,
    pub next_nf: Option<&'a AccountView>,
    pub hook_accounts: &'a [AccountView],
}

/// Invoke `Transact` (`Tag 5`) via CPI (supports public withdraw, full exit, atomic WSOL unwrap,
/// economy 1-in mode, private transfer, rollovers, and Token-2022 `TransferHook` accounts).
#[inline(never)]
pub fn transact<'a>(
    audren_program_id: &Address,
    accounts: &TransactAccounts<'a>,
    params: &TransactWireParams<'_>,
    signers: &[Signer],
) -> ProgramResult {
    let mut data_buf = [0u8; TRANSACT_MAX_WIRE_LEN];
    let data_len = encode_transact_data(params, &mut data_buf)
        .ok_or(ProgramError::Custom(AudrenError::InvalidInstruction as u32))?;

    let has_nf1 = *params.nf1 != [0u8; 32];
    let unwrap_wsol = (params.rollover_flags & WITHDRAW_FLAG_UNWRAP_WSOL) != 0;
    if accounts.next_subtree.is_some() != ((params.rollover_flags & 1) != 0)
        || accounts.next_memo.is_some() != ((params.rollover_flags & 2) != 0)
        || accounts.next_nf.is_some() != ((params.rollover_flags & 4) != 0)
    {
        return Err(ProgramError::Custom(AudrenError::InvalidInstruction as u32));
    }

    let has_outputs = params.output_mask != 0;
    let mut list: [(&'a AccountView, bool, bool); MAX_CPI_ACCOUNTS] =
        [(accounts.system_program, false, false); MAX_CPI_ACCOUNTS];
    list[0] = (accounts.payer, true, true);
    list[1] = (accounts.pool, false, false);
    list[2] = (accounts.roots, has_outputs, false);
    list[3] = (accounts.nf0, true, false);
    list[4] = (accounts.nf1_or_system, has_nf1, false);
    list[5] = (accounts.lane, true, false);
    list[6] = (accounts.lane_rent_vault, true, false);
    list[7] = (accounts.subtree, has_outputs, false);
    list[8] = (accounts.subroot, has_outputs, false);
    list[9] = (accounts.memo, has_outputs, false);
    list[10] = (accounts.nf_page, true, false);
    list[11] = (accounts.system_program, false, false);

    let mut n = 12usize;
    if params.asset_mode == ASSET_MODE_PUBLIC {
        let Some(po) = &accounts.public_outflow else {
            return Err(ProgramError::Custom(AudrenError::InvalidInstruction as u32));
        };
        list[n] = (po.vault_auth, false, false);
        list[n + 1] = (po.mint, false, false);
        list[n + 2] = (po.vault_ata, true, false);
        list[n + 3] = (po.token_program, false, false);
        list[n + 4] = (po.recipient, true, false);
        list[n + 5] = (po.relayer_fee_account, params.relayer_fee_amount > 0, false);
        list[n + 6] = (po.vault_guard, true, false);
        n += 7;
        if unwrap_wsol {
            let Some(u) = po.unwrap_pda else {
                return Err(ProgramError::Custom(AudrenError::InvalidInstruction as u32));
            };
            list[n] = (u, true, false);
            n += 1;
        } else if po.unwrap_pda.is_some() {
            return Err(ProgramError::Custom(AudrenError::InvalidInstruction as u32));
        }
    } else if params.asset_mode == ASSET_MODE_PRIVATE {
        if accounts.public_outflow.is_some() || unwrap_wsol {
            return Err(ProgramError::Custom(AudrenError::InvalidInstruction as u32));
        }
    } else {
        return Err(ProgramError::Custom(AudrenError::InvalidInstruction as u32));
    }

    if let Some(ns) = accounts.next_subtree {
        list[n] = (ns, true, false);
        n += 1;
    }
    if let Some(nm) = accounts.next_memo {
        list[n] = (nm, true, false);
        n += 1;
    }
    if let Some(nn) = accounts.next_nf {
        list[n] = (nn, true, false);
        n += 1;
    }
    let mut h = 0usize;
    while h < accounts.hook_accounts.len() {
        if n >= MAX_CPI_ACCOUNTS {
            return Err(ProgramError::Custom(AudrenError::InvalidAccount as u32));
        }
        let ha = &accounts.hook_accounts[h];
        list[n] = (ha, ha.is_writable(), false);
        n += 1;
        h += 1;
    }
    invoke_dynamic(audren_program_id, &data_buf[..data_len], &list[..n], signers)
}
