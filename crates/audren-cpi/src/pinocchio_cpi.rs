//! Zero-allocation `pinocchio` CPI wrappers, all 18 canonical `audren_pq1_*` PDA derivation helpers,
//! and on-chain `RootCheckpoint` verifier for calling Audren v2 (`H = 26` unified global pool)
//! from Solana sBPFv3 programs.

use core::mem::MaybeUninit;

use audren_core::{
    instruction::{
        ARCHIVE_ROOT_WIRE_LEN, ASSET_MODE_PRIVATE, ASSET_MODE_PUBLIC, OPEN_PAGE_WIRE_LEN,
        REGISTER_KEM_KEY_WIRE_LEN, TRANSACT_FLAG_NEXT_BUNDLE, TRANSACT_FLAG_NEXT_KEM,
        TRANSACT_FLAG_NEXT_MEMO, TRANSACT_FLAG_NEXT_NF, TRANSACT_FLAG_NEXT_SIBLING,
        WITHDRAW_FLAG_UNWRAP_WSOL,
    },
    layout::{RootCheckpoint, MEMO_ENTRY_WIRE_LEN},
    AudrenError, ASSOCIATED_TOKEN_PROGRAM_ID, BUNDLE_SEED, ESCROW_SEED, GUARDIAN_SEED,
    KEM_KEY_SEED, KEM_SEED, MEMO_SEED, NF_PAGE_SEED, NULLIFIER_SEED, POOL_SEED, RENT_VAULT_SEED,
    ROOTS_SEED, ROOT_CHECKPOINT_SEED, SIBLING_SEED, SUBROOT_SEED, TREE_SEED, UNWRAP_SEED,
    VAULT_AUTH_SEED, VAULT_GUARD_SEED, XWING_CT_LEN, XWING_PK_LEN,
};
use pinocchio::{
    cpi::{invoke_signed, invoke_signed_unchecked, CpiAccount, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    AccountView, Address, ProgramResult,
};

use crate::wire::{
    encode_archive_root_data, encode_deposit_data, encode_open_page_data,
    encode_register_kem_key_data, encode_transact_data, DepositFlags, TransactWireParams,
    DEPOSIT_MAX_WIRE_LEN, TRANSACT_MAX_WIRE_LEN,
};

/// Maximum CPI accounts supported by stack-allocated `deposit` / `transact` CPI helpers.
pub const MAX_CPI_ACCOUNTS: usize = 36;

/// Canonical Audren Program ID as a `pinocchio::Address`.
pub const AUDREN_PROGRAM_ADDRESS: Address = Address::new_from_array(audren_core::AUDREN_PROGRAM_ID);

/// Associated Token Account Program ID as a `pinocchio::Address`.
pub const ATA_PROGRAM_ADDRESS: Address = Address::new_from_array(ASSOCIATED_TOKEN_PROGRAM_ID);

// =============================================================================
// Canonical 18 `audren_pq1_*` PDA derivation helpers + canonical ATA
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
pub fn tree_pda(program_id: &Address, pool_id: u32) -> (Address, u8) {
    Address::find_program_address(&[TREE_SEED, &pool_id.to_le_bytes()], program_id)
}

#[inline]
pub fn rent_vault_pda(program_id: &Address, pool_id: u32) -> (Address, u8) {
    Address::find_program_address(&[RENT_VAULT_SEED, &pool_id.to_le_bytes()], program_id)
}

#[inline]
pub fn bundle_pda(program_id: &Address, pool_id: u32, page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[BUNDLE_SEED, &pool_id.to_le_bytes(), &page_seq.to_le_bytes()],
        program_id,
    )
}

#[inline]
pub fn sibling_pda(program_id: &Address, pool_id: u32, page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[SIBLING_SEED, &pool_id.to_le_bytes(), &page_seq.to_le_bytes()],
        program_id,
    )
}

#[inline]
pub fn subroot_pda(program_id: &Address, pool_id: u32, root_page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[
            SUBROOT_SEED,
            &pool_id.to_le_bytes(),
            &root_page_seq.to_le_bytes(),
        ],
        program_id,
    )
}

#[inline]
pub fn memo_pda(program_id: &Address, pool_id: u32, page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[MEMO_SEED, &pool_id.to_le_bytes(), &page_seq.to_le_bytes()],
        program_id,
    )
}

#[inline]
pub fn kem_pda(program_id: &Address, pool_id: u32, page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[KEM_SEED, &pool_id.to_le_bytes(), &page_seq.to_le_bytes()],
        program_id,
    )
}

#[inline]
pub fn kem_key_registry_pda(program_id: &Address, xwing_pk_sha256: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[KEM_KEY_SEED, xwing_pk_sha256], program_id)
}

#[inline]
pub fn nf_page_pda(program_id: &Address, pool_id: u32, page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[NF_PAGE_SEED, &pool_id.to_le_bytes(), &page_seq.to_le_bytes()],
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
    checkpoint_seed_hash: &[u8; 32],
) -> (Address, u8) {
    Address::find_program_address(
        &[
            ROOT_CHECKPOINT_SEED,
            &pool_id.to_le_bytes(),
            checkpoint_seed_hash,
        ],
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

/// Verify that `checkpoint_acc` is a genuine Audren v2 `RootCheckpoint` (`AUDQCP01`) PDA
/// matching the caller's explicit `expected_vk_id` (prevents accidentally accepting retired-VK
/// checkpoints after an in-place `RotateVk`).
#[inline]
pub fn verify_root_checkpoint(
    audren_program_id: &Address,
    checkpoint_acc: &AccountView,
    pool_id: u32,
    checkpoint_seed_hash: &[u8; 32],
    expected_a_global: &[u8; 48],
    expected_sha256_root: &[u8; 32],
    expected_vk_id: u8,
) -> Result<RootCheckpoint, ProgramError> {
    verify_root_checkpoint_with_vk(
        audren_program_id,
        checkpoint_acc,
        pool_id,
        checkpoint_seed_hash,
        expected_a_global,
        expected_sha256_root,
        Some(expected_vk_id),
    )
}

/// Verify a genuine Audren v2 `RootCheckpoint` (`AUDQCP01`) PDA regardless of its `vk_id`
/// (use ONLY for archival/migration inspection where retired-VK checkpoints are intentionally accepted).
#[inline]
pub fn verify_root_checkpoint_any_vk(
    audren_program_id: &Address,
    checkpoint_acc: &AccountView,
    pool_id: u32,
    checkpoint_seed_hash: &[u8; 32],
    expected_a_global: &[u8; 48],
    expected_sha256_root: &[u8; 32],
) -> Result<RootCheckpoint, ProgramError> {
    verify_root_checkpoint_with_vk(
        audren_program_id,
        checkpoint_acc,
        pool_id,
        checkpoint_seed_hash,
        expected_a_global,
        expected_sha256_root,
        None,
    )
}

/// Verify that `checkpoint_acc` is a genuine Audren v2 `RootCheckpoint` (`AUDQCP01`) PDA,
/// optionally enforcing `cp.vk_id == expected_vk_id` (recommended after VK rotations).
#[inline]
pub fn verify_root_checkpoint_with_vk(
    audren_program_id: &Address,
    checkpoint_acc: &AccountView,
    pool_id: u32,
    checkpoint_seed_hash: &[u8; 32],
    expected_a_global: &[u8; 48],
    expected_sha256_root: &[u8; 32],
    expected_vk_id: Option<u8>,
) -> Result<RootCheckpoint, ProgramError> {
    if audren_program_id != &AUDREN_PROGRAM_ADDRESS {
        return Err(ProgramError::IncorrectProgramId);
    }
    if !checkpoint_acc.owned_by(audren_program_id) {
        return Err(ProgramError::Custom(AudrenError::InvalidAccount as u32));
    }
    let (exp_pda, exp_bump) = root_checkpoint_pda(audren_program_id, pool_id, checkpoint_seed_hash);
    if checkpoint_acc.address() != &exp_pda {
        return Err(ProgramError::Custom(AudrenError::InvalidPda as u32));
    }
    let data = checkpoint_acc.try_borrow()?;
    let cp = RootCheckpoint::decode(&data)
        .ok_or(ProgramError::Custom(AudrenError::InvalidAccount as u32))?;
    if cp.bump != exp_bump
        || cp.pool_id != pool_id
        || &cp.a_global != expected_a_global
        || &cp.sha256_root != expected_sha256_root
        || expected_vk_id.is_some_and(|vk| cp.vk_id != vk)
    {
        return Err(ProgramError::Custom(AudrenError::InvalidAccount as u32));
    }
    Ok(cp)
}

// =============================================================================
// Internal dynamic-length stack CPI invoker
// =============================================================================

#[inline(never)]
fn invoke_dynamic<'a>(
    program_id: &Address,
    ix_data: &[u8],
    accounts: &[(&'a AccountView, bool, bool)],
    signers: &[Signer],
) -> ProgramResult {
    if program_id != &AUDREN_PROGRAM_ADDRESS {
        return Err(ProgramError::IncorrectProgramId);
    }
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
// Tier-1 CPI Wrappers (`OpenPage`, `RegisterKemKey`, `ArchiveRoot`, `Deposit`, `Transact`)
// =============================================================================

pub struct OpenPageAccounts<'a> {
    pub payer: &'a AccountView,
    pub pool: &'a AccountView,
    pub tree: &'a AccountView,
    pub rent_vault: &'a AccountView,
    pub page: &'a AccountView,
    pub system_program: &'a AccountView,
}

#[inline(never)]
pub fn open_page(
    audren_program_id: &Address,
    accounts: &OpenPageAccounts<'_>,
    page_kind: u8,
    pool_id: u32,
    page_seq: u64,
    max_payer_deficit: u64,
    signers: &[Signer],
) -> ProgramResult {
    let data: [u8; OPEN_PAGE_WIRE_LEN] =
        encode_open_page_data(page_kind, pool_id, page_seq, max_payer_deficit);
    let payer_meta = if max_payer_deficit == 0 && !accounts.payer.is_writable() {
        InstructionAccount::readonly_signer(accounts.payer.address())
    } else {
        InstructionAccount::writable_signer(accounts.payer.address())
    };
    let metas = [
        payer_meta,
        InstructionAccount::readonly(accounts.pool.address()),
        InstructionAccount::readonly(accounts.tree.address()),
        InstructionAccount::writable(accounts.rent_vault.address()),
        InstructionAccount::writable(accounts.page.address()),
        InstructionAccount::readonly(accounts.system_program.address()),
    ];
    let ix = InstructionView {
        program_id: audren_program_id,
        accounts: &metas,
        data: &data,
    };
    if audren_program_id != &AUDREN_PROGRAM_ADDRESS {
        return Err(ProgramError::IncorrectProgramId);
    }
    invoke_signed(
        &ix,
        &[
            accounts.payer,
            accounts.pool,
            accounts.tree,
            accounts.rent_vault,
            accounts.page,
            accounts.system_program,
        ],
        signers,
    )
}

pub struct RegisterKemKeyAccounts<'a> {
    pub payer: &'a AccountView,
    pub kem_key_registry: &'a AccountView,
    pub system_program: &'a AccountView,
}

#[inline(never)]
pub fn register_kem_key(
    audren_program_id: &Address,
    accounts: &RegisterKemKeyAccounts<'_>,
    xwing_pk: &[u8; XWING_PK_LEN],
    signers: &[Signer],
) -> ProgramResult {
    let mut data = [0u8; REGISTER_KEM_KEY_WIRE_LEN];
    encode_register_kem_key_data(xwing_pk, &mut data)
        .ok_or(ProgramError::Custom(AudrenError::InvalidInstruction as u32))?;
    let metas = [
        InstructionAccount::writable_signer(accounts.payer.address()),
        InstructionAccount::writable(accounts.kem_key_registry.address()),
        InstructionAccount::readonly(accounts.system_program.address()),
    ];
    let ix = InstructionView {
        program_id: audren_program_id,
        accounts: &metas,
        data: &data,
    };
    if audren_program_id != &AUDREN_PROGRAM_ADDRESS {
        return Err(ProgramError::IncorrectProgramId);
    }
    invoke_signed(
        &ix,
        &[accounts.payer, accounts.kem_key_registry, accounts.system_program],
        signers,
    )
}

pub struct ArchiveRootAccounts<'a> {
    pub payer: &'a AccountView,
    pub roots: &'a AccountView,
    pub checkpoint: &'a AccountView,
    pub system_program: &'a AccountView,
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn archive_root(
    audren_program_id: &Address,
    accounts: &ArchiveRootAccounts<'_>,
    pool_id: u32,
    ring_kind: u8,
    ring_idx: u8,
    expected_a_global: &[u8; 48],
    expected_sha256_root: &[u8; 32],
    signers: &[Signer],
) -> ProgramResult {
    let data: [u8; ARCHIVE_ROOT_WIRE_LEN] = encode_archive_root_data(
        pool_id,
        ring_kind,
        ring_idx,
        expected_a_global,
        expected_sha256_root,
    );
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
    if audren_program_id != &AUDREN_PROGRAM_ADDRESS {
        return Err(ProgramError::IncorrectProgramId);
    }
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

pub struct DepositAccounts<'a> {
    pub depositor: &'a AccountView,
    pub pool: &'a AccountView,
    pub roots: &'a AccountView,
    pub vault_auth: &'a AccountView,
    pub mint: &'a AccountView,
    pub source_account: &'a AccountView,
    pub vault_ata: &'a AccountView,
    pub token_program: &'a AccountView,
    pub tree: &'a AccountView,
    pub rent_vault: &'a AccountView,
    pub bundle: &'a AccountView,
    pub subroot: &'a AccountView,
    pub memo: &'a AccountView,
    pub system_program: &'a AccountView,
    pub kem_page: Option<&'a AccountView>,
    pub next_bundle: Option<&'a AccountView>,
    pub next_memo: Option<&'a AccountView>,
    pub next_kem: Option<&'a AccountView>,
    pub rent_payer: Option<&'a AccountView>,
    pub hook_accounts: &'a [AccountView],
}

pub struct DepositParams<'a> {
    pub pool_id: u32,
    pub amount: u64,
    pub user_pre: &'a [u8; 32],
    pub memo_or_dynamic_input_106: &'a [u8; MEMO_ENTRY_WIRE_LEN],
    pub kem_ct: Option<&'a [u8; XWING_CT_LEN]>,
    pub native_sol: bool,
    pub fee_from_amount: bool,
    pub dynamic_memo: bool,
}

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
    if params.kem_ct.is_some() != accounts.kem_page.is_some() {
        return Err(ProgramError::Custom(AudrenError::InvalidInstruction as u32));
    }
    let flags = DepositFlags {
        next_bundle: accounts.next_bundle.is_some(),
        next_memo: accounts.next_memo.is_some(),
        fee_from_amount: params.fee_from_amount,
        native_sol: params.native_sol,
        separate_rent_payer: accounts.rent_payer.is_some(),
        dynamic_memo: params.dynamic_memo,
        kem_capsule: params.kem_ct.is_some(),
        next_kem: accounts.next_kem.is_some(),
    }
    .encode()
    .ok_or(ProgramError::Custom(AudrenError::InvalidInstruction as u32))?;

    let mut data_buf = [0u8; DEPOSIT_MAX_WIRE_LEN];
    let data_len = encode_deposit_data(
        params.pool_id,
        flags,
        params.amount,
        params.user_pre,
        params.memo_or_dynamic_input_106,
        params.kem_ct,
        &mut data_buf,
    )
    .ok_or(ProgramError::Custom(AudrenError::InvalidInstruction as u32))?;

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
    list[8] = (accounts.tree, true, false);
    list[9] = (accounts.rent_vault, true, false);
    list[10] = (accounts.bundle, true, false);
    list[11] = (accounts.subroot, true, false);
    list[12] = (accounts.memo, true, false);
    list[13] = (accounts.system_program, false, false);

    let mut n = 14usize;
    if let Some(kp) = accounts.kem_page {
        list[n] = (kp, true, false);
        n += 1;
    }
    if let Some(nb) = accounts.next_bundle {
        list[n] = (nb, true, false);
        n += 1;
    }
    if let Some(nm) = accounts.next_memo {
        list[n] = (nm, true, false);
        n += 1;
    }
    if let Some(nk) = accounts.next_kem {
        list[n] = (nk, true, false);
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
    invoke_dynamic(audren_program_id, &data_buf[..data_len], &list[..n], signers)
}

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

pub struct TransactAccounts<'a> {
    pub payer: &'a AccountView,
    pub pool: &'a AccountView,
    pub roots: &'a AccountView,
    pub nf0: &'a AccountView,
    pub nf1_or_system: &'a AccountView,
    pub tree: &'a AccountView,
    pub rent_vault: &'a AccountView,
    pub bundle: &'a AccountView,
    pub sibling: &'a AccountView,
    pub subroot: &'a AccountView,
    pub memo: &'a AccountView,
    pub nf_page: &'a AccountView,
    pub system_program: &'a AccountView,
    pub public_outflow: Option<TransactPublicOutflowAccounts<'a>>,
    pub kem_page: Option<&'a AccountView>,
    pub next_bundle: Option<&'a AccountView>,
    pub next_sibling: Option<&'a AccountView>,
    pub next_memo: Option<&'a AccountView>,
    pub next_kem: Option<&'a AccountView>,
    pub next_nf: Option<&'a AccountView>,
    pub hook_accounts: &'a [AccountView],
}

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
    if accounts.kem_page.is_some() != (params.kem_mask != 0)
        || accounts.next_bundle.is_some()
            != ((params.rollover_flags & TRANSACT_FLAG_NEXT_BUNDLE) != 0)
        || accounts.next_sibling.is_some()
            != ((params.rollover_flags & TRANSACT_FLAG_NEXT_SIBLING) != 0)
        || accounts.next_memo.is_some() != ((params.rollover_flags & TRANSACT_FLAG_NEXT_MEMO) != 0)
        || accounts.next_kem.is_some() != ((params.rollover_flags & TRANSACT_FLAG_NEXT_KEM) != 0)
        || accounts.next_nf.is_some() != ((params.rollover_flags & TRANSACT_FLAG_NEXT_NF) != 0)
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
    list[5] = (accounts.tree, true, false);
    list[6] = (accounts.rent_vault, true, false);
    list[7] = (accounts.bundle, has_outputs, false);
    list[8] = (accounts.sibling, has_outputs, false);
    list[9] = (accounts.subroot, has_outputs, false);
    list[10] = (accounts.memo, has_outputs, false);
    list[11] = (accounts.nf_page, true, false);
    list[12] = (accounts.system_program, false, false);

    let mut n = 13usize;
    if params.asset_mode == ASSET_MODE_PUBLIC {
        let Some(po) = &accounts.public_outflow else {
            return Err(ProgramError::Custom(AudrenError::InvalidInstruction as u32));
        };
        if params.relayer_fee_amount > 0 && po.relayer_fee_account.address().as_ref() == [0u8; 32] {
            return Err(ProgramError::Custom(AudrenError::InvalidAccount as u32));
        }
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

    if let Some(kp) = accounts.kem_page {
        list[n] = (kp, true, false);
        n += 1;
    }
    if let Some(nb) = accounts.next_bundle {
        list[n] = (nb, true, false);
        n += 1;
    }
    if let Some(ns) = accounts.next_sibling {
        list[n] = (ns, true, false);
        n += 1;
    }
    if let Some(nm) = accounts.next_memo {
        list[n] = (nm, true, false);
        n += 1;
    }
    if let Some(nk) = accounts.next_kem {
        list[n] = (nk, true, false);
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
