//! Audren Clean-Slate Post-Quantum, Zero-Indexer `gMA`-Native Solana sBPFv3 Program.
//!
//! - Zero elliptic curves, zero lattices, zero trusted setup, zero required off-chain indexer!
//! - Unified `0x01..=0x16` instruction set (fail-closed on unrecognized tags, zero test opcodes).
//! - `TREE_DEPTH = 31` (`536.8M` bundles = `14.7 yrs` @ `100k/day`) + `IMT_DEPTH = 30` (`1.07B` nullifiers).
//! - Every Vault state mutation writes to auto-rolling `CompactLedgerPage` (+ `KemPage` on first stranger only).
//! - Everyday `1`-TX `\$0.001` Spending Card (`RFC 8554 LMS_SHA256_M32_H10` + `LMOTS_SHA256_N32_W4`).

#![cfg_attr(any(target_os = "solana", target_arch = "bpf"), no_std)]
#![allow(clippy::needless_range_loop)]

mod buffers;
mod card;
mod governance;
mod state;
mod token;
mod vault;

use core::mem::MaybeUninit;

use audren_core::{AudrenError, IxTag, DOM_ASSET_ID};
use audren_stark_core::field::Kb;
use audren_stark_core::gkr_joinsplit::GkrVerifyScratch;
use audren_stark_core::merkle::Hash256;
use audren_stark_core::poseidon2::DigestKb;
use audren_stark_core::smallwood_pcs::{
    SwParams, SW_PARAMS_128_DB, SW_PARAMS_128_N16_DB, SW_PARAMS_160_DB,
};
use pinocchio::{
    cpi::CpiAccount,
    error::ProgramError,
    instruction::InstructionAccount,
    AccountView, Address, ProgramResult,
};

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::program_entrypoint_with_r2!(process);
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::no_allocator!();
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::nostd_panic_handler!();

/// Embedded Neodyme `security.txt` V1 section (zero runtime CU; complements canonical
/// Solana Program Metadata `security` account).
/// Uses `&str` so LLVM places the 16 B descriptor in `PH[0]` (`.rodata`) rather than
/// appending non-executable bytes into sBPFv3's strict `PH[1]` (`.text`) segment.
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
#[link_section = ".security.txt"]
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

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
const SBF_HEAP_START: usize = 0x3000_00000;

/// Disjoint 28 KiB GKR verification scratch (`+0..+28 KiB`).
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
#[inline(always)]
pub(crate) unsafe fn heap_gkr_scratch() -> &'static mut GkrVerifyScratch {
    const _: () = assert!(core::mem::size_of::<GkrVerifyScratch>() <= 28 * 1024);
    let ptr = SBF_HEAP_START as *mut GkrVerifyScratch;
    core::ptr::write_bytes(ptr, 0, 1);
    &mut *ptr
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
#[inline(always)]
pub(crate) unsafe fn heap_gkr_scratch() -> &'static mut GkrVerifyScratch {
    static mut HOST_SC: GkrVerifyScratch = GkrVerifyScratch::zeroed();
    &mut *core::ptr::addr_of_mut!(HOST_SC)
}

pub(crate) const MAX_ROUTER_ACCOUNTS: usize = 64;

#[repr(C)]
pub(crate) struct RouterCpiArena<'a> {
    pub metas: [MaybeUninit<InstructionAccount<'a>>; MAX_ROUTER_ACCOUNTS],
    pub views: [MaybeUninit<CpiAccount<'a>>; MAX_ROUTER_ACCOUNTS],
}

/// Disjoint Router CPI Arena (`+4 KiB..+28 KiB`, never overlaps `wots_pk_buf` or `scratch_4k`!).
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
#[inline(always)]
pub(crate) unsafe fn heap_router_arena<'a>() -> *mut RouterCpiArena<'a> {
    const _: () = assert!(core::mem::size_of::<RouterCpiArena<'static>>() <= 24 * 1024);
    (SBF_HEAP_START + 4096) as *mut RouterCpiArena<'a>
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
#[inline(always)]
pub(crate) unsafe fn heap_router_arena<'a>() -> *mut RouterCpiArena<'a> {
    static mut HOST_ARENA: MaybeUninit<RouterCpiArena<'static>> = MaybeUninit::uninit();
    (&raw mut HOST_ARENA).cast::<RouterCpiArena<'a>>()
}

/// Disjoint LMOTS `67 * 32 = 2,144 B` public-key buffer (`+0..+2,144 B`).
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
#[inline(always)]
pub(crate) unsafe fn heap_lmots_pk_buf() -> &'static mut [u8; 67 * 32] {
    &mut *(SBF_HEAP_START as *mut [u8; 67 * 32])
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
#[inline(always)]
pub(crate) unsafe fn heap_lmots_pk_buf() -> &'static mut [u8; 67 * 32] {
    static mut HOST_WOTS: [u8; 67 * 32] = [0u8; 67 * 32];
    &mut *core::ptr::addr_of_mut!(HOST_WOTS)
}

/// Disjoint 4,096 B staging scratch (`+28 KiB..+32 KiB`, used for KEM staging & `KemPage` records).
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
#[inline(always)]
pub(crate) unsafe fn heap_scratch_4k() -> &'static mut [u8; 4096] {
    &mut *((SBF_HEAP_START + 28 * 1024) as *mut [u8; 4096])
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
#[inline(always)]
pub(crate) unsafe fn heap_scratch_4k() -> &'static mut [u8; 4096] {
    static mut HOST_4K: [u8; 4096] = [0u8; 4096];
    &mut *core::ptr::addr_of_mut!(HOST_4K)
}

#[inline(always)]
pub(crate) fn cerr(e: AudrenError) -> ProgramError {
    ProgramError::Custom(e.code())
}

#[inline(always)]
pub(crate) fn sbf_sha256(slices: &[&[u8]]) -> [u8; 32] {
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

#[derive(Clone, Copy)]
pub(crate) struct SbfSha256;

impl Hash256 for SbfSha256 {
    #[inline(always)]
    fn hash_slices(&self, slices: &[&[u8]]) -> [u8; 32] {
        sbf_sha256(slices)
    }
}

#[inline(always)]
pub(crate) fn derive_asset_id_kb(mint: &[u8; 32]) -> DigestKb {
    let d = sbf_sha256(&[DOM_ASSET_ID, mint]);
    core::array::from_fn(|i| Kb::new(u32::from_le_bytes(d[i * 4..i * 4 + 4].try_into().unwrap())))
}

#[inline(always)]
pub(crate) fn params_for_mode(mode: u8) -> Result<&'static SwParams, ProgramError> {
    match mode {
        2 => Ok(&SW_PARAMS_128_DB),
        3 => Ok(&SW_PARAMS_160_DB),
        4 => Ok(&SW_PARAMS_128_N16_DB),
        _ => Err(cerr(AudrenError::InvalidInstruction)),
    }
}

pub fn process(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let tag = *data.first().ok_or(cerr(AudrenError::InvalidInstruction))?;
    let Some(ix) = IxTag::from_u8(tag) else {
        return Err(cerr(AudrenError::InvalidInstruction));
    };
    match ix {
        IxTag::InitPool => vault::handle_init_pool(program_id, accounts, data),
        IxTag::Deposit => vault::handle_deposit(program_id, accounts, data),
        IxTag::OpenPage => state::handle_open_page(program_id, accounts, data),
        IxTag::InitOrResetBuf => buffers::handle_init_or_reset_buf(program_id, accounts, data),
        IxTag::WriteChunk => buffers::handle_write_chunk(program_id, accounts, data),
        IxTag::InitCommittedBuf => buffers::handle_init_committed_buf(program_id, accounts, data),
        IxTag::WriteCommittedChunk => buffers::handle_write_committed_chunk(program_id, accounts, data),
        IxTag::VerifyAndMintTicket => buffers::handle_verify_and_mint_ticket(program_id, accounts, data),
        IxTag::Transact => vault::handle_transact(program_id, accounts, data),
        IxTag::ExecViaEscrow => vault::handle_exec_via_escrow(program_id, accounts, data),
        IxTag::Exit => vault::handle_exit(program_id, accounts, data),
        IxTag::CloseProofBuf => buffers::handle_close_proof_buf(program_id, accounts),
        IxTag::CloseTicket => buffers::handle_close_ticket(program_id, accounts),
        IxTag::RegisterKemKey => governance::handle_register_kem_key(program_id, accounts, data),
        IxTag::InitVaultGuard => governance::handle_init_vault_guard(program_id, accounts, data),
        IxTag::SetPaused => governance::handle_set_paused(program_id, accounts, data),
        IxTag::UpdatePool => governance::handle_update_pool(program_id, accounts, data),
        IxTag::InitCard => card::handle_init_card(program_id, accounts, data),
        IxTag::CardPay => card::handle_card_pay(program_id, accounts, data),
        IxTag::CardSwap => card::handle_card_swap(program_id, accounts, data),
        IxTag::CardSweepClose => card::handle_card_sweep_close(program_id, accounts, data),
        IxTag::EmergencySweepCard => card::handle_emergency_sweep_card(program_id, accounts, data),
    }
}
