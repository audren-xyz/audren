//! Zero-copy Audren v2 unified account constants, re-exports, and all 18 canonical `audren_pq1_*` PDA derivations.

pub use audren_core::{
    instruction::*,
    layout::*,
    mask_to_fr_be, pack_public_amounts_mode_be32, AudrenError, BLS12_381_G1_IDENTITY_COMPRESSED, BUNDLE_SEED,
    DIRECT_SCALAR_INPUTS, EPOCH_ENTRY_LEN, EPOCH_RING_LEN, ESCROW_SEED, FOREST_HEIGHT,
    GUARDIAN_SEED, KEM_KEY_SEED, KEM_SEED, MAX_BUNDLES, MAX_ROOT_EPOCH_INTERVAL,
    MAX_TIMELOCK_DELAY_SLOTS, MAX_VAULT_GUARD_WINDOW_SLOTS, MEMO_SEED, NF_PAGE_SEED,
    NULLIFIER_SEED, NUM_ESCROW_SHARDS, POOL_SEED, PROTOCOL_VERSION, RENT_VAULT_SEED, ROOTS_SEED,
    ROOT_CHECKPOINT_SEED, ROOT_RING_EPOCH, ROOT_RING_SLOT, SHA256_TREE_DEPTH_4ARY,
    SHA256_ZERO_HASHES_4ARY, SIBLING_SEED, SLOT_ENTRY_LEN, SLOT_RING_LEN, SUBROOT_SEED,
    TOTAL_PEAKS, TREE_SEED, UNWRAP_SEED, VAULT_AUTH_SEED, VAULT_GUARD_SEED, XWING_CT_LEN,
};
use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};

pub const SPL_TOKEN_ID: Address = Address::new_from_array(audren_core::CLASSIC_TOKEN_PROGRAM_ID);
pub const TOKEN_2022_ID: Address = Address::new_from_array(audren_core::TOKEN_2022_PROGRAM_ID);
pub const ATA_PROGRAM_ID: Address =
    Address::new_from_array(audren_core::ASSOCIATED_TOKEN_PROGRAM_ID);
pub const ELGAMAL_REGISTRY_ID: Address =
    Address::new_from_array(audren_core::ELGAMAL_REGISTRY_PROGRAM_ID);
pub const SYSTEM_PROGRAM_ID: Address = Address::new_from_array(audren_core::SYSTEM_PROGRAM_ID);
pub const BPF_LOADER_UPGRADEABLE_ID: Address =
    Address::new_from_array(audren_core::BPF_LOADER_UPGRADEABLE_PROGRAM_ID);
pub const WSOL_MINT: Address = Address::new_from_array(audren_core::WSOL_MINT);

#[inline(always)]
pub const fn err(e: AudrenError) -> ProgramError {
    ProgramError::Custom(e as u32)
}

#[inline(always)]
pub fn ensure(cond: bool, e: AudrenError) -> ProgramResult {
    if cond {
        Ok(())
    } else {
        Err(err(e))
    }
}

#[inline(always)]
pub fn is_supported_token_program(prog: &Address) -> bool {
    prog == &SPL_TOKEN_ID || prog == &TOKEN_2022_ID
}

#[inline]
pub fn expected_ata(owner: &Address, token_prog: &Address, mint: &Address) -> Address {
    Address::find_program_address(
        &[owner.as_ref(), token_prog.as_ref(), mint.as_ref()],
        &ATA_PROGRAM_ID,
    )
    .0
}

#[inline]
pub fn check_owned_and_magic(
    acc: &AccountView,
    program_id: &Address,
    expected_len: usize,
    magic: &[u8; 8],
) -> ProgramResult {
    ensure(acc.owned_by(program_id), AudrenError::InvalidAccount)?;
    let d = acc.try_borrow()?;
    ensure(
        d.len() == expected_len && &d[0..8] == magic,
        AudrenError::InvalidAccount,
    )
}

pub fn pool_pda(program_id: &Address, pool_id: u32) -> (Address, u8) {
    Address::find_program_address(&[POOL_SEED, &pool_id.to_le_bytes()], program_id)
}

pub fn vault_auth_pda(program_id: &Address, pool_id: u32) -> (Address, u8) {
    Address::find_program_address(&[VAULT_AUTH_SEED, &pool_id.to_le_bytes()], program_id)
}

pub fn roots_pda(program_id: &Address, pool_id: u32) -> (Address, u8) {
    Address::find_program_address(&[ROOTS_SEED, &pool_id.to_le_bytes()], program_id)
}

pub fn tree_pda(program_id: &Address, pool_id: u32) -> (Address, u8) {
    Address::find_program_address(&[TREE_SEED, &pool_id.to_le_bytes()], program_id)
}

pub fn rent_vault_pda(program_id: &Address, pool_id: u32) -> (Address, u8) {
    Address::find_program_address(&[RENT_VAULT_SEED, &pool_id.to_le_bytes()], program_id)
}

pub fn bundle_pda(program_id: &Address, pool_id: u32, page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[BUNDLE_SEED, &pool_id.to_le_bytes(), &page_seq.to_le_bytes()],
        program_id,
    )
}

pub fn sibling_pda(program_id: &Address, pool_id: u32, page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[SIBLING_SEED, &pool_id.to_le_bytes(), &page_seq.to_le_bytes()],
        program_id,
    )
}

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

pub fn memo_pda(program_id: &Address, pool_id: u32, page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[MEMO_SEED, &pool_id.to_le_bytes(), &page_seq.to_le_bytes()],
        program_id,
    )
}

pub fn kem_pda(program_id: &Address, pool_id: u32, page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[KEM_SEED, &pool_id.to_le_bytes(), &page_seq.to_le_bytes()],
        program_id,
    )
}

pub fn kem_key_registry_pda(program_id: &Address, xwing_pk_sha256: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[KEM_KEY_SEED, xwing_pk_sha256], program_id)
}

pub fn nf_page_pda(program_id: &Address, pool_id: u32, page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[NF_PAGE_SEED, &pool_id.to_le_bytes(), &page_seq.to_le_bytes()],
        program_id,
    )
}

pub fn nullifier_pda(program_id: &Address, pool_id: u32, nf: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[NULLIFIER_SEED, &pool_id.to_le_bytes(), nf], program_id)
}

pub fn escrow_pda(program_id: &Address, pool_id: u32, shard: u8) -> (Address, u8) {
    Address::find_program_address(&[ESCROW_SEED, &pool_id.to_le_bytes(), &[shard]], program_id)
}

pub fn unwrap_pda(program_id: &Address, pool_id: u32, nf0: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[UNWRAP_SEED, &pool_id.to_le_bytes(), nf0], program_id)
}

pub fn guardian_pda(program_id: &Address, pool_id: u32) -> (Address, u8) {
    Address::find_program_address(&[GUARDIAN_SEED, &pool_id.to_le_bytes()], program_id)
}

pub fn vault_guard_pda(program_id: &Address, pool_id: u32, mint: &Address) -> (Address, u8) {
    Address::find_program_address(
        &[VAULT_GUARD_SEED, &pool_id.to_le_bytes(), mint.as_ref()],
        program_id,
    )
}

pub fn root_checkpoint_pda(
    program_id: &Address,
    pool_id: u32,
    cp_seed_hash: &[u8; 32],
) -> (Address, u8) {
    Address::find_program_address(
        &[ROOT_CHECKPOINT_SEED, &pool_id.to_le_bytes(), cp_seed_hash],
        program_id,
    )
}
