//! Deterministic Audren v2 (`audren_pq1_*`) PDA derivation helpers matching
//! `program/src/state.rs` and `crates/audren-cpi/src/pinocchio_cpi.rs` bit-for-bit.

use audren_core::{
    instruction::CHECKPOINT_SEED_DOMAIN, ASSOCIATED_TOKEN_PROGRAM_ID, BUNDLE_SEED, ESCROW_SEED,
    GUARDIAN_SEED, KEM_KEY_SEED, KEM_SEED, MEMO_SEED, NF_PAGE_SEED, NULLIFIER_SEED, POOL_SEED,
    RENT_VAULT_SEED, ROOTS_SEED, ROOT_CHECKPOINT_SEED, SIBLING_SEED, SUBROOT_SEED, TREE_SEED,
    UNWRAP_SEED, VAULT_AUTH_SEED, VAULT_GUARD_SEED,
};
use sha2::{Digest, Sha256};
use solana_address::Address;

pub fn derive_pool_pda(program_id: &Address, pool_id: u32) -> (Address, u8) {
    Address::find_program_address(&[POOL_SEED, &pool_id.to_le_bytes()], program_id)
}

pub fn derive_vault_auth_pda(program_id: &Address, pool_id: u32) -> (Address, u8) {
    Address::find_program_address(&[VAULT_AUTH_SEED, &pool_id.to_le_bytes()], program_id)
}

pub fn derive_tree_pda(program_id: &Address, pool_id: u32) -> (Address, u8) {
    Address::find_program_address(&[TREE_SEED, &pool_id.to_le_bytes()], program_id)
}

pub fn derive_rent_vault_pda(program_id: &Address, pool_id: u32) -> (Address, u8) {
    Address::find_program_address(&[RENT_VAULT_SEED, &pool_id.to_le_bytes()], program_id)
}

pub fn derive_bundle_pda(program_id: &Address, pool_id: u32, page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[BUNDLE_SEED, &pool_id.to_le_bytes(), &page_seq.to_le_bytes()],
        program_id,
    )
}

pub fn derive_sibling_pda(program_id: &Address, pool_id: u32, page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[SIBLING_SEED, &pool_id.to_le_bytes(), &page_seq.to_le_bytes()],
        program_id,
    )
}

pub fn derive_subroot_pda(
    program_id: &Address,
    pool_id: u32,
    root_page_seq: u64,
) -> (Address, u8) {
    Address::find_program_address(
        &[
            SUBROOT_SEED,
            &pool_id.to_le_bytes(),
            &root_page_seq.to_le_bytes(),
        ],
        program_id,
    )
}

pub fn derive_memo_pda(program_id: &Address, pool_id: u32, page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[MEMO_SEED, &pool_id.to_le_bytes(), &page_seq.to_le_bytes()],
        program_id,
    )
}

pub fn derive_kem_pda(program_id: &Address, pool_id: u32, page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[KEM_SEED, &pool_id.to_le_bytes(), &page_seq.to_le_bytes()],
        program_id,
    )
}

pub fn derive_kem_key_registry_pda(
    program_id: &Address,
    xwing_pk_sha256: &[u8; 32],
) -> (Address, u8) {
    Address::find_program_address(&[KEM_KEY_SEED, xwing_pk_sha256], program_id)
}

pub fn derive_nf_page_pda(program_id: &Address, pool_id: u32, page_seq: u64) -> (Address, u8) {
    Address::find_program_address(
        &[NF_PAGE_SEED, &pool_id.to_le_bytes(), &page_seq.to_le_bytes()],
        program_id,
    )
}

pub fn derive_roots_pda(program_id: &Address, pool_id: u32) -> (Address, u8) {
    Address::find_program_address(&[ROOTS_SEED, &pool_id.to_le_bytes()], program_id)
}

/// Compute `SHA-256("audren/pq1/cp" || vk_id || a_global_48 || sha256_root_32)`.
pub fn compute_root_checkpoint_seed_hash(
    vk_id: u8,
    a_global_48: &[u8; 48],
    sha256_root_32: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CHECKPOINT_SEED_DOMAIN);
    h.update([vk_id]);
    h.update(a_global_48);
    h.update(sha256_root_32);
    h.finalize().into()
}

pub fn derive_root_checkpoint_pda(
    program_id: &Address,
    pool_id: u32,
    vk_id: u8,
    a_global_48: &[u8; 48],
    sha256_root_32: &[u8; 32],
) -> (Address, u8) {
    let seed_hash = compute_root_checkpoint_seed_hash(vk_id, a_global_48, sha256_root_32);
    Address::find_program_address(
        &[ROOT_CHECKPOINT_SEED, &pool_id.to_le_bytes(), &seed_hash],
        program_id,
    )
}

pub fn derive_nullifier_pda(program_id: &Address, pool_id: u32, nf: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[NULLIFIER_SEED, &pool_id.to_le_bytes(), nf], program_id)
}

pub fn derive_escrow_pda(program_id: &Address, pool_id: u32, shard_id: u8) -> (Address, u8) {
    Address::find_program_address(
        &[ESCROW_SEED, &pool_id.to_le_bytes(), &[shard_id]],
        program_id,
    )
}

pub fn derive_unwrap_pda(program_id: &Address, pool_id: u32, nf0: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[UNWRAP_SEED, &pool_id.to_le_bytes(), nf0], program_id)
}

pub fn derive_guardian_pda(program_id: &Address, pool_id: u32) -> (Address, u8) {
    Address::find_program_address(&[GUARDIAN_SEED, &pool_id.to_le_bytes()], program_id)
}

pub fn derive_vault_guard_pda(
    program_id: &Address,
    pool_id: u32,
    mint: &Address,
) -> (Address, u8) {
    Address::find_program_address(
        &[VAULT_GUARD_SEED, &pool_id.to_le_bytes(), mint.as_ref()],
        program_id,
    )
}

pub fn derive_ata(owner: &Address, token_program: &Address, mint: &Address) -> Address {
    let ata_prog = Address::new_from_array(ASSOCIATED_TOKEN_PROGRAM_ID);
    Address::find_program_address(
        &[owner.as_ref(), token_program.as_ref(), mint.as_ref()],
        &ata_prog,
    )
    .0
}
