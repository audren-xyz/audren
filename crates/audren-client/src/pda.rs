//! Canonical `audren_*` PDA derivations matching `program/` byte-for-byte.

use audren_core::{
    DOM_KEM_ID, SEED_CARD, SEED_DRAIN, SEED_ESCROW, SEED_GUARD, SEED_KEM, SEED_KEM_KEY,
    SEED_LEDGER, SEED_POOL, SEED_SOL_SINK, SEED_TICKET, SEED_UNWRAP, SEED_VAULT, XWING_PK_LEN,
};
use audren_prover::sha256_slices;
use solana_address::Address;

pub fn pool_pda(pid: &Address) -> (Address, u8) {
    Address::find_program_address(&[SEED_POOL], pid)
}

pub fn vault_auth_pda(pid: &Address) -> (Address, u8) {
    Address::find_program_address(&[SEED_VAULT], pid)
}

pub fn sol_sink_pda(pid: &Address) -> (Address, u8) {
    Address::find_program_address(&[SEED_SOL_SINK], pid)
}

pub fn drain_auth_pda(pid: &Address) -> (Address, u8) {
    Address::find_program_address(&[SEED_DRAIN], pid)
}

pub fn ledger_page_pda(pid: &Address, seq: u32) -> (Address, u8) {
    Address::find_program_address(&[SEED_LEDGER, &seq.to_le_bytes()], pid)
}

pub fn kem_page_pda(pid: &Address, seq: u32) -> (Address, u8) {
    Address::find_program_address(&[SEED_KEM, &seq.to_le_bytes()], pid)
}

pub fn vault_guard_pda(pid: &Address, mint: &Address) -> (Address, u8) {
    Address::find_program_address(&[SEED_GUARD, mint.as_ref()], pid)
}

pub fn kem_id_from_pk(xwing_pk: &[u8; XWING_PK_LEN]) -> [u8; 32] {
    sha256_slices(&[DOM_KEM_ID, xwing_pk])
}

pub fn kem_key_registry_pda(pid: &Address, xwing_pk: &[u8; XWING_PK_LEN]) -> (Address, u8) {
    let kid = kem_id_from_pk(xwing_pk);
    Address::find_program_address(&[SEED_KEM_KEY, &kid], pid)
}

pub fn card_pda(pid: &Address, lms_root: &[u8; 32], lms_i: &[u8; 16], rec_hash: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[SEED_CARD, lms_root, lms_i, rec_hash], pid)
}

pub fn ticket_pda(pid: &Address, owner: &Address, tid: u64) -> (Address, u8) {
    Address::find_program_address(&[SEED_TICKET, owner.as_ref(), &tid.to_le_bytes()], pid)
}

pub fn escrow_pda(pid: &Address, shard: u8) -> (Address, u8) {
    Address::find_program_address(&[SEED_ESCROW, &[shard]], pid)
}

pub fn unwrap_pda(pid: &Address, nf0: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[SEED_UNWRAP, nf0], pid)
}
