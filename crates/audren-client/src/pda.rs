//! Canonical `audren_*` PDA derivations matching `program/` byte-for-byte.

use audren_core::{
    ASSOCIATED_TOKEN_PROGRAM_ID, BPF_LOADER_UPGRADEABLE_ID, SEED_CARD, SEED_CARD_ATA, SEED_CFG,
    SEED_CKPT, SEED_CT_PAGE, SEED_DEFI_TICKET, SEED_ESCROW_AUTH, SEED_HIST, SEED_IMT,
    SEED_LEAF_PAGE, SEED_MEMO_PAGE, SEED_NF_PAGE, SEED_POOL, SEED_PROOF_BUF, SEED_PROOF_STATE,
    SEED_STEALTH_DIR, SEED_VAULT, SEED_VAULT_ATA, SEED_VAULT_AUTH, XWING_PK_LEN,
};
use audren_prover::{kem_id_from_xwing_pk, Kb};
use solana_address::Address;

pub fn pool_config_pda(pid: &Address, epoch: u32) -> (Address, u8) {
    Address::find_program_address(&[SEED_CFG, &epoch.to_le_bytes()], pid)
}

pub fn masp_pool_pda(pid: &Address, epoch: u32) -> (Address, u8) {
    Address::find_program_address(&[SEED_POOL, &epoch.to_le_bytes()], pid)
}

pub fn root_hist_pda(pid: &Address, epoch: u32) -> (Address, u8) {
    Address::find_program_address(&[SEED_HIST, &epoch.to_le_bytes()], pid)
}

pub fn checkpoint_ring_pda(pid: &Address, epoch: u32) -> (Address, u8) {
    Address::find_program_address(&[SEED_CKPT, &epoch.to_le_bytes()], pid)
}

pub fn imt_shard_pda(pid: &Address, epoch: u32, shard: u8) -> (Address, u8) {
    Address::find_program_address(&[SEED_IMT, &epoch.to_le_bytes(), &[shard]], pid)
}

pub fn asset_vault_pda(pid: &Address, epoch: u32, asset_id: [Kb; 2]) -> (Address, u8) {
    Address::find_program_address(
        &[
            SEED_VAULT,
            &epoch.to_le_bytes(),
            &asset_id[0].0.to_le_bytes(),
            &asset_id[1].0.to_le_bytes(),
        ],
        pid,
    )
}

pub fn vault_auth_pda(pid: &Address, epoch: u32, asset_id: [Kb; 2]) -> (Address, u8) {
    Address::find_program_address(
        &[
            SEED_VAULT_AUTH,
            &epoch.to_le_bytes(),
            &asset_id[0].0.to_le_bytes(),
            &asset_id[1].0.to_le_bytes(),
        ],
        pid,
    )
}

pub fn vault_ata_pda(pid: &Address, epoch: u32, asset_id: [Kb; 2]) -> (Address, u8) {
    Address::find_program_address(
        &[
            SEED_VAULT_ATA,
            &epoch.to_le_bytes(),
            &asset_id[0].0.to_le_bytes(),
            &asset_id[1].0.to_le_bytes(),
        ],
        pid,
    )
}

pub fn leaf_page_pda(pid: &Address, epoch: u32, page_id: u32) -> (Address, u8) {
    Address::find_program_address(&[SEED_LEAF_PAGE, &epoch.to_le_bytes(), &page_id.to_le_bytes()], pid)
}

pub fn nf_page_pda(pid: &Address, epoch: u32, page_id: u32) -> (Address, u8) {
    Address::find_program_address(&[SEED_NF_PAGE, &epoch.to_le_bytes(), &page_id.to_le_bytes()], pid)
}

pub fn memo_page_pda(pid: &Address, epoch: u32, page_id: u32) -> (Address, u8) {
    Address::find_program_address(&[SEED_MEMO_PAGE, &epoch.to_le_bytes(), &page_id.to_le_bytes()], pid)
}

pub fn ct_page_pda(pid: &Address, epoch: u32, page_id: u32) -> (Address, u8) {
    Address::find_program_address(&[SEED_CT_PAGE, &epoch.to_le_bytes(), &page_id.to_le_bytes()], pid)
}

pub fn stealth_dir_pda(pid: &Address, owner: &Address) -> (Address, u8) {
    Address::find_program_address(&[SEED_STEALTH_DIR, owner.as_ref()], pid)
}

pub fn proof_buf_pda(pid: &Address, authority: &Address, nonce: u64) -> (Address, u8) {
    Address::find_program_address(&[SEED_PROOF_BUF, authority.as_ref(), &nonce.to_le_bytes()], pid)
}

pub fn proof_state_pda(pid: &Address, payer: &Address, nonce: u64) -> (Address, u8) {
    Address::find_program_address(&[SEED_PROOF_STATE, payer.as_ref(), &nonce.to_le_bytes()], pid)
}

pub fn escrow_auth_pda(pid: &Address, epoch: u32, nf1: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[SEED_ESCROW_AUTH, &epoch.to_le_bytes(), nf1], pid)
}

pub fn defi_ticket_pda(pid: &Address, epoch: u32, nf1: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[SEED_DEFI_TICKET, &epoch.to_le_bytes(), nf1], pid)
}

pub fn card_pda(pid: &Address, card_id: &[u8; 32], config_hash: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[SEED_CARD, card_id, config_hash], pid)
}

pub fn card_ata_pda(pid: &Address, card_pda: &Address) -> (Address, u8) {
    Address::find_program_address(&[SEED_CARD_ATA, card_pda.as_ref()], pid)
}

pub fn program_data_pda(pid: &Address) -> (Address, u8) {
    Address::find_program_address(
        &[pid.as_ref()],
        &Address::new_from_array(BPF_LOADER_UPGRADEABLE_ID),
    )
}

pub fn associated_token_address(owner: &Address, mint: &Address, token_prog: &Address) -> Address {
    Address::find_program_address(
        &[owner.as_ref(), token_prog.as_ref(), mint.as_ref()],
        &Address::new_from_array(ASSOCIATED_TOKEN_PROGRAM_ID),
    )
    .0
}

pub fn kem_id_from_pk(xwing_pk: &[u8; XWING_PK_LEN]) -> [u8; 32] {
    kem_id_from_xwing_pk(xwing_pk)
}
