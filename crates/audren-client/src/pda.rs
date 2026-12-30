//! Canonical `audren2_*` PDA derivations matching `program/` byte-for-byte.

use audren_core::{
    ASSOCIATED_TOKEN_PROGRAM_ID, BPF_LOADER_UPGRADEABLE_ID, CLUSTER_ID_DEVNET, CLUSTER_ID_MAINNET, SEED_CARD, SEED_CARD_ATA, SEED_CFG,
    SEED_CKPT, SEED_CT_PAGE, SEED_DEFI_TICKET, SEED_ESCROW_AUTH, SEED_HIST, SEED_IMT,
    SEED_LEAF_PAGE, SEED_MEMO_PAGE, SEED_NF_PAGE, SEED_POOL, SEED_PROOF_BUF, SEED_PROOF_STATE,
    SEED_STEALTH_DIR, SEED_VAULT, SEED_VAULT_ATA, SEED_VAULT_AUTH,
};
use audren_prover::Kb;
use solana_address::Address;

/// The one name under which a cluster goes into keys. Claim links and first contacts are derived from it, so money paid under
/// another spelling would not be found again.
///
/// `"mainnet"`, any upper and lower case, and the genesis hash as `getGenesisHash` returns it all give `"mainnet-beta"` or
/// `"devnet"`. `"localnet"` is known in any upper and lower case too. Another name only loses the white space around it.
pub fn canonical_cluster_name(cluster: &str) -> &str {
    let cluster = cluster.trim();
    let genesis_hash = cluster.parse::<Address>().ok().map(|id| id.to_bytes());
    match cluster.to_ascii_lowercase().as_str() {
        "mainnet-beta" | "mainnet" => "mainnet-beta",
        "devnet" => "devnet",
        "localnet" => "localnet",
        _ if genesis_hash == Some(CLUSTER_ID_MAINNET) => "mainnet-beta",
        _ if genesis_hash == Some(CLUSTER_ID_DEVNET) => "devnet",
        _ => cluster,
    }
}

/// The 32-byte id of a cluster, its genesis hash, by name (`"mainnet-beta"`, `"devnet"`) or as the text that
/// `getGenesisHash` returns. A local validator makes a new genesis on every start, so its id has no name here.
pub fn cluster_id(cluster: &str) -> Result<[u8; 32], &'static str> {
    match canonical_cluster_name(cluster) {
        "mainnet-beta" => Ok(CLUSTER_ID_MAINNET),
        "devnet" => Ok(CLUSTER_ID_DEVNET),
        other => other
            .parse::<Address>()
            .ok()
            .map(|id| id.to_bytes())
            .filter(|id| *id != [0; 32])
            .ok_or("name the cluster \"mainnet-beta\" or \"devnet\", or pass its genesis hash as getGenesisHash returns it"),
    }
}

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

/// `escrow_salt` is secret until the swap is sent ([`crate::EphemeralDefi::escrow_salt`]), so an address that was only
/// quoted to an aggregator says nothing about the note later.
pub fn escrow_auth_pda(pid: &Address, epoch: u32, nf1: &[u8; 32], escrow_salt: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[SEED_ESCROW_AUTH, &epoch.to_le_bytes(), nf1, escrow_salt], pid)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_spelling_of_a_cluster_has_one_name() {
        let mainnet = Address::new_from_array(CLUSTER_ID_MAINNET).to_string();
        let devnet = Address::new_from_array(CLUSTER_ID_DEVNET).to_string();
        for spelling in ["mainnet-beta", "mainnet", " Mainnet-Beta\n", "MAINNET", &mainnet, &format!(" {mainnet} ")] {
            assert_eq!(canonical_cluster_name(spelling), "mainnet-beta", "{spelling:?}");
            assert_eq!(cluster_id(spelling), Ok(CLUSTER_ID_MAINNET), "{spelling:?}");
        }
        for spelling in ["devnet", "Devnet ", &devnet] {
            assert_eq!(canonical_cluster_name(spelling), "devnet", "{spelling:?}");
        }
        // Base58 tells upper from lower case, so this is no genesis hash of ours.
        let lower = mainnet.to_ascii_lowercase();
        assert_eq!(canonical_cluster_name("Localnet"), "localnet");
        for other in ["localnet", "My-Localnet", "localhost", "mainnet beta", "", &lower] {
            assert_eq!(canonical_cluster_name(&format!("\t{other} ")), other);
        }
    }
}
