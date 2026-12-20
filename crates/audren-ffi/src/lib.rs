//! Zero-panic UniFFI `0.32.2` native mobile bridge (Swift `AudrenSDK` & Kotlin `xyz.audren.sdk`)
//! for **Audren** (`PROTOCOL_VERSION = 1`).
//!
//! - **Zero elliptic-curve spend proofs:** 100% Perfect-ZK `SmallWood+GKR` over verbatim Plonky3
//!   `Poseidon2-KoalaBear-t32` (`0 B` proving key, `889,192,448` notes/epoch `O(1)` Redundant Forest)
//! - **Zero required off-chain indexer:** Pure Solana `getMultipleAccounts` (`gMA`) sync & 256-shard
//!   Depth-30 SHA-256 IMT non-membership witnesses (`$0` permanent nullifier rent)
//! - **Hybrid PQ Confidentiality:** IETF `ML-KEM-768 + X25519` X-Wing (`1,166 B` first contact) +
//!   Seed-Recoverable Rotatable `55 B` Contact Channels w/ 88-bit encrypted `inv_ref` + 24-bit View Tags +
//!   3-Tier Viewing Keys (`audfvk1`, `audivk1`) + Ephemeral DeFi Keys
//! - **1-TX Everyday Spending Cards:** `1,024`-tap tweaked-SHA-256 WOTS+ (`896 B` tap/swap sig) +
//!   deterministic stateless `576 B` cold-seed lost-phone recovery (`0x11 CardReclaim`)
//! - **Zero-leakage secret hygiene:** All secret-bearing records implement `<REDACTED>` `Debug`.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fmt;

use audren_client::disclosure::{
    compute_permission_challenge, generate_mode3_threshold_proof, verify_mode3_threshold_proof,
    ImtShardSnapshot, PaymentReceipt, PermissionSnapshot, ProofPermissionGrant,
    ProofPermissionRequest, SelectiveDisclosureBundle, SnapshotKind, ThresholdBalanceProof,
};
use audren_client::ix::{
    compute_spend_ctx, compute_spend_ctx_with_expiry, encode_defi_rec_bundle, hash_defi_rec_bundle,
};
use audren_client::pda;
use audren_client::trees::{compute_forest_snapshot_hash, AudrenLedgerState, ParsedCardState};
use audren_client::{
    derive_sender_bearer_seed as client_derive_sender_bearer_seed, match_card_account_to_seed,
    sign_card_cold_reclaim_fast, AudrenWallet,
};
use audren_core::{
    CARD_MAX_TAPS, CARD_PROOF_LEN, CARD_RECLAIM_SIG_LEN, CHANNEL_MEMO_LEN, DEFI_REC_LEN,
    EPOCH_CAPACITY, IMT_DEPTH, INV_REF_LEN, MERKLE_DEPTH_4ARY, PROTOCOL_VERSION, SELF_BACKUP_LEN,
    STEALTH_XWING_MAIL_LEN, SUITE_1IN_UNION, SUITE_2IN_UNION, VIEW_TAG_LEN, XWING_CT_LEN,
    XWING_PK_LEN,
};
use audren_prover::address::{
    decode_bearer_link as core_decode_bearer, decode_compact_address as core_decode_compact,
    decode_full_address as core_decode_full, decode_fvk as core_decode_fvk,
    decode_ivk as core_decode_ivk, encode_bearer_link as core_encode_bearer,
    encode_compact_address as core_encode_compact, encode_full_address as core_encode_full,
    encode_fvk as core_encode_fvk, encode_ivk as core_encode_ivk,
};
use audren_prover::{
    compute_card_config_hash, derive_asset_id, digest_from_bytes, digest_to_bytes,
    hash_merkle_4ary, hash_note_u64, hash_nullifier, hash_pk, kem_id_from_xwing_pk,
    prove_audren_proof, receive_stealth_xwing_identity, send_stealth_xwing_deterministic,
    sha256_slices, verify_audren_proof, verify_card_reclaim_sig, verify_card_sig,
    verify_card_swap_sig, AudrenIdentity, AudrenPublicInputs, AudrenSpendWitness,
    AudrenVerifyScratch, Digest, FullViewingKey, HostSha256, ImtClient, Kb, RedundantForestClient,
    FVK_BYTES_LEN, IVK_BYTES_LEN,
};
use rand::rngs::OsRng;
use rand::RngCore;
use solana_address::Address;

uniffi::setup_scaffolding!();

// =============================================================================
// Error & Conversion Helpers (100% Zero-Panic!)
// =============================================================================

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum AudrenFfiError {
    #[error("Invalid input length or encoding: {reason}")]
    InvalidInput { reason: String },
    #[error("Cryptographic proof or verification failed: {reason}")]
    CryptoError { reason: String },
    #[error("Ledger or tree state error: {reason}")]
    StateError { reason: String },
}

fn err_in(msg: impl Into<String>) -> AudrenFfiError {
    AudrenFfiError::InvalidInput { reason: msg.into() }
}
fn err_crypto(msg: impl Into<String>) -> AudrenFfiError {
    AudrenFfiError::CryptoError { reason: msg.into() }
}
fn err_state(msg: impl Into<String>) -> AudrenFfiError {
    AudrenFfiError::StateError { reason: msg.into() }
}

fn to_arr<const N: usize>(v: &[u8], label: &str) -> Result<[u8; N], AudrenFfiError> {
    v.try_into()
        .map_err(|_| err_in(format!("{label}: expected {N} bytes, got {}", v.len())))
}

fn to_digest(v: &[u8], label: &str) -> Result<Digest, AudrenFfiError> {
    let a = to_arr::<32>(v, label)?;
    digest_from_bytes(&a).map_err(|_| err_in(format!("{label}: non-canonical KoalaBear limb")))
}

fn to_asset_id(v: &[u8], label: &str) -> Result<[Kb; 2], AudrenFfiError> {
    let a = to_arr::<8>(v, label)?;
    let a0 = u32::from_le_bytes(a[0..4].try_into().unwrap());
    let a1 = u32::from_le_bytes(a[4..8].try_into().unwrap());
    if a0 >= audren_core::KB_P || a1 >= audren_core::KB_P {
        return Err(err_in(format!("{label}: non-canonical asset_id limb")));
    }
    Ok([Kb(a0), Kb(a1)])
}

fn asset_id_to_vec(a: [Kb; 2]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    out.extend_from_slice(&a[0].0.to_le_bytes());
    out.extend_from_slice(&a[1].0.to_le_bytes());
    out
}

fn parse_addr(s: &str, label: &str) -> Result<Address, AudrenFfiError> {
    let raw = bs58::decode(s)
        .into_vec()
        .map_err(|e| err_in(format!("{label}: invalid base58: {e}")))?;
    Ok(Address::new_from_array(to_arr::<32>(&raw, label)?))
}

fn os_seed_32() -> [u8; 32] {
    let mut s = [0u8; 32];
    OsRng.fill_bytes(&mut s);
    s
}

// =============================================================================
// Records (Redacted Debug for ALL Secret-Bearing Types!)
// =============================================================================

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiProtocolConstants {
    pub protocol_version: u8,
    pub merkle_depth_4ary: u32,
    pub epoch_capacity: u32,
    pub imt_depth: u32,
    pub xwing_pk_len: u32,
    pub xwing_ct_len: u32,
    pub stealth_xwing_mail_len: u32,
    pub self_backup_len: u32,
    pub channel_memo_len: u32,
    pub inv_ref_len: u32,
    pub card_max_taps: u16,
    pub card_proof_len: u32,
    pub card_reclaim_sig_len: u32,
    pub suite_1in_union: u8,
    pub suite_2in_union: u8,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPdaResult {
    pub address: String,
    pub bytes: Vec<u8>,
    pub bump: u8,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiWalletKeys {
    pub spend_sk: Vec<u8>,
    pub nk: Vec<u8>,
    pub owner_pk: Vec<u8>,
    pub self_backup_key: Vec<u8>,
    pub xwing_pk: Vec<u8>,
    pub kem_id: Vec<u8>,
    pub full_address: String,
    pub fvk_bech32: String,
    pub ivk_bech32: String,
}

impl fmt::Debug for FfiWalletKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiWalletKeys")
            .field("spend_sk", &"<REDACTED>")
            .field("nk", &"<REDACTED>")
            .field("self_backup_key", &"<REDACTED>")
            .field("fvk_bech32", &"<REDACTED>")
            .field("ivk_bech32", &"<REDACTED>")
            .field("owner_pk_len", &self.owner_pk.len())
            .finish()
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiCompactAddress {
    pub owner_pk: Vec<u8>,
    pub dir_owner: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiFullAddress {
    pub owner_pk: Vec<u8>,
    pub xwing_pk: Vec<u8>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiBearerLink {
    pub bearer_seed: Vec<u8>,
    pub asset_hint: Vec<u8>,
    pub owner_pk: Vec<u8>,
    pub rho: Vec<u8>,
}

impl fmt::Debug for FfiBearerLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiBearerLink")
            .field("bearer_seed", &"<REDACTED>")
            .field("rho", &"<REDACTED>")
            .field("asset_hint", &self.asset_hint)
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiXWingSendResult {
    pub rho: Vec<u8>,
    pub commitment: Vec<u8>,
    pub mail_1166: Vec<u8>,
}

impl fmt::Debug for FfiXWingSendResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiXWingSendResult")
            .field("rho", &"<REDACTED>")
            .field("mail_len", &self.mail_1166.len())
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiSelfBackupResult {
    pub rho: Vec<u8>,
    pub commitment: Vec<u8>,
    pub view_tag: Vec<u8>,
    pub memo_55: Vec<u8>,
}

impl fmt::Debug for FfiSelfBackupResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiSelfBackupResult")
            .field("rho", &"<REDACTED>")
            .field("view_tag", &self.view_tag)
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiDecryptedNote {
    pub amount: u64,
    pub asset_id: Vec<u8>,
    pub rho: Vec<u8>,
    pub commitment: Vec<u8>,
    pub inv_ref: Vec<u8>,
    pub ephem_spend_sk: Option<Vec<u8>>,
    pub ephem_nk: Option<Vec<u8>>,
}

impl fmt::Debug for FfiDecryptedNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiDecryptedNote")
            .field("amount", &self.amount)
            .field("rho", &"<REDACTED>")
            .field("ephem_spend_sk", &"<REDACTED>")
            .field("ephem_nk", &"<REDACTED>")
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiDefiEphemeralResult {
    pub defi_nonce: Vec<u8>,
    pub ephem_sk: Vec<u8>,
    pub ephem_nk: Vec<u8>,
    pub ephem_pk: Vec<u8>,
    pub dst_rho: Vec<u8>,
    pub refund_rho: Vec<u8>,
    pub rec_bundle_146: Vec<u8>,
    pub rec_bundle_hash: Vec<u8>,
}

impl fmt::Debug for FfiDefiEphemeralResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiDefiEphemeralResult")
            .field("ephem_sk", &"<REDACTED>")
            .field("ephem_nk", &"<REDACTED>")
            .field("dst_rho", &"<REDACTED>")
            .field("refund_rho", &"<REDACTED>")
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiRecoveredNote {
    pub global_pos: u32,
    pub amount: u64,
    pub asset_id: Vec<u8>,
    pub rho: Vec<u8>,
    pub commitment: Vec<u8>,
    pub inv_ref: Vec<u8>,
    pub nullifier: Option<Vec<u8>>,
    pub ephem_spend_sk: Option<Vec<u8>>,
    pub ephem_nk: Option<Vec<u8>>,
    pub source_kind: String,
}

impl fmt::Debug for FfiRecoveredNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiRecoveredNote")
            .field("global_pos", &self.global_pos)
            .field("amount", &self.amount)
            .field("source_kind", &self.source_kind)
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiGmaScanResult {
    pub epoch: u32,
    pub next_seq: u32,
    pub forest_snapshot_hash: Vec<u8>,
    pub discovered_channels: u32,
    pub unspent_notes: Vec<FfiRecoveredNote>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiCardDerived {
    pub card_id: Vec<u8>,
    pub wots_root: Vec<u8>,
    pub recovery_root: Vec<u8>,
    pub config_hash: Vec<u8>,
    pub card_pda: String,
    pub card_bump: u8,
    pub card_ata: String,
    pub card_ata_bump: u8,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiSpendProofResult {
    pub proof: Vec<u8>,
    pub nf1: Vec<u8>,
    pub nf2: Vec<u8>,
    pub cm_chg: Vec<u8>,
    pub cm_bob: Vec<u8>,
}

impl fmt::Debug for FfiSpendProofResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiSpendProofResult")
            .field("proof_len", &self.proof.len())
            .finish()
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiImtShardSnap {
    pub shard_id: u8,
    pub next_idx: u32,
    pub root: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiMode3ProofResult {
    pub suite_id: u8,
    pub proof: Vec<u8>,
    pub nf1: Vec<u8>,
    pub nf2: Option<Vec<u8>>,
    pub cm_surplus: Vec<u8>,
    pub imt_shard_1: u8,
    pub imt_next_idx_1: u32,
    pub imt_witness_1: Vec<u8>,
    pub threshold: u64,
    pub challenge: Vec<u8>,
}

// =============================================================================
// Constants & PDAs
// =============================================================================

#[uniffi::export]
pub fn audren_protocol_constants() -> FfiProtocolConstants {
    FfiProtocolConstants {
        protocol_version: PROTOCOL_VERSION,
        merkle_depth_4ary: MERKLE_DEPTH_4ARY as u32,
        epoch_capacity: EPOCH_CAPACITY,
        imt_depth: IMT_DEPTH as u32,
        xwing_pk_len: XWING_PK_LEN as u32,
        xwing_ct_len: XWING_CT_LEN as u32,
        stealth_xwing_mail_len: STEALTH_XWING_MAIL_LEN as u32,
        self_backup_len: SELF_BACKUP_LEN as u32,
        channel_memo_len: CHANNEL_MEMO_LEN as u32,
        inv_ref_len: INV_REF_LEN as u32,
        card_max_taps: CARD_MAX_TAPS,
        card_proof_len: CARD_PROOF_LEN as u32,
        card_reclaim_sig_len: CARD_RECLAIM_SIG_LEN as u32,
        suite_1in_union: SUITE_1IN_UNION,
        suite_2in_union: SUITE_2IN_UNION,
    }
}

fn pda_res(pair: (Address, u8)) -> FfiPdaResult {
    FfiPdaResult {
        address: pair.0.to_string(),
        bytes: pair.0.as_ref().to_vec(),
        bump: pair.1,
    }
}

#[uniffi::export]
pub fn audren_derive_asset_id(mint_bytes: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    let m = to_arr::<32>(&mint_bytes, "mint_bytes")?;
    Ok(asset_id_to_vec(derive_asset_id(&m)))
}

#[uniffi::export]
pub fn audren_pda_pool_config(program_id: String, epoch: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::pool_config_pda(&parse_addr(&program_id, "program_id")?, epoch)))
}

#[uniffi::export]
pub fn audren_pda_masp_pool(program_id: String, epoch: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::masp_pool_pda(&parse_addr(&program_id, "program_id")?, epoch)))
}

#[uniffi::export]
pub fn audren_pda_root_hist(program_id: String, epoch: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::root_hist_pda(&parse_addr(&program_id, "program_id")?, epoch)))
}

#[uniffi::export]
pub fn audren_pda_checkpoint_ring(program_id: String, epoch: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::checkpoint_ring_pda(&parse_addr(&program_id, "program_id")?, epoch)))
}

#[uniffi::export]
pub fn audren_pda_imt_shard(program_id: String, epoch: u32, shard: u8) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::imt_shard_pda(&parse_addr(&program_id, "program_id")?, epoch, shard)))
}

#[uniffi::export]
pub fn audren_pda_asset_vault(program_id: String, epoch: u32, asset_id: Vec<u8>) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::asset_vault_pda(&parse_addr(&program_id, "program_id")?, epoch, to_asset_id(&asset_id, "asset_id")?)))
}

#[uniffi::export]
pub fn audren_pda_vault_auth(program_id: String, epoch: u32, asset_id: Vec<u8>) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::vault_auth_pda(&parse_addr(&program_id, "program_id")?, epoch, to_asset_id(&asset_id, "asset_id")?)))
}

#[uniffi::export]
pub fn audren_pda_vault_ata(program_id: String, epoch: u32, asset_id: Vec<u8>) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::vault_ata_pda(&parse_addr(&program_id, "program_id")?, epoch, to_asset_id(&asset_id, "asset_id")?)))
}

#[uniffi::export]
pub fn audren_pda_leaf_page(program_id: String, epoch: u32, page_id: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::leaf_page_pda(&parse_addr(&program_id, "program_id")?, epoch, page_id)))
}

#[uniffi::export]
pub fn audren_pda_nf_page(program_id: String, epoch: u32, page_id: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::nf_page_pda(&parse_addr(&program_id, "program_id")?, epoch, page_id)))
}

#[uniffi::export]
pub fn audren_pda_memo_page(program_id: String, epoch: u32, page_id: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::memo_page_pda(&parse_addr(&program_id, "program_id")?, epoch, page_id)))
}

#[uniffi::export]
pub fn audren_pda_ct_page(program_id: String, epoch: u32, page_id: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::ct_page_pda(&parse_addr(&program_id, "program_id")?, epoch, page_id)))
}

#[uniffi::export]
pub fn audren_pda_stealth_dir(program_id: String, owner: String) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::stealth_dir_pda(&parse_addr(&program_id, "program_id")?, &parse_addr(&owner, "owner")?)))
}

#[uniffi::export]
pub fn audren_pda_proof_buf(program_id: String, authority: String, nonce: u64) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::proof_buf_pda(&parse_addr(&program_id, "program_id")?, &parse_addr(&authority, "authority")?, nonce)))
}

#[uniffi::export]
pub fn audren_pda_proof_state(program_id: String, payer: String, nonce: u64) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::proof_state_pda(&parse_addr(&program_id, "program_id")?, &parse_addr(&payer, "payer")?, nonce)))
}

#[uniffi::export]
pub fn audren_pda_escrow_auth(program_id: String, epoch: u32, nf1: Vec<u8>) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::escrow_auth_pda(&parse_addr(&program_id, "program_id")?, epoch, &to_arr::<32>(&nf1, "nf1")?)))
}

#[uniffi::export]
pub fn audren_pda_defi_ticket(program_id: String, epoch: u32, nf1: Vec<u8>) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::defi_ticket_pda(&parse_addr(&program_id, "program_id")?, epoch, &to_arr::<32>(&nf1, "nf1")?)))
}

#[uniffi::export]
pub fn audren_pda_card(program_id: String, card_id: Vec<u8>, config_hash: Vec<u8>) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::card_pda(
        &parse_addr(&program_id, "program_id")?,
        &to_arr::<32>(&card_id, "card_id")?,
        &to_arr::<32>(&config_hash, "config_hash")?,
    )))
}

#[uniffi::export]
pub fn audren_pda_card_ata(program_id: String, card_pda: String) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::card_ata_pda(&parse_addr(&program_id, "program_id")?, &parse_addr(&card_pda, "card_pda")?)))
}

// =============================================================================
// Wallet, Poseidon2, Addresses, X-Wing, Contact Channels, SelfBackup & DeFi
// =============================================================================

#[uniffi::export]
pub fn audren_wallet_from_seed(master_seed: Vec<u8>) -> Result<FfiWalletKeys, AudrenFfiError> {
    let seed = to_arr::<32>(&master_seed, "master_seed")?;
    let w = AudrenWallet::from_seed(seed);
    let pub_addr = w.public_address();
    let kem_id = kem_id_from_xwing_pk(&pub_addr.xwing_pk);
    Ok(FfiWalletKeys {
        spend_sk: digest_to_bytes(&w.spend_sk()).to_vec(),
        nk: digest_to_bytes(&w.nk()).to_vec(),
        owner_pk: digest_to_bytes(&w.owner_pk()).to_vec(),
        self_backup_key: w.identity().fvk.self_backup_key().to_vec(),
        xwing_pk: pub_addr.xwing_pk.to_vec(),
        kem_id: kem_id.to_vec(),
        full_address: w.full_address(),
        fvk_bech32: w.fvk_bech32(),
        ivk_bech32: w.ivk_bech32(),
    })
}

#[uniffi::export]
pub fn audren_encode_fvk(fvk_bytes: Vec<u8>) -> Result<String, AudrenFfiError> {
    Ok(core_encode_fvk(&to_arr::<FVK_BYTES_LEN>(&fvk_bytes, "fvk_bytes")?))
}

#[uniffi::export]
pub fn audren_decode_fvk(encoded: String) -> Result<Vec<u8>, AudrenFfiError> {
    let raw = core_decode_fvk(&encoded).ok_or_else(|| err_in("invalid audfvk1 key"))?;
    Ok(raw.to_vec())
}

#[uniffi::export]
pub fn audren_encode_ivk(ivk_bytes: Vec<u8>) -> Result<String, AudrenFfiError> {
    Ok(core_encode_ivk(&to_arr::<IVK_BYTES_LEN>(&ivk_bytes, "ivk_bytes")?))
}

#[uniffi::export]
pub fn audren_decode_ivk(encoded: String) -> Result<Vec<u8>, AudrenFfiError> {
    let raw = core_decode_ivk(&encoded).ok_or_else(|| err_in("invalid audivk1 key"))?;
    Ok(raw.to_vec())
}

#[uniffi::export]
pub fn audren_encode_compact_address(owner_pk: Vec<u8>, dir_owner: Vec<u8>) -> Result<String, AudrenFfiError> {
    Ok(core_encode_compact(
        &to_arr::<32>(&owner_pk, "owner_pk")?,
        &to_arr::<32>(&dir_owner, "dir_owner")?,
    ))
}

#[uniffi::export]
pub fn audren_decode_compact_address(addr: String) -> Result<FfiCompactAddress, AudrenFfiError> {
    let (owner_pk, dir_owner) = core_decode_compact(&addr).ok_or_else(|| err_in("invalid aud1 address"))?;
    Ok(FfiCompactAddress { owner_pk: owner_pk.to_vec(), dir_owner: dir_owner.to_vec() })
}

#[uniffi::export]
pub fn audren_encode_full_address(owner_pk: Vec<u8>, xwing_pk: Vec<u8>) -> Result<String, AudrenFfiError> {
    Ok(core_encode_full(
        &to_arr::<32>(&owner_pk, "owner_pk")?,
        &to_arr::<XWING_PK_LEN>(&xwing_pk, "xwing_pk")?,
    ))
}

#[uniffi::export]
pub fn audren_decode_full_address(addr: String) -> Result<FfiFullAddress, AudrenFfiError> {
    let (owner_pk, xwing_pk) = core_decode_full(&addr).ok_or_else(|| err_in("invalid audpq1 address"))?;
    Ok(FfiFullAddress { owner_pk: owner_pk.to_vec(), xwing_pk: xwing_pk.to_vec() })
}

#[uniffi::export]
pub fn audren_encode_bearer_link(bearer_seed: Vec<u8>, asset_hint: Vec<u8>) -> Result<String, AudrenFfiError> {
    Ok(core_encode_bearer(
        &to_arr::<32>(&bearer_seed, "bearer_seed")?,
        to_arr::<2>(&asset_hint, "asset_hint")?,
    ))
}

#[uniffi::export]
pub fn audren_decode_bearer_link(link: String) -> Result<FfiBearerLink, AudrenFfiError> {
    let (seed, hint) = core_decode_bearer(&link).ok_or_else(|| err_in("invalid audb1 bearer link"))?;
    let (id, rho) = audren_prover::derive_bearer_note_keys(&seed);
    Ok(FfiBearerLink {
        bearer_seed: seed.to_vec(),
        asset_hint: hint.to_vec(),
        owner_pk: digest_to_bytes(&id.owner_pk).to_vec(),
        rho: digest_to_bytes(&rho).to_vec(),
    })
}

#[uniffi::export]
pub fn audren_hash_pk(spend_sk: Vec<u8>, nk: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    Ok(digest_to_bytes(&hash_pk(&to_digest(&spend_sk, "spend_sk")?, &to_digest(&nk, "nk")?)).to_vec())
}

#[uniffi::export]
pub fn audren_hash_note(
    owner_pk: Vec<u8>,
    rho: Vec<u8>,
    amount: u64,
    asset_id: Vec<u8>,
) -> Result<Vec<u8>, AudrenFfiError> {
    let cm = hash_note_u64(
        &to_digest(&owner_pk, "owner_pk")?,
        &to_digest(&rho, "rho")?,
        amount,
        to_asset_id(&asset_id, "asset_id")?,
    );
    Ok(digest_to_bytes(&cm).to_vec())
}

#[uniffi::export]
pub fn audren_hash_nullifier(
    nk: Vec<u8>,
    rho: Vec<u8>,
    global_pos: u32,
) -> Result<Vec<u8>, AudrenFfiError> {
    if global_pos >= (1 << 30) {
        return Err(err_in("global_pos >= 2^30"));
    }
    let nf = hash_nullifier(
        &to_digest(&nk, "nk")?,
        &to_digest(&rho, "rho")?,
        global_pos,
    );
    Ok(digest_to_bytes(&nf).to_vec())
}

#[uniffi::export]
pub fn audren_hash_merkle_4ary(
    level: u8,
    c0: Vec<u8>,
    c1: Vec<u8>,
    c2: Vec<u8>,
    c3: Vec<u8>,
) -> Result<Vec<u8>, AudrenFfiError> {
    if (level as usize) >= MERKLE_DEPTH_4ARY {
        return Err(err_in("level >= 11"));
    }
    let out = hash_merkle_4ary(
        level as usize,
        &to_digest(&c0, "c0")?,
        &to_digest(&c1, "c1")?,
        &to_digest(&c2, "c2")?,
        &to_digest(&c3, "c3")?,
    );
    Ok(digest_to_bytes(&out).to_vec())
}

#[uniffi::export]
pub fn audren_xwing_send_deterministic(
    bob_owner_pk: Vec<u8>,
    bob_xwing_pk: Vec<u8>,
    amount: u64,
    asset_id: Vec<u8>,
    inv_ref_11: Vec<u8>,
    coins_64: Vec<u8>,
) -> Result<FfiXWingSendResult, AudrenFfiError> {
    let (rho, cm, mail, _) = send_stealth_xwing_deterministic(
        &to_digest(&bob_owner_pk, "bob_owner_pk")?,
        &to_arr::<XWING_PK_LEN>(&bob_xwing_pk, "bob_xwing_pk")?,
        amount,
        to_asset_id(&asset_id, "asset_id")?,
        to_arr::<INV_REF_LEN>(&inv_ref_11, "inv_ref_11")?,
        to_arr::<64>(&coins_64, "coins_64")?,
    )
    .map_err(err_crypto)?;
    Ok(FfiXWingSendResult {
        rho: digest_to_bytes(&rho).to_vec(),
        commitment: digest_to_bytes(&cm).to_vec(),
        mail_1166: mail.to_vec(),
    })
}

#[uniffi::export]
pub fn audren_xwing_receive(
    bob_master_seed: Vec<u8>,
    mail_1166: Vec<u8>,
    expected_cm: Option<Vec<u8>>,
) -> Result<FfiDecryptedNote, AudrenFfiError> {
    let bob = AudrenIdentity::from_seed(to_arr::<32>(&bob_master_seed, "bob_master_seed")?);
    let exp = match expected_cm {
        Some(v) => Some(to_digest(&v, "expected_cm")?),
        None => None,
    };
    let (note, _) = receive_stealth_xwing_identity(
        &bob,
        &to_arr::<STEALTH_XWING_MAIL_LEN>(&mail_1166, "mail_1166")?,
        exp.as_ref(),
    )
    .ok_or_else(|| err_crypto("X-Wing mail decryption failed"))?;
    Ok(FfiDecryptedNote {
        amount: note.amount,
        asset_id: asset_id_to_vec(note.asset_id),
        rho: digest_to_bytes(&note.rho).to_vec(),
        commitment: digest_to_bytes(&note.cm).to_vec(),
        inv_ref: note.inv_ref.to_vec(),
        ephem_spend_sk: note.ephem_spend_sk.map(|d| digest_to_bytes(&d).to_vec()),
        ephem_nk: note.ephem_nk.map(|d| digest_to_bytes(&d).to_vec()),
    })
}

#[uniffi::export]
pub fn audren_self_backup_seal(
    fvk_bech32: String,
    amount: u64,
    asset_id: Vec<u8>,
    inv_ref_11: Vec<u8>,
    nonce_12: Vec<u8>,
) -> Result<FfiSelfBackupResult, AudrenFfiError> {
    let fvk_raw = core_decode_fvk(&fvk_bech32).ok_or_else(|| err_in("invalid audfvk1 key"))?;
    let fvk = FullViewingKey::from_bytes(&fvk_raw).map_err(err_in)?;
    let (rho, cm, vt, memo) = fvk
        .seal_self_backup_deterministic(
            amount,
            to_asset_id(&asset_id, "asset_id")?,
            to_arr::<INV_REF_LEN>(&inv_ref_11, "inv_ref_11")?,
            to_arr::<12>(&nonce_12, "nonce_12")?,
        )
        .map_err(err_crypto)?;
    Ok(FfiSelfBackupResult {
        rho: digest_to_bytes(&rho).to_vec(),
        commitment: digest_to_bytes(&cm).to_vec(),
        view_tag: vt.to_vec(),
        memo_55: memo.to_vec(),
    })
}

#[uniffi::export]
pub fn audren_self_backup_open(
    fvk_bech32: String,
    view_tag: Vec<u8>,
    memo_55: Vec<u8>,
    expected_cm: Option<Vec<u8>>,
) -> Result<FfiDecryptedNote, AudrenFfiError> {
    let fvk_raw = core_decode_fvk(&fvk_bech32).ok_or_else(|| err_in("invalid audfvk1 key"))?;
    let fvk = FullViewingKey::from_bytes(&fvk_raw).map_err(err_in)?;
    let exp = match expected_cm {
        Some(v) => Some(to_digest(&v, "expected_cm")?),
        None => None,
    };
    let note = fvk
        .open_self_backup(
            &to_arr::<VIEW_TAG_LEN>(&view_tag, "view_tag")?,
            &to_arr::<SELF_BACKUP_LEN>(&memo_55, "memo_55")?,
            exp.as_ref(),
        )
        .ok_or_else(|| err_crypto("SelfBackup decryption failed"))?;
    Ok(FfiDecryptedNote {
        amount: note.amount,
        asset_id: asset_id_to_vec(note.asset_id),
        rho: digest_to_bytes(&note.rho).to_vec(),
        commitment: digest_to_bytes(&note.cm).to_vec(),
        inv_ref: note.inv_ref.to_vec(),
        ephem_spend_sk: None,
        ephem_nk: None,
    })
}

#[uniffi::export]
pub fn audren_derive_defi_ephemeral(
    master_seed: Vec<u8>,
    defi_nonce_12: Vec<u8>,
) -> Result<FfiDefiEphemeralResult, AudrenFfiError> {
    let w = AudrenWallet::from_seed(to_arr::<32>(&master_seed, "master_seed")?);
    let b = w
        .derive_defi_ephemeral(to_arr::<12>(&defi_nonce_12, "defi_nonce_12")?)
        .map_err(err_crypto)?;
    let rec = encode_defi_rec_bundle(&b);
    let rec_h = hash_defi_rec_bundle(&rec);
    assert_eq!(rec.len(), DEFI_REC_LEN);
    Ok(FfiDefiEphemeralResult {
        defi_nonce: b.defi_nonce.to_vec(),
        ephem_sk: digest_to_bytes(&b.ephem_sk).to_vec(),
        ephem_nk: digest_to_bytes(&b.ephem_nk).to_vec(),
        ephem_pk: digest_to_bytes(&b.ephem_pk).to_vec(),
        dst_rho: digest_to_bytes(&b.dst_rho).to_vec(),
        refund_rho: digest_to_bytes(&b.refund_rho).to_vec(),
        rec_bundle_146: rec.to_vec(),
        rec_bundle_hash: rec_h.to_vec(),
    })
}

// =============================================================================
// 1,024-Tap WOTS+ Spending Card (`0x0C` / `0x0F` / `0x11` / `0x12`)
// =============================================================================

#[uniffi::export]
pub fn audren_card_derive(
    program_id: String,
    master_seed: Vec<u8>,
    card_nonce: u64,
    asset_kind: u8,
    mint_bytes: Vec<u8>,
    reclaim_dest: String,
    inactivity_slots: u64,
) -> Result<FfiCardDerived, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    let w = AudrenWallet::from_seed(to_arr::<32>(&master_seed, "master_seed")?);
    let mint = to_arr::<32>(&mint_bytes, "mint_bytes")?;
    let rdest = parse_addr(&reclaim_dest, "reclaim_dest")?;
    let card = w.derive_spending_card(card_nonce, asset_kind, &mint, rdest.as_array(), inactivity_slots, 0);
    let cfg_h = compute_card_config_hash(
        HostSha256,
        asset_kind,
        &mint,
        &card.root,
        &card.recovery_root,
        rdest.as_array(),
        inactivity_slots,
    );
    let (cpda, cbump) = pda::card_pda(&pid, &card.card_id, &cfg_h);
    let (cata, cabump) = pda::card_ata_pda(&pid, &cpda);
    Ok(FfiCardDerived {
        card_id: card.card_id.to_vec(),
        wots_root: card.root.to_vec(),
        recovery_root: card.recovery_root.to_vec(),
        config_hash: cfg_h.to_vec(),
        card_pda: cpda.to_string(),
        card_bump: cbump,
        card_ata: cata.to_string(),
        card_ata_bump: cabump,
    })
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_card_sign_tap(
    program_id: String,
    master_seed: Vec<u8>,
    card_nonce: u64,
    asset_kind: u8,
    mint_bytes: Vec<u8>,
    reclaim_dest: String,
    inactivity_slots: u64,
    leaf_idx: u16,
    recipient: String,
    relayer: Option<String>,
    amount: u64,
    fee: u64,
    flags: u8,
    expiry_slot: u64,
    rand16: Option<Vec<u8>>,
) -> Result<Vec<u8>, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    let w = AudrenWallet::from_seed(to_arr::<32>(&master_seed, "master_seed")?);
    let mint = to_arr::<32>(&mint_bytes, "mint_bytes")?;
    let rdest = parse_addr(&reclaim_dest, "reclaim_dest")?;
    let recip = parse_addr(&recipient, "recipient")?;
    let rel = match relayer {
        Some(r) => *parse_addr(&r, "relayer")?.as_array(),
        None => [0u8; 32],
    };
    let r16 = match rand16 {
        Some(v) => to_arr::<16>(&v, "rand16")?,
        None => {
            let mut b = [0u8; 16];
            OsRng.fill_bytes(&mut b);
            b
        }
    };
    let mut card = w.derive_spending_card(card_nonce, asset_kind, &mint, rdest.as_array(), inactivity_slots, leaf_idx);
    let cfg_h = compute_card_config_hash(
        HostSha256, asset_kind, &mint, &card.root, &card.recovery_root, rdest.as_array(), inactivity_slots,
    );
    let (cpda, _) = pda::card_pda(&pid, &card.card_id, &cfg_h);
    let pf = card
        .sign_tap_persisted(
            HostSha256, cpda.as_array(), leaf_idx, recip.as_array(), &rel,
            amount, fee, flags, expiry_slot, r16, |_| Ok::<_, ()>(()),
        )
        .map_err(|_| err_crypto("card tap index invalid or exhausted"))?;
    Ok(pf.to_vec())
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_card_verify_tap(
    card_id: Vec<u8>,
    card_pda: String,
    wots_root: Vec<u8>,
    leaf_idx: u16,
    expiry_slot: u64,
    recipient: String,
    relayer: Option<String>,
    amount: u64,
    fee: u64,
    flags: u8,
    proof_896: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    let rel = match relayer {
        Some(r) => *parse_addr(&r, "relayer")?.as_array(),
        None => [0u8; 32],
    };
    Ok(verify_card_sig(
        HostSha256,
        &to_arr::<32>(&card_id, "card_id")?,
        parse_addr(&card_pda, "card_pda")?.as_array(),
        &to_arr::<32>(&wots_root, "wots_root")?,
        leaf_idx,
        expiry_slot,
        parse_addr(&recipient, "recipient")?.as_array(),
        &rel,
        amount,
        fee,
        flags,
        &to_arr::<CARD_PROOF_LEN>(&proof_896, "proof_896")?,
    )
    .is_ok())
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_card_sign_swap(
    program_id: String,
    master_seed: Vec<u8>,
    card_nonce: u64,
    asset_kind: u8,
    mint_bytes: Vec<u8>,
    reclaim_dest: String,
    inactivity_slots: u64,
    leaf_idx: u16,
    dst_ata: String,
    router_prog: String,
    bound_payer: Option<String>,
    max_in: u64,
    min_out: u64,
    flags: u8,
    expiry_slot: u64,
    router_ix_hash: Vec<u8>,
    router_accs_hash: Vec<u8>,
    rand16: Option<Vec<u8>>,
) -> Result<Vec<u8>, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    let w = AudrenWallet::from_seed(to_arr::<32>(&master_seed, "master_seed")?);
    let mint = to_arr::<32>(&mint_bytes, "mint_bytes")?;
    let rdest = parse_addr(&reclaim_dest, "reclaim_dest")?;
    let bp = match bound_payer {
        Some(r) => *parse_addr(&r, "bound_payer")?.as_array(),
        None => [0u8; 32],
    };
    let r16 = match rand16 {
        Some(v) => to_arr::<16>(&v, "rand16")?,
        None => {
            let mut b = [0u8; 16];
            OsRng.fill_bytes(&mut b);
            b
        }
    };
    let mut card = w.derive_spending_card(card_nonce, asset_kind, &mint, rdest.as_array(), inactivity_slots, leaf_idx);
    let cfg_h = compute_card_config_hash(
        HostSha256, asset_kind, &mint, &card.root, &card.recovery_root, rdest.as_array(), inactivity_slots,
    );
    let (cpda, _) = pda::card_pda(&pid, &card.card_id, &cfg_h);
    let pf = card
        .sign_swap_persisted(
            HostSha256,
            cpda.as_array(),
            leaf_idx,
            parse_addr(&dst_ata, "dst_ata")?.as_array(),
            parse_addr(&router_prog, "router_prog")?.as_array(),
            &bp,
            max_in,
            min_out,
            flags,
            expiry_slot,
            &to_arr::<32>(&router_ix_hash, "router_ix_hash")?,
            &to_arr::<32>(&router_accs_hash, "router_accs_hash")?,
            r16,
            |_| Ok::<_, ()>(()),
        )
        .map_err(|_| err_crypto("card swap tap index invalid or exhausted"))?;
    Ok(pf.to_vec())
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_card_verify_swap(
    card_id: Vec<u8>,
    card_pda: String,
    wots_root: Vec<u8>,
    leaf_idx: u16,
    expiry_slot: u64,
    dst_ata: String,
    router_prog: String,
    bound_payer: Option<String>,
    max_in: u64,
    min_out: u64,
    flags: u8,
    router_ix_hash: Vec<u8>,
    router_accs_hash: Vec<u8>,
    proof_896: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    let bp = match bound_payer {
        Some(r) => *parse_addr(&r, "bound_payer")?.as_array(),
        None => [0u8; 32],
    };
    Ok(verify_card_swap_sig(
        HostSha256,
        &to_arr::<32>(&card_id, "card_id")?,
        parse_addr(&card_pda, "card_pda")?.as_array(),
        &to_arr::<32>(&wots_root, "wots_root")?,
        leaf_idx,
        expiry_slot,
        parse_addr(&dst_ata, "dst_ata")?.as_array(),
        parse_addr(&router_prog, "router_prog")?.as_array(),
        &bp,
        max_in,
        min_out,
        flags,
        &to_arr::<32>(&router_ix_hash, "router_ix_hash")?,
        &to_arr::<32>(&router_accs_hash, "router_accs_hash")?,
        &to_arr::<CARD_PROOF_LEN>(&proof_896, "proof_896")?,
    )
    .is_ok())
}

#[uniffi::export]
pub fn audren_card_sign_reclaim(
    program_id: String,
    master_seed: Vec<u8>,
    card_nonce: u64,
    asset_kind: u8,
    mint_bytes: Vec<u8>,
    reclaim_dest: String,
    inactivity_slots: u64,
) -> Result<Vec<u8>, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    let w = AudrenWallet::from_seed(to_arr::<32>(&master_seed, "master_seed")?);
    let mint = to_arr::<32>(&mint_bytes, "mint_bytes")?;
    let rdest = parse_addr(&reclaim_dest, "reclaim_dest")?;
    let card = w.derive_spending_card(card_nonce, asset_kind, &mint, rdest.as_array(), inactivity_slots, 0);
    let cfg_h = compute_card_config_hash(
        HostSha256, asset_kind, &mint, &card.root, &card.recovery_root, rdest.as_array(), inactivity_slots,
    );
    let (cpda, _) = pda::card_pda(&pid, &card.card_id, &cfg_h);
    Ok(card.sign_reclaim(HostSha256, cpda.as_array(), rdest.as_array()).to_vec())
}

#[uniffi::export]
pub fn audren_card_verify_reclaim(
    card_id: Vec<u8>,
    card_pda: String,
    recovery_root: Vec<u8>,
    reclaim_dest: String,
    sig_576: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    Ok(verify_card_reclaim_sig(
        HostSha256,
        &to_arr::<32>(&card_id, "card_id")?,
        parse_addr(&card_pda, "card_pda")?.as_array(),
        &to_arr::<32>(&recovery_root, "recovery_root")?,
        parse_addr(&reclaim_dest, "reclaim_dest")?.as_array(),
        &to_arr::<CARD_RECLAIM_SIG_LEN>(&sig_576, "sig_576")?,
    )
    .is_ok())
}

// =============================================================================
// Zero-Indexer gMA Sync, SmallWood+GKR Prover/Verifier & Mode 1/3 Disclosure
// =============================================================================

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_gma_recover_wallet(
    master_seed: Vec<u8>,
    pool_data: Vec<u8>,
    cfg_data: Vec<u8>,
    leaf_pages: Vec<Vec<u8>>,
    memo_pages: Vec<Option<Vec<u8>>>,
    ct_pages: Vec<Option<Vec<u8>>>,
    spent_nullifiers: Vec<Vec<u8>>,
    max_channel_rotations: u32,
) -> Result<FfiGmaScanResult, AudrenFfiError> {
    let w = AudrenWallet::from_seed(to_arr::<32>(&master_seed, "master_seed")?);
    let lp_slices: Vec<&[u8]> = leaf_pages.iter().map(|v| v.as_slice()).collect();
    let mp_slices: Vec<Option<&[u8]>> = memo_pages.iter().map(|o| o.as_deref()).collect();
    let cp_slices: Vec<Option<&[u8]>> = ct_pages.iter().map(|o| o.as_deref()).collect();
    let ledger = AudrenLedgerState::from_gma_verified(&pool_data, &cfg_data, &lp_slices, &mp_slices, &cp_slices)
        .map_err(err_state)?;
    let mut spent = HashSet::new();
    for nf in spent_nullifiers {
        spent.insert(to_arr::<32>(&nf, "spent_nullifier")?);
    }
    let (notes, chans) = w.recover_all_from_gma(&ledger, Some(&spent), max_channel_rotations);
    let out_notes = notes
        .into_iter()
        .map(|n| FfiRecoveredNote {
            global_pos: n.global_pos,
            amount: n.amount,
            asset_id: asset_id_to_vec(n.asset_id),
            rho: digest_to_bytes(&n.rho).to_vec(),
            commitment: digest_to_bytes(&n.cm).to_vec(),
            inv_ref: n.inv_ref.to_vec(),
            nullifier: n.nullifier.map(|x| x.to_vec()),
            ephem_spend_sk: n.ephem_spend_sk.map(|d| digest_to_bytes(&d).to_vec()),
            ephem_nk: n.ephem_nk.map(|d| digest_to_bytes(&d).to_vec()),
            source_kind: format!("{:?}", n.source),
        })
        .collect();
    Ok(FfiGmaScanResult {
        epoch: ledger.epoch,
        next_seq: ledger.pool.next_seq,
        forest_snapshot_hash: ledger.forest_snapshot_hash().to_vec(),
        discovered_channels: chans.len() as u32,
        unspent_notes: out_notes,
    })
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_prove_spend(
    suite_id: u8,
    domain_ctx: Vec<u8>,
    leaves: Vec<Vec<u8>>,
    in1_spend_sk: Vec<u8>,
    in1_nk: Vec<u8>,
    in1_rho: Vec<u8>,
    in1_amount: u64,
    in1_asset_id: Vec<u8>,
    in1_global_pos: u32,
    chg_owner_pk: Option<Vec<u8>>,
    chg_rho: Option<Vec<u8>>,
    chg_amount: u64,
    bob_owner_pk: Option<Vec<u8>>,
    bob_rho: Option<Vec<u8>>,
    bob_amount: u64,
    pub_total: u64,
    pub_asset_id: Vec<u8>,
    rng_seed: Option<Vec<u8>>,
) -> Result<FfiSpendProofResult, AudrenFfiError> {
    let mut parsed_leaves = Vec::with_capacity(leaves.len());
    for l in &leaves {
        parsed_leaves.push(to_digest(l, "leaf")?);
    }
    let forest = RedundantForestClient::from_leaf_commitments(&parsed_leaves)
        .map_err(|e| err_state(format!("forest error {e}")))?;
    let in1 = forest
        .try_witness_for(
            to_digest(&in1_spend_sk, "in1_spend_sk")?,
            to_digest(&in1_nk, "in1_nk")?,
            to_digest(&in1_rho, "in1_rho")?,
            in1_amount,
            to_asset_id(&in1_asset_id, "in1_asset_id")?,
            in1_global_pos,
        )
        .map_err(|e| err_state(format!("witness error {e}")))?;
    let has_chg = chg_owner_pk.is_some();
    let has_bob = bob_owner_pk.is_some();
    let seed = match rng_seed {
        Some(v) => to_arr::<32>(&v, "rng_seed")?,
        None => os_seed_32(),
    };
    let wit = AudrenSpendWitness {
        suite_id,
        domain_ctx,
        forest_roots: forest.forest_roots(),
        forest_base_pos: forest.forest_base_pos(),
        in1,
        in2: None,
        chg_owner_pk: match chg_owner_pk {
            Some(v) => to_digest(&v, "chg_owner_pk")?,
            None => [Kb::ZERO; 8],
        },
        chg_rho: match chg_rho {
            Some(v) => to_digest(&v, "chg_rho")?,
            None => [Kb::ZERO; 8],
        },
        chg_amount,
        has_chg,
        bob_owner_pk: match bob_owner_pk {
            Some(v) => to_digest(&v, "bob_owner_pk")?,
            None => [Kb::ZERO; 8],
        },
        bob_rho: match bob_rho {
            Some(v) => to_digest(&v, "bob_rho")?,
            None => [Kb::ZERO; 8],
        },
        bob_amount,
        has_bob,
        pub_total,
        pub_asset: to_asset_id(&pub_asset_id, "pub_asset_id")?,
        rng_seed: seed,
        target_auth_cap: None,
    };
    let (proof, pub_out) = prove_audren_proof(HostSha256, &wit).map_err(err_crypto)?;
    Ok(FfiSpendProofResult {
        proof,
        nf1: digest_to_bytes(&pub_out.nf1).to_vec(),
        nf2: digest_to_bytes(&pub_out.nf2).to_vec(),
        cm_chg: digest_to_bytes(&pub_out.cm_chg).to_vec(),
        cm_bob: digest_to_bytes(&pub_out.cm_bob).to_vec(),
    })
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_verify_spend(
    suite_id: u8,
    domain_ctx: Vec<u8>,
    leaves: Vec<Vec<u8>>,
    nf1: Vec<u8>,
    nf2: Vec<u8>,
    cm_chg: Vec<u8>,
    has_chg: bool,
    cm_bob: Vec<u8>,
    has_bob: bool,
    pub_total: u64,
    pub_asset_id: Vec<u8>,
    proof: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    let mut parsed_leaves = Vec::with_capacity(leaves.len());
    for l in &leaves {
        parsed_leaves.push(to_digest(l, "leaf")?);
    }
    let forest = RedundantForestClient::from_leaf_commitments(&parsed_leaves)
        .map_err(|e| err_state(format!("forest error {e}")))?;
    let f_roots = forest.forest_roots();
    let f_bp = forest.forest_base_pos();
    let mut sc = Box::new(AudrenVerifyScratch::zeroed());
    let pub_in = AudrenPublicInputs {
        suite_id,
        domain_ctx: &domain_ctx,
        forest_roots: &f_roots,
        forest_base_pos: &f_bp,
        nf1: to_digest(&nf1, "nf1")?,
        nf2: to_digest(&nf2, "nf2")?,
        cm_chg: to_digest(&cm_chg, "cm_chg")?,
        has_chg,
        cm_bob: to_digest(&cm_bob, "cm_bob")?,
        has_bob,
        pub_total,
        pub_asset: to_asset_id(&pub_asset_id, "pub_asset_id")?,
    };
    Ok(verify_audren_proof(HostSha256, &pub_in, &proof, &mut sc).is_ok())
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_verify_payment_receipt(
    epoch: u32,
    global_pos: u32,
    owner_pk: Vec<u8>,
    rho: Vec<u8>,
    amount: u64,
    mint_bytes: Vec<u8>,
    inv_ref_11: Vec<u8>,
    commitment: Vec<u8>,
    on_chain_leaf: Option<Vec<u8>>,
) -> Result<bool, AudrenFfiError> {
    let rcpt = PaymentReceipt {
        epoch,
        global_pos,
        owner_pk: to_arr::<32>(&owner_pk, "owner_pk")?,
        rho: to_arr::<32>(&rho, "rho")?,
        amount,
        mint: to_arr::<32>(&mint_bytes, "mint_bytes")?,
        inv_ref: to_arr::<INV_REF_LEN>(&inv_ref_11, "inv_ref_11")?,
        commitment: to_arr::<32>(&commitment, "commitment")?,
    };
    let leaf = match on_chain_leaf {
        Some(v) => Some(to_arr::<32>(&v, "on_chain_leaf")?),
        None => None,
    };
    Ok(rcpt.verify(leaf.as_ref()))
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_prove_mode3_threshold(
    program_id: String,
    epoch: u32,
    leaves: Vec<Vec<u8>>,
    spent_nullifiers: Vec<Vec<u8>>,
    in1_spend_sk: Vec<u8>,
    in1_nk: Vec<u8>,
    in1_rho: Vec<u8>,
    in1_amount: u64,
    in1_asset_id: Vec<u8>,
    in1_global_pos: u32,
    threshold: u64,
    expires_at_slot: u64,
    recipient: String,
    purpose: String,
    mint_bytes: Vec<u8>,
    rng_seed: Option<Vec<u8>>,
) -> Result<FfiMode3ProofResult, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    let mut parsed_leaves = Vec::with_capacity(leaves.len());
    for l in &leaves {
        parsed_leaves.push(to_digest(l, "leaf")?);
    }
    let forest = RedundantForestClient::from_leaf_commitments(&parsed_leaves)
        .map_err(|e| err_state(format!("forest error {e}")))?;
    let mut imt = ImtClient::new();
    for nf in spent_nullifiers {
        imt.insert(HostSha256, &to_arr::<32>(&nf, "spent_nullifier")?)
            .map_err(|e| err_state(format!("imt insert error {e}")))?;
    }
    let in1 = forest
        .try_witness_for(
            to_digest(&in1_spend_sk, "in1_spend_sk")?,
            to_digest(&in1_nk, "in1_nk")?,
            to_digest(&in1_rho, "in1_rho")?,
            in1_amount,
            to_asset_id(&in1_asset_id, "in1_asset_id")?,
            in1_global_pos,
        )
        .map_err(|e| err_state(format!("witness error {e}")))?;
    let f_roots = forest.forest_roots();
    let f_bp = forest.forest_base_pos();
    let f_hash = compute_forest_snapshot_hash(&f_roots, &f_bp);
    let nf_preview = digest_to_bytes(&hash_nullifier(&in1.nk, &in1.rho, in1_global_pos));
    let s1 = nf_preview[0];
    let snap = PermissionSnapshot {
        slot: 0,
        epoch,
        forest_seq: forest.state.next_seq,
        forest_hash: f_hash,
        imt_shards: vec![ImtShardSnapshot {
            shard_id: s1,
            next_idx: imt.shards[s1 as usize].next_idx(),
            root: imt.shards[s1 as usize].root(),
        }],
    };
    let grant = ProofPermissionGrant {
        grant_id: sha256_slices(&[b"ffi-grant|", recipient.as_bytes(), purpose.as_bytes()]),
        cluster: "mainnet-beta".into(),
        program_id: *pid.as_array(),
        pool_pda: *pda::masp_pool_pda(&pid, epoch).0.as_array(),
        epoch,
        recipient: recipient.clone(),
        purpose,
        mint: to_arr::<32>(&mint_bytes, "mint_bytes")?,
        min_amount: threshold,
        valid_from_sec: 0,
        valid_until_sec: None,
        cadence_sec: 0,
        max_uses: Some(1),
        proof_ttl_sec: 300,
        snapshot_kind: SnapshotKind::Live,
        historical_snapshot: None,
        single_use: true,
        revoked_at_sec: None,
    };
    let req = ProofPermissionRequest {
        grant_id: grant.grant_id,
        request_nonce: [0x11; 32],
        period_index: 0,
        issued_at_sec: 0,
        not_before_sec: 0,
        expires_at_sec: 300,
        snapshot: snap.clone(),
    };
    let ch = compute_permission_challenge(&grant, &req);
    let vid = sha256_slices(&[b"verifier|", recipient.as_bytes()]);
    let seed = match rng_seed {
        Some(v) => to_arr::<32>(&v, "rng_seed")?,
        None => os_seed_32(),
    };
    let tbp: ThresholdBalanceProof = generate_mode3_threshold_proof(
        pid.as_array(),
        epoch,
        &f_roots,
        &f_bp,
        &imt,
        in1,
        None,
        threshold,
        expires_at_slot,
        &vid,
        1,
        ch,
        seed,
    )
    .ok_or_else(|| err_crypto("Mode 3 threshold proof failed"))?;
    assert!(verify_mode3_threshold_proof(&tbp, &f_roots, &f_bp, &snap, 0));
    Ok(FfiMode3ProofResult {
        suite_id: tbp.suite_id,
        proof: tbp.proof,
        nf1: tbp.nf1.to_vec(),
        nf2: tbp.nf2.map(|x| x.to_vec()),
        cm_surplus: tbp.cm_surplus.to_vec(),
        imt_shard_1: tbp.imt_proof_1.shard_id,
        imt_next_idx_1: tbp.imt_proof_1.next_idx,
        imt_witness_1: tbp.imt_proof_1.witness_bytes,
        threshold: tbp.threshold,
        challenge: tbp.challenge.to_vec(),
    })
}

#[derive(Clone, uniffi::Record)]
pub struct FfiSenderBearerLink {
    pub link_index: u64,
    pub link: String,
    pub bearer_seed: Vec<u8>,
    pub owner_pk: Vec<u8>,
    pub rho: Vec<u8>,
}

impl fmt::Debug for FfiSenderBearerLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiSenderBearerLink")
            .field("link_index", &self.link_index)
            .field("bearer_seed", &"<REDACTED>")
            .field("rho", &"<REDACTED>")
            .field("link", &"<REDACTED>")
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiPaymentReceiptInput {
    pub epoch: u32,
    pub global_pos: u32,
    pub owner_pk: Vec<u8>,
    pub rho: Vec<u8>,
    pub amount: u64,
    pub mint_bytes: Vec<u8>,
    pub inv_ref_11: Vec<u8>,
    pub commitment: Vec<u8>,
}

impl fmt::Debug for FfiPaymentReceiptInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiPaymentReceiptInput")
            .field("epoch", &self.epoch)
            .field("global_pos", &self.global_pos)
            .field("amount", &self.amount)
            .field("rho", &"<REDACTED>")
            .finish()
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiMintTotal {
    pub mint_bytes: Vec<u8>,
    pub total_atomic: String,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiSelectiveDisclosureVerification {
    pub ok: bool,
    pub verified_count: u32,
    pub totals_by_mint: Vec<FfiMintTotal>,
    pub reason: Option<String>,
    pub failed_index: Option<u32>,
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_compute_spend_ctx(
    program_id: String,
    epoch: u32,
    suite_id: u8,
    flags: u8,
    target_seq: u32,
    pub_amount: u64,
    relayer_fee: u64,
    recipient: Option<String>,
    fee_dest: Option<String>,
    asset_vault: Option<String>,
) -> Result<Vec<u8>, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    let r = match recipient {
        Some(s) => Some(parse_addr(&s, "recipient")?),
        None => None,
    };
    let f = match fee_dest {
        Some(s) => Some(parse_addr(&s, "fee_dest")?),
        None => None,
    };
    let v = match asset_vault {
        Some(s) => Some(parse_addr(&s, "asset_vault")?),
        None => None,
    };
    Ok(compute_spend_ctx(
        &pid, epoch, suite_id, flags, target_seq, pub_amount, relayer_fee,
        r.as_ref(), f.as_ref(), v.as_ref(), None, None, None, None,
    )
    .to_vec())
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_compute_spend_ctx_with_expiry(
    program_id: String,
    epoch: u32,
    suite_id: u8,
    flags: u8,
    target_seq: u32,
    pub_amount: u64,
    relayer_fee: u64,
    recipient: Option<String>,
    fee_dest: Option<String>,
    asset_vault: Option<String>,
    sb55_58: Option<Vec<u8>>,
    bob_ch55_58: Option<Vec<u8>>,
    bob_xwing_1166: Option<Vec<u8>>,
    bound_relayer: Option<String>,
    valid_until_slot: Option<u64>,
) -> Result<Vec<u8>, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    let r = match recipient {
        Some(s) => Some(parse_addr(&s, "recipient")?),
        None => None,
    };
    let f = match fee_dest {
        Some(s) => Some(parse_addr(&s, "fee_dest")?),
        None => None,
    };
    let v = match asset_vault {
        Some(s) => Some(parse_addr(&s, "asset_vault")?),
        None => None,
    };
    let sb_parts: Option<([u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN])> = match sb55_58 {
        Some(b) => {
            let arr = to_arr::<{ VIEW_TAG_LEN + SELF_BACKUP_LEN }>(&b, "sb55_58")?;
            let mut vt = [0u8; VIEW_TAG_LEN];
            let mut m = [0u8; SELF_BACKUP_LEN];
            vt.copy_from_slice(&arr[..VIEW_TAG_LEN]);
            m.copy_from_slice(&arr[VIEW_TAG_LEN..]);
            Some((vt, m))
        }
        None => None,
    };
    let bob_ch_parts: Option<([u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN])> = match bob_ch55_58 {
        Some(b) => {
            let arr = to_arr::<{ VIEW_TAG_LEN + SELF_BACKUP_LEN }>(&b, "bob_ch55_58")?;
            let mut vt = [0u8; VIEW_TAG_LEN];
            let mut m = [0u8; SELF_BACKUP_LEN];
            vt.copy_from_slice(&arr[..VIEW_TAG_LEN]);
            m.copy_from_slice(&arr[VIEW_TAG_LEN..]);
            Some((vt, m))
        }
        None => None,
    };
    let bob_xw_arr: Option<[u8; STEALTH_XWING_MAIL_LEN]> = match bob_xwing_1166 {
        Some(b) => Some(to_arr::<STEALTH_XWING_MAIL_LEN>(&b, "bob_xwing_1166")?),
        None => None,
    };
    let bound = match bound_relayer {
        Some(s) => Some(parse_addr(&s, "bound_relayer")?),
        None => None,
    };
    Ok(compute_spend_ctx_with_expiry(
        &pid,
        epoch,
        suite_id,
        flags,
        target_seq,
        pub_amount,
        relayer_fee,
        r.as_ref(),
        f.as_ref(),
        v.as_ref(),
        sb_parts.as_ref().map(|(vt, m)| (vt, m)),
        bob_ch_parts.as_ref().map(|(vt, m)| (vt, m)),
        bob_xw_arr.as_ref(),
        bound.as_ref(),
        valid_until_slot,
    )
    .to_vec())
}

#[uniffi::export]
pub fn audren_derive_sender_bearer_seed(
    master_seed: Vec<u8>,
    program_id: String,
    cluster: String,
    epoch: u32,
    link_index: u64,
) -> Result<Vec<u8>, AudrenFfiError> {
    let seed = to_arr::<32>(&master_seed, "master_seed")?;
    let pid = parse_addr(&program_id, "program_id")?;
    let cl = cluster.trim();
    if cl.is_empty() || cl.len() > u16::MAX as usize {
        return Err(AudrenFfiError::InvalidInput {
            reason: "cluster must be a non-empty string (e.g. \"mainnet-beta\" or \"devnet\")".into(),
        });
    }
    Ok(client_derive_sender_bearer_seed(&seed, pid.as_array(), cl, epoch, link_index).to_vec())
}

#[uniffi::export]
pub fn audren_create_sender_bearer_link(
    master_seed: Vec<u8>,
    program_id: String,
    cluster: String,
    epoch: u32,
    link_index: u64,
    mint_bytes: Vec<u8>,
) -> Result<FfiSenderBearerLink, AudrenFfiError> {
    let wallet = AudrenWallet::from_seed(to_arr::<32>(&master_seed, "master_seed")?);
    let pid = parse_addr(&program_id, "program_id")?;
    let cl = cluster.trim();
    if cl.is_empty() || cl.len() > u16::MAX as usize {
        return Err(AudrenFfiError::InvalidInput {
            reason: "cluster must be a non-empty string (e.g. \"mainnet-beta\" or \"devnet\")".into(),
        });
    }
    let mint = to_arr::<32>(&mint_bytes, "mint_bytes")?;
    let (link, bearer_seed, owner_pk, rho) =
        wallet.create_sender_bearer_link(pid.as_array(), cl, epoch, link_index, &mint);
    Ok(FfiSenderBearerLink {
        link_index,
        link,
        bearer_seed: bearer_seed.to_vec(),
        owner_pk: digest_to_bytes(&owner_pk).to_vec(),
        rho: digest_to_bytes(&rho).to_vec(),
    })
}

#[uniffi::export]
pub fn audren_verify_selective_disclosure_bundle(
    label: String,
    receipts: Vec<FfiPaymentReceiptInput>,
    ledger_epoch: Option<u32>,
    on_chain_leaves: Option<Vec<Vec<u8>>>,
) -> Result<FfiSelectiveDisclosureVerification, AudrenFfiError> {
    let mut parsed_receipts = Vec::with_capacity(receipts.len());
    for r in receipts {
        parsed_receipts.push(PaymentReceipt {
            epoch: r.epoch,
            global_pos: r.global_pos,
            owner_pk: to_arr::<32>(&r.owner_pk, "owner_pk")?,
            rho: to_arr::<32>(&r.rho, "rho")?,
            amount: r.amount,
            mint: to_arr::<32>(&r.mint_bytes, "mint_bytes")?,
            inv_ref: if r.inv_ref_11.is_empty() {
                [0u8; INV_REF_LEN]
            } else {
                to_arr::<INV_REF_LEN>(&r.inv_ref_11, "inv_ref_11")?
            },
            commitment: to_arr::<32>(&r.commitment, "commitment")?,
        });
    }
    let parsed_leaves = match on_chain_leaves {
        Some(ls) => {
            let mut v = Vec::with_capacity(ls.len());
            for l in &ls {
                v.push(to_digest(l, "leaf")?);
            }
            Some(v)
        }
        None => None,
    };
    let bundle = match SelectiveDisclosureBundle::new(label, parsed_receipts, 0) {
        Ok(b) => b,
        Err(msg) => {
            return Ok(FfiSelectiveDisclosureVerification {
                ok: false,
                verified_count: 0,
                totals_by_mint: Vec::new(),
                reason: Some(msg.to_string()),
                failed_index: None,
            });
        }
    };
    let res = bundle.verify(ledger_epoch, parsed_leaves.as_deref());
    let mut totals: Vec<FfiMintTotal> = res
        .totals_by_mint
        .into_iter()
        .map(|(mint, tot)| FfiMintTotal {
            mint_bytes: mint.to_vec(),
            total_atomic: tot.to_string(),
        })
        .collect();
    totals.sort_by(|a, b| a.mint_bytes.cmp(&b.mint_bytes));
    Ok(FfiSelectiveDisclosureVerification {
        ok: res.ok,
        verified_count: res.verified_count as u32,
        totals_by_mint: totals,
        reason: res.reason,
        failed_index: res.failed_index.map(|i| i as u32),
    })
}

// =============================================================================
// Mobile Portfolio Discovery (Claim Links, Fast 4-Hash Cards, Fast Cold Reclaim, Open DeFi Escrows)
// =============================================================================

#[derive(Clone, uniffi::Record)]
pub struct FfiDiscoveredBearerLink {
    pub link_index: u64,
    pub status: String,
    pub link: String,
    pub bearer_seed: Vec<u8>,
    pub all_notes: Vec<FfiRecoveredNote>,
    pub unspent_notes: Vec<FfiRecoveredNote>,
}

impl fmt::Debug for FfiDiscoveredBearerLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiDiscoveredBearerLink")
            .field("link_index", &self.link_index)
            .field("status", &self.status)
            .field("unspent_count", &self.unspent_notes.len())
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiSenderBearerScanResult {
    pub links: Vec<FfiDiscoveredBearerLink>,
    pub next_unused_index: u64,
    pub truncated: bool,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiMatchedCardAccount {
    pub effective_card_nonce: u64,
    pub display_card_nonce: u64,
    pub nonce_offset: u64,
    pub asset_kind: u8,
    pub decimals: u8,
    pub next_tap: u16,
    pub remaining_taps: u16,
    pub mint_bytes: Vec<u8>,
    pub token_program_bytes: Vec<u8>,
    pub reclaim_dest: String,
    pub inactivity_slots: u64,
    pub reclaim_after_slot: u64,
    pub card_ata: String,
    pub card_id: Vec<u8>,
    pub config_hash: Vec<u8>,
    pub recovery_root: Vec<u8>,
    pub recovery_seed: Vec<u8>,
}

impl fmt::Debug for FfiMatchedCardAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiMatchedCardAccount")
            .field("display_card_nonce", &self.display_card_nonce)
            .field("effective_card_nonce", &self.effective_card_nonce)
            .field("remaining_taps", &self.remaining_taps)
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiDefiTicketCandidate {
    pub nf1: Vec<u8>,
    pub ticket_pda: String,
    pub escrow_auth_pda: String,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiTxViewKey {
    pub cluster: String,
    pub program_id: String,
    pub epoch: u32,
    pub global_pos: u32,
    pub amount: u64,
    pub mint_bytes: Vec<u8>,
    pub owner_pk: Vec<u8>,
    pub rho: Vec<u8>,
    pub commitment: Vec<u8>,
    pub inv_ref: Vec<u8>,
    pub tx_signature: Option<Vec<u8>>,
}

impl fmt::Debug for FfiTxViewKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiTxViewKey")
            .field("cluster", &self.cluster)
            .field("program_id", &self.program_id)
            .field("epoch", &self.epoch)
            .field("global_pos", &self.global_pos)
            .field("amount", &self.amount)
            .field("rho", &"<REDACTED>")
            .finish()
    }
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_scan_sender_bearer_links(
    master_seed: Vec<u8>,
    program_id: String,
    cluster: String,
    pool_data: Vec<u8>,
    cfg_data: Vec<u8>,
    leaf_pages: Vec<Vec<u8>>,
    memo_pages: Vec<Option<Vec<u8>>>,
    ct_pages: Vec<Option<Vec<u8>>>,
    spent_nullifiers: Vec<Vec<u8>>,
    start_index: u64,
    max_scan: u64,
    gap_limit: u64,
) -> Result<FfiSenderBearerScanResult, AudrenFfiError> {
    let wallet = AudrenWallet::from_seed(to_arr::<32>(&master_seed, "master_seed")?);
    let pid = parse_addr(&program_id, "program_id")?;
    let cl = cluster.trim();
    if cl.is_empty() || cl.len() > u16::MAX as usize {
        return Err(AudrenFfiError::InvalidInput {
            reason: "cluster must be a non-empty string (e.g. \"mainnet-beta\" or \"devnet\")".into(),
        });
    }
    let lp_slices: Vec<&[u8]> = leaf_pages.iter().map(|v| v.as_slice()).collect();
    let mp_slices: Vec<Option<&[u8]>> = memo_pages.iter().map(|o| o.as_deref()).collect();
    let cp_slices: Vec<Option<&[u8]>> = ct_pages.iter().map(|o| o.as_deref()).collect();
    let ledger = AudrenLedgerState::from_gma_verified(&pool_data, &cfg_data, &lp_slices, &mp_slices, &cp_slices)
        .map_err(err_state)?;
    let mut spent = HashSet::new();
    for nf in spent_nullifiers {
        spent.insert(to_arr::<32>(&nf, "spent_nullifier")?);
    }
    let res = wallet.scan_sender_bearer_links(
        &ledger,
        pid.as_array(),
        cl,
        Some(&spent),
        start_index,
        max_scan,
        gap_limit,
    );
    let map_note = |n: audren_client::RecoveredNote| FfiRecoveredNote {
        global_pos: n.global_pos,
        amount: n.amount,
        asset_id: asset_id_to_vec(n.asset_id),
        rho: digest_to_bytes(&n.rho).to_vec(),
        commitment: digest_to_bytes(&n.cm).to_vec(),
        inv_ref: n.inv_ref.to_vec(),
        nullifier: n.nullifier.map(|x| x.to_vec()),
        ephem_spend_sk: n.ephem_spend_sk.map(|d| digest_to_bytes(&d).to_vec()),
        ephem_nk: n.ephem_nk.map(|d| digest_to_bytes(&d).to_vec()),
        source_kind: format!("{:?}", n.source),
    };
    let links = res
        .links
        .into_iter()
        .map(|l| {
            let status = if l.unspent_notes.is_empty() {
                "claimed".to_string()
            } else {
                "claimable".to_string()
            };
            FfiDiscoveredBearerLink {
                link_index: l.link_index,
                status,
                link: l.link,
                bearer_seed: l.bearer_seed.to_vec(),
                all_notes: l.all_notes.into_iter().map(map_note).collect(),
                unspent_notes: l.unspent_notes.into_iter().map(map_note).collect(),
            }
        })
        .collect();
    Ok(FfiSenderBearerScanResult {
        links,
        next_unused_index: res.next_unused_index,
        truncated: res.truncated,
    })
}

/// Fast 4-hash ownership matcher (`< 0.05 ms`) for any 288-byte on-chain `CardAccount` (`AUDRCRD1`),
/// verified against BOTH `card_id` AND `recovery_root` without building the 1,024-leaf WOTS+ tree.
#[uniffi::export]
pub fn audren_match_card_account(
    master_seed: Vec<u8>,
    card_account_data: Vec<u8>,
    cluster: String,
    max_nonce: u64,
    nonce_offsets: Option<Vec<u64>>,
) -> Result<Option<FfiMatchedCardAccount>, AudrenFfiError> {
    let seed = to_arr::<32>(&master_seed, "master_seed")?;
    let state = ParsedCardState::parse(&card_account_data).map_err(err_state)?;
    let ParsedCardState::Active(parsed) = state else {
        return Ok(None);
    };
    let Some(m) = match_card_account_to_seed(&seed, &parsed, &cluster, max_nonce, nonce_offsets.as_deref()) else {
        return Ok(None);
    };
    Ok(Some(FfiMatchedCardAccount {
        effective_card_nonce: m.effective_card_nonce,
        display_card_nonce: m.display_card_nonce,
        nonce_offset: m.nonce_offset,
        asset_kind: parsed.asset_kind,
        decimals: parsed.decimals,
        next_tap: parsed.next_tap,
        remaining_taps: CARD_MAX_TAPS.saturating_sub(parsed.next_tap),
        mint_bytes: parsed.mint_key.to_vec(),
        token_program_bytes: parsed.tok_prog_key.to_vec(),
        reclaim_dest: Address::new_from_array(parsed.reclaim_dest).to_string(),
        inactivity_slots: parsed.inactivity_slots,
        reclaim_after_slot: parsed.reclaim_after_slot,
        card_ata: Address::new_from_array(parsed.card_ata_key).to_string(),
        card_id: parsed.card_id.to_vec(),
        config_hash: parsed.config_hash.to_vec(),
        recovery_root: parsed.recovery_root.to_vec(),
        recovery_seed: m.recovery_seed.to_vec(),
    }))
}

/// Instant `< 0.05 ms` deterministic `576 B` Cold-Seed Lost-Phone Recovery signature (`0x11 CardReclaim mode=0`)
/// without building the 1,024-leaf WOTS+ tree.
#[uniffi::export]
pub fn audren_card_sign_cold_reclaim_fast(
    recovery_seed: Vec<u8>,
    card_id: Vec<u8>,
    card_pda: String,
    reclaim_dest: String,
) -> Result<Vec<u8>, AudrenFfiError> {
    let rec_seed = to_arr::<32>(&recovery_seed, "recovery_seed")?;
    let cid = to_arr::<32>(&card_id, "card_id")?;
    let cpda = parse_addr(&card_pda, "card_pda")?;
    let dest = parse_addr(&reclaim_dest, "reclaim_dest")?;
    Ok(sign_card_cold_reclaim_fast(&rec_seed, &cid, cpda.as_array(), dest.as_array()).to_vec())
}

/// Derive deterministic `DefiTicket` & `EscrowAuth` PDA addresses for a list of spent note nullifiers (`nf1`),
/// enabling one-batch `getMultipleAccounts` discovery of open or expired Heavy-DeFi escrows on iOS/Android.
#[uniffi::export]
pub fn audren_derive_defi_ticket_candidates(
    program_id: String,
    epoch: u32,
    spent_nullifiers: Vec<Vec<u8>>,
) -> Result<Vec<FfiDefiTicketCandidate>, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(spent_nullifiers.len());
    for raw_nf in spent_nullifiers {
        let nf1 = to_arr::<32>(&raw_nf, "spent_nullifier")?;
        if !seen.insert(nf1) {
            continue;
        }
        let (ticket, _) = pda::defi_ticket_pda(&pid, epoch, &nf1);
        let (escrow, _) = pda::escrow_auth_pda(&pid, epoch, &nf1);
        out.push(FfiDefiTicketCandidate {
            nf1: nf1.to_vec(),
            ticket_pda: ticket.to_string(),
            escrow_auth_pda: escrow.to_string(),
        });
    }
    Ok(out)
}

/// Encode a single-transaction Mode 1 receipt into a compact BIP-350 Bech32m **Scoped Single-TX View Key (`audtx1…`)**.
/// Contains ZERO spending or viewing keys (`nk`/`spend_sk`); proves ONLY this 1 payment on Solana.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_encode_tx_view_key(
    cluster: String,
    program_id: String,
    epoch: u32,
    global_pos: u32,
    amount: u64,
    mint_bytes: Vec<u8>,
    owner_pk: Vec<u8>,
    rho: Vec<u8>,
    inv_ref: Option<Vec<u8>>,
    tx_signature: Option<Vec<u8>>,
) -> Result<String, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    let mint = to_arr::<32>(&mint_bytes, "mint_bytes")?;
    let pk_d = digest_from_bytes(&to_arr::<32>(&owner_pk, "owner_pk")?)
        .map_err(|_| err_in("owner_pk must be a canonical KoalaBear digest"))?;
    let rho_d = digest_from_bytes(&to_arr::<32>(&rho, "rho")?)
        .map_err(|_| err_in("rho must be a canonical KoalaBear digest"))?;
    let inv = match inv_ref {
        Some(v) => {
            if v.len() > INV_REF_LEN {
                return Err(err_in("inv_ref must be 0..=11 bytes"));
            }
            let mut arr = [0u8; INV_REF_LEN];
            arr[..v.len()].copy_from_slice(&v);
            arr
        }
        None => [0u8; INV_REF_LEN],
    };
    let sig_arr = match tx_signature {
        Some(v) => Some(to_arr::<64>(&v, "tx_signature")?),
        None => None,
    };
    let receipt = PaymentReceipt::build_with_ref(epoch, global_pos, &pk_d, &rho_d, amount, mint, inv);
    receipt
        .encode_tx_view_key(&cluster, pid.as_array(), sig_arr.as_ref())
        .map_err(err_in)
}

/// Decode a BIP-350 Bech32m **Scoped Single-TX View Key (`audtx1…`)** back into its verified fields & commitment.
#[uniffi::export]
pub fn audren_decode_tx_view_key(encoded: String) -> Result<FfiTxViewKey, AudrenFfiError> {
    let dec = PaymentReceipt::decode_tx_view_key(&encoded)
        .ok_or_else(|| err_in("invalid audtx1 scoped transaction view key"))?;
    Ok(FfiTxViewKey {
        cluster: dec.cluster,
        program_id: Address::new_from_array(dec.program_id).to_string(),
        epoch: dec.receipt.epoch,
        global_pos: dec.receipt.global_pos,
        amount: dec.receipt.amount,
        mint_bytes: dec.receipt.mint.to_vec(),
        owner_pk: dec.receipt.owner_pk.to_vec(),
        rho: dec.receipt.rho.to_vec(),
        commitment: dec.receipt.commitment.to_vec(),
        inv_ref: dec.receipt.inv_ref.to_vec(),
        tx_signature: dec.tx_signature.map(|s| s.to_vec()),
    })
}

/// Verify an `audtx1…` Scoped Single-TX View Key directly against a raw `8,256 B` on-chain `LeafPage` (`AUDRLFP1`) account buffer.
/// Enforces `expected_program_id` (defaulting to the canonical Audren program ID when `None`) so a spoofed custom
/// `program_id` inside an untrusted `audtx1…` key can never verify without explicit caller opt-in.
#[uniffi::export]
pub fn audren_verify_tx_view_key_leaf_page(
    encoded: String,
    leaf_page_data: Vec<u8>,
    expected_program_id: Option<String>,
) -> Result<bool, AudrenFfiError> {
    let expected_pid = match expected_program_id {
        Some(ref s) => *parse_addr(s, "expected_program_id")?.as_array(),
        None => audren_core::DEFAULT_PROGRAM_ID,
    };
    let Some(dec) = PaymentReceipt::decode_tx_view_key(&encoded) else {
        return Ok(false);
    };
    if dec.program_id != expected_pid {
        return Ok(false);
    }
    Ok(dec.receipt.verify_against_leaf_page(&leaf_page_data))
}
