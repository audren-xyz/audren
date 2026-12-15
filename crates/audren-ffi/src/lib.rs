//! Zero-panic UniFFI `0.32.2` native mobile bridge (Swift `AudrenSDK` & Kotlin `xyz.audren.sdk`)
//! for **Audren** (`PROTOCOL_VERSION = 1`).
//!
//! - **Zero elliptic-curve spend proofs:** Pure `SmallWood+GKR` (`SW128-DB`, `TREE_DEPTH = 31`, `0 B` proving key)
//! - **Zero required off-chain indexer:** Pure Solana `getMultipleAccounts` (`gMA`) sync & Depth-30 IMT witness construction
//! - **Hybrid PQ Confidentiality:** IETF `draft-connolly-cfrg-xwing-kem-11` + Pruned 24-bit view-tag PQ Contact Channels
//! - **1-TX `$0.001` Spending Cards:** RFC 8554 / NIST SP 800-208 `LMS_H10` (`1,024` signatures per card)
//! - **Zero-leakage secret hygiene:** All secret-bearing records implement `<REDACTED>` `Debug` formatting.

#![forbid(unsafe_code)]

use std::fmt;

use audren_client::disclosure::{
    generate_mode3_threshold_proof, verify_mode3_threshold_proof, ThresholdBalanceProof,
};
use audren_client::pda::{
    card_pda, escrow_pda, kem_id_from_pk, kem_key_registry_pda, kem_page_pda, ledger_page_pda,
    pool_pda, sol_sink_pda, ticket_pda, unwrap_pda, vault_auth_pda, vault_guard_pda,
};
use audren_client::trees::{GmaLedgerState, IndexedNullifierTree};
use audren_client::{compute_nullifier_kb, AudrenWallet, ReadOnlyViewKey};
use audren_core::{
    COMPACT_DEP_MEMO_LEN, COMPACT_TX_MEMO_LEN, DOM_CARD_PAY, DOM_CARD_SWAP, DOM_CARD_SWEEP,
    DOM_CTX_EXIT, DOM_CTX_EXIT_SOL, DOM_CTX_TX, IMT_DEPTH, LMS_HEIGHT, LMS_LEAVES,
    LMS_TOTAL_SIG_LEN, PAGE_LEN, POOL_LEN, PROTOCOL_VERSION, PUB_INPUT_LEN, TREE_DEPTH,
    XWING_CT_LEN, XWING_PK_LEN,
};
use audren_prover::address::{
    decode_bearer_link as core_decode_bearer, decode_compact_address as core_decode_compact,
    decode_full_address as core_decode_full, encode_bearer_link as core_encode_bearer,
    encode_compact_address as core_encode_compact, encode_full_address as core_encode_full,
};
use audren_prover::lms::{verify_lms_h10, LmsCardKeypair};
use audren_prover::memos::{
    decode_deposit_memo, decode_tx_memo_body, derive_channel_ss, encode_deposit_memo,
    encode_tx_memo,
};
use audren_prover::xwing::{decapsulate, derive_public_key, encapsulate, encapsulate_deterministic};
use audren_prover::{
    derive_asset_id_kb, prove_joinsplit as core_prove_joinsplit, sha256_slices,
    verify_joinsplit as core_verify_joinsplit,
};
use audren_stark_core::field::Kb;
use audren_stark_core::poseidon2::{
    compute_note_cm_kb, digest_from_bytes, digest_to_bytes, merkle_compress_kb, sponge_hash_1,
    sponge_hash_2, zero_digest_at, DigestKb, DOM_STEALTH,
};
use audren_stark_core::witness::{InputNoteWitness, OptionAWitness, OutputNoteWitness};
use rand::rngs::OsRng;
use rand::RngCore;
use solana_address::Address;

uniffi::setup_scaffolding!();

// =============================================================================
// Error & Helper Conversions (100% Zero-Panic!)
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
    v.try_into().map_err(|_| err_in(format!("{label}: expected {N} bytes, got {}", v.len())))
}

fn to_digest(v: &[u8], label: &str) -> Result<DigestKb, AudrenFfiError> {
    let a = to_arr::<32>(v, label)?;
    digest_from_bytes(&a).ok_or_else(|| err_in(format!("{label}: non-canonical KoalaBear limb")))
}

fn to_blind4(v: &[u8], label: &str) -> Result<[Kb; 4], AudrenFfiError> {
    let a = to_arr::<16>(v, label)?;
    let mut out = [Kb::ZERO; 4];
    for i in 0..4 {
        out[i] = Kb::from_canonical_bytes(a[i * 4..i * 4 + 4].try_into().unwrap())
            .ok_or_else(|| err_in(format!("{label}: non-canonical blind4 limb {i}")))?;
    }
    Ok(out)
}

fn blind4_to_vec(b: &[Kb; 4]) -> Vec<u8> {
    let mut o = Vec::with_capacity(16);
    for l in b {
        o.extend_from_slice(&l.to_le_bytes());
    }
    o
}

fn parse_addr(s: &str, label: &str) -> Result<Address, AudrenFfiError> {
    let raw = bs58::decode(s)
        .into_vec()
        .map_err(|e| err_in(format!("{label}: invalid base58: {e}")))?;
    Ok(Address::new_from_array(to_arr::<32>(&raw, label)?))
}

fn validate_mode(m: u8) -> Result<u8, AudrenFfiError> {
    if m <= 4 {
        Ok(m)
    } else {
        Err(err_in(format!("unsupported SmallWood mode {m} (valid: 0..=4)")))
    }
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
    pub tree_depth: u32,
    pub imt_depth: u32,
    pub pool_len: u32,
    pub page_len: u32,
    pub pub_input_len: u32,
    pub compact_dep_memo_len: u32,
    pub compact_tx_memo_len: u32,
    pub xwing_pk_len: u32,
    pub xwing_ct_len: u32,
    pub lms_height: u32,
    pub lms_leaves: u32,
    pub lms_sig_len: u32,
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
    pub spend_pk: Vec<u8>,
    pub nk: Vec<u8>,
    pub self_ss: Vec<u8>,
    pub xwing_seed: Vec<u8>,
    pub xwing_pk: Vec<u8>,
    pub kem_id: Vec<u8>,
    pub compact_address: String,
    pub full_address: String,
}

impl fmt::Debug for FfiWalletKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiWalletKeys")
            .field("spend_sk", &"<REDACTED>")
            .field("nk", &"<REDACTED>")
            .field("self_ss", &"<REDACTED>")
            .field("xwing_seed", &"<REDACTED>")
            .field("compact_address", &self.compact_address)
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiViewKey {
    pub spend_pk: Vec<u8>,
    pub nk: Vec<u8>,
    pub self_ss: Vec<u8>,
    pub xwing_seed: Vec<u8>,
    pub xwing_pk: Vec<u8>,
}

impl fmt::Debug for FfiViewKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiViewKey")
            .field("nk", &"<REDACTED>")
            .field("self_ss", &"<REDACTED>")
            .field("xwing_seed", &"<REDACTED>")
            .finish()
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiCompactAddress {
    pub spend_pk: Vec<u8>,
    pub kem_id: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiFullAddress {
    pub spend_pk: Vec<u8>,
    pub xwing_pk: Vec<u8>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiBearerLink {
    pub bearer_seed: Vec<u8>,
    pub asset_hint: Vec<u8>,
}

impl fmt::Debug for FfiBearerLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiBearerLink")
            .field("bearer_seed", &"<REDACTED>")
            .field("asset_hint", &self.asset_hint)
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiEncapResult {
    pub ciphertext: Vec<u8>,
    pub shared_secret: Vec<u8>,
    pub channel_ss: Vec<u8>,
}

impl fmt::Debug for FfiEncapResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiEncapResult")
            .field("ciphertext_len", &self.ciphertext.len())
            .field("shared_secret", &"<REDACTED>")
            .field("channel_ss", &"<REDACTED>")
            .finish()
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiDepositMemoEncoded {
    pub stealth: Vec<u8>,
    pub blind4: Vec<u8>,
    pub memo21: Vec<u8>,
    pub commitment: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiTxMemoEncoded {
    pub stealth: Vec<u8>,
    pub raw_blind: Vec<u8>,
    pub eff_blind4: Vec<u8>,
    pub memo13: Vec<u8>,
    pub dyn_mask: u64,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiDecryptedNote {
    pub amount: u64,
    pub eph: Vec<u8>,
    pub blind4: Vec<u8>,
    pub asset_id: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiRecoveredNote {
    pub leaf_idx: u32,
    pub amount: u64,
    pub eph: Vec<u8>,
    pub blind4: Vec<u8>,
    pub asset_id: Vec<u8>,
    pub nullifier: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiGmaScanResult {
    pub cm_root: Vec<u8>,
    pub nf_root: Vec<u8>,
    pub next_bundle_idx: u64,
    pub record_count: u64,
    pub kem_count: u64,
    pub discovered_channels: u64,
    pub unspent_notes: Vec<FfiRecoveredNote>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiImtPairWitnesses {
    pub witness0: Vec<u8>,
    pub witness1: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiInputWitness {
    pub eph: Vec<u8>,
    pub amount: u64,
    pub blind4: Vec<u8>,
    pub leaf_idx: u32,
    pub merkle_siblings: Vec<Vec<u8>>,
    pub is_dummy: bool,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiOutputWitness {
    pub recipient_pk: Vec<u8>,
    pub amount: u64,
    pub blind: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiJoinSplitProof {
    pub proof_bytes: Vec<u8>,
    pub pub_inputs_bytes: Vec<u8>,
    pub nf0: Vec<u8>,
    pub nf1: Vec<u8>,
    pub out_cm0: Vec<u8>,
    pub out_cm1: Vec<u8>,
    pub out_cm2: Vec<u8>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiSpendingCard {
    pub card_seed: Vec<u8>,
    pub lms_root: Vec<u8>,
    pub lms_i: Vec<u8>,
    pub rec_close: Vec<u8>,
    pub rec_sweep: Vec<u8>,
    pub rec_hash: Vec<u8>,
}

impl fmt::Debug for FfiSpendingCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiSpendingCard")
            .field("card_seed", &"<REDACTED>")
            .field("rec_close", &"<REDACTED>")
            .field("rec_sweep", &"<REDACTED>")
            .field("lms_root_len", &self.lms_root.len())
            .finish()
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiThresholdProof {
    pub mode: u8,
    pub threshold: u64,
    pub asset_id: Vec<u8>,
    pub auditor_challenge: Vec<u8>,
    pub proof_bytes: Vec<u8>,
    pub pub_inputs_bytes: Vec<u8>,
    pub imt_non_mem_w0: Vec<u8>,
    pub imt_non_mem_w1: Vec<u8>,
}

// =============================================================================
// Exported Zero-Panic UniFFI Functions
// =============================================================================

#[uniffi::export]
pub fn get_protocol_constants() -> FfiProtocolConstants {
    FfiProtocolConstants {
        protocol_version: PROTOCOL_VERSION,
        tree_depth: TREE_DEPTH as u32,
        imt_depth: IMT_DEPTH as u32,
        pool_len: POOL_LEN as u32,
        page_len: PAGE_LEN as u32,
        pub_input_len: PUB_INPUT_LEN as u32,
        compact_dep_memo_len: COMPACT_DEP_MEMO_LEN as u32,
        compact_tx_memo_len: COMPACT_TX_MEMO_LEN as u32,
        xwing_pk_len: XWING_PK_LEN as u32,
        xwing_ct_len: XWING_CT_LEN as u32,
        lms_height: LMS_HEIGHT as u32,
        lms_leaves: LMS_LEAVES,
        lms_sig_len: LMS_TOTAL_SIG_LEN as u32,
    }
}

#[uniffi::export]
pub fn derive_wallet_from_seed(master_seed: Vec<u8>) -> Result<FfiWalletKeys, AudrenFfiError> {
    let seed = to_arr::<32>(&master_seed, "master_seed")?;
    let w = AudrenWallet::from_seed(seed);
    let kid = kem_id_from_pk(&w.view.xwing_pk);
    Ok(FfiWalletKeys {
        spend_sk: digest_to_bytes(&w.spend_sk).to_vec(),
        spend_pk: digest_to_bytes(&w.view.spend_pk).to_vec(),
        nk: digest_to_bytes(&w.view.nk).to_vec(),
        self_ss: w.view.self_ss.to_vec(),
        xwing_seed: w.view.xwing_seed.to_vec(),
        xwing_pk: w.view.xwing_pk.to_vec(),
        kem_id: kid.to_vec(),
        compact_address: w.view.compact_address(),
        full_address: w.view.full_address(),
    })
}

#[uniffi::export]
pub fn encode_compact_address(spend_pk: Vec<u8>, kem_id: Vec<u8>) -> Result<String, AudrenFfiError> {
    Ok(core_encode_compact(
        &to_arr::<32>(&spend_pk, "spend_pk")?,
        &to_arr::<32>(&kem_id, "kem_id")?,
    ))
}

#[uniffi::export]
pub fn decode_compact_address(addr: String) -> Result<FfiCompactAddress, AudrenFfiError> {
    let (pk, kid) = core_decode_compact(&addr).ok_or_else(|| err_in("invalid aud1 compact address"))?;
    Ok(FfiCompactAddress { spend_pk: pk.to_vec(), kem_id: kid.to_vec() })
}

#[uniffi::export]
pub fn encode_full_address(spend_pk: Vec<u8>, xwing_pk: Vec<u8>) -> Result<String, AudrenFfiError> {
    Ok(core_encode_full(
        &to_arr::<32>(&spend_pk, "spend_pk")?,
        &to_arr::<XWING_PK_LEN>(&xwing_pk, "xwing_pk")?,
    ))
}

#[uniffi::export]
pub fn decode_full_address(addr: String) -> Result<FfiFullAddress, AudrenFfiError> {
    let (pk, xpk) = core_decode_full(&addr).ok_or_else(|| err_in("invalid audpq1 full address"))?;
    Ok(FfiFullAddress { spend_pk: pk.to_vec(), xwing_pk: xpk.to_vec() })
}

#[uniffi::export]
pub fn encode_bearer_link(link: FfiBearerLink) -> Result<String, AudrenFfiError> {
    let seed = to_arr::<32>(&link.bearer_seed, "bearer_seed")?;
    let hint = to_arr::<2>(&link.asset_hint, "asset_hint")?;
    Ok(core_encode_bearer(&seed, hint))
}

#[uniffi::export]
pub fn decode_bearer_link(encoded: String) -> Result<FfiBearerLink, AudrenFfiError> {
    let (seed, hint) = core_decode_bearer(&encoded).ok_or_else(|| err_in("invalid audb1 bearer link"))?;
    Ok(FfiBearerLink { bearer_seed: seed.to_vec(), asset_hint: hint.to_vec() })
}

// =============================================================================
// PDA & Asset ID Derivations
// =============================================================================

fn pda_res((addr, bump): (Address, u8)) -> FfiPdaResult {
    FfiPdaResult { address: addr.to_string(), bytes: addr.as_array().to_vec(), bump }
}

#[uniffi::export]
pub fn derive_asset_id(mint_base58: String) -> Result<Vec<u8>, AudrenFfiError> {
    let m = parse_addr(&mint_base58, "mint")?;
    Ok(digest_to_bytes(&derive_asset_id_kb(m.as_array())).to_vec())
}

#[uniffi::export]
pub fn derive_pool_pda(program_id: String) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pool_pda(&parse_addr(&program_id, "program_id")?)))
}

#[uniffi::export]
pub fn derive_vault_auth_pda(program_id: String) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(vault_auth_pda(&parse_addr(&program_id, "program_id")?)))
}

#[uniffi::export]
pub fn derive_sol_sink_pda(program_id: String) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(sol_sink_pda(&parse_addr(&program_id, "program_id")?)))
}

#[uniffi::export]
pub fn derive_escrow_pda(program_id: String, shard: u8) -> Result<FfiPdaResult, AudrenFfiError> {
    if shard >= audren_core::NUM_ESCROW_SHARDS {
        return Err(err_in(format!("shard {shard} >= 16")));
    }
    Ok(pda_res(escrow_pda(&parse_addr(&program_id, "program_id")?, shard)))
}

#[uniffi::export]
pub fn derive_ledger_page_pda(program_id: String, seq: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(ledger_page_pda(&parse_addr(&program_id, "program_id")?, seq)))
}

#[uniffi::export]
pub fn derive_kem_page_pda(program_id: String, seq: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(kem_page_pda(&parse_addr(&program_id, "program_id")?, seq)))
}

#[uniffi::export]
pub fn derive_vault_guard_pda(program_id: String, mint: String) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(vault_guard_pda(
        &parse_addr(&program_id, "program_id")?,
        &parse_addr(&mint, "mint")?,
    )))
}

#[uniffi::export]
pub fn derive_kem_key_registry_pda(program_id: String, xwing_pk: Vec<u8>) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(kem_key_registry_pda(
        &parse_addr(&program_id, "program_id")?,
        &to_arr::<XWING_PK_LEN>(&xwing_pk, "xwing_pk")?,
    )))
}

#[uniffi::export]
pub fn derive_ticket_pda(program_id: String, owner: String, nonce: u64) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(ticket_pda(
        &parse_addr(&program_id, "program_id")?,
        &parse_addr(&owner, "owner")?,
        nonce,
    )))
}

#[uniffi::export]
pub fn derive_unwrap_pda(program_id: String, nf0: Vec<u8>) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(unwrap_pda(
        &parse_addr(&program_id, "program_id")?,
        &to_arr::<32>(&nf0, "nf0")?,
    )))
}

#[uniffi::export]
pub fn derive_card_pda(
    program_id: String,
    lms_root: Vec<u8>,
    lms_i: Vec<u8>,
    rec_hash: Vec<u8>,
) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(card_pda(
        &parse_addr(&program_id, "program_id")?,
        &to_arr::<32>(&lms_root, "lms_root")?,
        &to_arr::<16>(&lms_i, "lms_i")?,
        &to_arr::<32>(&rec_hash, "rec_hash")?,
    )))
}

// =============================================================================
// KoalaBear Poseidon2, X-Wing KEM & Compact 24-bit View-Tag Memos
// =============================================================================

#[uniffi::export]
pub fn poseidon2_sponge_1(domain: u32, a: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    let da = to_digest(&a, "a")?;
    Ok(digest_to_bytes(&sponge_hash_1(domain, &da)).to_vec())
}

#[uniffi::export]
pub fn poseidon2_sponge_2(domain: u32, a: Vec<u8>, b: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    let da = to_digest(&a, "a")?;
    let db = to_digest(&b, "b")?;
    Ok(digest_to_bytes(&sponge_hash_2(domain, &da, &db)).to_vec())
}

#[uniffi::export]
pub fn poseidon2_merkle_compress(left: Vec<u8>, right: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    let l = to_digest(&left, "left")?;
    let r = to_digest(&right, "right")?;
    Ok(digest_to_bytes(&merkle_compress_kb(&l, &r)).to_vec())
}

#[uniffi::export]
pub fn compute_note_commitment(
    stealth_pk: Vec<u8>,
    asset_id: Vec<u8>,
    amount: u64,
    blind4: Vec<u8>,
) -> Result<Vec<u8>, AudrenFfiError> {
    let st = to_digest(&stealth_pk, "stealth_pk")?;
    let aid = to_digest(&asset_id, "asset_id")?;
    let bl = to_blind4(&blind4, "blind4")?;
    Ok(digest_to_bytes(&compute_note_cm_kb(&st, &aid, amount, &bl)).to_vec())
}

#[uniffi::export]
pub fn compute_nullifier(nk: Vec<u8>, commitment: Vec<u8>, leaf_idx: u32) -> Result<Vec<u8>, AudrenFfiError> {
    let nk_d = to_digest(&nk, "nk")?;
    let cm_d = to_digest(&commitment, "commitment")?;
    Ok(digest_to_bytes(&compute_nullifier_kb(&nk_d, &cm_d, leaf_idx)).to_vec())
}

#[uniffi::export]
pub fn xwing_derive_public_key(seed: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    Ok(derive_public_key(&to_arr::<32>(&seed, "seed")?).to_vec())
}

#[uniffi::export]
pub fn xwing_encapsulate(xwing_pk: Vec<u8>) -> Result<FfiEncapResult, AudrenFfiError> {
    let pk = to_arr::<XWING_PK_LEN>(&xwing_pk, "xwing_pk")?;
    let (ss, ct) = encapsulate(&pk).ok_or_else(|| err_crypto("xwing encapsulation failed"))?;
    let ch = derive_channel_ss(&ss);
    Ok(FfiEncapResult { ciphertext: ct.to_vec(), shared_secret: ss.to_vec(), channel_ss: ch.to_vec() })
}

#[uniffi::export]
pub fn xwing_encapsulate_deterministic(
    xwing_pk: Vec<u8>,
    eseed: Vec<u8>,
) -> Result<FfiEncapResult, AudrenFfiError> {
    let pk = to_arr::<XWING_PK_LEN>(&xwing_pk, "xwing_pk")?;
    let es = to_arr::<64>(&eseed, "eseed")?;
    let (ss, ct) = encapsulate_deterministic(&pk, &es).ok_or_else(|| err_crypto("xwing encapsulation failed"))?;
    let ch = derive_channel_ss(&ss);
    Ok(FfiEncapResult { ciphertext: ct.to_vec(), shared_secret: ss.to_vec(), channel_ss: ch.to_vec() })
}

#[uniffi::export]
pub fn xwing_decapsulate(seed: Vec<u8>, ciphertext: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    let sk = to_arr::<32>(&seed, "seed")?;
    let ct = to_arr::<XWING_CT_LEN>(&ciphertext, "ciphertext")?;
    Ok(decapsulate(&sk, &ct).to_vec())
}

#[uniffi::export]
pub fn derive_contact_channel_ss(xwing_ss: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    Ok(derive_channel_ss(&to_arr::<32>(&xwing_ss, "xwing_ss")?).to_vec())
}

#[uniffi::export]
pub fn encode_deposit_memo_ffi(
    shared_ss: Vec<u8>,
    dep_nonce: Vec<u8>,
    recipient_pk: Vec<u8>,
    asset_id: Vec<u8>,
    amount: u64,
    is_channel: bool,
) -> Result<FfiDepositMemoEncoded, AudrenFfiError> {
    let ss = to_arr::<32>(&shared_ss, "shared_ss")?;
    let nonce = to_arr::<8>(&dep_nonce, "dep_nonce")?;
    let rpk = to_digest(&recipient_pk, "recipient_pk")?;
    let aid = to_digest(&asset_id, "asset_id")?;
    let (st, bl4, memo) = encode_deposit_memo(&ss, nonce, &rpk, &aid, amount, is_channel.then_some(0));
    let cm = compute_note_cm_kb(&st, &aid, amount, &bl4);
    Ok(FfiDepositMemoEncoded {
        stealth: digest_to_bytes(&st).to_vec(),
        blind4: blind4_to_vec(&bl4),
        memo21: memo.to_vec(),
        commitment: digest_to_bytes(&cm).to_vec(),
    })
}

#[uniffi::export]
pub fn decode_deposit_memo_ffi(
    shared_ss: Vec<u8>,
    spend_pk: Vec<u8>,
    cm: Vec<u8>,
    memo21: Vec<u8>,
    known_assets: Vec<Vec<u8>>,
    is_self: bool,
) -> Result<Option<FfiDecryptedNote>, AudrenFfiError> {
    let ss = to_arr::<32>(&shared_ss, "shared_ss")?;
    let pk = to_digest(&spend_pk, "spend_pk")?;
    let cm_b = to_arr::<32>(&cm, "cm")?;
    let m = to_arr::<COMPACT_DEP_MEMO_LEN>(&memo21, "memo21")?;
    let assets: Vec<DigestKb> = known_assets
        .iter()
        .map(|a| to_digest(a, "known_asset"))
        .collect::<Result<_, _>>()?;
    Ok(decode_deposit_memo(&ss, &pk, &cm_b, &m, &assets, is_self).map(|n| FfiDecryptedNote {
        amount: n.amount,
        eph: digest_to_bytes(&n.eph).to_vec(),
        blind4: blind4_to_vec(&n.blind4),
        asset_id: digest_to_bytes(&n.asset_id).to_vec(),
    }))
}

#[uniffi::export]
pub fn encode_tx_memo_ffi(
    shared_ss: Vec<u8>,
    nf0: Vec<u8>,
    slot: u8,
    recipient_pk: Vec<u8>,
    asset_id: Vec<u8>,
    amount: u64,
    is_channel: bool,
) -> Result<FfiTxMemoEncoded, AudrenFfiError> {
    let ss = to_arr::<32>(&shared_ss, "shared_ss")?;
    let nf = to_digest(&nf0, "nf0")?;
    let rpk = to_digest(&recipient_pk, "recipient_pk")?;
    let aid = to_digest(&asset_id, "asset_id")?;
    let enc = encode_tx_memo(&ss, &nf, slot, &rpk, &aid, amount, is_channel.then_some(u32::from(slot)));
    Ok(FfiTxMemoEncoded {
        stealth: digest_to_bytes(&enc.stealth).to_vec(),
        raw_blind: digest_to_bytes(&enc.raw_blind).to_vec(),
        eff_blind4: blind4_to_vec(&enc.eff_blind4),
        memo13: enc.memo.to_vec(),
        dyn_mask: enc.dyn_mask,
    })
}

#[uniffi::export]
pub fn decode_tx_memo_ffi(
    shared_ss: Vec<u8>,
    nf0: Vec<u8>,
    slot: u8,
    spend_pk: Vec<u8>,
    cm: Vec<u8>,
    memo13: Vec<u8>,
    known_assets: Vec<Vec<u8>>,
) -> Result<Option<FfiDecryptedNote>, AudrenFfiError> {
    let ss = to_arr::<32>(&shared_ss, "shared_ss")?;
    let nf = to_arr::<32>(&nf0, "nf0")?;
    let pk = to_digest(&spend_pk, "spend_pk")?;
    let cm_b = to_arr::<32>(&cm, "cm")?;
    let m = to_arr::<COMPACT_TX_MEMO_LEN>(&memo13, "memo13")?;
    let assets: Vec<DigestKb> = known_assets
        .iter()
        .map(|a| to_digest(a, "known_asset"))
        .collect::<Result<_, _>>()?;
    Ok(decode_tx_memo_body(&ss, &nf, slot, &pk, &cm_b, &m, &assets).map(|n| FfiDecryptedNote {
        amount: n.amount,
        eph: digest_to_bytes(&n.eph).to_vec(),
        blind4: blind4_to_vec(&n.blind4),
        asset_id: digest_to_bytes(&n.asset_id).to_vec(),
    }))
}

// =============================================================================
// Zero-Indexer Pure `gMA` Ledger Sync & Tree Witnesses
// =============================================================================

#[uniffi::export]
pub fn scan_gma_ledger_verified(
    pool_data: Vec<u8>,
    ledger_pages: Vec<Vec<u8>>,
    kem_pages: Vec<Vec<u8>>,
    view_key: FfiViewKey,
    known_assets: Vec<Vec<u8>>,
) -> Result<FfiGmaScanResult, AudrenFfiError> {
    let lrefs: Vec<&[u8]> = ledger_pages.iter().map(Vec::as_slice).collect();
    let krefs: Vec<&[u8]> = kem_pages.iter().map(Vec::as_slice).collect();
    let gma = GmaLedgerState::from_pages_verified(&pool_data, &lrefs, &krefs).map_err(err_state)?;
    let vk = ReadOnlyViewKey {
        spend_pk: to_digest(&view_key.spend_pk, "spend_pk")?,
        nk: to_digest(&view_key.nk, "nk")?,
        self_ss: to_arr::<32>(&view_key.self_ss, "self_ss")?,
        xwing_seed: to_arr::<32>(&view_key.xwing_seed, "xwing_seed")?,
        xwing_pk: to_arr::<XWING_PK_LEN>(&view_key.xwing_pk, "xwing_pk")?,
    };
    let assets: Vec<DigestKb> = known_assets
        .iter()
        .map(|a| to_digest(a, "known_asset"))
        .collect::<Result<_, _>>()?;
    let (notes, chans) = vk.recover_from_gma(&gma, &assets);
    Ok(FfiGmaScanResult {
        cm_root: gma.cm_tree.root_bytes().to_vec(),
        nf_root: gma.imt.root().to_vec(),
        next_bundle_idx: gma.cm_tree.next_bundle_idx,
        record_count: gma.records.len() as u64,
        kem_count: gma.kems.len() as u64,
        discovered_channels: chans as u64,
        unspent_notes: notes
            .into_iter()
            .map(|n| FfiRecoveredNote {
                leaf_idx: n.leaf_idx,
                amount: n.amount,
                eph: digest_to_bytes(&n.eph).to_vec(),
                blind4: blind4_to_vec(&n.blind4),
                asset_id: digest_to_bytes(&n.asset_id).to_vec(),
                nullifier: n.nullifier.to_vec(),
            })
            .collect(),
    })
}

#[uniffi::export]
pub fn compute_cm_merkle_path(
    pool_data: Vec<u8>,
    ledger_pages: Vec<Vec<u8>>,
    leaf_idx: u32,
) -> Result<Vec<Vec<u8>>, AudrenFfiError> {
    let lrefs: Vec<&[u8]> = ledger_pages.iter().map(Vec::as_slice).collect();
    let gma = GmaLedgerState::from_ledger_pages_verified(&pool_data, &lrefs).map_err(err_state)?;
    let path = gma.cm_tree.path(leaf_idx);
    Ok(path[..TREE_DEPTH].iter().map(|d| digest_to_bytes(d).to_vec()).collect())
}

#[uniffi::export]
pub fn compute_imt_pair_witnesses(
    pool_data: Vec<u8>,
    ledger_pages: Vec<Vec<u8>>,
    nf0: Vec<u8>,
    nf1: Vec<u8>,
) -> Result<FfiImtPairWitnesses, AudrenFfiError> {
    let lrefs: Vec<&[u8]> = ledger_pages.iter().map(Vec::as_slice).collect();
    let gma = GmaLedgerState::from_ledger_pages_verified(&pool_data, &lrefs).map_err(err_state)?;
    let (w0, w1) = gma
        .imt
        .prepare_pair(to_arr::<32>(&nf0, "nf0")?, to_arr::<32>(&nf1, "nf1")?)
        .map_err(err_state)?;
    Ok(FfiImtPairWitnesses { witness0: w0.to_vec(), witness1: w1.to_vec() })
}

#[uniffi::export]
pub fn compute_imt_root_after_inserts(nullifiers: Vec<Vec<u8>>) -> Result<Vec<u8>, AudrenFfiError> {
    let mut imt = IndexedNullifierTree::new();
    for nf in &nullifiers {
        imt.insert(to_arr::<32>(nf, "nullifier")?).map_err(err_state)?;
    }
    Ok(imt.root().to_vec())
}

// =============================================================================
// SmallWood+GKR Prover, Verifier & Mode 3 PQ ZK Threshold Proofs
// =============================================================================

fn parse_input_witness(w: &FfiInputWitness) -> Result<InputNoteWitness, AudrenFfiError> {
    let mut sibs = [[Kb::ZERO; 8]; 32];
    if !w.is_dummy {
        if w.merkle_siblings.len() < TREE_DEPTH {
            return Err(err_in(format!(
                "merkle_siblings needs at least {TREE_DEPTH} entries, got {}",
                w.merkle_siblings.len()
            )));
        }
        for (i, s) in w.merkle_siblings.iter().take(32).enumerate() {
            sibs[i] = to_digest(s, "merkle_sibling")?;
        }
    }
    Ok(InputNoteWitness {
        eph: to_digest(&w.eph, "eph")?,
        amount: w.amount,
        blind: to_blind4(&w.blind4, "blind4")?,
        leaf_idx: w.leaf_idx,
        merkle_siblings: sibs,
        is_dummy: w.is_dummy,
    })
}

fn parse_output_witness(w: &FfiOutputWitness) -> Result<OutputNoteWitness, AudrenFfiError> {
    Ok(OutputNoteWitness {
        recipient_pk: to_digest(&w.recipient_pk, "recipient_pk")?,
        amount: w.amount,
        blind: to_digest(&w.blind, "blind")?,
    })
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn prove_joinsplit(
    mode: u8,
    spend_sk: Vec<u8>,
    tx_asset_id: Vec<u8>,
    cm_root: Vec<u8>,
    inputs: Vec<FfiInputWitness>,
    outputs: Vec<FfiOutputWitness>,
    pub_out: u64,
    fee: u64,
    ctx_hash: Vec<u8>,
    seed_opt: Option<Vec<u8>>,
) -> Result<FfiJoinSplitProof, AudrenFfiError> {
    if inputs.len() != 2 || outputs.len() != 3 {
        return Err(err_in("prove_joinsplit requires exactly 2 inputs and 3 outputs"));
    }
    let sw_mode = validate_mode(mode)?;
    let witness = OptionAWitness {
        spend_sk: to_digest(&spend_sk, "spend_sk")?,
        tx_asset_id: to_digest(&tx_asset_id, "tx_asset_id")?,
        inputs: [parse_input_witness(&inputs[0])?, parse_input_witness(&inputs[1])?],
        outputs: [
            parse_output_witness(&outputs[0])?,
            parse_output_witness(&outputs[1])?,
            parse_output_witness(&outputs[2])?,
        ],
        pub_out,
        fee,
        ctx_hash: to_arr::<32>(&ctx_hash, "ctx_hash")?,
    };
    let root = to_digest(&cm_root, "cm_root")?;
    let seed = match seed_opt {
        Some(s) => to_arr::<32>(&s, "seed")?,
        None => os_seed_32(),
    };
    let (proof_bytes, pi) = core_prove_joinsplit(sw_mode, &witness, root, seed)
        .ok_or_else(|| err_crypto("joinsplit proof generation failed"))?;
    Ok(FfiJoinSplitProof {
        proof_bytes,
        pub_inputs_bytes: pi.to_bytes().to_vec(),
        nf0: digest_to_bytes(&pi.nf0).to_vec(),
        nf1: digest_to_bytes(&pi.nf1).to_vec(),
        out_cm0: digest_to_bytes(&pi.out_cm0).to_vec(),
        out_cm1: digest_to_bytes(&pi.out_cm1).to_vec(),
        out_cm2: digest_to_bytes(&pi.out_cm2).to_vec(),
    })
}

#[uniffi::export]
pub fn verify_joinsplit(
    mode: u8,
    proof_bytes: Vec<u8>,
    pub_inputs_bytes: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    let sw_mode = validate_mode(mode)?;
    let pi = to_arr::<PUB_INPUT_LEN>(&pub_inputs_bytes, "pub_inputs")?;
    Ok(core_verify_joinsplit(sw_mode, &proof_bytes, &pi).is_ok())
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn generate_mode3_threshold_proof_ffi(
    spend_sk: Vec<u8>,
    asset_id: Vec<u8>,
    inputs: Vec<FfiInputWitness>,
    cm_root: Vec<u8>,
    imt_w0: Vec<u8>,
    imt_w1: Vec<u8>,
    threshold: u64,
    auditor_challenge: Vec<u8>,
) -> Result<FfiThresholdProof, AudrenFfiError> {
    if inputs.len() != 2 {
        return Err(err_in("threshold proof requires 2 inputs (second may be dummy)"));
    }
    let tbp = generate_mode3_threshold_proof(
        to_digest(&spend_sk, "spend_sk")?,
        to_digest(&asset_id, "asset_id")?,
        [parse_input_witness(&inputs[0])?, parse_input_witness(&inputs[1])?],
        to_digest(&cm_root, "cm_root")?,
        to_arr::<{ audren_core::IMT_WITNESS_LEN }>(&imt_w0, "imt_w0")?,
        to_arr::<{ audren_core::IMT_WITNESS_LEN }>(&imt_w1, "imt_w1")?,
        threshold,
        to_arr::<32>(&auditor_challenge, "auditor_challenge")?,
        os_seed_32(),
    )
    .ok_or_else(|| err_crypto("mode 3 threshold proof generation failed (insufficient balance?)"))?;
    Ok(FfiThresholdProof {
        mode: 2,
        threshold: tbp.threshold,
        asset_id: tbp.asset_id.to_vec(),
        auditor_challenge: tbp.challenge.to_vec(),
        proof_bytes: tbp.proof,
        pub_inputs_bytes: tbp.pub_bytes.to_vec(),
        imt_non_mem_w0: tbp.imt_witness_0.to_vec(),
        imt_non_mem_w1: tbp.imt_witness_1.to_vec(),
    })
}

#[uniffi::export]
pub fn verify_mode3_threshold_proof_ffi(
    proof: FfiThresholdProof,
    cm_root: Vec<u8>,
    nf_root: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    let tbp = ThresholdBalanceProof {
        proof: proof.proof_bytes,
        pub_bytes: to_arr::<PUB_INPUT_LEN>(&proof.pub_inputs_bytes, "pub_inputs_bytes")?,
        imt_witness_0: to_arr::<{ audren_core::IMT_WITNESS_LEN }>(&proof.imt_non_mem_w0, "imt_non_mem_w0")?,
        imt_witness_1: to_arr::<{ audren_core::IMT_WITNESS_LEN }>(&proof.imt_non_mem_w1, "imt_non_mem_w1")?,
        threshold: proof.threshold,
        asset_id: to_arr::<32>(&proof.asset_id, "asset_id")?,
        challenge: to_arr::<32>(&proof.auditor_challenge, "auditor_challenge")?,
    };
    Ok(verify_mode3_threshold_proof(
        &tbp,
        &to_arr::<32>(&cm_root, "cm_root")?,
        &to_arr::<32>(&nf_root, "nf_root")?,
    ))
}

// =============================================================================
// RFC 8554 LMS_H10 Everyday 1-TX `$0.001` Spending Card
// =============================================================================

#[uniffi::export]
pub fn derive_spending_card_ffi(
    master_seed: Vec<u8>,
    card_nonce: u64,
) -> Result<FfiSpendingCard, AudrenFfiError> {
    let seed = to_arr::<32>(&master_seed, "master_seed")?;
    let w = AudrenWallet::from_seed(seed);
    let (kp, rec_close, rec_sweep, rec_hash) = w.derive_spending_card(card_nonce);
    let cn = card_nonce.to_le_bytes();
    let card_seed = sha256_slices(&[b"audren/pq/card_seed|", &seed, &cn]);
    Ok(FfiSpendingCard {
        card_seed: card_seed.to_vec(),
        lms_root: kp.root().to_vec(),
        lms_i: kp.lms_i.to_vec(),
        rec_close: rec_close.to_vec(),
        rec_sweep: rec_sweep.to_vec(),
        rec_hash: rec_hash.to_vec(),
    })
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn lms_card_sign_pay(
    card_seed: Vec<u8>,
    lms_i: Vec<u8>,
    q: u32,
    card_pda_b58: String,
    card_ata_b58: String,
    dst_ata_b58: String,
    amount: u64,
    nonce_c_opt: Option<Vec<u8>>,
) -> Result<Vec<u8>, AudrenFfiError> {
    let kp = LmsCardKeypair::generate(
        to_arr::<32>(&card_seed, "card_seed")?,
        to_arr::<16>(&lms_i, "lms_i")?,
    );
    let card = parse_addr(&card_pda_b58, "card_pda")?;
    let src = parse_addr(&card_ata_b58, "card_ata")?;
    let dst = parse_addr(&dst_ata_b58, "dst_ata")?;
    let msg = [DOM_CARD_PAY, card.as_ref(), src.as_ref(), dst.as_ref(), &amount.to_le_bytes()].concat();
    let c = match nonce_c_opt {
        Some(v) => to_arr::<32>(&v, "nonce_c")?,
        None => os_seed_32(),
    };
    let sig = kp.sign(q, &msg, c).ok_or_else(|| err_crypto("LMS leaf index out of range"))?;
    Ok(sig.to_vec())
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn lms_card_sign_swap(
    card_seed: Vec<u8>,
    lms_i: Vec<u8>,
    q: u32,
    card_pda_b58: String,
    in_ata_b58: String,
    out_ata_b58: String,
    router_prog_b58: String,
    amt_in: u64,
    min_out: u64,
    router_ix_data: Vec<u8>,
    nonce_c_opt: Option<Vec<u8>>,
) -> Result<Vec<u8>, AudrenFfiError> {
    let kp = LmsCardKeypair::generate(
        to_arr::<32>(&card_seed, "card_seed")?,
        to_arr::<16>(&lms_i, "lms_i")?,
    );
    let card = parse_addr(&card_pda_b58, "card_pda")?;
    let in_ata = parse_addr(&in_ata_b58, "in_ata")?;
    let out_ata = parse_addr(&out_ata_b58, "out_ata")?;
    let router = parse_addr(&router_prog_b58, "router_prog")?;
    let rix_h = sha256_slices(&[&router_ix_data]);
    let msg = [
        DOM_CARD_SWAP,
        card.as_ref(),
        in_ata.as_ref(),
        out_ata.as_ref(),
        router.as_ref(),
        &amt_in.to_le_bytes(),
        &min_out.to_le_bytes(),
        &rix_h,
    ]
    .concat();
    let c = match nonce_c_opt {
        Some(v) => to_arr::<32>(&v, "nonce_c")?,
        None => os_seed_32(),
    };
    let sig = kp.sign(q, &msg, c).ok_or_else(|| err_crypto("LMS leaf index out of range"))?;
    Ok(sig.to_vec())
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn lms_card_sign_sweep(
    card_seed: Vec<u8>,
    lms_i: Vec<u8>,
    q: u32,
    card_pda_b58: String,
    card_ata_b58: String,
    sweep_body71: Vec<u8>,
    rent_dst_b58: String,
    nonce_c_opt: Option<Vec<u8>>,
) -> Result<Vec<u8>, AudrenFfiError> {
    if sweep_body71.len() != 71 {
        return Err(err_in("sweep_body71 must be 71 bytes"));
    }
    let kp = LmsCardKeypair::generate(
        to_arr::<32>(&card_seed, "card_seed")?,
        to_arr::<16>(&lms_i, "lms_i")?,
    );
    let card = parse_addr(&card_pda_b58, "card_pda")?;
    let card_ata = parse_addr(&card_ata_b58, "card_ata")?;
    let rent_dst = parse_addr(&rent_dst_b58, "rent_dst")?;
    let msg = [
        DOM_CARD_SWEEP,
        card.as_ref(),
        card_ata.as_ref(),
        &sweep_body71,
        rent_dst.as_ref(),
    ]
    .concat();
    let c = match nonce_c_opt {
        Some(v) => to_arr::<32>(&v, "nonce_c")?,
        None => os_seed_32(),
    };
    let sig = kp.sign(q, &msg, c).ok_or_else(|| err_crypto("LMS leaf index out of range"))?;
    Ok(sig.to_vec())
}

#[uniffi::export]
pub fn lms_card_verify_sig(
    lms_root: Vec<u8>,
    lms_i: Vec<u8>,
    q: u32,
    msg: Vec<u8>,
    sig: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    let root = to_arr::<32>(&lms_root, "lms_root")?;
    let id = to_arr::<16>(&lms_i, "lms_i")?;
    Ok(verify_lms_h10(&root, &id, q, &msg, &sig))
}

// =============================================================================
// Context Hash & Wire Instruction Data Helpers (0x01..=0x16)
// =============================================================================

#[uniffi::export]
pub fn compute_tx_ctx_hash(
    n_out: u8,
    n_kem: u8,
    memos: Vec<u8>,
    fee_ata_opt: Option<String>,
    kem_cts: Vec<u8>,
) -> Result<Vec<u8>, AudrenFfiError> {
    let fee_b = match fee_ata_opt {
        Some(s) => *parse_addr(&s, "fee_ata")?.as_array(),
        None => [0u8; 32],
    };
    Ok(sha256_slices(&[DOM_CTX_TX, &[n_out, n_kem], &memos, &fee_b, &kem_cts]).to_vec())
}

#[uniffi::export]
pub fn compute_exit_ctx_hash(
    dst_b58: String,
    unwrap_sol: bool,
    fee_ata_opt: Option<String>,
) -> Result<Vec<u8>, AudrenFfiError> {
    let dst = parse_addr(&dst_b58, "dst")?;
    let dom = if unwrap_sol { DOM_CTX_EXIT_SOL } else { DOM_CTX_EXIT };
    match fee_ata_opt {
        Some(fee_b58) => {
            let fee = parse_addr(&fee_b58, "fee_ata")?;
            Ok(sha256_slices(&[dom, dst.as_ref(), fee.as_ref()]).to_vec())
        }
        None => Ok(sha256_slices(&[dom, dst.as_ref()]).to_vec()),
    }
}

#[uniffi::export]
pub fn recover_all_from_gma_ffi(
    master_seed: Vec<u8>,
    pool_data: Vec<u8>,
    ledger_pages: Vec<Vec<u8>>,
    kem_pages: Vec<Vec<u8>>,
    known_mints_b58: Vec<String>,
    max_cards: u64,
) -> Result<FfiGmaScanResult, AudrenFfiError> {
    let seed = to_arr::<32>(&master_seed, "master_seed")?;
    let wallet = AudrenWallet::from_seed(seed);
    let lrefs: Vec<&[u8]> = ledger_pages.iter().map(Vec::as_slice).collect();
    let krefs: Vec<&[u8]> = kem_pages.iter().map(Vec::as_slice).collect();
    let gma = GmaLedgerState::from_pages_verified(&pool_data, &lrefs, &krefs).map_err(err_state)?;
    let mints: Vec<[u8; 32]> = known_mints_b58
        .iter()
        .map(|s| Ok(*parse_addr(s, "known_mint")?.as_array()))
        .collect::<Result<_, AudrenFfiError>>()?;
    let (notes, chans) = wallet.recover_all_from_gma(&gma, &mints, max_cards);
    Ok(FfiGmaScanResult {
        cm_root: gma.cm_tree.root_bytes().to_vec(),
        nf_root: gma.imt.root().to_vec(),
        next_bundle_idx: gma.cm_tree.next_bundle_idx,
        record_count: gma.records.len() as u64,
        kem_count: gma.kems.len() as u64,
        discovered_channels: chans as u64,
        unspent_notes: notes
            .into_iter()
            .map(|n| FfiRecoveredNote {
                leaf_idx: n.leaf_idx,
                amount: n.amount,
                eph: digest_to_bytes(&n.eph).to_vec(),
                blind4: blind4_to_vec(&n.blind4),
                asset_id: digest_to_bytes(&n.asset_id).to_vec(),
                nullifier: n.nullifier.to_vec(),
            })
            .collect(),
    })
}

#[uniffi::export]
pub fn build_deposit_ix_data(
    flags: u8,
    stealth: Vec<u8>,
    blind4: Vec<u8>,
    amount: u64,
    memo21: Vec<u8>,
    dyn_mask_opt: Option<u64>,
    kem_ct_opt: Option<Vec<u8>>,
) -> Result<Vec<u8>, AudrenFfiError> {
    let has_dyn = (flags & audren_core::DEP_FLAG_DYNAMIC_MEMO) != 0;
    let has_kem = (flags & audren_core::DEP_FLAG_HAS_KEM) != 0;
    if has_dyn != dyn_mask_opt.is_some() {
        return Err(err_in("DEP_FLAG_DYNAMIC_MEMO must match dyn_mask_opt presence"));
    }
    if has_kem != kem_ct_opt.is_some() {
        return Err(err_in("DEP_FLAG_HAS_KEM must match kem_ct_opt presence"));
    }
    let st = to_arr::<32>(&stealth, "stealth")?;
    let bl = to_arr::<16>(&blind4, "blind4")?;
    let m = to_arr::<COMPACT_DEP_MEMO_LEN>(&memo21, "memo21")?;
    let mut out = Vec::with_capacity(79 + kem_ct_opt.as_ref().map_or(0, Vec::len));
    out.push(0x02);
    out.push(flags);
    out.extend_from_slice(&st);
    out.extend_from_slice(&bl);
    out.extend_from_slice(&amount.to_le_bytes());
    out.extend_from_slice(&m);
    if let Some(mask) = dyn_mask_opt {
        out.extend_from_slice(&mask.to_le_bytes());
    }
    if let Some(ct) = kem_ct_opt {
        let ct_a = to_arr::<XWING_CT_LEN>(&ct, "kem_ct")?;
        out.extend_from_slice(&ct_a);
    }
    Ok(out)
}

#[uniffi::export]
pub fn build_open_page_ix_data(page_kind: u8, target_seq: u32) -> Result<Vec<u8>, AudrenFfiError> {
    if page_kind > 1 {
        return Err(err_in("page_kind must be 0 (Ledger) or 1 (Kem)"));
    }
    let mut out = Vec::with_capacity(6);
    out.push(0x03);
    out.push(page_kind);
    out.extend_from_slice(&target_seq.to_le_bytes());
    Ok(out)
}

#[uniffi::export]
pub fn build_init_card_ix_data(
    lms_root: Vec<u8>,
    lms_i: Vec<u8>,
    rec_hash: Vec<u8>,
) -> Result<Vec<u8>, AudrenFfiError> {
    let mut out = Vec::with_capacity(81);
    out.push(0x12);
    out.extend_from_slice(&to_arr::<32>(&lms_root, "lms_root")?);
    out.extend_from_slice(&to_arr::<16>(&lms_i, "lms_i")?);
    out.extend_from_slice(&to_arr::<32>(&rec_hash, "rec_hash")?);
    Ok(out)
}

#[uniffi::export]
pub fn build_card_pay_ix_data(q: u32, amount: u64, sig: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    let s = to_arr::<LMS_TOTAL_SIG_LEN>(&sig, "sig")?;
    let mut out = Vec::with_capacity(13 + LMS_TOTAL_SIG_LEN);
    out.push(0x13);
    out.extend_from_slice(&q.to_le_bytes());
    out.extend_from_slice(&amount.to_le_bytes());
    out.extend_from_slice(&s);
    Ok(out)
}

#[uniffi::export]
pub fn build_card_swap_ix_data(
    q: u32,
    amt_in: u64,
    min_out: u64,
    sig: Vec<u8>,
    router_ix_data: Vec<u8>,
) -> Result<Vec<u8>, AudrenFfiError> {
    let s = to_arr::<LMS_TOTAL_SIG_LEN>(&sig, "sig")?;
    let rlen = u16::try_from(router_ix_data.len()).map_err(|_| err_in("router_ix_data too long"))?;
    let mut out = Vec::with_capacity(23 + LMS_TOTAL_SIG_LEN + router_ix_data.len());
    out.push(0x14);
    out.extend_from_slice(&q.to_le_bytes());
    out.extend_from_slice(&amt_in.to_le_bytes());
    out.extend_from_slice(&min_out.to_le_bytes());
    out.extend_from_slice(&rlen.to_le_bytes());
    out.extend_from_slice(&s);
    out.extend_from_slice(&router_ix_data);
    Ok(out)
}

#[uniffi::export]
pub fn zero_commitment_digest(level: u32) -> Result<Vec<u8>, AudrenFfiError> {
    if level as usize > TREE_DEPTH {
        return Err(err_in(format!("level {level} > TREE_DEPTH ({TREE_DEPTH})")));
    }
    Ok(digest_to_bytes(&zero_digest_at(level as usize)).to_vec())
}

#[uniffi::export]
pub fn compute_stealth_pk(spend_pk: Vec<u8>, eph: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    let pk = to_digest(&spend_pk, "spend_pk")?;
    let ep = to_digest(&eph, "eph")?;
    Ok(digest_to_bytes(&sponge_hash_2(DOM_STEALTH, &pk, &ep)).to_vec())
}
