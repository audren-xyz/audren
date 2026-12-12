//! Audren v2 Mobile & Native FFI Facade (UniFFI -> Swift for iOS/macOS & Kotlin for Android/JVM).
//!
//! Hash-based note ownership, hybrid post-quantum confidentiality for supported
//! recipient memos, and classical BLS12-381 spend soundness.
//!
//! Exposes all Audren v2 building blocks backed directly by `audren-core`, `audren-circuits`,
//! and `audren-client` with zero duplicated cryptography and zero transcript drift:
//! 1. Keys, X-Wing (`draft-connolly-cfrg-xwing-kem-11`), dual BIP-350 Bech32m `aud1...` &
//!    `audpq1...` stealth addresses, Mode 2 `FullViewingKey`, and deterministic `DefiSessionKeypair`
//! 2. All 18 canonical `audren_pq1_*` PDAs, ATA derivation, and zero-copy `AUDQ*` account decoders
//! 3. Zero-indexer unified `H = 26` `CompactWalletStore`, PQ symmetric self-memos (`HKDF(nk)`),
//!    X-Wing recipient memos, and `from_untrusted_cache_with_birthday` / `authenticate_notes_with_fvk`
//! 4. Local BLS12-381 Groth16 proving (`27,166` R1CS, `4,457 B` witness ABI -> `480 B` output)
//!    and all 10 v2 instruction builders (`0x10..=0x19`)
//! 5. Mode 1 `SelectiveDisclosureProof`, Mode 3 `ThresholdBalanceProof` (`audren-balance-proof/v2`),
//!    and `audren-bearer/v2` portable bearer notes with PQ-symmetric memos

use std::{collections::BTreeSet, str::FromStr, sync::OnceLock};

use audren_circuits::{
    decode_joinsplit_witness_bytes,
    note::{compute_deposit_user_pre, derive_asset_id, derive_nullifier_key, derive_spend_pk},
    poseidon::{fr_from_be_bytes_strict, fr_to_be_bytes, poseidon2_hash3},
    solana_export::proof_to_solana_compressed_192,
    try_prove_joinsplit, PROVE_OUTPUT_BYTES, WITNESS_TOTAL_BYTES,
};
use audren_client::{
    balance_proof::{
        compute_balance_proof_ctx_hash as rust_compute_balance_proof_ctx_hash,
        decode_balance_proof_header as rust_decode_balance_proof_header,
        derive_balance_proof_rpc_accounts as rust_derive_balance_proof_rpc_accounts,
        derive_gateway_holdings_challenge as rust_derive_gateway_holdings_challenge,
        encode_balance_proof_header as rust_encode_balance_proof_header,
        prove_threshold_balance_from_store_os_rng as rust_prove_threshold_balance_from_store_os_rng,
        verify_threshold_balance_proof_crypto as rust_verify_threshold_balance_proof_crypto,
        verify_threshold_balance_proof_end_to_end as rust_verify_threshold_balance_proof_end_to_end,
        BalanceProofVerifyExpectation as RustBalanceProofVerifyExpectation,
        RootVerificationSource as RustRootVerificationSource,
        ThresholdBalanceProof as RustThresholdBalanceProof,
    },
    bearer::{
        build_bearer_claim_uri as rust_build_bearer_claim_uri,
        decode_bearer_note as rust_decode_bearer_note,
        derive_bearer_keys as rust_derive_bearer_keys,
        derive_bearer_seed as rust_derive_bearer_seed,
        encode_bearer_note as rust_encode_bearer_note,
        plan_bearer_inspect_nullifiers as rust_plan_bearer_inspect_nullifiers,
        plan_bearer_inspect_pages as rust_plan_bearer_inspect_pages,
        plan_bearer_inspect_siblings as rust_plan_bearer_inspect_siblings,
        prepare_bearer_note as rust_prepare_bearer_note,
        prepare_dynamic_bearer_deposit as rust_prepare_dynamic_bearer_deposit,
        verify_bearer_note_from_accounts as rust_verify_bearer_note_from_accounts,
        BearerNetwork as RustBearerNetwork, BearerNoteStatus as RustBearerNoteStatus,
        EncodeBearerNoteParams as RustEncodeBearerNoteParams,
    },
    instructions::{
        compute_page_rollovers, compute_soundness_canary_ctx as rust_compute_soundness_canary_ctx,
        deterministic_deposit_rent_fee, plan_auto_open_pages as rust_plan_auto_open_pages,
        timelock_hash_accept_authority as rust_timelock_hash_accept_authority,
        timelock_hash_loosen_vault_guard as rust_timelock_hash_loosen_vault_guard,
        timelock_hash_reduce_delay as rust_timelock_hash_reduce_delay,
        timelock_hash_renounce_authority as rust_timelock_hash_renounce_authority,
        timelock_hash_rotate_vk as rust_timelock_hash_rotate_vk,
        timelock_hash_set_guardian as rust_timelock_hash_set_guardian,
        timelock_hash_unpause as rust_timelock_hash_unpause,
        try_build_archive_root, try_build_deposit, try_build_exec_via_escrow, try_build_init_pool,
        try_build_open_page, try_build_register_kem_key, try_build_set_paused, try_build_transact,
        try_build_trip_soundness_canary, try_build_update_pool, try_compute_exec_ctx_hash,
        try_compute_transact_ctx_hash, AudrenAccountMeta, AudrenInstruction, DepositParams,
        ExecCtxWritableAccounts, ExecViaEscrowOptions, ExecViaEscrowParams, TransactParams,
        TransactPublicOutflow, UpdatePoolAction,
    },
    keys::{
        build_audren_payment_uri as rust_build_audren_payment_uri,
        compute_kem_id as rust_compute_kem_id, compute_kem_key_hash as rust_compute_kem_key_hash,
        derive_decoy_key as rust_derive_decoy_key,
        derive_refund_blinding as rust_derive_refund_blinding,
        derive_refund_mask_72 as rust_derive_refund_mask_72,
        derive_self_memo_key as rust_derive_self_memo_key,
        encode_payment_id as rust_encode_payment_id,
        encrypt_note_memo_derand as rust_encrypt_note_memo_derand,
        encrypt_note_memo_with_payment_id as rust_encrypt_note_memo_with_pid,
        encrypt_self_change_with_xwing_padding as rust_encrypt_self_change_xwing,
        encrypt_self_note_memo_with_payment_id as rust_encrypt_self_memo_with_pid,
        is_valid_audren_address as rust_is_valid_audren_address,
        parse_audren_payment_uri as rust_parse_audren_payment_uri,
        prepare_dynamic_note_memo as rust_prepare_dynamic_note_memo,
        prepare_dynamic_self_note_memo as rust_prepare_dynamic_self_note_memo,
        try_decrypt_memo_entry as rust_try_decrypt_memo_entry, AudrenAddress, AudrenFullAddress,
        AudrenKeys, AudrenPaymentUriParams, FullViewingKey, SelectiveDisclosureProof,
    },
    pda,
    prover::{prove_joinsplit_from_store_os_rng, AudrenProver, StoreJoinSplitOutputSpec},
    router::{
        compute_exec_router_input_amount, inspect_token2022_unsafe_self_pay,
        parse_token2022_transfer_hook, pick_random_escrow_shard as rust_pick_random_escrow_shard,
        prepare_escrow_accounts_for_audren as rust_prepare_escrow_accounts_for_audren,
        prepare_exec_via_escrow_action as rust_prepare_exec_via_escrow_action,
        DEFAULT_DEVNET_GATEWAY_URL, DEFAULT_GATEWAY_URL, JUPITER_CPI_EXCLUDED_DEXES,
    },
    scanner::{
        decode_global_root_history_boxed, decode_kem_key_registry, decode_pool_guardian,
        decode_pool_state, decode_root_checkpoint, decode_tree_header_with_optional_stable,
        decode_vault_guard, try_select_hrw_page_decoys,
    },
    store::{
        plan_multi_note_spend_with_fee_excluding, CompactWalletStore, NoteSelectionStrategy,
        OwnedNote, SpendPlan,
    },
    xwing::{xwing_decapsulate, xwing_encapsulate_derand},
    ClientError,
};
use audren_core::{
    instruction::GROTH16_PROOF_LEN,
    layout::{
        DYN_MEMO_HEAD_LEN, MEMO_CT_LEN, MEMO_ENTRY_WIRE_LEN, MEMO_PAYMENT_ID_LEN, SiblingRecord,
        VaultGuard,
    },
    poseidon2::try_poseidon2_perm_t3,
    AUDREN_PROGRAM_ID, CU_LIMIT_ARCHIVE_ROOT, CU_LIMIT_DEPOSIT, CU_LIMIT_DEPOSIT_HOOK,
    CU_LIMIT_EXEC_VIA_ESCROW_BASE, CU_LIMIT_INIT_POOL, CU_LIMIT_OPEN_PAGE,
    CU_LIMIT_REGISTER_KEM_KEY, CU_LIMIT_ROTATE_VK, CU_LIMIT_TRANSACT_FULL_EXIT,
    CU_LIMIT_TRANSACT_PRIVATE, CU_LIMIT_TRANSACT_WITHDRAW, CU_LIMIT_TRANSACT_WITHDRAW_HOOK,
    CU_LIMIT_TRIP_SOUNDNESS_CANARY, PROTOCOL_VERSION, XWING_CT_LEN, XWING_PK_LEN,
};
use rand::{rngs::OsRng, RngCore};
use solana_address::Address;
use zeroize::{Zeroize, Zeroizing};

uniffi::setup_scaffolding!();

static GLOBAL_PROVER: OnceLock<AudrenProver> = OnceLock::new();

fn prover() -> &'static AudrenProver {
    GLOBAL_PROVER.get_or_init(AudrenProver::from_canonical_pk)
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum AudrenFfiError {
    #[error("invalid argument: {msg}")]
    InvalidArgument { msg: String },
    #[error("cryptographic error: {msg}")]
    CryptoError { msg: String },
    #[error("proof generation or verification error: {msg}")]
    ProverError { msg: String },
    #[error("witness or account error: {msg}")]
    WitnessError { msg: String },
}

impl From<ClientError> for AudrenFfiError {
    fn from(e: ClientError) -> Self {
        match e {
            ClientError::InvalidEncoding(m) => AudrenFfiError::InvalidArgument {
                msg: m.to_string(),
            },
            ClientError::InvalidFieldElement => AudrenFfiError::InvalidArgument {
                msg: "non-canonical BLS12-381 scalar".to_string(),
            },
            ClientError::Crypto(m) => AudrenFfiError::CryptoError { msg: m.to_string() },
            ClientError::InvalidProofInput(m) => AudrenFfiError::ProverError { msg: m.to_string() },
            ClientError::WitnessNotFound(m) => AudrenFfiError::WitnessError { msg: m.to_string() },
        }
    }
}

fn parse_addr(s: &str, label: &str) -> Result<Address, AudrenFfiError> {
    Address::from_str(s.trim()).map_err(|_| AudrenFfiError::InvalidArgument {
        msg: format!("invalid base58 Solana address for {label}"),
    })
}

fn fixed_bytes<const N: usize>(v: &[u8], label: &str) -> Result<[u8; N], AudrenFfiError> {
    v.try_into().map_err(|_| AudrenFfiError::InvalidArgument {
        msg: format!("{label} must be exactly {N} bytes (got {})", v.len()),
    })
}

fn parse_hex_32(s: &str, label: &str) -> Result<[u8; 32], AudrenFfiError> {
    let trimmed = s.trim();
    if !trimmed.is_ascii()
        || trimmed.len() != 64
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(AudrenFfiError::InvalidArgument {
            msg: format!("{label} must be 64 ASCII hex chars"),
        });
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).map_err(|_| {
            AudrenFfiError::InvalidArgument {
                msg: format!("invalid hex in {label}"),
            }
        })?;
    }
    Ok(out)
}

fn to_ffi_ix(ix: AudrenInstruction) -> FfiInstruction {
    FfiInstruction {
        program_id: Address::new_from_array(ix.program_id).to_string(),
        accounts: ix
            .accounts
            .into_iter()
            .map(|m| FfiAccountMeta {
                pubkey: Address::new_from_array(m.pubkey).to_string(),
                is_signer: m.is_signer,
                is_writable: m.is_writable,
            })
            .collect(),
        data: ix.data,
    }
}

fn from_ffi_metas(metas: &[FfiAccountMeta]) -> Result<Vec<AudrenAccountMeta>, AudrenFfiError> {
    metas
        .iter()
        .map(|m| {
            let pk = parse_addr(&m.pubkey, "account_meta.pubkey")?;
            Ok(AudrenAccountMeta {
                pubkey: pk.to_bytes(),
                is_signer: m.is_signer,
                is_writable: m.is_writable,
            })
        })
        .collect()
}

fn fvk_from_ffi(fvk: &FfiFullViewingKey) -> Result<FullViewingKey, AudrenFfiError> {
    Ok(FullViewingKey {
        spend_pk: fixed_bytes(&fvk.spend_pk, "fvk.spend_pk")?,
        nk: fixed_bytes(&fvk.nk, "fvk.nk")?,
        xwing_seed: fixed_bytes(&fvk.xwing_seed, "fvk.xwing_seed")?,
    })
}

fn keys_to_ffi(k: AudrenKeys) -> Result<FfiAudrenKeys, AudrenFfiError> {
    let short_address = k.address().encode()?;
    let full_address = k.full_address().encode()?;
    Ok(FfiAudrenKeys {
        spend_sk: k.spend_sk.to_vec(),
        spend_pk: k.spend_pk.to_vec(),
        nk: k.nk.to_vec(),
        xwing_seed: k.xwing_seed.to_vec(),
        xwing_pk: k.xwing_pk.to_vec(),
        kem_key_hash: k.kem_key_hash.to_vec(),
        short_address,
        full_address,
    })
}

// =============================================================================
// FFI Records (Zero-Panic Data Contracts)
// =============================================================================

#[derive(Clone, uniffi::Record)]
pub struct FfiAudrenKeys {
    pub spend_sk: Vec<u8>,
    pub spend_pk: Vec<u8>,
    pub nk: Vec<u8>,
    pub xwing_seed: Vec<u8>,
    pub xwing_pk: Vec<u8>,
    pub kem_key_hash: Vec<u8>,
    pub short_address: String,
    pub full_address: String,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiFullViewingKey {
    pub spend_pk: Vec<u8>,
    pub nk: Vec<u8>,
    pub xwing_seed: Vec<u8>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiDefiSessionKeypair {
    pub protocol_tag: String,
    pub session_nonce: u64,
    pub secret_key: Vec<u8>,
    pub pubkey_b58: String,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPdaResult {
    pub address: String,
    pub bump: u8,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiDecodedShortAddress {
    pub spend_pk: Vec<u8>,
    pub kem_key_hash: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiDecodedFullAddress {
    pub spend_pk: Vec<u8>,
    pub xwing_pk: Vec<u8>,
    pub kem_key_hash: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPaymentUriParams {
    pub address: String,
    pub amount: Option<u64>,
    pub mint: Option<String>,
    pub memo: Option<String>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiParsedPaymentUri {
    pub address: String,
    pub spend_pk: Vec<u8>,
    pub kem_key_hash: Vec<u8>,
    pub xwing_pk: Option<Vec<u8>>,
    pub amount: Option<u64>,
    pub mint: Option<String>,
    pub memo: Option<String>,
    pub payment_id: Option<Vec<u8>>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiXWingEncapResult {
    pub shared_secret: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub kem_id: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPoolState {
    pub version: u8,
    pub bump: u8,
    pub paused: u8,
    pub vk_id: u8,
    pub vault_auth_bump: u8,
    pub pool_id: u32,
    pub authority: String,
    pub pending_authority: String,
    pub authority_epoch: u64,
    pub note_rent_fee: u64,
    pub nf_rent_fee: u64,
    pub kem_rent_fee: u64,
    pub root_epoch_interval: u64,
    pub timelock_delay_slots: u64,
    pub timelock_pending_kind: u8,
    pub timelock_eta_slot: u64,
    pub timelock_action_hash: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiTreeHeader {
    pub version: u8,
    pub bump: u8,
    pub pool_id: u32,
    pub next_bundle_index: u64,
    pub next_sibling_index: u64,
    pub subroot_count: u64,
    pub next_memo_index: u64,
    pub next_kem_index: u64,
    pub nf_count: u64,
    pub stable_bundle_index: u64,
    pub digits: Vec<u8>,
    pub stable_digits: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiGlobalRootHistory {
    pub version: u8,
    pub bump: u8,
    pub vk_id: u8,
    pub pool_id: u32,
    pub epoch_interval: u64,
    pub latest_slot: u64,
    pub stable_slot: u64,
    pub slot_count: u32,
    pub slot_cursor: u32,
    pub epoch_count: u32,
    pub epoch_cursor: u32,
    pub latest_a_global: Vec<u8>,
    pub latest_sha256_root: Vec<u8>,
    pub stable_a_global: Vec<u8>,
    pub stable_sha256_root: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPoolGuardian {
    pub version: u8,
    pub bump: u8,
    pub pool_id: u32,
    pub authority_epoch: u64,
    pub guardian: String,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiVaultGuard {
    pub version: u8,
    pub bump: u8,
    pub enabled: bool,
    pub pool_id: u32,
    pub mint: String,
    pub max_outflow: u64,
    pub window_slots: u64,
    pub used_outflow: u64,
    pub last_slot: u64,
    pub max_single_tx: u64,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiVaultGuardEval {
    pub allowed: bool,
    pub next_used_outflow: u64,
    pub next_last_slot: u64,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiRootCheckpoint {
    pub version: u8,
    pub bump: u8,
    pub ring_kind: u8,
    pub vk_id: u8,
    pub pool_id: u32,
    pub root_slot: u64,
    pub archived_slot: u64,
    pub a_global: Vec<u8>,
    pub sha256_root: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiKemKeyRegistry {
    pub xwing_pk: Vec<u8>,
    pub kem_key_hash: Vec<u8>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiEncryptedXWingMemo {
    pub memo_entry: Vec<u8>,
    pub kem_ct: Vec<u8>,
    pub stealth_owner: Vec<u8>,
    pub user_pre: Vec<u8>,
    pub tweak: Vec<u8>,
    pub blinding: Vec<u8>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiEncryptedSelfMemo {
    pub memo_entry: Vec<u8>,
    pub stealth_owner: Vec<u8>,
    pub user_pre: Vec<u8>,
    pub tweak: Vec<u8>,
    pub blinding: Vec<u8>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiDynamicMemoPrep {
    pub dyn_memo_head: Vec<u8>,
    pub dyn_mask_72: Vec<u8>,
    pub memo_input_106: Vec<u8>,
    pub kem_ct: Option<Vec<u8>>,
    pub stealth_owner: Vec<u8>,
    pub user_pre: Vec<u8>,
    pub tweak: Vec<u8>,
    pub blinding: Vec<u8>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiDecryptedMemo {
    pub stealth_owner: Vec<u8>,
    pub tweak: Vec<u8>,
    pub blinding: Vec<u8>,
    pub amount: u64,
    pub mint: Vec<u8>,
    pub payment_id: Vec<u8>,
    pub is_dynamic: bool,
    pub is_refund: bool,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiSelectiveDisclosureProof {
    pub recipient_spend_pk: Vec<u8>,
    pub mint: Vec<u8>,
    pub amount: u64,
    pub tweak: Vec<u8>,
    pub effective_blinding: Vec<u8>,
    pub stealth_owner: Vec<u8>,
    pub commitment: Vec<u8>,
    pub bundle_index: u64,
    pub slot_in_bundle: u8,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiParsedSelectiveDisclosureProof {
    pub pool_id: u32,
    pub proof: FfiSelectiveDisclosureProof,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiAccountMeta {
    pub pubkey: String,
    pub is_signer: bool,
    pub is_writable: bool,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiInstruction {
    pub program_id: String,
    pub accounts: Vec<FfiAccountMeta>,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiIndexedAccountPage {
    pub page_seq: u64,
    pub account_data: Vec<u8>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiStoreMutationResult {
    pub store_json: String,
    pub count: u64,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiMintBalance {
    pub mint: String,
    pub amount: u64,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiOwnedNoteSummary {
    pub bundle_index: u64,
    pub slot_in_bundle: u8,
    pub bundle_kind: u8,
    pub memo_index: u64,
    pub mint: String,
    pub amount: u64,
    pub nullifier_hex: String,
    pub spent: bool,
    pub authenticated: bool,
}

impl core::fmt::Debug for FfiOwnedNoteSummary {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiOwnedNoteSummary")
            .field("bundle_index", &self.bundle_index)
            .field("slot_in_bundle", &self.slot_in_bundle)
            .field("bundle_kind", &self.bundle_kind)
            .field("memo_index", &self.memo_index)
            .field("mint", &self.mint)
            .field("amount", &self.amount)
            .field("nullifier_hex", &"<REDACTED>")
            .field("spent", &self.spent)
            .field("authenticated", &self.authenticated)
            .finish()
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiCompactStoreSummary {
    pub pool_id: u32,
    pub birthday_slot: u64,
    pub finalized_subroots: u64,
    pub frontier_bundle_start: u64,
    pub frontier_bundles_len: u64,
    pub next_memo_index: u64,
    pub next_nf_index: u64,
    pub balances: Vec<FfiMintBalance>,
    pub notes: Vec<FfiOwnedNoteSummary>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiNoteCoord {
    pub bundle_index: u64,
    pub slot_in_bundle: u8,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiJoinSplitOutputSpec {
    pub stealth_owner: Vec<u8>,
    pub mint: String,
    pub amount: u64,
    pub blinding: Vec<u8>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiProveJoinSplitFromStoreParams {
    pub spend_sk: Vec<u8>,
    pub store_json: String,
    pub tree_account_data: Vec<u8>,
    pub roots_account_data: Vec<u8>,
    pub input_coords: Vec<FfiNoteCoord>,
    pub outputs: Vec<FfiJoinSplitOutputSpec>,
    pub tx_asset_mint: String,
    pub public_asset_mint: Option<String>,
    pub public_amount_out: u64,
    pub relayer_fee_amount: u64,
    pub ctx_hash: Vec<u8>,
    pub omit_nf1: bool,
    pub exec_out_asset_mint: Option<String>,
    pub exec_out_stealth_owner: Option<Vec<u8>>,
    pub exec_out_blinding: Option<Vec<u8>>,
    pub exec_rfd_blinding: Option<Vec<u8>>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiJoinSplitProofBundle {
    pub proof_192: Vec<u8>,
    pub nf0: Vec<u8>,
    pub nf1: Vec<u8>,
    pub cm0: Vec<u8>,
    pub cm1: Vec<u8>,
    pub cm2: Vec<u8>,
    pub b_inner: Vec<u8>,
    pub exec_pre: Vec<u8>,
    pub out_pre: Vec<u8>,
    pub rfd_pre: Vec<u8>,
    pub root_ring_kind: u8,
    pub root_ring_idx: u8,
    pub a_global: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPageRolloverPlan {
    pub bundle_seq: u64,
    pub next_bundle_seq: Option<u64>,
    pub sibling_seq: u64,
    pub next_sibling_seq: Option<u64>,
    pub subroot_seq: u64,
    pub memo_seq: u64,
    pub next_memo_seq: Option<u64>,
    pub kem_seq: u64,
    pub next_kem_seq: Option<u64>,
    pub nf_page_seq: u64,
    pub next_nf_seq: Option<u64>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiOpenPageSpec {
    pub page_kind: u8,
    pub page_seq: u64,
    pub pda: String,
    pub mandatory: bool,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiMergePair {
    pub first: FfiNoteCoord,
    pub second: FfiNoteCoord,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiSpendPlanResult {
    pub kind: String,
    pub selected: Vec<FfiNoteCoord>,
    pub total_input: u64,
    pub change_amount: u64,
    pub omit_nf1_recommended: bool,
    pub merge_pairs: Vec<FfiMergePair>,
    pub rounds_needed: u64,
    pub max_single_tx_amount: u64,
    pub total_available: u64,
    pub deficit: u64,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiDepositParams {
    pub program_id: String,
    pub depositor: String,
    pub pool_id: u32,
    pub mint: String,
    pub token_program: String,
    pub source_account: String,
    pub vault_ata: String,
    pub amount: u64,
    pub user_pre: Vec<u8>,
    pub memo_106: Vec<u8>,
    pub kem_ct: Option<Vec<u8>>,
    pub native_sol: bool,
    pub fee_from_amount: bool,
    pub dynamic_memo: bool,
    pub separate_rent_payer: Option<String>,
    pub bundle_seq: u64,
    pub subroot_seq: u64,
    pub memo_seq: u64,
    pub kem_seq: Option<u64>,
    pub next_bundle_seq: Option<u64>,
    pub next_memo_seq: Option<u64>,
    pub next_kem_seq: Option<u64>,
    pub hook_accounts: Vec<FfiAccountMeta>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiTransactCtxHashParams {
    pub program_id: String,
    pub pool_id: u32,
    pub vk_id: u8,
    pub output_mask: u8,
    pub kem_mask: u8,
    pub asset_mode: u8,
    pub unwrap_wsol: bool,
    pub recipient_key: Vec<u8>,
    pub relayer_fee_key: Vec<u8>,
    pub public_asset_id: Vec<u8>,
    pub public_amount_out: u64,
    pub relayer_fee_amount: u64,
    pub memos_bytes: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiTransactParams {
    pub program_id: String,
    pub payer: String,
    pub pool_id: u32,
    pub vk_id: u8,
    pub output_mask: u8,
    pub kem_mask: u8,
    pub root_ring_kind: u8,
    pub root_ring_idx: u8,
    pub proof_192: Vec<u8>,
    pub nf0: Vec<u8>,
    pub nf1: Vec<u8>,
    pub cm0: Vec<u8>,
    pub cm1: Vec<u8>,
    pub cm2: Vec<u8>,
    pub b_inner: Vec<u8>,
    pub public_amount_out: u64,
    pub relayer_fee_amount: u64,
    pub memos: Vec<Vec<u8>>,
    pub kem_cts: Vec<Vec<u8>>,
    pub bundle_seq: u64,
    pub sibling_seq: u64,
    pub subroot_seq: u64,
    pub memo_seq: u64,
    pub nf_page_seq: u64,
    pub kem_seq: Option<u64>,
    pub next_bundle_seq: Option<u64>,
    pub next_sibling_seq: Option<u64>,
    pub next_memo_seq: Option<u64>,
    pub next_kem_seq: Option<u64>,
    pub next_nf_seq: Option<u64>,
    pub public_mint: Option<String>,
    pub public_vault_ata: Option<String>,
    pub public_token_program: Option<String>,
    pub public_recipient: Option<String>,
    pub public_relayer_fee_recipient: Option<String>,
    pub public_unwrap_wsol: bool,
    pub hook_accounts: Vec<FfiAccountMeta>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiExecCtxHashParams {
    pub program_id: String,
    pub pool_id: u32,
    pub vk_id: u8,
    pub escrow_shard: u8,
    pub change_mask: u8,
    pub fee_on_output: bool,
    pub refund_leftover: bool,
    pub zero_output: bool,
    pub native_sol_in: bool,
    pub native_sol_out: bool,
    pub separate_hook_accounts: bool,
    pub has_out_kem: bool,
    pub asset_in: Vec<u8>,
    pub amount_in: u64,
    pub relayer_fee_amount: u64,
    pub relayer_fee_key: Vec<u8>,
    pub asset_out: Vec<u8>,
    pub min_amount_out: u64,
    pub router_prog: String,
    pub router_accounts: Vec<FfiAccountMeta>,
    pub payer: Option<String>,
    pub escrow_in_ata: Option<String>,
    pub escrow_out_ata: Option<String>,
    pub vault_in_ata: Option<String>,
    pub vault_out_ata: Option<String>,
    pub extra_writable: Vec<String>,
    pub out_stealth_owner: Vec<u8>,
    pub out_blinding: Vec<u8>,
    pub rfd_blinding: Vec<u8>,
    pub dyn_memo_head: Vec<u8>,
    pub dyn_mask_72: Vec<u8>,
    pub router_ix_data: Vec<u8>,
    pub change_memos: Vec<u8>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiExecViaEscrowParams {
    pub program_id: String,
    pub payer: String,
    pub pool_id: u32,
    pub vk_id: u8,
    pub escrow_shard: u8,
    pub change_mask: u8,
    pub fee_on_output: bool,
    pub refund_leftover: bool,
    pub zero_output: bool,
    pub native_sol_in: bool,
    pub native_sol_out: bool,
    pub separate_hook_accounts: bool,
    pub root_ring_kind: u8,
    pub root_ring_idx: u8,
    pub proof_192: Vec<u8>,
    pub nf0: Vec<u8>,
    pub nf1: Vec<u8>,
    pub cm0: Vec<u8>,
    pub cm1: Vec<u8>,
    pub exec_pre: Vec<u8>,
    pub out_pre: Vec<u8>,
    pub rfd_pre: Vec<u8>,
    pub amount_in: u64,
    pub relayer_fee_amount: u64,
    pub min_amount_out: u64,
    pub out_stealth_owner: Vec<u8>,
    pub out_blinding: Vec<u8>,
    pub dyn_memo_head: Vec<u8>,
    pub dyn_mask_72: Vec<u8>,
    pub router_ix_data: Vec<u8>,
    pub change_memos: Vec<Vec<u8>>,
    pub out_kem_ct: Option<Vec<u8>>,
    pub mint_in: String,
    pub vault_in_ata: String,
    pub escrow_in_slot: String,
    pub token_prog_in: String,
    pub fee_in_ata: Option<String>,
    pub mint_out: String,
    pub vault_out_ata: String,
    pub escrow_out_slot: String,
    pub token_prog_out: String,
    pub fee_out_ata: Option<String>,
    pub router_prog: String,
    pub router_accounts: Vec<FfiAccountMeta>,
    pub hook_accounts: Vec<FfiAccountMeta>,
    pub bundle_seq: u64,
    pub sibling_seq: u64,
    pub subroot_seq: u64,
    pub memo_seq: u64,
    pub nf_page_seq: u64,
    pub kem_seq: Option<u64>,
    pub next_bundle_seq: Option<u64>,
    pub next_sibling_seq: Option<u64>,
    pub next_memo_seq: Option<u64>,
    pub next_kem_seq: Option<u64>,
    pub next_nf_seq: Option<u64>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiProveHoldingsParams {
    pub spend_sk: Vec<u8>,
    pub store_json: String,
    pub tree_account_data: Vec<u8>,
    pub roots_account_data: Vec<u8>,
    pub program_id: Option<String>,
    pub mint: String,
    pub min_threshold: u64,
    pub verifier_domain: String,
    pub challenge: Vec<u8>,
    pub expires_at_unix: u64,
    pub max_sub_proofs: u32,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiBalanceProofExpectation {
    pub program_id: String,
    pub pool_id: u32,
    pub expected_vk_id: u8,
    pub mint: String,
    pub min_threshold: u64,
    pub verifier_domain: String,
    pub challenge: Vec<u8>,
    pub now_unix_override: Option<u64>,
    pub check_expiry: bool,
    pub require_expiry: bool,
    pub allow_retired_vk_checkpoints: bool,
    pub max_sub_proofs: u32,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiVerifiedBalanceProofSummary {
    pub proven_threshold: u64,
    pub sub_proof_count: u32,
    pub unique_nullifiers: Vec<String>,
    pub pool_id: u32,
    pub vk_id: u8,
    pub mint: String,
    pub verifier_domain: String,
    pub expires_at_unix: u64,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiBalanceProofRpcAccounts {
    pub roots_pda: String,
    pub checkpoint_pdas: Vec<String>,
    pub nullifier_pdas: Vec<String>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiEncodeBearerNoteParams {
    pub secret: Vec<u8>,
    pub pool_id: u32,
    pub bundle_index: u64,
    pub memo_index: u64,
    pub network: String,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiDecodedBearerNote {
    pub version: u8,
    pub network: String,
    pub pool_id: u32,
    pub bundle_index: u64,
    pub memo_index: u64,
    pub secret: Vec<u8>,
    pub short_address: String,
    pub full_address: String,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiPreparedBearerNote {
    pub stealth_owner: Vec<u8>,
    pub tweak: Vec<u8>,
    pub blinding: Vec<u8>,
    pub user_pre: Vec<u8>,
    pub memo_entry: Vec<u8>,
    pub amount: u64,
    pub mint: Vec<u8>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiPreparedDynamicBearerDeposit {
    pub stealth_owner: Vec<u8>,
    pub tweak: Vec<u8>,
    pub blinding: Vec<u8>,
    pub user_pre: Vec<u8>,
    pub dyn_memo_head: Vec<u8>,
    pub dyn_mask_72: Vec<u8>,
    pub memo_input_106: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiBearerInspectPagePlan {
    pub bundle_page_seq: u64,
    pub memo_page_seq: u64,
    pub target_bundle_pda: String,
    pub target_memo_pda: String,
    pub addresses: Vec<String>,
    pub target_bundle_index: u32,
    pub target_memo_index: u32,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiBearerInspectSiblingPlan {
    pub target_sibling_pda: String,
    pub addresses: Vec<String>,
    pub target_index: u32,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiBearerInspectNullifierPlan {
    pub addresses: Vec<String>,
    pub target_nullifier_index: u32,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiInspectedBearerNote {
    pub status: String,
    pub network: String,
    pub pool_id: u32,
    pub bundle_index: u64,
    pub slot_in_bundle: u8,
    pub bundle_kind: u8,
    pub mint_b58: String,
    pub amount: u64,
    pub payment_id_display: Option<String>,
    pub is_dynamic: bool,
    pub nullifier_pda: String,
    pub tweak: Vec<u8>,
    pub blinding: Vec<u8>,
    pub owned_note_json: String,
}

// Manual secret-redacted `Debug` implementations for all 23 sensitive FFI records
// (mirrors Swift `CustomStringConvertible` & Kotlin `toString()` redactions).
impl core::fmt::Debug for FfiAudrenKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiAudrenKeys")
            .field("spend_sk", &"<REDACTED>")
            .field("spend_pk_len", &self.spend_pk.len())
            .field("nk", &"<REDACTED>")
            .field("xwing_seed", &"<REDACTED>")
            .field("xwing_pk_len", &self.xwing_pk.len())
            .field("kem_key_hash_len", &self.kem_key_hash.len())
            .field("short_address", &self.short_address)
            .field("full_address_len", &self.full_address.len())
            .finish()
    }
}

impl core::fmt::Debug for FfiDefiSessionKeypair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiDefiSessionKeypair")
            .field("protocol_tag", &self.protocol_tag)
            .field("session_nonce", &self.session_nonce)
            .field("secret_key", &"<REDACTED>")
            .field("pubkey_b58", &self.pubkey_b58)
            .finish()
    }
}

impl core::fmt::Debug for FfiFullViewingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiFullViewingKey")
            .field("spend_pk_len", &self.spend_pk.len())
            .field("nk", &"<REDACTED>")
            .field("xwing_seed", &"<REDACTED>")
            .finish()
    }
}

impl core::fmt::Debug for FfiXWingEncapResult {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiXWingEncapResult")
            .field("shared_secret", &"<REDACTED>")
            .field("ciphertext_len", &self.ciphertext.len())
            .field("kem_id_len", &self.kem_id.len())
            .finish()
    }
}

impl core::fmt::Debug for FfiProveHoldingsParams {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiProveHoldingsParams")
            .field("spend_sk", &"<REDACTED>")
            .field("store_json", &"<REDACTED>")
            .field("tree_account_data_len", &self.tree_account_data.len())
            .field("roots_account_data_len", &self.roots_account_data.len())
            .field("program_id", &self.program_id)
            .field("mint", &self.mint)
            .field("min_threshold", &self.min_threshold)
            .field("verifier_domain", &self.verifier_domain)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("max_sub_proofs", &self.max_sub_proofs)
            .finish()
    }
}

impl core::fmt::Debug for FfiEncryptedXWingMemo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiEncryptedXWingMemo")
            .field("memo_entry_len", &self.memo_entry.len())
            .field("kem_ct_len", &self.kem_ct.len())
            .field("stealth_owner_len", &self.stealth_owner.len())
            .field("tweak", &"<REDACTED>")
            .field("blinding", &"<REDACTED>")
            .finish()
    }
}

impl core::fmt::Debug for FfiEncryptedSelfMemo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiEncryptedSelfMemo")
            .field("memo_entry_len", &self.memo_entry.len())
            .field("stealth_owner_len", &self.stealth_owner.len())
            .field("tweak", &"<REDACTED>")
            .field("blinding", &"<REDACTED>")
            .finish()
    }
}

impl core::fmt::Debug for FfiDynamicMemoPrep {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiDynamicMemoPrep")
            .field("dyn_memo_head_len", &self.dyn_memo_head.len())
            .field("dyn_mask_72", &"<REDACTED>")
            .field("memo_input_106", &"<REDACTED>")
            .field("kem_ct_len", &self.kem_ct.as_ref().map(Vec::len))
            .field("stealth_owner_len", &self.stealth_owner.len())
            .field("user_pre_len", &self.user_pre.len())
            .field("tweak", &"<REDACTED>")
            .field("blinding", &"<REDACTED>")
            .finish()
    }
}

impl core::fmt::Debug for FfiDecryptedMemo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiDecryptedMemo")
            .field("stealth_owner_len", &self.stealth_owner.len())
            .field("tweak", &"<REDACTED>")
            .field("blinding", &"<REDACTED>")
            .field("amount", &self.amount)
            .field("mint_len", &self.mint.len())
            .field("is_dynamic", &self.is_dynamic)
            .field("is_refund", &self.is_refund)
            .finish()
    }
}

impl core::fmt::Debug for FfiSelectiveDisclosureProof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiSelectiveDisclosureProof")
            .field("recipient_spend_pk_len", &self.recipient_spend_pk.len())
            .field("mint_len", &self.mint.len())
            .field("amount", &self.amount)
            .field("tweak", &"<REDACTED>")
            .field("effective_blinding", &"<REDACTED>")
            .field("commitment_len", &self.commitment.len())
            .field("bundle_index", &self.bundle_index)
            .field("slot_in_bundle", &self.slot_in_bundle)
            .finish()
    }
}

impl core::fmt::Debug for FfiParsedSelectiveDisclosureProof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiParsedSelectiveDisclosureProof")
            .field("pool_id", &self.pool_id)
            .field("proof", &self.proof)
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

impl core::fmt::Debug for FfiDepositParams {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiDepositParams")
            .field("program_id", &self.program_id)
            .field("depositor", &self.depositor)
            .field("pool_id", &self.pool_id)
            .field("mint", &self.mint)
            .field("amount", &self.amount)
            .field("user_pre_len", &self.user_pre.len())
            .field("memo_106", &"<REDACTED>")
            .finish()
    }
}

impl core::fmt::Debug for FfiExecCtxHashParams {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiExecCtxHashParams")
            .field("program_id", &self.program_id)
            .field("pool_id", &self.pool_id)
            .field("escrow_shard", &self.escrow_shard)
            .field("amount_in", &self.amount_in)
            .field("min_amount_out", &self.min_amount_out)
            .field("out_blinding", &"<REDACTED>")
            .field("rfd_blinding", &"<REDACTED>")
            .field("dyn_mask_72", &"<REDACTED>")
            .field("router_prog", &self.router_prog)
            .finish()
    }
}

impl core::fmt::Debug for FfiExecViaEscrowParams {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiExecViaEscrowParams")
            .field("program_id", &self.program_id)
            .field("payer", &self.payer)
            .field("pool_id", &self.pool_id)
            .field("escrow_shard", &self.escrow_shard)
            .field("amount_in", &self.amount_in)
            .field("min_amount_out", &self.min_amount_out)
            .field("out_blinding", &"<REDACTED>")
            .field("dyn_mask_72", &"<REDACTED>")
            .field("router_prog", &self.router_prog)
            .finish()
    }
}

impl core::fmt::Debug for FfiStoreMutationResult {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiStoreMutationResult")
            .field("store_json", &"<REDACTED>")
            .field("count", &self.count)
            .finish()
    }
}

impl core::fmt::Debug for FfiJoinSplitOutputSpec {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiJoinSplitOutputSpec")
            .field("stealth_owner_len", &self.stealth_owner.len())
            .field("mint", &self.mint)
            .field("amount", &self.amount)
            .field("blinding", &"<REDACTED>")
            .finish()
    }
}

impl core::fmt::Debug for FfiProveJoinSplitFromStoreParams {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiProveJoinSplitFromStoreParams")
            .field("spend_sk", &"<REDACTED>")
            .field("store_json", &"<REDACTED>")
            .field("input_coords_len", &self.input_coords.len())
            .field("outputs_len", &self.outputs.len())
            .field("tx_asset_mint", &self.tx_asset_mint)
            .field("public_asset_mint", &self.public_asset_mint)
            .field("public_amount_out", &self.public_amount_out)
            .field("relayer_fee_amount", &self.relayer_fee_amount)
            .field("omit_nf1", &self.omit_nf1)
            .field("exec_out_blinding", &"<REDACTED>")
            .field("exec_rfd_blinding", &"<REDACTED>")
            .finish()
    }
}

impl core::fmt::Debug for FfiEncodeBearerNoteParams {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiEncodeBearerNoteParams")
            .field("network", &self.network)
            .field("pool_id", &self.pool_id)
            .field("bundle_index", &self.bundle_index)
            .field("memo_index", &self.memo_index)
            .field("secret", &"<REDACTED>")
            .finish()
    }
}

impl core::fmt::Debug for FfiDecodedBearerNote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiDecodedBearerNote")
            .field("version", &self.version)
            .field("network", &self.network)
            .field("pool_id", &self.pool_id)
            .field("bundle_index", &self.bundle_index)
            .field("memo_index", &self.memo_index)
            .field("secret", &"<REDACTED>")
            .field("short_address", &self.short_address)
            .finish()
    }
}

impl core::fmt::Debug for FfiPreparedBearerNote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiPreparedBearerNote")
            .field("stealth_owner_len", &self.stealth_owner.len())
            .field("tweak", &"<REDACTED>")
            .field("blinding", &"<REDACTED>")
            .field("user_pre_len", &self.user_pre.len())
            .field("memo_entry_len", &self.memo_entry.len())
            .field("amount", &self.amount)
            .field("mint_len", &self.mint.len())
            .finish()
    }
}

impl core::fmt::Debug for FfiPreparedDynamicBearerDeposit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiPreparedDynamicBearerDeposit")
            .field("stealth_owner_len", &self.stealth_owner.len())
            .field("tweak", &"<REDACTED>")
            .field("blinding", &"<REDACTED>")
            .field("user_pre_len", &self.user_pre.len())
            .field("dyn_memo_head_len", &self.dyn_memo_head.len())
            .field("dyn_mask_72", &"<REDACTED>")
            .field("memo_input_106", &"<REDACTED>")
            .finish()
    }
}

impl core::fmt::Debug for FfiInspectedBearerNote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfiInspectedBearerNote")
            .field("status", &self.status)
            .field("network", &self.network)
            .field("pool_id", &self.pool_id)
            .field("bundle_index", &self.bundle_index)
            .field("slot_in_bundle", &self.slot_in_bundle)
            .field("mint_b58", &self.mint_b58)
            .field("amount", &self.amount)
            .field("payment_id_display", &"<REDACTED>")
            .field("is_dynamic", &self.is_dynamic)
            .field("nullifier_pda", &"<REDACTED>")
            .field("tweak", &"<REDACTED>")
            .field("blinding", &"<REDACTED>")
            .field("owned_note_json", &"<REDACTED>")
            .finish()
    }
}

// =============================================================================
// 1. Constants & Gateway Defaults
// =============================================================================

#[uniffi::export]
pub fn protocol_version() -> u8 {
    PROTOCOL_VERSION
}

#[uniffi::export]
pub fn canonical_program_id() -> String {
    Address::new_from_array(AUDREN_PROGRAM_ID).to_string()
}

#[uniffi::export]
pub fn default_gateway_url() -> String {
    DEFAULT_GATEWAY_URL.to_string()
}

#[uniffi::export]
pub fn default_devnet_gateway_url() -> String {
    DEFAULT_DEVNET_GATEWAY_URL.to_string()
}

#[uniffi::export]
pub fn jupiter_cpi_excluded_dexes() -> Vec<String> {
    JUPITER_CPI_EXCLUDED_DEXES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

// =============================================================================
// 2. Keys, X-Wing KEM, Dual Bech32m Addresses & Payment URIs
// =============================================================================

#[uniffi::export]
pub fn derive_keys_from_seed(mut seed: Vec<u8>) -> Result<FfiAudrenKeys, AudrenFfiError> {
    let s = fixed_bytes::<32>(&seed, "seed");
    seed.zeroize();
    let mut s = s?;
    let res = AudrenKeys::from_seed(&s);
    s.zeroize();
    keys_to_ffi(res?)
}

#[uniffi::export]
pub fn derive_subaccount_keys(
    mut master_seed: Vec<u8>,
    index: u32,
) -> Result<FfiAudrenKeys, AudrenFfiError> {
    let s = fixed_bytes::<32>(&master_seed, "master_seed");
    master_seed.zeroize();
    let mut s = s?;
    let res = AudrenKeys::derive_subaccount(&s, index);
    s.zeroize();
    keys_to_ffi(res?)
}

#[uniffi::export]
pub fn export_full_viewing_key(mut seed: Vec<u8>) -> Result<FfiFullViewingKey, AudrenFfiError> {
    let s = fixed_bytes::<32>(&seed, "seed");
    seed.zeroize();
    let mut s = s?;
    let keys = AudrenKeys::from_seed(&s);
    s.zeroize();
    let fvk = keys?.full_viewing_key();
    Ok(FfiFullViewingKey {
        spend_pk: fvk.spend_pk.to_vec(),
        nk: fvk.nk.to_vec(),
        xwing_seed: fvk.xwing_seed.to_vec(),
    })
}

#[uniffi::export]
pub fn export_subaccount_full_viewing_key(
    mut master_seed: Vec<u8>,
    index: u32,
) -> Result<FfiFullViewingKey, AudrenFfiError> {
    let s = fixed_bytes::<32>(&master_seed, "master_seed");
    master_seed.zeroize();
    let mut s = s?;
    let keys = AudrenKeys::derive_subaccount(&s, index);
    s.zeroize();
    let fvk = keys?.full_viewing_key();
    Ok(FfiFullViewingKey {
        spend_pk: fvk.spend_pk.to_vec(),
        nk: fvk.nk.to_vec(),
        xwing_seed: fvk.xwing_seed.to_vec(),
    })
}

#[uniffi::export]
pub fn derive_defi_session_keypair(
    mut seed: Vec<u8>,
    protocol_tag: String,
    session_nonce: u64,
) -> Result<FfiDefiSessionKeypair, AudrenFfiError> {
    let s = fixed_bytes::<32>(&seed, "seed");
    seed.zeroize();
    let mut s = s?;
    let keys = AudrenKeys::from_seed(&s);
    s.zeroize();
    let kp = keys?.derive_defi_session_keypair(&protocol_tag, session_nonce)?;
    Ok(FfiDefiSessionKeypair {
        protocol_tag,
        session_nonce,
        secret_key: kp.secret_key.to_vec(),
        pubkey_b58: kp.address().to_string(),
    })
}

#[uniffi::export]
pub fn encode_audren_address(
    spend_pk: Vec<u8>,
    kem_key_hash: Vec<u8>,
) -> Result<String, AudrenFfiError> {
    let addr = AudrenAddress {
        spend_pk: fixed_bytes(&spend_pk, "spend_pk")?,
        kem_key_hash: fixed_bytes(&kem_key_hash, "kem_key_hash")?,
    };
    Ok(addr.encode()?)
}

#[uniffi::export]
pub fn encode_audren_full_address(
    spend_pk: Vec<u8>,
    xwing_pk: Vec<u8>,
) -> Result<String, AudrenFfiError> {
    let addr = AudrenFullAddress {
        spend_pk: fixed_bytes(&spend_pk, "spend_pk")?,
        xwing_pk: fixed_bytes(&xwing_pk, "xwing_pk")?,
    };
    Ok(addr.encode()?)
}

#[uniffi::export]
pub fn decode_audren_address(encoded: String) -> Result<FfiDecodedShortAddress, AudrenFfiError> {
    let a = AudrenAddress::decode(&encoded)?;
    Ok(FfiDecodedShortAddress {
        spend_pk: a.spend_pk.to_vec(),
        kem_key_hash: a.kem_key_hash.to_vec(),
    })
}

#[uniffi::export]
pub fn decode_audren_full_address(encoded: String) -> Result<FfiDecodedFullAddress, AudrenFfiError> {
    let a = AudrenFullAddress::decode(&encoded)?;
    let kem_key_hash = rust_compute_kem_key_hash(&a.xwing_pk);
    Ok(FfiDecodedFullAddress {
        spend_pk: a.spend_pk.to_vec(),
        xwing_pk: a.xwing_pk.to_vec(),
        kem_key_hash: kem_key_hash.to_vec(),
    })
}

#[uniffi::export]
pub fn is_valid_audren_address(encoded: String) -> bool {
    rust_is_valid_audren_address(&encoded)
}

#[uniffi::export]
pub fn build_audren_payment_uri(params: FfiPaymentUriParams) -> Result<String, AudrenFfiError> {
    Ok(rust_build_audren_payment_uri(&AudrenPaymentUriParams {
        address: params.address,
        amount: params.amount,
        mint: params.mint,
        memo: params.memo,
    })?)
}

#[uniffi::export]
pub fn parse_audren_payment_uri(uri: String) -> Result<FfiParsedPaymentUri, AudrenFfiError> {
    let p = rust_parse_audren_payment_uri(&uri)?;
    Ok(FfiParsedPaymentUri {
        address: p.address,
        spend_pk: p.spend_pk.to_vec(),
        kem_key_hash: p.kem_key_hash.to_vec(),
        xwing_pk: p.xwing_pk.map(|k| k.to_vec()),
        amount: p.amount,
        mint: p.mint,
        memo: p.memo,
        payment_id: p.payment_id.map(|id| id.to_vec()),
    })
}

#[uniffi::export]
pub fn xwing_encapsulate_derand_ffi(
    xwing_pk: Vec<u8>,
    mut eseed: Vec<u8>,
) -> Result<FfiXWingEncapResult, AudrenFfiError> {
    let pk = fixed_bytes::<XWING_PK_LEN>(&xwing_pk, "xwing_pk")?;
    let es = fixed_bytes::<64>(&eseed, "eseed");
    eseed.zeroize();
    let mut es = es?;
    let res = xwing_encapsulate_derand(&pk, &es);
    es.zeroize();
    let (ss, ct) = res?;
    let kem_id = rust_compute_kem_id(&ct);
    Ok(FfiXWingEncapResult {
        shared_secret: ss.to_vec(),
        ciphertext: ct.to_vec(),
        kem_id: kem_id.to_vec(),
    })
}

#[uniffi::export]
pub fn xwing_decapsulate_ffi(
    mut xwing_seed: Vec<u8>,
    ciphertext: Vec<u8>,
) -> Result<Vec<u8>, AudrenFfiError> {
    let seed = fixed_bytes::<32>(&xwing_seed, "xwing_seed");
    xwing_seed.zeroize();
    let mut seed = seed?;
    let ct = fixed_bytes::<XWING_CT_LEN>(&ciphertext, "ciphertext")?;
    let ss = xwing_decapsulate(&seed, &ct);
    seed.zeroize();
    Ok(ss.to_vec())
}

#[uniffi::export]
pub fn compute_kem_key_hash_ffi(xwing_pk: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    let pk = fixed_bytes::<XWING_PK_LEN>(&xwing_pk, "xwing_pk")?;
    Ok(rust_compute_kem_key_hash(&pk).to_vec())
}

#[uniffi::export]
pub fn compute_kem_id_ffi(ciphertext: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    let ct = fixed_bytes::<XWING_CT_LEN>(&ciphertext, "ciphertext")?;
    Ok(rust_compute_kem_id(&ct).to_vec())
}

// =============================================================================
// 3. BLS12-381 Poseidon2(t=3) & Asset ID
// =============================================================================

#[uniffi::export]
pub fn poseidon2_hash3_ffi(
    a: Vec<u8>,
    b: Vec<u8>,
    c: Vec<u8>,
) -> Result<Vec<u8>, AudrenFfiError> {
    let fa = fr_from_be_bytes_strict(&fixed_bytes::<32>(&a, "a")?)
        .ok_or(ClientError::InvalidFieldElement)?;
    let fb = fr_from_be_bytes_strict(&fixed_bytes::<32>(&b, "b")?)
        .ok_or(ClientError::InvalidFieldElement)?;
    let fc = fr_from_be_bytes_strict(&fixed_bytes::<32>(&c, "c")?)
        .ok_or(ClientError::InvalidFieldElement)?;
    Ok(fr_to_be_bytes(&poseidon2_hash3(fa, fb, fc)).to_vec())
}

#[uniffi::export]
pub fn poseidon2_perm_t3_ffi(
    a: Vec<u8>,
    b: Vec<u8>,
    c: Vec<u8>,
) -> Result<Vec<Vec<u8>>, AudrenFfiError> {
    let ab = fixed_bytes::<32>(&a, "a")?;
    let bb = fixed_bytes::<32>(&b, "b")?;
    let cb = fixed_bytes::<32>(&c, "c")?;
    let out = try_poseidon2_perm_t3(&ab, &bb, &cb).ok_or(ClientError::InvalidFieldElement)?;
    Ok(out.into_iter().map(|x| x.to_vec()).collect())
}

#[uniffi::export]
pub fn derive_asset_id_bytes(mint_bytes: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    let m = fixed_bytes::<32>(&mint_bytes, "mint_bytes")?;
    Ok(fr_to_be_bytes(&derive_asset_id(&m)).to_vec())
}

// =============================================================================
// 4. All 18 Canonical `audren_pq1_*` PDAs & ATA
// =============================================================================

fn pda_res((a, bump): (Address, u8)) -> FfiPdaResult {
    FfiPdaResult {
        address: a.to_string(),
        bump,
    }
}

#[uniffi::export]
pub fn derive_pool_pda(program_id: String, pool_id: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::derive_pool_pda(&parse_addr(&program_id, "program_id")?, pool_id)))
}

#[uniffi::export]
pub fn derive_vault_auth_pda(
    program_id: String,
    pool_id: u32,
) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::derive_vault_auth_pda(&parse_addr(&program_id, "program_id")?, pool_id)))
}

#[uniffi::export]
pub fn derive_tree_pda(program_id: String, pool_id: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::derive_tree_pda(&parse_addr(&program_id, "program_id")?, pool_id)))
}

#[uniffi::export]
pub fn derive_rent_vault_pda(
    program_id: String,
    pool_id: u32,
) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::derive_rent_vault_pda(&parse_addr(&program_id, "program_id")?, pool_id)))
}

#[uniffi::export]
pub fn derive_roots_pda(program_id: String, pool_id: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::derive_roots_pda(&parse_addr(&program_id, "program_id")?, pool_id)))
}

#[uniffi::export]
pub fn derive_bundle_pda(
    program_id: String,
    pool_id: u32,
    page_seq: u64,
) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::derive_bundle_pda(
        &parse_addr(&program_id, "program_id")?,
        pool_id,
        page_seq,
    )))
}

#[uniffi::export]
pub fn derive_sibling_pda(
    program_id: String,
    pool_id: u32,
    page_seq: u64,
) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::derive_sibling_pda(
        &parse_addr(&program_id, "program_id")?,
        pool_id,
        page_seq,
    )))
}

#[uniffi::export]
pub fn derive_subroot_pda(
    program_id: String,
    pool_id: u32,
    page_seq: u64,
) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::derive_subroot_pda(
        &parse_addr(&program_id, "program_id")?,
        pool_id,
        page_seq,
    )))
}

#[uniffi::export]
pub fn derive_memo_pda(
    program_id: String,
    pool_id: u32,
    page_seq: u64,
) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::derive_memo_pda(
        &parse_addr(&program_id, "program_id")?,
        pool_id,
        page_seq,
    )))
}

#[uniffi::export]
pub fn derive_kem_pda(
    program_id: String,
    pool_id: u32,
    page_seq: u64,
) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::derive_kem_pda(
        &parse_addr(&program_id, "program_id")?,
        pool_id,
        page_seq,
    )))
}

#[uniffi::export]
pub fn derive_kem_key_registry_pda(
    program_id: String,
    kem_key_hash: Vec<u8>,
) -> Result<FfiPdaResult, AudrenFfiError> {
    let h = fixed_bytes::<32>(&kem_key_hash, "kem_key_hash")?;
    Ok(pda_res(pda::derive_kem_key_registry_pda(
        &parse_addr(&program_id, "program_id")?,
        &h,
    )))
}

#[uniffi::export]
pub fn derive_nf_page_pda(
    program_id: String,
    pool_id: u32,
    page_seq: u64,
) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::derive_nf_page_pda(
        &parse_addr(&program_id, "program_id")?,
        pool_id,
        page_seq,
    )))
}

#[uniffi::export]
pub fn derive_nullifier_pda(
    program_id: String,
    pool_id: u32,
    nullifier: Vec<u8>,
) -> Result<FfiPdaResult, AudrenFfiError> {
    let nf = fixed_bytes::<32>(&nullifier, "nullifier")?;
    Ok(pda_res(pda::derive_nullifier_pda(
        &parse_addr(&program_id, "program_id")?,
        pool_id,
        &nf,
    )))
}

#[uniffi::export]
pub fn derive_escrow_pda(
    program_id: String,
    pool_id: u32,
    shard_id: u8,
) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::derive_escrow_pda(
        &parse_addr(&program_id, "program_id")?,
        pool_id,
        shard_id,
    )))
}

#[uniffi::export]
pub fn derive_unwrap_pda(
    program_id: String,
    pool_id: u32,
    nf0: Vec<u8>,
) -> Result<FfiPdaResult, AudrenFfiError> {
    let n = fixed_bytes::<32>(&nf0, "nf0")?;
    Ok(pda_res(pda::derive_unwrap_pda(
        &parse_addr(&program_id, "program_id")?,
        pool_id,
        &n,
    )))
}

#[uniffi::export]
pub fn derive_guardian_pda(
    program_id: String,
    pool_id: u32,
) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::derive_guardian_pda(
        &parse_addr(&program_id, "program_id")?,
        pool_id,
    )))
}

#[uniffi::export]
pub fn derive_vault_guard_pda(
    program_id: String,
    pool_id: u32,
    mint: String,
) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::derive_vault_guard_pda(
        &parse_addr(&program_id, "program_id")?,
        pool_id,
        &parse_addr(&mint, "mint")?,
    )))
}

#[uniffi::export]
pub fn derive_root_checkpoint_pda(
    program_id: String,
    pool_id: u32,
    vk_id: u8,
    a_global_48: Vec<u8>,
    sha256_root_32: Vec<u8>,
) -> Result<FfiPdaResult, AudrenFfiError> {
    let ag = fixed_bytes::<48>(&a_global_48, "a_global_48")?;
    let sr = fixed_bytes::<32>(&sha256_root_32, "sha256_root_32")?;
    Ok(pda_res(pda::derive_root_checkpoint_pda(
        &parse_addr(&program_id, "program_id")?,
        pool_id,
        vk_id,
        &ag,
        &sr,
    )))
}

#[uniffi::export]
pub fn derive_ata(
    owner: String,
    token_program: String,
    mint: String,
) -> Result<String, AudrenFfiError> {
    Ok(pda::derive_ata(
        &parse_addr(&owner, "owner")?,
        &parse_addr(&token_program, "token_program")?,
        &parse_addr(&mint, "mint")?,
    )
    .to_string())
}

// =============================================================================
// 5. Account Decoders (`AUDQ*`) & VaultGuard
// =============================================================================

#[uniffi::export]
pub fn decode_pool_state_account(data: Vec<u8>) -> Result<FfiPoolState, AudrenFfiError> {
    let p = decode_pool_state(&data)?;
    Ok(FfiPoolState {
        version: p.version,
        bump: p.bump,
        paused: p.paused,
        vk_id: p.vk_id,
        vault_auth_bump: p.vault_auth_bump,
        pool_id: p.pool_id,
        authority: Address::new_from_array(p.authority).to_string(),
        pending_authority: Address::new_from_array(p.pending_authority).to_string(),
        authority_epoch: u64::from(p.authority_epoch),
        note_rent_fee: p.note_rent_fee,
        nf_rent_fee: p.nf_rent_fee,
        kem_rent_fee: p.kem_rent_fee,
        root_epoch_interval: p.root_epoch_interval,
        timelock_delay_slots: p.timelock_delay_slots,
        timelock_pending_kind: p.timelock_pending_kind,
        timelock_eta_slot: p.timelock_eta_slot,
        timelock_action_hash: p.timelock_action_hash.to_vec(),
    })
}

#[uniffi::export]
pub fn decode_tree_header_account(data: Vec<u8>) -> Result<FfiTreeHeader, AudrenFfiError> {
    let t = decode_tree_header_with_optional_stable(&data)?;
    Ok(FfiTreeHeader {
        version: t.version,
        bump: t.bump,
        pool_id: t.pool_id,
        next_bundle_index: t.next_bundle_index,
        next_sibling_index: t.next_sibling_index,
        subroot_count: t.subroot_count,
        next_memo_index: t.next_memo_index,
        next_kem_index: t.next_kem_index,
        nf_count: t.nf_count,
        stable_bundle_index: t.stable_bundle_index,
        digits: t.digits.to_vec(),
        stable_digits: t.stable_digits.to_vec(),
    })
}

#[uniffi::export]
pub fn decode_global_root_history_account(
    data: Vec<u8>,
) -> Result<FfiGlobalRootHistory, AudrenFfiError> {
    let r = decode_global_root_history_boxed(&data)?;
    let latest = r
        .try_latest_entry()
        .ok_or(ClientError::InvalidEncoding("slot cursor out of bounds"))?;
    let stable = r
        .try_stable_entry()
        .ok_or(ClientError::InvalidEncoding("epoch cursor out of bounds"))?;
    Ok(FfiGlobalRootHistory {
        version: r.version,
        bump: r.bump,
        vk_id: r.vk_id,
        pool_id: r.pool_id,
        epoch_interval: r.epoch_interval,
        latest_slot: r.latest_slot,
        stable_slot: r.stable_slot,
        slot_count: u32::from(r.slot_count),
        slot_cursor: u32::from(r.slot_cursor),
        epoch_count: u32::from(r.epoch_count),
        epoch_cursor: u32::from(r.epoch_cursor),
        latest_a_global: latest.a_global.to_vec(),
        latest_sha256_root: r.latest_sha256_root.to_vec(),
        stable_a_global: stable.a_global.to_vec(),
        stable_sha256_root: stable.sha256_root.to_vec(),
    })
}

#[uniffi::export]
pub fn decode_pool_guardian_account(data: Vec<u8>) -> Result<FfiPoolGuardian, AudrenFfiError> {
    let g = decode_pool_guardian(&data)?;
    Ok(FfiPoolGuardian {
        version: g.version,
        bump: g.bump,
        pool_id: g.pool_id,
        authority_epoch: u64::from(g.authority_epoch),
        guardian: Address::new_from_array(g.guardian).to_string(),
    })
}

#[uniffi::export]
pub fn decode_vault_guard_account(data: Vec<u8>) -> Result<FfiVaultGuard, AudrenFfiError> {
    let v = decode_vault_guard(&data)?;
    Ok(FfiVaultGuard {
        version: v.version,
        bump: v.bump,
        enabled: v.enabled,
        pool_id: v.pool_id,
        mint: Address::new_from_array(v.mint).to_string(),
        max_outflow: v.max_outflow,
        window_slots: v.window_slots,
        used_outflow: v.used_outflow,
        last_slot: v.last_slot,
        max_single_tx: v.max_single_tx,
    })
}

#[uniffi::export]
pub fn decode_root_checkpoint_account(data: Vec<u8>) -> Result<FfiRootCheckpoint, AudrenFfiError> {
    let c = decode_root_checkpoint(&data)?;
    Ok(FfiRootCheckpoint {
        version: c.version,
        bump: c.bump,
        ring_kind: c.ring_kind,
        vk_id: c.vk_id,
        pool_id: c.pool_id,
        root_slot: c.root_slot,
        archived_slot: c.archived_slot,
        a_global: c.a_global.to_vec(),
        sha256_root: c.sha256_root.to_vec(),
    })
}

#[uniffi::export]
pub fn decode_kem_key_registry_account(
    data: Vec<u8>,
    expected_kem_key_hash: Option<Vec<u8>>,
) -> Result<FfiKemKeyRegistry, AudrenFfiError> {
    let exp = match expected_kem_key_hash {
        Some(h) => Some(fixed_bytes::<32>(&h, "expected_kem_key_hash")?),
        None => None,
    };
    let d = decode_kem_key_registry(&data, exp.as_ref())?;
    Ok(FfiKemKeyRegistry {
        xwing_pk: d.xwing_pk.to_vec(),
        kem_key_hash: d.kem_key_hash.to_vec(),
    })
}

fn vg_from_ffi(v: &FfiVaultGuard) -> Result<VaultGuard, AudrenFfiError> {
    Ok(VaultGuard {
        version: v.version,
        bump: v.bump,
        enabled: v.enabled,
        pool_id: v.pool_id,
        mint: parse_addr(&v.mint, "vault_guard.mint")?.to_bytes(),
        max_outflow: v.max_outflow,
        window_slots: v.window_slots,
        used_outflow: v.used_outflow,
        last_slot: v.last_slot,
        max_single_tx: v.max_single_tx,
    })
}

#[uniffi::export]
pub fn decayed_vault_guard_used(
    guard: FfiVaultGuard,
    now_slot: u64,
) -> Result<u64, AudrenFfiError> {
    Ok(vg_from_ffi(&guard)?.decayed_used(now_slot))
}

#[uniffi::export]
pub fn evaluate_vault_guard_outflow(
    guard: FfiVaultGuard,
    amount: u64,
    now_slot: u64,
) -> Result<FfiVaultGuardEval, AudrenFfiError> {
    match vg_from_ffi(&guard)?.evaluate_outflow(amount, now_slot) {
        Some((next_used_outflow, next_last_slot)) => Ok(FfiVaultGuardEval {
            allowed: true,
            next_used_outflow,
            next_last_slot,
        }),
        None => Ok(FfiVaultGuardEval {
            allowed: false,
            next_used_outflow: guard.used_outflow,
            next_last_slot: guard.last_slot,
        }),
    }
}

// =============================================================================
// 6. X-Wing & Self Memos + Mode 1 Selective Disclosure
// =============================================================================

#[uniffi::export]
pub fn derive_self_memo_key(mut nk: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    let k = fixed_bytes::<32>(&nk, "nk");
    nk.zeroize();
    let mut k = k?;
    let res = rust_derive_self_memo_key(&k);
    k.zeroize();
    Ok(res?.to_vec())
}

#[uniffi::export]
pub fn derive_decoy_key(mut nk: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    let k = fixed_bytes::<32>(&nk, "nk");
    nk.zeroize();
    let mut k = k?;
    let res = rust_derive_decoy_key(&k);
    k.zeroize();
    Ok(res?.to_vec())
}

#[uniffi::export]
pub fn derive_refund_blinding_ffi(mut out_blinding: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    let b = fixed_bytes::<32>(&out_blinding, "out_blinding");
    out_blinding.zeroize();
    let mut b = b?;
    let res = rust_derive_refund_blinding(&b);
    b.zeroize();
    Ok(res.to_vec())
}

#[uniffi::export]
pub fn derive_refund_mask_72_ffi(mut dyn_mask_72: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    let m = fixed_bytes::<MEMO_CT_LEN>(&dyn_mask_72, "dyn_mask_72");
    dyn_mask_72.zeroize();
    let mut m = m?;
    let res = rust_derive_refund_mask_72(&m);
    m.zeroize();
    Ok(res.to_vec())
}

fn resolve_payment_id(pid: Option<String>) -> Result<[u8; MEMO_PAYMENT_ID_LEN], AudrenFfiError> {
    match pid {
        Some(s) if !s.is_empty() => Ok(rust_encode_payment_id(&s)?),
        _ => Ok([0u8; MEMO_PAYMENT_ID_LEN]),
    }
}

fn derive_memo_user_pre(stealth_owner: &[u8; 32], blinding: &[u8; 32]) -> Result<Vec<u8>, AudrenFfiError> {
    let st = fr_from_be_bytes_strict(stealth_owner).ok_or(ClientError::InvalidFieldElement)?;
    let bl = fr_from_be_bytes_strict(blinding).ok_or(ClientError::InvalidFieldElement)?;
    Ok(fr_to_be_bytes(&compute_deposit_user_pre(st, bl)).to_vec())
}

#[uniffi::export]
pub fn encrypt_note_memo(
    recipient_full_address: String,
    amount: u64,
    mint: String,
    payment_id: Option<String>,
) -> Result<FfiEncryptedXWingMemo, AudrenFfiError> {
    let rec = AudrenFullAddress::decode(&recipient_full_address)?;
    let mint_bytes = parse_addr(&mint, "mint")?.to_bytes();
    let pid = resolve_payment_id(payment_id)?;
    let mut rng = OsRng;
    let enc = rust_encrypt_note_memo_with_pid(&rec, amount, &mint_bytes, &pid, &mut rng)?;
    let user_pre = derive_memo_user_pre(&enc.stealth_owner, &enc.blinding)?;
    Ok(FfiEncryptedXWingMemo {
        memo_entry: enc.memo_entry.to_vec(),
        kem_ct: enc.kem_ct.to_vec(),
        stealth_owner: enc.stealth_owner.to_vec(),
        user_pre,
        tweak: enc.tweak.to_vec(),
        blinding: enc.blinding.to_vec(),
    })
}

#[uniffi::export]
pub fn encrypt_note_memo_derand_ffi(
    recipient_full_address: String,
    amount: u64,
    mint: String,
    payment_id: Option<String>,
    mut eseed: Vec<u8>,
) -> Result<FfiEncryptedXWingMemo, AudrenFfiError> {
    let rec = AudrenFullAddress::decode(&recipient_full_address)?;
    let mint_bytes = parse_addr(&mint, "mint")?.to_bytes();
    let pid = resolve_payment_id(payment_id)?;
    let es = fixed_bytes::<64>(&eseed, "eseed");
    eseed.zeroize();
    let mut es = es?;
    let enc = rust_encrypt_note_memo_derand(&rec, amount, &mint_bytes, &pid, &es);
    es.zeroize();
    let enc = enc?;
    let user_pre = derive_memo_user_pre(&enc.stealth_owner, &enc.blinding)?;
    Ok(FfiEncryptedXWingMemo {
        memo_entry: enc.memo_entry.to_vec(),
        kem_ct: enc.kem_ct.to_vec(),
        stealth_owner: enc.stealth_owner.to_vec(),
        user_pre,
        tweak: enc.tweak.to_vec(),
        blinding: enc.blinding.to_vec(),
    })
}

#[uniffi::export]
pub fn encrypt_self_note_memo(
    fvk: FfiFullViewingKey,
    amount: u64,
    mint: String,
    payment_id: Option<String>,
) -> Result<FfiEncryptedSelfMemo, AudrenFfiError> {
    let f = fvk_from_ffi(&fvk)?;
    let mint_bytes = parse_addr(&mint, "mint")?.to_bytes();
    let pid = resolve_payment_id(payment_id)?;
    let mut rng = OsRng;
    let enc = rust_encrypt_self_memo_with_pid(&f, amount, &mint_bytes, &pid, &mut rng)?;
    let user_pre = derive_memo_user_pre(&enc.stealth_owner, &enc.blinding)?;
    Ok(FfiEncryptedSelfMemo {
        memo_entry: enc.memo_entry.to_vec(),
        stealth_owner: enc.stealth_owner.to_vec(),
        user_pre,
        tweak: enc.tweak.to_vec(),
        blinding: enc.blinding.to_vec(),
    })
}

#[uniffi::export]
pub fn encrypt_self_change_with_xwing_padding_ffi(
    sender_full_address: String,
    amount: u64,
    mint: String,
    payment_id: Option<String>,
) -> Result<FfiEncryptedXWingMemo, AudrenFfiError> {
    let addr = AudrenFullAddress::decode(&sender_full_address)?;
    let mint_bytes = parse_addr(&mint, "mint")?.to_bytes();
    let pid = resolve_payment_id(payment_id)?;
    let mut rng = OsRng;
    let enc = rust_encrypt_self_change_xwing(&addr, amount, &mint_bytes, &pid, &mut rng)?;
    let user_pre = derive_memo_user_pre(&enc.stealth_owner, &enc.blinding)?;
    Ok(FfiEncryptedXWingMemo {
        memo_entry: enc.memo_entry.to_vec(),
        kem_ct: enc.kem_ct.to_vec(),
        stealth_owner: enc.stealth_owner.to_vec(),
        user_pre,
        tweak: enc.tweak.to_vec(),
        blinding: enc.blinding.to_vec(),
    })
}

#[uniffi::export]
pub fn prepare_dynamic_note_memo(
    recipient_full_address: String,
) -> Result<FfiDynamicMemoPrep, AudrenFfiError> {
    let rec = AudrenFullAddress::decode(&recipient_full_address)?;
    let mut rng = OsRng;
    let p = rust_prepare_dynamic_note_memo(&rec, &mut rng)?;
    Ok(FfiDynamicMemoPrep {
        dyn_memo_head: p.dyn_memo_head.to_vec(),
        dyn_mask_72: p.dyn_mask_72.to_vec(),
        memo_input_106: p.memo_input_106.to_vec(),
        kem_ct: p.kem_ct.map(|c| c.to_vec()),
        stealth_owner: p.stealth_owner.to_vec(),
        user_pre: p.user_pre.to_vec(),
        tweak: p.tweak.to_vec(),
        blinding: p.blinding.to_vec(),
    })
}

#[uniffi::export]
pub fn prepare_dynamic_self_note_memo(
    fvk: FfiFullViewingKey,
) -> Result<FfiDynamicMemoPrep, AudrenFfiError> {
    let f = fvk_from_ffi(&fvk)?;
    let mut rng = OsRng;
    let p = rust_prepare_dynamic_self_note_memo(&f, &mut rng)?;
    Ok(FfiDynamicMemoPrep {
        dyn_memo_head: p.dyn_memo_head.to_vec(),
        dyn_mask_72: p.dyn_mask_72.to_vec(),
        memo_input_106: p.memo_input_106.to_vec(),
        kem_ct: p.kem_ct.map(|c| c.to_vec()),
        stealth_owner: p.stealth_owner.to_vec(),
        user_pre: p.user_pre.to_vec(),
        tweak: p.tweak.to_vec(),
        blinding: p.blinding.to_vec(),
    })
}

#[uniffi::export]
pub fn try_decrypt_memo_entry_ffi(
    fvk: FfiFullViewingKey,
    memo_entry: Vec<u8>,
    kem_ct: Option<Vec<u8>>,
    is_dynamic: bool,
    is_refund: bool,
) -> Result<Option<FfiDecryptedMemo>, AudrenFfiError> {
    let f = fvk_from_ffi(&fvk)?;
    let entry = fixed_bytes::<MEMO_ENTRY_WIRE_LEN>(&memo_entry, "memo_entry")?;
    let ct_arr = match kem_ct {
        Some(c) => Some(fixed_bytes::<XWING_CT_LEN>(&c, "kem_ct")?),
        None => None,
    };
    Ok(
        rust_try_decrypt_memo_entry(&f, &entry, ct_arr.as_ref(), is_dynamic, is_refund).map(|d| {
            FfiDecryptedMemo {
                stealth_owner: d.stealth_owner.to_vec(),
                tweak: d.tweak.to_vec(),
                blinding: d.blinding.to_vec(),
                amount: d.amount,
                mint: d.mint.to_vec(),
                payment_id: d.payment_id.to_vec(),
                is_dynamic: d.is_dynamic,
                is_refund: d.is_refund,
            }
        }),
    )
}

/// Verify a Mode 1 `SelectiveDisclosureProof` against an authenticated on-chain `BundlePage` leaf
/// (and `SiblingRecord` for `Transact`/`ExecViaEscrow` bundles).
///
/// Always requires `bundle_leaf` (32 B) read from slot `proof.bundle_index` of an authenticated
/// on-chain `BundlePage` so off-chain forged receipts are rejected fail-closed.
#[uniffi::export]
pub fn verify_selective_disclosure_proof(
    proof: FfiSelectiveDisclosureProof,
    bundle_leaf: Vec<u8>,
    sibling_record_opt: Option<Vec<u8>>,
) -> Result<bool, AudrenFfiError> {
    let p = SelectiveDisclosureProof {
        recipient_spend_pk: fixed_bytes(&proof.recipient_spend_pk, "recipient_spend_pk")?,
        mint: fixed_bytes(&proof.mint, "mint")?,
        amount: proof.amount,
        tweak: fixed_bytes(&proof.tweak, "tweak")?,
        effective_blinding: fixed_bytes(&proof.effective_blinding, "effective_blinding")?,
        stealth_owner: fixed_bytes(&proof.stealth_owner, "stealth_owner")?,
        commitment: fixed_bytes(&proof.commitment, "commitment")?,
        bundle_index: proof.bundle_index,
        slot_in_bundle: proof.slot_in_bundle,
    };
    let leaf = fixed_bytes::<32>(&bundle_leaf, "bundle_leaf")?;
    let sib = match sibling_record_opt {
        Some(ref raw) => Some(
            SiblingRecord::decode(raw)
                .ok_or(ClientError::InvalidEncoding("invalid SiblingRecord bytes"))?,
        ),
        None => None,
    };
    Ok(p.verify_against_onchain_bundle(&leaf, sib.as_ref()))
}

/// Off-chain structural field-consistency check ONLY for a Mode 1 `SelectiveDisclosureProof`.
///
/// WARNING: Does NOT prove on-chain payment inclusion — anyone holding `recipient_spend_pk` can
/// construct a self-consistent off-chain receipt. Always pair with `verify_selective_disclosure_proof`
/// against an authenticated on-chain `BundlePage` leaf before trusting a payment.
#[uniffi::export]
pub fn verify_selective_disclosure_field_consistency(
    proof: FfiSelectiveDisclosureProof,
) -> Result<bool, AudrenFfiError> {
    let p = SelectiveDisclosureProof {
        recipient_spend_pk: fixed_bytes(&proof.recipient_spend_pk, "recipient_spend_pk")?,
        mint: fixed_bytes(&proof.mint, "mint")?,
        amount: proof.amount,
        tweak: fixed_bytes(&proof.tweak, "tweak")?,
        effective_blinding: fixed_bytes(&proof.effective_blinding, "effective_blinding")?,
        stealth_owner: fixed_bytes(&proof.stealth_owner, "stealth_owner")?,
        commitment: fixed_bytes(&proof.commitment, "commitment")?,
        bundle_index: proof.bundle_index,
        slot_in_bundle: proof.slot_in_bundle,
    };
    Ok(p.verify_field_consistency())
}

/// Export a Mode 1 `SelectiveDisclosureProof` into canonical cross-SDK JSON matching
/// `SelectiveDisclosureProof::to_canonical_json` and TypeScript `serializeSelectiveDisclosureProof`.
#[uniffi::export]
pub fn export_selective_disclosure_proof_json(
    proof: FfiSelectiveDisclosureProof,
    pool_id: u32,
) -> Result<String, AudrenFfiError> {
    let p = SelectiveDisclosureProof {
        recipient_spend_pk: fixed_bytes(&proof.recipient_spend_pk, "recipient_spend_pk")?,
        mint: fixed_bytes(&proof.mint, "mint")?,
        amount: proof.amount,
        tweak: fixed_bytes(&proof.tweak, "tweak")?,
        effective_blinding: fixed_bytes(&proof.effective_blinding, "effective_blinding")?,
        stealth_owner: fixed_bytes(&proof.stealth_owner, "stealth_owner")?,
        commitment: fixed_bytes(&proof.commitment, "commitment")?,
        bundle_index: proof.bundle_index,
        slot_in_bundle: proof.slot_in_bundle,
    };
    Ok(p.to_canonical_json(pool_id)?)
}

/// Strictly parse canonical Mode 1 receipt JSON (matching Rust `from_canonical_json` and TypeScript
/// `parseSelectiveDisclosureProofJson`: rejects malformed JSON, duplicate keys, non-integer numbers,
/// invalid `protocolVersion`, invalid `slotInBundle`, and invalid Base58/hex/u64 fields).
#[uniffi::export]
pub fn parse_selective_disclosure_proof_json(
    json: String,
) -> Result<FfiParsedSelectiveDisclosureProof, AudrenFfiError> {
    let (pool_id, p) = SelectiveDisclosureProof::from_canonical_json(&json)?;
    Ok(FfiParsedSelectiveDisclosureProof {
        pool_id,
        proof: FfiSelectiveDisclosureProof {
            recipient_spend_pk: p.recipient_spend_pk.to_vec(),
            mint: p.mint.to_vec(),
            amount: p.amount,
            tweak: p.tweak.to_vec(),
            effective_blinding: p.effective_blinding.to_vec(),
            stealth_owner: p.stealth_owner.to_vec(),
            commitment: p.commitment.to_vec(),
            bundle_index: p.bundle_index,
            slot_in_bundle: p.slot_in_bundle,
        },
    })
}

// =============================================================================
// 7. CompactWalletStore, Proving & Coin Selection
// =============================================================================

fn load_store(json: &str) -> Result<CompactWalletStore, AudrenFfiError> {
    Ok(CompactWalletStore::from_json_bytes(json.as_bytes())?)
}

fn save_store(store: &CompactWalletStore) -> Result<String, AudrenFfiError> {
    let bytes = store.to_json_bytes()?;
    String::from_utf8(bytes).map_err(|_| AudrenFfiError::InvalidArgument {
        msg: "store json utf8 error".to_string(),
    })
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[uniffi::export]
pub fn compact_store_new_json(pool_id: u32, birthday_slot: u64) -> Result<String, AudrenFfiError> {
    save_store(&CompactWalletStore::new(pool_id, birthday_slot))
}

#[uniffi::export]
pub fn compact_store_from_untrusted_cache_json(
    backup_json: String,
    expected_pool_id: u32,
    trusted_birthday_slot: u64,
) -> Result<String, AudrenFfiError> {
    let store = CompactWalletStore::from_untrusted_cache_with_birthday(
        backup_json.as_bytes(),
        expected_pool_id,
        trusted_birthday_slot,
    )?;
    save_store(&store)
}

#[uniffi::export]
pub fn compact_store_ingest_subroot_pages_ffi(
    store_json: String,
    subroot_pages: Vec<FfiIndexedAccountPage>,
    max_subroot_count: Option<u64>,
) -> Result<FfiStoreMutationResult, AudrenFfiError> {
    let mut store = load_store(&store_json)?;
    let refs: Vec<(u64, &[u8])> = subroot_pages
        .iter()
        .map(|p| (p.page_seq, p.account_data.as_slice()))
        .collect();
    let before = store.finalized_subroots.len();
    store.ingest_subroot_pages(&refs, max_subroot_count)?;
    Ok(FfiStoreMutationResult {
        store_json: save_store(&store)?,
        count: store.finalized_subroots.len().saturating_sub(before) as u64,
    })
}

#[uniffi::export]
pub fn compact_store_ingest_bundle_pages_ffi(
    store_json: String,
    bundle_pages: Vec<FfiIndexedAccountPage>,
    max_bundle_index: Option<u64>,
) -> Result<FfiStoreMutationResult, AudrenFfiError> {
    let mut store = load_store(&store_json)?;
    let refs: Vec<(u64, &[u8])> = bundle_pages
        .iter()
        .map(|p| (p.page_seq, p.account_data.as_slice()))
        .collect();
    let before = store.frontier_bundle_start + store.frontier_bundles.len() as u64;
    store.ingest_bundle_pages_capped(&refs, max_bundle_index)?;
    let after = store.frontier_bundle_start + store.frontier_bundles.len() as u64;
    Ok(FfiStoreMutationResult {
        store_json: save_store(&store)?,
        count: after.saturating_sub(before),
    })
}

#[uniffi::export]
pub fn compact_store_ingest_memo_pages_ffi(
    store_json: String,
    fvk: FfiFullViewingKey,
    memo_pages: Vec<FfiIndexedAccountPage>,
    bundle_pages: Vec<FfiIndexedAccountPage>,
    sibling_pages: Vec<FfiIndexedAccountPage>,
    kem_pages: Vec<FfiIndexedAccountPage>,
    max_memo_index: Option<u64>,
) -> Result<FfiStoreMutationResult, AudrenFfiError> {
    let mut store = load_store(&store_json)?;
    let f = fvk_from_ffi(&fvk)?;
    let m_refs: Vec<(u64, &[u8])> = memo_pages
        .iter()
        .map(|p| (p.page_seq, p.account_data.as_slice()))
        .collect();
    let b_refs: Vec<(u64, &[u8])> = bundle_pages
        .iter()
        .map(|p| (p.page_seq, p.account_data.as_slice()))
        .collect();
    let s_refs: Vec<(u64, &[u8])> = sibling_pages
        .iter()
        .map(|p| (p.page_seq, p.account_data.as_slice()))
        .collect();
    let k_refs: Vec<(u64, &[u8])> = kem_pages
        .iter()
        .map(|p| (p.page_seq, p.account_data.as_slice()))
        .collect();
    let discovered =
        store.ingest_memo_pages(&f, &m_refs, &b_refs, &s_refs, &k_refs, max_memo_index)?;
    Ok(FfiStoreMutationResult {
        store_json: save_store(&store)?,
        count: discovered as u64,
    })
}

#[uniffi::export]
pub fn compact_store_ingest_nullifier_pages_ffi(
    store_json: String,
    nf_pages: Vec<FfiIndexedAccountPage>,
    max_nf_index: Option<u64>,
) -> Result<FfiStoreMutationResult, AudrenFfiError> {
    let mut store = load_store(&store_json)?;
    let refs: Vec<(u64, &[u8])> = nf_pages
        .iter()
        .map(|p| (p.page_seq, p.account_data.as_slice()))
        .collect();
    let spent = store.ingest_nullifier_pages(&refs, max_nf_index)?;
    Ok(FfiStoreMutationResult {
        store_json: save_store(&store)?,
        count: spent as u64,
    })
}

#[uniffi::export]
pub fn compact_store_authenticate_notes_ffi(
    store_json: String,
    fvk: FfiFullViewingKey,
    tree_account_data: Vec<u8>,
    roots_account_data: Vec<u8>,
) -> Result<FfiStoreMutationResult, AudrenFfiError> {
    let mut store = load_store(&store_json)?;
    let f = fvk_from_ffi(&fvk)?;
    let roots = decode_global_root_history_boxed(&roots_account_data)?;
    let promoted = store.authenticate_notes_with_fvk(&f, &tree_account_data, &roots, &prover().vk)?;
    Ok(FfiStoreMutationResult {
        store_json: save_store(&store)?,
        count: promoted as u64,
    })
}

#[uniffi::export]
pub fn compact_store_prune_frontier_ffi(
    store_json: String,
    stable_bundle_index: u64,
) -> Result<String, AudrenFfiError> {
    let mut store = load_store(&store_json)?;
    store.prune_frontier(stable_bundle_index);
    save_store(&store)
}

#[uniffi::export]
pub fn compact_store_summary_ffi(
    store_json: String,
) -> Result<FfiCompactStoreSummary, AudrenFfiError> {
    let store = load_store(&store_json)?;
    let balances = store
        .balances()
        .into_iter()
        .map(|(m, amount)| FfiMintBalance {
            mint: Address::new_from_array(m).to_string(),
            amount,
        })
        .collect();
    let notes = store
        .notes
        .iter()
        .map(|n| FfiOwnedNoteSummary {
            bundle_index: n.bundle_index,
            slot_in_bundle: n.slot_in_bundle,
            bundle_kind: n.bundle_kind,
            memo_index: n.memo_index,
            mint: Address::new_from_array(n.mint).to_string(),
            amount: n.amount,
            nullifier_hex: to_hex(&n.nullifier),
            spent: n.spent,
            authenticated: n.authenticated,
        })
        .collect();
    Ok(FfiCompactStoreSummary {
        pool_id: store.pool_id,
        birthday_slot: store.birthday_slot,
        finalized_subroots: store.finalized_subroots.len() as u64,
        frontier_bundle_start: store.frontier_bundle_start,
        frontier_bundles_len: store.frontier_bundles.len() as u64,
        next_memo_index: store.next_memo_index,
        next_nf_index: store.next_nf_index,
        balances,
        notes,
    })
}

#[uniffi::export]
pub fn compact_store_export_selective_disclosure_proof_ffi(
    store_json: String,
    recipient_spend_pk: Vec<u8>,
    bundle_index: u64,
    slot_in_bundle: u8,
) -> Result<FfiSelectiveDisclosureProof, AudrenFfiError> {
    let store = load_store(&store_json)?;
    let spk = fixed_bytes::<32>(&recipient_spend_pk, "recipient_spend_pk")?;
    let note = store
        .notes
        .iter()
        .find(|n| n.bundle_index == bundle_index && n.slot_in_bundle == slot_in_bundle)
        .ok_or(ClientError::WitnessNotFound("owned note not found in store"))?;
    let p = SelectiveDisclosureProof {
        recipient_spend_pk: spk,
        mint: note.mint,
        amount: note.amount,
        tweak: note.tweak,
        effective_blinding: note.blinding,
        stealth_owner: note.stealth_owner,
        commitment: note.commitment,
        bundle_index: note.bundle_index,
        slot_in_bundle: note.slot_in_bundle,
    };
    if !p.verify_field_consistency() {
        return Err(AudrenFfiError::CryptoError {
            msg: "recipient_spend_pk does not match note stealth_owner".to_string(),
        });
    }
    Ok(FfiSelectiveDisclosureProof {
        recipient_spend_pk: p.recipient_spend_pk.to_vec(),
        mint: p.mint.to_vec(),
        amount: p.amount,
        tweak: p.tweak.to_vec(),
        effective_blinding: p.effective_blinding.to_vec(),
        stealth_owner: p.stealth_owner.to_vec(),
        commitment: p.commitment.to_vec(),
        bundle_index: p.bundle_index,
        slot_in_bundle: p.slot_in_bundle,
    })
}

#[uniffi::export]
pub fn select_hrw_page_decoys_ffi(
    mut decoy_key: Vec<u8>,
    namespace: String,
    epoch_bucket: u64,
    min_seq: u64,
    total_pages: u64,
    real_seqs: Vec<u64>,
    target_total: u32,
) -> Result<Vec<u64>, AudrenFfiError> {
    const MAX_HRW_DECOY_TARGET: u32 = 1_024;
    if target_total > MAX_HRW_DECOY_TARGET || real_seqs.len() > MAX_HRW_DECOY_TARGET as usize {
        decoy_key.zeroize();
        return Err(AudrenFfiError::InvalidArgument {
            msg: format!(
                "target_total and real_seqs length must be <= {MAX_HRW_DECOY_TARGET} (got target_total={target_total}, real_seqs={})",
                real_seqs.len()
            ),
        });
    }
    let dk = fixed_bytes::<32>(&decoy_key, "decoy_key");
    decoy_key.zeroize();
    let mut dk = dk?;
    let real_set: BTreeSet<u64> = real_seqs.into_iter().collect();
    let res = try_select_hrw_page_decoys(
        &dk,
        namespace.as_bytes(),
        epoch_bucket,
        min_seq,
        total_pages,
        &real_set,
        target_total as usize,
    );
    dk.zeroize();
    Ok(res?)
}

#[uniffi::export]
pub fn plan_multi_note_spend_ffi(
    store_json: String,
    mint: String,
    required_amount: u64,
    strategy: String,
    max_batch_pairs: u32,
    relayer_fee_per_merge: u64,
    exclude_nullifiers_hex: Vec<String>,
) -> Result<FfiSpendPlanResult, AudrenFfiError> {
    let store = load_store(&store_json)?;
    let mint_bytes = parse_addr(&mint, "mint")?.to_bytes();
    let strat = match strategy.as_str() {
        "economy" => NoteSelectionStrategy::Economy,
        "largest_first" => NoteSelectionStrategy::LargestFirst,
        "privacy_consolidate" => NoteSelectionStrategy::PrivacyConsolidate,
        _ => {
            return Err(AudrenFfiError::InvalidArgument {
                msg: "strategy must be economy | largest_first | privacy_consolidate".to_string(),
            })
        }
    };
    let mut excluded: Vec<[u8; 32]> = Vec::with_capacity(exclude_nullifiers_hex.len());
    for h in &exclude_nullifiers_hex {
        excluded.push(parse_hex_32(h, "exclude_nullifiers_hex")?);
    }
    // Filter strictly on authenticated + unspent notes!
    let same_mint: Vec<OwnedNote> = store
        .unspent_notes(Some(&mint_bytes))
        .into_iter()
        .cloned()
        .collect();
    let plan = plan_multi_note_spend_with_fee_excluding(
        &same_mint,
        required_amount,
        strat,
        None,
        None,
        max_batch_pairs as usize,
        relayer_fee_per_merge,
        &excluded,
    );
    Ok(match plan {
        SpendPlan::Ready {
            inputs,
            total_input,
            change_amount,
            omit_nf1_recommended,
        } => FfiSpendPlanResult {
            kind: "ready".into(),
            selected: inputs
                .into_iter()
                .map(|n| FfiNoteCoord {
                    bundle_index: n.bundle_index,
                    slot_in_bundle: n.slot_in_bundle,
                })
                .collect(),
            total_input,
            change_amount,
            omit_nf1_recommended,
            merge_pairs: Vec::new(),
            rounds_needed: 0,
            max_single_tx_amount: 0,
            total_available: 0,
            deficit: 0,
        },
        SpendPlan::NeedsConsolidation {
            merge_pairs,
            rounds_needed,
            max_single_tx_amount,
            total_available,
        } => FfiSpendPlanResult {
            kind: "needs_consolidation".into(),
            selected: Vec::new(),
            total_input: 0,
            change_amount: 0,
            omit_nf1_recommended: false,
            merge_pairs: merge_pairs
                .into_iter()
                .map(|(a, b)| FfiMergePair {
                    first: FfiNoteCoord {
                        bundle_index: a.bundle_index,
                        slot_in_bundle: a.slot_in_bundle,
                    },
                    second: FfiNoteCoord {
                        bundle_index: b.bundle_index,
                        slot_in_bundle: b.slot_in_bundle,
                    },
                })
                .collect(),
            rounds_needed: rounds_needed as u64,
            max_single_tx_amount,
            total_available,
            deficit: 0,
        },
        SpendPlan::InsufficientBalance {
            total_available,
            deficit,
        } => FfiSpendPlanResult {
            kind: "insufficient_balance".into(),
            selected: Vec::new(),
            total_input: 0,
            change_amount: 0,
            omit_nf1_recommended: false,
            merge_pairs: Vec::new(),
            rounds_needed: 0,
            max_single_tx_amount: 0,
            total_available,
            deficit,
        },
    })
}

#[uniffi::export]
pub fn prove_joinsplit_witness_bytes(
    mut witness_bytes: Vec<u8>,
    mut seed32: Vec<u8>,
) -> Result<Vec<u8>, AudrenFfiError> {
    if witness_bytes.len() != WITNESS_TOTAL_BYTES {
        witness_bytes.zeroize();
        seed32.zeroize();
        return Err(AudrenFfiError::InvalidArgument {
            msg: format!("witness_bytes must be exactly {WITNESS_TOTAL_BYTES} bytes"),
        });
    }
    let s = fixed_bytes::<32>(&seed32, "seed32");
    seed32.zeroize();
    let mut seed = s?;
    let circ_res = decode_joinsplit_witness_bytes(&witness_bytes);
    witness_bytes.zeroize();
    let circ = circ_res.map_err(|code| AudrenFfiError::InvalidArgument {
        msg: format!("invalid v2 witness bytes (code {code})"),
    })?;
    let pi = circ.full_public_inputs();
    let proof_res = try_prove_joinsplit(&prover().pk, circ, seed);
    seed.zeroize();
    let proof = proof_res.map_err(|msg| AudrenFfiError::ProverError { msg })?;
    let proof_192 = proof_to_solana_compressed_192(&proof);
    let mut out = Vec::with_capacity(PROVE_OUTPUT_BYTES);
    out.extend_from_slice(&proof_192);
    // 9 × 32 B: nf0, nf1, cm0, cm1, cm2, b_inner, exec_pre, out_pre, rfd_pre (pi[52..61])
    for elem in &pi[52..61] {
        out.extend_from_slice(&fr_to_be_bytes(elem));
    }
    debug_assert_eq!(out.len(), PROVE_OUTPUT_BYTES);
    Ok(out)
}

#[uniffi::export]
pub fn compact_store_prove_joinsplit_ffi(
    mut params: FfiProveJoinSplitFromStoreParams,
) -> Result<FfiJoinSplitProofBundle, AudrenFfiError> {
    let sk_res = fixed_bytes::<32>(&params.spend_sk, "spend_sk");
    params.spend_sk.zeroize();
    let sk_bytes = Zeroizing::new(sk_res?);
    let _ = fr_from_be_bytes_strict(&sk_bytes).ok_or(ClientError::InvalidFieldElement)?;

    let store = load_store(&params.store_json)?;
    let roots = decode_global_root_history_boxed(&params.roots_account_data)?;
    let tx_mint_bytes = parse_addr(&params.tx_asset_mint, "tx_asset_mint")?.to_bytes();
    let pub_mint_bytes: Option<[u8; 32]> = match params.public_asset_mint.as_deref() {
        Some(s) => Some(parse_addr(s, "public_asset_mint")?.to_bytes()),
        None => None,
    };
    let ctx_bytes = fixed_bytes::<32>(&params.ctx_hash, "ctx_hash")?;
    let _ = fr_from_be_bytes_strict(&ctx_bytes).ok_or(ClientError::InvalidFieldElement)?;

    let input_coords: Vec<(u64, u8)> = params
        .input_coords
        .iter()
        .map(|c| (c.bundle_index, c.slot_in_bundle))
        .collect();
    for &(bi, slot) in &input_coords {
        let Some(note) = store
            .notes
            .iter()
            .find(|n| n.bundle_index == bi && n.slot_in_bundle == slot)
        else {
            return Err(AudrenFfiError::InvalidArgument {
                msg: format!("input note ({bi}, {slot}) not found in CompactWalletStore"),
            });
        };
        if note.mint != tx_mint_bytes {
            return Err(AudrenFfiError::InvalidArgument {
                msg: format!(
                    "input note ({bi}, {slot}) mint does not match requested tx_asset_mint"
                ),
            });
        }
    }

    let mut outputs: Vec<StoreJoinSplitOutputSpec> = Vec::with_capacity(params.outputs.len());
    for o in &params.outputs {
        let out_mint = parse_addr(&o.mint, "output.mint")?.to_bytes();
        if out_mint != tx_mint_bytes {
            return Err(AudrenFfiError::InvalidArgument {
                msg: "output.mint does not match requested tx_asset_mint".to_string(),
            });
        }
        outputs.push(StoreJoinSplitOutputSpec {
            stealth_owner: fixed_bytes(&o.stealth_owner, "output.stealth_owner")?,
            mint: out_mint,
            amount: o.amount,
            blinding: fixed_bytes(&o.blinding, "output.blinding")?,
        });
    }

    let exec_params = match (
        params.exec_out_asset_mint.as_deref(),
        params.exec_out_stealth_owner.as_deref(),
        params.exec_out_blinding.as_deref(),
        params.exec_rfd_blinding.as_deref(),
    ) {
        (Some(om), Some(os), Some(ob), Some(rb)) => {
            let out_mint_addr = parse_addr(om, "exec_out_asset_mint")?;
            let out_asset_id = derive_asset_id(&out_mint_addr.to_bytes());
            let out_stealth_owner = fr_from_be_bytes_strict(&fixed_bytes::<32>(
                os,
                "exec_out_stealth_owner",
            )?)
            .ok_or(ClientError::InvalidFieldElement)?;
            let out_blinding =
                fr_from_be_bytes_strict(&fixed_bytes::<32>(ob, "exec_out_blinding")?)
                    .ok_or(ClientError::InvalidFieldElement)?;
            let rfd_blinding =
                fr_from_be_bytes_strict(&fixed_bytes::<32>(rb, "exec_rfd_blinding")?)
                    .ok_or(ClientError::InvalidFieldElement)?;
            Some(audren_circuits::joinsplit::ExecOutputParams {
                out_asset_id,
                out_stealth_owner,
                out_blinding,
                rfd_blinding,
            })
        }
        (None, None, None, None) => None,
        _ => {
            return Err(AudrenFfiError::InvalidArgument {
                msg: "exec_out_* fields must be either all provided or all omitted".to_string(),
            })
        }
    };

    let (bundle, snap) = prove_joinsplit_from_store_os_rng(
        prover(),
        &sk_bytes,
        &store,
        &params.tree_account_data,
        &roots,
        &input_coords,
        &outputs,
        pub_mint_bytes.as_ref(),
        params.public_amount_out,
        params.relayer_fee_amount,
        &ctx_bytes,
        params.omit_nf1,
        exec_params,
    )?;

    Ok(FfiJoinSplitProofBundle {
        proof_192: bundle.proof_192.to_vec(),
        nf0: bundle.nf0.to_vec(),
        nf1: bundle.nf1.to_vec(),
        cm0: bundle.cm0.to_vec(),
        cm1: bundle.cm1.to_vec(),
        cm2: bundle.cm2.to_vec(),
        b_inner: bundle.b_inner.to_vec(),
        exec_pre: bundle.exec_pre.to_vec(),
        out_pre: bundle.out_pre.to_vec(),
        rfd_pre: bundle.rfd_pre.to_vec(),
        root_ring_kind: snap.ring_kind,
        root_ring_idx: snap.ring_idx,
        a_global: snap.a_global.to_vec(),
    })
}

// =============================================================================
// 8. Context Hashes, Rollover Planning & All 10 v2 Instruction Builders (`0x10..=0x19`)
// =============================================================================

#[uniffi::export]
pub fn compute_transact_ctx_hash_ffi(
    params: FfiTransactCtxHashParams,
) -> Result<Vec<u8>, AudrenFfiError> {
    let pid = parse_addr(&params.program_id, "program_id")?;
    let h = try_compute_transact_ctx_hash(
        &pid,
        params.pool_id,
        params.vk_id,
        params.output_mask,
        params.kem_mask,
        params.asset_mode,
        params.unwrap_wsol,
        &fixed_bytes(&params.recipient_key, "recipient_key")?,
        &fixed_bytes(&params.relayer_fee_key, "relayer_fee_key")?,
        &fixed_bytes(&params.public_asset_id, "public_asset_id")?,
        params.public_amount_out,
        params.relayer_fee_amount,
        &params.memos_bytes,
    )?;
    Ok(fr_to_be_bytes(&h).to_vec())
}

#[uniffi::export]
pub fn compute_exec_ctx_hash_ffi(params: FfiExecCtxHashParams) -> Result<Vec<u8>, AudrenFfiError> {
    let pid = parse_addr(&params.program_id, "program_id")?;
    let router_prog = parse_addr(&params.router_prog, "router_prog")?;
    let router_accounts = from_ffi_metas(&params.router_accounts)?;
    let opt_addr = |o: Option<String>, lbl: &str| -> Result<Option<Address>, AudrenFfiError> {
        match o {
            Some(s) => Ok(Some(parse_addr(&s, lbl)?)),
            None => Ok(None),
        }
    };
    let mut extra_w = Vec::with_capacity(params.extra_writable.len());
    for e in &params.extra_writable {
        extra_w.push(parse_addr(e, "extra_writable")?);
    }
    let writable_ctx = ExecCtxWritableAccounts {
        payer: opt_addr(params.payer, "payer")?,
        escrow_in_ata: opt_addr(params.escrow_in_ata, "escrow_in_ata")?,
        escrow_out_ata: opt_addr(params.escrow_out_ata, "escrow_out_ata")?,
        vault_in_ata: opt_addr(params.vault_in_ata, "vault_in_ata")?,
        vault_out_ata: opt_addr(params.vault_out_ata, "vault_out_ata")?,
        extra_writable: extra_w,
    };
    let opts = ExecViaEscrowOptions {
        fee_on_output: params.fee_on_output,
        refund_leftover: params.refund_leftover,
        zero_output: params.zero_output,
        native_sol_in: params.native_sol_in,
        native_sol_out: params.native_sol_out,
        separate_hook_accounts: params.separate_hook_accounts,
    };
    let h = try_compute_exec_ctx_hash(
        &pid,
        params.pool_id,
        params.vk_id,
        params.escrow_shard,
        params.change_mask,
        opts,
        params.has_out_kem,
        &fixed_bytes(&params.asset_in, "asset_in")?,
        params.amount_in,
        params.relayer_fee_amount,
        &fixed_bytes(&params.relayer_fee_key, "relayer_fee_key")?,
        &fixed_bytes(&params.asset_out, "asset_out")?,
        params.min_amount_out,
        &router_prog,
        &router_accounts,
        &writable_ctx,
        &fixed_bytes(&params.out_stealth_owner, "out_stealth_owner")?,
        &fixed_bytes(&params.out_blinding, "out_blinding")?,
        &fixed_bytes(&params.rfd_blinding, "rfd_blinding")?,
        &fixed_bytes::<DYN_MEMO_HEAD_LEN>(&params.dyn_memo_head, "dyn_memo_head")?,
        &fixed_bytes::<MEMO_CT_LEN>(&params.dyn_mask_72, "dyn_mask_72")?,
        &params.router_ix_data,
        &params.change_memos,
    )?;
    Ok(fr_to_be_bytes(&h).to_vec())
}

#[uniffi::export]
pub fn compute_soundness_canary_ctx_ffi(
    program_id: String,
    pool_id: u32,
    vk_id: u8,
) -> Result<Vec<u8>, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    Ok(rust_compute_soundness_canary_ctx(&pid, pool_id, vk_id).to_vec())
}

#[uniffi::export]
pub fn deterministic_deposit_rent_fee_ffi(
    note_rent_fee_cap: u64,
    kem_rent_fee_cap: u64,
    has_kem: bool,
    page_10k_rent: u64,
    memo_rent: u64,
    kem_rent: u64,
) -> u64 {
    deterministic_deposit_rent_fee(
        note_rent_fee_cap,
        kem_rent_fee_cap,
        has_kem,
        page_10k_rent,
        memo_rent,
        kem_rent,
    )
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn compute_page_rollovers_ffi(
    tree_account_data: Vec<u8>,
    added_bundles: u64,
    added_siblings: u64,
    added_memos: u64,
    added_kems: u64,
    added_nfs: u64,
    include_burst_lookahead: bool,
) -> Result<FfiPageRolloverPlan, AudrenFfiError> {
    let hdr = decode_tree_header_with_optional_stable(&tree_account_data)?;
    let to_usize = |v: u64, lbl: &str| -> Result<usize, AudrenFfiError> {
        usize::try_from(v).map_err(|_| AudrenFfiError::InvalidArgument {
            msg: format!("{lbl} exceeds usize"),
        })
    };
    let p = compute_page_rollovers(
        &hdr,
        to_usize(added_bundles, "added_bundles")?,
        to_usize(added_siblings, "added_siblings")?,
        to_usize(added_memos, "added_memos")?,
        to_usize(added_kems, "added_kems")?,
        to_usize(added_nfs, "added_nfs")?,
        include_burst_lookahead,
    );
    Ok(FfiPageRolloverPlan {
        bundle_seq: p.bundle_seq,
        next_bundle_seq: p.next_bundle_seq,
        sibling_seq: p.sibling_seq,
        next_sibling_seq: p.next_sibling_seq,
        subroot_seq: p.subroot_seq,
        memo_seq: p.memo_seq,
        next_memo_seq: p.next_memo_seq,
        kem_seq: p.kem_seq,
        next_kem_seq: p.next_kem_seq,
        nf_page_seq: p.nf_seq,
        next_nf_seq: p.next_nf_seq,
    })
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn plan_auto_open_pages_ffi(
    program_id: String,
    pool_id: u32,
    tree_account_data: Vec<u8>,
    added_bundles: u64,
    added_siblings: u64,
    added_memos: u64,
    added_kems: u64,
    added_nfs: u64,
    existing_page_pdas: Vec<String>,
) -> Result<Vec<FfiOpenPageSpec>, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    let hdr = decode_tree_header_with_optional_stable(&tree_account_data)?;
    let mut existing = BTreeSet::new();
    for a in &existing_page_pdas {
        existing.insert(parse_addr(a, "existing_page_pda")?);
    }
    let to_usize = |v: u64, lbl: &str| -> Result<usize, AudrenFfiError> {
        usize::try_from(v).map_err(|_| AudrenFfiError::InvalidArgument {
            msg: format!("{lbl} exceeds usize"),
        })
    };
    Ok(rust_plan_auto_open_pages(
        &pid,
        pool_id,
        &hdr,
        to_usize(added_bundles, "added_bundles")?,
        to_usize(added_siblings, "added_siblings")?,
        to_usize(added_memos, "added_memos")?,
        to_usize(added_kems, "added_kems")?,
        to_usize(added_nfs, "added_nfs")?,
        &existing,
    )
    .into_iter()
    .map(|s| FfiOpenPageSpec {
        page_kind: s.page_kind,
        page_seq: s.page_seq,
        pda: s.pda.to_string(),
        mandatory: s.mandatory,
    })
    .collect())
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn build_init_pool_ix(
    program_id: String,
    payer: String,
    pool_id: u32,
    authority: String,
    root_epoch_interval: u64,
    note_rent_fee: u64,
    nf_rent_fee: u64,
    kem_rent_fee: u64,
    timelock_delay_slots: u64,
) -> Result<FfiInstruction, AudrenFfiError> {
    let ix = try_build_init_pool(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&payer, "payer")?,
        pool_id,
        parse_addr(&authority, "authority")?,
        root_epoch_interval,
        note_rent_fee,
        nf_rent_fee,
        kem_rent_fee,
        timelock_delay_slots,
    )?;
    Ok(to_ffi_ix(ix))
}

#[uniffi::export]
pub fn build_open_page_ix(
    program_id: String,
    payer: String,
    page_kind: u8,
    pool_id: u32,
    page_seq: u64,
    max_payer_deficit: Option<u64>,
) -> Result<FfiInstruction, AudrenFfiError> {
    let ix = try_build_open_page(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&payer, "payer")?,
        page_kind,
        pool_id,
        page_seq,
        max_payer_deficit.unwrap_or(0),
    )?;
    Ok(to_ffi_ix(ix))
}

#[uniffi::export]
pub fn build_deposit_ix(params: FfiDepositParams) -> Result<FfiInstruction, AudrenFfiError> {
    let kem_ct = match params.kem_ct {
        Some(v) => Some(fixed_bytes::<XWING_CT_LEN>(&v, "kem_ct")?),
        None => None,
    };
    let ix = try_build_deposit(&DepositParams {
        program_id: parse_addr(&params.program_id, "program_id")?,
        depositor: parse_addr(&params.depositor, "depositor")?,
        pool_id: params.pool_id,
        mint: parse_addr(&params.mint, "mint")?,
        token_program: parse_addr(&params.token_program, "token_program")?,
        source_account: parse_addr(&params.source_account, "source_account")?,
        vault_ata: parse_addr(&params.vault_ata, "vault_ata")?,
        amount: params.amount,
        user_pre: fixed_bytes(&params.user_pre, "user_pre")?,
        memo_106: fixed_bytes(&params.memo_106, "memo_106")?,
        kem_ct,
        native_sol: params.native_sol,
        fee_from_amount: params.fee_from_amount,
        dynamic_memo: params.dynamic_memo,
        separate_rent_payer: match params.separate_rent_payer {
            Some(s) => Some(parse_addr(&s, "separate_rent_payer")?),
            None => None,
        },
        bundle_seq: params.bundle_seq,
        subroot_seq: params.subroot_seq,
        memo_seq: params.memo_seq,
        kem_seq: params.kem_seq,
        next_bundle_seq: params.next_bundle_seq,
        next_memo_seq: params.next_memo_seq,
        next_kem_seq: params.next_kem_seq,
        hook_accounts: from_ffi_metas(&params.hook_accounts)?,
    })?;
    Ok(to_ffi_ix(ix))
}

#[uniffi::export]
pub fn build_register_kem_key_ix(
    program_id: String,
    payer: String,
    xwing_pk: Vec<u8>,
) -> Result<FfiInstruction, AudrenFfiError> {
    let pk = fixed_bytes::<XWING_PK_LEN>(&xwing_pk, "xwing_pk")?;
    let ix = try_build_register_kem_key(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&payer, "payer")?,
        &pk,
    )?;
    Ok(to_ffi_ix(ix))
}

#[uniffi::export]
pub fn build_transact_ix(params: FfiTransactParams) -> Result<FfiInstruction, AudrenFfiError> {
    let mut memos = Vec::with_capacity(params.memos.len());
    for m in &params.memos {
        memos.push(fixed_bytes::<MEMO_ENTRY_WIRE_LEN>(m, "memo")?);
    }
    let mut kem_cts = Vec::with_capacity(params.kem_cts.len());
    for k in &params.kem_cts {
        kem_cts.push(fixed_bytes::<XWING_CT_LEN>(k, "kem_ct")?);
    }
    let public_outflow = match (
        params.public_mint,
        params.public_vault_ata,
        params.public_token_program,
        params.public_recipient,
        params.public_relayer_fee_recipient,
    ) {
        (Some(m), Some(v), Some(tp), Some(r), Some(f)) => Some(TransactPublicOutflow {
            mint: parse_addr(&m, "public_mint")?,
            vault_ata: parse_addr(&v, "public_vault_ata")?,
            token_program: parse_addr(&tp, "public_token_program")?,
            recipient: parse_addr(&r, "public_recipient")?,
            relayer_fee_recipient: parse_addr(&f, "public_relayer_fee_recipient")?,
            unwrap_wsol: params.public_unwrap_wsol,
        }),
        (None, None, None, None, None) => None,
        _ => {
            return Err(AudrenFfiError::InvalidArgument {
                msg: "public_* fields must be either all provided or all omitted".to_string(),
            })
        }
    };
    let ix = try_build_transact(&TransactParams {
        program_id: parse_addr(&params.program_id, "program_id")?,
        payer: parse_addr(&params.payer, "payer")?,
        pool_id: params.pool_id,
        vk_id: params.vk_id,
        output_mask: params.output_mask,
        kem_mask: params.kem_mask,
        root_ring_kind: params.root_ring_kind,
        root_ring_idx: params.root_ring_idx,
        proof_192: fixed_bytes::<GROTH16_PROOF_LEN>(&params.proof_192, "proof_192")?,
        nf0: fixed_bytes(&params.nf0, "nf0")?,
        nf1: fixed_bytes(&params.nf1, "nf1")?,
        cm0: fixed_bytes(&params.cm0, "cm0")?,
        cm1: fixed_bytes(&params.cm1, "cm1")?,
        cm2: fixed_bytes(&params.cm2, "cm2")?,
        b_inner: fixed_bytes(&params.b_inner, "b_inner")?,
        public_amount_out: params.public_amount_out,
        relayer_fee_amount: params.relayer_fee_amount,
        memos,
        kem_cts,
        bundle_seq: params.bundle_seq,
        sibling_seq: params.sibling_seq,
        subroot_seq: params.subroot_seq,
        memo_seq: params.memo_seq,
        nf_page_seq: params.nf_page_seq,
        kem_seq: params.kem_seq,
        next_bundle_seq: params.next_bundle_seq,
        next_sibling_seq: params.next_sibling_seq,
        next_memo_seq: params.next_memo_seq,
        next_kem_seq: params.next_kem_seq,
        next_nf_seq: params.next_nf_seq,
        public_outflow,
        hook_accounts: from_ffi_metas(&params.hook_accounts)?,
    })?;
    Ok(to_ffi_ix(ix))
}

#[uniffi::export]
pub fn build_exec_via_escrow_ix(
    params: FfiExecViaEscrowParams,
) -> Result<FfiInstruction, AudrenFfiError> {
    let mut change_memos = Vec::with_capacity(params.change_memos.len());
    for m in &params.change_memos {
        change_memos.push(fixed_bytes::<MEMO_ENTRY_WIRE_LEN>(m, "change_memo")?);
    }
    let out_kem_ct = match params.out_kem_ct {
        Some(v) => Some(fixed_bytes::<XWING_CT_LEN>(&v, "out_kem_ct")?),
        None => None,
    };
    let ix = try_build_exec_via_escrow(&ExecViaEscrowParams {
        program_id: parse_addr(&params.program_id, "program_id")?,
        payer: parse_addr(&params.payer, "payer")?,
        pool_id: params.pool_id,
        vk_id: params.vk_id,
        escrow_shard: params.escrow_shard,
        change_mask: params.change_mask,
        options: ExecViaEscrowOptions {
            fee_on_output: params.fee_on_output,
            refund_leftover: params.refund_leftover,
            zero_output: params.zero_output,
            native_sol_in: params.native_sol_in,
            native_sol_out: params.native_sol_out,
            separate_hook_accounts: params.separate_hook_accounts,
        },
        root_ring_kind: params.root_ring_kind,
        root_ring_idx: params.root_ring_idx,
        proof_192: fixed_bytes::<GROTH16_PROOF_LEN>(&params.proof_192, "proof_192")?,
        nf0: fixed_bytes(&params.nf0, "nf0")?,
        nf1: fixed_bytes(&params.nf1, "nf1")?,
        cm0: fixed_bytes(&params.cm0, "cm0")?,
        cm1: fixed_bytes(&params.cm1, "cm1")?,
        exec_pre: fixed_bytes(&params.exec_pre, "exec_pre")?,
        out_pre: fixed_bytes(&params.out_pre, "out_pre")?,
        rfd_pre: fixed_bytes(&params.rfd_pre, "rfd_pre")?,
        amount_in: params.amount_in,
        relayer_fee_amount: params.relayer_fee_amount,
        min_amount_out: params.min_amount_out,
        out_stealth_owner: fixed_bytes(&params.out_stealth_owner, "out_stealth_owner")?,
        out_blinding: fixed_bytes(&params.out_blinding, "out_blinding")?,
        dyn_memo_head: fixed_bytes::<DYN_MEMO_HEAD_LEN>(&params.dyn_memo_head, "dyn_memo_head")?,
        dyn_mask_72: fixed_bytes::<MEMO_CT_LEN>(&params.dyn_mask_72, "dyn_mask_72")?,
        router_ix_data: params.router_ix_data,
        change_memos,
        out_kem_ct,
        mint_in: parse_addr(&params.mint_in, "mint_in")?,
        vault_in_ata: parse_addr(&params.vault_in_ata, "vault_in_ata")?,
        escrow_in_slot: parse_addr(&params.escrow_in_slot, "escrow_in_slot")?,
        token_prog_in: parse_addr(&params.token_prog_in, "token_prog_in")?,
        fee_in_ata: match params.fee_in_ata {
            Some(s) => Some(parse_addr(&s, "fee_in_ata")?),
            None => None,
        },
        mint_out: parse_addr(&params.mint_out, "mint_out")?,
        vault_out_ata: parse_addr(&params.vault_out_ata, "vault_out_ata")?,
        escrow_out_slot: parse_addr(&params.escrow_out_slot, "escrow_out_slot")?,
        token_prog_out: parse_addr(&params.token_prog_out, "token_prog_out")?,
        fee_out_ata: match params.fee_out_ata {
            Some(s) => Some(parse_addr(&s, "fee_out_ata")?),
            None => None,
        },
        router_program: parse_addr(&params.router_prog, "router_prog")?,
        router_accounts: from_ffi_metas(&params.router_accounts)?,
        hook_accounts: from_ffi_metas(&params.hook_accounts)?,
        bundle_seq: params.bundle_seq,
        sibling_seq: params.sibling_seq,
        subroot_seq: params.subroot_seq,
        memo_seq: params.memo_seq,
        nf_page_seq: params.nf_page_seq,
        kem_seq: params.kem_seq,
        next_bundle_seq: params.next_bundle_seq,
        next_sibling_seq: params.next_sibling_seq,
        next_memo_seq: params.next_memo_seq,
        next_kem_seq: params.next_kem_seq,
        next_nf_seq: params.next_nf_seq,
    })?;
    Ok(to_ffi_ix(ix))
}

#[uniffi::export]
pub fn build_set_paused_ix(
    program_id: String,
    signer: String,
    pool_id: u32,
    pause_level: u8,
    as_guardian: bool,
) -> Result<FfiInstruction, AudrenFfiError> {
    let ix = try_build_set_paused(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&signer, "signer")?,
        pool_id,
        pause_level,
        as_guardian,
    )?;
    Ok(to_ffi_ix(ix))
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn build_update_pool_params_ix(
    program_id: String,
    authority: String,
    pool_id: u32,
    note_rent_fee: u64,
    nf_rent_fee: u64,
    kem_rent_fee: u64,
) -> Result<FfiInstruction, AudrenFfiError> {
    let ix = try_build_update_pool(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&authority, "authority")?,
        pool_id,
        UpdatePoolAction::UpdateParams {
            note_rent_fee,
            nf_rent_fee,
            kem_rent_fee,
        },
    )?;
    Ok(to_ffi_ix(ix))
}

#[uniffi::export]
pub fn build_update_pool_set_guardian_ix(
    program_id: String,
    authority: String,
    pool_id: u32,
    guardian: String,
    rent_payer: Option<String>,
) -> Result<FfiInstruction, AudrenFfiError> {
    let rp = match rent_payer {
        Some(s) => Some(parse_addr(&s, "rent_payer")?),
        None => None,
    };
    let ix = try_build_update_pool(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&authority, "authority")?,
        pool_id,
        UpdatePoolAction::SetGuardian {
            guardian: parse_addr(&guardian, "guardian")?,
            rent_payer: rp,
        },
    )?;
    Ok(to_ffi_ix(ix))
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn build_update_pool_set_vault_guard_ix(
    program_id: String,
    authority: String,
    pool_id: u32,
    mint: String,
    enabled: bool,
    max_outflow: u64,
    window_slots: u64,
    max_single_tx: u64,
    reset_used: bool,
    rent_payer: Option<String>,
) -> Result<FfiInstruction, AudrenFfiError> {
    let rp = match rent_payer {
        Some(s) => Some(parse_addr(&s, "rent_payer")?),
        None => None,
    };
    let ix = try_build_update_pool(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&authority, "authority")?,
        pool_id,
        UpdatePoolAction::SetVaultGuard {
            mint: parse_addr(&mint, "mint")?,
            enabled,
            max_outflow,
            window_slots,
            max_single_tx,
            reset_used,
            rent_payer: rp,
        },
    )?;
    Ok(to_ffi_ix(ix))
}

#[uniffi::export]
pub fn build_update_pool_set_timelock_delay_ix(
    program_id: String,
    authority: String,
    pool_id: u32,
    new_delay_slots: u64,
) -> Result<FfiInstruction, AudrenFfiError> {
    let ix = try_build_update_pool(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&authority, "authority")?,
        pool_id,
        UpdatePoolAction::SetTimelockDelay { new_delay_slots },
    )?;
    Ok(to_ffi_ix(ix))
}

#[uniffi::export]
pub fn build_update_pool_queue_timelock_ix(
    program_id: String,
    authority: String,
    pool_id: u32,
    kind: u8,
    action_hash: Vec<u8>,
) -> Result<FfiInstruction, AudrenFfiError> {
    let ix = try_build_update_pool(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&authority, "authority")?,
        pool_id,
        UpdatePoolAction::QueueTimelock {
            kind,
            action_hash: fixed_bytes::<32>(&action_hash, "action_hash")?,
        },
    )?;
    Ok(to_ffi_ix(ix))
}

#[uniffi::export]
pub fn build_update_pool_cancel_timelock_ix(
    program_id: String,
    signer: String,
    pool_id: u32,
    as_guardian: bool,
) -> Result<FfiInstruction, AudrenFfiError> {
    let ix = try_build_update_pool(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&signer, "signer")?,
        pool_id,
        UpdatePoolAction::CancelTimelock { as_guardian },
    )?;
    Ok(to_ffi_ix(ix))
}

#[uniffi::export]
pub fn build_update_pool_rotate_vk_ix(
    program_id: String,
    authority: String,
    pool_id: u32,
    new_vk_id: u8,
) -> Result<FfiInstruction, AudrenFfiError> {
    let ix = try_build_update_pool(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&authority, "authority")?,
        pool_id,
        UpdatePoolAction::RotateVk { new_vk_id },
    )?;
    Ok(to_ffi_ix(ix))
}

#[uniffi::export]
pub fn build_trip_soundness_canary_ix(
    program_id: String,
    pool_id: u32,
    vk_id: u8,
    proof_192: Vec<u8>,
) -> Result<FfiInstruction, AudrenFfiError> {
    let ix = try_build_trip_soundness_canary(
        parse_addr(&program_id, "program_id")?,
        pool_id,
        vk_id,
        fixed_bytes::<GROTH16_PROOF_LEN>(&proof_192, "proof_192")?,
    )?;
    Ok(to_ffi_ix(ix))
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn build_archive_root_ix(
    program_id: String,
    payer: String,
    pool_id: u32,
    vk_id: u8,
    ring_kind: u8,
    ring_idx: u8,
    expected_a_global: Vec<u8>,
    expected_sha256_root: Vec<u8>,
) -> Result<FfiInstruction, AudrenFfiError> {
    let ix = try_build_archive_root(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&payer, "payer")?,
        pool_id,
        vk_id,
        ring_kind,
        ring_idx,
        fixed_bytes::<48>(&expected_a_global, "expected_a_global")?,
        fixed_bytes::<32>(&expected_sha256_root, "expected_sha256_root")?,
    )?;
    Ok(to_ffi_ix(ix))
}

#[uniffi::export]
pub fn recommended_cu_limit_ffi(kind: String) -> Result<u32, AudrenFfiError> {
    recommended_cu_limit_with_headroom_ffi(kind, 0, 0, 0)
}

#[uniffi::export]
pub fn recommended_cu_limit_with_headroom_ffi(
    kind: String,
    open_page_count: u8,
    classic_ata_count: u8,
    token_2022_ata_count: u8,
) -> Result<u32, AudrenFfiError> {
    let base = match kind.as_str() {
        "init_pool" => CU_LIMIT_INIT_POOL,
        "open_page" => CU_LIMIT_OPEN_PAGE,
        "register_kem_key" => CU_LIMIT_REGISTER_KEM_KEY,
        "deposit" => CU_LIMIT_DEPOSIT,
        "deposit_hook" => CU_LIMIT_DEPOSIT_HOOK,
        "transact_full_exit" => CU_LIMIT_TRANSACT_FULL_EXIT,
        "transact_private" => CU_LIMIT_TRANSACT_PRIVATE,
        "transact_withdraw" => CU_LIMIT_TRANSACT_WITHDRAW,
        "transact_withdraw_hook" => CU_LIMIT_TRANSACT_WITHDRAW_HOOK,
        "exec_via_escrow_base" => CU_LIMIT_EXEC_VIA_ESCROW_BASE,
        "trip_soundness_canary" => CU_LIMIT_TRIP_SOUNDNESS_CANARY,
        "archive_root" => CU_LIMIT_ARCHIVE_ROOT,
        "rotate_vk" => CU_LIMIT_ROTATE_VK,
        _ => {
            return Err(AudrenFfiError::InvalidArgument {
                msg: format!("unknown recommended_cu_limit kind: {kind}"),
            });
        }
    };
    let page_cu = CU_LIMIT_OPEN_PAGE.saturating_mul(u32::from(open_page_count));
    let ata_cu = audren_client::instructions::recommended_cu_limit_create_ata(
        usize::from(classic_ata_count),
        usize::from(token_2022_ata_count),
    );
    Ok(base.saturating_add(page_cu).saturating_add(ata_cu).min(1_400_000))
}

#[uniffi::export]
pub fn timelock_hash_unpause_ffi(
    program_id: String,
    pool_id: u32,
    target_pause: u8,
) -> Result<Vec<u8>, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    Ok(rust_timelock_hash_unpause(&pid, pool_id, target_pause).to_vec())
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn timelock_hash_loosen_vault_guard_ffi(
    program_id: String,
    pool_id: u32,
    mint: String,
    enabled: bool,
    max_outflow: u64,
    window_slots: u64,
    max_single_tx: u64,
    reset_used: bool,
) -> Result<Vec<u8>, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    let m = parse_addr(&mint, "mint")?;
    Ok(rust_timelock_hash_loosen_vault_guard(
        &pid,
        pool_id,
        &m,
        enabled,
        max_outflow,
        window_slots,
        max_single_tx,
        reset_used,
    )
    .to_vec())
}

#[uniffi::export]
pub fn timelock_hash_reduce_delay_ffi(
    program_id: String,
    pool_id: u32,
    new_delay_slots: u64,
) -> Result<Vec<u8>, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    Ok(rust_timelock_hash_reduce_delay(&pid, pool_id, new_delay_slots).to_vec())
}

#[uniffi::export]
pub fn timelock_hash_rotate_vk_ffi(
    program_id: String,
    pool_id: u32,
    new_vk_id: u8,
) -> Result<Vec<u8>, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    Ok(rust_timelock_hash_rotate_vk(&pid, pool_id, new_vk_id).to_vec())
}

#[uniffi::export]
pub fn timelock_hash_set_guardian_ffi(
    program_id: String,
    pool_id: u32,
    new_guardian: String,
) -> Result<Vec<u8>, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    let g = parse_addr(&new_guardian, "new_guardian")?;
    Ok(rust_timelock_hash_set_guardian(&pid, pool_id, &g).to_vec())
}

#[uniffi::export]
pub fn timelock_hash_accept_authority_ffi(
    program_id: String,
    pool_id: u32,
    new_authority: String,
) -> Result<Vec<u8>, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    let a = parse_addr(&new_authority, "new_authority")?;
    Ok(rust_timelock_hash_accept_authority(&pid, pool_id, &a).to_vec())
}

#[uniffi::export]
pub fn timelock_hash_renounce_authority_ffi(
    program_id: String,
    pool_id: u32,
) -> Result<Vec<u8>, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    Ok(rust_timelock_hash_renounce_authority(&pid, pool_id).to_vec())
}

#[uniffi::export]
pub fn parse_token2022_transfer_hook_ffi(mint_data: Vec<u8>) -> Option<String> {
    parse_token2022_transfer_hook(&mint_data).map(|a| a.to_string())
}

#[uniffi::export]
pub fn inspect_token2022_unsafe_self_pay_ffi(mint_data: Vec<u8>) -> bool {
    inspect_token2022_unsafe_self_pay(&mint_data)
}

#[uniffi::export]
pub fn compute_exec_router_input_amount_ffi(
    gross_amount_in: u64,
    mint_data: Vec<u8>,
    current_epoch: u64,
) -> u64 {
    compute_exec_router_input_amount(
        gross_amount_in,
        if mint_data.is_empty() {
            None
        } else {
            Some(&mint_data)
        },
        current_epoch,
    )
}

// =============================================================================
// 9. Mode 3 Threshold Balance Proofs (`audren-balance-proof/v2`)
// =============================================================================

#[uniffi::export]
pub fn derive_gateway_holdings_challenge_ffi(
    verifier_domain: String,
    mint: String,
    bucket_index: u64,
) -> Result<Vec<u8>, AudrenFfiError> {
    let m = parse_addr(&mint, "mint")?.to_bytes();
    Ok(rust_derive_gateway_holdings_challenge(&verifier_domain, &m, bucket_index)?.to_vec())
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn compute_balance_proof_ctx_hash_ffi(
    program_id: String,
    pool_id: u32,
    vk_id: u8,
    mint: String,
    min_threshold: u64,
    sub_threshold: u64,
    sub_index: u16,
    sub_count: u16,
    verifier_domain: String,
    challenge: Vec<u8>,
    expires_at_unix: u64,
) -> Result<Vec<u8>, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?.to_bytes();
    let m = parse_addr(&mint, "mint")?.to_bytes();
    let ch = fixed_bytes::<32>(&challenge, "challenge")?;
    Ok(rust_compute_balance_proof_ctx_hash(
        &pid,
        pool_id,
        vk_id,
        &m,
        min_threshold,
        sub_threshold,
        sub_index,
        sub_count,
        &verifier_domain,
        &ch,
        expires_at_unix,
    )?
    .to_vec())
}

#[uniffi::export]
pub fn prove_threshold_balance_from_store_ffi(
    mut params: FfiProveHoldingsParams,
) -> Result<String, AudrenFfiError> {
    let sk_res = fixed_bytes::<32>(&params.spend_sk, "spend_sk");
    params.spend_sk.zeroize();
    let sk_bytes = Zeroizing::new(sk_res?);
    let sk_fr = fr_from_be_bytes_strict(&sk_bytes).ok_or(ClientError::InvalidFieldElement)?;
    let keys = AudrenKeys {
        spend_sk: sk_bytes,
        spend_pk: fr_to_be_bytes(&derive_spend_pk(sk_fr)),
        nk: Zeroizing::new(fr_to_be_bytes(&derive_nullifier_key(sk_fr))),
        xwing_seed: Zeroizing::new([0u8; 32]),
        xwing_pk: [0u8; XWING_PK_LEN],
        kem_key_hash: [0u8; 32],
    };

    let store = load_store(&params.store_json)?;
    let roots = decode_global_root_history_boxed(&params.roots_account_data)?;
    let pid = match params.program_id.as_deref() {
        Some(s) => parse_addr(s, "program_id")?.to_bytes(),
        None => AUDREN_PROGRAM_ID,
    };
    let mint = parse_addr(&params.mint, "mint")?.to_bytes();
    let ch = fixed_bytes::<32>(&params.challenge, "challenge")?;
    let proof = rust_prove_threshold_balance_from_store_os_rng(
        prover(),
        &keys,
        &store,
        &params.tree_account_data,
        &roots,
        &pid,
        &mint,
        params.min_threshold,
        &params.verifier_domain,
        &ch,
        params.expires_at_unix,
        params.max_sub_proofs as usize,
    )?;
    Ok(proof.to_json_string()?)
}

fn expectation_from_ffi(
    e: &FfiBalanceProofExpectation,
) -> Result<RustBalanceProofVerifyExpectation, AudrenFfiError> {
    Ok(RustBalanceProofVerifyExpectation {
        program_id: parse_addr(&e.program_id, "program_id")?.to_bytes(),
        pool_id: e.pool_id,
        expected_vk_id: e.expected_vk_id,
        mint: parse_addr(&e.mint, "mint")?.to_bytes(),
        min_threshold: e.min_threshold,
        verifier_domain: e.verifier_domain.clone(),
        challenge: fixed_bytes::<32>(&e.challenge, "challenge")?,
        now_unix_override: e.now_unix_override,
        check_expiry: e.check_expiry,
        require_expiry: e.require_expiry,
        allow_retired_vk_checkpoints: e.allow_retired_vk_checkpoints,
        max_sub_proofs: e.max_sub_proofs as usize,
    })
}

#[uniffi::export]
pub fn verify_threshold_balance_proof_crypto_ffi(
    proof_json: String,
    expectation: FfiBalanceProofExpectation,
) -> Result<FfiVerifiedBalanceProofSummary, AudrenFfiError> {
    let proof = RustThresholdBalanceProof::from_json_str(&proof_json)?;
    let exp = expectation_from_ffi(&expectation)?;
    let s = rust_verify_threshold_balance_proof_crypto(&proof, &exp)?;
    Ok(FfiVerifiedBalanceProofSummary {
        proven_threshold: s.proven_threshold,
        sub_proof_count: s.sub_proof_count as u32,
        unique_nullifiers: s.unique_nullifiers.iter().map(|n| to_hex(n)).collect(),
        pool_id: s.pool_id,
        vk_id: s.vk_id,
        mint: Address::new_from_array(s.mint).to_string(),
        verifier_domain: proof.verifier_domain,
        expires_at_unix: s.expires_at_unix,
    })
}

#[uniffi::export]
pub fn balance_proof_rpc_accounts_ffi(
    proof_json: String,
    expectation: FfiBalanceProofExpectation,
) -> Result<FfiBalanceProofRpcAccounts, AudrenFfiError> {
    let proof = RustThresholdBalanceProof::from_json_str(&proof_json)?;
    let exp = expectation_from_ffi(&expectation)?;
    let summary = rust_verify_threshold_balance_proof_crypto(&proof, &exp)?;
    let a = rust_derive_balance_proof_rpc_accounts(&summary);
    Ok(FfiBalanceProofRpcAccounts {
        roots_pda: a.roots_pda.to_string(),
        checkpoint_pdas: a
            .checkpoint_pdas
            .into_iter()
            .map(|(_, _, pda)| pda.to_string())
            .collect(),
        nullifier_pdas: a
            .nullifier_pdas
            .into_iter()
            .map(|(_, pda)| pda.to_string())
            .collect(),
    })
}

#[uniffi::export]
pub fn verify_threshold_balance_proof_end_to_end_ffi(
    proof_json: String,
    expectation: FfiBalanceProofExpectation,
    roots_account_data: Vec<u8>,
    checkpoint_accounts_data: Vec<Option<Vec<u8>>>,
    nullifier_accounts_exist: Vec<bool>,
    verified_at_slot: Option<u64>,
) -> Result<FfiVerifiedBalanceProofSummary, AudrenFfiError> {
    let proof = RustThresholdBalanceProof::from_json_str(&proof_json)?;
    let exp = expectation_from_ffi(&expectation)?;
    let cp_refs: Vec<Option<&[u8]>> = checkpoint_accounts_data
        .iter()
        .map(|o| o.as_deref())
        .collect();
    let res = rust_verify_threshold_balance_proof_end_to_end(
        &proof,
        &exp,
        &roots_account_data,
        &cp_refs,
        &nullifier_accounts_exist,
        verified_at_slot,
    )?;
    let _ = res.roots.iter().all(|p| {
        matches!(
            p.source,
            RustRootVerificationSource::RootHistory | RustRootVerificationSource::Checkpoint
        )
    });
    let s = res.summary;
    Ok(FfiVerifiedBalanceProofSummary {
        proven_threshold: s.proven_threshold,
        sub_proof_count: s.sub_proof_count as u32,
        unique_nullifiers: s.unique_nullifiers.iter().map(|n| to_hex(n)).collect(),
        pool_id: s.pool_id,
        vk_id: s.vk_id,
        mint: Address::new_from_array(s.mint).to_string(),
        verifier_domain: proof.verifier_domain,
        expires_at_unix: s.expires_at_unix,
    })
}

#[uniffi::export]
pub fn encode_balance_proof_header_ffi(proof_json: String) -> Result<String, AudrenFfiError> {
    let proof = RustThresholdBalanceProof::from_json_str(&proof_json)?;
    Ok(rust_encode_balance_proof_header(&proof)?)
}

#[uniffi::export]
pub fn decode_balance_proof_header_ffi(header: String) -> Result<String, AudrenFfiError> {
    let proof = rust_decode_balance_proof_header(&header)?;
    Ok(proof.to_json_string()?)
}

// =============================================================================
// 10. Portable Bearer Notes with PQ-Symmetric Memos (`audren-bearer/v2`)
// =============================================================================

fn parse_bearer_network(s: &str) -> Result<RustBearerNetwork, AudrenFfiError> {
    match s.to_ascii_lowercase().as_str() {
        "mainnet" => Ok(RustBearerNetwork::Mainnet),
        "devnet" => Ok(RustBearerNetwork::Devnet),
        "custom" => Ok(RustBearerNetwork::Custom),
        _ => Err(AudrenFfiError::InvalidArgument {
            msg: "network must be 'mainnet', 'devnet', or 'custom'".to_string(),
        }),
    }
}

fn bearer_network_str(n: RustBearerNetwork) -> String {
    match n {
        RustBearerNetwork::Mainnet => "mainnet".into(),
        RustBearerNetwork::Devnet => "devnet".into(),
        RustBearerNetwork::Custom => "custom".into(),
    }
}

#[uniffi::export]
pub fn derive_bearer_seed_ffi(
    mut master_seed: Vec<u8>,
    bearer_index: u32,
) -> Result<Vec<u8>, AudrenFfiError> {
    let s = fixed_bytes::<32>(&master_seed, "master_seed");
    master_seed.zeroize();
    let mut s = s?;
    let out = rust_derive_bearer_seed(&s, bearer_index);
    s.zeroize();
    Ok(out?.to_vec())
}

#[uniffi::export]
pub fn derive_bearer_keys_ffi(mut secret: Vec<u8>) -> Result<FfiAudrenKeys, AudrenFfiError> {
    let s = fixed_bytes::<32>(&secret, "secret");
    secret.zeroize();
    let mut s = s?;
    let keys = rust_derive_bearer_keys(&s);
    s.zeroize();
    keys_to_ffi(keys?)
}

#[uniffi::export]
pub fn prepare_bearer_note_ffi(
    mut secret: Vec<u8>,
    rand_32: Option<Vec<u8>>,
    amount: u64,
    mint: String,
    payment_id: Option<String>,
) -> Result<FfiPreparedBearerNote, AudrenFfiError> {
    let s = fixed_bytes::<32>(&secret, "secret");
    secret.zeroize();
    let s = Zeroizing::new(s?);
    let mint_bytes = parse_addr(&mint, "mint")?.to_bytes();
    let pid = resolve_payment_id(payment_id)?;
    let mut r32 = Zeroizing::new([0u8; 32]);
    match rand_32 {
        Some(mut v) => {
            let parsed = fixed_bytes::<32>(&v, "rand_32");
            v.zeroize();
            *r32 = parsed?;
        }
        None => OsRng.fill_bytes(&mut *r32),
    }
    let p = rust_prepare_bearer_note(&s, *r32, amount, &mint_bytes, pid)?;
    Ok(FfiPreparedBearerNote {
        stealth_owner: p.stealth_owner.to_vec(),
        tweak: p.tweak.to_vec(),
        blinding: p.blinding.to_vec(),
        user_pre: p.user_pre.to_vec(),
        memo_entry: p.memo_106.to_vec(),
        amount: p.amount,
        mint: p.mint.to_vec(),
    })
}

#[uniffi::export]
pub fn prepare_dynamic_bearer_deposit_ffi(
    mut secret: Vec<u8>,
    rand_32: Option<Vec<u8>>,
) -> Result<FfiPreparedDynamicBearerDeposit, AudrenFfiError> {
    let s = fixed_bytes::<32>(&secret, "secret");
    secret.zeroize();
    let s = Zeroizing::new(s?);
    let mut r32 = Zeroizing::new([0u8; 32]);
    match rand_32 {
        Some(mut v) => {
            let parsed = fixed_bytes::<32>(&v, "rand_32");
            v.zeroize();
            *r32 = parsed?;
        }
        None => OsRng.fill_bytes(&mut *r32),
    }
    let p = rust_prepare_dynamic_bearer_deposit(&s, *r32)?;
    Ok(FfiPreparedDynamicBearerDeposit {
        stealth_owner: p.stealth_owner.to_vec(),
        tweak: p.tweak.to_vec(),
        blinding: p.blinding.to_vec(),
        user_pre: p.user_pre.to_vec(),
        dyn_memo_head: p.dyn_memo_head_34.to_vec(),
        dyn_mask_72: p.dyn_mask_72.to_vec(),
        memo_input_106: p.dynamic_memo_input_106.to_vec(),
    })
}

#[uniffi::export]
pub fn encode_bearer_note_ffi(
    mut params: FfiEncodeBearerNoteParams,
) -> Result<String, AudrenFfiError> {
    let s = fixed_bytes::<32>(&params.secret, "secret");
    params.secret.zeroize();
    let mut s = s?;
    let res = rust_encode_bearer_note(&RustEncodeBearerNoteParams {
        secret: s,
        pool_id: params.pool_id,
        bundle_index: params.bundle_index,
        memo_index: params.memo_index,
        network: parse_bearer_network(&params.network)?,
    });
    s.zeroize();
    Ok(res?)
}

#[uniffi::export]
pub fn build_bearer_claim_uri_ffi(
    encoded_note: String,
    origin: Option<String>,
) -> Result<String, AudrenFfiError> {
    Ok(rust_build_bearer_claim_uri(&encoded_note, origin.as_deref())?)
}

#[uniffi::export]
pub fn decode_bearer_note_ffi(input: String) -> Result<FfiDecodedBearerNote, AudrenFfiError> {
    let d = rust_decode_bearer_note(&input)?;
    let keys = rust_derive_bearer_keys(&d.secret)?;
    Ok(FfiDecodedBearerNote {
        version: d.version,
        network: bearer_network_str(d.network),
        pool_id: d.pool_id,
        bundle_index: d.bundle_index,
        memo_index: d.memo_index,
        secret: d.secret.to_vec(),
        short_address: keys.address().encode()?,
        full_address: keys.full_address().encode()?,
    })
}

#[uniffi::export]
pub fn is_valid_bearer_note_ffi(input: String) -> bool {
    rust_decode_bearer_note(&input).is_ok()
}

#[uniffi::export]
pub fn plan_bearer_inspect_pages_ffi(
    encoded_note: String,
    program_id: Option<String>,
    total_bundles: u64,
    total_memos: u64,
) -> Result<FfiBearerInspectPagePlan, AudrenFfiError> {
    let d = rust_decode_bearer_note(&encoded_note)?;
    let pid = match program_id {
        Some(s) => Some(parse_addr(&s, "program_id")?),
        None => None,
    };
    let p = rust_plan_bearer_inspect_pages(&d, pid.as_ref(), total_bundles, total_memos)?;
    Ok(FfiBearerInspectPagePlan {
        bundle_page_seq: p.bundle_page_seq,
        memo_page_seq: p.memo_page_seq,
        target_bundle_pda: p.target_bundle_pda.to_string(),
        target_memo_pda: p.target_memo_pda.to_string(),
        addresses: p.addresses,
        target_bundle_index: p.target_bundle_index as u32,
        target_memo_index: p.target_memo_index as u32,
    })
}

#[uniffi::export]
pub fn plan_bearer_inspect_siblings_ffi(
    encoded_note: String,
    program_id: Option<String>,
    sibling_index: u32,
    total_siblings: u64,
) -> Result<FfiBearerInspectSiblingPlan, AudrenFfiError> {
    let d = rust_decode_bearer_note(&encoded_note)?;
    let pid = match program_id {
        Some(s) => Some(parse_addr(&s, "program_id")?),
        None => None,
    };
    let (target_pda, addresses, target_idx) =
        rust_plan_bearer_inspect_siblings(&d, pid.as_ref(), sibling_index, total_siblings)?;
    Ok(FfiBearerInspectSiblingPlan {
        target_sibling_pda: target_pda.to_string(),
        addresses,
        target_index: target_idx as u32,
    })
}

#[uniffi::export]
pub fn plan_bearer_inspect_nullifiers_ffi(
    encoded_note: String,
    nullifier: Vec<u8>,
    program_id: Option<String>,
    decoy_nullifier_count: u64,
) -> Result<FfiBearerInspectNullifierPlan, AudrenFfiError> {
    let d = rust_decode_bearer_note(&encoded_note)?;
    let nf = fixed_bytes::<32>(&nullifier, "nullifier")?;
    let pid = match program_id {
        Some(s) => Some(parse_addr(&s, "program_id")?),
        None => None,
    };
    let decoy_count = usize::try_from(decoy_nullifier_count).map_err(|_| {
        AudrenFfiError::InvalidArgument {
            msg: "decoy_nullifier_count exceeds usize".to_string(),
        }
    })?;
    let p = rust_plan_bearer_inspect_nullifiers(&d, &nf, pid.as_ref(), decoy_count)?;
    Ok(FfiBearerInspectNullifierPlan {
        addresses: p.addresses,
        target_nullifier_index: p.target_nullifier_index as u32,
    })
}

#[uniffi::export]
pub fn verify_bearer_note_from_accounts_ffi(
    encoded_note: String,
    bundle_page_data: Vec<u8>,
    memo_page_data: Vec<u8>,
    sibling_page_data: Option<Vec<u8>>,
    nullifier_pda_exists: bool,
    program_id: Option<String>,
) -> Result<FfiInspectedBearerNote, AudrenFfiError> {
    let d = rust_decode_bearer_note(&encoded_note)?;
    let pid = match program_id {
        Some(s) => Some(parse_addr(&s, "program_id")?),
        None => None,
    };
    let res = rust_verify_bearer_note_from_accounts(
        &d,
        &bundle_page_data,
        &memo_page_data,
        sibling_page_data.as_deref(),
        nullifier_pda_exists,
        pid.as_ref(),
    )?;
    let status = match res.status {
        RustBearerNoteStatus::Unclaimed => "unclaimed",
        RustBearerNoteStatus::Spent => "spent",
    }
    .to_string();
    let owned_note_json =
        serde_json::to_string(&res.owned_note).map_err(|_| AudrenFfiError::InvalidArgument {
            msg: "failed to serialize bearer OwnedNote".to_string(),
        })?;
    Ok(FfiInspectedBearerNote {
        status,
        network: bearer_network_str(res.network),
        pool_id: res.owned_note.pool_id,
        bundle_index: res.owned_note.bundle_index,
        slot_in_bundle: res.owned_note.slot_in_bundle,
        bundle_kind: res.owned_note.bundle_kind,
        mint_b58: res.mint_b58,
        amount: res.owned_note.amount,
        payment_id_display: res.payment_id_display,
        is_dynamic: res.owned_note.is_dynamic,
        nullifier_pda: res.nullifier_pda.to_string(),
        tweak: res.owned_note.tweak.to_vec(),
        blinding: res.owned_note.blinding.to_vec(),
        owned_note_json,
    })
}

/// Protocol-neutral parameters for normalizing any arbitrary Solana CPI target (AMM, CLOB,
/// lending market, yield vault, staking, treasury, invoice) for `ExecViaEscrow` (`Tag 0x15`).
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPrepareExecActionParams {
    pub program_id: String,
    pub pool_id: u32,
    pub shard_id: u8,
    pub target_program: String,
    pub input_mint: String,
    pub output_mint: Option<String>,
    pub input_token_program: String,
    pub output_token_program: Option<String>,
    pub fee_on_output: bool,
    pub refund_leftover: bool,
    pub zero_output: bool,
    pub native_sol_in: bool,
    pub native_sol_out: bool,
    pub separate_hook_accounts: bool,
    pub action_accounts: Vec<FfiAccountMeta>,
    pub payer: Option<String>,
    pub relayer_fee_recipient: Option<String>,
    pub extra_writable: Vec<String>,
}

/// Normalized accounts and canonical PDAs/ATAs returned by `prepare_exec_via_escrow_action_ffi`.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPreparedExecAction {
    pub escrow_pda: String,
    pub vault_auth: String,
    pub vault_in_ata: String,
    pub vault_out_ata: String,
    pub escrow_in_ata: Option<String>,
    pub escrow_out_ata: Option<String>,
    pub router_accounts: Vec<FfiAccountMeta>,
}

/// Strip `is_signer` on `escrow_address` and promote `is_writable` across the transaction-wide
/// writability union so on-chain `hash_router_accounts_arena` matches `ctx_hash` bit-for-bit.
#[uniffi::export]
pub fn prepare_escrow_accounts_for_audren_ffi(
    action_accounts: Vec<FfiAccountMeta>,
    escrow_address: String,
    extra_writable: Vec<String>,
) -> Result<Vec<FfiAccountMeta>, AudrenFfiError> {
    let escrow = parse_addr(&escrow_address, "escrow_address")?;
    let mut rust_accs = Vec::with_capacity(action_accounts.len());
    for a in &action_accounts {
        rust_accs.push(AudrenAccountMeta {
            pubkey: parse_addr(&a.pubkey, "action_account")?.to_bytes(),
            is_signer: a.is_signer,
            is_writable: a.is_writable,
        });
    }
    let mut extras = Vec::with_capacity(extra_writable.len());
    for e in &extra_writable {
        extras.push(parse_addr(e, "extra_writable")?);
    }
    Ok(rust_prepare_escrow_accounts_for_audren(&rust_accs, &escrow, &extras)
        .into_iter()
        .map(|m| FfiAccountMeta {
            pubkey: Address::new_from_array(m.pubkey).to_string(),
            is_signer: m.is_signer,
            is_writable: m.is_writable,
        })
        .collect())
}

/// Validate and normalize ANY arbitrary external Solana program CPI for `ExecViaEscrow` (`Tag 0x15`).
#[uniffi::export]
pub fn prepare_exec_via_escrow_action_ffi(
    params: FfiPrepareExecActionParams,
) -> Result<FfiPreparedExecAction, AudrenFfiError> {
    let pid = parse_addr(&params.program_id, "program_id")?;
    let target = parse_addr(&params.target_program, "target_program")?;
    let in_mint = parse_addr(&params.input_mint, "input_mint")?;
    let out_mint = match params.output_mint.as_deref() {
        Some(s) => Some(parse_addr(s, "output_mint")?),
        None => None,
    };
    let in_tok = parse_addr(&params.input_token_program, "input_token_program")?;
    let out_tok = match params.output_token_program.as_deref() {
        Some(s) => Some(parse_addr(s, "output_token_program")?),
        None => None,
    };
    let payer = match params.payer.as_deref() {
        Some(s) => Some(parse_addr(s, "payer")?),
        None => None,
    };
    let fee_recip = match params.relayer_fee_recipient.as_deref() {
        Some(s) => Some(parse_addr(s, "relayer_fee_recipient")?),
        None => None,
    };
    let mut rust_accs = Vec::with_capacity(params.action_accounts.len());
    for a in &params.action_accounts {
        rust_accs.push(AudrenAccountMeta {
            pubkey: parse_addr(&a.pubkey, "action_account")?.to_bytes(),
            is_signer: a.is_signer,
            is_writable: a.is_writable,
        });
    }
    let mut extras = Vec::with_capacity(params.extra_writable.len());
    for e in &params.extra_writable {
        extras.push(parse_addr(e, "extra_writable")?);
    }
    let opts = ExecViaEscrowOptions {
        fee_on_output: params.fee_on_output,
        refund_leftover: params.refund_leftover,
        zero_output: params.zero_output,
        native_sol_in: params.native_sol_in,
        native_sol_out: params.native_sol_out,
        separate_hook_accounts: params.separate_hook_accounts,
    };
    let res = rust_prepare_exec_via_escrow_action(
        &pid,
        params.pool_id,
        params.shard_id,
        &target,
        &in_mint,
        out_mint.as_ref(),
        &in_tok,
        out_tok.as_ref(),
        opts,
        &rust_accs,
        payer.as_ref(),
        fee_recip.as_ref(),
        &extras,
    )?;
    Ok(FfiPreparedExecAction {
        escrow_pda: res.escrow_pda.to_string(),
        vault_auth: res.vault_auth.to_string(),
        vault_in_ata: res.vault_in_ata.to_string(),
        vault_out_ata: res.vault_out_ata.to_string(),
        escrow_in_ata: res.escrow_in_ata.map(|a| a.to_string()),
        escrow_out_ata: res.escrow_out_ata.map(|a| a.to_string()),
        router_accounts: res
            .router_accounts
            .into_iter()
            .map(|m| FfiAccountMeta {
                pubkey: Address::new_from_array(m.pubkey).to_string(),
                is_signer: m.is_signer,
                is_writable: m.is_writable,
            })
            .collect(),
    })
}

/// Sample an unbiased uniform `ExecViaEscrow` escrow shard ID in `0..num_shards` (`1..=16`).
#[uniffi::export]
pub fn pick_random_escrow_shard_ffi(num_shards: u8) -> Result<u8, AudrenFfiError> {
    Ok(rust_pick_random_escrow_shard(num_shards)?)
}
