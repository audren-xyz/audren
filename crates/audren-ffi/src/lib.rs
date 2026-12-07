//! Audren v1 Mobile & Native FFI Facade (UniFFI -> Swift for iOS/macOS & Kotlin for Android/JVM).
//!
//! Exposes all Audren v1 building blocks backed directly by `audren-core`, `audren-circuits`,
//! and `audren-client` with zero duplicated cryptography and zero transcript drift:
//! 1. Keys, BIP-350 Bech32m `aud1...` stealth addresses, Mode 2 `FullViewingKey`,
//!    and deterministic `DefiSessionKeypair`
//! 2. Canonical 15 `audren_*` PDAs, ATA derivation, and zero-copy account decoders (including
//!    `PoolGuardian`, `VaultGuard`, and `RootCheckpoint`)
//! 3. Zero-indexer `CompactWalletStore`, PQ symmetric self-memos (`HKDF(nk)`), and versioned
//!    `106 B` AEAD memo encryption/decryption
//! 4. Local BN254 Groth16 proving (`17,861` R1CS) and all 11 v1 instruction builders (`0x00..=0x0A`,
//!    including `TripSoundnessCanary` and `ArchiveRoot`)
//! 5. Mode 1 `SelectiveDisclosureProof` verification (1 Poseidon check, zero keys revealed)
//! 6. Mode 3 `ThresholdBalanceProof` (`audren-balance-proof/v1`) planning, 1-call store proving,
//!    offline/on-chain verification, stateless Gateway challenge derivation, and compact HTTP header codecs
//! 7. Relayer & Jupiter CPI exclusion constants

use std::{collections::BTreeSet, sync::OnceLock};

use audren_circuits::{
    note::{
        compute_note_commitment, derive_asset_id, derive_nullifier_key, derive_spend_pk,
        derive_stealth_owner,
    },
    poseidon::{fr_from_be_bytes_strict, fr_to_be_bytes, poseidon2, poseidon3, poseidon4},
};
use audren_client::{
    balance_proof::{
        balance_proof_rpc_accounts as rust_balance_proof_rpc_accounts,
        compute_balance_proof_ctx_hash as rust_compute_balance_proof_ctx_hash,
        decode_balance_proof_header as rust_decode_balance_proof_header,
        derive_gateway_holdings_challenge as rust_derive_gateway_holdings_challenge,
        encode_balance_proof_header as rust_encode_balance_proof_header,
        plan_threshold_balance_proof_excluding as rust_plan_threshold_balance_proof_excluding,
        portfolio_balance_proof_rpc_accounts as rust_portfolio_balance_proof_rpc_accounts,
        prove_threshold_balance_from_store_os_rng as rust_prove_threshold_balance_from_store_os_rng,
        verify_groth16_proof_192 as rust_verify_groth16_proof_192,
        verify_portfolio_holdings_on_chain_with_checkpoints as rust_verify_portfolio_holdings_on_chain_with_checkpoints,
        verify_threshold_balance_proof_crypto as rust_verify_threshold_balance_proof_crypto,
        verify_threshold_balance_proof_on_chain as rust_verify_threshold_balance_proof_on_chain,
        verify_threshold_balance_proof_on_chain_with_checkpoints as rust_verify_threshold_balance_proof_on_chain_with_checkpoints,
        BalanceProofVerifyExpectation as RustBalanceProofVerifyExpectation,
        PortfolioHoldingsClaim as RustPortfolioHoldingsClaim,
        PortfolioHoldingsExpectation as RustPortfolioHoldingsExpectation,
        ProveHoldingsParams as RustProveHoldingsParams,
        RootVerificationSource as RustRootVerificationSource,
        ThresholdBalanceProof as RustThresholdBalanceProof,
    },
    bearer::{
        build_bearer_claim_uri as rust_build_bearer_claim_uri,
        decode_bearer_note as rust_decode_bearer_note, derive_bearer_keys as rust_derive_bearer_keys,
        derive_bearer_seed as rust_derive_bearer_seed,
        encode_bearer_note as rust_encode_bearer_note,
        is_valid_bearer_note as rust_is_valid_bearer_note,
        plan_bearer_inspect_nullifiers as rust_plan_bearer_inspect_nullifiers,
        plan_bearer_inspect_pages as rust_plan_bearer_inspect_pages,
        prepare_bearer_note as rust_prepare_bearer_note,
        prepare_dynamic_bearer_deposit as rust_prepare_dynamic_bearer_deposit,
        scan_pages_for_bearer_secret as rust_scan_pages_for_bearer_secret,
        verify_bearer_note_from_accounts as rust_verify_bearer_note_from_accounts,
        BearerNetwork as RustBearerNetwork, BearerNoteStatus as RustBearerNoteStatus,
        EncodeBearerNoteParams as RustEncodeBearerNoteParams,
    },
    instructions::{
        compute_page_rollovers,
        compute_soundness_canary_public_input as rust_compute_soundness_canary_public_input,
        deterministic_note_rent_fee, plan_auto_open_pages as rust_plan_auto_open_pages,
        recommended_cu_limit_archive_root as rust_recommended_cu_limit_archive_root,
        recommended_cu_limit_deposit_with_bumps as rust_recommended_cu_limit_deposit_with_bumps,
        recommended_cu_limit_exec_via_escrow_with_bumps as rust_recommended_cu_limit_exec_via_escrow_with_bumps,
        recommended_cu_limit_open_page_with_bumps as rust_recommended_cu_limit_open_page_with_bumps,
        recommended_cu_limit_transact_with_bumps as rust_recommended_cu_limit_transact_with_bumps,
        recommended_cu_limit_trip_soundness_canary as rust_recommended_cu_limit_trip_soundness_canary,
        try_build_archive_root, try_build_deposit_with_options, try_build_exec_via_escrow_v2,
        try_build_init_lane, try_build_init_pool, try_build_init_root_history, try_build_open_page,
        try_build_set_paused, try_build_transact, try_build_trip_soundness_canary,
        try_build_update_pool, try_compute_exec_ctx_hash_v2, try_compute_transact_ctx_hash,
        AudrenAccountMeta, AudrenInstruction, ExecCtxWritableAccounts, ExecViaEscrowOptions,
        UpdatePoolAction,
    },
    keys::{
        build_audren_payment_uri as rust_build_audren_payment_uri,
        check_memo_view_tag as rust_check_view_tag, derive_decoy_key as rust_derive_decoy_key,
        derive_self_memo_key as rust_derive_self_memo_key,
        encode_payment_id as rust_encode_payment_id,
        encrypt_note_memo_with_payment_id as rust_encrypt_memo_with_pid,
        encrypt_self_note_memo_with_payment_id as rust_encrypt_self_memo_with_pid,
        is_valid_audren_address as rust_is_valid_audren_address,
        parse_audren_payment_uri as rust_parse_audren_payment_uri,
        prepare_dynamic_deposit_for_recipient as rust_prepare_dynamic_deposit_for_recipient,
        prepare_dynamic_note_memo as rust_prepare_dyn_memo,
        prepare_dynamic_self_note_memo as rust_prepare_dyn_self_memo,
        try_decrypt_and_verify_memo_entry as rust_decrypt_memo, AudrenAddress, AudrenKeys,
        AudrenPaymentUriParams as RustPaymentUriParams, FullViewingKey, SelectiveDisclosureProof,
    },
    pda::{
        derive_ata as rust_derive_ata, derive_escrow_pda as rust_derive_escrow_pda,
        derive_guardian_pda as rust_derive_guardian_pda, derive_lane_pda as rust_derive_lane_pda,
        derive_lane_rent_pda as rust_derive_lane_rent_pda, derive_memo_pda as rust_derive_memo_pda,
        derive_nf_page_pda as rust_derive_nf_page_pda,
        derive_nullifier_pda as rust_derive_nullifier_pda,
        derive_pool_pda as rust_derive_pool_pda,
        derive_root_checkpoint_pda as rust_derive_root_checkpoint_pda,
        derive_roots_pda as rust_derive_roots_pda, derive_subroot_pda as rust_derive_subroot_pda,
        derive_subtree_pda as rust_derive_subtree_pda, derive_unwrap_pda as rust_derive_unwrap_pda,
        derive_vault_auth_pda as rust_derive_vault_auth_pda,
        derive_vault_guard_pda as rust_derive_vault_guard_pda,
    },
    prover::{
        prove_joinsplit_from_store_os_rng as rust_prove_joinsplit_from_store_os_rng,
        prove_joinsplit_from_store_with_seed as rust_prove_joinsplit_from_store_with_seed,
        AudrenProver, StoreJoinSplitOutputSpec as RustStoreJoinSplitOutputSpec,
    },
    router::{
        compute_exec_router_input_amount as rust_compute_exec_router_input_amount,
        derive_extra_account_meta_list_pda as rust_derive_extra_account_meta_list_pda,
        inspect_token2022_unsafe_self_pay as rust_inspect_token2022_unsafe_self_pay,
        parse_token2022_transfer_hook as rust_parse_token2022_transfer_hook,
        DEFAULT_DEVNET_GATEWAY_URL, DEFAULT_GATEWAY_URL, JUPITER_CPI_EXCLUDED_DEXES,
    },
    scanner::{
        decode_global_root_history_boxed, decode_lane_header, decode_pool_state,
        select_large_pool_hrw_sealed_decoys as rust_select_large_pool_hrw_sealed_decoys,
        try_select_hrw_sealed_decoys as rust_try_select_hrw_sealed_decoys,
        validate_global_root_history, MAX_HRW_SEALED_SUBTREES,
    },
    store::{
        plan_consolidation_pairs_excluding as rust_plan_consolidation_pairs_excluding,
        plan_multi_note_spend_with_fee_excluding as rust_plan_multi_note_spend_with_fee_excluding,
        select_input_notes_excluding as rust_select_input_notes_excluding, CompactWalletStore,
        NoteSelectionStrategy as RustNoteSelectionStrategy, SpendPlan as RustSpendPlan,
    },
    ClientError,
};
use audren_core::{
    instruction::{
        OPEN_PAGE_KIND_MEMO, OPEN_PAGE_KIND_NULLIFIER, OPEN_PAGE_KIND_SUBROOT,
        OPEN_PAGE_KIND_SUBTREE,
    },
    layout::{
        PoolGuardian, RootCheckpoint, VaultGuard, DYN_MEMO_HEAD_LEN, MEMO_CT_LEN,
        MEMO_ENTRY_WIRE_LEN, MEMO_PAYMENT_ID_LEN,
    },
    AUDREN_PROGRAM_ID, NUM_ESCROW_SHARDS, NUM_LANES, PROTOCOL_VERSION,
};
use solana_address::Address;
use zeroize::{Zeroize, Zeroizing};

uniffi::setup_scaffolding!();

static CANONICAL_PROVER: OnceLock<AudrenProver> = OnceLock::new();

fn canonical_prover() -> &'static AudrenProver {
    CANONICAL_PROVER.get_or_init(AudrenProver::from_canonical_pk)
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum AudrenFfiError {
    #[error("invalid input: {reason}")]
    InvalidInput { reason: String },
    #[error("cryptographic error: {reason}")]
    Crypto { reason: String },
}

impl From<ClientError> for AudrenFfiError {
    fn from(err: ClientError) -> Self {
        match err {
            ClientError::InvalidEncoding(m) | ClientError::InvalidProofInput(m) => {
                Self::InvalidInput {
                    reason: m.to_string(),
                }
            }
            ClientError::InvalidFieldElement => Self::Crypto {
                reason: "non-canonical BN254 Fr scalar".to_string(),
            },
            ClientError::Crypto(m) | ClientError::WitnessNotFound(m) => Self::Crypto {
                reason: m.to_string(),
            },
        }
    }
}

fn to_arr<const N: usize>(bytes: &[u8], label: &str) -> Result<[u8; N], AudrenFfiError> {
    if bytes.len() != N {
        return Err(AudrenFfiError::InvalidInput {
            reason: format!("{label} must be {N} bytes, got {}", bytes.len()),
        });
    }
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn parse_addr(s: &str, label: &str) -> Result<Address, AudrenFfiError> {
    s.parse::<Address>().map_err(|_| AudrenFfiError::InvalidInput {
        reason: format!("invalid base58 pubkey for {label}"),
    })
}

fn validate_lane_id(lane_id: u8) -> Result<(), AudrenFfiError> {
    if (lane_id as usize) >= NUM_LANES {
        return Err(AudrenFfiError::InvalidInput {
            reason: format!("lane_id must be 0..{}, got {lane_id}", NUM_LANES - 1),
        });
    }
    Ok(())
}

fn validate_shard_id(shard_id: u8) -> Result<(), AudrenFfiError> {
    if (shard_id as usize) >= NUM_ESCROW_SHARDS {
        return Err(AudrenFfiError::InvalidInput {
            reason: format!(
                "shard_id must be 0..{}, got {shard_id}",
                NUM_ESCROW_SHARDS - 1
            ),
        });
    }
    Ok(())
}

#[derive(Clone, uniffi::Record)]
pub struct FfiAudrenKeys {
    pub spend_sk: Vec<u8>,
    pub spend_pk: Vec<u8>,
    pub nk: Vec<u8>,
    pub view_sk: Vec<u8>,
    pub view_pk: Vec<u8>,
    pub address: String,
}

impl std::fmt::Debug for FfiAudrenKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiAudrenKeys")
            .field("spend_sk", &"<redacted>")
            .field("spend_pk", &self.spend_pk)
            .field("nk", &"<redacted>")
            .field("view_sk", &"<redacted>")
            .field("view_pk", &self.view_pk)
            .field("address", &self.address)
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiFullViewingKey {
    pub spend_pk: Vec<u8>,
    pub nk: Vec<u8>,
    pub view_sk: Vec<u8>,
    pub view_pk: Vec<u8>,
}

impl std::fmt::Debug for FfiFullViewingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiFullViewingKey")
            .field("spend_pk", &self.spend_pk)
            .field("nk", &"<redacted>")
            .field("view_sk", &"<redacted>")
            .field("view_pk", &self.view_pk)
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiDefiSessionKeypair {
    pub session_index: u32,
    pub secret_seed: Vec<u8>,
    pub pubkey_b58: String,
}

impl std::fmt::Debug for FfiDefiSessionKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiDefiSessionKeypair")
            .field("session_index", &self.session_index)
            .field("secret_seed", &"<redacted>")
            .field("pubkey_b58", &self.pubkey_b58)
            .finish()
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPdaResult {
    pub address: String,
    pub bump: u8,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPoolState {
    pub version: u8,
    pub bump: u8,
    pub paused: u8,
    pub active_lanes: u8,
    pub pool_id: u32,
    pub root_epoch_interval: u64,
    pub authority_b58: String,
    pub vault_auth_bump: u8,
    pub note_rent_fee: u64,
    pub nf_rent_fee: u64,
    pub pending_authority_b58: String,
    pub authority_epoch: u32,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPoolGuardian {
    pub version: u8,
    pub bump: u8,
    pub pool_id: u32,
    pub guardian_b58: String,
    pub authority_epoch: u32,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiVaultGuard {
    pub version: u8,
    pub bump: u8,
    pub enabled: bool,
    pub pool_id: u32,
    pub mint_b58: String,
    pub max_outflow: u64,
    pub window_slots: u64,
    pub used_outflow: u64,
    pub last_slot: u64,
    pub max_single_tx: u64,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiVaultGuardEval {
    pub allowed: bool,
    pub new_used_outflow: u64,
    pub new_last_slot: u64,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiLaneHeader {
    pub version: u8,
    pub lane_id: u8,
    pub bump: u8,
    pub rent_bump: u8,
    pub pool_id: u32,
    pub next_leaf: u64,
    pub nf_count: u64,
    pub current_root: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiGlobalRootHistory {
    pub version: u8,
    pub bump: u8,
    pub pool_id: u32,
    pub slot_cursor: u16,
    pub epoch_cursor: u16,
    pub slot_count: u16,
    pub epoch_count: u16,
    pub same_slot_bumped: bool,
    pub latest_slot: u64,
    pub stable_epoch_id: u64,
    pub stable_slot: u64,
    pub epoch_interval: u64,
    pub latest_super_root: Vec<u8>,
    pub latest_lane_roots: Vec<Vec<u8>>,
    pub latest_lane_counts: Vec<u64>,
    pub stable_super_root: Vec<u8>,
    pub stable_lane_roots: Vec<Vec<u8>>,
    pub stable_lane_counts: Vec<u64>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiNoteCoord {
    pub lane_id: u8,
    pub leaf_index: u64,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiRootSnapshotChoice {
    pub ring_kind: u8,
    pub ring_idx: u8,
    pub slot: u64,
    pub super_root: Vec<u8>,
    pub lane_roots: Vec<Vec<u8>>,
    pub lane_counts: Vec<u64>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiOpenPageSpec {
    pub page_kind: u8,
    pub page_seq: u64,
    pub pda_b58: String,
    #[uniffi(default = true)]
    pub mandatory: bool,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPageRolloverPlan {
    pub out_sub_seq: u64,
    pub out_root_seq: u64,
    pub out_memo_seq: u64,
    pub nf_page_seq: u64,
    pub next_sub_seq: Option<u64>,
    pub next_root_seq: Option<u64>,
    pub next_memo_seq: Option<u64>,
    pub next_nf_seq: Option<u64>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiEncryptedMemo {
    pub tweak: Vec<u8>,
    pub blinding: Vec<u8>,
    pub stealth_owner: Vec<u8>,
    pub commitment: Vec<u8>,
    pub memo_106: Vec<u8>,
}

impl std::fmt::Debug for FfiEncryptedMemo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiEncryptedMemo")
            .field("tweak", &"<redacted>")
            .field("blinding", &"<redacted>")
            .field("stealth_owner", &self.stealth_owner)
            .field("commitment", &self.commitment)
            .field("memo_106_len", &self.memo_106.len())
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiDynamicMemoPrep {
    pub tweak: Vec<u8>,
    pub blinding: Vec<u8>,
    pub dyn_head_34: Vec<u8>,
    pub dyn_mask_72: Vec<u8>,
}

impl std::fmt::Debug for FfiDynamicMemoPrep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiDynamicMemoPrep")
            .field("tweak", &"<redacted>")
            .field("blinding", &"<redacted>")
            .field("dyn_head_34_len", &self.dyn_head_34.len())
            .field("dyn_mask_72", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiDecryptedMemo {
    pub tweak: Vec<u8>,
    pub blinding: Vec<u8>,
    pub amount: u64,
    pub mint: Vec<u8>,
    pub memo_version: u8,
    pub memo_flags: u8,
    pub payment_id: Vec<u8>,
    pub is_dynamic: bool,
}

impl std::fmt::Debug for FfiDecryptedMemo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiDecryptedMemo")
            .field("tweak", &"<redacted>")
            .field("blinding", &"<redacted>")
            .field("amount", &self.amount)
            .field("mint", &self.mint)
            .field("memo_version", &self.memo_version)
            .field("memo_flags", &self.memo_flags)
            .field("is_dynamic", &self.is_dynamic)
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiSelectiveDisclosureProof {
    pub pool_id: u32,
    pub lane_id: u8,
    pub leaf_index: u64,
    pub stealth_owner: Vec<u8>,
    pub mint: Vec<u8>,
    pub amount: u64,
    pub blinding: Vec<u8>,
    pub commitment: Vec<u8>,
}

impl std::fmt::Debug for FfiSelectiveDisclosureProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiSelectiveDisclosureProof")
            .field("pool_id", &self.pool_id)
            .field("lane_id", &self.lane_id)
            .field("leaf_index", &self.leaf_index)
            .field("amount", &self.amount)
            .field("blinding", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiAccountMeta {
    pub pubkey_b58: String,
    pub is_signer: bool,
    pub is_writable: bool,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiInstruction {
    pub program_id_b58: String,
    pub accounts: Vec<FfiAccountMeta>,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiGroth16ProofBundle {
    pub proof_192: Vec<u8>,
    pub nf0: Vec<u8>,
    pub nf1: Vec<u8>,
    pub cm0: Vec<u8>,
    pub cm1: Vec<u8>,
    pub cm2: Vec<u8>,
    pub public_input_hash: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Enum)]
pub enum FfiUpdatePoolAction {
    UpdateParams {
        note_rent_fee: u64,
        nf_rent_fee: u64,
    },
    ProposeAuthority {
        pending_authority: String,
    },
    AcceptAuthority,
    RenounceAuthority,
    SetGuardian {
        guardian: String,
    },
    SetVaultGuard {
        mint: String,
        max_outflow: u64,
        window_slots: u64,
        max_single_tx: u64,
        enabled: bool,
        reset_used: bool,
    },
}

fn from_audren_ix(ix: AudrenInstruction) -> FfiInstruction {
    FfiInstruction {
        program_id_b58: Address::new_from_array(ix.program_id).to_string(),
        accounts: ix
            .accounts
            .into_iter()
            .map(|m| FfiAccountMeta {
                pubkey_b58: Address::new_from_array(m.pubkey).to_string(),
                is_signer: m.is_signer,
                is_writable: m.is_writable,
            })
            .collect(),
        data: ix.data,
    }
}

fn to_audren_metas(metas: &[FfiAccountMeta]) -> Result<Vec<AudrenAccountMeta>, AudrenFfiError> {
    metas
        .iter()
        .map(|m| {
            let a = parse_addr(&m.pubkey_b58, "account_meta")?;
            Ok(AudrenAccountMeta {
                pubkey: a.to_bytes(),
                is_signer: m.is_signer,
                is_writable: m.is_writable,
            })
        })
        .collect()
}

fn keys_to_ffi(k: &AudrenKeys) -> Result<FfiAudrenKeys, AudrenFfiError> {
    Ok(FfiAudrenKeys {
        spend_sk: fr_to_be_bytes(&k.spend_sk).to_vec(),
        spend_pk: fr_to_be_bytes(&k.spend_pk).to_vec(),
        nk: fr_to_be_bytes(&k.nk).to_vec(),
        view_sk: k.view_sk.to_vec(),
        view_pk: k.view_pk.to_vec(),
        address: k.address().encode()?,
    })
}

struct FvkGuard(FullViewingKey);

impl Drop for FvkGuard {
    fn drop(&mut self) {
        self.0.nk.zeroize();
        self.0.view_sk.zeroize();
    }
}

struct FfiFvkInputGuard(FfiFullViewingKey);

impl Drop for FfiFvkInputGuard {
    fn drop(&mut self) {
        self.0.nk.zeroize();
        self.0.view_sk.zeroize();
    }
}

fn fvk_from_ffi(fvk: &FfiFullViewingKey) -> Result<FvkGuard, AudrenFfiError> {
    let spend_pk = to_arr::<32>(&fvk.spend_pk, "fvk.spend_pk")?;
    let nk = Zeroizing::new(to_arr::<32>(&fvk.nk, "fvk.nk")?);
    let view_sk = Zeroizing::new(to_arr::<32>(&fvk.view_sk, "fvk.view_sk")?);
    let view_pk = to_arr::<32>(&fvk.view_pk, "fvk.view_pk")?;
    let guard = FvkGuard(FullViewingKey {
        spend_pk,
        nk: *nk,
        view_sk: *view_sk,
        view_pk,
    });
    // Fail CLOSED on non-canonical spend_pk or zero/non-canonical nk so mobile callers
    // receive an explicit error rather than silent `Ok(false)` / `Ok(None)` scan misses.
    guard.0.spend_pk_fr()?;
    guard.0.nk_fr()?;
    Ok(guard)
}

#[uniffi::export]
pub fn protocol_version() -> u8 {
    PROTOCOL_VERSION
}

#[uniffi::export]
pub fn canonical_program_id() -> String {
    Address::new_from_array(AUDREN_PROGRAM_ID).to_string()
}

#[uniffi::export]
pub fn default_relay_url() -> String {
    DEFAULT_GATEWAY_URL.to_string()
}

#[uniffi::export]
pub fn default_devnet_relay_url() -> String {
    DEFAULT_DEVNET_GATEWAY_URL.to_string()
}

#[uniffi::export]
pub fn jupiter_cpi_excluded_dexes() -> Vec<String> {
    JUPITER_CPI_EXCLUDED_DEXES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

#[uniffi::export]
pub fn derive_keys_from_seed(seed: Vec<u8>) -> Result<FfiAudrenKeys, AudrenFfiError> {
    let seed = Zeroizing::new(seed);
    let s = Zeroizing::new(to_arr::<32>(&seed, "seed")?);
    keys_to_ffi(&AudrenKeys::from_seed(&s))
}

#[uniffi::export]
pub fn derive_subaccount_keys(
    seed: Vec<u8>,
    account_index: u32,
) -> Result<FfiAudrenKeys, AudrenFfiError> {
    let seed = Zeroizing::new(seed);
    let s = Zeroizing::new(to_arr::<32>(&seed, "seed")?);
    keys_to_ffi(&AudrenKeys::from_seed_subaccount(&s, account_index))
}

#[uniffi::export]
pub fn export_full_viewing_key(seed: Vec<u8>) -> Result<FfiFullViewingKey, AudrenFfiError> {
    let seed = Zeroizing::new(seed);
    let s = Zeroizing::new(to_arr::<32>(&seed, "seed")?);
    let fvk = FvkGuard(AudrenKeys::from_seed(&s).full_viewing_key());
    Ok(FfiFullViewingKey {
        spend_pk: fvk.0.spend_pk.to_vec(),
        nk: fvk.0.nk.to_vec(),
        view_sk: fvk.0.view_sk.to_vec(),
        view_pk: fvk.0.view_pk.to_vec(),
    })
}

#[uniffi::export]
pub fn export_subaccount_full_viewing_key(
    seed: Vec<u8>,
    account_index: u32,
) -> Result<FfiFullViewingKey, AudrenFfiError> {
    let seed = Zeroizing::new(seed);
    let s = Zeroizing::new(to_arr::<32>(&seed, "seed")?);
    let fvk = FvkGuard(AudrenKeys::from_seed_subaccount(&s, account_index).full_viewing_key());
    Ok(FfiFullViewingKey {
        spend_pk: fvk.0.spend_pk.to_vec(),
        nk: fvk.0.nk.to_vec(),
        view_sk: fvk.0.view_sk.to_vec(),
        view_pk: fvk.0.view_pk.to_vec(),
    })
}

#[uniffi::export]
pub fn derive_defi_session_keypair(
    seed: Vec<u8>,
    session_index: u32,
) -> Result<FfiDefiSessionKeypair, AudrenFfiError> {
    let seed = Zeroizing::new(seed);
    let s = Zeroizing::new(to_arr::<32>(&seed, "seed")?);
    let kp = AudrenKeys::derive_defi_session_keypair(&s, session_index);
    Ok(FfiDefiSessionKeypair {
        session_index: kp.session_index,
        secret_seed: kp.secret_seed.to_vec(),
        pubkey_b58: Address::new_from_array(kp.pubkey).to_string(),
    })
}

#[uniffi::export]
pub fn encode_audren_address(
    spend_pk: Vec<u8>,
    view_pk: Vec<u8>,
) -> Result<String, AudrenFfiError> {
    let spk = to_arr::<32>(&spend_pk, "spend_pk")?;
    let vpk = to_arr::<32>(&view_pk, "view_pk")?;
    if fr_from_be_bytes_strict(&spk).is_none() {
        return Err(ClientError::InvalidFieldElement.into());
    }
    Ok(AudrenAddress {
        spend_pk: spk,
        view_pk: vpk,
    }
    .encode()?)
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPaymentUriParams {
    pub address: String,
    pub mint: Option<String>,
    pub amount: Option<u64>,
    pub payment_id: Option<String>,
    pub payment_id_bytes: Option<Vec<u8>>,
    pub label: Option<String>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiParsedPaymentUri {
    pub address: String,
    pub mint: Option<String>,
    pub amount: Option<u64>,
    pub payment_id_bytes: Option<Vec<u8>>,
    pub payment_id_display: Option<String>,
    pub label: Option<String>,
}

#[uniffi::export]
pub fn decode_audren_address(encoded: String) -> Result<Vec<Vec<u8>>, AudrenFfiError> {
    let addr = AudrenAddress::decode(&encoded)?;
    Ok(vec![addr.spend_pk.to_vec(), addr.view_pk.to_vec()])
}

#[uniffi::export]
pub fn is_valid_audren_address(encoded: String) -> bool {
    rust_is_valid_audren_address(&encoded)
}

#[uniffi::export]
pub fn build_audren_payment_uri(params: FfiPaymentUriParams) -> Result<String, AudrenFfiError> {
    if params.payment_id.is_some() && params.payment_id_bytes.is_some() {
        return Err(AudrenFfiError::InvalidInput {
            reason: "specify either payment_id or payment_id_bytes, not both".to_string(),
        });
    }
    let mint = match params.mint.as_deref() {
        Some(m) => Some(parse_addr(m, "mint")?.to_bytes()),
        None => None,
    };
    let payment_id = if let Some(ref raw) = params.payment_id_bytes {
        if raw.len() > MEMO_PAYMENT_ID_LEN {
            return Err(AudrenFfiError::InvalidInput {
                reason: format!(
                    "payment_id_bytes length ({}) exceeds maximum {MEMO_PAYMENT_ID_LEN} bytes",
                    raw.len()
                ),
            });
        }
        let mut arr = [0u8; MEMO_PAYMENT_ID_LEN];
        arr[..raw.len()].copy_from_slice(raw);
        Some(arr)
    } else if let Some(ref s) = params.payment_id {
        Some(rust_encode_payment_id(s)?)
    } else {
        None
    };
    Ok(rust_build_audren_payment_uri(&RustPaymentUriParams {
        address: params.address,
        mint,
        amount: params.amount,
        payment_id,
        label: params.label,
    })?)
}

#[uniffi::export]
pub fn parse_audren_payment_uri(uri: String) -> Result<FfiParsedPaymentUri, AudrenFfiError> {
    let parsed = rust_parse_audren_payment_uri(&uri)?;
    Ok(FfiParsedPaymentUri {
        address: parsed.address,
        mint: parsed.mint_b58,
        amount: parsed.amount,
        payment_id_bytes: parsed.payment_id.map(|b| b.to_vec()),
        payment_id_display: parsed.payment_id_display,
        label: parsed.label,
    })
}

#[uniffi::export]
pub fn poseidon_hash(inputs: Vec<Vec<u8>>) -> Result<Vec<u8>, AudrenFfiError> {
    if !(2..=4).contains(&inputs.len()) {
        return Err(AudrenFfiError::InvalidInput {
            reason: format!("poseidon_hash supports 2..=4 field elements, got {}", inputs.len()),
        });
    }
    let mut frs = Vec::with_capacity(inputs.len());
    for (i, item) in inputs.iter().enumerate() {
        let arr = to_arr::<32>(item, &format!("inputs[{i}]"))?;
        let fr = fr_from_be_bytes_strict(&arr).ok_or(ClientError::InvalidFieldElement)?;
        frs.push(fr);
    }
    let out = match frs.len() {
        2 => poseidon2(frs[0], frs[1]),
        3 => poseidon3(frs[0], frs[1], frs[2]),
        4 => poseidon4(frs[0], frs[1], frs[2], frs[3]),
        _ => unreachable!(),
    };
    Ok(fr_to_be_bytes(&out).to_vec())
}

#[uniffi::export]
pub fn derive_asset_id_bytes(mint_bytes: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    let m = to_arr::<32>(&mint_bytes, "mint_bytes")?;
    Ok(fr_to_be_bytes(&derive_asset_id(&m)).to_vec())
}

#[uniffi::export]
pub fn derive_pool_pda(program_id: String, pool_id: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    let (a, b) = rust_derive_pool_pda(&parse_addr(&program_id, "program_id")?, pool_id);
    Ok(FfiPdaResult {
        address: a.to_string(),
        bump: b,
    })
}

#[uniffi::export]
pub fn derive_vault_auth_pda(
    program_id: String,
    pool_id: u32,
) -> Result<FfiPdaResult, AudrenFfiError> {
    let (a, b) = rust_derive_vault_auth_pda(&parse_addr(&program_id, "program_id")?, pool_id);
    Ok(FfiPdaResult {
        address: a.to_string(),
        bump: b,
    })
}

#[uniffi::export]
pub fn derive_lane_pda(
    program_id: String,
    pool_id: u32,
    lane_id: u8,
) -> Result<FfiPdaResult, AudrenFfiError> {
    validate_lane_id(lane_id)?;
    let (a, b) = rust_derive_lane_pda(&parse_addr(&program_id, "program_id")?, pool_id, lane_id);
    Ok(FfiPdaResult {
        address: a.to_string(),
        bump: b,
    })
}

#[uniffi::export]
pub fn derive_lane_rent_pda(
    program_id: String,
    pool_id: u32,
    lane_id: u8,
) -> Result<FfiPdaResult, AudrenFfiError> {
    validate_lane_id(lane_id)?;
    let (a, b) =
        rust_derive_lane_rent_pda(&parse_addr(&program_id, "program_id")?, pool_id, lane_id);
    Ok(FfiPdaResult {
        address: a.to_string(),
        bump: b,
    })
}

#[uniffi::export]
pub fn derive_subtree_pda(
    program_id: String,
    pool_id: u32,
    lane_id: u8,
    page_seq: u64,
) -> Result<FfiPdaResult, AudrenFfiError> {
    validate_lane_id(lane_id)?;
    let (a, b) = rust_derive_subtree_pda(
        &parse_addr(&program_id, "program_id")?,
        pool_id,
        lane_id,
        page_seq,
    );
    Ok(FfiPdaResult {
        address: a.to_string(),
        bump: b,
    })
}

#[uniffi::export]
pub fn derive_subroot_pda(
    program_id: String,
    pool_id: u32,
    lane_id: u8,
    root_page_seq: u64,
) -> Result<FfiPdaResult, AudrenFfiError> {
    validate_lane_id(lane_id)?;
    let (a, b) = rust_derive_subroot_pda(
        &parse_addr(&program_id, "program_id")?,
        pool_id,
        lane_id,
        root_page_seq,
    );
    Ok(FfiPdaResult {
        address: a.to_string(),
        bump: b,
    })
}

#[uniffi::export]
pub fn derive_memo_pda(
    program_id: String,
    pool_id: u32,
    lane_id: u8,
    page_seq: u64,
) -> Result<FfiPdaResult, AudrenFfiError> {
    validate_lane_id(lane_id)?;
    let (a, b) = rust_derive_memo_pda(
        &parse_addr(&program_id, "program_id")?,
        pool_id,
        lane_id,
        page_seq,
    );
    Ok(FfiPdaResult {
        address: a.to_string(),
        bump: b,
    })
}

#[uniffi::export]
pub fn derive_nf_page_pda(
    program_id: String,
    pool_id: u32,
    lane_id: u8,
    page_seq: u64,
) -> Result<FfiPdaResult, AudrenFfiError> {
    validate_lane_id(lane_id)?;
    let (a, b) = rust_derive_nf_page_pda(
        &parse_addr(&program_id, "program_id")?,
        pool_id,
        lane_id,
        page_seq,
    );
    Ok(FfiPdaResult {
        address: a.to_string(),
        bump: b,
    })
}

#[uniffi::export]
pub fn derive_roots_pda(program_id: String, pool_id: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    let (a, b) = rust_derive_roots_pda(&parse_addr(&program_id, "program_id")?, pool_id);
    Ok(FfiPdaResult {
        address: a.to_string(),
        bump: b,
    })
}

#[uniffi::export]
pub fn derive_root_checkpoint_pda(
    program_id: String,
    pool_id: u32,
    super_root: Vec<u8>,
) -> Result<FfiPdaResult, AudrenFfiError> {
    let sr = to_arr::<32>(&super_root, "super_root")?;
    let (a, b) = rust_derive_root_checkpoint_pda(&parse_addr(&program_id, "program_id")?, pool_id, &sr);
    Ok(FfiPdaResult {
        address: a.to_string(),
        bump: b,
    })
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiRootCheckpoint {
    pub version: u8,
    pub bump: u8,
    pub ring_kind: u8,
    pub pool_id: u32,
    pub super_root: Vec<u8>,
    pub root_slot: u64,
    pub archived_slot: u64,
}

#[uniffi::export]
pub fn decode_root_checkpoint(data: Vec<u8>) -> Result<FfiRootCheckpoint, AudrenFfiError> {
    let cp = RootCheckpoint::decode(&data).ok_or_else(|| AudrenFfiError::InvalidInput {
        reason: "invalid RootCheckpoint (AUD1CP01) account data".into(),
    })?;
    Ok(FfiRootCheckpoint {
        version: cp.version,
        bump: cp.bump,
        ring_kind: cp.ring_kind,
        pool_id: cp.pool_id,
        super_root: cp.super_root.to_vec(),
        root_slot: cp.root_slot,
        archived_slot: cp.archived_slot,
    })
}

#[derive(Clone, uniffi::Record)]
pub struct FfiDynamicDepositPrep {
    pub stealth_owner: Vec<u8>,
    pub blinding: Vec<u8>,
    pub dyn_memo_head_34: Vec<u8>,
    pub dyn_mask_72: Vec<u8>,
    pub dynamic_memo_input_106: Vec<u8>,
}

impl std::fmt::Debug for FfiDynamicDepositPrep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiDynamicDepositPrep")
            .field("stealth_owner", &format!("<{}B>", self.stealth_owner.len()))
            .field("blinding", &"<REDACTED>")
            .field("dyn_memo_head_34", &format!("<{}B>", self.dyn_memo_head_34.len()))
            .field("dyn_mask_72", &"<REDACTED>")
            .field("dynamic_memo_input_106", &"<REDACTED>")
            .finish()
    }
}

#[uniffi::export]
pub fn prepare_dynamic_deposit_for_recipient_ffi(
    recipient_address: String,
    eph_secret_32: Vec<u8>,
) -> Result<FfiDynamicDepositPrep, AudrenFfiError> {
    let eph_vec = Zeroizing::new(eph_secret_32);
    let eph = Zeroizing::new(to_arr::<32>(&eph_vec, "eph_secret_32")?);
    let prep = rust_prepare_dynamic_deposit_for_recipient(&recipient_address, *eph)?;
    Ok(FfiDynamicDepositPrep {
        stealth_owner: fr_to_be_bytes(&prep.stealth_owner).to_vec(),
        blinding: fr_to_be_bytes(&prep.blinding).to_vec(),
        dyn_memo_head_34: prep.dyn_memo_head_34.to_vec(),
        dyn_mask_72: prep.dyn_mask_72.to_vec(),
        dynamic_memo_input_106: prep.dynamic_memo_input_106.to_vec(),
    })
}

#[uniffi::export]
pub fn derive_nullifier_pda(
    program_id: String,
    pool_id: u32,
    nullifier: Vec<u8>,
) -> Result<FfiPdaResult, AudrenFfiError> {
    let nf = to_arr::<32>(&nullifier, "nullifier")?;
    let (a, b) = rust_derive_nullifier_pda(&parse_addr(&program_id, "program_id")?, pool_id, &nf);
    Ok(FfiPdaResult {
        address: a.to_string(),
        bump: b,
    })
}

#[uniffi::export]
pub fn derive_escrow_pda(
    program_id: String,
    pool_id: u32,
    shard_id: u8,
) -> Result<FfiPdaResult, AudrenFfiError> {
    validate_shard_id(shard_id)?;
    let (a, b) =
        rust_derive_escrow_pda(&parse_addr(&program_id, "program_id")?, pool_id, shard_id);
    Ok(FfiPdaResult {
        address: a.to_string(),
        bump: b,
    })
}

#[uniffi::export]
pub fn derive_unwrap_pda(
    program_id: String,
    pool_id: u32,
    nf0: Vec<u8>,
) -> Result<FfiPdaResult, AudrenFfiError> {
    let n = to_arr::<32>(&nf0, "nf0")?;
    let (a, b) = rust_derive_unwrap_pda(&parse_addr(&program_id, "program_id")?, pool_id, &n);
    Ok(FfiPdaResult {
        address: a.to_string(),
        bump: b,
    })
}

#[uniffi::export]
pub fn derive_guardian_pda(
    program_id: String,
    pool_id: u32,
) -> Result<FfiPdaResult, AudrenFfiError> {
    let (a, b) = rust_derive_guardian_pda(&parse_addr(&program_id, "program_id")?, pool_id);
    Ok(FfiPdaResult {
        address: a.to_string(),
        bump: b,
    })
}

#[uniffi::export]
pub fn derive_vault_guard_pda(
    program_id: String,
    pool_id: u32,
    mint: String,
) -> Result<FfiPdaResult, AudrenFfiError> {
    let (a, b) = rust_derive_vault_guard_pda(
        &parse_addr(&program_id, "program_id")?,
        pool_id,
        &parse_addr(&mint, "mint")?,
    );
    Ok(FfiPdaResult {
        address: a.to_string(),
        bump: b,
    })
}

#[uniffi::export]
pub fn derive_ata(
    owner: String,
    token_program: String,
    mint: String,
) -> Result<String, AudrenFfiError> {
    Ok(rust_derive_ata(
        &parse_addr(&owner, "owner")?,
        &parse_addr(&token_program, "token_program")?,
        &parse_addr(&mint, "mint")?,
    )
    .to_string())
}

#[uniffi::export]
pub fn decode_pool_state_account(data: Vec<u8>) -> Result<FfiPoolState, AudrenFfiError> {
    let p = decode_pool_state(&data)?;
    Ok(FfiPoolState {
        version: p.version,
        bump: p.bump,
        paused: p.paused,
        active_lanes: p.active_lanes,
        pool_id: p.pool_id,
        root_epoch_interval: p.root_epoch_interval,
        authority_b58: Address::new_from_array(p.authority).to_string(),
        vault_auth_bump: p.vault_auth_bump,
        note_rent_fee: p.note_rent_fee,
        nf_rent_fee: p.nf_rent_fee,
        pending_authority_b58: Address::new_from_array(p.pending_authority).to_string(),
        authority_epoch: p.authority_epoch,
    })
}

#[uniffi::export]
pub fn decode_pool_guardian_account(data: Vec<u8>) -> Result<FfiPoolGuardian, AudrenFfiError> {
    let g = PoolGuardian::decode(&data)
        .ok_or(ClientError::InvalidEncoding("invalid PoolGuardian account"))?;
    Ok(FfiPoolGuardian {
        version: g.version,
        bump: g.bump,
        pool_id: g.pool_id,
        guardian_b58: Address::new_from_array(g.guardian).to_string(),
        authority_epoch: g.authority_epoch,
    })
}

#[uniffi::export]
pub fn decode_vault_guard_account(data: Vec<u8>) -> Result<FfiVaultGuard, AudrenFfiError> {
    let vg = VaultGuard::decode(&data)
        .ok_or(ClientError::InvalidEncoding("invalid VaultGuard account"))?;
    Ok(FfiVaultGuard {
        version: vg.version,
        bump: vg.bump,
        enabled: vg.enabled,
        pool_id: vg.pool_id,
        mint_b58: Address::new_from_array(vg.mint).to_string(),
        max_outflow: vg.max_outflow,
        window_slots: vg.window_slots,
        used_outflow: vg.used_outflow,
        last_slot: vg.last_slot,
        max_single_tx: vg.max_single_tx,
    })
}

#[uniffi::export]
pub fn decayed_vault_guard_used(
    guard: FfiVaultGuard,
    now_slot: u64,
) -> Result<u64, AudrenFfiError> {
    let vg = VaultGuard {
        version: guard.version,
        bump: guard.bump,
        enabled: guard.enabled,
        pool_id: guard.pool_id,
        mint: parse_addr(&guard.mint_b58, "mint_b58")?.to_bytes(),
        max_outflow: guard.max_outflow,
        window_slots: guard.window_slots,
        used_outflow: guard.used_outflow,
        last_slot: guard.last_slot,
        max_single_tx: guard.max_single_tx,
    };
    Ok(vg.decayed_used(now_slot))
}

#[uniffi::export]
pub fn evaluate_vault_guard_outflow(
    guard: FfiVaultGuard,
    amount: u64,
    now_slot: u64,
) -> Result<FfiVaultGuardEval, AudrenFfiError> {
    let vg = VaultGuard {
        version: guard.version,
        bump: guard.bump,
        enabled: guard.enabled,
        pool_id: guard.pool_id,
        mint: parse_addr(&guard.mint_b58, "mint_b58")?.to_bytes(),
        max_outflow: guard.max_outflow,
        window_slots: guard.window_slots,
        used_outflow: guard.used_outflow,
        last_slot: guard.last_slot,
        max_single_tx: guard.max_single_tx,
    };
    match vg.evaluate_outflow(amount, now_slot) {
        Some((new_used_outflow, new_last_slot)) => Ok(FfiVaultGuardEval {
            allowed: true,
            new_used_outflow,
            new_last_slot,
        }),
        None => Ok(FfiVaultGuardEval {
            allowed: false,
            new_used_outflow: vg.used_outflow,
            new_last_slot: vg.last_slot,
        }),
    }
}

#[uniffi::export]
pub fn decode_lane_header_account(data: Vec<u8>) -> Result<FfiLaneHeader, AudrenFfiError> {
    let l = decode_lane_header(&data)?;
    Ok(FfiLaneHeader {
        version: l.version,
        lane_id: l.lane_id,
        bump: l.bump,
        rent_bump: l.rent_bump,
        pool_id: l.pool_id,
        next_leaf: l.next_leaf,
        nf_count: l.nf_count,
        current_root: l.current_root.to_vec(),
    })
}

#[uniffi::export]
pub fn decode_global_root_history_account(
    data: Vec<u8>,
) -> Result<FfiGlobalRootHistory, AudrenFfiError> {
    let r = decode_global_root_history_boxed(&data)?;
    validate_global_root_history(&r, r.pool_id)?;
    Ok(FfiGlobalRootHistory {
        version: r.version,
        bump: r.bump,
        pool_id: r.pool_id,
        slot_cursor: r.slot_cursor,
        epoch_cursor: r.epoch_cursor,
        slot_count: r.slot_count,
        epoch_count: r.epoch_count,
        same_slot_bumped: r.same_slot_bumped,
        latest_slot: r.latest_slot,
        stable_epoch_id: r.stable_epoch_id,
        stable_slot: r.stable_slot,
        epoch_interval: r.epoch_interval,
        latest_super_root: r.latest_super_root.to_vec(),
        latest_lane_roots: r.latest_lane_roots.iter().map(|x| x.to_vec()).collect(),
        latest_lane_counts: r.latest_lane_counts.to_vec(),
        stable_super_root: r.stable_super_root.to_vec(),
        stable_lane_roots: r.stable_lane_roots.iter().map(|x| x.to_vec()).collect(),
        stable_lane_counts: r.stable_lane_counts.to_vec(),
    })
}

#[uniffi::export]
pub fn encrypt_note_memo(
    recipient_spend_pk: Vec<u8>,
    recipient_view_pk: Vec<u8>,
    eph_secret: Vec<u8>,
    amount: u64,
    mint: Vec<u8>,
    payment_id: Option<Vec<u8>>,
) -> Result<FfiEncryptedMemo, AudrenFfiError> {
    let eph_secret = Zeroizing::new(eph_secret);
    let spk_b = to_arr::<32>(&recipient_spend_pk, "recipient_spend_pk")?;
    let spk = fr_from_be_bytes_strict(&spk_b).ok_or(ClientError::InvalidFieldElement)?;
    let vpk = to_arr::<32>(&recipient_view_pk, "recipient_view_pk")?;
    let eph = Zeroizing::new(to_arr::<32>(&eph_secret, "eph_secret")?);
    let m = to_arr::<32>(&mint, "mint")?;
    let pid = match payment_id {
        Some(b) => to_arr::<MEMO_PAYMENT_ID_LEN>(&b, "payment_id")?,
        None => [0u8; MEMO_PAYMENT_ID_LEN],
    };
    let (tw, bl, memo) = rust_encrypt_memo_with_pid(&vpk, *eph, amount, &m, pid)?;
    let stealth = derive_stealth_owner(spk, tw);
    let cm = compute_note_commitment(stealth, derive_asset_id(&m), amount, bl);
    Ok(FfiEncryptedMemo {
        tweak: fr_to_be_bytes(&tw).to_vec(),
        blinding: fr_to_be_bytes(&bl).to_vec(),
        stealth_owner: fr_to_be_bytes(&stealth).to_vec(),
        commitment: fr_to_be_bytes(&cm).to_vec(),
        memo_106: memo.to_vec(),
    })
}

#[uniffi::export]
pub fn prepare_dynamic_note_memo(
    recipient_view_pk: Vec<u8>,
    eph_secret: Vec<u8>,
) -> Result<FfiDynamicMemoPrep, AudrenFfiError> {
    let eph_secret = Zeroizing::new(eph_secret);
    let vpk = to_arr::<32>(&recipient_view_pk, "recipient_view_pk")?;
    let eph = Zeroizing::new(to_arr::<32>(&eph_secret, "eph_secret")?);
    let (tw, bl, head, mask) = rust_prepare_dyn_memo(&vpk, *eph)?;
    let mask = Zeroizing::new(mask);
    Ok(FfiDynamicMemoPrep {
        tweak: fr_to_be_bytes(&tw).to_vec(),
        blinding: fr_to_be_bytes(&bl).to_vec(),
        dyn_head_34: head.to_vec(),
        dyn_mask_72: mask.to_vec(),
    })
}

#[uniffi::export]
pub fn derive_self_memo_key(nk: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    let nk_vec = Zeroizing::new(nk);
    let nk_arr = Zeroizing::new(to_arr::<32>(&nk_vec, "nk")?);
    let key = rust_derive_self_memo_key(&nk_arr)?;
    Ok(key.to_vec())
}

#[uniffi::export]
pub fn derive_decoy_key(nk: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    let nk_vec = Zeroizing::new(nk);
    let nk_arr = Zeroizing::new(to_arr::<32>(&nk_vec, "nk")?);
    let key = rust_derive_decoy_key(&nk_arr)?;
    Ok(key.to_vec())
}

#[uniffi::export]
pub fn encrypt_self_note_memo(
    spend_pk: Vec<u8>,
    nk: Vec<u8>,
    ephemeral_seed: Vec<u8>,
    amount: u64,
    mint: Vec<u8>,
    payment_id: Option<Vec<u8>>,
) -> Result<FfiEncryptedMemo, AudrenFfiError> {
    let nk_vec = Zeroizing::new(nk);
    let seed_vec = Zeroizing::new(ephemeral_seed);
    let spk_b = to_arr::<32>(&spend_pk, "spend_pk")?;
    let spk = fr_from_be_bytes_strict(&spk_b).ok_or(ClientError::InvalidFieldElement)?;
    let nk_arr = Zeroizing::new(to_arr::<32>(&nk_vec, "nk")?);
    let seed = Zeroizing::new(to_arr::<32>(&seed_vec, "ephemeral_seed")?);
    let m = to_arr::<32>(&mint, "mint")?;
    let pid = match payment_id {
        Some(b) => to_arr::<MEMO_PAYMENT_ID_LEN>(&b, "payment_id")?,
        None => [0u8; MEMO_PAYMENT_ID_LEN],
    };
    let (tw, bl, memo) = rust_encrypt_self_memo_with_pid(&nk_arr, *seed, amount, &m, pid)?;
    let stealth = derive_stealth_owner(spk, tw);
    let cm = compute_note_commitment(stealth, derive_asset_id(&m), amount, bl);
    Ok(FfiEncryptedMemo {
        tweak: fr_to_be_bytes(&tw).to_vec(),
        blinding: fr_to_be_bytes(&bl).to_vec(),
        stealth_owner: fr_to_be_bytes(&stealth).to_vec(),
        commitment: fr_to_be_bytes(&cm).to_vec(),
        memo_106: memo.to_vec(),
    })
}

#[uniffi::export]
pub fn prepare_dynamic_self_note_memo(
    nk: Vec<u8>,
    ephemeral_seed: Vec<u8>,
) -> Result<FfiDynamicMemoPrep, AudrenFfiError> {
    let nk_vec = Zeroizing::new(nk);
    let seed_vec = Zeroizing::new(ephemeral_seed);
    let nk_arr = Zeroizing::new(to_arr::<32>(&nk_vec, "nk")?);
    let seed = Zeroizing::new(to_arr::<32>(&seed_vec, "ephemeral_seed")?);
    let (tw, bl, head, mask) = rust_prepare_dyn_self_memo(&nk_arr, *seed)?;
    let mask = Zeroizing::new(mask);
    Ok(FfiDynamicMemoPrep {
        tweak: fr_to_be_bytes(&tw).to_vec(),
        blinding: fr_to_be_bytes(&bl).to_vec(),
        dyn_head_34: head.to_vec(),
        dyn_mask_72: mask.to_vec(),
    })
}

#[uniffi::export]
pub fn check_memo_view_tag(
    fvk: FfiFullViewingKey,
    view_tag: Vec<u8>,
    epk: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    let fvk = FfiFvkInputGuard(fvk);
    let f = fvk_from_ffi(&fvk.0)?;
    let vt = to_arr::<2>(&view_tag, "view_tag")?;
    let e = to_arr::<32>(&epk, "epk")?;
    Ok(rust_check_view_tag(&f.0, vt, &e))
}

#[uniffi::export]
pub fn decrypt_and_verify_memo_entry(
    fvk: FfiFullViewingKey,
    memo_106: Vec<u8>,
    onchain_commitment: Vec<u8>,
) -> Result<Option<FfiDecryptedMemo>, AudrenFfiError> {
    let fvk = FfiFvkInputGuard(fvk);
    let m = to_arr::<MEMO_ENTRY_WIRE_LEN>(&memo_106, "memo_106")?;
    let cm = to_arr::<32>(&onchain_commitment, "onchain_commitment")?;
    let f = fvk_from_ffi(&fvk.0)?;
    let vt = [m[0], m[1]];
    let mut epk = [0u8; 32];
    epk.copy_from_slice(&m[2..34]);
    let mut ct = [0u8; MEMO_CT_LEN];
    ct.copy_from_slice(&m[34..MEMO_ENTRY_WIRE_LEN]);
    Ok(rust_decrypt_memo(&f.0, vt, &epk, &ct, &cm).map(|d| FfiDecryptedMemo {
        tweak: fr_to_be_bytes(&d.tweak).to_vec(),
        blinding: fr_to_be_bytes(&d.blinding).to_vec(),
        amount: d.amount,
        mint: d.mint.to_vec(),
        memo_version: d.memo_version,
        memo_flags: d.memo_flags,
        payment_id: d.payment_id.to_vec(),
        is_dynamic: d.is_dynamic,
    }))
}

#[uniffi::export]
pub fn verify_selective_disclosure_proof(
    proof: FfiSelectiveDisclosureProof,
    onchain_subtree_leaf: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    let leaf = to_arr::<32>(&onchain_subtree_leaf, "onchain_subtree_leaf")?;
    let sd = SelectiveDisclosureProof {
        pool_id: proof.pool_id,
        lane_id: proof.lane_id,
        leaf_index: proof.leaf_index,
        stealth_owner: to_arr::<32>(&proof.stealth_owner, "stealth_owner")?,
        mint: to_arr::<32>(&proof.mint, "mint")?,
        amount: proof.amount,
        blinding: to_arr::<32>(&proof.blinding, "blinding")?,
        commitment: to_arr::<32>(&proof.commitment, "commitment")?,
    };
    Ok(sd.verify_against_leaf(&leaf))
}

#[uniffi::export]
pub fn compact_store_new_json(pool_id: u32, birthday_slot: u64) -> Result<String, AudrenFfiError> {
    let store = CompactWalletStore::new(pool_id, birthday_slot);
    String::from_utf8(store.to_json_bytes()?).map_err(|_| AudrenFfiError::Crypto {
        reason: "invalid UTF-8 JSON".to_string(),
    })
}

fn load_compact_store_json(store_json: &str) -> Result<CompactWalletStore, AudrenFfiError> {
    CompactWalletStore::from_json_bytes(store_json.as_bytes()).map_err(|e| {
        AudrenFfiError::InvalidInput {
            reason: format!("invalid CompactWalletStore JSON: {e}"),
        }
    })
}

fn serialize_compact_store_json(store: &CompactWalletStore) -> Result<String, AudrenFfiError> {
    String::from_utf8(store.to_json_bytes()?).map_err(|_| AudrenFfiError::Crypto {
        reason: "invalid UTF-8 JSON".to_string(),
    })
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiIndexedAccountPage {
    pub page_seq: u64,
    pub data: Vec<u8>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiIngestLanePagesResult {
    pub store_json: String,
    pub discovered_count: u32,
}

impl std::fmt::Debug for FfiIngestLanePagesResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiIngestLanePagesResult")
            .field("store_json", &"<redacted>")
            .field("discovered_count", &self.discovered_count)
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiIngestNullifierPagesResult {
    pub store_json: String,
    pub newly_spent_count: u32,
}

impl std::fmt::Debug for FfiIngestNullifierPagesResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiIngestNullifierPagesResult")
            .field("store_json", &"<redacted>")
            .field("newly_spent_count", &self.newly_spent_count)
            .finish()
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiCompactLaneCursor {
    pub lane_id: u8,
    pub finalized_subroots_count: u64,
    pub frontier_sub_seq: u64,
    pub frontier_leaf_count: u32,
    pub has_prev_sealed: bool,
    pub next_memo_leaf: u64,
    pub next_nf_index: u64,
    pub subroot_pages_needed: u64,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiMintBalance {
    pub mint: String,
    pub amount: u64,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiOwnedNoteSummary {
    pub pool_id: u32,
    pub lane_id: u8,
    pub leaf_index: u64,
    pub global_leaf_index: u64,
    pub mint: String,
    pub amount: u64,
    pub stealth_owner: Vec<u8>,
    pub commitment: Vec<u8>,
    pub nullifier: Vec<u8>,
    pub payment_id: Vec<u8>,
    pub is_dynamic: bool,
    pub spent: bool,
    pub has_frozen_siblings: bool,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiCompactStoreSummary {
    pub pool_id: u32,
    pub birthday_slot: u64,
    pub lanes: Vec<FfiCompactLaneCursor>,
    pub balances: Vec<FfiMintBalance>,
    pub notes: Vec<FfiOwnedNoteSummary>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiMerklePath4Ary {
    pub siblings: Vec<Vec<Vec<u8>>>,
    pub positions: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiBuiltWitnessBatch {
    pub snapshot: FfiRootSnapshotChoice,
    pub super_root: Vec<u8>,
    pub paths: Vec<FfiMerklePath4Ary>,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiJoinSplitOutputSpec {
    pub stealth_owner: Vec<u8>,
    pub mint: String,
    pub amount: u64,
    pub blinding: Vec<u8>,
}

impl std::fmt::Debug for FfiJoinSplitOutputSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiJoinSplitOutputSpec")
            .field("stealth_owner", &self.stealth_owner)
            .field("mint", &self.mint)
            .field("amount", &self.amount)
            .field("blinding", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiProveJoinSplitFromStoreParams {
    pub spend_sk: Vec<u8>,
    pub store_json: String,
    pub root_history_account_data: Vec<u8>,
    pub input_notes: Vec<FfiNoteCoord>,
    pub outputs: Vec<FfiJoinSplitOutputSpec>,
    #[uniffi(default = None)]
    pub public_asset_mint: Option<String>,
    #[uniffi(default = 0)]
    pub public_amount_out: u64,
    #[uniffi(default = 0)]
    pub relayer_fee_amount: u64,
    pub ctx_hash: Vec<u8>,
    #[uniffi(default = false)]
    pub omit_nf1: bool,
    #[uniffi(default = None)]
    pub seed_32: Option<Vec<u8>>,
}

impl std::fmt::Debug for FfiProveJoinSplitFromStoreParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiProveJoinSplitFromStoreParams")
            .field("spend_sk", &"<redacted>")
            .field("store_json", &"<redacted>")
            .field("input_notes", &self.input_notes)
            .field("outputs_count", &self.outputs.len())
            .field("public_asset_mint", &self.public_asset_mint)
            .field("public_amount_out", &self.public_amount_out)
            .field("relayer_fee_amount", &self.relayer_fee_amount)
            .field("omit_nf1", &self.omit_nf1)
            .field("seed_32", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiStoreJoinSplitProofResult {
    pub proof: FfiGroth16ProofBundle,
    pub snapshot: FfiRootSnapshotChoice,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiLaneSealedCount {
    pub lane_id: u8,
    pub sealed_count: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiLanePageCoord {
    pub lane_id: u8,
    pub page_seq: u64,
}

#[uniffi::export]
pub fn compact_store_ingest_lane_pages_ffi(
    store_json: String,
    fvk: FfiFullViewingKey,
    lane_id: u8,
    subtree_pages: Vec<FfiIndexedAccountPage>,
    memo_pages: Vec<FfiIndexedAccountPage>,
    nf_pages: Vec<FfiIndexedAccountPage>,
) -> Result<FfiIngestLanePagesResult, AudrenFfiError> {
    let store_json = Zeroizing::new(store_json);
    let fvk = FfiFvkInputGuard(fvk);
    validate_lane_id(lane_id)?;
    let f = fvk_from_ffi(&fvk.0)?;
    let mut store = load_compact_store_json(&store_json)?;
    let sub_refs: Vec<(u64, &[u8])> = subtree_pages
        .iter()
        .map(|p| (p.page_seq, p.data.as_slice()))
        .collect();
    let memo_refs: Vec<(u64, &[u8])> = memo_pages
        .iter()
        .map(|p| (p.page_seq, p.data.as_slice()))
        .collect();
    let nf_refs: Vec<(u64, &[u8])> = nf_pages
        .iter()
        .map(|p| (p.page_seq, p.data.as_slice()))
        .collect();
    let discovered = store.ingest_lane_pages(&f.0, lane_id, &sub_refs, &memo_refs, &nf_refs)?;
    Ok(FfiIngestLanePagesResult {
        store_json: serialize_compact_store_json(&store)?,
        discovered_count: u32::try_from(discovered).unwrap_or(u32::MAX),
    })
}

#[uniffi::export(default(finalized_count = None))]
pub fn compact_store_ingest_subroot_pages_ffi(
    store_json: String,
    lane_id: u8,
    subroot_pages: Vec<FfiIndexedAccountPage>,
    finalized_count: Option<u64>,
) -> Result<String, AudrenFfiError> {
    let store_json = Zeroizing::new(store_json);
    validate_lane_id(lane_id)?;
    let mut store = load_compact_store_json(&store_json)?;
    let refs: Vec<(u64, &[u8])> = subroot_pages
        .iter()
        .map(|p| (p.page_seq, p.data.as_slice()))
        .collect();
    store.ingest_subroot_pages(lane_id, &refs, finalized_count)?;
    serialize_compact_store_json(&store)
}

#[uniffi::export(default(max_nf_index = None))]
pub fn compact_store_ingest_nullifier_pages_ffi(
    store_json: String,
    lane_id: u8,
    nf_pages: Vec<FfiIndexedAccountPage>,
    max_nf_index: Option<u64>,
) -> Result<FfiIngestNullifierPagesResult, AudrenFfiError> {
    let store_json = Zeroizing::new(store_json);
    validate_lane_id(lane_id)?;
    let mut store = load_compact_store_json(&store_json)?;
    let refs: Vec<(u64, &[u8])> = nf_pages
        .iter()
        .map(|p| (p.page_seq, p.data.as_slice()))
        .collect();
    let newly_spent = store.ingest_nullifier_pages(lane_id, &refs, max_nf_index)?;
    Ok(FfiIngestNullifierPagesResult {
        store_json: serialize_compact_store_json(&store)?,
        newly_spent_count: u32::try_from(newly_spent).unwrap_or(u32::MAX),
    })
}

#[uniffi::export]
pub fn compact_store_prune_sealed_before_root_history_ffi(
    store_json: String,
    root_history_account_data: Vec<u8>,
) -> Result<String, AudrenFfiError> {
    let store_json = Zeroizing::new(store_json);
    let mut store = load_compact_store_json(&store_json)?;
    let roots = decode_global_root_history_boxed(&root_history_account_data)?;
    validate_global_root_history(&roots, store.pool_id)?;
    store.prune_sealed_before_root_history(&roots);
    serialize_compact_store_json(&store)
}

#[uniffi::export]
pub fn compact_store_summary_ffi(
    store_json: String,
) -> Result<FfiCompactStoreSummary, AudrenFfiError> {
    let store_json = Zeroizing::new(store_json);
    let store = load_compact_store_json(&store_json)?;
    let lanes = store
        .lanes
        .iter()
        .enumerate()
        .map(|(idx, lane)| FfiCompactLaneCursor {
            lane_id: idx as u8,
            finalized_subroots_count: lane.finalized_subroots.len() as u64,
            frontier_sub_seq: lane.frontier_sub_seq,
            frontier_leaf_count: lane.frontier_leaves.len() as u32,
            has_prev_sealed: lane.prev_sealed_sub_seq.is_some(),
            next_memo_leaf: lane.next_memo_leaf,
            next_nf_index: lane.next_nf_index,
            subroot_pages_needed: store.subroot_pages_for_lane(idx as u8),
        })
        .collect();
    let balances = store
        .balances()
        .into_iter()
        .map(|(mint, amount)| FfiMintBalance {
            mint: Address::new_from_array(mint).to_string(),
            amount,
        })
        .collect();
    let notes = store
        .notes
        .iter()
        .map(|n| FfiOwnedNoteSummary {
            pool_id: n.pool_id,
            lane_id: n.lane_id,
            leaf_index: n.leaf_index,
            global_leaf_index: n.global_leaf_index,
            mint: Address::new_from_array(n.mint).to_string(),
            amount: n.amount,
            stealth_owner: n.stealth_owner.to_vec(),
            commitment: n.commitment.to_vec(),
            nullifier: n.nullifier.to_vec(),
            payment_id: n.payment_id.to_vec(),
            is_dynamic: n.is_dynamic,
            spent: n.spent,
            has_frozen_siblings: n.frozen_intra_siblings.is_some(),
        })
        .collect();
    Ok(FfiCompactStoreSummary {
        pool_id: store.pool_id,
        birthday_slot: store.birthday_slot,
        lanes,
        balances,
        notes,
    })
}

#[uniffi::export]
pub fn compact_store_build_witnesses_from_root_history_ffi(
    store_json: String,
    note_coords: Vec<FfiNoteCoord>,
    root_history_account_data: Vec<u8>,
) -> Result<FfiBuiltWitnessBatch, AudrenFfiError> {
    let store_json = Zeroizing::new(store_json);
    if note_coords.is_empty() {
        return Err(AudrenFfiError::InvalidInput {
            reason: "note_coords must not be empty".to_string(),
        });
    }
    let store = load_compact_store_json(&store_json)?;
    let roots = decode_global_root_history_boxed(&root_history_account_data)?;
    validate_global_root_history(&roots, store.pool_id)?;
    let mut seen = BTreeSet::new();
    let mut note_refs = Vec::with_capacity(note_coords.len());
    for coord in &note_coords {
        validate_lane_id(coord.lane_id)?;
        if !seen.insert((coord.lane_id, coord.leaf_index)) {
            return Err(AudrenFfiError::InvalidInput {
                reason: format!(
                    "duplicate note coordinate (lane_id={}, leaf_index={})",
                    coord.lane_id, coord.leaf_index
                ),
            });
        }
        let note = store
            .notes
            .iter()
            .find(|n| {
                n.pool_id == store.pool_id
                    && n.lane_id == coord.lane_id
                    && n.leaf_index == coord.leaf_index
            })
            .ok_or_else(|| AudrenFfiError::InvalidInput {
                reason: format!(
                    "note not found in store (lane_id={}, leaf_index={})",
                    coord.lane_id, coord.leaf_index
                ),
            })?;
        note_refs.push(note);
    }
    let (choice, super_root_fr, paths) =
        store.build_witnesses_from_root_history(&note_refs, &roots)?;
    let ffi_paths = paths
        .into_iter()
        .map(|p| FfiMerklePath4Ary {
            siblings: p
                .siblings
                .iter()
                .map(|lvl| lvl.iter().map(|s| fr_to_be_bytes(s).to_vec()).collect())
                .collect(),
            positions: p.positions.to_vec(),
        })
        .collect();
    Ok(FfiBuiltWitnessBatch {
        snapshot: FfiRootSnapshotChoice {
            ring_kind: choice.ring_kind,
            ring_idx: choice.ring_idx,
            slot: choice.slot,
            super_root: choice.super_root.to_vec(),
            lane_roots: choice.lane_roots.iter().map(|r| r.to_vec()).collect(),
            lane_counts: choice.lane_counts.to_vec(),
        },
        super_root: fr_to_be_bytes(&super_root_fr).to_vec(),
        paths: ffi_paths,
    })
}

#[uniffi::export]
pub fn compact_store_prove_joinsplit_ffi(
    params: FfiProveJoinSplitFromStoreParams,
) -> Result<FfiStoreJoinSplitProofResult, AudrenFfiError> {
    let spend_sk_vec = Zeroizing::new(params.spend_sk);
    let store_json = Zeroizing::new(params.store_json);
    let seed_opt = params.seed_32.map(Zeroizing::new);
    let spend_sk = Zeroizing::new(to_arr::<32>(&spend_sk_vec, "spend_sk")?);
    let ctx_hash = to_arr::<32>(&params.ctx_hash, "ctx_hash")?;
    let store = load_compact_store_json(&store_json)?;
    let roots = decode_global_root_history_boxed(&params.root_history_account_data)?;
    validate_global_root_history(&roots, store.pool_id)?;

    let mut coords = Vec::with_capacity(params.input_notes.len());
    for c in &params.input_notes {
        validate_lane_id(c.lane_id)?;
        coords.push((c.lane_id, c.leaf_index));
    }

    let mut rust_outputs = Vec::with_capacity(params.outputs.len());
    for o in params.outputs {
        let bl_vec = Zeroizing::new(o.blinding);
        rust_outputs.push(RustStoreJoinSplitOutputSpec {
            stealth_owner: to_arr::<32>(&o.stealth_owner, "outputs[].stealth_owner")?,
            mint: parse_addr(&o.mint, "outputs[].mint")?.to_bytes(),
            amount: o.amount,
            blinding: to_arr::<32>(&bl_vec, "outputs[].blinding")?,
        });
    }

    let pub_mint = params
        .public_asset_mint
        .as_deref()
        .map(|s| parse_addr(s, "public_asset_mint").map(|a| a.to_bytes()))
        .transpose()?;

    let (b, choice) = match seed_opt {
        Some(seed_vec) => {
            let seed = Zeroizing::new(to_arr::<32>(&seed_vec, "seed_32")?);
            rust_prove_joinsplit_from_store_with_seed(
                canonical_prover(),
                &spend_sk,
                &store,
                &roots,
                &coords,
                &rust_outputs,
                pub_mint.as_ref(),
                params.public_amount_out,
                params.relayer_fee_amount,
                &ctx_hash,
                params.omit_nf1,
                *seed,
            )?
        }
        None => rust_prove_joinsplit_from_store_os_rng(
            canonical_prover(),
            &spend_sk,
            &store,
            &roots,
            &coords,
            &rust_outputs,
            pub_mint.as_ref(),
            params.public_amount_out,
            params.relayer_fee_amount,
            &ctx_hash,
            params.omit_nf1,
        )?,
    };

    Ok(FfiStoreJoinSplitProofResult {
        proof: FfiGroth16ProofBundle {
            proof_192: b.proof_192.to_vec(),
            nf0: b.nf0.to_vec(),
            nf1: b.nf1.to_vec(),
            cm0: b.cm0.to_vec(),
            cm1: b.cm1.to_vec(),
            cm2: b.cm2.to_vec(),
            public_input_hash: b.public_input_hash.to_vec(),
        },
        snapshot: FfiRootSnapshotChoice {
            ring_kind: choice.ring_kind,
            ring_idx: choice.ring_idx,
            slot: choice.slot,
            super_root: choice.super_root.to_vec(),
            lane_roots: choice.lane_roots.iter().map(|r| r.to_vec()).collect(),
            lane_counts: choice.lane_counts.to_vec(),
        },
    })
}

#[uniffi::export]
pub fn compact_store_export_selective_disclosure_proof_ffi(
    store_json: String,
    lane_id: u8,
    leaf_index: u64,
) -> Result<FfiSelectiveDisclosureProof, AudrenFfiError> {
    let store_json = Zeroizing::new(store_json);
    validate_lane_id(lane_id)?;
    let store = load_compact_store_json(&store_json)?;
    let note = store
        .notes
        .iter()
        .find(|n| n.pool_id == store.pool_id && n.lane_id == lane_id && n.leaf_index == leaf_index)
        .ok_or_else(|| AudrenFfiError::InvalidInput {
            reason: format!(
                "note not found in store (lane_id={lane_id}, leaf_index={leaf_index})"
            ),
        })?;
    let sd = note.selective_disclosure_proof();
    Ok(FfiSelectiveDisclosureProof {
        pool_id: sd.pool_id,
        lane_id: sd.lane_id,
        leaf_index: sd.leaf_index,
        stealth_owner: sd.stealth_owner.to_vec(),
        mint: sd.mint.to_vec(),
        amount: sd.amount,
        blinding: sd.blinding.to_vec(),
        commitment: sd.commitment.to_vec(),
    })
}

#[uniffi::export]
pub fn select_hrw_sealed_decoys_ffi(
    decoy_key: Vec<u8>,
    scope: Vec<u8>,
    epoch_bucket: u64,
    sealed_by_lane: Vec<FfiLaneSealedCount>,
    already_selected: Vec<FfiLanePageCoord>,
    target_sealed: u32,
) -> Result<Vec<FfiLanePageCoord>, AudrenFfiError> {
    let decoy_key_vec = Zeroizing::new(decoy_key);
    let dk = Zeroizing::new(to_arr::<32>(&decoy_key_vec, "decoy_key")?);
    let mut sealed = Vec::with_capacity(sealed_by_lane.len());
    let mut total_sealed: u64 = 0;
    let mut overflow = false;
    for entry in sealed_by_lane {
        validate_lane_id(entry.lane_id)?;
        match total_sealed.checked_add(entry.sealed_count) {
            Some(sum) => total_sealed = sum,
            None => overflow = true,
        }
        sealed.push((entry.lane_id, entry.sealed_count));
    }
    let mut selected = BTreeSet::new();
    for entry in already_selected {
        validate_lane_id(entry.lane_id)?;
        selected.insert((entry.lane_id, entry.page_seq));
    }
    let out = if !overflow && total_sealed <= MAX_HRW_SEALED_SUBTREES {
        rust_try_select_hrw_sealed_decoys(
            &dk,
            &scope,
            epoch_bucket,
            &sealed,
            &selected,
            target_sealed as usize,
        )?
    } else {
        rust_select_large_pool_hrw_sealed_decoys(
            &dk,
            &scope,
            epoch_bucket,
            &sealed,
            &selected,
            target_sealed as usize,
        )?
    };
    Ok(out
        .into_iter()
        .map(|(lane_id, page_seq)| FfiLanePageCoord { lane_id, page_seq })
        .collect())
}

#[uniffi::export]
pub fn prove_joinsplit_witness_bytes(
    witness_4611: Vec<u8>,
    seed_32: Vec<u8>,
) -> Result<FfiGroth16ProofBundle, AudrenFfiError> {
    let witness_4611 = Zeroizing::new(witness_4611);
    let seed_32 = Zeroizing::new(seed_32);
    let seed = Zeroizing::new(to_arr::<32>(&seed_32, "seed_32")?);
    // Strictly reject non-boolean (2..=255) values for `omit_nf1` (offset 144) and
    // `inputs[0..2].is_dummy` (offsets 281 and 2358) before decoding into the circuit.
    if witness_4611.len() == audren_circuits::WITNESS_TOTAL_BYTES {
        for (label, idx) in [
            ("omit_nf1", 144usize),
            ("inputs[0].is_dummy", 281usize),
            ("inputs[1].is_dummy", 2358usize),
        ] {
            if witness_4611[idx] > 1 {
                return Err(AudrenFfiError::InvalidInput {
                    reason: format!("{label} must be 0 or 1, got {}", witness_4611[idx]),
                });
            }
        }
    }
    let circuit = audren_circuits::decode_joinsplit_witness_bytes(&witness_4611).map_err(|c| {
        AudrenFfiError::InvalidInput {
            reason: format!("invalid binary witness (code {c})"),
        }
    })?;
    let b = canonical_prover().try_prove_with_seed(circuit, *seed)?;
    Ok(FfiGroth16ProofBundle {
        proof_192: b.proof_192.to_vec(),
        nf0: b.nf0.to_vec(),
        nf1: b.nf1.to_vec(),
        cm0: b.cm0.to_vec(),
        cm1: b.cm1.to_vec(),
        cm2: b.cm2.to_vec(),
        public_input_hash: b.public_input_hash.to_vec(),
    })
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiTransactCtxHashParams {
    pub program_id: String,
    pub pool_id: u32,
    pub vk_id: u8,
    pub out_lane_id: u8,
    pub output_mask: u8,
    pub asset_mode: u8,
    pub unwrap_wsol: bool,
    pub recipient: Option<String>,
    pub relayer_fee_recipient: Option<String>,
    pub public_asset_id: Vec<u8>,
    pub public_amount_out: u64,
    pub relayer_fee_amount: u64,
    pub memos_bytes: Vec<u8>,
}

#[uniffi::export]
pub fn compute_transact_ctx_hash_ffi(
    params: FfiTransactCtxHashParams,
) -> Result<Vec<u8>, AudrenFfiError> {
    let pid = parse_addr(&params.program_id, "program_id")?;
    let recip = params
        .recipient
        .as_deref()
        .map(|s| parse_addr(s, "recipient"))
        .transpose()?;
    let fee_r = params
        .relayer_fee_recipient
        .as_deref()
        .map(|s| parse_addr(s, "relayer_fee_recipient"))
        .transpose()?;
    let paid = to_arr::<32>(&params.public_asset_id, "public_asset_id")?;
    let h = try_compute_transact_ctx_hash(
        &pid,
        params.pool_id,
        params.vk_id,
        params.out_lane_id,
        params.output_mask,
        params.asset_mode,
        params.unwrap_wsol,
        recip.as_ref(),
        fee_r.as_ref(),
        &paid,
        params.public_amount_out,
        params.relayer_fee_amount,
        &params.memos_bytes,
    )?;
    Ok(fr_to_be_bytes(&h).to_vec())
}

#[derive(Clone, uniffi::Record)]
pub struct FfiExecCtxHashParams {
    pub program_id: String,
    pub pool_id: u32,
    pub vk_id: u8,
    pub out_lane_id: u8,
    pub escrow_shard: u8,
    pub change_mask: u8,
    pub fee_on_output: bool,
    pub asset_in: Vec<u8>,
    pub amount_in: u64,
    pub relayer_fee_amount: u64,
    pub relayer_fee_recipient: Option<String>,
    pub asset_out: Vec<u8>,
    pub min_amount_out: u64,
    pub router_prog: String,
    pub router_accounts: Vec<FfiAccountMeta>,
    pub extra_writable_pubkeys: Vec<String>,
    pub out_stealth_owner: Vec<u8>,
    pub out_blinding: Vec<u8>,
    pub dyn_memo_head: Vec<u8>,
    pub dyn_mask_72: Vec<u8>,
    pub router_ix_data: Vec<u8>,
    pub change_memos: Vec<u8>,
    #[uniffi(default = None)]
    pub payer: Option<String>,
    #[uniffi(default = None)]
    pub escrow_in_ata: Option<String>,
    #[uniffi(default = None)]
    pub escrow_out_ata: Option<String>,
    #[uniffi(default = None)]
    pub vault_in_ata: Option<String>,
    #[uniffi(default = None)]
    pub vault_out_ata: Option<String>,
    #[uniffi(default = false)]
    pub refund_leftover: bool,
    #[uniffi(default = false)]
    pub zero_output: bool,
    #[uniffi(default = false)]
    pub native_sol_in: bool,
    #[uniffi(default = false)]
    pub native_sol_out: bool,
    #[uniffi(default = false)]
    pub separate_hook_accounts: bool,
    #[uniffi(default = [])]
    pub hook_accounts: Vec<FfiAccountMeta>,
}

impl std::fmt::Debug for FfiExecCtxHashParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiExecCtxHashParams")
            .field("program_id", &self.program_id)
            .field("pool_id", &self.pool_id)
            .field("vk_id", &self.vk_id)
            .field("out_lane_id", &self.out_lane_id)
            .field("escrow_shard", &self.escrow_shard)
            .field("change_mask", &self.change_mask)
            .field("fee_on_output", &self.fee_on_output)
            .field("amount_in", &self.amount_in)
            .field("relayer_fee_amount", &self.relayer_fee_amount)
            .field("min_amount_out", &self.min_amount_out)
            .field("router_prog", &self.router_prog)
            .field("out_blinding", &"<REDACTED>")
            .field("dyn_mask_72", &"<REDACTED>")
            .field("refund_leftover", &self.refund_leftover)
            .field("zero_output", &self.zero_output)
            .field("native_sol_in", &self.native_sol_in)
            .field("native_sol_out", &self.native_sol_out)
            .field("separate_hook_accounts", &self.separate_hook_accounts)
            .finish()
    }
}

#[uniffi::export]
pub fn compute_exec_ctx_hash_ffi(
    params: FfiExecCtxHashParams,
) -> Result<Vec<u8>, AudrenFfiError> {
    let out_blinding_vec = Zeroizing::new(params.out_blinding);
    let dyn_mask_vec = Zeroizing::new(params.dyn_mask_72);
    let pid = parse_addr(&params.program_id, "program_id")?;
    let rprog = parse_addr(&params.router_prog, "router_prog")?;
    let fee_r = params
        .relayer_fee_recipient
        .as_deref()
        .map(|s| parse_addr(s, "relayer_fee_recipient"))
        .transpose()?;
    let raccs = to_audren_metas(&params.router_accounts)?;
    let hook_accs = to_audren_metas(&params.hook_accounts)?;
    if !params.separate_hook_accounts && !hook_accs.is_empty() {
        return Err(AudrenFfiError::InvalidInput {
            reason: "hook_accounts requires separate_hook_accounts = true".to_string(),
        });
    }
    if hook_accs.len() > 64 {
        return Err(AudrenFfiError::InvalidInput {
            reason: format!("hook_accounts length exceeds 64 (got {})", hook_accs.len()),
        });
    }
    let mut extra_writable: Vec<Address> = params
        .extra_writable_pubkeys
        .iter()
        .map(|s| parse_addr(s, "extra_writable_pubkeys"))
        .collect::<Result<_, _>>()?;
    for ha in &hook_accs {
        if ha.is_writable {
            extra_writable.push(Address::new_from_array(ha.pubkey));
        }
    }
    let writable_ctx = ExecCtxWritableAccounts {
        payer: params
            .payer
            .as_deref()
            .map(|s| parse_addr(s, "payer"))
            .transpose()?,
        escrow_in_ata: params
            .escrow_in_ata
            .as_deref()
            .map(|s| parse_addr(s, "escrow_in_ata"))
            .transpose()?,
        escrow_out_ata: params
            .escrow_out_ata
            .as_deref()
            .map(|s| parse_addr(s, "escrow_out_ata"))
            .transpose()?,
        vault_in_ata: params
            .vault_in_ata
            .as_deref()
            .map(|s| parse_addr(s, "vault_in_ata"))
            .transpose()?,
        vault_out_ata: params
            .vault_out_ata
            .as_deref()
            .map(|s| parse_addr(s, "vault_out_ata"))
            .transpose()?,
    };
    let options = ExecViaEscrowOptions {
        fee_on_output: params.fee_on_output,
        refund_leftover: params.refund_leftover,
        zero_output: params.zero_output,
        native_sol_in: params.native_sol_in,
        native_sol_out: params.native_sol_out,
        separate_hook_accounts: params.separate_hook_accounts,
    };
    let out_blinding_arr = Zeroizing::new(to_arr::<32>(&out_blinding_vec, "out_blinding")?);
    let dyn_mask_arr = Zeroizing::new(to_arr::<MEMO_CT_LEN>(&dyn_mask_vec, "dyn_mask_72")?);
    let h = try_compute_exec_ctx_hash_v2(
        &pid,
        params.pool_id,
        params.vk_id,
        params.out_lane_id,
        params.escrow_shard,
        params.change_mask,
        options,
        &to_arr::<32>(&params.asset_in, "asset_in")?,
        params.amount_in,
        params.relayer_fee_amount,
        fee_r.as_ref(),
        &to_arr::<32>(&params.asset_out, "asset_out")?,
        params.min_amount_out,
        &rprog,
        &raccs,
        Some(&writable_ctx),
        &extra_writable,
        &to_arr::<32>(&params.out_stealth_owner, "out_stealth_owner")?,
        &out_blinding_arr,
        &to_arr::<DYN_MEMO_HEAD_LEN>(&params.dyn_memo_head, "dyn_memo_head")?,
        &dyn_mask_arr,
        &params.router_ix_data,
        &params.change_memos,
    )?;
    Ok(fr_to_be_bytes(&h).to_vec())
}

#[uniffi::export]
pub fn deterministic_note_rent_fee_ffi(
    pool_note_rent_fee_cap: u64,
    sub_rent: u64,
    sr_rent: u64,
    memo_rent: u64,
) -> u64 {
    deterministic_note_rent_fee(pool_note_rent_fee_cap, sub_rent, sr_rent, memo_rent)
}

#[uniffi::export]
pub fn compute_page_rollovers_ffi(
    leaf_count: u64,
    output_count: u32,
    nf_count: u64,
    spent_nullifiers: u32,
) -> FfiPageRolloverPlan {
    let p = compute_page_rollovers(
        leaf_count,
        output_count as usize,
        nf_count,
        spent_nullifiers as usize,
    );
    FfiPageRolloverPlan {
        out_sub_seq: p.out_sub_seq,
        out_root_seq: p.out_root_seq,
        out_memo_seq: p.out_memo_seq,
        nf_page_seq: p.nf_page_seq,
        next_sub_seq: p.next_sub_seq,
        next_root_seq: p.next_root_seq,
        next_memo_seq: p.next_memo_seq,
        next_nf_seq: p.next_nf_seq,
    }
}

#[uniffi::export]
pub fn build_init_pool_ix(
    program_id: String,
    payer: String,
    pool_id: u32,
    root_epoch_interval: u64,
    note_rent_fee: u64,
    nf_rent_fee: u64,
) -> Result<FfiInstruction, AudrenFfiError> {
    Ok(from_audren_ix(try_build_init_pool(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&payer, "payer")?,
        pool_id,
        root_epoch_interval,
        note_rent_fee,
        nf_rent_fee,
    )?))
}

#[uniffi::export]
pub fn build_init_lane_ix(
    program_id: String,
    authority: String,
    pool_id: u32,
    lane_id: u8,
) -> Result<FfiInstruction, AudrenFfiError> {
    Ok(from_audren_ix(try_build_init_lane(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&authority, "authority")?,
        pool_id,
        lane_id,
    )?))
}

#[uniffi::export(default(max_payer_deficit = None))]
pub fn build_open_page_ix(
    program_id: String,
    payer: String,
    page_kind: u8,
    pool_id: u32,
    lane_id: u8,
    page_seq: u64,
    max_payer_deficit: Option<u64>,
) -> Result<FfiInstruction, AudrenFfiError> {
    // Fail-closed default: `None` -> `0` so callers cannot accidentally authorize unbounded payer
    // SOL drain if `LaneRentVault` is underfunded; pass explicit `Some(limit)` for mandatory top-ups.
    Ok(from_audren_ix(try_build_open_page(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&payer, "payer")?,
        page_kind,
        pool_id,
        lane_id,
        page_seq,
        max_payer_deficit.unwrap_or(0),
    )?))
}

#[derive(Clone, uniffi::Record)]
pub struct FfiDepositParams {
    pub program_id: String,
    pub depositor: String,
    pub pool_id: u32,
    pub mint: String,
    pub source_account: String,
    pub vault_ata: String,
    pub token_prog: String,
    pub lane_id: u8,
    pub sub_page_seq: u64,
    pub root_page_seq: u64,
    pub memo_page_seq: u64,
    pub next_sub_seq: Option<u64>,
    pub next_memo_seq: Option<u64>,
    pub native_sol: bool,
    pub fee_from_amount: bool,
    pub amount: u64,
    pub stealth_owner: Vec<u8>,
    pub blinding: Vec<u8>,
    pub memo_106: Vec<u8>,
    pub transfer_hook_accounts: Vec<FfiAccountMeta>,
    #[uniffi(default = None)]
    pub rent_payer: Option<String>,
    #[uniffi(default = false)]
    pub dynamic_memo: bool,
}

impl std::fmt::Debug for FfiDepositParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiDepositParams")
            .field("program_id", &self.program_id)
            .field("depositor", &self.depositor)
            .field("pool_id", &self.pool_id)
            .field("mint", &self.mint)
            .field("lane_id", &self.lane_id)
            .field("native_sol", &self.native_sol)
            .field("fee_from_amount", &self.fee_from_amount)
            .field("amount", &self.amount)
            .field("rent_payer", &self.rent_payer)
            .field("dynamic_memo", &self.dynamic_memo)
            .field("blinding", &"<REDACTED>")
            .finish()
    }
}

#[uniffi::export]
pub fn build_deposit_ix(params: FfiDepositParams) -> Result<FfiInstruction, AudrenFfiError> {
    let blinding_vec = Zeroizing::new(params.blinding);
    // Zeroize `memo_106` on drop (carries secret `dyn_mask_72` when `params.dynamic_memo` is `true`).
    let memo_vec = Zeroizing::new(params.memo_106);
    let blinding_arr = Zeroizing::new(to_arr::<32>(&blinding_vec, "blinding")?);
    let st = fr_from_be_bytes_strict(&to_arr::<32>(&params.stealth_owner, "stealth_owner")?)
        .ok_or(ClientError::InvalidFieldElement)?;
    let bl = fr_from_be_bytes_strict(&blinding_arr)
        .ok_or(ClientError::InvalidFieldElement)?;
    let m = Zeroizing::new(to_arr::<MEMO_ENTRY_WIRE_LEN>(&memo_vec, "memo_106")?);
    let hooks = to_audren_metas(&params.transfer_hook_accounts)?;
    let rent_payer = match params.rent_payer.as_deref() {
        Some(rp) => Some(parse_addr(rp, "rent_payer")?),
        None => None,
    };
    Ok(from_audren_ix(try_build_deposit_with_options(
        parse_addr(&params.program_id, "program_id")?,
        parse_addr(&params.depositor, "depositor")?,
        params.pool_id,
        parse_addr(&params.mint, "mint")?,
        parse_addr(&params.source_account, "source_account")?,
        parse_addr(&params.vault_ata, "vault_ata")?,
        parse_addr(&params.token_prog, "token_prog")?,
        params.lane_id,
        params.sub_page_seq,
        params.root_page_seq,
        params.memo_page_seq,
        params.next_sub_seq,
        params.next_memo_seq,
        params.native_sol,
        params.fee_from_amount,
        params.amount,
        st,
        bl,
        &m,
        rent_payer,
        params.dynamic_memo,
        &hooks,
    )?))
}

#[uniffi::export]
pub fn build_archive_root_ix(
    program_id: String,
    payer: String,
    pool_id: u32,
    ring_kind: u8,
    ring_idx: u8,
    expected_super_root: Vec<u8>,
) -> Result<FfiInstruction, AudrenFfiError> {
    let sr = to_arr::<32>(&expected_super_root, "expected_super_root")?;
    Ok(from_audren_ix(try_build_archive_root(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&payer, "payer")?,
        pool_id,
        ring_kind,
        ring_idx,
        &sr,
    )?))
}

#[uniffi::export]
pub fn recommended_cu_limit_archive_root_ffi() -> u32 {
    rust_recommended_cu_limit_archive_root()
}

#[uniffi::export]
pub fn build_init_root_history_ix(
    program_id: String,
    authority: String,
    pool_id: u32,
    root_epoch_interval: u64,
    active_lanes: u8,
) -> Result<FfiInstruction, AudrenFfiError> {
    Ok(from_audren_ix(try_build_init_root_history(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&authority, "authority")?,
        pool_id,
        root_epoch_interval,
        active_lanes,
    )?))
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiTransactParams {
    pub program_id: String,
    pub payer: String,
    pub pool_id: u32,
    pub vk_id: u8,
    pub root_ring_kind: u8,
    pub root_ring_idx: u8,
    pub out_lane_id: u8,
    pub out_sub_seq: u64,
    pub out_root_seq: u64,
    pub out_memo_seq: u64,
    pub out_nf_seq: u64,
    pub next_sub_seq: Option<u64>,
    pub next_memo_seq: Option<u64>,
    pub next_nf_seq: Option<u64>,
    pub output_mask: u8,
    pub asset_mode: u8,
    pub unwrap_wsol: bool,
    pub public_mint: Option<String>,
    pub public_vault_ata: Option<String>,
    pub public_token_prog: Option<String>,
    pub proof_192: Vec<u8>,
    pub nf0: Vec<u8>,
    pub nf1: Vec<u8>,
    pub cm0: Vec<u8>,
    pub cm1: Vec<u8>,
    pub cm2: Vec<u8>,
    pub public_amount_out: u64,
    pub relayer_fee_amount: u64,
    #[uniffi(default = None)]
    pub recipient: Option<String>,
    #[uniffi(default = None)]
    pub relayer_fee_recipient: Option<String>,
    pub memos_bytes: Vec<u8>,
    pub transfer_hook_accounts: Vec<FfiAccountMeta>,
}

#[uniffi::export]
pub fn build_transact_ix(params: FfiTransactParams) -> Result<FfiInstruction, AudrenFfiError> {
    let pub_accs = match (
        params.public_mint,
        params.public_vault_ata,
        params.public_token_prog,
    ) {
        (Some(m), Some(v), Some(t)) => Some((
            parse_addr(&m, "public_mint")?,
            parse_addr(&v, "public_vault_ata")?,
            parse_addr(&t, "public_token_prog")?,
        )),
        (None, None, None) => None,
        _ => {
            return Err(AudrenFfiError::InvalidInput {
                reason: "public_mint, public_vault_ata, and public_token_prog must either all be Some or all be None".to_string(),
            });
        }
    };
    let recipient_addr = match params.recipient.as_deref() {
        Some(s) if !s.is_empty() => parse_addr(s, "recipient")?,
        _ if params.public_amount_out > 0 => {
            return Err(AudrenFfiError::InvalidInput {
                reason: "recipient is required when public_amount_out > 0".to_string(),
            });
        }
        _ => Address::new_from_array(audren_core::SYSTEM_PROGRAM_ID),
    };
    let fee_recipient_addr = match params.relayer_fee_recipient.as_deref() {
        Some(s) if !s.is_empty() => parse_addr(s, "relayer_fee_recipient")?,
        _ if params.relayer_fee_amount > 0 => {
            return Err(AudrenFfiError::InvalidInput {
                reason: "relayer_fee_recipient is required when relayer_fee_amount > 0".to_string(),
            });
        }
        _ => Address::new_from_array(audren_core::SYSTEM_PROGRAM_ID),
    };
    let hooks = to_audren_metas(&params.transfer_hook_accounts)?;
    Ok(from_audren_ix(try_build_transact(
        parse_addr(&params.program_id, "program_id")?,
        parse_addr(&params.payer, "payer")?,
        params.pool_id,
        params.vk_id,
        params.root_ring_kind,
        params.root_ring_idx,
        params.out_lane_id,
        params.out_sub_seq,
        params.out_root_seq,
        params.out_memo_seq,
        params.out_nf_seq,
        params.output_mask,
        params.asset_mode,
        params.unwrap_wsol,
        pub_accs,
        (params.next_sub_seq, params.next_memo_seq, params.next_nf_seq),
        &to_arr::<192>(&params.proof_192, "proof_192")?,
        &to_arr::<32>(&params.nf0, "nf0")?,
        &to_arr::<32>(&params.nf1, "nf1")?,
        &to_arr::<32>(&params.cm0, "cm0")?,
        &to_arr::<32>(&params.cm1, "cm1")?,
        &to_arr::<32>(&params.cm2, "cm2")?,
        params.public_amount_out,
        params.relayer_fee_amount,
        recipient_addr,
        fee_recipient_addr,
        &params.memos_bytes,
        &hooks,
    )?))
}

#[derive(Clone, uniffi::Record)]
pub struct FfiExecViaEscrowParams {
    pub program_id: String,
    pub payer: String,
    pub pool_id: u32,
    pub vk_id: u8,
    pub root_ring_kind: u8,
    pub root_ring_idx: u8,
    pub out_lane_id: u8,
    pub out_sub_seq: u64,
    pub out_root_seq: u64,
    pub out_memo_seq: u64,
    pub out_nf_seq: u64,
    pub next_sub_seq: Option<u64>,
    pub next_memo_seq: Option<u64>,
    pub next_nf_seq: Option<u64>,
    pub escrow_shard: u8,
    pub change_mask: u8,
    pub fee_on_output: bool,
    pub in_leg: Vec<String>,
    pub out_leg: Vec<String>,
    pub relayer_fee_amount: u64,
    pub relayer_fee_recipient: Option<String>,
    pub proof_192: Vec<u8>,
    pub nf0: Vec<u8>,
    pub nf1: Vec<u8>,
    pub cm0: Vec<u8>,
    pub cm1: Vec<u8>,
    pub cm2: Vec<u8>,
    pub amount_in: u64,
    pub min_amount_out: u64,
    pub out_stealth_owner: Vec<u8>,
    pub out_blinding: Vec<u8>,
    pub dyn_memo_head: Vec<u8>,
    pub dyn_mask_72: Vec<u8>,
    pub router_prog: String,
    pub router_ix_data: Vec<u8>,
    pub router_accounts: Vec<FfiAccountMeta>,
    pub extra_writable_pubkeys: Vec<String>,
    pub change_memos: Vec<u8>,
    #[uniffi(default = false)]
    pub refund_leftover: bool,
    #[uniffi(default = false)]
    pub zero_output: bool,
    #[uniffi(default = false)]
    pub native_sol_in: bool,
    #[uniffi(default = false)]
    pub native_sol_out: bool,
    #[uniffi(default = false)]
    pub separate_hook_accounts: bool,
    #[uniffi(default = [])]
    pub hook_accounts: Vec<FfiAccountMeta>,
}

impl std::fmt::Debug for FfiExecViaEscrowParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiExecViaEscrowParams")
            .field("program_id", &self.program_id)
            .field("payer", &self.payer)
            .field("pool_id", &self.pool_id)
            .field("out_lane_id", &self.out_lane_id)
            .field("escrow_shard", &self.escrow_shard)
            .field("change_mask", &self.change_mask)
            .field("fee_on_output", &self.fee_on_output)
            .field("amount_in", &self.amount_in)
            .field("min_amount_out", &self.min_amount_out)
            .field("relayer_fee_amount", &self.relayer_fee_amount)
            .field("router_prog", &self.router_prog)
            .field("out_blinding", &"<REDACTED>")
            .field("dyn_mask_72", &"<REDACTED>")
            .field("refund_leftover", &self.refund_leftover)
            .field("zero_output", &self.zero_output)
            .field("native_sol_in", &self.native_sol_in)
            .field("native_sol_out", &self.native_sol_out)
            .field("separate_hook_accounts", &self.separate_hook_accounts)
            .finish()
    }
}

#[uniffi::export]
pub fn build_exec_via_escrow_ix(
    params: FfiExecViaEscrowParams,
) -> Result<FfiInstruction, AudrenFfiError> {
    let out_blinding_vec = Zeroizing::new(params.out_blinding);
    let dyn_mask_vec = Zeroizing::new(params.dyn_mask_72);
    let parse_leg =
        |a: Vec<String>, label: &str| -> Result<(Address, Address, Address, Address), AudrenFfiError> {
            if a.len() != 4 {
                return Err(AudrenFfiError::InvalidInput {
                    reason: format!("{label} must have 4 pubkeys (mint, vault_ata, escrow_ata, token_prog)"),
                });
            }
            Ok((
                parse_addr(&a[0], label)?,
                parse_addr(&a[1], label)?,
                parse_addr(&a[2], label)?,
                parse_addr(&a[3], label)?,
            ))
        };
    let fee_r = params
        .relayer_fee_recipient
        .as_deref()
        .map(|s| parse_addr(s, "relayer_fee_recipient"))
        .transpose()?;
    let extra_writable: Vec<Address> = params
        .extra_writable_pubkeys
        .iter()
        .map(|s| parse_addr(s, "extra_writable_pubkeys"))
        .collect::<Result<_, _>>()?;
    let hook_accs = to_audren_metas(&params.hook_accounts)?;
    let options = ExecViaEscrowOptions {
        fee_on_output: params.fee_on_output,
        refund_leftover: params.refund_leftover,
        zero_output: params.zero_output,
        native_sol_in: params.native_sol_in,
        native_sol_out: params.native_sol_out,
        separate_hook_accounts: params.separate_hook_accounts,
    };
    let out_blinding_arr = Zeroizing::new(to_arr::<32>(&out_blinding_vec, "out_blinding")?);
    let dyn_mask_arr = Zeroizing::new(to_arr::<MEMO_CT_LEN>(&dyn_mask_vec, "dyn_mask_72")?);
    Ok(from_audren_ix(try_build_exec_via_escrow_v2(
        parse_addr(&params.program_id, "program_id")?,
        parse_addr(&params.payer, "payer")?,
        params.pool_id,
        params.vk_id,
        params.root_ring_kind,
        params.root_ring_idx,
        params.out_lane_id,
        params.out_sub_seq,
        params.out_root_seq,
        params.out_memo_seq,
        params.out_nf_seq,
        params.escrow_shard,
        params.change_mask,
        options,
        parse_leg(params.in_leg, "in_leg")?,
        parse_leg(params.out_leg, "out_leg")?,
        params.relayer_fee_amount,
        fee_r,
        (params.next_sub_seq, params.next_memo_seq, params.next_nf_seq),
        &to_arr::<192>(&params.proof_192, "proof_192")?,
        &to_arr::<32>(&params.nf0, "nf0")?,
        &to_arr::<32>(&params.nf1, "nf1")?,
        &to_arr::<32>(&params.cm0, "cm0")?,
        &to_arr::<32>(&params.cm1, "cm1")?,
        &to_arr::<32>(&params.cm2, "cm2")?,
        params.amount_in,
        params.min_amount_out,
        &to_arr::<32>(&params.out_stealth_owner, "out_stealth_owner")?,
        &out_blinding_arr,
        &to_arr::<DYN_MEMO_HEAD_LEN>(&params.dyn_memo_head, "dyn_memo_head")?,
        &dyn_mask_arr,
        parse_addr(&params.router_prog, "router_prog")?,
        &params.router_ix_data,
        to_audren_metas(&params.router_accounts)?,
        &hook_accs,
        &extra_writable,
        &params.change_memos,
    )?))
}

#[uniffi::export]
pub fn build_set_paused_ix(
    program_id: String,
    signer: String,
    pool_id: u32,
    pause_level: u8,
    use_guardian_pda: bool,
) -> Result<FfiInstruction, AudrenFfiError> {
    Ok(from_audren_ix(try_build_set_paused(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&signer, "signer")?,
        pool_id,
        pause_level,
        use_guardian_pda,
    )?))
}

#[uniffi::export]
pub fn build_update_pool_ix(
    program_id: String,
    signer: String,
    pool_id: u32,
    action: FfiUpdatePoolAction,
) -> Result<FfiInstruction, AudrenFfiError> {
    let rust_action = match action {
        FfiUpdatePoolAction::UpdateParams {
            note_rent_fee,
            nf_rent_fee,
        } => UpdatePoolAction::UpdateParams {
            note_rent_fee,
            nf_rent_fee,
        },
        FfiUpdatePoolAction::ProposeAuthority { pending_authority } => {
            UpdatePoolAction::ProposeAuthority {
                pending_authority: parse_addr(&pending_authority, "pending_authority")?,
            }
        }
        FfiUpdatePoolAction::AcceptAuthority => UpdatePoolAction::AcceptAuthority,
        FfiUpdatePoolAction::RenounceAuthority => UpdatePoolAction::RenounceAuthority,
        FfiUpdatePoolAction::SetGuardian { guardian } => UpdatePoolAction::SetGuardian {
            guardian: parse_addr(&guardian, "guardian")?,
        },
        FfiUpdatePoolAction::SetVaultGuard {
            mint,
            max_outflow,
            window_slots,
            max_single_tx,
            enabled,
            reset_used,
        } => UpdatePoolAction::SetVaultGuard {
            mint: parse_addr(&mint, "mint")?,
            max_outflow,
            window_slots,
            max_single_tx,
            enabled,
            reset_used,
        },
    };
    Ok(from_audren_ix(try_build_update_pool(
        parse_addr(&program_id, "program_id")?,
        parse_addr(&signer, "signer")?,
        pool_id,
        rust_action,
    )?))
}

#[uniffi::export]
pub fn compute_soundness_canary_public_input(
    program_id: String,
    pool_id: u32,
    vk_id: u8,
) -> Result<Vec<u8>, AudrenFfiError> {
    let pi = rust_compute_soundness_canary_public_input(
        &parse_addr(&program_id, "program_id")?,
        pool_id,
        vk_id,
    );
    Ok(pi.to_vec())
}

#[uniffi::export]
pub fn build_trip_soundness_canary_ix(
    program_id: String,
    pool_id: u32,
    vk_id: u8,
    proof_192: Vec<u8>,
) -> Result<FfiInstruction, AudrenFfiError> {
    let p192 = to_arr::<192>(&proof_192, "proof_192")?;
    Ok(from_audren_ix(try_build_trip_soundness_canary(
        parse_addr(&program_id, "program_id")?,
        pool_id,
        vk_id,
        &p192,
    )?))
}

#[uniffi::export]
pub fn recommended_cu_limit_trip_soundness_canary() -> u32 {
    rust_recommended_cu_limit_trip_soundness_canary()
}

#[uniffi::export]
pub fn select_root_snapshot_for_notes(
    root_history_data: Vec<u8>,
    expected_pool_id: u32,
    notes: Vec<FfiNoteCoord>,
) -> Result<FfiRootSnapshotChoice, AudrenFfiError> {
    let roots = decode_global_root_history_boxed(&root_history_data)?;
    validate_global_root_history(&roots, expected_pool_id)?;
    let mut coords = Vec::with_capacity(notes.len());
    for n in notes {
        validate_lane_id(n.lane_id)?;
        coords.push((n.lane_id, n.leaf_index));
    }
    let choice = roots
        .select_snapshot_for_notes(&coords)
        .ok_or(ClientError::WitnessNotFound(
            "notes not yet included in GlobalRootHistory",
        ))?;
    Ok(FfiRootSnapshotChoice {
        ring_kind: choice.ring_kind,
        ring_idx: choice.ring_idx,
        slot: choice.slot,
        super_root: choice.super_root.to_vec(),
        lane_roots: choice.lane_roots.iter().map(|r| r.to_vec()).collect(),
        lane_counts: choice.lane_counts.to_vec(),
    })
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn plan_auto_open_pages(
    program_id: String,
    pool_id: u32,
    lane_id: u8,
    next_leaf: u64,
    nf_count: u64,
    num_outputs: u8,
    num_nfs: u8,
    existing_pages: Vec<FfiOpenPageSpec>,
) -> Result<Vec<FfiOpenPageSpec>, AudrenFfiError> {
    validate_lane_id(lane_id)?;
    let pid = parse_addr(&program_id, "program_id")?;
    let mut existing = BTreeSet::new();
    for spec in existing_pages {
        if spec.page_kind > OPEN_PAGE_KIND_NULLIFIER {
            return Err(AudrenFfiError::InvalidInput {
                reason: format!("page_kind must be 0..=3, got {}", spec.page_kind),
            });
        }
        let addr = if spec.pda_b58.is_empty() {
            match spec.page_kind {
                OPEN_PAGE_KIND_SUBTREE => {
                    rust_derive_subtree_pda(&pid, pool_id, lane_id, spec.page_seq).0
                }
                OPEN_PAGE_KIND_SUBROOT => {
                    rust_derive_subroot_pda(&pid, pool_id, lane_id, spec.page_seq).0
                }
                OPEN_PAGE_KIND_MEMO => {
                    rust_derive_memo_pda(&pid, pool_id, lane_id, spec.page_seq).0
                }
                OPEN_PAGE_KIND_NULLIFIER => {
                    rust_derive_nf_page_pda(&pid, pool_id, lane_id, spec.page_seq).0
                }
                _ => {
                    return Err(AudrenFfiError::InvalidInput {
                        reason: format!("page_kind must be 0..=3, got {}", spec.page_kind),
                    });
                }
            }
        } else {
            parse_addr(&spec.pda_b58, "existing_pages.pda_b58")?
        };
        existing.insert(addr);
    }
    let specs = rust_plan_auto_open_pages(
        &pid,
        pool_id,
        lane_id,
        next_leaf,
        nf_count,
        num_outputs as usize,
        num_nfs as usize,
        &existing,
    )?;
    Ok(specs
        .into_iter()
        .map(|s| FfiOpenPageSpec {
            page_kind: s.page_kind,
            page_seq: s.page_seq,
            pda_b58: s.pda.to_string(),
            mandatory: s.mandatory,
        })
        .collect())
}

#[uniffi::export]
pub fn recommended_cu_limit_open_page(open_page_count: u32, bumps: Vec<u8>) -> u32 {
    rust_recommended_cu_limit_open_page_with_bumps(open_page_count as usize, &bumps)
}

#[uniffi::export]
pub fn recommended_cu_limit_deposit(
    has_transfer_hook: bool,
    open_page_count: u32,
    create_ata_count: u32,
    create_token_2022_ata_count: u32,
    bumps: Vec<u8>,
) -> u32 {
    rust_recommended_cu_limit_deposit_with_bumps(
        has_transfer_hook,
        open_page_count as usize,
        create_ata_count as usize,
        create_token_2022_ata_count as usize,
        &bumps,
    )
}

#[uniffi::export]
pub fn recommended_cu_limit_transact(
    is_public_withdraw: bool,
    has_transfer_hook: bool,
    output_mask: u8,
    open_page_count: u32,
    create_ata_count: u32,
    create_token_2022_ata_count: u32,
    bumps: Vec<u8>,
) -> u32 {
    rust_recommended_cu_limit_transact_with_bumps(
        is_public_withdraw,
        output_mask,
        has_transfer_hook,
        open_page_count as usize,
        create_ata_count as usize,
        create_token_2022_ata_count as usize,
        &bumps,
    )
}

#[uniffi::export]
pub fn recommended_cu_limit_exec_via_escrow(
    router_cu_limit: u32,
    has_token2022_leg: bool,
    open_page_count: u32,
    create_ata_count: u32,
    create_token_2022_ata_count: u32,
    bumps: Vec<u8>,
) -> u32 {
    rust_recommended_cu_limit_exec_via_escrow_with_bumps(
        router_cu_limit,
        has_token2022_leg,
        open_page_count as usize,
        create_ata_count as usize,
        create_token_2022_ata_count as usize,
        &bumps,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiNoteSelectionStrategy {
    PrivacyConsolidate,
    Economy,
    LargestFirst,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiMergePair {
    pub first: FfiNoteCoord,
    pub second: FfiNoteCoord,
    pub combined_amount: u64,
}

#[derive(Clone, Debug, uniffi::Enum)]
pub enum FfiSpendPlan {
    Ready {
        inputs: Vec<FfiNoteCoord>,
        total_input: u64,
        change_amount: u64,
        omit_nf1_recommended: bool,
    },
    NeedsConsolidation {
        merge_pairs: Vec<FfiMergePair>,
        rounds_needed: u32,
        max_single_tx_amount: u64,
        total_available: u64,
    },
    InsufficientBalance {
        total_available: u64,
        deficit: u64,
    },
}

fn load_unspent_same_mint_notes(
    store_json: &str,
    mint_b58: &str,
) -> Result<Vec<audren_client::store::OwnedNote>, AudrenFfiError> {
    let store = CompactWalletStore::from_json_bytes(store_json.as_bytes()).map_err(|e| {
        AudrenFfiError::InvalidInput {
            reason: format!("invalid CompactWalletStore JSON: {e}"),
        }
    })?;
    let mint = parse_addr(mint_b58, "mint_b58")?.to_bytes();
    Ok(store
        .notes
        .into_iter()
        .filter(|n| !n.spent && n.mint == mint)
        .collect())
}

fn parse_exclude_nullifiers_ffi(
    exclude_nullifiers: Option<Vec<Vec<u8>>>,
) -> Result<Vec<[u8; 32]>, AudrenFfiError> {
    let mut excluded = Vec::new();
    if let Some(nfs) = exclude_nullifiers {
        excluded.reserve(nfs.len());
        for nf in nfs {
            excluded.push(to_arr::<32>(&nf, "exclude_nullifiers[]")?);
        }
    }
    Ok(excluded)
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export(default(consolidation_fee_per_tx = 0, exclude_nullifiers = None))]
pub fn plan_multi_note_spend_ffi(
    store_json: String,
    mint_b58: String,
    required_amount: u64,
    strategy: FfiNoteSelectionStrategy,
    stable_lane_counts: Option<Vec<u64>>,
    max_batch_pairs: u32,
    consolidation_fee_per_tx: u64,
    exclude_nullifiers: Option<Vec<Vec<u8>>>,
) -> Result<FfiSpendPlan, AudrenFfiError> {
    let store_json = Zeroizing::new(store_json);
    let same_mint = load_unspent_same_mint_notes(&store_json, &mint_b58)?;
    let excluded = parse_exclude_nullifiers_ffi(exclude_nullifiers)?;
    let rust_strategy = match strategy {
        FfiNoteSelectionStrategy::PrivacyConsolidate => {
            RustNoteSelectionStrategy::PrivacyConsolidate
        }
        FfiNoteSelectionStrategy::Economy => RustNoteSelectionStrategy::Economy,
        FfiNoteSelectionStrategy::LargestFirst => RustNoteSelectionStrategy::LargestFirst,
    };
    let plan = rust_plan_multi_note_spend_with_fee_excluding(
        &same_mint,
        required_amount,
        rust_strategy,
        None,
        stable_lane_counts.as_deref(),
        max_batch_pairs as usize,
        consolidation_fee_per_tx,
        &excluded,
    );
    Ok(match plan {
        RustSpendPlan::Ready {
            inputs,
            total_input,
            change_amount,
            omit_nf1_recommended,
        } => FfiSpendPlan::Ready {
            inputs: inputs
                .into_iter()
                .map(|n| FfiNoteCoord {
                    lane_id: n.lane_id,
                    leaf_index: n.leaf_index,
                })
                .collect(),
            total_input,
            change_amount,
            omit_nf1_recommended,
        },
        RustSpendPlan::NeedsConsolidation {
            merge_pairs,
            rounds_needed,
            max_single_tx_amount,
            total_available,
        } => FfiSpendPlan::NeedsConsolidation {
            merge_pairs: merge_pairs
                .into_iter()
                .map(|(a, b)| FfiMergePair {
                    first: FfiNoteCoord {
                        lane_id: a.lane_id,
                        leaf_index: a.leaf_index,
                    },
                    second: FfiNoteCoord {
                        lane_id: b.lane_id,
                        leaf_index: b.leaf_index,
                    },
                    combined_amount: a.amount.saturating_add(b.amount),
                })
                .collect(),
            rounds_needed: rounds_needed as u32,
            max_single_tx_amount,
            total_available,
        },
        RustSpendPlan::InsufficientBalance {
            total_available,
            deficit,
        } => FfiSpendPlan::InsufficientBalance {
            total_available,
            deficit,
        },
    })
}

#[uniffi::export(default(exclude_nullifiers = None))]
pub fn select_input_notes_ffi(
    store_json: String,
    mint_b58: String,
    required_amount: u64,
    strategy: FfiNoteSelectionStrategy,
    stable_lane_counts: Option<Vec<u64>>,
    exclude_nullifiers: Option<Vec<Vec<u8>>>,
) -> Result<Option<Vec<FfiNoteCoord>>, AudrenFfiError> {
    let store_json = Zeroizing::new(store_json);
    let same_mint = load_unspent_same_mint_notes(&store_json, &mint_b58)?;
    let excluded = parse_exclude_nullifiers_ffi(exclude_nullifiers)?;
    let rust_strategy = match strategy {
        FfiNoteSelectionStrategy::PrivacyConsolidate => {
            RustNoteSelectionStrategy::PrivacyConsolidate
        }
        FfiNoteSelectionStrategy::Economy => RustNoteSelectionStrategy::Economy,
        FfiNoteSelectionStrategy::LargestFirst => RustNoteSelectionStrategy::LargestFirst,
    };
    Ok(rust_select_input_notes_excluding(
        &same_mint,
        required_amount,
        rust_strategy,
        None,
        stable_lane_counts.as_deref(),
        &excluded,
    )
    .map(|v| {
        v.into_iter()
            .map(|n| FfiNoteCoord {
                lane_id: n.lane_id,
                leaf_index: n.leaf_index,
            })
            .collect()
    }))
}

#[uniffi::export(default(exclude_nullifiers = None))]
pub fn plan_consolidation_pairs_ffi(
    store_json: String,
    mint_b58: String,
    max_pairs: u32,
    stable_lane_counts: Option<Vec<u64>>,
    exclude_nullifiers: Option<Vec<Vec<u8>>>,
) -> Result<Vec<FfiMergePair>, AudrenFfiError> {
    let store_json = Zeroizing::new(store_json);
    let same_mint = load_unspent_same_mint_notes(&store_json, &mint_b58)?;
    let excluded = parse_exclude_nullifiers_ffi(exclude_nullifiers)?;
    Ok(rust_plan_consolidation_pairs_excluding(
        &same_mint,
        max_pairs as usize,
        stable_lane_counts.as_deref(),
        &excluded,
    )
    .into_iter()
    .map(|(a, b)| FfiMergePair {
        first: FfiNoteCoord {
            lane_id: a.lane_id,
            leaf_index: a.leaf_index,
        },
        second: FfiNoteCoord {
            lane_id: b.lane_id,
            leaf_index: b.leaf_index,
        },
        combined_amount: a.amount.saturating_add(b.amount),
    })
    .collect())
}

#[uniffi::export]
pub fn parse_token2022_transfer_hook_ffi(mint_data: Vec<u8>) -> Option<String> {
    rust_parse_token2022_transfer_hook(&mint_data).map(|a| a.to_string())
}

#[uniffi::export]
pub fn derive_extra_account_meta_list_pda_ffi(
    mint: String,
    hook_program_id: String,
) -> Result<FfiPdaResult, AudrenFfiError> {
    let (addr, bump) = rust_derive_extra_account_meta_list_pda(
        &parse_addr(&mint, "mint")?,
        &parse_addr(&hook_program_id, "hook_program_id")?,
    );
    Ok(FfiPdaResult {
        address: addr.to_string(),
        bump,
    })
}

#[uniffi::export]
pub fn inspect_token2022_unsafe_self_pay_ffi(mint_data: Vec<u8>) -> bool {
    rust_inspect_token2022_unsafe_self_pay(&mint_data)
}

#[uniffi::export]
pub fn compute_exec_router_input_amount_ffi(
    gross_amount_in: u64,
    mint_data: Option<Vec<u8>>,
    current_epoch: u64,
) -> u64 {
    rust_compute_exec_router_input_amount(gross_amount_in, mint_data.as_deref(), current_epoch)
}

// ============================================================================
// Mode 3: Live ZK Proof of Holdings & Threshold Proofs (`audren-balance-proof/v1`)
// ============================================================================

#[derive(uniffi::Record, Clone, Debug)]
pub struct FfiThresholdProofPlanChunk {
    pub notes: Vec<FfiNoteCoord>,
    pub sub_threshold: u64,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct FfiThresholdProofPlan {
    pub min_threshold: u64,
    pub total_covered_dec: String,
    pub chunks: Vec<FfiThresholdProofPlanChunk>,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct FfiBalanceProofExpectation {
    pub program_id: String,
    #[uniffi(default = 0)]
    pub pool_id: u32,
    pub mint: String,
    pub min_threshold: u64,
    pub verifier_domain: String,
    pub challenge: Vec<u8>,
    /// Current Unix timestamp in seconds. When `None` (default), wall-clock `SystemTime::now()`
    /// is enforced fail-closed unless `disable_expiry_check` is explicitly set to `true`.
    #[uniffi(default = None)]
    pub now_unix: Option<u64>,
    #[uniffi(default = false)]
    pub disable_expiry_check: bool,
    #[uniffi(default = false)]
    pub require_expiry: bool,
    #[uniffi(default = 8)]
    pub max_sub_proofs: u32,
}

#[derive(uniffi::Record, Clone)]
pub struct FfiProveHoldingsParams {
    pub spend_sk: Vec<u8>,
    pub store_json: String,
    pub root_history_account_data: Vec<u8>,
    #[uniffi(default = None)]
    pub program_id: Option<String>,
    #[uniffi(default = 0)]
    pub pool_id: u32,
    pub mint: String,
    pub min_threshold: u64,
    pub verifier_domain: String,
    pub challenge: Vec<u8>,
    /// Proof expiry Unix timestamp in seconds. When `None` (default), defaults to `now + 900` (15 min);
    /// pass `Some(0)` to explicitly create a non-expiring proof.
    #[uniffi(default = None)]
    pub expires_at_unix: Option<u64>,
    #[uniffi(default = false)]
    pub omit_nf1: bool,
    #[uniffi(default = 8)]
    pub max_sub_proofs: u32,
    #[uniffi(default = None)]
    pub exclude_nullifiers: Option<Vec<Vec<u8>>>,
}

impl std::fmt::Debug for FfiProveHoldingsParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiProveHoldingsParams")
            .field("spend_sk", &"<redacted>")
            .field("store_json", &"<redacted>")
            .field("program_id", &self.program_id)
            .field("pool_id", &self.pool_id)
            .field("mint", &self.mint)
            .field("min_threshold", &self.min_threshold)
            .field("verifier_domain", &self.verifier_domain)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("omit_nf1", &self.omit_nf1)
            .field("max_sub_proofs", &self.max_sub_proofs)
            .finish()
    }
}

fn current_unix_secs_ffi() -> Result<u64, AudrenFfiError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| AudrenFfiError::InvalidInput {
            reason: "system clock is before UNIX_EPOCH; pass explicit Unix timestamp".into(),
        })
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct FfiVerifiedBalanceProofSummary {
    pub program_id: String,
    pub pool_id: u32,
    pub mint: String,
    pub proven_threshold: u64,
    pub sum_sub_thresholds_dec: String,
    pub sub_proof_count: u32,
    pub unique_nullifiers: Vec<Vec<u8>>,
    pub expires_at_unix: u64,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct FfiBalanceProofRpcAccounts {
    pub roots_pda: String,
    pub checkpoint_pdas: Vec<String>,
    pub nullifier_pdas: Vec<String>,
}

#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum FfiRootVerificationSource {
    RootHistory,
    Checkpoint,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct FfiVerifiedRootProvenance {
    pub super_root: Vec<u8>,
    pub root_slot: u64,
    pub source: FfiRootVerificationSource,
    pub archived_slot: Option<u64>,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct FfiOnChainBalanceProofResult {
    pub summary: FfiVerifiedBalanceProofSummary,
    pub verified_at_slot: Option<u64>,
    pub roots: Vec<FfiVerifiedRootProvenance>,
}

fn parse_ffi_balance_proof_expectation(
    expected: FfiBalanceProofExpectation,
) -> Result<RustBalanceProofVerifyExpectation, AudrenFfiError> {
    let program_id = parse_addr(&expected.program_id, "program_id")?.to_bytes();
    let mint = parse_addr(&expected.mint, "mint")?.to_bytes();
    let challenge = to_arr::<32>(&expected.challenge, "challenge")?;
    let now_unix = if expected.disable_expiry_check {
        None
    } else {
        Some(match expected.now_unix {
            Some(ts) => ts,
            None => current_unix_secs_ffi()?,
        })
    };
    Ok(RustBalanceProofVerifyExpectation {
        program_id,
        pool_id: expected.pool_id,
        mint,
        min_threshold: expected.min_threshold,
        verifier_domain: expected.verifier_domain,
        challenge,
        now_unix,
        require_expiry: expected.require_expiry,
        max_sub_proofs: expected.max_sub_proofs as usize,
    })
}

fn summary_to_ffi(
    s: audren_client::balance_proof::VerifiedBalanceProofSummary,
) -> FfiVerifiedBalanceProofSummary {
    FfiVerifiedBalanceProofSummary {
        program_id: Address::new_from_array(s.program_id).to_string(),
        pool_id: s.pool_id,
        mint: Address::new_from_array(s.mint).to_string(),
        proven_threshold: s.proven_threshold,
        sum_sub_thresholds_dec: s.sum_sub_thresholds.to_string(),
        sub_proof_count: s.sub_proof_count as u32,
        unique_nullifiers: s.unique_nullifiers.into_iter().map(|n| n.to_vec()).collect(),
        expires_at_unix: s.expires_at_unix,
    }
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn compute_balance_proof_ctx_hash(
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
    let prog = parse_addr(&program_id, "program_id")?.to_bytes();
    let mint_bytes = parse_addr(&mint, "mint")?.to_bytes();
    let chal = to_arr::<32>(&challenge, "challenge")?;
    let hash = rust_compute_balance_proof_ctx_hash(
        &prog,
        pool_id,
        vk_id,
        &mint_bytes,
        min_threshold,
        sub_threshold,
        sub_index,
        sub_count,
        &verifier_domain,
        &chal,
        expires_at_unix,
    )?;
    Ok(hash.to_vec())
}

#[uniffi::export(default(exclude_nullifiers = None))]
pub fn plan_threshold_balance_proof_ffi(
    store_json: String,
    mint_b58: String,
    min_threshold: u64,
    max_sub_proofs: u32,
    stable_lane_counts: Option<Vec<u64>>,
    exclude_nullifiers: Option<Vec<Vec<u8>>>,
) -> Result<Option<FfiThresholdProofPlan>, AudrenFfiError> {
    let store_json = Zeroizing::new(store_json);
    let same_mint = load_unspent_same_mint_notes(&store_json, &mint_b58)?;
    let excluded = parse_exclude_nullifiers_ffi(exclude_nullifiers)?;
    Ok(rust_plan_threshold_balance_proof_excluding(
        &same_mint,
        min_threshold,
        max_sub_proofs as usize,
        stable_lane_counts.as_deref(),
        &excluded,
    )
    .map(|plan| FfiThresholdProofPlan {
        min_threshold: plan.min_threshold,
        total_covered_dec: plan.total_covered.to_string(),
        chunks: plan
            .chunks
            .into_iter()
            .map(|c| FfiThresholdProofPlanChunk {
                notes: c
                    .notes
                    .into_iter()
                    .map(|n| FfiNoteCoord {
                        lane_id: n.lane_id,
                        leaf_index: n.leaf_index,
                    })
                    .collect(),
                sub_threshold: c.sub_threshold,
            })
            .collect(),
    }))
}

#[uniffi::export]
pub fn verify_groth16_proof_192_ffi(
    proof_192: Vec<u8>,
    public_input_hash: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    let proof_arr = to_arr::<192>(&proof_192, "proof_192")?;
    let pub_hash = to_arr::<32>(&public_input_hash, "public_input_hash")?;
    Ok(rust_verify_groth16_proof_192(&proof_arr, &pub_hash)?)
}

#[uniffi::export]
pub fn verify_threshold_balance_proof_crypto_ffi(
    proof_json: String,
    expected: FfiBalanceProofExpectation,
) -> Result<FfiVerifiedBalanceProofSummary, AudrenFfiError> {
    let proof = RustThresholdBalanceProof::from_json_str(&proof_json)?;
    let exp = parse_ffi_balance_proof_expectation(expected)?;
    let summary = rust_verify_threshold_balance_proof_crypto(&proof, &exp)?;
    Ok(summary_to_ffi(summary))
}

#[uniffi::export]
pub fn balance_proof_rpc_accounts_ffi(
    proof_json: String,
) -> Result<FfiBalanceProofRpcAccounts, AudrenFfiError> {
    let proof = RustThresholdBalanceProof::from_json_str(&proof_json)?;
    let accs = rust_balance_proof_rpc_accounts(&proof)?;
    Ok(FfiBalanceProofRpcAccounts {
        roots_pda: accs.roots_pda.to_string(),
        checkpoint_pdas: accs
            .checkpoint_pdas
            .into_iter()
            .map(|(_, addr)| addr.to_string())
            .collect(),
        nullifier_pdas: accs
            .nullifier_pdas
            .into_iter()
            .map(|(_, addr)| addr.to_string())
            .collect(),
    })
}

#[uniffi::export]
pub fn verify_threshold_balance_proof_on_chain_ffi(
    proof_json: String,
    expected: FfiBalanceProofExpectation,
    root_history_account_data: Vec<u8>,
    nullifier_account_exists: Vec<bool>,
    max_root_age_slots: Option<u64>,
) -> Result<FfiVerifiedBalanceProofSummary, AudrenFfiError> {
    let proof = RustThresholdBalanceProof::from_json_str(&proof_json)?;
    let exp = parse_ffi_balance_proof_expectation(expected)?;
    let summary = rust_verify_threshold_balance_proof_on_chain(
        &proof,
        &exp,
        &root_history_account_data,
        &nullifier_account_exists,
        max_root_age_slots,
    )?;
    Ok(summary_to_ffi(summary))
}

#[uniffi::export]
pub fn verify_threshold_balance_proof_on_chain_with_checkpoints_ffi(
    proof_json: String,
    expected: FfiBalanceProofExpectation,
    root_history_account_data: Option<Vec<u8>>,
    checkpoint_accounts: Vec<Option<Vec<u8>>>,
    nullifier_account_exists: Vec<bool>,
    verified_at_slot: Option<u64>,
    max_root_age_slots: Option<u64>,
) -> Result<FfiOnChainBalanceProofResult, AudrenFfiError> {
    let proof = RustThresholdBalanceProof::from_json_str(&proof_json)?;
    let exp = parse_ffi_balance_proof_expectation(expected)?;
    let cp_slices: Vec<Option<&[u8]>> = checkpoint_accounts
        .iter()
        .map(|opt| opt.as_deref())
        .collect();
    let res = rust_verify_threshold_balance_proof_on_chain_with_checkpoints(
        &proof,
        &exp,
        root_history_account_data.as_deref(),
        &cp_slices,
        &nullifier_account_exists,
        verified_at_slot,
        max_root_age_slots,
    )?;
    Ok(FfiOnChainBalanceProofResult {
        summary: summary_to_ffi(res.summary),
        verified_at_slot: res.verified_at_slot,
        roots: res
            .roots
            .into_iter()
            .map(|r| FfiVerifiedRootProvenance {
                super_root: r.super_root.to_vec(),
                root_slot: r.root_slot,
                source: match r.source {
                    RustRootVerificationSource::RootHistory => {
                        FfiRootVerificationSource::RootHistory
                    }
                    RustRootVerificationSource::Checkpoint => FfiRootVerificationSource::Checkpoint,
                },
                archived_slot: r.archived_slot,
            })
            .collect(),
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

#[uniffi::export]
pub fn derive_gateway_holdings_challenge_ffi(
    verifier_domain: String,
    mint_b58: String,
    bucket_index: u64,
) -> Result<Vec<u8>, AudrenFfiError> {
    let mint = parse_addr(&mint_b58, "mint_b58")?.to_bytes();
    let challenge = rust_derive_gateway_holdings_challenge(&verifier_domain, &mint, bucket_index)?;
    Ok(challenge.to_vec())
}

#[uniffi::export]
pub fn prove_threshold_balance_from_store_ffi(
    params: FfiProveHoldingsParams,
) -> Result<String, AudrenFfiError> {
    let spend_sk_vec = Zeroizing::new(params.spend_sk);
    let store_json = Zeroizing::new(params.store_json);
    let spend_sk_bytes = Zeroizing::new(to_arr::<32>(&spend_sk_vec, "spend_sk")?);
    let spend_sk =
        fr_from_be_bytes_strict(&spend_sk_bytes).ok_or(ClientError::InvalidFieldElement)?;
    if *spend_sk_bytes == [0u8; 32] {
        return Err(ClientError::InvalidProofInput("spend_sk must be non-zero").into());
    }
    let keys = AudrenKeys {
        spend_sk,
        spend_pk: derive_spend_pk(spend_sk),
        nk: derive_nullifier_key(spend_sk),
        view_sk: [0u8; 32],
        view_pk: [0u8; 32],
    };
    let store = CompactWalletStore::from_json_bytes(store_json.as_bytes()).map_err(|e| {
        AudrenFfiError::InvalidInput {
            reason: format!("invalid CompactWalletStore JSON: {e}"),
        }
    })?;
    let root_history = decode_global_root_history_boxed(&params.root_history_account_data)?;
    validate_global_root_history(&root_history, params.pool_id)?;
    let program_id = match params.program_id.as_deref() {
        Some(p) => parse_addr(p, "program_id")?.to_bytes(),
        None => AUDREN_PROGRAM_ID,
    };
    let mint = parse_addr(&params.mint, "mint")?.to_bytes();
    let challenge = to_arr::<32>(&params.challenge, "challenge")?;
    let expires_at_unix = match params.expires_at_unix {
        Some(ts) => ts,
        None => current_unix_secs_ffi()?.saturating_add(900),
    };
    let excluded = parse_exclude_nullifiers_ffi(params.exclude_nullifiers)?;
    let rust_params = RustProveHoldingsParams {
        program_id,
        pool_id: params.pool_id,
        mint,
        min_threshold: params.min_threshold,
        verifier_domain: &params.verifier_domain,
        challenge,
        expires_at_unix,
        omit_nf1: params.omit_nf1,
        max_sub_proofs: params.max_sub_proofs as usize,
        exclude_nullifiers: &excluded,
    };
    let proof = rust_prove_threshold_balance_from_store_os_rng(
        canonical_prover(),
        &keys,
        &store,
        &root_history,
        &rust_params,
    )?;
    Ok(proof.to_json_string()?)
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct FfiPortfolioHoldingsClaim {
    pub mint: String,
    pub min_threshold: u64,
    #[uniffi(default = None)]
    pub max_sub_proofs: Option<u32>,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct FfiPortfolioHoldingsExpectation {
    pub program_id: String,
    #[uniffi(default = 0)]
    pub pool_id: u32,
    pub claims: Vec<FfiPortfolioHoldingsClaim>,
    pub verifier_domain: String,
    pub challenge: Vec<u8>,
    #[uniffi(default = None)]
    pub now_unix: Option<u64>,
    #[uniffi(default = false)]
    pub disable_expiry_check: bool,
    #[uniffi(default = false)]
    pub require_expiry: bool,
    #[uniffi(default = 8)]
    pub max_sub_proofs: u32,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct FfiVerifiedPortfolioHoldingsResult {
    pub program_id: String,
    pub pool_id: u32,
    pub verifier_domain: String,
    pub challenge: Vec<u8>,
    pub verified_at_slot: Option<u64>,
    pub claims: Vec<FfiOnChainBalanceProofResult>,
}

#[uniffi::export]
pub fn portfolio_balance_proof_rpc_accounts_ffi(
    proof_jsons: Vec<String>,
) -> Result<FfiBalanceProofRpcAccounts, AudrenFfiError> {
    let mut proofs = Vec::with_capacity(proof_jsons.len());
    for raw in &proof_jsons {
        proofs.push(RustThresholdBalanceProof::from_json_str(raw)?);
    }
    let accs = rust_portfolio_balance_proof_rpc_accounts(&proofs)?;
    Ok(FfiBalanceProofRpcAccounts {
        roots_pda: accs.roots_pda.to_string(),
        checkpoint_pdas: accs
            .checkpoint_pdas
            .into_iter()
            .map(|(_, addr)| addr.to_string())
            .collect(),
        nullifier_pdas: accs
            .nullifier_pdas
            .into_iter()
            .map(|(_, addr)| addr.to_string())
            .collect(),
    })
}

#[uniffi::export]
pub fn verify_portfolio_holdings_on_chain_ffi(
    proof_jsons: Vec<String>,
    expected: FfiPortfolioHoldingsExpectation,
    root_history_account_data: Option<Vec<u8>>,
    checkpoint_accounts: Vec<Option<Vec<u8>>>,
    nullifier_account_exists: Vec<bool>,
    verified_at_slot: Option<u64>,
    max_root_age_slots: Option<u64>,
) -> Result<FfiVerifiedPortfolioHoldingsResult, AudrenFfiError> {
    let mut proofs = Vec::with_capacity(proof_jsons.len());
    for raw in &proof_jsons {
        proofs.push(RustThresholdBalanceProof::from_json_str(raw)?);
    }
    let program_id = parse_addr(&expected.program_id, "program_id")?.to_bytes();
    let challenge = to_arr::<32>(&expected.challenge, "challenge")?;
    let now_unix = if expected.disable_expiry_check {
        None
    } else {
        Some(match expected.now_unix {
            Some(ts) => ts,
            None => current_unix_secs_ffi()?,
        })
    };
    let mut claims = Vec::with_capacity(expected.claims.len());
    for c in expected.claims {
        claims.push(RustPortfolioHoldingsClaim {
            mint: parse_addr(&c.mint, "claims[].mint")?.to_bytes(),
            min_threshold: c.min_threshold,
            max_sub_proofs: c.max_sub_proofs.map(|v| v as usize),
        });
    }
    let rust_exp = RustPortfolioHoldingsExpectation {
        program_id,
        pool_id: expected.pool_id,
        claims,
        verifier_domain: expected.verifier_domain,
        challenge,
        now_unix,
        require_expiry: expected.require_expiry,
        max_sub_proofs: expected.max_sub_proofs as usize,
    };
    let cp_slices: Vec<Option<&[u8]>> = checkpoint_accounts
        .iter()
        .map(|opt| opt.as_deref())
        .collect();
    let res = rust_verify_portfolio_holdings_on_chain_with_checkpoints(
        &proofs,
        &rust_exp,
        root_history_account_data.as_deref(),
        &cp_slices,
        &nullifier_account_exists,
        verified_at_slot,
        max_root_age_slots,
    )?;
    Ok(FfiVerifiedPortfolioHoldingsResult {
        program_id: Address::new_from_array(res.program_id).to_string(),
        pool_id: res.pool_id,
        verifier_domain: res.verifier_domain,
        challenge: res.challenge.to_vec(),
        verified_at_slot: res.verified_at_slot,
        claims: res
            .claims
            .into_iter()
            .map(|c| FfiOnChainBalanceProofResult {
                summary: summary_to_ffi(c.summary),
                verified_at_slot: c.verified_at_slot,
                roots: c
                    .roots
                    .into_iter()
                    .map(|r| FfiVerifiedRootProvenance {
                        super_root: r.super_root.to_vec(),
                        root_slot: r.root_slot,
                        source: match r.source {
                            RustRootVerificationSource::RootHistory => {
                                FfiRootVerificationSource::RootHistory
                            }
                            RustRootVerificationSource::Checkpoint => {
                                FfiRootVerificationSource::Checkpoint
                            }
                        },
                        archived_slot: r.archived_slot,
                    })
                    .collect(),
            })
            .collect(),
    })
}

// =============================================================================
// Portable Bearer Note Capability (`audren-bearer/v1`, Bech32m `audb1...`)
// =============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiBearerNetwork {
    Mainnet,
    Devnet,
    Custom,
}

impl From<FfiBearerNetwork> for RustBearerNetwork {
    fn from(n: FfiBearerNetwork) -> Self {
        match n {
            FfiBearerNetwork::Mainnet => Self::Mainnet,
            FfiBearerNetwork::Devnet => Self::Devnet,
            FfiBearerNetwork::Custom => Self::Custom,
        }
    }
}

impl From<RustBearerNetwork> for FfiBearerNetwork {
    fn from(n: RustBearerNetwork) -> Self {
        match n {
            RustBearerNetwork::Mainnet => Self::Mainnet,
            RustBearerNetwork::Devnet => Self::Devnet,
            RustBearerNetwork::Custom => Self::Custom,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiBearerNoteStatus {
    Unclaimed,
    Spent,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiEncodeBearerNoteParams {
    pub network: FfiBearerNetwork,
    pub pool_id: u32,
    pub lane_id: u8,
    pub leaf_index: u64,
    pub secret: Vec<u8>,
}

impl std::fmt::Debug for FfiEncodeBearerNoteParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiEncodeBearerNoteParams")
            .field("network", &self.network)
            .field("pool_id", &self.pool_id)
            .field("lane_id", &self.lane_id)
            .field("leaf_index", &self.leaf_index)
            .field("secret", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiDecodedBearerNote {
    pub token: String,
    pub version: u8,
    pub network: FfiBearerNetwork,
    pub pool_id: u32,
    pub lane_id: u8,
    pub leaf_index: u64,
    pub secret: Vec<u8>,
}

impl std::fmt::Debug for FfiDecodedBearerNote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiDecodedBearerNote")
            .field("token", &"<redacted>")
            .field("version", &self.version)
            .field("network", &self.network)
            .field("pool_id", &self.pool_id)
            .field("lane_id", &self.lane_id)
            .field("leaf_index", &self.leaf_index)
            .field("secret", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiPreparedBearerNote {
    pub stealth_owner: Vec<u8>,
    pub tweak: Vec<u8>,
    pub blinding: Vec<u8>,
    pub commitment: Vec<u8>,
    pub memo_106: Vec<u8>,
    pub amount: u64,
    pub mint: Vec<u8>,
    pub payment_id: Vec<u8>,
}

impl std::fmt::Debug for FfiPreparedBearerNote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiPreparedBearerNote")
            .field("stealth_owner", &format!("<{}B>", self.stealth_owner.len()))
            .field("tweak", &"<redacted>")
            .field("blinding", &"<redacted>")
            .field("commitment", &format!("<{}B>", self.commitment.len()))
            .field("memo_106", &format!("<{}B>", self.memo_106.len()))
            .field("amount", &self.amount)
            .field("mint", &format!("<{}B>", self.mint.len()))
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiPreparedDynamicBearerDeposit {
    pub stealth_owner: Vec<u8>,
    pub tweak: Vec<u8>,
    pub blinding: Vec<u8>,
    pub dyn_memo_head_34: Vec<u8>,
    pub dyn_mask_72: Vec<u8>,
    pub dynamic_memo_input_106: Vec<u8>,
}

impl std::fmt::Debug for FfiPreparedDynamicBearerDeposit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiPreparedDynamicBearerDeposit")
            .field("stealth_owner", &format!("<{}B>", self.stealth_owner.len()))
            .field("tweak", &"<redacted>")
            .field("blinding", &"<redacted>")
            .field("dyn_memo_head_34", &format!("<{}B>", self.dyn_memo_head_34.len()))
            .field("dyn_mask_72", &"<redacted>")
            .field("dynamic_memo_input_106", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiInspectedBearerNote {
    pub status: FfiBearerNoteStatus,
    pub network: FfiBearerNetwork,
    pub pool_id: u32,
    pub lane_id: u8,
    pub leaf_index: u64,
    pub global_leaf_index: u64,
    pub mint: Vec<u8>,
    pub mint_b58: String,
    pub amount: u64,
    pub payment_id: Vec<u8>,
    pub payment_id_display: Option<String>,
    pub is_dynamic: bool,
    pub stealth_owner: Vec<u8>,
    pub commitment: Vec<u8>,
    pub nullifier: Vec<u8>,
    pub nullifier_pda: String,
    pub tweak: Vec<u8>,
    pub blinding: Vec<u8>,
}

impl std::fmt::Debug for FfiInspectedBearerNote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiInspectedBearerNote")
            .field("status", &self.status)
            .field("network", &self.network)
            .field("pool_id", &self.pool_id)
            .field("lane_id", &self.lane_id)
            .field("leaf_index", &self.leaf_index)
            .field("mint_b58", &self.mint_b58)
            .field("amount", &self.amount)
            .field("payment_id_display", &self.payment_id_display)
            .field("is_dynamic", &self.is_dynamic)
            .field("nullifier_pda", &self.nullifier_pda)
            .field("tweak", &"<redacted>")
            .field("blinding", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiBearerInspectPagePlan {
    pub subtree_page_seq: u64,
    pub memo_page_seq: u64,
    pub target_subtree_pda: String,
    pub target_memo_pda: String,
    pub addresses: Vec<String>,
    pub target_subtree_index: u32,
    pub target_memo_index: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiBearerInspectNullifierPlan {
    pub target_nullifier_pda: String,
    pub addresses: Vec<String>,
    pub target_nullifier_index: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiRecoveredBearerLocator {
    pub lane_id: u8,
    pub leaf_index: u64,
    pub mint: Vec<u8>,
    pub amount: u64,
    pub commitment: Vec<u8>,
    pub nullifier: Vec<u8>,
    pub payment_id: Vec<u8>,
    pub is_dynamic: bool,
}

#[uniffi::export]
pub fn derive_bearer_seed_ffi(
    master_seed: Vec<u8>,
    bearer_index: u32,
) -> Result<Vec<u8>, AudrenFfiError> {
    let seed = Zeroizing::new(master_seed);
    let arr = Zeroizing::new(to_arr::<32>(&seed, "master_seed")?);
    let out = rust_derive_bearer_seed(&arr, bearer_index)?;
    Ok(out.to_vec())
}

#[uniffi::export]
pub fn derive_bearer_keys_ffi(secret: Vec<u8>) -> Result<FfiAudrenKeys, AudrenFfiError> {
    let sec = Zeroizing::new(secret);
    let arr = Zeroizing::new(to_arr::<32>(&sec, "secret")?);
    let keys = rust_derive_bearer_keys(&arr)?;
    let addr = keys.address().encode()?;
    Ok(FfiAudrenKeys {
        spend_sk: fr_to_be_bytes(&keys.spend_sk).to_vec(),
        spend_pk: fr_to_be_bytes(&keys.spend_pk).to_vec(),
        nk: fr_to_be_bytes(&keys.nk).to_vec(),
        view_sk: keys.view_sk.to_vec(),
        view_pk: keys.view_pk.to_vec(),
        address: addr,
    })
}

#[uniffi::export]
pub fn prepare_bearer_note_ffi(
    secret: Vec<u8>,
    rand_32: Vec<u8>,
    amount: u64,
    mint_bytes: Vec<u8>,
    payment_id: Option<Vec<u8>>,
) -> Result<FfiPreparedBearerNote, AudrenFfiError> {
    let sec = Zeroizing::new(secret);
    let r = Zeroizing::new(rand_32);
    let sec_arr = Zeroizing::new(to_arr::<32>(&sec, "secret")?);
    let rand_arr = Zeroizing::new(to_arr::<32>(&r, "rand_32")?);
    let mint_arr = to_arr::<32>(&mint_bytes, "mint_bytes")?;
    let mut pid = [0u8; MEMO_PAYMENT_ID_LEN];
    if let Some(raw_pid) = payment_id {
        if raw_pid.len() > MEMO_PAYMENT_ID_LEN {
            return Err(AudrenFfiError::InvalidInput {
                reason: format!(
                    "payment_id length ({}) exceeds {MEMO_PAYMENT_ID_LEN} bytes",
                    raw_pid.len()
                ),
            });
        }
        pid[..raw_pid.len()].copy_from_slice(&raw_pid);
    }
    let prep = rust_prepare_bearer_note(&sec_arr, *rand_arr, amount, &mint_arr, pid)?;
    Ok(FfiPreparedBearerNote {
        stealth_owner: fr_to_be_bytes(&prep.stealth_owner).to_vec(),
        tweak: fr_to_be_bytes(&prep.tweak).to_vec(),
        blinding: fr_to_be_bytes(&prep.blinding).to_vec(),
        commitment: fr_to_be_bytes(&prep.commitment).to_vec(),
        memo_106: prep.memo_106.to_vec(),
        amount: prep.amount,
        mint: prep.mint.to_vec(),
        payment_id: prep.payment_id.to_vec(),
    })
}

#[uniffi::export]
pub fn prepare_dynamic_bearer_deposit_ffi(
    secret: Vec<u8>,
    rand_32: Vec<u8>,
) -> Result<FfiPreparedDynamicBearerDeposit, AudrenFfiError> {
    let sec = Zeroizing::new(secret);
    let r = Zeroizing::new(rand_32);
    let sec_arr = Zeroizing::new(to_arr::<32>(&sec, "secret")?);
    let rand_arr = Zeroizing::new(to_arr::<32>(&r, "rand_32")?);
    let prep = rust_prepare_dynamic_bearer_deposit(&sec_arr, *rand_arr)?;
    Ok(FfiPreparedDynamicBearerDeposit {
        stealth_owner: fr_to_be_bytes(&prep.stealth_owner).to_vec(),
        tweak: fr_to_be_bytes(&prep.tweak).to_vec(),
        blinding: fr_to_be_bytes(&prep.blinding).to_vec(),
        dyn_memo_head_34: prep.dyn_memo_head_34.to_vec(),
        dyn_mask_72: prep.dyn_mask_72.to_vec(),
        dynamic_memo_input_106: prep.dynamic_memo_input_106.to_vec(),
    })
}

#[uniffi::export]
pub fn encode_bearer_note_ffi(params: FfiEncodeBearerNoteParams) -> Result<String, AudrenFfiError> {
    let sec = Zeroizing::new(params.secret);
    let sec_arr = Zeroizing::new(to_arr::<32>(&sec, "secret")?);
    Ok(rust_encode_bearer_note(&RustEncodeBearerNoteParams {
        network: params.network.into(),
        pool_id: params.pool_id,
        lane_id: params.lane_id,
        leaf_index: params.leaf_index,
        secret: *sec_arr,
    })?)
}

#[uniffi::export]
pub fn build_bearer_claim_uri_ffi(
    token: String,
    base_url: Option<String>,
) -> Result<String, AudrenFfiError> {
    Ok(rust_build_bearer_claim_uri(&token, base_url.as_deref())?)
}

#[uniffi::export]
pub fn decode_bearer_note_ffi(input: String) -> Result<FfiDecodedBearerNote, AudrenFfiError> {
    let dec = rust_decode_bearer_note(&input)?;
    Ok(FfiDecodedBearerNote {
        token: dec.token.clone(),
        version: dec.version,
        network: dec.network.into(),
        pool_id: dec.pool_id,
        lane_id: dec.lane_id,
        leaf_index: dec.leaf_index,
        secret: dec.secret.to_vec(),
    })
}

#[uniffi::export]
pub fn is_valid_bearer_note_ffi(input: String) -> bool {
    rust_is_valid_bearer_note(&input)
}

#[uniffi::export]
pub fn plan_bearer_inspect_pages_ffi(
    input: String,
    program_id: Option<String>,
    strict_privacy: bool,
    active_lanes_hint: Option<u8>,
) -> Result<FfiBearerInspectPagePlan, AudrenFfiError> {
    let dec = rust_decode_bearer_note(&input)?;
    let prog = match program_id.as_deref() {
        Some(p) => Some(parse_addr(p, "program_id")?),
        None => None,
    };
    let plan = rust_plan_bearer_inspect_pages(&dec, prog.as_ref(), strict_privacy, active_lanes_hint)?;
    Ok(FfiBearerInspectPagePlan {
        subtree_page_seq: plan.subtree_page_seq,
        memo_page_seq: plan.memo_page_seq,
        target_subtree_pda: plan.target_subtree_pda.to_string(),
        target_memo_pda: plan.target_memo_pda.to_string(),
        addresses: plan.addresses,
        target_subtree_index: plan.target_subtree_index as u32,
        target_memo_index: plan.target_memo_index as u32,
    })
}

#[uniffi::export]
pub fn plan_bearer_inspect_nullifiers_ffi(
    input: String,
    nullifier: Vec<u8>,
    program_id: Option<String>,
    strict_privacy: bool,
    decoy_count: Option<u32>,
) -> Result<FfiBearerInspectNullifierPlan, AudrenFfiError> {
    let dec = rust_decode_bearer_note(&input)?;
    let nf = to_arr::<32>(&nullifier, "nullifier")?;
    let prog = match program_id.as_deref() {
        Some(p) => Some(parse_addr(p, "program_id")?),
        None => None,
    };
    let plan = rust_plan_bearer_inspect_nullifiers(
        &dec,
        &nf,
        prog.as_ref(),
        strict_privacy,
        decoy_count.map(|c| c as usize),
    )?;
    Ok(FfiBearerInspectNullifierPlan {
        target_nullifier_pda: plan.target_nullifier_pda.to_string(),
        addresses: plan.addresses,
        target_nullifier_index: plan.target_nullifier_index as u32,
    })
}

#[uniffi::export]
pub fn verify_bearer_note_from_accounts_ffi(
    input: String,
    subtree_page_data: Vec<u8>,
    memo_page_data: Vec<u8>,
    nullifier_account_exists: bool,
    program_id: Option<String>,
) -> Result<FfiInspectedBearerNote, AudrenFfiError> {
    let dec = rust_decode_bearer_note(&input)?;
    let prog = match program_id.as_deref() {
        Some(p) => Some(parse_addr(p, "program_id")?),
        None => None,
    };
    let insp = rust_verify_bearer_note_from_accounts(
        &dec,
        &subtree_page_data,
        &memo_page_data,
        nullifier_account_exists,
        prog.as_ref(),
    )?;
    Ok(FfiInspectedBearerNote {
        status: match insp.status {
            RustBearerNoteStatus::Unclaimed => FfiBearerNoteStatus::Unclaimed,
            RustBearerNoteStatus::Spent => FfiBearerNoteStatus::Spent,
        },
        network: insp.network.into(),
        pool_id: insp.pool_id,
        lane_id: insp.lane_id,
        leaf_index: insp.leaf_index,
        global_leaf_index: insp.global_leaf_index,
        mint: insp.mint.to_vec(),
        mint_b58: insp.mint_b58.clone(),
        amount: insp.amount,
        payment_id: insp.payment_id.to_vec(),
        payment_id_display: insp.payment_id_display.clone(),
        is_dynamic: insp.is_dynamic,
        stealth_owner: insp.stealth_owner.to_vec(),
        commitment: insp.commitment.to_vec(),
        nullifier: insp.nullifier.to_vec(),
        nullifier_pda: insp.nullifier_pda.to_string(),
        tweak: fr_to_be_bytes(&insp.tweak).to_vec(),
        blinding: fr_to_be_bytes(&insp.blinding).to_vec(),
    })
}

#[uniffi::export]
pub fn scan_pages_for_bearer_secret_ffi(
    secret: Vec<u8>,
    pool_id: u32,
    lane_id: u8,
    subtree_page_data: Vec<u8>,
    memo_page_data: Vec<u8>,
) -> Result<Option<FfiRecoveredBearerLocator>, AudrenFfiError> {
    let sec = Zeroizing::new(secret);
    let sec_arr = Zeroizing::new(to_arr::<32>(&sec, "secret")?);
    let found = rust_scan_pages_for_bearer_secret(
        &sec_arr,
        pool_id,
        lane_id,
        &subtree_page_data,
        &memo_page_data,
    )?;
    Ok(found.map(|r| FfiRecoveredBearerLocator {
        lane_id: r.lane_id,
        leaf_index: r.leaf_index,
        mint: r.mint.to_vec(),
        amount: r.amount,
        commitment: r.commitment.to_vec(),
        nullifier: r.nullifier.to_vec(),
        payment_id: r.payment_id.to_vec(),
        is_dynamic: r.is_dynamic,
    }))
}
