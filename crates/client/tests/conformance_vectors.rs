//! Canonical Cross-Language Conformance Vector Suite for Audren v1 (`spec/test-vectors.json`).
//!
//! Verified byte-for-byte on every CI run by:
//! - Rust (`audren-client`)
//! - Native FFI (`audren-ffi`)
//! - TypeScript (`@audren-xyz/sdk` + `@audren-xyz/sdk/prover` WASM)
//! - Swift (`AudrenSDK`)
//! - Kotlin (`xyz.audren.sdk`)
//!
//! Regenerate intentionally after any protocol change with:
//! `AUDREN_REGEN_VECTORS=1 cargo test -p audren-client --test conformance_vectors`

use std::path::PathBuf;

use ark_bn254::Fr;
use audren_client::{
    audren_circuits::{
        joinsplit::{JoinSplit4AryCircuit, JoinSplitInputWitness, JoinSplitOutputWitness},
        merkle::{
            build_historical_witness_4ary, compute_subtree_256_root, compute_super_root_4ary,
            zero_hashes_4ary, MerklePath4Ary,
        },
        note::{
            compute_note_commitment, compute_real_nullifier, derive_asset_id,
            derive_stealth_owner,
        },
        poseidon::{fr_to_be_bytes, poseidon2, poseidon4, poseidon5},
    },
    audren_core::{
        instruction::{
            ASSET_MODE_PRIVATE, ASSET_MODE_PUBLIC, DEPOSIT_FLAG_DYNAMIC_MEMO,
            DEPOSIT_FLAG_SEPARATE_RENT_PAYER, OPEN_PAGE_KIND_MEMO, PAUSE_HARD_FREEZE, PAUSE_OPEN,
            PAUSE_SOFT, TAG_ARCHIVE_ROOT, TAG_INIT_ROOT_HISTORY, TAG_TRIP_SOUNDNESS_CANARY,
            VK_ID_DEFAULT,
        },
        layout::{
            CP_OFF_ARCHIVED_SLOT, CP_OFF_BUMP, CP_OFF_MAGIC, CP_OFF_POOL_ID, CP_OFF_RING_KIND,
            CP_OFF_ROOT_SLOT, CP_OFF_SUPER_ROOT, CP_OFF_VERSION, GlobalRootHistory, PoolGuardian,
            PoolState, RootCheckpoint, VaultGuard, DYN_MEMO_HEAD_LEN, DYN_MEMO_MAGIC,
            GD_OFF_AUTHORITY_EPOCH, GD_OFF_BUMP, GD_OFF_GUARDIAN, GD_OFF_MAGIC, GD_OFF_POOL_ID,
            GD_OFF_VERSION, GUARDIAN_LEN, GUARDIAN_MAGIC, MEMO_CT_LEN, MEMO_ENTRY_WIRE_LEN,
            MEMO_MAGIC, MEMO_NOTES_PER_PAGE, MEMO_PAGE_LEN, MEMO_VERSION_V1, MM_OFF_CIPHERTEXTS,
            MM_OFF_COUNT, MM_OFF_EPHEMERAL_PKS, MM_OFF_LANE_ID, MM_OFF_MAGIC, MM_OFF_PAGE_SEQ,
            MM_OFF_POOL_ID, MM_OFF_VIEW_TAGS, PL_OFF_ACTIVE_LANES,
            PL_OFF_AUTHORITY, PL_OFF_AUTHORITY_EPOCH, PL_OFF_BUMP, PL_OFF_MAGIC,
            PL_OFF_NF_RENT_FEE, PL_OFF_NOTE_RENT_FEE, PL_OFF_PAUSED, PL_OFF_PENDING_AUTHORITY,
            PL_OFF_POOL_ID, PL_OFF_RESERVED_24, PL_OFF_ROOT_EPOCH_INTERVAL,
            PL_OFF_VAULT_AUTH_BUMP, PL_OFF_VERSION, POOL_MAGIC, POOL_STATE_LEN,
            ROOT_CHECKPOINT_LEN, ROOT_CHECKPOINT_MAGIC, ROOTS_MAGIC, ROOT_HISTORY_LEN,
            RT_OFF_BUMP, RT_OFF_EPOCH_COUNT, RT_OFF_EPOCH_CURSOR, RT_OFF_EPOCH_INTERVAL,
            RT_OFF_EPOCH_RING, RT_OFF_GROUP_ROOTS, RT_OFF_LATEST_LANE_COUNTS,
            RT_OFF_LATEST_LANE_ROOTS, RT_OFF_LATEST_SLOT, RT_OFF_LATEST_SUPER_ROOT, RT_OFF_MAGIC,
            RT_OFF_POOL_ID, RT_OFF_SAME_SLOT_BUMPED, RT_OFF_SLOT_COUNT, RT_OFF_SLOT_CURSOR,
            RT_OFF_SLOT_RING, RT_OFF_STABLE_EPOCH_ID, RT_OFF_STABLE_LANE_COUNTS,
            RT_OFF_STABLE_LANE_ROOTS, RT_OFF_STABLE_SLOT, RT_OFF_STABLE_SUPER_ROOT,
            RT_OFF_VERSION, SB_OFF_COUNT, SB_OFF_LANE_ID, SB_OFF_LEAVES, SB_OFF_MAGIC,
            SB_OFF_PAGE_SEQ, SB_OFF_POOL_ID, SUBTREE_LEAVES, SUBTREE_MAGIC,
            SUBTREE_PAGE_LEN, VAULT_GUARD_LEN, VAULT_GUARD_MAGIC, VG_OFF_BUMP, VG_OFF_ENABLED,
            VG_OFF_LAST_SLOT, VG_OFF_MAGIC, VG_OFF_MAX_OUTFLOW, VG_OFF_MAX_SINGLE_TX, VG_OFF_MINT,
            VG_OFF_POOL_ID, VG_OFF_USED_OUTFLOW, VG_OFF_VERSION, VG_OFF_WINDOW_SLOTS,
        },
        AudrenError, AUDREN_PROGRAM_ID, CU_LIMIT_ARCHIVE_ROOT, DEFAULT_ROOT_EPOCH_INTERVAL,
        EPOCH_RING_LEN, NUM_LANES, PROTOCOL_VERSION, ROOT_RING_EPOCH, SLOT_RING_LEN,
        TOKEN_2022_PROGRAM_ID, WSOL_MINT,
    },
    balance_proof::{
        compute_balance_proof_ctx_hash, decode_balance_proof_header, encode_balance_proof_header,
        prove_threshold_balance, verify_threshold_balance_proof_crypto,
        verify_threshold_balance_proof_on_chain,
        verify_threshold_balance_proof_on_chain_at_slot,
        verify_threshold_balance_proof_on_chain_with_checkpoints, BalanceProofVerifyExpectation,
        RootVerificationSource, ThresholdBalanceProof, ThresholdSubProofWitnessInput,
    },
    bearer::{
        build_bearer_claim_uri, decode_bearer_note, derive_bearer_keys, derive_bearer_seed,
        encode_bearer_note, is_valid_bearer_note, plan_bearer_inspect_nullifiers,
        plan_bearer_inspect_pages, prepare_bearer_note, prepare_dynamic_bearer_deposit,
        scan_pages_for_bearer_secret, verify_bearer_note_from_accounts, BearerNetwork,
        BearerNoteStatus, EncodeBearerNoteParams,
    },
    instructions::{
        build_archive_root, build_deposit_with_options, build_open_page, compute_exec_ctx_hash,
        compute_soundness_canary_public_input, compute_transact_ctx_hash, AudrenAccountMeta,
    },
    keys::{
        build_audren_payment_uri, check_memo_view_tag, derive_decoy_key, derive_self_memo_key,
        encode_payment_id_utf8, encrypt_note_memo, encrypt_note_memo_with_payment_id,
        encrypt_self_note_memo_with_payment_id, is_valid_audren_address,
        parse_audren_payment_uri, prepare_dynamic_deposit_for_recipient, prepare_dynamic_note_memo,
        prepare_dynamic_self_note_memo, try_decrypt_and_verify_memo_entry, AudrenAddress,
        AudrenKeys, AudrenPaymentUriParams, SelectiveDisclosureProof,
    },
    pda::{
        derive_escrow_pda, derive_guardian_pda, derive_lane_pda, derive_lane_rent_pda,
        derive_memo_pda, derive_nf_page_pda, derive_nullifier_pda, derive_pool_pda,
        derive_root_checkpoint_pda, derive_roots_pda, derive_subroot_pda, derive_subtree_pda,
        derive_unwrap_pda, derive_vault_auth_pda, derive_vault_guard_pda,
    },
    prover::AudrenProver,
    store::OwnedNote,
};
use rand::{rngs::StdRng, SeedableRng};
use serde::{Deserialize, Serialize};
use solana_address::Address;

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// RFC 7748 Curve25519 low-order point of order 8.
const ORDER_8_EPK: [u8; 32] = [
    0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
    0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
];

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct KeyVector {
    seed_hex: String,
    spend_sk_hex: String,
    spend_pk_hex: String,
    nk_hex: String,
    view_sk_hex: String,
    view_pk_hex: String,
    address: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct DefiSessionVector {
    session_index: u32,
    secret_seed_hex: String,
    pubkey_b58: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct PdaEntry {
    address: String,
    bump: u8,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct PdaVectors {
    pool_id: u32,
    lane_id: u8,
    page_seq: u64,
    shard_id: u8,
    nullifier_hex: String,
    pool: PdaEntry,
    vault_auth: PdaEntry,
    lane: PdaEntry,
    lane_rent: PdaEntry,
    subtree: PdaEntry,
    subroot: PdaEntry,
    memo: PdaEntry,
    nf_page: PdaEntry,
    roots: PdaEntry,
    nullifier: PdaEntry,
    escrow: PdaEntry,
    unwrap: PdaEntry,
    guardian: PdaEntry,
    vault_guard_wsol: PdaEntry,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct PoseidonVectors {
    poseidon2_1_2_hex: String,
    poseidon4_zeros_hex: String,
    poseidon5_note_hex: String,
    zero_hash_level18_hex: String,
    zero_hash_level19_hex: String,
    zero_hash_level20_hex: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct AssetIdVectors {
    wsol_asset_id_hex: String,
    usdc_mint_b58: String,
    usdc_asset_id_hex: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct MemoVector {
    eph_secret_hex: String,
    amount: u64,
    mint_hex: String,
    payment_id_hex: String,
    tweak_hex: String,
    blinding_hex: String,
    stealth_owner_hex: String,
    commitment_hex: String,
    memo_106_hex: String,
    dyn_eph_secret_hex: String,
    dyn_tweak_hex: String,
    dyn_blinding_hex: String,
    dyn_head_34_hex: String,
    dyn_mask_72_hex: String,
    dyn_amount: u64,
    dyn_mint_hex: String,
    dyn_commitment_hex: String,
    dyn_stamped_memo_106_hex: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct LowOrderX25519Vectors {
    all_zero_epk_hex: String,
    order_8_epk_hex: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct CtxHashVectors {
    transact_private_ctx_hash_hex: String,
    transact_wsol_unwrap_ctx_hash_hex: String,
    exec_fee_on_output_ctx_hash_hex: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct Groth16Vector {
    vk_id: u8,
    super_root_hex: String,
    out0_stealth_owner_hex: String,
    out1_stealth_owner_hex: String,
    nf0_hex: String,
    nf1_hex: String,
    cm0_hex: String,
    cm1_hex: String,
    cm2_hex: String,
    public_input_hash_hex: String,
    proof_192_hex: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct PoolStateVector {
    raw_hex: String,
    pool_id: u32,
    active_lanes: u8,
    root_epoch_interval: u64,
    note_rent_fee: u64,
    nf_rent_fee: u64,
    paused: u8,
    pending_authority_b58: String,
    authority_epoch: u32,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct SelfMemoVector {
    self_memo_key_hex: String,
    decoy_key_hex: String,
    ephemeral_seed_hex: String,
    amount: u64,
    mint_hex: String,
    payment_id_hex: String,
    tweak_hex: String,
    blinding_hex: String,
    stealth_owner_hex: String,
    commitment_hex: String,
    memo_106_hex: String,
    dyn_ephemeral_seed_hex: String,
    dyn_tweak_hex: String,
    dyn_blinding_hex: String,
    dyn_head_34_hex: String,
    dyn_mask_72_hex: String,
    dyn_amount: u64,
    dyn_mint_hex: String,
    dyn_commitment_hex: String,
    dyn_stamped_memo_106_hex: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct BlastRadiusVector {
    pause_open: u8,
    pause_soft: u8,
    pause_hard_freeze: u8,
    tag_trip_soundness_canary: u8,
    err_outflow_cap_exceeded: u32,
    soundness_canary_public_input_hex: String,
    guardian_raw_hex: String,
    guardian_b58: String,
    guardian_bump: u8,
    guardian_authority_epoch: u32,
    vault_guard_raw_hex: String,
    vault_guard_bump: u8,
    vault_guard_enabled: bool,
    vault_guard_max_outflow: u64,
    vault_guard_window_slots: u64,
    vault_guard_used_outflow: u64,
    vault_guard_last_slot: u64,
    vault_guard_max_single_tx: u64,
    vault_guard_eval_slot: u64,
    vault_guard_eval_amount: u64,
    vault_guard_expected_decayed_used: u64,
    vault_guard_expected_new_used: u64,
    vault_guard_expected_new_slot: u64,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct RootHistoryVector {
    raw_hex: String,
    account_len: usize,
    magic: String,
    slot_ring_len: usize,
    epoch_ring_len: usize,
    default_epoch_interval: u64,
    tag_init_root_history: u8,
    err_invalid_root_ring: u32,
    err_root_index_out_of_bounds: u32,
    err_root_history_mismatch: u32,
    pool_id: u32,
    bump: u8,
    slot_cursor: u16,
    epoch_cursor: u16,
    slot_count: u16,
    epoch_count: u16,
    latest_slot: u64,
    stable_epoch_id: u64,
    stable_slot: u64,
    epoch_interval: u64,
    latest_super_root_hex: String,
    stable_super_root_hex: String,
    lane2_leaf_count: u64,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct BalanceProofVector {
    ctx_hash_hex: String,
    verifier_domain: String,
    challenge_hex: String,
    expires_at_unix: u64,
    min_threshold: u64,
    header_b64url: String,
    proof: ThresholdBalanceProof,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct RootCheckpointVector {
    tag_archive_root: u8,
    cu_limit_archive_root: u32,
    deposit_flag_separate_rent_payer: u8,
    deposit_flag_dynamic_memo: u8,
    account_len: usize,
    magic: String,
    pda: PdaEntry,
    raw_hex: String,
    pool_id: u32,
    ring_kind: u8,
    super_root_hex: String,
    root_slot: u64,
    archived_slot: u64,
    archive_root_ix_hex: String,
    open_page_ix_hex: String,
    deposit_sep_dyn_ix_hex: String,
    dynamic_deposit_recipient_address: String,
    dynamic_deposit_eph_secret_hex: String,
    dynamic_deposit_stealth_owner_hex: String,
    dynamic_deposit_blinding_hex: String,
    dynamic_deposit_memo_input_106_hex: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct PaymentUriVector {
    address: String,
    mint_b58: String,
    amount: u64,
    payment_id_hex: String,
    payment_id_display: String,
    label: String,
    canonical_uri: String,
    edge_0x_payment_id_hex: String,
    edge_0x_payment_id_display: String,
    edge_0x_uri: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct BearerVector {
    master_seed_hex: String,
    bearer_index: u32,
    secret_hex: String,
    keys: KeyVector,
    network: String,
    pool_id: u32,
    lane_id: u8,
    leaf_index: u64,
    global_leaf_index: u64,
    token: String,
    claim_uri: String,
    web_claim_uri: String,
    rand_32_hex: String,
    amount: u64,
    mint_hex: String,
    mint_b58: String,
    payment_id_hex: String,
    payment_id_display: String,
    stealth_owner_hex: String,
    tweak_hex: String,
    blinding_hex: String,
    commitment_hex: String,
    memo_106_hex: String,
    dyn_rand_32_hex: String,
    dyn_stealth_owner_hex: String,
    dyn_tweak_hex: String,
    dyn_blinding_hex: String,
    dyn_memo_head_34_hex: String,
    dyn_mask_72_hex: String,
    dynamic_memo_input_106_hex: String,
    nullifier_hex: String,
    nullifier_pda: String,
    strict_page_addresses: Vec<String>,
    strict_target_subtree_index: usize,
    strict_target_memo_index: usize,
    fast_page_addresses: Vec<String>,
    strict_nullifier_addresses: Vec<String>,
    strict_target_nullifier_index: usize,
    fast_nullifier_addresses: Vec<String>,
    invalid_tokens: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct ConformanceVectors {
    protocol_version: u8,
    program_id: String,
    alice: KeyVector,
    alice_sub1: KeyVector,
    bob: KeyVector,
    defi_session_0: DefiSessionVector,
    defi_session_3: DefiSessionVector,
    poseidon: PoseidonVectors,
    asset_ids: AssetIdVectors,
    pdas: PdaVectors,
    memo: MemoVector,
    self_memo: SelfMemoVector,
    low_order_x25519: LowOrderX25519Vectors,
    selective_disclosure: SelectiveDisclosureProof,
    balance_proof: BalanceProofVector,
    ctx_hashes: CtxHashVectors,
    groth16: Groth16Vector,
    pool_state: PoolStateVector,
    blast_radius: BlastRadiusVector,
    root_history: RootHistoryVector,
    root_checkpoint: RootCheckpointVector,
    payment_uri: PaymentUriVector,
    bearer: BearerVector,
}

fn key_vec(seed: [u8; 32], keys: &AudrenKeys) -> KeyVector {
    KeyVector {
        seed_hex: to_hex(&seed),
        spend_sk_hex: to_hex(&fr_to_be_bytes(&keys.spend_sk)),
        spend_pk_hex: to_hex(&fr_to_be_bytes(&keys.spend_pk)),
        nk_hex: to_hex(&fr_to_be_bytes(&keys.nk)),
        view_sk_hex: to_hex(&keys.view_sk),
        view_pk_hex: to_hex(&keys.view_pk),
        address: keys.address().encode().unwrap(),
    }
}

fn build_canonical_vectors() -> ConformanceVectors {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let alice_seed = [0x11u8; 32];
    let bob_seed = [0x22u8; 32];
    let alice = AudrenKeys::from_seed(&alice_seed);
    let alice_sub1 = AudrenKeys::from_seed_subaccount(&alice_seed, 1);
    let bob = AudrenKeys::from_seed(&bob_seed);

    let alice_addr_str = alice.address().encode().unwrap();
    assert_eq!(alice_addr_str.len(), 114, "BIP-350 Bech32m aud1 address must be 114 chars");
    let decoded_addr = AudrenAddress::decode(&alice_addr_str).unwrap();
    assert_eq!(decoded_addr, alice.address());
    assert_eq!(
        AudrenAddress::decode(&alice_addr_str.to_ascii_uppercase()).unwrap(),
        alice.address()
    );

    let sess0 = AudrenKeys::derive_defi_session_keypair(&alice_seed, 0);
    let sess3 = AudrenKeys::derive_defi_session_keypair(&alice_seed, 3);

    let usdc_addr: Address = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
        .parse()
        .unwrap();
    let usdc_mint = usdc_addr.to_bytes();

    let wsol_asset = derive_asset_id(&WSOL_MINT);
    let usdc_asset = derive_asset_id(&usdc_mint);

    // Versioned 106 B static memo (72 B AEAD ciphertext + 34 B header AAD + 14 B payment_id)
    let eph_secret = [0x33u8; 32];
    let amount = 1_500_000u64;
    let payment_id: [u8; 14] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    let (tw, bl, memo_106) =
        encrypt_note_memo_with_payment_id(&alice.view_pk, eph_secret, amount, &WSOL_MINT, payment_id)
            .expect("valid view_pk");
    let stealth = derive_stealth_owner(alice.spend_pk, tw);
    let cm = compute_note_commitment(stealth, wsol_asset, amount, bl);
    let cm_be = fr_to_be_bytes(&cm);
    let fvk = alice.full_viewing_key();
    let vt = [memo_106[0], memo_106[1]];
    let epk: [u8; 32] = memo_106[2..34].try_into().unwrap();
    let ct: [u8; MEMO_CT_LEN] = memo_106[34..MEMO_ENTRY_WIRE_LEN].try_into().unwrap();
    let dec = try_decrypt_and_verify_memo_entry(&fvk, vt, &epk, &ct, &cm_be)
        .expect("FVK memo decrypt + commitment verify");
    assert_eq!(dec.amount, amount);
    assert_eq!(dec.mint, WSOL_MINT);
    assert_eq!(dec.memo_version, MEMO_VERSION_V1);
    assert_eq!(dec.memo_flags, 0);
    assert_eq!(dec.payment_id, payment_id);
    assert!(!dec.is_dynamic);

    // Tampering with AAD view_tag or epk MUST fail decryption
    let bad_vt = [vt[0] ^ 0x01, vt[1]];
    assert!(try_decrypt_and_verify_memo_entry(&fvk, bad_vt, &epk, &ct, &cm_be).is_none());

    // Low-order X25519 points MUST be rejected everywhere
    let zero_epk = [0u8; 32];
    for low_epk in [&zero_epk, &ORDER_8_EPK] {
        assert!(encrypt_note_memo(low_epk, eph_secret, amount, &WSOL_MINT).is_err());
        assert!(prepare_dynamic_note_memo(low_epk, eph_secret).is_err());
        assert!(!check_memo_view_tag(&fvk, [0, 0], low_epk));
        assert!(try_decrypt_and_verify_memo_entry(&fvk, [0, 0], low_epk, &ct, &cm_be).is_none());
    }

    // Domain-separated 72 B dynamic note memo (`AUD1DYN1 || actual_out || mint || [0; 24]`)
    let dyn_eph_secret = [0x44u8; 32];
    let dyn_amount = 425_000_000u64;
    let (dyn_tw, dyn_bl, dyn_head, dyn_mask) =
        prepare_dynamic_note_memo(&bob.view_pk, dyn_eph_secret).expect("valid bob view_pk");
    let dyn_stealth = derive_stealth_owner(bob.spend_pk, dyn_tw);
    let dyn_cm = compute_note_commitment(dyn_stealth, wsol_asset, dyn_amount, dyn_bl);
    let dyn_cm_be = fr_to_be_bytes(&dyn_cm);
    let mut dyn_plain = [0u8; MEMO_CT_LEN];
    dyn_plain[0..8].copy_from_slice(&DYN_MEMO_MAGIC);
    dyn_plain[8..16].copy_from_slice(&dyn_amount.to_le_bytes());
    dyn_plain[16..48].copy_from_slice(&WSOL_MINT);
    let mut dyn_stamped = [0u8; MEMO_ENTRY_WIRE_LEN];
    dyn_stamped[0..DYN_MEMO_HEAD_LEN].copy_from_slice(&dyn_head);
    for i in 0..MEMO_CT_LEN {
        dyn_stamped[DYN_MEMO_HEAD_LEN + i] = dyn_plain[i] ^ dyn_mask[i];
    }
    let bob_fvk = bob.full_viewing_key();
    let dvt = [dyn_stamped[0], dyn_stamped[1]];
    let depk: [u8; 32] = dyn_stamped[2..34].try_into().unwrap();
    let dct: [u8; MEMO_CT_LEN] = dyn_stamped[34..MEMO_ENTRY_WIRE_LEN].try_into().unwrap();
    let ddec = try_decrypt_and_verify_memo_entry(&bob_fvk, dvt, &depk, &dct, &dyn_cm_be)
        .expect("Bob FVK dynamic swap memo decrypt + commitment verify");
    assert!(ddec.is_dynamic);
    assert_eq!(ddec.amount, dyn_amount);
    assert_eq!(ddec.mint, WSOL_MINT);

    // Track 2: Symmetric PQ-safe self-memos & nk-rooted HRW decoy key (Alice -> Alice)
    let self_memo_key = derive_self_memo_key(&fvk.nk).expect("valid alice nk");
    let decoy_key = derive_decoy_key(&fvk.nk).expect("valid alice nk");
    let self_eph_seed = [0x61u8; 32];
    let self_amount = 2_250_000u64;
    let self_payment_id: [u8; 14] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0, 0, 0, 0, 0, 0, 0];
    let (self_tw, self_bl, self_memo_106) = encrypt_self_note_memo_with_payment_id(
        &fvk.nk,
        self_eph_seed,
        self_amount,
        &WSOL_MINT,
        self_payment_id,
    )
    .expect("valid self memo");
    let self_stealth = derive_stealth_owner(alice.spend_pk, self_tw);
    let self_cm_be = fr_to_be_bytes(&compute_note_commitment(
        self_stealth,
        wsol_asset,
        self_amount,
        self_bl,
    ));
    let svt = [self_memo_106[0], self_memo_106[1]];
    let sepk: [u8; 32] = self_memo_106[2..34].try_into().unwrap();
    let sct: [u8; MEMO_CT_LEN] = self_memo_106[34..MEMO_ENTRY_WIRE_LEN].try_into().unwrap();
    assert!(check_memo_view_tag(&fvk, svt, &sepk));
    let sdec = try_decrypt_and_verify_memo_entry(&fvk, svt, &sepk, &sct, &self_cm_be)
        .expect("Alice FVK symmetric self-memo decrypt + commitment verify");
    assert_eq!(sdec.amount, self_amount);
    assert_eq!(sdec.mint, WSOL_MINT);
    assert_eq!(sdec.payment_id, self_payment_id);
    assert!(!sdec.is_dynamic);

    let self_dyn_eph_seed = [0x62u8; 32];
    let self_dyn_amount = 510_000_000u64;
    let (self_dyn_tw, self_dyn_bl, self_dyn_head, self_dyn_mask) =
        prepare_dynamic_self_note_memo(&fvk.nk, self_dyn_eph_seed).expect("valid self dynamic");
    let self_dyn_stealth = derive_stealth_owner(alice.spend_pk, self_dyn_tw);
    let self_dyn_cm_be = fr_to_be_bytes(&compute_note_commitment(
        self_dyn_stealth,
        wsol_asset,
        self_dyn_amount,
        self_dyn_bl,
    ));
    let mut self_dyn_plain = [0u8; MEMO_CT_LEN];
    self_dyn_plain[0..8].copy_from_slice(&DYN_MEMO_MAGIC);
    self_dyn_plain[8..16].copy_from_slice(&self_dyn_amount.to_le_bytes());
    self_dyn_plain[16..48].copy_from_slice(&WSOL_MINT);
    let mut self_dyn_stamped = [0u8; MEMO_ENTRY_WIRE_LEN];
    self_dyn_stamped[0..DYN_MEMO_HEAD_LEN].copy_from_slice(&self_dyn_head);
    for i in 0..MEMO_CT_LEN {
        self_dyn_stamped[DYN_MEMO_HEAD_LEN + i] = self_dyn_plain[i] ^ self_dyn_mask[i];
    }
    let sdvt = [self_dyn_stamped[0], self_dyn_stamped[1]];
    let sdepk: [u8; 32] = self_dyn_stamped[2..34].try_into().unwrap();
    let sdct: [u8; MEMO_CT_LEN] = self_dyn_stamped[34..MEMO_ENTRY_WIRE_LEN].try_into().unwrap();
    let sddec = try_decrypt_and_verify_memo_entry(&fvk, sdvt, &sdepk, &sdct, &self_dyn_cm_be)
        .expect("Alice FVK dynamic self-memo decrypt + commitment verify");
    assert!(sddec.is_dynamic);
    assert_eq!(sddec.amount, self_dyn_amount);
    assert_eq!(sddec.mint, WSOL_MINT);

    // Selective disclosure proof
    let sd = SelectiveDisclosureProof {
        pool_id: 0,
        lane_id: 2,
        leaf_index: 5,
        stealth_owner: fr_to_be_bytes(&stealth),
        mint: WSOL_MINT,
        amount,
        blinding: fr_to_be_bytes(&bl),
        commitment: cm_be,
    };
    assert!(sd.verify_against_leaf(&cm_be));

    // All 14 canonical v1 PDAs
    let nf_sample = fr_to_be_bytes(&compute_real_nullifier(alice.nk, cm, (2u64 << 36) | 5));
    let mk_pda = |(a, b): (Address, u8)| PdaEntry {
        address: a.to_string(),
        bump: b,
    };
    let pdas = PdaVectors {
        pool_id: 0,
        lane_id: 2,
        page_seq: 7,
        shard_id: 5,
        nullifier_hex: to_hex(&nf_sample),
        pool: mk_pda(derive_pool_pda(&program_id, 0)),
        vault_auth: mk_pda(derive_vault_auth_pda(&program_id, 0)),
        lane: mk_pda(derive_lane_pda(&program_id, 0, 2)),
        lane_rent: mk_pda(derive_lane_rent_pda(&program_id, 0, 2)),
        subtree: mk_pda(derive_subtree_pda(&program_id, 0, 2, 7)),
        subroot: mk_pda(derive_subroot_pda(&program_id, 0, 2, 7)),
        memo: mk_pda(derive_memo_pda(&program_id, 0, 2, 7)),
        nf_page: mk_pda(derive_nf_page_pda(&program_id, 0, 2, 7)),
        roots: mk_pda(derive_roots_pda(&program_id, 0)),
        nullifier: mk_pda(derive_nullifier_pda(&program_id, 0, &nf_sample)),
        escrow: mk_pda(derive_escrow_pda(&program_id, 0, 5)),
        unwrap: mk_pda(derive_unwrap_pda(&program_id, 0, &nf_sample)),
        guardian: mk_pda(derive_guardian_pda(&program_id, 0)),
        vault_guard_wsol: mk_pda(derive_vault_guard_pda(
            &program_id,
            0,
            &Address::new_from_array(WSOL_MINT),
        )),
    };
    assert_eq!(pdas.roots.address, "249YJTuRtiKAnh346Tc18kF9bHrktdrTzyJMtvUKUgC7");
    assert_eq!(pdas.roots.bump, 254);

    // Context hashes (with vk_id = 0 bound)
    let recip = Address::new_from_array(sess0.pubkey);
    let relayer = Address::new_from_array(sess3.pubkey);
    let ctx_priv = compute_transact_ctx_hash(
        &program_id,
        0,
        VK_ID_DEFAULT,
        2,
        0b111,
        ASSET_MODE_PRIVATE,
        false,
        None,
        None,
        &[0u8; 32],
        0,
        0,
        &memo_106,
    );
    let ctx_wsol = compute_transact_ctx_hash(
        &program_id,
        0,
        VK_ID_DEFAULT,
        2,
        0b000,
        ASSET_MODE_PUBLIC,
        true,
        Some(&recip),
        Some(&relayer),
        &fr_to_be_bytes(&wsol_asset),
        1_000_000_000,
        5_000_000,
        &[],
    );
    let router_prog = Address::new_from_array([0x77u8; 32]);
    let router_accs = vec![
        AudrenAccountMeta::writable(Address::new_from_array([0x88u8; 32]), false),
        AudrenAccountMeta::readonly(Address::new_from_array([0x99u8; 32]), false),
    ];
    let ctx_exec = compute_exec_ctx_hash(
        &program_id,
        0,
        VK_ID_DEFAULT,
        1,
        3,
        0b01,
        true,
        &fr_to_be_bytes(&usdc_asset),
        50_000_000,
        2_000_000,
        Some(&relayer),
        &fr_to_be_bytes(&wsol_asset),
        400_000_000,
        &router_prog,
        &router_accs,
        &[],
        &fr_to_be_bytes(&stealth),
        &fr_to_be_bytes(&bl),
        &dyn_head,
        &dyn_mask,
        &[1, 2, 3, 4],
        &memo_106,
    );

    // Deterministic tree + Groth16 proof vector
    let zeros = zero_hashes_4ary();
    let mut leaves = vec![Fr::from(0u64); 6];
    leaves[5] = cm;
    let sub0 = compute_subtree_256_root(&leaves, 6);
    let mut lroot = sub0;
    for z in zeros.iter().take(18).skip(4) {
        lroot = poseidon4(lroot, *z, *z, *z);
    }
    let mut lane_roots = [zeros[18]; NUM_LANES];
    lane_roots[2] = lroot;
    let super_root = compute_super_root_4ary(&lane_roots);
    let path5 = build_historical_witness_4ary(2, 5, &lane_roots, 6, &[], &leaves, Some(&leaves));
    assert_eq!(path5.compute_root(cm), super_root);

    let out0_stealth = derive_stealth_owner(bob.spend_pk, Fr::from(0x101u64));
    let out1_stealth = derive_stealth_owner(alice.spend_pk, Fr::from(0x102u64));

    let prover = AudrenProver::from_canonical_pk();
    let circuit = JoinSplit4AryCircuit::new_with_options(
        super_root,
        wsol_asset,
        Fr::from(0u64),
        0,
        0,
        ctx_priv,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw,
                asset_id: wsol_asset,
                amount,
                blinding: bl,
                is_dummy: false,
                merkle_path: path5.clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: wsol_asset,
                amount: 0,
                blinding: Fr::from(0x5555u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: out0_stealth,
                asset_id: wsol_asset,
                amount: 1_000_000,
                blinding: Fr::from(0x201u64),
            },
            JoinSplitOutputWitness {
                stealth_owner: out1_stealth,
                asset_id: wsol_asset,
                amount: 500_000,
                blinding: Fr::from(0x202u64),
            },
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(0x203u64)),
        ],
    );
    let bundle = prover.prove_with_seed(circuit, [0x99u8; 32]);

    // Synthetic v1.3.0 PoolState (128 B) & GlobalRootHistory (10,216 B) raw bytes
    let (_, pool_bump) = derive_pool_pda(&program_id, 0);
    let (_, va_bump) = derive_vault_auth_pda(&program_id, 0);
    let mut pool_raw = [0u8; POOL_STATE_LEN];
    pool_raw[PL_OFF_MAGIC..PL_OFF_MAGIC + 8].copy_from_slice(&POOL_MAGIC);
    pool_raw[PL_OFF_VERSION] = PROTOCOL_VERSION;
    pool_raw[PL_OFF_BUMP] = pool_bump;
    pool_raw[PL_OFF_PAUSED] = 0;
    pool_raw[PL_OFF_ACTIVE_LANES] = 4;
    pool_raw[PL_OFF_POOL_ID..PL_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
    pool_raw[PL_OFF_ROOT_EPOCH_INTERVAL..PL_OFF_ROOT_EPOCH_INTERVAL + 8]
        .copy_from_slice(&DEFAULT_ROOT_EPOCH_INTERVAL.to_le_bytes());
    pool_raw[PL_OFF_RESERVED_24..PL_OFF_RESERVED_24 + 8].fill(0);
    pool_raw[PL_OFF_AUTHORITY..PL_OFF_AUTHORITY + 32].copy_from_slice(&sess0.pubkey);
    pool_raw[PL_OFF_VAULT_AUTH_BUMP] = va_bump;
    pool_raw[PL_OFF_NOTE_RENT_FEE..PL_OFF_NOTE_RENT_FEE + 8]
        .copy_from_slice(&1_500_000u64.to_le_bytes());
    pool_raw[PL_OFF_NF_RENT_FEE..PL_OFF_NF_RENT_FEE + 8]
        .copy_from_slice(&500_000u64.to_le_bytes());
    pool_raw[PL_OFF_PENDING_AUTHORITY..PL_OFF_PENDING_AUTHORITY + 32]
        .copy_from_slice(&sess3.pubkey);
    let authority_epoch = 3u32;
    pool_raw[PL_OFF_AUTHORITY_EPOCH..PL_OFF_AUTHORITY_EPOCH + 4]
        .copy_from_slice(&authority_epoch.to_le_bytes());
    let decoded_pool = PoolState::decode(&pool_raw).unwrap();
    assert_eq!(decoded_pool.active_lanes, 4);
    assert_eq!(decoded_pool.root_epoch_interval, DEFAULT_ROOT_EPOCH_INTERVAL);
    assert_eq!(decoded_pool.pending_authority, sess3.pubkey);
    assert_eq!(decoded_pool.authority_epoch, authority_epoch);

    // Track 1: PoolGuardian (64 B), VaultGuard (96 B), and Soundness Canary public input
    let (_, guardian_bump) = derive_guardian_pda(&program_id, 0);
    let mut guardian_raw = [0u8; GUARDIAN_LEN];
    guardian_raw[GD_OFF_MAGIC..GD_OFF_MAGIC + 8].copy_from_slice(&GUARDIAN_MAGIC);
    guardian_raw[GD_OFF_VERSION] = PROTOCOL_VERSION;
    guardian_raw[GD_OFF_BUMP] = guardian_bump;
    guardian_raw[GD_OFF_POOL_ID..GD_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
    guardian_raw[GD_OFF_GUARDIAN..GD_OFF_GUARDIAN + 32].copy_from_slice(&sess3.pubkey);
    guardian_raw[GD_OFF_AUTHORITY_EPOCH..GD_OFF_AUTHORITY_EPOCH + 4]
        .copy_from_slice(&authority_epoch.to_le_bytes());
    let decoded_guardian = PoolGuardian::decode(&guardian_raw).expect("valid PoolGuardian");
    assert_eq!(decoded_guardian.guardian, sess3.pubkey);
    assert_eq!(decoded_guardian.authority_epoch, authority_epoch);

    let (_, vg_bump) = derive_vault_guard_pda(&program_id, 0, &Address::new_from_array(WSOL_MINT));
    let vg_max_outflow = 10_000_000_000u64;
    let vg_window_slots = 150u64;
    let vg_used_outflow = 4_000_000_000u64;
    let vg_last_slot = 1_000u64;
    let vg_max_single_tx = 6_000_000_000u64;
    let mut vg_raw = [0u8; VAULT_GUARD_LEN];
    vg_raw[VG_OFF_MAGIC..VG_OFF_MAGIC + 8].copy_from_slice(&VAULT_GUARD_MAGIC);
    vg_raw[VG_OFF_VERSION] = PROTOCOL_VERSION;
    vg_raw[VG_OFF_BUMP] = vg_bump;
    vg_raw[VG_OFF_ENABLED] = 1;
    vg_raw[VG_OFF_POOL_ID..VG_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
    vg_raw[VG_OFF_MINT..VG_OFF_MINT + 32].copy_from_slice(&WSOL_MINT);
    vg_raw[VG_OFF_MAX_OUTFLOW..VG_OFF_MAX_OUTFLOW + 8]
        .copy_from_slice(&vg_max_outflow.to_le_bytes());
    vg_raw[VG_OFF_WINDOW_SLOTS..VG_OFF_WINDOW_SLOTS + 8]
        .copy_from_slice(&vg_window_slots.to_le_bytes());
    vg_raw[VG_OFF_USED_OUTFLOW..VG_OFF_USED_OUTFLOW + 8]
        .copy_from_slice(&vg_used_outflow.to_le_bytes());
    vg_raw[VG_OFF_LAST_SLOT..VG_OFF_LAST_SLOT + 8].copy_from_slice(&vg_last_slot.to_le_bytes());
    vg_raw[VG_OFF_MAX_SINGLE_TX..VG_OFF_MAX_SINGLE_TX + 8]
        .copy_from_slice(&vg_max_single_tx.to_le_bytes());
    let decoded_vg = VaultGuard::decode(&vg_raw).expect("valid VaultGuard");
    assert_eq!(decoded_vg.max_single_tx, vg_max_single_tx);
    let vg_eval_slot = 1_017u64;
    let vg_eval_amount = 5_000_000_000u64;
    let vg_decayed_used = decoded_vg.decayed_used(vg_eval_slot);
    let (vg_new_used, vg_new_slot) = decoded_vg
        .evaluate_outflow(vg_eval_amount, vg_eval_slot)
        .expect("outflow within rolling window");
    let canary_pi = compute_soundness_canary_public_input(&program_id, 0, VK_ID_DEFAULT);

    let (_, roots_bump) = derive_roots_pda(&program_id, 0);
    let snap_slot = 104u64;
    let stable_epoch_id = snap_slot / DEFAULT_ROOT_EPOCH_INTERVAL;
    let super_root_be = fr_to_be_bytes(&super_root);
    let mut rh_raw = vec![0u8; ROOT_HISTORY_LEN];
    rh_raw[RT_OFF_MAGIC..RT_OFF_MAGIC + 8].copy_from_slice(&ROOTS_MAGIC);
    rh_raw[RT_OFF_VERSION] = PROTOCOL_VERSION;
    rh_raw[RT_OFF_BUMP] = roots_bump;
    rh_raw[RT_OFF_SLOT_CURSOR..RT_OFF_SLOT_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
    rh_raw[RT_OFF_POOL_ID..RT_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
    rh_raw[RT_OFF_EPOCH_CURSOR..RT_OFF_EPOCH_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
    rh_raw[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    rh_raw[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    rh_raw[RT_OFF_SAME_SLOT_BUMPED] = 0;
    rh_raw[RT_OFF_LATEST_SLOT..RT_OFF_LATEST_SLOT + 8].copy_from_slice(&snap_slot.to_le_bytes());
    rh_raw[RT_OFF_STABLE_EPOCH_ID..RT_OFF_STABLE_EPOCH_ID + 8]
        .copy_from_slice(&stable_epoch_id.to_le_bytes());
    rh_raw[RT_OFF_STABLE_SLOT..RT_OFF_STABLE_SLOT + 8].copy_from_slice(&snap_slot.to_le_bytes());
    rh_raw[RT_OFF_EPOCH_INTERVAL..RT_OFF_EPOCH_INTERVAL + 8]
        .copy_from_slice(&DEFAULT_ROOT_EPOCH_INTERVAL.to_le_bytes());
    for g in 0..4 {
        let gr = poseidon4(
            lane_roots[g * 4],
            lane_roots[g * 4 + 1],
            lane_roots[g * 4 + 2],
            lane_roots[g * 4 + 3],
        );
        rh_raw[RT_OFF_GROUP_ROOTS + g * 32..RT_OFF_GROUP_ROOTS + (g + 1) * 32]
            .copy_from_slice(&fr_to_be_bytes(&gr));
    }
    rh_raw[RT_OFF_LATEST_SUPER_ROOT..RT_OFF_LATEST_SUPER_ROOT + 32]
        .copy_from_slice(&super_root_be);
    rh_raw[RT_OFF_STABLE_SUPER_ROOT..RT_OFF_STABLE_SUPER_ROOT + 32]
        .copy_from_slice(&super_root_be);
    for l in 0..NUM_LANES {
        let lr_be = fr_to_be_bytes(&lane_roots[l]);
        rh_raw[RT_OFF_LATEST_LANE_ROOTS + l * 32..RT_OFF_LATEST_LANE_ROOTS + (l + 1) * 32]
            .copy_from_slice(&lr_be);
        rh_raw[RT_OFF_STABLE_LANE_ROOTS + l * 32..RT_OFF_STABLE_LANE_ROOTS + (l + 1) * 32]
            .copy_from_slice(&lr_be);
    }
    rh_raw[RT_OFF_LATEST_LANE_COUNTS + 2 * 8..RT_OFF_LATEST_LANE_COUNTS + 3 * 8]
        .copy_from_slice(&6u64.to_le_bytes());
    rh_raw[RT_OFF_STABLE_LANE_COUNTS + 2 * 8..RT_OFF_STABLE_LANE_COUNTS + 3 * 8]
        .copy_from_slice(&6u64.to_le_bytes());
    rh_raw[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 32].copy_from_slice(&super_root_be);
    rh_raw[RT_OFF_SLOT_RING + 32..RT_OFF_SLOT_RING + 40].copy_from_slice(&snap_slot.to_le_bytes());
    rh_raw[RT_OFF_EPOCH_RING..RT_OFF_EPOCH_RING + 32].copy_from_slice(&super_root_be);
    rh_raw[RT_OFF_EPOCH_RING + 32..RT_OFF_EPOCH_RING + 40]
        .copy_from_slice(&snap_slot.to_le_bytes());
    let decoded_rh = GlobalRootHistory::decode(&rh_raw).expect("valid GlobalRootHistory");
    let chosen = decoded_rh
        .select_snapshot_for_notes(&[(2, 5)])
        .expect("lane 2 leaf 5 covered");
    assert_eq!(chosen.ring_kind, ROOT_RING_EPOCH);
    assert_eq!(chosen.ring_idx, 0);
    assert_eq!(chosen.super_root, super_root_be);

    // Mode 3: Live ZK Proof of Holdings (`audren-balance-proof/v1`) proving >= 1,000,000 lamports
    // from Alice's 1,500,000-lamport note at (lane 2, leaf 5) against `rh_raw` epoch_ring[0].
    let bp_domain = "audren.xyz";
    let bp_challenge = [0xC3u8; 32];
    let bp_expires = 2_000_000_000u64;
    let bp_threshold = 1_000_000u64;
    let bp_ctx_hash = compute_balance_proof_ctx_hash(
        &AUDREN_PROGRAM_ID,
        0,
        VK_ID_DEFAULT,
        &WSOL_MINT,
        bp_threshold,
        bp_threshold,
        0,
        1,
        bp_domain,
        &bp_challenge,
        bp_expires,
    )
    .unwrap();
    let alice_owned_note = OwnedNote {
        pool_id: 0,
        lane_id: 2,
        leaf_index: 5,
        global_leaf_index: (2u64 << 36) | 5,
        mint: WSOL_MINT,
        amount,
        tweak: fr_to_be_bytes(&tw),
        blinding: fr_to_be_bytes(&bl),
        stealth_owner: fr_to_be_bytes(&stealth),
        commitment: cm_be,
        nullifier: fr_to_be_bytes(&compute_real_nullifier(alice.nk, cm, (2u64 << 36) | 5)),
        payment_id,
        is_dynamic: false,
        spent: false,
        frozen_intra_siblings: None,
        frozen_intra_positions: None,
    };
    let mut bp_rng = StdRng::seed_from_u64(0x4155_4452_454E_0003);
    let bp_proof = prove_threshold_balance(
        &prover,
        &alice,
        &AUDREN_PROGRAM_ID,
        0,
        &WSOL_MINT,
        bp_threshold,
        bp_domain,
        bp_challenge,
        bp_expires,
        false,
        &[ThresholdSubProofWitnessInput {
            notes: vec![alice_owned_note],
            merkle_paths: vec![path5.clone()],
            sub_threshold: bp_threshold,
            super_root: super_root_be,
            root_ring_kind: ROOT_RING_EPOCH,
            root_ring_idx: 0,
        }],
        &mut bp_rng,
    )
    .expect("canonical Mode 3 balance proof");
    let mut bp_exp =
        BalanceProofVerifyExpectation::new(WSOL_MINT, bp_threshold, bp_domain, bp_challenge);
    bp_exp.now_unix = Some(1_900_000_000);
    bp_exp.require_expiry = true;
    verify_threshold_balance_proof_crypto(&bp_proof, &bp_exp).unwrap();
    verify_threshold_balance_proof_on_chain(&bp_proof, &bp_exp, &rh_raw, &[false, false], None)
        .unwrap();
    verify_threshold_balance_proof_on_chain_at_slot(
        &bp_proof,
        &bp_exp,
        &rh_raw,
        &[false, false],
        Some(snap_slot),
        Some(0),
    )
    .unwrap();
    let bp_header = encode_balance_proof_header(&bp_proof).unwrap();
    assert_eq!(decode_balance_proof_header(&bp_header).unwrap(), bp_proof);

    // v1.7.0 RootCheckpoint + ArchiveRoot + SeparateRentPayer/DynamicMemo wire conformance vector
    let (cp_pda_addr, cp_bump) = derive_root_checkpoint_pda(&program_id, 0, &super_root_be);
    let cp_archived_slot = snap_slot + 42;
    let mut cp_raw = [0u8; ROOT_CHECKPOINT_LEN];
    cp_raw[CP_OFF_MAGIC..CP_OFF_MAGIC + 8].copy_from_slice(&ROOT_CHECKPOINT_MAGIC);
    cp_raw[CP_OFF_VERSION] = PROTOCOL_VERSION;
    cp_raw[CP_OFF_BUMP] = cp_bump;
    cp_raw[CP_OFF_RING_KIND] = ROOT_RING_EPOCH;
    cp_raw[CP_OFF_POOL_ID..CP_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
    cp_raw[CP_OFF_SUPER_ROOT..CP_OFF_SUPER_ROOT + 32].copy_from_slice(&super_root_be);
    cp_raw[CP_OFF_ROOT_SLOT..CP_OFF_ROOT_SLOT + 8].copy_from_slice(&snap_slot.to_le_bytes());
    cp_raw[CP_OFF_ARCHIVED_SLOT..CP_OFF_ARCHIVED_SLOT + 8]
        .copy_from_slice(&cp_archived_slot.to_le_bytes());
    let cp_dec = RootCheckpoint::decode(&cp_raw).expect("decode canonical RootCheckpoint");
    assert_eq!(cp_dec.pool_id, 0);
    assert_eq!(cp_dec.bump, cp_bump);
    assert_eq!(cp_dec.super_root, super_root_be);
    assert_eq!(cp_dec.root_slot, snap_slot);
    assert_eq!(cp_dec.archived_slot, cp_archived_slot);

    // Also verify Mode 3 checkpoint-only verification against the canonical RootCheckpoint!
    let cp_verified = verify_threshold_balance_proof_on_chain_with_checkpoints(
        &bp_proof,
        &bp_exp,
        None,
        &[Some(&cp_raw)],
        &[false, false],
        Some(cp_archived_slot),
        Some(100),
    )
    .expect("checkpoint-only Mode 3 verification");
    assert_eq!(cp_verified.roots[0].source, RootVerificationSource::Checkpoint);
    assert_eq!(cp_verified.roots[0].archived_slot, Some(cp_archived_slot));

    let bob_addr_str = bob.address().encode().unwrap();
    let dyn_dep_eph = [0x95u8; 32];
    let dyn_dep = prepare_dynamic_deposit_for_recipient(&bob_addr_str, dyn_dep_eph).unwrap();
    let archive_ix = build_archive_root(
        program_id,
        Address::new_from_array(sess0.pubkey),
        0,
        ROOT_RING_EPOCH,
        0,
        &super_root_be,
    );
    let open_page_ix = build_open_page(
        program_id,
        Address::new_from_array(sess0.pubkey),
        OPEN_PAGE_KIND_MEMO,
        0,
        2,
        7,
        500_000,
    );
    let dep_sep_dyn_ix = build_deposit_with_options(
        program_id,
        Address::new_from_array(sess0.pubkey),
        0,
        usdc_addr,
        Address::new_from_array(sess3.pubkey),
        derive_vault_auth_pda(&program_id, 0).0,
        Address::new_from_array(TOKEN_2022_PROGRAM_ID),
        2,
        1,
        0,
        3,
        None,
        None,
        false,
        false,
        1_000_000,
        dyn_dep.stealth_owner,
        dyn_dep.blinding,
        &dyn_dep.dynamic_memo_input_106,
        Some(Address::new_from_array(sess3.pubkey)),
        true,
        &[],
    );
    assert!(!dep_sep_dyn_ix.accounts[0].is_writable && dep_sep_dyn_ix.accounts[0].is_signer);
    assert_eq!(
        dep_sep_dyn_ix.data[6],
        DEPOSIT_FLAG_SEPARATE_RENT_PAYER | DEPOSIT_FLAG_DYNAMIC_MEMO
    );

    ConformanceVectors {
        protocol_version: PROTOCOL_VERSION,
        program_id: program_id.to_string(),
        alice: key_vec(alice_seed, &alice),
        alice_sub1: key_vec(alice_seed, &alice_sub1),
        bob: key_vec(bob_seed, &bob),
        defi_session_0: DefiSessionVector {
            session_index: 0,
            secret_seed_hex: to_hex(&sess0.secret_seed),
            pubkey_b58: Address::new_from_array(sess0.pubkey).to_string(),
        },
        defi_session_3: DefiSessionVector {
            session_index: 3,
            secret_seed_hex: to_hex(&sess3.secret_seed),
            pubkey_b58: Address::new_from_array(sess3.pubkey).to_string(),
        },
        poseidon: PoseidonVectors {
            poseidon2_1_2_hex: to_hex(&fr_to_be_bytes(&poseidon2(Fr::from(1u64), Fr::from(2u64)))),
            poseidon4_zeros_hex: to_hex(&fr_to_be_bytes(&poseidon4(
                Fr::from(0u64),
                Fr::from(0u64),
                Fr::from(0u64),
                Fr::from(0u64),
            ))),
            poseidon5_note_hex: to_hex(&fr_to_be_bytes(&poseidon5(
                Fr::from(3u64),
                stealth,
                wsol_asset,
                Fr::from(amount),
                bl,
            ))),
            zero_hash_level18_hex: to_hex(&fr_to_be_bytes(&zeros[18])),
            zero_hash_level19_hex: to_hex(&fr_to_be_bytes(&zeros[19])),
            zero_hash_level20_hex: to_hex(&fr_to_be_bytes(&zeros[20])),
        },
        asset_ids: AssetIdVectors {
            wsol_asset_id_hex: to_hex(&fr_to_be_bytes(&wsol_asset)),
            usdc_mint_b58: usdc_addr.to_string(),
            usdc_asset_id_hex: to_hex(&fr_to_be_bytes(&usdc_asset)),
        },
        pdas,
        memo: MemoVector {
            eph_secret_hex: to_hex(&eph_secret),
            amount,
            mint_hex: to_hex(&WSOL_MINT),
            payment_id_hex: to_hex(&payment_id),
            tweak_hex: to_hex(&fr_to_be_bytes(&tw)),
            blinding_hex: to_hex(&fr_to_be_bytes(&bl)),
            stealth_owner_hex: to_hex(&fr_to_be_bytes(&stealth)),
            commitment_hex: to_hex(&cm_be),
            memo_106_hex: to_hex(&memo_106),
            dyn_eph_secret_hex: to_hex(&dyn_eph_secret),
            dyn_tweak_hex: to_hex(&fr_to_be_bytes(&dyn_tw)),
            dyn_blinding_hex: to_hex(&fr_to_be_bytes(&dyn_bl)),
            dyn_head_34_hex: to_hex(&dyn_head),
            dyn_mask_72_hex: to_hex(&dyn_mask),
            dyn_amount,
            dyn_mint_hex: to_hex(&WSOL_MINT),
            dyn_commitment_hex: to_hex(&dyn_cm_be),
            dyn_stamped_memo_106_hex: to_hex(&dyn_stamped),
        },
        self_memo: SelfMemoVector {
            self_memo_key_hex: to_hex(&*self_memo_key),
            decoy_key_hex: to_hex(&*decoy_key),
            ephemeral_seed_hex: to_hex(&self_eph_seed),
            amount: self_amount,
            mint_hex: to_hex(&WSOL_MINT),
            payment_id_hex: to_hex(&self_payment_id),
            tweak_hex: to_hex(&fr_to_be_bytes(&self_tw)),
            blinding_hex: to_hex(&fr_to_be_bytes(&self_bl)),
            stealth_owner_hex: to_hex(&fr_to_be_bytes(&self_stealth)),
            commitment_hex: to_hex(&self_cm_be),
            memo_106_hex: to_hex(&self_memo_106),
            dyn_ephemeral_seed_hex: to_hex(&self_dyn_eph_seed),
            dyn_tweak_hex: to_hex(&fr_to_be_bytes(&self_dyn_tw)),
            dyn_blinding_hex: to_hex(&fr_to_be_bytes(&self_dyn_bl)),
            dyn_head_34_hex: to_hex(&self_dyn_head),
            dyn_mask_72_hex: to_hex(&self_dyn_mask),
            dyn_amount: self_dyn_amount,
            dyn_mint_hex: to_hex(&WSOL_MINT),
            dyn_commitment_hex: to_hex(&self_dyn_cm_be),
            dyn_stamped_memo_106_hex: to_hex(&self_dyn_stamped),
        },
        low_order_x25519: LowOrderX25519Vectors {
            all_zero_epk_hex: to_hex(&zero_epk),
            order_8_epk_hex: to_hex(&ORDER_8_EPK),
        },
        selective_disclosure: sd,
        balance_proof: BalanceProofVector {
            ctx_hash_hex: to_hex(&bp_ctx_hash),
            verifier_domain: bp_domain.to_string(),
            challenge_hex: to_hex(&bp_challenge),
            expires_at_unix: bp_expires,
            min_threshold: bp_threshold,
            header_b64url: bp_header,
            proof: bp_proof,
        },
        ctx_hashes: CtxHashVectors {
            transact_private_ctx_hash_hex: to_hex(&fr_to_be_bytes(&ctx_priv)),
            transact_wsol_unwrap_ctx_hash_hex: to_hex(&fr_to_be_bytes(&ctx_wsol)),
            exec_fee_on_output_ctx_hash_hex: to_hex(&fr_to_be_bytes(&ctx_exec)),
        },
        groth16: Groth16Vector {
            vk_id: VK_ID_DEFAULT,
            super_root_hex: to_hex(&fr_to_be_bytes(&super_root)),
            out0_stealth_owner_hex: to_hex(&fr_to_be_bytes(&out0_stealth)),
            out1_stealth_owner_hex: to_hex(&fr_to_be_bytes(&out1_stealth)),
            nf0_hex: to_hex(&bundle.nf0),
            nf1_hex: to_hex(&bundle.nf1),
            cm0_hex: to_hex(&bundle.cm0),
            cm1_hex: to_hex(&bundle.cm1),
            cm2_hex: to_hex(&bundle.cm2),
            public_input_hash_hex: to_hex(&bundle.public_input_hash),
            proof_192_hex: to_hex(&bundle.proof_192),
        },
        pool_state: PoolStateVector {
            raw_hex: to_hex(&pool_raw),
            pool_id: 0,
            active_lanes: 4,
            root_epoch_interval: DEFAULT_ROOT_EPOCH_INTERVAL,
            note_rent_fee: 1_500_000,
            nf_rent_fee: 500_000,
            paused: PAUSE_OPEN,
            pending_authority_b58: Address::new_from_array(sess3.pubkey).to_string(),
            authority_epoch,
        },
        blast_radius: BlastRadiusVector {
            pause_open: PAUSE_OPEN,
            pause_soft: PAUSE_SOFT,
            pause_hard_freeze: PAUSE_HARD_FREEZE,
            tag_trip_soundness_canary: TAG_TRIP_SOUNDNESS_CANARY,
            err_outflow_cap_exceeded: AudrenError::OutflowCapExceeded as u32,
            soundness_canary_public_input_hex: to_hex(&canary_pi),
            guardian_raw_hex: to_hex(&guardian_raw),
            guardian_b58: Address::new_from_array(sess3.pubkey).to_string(),
            guardian_bump,
            guardian_authority_epoch: authority_epoch,
            vault_guard_raw_hex: to_hex(&vg_raw),
            vault_guard_bump: vg_bump,
            vault_guard_enabled: true,
            vault_guard_max_outflow: vg_max_outflow,
            vault_guard_window_slots: vg_window_slots,
            vault_guard_used_outflow: vg_used_outflow,
            vault_guard_last_slot: vg_last_slot,
            vault_guard_max_single_tx: vg_max_single_tx,
            vault_guard_eval_slot: vg_eval_slot,
            vault_guard_eval_amount: vg_eval_amount,
            vault_guard_expected_decayed_used: vg_decayed_used,
            vault_guard_expected_new_used: vg_new_used,
            vault_guard_expected_new_slot: vg_new_slot,
        },
        root_history: RootHistoryVector {
            raw_hex: to_hex(&rh_raw),
            account_len: ROOT_HISTORY_LEN,
            magic: std::str::from_utf8(&ROOTS_MAGIC).unwrap().to_string(),
            slot_ring_len: SLOT_RING_LEN,
            epoch_ring_len: EPOCH_RING_LEN,
            default_epoch_interval: DEFAULT_ROOT_EPOCH_INTERVAL,
            tag_init_root_history: TAG_INIT_ROOT_HISTORY,
            err_invalid_root_ring: AudrenError::InvalidRootRing as u32,
            err_root_index_out_of_bounds: AudrenError::RootIndexOutOfBounds as u32,
            err_root_history_mismatch: AudrenError::RootHistoryMismatch as u32,
            pool_id: 0,
            bump: roots_bump,
            slot_cursor: 0,
            epoch_cursor: 0,
            slot_count: 1,
            epoch_count: 1,
            latest_slot: snap_slot,
            stable_epoch_id,
            stable_slot: snap_slot,
            epoch_interval: DEFAULT_ROOT_EPOCH_INTERVAL,
            latest_super_root_hex: to_hex(&super_root_be),
            stable_super_root_hex: to_hex(&super_root_be),
            lane2_leaf_count: 6,
        },
        root_checkpoint: RootCheckpointVector {
            tag_archive_root: TAG_ARCHIVE_ROOT,
            cu_limit_archive_root: CU_LIMIT_ARCHIVE_ROOT,
            deposit_flag_separate_rent_payer: DEPOSIT_FLAG_SEPARATE_RENT_PAYER,
            deposit_flag_dynamic_memo: DEPOSIT_FLAG_DYNAMIC_MEMO,
            account_len: ROOT_CHECKPOINT_LEN,
            magic: std::str::from_utf8(&ROOT_CHECKPOINT_MAGIC).unwrap().to_string(),
            pda: PdaEntry {
                address: cp_pda_addr.to_string(),
                bump: cp_bump,
            },
            raw_hex: to_hex(&cp_raw),
            pool_id: 0,
            ring_kind: ROOT_RING_EPOCH,
            super_root_hex: to_hex(&super_root_be),
            root_slot: snap_slot,
            archived_slot: cp_archived_slot,
            archive_root_ix_hex: to_hex(&archive_ix.data),
            open_page_ix_hex: to_hex(&open_page_ix.data),
            deposit_sep_dyn_ix_hex: to_hex(&dep_sep_dyn_ix.data),
            dynamic_deposit_recipient_address: bob_addr_str.clone(),
            dynamic_deposit_eph_secret_hex: to_hex(&dyn_dep_eph),
            dynamic_deposit_stealth_owner_hex: to_hex(&fr_to_be_bytes(&dyn_dep.stealth_owner)),
            dynamic_deposit_blinding_hex: to_hex(&fr_to_be_bytes(&dyn_dep.blinding)),
            dynamic_deposit_memo_input_106_hex: to_hex(&dyn_dep.dynamic_memo_input_106),
        },
        payment_uri: {
            assert!(is_valid_audren_address(&bob_addr_str));
            assert!(!is_valid_audren_address("not-an-aud1-address"));
            let inv_pid = encode_payment_id_utf8("INV-2026-0042").unwrap();
            let canonical_uri = build_audren_payment_uri(&AudrenPaymentUriParams {
                address: bob_addr_str.clone(),
                mint: Some(WSOL_MINT),
                amount: Some(500_000_000),
                payment_id: Some(inv_pid),
                label: Some("Acme Coffee".to_string()),
            })
            .unwrap();
            let parsed_canon = parse_audren_payment_uri(&canonical_uri).unwrap();
            assert_eq!(parsed_canon.address, bob_addr_str);
            assert_eq!(parsed_canon.mint, Some(WSOL_MINT));
            assert_eq!(parsed_canon.amount, Some(500_000_000));
            assert_eq!(parsed_canon.payment_id, Some(inv_pid));
            assert_eq!(
                parsed_canon.payment_id_display.as_deref(),
                Some("INV-2026-0042")
            );
            assert_eq!(parsed_canon.label.as_deref(), Some("Acme Coffee"));

            let edge_pid = encode_payment_id_utf8("0xAlice").unwrap();
            let edge_uri = build_audren_payment_uri(&AudrenPaymentUriParams {
                address: bob_addr_str.clone(),
                mint: None,
                amount: None,
                payment_id: Some(edge_pid),
                label: None,
            })
            .unwrap();
            let parsed_edge = parse_audren_payment_uri(&edge_uri).unwrap();
            assert_eq!(parsed_edge.payment_id, Some(edge_pid));
            assert_eq!(parsed_edge.payment_id_display.as_deref(), Some("0xAlice"));

            PaymentUriVector {
                address: bob_addr_str,
                mint_b58: Address::new_from_array(WSOL_MINT).to_string(),
                amount: 500_000_000,
                payment_id_hex: to_hex(&inv_pid),
                payment_id_display: "INV-2026-0042".to_string(),
                label: "Acme Coffee".to_string(),
                canonical_uri,
                edge_0x_payment_id_hex: to_hex(&edge_pid),
                edge_0x_payment_id_display: "0xAlice".to_string(),
                edge_0x_uri: edge_uri,
            }
        },
        bearer: {
            let bearer_index = 7u32;
            let secret = derive_bearer_seed(&alice_seed, bearer_index).unwrap();
            let bkeys = derive_bearer_keys(&secret).unwrap();
            let bearer_pool_id = 0u32;
            let bearer_lane_id = 2u8;
            let bearer_leaf_index = 517u64; // subtree seq=2 (slot 5), memo seq=5 (slot 37)
            let bearer_rand = [0x81u8; 32];
            let bearer_dyn_rand = [0x82u8; 32];
            let bearer_amount = 250_000_000u64;
            let bearer_pid = encode_payment_id_utf8("GIFT-77").unwrap();
            let prep = prepare_bearer_note(
                &secret,
                bearer_rand,
                bearer_amount,
                &usdc_mint,
                bearer_pid,
            )
            .unwrap();
            let dyn_prep = prepare_dynamic_bearer_deposit(&secret, bearer_dyn_rand).unwrap();

            let token = encode_bearer_note(&EncodeBearerNoteParams {
                network: BearerNetwork::Mainnet,
                pool_id: bearer_pool_id,
                lane_id: bearer_lane_id,
                leaf_index: bearer_leaf_index,
                secret: *secret,
            })
            .unwrap();
            let claim_uri = build_bearer_claim_uri(&token, None).unwrap();
            let web_claim_uri =
                build_bearer_claim_uri(&token, Some("https://claim.example.org/v1")).unwrap();
            let dec_token = decode_bearer_note(&web_claim_uri).unwrap();
            assert_eq!(dec_token.token, token);
            assert!(is_valid_bearer_note(&token));
            assert!(is_valid_bearer_note(&claim_uri));
            assert!(is_valid_bearer_note(&web_claim_uri));

            // Synthetic SubtreePage (seq=2, slot=5) + MemoPage (seq=5, slot=37)
            let sub_seq = bearer_leaf_index / (SUBTREE_LEAVES as u64);
            let sub_slot = (bearer_leaf_index % (SUBTREE_LEAVES as u64)) as usize;
            let memo_seq = bearer_leaf_index / (MEMO_NOTES_PER_PAGE as u64);
            let memo_slot = (bearer_leaf_index % (MEMO_NOTES_PER_PAGE as u64)) as usize;
            let mut sub_page = vec![0u8; SUBTREE_PAGE_LEN];
            sub_page[SB_OFF_MAGIC..SB_OFF_MAGIC + 8].copy_from_slice(&SUBTREE_MAGIC);
            sub_page[SB_OFF_LANE_ID] = bearer_lane_id;
            sub_page[SB_OFF_COUNT..SB_OFF_COUNT + 2]
                .copy_from_slice(&((sub_slot + 1) as u16).to_le_bytes());
            sub_page[SB_OFF_POOL_ID..SB_OFF_POOL_ID + 4]
                .copy_from_slice(&bearer_pool_id.to_le_bytes());
            sub_page[SB_OFF_PAGE_SEQ..SB_OFF_PAGE_SEQ + 8]
                .copy_from_slice(&sub_seq.to_le_bytes());
            let cm_be = fr_to_be_bytes(&prep.commitment);
            sub_page[SB_OFF_LEAVES + sub_slot * 32..SB_OFF_LEAVES + (sub_slot + 1) * 32]
                .copy_from_slice(&cm_be);

            let mut memo_page = vec![0u8; MEMO_PAGE_LEN];
            memo_page[MM_OFF_MAGIC..MM_OFF_MAGIC + 8].copy_from_slice(&MEMO_MAGIC);
            memo_page[MM_OFF_LANE_ID] = bearer_lane_id;
            memo_page[MM_OFF_COUNT..MM_OFF_COUNT + 2]
                .copy_from_slice(&((memo_slot + 1) as u16).to_le_bytes());
            memo_page[MM_OFF_POOL_ID..MM_OFF_POOL_ID + 4]
                .copy_from_slice(&bearer_pool_id.to_le_bytes());
            memo_page[MM_OFF_PAGE_SEQ..MM_OFF_PAGE_SEQ + 8]
                .copy_from_slice(&memo_seq.to_le_bytes());
            memo_page[MM_OFF_VIEW_TAGS + memo_slot * 2..MM_OFF_VIEW_TAGS + memo_slot * 2 + 2]
                .copy_from_slice(&prep.memo_106[0..2]);
            memo_page[MM_OFF_EPHEMERAL_PKS + memo_slot * 32
                ..MM_OFF_EPHEMERAL_PKS + (memo_slot + 1) * 32]
                .copy_from_slice(&prep.memo_106[2..34]);
            memo_page[MM_OFF_CIPHERTEXTS + memo_slot * MEMO_CT_LEN
                ..MM_OFF_CIPHERTEXTS + (memo_slot + 1) * MEMO_CT_LEN]
                .copy_from_slice(&prep.memo_106[34..MEMO_ENTRY_WIRE_LEN]);

            let inspected = verify_bearer_note_from_accounts(
                &dec_token,
                &sub_page,
                &memo_page,
                false,
                Some(&program_id),
            )
            .unwrap();
            assert_eq!(inspected.status, BearerNoteStatus::Unclaimed);
            assert_eq!(inspected.amount, bearer_amount);
            assert_eq!(inspected.mint, usdc_mint);
            assert_eq!(inspected.payment_id_display.as_deref(), Some("GIFT-77"));

            let recovered = scan_pages_for_bearer_secret(
                &secret,
                bearer_pool_id,
                bearer_lane_id,
                &sub_page,
                &memo_page,
            )
            .unwrap()
            .expect("sender recovery must find leaf 517");
            assert_eq!(recovered.leaf_index, bearer_leaf_index);
            assert_eq!(recovered.nullifier, inspected.nullifier);

            let strict_pages =
                plan_bearer_inspect_pages(&dec_token, Some(&program_id), true, Some(4)).unwrap();
            let fast_pages =
                plan_bearer_inspect_pages(&dec_token, Some(&program_id), false, Some(4)).unwrap();
            let strict_nfs = plan_bearer_inspect_nullifiers(
                &dec_token,
                &inspected.nullifier,
                Some(&program_id),
                true,
                None,
            )
            .unwrap();
            let fast_nfs = plan_bearer_inspect_nullifiers(
                &dec_token,
                &inspected.nullifier,
                Some(&program_id),
                false,
                None,
            )
            .unwrap();

            let invalid_tokens = vec![
                alice_addr_str.clone(),
                format!("https://claim.example.org/?t={token}"),
                format!("https://claim.example.org/{token}"),
                format!("http://evil.example.org/#{token}"),
                format!("audren:claim?foo=bar#{token}"),
                format!("audren:send#{token}"),
                format!("{}A", &token[..token.len() - 1]),
                format!("{token}q"),
            ];
            for bad in &invalid_tokens {
                assert!(!is_valid_bearer_note(bad), "expected invalid bearer token: {bad}");
            }

            BearerVector {
                master_seed_hex: to_hex(&alice_seed),
                bearer_index,
                secret_hex: to_hex(&*secret),
                keys: key_vec(*secret, &bkeys),
                network: "mainnet".to_string(),
                pool_id: bearer_pool_id,
                lane_id: bearer_lane_id,
                leaf_index: bearer_leaf_index,
                global_leaf_index: inspected.global_leaf_index,
                token,
                claim_uri,
                web_claim_uri,
                rand_32_hex: to_hex(&bearer_rand),
                amount: bearer_amount,
                mint_hex: to_hex(&usdc_mint),
                mint_b58: usdc_addr.to_string(),
                payment_id_hex: to_hex(&bearer_pid),
                payment_id_display: "GIFT-77".to_string(),
                stealth_owner_hex: to_hex(&fr_to_be_bytes(&prep.stealth_owner)),
                tweak_hex: to_hex(&fr_to_be_bytes(&prep.tweak)),
                blinding_hex: to_hex(&fr_to_be_bytes(&prep.blinding)),
                commitment_hex: to_hex(&cm_be),
                memo_106_hex: to_hex(&prep.memo_106),
                dyn_rand_32_hex: to_hex(&bearer_dyn_rand),
                dyn_stealth_owner_hex: to_hex(&fr_to_be_bytes(&dyn_prep.stealth_owner)),
                dyn_tweak_hex: to_hex(&fr_to_be_bytes(&dyn_prep.tweak)),
                dyn_blinding_hex: to_hex(&fr_to_be_bytes(&dyn_prep.blinding)),
                dyn_memo_head_34_hex: to_hex(&dyn_prep.dyn_memo_head_34),
                dyn_mask_72_hex: to_hex(&dyn_prep.dyn_mask_72),
                dynamic_memo_input_106_hex: to_hex(&dyn_prep.dynamic_memo_input_106),
                nullifier_hex: to_hex(&inspected.nullifier),
                nullifier_pda: inspected.nullifier_pda.to_string(),
                strict_page_addresses: strict_pages.addresses,
                strict_target_subtree_index: strict_pages.target_subtree_index,
                strict_target_memo_index: strict_pages.target_memo_index,
                fast_page_addresses: fast_pages.addresses,
                strict_nullifier_addresses: strict_nfs.addresses,
                strict_target_nullifier_index: strict_nfs.target_nullifier_index,
                fast_nullifier_addresses: fast_nfs.addresses,
                invalid_tokens,
            }
        },
    }
}

#[test]
fn conformance_vectors_match_spec_file() {
    let spec_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/test-vectors.json");
    let expected = build_canonical_vectors();

    if std::env::var("AUDREN_REGEN_VECTORS").as_deref() == Ok("1") {
        let json = serde_json::to_string_pretty(&expected).unwrap() + "\n";
        std::fs::write(&spec_path, json).expect("write spec/test-vectors.json");
        println!("Regenerated {}", spec_path.display());
        return;
    }

    let raw = std::fs::read_to_string(&spec_path).expect("read spec/test-vectors.json");
    let actual: ConformanceVectors =
        serde_json::from_str(&raw).expect("parse spec/test-vectors.json");
    assert_eq!(actual, expected, "spec/test-vectors.json drifted from audren-client");
}
