//! Canonical Cross-Language Conformance Vector Suite for Audren v2 (`spec/test-vectors.json`).
//!
//! Covers BLS12-381 Poseidon2(t=3), X-Wing (`draft-connolly-cfrg-xwing-kem-11`),
//! dual Bech32m `aud1...` compact + `audpq1...` full addresses, all 18 `audren_pq1_*` PDAs, `AUDQ*` account
//! layouts, `RedundantForest` + `A_global` + SHA-256 frontier, `Transact` (`0x14`) &
//! `ExecViaEscrow` (`0x15`) relayer-safe `ctx_hash`, `TripSoundnessCanary` (`0x18`),
//! `ArchiveRoot` (`0x19`), `audren-bearer/v2` bearer notes, Mode 1 `SelectiveDisclosureProof`,
//! Mode 3 `ThresholdBalanceProof` (`audren-balance-proof/v2`), and a frozen BLS12-381 Groth16
//! `4,457 B` witness ABI + `480 B` prove output!
//!
//! Verified byte-for-byte on every CI run by:
//! - Rust (`audren-client`)
//! - Native FFI (`audren-ffi`)
//! - TypeScript (`@audren-xyz/sdk` + `@audren-xyz/sdk/prover` WASM)
//! - Swift (`AudrenSDK`)
//! - Kotlin (`xyz.audren.sdk`)
//!
//! Regenerate intentionally after any protocol change with:
//! `AUDREN_REGEN_VECTORS=1 cargo test -p audren-client --release --test conformance_vectors`

use std::path::PathBuf;

use ark_bls12_381::Fr;
use audren_client::{
    audren_circuits::{
        encode_joinsplit_witness_bytes,
        joinsplit::{JoinSplitInputWitness, JoinSplitOutputWitness, JoinSplitRedundantForestCircuit},
        load_canonical_joinsplit_keys,
        merkle::RedundantForest,
        note::{
            compute_deposit_bundle, compute_deposit_user_pre, compute_exec_bundle,
            compute_exec_out_pre, compute_exec_pre, compute_exec_rfd_pre, compute_note_commitment,
            compute_pair01_nf, compute_real_nullifier, compute_transact_bundle,
            compute_transact_eff_blinding, derive_asset_id, derive_stealth_owner,
        },
        poseidon::{fr_from_be_bytes_strict, fr_to_be_bytes, poseidon2_hash3},
        solana_export::{compute_a_global_compressed, proof_to_solana_compressed_192},
        try_prove_joinsplit, verify_joinsplit_offchain, CANONICAL_PK_BYTES, CANONICAL_PK_SHA256,
        CANONICAL_PK_UNCOMPRESSED_BYTES, CANONICAL_PK_UNCOMPRESSED_SHA256, PROVE_OUTPUT_BYTES,
        WASM_ABI_VERSION, WITNESS_TOTAL_BYTES,
    },
    audren_core::{
        instruction::{
            ASSET_MODE_PRIVATE, ASSET_MODE_PUBLIC, BUNDLE_KIND_DEPOSIT, BUNDLE_KIND_TRANSACT,
            MEMO_META_FLAG_HAS_KEM, MEMO_META_FLAG_HAS_SIBLING, OPEN_PAGE_KIND_MEMO,
            TAG_ARCHIVE_ROOT, TAG_DEPOSIT, TAG_EXEC_VIA_ESCROW, TAG_INIT_POOL, TAG_OPEN_PAGE,
            TAG_REGISTER_KEM_KEY, TAG_SET_PAUSED, TAG_TRANSACT, TAG_TRIP_SOUNDNESS_CANARY,
            TAG_UPDATE_POOL, VK_ID_DEFAULT,
        },
        layout::{
            BUNDLE_PAGE_LEN, DYN_MEMO_HEAD_LEN, GUARDIAN_LEN, KEM_KEY_REGISTRY_LEN, KEM_PAGE_LEN,
            MEMO_CT_LEN, MEMO_ENTRY_WIRE_LEN, MEMO_META_LEN, MEMO_PAGE_LEN, NF_PAGE_LEN,
            POOL_STATE_LEN, ROOT_CHECKPOINT_LEN, ROOT_HISTORY_LEN, SIBLING_PAGE_LEN,
            SUBROOT_PAGE_LEN, TREE_STATE_LEN, VAULT_GUARD_LEN, MemoMeta,
        },
        AUDREN_PROGRAM_ID, CU_LIMIT_ARCHIVE_ROOT, CU_LIMIT_DEPOSIT, CU_LIMIT_DEPOSIT_HOOK,
        CU_LIMIT_EXEC_VIA_ESCROW_BASE, CU_LIMIT_INIT_POOL, CU_LIMIT_OPEN_PAGE,
        CU_LIMIT_REGISTER_KEM_KEY, CU_LIMIT_ROTATE_VK, CU_LIMIT_TRANSACT_FULL_EXIT,
        CU_LIMIT_TRANSACT_PRIVATE, CU_LIMIT_TRANSACT_WITHDRAW, FOREST_HEIGHT, MAX_BUNDLES,
        PROTOCOL_VERSION, ROOT_RING_EPOCH, ROOT_RING_SLOT, TOTAL_PEAKS, TOTAL_PUBLIC_INPUTS,
        WSOL_MINT, XWING_CT_LEN, XWING_PK_LEN,
    },
    balance_proof::{
        compute_balance_proof_ctx_hash, decode_balance_proof_header,
        derive_gateway_holdings_challenge, encode_balance_proof_header,
        verify_threshold_balance_proof_crypto, BalanceProofVerifyExpectation,
        ThresholdBalanceProof, ThresholdBalanceSubProof,
    },
    bearer::{
        build_bearer_claim_uri, decode_bearer_note, derive_bearer_keys, derive_bearer_seed,
        encode_bearer_note, plan_bearer_inspect_nullifiers, plan_bearer_inspect_pages,
        plan_bearer_inspect_siblings, BearerNetwork, EncodeBearerNoteParams,
    },
    instructions::{
        compute_soundness_canary_ctx, try_build_archive_root, try_build_open_page,
        try_compute_exec_ctx_hash, try_compute_transact_ctx_hash, AudrenAccountMeta,
        ExecCtxWritableAccounts, ExecViaEscrowOptions,
    },
    keys::{
        build_audren_payment_uri, compute_kem_id, compute_kem_key_hash, derive_decoy_key,
        derive_refund_blinding, derive_refund_mask_72, derive_self_memo_key,
        encode_payment_id_utf8, encrypt_note_memo_derand, encrypt_self_note_memo_with_payment_id,
        is_valid_audren_address, parse_audren_payment_uri, prepare_dynamic_note_memo,
        prepare_dynamic_self_note_memo, try_decrypt_memo_entry, AudrenAddress, AudrenFullAddress,
        AudrenKeys, AudrenPaymentUriParams, SelectiveDisclosureProof,
    },
    pda::{
        compute_root_checkpoint_seed_hash, derive_bundle_pda, derive_escrow_pda,
        derive_guardian_pda, derive_kem_key_registry_pda, derive_kem_pda, derive_memo_pda,
        derive_nf_page_pda, derive_nullifier_pda, derive_pool_pda, derive_rent_vault_pda,
        derive_root_checkpoint_pda, derive_roots_pda, derive_sibling_pda, derive_subroot_pda,
        derive_tree_pda, derive_unwrap_pda, derive_vault_auth_pda, derive_vault_guard_pda,
    },
    scanner::try_select_hrw_page_decoys,
    xwing::{xwing_decapsulate, xwing_encapsulate_derand, xwing_public_key_from_seed},
};
use std::collections::BTreeSet;
use rand::{rngs::StdRng, SeedableRng};
use serde::{Deserialize, Serialize};
use solana_address::Address;

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn from_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct KeyVector {
    seed_hex: String,
    spend_sk_hex: String,
    spend_pk_hex: String,
    nk_hex: String,
    xwing_pk_hex: String,
    kem_key_hash_hex: String,
    self_memo_key_hex: String,
    decoy_key_hex: String,
    short_address: String,
    full_address: String,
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
    page_seq: u64,
    shard_id: u8,
    nullifier_hex: String,
    kem_key_hash_hex: String,
    checkpoint_a_global_hex: String,
    checkpoint_sha256_root_hex: String,
    checkpoint_seed_hash_hex: String,
    pool: PdaEntry,
    vault_auth: PdaEntry,
    tree: PdaEntry,
    rent_vault: PdaEntry,
    roots: PdaEntry,
    bundle: PdaEntry,
    sibling: PdaEntry,
    subroot: PdaEntry,
    memo: PdaEntry,
    kem: PdaEntry,
    kem_key_registry: PdaEntry,
    nf_page: PdaEntry,
    nullifier: PdaEntry,
    escrow: PdaEntry,
    unwrap: PdaEntry,
    guardian: PdaEntry,
    vault_guard_wsol: PdaEntry,
    root_checkpoint: PdaEntry,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct Poseidon2Vectors {
    perm_0_1_2_hex: [String; 3],
    hash3_1_2_3_hex: String,
    asset_id_wsol_hex: String,
    stealth_owner_hex: String,
    note_commitment_hex: String,
    deposit_user_pre_hex: String,
    deposit_bundle_hex: String,
    transact_eff_blinding_hex: String,
    transact_bundle_hex: String,
    exec_pre_hex: String,
    exec_bundle_hex: String,
    real_nullifier_hex: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct XWingMemoVectors {
    kem_eseed_hex: String,
    kem_ct_hex: String,
    kem_ss_hex: String,
    kem_id_hex: String,
    xwing_memo_entry_hex: String,
    xwing_stealth_owner_hex: String,
    xwing_tweak_hex: String,
    xwing_blinding_hex: String,
    self_memo_entry_hex: String,
    self_stealth_owner_hex: String,
    self_tweak_hex: String,
    self_blinding_hex: String,
    refund_blinding_input_hex: String,
    refund_blinding_hex: String,
    refund_mask_72_input_hex: String,
    refund_mask_72_hex: String,
    payment_uri: String,
    uri_apostrophe_built: String,
    uri_plus_literal_payment_id_hex: String,
    uri_plus_encoded_payment_id_hex: String,
    uri_space_encoded_payment_id_hex: String,
    uri_bom_payment_id_formatted: String,
    uri_c1_payment_id_formatted: String,
    uri_invalid_cases: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct ForestVectors {
    inserted_leaves_hex: Vec<String>,
    digits: Vec<u8>,
    nonzero_peaks: Vec<(usize, String)>,
    a_global_hex: String,
    proof_for_leaf_1_peak_height: u8,
    proof_for_leaf_1_peak_slot: u8,
    proof_for_leaf_1_dirs: Vec<bool>,
    proof_for_leaf_1_siblings_hex: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct ContextAndInstructionVectors {
    transact_private_ctx_hex: String,
    transact_public_ctx_hex: String,
    exec_ctx_hex: String,
    canary_ctx_hex: String,
    open_page_memo_data_hex: String,
    archive_root_data_hex: String,
    memo_meta_encoded_hex: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct BearerVectors {
    secret_hex: String,
    derived_seed_hex: String,
    short_address: String,
    full_address: String,
    encoded_note: String,
    claim_uri: String,
    inspect_bundle_pages_count: usize,
    inspect_sibling_pages_count: usize,
    inspect_nullifiers_count: usize,
    inspect_bundle_pages: Vec<String>,
    inspect_sibling_pages: Vec<String>,
    inspect_nullifiers: Vec<String>,
    hrw_decoys_memo_8_of_64: Vec<u64>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct Mode1AndMode3Vectors {
    mode1_receipt_json: String,
    mode3_verifier_domain: String,
    mode3_challenge_hex: String,
    mode3_ctx_hash_hex: String,
    mode3_header: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct Groth16AbiVectors {
    wasm_abi_version: u32,
    pk_bytes: usize,
    pk_sha256: String,
    upk_bytes: usize,
    upk_sha256: String,
    witness_bytes_len: usize,
    prove_output_len: usize,
    prove_seed_hex: String,
    witness_hex: String,
    proof_192_hex: String,
    nf0_hex: String,
    nf1_hex: String,
    cm0_hex: String,
    cm1_hex: String,
    cm2_hex: String,
    b_inner_hex: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct LayoutConstantsVector {
    protocol_version: u8,
    forest_height: usize,
    total_peaks: usize,
    total_public_inputs: usize,
    max_bundles: u64,
    xwing_pk_len: usize,
    xwing_ct_len: usize,
    pool_state_len: usize,
    tree_state_len: usize,
    root_history_len: usize,
    bundle_page_len: usize,
    sibling_page_len: usize,
    subroot_page_len: usize,
    memo_page_len: usize,
    kem_page_len: usize,
    kem_key_registry_len: usize,
    nf_page_len: usize,
    guardian_len: usize,
    vault_guard_len: usize,
    root_checkpoint_len: usize,
    memo_entry_wire_len: usize,
    memo_meta_len: usize,
    tags: [u8; 10],
    cu_limits: [u32; 11],
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct ConformanceVectorsV2 {
    schema: String,
    protocol_version: u8,
    program_id: String,
    curve: String,
    hash: String,
    kem: String,
    layout_constants: LayoutConstantsVector,
    alice: KeyVector,
    bob: KeyVector,
    alice_defi_session_0: DefiSessionVector,
    pdas: PdaVectors,
    poseidon2: Poseidon2Vectors,
    xwing_memos: XWingMemoVectors,
    forest: ForestVectors,
    context_and_instructions: ContextAndInstructionVectors,
    bearer: BearerVectors,
    modes_1_and_3: Mode1AndMode3Vectors,
    groth16_abi: Groth16AbiVectors,
}

fn generate_vectors() -> ConformanceVectorsV2 {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let wsol = Address::new_from_array(WSOL_MINT);

    let alice_seed = [0x11u8; 32];
    let bob_seed = [0x22u8; 32];
    let alice = AudrenKeys::from_seed(&alice_seed).unwrap();
    let bob = AudrenKeys::from_seed(&bob_seed).unwrap();

    let make_key_vec = |seed: [u8; 32], k: &AudrenKeys| KeyVector {
        seed_hex: to_hex(&seed),
        spend_sk_hex: to_hex(&*k.spend_sk),
        spend_pk_hex: to_hex(&k.spend_pk),
        nk_hex: to_hex(&*k.nk),
        xwing_pk_hex: to_hex(&k.xwing_pk),
        kem_key_hash_hex: to_hex(&k.kem_key_hash),
        self_memo_key_hex: to_hex(&*derive_self_memo_key(&k.nk).unwrap()),
        decoy_key_hex: to_hex(&*derive_decoy_key(&k.nk).unwrap()),
        short_address: k.address().encode().unwrap(),
        full_address: k.full_address().encode().unwrap(),
    };
    let alice_vec = make_key_vec(alice_seed, &alice);
    let bob_vec = make_key_vec(bob_seed, &bob);
    assert!(is_valid_audren_address(&alice_vec.short_address));
    assert!(is_valid_audren_address(&alice_vec.full_address));

    let sess0 = alice.derive_defi_session_keypair("kamino", 0).unwrap();
    let alice_defi_session_0 = DefiSessionVector {
        session_index: 0,
        secret_seed_hex: to_hex(&*sess0.secret_key),
        pubkey_b58: sess0.address().to_string(),
    };

    // Poseidon2 BLS12-381 vectors
    let perm_012 = audren_client::audren_core::poseidon2::try_poseidon2_perm_t3(
        &fr_to_be_bytes(&Fr::from(0u64)),
        &fr_to_be_bytes(&Fr::from(1u64)),
        &fr_to_be_bytes(&Fr::from(2u64)),
    )
    .unwrap();
    let h123 = poseidon2_hash3(Fr::from(1u64), Fr::from(2u64), Fr::from(3u64));
    let asset_wsol = derive_asset_id(&WSOL_MINT);
    let bob_spk = fr_from_be_bytes_strict(&bob.spend_pk).unwrap();
    let bob_nk = fr_from_be_bytes_strict(&bob.nk).unwrap();
    let sample_tweak = Fr::from(0x1234_5678u64);
    let sample_blind = Fr::from(0x9abc_def0u64);
    let sample_nf0 = Fr::from(0x5555_6666u64);
    let sample_stealth = derive_stealth_owner(bob_spk, sample_tweak);
    let sample_cm = compute_note_commitment(sample_stealth, asset_wsol, 1_000_000, sample_blind);
    let dep_user_pre = compute_deposit_user_pre(sample_stealth, sample_blind);
    let dep_bundle = compute_deposit_bundle(dep_user_pre, asset_wsol, 1_000_000, 7);
    let tx_eff_blind = compute_transact_eff_blinding(sample_nf0, 0, sample_blind);
    let tx_cm0 = compute_note_commitment(sample_stealth, asset_wsol, 1_000_000, tx_eff_blind);
    let tx_bundle = compute_transact_bundle(tx_cm0, Fr::from(0u64), Fr::from(0u64), sample_nf0);
    let ex_pair01 = compute_pair01_nf(tx_cm0, Fr::from(0u64), sample_nf0);
    let ex_out_pre = compute_exec_out_pre(sample_stealth, asset_wsol, sample_blind);
    let ex_rfd_pre = compute_exec_rfd_pre(sample_stealth, asset_wsol, sample_blind);
    let ex_pre = compute_exec_pre(ex_pair01, ex_out_pre, ex_rfd_pre);
    let ex_bundle = compute_exec_bundle(ex_pre, 500_000, 50_000, 9);
    let sample_nf = compute_real_nullifier(bob_nk, dep_bundle, 0);

    let poseidon2 = Poseidon2Vectors {
        perm_0_1_2_hex: [
            to_hex(&perm_012[0]),
            to_hex(&perm_012[1]),
            to_hex(&perm_012[2]),
        ],
        hash3_1_2_3_hex: to_hex(&fr_to_be_bytes(&h123)),
        asset_id_wsol_hex: to_hex(&fr_to_be_bytes(&asset_wsol)),
        stealth_owner_hex: to_hex(&fr_to_be_bytes(&sample_stealth)),
        note_commitment_hex: to_hex(&fr_to_be_bytes(&sample_cm)),
        deposit_user_pre_hex: to_hex(&fr_to_be_bytes(&dep_user_pre)),
        deposit_bundle_hex: to_hex(&fr_to_be_bytes(&dep_bundle)),
        transact_eff_blinding_hex: to_hex(&fr_to_be_bytes(&tx_eff_blind)),
        transact_bundle_hex: to_hex(&fr_to_be_bytes(&tx_bundle)),
        exec_pre_hex: to_hex(&fr_to_be_bytes(&ex_pre)),
        exec_bundle_hex: to_hex(&fr_to_be_bytes(&ex_bundle)),
        real_nullifier_hex: to_hex(&fr_to_be_bytes(&sample_nf)),
    };

    // X-Wing KEM & Memos
    let kem_eseed = [0x44u8; 64];
    let (kem_ss, kem_ct) = xwing_encapsulate_derand(&bob.xwing_pk, &kem_eseed).unwrap();
    let kem_ss_dec = xwing_decapsulate(&bob.xwing_seed, &kem_ct);
    assert_eq!(*kem_ss, *kem_ss_dec);
    let kem_id = compute_kem_id(&kem_ct);
    assert_eq!(xwing_public_key_from_seed(&bob.xwing_seed), bob.xwing_pk);
    assert_eq!(compute_kem_key_hash(&bob.xwing_pk), bob.kem_key_hash);

    let pid_bytes = encode_payment_id_utf8("INV-2026-V2").unwrap();
    let xwing_memo =
        encrypt_note_memo_derand(&bob.full_address(), 2_500_000, &WSOL_MINT, &pid_bytes, &kem_eseed)
            .unwrap();
    let dec_xwing = try_decrypt_memo_entry(
        &bob.full_viewing_key(),
        &xwing_memo.memo_entry,
        Some(&xwing_memo.kem_ct),
        false,
        false,
    )
    .expect("bob decrypts X-Wing memo");
    assert_eq!(dec_xwing.amount, 2_500_000);
    assert_eq!(dec_xwing.mint, WSOL_MINT);
    assert_eq!(dec_xwing.payment_id, pid_bytes);

    let mut det_rng = StdRng::seed_from_u64(0xA0D2_2026);
    let self_memo = encrypt_self_note_memo_with_payment_id(
        &alice.full_viewing_key(),
        750_000,
        &WSOL_MINT,
        &pid_bytes,
        &mut det_rng,
    )
    .unwrap();
    let dec_self = try_decrypt_memo_entry(
        &alice.full_viewing_key(),
        &self_memo.memo_entry,
        None,
        false,
        false,
    )
    .expect("alice decrypts self memo");
    assert_eq!(dec_self.amount, 750_000);
    assert_eq!(dec_self.payment_id, pid_bytes);

    let dyn_self = prepare_dynamic_self_note_memo(&alice.full_viewing_key(), &mut det_rng).unwrap();
    let dyn_rec = prepare_dynamic_note_memo(&bob.full_address(), &mut det_rng).unwrap();
    let rfd_blind = derive_refund_blinding(&dyn_rec.blinding);
    let rfd_mask_72 = derive_refund_mask_72(&dyn_self.dyn_mask_72);
    let payment_uri = build_audren_payment_uri(&AudrenPaymentUriParams {
        address: bob_vec.short_address.clone(),
        amount: Some(1_500_000),
        mint: Some(wsol.to_string()),
        memo: Some("INV-2026-V2".into()),
    })
    .unwrap();
    let parsed_uri = parse_audren_payment_uri(&payment_uri).unwrap();
    assert_eq!(parsed_uri.address, bob_vec.short_address);

    let uri_apostrophe_built = build_audren_payment_uri(&AudrenPaymentUriParams {
        address: bob_vec.short_address.clone(),
        amount: None,
        mint: None,
        memo: Some("INV'26".into()),
    })
    .unwrap();
    assert!(uri_apostrophe_built.ends_with("?memo=INV%2726"));
    assert!(parse_audren_payment_uri(&format!("audren:{}?memo=INV#frag", bob_vec.short_address)).is_err());
    // Cross-SDK strict RFC 3986 URI grammar parity checks
    let parsed_mixed_scheme = parse_audren_payment_uri(&format!(
        "AuDrEn:{}?amount=1",
        bob_vec.short_address
    ))
    .unwrap();
    assert_eq!(parsed_mixed_scheme.amount, Some(1));
    assert!(parse_audren_payment_uri(&bob_vec.short_address).is_err());
    assert!(parse_audren_payment_uri(&format!("audren://{}", bob_vec.short_address)).is_err());
    assert!(parse_audren_payment_uri(&format!("audren:{}?", bob_vec.short_address)).is_err());
    assert!(parse_audren_payment_uri(&format!("audren:{}?amount=1&", bob_vec.short_address)).is_err());
    assert!(parse_audren_payment_uri(&format!("audren:{}?amount=+5", bob_vec.short_address)).is_err());
    assert!(parse_audren_payment_uri(&format!("audren:{}?amount=001", bob_vec.short_address)).is_err());

    let parsed_plus_lit = parse_audren_payment_uri(&format!(
        "audren:{}?memo=INV+42",
        bob_vec.short_address
    ))
    .unwrap();
    let parsed_plus_enc = parse_audren_payment_uri(&format!(
        "audren:{}?memo=INV%2B42",
        bob_vec.short_address
    ))
    .unwrap();
    let parsed_space_enc = parse_audren_payment_uri(&format!(
        "audren:{}?memo=INV%2042",
        bob_vec.short_address
    ))
    .unwrap();
    assert_eq!(parsed_plus_lit.memo.as_deref(), Some("INV+42"));
    assert_eq!(parsed_plus_enc.memo.as_deref(), Some("INV+42"));
    assert_eq!(parsed_space_enc.memo.as_deref(), Some("INV 42"));
    assert_eq!(parsed_plus_lit.payment_id, parsed_plus_enc.payment_id);
    assert_ne!(parsed_plus_lit.payment_id, parsed_space_enc.payment_id);

    // Cross-SDK BOM & C1 control formatting & strict invalid payment URI parity vectors
    let bom_pid = audren_client::keys::encode_payment_id("0xefbbbf").unwrap();
    let bom_formatted = audren_client::keys::format_payment_id(&bom_pid).unwrap();
    assert_eq!(bom_formatted, "0xefbbbf0000000000000000000000");
    assert_eq!(
        audren_client::keys::encode_payment_id(&bom_formatted).unwrap(),
        bom_pid
    );
    let c1_pid = audren_client::keys::encode_payment_id("0xc285").unwrap();
    let c1_formatted = audren_client::keys::format_payment_id(&c1_pid).unwrap();
    assert_eq!(c1_formatted, "0xc285000000000000000000000000");
    assert_eq!(
        audren_client::keys::encode_payment_id(&c1_formatted).unwrap(),
        c1_pid
    );
    assert!(build_audren_payment_uri(&AudrenPaymentUriParams {
        address: bob_vec.short_address.clone(),
        amount: None,
        mint: Some(" So11111111111111111111111111111111111111112 ".to_string()),
        memo: None,
    })
    .is_err());
    let uri_invalid_cases = vec![
        format!("\u{FEFF}audren:{}", bob_vec.short_address),
        format!("{}audren:{}", " ".repeat(4100), bob_vec.short_address),
        format!("audren:{}?memo=", bob_vec.short_address),
        format!("audren:{}?memo=0x00", bob_vec.short_address),
        format!("audren:{}?memo=0x%2Bf", bob_vec.short_address),
    ];
    for bad in &uri_invalid_cases {
        assert!(
            parse_audren_payment_uri(bad).is_err(),
            "Rust must reject invalid payment URI vector"
        );
    }

    let xwing_memos = XWingMemoVectors {
        kem_eseed_hex: to_hex(&kem_eseed),
        kem_ct_hex: to_hex(&kem_ct),
        kem_ss_hex: to_hex(&*kem_ss),
        kem_id_hex: to_hex(&kem_id),
        xwing_memo_entry_hex: to_hex(&xwing_memo.memo_entry),
        xwing_stealth_owner_hex: to_hex(&xwing_memo.stealth_owner),
        xwing_tweak_hex: to_hex(&*xwing_memo.tweak),
        xwing_blinding_hex: to_hex(&*xwing_memo.blinding),
        self_memo_entry_hex: to_hex(&self_memo.memo_entry),
        self_stealth_owner_hex: to_hex(&self_memo.stealth_owner),
        self_tweak_hex: to_hex(&*self_memo.tweak),
        self_blinding_hex: to_hex(&*self_memo.blinding),
        refund_blinding_input_hex: to_hex(&*dyn_rec.blinding),
        refund_blinding_hex: to_hex(&rfd_blind),
        refund_mask_72_input_hex: to_hex(&*dyn_self.dyn_mask_72),
        refund_mask_72_hex: to_hex(&rfd_mask_72),
        payment_uri,
        uri_apostrophe_built,
        uri_plus_literal_payment_id_hex: to_hex(&parsed_plus_lit.payment_id.unwrap()),
        uri_plus_encoded_payment_id_hex: to_hex(&parsed_plus_enc.payment_id.unwrap()),
        uri_space_encoded_payment_id_hex: to_hex(&parsed_space_enc.payment_id.unwrap()),
        uri_bom_payment_id_formatted: bom_formatted,
        uri_c1_payment_id_formatted: c1_formatted,
        uri_invalid_cases,
    };

    // Frozen canonical BLS12-381 Groth16 keys + RedundantForest + A_global
    let (pk, vk) = load_canonical_joinsplit_keys();
    let mut forest = RedundantForest::new();
    let leaf0 = compute_deposit_bundle(
        compute_deposit_user_pre(
            derive_stealth_owner(
                fr_from_be_bytes_strict(&alice.spend_pk).unwrap(),
                Fr::from(101u64),
            ),
            Fr::from(202u64),
        ),
        asset_wsol,
        10_000_000,
        0,
    );
    let leaf1 = dep_bundle;
    let leaf2 = tx_bundle;
    let leaf3 = ex_bundle;
    let leaves = [leaf0, leaf1, leaf2, leaf3];
    for &lf in &leaves {
        forest.append(lf).unwrap();
    }
    let peaks_fr = forest.peaks.to_vec();
    let a_global = compute_a_global_compressed(&vk, &peaks_fr);
    let path1 = forest.witness(1).unwrap();
    assert_eq!(path1.compute_peak(leaf1), peaks_fr[path1.peak_index()]);
    let nonzero_peaks: Vec<(usize, String)> = peaks_fr
        .iter()
        .enumerate()
        .filter(|(_, p)| **p != Fr::from(0u64))
        .map(|(i, p)| (i, to_hex(&fr_to_be_bytes(p))))
        .collect();

    let forest_vec = ForestVectors {
        inserted_leaves_hex: leaves.iter().map(|l| to_hex(&fr_to_be_bytes(l))).collect(),
        digits: forest.digits.to_vec(),
        nonzero_peaks,
        a_global_hex: to_hex(&a_global),
        proof_for_leaf_1_peak_height: path1.peak_height,
        proof_for_leaf_1_peak_slot: path1.peak_slot,
        proof_for_leaf_1_dirs: path1.dirs.to_vec(),
        proof_for_leaf_1_siblings_hex: path1
            .siblings
            .iter()
            .map(|s| to_hex(&fr_to_be_bytes(s)))
            .collect(),
    };

    // All 18 `audren_pq1_*` PDAs
    let nf_be = fr_to_be_bytes(&sample_nf);
    let cp_sha = [0xCCu8; 32];
    let cp_seed_hash = compute_root_checkpoint_seed_hash(VK_ID_DEFAULT, &a_global, &cp_sha);
    let pda_entry = |(a, b): (Address, u8)| PdaEntry {
        address: a.to_string(),
        bump: b,
    };
    let pdas = PdaVectors {
        pool_id: 0,
        page_seq: 3,
        shard_id: 5,
        nullifier_hex: to_hex(&nf_be),
        kem_key_hash_hex: bob_vec.kem_key_hash_hex.clone(),
        checkpoint_a_global_hex: to_hex(&a_global),
        checkpoint_sha256_root_hex: to_hex(&cp_sha),
        checkpoint_seed_hash_hex: to_hex(&cp_seed_hash),
        pool: pda_entry(derive_pool_pda(&program_id, 0)),
        vault_auth: pda_entry(derive_vault_auth_pda(&program_id, 0)),
        tree: pda_entry(derive_tree_pda(&program_id, 0)),
        rent_vault: pda_entry(derive_rent_vault_pda(&program_id, 0)),
        roots: pda_entry(derive_roots_pda(&program_id, 0)),
        bundle: pda_entry(derive_bundle_pda(&program_id, 0, 3)),
        sibling: pda_entry(derive_sibling_pda(&program_id, 0, 3)),
        subroot: pda_entry(derive_subroot_pda(&program_id, 0, 3)),
        memo: pda_entry(derive_memo_pda(&program_id, 0, 3)),
        kem: pda_entry(derive_kem_pda(&program_id, 0, 3)),
        kem_key_registry: pda_entry(derive_kem_key_registry_pda(&program_id, &bob.kem_key_hash)),
        nf_page: pda_entry(derive_nf_page_pda(&program_id, 0, 3)),
        nullifier: pda_entry(derive_nullifier_pda(&program_id, 0, &nf_be)),
        escrow: pda_entry(derive_escrow_pda(&program_id, 0, 5)),
        unwrap: pda_entry(derive_unwrap_pda(&program_id, 0, &nf_be)),
        guardian: pda_entry(derive_guardian_pda(&program_id, 0)),
        vault_guard_wsol: pda_entry(derive_vault_guard_pda(&program_id, 0, &wsol)),
        root_checkpoint: pda_entry(derive_root_checkpoint_pda(
            &program_id,
            0,
            VK_ID_DEFAULT,
            &a_global,
            &cp_sha,
        )),
    };

    // Context hashes & instruction wire vectors
    let mut memos_2 = Vec::with_capacity(2 * MEMO_ENTRY_WIRE_LEN);
    memos_2.extend_from_slice(&xwing_memo.memo_entry);
    memos_2.extend_from_slice(&self_memo.memo_entry);
    let tx_priv_ctx = try_compute_transact_ctx_hash(
        &program_id,
        0,
        VK_ID_DEFAULT,
        0b011,
        0b001,
        ASSET_MODE_PRIVATE,
        false,
        &[0u8; 32],
        &[0u8; 32],
        &[0u8; 32],
        0,
        0,
        &memos_2,
    )
    .unwrap();
    let tx_pub_ctx = try_compute_transact_ctx_hash(
        &program_id,
        0,
        VK_ID_DEFAULT,
        0b000,
        0b000,
        ASSET_MODE_PUBLIC,
        true,
        &[0x77u8; 32],
        &[0x88u8; 32],
        &fr_to_be_bytes(&asset_wsol),
        900_000,
        10_000,
        &[],
    )
    .unwrap();
    let router_prog = Address::new_from_array([0x99u8; 32]);
    let router_accs = vec![AudrenAccountMeta::writable(
        Address::new_from_array([0x66u8; 32]),
        false,
    )];
    let exec_out_blind = [0x42u8; 32];
    let exec_rfd_blind = derive_refund_blinding(&exec_out_blind);
    let exec_ctx = try_compute_exec_ctx_hash(
        &program_id,
        0,
        VK_ID_DEFAULT,
        5,
        0b01,
        ExecViaEscrowOptions {
            refund_leftover: true,
            fee_on_output: true,
            ..Default::default()
        },
        true,
        &fr_to_be_bytes(&asset_wsol),
        1_000_000,
        5_000,
        &[0x88u8; 32],
        &fr_to_be_bytes(&asset_wsol),
        950_000,
        &router_prog,
        &router_accs,
        &ExecCtxWritableAccounts::default(),
        &xwing_memo.stealth_owner,
        &exec_out_blind,
        &exec_rfd_blind,
        &[0x51u8; DYN_MEMO_HEAD_LEN],
        &[0x52u8; MEMO_CT_LEN],
        &[0xde, 0xad, 0xbe, 0xef],
        &self_memo.memo_entry,
    )
    .unwrap();
    let canary_ctx = compute_soundness_canary_ctx(&program_id, 0, VK_ID_DEFAULT);
    let open_ix =
        try_build_open_page(program_id, Address::new_from_array([0xAAu8; 32]), OPEN_PAGE_KIND_MEMO, 0, 1, 50_000)
            .unwrap();
    let archive_ix = try_build_archive_root(
        program_id,
        Address::new_from_array([0xAAu8; 32]),
        0,
        VK_ID_DEFAULT,
        ROOT_RING_EPOCH,
        0,
        a_global,
        cp_sha,
    )
    .unwrap();
    let mm = MemoMeta {
        bundle_index: 42,
        sibling_index: 7,
        kem_index: 3,
        bundle_kind: BUNDLE_KIND_TRANSACT,
        slot_in_bundle: 0,
        flags: MEMO_META_FLAG_HAS_SIBLING | MEMO_META_FLAG_HAS_KEM,
        reserved: 0,
    };
    assert_eq!(MemoMeta::decode(&mm.encode()), Some(mm));

    let context_and_instructions = ContextAndInstructionVectors {
        transact_private_ctx_hex: to_hex(&fr_to_be_bytes(&tx_priv_ctx)),
        transact_public_ctx_hex: to_hex(&fr_to_be_bytes(&tx_pub_ctx)),
        exec_ctx_hex: to_hex(&fr_to_be_bytes(&exec_ctx)),
        canary_ctx_hex: to_hex(&canary_ctx),
        open_page_memo_data_hex: to_hex(&open_ix.data),
        archive_root_data_hex: to_hex(&archive_ix.data),
        memo_meta_encoded_hex: to_hex(&mm.encode()),
    };

    // Bearer Note v2 vectors
    let bearer_secret = [0x33u8; 32];
    let bearer_seed = derive_bearer_seed(&bearer_secret, 0).unwrap();
    let bearer_keys = derive_bearer_keys(&bearer_secret).unwrap();
    let encoded_bearer = encode_bearer_note(&EncodeBearerNoteParams {
        secret: bearer_secret,
        pool_id: 0,
        bundle_index: 1,
        memo_index: 2,
        network: BearerNetwork::Mainnet,
    })
    .unwrap();
    let decoded_bearer = decode_bearer_note(&encoded_bearer).unwrap();
    assert_eq!(decoded_bearer.secret, bearer_secret);
    let claim_uri = build_bearer_claim_uri(&encoded_bearer, None).unwrap();
    assert_eq!(decode_bearer_note(&claim_uri).unwrap().secret, bearer_secret);
    let b_pages = plan_bearer_inspect_pages(&decoded_bearer, Some(&program_id), 1000, 1000).unwrap();
    let b_sibs = plan_bearer_inspect_siblings(&decoded_bearer, Some(&program_id), 0, 500).unwrap();
    let b_nfs = plan_bearer_inspect_nullifiers(&decoded_bearer, &nf_be, Some(&program_id), 0).unwrap();
    assert!(b_pages.addresses.len() >= 4);
    assert!(b_sibs.1.len() >= 2);
    assert!(!b_nfs.addresses.is_empty());

    let hrw_decoys_memo_8_of_64 = try_select_hrw_page_decoys(
        &derive_decoy_key(&alice.nk).unwrap(),
        b"memo",
        42,
        0,
        64,
        &BTreeSet::from([3u64, 17u64]),
        8,
    )
    .unwrap();
    assert_eq!(hrw_decoys_memo_8_of_64.len(), 6);

    let bearer = BearerVectors {
        secret_hex: to_hex(&bearer_secret),
        derived_seed_hex: to_hex(&*bearer_seed),
        short_address: bearer_keys.address().encode().unwrap(),
        full_address: bearer_keys.full_address().encode().unwrap(),
        encoded_note: encoded_bearer,
        claim_uri,
        inspect_bundle_pages_count: b_pages.addresses.len(),
        inspect_sibling_pages_count: b_sibs.1.len(),
        inspect_nullifiers_count: b_nfs.addresses.len(),
        inspect_bundle_pages: b_pages.addresses,
        inspect_sibling_pages: b_sibs.1,
        inspect_nullifiers: b_nfs.addresses,
        hrw_decoys_memo_8_of_64,
    };

    // Real frozen BLS12-381 Groth16 proof + 4,457 B witness ABI + 480 B output ABI.
    // Bind `ctx_hash` to the exact full-exit WSOL-unwrap withdrawal terms (10,000,000 lamports,
    // 0 relayer fee, recipient = sess0) so downstream quickstarts build a cryptographically valid
    // `Transact` instruction matching the witness and proof byte-for-byte.
    let groth16_tx_ctx = try_compute_transact_ctx_hash(
        &program_id,
        0,
        VK_ID_DEFAULT,
        0b000,
        0b000,
        ASSET_MODE_PUBLIC,
        true,
        &sess0.address().to_bytes(),
        &[0u8; 32],
        &fr_to_be_bytes(&asset_wsol),
        10_000_000,
        0,
        &[],
    )
    .unwrap();
    let prove_seed = [0x7Au8; 32];
    let alice_sk = fr_from_be_bytes_strict(&alice.spend_sk).unwrap();
    let path0 = forest.witness(0).unwrap();
    let circuit = JoinSplitRedundantForestCircuit {
        peaks: peaks_fr.clone(),
        tx_asset_id: asset_wsol,
        public_asset_id: asset_wsol,
        public_amount_out: 10_000_000,
        relayer_fee_amount: 0,
        ctx_hash: groth16_tx_ctx,
        omit_nf1: true,
        canary_flag: Fr::from(0u64),
        exec_params: None,
        inputs: [
            JoinSplitInputWitness {
                spend_sk: alice_sk,
                tweak: Fr::from(101u64),
                asset_id: asset_wsol,
                amount: 10_000_000,
                blinding: Fr::from(202u64),
                is_dummy: false,
                bundle_kind: BUNDLE_KIND_DEPOSIT,
                slot_in_bundle: 0,
                bundle_index: 0,
                sib_a: Fr::from(0u64),
                sib_b: Fr::from(0u64),
                sib_c: Fr::from(0u64),
                producer_nf0: Fr::from(0u64),
                exec_other_out_amount: 0,
                exec_other_rfd_amount: 0,
                merkle_path: path0,
            },
            JoinSplitInputWitness::dummy(alice_sk, asset_wsol, Fr::from(999u64)),
        ],
        outputs: [
            JoinSplitOutputWitness::inactive(asset_wsol),
            JoinSplitOutputWitness::inactive(asset_wsol),
            JoinSplitOutputWitness::inactive(asset_wsol),
        ],
    };
    let witness_bytes = encode_joinsplit_witness_bytes(&circuit);
    assert_eq!(witness_bytes.len(), WITNESS_TOTAL_BYTES);
    let pub_inputs = circuit.full_public_inputs();
    assert_eq!(pub_inputs.len(), TOTAL_PUBLIC_INPUTS);
    let proof = try_prove_joinsplit(&pk, circuit.clone(), prove_seed).unwrap();
    assert!(verify_joinsplit_offchain(&vk, &proof, &pub_inputs));
    let proof_192 = proof_to_solana_compressed_192(&proof);

    let groth16_abi = Groth16AbiVectors {
        wasm_abi_version: WASM_ABI_VERSION,
        pk_bytes: CANONICAL_PK_BYTES,
        pk_sha256: CANONICAL_PK_SHA256.to_string(),
        upk_bytes: CANONICAL_PK_UNCOMPRESSED_BYTES,
        upk_sha256: CANONICAL_PK_UNCOMPRESSED_SHA256.to_string(),
        witness_bytes_len: WITNESS_TOTAL_BYTES,
        prove_output_len: PROVE_OUTPUT_BYTES,
        prove_seed_hex: to_hex(&prove_seed),
        witness_hex: to_hex(&witness_bytes),
        proof_192_hex: to_hex(&proof_192),
        nf0_hex: to_hex(&fr_to_be_bytes(&pub_inputs[52])),
        nf1_hex: to_hex(&fr_to_be_bytes(&pub_inputs[53])),
        cm0_hex: to_hex(&fr_to_be_bytes(&pub_inputs[54])),
        cm1_hex: to_hex(&fr_to_be_bytes(&pub_inputs[55])),
        cm2_hex: to_hex(&fr_to_be_bytes(&pub_inputs[56])),
        b_inner_hex: to_hex(&fr_to_be_bytes(&pub_inputs[57])),
    };

    // Mode 1 Selective Disclosure Receipt & Mode 3 Threshold Balance Proof
    let mode1_stealth = derive_stealth_owner(
        fr_from_be_bytes_strict(&alice.spend_pk).unwrap(),
        Fr::from(101u64),
    );
    let mode1_cm = compute_note_commitment(mode1_stealth, asset_wsol, 10_000_000, Fr::from(202u64));
    let mode1 = SelectiveDisclosureProof {
        recipient_spend_pk: alice.spend_pk,
        mint: WSOL_MINT,
        amount: 10_000_000,
        tweak: fr_to_be_bytes(&Fr::from(101u64)),
        effective_blinding: fr_to_be_bytes(&Fr::from(202u64)),
        stealth_owner: fr_to_be_bytes(&mode1_stealth),
        commitment: fr_to_be_bytes(&mode1_cm),
        bundle_index: 0,
        slot_in_bundle: 0,
    };
    assert!(mode1.verify_field_consistency(), "Mode 1 receipt verifies field consistency");
    assert!(
        mode1.verify_against_onchain_bundle(&fr_to_be_bytes(&leaf0), None),
        "Mode 1 receipt verifies against Deposit bundle leaf"
    );
    let mode1_receipt_json = mode1.to_canonical_json(0).unwrap();
    let (parsed_m1_pool, parsed_m1) =
        SelectiveDisclosureProof::from_canonical_json(&mode1_receipt_json)
            .expect("canonical Mode 1 receipt vector must parse via public importer");
    assert_eq!(parsed_m1_pool, 0);
    assert_eq!(parsed_m1.commitment, mode1.commitment);
    assert_eq!(parsed_m1.amount, mode1.amount);
    assert!(parsed_m1.verify_against_onchain_bundle(&fr_to_be_bytes(&leaf0), None));

    let mode3_domain = "gateway.audren.xyz";
    let mode3_challenge = derive_gateway_holdings_challenge(mode3_domain, &WSOL_MINT, 0).unwrap();
    let mode3_ctx_be = compute_balance_proof_ctx_hash(
        &AUDREN_PROGRAM_ID,
        0,
        VK_ID_DEFAULT,
        &WSOL_MINT,
        10_000_000,
        10_000_000,
        0,
        1,
        mode3_domain,
        &mode3_challenge,
        1_900_000_000,
    )
    .unwrap();
    let mut mode3_circ = circuit.clone();
    mode3_circ.ctx_hash = fr_from_be_bytes_strict(&mode3_ctx_be).unwrap();
    let mode3_pi = mode3_circ.full_public_inputs();
    let mode3_proof = try_prove_joinsplit(&pk, mode3_circ, [0x7Bu8; 32]).unwrap();
    let mode3_proof_192 = proof_to_solana_compressed_192(&mode3_proof);
    let threshold_proof = ThresholdBalanceProof {
        schema: "audren-balance-proof/v2".into(),
        program_id: program_id.to_string(),
        pool_id: 0,
        vk_id: VK_ID_DEFAULT,
        mint: wsol.to_string(),
        min_threshold: 10_000_000,
        verifier_domain: mode3_domain.into(),
        challenge_hex: to_hex(&mode3_challenge),
        expires_at_unix: 1_900_000_000,
        proofs: vec![ThresholdBalanceSubProof {
            sub_threshold: 10_000_000,
            a_global_hex: to_hex(&a_global),
            sha256_root_hex: to_hex(&cp_sha),
            root_ring_kind: ROOT_RING_SLOT,
            root_ring_idx: 0,
            nullifiers_hex: [
                to_hex(&fr_to_be_bytes(&mode3_pi[52])),
                to_hex(&fr_to_be_bytes(&mode3_pi[53])),
            ],
            out_commitments_hex: [
                to_hex(&fr_to_be_bytes(&mode3_pi[54])),
                to_hex(&fr_to_be_bytes(&mode3_pi[55])),
                to_hex(&fr_to_be_bytes(&mode3_pi[56])),
            ],
            b_inner_hex: to_hex(&fr_to_be_bytes(&mode3_pi[57])),
            proof_hex: to_hex(&mode3_proof_192),
        }],
    };
    let verified_m3 = verify_threshold_balance_proof_crypto(
        &threshold_proof,
        &BalanceProofVerifyExpectation {
            program_id: AUDREN_PROGRAM_ID,
            pool_id: 0,
            expected_vk_id: VK_ID_DEFAULT,
            mint: WSOL_MINT,
            min_threshold: 10_000_000,
            verifier_domain: mode3_domain.into(),
            challenge: mode3_challenge,
            now_unix_override: Some(1_800_000_000),
            check_expiry: true,
            require_expiry: true,
            allow_retired_vk_checkpoints: false,
            max_sub_proofs: 8,
        },
    )
    .expect("Mode 3 crypto verify");
    assert_eq!(verified_m3.proven_threshold, 10_000_000);
    let mode3_header = encode_balance_proof_header(&threshold_proof).unwrap();
    assert_eq!(decode_balance_proof_header(&mode3_header).unwrap(), threshold_proof);

    let modes_1_and_3 = Mode1AndMode3Vectors {
        mode1_receipt_json,
        mode3_verifier_domain: mode3_domain.into(),
        mode3_challenge_hex: to_hex(&mode3_challenge),
        mode3_ctx_hash_hex: to_hex(&mode3_ctx_be),
        mode3_header,
    };

    let layout_constants = LayoutConstantsVector {
        protocol_version: PROTOCOL_VERSION,
        forest_height: FOREST_HEIGHT,
        total_peaks: TOTAL_PEAKS,
        total_public_inputs: TOTAL_PUBLIC_INPUTS,
        max_bundles: MAX_BUNDLES,
        xwing_pk_len: XWING_PK_LEN,
        xwing_ct_len: XWING_CT_LEN,
        pool_state_len: POOL_STATE_LEN,
        tree_state_len: TREE_STATE_LEN,
        root_history_len: ROOT_HISTORY_LEN,
        bundle_page_len: BUNDLE_PAGE_LEN,
        sibling_page_len: SIBLING_PAGE_LEN,
        subroot_page_len: SUBROOT_PAGE_LEN,
        memo_page_len: MEMO_PAGE_LEN,
        kem_page_len: KEM_PAGE_LEN,
        kem_key_registry_len: KEM_KEY_REGISTRY_LEN,
        nf_page_len: NF_PAGE_LEN,
        guardian_len: GUARDIAN_LEN,
        vault_guard_len: VAULT_GUARD_LEN,
        root_checkpoint_len: ROOT_CHECKPOINT_LEN,
        memo_entry_wire_len: MEMO_ENTRY_WIRE_LEN,
        memo_meta_len: MEMO_META_LEN,
        tags: [
            TAG_INIT_POOL,
            TAG_OPEN_PAGE,
            TAG_DEPOSIT,
            TAG_REGISTER_KEM_KEY,
            TAG_TRANSACT,
            TAG_EXEC_VIA_ESCROW,
            TAG_SET_PAUSED,
            TAG_UPDATE_POOL,
            TAG_TRIP_SOUNDNESS_CANARY,
            TAG_ARCHIVE_ROOT,
        ],
        cu_limits: [
            CU_LIMIT_INIT_POOL,
            CU_LIMIT_OPEN_PAGE,
            CU_LIMIT_DEPOSIT,
            CU_LIMIT_REGISTER_KEM_KEY,
            CU_LIMIT_TRANSACT_FULL_EXIT,
            CU_LIMIT_TRANSACT_WITHDRAW,
            CU_LIMIT_TRANSACT_PRIVATE,
            CU_LIMIT_EXEC_VIA_ESCROW_BASE,
            CU_LIMIT_ROTATE_VK,
            CU_LIMIT_ARCHIVE_ROOT,
            CU_LIMIT_DEPOSIT_HOOK,
        ],
    };

    ConformanceVectorsV2 {
        schema: "audren-test-vectors/v2".into(),
        protocol_version: PROTOCOL_VERSION,
        program_id: program_id.to_string(),
        curve: "BLS12-381".into(),
        hash: "HorizenLabs-Poseidon2(t=3)-Perm0+a".into(),
        kem: "X-Wing-draft-connolly-cfrg-xwing-kem-11".into(),
        layout_constants,
        alice: alice_vec,
        bob: bob_vec,
        alice_defi_session_0,
        pdas,
        poseidon2,
        xwing_memos,
        forest: forest_vec,
        context_and_instructions,
        bearer,
        modes_1_and_3,
        groth16_abi,
    }
}

#[test]
fn canonical_cross_language_conformance_vectors_v2() {
    let generated = generate_vectors();
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let vec_path = repo_root.join("spec/test-vectors.json");

    if std::env::var("AUDREN_REGEN_VECTORS").as_deref() == Ok("1") {
        let json = serde_json::to_string_pretty(&generated).unwrap() + "\n";
        std::fs::write(&vec_path, json).expect("write spec/test-vectors.json");
    }

    let on_disk_str = std::fs::read_to_string(&vec_path).expect("read spec/test-vectors.json");
    let on_disk: ConformanceVectorsV2 =
        serde_json::from_str(&on_disk_str).expect("parse spec/test-vectors.json");
    assert_eq!(
        generated, on_disk,
        "spec/test-vectors.json drifted from Rust SDK! Run with AUDREN_REGEN_VECTORS=1 if intentional."
    );
    // Double-check round-trip address decoding and hex witness sanity
    assert_eq!(
        AudrenAddress::decode(&on_disk.alice.short_address).unwrap().encode().unwrap(),
        on_disk.alice.short_address
    );
    assert_eq!(
        AudrenFullAddress::decode(&on_disk.bob.full_address).unwrap().encode().unwrap(),
        on_disk.bob.full_address
    );
    assert_eq!(from_hex(&on_disk.groth16_abi.witness_hex).len(), WITNESS_TOTAL_BYTES);
    assert_eq!(from_hex(&on_disk.groth16_abi.proof_192_hex).len(), 192);
}
