//! Canonical Cross-Language Conformance Suite for `audren-ffi` (UniFFI -> Swift / Kotlin).
//!
//! Hash-based note ownership, hybrid post-quantum confidentiality for
//! supported recipient memos, and classical BLS12-381 spend soundness.
//!
//! Verifies byte-for-byte parity between `crates/audren-ffi` (zero-panic UniFFI exports)
//! and `spec/test-vectors.json` (`audren-test-vectors/v2`), plus zero-panic validation of
//! malformed inputs across every decoder, key/address parser, memo/X-Wing helper, bearer v2
//! codec, Mode 1/3 disclosure/holdings verifier, and all 10 v2 instruction builders (`0x10..=0x19`).

use std::path::PathBuf;

use audren_core::{
    instruction::{
        ASSET_MODE_PRIVATE, ASSET_MODE_PUBLIC, OPEN_PAGE_KIND_MEMO, TAG_ARCHIVE_ROOT, TAG_DEPOSIT,
        TAG_INIT_POOL, TAG_OPEN_PAGE, TAG_REGISTER_KEM_KEY, TAG_SET_PAUSED, TAG_TRANSACT,
        TAG_TRIP_SOUNDNESS_CANARY, TAG_UPDATE_POOL, VK_ID_DEFAULT,
    },
    layout::{
        MEMO_ENTRY_WIRE_LEN, TREE_MAGIC, TREE_STATE_LEN, TR_OFF_DIGITS, TR_OFF_LIVE_PEAKS,
        TR_OFF_NEXT_BUNDLE, TR_OFF_NEXT_KEM, TR_OFF_STABLE_BUNDLE_INDEX, TR_OFF_STABLE_DIGITS,
        TR_OFF_STABLE_EPOCH_ID, TR_OFF_STABLE_PEAKS,
    },
    AUDREN_PROGRAM_ID, CLASSIC_TOKEN_PROGRAM_ID, CU_LIMIT_ARCHIVE_ROOT, CU_LIMIT_DEPOSIT,
    CU_LIMIT_DEPOSIT_HOOK, CU_LIMIT_EXEC_VIA_ESCROW_BASE, CU_LIMIT_INIT_POOL, CU_LIMIT_OPEN_PAGE,
    CU_LIMIT_REGISTER_KEM_KEY, CU_LIMIT_ROTATE_VK, CU_LIMIT_TRANSACT_FULL_EXIT,
    CU_LIMIT_TRANSACT_PRIVATE, CU_LIMIT_TRANSACT_WITHDRAW, CU_LIMIT_TRANSACT_WITHDRAW_HOOK,
    CU_LIMIT_TRIP_SOUNDNESS_CANARY, PROTOCOL_VERSION, ROOT_RING_EPOCH, WSOL_MINT, XWING_CT_LEN,
    XWING_PK_LEN,
};
use audren_ffi::{
    balance_proof_rpc_accounts_ffi, build_archive_root_ix, build_audren_payment_uri,
    build_bearer_claim_uri_ffi, build_deposit_ix, build_init_pool_ix, build_open_page_ix,
    build_register_kem_key_ix, build_set_paused_ix, build_transact_ix,
    build_trip_soundness_canary_ix, build_update_pool_cancel_timelock_ix,
    build_update_pool_params_ix, build_update_pool_queue_timelock_ix,
    build_update_pool_rotate_vk_ix, build_update_pool_set_guardian_ix,
    build_update_pool_set_timelock_delay_ix, build_update_pool_set_vault_guard_ix,
    canonical_program_id, compact_store_new_json, compact_store_summary_ffi,
    compute_balance_proof_ctx_hash_ffi, compute_exec_ctx_hash_ffi, compute_kem_id_ffi,
    compute_kem_key_hash_ffi, compute_page_rollovers_ffi, compute_soundness_canary_ctx_ffi,
    compute_transact_ctx_hash_ffi, decode_audren_address, decode_audren_full_address,
    decode_balance_proof_header_ffi, decode_bearer_note_ffi, decode_global_root_history_account,
    decode_kem_key_registry_account, decode_pool_guardian_account, decode_pool_state_account,
    decode_root_checkpoint_account, decode_tree_header_account, decode_vault_guard_account,
    default_devnet_gateway_url, default_gateway_url, derive_asset_id_bytes, derive_ata,
    derive_bearer_keys_ffi, derive_bearer_seed_ffi, derive_bundle_pda, derive_decoy_key,
    derive_defi_session_keypair, derive_escrow_pda, derive_gateway_holdings_challenge_ffi,
    derive_guardian_pda, derive_kem_key_registry_pda, derive_kem_pda, derive_keys_from_seed,
    derive_memo_pda, derive_nf_page_pda, derive_nullifier_pda, derive_pool_pda,
    derive_refund_blinding_ffi, derive_refund_mask_72_ffi, derive_rent_vault_pda,
    derive_root_checkpoint_pda, derive_roots_pda, derive_self_memo_key, derive_sibling_pda,
    derive_subaccount_keys, derive_subroot_pda, derive_tree_pda, derive_unwrap_pda,
    derive_vault_auth_pda, derive_vault_guard_pda, deterministic_deposit_rent_fee_ffi,
    encode_audren_address, encode_audren_full_address, encode_balance_proof_header_ffi,
    encode_bearer_note_ffi, encrypt_note_memo, encrypt_note_memo_derand_ffi,
    encrypt_self_change_with_xwing_padding_ffi, encrypt_self_note_memo, export_full_viewing_key,
    export_selective_disclosure_proof_json, export_subaccount_full_viewing_key,
    is_valid_audren_address, is_valid_bearer_note_ffi, jupiter_cpi_excluded_dexes,
    parse_audren_payment_uri, parse_selective_disclosure_proof_json, pick_random_escrow_shard_ffi,
    plan_auto_open_pages_ffi,
    plan_bearer_inspect_nullifiers_ffi, plan_bearer_inspect_pages_ffi,
    plan_bearer_inspect_siblings_ffi, plan_multi_note_spend_ffi, poseidon2_hash3_ffi, poseidon2_perm_t3_ffi,
    prepare_bearer_note_ffi, prepare_dynamic_bearer_deposit_ffi, prepare_dynamic_note_memo,
    prepare_dynamic_self_note_memo, prepare_escrow_accounts_for_audren_ffi,
    prepare_exec_via_escrow_action_ffi, protocol_version, prove_joinsplit_witness_bytes,
    recommended_cu_limit_ffi, select_hrw_page_decoys_ffi, try_decrypt_memo_entry_ffi,
    verify_selective_disclosure_field_consistency, verify_selective_disclosure_proof,
    verify_threshold_balance_proof_crypto_ffi,
    xwing_decapsulate_ffi, xwing_encapsulate_derand_ffi, FfiAccountMeta,
    FfiBalanceProofExpectation, FfiDepositParams, FfiEncodeBearerNoteParams, FfiExecCtxHashParams,
    FfiPaymentUriParams, FfiPrepareExecActionParams, FfiSelectiveDisclosureProof, FfiTransactCtxHashParams, FfiTransactParams,
};
use serde_json::Value;
use solana_address::Address;

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn load_vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/test-vectors.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let v: Value = serde_json::from_str(&raw).expect("valid spec/test-vectors.json");
    assert_eq!(v["schema"].as_str(), Some("audren-test-vectors/v2"));
    v
}

#[test]
fn ffi_conformance_vectors_v2_and_zero_panic_guards() {
    let v = load_vectors();
    let pid = canonical_program_id();
    let wsol_b58 = Address::new_from_array(WSOL_MINT).to_string();
    let token_prog_b58 = Address::new_from_array(CLASSIC_TOKEN_PROGRAM_ID).to_string();
    let sys_b58 = Address::new_from_array([0u8; 32]).to_string();

    // 1. Constants, defaults, and calibrated CU limits
    assert_eq!(protocol_version(), PROTOCOL_VERSION);
    assert_eq!(pid, Address::new_from_array(AUDREN_PROGRAM_ID).to_string());
    assert_eq!(default_gateway_url(), "https://gateway.audren.xyz");
    assert_eq!(
        default_devnet_gateway_url(),
        "https://devnet-gateway.audren.xyz"
    );
    assert_eq!(jupiter_cpi_excluded_dexes().len(), 8);
    assert_eq!(recommended_cu_limit_ffi("init_pool".into()).unwrap(), CU_LIMIT_INIT_POOL);
    assert_eq!(recommended_cu_limit_ffi("open_page".into()).unwrap(), CU_LIMIT_OPEN_PAGE);
    assert_eq!(
        recommended_cu_limit_ffi("register_kem_key".into()).unwrap(),
        CU_LIMIT_REGISTER_KEM_KEY
    );
    assert_eq!(recommended_cu_limit_ffi("deposit".into()).unwrap(), CU_LIMIT_DEPOSIT);
    assert_eq!(
        recommended_cu_limit_ffi("deposit_hook".into()).unwrap(),
        CU_LIMIT_DEPOSIT_HOOK
    );
    assert_eq!(
        recommended_cu_limit_ffi("transact_full_exit".into()).unwrap(),
        CU_LIMIT_TRANSACT_FULL_EXIT
    );
    assert_eq!(
        recommended_cu_limit_ffi("transact_private".into()).unwrap(),
        CU_LIMIT_TRANSACT_PRIVATE
    );
    assert_eq!(
        recommended_cu_limit_ffi("transact_withdraw".into()).unwrap(),
        CU_LIMIT_TRANSACT_WITHDRAW
    );
    assert_eq!(
        recommended_cu_limit_ffi("transact_withdraw_hook".into()).unwrap(),
        CU_LIMIT_TRANSACT_WITHDRAW_HOOK
    );
    assert_eq!(
        recommended_cu_limit_ffi("exec_via_escrow_base".into()).unwrap(),
        CU_LIMIT_EXEC_VIA_ESCROW_BASE
    );
    assert_eq!(
        recommended_cu_limit_ffi("trip_soundness_canary".into()).unwrap(),
        CU_LIMIT_TRIP_SOUNDNESS_CANARY
    );
    assert_eq!(
        recommended_cu_limit_ffi("archive_root".into()).unwrap(),
        CU_LIMIT_ARCHIVE_ROOT
    );
    assert_eq!(recommended_cu_limit_ffi("rotate_vk".into()).unwrap(), CU_LIMIT_ROTATE_VK);
    assert!(recommended_cu_limit_ffi("unknown_kind".into()).is_err());

    // 2. Keys, subaccounts, FVKs, DeFi sessions, dual Bech32m addresses & payment URIs
    let alice_seed = from_hex(v["alice"]["seed_hex"].as_str().unwrap());
    let bob_seed = from_hex(v["bob"]["seed_hex"].as_str().unwrap());
    let alice = derive_keys_from_seed(alice_seed.clone()).expect("alice keys");
    let bob = derive_keys_from_seed(bob_seed.clone()).expect("bob keys");
    assert_eq!(to_hex(&alice.spend_sk), v["alice"]["spend_sk_hex"].as_str().unwrap());
    assert_eq!(to_hex(&alice.spend_pk), v["alice"]["spend_pk_hex"].as_str().unwrap());
    assert_eq!(to_hex(&alice.nk), v["alice"]["nk_hex"].as_str().unwrap());
    assert_eq!(to_hex(&alice.xwing_pk), v["alice"]["xwing_pk_hex"].as_str().unwrap());
    assert_eq!(
        to_hex(&alice.kem_key_hash),
        v["alice"]["kem_key_hash_hex"].as_str().unwrap()
    );
    assert_eq!(alice.short_address, v["alice"]["short_address"].as_str().unwrap());
    assert_eq!(alice.full_address, v["alice"]["full_address"].as_str().unwrap());
    assert_eq!(
        to_hex(&derive_self_memo_key(alice.nk.clone()).unwrap()),
        v["alice"]["self_memo_key_hex"].as_str().unwrap()
    );
    assert_eq!(
        to_hex(&derive_decoy_key(alice.nk.clone()).unwrap()),
        v["alice"]["decoy_key_hex"].as_str().unwrap()
    );
    assert_eq!(
        to_hex(&compute_kem_key_hash_ffi(alice.xwing_pk.clone()).unwrap()),
        v["alice"]["kem_key_hash_hex"].as_str().unwrap()
    );

    assert_eq!(bob.short_address, v["bob"]["short_address"].as_str().unwrap());
    assert_eq!(bob.full_address, v["bob"]["full_address"].as_str().unwrap());

    let alice_sub1 = derive_subaccount_keys(alice_seed.clone(), 1).expect("alice sub1");
    assert_ne!(alice_sub1.short_address, alice.short_address);
    assert!(is_valid_audren_address(alice_sub1.short_address.clone()));
    assert!(is_valid_audren_address(alice_sub1.full_address.clone()));

    let alice_fvk = export_full_viewing_key(alice_seed.clone()).unwrap();
    let bob_fvk = export_full_viewing_key(bob_seed.clone()).unwrap();
    let sub1_fvk = export_subaccount_full_viewing_key(alice_seed.clone(), 1).unwrap();
    assert_eq!(alice_fvk.spend_pk, alice.spend_pk);
    assert_eq!(alice_fvk.nk, alice.nk);
    assert_eq!(sub1_fvk.spend_pk, alice_sub1.spend_pk);

    let sess0 = derive_defi_session_keypair(alice_seed.clone(), "kamino".into(), 0).unwrap();
    assert_eq!(
        sess0.pubkey_b58,
        v["alice_defi_session_0"]["pubkey_b58"].as_str().unwrap()
    );

    assert!(is_valid_audren_address(alice.short_address.clone()));
    assert!(is_valid_audren_address(alice.full_address.clone()));
    assert!(!is_valid_audren_address("not-an-address".into()));
    let dec_short = decode_audren_address(alice.short_address.clone()).unwrap();
    assert_eq!(dec_short.spend_pk, alice.spend_pk);
    assert_eq!(dec_short.kem_key_hash, alice.kem_key_hash);
    let dec_full = decode_audren_full_address(alice.full_address.clone()).unwrap();
    assert_eq!(dec_full.spend_pk, alice.spend_pk);
    assert_eq!(dec_full.xwing_pk, alice.xwing_pk);
    assert_eq!(
        encode_audren_address(alice.spend_pk.clone(), alice.kem_key_hash.clone()).unwrap(),
        alice.short_address
    );
    assert_eq!(
        encode_audren_full_address(alice.spend_pk.clone(), alice.xwing_pk.clone()).unwrap(),
        alice.full_address
    );

    let payment_uri = build_audren_payment_uri(FfiPaymentUriParams {
        address: bob.short_address.clone(),
        amount: Some(1_500_000),
        mint: Some(wsol_b58.clone()),
        memo: Some("INV-2026-V2".into()),
    })
    .unwrap();
    assert_eq!(payment_uri, v["xwing_memos"]["payment_uri"].as_str().unwrap());
    let parsed_uri = parse_audren_payment_uri(payment_uri).unwrap();
    assert_eq!(parsed_uri.address, bob.short_address);
    assert_eq!(parsed_uri.amount, Some(1_500_000));
    assert_eq!(parsed_uri.mint.as_deref(), Some(wsol_b58.as_str()));
    assert_eq!(parsed_uri.memo.as_deref(), Some("INV-2026-V2"));
    assert!(parsed_uri.payment_id.is_some());

    // 3. Poseidon2(t=3) & X-Wing KEM
    let zero32 = vec![0u8; 32];
    let mut one32 = vec![0u8; 32];
    one32[31] = 1;
    let mut two32 = vec![0u8; 32];
    two32[31] = 2;
    let mut three32 = vec![0u8; 32];
    three32[31] = 3;
    let perm = poseidon2_perm_t3_ffi(zero32.clone(), one32.clone(), two32.clone()).unwrap();
    for i in 0..3 {
        assert_eq!(
            to_hex(&perm[i]),
            v["poseidon2"]["perm_0_1_2_hex"][i].as_str().unwrap()
        );
    }
    assert_eq!(
        to_hex(&poseidon2_hash3_ffi(one32, two32, three32).unwrap()),
        v["poseidon2"]["hash3_1_2_3_hex"].as_str().unwrap()
    );
    assert_eq!(
        to_hex(&derive_asset_id_bytes(WSOL_MINT.to_vec()).unwrap()),
        v["poseidon2"]["asset_id_wsol_hex"].as_str().unwrap()
    );

    let eseed = from_hex(v["xwing_memos"]["kem_eseed_hex"].as_str().unwrap());
    let encap = xwing_encapsulate_derand_ffi(bob.xwing_pk.clone(), eseed.clone()).unwrap();
    assert_eq!(to_hex(&encap.ciphertext), v["xwing_memos"]["kem_ct_hex"].as_str().unwrap());
    assert_eq!(
        to_hex(&encap.shared_secret),
        v["xwing_memos"]["kem_ss_hex"].as_str().unwrap()
    );
    assert_eq!(to_hex(&encap.kem_id), v["xwing_memos"]["kem_id_hex"].as_str().unwrap());
    assert_eq!(
        compute_kem_id_ffi(encap.ciphertext.clone()).unwrap(),
        encap.kem_id
    );
    assert_eq!(
        xwing_decapsulate_ffi(bob.xwing_seed.clone(), encap.ciphertext.clone()).unwrap(),
        encap.shared_secret
    );

    // 4. All 18 canonical `audren_pq1_*` PDAs
    let pdas = &v["pdas"];
    let pool_id = pdas["pool_id"].as_u64().unwrap() as u32;
    let page_seq = pdas["page_seq"].as_u64().unwrap();
    let shard_id = pdas["shard_id"].as_u64().unwrap() as u8;
    let nf_sample = from_hex(pdas["nullifier_hex"].as_str().unwrap());
    let kem_hash = from_hex(pdas["kem_key_hash_hex"].as_str().unwrap());
    let cp_ag = from_hex(pdas["checkpoint_a_global_hex"].as_str().unwrap());
    let cp_sha = from_hex(pdas["checkpoint_sha256_root_hex"].as_str().unwrap());

    let assert_pda = |res: audren_ffi::FfiPdaResult, key: &str| {
        assert_eq!(res.address, pdas[key]["address"].as_str().unwrap(), "PDA {key}");
        assert_eq!(res.bump as u64, pdas[key]["bump"].as_u64().unwrap(), "bump {key}");
    };
    assert_pda(derive_pool_pda(pid.clone(), pool_id).unwrap(), "pool");
    assert_pda(derive_vault_auth_pda(pid.clone(), pool_id).unwrap(), "vault_auth");
    assert_pda(derive_tree_pda(pid.clone(), pool_id).unwrap(), "tree");
    assert_pda(derive_rent_vault_pda(pid.clone(), pool_id).unwrap(), "rent_vault");
    let roots_res = derive_roots_pda(pid.clone(), pool_id).unwrap();
    assert_pda(roots_res.clone(), "roots");
    assert_pda(derive_bundle_pda(pid.clone(), pool_id, page_seq).unwrap(), "bundle");
    assert_pda(derive_sibling_pda(pid.clone(), pool_id, page_seq).unwrap(), "sibling");
    assert_pda(derive_subroot_pda(pid.clone(), pool_id, page_seq).unwrap(), "subroot");
    assert_pda(derive_memo_pda(pid.clone(), pool_id, page_seq).unwrap(), "memo");
    assert_pda(derive_kem_pda(pid.clone(), pool_id, page_seq).unwrap(), "kem");
    assert_pda(
        derive_kem_key_registry_pda(pid.clone(), kem_hash).unwrap(),
        "kem_key_registry",
    );
    assert_pda(derive_nf_page_pda(pid.clone(), pool_id, page_seq).unwrap(), "nf_page");
    assert_pda(
        derive_nullifier_pda(pid.clone(), pool_id, nf_sample.clone()).unwrap(),
        "nullifier",
    );
    assert_pda(derive_escrow_pda(pid.clone(), pool_id, shard_id).unwrap(), "escrow");
    assert_pda(derive_unwrap_pda(pid.clone(), pool_id, nf_sample).unwrap(), "unwrap");
    assert_pda(derive_guardian_pda(pid.clone(), pool_id).unwrap(), "guardian");
    assert_pda(
        derive_vault_guard_pda(pid.clone(), pool_id, wsol_b58.clone()).unwrap(),
        "vault_guard_wsol",
    );
    assert_pda(
        derive_root_checkpoint_pda(pid.clone(), pool_id, VK_ID_DEFAULT, cp_ag.clone(), cp_sha.clone())
            .unwrap(),
        "root_checkpoint",
    );

    let vault_auth_b58 = pdas["vault_auth"]["address"].as_str().unwrap().to_string();
    let vault_wsol_ata = derive_ata(vault_auth_b58, token_prog_b58.clone(), wsol_b58.clone()).unwrap();
    assert!(!vault_wsol_ata.is_empty());

    // 5. Hybrid PQ X-Wing memos, self memos, constant-shape padding & dynamic memos
    let xw_memo = encrypt_note_memo_derand_ffi(
        bob.full_address.clone(),
        2_500_000,
        wsol_b58.clone(),
        Some("INV-2026-V2".into()),
        eseed,
    )
    .unwrap();
    assert_eq!(
        to_hex(&xw_memo.memo_entry),
        v["xwing_memos"]["xwing_memo_entry_hex"].as_str().unwrap()
    );
    assert_eq!(to_hex(&xw_memo.kem_ct), v["xwing_memos"]["kem_ct_hex"].as_str().unwrap());
    let dec_xw = try_decrypt_memo_entry_ffi(
        bob_fvk.clone(),
        xw_memo.memo_entry.clone(),
        Some(xw_memo.kem_ct.clone()),
        false,
        false,
    )
    .unwrap()
    .expect("bob decrypts X-Wing memo");
    assert_eq!(dec_xw.amount, 2_500_000);
    assert!(
        try_decrypt_memo_entry_ffi(
            alice_fvk.clone(),
            xw_memo.memo_entry.clone(),
            Some(xw_memo.kem_ct.clone()),
            false,
            false,
        )
        .unwrap()
        .is_none(),
        "alice must not decrypt bob's X-Wing memo"
    );

    let rand_xw =
        encrypt_note_memo(bob.full_address.clone(), 42, wsol_b58.clone(), None).unwrap();
    assert_eq!(rand_xw.memo_entry.len(), MEMO_ENTRY_WIRE_LEN);
    assert_eq!(rand_xw.kem_ct.len(), XWING_CT_LEN);
    let rand_self =
        encrypt_self_note_memo(alice_fvk.clone(), 99, wsol_b58.clone(), Some("SELF-1".into()))
            .unwrap();
    let dec_rand_self =
        try_decrypt_memo_entry_ffi(alice_fvk.clone(), rand_self.memo_entry, None, false, false)
            .unwrap()
            .expect("alice decrypts random self memo");
    assert_eq!(dec_rand_self.amount, 99);

    let padded_self = encrypt_self_change_with_xwing_padding_ffi(
        alice.full_address.clone(),
        123,
        wsol_b58.clone(),
        None,
    )
    .unwrap();
    let dec_padded = try_decrypt_memo_entry_ffi(
        alice_fvk.clone(),
        padded_self.memo_entry,
        Some(padded_self.kem_ct),
        false,
        false,
    )
    .unwrap()
    .expect("alice decrypts padded self memo");
    assert_eq!(dec_padded.amount, 123);

    let dyn_xw = prepare_dynamic_note_memo(bob.full_address.clone()).unwrap();
    assert_eq!(dyn_xw.memo_input_106.len(), MEMO_ENTRY_WIRE_LEN);
    assert!(dyn_xw.kem_ct.is_some());
    let dyn_self = prepare_dynamic_self_note_memo(alice_fvk.clone()).unwrap();
    assert!(dyn_self.kem_ct.is_none());

    let self_memo_vec = from_hex(v["xwing_memos"]["self_memo_entry_hex"].as_str().unwrap());
    let dec_self_vec =
        try_decrypt_memo_entry_ffi(alice_fvk.clone(), self_memo_vec.clone(), None, false, false)
            .unwrap()
            .expect("alice decrypts vector self memo");
    assert_eq!(dec_self_vec.amount, 750_000);
    let rfd_blind_42 = derive_refund_blinding_ffi(vec![0x42; 32]).unwrap();
    assert_eq!(rfd_blind_42.len(), 32);
    assert_ne!(rfd_blind_42, vec![0u8; 32]);
    let rfd_mask_52 = derive_refund_mask_72_ffi(vec![0x52; 72]).unwrap();
    assert_eq!(rfd_mask_52.len(), 72);
    assert_ne!(rfd_mask_52, vec![0u8; 72]);

    // 6. BLS12-381 Groth16 proving, context hashes & all 10 v2 instruction builders
    let memos_2 = [xw_memo.memo_entry.as_slice(), self_memo_vec.as_slice()].concat();
    let ctx_priv = compute_transact_ctx_hash_ffi(FfiTransactCtxHashParams {
        program_id: pid.clone(),
        pool_id,
        vk_id: VK_ID_DEFAULT,
        output_mask: 0b011,
        kem_mask: 0b001,
        asset_mode: ASSET_MODE_PRIVATE,
        unwrap_wsol: false,
        recipient_key: vec![0u8; 32],
        relayer_fee_key: vec![0u8; 32],
        public_asset_id: vec![0u8; 32],
        public_amount_out: 0,
        relayer_fee_amount: 0,
        memos_bytes: memos_2,
    })
    .unwrap();
    assert_eq!(
        to_hex(&ctx_priv),
        v["context_and_instructions"]["transact_private_ctx_hex"].as_str().unwrap()
    );

    let wsol_asset = from_hex(v["poseidon2"]["asset_id_wsol_hex"].as_str().unwrap());
    let ctx_pub = compute_transact_ctx_hash_ffi(FfiTransactCtxHashParams {
        program_id: pid.clone(),
        pool_id,
        vk_id: VK_ID_DEFAULT,
        output_mask: 0,
        kem_mask: 0,
        asset_mode: ASSET_MODE_PUBLIC,
        unwrap_wsol: true,
        recipient_key: vec![0x77; 32],
        relayer_fee_key: vec![0x88; 32],
        public_asset_id: wsol_asset.clone(),
        public_amount_out: 900_000,
        relayer_fee_amount: 10_000,
        memos_bytes: vec![],
    })
    .unwrap();
    assert_eq!(
        to_hex(&ctx_pub),
        v["context_and_instructions"]["transact_public_ctx_hex"].as_str().unwrap()
    );

    let exec_ctx = compute_exec_ctx_hash_ffi(FfiExecCtxHashParams {
        program_id: pid.clone(),
        pool_id,
        vk_id: VK_ID_DEFAULT,
        escrow_shard: 5,
        change_mask: 0b01,
        fee_on_output: true,
        refund_leftover: true,
        zero_output: false,
        native_sol_in: false,
        native_sol_out: false,
        separate_hook_accounts: false,
        has_out_kem: true,
        asset_in: wsol_asset.clone(),
        amount_in: 1_000_000,
        relayer_fee_amount: 5_000,
        relayer_fee_key: vec![0x88; 32],
        asset_out: wsol_asset,
        min_amount_out: 950_000,
        router_prog: Address::new_from_array([0x99u8; 32]).to_string(),
        router_accounts: vec![FfiAccountMeta {
            pubkey: Address::new_from_array([0x66u8; 32]).to_string(),
            is_signer: false,
            is_writable: true,
        }],
        payer: None,
        escrow_in_ata: None,
        escrow_out_ata: None,
        vault_in_ata: None,
        vault_out_ata: None,
        extra_writable: vec![],
        out_stealth_owner: xw_memo.stealth_owner,
        out_blinding: vec![0x42; 32],
        rfd_blinding: rfd_blind_42,
        dyn_memo_head: vec![0x51; 34],
        dyn_mask_72: vec![0x52; 72],
        router_ix_data: vec![0xde, 0xad, 0xbe, 0xef],
        change_memos: self_memo_vec,
    })
    .unwrap();
    assert_eq!(
        to_hex(&exec_ctx),
        v["context_and_instructions"]["exec_ctx_hex"].as_str().unwrap()
    );

    assert_eq!(
        to_hex(&compute_soundness_canary_ctx_ffi(pid.clone(), pool_id, VK_ID_DEFAULT).unwrap()),
        v["context_and_instructions"]["canary_ctx_hex"].as_str().unwrap()
    );

    let witness_bytes = from_hex(v["groth16_abi"]["witness_hex"].as_str().unwrap());
    let prove_seed = from_hex(v["groth16_abi"]["prove_seed_hex"].as_str().unwrap());
    let proved = prove_joinsplit_witness_bytes(witness_bytes, prove_seed).unwrap();
    assert_eq!(proved.len(), 480);
    assert_eq!(
        to_hex(&proved[0..192]),
        v["groth16_abi"]["proof_192_hex"].as_str().unwrap()
    );
    assert_eq!(
        to_hex(&proved[192..224]),
        v["groth16_abi"]["nf0_hex"].as_str().unwrap()
    );

    let init_ix = build_init_pool_ix(
        pid.clone(),
        sess0.pubkey_b58.clone(),
        1,
        sess0.pubkey_b58.clone(),
        32,
        100_000,
        50_000,
        2_000_000,
        216_000,
    )
    .unwrap();
    assert_eq!(init_ix.data[0], TAG_INIT_POOL);

    let open_ix = build_open_page_ix(
        pid.clone(),
        sess0.pubkey_b58.clone(),
        OPEN_PAGE_KIND_MEMO,
        pool_id,
        1,
        Some(50_000),
    )
    .unwrap();
    assert_eq!(open_ix.data[0], TAG_OPEN_PAGE);
    assert_eq!(
        to_hex(&open_ix.data),
        v["context_and_instructions"]["open_page_memo_data_hex"].as_str().unwrap()
    );

    let dep_ix = build_deposit_ix(FfiDepositParams {
        program_id: pid.clone(),
        depositor: sess0.pubkey_b58.clone(),
        pool_id,
        mint: wsol_b58.clone(),
        token_program: token_prog_b58.clone(),
        source_account: sess0.pubkey_b58.clone(),
        vault_ata: vault_wsol_ata.clone(),
        amount: 2_500_000,
        user_pre: from_hex(v["poseidon2"]["deposit_user_pre_hex"].as_str().unwrap()),
        memo_106: xw_memo.memo_entry.clone(),
        kem_ct: Some(xw_memo.kem_ct.clone()),
        native_sol: true,
        fee_from_amount: false,
        dynamic_memo: false,
        separate_rent_payer: None,
        bundle_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        kem_seq: Some(0),
        next_bundle_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        hook_accounts: vec![],
    })
    .unwrap();
    assert_eq!(dep_ix.data[0], TAG_DEPOSIT);

    let reg_ix =
        build_register_kem_key_ix(pid.clone(), sess0.pubkey_b58.clone(), bob.xwing_pk.clone())
            .unwrap();
    assert_eq!(reg_ix.data[0], TAG_REGISTER_KEM_KEY);
    assert_eq!(reg_ix.data.len(), 1 + XWING_PK_LEN);

    let tx_ix = build_transact_ix(FfiTransactParams {
        program_id: pid.clone(),
        payer: sess0.pubkey_b58.clone(),
        pool_id,
        vk_id: VK_ID_DEFAULT,
        output_mask: 0,
        kem_mask: 0,
        root_ring_kind: ROOT_RING_EPOCH,
        root_ring_idx: 0,
        proof_192: proved[0..192].to_vec(),
        nf0: proved[192..224].to_vec(),
        nf1: proved[224..256].to_vec(),
        cm0: proved[256..288].to_vec(),
        cm1: proved[288..320].to_vec(),
        cm2: proved[320..352].to_vec(),
        b_inner: proved[352..384].to_vec(),
        public_amount_out: 10_000_000,
        relayer_fee_amount: 0,
        memos: vec![],
        kem_cts: vec![],
        bundle_seq: 0,
        sibling_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        nf_page_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_sibling_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        next_nf_seq: None,
        public_mint: Some(wsol_b58.clone()),
        public_vault_ata: Some(vault_wsol_ata),
        public_token_program: Some(token_prog_b58),
        public_recipient: Some(sess0.pubkey_b58.clone()),
        public_relayer_fee_recipient: Some(sys_b58),
        public_unwrap_wsol: true,
        hook_accounts: vec![],
    })
    .unwrap();
    assert_eq!(tx_ix.data[0], TAG_TRANSACT);

    assert_eq!(
        build_set_paused_ix(pid.clone(), sess0.pubkey_b58.clone(), pool_id, 1, false)
            .unwrap()
            .data[0],
        TAG_SET_PAUSED
    );
    assert_eq!(
        build_update_pool_params_ix(pid.clone(), sess0.pubkey_b58.clone(), pool_id, 1, 2, 3)
            .unwrap()
            .data[0],
        TAG_UPDATE_POOL
    );
    assert_eq!(
        build_update_pool_set_guardian_ix(
            pid.clone(),
            sess0.pubkey_b58.clone(),
            pool_id,
            sess0.pubkey_b58.clone(),
            None,
        )
        .unwrap()
        .data[0],
        TAG_UPDATE_POOL
    );
    assert_eq!(
        build_update_pool_set_vault_guard_ix(
            pid.clone(),
            sess0.pubkey_b58.clone(),
            pool_id,
            wsol_b58.clone(),
            true,
            1_000_000,
            216_000,
            250_000,
            false,
            None,
        )
        .unwrap()
        .data[0],
        TAG_UPDATE_POOL
    );
    assert_eq!(
        build_update_pool_set_timelock_delay_ix(
            pid.clone(),
            sess0.pubkey_b58.clone(),
            pool_id,
            216_000,
        )
        .unwrap()
        .data[0],
        TAG_UPDATE_POOL
    );
    assert_eq!(
        build_update_pool_queue_timelock_ix(
            pid.clone(),
            sess0.pubkey_b58.clone(),
            pool_id,
            1,
            vec![0x11; 32],
        )
        .unwrap()
        .data[0],
        TAG_UPDATE_POOL
    );
    assert_eq!(
        build_update_pool_cancel_timelock_ix(
            pid.clone(),
            sess0.pubkey_b58.clone(),
            pool_id,
            false,
        )
        .unwrap()
        .data[0],
        TAG_UPDATE_POOL
    );
    assert_eq!(
        build_update_pool_rotate_vk_ix(pid.clone(), sess0.pubkey_b58.clone(), pool_id, 1)
            .unwrap()
            .data[0],
        TAG_UPDATE_POOL
    );
    assert_eq!(
        build_trip_soundness_canary_ix(pid.clone(), pool_id, VK_ID_DEFAULT, vec![0u8; 192])
            .unwrap()
            .data[0],
        TAG_TRIP_SOUNDNESS_CANARY
    );
    let archive_ix = build_archive_root_ix(
        pid.clone(),
        sess0.pubkey_b58.clone(),
        pool_id,
        VK_ID_DEFAULT,
        ROOT_RING_EPOCH,
        0,
        cp_ag,
        cp_sha,
    )
    .unwrap();
    assert_eq!(archive_ix.data[0], TAG_ARCHIVE_ROOT);
    assert_eq!(
        to_hex(&archive_ix.data),
        v["context_and_instructions"]["archive_root_data_hex"].as_str().unwrap()
    );

    // 7. CompactWalletStore, rent fee, rollovers & HRW decoys
    let store_json = compact_store_new_json(pool_id, 0).unwrap();
    let summary = compact_store_summary_ffi(store_json).unwrap();
    assert_eq!(summary.pool_id, pool_id);
    assert!(summary.notes.is_empty());

    let fee_no_kem = deterministic_deposit_rent_fee_ffi(10_000_000, 10_000_000, false, 72_289_920, 69_394_560, 71_621_760);
    let fee_with_kem = deterministic_deposit_rent_fee_ffi(10_000_000, 10_000_000, true, 72_289_920, 69_394_560, 71_621_760);
    assert!(fee_with_kem > fee_no_kem);

    let mut fake_tree = vec![0u8; TREE_STATE_LEN];
    fake_tree[0..8].copy_from_slice(&TREE_MAGIC);
    fake_tree[8] = PROTOCOL_VERSION;
    fake_tree[TR_OFF_NEXT_KEM..TR_OFF_NEXT_KEM + 8].copy_from_slice(&8u64.to_le_bytes());
    let roll = compute_page_rollovers_ffi(fake_tree.clone(), 1, 0, 1, 2, 0, false).unwrap();
    assert_eq!(roll.bundle_seq, 0);
    assert_eq!(roll.next_kem_seq, Some(1));
    let opens =
        plan_auto_open_pages_ffi(pid.clone(), pool_id, fake_tree, 1, 0, 1, 2, 0, vec![]).unwrap();
    assert!(opens.iter().any(|o| o.page_seq == 1));

    let dk = derive_decoy_key(alice.nk.clone()).unwrap();
    let decoys = select_hrw_page_decoys_ffi(dk, "bundle".into(), 0, 0, 32, vec![1, 5], 8).unwrap();
    assert_eq!(decoys.len(), 6);
    assert!(!decoys.contains(&1) && !decoys.contains(&5));

    // 8. Mode 1 Selective Disclosure & Mode 3 Threshold Balance Proof
    let (m1_pool_id, m1_parsed) = audren_client::keys::SelectiveDisclosureProof::from_canonical_json(
        v["modes_1_and_3"]["mode1_receipt_json"].as_str().unwrap(),
    )
    .expect("canonical Mode 1 receipt vector must parse via public importer");
    assert_eq!(m1_pool_id, 0);
    let sd = FfiSelectiveDisclosureProof {
        recipient_spend_pk: m1_parsed.recipient_spend_pk.to_vec(),
        mint: m1_parsed.mint.to_vec(),
        amount: m1_parsed.amount,
        tweak: m1_parsed.tweak.to_vec(),
        effective_blinding: m1_parsed.effective_blinding.to_vec(),
        stealth_owner: m1_parsed.stealth_owner.to_vec(),
        commitment: m1_parsed.commitment.to_vec(),
        bundle_index: m1_parsed.bundle_index,
        slot_in_bundle: m1_parsed.slot_in_bundle,
    };
    let leaf0 = from_hex(v["forest"]["inserted_leaves_hex"][0].as_str().unwrap());
    assert!(verify_selective_disclosure_field_consistency(sd.clone()).unwrap());
    assert!(verify_selective_disclosure_proof(sd.clone(), leaf0.clone(), None).unwrap());
    let mut sd_bad = sd;
    sd_bad.amount += 1;
    assert!(!verify_selective_disclosure_proof(sd_bad, leaf0, None).unwrap());

    let bp_header = v["modes_1_and_3"]["mode3_header"].as_str().unwrap().to_string();
    let bp_json = decode_balance_proof_header_ffi(bp_header.clone()).unwrap();
    assert_eq!(encode_balance_proof_header_ffi(bp_json.clone()).unwrap(), bp_header);
    let bp_domain = v["modes_1_and_3"]["mode3_verifier_domain"]
        .as_str()
        .unwrap()
        .to_string();
    let bp_challenge =
        derive_gateway_holdings_challenge_ffi(bp_domain.clone(), wsol_b58.clone(), 0).unwrap();
    assert_eq!(
        to_hex(&bp_challenge),
        v["modes_1_and_3"]["mode3_challenge_hex"].as_str().unwrap()
    );
    let bp_ctx = compute_balance_proof_ctx_hash_ffi(
        pid.clone(),
        pool_id,
        VK_ID_DEFAULT,
        wsol_b58.clone(),
        10_000_000,
        10_000_000,
        0,
        1,
        bp_domain.clone(),
        bp_challenge.clone(),
        1_900_000_000,
    )
    .unwrap();
    assert_eq!(
        to_hex(&bp_ctx),
        v["modes_1_and_3"]["mode3_ctx_hash_hex"].as_str().unwrap()
    );
    let bp_exp = FfiBalanceProofExpectation {
        program_id: pid.clone(),
        pool_id,
        expected_vk_id: VK_ID_DEFAULT,
        mint: wsol_b58.clone(),
        min_threshold: 10_000_000,
        verifier_domain: bp_domain,
        challenge: bp_challenge,
        now_unix_override: Some(1_800_000_000),
        check_expiry: true,
        require_expiry: true,
        allow_retired_vk_checkpoints: false,
        max_sub_proofs: 8,
    };
    let bp_summary =
        verify_threshold_balance_proof_crypto_ffi(bp_json.clone(), bp_exp.clone()).unwrap();
    assert_eq!(bp_summary.proven_threshold, 10_000_000);
    assert_eq!(bp_summary.sub_proof_count, 1);
    let bp_rpc = balance_proof_rpc_accounts_ffi(bp_json.clone(), bp_exp.clone()).unwrap();
    assert_eq!(bp_rpc.roots_pda, roots_res.address);
    assert_eq!(bp_rpc.nullifier_pdas.len(), 1);
    let mut bp_expired = bp_exp;
    bp_expired.now_unix_override = Some(2_000_000_000);
    assert!(verify_threshold_balance_proof_crypto_ffi(bp_json, bp_expired).is_err());

    // 9. Portable Bearer Notes with PQ-Symmetric Memos (`audren-bearer/v2`)
    let bearer_secret = from_hex(v["bearer"]["secret_hex"].as_str().unwrap());
    let bearer_keys = derive_bearer_keys_ffi(bearer_secret.clone()).unwrap();
    assert_eq!(
        bearer_keys.short_address,
        v["bearer"]["short_address"].as_str().unwrap()
    );
    assert_eq!(
        bearer_keys.full_address,
        v["bearer"]["full_address"].as_str().unwrap()
    );
    let derived_bseed = derive_bearer_seed_ffi(bearer_secret.clone(), 0).unwrap();
    assert_eq!(
        to_hex(&derived_bseed),
        v["bearer"]["derived_seed_hex"].as_str().unwrap()
    );
    let _ = alice_seed;

    let encoded_bearer = encode_bearer_note_ffi(FfiEncodeBearerNoteParams {
        secret: bearer_secret.clone(),
        pool_id: 0,
        bundle_index: 1,
        memo_index: 2,
        network: "mainnet".into(),
    })
    .unwrap();
    assert_eq!(encoded_bearer, v["bearer"]["encoded_note"].as_str().unwrap());
    assert!(is_valid_bearer_note_ffi(encoded_bearer.clone()));
    assert!(!is_valid_bearer_note_ffi("not-a-bearer".into()));
    let claim_uri = build_bearer_claim_uri_ffi(encoded_bearer.clone(), None).unwrap();
    assert_eq!(claim_uri, v["bearer"]["claim_uri"].as_str().unwrap());
    let dec_bearer = decode_bearer_note_ffi(claim_uri).unwrap();
    assert_eq!(dec_bearer.version, 2);
    assert_eq!(dec_bearer.network, "mainnet");
    assert_eq!(dec_bearer.short_address, bearer_keys.short_address);

    let prep_bearer = prepare_bearer_note_ffi(
        bearer_secret.clone(),
        Some(vec![0x55; 32]),
        500_000,
        wsol_b58,
        Some("GIFT-1".into()),
    )
    .unwrap();
    assert_eq!(prep_bearer.memo_entry.len(), MEMO_ENTRY_WIRE_LEN);
    let prep_dyn_bearer =
        prepare_dynamic_bearer_deposit_ffi(bearer_secret, Some(vec![0x56; 32])).unwrap();
    assert_eq!(prep_dyn_bearer.memo_input_106.len(), MEMO_ENTRY_WIRE_LEN);

    let b_pages = plan_bearer_inspect_pages_ffi(encoded_bearer.clone(), None, 1000, 1000).unwrap();
    let expected_b_pages: Vec<String> = v["bearer"]["inspect_bundle_pages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect();
    assert_eq!(b_pages.addresses, expected_b_pages);
    let b_sibs =
        plan_bearer_inspect_siblings_ffi(encoded_bearer.clone(), None, 0, 500).unwrap();
    let expected_b_sibs: Vec<String> = v["bearer"]["inspect_sibling_pages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect();
    assert_eq!(b_sibs.addresses, expected_b_sibs);
    let b_nfs = plan_bearer_inspect_nullifiers_ffi(
        encoded_bearer,
        from_hex(v["pdas"]["nullifier_hex"].as_str().unwrap()),
        None,
        0,
    )
    .unwrap();
    let expected_b_nfs: Vec<String> = v["bearer"]["inspect_nullifiers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect();
    assert_eq!(b_nfs.addresses, expected_b_nfs);

    let hrw_actual = select_hrw_page_decoys_ffi(
        derive_decoy_key(alice.nk.clone()).unwrap(),
        "memo".into(),
        42,
        0,
        64,
        vec![3, 17],
        8,
    )
    .unwrap();
    let expected_hrw: Vec<u64> = v["bearer"]["hrw_decoys_memo_8_of_64"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_u64().unwrap())
        .collect();
    assert_eq!(hrw_actual, expected_hrw);

    let parsed_plus_lit =
        parse_audren_payment_uri(format!("audren:{}?memo=INV+42", bob.short_address)).unwrap();
    let parsed_plus_enc =
        parse_audren_payment_uri(format!("audren:{}?memo=INV%2B42", bob.short_address)).unwrap();
    let parsed_space_enc =
        parse_audren_payment_uri(format!("audren:{}?memo=INV%2042", bob.short_address)).unwrap();
    assert_eq!(parsed_plus_lit.memo.as_deref(), Some("INV+42"));
    assert_eq!(parsed_plus_enc.memo.as_deref(), Some("INV+42"));
    assert_eq!(parsed_space_enc.memo.as_deref(), Some("INV 42"));
    assert_eq!(
        to_hex(&parsed_plus_lit.payment_id.unwrap()),
        v["xwing_memos"]["uri_plus_literal_payment_id_hex"].as_str().unwrap()
    );
    assert_eq!(
        to_hex(&parsed_plus_enc.payment_id.unwrap()),
        v["xwing_memos"]["uri_plus_encoded_payment_id_hex"].as_str().unwrap()
    );
    assert_eq!(
        to_hex(&parsed_space_enc.payment_id.unwrap()),
        v["xwing_memos"]["uri_space_encoded_payment_id_hex"].as_str().unwrap()
    );
    let uri_apos = build_audren_payment_uri(FfiPaymentUriParams {
        address: bob.short_address.clone(),
        amount: None,
        mint: None,
        memo: Some("INV'26".into()),
    })
    .unwrap();
    assert_eq!(uri_apos, v["xwing_memos"]["uri_apostrophe_built"].as_str().unwrap());
    assert!(parse_audren_payment_uri(format!("audren:{}?memo=INV#frag", bob.short_address)).is_err());
    let parsed_mixed = parse_audren_payment_uri(format!("AuDrEn:{}?amount=1", bob.short_address)).unwrap();
    assert_eq!(parsed_mixed.amount, Some(1));
    assert!(parse_audren_payment_uri(bob.short_address.clone()).is_err());
    assert!(parse_audren_payment_uri(format!("audren://{}", bob.short_address)).is_err());
    assert!(parse_audren_payment_uri(format!("audren:{}?", bob.short_address)).is_err());
    assert!(parse_audren_payment_uri(format!("audren:{}?amount=1&", bob.short_address)).is_err());
    assert!(parse_audren_payment_uri(format!("audren:{}?amount=+5", bob.short_address)).is_err());
    assert!(parse_audren_payment_uri(format!("audren:{}?amount=001", bob.short_address)).is_err());
    for bad in v["xwing_memos"]["uri_invalid_cases"].as_array().unwrap() {
        assert!(parse_audren_payment_uri(bad.as_str().unwrap().to_string()).is_err());
    }
    assert!(build_audren_payment_uri(FfiPaymentUriParams {
        address: bob.short_address.clone(),
        amount: None,
        mint: Some(" So11111111111111111111111111111111111111112 ".to_string()),
        memo: None,
    })
    .is_err());
    assert_eq!(
        to_hex(&derive_refund_blinding_ffi(from_hex(v["xwing_memos"]["refund_blinding_input_hex"].as_str().unwrap())).unwrap()),
        v["xwing_memos"]["refund_blinding_hex"].as_str().unwrap()
    );
    assert_eq!(
        to_hex(&derive_refund_mask_72_ffi(from_hex(v["xwing_memos"]["refund_mask_72_input_hex"].as_str().unwrap())).unwrap()),
        v["xwing_memos"]["refund_mask_72_hex"].as_str().unwrap()
    );

    // 10. Zero-panic malformed input guards (incl. multibyte UTF-8 hex rejection & nonzero ExecViaEscrow 480 B output check)
    let non_ascii_64b = "é".repeat(32); // 64 UTF-8 bytes, multibyte chars crossing 2-byte offsets
    assert!(audren_ffi::plan_multi_note_spend_ffi(
        compact_store_new_json(pool_id, 0).unwrap(),
        Address::new_from_array(WSOL_MINT).to_string(),
        1,
        "economy".into(),
        2,
        0,
        vec![non_ascii_64b],
    )
    .is_err());

    // Verify prove_joinsplit_witness_bytes serializes pi[58..61] = (exec_pre, out_pre, rfd_pre)
    // accurately on a nonzero ExecViaEscrow witness (bytes 384..480).
    {
        use audren_circuits::{
            encode_joinsplit_witness_bytes,
            joinsplit::{
                ExecOutputParams, JoinSplitInputWitness, JoinSplitOutputWitness,
                JoinSplitRedundantForestCircuit,
            },
            merkle::RedundantForest,
            note::{compute_deposit_bundle, compute_deposit_user_pre, derive_asset_id, derive_spend_pk, derive_stealth_owner},
            poseidon::{fr_from_be_bytes_strict, fr_to_be_bytes},
        };
        use ark_bls12_381::Fr;
        let spend_sk_arr: [u8; 32] = alice.spend_sk.as_slice().try_into().unwrap();
        let spend_sk = fr_from_be_bytes_strict(&spend_sk_arr).unwrap();
        let asset_in = derive_asset_id(&WSOL_MINT);
        let asset_out = derive_asset_id(&[0xABu8; 32]);
        let st = derive_stealth_owner(derive_spend_pk(spend_sk), Fr::from(7u64));
        let bl = Fr::from(9u64);
        let leaf = compute_deposit_bundle(compute_deposit_user_pre(st, bl), asset_in, 5_000_000, 0);
        let mut forest = RedundantForest::new();
        forest.append(leaf).unwrap();
        let path0 = forest.witness(0).unwrap();
        let circ = JoinSplitRedundantForestCircuit {
            peaks: forest.peaks.to_vec(),
            tx_asset_id: asset_in,
            public_asset_id: asset_in,
            public_amount_out: 5_000_000,
            relayer_fee_amount: 0,
            ctx_hash: Fr::from(12345u64),
            omit_nf1: true,
            canary_flag: Fr::from(0u64),
            exec_params: Some(ExecOutputParams {
                out_asset_id: asset_out,
                out_stealth_owner: st,
                out_blinding: Fr::from(33u64),
                rfd_blinding: Fr::from(44u64),
            }),
            inputs: [
                JoinSplitInputWitness {
                    spend_sk,
                    tweak: Fr::from(7u64),
                    asset_id: asset_in,
                    amount: 5_000_000,
                    blinding: bl,
                    is_dummy: false,
                    bundle_kind: 0,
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
                JoinSplitInputWitness::dummy(spend_sk, asset_in, Fr::from(11u64)),
            ],
            outputs: [
                JoinSplitOutputWitness::inactive(asset_in),
                JoinSplitOutputWitness::inactive(asset_in),
                JoinSplitOutputWitness::inactive(asset_in),
            ],
        };
        let expected_pi = circ.full_public_inputs();
        let wb = encode_joinsplit_witness_bytes(&circ);
        let out480 = prove_joinsplit_witness_bytes(wb, vec![0x42u8; 32]).unwrap();
        assert_eq!(&out480[384..416], &fr_to_be_bytes(&expected_pi[58]));
        assert_eq!(&out480[416..448], &fr_to_be_bytes(&expected_pi[59]));
        assert_eq!(&out480[448..480], &fr_to_be_bytes(&expected_pi[60]));
        assert_ne!(&out480[384..416], &[0u8; 32]);
        assert_ne!(&out480[416..448], &[0u8; 32]);
        assert_ne!(&out480[448..480], &[0u8; 32]);
    }

    assert!(derive_keys_from_seed(vec![1, 2, 3]).is_err());
    // Rust Debug redaction on sensitive FFI records (must redact secrets and emit <REDACTED>)
    let alice_dbg = format!("{alice:?}");
    assert!(alice_dbg.contains("<REDACTED>"));
    assert!(!alice_dbg.contains(&format!("{:?}", alice.spend_sk)));
    assert!(!alice_dbg.contains(&format!("{:?}", alice.nk)));
    assert!(!alice_dbg.contains(&format!("{:?}", alice.xwing_seed)));
    let fvk_dbg = format!("{alice_fvk:?}");
    assert!(fvk_dbg.contains("<REDACTED>"));
    assert!(!fvk_dbg.contains(&format!("{:?}", alice_fvk.nk)));
    let sess_dbg = format!("{sess0:?}");
    assert!(sess_dbg.contains("<REDACTED>"));
    assert!(!sess_dbg.contains(&format!("{:?}", sess0.secret_key)));

    // FfiPoolState must preserve all three distinct rent fees (note, nf, kem)
    {
        use audren_core::layout::{
            PL_OFF_KEM_RENT_FEE, PL_OFF_MAGIC, PL_OFF_NF_RENT_FEE, PL_OFF_NOTE_RENT_FEE,
            PL_OFF_ROOT_EPOCH_INTERVAL, PL_OFF_VERSION, POOL_MAGIC, POOL_STATE_LEN,
        };
        let mut pool_raw = vec![0u8; POOL_STATE_LEN];
        pool_raw[PL_OFF_MAGIC..PL_OFF_MAGIC + 8].copy_from_slice(&POOL_MAGIC);
        pool_raw[PL_OFF_VERSION] = PROTOCOL_VERSION;
        pool_raw[PL_OFF_NOTE_RENT_FEE..PL_OFF_NOTE_RENT_FEE + 8]
            .copy_from_slice(&1_234_567u64.to_le_bytes());
        pool_raw[PL_OFF_NF_RENT_FEE..PL_OFF_NF_RENT_FEE + 8]
            .copy_from_slice(&2_345_678u64.to_le_bytes());
        pool_raw[PL_OFF_KEM_RENT_FEE..PL_OFF_KEM_RENT_FEE + 8]
            .copy_from_slice(&6_789_012u64.to_le_bytes());
        pool_raw[PL_OFF_ROOT_EPOCH_INTERVAL..PL_OFF_ROOT_EPOCH_INTERVAL + 8]
            .copy_from_slice(&64u64.to_le_bytes());
        let decoded_pool = decode_pool_state_account(pool_raw).unwrap();
        assert_eq!(decoded_pool.note_rent_fee, 1_234_567);
        assert_eq!(decoded_pool.nf_rent_fee, 2_345_678);
        assert_eq!(decoded_pool.kem_rent_fee, 6_789_012);
    }

    // select_hrw_page_decoys_ffi rejects unbounded target_total (zero-OOM / zero-panic)
    assert!(select_hrw_page_decoys_ffi(
        vec![0x11; 32],
        "memo".into(),
        0,
        0,
        u64::from(u32::MAX),
        vec![],
        u32::MAX,
    )
    .is_err());

    // Round 7 FFI regressions: canonical Mode 1 JSON round-trip/strictness & non-hex nullifier rejection
    {
        let m1_json = v["modes_1_and_3"]["mode1_receipt_json"].as_str().unwrap().to_string();
        let parsed = parse_selective_disclosure_proof_json(m1_json.clone()).unwrap();
        assert_eq!(parsed.pool_id, 0);
        assert!(format!("{parsed:?}").contains("<REDACTED>"));
        let re_exported =
            export_selective_disclosure_proof_json(parsed.proof.clone(), parsed.pool_id).unwrap();
        assert_eq!(re_exported, m1_json);
        let bad_slot = m1_json.replace("\"slotInBundle\": 0", "\"slotInBundle\": 256");
        assert_ne!(bad_slot, m1_json);
        assert!(parse_selective_disclosure_proof_json(bad_slot).is_err());
        let bad_ver = m1_json.replace("\"protocolVersion\": 2", "\"protocolVersion\": 2.0");
        assert_ne!(bad_ver, m1_json);
        assert!(parse_selective_disclosure_proof_json(bad_ver).is_err());
        // Codex R8 #19: duplicate unknown extension key must be rejected identically to TypeScript
        let dup_ext = m1_json.replacen("{", "{\"reference\":\"a\",\"reference\":\"b\",", 1);
        assert_ne!(dup_ext, m1_json);
        assert!(parse_selective_disclosure_proof_json(dup_ext).is_err());

        // Codex R7 #25: `+a` in a 64-char exclude_nullifiers hex string must be rejected, not parsed as 0x0a
        let empty_store = compact_store_new_json(0, 0).unwrap();
        let bad_hex = format!("+a{}", "00".repeat(31));
        assert!(plan_multi_note_spend_ffi(
            empty_store,
            Address::new_from_array(WSOL_MINT).to_string(),
            1_000,
            "economy".into(),
            2,
            0,
            vec![bad_hex],
        )
        .is_err());
    }

    assert!(decode_pool_state_account(vec![0u8; 4]).is_err());
    assert!(decode_tree_header_account(vec![0u8; 4]).is_err());

    // Codex R40 #1: Public UniFFI `decode_tree_header_account` (plus rollover/open-page planners)
    // must enforce strict live peak/digit parity while clearing damaged stable metadata to 0,
    // matching TypeScript `decodeTreeStateWithOptionalStable` and Rust `decode_tree_header_with_optional_stable`.
    let mut tree_damaged_stable = vec![0u8; TREE_STATE_LEN];
    tree_damaged_stable[0..8].copy_from_slice(&TREE_MAGIC);
    tree_damaged_stable[8] = PROTOCOL_VERSION;
    tree_damaged_stable[TR_OFF_NEXT_BUNDLE..TR_OFF_NEXT_BUNDLE + 8]
        .copy_from_slice(&3u64.to_le_bytes());
    tree_damaged_stable[TR_OFF_NEXT_KEM..TR_OFF_NEXT_KEM + 8].copy_from_slice(&8u64.to_le_bytes());
    tree_damaged_stable[TR_OFF_DIGITS] = 1;
    tree_damaged_stable[TR_OFF_DIGITS + 1] = 1;
    // Canonical non-zero Fr scalars (`1` and `2` in big-endian 32-byte representation)
    tree_damaged_stable[TR_OFF_LIVE_PEAKS + 31] = 1;
    tree_damaged_stable[TR_OFF_LIVE_PEAKS + (2 * 32) + 31] = 2;
    // Damaged stable snapshot: stable_bundle_index=3, stable_digits=[1,1,0..], but peak at h=1 zeroed
    tree_damaged_stable[TR_OFF_STABLE_EPOCH_ID..TR_OFF_STABLE_EPOCH_ID + 8]
        .copy_from_slice(&7u64.to_le_bytes());
    tree_damaged_stable[TR_OFF_STABLE_BUNDLE_INDEX..TR_OFF_STABLE_BUNDLE_INDEX + 8]
        .copy_from_slice(&3u64.to_le_bytes());
    tree_damaged_stable[TR_OFF_STABLE_DIGITS] = 1;
    tree_damaged_stable[TR_OFF_STABLE_DIGITS + 1] = 1;
    tree_damaged_stable[TR_OFF_STABLE_PEAKS + 31] = 1;
    let decoded_opt = decode_tree_header_account(tree_damaged_stable.clone())
        .expect("R40 #1: decode_tree_header_account must accept valid live peaks with zeroed stable peak");
    assert_eq!(decoded_opt.next_bundle_index, 3);
    assert_eq!(decoded_opt.digits[0], 1);
    assert_eq!(decoded_opt.digits[1], 1);
    assert_eq!(decoded_opt.stable_bundle_index, 0);
    assert!(decoded_opt.stable_digits.iter().all(|&d| d == 0));
    let roll_opt = compute_page_rollovers_ffi(tree_damaged_stable.clone(), 1, 0, 1, 2, 0, false)
        .expect("R40 #1: compute_page_rollovers_ffi must succeed on damaged stable metadata");
    assert_eq!(roll_opt.next_kem_seq, Some(1));
    assert!(plan_auto_open_pages_ffi(
        pid.clone(),
        pool_id,
        tree_damaged_stable.clone(),
        1,
        0,
        1,
        2,
        0,
        vec![],
    )
    .is_ok());

    // Also verify out-of-range stable_digits[0] = 3 (> 2) clears stable fields without failing live decode
    let mut tree_bad_stable_digit = tree_damaged_stable.clone();
    tree_bad_stable_digit[TR_OFF_STABLE_PEAKS + (2 * 32) + 31] = 2;
    tree_bad_stable_digit[TR_OFF_STABLE_DIGITS] = 3;
    let decoded_bad_digit = decode_tree_header_account(tree_bad_stable_digit)
        .expect("R40 #1: decode_tree_header_account must clear stable fields when stable_digits > 2");
    assert_eq!(decoded_bad_digit.next_bundle_index, 3);
    assert_eq!(decoded_bad_digit.stable_bundle_index, 0);
    assert!(decoded_bad_digit.stable_digits.iter().all(|&d| d == 0));

    // Damaged LIVE peak occupancy MUST still fail closed across all three FFI entrypoints
    let mut tree_bad_live = tree_damaged_stable;
    tree_bad_live[TR_OFF_LIVE_PEAKS + (2 * 32) + 31] = 0;
    assert!(decode_tree_header_account(tree_bad_live.clone()).is_err());
    assert!(compute_page_rollovers_ffi(tree_bad_live.clone(), 1, 0, 1, 2, 0, false).is_err());
    assert!(plan_auto_open_pages_ffi(
        pid.clone(),
        pool_id,
        tree_bad_live,
        1,
        0,
        1,
        2,
        0,
        vec![],
    )
    .is_err());

    // Verify arbitrary custom-program ExecViaEscrow FFI helpers (Swift/Kotlin parity)
    let shard = pick_random_escrow_shard_ffi(16).expect("pick_random_escrow_shard_ffi(16)");
    assert!(shard < 16);
    assert!(pick_random_escrow_shard_ffi(0).is_err());
    assert!(pick_random_escrow_shard_ffi(17).is_err());

    let custom_target = Address::new_from_array([0x77u8; 32]).to_string();
    let shared_acc = Address::new_from_array([0x55u8; 32]).to_string();
    let escrow_addr = derive_escrow_pda(pid.clone(), pool_id, 3).unwrap().address;
    let normalized = prepare_escrow_accounts_for_audren_ffi(
        vec![
            FfiAccountMeta {
                pubkey: escrow_addr.clone(),
                is_signer: true,
                is_writable: false,
            },
            FfiAccountMeta {
                pubkey: shared_acc.clone(),
                is_signer: false,
                is_writable: false,
            },
            FfiAccountMeta {
                pubkey: shared_acc.clone(),
                is_signer: false,
                is_writable: true,
            },
        ],
        escrow_addr.clone(),
        vec![],
    )
    .expect("prepare_escrow_accounts_for_audren_ffi");
    assert!(!normalized[0].is_signer && normalized[0].is_writable);
    assert!(normalized[1].is_writable && normalized[2].is_writable);

    let prepared = prepare_exec_via_escrow_action_ffi(FfiPrepareExecActionParams {
        program_id: pid.clone(),
        pool_id,
        shard_id: 3,
        target_program: custom_target,
        input_mint: Address::new_from_array(WSOL_MINT).to_string(),
        output_mint: None,
        input_token_program: Address::new_from_array(CLASSIC_TOKEN_PROGRAM_ID).to_string(),
        output_token_program: None,
        fee_on_output: false,
        refund_leftover: false,
        zero_output: true,
        native_sol_in: false,
        native_sol_out: false,
        separate_hook_accounts: false,
        action_accounts: vec![FfiAccountMeta {
            pubkey: escrow_addr.clone(),
            is_signer: true,
            is_writable: false,
        }],
        payer: None,
        relayer_fee_recipient: None,
        extra_writable: vec![],
    })
    .expect("prepare_exec_via_escrow_action_ffi for arbitrary custom zero-output CPI");
    assert_eq!(prepared.escrow_pda, escrow_addr);
    assert!(!prepared.router_accounts[0].is_signer && prepared.router_accounts[0].is_writable);

    assert!(prepare_exec_via_escrow_action_ffi(FfiPrepareExecActionParams {
        program_id: pid.clone(),
        pool_id,
        shard_id: 3,
        target_program: Address::new_from_array(CLASSIC_TOKEN_PROGRAM_ID).to_string(),
        input_mint: Address::new_from_array(WSOL_MINT).to_string(),
        output_mint: None,
        input_token_program: Address::new_from_array(CLASSIC_TOKEN_PROGRAM_ID).to_string(),
        output_token_program: None,
        fee_on_output: false,
        refund_leftover: false,
        zero_output: true,
        native_sol_in: false,
        native_sol_out: false,
        separate_hook_accounts: false,
        action_accounts: vec![],
        payer: None,
        relayer_fee_recipient: None,
        extra_writable: vec![],
    })
    .is_err());

    assert!(prepare_exec_via_escrow_action_ffi(FfiPrepareExecActionParams {
        program_id: pid.clone(),
        pool_id,
        shard_id: 3,
        target_program: Address::new_from_array([0x44u8; 32]).to_string(),
        input_mint: Address::new_from_array(WSOL_MINT).to_string(),
        output_mint: Some(Address::new_from_array(WSOL_MINT).to_string()),
        input_token_program: Address::new_from_array(CLASSIC_TOKEN_PROGRAM_ID).to_string(),
        output_token_program: Some(Address::new_from_array(CLASSIC_TOKEN_PROGRAM_ID).to_string()),
        fee_on_output: false,
        refund_leftover: true,
        zero_output: false,
        native_sol_in: false,
        native_sol_out: false,
        separate_hook_accounts: false,
        action_accounts: vec![FfiAccountMeta {
            pubkey: escrow_addr.clone(),
            is_signer: true,
            is_writable: false,
        }],
        payer: None,
        relayer_fee_recipient: None,
        extra_writable: vec![],
    })
    .is_err());

    assert!(decode_global_root_history_account(vec![0u8; 4]).is_err());
    assert!(decode_pool_guardian_account(vec![0u8; 4]).is_err());
    assert!(decode_vault_guard_account(vec![0u8; 4]).is_err());
    assert!(decode_root_checkpoint_account(vec![0u8; 4]).is_err());
    assert!(decode_kem_key_registry_account(vec![0u8; 4], None).is_err());
    assert!(prove_joinsplit_witness_bytes(vec![0u8; 16], vec![0u8; 32]).is_err());
    assert!(build_init_pool_ix(
        pid,
        sess0.pubkey_b58.clone(),
        0,
        sess0.pubkey_b58,
        32,
        100_000,
        50_000,
        2_000_000,
        0,
    )
    .is_err());
}
