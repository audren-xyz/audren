//! Verifies `audren-ffi` UniFFI surface matches `spec/test-vectors.json` byte-for-byte.

use std::path::PathBuf;

use audren_ffi::{
    balance_proof_rpc_accounts_ffi, build_archive_root_ix, build_audren_payment_uri,
    build_bearer_claim_uri_ffi, build_deposit_ix,
    build_exec_via_escrow_ix, build_init_pool_ix, build_init_root_history_ix, build_open_page_ix,
    build_set_paused_ix, build_transact_ix, build_trip_soundness_canary_ix, build_update_pool_ix,
    canonical_program_id, check_memo_view_tag, compute_exec_ctx_hash_ffi,
    compute_page_rollovers_ffi, compute_soundness_canary_public_input,
    compute_transact_ctx_hash_ffi, decode_audren_address, decode_bearer_note_ffi,
    decode_global_root_history_account,
    decode_pool_guardian_account, decode_pool_state_account, decode_root_checkpoint,
    decode_vault_guard_account, decayed_vault_guard_used, decrypt_and_verify_memo_entry,
    derive_asset_id_bytes, derive_bearer_keys_ffi, derive_bearer_seed_ffi, derive_decoy_key,
    derive_defi_session_keypair, derive_escrow_pda,
    derive_guardian_pda, derive_keys_from_seed, derive_lane_pda, derive_lane_rent_pda,
    derive_memo_pda, derive_nf_page_pda, derive_nullifier_pda, derive_pool_pda,
    derive_root_checkpoint_pda, derive_roots_pda, derive_self_memo_key, derive_subaccount_keys,
    derive_subroot_pda, derive_subtree_pda, derive_unwrap_pda, derive_vault_auth_pda,
    derive_vault_guard_pda, deterministic_note_rent_fee_ffi, encode_bearer_note_ffi,
    encrypt_note_memo,
    encrypt_self_note_memo, evaluate_vault_guard_outflow, export_full_viewing_key,
    is_valid_audren_address, is_valid_bearer_note_ffi, parse_audren_payment_uri,
    plan_auto_open_pages, plan_bearer_inspect_nullifiers_ffi, plan_bearer_inspect_pages_ffi,
    prepare_bearer_note_ffi, prepare_dynamic_bearer_deposit_ffi,
    prepare_dynamic_deposit_for_recipient_ffi, prepare_dynamic_note_memo,
    prepare_dynamic_self_note_memo, protocol_version, prove_joinsplit_witness_bytes,
    recommended_cu_limit_archive_root_ffi, recommended_cu_limit_deposit,
    recommended_cu_limit_exec_via_escrow, recommended_cu_limit_open_page,
    recommended_cu_limit_transact, recommended_cu_limit_trip_soundness_canary,
    scan_pages_for_bearer_secret_ffi, select_root_snapshot_for_notes,
    verify_bearer_note_from_accounts_ffi, verify_selective_disclosure_proof,
    verify_threshold_balance_proof_on_chain_with_checkpoints_ffi, FfiAccountMeta,
    FfiBalanceProofExpectation, FfiBearerNetwork, FfiBearerNoteStatus, FfiDepositParams,
    FfiEncodeBearerNoteParams, FfiExecCtxHashParams, FfiExecViaEscrowParams,
    FfiNoteCoord, FfiOpenPageSpec, FfiPaymentUriParams, FfiRootVerificationSource,
    FfiSelectiveDisclosureProof,
    FfiTransactCtxHashParams, FfiTransactParams, FfiUpdatePoolAction,
};
use serde_json::Value;

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn ffi_conformance_matches_spec_vectors() {
    let spec_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/test-vectors.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(spec_path).unwrap()).unwrap();

    assert_eq!(protocol_version(), v["protocol_version"].as_u64().unwrap() as u8);
    let pid = v["program_id"].as_str().unwrap().to_string();
    assert_eq!(canonical_program_id(), pid);

    // 1. Keys, subaccount, FVK, BIP-350 Bech32m aud1 address, and DeFi sessions
    let alice_seed = from_hex(v["alice"]["seed_hex"].as_str().unwrap());
    let alice = derive_keys_from_seed(alice_seed.clone()).unwrap();
    assert_eq!(to_hex(&alice.spend_sk), v["alice"]["spend_sk_hex"]);
    assert_eq!(to_hex(&alice.spend_pk), v["alice"]["spend_pk_hex"]);
    assert_eq!(to_hex(&alice.nk), v["alice"]["nk_hex"]);
    assert_eq!(to_hex(&alice.view_sk), v["alice"]["view_sk_hex"]);
    assert_eq!(to_hex(&alice.view_pk), v["alice"]["view_pk_hex"]);
    assert_eq!(alice.address, v["alice"]["address"].as_str().unwrap());
    assert_eq!(alice.address.len(), 114);

    let decoded_addr = decode_audren_address(alice.address.clone()).unwrap();
    assert!(is_valid_audren_address(alice.address.clone()));
    assert!(!is_valid_audren_address("not-an-aud1-address".to_string()));

    // Payment URI cross-SDK parity (matches spec/test-vectors.json byte-for-byte)
    let pu = &v["payment_uri"];
    let pu_addr = pu["address"].as_str().unwrap().to_string();
    let pu_mint = pu["mint_b58"].as_str().unwrap().to_string();
    let pu_amt = pu["amount"].as_u64().unwrap();
    let pu_pid = from_hex(pu["payment_id_hex"].as_str().unwrap());
    let pu_label = pu["label"].as_str().unwrap().to_string();
    let built_uri = build_audren_payment_uri(FfiPaymentUriParams {
        address: pu_addr.clone(),
        mint: Some(pu_mint.clone()),
        amount: Some(pu_amt),
        payment_id: Some(pu["payment_id_display"].as_str().unwrap().to_string()),
        payment_id_bytes: None,
        label: Some(pu_label.clone()),
    })
    .unwrap();
    assert_eq!(built_uri, pu["canonical_uri"].as_str().unwrap());
    let parsed_uri = parse_audren_payment_uri(built_uri).unwrap();
    assert_eq!(parsed_uri.address, pu_addr);
    assert_eq!(parsed_uri.mint.as_deref(), Some(pu_mint.as_str()));
    assert_eq!(parsed_uri.amount, Some(pu_amt));
    assert_eq!(parsed_uri.payment_id_bytes.as_deref(), Some(pu_pid.as_slice()));
    assert_eq!(
        parsed_uri.payment_id_display.as_deref(),
        pu["payment_id_display"].as_str()
    );
    assert_eq!(parsed_uri.label.as_deref(), Some(pu_label.as_str()));

    let edge_pid = from_hex(pu["edge_0x_payment_id_hex"].as_str().unwrap());
    let edge_uri = build_audren_payment_uri(FfiPaymentUriParams {
        address: pu_addr.clone(),
        mint: None,
        amount: None,
        payment_id: None,
        payment_id_bytes: Some(edge_pid.clone()),
        label: None,
    })
    .unwrap();
    assert_eq!(edge_uri, pu["edge_0x_uri"].as_str().unwrap());
    let parsed_edge = parse_audren_payment_uri(edge_uri).unwrap();
    assert_eq!(
        parsed_edge.payment_id_bytes.as_deref(),
        Some(edge_pid.as_slice())
    );
    assert_eq!(
        parsed_edge.payment_id_display.as_deref(),
        pu["edge_0x_payment_id_display"].as_str()
    );
    // Reject mutually exclusive payment_id + payment_id_bytes and non-audren: scheme
    assert!(build_audren_payment_uri(FfiPaymentUriParams {
        address: pu_addr.clone(),
        mint: None,
        amount: None,
        payment_id: Some("INV-1".to_string()),
        payment_id_bytes: Some(vec![1, 2, 3]),
        label: None,
    })
    .is_err());
    assert!(parse_audren_payment_uri(format!("https://audren.xyz/demo/?to={pu_addr}")).is_err());
    assert_eq!(to_hex(&decoded_addr[0]), v["alice"]["spend_pk_hex"]);
    assert_eq!(to_hex(&decoded_addr[1]), v["alice"]["view_pk_hex"]);
    // Uppercase Bech32m succeeds, mixed-case & typo fail
    assert!(decode_audren_address(alice.address.to_ascii_uppercase()).is_ok());
    let mut mixed = alice.address.clone();
    let ch0 = mixed.remove(0).to_ascii_uppercase();
    mixed.insert(0, ch0);
    assert!(decode_audren_address(mixed).is_err());

    let sub1 = derive_subaccount_keys(alice_seed.clone(), 1).unwrap();
    assert_eq!(sub1.address, v["alice_sub1"]["address"].as_str().unwrap());

    let fvk = export_full_viewing_key(alice_seed.clone()).unwrap();
    assert_eq!(to_hex(&fvk.nk), v["alice"]["nk_hex"]);

    let s0 = derive_defi_session_keypair(alice_seed.clone(), 0).unwrap();
    assert_eq!(s0.pubkey_b58, v["defi_session_0"]["pubkey_b58"].as_str().unwrap());
    let s3 = derive_defi_session_keypair(alice_seed, 3).unwrap();
    assert_eq!(s3.pubkey_b58, v["defi_session_3"]["pubkey_b58"].as_str().unwrap());

    // 2. Asset IDs (WSOL + USDC)
    let wsol_bytes = from_hex(v["memo"]["mint_hex"].as_str().unwrap());
    assert_eq!(
        to_hex(&derive_asset_id_bytes(wsol_bytes.clone()).unwrap()),
        v["asset_ids"]["wsol_asset_id_hex"]
    );
    let usdc_bytes = bs58::decode(v["asset_ids"]["usdc_mint_b58"].as_str().unwrap())
        .into_vec()
        .unwrap();
    assert_eq!(
        to_hex(&derive_asset_id_bytes(usdc_bytes).unwrap()),
        v["asset_ids"]["usdc_asset_id_hex"]
    );

    // 3. All 14 canonical v1 PDAs
    let p = &v["pdas"];
    let pool_id = p["pool_id"].as_u64().unwrap() as u32;
    let lane_id = p["lane_id"].as_u64().unwrap() as u8;
    let page_seq = p["page_seq"].as_u64().unwrap();
    let shard_id = p["shard_id"].as_u64().unwrap() as u8;
    let nf = from_hex(p["nullifier_hex"].as_str().unwrap());

    assert_eq!(derive_pool_pda(pid.clone(), pool_id).unwrap().address, p["pool"]["address"].as_str().unwrap());
    assert_eq!(derive_vault_auth_pda(pid.clone(), pool_id).unwrap().address, p["vault_auth"]["address"].as_str().unwrap());
    assert_eq!(derive_lane_pda(pid.clone(), pool_id, lane_id).unwrap().address, p["lane"]["address"].as_str().unwrap());
    assert_eq!(derive_lane_rent_pda(pid.clone(), pool_id, lane_id).unwrap().address, p["lane_rent"]["address"].as_str().unwrap());
    assert_eq!(derive_subtree_pda(pid.clone(), pool_id, lane_id, page_seq).unwrap().address, p["subtree"]["address"].as_str().unwrap());
    assert_eq!(derive_subroot_pda(pid.clone(), pool_id, lane_id, page_seq).unwrap().address, p["subroot"]["address"].as_str().unwrap());
    assert_eq!(derive_memo_pda(pid.clone(), pool_id, lane_id, page_seq).unwrap().address, p["memo"]["address"].as_str().unwrap());
    assert_eq!(derive_nf_page_pda(pid.clone(), pool_id, lane_id, page_seq).unwrap().address, p["nf_page"]["address"].as_str().unwrap());
    let roots_pda = derive_roots_pda(pid.clone(), pool_id).unwrap();
    assert_eq!(roots_pda.address, p["roots"]["address"].as_str().unwrap());
    assert_eq!(roots_pda.bump, p["roots"]["bump"].as_u64().unwrap() as u8);
    assert_eq!(derive_nullifier_pda(pid.clone(), pool_id, nf.clone()).unwrap().address, p["nullifier"]["address"].as_str().unwrap());
    assert_eq!(derive_escrow_pda(pid.clone(), pool_id, shard_id).unwrap().address, p["escrow"]["address"].as_str().unwrap());
    assert_eq!(derive_unwrap_pda(pid.clone(), pool_id, nf).unwrap().address, p["unwrap"]["address"].as_str().unwrap());
    let g_pda = derive_guardian_pda(pid.clone(), pool_id).unwrap();
    assert_eq!(g_pda.address, p["guardian"]["address"].as_str().unwrap());
    assert_eq!(g_pda.bump, p["guardian"]["bump"].as_u64().unwrap() as u8);
    let vg_pda = derive_vault_guard_pda(
        pid.clone(),
        pool_id,
        "So11111111111111111111111111111111111111112".to_string(),
    )
    .unwrap();
    assert_eq!(vg_pda.address, p["vault_guard_wsol"]["address"].as_str().unwrap());
    assert_eq!(vg_pda.bump, p["vault_guard_wsol"]["bump"].as_u64().unwrap() as u8);

    // 4. Versioned 106 B Memo encrypt + decrypt + payment_id + AAD + dynamic swap memo + low-order X25519
    let payment_id = from_hex(v["memo"]["payment_id_hex"].as_str().unwrap());
    let enc = encrypt_note_memo(
        alice.spend_pk.clone(),
        alice.view_pk.clone(),
        from_hex(v["memo"]["eph_secret_hex"].as_str().unwrap()),
        v["memo"]["amount"].as_u64().unwrap(),
        wsol_bytes.clone(),
        Some(payment_id.clone()),
    )
    .unwrap();
    assert_eq!(to_hex(&enc.memo_106), v["memo"]["memo_106_hex"]);
    assert_eq!(to_hex(&enc.commitment), v["memo"]["commitment_hex"]);

    assert!(check_memo_view_tag(fvk.clone(), enc.memo_106[0..2].to_vec(), enc.memo_106[2..34].to_vec()).unwrap());
    let dec = decrypt_and_verify_memo_entry(fvk.clone(), enc.memo_106.clone(), enc.commitment.clone())
        .unwrap()
        .expect("decrypt memo");
    assert_eq!(dec.amount, v["memo"]["amount"].as_u64().unwrap());
    assert_eq!(dec.memo_version, 1);
    assert_eq!(dec.memo_flags, 0);
    assert_eq!(dec.payment_id, payment_id);
    assert!(!dec.is_dynamic);

    // Low-order X25519 points rejected
    for key_field in ["all_zero_epk_hex", "order_8_epk_hex"] {
        let low_pk = from_hex(v["low_order_x25519"][key_field].as_str().unwrap());
        assert!(encrypt_note_memo(alice.spend_pk.clone(), low_pk.clone(), vec![0x33u8; 32], 1_000, wsol_bytes.clone(), None).is_err());
        assert!(prepare_dynamic_note_memo(low_pk.clone(), vec![0x33u8; 32]).is_err());
        assert!(!check_memo_view_tag(fvk.clone(), vec![0, 0], low_pk).unwrap());
    }

    let bob_seed = from_hex(v["bob"]["seed_hex"].as_str().unwrap());
    let bob_fvk = export_full_viewing_key(bob_seed).unwrap();
    let bob_vpk = from_hex(v["bob"]["view_pk_hex"].as_str().unwrap());
    let dyn_m = prepare_dynamic_note_memo(bob_vpk, from_hex(v["memo"]["dyn_eph_secret_hex"].as_str().unwrap())).unwrap();
    assert_eq!(to_hex(&dyn_m.tweak), v["memo"]["dyn_tweak_hex"]);
    assert_eq!(to_hex(&dyn_m.blinding), v["memo"]["dyn_blinding_hex"]);
    assert_eq!(to_hex(&dyn_m.dyn_head_34), v["memo"]["dyn_head_34_hex"]);
    assert_eq!(to_hex(&dyn_m.dyn_mask_72), v["memo"]["dyn_mask_72_hex"]);
    let dyn_dec = decrypt_and_verify_memo_entry(
        bob_fvk,
        from_hex(v["memo"]["dyn_stamped_memo_106_hex"].as_str().unwrap()),
        from_hex(v["memo"]["dyn_commitment_hex"].as_str().unwrap()),
    )
    .unwrap()
    .expect("decrypt dynamic note memo");
    assert!(dyn_dec.is_dynamic);
    assert_eq!(dyn_dec.amount, v["memo"]["dyn_amount"].as_u64().unwrap());

    // 4b. Track 2: PQ symmetric self-memos & nk-rooted HRW decoy key
    let sm = &v["self_memo"];
    assert_eq!(to_hex(&derive_self_memo_key(alice.nk.clone()).unwrap()), sm["self_memo_key_hex"]);
    assert_eq!(to_hex(&derive_decoy_key(alice.nk.clone()).unwrap()), sm["decoy_key_hex"]);
    assert!(derive_self_memo_key(vec![0u8; 32]).is_err());
    assert!(derive_decoy_key(vec![0u8; 32]).is_err());
    let self_enc = encrypt_self_note_memo(
        alice.spend_pk.clone(),
        alice.nk.clone(),
        from_hex(sm["ephemeral_seed_hex"].as_str().unwrap()),
        sm["amount"].as_u64().unwrap(),
        from_hex(sm["mint_hex"].as_str().unwrap()),
        Some(from_hex(sm["payment_id_hex"].as_str().unwrap())),
    )
    .unwrap();
    assert_eq!(to_hex(&self_enc.memo_106), sm["memo_106_hex"]);
    assert_eq!(to_hex(&self_enc.commitment), sm["commitment_hex"]);
    assert!(check_memo_view_tag(fvk.clone(), self_enc.memo_106[0..2].to_vec(), self_enc.memo_106[2..34].to_vec()).unwrap());
    let self_dec = decrypt_and_verify_memo_entry(fvk.clone(), self_enc.memo_106, self_enc.commitment)
        .unwrap()
        .expect("decrypt symmetric self memo");
    assert_eq!(self_dec.amount, sm["amount"].as_u64().unwrap());
    assert!(!self_dec.is_dynamic);

    let self_dyn = prepare_dynamic_self_note_memo(
        alice.nk.clone(),
        from_hex(sm["dyn_ephemeral_seed_hex"].as_str().unwrap()),
    )
    .unwrap();
    assert_eq!(to_hex(&self_dyn.tweak), sm["dyn_tweak_hex"]);
    assert_eq!(to_hex(&self_dyn.blinding), sm["dyn_blinding_hex"]);
    assert_eq!(to_hex(&self_dyn.dyn_head_34), sm["dyn_head_34_hex"]);
    assert_eq!(to_hex(&self_dyn.dyn_mask_72), sm["dyn_mask_72_hex"]);
    let self_dyn_dec = decrypt_and_verify_memo_entry(
        fvk.clone(),
        from_hex(sm["dyn_stamped_memo_106_hex"].as_str().unwrap()),
        from_hex(sm["dyn_commitment_hex"].as_str().unwrap()),
    )
    .unwrap()
    .expect("decrypt dynamic self memo");
    assert!(self_dyn_dec.is_dynamic);
    assert_eq!(self_dyn_dec.amount, sm["dyn_amount"].as_u64().unwrap());

    // Round-3 Audit regression: non-canonical bit-255 epk MUST be rejected on symmetric self-memo
    // branch, AND zero/non-canonical fvk.nk or non-canonical fvk.spend_pk MUST fail closed with Err!
    let mut bad_epk_memo = from_hex(sm["memo_106_hex"].as_str().unwrap());
    bad_epk_memo[33] |= 0x80;
    assert!(decrypt_and_verify_memo_entry(
        fvk.clone(),
        bad_epk_memo.clone(),
        from_hex(sm["commitment_hex"].as_str().unwrap()),
    )
    .unwrap()
    .is_none());
    assert!(!check_memo_view_tag(
        fvk.clone(),
        bad_epk_memo[0..2].to_vec(),
        bad_epk_memo[2..34].to_vec(),
    )
    .unwrap());
    let mut zero_nk_fvk = fvk.clone();
    zero_nk_fvk.nk = vec![0u8; 32];
    assert!(check_memo_view_tag(
        zero_nk_fvk.clone(),
        from_hex(sm["memo_106_hex"].as_str().unwrap())[0..2].to_vec(),
        from_hex(sm["memo_106_hex"].as_str().unwrap())[2..34].to_vec(),
    )
    .is_err());
    assert!(decrypt_and_verify_memo_entry(
        zero_nk_fvk,
        from_hex(sm["memo_106_hex"].as_str().unwrap()),
        from_hex(sm["commitment_hex"].as_str().unwrap()),
    )
    .is_err());
    let mut bad_pk_fvk = fvk.clone();
    bad_pk_fvk.spend_pk = audren_core::BN254_FR_MODULUS_BE.to_vec();
    assert!(check_memo_view_tag(
        bad_pk_fvk.clone(),
        from_hex(sm["memo_106_hex"].as_str().unwrap())[0..2].to_vec(),
        from_hex(sm["memo_106_hex"].as_str().unwrap())[2..34].to_vec(),
    )
    .is_err());
    assert!(decrypt_and_verify_memo_entry(
        bad_pk_fvk,
        from_hex(sm["memo_106_hex"].as_str().unwrap()),
        from_hex(sm["commitment_hex"].as_str().unwrap()),
    )
    .is_err());

    // 5. Mode 1 SelectiveDisclosureProof
    let sd = &v["selective_disclosure"];
    let to_bytes = |arr: &Value| -> Vec<u8> {
        arr.as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_u64().unwrap() as u8)
            .collect()
    };
    let sd_proof = FfiSelectiveDisclosureProof {
        pool_id: sd["pool_id"].as_u64().unwrap() as u32,
        lane_id: sd["lane_id"].as_u64().unwrap() as u8,
        leaf_index: sd["leaf_index"].as_u64().unwrap(),
        stealth_owner: to_bytes(&sd["stealth_owner"]),
        mint: to_bytes(&sd["mint"]),
        amount: sd["amount"].as_u64().unwrap(),
        blinding: to_bytes(&sd["blinding"]),
        commitment: to_bytes(&sd["commitment"]),
    };
    assert!(verify_selective_disclosure_proof(sd_proof, enc.commitment).unwrap());

    // 6. Context hashes (with vk_id = 0 bound)
    let ctx_priv = compute_transact_ctx_hash_ffi(FfiTransactCtxHashParams {
        program_id: pid.clone(),
        pool_id: 0,
        vk_id: 0,
        out_lane_id: 2,
        output_mask: 0b111,
        asset_mode: 0,
        unwrap_wsol: false,
        recipient: None,
        relayer_fee_recipient: None,
        public_asset_id: vec![0u8; 32],
        public_amount_out: 0,
        relayer_fee_amount: 0,
        memos_bytes: enc.memo_106.clone(),
    })
    .unwrap();
    assert_eq!(to_hex(&ctx_priv), v["ctx_hashes"]["transact_private_ctx_hash_hex"]);

    let ctx_exec = compute_exec_ctx_hash_ffi(FfiExecCtxHashParams {
        program_id: pid.clone(),
        pool_id: 0,
        vk_id: 0,
        out_lane_id: 1,
        escrow_shard: 3,
        change_mask: 0b01,
        fee_on_output: true,
        asset_in: from_hex(v["asset_ids"]["usdc_asset_id_hex"].as_str().unwrap()),
        amount_in: 50_000_000,
        relayer_fee_amount: 2_000_000,
        relayer_fee_recipient: Some(s3.pubkey_b58.clone()),
        asset_out: from_hex(v["asset_ids"]["wsol_asset_id_hex"].as_str().unwrap()),
        min_amount_out: 400_000_000,
        router_prog: bs58::encode([0x77u8; 32]).into_string(),
        router_accounts: vec![
            FfiAccountMeta {
                pubkey_b58: bs58::encode([0x88u8; 32]).into_string(),
                is_signer: false,
                is_writable: true,
            },
            FfiAccountMeta {
                pubkey_b58: bs58::encode([0x99u8; 32]).into_string(),
                is_signer: false,
                is_writable: false,
            },
        ],
        extra_writable_pubkeys: vec![],
        out_stealth_owner: enc.stealth_owner,
        out_blinding: enc.blinding.clone(),
        dyn_memo_head: dyn_m.dyn_head_34,
        dyn_mask_72: dyn_m.dyn_mask_72,
        router_ix_data: vec![1, 2, 3, 4],
        change_memos: enc.memo_106,
        payer: None,
        escrow_in_ata: None,
        escrow_out_ata: None,
        vault_in_ata: None,
        vault_out_ata: None,
        refund_leftover: false,
        zero_output: false,
        native_sol_in: false,
        native_sol_out: false,
        separate_hook_accounts: false,
        hook_accounts: vec![],
    })
    .unwrap();
    assert_eq!(to_hex(&ctx_exec), v["ctx_hashes"]["exec_fee_on_output_ctx_hash_hex"]);

    // 7. Account decoders + rollover planner + InitPool/InitRootHistory/UpdatePool builders
    let ps = decode_pool_state_account(from_hex(v["pool_state"]["raw_hex"].as_str().unwrap())).unwrap();
    assert_eq!(ps.active_lanes, 4);
    assert_eq!(ps.root_epoch_interval, v["pool_state"]["root_epoch_interval"].as_u64().unwrap());
    assert_eq!(ps.pending_authority_b58, v["pool_state"]["pending_authority_b58"].as_str().unwrap());

    let rh = decode_global_root_history_account(
        from_hex(v["root_history"]["raw_hex"].as_str().unwrap()),
    )
    .unwrap();
    assert_eq!(rh.pool_id, 0);
    assert_eq!(rh.bump, 254);
    assert_eq!(rh.slot_count, 1);
    assert_eq!(rh.epoch_count, 1);
    assert_eq!(rh.epoch_interval, 32);
    assert_eq!(to_hex(&rh.latest_super_root), v["root_history"]["latest_super_root_hex"]);
    assert_eq!(to_hex(&rh.stable_super_root), v["root_history"]["stable_super_root_hex"]);
    assert_eq!(rh.latest_lane_counts[2], 6);
    assert_eq!(rh.stable_lane_counts[2], 6);

    assert_eq!(compute_page_rollovers_ffi(95, 2, 0, 1).next_memo_seq, Some(1));
    let init_pool_ix = build_init_pool_ix(pid.clone(), s0.pubkey_b58.clone(), 0, 32, 1_500_000, 500_000).unwrap();
    assert_eq!(init_pool_ix.accounts.len(), 4);
    assert_eq!(init_pool_ix.data.len(), 29);
    let init_rh_ix = build_init_root_history_ix(pid.clone(), s0.pubkey_b58.clone(), 0, 32, 4).unwrap();
    assert_eq!(init_rh_ix.accounts.len(), 8);
    assert_eq!(init_rh_ix.data.len(), 13);
    assert_eq!(init_rh_ix.data[0], 4);
    let up_params_ix = build_update_pool_ix(
        pid.clone(),
        s0.pubkey_b58.clone(),
        0,
        FfiUpdatePoolAction::UpdateParams {
            note_rent_fee: 1_500_000,
            nf_rent_fee: 500_000,
        },
    )
    .unwrap();
    assert_eq!(up_params_ix.data.len(), 22);
    let up_ix = build_update_pool_ix(pid.clone(), s0.pubkey_b58.clone(), 0, FfiUpdatePoolAction::RenounceAuthority).unwrap();
    assert_eq!(up_ix.data, vec![8, 0, 0, 0, 0, 3]);

    // 7b. Track 1: PoolGuardian, VaultGuard, SetPaused (0/1/2 + guardian), & TripSoundnessCanary
    let br = &v["blast_radius"];
    assert_eq!(ps.paused, v["pool_state"]["paused"].as_u64().unwrap() as u8);
    assert_eq!(ps.authority_epoch, v["pool_state"]["authority_epoch"].as_u64().unwrap() as u32);
    let gd = decode_pool_guardian_account(from_hex(br["guardian_raw_hex"].as_str().unwrap())).unwrap();
    assert_eq!(gd.guardian_b58, br["guardian_b58"].as_str().unwrap());
    assert_eq!(gd.bump, br["guardian_bump"].as_u64().unwrap() as u8);
    assert_eq!(gd.authority_epoch, br["guardian_authority_epoch"].as_u64().unwrap() as u32);
    let vg = decode_vault_guard_account(from_hex(br["vault_guard_raw_hex"].as_str().unwrap())).unwrap();
    assert_eq!(vg.max_outflow, br["vault_guard_max_outflow"].as_u64().unwrap());
    assert_eq!(vg.window_slots, br["vault_guard_window_slots"].as_u64().unwrap());
    assert_eq!(vg.max_single_tx, br["vault_guard_max_single_tx"].as_u64().unwrap());
    assert_eq!(
        decayed_vault_guard_used(vg.clone(), br["vault_guard_eval_slot"].as_u64().unwrap()).unwrap(),
        br["vault_guard_expected_decayed_used"].as_u64().unwrap(),
    );
    let vg_eval = evaluate_vault_guard_outflow(
        vg.clone(),
        br["vault_guard_eval_amount"].as_u64().unwrap(),
        br["vault_guard_eval_slot"].as_u64().unwrap(),
    )
    .unwrap();
    assert!(vg_eval.allowed);
    assert_eq!(vg_eval.new_used_outflow, br["vault_guard_expected_new_used"].as_u64().unwrap());
    assert_eq!(vg_eval.new_last_slot, br["vault_guard_expected_new_slot"].as_u64().unwrap());

    // Round-3 Audit regression: VaultGuard rejection (maxSingleTx, rolling cap, windowSlots > max),
    // disabled passthrough, lagging-slot monotonicity, and UpdatePool SetGuardian action 4!
    let vg_over_single = evaluate_vault_guard_outflow(
        vg.clone(),
        vg.max_single_tx + 1,
        br["vault_guard_eval_slot"].as_u64().unwrap(),
    )
    .unwrap();
    assert!(!vg_over_single.allowed);
    let mut vg_high_used = vg.clone();
    vg_high_used.used_outflow = vg.max_outflow - vg.max_single_tx + 1;
    let vg_over_cap = evaluate_vault_guard_outflow(
        vg_high_used,
        vg.max_single_tx,
        vg.last_slot, // zero decay: used_outflow + max_single_tx == max_outflow + 1 > max_outflow
    )
    .unwrap();
    assert!(!vg_over_cap.allowed);
    let mut vg_lag = vg.clone();
    vg_lag.used_outflow = 0;
    vg_lag.last_slot = 500;
    let vg_lag_res = evaluate_vault_guard_outflow(vg_lag, 10, 490).unwrap();
    assert!(vg_lag_res.allowed);
    assert_eq!(vg_lag_res.new_used_outflow, 10);
    assert_eq!(vg_lag_res.new_last_slot, 500);
    let mut vg_disabled = vg.clone();
    vg_disabled.enabled = false;
    let vg_dis_res = evaluate_vault_guard_outflow(vg_disabled, u64::MAX, vg.last_slot).unwrap();
    assert!(vg_dis_res.allowed);
    let mut vg_bad_win = vg;
    vg_bad_win.window_slots = audren_core::MAX_VAULT_GUARD_WINDOW_SLOTS + 1;
    assert!(!evaluate_vault_guard_outflow(vg_bad_win.clone(), 1, 1000).unwrap().allowed);
    assert_eq!(
        decayed_vault_guard_used(vg_bad_win.clone(), vg_bad_win.last_slot + 1000).unwrap(),
        vg_bad_win.used_outflow
    );

    let set_gd_ix = build_update_pool_ix(
        pid.clone(),
        s0.pubkey_b58.clone(),
        0,
        audren_ffi::FfiUpdatePoolAction::SetGuardian {
            guardian: s3.pubkey_b58.clone(),
        },
    )
    .unwrap();
    assert_eq!(set_gd_ix.data.len(), 38);
    assert_eq!(set_gd_ix.data[0], 8);
    assert_eq!(set_gd_ix.data[5], 4);
    assert_eq!(set_gd_ix.accounts.len(), 4);
    assert_eq!(
        set_gd_ix.accounts[2].pubkey_b58,
        audren_ffi::derive_guardian_pda(pid.clone(), 0).unwrap().address
    );
    assert_eq!(
        to_hex(&compute_soundness_canary_public_input(pid.clone(), 0, 0).unwrap()),
        br["soundness_canary_public_input_hex"]
    );
    let canary_ix = build_trip_soundness_canary_ix(pid.clone(), 0, 0, vec![0u8; 192]).unwrap();
    assert_eq!(canary_ix.data[0], 9);
    assert_eq!(canary_ix.data.len(), 198);
    assert_eq!(recommended_cu_limit_trip_soundness_canary(), 165_000);
    let sp_ix = build_set_paused_ix(pid.clone(), s3.pubkey_b58.clone(), 0, 2, true).unwrap();
    assert_eq!(sp_ix.accounts.len(), 3);
    assert_eq!(sp_ix.data, vec![7, 0, 0, 0, 0, 2]);
    assert!(build_set_paused_ix(pid.clone(), s3.pubkey_b58.clone(), 0, 3, false).is_err());

    // 8. Live BN254 Groth16 proving via `prove_joinsplit_witness_bytes`
    let zero_hashes = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0532fd436e19c70e51209694d9c215250937921b8b79060488c1206db73e9946",
        "1ea8dbbca1ca3a574b1b871aad1e8bc47571c7e11a99a6fb25f3f19d4bfad32c",
        "1b98ec5a992cd3688e655aef8674386f4e84f0a442eaab4840427e359c214dd2",
        "0fd83a3939005974d559c13c652a31942ffd61cab9a038e04239af96cafaee14",
        "11eb54967ae25ce42205223461cda9dbb1a1811db38b71e404d1fd94c9627777",
        "1c682a99981cf10a215d2788721e0ca060ddc0932cbb04c903eee3bd899dcfc0",
        "2b3de1ae8e72d64a5cb03934061e3fd03789273f370e32d576ae54b4cbeca719",
        "1b64ed0dc55f80f1f3da256b451baf16110fc268311a13fe903f87945b734861",
        "06efb4c4a55b0225fd1088d357b2432f422b0593015c57980e373ecef9029c72",
        "262138dff44f5352d2d7ec48461c771444a6c00c761a3263735d0a99143a51f1",
        "07ea118d86ace14a8eaa26fc18b36fefe7d5f5b00e0eb9ebfd1c88f37131c178",
        "0c2a4af81a2cd78159ce2f3d7ee05367fc5b3c3e1becea2a86d1e66dd27ffb7f",
        "1a953a710c22f79c369c976fc9981ffdbfe236695297fec65886e645e6fa2884",
        "16b0c5e286286eb6c4774ad6292b4f0bdc5b36cb7890b27544268892ae255e0d",
        "2dd7186449cc82702fb8f2d7fa86e0095263f8afb521e1976f499e67a0d7cbb8",
        "151399c724e17408a7a43cdadba2fc000da9339c56e4d49c6cdee6c4356fbc68",
        "1905d56dc6be6157b64b80d21a207b96e862aea4b68f4674ce4c1b7db4a8bc2e",
        "16d33ae1e54afb1453fc544206899ddf3e1a5bdc7f6d8993550aa6876a380319",
        "16e195c570f224cc86219527096fa55516cc9ee1b96764dd263db0884983fdaf",
    ];
    let wsol_asset = from_hex(v["asset_ids"]["wsol_asset_id_hex"].as_str().unwrap());
    let u64_be32 = |x: u64| -> Vec<u8> {
        let mut b = vec![0u8; 32];
        b[24..32].copy_from_slice(&x.to_be_bytes());
        b
    };
    let mut w = Vec::with_capacity(4_611);
    w.extend_from_slice(&from_hex(v["groth16"]["super_root_hex"].as_str().unwrap()));
    w.extend_from_slice(&wsol_asset);
    w.extend_from_slice(&[0u8; 32]);
    w.extend_from_slice(&0u64.to_le_bytes());
    w.extend_from_slice(&0u64.to_le_bytes());
    w.extend_from_slice(&ctx_priv);
    w.push(1); // omit_nf1 = true

    // Input 0: real note at lane 2, leaf 5
    w.extend_from_slice(&alice.spend_sk);
    w.extend_from_slice(&enc.tweak);
    w.extend_from_slice(&wsol_asset);
    w.extend_from_slice(&v["memo"]["amount"].as_u64().unwrap().to_le_bytes());
    w.extend_from_slice(&enc.blinding);
    w.push(0); // is_dummy = false
    let mut pos = [0u8; 20];
    pos[0] = 1;
    pos[1] = 1;
    pos[18] = 2;
    w.extend_from_slice(&pos);
    for zh in zero_hashes {
        let z = from_hex(zh);
        for _ in 0..3 {
            w.extend_from_slice(&z);
        }
    }

    // Input 1: dummy
    w.extend_from_slice(&alice.spend_sk);
    w.extend_from_slice(&[0u8; 32]);
    w.extend_from_slice(&wsol_asset);
    w.extend_from_slice(&0u64.to_le_bytes());
    w.extend_from_slice(&u64_be32(0x5555));
    w.push(1); // is_dummy = true
    w.extend_from_slice(&[0u8; 20 + 20 * 3 * 32]);

    // Outputs 0, 1, 2
    w.extend_from_slice(&from_hex(v["groth16"]["out0_stealth_owner_hex"].as_str().unwrap()));
    w.extend_from_slice(&wsol_asset);
    w.extend_from_slice(&1_000_000u64.to_le_bytes());
    w.extend_from_slice(&u64_be32(0x201));

    w.extend_from_slice(&from_hex(v["groth16"]["out1_stealth_owner_hex"].as_str().unwrap()));
    w.extend_from_slice(&wsol_asset);
    w.extend_from_slice(&500_000u64.to_le_bytes());
    w.extend_from_slice(&u64_be32(0x202));

    w.extend_from_slice(&[0u8; 32]);
    w.extend_from_slice(&wsol_asset);
    w.extend_from_slice(&0u64.to_le_bytes());
    w.extend_from_slice(&u64_be32(0x203));
    assert_eq!(w.len(), 4_611);

    let proved = prove_joinsplit_witness_bytes(w, vec![0x99u8; 32]).unwrap();
    assert_eq!(to_hex(&proved.nf0), v["groth16"]["nf0_hex"]);
    assert_eq!(to_hex(&proved.nf1), v["groth16"]["nf1_hex"]);
    assert_eq!(to_hex(&proved.cm0), v["groth16"]["cm0_hex"]);
    assert_eq!(to_hex(&proved.cm1), v["groth16"]["cm1_hex"]);
    assert_eq!(to_hex(&proved.cm2), v["groth16"]["cm2_hex"]);
    assert_eq!(to_hex(&proved.public_input_hash), v["groth16"]["public_input_hash_hex"]);
    assert_eq!(to_hex(&proved.proof_192), v["groth16"]["proof_192_hex"]);

    // 9. Zero-panic UniFFI hardening (Finding #17) + extra_writable_pubkeys parity + Finding #14/#18
    let partial_err = build_transact_ix(FfiTransactParams {
        program_id: pid.clone(),
        payer: s0.pubkey_b58.clone(),
        pool_id: 0,
        vk_id: 0,
        root_ring_kind: 1,
        root_ring_idx: 0,
        out_lane_id: 2,
        out_sub_seq: 0,
        out_root_seq: 0,
        out_memo_seq: 0,
        out_nf_seq: 0,
        next_sub_seq: None,
        next_memo_seq: None,
        next_nf_seq: None,
        output_mask: 0,
        asset_mode: 1,
        unwrap_wsol: false,
        public_mint: Some(v["asset_ids"]["usdc_mint_b58"].as_str().unwrap().to_string()),
        public_vault_ata: None,
        public_token_prog: None,
        proof_192: proved.proof_192.clone(),
        nf0: proved.nf0.clone(),
        nf1: proved.nf1.clone(),
        cm0: proved.cm0.clone(),
        cm1: proved.cm1.clone(),
        cm2: proved.cm2.clone(),
        public_amount_out: 1,
        relayer_fee_amount: 0,
        recipient: Some(s0.pubkey_b58.clone()),
        relayer_fee_recipient: Some(s0.pubkey_b58.clone()),
        memos_bytes: vec![],
        transfer_hook_accounts: vec![],
    });
    assert!(partial_err.is_err(), "partial public withdraw accounts must return InvalidInput");

    // asset_mode == 1 with ALL None public accounts MUST return Err (zero panic!)
    let all_none_public_err = build_transact_ix(FfiTransactParams {
        program_id: pid.clone(),
        payer: s0.pubkey_b58.clone(),
        pool_id: 0,
        vk_id: 0,
        root_ring_kind: 1,
        root_ring_idx: 0,
        out_lane_id: 2,
        out_sub_seq: 0,
        out_root_seq: 0,
        out_memo_seq: 0,
        out_nf_seq: 0,
        next_sub_seq: None,
        next_memo_seq: None,
        next_nf_seq: None,
        output_mask: 0,
        asset_mode: 1,
        unwrap_wsol: false,
        public_mint: None,
        public_vault_ata: None,
        public_token_prog: None,
        proof_192: proved.proof_192.clone(),
        nf0: proved.nf0.clone(),
        nf1: proved.nf1.clone(),
        cm0: proved.cm0.clone(),
        cm1: proved.cm1.clone(),
        cm2: proved.cm2.clone(),
        public_amount_out: 1,
        relayer_fee_amount: 0,
        recipient: Some(s0.pubkey_b58.clone()),
        relayer_fee_recipient: Some(s0.pubkey_b58.clone()),
        memos_bytes: vec![],
        transfer_hook_accounts: vec![],
    });
    assert!(all_none_public_err.is_err(), "ASSET_MODE_PUBLIC with None accs must not panic");

    // page_kind > 3 & out-of-range PDA / interval indices MUST return Err (zero panic!)
    assert!(build_open_page_ix(pid.clone(), s0.pubkey_b58.clone(), 4, 0, 0, 0, None).is_err());
    assert!(build_open_page_ix(pid.clone(), s0.pubkey_b58.clone(), 0, 0, 16, 0, None).is_err());
    let op_ix_0 = build_open_page_ix(pid.clone(), s0.pubkey_b58.clone(), 2, 0, 0, 1, Some(0)).unwrap();
    assert_eq!(op_ix_0.data.len(), 23, "OpenPage wire length must be 23 B (incl. max_payer_deficit)");
    assert_eq!(&op_ix_0.data[15..23], &0u64.to_le_bytes());
    let op_ix_default = build_open_page_ix(pid.clone(), s0.pubkey_b58.clone(), 2, 0, 0, 1, None).unwrap();
    assert_eq!(
        &op_ix_default.data[15..23],
        &0u64.to_le_bytes(),
        "build_open_page_ix(None) must fail-closed with max_payer_deficit=0"
    );
    let op_ix_max = build_open_page_ix(pid.clone(), s0.pubkey_b58.clone(), 2, 0, 0, 1, Some(u64::MAX)).unwrap();
    assert_eq!(&op_ix_max.data[15..23], &u64::MAX.to_le_bytes());

    // Redacted Debug on FFI secret records
    let dbg_keys = format!("{alice:?}");
    assert!(dbg_keys.contains("<redacted>"));
    let dbg_fvk = format!("{fvk:?}");
    assert!(dbg_fvk.contains("<redacted>"));
    let dbg_sess = format!("{s0:?}");
    assert!(dbg_sess.contains("<redacted>"));
    assert!(build_init_pool_ix(pid.clone(), s0.pubkey_b58.clone(), 0, 0, 0, 0).is_err());
    assert!(build_init_root_history_ix(pid.clone(), s0.pubkey_b58.clone(), 0, 257, 4).is_err());
    assert!(derive_lane_pda(pid.clone(), 0, 16).is_err());
    assert!(derive_escrow_pda(pid.clone(), 0, 16).is_err());

    // Strict 0|1 boolean validation in prove_joinsplit_witness_bytes (L-5)
    for bad_off in [144usize, 281usize, 2358usize] {
        let mut bad_wit = vec![0u8; 4611];
        bad_wit[bad_off] = 2;
        assert!(
            prove_joinsplit_witness_bytes(bad_wit, vec![0x11u8; 32]).is_err(),
            "non-boolean byte at witness offset {bad_off} must be rejected"
        );
    }

    // Missing recipient / relayer_fee_recipient in ctx_hash MUST return Err (zero panic!)
    assert!(compute_transact_ctx_hash_ffi(FfiTransactCtxHashParams {
        program_id: pid.clone(),
        pool_id: 0,
        vk_id: 0,
        out_lane_id: 0,
        output_mask: 0,
        asset_mode: 1,
        unwrap_wsol: false,
        recipient: None,
        relayer_fee_recipient: None,
        public_asset_id: vec![0u8; 32],
        public_amount_out: 1,
        relayer_fee_amount: 0,
        memos_bytes: vec![],
    })
    .is_err());
    assert!(compute_exec_ctx_hash_ffi(FfiExecCtxHashParams {
        program_id: pid.clone(),
        pool_id: 0,
        vk_id: 0,
        out_lane_id: 0,
        escrow_shard: 0,
        change_mask: 0,
        fee_on_output: false,
        asset_in: vec![0u8; 32],
        amount_in: 100,
        relayer_fee_amount: 10,
        relayer_fee_recipient: None,
        asset_out: vec![0u8; 32],
        min_amount_out: 1,
        router_prog: s0.pubkey_b58.clone(),
        router_accounts: vec![],
        extra_writable_pubkeys: vec![],
        out_stealth_owner: vec![0u8; 32],
        out_blinding: vec![0u8; 32],
        dyn_memo_head: vec![0u8; 34],
        dyn_mask_72: vec![0u8; 72],
        router_ix_data: vec![],
        change_memos: vec![],
        payer: None,
        escrow_in_ata: None,
        escrow_out_ata: None,
        vault_in_ata: None,
        vault_out_ata: None,
        refund_leftover: false,
        zero_output: false,
        native_sol_in: false,
        native_sol_out: false,
        separate_hook_accounts: false,
        hook_accounts: vec![],
    })
    .is_err());

    // extra_writable_pubkeys AND explicit payer/escrow/vault ATAs promote aliased readonly router accounts (H-10)
    let sibling_b58 = bs58::encode([0x99u8; 32]).into_string();
    let escrow_in_b58 = bs58::encode([0xAAu8; 32]).into_string();
    let h_promoted = compute_exec_ctx_hash_ffi(FfiExecCtxHashParams {
        program_id: pid.clone(),
        pool_id: 0,
        vk_id: 0,
        out_lane_id: 1,
        escrow_shard: 3,
        change_mask: 0,
        fee_on_output: false,
        asset_in: vec![1u8; 32],
        amount_in: 100,
        relayer_fee_amount: 0,
        relayer_fee_recipient: None,
        asset_out: vec![2u8; 32],
        min_amount_out: 50,
        router_prog: bs58::encode([0x77u8; 32]).into_string(),
        router_accounts: vec![
            FfiAccountMeta {
                pubkey_b58: sibling_b58.clone(),
                is_signer: false,
                is_writable: false,
            },
            FfiAccountMeta {
                pubkey_b58: escrow_in_b58.clone(),
                is_signer: false,
                is_writable: false,
            },
        ],
        extra_writable_pubkeys: vec![sibling_b58.clone()],
        out_stealth_owner: vec![3u8; 32],
        out_blinding: vec![4u8; 32],
        dyn_memo_head: vec![5u8; 34],
        dyn_mask_72: vec![6u8; 72],
        router_ix_data: vec![1, 2],
        change_memos: vec![],
        payer: None,
        escrow_in_ata: Some(escrow_in_b58.clone()),
        escrow_out_ata: None,
        vault_in_ata: None,
        vault_out_ata: None,
        refund_leftover: false,
        zero_output: false,
        native_sol_in: false,
        native_sol_out: false,
        separate_hook_accounts: false,
        hook_accounts: vec![],
    })
    .unwrap();
    let h_explicit = compute_exec_ctx_hash_ffi(FfiExecCtxHashParams {
        program_id: pid.clone(),
        pool_id: 0,
        vk_id: 0,
        out_lane_id: 1,
        escrow_shard: 3,
        change_mask: 0,
        fee_on_output: false,
        asset_in: vec![1u8; 32],
        amount_in: 100,
        relayer_fee_amount: 0,
        relayer_fee_recipient: None,
        asset_out: vec![2u8; 32],
        min_amount_out: 50,
        router_prog: bs58::encode([0x77u8; 32]).into_string(),
        router_accounts: vec![
            FfiAccountMeta {
                pubkey_b58: sibling_b58.clone(),
                is_signer: false,
                is_writable: true,
            },
            FfiAccountMeta {
                pubkey_b58: escrow_in_b58.clone(),
                is_signer: false,
                is_writable: true,
            },
        ],
        extra_writable_pubkeys: vec![],
        out_stealth_owner: vec![3u8; 32],
        out_blinding: vec![4u8; 32],
        dyn_memo_head: vec![5u8; 34],
        dyn_mask_72: vec![6u8; 72],
        router_ix_data: vec![1, 2],
        change_memos: vec![],
        payer: None,
        escrow_in_ata: None,
        escrow_out_ata: None,
        vault_in_ata: None,
        vault_out_ata: None,
        refund_leftover: false,
        zero_output: false,
        native_sol_in: false,
        native_sol_out: false,
        separate_hook_accounts: false,
        hook_accounts: vec![],
    })
    .unwrap();
    assert_eq!(h_promoted, h_explicit);
    let exec_ix = build_exec_via_escrow_ix(FfiExecViaEscrowParams {
        program_id: pid.clone(),
        payer: s0.pubkey_b58.clone(),
        pool_id: 0,
        vk_id: 0,
        root_ring_kind: 1,
        root_ring_idx: 0,
        out_lane_id: 1,
        out_sub_seq: 0,
        out_root_seq: 0,
        out_memo_seq: 0,
        out_nf_seq: 0,
        next_sub_seq: None,
        next_memo_seq: None,
        next_nf_seq: None,
        escrow_shard: 3,
        change_mask: 0,
        fee_on_output: false,
        in_leg: vec![s0.pubkey_b58.clone(); 4],
        out_leg: vec![s0.pubkey_b58.clone(); 4],
        relayer_fee_amount: 0,
        relayer_fee_recipient: None,
        proof_192: proved.proof_192,
        nf0: proved.nf0,
        nf1: proved.nf1,
        cm0: proved.cm0,
        cm1: proved.cm1,
        cm2: proved.cm2,
        amount_in: 100,
        min_amount_out: 50,
        out_stealth_owner: vec![3u8; 32],
        out_blinding: vec![4u8; 32],
        dyn_memo_head: vec![5u8; 34],
        dyn_mask_72: vec![6u8; 72],
        router_prog: bs58::encode([0x77u8; 32]).into_string(),
        router_ix_data: vec![1, 2],
        router_accounts: vec![FfiAccountMeta {
            pubkey_b58: sibling_b58.clone(),
            is_signer: false,
            is_writable: false,
        }],
        extra_writable_pubkeys: vec![sibling_b58],
        change_memos: vec![],
        refund_leftover: false,
        zero_output: false,
        native_sol_in: false,
        native_sol_out: false,
        separate_hook_accounts: false,
        hook_accounts: vec![],
    })
    .unwrap();
    assert!(exec_ix.accounts.last().unwrap().is_writable);

    // Leading/trailing whitespace rejected in decode_audren_address
    assert!(decode_audren_address(format!(" {}", alice.address)).is_err());
    assert!(decode_audren_address(format!("{} ", alice.address)).is_err());

    // Unsatisfied Groth16 witness returns Err cleanly instead of panicking!
    let bad_witness = vec![0u8; 4_611];
    assert!(prove_joinsplit_witness_bytes(bad_witness, vec![0x99u8; 32]).is_err());
}

#[test]
fn decode_global_root_history_rejects_tampered_rings_and_forged_super_roots() {
    use audren_core::layout::{
        RT_OFF_EPOCH_RING, RT_OFF_LATEST_LANE_COUNTS, RT_OFF_LATEST_LANE_ROOTS,
        RT_OFF_LATEST_SUPER_ROOT, RT_OFF_SLOT_RING, RT_OFF_STABLE_EPOCH_ID,
        RT_OFF_STABLE_LANE_COUNTS, RT_OFF_STABLE_LANE_ROOTS, RT_OFF_STABLE_SLOT,
        RT_OFF_STABLE_SUPER_ROOT,
    };

    let raw_json = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/test-vectors.json"),
    )
    .expect("read spec/test-vectors.json");
    let v: serde_json::Value = serde_json::from_str(&raw_json).expect("parse JSON");
    let valid_rh = from_hex(v["root_history"]["raw_hex"].as_str().unwrap());

    // Baseline passes
    assert!(decode_global_root_history_account(valid_rh.clone()).is_ok());

    // 1. Tampered slot_ring cursor entry (desynced from latest_super_root)
    let mut bad_slot_ring = valid_rh.clone();
    bad_slot_ring[RT_OFF_SLOT_RING] ^= 0x01;
    assert!(decode_global_root_history_account(bad_slot_ring).is_err());

    // 2. Tampered epoch_ring cursor entry (desynced from stable_super_root)
    let mut bad_epoch_ring = valid_rh.clone();
    bad_epoch_ring[RT_OFF_EPOCH_RING] ^= 0x01;
    assert!(decode_global_root_history_account(bad_epoch_ring).is_err());

    // 3. All-zero latest_super_root echoed into slot_ring
    let mut zero_latest = valid_rh.clone();
    zero_latest[RT_OFF_LATEST_SUPER_ROOT..RT_OFF_LATEST_SUPER_ROOT + 32].fill(0);
    zero_latest[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 32].fill(0);
    assert!(decode_global_root_history_account(zero_latest).is_err());

    // 4. All-zero stable_super_root echoed into epoch_ring
    let mut zero_stable = valid_rh.clone();
    zero_stable[RT_OFF_STABLE_SUPER_ROOT..RT_OFF_STABLE_SUPER_ROOT + 32].fill(0);
    zero_stable[RT_OFF_EPOCH_RING..RT_OFF_EPOCH_RING + 32].fill(0);
    assert!(decode_global_root_history_account(zero_stable).is_err());

    // 5. Forged canonical Fr latest_super_root ( != compute_super_root_4ary(latest_lane_roots) ) echoed into slot_ring
    let mut forged_latest = valid_rh.clone();
    let mut fake_fr = [0u8; 32];
    fake_fr[31] = 0x42;
    forged_latest[RT_OFF_LATEST_SUPER_ROOT..RT_OFF_LATEST_SUPER_ROOT + 32]
        .copy_from_slice(&fake_fr);
    forged_latest[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 32].copy_from_slice(&fake_fr);
    assert!(decode_global_root_history_account(forged_latest).is_err());

    // 6. Forged canonical Fr stable_super_root echoed into epoch_ring
    let mut forged_stable = valid_rh.clone();
    forged_stable[RT_OFF_STABLE_SUPER_ROOT..RT_OFF_STABLE_SUPER_ROOT + 32]
        .copy_from_slice(&fake_fr);
    forged_stable[RT_OFF_EPOCH_RING..RT_OFF_EPOCH_RING + 32].copy_from_slice(&fake_fr);
    assert!(decode_global_root_history_account(forged_stable).is_err());

    // 7. Non-canonical BN254 Fr in latest_super_root / latest_lane_roots / stable_lane_roots
    let mut non_canon_latest = valid_rh.clone();
    non_canon_latest[RT_OFF_LATEST_SUPER_ROOT..RT_OFF_LATEST_SUPER_ROOT + 32].fill(0xff);
    non_canon_latest[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 32].fill(0xff);
    assert!(decode_global_root_history_account(non_canon_latest).is_err());

    let mut bad_latest_lane = valid_rh.clone();
    bad_latest_lane[RT_OFF_LATEST_LANE_ROOTS] ^= 0x01;
    assert!(decode_global_root_history_account(bad_latest_lane).is_err());

    let mut bad_stable_lane = valid_rh.clone();
    bad_stable_lane[RT_OFF_STABLE_LANE_ROOTS..RT_OFF_STABLE_LANE_ROOTS + 32].fill(0xff);
    assert!(decode_global_root_history_account(bad_stable_lane).is_err());

    // 8. Round-3: 8-byte stable_lane_counts[2]=0 downgrade, 16-byte both counts=0, monotonicity,
    //    slot/epoch ring slot mismatches, stable_slot > latest_slot, and wrong stable_epoch_id!
    let mut eight_byte_downgrade = valid_rh.clone();
    eight_byte_downgrade[RT_OFF_STABLE_LANE_COUNTS + 2 * 8..RT_OFF_STABLE_LANE_COUNTS + 3 * 8]
        .copy_from_slice(&0u64.to_le_bytes());
    assert!(decode_global_root_history_account(eight_byte_downgrade.clone()).is_err());

    let mut sixteen_byte_zero = eight_byte_downgrade;
    sixteen_byte_zero[RT_OFF_LATEST_LANE_COUNTS + 2 * 8..RT_OFF_LATEST_LANE_COUNTS + 3 * 8]
        .copy_from_slice(&0u64.to_le_bytes());
    assert!(decode_global_root_history_account(sixteen_byte_zero).is_err());

    let mut stable_gt_latest_cnt = valid_rh.clone();
    stable_gt_latest_cnt[RT_OFF_STABLE_LANE_COUNTS + 2 * 8..RT_OFF_STABLE_LANE_COUNTS + 3 * 8]
        .copy_from_slice(&999u64.to_le_bytes());
    assert!(decode_global_root_history_account(stable_gt_latest_cnt).is_err());

    let mut stable_gt_latest_slot = valid_rh.clone();
    stable_gt_latest_slot[RT_OFF_STABLE_SLOT..RT_OFF_STABLE_SLOT + 8]
        .copy_from_slice(&200u64.to_le_bytes());
    stable_gt_latest_slot[RT_OFF_EPOCH_RING + 32..RT_OFF_EPOCH_RING + 40]
        .copy_from_slice(&200u64.to_le_bytes());
    stable_gt_latest_slot[RT_OFF_STABLE_EPOCH_ID..RT_OFF_STABLE_EPOCH_ID + 8]
        .copy_from_slice(&(200u64 / 32).to_le_bytes());
    assert!(decode_global_root_history_account(stable_gt_latest_slot).is_err());

    let mut bad_slot_ring_slot = valid_rh.clone();
    bad_slot_ring_slot[RT_OFF_SLOT_RING + 32..RT_OFF_SLOT_RING + 40]
        .copy_from_slice(&103u64.to_le_bytes());
    assert!(decode_global_root_history_account(bad_slot_ring_slot).is_err());

    let mut bad_epoch_ring_slot = valid_rh.clone();
    bad_epoch_ring_slot[RT_OFF_EPOCH_RING + 32..RT_OFF_EPOCH_RING + 40]
        .copy_from_slice(&103u64.to_le_bytes());
    assert!(decode_global_root_history_account(bad_epoch_ring_slot).is_err());

    let mut bad_epoch_id = valid_rh;
    bad_epoch_id[RT_OFF_STABLE_EPOCH_ID..RT_OFF_STABLE_EPOCH_ID + 8]
        .copy_from_slice(&99u64.to_le_bytes());
    assert!(decode_global_root_history_account(bad_epoch_id).is_err());
}

#[test]
fn ffi_wave2_root_snapshot_auto_open_pages_and_bump_aware_cu_exports() {
    let raw_json = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/test-vectors.json"),
    )
    .expect("read spec/test-vectors.json");
    let v: serde_json::Value = serde_json::from_str(&raw_json).expect("parse JSON");
    let valid_rh = from_hex(v["root_history"]["raw_hex"].as_str().unwrap());
    let pid = canonical_program_id();

    // 1. select_root_snapshot_for_notes: covered note selects ROOT_RING_EPOCH, uncovered / wrong pool / OOB lane returns Err
    let choice = select_root_snapshot_for_notes(
        valid_rh.clone(),
        0,
        vec![FfiNoteCoord {
            lane_id: 2,
            leaf_index: 5,
        }],
    )
    .unwrap();
    assert_eq!(choice.ring_kind, audren_core::ROOT_RING_EPOCH);
    assert_eq!(choice.ring_idx, 0);
    assert_eq!(
        to_hex(&choice.super_root),
        v["root_history"]["stable_super_root_hex"]
    );
    assert_eq!(choice.lane_roots.len(), audren_core::NUM_LANES);
    assert_eq!(choice.lane_counts[2], 6);

    // Wrong expected_pool_id, uncovered leaf_index, invalid lane_id, and tampered bytes all return Err (zero panic)
    assert!(select_root_snapshot_for_notes(
        valid_rh.clone(),
        1,
        vec![FfiNoteCoord {
            lane_id: 2,
            leaf_index: 5
        }]
    )
    .is_err());
    assert!(select_root_snapshot_for_notes(
        valid_rh.clone(),
        0,
        vec![FfiNoteCoord {
            lane_id: 2,
            leaf_index: 6
        }]
    )
    .is_err());
    assert!(select_root_snapshot_for_notes(
        valid_rh.clone(),
        0,
        vec![FfiNoteCoord {
            lane_id: 16,
            leaf_index: 0
        }]
    )
    .is_err());
    let mut bad_rh = valid_rh;
    bad_rh[0] ^= 0xff;
    assert!(select_root_snapshot_for_notes(bad_rh, 0, vec![]).is_err());

    // 2. plan_auto_open_pages: lookahead & exact rollover + custom program_id + existing_pages filtering + invalid input errors
    assert!(
        plan_auto_open_pages(pid.clone(), 0, 0, 10, 10, 1, 1, vec![])
            .unwrap()
            .is_empty()
    );

    let planned = plan_auto_open_pages(pid.clone(), 0, 0, 86, 540, 1, 1, vec![]).unwrap();
    assert_eq!(planned.len(), 2);
    assert_eq!(planned[0].page_kind, 2); // OPEN_PAGE_KIND_MEMO
    assert_eq!(planned[0].page_seq, 1);
    assert_eq!(
        planned[0].pda_b58,
        derive_memo_pda(pid.clone(), 0, 0, 1).unwrap().address
    );
    assert_eq!(planned[1].page_kind, 3); // OPEN_PAGE_KIND_NULLIFIER
    assert_eq!(planned[1].page_seq, 1);
    assert_eq!(
        planned[1].pda_b58,
        derive_nf_page_pda(pid.clone(), 0, 0, 1).unwrap().address
    );

    // Passing planned[0] in existing_pages filters out Memo page 1 (both by pda_b58 and by empty pda_b58 fallback)
    let filtered =
        plan_auto_open_pages(pid.clone(), 0, 0, 86, 540, 1, 1, vec![planned[0].clone()]).unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].page_kind, 3);

    let filtered_by_coord = plan_auto_open_pages(
        pid.clone(),
        0,
        0,
        86,
        540,
        1,
        1,
        vec![FfiOpenPageSpec {
            page_kind: 2,
            page_seq: 1,
            pda_b58: String::new(),
            mandatory: false,
        }],
    )
    .unwrap();
    assert_eq!(filtered_by_coord.len(), 1);
    assert_eq!(filtered_by_coord[0].page_kind, 3);
    assert!(!filtered_by_coord[0].mandatory, "90% lookahead must set mandatory = false");

    // Exact rollover sets mandatory = true
    let exact_rollover = plan_auto_open_pages(pid.clone(), 0, 0, 96, 600, 1, 1, vec![]).unwrap();
    assert_eq!(exact_rollover.len(), 2);
    assert!(exact_rollover.iter().all(|s| s.mandatory));

    // Custom staging/localnet program_id derives custom-program PDAs and filters against them
    let custom_pid = solana_address::Address::new_from_array([0x42u8; 32]).to_string();
    let custom_planned =
        plan_auto_open_pages(custom_pid.clone(), 0, 0, 86, 540, 1, 1, vec![]).unwrap();
    assert_eq!(custom_planned.len(), 2);
    assert_eq!(
        custom_planned[0].pda_b58,
        derive_memo_pda(custom_pid.clone(), 0, 0, 1)
            .unwrap()
            .address
    );
    assert_ne!(custom_planned[0].pda_b58, planned[0].pda_b58);
    assert_eq!(
        custom_planned[1].pda_b58,
        derive_nf_page_pda(custom_pid.clone(), 0, 0, 1)
            .unwrap()
            .address
    );
    let custom_filtered = plan_auto_open_pages(
        custom_pid.clone(),
        0,
        0,
        86,
        540,
        1,
        1,
        vec![custom_planned[0].clone()],
    )
    .unwrap();
    assert_eq!(custom_filtered.len(), 1);
    assert_eq!(custom_filtered[0].pda_b58, custom_planned[1].pda_b58);
    let custom_filtered_coord = plan_auto_open_pages(
        custom_pid,
        0,
        0,
        86,
        540,
        1,
        1,
        vec![FfiOpenPageSpec {
            page_kind: 2,
            page_seq: 1,
            pda_b58: String::new(),
            mandatory: false,
        }],
    )
    .unwrap();
    assert_eq!(custom_filtered_coord.len(), 1);
    assert_eq!(custom_filtered_coord[0].pda_b58, custom_planned[1].pda_b58);

    // Invalid program_id, lane_id, page_kind, or base58 PDA return Err cleanly
    assert!(
        plan_auto_open_pages("not-valid-pid!!!".to_string(), 0, 0, 86, 0, 1, 0, vec![]).is_err()
    );
    assert!(plan_auto_open_pages(pid.clone(), 0, 16, 86, 0, 1, 0, vec![]).is_err());
    assert!(plan_auto_open_pages(
        pid.clone(),
        0,
        0,
        86,
        0,
        1,
        0,
        vec![FfiOpenPageSpec {
            page_kind: 4,
            page_seq: 1,
            pda_b58: String::new(),
            mandatory: false,
        }]
    )
    .is_err());
    assert!(plan_auto_open_pages(
        pid,
        0,
        0,
        86,
        0,
        1,
        0,
        vec![FfiOpenPageSpec {
            page_kind: 2,
            page_seq: 1,
            pda_b58: "not-valid-base58!!!".to_string(),
            mandatory: false,
        }]
    )
    .is_err());

    // Zero-rent `.max(1)` clamp parity through FFI
    assert_eq!(deterministic_note_rent_fee_ffi(10_000_000, 0, 0, 0), 3);
    assert_eq!(deterministic_note_rent_fee_ffi(2, 0, 0, 0), 2);
    assert_eq!(deterministic_note_rent_fee_ffi(0, 0, 0, 0), 0);

    // 3-6. Bump-aware CU limit exports match calibrated v1.3.0 constants (incl. 45k Token-2022 ATA vs 30k classic ATA) & clamp safely at 1.4M
    assert_eq!(recommended_cu_limit_open_page(1, vec![]), 40_000);
    assert_eq!(recommended_cu_limit_open_page(2, vec![250]), 87_500);
    assert_eq!(recommended_cu_limit_open_page(u32::MAX, vec![0]), 1_400_000);

    assert_eq!(recommended_cu_limit_deposit(false, 0, 0, 0, vec![]), 75_000);
    assert_eq!(
        recommended_cu_limit_deposit(true, 1, 1, 0, vec![253, 252]),
        140_000 + 40_000 + 30_000 + 7_500
    );
    assert_eq!(
        recommended_cu_limit_deposit(true, 1, 1, 2, vec![253, 252]),
        140_000 + 40_000 + 30_000 + 2 * 45_000 + 7_500
    );

    assert_eq!(
        recommended_cu_limit_transact(false, false, 0b111, 0, 0, 0, vec![]),
        235_000
    );
    assert_eq!(
        recommended_cu_limit_transact(true, false, 0, 0, 0, 0, vec![245]),
        165_000 + 15_000
    );
    assert_eq!(
        recommended_cu_limit_transact(true, false, 0b001, 1, 1, 0, vec![254]),
        255_000 + 40_000 + 30_000 + 1_500
    );
    assert_eq!(
        recommended_cu_limit_transact(true, true, 0b001, 1, 0, 2, vec![254]),
        295_000 + 40_000 + 2 * 45_000 + 1_500
    );
    assert_eq!(recommended_cu_limit_archive_root_ffi(), 35_000);

    // v1.7.0 RootCheckpoint PDA, decoder, ArchiveRoot, separate rent_payer + dynamic_memo Deposit,
    // prepare_dynamic_deposit_for_recipient, and checkpoint-only Mode 3 verification!
    let spec_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/test-vectors.json");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&spec_path).unwrap()).unwrap();
    let cpv = &v["root_checkpoint"];
    let pid_v = v["program_id"].as_str().unwrap().to_string();
    let sr_bytes = from_hex(cpv["super_root_hex"].as_str().unwrap());
    let cp_pda = derive_root_checkpoint_pda(pid_v.clone(), 0, sr_bytes.clone()).unwrap();
    assert_eq!(cp_pda.address, cpv["pda"]["address"].as_str().unwrap());
    assert_eq!(cp_pda.bump, cpv["pda"]["bump"].as_u64().unwrap() as u8);
    let cp_raw = from_hex(cpv["raw_hex"].as_str().unwrap());
    let cp_dec = decode_root_checkpoint(cp_raw.clone()).unwrap();
    assert_eq!(cp_dec.pool_id, 0);
    assert_eq!(cp_dec.bump, cp_pda.bump);
    assert_eq!(cp_dec.root_slot, cpv["root_slot"].as_u64().unwrap());
    assert_eq!(cp_dec.archived_slot, cpv["archived_slot"].as_u64().unwrap());
    let s0_pk = v["defi_session_0"]["pubkey_b58"].as_str().unwrap().to_string();
    let s3_pk = v["defi_session_3"]["pubkey_b58"].as_str().unwrap().to_string();
    let arch_ix = build_archive_root_ix(pid_v.clone(), s0_pk.clone(), 0, 1, 0, sr_bytes).unwrap();
    assert_eq!(to_hex(&arch_ix.data), cpv["archive_root_ix_hex"].as_str().unwrap());
    assert!(!arch_ix.accounts[1].is_writable, "GlobalRootHistory MUST be read-only");
    let dyn_dep = prepare_dynamic_deposit_for_recipient_ffi(
        cpv["dynamic_deposit_recipient_address"].as_str().unwrap().to_string(),
        from_hex(cpv["dynamic_deposit_eph_secret_hex"].as_str().unwrap()),
    )
    .unwrap();
    assert_eq!(to_hex(&dyn_dep.stealth_owner), cpv["dynamic_deposit_stealth_owner_hex"].as_str().unwrap());
    assert_eq!(to_hex(&dyn_dep.blinding), cpv["dynamic_deposit_blinding_hex"].as_str().unwrap());
    assert_eq!(to_hex(&dyn_dep.dynamic_memo_input_106), cpv["dynamic_deposit_memo_input_106_hex"].as_str().unwrap());
    assert!(format!("{dyn_dep:?}").contains("<REDACTED>"));
    let vault_auth_pda = derive_vault_auth_pda(pid_v.clone(), 0).unwrap();
    let dep_ix = build_deposit_ix(FfiDepositParams {
        program_id: pid_v.clone(),
        depositor: s0_pk,
        pool_id: 0,
        mint: v["asset_ids"]["usdc_mint_b58"].as_str().unwrap().to_string(),
        source_account: s3_pk.clone(),
        vault_ata: vault_auth_pda.address,
        token_prog: "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb".to_string(),
        lane_id: 2,
        sub_page_seq: 1,
        root_page_seq: 0,
        memo_page_seq: 3,
        next_sub_seq: None,
        next_memo_seq: None,
        native_sol: false,
        fee_from_amount: false,
        amount: 1_000_000,
        stealth_owner: dyn_dep.stealth_owner,
        blinding: dyn_dep.blinding,
        memo_106: dyn_dep.dynamic_memo_input_106,
        transfer_hook_accounts: vec![],
        rent_payer: Some(s3_pk),
        dynamic_memo: true,
    })
    .unwrap();
    assert_eq!(to_hex(&dep_ix.data), cpv["deposit_sep_dyn_ix_hex"].as_str().unwrap());
    assert!(!dep_ix.accounts[0].is_writable && dep_ix.accounts[0].is_signer);
    let bp_json = serde_json::to_string(&v["balance_proof"]["proof"]).unwrap();
    let bp_rpc = balance_proof_rpc_accounts_ffi(bp_json.clone()).unwrap();
    assert_eq!(bp_rpc.checkpoint_pdas, vec![cp_pda.address]);
    let cp_ver = verify_threshold_balance_proof_on_chain_with_checkpoints_ffi(
        bp_json,
        FfiBalanceProofExpectation {
            program_id: pid_v,
            pool_id: 0,
            mint: "So11111111111111111111111111111111111111112".to_string(),
            min_threshold: v["balance_proof"]["min_threshold"].as_u64().unwrap(),
            verifier_domain: v["balance_proof"]["verifier_domain"].as_str().unwrap().to_string(),
            challenge: from_hex(v["balance_proof"]["challenge_hex"].as_str().unwrap()),
            now_unix: Some(1_900_000_000),
            disable_expiry_check: false,
            require_expiry: true,
            max_sub_proofs: 8,
        },
        None,
        vec![Some(cp_raw)],
        vec![false, false],
        Some(cp_dec.archived_slot),
        Some(100),
    )
    .unwrap();
    assert_eq!(cp_ver.roots[0].source, FfiRootVerificationSource::Checkpoint);
    assert_eq!(cp_ver.roots[0].archived_slot, Some(cp_dec.archived_slot));
    assert_eq!(
        recommended_cu_limit_transact(true, true, 0, 0, 0, 0, vec![]),
        295_000
    );

    assert_eq!(
        recommended_cu_limit_exec_via_escrow(300_000, false, 2, 0, 0, vec![]),
        285_000 + 300_000 + 80_000
    );
    assert_eq!(
        recommended_cu_limit_exec_via_escrow(300_000, true, 1, 1, 0, vec![240, 255]),
        285_000 + 25_000 + 300_000 + 40_000 + 30_000 + 22_500
    );
    assert_eq!(
        recommended_cu_limit_exec_via_escrow(300_000, true, 1, 1, 2, vec![240, 255]),
        285_000 + 25_000 + 300_000 + 40_000 + 30_000 + 2 * 45_000 + 22_500
    );
    assert_eq!(
        recommended_cu_limit_exec_via_escrow(1_300_000, true, 2, 1, 2, vec![0, 0]),
        1_400_000
    );
}

#[test]
fn ffi_compact_store_lifecycle_witness_joinsplit_mode1_hrw_and_portfolio() {
    use audren_ffi::*;
    use audren_circuits::{
        merkle::{compute_subtree_256_root, compute_super_root_4ary},
        poseidon::{fr_from_be_bytes_strict, fr_to_be_bytes, poseidon4},
    };
    use audren_core::{
        layout::{
            MEMO_CT_LEN, MEMO_MAGIC, MEMO_PAGE_LEN, MM_OFF_CIPHERTEXTS, MM_OFF_COUNT,
            MM_OFF_EPHEMERAL_PKS, MM_OFF_LANE_ID, MM_OFF_PAGE_SEQ, MM_OFF_VIEW_TAGS, NF_OFF_COUNT,
            NF_OFF_LANE_ID, NF_OFF_PAGE_SEQ, NF_OFF_PREFIXES, NF_PAGE_LEN, NF_PAGE_MAGIC,
            NF_PREFIX_LEN, ROOTS_MAGIC, ROOT_HISTORY_LEN, RT_OFF_BUMP, RT_OFF_EPOCH_COUNT,
            RT_OFF_EPOCH_CURSOR, RT_OFF_EPOCH_INTERVAL, RT_OFF_EPOCH_RING,
            RT_OFF_LATEST_LANE_COUNTS, RT_OFF_LATEST_LANE_ROOTS, RT_OFF_LATEST_SLOT,
            RT_OFF_LATEST_SUPER_ROOT, RT_OFF_POOL_ID, RT_OFF_SLOT_COUNT, RT_OFF_SLOT_CURSOR,
            RT_OFF_SLOT_RING, RT_OFF_STABLE_LANE_COUNTS, RT_OFF_STABLE_LANE_ROOTS,
            RT_OFF_STABLE_SLOT, RT_OFF_STABLE_SUPER_ROOT, RT_OFF_VERSION, SB_OFF_COUNT,
            SB_OFF_LANE_ID, SB_OFF_LEAVES, SB_OFF_PAGE_SEQ, SUBTREE_MAGIC, SUBTREE_PAGE_LEN,
        },
        NUM_LANES, PROTOCOL_VERSION, ZERO_HASHES_4ARY,
    };

    let pid = canonical_program_id();
    let sol_mint = "So11111111111111111111111111111111111111112".to_string();
    let usdc_mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v".to_string();
    let sol_mint_bytes = bs58::decode(&sol_mint).into_vec().unwrap();
    let usdc_mint_bytes = bs58::decode(&usdc_mint).into_vec().unwrap();

    let alice = derive_keys_from_seed(vec![0x71u8; 32]).unwrap();
    let fvk = export_full_viewing_key(vec![0x71u8; 32]).unwrap();
    let bob = derive_keys_from_seed(vec![0x72u8; 32]).unwrap();

    // Encrypt 3 notes on lane 0: leaf 0 = 10 SOL, leaf 1 = 20 SOL, leaf 2 = 500 USDC
    let m0 = encrypt_self_note_memo(
        alice.spend_pk.clone(),
        alice.nk.clone(),
        vec![0x11u8; 32],
        10_000_000_000,
        sol_mint_bytes.clone(),
        None,
    )
    .unwrap();
    let m1 = encrypt_self_note_memo(
        alice.spend_pk.clone(),
        alice.nk.clone(),
        vec![0x12u8; 32],
        20_000_000_000,
        sol_mint_bytes.clone(),
        None,
    )
    .unwrap();
    let m2 = encrypt_self_note_memo(
        alice.spend_pk.clone(),
        alice.nk.clone(),
        vec![0x13u8; 32],
        500_000_000,
        usdc_mint_bytes.clone(),
        None,
    )
    .unwrap();

    let mut sub_raw = vec![0u8; SUBTREE_PAGE_LEN];
    sub_raw[0..8].copy_from_slice(&SUBTREE_MAGIC);
    sub_raw[SB_OFF_LANE_ID] = 0;
    sub_raw[SB_OFF_COUNT..SB_OFF_COUNT + 2].copy_from_slice(&3u16.to_le_bytes());
    sub_raw[SB_OFF_PAGE_SEQ..SB_OFF_PAGE_SEQ + 8].copy_from_slice(&0u64.to_le_bytes());
    let mut memo_raw = vec![0u8; MEMO_PAGE_LEN];
    memo_raw[0..8].copy_from_slice(&MEMO_MAGIC);
    memo_raw[MM_OFF_LANE_ID] = 0;
    memo_raw[MM_OFF_COUNT..MM_OFF_COUNT + 2].copy_from_slice(&3u16.to_le_bytes());
    memo_raw[MM_OFF_PAGE_SEQ..MM_OFF_PAGE_SEQ + 8].copy_from_slice(&0u64.to_le_bytes());

    let mut leaves_fr = Vec::new();
    for (slot, m) in [&m0, &m1, &m2].into_iter().enumerate() {
        sub_raw[SB_OFF_LEAVES + slot * 32..SB_OFF_LEAVES + (slot + 1) * 32]
            .copy_from_slice(&m.commitment);
        memo_raw[MM_OFF_VIEW_TAGS + slot * 2..MM_OFF_VIEW_TAGS + (slot + 1) * 2]
            .copy_from_slice(&m.memo_106[0..2]);
        memo_raw[MM_OFF_EPHEMERAL_PKS + slot * 32..MM_OFF_EPHEMERAL_PKS + (slot + 1) * 32]
            .copy_from_slice(&m.memo_106[2..34]);
        memo_raw[MM_OFF_CIPHERTEXTS + slot * MEMO_CT_LEN..MM_OFF_CIPHERTEXTS + (slot + 1) * MEMO_CT_LEN]
            .copy_from_slice(&m.memo_106[34..106]);
        let cm_arr: [u8; 32] = m.commitment.as_slice().try_into().unwrap();
        leaves_fr.push(fr_from_be_bytes_strict(&cm_arr).unwrap());
    }

    // 1. Ingest pages into CompactWalletStore via FFI & inspect summary
    let empty_store = compact_store_new_json(0, 10).unwrap();
    let ing = compact_store_ingest_lane_pages_ffi(
        empty_store,
        fvk.clone(),
        0,
        vec![FfiIndexedAccountPage { page_seq: 0, data: sub_raw }],
        vec![FfiIndexedAccountPage { page_seq: 0, data: memo_raw }],
        vec![],
    )
    .unwrap();
    assert_eq!(ing.discovered_count, 3);
    assert!(format!("{ing:?}").contains("<redacted>"));
    let store_json = ing.store_json;

    let summary = compact_store_summary_ffi(store_json.clone()).unwrap();
    assert_eq!(summary.pool_id, 0);
    assert_eq!(summary.birthday_slot, 10);
    assert_eq!(summary.notes.len(), 3);
    assert_eq!(summary.lanes[0].next_memo_leaf, 3);
    assert_eq!(summary.lanes[0].frontier_leaf_count, 3);
    let sol_bal = summary.balances.iter().find(|b| b.mint == sol_mint).unwrap().amount;
    let usdc_bal = summary.balances.iter().find(|b| b.mint == usdc_mint).unwrap().amount;
    assert_eq!(sol_bal, 30_000_000_000);
    assert_eq!(usdc_bal, 500_000_000);

    // 2. Mode 1 SelectiveDisclosureProof export + verification
    let sd0 = compact_store_export_selective_disclosure_proof_ffi(store_json.clone(), 0, 0).unwrap();
    assert_eq!(sd0.amount, 10_000_000_000);
    assert!(verify_selective_disclosure_proof(sd0, m0.commitment.clone()).unwrap());

    // 3. exclude_nullifiers parity on select_input_notes_ffi, plan_consolidation_pairs_ffi,
    //    plan_threshold_balance_proof_ffi, and prove_threshold_balance_from_store_ffi
    let nf0 = summary.notes[0].nullifier.clone();
    let nf1 = summary.notes[1].nullifier.clone();
    let sel_default = select_input_notes_ffi(
        store_json.clone(),
        sol_mint.clone(),
        10_000_000_000,
        FfiNoteSelectionStrategy::Economy,
        None,
        None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(sel_default[0].leaf_index, 0);
    let sel_excl = select_input_notes_ffi(
        store_json.clone(),
        sol_mint.clone(),
        10_000_000_000,
        FfiNoteSelectionStrategy::Economy,
        None,
        Some(vec![nf0.clone()]),
    )
    .unwrap()
    .unwrap();
    assert_eq!(sel_excl[0].leaf_index, 1);

    let pairs_all =
        plan_consolidation_pairs_ffi(store_json.clone(), sol_mint.clone(), 4, None, None).unwrap();
    assert_eq!(pairs_all.len(), 1);
    let pairs_excl = plan_consolidation_pairs_ffi(
        store_json.clone(),
        sol_mint.clone(),
        4,
        None,
        Some(vec![nf0.clone()]),
    )
    .unwrap();
    assert!(pairs_excl.is_empty());

    let th_excl = plan_threshold_balance_proof_ffi(
        store_json.clone(),
        sol_mint.clone(),
        10_000_000_000,
        8,
        None,
        Some(vec![nf0.clone()]),
    )
    .unwrap()
    .unwrap();
    assert_eq!(th_excl.chunks[0].notes[0].leaf_index, 1);

    // 4. Build valid GlobalRootHistory + extract offline witnesses + prune
    let mut lane0 = compute_subtree_256_root(&leaves_fr, leaves_fr.len());
    for zero_be in ZERO_HASHES_4ARY.iter().take(18).skip(4) {
        let z = fr_from_be_bytes_strict(zero_be).unwrap();
        lane0 = poseidon4(lane0, z, z, z);
    }
    let z18 = fr_from_be_bytes_strict(&ZERO_HASHES_4ARY[18]).unwrap();
    let mut lane_roots_fr = [z18; NUM_LANES];
    lane_roots_fr[0] = lane0;
    let super_root = fr_to_be_bytes(&compute_super_root_4ary(&lane_roots_fr));

    let mut rh_buf = vec![0u8; ROOT_HISTORY_LEN];
    rh_buf[0..8].copy_from_slice(&ROOTS_MAGIC);
    rh_buf[RT_OFF_VERSION] = PROTOCOL_VERSION;
    rh_buf[RT_OFF_BUMP] = 254;
    rh_buf[RT_OFF_POOL_ID..RT_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
    rh_buf[RT_OFF_EPOCH_INTERVAL..RT_OFF_EPOCH_INTERVAL + 8].copy_from_slice(&32u64.to_le_bytes());
    rh_buf[audren_core::layout::RT_OFF_STABLE_EPOCH_ID..audren_core::layout::RT_OFF_STABLE_EPOCH_ID + 8]
        .copy_from_slice(&(500u64 / 32).to_le_bytes());
    rh_buf[RT_OFF_LATEST_SLOT..RT_OFF_LATEST_SLOT + 8].copy_from_slice(&500u64.to_le_bytes());
    rh_buf[RT_OFF_STABLE_SLOT..RT_OFF_STABLE_SLOT + 8].copy_from_slice(&500u64.to_le_bytes());
    rh_buf[RT_OFF_SLOT_CURSOR..RT_OFF_SLOT_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
    rh_buf[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    rh_buf[RT_OFF_EPOCH_CURSOR..RT_OFF_EPOCH_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
    rh_buf[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    rh_buf[RT_OFF_LATEST_SUPER_ROOT..RT_OFF_LATEST_SUPER_ROOT + 32].copy_from_slice(&super_root);
    rh_buf[RT_OFF_STABLE_SUPER_ROOT..RT_OFF_STABLE_SUPER_ROOT + 32].copy_from_slice(&super_root);
    for l in 0..NUM_LANES {
        let lr = fr_to_be_bytes(&lane_roots_fr[l]);
        let cnt = if l == 0 { 3u64 } else { 0u64 };
        rh_buf[RT_OFF_LATEST_LANE_ROOTS + l * 32..RT_OFF_LATEST_LANE_ROOTS + (l + 1) * 32]
            .copy_from_slice(&lr);
        rh_buf[RT_OFF_STABLE_LANE_ROOTS + l * 32..RT_OFF_STABLE_LANE_ROOTS + (l + 1) * 32]
            .copy_from_slice(&lr);
        rh_buf[RT_OFF_LATEST_LANE_COUNTS + l * 8..RT_OFF_LATEST_LANE_COUNTS + (l + 1) * 8]
            .copy_from_slice(&cnt.to_le_bytes());
        rh_buf[RT_OFF_STABLE_LANE_COUNTS + l * 8..RT_OFF_STABLE_LANE_COUNTS + (l + 1) * 8]
            .copy_from_slice(&cnt.to_le_bytes());
    }
    rh_buf[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 32].copy_from_slice(&super_root);
    rh_buf[RT_OFF_SLOT_RING + 32..RT_OFF_SLOT_RING + 40].copy_from_slice(&500u64.to_le_bytes());
    rh_buf[RT_OFF_EPOCH_RING..RT_OFF_EPOCH_RING + 32].copy_from_slice(&super_root);
    rh_buf[RT_OFF_EPOCH_RING + 32..RT_OFF_EPOCH_RING + 40].copy_from_slice(&500u64.to_le_bytes());

    let wit = compact_store_build_witnesses_from_root_history_ffi(
        store_json.clone(),
        vec![FfiNoteCoord { lane_id: 0, leaf_index: 0 }, FfiNoteCoord { lane_id: 0, leaf_index: 2 }],
        rh_buf.clone(),
    )
    .unwrap();
    assert_eq!(wit.super_root, super_root.to_vec());
    assert_eq!(wit.paths.len(), 2);
    assert_eq!(wit.paths[0].positions.len(), 20);
    assert_eq!(wit.paths[0].siblings.len(), 20);

    let pruned = compact_store_prune_sealed_before_root_history_ffi(
        store_json.clone(),
        rh_buf.clone(),
    )
    .unwrap();
    assert!(!pruned.is_empty());

    // 5. 1-call JoinSplit proving directly from CompactWalletStore via FFI
    let out_memo = encrypt_note_memo(
        bob.spend_pk.clone(),
        bob.view_pk.clone(),
        vec![0x55u8; 32],
        10_000_000_000,
        sol_mint_bytes,
        None,
    )
    .unwrap();
    let out_spec = FfiJoinSplitOutputSpec {
        stealth_owner: out_memo.stealth_owner,
        mint: sol_mint.clone(),
        amount: 10_000_000_000,
        blinding: out_memo.blinding,
    };
    assert!(format!("{out_spec:?}").contains("<redacted>"));
    let js_params = FfiProveJoinSplitFromStoreParams {
        spend_sk: alice.spend_sk.clone(),
        store_json: store_json.clone(),
        root_history_account_data: rh_buf.clone(),
        input_notes: vec![FfiNoteCoord { lane_id: 0, leaf_index: 0 }],
        outputs: vec![out_spec],
        public_asset_mint: None,
        public_amount_out: 0,
        relayer_fee_amount: 0,
        ctx_hash: vec![0u8; 32],
        omit_nf1: true,
        seed_32: Some(vec![0x66u8; 32]),
    };
    assert!(format!("{js_params:?}").contains("<redacted>"));
    let js_res = compact_store_prove_joinsplit_ffi(js_params).unwrap();
    assert_eq!(js_res.proof.nf0, nf0);
    assert_eq!(js_res.proof.nf1, vec![0u8; 32]);
    assert!(verify_groth16_proof_192_ffi(
        js_res.proof.proof_192,
        js_res.proof.public_input_hash,
    )
    .unwrap());

    // 6. Multi-asset portfolio proving (with exclude_nullifiers) & single-batch FFI verification
    let chal = vec![0x88u8; 32];
    let sol_proof_json = prove_threshold_balance_from_store_ffi(FfiProveHoldingsParams {
        spend_sk: alice.spend_sk.clone(),
        store_json: store_json.clone(),
        root_history_account_data: rh_buf.clone(),
        program_id: Some(pid.clone()),
        pool_id: 0,
        mint: sol_mint.clone(),
        min_threshold: 15_000_000_000,
        verifier_domain: "verifier.example".to_string(),
        challenge: chal.clone(),
        expires_at_unix: Some(2_000_000_000),
        omit_nf1: false,
        max_sub_proofs: 8,
        exclude_nullifiers: Some(vec![nf0.clone()]),
    })
    .unwrap();
    let usdc_proof_json = prove_threshold_balance_from_store_ffi(FfiProveHoldingsParams {
        spend_sk: alice.spend_sk.clone(),
        store_json: store_json.clone(),
        root_history_account_data: rh_buf.clone(),
        program_id: Some(pid.clone()),
        pool_id: 0,
        mint: usdc_mint.clone(),
        min_threshold: 250_000_000,
        verifier_domain: "verifier.example".to_string(),
        challenge: chal.clone(),
        expires_at_unix: Some(2_000_000_000),
        omit_nf1: false,
        max_sub_proofs: 8,
        exclude_nullifiers: None,
    })
    .unwrap();

    let port_accs = portfolio_balance_proof_rpc_accounts_ffi(vec![
        usdc_proof_json.clone(),
        sol_proof_json.clone(),
    ])
    .unwrap();
    assert_eq!(port_accs.checkpoint_pdas.len(), 1);
    assert_eq!(port_accs.nullifier_pdas.len(), 4);

    let port_res = verify_portfolio_holdings_on_chain_ffi(
        vec![usdc_proof_json, sol_proof_json],
        FfiPortfolioHoldingsExpectation {
            program_id: pid,
            pool_id: 0,
            claims: vec![
                FfiPortfolioHoldingsClaim {
                    mint: sol_mint,
                    min_threshold: 15_000_000_000,
                    max_sub_proofs: None,
                },
                FfiPortfolioHoldingsClaim {
                    mint: usdc_mint,
                    min_threshold: 250_000_000,
                    max_sub_proofs: None,
                },
            ],
            verifier_domain: "verifier.example".to_string(),
            challenge: chal,
            now_unix: Some(1_900_000_000),
            disable_expiry_check: false,
            require_expiry: true,
            max_sub_proofs: 8,
        },
        Some(rh_buf),
        vec![],
        vec![false; 4],
        Some(550),
        Some(100),
    )
    .unwrap();
    assert_eq!(port_res.claims.len(), 2);
    assert_eq!(port_res.claims[0].summary.unique_nullifiers[0], nf1);

    // 7. Ingest NullifierPage via FFI -> marks note 0 spent
    let mut nf_raw = vec![0u8; NF_PAGE_LEN];
    nf_raw[0..8].copy_from_slice(&NF_PAGE_MAGIC);
    nf_raw[NF_OFF_LANE_ID] = 0;
    nf_raw[NF_OFF_COUNT..NF_OFF_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    nf_raw[NF_OFF_PAGE_SEQ..NF_OFF_PAGE_SEQ + 8].copy_from_slice(&0u64.to_le_bytes());
    nf_raw[NF_OFF_PREFIXES..NF_OFF_PREFIXES + NF_PREFIX_LEN].copy_from_slice(&nf0[0..NF_PREFIX_LEN]);
    let nf_ing = compact_store_ingest_nullifier_pages_ffi(
        store_json,
        0,
        vec![FfiIndexedAccountPage { page_seq: 0, data: nf_raw }],
        None,
    )
    .unwrap();
    assert_eq!(nf_ing.newly_spent_count, 1);
    assert!(format!("{nf_ing:?}").contains("<redacted>"));
    let post_summary = compact_store_summary_ffi(nf_ing.store_json).unwrap();
    assert!(post_summary.notes[0].spent);
    assert!(!post_summary.notes[1].spent);

    // 8. Rendezvous HRW decoy selection via FFI (deterministic, disjoint from already_selected)
    let dk = derive_decoy_key(alice.nk).unwrap();
    let decoys_a = select_hrw_sealed_decoys_ffi(
        dk.clone(),
        b"audren-v1-sync".to_vec(),
        42,
        vec![
            FfiLaneSealedCount { lane_id: 0, sealed_count: 10 },
            FfiLaneSealedCount { lane_id: 1, sealed_count: 10 },
        ],
        vec![FfiLanePageCoord { lane_id: 0, page_seq: 3 }],
        6,
    )
    .unwrap();
    let decoys_b = select_hrw_sealed_decoys_ffi(
        dk.clone(),
        b"audren-v1-sync".to_vec(),
        42,
        vec![
            FfiLaneSealedCount { lane_id: 0, sealed_count: 10 },
            FfiLaneSealedCount { lane_id: 1, sealed_count: 10 },
        ],
        vec![FfiLanePageCoord { lane_id: 0, page_seq: 3 }],
        6,
    )
    .unwrap();
    assert_eq!(decoys_a, decoys_b);
    assert_eq!(decoys_a.len(), 5);
    assert!(!decoys_a.iter().any(|c| c.lane_id == 0 && c.page_seq == 3));

    // 9. F.3: Large-pool (> MAX_HRW_SEALED_SUBTREES) dispatches cleanly to dyadic HRW sampler
    let dk_large = dk;
    let large_sealed = vec![
        FfiLaneSealedCount { lane_id: 0, sealed_count: 200_000 },
        FfiLaneSealedCount { lane_id: 1, sealed_count: 200_000 },
    ];
    let large_decoys = select_hrw_sealed_decoys_ffi(
        dk_large.clone(),
        b"audren-v1-large-sync".to_vec(),
        7,
        large_sealed,
        vec![FfiLanePageCoord { lane_id: 0, page_seq: 1 }],
        16,
    )
    .expect("total_sealed > MAX_HRW_SEALED_SUBTREES must dispatch cleanly to large-pool sampler");
    assert_eq!(large_decoys.len(), 15);
    let dk_arr: [u8; 32] = dk_large.try_into().unwrap();
    let mut rust_selected = std::collections::BTreeSet::new();
    rust_selected.insert((0u8, 1u64));
    let expected_large = audren_client::scanner::select_large_pool_hrw_sealed_decoys(
        &dk_arr,
        b"audren-v1-large-sync",
        7,
        &[(0, 200_000), (1, 200_000)],
        &rust_selected,
        16,
    )
    .unwrap();
    let got_large: Vec<(u8, u64)> = large_decoys
        .into_iter()
        .map(|c| (c.lane_id, c.page_seq))
        .collect();
    assert_eq!(got_large, expected_large);

    // 10. F.2: prove_threshold_balance_from_store_ffi rejects spend_sk == 0 upfront
    assert!(
        prove_threshold_balance_from_store_ffi(FfiProveHoldingsParams {
            spend_sk: vec![0u8; 32],
            store_json: "{}".to_string(),
            root_history_account_data: vec![],
            program_id: None,
            pool_id: 0,
            mint: "So11111111111111111111111111111111111111112".to_string(),
            min_threshold: 1,
            verifier_domain: "verifier.example".to_string(),
            challenge: vec![1u8; 32],
            expires_at_unix: Some(2_000_000_000),
            omit_nf1: false,
            max_sub_proofs: 8,
            exclude_nullifiers: None,
        })
        .is_err(),
        "zero spend_sk must be rejected in prove_threshold_balance_from_store_ffi"
    );
}

#[test]
fn bearer_conformance_and_redaction_ffi() {
    let spec_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/test-vectors.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(spec_path).unwrap()).unwrap();
    let pid = v["program_id"].as_str().unwrap().to_string();
    let bv = &v["bearer"];

    let secret = derive_bearer_seed_ffi(
        from_hex(bv["master_seed_hex"].as_str().unwrap()),
        bv["bearer_index"].as_u64().unwrap() as u32,
    )
    .unwrap();
    assert_eq!(to_hex(&secret), bv["secret_hex"]);

    let bkeys = derive_bearer_keys_ffi(secret.clone()).unwrap();
    assert_eq!(to_hex(&bkeys.spend_sk), bv["keys"]["spend_sk_hex"]);
    assert_eq!(to_hex(&bkeys.spend_pk), bv["keys"]["spend_pk_hex"]);
    assert_eq!(to_hex(&bkeys.nk), bv["keys"]["nk_hex"]);
    assert_eq!(bkeys.address, bv["keys"]["address"]);

    let prep = prepare_bearer_note_ffi(
        secret.clone(),
        from_hex(bv["rand_32_hex"].as_str().unwrap()),
        bv["amount"].as_u64().unwrap(),
        from_hex(bv["mint_hex"].as_str().unwrap()),
        Some(from_hex(bv["payment_id_hex"].as_str().unwrap())),
    )
    .unwrap();
    assert_eq!(to_hex(&prep.stealth_owner), bv["stealth_owner_hex"]);
    assert_eq!(to_hex(&prep.tweak), bv["tweak_hex"]);
    assert_eq!(to_hex(&prep.blinding), bv["blinding_hex"]);
    assert_eq!(to_hex(&prep.commitment), bv["commitment_hex"]);
    assert_eq!(to_hex(&prep.memo_106), bv["memo_106_hex"]);

    let dyn_prep = prepare_dynamic_bearer_deposit_ffi(
        secret.clone(),
        from_hex(bv["dyn_rand_32_hex"].as_str().unwrap()),
    )
    .unwrap();
    assert_eq!(to_hex(&dyn_prep.stealth_owner), bv["dyn_stealth_owner_hex"]);
    assert_eq!(to_hex(&dyn_prep.tweak), bv["dyn_tweak_hex"]);
    assert_eq!(to_hex(&dyn_prep.blinding), bv["dyn_blinding_hex"]);
    assert_eq!(to_hex(&dyn_prep.dyn_memo_head_34), bv["dyn_memo_head_34_hex"]);
    assert_eq!(to_hex(&dyn_prep.dyn_mask_72), bv["dyn_mask_72_hex"]);
    assert_eq!(
        to_hex(&dyn_prep.dynamic_memo_input_106),
        bv["dynamic_memo_input_106_hex"]
    );

    let enc_params = FfiEncodeBearerNoteParams {
        network: FfiBearerNetwork::Mainnet,
        pool_id: bv["pool_id"].as_u64().unwrap() as u32,
        lane_id: bv["lane_id"].as_u64().unwrap() as u8,
        leaf_index: bv["leaf_index"].as_u64().unwrap(),
        secret: secret.clone(),
    };
    assert!(format!("{enc_params:?}").contains("<redacted>"));
    assert!(!format!("{enc_params:?}").contains(&to_hex(&secret)));

    let token = encode_bearer_note_ffi(enc_params).unwrap();
    assert_eq!(token, bv["token"].as_str().unwrap());
    assert_eq!(
        build_bearer_claim_uri_ffi(token.clone(), None).unwrap(),
        bv["claim_uri"].as_str().unwrap()
    );
    assert_eq!(
        build_bearer_claim_uri_ffi(token.clone(), Some("https://claim.example.org/v1".to_string()))
            .unwrap(),
        bv["web_claim_uri"].as_str().unwrap()
    );
    assert!(is_valid_bearer_note_ffi(token.clone()));
    assert!(is_valid_bearer_note_ffi(bv["claim_uri"].as_str().unwrap().to_string()));
    assert!(is_valid_bearer_note_ffi(
        bv["web_claim_uri"].as_str().unwrap().to_string()
    ));
    for bad in bv["invalid_tokens"].as_array().unwrap() {
        let s = bad.as_str().unwrap();
        assert!(!is_valid_bearer_note_ffi(s.to_string()), "expected invalid: {s}");
        assert!(decode_bearer_note_ffi(s.to_string()).is_err());
    }

    let decoded = decode_bearer_note_ffi(bv["web_claim_uri"].as_str().unwrap().to_string()).unwrap();
    assert_eq!(decoded.token, token);
    assert_eq!(decoded.network, FfiBearerNetwork::Mainnet);
    assert_eq!(decoded.pool_id, bv["pool_id"].as_u64().unwrap() as u32);
    assert_eq!(decoded.lane_id, bv["lane_id"].as_u64().unwrap() as u8);
    assert_eq!(decoded.leaf_index, bv["leaf_index"].as_u64().unwrap());
    assert_eq!(decoded.secret, secret);

    let strict_pages =
        plan_bearer_inspect_pages_ffi(token.clone(), Some(pid.clone()), true, Some(4)).unwrap();
    let expected_strict_pages: Vec<String> = bv["strict_page_addresses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect();
    assert_eq!(strict_pages.addresses, expected_strict_pages);
    assert_eq!(
        strict_pages.target_subtree_index as u64,
        bv["strict_target_subtree_index"].as_u64().unwrap()
    );
    assert_eq!(
        strict_pages.target_memo_index as u64,
        bv["strict_target_memo_index"].as_u64().unwrap()
    );

    let fast_pages =
        plan_bearer_inspect_pages_ffi(token.clone(), Some(pid.clone()), false, Some(4)).unwrap();
    let expected_fast_pages: Vec<String> = bv["fast_page_addresses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect();
    assert_eq!(fast_pages.addresses, expected_fast_pages);

    // Build synthetic SubtreePage + MemoPage and verify offline PQ inspection & sender recovery
    let leaf_index = bv["leaf_index"].as_u64().unwrap();
    let lane_id = bv["lane_id"].as_u64().unwrap() as u8;
    let pool_id = bv["pool_id"].as_u64().unwrap() as u32;
    let sub_seq = leaf_index / 256;
    let sub_slot = (leaf_index % 256) as usize;
    let memo_seq = leaf_index / 96;
    let memo_slot = (leaf_index % 96) as usize;

    let mut sub_page = vec![0u8; 8_256];
    sub_page[0..8].copy_from_slice(b"AUD1SB01");
    sub_page[8] = lane_id;
    sub_page[10..12].copy_from_slice(&((sub_slot + 1) as u16).to_le_bytes());
    sub_page[12..16].copy_from_slice(&pool_id.to_le_bytes());
    sub_page[16..24].copy_from_slice(&sub_seq.to_le_bytes());
    sub_page[64 + sub_slot * 32..64 + (sub_slot + 1) * 32].copy_from_slice(&prep.commitment);

    let mut memo_page = vec![0u8; 10_240];
    memo_page[0..8].copy_from_slice(b"AUD1MM01");
    memo_page[8] = lane_id;
    memo_page[10..12].copy_from_slice(&((memo_slot + 1) as u16).to_le_bytes());
    memo_page[12..16].copy_from_slice(&pool_id.to_le_bytes());
    memo_page[16..24].copy_from_slice(&memo_seq.to_le_bytes());
    memo_page[64 + memo_slot * 2..64 + memo_slot * 2 + 2].copy_from_slice(&prep.memo_106[0..2]);
    memo_page[256 + memo_slot * 32..256 + (memo_slot + 1) * 32]
        .copy_from_slice(&prep.memo_106[2..34]);
    memo_page[3328 + memo_slot * 72..3328 + (memo_slot + 1) * 72]
        .copy_from_slice(&prep.memo_106[34..106]);

    let inspected = verify_bearer_note_from_accounts_ffi(
        token.clone(),
        sub_page.clone(),
        memo_page.clone(),
        false,
        Some(pid.clone()),
    )
    .unwrap();
    assert_eq!(inspected.status, FfiBearerNoteStatus::Unclaimed);
    assert_eq!(inspected.amount, bv["amount"].as_u64().unwrap());
    assert_eq!(inspected.mint_b58, bv["mint_b58"].as_str().unwrap());
    assert_eq!(
        inspected.payment_id_display.as_deref(),
        Some(bv["payment_id_display"].as_str().unwrap())
    );
    assert_eq!(to_hex(&inspected.nullifier), bv["nullifier_hex"]);
    assert_eq!(inspected.nullifier_pda, bv["nullifier_pda"].as_str().unwrap());

    let spent = verify_bearer_note_from_accounts_ffi(
        token.clone(),
        sub_page.clone(),
        memo_page.clone(),
        true,
        Some(pid.clone()),
    )
    .unwrap();
    assert_eq!(spent.status, FfiBearerNoteStatus::Spent);

    let strict_nfs = plan_bearer_inspect_nullifiers_ffi(
        token.clone(),
        inspected.nullifier.clone(),
        Some(pid.clone()),
        true,
        None,
    )
    .unwrap();
    let expected_strict_nfs: Vec<String> = bv["strict_nullifier_addresses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect();
    assert_eq!(strict_nfs.addresses, expected_strict_nfs);
    assert_eq!(
        strict_nfs.target_nullifier_index as u64,
        bv["strict_target_nullifier_index"].as_u64().unwrap()
    );

    let fast_nfs = plan_bearer_inspect_nullifiers_ffi(
        token.clone(),
        inspected.nullifier.clone(),
        Some(pid),
        false,
        None,
    )
    .unwrap();
    let expected_fast_nfs: Vec<String> = bv["fast_nullifier_addresses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect();
    assert_eq!(fast_nfs.addresses, expected_fast_nfs);

    let rec = scan_pages_for_bearer_secret_ffi(secret, pool_id, lane_id, sub_page, memo_page)
        .unwrap()
        .expect("sender recovery must find leaf");
    assert_eq!(rec.leaf_index, leaf_index);
    assert_eq!(to_hex(&rec.nullifier), bv["nullifier_hex"]);

    // Debug redaction checks across all new secret-bearing bearer FFI structs
    for dbg in [
        format!("{decoded:?}"),
        format!("{prep:?}"),
        format!("{dyn_prep:?}"),
        format!("{inspected:?}"),
    ] {
        assert!(dbg.contains("<redacted>"), "expected <redacted> in {dbg}");
    }
    assert!(!format!("{decoded:?}").contains(&token));

    // Zero-panic UTF-8 boundary regression across FFI validators & parsers
    for bad in ["€€€€€€€€", "🔥🔥🔥#audb1", "a€€€€#x", "ab€€€€#x", "audren:€€€"] {
        assert!(!is_valid_bearer_note_ffi(bad.to_string()));
        assert!(decode_bearer_note_ffi(bad.to_string()).is_err());
        assert!(build_bearer_claim_uri_ffi(token.clone(), Some(bad.to_string())).is_err());
        assert!(parse_audren_payment_uri(bad.to_string()).is_err());
    }
}
