//! Byte-for-byte `audren-ffi` Conformance & Zero-Panic Verification against `spec/test-vectors.json`.

use std::path::PathBuf;

use audren_ffi::*;
use serde_json::Value;

fn hex_dec(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_enc(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn ffi_matches_canonical_test_vectors_byte_for_byte() {
    let vec_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("spec/test-vectors.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&vec_path).unwrap()).unwrap();
    let pid = v["program_id"].as_str().unwrap().to_string();

    let c = audren_protocol_constants();
    assert_eq!(c.protocol_version, 1);
    assert_eq!(c.merkle_depth_4ary, 11);
    assert_eq!(c.epoch_capacity, 889_192_448);
    assert_eq!(c.imt_depth, 30);
    assert_eq!(c.card_max_taps, 1024);

    // Wallets & Redacted Debug
    let alice = audren_wallet_from_seed(hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap())).unwrap();
    let bob = audren_wallet_from_seed(hex_dec(v["wallets"]["bob"]["master_seed_hex"].as_str().unwrap())).unwrap();
    assert!(format!("{alice:?}").contains("<REDACTED>"));
    assert_eq!(hex_enc(&alice.spend_sk), v["wallets"]["alice"]["spend_sk_hex"].as_str().unwrap());
    assert_eq!(hex_enc(&alice.nk), v["wallets"]["alice"]["nk_hex"].as_str().unwrap());
    assert_eq!(hex_enc(&alice.owner_pk), v["wallets"]["alice"]["owner_pk_hex"].as_str().unwrap());
    assert_eq!(hex_enc(&alice.xwing_pk), v["wallets"]["alice"]["xwing_pk_hex"].as_str().unwrap());
    assert_eq!(alice.full_address, v["wallets"]["alice"]["full_address"].as_str().unwrap());
    assert_eq!(alice.fvk_bech32, v["wallets"]["alice"]["fvk_bech32"].as_str().unwrap());
    assert_eq!(alice.ivk_bech32, v["wallets"]["alice"]["ivk_bech32"].as_str().unwrap());
    assert_eq!(bob.full_address, v["wallets"]["bob"]["full_address"].as_str().unwrap());
    assert_eq!(bob.fvk_bech32, v["wallets"]["bob"]["fvk_bech32"].as_str().unwrap());
    assert_eq!(bob.ivk_bech32, v["wallets"]["bob"]["ivk_bech32"].as_str().unwrap());
    assert_eq!(audren_encode_fvk(audren_decode_fvk(alice.fvk_bech32.clone()).unwrap()).unwrap(), alice.fvk_bech32);
    assert_eq!(audren_encode_ivk(audren_decode_ivk(alice.ivk_bech32.clone()).unwrap()).unwrap(), alice.ivk_bech32);

    let compact = v["wallets"]["bob"]["compact_address"].as_str().unwrap().to_string();
    let dec_c = audren_decode_compact_address(compact.clone()).unwrap();
    assert_eq!(hex_enc(&dec_c.owner_pk), v["wallets"]["bob"]["owner_pk_hex"].as_str().unwrap());
    assert_eq!(audren_encode_compact_address(dec_c.owner_pk, dec_c.dir_owner).unwrap(), compact);
    let dec_f = audren_decode_full_address(bob.full_address.clone()).unwrap();
    assert_eq!(dec_f.xwing_pk, bob.xwing_pk);

    // Assets & Poseidon2
    let wsol_asset = audren_derive_asset_id(audren_core::WSOL_MINT.to_vec()).unwrap();
    assert_eq!(hex_enc(&wsol_asset), v["assets"]["wsol_asset_id_hex"].as_str().unwrap());
    let rho0 = hex_dec(v["poseidon2_kb"]["rho0_hex"].as_str().unwrap());
    let amount0 = v["poseidon2_kb"]["amount0"].as_u64().unwrap();
    let cm0 = audren_hash_note(alice.owner_pk.clone(), rho0.clone(), amount0, wsol_asset.clone()).unwrap();
    assert_eq!(hex_enc(&cm0), v["poseidon2_kb"]["cm0_hex"].as_str().unwrap());
    let nf0 = audren_hash_nullifier(alice.nk.clone(), rho0.clone(), 0).unwrap();
    assert_eq!(hex_enc(&nf0), v["poseidon2_kb"]["nf0_pos0_hex"].as_str().unwrap());
    let m4 = audren_hash_merkle_4ary(0, cm0.clone(), alice.owner_pk.clone(), bob.owner_pk.clone(), rho0).unwrap();
    assert_eq!(hex_enc(&m4), v["poseidon2_kb"]["merkle_4ary_l0_hex"].as_str().unwrap());

    // Hybrid X-Wing (`1,166 B` with 88-bit `inv_ref`)
    let xw_ref = hex_dec(v["xwing_and_channels"]["inv_ref_hex"].as_str().unwrap());
    let xw = audren_xwing_send_deterministic(
        bob.owner_pk.clone(),
        bob.xwing_pk.clone(),
        v["xwing_and_channels"]["amount"].as_u64().unwrap(),
        wsol_asset.clone(),
        xw_ref.clone(),
        hex_dec(v["xwing_and_channels"]["coins_hex"].as_str().unwrap()),
    )
    .unwrap();
    assert_eq!(hex_enc(&xw.mail_1166), v["xwing_and_channels"]["mail_1166_hex"].as_str().unwrap());
    let dec_xw = audren_xwing_receive(
        hex_dec(v["wallets"]["bob"]["master_seed_hex"].as_str().unwrap()),
        xw.mail_1166,
        Some(xw.commitment.clone()),
    )
    .unwrap();
    assert_eq!(dec_xw.amount, 750_000_000);
    assert_eq!(dec_xw.inv_ref, xw_ref);

    // SelfBackup (`55 B` with 88-bit `inv_ref`) & Ephemeral DeFi Bundle
    let sb_ref = hex_dec(v["self_backup_and_defi"]["sb_inv_ref_hex"].as_str().unwrap());
    let sb = audren_self_backup_seal(
        alice.fvk_bech32.clone(),
        amount0,
        wsol_asset.clone(),
        sb_ref.clone(),
        hex_dec(v["self_backup_and_defi"]["sb_nonce_hex"].as_str().unwrap()),
    )
    .unwrap();
    assert_eq!(hex_enc(&sb.memo_55), v["self_backup_and_defi"]["sb_memo55_hex"].as_str().unwrap());
    let dec_sb = audren_self_backup_open(
        alice.fvk_bech32.clone(),
        sb.view_tag,
        sb.memo_55,
        Some(sb.commitment.clone()),
    )
    .unwrap();
    assert_eq!(dec_sb.amount, amount0);
    assert_eq!(dec_sb.inv_ref, sb_ref);

    let defi = audren_derive_defi_ephemeral(
        hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap()),
        hex_dec(v["self_backup_and_defi"]["defi_nonce_hex"].as_str().unwrap()),
    )
    .unwrap();
    assert_eq!(hex_enc(&defi.rec_bundle_146), v["self_backup_and_defi"]["defi_rec_146_hex"].as_str().unwrap());

    // Bearer link
    let blink = audren_decode_bearer_link(v["bearer"]["link"].as_str().unwrap().to_string()).unwrap();
    assert_eq!(hex_enc(&blink.owner_pk), v["bearer"]["owner_pk_hex"].as_str().unwrap());

    // Spending Card (derive + tap + swap + 576 B stateless reclaim)
    let sc = &v["spending_card"];
    let cder = audren_card_derive(
        pid.clone(),
        hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap()),
        sc["card_nonce"].as_u64().unwrap(),
        sc["asset_kind"].as_u64().unwrap() as u8,
        audren_core::WSOL_MINT.to_vec(),
        sc["reclaim_dest"].as_str().unwrap().to_string(),
        sc["inactivity_slots"].as_u64().unwrap(),
    )
    .unwrap();
    assert_eq!(cder.card_pda, sc["card_pda"].as_str().unwrap());
    assert_eq!(cder.card_ata, sc["card_ata"].as_str().unwrap());
    assert_eq!(hex_enc(&cder.wots_root), sc["wots_root_hex"].as_str().unwrap());

    let pay_pf = audren_card_sign_tap(
        pid.clone(),
        hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap()),
        0,
        sc["asset_kind"].as_u64().unwrap() as u8,
        audren_core::WSOL_MINT.to_vec(),
        sc["reclaim_dest"].as_str().unwrap().to_string(),
        200,
        0,
        sc["merchant_ata"].as_str().unwrap().to_string(),
        None,
        5_000_000,
        0,
        0,
        10_000,
        Some(vec![0x99u8; 16]),
    )
    .unwrap();
    assert_eq!(hex_enc(&pay_pf), sc["pay_tap0_proof_896_hex"].as_str().unwrap());
    assert!(audren_card_verify_tap(
        cder.card_id.clone(), cder.card_pda.clone(), cder.wots_root.clone(),
        0, 10_000, sc["merchant_ata"].as_str().unwrap().to_string(), None,
        5_000_000, 0, 0, pay_pf,
    ).unwrap());

    let rec_sig = audren_card_sign_reclaim(
        pid.clone(),
        hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap()),
        0,
        sc["asset_kind"].as_u64().unwrap() as u8,
        audren_core::WSOL_MINT.to_vec(),
        sc["reclaim_dest"].as_str().unwrap().to_string(),
        200,
    )
    .unwrap();
    assert_eq!(hex_enc(&rec_sig), sc["reclaim_sig_576_hex"].as_str().unwrap());
    assert!(audren_card_verify_reclaim(
        cder.card_id, cder.card_pda, cder.recovery_root,
        sc["reclaim_dest"].as_str().unwrap().to_string(), rec_sig,
    ).unwrap());

    // All 19 PDAs
    assert_eq!(audren_pda_pool_config(pid.clone(), 0).unwrap().address, v["pdas"]["pool_config_0"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_masp_pool(pid.clone(), 0).unwrap().address, v["pdas"]["masp_pool_0"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_root_hist(pid.clone(), 0).unwrap().address, v["pdas"]["root_hist_0"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_checkpoint_ring(pid.clone(), 0).unwrap().address, v["pdas"]["checkpoint_ring_0"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_asset_vault(pid.clone(), 0, wsol_asset.clone()).unwrap().address, v["pdas"]["asset_vault_wsol"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_vault_ata(pid.clone(), 0, wsol_asset).unwrap().address, v["pdas"]["vault_ata_wsol"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_leaf_page(pid.clone(), 0, 0).unwrap().address, v["pdas"]["leaf_page_0"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_nf_page(pid.clone(), 0, 0).unwrap().address, v["pdas"]["nf_page_0"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_memo_page(pid.clone(), 0, 0).unwrap().address, v["pdas"]["memo_page_0"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_ct_page(pid.clone(), 0, 0).unwrap().address, v["pdas"]["ct_page_0"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_proof_buf(pid.clone(), v["wallets"]["bob"]["dir_owner"].as_str().unwrap().to_string(), 42).unwrap().address, v["pdas"]["proof_buf_42"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_proof_state(pid.clone(), v["wallets"]["bob"]["dir_owner"].as_str().unwrap().to_string(), 42).unwrap().address, v["pdas"]["proof_state_42"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_escrow_auth(pid.clone(), 0, nf0.clone()).unwrap().address, v["pdas"]["escrow_auth_nf0"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_defi_ticket(pid.clone(), 0, nf0).unwrap().address, v["pdas"]["defi_ticket_nf0"]["address"].as_str().unwrap());

    // Zero-panic error handling checks
    assert!(audren_wallet_from_seed(vec![1u8; 31]).is_err());
    assert!(audren_decode_compact_address("not_a_valid_addr".into()).is_err());
    assert!(audren_pda_masp_pool("invalid-base58!".into(), 0).is_err());

    // FFI exports: valid_until_slot domain_ctx (incl. memos + bound_relayer), cluster/epoch-scoped sender bearer link, and Multi-TX SelectiveDisclosureBundle
    let ctx_base = audren_compute_spend_ctx(pid.clone(), 0, 1, 2, u32::MAX, 1_000, 0, None, None, None).unwrap();
    let ctx_none = audren_compute_spend_ctx_with_expiry(
        pid.clone(), 0, 1, 2, u32::MAX, 1_000, 0, None, None, None, None, None, None, None, None,
    ).unwrap();
    let ctx_exp = audren_compute_spend_ctx_with_expiry(
        pid.clone(), 0, 1, 2, u32::MAX, 1_000, 0, None, None, None, None, None, None, None, Some(123_456),
    ).unwrap();
    let ctx_memo = audren_compute_spend_ctx_with_expiry(
        pid.clone(), 0, 1, 0x0A, u32::MAX, 1_000, 0, None, None, None, Some(vec![0x33u8; 58]), None, None, Some(pid.clone()), Some(123_456),
    ).unwrap();
    assert_eq!(ctx_base, ctx_none);
    assert_ne!(ctx_base, ctx_exp);
    assert_ne!(ctx_exp, ctx_memo);

    let alice_seed = hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap());
    let bseed0 = audren_derive_sender_bearer_seed(alice_seed.clone(), pid.clone(), "mainnet-beta".into(), 0, 0).unwrap();
    let bseed1 = audren_derive_sender_bearer_seed(alice_seed.clone(), pid.clone(), "mainnet-beta".into(), 0, 1).unwrap();
    let bseed0_devnet = audren_derive_sender_bearer_seed(alice_seed.clone(), pid.clone(), "devnet".into(), 0, 0).unwrap();
    let bseed0_ep1 = audren_derive_sender_bearer_seed(alice_seed.clone(), pid.clone(), "mainnet-beta".into(), 1, 0).unwrap();
    assert_eq!(bseed0.len(), 32);
    assert_ne!(bseed0, bseed1);
    assert_ne!(bseed0, bseed0_devnet, "Devnet & Mainnet bearer seeds MUST never collide");
    assert_ne!(bseed0, bseed0_ep1, "Epoch 0 & Epoch 1 bearer seeds MUST never collide");
    let blink0 = audren_create_sender_bearer_link(alice_seed, pid, "mainnet-beta".into(), 0, 0, vec![0u8; 32]).unwrap();
    assert_eq!(blink0.bearer_seed, bseed0);
    assert!(blink0.link.starts_with("audb1"));

    let mint0 = vec![0u8; 32];
    let asset0 = audren_derive_asset_id(mint0.clone()).unwrap();
    let note_r = audren_self_backup_seal(
        alice.fvk_bech32.clone(), 123_456, asset0.clone(), vec![0u8; 11], vec![0x77; 12],
    ).unwrap();
    let cm0 = audren_hash_note(alice.owner_pk.clone(), note_r.rho.clone(), 123_456, asset0.clone()).unwrap();
    let rcpt0 = FfiPaymentReceiptInput {
        epoch: 0, global_pos: 0, owner_pk: alice.owner_pk.clone(), rho: note_r.rho.clone(),
        amount: 123_456, mint_bytes: mint0.clone(), inv_ref_11: vec![], commitment: cm0.clone(),
    };
    let ok_b = audren_verify_selective_disclosure_bundle("FFI Audit".into(), vec![rcpt0.clone()], Some(0), Some(vec![cm0.clone()])).unwrap();
    assert!(ok_b.ok && ok_b.verified_count == 1 && ok_b.totals_by_mint[0].total_atomic == "123456");
    let missing_ep = audren_verify_selective_disclosure_bundle("Missing Epoch".into(), vec![rcpt0.clone()], None, Some(vec![cm0.clone()])).unwrap();
    assert!(!missing_ep.ok, "on_chain_leaves without ledger_epoch MUST be rejected");
    let mut cloned_ep1 = rcpt0.clone();
    cloned_ep1.epoch = 1;
    let inflation_b = audren_verify_selective_disclosure_bundle("Cross-Epoch Clone".into(), vec![rcpt0.clone(), cloned_ep1], None, None).unwrap();
    assert!(!inflation_b.ok && inflation_b.failed_index == Some(1), "Same commitment cloned across epochs MUST be rejected");
    let dup_b = audren_verify_selective_disclosure_bundle("Dup Audit".into(), vec![rcpt0.clone(), rcpt0], Some(0), Some(vec![cm0])).unwrap();
    assert!(!dup_b.ok && dup_b.failed_index == Some(1));

    // Verify new mobile portfolio recovery exports: fast card matcher + fast cold reclaim + DeFi ticket candidates
    let card_reclaim_dest = v["spending_card"]["reclaim_dest"].as_str().unwrap().to_string();
    let card_cder = audren_card_derive(
        v["program_id"].as_str().unwrap().into(),
        hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap()),
        0,
        1,
        bs58::decode("So11111111111111111111111111111111111111112").into_vec().unwrap(),
        card_reclaim_dest.clone(),
        200,
    ).unwrap();
    let mut raw_card = vec![0u8; 288];
    raw_card[0..8].copy_from_slice(b"AUDRCRD1");
    raw_card[8..40].copy_from_slice(&card_cder.card_id);
    raw_card[40..72].copy_from_slice(&card_cder.wots_root);
    raw_card[72] = 1;
    raw_card[73] = 9;
    raw_card[80..112].copy_from_slice(&bs58::decode("So11111111111111111111111111111111111111112").into_vec().unwrap());
    raw_card[144..176].copy_from_slice(&card_cder.recovery_root);
    raw_card[176..208].copy_from_slice(&bs58::decode(&card_reclaim_dest).into_vec().unwrap());
    raw_card[208..216].copy_from_slice(&200u64.to_le_bytes());
    raw_card[224..256].copy_from_slice(&bs58::decode(&card_cder.card_ata).into_vec().unwrap());
    raw_card[256..288].copy_from_slice(&card_cder.config_hash);
    let matched = audren_match_card_account(
        hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap()),
        raw_card,
        "mainnet-beta".into(),
        8,
        None,
    )
    .unwrap()
    .expect("must match alice card");
    assert_eq!(matched.display_card_nonce, 0);
    assert_eq!(matched.remaining_taps, 1024);
    let fast_sig = audren_card_sign_cold_reclaim_fast(
        matched.recovery_seed,
        matched.card_id,
        card_cder.card_pda.clone(),
        card_reclaim_dest.clone(),
    )
    .unwrap();
    assert_eq!(hex_enc(&fast_sig), v["spending_card"]["reclaim_sig_576_hex"].as_str().unwrap());

    let tkt_cands = audren_derive_defi_ticket_candidates(
        v["program_id"].as_str().unwrap().into(),
        0,
        vec![vec![0xAAu8; 32], vec![0xAAu8; 32]],
    )
    .unwrap();
    assert_eq!(tkt_cands.len(), 1);
    assert_eq!(
        tkt_cands[0].ticket_pda,
        audren_pda_defi_ticket(v["program_id"].as_str().unwrap().into(), 0, vec![0xAAu8; 32]).unwrap().address
    );

    // Byte-for-byte cross-language Scoped Single-TX View Key (`audtx1...`) parity (Rust/FFI == TS == Swift == Kotlin)
    let expected_audtx1 = "audtx1qyzqqqqqqqqqqqqqqqhkskgqqqqqqp5m3ptla2upsnakslmrgcvvqdw6csuacxht8d2e3g8sqqqqqqqpms05jzujyvssahylhel8gs9svw5k0rjk5v9usr6y9k4r42xdcar69ucttgkqu2jlgrvfwn23950n4yva7ffquftzf73hz8n9nkl7y66ffetz6v3sxgmz6vp3635nyx";
    let tx_view_key = audren_encode_tx_view_key(
        "mainnet-beta".into(),
        v["program_id"].as_str().unwrap().into(),
        0,
        0,
        amount0,
        audren_core::WSOL_MINT.to_vec(),
        alice.owner_pk.clone(),
        hex_dec(v["poseidon2_kb"]["rho0_hex"].as_str().unwrap()),
        Some(b"INV-2026-01".to_vec()),
        None,
    )
    .unwrap();
    assert_eq!(tx_view_key, expected_audtx1, "Rust/FFI audtx1 MUST match TypeScript byte-for-byte");
    let dec_tx = audren_decode_tx_view_key(tx_view_key.clone()).unwrap();
    assert!(format!("{dec_tx:?}").contains("<REDACTED>"));
    assert_eq!(dec_tx.cluster, "mainnet-beta");
    assert_eq!(dec_tx.amount, amount0);
    assert_eq!(dec_tx.inv_ref.as_slice(), b"INV-2026-01");
    assert_eq!(hex_enc(&dec_tx.commitment), v["poseidon2_kb"]["cm0_hex"].as_str().unwrap());
    let mut lp = vec![0u8; audren_core::LEAF_PAGE_SIZE];
    lp[0..8].copy_from_slice(&audren_core::MAGIC_LEAF);
    lp[16..18].copy_from_slice(&1u16.to_le_bytes());
    lp[audren_core::LEAF_PAGE_HDR..audren_core::LEAF_PAGE_HDR + 32].copy_from_slice(&dec_tx.commitment);
    assert!(audren_verify_tx_view_key_leaf_page(tx_view_key.clone(), lp.clone(), None).unwrap());
    lp[audren_core::LEAF_PAGE_HDR] ^= 1;
    assert!(!audren_verify_tx_view_key_leaf_page(tx_view_key, lp, None).unwrap());

    // Full-flags Native SOL (`[0;32]`) + short 9-byte invRef (`INV-Q4-01`) + HAS_TX_SIG + HAS_CUSTOM_PID parity & C1 forgery defense
    let expected_full_flags = "audtx1qywsqqqqqqqqqqqqqpju68gqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqms05jzujyvssahylhel8gs9svw5k0rjk5v9usr6y9k4r42xdcar69ucttgkqu2jlgrvfwn23950n4yva7ffquftzf73hz8n9nkl7y66ffetz65f595crzqqq2424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424240wamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwaccs40l5";
    let custom_pid = "H5hM4fqRjygvCYXnp6dgFLgZ6o4uJ8Q9z7dAsTfapHmF".to_string();
    let full_flags_key = audren_encode_tx_view_key(
        "devnet".into(),
        custom_pid.clone(),
        0,
        0,
        500_000_000,
        vec![0u8; 32],
        alice.owner_pk,
        hex_dec(v["poseidon2_kb"]["rho0_hex"].as_str().unwrap()),
        Some(b"INV-Q4-01".to_vec()),
        Some(vec![0x55u8; 64]),
    )
    .unwrap();
    assert_eq!(full_flags_key, expected_full_flags, "Full-flags Native SOL audtx1 MUST match TypeScript byte-for-byte");
    let dec_full = audren_decode_tx_view_key(full_flags_key.clone()).unwrap();
    let mut lp_custom = vec![0u8; audren_core::LEAF_PAGE_SIZE];
    lp_custom[0..8].copy_from_slice(&audren_core::MAGIC_LEAF);
    lp_custom[16..18].copy_from_slice(&1u16.to_le_bytes());
    lp_custom[audren_core::LEAF_PAGE_HDR..audren_core::LEAF_PAGE_HDR + 32].copy_from_slice(&dec_full.commitment);
    assert!(!audren_verify_tx_view_key_leaf_page(full_flags_key.clone(), lp_custom.clone(), None).unwrap(), "Custom program_id MUST fail default verification");
    assert!(audren_verify_tx_view_key_leaf_page(full_flags_key, lp_custom, Some(custom_pid)).unwrap());
}
