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
    // Redacted `Debug`/`Display` (what Kotlin `toString()` and Swift `description` print): no viewing key leaks.
    for printed in [format!("{alice:?}"), format!("{alice}")] {
        assert!(printed.contains("<REDACTED>"));
        assert!(!printed.contains(&alice.fvk_bech32) && !printed.contains(&alice.ivk_bech32));
    }
    // `spend_sk` is never part of the wallet record; it only leaves through its dedicated export.
    let alice_spend_sk = audren_export_spend_key(hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap())).unwrap();
    assert_eq!(hex_enc(&alice_spend_sk), v["wallets"]["alice"]["spend_sk_hex"].as_str().unwrap());
    assert_eq!(
        audren_hash_pk(alice_spend_sk, alice.nk.clone()).unwrap(),
        alice.owner_pk,
        "owner_pk = H(spend_sk, nk)"
    );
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
    let bob_seed = hex_dec(v["wallets"]["bob"]["master_seed_hex"].as_str().unwrap());
    let xw_amount = v["xwing_and_channels"]["amount"].as_u64().unwrap();
    let xw = audren_xwing_send(
        bob.owner_pk.clone(),
        bob.xwing_pk.clone(),
        xw_amount,
        wsol_asset.clone(),
        xw_ref.clone(),
        Some(hex_dec(v["xwing_and_channels"]["coins_hex"].as_str().unwrap())),
    )
    .unwrap();
    assert_eq!(hex_enc(&xw.mail_1166), v["xwing_and_channels"]["mail_1166_hex"].as_str().unwrap());
    let dec_xw = audren_xwing_receive(bob_seed.clone(), xw.mail_1166.clone(), xw.commitment.clone()).unwrap();
    assert_eq!(dec_xw.amount, 750_000_000);
    assert_eq!(dec_xw.inv_ref, xw_ref);
    // A mail is only opened against the on-chain commitment: any other leaf rejects it.
    assert!(audren_xwing_receive(bob_seed.clone(), xw.mail_1166.clone(), cm0.clone()).is_err());
    // Without explicit coins every mail uses fresh OS randomness (distinct KEM ciphertext, key and nonce).
    let send_random = || {
        audren_xwing_send(bob.owner_pk.clone(), bob.xwing_pk.clone(), xw_amount, wsol_asset.clone(), xw_ref.clone(), None).unwrap()
    };
    let (rnd_a, rnd_b) = (send_random(), send_random());
    assert_ne!(rnd_a.mail_1166, rnd_b.mail_1166);
    assert_ne!(rnd_a.rho, rnd_b.rho);
    assert_eq!(audren_xwing_receive(bob_seed, rnd_a.mail_1166, rnd_a.commitment).unwrap().amount, xw_amount);

    // SelfBackup (`55 B` with 88-bit `inv_ref`) & Ephemeral DeFi Bundle
    let sb_ref = hex_dec(v["self_backup_and_defi"]["sb_inv_ref_hex"].as_str().unwrap());
    let sb = audren_self_backup_seal(
        alice.fvk_bech32.clone(),
        amount0,
        wsol_asset.clone(),
        sb_ref.clone(),
        Some(hex_dec(v["self_backup_and_defi"]["sb_nonce_hex"].as_str().unwrap())),
    )
    .unwrap();
    assert_eq!(hex_enc(&sb.memo_55), v["self_backup_and_defi"]["sb_memo55_hex"].as_str().unwrap());
    let dec_sb = audren_self_backup_open(
        alice.fvk_bech32.clone(),
        sb.view_tag.clone(),
        sb.memo_55.clone(),
        sb.commitment.clone(),
    )
    .unwrap();
    assert_eq!(dec_sb.amount, amount0);
    assert_eq!(dec_sb.inv_ref, sb_ref);
    assert!(audren_self_backup_open(alice.fvk_bech32.clone(), sb.view_tag, sb.memo_55, cm0.clone()).is_err());
    // Default nonce: fresh OS randomness, so two seals of the same note never share `rho` or key/nonce.
    let seal_random = || {
        audren_self_backup_seal(alice.fvk_bech32.clone(), amount0, wsol_asset.clone(), sb_ref.clone(), None).unwrap()
    };
    let (sb_a, sb_b) = (seal_random(), seal_random());
    assert_ne!(sb_a.memo_55, sb_b.memo_55);
    assert_ne!(sb_a.rho, sb_b.rho);
    assert!(audren_self_backup_open(alice.fvk_bech32.clone(), sb_a.view_tag, sb_a.memo_55, sb_a.commitment).is_ok());

    let alice_seed_v = hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap());
    let defi = audren_derive_defi_ephemeral(
        alice_seed_v.clone(),
        Some(hex_dec(v["self_backup_and_defi"]["defi_nonce_hex"].as_str().unwrap())),
    )
    .unwrap();
    assert_eq!(hex_enc(&defi.rec_bundle_146), v["self_backup_and_defi"]["defi_rec_146_hex"].as_str().unwrap());
    let defi_rnd_a = audren_derive_defi_ephemeral(alice_seed_v.clone(), None).unwrap();
    let defi_rnd_b = audren_derive_defi_ephemeral(alice_seed_v.clone(), None).unwrap();
    assert_ne!(defi_rnd_a.defi_nonce, defi_rnd_b.defi_nonce);
    assert_ne!(defi_rnd_a.dst_rho, defi_rnd_b.dst_rho);
    assert_eq!(
        audren_derive_defi_ephemeral(alice_seed_v, Some(defi_rnd_a.defi_nonce.clone())).unwrap().rec_bundle_146,
        defi_rnd_a.rec_bundle_146,
        "the returned nonce re-derives the same bundle"
    );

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

    // The canonical vector's tap proof (explicit `rand16`, produced by the Rust core) verifies through the FFI.
    let merchant_ata = sc["merchant_ata"].as_str().unwrap().to_string();
    assert!(audren_card_verify_tap(
        cder.card_id.clone(), cder.card_pda.clone(), cder.wots_root.clone(),
        0, 10_000, merchant_ata.clone(), None,
        5_000_000, 0, 0, hex_dec(sc["pay_tap0_proof_896_hex"].as_str().unwrap()),
    ).unwrap());

    // FFI tap signing is a pure function of (card secret, leaf, payment): a retry returns the same bytes.
    let sign_tap = |persisted_next_tap: u16, leaf_idx: u16, amount: u64| {
        audren_card_sign_tap(
            pid.clone(),
            hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap()),
            0,
            sc["asset_kind"].as_u64().unwrap() as u8,
            audren_core::WSOL_MINT.to_vec(),
            sc["reclaim_dest"].as_str().unwrap().to_string(),
            200,
            persisted_next_tap,
            leaf_idx,
            merchant_ata.clone(),
            None,
            amount,
            0,
            0,
            10_000,
        )
    };
    let pay_pf = sign_tap(0, 0, 5_000_000).unwrap();
    assert_eq!(pay_pf, sign_tap(0, 0, 5_000_000).unwrap(), "identical retry => identical one-time signature");
    assert!(audren_card_verify_tap(
        cder.card_id.clone(), cder.card_pda.clone(), cder.wots_root.clone(),
        0, 10_000, merchant_ata.clone(), None,
        5_000_000, 0, 0, pay_pf.clone(),
    ).unwrap());
    // Once the host has persisted `leaf_idx + 1`, that leaf is refused for every message.
    assert!(sign_tap(1, 0, 5_000_000).is_err());
    assert!(sign_tap(1, 0, 6_000_000).is_err());
    assert!(matches!(sign_tap(5, 4, 1), Err(AudrenFfiError::StateError { .. })));
    let next_pf = sign_tap(1, 1, 6_000_000).unwrap();
    assert_ne!(next_pf[..16], pay_pf[..16]);
    assert!(sign_tap(0, 1024, 1).is_err(), "leaf beyond the 1,024-tap card");

    let sign_swap = |persisted_next_tap: u16, min_out: u64| {
        audren_card_sign_swap(
            pid.clone(),
            hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap()),
            0,
            sc["asset_kind"].as_u64().unwrap() as u8,
            audren_core::WSOL_MINT.to_vec(),
            sc["reclaim_dest"].as_str().unwrap().to_string(),
            200,
            persisted_next_tap,
            2,
            merchant_ata.clone(),
            pid.clone(),
            None,
            1_000,
            min_out,
            0,
            10_000,
            vec![3u8; 32],
            vec![4u8; 32],
        )
    };
    let swap_pf = sign_swap(2, 900).unwrap();
    assert_eq!(swap_pf, sign_swap(2, 900).unwrap());
    assert!(audren_card_verify_swap(
        cder.card_id.clone(), cder.card_pda.clone(), cder.wots_root.clone(),
        2, 10_000, merchant_ata.clone(), pid.clone(), None, 1_000, 900, 0, vec![3u8; 32], vec![4u8; 32], swap_pf,
    ).unwrap());
    assert!(sign_swap(3, 900).is_err());

    // Cross-language `card_signing_rand16` vector: the signing randomness of a tap / swap is the
    // first 16 bytes of the 896 B proof and must equal the pinned bytes in every SDK.
    let r16 = &v["card_signing_rand16"];
    let h32 = |o: &Value, k: &str| -> [u8; 32] { hex_dec(o[k].as_str().unwrap()).try_into().unwrap() };
    let num = |o: &Value, k: &str| -> u64 { o[k].as_str().unwrap().parse().unwrap() };
    let st = |o: &Value, k: &str| -> String { o[k].as_str().unwrap().to_string() };
    let (r_tap, r_swap) = (&r16["tap"], &r16["swap"]);
    for o in [r_tap, r_swap] {
        assert_eq!(st(o, "card_id_hex"), hex_enc(&cder.card_id), "the vector is made over the canonical spending card");
        assert_eq!(hex_dec(&st(o, "card_pda_hex")), bs58::decode(&cder.card_pda).into_vec().unwrap());
    }
    // 1. The derivation itself, from the inputs stored in the file.
    assert_eq!(
        hex_enc(&audren_client::derive_card_tap_rand16(
            &h32(r_tap, "card_seed_hex"), &h32(r_tap, "card_id_hex"), &h32(r_tap, "card_pda_hex"),
            num(r_tap, "leaf_idx") as u16, num(r_tap, "expiry_slot"), &h32(r_tap, "recipient_hex"), &h32(r_tap, "relayer_hex"),
            num(r_tap, "amount"), num(r_tap, "fee"), num(r_tap, "flags") as u8,
        )),
        st(r_tap, "rand16_hex")
    );
    assert_eq!(
        hex_enc(&audren_client::derive_card_swap_rand16(
            &h32(r_swap, "card_seed_hex"), &h32(r_swap, "card_id_hex"), &h32(r_swap, "card_pda_hex"),
            num(r_swap, "leaf_idx") as u16, num(r_swap, "expiry_slot"), &h32(r_swap, "dst_ata_hex"), &h32(r_swap, "router_prog_hex"),
            &h32(r_swap, "bound_payer_hex"), num(r_swap, "max_in"), num(r_swap, "min_out"), num(r_swap, "flags") as u8,
            &h32(r_swap, "router_ix_hash_hex"), &h32(r_swap, "router_accs_hash_hex"),
        )),
        st(r_swap, "rand16_hex")
    );
    // 2. The exported signers (the path Swift and Kotlin use) produce exactly that randomness.
    let card_args = || {
        (
            pid.clone(),
            hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap()),
            sc["card_nonce"].as_u64().unwrap(),
            sc["asset_kind"].as_u64().unwrap() as u8,
            audren_core::WSOL_MINT.to_vec(),
            st(sc, "reclaim_dest"),
            sc["inactivity_slots"].as_u64().unwrap(),
        )
    };
    let tap_leaf = num(r_tap, "leaf_idx") as u16;
    let (a, b, c, d, e, f, g) = card_args();
    let vec_tap_pf = audren_card_sign_tap(
        a, b, c, d, e, f, g, tap_leaf, tap_leaf, st(r_tap, "recipient"), Some(st(r_tap, "relayer")),
        num(r_tap, "amount"), num(r_tap, "fee"), num(r_tap, "flags") as u8, num(r_tap, "expiry_slot"),
    )
    .unwrap();
    assert_eq!(hex_enc(&vec_tap_pf[..16]), st(r_tap, "rand16_hex"));
    assert!(audren_card_verify_tap(
        cder.card_id.clone(), cder.card_pda.clone(), cder.wots_root.clone(), tap_leaf, num(r_tap, "expiry_slot"),
        st(r_tap, "recipient"), Some(st(r_tap, "relayer")), num(r_tap, "amount"), num(r_tap, "fee"), num(r_tap, "flags") as u8,
        vec_tap_pf,
    ).unwrap());
    let swap_leaf = num(r_swap, "leaf_idx") as u16;
    let (a, b, c, d, e, f, g) = card_args();
    let vec_swap_pf = audren_card_sign_swap(
        a, b, c, d, e, f, g, swap_leaf, swap_leaf, st(r_swap, "dst_ata"), st(r_swap, "router_prog"), Some(st(r_swap, "bound_payer")),
        num(r_swap, "max_in"), num(r_swap, "min_out"), num(r_swap, "flags") as u8, num(r_swap, "expiry_slot"),
        hex_dec(&st(r_swap, "router_ix_hash_hex")), hex_dec(&st(r_swap, "router_accs_hash_hex")),
    )
    .unwrap();
    assert_eq!(hex_enc(&vec_swap_pf[..16]), st(r_swap, "rand16_hex"));
    assert!(audren_card_verify_swap(
        cder.card_id.clone(), cder.card_pda.clone(), cder.wots_root.clone(), swap_leaf, num(r_swap, "expiry_slot"),
        st(r_swap, "dst_ata"), st(r_swap, "router_prog"), Some(st(r_swap, "bound_payer")),
        num(r_swap, "max_in"), num(r_swap, "min_out"), num(r_swap, "flags") as u8,
        hex_dec(&st(r_swap, "router_ix_hash_hex")), hex_dec(&st(r_swap, "router_accs_hash_hex")), vec_swap_pf,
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
    assert_eq!(audren_pda_vault_ata(pid.clone(), 0, wsol_asset.clone()).unwrap().address, v["pdas"]["vault_ata_wsol"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_leaf_page(pid.clone(), 0, 0).unwrap().address, v["pdas"]["leaf_page_0"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_nf_page(pid.clone(), 0, 0).unwrap().address, v["pdas"]["nf_page_0"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_memo_page(pid.clone(), 0, 0).unwrap().address, v["pdas"]["memo_page_0"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_ct_page(pid.clone(), 0, 0).unwrap().address, v["pdas"]["ct_page_0"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_proof_buf(pid.clone(), v["wallets"]["bob"]["dir_owner"].as_str().unwrap().to_string(), 42).unwrap().address, v["pdas"]["proof_buf_42"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_proof_state(pid.clone(), v["wallets"]["bob"]["dir_owner"].as_str().unwrap().to_string(), 42).unwrap().address, v["pdas"]["proof_state_42"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_escrow_auth(pid.clone(), 0, nf0.clone()).unwrap().address, v["pdas"]["escrow_auth_nf0"]["address"].as_str().unwrap());
    assert_eq!(audren_pda_defi_ticket(pid.clone(), 0, nf0).unwrap().address, v["pdas"]["defi_ticket_nf0"]["address"].as_str().unwrap());

    let addr = |k: &str| v["pdas"][k]["address"].as_str().unwrap().to_string();
    let shard = v["pdas"]["imt_shard_0"]["shard"].as_u64().unwrap() as u8;
    assert_eq!(audren_pda_imt_shard(pid.clone(), 0, shard).unwrap().address, addr("imt_shard_0"));
    assert_eq!(audren_pda_vault_auth(pid.clone(), 0, wsol_asset).unwrap().address, addr("vault_auth_wsol"));
    assert_eq!(audren_pda_stealth_dir(pid.clone(), v["wallets"]["bob"]["dir_owner"].as_str().unwrap().to_string()).unwrap().address, addr("stealth_dir_bob"));
    assert_eq!(audren_pda_card(pid.clone(), hex_dec(sc["card_id_hex"].as_str().unwrap()), hex_dec(sc["config_hash_hex"].as_str().unwrap())).unwrap().address, addr("card_0"));
    assert_eq!(audren_pda_card_ata(pid.clone(), addr("card_0")).unwrap().address, addr("card_ata_0"));

    // Zero-panic error handling checks
    assert!(audren_wallet_from_seed(vec![1u8; 31]).is_err());
    assert!(audren_decode_compact_address("not_a_valid_addr".into()).is_err());
    assert!(audren_pda_masp_pool("invalid-base58!".into(), 0).is_err());

    // FFI exports: valid_until_slot domain_ctx (incl. memos + bound_relayer), cluster/epoch-scoped sender bearer link, and Multi-TX SelectiveDisclosureBundle
    let ctx_vector = audren_compute_spend_ctx(
        pid.clone(), 0, 1, 2, 5, 1_000_000_000, 0, Some(merchant_ata.clone()), None,
        Some(v["pdas"]["asset_vault_wsol"]["address"].as_str().unwrap().to_string()), None, None, None, None, None,
    ).unwrap();
    assert_eq!(hex_enc(&ctx_vector), v["forest_imt_and_proof"]["spend_ctx_hex"].as_str().unwrap());
    let ctx_base = audren_compute_spend_ctx(
        pid.clone(), 0, 1, 2, u32::MAX, 1_000, 0, None, None, None, None, None, None, None, None,
    ).unwrap();
    let ctx_exp = audren_compute_spend_ctx(
        pid.clone(), 0, 1, 2, u32::MAX, 1_000, 0, None, None, None, None, None, None, None, Some(123_456),
    ).unwrap();
    assert_ne!(ctx_base, ctx_exp);
    let mut bound = vec![ctx_exp];
    for (sb55, bob_ch55, bob_xwing, relayer) in [
        (Some(vec![0x33u8; 58]), None, None, None),
        (None, Some(vec![0x33u8; 58]), None, None),
        (None, None, Some(vec![0x33u8; 1_166]), None),
        (None, None, None, Some(pid.clone())),
    ] {
        let ctx = audren_compute_spend_ctx(
            pid.clone(), 0, 1, 2, u32::MAX, 1_000, 0, None, None, None, sb55, bob_ch55, bob_xwing, relayer, Some(123_456),
        ).unwrap();
        assert!(!bound.contains(&ctx), "each memo and the bound relayer changes the context on its own");
        bound.push(ctx);
    }

    let alice_seed = hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap());
    let bseed0 = audren_derive_sender_bearer_seed(alice_seed.clone(), pid.clone(), "mainnet-beta".into(), 0, 0).unwrap();
    let bseed1 = audren_derive_sender_bearer_seed(alice_seed.clone(), pid.clone(), "mainnet-beta".into(), 0, 1).unwrap();
    let bseed0_devnet = audren_derive_sender_bearer_seed(alice_seed.clone(), pid.clone(), "devnet".into(), 0, 0).unwrap();
    let bseed0_ep1 = audren_derive_sender_bearer_seed(alice_seed.clone(), pid.clone(), "mainnet-beta".into(), 1, 0).unwrap();
    assert_eq!(bseed0.len(), 32);
    assert_ne!(bseed0, bseed1);
    assert_ne!(bseed0, bseed0_devnet, "Devnet & Mainnet bearer seeds MUST never collide");
    assert_ne!(bseed0, bseed0_ep1, "Epoch 0 & Epoch 1 bearer seeds MUST never collide");
    assert!(audren_derive_sender_bearer_seed(alice_seed.clone(), pid.clone(), "  ".into(), 0, 0).is_err());
    let blink0 = audren_create_sender_bearer_link(alice_seed, pid.clone(), "mainnet-beta".into(), 0, 0, vec![0u8; 32]).unwrap();
    assert_eq!(blink0.bearer_seed, bseed0);
    assert!(blink0.link.starts_with("audb1"));
    for printed in [format!("{blink0:?}"), format!("{blink0}")] {
        assert!(printed.contains("<REDACTED>") && !printed.contains(&blink0.link));
    }

    let mint0 = vec![0u8; 32];
    let asset0 = audren_derive_asset_id(mint0.clone()).unwrap();
    let note_r = audren_self_backup_seal(
        alice.fvk_bech32.clone(), 123_456, asset0.clone(), vec![0u8; 11], Some(vec![0x77; 12]),
    ).unwrap();
    let cm0 = audren_hash_note(alice.owner_pk.clone(), note_r.rho.clone(), 123_456, asset0.clone()).unwrap();
    let rcpt0 = FfiPaymentReceiptInput {
        epoch: 0, global_pos: 0, owner_pk: alice.owner_pk.clone(), rho: note_r.rho.clone(),
        amount: 123_456, mint_bytes: mint0.clone(), inv_ref_11: vec![], commitment: cm0.clone(),
    };
    // Mode 1: preimage consistency is not verification; verification needs the on-chain leaf.
    let mut fabricated = rcpt0.clone();
    fabricated.amount = 9_000_000_000_000;
    fabricated.commitment = audren_hash_note(alice.owner_pk.clone(), note_r.rho.clone(), 9_000_000_000_000, asset0.clone()).unwrap();
    assert!(audren_payment_receipt_is_preimage_consistent(rcpt0.clone()).unwrap());
    assert!(audren_payment_receipt_is_preimage_consistent(fabricated.clone()).unwrap());
    let leaf_page = |leaves: &[Vec<u8>]| {
        let mut lp = vec![0u8; audren_core::LEAF_PAGE_SIZE];
        lp[0..8].copy_from_slice(&audren_core::MAGIC_LEAF);
        lp[16..18].copy_from_slice(&(leaves.len() as u16).to_le_bytes());
        for (i, l) in leaves.iter().enumerate() {
            let off = audren_core::LEAF_PAGE_HDR + i * 32;
            lp[off..off + 32].copy_from_slice(l);
        }
        lp
    };
    let page0 = leaf_page(std::slice::from_ref(&cm0));
    // The token: a receipt names a mint, the chain only its 62-bit id. The vault stores the mint.
    let vault = |epoch: u32, stored: &[u8]| asset_vault(epoch, &mint0, stored);
    let other_mint = vec![7u8; 32];
    assert!(audren_asset_vault_holds_mint(vault(0, &mint0), 0, mint0.clone()).unwrap());
    assert!(!audren_asset_vault_holds_mint(vault(0, &other_mint), 0, mint0.clone()).unwrap());
    assert!(!audren_asset_vault_holds_mint(vec![], 0, mint0.clone()).unwrap(), "no vault, no such token in the pool");
    assert!(audren_asset_vault_holds_mint(vec![1; 8], 0, mint0.clone()).is_err());
    let paid = |vault: Vec<u8>| audren_verify_payment_receipt(rcpt0.clone(), page0.clone(), vault).unwrap();
    assert!(paid(vault(0, &mint0)));
    let known = vault(0, &mint0);
    assert!(!audren_verify_payment_receipt(fabricated.clone(), page0.clone(), known.clone()).unwrap(), "fabricated receipt has no matching on-chain leaf");
    assert!(!audren_verify_payment_receipt(rcpt0.clone(), vec![], known.clone()).unwrap(), "a lamport-only address has no page data");
    assert!(!paid(vault(0, &other_mint)) && !paid(vault(1, &mint0)) && !paid(vec![]));
    let mut wrong_pos = rcpt0.clone();
    wrong_pos.global_pos = 1;
    assert!(!audren_verify_payment_receipt(wrong_pos, page0.clone(), known.clone()).unwrap(), "position is bound to the page slot");

    // Bundle verification authenticates the LeafPages against the MaspPool roots.
    let leaf_digest = audren_prover::digest_from_bytes(&cm0).unwrap();
    let forest = audren_prover::RedundantForestClient::from_leaf_commitments(&[leaf_digest]).unwrap();
    let mut pool = vec![0u8; audren_core::MASP_POOL_SIZE];
    pool[0..8].copy_from_slice(&audren_core::MAGIC_POOL);
    pool[14] = forest.state.sealed_count;
    pool[16..20].copy_from_slice(&forest.state.next_seq.to_le_bytes());
    pool[20..20 + audren_core::MERKLE_DEPTH_4ARY].copy_from_slice(&forest.state.digits);
    for (i, bp) in forest.state.active_base_pos.iter().enumerate() {
        let off = audren_core::MASP_ACT_BP_OFF + i * 4;
        pool[off..off + 4].copy_from_slice(&bp.to_le_bytes());
    }
    for (i, r) in forest.state.roots.iter().enumerate() {
        let off = audren_core::MASP_ROOTS_OFF + i * 32;
        pool[off..off + 32].copy_from_slice(&audren_prover::digest_to_bytes(r));
    }
    let bundle_version = audren_client::disclosure::SELECTIVE_DISCLOSURE_BUNDLE_VERSION.to_string();
    // The auditor keeps one floors record per epoch, the same record a wallet recovery returns.
    let pool_floors = |min_next_seq: u32| FfiSnapshotFloors {
        epoch: 0,
        min_next_seq,
        min_nf_count: 0,
        min_active_memo_page: 4,
        min_active_ct_page: 2,
    };
    let verify_bundle = |version: &str, receipts: Vec<FfiPaymentReceiptInput>, pages: Vec<Vec<u8>>, floor: Option<u32>| {
        audren_verify_selective_disclosure_bundle(version.into(), "FFI Audit".into(), receipts, pool.clone(), pages, vec![known.clone()], 0, floor.map(pool_floors))
    };
    let ok_b = verify_bundle(&bundle_version, vec![rcpt0.clone()], vec![page0.clone()], Some(1)).unwrap();
    assert!(ok_b.ok && ok_b.verified_count == 1 && ok_b.totals_by_mint[0].total_atomic == "123456");
    let refused = [vec![], vec![vec![]], vec![vault(0, &other_mint)], vec![vault(1, &mint0)]];
    for (vaults, ok) in refused.into_iter().map(|v| (v, false)).chain([(vec![asset_vault(0, &other_mint, &other_mint), known.clone()], true)]) {
        let b = audren_verify_selective_disclosure_bundle(
            bundle_version.clone(), "FFI Audit".into(), vec![rcpt0.clone()], pool.clone(), vec![page0.clone()], vaults, 0, None,
        )
        .unwrap();
        assert_eq!((b.ok, b.totals_by_mint.len(), b.failed_index), if ok { (true, 1, None) } else { (false, 0, Some(0)) });
        assert_eq!(b.reason.is_some_and(|r| r.contains("AssetVault")), !ok);
    }
    // The floors to store afterwards: this pool's counters, page counters carried over.
    assert_eq!(ok_b.floors, pool_floors(1));
    let first = verify_bundle(&bundle_version, vec![rcpt0.clone()], vec![page0.clone()], None).unwrap();
    assert_eq!(first.floors, FfiSnapshotFloors { epoch: 0, min_next_seq: 1, min_nf_count: 0, min_active_memo_page: 0, min_active_ct_page: 0 });
    // The pool of epoch 0 is not an answer to a verification against epoch 1, and floors recorded
    // for another epoch do not bound this one.
    assert!(matches!(
        audren_verify_selective_disclosure_bundle(bundle_version.clone(), "FFI Audit".into(), vec![rcpt0.clone()], pool.clone(), vec![page0.clone()], vec![], 1, None),
        Err(AudrenFfiError::MalformedAccount { reason }) if reason.contains("different epoch")
    ));
    let other_epoch = audren_verify_selective_disclosure_bundle(
        bundle_version.clone(), "FFI Audit".into(), vec![rcpt0.clone()], pool.clone(), vec![page0.clone()],
        vec![known.clone()],
        0,
        Some(FfiSnapshotFloors { epoch: 1, ..pool_floors(9) }),
    )
    .unwrap();
    assert!(other_epoch.ok);
    assert_eq!(other_epoch.floors, first.floors);
    // The supplied version string is what gets checked.
    let old_b = verify_bundle("audren-disclosure-bundle/v0", vec![rcpt0.clone()], vec![page0.clone()], None).unwrap();
    assert!(!old_b.ok && old_b.reason.as_deref() == Some("Unsupported selective disclosure bundle version"));
    // Fabricated receipt: preimage-consistent, never "verified".
    let fab_check = audren_check_selective_disclosure_bundle_preimages(bundle_version.clone(), "FFI Audit".into(), vec![fabricated.clone()]).unwrap();
    assert!(fab_check.consistent && fab_check.claimed_totals_by_mint[0].total_atomic == "9000000000000");
    let fab_b = verify_bundle(&bundle_version, vec![fabricated], vec![page0.clone()], None).unwrap();
    assert!(!fab_b.ok && fab_b.verified_count == 0 && fab_b.totals_by_mint.is_empty());
    // Leaf pages that do not reproduce the pool roots, or a pool behind the caller's floor, are errors.
    let mut forged_page = page0.clone();
    forged_page[audren_core::LEAF_PAGE_HDR] ^= 1;
    // Each cause has its own error variant.
    assert!(matches!(
        verify_bundle(&bundle_version, vec![rcpt0.clone()], vec![forged_page], None),
        Err(AudrenFfiError::InconsistentSnapshot { .. })
    ));
    assert!(matches!(
        verify_bundle(&bundle_version, vec![rcpt0.clone()], vec![], None),
        Err(AudrenFfiError::MalformedAccount { .. })
    ));
    assert!(matches!(
        verify_bundle(&bundle_version, vec![rcpt0.clone()], vec![page0.clone()], Some(2)),
        Err(AudrenFfiError::StaleSnapshot { .. })
    ));
    let mut cloned_ep1 = rcpt0.clone();
    cloned_ep1.epoch = 1;
    let inflation_b = audren_check_selective_disclosure_bundle_preimages(bundle_version.clone(), "Cross-Epoch Clone".into(), vec![rcpt0.clone(), cloned_ep1]).unwrap();
    assert!(!inflation_b.consistent && inflation_b.failed_index == Some(1), "Same commitment cloned across epochs MUST be rejected");
    let dup_b = verify_bundle(&bundle_version, vec![rcpt0.clone(), rcpt0], vec![page0.clone()], None).unwrap();
    assert!(!dup_b.ok && dup_b.failed_index == Some(1));

    // Wallet recovery over the same one-leaf pool, with a PoolConfig whose memo family has rolled
    // over once (page 0 full, page 1 not created yet) and whose mail family has not. The floors a
    // recovery returns are the four counters of that snapshot, field for field, and they are
    // applied field for field when passed back.
    let mut cfg = vec![0u8; audren_core::POOL_CONFIG_SIZE];
    cfg[0..8].copy_from_slice(&audren_core::MAGIC_CFG);
    cfg[160..164].copy_from_slice(&1u32.to_le_bytes());
    let mut memo_page0 = vec![0u8; audren_core::COMPACT_MEMO_PAGE_SIZE];
    memo_page0[0..8].copy_from_slice(&audren_core::MAGIC_CMP);
    memo_page0[16..18].copy_from_slice(&(audren_core::COMPACT_MEMO_CAP as u16).to_le_bytes());
    let ledger_with = |floors: Option<FfiSnapshotFloors>| FfiLedgerAccounts {
        epoch: 0,
        pool_data: pool.clone(),
        cfg_data: cfg.clone(),
        leaf_pages: vec![page0.clone()],
        memo_pages: vec![Some(memo_page0.clone()), None],
        ct_pages: vec![None],
        nf_pages: vec![],
        imt_shards: vec![],
        floors,
    };
    let seed_a = hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap());
    let plan = audren_plan_ledger_fetch(pool.clone(), cfg.clone(), 0, None).unwrap();
    assert_eq!((plan.leaf_page_count, plan.memo_page_count, plan.ct_page_count, plan.nf_page_count), (1, 2, 1, 0));
    let recovered = audren_gma_recover_wallet(seed_a.clone(), ledger_with(None), 4, None).unwrap();
    let floors = FfiSnapshotFloors { epoch: 0, min_next_seq: 1, min_nf_count: 0, min_active_memo_page: 1, min_active_ct_page: 0 };
    assert_eq!(recovered.floors, floors);
    assert_eq!(audren_gma_recover_wallet(seed_a.clone(), ledger_with(Some(floors.clone())), 4, None).unwrap().floors, floors);
    for behind in [
        FfiSnapshotFloors { min_next_seq: 2, ..floors.clone() },
        FfiSnapshotFloors { min_nf_count: 1, ..floors.clone() },
        FfiSnapshotFloors { min_active_memo_page: 2, ..floors.clone() },
        FfiSnapshotFloors { min_active_ct_page: 1, ..floors.clone() },
    ] {
        assert!(
            matches!(
                audren_gma_recover_wallet(seed_a.clone(), ledger_with(Some(behind.clone())), 4, None),
                Err(AudrenFfiError::StaleSnapshot { .. })
            ),
            "{behind:?}"
        );
        assert!(audren_gma_recover_wallet(seed_a.clone(), ledger_with(Some(FfiSnapshotFloors { epoch: 1, ..behind })), 4, None).is_ok());
    }

    // Router spec hashing: a route that lists one account four times (writable once, read-only
    // three times), marks the authority a writable account and lists a token account read-only
    // that the transaction itself marks writable.
    let addr = |b: u8| solana_address::Address::new_from_array([b; 32]).to_string();
    let racc = |b: u8, is_writable: bool| FfiRouterAccount { pubkey: addr(b), is_writable };
    let listed = vec![racc(1, true), racc(1, false), racc(9, true), racc(1, false), racc(2, false), racc(1, false), racc(3, false)];
    let spec = audren_hash_router_spec(b"route".to_vec(), listed.clone(), vec![addr(2)], addr(9)).unwrap();
    assert_eq!(
        spec.accounts,
        vec![racc(1, true), racc(1, true), racc(9, false), racc(1, true), racc(2, true), racc(1, true), racc(3, false)]
    );
    let keys: Vec<u8> = [1u8, 1, 9, 1, 2, 1, 3].iter().flat_map(|b| [*b; 32]).collect();
    assert_eq!(spec.router_accs_hash, audren_prover::sha256_slices(&[&keys, &[1u8, 1, 0, 1, 1, 1, 0]]).to_vec());
    assert_eq!(spec.router_ix_hash, audren_prover::sha256_slices(&[b"route"]).to_vec());
    // Hashing the returned accounts again changes nothing; the flags as listed hash differently.
    let again = audren_hash_router_spec(b"route".to_vec(), spec.accounts.clone(), vec![addr(2)], addr(9)).unwrap();
    assert_eq!((again.router_accs_hash.clone(), again.accounts), (spec.router_accs_hash.clone(), spec.accounts.clone()));
    assert_ne!(spec.router_accs_hash, audren_prover::sha256_slices(&[&keys, &[1u8, 0, 1, 0, 0, 0, 0]]).to_vec());
    assert!(audren_hash_router_spec(vec![], listed, vec![], "not-an-address".into()).is_err());
    // The same route the Swift and Kotlin suites hash, with the same expected bytes.
    // The System Program is listed writable: Solana never lets a transaction write it, so it counts as read-only.
    let (wsol, usdc, system, pid_s) = (
        "So11111111111111111111111111111111111111112",
        "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "11111111111111111111111111111111",
        v["program_id"].as_str().unwrap(),
    );
    let named = |k: &str, is_writable: bool| FfiRouterAccount { pubkey: k.to_string(), is_writable };
    let shared = audren_hash_router_spec(
        b"route".to_vec(),
        vec![named(wsol, true), named(wsol, false), named(pid_s, true), named(wsol, false), named(usdc, false), named(system, true)],
        vec![usdc.to_string()],
        pid_s.to_string(),
    )
    .unwrap();
    assert_eq!(hex_enc(&shared.router_accs_hash), "c59e64c662b6ec84fc07de1bdb96bb174ac95089674d01a06573c7463be53d2d");
    assert_eq!(hex_enc(&shared.router_ix_hash), "8a84e406c08ac9594f47222406598f7598e15c55f8044b04813e28c9dee70976");

    // Mobile portfolio recovery exports: fast card matcher + fast cold reclaim + local DeFi ticket matching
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
    // A `config_hash` that is not the hash of the account's own fields is not reported as a match.
    let mut inconsistent_card = raw_card.clone();
    inconsistent_card[256] ^= 1;
    assert!(audren_match_card_account(
        hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap()),
        inconsistent_card,
        "mainnet-beta".into(),
        8,
        None,
        None,
        None,
    )
    .unwrap()
    .is_none());
    let matched = audren_match_card_account(
        hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap()),
        raw_card.clone(),
        "mainnet-beta".into(),
        8,
        None,
        None,
        None,
    )
    .unwrap()
    .expect("must match alice card");
    assert_eq!(matched.display_card_nonce, 0);
    assert_eq!(matched.account_remaining_taps, 1024);
    assert_eq!(matched.account_next_tap, 0);
    assert!(!format!("{matched}").contains(&hex_enc(&matched.recovery_seed)) && format!("{matched}").contains("<REDACTED>"));
    assert_eq!((&matched.card_pda, &matched.card_ata), (&card_cder.card_pda, &card_cder.card_ata));
    assert_eq!(matched.wots_root, card_cder.wots_root);
    let cold_sig = audren_card_sign_cold_reclaim(
        hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap()),
        raw_card,
        card_cder.card_pda.clone(),
        "mainnet-beta".into(),
        None,
        None,
    )
    .unwrap();
    assert_eq!(hex_enc(&cold_sig), v["spending_card"]["reclaim_sig_576_hex"].as_str().unwrap());

    // DeFi escrow tickets: parsed from account data and matched locally among ALL program tickets.
    let program_id = v["program_id"].as_str().unwrap().to_string();
    let ticket_size = audren_protocol_constants().defi_ticket_size as usize;
    assert_eq!(ticket_size, audren_core::DEFI_TICKET_SIZE);
    let ticket = |epoch: u32, nf1: &[u8]| {
        let mut d = vec![0u8; ticket_size];
        d[0..8].copy_from_slice(&audren_core::MAGIC_TKT);
        d[8..12].copy_from_slice(&epoch.to_le_bytes());
        d[32..40].copy_from_slice(&4_242u64.to_le_bytes());
        d[56..88].copy_from_slice(nf1);
        d
    };
    let own_nf = vec![0xAAu8; 32];
    let parsed_tkt = audren_parse_defi_ticket(ticket(0, &own_nf)).unwrap();
    assert_eq!((parsed_tkt.epoch, parsed_tkt.expiry_slot, parsed_tkt.nf1.clone()), (0, 4_242, own_nf.clone()));
    assert!(audren_parse_defi_ticket(vec![]).is_err(), "a lamport-only address is not a ticket");
    assert!(audren_parse_defi_ticket(vec![0u8; ticket_size]).is_err(), "right size, wrong magic");
    let all_tickets = vec![
        ticket(0, &[0xBBu8; 32]),
        ticket(1, &own_nf),
        vec![],
        vec![0u8; ticket_size],
        ticket(0, &own_nf),
    ];
    let mine = audren_match_defi_tickets(program_id.clone(), 0, all_tickets.clone(), vec![own_nf.clone(), vec![0xCCu8; 32]]).unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!((mine[0].ticket.epoch, mine[0].ticket.nf1.clone()), (0, own_nf.clone()), "a ticket of another epoch never matches");
    assert_eq!(mine[0].ticket_pda, audren_pda_defi_ticket(program_id.clone(), 0, own_nf.clone()).unwrap().address);
    assert_eq!(mine[0].escrow_auth_pda, audren_pda_escrow_auth(program_id.clone(), 0, own_nf.clone()).unwrap().address);
    assert!(audren_match_defi_tickets(program_id, 0, all_tickets, vec![]).unwrap().is_empty());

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
    let wsol_vault = asset_vault(0, &audren_core::WSOL_MINT, &audren_core::WSOL_MINT);
    let verify = |page: &[u8], vault: &[u8], cluster: Option<&str>| {
        audren_verify_tx_view_key_leaf_page(tx_view_key.clone(), page.to_vec(), vault.to_vec(), None, cluster.map(Into::into))
    };
    assert!(verify(&lp, &wsol_vault, None).unwrap() && verify(&lp, &wsol_vault, Some("mainnet")).unwrap());
    assert!(!verify(&lp, &wsol_vault, Some("devnet")).unwrap(), "a mainnet key never verifies against another cluster's page");
    assert!(verify(&lp, &wsol_vault, Some("testnet")).is_err());
    assert!(!verify(&lp, &[], None).unwrap(), "without its vault the token is unknown");
    lp[audren_core::LEAF_PAGE_HDR] ^= 1;
    assert!(!verify(&lp, &wsol_vault, None).unwrap());

    // Full-flags Native SOL (`[0;32]`) + short 9-byte invRef (`INV-Q4-01`) + HAS_TX_SIG + HAS_CUSTOM_PID parity & forgery defense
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
    let verify_full = |vault: Vec<u8>, program: Option<&String>, cluster: Option<&str>| {
        audren_verify_tx_view_key_leaf_page(full_flags_key.clone(), lp_custom.clone(), vault, program.cloned(), cluster.map(Into::into)).unwrap()
    };
    assert!(!verify_full(known.clone(), None, Some("devnet")), "Custom program_id MUST fail default verification");
    assert!(!verify_full(known.clone(), Some(&custom_pid), None), "a devnet key MUST fail the default (mainnet-beta) cluster expectation");
    assert!(verify_full(known, Some(&custom_pid), Some("devnet")));
    assert!(!verify_full(vault(0, &other_mint), Some(&custom_pid), Some("devnet")));
    assert!(!verify_full(vec![], Some(&custom_pid), Some("devnet")));

    // Text for a reference leaves out characters that change how it reads.
    assert_eq!(audren_inv_ref_text(dec_tx.inv_ref), "INV-2026-01");
    assert_eq!(audren_inv_ref_text("INV\u{202e}7\n\0\0".as_bytes().to_vec()), "INV7");
}

/// The `AssetVault` at the address of `named`'s asset id, holding the mint `stored`.
fn asset_vault(epoch: u32, named: &[u8], stored: &[u8]) -> Vec<u8> {
    let mut d = vec![0u8; audren_core::ASSET_VAULT_SIZE];
    d[0..8].copy_from_slice(&audren_core::MAGIC_VAULT);
    d[8..12].copy_from_slice(&epoch.to_le_bytes());
    d[12..20].copy_from_slice(&audren_derive_asset_id(named.to_vec()).unwrap());
    d[20] = u8::from(stored != [0; 32]);
    d[32..64].copy_from_slice(stored);
    d
}

#[test]
fn cold_reclaim_signs_only_for_the_wallets_own_card() {
    const MINT: [u8; 32] = [0x22; 32];
    let pid = solana_address::Address::new_from_array(audren_core::DEFAULT_PROGRAM_ID).to_string();
    let seed = vec![0x91u8; 32];
    let dest = solana_address::Address::new_from_array([0x33; 32]);
    let derive = |nonce: u64| {
        audren_card_derive(pid.clone(), seed.clone(), nonce, 1, MINT.to_vec(), dest.to_string(), 864_000).unwrap()
    };
    let key = |a: &str| *a.parse::<solana_address::Address>().unwrap().as_array();
    // A consistent on-chain account for `card`, with the tap root and token account given.
    let account = |card: &FfiCardDerived, wots_root: &[u8], card_ata: [u8; 32]| {
        let mut d = vec![0u8; audren_core::CARD_ACCOUNT_SIZE];
        d[0..8].copy_from_slice(&audren_core::MAGIC_CARD);
        d[8..40].copy_from_slice(&card.card_id);
        d[40..72].copy_from_slice(wots_root);
        d[72] = 1;
        d[80..112].copy_from_slice(&MINT);
        d[144..176].copy_from_slice(&card.recovery_root);
        d[176..208].copy_from_slice(dest.as_array());
        d[208..216].copy_from_slice(&864_000u64.to_le_bytes());
        d[224..256].copy_from_slice(&card_ata);
        let config = audren_prover::compute_card_config_hash(
            audren_prover::HostSha256, 1, &MINT, wots_root.try_into().unwrap(),
            card.recovery_root.as_slice().try_into().unwrap(), dest.as_array(), 864_000,
        );
        d[256..288].copy_from_slice(&config);
        d
    };
    let sign = |data: &[u8], address: &str, cluster: &str, offsets: Option<Vec<u64>>, program: Option<String>| {
        audren_card_sign_cold_reclaim(seed.clone(), data.to_vec(), address.into(), cluster.into(), offsets, program)
    };
    let find = |data: &[u8], cluster: &str, offsets: Option<Vec<u64>>, address: Option<&str>| {
        audren_match_card_account(seed.clone(), data.to_vec(), cluster.into(), 8, offsets, address.map(Into::into), None)
    };

    let card = derive(3);
    let own = account(&card, &card.wots_root, key(&card.card_ata));
    let sig = sign(&own, &card.card_pda, "mainnet-beta", None, None).unwrap();
    assert!(audren_card_verify_reclaim(card.card_id.clone(), card.card_pda.clone(), card.recovery_root.clone(), dest.to_string(), sig.clone()).unwrap());
    assert_eq!(sig, sign(&own, &card.card_pda, "mainnet", None, Some(pid.clone())).unwrap(), "same card, same bytes");
    assert_eq!(find(&own, "mainnet-beta", None, Some(&card.card_pda)).unwrap().unwrap().card_pda, card.card_pda);

    // Any number the cluster allows is found without being told where to look, up to the last one.
    for nonce in [4_096, 999_999] {
        let far = derive(nonce);
        let far_own = account(&far, &far.wots_root, key(&far.card_ata));
        assert_eq!(sign(&far_own, &far.card_pda, "mainnet-beta", None, None).unwrap().len(), 576, "card {nonce}");
    }

    // A look-alike with someone else's tap root sits at its own valid address. It is not the
    // wallet's card under any address, and neither is the wallet's data served from elsewhere.
    let look_alike = account(&card, &[0x66; 32], key(&card.card_ata));
    let look_alike_pda = audren_pda_card(pid.clone(), card.card_id.clone(), look_alike[256..288].to_vec()).unwrap().address;
    let wrong_ata = account(&card, &card.wots_root, [0x55; 32]);
    for (data, address) in [
        (&look_alike, &look_alike_pda),
        (&look_alike, &card.card_pda),
        (&own, &look_alike_pda),
        (&wrong_ata, &card.card_pda),
    ] {
        assert!(find(data, "mainnet-beta", None, Some(address)).unwrap().is_none());
        let refused = sign(data, address, "mainnet-beta", None, None).unwrap_err().to_string();
        assert!(refused.contains("Nothing was signed"), "{refused}");
    }
    assert!(find(&look_alike, "mainnet-beta", None, None).unwrap().is_none());
    let mut tombstone = vec![0u8; audren_core::CARD_TOMBSTONE_SIZE];
    tombstone[0..8].copy_from_slice(&audren_core::MAGIC_CARD_CLOSED);
    assert!(sign(&tombstone, &card.card_pda, "mainnet-beta", None, None).is_err());

    // The signature names no cluster, so nothing on devnet produces the one a mainnet card accepts.
    assert!(find(&own, "devnet", None, None).unwrap().is_none());
    assert!(sign(&own, &card.card_pda, "devnet", None, None).is_err());
    // An offset outside the cluster's own numbers is a mistake to report, not "no card found".
    for (cluster, offset) in [("devnet", 0), ("devnet", 2_000_000), ("mainnet-beta", 1_000_000), ("localnet", 1_999_999)] {
        for refused in [
            find(&own, cluster, Some(vec![offset]), None).map(|_| ()),
            sign(&own, &card.card_pda, cluster, Some(vec![offset]), None).map(|_| ()),
        ] {
            assert!(matches!(refused, Err(AudrenFfiError::InvalidInput { reason }) if reason.contains("does not belong to")));
        }
    }
    assert!(find(&own, "mainnet-beta", Some(vec![0]), None).unwrap().is_some());
    let dev = derive(1_000_003);
    let dev_own = account(&dev, &dev.wots_root, key(&dev.card_ata));
    assert_eq!(find(&dev_own, "devnet", None, None).unwrap().unwrap().display_card_nonce, 3);
    assert!(sign(&dev_own, &dev.card_pda, "devnet", None, None).is_ok());
    assert!(matches!(find(&own, "devnt", None, None), Err(AudrenFfiError::InvalidInput { .. })));

    // The function that signed for any address refuses, also for the right one.
    let raw = audren_card_sign_cold_reclaim_fast(vec![1; 32], card.card_id, card.card_pda, dest.to_string());
    assert!(raw.unwrap_err().to_string().contains("audren_card_sign_cold_reclaim"));
}

type Memo = (u32, u8, [u8; 3], [u8; 55]);

/// The accounts of a pool that holds exactly `leaves`, with these `(global_pos, flags, view_tag, payload)`
/// memos and at most one mail, for position 0.
fn ledger_accounts(leaves: &[audren_prover::Digest], memos: &[Memo], mail: Option<&[u8]>) -> FfiLedgerAccounts {
    let forest = audren_prover::RedundantForestClient::from_leaf_commitments(leaves).unwrap();
    let mut pool = vec![0u8; audren_core::MASP_POOL_SIZE];
    pool[0..8].copy_from_slice(&audren_core::MAGIC_POOL);
    pool[14] = forest.state.sealed_count;
    pool[16..20].copy_from_slice(&forest.state.next_seq.to_le_bytes());
    pool[20..20 + audren_core::MERKLE_DEPTH_4ARY].copy_from_slice(&forest.state.digits);
    for (i, bp) in forest.state.active_base_pos.iter().enumerate() {
        pool[audren_core::MASP_ACT_BP_OFF + i * 4..][..4].copy_from_slice(&bp.to_le_bytes());
    }
    for (i, r) in forest.state.roots.iter().enumerate() {
        pool[audren_core::MASP_ROOTS_OFF + i * 32..][..32].copy_from_slice(&audren_prover::digest_to_bytes(r));
    }
    let mut cfg = vec![0u8; audren_core::POOL_CONFIG_SIZE];
    cfg[0..8].copy_from_slice(&audren_core::MAGIC_CFG);
    let mut leaf_page = vec![0u8; audren_core::LEAF_PAGE_SIZE];
    leaf_page[0..8].copy_from_slice(&audren_core::MAGIC_LEAF);
    leaf_page[16] = leaves.len() as u8;
    for (i, cm) in leaves.iter().enumerate() {
        leaf_page[audren_core::LEAF_PAGE_HDR + i * 32..][..32].copy_from_slice(&audren_prover::digest_to_bytes(cm));
    }
    let memo_page = (!memos.is_empty()).then(|| {
        let mut page = vec![0u8; audren_core::COMPACT_MEMO_PAGE_SIZE];
        page[0..8].copy_from_slice(&audren_core::MAGIC_CMP);
        page[16] = memos.len() as u8;
        for (i, (global_pos, flags, view_tag, payload)) in memos.iter().enumerate() {
            let entry = &mut page[audren_core::COMPACT_MEMO_HDR + i * audren_core::COMPACT_MEMO_ENTRY..];
            entry[1..5].copy_from_slice(&global_pos.to_le_bytes());
            entry[5] = *flags;
            entry[6..9].copy_from_slice(view_tag);
            entry[9..9 + payload.len()].copy_from_slice(payload);
        }
        page
    });
    let ct_page = mail.map(|mail| {
        let mut page = vec![0u8; audren_core::CT_PAGE_SIZE];
        page[0..8].copy_from_slice(&audren_core::MAGIC_CTP);
        let used = audren_core::CT_PAGE_HDR + audren_core::CT_REC_HDR + mail.len();
        page[16..18].copy_from_slice(&(used as u16).to_le_bytes());
        page[18] = 1;
        let record = &mut page[audren_core::CT_PAGE_HDR..];
        record[0..2].copy_from_slice(&(mail.len() as u16).to_le_bytes());
        record[3] = audren_core::KEM_MODE_XWING;
        record[8..11].copy_from_slice(&mail[audren_core::XWING_CT_LEN..audren_core::XWING_CT_LEN + 3]);
        record[audren_core::CT_REC_HDR..][..mail.len()].copy_from_slice(mail);
        page
    });
    FfiLedgerAccounts {
        epoch: 0,
        pool_data: pool,
        cfg_data: cfg,
        leaf_pages: vec![leaf_page],
        memo_pages: vec![memo_page],
        ct_pages: vec![ct_page],
        nf_pages: vec![],
        imt_shards: vec![],
        floors: None,
    }
}

#[test]
fn a_recovery_that_ran_out_of_channel_trials_says_so() {
    let seed = [0x92u8; 32];
    let bob = audren_client::AudrenWallet::from_seed(seed);
    let asset = audren_prover::derive_asset_id(&[0; 32]);
    let (_, cm, mail, channel) = audren_prover::send_stealth_xwing_deterministic(
        &bob.owner_pk(), &bob.public_address().xwing_pk, 5, asset, [0; 11], [1; 64],
    )
    .unwrap();
    let (_, repeat_cm, view_tag, payload) =
        channel.seal_payment_deterministic(audren_prover::CH_DIR_INIT_TO_RESP, [1; 12], 7, asset, [0; 11]).unwrap();
    let ledger =
        ledger_accounts(&[cm, repeat_cm], &[(1, audren_core::MEMO_FLAG_CONTACT_CH, view_tag, payload)], Some(&mail));

    let scan = |max_channel_trials: Option<u64>| {
        audren_gma_recover_wallet(seed.to_vec(), ledger.clone(), 8, max_channel_trials).unwrap()
    };
    let amounts = |r: &FfiGmaScanResult| r.unspent_notes.iter().map(|n| n.amount).collect::<Vec<_>>();
    let stopped = scan(Some(0));
    assert_eq!((amounts(&stopped), stopped.channel_scan_complete), (vec![5], false));
    let finished = scan(Some(stopped.channel_trials_needed));
    assert_eq!((amounts(&finished), finished.channel_scan_complete), (vec![5, 7], true));
    let default = scan(None);
    assert_eq!((amounts(&default), default.channel_scan_complete), (vec![5, 7], true));
}

#[test]
fn a_claim_link_funded_with_its_memo_is_found_and_its_index_is_used_up() {
    let seed = vec![0x77u8; 32];
    let pid = bs58::encode(audren_core::DEFAULT_PROGRAM_ID).into_string();
    let asset = audren_derive_asset_id(vec![0; 32]).unwrap();
    let link = audren_create_sender_bearer_link(seed.clone(), pid.clone(), "localnet".into(), 0, 0, vec![0; 32]).unwrap();
    let scan = |rho: Vec<u8>, memos: &[Memo]| {
        let cm = audren_hash_note(link.owner_pk.clone(), rho, 500, asset.clone()).unwrap();
        let cm = audren_prover::digest_from_bytes(cm.first_chunk::<32>().unwrap()).unwrap();
        let ledger = ledger_accounts(&[cm], memos, None);
        audren_scan_sender_bearer_links(seed.clone(), pid.clone(), "localnet".into(), ledger, 0, 64, 20).unwrap()
    };

    // Funded with the raw `rho`: the sender cannot see the link and would hand it out a second time.
    let lost = scan(link.rho.clone(), &[]);
    assert_eq!((lost.links.len(), lost.next_unused_index), (0, 0));

    let seal = |amount, nonce: Option<Vec<u8>>| {
        audren_seal_bearer_funding_memo(link.bearer_seed.clone(), amount, asset.clone(), None, nonce)
    };
    let funding = seal(500, None).unwrap();
    let memo = (0, 0, funding.view_tag.clone().try_into().unwrap(), funding.memo_55.clone().try_into().unwrap());
    let found = scan(funding.rho.clone(), &[memo]);
    assert_eq!((found.links.len(), found.next_unused_index), (1, 1));
    assert_eq!((found.links[0].status.as_str(), &found.links[0].link), ("claimable", &link.link));

    // The link string alone is enough to top the link up: it decodes to the same seed.
    let opened = audren_decode_bearer_link(link.link.clone()).unwrap();
    assert_eq!((&opened.bearer_seed, &opened.owner_pk), (&link.bearer_seed, &link.owner_pk));
    // Byte-for-byte the SelfBackup memo of the link's own wallet, as in the TypeScript SDK.
    let wallet = audren_client::AudrenWallet::from_seed(audren_prover::sha256_slices(&[b"AUDR-BEARER-ID|", &link.bearer_seed]));
    let expected = audren_self_backup_seal(wallet.fvk_bech32(), 500, asset.clone(), vec![0; 11], Some(vec![1; 12])).unwrap();
    let sealed = seal(500, Some(vec![1; 12])).unwrap();
    assert_eq!((sealed.rho, sealed.memo_55), (expected.rho, expected.memo_55));
    assert!(seal(0, None).is_err());
}

#[test]
fn a_receipt_for_nothing_is_never_paid() {
    let bob = audren_client::AudrenWallet::from_seed([0x92; 32]);
    let rho = audren_prover::digest_from_seed(audren_prover::HostSha256, b"test|", &[1; 32]);
    let paid = |amount: u64| {
        let r = audren_client::disclosure::PaymentReceipt::build(0, 0, &bob.owner_pk(), &rho, amount, [0; 32]);
        let cm = audren_prover::digest_from_bytes(&r.commitment).unwrap();
        let page = ledger_accounts(&[cm], &[], None).leaf_pages.remove(0);
        let input = FfiPaymentReceiptInput {
            epoch: 0,
            global_pos: 0,
            owner_pk: r.owner_pk.to_vec(),
            rho: r.rho.to_vec(),
            amount,
            mint_bytes: r.mint.to_vec(),
            inv_ref_11: vec![],
            commitment: r.commitment.to_vec(),
        };
        audren_verify_payment_receipt(input, page, asset_vault(0, &[0; 32], &[0; 32])).unwrap()
    };
    assert!(paid(1));
    assert!(!paid(0));
}
