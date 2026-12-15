//! UniFFI FFI Conformance & Redaction Gate against `spec/test-vectors.json` (`audren-test-vectors/v1`).

use std::path::PathBuf;

use audren_ffi::*;
use serde_json::Value;
use sha2::{Digest, Sha256};

fn hex_dec(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_enc(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        use std::fmt::Write;
        let _ = write!(&mut s, "{x:02x}");
    }
    s
}

#[test]
fn ffi_matches_canonical_vectors_and_redacts_secrets() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().to_path_buf();
    let v: Value = serde_json::from_str(&std::fs::read_to_string(root.join("spec/test-vectors.json")).unwrap()).unwrap();

    let c = get_protocol_constants();
    assert_eq!(c.protocol_version, 1);
    assert_eq!(c.tree_depth, 31);
    assert_eq!(c.imt_depth, 30);

    // 1. Wallet derivation + <REDACTED> secret debug check!
    let alice = derive_wallet_from_seed(hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap())).unwrap();
    let bob = derive_wallet_from_seed(hex_dec(v["wallets"]["bob"]["master_seed_hex"].as_str().unwrap())).unwrap();
    let dbg_str = format!("{alice:?}");
    assert!(dbg_str.contains("<REDACTED>"));
    assert!(!dbg_str.contains(&hex_enc(&alice.spend_sk)));
    assert_eq!(alice.compact_address, v["wallets"]["alice"]["compact_address"].as_str().unwrap());
    assert_eq!(bob.full_address, v["wallets"]["bob"]["full_address"].as_str().unwrap());

    // 2. Bech32m roundtrip + bearer
    let dec_c = decode_compact_address(bob.compact_address.clone()).unwrap();
    assert_eq!(dec_c.spend_pk, bob.spend_pk);
    assert_eq!(dec_c.kem_id, bob.kem_id);
    let dec_f = decode_full_address(bob.full_address.clone()).unwrap();
    assert_eq!(dec_f.xwing_pk, bob.xwing_pk);
    let bearer_s = v["bearer_link"]["encoded"].as_str().unwrap().to_string();
    let bearer = decode_bearer_link(bearer_s.clone()).unwrap();
    assert!(format!("{bearer:?}").contains("<REDACTED>"));
    assert_eq!(encode_bearer_link(bearer).unwrap(), bearer_s);

    // 3. PDAs & Asset ID
    let pid = v["program_id"].as_str().unwrap().to_string();
    let wsol = v["wsol_mint"].as_str().unwrap().to_string();
    assert_eq!(hex_enc(&derive_asset_id(wsol.clone()).unwrap()), v["wsol_asset_id_hex"].as_str().unwrap());
    assert_eq!(derive_pool_pda(pid.clone()).unwrap().address, v["pdas"]["pool"]["address"].as_str().unwrap());
    assert_eq!(derive_vault_auth_pda(pid.clone()).unwrap().address, v["pdas"]["vault_auth"]["address"].as_str().unwrap());
    assert_eq!(derive_sol_sink_pda(pid.clone()).unwrap().address, v["pdas"]["sol_sink"]["address"].as_str().unwrap());
    assert_eq!(derive_escrow_pda(pid.clone(), 7).unwrap().address, v["pdas"]["escrow_7"]["address"].as_str().unwrap());
    assert_eq!(derive_ledger_page_pda(pid.clone(), 0).unwrap().address, v["pdas"]["ledger_page_0"]["address"].as_str().unwrap());
    assert_eq!(derive_kem_page_pda(pid.clone(), 0).unwrap().address, v["pdas"]["kem_page_0"]["address"].as_str().unwrap());
    assert_eq!(derive_vault_guard_pda(pid.clone(), wsol).unwrap().address, v["pdas"]["vault_guard_wsol"]["address"].as_str().unwrap());
    assert_eq!(derive_kem_key_registry_pda(pid.clone(), bob.xwing_pk.clone()).unwrap().address, v["pdas"]["kem_key_registry_bob"]["address"].as_str().unwrap());

    // 4. Poseidon2-KB
    assert_eq!(
        hex_enc(&poseidon2_sponge_1(1, alice.spend_sk.clone()).unwrap()),
        v["poseidon2_kb"]["sponge1_dom_pk_hex"].as_str().unwrap()
    );
    assert_eq!(
        hex_enc(&poseidon2_merkle_compress(alice.spend_pk.clone(), bob.spend_pk.clone()).unwrap()),
        v["poseidon2_kb"]["merkle_compress_hex"].as_str().unwrap()
    );
    assert_eq!(
        hex_enc(&zero_commitment_digest(31).unwrap()),
        v["poseidon2_kb"]["zero_level_31_hex"].as_str().unwrap()
    );

    // 5. X-Wing + Memos
    let encap = xwing_encapsulate_deterministic(
        bob.xwing_pk.clone(),
        hex_dec(v["xwing"]["eseed_hex"].as_str().unwrap()),
    )
    .unwrap();
    assert!(format!("{encap:?}").contains("<REDACTED>"));
    assert_eq!(hex_enc(&encap.ciphertext), v["xwing"]["ciphertext_hex"].as_str().unwrap());
    assert_eq!(hex_enc(&encap.channel_ss), v["xwing"]["channel_ss_hex"].as_str().unwrap());
    assert_eq!(xwing_decapsulate(bob.xwing_seed.clone(), encap.ciphertext.clone()).unwrap(), encap.shared_secret);

    let aid = hex_dec(v["wsol_asset_id_hex"].as_str().unwrap());
    let dep = encode_deposit_memo_ffi(
        alice.self_ss.clone(),
        hex_dec(v["memos"]["deposit"]["dep_nonce_hex"].as_str().unwrap()),
        alice.spend_pk.clone(),
        aid.clone(),
        v["memos"]["deposit"]["amount"].as_u64().unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(hex_enc(&dep.memo21), v["memos"]["deposit"]["memo21_hex"].as_str().unwrap());
    assert_eq!(hex_enc(&dep.commitment), v["memos"]["deposit"]["commitment_hex"].as_str().unwrap());
    let dec_dep = decode_deposit_memo_ffi(
        alice.self_ss.clone(),
        alice.spend_pk.clone(),
        dep.commitment.clone(),
        dep.memo21.clone(),
        vec![aid.clone()],
        true,
    )
    .unwrap()
    .unwrap();
    assert_eq!(dec_dep.amount, v["memos"]["deposit"]["amount"].as_u64().unwrap());

    let nf0 = compute_nullifier(alice.nk.clone(), dep.commitment.clone(), 0).unwrap();
    assert_eq!(hex_enc(&nf0), v["memos"]["deposit"]["nullifier_leaf0_hex"].as_str().unwrap());

    let txm = encode_tx_memo_ffi(
        encap.channel_ss.clone(),
        nf0.clone(),
        1,
        bob.spend_pk.clone(),
        aid.clone(),
        v["memos"]["transact"]["amount"].as_u64().unwrap(),
        true,
    )
    .unwrap();
    assert_eq!(hex_enc(&txm.memo13), v["memos"]["transact"]["memo13_hex"].as_str().unwrap());

    // 6. RFC 8554 LMS_H10 Spending Card
    let card = derive_spending_card_ffi(hex_dec(v["wallets"]["alice"]["master_seed_hex"].as_str().unwrap()), 0).unwrap();
    assert!(format!("{card:?}").contains("<REDACTED>"));
    assert_eq!(hex_enc(&card.lms_root), v["spending_card_lms_h10"]["lms_root_hex"].as_str().unwrap());
    assert_eq!(derive_card_pda(pid, card.lms_root.clone(), card.lms_i.clone(), card.rec_hash.clone()).unwrap().address, v["spending_card_lms_h10"]["card_pda"].as_str().unwrap());
    let sig = lms_card_sign_pay(
        card.card_seed,
        card.lms_i.clone(),
        0,
        v["spending_card_lms_h10"]["card_pda"].as_str().unwrap().to_string(),
        v["spending_card_lms_h10"]["src_ata"].as_str().unwrap().to_string(),
        v["spending_card_lms_h10"]["dst_ata"].as_str().unwrap().to_string(),
        v["spending_card_lms_h10"]["pay_amount"].as_u64().unwrap(),
        Some(hex_dec(v["spending_card_lms_h10"]["nonce_c_hex"].as_str().unwrap())),
    )
    .unwrap();
    let mut h = Sha256::new();
    h.update(&sig);
    assert_eq!(hex_enc(&h.finalize()), v["spending_card_lms_h10"]["sig_sha256_hex"].as_str().unwrap());

    // 7. Depth-30 IMT + Zero-panic error checks
    let imt_r = compute_imt_root_after_inserts(vec![nf0, hex_dec(v["trees"]["imt_nf1_hex"].as_str().unwrap())]).unwrap();
    assert_eq!(hex_enc(&imt_r), v["trees"]["imt_after_2_root_hex"].as_str().unwrap());
    assert!(derive_wallet_from_seed(vec![0u8; 5]).is_err());
    assert!(derive_escrow_pda("11111111111111111111111111111111".into(), 99).is_err());
}
