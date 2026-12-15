//! Canonical Cross-Language Conformance Vectors (`audren-test-vectors/v1`).
//!
//! Run `AUDREN_GENERATE_VECTORS=1 cargo +1.97.1 test -p audren-client --release --test conformance_vectors`
//! to regenerate `spec/test-vectors.json` deterministically, or run without the env var to assert
//! exact byte-for-byte parity across Rust, UniFFI, TypeScript, Swift, and Kotlin!

use std::path::PathBuf;

use audren_client::pda::{
    card_pda, escrow_pda, kem_id_from_pk, kem_key_registry_pda, kem_page_pda, ledger_page_pda,
    pool_pda, sol_sink_pda, ticket_pda, unwrap_pda, vault_auth_pda, vault_guard_pda,
};
use audren_client::trees::{CommitmentTree, IndexedNullifierTree};
use audren_client::{compute_nullifier_kb, AudrenWallet};
use audren_core::{
    DOM_CARD_PAY, DOM_CTX_EXIT_SOL, DOM_CTX_TX, IMT_DEPTH, PROTOCOL_VERSION, TREE_DEPTH, WSOL_MINT,
};
use audren_prover::address::{
    decode_bearer_link, decode_compact_address, decode_full_address, encode_bearer_link,
};
use audren_prover::lms::verify_lms_h10;
use audren_prover::memos::{
    decode_deposit_memo, decode_tx_memo_body, derive_channel_ss, encode_deposit_memo,
    encode_tx_memo,
};
use audren_prover::xwing::{decapsulate, encapsulate_deterministic};
use audren_prover::{derive_asset_id_kb, prove_joinsplit, sha256_slices, verify_joinsplit};
use audren_stark_core::field::Kb;
use audren_stark_core::poseidon2::{
    compute_note_cm_kb, digest_from_bytes, digest_to_bytes, merkle_compress_kb, sponge_hash_1,
    sponge_hash_2, zero_digest_at, DOM_PK, DOM_STEALTH,
};
use audren_stark_core::witness::{InputNoteWitness, OptionAWitness, OutputNoteWitness};
use serde_json::{json, Value};
use solana_address::Address;

fn hex_enc(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        use std::fmt::Write;
        let _ = write!(&mut s, "{x:02x}");
    }
    s
}

fn hex_dec(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn blind4_bytes(b: &[Kb; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..4 {
        out[i * 4..i * 4 + 4].copy_from_slice(&b[i].to_le_bytes());
    }
    out
}

fn build_canonical_vectors() -> Value {
    let program_id = Address::new_from_array(audren_core::DEFAULT_PROGRAM_ID);
    let wsol_mint = Address::new_from_array(WSOL_MINT);
    let wsol_asset = derive_asset_id_kb(&WSOL_MINT);

    // 1. Deterministic Wallets (Alice & Bob)
    let alice_seed = sha256_slices(&[b"audren/pq/vector/alice"]);
    let bob_seed = sha256_slices(&[b"audren/pq/vector/bob"]);
    let alice = AudrenWallet::from_seed(alice_seed);
    let bob = AudrenWallet::from_seed(bob_seed);
    let alice_kem_id = kem_id_from_pk(&alice.view.xwing_pk);
    let bob_kem_id = kem_id_from_pk(&bob.view.xwing_pk);

    // 2. KoalaBear Poseidon2 Golden Primitives
    let p2_a = digest_to_bytes(&alice.spend_sk);
    let p2_b = digest_to_bytes(&bob.view.spend_pk);
    let p2_s1 = digest_to_bytes(&sponge_hash_1(DOM_PK, &alice.spend_sk));
    let p2_s2 = digest_to_bytes(&sponge_hash_2(DOM_STEALTH, &alice.view.spend_pk, &bob.view.spend_pk));
    let p2_mc = digest_to_bytes(&merkle_compress_kb(&alice.view.spend_pk, &bob.view.spend_pk));
    let zero_l0 = digest_to_bytes(&zero_digest_at(0));
    let zero_l31 = digest_to_bytes(&zero_digest_at(TREE_DEPTH));

    // 3. X-Wing Deterministic KEM + PQ Contact Channel
    let xwing_eseed: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(11));
    let (xwing_ss, xwing_ct) = encapsulate_deterministic(&bob.view.xwing_pk, &xwing_eseed).unwrap();
    assert_eq!(decapsulate(&bob.view.xwing_seed, &xwing_ct), xwing_ss);
    let channel_ss = derive_channel_ss(&xwing_ss);

    // 4. Compact 24-bit View-Tag Memos (21 B Deposit + 13 B Transact)
    let dep_nonce = 42u64.to_le_bytes();
    let dep_amount = 1_500_000_000u64;
    let (dep_st, dep_bl4, dep_memo21) =
        encode_deposit_memo(&alice.view.self_ss, dep_nonce, &alice.view.spend_pk, &wsol_asset, dep_amount, None);
    let dep_cm = compute_note_cm_kb(&dep_st, &wsol_asset, dep_amount, &dep_bl4);
    let dep_cm_b = digest_to_bytes(&dep_cm);
    let dep_dec = decode_deposit_memo(&alice.view.self_ss, &alice.view.spend_pk, &dep_cm_b, &dep_memo21, &[wsol_asset], true).unwrap();
    assert_eq!(dep_dec.amount, dep_amount);
    let nf0 = compute_nullifier_kb(&alice.view.nk, &dep_cm, 0);
    let nf0_b = digest_to_bytes(&nf0);

    let tx_amount = 750_000_000u64;
    let tx_enc = encode_tx_memo(&channel_ss, &nf0, 1, &bob.view.spend_pk, &wsol_asset, tx_amount, Some(1));
    let tx_cm = compute_note_cm_kb(&tx_enc.stealth, &wsol_asset, tx_amount, &tx_enc.eff_blind4);
    let tx_cm_b = digest_to_bytes(&tx_cm);
    let tx_dec = decode_tx_memo_body(&channel_ss, &nf0_b, 1, &bob.view.spend_pk, &tx_cm_b, &tx_enc.memo, &[wsol_asset]).unwrap();
    assert_eq!(tx_dec.amount, tx_amount);

    // 5. Bech32m Addresses & Bearer Link (ver = 0x01)
    let compact_addr = bob.view.compact_address();
    let full_addr = bob.view.full_address();
    let bearer_seed = sha256_slices(&[b"audren/pq/vector/bearer_seed"]);
    let bearer_hint = [0x00u8, 0x01u8];
    let bearer_str = encode_bearer_link(&bearer_seed, bearer_hint);
    assert_eq!(decode_bearer_link(&bearer_str).unwrap(), (bearer_seed, bearer_hint));

    // 6. RFC 8554 / NIST SP 800-208 LMS_H10 Everyday Spending Card
    let (card_kp, rec_close, rec_sweep, rec_hash) = alice.derive_spending_card(0);
    let (card_addr, card_bump) = card_pda(&program_id, &card_kp.root(), &card_kp.lms_i, &rec_hash);
    let src_ata = Address::new_from_array([0x44u8; 32]);
    let dst_ata = Address::new_from_array([0x55u8; 32]);
    let pay_amount = 5_000_000u64;
    let pay_msg = [DOM_CARD_PAY, card_addr.as_ref(), src_ata.as_ref(), dst_ata.as_ref(), &pay_amount.to_le_bytes()].concat();
    let lms_nonce_c = sha256_slices(&[b"audren/pq/vector/lms_c"]);
    let lms_sig = card_kp.sign(0, &pay_msg, lms_nonce_c).unwrap();
    assert!(verify_lms_h10(&card_kp.root(), &card_kp.lms_i, 0, &pay_msg, &lms_sig));

    // 7. Depth-30 SHA-256 IMT + Depth-31 Commitment Tree + SmallWood+GKR Proof
    let mut imt = IndexedNullifierTree::new();
    let imt_empty_root = imt.root();
    let nf_vec_1 = sha256_slices(&[b"audren/pq/vector/nf1"]);
    imt.insert(nf0_b).unwrap();
    imt.insert(nf_vec_1).unwrap();
    let imt_after_2_root = imt.root();

    let mut cm_tree = CommitmentTree::new();
    cm_tree.append_bundle(dep_cm, zero_digest_at(0), zero_digest_at(0));
    let cm_root = cm_tree.root();
    let ctx_exit_sol = sha256_slices(&[DOM_CTX_EXIT_SOL, dst_ata.as_ref()]);
    let ctx_tx = sha256_slices(&[DOM_CTX_TX, &[2u8, 1u8], &tx_enc.memo, &[0u8; 32], &xwing_ct]);

    let w_js = OptionAWitness {
        spend_sk: alice.spend_sk,
        tx_asset_id: wsol_asset,
        inputs: [
            InputNoteWitness {
                eph: dep_dec.eph,
                amount: dep_amount,
                blind: dep_bl4,
                leaf_idx: 0,
                merkle_siblings: cm_tree.path(0),
                is_dummy: false,
            },
            InputNoteWitness {
                eph: zero_digest_at(0),
                amount: 0,
                blind: [Kb(1); 4],
                leaf_idx: 0,
                merkle_siblings: [[Kb::ZERO; 8]; 32],
                is_dummy: true,
            },
        ],
        outputs: [
            OutputNoteWitness { recipient_pk: bob.view.spend_pk, amount: 500_000_000, blind: alice.view.spend_pk },
            OutputNoteWitness { recipient_pk: alice.view.spend_pk, amount: 0, blind: zero_digest_at(0) },
            OutputNoteWitness { recipient_pk: alice.view.spend_pk, amount: 0, blind: zero_digest_at(0) },
        ],
        pub_out: 1_000_000_000,
        fee: 0,
        ctx_hash: ctx_exit_sol,
    };
    let proof_seed = sha256_slices(&[b"audren/pq/vector/sw_seed"]);
    let (sw_proof, sw_pi) = prove_joinsplit(2, &w_js, cm_root, proof_seed).unwrap();
    let sw_pub = sw_pi.to_bytes();
    verify_joinsplit(2, &sw_proof, &sw_pub).unwrap();

    // 8. PDAs
    let (p_pool, b_pool) = pool_pda(&program_id);
    let (p_va, b_va) = vault_auth_pda(&program_id);
    let (p_sink, b_sink) = sol_sink_pda(&program_id);
    let (p_esc7, b_esc7) = escrow_pda(&program_id, 7);
    let (p_lp0, b_lp0) = ledger_page_pda(&program_id, 0);
    let (p_kp0, b_kp0) = kem_page_pda(&program_id, 0);
    let (p_grd, b_grd) = vault_guard_pda(&program_id, &wsol_mint);
    let (p_kreg, b_kreg) = kem_key_registry_pda(&program_id, &bob.view.xwing_pk);
    let (p_tk, b_tk) = ticket_pda(&program_id, &src_ata, 9);
    let (p_unw, b_unw) = unwrap_pda(&program_id, &nf0_b);

    json!({
        "schema": "audren-test-vectors/v1",
        "protocol_version": PROTOCOL_VERSION,
        "tree_depth": TREE_DEPTH,
        "imt_depth": IMT_DEPTH,
        "program_id": program_id.to_string(),
        "wsol_mint": wsol_mint.to_string(),
        "wsol_asset_id_hex": hex_enc(&digest_to_bytes(&wsol_asset)),
        "wallets": {
            "alice": {
                "master_seed_hex": hex_enc(&alice_seed),
                "spend_sk_hex": hex_enc(&digest_to_bytes(&alice.spend_sk)),
                "spend_pk_hex": hex_enc(&digest_to_bytes(&alice.view.spend_pk)),
                "nk_hex": hex_enc(&digest_to_bytes(&alice.view.nk)),
                "self_ss_hex": hex_enc(&alice.view.self_ss),
                "xwing_seed_hex": hex_enc(&alice.view.xwing_seed),
                "xwing_pk_hex": hex_enc(&alice.view.xwing_pk),
                "kem_id_hex": hex_enc(&alice_kem_id),
                "compact_address": alice.view.compact_address(),
                "full_address": alice.view.full_address()
            },
            "bob": {
                "master_seed_hex": hex_enc(&bob_seed),
                "spend_sk_hex": hex_enc(&digest_to_bytes(&bob.spend_sk)),
                "spend_pk_hex": hex_enc(&digest_to_bytes(&bob.view.spend_pk)),
                "nk_hex": hex_enc(&digest_to_bytes(&bob.view.nk)),
                "self_ss_hex": hex_enc(&bob.view.self_ss),
                "xwing_seed_hex": hex_enc(&bob.view.xwing_seed),
                "xwing_pk_hex": hex_enc(&bob.view.xwing_pk),
                "kem_id_hex": hex_enc(&bob_kem_id),
                "compact_address": compact_addr,
                "full_address": full_addr
            }
        },
        "poseidon2_kb": {
            "input_a_hex": hex_enc(&p2_a),
            "input_b_hex": hex_enc(&p2_b),
            "sponge1_dom_pk_hex": hex_enc(&p2_s1),
            "sponge2_dom_stealth_hex": hex_enc(&p2_s2),
            "merkle_compress_hex": hex_enc(&p2_mc),
            "zero_level_0_hex": hex_enc(&zero_l0),
            "zero_level_31_hex": hex_enc(&zero_l31)
        },
        "xwing": {
            "eseed_hex": hex_enc(&xwing_eseed),
            "ciphertext_hex": hex_enc(&xwing_ct),
            "shared_secret_hex": hex_enc(&xwing_ss),
            "channel_ss_hex": hex_enc(&channel_ss)
        },
        "memos": {
            "deposit": {
                "dep_nonce_hex": hex_enc(&dep_nonce),
                "amount": dep_amount,
                "stealth_hex": hex_enc(&digest_to_bytes(&dep_st)),
                "eph_hex": hex_enc(&digest_to_bytes(&dep_dec.eph)),
                "blind4_hex": hex_enc(&blind4_bytes(&dep_bl4)),
                "memo21_hex": hex_enc(&dep_memo21),
                "commitment_hex": hex_enc(&dep_cm_b),
                "nullifier_leaf0_hex": hex_enc(&nf0_b)
            },
            "transact": {
                "slot": 1,
                "amount": tx_amount,
                "stealth_hex": hex_enc(&digest_to_bytes(&tx_enc.stealth)),
                "raw_blind_hex": hex_enc(&digest_to_bytes(&tx_enc.raw_blind)),
                "eff_blind4_hex": hex_enc(&blind4_bytes(&tx_enc.eff_blind4)),
                "memo13_hex": hex_enc(&tx_enc.memo),
                "dyn_mask": tx_enc.dyn_mask,
                "commitment_hex": hex_enc(&tx_cm_b),
                "ctx_tx_hex": hex_enc(&ctx_tx),
                "ctx_exit_sol_hex": hex_enc(&ctx_exit_sol)
            }
        },
        "bearer_link": {
            "encoded": bearer_str,
            "bearer_seed_hex": hex_enc(&bearer_seed),
            "asset_hint_hex": hex_enc(&bearer_hint)
        },
        "spending_card_lms_h10": {
            "card_nonce": 0,
            "lms_root_hex": hex_enc(&card_kp.root()),
            "lms_i_hex": hex_enc(&card_kp.lms_i),
            "rec_close_hex": hex_enc(&rec_close),
            "rec_sweep_hex": hex_enc(&rec_sweep),
            "rec_hash_hex": hex_enc(&rec_hash),
            "card_pda": card_addr.to_string(),
            "card_bump": card_bump,
            "src_ata": src_ata.to_string(),
            "dst_ata": dst_ata.to_string(),
            "q": 0,
            "pay_amount": pay_amount,
            "nonce_c_hex": hex_enc(&lms_nonce_c),
            "sig_sha256_hex": hex_enc(&sha256_slices(&[&lms_sig])),
            "sig_len": lms_sig.len()
        },
        "trees": {
            "imt_empty_root_hex": hex_enc(&imt_empty_root),
            "imt_nf1_hex": hex_enc(&nf_vec_1),
            "imt_after_2_root_hex": hex_enc(&imt_after_2_root),
            "cm_root_after_dep_hex": hex_enc(&digest_to_bytes(&cm_root))
        },
        "smallwood_gkr": {
            "mode": 2,
            "proof_seed_hex": hex_enc(&proof_seed),
            "pub_inputs_hex": hex_enc(&sw_pub),
            "proof_len": sw_proof.len(),
            "proof_sha256_hex": hex_enc(&sha256_slices(&[&sw_proof]))
        },
        "pdas": {
            "pool": { "address": p_pool.to_string(), "bump": b_pool },
            "vault_auth": { "address": p_va.to_string(), "bump": b_va },
            "sol_sink": { "address": p_sink.to_string(), "bump": b_sink },
            "escrow_7": { "address": p_esc7.to_string(), "bump": b_esc7 },
            "ledger_page_0": { "address": p_lp0.to_string(), "bump": b_lp0 },
            "kem_page_0": { "address": p_kp0.to_string(), "bump": b_kp0 },
            "vault_guard_wsol": { "address": p_grd.to_string(), "bump": b_grd },
            "kem_key_registry_bob": { "address": p_kreg.to_string(), "bump": b_kreg },
            "ticket_9": { "address": p_tk.to_string(), "bump": b_tk },
            "unwrap_nf0": { "address": p_unw.to_string(), "bump": b_unw }
        }
    })
}

#[test]
fn conformance_vectors_match_canonical_spec() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().to_path_buf();
    let vec_path = root.join("spec/test-vectors.json");
    let generated = build_canonical_vectors();

    if std::env::var("AUDREN_GENERATE_VECTORS").as_deref() == Ok("1") {
        std::fs::create_dir_all(vec_path.parent().unwrap()).unwrap();
        let pretty = serde_json::to_string_pretty(&generated).unwrap() + "\n";
        std::fs::write(&vec_path, pretty).unwrap();
    }

    let raw = std::fs::read_to_string(&vec_path).expect("spec/test-vectors.json must exist");
    let disk: Value = serde_json::from_str(&raw).expect("valid JSON");
    assert_eq!(disk, generated, "spec/test-vectors.json drifted from canonical Rust implementation!");

    // Extra decode checks against disk values
    let (dec_pk, dec_kid) = decode_compact_address(disk["wallets"]["bob"]["compact_address"].as_str().unwrap()).unwrap();
    assert_eq!(hex_enc(&dec_pk), disk["wallets"]["bob"]["spend_pk_hex"].as_str().unwrap());
    assert_eq!(hex_enc(&dec_kid), disk["wallets"]["bob"]["kem_id_hex"].as_str().unwrap());

    let (f_pk, f_xpk) = decode_full_address(disk["wallets"]["bob"]["full_address"].as_str().unwrap()).unwrap();
    assert_eq!(hex_enc(&f_pk), disk["wallets"]["bob"]["spend_pk_hex"].as_str().unwrap());
    assert_eq!(hex_enc(&f_xpk), disk["wallets"]["bob"]["xwing_pk_hex"].as_str().unwrap());

    let cm_b: [u8; 32] = hex_dec(disk["memos"]["deposit"]["commitment_hex"].as_str().unwrap()).try_into().unwrap();
    let _ = digest_from_bytes(&cm_b).unwrap();
}
