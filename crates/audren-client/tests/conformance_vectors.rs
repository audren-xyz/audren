//! The values that every implementation of protocol version 2 must reproduce (`spec/test-vectors.json`, schema
//! `audren-test-vectors/v2`): Rust, UniFFI, Swift, Kotlin and TypeScript read the same file.
//!
//! `AUDREN_GENERATE_VECTORS=1 cargo +1.97.1 test -p audren-client --release --test conformance_vectors` writes the file. Without
//! the variable the test compares it with what this code computes.

use std::path::PathBuf;

use audren_client::directory::{directory_text, key_id, verify_directory_signature};
use audren_client::disclosure::{
    compute_permission_challenge, PaymentReceipt, PermissionSnapshot, ProofPermissionGrant, ProofPermissionRequest, SnapshotKind,
};
use audren_client::ix::{
    compute_spend_ctx, encode_defi_rec_bundle, hash_defi_rec_bundle, ix_fold_nullifiers, ix_register_stealth_dir,
};
use audren_client::pda;
use audren_client::trees::{compute_forest_snapshot_hash, imt_snapshot_for, ImtShardSnapshot, ParsedImtShard};
use audren_client::{derive_first_contact_coins, AudrenWallet, CardSwap, CardTap, CardTerms, KeyScope};
use audren_core::{
    imt_shard_of, ASSET_SPL_TOKEN, CARD_MAX_TAPS, CLUSTER_ID_DEVNET, CLUSTER_ID_MAINNET, DEFAULT_PROGRAM_ID, EPOCH_CAPACITY,
    IMT_DEPTH, IMT_RING, IMT_SHARDS, IMT_SHARD_SIZE, INV_REF_LEN, MERKLE_DEPTH_4ARY, PROTOCOL_VERSION, SPEND_FLAG_HAS_CHG,
    SUITE_1IN_UNION, WSOL_MINT,
};
use audren_prover::{
    address::{decode_bearer_link, decode_compact_address, decode_full_address, decode_fvk, decode_ivk},
    derive_asset_id, derive_key_id, digest_from_seed, digest_to_bytes, hash_merkle_4ary, hash_note_u64, hash_nullifier, hash_pk, native_sol_asset_id,
    prove_audren_proof, receive_stealth_xwing_identity, send_stealth_xwing_deterministic, sha256_slices, verify_audren_proof,
    verify_card_reclaim_sig, verify_card_sig, verify_card_swap_sig, verify_fvk, AssetRef, AudrenPublicInputs, AudrenSpendWitness,
    AudrenVerifyScratch, HostSha256, ImtClient, ImtShardClient, ImtShardMut, Kb, PqSpendingCard, RedundantForestClient,
    CH_DIR_INIT_TO_RESP,
};
use serde_json::{json, Value};
use solana_address::Address;
use solana_keypair::{Keypair, Signer};

fn hex_enc(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        use std::fmt::Write;
        let _ = write!(&mut s, "{x:02x}");
    }
    s
}

fn asset_hex(a: [Kb; 2]) -> String {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&a[0].0.to_le_bytes());
    out[4..8].copy_from_slice(&a[1].0.to_le_bytes());
    hex_enc(&out)
}

fn sha_hex(b: &[u8]) -> String {
    hex_enc(&sha256_slices(&[b]))
}

fn save_nothing(_: u16) -> Result<(), ()> {
    Ok(())
}

fn build_canonical_vectors() -> Value {
    let pid = Address::new_from_array(DEFAULT_PROGRAM_ID);
    let wsol_mint = Address::new_from_array(WSOL_MINT);
    let sol_asset = native_sol_asset_id();
    let wsol = AssetRef::new(WSOL_MINT, 9);
    let wsol_asset = wsol.id();

    // 1. Deterministic Wallets (Alice & Bob)
    let alice_seed = sha256_slices(&[b"audren/pq/vector/alice"]);
    let bob_seed = sha256_slices(&[b"audren/pq/vector/bob"]);
    let alice = AudrenWallet::from_seed(alice_seed);
    let bob = AudrenWallet::from_seed(bob_seed);
    let alice_pub = alice.public_address();
    let bob_pub = bob.public_address();
    let bob_dir_owner = Address::new_from_array([0x42u8; 32]);

    // 2. KoalaBear Poseidon2-t32 Golden Primitives (with two-round SHA-256 tweaks + split nk)
    let p2_pk = hash_pk(&alice.spend_sk(), &alice.nk());
    assert_eq!(p2_pk, alice.owner_pk());
    let rho0 = digest_from_seed(HostSha256, b"vec-rho|", b"0");
    let amount0 = 1_500_000_000u64;
    let cm0 = hash_note_u64(&alice.owner_pk(), &rho0, amount0, wsol_asset);
    let nf0 = hash_nullifier(&alice.nk(), &rho0, 0);
    let nf0_b = digest_to_bytes(&nf0);
    let m4 = hash_merkle_4ary(0, &cm0, &alice.owner_pk(), &bob.owner_pk(), &rho0);

    // 3. Hybrid X-Wing (`1,166 B` mail) + `55 B` Contact Channel (both with an encrypted 11-byte `inv_ref`)
    let inv_ref_xw: [u8; INV_REF_LEN] = *b"INV-2026-01";
    let inv_ref_ch: [u8; INV_REF_LEN] = *b"INV-2026-02";
    let inv_ref_sb: [u8; INV_REF_LEN] = *b"SELF-REF-01";
    let xwing_coins: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(11));
    let (xw_rho, xw_cm, xw_mail, mut ch_a2b) = send_stealth_xwing_deterministic(
        &bob_pub.owner_pk,
        &bob_pub.xwing_pk,
        750_000_000,
        wsol_asset,
        inv_ref_xw,
        xwing_coins,
    )
    .unwrap();
    let (dec_xw, bob_ch) = receive_stealth_xwing_identity(bob.identity(), &xw_mail, Some(&xw_cm)).unwrap();
    assert_eq!(dec_xw.amount, 750_000_000);
    assert_eq!(dec_xw.rho, xw_rho);
    assert_eq!(dec_xw.inv_ref, inv_ref_xw);

    // Rotate 2× -> rot_epoch = 2, seal 55 B ContactChannel payment, recover on Bob via `open_payment_any_epoch`
    ch_a2b.rotate();
    ch_a2b.rotate();
    let ch_nonce = [0x21u8; 12];
    let (ch_rho, ch_cm, ch_vt, ch_memo) =
        ch_a2b.seal_payment_deterministic(CH_DIR_INIT_TO_RESP, ch_nonce, 250_000_000, wsol_asset, inv_ref_ch).unwrap();
    let (found_ep, dec_ch) = bob_ch.open_payment_any_epoch(CH_DIR_INIT_TO_RESP, &ch_vt, &ch_memo, 8, Some(&ch_cm)).unwrap();
    assert_eq!(found_ep, 2);
    assert_eq!(dec_ch.rho, ch_rho);
    assert_eq!(dec_ch.inv_ref, inv_ref_ch);

    // 4. `55 B` SelfBackup + `146 B` Ephemeral DeFi Bundle
    let sb_nonce = [0x33u8; 12];
    let (sb_rho, sb_cm, sb_vt, sb_memo) = alice.seal_self_backup_with_ref(amount0, wsol_asset, inv_ref_sb, sb_nonce).unwrap();
    let dec_sb = alice.identity().fvk.open_self_backup(&sb_vt, &sb_memo, Some(&sb_cm)).unwrap();
    assert_eq!(dec_sb.rho, sb_rho);
    assert_eq!(dec_sb.amount, amount0);
    assert_eq!(dec_sb.inv_ref, inv_ref_sb);

    let defi_nonce = [0x44u8; 12];
    let defi_b = alice.derive_defi_ephemeral(defi_nonce).unwrap();
    let defi_rec = encode_defi_rec_bundle(&defi_b);
    let defi_rec_h = hash_defi_rec_bundle(&defi_rec);

    // 5. Addresses, viewing keys and a claim link
    let compact_addr = bob.compact_address(bob_dir_owner.as_array());
    let full_addr = bob.full_address();
    let alice_fvk = alice.fvk_bech32().unwrap();
    let (fvk_bytes, fvk_proof) = decode_fvk(&alice_fvk).unwrap();
    assert_eq!(fvk_bytes, *alice.identity().fvk.to_bytes());
    verify_fvk(&fvk_bytes, &fvk_proof).unwrap();
    assert_eq!(decode_ivk(&alice.ivk_bech32()).unwrap(), *alice.identity().fvk.ivk.to_bytes());
    assert_eq!(decode_compact_address(&compact_addr).unwrap(), (key_id(&bob_pub), *bob_dir_owner.as_array()));
    assert_eq!(decode_full_address(&full_addr).unwrap(), (digest_to_bytes(&bob.owner_pk()), bob_pub.xwing_pk));
    let bearer_seed = sha256_slices(&[b"audren/pq/vector/bearer_seed"]);
    let (bearer_link, bearer_pk, bearer_rho) = AudrenWallet::create_bearer_link(bearer_seed, &wsol);
    let (dec_bseed, dec_bhint) = decode_bearer_link(&bearer_link).unwrap();
    assert_eq!(dec_bseed, bearer_seed);

    // 6. A Spending Card and its three kinds of signature
    let reclaim_dest = Address::new_from_array([0x55u8; 32]);
    let merchant_ata = Address::new_from_array([0x66u8; 32]);
    let router_prog = Address::new_from_array([0x77u8; 32]);
    let card_terms = CardTerms {
        program_id: &DEFAULT_PROGRAM_ID, cluster_id: &CLUSTER_ID_MAINNET, asset_kind: ASSET_SPL_TOKEN, mint: &WSOL_MINT,
        reclaim_dest: reclaim_dest.as_array(), inactivity_slots: 200,
    };
    const CARD_NUMBER: u64 = 0;
    let card = alice.spending_card(CARD_NUMBER, &card_terms, 0).unwrap();
    let signer_at = |next_tap| PqSpendingCard::new(HostSha256, &alice_seed, CARD_NUMBER, &card_terms, next_tap);
    let mut signer = signer_at(0);
    let (card_addr, card_bump) = card.public().pda();
    let (card_ata_addr, card_ata_bump) = pda::card_ata_pda(&pid, &card_addr);
    let pay_pf = sign_and_verify_tap(&mut signer, &CardTap {
        leaf_idx: 0, expiry_slot: 10_000, recipient: merchant_ata.as_array(), relayer: &[0; 32], amount: 5_000_000, fee: 0, flags: 0,
    });
    let (r_ix_h, r_acc_h) = (sha256_slices(&[b"vec-router-ix"]), sha256_slices(&[b"vec-router-accs"]));
    let swap_pf = sign_and_verify_swap(&mut signer, &CardSwap {
        leaf_idx: 1, expiry_slot: 10_000, dst_ata: merchant_ata.as_array(), router_prog: router_prog.as_array(), bound_payer: &[0; 32],
        max_in: 10_000_000, min_out: 9_500_000, flags: 0, router_ix_hash: &r_ix_h, router_accs_hash: &r_acc_h,
    });
    let reclaim_sig = card.sign_reclaim();
    verify_card_reclaim_sig(HostSha256, card.card_id(), card.config_hash(), card.recovery_root(), reclaim_dest.as_array(), &reclaim_sig).unwrap();

    // 6b. The randomness of Card signatures is the first 16 bytes of the proof. Every field has its own byte pattern, `leaf_idx`
    //     is not byte-symmetric and every 64-bit value exceeds 2^32, so a wrong field order or endianness changes the result.
    //     The program takes neither of these `flags`, and no SDK signs them for a wallet: here they are only bytes to hash.
    let seq32 = |start: u8| -> [u8; 32] { core::array::from_fn(|i| start + i as u8) };
    let card_seed = sha256_slices(&[b"AUDR-CARD-SEED|", &alice_seed, &CARD_NUMBER.to_le_bytes()]);
    let mut late_card = signer_at(513);
    let (r16_recipient, r16_relayer) = (seq32(0x10), seq32(0x40));
    let r16_tap = CardTap {
        leaf_idx: 513, expiry_slot: 0x0102_0304_0506_0708, recipient: &r16_recipient, relayer: &r16_relayer,
        amount: 0x1122_3344_5566_7788, fee: 0x0000_0001_0000_0002, flags: 5,
    };
    let tap_rand16 = sign_and_verify_tap(&mut late_card, &r16_tap)[..16].to_vec();
    let [r16_dst, r16_router, r16_payer, r16_ix, r16_accs] = [0x60, 0x80, 0xA0, 0xC0, 0xE0].map(seq32);
    let r16_swap = CardSwap {
        leaf_idx: 770, expiry_slot: 0x0807_0605_0403_0201, dst_ata: &r16_dst, router_prog: &r16_router, bound_payer: &r16_payer,
        max_in: 0xCAFE_BABE_DEAD_BEEF, min_out: 0x0000_00FF_0000_0001, flags: 9, router_ix_hash: &r16_ix, router_accs_hash: &r16_accs,
    };
    let swap_rand16 = sign_and_verify_swap(&mut late_card, &r16_swap)[..16].to_vec();
    let b58 = |k: &[u8; 32]| Address::new_from_array(*k).to_string();

    // 7. The note forest, a nullifier shard, a spend proof and a permission challenge
    let mut forest = RedundantForestClient::new();
    let gp0 = forest.append(sb_cm);
    forest.append(xw_cm);
    forest.append(ch_cm);
    forest.append(cm0);
    forest.append(m4); // the fifth leaf merges the first four
    let f_roots = forest.forest_roots();
    let f_bp = forest.forest_base_pos();
    let f_hash = compute_forest_snapshot_hash(&f_roots, &f_bp);

    let mut imt = ImtClient::new();
    let s1 = imt_shard_of(&nf0_b);
    let wit_nf0 = imt.build_witness(&nf0_b).unwrap();
    imt.claim(HostSha256, &nf0_b).unwrap();
    let imt_shard_root_after_nf0 = imt.shard_of(&nf0_b).root();

    let (chg_rho, chg_cm, _, _) = alice.seal_self_backup(500_000_000, wsol_asset, [0x77; 12]).unwrap();
    let ctx_spend = compute_spend_ctx(
        &pid, 0, SUITE_1IN_UNION, SPEND_FLAG_HAS_CHG, 5, 1_000_000_000, 0,
        Some(&merchant_ata), None, Some(&pda::asset_vault_pda(&pid, 0, wsol_asset).0),
        None, None, None, None, None,
    ).unwrap();
    let in_w = forest.witness_for(alice.spend_sk(), alice.nk(), sb_rho, amount0, wsol_asset, gp0);
    let (sw_pf, sw_pub) = prove_audren_proof(
        HostSha256,
        &AudrenSpendWitness {
            suite_id: SUITE_1IN_UNION,
            domain_ctx: ctx_spend.to_vec(),
            forest_roots: f_roots,
            forest_base_pos: f_bp,
            in1: in_w,
            in2: None,
            chg_owner_pk: alice.owner_pk(),
            chg_rho,
            chg_amount: 500_000_000,
            has_chg: true,
            bob_owner_pk: [Kb::ZERO; 8],
            bob_rho: [Kb::ZERO; 8],
            bob_amount: 0,
            has_bob: false,
            pub_total: 1_000_000_000,
            pub_asset: wsol_asset,
            rng_seed: sha256_slices(&[b"audren/pq/vector/sw_seed"]),
            target_auth_cap: None,
        },
    )
    .unwrap();
    let mut sc = Box::new(AudrenVerifyScratch::zeroed());
    verify_audren_proof(
        HostSha256,
        &AudrenPublicInputs {
            suite_id: SUITE_1IN_UNION,
            domain_ctx: &ctx_spend,
            forest_roots: &f_roots,
            forest_base_pos: &f_bp,
            nf1: sw_pub.nf1,
            nf2: [Kb::ZERO; 8],
            cm_chg: chg_cm,
            has_chg: true,
            cm_bob: audren_prover::ZERO_NOTE_DIGEST,
            has_bob: false,
            pub_total: 1_000_000_000,
            pub_asset: wsol_asset,
        },
        &sw_pf,
        &mut sc,
    )
    .unwrap();

    // Mode 3 Permission Challenge golden vector
    let perm_snap = PermissionSnapshot {
        slot: 100,
        epoch: 0,
        forest_seq: 5,
        forest_hash: f_hash,
        imt_shards: imt_snapshot_for(&imt, &[nf0_b]),
    };
    let perm_grant = ProofPermissionGrant {
        grant_id: [0xaa; 32],
        cluster: "mainnet-beta".into(),
        program_id: DEFAULT_PROGRAM_ID,
        pool_pda: *pda::masp_pool_pda(&pid, 0).0.as_array(),
        epoch: 0,
        recipient: "goldman.example".into(),
        purpose: "Trading eligibility".into(),
        asset: wsol,
        min_amount: 10_000_000_000,
        valid_from_sec: 1_765_800_000,
        valid_until_sec: Some(1_765_800_000 + 30 * 86_400),
        cadence_sec: 86_400,
        max_uses: Some(30),
        proof_ttl_sec: 300,
        snapshot_kind: SnapshotKind::Live,
        historical_snapshot: None,
        single_use: true,
        revoked_at_sec: None,
    };
    let perm_req = ProofPermissionRequest {
        grant_id: [0xaa; 32],
        request_nonce: [0xbb; 32],
        period_index: 0,
        issued_at_sec: 1_765_800_000,
        not_before_sec: 1_765_800_000,
        expires_at_sec: 1_765_800_300,
        snapshot: perm_snap.clone(),
    };
    let perm_ch = compute_permission_challenge(&perm_grant, &perm_req);

    // 8. Account addresses
    let (p_cfg, b_cfg) = pda::pool_config_pda(&pid, 0);
    let (p_pool, b_pool) = pda::masp_pool_pda(&pid, 0);
    let (p_hist, b_hist) = pda::root_hist_pda(&pid, 0);
    let (p_ckpt, b_ckpt) = pda::checkpoint_ring_pda(&pid, 0);
    let (p_imt, b_imt) = pda::imt_shard_pda(&pid, 0, s1);
    let (p_vlt, b_vlt) = pda::asset_vault_pda(&pid, 0, wsol_asset);
    let (p_va, b_va) = pda::vault_auth_pda(&pid, 0, wsol_asset);
    let (p_vata, b_vata) = pda::vault_ata_pda(&pid, 0, wsol_asset);
    let (p_lp, b_lp) = pda::leaf_page_pda(&pid, 0, 0);
    let (p_nfp, b_nfp) = pda::nf_page_pda(&pid, 0, 0);
    let (p_mp, b_mp) = pda::memo_page_pda(&pid, 0, 0);
    let (p_cp, b_cp) = pda::ct_page_pda(&pid, 0, 0);
    let (p_sdir, b_sdir) = pda::stealth_dir_pda(&pid, &bob_dir_owner);
    let (p_pbuf, b_pbuf) = pda::proof_buf_pda(&pid, &bob_dir_owner, 42);
    let (p_pstate, b_pstate) = pda::proof_state_pda(&pid, &bob_dir_owner, 42);
    let (p_esca, b_esca) = pda::escrow_auth_pda(&pid, 0, &nf0_b, &defi_b.escrow_salt);
    let (p_dtkt, b_dtkt) = pda::defi_ticket_pda(&pid, 0, &nf0_b);

    json!({
        "schema": "audren-test-vectors/v2",
        "protocol_version": PROTOCOL_VERSION,
        "merkle_depth_4ary": MERKLE_DEPTH_4ARY,
        "epoch_capacity": EPOCH_CAPACITY,
        "imt_depth": IMT_DEPTH,
        "imt_shards": IMT_SHARDS,
        "imt_ring": IMT_RING,
        "card_max_taps": CARD_MAX_TAPS,
        "program_id": pid.to_string(),
        "assets": {
            "native_sol_asset_id_hex": asset_hex(sol_asset),
            "wsol_mint": wsol_mint.to_string(),
            "wsol_asset_id_hex": asset_hex(wsol_asset)
        },
        "wallets": {
            "alice": {
                "master_seed_hex": hex_enc(&alice_seed),
                "spend_sk_hex": hex_enc(&digest_to_bytes(&alice.spend_sk())),
                "nk_hex": hex_enc(&digest_to_bytes(&alice.nk())),
                "owner_pk_hex": hex_enc(&digest_to_bytes(&alice.owner_pk())),
                "self_backup_key_hex": hex_enc(alice.identity().fvk.self_backup_key()),
                "xwing_pk_hex": hex_enc(&alice_pub.xwing_pk),
                "key_id_hex": hex_enc(&key_id(&alice_pub)),
                "full_address": alice.full_address(),
                "fvk_bech32": alice_fvk,
                "ivk_bech32": alice.ivk_bech32()
            },
            "bob": {
                "master_seed_hex": hex_enc(&bob_seed),
                "spend_sk_hex": hex_enc(&digest_to_bytes(&bob.spend_sk())),
                "nk_hex": hex_enc(&digest_to_bytes(&bob.nk())),
                "owner_pk_hex": hex_enc(&digest_to_bytes(&bob.owner_pk())),
                "self_backup_key_hex": hex_enc(bob.identity().fvk.self_backup_key()),
                "xwing_pk_hex": hex_enc(&bob_pub.xwing_pk),
                "key_id_hex": hex_enc(&key_id(&bob_pub)),
                "dir_owner": bob_dir_owner.to_string(),
                "compact_address": compact_addr,
                "full_address": full_addr,
                "ivk_bech32": bob.ivk_bech32()
            }
        },
        "poseidon2_kb": {
            "rho0_hex": hex_enc(&digest_to_bytes(&rho0)),
            "amount0": amount0,
            "cm0_hex": hex_enc(&digest_to_bytes(&cm0)),
            "nf0_pos0_hex": hex_enc(&nf0_b),
            "merkle_4ary_l0_hex": hex_enc(&digest_to_bytes(&m4))
        },
        "xwing_and_channels": {
            "coins_hex": hex_enc(&xwing_coins),
            "amount": 750_000_000u64,
            "inv_ref_hex": hex_enc(&inv_ref_xw),
            "rho_hex": hex_enc(&digest_to_bytes(&xw_rho)),
            "cm_hex": hex_enc(&digest_to_bytes(&xw_cm)),
            "mail_1166_hex": hex_enc(&xw_mail),
            "channel_rot2_nonce_hex": hex_enc(&ch_nonce),
            "channel_rot2_amount": 250_000_000u64,
            "channel_rot2_inv_ref_hex": hex_enc(&inv_ref_ch),
            "channel_rot2_rho_hex": hex_enc(&digest_to_bytes(&ch_rho)),
            "channel_rot2_cm_hex": hex_enc(&digest_to_bytes(&ch_cm)),
            "channel_rot2_vt_hex": hex_enc(&ch_vt),
            "channel_rot2_memo55_hex": hex_enc(&ch_memo)
        },
        "self_backup_and_defi": {
            "sb_nonce_hex": hex_enc(&sb_nonce),
            "sb_inv_ref_hex": hex_enc(&inv_ref_sb),
            "sb_rho_hex": hex_enc(&digest_to_bytes(&sb_rho)),
            "sb_cm_hex": hex_enc(&digest_to_bytes(&sb_cm)),
            "sb_vt_hex": hex_enc(&sb_vt),
            "sb_memo55_hex": hex_enc(&sb_memo),
            "defi_nonce_hex": hex_enc(&defi_nonce),
            "defi_rec_146_hex": hex_enc(&defi_rec),
            "defi_rec_hash_hex": hex_enc(&defi_rec_h),
            "escrow_salt_hex": hex_enc(&defi_b.escrow_salt),
            "cancel_key_hex": hex_enc(&*defi_b.cancel_key),
            "cancel_hash_hex": hex_enc(&defi_b.cancel_hash())
        },
        "bearer": {
            "seed_hex": hex_enc(&bearer_seed),
            "hint_hex": hex_enc(&dec_bhint),
            "link": bearer_link,
            "owner_pk_hex": hex_enc(&digest_to_bytes(&bearer_pk)),
            "rho_hex": hex_enc(&digest_to_bytes(&bearer_rho))
        },
        "card_signing_rand16": {
            "tap": {
                "card_seed_hex": hex_enc(&card_seed),
                "card_id_hex": hex_enc(card.card_id()),
                "config_hash_hex": hex_enc(card.config_hash()),
                "leaf_idx": r16_tap.leaf_idx.to_string(),
                "expiry_slot": r16_tap.expiry_slot.to_string(),
                "recipient_hex": hex_enc(r16_tap.recipient),
                "recipient": b58(r16_tap.recipient),
                "relayer_hex": hex_enc(r16_tap.relayer),
                "relayer": b58(r16_tap.relayer),
                "amount": r16_tap.amount.to_string(),
                "fee": r16_tap.fee.to_string(),
                "flags": r16_tap.flags.to_string(),
                "rand16_hex": hex_enc(&tap_rand16)
            },
            "swap": {
                "card_seed_hex": hex_enc(&card_seed),
                "card_id_hex": hex_enc(card.card_id()),
                "config_hash_hex": hex_enc(card.config_hash()),
                "leaf_idx": r16_swap.leaf_idx.to_string(),
                "expiry_slot": r16_swap.expiry_slot.to_string(),
                "dst_ata_hex": hex_enc(r16_swap.dst_ata),
                "dst_ata": b58(r16_swap.dst_ata),
                "router_prog_hex": hex_enc(r16_swap.router_prog),
                "router_prog": b58(r16_swap.router_prog),
                "bound_payer_hex": hex_enc(r16_swap.bound_payer),
                "bound_payer": b58(r16_swap.bound_payer),
                "max_in": r16_swap.max_in.to_string(),
                "min_out": r16_swap.min_out.to_string(),
                "flags": r16_swap.flags.to_string(),
                "router_ix_hash_hex": hex_enc(r16_swap.router_ix_hash),
                "router_accs_hash_hex": hex_enc(r16_swap.router_accs_hash),
                "rand16_hex": hex_enc(&swap_rand16)
            }
        },
        "spending_card": {
            "card_number": CARD_NUMBER,
            "cluster": "mainnet-beta",
            "asset_kind": ASSET_SPL_TOKEN,
            "inactivity_slots": 200u64,
            "reclaim_dest": reclaim_dest.to_string(),
            "merchant_ata": merchant_ata.to_string(),
            "router_prog": router_prog.to_string(),
            "card_id_hex": hex_enc(card.card_id()),
            "wots_root_hex": hex_enc(card.wots_root()),
            "recovery_root_hex": hex_enc(card.recovery_root()),
            "hint_hex": hex_enc(card.hint()),
            "config_hash_hex": hex_enc(card.config_hash()),
            "card_pda": card_addr.to_string(),
            "card_bump": card_bump,
            "card_ata": card_ata_addr.to_string(),
            "card_ata_bump": card_ata_bump,
            "pay_tap0_proof_896_hex": hex_enc(&pay_pf),
            "swap_tap1_proof_896_hex": hex_enc(&swap_pf),
            "reclaim_sig_576_hex": hex_enc(&reclaim_sig)
        },
        "forest_imt_and_proof": {
            "forest_snapshot_hash_hex": hex_enc(&f_hash),
            "imt_shard": s1,
            "imt_wit_nf0_hex": hex_enc(&wit_nf0),
            "imt_shard_root_after_nf0_hex": hex_enc(&imt_shard_root_after_nf0),
            "spend_ctx_hex": hex_enc(&ctx_spend),
            "sw_union_proof_len": sw_pf.len(),
            "sw_union_proof_sha256_hex": hex_enc(&sha256_slices(&[&sw_pf])),
            "sw_union_nf1_hex": hex_enc(&digest_to_bytes(&sw_pub.nf1)),
            "sw_union_cm_chg_hex": hex_enc(&digest_to_bytes(&chg_cm)),
            "permission_challenge_hex": hex_enc(&perm_ch)
        },
        "pdas": {
            "pool_config_0": { "address": p_cfg.to_string(), "bump": b_cfg },
            "masp_pool_0": { "address": p_pool.to_string(), "bump": b_pool },
            "root_hist_0": { "address": p_hist.to_string(), "bump": b_hist },
            "checkpoint_ring_0": { "address": p_ckpt.to_string(), "bump": b_ckpt },
            "imt_shard_0": { "address": p_imt.to_string(), "bump": b_imt, "shard": s1 },
            "asset_vault_wsol": { "address": p_vlt.to_string(), "bump": b_vlt },
            "vault_auth_wsol": { "address": p_va.to_string(), "bump": b_va },
            "vault_ata_wsol": { "address": p_vata.to_string(), "bump": b_vata },
            "leaf_page_0": { "address": p_lp.to_string(), "bump": b_lp },
            "nf_page_0": { "address": p_nfp.to_string(), "bump": b_nfp },
            "memo_page_0": { "address": p_mp.to_string(), "bump": b_mp },
            "ct_page_0": { "address": p_cp.to_string(), "bump": b_cp },
            "stealth_dir_bob": { "address": p_sdir.to_string(), "bump": b_sdir },
            "proof_buf_42": { "address": p_pbuf.to_string(), "bump": b_pbuf },
            "proof_state_42": { "address": p_pstate.to_string(), "bump": b_pstate },
            "escrow_auth_nf0": { "address": p_esca.to_string(), "bump": b_esca },
            "defi_ticket_nf0": { "address": p_dtkt.to_string(), "bump": b_dtkt },
            "card_0": { "address": card_addr.to_string(), "bump": card_bump },
            "card_ata_0": { "address": card_ata_addr.to_string(), "bump": card_ata_bump }
        },
        "cluster_aliases": cluster_aliases(),
        "interop": interop_vectors()
    })
}

/// Keys and addresses are derived from the name of the cluster, so every SDK has to make the same name of what a caller writes.
fn cluster_aliases() -> Value {
    let hash = |id: &[u8; 32]| Address::new_from_array(*id).to_string();
    let (mainnet, devnet) = (hash(&CLUSTER_ID_MAINNET), hash(&CLUSTER_ID_DEVNET));
    let padded = format!(" {mainnet}\n");
    let aliases = [
        ("mainnet-beta", "mainnet-beta"),
        ("mainnet", "mainnet-beta"),
        (" Mainnet-Beta ", "mainnet-beta"),
        ("MAINNET\n", "mainnet-beta"),
        (&mainnet, "mainnet-beta"),
        (&padded, "mainnet-beta"),
        ("devnet", "devnet"),
        ("\tDevnet", "devnet"),
        (&devnet, "devnet"),
        ("localnet", "localnet"),
        ("LocalNet", "localnet"),
        // Every other name keeps its letters: it may be a genesis hash, and in base58 `a` and `A` differ.
        ("localhost", "localhost"),
        (" My-Validator\u{a0}", "My-Validator"),
        ("mainnet beta", "mainnet beta"),
    ];
    let scope = |cluster| KeyScope { program_id: &DEFAULT_PROGRAM_ID, cluster, epoch: 0 };
    let wallet = AudrenWallet::from_seed([1; 32]);
    let recipient = AudrenWallet::from_seed([2; 32]).public_address();
    for (input, canonical) in aliases {
        assert_eq!(pda::canonical_cluster_name(input), canonical, "{input:?}");
        let link = |cluster| wallet.create_sender_bearer_link(&scope(cluster), 0, &AssetRef::NATIVE_SOL).unwrap().0;
        assert_eq!(link(input), link(canonical), "{input:?}");
        let coins = |cluster| *derive_first_contact_coins(&scope(cluster), &[1; 32], &recipient, &[4; INV_REF_LEN]).unwrap();
        assert_eq!(coins(input), coins(canonical), "{input:?}");
    }
    json!(aliases.map(|(input, canonical)| json!({ "input": input, "canonical": canonical })))
}

fn sign_and_verify_tap(card: &mut PqSpendingCard, tap: &CardTap<'_>) -> [u8; 896] {
    let proof = card.sign_tap(HostSha256, tap, save_nothing).unwrap();
    verify_card_sig(HostSha256, card.card_id(), card.config_hash(), card.wots_root(), tap, &proof).unwrap();
    proof
}

fn sign_and_verify_swap(card: &mut PqSpendingCard, swap: &CardSwap<'_>) -> [u8; 896] {
    let proof = card.sign_swap(HostSha256, swap, save_nothing).unwrap();
    verify_card_swap_sig(HostSha256, card.card_id(), card.config_hash(), card.wots_root(), swap, &proof).unwrap();
    proof
}

/// What is new in version 2, for small fixed inputs. `[n; 32]` is 32 bytes of `n`.
fn interop_vectors() -> Value {
    const SEED: [u8; 32] = [1; 32];
    const MINT: [u8; 32] = [1; 32];
    let pid = Address::new_from_array(DEFAULT_PROGRAM_ID);
    let wallet = AudrenWallet::from_seed(SEED);
    let keys = wallet.public_address();
    let owner_pk = digest_to_bytes(&wallet.owner_pk());
    let scope = KeyScope { program_id: &DEFAULT_PROGRAM_ID, cluster: "mainnet-beta", epoch: 0 };

    let asset = |mint: &[u8; 32], decimals: u8, attempt: u8| {
        json!({
            "mint": Address::new_from_array(*mint).to_string(),
            "decimals": decimals,
            "attempt": attempt,
            "asset_id_hex": asset_hex(derive_asset_id(mint, decimals, attempt))
        })
    };

    let solana_wallet = Keypair::new_from_array([3; 32]);
    let owner = solana_wallet.pubkey();
    let text = directory_text(&owner, &pid, &CLUSTER_ID_MAINNET, &key_id(&keys));
    let signature: [u8; 64] = solana_wallet.sign_message(text.as_bytes()).into();
    assert!(verify_directory_signature(&owner, &pid, &CLUSTER_ID_MAINNET, &key_id(&keys), &signature));
    let register = ix_register_stealth_dir(&pid, &CLUSTER_ID_MAINNET, &owner, &keys, &signature).unwrap();

    let recipient = AudrenWallet::from_seed([2; 32]).public_address();
    let salt = [4u8; INV_REF_LEN];
    let coins = derive_first_contact_coins(&scope, &SEED, &recipient, &salt).unwrap();
    let (fc_rho, fc_cm, fc_mail, _) = send_stealth_xwing_deterministic(
        &recipient.owner_pk, &recipient.xwing_pk, 1_000_000, native_sol_asset_id(), [6; INV_REF_LEN], *coins,
    )
    .unwrap();

    let terms = CardTerms {
        program_id: &DEFAULT_PROGRAM_ID, cluster_id: &CLUSTER_ID_DEVNET, asset_kind: ASSET_SPL_TOKEN, mint: &[7; 32],
        reclaim_dest: &[8; 32], inactivity_slots: 432_000,
    };
    let number = 0x0102_0304_0506_0708;
    let card = wallet.spending_card(number, &terms, 0).unwrap();
    let mut signer = PqSpendingCard::new(HostSha256, &SEED, number, &terms, 0);
    let tap = sign_and_verify_tap(&mut signer, &CardTap {
        leaf_idx: 0, expiry_slot: 10_000, recipient: &[9; 32], relayer: &[10; 32], amount: 5_000_000, fee: 5_000, flags: 1,
    });
    let swap = sign_and_verify_swap(&mut signer, &CardSwap {
        leaf_idx: 1, expiry_slot: 10_000, dst_ata: &[11; 32], router_prog: &[12; 32], bound_payer: &[0; 32], max_in: 10_000_000,
        min_out: 9_500_000, flags: 0, router_ix_hash: &[13; 32], router_accs_hash: &[14; 32],
    });

    let defi = wallet.derive_defi_ephemeral([5; 12]).unwrap();
    let nf1 = [9u8; 32];

    let (link, link_seed, _, _) = wallet.create_sender_bearer_link(&scope, 0, &AssetRef::NATIVE_SOL).unwrap();

    let second_attempt = AssetRef { attempt: 1, ..AssetRef::new(MINT, 6) };
    let receipt_rho = digest_from_seed(HostSha256, b"vec-rho|", b"0");
    let receipt = PaymentReceipt::build_with_ref(0, 7, &wallet.owner_pk(), &receipt_rho, 1_500_000_000, second_attempt, *b"INV-2026-01");

    let (shard_vectors, waiting) = shard_vectors();
    let snapshot = PermissionSnapshot {
        slot: 100,
        epoch: 0,
        forest_seq: 5,
        forest_hash: [15; 32],
        imt_shards: vec![
            ImtShardSnapshot { shard_id: 5, next_idx: 3, root: [16; 32], pending: waiting },
            ImtShardSnapshot { shard_id: 9, next_idx: 2, root: [17; 32], pending: vec![] },
        ],
    };
    let from = 1_765_800_000;
    let grant = ProofPermissionGrant {
        grant_id: [0xaa; 32], cluster: "mainnet-beta".into(), program_id: DEFAULT_PROGRAM_ID,
        pool_pda: *pda::masp_pool_pda(&pid, 0).0.as_array(), epoch: 0, recipient: "goldman.example".into(),
        purpose: "Trading eligibility".into(), asset: second_attempt, min_amount: 10_000_000_000,
        valid_from_sec: from, valid_until_sec: Some(from + 30 * 86_400), cadence_sec: 86_400, max_uses: Some(30), proof_ttl_sec: 300,
        snapshot_kind: SnapshotKind::Live, historical_snapshot: None, single_use: true, revoked_at_sec: None,
    };
    let request = ProofPermissionRequest {
        grant_id: [0xaa; 32], request_nonce: [0xbb; 32], period_index: 0, issued_at_sec: from, not_before_sec: from,
        expires_at_sec: from + 300, snapshot: snapshot.clone(),
    };

    let fvk = wallet.fvk_bech32().unwrap();
    let vault_asset = AssetRef::new(MINT, 6).id();
    let address = |(address, _): (Address, u8)| address.to_string();
    json!({
        "about": "fill(n) is 32 bytes of n.",
        "cluster_ids": { "mainnet_hex": hex_enc(&CLUSTER_ID_MAINNET), "devnet_hex": hex_enc(&CLUSTER_ID_DEVNET) },
        "asset_ids": [
            asset(&[0; 32], 9, 0), asset(&WSOL_MINT, 9, 0), asset(&MINT, 6, 0), asset(&MINT, 6, 1), asset(&MINT, 9, 0)
        ],
        "receiving_keys": {
            "wallet_seed": "fill(1)",
            "solana_secret_seed": "fill(3)",
            "solana_owner": owner.to_string(),
            "owner_pk_hex": hex_enc(&owner_pk),
            "xwing_pk_sha256": sha_hex(&keys.xwing_pk),
            "key_id_raw_bytes_01_02_hex": hex_enc(&derive_key_id(&[1; 32], &[2; 1216])),
            "key_id_hex": hex_enc(&key_id(&keys)),
            "directory_text_mainnet": text,
            "directory_signature_hex": hex_enc(&signature),
            "register_instruction_data_sha256": sha_hex(&register.data),
            "aud1": wallet.compact_address(owner.as_array()),
            "audpq1_sha256": sha_hex(wallet.full_address().as_bytes())
        },
        "first_contact": {
            "sender_seed": "fill(1)",
            "recipient_seed": "fill(2)",
            "salt_hex": hex_enc(&salt),
            "cluster": "mainnet-beta",
            "epoch": 0,
            "coins_hex": hex_enc(&*coins),
            "amount": "1000000",
            "asset": "native SOL",
            "inv_ref_hex": hex_enc(&[6; INV_REF_LEN]),
            "rho_hex": hex_enc(&digest_to_bytes(&fc_rho)),
            "cm_hex": hex_enc(&digest_to_bytes(&fc_cm)),
            "mail_sha256": sha_hex(&fc_mail)
        },
        "card": {
            "wallet_seed": "fill(1)",
            "card_number": format!("0x{number:016x}"),
            "cluster": "devnet",
            "asset_kind": ASSET_SPL_TOKEN,
            "mint": "fill(7)",
            "reclaim_dest": "fill(8)",
            "inactivity_slots": 432_000,
            "card_id_hex": hex_enc(card.card_id()),
            "wots_root_hex": hex_enc(card.wots_root()),
            "recovery_root_hex": hex_enc(card.recovery_root()),
            "hint_hex": hex_enc(card.hint()),
            "config_hash_hex": hex_enc(card.config_hash()),
            "address": card.address().to_string(),
            "card_ata": address(pda::card_ata_pda(&pid, &card.address())),
            "tap": {
                "leaf_idx": 0, "recipient": "fill(9)", "relayer": "fill(10)", "amount": 5_000_000, "fee": 5_000, "flags": 1,
                "expiry_slot": 10_000, "rand16_hex": hex_enc(&tap[..16]), "proof_896_sha256": sha_hex(&tap)
            },
            "swap": {
                "leaf_idx": 1, "dst_ata": "fill(11)", "router_prog": "fill(12)", "bound_payer": "fill(0)", "max_in": 10_000_000,
                "min_out": 9_500_000, "flags": 0, "expiry_slot": 10_000, "router_ix_hash": "fill(13)", "router_accs_hash": "fill(14)",
                "rand16_hex": hex_enc(&swap[..16]), "proof_896_sha256": sha_hex(&swap)
            },
            "reclaim_signature_576_sha256": sha_hex(&card.sign_reclaim())
        },
        "private_swap": {
            "wallet_seed": "fill(1)",
            "defi_nonce_hex": hex_enc(&[5; 12]),
            "escrow_salt_hex": hex_enc(&defi.escrow_salt),
            "cancel_key_hex": hex_enc(&*defi.cancel_key),
            "cancel_hash_hex": hex_enc(&defi.cancel_hash()),
            "rec_bundle_sha256": sha_hex(&encode_defi_rec_bundle(&defi)),
            "nf1": "fill(9)",
            "escrow_auth": address(pda::escrow_auth_pda(&pid, 0, &nf1, &defi.escrow_salt)),
            "defi_ticket": address(pda::defi_ticket_pda(&pid, 0, &nf1))
        },
        "claim_link": {
            "wallet_seed": "fill(1)",
            "link_index": 0,
            "cluster": "mainnet-beta",
            "epoch": 0,
            "bearer_seed_hex": hex_enc(&*link_seed),
            "link": link
        },
        "nullifier_shard": shard_vectors,
        "permission": {
            "imt_snapshot": "shards {5, next_idx 3, root fill(16), pending nullifiers 2 and 3 of nullifier_shard} and {9, next_idx 2, root fill(17), none pending}",
            "imt_snapshot_digest_hex": hex_enc(&snapshot.imt_roots_digest()),
            "challenge_input": "grant_id fill(0xaa), cluster mainnet-beta, pool = masp_pool(0), epoch 0, recipient goldman.example, purpose 'Trading eligibility', mint fill(1) with 6 decimals and attempt 1, min_amount 10000000000, valid_from 1765800000, valid_until +30 days, cadence 86400, max_uses 30, proof_ttl 300, live, single_use; request_nonce fill(0xbb), period 0, issued = not_before = 1765800000, expires 1765800300; snapshot slot 100, forest_seq 5, forest_hash fill(15), the shards above",
            "challenge_hex": hex_enc(&compute_permission_challenge(&grant, &request))
        },
        "payment_receipt": {
            "owner": "wallet fill(1)",
            "rho_hex": hex_enc(&digest_to_bytes(&receipt_rho)),
            "cluster": "mainnet-beta",
            "epoch": 0,
            "global_pos": 7,
            "amount": "1500000000",
            "mint": "fill(1)",
            "decimals": 6,
            "attempt": 1,
            "inv_ref": "INV-2026-01",
            "audtx1": receipt.encode_tx_view_key("mainnet-beta", &DEFAULT_PROGRAM_ID, None).unwrap()
        },
        "viewing_keys": {
            "wallet_seed": "fill(1)",
            "audfvk1_len": fvk.len(),
            "audfvk1_sha256": sha_hex(fvk.as_bytes()),
            "audivk1": wallet.ivk_bech32()
        },
        "pdas": {
            "pool_config_0": address(pda::pool_config_pda(&pid, 0)),
            "masp_pool_0": address(pda::masp_pool_pda(&pid, 0)),
            "root_hist_0": address(pda::root_hist_pda(&pid, 0)),
            "checkpoint_ring_0": address(pda::checkpoint_ring_pda(&pid, 0)),
            "imt_shard_0_5": address(pda::imt_shard_pda(&pid, 0, 5)),
            "asset_vault_mint_01": address(pda::asset_vault_pda(&pid, 0, vault_asset)),
            "vault_auth_mint_01": address(pda::vault_auth_pda(&pid, 0, vault_asset)),
            "vault_ata_mint_01": address(pda::vault_ata_pda(&pid, 0, vault_asset)),
            "leaf_page_0": address(pda::leaf_page_pda(&pid, 0, 0)),
            "nf_page_0": address(pda::nf_page_pda(&pid, 0, 0)),
            "memo_page_0": address(pda::memo_page_pda(&pid, 0, 0)),
            "ct_page_0": address(pda::ct_page_pda(&pid, 0, 0)),
            "stealth_dir": address(pda::stealth_dir_pda(&pid, &owner)),
            "proof_buf_42": address(pda::proof_buf_pda(&pid, &owner, 42)),
            "proof_state_42": address(pda::proof_state_pda(&pid, &owner, 42))
        }
    })
}

/// A fixed sequence of claims and folds in shard 5, run on the code of the program and on the client's mirror. Also returns
/// nullifiers 2 and 3, which the permission vector lists as pending.
fn shard_vectors() -> (Value, Vec<[u8; 32]>) {
    const SHARD: u8 = 5;
    let pid = Address::new_from_array(DEFAULT_PROGRAM_ID);
    let nullifiers: [[u8; 32]; 4] = [0x11, 0x22, 0x33, 0x44].map(|b| {
        let mut nf = [b; 32];
        nf[0] = SHARD;
        nf
    });
    let mut account = vec![0u8; IMT_SHARD_SIZE];
    ImtShardMut::init(&mut account, 0, SHARD, pda::imt_shard_pda(&pid, 0, SHARD).1).unwrap();
    let mut mirror = ImtShardClient::new();
    let empty = mirror.clone();
    let mut steps = Vec::new();
    let mut record = |step: &str, input: Value, account: &[u8], mirror: &ImtShardClient| {
        let parsed = ParsedImtShard::parse(account).unwrap();
        let waiting: Vec<[u8; 32]> = mirror.pending.iter().copied().collect();
        assert_eq!((parsed.next_idx, parsed.root, parsed.pending()), (mirror.next_idx(), mirror.root(), waiting));
        let mut entry = json!({
            "step": step,
            "claimed": parsed.claimed,
            "folded": parsed.next_idx - 1,
            "root_hex": hex_enc(&parsed.root),
            "pending_hex": parsed.pending().iter().map(|nf| hex_enc(nf)).collect::<Vec<_>>(),
            "account_sha256": sha_hex(account)
        });
        entry.as_object_mut().unwrap().extend(input.as_object().unwrap().clone());
        steps.push(entry);
    };
    record("empty shard", json!({}), &account, &mirror);

    // A client learns from the account whether a claim went into the tree or waits.
    let claim = |i: usize, witness: Vec<u8>, account: &mut Vec<u8>, mirror: &mut ImtShardClient| {
        ImtShardMut::new(account).unwrap().claim(HostSha256, &nullifiers[i], &witness).unwrap();
        let folded = ParsedImtShard::parse(account).unwrap().next_idx - 1;
        *mirror = ImtShardClient::from_claims(HostSha256, &nullifiers[..=i], folded as usize).unwrap();
        json!({ "witness_hex": hex_enc(&witness) })
    };
    let fold = |max: usize, account: &mut Vec<u8>, mirror: &mut ImtShardClient| {
        let witnesses = mirror.fold(HostSha256, max).unwrap();
        for witness in &witnesses {
            assert!(ImtShardMut::new(account).unwrap().fold(HostSha256, witness).unwrap());
        }
        let data = ix_fold_nullifiers(&pid, 0, SHARD, &witnesses).unwrap().data;
        json!({
            "witnesses_hex": witnesses.iter().map(|w| hex_enc(w)).collect::<Vec<_>>(),
            "instruction_data_sha256": sha_hex(&data),
            "instruction_data_len": data.len()
        })
    };

    let old = empty.build_witness(&nullifiers[0]).unwrap();
    let input = claim(0, old, &mut account, &mut mirror);
    record("claim nullifier 0 with a witness of the empty shard: goes into the tree at once", input, &account, &mirror);
    let old = empty.build_witness(&nullifiers[1]).unwrap();
    let input = claim(1, old, &mut account, &mut mirror);
    record("claim nullifier 1 with a witness of the empty shard, older than claim 0: waits", input, &account, &mirror);
    let current = mirror.build_witness(&nullifiers[2]).unwrap();
    let input = claim(2, current, &mut account, &mut mirror);
    record("claim nullifier 2 with a current witness while claim 1 waits: waits too", input, &account, &mirror);
    let input = fold(1, &mut account, &mut mirror);
    record("fold 1", input, &account, &mirror);
    let current = mirror.build_witness(&nullifiers[3]).unwrap();
    let input = claim(3, current, &mut account, &mut mirror);
    record("claim nullifier 3 with a current witness: waits behind claim 2", input, &account, &mirror);
    let input = fold(2, &mut account, &mut mirror);
    record("fold 2", input, &account, &mirror);

    let vectors = json!({
        "shard_id": SHARD,
        "epoch": 0,
        "nullifiers_hex": nullifiers.iter().map(|nf| hex_enc(nf)).collect::<Vec<_>>(),
        "steps": steps
    });
    (vectors, nullifiers[2..].to_vec())
}

#[test]
fn canonical_conformance_vectors_byte_for_byte() {
    let vec_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("spec/test-vectors.json");

    let generated = build_canonical_vectors();
    if std::env::var("AUDREN_GENERATE_VECTORS").ok().as_deref() == Some("1") {
        let pretty = serde_json::to_string_pretty(&generated).unwrap() + "\n";
        std::fs::write(&vec_path, pretty).unwrap();
        println!("Wrote canonical vectors to {}", vec_path.display());
        return;
    }

    let existing: Value = serde_json::from_str(
        &std::fs::read_to_string(&vec_path).expect("spec/test-vectors.json missing"),
    )
    .expect("valid JSON");
    assert_eq!(existing, generated, "spec/test-vectors.json is not what this code computes");
}
