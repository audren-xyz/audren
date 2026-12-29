//! Canonical Cross-Language Conformance Vectors (`audren-test-vectors/v1`).
//!
//! Run `AUDREN_GENERATE_VECTORS=1 cargo +1.97.1 test -p audren-client --release --test conformance_vectors`
//! to regenerate `spec/test-vectors.json` deterministically, or run without the env var to assert
//! exact byte-for-byte parity across Rust, UniFFI, TypeScript, Swift, and Kotlin!

use std::path::PathBuf;

use audren_client::disclosure::{
    compute_permission_challenge, ImtShardSnapshot, PermissionSnapshot, ProofPermissionGrant,
    ProofPermissionRequest, SnapshotKind,
};
use audren_client::ix::{compute_spend_ctx, encode_defi_rec_bundle, hash_defi_rec_bundle};
use audren_client::pda;
use audren_client::trees::compute_forest_snapshot_hash;
use audren_client::{
    derive_card_swap_rand16, derive_card_tap_rand16, sign_card_swap, sign_card_tap, AudrenWallet,
};
use audren_core::{
    ASSET_SPL_TOKEN, CARD_MAX_TAPS, DEFAULT_PROGRAM_ID, EPOCH_CAPACITY, IMT_DEPTH, INV_REF_LEN,
    MERKLE_DEPTH_4ARY, PROTOCOL_VERSION, SPEND_FLAG_HAS_CHG, SUITE_1IN_UNION, WSOL_MINT,
};
use audren_prover::{
    address::{
        decode_bearer_link, decode_compact_address, decode_full_address, decode_fvk, decode_ivk,
    },
    compute_card_config_hash, derive_asset_id, digest_to_bytes, hash_merkle_4ary, hash_note_u64,
    hash_nullifier, hash_pk, kem_id_from_xwing_pk, prove_audren_proof,
    receive_stealth_xwing_identity, send_stealth_xwing_deterministic, sha256_slices,
    verify_audren_proof, verify_card_reclaim_sig, verify_card_sig, verify_card_swap_sig,
    AudrenPublicInputs, AudrenSpendWitness, AudrenVerifyScratch, CH_DIR_INIT_TO_RESP, HostSha256,
    ImtClient, Kb, RedundantForestClient,
};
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

fn asset_hex(a: [Kb; 2]) -> String {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&a[0].0.to_le_bytes());
    out[4..8].copy_from_slice(&a[1].0.to_le_bytes());
    hex_enc(&out)
}

/// Inputs of one `card_signing_rand16.tap` vector (everything except the card's own secrets).
struct Rand16TapVector {
    leaf_idx: u16,
    expiry_slot: u64,
    recipient: [u8; 32],
    relayer: [u8; 32],
    amount: u64,
    fee: u64,
    flags: u8,
}

impl Rand16TapVector {
    fn derive(&self, card_seed: &[u8; 32], card_id: &[u8; 32], card_pda: &[u8; 32]) -> [u8; 16] {
        derive_card_tap_rand16(
            card_seed, card_id, card_pda, self.leaf_idx, self.expiry_slot, &self.recipient, &self.relayer,
            self.amount, self.fee, self.flags,
        )
    }
}

/// Inputs of one `card_signing_rand16.swap` vector.
struct Rand16SwapVector {
    leaf_idx: u16,
    expiry_slot: u64,
    dst_ata: [u8; 32],
    router_prog: [u8; 32],
    bound_payer: [u8; 32],
    max_in: u64,
    min_out: u64,
    flags: u8,
    router_ix_hash: [u8; 32],
    router_accs_hash: [u8; 32],
}

impl Rand16SwapVector {
    fn derive(&self, card_seed: &[u8; 32], card_id: &[u8; 32], card_pda: &[u8; 32]) -> [u8; 16] {
        derive_card_swap_rand16(
            card_seed, card_id, card_pda, self.leaf_idx, self.expiry_slot, &self.dst_ata, &self.router_prog,
            &self.bound_payer, self.max_in, self.min_out, self.flags, &self.router_ix_hash, &self.router_accs_hash,
        )
    }
}

fn hex32(v: &Value, key: &str) -> [u8; 32] {
    hex_dec(v[key].as_str().unwrap()).try_into().unwrap()
}

fn dec<T: std::str::FromStr>(v: &Value, key: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    v[key].as_str().unwrap().parse().unwrap()
}

fn build_canonical_vectors() -> Value {
    let pid = Address::new_from_array(DEFAULT_PROGRAM_ID);
    let wsol_mint = Address::new_from_array(WSOL_MINT);
    let sol_asset = derive_asset_id(&[0u8; 32]);
    let wsol_asset = derive_asset_id(&WSOL_MINT);

    // 1. Deterministic Wallets (Alice & Bob)
    let alice_seed = sha256_slices(&[b"audren/pq/vector/alice"]);
    let bob_seed = sha256_slices(&[b"audren/pq/vector/bob"]);
    let alice = AudrenWallet::from_seed(alice_seed);
    let bob = AudrenWallet::from_seed(bob_seed);
    let alice_pub = alice.public_address();
    let bob_pub = bob.public_address();
    let alice_kem_id = kem_id_from_xwing_pk(&alice_pub.xwing_pk);
    let bob_kem_id = kem_id_from_xwing_pk(&bob_pub.xwing_pk);
    let bob_dir_owner = Address::new_from_array([0x42u8; 32]);

    // 2. KoalaBear Poseidon2-t32 Golden Primitives (with two-round SHA-256 tweaks + split nk!)
    let p2_pk = hash_pk(&alice.spend_sk(), &alice.nk());
    assert_eq!(p2_pk, alice.owner_pk());
    let rho0 = audren_prover::digest_from_seed(HostSha256, b"vec-rho|", b"0");
    let amount0 = 1_500_000_000u64;
    let cm0 = hash_note_u64(&alice.owner_pk(), &rho0, amount0, wsol_asset);
    let nf0 = hash_nullifier(&alice.nk(), &rho0, 0);
    let nf0_b = digest_to_bytes(&nf0);
    let m4 = hash_merkle_4ary(0, &cm0, &alice.owner_pk(), &bob.owner_pk(), &rho0);

    // 3. Hybrid X-Wing (`1,166 B` mail) + Rotatable `55 B` Contact Channel (with 88-bit encrypted `inv_ref`!)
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

    // 5. Bech32m Addresses, Viewing Keys (`audfvk1`, `audivk1`) & Bearer Claim Link (`ver = 0x01`)
    let compact_addr = bob.compact_address(bob_dir_owner.as_array());
    let full_addr = bob.full_address();
    let alice_fvk = alice.fvk_bech32();
    let alice_ivk = alice.ivk_bech32();
    let bob_fvk = bob.fvk_bech32();
    let bob_ivk = bob.ivk_bech32();
    assert_eq!(decode_fvk(&alice_fvk).unwrap(), *alice.identity().fvk.to_bytes());
    assert_eq!(decode_ivk(&alice_ivk).unwrap(), *alice.identity().fvk.ivk.to_bytes());
    assert_eq!(decode_compact_address(&compact_addr).unwrap(), (digest_to_bytes(&bob.owner_pk()), *bob_dir_owner.as_array()));
    assert_eq!(decode_full_address(&full_addr).unwrap(), (digest_to_bytes(&bob.owner_pk()), bob_pub.xwing_pk));
    let bearer_seed = sha256_slices(&[b"audren/pq/vector/bearer_seed"]);
    let (bearer_link, bearer_pk, bearer_rho) = AudrenWallet::create_bearer_link(bearer_seed, &WSOL_MINT);
    let (dec_bseed, dec_bhint) = decode_bearer_link(&bearer_link).unwrap();
    assert_eq!(dec_bseed, bearer_seed);

    // 6. `1,024`-Tap WOTS+ Spending Card (`CardPay`, `CardSwap`, `576 B` Stateless `CardReclaim`)
    let reclaim_dest = Address::new_from_array([0x55u8; 32]);
    let merchant_ata = Address::new_from_array([0x66u8; 32]);
    let router_prog = Address::new_from_array([0x77u8; 32]);
    let mut card = alice.derive_spending_card(0, ASSET_SPL_TOKEN, &WSOL_MINT, reclaim_dest.as_array(), 200, 0);
    let cfg_hash = compute_card_config_hash(
        HostSha256, ASSET_SPL_TOKEN, &WSOL_MINT, &card.root, &card.recovery_root, reclaim_dest.as_array(), 200,
    );
    let (card_addr, card_bump) = pda::card_pda(&pid, &card.card_id, &cfg_hash);
    let (card_ata_addr, card_ata_bump) = pda::card_ata_pda(&pid, &card_addr);
    let pay_pf = card
        .sign_tap_persisted(
            HostSha256, card_addr.as_array(), 0, merchant_ata.as_array(), &[0u8; 32],
            5_000_000, 0, 0, 10_000, [0x99u8; 16], |_| Ok::<_, ()>(()),
        )
        .unwrap();
    verify_card_sig(
        HostSha256, &card.card_id, card_addr.as_array(), &card.root, 0, 10_000,
        merchant_ata.as_array(), &[0u8; 32], 5_000_000, 0, 0, &pay_pf,
    )
    .unwrap();
    let r_ix_h = sha256_slices(&[b"vec-router-ix"]);
    let r_acc_h = sha256_slices(&[b"vec-router-accs"]);
    let swap_pf = card
        .sign_swap_persisted(
            HostSha256, card_addr.as_array(), 1, merchant_ata.as_array(), router_prog.as_array(),
            &[0u8; 32], 10_000_000, 9_500_000, 0, 10_000, &r_ix_h, &r_acc_h, [0xAAu8; 16], |_| Ok::<_, ()>(()),
        )
        .unwrap();
    verify_card_swap_sig(
        HostSha256, &card.card_id, card_addr.as_array(), &card.root, 1, 10_000,
        merchant_ata.as_array(), router_prog.as_array(), &[0u8; 32], 10_000_000, 9_500_000,
        0, &r_ix_h, &r_acc_h, &swap_pf,
    )
    .unwrap();
    // 6b. Deterministic card signing randomness (`derive_card_tap_rand16` / `derive_card_swap_rand16`).
    //     Every field has its own byte pattern, `leaf_idx` is not byte-symmetric and every 64-bit
    //     value exceeds 2^32, so a field-order or endianness mistake in any language changes the result.
    let seq32 = |start: u8| -> [u8; 32] { core::array::from_fn(|i| start + i as u8) };
    let r16_tap = Rand16TapVector {
        leaf_idx: 513,
        expiry_slot: 0x0102_0304_0506_0708,
        recipient: seq32(0x10),
        relayer: seq32(0x40),
        amount: 0x1122_3344_5566_7788,
        fee: 0x0000_0001_0000_0002,
        flags: 5,
    };
    let r16_swap = Rand16SwapVector {
        leaf_idx: 770,
        expiry_slot: 0x0807_0605_0403_0201,
        dst_ata: seq32(0x60),
        router_prog: seq32(0x80),
        bound_payer: seq32(0xA0),
        max_in: 0xCAFE_BABE_DEAD_BEEF,
        min_out: 0x0000_00FF_0000_0001,
        flags: 9,
        router_ix_hash: seq32(0xC0),
        router_accs_hash: seq32(0xE0),
    };
    let tap_rand16 = r16_tap.derive(&card.card_seed, &card.card_id, card_addr.as_array());
    let swap_rand16 = r16_swap.derive(&card.card_seed, &card.card_id, card_addr.as_array());
    // The signers use exactly this randomness: it is the first 16 bytes of the 896 B proof.
    let mut tap_card = alice.derive_spending_card(0, ASSET_SPL_TOKEN, &WSOL_MINT, reclaim_dest.as_array(), 200, r16_tap.leaf_idx);
    let det_tap = sign_card_tap(
        &mut tap_card, card_addr.as_array(), r16_tap.leaf_idx, &r16_tap.recipient, &r16_tap.relayer,
        r16_tap.amount, r16_tap.fee, r16_tap.flags, r16_tap.expiry_slot, |_| Ok::<_, ()>(()),
    )
    .unwrap();
    assert_eq!(det_tap[..16], tap_rand16);
    verify_card_sig(
        HostSha256, &card.card_id, card_addr.as_array(), &card.root, r16_tap.leaf_idx, r16_tap.expiry_slot,
        &r16_tap.recipient, &r16_tap.relayer, r16_tap.amount, r16_tap.fee, r16_tap.flags, &det_tap,
    )
    .unwrap();
    let det_swap = sign_card_swap(
        &mut tap_card, card_addr.as_array(), r16_swap.leaf_idx, &r16_swap.dst_ata, &r16_swap.router_prog,
        &r16_swap.bound_payer, r16_swap.max_in, r16_swap.min_out, r16_swap.flags, r16_swap.expiry_slot,
        &r16_swap.router_ix_hash, &r16_swap.router_accs_hash, |_| Ok::<_, ()>(()),
    )
    .unwrap();
    assert_eq!(det_swap[..16], swap_rand16);
    verify_card_swap_sig(
        HostSha256, &card.card_id, card_addr.as_array(), &card.root, r16_swap.leaf_idx, r16_swap.expiry_slot,
        &r16_swap.dst_ata, &r16_swap.router_prog, &r16_swap.bound_payer, r16_swap.max_in, r16_swap.min_out,
        r16_swap.flags, &r16_swap.router_ix_hash, &r16_swap.router_accs_hash, &det_swap,
    )
    .unwrap();
    let b58 = |k: &[u8; 32]| Address::new_from_array(*k).to_string();

    let reclaim_sig = card.sign_reclaim(HostSha256, card_addr.as_array(), reclaim_dest.as_array()).unwrap();
    verify_card_reclaim_sig(
        HostSha256, &card.card_id, card_addr.as_array(), &card.recovery_root, reclaim_dest.as_array(), &reclaim_sig,
    )
    .unwrap();

    // 7. `O(1)` Redundant Forest (5 leaves -> 1-hash merge!) + Depth-30 IMT + SmallWood+GKR Proof + Mode 3 Challenge
    let mut forest = RedundantForestClient::new();
    let gp0 = forest.append(sb_cm);
    forest.append(xw_cm);
    forest.append(ch_cm);
    forest.append(cm0);
    forest.append(m4); // triggers 1-hash merge at level 0!
    let f_roots = forest.forest_roots();
    let f_bp = forest.forest_base_pos();
    let f_hash = compute_forest_snapshot_hash(&f_roots, &f_bp);

    let mut imt = ImtClient::new();
    let nf_vec_1 = sha256_slices(&[b"audren/pq/vector/nf1"]);
    let s1 = nf0_b[0];
    let wit_nf0 = imt.build_witness_and_insert(HostSha256, &nf0_b).unwrap();
    let imt_shard_root_after_nf0 = imt.shards[s1 as usize].root();
    imt.insert(HostSha256, &nf_vec_1).unwrap();

    let (chg_rho, chg_cm, _, _) = alice.seal_self_backup(500_000_000, wsol_asset, [0x77; 12]).unwrap();
    let ctx_spend = compute_spend_ctx(
        &pid, 0, SUITE_1IN_UNION, SPEND_FLAG_HAS_CHG, 5, 1_000_000_000, 0,
        Some(&merchant_ata), None, Some(&pda::asset_vault_pda(&pid, 0, wsol_asset).0),
        None, None, None, None, None,
    );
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
        imt_shards: vec![ImtShardSnapshot {
            shard_id: s1,
            next_idx: imt.shards[s1 as usize].next_idx(),
            root: imt.shards[s1 as usize].root(),
        }],
    };
    let perm_grant = ProofPermissionGrant {
        grant_id: [0xaa; 32],
        cluster: "mainnet-beta".into(),
        program_id: DEFAULT_PROGRAM_ID,
        pool_pda: *pda::masp_pool_pda(&pid, 0).0.as_array(),
        epoch: 0,
        recipient: "goldman.example".into(),
        purpose: "Trading eligibility".into(),
        mint: WSOL_MINT,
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

    // 8. All 19 Canonical `audren_*` PDAs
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
    let (p_esca, b_esca) = pda::escrow_auth_pda(&pid, 0, &nf0_b);
    let (p_dtkt, b_dtkt) = pda::defi_ticket_pda(&pid, 0, &nf0_b);

    json!({
        "schema": "audren-test-vectors/v1",
        "protocol_version": PROTOCOL_VERSION,
        "merkle_depth_4ary": MERKLE_DEPTH_4ARY,
        "epoch_capacity": EPOCH_CAPACITY,
        "imt_depth": IMT_DEPTH,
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
                "kem_id_hex": hex_enc(&alice_kem_id),
                "full_address": alice.full_address(),
                "fvk_bech32": alice_fvk,
                "ivk_bech32": alice_ivk
            },
            "bob": {
                "master_seed_hex": hex_enc(&bob_seed),
                "spend_sk_hex": hex_enc(&digest_to_bytes(&bob.spend_sk())),
                "nk_hex": hex_enc(&digest_to_bytes(&bob.nk())),
                "owner_pk_hex": hex_enc(&digest_to_bytes(&bob.owner_pk())),
                "self_backup_key_hex": hex_enc(bob.identity().fvk.self_backup_key()),
                "xwing_pk_hex": hex_enc(&bob_pub.xwing_pk),
                "kem_id_hex": hex_enc(&bob_kem_id),
                "dir_owner": bob_dir_owner.to_string(),
                "compact_address": compact_addr,
                "full_address": full_addr,
                "fvk_bech32": bob_fvk,
                "ivk_bech32": bob_ivk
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
            "defi_rec_hash_hex": hex_enc(&defi_rec_h)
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
                "card_seed_hex": hex_enc(&card.card_seed),
                "card_id_hex": hex_enc(&card.card_id),
                "card_pda_hex": hex_enc(card_addr.as_array()),
                "leaf_idx": r16_tap.leaf_idx.to_string(),
                "expiry_slot": r16_tap.expiry_slot.to_string(),
                "recipient_hex": hex_enc(&r16_tap.recipient),
                "recipient": b58(&r16_tap.recipient),
                "relayer_hex": hex_enc(&r16_tap.relayer),
                "relayer": b58(&r16_tap.relayer),
                "amount": r16_tap.amount.to_string(),
                "fee": r16_tap.fee.to_string(),
                "flags": r16_tap.flags.to_string(),
                "rand16_hex": hex_enc(&tap_rand16)
            },
            "swap": {
                "card_seed_hex": hex_enc(&card.card_seed),
                "card_id_hex": hex_enc(&card.card_id),
                "card_pda_hex": hex_enc(card_addr.as_array()),
                "leaf_idx": r16_swap.leaf_idx.to_string(),
                "expiry_slot": r16_swap.expiry_slot.to_string(),
                "dst_ata_hex": hex_enc(&r16_swap.dst_ata),
                "dst_ata": b58(&r16_swap.dst_ata),
                "router_prog_hex": hex_enc(&r16_swap.router_prog),
                "router_prog": b58(&r16_swap.router_prog),
                "bound_payer_hex": hex_enc(&r16_swap.bound_payer),
                "bound_payer": b58(&r16_swap.bound_payer),
                "max_in": r16_swap.max_in.to_string(),
                "min_out": r16_swap.min_out.to_string(),
                "flags": r16_swap.flags.to_string(),
                "router_ix_hash_hex": hex_enc(&r16_swap.router_ix_hash),
                "router_accs_hash_hex": hex_enc(&r16_swap.router_accs_hash),
                "rand16_hex": hex_enc(&swap_rand16)
            }
        },
        "spending_card": {
            "card_nonce": 0u64,
            "asset_kind": ASSET_SPL_TOKEN,
            "inactivity_slots": 200u64,
            "reclaim_dest": reclaim_dest.to_string(),
            "merchant_ata": merchant_ata.to_string(),
            "router_prog": router_prog.to_string(),
            "card_id_hex": hex_enc(&card.card_id),
            "wots_root_hex": hex_enc(&card.root),
            "recovery_root_hex": hex_enc(&card.recovery_root),
            "config_hash_hex": hex_enc(&cfg_hash),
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
            "permission_challenge_v2_hex": hex_enc(&perm_ch)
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
        }
    })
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
        std::fs::create_dir_all(vec_path.parent().unwrap()).unwrap();
        let pretty = serde_json::to_string_pretty(&generated).unwrap() + "\n";
        std::fs::write(&vec_path, pretty).unwrap();
        println!("Wrote canonical vectors to {}", vec_path.display());
        return;
    }

    let existing: Value = serde_json::from_str(
        &std::fs::read_to_string(&vec_path).expect("spec/test-vectors.json missing"),
    )
    .expect("valid JSON");
    assert_eq!(existing, generated, "spec/test-vectors.json drifted from canonical Rust implementation!");

    // `card_signing_rand16` is self-contained: the inputs stored in the file alone reproduce
    // `rand16_hex`, which is what every other language asserts.
    let tap = &existing["card_signing_rand16"]["tap"];
    let tap_vec = Rand16TapVector {
        leaf_idx: dec(tap, "leaf_idx"),
        expiry_slot: dec(tap, "expiry_slot"),
        recipient: hex32(tap, "recipient_hex"),
        relayer: hex32(tap, "relayer_hex"),
        amount: dec(tap, "amount"),
        fee: dec(tap, "fee"),
        flags: dec(tap, "flags"),
    };
    assert_eq!(
        hex_enc(&tap_vec.derive(&hex32(tap, "card_seed_hex"), &hex32(tap, "card_id_hex"), &hex32(tap, "card_pda_hex"))),
        tap["rand16_hex"].as_str().unwrap()
    );
    assert_eq!(bs58::decode(tap["recipient"].as_str().unwrap()).into_vec().unwrap(), tap_vec.recipient);
    assert_eq!(bs58::decode(tap["relayer"].as_str().unwrap()).into_vec().unwrap(), tap_vec.relayer);
    assert!(tap_vec.expiry_slot > u32::MAX as u64 && tap_vec.amount > u32::MAX as u64 && tap_vec.fee > u32::MAX as u64);
    let swap = &existing["card_signing_rand16"]["swap"];
    let swap_vec = Rand16SwapVector {
        leaf_idx: dec(swap, "leaf_idx"),
        expiry_slot: dec(swap, "expiry_slot"),
        dst_ata: hex32(swap, "dst_ata_hex"),
        router_prog: hex32(swap, "router_prog_hex"),
        bound_payer: hex32(swap, "bound_payer_hex"),
        max_in: dec(swap, "max_in"),
        min_out: dec(swap, "min_out"),
        flags: dec(swap, "flags"),
        router_ix_hash: hex32(swap, "router_ix_hash_hex"),
        router_accs_hash: hex32(swap, "router_accs_hash_hex"),
    };
    assert_eq!(
        hex_enc(&swap_vec.derive(&hex32(swap, "card_seed_hex"), &hex32(swap, "card_id_hex"), &hex32(swap, "card_pda_hex"))),
        swap["rand16_hex"].as_str().unwrap()
    );
    assert!(swap_vec.expiry_slot > u32::MAX as u64 && swap_vec.max_in > u32::MAX as u64 && swap_vec.min_out > u32::MAX as u64);
    assert_ne!(tap["rand16_hex"], swap["rand16_hex"]);
    assert_eq!(hex_dec(existing["spending_card"]["reclaim_sig_576_hex"].as_str().unwrap()).len(), 576);
}
