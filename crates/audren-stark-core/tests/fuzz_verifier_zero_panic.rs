//! Bounded zero-panic fuzz / property suite over all untrusted wire verifier entrypoints in `audren-stark-core`:
//! - `verify_audren_proof`
//! - `verify_audren_stage1` & `verify_audren_stage2`
//! - `AudrenStage1Checkpoint::read_from`
//! - `verify_mode3_permission`
//! - `verify_card_sig`, `verify_card_swap_sig`, `verify_card_reclaim_sig`
//! - `unpack_kb31`, `unpack_kb4`, `digest_from_bytes`
//!
//! Covers BOTH arbitrary random/boundary wire slices AND structured mutations/truncations/bit-flips
//! over real valid `SUITE_1IN_UNION`, `SUITE_2IN_UNION`, and `Mode 3` proofs so deep PoW, GKR, LVCS,
//! and DECS Merkle verification paths are actually exercised on every run.
//!
//! Runs fast on PRs (`AUDREN_FUZZ_ITERS=256` default) and deeper in nightly `.github/workflows/verifier-assurance.yml`
//! (`AUDREN_FUZZ_ITERS=1024`), guaranteeing zero panics on arbitrary truncated, malformed, or adversarial wire bytes.

use std::collections::BTreeSet;

use audren_stark_core::field::{digest_from_bytes, unpack_kb31, unpack_kb4, Kb, Kb4};
use audren_stark_core::gkr::{
    suite_params, verify_audren_proof, verify_audren_stage1, verify_audren_stage2,
    verify_mode3_permission, AudrenPublicInputs, AudrenStage1Checkpoint, AudrenVerifyScratch,
    FOREST_SUBTREES, SUITE_1IN_UNION, SUITE_2IN_UNION, ZERO_NOTE_DIGEST,
};
use audren_stark_core::gkr::prover::{
    prove_audren_proof, prove_mode3_permission, AudrenSpendWitness,
};
use audren_stark_core::poseidon2::{hash_note_u64, hash_pk};
use audren_stark_core::sha_backend::Sha256Backend;
use audren_stark_core::wallet::card_pq::{
    CardSwap, CardTap,
    verify_card_reclaim_sig, verify_card_sig, verify_card_swap_sig,
};
use audren_stark_core::wallet::digest_from_seed;
use audren_stark_core::wallet::forest::RedundantForestClient;

#[derive(Clone, Copy)]
struct HostSha256;

impl Sha256Backend for HostSha256 {
    fn hash_one(&self, data: &[u8]) -> [u8; 32] {
        use sha2::Digest as _;
        let mut h = sha2::Sha256::new();
        h.update(data);
        h.finalize().into()
    }
    fn hash_slices(&self, slices: &[&[u8]]) -> [u8; 32] {
        use sha2::Digest as _;
        let mut h = sha2::Sha256::new();
        for s in slices {
            h.update(s);
        }
        h.finalize().into()
    }
}

struct XorShift64(u64);
impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn fill(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

#[test]
fn fuzz_all_verifier_entrypoints_zero_panic() {
    let iters: usize = std::env::var("AUDREN_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(256);

    let mut rng = XorShift64(0xA0D2_E451_9C3B_7711);
    let mut sc = Box::new(AudrenVerifyScratch::zeroed());
    let roots = [ZERO_NOTE_DIGEST; FOREST_SUBTREES];
    let base_pos = [0u32; FOREST_SUBTREES];
    let nf1 = [Kb(1); 8];
    let nf2 = [Kb(2); 8];
    let zero_nf = [Kb::ZERO; 8];
    let cm = [Kb(3); 8];

    // 1. unpack_kb31 / unpack_kb4 / digest_from_bytes / AudrenStage1Checkpoint::read_from
    let mut kb_out = [Kb::ZERO; 64];
    let mut kb4_out = [Kb4::ZERO; 16];
    for i in 0..iters {
        let len = (rng.next_u64() as usize) % 260;
        let mut buf = vec![0u8; len];
        rng.fill(&mut buf);
        let n = (rng.next_u64() as usize) % 65;
        let _ = unpack_kb31(&buf, n, &mut kb_out[..n.min(64)]);
        let n4 = (rng.next_u64() as usize) % 17;
        let _ = unpack_kb4(&buf, n4, &mut kb4_out[..n4.min(16)]);
        if len >= 32 {
            let mut b32 = [0u8; 32];
            b32.copy_from_slice(&buf[..32]);
            let _ = digest_from_bytes(&b32);
        }
        let _ = AudrenStage1Checkpoint::read_from(&buf);
        // Exact serialized checkpoint length boundary & high-bit/non-canonical stress
        if i % 4 == 0 {
            let mut ck = [0u8; AudrenStage1Checkpoint::SERIALIZED_LEN];
            rng.fill(&mut ck);
            if i % 8 == 0 {
                ck[0] = SUITE_1IN_UNION;
            } else {
                ck[0] = SUITE_2IN_UNION;
            }
            let _ = AudrenStage1Checkpoint::read_from(&ck);
        }
        if i % 8 == 0 && len >= 4 {
            buf[0] = 0xFF;
            buf[1] = 0xFF;
            buf[2] = 0xFF;
            buf[3] = 0xFF;
            let _ = unpack_kb31(&buf, 1, &mut kb_out[..1]);
        }
    }

    // 2. Arbitrary / random proof slices across verify_audren_proof, stage1, stage2, mode3
    //    Use valid all-zero `nf2` for 1-in suites and valid `has_chg`/`cm_chg` pairings so random
    //    inputs pass `validate_public_inputs` and reach deeper wire/PoW parsers.
    let rw1 = vec![Kb4::ONE; 106];
    let cw1 = vec![Kb4::ONE; 37];
    let rw2 = vec![Kb4::ONE; 193];
    let cw2 = vec![Kb4::ONE; 37];
    for i in 0..iters {
        let suite = match i % 3 {
            0 => SUITE_1IN_UNION,
            1 => SUITE_2IN_UNION,
            _ => rng.next_u64() as u8,
        };
        let pf_len = match i % 5 {
            0 => 0,
            1 => 48,
            2 => (rng.next_u64() as usize) % 2048,
            3 => 14_975 + ((rng.next_u64() as usize) % 128),
            _ => 18_200 + ((rng.next_u64() as usize) % 256),
        };
        let mut pf = vec![0u8; pf_len];
        rng.fill(&mut pf);
        let has_chg = (i & 1) == 0;
        let pub_in = AudrenPublicInputs {
            suite_id: suite,
            domain_ctx: &pf[..pf_len.min(32)],
            forest_roots: &roots,
            forest_base_pos: &base_pos,
            nf1,
            nf2: if suite == SUITE_2IN_UNION { nf2 } else { zero_nf },
            cm_chg: if has_chg { cm } else { ZERO_NOTE_DIGEST },
            has_chg,
            cm_bob: ZERO_NOTE_DIGEST,
            has_bob: false,
            pub_total: if (i & 2) == 0 { 100 } else { 0 },
            pub_asset: if (i & 2) == 0 { [Kb(1), Kb(2)] } else { [Kb::ZERO, Kb::ZERO] },
        };
        assert!(verify_audren_proof(HostSha256, &pub_in, &pf, &mut sc).is_err());
        assert!(verify_audren_stage1(HostSha256, &pub_in, &pf, &mut sc).is_err());

        let mut salt = [0u8; 16];
        let mut root = [0u8; 32];
        if pf.len() >= 48 {
            salt.copy_from_slice(&pf[0..16]);
            root.copy_from_slice(&pf[16..48]);
        }
        let ckpt = AudrenStage1Checkpoint {
            suite_id: suite,
            tail_offset: (rng.next_u64() & 0x7FFF) as u16,
            salt,
            merkle_root: root,
            com_tr_state: [0x11; 32],
            post_decs_tr_state: [0x22; 32],
            lin_tr_state: [0x33; 32],
            claim_final: Kb4::ONE,
        };
        let (rw, cw) = if suite == SUITE_2IN_UNION { (&rw2, &cw2) } else { (&rw1, &cw1) };
        assert!(verify_audren_stage2(HostSha256, &ckpt, rw, cw, &pf, &mut sc).is_err());

        assert!(verify_mode3_permission(
            HostSha256,
            suite,
            &[0x11; 32],
            0,
            &roots,
            &base_pos,
            nf1,
            if suite == SUITE_2IN_UNION { nf2 } else { zero_nf },
            cm,
            if i % 7 == 0 { 0 } else { 1_000 },
            [Kb(1), Kb(2)],
            1_000,
            if i % 9 == 0 { 1_001 } else { 500 },
            &[0x22; 32],
            1,
            &[0x33; 32],
            &pf,
            &mut sc,
        ).is_err());
    }

    // 3. Structure-aware mutation fuzzing over REAL valid SUITE_1IN_UNION, SUITE_2IN_UNION,
    //    and Mode 3 proofs so PoW, GKR, LVCS, DECS Merkle paths, and checkpoint deserialization
    //    are genuinely exercised on every run!
    let spend_sk = digest_from_seed(HostSha256, b"AUDR-FUZZ-SK", b"seed1");
    let nk = digest_from_seed(HostSha256, b"AUDR-FUZZ-NK", b"seed1");
    let owner_pk = hash_pk(&spend_sk, &nk);
    let rho1 = digest_from_seed(HostSha256, b"AUDR-FUZZ-RHO1", b"1");
    let rho2 = digest_from_seed(HostSha256, b"AUDR-FUZZ-RHO2", b"2");
    let asset = [Kb(11), Kb(22)];
    let mut forest = RedundantForestClient::new();
    let cm1 = hash_note_u64(&owner_pk, &rho1, 600, asset);
    let cm2 = hash_note_u64(&owner_pk, &rho2, 400, asset);
    let pos1 = forest.append(cm1);
    let pos2 = forest.append(cm2);
    let f_roots = forest.forest_roots();
    let f_bp = forest.forest_base_pos();
    let domain_ctx = b"AUDR-FUZZ-DOMAIN-CTX".to_vec();

    // Build real valid 1-in proof
    let wit1 = AudrenSpendWitness {
        suite_id: SUITE_1IN_UNION,
        domain_ctx: domain_ctx.clone(),
        forest_roots: f_roots,
        forest_base_pos: f_bp,
        in1: forest.witness_for(spend_sk, nk, rho1, 600, asset, pos1),
        in2: None,
        chg_owner_pk: owner_pk,
        chg_rho: digest_from_seed(HostSha256, b"AUDR-FUZZ-CHG1", b"1"),
        chg_amount: 400,
        has_chg: true,
        bob_owner_pk: ZERO_NOTE_DIGEST,
        bob_rho: ZERO_NOTE_DIGEST,
        bob_amount: 0,
        has_bob: false,
        pub_total: 200,
        pub_asset: asset,
        rng_seed: [0x5Au8; 32],
        target_auth_cap: None,
    };
    let (valid_pf1, pub1) = prove_audren_proof(HostSha256, &wit1).expect("valid 1-in proof");
    let pub_in1 = AudrenPublicInputs {
        suite_id: SUITE_1IN_UNION,
        domain_ctx: &domain_ctx,
        forest_roots: &f_roots,
        forest_base_pos: &f_bp,
        nf1: pub1.nf1,
        nf2: pub1.nf2,
        cm_chg: pub1.cm_chg,
        has_chg: true,
        cm_bob: pub1.cm_bob,
        has_bob: false,
        pub_total: 200,
        pub_asset: asset,
    };
    assert!(verify_audren_proof(HostSha256, &pub_in1, &valid_pf1, &mut sc).is_ok());

    // Build real valid 2-in proof & real Stage 1 checkpoint
    let wit2 = AudrenSpendWitness {
        suite_id: SUITE_2IN_UNION,
        domain_ctx: domain_ctx.clone(),
        forest_roots: f_roots,
        forest_base_pos: f_bp,
        in1: forest.witness_for(spend_sk, nk, rho1, 600, asset, pos1),
        in2: Some(forest.witness_for(spend_sk, nk, rho2, 400, asset, pos2)),
        chg_owner_pk: owner_pk,
        chg_rho: digest_from_seed(HostSha256, b"AUDR-FUZZ-CHG2", b"2"),
        chg_amount: 700,
        has_chg: true,
        bob_owner_pk: ZERO_NOTE_DIGEST,
        bob_rho: ZERO_NOTE_DIGEST,
        bob_amount: 0,
        has_bob: false,
        pub_total: 300,
        pub_asset: asset,
        rng_seed: [0xA5u8; 32],
        target_auth_cap: None,
    };
    let (valid_pf2, pub2) = prove_audren_proof(HostSha256, &wit2).expect("valid 2-in proof");
    let pub_in2 = AudrenPublicInputs {
        suite_id: SUITE_2IN_UNION,
        domain_ctx: &domain_ctx,
        forest_roots: &f_roots,
        forest_base_pos: &f_bp,
        nf1: pub2.nf1,
        nf2: pub2.nf2,
        cm_chg: pub2.cm_chg,
        has_chg: true,
        cm_bob: pub2.cm_bob,
        has_bob: false,
        pub_total: 300,
        pub_asset: asset,
    };
    let (sw_p2, _) = suite_params(SUITE_2IN_UNION).expect("suite 2in params");
    let valid_ckpt2 =
        verify_audren_stage1(HostSha256, &pub_in2, &valid_pf2, &mut sc).expect("valid stage1");
    let valid_rw2 = sc.row_weights[..sw_p2.data_rows].to_vec();
    let valid_cw2 = sc.col_weights[..sw_p2.row_len].to_vec();
    assert!(
        verify_audren_stage2(HostSha256, &valid_ckpt2, &valid_rw2, &valid_cw2, &valid_pf2, &mut sc)
            .is_ok()
    );
    let mut valid_ckpt2_bytes = [0u8; AudrenStage1Checkpoint::SERIALIZED_LEN];
    valid_ckpt2.write_to(&mut valid_ckpt2_bytes);
    assert!(AudrenStage1Checkpoint::read_from(&valid_ckpt2_bytes).is_ok());

    // Build real valid Mode 3 proof
    let prog_id = [0x42u8; 32];
    let verifier_id = [0x77u8; 32];
    let challenge = [0x88u8; 32];
    let (valid_m3, m3_nf1, m3_nf2, m3_rem) = prove_mode3_permission(
        HostSha256,
        SUITE_1IN_UNION,
        &prog_id,
        0,
        f_roots,
        f_bp,
        forest.witness_for(spend_sk, nk, rho1, 600, asset, pos1),
        None,
        500,
        2_000,
        &verifier_id,
        1,
        &challenge,
        [0x3Cu8; 32],
    )
    .expect("valid mode3 proof");
    assert!(verify_mode3_permission(
        HostSha256,
        SUITE_1IN_UNION,
        &prog_id,
        0,
        &f_roots,
        &f_bp,
        m3_nf1,
        m3_nf2,
        m3_rem,
        500,
        asset,
        2_000,
        1_000,
        &verifier_id,
        1,
        &challenge,
        &valid_m3,
        &mut sc,
    )
    .is_ok());

    let mut deep_err_codes = BTreeSet::new();
    let mut_iters = iters.max(64);
    for i in 0..mut_iters {
        // Mutate 1-in valid proof across header, GKR, LVCS, and DECS tail regions
        let mut p1 = valid_pf1.clone();
        match i % 4 {
            0 => {
                // Single-bit flip at deterministic spread offset across entire proof
                let pos = ((i * 997) + (rng.next_u64() as usize)) % p1.len();
                p1[pos] ^= 1u8 << ((rng.next_u64() & 7) as u8);
            }
            1 => {
                // Truncation around header / GKR / tail boundary
                let cut = (rng.next_u64() as usize) % p1.len();
                p1.truncate(cut);
            }
            2 => {
                // Extra trailing garbage byte(s)
                p1.push((rng.next_u64() & 0xFF) as u8);
            }
            _ => {
                // Overwrite 4-byte limb inside tail with 0xFFFF_FFFF (non-canonical KoalaBear stress)
                let pos = 48 + ((rng.next_u64() as usize) % (p1.len() - 52));
                p1[pos..pos + 4].copy_from_slice(&[0xFF; 4]);
            }
        }
        let err1 = verify_audren_proof(HostSha256, &pub_in1, &p1, &mut sc)
            .expect_err("mutated 1-in proof must fail");
        deep_err_codes.insert(err1);

        // Mutate 2-in valid proof on Stage 1 AND Stage 2 + checkpoint bytes
        let mut p2 = valid_pf2.clone();
        if i % 2 == 0 {
            let pos = (rng.next_u64() as usize) % p2.len();
            p2[pos] ^= 1u8 << ((rng.next_u64() & 7) as u8);
        } else {
            let cut = (rng.next_u64() as usize) % p2.len();
            p2.truncate(cut);
        }
        if let Err(e) = verify_audren_stage1(HostSha256, &pub_in2, &p2, &mut sc) {
            deep_err_codes.insert(e);
        }
        // Mutate specifically in Stage 2 tail (after valid_ckpt2.tail_offset)
        let mut p2_tail = valid_pf2.clone();
        let tail_off = valid_ckpt2.tail_offset as usize;
        if tail_off < p2_tail.len() {
            if i % 3 == 0 {
                let cut = tail_off + ((rng.next_u64() as usize) % (p2_tail.len() - tail_off));
                p2_tail.truncate(cut);
            } else {
                let pos = tail_off + ((rng.next_u64() as usize) % (p2_tail.len() - tail_off));
                p2_tail[pos] ^= 1u8 << ((rng.next_u64() & 7) as u8);
            }
            let e2 = verify_audren_stage2(HostSha256, &valid_ckpt2, &valid_rw2, &valid_cw2, &p2_tail, &mut sc)
                .expect_err("mutated stage2 tail must fail");
            deep_err_codes.insert(e2);
        }

        // Mutate checkpoint serialized bytes
        let mut ckb = valid_ckpt2_bytes;
        let cpos = (rng.next_u64() as usize) % ckb.len();
        ckb[cpos] ^= 1u8 << ((rng.next_u64() & 7) as u8);
        if let Ok(mut_ckpt) = AudrenStage1Checkpoint::read_from(&ckb) {
            let _ = verify_audren_stage2(HostSha256, &mut_ckpt, &valid_rw2, &valid_cw2, &valid_pf2, &mut sc);
        }

        // Mutate valid Mode 3 proof
        let mut pm3 = valid_m3.clone();
        let mpos = (rng.next_u64() as usize) % pm3.len();
        pm3[mpos] ^= 1u8 << ((rng.next_u64() & 7) as u8);
        let em3 = verify_mode3_permission(
            HostSha256,
            SUITE_1IN_UNION,
            &prog_id,
            0,
            &f_roots,
            &f_bp,
            m3_nf1,
            m3_nf2,
            m3_rem,
            500,
            asset,
            2_000,
            1_000,
            &verifier_id,
            1,
            &challenge,
            &pm3,
            &mut sc,
        )
        .expect_err("mutated Mode 3 proof must fail");
        deep_err_codes.insert(em3);
    }

    // Prove the fuzzer actually reached deep cryptographic checks (PoW, LVCS, DECS, GKR) — not just early 8300..8306!
    let deep_hits: Vec<u32> = deep_err_codes
        .iter()
        .copied()
        .filter(|&c| !(8300..=8306).contains(&c))
        .collect();
    assert!(
        deep_hits.len() >= 4,
        "Expected structured proof-mutation fuzzing to hit >= 4 deep crypto error codes, got {deep_err_codes:?}"
    );

    // 4. Spending Card WOTS+ verifiers over arbitrary wire slices & boundary leaf indices
    for i in 0..iters {
        let len = match i % 4 {
            0 => 896,
            1 => 576,
            2 => 0,
            _ => (rng.next_u64() as usize) % 1024,
        };
        let mut sig = vec![0u8; len];
        rng.fill(&mut sig);
        let leaf_idx = (rng.next_u64() % 1100) as u16;
        let tap =
            CardTap { leaf_idx, expiry_slot: 100, recipient: &[0xDD; 32], relayer: &[0xEE; 32], amount: 10, fee: 1, flags: 0 };
        assert!(verify_card_sig(HostSha256, &[0xAA; 32], &[0xBB; 32], &[0xCC; 32], &tap, &sig).is_err());
        let swap = CardSwap {
            leaf_idx,
            expiry_slot: 100,
            dst_ata: &[0xDD; 32],
            router_prog: &[0x11; 32],
            bound_payer: &[0xEE; 32],
            max_in: 10,
            min_out: 5,
            flags: 0,
            router_ix_hash: &[0x22; 32],
            router_accs_hash: &[0x33; 32],
        };
        assert!(verify_card_swap_sig(HostSha256, &[0xAA; 32], &[0xBB; 32], &[0xCC; 32], &swap, &sig).is_err());
        assert!(verify_card_reclaim_sig(
            HostSha256, &[0xAA; 32], &[0xBB; 32], &[0xCC; 32], &[0xDD; 32], &sig
        ).is_err());
    }
}

/// The shard code never panics and never changes a shard on error, whatever the witness and the account bytes are.
#[test]
fn fuzz_nullifier_shard_zero_panic() {
    use audren_stark_core::wallet::imt::{ImtShardMut, IMT_SHARD_SIZE};
    let mut rng = XorShift64(0x1B7_5EED);
    for i in 0..20_000u32 {
        let mut acc = vec![0u8; IMT_SHARD_SIZE];
        ImtShardMut::init(&mut acc, 0, 0, 255).unwrap();
        if i % 2 == 0 {
            rng.fill(&mut acc[16..24]); // counters that make no sense
            if i % 4 == 0 {
                acc[17..20].fill(0);
                acc[21..24].fill(0);
            }
        }
        let len = [76, 108, 140, 1036, (rng.next_u64() % 1200) as usize][i as usize % 5];
        let mut wit = vec![0u8; len];
        rng.fill(&mut wit);
        if len >= 76 && i % 3 != 0 {
            wit[73..76].fill(0);
            wit[72] %= 4;
            wit[69..72].fill(0);
            wit[68] %= 4;
        }
        let mut nf = [0u8; 32];
        rng.fill(&mut nf);
        let before = acc.clone();
        let mut shard = ImtShardMut::new(&mut acc).unwrap();
        assert!(shard.claim(HostSha256, &nf, &wit).is_err());
        assert!(!matches!(shard.fold(HostSha256, &wit), Ok(true)));
        assert_eq!(acc, before);
    }
}
