//! Bounded zero-panic fuzz / property suite over all untrusted wire verifier entrypoints in `audren-stark-core`:
//! - `verify_audren_proof`
//! - `verify_audren_stage1` & `verify_audren_stage2`
//! - `verify_mode3_permission`
//! - `verify_card_sig`, `verify_card_swap_sig`, `verify_card_reclaim_sig`
//! - `unpack_kb31`, `unpack_kb4`, `digest_from_bytes`
//!
//! Runs fast on PRs (`AUDREN_FUZZ_ITERS=256` default) and deeper in nightly `.github/workflows/verifier-assurance.yml`
//! (`AUDREN_FUZZ_ITERS=2048`), guaranteeing zero panics on arbitrary truncated, malformed, or adversarial wire bytes.

use audren_stark_core::field::{digest_from_bytes, unpack_kb31, unpack_kb4, Kb, Kb4};
use audren_stark_core::gkr::{
    verify_audren_proof, verify_audren_stage1, verify_audren_stage2, verify_mode3_permission,
    AudrenPublicInputs, AudrenStage1Checkpoint, AudrenVerifyScratch, FOREST_SUBTREES,
    SUITE_1IN_UNION, SUITE_2IN_UNION, ZERO_NOTE_DIGEST,
};
use audren_stark_core::sha_backend::Sha256Backend;
use audren_stark_core::wallet::card_pq::{
    verify_card_reclaim_sig, verify_card_sig, verify_card_swap_sig,
};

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
    let cm = [Kb(3); 8];

    // 1. unpack_kb31 / unpack_kb4 / digest_from_bytes over boundary & random lengths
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
        // High-bit / non-canonical stress
        if i % 8 == 0 && len >= 4 {
            buf[0] = 0xFF;
            buf[1] = 0xFF;
            buf[2] = 0xFF;
            buf[3] = 0xFF;
            let _ = unpack_kb31(&buf, 1, &mut kb_out[..1]);
        }
    }

    // 2. verify_audren_proof, verify_audren_stage1, verify_audren_stage2, verify_mode3_permission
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
        let pub_in = AudrenPublicInputs {
            suite_id: suite,
            domain_ctx: &pf[..pf_len.min(32)],
            forest_roots: &roots,
            forest_base_pos: &base_pos,
            nf1,
            nf2: if suite == SUITE_2IN_UNION { nf2 } else { ZERO_NOTE_DIGEST },
            cm_chg: cm,
            has_chg: (i & 1) == 0,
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
            if suite == SUITE_2IN_UNION { nf2 } else { ZERO_NOTE_DIGEST },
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

    // 3. Spending Card WOTS+ verifiers over arbitrary wire slices & boundary leaf indices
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
        assert!(verify_card_sig(
            HostSha256, &[0xAA; 32], &[0xBB; 32], &[0xCC; 32], leaf_idx, 100, &[0xDD; 32], &[0xEE; 32], 10, 1, 0, &sig
        ).is_err());
        assert!(verify_card_swap_sig(
            HostSha256, &[0xAA; 32], &[0xBB; 32], &[0xCC; 32], leaf_idx, 100, &[0xDD; 32], &[0x11; 32], &[0xEE; 32], 10, 5, 0, &[0x22; 32], &[0x33; 32], &sig
        ).is_err());
        assert!(verify_card_reclaim_sig(
            HostSha256, &[0xAA; 32], &[0xBB; 32], &[0xCC; 32], &[0xDD; 32], &sig
        ).is_err());
    }
}
