#![cfg_attr(not(feature = "std"), no_std)]
#![allow(
    clippy::needless_range_loop,
    clippy::manual_memcpy,
    clippy::too_many_arguments,
    clippy::type_complexity
)]
#![allow(unexpected_cfgs)]

pub mod field;
pub mod p2_consts;
pub mod poseidon2;
pub mod sha_backend;
pub mod smallwood;
pub mod gkr;
pub mod wallet;

/// Fill `dst` with cryptographic OS entropy (`H5`).
/// On native OS targets uses `getrandom`; on bare `wasm32` / `solana` targets returns `Err(8490)`
/// so callers explicitly supply verified WebCrypto entropy rather than silently falling back.
#[inline]
pub fn fill_os_random(dst: &mut [u8]) -> Result<(), u32> {
    #[cfg(not(any(target_arch = "wasm32", target_os = "solana")))]
    {
        getrandom::getrandom(dst).map_err(|_| 8490u32)
    }
    #[cfg(any(target_arch = "wasm32", target_os = "solana"))]
    {
        let _ = dst;
        Err(8490)
    }
}

#[cfg(all(test, feature = "prover", feature = "wallet"))]
mod tests {
    use crate::gkr::{
        audren_max_proof_len, gkr_kb4_count, gkr_pow_bytes, suite_params, verify_audren_proof,
        verify_audren_stage1, verify_audren_stage2, verify_mode3_permission, AudrenPublicInputs,
        AudrenVerifyScratch, SUITE_1IN_UNION, SUITE_2IN_UNION, ZERO_NOTE_DIGEST,
    };
    use crate::gkr::prover::{
        prove_audren_proof, prove_audren_proof_random, prove_audren_proof_with_budget,
        prove_mode3_permission, simulate_zk_gkr_transcript, AudrenSpendWitness,
    };
    use crate::field::{
        amount_to_limbs, digest_to_bytes, pack_kb31, reduce_u38_u64, reduce_u62_u64,
        reduce_u64_4p2_u64, unpack_kb31, Kb, Kb4, BASE_2_22, KB_P, KB_P_U64, MAX_NOTE_AMOUNT,
    };
    use crate::poseidon2::{
        apply_m_ext_kb, apply_m_ext_transpose_kb4, apply_m_int_kb, apply_m_int_kb4, hash_note,
        hash_note_u64, hash_nullifier, hash_nullifier_checked, hash_pk,
        partial_rounds_adjoint_bridge, poseidon2_permute_untweaked, poseidon2_trace, P2_RP, P2_T,
    };
    use crate::sha_backend::{FsTranscript, HostSha256, Sha256Backend};
    use crate::smallwood::{
        verify_decs_prefix, verify_lvcs_open, SwVerifyScratch, DEFAULT_MAX_GRIND_ITERS,
        SW_1IN_UNION,
    };
    use crate::smallwood::prover::{
        smallwood_commit, smallwood_decs_prefix, smallwood_lvcs_open,
    };
    use crate::wallet::{
        asset_id_from_mint,
        card_pq::{
            compute_card_config_hash, derive_card_id, verify_card_reclaim_sig, verify_card_sig,
            PqSpendingCard,
        },
        digest_from_seed,
        forest::RedundantForestClient,
        imt::{
            build_synthetic_depth_shard_and_witness, hash_imt_leaf, hash_imt_node, ImtClient,
            ImtShardClient, ImtShardState, EMPTY_IMT_NODES, IMT_DEPTH, IMT_INIT_ROOT,
            IMT_SENTINEL_LEAF,
        },
        pq_wallet::{
            receive_stealth_xwing, receive_stealth_xwing_identity, send_stealth_xwing_deterministic,
            send_stealth_xwing_random, AudrenIdentity, FullViewingKey, IncomingViewingKey,
            PaymentReceipt, CH_DIR_INIT_TO_RESP, DEFI_MEMO_LEN, INV_REF_LEN,
        },
        ForestUndoDelta, RedundantForest,
    };

    #[test]
    fn test_field_barrett_regressions_and_pack31() {
        // Astra L2 exact remainder regression inputs!
        let x1: u64 = 4_509_204_147_374_915_583;
        assert_eq!(reduce_u62_u64(x1), x1 % KB_P_U64);
        let x2: u64 = 18_139_298_595_843_604_479;
        assert_eq!(reduce_u64_4p2_u64(x2), x2 % KB_P_U64);
        let x3: u64 = 65 * KB_P_U64 - 1;
        assert_eq!(reduce_u38_u64(x3), x3 % KB_P_U64);

        let a = Kb4([Kb(1234567), Kb(KB_P - 5), Kb(42), Kb(999999999)]);
        let a_inv = a.inv().expect("non-zero inv");
        assert_eq!(a.mul(a_inv), Kb4::ONE);
        assert!(Kb4::ZERO.inv().is_none());

        // Verify `mul_u` (`u^4 = 3`)
        let u = Kb4([Kb::ZERO, Kb::ONE, Kb::ZERO, Kb::ZERO]);
        assert_eq!(a.mul_u(), a.mul(u));

        // Exact upper-bound (KB_P - 1) regression tests for zero-Barrett bit-31 Solinas split dots!
        {
            let max_kb = Kb(KB_P - 1);
            let max_kb4 = Kb4([max_kb; 4]);
            for &n in &[1usize, 3, 4, 8, 37, 104, 128, 507, 508, 513] {
                let a = vec![max_kb; n];
                let b = vec![max_kb; n];
                // (p - 1)^2 ≡ 1 (mod p), so sum of n terms ≡ n (mod p)!
                assert_eq!(crate::field::dot_kb_base(&a, &b), Kb((n as u32) % KB_P));
            }
            let a4 = vec![max_kb4; 128];
            let b4 = vec![max_kb4; 128];
            let single = max_kb4.mul(max_kb4);
            let mut expect = Kb4::ZERO;
            for _ in 0..128 {
                expect = expect.add(single);
            }
            assert_eq!(crate::field::dot_kb4_kb4(&a4, &b4), expect);
            assert_eq!(max_kb4.square(), max_kb4.mul(max_kb4));
            assert_eq!(a.square(), a.mul(a));
        }

        // 31-bit pack/unpack + trailing bit rejection
        let vals: Vec<Kb> = (0..37).map(|i| Kb((i * 57_123_457 + 17) % KB_P)).collect();
        let mut packed = Vec::new();
        pack_kb31(&vals, &mut packed);
        let mut out = vec![Kb::ZERO; vals.len()];
        unpack_kb31(&packed, vals.len(), &mut out).expect("unpack");
        assert_eq!(out, vals);
        let mut bad = packed.clone();
        *bad.last_mut().unwrap() ^= 0x80;
        assert!(unpack_kb31(&bad, vals.len(), &mut out).is_err());
    }

    #[test]
    fn test_poseidon2_plonky3_kat_transpose_and_adjoint_bridge() {
        // 0. VERBATIM OFFICIAL PLONKY3 WIDTH-32 KAT (`Plonky3/koala-bear/src/poseidon2.rs:L656-677`)!
        let kat_in: [Kb; P2_T] = [
            377639580, 1129436247, 1046213469, 1189442335, 766997073, 331472151, 734344924,
            499580178, 371511009, 1784992949, 961094784, 2047061722, 1120236986, 1332020114,
            1511787480, 1290378453, 1414897608, 641041795, 1940105940, 1813107966, 1798618911,
            1941729996, 1148636543, 505212370, 1519289406, 567500757, 728728142, 1833845584,
            1298210282, 41111765, 297995683, 1596253449,
        ].map(Kb);
        let kat_exp: [Kb; P2_T] = [
            1359114333, 192817145, 2112759047, 1534272756, 262772033, 1605905052, 1578475422,
            1405808516, 1637426946, 1738584472, 1537483685, 1201015772, 472885949, 923753225,
            1756848188, 1560950302, 672658610, 1934876055, 229950235, 798187377, 1626970896,
            278337851, 1054262154, 1192644396, 257269960, 1845599185, 489110817, 1514396648,
            345626239, 888828773, 1894876982, 500295195,
        ].map(Kb);
        assert_eq!(poseidon2_permute_untweaked(kat_in), kat_exp, "MUST match official Plonky3 KoalaBear-t32 KAT 32/32!");

        let mut x_base = [Kb::ZERO; P2_T];
        let mut w_ext = [Kb4::ZERO; P2_T];
        for i in 0..P2_T {
            x_base[i] = Kb(((i as u32 + 1) * 13_337) % KB_P);
            w_ext[i] = Kb4([
                Kb((i as u32 * 7 + 1) % KB_P),
                Kb((i as u32 * 11 + 3) % KB_P),
                Kb((i as u32 * 13 + 5) % KB_P),
                Kb((i as u32 * 17 + 9) % KB_P),
            ]);
        }

        let mut mx = x_base;
        apply_m_ext_kb(&mut mx);
        let mut mtw = w_ext;
        apply_m_ext_transpose_kb4(&mut mtw);
        let mut lhs = Kb4::ZERO;
        let mut rhs = Kb4::ZERO;
        for i in 0..P2_T {
            lhs = lhs.add(w_ext[i].scale(mx[i]));
            rhs = rhs.add(mtw[i].scale(x_base[i]));
        }
        assert_eq!(lhs, rhs);

        let mut ix = x_base;
        apply_m_int_kb(&mut ix);
        let mut iw = w_ext;
        apply_m_int_kb4(&mut iw);
        let mut il = Kb4::ZERO;
        let mut ir = Kb4::ZERO;
        for i in 0..P2_T {
            il = il.add(w_ext[i].scale(ix[i]));
            ir = ir.add(iw[i].scale(x_base[i]));
        }
        assert_eq!(il, ir);

        let tr = poseidon2_trace(&x_base, 7);
        let mut s4 = tr.full_in[3];
        for l in 0..P2_T {
            s4[l] = s4[l].add(crate::poseidon2::full_round_rc(3, l, 7)).cube();
        }
        apply_m_ext_kb(&mut s4);
        let s28 = tr.full_in[4];

        let mut w_chk = [Kb4::ZERO; P2_RP];
        for p in 0..P2_RP {
            w_chk[p] = Kb4([Kb(p as u32 + 100), Kb(p as u32 * 3 + 7), Kb(p as u32 * 5 + 11), Kb(19)]);
        }
        let (a_s4, b_u3, c_u1, const_term) = partial_rounds_adjoint_bridge(&w_ext, &w_chk);
        let mut lhs_s28 = Kb4::ZERO;
        let mut rhs_all = const_term;
        for l in 0..P2_T {
            lhs_s28 = lhs_s28.add(w_ext[l].scale(s28[l]));
            rhs_all = rhs_all.add(a_s4[l].scale(s4[l]));
        }
        for p in 0..P2_RP {
            let u = tr.part_u[p];
            rhs_all = rhs_all.add(b_u3[p].scale(u.cube())).add(c_u1[p].scale(u));
        }
        assert_eq!(lhs_s28, rhs_all);
    }

    /// **M-2 Provenance & Anti-Cancellation Test:**
    /// 1. Re-derives all 896 tweak constants (`TWEAK_RC` at Round 1 + `TWEAK_RC_5` at Round 5) from SHA-256.
    /// 2. Executes Fable's exact Round-1 cancellation algebra `x' = M_ext^{-1}((M_ext((x+RC0)^3) + T1[a] - T1[b])^{1/3}) - RC0`,
    ///    confirms exact Round-1 state collision `full_in[2]` (which WOULD have collided with a single-round tweak), and proves
    ///    `TWEAK_RC_5` (35 nonlinear rounds later) completely shatters the collision!
    #[test]
    fn test_poseidon2_two_round_tweak_provenance_and_no_r1_cancellation() {
        // 1. Verify nothing-up-my-sleeve SHA-256 provenance for EVERY entry of TWEAK_RC and TWEAK_RC_5!
        for &(round_u8, tbl) in &[(1u8, &crate::p2_consts::TWEAK_RC), (5u8, &crate::p2_consts::TWEAK_RC_5)] {
            for twk in 0..14usize {
                for lane in 0..P2_T {
                    let mut ctr = 0u32;
                    let expected = loop {
                        let d = HostSha256.hash_slices(&[
                            b"AUDREN-P2-TWEAK|",
                            &[round_u8, twk as u8, lane as u8],
                            &ctr.to_le_bytes(),
                        ]);
                        let v = u32::from_le_bytes([d[0], d[1], d[2], d[3]]) & 0x7fff_ffff;
                        if v < KB_P {
                            break v;
                        }
                        ctr += 1;
                    };
                    assert_eq!(tbl[twk][lane], expected, "tweak provenance mismatch r={} twk={} lane={}", round_u8, twk, lane);
                }
            }
        }

        // 2. Construct exact Round-1 cancellation pair `(x, x')` across distinct domains `(tw_a=0, tw_b=11)`!
        // Compute exact `M_ext^{-1}` over `Kb`: `M_ext = (I_8 ⊗ M_4) + (1_8 1_8^T ⊗ M_4) = (I_8 + 1_8 1_8^T) ⊗ M_4`!
        //Wait: in Plonky3 `apply_m_ext_kb`, `m4_inplace` runs on each 4-chunk, then `sum_j` across 8 chunks is added to each chunk:
        // So `M_ext = (I_8 + J_8) ⊗ M_4`, whose inverse is `(I_8 - (1/9) J_8) ⊗ M_4^{-1}`!
        // And `M_4 = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]`, verify `M_4 * M_4^{-1} = I_4` directly!
        let m4_inv = |v: &mut [Kb; 4]| {
            // Exact circulant inverse of `[2,3,1,1]` mod `p`: solve once using rational `1/70` (`det` / eigenvalues):
            // `[2,3,1,1] * [a,b,c,d]^T = [1,0,0,0]` -> `a = -5/21, b = 16/21, c = -8/21, d = 4/21`? Let's check:
            // Wait: `2*(-5) + 3*(4) + 1*(-8) + 1*(16) = -10+12-8+16 = 10`? Wait check `M_4 * x`:
            // Row 0: 2a + 3b + c + d = 1
            // Row 1: a + 2b + 3c + d = 0
            // Row 2: a + b + 2c + 3d = 0
            // Row 3: 3a + b + c + 2d = 0
            // Sum of rows: 7(a+b+c+d) = 1 -> a+b+c+d = 1/7.
            // Row0 - Row1: a + b - 2c = 1
            // Row1 - Row2: b + c - 2d = 0
            // Row2 - Row3: -2a + c + d = 0
            // Solve: from Row2-Row3 + (a+b+c+d=1/7): `c+d = 2a`, `a+b = 1/7 - 2a` -> `b = 1/7 - 3a`.
            // From Row0-Row1: `(1/7 - 2a) - 2c = 1` -> `c = -3/7 - a`, `d = 2a - c = 3a + 3/7`.
            // Plug into Row1-Row2: `(1/7 - 3a) + (-3/7 - a) - 2(3a + 3/7) = 0` -> `-8/7 - 10a = 0` -> `a = -4/35`!
            // Then `b = 1/7 + 12/35 = 17/35`, `c = -15/35 + 4/35 = -11/35`, `d = -12/35 + 15/35 = 3/35`!
            // Check Row0: (2*-4 + 3*17 - 11 + 3)/35 = (-8 + 51 - 11 + 3)/35 = 35/35 = 1!
            // Check Row1: (-4 + 34 - 33 + 3)/35 = 0! Check Row2: (-4 + 17 - 22 + 9)/35 = 0! Check Row3: (-12 + 17 - 11 + 6)/35 = 0! EXACT!
            let inv35 = Kb(35).inv().unwrap();
            let c0 = Kb(KB_P - 4).mul(inv35);
            let c1 = Kb(17).mul(inv35);
            let c2 = Kb(KB_P - 11).mul(inv35);
            let c3 = Kb(3).mul(inv35);
            let [x0, x1, x2, x3] = *v;
            // Circulant matrix where col 0 is `[c0, c1, c2, c3]` and each row shifts right:
            // Actually `M_4` is circulant with row 0 = `[2, 3, 1, 1]`, row 1 = `[1, 2, 3, 1]`, so `M_4^{-1}` has
            // row 0 = `[c0, c3, c2, c1]`? Check: `2*c0 + 3*c1 + c2 + c3 = 1` => col 0 of M_4^{-1} is `[c0, c1, c2, c3]`
            // and shifting down shifts right, so row i col j = `c_{(i - j) mod 4}`!
            v[0] = c0.mul(x0).add(c3.mul(x1)).add(c2.mul(x2)).add(c1.mul(x3));
            v[1] = c1.mul(x0).add(c0.mul(x1)).add(c3.mul(x2)).add(c2.mul(x3));
            v[2] = c2.mul(x0).add(c1.mul(x1)).add(c0.mul(x2)).add(c3.mul(x3));
            v[3] = c3.mul(x0).add(c2.mul(x1)).add(c1.mul(x2)).add(c0.mul(x3));
        };
        let apply_m_ext_inv = |st: &mut [Kb; P2_T]| {
            // Undo `st[i] += sum_{k=0..8} y[4k + i%4]` via `y = st - (1/9) * sum_chunks(st)`
            let inv9 = Kb(9).inv().unwrap();
            let mut sums = [Kb::ZERO; 4];
            for ch in 0..8 {
                for j in 0..4 {
                    sums[j] = sums[j].add(st[ch * 4 + j]);
                }
            }
            for j in 0..4 {
                sums[j] = sums[j].mul(inv9);
            }
            for ch in 0..8 {
                let mut blk = [
                    st[ch * 4].sub(sums[0]),
                    st[ch * 4 + 1].sub(sums[1]),
                    st[ch * 4 + 2].sub(sums[2]),
                    st[ch * 4 + 3].sub(sums[3]),
                ];
                m4_inv(&mut blk);
                st[ch * 4..ch * 4 + 4].copy_from_slice(&blk);
            }
        };
        let cube_root = |a: Kb| -> Kb {
            // `gcd(3, p - 1) = 1` for KoalaBear `p = 2^24 * 127 + 1` (`p - 1 = 2^24 * 127 ≡ 2 mod 3`),
            // so `d_inv = (2 * (p - 1) + 1) / 3 = 1_420_470_955` satisfies `(a^{d_inv})^3 == a`!
            let mut exp: u64 = (2u64 * (KB_P_U64 - 1) + 1) / 3;
            let mut base = a;
            let mut res = Kb::ONE;
            while exp > 0 {
                if (exp & 1) == 1 {
                    res = res.mul(base);
                }
                base = base.mul(base);
                exp >>= 1;
            }
            debug_assert_eq!(res.cube(), a);
            res
        };

        let mut x_a = [Kb::ZERO; P2_T];
        for i in 0..P2_T {
            x_a[i] = Kb((i as u32 * 99_991 + 42) % KB_P);
        }
        // Quick sanity: `M_ext^{-1}(M_ext(x_a)) == x_a`
        let mut chk = x_a;
        apply_m_ext_kb(&mut chk);
        apply_m_ext_inv(&mut chk);
        assert_eq!(chk, x_a);

        // Compute `x_b` cancelling Round 1 tweak delta (`TWEAK_RC[0] - TWEAK_RC[11]`), accounting for Poseidon2's initial M_ext!
        let mut target = x_a;
        apply_m_ext_kb(&mut target);
        for i in 0..P2_T {
            target[i] = target[i].add(Kb(crate::p2_consts::RC_EXT[0][i])).cube();
        }
        apply_m_ext_kb(&mut target);
        for i in 0..P2_T {
            target[i] = target[i]
                .add(Kb(crate::p2_consts::TWEAK_RC[0][i]))
                .sub(Kb(crate::p2_consts::TWEAK_RC[11][i]));
        }
        apply_m_ext_inv(&mut target);
        let mut x_b = [Kb::ZERO; P2_T];
        for i in 0..P2_T {
            x_b[i] = cube_root(target[i]).sub(Kb(crate::p2_consts::RC_EXT[0][i]));
        }
        apply_m_ext_inv(&mut x_b);

        let tr_a = poseidon2_trace(&x_a, 0);
        let tr_b = poseidon2_trace(&x_b, 11);
        // Round-1 cancellation STILL matches at `full_in[2]` (proving our algebra IS Fable's exact M-2 attack!)...
        assert_eq!(tr_a.full_in[2], tr_b.full_in[2], "Round-1 cancellation algebra sanity check");
        assert_eq!(tr_a.full_in[5], tr_b.full_in[5], "Pre-Round-5 states match as expected");
        // ...and Round-5 `TWEAK_RC_5` (35 nonlinear rounds apart!) COMPLETELY SHATTERS the collision!
        assert_ne!(tr_a.full_in[6], tr_b.full_in[6], "M-2 FIX: Round 5 tweak MUST diverge!");
        assert_ne!(
            crate::poseidon2::poseidon2_compress(&x_a, 0),
            crate::poseidon2::poseidon2_compress(&x_b, 11),
            "M-2 FIX: Cross-domain compression outputs MUST NOT collide!"
        );
    }

    #[test]
    fn test_smallwood_decs_first_ntt_commit_open_verify() {
        let p = SW_1IN_UNION;
        let mut w_mat = vec![Kb::ZERO; p.data_rows * p.row_len];
        for r in 0..p.data_rows {
            for c in 0..p.row_len {
                w_mat[r * p.row_len + c] = Kb(((r * 31 + c * 17 + 5) as u32) % KB_P);
            }
        }
        let state = smallwood_commit(HostSha256, &p, &w_mat, &[0x42u8; 32]).unwrap();

        let row_w: Vec<Kb4> = (0..p.data_rows)
            .map(|r| Kb4([Kb(r as u32 + 1), Kb(r as u32 * 2 + 3), Kb(5), Kb(7)]))
            .collect();
        let col_w: Vec<Kb4> = (0..p.row_len)
            .map(|c| Kb4([Kb(c as u32 + 11), Kb(13), Kb(c as u32 + 19), Kb(23)]))
            .collect();
        let mut claimed = Kb4::ZERO;
        for r in 0..p.data_rows {
            for c in 0..p.row_len {
                claimed = claimed.add(row_w[r].mul(col_w[c]).scale(w_mat[r * p.row_len + c]));
            }
        }

        let mut tr_p = FsTranscript::new(HostSha256, b"TEST-SW-AUDR|");
        tr_p.absorb_slices(b"COM|", &[&state.salt, &state.merkle_root]);
        let decs_b = smallwood_decs_prefix(&state, &mut tr_p);
        let tail_b = smallwood_lvcs_open(
            HostSha256, &state, &row_w, &col_w, &mut tr_p, None, DEFAULT_MAX_GRIND_ITERS,
        ).expect("open");

        let mut tr_v = FsTranscript::new(HostSha256, b"TEST-SW-AUDR|");
        tr_v.absorb_slices(b"COM|", &[&state.salt, &state.merkle_root]);
        let mut sc = Box::new(SwVerifyScratch::zeroed());
        verify_decs_prefix(&p, &decs_b, &mut tr_v, &mut sc).expect("decs");
        verify_lvcs_open(
            HostSha256, &p, &state.salt, &state.merkle_root, &row_w, &col_w, claimed, &mut tr_v, &tail_b, &mut sc,
        ).expect("SmallWood W20 chunked verify MUST pass");

        // M9: impossible auth cap rejected immediately!
        let mut tr_m9 = FsTranscript::new(HostSha256, b"TEST-SW-AUDR|");
        assert!(smallwood_lvcs_open(HostSha256, &state, &row_w, &col_w, &mut tr_m9, Some(5), 1000).is_err());
        assert!(smallwood_lvcs_open(HostSha256, &state, &row_w, &col_w, &mut tr_m9, Some(0), 1000).is_err());
        // M9: tiny work budget returns clean Err without hanging!
        assert!(smallwood_lvcs_open(HostSha256, &state, &row_w, &col_w, &mut tr_m9, None, 1).is_err());

        // Tamper checks (claimed val + rho_nonce PoW bit!)
        let mut tr_bad = FsTranscript::new(HostSha256, b"TEST-SW-AUDR|");
        tr_bad.absorb_slices(b"COM|", &[&state.salt, &state.merkle_root]);
        verify_decs_prefix(&p, &decs_b, &mut tr_bad, &mut sc).unwrap();
        assert!(verify_lvcs_open(
            HostSha256, &p, &state.salt, &state.merkle_root, &row_w, &col_w,
            claimed.add(Kb4::ONE), &mut tr_bad, &tail_b, &mut sc,
        ).is_err());
        let mut bad_tail = tail_b.clone();
        bad_tail[0] ^= 0xff;
        let mut tr_bad2 = FsTranscript::new(HostSha256, b"TEST-SW-AUDR|");
        tr_bad2.absorb_slices(b"COM|", &[&state.salt, &state.merkle_root]);
        verify_decs_prefix(&p, &decs_b, &mut tr_bad2, &mut sc).unwrap();
        assert!(verify_lvcs_open(
            HostSha256, &p, &state.salt, &state.merkle_root, &row_w, &col_w,
            claimed, &mut tr_bad2, &bad_tail, &mut sc,
        ).is_err());
    }

    #[test]
    fn test_redundant_forest_o1_append_unwind_and_zero_indexer_sync() {
        let mut f = RedundantForest::empty();
        let mut client = RedundantForestClient::new();
        let mut leaves = Vec::new();
        let mut snapshots = Vec::new();
        let mut deltas = Vec::new();
        let mut zero_hash_cnt = 0usize;
        let mut one_hash_cnt = 0usize;

        for i in 0u32..5200 {
            let cm = [Kb(i + 1), Kb(i * 3 + 2), Kb(7), Kb(11), Kb(13), Kb(17), Kb(19), Kb(23)];
            if i >= 5130 {
                snapshots.push((f.roots, f.active_base_pos, f.digits, f.sealed_count, f.next_seq));
            }
            let (gp1, delta) = f.append_one(cm).unwrap();
            let (gp2, delta2) = client.try_append(cm).unwrap();
            assert_eq!(gp1, i);
            assert_eq!(gp2, i);
            assert_eq!(delta, delta2);
            if delta.merged_k == 0xFF { zero_hash_cnt += 1; } else { one_hash_cnt += 1; }
            if i >= 5130 {
                // Verify exact serialization roundtrip of ForestUndoDelta
                let mut buf = [0u8; ForestUndoDelta::SERIALIZED_LEN];
                delta.write_to(&mut buf);
                assert_eq!(ForestUndoDelta::read_from(&buf).unwrap(), delta);
                deltas.push(delta);
            }
            leaves.push(cm);
        }
        // ~66.67% 0-hash, ~33.33% 1-hash!
        assert!(zero_hash_cnt > 3400 && one_hash_cnt < 1800, "zero={} one={}", zero_hash_cnt, one_hash_cnt);

        // Zero-indexer recovery from raw leaf commitments ONLY matches bit-for-bit!
        let recovered = RedundantForestClient::from_leaf_commitments(&leaves).unwrap();
        assert_eq!(recovered.state.roots, f.roots);
        assert_eq!(recovered.state.active_base_pos, f.active_base_pos);
        assert_eq!(recovered.state.next_seq, f.next_seq);

        // Reverse-delta unwind across ALL last 70 appends restores EVERY single historical snapshot bit-for-bit!
        let mut unwound = f;
        for step in (0..deltas.len()).rev() {
            unwound.unwind_one(&deltas[step]).unwrap();
            let (exp_r, exp_bp, exp_d, exp_sc, exp_seq) = snapshots[step];
            assert_eq!(unwound.roots, exp_r);
            assert_eq!(unwound.active_base_pos, exp_bp);
            assert_eq!(unwound.digits, exp_d);
            assert_eq!(unwound.sealed_count, exp_sc);
            assert_eq!(unwound.next_seq, exp_seq);
        }
    }

    #[test]
    fn test_imt_256_shard_zero_inspath_2000_random_insertions() {
        // 1. Verify compile-time const SHA-256 IMT constants match HostSha256 bit-for-bit!
        let e0 = HostSha256.hash_slices(&[b"AUDR-IMTE|"]);
        assert_eq!(EMPTY_IMT_NODES[0], e0);
        for k in 1..IMT_DEPTH {
            assert_eq!(
                EMPTY_IMT_NODES[k],
                hash_imt_node(HostSha256, (k - 1) as u8, &EMPTY_IMT_NODES[k - 1], &EMPTY_IMT_NODES[k - 1])
            );
        }
        assert_eq!(IMT_SENTINEL_LEAF, hash_imt_leaf(HostSha256, &[0u8; 32], &[0xFFu8; 32], 0));
        let mut cur = IMT_SENTINEL_LEAF;
        for k in 0..IMT_DEPTH {
            cur = hash_imt_node(HostSha256, k as u8, &cur, &EMPTY_IMT_NODES[k]);
        }
        assert_eq!(IMT_INIT_ROOT, cur);

        // 2. Insert 2,000 pseudorandom out-of-order canonical nullifiers into ONE shard (`ImtShardState` vs `ImtShardClient`)!
        let mut onchain = ImtShardState::empty();
        let mut client = ImtShardClient::new();
        assert_eq!(onchain.root, client.root());
        let mut inserted = Vec::with_capacity(2000);

        for i in 0u32..2000 {
            let d = digest_from_seed(HostSha256, b"IMT-TEST|", &i.to_le_bytes());
            let nf = digest_to_bytes(&d);
            let wit = client.build_witness(&nf).expect("build witness");
            let idx_on = onchain.verify_and_insert(HostSha256, &nf, &wit).expect("onchain insert");
            let idx_cl = client.insert(HostSha256, &nf).expect("client insert");
            assert_eq!(idx_on, i + 1);
            assert_eq!(idx_cl, i + 1);
            assert_eq!(onchain.root, client.root(), "root mismatch at step {}", i + 1);
            assert_eq!(onchain.next_idx, client.next_idx());
            inserted.push(nf);
        }

        // 3. Double-spend & tampered-witness rejection with ZERO state mutation!
        let snap = onchain;
        let dup_nf = inserted[777];
        assert!(client.build_witness(&dup_nf).is_err());
        // Try forging a fake witness with a neighboring leaf for dup_nf -> MUST fail Err(8510) or Err(8512)
        let fresh_nf = digest_to_bytes(&digest_from_seed(HostSha256, b"IMT-TEST|", &99999u32.to_le_bytes()));
        let mut bad_wit = client.build_witness(&fresh_nf).unwrap();
        bad_wit[72] ^= 0x01;
        assert_eq!(onchain.verify_and_insert(HostSha256, &fresh_nf, &bad_wit), Err(8512));
        assert_eq!(onchain, snap, "failed IMT insertion MUST NOT mutate shard state");

        // 4. Test 256-shard router `ImtClient` + synthetic Depth-30 worst-case IMT verification!
        let mut multi = ImtClient::new();
        for i in 0u32..100 {
            let nf = digest_to_bytes(&digest_from_seed(HostSha256, b"IMT-MULTI|", &i.to_le_bytes()));
            let _w = multi.build_witness_and_insert(HostSha256, &nf).unwrap();
            assert!(multi.contains(&nf));
        }
        let (mut deep_shard, deep_wit) = build_synthetic_depth_shard_and_witness(HostSha256, 30);
        assert_eq!(deep_wit.len(), 72 + 30 * 32);
        let deep_nf = digest_to_bytes(&digest_from_seed(HostSha256, b"IMT-DEEP30|", &[1, 2, 3, 4]));
        let idx_deep = deep_shard.verify_and_insert(HostSha256, &deep_nf, &deep_wit).expect("Depth-30 IMT insert");
        assert_eq!(idx_deep, (1u32 << 29) + 1);
    }

    #[test]
    fn test_audren_perfect_zk_all_suites_full_u64_mode3_and_simulator() {
        let alice = AudrenIdentity::from_seed([0x11u8; 32]);
        let bob = AudrenIdentity::from_seed([0x22u8; 32]);
        let usdc_asset = asset_id_from_mint(HostSha256, &[0xAAu8; 32]);
        let sol_asset = asset_id_from_mint(HostSha256, &[0x00u8; 32]);

        let mut forest = RedundantForestClient::new();
        for j in 0u32..27 {
            forest.append([Kb(900 + j); 8]);
        }
        let rho1 = [Kb(101), Kb(102), Kb(103), Kb(104), Kb(105), Kb(106), Kb(107), Kb(108)];
        let cm1 = hash_note_u64(&alice.owner_pk, &rho1, 50_000_000, usdc_asset);
        let gp1 = forest.append(cm1);
        assert_eq!(gp1, 27);

        for j in 0u32..240 {
            forest.append([Kb(1900 + j); 8]);
        }
        let rho2 = [Kb(201), Kb(202), Kb(203), Kb(204), Kb(205), Kb(206), Kb(207), Kb(208)];
        let cm2 = hash_note_u64(&alice.owner_pk, &rho2, 18_500_000, usdc_asset);
        let gp2 = forest.append(cm2);

        // Full u64::MAX whale notes + carry-out (c0=2, c1=2) + carry-in (c0_in=1, c1_in=1) extrema!
        let b = BASE_2_22;
        let rho_c2 = [Kb(501), Kb(502), Kb(503), Kb(504), Kb(505), Kb(506), Kb(507), Kb(508)];
        let amt_c2 = 2 * b * b + 2 * b; // forces BOTH c0_out = 2 AND c1_out = 2!
        let gp_c2 = forest.append(hash_note_u64(&alice.owner_pk, &rho_c2, amt_c2, usdc_asset));

        let rho_max1 = [Kb(601), Kb(602), Kb(603), Kb(604), Kb(605), Kb(606), Kb(607), Kb(608)];
        let gp_max1 = forest.append(hash_note_u64(&alice.owner_pk, &rho_max1, u64::MAX, usdc_asset));

        let rho_max2 = [Kb(701), Kb(702), Kb(703), Kb(704), Kb(705), Kb(706), Kb(707), Kb(708)];
        let gp_max2 = forest.append(hash_note_u64(&alice.owner_pk, &rho_max2, u64::MAX, usdc_asset));

        // Brand-new leaf at height == 0 (unmerged level-0 peak!)
        let rho_h0 = [Kb(801), Kb(802), Kb(803), Kb(804), Kb(805), Kb(806), Kb(807), Kb(808)];
        let gp_h0 = forest.append(hash_note_u64(&alice.owner_pk, &rho_h0, 12_000_000, usdc_asset));
        let (_, h_gp1, _) = forest.find_peak_for(gp1).unwrap();
        let (_, h_gp0, _) = forest.find_peak_for(gp_h0).unwrap();
        assert!(h_gp1 >= 3, "gp1 must have merged to height >= 3, got {}", h_gp1);
        assert_eq!(h_gp0, 0, "gp_h0 must sit at height 0 (unmerged leaf!)");

        let mut sc = Box::new(AudrenVerifyScratch::zeroed());
        let f_roots = forest.forest_roots();
        let f_bp = forest.forest_base_pos();

        // 1. Test BOTH ZERO-CONJECTURE SUITES (`SUITE_1IN_UNION = 1` + `SUITE_2IN_UNION = 3`)!
        assert!(suite_params(2).is_err(), "compact suite 2 MUST be compiled out");
        assert!(suite_params(4).is_err(), "compact suite 4 MUST be compiled out");
        for &suite_id in &[SUITE_1IN_UNION, SUITE_2IN_UNION] {
            let (sw_p, n_halves) = suite_params(suite_id).unwrap();
            let is_2in = n_halves == 2;
            let (pub_tot, chg_amt, bob_amt, has_chg, has_bob) = if !is_2in {
                (10_000u64, 19_990_000u64, 30_000_000u64, true, true)
            } else {
                (0u64, 40_000_000u64, 28_500_000u64, true, true)
            };
            let mut wit = AudrenSpendWitness {
                suite_id,
                domain_ctx: b"TX-DOMAIN-BIND-AUDR".to_vec(),
                forest_roots: f_roots,
                forest_base_pos: f_bp,
                in1: forest.witness_for(alice.spend_sk, alice.nk(), rho1, 50_000_000, usdc_asset, gp1),
                in2: if is_2in {
                    Some(forest.witness_for(alice.spend_sk, alice.nk(), rho2, 18_500_000, usdc_asset, gp2))
                } else {
                    None
                },
                chg_owner_pk: alice.owner_pk,
                chg_rho: [Kb(301), Kb(302), Kb(303), Kb(304), Kb(305), Kb(306), Kb(307), Kb(308)],
                chg_amount: chg_amt,
                has_chg,
                bob_owner_pk: bob.owner_pk,
                bob_rho: [Kb(401), Kb(402), Kb(403), Kb(404), Kb(405), Kb(406), Kb(407), Kb(408)],
                bob_amount: bob_amt,
                has_bob,
                pub_total: pub_tot,
                pub_asset: if pub_tot > 0 { usdc_asset } else { [Kb::ZERO; 2] },
                rng_seed: [0u8; 32],
                target_auth_cap: None,
            };
            let t0 = std::time::Instant::now();
            let (proof, pub_c) = prove_audren_proof_random(HostSha256, &mut wit).expect("prove_audren_proof_random");
            let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;

            let pub_in = AudrenPublicInputs {
                suite_id,
                domain_ctx: &wit.domain_ctx,
                forest_roots: &wit.forest_roots,
                forest_base_pos: &wit.forest_base_pos,
                nf1: pub_c.nf1,
                nf2: pub_c.nf2,
                cm_chg: pub_c.cm_chg,
                has_chg,
                cm_bob: pub_c.cm_bob,
                has_bob,
                pub_total: pub_tot,
                pub_asset: wit.pub_asset,
            };
            let t1_v = std::time::Instant::now();
            verify_audren_proof(HostSha256, &pub_in, &proof, &mut sc).expect("verify_audren_proof MUST PASS");
            let ver_ms = t1_v.elapsed().as_secs_f64() * 1000.0;

            // Verify 2-stage resumable Stage 1 + Stage 2 equivalence on BOTH suites!
            let ckpt = verify_audren_stage1(HostSha256, &pub_in, &proof, &mut sc)
                .expect("verify_audren_stage1 MUST PASS");
            let rw_copy = sc.row_weights[..sw_p.data_rows].to_vec();
            let cw_copy = sc.col_weights[..sw_p.row_len].to_vec();
            let mut sc2 = Box::new(AudrenVerifyScratch::zeroed());
            verify_audren_stage2(HostSha256, &ckpt, &rw_copy, &cw_copy, &proof, &mut sc2)
                .expect("verify_audren_stage2 MUST PASS");

            let max_b = audren_max_proof_len(suite_id);
            println!(
                "Audren PERFECT-ZK suite={} | gkr_kb4={} pow={}B | proof={} B (max={} B) | prove={:.1} ms | verify={:.2} ms",
                suite_id,
                gkr_kb4_count(n_halves, sw_p.b_col),
                gkr_pow_bytes(n_halves, sw_p.b_col),
                proof.len(),
                max_b,
                prove_ms,
                ver_ms
            );
            assert!(proof.len() <= max_b);

            // H4 PERFECT-ZK SIMULATOR CHECK
            let sim_gkr = simulate_zk_gkr_transcript(HostSha256, &pub_in, &[0xA5u8; 32])
                .expect("PPT Perfect-ZK Simulator MUST pass all 5 verifier stages!");
            assert_eq!(sim_gkr.len(), gkr_kb4_count(n_halves, sw_p.b_col));

            // RED-TEAM NEGATIVES
            let mut bad_pub = pub_in;
            bad_pub.domain_ctx = b"TAMPERED-RELAYER";
            assert!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc).is_err());

            let (slot1, _, _) = forest.find_peak_for(gp1).unwrap();
            let mut bad_roots = wit.forest_roots;
            bad_roots[slot1 as usize][0] = bad_roots[slot1 as usize][0].add(Kb::ONE);
            bad_pub = pub_in;
            bad_pub.forest_roots = &bad_roots;
            assert!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc).is_err());

            let mut bad_bp = wit.forest_base_pos;
            bad_bp[slot1 as usize] = bad_bp[slot1 as usize].wrapping_add(1);
            bad_pub = pub_in;
            bad_pub.forest_base_pos = &bad_bp;
            assert!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc).is_err());

            bad_pub = pub_in;
            bad_pub.pub_total = pub_tot + 1;
            assert!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc).is_err());

            if pub_tot > 0 {
                bad_pub = pub_in;
                bad_pub.pub_asset = sol_asset;
                assert!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc).is_err());
            } else {
                bad_pub = pub_in;
                bad_pub.pub_asset = usdc_asset;
                assert!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc).is_err());
            }

            let pow_off = 48 + sw_p.decs_bytes_len() + crate::field::packed31_len(gkr_kb4_count(n_halves, sw_p.b_col) * 4);
            let mut bad_pow = proof.clone();
            bad_pow[pow_off] ^= 0x01;
            assert!(verify_audren_proof(HostSha256, &pub_in, &bad_pow, &mut sc).is_err());

            let mut bad_pf = proof.clone();
            bad_pf[60] ^= 0x01;
            assert!(verify_audren_proof(HostSha256, &pub_in, &bad_pf, &mut sc).is_err());
        }

        // 2. Spend HEIGHT-0 leaf + verify Mode 3 Proof Permissions (`1-in` AND `2-in` zero-conjecture sum + expiry + scope)!
        {
            let wit = AudrenSpendWitness {
                suite_id: SUITE_1IN_UNION,
                domain_ctx: b"HEIGHT-0-UNMERGED".to_vec(),
                forest_roots: f_roots,
                forest_base_pos: f_bp,
                in1: forest.witness_for(alice.spend_sk, alice.nk(), rho_h0, 12_000_000, usdc_asset, gp_h0),
                in2: None,
                chg_owner_pk: [Kb::ZERO; 8],
                chg_rho: [Kb::ZERO; 8],
                chg_amount: 0,
                has_chg: false,
                bob_owner_pk: bob.owner_pk,
                bob_rho: [Kb(411); 8],
                bob_amount: 12_000_000,
                has_bob: true,
                pub_total: 0,
                pub_asset: [Kb::ZERO; 2],
                rng_seed: [0x51u8; 32],
                target_auth_cap: None,
            };
            let (pf, pc) = prove_audren_proof(HostSha256, &wit).expect("height-0 prove");
            assert_eq!(pc.cm_chg, ZERO_NOTE_DIGEST);
            let pi = AudrenPublicInputs {
                suite_id: SUITE_1IN_UNION, domain_ctx: &wit.domain_ctx, forest_roots: &wit.forest_roots,
                forest_base_pos: &wit.forest_base_pos,
                nf1: pc.nf1, nf2: pc.nf2, cm_chg: pc.cm_chg, has_chg: false, cm_bob: pc.cm_bob, has_bob: true,
                pub_total: 0, pub_asset: [Kb::ZERO; 2],
            };
            verify_audren_proof(HostSha256, &pi, &pf, &mut sc).expect("height-0 verify");

            // Mode 3 `1-in` Proof Permission (zero-conjecture SUITE_1IN_UNION!)
            let prog = [0xABu8; 32];
            let verifier_id = [0x99u8; 32];
            let chal = [0xCDu8; 32];
            let (m3_pf, m3_nf1, m3_nf2, m3_rem) = prove_mode3_permission(
                HostSha256, SUITE_1IN_UNION, &prog, 0, f_roots, f_bp,
                forest.witness_for(alice.spend_sk, alice.nk(), rho_h0, 12_000_000, usdc_asset, gp_h0),
                None,
                10_000_000, 50_000, &verifier_id, 7, &chal, [0x77u8; 32],
            ).expect("mode3 1-in prove");
            verify_mode3_permission(
                HostSha256, SUITE_1IN_UNION, &prog, 0, &f_roots, &f_bp,
                m3_nf1, m3_nf2, m3_rem, 10_000_000, usdc_asset, 50_000, 49_999,
                &verifier_id, 7, &chal, &m3_pf, &mut sc,
            ).expect("mode3 1-in verify");
            // Expired slot OR wrong scope OR higher threshold MUST fail!
            assert!(verify_mode3_permission(
                HostSha256, SUITE_1IN_UNION, &prog, 0, &f_roots, &f_bp,
                m3_nf1, m3_nf2, m3_rem, 10_000_000, usdc_asset, 50_000, 50_001,
                &verifier_id, 7, &chal, &m3_pf, &mut sc,
            ).is_err());
            assert!(verify_mode3_permission(
                HostSha256, SUITE_1IN_UNION, &prog, 0, &f_roots, &f_bp,
                m3_nf1, m3_nf2, m3_rem, 10_000_000, usdc_asset, 50_000, 49_999,
                &verifier_id, 8, &chal, &m3_pf, &mut sc,
            ).is_err());

            // Mode 3 `2-in` Sum Proof Permission (zero-conjecture SUITE_2IN_UNION: `50M + 18.5M = 68.5M >= 60M`)!
            let (m3_2pf, m3_2nf1, m3_2nf2, m3_2rem) = prove_mode3_permission(
                HostSha256, SUITE_2IN_UNION, &prog, 0, f_roots, f_bp,
                forest.witness_for(alice.spend_sk, alice.nk(), rho1, 50_000_000, usdc_asset, gp1),
                Some(forest.witness_for(alice.spend_sk, alice.nk(), rho2, 18_500_000, usdc_asset, gp2)),
                60_000_000, 50_000, &verifier_id, 9, &chal, [0x78u8; 32],
            ).expect("mode3 2-in prove");
            verify_mode3_permission(
                HostSha256, SUITE_2IN_UNION, &prog, 0, &f_roots, &f_bp,
                m3_2nf1, m3_2nf2, m3_2rem, 60_000_000, usdc_asset, 50_000, 49_000,
                &verifier_id, 9, &chal, &m3_2pf, &mut sc,
            ).expect("mode3 2-in verify");
        }

        // 3. Synthetic SEALED HEIGHT-11 subtree (`slot = 0, height = 11`) test!
        {
            let rho_h11 = [Kb(911); 8];
            let cm_h11 = hash_note_u64(&alice.owner_pk, &rho_h11, 99_000_000, usdc_asset);
            let mut cur = cm_h11;
            let mut sibs = [[[Kb::ZERO; 8]; 3]; 11];
            let local_path = 0x1A_2B3Cu32;
            for k in 0..11 {
                let ch_slot = ((local_path >> (2 * k)) & 3) as usize;
                let mut ch = [[Kb::ZERO; 8]; 4];
                let mut si = 0;
                for c in 0..4 {
                    if c == ch_slot {
                        ch[c] = cur;
                    } else {
                        let sd = [Kb((k * 10 + c + 7) as u32); 8];
                        sibs[k][si] = sd;
                        ch[c] = sd;
                        si += 1;
                    }
                }
                cur = crate::poseidon2::hash_merkle_4ary(k, &ch[0], &ch[1], &ch[2], &ch[3]);
            }
            let mut r11 = f_roots;
            let mut bp11 = f_bp;
            r11[0] = cur;
            bp11[0] = 0;
            let wit = AudrenSpendWitness {
                suite_id: SUITE_1IN_UNION,
                domain_ctx: b"HEIGHT-11-SEALED".to_vec(),
                forest_roots: r11,
                forest_base_pos: bp11,
                in1: crate::gkr::prover::AudrenInputWitness {
                    spend_sk: alice.spend_sk,
                    nk: alice.nk(),
                    rho: rho_h11,
                    amount: 99_000_000,
                    asset_id: usdc_asset,
                    slot: 0,
                    height: 11,
                    base_pos: 0,
                    local_path,
                    siblings: sibs,
                },
                in2: None,
                chg_owner_pk: alice.owner_pk,
                chg_rho: [Kb(912); 8],
                chg_amount: 49_000_000,
                has_chg: true,
                bob_owner_pk: [Kb::ZERO; 8],
                bob_rho: [Kb::ZERO; 8],
                bob_amount: 0,
                has_bob: false,
                pub_total: 50_000_000,
                pub_asset: usdc_asset,
                rng_seed: [0x61u8; 32],
                target_auth_cap: None,
            };
            let (pf, pc) = prove_audren_proof(HostSha256, &wit).expect("height-11 sealed prove");
            let pi = AudrenPublicInputs {
                suite_id: SUITE_1IN_UNION, domain_ctx: &wit.domain_ctx, forest_roots: &wit.forest_roots,
                forest_base_pos: &wit.forest_base_pos,
                nf1: pc.nf1, nf2: pc.nf2, cm_chg: pc.cm_chg, has_chg: true, cm_bob: pc.cm_bob, has_bob: false,
                pub_total: 50_000_000, pub_asset: usdc_asset,
            };
            verify_audren_proof(HostSha256, &pi, &pf, &mut sc).expect("height-11 sealed verify");
        }

        // 4. Full 64-bit `u64::MAX` whale & carry extrema (`c0_out=2, c1_out=2` AND `u64::MAX + u64::MAX` -> `c0_in=1, c1_in=1`!)
        {
            let wit = AudrenSpendWitness {
                suite_id: SUITE_1IN_UNION,
                domain_ctx: b"CARRY-OUT-2-2".to_vec(),
                forest_roots: f_roots,
                forest_base_pos: f_bp,
                in1: forest.witness_for(alice.spend_sk, alice.nk(), rho_c2, amt_c2, usdc_asset, gp_c2),
                in2: None,
                chg_owner_pk: alice.owner_pk,
                chg_rho: [Kb(511); 8],
                chg_amount: (b - 1) * b + (b - 1),
                has_chg: true,
                bob_owner_pk: bob.owner_pk,
                bob_rho: [Kb(522); 8],
                bob_amount: (b - 1) * b + (b - 1),
                has_bob: true,
                pub_total: 2 * b + 2,
                pub_asset: usdc_asset,
                rng_seed: [0x52u8; 32],
                target_auth_cap: None,
            };
            let (pf, pc) = prove_audren_proof(HostSha256, &wit).expect("carry_out=2,2 prove");
            let pi = AudrenPublicInputs {
                suite_id: SUITE_1IN_UNION, domain_ctx: &wit.domain_ctx, forest_roots: &wit.forest_roots,
                forest_base_pos: &wit.forest_base_pos,
                nf1: pc.nf1, nf2: pc.nf2, cm_chg: pc.cm_chg, has_chg: true, cm_bob: pc.cm_bob, has_bob: true,
                pub_total: 2 * b + 2, pub_asset: usdc_asset,
            };
            verify_audren_proof(HostSha256, &pi, &pf, &mut sc).expect("carry_out=2,2 verify");
        }
        {
            // Ultimate 64-bit stress: `u64::MAX + u64::MAX` (`2^65 - 2`) on zero-conjecture `SUITE_2IN_UNION`!
            let chg_a = u64::MAX - 100;
            let bob_a = u64::MAX - 200;
            let pub_a = 300u64;
            assert_eq!(chg_a as u128 + bob_a as u128 + pub_a as u128, u64::MAX as u128 * 2);
            let wit = AudrenSpendWitness {
                suite_id: SUITE_2IN_UNION,
                domain_ctx: b"U64-MAX-2IN-WHALE".to_vec(),
                forest_roots: f_roots,
                forest_base_pos: f_bp,
                in1: forest.witness_for(alice.spend_sk, alice.nk(), rho_max1, u64::MAX, usdc_asset, gp_max1),
                in2: Some(forest.witness_for(alice.spend_sk, alice.nk(), rho_max2, u64::MAX, usdc_asset, gp_max2)),
                chg_owner_pk: alice.owner_pk,
                chg_rho: [Kb(611); 8],
                chg_amount: chg_a,
                has_chg: true,
                bob_owner_pk: bob.owner_pk,
                bob_rho: [Kb(622); 8],
                bob_amount: bob_a,
                has_bob: true,
                pub_total: pub_a,
                pub_asset: usdc_asset,
                rng_seed: [0x53u8; 32],
                target_auth_cap: None,
            };
            let (pf, pc) = prove_audren_proof(HostSha256, &wit).expect("u64::MAX 2-in prove");
            let pi = AudrenPublicInputs {
                suite_id: SUITE_2IN_UNION, domain_ctx: &wit.domain_ctx, forest_roots: &wit.forest_roots,
                forest_base_pos: &wit.forest_base_pos,
                nf1: pc.nf1, nf2: pc.nf2, cm_chg: pc.cm_chg, has_chg: true, cm_bob: pc.cm_bob, has_bob: true,
                pub_total: pub_a, pub_asset: usdc_asset,
            };
            verify_audren_proof(HostSha256, &pi, &pf, &mut sc).expect("u64::MAX 2-in verify");
        }

        // 5. M6 + M9: Reject duplicate input positions and impossible `target_auth_cap` BEFORE commitment!
        {
            let dup_wit = AudrenSpendWitness {
                suite_id: SUITE_2IN_UNION,
                domain_ctx: b"DUP-POS".to_vec(),
                forest_roots: f_roots,
                forest_base_pos: f_bp,
                in1: forest.witness_for(alice.spend_sk, alice.nk(), rho1, 50_000_000, usdc_asset, gp1),
                in2: Some(forest.witness_for(alice.spend_sk, alice.nk(), rho1, 50_000_000, usdc_asset, gp1)),
                chg_owner_pk: alice.owner_pk,
                chg_rho: [Kb(301); 8],
                chg_amount: 100_000_000,
                has_chg: true,
                bob_owner_pk: [Kb::ZERO; 8],
                bob_rho: [Kb::ZERO; 8],
                bob_amount: 0,
                has_bob: false,
                pub_total: 0,
                pub_asset: [Kb::ZERO; 2],
                rng_seed: [0x54u8; 32],
                target_auth_cap: None,
            };
            assert!(prove_audren_proof(HostSha256, &dup_wit).is_err(), "duplicate input position MUST fail");

            let bad_cap_wit = AudrenSpendWitness {
                suite_id: SUITE_1IN_UNION,
                domain_ctx: b"BAD-CAP".to_vec(),
                forest_roots: f_roots,
                forest_base_pos: f_bp,
                in1: forest.witness_for(alice.spend_sk, alice.nk(), rho1, 50_000_000, usdc_asset, gp1),
                in2: None,
                chg_owner_pk: [Kb::ZERO; 8],
                chg_rho: [Kb::ZERO; 8],
                chg_amount: 0,
                has_chg: false,
                bob_owner_pk: [Kb::ZERO; 8],
                bob_rho: [Kb::ZERO; 8],
                bob_amount: 0,
                has_bob: false,
                pub_total: 50_000_000,
                pub_asset: usdc_asset,
                rng_seed: [0x55u8; 32],
                target_auth_cap: Some(10),
            };
            assert!(prove_audren_proof_with_budget(HostSha256, &bad_cap_wit, 1000).is_err());
        }
    }

    #[test]
    fn test_pq_spending_card_wots_plus_1024_taps_and_cold_reclaim() {
        let card_seed = [0x99u8; 32];
        let rec_seed = [0x77u8; 32];
        let mint = [0x55u8; 32];
        let cold_dest = [0x88u8; 32];
        // N-6: Derive config- & recovery-seed-bound unique `card_id`!
        let card_id = derive_card_id(HostSha256, &card_seed, &rec_seed, &[0x42u8; 32], 1, &mint, &cold_dest, 10_000);
        let card_id_diff_cfg = derive_card_id(HostSha256, &card_seed, &rec_seed, &[0x42u8; 32], 1, &mint, &cold_dest, 20_000);
        let card_id_diff_rec = derive_card_id(HostSha256, &card_seed, &[0x78u8; 32], &[0x42u8; 32], 1, &mint, &cold_dest, 10_000);
        assert_ne!(card_id, card_id_diff_cfg, "N-6: distinct configs MUST derive distinct card_id!");
        assert_ne!(card_id, card_id_diff_rec, "N-6: distinct recovery seeds MUST derive distinct card_id!");
        let mut card = PqSpendingCard::new(HostSha256, card_seed, rec_seed, card_id);
        let cfg_hash = compute_card_config_hash(
            HostSha256, 1, &mint, &card.root, &card.recovery_root, &cold_dest, 10_000,
        );
        let card_pda = HostSha256.hash_slices(&[b"MOCK-PDA|", &card_id, &cfg_hash]);
        let rcpt = [0x11u8; 32];
        let rel = [0x22u8; 32];
        let expiry = 500_000u64;

        // 1. N-1: `sign_tap_persisted` aborts BEFORE releasing signature if durable persist fails!
        assert!(card.sign_tap_persisted(
            HostSha256, &card_pda, 0, &rcpt, &rel, 1_000, 0, 0, expiry, [0u8; 16],
            |_n| -> Result<(), &'static str> { Err("disk full") },
        ).is_err());
        assert_eq!(card.next_tap(), 0, "failed persist must not advance counter");
        let mut persisted_counter = 0u16;
        let sig0 = card.sign_tap_persisted(
            HostSha256, &card_pda, 0, &rcpt, &rel, 3_500_000, 10_000, 0, expiry, [0u8; 16],
            |new_next| -> Result<(), ()> { persisted_counter = new_next; Ok(()) },
        ).unwrap();
        assert_eq!(persisted_counter, 1);
        verify_card_sig(HostSha256, &card_id, &card_pda, &card.root, 0, expiry, &rcpt, &rel, 3_500_000, 10_000, 0, &sig0).expect("tap 0");

        // Restore signer after simulated app restart using `from_persisted_state` -> CANNOT reuse leaf 0!
        let mut card = PqSpendingCard::from_persisted_state(HostSha256, card_seed, rec_seed, card_id, persisted_counter);
        assert!(card.sign_tap_at(HostSha256, &card_pda, 0, &rcpt, &rel, 1, 0, 0, expiry, [0; 16]).is_err());

        // Sequential stateful `sign_tap` (1) + monotonic skip-forward `sign_tap_at` (7, 511, 1023)
        for (i, target_tap) in [1u16, 7, 511, 1023].iter().enumerate() {
            let (tap, sig) = if i == 0 {
                card.sign_tap(HostSha256, &card_pda, &rcpt, &rel, 3_500_000, 10_000, 0, expiry, [*target_tap as u8; 16]).unwrap()
            } else {
                let s = card.sign_tap_at(HostSha256, &card_pda, *target_tap, &rcpt, &rel, 3_500_000, 10_000, 0, expiry, [*target_tap as u8; 16]).unwrap();
                (*target_tap, s)
            };
            assert_eq!(tap, *target_tap);
            verify_card_sig(HostSha256, &card_id, &card_pda, &card.root, tap, expiry, &rcpt, &rel, 3_500_000, 10_000, 0, &sig).expect("card sig");
            assert!(verify_card_sig(HostSha256, &card_id, &card_pda, &card.root, tap, expiry, &rcpt, &rel, 3_500_001, 10_000, 0, &sig).is_err());
            assert!(verify_card_sig(HostSha256, &card_id, &card_pda, &card.root, tap, expiry + 1, &rcpt, &rel, 3_500_000, 10_000, 0, &sig).is_err());
            assert!(verify_card_sig(HostSha256, &card_id, &card_pda, &card.root, tap ^ 1, expiry, &rcpt, &rel, 3_500_000, 10_000, 0, &sig).is_err());
            assert!(verify_card_sig(HostSha256, &card_id, &card_id, &card.root, tap, expiry, &rcpt, &rel, 3_500_000, 10_000, 0, &sig).is_err());
            let mut bad_sig = sig;
            bad_sig[100] ^= 0x01;
            assert!(verify_card_sig(HostSha256, &card_id, &card_pda, &card.root, tap, expiry, &rcpt, &rel, 3_500_000, 10_000, 0, &bad_sig).is_err());
        }
        assert!(card.sign_tap_at(HostSha256, &card_pda, 7, &rcpt, &rel, 1_000, 0, 0, expiry, [0; 16]).is_err());
        assert!(card.sign_tap(HostSha256, &card_pda, &rcpt, &rel, 1_000, 0, 0, expiry, [0; 16]).is_err());

        // 2. N-1: 100% Deterministic Stateless Cold-Seed Lost-Phone Recovery (`576 B`)!
        // Rebuilding from seed on a brand-new device produces the BIT-FOR-BIT IDENTICAL signature (ZERO OTS reuse possible!).
        let rec_sig_1 = card.sign_reclaim(HostSha256, &card_pda, &cold_dest);
        let cold_rebuilt = PqSpendingCard::new(HostSha256, card_seed, rec_seed, card_id);
        let rec_sig_2 = cold_rebuilt.sign_reclaim(HostSha256, &card_pda, &cold_dest);
        assert_eq!(rec_sig_1, rec_sig_2, "N-1: stateless seed restore MUST produce identical reclaim sig!");
        verify_card_reclaim_sig(HostSha256, &card_id, &card_pda, &card.recovery_root, &cold_dest, &rec_sig_1).expect("cold reclaim sig");
        assert!(verify_card_reclaim_sig(HostSha256, &card_id, &card_pda, &card.recovery_root, &rcpt, &rec_sig_1).is_err());
        assert!(verify_card_reclaim_sig(HostSha256, &card_id, &card_pda, &card.root, &cold_dest, &rec_sig_1).is_err());
    }

    #[test]
    fn test_pq_wallet_3tier_keys_xwing_channels_inv_ref_receipts_and_defi_ephem() {
        let alice = AudrenIdentity::from_seed([0x31u8; 32]);
        let bob = AudrenIdentity::from_seed([0x41u8; 32]);
        let bob_addr = bob.public_address();
        let usdc = asset_id_from_mint(HostSha256, &[0xBBu8; 32]);
        let sol = asset_id_from_mint(HostSha256, &[0x00u8; 32]);
        let inv_order: [u8; INV_REF_LEN] = *b"INV-2026-42";

        // 0. Strict 3-Tier Key Hierarchy: serialization roundtrip of FVK (`192 B`) & IVK (`128 B`)!
        let bob_fvk_bytes = bob.fvk.to_bytes();
        let bob_fvk = FullViewingKey::from_bytes(&bob_fvk_bytes).expect("fvk roundtrip");
        assert_eq!(bob_fvk.owner_pk, bob.owner_pk);
        assert_eq!(bob_fvk.nk, bob.nk());
        let bob_ivk_bytes = bob.export_ivk().to_bytes();
        let bob_ivk = IncomingViewingKey::from_bytes(&bob_ivk_bytes).expect("ivk roundtrip");
        assert_eq!(bob_ivk.owner_pk, bob.owner_pk);
        assert_eq!(bob_ivk.xwing_pk, bob_addr.xwing_pk);
        let bob_scanner = bob_ivk.build_xwing_scanner();

        // 1. IETF Hybrid X-Wing (`1,166 B` w/ 88-bit `inv_ref`) -> read-only IVK `XWingScanner` recovers Note + inv_ref + ContactChannel!
        let (rxw, cmxw, mxw, mut alice_ch) =
            send_stealth_xwing_random(&bob_addr.owner_pk, &bob_addr.xwing_pk, 87_654_321, usdc, inv_order).unwrap();
        let (dxw, mut bob_ch) = bob_scanner.scan_mail(&mxw, Some(&cmxw)).expect("bob ivk scanner");
        assert_eq!(dxw.rho, rxw);
        assert_eq!(dxw.amount, 87_654_321);
        assert_eq!(dxw.inv_ref, inv_order);
        let (dxw2, bob_ch_cold) = receive_stealth_xwing(&bob_ivk, &mxw, Some(&cmxw)).expect("bob ivk helper");
        assert_eq!(dxw2.inv_ref, inv_order);
        assert!(receive_stealth_xwing_identity(&alice, &mxw, Some(&cmxw)).is_none());

        // Per-payment cryptographic `PaymentReceipt` verification against on-chain leaf commitment!
        let rcpt = PaymentReceipt {
            epoch: 0,
            global_pos: 42,
            owner_pk: bob.owner_pk,
            rho: rxw,
            amount: 87_654_321,
            asset_id: usdc,
            inv_ref: inv_order,
        };
        assert!(rcpt.verify_against_leaf(&cmxw));
        let mut bad_rcpt = rcpt.clone();
        bad_rcpt.amount += 1;
        assert!(!bad_rcpt.verify_against_leaf(&cmxw));

        // 2. M-6 + L-8: Random-nonce direction-separated Contact Channel (`55 B` repeat memos + 88-bit `inv_ref` + 24-bit view tags!)
        for i in 0u64..10 {
            let amt = 1_000_000 + i * 555_555;
            let mut ref_i = [0u8; INV_REF_LEN];
            ref_i[0..8].copy_from_slice(&i.to_le_bytes());
            let (rc, cmc, vt, memo) = alice_ch.seal_payment_random(CH_DIR_INIT_TO_RESP, amt, usdc, ref_i).unwrap();
            let dc = bob_ch.open_payment(CH_DIR_INIT_TO_RESP, &vt, &memo, Some(&cmc)).expect("channel repeat");
            assert_eq!(dc.rho, rc);
            assert_eq!(dc.amount, amt);
            assert_eq!(dc.inv_ref, ref_i);
            // Non-zero direction tag OR wrong view tag MUST reject instantly!
            assert!(bob_ch.open_payment(1, &vt, &memo, Some(&cmc)).is_none());
            let bad_vt = [vt[0] ^ 1, vt[1], vt[2]];
            assert!(bob_ch.open_payment(CH_DIR_INIT_TO_RESP, &bad_vt, &memo, Some(&cmc)).is_none());
        }
        // Forward-secure rotation across 5 epochs: unrotated `open_payment` rejects, while `open_payment_any_epoch`
        // cold-recovers directly from the initial X-Wing handshake (`rot_epoch = 0 -> 5`)!
        for _ in 0..5 {
            alice_ch.rotate();
        }
        let (rc_rot, cmc_rot, vt_rot, memo_rot) =
            alice_ch.seal_payment_random(CH_DIR_INIT_TO_RESP, 42_000_000, sol, inv_order).unwrap();
        assert!(bob_ch.open_payment(CH_DIR_INIT_TO_RESP, &vt_rot, &memo_rot, Some(&cmc_rot)).is_none());
        let (matched_ep, dc_cold) = bob_ch_cold
            .open_payment_any_epoch(CH_DIR_INIT_TO_RESP, &vt_rot, &memo_rot, 8, Some(&cmc_rot))
            .expect("L-8 cold scan across 5 rotated epochs MUST succeed!");
        assert_eq!(matched_ep, 5);
        assert_eq!(dc_cold.rho, rc_rot);
        assert_eq!(dc_cold.amount, 42_000_000);
        assert_eq!(dc_cold.inv_ref, inv_order);
        for _ in 0..5 {
            bob_ch.rotate();
        }
        let dc_rot = bob_ch.open_payment(CH_DIR_INIT_TO_RESP, &vt_rot, &memo_rot, Some(&cmc_rot)).expect("rotated channel");
        assert_eq!(dc_rot.rho, rc_rot);

        // 3. `55 B` Self-Backup via watch-only `FullViewingKey` (zero `spend_sk`!) + 24-bit view tag + full `u64::MAX`!
        let alice_fvk = alice.export_fvk();
        let (rs, cms, vts, bkps) = alice_fvk.seal_self_backup_random(MAX_NOTE_AMOUNT, usdc, inv_order).unwrap();
        let ds = alice_fvk.open_self_backup(&vts, &bkps, Some(&cms)).expect("random self fvk");
        assert_eq!(ds.rho, rs);
        assert_eq!(ds.amount, MAX_NOTE_AMOUNT);
        assert_eq!(ds.inv_ref, inv_order);
        assert!(alice_fvk.open_self_backup(&[vts[0] ^ 1, vts[1], vts[2]], &bkps, Some(&cms)).is_none());
        assert!(bob_fvk.open_self_backup(&vts, &bkps, Some(&cms)).is_none());
        assert!(send_stealth_xwing_deterministic(&bob_addr.owner_pk, &bob_addr.xwing_pk, 1_000, [Kb(KB_P), Kb::ZERO], [0u8; INV_REF_LEN], [0x22; 64]).is_err());
        assert!(hash_nullifier_checked(&bob.nk(), &rs, 1u32 << 30).is_err());

        // 4. Unlinkable Ephemeral DeFi Keys + Cold Recovery + Watch-Only FVK Recovery!
        let b_rand = alice.derive_defi_ephemeral_random().unwrap();
        assert_ne!(b_rand.ephem_pk, alice.owner_pk);
        let defi_nonce = [0xDEu8; 12];
        let b = alice.derive_defi_ephemeral(defi_nonce).unwrap();
        assert_ne!(b.ephem_pk, alice.owner_pk, "DeFi key MUST be unlinkable from static owner_pk!");
        let dst_amt = 12_345_678_901u64;
        let (v0, v1, v2) = amount_to_limbs(dst_amt);
        let dst_cm = hash_note(&b.ephem_pk, &b.dst_rho, v0, v1, v2, sol);
        let mut raw_pt = [0u8; 16];
        raw_pt[0..8].copy_from_slice(&dst_amt.to_le_bytes());
        raw_pt[8..12].copy_from_slice(&sol[0].0.to_le_bytes());
        raw_pt[12..16].copy_from_slice(&sol[1].0.to_le_bytes());
        let mut dyn_memo = [0u8; DEFI_MEMO_LEN];
        dyn_memo[0..12].copy_from_slice(&defi_nonce);
        for i in 0..16 {
            dyn_memo[12 + i] = raw_pt[i] ^ b.mask_dst[i];
        }
        // Full cold recovery (recovers BOTH ephem_spend_sk AND ephem_nk)
        let rec = alice.open_defi_dyn_memo(false, &b.view_tag_dst, &dyn_memo, &dst_cm)
            .expect("cold recover DeFi dst note");
        assert_eq!(rec.amount, dst_amt);
        assert_eq!(rec.asset_id, sol);
        assert_eq!(rec.rho, b.dst_rho);
        assert_eq!(rec.ephem_spend_sk, Some(b.ephem_sk));
        assert_eq!(rec.ephem_nk, Some(b.ephem_nk));
        // Watch-only FVK recovery (zero spend_sk, recovers amount/asset/rho/ephem_nk for spentness!)
        let rec_wo = alice_fvk.open_defi_dyn_memo_watch_only(false, &b.view_tag_dst, &dyn_memo, dst_cm)
            .expect("watch-only FVK recover DeFi dst note");
        assert_eq!(rec_wo.amount, dst_amt);
        assert_eq!(rec_wo.asset_id, sol);
        assert_eq!(rec_wo.rho, b.dst_rho);
        assert_eq!(rec_wo.ephem_spend_sk, None);
        assert_eq!(rec_wo.ephem_nk, Some(b.ephem_nk));
        assert!(bob.open_defi_dyn_memo(false, &b.view_tag_dst, &dyn_memo, &dst_cm).is_none());
        let mut bad_memo = dyn_memo;
        bad_memo[12] ^= 1;
        assert!(alice.open_defi_dyn_memo(false, &b.view_tag_dst, &bad_memo, &dst_cm).is_none());

        // Nullifier computed purely via `FullViewingKey` matches `hash_nullifier(nk, rho, pos)` bit-for-bit!
        let nf_pos0 = bob_fvk.compute_nullifier(&rs, 42).unwrap();
        let nf_pos1 = bob_fvk.compute_nullifier(&rs, 43).unwrap();
        assert_eq!(nf_pos0, hash_nullifier(&bob.nk(), &rs, 42));
        assert_ne!(nf_pos0, nf_pos1);
        assert_eq!(hash_pk(&bob.spend_sk, &bob.nk()), bob.owner_pk);
    }
}
