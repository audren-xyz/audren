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

/// Fill `dst` with cryptographic OS entropy.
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
        card_pq::{
            open_card_number, seal_card_number, verify_card_reclaim_sig, verify_card_sig, verify_card_swap_sig, CardSignError,
            CardSwap, CardTap, CardTerms, PqSpendingCard,
        },
        derive_asset_id, digest_from_seed,
        forest::RedundantForestClient,
        imt::{
            build_synthetic_depth_shard_and_witness, hash_imt_leaf, hash_imt_node, imt_shard_of, imt_witness_len_at,
            ImtClient, ImtShardClient, ImtShardMut, EMPTY_IMT_NODES, IMT_BAD_WITNESS, IMT_BAD_WITNESS_LEN, IMT_DEPTH,
            IMT_DOUBLE_SPEND, IMT_FULL, IMT_INIT_ROOT, IMT_MAX_LEAVES_PER_SHARD, IMT_QUEUE_FULL, IMT_RING, IMT_SENTINEL_LEAF,
            IMT_SHARD_SIZE, IMT_WITNESS_HDR,
        },
        pq_wallet::{
            receive_stealth_xwing, receive_stealth_xwing_identity, send_stealth_xwing_deterministic,
            send_stealth_xwing_random, AudrenIdentity, FullViewingKey, IncomingViewingKey,
            PaymentReceipt, CH_DIR_INIT_TO_RESP, DEFI_MEMO_LEN, INV_REF_LEN,
        },
        ForestUndoDelta, RedundantForest,
    };

    #[test]
    fn test_field_barrett_exact_remainders_and_pack31() {
        // Inputs whose Barrett remainder must be exact!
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

        // Exact upper-bound (KB_P - 1) cases for zero-Barrett bit-31 Solinas split dots!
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

    /// **Tweak Provenance & Anti-Cancellation Test:**
    /// 1. Re-derives all 896 tweak constants (`TWEAK_RC` at Round 1 + `TWEAK_RC_5` at Round 5) from SHA-256.
    /// 2. Executes the exact Round-1 cancellation algebra `x' = M_ext^{-1}((M_ext((x+RC0)^3) + T1[a] - T1[b])^{1/3}) - RC0`,
    ///    confirms exact Round-1 state collision `full_in[2]` (which collides under a single-round tweak), and proves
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
        // Round-1 cancellation STILL matches at `full_in[2]` (this algebra IS the single-round tweak cancellation!)...
        assert_eq!(tr_a.full_in[2], tr_b.full_in[2], "Round-1 cancellation algebra sanity check");
        assert_eq!(tr_a.full_in[5], tr_b.full_in[5], "Pre-Round-5 states match as expected");
        // ...and Round-5 `TWEAK_RC_5` (35 nonlinear rounds apart!) COMPLETELY SHATTERS the collision!
        assert_ne!(tr_a.full_in[6], tr_b.full_in[6], "Round 5 tweak MUST diverge!");
        assert_ne!(
            crate::poseidon2::poseidon2_compress(&x_a, 0),
            crate::poseidon2::poseidon2_compress(&x_b, 11),
            "Cross-domain compression outputs MUST NOT collide!"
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

        // An impossible auth cap is rejected immediately!
        let mut tr_m9 = FsTranscript::new(HostSha256, b"TEST-SW-AUDR|");
        assert!(smallwood_lvcs_open(HostSha256, &state, &row_w, &col_w, &mut tr_m9, Some(5), 1000).is_err());
        assert!(smallwood_lvcs_open(HostSha256, &state, &row_w, &col_w, &mut tr_m9, Some(0), 1000).is_err());
        // A tiny work budget returns a clean Err without hanging!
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
    fn test_imt_2000_claims_match_client() {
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

        // 2. 2,000 claims, each with a fresh witness: straight into the tree, program and client agree at every step.
        let mut acc = vec![0u8; IMT_SHARD_SIZE];
        let mut shard = ImtShardMut::init(&mut acc, 0, 7, 255).unwrap();
        let mut client = ImtShardClient::new();
        let nf_at = |i: u32| digest_to_bytes(&digest_from_seed(HostSha256, b"IMT-TEST|", &i.to_le_bytes()));
        for i in 0u32..2000 {
            let nf = nf_at(i);
            let wit = client.build_witness(&nf).unwrap();
            assert_eq!(shard.claim(HostSha256, &nf, &wit), Ok(i));
            client.claim(HostSha256, &nf).unwrap();
            assert_eq!((shard.next_idx(), shard.claimed()), (i + 2, i + 1));
            assert_eq!(shard.root(), client.root(), "root after claim {i}");
        }

        // 3. A spent nullifier and a tampered witness are refused, and change nothing.
        assert!(client.build_witness(&nf_at(777)).is_err());
        let fresh = nf_at(99_999);
        let mut bad_wit = client.build_witness(&fresh).unwrap();
        assert_eq!(imt_witness_len_at(&bad_wit), Some(bad_wit.len()));
        bad_wit[IMT_WITNESS_HDR] ^= 1;
        let before = shard.root();
        assert_eq!(shard.claim(HostSha256, &fresh, &bad_wit), Err(IMT_BAD_WITNESS));
        assert_eq!(shard.claim(HostSha256, &fresh, &bad_wit[..bad_wit.len() - 1]), Err(IMT_BAD_WITNESS_LEN));
        assert_eq!((shard.root(), shard.claimed()), (before, 2000));

        // 4. All shards, and a tree as deep as it can get.
        let mut multi = ImtClient::new();
        for i in 0u32..100 {
            let nf = digest_to_bytes(&digest_from_seed(HostSha256, b"IMT-MULTI|", &i.to_le_bytes()));
            multi.build_witness(&nf).unwrap();
            multi.claim(HostSha256, &nf).unwrap();
            assert!(multi.contains(&nf) && multi.shards[imt_shard_of(&nf) as usize].contains(&nf));
        }
        let (mut deep, deep_wit) = build_synthetic_depth_shard_and_witness(HostSha256, 30, 0, 0, 255);
        assert_eq!(deep_wit.len(), IMT_WITNESS_HDR + 30 * 32);
        let deep_nf = digest_to_bytes(&digest_from_seed(HostSha256, b"IMT-DEEP30|", &[1, 2, 3, 4]));
        let mut deep = ImtShardMut::new(&mut deep).unwrap();
        assert_eq!(deep.claim(HostSha256, &deep_nf, &deep_wit), Ok(1 << 29));
        assert_eq!(deep.next_idx(), (1 << 29) + 2);
    }

    /// Spends that race each other in one shard: old witnesses stay good, nothing is claimed twice, and after folding the
    /// program's tree is the one a client builds from the claims in order.
    #[test]
    fn test_imt_racing_claims_queue_and_fold() {
        let nf_at = |i: u32| digest_to_bytes(&digest_from_seed(HostSha256, b"IMT-RACE|", &i.to_le_bytes()));
        for already in [0u32, 1, 5, 40] {
            let mut acc = vec![0u8; IMT_SHARD_SIZE];
            let mut shard = ImtShardMut::init(&mut acc, 0, 0, 255).unwrap();
            let mut client = ImtShardClient::new();
            for i in 0..already {
                let wit = client.build_witness_and_claim(HostSha256, &nf_at(i)).unwrap();
                shard.claim(HostSha256, &nf_at(i), &wit).unwrap();
            }
            // Everybody reads the same state. The first claim goes into the tree, the others are remembered.
            let racers = IMT_RING as u32 + 1;
            let wits: Vec<_> = (0..racers).map(|i| client.build_witness(&nf_at(already + i)).unwrap()).collect();
            for i in 0..racers - 1 {
                assert_eq!(shard.claim(HostSha256, &nf_at(already + i), &wits[i as usize]), Ok(already + i));
                match i {
                    0 => client.claim(HostSha256, &nf_at(already)).unwrap(),
                    _ => client.pending.push_back(nf_at(already + i)),
                }
                assert_eq!(shard.next_idx(), already + 2);
                // Twice is refused, with the old witness (the log knows it) and with any other one.
                for w in &wits {
                    assert_eq!(shard.claim(HostSha256, &nf_at(already + i), w), Err(IMT_DOUBLE_SPEND));
                }
            }
            // The log still holds all 32 claims since that witness was made, so one more fits. It fills the queue.
            let last = nf_at(already + racers - 1);
            shard.claim(HostSha256, &last, &wits[racers as usize - 1]).unwrap();
            client.claim(HostSha256, &last).unwrap();
            let next = nf_at(already + racers);
            let next_wit = client.build_witness(&next).unwrap();
            assert_eq!(shard.claim(HostSha256, &next, &next_wit), Err(IMT_QUEUE_FULL));
            assert_eq!(client.claim(HostSha256, &next), Err(IMT_QUEUE_FULL));

            // A pending nullifier is spent for a client too.
            assert!(client.contains(&last) && client.build_witness(&last).is_err());

            // Fold in two parts. A second fold with the same witnesses changes nothing.
            let folds = client.fold(HostSha256, 10).unwrap();
            for w in &folds {
                assert_eq!(shard.fold(HostSha256, w), Ok(true));
            }
            assert_eq!(shard.root(), client.root());
            for w in &folds {
                assert_eq!(shard.fold(HostSha256, w), Ok(false));
            }
            // 33 claims later the old witness is refused, spent nullifier or not: the log no longer holds everything since.
            assert_eq!(shard.claim(HostSha256, &nf_at(already), &wits[0]), Err(IMT_BAD_WITNESS));
            assert_eq!(shard.claim(HostSha256, &next, &wits[0]), Err(IMT_BAD_WITNESS));
            // The witness made before the fold still counts: its tree is remembered.
            shard.claim(HostSha256, &next, &next_wit).unwrap();
            client.claim(HostSha256, &next).unwrap();
            let folds = client.fold(HostSha256, usize::MAX).unwrap();
            assert_eq!(folds.len(), IMT_RING - 10 + 1);
            let mut bad = folds[0].clone();
            *bad.last_mut().unwrap() ^= 1;
            if bad.len() > IMT_WITNESS_HDR {
                assert_eq!(shard.fold(HostSha256, &bad), Err(IMT_BAD_WITNESS));
            }
            for w in &folds {
                assert_eq!(shard.fold(HostSha256, w), Ok(true));
            }
            assert_eq!(shard.root(), client.root());
            assert_eq!(shard.next_idx() - 1, shard.claimed());
            assert!(shard.claim(HostSha256, &next, &next_wit).is_err());

            // A mirror built from the claims alone is the same.
            let claims: Vec<_> = (0..already + racers + 1).map(nf_at).collect();
            let rebuilt = ImtShardClient::from_claims(HostSha256, &claims, claims.len()).unwrap();
            assert_eq!(rebuilt.root(), shard.root());
        }
    }

    /// Witnesses that are genuine, but for another nullifier: the client never builds them, an attacker does.
    #[test]
    fn test_imt_witness_of_a_neighbour_is_refused() {
        let nf_at = |i: u8| [i; 32];
        let near = |nf: [u8; 32], up: bool| {
            let mut n = nf;
            n[31] = if up { n[31] + 1 } else { n[31] - 1 };
            n
        };
        let mut acc = vec![0u8; IMT_SHARD_SIZE];
        let mut shard = ImtShardMut::init(&mut acc, 0, 0, 255).unwrap();
        let mut client = ImtShardClient::new();
        for i in [40u8, 80, 120, 160] {
            let wit = client.build_witness_and_claim(HostSha256, &nf_at(i)).unwrap();
            shard.claim(HostSha256, &nf_at(i), &wit).unwrap();
        }
        // The log no longer holds these four once 32 more were claimed, so only the tree itself knows them.
        for i in 0..IMT_RING as u8 {
            let wit = client.build_witness_and_claim(HostSha256, &nf_at(200 + i)).unwrap();
            shard.claim(HostSha256, &nf_at(200 + i), &wit).unwrap();
        }
        let claimed = shard.claimed();
        for i in [40u8, 80, 120, 160] {
            let spent = nf_at(i);
            // The spent nullifier as the low leaf itself, as its upper neighbour, and nowhere near.
            for other in [near(spent, true), near(spent, false), nf_at(i + 10), nf_at(i - 10), nf_at(1), nf_at(250)] {
                let wit = client.build_witness(&other).unwrap();
                assert_eq!(shard.claim(HostSha256, &spent, &wit), Err(IMT_DOUBLE_SPEND));
            }
        }
        // A leaf index outside the tree of the witness.
        let mut wit = client.build_witness(&nf_at(100)).unwrap();
        wit[68..72].copy_from_slice(&(claimed + 1).to_le_bytes());
        assert_eq!(shard.claim(HostSha256, &nf_at(100), &wit), Err(IMT_DOUBLE_SPEND));
        assert_eq!((shard.claimed(), shard.root()), (claimed, client.root()));

        // Folding with the genuine witness of another nullifier must not put the pending one in the wrong place.
        let (first, second) = (nf_at(50), nf_at(90));
        let wits = [first, second].map(|nf| client.build_witness(&nf).unwrap());
        for (nf, wit) in [first, second].iter().zip(&wits) {
            shard.claim(HostSha256, nf, wit).unwrap();
        }
        client.claim(HostSha256, &first).unwrap();
        client.pending.push_back(second);
        let elsewhere = client.build_witness(&nf_at(130)).unwrap();
        assert_eq!(shard.fold(HostSha256, &elsewhere), Err(IMT_BAD_WITNESS));
        let folds = client.fold(HostSha256, usize::MAX).unwrap();
        assert_eq!(folds.len(), 1);
        assert_eq!(shard.fold(HostSha256, &folds[0]), Ok(true));
        assert_eq!(shard.root(), client.root());
    }

    /// Account bytes that the program never writes, and a shard that is full.
    #[test]
    fn test_imt_bad_account_and_full_shard() {
        for len in [0, IMT_SHARD_SIZE - 1, IMT_SHARD_SIZE + 1] {
            assert_eq!(ImtShardMut::new(&mut vec![0u8; len]).err(), Some(IMT_BAD_WITNESS));
        }
        let nf = [9u8; 32];
        let wit = ImtShardClient::new().build_witness(&nf).unwrap();
        let mut empty = vec![0u8; IMT_SHARD_SIZE];
        ImtShardMut::init(&mut empty, 0, 0, 255).unwrap();
        // (next_idx, claimed): nothing written, more folded than claimed, more waiting than the log holds.
        for (next_idx, claimed) in [(0, 0), (3, 1), (1, IMT_RING as u32 + 1)] {
            let mut acc = empty.clone();
            acc[16..20].copy_from_slice(&u32::to_le_bytes(next_idx));
            acc[20..24].copy_from_slice(&u32::to_le_bytes(claimed));
            let mut shard = ImtShardMut::new(&mut acc).unwrap();
            assert_eq!(shard.claim(HostSha256, &nf, &wit), Err(IMT_BAD_WITNESS));
            assert_eq!(shard.fold(HostSha256, &wit), Err(IMT_BAD_WITNESS));
        }
        // Every leaf of the tree is taken, or promised to a nullifier that waits.
        for waiting in [0, 5] {
            let mut acc = empty.clone();
            acc[16..20].copy_from_slice(&(IMT_MAX_LEAVES_PER_SHARD - waiting).to_le_bytes());
            acc[20..24].copy_from_slice(&(IMT_MAX_LEAVES_PER_SHARD - 1).to_le_bytes());
            assert_eq!(ImtShardMut::new(&mut acc).unwrap().claim(HostSha256, &nf, &wit), Err(IMT_FULL));
        }
    }

    /// Random interleaving of claims with witnesses of random age, double claims and folds, against a plain set.
    #[test]
    fn test_imt_random_history_never_claims_twice() {
        let nf_at = |i: u32| digest_to_bytes(&digest_from_seed(HostSha256, b"IMT-FUZZ|", &i.to_le_bytes()));
        for seed in 0u8..6 {
            let mut acc = vec![0u8; IMT_SHARD_SIZE];
            let mut shard = ImtShardMut::init(&mut acc, 0, 0, 255).unwrap();
            let mut trees = vec![ImtShardClient::new()]; // trees[f] = the tree with f folds
            let mut claims: Vec<[u8; 32]> = Vec::new();
            let mut rnd = [seed; 32];
            let (mut old_ok, mut folded_n) = (0, 0);
            for step in 0u32..700 {
                rnd = HostSha256.hash_one(&rnd);
                let folded = shard.next_idx() - 1;
                let nf = if rnd[0] % 5 == 0 && !claims.is_empty() {
                    claims[claims.len() - 1 - rnd[1] as usize % claims.len().min(60)]
                } else {
                    nf_at(step)
                };
                let base = folded.saturating_sub(u32::from(rnd[2]) % 36);
                let spent = claims.contains(&nf);
                // A witness of an old tree in which `nf` was not spent yet is exactly what a replay would use.
                if let Ok(wit) = trees[base as usize].build_witness(&nf) {
                    let res = shard.claim(HostSha256, &nf, &wit);
                    if spent {
                        assert!(res.is_err(), "claimed twice at step {step}");
                    } else if folded - base < 32 && claims.len() as u32 - base <= 32 && claims.len() as u32 - folded < 32 {
                        assert_eq!(res, Ok(claims.len() as u32), "step {step}");
                        old_ok += u32::from(base < claims.len() as u32);
                    } else {
                        assert!(res.is_err());
                    }
                    if res.is_ok() {
                        claims.push(nf);
                        let mut newest = trees.last().unwrap().clone();
                        if shard.next_idx() - 1 > folded {
                            newest.claim(HostSha256, &nf).unwrap();
                            trees.push(newest);
                        }
                    }
                }
                if rnd[3] % 3 == 0 && claims.len() as u32 > shard.next_idx() - 1 {
                    let mut newest = trees.last().unwrap().clone();
                    let nf = claims[shard.next_idx() as usize - 1];
                    let wit = newest.build_witness_and_claim(HostSha256, &nf).unwrap();
                    assert_eq!(shard.fold(HostSha256, &wit), Ok(true));
                    trees.push(newest);
                    folded_n += 1;
                }
                assert_eq!(shard.root(), trees.last().unwrap().root(), "step {step}");
                assert_eq!(shard.claimed() as usize, claims.len());
            }
            assert!(old_ok > 100 && folded_n > 100, "the run must cover old witnesses ({old_ok}) and folds ({folded_n})");
        }
    }

    #[test]
    fn test_audren_perfect_zk_all_suites_full_u64_mode3_and_simulator() {
        let alice = AudrenIdentity::from_seed([0x11u8; 32]);
        let bob = AudrenIdentity::from_seed([0x22u8; 32]);
        let usdc_asset = derive_asset_id(HostSha256, &[0xAAu8; 32], 6, 0);
        let sol_asset = derive_asset_id(HostSha256, &[0x00u8; 32], 9, 0);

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

            // PERFECT-ZK SIMULATOR CHECK
            let sim_gkr = simulate_zk_gkr_transcript(HostSha256, &pub_in, &[0xA5u8; 32])
                .expect("PPT Perfect-ZK Simulator MUST pass all 5 verifier stages!");
            assert_eq!(sim_gkr.len(), gkr_kb4_count(n_halves, sw_p.b_col));

            // RED-TEAM NEGATIVES (exact error codes — never bare `.is_err()`, so deleted checks cannot hide!)
            let mut bad_pub = pub_in;
            bad_pub.domain_ctx = b"TAMPERED-RELAYER";
            assert_eq!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc), Err(8390));

            let (slot1, _, _) = forest.find_peak_for(gp1).unwrap();
            let mut bad_roots = wit.forest_roots;
            bad_roots[slot1 as usize][0] = bad_roots[slot1 as usize][0].add(Kb::ONE);
            bad_pub = pub_in;
            bad_pub.forest_roots = &bad_roots;
            assert_eq!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc), Err(8390));

            let mut bad_bp = wit.forest_base_pos;
            bad_bp[slot1 as usize] = bad_bp[slot1 as usize].wrapping_add(1);
            bad_pub = pub_in;
            bad_pub.forest_base_pos = &bad_bp;
            assert_eq!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc), Err(8390));

            bad_pub = pub_in;
            bad_pub.pub_total = pub_tot + 1;
            assert_eq!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc), Err(8390));

            if pub_tot > 0 {
                bad_pub = pub_in;
                bad_pub.pub_asset = sol_asset;
                assert_eq!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc), Err(8390));
            } else {
                bad_pub = pub_in;
                bad_pub.pub_asset = usdc_asset;
                assert_eq!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc), Err(8302));
            }

            let pow_off = 48 + sw_p.decs_bytes_len() + crate::field::packed31_len(gkr_kb4_count(n_halves, sw_p.b_col) * 4);
            let mut bad_pow = proof.clone();
            bad_pow[pow_off] ^= 0x01;
            assert_eq!(verify_audren_proof(HostSha256, &pub_in, &bad_pow, &mut sc), Err(8390));

            let mut bad_pf = proof.clone();
            bad_pf[60] ^= 0x01;
            assert_eq!(verify_audren_proof(HostSha256, &pub_in, &bad_pf, &mut sc), Err(8390));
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

        // 5. Reject duplicate input positions and impossible `target_auth_cap` BEFORE commitment!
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
    fn test_pq_spending_card() {
        let seed = [0x99u8; 32];
        let (mint, cold_dest) = ([0x55u8; 32], [0x88u8; 32]);
        let terms = CardTerms {
            program_id: &[0xA1; 32],
            cluster_id: &[0xC1; 32],
            asset_kind: 1,
            mint: &mint,
            reclaim_dest: &cold_dest,
            inactivity_slots: 10_000,
        };
        let number = 0x0123_4567_89AB_CDEF;
        let mut card = PqSpendingCard::new(HostSha256, &seed, number, &terms, 0);

        // Another program, cluster, number or term is another Card with other keys.
        let others = [
            PqSpendingCard::new(HostSha256, &seed, number, &CardTerms { program_id: &[0xA2; 32], ..terms }, 0),
            PqSpendingCard::new(HostSha256, &seed, number, &CardTerms { cluster_id: &[0xC2; 32], ..terms }, 0),
            PqSpendingCard::new(HostSha256, &seed, number, &CardTerms { inactivity_slots: 10_001, ..terms }, 0),
            PqSpendingCard::new(HostSha256, &seed, number + 1, &terms, 0),
        ];
        for o in &others {
            assert!(o.card_id() != card.card_id() && o.wots_root() != card.wots_root() && o.config_hash() != card.config_hash());
        }

        // The hint gives the number back to the wallet, and to nobody else.
        assert_eq!(open_card_number(HostSha256, &seed, card.card_id(), card.hint()), Some(number));
        assert_eq!(open_card_number(HostSha256, &[0x98u8; 32], card.card_id(), card.hint()), None);
        assert_eq!(open_card_number(HostSha256, &seed, others[0].card_id(), card.hint()), None);
        assert_eq!(seal_card_number(HostSha256, &seed, card.card_id(), number), *card.hint());

        let (rcpt, rel) = ([0x11u8; 32], [0x22u8; 32]);
        let tap = |leaf_idx| CardTap {
            leaf_idx,
            expiry_slot: 500_000,
            recipient: &rcpt,
            relayer: &rel,
            amount: 3_500_000,
            fee: 10_000,
            flags: 0,
        };
        let ok = |_| Ok::<(), ()>(());

        // Nothing is signed when the new counter cannot be saved.
        assert_eq!(card.sign_tap(HostSha256, &tap(0), |_| Err("disk full")), Err(CardSignError::NotSaved("disk full")));
        assert_eq!(card.next_tap(), 0);
        let mut saved = 0;
        let sig0 = card
            .sign_tap(HostSha256, &tap(0), |next| {
                saved = next;
                Ok::<(), ()>(())
            })
            .unwrap();
        assert_eq!((saved, card.next_tap()), (1, 1));
        let verify = |c: &PqSpendingCard, t: &CardTap, sig: &[u8]| {
            verify_card_sig(HostSha256, c.card_id(), c.config_hash(), c.wots_root(), t, sig)
        };
        verify(&card, &tap(0), &sig0).unwrap();

        // Restarted with the saved counter, leaf 0 is gone.
        let mut card = PqSpendingCard::new(HostSha256, &seed, number, &terms, saved);
        assert_eq!(card.sign_tap(HostSha256, &tap(0), ok), Err(CardSignError::LeafUsed));
        for leaf in [1u16, 7, 511, 1023] {
            let t = tap(leaf);
            let sig = card.sign_tap(HostSha256, &t, ok).unwrap();
            verify(&card, &t, &sig).unwrap();
            assert!(verify(&card, &CardTap { amount: t.amount + 1, ..t }, &sig).is_err());
            assert!(verify(&card, &CardTap { expiry_slot: t.expiry_slot + 1, ..t }, &sig).is_err());
            assert!(verify(&card, &CardTap { leaf_idx: leaf ^ 1, ..t }, &sig).is_err());
            assert!(verify_card_sig(HostSha256, card.card_id(), others[1].config_hash(), card.wots_root(), &t, &sig).is_err());
            let mut bad = sig;
            bad[100] ^= 1;
            assert!(verify(&card, &t, &bad).is_err());
        }
        assert_eq!(card.sign_tap(HostSha256, &tap(7), ok), Err(CardSignError::LeafUsed));
        assert_eq!(card.sign_tap(HostSha256, &tap(1024), ok), Err(CardSignError::LeafUsed));

        // A swap signature is not a payment signature, and uses up a leaf as well.
        let mut card = PqSpendingCard::new(HostSha256, &seed, number, &terms, 0);
        let swap = CardSwap {
            leaf_idx: 0,
            expiry_slot: 500_000,
            dst_ata: &rcpt,
            router_prog: &rel,
            bound_payer: &[0; 32],
            max_in: 5,
            min_out: 4,
            flags: 0,
            router_ix_hash: &[1; 32],
            router_accs_hash: &[2; 32],
        };
        let sig = card.sign_swap(HostSha256, &swap, ok).unwrap();
        let verify_swap =
            |s: &CardSwap| verify_card_swap_sig(HostSha256, card.card_id(), card.config_hash(), card.wots_root(), s, &sig);
        verify_swap(&swap).unwrap();
        assert!(verify_swap(&CardSwap { min_out: 3, ..swap }).is_err());
        assert!(verify_swap(&CardSwap { router_ix_hash: &[3; 32], ..swap }).is_err());
        assert_eq!(card.next_tap(), 1);

        // The cold reclaim is the same message and the same bytes from every device that has the seed.
        let rec = card.sign_reclaim(HostSha256);
        assert_eq!(rec, PqSpendingCard::new(HostSha256, &seed, number, &terms, 0).sign_reclaim(HostSha256));
        let verify_rec = |cfg: &[u8; 32], root: &[u8; 32], dest: &[u8; 32]| {
            verify_card_reclaim_sig(HostSha256, card.card_id(), cfg, root, dest, &rec)
        };
        verify_rec(card.config_hash(), card.recovery_root(), &cold_dest).unwrap();
        assert!(verify_rec(card.config_hash(), card.recovery_root(), &rcpt).is_err());
        assert!(verify_rec(others[1].config_hash(), card.recovery_root(), &cold_dest).is_err());
        assert!(verify_rec(card.config_hash(), card.wots_root(), &cold_dest).is_err());
    }

    #[test]
    fn test_pq_wallet_3tier_keys_xwing_channels_inv_ref_receipts_and_defi_ephem() {
        let alice = AudrenIdentity::from_seed([0x31u8; 32]);
        let bob = AudrenIdentity::from_seed([0x41u8; 32]);
        let bob_addr = bob.public_address();
        let usdc = derive_asset_id(HostSha256, &[0xBBu8; 32], 6, 0);
        let sol = derive_asset_id(HostSha256, &[0x00u8; 32], 9, 0);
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

        // 2. Random-nonce direction-separated Contact Channel (`55 B` repeat memos + 88-bit `inv_ref` + 24-bit view tags!)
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
        // Rotation across 5 epochs: unrotated `open_payment` rejects, while `open_payment_any_epoch`
        // cold-recovers directly from the initial X-Wing handshake (`rot_epoch = 0 -> 5`)!
        for _ in 0..5 {
            alice_ch.rotate();
        }
        let (rc_rot, cmc_rot, vt_rot, memo_rot) =
            alice_ch.seal_payment_random(CH_DIR_INIT_TO_RESP, 42_000_000, sol, inv_order).unwrap();
        assert!(bob_ch.open_payment(CH_DIR_INIT_TO_RESP, &vt_rot, &memo_rot, Some(&cmc_rot)).is_none());
        let (matched_ep, dc_cold) = bob_ch_cold
            .open_payment_any_epoch(CH_DIR_INIT_TO_RESP, &vt_rot, &memo_rot, 8, Some(&cmc_rot))
            .expect("cold scan across 5 rotated epochs MUST succeed!");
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

    /// Disjoint 40-code Verifier Error-Code Regression Matrix (Class 1: 20 public entrypoint codes,
    /// Class 2: 13 public helper codes — paired with `gkr::tests` for internal helpers `8303`, `8391`,
    /// Class 3 transcript-exceptional `8311..8313`, and Class 4 structural invariants `8225`, `8399`).
    /// Every assertion isolates a single refusal condition and checks its exact `Err(code)`.
    #[test]
    fn verifier_error_code_40_matrix() {
        use crate::field::{digest_from_bytes, pack_kb31, pack_kb4, packed31_len, unpack_kb31, unpack_kb4, Kb, Kb4, KB_P};
        use crate::gkr::prover::{prove_audren_proof, prove_mode3_permission, AudrenSpendWitness};
        use crate::gkr::{
            gkr_kb4_count, gkr_pow_bytes, suite_params, verify_audren_proof, verify_audren_stage1,
            verify_audren_stage2, verify_mode3_permission, AudrenPublicInputs, AudrenVerifyScratch,
            SUITE_1IN_UNION, SUITE_2IN_UNION, ZERO_NOTE_DIGEST,
        };
        use crate::poseidon2::hash_note;
        use crate::sha_backend::FsTranscript;
        use crate::smallwood::{
            verify_decs_prefix, verify_lvcs_open, verify_merkle_multiproof, SwParams,
            SwVerifyScratch, MAX_SW_AUTH, MAX_SW_COLS, MAX_SW_ELL, MAX_SW_ETA, MAX_SW_ROWS,
            SW_1IN_UNION,
        };
        use crate::wallet::card_pq::{
            verify_card_reclaim_sig, verify_card_sig, verify_card_swap_sig, CardSwap, CardTap, CardTerms, PqSpendingCard,
            CARD_MAX_TAPS, CARD_PROOF_LEN, CARD_RECLAIM_SIG_LEN,
        };
        use crate::wallet::derive_asset_id;

        let alice = AudrenIdentity::from_seed([0x21u8; 32]);
        let usdc = derive_asset_id(HostSha256, &[0x55u8; 32], 6, 0);
        let rho1 = [Kb(11), Kb(12), Kb(13), Kb(14), Kb(15), Kb(16), Kb(17), Kb(18)];
        let cm1 = hash_note(&alice.owner_pk, &rho1, Kb(1_000_000), Kb::ZERO, Kb::ZERO, usdc);
        let mut forest = RedundantForestClient::new();
        let gp1 = forest.append(cm1);
        let roots = forest.forest_roots();
        let base_pos = forest.forest_base_pos();
        let wit = AudrenSpendWitness {
            suite_id: SUITE_1IN_UNION,
            domain_ctx: b"ERR-MATRIX-CTX".to_vec(),
            forest_roots: roots,
            forest_base_pos: base_pos,
            in1: forest.witness_for(alice.spend_sk, alice.nk(), rho1, 1_000_000, usdc, gp1),
            in2: None,
            chg_owner_pk: alice.owner_pk,
            chg_rho: [Kb(21), Kb(22), Kb(23), Kb(24), Kb(25), Kb(26), Kb(27), Kb(28)],
            chg_amount: 400_000,
            has_chg: true,
            bob_owner_pk: ZERO_NOTE_DIGEST,
            bob_rho: ZERO_NOTE_DIGEST,
            bob_amount: 0,
            has_bob: false,
            pub_total: 600_000,
            pub_asset: usdc,
            rng_seed: [0x99u8; 32],
            target_auth_cap: None,
        };
        let (proof, pub_c) = prove_audren_proof(HostSha256, &wit).expect("base 1-in proof");
        let (sw_p, n_halves) = suite_params(SUITE_1IN_UNION).unwrap();
        let pub_in = AudrenPublicInputs {
            suite_id: SUITE_1IN_UNION,
            domain_ctx: &wit.domain_ctx,
            forest_roots: &roots,
            forest_base_pos: &base_pos,
            nf1: pub_c.nf1,
            nf2: pub_c.nf2,
            cm_chg: pub_c.cm_chg,
            has_chg: true,
            cm_bob: pub_c.cm_bob,
            has_bob: false,
            pub_total: 600_000,
            pub_asset: usdc,
        };
        let mut sc = Box::new(AudrenVerifyScratch::zeroed());
        let ckpt = verify_audren_stage1(HostSha256, &pub_in, &proof, &mut sc).expect("stage1");
        let rw = sc.row_weights[..sw_p.data_rows].to_vec();
        let cw = sc.col_weights[..sw_p.row_len].to_vec();
        verify_audren_stage2(HostSha256, &ckpt, &rw, &cw, &proof, &mut sc).expect("stage2");

        // --- CLASS 1: 20 Public Verifier Entrypoint Codes ---
        // 8300: invalid suite_id
        let mut bad_pub = pub_in;
        bad_pub.suite_id = 99;
        assert_eq!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc), Err(8300));

        // 8301: verify_mode3_permission zero threshold OR expired slot
        let prog = [0x11u8; 32];
        let vid = [0x22u8; 32];
        let chal = [0x33u8; 32];
        let (m3_pf, m3_nf1, m3_nf2, m3_rem) = prove_mode3_permission(
            HostSha256, SUITE_1IN_UNION, &prog, 0, roots, base_pos,
            forest.witness_for(alice.spend_sk, alice.nk(), rho1, 1_000_000, usdc, gp1),
            None, 500_000, 1_000, &vid, 1, &chal, [0x77u8; 32],
        ).expect("mode3");
        assert_eq!(
            verify_mode3_permission(
                HostSha256, SUITE_1IN_UNION, &prog, 0, &roots, &base_pos,
                m3_nf1, m3_nf2, m3_rem, 0, usdc, 1_000, 999, &vid, 1, &chal, &m3_pf, &mut sc
            ),
            Err(8301),
            "8301 zero threshold"
        );
        assert_eq!(
            verify_mode3_permission(
                HostSha256, SUITE_1IN_UNION, &prog, 0, &roots, &base_pos,
                m3_nf1, m3_nf2, m3_rem, 500_000, usdc, 1_000, 1_001, &vid, 1, &chal, &m3_pf, &mut sc
            ),
            Err(8301),
            "8301 expired slot"
        );

        // 8102: non-canonical field element in public inputs or packed slice
        bad_pub = pub_in;
        bad_pub.pub_asset = [Kb(KB_P), Kb::ZERO];
        assert_eq!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc), Err(8102));
        bad_pub = pub_in;
        bad_pub.nf1[0] = Kb(KB_P);
        assert_eq!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc), Err(8102));
        let mut bad_bp = base_pos;
        bad_bp[0] = KB_P;
        bad_pub = pub_in;
        bad_pub.forest_base_pos = &bad_bp;
        assert_eq!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc), Err(8102));

        // 8103: non-zero trailing padding bits in packed DECS slice
        let decs_len = sw_p.decs_bytes_len();
        let mut bad_pad_pf = proof.clone();
        // DECS has `eta * dp1 = 26 * 45 = 1170` 31-bit values => `1170 * 31 = 36270` bits => 2 trailing unused bits in last byte
        bad_pad_pf[48 + decs_len - 1] |= 0x80;
        assert_eq!(verify_audren_proof(HostSha256, &pub_in, &bad_pad_pf, &mut sc), Err(8103));

        // 8302: pub_total==0 with nonzero asset, short proof, Stage-2 weight/tail_offset/short-proof, and checkpoint read_from
        bad_pub = pub_in;
        bad_pub.pub_total = 0;
        bad_pub.pub_asset = usdc;
        assert_eq!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc), Err(8302));
        assert_eq!(verify_audren_proof(HostSha256, &pub_in, &proof[..100], &mut sc), Err(8302));
        assert_eq!(verify_audren_stage2(HostSha256, &ckpt, &rw[..1], &cw, &proof, &mut sc), Err(8302));
        let mut bad_ckpt = ckpt;
        bad_ckpt.tail_offset = bad_ckpt.tail_offset.wrapping_add(1);
        assert_eq!(verify_audren_stage2(HostSha256, &bad_ckpt, &rw, &cw, &proof, &mut sc), Err(8302));
        assert_eq!(
            verify_audren_stage2(HostSha256, &ckpt, &rw, &cw, &proof[..ckpt.tail_offset as usize + 4], &mut sc),
            Err(8302)
        );
        assert_eq!(crate::gkr::AudrenStage1Checkpoint::read_from(&[0u8; 10]), Err(8302));
        let mut ckpt_bytes = [0u8; crate::gkr::AudrenStage1Checkpoint::SERIALIZED_LEN];
        ckpt.write_to(&mut ckpt_bytes);
        ckpt_bytes[147..151].copy_from_slice(&KB_P.to_le_bytes());
        assert_eq!(crate::gkr::AudrenStage1Checkpoint::read_from(&ckpt_bytes), Err(8102));

        // 8304: zero nf1 (`[Kb::ZERO; 8]`)
        bad_pub = pub_in;
        bad_pub.nf1 = [Kb::ZERO; 8];
        assert_eq!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc), Err(8304));

        // 8305: non-zero nf2 on 1-in OR zero/duplicate nf2 on 2-in
        bad_pub = pub_in;
        bad_pub.nf2 = pub_c.nf1;
        assert_eq!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc), Err(8305));
        bad_pub = pub_in;
        bad_pub.suite_id = SUITE_2IN_UNION;
        bad_pub.nf2 = [Kb::ZERO; 8];
        assert_eq!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc), Err(8305));
        bad_pub.nf2 = pub_c.nf1;
        assert_eq!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc), Err(8305));

        // 8306: has_chg == false with non-zero cm_chg
        bad_pub = pub_in;
        bad_pub.has_chg = false;
        assert_eq!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc), Err(8306));

        // 8307: has_bob == false with non-zero cm_bob
        bad_pub = pub_in;
        bad_pub.has_bob = false;
        bad_pub.cm_bob = pub_c.cm_chg;
        assert_eq!(verify_audren_proof(HostSha256, &bad_pub, &proof, &mut sc), Err(8307));

        // Tail offsets for 8211, 8212, 8213, 8203, 8204, 8206, 8390
        let gkr_cnt = gkr_kb4_count(n_halves, sw_p.b_col);
        let gkr_bytes_len = packed31_len(gkr_cnt * 4);
        let pow_len = gkr_pow_bytes(n_halves, sw_p.b_col);
        let tail_off = 48 + decs_len + gkr_bytes_len + pow_len;
        let ctr_off = tail_off + 2 + sw_p.lvcs_bytes_len() + sw_p.cols_bytes_len() + sw_p.ell * 32;
        let auth_nodes_off = ctr_off + 4;

        // 8211: auth_nodes > max_auth_nodes OR mismatched auth_slice byte length
        let mut bad_8211 = proof.clone();
        bad_8211[auth_nodes_off] = (sw_p.max_auth_nodes + 1) as u8;
        assert_eq!(verify_audren_proof(HostSha256, &pub_in, &bad_8211, &mut sc), Err(8211));
        let mut bad_8211_len = proof.clone();
        bad_8211_len.push(0xAA);
        assert_eq!(verify_audren_proof(HostSha256, &pub_in, &bad_8211_len, &mut sc), Err(8211));

        // 8212: zero col_weights forwarded via public verify_audren_stage2
        let zero_cw = vec![Kb4::ZERO; sw_p.row_len];
        assert_eq!(verify_audren_stage2(HostSha256, &ckpt, &rw, &zero_cw, &proof, &mut sc), Err(8212));

        // 8213: tampered opening PoW counter `ctr` fails DECS PoW grinding check
        let mut bad_8213 = proof.clone();
        bad_8213[ctr_off] ^= 0x01;
        assert_eq!(verify_audren_proof(HostSha256, &pub_in, &bad_8213, &mut sc), Err(8213));

        // 8203: valid auth_nodes header with 1 fewer sibling than Merkle multiproof needs
        let mut bad_8203 = proof.clone();
        assert!(bad_8203[auth_nodes_off] >= 1);
        bad_8203[auth_nodes_off] -= 1;
        bad_8203.truncate(bad_8203.len() - 32);
        assert_eq!(verify_audren_proof(HostSha256, &pub_in, &bad_8203, &mut sc), Err(8203));

        // 8204: valid auth_nodes header with 1 extra trailing unused sibling
        let mut bad_8204 = proof.clone();
        assert!((bad_8204[auth_nodes_off] as usize) < sw_p.max_auth_nodes);
        bad_8204[auth_nodes_off] += 1;
        bad_8204.extend_from_slice(&[0x55u8; 32]);
        assert_eq!(verify_audren_proof(HostSha256, &pub_in, &bad_8204, &mut sc), Err(8204));

        // 8206: flipped Merkle sibling byte fails root reconstruction (exact auth count, valid PoW!)
        let mut bad_8206 = proof.clone();
        let last_idx = bad_8206.len() - 1;
        bad_8206[last_idx] ^= 0x01;
        assert_eq!(verify_audren_proof(HostSha256, &pub_in, &bad_8206, &mut sc), Err(8206));

        // 8390: isolated PoW sites AND Stage-2 salt / root / post_decs_tr_state checkpoints
        let mut bad_salt_ckpt = ckpt;
        bad_salt_ckpt.salt[0] ^= 0x01;
        assert_eq!(verify_audren_stage2(HostSha256, &bad_salt_ckpt, &rw, &cw, &proof, &mut sc), Err(8390));
        let mut bad_root_ckpt = ckpt;
        bad_root_ckpt.merkle_root[0] ^= 0x01;
        assert_eq!(verify_audren_stage2(HostSha256, &bad_root_ckpt, &rw, &cw, &proof, &mut sc), Err(8390));
        let mut bad_decs_ckpt = ckpt;
        bad_decs_ckpt.post_decs_tr_state[0] ^= 0x01;
        assert_eq!(verify_audren_stage2(HostSha256, &bad_decs_ckpt, &rw, &cw, &proof, &mut sc), Err(8390));
        let mut bad_rho_pow = proof.clone();
        bad_rho_pow[tail_off] ^= 0x01; // SW_YB PoW u16 nonce
        assert_eq!(verify_audren_proof(HostSha256, &pub_in, &bad_rho_pow, &mut sc), Err(8390));
        // Direct absorb_pow_u32 refusal check (kills sha_backend.rs absorb_pow_u32 mutant)
        let mut saw_pow32_err = false;
        for nonce in 0u32..8 {
            let mut tr_try = FsTranscript::new(HostSha256, b"POW32-TEST|");
            if tr_try.absorb_pow_u32(b"P32|", b"payload", nonce, 16) == Err(8390) {
                saw_pow32_err = true;
                break;
            }
        }
        assert!(saw_pow32_err, "absorb_pow_u32 must return Err(8390) on bad nonce");
        let mut tr_pow32 = FsTranscript::new(HostSha256, b"POW32-TEST|");
        tr_pow32.absorb_pow_u32(b"P32|", b"payload", 0, 0).unwrap();

        // 8600..8603: Spending Card WOTS+ verifiers (pay, swap, reclaim) + isolated checksum reference fixture!
        let dest = [0x55u8; 32];
        let relayer = [0x66u8; 32];
        let terms = CardTerms {
            program_id: &[0x41; 32],
            cluster_id: &[0x42; 32],
            asset_kind: 1,
            mint: &[0x43; 32],
            reclaim_dest: &dest,
            inactivity_slots: 0,
        };
        let mut card = PqSpendingCard::new(HostSha256, &[0x31u8; 32], 5, &terms, 0);
        let tap =
            CardTap { leaf_idx: 0, expiry_slot: 500, recipient: &dest, relayer: &relayer, amount: 1_000, fee: 10, flags: 0 };
        let tap_pf = card.sign_tap(HostSha256, &tap, |_| Ok::<(), ()>(())).unwrap();
        let swap = CardSwap {
            leaf_idx: 1,
            expiry_slot: 500,
            dst_ata: &dest,
            router_prog: &[0x77; 32],
            bound_payer: &relayer,
            max_in: 1_000,
            min_out: 900,
            flags: 0,
            router_ix_hash: &[0x88; 32],
            router_accs_hash: &[0x99; 32],
        };
        let swap_pf = card.sign_swap(HostSha256, &swap, |_| Ok::<(), ()>(())).unwrap();
        let rec_sig = card.sign_reclaim(HostSha256);
        let (id, cfg, root) = (card.card_id(), card.config_hash(), card.wots_root());
        assert_eq!(verify_card_sig(HostSha256, id, cfg, root, &tap, &tap_pf), Ok(()));
        let no_leaf = CardTap { leaf_idx: CARD_MAX_TAPS, ..tap };
        assert_eq!(verify_card_sig(HostSha256, id, cfg, root, &no_leaf, &tap_pf), Err(8600));
        assert_eq!(verify_card_sig(HostSha256, id, cfg, root, &tap, &tap_pf[..CARD_PROOF_LEN - 1]), Err(8600));
        // The checksum chains (32..35) are checked like the others.
        let mut bad_tap = tap_pf;
        bad_tap[16 + 33 * 16] ^= 1;
        assert_eq!(verify_card_sig(HostSha256, id, cfg, root, &tap, &bad_tap), Err(8601));
        let mut bad_root = *root;
        bad_root[0] ^= 1;
        assert_eq!(verify_card_sig(HostSha256, id, cfg, &bad_root, &tap, &tap_pf), Err(8601));
        assert_eq!(verify_card_swap_sig(HostSha256, id, cfg, root, &swap, &swap_pf), Ok(()));
        let no_leaf = CardSwap { leaf_idx: CARD_MAX_TAPS, ..swap };
        assert_eq!(verify_card_swap_sig(HostSha256, id, cfg, root, &no_leaf, &swap_pf), Err(8600));
        let mut bad_swap = swap_pf;
        bad_swap[16 + 34 * 16] ^= 1;
        assert_eq!(verify_card_swap_sig(HostSha256, id, cfg, root, &swap, &bad_swap), Err(8601));
        let rec_root = card.recovery_root();
        assert_eq!(verify_card_reclaim_sig(HostSha256, id, cfg, rec_root, &dest, &rec_sig), Ok(()));
        let short = &rec_sig[..CARD_RECLAIM_SIG_LEN - 1];
        assert_eq!(verify_card_reclaim_sig(HostSha256, id, cfg, rec_root, &dest, short), Err(8602));
        let mut bad_rec = rec_sig;
        bad_rec[16 + 34 * 16] ^= 1;
        assert_eq!(verify_card_reclaim_sig(HostSha256, id, cfg, rec_root, &dest, &bad_rec), Err(8603));

        // --- CLASS 2: 13 Public Helper-Reachable Codes (paired with gkr::tests for internal 8303 & 8391) ---
        // 8101, 8102 (tail loops), 8103 (tail padding): unpack_kb31 / unpack_kb4
        let mut kb_out = [Kb::ZERO; 3];
        assert_eq!(unpack_kb31(&[0u8; 4], 2, &mut kb_out[..2]), Err(8101));
        let mut kb4_out = [Kb4::ZERO; 1];
        assert_eq!(unpack_kb4(&[0u8; 4], 1, &mut kb4_out), Err(8101));
        let mut packed_one = Vec::new();
        pack_kb31(&[Kb(1), Kb(2)], &mut packed_one);
        assert_eq!(unpack_kb31(&packed_one, 2, &mut kb_out[..1]), Err(8101));
        let mut packed_kb4 = Vec::new();
        pack_kb4(&[Kb4::ONE], &mut packed_kb4);
        assert_eq!(unpack_kb4(&packed_kb4, 1, &mut kb4_out[..0]), Err(8101));
        // Tail-loop non-canonical limb (`>= KB_P`) for unpack_kb31 (count = 3) & unpack_kb4 (count = 1)
        let mut bad_tail31 = vec![0u8; packed31_len(3)];
        bad_tail31[0..4].copy_from_slice(&KB_P.to_le_bytes());
        assert_eq!(unpack_kb31(&bad_tail31, 3, &mut kb_out), Err(8102));
        let mut bad_tail4 = vec![0u8; packed31_len(4)];
        bad_tail4[0..4].copy_from_slice(&KB_P.to_le_bytes());
        assert_eq!(unpack_kb4(&bad_tail4, 1, &mut kb4_out), Err(8102));
        // Non-zero trailing padding bit for unpack_kb4 (count = 1 -> 124 bits -> 4 trailing padding bits in byte 15)
        let mut bad_pad4 = packed_kb4.clone();
        *bad_pad4.last_mut().unwrap() |= 0x80;
        assert_eq!(unpack_kb4(&bad_pad4, 1, &mut kb4_out), Err(8103));

        // 8105: digest_from_bytes wrong slice length (`!= 32`), plus 8102 non-canonical limb
        assert_eq!(digest_from_bytes(&[0u8; 31]), Err(8105));
        let mut bad_dig = [0u8; 32];
        bad_dig[0..4].copy_from_slice(&KB_P.to_le_bytes());
        assert_eq!(digest_from_bytes(&bad_dig), Err(8102));

        // 8200, 8201, 8202: verify_merkle_multiproof direct checks
        let mut sw_sc = Box::new(SwVerifyScratch::zeroed());
        let valid_idx = [0usize, 1, 2, 3, 4, 5, 6, 7];
        let dummy_leaves = [[0u8; 32]; 8];
        assert_eq!(
            verify_merkle_multiproof(HostSha256, &SW_1IN_UNION, &[0u8; 16], &[0u8; 32], &valid_idx[..7], &dummy_leaves, &[], &mut sw_sc),
            Err(8200)
        );
        let dup_idx = [0usize, 1, 1, 3, 4, 5, 6, 7];
        assert_eq!(
            verify_merkle_multiproof(HostSha256, &SW_1IN_UNION, &[0u8; 16], &[0u8; 32], &dup_idx, &dummy_leaves, &[], &mut sw_sc),
            Err(8200)
        );
        assert_eq!(
            verify_merkle_multiproof(HostSha256, &SW_1IN_UNION, &[0u8; 16], &[0u8; 32], &valid_idx, &dummy_leaves, &[0u8; 31], &mut sw_sc),
            Err(8201)
        );
        let too_many_auth = vec![0u8; (SW_1IN_UNION.max_auth_nodes + 1) * 32];
        assert_eq!(
            verify_merkle_multiproof(HostSha256, &SW_1IN_UNION, &[0u8; 16], &[0u8; 32], &valid_idx, &dummy_leaves, &too_many_auth, &mut sw_sc),
            Err(8202)
        );

        // 8210: verify_decs_prefix & verify_lvcs_open slice/weight-length checks
        let mut tr = FsTranscript::new(HostSha256, b"TEST-DECS|");
        assert_eq!(verify_decs_prefix(&SW_1IN_UNION, &[0u8; 10], &mut tr, &mut sw_sc), Err(8210));
        assert_eq!(
            verify_lvcs_open(HostSha256, &SW_1IN_UNION, &[0u8; 16], &[0u8; 32], &rw[..1], &cw, Kb4::ZERO, &mut tr, &proof[tail_off..], &mut sw_sc),
            Err(8210)
        );
        assert_eq!(
            verify_lvcs_open(HostSha256, &SW_1IN_UNION, &[0u8; 16], &[0u8; 32], &rw, &cw, Kb4::ZERO, &mut tr, &[0u8; 10], &mut sw_sc),
            Err(8210)
        );

        // 8220..8224, 8226, 8227: SwParams::validate individual boundary checks
        let mut p = SW_1IN_UNION;
        p.log_n = 15;
        assert_eq!(p.validate(), Err(8220));
        let mut p = SW_1IN_UNION;
        p.row_len = MAX_SW_COLS + 1;
        assert_eq!(p.validate(), Err(8221));
        let mut p = SW_1IN_UNION;
        p.b_col = 0;
        p.row_len = p.data_cols;
        assert_eq!(p.validate(), Err(8221));
        let mut p = SW_1IN_UNION;
        p.data_rows = MAX_SW_ROWS;
        assert_eq!(p.validate(), Err(8222));
        let mut p = SW_1IN_UNION;
        p.ell = MAX_SW_ELL + 1;
        assert_eq!(p.validate(), Err(8223));
        let mut p = SW_1IN_UNION;
        p.eta = MAX_SW_ETA + 1;
        assert_eq!(p.validate(), Err(8224));
        let mut p = SW_1IN_UNION;
        p.pow_bits = 29;
        assert_eq!(p.validate(), Err(8226));
        let mut p = SW_1IN_UNION;
        p.max_auth_nodes = MAX_SW_AUTH + 1;
        assert_eq!(p.validate(), Err(8227));

        // --- CLASS 4: Structural Invariant Verification (`8225` implied by MAX_SW_COLS + MAX_SW_ELL <= 64) ---
        const { assert!(MAX_SW_COLS + MAX_SW_ELL <= 64, "8225 structural invariant: 37 + 8 = 45 <= 64"); }
        let _valid_p: SwParams = SW_1IN_UNION;
        assert_eq!(_valid_p.validate(), Ok(()));
    }

    /// Miri-targeted test exercising every verifier-path `unsafe` block and volatile cleanup helper
    /// (`field.rs` dot/poly/add_scaled, `sha_backend.rs` squeeze_kb, `poseidon2.rs`, `smallwood.rs`,
    /// `gkr.rs` forest/kb4 absorption + zeroizers, `wallet.rs` zeroizers + WOTS+ verifiers).
    #[test]
    fn miri_verifier_unsafe_paths_and_cleanups() {
        use crate::field::{dot_kb4_base, dot_kb4_kb4, dot_kb_base, Kb, Kb4};
        use crate::gkr::{hash_gkr_forest_snapshot, validate_public_inputs, AudrenPublicInputs, FOREST_SUBTREES, SUITE_1IN_UNION, ZERO_NOTE_DIGEST};
        use crate::poseidon2::{hash_note, poseidon2_trace};
        use crate::sha_backend::FsTranscript;
        use crate::smallwood::{verify_decs_prefix, verify_merkle_multiproof, SwVerifyScratch, SW_1IN_UNION};
        use crate::wallet::card_pq::{verify_card_reclaim_sig, verify_card_sig, verify_card_swap_sig, CardSwap, CardTap};

        // 1. field.rs ALL unsafe paths: dot_kb_base (n<=508 AND n>508), dot_kb4_base (n<=252 AND n>252 + tail), dot_kb4_kb4
        let a_short: Vec<Kb> = (1..=37u32).map(Kb).collect();
        let a_long: Vec<Kb> = (1..=525u32).map(Kb).collect();
        let b_short: Vec<Kb4> = (1..=37u32).map(|i| Kb4([Kb(i), Kb(i + 1), Kb(i + 2), Kb(i + 3)])).collect();
        let b_long: Vec<Kb4> = (1..=261u32).map(|i| Kb4([Kb(i), Kb(i + 1), Kb(i + 2), Kb(i + 3)])).collect();
        assert_ne!(dot_kb_base(&a_short, &a_short), Kb::ZERO);
        assert_ne!(dot_kb_base(&a_long, &a_long), Kb::ZERO);
        assert_ne!(dot_kb4_base(&b_short, &a_short), Kb4::ZERO);
        assert_ne!(dot_kb4_base(&b_long, &a_long[..261]), Kb4::ZERO);
        assert_ne!(dot_kb4_kb4(&b_short, &b_short), Kb4::ZERO);

        // 2. sha_backend.rs:260 unsafe squeeze_kb
        let mut tr = FsTranscript::new(HostSha256, b"MIRI-TR|");
        let mut sq = [Kb::ZERO; 64];
        tr.squeeze_kb(b"SQ|", &mut sq);
        assert!(sq.iter().all(|x| x.0 < crate::field::KB_P));

        // 3. poseidon2.rs trace + Drop volatile zeroizers (lines 472..482)
        let p2_tr = poseidon2_trace(&[Kb(1); 32], 0);
        assert_ne!(p2_tr.out_digest, ZERO_NOTE_DIGEST);
        drop(p2_tr);
        let cm = hash_note(&[Kb(2); 8], &[Kb(3); 8], Kb(100), Kb::ZERO, Kb::ZERO, [Kb(4), Kb(5)]);
        assert_ne!(cm, ZERO_NOTE_DIGEST);

        // 4. gkr.rs canonical forest snapshot unsafe byte view + validate_public_inputs
        let roots = [cm; FOREST_SUBTREES];
        let base_pos = [0u32; FOREST_SUBTREES];
        let fh = hash_gkr_forest_snapshot(HostSha256, &roots, &base_pos);
        assert_ne!(fh, [0u8; 32]);
        let pub_in = AudrenPublicInputs {
            suite_id: SUITE_1IN_UNION,
            domain_ctx: b"MIRI-PUB",
            forest_roots: &roots,
            forest_base_pos: &base_pos,
            nf1: cm,
            nf2: [Kb::ZERO; 8],
            cm_chg: cm,
            has_chg: true,
            cm_bob: ZERO_NOTE_DIGEST,
            has_bob: false,
            pub_total: 100,
            pub_asset: [Kb(4), Kb(5)],
        };
        assert!(validate_public_inputs(&pub_in).is_ok());

        // 5. smallwood.rs verify_decs_prefix + verify_merkle_multiproof + SwVerifyScratch
        let mut sw_sc = Box::new(SwVerifyScratch::zeroed());
        let decs_zeros = vec![0u8; SW_1IN_UNION.decs_bytes_len()];
        assert_eq!(verify_decs_prefix(&SW_1IN_UNION, &decs_zeros, &mut tr, &mut sw_sc), Ok(()));
        let valid_idx = [0usize, 1, 2, 3, 4, 5, 6, 7];
        let dummy_leaves = [[0u8; 32]; 8];
        assert_eq!(
            verify_merkle_multiproof(HostSha256, &SW_1IN_UNION, &[0u8; 16], &[0u8; 32], &valid_idx, &dummy_leaves, &[], &mut sw_sc),
            Err(8203)
        );

        // 6. Card verifiers
        let (a, dest) = ([0x9au8; 32], [0x34u8; 32]);
        let tap = CardTap { leaf_idx: 0, expiry_slot: 100, recipient: &dest, relayer: &a, amount: 10, fee: 0, flags: 0 };
        let swap = CardSwap {
            leaf_idx: 0,
            expiry_slot: 100,
            dst_ata: &dest,
            router_prog: &a,
            bound_payer: &a,
            max_in: 10,
            min_out: 5,
            flags: 0,
            router_ix_hash: &a,
            router_accs_hash: &a,
        };
        assert_eq!(verify_card_reclaim_sig(HostSha256, &a, &a, &a, &dest, &[0u8; 576]), Err(8603));
        assert_eq!(verify_card_sig(HostSha256, &a, &a, &a, &tap, &[0u8; 896]), Err(8601));
        assert_eq!(verify_card_swap_sig(HostSha256, &a, &a, &a, &swap, &[0u8; 896]), Err(8601));
    }
}
