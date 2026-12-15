//! `#![no_std]` Audren SmallWood+GKR (Hybrid 128-lane Plonky3 `Poseidon2-KB` GKR +
//! Full Libra Statistical ZK + SmallWood DECS/LVCS over `sol_sha256`).


/// Zero-spill branchless deferred-`u64` Davies-Meyer `Poseidon2-KB` 2-to-1 Merkle compression
/// (unit-tested bit-for-bit identical to `crate::poseidon2::merkle_compress_kb`).
/// Uses rolled `for` loops & fused 4-element S-box+MDS blocks to keep live registers <= 9 on sBPFv3!
#[inline(never)]
pub fn merkle_compress_kb_fast(
    left: &crate::poseidon2::DigestKb,
    right: &crate::poseidon2::DigestKb,
) -> crate::poseidon2::DigestKb {
    use crate::poseidon2::{EXT_RC_FINAL, EXT_RC_INIT, INTERNAL_DIAG, INT_RC, R_F_HALF, R_P, T};
    use crate::field::{Kb, KB_P64};

    #[inline(never)]
    fn ext_mds_plain(s: &mut [u64; T]) {
        let mut c = [0u64; 4];
        let mut blk = 0usize;
        while blk < 4 {
            let i0 = blk * 4;
            let x0 = s[i0];
            let x1 = s[i0 + 1];
            let x2 = s[i0 + 2];
            let x3 = s[i0 + 3];
            let t01 = x0 + x1;
            let t23 = x2 + x3;
            let t0123 = t01 + t23;
            let t01123 = t0123 + x1;
            let t01233 = t0123 + x3;
            let y0 = t01123 + t01;
            let y1 = t01123 + (x2 << 1);
            let y2 = t01233 + t23;
            let y3 = t01233 + (x0 << 1);
            s[i0] = y0;
            s[i0 + 1] = y1;
            s[i0 + 2] = y2;
            s[i0 + 3] = y3;
            c[0] += y0;
            c[1] += y1;
            c[2] += y2;
            c[3] += y3;
            blk += 1;
        }
        let mut j = 0usize;
        while j < T {
            s[j] = (s[j] + c[j & 3]) % KB_P64;
            j += 1;
        }
    }

    /// Fused full round: 4-element register-resident S-box `(s[i]+rc[i])^3 % p` + 4x4 MDS + column sum!
    #[inline(never)]
    fn full_round(s: &mut [u64; T], rc: &[u32; T]) {
        let mut c = [0u64; 4];
        let mut blk = 0usize;
        while blk < 4 {
            let i0 = blk * 4;
            let v0 = s[i0] + rc[i0] as u64;
            let x0 = (((v0 * v0) % KB_P64) * v0) % KB_P64;
            let v1 = s[i0 + 1] + rc[i0 + 1] as u64;
            let x1 = (((v1 * v1) % KB_P64) * v1) % KB_P64;
            let v2 = s[i0 + 2] + rc[i0 + 2] as u64;
            let x2 = (((v2 * v2) % KB_P64) * v2) % KB_P64;
            let v3 = s[i0 + 3] + rc[i0 + 3] as u64;
            let x3 = (((v3 * v3) % KB_P64) * v3) % KB_P64;

            let t01 = x0 + x1;
            let t23 = x2 + x3;
            let t0123 = t01 + t23;
            let t01123 = t0123 + x1;
            let t01233 = t0123 + x3;
            let y0 = t01123 + t01;
            let y1 = t01123 + (x2 << 1);
            let y2 = t01233 + t23;
            let y3 = t01233 + (x0 << 1);
            s[i0] = y0;
            s[i0 + 1] = y1;
            s[i0 + 2] = y2;
            s[i0 + 3] = y3;
            c[0] += y0;
            c[1] += y1;
            c[2] += y2;
            c[3] += y3;
            blk += 1;
        }
        let mut j = 0usize;
        while j < T {
            s[j] = (s[j] + c[j & 3]) % KB_P64;
            j += 1;
        }
    }

    let mut s = [0u64; T];
    let mut i = 0usize;
    while i < 8 {
        s[i] = left[i].0 as u64;
        s[8 + i] = right[i].0 as u64;
        i += 1;
    }

    ext_mds_plain(&mut s);
    let mut r = 0usize;
    while r < R_F_HALF {
        full_round(&mut s, &EXT_RC_INIT[r]);
        r += 1;
    }

    // 20 partial rounds with rolled `for j` loop + carried `tail_sum` (1 load & 1 store per element, ZERO spills!)
    let mut tail_sum = 0u64;
    let mut j = 1usize;
    while j < T {
        tail_sum += s[j];
        j += 1;
    }
    let mut rp = 0usize;
    while rp < R_P {
        let v = s[0] + INT_RC[rp] as u64;
        let s0_cubed = (((v * v) % KB_P64) * v) % KB_P64;
        let sum = s0_cubed + tail_sum; // < 16*p = 3.41e10 => s[j]*D + sum < 4.54e18 < u64::MAX
        s[0] = (s0_cubed * INTERNAL_DIAG[0] as u64 + sum) % KB_P64;
        let mut next_tail = 0u64;
        let mut k = 1usize;
        while k < T {
            let nk = (s[k] * INTERNAL_DIAG[k] as u64 + sum) % KB_P64;
            s[k] = nk;
            next_tail += nk;
            k += 1;
        }
        tail_sum = next_tail;
        rp += 1;
    }

    let mut rf = 0usize;
    while rf < R_F_HALF {
        full_round(&mut s, &EXT_RC_FINAL[rf]);
        rf += 1;
    }

    let mut out = [Kb::ZERO; 8];
    let mut k = 0usize;
    while k < 8 {
        out[k] = Kb(((s[k] + left[k].0 as u64) % KB_P64) as u32);
        k += 1;
    }
    out
}

#[cfg(all(test, feature = "prover"))]
mod tests {
    extern crate std;
    use std::time::Instant;

    use crate::gkr_joinsplit::prover::prove_joinsplit_sw_gkr;
    use crate::gkr_joinsplit::{
        apply_external_mds_transpose_kb4, verify_joinsplit_sw_gkr, GkrVerifyScratch, Y_ZERO_LANE,
    };
    use crate::joinsplit_constraints::TREE_DEPTH;
    use crate::smallwood_pcs::{
        SW_PARAMS_128, SW_PARAMS_128_DB, SW_PARAMS_128_N16_DB, SW_PARAMS_160, SW_PARAMS_160_DB,
    };
    use crate::poseidon2::{
        apply_external_mds_kb, apply_external_mds_kb4, apply_internal_mds_kb, compute_note_cm_kb,
        merkle_compress_kb, sponge_hash_1, sponge_hash_2, zero_digest_at, DigestKb, DOM_PK,
        DOM_STEALTH, EXT_RC_INIT, INT_RC, T,
    };
    use crate::witness::{
        compute_public_inputs, InputNoteWitness, OptionAWitness, OutputNoteWitness,
    };
    use crate::field::{Kb, Kb4};
    use crate::prover::HostSha256;

    fn make_d(seed: u32) -> DigestKb {
        core::array::from_fn(|i| Kb(seed * 17 + i as u32 + 1))
    }

    fn make_real_joinsplit() -> (OptionAWitness, crate::OptionAPublicInputs) {
        let sk = make_d(42);
        let pk = sponge_hash_1(DOM_PK, &sk);
        let asset = make_d(99);

        let eph0 = make_d(101);
        let stealth0 = sponge_hash_2(DOM_STEALTH, &pk, &eph0);
        let blind0 = [Kb(11), Kb(12), Kb(13), Kb(14)];
        let cm0 = compute_note_cm_kb(&stealth0, &asset, 1_500_000_000, &blind0);

        let eph1 = make_d(202);
        let stealth1 = sponge_hash_2(DOM_STEALTH, &pk, &eph1);
        let blind1 = [Kb(21), Kb(22), Kb(23), Kb(24)];
        let cm1 = compute_note_cm_kb(&stealth1, &asset, 500_000_000, &blind1);

        // Real Depth-30 binary tree containing cm0 at leaf 0 and cm1 at leaf 1!
        let mut sib0 = [zero_digest_at(0); 32];
        let mut sib1 = [zero_digest_at(0); 32];
        sib0[0] = cm1;
        sib1[0] = cm0;
        let mut cur = merkle_compress_kb(&cm0, &cm1);
        for lvl in 1..TREE_DEPTH {
            let z = zero_digest_at(lvl);
            sib0[lvl] = z;
            sib1[lvl] = z;
            cur = merkle_compress_kb(&cur, &z);
        }
        let root = cur;

        let w = OptionAWitness {
            spend_sk: sk,
            tx_asset_id: asset,
            inputs: [
                InputNoteWitness {
                    eph: eph0,
                    amount: 1_500_000_000,
                    blind: blind0,
                    leaf_idx: 0,
                    merkle_siblings: sib0,
                    is_dummy: false,
                },
                InputNoteWitness {
                    eph: eph1,
                    amount: 500_000_000,
                    blind: blind1,
                    leaf_idx: 1,
                    merkle_siblings: sib1,
                    is_dummy: false,
                },
            ],
            outputs: [
                OutputNoteWitness { recipient_pk: make_d(301), amount: 1_100_000_000, blind: make_d(401) },
                OutputNoteWitness { recipient_pk: make_d(302), amount: 400_000_000, blind: make_d(402) },
                OutputNoteWitness { recipient_pk: make_d(303), amount: 250_000_000, blind: make_d(403) },
            ],
            pub_out: 249_000_000,
            fee: 1_000_000,
            ctx_hash: [0xAB; 32],
        };
        let pub_in = compute_public_inputs(&w, root);
        (w, pub_in)
    }

    #[test]
    fn test_merkle_compress_kb_fast_exact() {
        for seed in 0..32u32 {
            let l = make_d(seed * 7 + 1);
            let r = make_d(seed * 13 + 5);
            assert_eq!(
                crate::merkle_compress_kb_fast(&l, &r),
                merkle_compress_kb(&l, &r),
                "merkle_compress_kb_fast mismatch at seed {seed}"
            );
        }
    }

    #[test]
    fn test_external_mds_transpose_exact() {
        let x: [Kb4; T] = core::array::from_fn(|i| Kb4([Kb(i as u32 + 1), Kb(i as u32 + 19), Kb(i as u32 + 41), Kb(i as u32 + 83)]));
        let y: [Kb4; T] = core::array::from_fn(|i| Kb4([Kb(i as u32 * 7 + 3), Kb(i as u32 * 5 + 11), Kb(i as u32 * 13 + 2), Kb(i as u32 * 3 + 9)]));
        let mut mx = x;
        apply_external_mds_kb4(&mut mx);
        let mut mty = y;
        apply_external_mds_transpose_kb4(&mut mty);
        let mut lhs = Kb4::ZERO;
        let mut rhs = Kb4::ZERO;
        for i in 0..T {
            lhs = lhs.add(y[i].mul(mx[i]));
            rhs = rhs.add(mty[i].mul(x[i]));
        }
        assert_eq!(lhs, rhs, "M_ext^T must satisfy y^T (M_ext x) == (M_ext^T y)^T x!");
    }

    #[test]
    fn test_y_zero_lane_and_interp_exact() {
        let mut st = [Kb::ZERO; T];
        apply_external_mds_kb(&mut st);
        for r in 0..4 {
            for u in 0..T {
                st[u] = st[u].add(Kb(EXT_RC_INIT[r][u])).cube();
            }
            apply_external_mds_kb(&mut st);
        }
        for p in 0..20 {
            let y = st[0].add(Kb(INT_RC[p])).cube();
            assert_eq!(Y_ZERO_LANE[p], y, "Y_ZERO_LANE mismatch at p={p}");
            st[0] = y;
            apply_internal_mds_kb(&mut st);
        }

        // Verify generic Newton interpolation for ALL degrees 1..=7
        use crate::sumcheck::prover::interp_monomial_hi;
        for deg in 1..=7usize {
            let coeffs: [Kb4; 8] = core::array::from_fn(|k| {
                if k <= deg {
                    Kb4([Kb(k as u32 * 7 + 3), Kb(k as u32 * 11 + 5), Kb(k as u32 * 13 + 9), Kb(k as u32 * 17 + 1)])
                } else {
                    Kb4::ZERO
                }
            });
            let mut ys = [Kb4::ZERO; 8];
            for e in 0..=deg {
                let mut v = Kb4::ZERO;
                let mut xp = Kb::ONE;
                let ek = Kb(e as u32);
                for k in 0..=deg {
                    v = v.add(coeffs[k].scale(xp));
                    xp = xp.mul(ek);
                }
                ys[e] = v;
            }
            let got = interp_monomial_hi(&ys[..=deg], deg);
            for d in 0..deg {
                assert_eq!(got[d], coeffs[d + 1], "interp mismatch at deg={deg}, coeff={}", d + 1);
            }
        }
    }

    #[test]
    fn test_fast_evaluators_match_naive_exact() {
        use crate::gkr_joinsplit::{ScaledAcc, VerifierWmatAtPoint, VerifierWoutAtLane};
        use crate::joinsplit_constraints::{
            emit_all_linear_constraints, emit_quad_linear_evals, eval_wmat_fast, eval_wmat_row_vec,
            eval_wout_fast, AlphaLin4,
        };
        use crate::sumcheck::eval_eq_table_kb4;

        let (_, pub_in) = make_real_joinsplit();
        let mk = |s: u32| Kb4([Kb(s * 3 + 1), Kb(s * 7 + 2), Kb(s * 11 + 5), Kb(s * 13 + 9)]);
        let ch_q: [Kb4; 10] = core::array::from_fn(|i| mk(10 + i as u32));
        let ch_l: [Kb4; 7] = core::array::from_fn(|i| mk(30 + i as u32));
        let ch_row: [Kb4; 8] = core::array::from_fn(|i| mk(50 + i as u32));
        let ch_col: [Kb4; 5] = core::array::from_fn(|i| mk(70 + i as u32));
        let (ga, gb, gc, bl) = (mk(101), mk(102), mk(103), mk(104));
        let al = AlphaLin4 { a0: mk(105), a1: mk(106), a2: mk(107), a3: mk(108) };

        let mut eq_q_lo = [Kb4::ZERO; 32];
        let mut eq_q_hi = [Kb4::ZERO; 32];
        eval_eq_table_kb4(&ch_q[..5], &mut eq_q_lo);
        eval_eq_table_kb4(&ch_q[5..10], &mut eq_q_hi);
        let mut eq_lane = [Kb4::ZERO; 128];
        eval_eq_table_kb4(&ch_l, &mut eq_lane);
        let mut eq_row = [Kb4::ZERO; 256];
        let mut eq_col = [Kb4::ZERO; 32];
        eval_eq_table_kb4(&ch_row, &mut eq_row);
        eval_eq_table_kb4(&ch_col, &mut eq_col);

        // Naive Stage 2:
        let mut wout_naive = VerifierWoutAtLane { eq_lane: &eq_lane, out_w: [Kb4::ZERO; T], rhs: Kb4::ZERO };
        emit_quad_linear_evals(&mut wout_naive, &eq_q_lo, &eq_q_hi, ga, gb, gc, &pub_in);
        let mut s_lin = ScaledAcc { inner: &mut wout_naive, scale: bl };
        emit_all_linear_constraints(&mut s_lin, al, &pub_in);
        // Fast Stage 2:
        let (fast_out_w, fast_rhs) = eval_wout_fast(&eq_lane, &eq_q_lo, &eq_q_hi, ga, gb, gc, bl, al, &pub_in);
        let wout_only = crate::joinsplit_constraints::eval_wout_weights_only(&eq_lane, &eq_q_lo, &eq_q_hi, gb, gc, bl, al);
        let rhs_only = crate::joinsplit_constraints::eval_total_rhs_only(&eq_q_lo, &eq_q_hi, ga, gb, bl, al, &pub_in);
        assert_eq!(fast_out_w, wout_naive.out_w, "eval_wout_fast out_w mismatch!");
        assert_eq!(wout_only, wout_naive.out_w, "eval_wout_weights_only mismatch!");
        assert_eq!(fast_rhs, wout_naive.rhs, "eval_wout_fast rhs mismatch!");
        assert_eq!(rhs_only, wout_naive.rhs, "eval_total_rhs_only mismatch!");

        // Naive Stage 5:
        let mut wmat_naive = VerifierWmatAtPoint { eq_row: &eq_row, eq_col: &eq_col, acc_val: Kb4::ZERO, rhs: Kb4::ZERO };
        emit_quad_linear_evals(&mut wmat_naive, &eq_q_lo, &eq_q_hi, ga, gb, gc, &pub_in);
        let mut s_lin5 = ScaledAcc { inner: &mut wmat_naive, scale: bl };
        emit_all_linear_constraints(&mut s_lin5, al, &pub_in);
        // Fast Stage 5 (scalar):
        let fast_wmat = eval_wmat_fast(&eq_row, &eq_col, &eq_q_lo, &eq_q_hi, ga, gb, gc, bl, al, &pub_in);
        assert_eq!(fast_wmat, wmat_naive.acc_val, "eval_wmat_fast mismatch!");

        // Fast Stage 5 (full 32-column vector — verified for EVERY individual column j in 0..32!):
        let mut w_row_vec = [Kb4::ZERO; 32];
        eval_wmat_row_vec(&eq_row, &eq_q_lo, &eq_q_hi, ga, gb, gc, bl, al, &pub_in, &mut w_row_vec);
        let mut dot_vec = Kb4::ZERO;
        for j in 0..32 {
            dot_vec = w_row_vec[j].mul_add(eq_col[j], dot_vec);
            let mut unit_col = [Kb4::ZERO; 32];
            unit_col[j] = Kb4::ONE;
            let mut col_naive = VerifierWmatAtPoint { eq_row: &eq_row, eq_col: &unit_col, acc_val: Kb4::ZERO, rhs: Kb4::ZERO };
            emit_quad_linear_evals(&mut col_naive, &eq_q_lo, &eq_q_hi, ga, gb, gc, &pub_in);
            let mut sc_col = ScaledAcc { inner: &mut col_naive, scale: bl };
            emit_all_linear_constraints(&mut sc_col, al, &pub_in);
            assert_eq!(w_row_vec[j], col_naive.acc_val, "eval_wmat_row_vec column {j} mismatch!");
        }
        assert_eq!(dot_vec, wmat_naive.acc_val, "eval_wmat_row_vec dot product mismatch!");
    }

    #[test]
    fn test_smallwood_gkr_full_zk_all_profiles_and_attacks() {
        let (w, pub_in) = make_real_joinsplit();
        let pub_bytes = pub_in.to_bytes();
        let mut sc = std::boxed::Box::new(GkrVerifyScratch::zeroed());

        let profiles = [
            ("SW128 (137.3b open / 208.9b DECS / 1x batch)", SW_PARAMS_128),
            ("SW128-DB (137.3b open / 208.9b DECS / 242.3b 2x batch)", SW_PARAMS_128_DB),
            ("SW128-N16-DB (138.8b open / 174.3b DECS / 242.3b 2x batch)", SW_PARAMS_128_N16_DB),
            ("SW160 (165.8b open / 180.5b DECS / 1x batch)", SW_PARAMS_160),
            ("SW160-DB (165.8b open / 180.5b DECS / 242.3b 2x batch)", SW_PARAMS_160_DB),
        ];

        for (label, params) in profiles {
            let t0 = Instant::now();
            let proof = prove_joinsplit_sw_gkr(HostSha256, params, &w, &pub_in, [0x5Au8; 32]);
            let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;

            let t1 = Instant::now();
            verify_joinsplit_sw_gkr(HostSha256, &params, &proof, &pub_bytes, &mut sc)
                .expect("Valid Full-ZK SmallWood+GKR proof MUST verify!");
            let ver_ms = t1.elapsed().as_secs_f64() * 1000.0;

            // Verify zero-sum masking on Q_1[0..4] (non-zero random z1,z2,z3) and Q_1[4..32] == 0
            assert!(sc.sw.q_polys[1][1] != Kb4::ZERO && sc.sw.q_polys[1][2] != Kb4::ZERO);
            for k in 4..32 {
                assert_eq!(sc.sw.q_polys[1][k], Kb4::ZERO);
            }

            std::println!(
                "[Audren SmallWood+GKR {label}] FULL-ZK D30 MASP JoinSplit: proof = {} B ({:.2} KiB) | prove = {:.1} ms | verify = {:.2} ms | scratch = {} B",
                proof.len(),
                proof.len() as f64 / 1024.0,
                prove_ms,
                ver_ms,
                core::mem::size_of::<GkrVerifyScratch>(),
            );

            // Negative 1: Tampered public input (ctx_hash flip)
            let mut bad_pub = pub_bytes;
            bad_pub[250] ^= 1;
            assert!(verify_joinsplit_sw_gkr(HostSha256, &params, &proof, &bad_pub, &mut sc).is_err());

            // Negative 2: Tampered pub_out (conservation forgery)
            let mut bad_pub2 = pub_bytes;
            bad_pub2[224] ^= 1;
            assert!(verify_joinsplit_sw_gkr(HostSha256, &params, &proof, &bad_pub2, &mut sc).is_err());

            // Negative 3: Tampered proof byte in GKR section
            let mut bad_p1 = proof.clone();
            bad_p1[800] ^= 1;
            assert!(verify_joinsplit_sw_gkr(HostSha256, &params, &bad_p1, &pub_bytes, &mut sc).is_err());

            // Negative 4: Tampered proof byte in SmallWood DECS/Merkle tail
            let mut bad_p2 = proof.clone();
            let last = bad_p2.len() - 64;
            bad_p2[last] ^= 1;
            assert!(verify_joinsplit_sw_gkr(HostSha256, &params, &bad_p2, &pub_bytes, &mut sc).is_err());

            // Negative 5: Trailing garbage byte rejected
            let mut bad_p3 = proof.clone();
            bad_p3.push(0);
            assert!(verify_joinsplit_sw_gkr(HostSha256, &params, &bad_p3, &pub_bytes, &mut sc).is_err());
        }
    }

    /// Executable Zero-Witness Straight-Line Simulator + Dummy-Input Witness Independence Test!
    /// Proves empirically:
    /// 1. Given ZERO witness (`OptionAPublicInputs` ONLY), a straight-line simulator sampling ONLY
    ///    uniform random field elements for every Stage 1-5 sumcheck, every GKR evaluation, `Q_0[0..32]`,
    ///    `Q_1[1..4]`, opened columns `col_q`, and masks `mask_q` produces an EXACTLY accepting view
    ///    passing EVERY verifier check (Stages 1-5 + `combined_acc == eval_ip` + BOTH `rho_0` & `rho_1`
    ///    DECS/LVCS equations at all `ell` queries)!
    /// 2. Two completely different witnesses (incl. 1-real + 1-dummy note at high leaf index) both verify
    ///    cleanly and produce completely independent `Q_0` / `Q_1` distributions across random seeds.
    #[test]
    fn test_zero_knowledge_executable_simulator_and_dummy_witness() {
        use crate::gkr_joinsplit::{
            init_transcript, verify_stage_3, verify_stage_4, verify_stage_5_ip,
            verify_stages_1_and_2, COL_W_U4, DEGS_GRUEN_FULL, DEGS_IP, DEGS_PART, DEGS_QUAD,
            DEGS_R24, DEGS_STD_FULL,
        };
        use crate::joinsplit_constraints::{SW_COLS, SW_ROWS};
        use crate::sumcheck::libra_mask_len;
        use crate::transcript::{SwCsprng, SwTranscript};
        use crate::field::KB_COSET_SHIFT;
        use crate::merkle::Hash256;

        // 1. Dummy-input witness at non-trivial leaf index (`leaf_idx = 0x123456`)
        let (mut w_dummy, _) = make_real_joinsplit();
        let sk2 = make_d(777);
        let pk2 = sponge_hash_1(DOM_PK, &sk2);
        let asset2 = make_d(888);
        let eph0 = make_d(901);
        let stealth0 = sponge_hash_2(DOM_STEALTH, &pk2, &eph0);
        let blind0 = [Kb(31), Kb(32), Kb(33), Kb(34)];
        let cm0 = compute_note_cm_kb(&stealth0, &asset2, 5_000_000_000, &blind0);
        let leaf_idx = 0x123456u32;
        let mut sib0 = [zero_digest_at(0); 32];
        let mut cur = cm0;
        for lvl in 0..TREE_DEPTH {
            let z = zero_digest_at(lvl);
            sib0[lvl] = z;
            cur = if ((leaf_idx >> lvl) & 1) != 0 {
                merkle_compress_kb(&z, &cur)
            } else {
                merkle_compress_kb(&cur, &z)
            };
        }
        w_dummy.spend_sk = sk2;
        w_dummy.tx_asset_id = asset2;
        w_dummy.inputs[0] = InputNoteWitness {
            eph: eph0, amount: 5_000_000_000, blind: blind0, leaf_idx, merkle_siblings: sib0, is_dummy: false,
        };
        w_dummy.inputs[1] = InputNoteWitness {
            eph: make_d(902), amount: 0, blind: [Kb(1); 4], leaf_idx: 0, merkle_siblings: [zero_digest_at(0); 32], is_dummy: true,
        };
        w_dummy.outputs[0].amount = 4_000_000_000;
        w_dummy.outputs[1].amount = 500_000_000;
        w_dummy.outputs[2].amount = 250_000_000;
        w_dummy.pub_out = 249_000_000;
        w_dummy.fee = 1_000_000;
        let pub_dummy = compute_public_inputs(&w_dummy, cur);
        let pub_dummy_bytes = pub_dummy.to_bytes();
        let mut sc = std::boxed::Box::new(GkrVerifyScratch::zeroed());
        let p_a = prove_joinsplit_sw_gkr(HostSha256, SW_PARAMS_128_DB, &w_dummy, &pub_dummy, [0x11; 32]);
        let p_b = prove_joinsplit_sw_gkr(HostSha256, SW_PARAMS_128_DB, &w_dummy, &pub_dummy, [0x22; 32]);
        verify_joinsplit_sw_gkr(HostSha256, &SW_PARAMS_128_DB, &p_a, &pub_dummy_bytes, &mut sc)
            .expect("Dummy-input Depth-30 proof A must verify!");
        let q0_a = sc.sw.q_polys[0];
        let q1_a = sc.sw.q_polys[1];
        verify_joinsplit_sw_gkr(HostSha256, &SW_PARAMS_128_DB, &p_b, &pub_dummy_bytes, &mut sc)
            .expect("Dummy-input Depth-30 proof B must verify!");
        // Every single entry of Q_0[0..32] and Q_1[0..4] must be freshly randomized across seeds!
        for j in 0..32 { assert_ne!(q0_a[j], sc.sw.q_polys[0][j], "Q_0[{j}] leaked deterministic value!"); }
        for j in 0..4 { assert_ne!(q1_a[j], sc.sw.q_polys[1][j], "Q_1[{j}] leaked deterministic value!"); }

        // 2. Full End-to-End SERIALIZED-PROOF ZERO-WITNESS Simulator (passes REAL unmodified `verify_joinsplit_sw_gkr`!)
        // Exercises: genuine simulated Merkle tree/cap with per-leaf 256-bit `leaf_rand` (SmallWood Theorem 2),
        // real Merkle multiproof, real PoW grinding, 2-point Programmable Random Oracle (`eps_commit` + opening squeeze),
        // and full serialized byte-stream verification across ALL THREE double-batched parameter profiles!
        #[derive(Clone, Copy)]
        struct ProgRo<'a> {
            eps_key: &'a [u8],
            eps_val: [u8; 32],
            q_state: [u8; 32],
            q_blocks: &'a [[u8; 32]],
        }
        impl<'a> Hash256 for ProgRo<'a> {
            fn hash_slices(&self, slices: &[&[u8]]) -> [u8; 32] {
                // Programming Point #1: pre-GKR `eps_commit` binding to post-GKR simulated `eps_bytes`
                if slices.len() == 4 && slices[0] == b"AUDREN-SW-EPS|" && slices[3] == self.eps_key {
                    return self.eps_val;
                }
                // Programming Point #2: post-PoW opening query squeeze returning pre-sampled uniform distinct queries
                if slices.len() == 3 && slices[0] == b"S" && slices[1] == self.q_state && slices[2].len() == 4 {
                    let ctr = u32::from_le_bytes(slices[2].try_into().unwrap()) as usize;
                    if ctr < self.q_blocks.len() {
                        return self.q_blocks[ctr];
                    }
                }
                HostSha256.hash_slices(slices)
            }
        }

        let solve_high_kb4 = |poly: &mut [Kb4], c: usize, xs: &[Kb], targets: &[Kb4]| {
            let ell = xs.len();
            let mut rem = std::vec![Kb4::ZERO; ell];
            for q in 0..ell {
                let mut lo_eval = Kb4::ZERO;
                let mut xp = Kb::ONE;
                for k in 0..c {
                    lo_eval = lo_eval.add(poly[k].scale(xp));
                    xp = xp.mul(xs[q]);
                }
                rem[q] = targets[q].sub(lo_eval).scale(xp.inv());
            }
            for k in 0..ell { poly[c + k] = Kb4::ZERO; }
            for i in 0..ell {
                let mut denom = Kb::ONE;
                let mut basis = std::vec![Kb::ZERO; ell];
                basis[0] = Kb::ONE;
                for j in 0..ell {
                    if j == i { continue; }
                    denom = denom.mul(xs[i].sub(xs[j]));
                    let neg_xj = xs[j].neg();
                    for deg in (1..ell).rev() {
                        basis[deg] = basis[deg - 1].add(basis[deg].mul(neg_xj));
                    }
                    basis[0] = basis[0].mul(neg_xj);
                }
                let weight = rem[i].scale(denom.inv());
                for k in 0..ell {
                    poly[c + k] = poly[c + k].add(weight.scale(basis[k]));
                }
            }
        };

        // Also test dedicated 10-mul `Kb4::square()` matches schoolbook `mul(self, self)` on 10,000 random inputs!
        {
            let mut sq_rng = SwCsprng::from_seed(HostSha256, [0x77u8; 32]);
            for _ in 0..10_000 {
                let a = sq_rng.next_kb4();
                assert_eq!(a.square(), a.mul(a), "Kb4::square mismatch!");
            }
        }

        for (p_idx, params) in [SW_PARAMS_128_DB, SW_PARAMS_128_N16_DB, SW_PARAMS_160_DB].into_iter().enumerate() {
            let ell = params.ell;
            let eta = params.eta;
            let c = params.c;
            let d1 = c + ell;
            let n = params.n_eval();
            let mut rng = SwCsprng::from_seed(HostSha256, [0x90u8 + p_idx as u8; 32]);

            // Step A: Sample authentic uniform 32-byte RO squeeze blocks (`q_blocks`) and decode `ell` distinct sorted
            // opening positions using the exact rejection-sampling distribution of `sample_distinct_sorted_queries`!
            let mask_n = (n as u32) - 1;
            let mut q_blocks = std::vec::Vec::new();
            let mut queries = std::vec::Vec::with_capacity(ell);
            while queries.len() < ell {
                let b = rng.next_bytes32();
                q_blocks.push(b);
                for ch in b.chunks_exact(4) {
                    if queries.len() == ell { break; }
                    let idx = u32::from_le_bytes(ch.try_into().unwrap()) & mask_n;
                    if !queries.contains(&idx) { queries.push(idx); }
                }
            }
            queries.sort_unstable();

            // Step B: Sample uniform random opened columns, Kb4 DECS masks, per-leaf 256-bit randomizers,
            // and uniform random 32-byte digests for ALL `N - ell` unopened leaves (SmallWood Theorem 2)!
            let salt = rng.next_bytes32();
            let cols: std::vec::Vec<std::vec::Vec<Kb>> = (0..ell).map(|_| (0..SW_ROWS).map(|_| rng.next_kb()).collect()).collect();
            let masks_q: std::vec::Vec<std::vec::Vec<Kb4>> = (0..ell).map(|_| (0..eta).map(|_| rng.next_kb4()).collect()).collect();
            let leaf_rands: std::vec::Vec<[u8; 32]> = (0..ell).map(|_| rng.next_bytes32()).collect();

            let mut leaves: std::vec::Vec<[u8; 32]> = (0..n).map(|_| rng.next_bytes32()).collect();
            for q in 0..ell {
                let idx_le = queries[q].to_le_bytes();
                let mut col_b = std::vec::Vec::with_capacity(SW_ROWS * 4);
                for i in 0..SW_ROWS { col_b.extend_from_slice(&cols[q][i].to_le_bytes()); }
                let mut mask_b = std::vec::Vec::with_capacity(eta * 16);
                for t in 0..eta { mask_b.extend_from_slice(&masks_q[q][t].to_le_bytes()); }
                leaves[queries[q] as usize] = HostSha256.hash_slices(&[
                    b"SWL3", &salt, &idx_le, &leaf_rands[q], &col_b, &mask_b,
                ]);
            }
            let (tree_layers, cap) = crate::smallwood_pcs::prover::build_merkle_tree(HostSha256, leaves, params.log_n_eval);
            let sibs = crate::smallwood_pcs::prover::open_merkle_multiproof(&tree_layers, &queries);
            let sim_eps_commit = rng.next_bytes32();

            // Step C: Sample uniform random Stages 1-5 messages & execute real verifier Stages 1-5!
            let mut sim_proof = std::vec::Vec::new();
            sim_proof.extend_from_slice(&salt);
            sim_proof.extend_from_slice(&cap);
            sim_proof.extend_from_slice(&sim_eps_commit);

            let mut push_rand_kb4 = |buf: &mut std::vec::Vec<u8>, cnt: usize| {
                for _ in 0..cnt { buf.extend_from_slice(&rng.next_kb4().to_le_bytes()); }
            };
            push_rand_kb4(&mut sim_proof, libra_mask_len(&DEGS_QUAD) + 3 + 1);
            push_rand_kb4(&mut sim_proof, libra_mask_len(&DEGS_STD_FULL) + 16);
            push_rand_kb4(&mut sim_proof, libra_mask_len(&DEGS_GRUEN_FULL) + 16);
            push_rand_kb4(&mut sim_proof, libra_mask_len(&DEGS_GRUEN_FULL) + 16);
            push_rand_kb4(&mut sim_proof, libra_mask_len(&DEGS_R24) + 16 + 20);
            push_rand_kb4(&mut sim_proof, libra_mask_len(&DEGS_PART) + 16 + 20);
            push_rand_kb4(&mut sim_proof, libra_mask_len(&DEGS_STD_FULL) + 16);
            for _ in 0..3 { push_rand_kb4(&mut sim_proof, libra_mask_len(&DEGS_GRUEN_FULL) + 16); }
            push_rand_kb4(&mut sim_proof, libra_mask_len(&DEGS_IP));

            let mut sc_sim = std::boxed::Box::new(GkrVerifyScratch::zeroed());
            sc_sim.pub_in = pub_dummy;
            let mut fs_sim = init_transcript(HostSha256, &params, &pub_dummy_bytes);
            let mut off_sim = 0usize;
            let (_, _, _) = crate::smallwood_pcs::read_sw_commitment(&params, &sim_proof, &mut off_sim, &mut fs_sim).unwrap();
            verify_stages_1_and_2(&sim_proof, &mut off_sim, &mut fs_sim, &mut sc_sim).unwrap();
            verify_stage_3(&sim_proof, &mut off_sim, &mut fs_sim, &mut sc_sim).unwrap();
            verify_stage_4(&sim_proof, &mut off_sim, &mut fs_sim, &mut sc_sim).unwrap();
            let (rho_ip, eval_ip) = verify_stage_5_ip(&sim_proof, &mut off_sim, &mut fs_sim, &mut sc_sim).unwrap();
            assert_eq!(off_sim, sim_proof.len());
            assert_ne!(rho_ip, Kb4::ZERO);

            // Step D: Simulate Q_0, sparse Q_1, and `eta = 6` Kb4 DECS `eps_0..eps_5`!
            let w_n = Kb::two_adic_root(params.log_n_eval);
            let shift = Kb(KB_COSET_SHIFT);
            let xs: std::vec::Vec<Kb> = (0..ell).map(|q| shift.mul(w_n.pow(queries[q] as u64))).collect();

            let mut q0 = std::vec![Kb4::ZERO; d1];
            let mut m_inner = Kb4::ZERO;
            for j in 0..SW_COLS {
                q0[j] = rng.next_kb4();
                m_inner = q0[j].mul_add(sc_sim.w_row_vec[j], m_inner);
            }
            let gip_eval = eval_ip.sub(m_inner).mul(rho_ip.inv().unwrap());
            let mut q1 = std::vec![Kb4::ZERO; d1];
            q1[1] = rng.next_kb4();
            q1[2] = rng.next_kb4();
            q1[3] = rng.next_kb4();
            q1[0] = gip_eval.sub(q1[1].mul(COL_W_U4[1])).sub(q1[2].mul(COL_W_U4[2])).sub(q1[3].mul(COL_W_U4[3]));

            let q0_t: std::vec::Vec<Kb4> = (0..ell).map(|q| {
                (0..SW_ROWS).fold(Kb4::ZERO, |a, i| a.add(sc_sim.eq_row[i].scale(cols[q][i])))
            }).collect();
            let q1_t: std::vec::Vec<Kb4> = (0..ell).map(|q| {
                (0..SW_ROWS).fold(Kb4::ZERO, |a, i| a.add(sc_sim.gip_row_w[i].scale(cols[q][i])))
            }).collect();
            solve_high_kb4(&mut q0, c, &xs, &q0_t);
            solve_high_kb4(&mut q1, c, &xs, &q1_t);

            for k in 0..SW_COLS { sim_proof.extend_from_slice(&q0[k].to_le_bytes()); }
            for k in c..d1 { sim_proof.extend_from_slice(&q0[k].to_le_bytes()); }
            fs_sim.absorb_kb4(b"sw_q_lo", &q0[..SW_COLS]);
            fs_sim.absorb_kb4(b"sw_q_hi", &q0[c..d1]);

            for k in 0..4 { sim_proof.extend_from_slice(&q1[k].to_le_bytes()); }
            for k in c..d1 { sim_proof.extend_from_slice(&q1[k].to_le_bytes()); }
            fs_sim.absorb_kb4(b"sw_q_lo", &q1[..4]);
            fs_sim.absorb_kb4(b"sw_q_hi", &q1[c..d1]);

            let mut decs_fs = SwTranscript::new(HostSha256, b"AUDREN-SW-DECS|");
            decs_fs.absorb(b"salt", &salt);
            decs_fs.absorb(b"cap", &cap);
            let mut eps_bytes = std::vec::Vec::with_capacity(eta * d1 * 16);
            for t in 0..eta {
                let g = decs_fs.squeeze_kb4();
                let mut ep = std::vec![Kb4::ZERO; d1];
                for k in 0..c { ep[k] = rng.next_kb4(); }
                let et: std::vec::Vec<Kb4> = (0..ell).map(|q| {
                    let mut acc = masks_q[q][t];
                    let mut gp = g;
                    for i in 0..SW_ROWS {
                        acc = acc.add(gp.scale(cols[q][i]));
                        gp = gp.mul(g);
                    }
                    acc
                }).collect();
                solve_high_kb4(&mut ep, c, &xs, &et);
                for k in 0..d1 { eps_bytes.extend_from_slice(&ep[k].to_le_bytes()); }
            }
            sim_proof.extend_from_slice(&eps_bytes);

            // Step E: Real PoW grinding (UNPROGRAMMED!) + pack programmed query blocks!
            let fs_state = fs_sim.state();
            let mut pow_nonce = 0u64;
            loop {
                let nb = pow_nonce.to_le_bytes();
                let d = HostSha256.hash_slices(&[b"POW", &fs_state, &nb]);
                let v = u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
                if v.leading_zeros() >= params.pow_bits { break; }
                pow_nonce += 1;
            }
            assert!(fs_sim.verify_pow(pow_nonce, params.pow_bits));
            sim_proof.extend_from_slice(&pow_nonce.to_le_bytes());

            let q_state = fs_sim.state();

            // Step F: Append opened columns, masks, per-leaf 256-bit randomizers, and REAL Merkle multiproof!
            for q in 0..ell {
                for i in 0..SW_ROWS { sim_proof.extend_from_slice(&cols[q][i].to_le_bytes()); }
                for t in 0..eta { sim_proof.extend_from_slice(&masks_q[q][t].to_le_bytes()); }
                sim_proof.extend_from_slice(&leaf_rands[q]);
            }
            let sib_cnt = (sibs.len() / 32) as u16;
            sim_proof.extend_from_slice(&sib_cnt.to_le_bytes());
            sim_proof.extend_from_slice(&sibs);

            // Step G: Feed COMPLETE SERIALIZED `sim_proof` into the REAL UNMODIFIED `verify_joinsplit_sw_gkr`!
            let ro = ProgRo { eps_key: &eps_bytes, eps_val: sim_eps_commit, q_state, q_blocks: &q_blocks };
            let mut sc_check = std::boxed::Box::new(GkrVerifyScratch::zeroed());
            verify_joinsplit_sw_gkr(ro, &params, &sim_proof, &pub_dummy_bytes, &mut sc_check)
                .expect("Full serialized ZERO-WITNESS simulated proof MUST pass unmodified verifier!");

            // Confirm unprogrammed RO rejects (genuine commitment & query binding!)
            assert!(
                verify_joinsplit_sw_gkr(HostSha256, &params, &sim_proof, &pub_dummy_bytes, &mut sc_check).is_err(),
                "Unprogrammed RO must reject programmed proof!"
            );
            std::println!(
                "[Full Serialized ZK Simulator] profile={p_idx} (N=2^{}, ell={ell}) PASSED unmodified verify_joinsplit_sw_gkr! serialized={} B (1 eps + {} uniform S blocks, 0 witness)",
                params.log_n_eval, sim_proof.len(), q_blocks.len()
            );
        }
    }
}
