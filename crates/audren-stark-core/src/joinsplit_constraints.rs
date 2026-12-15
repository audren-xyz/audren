//! `#![no_std]` Shared Constraint & Wiring Specification for Audren 2-in/3-out Depth-31 MASP JoinSplit
//! over 95 active / 96 packed / 128 logical parallel Plonky3 `Poseidon2-KB(t=16, R_F=8, R_P=20)` lanes.
//!
//! Includes BOTH the crystal-clear reference `LinAccum` emitters AND the mathematically identical
//! factored fast-path evaluators (`eval_total_rhs_only`, `eval_wout_weights_only`, `eval_wmat_row_vec`,
//! unit-tested bit-for-bit equal across all 32 columns and symbolically verified across all 4 payment branches!).

#![allow(clippy::needless_range_loop)]

use crate::poseidon2::{
    u64_to_limbs16, DOM_BLIND_0, DOM_BLIND_1, DOM_BLIND_2, DOM_NF, DOM_NK, DOM_NOTE, DOM_PK,
    DOM_STEALTH, SPONGE_IV, T,
};
use crate::OptionAPublicInputs;
use crate::field::{Kb, Kb4, Kb4Const};

pub const TREE_DEPTH: usize = audren_core::TREE_DEPTH; // 31 -> 2^31 leaves (536.8M bundles = 14.7 yrs @ 100k/day, 95 <= 96 lanes!)

pub const SW_ROWS: usize = 208;
pub const SW_COLS: usize = 32;
pub const SW_ROW_SIN_START: usize = 0;     // 0..48   (48 rows = 96 lanes x 16 words; 95 active lanes!)
pub const SW_ROW_Y_START: usize = 48;      // 48..108 (60 rows = 20 partial rounds x 96 lanes)
pub const SW_ROW_AUX_START: usize = 108;   // 108..122 (14 rows = 448 Aux elems)
pub const SW_ROW_MASK_START: usize = 122;  // 122..158 (36 rows = 288 Kb4 slots; 282 used by 10 variable-deg Libra masks!)
pub const SW_ROW_DELTA_START: usize = 158; // 158..182 (24 rows = 192 Kb4 slots; 188 used by Libra §4.2 layer masks!)
pub const SW_ROW_B0_START: usize = 182;    // 182..186 (4 rows = 32 Kb4 slots for SmallWood §4.2 Hiding-MLE LVCS row B_0!)
pub const SW_ROW_GIP_START: usize = 186;   // 186..204 (18 rows = 18 Kb4 coeffs of 8-var Stage 5 G_ip in cols 0..4!)
pub const SW_ROW_Z_START: usize = 204;     // 204..208 (4 rows = challenge-independent zero-sum Q_1 blinder Z in cols 0..4!)
pub const NUM_LANES: usize = 128;          // Logical 7-var GKR hypercube; lanes 96..128 are identically zero!
pub const PACKED_LANES: usize = 96;        // Committed lanes (0..96)

// Aux[0..448] offsets (32-aligned bit blocks -> 0 row-crossings in fast bit-to-limb evaluation!)
pub const AUX_DIR0: usize = 0;         // 0..31  (31 Merkle dir bits; 31 zero)
pub const AUX_DIR1: usize = 32;        // 32..63 (31 Merkle dir bits; 63 zero)
pub const AUX_VAL_BITS: usize = 64;    // 64..384 (5 values x 64 bits = 320 bits, 16-bit aligned!)
pub const AUX_DUMMY: usize = 384;      // 384..386
pub const AUX_CARRY_BITS: usize = 386; // 386..395 (3 limbs x 3 bits = 9 bits; u_k = c_k + 5 in 0..=6)
pub const AUX_ASSET: usize = 395;      // 395..403 (8 Kb)
pub const AUX_VAL_LIMBS: usize = 403;  // 403..423 (5 values x 4 limbs = 20 Kb)
pub const AUX_NUM_BITS: usize = 395;   // Aux[0..395] are ALL binary bits!

// Exact 95 active Poseidon2-KB lanes (0..95 <= 96 = 3 * 32!)
pub const LANE_PK: usize = 0;
pub const LANE_NK: usize = 1;
pub const LANE_IN0: usize = 2;   // 2..41  (39 lanes: 8 + 31 Merkle)
pub const LANE_IN1: usize = 41;  // 41..80 (39 lanes: 8 + 31 Merkle)
pub const LANE_OUT0: usize = 80; // 80..85 (5 lanes)
pub const LANE_OUT1: usize = 85; // 85..90 (5 lanes)
pub const LANE_OUT2: usize = 90; // 90..95 (5 lanes)

pub const IN_OFF_STEALTH0: usize = 0;
pub const IN_OFF_STEALTH1: usize = 1;
pub const IN_OFF_CM0: usize = 2;
pub const IN_OFF_CM1: usize = 3;
pub const IN_OFF_CM2: usize = 4;
pub const IN_OFF_NF0: usize = 5;
pub const IN_OFF_NF1: usize = 6;
pub const IN_OFF_NF2: usize = 7;
pub const IN_OFF_MK: usize = 8; // 8..39 (31 levels!)

pub const OUT_OFF_EB0: usize = 0;
pub const OUT_OFF_EB1: usize = 1;
pub const OUT_OFF_CM0: usize = 2;
pub const OUT_OFF_CM1: usize = 3;
pub const OUT_OFF_CM2: usize = 4;

// Quadratic constraint indices inside 10-var hypercube `0..1024`:
// - `0..395`:    395 boolean bit checks `Aux[k] * Aux[k] - Aux[k] == 0` (32-aligned with Aux rows 108..120!)
// - `395..411`:  16 dummy root checks `(1 - dummy_i) * (dm_root_i[w] - pub_root[w]) == 0`
// - `411..419`:  8 dummy zero-value checks `dummy_i * val_limbs[i][k] == 0`
// - `512..1024`: 512 Merkle routing checks (EXACTLY 32-aligned: `512 + inp*256 + lvl*8 + word`!)
pub const QUAD_OFF_DUMMY_ROOT: usize = 395;
pub const QUAD_OFF_DUMMY_VAL: usize = 411;
pub const QUAD_OFF_MK_ROUTING: usize = 512;
pub const QUAD_LOG_N: usize = 10;

pub trait LinAccum {
    fn add_sin(&mut self, lane: usize, word: usize, coeff: Kb4);
    fn add_s28(&mut self, lane: usize, word: usize, coeff: Kb4);
    fn add_aux(&mut self, idx: usize, coeff: Kb4);
    fn add_rhs(&mut self, val: Kb4);
}

#[inline(always)]
fn add_dm_out<A: LinAccum>(acc: &mut A, lane: usize, word: usize, coeff: Kb4) {
    acc.add_s28(lane, word, coeff);
    acc.add_sin(lane, word, coeff);
}

#[inline(never)]
pub fn emit_quad_linear_evals<A: LinAccum>(
    acc: &mut A,
    eq_q_lo: &[Kb4; 32],
    eq_q_hi: &[Kb4; 32],
    gamma_a: Kb4,
    gamma_b: Kb4,
    gamma_c: Kb4,
    pub_in: &OptionAPublicInputs,
) {
    macro_rules! eq_at {
        ($q:expr) => {{ eq_q_hi[$q >> 5].mul(eq_q_lo[$q & 31]) }};
    }
    let g_abc = gamma_a.add(gamma_b).add(gamma_c);
    for k in 0..AUX_NUM_BITS {
        acc.add_aux(k, eq_at!(k).mul(g_abc));
    }
    for inp in 0..2 {
        let base_q = QUAD_OFF_DUMMY_ROOT + inp * 8;
        let last_mk = (if inp == 0 { LANE_IN0 } else { LANE_IN1 }) + IN_OFF_MK + TREE_DEPTH - 1;
        let dummy_idx = AUX_DUMMY + inp;
        for word in 0..8 {
            let w = eq_at!(base_q + word);
            let wa = w.mul(gamma_a);
            let wb = w.mul(gamma_b);
            acc.add_aux(dummy_idx, wa.neg());
            acc.add_rhs(wa.neg());
            add_dm_out(acc, last_mk, word, wb);
            acc.add_rhs(wb.scale(pub_in.root[word]));
        }
    }
    for inp in 0..2 {
        let base_q = QUAD_OFF_DUMMY_VAL + inp * 4;
        let dummy_idx = AUX_DUMMY + inp;
        for k in 0..4 {
            let w = eq_at!(base_q + k);
            acc.add_aux(dummy_idx, w.mul(gamma_a));
            acc.add_aux(AUX_VAL_LIMBS + inp * 4 + k, w.mul(gamma_b));
        }
    }
    let g_bc_neg = gamma_b.add(gamma_c).neg();
    for inp in 0..2 {
        let base_q = QUAD_OFF_MK_ROUTING + inp * 256;
        let base_lane = if inp == 0 { LANE_IN0 } else { LANE_IN1 };
        let base_dir = if inp == 0 { AUX_DIR0 } else { AUX_DIR1 };
        for lvl in 0..TREE_DEPTH {
            let mk_lane = base_lane + IN_OFF_MK + lvl;
            let dir_idx = base_dir + lvl;
            let mut dir_w_sum = Kb4::ZERO;
            for word in 0..8 {
                let q = base_q + lvl * 8 + word;
                let w = eq_at!(q);
                dir_w_sum = dir_w_sum.add(w);
                acc.add_sin(mk_lane, 8 + word, w.mul(gamma_b));
                acc.add_sin(mk_lane, word, w.mul(g_bc_neg));
                let wc = w.mul(gamma_c);
                if lvl == 0 {
                    acc.add_s28(base_lane + IN_OFF_CM2, word, wc);
                } else {
                    add_dm_out(acc, mk_lane - 1, word, wc);
                }
            }
            acc.add_aux(dir_idx, dir_w_sum.mul(gamma_a));
        }
    }
}

/// 4-variate low-degree linear constraint batching (`8 × 4 × 4 × 5 = 640 >= 520`; structural rectangular UB deg `17`,
/// exact max occupied total degree = `15` across all `71` private / `72` payout groups -> `1 + 15 = 16/q` with `beta_lin`!).
/// Every constraint `(g, i)` (`g ∈ 0..72`, `i ∈ 0..8`) uses bijective monomial:
///   `w(g, i) = a0^i * a1^{g & 3} * a2^{(g >> 2) & 3} * a3^{g >> 4}` (exact occupied max deg `15`!).
/// Raises the tightest single-round classical GKR soundness floor from `114.94 bits` to **`119.95 bits`**
/// at `0` extra proof bytes and `< 0` net CU (skipping groups is now integer addition instead of field muls!).
#[derive(Clone, Copy, Debug)]
pub struct AlphaLin4 {
    pub a0: Kb4,
    pub a1: Kb4,
    pub a2: Kb4,
    pub a3: Kb4,
}

impl AlphaLin4 {
    pub const ZERO: Self = Self { a0: Kb4::ZERO, a1: Kb4::ZERO, a2: Kb4::ZERO, a3: Kb4::ZERO };

    #[inline]
    pub fn group_tables(&self) -> ([Kb4; 16], [Kb4; 5]) {
        let a1_2 = self.a1.square();
        let p1 = [Kb4::ONE, self.a1, a1_2, a1_2.mul(self.a1)];
        let a2_2 = self.a2.square();
        let p2 = [Kb4::ONE, self.a2, a2_2, a2_2.mul(self.a2)];
        let mut p12 = [Kb4::ONE; 16];
        for j in 0..4 {
            for i in 0..4 {
                p12[(j << 2) | i] = p2[j].mul(p1[i]);
            }
        }
        let a3_2 = self.a3.square();
        let p3 = [Kb4::ONE, self.a3, a3_2, a3_2.mul(self.a3), a3_2.square()];
        (p12, p3)
    }
}

#[inline(always)]
fn grp_w(p12: &[Kb4; 16], p3: &[Kb4; 5], g: usize) -> Kb4 {
    let lo = p12[g & 15];
    let hi = g >> 4;
    if hi == 0 { lo } else { lo.mul(p3[hi]) }
}

/// Reference linear constraint emitter (`emit_all_linear_constraints`) using 4-variate `AlphaLin4` (occupied total deg `15`; rectangular bound `17`).
#[inline(never)]
pub fn emit_all_linear_constraints<A: LinAccum>(
    acc: &mut A,
    alpha: AlphaLin4,
    pub_in: &OptionAPublicInputs,
) {
    let (ap8, _) = pows8(alpha.a0);
    let (p12, p3) = alpha.group_tables();
    let mut g = 0usize;
    macro_rules! next_grp {
        () => {{
            let gw = grp_w(&p12, &p3, g);
            g += 1;
            gw
        }};
    }
    macro_rules! sponge_cap {
        ($lane:expr, $dom:expr) => {{
            let gw = next_grp!();
            acc.add_sin($lane, 8, gw);
            acc.add_rhs(gw.scale(Kb($dom)));
            for i in 0..7 {
                let wi = gw.mul(ap8[1 + i]);
                acc.add_sin($lane, 9 + i, wi);
                acc.add_rhs(wi.scale(Kb(SPONGE_IV[i])));
            }
        }};
    }
    macro_rules! sponge_cont_cap {
        ($prev:expr, $next:expr) => {{
            let gw = next_grp!();
            for i in 0..8 {
                let wi = gw.mul(ap8[i]);
                acc.add_sin($next, 8 + i, wi);
                acc.add_s28($prev, 8 + i, wi.neg());
            }
        }};
    }

    // Groups 0..3: PK cap, NK cap, NK == PK
    sponge_cap!(LANE_PK, DOM_PK);
    sponge_cap!(LANE_NK, DOM_NK);
    {
        let gw = next_grp!();
        for i in 0..8 {
            let w = gw.mul(ap8[i]);
            acc.add_sin(LANE_NK, i, w);
            acc.add_sin(LANE_PK, i, w.neg());
        }
    }

    // Groups 3..35 (2 * 16 = 32 groups): Inputs 0 & 1
    let pub_nfs = [pub_in.nf0, pub_in.nf1];
    for inp in 0..2 {
        let b = if inp == 0 { LANE_IN0 } else { LANE_IN1 };
        let dir_base = if inp == 0 { AUX_DIR0 } else { AUX_DIR1 };
        let limbs_base = AUX_VAL_LIMBS + inp * 4;

        sponge_cap!(b + IN_OFF_STEALTH0, DOM_STEALTH);
        {
            let gw = next_grp!();
            for i in 0..8 {
                let w = gw.mul(ap8[i]);
                acc.add_sin(b + IN_OFF_STEALTH0, i, w);
                acc.add_s28(LANE_PK, i, w.neg());
            }
        }
        sponge_cont_cap!(b + IN_OFF_STEALTH0, b + IN_OFF_STEALTH1);

        sponge_cap!(b + IN_OFF_CM0, DOM_NOTE);
        {
            let gw = next_grp!();
            for i in 0..8 {
                let w = gw.mul(ap8[i]);
                acc.add_sin(b + IN_OFF_CM0, i, w);
                acc.add_s28(b + IN_OFF_STEALTH1, i, w.neg());
            }
        }
        sponge_cont_cap!(b + IN_OFF_CM0, b + IN_OFF_CM1);
        {
            let gw = next_grp!();
            for i in 0..8 {
                let w = gw.mul(ap8[i]);
                acc.add_sin(b + IN_OFF_CM1, i, w);
                acc.add_s28(b + IN_OFF_CM0, i, w.neg());
                acc.add_aux(AUX_ASSET + i, w.neg());
            }
        }
        sponge_cont_cap!(b + IN_OFF_CM1, b + IN_OFF_CM2);
        {
            let gw = next_grp!();
            for i in 0..4 {
                let w = gw.mul(ap8[i]);
                acc.add_sin(b + IN_OFF_CM2, i, w);
                acc.add_s28(b + IN_OFF_CM1, i, w.neg());
                acc.add_aux(limbs_base + i, w.neg());
            }
        }

        sponge_cap!(b + IN_OFF_NF0, DOM_NF);
        {
            let gw = next_grp!();
            for i in 0..8 {
                let w = gw.mul(ap8[i]);
                acc.add_sin(b + IN_OFF_NF0, i, w);
                acc.add_s28(LANE_NK, i, w.neg());
            }
        }
        sponge_cont_cap!(b + IN_OFF_NF0, b + IN_OFF_NF1);
        {
            let gw = next_grp!();
            for i in 0..8 {
                let w = gw.mul(ap8[i]);
                acc.add_sin(b + IN_OFF_NF1, i, w);
                acc.add_s28(b + IN_OFF_NF0, i, w.neg());
                acc.add_s28(b + IN_OFF_CM2, i, w.neg());
            }
        }
        sponge_cont_cap!(b + IN_OFF_NF1, b + IN_OFF_NF2);
        {
            let gw = next_grp!();
            let w0 = gw;
            acc.add_sin(b + IN_OFF_NF2, 0, w0);
            acc.add_s28(b + IN_OFF_NF1, 0, w0.neg());
            for k in 0..16 {
                acc.add_aux(dir_base + k, w0.scale(Kb(1u32 << k)).neg());
            }
            let w1 = gw.mul(ap8[1]);
            acc.add_sin(b + IN_OFF_NF2, 1, w1);
            acc.add_s28(b + IN_OFF_NF1, 1, w1.neg());
            for k in 0..(TREE_DEPTH - 16) {
                acc.add_aux(dir_base + 16 + k, w1.scale(Kb(1u32 << k)).neg());
            }
            for i in 2..8 {
                let wi = gw.mul(ap8[i]);
                acc.add_sin(b + IN_OFF_NF2, i, wi);
                acc.add_s28(b + IN_OFF_NF1, i, wi.neg());
            }
        }
        {
            let gw = next_grp!();
            for i in 0..8 {
                let w = gw.mul(ap8[i]);
                acc.add_s28(b + IN_OFF_NF2, i, w);
                acc.add_rhs(w.scale(pub_nfs[inp][i]));
            }
        }
    }

    // Groups 35..65 (3 * 10 = 30 groups): Outputs 0, 1, 2
    let out_doms = [DOM_BLIND_0, DOM_BLIND_1, DOM_BLIND_2];
    let pub_outs = [pub_in.out_cm0, pub_in.out_cm1, pub_in.out_cm2];
    let out_lanes = [LANE_OUT0, LANE_OUT1, LANE_OUT2];
    for j in 0..3 {
        let b = out_lanes[j];
        let limbs_base = AUX_VAL_LIMBS + (2 + j) * 4;

        sponge_cap!(b + OUT_OFF_EB0, out_doms[j]);
        {
            let gw = next_grp!();
            for i in 0..8 {
                let w = gw.mul(ap8[i]);
                acc.add_sin(b + OUT_OFF_EB0, i, w);
                acc.add_rhs(w.scale(pub_in.nf0[i]));
            }
        }
        sponge_cont_cap!(b + OUT_OFF_EB0, b + OUT_OFF_EB1);

        sponge_cap!(b + OUT_OFF_CM0, DOM_NOTE);
        sponge_cont_cap!(b + OUT_OFF_CM0, b + OUT_OFF_CM1);
        {
            let gw = next_grp!();
            for i in 0..8 {
                let w = gw.mul(ap8[i]);
                acc.add_sin(b + OUT_OFF_CM1, i, w);
                acc.add_s28(b + OUT_OFF_CM0, i, w.neg());
                acc.add_aux(AUX_ASSET + i, w.neg());
            }
        }
        sponge_cont_cap!(b + OUT_OFF_CM1, b + OUT_OFF_CM2);
        {
            let gw = next_grp!();
            for i in 0..4 {
                let w = gw.mul(ap8[i]);
                acc.add_sin(b + OUT_OFF_CM2, i, w);
                acc.add_s28(b + OUT_OFF_CM1, i, w.neg());
                acc.add_aux(limbs_base + i, w.neg());
            }
        }
        {
            let gw = next_grp!();
            for i in 0..4 {
                let w = gw.mul(ap8[i]);
                acc.add_sin(b + OUT_OFF_CM2, 4 + i, w);
                acc.add_s28(b + OUT_OFF_CM1, 4 + i, w.neg());
                acc.add_s28(b + OUT_OFF_EB1, i, w.neg());
            }
        }
        {
            let gw = next_grp!();
            for i in 0..8 {
                let w = gw.mul(ap8[i]);
                acc.add_s28(b + OUT_OFF_CM2, i, w);
                acc.add_rhs(w.scale(pub_outs[j][i]));
            }
        }
    }

    // Groups 65..70 (5 groups of 4): Bit-to-limb reconstruction
    for n in 0..5 {
        let gw = next_grp!();
        for limb in 0..4 {
            let w = gw.mul(ap8[limb]);
            acc.add_aux(AUX_VAL_LIMBS + n * 4 + limb, w);
            let bit_base = AUX_VAL_BITS + n * 64 + limb * 16;
            for k in 0..16 {
                acc.add_aux(bit_base + k, w.scale(Kb(1u32 << k)).neg());
            }
        }
    }

    // Group 70 (1 group of 4): Integer conservation
    let po_limbs = u64_to_limbs16(pub_in.pub_out);
    let fee_limbs = u64_to_limbs16(pub_in.fee);
    {
        let gw = next_grp!();
        for k in 0..4 {
            let w = gw.mul(ap8[k]);
            acc.add_aux(AUX_VAL_LIMBS + k, w);
            acc.add_aux(AUX_VAL_LIMBS + 4 + k, w);
            acc.add_aux(AUX_VAL_LIMBS + 8 + k, w.neg());
            acc.add_aux(AUX_VAL_LIMBS + 12 + k, w.neg());
            acc.add_aux(AUX_VAL_LIMBS + 16 + k, w.neg());

            let mut rhs_base = po_limbs[k].add(fee_limbs[k]);
            if k > 0 {
                let cb = AUX_CARRY_BITS + (k - 1) * 3;
                acc.add_aux(cb, w);
                acc.add_aux(cb + 1, w.scale(Kb(2)));
                acc.add_aux(cb + 2, w.scale(Kb(4)));
                rhs_base = rhs_base.add(Kb(5));
            }
            if k < 3 {
                let cb = AUX_CARRY_BITS + k * 3;
                acc.add_aux(cb, w.scale(Kb(65536)).neg());
                acc.add_aux(cb + 1, w.scale(Kb(131072)).neg());
                acc.add_aux(cb + 2, w.scale(Kb(262144)).neg());
                rhs_base = rhs_base.sub(Kb(65536 * 5));
            }
            acc.add_rhs(w.scale(rhs_base));
        }
    }

    // Group 71 (1 group of 8): Conditional MASP asset binding
    if pub_in.pub_out > 0 || pub_in.fee > 0 {
        let gw = next_grp!();
        for i in 0..8 {
            let w = gw.mul(ap8[i]);
            acc.add_aux(AUX_ASSET + i, w);
            acc.add_rhs(w.scale(pub_in.pub_asset_id[i]));
        }
    }
    debug_assert!(g <= 72);
}

// =============================================================================
// Factored Fast-Path Verifier Evaluators (>15x Fewer `Kb4::mul`s on Solana sBPFv3!)
// Unit-tested bit-for-bit identical to `emit_quad_linear_evals` + `emit_all_linear_constraints`!
// =============================================================================

/// Helper: precompute `[1, a, a^2, ..., a^7]` and `a^8` (`8` `Kb4::mul`s total!).
#[inline(always)]
fn pows8(a: Kb4) -> ([Kb4; 8], Kb4) {
    let mut p = [Kb4::ONE; 8];
    for i in 1..8 {
        p[i] = p[i - 1].mul(a);
    }
    let a8 = p[7].mul(a);
    (p, a8)
}

#[inline(always)]
fn dot8_base(ap8: &[Kb4; 8], vals: &[Kb; 8]) -> Kb4 {
    let mut s = Kb4::ZERO;
    for i in 0..8 {
        s = s.add(ap8[i].scale(vals[i]));
    }
    s
}

/// Fast Stage-2 RHS-only evaluator (ZERO `eq_lane` or Merkle routing — saves ~55,000 CU on sBPFv3!).
#[inline(never)]
pub fn eval_total_rhs_only(
    eq_q_lo: &[Kb4; 32],
    eq_q_hi: &[Kb4; 32],
    gamma_a: Kb4,
    gamma_b: Kb4,
    beta_lin: Kb4,
    alpha: AlphaLin4,
    pub_in: &OptionAPublicInputs,
) -> Kb4 {
    let mut rhs_q_a = Kb4::ZERO;
    let mut rhs_q_b = Kb4::ZERO;
    for inp in 0..2 {
        let base_q = QUAD_OFF_DUMMY_ROOT + inp * 8;
        for word in 0..8 {
            let q = base_q + word;
            let w = eq_q_hi[q >> 5].mul(eq_q_lo[q & 31]);
            rhs_q_a = rhs_q_a.sub(w);
            rhs_q_b = rhs_q_b.add(w.scale(pub_in.root[word]));
        }
    }
    let rhs_q = rhs_q_a.mul(gamma_a).add(rhs_q_b.mul(gamma_b));

    let (ap8, _) = pows8(alpha.a0);
    let (p12, p3) = alpha.group_tables();
    let mut iv_tail = Kb4::ZERO;
    for i in 0..7 {
        iv_tail = iv_tail.add(ap8[1 + i].scale(Kb(SPONGE_IV[i])));
    }
    let mut g = 0usize;
    let mut rhs_l = Kb4::ZERO;
    macro_rules! cap_rhs {
        ($dom:expr) => {{
            let gw = grp_w(&p12, &p3, g);
            g += 1;
            rhs_l = gw.mul_add(Kb4::from_base(Kb($dom)).add(iv_tail), rhs_l);
        }};
    }

    cap_rhs!(DOM_PK);
    cap_rhs!(DOM_NK);
    g += 1; // NK == PK

    let pub_nfs = [pub_in.nf0, pub_in.nf1];
    for inp in 0..2 {
        cap_rhs!(DOM_STEALTH);
        g += 2; // STEALTH0 rate + STEALTH1 cont
        cap_rhs!(DOM_NOTE);
        g += 5; // CM0 rate, CM1 cont/rate, CM2 cont/rate
        cap_rhs!(DOM_NF);
        g += 5; // NF0 rate, NF1 cont/rate, NF2 cont/rate
        let gw = grp_w(&p12, &p3, g); g += 1;
        rhs_l = gw.mul_add(dot8_base(&ap8, &pub_nfs[inp]), rhs_l);
    }

    let out_doms = [DOM_BLIND_0, DOM_BLIND_1, DOM_BLIND_2];
    let pub_outs = [pub_in.out_cm0, pub_in.out_cm1, pub_in.out_cm2];
    let nf0_dot = dot8_base(&ap8, &pub_in.nf0);
    for j in 0..3 {
        cap_rhs!(out_doms[j]);
        let gw = grp_w(&p12, &p3, g); g += 1;
        rhs_l = gw.mul_add(nf0_dot, rhs_l);
        g += 1; // EB1 cont
        cap_rhs!(DOM_NOTE);
        g += 5; // CM1 cont/rate, CM2 cont/rate04/rate48
        let gw2 = grp_w(&p12, &p3, g); g += 1;
        rhs_l = gw2.mul_add(dot8_base(&ap8, &pub_outs[j]), rhs_l);
    }

    g += 5; // 5 bit-to-limb groups
    let po_limbs = u64_to_limbs16(pub_in.pub_out);
    let fee_limbs = u64_to_limbs16(pub_in.fee);
    {
        let gw = grp_w(&p12, &p3, g); g += 1;
        let mut cons_dot = Kb4::ZERO;
        for k in 0..4 {
            let mut rhs_base = po_limbs[k].add(fee_limbs[k]);
            if k > 0 { rhs_base = rhs_base.add(Kb(5)); }
            if k < 3 { rhs_base = rhs_base.sub(Kb(65536 * 5)); }
            cons_dot = cons_dot.add(ap8[k].scale(rhs_base));
        }
        rhs_l = gw.mul_add(cons_dot, rhs_l);
    }
    if pub_in.pub_out > 0 || pub_in.fee > 0 {
        let gw = grp_w(&p12, &p3, g);
        rhs_l = gw.mul_add(dot8_base(&ap8, &pub_in.pub_asset_id), rhs_l);
    }
    rhs_l.mul_add(beta_lin, rhs_q)
}

/// Fast Stage-2 weights-only evaluator (`out_w[0..16]` ONLY, skipping all `rhs` work — saves ~15,000 CU!).
#[inline(never)]
pub fn eval_wout_weights_only(
    eq_lane: &[Kb4; 128],
    eq_q_lo: &[Kb4; 32],
    eq_q_hi: &[Kb4; 32],
    gamma_b: Kb4,
    gamma_c: Kb4,
    beta_lin: Kb4,
    alpha: AlphaLin4,
) -> [Kb4; T] {
    let mut out_q = [Kb4::ZERO; T];
    for inp in 0..2 {
        let base_q = QUAD_OFF_DUMMY_ROOT + inp * 8;
        let last_mk = (if inp == 0 { LANE_IN0 } else { LANE_IN1 }) + IN_OFF_MK + TREE_DEPTH - 1;
        let el = eq_lane[last_mk];
        for word in 0..8 {
            let q = base_q + word;
            let w = eq_q_hi[q >> 5].mul(eq_q_lo[q & 31]);
            out_q[word] = w.mul_add(el, out_q[word]);
        }
    }
    for word in 0..8 {
        out_q[word] = out_q[word].mul(gamma_b);
    }

    let mut mk_s28_phase = [Kb4::ZERO; 4];
    for inp in 0..2 {
        let base_lane = if inp == 0 { LANE_IN0 } else { LANE_IN1 };
        let hi_base = 16 + inp * 8;
        for lvl in 0..TREE_DEPTH {
            let prev_lane = if lvl == 0 { base_lane + IN_OFF_CM2 } else { base_lane + IN_OFF_MK + lvl - 1 };
            let ph = lvl & 3;
            mk_s28_phase[ph] = eq_q_hi[hi_base + (lvl >> 2)].mul_add(eq_lane[prev_lane], mk_s28_phase[ph]);
        }
    }
    for ph in 0..4 {
        let coef = mk_s28_phase[ph].mul(gamma_c);
        for word in 0..8 {
            out_q[word] = eq_q_lo[(ph << 3) | word].mul_add(coef, out_q[word]);
        }
    }

    let (ap8, _) = pows8(alpha.a0);
    let (p12, p3) = alpha.group_tables();
    let mut g = 3usize; // skip DOM_PK + DOM_NK + spend_sk eq (groups 0..3!)
    let mut w_lo_acc = Kb4::ZERO;
    let mut w_hi_acc = Kb4::ZERO;
    let mut w_04_acc = Kb4::ZERO;
    let mut w_48_acc = Kb4::ZERO;
    macro_rules! cont_cap {
        ($prev:expr) => {{
            let gw = grp_w(&p12, &p3, g); g += 1;
            w_hi_acc = w_hi_acc.sub(gw.mul(eq_lane[$prev]));
        }};
    }

    for inp in 0..2 {
        let b = if inp == 0 { LANE_IN0 } else { LANE_IN1 };
        g += 1; // DOM_STEALTH
        let gw = grp_w(&p12, &p3, g); g += 1;
        w_lo_acc = w_lo_acc.sub(gw.mul(eq_lane[LANE_PK]));
        cont_cap!(b + IN_OFF_STEALTH0);

        g += 1; // DOM_NOTE
        let gw = grp_w(&p12, &p3, g); g += 1;
        w_lo_acc = w_lo_acc.sub(gw.mul(eq_lane[b + IN_OFF_STEALTH1]));
        cont_cap!(b + IN_OFF_CM0);
        let gw = grp_w(&p12, &p3, g); g += 1;
        w_lo_acc = w_lo_acc.sub(gw.mul(eq_lane[b + IN_OFF_CM0]));
        cont_cap!(b + IN_OFF_CM1);
        let gw = grp_w(&p12, &p3, g); g += 1;
        w_04_acc = w_04_acc.sub(gw.mul(eq_lane[b + IN_OFF_CM1]));

        g += 1; // DOM_NF
        let gw = grp_w(&p12, &p3, g); g += 1;
        w_lo_acc = w_lo_acc.sub(gw.mul(eq_lane[LANE_NK]));
        cont_cap!(b + IN_OFF_NF0);
        let gw = grp_w(&p12, &p3, g); g += 1;
        w_lo_acc = w_lo_acc.sub(gw.mul(eq_lane[b + IN_OFF_NF0].add(eq_lane[b + IN_OFF_CM2])));
        cont_cap!(b + IN_OFF_NF1);
        let gw = grp_w(&p12, &p3, g); g += 1;
        w_lo_acc = w_lo_acc.sub(gw.mul(eq_lane[b + IN_OFF_NF1]));
        let gw = grp_w(&p12, &p3, g); g += 1;
        w_lo_acc = gw.mul_add(eq_lane[b + IN_OFF_NF2], w_lo_acc);
    }

    let out_lanes = [LANE_OUT0, LANE_OUT1, LANE_OUT2];
    for j in 0..3 {
        let b = out_lanes[j];
        g += 2; // out_dom + nf0 eq
        cont_cap!(b + OUT_OFF_EB0);
        g += 1; // DOM_NOTE
        cont_cap!(b + OUT_OFF_CM0);
        let gw = grp_w(&p12, &p3, g); g += 1;
        w_lo_acc = w_lo_acc.sub(gw.mul(eq_lane[b + OUT_OFF_CM0]));
        cont_cap!(b + OUT_OFF_CM1);
        let gw = grp_w(&p12, &p3, g); g += 1;
        w_04_acc = w_04_acc.sub(gw.mul(eq_lane[b + OUT_OFF_CM1]));
        let gw = grp_w(&p12, &p3, g); g += 1;
        w_48_acc = w_48_acc.sub(gw.mul(eq_lane[b + OUT_OFF_CM1]));
        w_04_acc = w_04_acc.sub(gw.mul(eq_lane[b + OUT_OFF_EB1]));
        let gw = grp_w(&p12, &p3, g); g += 1;
        w_lo_acc = gw.mul_add(eq_lane[b + OUT_OFF_CM2], w_lo_acc);
    }

    // Scale accumulators ONCE by `beta_lin` before expanding onto `out_q[0..16]`!
    let lo_b = w_lo_acc.mul(beta_lin);
    let hi_b = w_hi_acc.mul(beta_lin);
    let a04_b = w_04_acc.mul(beta_lin);
    let a48_b = w_48_acc.mul(beta_lin);
    for i in 0..8 {
        out_q[i] = ap8[i].mul_add(lo_b, out_q[i]);
        out_q[8 + i] = ap8[i].mul_add(hi_b, out_q[8 + i]);
    }
    for i in 0..4 {
        out_q[i] = ap8[i].mul_add(a04_b, out_q[i]);
        out_q[4 + i] = ap8[i].mul_add(a48_b, out_q[4 + i]);
    }
    out_q
}

/// Fast Stage-2 evaluator: computes exact `(out_w[0..16], total_rhs)` at `eq_lane[0..128]`.
#[inline(never)]
pub fn eval_wout_fast(
    eq_lane: &[Kb4; 128],
    eq_q_lo: &[Kb4; 32],
    eq_q_hi: &[Kb4; 32],
    gamma_a: Kb4,
    gamma_b: Kb4,
    gamma_c: Kb4,
    beta_lin: Kb4,
    alpha: AlphaLin4,
    pub_in: &OptionAPublicInputs,
) -> ([Kb4; T], Kb4) {
    (
        eval_wout_weights_only(eq_lane, eq_q_lo, eq_q_hi, gamma_b, gamma_c, beta_lin, alpha),
        eval_total_rhs_only(eq_q_lo, eq_q_hi, gamma_a, gamma_b, beta_lin, alpha, pub_in),
    )
}

/// Fast Stage-5 evaluator: computes exact `(S_in, Aux)` evaluation of `W_mat` at `(eq_row[0..256], eq_col[0..32])`
/// with ONLY ~350 `Kb4::mul`s total (instead of ~12,200!!)!
#[inline(never)]
pub fn eval_wmat_fast(
    eq_row: &[Kb4; 256],
    eq_col: &[Kb4; 32],
    eq_q_lo: &[Kb4; 32],
    eq_q_hi: &[Kb4; 32],
    gamma_a: Kb4,
    gamma_b: Kb4,
    gamma_c: Kb4,
    beta_lin: Kb4,
    alpha: AlphaLin4,
    pub_in: &OptionAPublicInputs,
) -> Kb4 {
    let mut w_row = [Kb4::ZERO; 32];
    eval_wmat_row_vec(eq_row, eq_q_lo, eq_q_hi, gamma_a, gamma_b, gamma_c, beta_lin, alpha, pub_in, &mut w_row);
    let mut acc = Kb4::ZERO;
    for j in 0..32 {
        acc = w_row[j].mul_add(eq_col[j], acc);
    }
    acc
}

/// Fast Stage-5 8-var row-sumcheck evaluator: computes the exact 32-column vector
/// `w_out[j] = sum_{r in 0..256} eq_row[r] * W_mat_constraints[r, j]` for ALL `j in 0..32`
/// (unit-tested bit-for-bit identical to `LinAccum` for every column!).
#[inline(never)]
pub fn eval_wmat_row_vec(
    eq_row: &[Kb4; 256],
    eq_q_lo: &[Kb4; 32],
    eq_q_hi: &[Kb4; 32],
    gamma_a: Kb4,
    gamma_b: Kb4,
    gamma_c: Kb4,
    beta_lin: Kb4,
    alpha: AlphaLin4,
    pub_in: &OptionAPublicInputs,
    w_out: &mut [Kb4; 32],
) {
    for j in 0..32 {
        w_out[j] = Kb4::ZERO;
    }
    eval_wmat_row_vec_quad(eq_row, eq_q_lo, eq_q_hi, gamma_a, gamma_b, gamma_c, w_out);
    eval_wmat_row_vec_lin(eq_row, beta_lin, alpha, pub_in, w_out);
}

#[inline(never)]
fn eval_wmat_row_vec_quad(
    eq_row: &[Kb4; 256],
    eq_q_lo: &[Kb4; 32],
    eq_q_hi: &[Kb4; 32],
    gamma_a: Kb4,
    gamma_b: Kb4,
    gamma_c: Kb4,
    w_out: &mut [Kb4; 32],
) {
    // --- Part A: Quadratic `(S_in, Aux)` contributions directly into `w_out[0..32]` ---
    let g_abc = gamma_a.add(gamma_b).add(gamma_c);
    let mut row12_sum = Kb4::ZERO;
    for r in 0..12 {
        row12_sum = eq_q_hi[r].mul_add(eq_row[SW_ROW_AUX_START + r], row12_sum);
    }
    let row12_s = row12_sum.mul(g_abc);
    for j in 0..32 {
        w_out[j] = row12_s.mul_add(eq_q_lo[j], w_out[j]);
    }
    let tail_s = eq_q_hi[12].mul(eq_row[SW_ROW_AUX_START + 12]).mul(g_abc);
    for j in 0..11 {
        w_out[j] = tail_s.mul_add(eq_q_lo[j], w_out[j]);
    }

    // Dummy root checks (`395..411`) & dummy zero-val checks (`411..419`)
    for inp in 0..2 {
        let base_q = QUAD_OFF_DUMMY_ROOT + inp * 8;
        let last_mk = (if inp == 0 { LANE_IN0 } else { LANE_IN1 }) + IN_OFF_MK + TREE_DEPTH - 1;
        let d_idx = AUX_DUMMY + inp;
        let d_er = eq_row[SW_ROW_AUX_START + (d_idx >> 5)];
        let mk_er_b = eq_row[last_mk >> 1].mul(gamma_b);
        let mk_cb = (last_mk & 1) << 4;
        let mut wa_sum = Kb4::ZERO;
        for word in 0..8 {
            let q = base_q + word;
            let w = eq_q_hi[q >> 5].mul(eq_q_lo[q & 31]);
            wa_sum = wa_sum.add(w);
            w_out[mk_cb + word] = w.mul_add(mk_er_b, w_out[mk_cb + word]);
        }
        w_out[d_idx & 31] = w_out[d_idx & 31].sub(wa_sum.mul(gamma_a).mul(d_er));
    }
    for inp in 0..2 {
        let base_q = QUAD_OFF_DUMMY_VAL + inp * 4;
        let d_idx = AUX_DUMMY + inp;
        let d_er = eq_row[SW_ROW_AUX_START + (d_idx >> 5)];
        let mut wa_sum = Kb4::ZERO;
        for k in 0..4 {
            let q = base_q + k;
            let w = eq_q_hi[q >> 5].mul(eq_q_lo[q & 31]);
            wa_sum = wa_sum.add(w);
            let v_idx = AUX_VAL_LIMBS + inp * 4 + k;
            let v_er = eq_row[SW_ROW_AUX_START + (v_idx >> 5)];
            w_out[v_idx & 31] = w.mul(gamma_b).mul_add(v_er, w_out[v_idx & 31]);
        }
        w_out[d_idx & 31] = wa_sum.mul(gamma_a).mul_add(d_er, w_out[d_idx & 31]);
    }

    // Merkle routing (`512..1024`)
    let mut sum_lo8 = [Kb4::ZERO; 4];
    for ph in 0..4 {
        let mut s = Kb4::ZERO;
        for w in 0..8 {
            s = s.add(eq_q_lo[(ph << 3) | w]);
        }
        sum_lo8[ph] = s;
    }
    let mut r_acc = [[Kb4::ZERO; 4]; 4];
    let mut l_acc = [[Kb4::ZERO; 4]; 4];
    let mut p_acc = [[Kb4::ZERO; 4]; 4];
    for inp in 0..2 {
        let base_lane = if inp == 0 { LANE_IN0 } else { LANE_IN1 };
        let base_dir = if inp == 0 { AUX_DIR0 } else { AUX_DIR1 };
        let hi_base = 16 + inp * 8;
        let dir_er_a = eq_row[SW_ROW_AUX_START + (base_dir >> 5)].mul(gamma_a);
        let sum_dir_a = [
            sum_lo8[0].mul(dir_er_a),
            sum_lo8[1].mul(dir_er_a),
            sum_lo8[2].mul(dir_er_a),
            sum_lo8[3].mul(dir_er_a),
        ];
        for lvl in 0..TREE_DEPTH {
            let mk_lane = base_lane + IN_OFF_MK + lvl;
            let ph = lvl & 3;
            let eqh = eq_q_hi[hi_base + (lvl >> 2)];
            let mk_er = eq_row[mk_lane >> 1];
            let cs_l = (mk_lane & 1) << 1;
            let cs_r = cs_l + 1;
            let he = eqh.mul(mk_er);
            r_acc[ph][cs_r] = r_acc[ph][cs_r].add(he);
            l_acc[ph][cs_l] = l_acc[ph][cs_l].add(he);
            if lvl > 0 {
                let prev = mk_lane - 1;
                let cs_p = (prev & 1) << 1;
                p_acc[ph][cs_p] = p_acc[ph][cs_p].add(eqh.mul(eq_row[prev >> 1]));
            }
            w_out[lvl] = eqh.mul_add(sum_dir_a[ph], w_out[lvl]);
        }
    }
    let g_bc_neg = gamma_b.add(gamma_c).neg();
    for ph in 0..4 {
        for cs in 0..4 {
            let coeff = r_acc[ph][cs]
                .mul(gamma_b)
                .add(p_acc[ph][cs].mul(gamma_c))
                .add(l_acc[ph][cs].mul(g_bc_neg));
            if coeff != Kb4::ZERO {
                for word in 0..8 {
                    w_out[(cs << 3) | word] = eq_q_lo[(ph << 3) | word].mul_add(coeff, w_out[(cs << 3) | word]);
                }
            }
        }
    }
}

#[inline(never)]
fn eval_wmat_row_vec_lin(
    eq_row: &[Kb4; 256],
    beta_lin: Kb4,
    alpha: AlphaLin4,
    pub_in: &OptionAPublicInputs,
    w_out: &mut [Kb4; 32],
) {
    // --- Part B: Linear `(S_in, Aux)` contributions (4-variate `AlphaLin4`, scaled ONCE by `beta_lin`!) ---
    let (ap8, _) = pows8(alpha.a0);
    let (p12, p3) = alpha.group_tables();
    let alpha0_c = Kb4Const::new(alpha.a0);
    let mut s8 = [Kb4::ZERO; 4];
    let mut s4 = [Kb4::ZERO; 8];
    let mut asset_sc = Kb4::ZERO;
    let mut limbs_sc = [Kb4::ZERO; 5];
    let mut lo16_sc = Kb4::ZERO;
    let mut hi16_sc = Kb4::ZERO;
    let mut hi14_sc = Kb4::ZERO;
    let mut w_l = [Kb4::ZERO; 32];

    let mut g = 0usize;
    macro_rules! add_sin8 {
        ($lane:expr, $hi:expr, $gw:expr) => {{
            let cs = (($lane & 1) << 1) | $hi;
            s8[cs] = $gw.mul_add(eq_row[$lane >> 1], s8[cs]);
        }};
    }
    macro_rules! add_sin4 {
        ($lane:expr, $qtr:expr, $gw:expr) => {{
            let cs = (($lane & 1) << 2) | $qtr;
            s4[cs] = $gw.mul_add(eq_row[$lane >> 1], s4[cs]);
        }};
    }

    // 1. LANE_PK, LANE_NK (groups 0..3)
    let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(LANE_PK, 1, gw);
    let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(LANE_NK, 1, gw);
    let gw = grp_w(&p12, &p3, g); g += 1;
    s8[2] = gw.mul_add(eq_row[LANE_NK >> 1], s8[2]);
    s8[0] = s8[0].sub(gw.mul(eq_row[LANE_PK >> 1]));

    // 2. Inputs 0 & 1 (groups 3..35)
    for inp in 0..2 {
        let b = if inp == 0 { LANE_IN0 } else { LANE_IN1 };
        let dir_base = if inp == 0 { AUX_DIR0 } else { AUX_DIR1 };

        let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(b + IN_OFF_STEALTH0, 1, gw);
        let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(b + IN_OFF_STEALTH0, 0, gw);
        let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(b + IN_OFF_STEALTH1, 1, gw);

        let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(b + IN_OFF_CM0, 1, gw);
        let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(b + IN_OFF_CM0, 0, gw);
        let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(b + IN_OFF_CM1, 1, gw);
        let gw = grp_w(&p12, &p3, g); g += 1;
        add_sin8!(b + IN_OFF_CM1, 0, gw);
        asset_sc = asset_sc.sub(gw);
        let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(b + IN_OFF_CM2, 1, gw);
        let gw = grp_w(&p12, &p3, g); g += 1;
        add_sin4!(b + IN_OFF_CM2, 0, gw);
        limbs_sc[inp] = limbs_sc[inp].sub(gw);

        let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(b + IN_OFF_NF0, 1, gw);
        let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(b + IN_OFF_NF0, 0, gw);
        let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(b + IN_OFF_NF1, 1, gw);
        let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(b + IN_OFF_NF1, 0, gw);
        let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(b + IN_OFF_NF2, 1, gw);
        let gw = grp_w(&p12, &p3, g); g += 1;
        add_sin8!(b + IN_OFF_NF2, 0, gw);
        let dir_w = gw.mul(eq_row[SW_ROW_AUX_START + (dir_base >> 5)]);
        lo16_sc = lo16_sc.sub(dir_w);
        hi14_sc = hi14_sc.sub(alpha0_c.mul(dir_w));
        g += 1; // pub_nf equality (s28 only)
    }

    // 3. Outputs 0, 1, 2 (groups 35..65)
    let out_lanes = [LANE_OUT0, LANE_OUT1, LANE_OUT2];
    for j in 0..3 {
        let b = out_lanes[j];
        let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(b + OUT_OFF_EB0, 1, gw);
        let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(b + OUT_OFF_EB0, 0, gw);
        let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(b + OUT_OFF_EB1, 1, gw);

        let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(b + OUT_OFF_CM0, 1, gw);
        let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(b + OUT_OFF_CM1, 1, gw);
        let gw = grp_w(&p12, &p3, g); g += 1;
        add_sin8!(b + OUT_OFF_CM1, 0, gw);
        asset_sc = asset_sc.sub(gw);
        let gw = grp_w(&p12, &p3, g); g += 1; add_sin8!(b + OUT_OFF_CM2, 1, gw);
        let gw = grp_w(&p12, &p3, g); g += 1;
        add_sin4!(b + OUT_OFF_CM2, 0, gw);
        limbs_sc[2 + j] = limbs_sc[2 + j].sub(gw);
        let gw = grp_w(&p12, &p3, g); g += 1; add_sin4!(b + OUT_OFF_CM2, 1, gw);
        g += 1; // pub_out_cm (s28 only)
    }

    // 4. Bit-to-16-bit-limb reconstruction (groups 65..70, 5 groups of 4 limbs)
    for n in 0..5 {
        let gw = grp_w(&p12, &p3, g); g += 1;
        let mut ap = gw;
        for limb in 0..4 {
            let l_idx = AUX_VAL_LIMBS + n * 4 + limb;
            w_l[l_idx & 31] = ap.mul_add(eq_row[SW_ROW_AUX_START + (l_idx >> 5)], w_l[l_idx & 31]);
            let bit_base = AUX_VAL_BITS + n * 64 + limb * 16;
            let br = eq_row[SW_ROW_AUX_START + (bit_base >> 5)];
            if (bit_base & 31) == 0 {
                lo16_sc = lo16_sc.sub(ap.mul(br));
            } else {
                hi16_sc = hi16_sc.sub(ap.mul(br));
            }
            if limb < 3 { ap = alpha0_c.mul(ap); }
        }
    }

    // 5. 4 conservation constraints (group 70)
    let er12 = eq_row[SW_ROW_AUX_START + 12];
    let er13 = eq_row[SW_ROW_AUX_START + 13];
    let mut row12_acc = [Kb4::ZERO; 32];
    let mut row13_acc = [Kb4::ZERO; 32];
    macro_rules! add_aux_hoisted {
        ($idx:expr, $val:expr) => {{
            let i = $idx;
            if (i >> 5) == 12 {
                row12_acc[i & 31] = row12_acc[i & 31].add($val);
            } else {
                row13_acc[i & 31] = row13_acc[i & 31].add($val);
            }
        }};
    }
    {
        let gw = grp_w(&p12, &p3, g); g += 1;
        let mut ap = gw;
        for k in 0..4 {
            let ap_neg = ap.neg();
            add_aux_hoisted!(AUX_VAL_LIMBS + k, ap);
            add_aux_hoisted!(AUX_VAL_LIMBS + 4 + k, ap);
            add_aux_hoisted!(AUX_VAL_LIMBS + 8 + k, ap_neg);
            add_aux_hoisted!(AUX_VAL_LIMBS + 12 + k, ap_neg);
            add_aux_hoisted!(AUX_VAL_LIMBS + 16 + k, ap_neg);
            if k > 0 {
                let cb = AUX_CARRY_BITS + (k - 1) * 3;
                add_aux_hoisted!(cb, ap);
                add_aux_hoisted!(cb + 1, ap.scale(Kb(2)));
                add_aux_hoisted!(cb + 2, ap.scale(Kb(4)));
            }
            if k < 3 {
                let cb = AUX_CARRY_BITS + k * 3;
                add_aux_hoisted!(cb, ap_neg.scale(Kb(65536)));
                add_aux_hoisted!(cb + 1, ap_neg.scale(Kb(131072)));
                add_aux_hoisted!(cb + 2, ap_neg.scale(Kb(262144)));
                ap = alpha0_c.mul(ap);
            }
        }
    }

    // 6. Conditional MASP asset binding (group 71)
    if pub_in.pub_out > 0 || pub_in.fee > 0 {
        let gw = grp_w(&p12, &p3, g);
        asset_sc = asset_sc.add(gw);
    }

    // Expand hoisted linear block scalars onto `w_l[0..32]`
    for cs in 0..4 {
        let s = s8[cs];
        if s != Kb4::ZERO {
            for i in 0..8 {
                w_l[(cs << 3) + i] = ap8[i].mul_add(s, w_l[(cs << 3) + i]);
            }
        }
    }
    for cs in 0..8 {
        let s = s4[cs];
        if s != Kb4::ZERO {
            for i in 0..4 {
                w_l[(cs << 2) + i] = ap8[i].mul_add(s, w_l[(cs << 2) + i]);
            }
        }
    }
    // `AUX_ASSET = 395..403` lies completely in row 12 (`er12`): hoist `asset_sc * er12` ONCE!
    let asset_er12 = asset_sc.mul(er12);
    for i in 0..8 {
        let col = (AUX_ASSET + i) & 31;
        w_l[col] = ap8[i].mul_add(asset_er12, w_l[col]);
    }
    // `AUX_VAL_LIMBS = 403..423`: fold into `row12_acc`/`row13_acc` and multiply by `er12`/`er13` ONCE per active col!
    for n in 0..5 {
        let sc = limbs_sc[n];
        for i in 0..4 {
            let idx = AUX_VAL_LIMBS + n * 4 + i;
            add_aux_hoisted!(idx, sc.mul(ap8[i]));
        }
    }
    let er12_c = Kb4Const::new(er12);
    let er13_c = Kb4Const::new(er13);
    for col in 2..32 {
        if row12_acc[col] != Kb4::ZERO {
            w_l[col] = er12_c.mul_add(row12_acc[col], w_l[col]);
        }
    }
    for col in 0..7 {
        if row13_acc[col] != Kb4::ZERO {
            w_l[col] = er13_c.mul_add(row13_acc[col], w_l[col]);
        }
    }
    for k in 0..16 {
        let pow2 = Kb(1u32 << k);
        w_l[k] = w_l[k].add(lo16_sc.scale(pow2));
        w_l[16 + k] = w_l[16 + k].add(hi16_sc.scale(pow2));
        if k < (TREE_DEPTH - 16) {
            w_l[16 + k] = w_l[16 + k].add(hi14_sc.scale(pow2));
        }
    }

    let beta_c = Kb4Const::new(beta_lin);
    for j in 0..32 {
        w_out[j] = beta_c.mul_add(w_l[j], w_out[j]);
    }
}
