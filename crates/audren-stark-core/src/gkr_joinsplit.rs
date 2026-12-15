//! `#![no_std]` Complete 2-in/3-out Depth-30 Official Plonky3 `Poseidon2-KB` MASP JoinSplit
//! over **Full Composed Perfect-Statistical-ZK Hybrid GKR + SmallWood DECS/Hiding-MLE LVCS**
//! (`sol_sha256` ONLY — zero ECC, zero ceremony, zero FRI proximity-gap assumptions!).
//!
//! Full Composed Zero-Knowledge (closes every leak in a straight-line simulator):
//! 1. All 11 sumchecks use variable-degree Libra separable masks `G_0..G_10` (`Block D` & `Block G`).
//! 2. Every intermediate GKR evaluation (`a_hat/b_hat/c_hat`, `sin_aux_hat`, `a_hat_27..25`,
//!    2-point `s4_hat_24/p` & `y_hat_24/p`, `a_hat_3..0`) is masked with independent uniform `Kb4`
//!    vanishing layer masks `x_0(1-x_0)*delta` / `x_0(1-x_0)*dA + x_1(1-x_1)*dB` (`Block E`, 188 `Kb4`s).
//! 3. All 10 Stage 1-4 terminal mask checks `T_0..T_9` are implicitly derived by the verifier
//!    (no `g_r` sent) and verified linearly inside Stage 5.
//! 4. Stage 5 & SmallWood LVCS Query 0 use the Hiding-MLE `M_ZK = M + r_row[0](1-r_row[0]) * B_0`
//!    (`Block F`, 32 independent uniform `Kb4`s) so ALL 32 bottom coefficients of `Q_0` are
//!    information-theoretically uniform random in `KB4^32` (and derived `m_eval = <W, Q_0>` is
//!    masked accordingly).

#![allow(clippy::needless_range_loop)]

use crate::poseidon2::{
    apply_internal_mds_kb4, EXT_RC_FINAL, EXT_RC_INIT, INTERNAL_DIAG, INT_RC, T,
};
use crate::{OptionAPublicInputs, PUB_INPUT_LEN};
use crate::field::{Kb, Kb4, Kb4Const, KB_P64};
use crate::merkle::Hash256;

use crate::joinsplit_constraints::{
    eval_total_rhs_only, eval_wmat_row_vec, eval_wout_weights_only, AlphaLin4, QUAD_LOG_N, SW_ROWS,
    SW_ROW_B0_START, SW_ROW_DELTA_START, SW_ROW_GIP_START, SW_ROW_MASK_START, SW_ROW_Y_START,
    SW_ROW_Z_START,
};
use crate::smallwood_pcs::{
    read_sw_commitment, verify_sw_opening_hook, SwEvalQuery, SwParams, SwVerifyError, SwVerifyScratch,
};
use crate::sumcheck::{
    eq_eval_kb4, eval_eq_table_kb4, libra_mask_weights_var, verify_gruen_zk_sumcheck_var,
    verify_std_zk_sumcheck_var,
};
use crate::transcript::SwTranscript;

// Per-round sumcheck degree schedules (only masked variables carry elevated degree!)
pub const DEGS_QUAD: [usize; 10] = [4, 3, 3, 3, 3, 3, 3, 3, 3, 3]; // 32 Kb4 coeffs
pub const DEGS_STD_FULL: [usize; 7] = [7, 4, 4, 4, 4, 4, 4];       // 32 Kb4 coeffs
pub const DEGS_GRUEN_FULL: [usize; 7] = [6, 3, 3, 3, 3, 3, 3];     // 25 Kb4 coeffs
pub const DEGS_R24: [usize; 7] = [6, 6, 3, 3, 3, 3, 3];            // 28 Kb4 coeffs
pub const DEGS_PART: [usize; 12] = [1, 1, 1, 1, 1, 6, 6, 3, 3, 3, 3, 3]; // 33 Kb4 coeffs (linear in p!)
pub const DEGS_IP: [usize; 8] = [3, 2, 2, 2, 2, 2, 2, 2];          // 18 Kb4 coeffs (8-var row sumcheck!)

pub const GIP_VARS: usize = 8;
pub const GIP_COEFFS: usize = 18; // 1 + 3 + 7*2 = 18

// Exact offsets of the 10 Stage 1-4 Libra ZK masks inside `Block D` (`rows 122..158`, 282/288 Kb4 slots)
const MASK_OFFS: [usize; 10] = [0, 32, 64, 89, 114, 142, 175, 207, 232, 257];

pub(crate) const COL_W_U4: [Kb4; 4] = [
    Kb4([Kb::ONE, Kb::ZERO, Kb::ZERO, Kb::ZERO]),
    Kb4([Kb::ZERO, Kb::ONE, Kb::ZERO, Kb::ZERO]),
    Kb4([Kb::ZERO, Kb::ZERO, Kb::ONE, Kb::ZERO]),
    Kb4([Kb::ZERO, Kb::ZERO, Kb::ZERO, Kb::ONE]),
];

/// Compile-time exact `Y[p][96..127]` constant for all 32 zero-input padding lanes (`S_in = 0`),
/// derived directly from Plonky3 `EXT_RC_INIT`, `INT_RC`, `INTERNAL_DIAG` at `0` runtime CU!
const fn compute_y_zero_lane() -> [Kb; 20] {
    const fn ext_mds_c(s: &mut [u64; T]) {
        let mut blk = 0;
        while blk < 4 {
            let i0 = blk * 4;
            let x0 = s[i0]; let x1 = s[i0 + 1]; let x2 = s[i0 + 2]; let x3 = s[i0 + 3];
            let t01 = x0 + x1; let t23 = x2 + x3; let t0123 = t01 + t23;
            let t01123 = t0123 + x1; let t01233 = t0123 + x3;
            s[i0] = t01123 + t01;
            s[i0 + 1] = t01123 + (x2 << 1);
            s[i0 + 2] = t01233 + t23;
            s[i0 + 3] = t01233 + (x0 << 1);
            blk += 1;
        }
        let c0 = s[0] + s[4] + s[8] + s[12];
        let c1 = s[1] + s[5] + s[9] + s[13];
        let c2 = s[2] + s[6] + s[10] + s[14];
        let c3 = s[3] + s[7] + s[11] + s[15];
        let mut i = 0;
        while i < 16 {
            let c = if (i & 3) == 0 { c0 } else if (i & 3) == 1 { c1 } else if (i & 3) == 2 { c2 } else { c3 };
            s[i] = (s[i] + c) % KB_P64;
            i += 1;
        }
    }
    let mut s = [0u64; T];
    let mut r = 0;
    while r < 4 {
        let mut u = 0;
        while u < T {
            let v = (s[u] + EXT_RC_INIT[r][u] as u64) % KB_P64;
            let v2 = (v * v) % KB_P64;
            s[u] = (v2 * v) % KB_P64;
            u += 1;
        }
        ext_mds_c(&mut s);
        r += 1;
    }
    let mut out = [Kb::ZERO; 20];
    let mut p = 0;
    while p < 20 {
        let v = (s[0] + INT_RC[p] as u64) % KB_P64;
        let v2 = (v * v) % KB_P64;
        let y = (v2 * v) % KB_P64;
        out[p] = Kb(y as u32);
        s[0] = y;
        let mut sum = 0u64;
        let mut u = 0;
        while u < T { sum += s[u]; u += 1; }
        sum %= KB_P64;
        let mut j = 0;
        while j < T {
            s[j] = (s[j] * (INTERNAL_DIAG[j] as u64) + sum) % KB_P64;
            j += 1;
        }
        p += 1;
    }
    out
}

pub const Y_ZERO_LANE: [Kb; 20] = compute_y_zero_lane();

// Exact offsets of the 188 Libra §4.2 layer-masking `delta` scalars inside `Block E` (`rows 159..183`, 188/192 Kb4 slots)
const DELTA_DA: usize = 0;
const DELTA_DB: usize = 1;
const DELTA_DC: usize = 2;
const DELTA_SA: usize = 3;
const DELTA_S27: usize = 4;   // 4..20   (16)
const DELTA_S26: usize = 20;  // 20..36  (16)
const DELTA_S25: usize = 36;  // 36..52  (16)
const DELTA_S4_A: usize = 52; // 52..68  (16)
const DELTA_S4_B: usize = 68; // 68..84  (16)
const DELTA_Y_A: usize = 84;  // 84..104 (20)
const DELTA_Y_B: usize = 104; // 104..124 (20)
const DELTA_S3: usize = 124;  // 124..140 (16)
const DELTA_S2: usize = 140;  // 140..156 (16)
const DELTA_S1: usize = 156;  // 156..172 (16)
const DELTA_S0: usize = 172;  // 172..188 (16)
#[cfg(feature = "prover")]
const NUM_DELTAS: usize = 188;

/// `128^{-1} mod KB_P = 2^{-7} mod (2^31 - 2^24 + 1) = 2,114,060,289`
const KB_INV128: Kb = Kb(2_114_060_289);
const _: () = assert!((128u64 * 2_114_060_289u64) % (crate::field::KB_P64) == 1);

#[inline(always)]
fn z_van(x: Kb4) -> Kb4 {
    x.mul(Kb4::ONE.sub(x))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GkrVerifyError {
    BadPublicInputs,
    Truncated,
    NonCanonical,
    SumcheckFailed,
    IpCheckFailed,
    SmallWood(SwVerifyError),
    TrailingBytes,
}

/// Transpose of Plonky3 `apply_external_mds_kb4`: `M_ext^T` (`y^T (M_ext x) == (M_ext^T y)^T x`).
#[inline(never)]
pub fn apply_external_mds_transpose_kb4(y: &mut [Kb4; T]) {
    let mut col_sum = [Kb4::ZERO; 4];
    for j in 0..4 {
        col_sum[j] = y[j].add(y[4 + j]).add(y[8 + j]).add(y[12 + j]);
    }
    for i in 0..T {
        y[i] = y[i].add(col_sum[i & 3]);
    }
    for blk in 0..4 {
        let i0 = blk * 4;
        let y0 = y[i0];
        let y1 = y[i0 + 1];
        let y2 = y[i0 + 2];
        let y3 = y[i0 + 3];
        let s = y0.add(y1).add(y2).add(y3);
        let y0_2 = y0.add(y0);
        let y1_2 = y1.add(y1);
        let y2_2 = y2.add(y2);
        let y3_2 = y3.add(y3);
        y[i0]     = s.add(y0).add(y3_2);
        y[i0 + 1] = s.add(y1).add(y0_2);
        y[i0 + 2] = s.add(y2).add(y1_2);
        y[i0 + 3] = s.add(y3).add(y2_2);
    }
}

/// Exact affine collapse of ALL 20 Poseidon2 partial rounds at any point in `Kb4`:
/// returns `(S_24[0..16], X_p[0..20])` directly from `(S_4[0..16], Y[0..20])`!
#[inline(never)]
pub fn eval_partial_linear_kb4(s4: &[Kb4; T], y: &[Kb4; 20]) -> ([Kb4; T], [Kb4; 20]) {
    let mut s = *s4;
    let mut xp = [Kb4::ZERO; 20];
    for p in 0..20 {
        xp[p] = s[0].add(Kb4::from_base(Kb(INT_RC[p])));
        s[0] = y[p];
        apply_internal_mds_kb4(&mut s);
    }
    (s, xp)
}

/// Homogeneous linear part of `eval_partial_linear_kb4` (`INT_RC = 0`), used by the prover for
/// exact affine propagation of vanishing layer masks `(delta_S4, delta_Y) -> (delta_S24, delta_Xp)`.
#[cfg(feature = "prover")]
pub fn eval_partial_linear_homog_kb4(ds4: &[Kb4; T], dy: &[Kb4; 20]) -> ([Kb4; T], [Kb4; 20]) {
    let mut s = *ds4;
    let mut dxp = [Kb4::ZERO; 20];
    for p in 0..20 {
        dxp[p] = s[0];
        s[0] = dy[p];
        apply_internal_mds_kb4(&mut s);
    }
    (s, dxp)
}

/// Zero-heap caller-provided verifier scratch (`<= 32 KiB`, fits inside default 32 KiB SBF heap `0x300000000`!).
pub struct GkrVerifyScratch {
    pub sw: SwVerifyScratch,
    pub pub_in: OptionAPublicInputs,
    pub eq_q_lo: [Kb4; 32],
    pub eq_q_hi: [Kb4; 32],
    pub eq_row: [Kb4; 256],
    pub w_row_vec: [Kb4; 32],
    pub eq_lane_tmp: [Kb4; 128],
    pub gip_row_w: [Kb4; SW_ROWS],
    pub gamma_buf: [Kb4; SW_ROWS],

    // Cross-stage challenges & implicitly derived linear mask claims `T_0..T_9`
    pub gamma_a: Kb4,
    pub gamma_b: Kb4,
    pub gamma_c: Kb4,
    pub beta_lin: Kb4,
    pub alpha_lin: AlphaLin4,
    pub sin_aux_hat: Kb4,

    pub ch_quad: [Kb4; QUAD_LOG_N],
    pub ch_full: [[Kb4; 7]; 8],
    pub ch_part: [Kb4; 12],
    pub ch_ip: [Kb4; GIP_VARS],

    pub rhos: [Kb4; 10],         // rho for each of the 10 Stage 1-4 sumchecks
    pub t_claims: [Kb4; 10],     // implicitly derived `T_0..T_9`
    // Raw alpha^{u+1} weights needed to check `delta_S*` shifts in Stage 5!
    pub lam_raw_full: [[Kb4; T]; 7], // indices: 0=R26(S27), 1=R25(S26), 2=R24(S25), 3=R3(S4), 4=R2(S3), 5=R1(S2), 6=R0(S1)
    pub beta_p_s4: Kb4,

    pub s4_hat_24: [Kb4; T],
    pub y_hat_24: [Kb4; 20],
    pub s4_hat_p: [Kb4; T],
    pub y_hat_p: [Kb4; 20],
    pub a_hat_0: [Kb4; T],

    // Stage 5 batch coefficients
    pub sin_gkr_lam: [Kb4; T],
    pub b_ya: [Kb4; 20],
    pub b_yb: [Kb4; 20],
    pub b_t: [Kb4; 10],
}

impl GkrVerifyScratch {
    pub const fn zeroed() -> Self {
        Self {
            sw: SwVerifyScratch::zeroed(),
            pub_in: OptionAPublicInputs {
                root: [Kb::ZERO; 8],
                nf0: [Kb::ZERO; 8],
                nf1: [Kb::ZERO; 8],
                out_cm0: [Kb::ZERO; 8],
                out_cm1: [Kb::ZERO; 8],
                out_cm2: [Kb::ZERO; 8],
                pub_asset_id: [Kb::ZERO; 8],
                pub_out: 0,
                fee: 0,
                ctx_hash: [0u8; 32],
            },
            eq_q_lo: [Kb4::ZERO; 32],
            eq_q_hi: [Kb4::ZERO; 32],
            eq_row: [Kb4::ZERO; 256],
            w_row_vec: [Kb4::ZERO; 32],
            eq_lane_tmp: [Kb4::ZERO; 128],
            gip_row_w: [Kb4::ZERO; SW_ROWS],
            gamma_buf: [Kb4::ZERO; SW_ROWS],
            gamma_a: Kb4::ZERO,
            gamma_b: Kb4::ZERO,
            gamma_c: Kb4::ZERO,
            beta_lin: Kb4::ZERO,
            alpha_lin: AlphaLin4::ZERO,
            sin_aux_hat: Kb4::ZERO,
            ch_quad: [Kb4::ZERO; QUAD_LOG_N],
            ch_full: [[Kb4::ZERO; 7]; 8],
            ch_part: [Kb4::ZERO; 12],
            ch_ip: [Kb4::ZERO; GIP_VARS],
            rhos: [Kb4::ZERO; 10],
            t_claims: [Kb4::ZERO; 10],
            lam_raw_full: [[Kb4::ZERO; T]; 7],
            beta_p_s4: Kb4::ZERO,
            s4_hat_24: [Kb4::ZERO; T],
            y_hat_24: [Kb4::ZERO; 20],
            s4_hat_p: [Kb4::ZERO; T],
            y_hat_p: [Kb4::ZERO; 20],
            a_hat_0: [Kb4::ZERO; T],
            sin_gkr_lam: [Kb4::ZERO; T],
            b_ya: [Kb4::ZERO; 20],
            b_yb: [Kb4::ZERO; 20],
            b_t: [Kb4::ZERO; 10],
        }
    }
}

#[inline(never)]
fn read_kb4_arr_absorb<const K: usize, H: Hash256>(
    buf: &[u8],
    off: &mut usize,
    fs: &mut SwTranscript<H>,
    tag: &[u8],
) -> Result<[Kb4; K], GkrVerifyError> {
    let start = *off;
    let end = start.checked_add(K * 16).ok_or(GkrVerifyError::Truncated)?;
    if end > buf.len() {
        return Err(GkrVerifyError::Truncated);
    }
    let mut out = [Kb4::ZERO; K];
    for i in 0..K {
        let o = start + i * 16;
        out[i] = Kb4::from_bytes(&buf[o..o + 16]).ok_or(GkrVerifyError::NonCanonical)?;
    }
    *off = end;
    fs.absorb_kb4_raw(tag, &buf[start..end]);
    Ok(out)
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) struct VerifierWoutAtLane<'a> {
    pub(crate) eq_lane: &'a [Kb4; 128],
    pub(crate) out_w: [Kb4; T],
    pub(crate) rhs: Kb4,
}
#[cfg(test)]
impl<'a> crate::joinsplit_constraints::LinAccum for VerifierWoutAtLane<'a> {
    #[inline(always)] fn add_sin(&mut self, _lane: usize, _word: usize, _coeff: Kb4) {}
    #[inline(always)] fn add_s28(&mut self, lane: usize, word: usize, coeff: Kb4) {
        self.out_w[word] = coeff.mul_add(self.eq_lane[lane], self.out_w[word]);
    }
    #[inline(always)] fn add_aux(&mut self, _idx: usize, _coeff: Kb4) {}
    #[inline(always)] fn add_rhs(&mut self, val: Kb4) { self.rhs = self.rhs.add(val); }
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) struct VerifierWmatAtPoint<'a> {
    pub(crate) eq_row: &'a [Kb4; 256],
    pub(crate) eq_col: &'a [Kb4; 32],
    pub(crate) acc_val: Kb4,
    pub(crate) rhs: Kb4,
}
#[cfg(test)]
impl<'a> crate::joinsplit_constraints::LinAccum for VerifierWmatAtPoint<'a> {
    #[inline(always)] fn add_sin(&mut self, lane: usize, word: usize, coeff: Kb4) {
        let row = lane >> 1;
        let col = ((lane & 1) << 4) | word;
        self.acc_val = coeff.mul(self.eq_row[row]).mul_add(self.eq_col[col], self.acc_val);
    }
    #[inline(always)] fn add_s28(&mut self, _lane: usize, _word: usize, _coeff: Kb4) {}
    #[inline(always)] fn add_aux(&mut self, idx: usize, coeff: Kb4) {
        let row = crate::joinsplit_constraints::SW_ROW_AUX_START + (idx >> 5);
        let col = idx & 31;
        self.acc_val = coeff.mul(self.eq_row[row]).mul_add(self.eq_col[col], self.acc_val);
    }
    #[inline(always)] fn add_rhs(&mut self, val: Kb4) { self.rhs = self.rhs.add(val); }
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) struct ScaledAcc<'a, Inner: crate::joinsplit_constraints::LinAccum> {
    pub(crate) inner: &'a mut Inner,
    pub(crate) scale: Kb4,
}
#[cfg(test)]
impl<'a, Inner: crate::joinsplit_constraints::LinAccum> crate::joinsplit_constraints::LinAccum for ScaledAcc<'a, Inner> {
    #[inline(always)] fn add_sin(&mut self, l: usize, w: usize, c: Kb4) { self.inner.add_sin(l, w, c.mul(self.scale)); }
    #[inline(always)] fn add_s28(&mut self, l: usize, w: usize, c: Kb4) { self.inner.add_s28(l, w, c.mul(self.scale)); }
    #[inline(always)] fn add_aux(&mut self, i: usize, c: Kb4) { self.inner.add_aux(i, c.mul(self.scale)); }
    #[inline(always)] fn add_rhs(&mut self, v: Kb4) { self.inner.add_rhs(v.mul(self.scale)); }
}

#[inline(always)]
fn mul_by_u(a: Kb4) -> Kb4 { Kb4([a.0[3].mul3(), a.0[0], a.0[1], a.0[2]]) }
#[inline(always)]
fn mul_by_u2(a: Kb4) -> Kb4 { Kb4([a.0[2].mul3(), a.0[3].mul3(), a.0[0], a.0[1]]) }
#[inline(always)]
fn mul_by_u3(a: Kb4) -> Kb4 { Kb4([a.0[1].mul3(), a.0[2].mul3(), a.0[3].mul3(), a.0[0]]) }

/// Accumulate one variable-degree Libra mask packed in `Block D` (`SW_ROW_MASK_START`) into `kb4_col[0..8]`,
/// hoisting `eq_row[row] * scale` ONCE per 8-slot row (cuts `Kb4::mul`s in half!).
#[inline(never)]
fn accum_libra_mask_var_cols(
    mask_idx: usize,
    ch: &[Kb4],
    degs: &[usize],
    scale: Kb4,
    eq_row: &[Kb4; 256],
    kb4_col: &mut [Kb4; 8],
) {
    let mut w = [Kb4::ZERO; 36];
    let len = libra_mask_weights_var(ch, degs, &mut w);
    let base_kb4 = MASK_OFFS[mask_idx];
    let sc_c = Kb4Const::new(scale);
    let mut cur_row = SW_ROW_MASK_START + (base_kb4 >> 3);
    let mut row_sc = Kb4Const::new(sc_c.mul(eq_row[cur_row]));
    for k in 0..len {
        let slot = base_kb4 + k;
        let row = SW_ROW_MASK_START + (slot >> 3);
        if row != cur_row {
            cur_row = row;
            row_sc = Kb4Const::new(sc_c.mul(eq_row[cur_row]));
        }
        kb4_col[slot & 7] = row_sc.mul_add(w[k], kb4_col[slot & 7]);
    }
}

/// Accumulate a contiguous slice of `Block E` (`SW_ROW_DELTA_START`) `delta` slots into `kb4_col[0..8]`,
/// hoisting `Kb4Const(eq_row[row] * scale)` ONCE per 8-slot row!
#[inline(never)]
fn accum_delta_slice_cols(
    start_slot: usize,
    weights: &[Kb4],
    scale: Kb4,
    eq_row: &[Kb4; 256],
    kb4_col: &mut [Kb4; 8],
) {
    let sc_c = Kb4Const::new(scale);
    let mut cur_row = SW_ROW_DELTA_START + (start_slot >> 3);
    let mut row_sc = Kb4Const::new(sc_c.mul(eq_row[cur_row]));
    for k in 0..weights.len() {
        let slot = start_slot + k;
        let row = SW_ROW_DELTA_START + (slot >> 3);
        if row != cur_row {
            cur_row = row;
            row_sc = Kb4Const::new(sc_c.mul(eq_row[cur_row]));
        }
        kb4_col[slot & 7] = row_sc.mul_add(weights[k], kb4_col[slot & 7]);
    }
}

#[inline(always)]
fn accum_delta_one_col(slot: usize, coeff: Kb4, eq_row: &[Kb4; 256], kb4_col: &mut [Kb4; 8]) {
    kb4_col[slot & 7] = coeff.mul_add(eq_row[SW_ROW_DELTA_START + (slot >> 3)], kb4_col[slot & 7]);
}

pub(crate) fn init_transcript<H: Hash256>(hasher: H, params: &SwParams, pub_bytes: &[u8]) -> SwTranscript<H> {
    let mut pbuf = [0u8; 13];
    pbuf[0..2].copy_from_slice(&(params.r as u16).to_le_bytes());
    pbuf[2..4].copy_from_slice(&(params.c as u16).to_le_bytes());
    pbuf[4..6].copy_from_slice(&(params.log_n_eval as u16).to_le_bytes());
    pbuf[6..8].copy_from_slice(&(params.ell as u16).to_le_bytes());
    pbuf[8..10].copy_from_slice(&(params.eta as u16).to_le_bytes());
    pbuf[10..12].copy_from_slice(&(params.pow_bits as u16).to_le_bytes());
    pbuf[12] = params.double_batch as u8;
    let mut fs = SwTranscript::new(hasher, b"AUDREN-JOINSPLIT-P2KB-GKR-v1");
    fs.absorb(b"params", &pbuf);
    fs.absorb(b"pub", pub_bytes);
    fs
}

#[inline(never)]
pub(crate) fn verify_stages_1_and_2<H: Hash256>(
    proof: &[u8],
    off: &mut usize,
    fs: &mut SwTranscript<H>,
    sc: &mut GkrVerifyScratch,
) -> Result<(), GkrVerifyError> {
    // STAGE 1: 10-var Quadratic Constraints Zerocheck (`A_hat * B_hat - C_hat == 0`)
    let mut r_q = [Kb4::ZERO; QUAD_LOG_N];
    for k in 0..QUAD_LOG_N {
        r_q[k] = fs.squeeze_kb4();
    }
    let (rho_q, q_final) = verify_gruen_zk_sumcheck_var(&r_q, &DEGS_QUAD, Kb4::ZERO, proof, off, fs, &mut sc.ch_quad)
        .ok_or(GkrVerifyError::SumcheckFailed)?;
    let [a_hat, b_hat, c_hat] = read_kb4_arr_absorb::<3, H>(proof, off, fs, b"st1_hat")?;
    sc.rhos[0] = rho_q;
    sc.t_claims[0] = q_final.sub(a_hat.mul(b_hat).sub(c_hat));

    // Combine Stage 1 + All Linear Constraints -> Stage 2 Round 27
    sc.gamma_a = fs.squeeze_kb4();
    sc.gamma_b = fs.squeeze_kb4();
    sc.gamma_c = fs.squeeze_kb4();
    sc.beta_lin = fs.squeeze_kb4();
    sc.alpha_lin = AlphaLin4 {
        a0: fs.squeeze_kb4(),
        a1: fs.squeeze_kb4(),
        a2: fs.squeeze_kb4(),
        a3: fs.squeeze_kb4(),
    };

    sc.sin_aux_hat = read_kb4_arr_absorb::<1, H>(proof, off, fs, b"sin_aux_h")?[0];

    eval_eq_table_kb4(&sc.ch_quad[0..5], &mut sc.eq_q_lo);
    eval_eq_table_kb4(&sc.ch_quad[5..10], &mut sc.eq_q_hi);

    // Compute exact `total_rhs` directly (ZERO `eq_lane` or Merkle routing work — saves ~55,000 CU!)
    let total_rhs = eval_total_rhs_only(
        &sc.eq_q_lo, &sc.eq_q_hi,
        sc.gamma_a, sc.gamma_b, sc.beta_lin, sc.alpha_lin, &sc.pub_in,
    );
    let comb_claim_hat = sc.gamma_a.mul(a_hat)
        .add(sc.gamma_b.mul(b_hat))
        .add(sc.gamma_c.mul(c_hat))
        .add(total_rhs);
    let s28_claim_hat = comb_claim_hat.sub(sc.sin_aux_hat);

    // STAGE 2, Round 27 (Standard deg-[7,4,..,4])
    let (rho_27, eval_27) = verify_std_zk_sumcheck_var(&DEGS_STD_FULL, s28_claim_hat, proof, off, fs, &mut sc.ch_full[0])
        .ok_or(GkrVerifyError::SumcheckFailed)?;
    let a_hat_27 = read_kb4_arr_absorb::<T, H>(proof, off, fs, b"fr27_a")?;
    sc.rhos[1] = rho_27;

    eval_eq_table_kb4(&sc.ch_full[0], &mut sc.eq_lane_tmp);
    let mut lam27 = eval_wout_weights_only(
        &sc.eq_lane_tmp, &sc.eq_q_lo, &sc.eq_q_hi,
        sc.gamma_b, sc.gamma_c, sc.beta_lin, sc.alpha_lin,
    );
    apply_external_mds_transpose_kb4(&mut lam27);

    let mut lhs_27 = Kb4::ZERO;
    for u in 0..T {
        let t = a_hat_27[u].add(Kb4::from_base(Kb(EXT_RC_FINAL[3][u]))).cube();
        lhs_27 = lam27[u].mul_add(t, lhs_27);
    }
    sc.t_claims[1] = eval_27.sub(lhs_27);

    // STAGE 2, Rounds 26 & 25 (Gruen-eq deg-[6,3,..,3])
    let mut cur_r_l = sc.ch_full[0];
    let mut cur_a_hat = a_hat_27;
    for step in 0..2 {
        let rc_idx = 2 - step;
        let alpha_w = fs.squeeze_kb4();
        let aw_c = Kb4Const::new(alpha_w);
        let mut p = alpha_w;
        let mut lam = [Kb4::ZERO; T];
        let mut claim_r = Kb4::ZERO;
        for u in 0..T {
            sc.lam_raw_full[step][u] = p;
            lam[u] = p;
            claim_r = p.mul_add(cur_a_hat[u], claim_r);
            p = aw_c.mul(p);
        }
        apply_external_mds_transpose_kb4(&mut lam);

        let (rho_r, eval_r) = verify_gruen_zk_sumcheck_var(
            &cur_r_l, &DEGS_GRUEN_FULL, claim_r, proof, off, fs, &mut sc.ch_full[1 + step],
        ).ok_or(GkrVerifyError::SumcheckFailed)?;
        let a_r = read_kb4_arr_absorb::<T, H>(proof, off, fs, b"fr_a")?;
        sc.rhos[2 + step] = rho_r;

        let mut lhs_r = Kb4::ZERO;
        for u in 0..T {
            let t = a_r[u].add(Kb4::from_base(Kb(EXT_RC_FINAL[rc_idx][u]))).cube();
            lhs_r = lam[u].mul_add(t, lhs_r);
        }
        sc.t_claims[2 + step] = eval_r.sub(lhs_r);
        cur_r_l = sc.ch_full[1 + step];
        cur_a_hat = a_r;
    }

    // STAGE 2, Round 24 (Gruen-eq deg-[6,6,3,3,3,3,3], `a_hat_24` derived directly from `(s4_hat_24, y_hat_24)`!)
    {
        let alpha_w = fs.squeeze_kb4();
        let aw_c = Kb4Const::new(alpha_w);
        let mut p = alpha_w;
        let mut lam = [Kb4::ZERO; T];
        let mut claim_24 = Kb4::ZERO;
        for u in 0..T {
            sc.lam_raw_full[2][u] = p;
            lam[u] = p;
            claim_24 = p.mul_add(cur_a_hat[u], claim_24);
            p = aw_c.mul(p);
        }
        apply_external_mds_transpose_kb4(&mut lam);

        let (rho_24, eval_24) = verify_gruen_zk_sumcheck_var(
            &cur_r_l, &DEGS_R24, claim_24, proof, off, fs, &mut sc.ch_full[3],
        ).ok_or(GkrVerifyError::SumcheckFailed)?;
        sc.s4_hat_24 = read_kb4_arr_absorb::<T, H>(proof, off, fs, b"st2_s4")?;
        sc.y_hat_24 = read_kb4_arr_absorb::<20, H>(proof, off, fs, b"st2_y")?;
        sc.rhos[4] = rho_24;

        let (a_hat_24, _) = eval_partial_linear_kb4(&sc.s4_hat_24, &sc.y_hat_24);
        let mut lhs_24 = Kb4::ZERO;
        for u in 0..T {
            let t = a_hat_24[u].add(Kb4::from_base(Kb(EXT_RC_FINAL[0][u]))).cube();
            lhs_24 = lam[u].mul_add(t, lhs_24);
        }
        sc.t_claims[4] = eval_24.sub(lhs_24);
    }
    Ok(())
}

#[inline(never)]
pub(crate) fn verify_stage_3<H: Hash256>(
    proof: &[u8],
    off: &mut usize,
    fs: &mut SwTranscript<H>,
    sc: &mut GkrVerifyScratch,
) -> Result<(), GkrVerifyError> {
    let mut r_part = [Kb4::ZERO; 12];
    for k in 0..12 {
        r_part[k] = fs.squeeze_kb4();
    }
    let (rho_p, eval_p) = verify_gruen_zk_sumcheck_var(
        &r_part, &DEGS_PART, Kb4::ZERO, proof, off, fs, &mut sc.ch_part,
    ).ok_or(GkrVerifyError::SumcheckFailed)?;
    sc.s4_hat_p = read_kb4_arr_absorb::<T, H>(proof, off, fs, b"st3_s4p")?;
    sc.y_hat_p = read_kb4_arr_absorb::<20, H>(proof, off, fs, b"st3_yp")?;
    sc.rhos[5] = rho_p;

    let (_, xp_hat) = eval_partial_linear_kb4(&sc.s4_hat_p, &sc.y_hat_p);
    eval_eq_table_kb4(&sc.ch_part[0..5], &mut sc.eq_lane_tmp[..32]);
    let mut lhs_p = Kb4::ZERO;
    for p in 0..20 {
        let diff = xp_hat[p].cube().sub(sc.y_hat_p[p]);
        lhs_p = sc.eq_lane_tmp[p].mul_add(diff, lhs_p);
    }
    sc.t_claims[5] = eval_p.sub(lhs_p);
    Ok(())
}

#[inline(never)]
pub(crate) fn verify_stage_4<H: Hash256>(
    proof: &[u8],
    off: &mut usize,
    fs: &mut SwTranscript<H>,
    sc: &mut GkrVerifyScratch,
) -> Result<(), GkrVerifyError> {
    // Round 3: combine `s4_hat_24` and `s4_hat_p` via `alpha_s4` & `beta_p`
    let alpha_s4 = fs.squeeze_kb4();
    let beta_p = fs.squeeze_kb4();
    let as4_c = Kb4Const::new(alpha_s4);
    let bp_c = Kb4Const::new(beta_p);
    sc.beta_p_s4 = beta_p;
    let mut lam3 = [Kb4::ZERO; T];
    let mut p = alpha_s4;
    let mut claim_3 = Kb4::ZERO;
    for u in 0..T {
        sc.lam_raw_full[3][u] = p;
        lam3[u] = p;
        claim_3 = p.mul_add(bp_c.mul_add(sc.s4_hat_p[u], sc.s4_hat_24[u]), claim_3);
        p = as4_c.mul(p);
    }
    apply_external_mds_transpose_kb4(&mut lam3);

    let (rho_3, eval_3) = verify_std_zk_sumcheck_var(
        &DEGS_STD_FULL, claim_3, proof, off, fs, &mut sc.ch_full[4],
    ).ok_or(GkrVerifyError::SumcheckFailed)?;
    let a_hat_3 = read_kb4_arr_absorb::<T, H>(proof, off, fs, b"ir3_a")?;
    sc.rhos[6] = rho_3;

    let lane_w3 = beta_p.mul_add(
        eq_eval_kb4(&sc.ch_part[5..12], &sc.ch_full[4]),
        eq_eval_kb4(&sc.ch_full[3], &sc.ch_full[4]),
    );
    let mut inner_3 = Kb4::ZERO;
    for u in 0..T {
        let t = a_hat_3[u].add(Kb4::from_base(Kb(EXT_RC_INIT[3][u]))).cube();
        inner_3 = lam3[u].mul_add(t, inner_3);
    }
    sc.t_claims[6] = eval_3.sub(lane_w3.mul(inner_3));

    // Rounds 2, 1, 0 (Gruen-eq deg-[6,3,..,3])
    let mut cur_r_l = sc.ch_full[4];
    let mut cur_a = a_hat_3;
    for step in 0..3 {
        let rc_idx = 2 - step;
        let alpha_w = fs.squeeze_kb4();
        let aw_c = Kb4Const::new(alpha_w);
        let mut lam = [Kb4::ZERO; T];
        let mut p = alpha_w;
        let mut claim_r = Kb4::ZERO;
        for u in 0..T {
            sc.lam_raw_full[4 + step][u] = p;
            lam[u] = p;
            claim_r = p.mul_add(cur_a[u], claim_r);
            p = aw_c.mul(p);
        }
        apply_external_mds_transpose_kb4(&mut lam);

        let (rho_r, eval_r) = verify_gruen_zk_sumcheck_var(
            &cur_r_l, &DEGS_GRUEN_FULL, claim_r, proof, off, fs, &mut sc.ch_full[5 + step],
        ).ok_or(GkrVerifyError::SumcheckFailed)?;
        let a_r = read_kb4_arr_absorb::<T, H>(proof, off, fs, b"ir_a")?;
        sc.rhos[7 + step] = rho_r;

        let mut lhs_r = Kb4::ZERO;
        for u in 0..T {
            let t = a_r[u].add(Kb4::from_base(Kb(EXT_RC_INIT[rc_idx][u]))).cube();
            lhs_r = lam[u].mul_add(t, lhs_r);
        }
        sc.t_claims[7 + step] = eval_r.sub(lhs_r);
        cur_r_l = sc.ch_full[5 + step];
        cur_a = a_r;
    }
    sc.a_hat_0 = cur_a;
    Ok(())
}

#[inline(always)]
fn squeeze_trivar_beta<H: Hash256>(fs: &mut SwTranscript<H>) -> ([Kb4; 16], [Kb4; 5]) {
    let b0 = fs.squeeze_kb4();
    let b1 = fs.squeeze_kb4();
    let b2 = fs.squeeze_kb4();
    let b0_2 = b0.square();
    let p0 = [Kb4::ONE, b0, b0_2, b0_2.mul(b0)];
    let b1_2 = b1.square();
    let p1 = [Kb4::ONE, b1, b1_2, b1_2.mul(b1)];
    let mut p01 = [Kb4::ONE; 16];
    for j in 0..4 {
        for i in 0..4 {
            p01[(j << 2) | i] = p1[j].mul(p0[i]);
        }
    }
    let b2_2 = b2.square();
    let p2 = [Kb4::ONE, b2, b2_2, b2_2.mul(b2), b2_2.square()];
    (p01, p2)
}

#[inline(never)]
pub(crate) fn verify_stage_5_ip<H: Hash256>(
    proof: &[u8],
    off: &mut usize,
    fs: &mut SwTranscript<H>,
    sc: &mut GkrVerifyScratch,
) -> Result<(Kb4, Kb4), GkrVerifyError> {
    // 3-variate Stage 5 batching (4 × 4 × 5 = 80 >= 67 claims; rectangular UB deg 10, exact max occupied deg = 9 -> 120.78b classical!)
    let (bp01, bp2) = squeeze_trivar_beta(fs);
    let mut b_idx = 0usize;
    macro_rules! next_b {
        () => {{
            let lo = bp01[b_idx & 15];
            let hi = b_idx >> 4;
            b_idx += 1;
            if hi == 0 { lo } else { lo.mul(bp2[hi]) }
        }};
    }

    let b_sin_aux = next_b!();
    let mut total_ip_claim = b_sin_aux.mul(sc.sin_aux_hat);

    let mut b_s0_raw = [Kb4::ZERO; T];
    for u in 0..T {
        let bu = next_b!();
        b_s0_raw[u] = bu;
        sc.sin_gkr_lam[u] = bu;
        total_ip_claim = bu.mul_add(sc.a_hat_0[u], total_ip_claim);
    }
    apply_external_mds_transpose_kb4(&mut sc.sin_gkr_lam);

    // Subtract compile-time exact `Y_ZERO_LANE` contribution of the 32 zero-input padding lanes (`96..127`)!
    let hi3_a = sc.ch_full[3][5].mul(sc.ch_full[3][6]);
    let hi3_b = sc.ch_part[10].mul(sc.ch_part[11]);
    for p in 0..20 {
        sc.b_ya[p] = next_b!();
        total_ip_claim = sc.b_ya[p].mul_add(sc.y_hat_24[p], total_ip_claim)
            .sub(sc.b_ya[p].mul(hi3_a).scale(Y_ZERO_LANE[p]));
    }
    for p in 0..20 {
        sc.b_yb[p] = next_b!();
        total_ip_claim = sc.b_yb[p].mul_add(sc.y_hat_p[p], total_ip_claim)
            .sub(sc.b_yb[p].mul(hi3_b).scale(Y_ZERO_LANE[p]));
    }
    for m in 0..10 {
        sc.b_t[m] = next_b!();
        total_ip_claim = sc.b_t[m].mul_add(sc.t_claims[m], total_ip_claim);
    }

    // 8-var Hiding-MLE Row Sumcheck (`degs = [3, 2, 2, 2, 2, 2, 2, 2]`, ZERO `m_eval`/`gip_eval` scalars sent!)
    let (rho_ip, eval_ip) = verify_std_zk_sumcheck_var(
        &DEGS_IP, total_ip_claim, proof, off, fs, &mut sc.ch_ip,
    ).ok_or(GkrVerifyError::SumcheckFailed)?;

    eval_eq_table_kb4(&sc.ch_ip, &mut sc.eq_row);

    // 1. JoinSplit constraints `W_mat` row vector `w_row_vec[0..32]` pre-scaled by `b_sin_aux` (saves 28 Kb4::muls!)
    eval_wmat_row_vec(
        &sc.eq_row, &sc.eq_q_lo, &sc.eq_q_hi,
        sc.gamma_a.mul(b_sin_aux),
        sc.gamma_b.mul(b_sin_aux),
        sc.gamma_c.mul(b_sin_aux),
        sc.beta_lin.mul(b_sin_aux),
        sc.alpha_lin,
        &sc.pub_in,
        &mut sc.w_row_vec,
    );

    // 2. Term 1: `S_in[0..96]` (packed 48 rows!)
    let r_l0 = sc.ch_full[7];
    eval_eq_table_kb4(&r_l0[1..7], &mut sc.eq_lane_tmp[..64]);
    let mut row48_dot = Kb4::ZERO;
    for row in 0..48 {
        row48_dot = sc.eq_lane_tmp[row].mul_add(sc.eq_row[row], row48_dot);
    }
    let w_even = Kb4Const::new(row48_dot.mul(Kb4::ONE.sub(r_l0[0])));
    let w_odd = Kb4Const::new(row48_dot.mul(r_l0[0]));
    for u in 0..T {
        sc.w_row_vec[u]      = w_even.mul_add(sc.sin_gkr_lam[u], sc.w_row_vec[u]);
        sc.w_row_vec[16 + u] = w_odd.mul_add(sc.sin_gkr_lam[u], sc.w_row_vec[16 + u]);
    }

    // 3. Term 2a & 2b: Packed `Y[0..20][0..96]` (`SW_ROW_Y_START + 3*p + hi`, `hi in 0..3`)
    let r_l24 = sc.ch_full[3];
    let r_lp = &sc.ch_part[5..12];
    let mut hi4_a = [Kb4::ZERO; 4];
    let mut hi4_b = [Kb4::ZERO; 4];
    eval_eq_table_kb4(&r_l24[5..7], &mut hi4_a);
    eval_eq_table_kb4(&r_lp[5..7], &mut hi4_b);
    let mut p_sum_a = Kb4::ZERO;
    let mut p_sum_b = Kb4::ZERO;
    for p in 0..20 {
        let r0 = sc.eq_row[SW_ROW_Y_START + 3 * p];
        let r1 = sc.eq_row[SW_ROW_Y_START + 3 * p + 1];
        let r2 = sc.eq_row[SW_ROW_Y_START + 3 * p + 2];
        let ha = hi4_a[0].mul(r0).add(hi4_a[1].mul(r1)).add(hi4_a[2].mul(r2));
        let hb = hi4_b[0].mul(r0).add(hi4_b[1].mul(r1)).add(hi4_b[2].mul(r2));
        p_sum_a = sc.b_ya[p].mul_add(ha, p_sum_a);
        p_sum_b = sc.b_yb[p].mul_add(hb, p_sum_b);
    }
    let mut eq_lo_a = [Kb4::ZERO; 32];
    let mut eq_lo_b = [Kb4::ZERO; 32];
    eval_eq_table_kb4(&r_l24[0..5], &mut eq_lo_a);
    eval_eq_table_kb4(&r_lp[0..5], &mut eq_lo_b);
    let p_sum_a_c = Kb4Const::new(p_sum_a);
    let p_sum_b_c = Kb4Const::new(p_sum_b);
    for j in 0..32 {
        sc.w_row_vec[j] = p_sum_a_c.mul_add(eq_lo_a[j], p_sum_b_c.mul_add(eq_lo_b[j], sc.w_row_vec[j]));
    }

    // 4. All `Block D` (10 Libra masks) & `Block E` (188 `delta`s) accumulated cleanly into 8 `Kb4` column lanes!
    let mut kb4_col = [Kb4::ZERO; 8];
    accum_delta_one_col(DELTA_SA, b_sin_aux, &sc.eq_row, &mut kb4_col);
    accum_delta_slice_cols(DELTA_S0, &b_s0_raw, z_van(r_l0[0]), &sc.eq_row, &mut kb4_col);
    accum_delta_slice_cols(DELTA_Y_A, &sc.b_ya, z_van(r_l24[0]), &sc.eq_row, &mut kb4_col);
    accum_delta_slice_cols(DELTA_Y_B, &sc.b_ya, z_van(r_l24[1]), &sc.eq_row, &mut kb4_col);
    accum_delta_slice_cols(DELTA_Y_A, &sc.b_yb, z_van(r_lp[0]), &sc.eq_row, &mut kb4_col);
    accum_delta_slice_cols(DELTA_Y_B, &sc.b_yb, z_van(r_lp[1]), &sc.eq_row, &mut kb4_col);

    accum_libra_mask_var_cols(0, &sc.ch_quad,    &DEGS_QUAD,       sc.b_t[0].mul(sc.rhos[0]), &sc.eq_row, &mut kb4_col);
    accum_libra_mask_var_cols(1, &sc.ch_full[0], &DEGS_STD_FULL,   sc.b_t[1].mul(sc.rhos[1]), &sc.eq_row, &mut kb4_col);
    accum_libra_mask_var_cols(2, &sc.ch_full[1], &DEGS_GRUEN_FULL, sc.b_t[2].mul(sc.rhos[2]), &sc.eq_row, &mut kb4_col);
    accum_libra_mask_var_cols(3, &sc.ch_full[2], &DEGS_GRUEN_FULL, sc.b_t[3].mul(sc.rhos[3]), &sc.eq_row, &mut kb4_col);
    accum_libra_mask_var_cols(4, &sc.ch_full[3], &DEGS_R24,        sc.b_t[4].mul(sc.rhos[4]), &sc.eq_row, &mut kb4_col);
    accum_libra_mask_var_cols(5, &sc.ch_part,    &DEGS_PART,       sc.b_t[5].mul(sc.rhos[5]), &sc.eq_row, &mut kb4_col);
    accum_libra_mask_var_cols(6, &sc.ch_full[4], &DEGS_STD_FULL,   sc.b_t[6].mul(sc.rhos[6]), &sc.eq_row, &mut kb4_col);
    accum_libra_mask_var_cols(7, &sc.ch_full[5], &DEGS_GRUEN_FULL, sc.b_t[7].mul(sc.rhos[7]), &sc.eq_row, &mut kb4_col);
    accum_libra_mask_var_cols(8, &sc.ch_full[6], &DEGS_GRUEN_FULL, sc.b_t[8].mul(sc.rhos[8]), &sc.eq_row, &mut kb4_col);
    accum_libra_mask_var_cols(9, &sc.ch_full[7], &DEGS_GRUEN_FULL, sc.b_t[9].mul(sc.rhos[9]), &sc.eq_row, &mut kb4_col);

    // Delta shift terms embedded in `T_1..T_9`
    {
        let s1 = sc.b_t[1].scale(KB_INV128);
        let s1_zq = s1.mul(z_van(sc.ch_quad[0]));
        accum_delta_one_col(DELTA_DA, s1_zq.mul(sc.gamma_a), &sc.eq_row, &mut kb4_col);
        accum_delta_one_col(DELTA_DB, s1_zq.mul(sc.gamma_b), &sc.eq_row, &mut kb4_col);
        accum_delta_one_col(DELTA_DC, s1_zq.mul(sc.gamma_c), &sc.eq_row, &mut kb4_col);
        accum_delta_one_col(DELTA_SA, s1.neg(), &sc.eq_row, &mut kb4_col);
    }
    accum_delta_slice_cols(DELTA_S27, &sc.lam_raw_full[0], sc.b_t[2].mul(z_van(sc.ch_full[0][0])), &sc.eq_row, &mut kb4_col);
    accum_delta_slice_cols(DELTA_S26, &sc.lam_raw_full[1], sc.b_t[3].mul(z_van(sc.ch_full[1][0])), &sc.eq_row, &mut kb4_col);
    accum_delta_slice_cols(DELTA_S25, &sc.lam_raw_full[2], sc.b_t[4].mul(z_van(sc.ch_full[2][0])), &sc.eq_row, &mut kb4_col);
    {
        let s6 = sc.b_t[6].scale(KB_INV128);
        let c_s4_a = sc.beta_p_s4.mul_add(z_van(r_lp[0]), z_van(r_l24[0]));
        let c_s4_b = sc.beta_p_s4.mul_add(z_van(r_lp[1]), z_van(r_l24[1]));
        accum_delta_slice_cols(DELTA_S4_A, &sc.lam_raw_full[3], s6.mul(c_s4_a), &sc.eq_row, &mut kb4_col);
        accum_delta_slice_cols(DELTA_S4_B, &sc.lam_raw_full[3], s6.mul(c_s4_b), &sc.eq_row, &mut kb4_col);
    }
    accum_delta_slice_cols(DELTA_S3, &sc.lam_raw_full[4], sc.b_t[7].mul(z_van(sc.ch_full[4][0])), &sc.eq_row, &mut kb4_col);
    accum_delta_slice_cols(DELTA_S2, &sc.lam_raw_full[5], sc.b_t[8].mul(z_van(sc.ch_full[5][0])), &sc.eq_row, &mut kb4_col);
    accum_delta_slice_cols(DELTA_S1, &sc.lam_raw_full[6], sc.b_t[9].mul(z_van(sc.ch_full[6][0])), &sc.eq_row, &mut kb4_col);

    // Unpack the 8 `Kb4` column accumulators onto `w_row_vec[0..32]` ONCE!
    for g in 0..8 {
        let v = kb4_col[g];
        sc.w_row_vec[g * 4]     = sc.w_row_vec[g * 4].add(v);
        sc.w_row_vec[g * 4 + 1] = sc.w_row_vec[g * 4 + 1].add(mul_by_u(v));
        sc.w_row_vec[g * 4 + 2] = sc.w_row_vec[g * 4 + 2].add(mul_by_u2(v));
        sc.w_row_vec[g * 4 + 3] = sc.w_row_vec[g * 4 + 3].add(mul_by_u3(v));
    }

    // Build LVCS Query 0 (`M_ZK = M[0..182] + lam0 * B_0[0..32]`, `lam0 = z_van(ch_ip[0])`)
    let lam0 = z_van(sc.ch_ip[0]);
    sc.eq_row[SW_ROW_B0_START]     = lam0;
    sc.eq_row[SW_ROW_B0_START + 1] = mul_by_u(lam0);
    sc.eq_row[SW_ROW_B0_START + 2] = mul_by_u2(lam0);
    sc.eq_row[SW_ROW_B0_START + 3] = mul_by_u3(lam0);
    for i in SW_ROW_GIP_START..SW_ROWS {
        sc.eq_row[i] = Kb4::ZERO;
    }

    // Build LVCS Query 1 (`G_ip` in rows `186..204` + challenge-independent zero-sum `Z` in rows `204..208`, cols `0..4` ONLY!)
    for i in 0..SW_ROW_GIP_START {
        sc.gip_row_w[i] = Kb4::ZERO;
    }
    libra_mask_weights_var(&sc.ch_ip, &DEGS_IP, &mut sc.gip_row_w[SW_ROW_GIP_START..SW_ROW_GIP_START + GIP_COEFFS]);
    for a in 0..4 {
        sc.gip_row_w[SW_ROW_Z_START + a] = COL_W_U4[a];
    }
    Ok((rho_ip, eval_ip))
}

#[inline(never)]
pub fn verify_joinsplit_sw_gkr<H: Hash256>(
    hasher: H,
    params: &SwParams,
    proof: &[u8],
    pub_bytes: &[u8],
    sc: &mut GkrVerifyScratch,
) -> Result<(), GkrVerifyError> {
    verify_joinsplit_sw_gkr_hook(hasher, params, proof, pub_bytes, sc, || {})
}

#[inline(never)]
pub fn verify_joinsplit_sw_gkr_hook<H: Hash256, F: FnMut()>(
    hasher: H,
    params: &SwParams,
    proof: &[u8],
    pub_bytes: &[u8],
    sc: &mut GkrVerifyScratch,
    mut hook: F,
) -> Result<(), GkrVerifyError> {
    if pub_bytes.len() != PUB_INPUT_LEN {
        return Err(GkrVerifyError::BadPublicInputs);
    }
    sc.pub_in = OptionAPublicInputs::from_bytes(pub_bytes).ok_or(GkrVerifyError::BadPublicInputs)?;
    let mut fs = init_transcript(hasher, params, pub_bytes);
    let mut off = 0usize;

    hook();
    let (salt, cap, eps_commit) = read_sw_commitment(params, proof, &mut off, &mut fs)
        .map_err(GkrVerifyError::SmallWood)?;
    hook();
    verify_stages_1_and_2(proof, &mut off, &mut fs, sc)?;
    hook();
    verify_stage_3(proof, &mut off, &mut fs, sc)?;
    hook();
    verify_stage_4(proof, &mut off, &mut fs, sc)?;
    hook();
    let (rho_ip, eval_ip) = verify_stage_5_ip(proof, &mut off, &mut fs, sc)?;
    hook();

    let queries = [
        SwEvalQuery { row_w: &sc.eq_row[..SW_ROWS], col_w: &sc.w_row_vec, scale: Kb4::ONE },
        SwEvalQuery { row_w: &sc.gip_row_w, col_w: &COL_W_U4, scale: rho_ip },
    ];
    verify_sw_opening_hook(
        hasher, params, &salt, cap, &eps_commit, &queries, eval_ip,
        proof, &mut off, &mut fs, &mut sc.sw, &mut sc.gamma_buf, &mut hook,
    ).map_err(GkrVerifyError::SmallWood)?;
    hook();

    if off != proof.len() {
        return Err(GkrVerifyError::TrailingBytes);
    }
    Ok(())
}

// =============================================================================
// Prover (`#[cfg(feature = "prover")]`) — Full Composed Perfect-ZK Prover
// =============================================================================

#[cfg(feature = "prover")]
pub mod prover {
    extern crate alloc;
    use alloc::vec;
    use alloc::vec::Vec;

    use crate::poseidon2::{
        apply_external_mds_kb, apply_internal_mds_kb, merkle_compress_kb, sponge_init,
        u64_to_limbs16, DOM_BLIND_0, DOM_BLIND_1, DOM_BLIND_2, DOM_NF, DOM_NK, DOM_NOTE, DOM_PK,
        DOM_STEALTH, EXT_RC_FINAL, EXT_RC_INIT, INT_RC, T,
    };
    use crate::witness::OptionAWitness;
    use crate::OptionAPublicInputs;
    use crate::field::{Kb, Kb4};
    use crate::merkle::Hash256;

    use super::{
        apply_external_mds_transpose_kb4, eval_partial_linear_homog_kb4, init_transcript,
        mul_by_u, mul_by_u2, mul_by_u3, squeeze_trivar_beta, z_van, COL_W_U4, DEGS_GRUEN_FULL,
        DEGS_IP, DEGS_PART, DEGS_QUAD, DEGS_R24, DEGS_STD_FULL, DELTA_DA, DELTA_DB, DELTA_DC,
        DELTA_S0, DELTA_S1, DELTA_S2, DELTA_S25, DELTA_S26, DELTA_S27, DELTA_S3, DELTA_S4_A,
        DELTA_S4_B, DELTA_SA, DELTA_Y_A, DELTA_Y_B, GIP_COEFFS, KB_INV128, MASK_OFFS, NUM_DELTAS,
        Y_ZERO_LANE,
    };
    use crate::joinsplit_constraints::{
        emit_all_linear_constraints, emit_quad_linear_evals, AlphaLin4, LinAccum, AUX_ASSET,
        AUX_CARRY_BITS,
        AUX_DIR0, AUX_DIR1, AUX_DUMMY, AUX_NUM_BITS, AUX_VAL_BITS, AUX_VAL_LIMBS, IN_OFF_CM0,
        IN_OFF_CM1, IN_OFF_CM2, IN_OFF_MK, IN_OFF_NF0, IN_OFF_NF1, IN_OFF_NF2, IN_OFF_STEALTH0,
        IN_OFF_STEALTH1, LANE_IN0, LANE_IN1, LANE_NK, LANE_OUT0, LANE_OUT1, LANE_OUT2, LANE_PK,
        NUM_LANES, OUT_OFF_CM0, OUT_OFF_CM1, OUT_OFF_CM2, OUT_OFF_EB0, OUT_OFF_EB1, PACKED_LANES,
        QUAD_OFF_DUMMY_ROOT, QUAD_OFF_DUMMY_VAL, QUAD_OFF_MK_ROUTING, SW_COLS, SW_ROWS,
        SW_ROW_AUX_START, SW_ROW_B0_START, SW_ROW_DELTA_START, SW_ROW_GIP_START, SW_ROW_MASK_START,
        SW_ROW_Y_START, SW_ROW_Z_START, TREE_DEPTH,
    };
    use crate::smallwood_pcs::prover::{sw_commit, sw_open, write_sw_commitment};
    use crate::smallwood_pcs::SwParams;
    use crate::sumcheck::prover::{
        prove_gruen_zk_sumcheck_var, prove_std_zk_sumcheck_var, LibraMaskVar,
    };
    use crate::sumcheck::{eval_eq_table_kb4, libra_mask_weights_var};
    use crate::transcript::{SwCsprng, SwTranscript};

    fn fold_lsb_kb4(v: &[Kb4], ch: Kb4) -> Vec<Kb4> {
        let half = v.len() / 2;
        let one_m = Kb4::ONE.sub(ch);
        let mut out = Vec::with_capacity(half);
        for i in 0..half {
            out.push(v[2 * i].mul(one_m).add(v[2 * i + 1].mul(ch)));
        }
        out
    }

    fn eval_mle_kb_at(vals: &[Kb], r: &[Kb4]) -> Kb4 {
        let mut eq = vec![Kb4::ZERO; 1usize << r.len()];
        eval_eq_table_kb4(r, &mut eq);
        let mut acc = Kb4::ZERO;
        for i in 0..vals.len() {
            acc = acc.add(eq[i].scale(vals[i]));
        }
        acc
    }

    struct DenseLinAcc {
        w_sin: [[Kb4; T]; NUM_LANES],
        w_s28: [[Kb4; T]; NUM_LANES],
        w_aux: [Kb4; 448],
        rhs: Kb4,
    }
    impl DenseLinAcc {
        fn new() -> Self {
            Self { w_sin: [[Kb4::ZERO; T]; NUM_LANES], w_s28: [[Kb4::ZERO; T]; NUM_LANES], w_aux: [Kb4::ZERO; 448], rhs: Kb4::ZERO }
        }
    }
    impl LinAccum for DenseLinAcc {
        fn add_sin(&mut self, lane: usize, word: usize, coeff: Kb4) { self.w_sin[lane][word] = self.w_sin[lane][word].add(coeff); }
        fn add_s28(&mut self, lane: usize, word: usize, coeff: Kb4) { self.w_s28[lane][word] = self.w_s28[lane][word].add(coeff); }
        fn add_aux(&mut self, idx: usize, coeff: Kb4) { self.w_aux[idx] = self.w_aux[idx].add(coeff); }
        fn add_rhs(&mut self, val: Kb4) { self.rhs = self.rhs.add(val); }
    }

    fn write_kb4_to_block(mat: &mut [Kb], start_row: usize, kb4_slot: usize, v: Kb4) {
        let flat = kb4_slot * 4;
        let row = start_row + (flat >> 5);
        let col = flat & 31;
        for b in 0..4 {
            mat[row * SW_COLS + col + b] = v.0[b];
        }
    }

    fn add_kb4_weight_to_block(w_mat: &mut [Kb4], start_row: usize, kb4_slot: usize, coeff: Kb4) {
        let flat = kb4_slot * 4;
        let row = start_row + (flat >> 5);
        let col = flat & 31;
        let base = row * SW_COLS + col;
        w_mat[base]     = w_mat[base].add(coeff);
        w_mat[base + 1] = w_mat[base + 1].add(mul_by_u(coeff));
        w_mat[base + 2] = w_mat[base + 2].add(mul_by_u2(coeff));
        w_mat[base + 3] = w_mat[base + 3].add(mul_by_u3(coeff));
    }

    /// Generate a FULL COMPOSED PERFECT-STATISTICAL-ZK Audren SmallWood+GKR proof!
    pub fn prove_joinsplit_sw_gkr<H: Hash256>(
        hasher: H,
        params: SwParams,
        w: &OptionAWitness,
        pub_in: &OptionAPublicInputs,
        csprng_seed: [u8; 32],
    ) -> Vec<u8> {
        let mut rng = SwCsprng::from_seed(hasher, csprng_seed);

        // 1. Populate `Aux[0..448]`
        let mut aux = [Kb::ZERO; 448];
        for i in 0..2 {
            let db = if i == 0 { AUX_DIR0 } else { AUX_DIR1 };
            for lvl in 0..TREE_DEPTH {
                aux[db + lvl] = Kb((w.inputs[i].leaf_idx >> lvl) & 1);
            }
            aux[AUX_DUMMY + i] = Kb(if w.inputs[i].is_dummy { 1 } else { 0 });
        }
        let vals = [w.inputs[0].amount, w.inputs[1].amount, w.outputs[0].amount, w.outputs[1].amount, w.outputs[2].amount];
        for n in 0..5 {
            for b in 0..64 {
                aux[AUX_VAL_BITS + n * 64 + b] = Kb(((vals[n] >> b) & 1) as u32);
            }
            let limbs = u64_to_limbs16(vals[n]);
            for l in 0..4 {
                aux[AUX_VAL_LIMBS + n * 4 + l] = limbs[l];
            }
        }
        let po_l = u64_to_limbs16(w.pub_out);
        let fee_l = u64_to_limbs16(w.fee);
        let mut carry: i64 = 0;
        for k in 0..4 {
            let diff = (aux[AUX_VAL_LIMBS + k].0 as i64)
                + (aux[AUX_VAL_LIMBS + 4 + k].0 as i64)
                - (aux[AUX_VAL_LIMBS + 8 + k].0 as i64)
                - (aux[AUX_VAL_LIMBS + 12 + k].0 as i64)
                - (aux[AUX_VAL_LIMBS + 16 + k].0 as i64)
                - (po_l[k].0 as i64)
                - (fee_l[k].0 as i64)
                + carry;
            if k < 3 {
                assert_eq!(diff.rem_euclid(65536), 0);
                carry = diff.div_euclid(65536);
                let u = carry + 5;
                assert!((0..=6).contains(&u));
                for b in 0..3 {
                    aux[AUX_CARRY_BITS + k * 3 + b] = Kb(((u >> b) & 1) as u32);
                }
            } else {
                assert_eq!(diff, 0);
            }
        }
        for i in 0..8 {
            aux[AUX_ASSET + i] = w.tx_asset_id[i];
        }

        // 2. Populate the 93 active Poseidon2-KB lanes (`0..93 <= 96`)
        let mut s_in = [[Kb::ZERO; T]; NUM_LANES];
        let mut set_lane = |lane: usize, state: [Kb; T]| { s_in[lane] = state; };
        let run_p2 = |mut st: [Kb; T]| -> [Kb; T] {
            apply_external_mds_kb(&mut st);
            for r in 0..4 { for i in 0..T { st[i] = st[i].add(Kb(EXT_RC_INIT[r][i])).cube(); } apply_external_mds_kb(&mut st); }
            for r in 0..20 { st[0] = st[0].add(Kb(INT_RC[r])).cube(); apply_internal_mds_kb(&mut st); }
            for r in 0..4 { for i in 0..T { st[i] = st[i].add(Kb(EXT_RC_FINAL[r][i])).cube(); } apply_external_mds_kb(&mut st); }
            st
        };

        let mut st_pk = sponge_init(DOM_PK);
        for i in 0..8 { st_pk[i] = w.spend_sk[i]; }
        set_lane(LANE_PK, st_pk);
        let pk_out = run_p2(st_pk);
        let spend_pk: [Kb; 8] = core::array::from_fn(|i| pk_out[i]);

        let mut st_nk = sponge_init(DOM_NK);
        for i in 0..8 { st_nk[i] = w.spend_sk[i]; }
        set_lane(LANE_NK, st_nk);
        let nk_out = run_p2(st_nk);
        let nk: [Kb; 8] = core::array::from_fn(|i| nk_out[i]);

        let mut nf0_digest = [Kb::ZERO; 8];
        for inp in 0..2 {
            let b = if inp == 0 { LANE_IN0 } else { LANE_IN1 };
            let in_w = &w.inputs[inp];

            let mut s0 = sponge_init(DOM_STEALTH);
            for i in 0..8 { s0[i] = spend_pk[i]; }
            set_lane(b + IN_OFF_STEALTH0, s0);
            let mut s1 = run_p2(s0);
            for i in 0..8 { s1[i] = s1[i].add(in_w.eph[i]); }
            set_lane(b + IN_OFF_STEALTH1, s1);
            let st_out = run_p2(s1);
            let stealth: [Kb; 8] = core::array::from_fn(|i| st_out[i]);

            let mut c0 = sponge_init(DOM_NOTE);
            for i in 0..8 { c0[i] = stealth[i]; }
            set_lane(b + IN_OFF_CM0, c0);
            let mut c1 = run_p2(c0);
            for i in 0..8 { c1[i] = c1[i].add(w.tx_asset_id[i]); }
            set_lane(b + IN_OFF_CM1, c1);
            let mut c2 = run_p2(c1);
            let l16 = u64_to_limbs16(in_w.amount);
            for i in 0..4 { c2[i] = c2[i].add(l16[i]); c2[4 + i] = c2[4 + i].add(in_w.blind[i]); }
            set_lane(b + IN_OFF_CM2, c2);
            let cm_out = run_p2(c2);
            let cm: [Kb; 8] = core::array::from_fn(|i| cm_out[i]);

            let mut n0 = sponge_init(DOM_NF);
            for i in 0..8 { n0[i] = nk[i]; }
            set_lane(b + IN_OFF_NF0, n0);
            let mut n1 = run_p2(n0);
            for i in 0..8 { n1[i] = n1[i].add(cm[i]); }
            set_lane(b + IN_OFF_NF1, n1);
            let mut n2 = run_p2(n1);
            n2[0] = n2[0].add(Kb(in_w.leaf_idx & 0xFFFF));
            n2[1] = n2[1].add(Kb((in_w.leaf_idx >> 16) & ((1u32 << (TREE_DEPTH - 16)) - 1)));
            set_lane(b + IN_OFF_NF2, n2);
            let nf_out = run_p2(n2);
            if inp == 0 {
                for i in 0..8 { nf0_digest[i] = nf_out[i]; }
            }

            let mut cur = cm;
            for lvl in 0..TREE_DEPTH {
                let dir = ((in_w.leaf_idx >> lvl) & 1) != 0;
                let sib = in_w.merkle_siblings[lvl];
                let (l, r) = if dir { (sib, cur) } else { (cur, sib) };
                let mut mk = [Kb::ZERO; T];
                for i in 0..8 { mk[i] = l[i]; mk[8 + i] = r[i]; }
                set_lane(b + IN_OFF_MK + lvl, mk);
                cur = merkle_compress_kb(&l, &r);
            }
        }

        let out_doms = [DOM_BLIND_0, DOM_BLIND_1, DOM_BLIND_2];
        let out_lanes = [LANE_OUT0, LANE_OUT1, LANE_OUT2];
        for j in 0..3 {
            let b = out_lanes[j];
            let ow = &w.outputs[j];
            let mut e0 = sponge_init(out_doms[j]);
            for i in 0..8 { e0[i] = nf0_digest[i]; }
            set_lane(b + OUT_OFF_EB0, e0);
            let mut e1 = run_p2(e0);
            for i in 0..8 { e1[i] = e1[i].add(ow.blind[i]); }
            set_lane(b + OUT_OFF_EB1, e1);
            let eb_out = run_p2(e1);

            let mut c0 = sponge_init(DOM_NOTE);
            for i in 0..8 { c0[i] = ow.recipient_pk[i]; }
            set_lane(b + OUT_OFF_CM0, c0);
            let mut c1 = run_p2(c0);
            for i in 0..8 { c1[i] = c1[i].add(w.tx_asset_id[i]); }
            set_lane(b + OUT_OFF_CM1, c1);
            let mut c2 = run_p2(c1);
            let l16 = u64_to_limbs16(ow.amount);
            for i in 0..4 { c2[i] = c2[i].add(l16[i]); c2[4 + i] = c2[4 + i].add(eb_out[i]); }
            set_lane(b + OUT_OFF_CM2, c2);
        }

        // 3. Execute all 128 lanes (93 active; 96..127 have `S_in = 0` -> `Y[p][96..127] == Y_ZERO_LANE[p]`!).
        //    `s_full`: [0]=S0 (post pre-MDS), [1]=S1, [2]=S2, [3]=S3, [4]=S4, [5]=S24, [6]=S25, [7]=S26, [8]=S27; `s28`=final!
        let mut s_full = vec![[[Kb::ZERO; T]; NUM_LANES]; 9];
        let mut s28 = [[Kb::ZERO; T]; NUM_LANES];
        let mut y_part = [[Kb::ZERO; NUM_LANES]; 20];
        let mut x_part = [[Kb::ZERO; NUM_LANES]; 20];

        for l in 0..NUM_LANES {
            let mut st = s_in[l];
            apply_external_mds_kb(&mut st);
            s_full[0][l] = st;
            for r in 0..4 {
                for u in 0..T { st[u] = st[u].add(Kb(EXT_RC_INIT[r][u])).cube(); }
                apply_external_mds_kb(&mut st);
                s_full[r + 1][l] = st;
            }
            for p in 0..20 {
                let x = st[0].add(Kb(INT_RC[p]));
                let y = x.cube();
                x_part[p][l] = x;
                y_part[p][l] = y;
                st[0] = y;
                apply_internal_mds_kb(&mut st);
            }
            s_full[5][l] = st;
            for r in 0..4 {
                for u in 0..T { st[u] = st[u].add(Kb(EXT_RC_FINAL[r][u])).cube(); }
                apply_external_mds_kb(&mut st);
                if r < 3 {
                    s_full[6 + r][l] = st;
                } else {
                    s28[l] = st;
                }
            }
        }
        for p in 0..20 {
            debug_assert_eq!(y_part[p][96], Y_ZERO_LANE[p], "Y_ZERO_LANE mismatch at p={p}!");
        }

        // 4. Sample ALL Full-ZK random masks BEFORE SmallWood commitment:
        let masks: [LibraMaskVar; 10] = [
            LibraMaskVar::sample(&DEGS_QUAD, &mut rng),
            LibraMaskVar::sample(&DEGS_STD_FULL, &mut rng),
            LibraMaskVar::sample(&DEGS_GRUEN_FULL, &mut rng),
            LibraMaskVar::sample(&DEGS_GRUEN_FULL, &mut rng),
            LibraMaskVar::sample(&DEGS_R24, &mut rng),
            LibraMaskVar::sample(&DEGS_PART, &mut rng),
            LibraMaskVar::sample(&DEGS_STD_FULL, &mut rng),
            LibraMaskVar::sample(&DEGS_GRUEN_FULL, &mut rng),
            LibraMaskVar::sample(&DEGS_GRUEN_FULL, &mut rng),
            LibraMaskVar::sample(&DEGS_GRUEN_FULL, &mut rng),
        ];
        let gip_mask = LibraMaskVar::sample(&DEGS_IP, &mut rng);
        let deltas: [Kb4; NUM_DELTAS] = core::array::from_fn(|_| rng.next_kb4());
        let b0_row: [Kb4; SW_COLS] = core::array::from_fn(|_| rng.next_kb4());
        // Challenge-independent zero-sum `Q_1` blinder `Z = (z0, z1, z2, z3)` satisfying `z0 + u*z1 + u^2*z2 + u^3*z3 == 0`!
        let z1 = rng.next_kb4();
        let z2 = rng.next_kb4();
        let z3 = rng.next_kb4();
        let z0 = mul_by_u(z1).add(mul_by_u2(z2)).add(mul_by_u3(z3)).neg();
        let z_blind = [z0, z1, z2, z3];

        // 5. Pack witness matrix `M[208 x 32]` (Blocks A..H)
        let mut mat = vec![Kb::ZERO; SW_ROWS * SW_COLS];
        for l in 0..PACKED_LANES {
            let row = l >> 1;
            let col0 = (l & 1) << 4;
            for u in 0..T {
                mat[row * SW_COLS + col0 + u] = s_in[l][u];
            }
        }
        for p in 0..20 {
            for l in 0..PACKED_LANES {
                let row = SW_ROW_Y_START + 3 * p + (l >> 5);
                let col = l & 31;
                mat[row * SW_COLS + col] = y_part[p][l];
            }
        }
        for i in 0..448 {
            let row = SW_ROW_AUX_START + (i >> 5);
            let col = i & 31;
            mat[row * SW_COLS + col] = aux[i];
        }
        for m_idx in 0..10 {
            let base = MASK_OFFS[m_idx];
            for (k, &c) in masks[m_idx].coeffs.iter().enumerate() {
                write_kb4_to_block(&mut mat, SW_ROW_MASK_START, base + k, c);
            }
        }
        for k in 0..NUM_DELTAS {
            write_kb4_to_block(&mut mat, SW_ROW_DELTA_START, k, deltas[k]);
        }
        // Block F: B_0[0..32] (row 182+b holds limb b of B_0[0..32])
        for j in 0..SW_COLS {
            for b in 0..4 {
                mat[(SW_ROW_B0_START + b) * SW_COLS + j] = b0_row[j].0[b];
            }
        }
        // Block G: G_ip[0..18] (row 186+k, cols 0..4 hold the 4 base limbs of G_ip[k]; cols 4..32 == 0!)
        for k in 0..GIP_COEFFS {
            for b in 0..4 {
                mat[(SW_ROW_GIP_START + k) * SW_COLS + b] = gip_mask.coeffs[k].0[b];
            }
        }
        // Block H: Zero-sum blinder `Z[0..4]` (row 204+a, col b holds limb a of z[b]; cols 4..32 == 0!)
        for a in 0..4 {
            for b in 0..4 {
                mat[(SW_ROW_Z_START + a) * SW_COLS + b] = z_blind[b].0[a];
            }
        }

        // 6. SmallWood Commitment
        let sw_state = sw_commit(hasher, params, &mat, &mut rng);
        let pub_bytes = pub_in.to_bytes();
        let mut fs = init_transcript(hasher, &params, &pub_bytes);
        let mut proof = Vec::with_capacity(34_000);
        write_sw_commitment(&sw_state, &mut proof, &mut fs);

        // =========================================================================
        // STAGE 1: Masked 10-var Quadratic Constraints Zerocheck (`degs = [4,3,..,3]`)
        // =========================================================================
        let mut a_tab = vec![Kb4::ZERO; 1024];
        let mut b_tab = vec![Kb4::ZERO; 1024];
        let mut c_tab = vec![Kb4::ZERO; 1024];
        for k in 0..AUX_NUM_BITS {
            let v = Kb4::from_base(aux[k]);
            a_tab[k] = v; b_tab[k] = v; c_tab[k] = v;
        }
        for inp in 0..2 {
            let bq = QUAD_OFF_DUMMY_ROOT + inp * 8;
            let last_mk = (if inp == 0 { LANE_IN0 } else { LANE_IN1 }) + IN_OFF_MK + TREE_DEPTH - 1;
            let one_m_d = Kb::ONE.sub(aux[AUX_DUMMY + inp]);
            for word in 0..8 {
                let dm = s28[last_mk][word].add(s_in[last_mk][word]);
                a_tab[bq + word] = Kb4::from_base(one_m_d);
                b_tab[bq + word] = Kb4::from_base(dm.sub(pub_in.root[word]));
                c_tab[bq + word] = Kb4::ZERO;
            }
        }
        for inp in 0..2 {
            let bq = QUAD_OFF_DUMMY_VAL + inp * 4;
            let d = aux[AUX_DUMMY + inp];
            for k in 0..4 {
                a_tab[bq + k] = Kb4::from_base(d);
                b_tab[bq + k] = Kb4::from_base(aux[AUX_VAL_LIMBS + inp * 4 + k]);
                c_tab[bq + k] = Kb4::ZERO;
            }
        }
        for inp in 0..2 {
            let bq = QUAD_OFF_MK_ROUTING + inp * 256;
            let bl = if inp == 0 { LANE_IN0 } else { LANE_IN1 };
            let bd = if inp == 0 { AUX_DIR0 } else { AUX_DIR1 };
            for lvl in 0..TREE_DEPTH {
                let mk_lane = bl + IN_OFF_MK + lvl;
                let dir = aux[bd + lvl];
                for word in 0..8 {
                    let l_w = s_in[mk_lane][word];
                    let r_w = s_in[mk_lane][8 + word];
                    let prev_w = if lvl == 0 { s28[bl + IN_OFF_CM2][word] } else { s28[mk_lane - 1][word].add(s_in[mk_lane - 1][word]) };
                    a_tab[bq + lvl * 8 + word] = Kb4::from_base(dir);
                    b_tab[bq + lvl * 8 + word] = Kb4::from_base(r_w.sub(l_w));
                    c_tab[bq + lvl * 8 + word] = Kb4::from_base(prev_w.sub(l_w));
                }
            }
        }

        let mut r_q = [Kb4::ZERO; 10];
        for k in 0..10 { r_q[k] = fs.squeeze_kb4(); }
        let (da, db, dc, delta_sa) = (deltas[DELTA_DA], deltas[DELTA_DB], deltas[DELTA_DC], deltas[DELTA_SA]);

        let mut cur_a = a_tab;
        let mut cur_b = b_tab;
        let mut cur_c = c_tab;
        let mut folded_k = 0usize;
        let (rho_q, ch_quad) = prove_gruen_zk_sumcheck_var(
            &r_q, &DEGS_QUAD, Kb4::ZERO, &masks[0], &mut proof, &mut fs,
            |k, ch, e, eq_tail| {
                while folded_k < k {
                    let r_prev = ch[folded_k];
                    cur_a = fold_lsb_kb4(&cur_a, r_prev);
                    cur_b = fold_lsb_kb4(&cur_b, r_prev);
                    cur_c = fold_lsb_kb4(&cur_c, r_prev);
                    if folded_k == 0 {
                        let z0 = z_van(r_prev);
                        for v in cur_a.iter_mut() { *v = z0.mul_add(da, *v); }
                        for v in cur_b.iter_mut() { *v = z0.mul_add(db, *v); }
                        for v in cur_c.iter_mut() { *v = z0.mul_add(dc, *v); }
                    }
                    folded_k += 1;
                }
                let ek = Kb4::from_base(Kb(e as u32));
                let ze = if k == 0 { z_van(ek) } else { Kb4::ZERO };
                let half = cur_a.len() / 2;
                let mut acc = Kb4::ZERO;
                for i in 0..half {
                    let av = cur_a[2 * i].add(ek.mul(cur_a[2 * i + 1].sub(cur_a[2 * i]))).add(ze.mul(da));
                    let bv = cur_b[2 * i].add(ek.mul(cur_b[2 * i + 1].sub(cur_b[2 * i]))).add(ze.mul(db));
                    let cv = cur_c[2 * i].add(ek.mul(cur_c[2 * i + 1].sub(cur_c[2 * i]))).add(ze.mul(dc));
                    acc = eq_tail[i].mul_add(av.mul(bv).sub(cv), acc);
                }
                acc
            },
        );
        while folded_k < 10 {
            let r_prev = ch_quad[folded_k];
            cur_a = fold_lsb_kb4(&cur_a, r_prev);
            cur_b = fold_lsb_kb4(&cur_b, r_prev);
            cur_c = fold_lsb_kb4(&cur_c, r_prev);
            if folded_k == 0 {
                let z0 = z_van(r_prev);
                for v in cur_a.iter_mut() { *v = z0.mul_add(da, *v); }
                for v in cur_b.iter_mut() { *v = z0.mul_add(db, *v); }
                for v in cur_c.iter_mut() { *v = z0.mul_add(dc, *v); }
            }
            folded_k += 1;
        }
        let (a_hat, b_hat, c_hat) = (cur_a[0], cur_b[0], cur_c[0]);
        for v in [a_hat, b_hat, c_hat] { proof.extend_from_slice(&v.to_le_bytes()); }
        fs.absorb_kb4(b"st1_hat", &[a_hat, b_hat, c_hat]);

        // Combine Stage 1 + Linear Constraints
        let gamma_a = fs.squeeze_kb4();
        let gamma_b = fs.squeeze_kb4();
        let gamma_c = fs.squeeze_kb4();
        let beta_lin = fs.squeeze_kb4();
        let alpha_lin = AlphaLin4 {
            a0: fs.squeeze_kb4(),
            a1: fs.squeeze_kb4(),
            a2: fs.squeeze_kb4(),
            a3: fs.squeeze_kb4(),
        };

        let mut eq_q_lo = [Kb4::ZERO; 32];
        let mut eq_q_hi = [Kb4::ZERO; 32];
        eval_eq_table_kb4(&ch_quad[0..5], &mut eq_q_lo);
        eval_eq_table_kb4(&ch_quad[5..10], &mut eq_q_hi);

        let mut acc_q = DenseLinAcc::new();
        emit_quad_linear_evals(&mut acc_q, &eq_q_lo, &eq_q_hi, gamma_a, gamma_b, gamma_c, pub_in);
        let mut acc_l = DenseLinAcc::new();
        emit_all_linear_constraints(&mut acc_l, alpha_lin, pub_in);

        let mut w_sin = [[Kb4::ZERO; T]; NUM_LANES];
        let mut w_s28 = [[Kb4::ZERO; T]; NUM_LANES];
        let mut w_aux = [Kb4::ZERO; 448];
        for l in 0..NUM_LANES {
            for u in 0..T {
                w_sin[l][u] = beta_lin.mul_add(acc_l.w_sin[l][u], acc_q.w_sin[l][u]);
                w_s28[l][u] = beta_lin.mul_add(acc_l.w_s28[l][u], acc_q.w_s28[l][u]);
            }
        }
        for i in 0..448 { w_aux[i] = beta_lin.mul_add(acc_l.w_aux[i], acc_q.w_aux[i]); }

        let mut sin_aux_true = Kb4::ZERO;
        for l in 0..PACKED_LANES { for u in 0..T { sin_aux_true = sin_aux_true.add(w_sin[l][u].scale(s_in[l][u])); } }
        for i in 0..448 { sin_aux_true = sin_aux_true.add(w_aux[i].scale(aux[i])); }
        let sin_aux_hat = sin_aux_true.add(delta_sa);
        proof.extend_from_slice(&sin_aux_hat.to_le_bytes());
        fs.absorb_kb4(b"sin_aux_h", &[sin_aux_hat]);

        // Helper: run a masked 7-var Gruen-eq full round (single-point mask `x_0(1-x_0) * d_layer`)
        let run_masked_gruen_full = |
            r_eq: &[Kb4],
            s_prev_kb: &[[Kb; T]; NUM_LANES],
            rc: &[u32; T],
            lam: &[Kb4; T],
            d_layer: &[Kb4; T],
            c_const: Kb4,
            mask: &LibraMaskVar,
            proof: &mut Vec<u8>,
            fs: &mut SwTranscript<H>,
        | -> (Kb4, Vec<Kb4>, [Kb4; T]) {
            let mut st_cur: Vec<[Kb4; T]> = (0..NUM_LANES)
                .map(|l| core::array::from_fn(|u| Kb4::from_base(s_prev_kb[l][u])))
                .collect();
            let mut fk = 0usize;
            let (rho, ch) = prove_gruen_zk_sumcheck_var(
                r_eq, &DEGS_GRUEN_FULL, c_const, mask, proof, fs,
                |k, ch_so_far, e, eq_tail| {
                    while fk < k {
                        let rp = ch_so_far[fk];
                        let om = Kb4::ONE.sub(rp);
                        let half = st_cur.len() / 2;
                        let mut nxt = Vec::with_capacity(half);
                        let z0 = if fk == 0 { z_van(rp) } else { Kb4::ZERO };
                        for i in 0..half {
                            nxt.push(core::array::from_fn(|u| {
                                let base = st_cur[2 * i][u].mul(om).add(st_cur[2 * i + 1][u].mul(rp));
                                z0.mul_add(d_layer[u], base)
                            }));
                        }
                        st_cur = nxt;
                        fk += 1;
                    }
                    let ek = Kb4::from_base(Kb(e as u32));
                    let ze = if k == 0 { z_van(ek) } else { Kb4::ZERO };
                    let half = st_cur.len() / 2;
                    let mut sum = Kb4::ZERO;
                    for i in 0..half {
                        let mut inner = Kb4::ZERO;
                        for u in 0..T {
                            let v = st_cur[2 * i][u].add(ek.mul(st_cur[2 * i + 1][u].sub(st_cur[2 * i][u]))).add(ze.mul(d_layer[u]));
                            let c3 = v.add(Kb4::from_base(Kb(rc[u]))).cube();
                            inner = lam[u].mul_add(c3, inner);
                        }
                        sum = eq_tail[i].mul_add(inner, sum);
                    }
                    sum
                },
            );
            while fk < 7 {
                let rp = ch[fk];
                let om = Kb4::ONE.sub(rp);
                let half = st_cur.len() / 2;
                let mut nxt = Vec::with_capacity(half);
                let z0 = if fk == 0 { z_van(rp) } else { Kb4::ZERO };
                for i in 0..half {
                    nxt.push(core::array::from_fn(|u| {
                        let base = st_cur[2 * i][u].mul(om).add(st_cur[2 * i + 1][u].mul(rp));
                        z0.mul_add(d_layer[u], base)
                    }));
                }
                st_cur = nxt;
                fk += 1;
            }
            (rho, ch, st_cur[0])
        };

        // =========================================================================
        // STAGE 2: Final 4 Full Rounds (27, 26, 25, 24)
        // =========================================================================
        let d_s27: [Kb4; T] = core::array::from_fn(|u| deltas[DELTA_S27 + u]);
        let d_s26: [Kb4; T] = core::array::from_fn(|u| deltas[DELTA_S26 + u]);
        let d_s25: [Kb4; T] = core::array::from_fn(|u| deltas[DELTA_S25 + u]);
        let d_s4_a: [Kb4; T] = core::array::from_fn(|u| deltas[DELTA_S4_A + u]);
        let d_s4_b: [Kb4; T] = core::array::from_fn(|u| deltas[DELTA_S4_B + u]);
        let d_y_a: [Kb4; 20] = core::array::from_fn(|p| deltas[DELTA_Y_A + p]);
        let d_y_b: [Kb4; 20] = core::array::from_fn(|p| deltas[DELTA_Y_B + p]);
        let d_s3: [Kb4; T] = core::array::from_fn(|u| deltas[DELTA_S3 + u]);
        let d_s2: [Kb4; T] = core::array::from_fn(|u| deltas[DELTA_S2 + u]);
        let d_s1: [Kb4; T] = core::array::from_fn(|u| deltas[DELTA_S1 + u]);
        let d_s0: [Kb4; T] = core::array::from_fn(|u| deltas[DELTA_S0 + u]);

        // Round 27 (Standard deg-[7,4,..,4])
        let z_q = z_van(ch_quad[0]);
        let shift_27 = z_q.mul(gamma_a.mul(da).add(gamma_b.mul(db)).add(gamma_c.mul(dc))).sub(delta_sa);
        let c_const_27 = shift_27.scale(KB_INV128);
        let mut w_cur: Vec<[Kb4; T]> = w_s28.iter().map(|row| { let mut r = *row; apply_external_mds_transpose_kb4(&mut r); r }).collect();
        let mut s_cur: Vec<[Kb4; T]> = (0..NUM_LANES).map(|l| core::array::from_fn(|u| Kb4::from_base(s_full[8][l][u]))).collect();
        let mut fk27 = 0usize;
        let (rho_27, ch_f0) = prove_std_zk_sumcheck_var(
            &DEGS_STD_FULL, c_const_27, &masks[1], &mut proof, &mut fs,
            |k, ch_so_far, e| {
                while fk27 < k {
                    let rp = ch_so_far[fk27];
                    let om = Kb4::ONE.sub(rp);
                    let half = s_cur.len() / 2;
                    let z0 = if fk27 == 0 { z_van(rp) } else { Kb4::ZERO };
                    let mut nw = Vec::with_capacity(half);
                    let mut ns = Vec::with_capacity(half);
                    for i in 0..half {
                        nw.push(core::array::from_fn(|u| w_cur[2 * i][u].mul(om).add(w_cur[2 * i + 1][u].mul(rp))));
                        ns.push(core::array::from_fn(|u| z0.mul_add(d_s27[u], s_cur[2 * i][u].mul(om).add(s_cur[2 * i + 1][u].mul(rp)))));
                    }
                    w_cur = nw; s_cur = ns; fk27 += 1;
                }
                let ek = Kb4::from_base(Kb(e as u32));
                let ze = if k == 0 { z_van(ek) } else { Kb4::ZERO };
                let half = s_cur.len() / 2;
                let mut sum = Kb4::ZERO;
                for i in 0..half {
                    for u in 0..T {
                        let wv = w_cur[2 * i][u].add(ek.mul(w_cur[2 * i + 1][u].sub(w_cur[2 * i][u])));
                        let sv = s_cur[2 * i][u].add(ek.mul(s_cur[2 * i + 1][u].sub(s_cur[2 * i][u]))).add(ze.mul(d_s27[u]));
                        let c3 = sv.add(Kb4::from_base(Kb(EXT_RC_FINAL[3][u]))).cube();
                        sum = wv.mul_add(c3, sum);
                    }
                }
                sum
            },
        );
        while fk27 < 7 {
            let rp = ch_f0[fk27];
            let om = Kb4::ONE.sub(rp);
            let half = s_cur.len() / 2;
            let z0 = if fk27 == 0 { z_van(rp) } else { Kb4::ZERO };
            let mut ns = Vec::with_capacity(half);
            for i in 0..half {
                ns.push(core::array::from_fn(|u| z0.mul_add(d_s27[u], s_cur[2 * i][u].mul(om).add(s_cur[2 * i + 1][u].mul(rp)))));
            }
            s_cur = ns; fk27 += 1;
        }
        let a_hat_27 = s_cur[0];
        for u in 0..T { proof.extend_from_slice(&a_hat_27[u].to_le_bytes()); }
        fs.absorb_kb4(b"fr27_a", &a_hat_27);

        let mut ch_full = vec![ch_f0];
        let mut rhos = [Kb4::ZERO; 10];
        rhos[0] = rho_q;
        rhos[1] = rho_27;
        let mut lam_raw_full = [[Kb4::ZERO; T]; 7];

        // Rounds 26 & 25
        let prev_deltas_2 = [&d_s27, &d_s26];
        let cur_deltas_2 = [&d_s26, &d_s25];
        for step in 0..2 {
            let rc_idx = 2 - step;
            let alpha_w = fs.squeeze_kb4();
            let mut p = alpha_w;
            let mut lam = [Kb4::ZERO; T];
            let mut shift_r = Kb4::ZERO;
            let z_prev = z_van(ch_full[step][0]);
            for u in 0..T {
                lam_raw_full[step][u] = p;
                lam[u] = p;
                shift_r = p.mul_add(prev_deltas_2[step][u], shift_r);
                p = p.mul(alpha_w);
            }
            apply_external_mds_transpose_kb4(&mut lam);
            let c_const = z_prev.mul(shift_r);
            let (rho_r, ch_r, a_hat_r) = run_masked_gruen_full(
                &ch_full[step], &s_full[7 - step], &EXT_RC_FINAL[rc_idx], &lam,
                cur_deltas_2[step], c_const, &masks[2 + step], &mut proof, &mut fs,
            );
            for u in 0..T { proof.extend_from_slice(&a_hat_r[u].to_le_bytes()); }
            fs.absorb_kb4(b"fr_a", &a_hat_r);
            rhos[2 + step] = rho_r;
            ch_full.push(ch_r);
        }

        // Round 24 (`S_24_hat = S_24 + x_0(1-x_0)*d_s24_a + x_1(1-x_1)*d_s24_b`, degs = DEGS_R24)
        let (d_s24_a, d_xp_a) = eval_partial_linear_homog_kb4(&d_s4_a, &d_y_a);
        let (d_s24_b, d_xp_b) = eval_partial_linear_homog_kb4(&d_s4_b, &d_y_b);
        {
            let alpha_w = fs.squeeze_kb4();
            let mut p = alpha_w;
            let mut lam = [Kb4::ZERO; T];
            let mut shift_24 = Kb4::ZERO;
            let z_prev = z_van(ch_full[2][0]);
            for u in 0..T {
                lam_raw_full[2][u] = p;
                lam[u] = p;
                shift_24 = p.mul_add(d_s25[u], shift_24);
                p = p.mul(alpha_w);
            }
            apply_external_mds_transpose_kb4(&mut lam);
            let c_const = z_prev.mul(shift_24);

            let mut st_cur: Vec<[Kb4; T]> = (0..NUM_LANES).map(|l| core::array::from_fn(|u| Kb4::from_base(s_full[5][l][u]))).collect();
            let mut fk = 0usize;
            let (rho_24, ch_24) = prove_gruen_zk_sumcheck_var(
                &ch_full[2], &DEGS_R24, c_const, &masks[4], &mut proof, &mut fs,
                |k, ch_so_far, e, eq_tail| {
                    while fk < k {
                        let rp = ch_so_far[fk];
                        let om = Kb4::ONE.sub(rp);
                        let half = st_cur.len() / 2;
                        let z = if fk <= 1 { z_van(rp) } else { Kb4::ZERO };
                        let d_vec = if fk == 0 { &d_s24_a } else { &d_s24_b };
                        let mut nxt = Vec::with_capacity(half);
                        for i in 0..half {
                            nxt.push(core::array::from_fn(|u| {
                                let base = st_cur[2 * i][u].mul(om).add(st_cur[2 * i + 1][u].mul(rp));
                                if fk <= 1 { z.mul_add(d_vec[u], base) } else { base }
                            }));
                        }
                        st_cur = nxt; fk += 1;
                    }
                    let ek = Kb4::from_base(Kb(e as u32));
                    let ze = if k <= 1 { z_van(ek) } else { Kb4::ZERO };
                    let d_vec = if k == 0 { &d_s24_a } else { &d_s24_b };
                    let half = st_cur.len() / 2;
                    let mut sum = Kb4::ZERO;
                    for i in 0..half {
                        let mut inner = Kb4::ZERO;
                        for u in 0..T {
                            let mut v = st_cur[2 * i][u].add(ek.mul(st_cur[2 * i + 1][u].sub(st_cur[2 * i][u])));
                            if k <= 1 { v = ze.mul_add(d_vec[u], v); }
                            let c3 = v.add(Kb4::from_base(Kb(EXT_RC_FINAL[0][u]))).cube();
                            inner = lam[u].mul_add(c3, inner);
                        }
                        sum = eq_tail[i].mul_add(inner, sum);
                    }
                    sum
                },
            );
            rhos[4] = rho_24;
            let z0_24 = z_van(ch_24[0]);
            let z1_24 = z_van(ch_24[1]);
            let s4_hat_24: [Kb4; T] = core::array::from_fn(|u| {
                let col: Vec<Kb> = (0..NUM_LANES).map(|l| s_full[4][l][u]).collect();
                eval_mle_kb_at(&col, &ch_24).add(z0_24.mul(d_s4_a[u])).add(z1_24.mul(d_s4_b[u]))
            });
            let y_hat_24: [Kb4; 20] = core::array::from_fn(|p| {
                eval_mle_kb_at(&y_part[p], &ch_24).add(z0_24.mul(d_y_a[p])).add(z1_24.mul(d_y_b[p]))
            });
            for u in 0..T { proof.extend_from_slice(&s4_hat_24[u].to_le_bytes()); }
            for p in 0..20 { proof.extend_from_slice(&y_hat_24[p].to_le_bytes()); }
            fs.absorb_kb4(b"st2_s4", &s4_hat_24);
            fs.absorb_kb4(b"st2_y", &y_hat_24);
            ch_full.push(ch_24);
        }

        // =========================================================================
        // STAGE 3: Masked 12-var Partial S-box Zerocheck (`DEGS_PART = [1..1, 6, 6, 3..3]`)
        // F(p, l) = sum_{p_idx < 20} eq(p, p_idx) * (X_hat[p_idx](l)^3 - Y_hat[p_idx](l))
        // =========================================================================
        let mut r_part = [Kb4::ZERO; 12];
        for k in 0..12 { r_part[k] = fs.squeeze_kb4(); }

        let mut eq_p = [Kb4::ZERO; 32];
        let mut eq_p_ready = false;
        let mut x_cur: Vec<[Kb4; 20]> = (0..NUM_LANES)
            .map(|l| core::array::from_fn(|p| Kb4::from_base(x_part[p][l])))
            .collect();
        let mut y_cur: Vec<[Kb4; 20]> = (0..NUM_LANES)
            .map(|l| core::array::from_fn(|p| Kb4::from_base(y_part[p][l])))
            .collect();
        let mut fk_l = 0usize;
        let (rho_p, ch_part) = prove_gruen_zk_sumcheck_var(
            &r_part, &DEGS_PART, Kb4::ZERO, &masks[5], &mut proof, &mut fs,
            |k, ch_so_far, e, eq_tail| {
                if k < 5 {
                    // For every Boolean lane `l in {0,1}^7`, `z_van(l_0)=z_van(l_1)=0` and `x^3 - y == 0` identically!
                    return Kb4::ZERO;
                }
                if !eq_p_ready {
                    eval_eq_table_kb4(&ch_so_far[0..5], &mut eq_p);
                    eq_p_ready = true;
                }
                let kl = k - 5;
                while fk_l < kl {
                    let rp = ch_so_far[5 + fk_l];
                    let om = Kb4::ONE.sub(rp);
                    let half = x_cur.len() / 2;
                    let z = if fk_l <= 1 { z_van(rp) } else { Kb4::ZERO };
                    let dx_vec = if fk_l == 0 { &d_xp_a } else { &d_xp_b };
                    let dy_vec = if fk_l == 0 { &d_y_a } else { &d_y_b };
                    let mut nx = Vec::with_capacity(half);
                    let mut ny = Vec::with_capacity(half);
                    for i in 0..half {
                        nx.push(core::array::from_fn(|p| {
                            let base = x_cur[2 * i][p].mul(om).add(x_cur[2 * i + 1][p].mul(rp));
                            if fk_l <= 1 { z.mul_add(dx_vec[p], base) } else { base }
                        }));
                        ny.push(core::array::from_fn(|p| {
                            let base = y_cur[2 * i][p].mul(om).add(y_cur[2 * i + 1][p].mul(rp));
                            if fk_l <= 1 { z.mul_add(dy_vec[p], base) } else { base }
                        }));
                    }
                    x_cur = nx;
                    y_cur = ny;
                    fk_l += 1;
                }
                let ek = Kb4::from_base(Kb(e as u32));
                let ze = if kl <= 1 { z_van(ek) } else { Kb4::ZERO };
                let dx_vec = if kl == 0 { &d_xp_a } else { &d_xp_b };
                let dy_vec = if kl == 0 { &d_y_a } else { &d_y_b };
                let half = x_cur.len() / 2;
                let mut acc = Kb4::ZERO;
                for i in 0..half {
                    let mut inner = Kb4::ZERO;
                    for p in 0..20 {
                        let mut xv = x_cur[2 * i][p].add(ek.mul(x_cur[2 * i + 1][p].sub(x_cur[2 * i][p])));
                        let mut yv = y_cur[2 * i][p].add(ek.mul(y_cur[2 * i + 1][p].sub(y_cur[2 * i][p])));
                        if kl <= 1 {
                            xv = ze.mul_add(dx_vec[p], xv);
                            yv = ze.mul_add(dy_vec[p], yv);
                        }
                        inner = eq_p[p].mul_add(xv.cube().sub(yv), inner);
                    }
                    acc = eq_tail[i].mul_add(inner, acc);
                }
                acc
            },
        );
        rhos[5] = rho_p;
        let r_lp = &ch_part[5..12];
        let z0_p = z_van(r_lp[0]);
        let z1_p = z_van(r_lp[1]);
        let s4_hat_p: [Kb4; T] = core::array::from_fn(|u| {
            let col: Vec<Kb> = (0..NUM_LANES).map(|l| s_full[4][l][u]).collect();
            eval_mle_kb_at(&col, r_lp).add(z0_p.mul(d_s4_a[u])).add(z1_p.mul(d_s4_b[u]))
        });
        let y_hat_p: [Kb4; 20] = core::array::from_fn(|p| {
            eval_mle_kb_at(&y_part[p], r_lp).add(z0_p.mul(d_y_a[p])).add(z1_p.mul(d_y_b[p]))
        });
        for u in 0..T { proof.extend_from_slice(&s4_hat_p[u].to_le_bytes()); }
        for p in 0..20 { proof.extend_from_slice(&y_hat_p[p].to_le_bytes()); }
        fs.absorb_kb4(b"st3_s4p", &s4_hat_p);
        fs.absorb_kb4(b"st3_yp", &y_hat_p);

        // =========================================================================
        // STAGE 4: Initial 4 Full Rounds (3, 2, 1, 0)
        // =========================================================================
        let alpha_s4 = fs.squeeze_kb4();
        let beta_p = fs.squeeze_kb4();
        let mut lam3 = [Kb4::ZERO; T];
        let mut p_pow = alpha_s4;
        let c_s4_a = beta_p.mul_add(z0_p, z_van(ch_full[3][0]));
        let c_s4_b = beta_p.mul_add(z1_p, z_van(ch_full[3][1]));
        let mut shift_3 = Kb4::ZERO;
        for u in 0..T {
            lam_raw_full[3][u] = p_pow;
            lam3[u] = p_pow;
            shift_3 = p_pow.mul_add(c_s4_a.mul(d_s4_a[u]).add(c_s4_b.mul(d_s4_b[u])), shift_3);
            p_pow = p_pow.mul(alpha_s4);
        }
        apply_external_mds_transpose_kb4(&mut lam3);
        let c_const_3 = shift_3.scale(KB_INV128);

        let mut eq_l24 = [Kb4::ZERO; NUM_LANES];
        let mut eq_lp = [Kb4::ZERO; NUM_LANES];
        eval_eq_table_kb4(&ch_full[3], &mut eq_l24);
        eval_eq_table_kb4(r_lp, &mut eq_lp);
        let mut lw_cur: Vec<Kb4> = (0..NUM_LANES).map(|l| beta_p.mul_add(eq_lp[l], eq_l24[l])).collect();
        let mut s3_cur: Vec<[Kb4; T]> = (0..NUM_LANES).map(|l| core::array::from_fn(|u| Kb4::from_base(s_full[3][l][u]))).collect();
        let mut fk3 = 0usize;
        let (rho_3, ch_f4) = prove_std_zk_sumcheck_var(
            &DEGS_STD_FULL, c_const_3, &masks[6], &mut proof, &mut fs,
            |k, ch_so_far, e| {
                while fk3 < k {
                    let rp = ch_so_far[fk3];
                    let om = Kb4::ONE.sub(rp);
                    let half = s3_cur.len() / 2;
                    let z0 = if fk3 == 0 { z_van(rp) } else { Kb4::ZERO };
                    lw_cur = fold_lsb_kb4(&lw_cur, rp);
                    let mut ns = Vec::with_capacity(half);
                    for i in 0..half {
                        ns.push(core::array::from_fn(|u| z0.mul_add(d_s3[u], s3_cur[2 * i][u].mul(om).add(s3_cur[2 * i + 1][u].mul(rp)))));
                    }
                    s3_cur = ns; fk3 += 1;
                }
                let ek = Kb4::from_base(Kb(e as u32));
                let ze = if k == 0 { z_van(ek) } else { Kb4::ZERO };
                let half = s3_cur.len() / 2;
                let mut sum = Kb4::ZERO;
                for i in 0..half {
                    let lwv = lw_cur[2 * i].add(ek.mul(lw_cur[2 * i + 1].sub(lw_cur[2 * i])));
                    let mut inner = Kb4::ZERO;
                    for u in 0..T {
                        let sv = s3_cur[2 * i][u].add(ek.mul(s3_cur[2 * i + 1][u].sub(s3_cur[2 * i][u]))).add(ze.mul(d_s3[u]));
                        let c3 = sv.add(Kb4::from_base(Kb(EXT_RC_INIT[3][u]))).cube();
                        inner = lam3[u].mul_add(c3, inner);
                    }
                    sum = lwv.mul_add(inner, sum);
                }
                sum
            },
        );
        while fk3 < 7 {
            let rp = ch_f4[fk3];
            let om = Kb4::ONE.sub(rp);
            let half = s3_cur.len() / 2;
            let z0 = if fk3 == 0 { z_van(rp) } else { Kb4::ZERO };
            let mut ns = Vec::with_capacity(half);
            for i in 0..half {
                ns.push(core::array::from_fn(|u| z0.mul_add(d_s3[u], s3_cur[2 * i][u].mul(om).add(s3_cur[2 * i + 1][u].mul(rp)))));
            }
            s3_cur = ns; fk3 += 1;
        }
        let a_hat_3 = s3_cur[0];
        for u in 0..T { proof.extend_from_slice(&a_hat_3[u].to_le_bytes()); }
        fs.absorb_kb4(b"ir3_a", &a_hat_3);
        rhos[6] = rho_3;
        ch_full.push(ch_f4);

        let prev_deltas_4 = [&d_s3, &d_s2, &d_s1];
        let cur_deltas_4 = [&d_s2, &d_s1, &d_s0];
        for step in 0..3 {
            let rc_idx = 2 - step;
            let alpha_w = fs.squeeze_kb4();
            let mut p = alpha_w;
            let mut lam = [Kb4::ZERO; T];
            let mut shift_r = Kb4::ZERO;
            let z_prev = z_van(ch_full[4 + step][0]);
            for u in 0..T {
                lam_raw_full[4 + step][u] = p;
                lam[u] = p;
                shift_r = p.mul_add(prev_deltas_4[step][u], shift_r);
                p = p.mul(alpha_w);
            }
            apply_external_mds_transpose_kb4(&mut lam);
            let c_const = z_prev.mul(shift_r);
            let (rho_r, ch_r, a_hat_r) = run_masked_gruen_full(
                &ch_full[4 + step], &s_full[2 - step], &EXT_RC_INIT[rc_idx], &lam,
                cur_deltas_4[step], c_const, &masks[7 + step], &mut proof, &mut fs,
            );
            for u in 0..T { proof.extend_from_slice(&a_hat_r[u].to_le_bytes()); }
            fs.absorb_kb4(b"ir_a", &a_hat_r);
            rhos[7 + step] = rho_r;
            ch_full.push(ch_r);
        }

        // =========================================================================
        // STAGE 5: Masked 13-var Hiding-MLE Inner-Product Sumcheck (`degs = [3,2,..,2]`)
        // =========================================================================
        let (bp01, bp2) = squeeze_trivar_beta(&mut fs);
        let mut b_idx = 0usize;
        macro_rules! next_b {
            () => {{
                let lo = bp01[b_idx & 15];
                let hi = b_idx >> 4;
                b_idx += 1;
                if hi == 0 { lo } else { lo.mul(bp2[hi]) }
            }};
        }
        let b_sin_aux = next_b!();
        let mut b_s0_raw = [Kb4::ZERO; T];
        let mut sin_gkr_lam = [Kb4::ZERO; T];
        for u in 0..T { let bu = next_b!(); b_s0_raw[u] = bu; sin_gkr_lam[u] = bu; }
        apply_external_mds_transpose_kb4(&mut sin_gkr_lam);
        let b_ya: [Kb4; 20] = core::array::from_fn(|_| next_b!());
        let b_yb: [Kb4; 20] = core::array::from_fn(|_| next_b!());
        let b_t: [Kb4; 10] = core::array::from_fn(|_| next_b!());

        // Dense `w_mat[256 * 32]` over the 13-var hypercube (exact match with verifier `w_mat_eval`!)
        let mut w_mat = vec![Kb4::ZERO; 256 * SW_COLS];
        for l in 0..PACKED_LANES {
            let row = l >> 1;
            let col0 = (l & 1) << 4;
            for u in 0..T {
                w_mat[row * SW_COLS + col0 + u] = b_sin_aux.mul_add(w_sin[l][u], w_mat[row * SW_COLS + col0 + u]);
            }
        }
        for i in 0..448 {
            let row = SW_ROW_AUX_START + (i >> 5);
            let col = i & 31;
            w_mat[row * SW_COLS + col] = b_sin_aux.mul_add(w_aux[i], w_mat[row * SW_COLS + col]);
        }
        add_kb4_weight_to_block(&mut w_mat, SW_ROW_DELTA_START, DELTA_SA, b_sin_aux);

        // Term 1: S_in + delta_S0
        let mut eq_l0 = [Kb4::ZERO; NUM_LANES];
        eval_eq_table_kb4(&ch_full[7], &mut eq_l0);
        for l in 0..PACKED_LANES {
            let row = l >> 1;
            let col0 = (l & 1) << 4;
            let el = eq_l0[l];
            for u in 0..T {
                w_mat[row * SW_COLS + col0 + u] = el.mul_add(sin_gkr_lam[u], w_mat[row * SW_COLS + col0 + u]);
            }
        }
        let z_l0 = z_van(ch_full[7][0]);
        for u in 0..T {
            add_kb4_weight_to_block(&mut w_mat, SW_ROW_DELTA_START, DELTA_S0 + u, z_l0.mul(b_s0_raw[u]));
        }

        // Term 2a/2b: Packed Y[0..20][0..96] + delta_Y_A/B
        let z0_24 = z_van(ch_full[3][0]);
        let z1_24 = z_van(ch_full[3][1]);
        for p in 0..20 {
            for l in 0..PACKED_LANES {
                let row = SW_ROW_Y_START + 3 * p + (l >> 5);
                let col = l & 31;
                w_mat[row * SW_COLS + col] = b_ya[p].mul_add(eq_l24[l], b_yb[p].mul_add(eq_lp[l], w_mat[row * SW_COLS + col]));
            }
            add_kb4_weight_to_block(&mut w_mat, SW_ROW_DELTA_START, DELTA_Y_A + p, z0_24.mul(b_ya[p]).add(z0_p.mul(b_yb[p])));
            add_kb4_weight_to_block(&mut w_mat, SW_ROW_DELTA_START, DELTA_Y_B + p, z1_24.mul(b_ya[p]).add(z1_p.mul(b_yb[p])));
        }

        // All 10 Libra masks `G_0..G_9`
        let mask_chs: [&[Kb4]; 10] = [
            &ch_quad, &ch_full[0], &ch_full[1], &ch_full[2], &ch_full[3],
            &ch_part, &ch_full[4], &ch_full[5], &ch_full[6], &ch_full[7],
        ];
        let mask_degs: [&[usize]; 10] = [
            &DEGS_QUAD, &DEGS_STD_FULL, &DEGS_GRUEN_FULL, &DEGS_GRUEN_FULL, &DEGS_R24,
            &DEGS_PART, &DEGS_STD_FULL, &DEGS_GRUEN_FULL, &DEGS_GRUEN_FULL, &DEGS_GRUEN_FULL,
        ];
        for m_idx in 0..10 {
            let mut mw = [Kb4::ZERO; 44];
            let len = libra_mask_weights_var(mask_chs[m_idx], mask_degs[m_idx], &mut mw);
            let sc_m = b_t[m_idx].mul(rhos[m_idx]);
            for k in 0..len {
                add_kb4_weight_to_block(&mut w_mat, SW_ROW_MASK_START, MASK_OFFS[m_idx] + k, sc_m.mul(mw[k]));
            }
        }

        // All `delta` shift terms embedded in `T_1..T_9`
        let s1 = b_t[1].scale(KB_INV128);
        add_kb4_weight_to_block(&mut w_mat, SW_ROW_DELTA_START, DELTA_DA, s1.mul(z_q).mul(gamma_a));
        add_kb4_weight_to_block(&mut w_mat, SW_ROW_DELTA_START, DELTA_DB, s1.mul(z_q).mul(gamma_b));
        add_kb4_weight_to_block(&mut w_mat, SW_ROW_DELTA_START, DELTA_DC, s1.mul(z_q).mul(gamma_c));
        add_kb4_weight_to_block(&mut w_mat, SW_ROW_DELTA_START, DELTA_SA, s1.neg());
        for u in 0..T {
            add_kb4_weight_to_block(&mut w_mat, SW_ROW_DELTA_START, DELTA_S27 + u, b_t[2].mul(z_van(ch_full[0][0])).mul(lam_raw_full[0][u]));
            add_kb4_weight_to_block(&mut w_mat, SW_ROW_DELTA_START, DELTA_S26 + u, b_t[3].mul(z_van(ch_full[1][0])).mul(lam_raw_full[1][u]));
            add_kb4_weight_to_block(&mut w_mat, SW_ROW_DELTA_START, DELTA_S25 + u, b_t[4].mul(z_van(ch_full[2][0])).mul(lam_raw_full[2][u]));
            let s6 = b_t[6].scale(KB_INV128);
            add_kb4_weight_to_block(&mut w_mat, SW_ROW_DELTA_START, DELTA_S4_A + u, s6.mul(c_s4_a).mul(lam_raw_full[3][u]));
            add_kb4_weight_to_block(&mut w_mat, SW_ROW_DELTA_START, DELTA_S4_B + u, s6.mul(c_s4_b).mul(lam_raw_full[3][u]));
            add_kb4_weight_to_block(&mut w_mat, SW_ROW_DELTA_START, DELTA_S3 + u, b_t[7].mul(z_van(ch_full[4][0])).mul(lam_raw_full[4][u]));
            add_kb4_weight_to_block(&mut w_mat, SW_ROW_DELTA_START, DELTA_S2 + u, b_t[8].mul(z_van(ch_full[5][0])).mul(lam_raw_full[5][u]));
            add_kb4_weight_to_block(&mut w_mat, SW_ROW_DELTA_START, DELTA_S1 + u, b_t[9].mul(z_van(ch_full[6][0])).mul(lam_raw_full[6][u]));
        }

        // 8-var Hiding-MLE Row Sumcheck (`r_0..r_7`, `degs = [3, 2, 2, 2, 2, 2, 2, 2]`)!
        // `w_rows[r][c]` and `m_rows[r][c]` (`r in 0..256`, `c in 0..32`); rows `SW_ROW_B0_START..256` are 0 in `M`.
        let mut w_rows: Vec<[Kb4; SW_COLS]> = (0..256)
            .map(|r| core::array::from_fn(|c| if r < SW_ROW_B0_START { w_mat[r * SW_COLS + c] } else { Kb4::ZERO }))
            .collect();
        let mut m_rows: Vec<[Kb4; SW_COLS]> = (0..256)
            .map(|r| core::array::from_fn(|c| if r < SW_ROW_B0_START { Kb4::from_base(mat[r * SW_COLS + c]) } else { Kb4::ZERO }))
            .collect();

        let mut fk_ip = 0usize;
        let (_rho_ip, ch_ip) = prove_std_zk_sumcheck_var(
            &DEGS_IP, Kb4::ZERO, &gip_mask, &mut proof, &mut fs,
            |k, ch_so_far, e| {
                while fk_ip < k {
                    let rp = ch_so_far[fk_ip];
                    let om = Kb4::ONE.sub(rp);
                    let half = m_rows.len() / 2;
                    let z0 = if fk_ip == 0 { z_van(rp) } else { Kb4::ZERO };
                    let mut nw = Vec::with_capacity(half);
                    let mut nm = Vec::with_capacity(half);
                    for i in 0..half {
                        nw.push(core::array::from_fn(|c| w_rows[2 * i][c].mul(om).add(w_rows[2 * i + 1][c].mul(rp))));
                        nm.push(core::array::from_fn(|c| {
                            let base = m_rows[2 * i][c].mul(om).add(m_rows[2 * i + 1][c].mul(rp));
                            if fk_ip == 0 { z0.mul_add(b0_row[c], base) } else { base }
                        }));
                    }
                    w_rows = nw;
                    m_rows = nm;
                    fk_ip += 1;
                }
                let ek = Kb4::from_base(Kb(e as u32));
                let ze = if k == 0 { z_van(ek) } else { Kb4::ZERO };
                let half = m_rows.len() / 2;
                let mut acc = Kb4::ZERO;
                for i in 0..half {
                    for c in 0..SW_COLS {
                        let wv = w_rows[2 * i][c].add(ek.mul(w_rows[2 * i + 1][c].sub(w_rows[2 * i][c])));
                        let mut mv = m_rows[2 * i][c].add(ek.mul(m_rows[2 * i + 1][c].sub(m_rows[2 * i][c])));
                        if k == 0 {
                            mv = ze.mul_add(b0_row[c], mv);
                        }
                        acc = wv.mul_add(mv, acc);
                    }
                }
                acc
            },
        );

        // SmallWood LVCS Opening:
        // Query 0 (`M_ZK`, dense `32` cols) & Query 1 (`G_ip + Z`, sparse `4` cols `0..4`, zero-sum blinded!)
        let mut row_w0 = vec![Kb4::ZERO; SW_ROWS];
        let mut eq_r = [Kb4::ZERO; 256];
        eval_eq_table_kb4(&ch_ip, &mut eq_r);
        for i in 0..SW_ROW_B0_START { row_w0[i] = eq_r[i]; }
        let lam0 = z_van(ch_ip[0]);
        row_w0[SW_ROW_B0_START]     = lam0;
        row_w0[SW_ROW_B0_START + 1] = mul_by_u(lam0);
        row_w0[SW_ROW_B0_START + 2] = mul_by_u2(lam0);
        row_w0[SW_ROW_B0_START + 3] = mul_by_u3(lam0);

        let mut row_w1 = vec![Kb4::ZERO; SW_ROWS];
        libra_mask_weights_var(&ch_ip, &DEGS_IP, &mut row_w1[SW_ROW_GIP_START..SW_ROW_GIP_START + GIP_COEFFS]);
        for a in 0..4 {
            row_w1[SW_ROW_Z_START + a] = COL_W_U4[a];
        }

        sw_open(hasher, &sw_state, &[(&row_w0, SW_COLS), (&row_w1, 4)], &mut proof, &mut fs);
        proof
    }
}

#[cfg(all(test, feature = "prover"))]
mod tests {
    extern crate alloc;
    use super::prover::prove_joinsplit_sw_gkr;
    use super::{verify_joinsplit_sw_gkr, GkrVerifyScratch};
    use crate::field::Kb;
    use crate::joinsplit_constraints::TREE_DEPTH;
    use crate::poseidon2::{
        compute_note_cm_kb, merkle_compress_kb, sponge_hash_1, sponge_hash_2, zero_digest_at,
        DOM_PK, DOM_STEALTH,
    };
    use crate::prover::HostSha256;
    use crate::smallwood_pcs::SW_PARAMS_128_DB;
    use crate::witness::{compute_public_inputs, InputNoteWitness, OptionAWitness, OutputNoteWitness};

    #[test]
    fn depth31_upper_half_leaf_idx_proves_and_verifies() {
        let spend_sk = core::array::from_fn(|i| Kb(100 + i as u32));
        let spend_pk = sponge_hash_1(DOM_PK, &spend_sk);
        let asset_id = core::array::from_fn(|i| Kb(200 + i as u32));
        let eph = core::array::from_fn(|i| Kb(300 + i as u32));
        let blind = [Kb(11), Kb(22), Kb(33), Kb(44)];
        let stealth = sponge_hash_2(DOM_STEALTH, &spend_pk, &eph);
        let cm = compute_note_cm_kb(&stealth, &asset_id, 1_000_000, &blind);

        // Explicitly exercise bit 30 of `leaf_idx` (`leaf_idx >= 2^30`, upper half of Depth-31 tree)!
        let leaf_idx: u32 = (1u32 << 30) + 42;
        let mut sibs = [[Kb::ZERO; 8]; 32];
        let mut cur = cm;
        for lvl in 0..TREE_DEPTH {
            let sib = zero_digest_at(lvl);
            sibs[lvl] = sib;
            cur = if ((leaf_idx >> lvl) & 1) != 0 {
                merkle_compress_kb(&sib, &cur)
            } else {
                merkle_compress_kb(&cur, &sib)
            };
        }
        let cm_root = cur;
        let w = OptionAWitness {
            spend_sk,
            tx_asset_id: asset_id,
            inputs: [
                InputNoteWitness { eph, amount: 1_000_000, blind, leaf_idx, merkle_siblings: sibs, is_dummy: false },
                InputNoteWitness { eph: zero_digest_at(0), amount: 0, blind: [Kb(1); 4], leaf_idx: 0, merkle_siblings: [[Kb::ZERO; 8]; 32], is_dummy: true },
            ],
            outputs: [
                OutputNoteWitness { recipient_pk: spend_pk, amount: 1_000_000, blind: zero_digest_at(0) },
                OutputNoteWitness { recipient_pk: spend_pk, amount: 0, blind: zero_digest_at(0) },
                OutputNoteWitness { recipient_pk: spend_pk, amount: 0, blind: zero_digest_at(0) },
            ],
            pub_out: 0,
            fee: 0,
            ctx_hash: [0x55; 32],
        };
        let pub_in = compute_public_inputs(&w, cm_root);
        let proof = prove_joinsplit_sw_gkr(HostSha256, SW_PARAMS_128_DB, &w, &pub_in, [0x99; 32]);
        let mut scratch = alloc::boxed::Box::new(GkrVerifyScratch::zeroed());
        verify_joinsplit_sw_gkr(HostSha256, &SW_PARAMS_128_DB, &proof, &pub_in.to_bytes(), &mut scratch)
            .expect("Depth-31 upper-half leaf_idx >= 2^30 MUST prove & verify!");
    }
}
