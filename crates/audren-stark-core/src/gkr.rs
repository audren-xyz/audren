//! **Audren Post-Quantum Shielded Protocol** — 100% Mathematical Perfect Zero-Knowledge
//! + Verbatim Plonky3 `Poseidon2-t32` (`R_P = 31`, two-round separated SHA-256 tweaks) + `O(1)` `<= 1`-Hash Redundant 4-ary `16×16` Forest
//! + **Split Viewing/Nullifier Key (`nk`) vs Cold Spend Key (`spend_sk`)** (`pk = H_PK(spend_sk, nk)`, `nf = H_NF(nk, rho, pos)`, 0 extra hashes!)
//! + Full 64-bit `u64` Amounts (`0 ..= u64::MAX`) + Per-Leaf 256-bit `leaf_rand` + Every GKR/LVCS batching event `>= 128.09b` Classical ROM (`125.99b` 1-in / `126.07b` 2-in combined classical per-attempt union bound)!
//!
//! 5-Stage Even/Odd Batched GKR + Adjoint-Bridge Collapsed-Partial + Redundant-Forest + NonLin + LinFold
//! over verbatim official Plonky3 `Poseidon2-KoalaBear-t32` (`R_F = 8, R_P = 31`, `4`-ary Depth-11 +
//! `212` sealed subtrees + `44` active redundant peaks = **`889,192,448` Notes per Epoch**, Unbounded Multi-Epoch!).
//!
//! ## Supported Suites (100% ZERO Proximity-Gap Conjecture — `eta = 26`, `sec_dec = 133.60b`, `sec_open = 127.47b` under `r = 0, s = 26, A = 48` bound; `125.99b` / `126.07b` combined classical per-attempt union bound)
//! - `SUITE_1IN_UNION` (`id = 1`, 1-in/2-out, single-TX verify `<= 1.4M CU`): `106` data rows × `37` cols, `N = 2^19`, `ell = 8`, `eta = 26`, `pow = 19b`.
//! - `SUITE_2IN_UNION` (`id = 3`, 2-in/2-out direct payment, merge & Mode 3 sum permission, 2-stage resumable verify via `ProofState` PDA): `193` data rows × `37` cols, `N = 2^19`, `ell = 8`, `eta = 26`, `pow = 19b`.

use crate::field::{
    amount_to_limbs, digest_to_bytes, dot_kb4_base, dot_kb4_kb4, packed31_len, unpack_kb4,
    Digest, Kb, Kb4, BASE_2_22, KB_P, MAX_NOTE_AMOUNT,
};
#[cfg(feature = "prover")]
use crate::field::amount_to_32_quats;
use crate::poseidon2::{
    apply_m_ext_transpose_kb4, partial_rounds_adjoint_bridge_into, P2_RP, P2_T,
    TWK_MERKLE_BASE, TWK_NF, TWK_NOTE, TWK_PK,
};
use crate::sha_backend::{FsTranscript, Sha256Backend};
use crate::smallwood::{
    verify_decs_prefix, verify_lvcs_open, SwParams, SwVerifyScratch, MAX_SW_COLS, MAX_SW_ROWS,
    SW_1IN_UNION, SW_2IN_UNION,
};
use crate::wallet::forest_slot_height;

pub const MERKLE_DEPTH_4ARY: usize = 11; // 4^11 = 4,194,304 notes per sealed subtree
pub const FOREST_SUBTREES: usize = 256;  // 16 x 16 row-major tensor (212 sealed + 44 active redundant peaks)
pub const FOREST_DIM: usize = 16;

pub const SUITE_1IN_UNION: u8 = 1;
pub const SUITE_2IN_UNION: u8 = 3;

const _: () = assert!(MAX_NOTE_AMOUNT == u64::MAX);

/// Per-round / per-stage lightweight PoW bits ensuring every GKR/LVCS batching event is `>= 128.09 bits` classical ROM
/// (using the stated `INIT` degree-32 ceiling; combined classical per-attempt union bound with `r = 0, s = 26, A = 48` DECS
/// [`133.60b` decoding, `127.47b` opening] is `125.99b` 1-in / `126.07b` 2-in)!
pub const W_POW_INIT: u8 = 10; // stated deg <= 32 -> 118.95 + 10 = 128.95b
pub const W_POW_AE: u8 = 8;    // SAE|->RJA| and SBE|->RJB|: 122.95 + 8 = 130.95b
pub const W_POW_Z: u8 = 10;    // ZP|->RZ|/ZCH| NonLin zero-check batching (deg = 18 / 28): 129.78b (1-in) / 129.15b (2-in)
#[inline(always)]
pub const fn w_pow_sc(n_halves: usize) -> u8 {
    if n_halves == 1 { 11 } else { 12 } // combined sumcheck rounds (deg_sum = 116 / 132): 128.10b (1-in) / 128.91b (2-in)
}
#[inline(always)]
pub const fn w_pow_lin(n_halves: usize) -> u8 {
    if n_halves == 1 { 13 } else { 14 } // LinFold batching (152 / 322 constraints -> max exp 151 / 321) + RHOG|: 129.71b (1-in) / 129.62b (2-in)
}

/// Exact committed witness-matrix cell `(blk_id, col)` storing Merkle level-10 digest `D10[half][0..8]`.
/// Fits in unused padding cells with ZERO extra rows across all 3 suites:
/// - 1-in (`w_rows*n_blks = 204`, M_14 ends at `(203, 0..4)`): `(203, 4..12)`
/// - 2-in (`w_rows*n_blks = 378`, M_14 ends at `(375, 12..16)`): `(376, half*8..half*8+8)`
#[inline(always)]
const fn d10_cell(n_halves: usize, half: usize, limb: usize) -> (usize, usize) {
    if n_halves == 1 {
        (203, 4 + limb)
    } else {
        (376, half * 8 + limb)
    }
}

/// 16-element aligned block offsets inside each half (`half 0` = 169 blocks, `half 1` = 165 blocks):
pub const HALF0_BLOCKS: usize = 169;
pub const BLK_WIN: usize = 0;       // 0..32:    W_in[l][0..16]
pub const BLK_S2: usize = 32;       // 32..64:   S_2[l][0..16]
pub const BLK_S4: usize = 64;       // 64..96:   S_4[l][0..16]
pub const BLK_S6: usize = 96;       // 96..128:  S_6[l][0..16]
pub const BLK_WPART: usize = 128;   // 128..159: W_part[p][0..16] (P2_RP = 31!)
pub const BLK_B0: usize = 159;      // b0[0..11], [c0_in, c1_in] at cols 11..13 (half 1 only), 0 at rest
pub const BLK_B1: usize = 160;      // b1[0..11], [c0_a, c0_b, c1_a, c1_b] at cols 11..15 (half 0 only), 0 at rest
pub const BLK_ACT: usize = 161;     // act[0..11], 0 at 11..16 (monotone peak height indicator!)
pub const BLK_ACT_PREV: usize = 162;// act_prev[0] = 1, act_prev[1..11] = act[0..10], 0 at 11..16
pub const BLK_FROW: usize = 163;    // row_sel[0..16] (forest row one-hot)
pub const BLK_FCOL: usize = 164;    // col_sel[0..16] (forest col one-hot)
pub const BLK_TR_CLO: usize = 165;  // half 0 only: chg 32 base-4 digits q[0..16] (`v0` + low 5 quats of `v1`)
pub const BLK_TR_CHI: usize = 166;  // half 0 only: chg 32 base-4 digits q[16..32] (hi 6 quats of `v1` + `v2`)
pub const BLK_TR_BLO: usize = 167;  // half 0 only: bob 32 base-4 digits q[0..16]
pub const BLK_TR_BHI: usize = 168;  // half 0 only: bob 32 base-4 digits q[16..32]

/// Fixed tweak assignment per hash slot `h ∈ 0..16` (identical for second half `16..32` in 2-in).
pub const HALF_TWEAKS: [usize; 16] = [
    TWK_MERKLE_BASE,
    TWK_MERKLE_BASE + 1,
    TWK_MERKLE_BASE + 2,
    TWK_MERKLE_BASE + 3,
    TWK_MERKLE_BASE + 4,
    TWK_MERKLE_BASE + 5,
    TWK_MERKLE_BASE + 6,
    TWK_MERKLE_BASE + 7,
    TWK_MERKLE_BASE + 8,
    TWK_MERKLE_BASE + 9,
    TWK_MERKLE_BASE + 10,
    TWK_PK,
    TWK_NOTE,
    TWK_NF,
    TWK_NOTE, // cm_chg (half 0) / zero-note sentinel (half 1)
    TWK_NOTE, // cm_bob (half 0) / zero-note sentinel (half 1)
];

/// Precomputed `1 / k!` mod `KB_P` for `k = 0..=9` (Newton-Horner interpolation up to degree 9 for base-4 u64 NonLin).
const INV_FACT: [Kb; 10] = [
    Kb::ONE,
    Kb::ONE,
    match Kb(2).inv() { Some(v) => v, None => Kb::ZERO },
    match Kb(6).inv() { Some(v) => v, None => Kb::ZERO },
    match Kb(24).inv() { Some(v) => v, None => Kb::ZERO },
    match Kb(120).inv() { Some(v) => v, None => Kb::ZERO },
    match Kb(720).inv() { Some(v) => v, None => Kb::ZERO },
    match Kb(5040).inv() { Some(v) => v, None => Kb::ZERO },
    match Kb(40320).inv() { Some(v) => v, None => Kb::ZERO },
    match Kb(362880).inv() { Some(v) => v, None => Kb::ZERO },
];

/// Exact canonical `H_NOTE(0, 0, 0, 0, [0, 0])` computed at compile time (`0 CU` on Solana!).
pub const ZERO_NOTE_DIGEST: Digest = crate::poseidon2::poseidon2_compress(&[Kb::ZERO; P2_T], TWK_NOTE);

/// Exact `eq(r, x)` table of size `1 << r.len()` (`r[0]` is LSB `bit 0`, up to `64` elements).
#[inline]
pub fn build_eq_table(r: &[Kb4], out: &mut [Kb4]) {
    let n = 1usize << r.len();
    out[0] = Kb4::ONE;
    let mut size = 1usize;
    for &rk in r {
        for i in 0..size {
            let v = out[i];
            let vr = v.mul(rk);
            out[i] = v.sub(vr);
            out[i + size] = vr;
        }
        size <<= 1;
    }
    debug_assert_eq!(size, n);
}

#[inline]
fn eval_eq_point(r: &[Kb4], u: &[Kb4]) -> Kb4 {
    let mut acc = Kb4::ONE;
    for i in 0..r.len() {
        let ru = r[i].mul(u[i]);
        let term = Kb4::ONE.sub(r[i]).sub(u[i]).add(ru).add(ru);
        acc = acc.mul(term);
    }
    acc
}

/// Exact Newton-Horner polynomial interpolation at integer nodes `0..=d` (`d <= 9`; ONLY `d` `Kb4::mul`s!).
#[inline(never)]
fn interp_deg_n(vals: &[Kb4], u: Kb4) -> Kb4 {
    let d = vals.len() - 1;
    let mut fd = [Kb4::ZERO; 10];
    fd[..=d].copy_from_slice(vals);
    for step in 1..=d {
        let mut i = d;
        while i >= step {
            fd[i] = fd[i].sub(fd[i - 1]);
            i -= 1;
        }
    }
    let mut acc = fd[d].scale(INV_FACT[d]);
    let mut k = d;
    while k > 0 {
        k -= 1;
        acc = acc.mul(u.sub(Kb4::from_base(Kb(k as u32)))).add(fd[k].scale(INV_FACT[k]));
    }
    acc
}

/// Montgomery batch-invert `n <= 8` `Kb4` challenges with ONE single `Kb4::inv()`.
#[inline]
fn batch_inv_kb4(inp: &[Kb4], out: &mut [Kb4; 8]) -> Result<(), u32> {
    let n = inp.len();
    let mut pref = [Kb4::ONE; 8];
    let mut acc = Kb4::ONE;
    for i in 0..n {
        pref[i] = acc;
        acc = acc.mul(inp[i]);
    }
    let mut inv_all = acc.inv().ok_or(8303u32)?;
    let mut i = n;
    while i > 0 {
        i -= 1;
        out[i] = pref[i].mul(inv_all);
        inv_all = inv_all.mul(inp[i]);
    }
    Ok(())
}

/// Exact `M_14` Perfect-ZK mask offsets for `n_halves ∈ {1, 2}`.
#[derive(Clone, Copy)]
#[allow(dead_code)]
struct MaskLayout {
    m14_blk_start: usize,
    ga_off: usize,
    ga_len: usize,    // 40 (1-in) or 43 (2-in)
    za_off: usize,    // 4 Kb4
    mpart_off: usize, // 1 Kb4
    gb_off: usize,
    gb_len: usize,    // 34 (1-in) or 37 (2-in)
    zb_off: usize,    // 4 Kb4
    gf_off: [usize; 2],
    zf_off: [usize; 2],
    gnl_off: usize,
    gnl_len: usize,   // 25 Kb4 (1 + 9 + 5 + 5 + 5)
    znl_off: usize,
    znl_len: usize,   // 16 (1-in) or 28 (2-in)
    total_kb4: usize, // 137 (1-in) or 168 (2-in)
}

#[inline]
const fn mask_layout(n_halves: usize) -> MaskLayout {
    let log_m = if n_halves == 1 { 4 } else { 5 };
    let ga_len = 1 + 6 + (log_m - 1) * 3 + 24; // 40 / 43
    let gb_len = 1 + 6 + (log_m - 1) * 3 + 6 + 12; // 34 / 37
    let ga_off = 0;
    let za_off = ga_off + ga_len;
    let mpart_off = za_off + 4;
    let gb_off = mpart_off + 1;
    let zb_off = gb_off + gb_len;
    let gf0 = zb_off + 4;
    let zf0 = gf0 + 11;
    let gf1 = zf0 + 2;
    let zf1 = gf1 + 11;
    let gnl_off = if n_halves == 1 { zf0 + 2 } else { zf1 + 2 };
    let gnl_len = 25;
    let znl_off = gnl_off + gnl_len;
    let znl_len = n_halves * 12 + 4; // 12 per half + 4 base-4 digit blocks
    let total_kb4 = znl_off + znl_len; // 137 (1-in) or 168 (2-in)
    let m14_blk_start = if n_halves == 1 { 169 } else { 334 };
    MaskLayout {
        m14_blk_start,
        ga_off,
        ga_len,
        za_off,
        mpart_off,
        gb_off,
        gb_len,
        zb_off,
        gf_off: [gf0, gf1],
        zf_off: [zf0, zf1],
        gnl_off,
        gnl_len,
        znl_off,
        znl_len,
        total_kb4,
    }
}

/// Public inputs verified on-chain by `verify_audren_proof` (100% bound into Fiat–Shamir transcript).
#[derive(Clone, Copy)]
pub struct AudrenPublicInputs<'a> {
    pub suite_id: u8,
    pub domain_ctx: &'a [u8],
    pub forest_roots: &'a [Digest; FOREST_SUBTREES],
    pub forest_base_pos: &'a [u32; FOREST_SUBTREES],
    pub nf1: Digest,
    pub nf2: Digest, // all-zero for 1-in; distinct nonzero for 2-in
    pub cm_chg: Digest,
    pub has_chg: bool,
    pub cm_bob: Digest,
    pub has_bob: bool,
    pub pub_total: u64,
    pub pub_asset: [Kb; 2], // MUST be [0, 0] when pub_total == 0 (enforced by validate_public_inputs!)
}

#[inline]
pub fn suite_params(suite_id: u8) -> Result<(SwParams, usize), u32> {
    match suite_id {
        SUITE_1IN_UNION => Ok((SW_1IN_UNION, 1)),
        SUITE_2IN_UNION => Ok((SW_2IN_UNION, 2)),
        _ => Err(8300),
    }
}

#[inline]
fn is_canonical_digest(d: &Digest) -> bool {
    for &x in d {
        if x.0 >= KB_P {
            return false;
        }
    }
    true
}

#[inline]
fn is_zero_digest(d: &Digest) -> bool {
    for &x in d {
        if x.0 != 0 {
            return false;
        }
    }
    true
}

/// Shared checked public-input preflight used by BOTH prover and verifier.
pub fn validate_public_inputs(pub_in: &AudrenPublicInputs<'_>) -> Result<(SwParams, usize), u32> {
    let (sw_p, n_halves) = suite_params(pub_in.suite_id)?;
    sw_p.validate()?;
    if pub_in.pub_total == 0 {
        if pub_in.pub_asset[0].0 != 0 || pub_in.pub_asset[1].0 != 0 {
            return Err(8302);
        }
    } else if pub_in.pub_asset[0].0 >= KB_P || pub_in.pub_asset[1].0 >= KB_P {
        return Err(8102);
    }
    if !is_canonical_digest(&pub_in.nf1)
        || !is_canonical_digest(&pub_in.nf2)
        || !is_canonical_digest(&pub_in.cm_chg)
        || !is_canonical_digest(&pub_in.cm_bob)
    {
        return Err(8102);
    }
    for &bp in pub_in.forest_base_pos.iter() {
        if bp >= KB_P {
            return Err(8102);
        }
    }
    if is_zero_digest(&pub_in.nf1) {
        return Err(8304);
    }
    if n_halves == 1 {
        if !is_zero_digest(&pub_in.nf2) {
            return Err(8305);
        }
    } else {
        if is_zero_digest(&pub_in.nf2) || pub_in.nf2 == pub_in.nf1 {
            return Err(8305);
        }
    }
    if !pub_in.has_chg && pub_in.cm_chg != ZERO_NOTE_DIGEST {
        return Err(8306);
    }
    if !pub_in.has_bob && pub_in.cm_bob != ZERO_NOTE_DIGEST {
        return Err(8307);
    }
    Ok((sw_p, n_halves))
}

/// Exact number of `Kb4` elements in the 5-stage Perfect-ZK GKR transcript.
#[inline]
pub const fn gkr_kb4_count(n_halves: usize, b_col: usize) -> usize {
    let log_m = if n_halves == 1 { 4 } else { 5 };
    let top = n_halves + 2;                               // claim_forest_m[0..n_halves] + claim_stepA_m + claim_nl_m
    let step_a = (6 + (log_m - 1) * 3 + 24) + 4 + 1;      // 44 (1-in) / 47 (2-in)
    let step_b = 1 + (6 + (log_m - 1) * 3 + 6 + 12) + 4;  // 38 (1-in) / 41 (2-in)
    let forest = n_halves * (10 + 2);                     // 12 (1-in) / 24 (2-in)
    let nonlin = 24 + (n_halves * 12 + 4);                // 40 (1-in) / 52 (2-in) (claim_nl_m moved into TOP!)
    let linfold = 1 + 2 * b_col;                          // 11 (b_col=5) / 13 (b_col=6)
    top + step_a + step_b + forest + nonlin + linfold
}

/// Exact byte length of all GKR per-round / per-stage PoW nonces:
/// `init(2) + sc_rounds*2 + sae(2) + sbe(2) + zp(2) + lin_chal(4)`.
#[inline]
pub const fn gkr_pow_bytes(n_halves: usize, b_col: usize) -> usize {
    let log_m = if n_halves == 1 { 4 } else { 5 };
    let sc_rounds = (log_m + 6) + (log_m + 5) + (n_halves * 4) + 4 + b_col;
    2 + sc_rounds * 2 + 2 + 2 + 2 + 4
}

/// Exact maximum proof size (in bytes) for `suite_id`.
#[inline]
pub const fn audren_max_proof_len(suite_id: u8) -> usize {
    let (p, n_halves) = match suite_id {
        SUITE_1IN_UNION => (SW_1IN_UNION, 1),
        SUITE_2IN_UNION => (SW_2IN_UNION, 2),
        _ => return 0,
    };
    let gkr_b = packed31_len(gkr_kb4_count(n_halves, p.b_col) * 4) + gkr_pow_bytes(n_halves, p.b_col);
    let pcs_b = p.exact_fixed_pcs_bytes() + p.max_auth_nodes * 32;
    gkr_b + pcs_b
}

pub const MAX_GKR_KB4: usize = 192; // max is 179 (2-in UNION)

/// Cross-stage verifier state stored inside heap-allocated `AudrenVerifyScratch` so EVERY Solana sBPFv3
/// function stays well under the `4,096 B` stack-frame limit (`~2.6 KiB` in heap).
pub struct VerifyStageState {
    pub gamma_8: [Kb4; 8],
    pub gamma_pos: Kb4,
    pub gamma_h: Kb4,
    pub q_h: [Kb4; 5],
    pub rho_r: [Kb4; 4],
    pub const_rc: Kb4,
    pub claim_step_a_m: Kb4,
    pub u_a: [Kb4; 11],
    pub eq_ura: [Kb4; 8],
    pub eq_uba: [Kb4; 8],
    pub eq_ja: [Kb4; 4],
    pub ga_eval_target: Kb4,
    pub s_a_tilde: [Kb4; 4],
    pub val_part_m: Kb4,
    pub claim_step_b_m: Kb4,
    pub u_b: [Kb4; 10],
    pub eq_urb: [Kb4; 4],
    pub eq_ubb: [Kb4; 8],
    pub eq_jb: [Kb4; 4],
    pub gb_eval_target: Kb4,
    pub s_b_tilde: [Kb4; 4],
    pub claim_forest_m: [Kb4; 2],
    pub u_fa: [[Kb4; 4]; 2],
    pub gf_eval_target: [Kb4; 2],
    pub vr_tilde: [Kb4; 2],
    pub vg_tilde: [Kb4; 2],
    pub claim_nl_m: Kb4,
    pub u_nl: [Kb4; 4],
    pub gnl_eval_target: Kb4,
    pub nl_h_evals: [[Kb4; 12]; 2],
    pub nl_tr_evals: [Kb4; 4],
    pub lin_chal: Kb4,
    pub rho_g: Kb4,
    pub u_lin: [Kb4; 6],
    pub tmp32: [Kb4; P2_T],
}

impl VerifyStageState {
    pub const fn zeroed() -> Self {
        Self {
            gamma_8: [Kb4::ZERO; 8],
            gamma_pos: Kb4::ZERO,
            gamma_h: Kb4::ZERO,
            q_h: [Kb4::ZERO; 5],
            rho_r: [Kb4::ZERO; 4],
            const_rc: Kb4::ZERO,
            claim_step_a_m: Kb4::ZERO,
            u_a: [Kb4::ZERO; 11],
            eq_ura: [Kb4::ZERO; 8],
            eq_uba: [Kb4::ZERO; 8],
            eq_ja: [Kb4::ZERO; 4],
            ga_eval_target: Kb4::ZERO,
            s_a_tilde: [Kb4::ZERO; 4],
            val_part_m: Kb4::ZERO,
            claim_step_b_m: Kb4::ZERO,
            u_b: [Kb4::ZERO; 10],
            eq_urb: [Kb4::ZERO; 4],
            eq_ubb: [Kb4::ZERO; 8],
            eq_jb: [Kb4::ZERO; 4],
            gb_eval_target: Kb4::ZERO,
            s_b_tilde: [Kb4::ZERO; 4],
            claim_forest_m: [Kb4::ZERO; 2],
            u_fa: [[Kb4::ZERO; 4]; 2],
            gf_eval_target: [Kb4::ZERO; 2],
            vr_tilde: [Kb4::ZERO; 2],
            vg_tilde: [Kb4::ZERO; 2],
            claim_nl_m: Kb4::ZERO,
            u_nl: [Kb4::ZERO; 4],
            gnl_eval_target: Kb4::ZERO,
            nl_h_evals: [[Kb4::ZERO; 12]; 2],
            nl_tr_evals: [Kb4::ZERO; 4],
            lin_chal: Kb4::ZERO,
            rho_g: Kb4::ZERO,
            u_lin: [Kb4::ZERO; 6],
            tmp32: [Kb4::ZERO; P2_T],
        }
    }
}

/// Zero-alloc `#![no_std]` scratch memory for Audren verification (`~52 KiB`).
pub struct AudrenVerifyScratch {
    pub sw: SwVerifyScratch,
    pub gkr_kb4: [Kb4; MAX_GKR_KB4],
    pub row_weights: [Kb4; MAX_SW_ROWS],
    pub col_weights: [Kb4; MAX_SW_COLS],
    pub eq_ulin: [Kb4; 64],
    pub eq_qh: [Kb4; 32],
    pub eq_uha: [Kb4; 32],
    pub eq_uhb: [Kb4; 32],
    pub eq_fa: [[Kb4; 16]; 2],
    pub rg_col: [[Kb4; 16]; 2],
    pub eq_unl: [Kb4; 16],
    pub w_l_246: [Kb4; P2_T],
    pub a_s4: [Kb4; P2_T],
    pub b_u3: [Kb4; P2_RP],
    pub c_u1: [Kb4; P2_RP],
    pub w_p_chk: [Kb4; P2_RP],
    pub r_gamma: [Kb4; FOREST_SUBTREES],
    pub mask_w: [Kb4; 168],
    pub st: VerifyStageState,
}

impl AudrenVerifyScratch {
    pub const fn zeroed() -> Self {
        Self {
            sw: SwVerifyScratch::zeroed(),
            gkr_kb4: [Kb4::ZERO; MAX_GKR_KB4],
            row_weights: [Kb4::ZERO; MAX_SW_ROWS],
            col_weights: [Kb4::ZERO; MAX_SW_COLS],
            eq_ulin: [Kb4::ZERO; 64],
            eq_qh: [Kb4::ZERO; 32],
            eq_uha: [Kb4::ZERO; 32],
            eq_uhb: [Kb4::ZERO; 32],
            eq_fa: [[Kb4::ZERO; 16]; 2],
            rg_col: [[Kb4::ZERO; 16]; 2],
            eq_unl: [Kb4::ZERO; 16],
            w_l_246: [Kb4::ZERO; P2_T],
            a_s4: [Kb4::ZERO; P2_T],
            b_u3: [Kb4::ZERO; P2_RP],
            c_u1: [Kb4::ZERO; P2_RP],
            w_p_chk: [Kb4::ZERO; P2_RP],
            r_gamma: [Kb4::ZERO; FOREST_SUBTREES],
            mask_w: [Kb4::ZERO; 168],
            st: VerifyStageState::zeroed(),
        }
    }
}

/// Evaluate `RC_EXT[r_round]` (+ `TWEAK_RC` at `r == 1` & `TWEAK_RC_5` at `r == 5`) at `(eq_uh, eq_ub)` for 4 lane-positions `j = 0..4`.
#[inline(never)]
fn eval_full_rc_single(r_round: usize, eq_uh: &[Kb4], eq_ub: &[Kb4; 8], n_halves: usize) -> [Kb4; 4] {
    let mut out = [Kb4::ZERO; 4];
    let mut col8 = [Kb::ZERO; 8];
    for j in 0..4 {
        for b in 0..8 {
            col8[b] = Kb(crate::p2_consts::RC_EXT[r_round][b * 4 + j]);
        }
        out[j] = dot_kb4_base(eq_ub, &col8);
    }
    if r_round == 1 || r_round == 5 {
        let tw_tbl = if r_round == 1 {
            &crate::p2_consts::TWEAK_RC
        } else {
            &crate::p2_consts::TWEAK_RC_5
        };
        let mut tw_w = [Kb4::ZERO; 14];
        for h in 0..16 {
            let mut w = eq_uh[h];
            if n_halves == 2 {
                w = w.add(eq_uh[16 + h]);
            }
            let tw = HALF_TWEAKS[h];
            tw_w[tw] = tw_w[tw].add(w);
        }
        let mut col14 = [Kb::ZERO; 14];
        let mut c_b = [Kb4::ZERO; 8];
        for j in 0..4 {
            for b in 0..8 {
                for tw in 0..14 {
                    col14[tw] = Kb(tw_tbl[tw][b * 4 + j]);
                }
                c_b[b] = dot_kb4_base(&tw_w, &col14);
            }
            out[j] = out[j].add(dot_kb4_kb4(eq_ub, &c_b));
        }
    }
    out
}

/// Evaluate `RC_A(u_r_A, u_h_A, u_b_A, j)` across the 4 odd rounds (`r = 1, 3, 5, 7`, slot 4 has RC = 0).
#[inline(never)]
fn eval_rc_step_a(eq_ur: &[Kb4; 8], eq_uh: &[Kb4], eq_ub: &[Kb4; 8], n_halves: usize) -> [Kb4; 4] {
    let mut out = [Kb4::ZERO; 4];
    for (slot, &r_round) in [1usize, 3, 5, 7].iter().enumerate() {
        let rc = eval_full_rc_single(r_round, eq_uh, eq_ub, n_halves);
        let wr = eq_ur[slot];
        for j in 0..4 {
            out[j] = out[j].add(wr.mul(rc[j]));
        }
    }
    out
}

/// Evaluate `RC_B(u_r_B, u_h_B, u_b_B, j)` across the 4 even rounds (`r = 0, 2, 4, 6`).
#[inline(never)]
fn eval_rc_step_b(eq_ur: &[Kb4; 4], eq_ub: &[Kb4; 8]) -> [Kb4; 4] {
    let mut out = [Kb4::ZERO; 4];
    let mut col8 = [Kb::ZERO; 8];
    for (slot, &r_round) in [0usize, 2, 4, 6].iter().enumerate() {
        let wr = eq_ur[slot];
        for j in 0..4 {
            for b in 0..8 {
                col8[b] = Kb(crate::p2_consts::RC_EXT[r_round][b * 4 + j]);
            }
            out[j] = out[j].add(wr.mul(dot_kb4_base(eq_ub, &col8)));
        }
    }
    out
}

// =============================================================================
// SHARED ZERO-DRIFT LINEAR CONSTRAINT EMITTER (PROVER & VERIFIER IDENTICAL!)
// =============================================================================

/// Exact closed-form helper: add linear weights for `sum G(x)` and `G(u)` of a separable Libra mask
/// `G(X) = c_0 + sum_{k=0}^{v-1} sum_{t=1}^{d_k} c_{k,t} X_k^t` with first `g` Gruen vars!
fn emit_libra_sum<S: LinearSink>(
    sink: &mut S,
    m_off: usize,
    v: usize,
    g: usize,
    degs: &[usize],
    r_g: &[Kb4],
    scale: Kb4,
) {
    let pow2_ng = Kb(1u32 << (v - g));
    let pow2_ng_m1 = if v > g { Kb(1u32 << (v - g - 1)) } else { Kb::ZERO };
    // c_0 term
    sink.add_mask_kb4(m_off, scale.scale(pow2_ng));
    let mut idx = m_off + 1;
    for k in 0..v {
        let w = if k < g {
            scale.mul(r_g[k]).scale(pow2_ng)
        } else {
            scale.scale(pow2_ng_m1)
        };
        for _ in 0..degs[k] {
            sink.add_mask_kb4(idx, w);
            idx += 1;
        }
    }
}

fn emit_libra_eval<S: LinearSink>(
    sink: &mut S,
    m_off: usize,
    v: usize,
    degs: &[usize],
    u: &[Kb4],
    scale: Kb4,
) {
    sink.add_mask_kb4(m_off, scale);
    let mut idx = m_off + 1;
    for k in 0..v {
        let uk = u[k];
        let mut term = scale.mul(uk);
        for t in 0..degs[k] {
            sink.add_mask_kb4(idx, term);
            idx += 1;
            if t + 1 < degs[k] {
                term = term.mul(uk);
            }
        }
    }
}

/// Exact constant base-field vectors for `global_pos` and base-3^15 ternary range reconstruction.
const POW4_11_VEC: [Kb; 16] = {
    let mut a = [Kb::ZERO; 16];
    let mut p = 1u32;
    let mut k = 0;
    while k < MERKLE_DEPTH_4ARY {
        a[k] = Kb(p);
        p <<= 2;
        k += 1;
    }
    a
};

const ONES_11_VEC: [Kb; 16] = {
    let mut a = [Kb::ZERO; 16];
    let mut k = 0;
    while k < MERKLE_DEPTH_4ARY {
        a[k] = Kb::ONE;
        k += 1;
    }
    a
};

const POW4_V1_LO_VEC: [Kb; 16] = {
    let mut a = [Kb::ZERO; 16];
    let mut p = 1u32;
    let mut i = 0;
    while i < 5 {
        a[11 + i] = Kb(p);
        p <<= 2;
        i += 1;
    }
    a
};

const POW4_V1_HI_VEC: [Kb; 16] = {
    let mut a = [Kb::ZERO; 16];
    let mut p = 1u32 << 10; // 4^5
    let mut i = 0;
    while i < 6 {
        a[i] = Kb(p);
        p <<= 2;
        i += 1;
    }
    a
};

const POW4_V2_VEC: [Kb; 16] = {
    let mut a = [Kb::ZERO; 16];
    let mut p = 1u32;
    let mut i = 0;
    while i < 10 {
        a[6 + i] = Kb(p);
        p <<= 2;
        i += 1;
    }
    a
};

#[inline(always)]
fn div_mod_nblks(blk_id: usize, n_blks: usize) -> (usize, usize) {
    if n_blks == 2 {
        (blk_id >> 1, blk_id & 1)
    } else {
        // Exact for all `blk_id < 65536`: `floor(blk_id / 3) = (blk_id * 43691) >> 17`.
        let r = (blk_id * 43_691) >> 17;
        (r, blk_id - r * 3)
    }
}

/// Zero-cost sink unifying Prover (`A_mat` accumulation), Verifier (`row_weights` rank-1 collapse),
/// and Verifier RHS-only evaluation — guaranteeing 100% identical constraint equations by construction!
trait LinearSink {
    fn is_rhs_only(&self) -> bool;
    /// Analytic per-block dot of `eq(r[0..4])` (or both halves of `eq(r[0..log_m])`) against `eq_ulin`!
    /// Exploits `<eq(u_lin4), eq(r4)> == eval_eq_point(u_lin4, r4)` — 7x faster than `dot_kb4_kb4(16)`!
    fn predot_eq_halves(&self, r: &[Kb4], n_halves: usize) -> [[Kb4; 3]; 2];
    /// Analytic per-block dot of 4-variable `eq(r4)` against `eq_ulin` (used for `eq_fa`, `eq_unl`).
    fn predot_eq4(&self, r4: &[Kb4; 4]) -> [Kb4; 3];
    /// Precomputed per-block dot of `rg_col[half]` against `eq_ulin` (computed via row-major `rg_row` transpose on Verifier!).
    fn predot_rg_col(&self, half: usize, rg_col: &[Kb4; 16]) -> [Kb4; 3];
    /// Adjust precomputed `dots` for single-entry update `vec[col] += delta` (saves 3 `dot_kb4_kb4` calls!).
    fn adjust_dots_cell(&self, dots: &[Kb4; 3], col: usize, delta: Kb4) -> [Kb4; 3];
    /// Add `scale * vec_c[c]` to block `blk_id` using precomputed `dots`.
    fn add_block_vec_dots(&mut self, blk_id: usize, scale: Kb4, vec_c: &[Kb4; 16], dots: &[Kb4; 3]);
    /// Add `scale * base_vec[c]` (`base_vec ∈ F_p^16`) to block `blk_id`.
    fn add_block_base_vec(&mut self, blk_id: usize, scale: Kb4, base_vec: &[Kb; 16]);
    /// Add `w` to single cell `(blk_id, col)` (`col ∈ 0..16`).
    fn add_cell(&mut self, blk_id: usize, col: usize, w: Kb4);
    /// Add `w` to `(blk_id, col_pos)` and `-w` to `(blk_id, col_neg)` (saves 1 `Kb4::mul` on Verifier!).
    fn add_cell_diff(&mut self, blk_id: usize, col_pos: usize, col_neg: usize, w: Kb4);
    /// Add contiguous zero-padding cells `(blk_start + k, col)` for `k ∈ 0..len` weighted by `lam * lin_chal^k`,
    /// advancing `lam` by `lin_chal^len`! Cuts Section 9d `Kb4::mul`s in HALF on Verifier!
    fn add_col_range_pow(&mut self, blk_start: usize, len: usize, col: usize, lam: &mut Kb4, lin_chal: Kb4);
    /// Add contiguous paired zero-padding cells `(blk_start + k, 14)` and `(blk_start + k, 15)` for `k ∈ 0..len`.
    fn add_col_pair_range_pow(&mut self, blk_start: usize, len: usize, c0: usize, c1: usize, lam: &mut Kb4, lin_chal: Kb4);
    /// Add `w` uniformly to all 16 columns of `blk_id` (exploiting `sum_c eq_u4[c] == 1` on verifier!).
    fn add_block_ones(&mut self, blk_id: usize, w: Kb4);
    /// Add `Kb4` weight `w` to committed `Kb4` mask `M_14[m_idx]`.
    fn add_mask_kb4(&mut self, m_idx: usize, w: Kb4);
    /// Rank-1 helper: add `scale * lane_w[l] * vec_c[c]` using precomputed `dots`.
    fn add_block_rank1_dots(&mut self, blk_start: usize, scale: Kb4, lane_w: &[Kb4], vec_c: &[Kb4; 16], dots: &[Kb4; 3]);
    /// Rank-1 helper for 8-limb digest lanes `0..8` weighted by `scale * gamma_8[j] * vec_c[c]` using precomputed `dots`.
    fn add_digest_rank1_dots(&mut self, blk_start: usize, scale: Kb4, gamma_8: &[Kb4; 8], vec_c: &[Kb4; 16], dots: &[Kb4; 3]);
}

struct RhsOnlySink;
impl LinearSink for RhsOnlySink {
    #[inline(always)] fn is_rhs_only(&self) -> bool { true }
    #[inline(always)] fn predot_eq_halves(&self, _: &[Kb4], _: usize) -> [[Kb4; 3]; 2] { [[Kb4::ZERO; 3]; 2] }
    #[inline(always)] fn predot_eq4(&self, _: &[Kb4; 4]) -> [Kb4; 3] { [Kb4::ZERO; 3] }
    #[inline(always)] fn predot_rg_col(&self, _: usize, _: &[Kb4; 16]) -> [Kb4; 3] { [Kb4::ZERO; 3] }
    #[inline(always)] fn adjust_dots_cell(&self, d: &[Kb4; 3], _: usize, _: Kb4) -> [Kb4; 3] { *d }
    #[inline(always)] fn add_block_vec_dots(&mut self, _: usize, _: Kb4, _: &[Kb4; 16], _: &[Kb4; 3]) {}
    #[inline(always)] fn add_block_base_vec(&mut self, _: usize, _: Kb4, _: &[Kb; 16]) {}
    #[inline(always)] fn add_cell(&mut self, _: usize, _: usize, _: Kb4) {}
    #[inline(always)] fn add_cell_diff(&mut self, _: usize, _: usize, _: usize, _: Kb4) {}
    #[inline(always)] fn add_col_range_pow(&mut self, _: usize, _: usize, _: usize, _: &mut Kb4, _: Kb4) {}
    #[inline(always)] fn add_col_pair_range_pow(&mut self, _: usize, _: usize, _: usize, _: usize, _: &mut Kb4, _: Kb4) {}
    #[inline(always)] fn add_block_ones(&mut self, _: usize, _: Kb4) {}
    #[inline(always)] fn add_mask_kb4(&mut self, _: usize, _: Kb4) {}
    #[inline(always)] fn add_block_rank1_dots(&mut self, _: usize, _: Kb4, _: &[Kb4], _: &[Kb4; 16], _: &[Kb4; 3]) {}
    #[inline(always)] fn add_digest_rank1_dots(&mut self, _: usize, _: Kb4, _: &[Kb4; 8], _: &[Kb4; 16], _: &[Kb4; 3]) {}
}

struct VerifierSink<'a> {
    rw: &'a mut [Kb4],
    mask_w: &'a mut [Kb4],
    eq_ulin: &'a [Kb4], // length `n_blks * 16` (`eq_ulin[b*16 + c] == eq_blk[b] * eq_u4[c]`)
    u_lin4: [Kb4; 4],
    eq_u4: [Kb4; 16],
    eq_blk: [Kb4; 3],
    d0_rg: [Kb4; 2],    // precomputed `<eq_fa[half], rg_row>` = `<eq_u4, rg_col[half]>`!
    n_blks: usize,      // 2 (UNION) or 3 (COMPACT)
    m14_blk_start: usize,
    /// Precomputed `eq_ulin[b*16 + 4*s] + u*... + u^3*...` for every `(b, s)` (`b ∈ 0..3, s ∈ 0..4`)
    mask_eq: [[Kb4; 4]; 3],
}

impl<'a> VerifierSink<'a> {
    fn new(
        rw: &'a mut [Kb4],
        mask_w: &'a mut [Kb4],
        eq_ulin: &'a [Kb4],
        u_lin4: [Kb4; 4],
        eq_u4: [Kb4; 16],
        eq_blk: [Kb4; 3],
        d0_rg: [Kb4; 2],
        n_blks: usize,
        m14_blk_start: usize,
    ) -> Self {
        for m in mask_w.iter_mut() {
            *m = Kb4::ZERO;
        }
        let mut mask_eq = [[Kb4::ZERO; 4]; 3];
        let mut mask_u4 = [Kb4::ZERO; 4];
        for q in 0..4 {
            let off = q * 4;
            let e0 = eq_u4[off];
            let e1 = eq_u4[off + 1].mul_u();
            let e2 = eq_u4[off + 2].mul_u().mul_u();
            let e3 = eq_u4[off + 3].mul_u().mul_u().mul_u();
            mask_u4[q] = e0.add(e1).add(e2).add(e3);
        }
        for b in 0..n_blks {
            for q in 0..4 {
                mask_eq[b][q] = eq_blk[b].mul(mask_u4[q]);
            }
        }
        Self { rw, mask_w, eq_ulin, u_lin4, eq_u4, eq_blk, d0_rg, n_blks, m14_blk_start, mask_eq }
    }

    /// Fold all accumulated `mask_w[0..len]` into `self.rw` row-by-row via `dot_kb4_kb4` (~3x faster than per-mask `Kb4::mul`!).
    #[inline(never)]
    fn finalize_masks(&mut self) {
        let nb = self.n_blks;
        let row_m = nb * 4; // 8 (UNION) or 12 (COMPACT) masks per full row
        let mut meq_flat = [Kb4::ZERO; 12];
        for b in 0..nb {
            for q in 0..4 {
                meq_flat[b * 4 + q] = self.mask_eq[b][q];
            }
        }
        let m_len = self.mask_w.len();
        let (mut r, b0) = div_mod_nblks(self.m14_blk_start, nb);
        let mut pos = b0 * 4;
        let mut m_idx = 0usize;
        // Partial leading row if `m14_blk_start` is not aligned to `n_blks`
        if pos != 0 {
            let take = (row_m - pos).min(m_len);
            self.rw[r] = self.rw[r].add(dot_kb4_kb4(&self.mask_w[0..take], &meq_flat[pos..pos + take]));
            m_idx = take;
            r += 1;
            pos = 0;
        }
        let _ = pos;
        while m_idx + row_m <= m_len {
            self.rw[r] = self.rw[r].add(dot_kb4_kb4(&self.mask_w[m_idx..m_idx + row_m], &meq_flat[..row_m]));
            m_idx += row_m;
            r += 1;
        }
        if m_idx < m_len {
            let rem = m_len - m_idx;
            self.rw[r] = self.rw[r].add(dot_kb4_kb4(&self.mask_w[m_idx..m_len], &meq_flat[..rem]));
        }
    }
}

impl<'a> LinearSink for VerifierSink<'a> {
    #[inline(always)] fn is_rhs_only(&self) -> bool { false }

    #[inline(never)]
    fn predot_eq_halves(&self, r: &[Kb4], n_halves: usize) -> [[Kb4; 3]; 2] {
        let base = eval_eq_point(&self.u_lin4, &r[..4]);
        let mut out = [[Kb4::ZERO; 3]; 2];
        if n_halves == 1 {
            for b in 0..self.n_blks {
                out[0][b] = base.mul(self.eq_blk[b]);
            }
        } else {
            let d1 = base.mul(r[4]);
            let d0 = base.sub(d1);
            for b in 0..self.n_blks {
                out[0][b] = d0.mul(self.eq_blk[b]);
                out[1][b] = d1.mul(self.eq_blk[b]);
            }
        }
        out
    }

    #[inline(never)]
    fn predot_eq4(&self, r4: &[Kb4; 4]) -> [Kb4; 3] {
        let d0 = eval_eq_point(&self.u_lin4, r4);
        let mut out = [Kb4::ZERO; 3];
        for b in 0..self.n_blks {
            out[b] = d0.mul(self.eq_blk[b]);
        }
        out
    }

    #[inline(never)]
    fn predot_rg_col(&self, half: usize, _: &[Kb4; 16]) -> [Kb4; 3] {
        let d0 = self.d0_rg[half];
        let mut out = [Kb4::ZERO; 3];
        for b in 0..self.n_blks {
            out[b] = d0.mul(self.eq_blk[b]);
        }
        out
    }

    #[inline(never)]
    fn adjust_dots_cell(&self, dots: &[Kb4; 3], col: usize, delta: Kb4) -> [Kb4; 3] {
        let mut out = *dots;
        for b in 0..self.n_blks {
            out[b] = out[b].add(delta.mul(self.eq_ulin[b * 16 + col]));
        }
        out
    }

    #[inline(always)]
    fn add_block_vec_dots(&mut self, blk_id: usize, scale: Kb4, _: &[Kb4; 16], dots: &[Kb4; 3]) {
        let (r, b) = div_mod_nblks(blk_id, self.n_blks);
        self.rw[r] = self.rw[r].add(scale.mul(dots[b]));
    }

    #[inline(never)]
    fn add_block_base_vec(&mut self, blk_id: usize, scale: Kb4, base_vec: &[Kb; 16]) {
        let (r, b) = div_mod_nblks(blk_id, self.n_blks);
        let d = dot_kb4_base(&self.eq_u4, base_vec);
        self.rw[r] = self.rw[r].add(scale.mul(self.eq_blk[b]).mul(d));
    }

    #[inline(always)]
    fn add_cell(&mut self, blk_id: usize, col: usize, w: Kb4) {
        let (r, b) = div_mod_nblks(blk_id, self.n_blks);
        self.rw[r] = self.rw[r].add(w.mul(self.eq_ulin[b * 16 + col]));
    }

    #[inline(always)]
    fn add_cell_diff(&mut self, blk_id: usize, col_pos: usize, col_neg: usize, w: Kb4) {
        let (r, b) = div_mod_nblks(blk_id, self.n_blks);
        let diff = self.eq_ulin[b * 16 + col_pos].sub(self.eq_ulin[b * 16 + col_neg]);
        self.rw[r] = self.rw[r].add(w.mul(diff));
    }

    #[inline(never)]
    fn add_col_range_pow(&mut self, blk_start: usize, len: usize, col: usize, lam: &mut Kb4, lin_chal: Kb4) {
        // Step each block slot `b ∈ 0..n_blks` directly by `lin_chal^n_blks`:
        // ONLY 1 `Kb4::mul` per lane instead of 2 (`next_lam` + `lam * eq_ulin`)!
        let nb = self.n_blks;
        let step_nb = if nb == 2 { lin_chal.square() } else { lin_chal.cube() };
        let (mut r, mut b) = div_mod_nblks(blk_start, nb);
        let mut cur_eq = [Kb4::ZERO; 3];
        let mut cur_lam = *lam;
        let init = len.min(nb);
        for _ in 0..init {
            let v = cur_lam.mul(self.eq_ulin[b * 16 + col]);
            self.rw[r] = self.rw[r].add(v);
            cur_eq[b] = v;
            cur_lam = cur_lam.mul(lin_chal);
            b += 1;
            if b == nb {
                b = 0;
                r += 1;
            }
        }
        // Advance `lam` to `lam * lin_chal^len` in O(log len) if `len > nb`
        if len > nb {
            let mut rem = len - nb;
            let mut base = lin_chal;
            while rem > 0 {
                if (rem & 1) != 0 {
                    cur_lam = cur_lam.mul(base);
                }
                base = base.square();
                rem >>= 1;
            }
            for _ in nb..len {
                let v = cur_eq[b].mul(step_nb);
                cur_eq[b] = v;
                self.rw[r] = self.rw[r].add(v);
                b += 1;
                if b == nb {
                    b = 0;
                    r += 1;
                }
            }
        }
        *lam = cur_lam;
    }

    #[inline(never)]
    fn add_col_pair_range_pow(&mut self, blk_start: usize, len: usize, c0: usize, c1: usize, lam: &mut Kb4, lin_chal: Kb4) {
        // For each lane `k`, `(blk_start + k, c0)` gets `lam_0 * c^{2k}` and `(blk_start + k, c1)` gets `lam_0 * c^{2k+1}`!
        // Combine into `pair_eq[b] = eq[b*16 + c0] + lin_chal * eq[b*16 + c1]`, then step by `lin_chal^{2 * n_blks}`!
        // Cuts `4` `Kb4::mul`s per lane down to **1** `Kb4::mul` per lane (4x faster on 2-in half 1!!)!
        let nb = self.n_blks;
        let c2 = lin_chal.square();
        let step = if nb == 2 { c2.square() } else { c2.cube() };
        let mut pair_eq = [Kb4::ZERO; 3];
        for b in 0..nb {
            pair_eq[b] = self.eq_ulin[b * 16 + c0].add(lin_chal.mul(self.eq_ulin[b * 16 + c1]));
        }
        let (mut r, mut b) = div_mod_nblks(blk_start, nb);
        let mut cur_eq = [Kb4::ZERO; 3];
        let mut cur_lam = *lam;
        let init = len.min(nb);
        for _ in 0..init {
            let v = cur_lam.mul(pair_eq[b]);
            self.rw[r] = self.rw[r].add(v);
            cur_eq[b] = v;
            cur_lam = cur_lam.mul(c2);
            b += 1;
            if b == nb {
                b = 0;
                r += 1;
            }
        }
        if len > nb {
            let mut rem = len - nb;
            let mut base = c2;
            while rem > 0 {
                if (rem & 1) != 0 {
                    cur_lam = cur_lam.mul(base);
                }
                base = base.square();
                rem >>= 1;
            }
            for _ in nb..len {
                let v = cur_eq[b].mul(step);
                cur_eq[b] = v;
                self.rw[r] = self.rw[r].add(v);
                b += 1;
                if b == nb {
                    b = 0;
                    r += 1;
                }
            }
        }
        *lam = cur_lam;
    }

    #[inline(always)]
    fn add_block_ones(&mut self, blk_id: usize, w: Kb4) {
        let (r, b) = div_mod_nblks(blk_id, self.n_blks);
        // Exact: `sum_{c=0..15} eq_ulin[b*16 + c] == eq_blk[b] * sum(eq_u4) == eq_blk[b]`!
        self.rw[r] = self.rw[r].add(w.mul(self.eq_blk[b]));
    }

    #[inline(always)]
    fn add_mask_kb4(&mut self, m_idx: usize, w: Kb4) {
        self.mask_w[m_idx] = self.mask_w[m_idx].add(w);
    }

    #[inline(never)]
    fn add_block_rank1_dots(&mut self, blk_start: usize, scale: Kb4, lane_w: &[Kb4], _: &[Kb4; 16], dots: &[Kb4; 3]) {
        let nb = self.n_blks;
        let mut sdots = [Kb4::ZERO; 3];
        for b in 0..nb {
            sdots[b] = scale.mul(dots[b]);
        }
        let (mut r, mut b) = div_mod_nblks(blk_start, nb);
        let n = lane_w.len();
        let mut i = 0usize;
        while i < n && b != 0 {
            let lw = lane_w[i];
            if lw != Kb4::ZERO {
                self.rw[r] = self.rw[r].add(lw.mul(sdots[b]));
            }
            i += 1;
            b += 1;
            if b == nb {
                b = 0;
                r += 1;
            }
        }
        while i + nb <= n {
            self.rw[r] = self.rw[r].add(dot_kb4_kb4(&lane_w[i..i + nb], &sdots[..nb]));
            i += nb;
            r += 1;
        }
        while i < n {
            let lw = lane_w[i];
            if lw != Kb4::ZERO {
                self.rw[r] = self.rw[r].add(lw.mul(sdots[b]));
            }
            i += 1;
            b += 1;
        }
    }

    #[inline(never)]
    fn add_digest_rank1_dots(&mut self, blk_start: usize, scale: Kb4, gamma_8: &[Kb4; 8], vec_c: &[Kb4; 16], dots: &[Kb4; 3]) {
        self.add_block_rank1_dots(blk_start, scale, gamma_8, vec_c, dots);
    }
}

#[cfg(feature = "prover")]
struct ProverSink<'a> {
    a_mat: &'a mut [Kb4], // `w_rows × data_cols` row-major
    data_cols: usize,
    n_blks: usize,
    m14_blk_start: usize,
}

#[cfg(feature = "prover")]
impl<'a> ProverSink<'a> {
    #[inline]
    fn add_block_vec_inner(&mut self, blk_id: usize, scale: Kb4, vec_c: &[Kb4; 16]) {
        let r = blk_id / self.n_blks;
        let off = r * self.data_cols + (blk_id % self.n_blks) * 16;
        for c in 0..16 {
            if vec_c[c] != Kb4::ZERO {
                self.a_mat[off + c] = self.a_mat[off + c].add(scale.mul(vec_c[c]));
            }
        }
    }
}

#[cfg(feature = "prover")]
impl<'a> LinearSink for ProverSink<'a> {
    #[inline(always)] fn is_rhs_only(&self) -> bool { false }
    #[inline(always)] fn predot_eq_halves(&self, _: &[Kb4], _: usize) -> [[Kb4; 3]; 2] { [[Kb4::ZERO; 3]; 2] }
    #[inline(always)] fn predot_eq4(&self, _: &[Kb4; 4]) -> [Kb4; 3] { [Kb4::ZERO; 3] }
    #[inline(always)] fn predot_rg_col(&self, _: usize, _: &[Kb4; 16]) -> [Kb4; 3] { [Kb4::ZERO; 3] }
    #[inline(always)] fn adjust_dots_cell(&self, d: &[Kb4; 3], _: usize, _: Kb4) -> [Kb4; 3] { *d }

    #[inline]
    fn add_block_vec_dots(&mut self, blk_id: usize, scale: Kb4, vec_c: &[Kb4; 16], _: &[Kb4; 3]) {
        self.add_block_vec_inner(blk_id, scale, vec_c);
    }

    #[inline]
    fn add_block_base_vec(&mut self, blk_id: usize, scale: Kb4, base_vec: &[Kb; 16]) {
        let r = blk_id / self.n_blks;
        let off = r * self.data_cols + (blk_id % self.n_blks) * 16;
        for c in 0..16 {
            if base_vec[c] != Kb::ZERO {
                self.a_mat[off + c] = self.a_mat[off + c].add(scale.scale(base_vec[c]));
            }
        }
    }

    #[inline(always)]
    fn add_cell(&mut self, blk_id: usize, col: usize, w: Kb4) {
        let r = blk_id / self.n_blks;
        let off = r * self.data_cols + (blk_id % self.n_blks) * 16 + col;
        self.a_mat[off] = self.a_mat[off].add(w);
    }

    #[inline(always)]
    fn add_cell_diff(&mut self, blk_id: usize, col_pos: usize, col_neg: usize, w: Kb4) {
        self.add_cell(blk_id, col_pos, w);
        self.add_cell(blk_id, col_neg, w.neg());
    }

    #[inline]
    fn add_col_range_pow(&mut self, blk_start: usize, len: usize, col: usize, lam: &mut Kb4, lin_chal: Kb4) {
        for k in 0..len {
            let w = *lam;
            *lam = w.mul(lin_chal);
            self.add_cell(blk_start + k, col, w);
        }
    }

    #[inline]
    fn add_col_pair_range_pow(&mut self, blk_start: usize, len: usize, c0: usize, c1: usize, lam: &mut Kb4, lin_chal: Kb4) {
        for k in 0..len {
            let w1 = *lam;
            *lam = w1.mul(lin_chal);
            let w2 = *lam;
            *lam = w2.mul(lin_chal);
            self.add_cell(blk_start + k, c0, w1);
            self.add_cell(blk_start + k, c1, w2);
        }
    }

    #[inline]
    fn add_block_ones(&mut self, blk_id: usize, w: Kb4) {
        let r = blk_id / self.n_blks;
        let off = r * self.data_cols + (blk_id % self.n_blks) * 16;
        for c in 0..16 {
            self.a_mat[off + c] = self.a_mat[off + c].add(w);
        }
    }

    #[inline(always)]
    fn add_mask_kb4(&mut self, m_idx: usize, w: Kb4) {
        let blk_id = self.m14_blk_start + (m_idx >> 2);
        let q = m_idx & 3;
        let r = blk_id / self.n_blks;
        let off = r * self.data_cols + (blk_id % self.n_blks) * 16 + q * 4;
        let wu1 = w.mul_u();
        let wu2 = wu1.mul_u();
        let wu3 = wu2.mul_u();
        self.a_mat[off] = self.a_mat[off].add(w);
        self.a_mat[off + 1] = self.a_mat[off + 1].add(wu1);
        self.a_mat[off + 2] = self.a_mat[off + 2].add(wu2);
        self.a_mat[off + 3] = self.a_mat[off + 3].add(wu3);
    }

    #[inline]
    fn add_block_rank1_dots(&mut self, blk_start: usize, scale: Kb4, lane_w: &[Kb4], vec_c: &[Kb4; 16], _: &[Kb4; 3]) {
        for (l, &lw) in lane_w.iter().enumerate() {
            if lw != Kb4::ZERO {
                self.add_block_vec_inner(blk_start + l, scale.mul(lw), vec_c);
            }
        }
    }

    #[inline]
    fn add_digest_rank1_dots(&mut self, blk_start: usize, scale: Kb4, gamma_8: &[Kb4; 8], vec_c: &[Kb4; 16], _: &[Kb4; 3]) {
        for j in 0..8 {
            self.add_block_vec_inner(blk_start + j, scale.mul(gamma_8[j]), vec_c);
        }
    }
}

/// Bundle of all Stage 1–4 claims & challenges fed into Stage 5 (`LinFold`).
struct LinearInputs<'a> {
    pub_in: &'a AudrenPublicInputs<'a>,
    n_halves: usize,
    gamma_8: &'a [Kb4; 8],
    gamma_pos: Kb4,
    gamma_h: Kb4,
    // Step A
    q_h: &'a [Kb4],           // length log_m
    eq_qh: &'a [Kb4],         // length m_hashes
    rho_r: [Kb4; 4],
    w_l_246: &'a [Kb4; P2_T],
    c_u1: &'a [Kb4; P2_RP],
    const_rc: Kb4,
    claim_step_a_m: Kb4,
    u_a: &'a [Kb4],           // length log_m + 6
    eq_uha: &'a [Kb4],        // length m_hashes
    eq_ura: [Kb4; 8],
    eq_uba: [Kb4; 8],
    eq_ja: [Kb4; 4],
    ga_eval_target: Kb4,      // v_claim_A / v_eq_g_A - real_at_u_A
    s_a_tilde: [Kb4; 4],
    val_part_m: Kb4,
    // Step B
    claim_step_b_m: Kb4,
    u_b: &'a [Kb4],           // length log_m + 5
    eq_uhb: &'a [Kb4],        // length m_hashes
    eq_urb: [Kb4; 4],
    eq_ubb: [Kb4; 8],
    eq_jb: [Kb4; 4],
    gb_eval_target: Kb4,
    s_b_tilde: [Kb4; 4],
    // Forest
    claim_forest_m: [Kb4; 2],
    u_fa: [[Kb4; 4]; 2],
    eq_fa: &'a [[Kb4; 16]; 2],
    rg_col: &'a [[Kb4; 16]; 2],
    gf_eval_target: [Kb4; 2],
    vr_tilde: [Kb4; 2],
    vg_tilde: [Kb4; 2],
    // NonLin
    claim_nl_m: Kb4,
    u_nl: [Kb4; 4],
    eq_unl: &'a [Kb4; 16],
    gnl_eval_target: Kb4,
    nl_h_evals: [[Kb4; 12]; 2],
    nl_tr_evals: [Kb4; 4],
    // Batching scalar
    lin_chal: Kb4,
}

/// Emit ALL linear constraints (Stages 1–4 claims + masks + Poseidon2/Merkle/Balance/Asset wiring)
/// into `sink` and return exact `rhs_lin`. Identical for Prover and Verifier by construction!
#[inline(never)]
fn emit_all_linear_constraints<S: LinearSink>(li: &LinearInputs<'_>, sink: &mut S) -> Kb4 {
    let n_halves = li.n_halves;
    let log_m = if n_halves == 1 { 4 } else { 5 };
    let ml = mask_layout(n_halves);
    let mut rhs = Kb4::ZERO;
    let mut lam = Kb4::ONE;
    let next_lam = |l: &mut Kb4| -> Kb4 {
        let cur = *l;
        *l = cur.mul(li.lin_chal);
        cur
    };

    // Helper: slice `eq[half*16 .. half*16 + 16]` as `[Kb4; 16]`
    let slice16 = |s: &[Kb4], half: usize| -> [Kb4; 16] {
        let mut a = [Kb4::ZERO; 16];
        a.copy_from_slice(&s[half * 16..half * 16 + 16]);
        a
    };

    let degs_a_1 = [6usize, 3, 3, 3, 4, 4, 4, 4, 4, 4];
    let degs_a_2 = [6usize, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4];
    let degs_a: &[usize] = if n_halves == 1 { &degs_a_1 } else { &degs_a_2 };

    let degs_b_1 = [6usize, 3, 3, 3, 3, 3, 4, 4, 4];
    let degs_b_2 = [6usize, 3, 3, 3, 3, 3, 3, 4, 4, 4];
    let degs_b: &[usize] = if n_halves == 1 { &degs_b_1 } else { &degs_b_2 };

    let degs_f = [4usize, 2, 2, 2];
    let degs_nl = [9usize, 5, 5, 5];

    // =========================================================================
    // 1. STEP A TOP CLAIM (binds committed `D10[half][0..8]` directly!):
    //   rho_0*<S_2> + rho_1*(<S_4> - <c_u1, W_part> - const_rc) + rho_2*<S_6>
    //   + rho_3*(pub_out_fixed + sum_h eq_qh[10]*<gamma_8, D10[half]>
    //            - (claim_nl_m - sum G_NL) - <W_in[0..8]> + sum_half eq_qh[11]*<W_in[12][0..8]>)
    //   + sum G_A == claim_step_a_m
    // =========================================================================
    {
        let w = next_lam(&mut lam);
        // Fixed public output RHS inside rho_3
        let mut pub_out_fixed = Kb4::ZERO;
        for half in 0..n_halves {
            let nf = if half == 0 { &li.pub_in.nf1 } else { &li.pub_in.nf2 };
            pub_out_fixed = pub_out_fixed.add(li.eq_qh[half * 16 + 13].mul(dot_kb4_base(li.gamma_8, nf)));
        }
        pub_out_fixed = pub_out_fixed
            .add(li.eq_qh[14].mul(dot_kb4_base(li.gamma_8, &li.pub_in.cm_chg)))
            .add(li.eq_qh[15].mul(dot_kb4_base(li.gamma_8, &li.pub_in.cm_bob)));
        if n_halves == 2 {
            let zn_g = dot_kb4_base(li.gamma_8, &ZERO_NOTE_DIGEST);
            pub_out_fixed = pub_out_fixed.add(li.eq_qh[30].mul(zn_g)).add(li.eq_qh[31].mul(zn_g));
        }
        let target = li.claim_step_a_m
            .add(li.rho_r[1].mul(li.const_rc))
            .sub(li.rho_r[3].mul(pub_out_fixed.sub(li.claim_nl_m)));
        rhs = rhs.add(w.mul(target));

        if !sink.is_rhs_only() {
            let w_r0 = w.mul(li.rho_r[0]);
            let w_r1 = w.mul(li.rho_r[1]);
            let w_r2 = w.mul(li.rho_r[2]);
            let w_r3 = w.mul(li.rho_r[3]);
            let dots_qh_all = sink.predot_eq_halves(li.q_h, n_halves);
            for half in 0..n_halves {
                let hbase = half * HALF0_BLOCKS;
                let eq_h = slice16(li.eq_qh, half);
                let dots_h = dots_qh_all[half];
                sink.add_block_rank1_dots(hbase + BLK_S2, w_r0, li.w_l_246, &eq_h, &dots_h);
                sink.add_block_rank1_dots(hbase + BLK_S4, w_r1, li.w_l_246, &eq_h, &dots_h);
                sink.add_block_rank1_dots(hbase + BLK_S6, w_r2, li.w_l_246, &eq_h, &dots_h);
                sink.add_block_rank1_dots(hbase + BLK_WPART, w_r1.neg(), li.c_u1, &eq_h, &dots_h);
                // -rho_3 * sum_{h=0..15} eq_qh[h]*<gamma_8, W_in[h]> + rho_3 * eq_qh[11]*<gamma_8, W_in[12]>
                let mut eq_win = eq_h;
                eq_win[12] = eq_win[12].sub(eq_h[11]);
                let dots_win = sink.adjust_dots_cell(&dots_h, 12, eq_h[11].neg());
                sink.add_digest_rank1_dots(hbase + BLK_WIN, w_r3.neg(), li.gamma_8, &eq_win, &dots_win);
                // +rho_3 * eq_qh[10] * <gamma_8, D10[half]> (committed level-10 digest, ZERO slack!)
                let w_d10 = w_r3.mul(eq_h[10]);
                for l in 0..8 {
                    let (dblk, dcol) = d10_cell(n_halves, half, l);
                    sink.add_cell(dblk, dcol, w_d10.mul(li.gamma_8[l]));
                }
            }
            // +rho_3 * sum G_NL
            emit_libra_sum(sink, ml.gnl_off, 4, 0, &degs_nl, &[], w_r3);
            // +sum G_A
            emit_libra_sum(sink, ml.ga_off, log_m + 6, log_m, degs_a, li.q_h, w);
        }
    }

    // =========================================================================
    // 2. STEP A FINAL `G_A(u_A)` CHECK
    // =========================================================================
    {
        let w = next_lam(&mut lam);
        rhs = rhs.add(w.mul(li.ga_eval_target));
        if !sink.is_rhs_only() {
            emit_libra_eval(sink, ml.ga_off, log_m + 6, degs_a, li.u_a, w);
        }
    }

    // =========================================================================
    // 3. STEP A `val_part_m = eq_ura[4] * W_part(u_h_A, u_b_A, r_j_A) + m_part`
    // =========================================================================
    {
        let w = next_lam(&mut lam);
        rhs = rhs.add(w.mul(li.val_part_m));
        if !sink.is_rhs_only() {
            let mut wp_eval = [Kb4::ZERO; P2_RP];
            for p in 0..P2_RP {
                wp_eval[p] = li.eq_uba[p >> 2].mul(li.eq_ja[p & 3]);
            }
            let s = w.mul(li.eq_ura[4]);
            let dots_uha_all = sink.predot_eq_halves(&li.u_a[..log_m], n_halves);
            for half in 0..n_halves {
                let eq_h = slice16(li.eq_uha, half);
                sink.add_block_rank1_dots(half * HALF0_BLOCKS + BLK_WPART, s, &wp_eval, &eq_h, &dots_uha_all[half]);
            }
            sink.add_mask_kb4(ml.mpart_off, w);
        }
    }

    // =========================================================================
    // 4. STEP B CLAIM LINK:
    //   sum G_B - u_a0*(1-u_a0)*sum_j eq_ja[j]*z_A[j] + m_part
    //   == claim_step_b_m - (sum_j eq_ja[j]*s_A_tilde[j] - val_part_m)
    // =========================================================================
    {
        let w = next_lam(&mut lam);
        let mut sa_dot = Kb4::ZERO;
        for j in 0..4 {
            sa_dot = sa_dot.add(li.eq_ja[j].mul(li.s_a_tilde[j]));
        }
        let target = li.claim_step_b_m.sub(sa_dot.sub(li.val_part_m));
        rhs = rhs.add(w.mul(target));
        if !sink.is_rhs_only() {
            let mut r_g_b = [Kb4::ZERO; 7];
            r_g_b[..log_m].copy_from_slice(&li.u_a[..log_m]);
            r_g_b[log_m] = li.u_a[log_m];
            r_g_b[log_m + 1] = li.u_a[log_m + 1];
            emit_libra_sum(sink, ml.gb_off, log_m + 5, log_m + 2, degs_b, &r_g_b[..log_m + 2], w);
            let u0z = li.u_a[0].mul(Kb4::ONE.sub(li.u_a[0]));
            let neg_wu0 = w.mul(u0z).neg();
            for j in 0..4 {
                sink.add_mask_kb4(ml.za_off + j, neg_wu0.mul(li.eq_ja[j]));
            }
            sink.add_mask_kb4(ml.mpart_off, w);
        }
    }

    // =========================================================================
    // 5. STEP B FINAL `G_B(u_B)` CHECK
    // =========================================================================
    {
        let w = next_lam(&mut lam);
        rhs = rhs.add(w.mul(li.gb_eval_target));
        if !sink.is_rhs_only() {
            emit_libra_eval(sink, ml.gb_off, log_m + 5, degs_b, li.u_b, w);
        }
    }

    // =========================================================================
    // 6. STEP B BOTTOM EVAL:
    //   sum_j eq_jb[j] * s_B_tilde[j]
    //   == eq_urb[0]*(M_ext W_in)(u_hB, u_bB, r_jB) + eq_urb[1]*S_2(...) + eq_urb[2]*S_4(...) + eq_urb[3]*S_6(...)
    //      + u_b0*(1-u_b0)*sum_j eq_jb[j]*z_B[j]
    // =========================================================================
    {
        let w = next_lam(&mut lam);
        let mut sb_dot = Kb4::ZERO;
        for j in 0..4 {
            sb_dot = sb_dot.add(li.eq_jb[j].mul(li.s_b_tilde[j]));
        }
        rhs = rhs.add(w.mul(sb_dot));
        if !sink.is_rhs_only() {
            let mut wl_base = [Kb4::ZERO; P2_T];
            for b in 0..8 {
                for j in 0..4 {
                    wl_base[b * 4 + j] = li.eq_ubb[b].mul(li.eq_jb[j]);
                }
            }
            let s0 = w.mul(li.eq_urb[0]);
            let s1 = w.mul(li.eq_urb[1]);
            let s2 = w.mul(li.eq_urb[2]);
            let s3 = w.mul(li.eq_urb[3]);
            let dots_uhb = sink.predot_eq_halves(&li.u_b[..log_m], n_halves);
            for half in 0..n_halves {
                let hbase = half * HALF0_BLOCKS;
                let eq_h = slice16(li.eq_uhb, half);
                sink.add_block_rank1_dots(hbase + BLK_S2, s1, &wl_base, &eq_h, &dots_uhb[half]);
                sink.add_block_rank1_dots(hbase + BLK_S4, s2, &wl_base, &eq_h, &dots_uhb[half]);
                sink.add_block_rank1_dots(hbase + BLK_S6, s3, &wl_base, &eq_h, &dots_uhb[half]);
            }
            apply_m_ext_transpose_kb4(&mut wl_base);
            for half in 0..n_halves {
                let hbase = half * HALF0_BLOCKS;
                let eq_h = slice16(li.eq_uhb, half);
                sink.add_block_rank1_dots(hbase + BLK_WIN, s0, &wl_base, &eq_h, &dots_uhb[half]);
            }
            let u0z = li.u_b[0].mul(Kb4::ONE.sub(li.u_b[0]));
            let wu0 = w.mul(u0z);
            for j in 0..4 {
                sink.add_mask_kb4(ml.zb_off + j, wu0.mul(li.eq_jb[j]));
            }
        }
    }

    // =========================================================================
    // 7. FOREST PER-HALF CHECKS:
    //   - G_F(u_fa) == gf_eval_target
    //   - frow(u_fa) + u_fa0*(1-u_fa0)*z_fr == vr_tilde
    //   - <rg_col, fcol> + u_fa0*(1-u_fa0)*z_fc == vg_tilde
    //   - sum frow == 1, sum fcol == 1, act_prev[0] == 1
    // =========================================================================
    for half in 0..n_halves {
        let w0 = next_lam(&mut lam);
        let w1 = next_lam(&mut lam);
        let w2 = next_lam(&mut lam);
        let w3 = next_lam(&mut lam);
        let w4 = next_lam(&mut lam);
        let w5 = next_lam(&mut lam);
        rhs = rhs
            .add(w0.mul(li.gf_eval_target[half]))
            .add(w1.mul(li.vr_tilde[half]))
            .add(w2.mul(li.vg_tilde[half]))
            .add(w3)
            .add(w4)
            .add(w5);
        if !sink.is_rhs_only() {
            let hbase = half * HALF0_BLOCKS;
            emit_libra_eval(sink, ml.gf_off[half], 4, &degs_f, &li.u_fa[half], w0);
            let u0z = li.u_fa[half][0].mul(Kb4::ONE.sub(li.u_fa[half][0]));
            let dots_fa = sink.predot_eq4(&li.u_fa[half]);
            let dots_rg = sink.predot_rg_col(half, &li.rg_col[half]);
            sink.add_block_vec_dots(hbase + BLK_FROW, w1, &li.eq_fa[half], &dots_fa);
            sink.add_mask_kb4(ml.zf_off[half], w1.mul(u0z));
            sink.add_block_vec_dots(hbase + BLK_FCOL, w2, &li.rg_col[half], &dots_rg);
            sink.add_mask_kb4(ml.zf_off[half] + 1, w2.mul(u0z));
            sink.add_block_ones(hbase + BLK_FROW, w3);
            sink.add_block_ones(hbase + BLK_FCOL, w4);
            sink.add_cell(hbase + BLK_ACT_PREV, 0, w5);
        }
    }

    // =========================================================================
    // 8. NONLIN CHECKS + REDUNDANT-FOREST PEAK/POS/HEIGHT LINK:
    //   - G_NL(u_nl) == gnl_eval_target
    //   - c0..c3, b0, b1, fr, fc, act, act_prev masked evals
    //   - pr_tilde == (claim_forest_m - sum G_F) - gamma_pos*(W_in[16,13] - local_path)
    //                 - gamma_h*(sum act[0..11]) + u_nl0*(1-u_nl0)*z_pr
    //   (h10_tilde is already uniquely bound inside Step A TOP CLAIM!)
    // =========================================================================
    {
        let w = next_lam(&mut lam);
        rhs = rhs.add(w.mul(li.gnl_eval_target));
        if !sink.is_rhs_only() {
            emit_libra_eval(sink, ml.gnl_off, 4, &degs_nl, &li.u_nl, w);
        }
    }
    {
        let u0z = li.u_nl[0].mul(Kb4::ONE.sub(li.u_nl[0]));
        let dots_unl = if !sink.is_rhs_only() { sink.predot_eq4(&li.u_nl) } else { [Kb4::ZERO; 3] };
        let mut zk = 0usize;
        for half in 0..n_halves {
            let hbase = half * HALF0_BLOCKS;
            for ch in 0..4 {
                let w = next_lam(&mut lam);
                rhs = rhs.add(w.mul(li.nl_h_evals[half][ch]));
                if !sink.is_rhs_only() {
                    sink.add_digest_rank1_dots(hbase + BLK_WIN + ch * 8, w, li.gamma_8, li.eq_unl, &dots_unl);
                    sink.add_mask_kb4(ml.znl_off + zk, w.mul(u0z));
                }
                zk += 1;
            }
            for (ri, &blk) in [BLK_B0, BLK_B1, BLK_FROW, BLK_FCOL, BLK_ACT, BLK_ACT_PREV].iter().enumerate() {
                let w = next_lam(&mut lam);
                rhs = rhs.add(w.mul(li.nl_h_evals[half][4 + ri]));
                if !sink.is_rhs_only() {
                    sink.add_block_vec_dots(hbase + blk, w, li.eq_unl, &dots_unl);
                    sink.add_mask_kb4(ml.znl_off + zk, w.mul(u0z));
                }
                zk += 1;
            }
            // q = 10 (`pr_tilde`): exact Redundant-Forest link binding `(peak_root_g, global_pos, height)`!
            {
                let w = next_lam(&mut lam);
                rhs = rhs.add(w.mul(li.nl_h_evals[half][10].sub(li.claim_forest_m[half])));
                if !sink.is_rhs_only() {
                    emit_libra_sum(sink, ml.gf_off[half], 4, 0, &degs_f, &[], w.neg());
                    let w_pos = w.mul(li.gamma_pos);
                    sink.add_cell(hbase + BLK_WIN + 16, 13, w_pos.neg());
                    sink.add_block_base_vec(hbase + BLK_B0, w_pos, &POW4_11_VEC);
                    sink.add_block_base_vec(hbase + BLK_B1, w_pos.add(w_pos), &POW4_11_VEC);
                    sink.add_block_base_vec(hbase + BLK_ACT, w.mul(li.gamma_h).neg(), &ONES_11_VEC);
                    sink.add_mask_kb4(ml.znl_off + zk, w.mul(u0z));
                }
                zk += 1;
            }
            // q = 11 (`h10_tilde`): binds `nl_h_evals[half][11] == <gamma_8, D10[half]> + u0z * z_h10`!
            {
                let w = next_lam(&mut lam);
                rhs = rhs.add(w.mul(li.nl_h_evals[half][11]));
                if !sink.is_rhs_only() {
                    for l in 0..8 {
                        let (dblk, dcol) = d10_cell(n_halves, half, l);
                        sink.add_cell(dblk, dcol, w.mul(li.gamma_8[l]));
                    }
                    sink.add_mask_kb4(ml.znl_off + zk, w.mul(u0z));
                }
                zk += 1;
            }
        }
        for t in 0..4 {
            let w = next_lam(&mut lam);
            rhs = rhs.add(w.mul(li.nl_tr_evals[t]));
            if !sink.is_rhs_only() {
                sink.add_block_vec_dots(BLK_TR_CLO + t, w, li.eq_unl, &dots_unl);
                sink.add_mask_kb4(ml.znl_off + zk, w.mul(u0z));
            }
            zk += 1;
        }
    }

    // =========================================================================
    // 9. WIRING, ACT_PREV SHIFT, PADDING, RANGE, BALANCE, MULTI-ASSET
    // =========================================================================
    if !sink.is_rhs_only() {
        for half in 0..n_halves {
            let hbase = half * HALF0_BLOCKS;
            // 9a. Viewing/nullifier key `nk` copied from col 11 (lanes 8..16) to col 13 (lanes 0..8):
            //     `pk = H_PK(spend_sk[0..8], nk[8..16], 0..0)` and `nf = H_NF(nk[0..8], rho[8..16], global_pos)`.
            //     Splits watch-only viewing/nullifier authority (`nk`) from cold spend authority (`spend_sk`) at 0 extra hashes!
            for j in 0..8 {
                let w = next_lam(&mut lam);
                sink.add_cell(hbase + BLK_WIN + 8 + j, 11, w);
                sink.add_cell(hbase + BLK_WIN + j, 13, w.neg());
            }
            // 9b. rho copied from col 12 to col 13 (lanes 8..16)
            for j in 0..8 {
                let w = next_lam(&mut lam);
                sink.add_cell_diff(hbase + BLK_WIN + 8 + j, 12, 13, w);
            }
            // 9c. `act_prev[k] == act[k - 1]` (`k = 1..=10`), `act[11..16] == 0`, `act_prev[11..16] == 0`
            for k in 1..MERKLE_DEPTH_4ARY {
                let w = next_lam(&mut lam);
                sink.add_cell(hbase + BLK_ACT_PREV, k, w);
                sink.add_cell(hbase + BLK_ACT, k - 1, w.neg());
            }
            for c in MERKLE_DEPTH_4ARY..16 {
                let w1 = next_lam(&mut lam);
                sink.add_cell(hbase + BLK_ACT, c, w1);
                let w2 = next_lam(&mut lam);
                sink.add_cell(hbase + BLK_ACT_PREV, c, w2);
            }
            // 9d. Zero-padding on col 11 (lanes 16..32), col 12 (21..32), col 13 (17..32), cols 14..15
            sink.add_col_range_pow(hbase + BLK_WIN + 16, 16, 11, &mut lam, li.lin_chal);
            sink.add_col_range_pow(hbase + BLK_WIN + 21, 11, 12, &mut lam, li.lin_chal);
            sink.add_col_range_pow(hbase + BLK_WIN + 17, 15, 13, &mut lam, li.lin_chal);
            let pad_start_14 = if half == 0 { 21 } else { 0 };
            sink.add_col_pair_range_pow(hbase + BLK_WIN + pad_start_14, 32 - pad_start_14, 14, 15, &mut lam, li.lin_chal);
            let b0_zstart = if half == 0 { 11 } else { 13 };
            for c in b0_zstart..16 {
                let w = next_lam(&mut lam);
                sink.add_cell(hbase + BLK_B0, c, w);
            }
            let b1_zstart = if half == 0 { 15 } else { 11 };
            for c in b1_zstart..16 {
                let w = next_lam(&mut lam);
                sink.add_cell(hbase + BLK_B1, c, w);
            }
        }

        // 10. Full 64-bit base-4 range reconstruction (`v0: 22b, v1: 22b, v2: 20b` for `chg` and `bob`)
        for (blk_lo, blk_hi, note_col) in [
            (BLK_TR_CLO, BLK_TR_CHI, 14usize),
            (BLK_TR_BLO, BLK_TR_BHI, 15usize),
        ] {
            let w0 = next_lam(&mut lam);
            sink.add_cell(BLK_WIN + 16, note_col, w0);
            sink.add_block_base_vec(blk_lo, w0.neg(), &POW4_11_VEC);

            let w1 = next_lam(&mut lam);
            sink.add_cell(BLK_WIN + 17, note_col, w1);
            sink.add_block_base_vec(blk_lo, w1.neg(), &POW4_V1_LO_VEC);
            sink.add_block_base_vec(blk_hi, w1.neg(), &POW4_V1_HI_VEC);

            let w2 = next_lam(&mut lam);
            sink.add_cell(BLK_WIN + 18, note_col, w2);
            sink.add_block_base_vec(blk_hi, w2.neg(), &POW4_V2_VEC);
        }

        // 11. Conditional output zeroing (3 limbs: `v0, v1, v2` at lanes `16..19`)
        if !li.pub_in.has_chg {
            for lane in 16..19 {
                let w = next_lam(&mut lam);
                sink.add_cell(BLK_WIN + lane, 14, w);
            }
        }
        if !li.pub_in.has_bob {
            for lane in 16..19 {
                let w = next_lam(&mut lam);
                sink.add_cell(BLK_WIN + lane, 15, w);
            }
        }

        // 12. Full 64-bit integer balance conservation (exact base-2^22 3-limb carry chain over Z!)
        let (pub_v0, pub_v1, pub_v2) = amount_to_limbs(li.pub_in.pub_total);
        let w_v0 = next_lam(&mut lam);
        let w_v1 = next_lam(&mut lam);
        let w_v2 = next_lam(&mut lam);
        rhs = rhs
            .sub(w_v0.scale(pub_v0))
            .sub(w_v1.scale(pub_v1))
            .sub(w_v2.scale(pub_v2));
        let b22 = Kb(BASE_2_22 as u32);
        // Limb 0: chg_v0 + bob_v0 + pub_v0 - 2^22*(c0_a + c0_b) - in1_v0 - in2_v0 + 2^22*c0_in == 0
        sink.add_cell(BLK_WIN + 16, 14, w_v0);
        sink.add_cell(BLK_WIN + 16, 15, w_v0);
        sink.add_cell(BLK_WIN + 16, 12, w_v0.neg());
        sink.add_cell(BLK_B1, 11, w_v0.scale(b22).neg());
        sink.add_cell(BLK_B1, 12, w_v0.scale(b22).neg());
        if n_halves == 2 {
            sink.add_cell(HALF0_BLOCKS + BLK_WIN + 16, 12, w_v0.neg());
            sink.add_cell(HALF0_BLOCKS + BLK_B0, 11, w_v0.scale(b22));
        }
        // Limb 1: chg_v1 + bob_v1 + pub_v1 + (c0_a + c0_b) - 2^22*(c1_a + c1_b) - in1_v1 - in2_v1 - c0_in + 2^22*c1_in == 0
        sink.add_cell(BLK_WIN + 17, 14, w_v1);
        sink.add_cell(BLK_WIN + 17, 15, w_v1);
        sink.add_cell(BLK_WIN + 17, 12, w_v1.neg());
        sink.add_cell(BLK_B1, 11, w_v1);
        sink.add_cell(BLK_B1, 12, w_v1);
        sink.add_cell(BLK_B1, 13, w_v1.scale(b22).neg());
        sink.add_cell(BLK_B1, 14, w_v1.scale(b22).neg());
        if n_halves == 2 {
            sink.add_cell(HALF0_BLOCKS + BLK_WIN + 17, 12, w_v1.neg());
            sink.add_cell(HALF0_BLOCKS + BLK_B0, 11, w_v1.neg());
            sink.add_cell(HALF0_BLOCKS + BLK_B0, 12, w_v1.scale(b22));
        }
        // Limb 2: chg_v2 + bob_v2 + pub_v2 + (c1_a + c1_b) - in1_v2 - in2_v2 - c1_in == 0
        sink.add_cell(BLK_WIN + 18, 14, w_v2);
        sink.add_cell(BLK_WIN + 18, 15, w_v2);
        sink.add_cell(BLK_WIN + 18, 12, w_v2.neg());
        sink.add_cell(BLK_B1, 13, w_v2);
        sink.add_cell(BLK_B1, 14, w_v2);
        if n_halves == 2 {
            sink.add_cell(HALF0_BLOCKS + BLK_WIN + 18, 12, w_v2.neg());
            sink.add_cell(HALF0_BLOCKS + BLK_B0, 12, w_v2.neg());
        }

        // 13. Multi-Asset conservation (lanes `19` and `20`)
        for a in 0..2 {
            let lane = BLK_WIN + 19 + a;
            if li.pub_in.has_chg {
                let w = next_lam(&mut lam);
                sink.add_cell(lane, 14, w);
                sink.add_cell(lane, 12, w.neg());
            }
            if li.pub_in.has_bob {
                let w = next_lam(&mut lam);
                sink.add_cell(lane, 15, w);
                sink.add_cell(lane, 12, w.neg());
            }
            if n_halves == 2 {
                let w = next_lam(&mut lam);
                sink.add_cell(HALF0_BLOCKS + lane, 12, w);
                sink.add_cell(lane, 12, w.neg());
            }
            if li.pub_in.pub_total > 0 {
                let w = next_lam(&mut lam);
                sink.add_cell(lane, 12, w);
                rhs = rhs.add(w.scale(li.pub_in.pub_asset[a]));
            }
        }
    } else {
        // Fast O(log n) RHS-only jump over zero-RHS sections 9..11!
        let mut skip_cnt = 0usize;
        for half in 0..n_halves {
            let pad_start_14 = if half == 0 { 21 } else { 0 };
            let b0_zstart = if half == 0 { 11 } else { 13 };
            let b1_zstart = if half == 0 { 15 } else { 11 };
            // 9a(8) + 9b(8) + 9c(10 + 10) + 9d(16 + 11 + 15 + 2*(32 - pad_start_14) + (16 - b0_zstart) + (16 - b1_zstart))
            skip_cnt += 8 + 8 + 20 + 16 + 11 + 15 + 2 * (32 - pad_start_14) + (16 - b0_zstart) + (16 - b1_zstart);
        }
        skip_cnt += 6; // Section 10: 6 base-4 range reconstructions
        if !li.pub_in.has_chg { skip_cnt += 3; }
        if !li.pub_in.has_bob { skip_cnt += 3; }
        let mut base = li.lin_chal;
        let mut exp = skip_cnt;
        while exp > 0 {
            if (exp & 1) != 0 {
                lam = lam.mul(base);
            }
            base = base.square();
            exp >>= 1;
        }
        let (pub_v0, pub_v1, pub_v2) = amount_to_limbs(li.pub_in.pub_total);
        let w_v0 = next_lam(&mut lam);
        let w_v1 = next_lam(&mut lam);
        let w_v2 = next_lam(&mut lam);
        rhs = rhs
            .sub(w_v0.scale(pub_v0))
            .sub(w_v1.scale(pub_v1))
            .sub(w_v2.scale(pub_v2));
        for a in 0..2 {
            if li.pub_in.has_chg { let _ = next_lam(&mut lam); }
            if li.pub_in.has_bob { let _ = next_lam(&mut lam); }
            if n_halves == 2 { let _ = next_lam(&mut lam); }
            if li.pub_in.pub_total > 0 {
                let w = next_lam(&mut lam);
                rhs = rhs.add(w.scale(li.pub_in.pub_asset[a]));
            }
        }
    }

    rhs
}

/// Portable canonical little-endian serialization for GKR forest snapshot hashing.
/// Exposed for cross-platform equivalence tests and used directly on big-endian hosts.
#[cfg(any(test, not(target_endian = "little")))]
pub fn hash_gkr_forest_snapshot_portable<H: Sha256Backend>(
    h: H,
    forest_roots: &[Digest; FOREST_SUBTREES],
    forest_base_pos: &[u32; FOREST_SUBTREES],
) -> [u8; 32] {
    #[cfg(feature = "std")]
    {
        let mut buf = std::vec::Vec::with_capacity(4 + FOREST_SUBTREES * 36);
        buf.extend_from_slice(b"FR8|");
        for r in forest_roots {
            buf.extend_from_slice(&digest_to_bytes(r));
        }
        for &bp in forest_base_pos {
            buf.extend_from_slice(&bp.to_le_bytes());
        }
        h.hash_one(&buf)
    }
    #[cfg(not(feature = "std"))]
    {
        let mut buf = [0u8; 4 + FOREST_SUBTREES * 36];
        buf[0..4].copy_from_slice(b"FR8|");
        let mut off = 4usize;
        for r in forest_roots {
            buf[off..off + 32].copy_from_slice(&digest_to_bytes(r));
            off += 32;
        }
        for &bp in forest_base_pos {
            buf[off..off + 4].copy_from_slice(&bp.to_le_bytes());
            off += 4;
        }
        h.hash_one(&buf)
    }
}

/// Canonical GKR forest snapshot digest: `SHA256("FR8|" || all_roots_LE || all_base_positions_LE)`.
/// Preserves the zero-copy little-endian fast path (zero 9 KiB sBPF stack allocation) while producing
/// the exact same single SHA-256 hash on big-endian hosts. Distinct from the SDK/disclosure
/// `AUDR-FOREST-SNAP|` domain.
#[inline]
pub fn hash_gkr_forest_snapshot<H: Sha256Backend>(
    h: H,
    forest_roots: &[Digest; FOREST_SUBTREES],
    forest_base_pos: &[u32; FOREST_SUBTREES],
) -> [u8; 32] {
    #[cfg(target_endian = "little")]
    {
        const _: () = assert!(core::mem::size_of::<[Digest; FOREST_SUBTREES]>() == FOREST_SUBTREES * 32);
        const _: () = assert!(core::mem::align_of::<Digest>() == 4);
        const _: () = assert!(core::mem::size_of::<[u32; FOREST_SUBTREES]>() == FOREST_SUBTREES * 4);
        let raw_r = unsafe {
            core::slice::from_raw_parts(
                forest_roots.as_ptr() as *const u8,
                FOREST_SUBTREES * 32,
            )
        };
        let raw_bp = unsafe {
            core::slice::from_raw_parts(
                forest_base_pos.as_ptr() as *const u8,
                FOREST_SUBTREES * 4,
            )
        };
        h.hash_slices(&[b"FR8|", raw_r, raw_bp])
    }
    #[cfg(not(target_endian = "little"))]
    {
        hash_gkr_forest_snapshot_portable(h, forest_roots, forest_base_pos)
    }
}

/// Bind all public inputs into transcript `tr`.
#[inline]
fn absorb_public_inputs<H: Sha256Backend>(h: H, pub_in: &AudrenPublicInputs<'_>, tr: &mut FsTranscript<H>) {
    let mut hdr = [0u8; 19];
    hdr[0] = pub_in.suite_id;
    hdr[1] = pub_in.has_chg as u8;
    hdr[2] = pub_in.has_bob as u8;
    hdr[3..11].copy_from_slice(&pub_in.pub_total.to_le_bytes());
    hdr[11..15].copy_from_slice(&pub_in.pub_asset[0].0.to_le_bytes());
    hdr[15..19].copy_from_slice(&pub_in.pub_asset[1].0.to_le_bytes());

    let f_hash = hash_gkr_forest_snapshot(h, pub_in.forest_roots, pub_in.forest_base_pos);
    let nf1_b = digest_to_bytes(&pub_in.nf1);
    let nf2_b = digest_to_bytes(&pub_in.nf2);
    let chg_b = digest_to_bytes(&pub_in.cm_chg);
    let bob_b = digest_to_bytes(&pub_in.cm_bob);
    tr.absorb_slices(b"PUB|", &[&hdr, &f_hash, &nf1_b, &nf2_b, &chg_b, &bob_b, pub_in.domain_ctx]);
}

#[inline(always)]
fn absorb_kb4_slice<H: Sha256Backend>(tr: &mut FsTranscript<H>, tag: &[u8], vals: &[Kb4]) {
    #[cfg(target_endian = "little")]
    {
        const _: () = assert!(core::mem::size_of::<Kb4>() == 16);
        let raw = unsafe { core::slice::from_raw_parts(vals.as_ptr() as *const u8, vals.len() * 16) };
        tr.absorb(tag, raw);
    }
    #[cfg(not(target_endian = "little"))]
    {
        let mut buf = [0u8; 512];
        for (i, v) in vals.iter().enumerate() {
            for l in 0..4 {
                buf[i * 16 + l * 4..i * 16 + (l + 1) * 4].copy_from_slice(&v.0[l].0.to_le_bytes());
            }
        }
        tr.absorb(tag, &buf[..vals.len() * 16]);
    }
}

#[inline(always)]
fn absorb_kb4_slice_pow_u16<H: Sha256Backend>(
    tr: &mut FsTranscript<H>,
    tag: &[u8],
    vals: &[Kb4],
    nonce: u16,
    w_bits: u8,
) -> Result<(), u32> {
    #[cfg(target_endian = "little")]
    {
        const _: () = assert!(core::mem::size_of::<Kb4>() == 16);
        let raw = unsafe { core::slice::from_raw_parts(vals.as_ptr() as *const u8, vals.len() * 16) };
        tr.absorb_pow_u16(tag, raw, nonce, w_bits)
    }
    #[cfg(not(target_endian = "little"))]
    {
        let mut buf = [0u8; 512];
        for (i, v) in vals.iter().enumerate() {
            for l in 0..4 {
                buf[i * 16 + l * 4..i * 16 + (l + 1) * 4].copy_from_slice(&v.0[l].0.to_le_bytes());
            }
        }
        tr.absorb_pow_u16(tag, &buf[..vals.len() * 16], nonce, w_bits)
    }
}

#[cfg(feature = "prover")]
#[inline(always)]
fn grind_kb4_slice_pow_u16<H: Sha256Backend>(
    tr: &mut FsTranscript<H>,
    tag: &[u8],
    vals: &[Kb4],
    w_bits: u8,
    pow_out: &mut std::vec::Vec<u8>,
) -> Result<(), &'static str> {
    let nonce = {
        #[cfg(target_endian = "little")]
        {
            let raw = unsafe { core::slice::from_raw_parts(vals.as_ptr() as *const u8, vals.len() * 16) };
            tr.grind_absorb_pow_u16(tag, raw, w_bits)?
        }
        #[cfg(not(target_endian = "little"))]
        {
            let mut buf = [0u8; 512];
            for (i, v) in vals.iter().enumerate() {
                for l in 0..4 {
                    buf[i * 16 + l * 4..i * 16 + (l + 1) * 4].copy_from_slice(&v.0[l].0.to_le_bytes());
                }
            }
            tr.grind_absorb_pow_u16(tag, &buf[..vals.len() * 16], w_bits)?
        }
    };
    pow_out.extend_from_slice(&nonce.to_le_bytes());
    Ok(())
}

#[inline(always)]
fn read_pow_u16(pow_slice: &[u8], ppos: &mut usize) -> Result<u16, u32> {
    if *ppos + 2 > pow_slice.len() {
        return Err(8391);
    }
    let v = u16::from_le_bytes([pow_slice[*ppos], pow_slice[*ppos + 1]]);
    *ppos += 2;
    Ok(v)
}

#[inline(always)]
fn read_pow_u32(pow_slice: &[u8], ppos: &mut usize) -> Result<u32, u32> {
    if *ppos + 4 > pow_slice.len() {
        return Err(8391);
    }
    let v = u32::from_le_bytes([pow_slice[*ppos], pow_slice[*ppos + 1], pow_slice[*ppos + 2], pow_slice[*ppos + 3]]);
    *ppos += 4;
    Ok(v)
}

/// Generic verifier replay for hybrid Gruen (`0..g`) + standard (`g..v`) sumcheck rounds with per-round PoW!
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn verify_hybrid_sumcheck_rounds<H: Sha256Backend>(
    v: usize,
    g: usize,
    degs: &[usize],
    r_g: &[Kb4],
    init_claim: Kb4,
    tag_g: &[u8],
    tag_u: &[u8],
    w_sc: u8,
    gpos: &mut usize,
    gkr_arr: &[Kb4],
    ppos: &mut usize,
    pow_slice: &[u8],
    tr: &mut FsTranscript<H>,
    u_out: &mut [Kb4],
) -> Result<(Kb4, Kb4), u32> {
    let mut r_inv = [Kb4::ZERO; 8];
    if g > 0 {
        batch_inv_kb4(&r_g[..g], &mut r_inv)?;
    }
    let mut claim = init_claim;
    let mut v_eq_g = Kb4::ONE;
    let mut vals = [Kb4::ZERO; 10];
    for k in 0..v {
        let d = degs[k];
        let g0 = *gpos;
        *gpos = g0 + d;
        let v0 = gkr_arr[g0];
        vals[0] = v0;
        for t in 2..=d {
            vals[t] = gkr_arr[g0 + t - 1];
        }
        let nonce = read_pow_u16(pow_slice, ppos)?;
        absorb_kb4_slice_pow_u16(tr, tag_g, &gkr_arr[g0..g0 + d], nonce, w_sc)?;
        let uk = tr.squeeze_kb4_one(tag_u);
        u_out[k] = uk;
        if k < g {
            let rk = r_g[k];
            vals[1] = claim.sub(Kb4::ONE.sub(rk).mul(v0)).mul(r_inv[k]);
            let ru = rk.mul(uk);
            let eq_k = Kb4::ONE.sub(rk).sub(uk).add(ru).add(ru);
            claim = eq_k.mul(interp_deg_n(&vals[..=d], uk));
            v_eq_g = v_eq_g.mul(eq_k);
        } else {
            vals[1] = claim.sub(v0);
            claim = interp_deg_n(&vals[..=d], uk);
        }
    }
    Ok((v_eq_g, claim))
}

/// Stage 1 (`#[inline(never)]` to keep every Solana sBPFv3 frame `< 1.5 KiB`):
/// Setup initial challenges (with `W_POW_INIT`), Adjoint-Bridge slot weights, TOP claims, and Step A verification.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn verify_stage_setup_and_step_a<H: Sha256Backend>(
    n_halves: usize,
    log_m: usize,
    m_hashes: usize,
    gpos: &mut usize,
    ppos: &mut usize,
    pow_slice: &[u8],
    tr: &mut FsTranscript<H>,
    sc: &mut AudrenVerifyScratch,
) -> Result<(), u32> {
    let init_nonce = read_pow_u16(pow_slice, ppos)?;
    tr.absorb_pow_u16(b"INITP|", &[], init_nonce, W_POW_INIT)?;

    tr.squeeze_kb4(b"GAM8|", &mut sc.st.gamma_8);
    sc.st.gamma_pos = tr.squeeze_kb4_one(b"GPOS|");
    sc.st.gamma_h = tr.squeeze_kb4_one(b"GH|");
    tr.squeeze_kb4(b"QH|", &mut sc.st.q_h[..log_m]);
    let mut q_b = [Kb4::ZERO; 3];
    tr.squeeze_kb4(b"QB|", &mut q_b);
    let mut q_j = [Kb4::ZERO; 2];
    tr.squeeze_kb4(b"QJ|", &mut q_j);
    tr.squeeze_kb4(b"RHOR|", &mut sc.st.rho_r);
    tr.squeeze_kb4(b"WPCHK|", &mut sc.w_p_chk);

    build_eq_table(&sc.st.q_h[..log_m], &mut sc.eq_qh[..m_hashes]);
    let mut eq_qb = [Kb4::ZERO; 8];
    build_eq_table(&q_b, &mut eq_qb);
    let mut eq_qj = [Kb4::ZERO; 4];
    build_eq_table(&q_j, &mut eq_qj);
    for b in 0..8 {
        for j in 0..4 {
            sc.w_l_246[b * 4 + j] = eq_qb[b].mul(eq_qj[j]);
        }
    }

    sc.st.const_rc = partial_rounds_adjoint_bridge_into(
        &sc.w_l_246, &sc.w_p_chk, &mut sc.a_s4, &mut sc.b_u3, &mut sc.c_u1,
    );

    // Read TOP masked claims (`claim_forest_m[0..n_halves]`, `claim_step_a_m`, `claim_nl_m` — committed BEFORE `RZ|`/`ZCH|`!)
    let g_top = *gpos;
    sc.st.claim_forest_m = [Kb4::ZERO; 2];
    for half in 0..n_halves {
        sc.st.claim_forest_m[half] = sc.gkr_kb4[*gpos];
        *gpos += 1;
    }
    sc.st.claim_step_a_m = sc.gkr_kb4[*gpos];
    *gpos += 1;
    sc.st.claim_nl_m = sc.gkr_kb4[*gpos];
    *gpos += 1;
    absorb_kb4_slice(tr, b"TOP|", &sc.gkr_kb4[g_top..*gpos]);

    // STAGE 1: STEP A (Odd rounds r=1,3,5,7 + partial u^3)
    let degs_a_1 = [6usize, 3, 3, 3, 4, 4, 4, 4, 4, 4];
    let degs_a_2 = [6usize, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4];
    let degs_a: &[usize] = if n_halves == 1 { &degs_a_1 } else { &degs_a_2 };
    let (v_eq_ga, v_claim_a) = verify_hybrid_sumcheck_rounds(
        log_m + 6,
        log_m,
        degs_a,
        &sc.st.q_h[..log_m],
        sc.st.claim_step_a_m,
        b"SA|",
        b"UA|",
        w_pow_sc(n_halves),
        gpos,
        &sc.gkr_kb4,
        ppos,
        pow_slice,
        tr,
        &mut sc.st.u_a[..log_m + 6],
    )?;
    let g_sae = *gpos;
    sc.st.s_a_tilde = [
        sc.gkr_kb4[*gpos],
        sc.gkr_kb4[*gpos + 1],
        sc.gkr_kb4[*gpos + 2],
        sc.gkr_kb4[*gpos + 3],
    ];
    *gpos += 4;
    let sae_nonce = read_pow_u16(pow_slice, ppos)?;
    absorb_kb4_slice_pow_u16(tr, b"SAE|", &sc.gkr_kb4[g_sae..*gpos], sae_nonce, W_POW_AE)?;

    build_eq_table(&sc.st.u_a[..log_m], &mut sc.eq_uha[..m_hashes]);
    build_eq_table(&sc.st.u_a[log_m..log_m + 3], &mut sc.st.eq_ura);
    build_eq_table(&sc.st.u_a[log_m + 3..log_m + 6], &mut sc.st.eq_uba);
    let rc_a = eval_rc_step_a(&sc.st.eq_ura, &sc.eq_uha[..m_hashes], &sc.st.eq_uba, n_halves);

    // Fold `V_A` directly at `(eq_ura, eq_uba)` using ONE `M_ext^T` on the combined linear combination!
    // Linearity of `M_ext^T`:
    //   c_02 = eq_ura[0]*rho_r[0] + eq_ura[2]*rho_r[2]  (multiplies w_l_246)
    //   c_1  = eq_ura[1]*rho_r[1]                        (multiplies a_s4)
    //   c_3  = eq_ura[3]*rho_r[3]                        (multiplies [gamma_8, 0..0])
    // Applying ONE `apply_m_ext_transpose_kb4` to `c_02*w_l_246 + c_1*a_s4 + c_3*gamma_8` replaces THREE transforms AND 160 `Kb4::mul`s!
    let c_02 = sc.st.eq_ura[0].mul(sc.st.rho_r[0]).add(sc.st.eq_ura[2].mul(sc.st.rho_r[2]));
    let c_1 = sc.st.eq_ura[1].mul(sc.st.rho_r[1]);
    let c_3 = sc.st.eq_ura[3].mul(sc.st.rho_r[3]);
    let c_4 = sc.st.eq_ura[4].mul(sc.st.rho_r[1]);
    for l in 0..P2_T {
        let mut v = c_02.mul(sc.w_l_246[l]).add(c_1.mul(sc.a_s4[l]));
        if l < 8 {
            v = v.add(c_3.mul(sc.st.gamma_8[l]));
        }
        sc.st.tmp32[l] = v;
    }
    apply_m_ext_transpose_kb4(&mut sc.st.tmp32);
    for l in 0..P2_RP {
        sc.st.tmp32[l] = sc.st.tmp32[l].add(c_4.mul(sc.b_u3[l]));
    }
    let mut real_at_ua = Kb4::ZERO;
    for j in 0..4 {
        let mut col8 = [Kb4::ZERO; 8];
        for b in 0..8 {
            col8[b] = sc.st.tmp32[b * 4 + j];
        }
        let vj = dot_kb4_kb4(&sc.st.eq_uba, &col8);
        real_at_ua = real_at_ua.add(vj.mul(sc.st.s_a_tilde[j].add(rc_a[j]).cube()));
    }
    let inv_eq_ga = v_eq_ga.inv().ok_or(8311u32)?;
    sc.st.ga_eval_target = v_claim_a.mul(inv_eq_ga).sub(real_at_ua);

    let mut r_ja = [Kb4::ZERO; 2];
    tr.squeeze_kb4(b"RJA|", &mut r_ja);
    build_eq_table(&r_ja, &mut sc.st.eq_ja);

    let g_pm = *gpos;
    sc.st.val_part_m = sc.gkr_kb4[*gpos];
    *gpos += 1;
    sc.st.claim_step_b_m = sc.gkr_kb4[*gpos];
    *gpos += 1;
    absorb_kb4_slice(tr, b"PBM|", &sc.gkr_kb4[g_pm..*gpos]);
    Ok(())
}

/// Stage 2 (`#[inline(never)]`): Step B even-round verification.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn verify_stage_step_b<H: Sha256Backend>(
    n_halves: usize,
    log_m: usize,
    m_hashes: usize,
    gpos: &mut usize,
    ppos: &mut usize,
    pow_slice: &[u8],
    tr: &mut FsTranscript<H>,
    sc: &mut AudrenVerifyScratch,
) -> Result<(), u32> {
    let degs_b_1 = [6usize, 3, 3, 3, 3, 3, 4, 4, 4];
    let degs_b_2 = [6usize, 3, 3, 3, 3, 3, 3, 4, 4, 4];
    let degs_b: &[usize] = if n_halves == 1 { &degs_b_1 } else { &degs_b_2 };
    let mut r_g_b = [Kb4::ZERO; 7];
    r_g_b[..log_m].copy_from_slice(&sc.st.u_a[..log_m]);
    r_g_b[log_m] = sc.st.u_a[log_m];
    r_g_b[log_m + 1] = sc.st.u_a[log_m + 1];

    let (v_eq_gb, v_claim_b) = verify_hybrid_sumcheck_rounds(
        log_m + 5,
        log_m + 2,
        degs_b,
        &r_g_b[..log_m + 2],
        sc.st.claim_step_b_m,
        b"SB|",
        b"UB|",
        w_pow_sc(n_halves),
        gpos,
        &sc.gkr_kb4,
        ppos,
        pow_slice,
        tr,
        &mut sc.st.u_b[..log_m + 5],
    )?;
    let g_sbe = *gpos;
    sc.st.s_b_tilde = [
        sc.gkr_kb4[*gpos],
        sc.gkr_kb4[*gpos + 1],
        sc.gkr_kb4[*gpos + 2],
        sc.gkr_kb4[*gpos + 3],
    ];
    *gpos += 4;
    let sbe_nonce = read_pow_u16(pow_slice, ppos)?;
    absorb_kb4_slice_pow_u16(tr, b"SBE|", &sc.gkr_kb4[g_sbe..*gpos], sbe_nonce, W_POW_AE)?;

    build_eq_table(&sc.st.u_b[..log_m], &mut sc.eq_uhb[..m_hashes]);
    build_eq_table(&sc.st.u_b[log_m..log_m + 2], &mut sc.st.eq_urb);
    build_eq_table(&sc.st.u_b[log_m + 2..log_m + 5], &mut sc.st.eq_ubb);
    let rc_b = eval_rc_step_b(&sc.st.eq_urb, &sc.st.eq_ubb);

    let scale_r_odd = Kb4::ONE.sub(sc.st.u_a[log_m + 2]);
    let (y0, y1, y2, y3) = (sc.st.eq_ja[0], sc.st.eq_ja[1], sc.st.eq_ja[2], sc.st.eq_ja[3]);
    let t0123 = y0.add(y1).add(y2).add(y3);
    let q_b_lanes = [
        t0123.add(y0).add(y3.add(y3)).mul(scale_r_odd),
        t0123.add(y0.add(y0)).add(y1).mul(scale_r_odd),
        t0123.add(y1.add(y1)).add(y2).mul(scale_r_odd),
        t0123.add(y2.add(y2)).add(y3).mul(scale_r_odd),
    ];
    let s_b_fac = eval_eq_point(&sc.st.u_a[log_m + 3..log_m + 6], &sc.st.u_b[log_m + 2..log_m + 5]).add(Kb4::ONE);
    let mut real_at_ub = Kb4::ZERO;
    for j in 0..4 {
        real_at_ub = real_at_ub.add(q_b_lanes[j].mul(sc.st.s_b_tilde[j].add(rc_b[j]).cube()));
    }
    real_at_ub = real_at_ub.mul(s_b_fac);
    let inv_eq_gb = v_eq_gb.inv().ok_or(8312u32)?;
    sc.st.gb_eval_target = v_claim_b.mul(inv_eq_gb).sub(real_at_ub);

    let mut r_jb = [Kb4::ZERO; 2];
    tr.squeeze_kb4(b"RJB|", &mut r_jb);
    build_eq_table(&r_jb, &mut sc.st.eq_jb);
    Ok(())
}

/// Stages 3 & 4 (`#[inline(never)]`): 16x16 Redundant Tensor Forest + NonLin Merkle/Peak/Binary/Trit checks.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn verify_stage_forest_and_nonlin<H: Sha256Backend>(
    pub_in: &AudrenPublicInputs<'_>,
    n_halves: usize,
    gpos: &mut usize,
    ppos: &mut usize,
    pow_slice: &[u8],
    tr: &mut FsTranscript<H>,
    sc: &mut AudrenVerifyScratch,
) -> Result<(), u32> {
    let degs_f = [4usize, 2, 2, 2];
    sc.st.u_fa = [[Kb4::ZERO; 4]; 2];
    sc.st.gf_eval_target = [Kb4::ZERO; 2];
    sc.st.vr_tilde = [Kb4::ZERO; 2];
    sc.st.vg_tilde = [Kb4::ZERO; 2];
    // Precompute `R_ext[t] = <gamma_8, roots[t]> + gamma_pos * base_pos[t] + gamma_h * height[t]` ONCE across all 256 slots!
    for t in 0..FOREST_SUBTREES {
        sc.r_gamma[t] = dot_kb4_base(&sc.st.gamma_8, &pub_in.forest_roots[t])
            .add(sc.st.gamma_pos.scale(Kb(pub_in.forest_base_pos[t])))
            .add(sc.st.gamma_h.scale(Kb(forest_slot_height(t))));
    }
    let w_sc = w_pow_sc(n_halves);
    for half in 0..n_halves {
        let (_, v_claim_f) = verify_hybrid_sumcheck_rounds(
            4,
            0,
            &degs_f,
            &[],
            sc.st.claim_forest_m[half],
            b"FA|",
            b"UFA|",
            w_sc,
            gpos,
            &sc.gkr_kb4,
            ppos,
            pow_slice,
            tr,
            &mut sc.st.u_fa[half],
        )?;
        let g_fe = *gpos;
        sc.st.vr_tilde[half] = sc.gkr_kb4[*gpos];
        sc.st.vg_tilde[half] = sc.gkr_kb4[*gpos + 1];
        *gpos += 2;
        absorb_kb4_slice(tr, b"FE|", &sc.gkr_kb4[g_fe..*gpos]);
        sc.st.gf_eval_target[half] = v_claim_f.sub(sc.st.vr_tilde[half].mul(sc.st.vg_tilde[half]));

        build_eq_table(&sc.st.u_fa[half], &mut sc.eq_fa[half]);
    }

    // STAGE 4: NONLIN (`claim_nl_m` ALREADY bound in `TOP|` BEFORE `ZP|`/`RZ|`/`ZCH|`!)
    let z_nonce = read_pow_u16(pow_slice, ppos)?;
    tr.absorb_pow_u16(b"ZP|", &[], z_nonce, W_POW_Z)?;
    let mut r_z = [Kb4::ZERO; 4];
    tr.squeeze_kb4(b"RZ|", &mut r_z);
    let z_chal = tr.squeeze_kb4_one(b"ZCH|");

    let degs_nl = [9usize, 5, 5, 5];
    let (_, v_claim_nl) = verify_hybrid_sumcheck_rounds(
        4,
        0,
        &degs_nl,
        &[],
        sc.st.claim_nl_m,
        b"NL|",
        b"UNL|",
        w_sc,
        gpos,
        &sc.gkr_kb4,
        ppos,
        pow_slice,
        tr,
        &mut sc.st.u_nl,
    )?;
    let g_nle = *gpos;
    sc.st.nl_h_evals = [[Kb4::ZERO; 12]; 2];
    for half in 0..n_halves {
        for i in 0..12 {
            sc.st.nl_h_evals[half][i] = sc.gkr_kb4[*gpos];
            *gpos += 1;
        }
    }
    sc.st.nl_tr_evals = [
        sc.gkr_kb4[*gpos],
        sc.gkr_kb4[*gpos + 1],
        sc.gkr_kb4[*gpos + 2],
        sc.gkr_kb4[*gpos + 3],
    ];
    *gpos += 4;
    absorb_kb4_slice(tr, b"NLE|", &sc.gkr_kb4[g_nle..*gpos]);

    build_eq_table(&sc.st.u_nl, &mut sc.eq_unl);
    let eq_zu = eval_eq_point(&r_z, &sc.st.u_nl);
    let eq_10_u = sc.eq_unl[10];
    let in_merkle_u = Kb4::ONE
        .sub(sc.eq_unl[11])
        .sub(sc.eq_unl[12])
        .sub(sc.eq_unl[13])
        .sub(sc.eq_unl[14])
        .sub(sc.eq_unl[15]);
    let mut real_nl_at_u = Kb4::ZERO;
    let mut zp = z_chal; // Start at z_chal^1 so zero-check polynomial has ZERO constant term in z_chal!
    let two = Kb4::from_base(Kb::TWO);
    let three = Kb4::from_base(Kb::THREE);
    for half in 0..n_halves {
        let [c0, c1, c2, c3, b0, b1, fr, fc, act, act_prev, pr_t, h10_t] = sc.st.nl_h_evals[half];
        let mut ta_u = sc.eq_unl[0].mul(sc.eq_qh[half * 16 + 12]);
        for k in 1..MERKLE_DEPTH_4ARY {
            ta_u = ta_u.add(sc.eq_unl[k].mul(sc.eq_qh[half * 16 + k - 1]));
        }
        let om0 = Kb4::ONE.sub(b0);
        let om1 = Kb4::ONE.sub(b1);
        let sel = om0.mul(om1).mul(c0)
            .add(b0.mul(om1).mul(c1))
            .add(om0.mul(b1).mul(c2))
            .add(b0.mul(b1).mul(c3));
        real_nl_at_u = real_nl_at_u.sub(ta_u.mul(sel));

        let om_act = Kb4::ONE.sub(act);
        let z_b0 = b0.mul(b0.sub(Kb4::ONE));
        let z_b1 = b1.mul(b1.sub(Kb4::ONE));
        let z_fr = fr.mul(fr.sub(Kb4::ONE));
        let z_fc = fc.mul(fc.sub(Kb4::ONE));
        let z_act = act.mul(act.sub(Kb4::ONE));
        let z_mono = act.mul(Kb4::ONE.sub(act_prev));
        let z_b0_hi = in_merkle_u.mul(b0).mul(om_act);
        let z_b1_hi = in_merkle_u.mul(b1).mul(om_act);
        let z_pk_lo = act_prev.sub(act).mul(c0.sub(pr_t));
        let z_pk_11 = eq_10_u.mul(act).mul(h10_t.sub(pr_t));

        let mut z_half = z_b0.mul(zp); zp = zp.mul(z_chal);
        z_half = z_half.add(z_b1.mul(zp)); zp = zp.mul(z_chal);
        z_half = z_half.add(z_fr.mul(zp)); zp = zp.mul(z_chal);
        z_half = z_half.add(z_fc.mul(zp)); zp = zp.mul(z_chal);
        z_half = z_half.add(z_act.mul(zp)); zp = zp.mul(z_chal);
        z_half = z_half.add(z_mono.mul(zp)); zp = zp.mul(z_chal);
        z_half = z_half.add(z_b0_hi.mul(zp)); zp = zp.mul(z_chal);
        z_half = z_half.add(z_b1_hi.mul(zp)); zp = zp.mul(z_chal);
        z_half = z_half.add(z_pk_lo.mul(zp)); zp = zp.mul(z_chal);
        z_half = z_half.add(z_pk_11.mul(zp)); zp = zp.mul(z_chal);
        real_nl_at_u = real_nl_at_u.add(eq_zu.mul(z_half));
    }
    for t in 0..4 {
        let tv = sc.st.nl_tr_evals[t];
        let z_t = tv.mul(tv.sub(Kb4::ONE)).mul(tv.sub(two)).mul(tv.sub(three));
        real_nl_at_u = real_nl_at_u.add(eq_zu.mul(z_t.mul(zp)));
        zp = zp.mul(z_chal);
    }
    sc.st.gnl_eval_target = v_claim_nl.sub(real_nl_at_u);
    Ok(())
}

/// Non-generic Stage-5 weight synthesis (ALWAYS compiles inside `core` with `overflow-checks = false`!).
/// Exploits `eq_ulin[b*16 + c] == eq_blk[b] * eq_u4[c]` + analytic `eval_eq_point` + row-major `rg_row` transpose!
#[inline(never)]
fn compute_linfold_weights_core(
    pub_in: &AudrenPublicInputs<'_>,
    sw_p: &SwParams,
    n_halves: usize,
    log_m: usize,
    m_hashes: usize,
    n_blks: usize,
    sc: &mut AudrenVerifyScratch,
) {
    let u_lin4 = [sc.st.u_lin[0], sc.st.u_lin[1], sc.st.u_lin[2], sc.st.u_lin[3]];
    let mut eq_u4 = [Kb4::ZERO; 16];
    build_eq_table(&u_lin4, &mut eq_u4);
    let eq_blk = if n_blks == 2 {
        let u4 = sc.st.u_lin[4];
        [Kb4::ONE.sub(u4), u4, Kb4::ZERO]
    } else {
        let u4 = sc.st.u_lin[4];
        let u5 = sc.st.u_lin[5];
        let om4 = Kb4::ONE.sub(u4);
        let om5 = Kb4::ONE.sub(u5);
        [om4.mul(om5), u4.mul(om5), om4.mul(u5)]
    };
    for b in 0..n_blks {
        let eb = eq_blk[b];
        for c in 0..16 {
            let v = eb.mul(eq_u4[c]);
            sc.eq_ulin[b * 16 + c] = v;
            sc.col_weights[b * 16 + c] = v;
        }
    }
    for k in 0..sw_p.b_col {
        sc.col_weights[sw_p.data_cols + k] = sc.st.u_lin[k].mul(sc.st.u_lin[k].sub(Kb4::ONE));
    }

    // Row-major Forest tensor collapse: compute `rg_row[row] = <eq_u4, r_gamma[row*16..row*16+16]>` ONCE for BOTH halves!
    let mut rg_row = [Kb4::ZERO; FOREST_DIM];
    for row in 0..FOREST_DIM {
        rg_row[row] = dot_kb4_kb4(&eq_u4, &sc.r_gamma[row * FOREST_DIM..row * FOREST_DIM + FOREST_DIM]);
    }
    let mut d0_rg = [Kb4::ZERO; 2];
    for half in 0..n_halves {
        d0_rg[half] = dot_kb4_kb4(&sc.eq_fa[half], &rg_row);
    }

    let w_rows = sw_p.data_rows - 4;
    for r in 0..w_rows {
        sc.row_weights[r] = Kb4::ZERO;
    }
    let ml = mask_layout(n_halves);
    {
        let li = LinearInputs {
            pub_in,
            n_halves,
            gamma_8: &sc.st.gamma_8,
            gamma_pos: sc.st.gamma_pos,
            gamma_h: sc.st.gamma_h,
            q_h: &sc.st.q_h[..log_m],
            eq_qh: &sc.eq_qh[..m_hashes],
            rho_r: sc.st.rho_r,
            w_l_246: &sc.w_l_246,
            c_u1: &sc.c_u1,
            const_rc: sc.st.const_rc,
            claim_step_a_m: sc.st.claim_step_a_m,
            u_a: &sc.st.u_a[..log_m + 6],
            eq_uha: &sc.eq_uha[..m_hashes],
            eq_ura: sc.st.eq_ura,
            eq_uba: sc.st.eq_uba,
            eq_ja: sc.st.eq_ja,
            ga_eval_target: sc.st.ga_eval_target,
            s_a_tilde: sc.st.s_a_tilde,
            val_part_m: sc.st.val_part_m,
            claim_step_b_m: sc.st.claim_step_b_m,
            u_b: &sc.st.u_b[..log_m + 5],
            eq_uhb: &sc.eq_uhb[..m_hashes],
            eq_urb: sc.st.eq_urb,
            eq_ubb: sc.st.eq_ubb,
            eq_jb: sc.st.eq_jb,
            gb_eval_target: sc.st.gb_eval_target,
            s_b_tilde: sc.st.s_b_tilde,
            claim_forest_m: sc.st.claim_forest_m,
            u_fa: sc.st.u_fa,
            eq_fa: &sc.eq_fa,
            rg_col: &sc.rg_col,
            gf_eval_target: sc.st.gf_eval_target,
            vr_tilde: sc.st.vr_tilde,
            vg_tilde: sc.st.vg_tilde,
            claim_nl_m: sc.st.claim_nl_m,
            u_nl: sc.st.u_nl,
            eq_unl: &sc.eq_unl,
            gnl_eval_target: sc.st.gnl_eval_target,
            nl_h_evals: sc.st.nl_h_evals,
            nl_tr_evals: sc.st.nl_tr_evals,
            lin_chal: sc.st.lin_chal,
        };
        let mut vsink = VerifierSink::new(
            &mut sc.row_weights[..w_rows],
            &mut sc.mask_w[..ml.total_kb4],
            &sc.eq_ulin[..sw_p.data_cols],
            u_lin4,
            eq_u4,
            eq_blk,
            d0_rg,
            n_blks,
            ml.m14_blk_start,
        );
        let _ = emit_all_linear_constraints(&li, &mut vsink);
        vsink.finalize_masks();
    }
    // 4 dedicated `G_Lin` rows: weights `rho_g * [1, u, u^2, u^3]` (independent random batching!)
    let mut u_pow = sc.st.rho_g;
    for l in 0..4 {
        sc.row_weights[w_rows + l] = u_pow;
        u_pow = u_pow.mul_u();
    }
}

/// Stage 5 (`#[inline(never)]`): LinFold sumcheck (`SGL|` BEFORE `LINP|`/`LLIN|`/`RHOG|`, `rho_g` batching!) + rank-1 LVCS `row_weights`/`col_weights`.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn verify_stage_linfold<H: Sha256Backend>(
    pub_in: &AudrenPublicInputs<'_>,
    sw_p: &SwParams,
    n_halves: usize,
    log_m: usize,
    m_hashes: usize,
    n_blks: usize,
    gkr_cnt: usize,
    gpos: &mut usize,
    ppos: &mut usize,
    pow_slice: &[u8],
    tr: &mut FsTranscript<H>,
    sc: &mut AudrenVerifyScratch,
) -> Result<Kb4, u32> {
    // Prover commits `sum_g_lin` BEFORE `LINP|`/`LLIN|`/`RHOG|` so it CANNOT cancel linear errors!
    let g_sgl = *gpos;
    let sum_g_lin = sc.gkr_kb4[*gpos];
    *gpos += 1;
    absorb_kb4_slice(tr, b"SGL|", &sc.gkr_kb4[g_sgl..*gpos]);

    let lin_nonce = read_pow_u32(pow_slice, ppos)?;
    tr.absorb_pow_u32(b"LINP|", &[], lin_nonce, w_pow_lin(n_halves))?;
    sc.st.lin_chal = tr.squeeze_kb4_one(b"LLIN|");
    sc.st.rho_g = tr.squeeze_kb4_one(b"RHOG|");
    if sc.st.rho_g == Kb4::ZERO {
        return Err(8313);
    }

    let rhs_lin = {
        let li = LinearInputs {
            pub_in,
            n_halves,
            gamma_8: &sc.st.gamma_8,
            gamma_pos: sc.st.gamma_pos,
            gamma_h: sc.st.gamma_h,
            q_h: &sc.st.q_h[..log_m],
            eq_qh: &sc.eq_qh[..m_hashes],
            rho_r: sc.st.rho_r,
            w_l_246: &sc.w_l_246,
            c_u1: &sc.c_u1,
            const_rc: sc.st.const_rc,
            claim_step_a_m: sc.st.claim_step_a_m,
            u_a: &sc.st.u_a[..log_m + 6],
            eq_uha: &sc.eq_uha[..m_hashes],
            eq_ura: sc.st.eq_ura,
            eq_uba: sc.st.eq_uba,
            eq_ja: sc.st.eq_ja,
            ga_eval_target: sc.st.ga_eval_target,
            s_a_tilde: sc.st.s_a_tilde,
            val_part_m: sc.st.val_part_m,
            claim_step_b_m: sc.st.claim_step_b_m,
            u_b: &sc.st.u_b[..log_m + 5],
            eq_uhb: &sc.eq_uhb[..m_hashes],
            eq_urb: sc.st.eq_urb,
            eq_ubb: sc.st.eq_ubb,
            eq_jb: sc.st.eq_jb,
            gb_eval_target: sc.st.gb_eval_target,
            s_b_tilde: sc.st.s_b_tilde,
            claim_forest_m: sc.st.claim_forest_m,
            u_fa: sc.st.u_fa,
            eq_fa: &sc.eq_fa,
            rg_col: &sc.rg_col,
            gf_eval_target: sc.st.gf_eval_target,
            vr_tilde: sc.st.vr_tilde,
            vg_tilde: sc.st.vg_tilde,
            claim_nl_m: sc.st.claim_nl_m,
            u_nl: sc.st.u_nl,
            eq_unl: &sc.eq_unl,
            gnl_eval_target: sc.st.gnl_eval_target,
            nl_h_evals: sc.st.nl_h_evals,
            nl_tr_evals: sc.st.nl_tr_evals,
            lin_chal: sc.st.lin_chal,
        };
        emit_all_linear_constraints(&li, &mut RhsOnlySink)
    };

    let degs_lin = [2usize; 6];
    let (_, claim_final) = verify_hybrid_sumcheck_rounds(
        sw_p.b_col,
        0,
        &degs_lin[..sw_p.b_col],
        &[],
        rhs_lin.add(sc.st.rho_g.mul(sum_g_lin)),
        b"LF|",
        b"ULF|",
        w_pow_sc(n_halves),
        gpos,
        &sc.gkr_kb4,
        ppos,
        pow_slice,
        tr,
        &mut sc.st.u_lin[..sw_p.b_col],
    )?;

    // Release-mode GKR & PoW cursor checks!
    if *gpos != gkr_cnt || *ppos != pow_slice.len() {
        return Err(8399);
    }

    compute_linfold_weights_core(pub_in, sw_p, n_halves, log_m, m_hashes, n_blks, sc);
    Ok(claim_final)
}

/// Authenticated Stage-1 continuation checkpoint saved into Solana `ProofState` PDA (2-stage resumable verifier).
/// Enables zero-conjecture `SUITE_2IN_UNION` (`eta = 26`) to verify cleanly across 2 TXs
/// (`TX A <= 1.2M CU`, `TX B <= 0.85M CU`) with 100% bit-for-bit transcript equivalence to single-shot `verify_audren_proof`!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudrenStage1Checkpoint {
    pub suite_id: u8,
    pub tail_offset: u16,
    pub salt: [u8; 16],
    pub merkle_root: [u8; 32],
    pub com_tr_state: [u8; 32],
    pub post_decs_tr_state: [u8; 32],
    pub lin_tr_state: [u8; 32],
    pub claim_final: Kb4,
}

impl AudrenStage1Checkpoint {
    pub const SERIALIZED_LEN: usize = 1 + 2 + 16 + 32 + 32 + 32 + 32 + 16; // 163 B

    pub fn write_to(&self, dst: &mut [u8]) {
        dst[0] = self.suite_id;
        dst[1..3].copy_from_slice(&self.tail_offset.to_le_bytes());
        dst[3..19].copy_from_slice(&self.salt);
        dst[19..51].copy_from_slice(&self.merkle_root);
        dst[51..83].copy_from_slice(&self.com_tr_state);
        dst[83..115].copy_from_slice(&self.post_decs_tr_state);
        dst[115..147].copy_from_slice(&self.lin_tr_state);
        for i in 0..4 {
            let off = 147 + i * 4;
            dst[off..off + 4].copy_from_slice(&self.claim_final.0[i].0.to_le_bytes());
        }
    }

    pub fn read_from(src: &[u8]) -> Result<Self, u32> {
        if src.len() < Self::SERIALIZED_LEN {
            return Err(8302);
        }
        let mut c = [Kb::ZERO; 4];
        for i in 0..4 {
            let off = 147 + i * 4;
            let v = u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]]);
            if v >= KB_P {
                return Err(8102);
            }
            c[i] = Kb(v);
        }
        Ok(Self {
            suite_id: src[0],
            tail_offset: u16::from_le_bytes([src[1], src[2]]),
            salt: src[3..19].try_into().unwrap(),
            merkle_root: src[19..51].try_into().unwrap(),
            com_tr_state: src[51..83].try_into().unwrap(),
            post_decs_tr_state: src[83..115].try_into().unwrap(),
            lin_tr_state: src[115..147].try_into().unwrap(),
            claim_final: Kb4(c),
        })
    }
}

/// Stage 1 of the zero-alloc `#![no_std]` verifier:
/// Verifies public inputs, DECS prefix, and all 5 Perfect-ZK GKR stages through `LinFold`,
/// leaving `sc.row_weights[..sw_p.data_rows]` and `sc.col_weights[..sw_p.row_len]` populated and returning
/// the exact `AudrenStage1Checkpoint` needed to resume Stage 2 (`verify_audren_stage2`) in a second Solana TX!
#[inline(never)]
pub fn verify_audren_stage1<H: Sha256Backend>(
    h: H,
    pub_in: &AudrenPublicInputs<'_>,
    proof: &[u8],
    sc: &mut AudrenVerifyScratch,
) -> Result<AudrenStage1Checkpoint, u32> {
    let (sw_p, n_halves) = validate_public_inputs(pub_in)?;
    let log_m = if n_halves == 1 { 4 } else { 5 };
    let m_hashes = 16 * n_halves;
    let n_blks = sw_p.data_cols / 16;

    let decs_len = sw_p.decs_bytes_len();
    let gkr_cnt = gkr_kb4_count(n_halves, sw_p.b_col);
    let gkr_bytes_len = packed31_len(gkr_cnt * 4);
    let pow_len = gkr_pow_bytes(n_halves, sw_p.b_col);
    let min_tail = 2 + sw_p.lvcs_bytes_len() + sw_p.cols_bytes_len() + sw_p.ell * 32 + 5;
    let tail_offset = 48 + decs_len + gkr_bytes_len + pow_len;
    if proof.len() < tail_offset + min_tail {
        return Err(8302);
    }

    let mut salt = [0u8; 16];
    salt.copy_from_slice(&proof[0..16]);
    let mut merkle_root = [0u8; 32];
    merkle_root.copy_from_slice(&proof[16..48]);
    let decs_slice = &proof[48..48 + decs_len];
    let gkr_off = 48 + decs_len;
    let gkr_slice = &proof[gkr_off..gkr_off + gkr_bytes_len];
    let pow_off = gkr_off + gkr_bytes_len;
    let pow_slice = &proof[pow_off..pow_off + pow_len];

    // 1. Transcript init & bind public inputs + commitment
    h.marker(); // m[0]: start of Stage 1
    let mut tr = FsTranscript::new(h, b"AUDREN-GKR|");
    absorb_public_inputs(h, pub_in, &mut tr);
    tr.absorb_slices(b"COM|", &[&salt, &merkle_root]);
    let com_tr_state = tr.state();

    // 2. DECS prefix BEFORE GKR (matches published SmallWood ePrint 2025/1085 p. 25 order!)
    verify_decs_prefix(&sw_p, decs_slice, &mut tr, &mut sc.sw)?;
    let post_decs_tr_state = tr.state();
    h.marker(); // m[1]: after DECS prefix

    // 3. Unpack all 5-stage Perfect-ZK GKR elements
    unpack_kb4(gkr_slice, gkr_cnt, &mut sc.gkr_kb4[..gkr_cnt])?;
    let mut gpos = 0usize;
    let mut ppos = 0usize;

    // 4. Stages 1–5 (each `#[inline(never)]` so every Solana sBPFv3 frame stays `< 1.5 KiB`!)
    verify_stage_setup_and_step_a(n_halves, log_m, m_hashes, &mut gpos, &mut ppos, pow_slice, &mut tr, sc)?;
    h.marker(); // m[2]: after Setup + Step A
    verify_stage_step_b(n_halves, log_m, m_hashes, &mut gpos, &mut ppos, pow_slice, &mut tr, sc)?;
    h.marker(); // m[3]: after Step B
    verify_stage_forest_and_nonlin(pub_in, n_halves, &mut gpos, &mut ppos, pow_slice, &mut tr, sc)?;
    h.marker(); // m[4]: after Forest + NonLin
    let claim_final = verify_stage_linfold(
        pub_in, &sw_p, n_halves, log_m, m_hashes, n_blks, gkr_cnt, &mut gpos, &mut ppos, pow_slice, &mut tr, sc,
    )?;
    let lin_tr_state = tr.state();
    h.marker(); // m[5]: after LinFold + row/col weights

    Ok(AudrenStage1Checkpoint {
        suite_id: pub_in.suite_id,
        tail_offset: tail_offset as u16,
        salt,
        merkle_root,
        com_tr_state,
        post_decs_tr_state,
        lin_tr_state,
        claim_final,
    })
}

/// Stage 2 of the zero-alloc `#![no_std]` resumable verifier:
/// Re-hydrates `Gamma`/`Q_decs` deterministically from `ckpt.com_tr_state` (asserting exact `post_decs_tr_state`),
/// resumes `FsTranscript` from `ckpt.lin_tr_state`, and completes SmallWood LVCS + PoW + Merkle verification!
#[inline(never)]
pub fn verify_audren_stage2<H: Sha256Backend>(
    h: H,
    ckpt: &AudrenStage1Checkpoint,
    row_weights: &[Kb4],
    col_weights: &[Kb4],
    proof: &[u8],
    sc: &mut AudrenVerifyScratch,
) -> Result<(), u32> {
    let (sw_p, n_halves) = suite_params(ckpt.suite_id)?;
    sw_p.validate()?;
    if row_weights.len() != sw_p.data_rows || col_weights.len() != sw_p.row_len {
        return Err(8302);
    }
    let decs_len = sw_p.decs_bytes_len();
    let gkr_cnt = gkr_kb4_count(n_halves, sw_p.b_col);
    let gkr_bytes_len = packed31_len(gkr_cnt * 4);
    let pow_len = gkr_pow_bytes(n_halves, sw_p.b_col);
    let expected_tail_off = 48 + decs_len + gkr_bytes_len + pow_len;
    if ckpt.tail_offset as usize != expected_tail_off {
        return Err(8302);
    }
    let min_tail = 2 + sw_p.lvcs_bytes_len() + sw_p.cols_bytes_len() + sw_p.ell * 32 + 5;
    if proof.len() < expected_tail_off + min_tail {
        return Err(8302);
    }
    if proof[0..16] != ckpt.salt || proof[16..48] != ckpt.merkle_root {
        return Err(8390);
    }

    h.marker(); // Stage 2 m[0]: start
    let decs_slice = &proof[48..48 + decs_len];
    let mut decs_tr = FsTranscript::from_state(h, ckpt.com_tr_state);
    verify_decs_prefix(&sw_p, decs_slice, &mut decs_tr, &mut sc.sw)?;
    if decs_tr.state() != ckpt.post_decs_tr_state {
        return Err(8390);
    }
    h.marker(); // Stage 2 m[1]: after DECS re-hydration

    let tail_slice = &proof[expected_tail_off..];
    let mut tr = FsTranscript::from_state(h, ckpt.lin_tr_state);
    let res = verify_lvcs_open(
        h,
        &sw_p,
        &ckpt.salt,
        &ckpt.merkle_root,
        row_weights,
        col_weights,
        ckpt.claim_final,
        &mut tr,
        tail_slice,
        &mut sc.sw,
    );
    h.marker(); // Stage 2 m[2]: after LVCS + Merkle
    res
}

/// Zero-alloc single-shot `#![no_std]` verifier (`SUITE_1IN_UNION` on Solana `<= 1.4M CU`, ZERO re-DECS overhead!).
#[inline(never)]
pub fn verify_audren_proof<H: Sha256Backend>(
    h: H,
    pub_in: &AudrenPublicInputs<'_>,
    proof: &[u8],
    sc: &mut AudrenVerifyScratch,
) -> Result<(), u32> {
    let ckpt = verify_audren_stage1(h, pub_in, proof, sc)?;
    let (sw_p, _) = suite_params(ckpt.suite_id)?;
    let tail_slice = &proof[ckpt.tail_offset as usize..];
    let mut tr = FsTranscript::from_state(h, ckpt.lin_tr_state);
    let res = verify_lvcs_open(
        h,
        &sw_p,
        &ckpt.salt,
        &ckpt.merkle_root,
        &sc.row_weights[..sw_p.data_rows],
        &sc.col_weights[..sw_p.row_len],
        ckpt.claim_final,
        &mut tr,
        tail_slice,
        &mut sc.sw,
    );
    h.marker(); // m[6]: after SmallWood LVCS + Merkle
    res
}

/// Build the cryptographically disjoint `Mode 3` Off-Chain 0-TX Proof Permission (`audren-permission/v2`)
/// `domain_ctx`, binding expiry slot, verifier identity, scope, threshold, asset, and fresh challenge!
/// (CANNOT be replayed on-chain against `"AUDR-SPEND-CTX|"` or `"AUDR-DEFI-CTX|"`!).
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn compute_mode3_permission_domain_ctx<H: Sha256Backend>(
    h: H,
    program_id: &[u8; 32],
    epoch: u32,
    min_threshold: u64,
    asset_id: [Kb; 2],
    expires_at_slot: u64,
    verifier_id: &[u8; 32],
    scope_id: u32,
    verifier_challenge: &[u8; 32],
) -> [u8; 32] {
    let ep_b = epoch.to_le_bytes();
    let th_b = min_threshold.to_le_bytes();
    let a0 = asset_id[0].0.to_le_bytes();
    let a1 = asset_id[1].0.to_le_bytes();
    let ex_b = expires_at_slot.to_le_bytes();
    let sc_b = scope_id.to_le_bytes();
    h.hash_slices(&[
        b"AUDR-MODE3-PERM|",
        program_id,
        &ep_b,
        &th_b,
        &a0,
        &a1,
        &ex_b,
        verifier_id,
        &sc_b,
        verifier_challenge,
    ])
}

/// Verify an off-chain `0-TX` **Mode 3 Post-Quantum Proof Permission (`audren-permission/v2`)**
/// supporting **BOTH `1-in` (`in1 >= min_threshold`) AND `2-in` sum (`in1 + in2 >= min_threshold`)**
/// with explicit `expires_at_slot`, `verifier_id`, and `scope_id` against a live `MaspPool` snapshot!
/// Caller MUST also confirm via 1 Solana RPC read that `nf1` (and `nf2` for 2-in) are NOT present in their `ImtShard`!
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn verify_mode3_permission<H: Sha256Backend>(
    h: H,
    suite_id: u8,
    program_id: &[u8; 32],
    epoch: u32,
    forest_roots: &[Digest; FOREST_SUBTREES],
    forest_base_pos: &[u32; FOREST_SUBTREES],
    nf1: Digest,
    nf2: Digest,
    cm_rem: Digest,
    min_threshold: u64,
    asset_id: [Kb; 2],
    expires_at_slot: u64,
    current_slot: u64,
    verifier_id: &[u8; 32],
    scope_id: u32,
    verifier_challenge: &[u8; 32],
    proof: &[u8],
    sc: &mut AudrenVerifyScratch,
) -> Result<(), u32> {
    if min_threshold == 0 || current_slot > expires_at_slot {
        return Err(8301);
    }
    let (_, n_halves) = suite_params(suite_id)?;
    if is_zero_digest(&nf1) {
        return Err(8304);
    }
    if n_halves == 1 {
        if !is_zero_digest(&nf2) {
            return Err(8305);
        }
    } else if is_zero_digest(&nf2) || nf2 == nf1 {
        // Explicitly forbid duplicate note reuse (`nf1 == nf2`) in 2-in Mode 3 sum permissions!
        return Err(8305);
    }
    let ctx = compute_mode3_permission_domain_ctx(
        h,
        program_id,
        epoch,
        min_threshold,
        asset_id,
        expires_at_slot,
        verifier_id,
        scope_id,
        verifier_challenge,
    );
    let pub_in = AudrenPublicInputs {
        suite_id,
        domain_ctx: &ctx,
        forest_roots,
        forest_base_pos,
        nf1,
        nf2,
        cm_chg: cm_rem,
        has_chg: true,
        cm_bob: ZERO_NOTE_DIGEST,
        has_bob: false,
        pub_total: min_threshold,
        pub_asset: asset_id,
    };
    verify_audren_proof(h, &pub_in, proof, sc)
}

// =============================================================================
// HOST / WASM PROVER: 5-STAGE PERFECT-ZK PROVER + SIMULATOR
// =============================================================================

#[cfg(feature = "prover")]
pub mod prover {
    use super::*;
    use crate::field::pack_kb4;
    use crate::poseidon2::{
        hash_merkle_4ary, hash_note, hash_nullifier_checked, hash_pk, poseidon2_trace, P2Trace,
    };
    use crate::smallwood::prover::{
        resolve_auth_cap, smallwood_commit, smallwood_decs_prefix, smallwood_lvcs_open, DetPrg,
    };
    use crate::smallwood::DEFAULT_MAX_GRIND_ITERS;
    use std::vec;
    use std::vec::Vec;
    use zeroize::{Zeroize, Zeroizing};

    const ERR_POW_U16_EXHAUSTED: &str = "per-round u16 PoW nonce exhausted (re-roll rng_seed)";
    const MAX_PROVER_POW_ATTEMPTS: u32 = 4;

    /// Drop-safe zeroizing byte buffer for private witness serialization during prover hedging.
    pub(super) struct ZeroizeBytesVec(pub(super) Vec<u8>);

    impl Drop for ZeroizeBytesVec {
        fn drop(&mut self) {
            self.0.as_mut_slice().zeroize();
        }
    }

    /// Prover-only zeroizing transcript for canonical hedged prover randomness.
    /// Avoids `FsTranscript`'s unzeroized `[0u8; 256]` stack staging buffer and wipes state on drop.
    struct HedgeTranscript<H: Sha256Backend> {
        h: H,
        state: Zeroizing<[u8; 32]>,
    }

    impl<H: Sha256Backend> HedgeTranscript<H> {
        #[inline]
        fn new(h: H, domain: &[u8]) -> Self {
            Self { h, state: Zeroizing::new(h.hash_one(domain)) }
        }

        #[inline]
        fn absorb_slices(&mut self, tag: &[u8], slices: &[&[u8]]) {
            assert!(slices.len() <= 8, "HedgeTranscript::absorb_slices supports at most 8 slices");
            let mut buf: [&[u8]; 10] = [&[]; 10];
            buf[0] = &*self.state;
            buf[1] = tag;
            for (i, s) in slices.iter().enumerate() {
                buf[2 + i] = s;
            }
            let next = Zeroizing::new(self.h.hash_slices(&buf[..2 + slices.len()]));
            *self.state = *next;
        }

        #[inline]
        fn finalize(self) -> Zeroizing<[u8; 32]> {
            self.state
        }
    }

    /// Fixed-width projection of the witness fields bound into the Mode-3 hedge (`121 B` per input):
    /// `spend_sk(32) || nk(32) || rho(32) || amount_le8(8) || asset_id_le8(8) || slot(1) || base_pos_le4(4) || local_path_le4(4)`.
    pub(super) fn encode_mode3_input_projection(
        in1: &AudrenInputWitness,
        in2: Option<&AudrenInputWitness>,
    ) -> ZeroizeBytesVec {
        let cap = if in2.is_some() { 242 } else { 121 };
        let mut out = ZeroizeBytesVec(Vec::with_capacity(cap));
        let mut push_one = |inp: &AudrenInputWitness| {
            let sk = Zeroizing::new(digest_to_bytes(&inp.spend_sk));
            let nk = Zeroizing::new(digest_to_bytes(&inp.nk));
            let rho = Zeroizing::new(digest_to_bytes(&inp.rho));
            out.0.extend_from_slice(&*sk);
            out.0.extend_from_slice(&*nk);
            out.0.extend_from_slice(&*rho);
            out.0.extend_from_slice(&inp.amount.to_le_bytes());
            out.0.extend_from_slice(&inp.asset_id[0].0.to_le_bytes());
            out.0.extend_from_slice(&inp.asset_id[1].0.to_le_bytes());
            out.0.push(inp.slot);
            out.0.extend_from_slice(&inp.base_pos.to_le_bytes());
            out.0.extend_from_slice(&inp.local_path.to_le_bytes());
        };
        push_one(in1);
        if let Some(second) = in2 {
            push_one(second);
        }
        out
    }

    /// One private input note + its variable-height (`0..=11`) 4-ary Merkle path inside the `O(1)` Redundant Forest.
    /// Splits cold `spend_sk` from watch-only viewing/nullifier key `nk`! No `Debug`/`Clone`; secrets zeroized on drop.
    pub struct AudrenInputWitness {
        pub spend_sk: Digest,
        pub nk: Digest,
        pub rho: Digest,
        pub amount: u64,
        pub asset_id: [Kb; 2],
        pub slot: u8,         // 0..212 sealed height-11, or 212..256 active peak
        pub height: u8,       // 0..=11 (must equal `forest_slot_height(slot)`)
        pub base_pos: u32,    // must equal `forest_base_pos[slot]`
        pub local_path: u32,  // 0..4^height (`global_pos = base_pos + local_path`)
        pub siblings: [[Digest; 3]; MERKLE_DEPTH_4ARY],
    }

    impl Drop for AudrenInputWitness {
        fn drop(&mut self) {
            for v in &mut self.spend_sk {
                unsafe { core::ptr::write_volatile(&mut v.0, 0); }
            }
            for v in &mut self.nk {
                unsafe { core::ptr::write_volatile(&mut v.0, 0); }
            }
            for v in &mut self.rho {
                unsafe { core::ptr::write_volatile(&mut v.0, 0); }
            }
            self.amount = 0;
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Full witness for ONE 1-in/2-out OR 2-in/2-out Audren spend proof.
    /// No `Debug` / `Clone` derived; all secrets and proving seed are zeroized on drop!
    pub struct AudrenSpendWitness {
        pub suite_id: u8,
        pub domain_ctx: Vec<u8>,
        pub forest_roots: [Digest; FOREST_SUBTREES],
        pub forest_base_pos: [u32; FOREST_SUBTREES],
        pub in1: AudrenInputWitness,
        pub in2: Option<AudrenInputWitness>,
        pub chg_owner_pk: Digest,
        pub chg_rho: Digest,
        pub chg_amount: u64,
        pub has_chg: bool,
        pub bob_owner_pk: Digest,
        pub bob_rho: Digest,
        pub bob_amount: u64,
        pub has_bob: bool,
        pub pub_total: u64,
        pub pub_asset: [Kb; 2],
        pub rng_seed: [u8; 32],
        pub target_auth_cap: Option<usize>,
    }

    impl Drop for AudrenSpendWitness {
        fn drop(&mut self) {
            for v in &mut self.chg_rho {
                unsafe { core::ptr::write_volatile(&mut v.0, 0); }
            }
            for v in &mut self.bob_rho {
                unsafe { core::ptr::write_volatile(&mut v.0, 0); }
            }
            self.rng_seed.zeroize();
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Public digests computed deterministically from the witness.
    #[derive(Clone, Copy, Debug)]
    pub struct AudrenComputedPublic {
        pub nf1: Digest,
        pub nf2: Digest,
        pub cm_chg: Digest,
        pub cm_bob: Digest,
    }

    /// Drop-safe zeroizing wrapper for secret witness matrices (wipes even on early `?` returns!).
    struct ZeroizeKbVec(Vec<Kb>);
    impl core::ops::Deref for ZeroizeKbVec {
        type Target = [Kb];
        fn deref(&self) -> &[Kb] { &self.0 }
    }
    impl core::ops::DerefMut for ZeroizeKbVec {
        fn deref_mut(&mut self) -> &mut [Kb] { &mut self.0 }
    }
    impl Drop for ZeroizeKbVec {
        fn drop(&mut self) {
            for v in &mut self.0 {
                unsafe { core::ptr::write_volatile(&mut v.0, 0); }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Drop-safe zeroizing wrapper for `Vec<Kb4>` secret witness / ZK-mask buffers.
    struct ZeroizeKb4Vec(Vec<Kb4>);
    impl core::ops::Deref for ZeroizeKb4Vec {
        type Target = [Kb4];
        fn deref(&self) -> &[Kb4] { &self.0 }
    }
    impl core::ops::DerefMut for ZeroizeKb4Vec {
        fn deref_mut(&mut self) -> &mut [Kb4] { &mut self.0 }
    }
    impl Drop for ZeroizeKb4Vec {
        fn drop(&mut self) {
            for e in &mut self.0 {
                for l in &mut e.0 {
                    unsafe { core::ptr::write_volatile(&mut l.0, 0); }
                }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Drop-safe zeroizing wrapper for `Vec<[Kb4; 4]>` secret witness evaluation tables.
    struct ZeroizeKb4x4Vec(Vec<[Kb4; 4]>);
    impl core::ops::Deref for ZeroizeKb4x4Vec {
        type Target = [[Kb4; 4]];
        fn deref(&self) -> &[[Kb4; 4]] { &self.0 }
    }
    impl core::ops::DerefMut for ZeroizeKb4x4Vec {
        fn deref_mut(&mut self) -> &mut [[Kb4; 4]] { &mut self.0 }
    }
    impl Drop for ZeroizeKb4x4Vec {
        fn drop(&mut self) {
            for row in &mut self.0 {
                for e in row {
                    for l in &mut e.0 {
                        unsafe { core::ptr::write_volatile(&mut l.0, 0); }
                    }
                }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Drop-safe zeroizing guard for fixed-size NonLin secret tables (`h_tbl`, `tr_tbl`).
    struct ZeroizeNonLinTables {
        h_tbl: [[[Kb4; 16]; 12]; 2],
        tr_tbl: [[Kb4; 16]; 4],
    }
    impl Drop for ZeroizeNonLinTables {
        fn drop(&mut self) {
            for half in &mut self.h_tbl {
                for q in half {
                    for e in q {
                        for l in &mut e.0 {
                            unsafe { core::ptr::write_volatile(&mut l.0, 0); }
                        }
                    }
                }
            }
            for t in &mut self.tr_tbl {
                for e in t {
                    for l in &mut e.0 {
                        unsafe { core::ptr::write_volatile(&mut l.0, 0); }
                    }
                }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
    }

    #[inline]
    fn write_block_cell(w_mat: &mut [Kb], data_cols: usize, n_blks: usize, blk_id: usize, col: usize, val: Kb) {
        let r = blk_id / n_blks;
        let c = (blk_id % n_blks) * 16 + col;
        w_mat[r * data_cols + c] = val;
    }

    #[inline]
    fn write_mask_kb4(w_mat: &mut [Kb], data_cols: usize, n_blks: usize, m14_blk_start: usize, m_idx: usize, val: Kb4) {
        let blk_id = m14_blk_start + (m_idx >> 2);
        let q = m_idx & 3;
        let r = blk_id / n_blks;
        let off = r * data_cols + (blk_id % n_blks) * 16 + q * 4;
        for l in 0..4 {
            w_mat[off + l] = val.0[l];
        }
    }

    /// Populate one 16-hash half (`W_in`, `S_2`, `S_4`, `S_6`, `W_part`, `B0/B1/ACT/ACT_PREV/FROW/FCOL`) into `w_mat`.
    /// Returns `(nf, cm_chg, cm_bob, peak_root_computed, h10_out_computed)`.
    fn populate_half(
        inp: &AudrenInputWitness,
        is_half0: bool,
        wit: &AudrenSpendWitness,
        w_mat: &mut [Kb],
        data_cols: usize,
        n_blks: usize,
        half: usize,
        traces: &mut Vec<P2Trace>,
    ) -> Result<(Digest, Digest, Digest, Digest, Digest), &'static str> {
        let h = inp.height as usize;
        if h > MERKLE_DEPTH_4ARY || (inp.height as u32) != forest_slot_height(inp.slot as usize) {
            return Err("invalid redundant-forest peak height for slot");
        }
        if inp.base_pos != wit.forest_base_pos[inp.slot as usize] {
            return Err("base_pos does not match forest_base_pos[slot]");
        }
        let span = 1u32 << (2 * h);
        if inp.local_path >= span {
            return Err("local_path out of 4^height range");
        }
        let global_pos = inp.base_pos.checked_add(inp.local_path).ok_or("global_pos overflow")?;
        if global_pos >= crate::wallet::EPOCH_CAPACITY {
            return Err("global_pos >= EPOCH_CAPACITY");
        }
        if !is_canonical_digest(&inp.spend_sk) || !is_canonical_digest(&inp.nk) || !is_canonical_digest(&inp.rho)
            || inp.asset_id[0].0 >= KB_P || inp.asset_id[1].0 >= KB_P
        {
            return Err("non-canonical input witness limb");
        }
        let (v0, v1, v2) = amount_to_limbs(inp.amount);
        let pk_in = hash_pk(&inp.spend_sk, &inp.nk);
        let cm_in = hash_note(&pk_in, &inp.rho, v0, v1, v2, inp.asset_id);
        let nf = hash_nullifier_checked(&inp.nk, &inp.rho, global_pos)
            .map_err(|_| "invalid nullifier inputs")?;

        let hbase = half * HALF0_BLOCKS;
        let mut hash_inputs = [[Kb::ZERO; P2_T]; 16];

        // Populate `BLK_ACT` (`act[0..h] = 1`) and `BLK_ACT_PREV` (`act_prev[0] = 1`, `act_prev[1..=h.min(10)] = 1`)
        write_block_cell(w_mat, data_cols, n_blks, hbase + BLK_ACT_PREV, 0, Kb::ONE);
        for k in 0..MERKLE_DEPTH_4ARY {
            if k < h {
                write_block_cell(w_mat, data_cols, n_blks, hbase + BLK_ACT, k, Kb::ONE);
            }
            if k > 0 && (k - 1) < h {
                write_block_cell(w_mat, data_cols, n_blks, hbase + BLK_ACT_PREV, k, Kb::ONE);
            }
        }

        // 0..11: 4-ary Merkle levels bottom-up (active `0..h`, dummy passthrough `h..11` with `b0=b1=0, c0=cur_digest`)
        let mut cur_digest = cm_in;
        let mut peak_root_computed = [Kb::ZERO; 8];
        for k in 0..MERKLE_DEPTH_4ARY {
            if k == h {
                peak_root_computed = cur_digest;
            }
            if k < h {
                let ch_slot = ((inp.local_path >> (2 * k)) & 3) as usize;
                let b0 = ch_slot & 1;
                let b1 = (ch_slot >> 1) & 1;
                write_block_cell(w_mat, data_cols, n_blks, hbase + BLK_B0, k, Kb(b0 as u32));
                write_block_cell(w_mat, data_cols, n_blks, hbase + BLK_B1, k, Kb(b1 as u32));
                let mut ch = [[Kb::ZERO; 8]; 4];
                let mut s_i = 0usize;
                for c in 0..4 {
                    if c == ch_slot {
                        ch[c] = cur_digest;
                    } else {
                        ch[c] = inp.siblings[k][s_i];
                        s_i += 1;
                    }
                    for j in 0..8 {
                        hash_inputs[k][c * 8 + j] = ch[c][j];
                    }
                }
                cur_digest = hash_merkle_4ary(k, &ch[0], &ch[1], &ch[2], &ch[3]);
            } else {
                // Inactive level: `b0 = 0, b1 = 0`, `c0 = cur_digest`, `c1 = c2 = c3 = ZERO`!
                for j in 0..8 {
                    hash_inputs[k][j] = cur_digest[j];
                }
                let z = [Kb::ZERO; 8];
                cur_digest = hash_merkle_4ary(k, &cur_digest, &z, &z, &z);
            }
        }
        let h10_out = cur_digest;
        if h == MERKLE_DEPTH_4ARY {
            peak_root_computed = h10_out;
        }
        if peak_root_computed != wit.forest_roots[inp.slot as usize] {
            return Err("Merkle path does not match forest_roots[slot]");
        }

        // Row-major `16*row + col` forest one-hot selectors for `slot`
        let row_idx = (inp.slot as usize) >> 4;
        let col_idx = (inp.slot as usize) & 15;
        write_block_cell(w_mat, data_cols, n_blks, hbase + BLK_FROW, row_idx, Kb::ONE);
        write_block_cell(w_mat, data_cols, n_blks, hbase + BLK_FCOL, col_idx, Kb::ONE);

        // 11: PK (`pk = H_PK(spend_sk[0..8], nk[8..16], 0..0)`)
        hash_inputs[11][0..8].copy_from_slice(&inp.spend_sk);
        hash_inputs[11][8..16].copy_from_slice(&inp.nk);
        // 12: Input Note (`v0, v1, v2` at lanes `16..19`, `asset_id` at `19..21`)
        hash_inputs[12][0..8].copy_from_slice(&pk_in);
        hash_inputs[12][8..16].copy_from_slice(&inp.rho);
        hash_inputs[12][16] = v0;
        hash_inputs[12][17] = v1;
        hash_inputs[12][18] = v2;
        hash_inputs[12][19] = inp.asset_id[0];
        hash_inputs[12][20] = inp.asset_id[1];
        // 13: Nullifier (`nf = H_NF(nk[0..8], rho[8..16], global_pos)`)
        hash_inputs[13][0..8].copy_from_slice(&inp.nk);
        hash_inputs[13][8..16].copy_from_slice(&inp.rho);
        hash_inputs[13][16] = Kb(global_pos);

        // 14 & 15: Output notes (half 0) or all-zero dummy preimages (half 1)
        let mut cm_chg = ZERO_NOTE_DIGEST;
        let mut cm_bob = ZERO_NOTE_DIGEST;
        if is_half0 {
            if wit.has_chg {
                if !is_canonical_digest(&wit.chg_owner_pk) || !is_canonical_digest(&wit.chg_rho) {
                    return Err("non-canonical chg witness");
                }
                let (cv0, cv1, cv2) = amount_to_limbs(wit.chg_amount);
                hash_inputs[14][0..8].copy_from_slice(&wit.chg_owner_pk);
                hash_inputs[14][8..16].copy_from_slice(&wit.chg_rho);
                hash_inputs[14][16] = cv0;
                hash_inputs[14][17] = cv1;
                hash_inputs[14][18] = cv2;
                hash_inputs[14][19] = inp.asset_id[0];
                hash_inputs[14][20] = inp.asset_id[1];
                cm_chg = hash_note(&wit.chg_owner_pk, &wit.chg_rho, cv0, cv1, cv2, inp.asset_id);
            }
            if wit.has_bob {
                if !is_canonical_digest(&wit.bob_owner_pk) || !is_canonical_digest(&wit.bob_rho) {
                    return Err("non-canonical bob witness");
                }
                let (bv0, bv1, bv2) = amount_to_limbs(wit.bob_amount);
                hash_inputs[15][0..8].copy_from_slice(&wit.bob_owner_pk);
                hash_inputs[15][8..16].copy_from_slice(&wit.bob_rho);
                hash_inputs[15][16] = bv0;
                hash_inputs[15][17] = bv1;
                hash_inputs[15][18] = bv2;
                hash_inputs[15][19] = inp.asset_id[0];
                hash_inputs[15][20] = inp.asset_id[1];
                cm_bob = hash_note(&wit.bob_owner_pk, &wit.bob_rho, bv0, bv1, bv2, inp.asset_id);
            }
        }

        // Run all 16 Poseidon2-t32 traces and populate W_in, S_2, S_4, S_6, W_part (R_P = 31!)
        for h_slot in 0..16 {
            let tr_p2 = poseidon2_trace(&hash_inputs[h_slot], HALF_TWEAKS[h_slot]);
            for l in 0..P2_T {
                write_block_cell(w_mat, data_cols, n_blks, hbase + BLK_WIN + l, h_slot, hash_inputs[h_slot][l]);
                write_block_cell(w_mat, data_cols, n_blks, hbase + BLK_S2 + l, h_slot, tr_p2.full_in[2][l]);
                write_block_cell(w_mat, data_cols, n_blks, hbase + BLK_S4 + l, h_slot, tr_p2.full_in[4][l]);
                write_block_cell(w_mat, data_cols, n_blks, hbase + BLK_S6 + l, h_slot, tr_p2.full_in[6][l]);
            }
            for p in 0..P2_RP {
                write_block_cell(w_mat, data_cols, n_blks, hbase + BLK_WPART + p, h_slot, tr_p2.part_u[p]);
            }
            traces.push(tr_p2);
        }

        // Wipe temporary witness hash_inputs array on stack before returning!
        for row in &mut hash_inputs {
            for v in row.iter_mut() {
                unsafe { core::ptr::write_volatile(&mut v.0, 0); }
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);

        Ok((nf, cm_chg, cm_bob, peak_root_computed, h10_out))
    }

    /// Evaluate exact `sum_x eq(r_g, x_{<g}) * G(x)` for a committed Libra mask `g_coeffs`.
    fn eval_libra_mask_sum(g_coeffs: &[Kb4], v: usize, g: usize, degs: &[usize], r_g: &[Kb4]) -> Kb4 {
        let pow2_ng = Kb(1u32 << (v - g));
        let pow2_ng_m1 = if v > g { Kb(1u32 << (v - g - 1)) } else { Kb::ZERO };
        let mut acc = g_coeffs[0].scale(pow2_ng);
        let mut idx = 1usize;
        for k in 0..v {
            let mut s_k = Kb4::ZERO;
            for _ in 0..degs[k] {
                s_k = s_k.add(g_coeffs[idx]);
                idx += 1;
            }
            if k < g {
                acc = acc.add(r_g[k].mul(s_k).scale(pow2_ng));
            } else {
                acc = acc.add(s_k.scale(pow2_ng_m1));
            }
        }
        acc
    }

    /// Generic Prover for mixed Gruen (`0..g`) + standard (`g..v`) ZK cubic sumcheck with `X_0(1-X_0)*z[0..4]`!
    /// Bit ordering: `bit 0` (LSB) is var `0` (folded first, pairing `2*i` and `2*i + 1`)!
    /// `x_tbl` / `rc_tbl` have length `n = 1 << v` indexed as `ig + (1<<g) * ing` (so Gruen vars are the `g` LSBs!).
    /// `v_ng` has length `1 << (v - g)` indexed by `ing`.
    #[allow(clippy::too_many_arguments)]
    fn prove_hybrid_cubic_zk<H: Sha256Backend>(
        v: usize,
        g: usize,
        degs: &[usize],
        r_g: &[Kb4],
        mut cur_x: ZeroizeKb4x4Vec,
        mut cur_rc: Vec<[Kb4; 4]>,
        mut cur_v: Vec<[Kb4; 4]>,
        g_coeffs: &[Kb4],
        z: &[Kb4; 4],
        tag_g: &[u8],
        tag_u: &[u8],
        w_sc: u8,
        gkr_elems: &mut Vec<Kb4>,
        pow_bytes: &mut Vec<u8>,
        tr: &mut FsTranscript<H>,
    ) -> Result<(Vec<Kb4>, [Kb4; 4]), &'static str> {
        let n_ng = 1usize << (v - g);
        let pow2_ng = Kb(1u32 << (v - g));
        let pow2_ng_m1 = if v > g { Kb(1u32 << (v - g - 1)) } else { Kb::ZERO };

        let mut offsets = Vec::with_capacity(v);
        let mut s_sum = ZeroizeKb4Vec(Vec::with_capacity(v));
        let mut off = 1usize;
        for &d in degs {
            offsets.push(off);
            let mut s = Kb4::ZERO;
            for t in 0..d {
                s = s.add(g_coeffs[off + t]);
            }
            s_sum.0.push(s);
            off += d;
        }

        let mut u_chals = Vec::with_capacity(v);
        let mut eq_pref = Kb4::ONE;
        let mut g_pref = g_coeffs[0];

        for k in 0..v {
            let d = degs[k];
            let half = cur_x.len() >> 1;
            let mut vals = Vec::with_capacity(d);

            if k < g {
                let rem_g = g - 1 - k;
                let n_rem_g = 1usize << rem_g;
                let mut rem_eq = vec![Kb4::ZERO; n_rem_g];
                build_eq_table(&r_g[k + 1..g], &mut rem_eq);
                let mut g_suf = Kb4::ZERO;
                for i in (k + 1)..g {
                    g_suf = g_suf.add(r_g[i].mul(s_sum[i]).scale(pow2_ng));
                }
                for i in g..v {
                    g_suf = g_suf.add(s_sum[i].scale(pow2_ng_m1));
                }
                let g_base = g_pref.scale(pow2_ng).add(g_suf);

                for pt_i in 0..d {
                    let t_u32 = if pt_i == 0 { 0u32 } else { (pt_i + 1) as u32 };
                    let t4 = Kb4::from_base(Kb(t_u32));
                    let om = Kb4::ONE.sub(t4);
                    let z_fac = if k == 0 { t4.mul(om) } else { Kb4::ZERO };
                    let mut acc = Kb4::ZERO;
                    for ing in 0..n_ng {
                        let v_row = &cur_v[ing];
                        if v_row[0] == Kb4::ZERO && v_row[1] == Kb4::ZERO && v_row[2] == Kb4::ZERO && v_row[3] == Kb4::ZERO {
                            continue;
                        }
                        let mut s_g = Kb4::ZERO;
                        let base_ing = ing * (n_rem_g << 1);
                        for ig in 0..n_rem_g {
                            let idx0 = base_ing + (ig << 1);
                            let idx1 = idx0 + 1;
                            let mut s_j = Kb4::ZERO;
                            for j in 0..4 {
                                let mut xv = om.mul(cur_x[idx0][j]).add(t4.mul(cur_x[idx1][j]));
                                if k == 0 {
                                    xv = xv.add(z_fac.mul(z[j]));
                                }
                                let rv = om.mul(cur_rc[idx0][j]).add(t4.mul(cur_rc[idx1][j]));
                                s_j = s_j.add(v_row[j].mul(xv.add(rv).cube()));
                            }
                            s_g = s_g.add(rem_eq[ig].mul(s_j));
                        }
                        acc = acc.add(s_g);
                    }
                    let mut gkt = Kb4::ZERO;
                    let mut tp = t4;
                    for t in 0..d {
                        gkt = gkt.add(g_coeffs[offsets[k] + t].mul(tp));
                        if t + 1 < d { tp = tp.mul(t4); }
                    }
                    let mask_t = eq_pref.mul(g_base.add(gkt.scale(pow2_ng)));
                    vals.push(eq_pref.mul(acc).add(mask_t));
                }
            } else {
                // Non-Gruen round k >= g: `cur_x`, `cur_rc`, `cur_v` all have exact length `2 * half`
                let p2_cur = Kb(1u32 << (v - 1 - k));
                let p2_sub = if k < v - 1 { Kb(1u32 << (v - 2 - k)) } else { Kb::ZERO };
                let mut g_suf = Kb4::ZERO;
                for i in (k + 1)..v {
                    g_suf = g_suf.add(s_sum[i].scale(p2_sub));
                }
                let g_base = g_pref.scale(p2_cur).add(g_suf);

                for pt_i in 0..d {
                    let t_u32 = if pt_i == 0 { 0u32 } else { (pt_i + 1) as u32 };
                    let t4 = Kb4::from_base(Kb(t_u32));
                    let om = Kb4::ONE.sub(t4);
                    let mut acc = Kb4::ZERO;
                    for i in 0..half {
                        let i0 = i << 1;
                        let i1 = i0 + 1;
                        for j in 0..4 {
                            let vv = om.mul(cur_v[i0][j]).add(t4.mul(cur_v[i1][j]));
                            if vv == Kb4::ZERO {
                                continue;
                            }
                            let xv = om.mul(cur_x[i0][j]).add(t4.mul(cur_x[i1][j]));
                            let rv = om.mul(cur_rc[i0][j]).add(t4.mul(cur_rc[i1][j]));
                            acc = acc.add(vv.mul(xv.add(rv).cube()));
                        }
                    }
                    let mut gkt = Kb4::ZERO;
                    let mut tp = t4;
                    for t in 0..d {
                        gkt = gkt.add(g_coeffs[offsets[k] + t].mul(tp));
                        if t + 1 < d { tp = tp.mul(t4); }
                    }
                    let mask_t = eq_pref.mul(g_base.add(gkt.scale(p2_cur)));
                    vals.push(eq_pref.mul(acc).add(mask_t));
                }
            }

            let g0 = gkr_elems.len();
            gkr_elems.extend_from_slice(&vals);
            grind_kb4_slice_pow_u16(tr, tag_g, &gkr_elems[g0..g0 + d], w_sc, pow_bytes)?;
            let uk = tr.squeeze_kb4_one(tag_u);
            u_chals.push(uk);

            let om_u = Kb4::ONE.sub(uk);
            let z_fac_u = if k == 0 { uk.mul(om_u) } else { Kb4::ZERO };
            let mut nxt_x = ZeroizeKb4x4Vec(Vec::with_capacity(half));
            let mut nxt_rc = Vec::with_capacity(half);
            for i in 0..half {
                let i0 = i << 1;
                let i1 = i0 + 1;
                let mut rx = [Kb4::ZERO; 4];
                let mut rr = [Kb4::ZERO; 4];
                for j in 0..4 {
                    let mut xv = om_u.mul(cur_x[i0][j]).add(uk.mul(cur_x[i1][j]));
                    if k == 0 {
                        xv = xv.add(z_fac_u.mul(z[j]));
                    }
                    rx[j] = xv;
                    rr[j] = om_u.mul(cur_rc[i0][j]).add(uk.mul(cur_rc[i1][j]));
                }
                nxt_x.0.push(rx);
                nxt_rc.push(rr);
            }
            cur_x = nxt_x;
            cur_rc = nxt_rc;
            if k >= g {
                let mut nxt_v = Vec::with_capacity(half);
                for i in 0..half {
                    let i0 = i << 1;
                    let i1 = i0 + 1;
                    let mut rv = [Kb4::ZERO; 4];
                    for j in 0..4 {
                        rv[j] = om_u.mul(cur_v[i0][j]).add(uk.mul(cur_v[i1][j]));
                    }
                    nxt_v.push(rv);
                }
                cur_v = nxt_v;
            } else {
                let ru = r_g[k].mul(uk);
                let eq_k = Kb4::ONE.sub(r_g[k]).sub(uk).add(ru).add(ru);
                eq_pref = eq_pref.mul(eq_k);
            }
            let mut tp = uk;
            for t in 0..d {
                g_pref = g_pref.add(g_coeffs[offsets[k] + t].mul(tp));
                if t + 1 < d { tp = tp.mul(uk); }
            }
        }

        Ok((u_chals, cur_x[0]))
    }

    /// Production OS-CSPRNG entry point: samples a fresh 32-byte proving seed from OS entropy!
    /// Fails cleanly on `wasm32` / targets without OS RNG (use `prove_audren_proof_with_entropy` with WebCrypto).
    pub fn prove_audren_proof_random<H: Sha256Backend>(
        h: H,
        wit: &mut AudrenSpendWitness,
    ) -> Result<(Vec<u8>, AudrenComputedPublic), &'static str> {
        crate::fill_os_random(&mut wit.rng_seed).map_err(|_| "OS CSPRNG unavailable")?;
        prove_audren_proof_with_budget(h, wit, DEFAULT_MAX_GRIND_ITERS)
    }

    /// Low-level / test / WebCrypto-entropy-supplied entry point: caller MUST pass fresh 32-byte entropy in `wit.rng_seed`!
    pub fn prove_audren_proof<H: Sha256Backend>(
        h: H,
        wit: &AudrenSpendWitness,
    ) -> Result<(Vec<u8>, AudrenComputedPublic), &'static str> {
        prove_audren_proof_with_budget(h, wit, DEFAULT_MAX_GRIND_ITERS)
    }

    #[cfg(test)]
    #[derive(Clone, Copy)]
    pub(crate) enum LinFoldForgeMode {
        /// Pre-commits `sum_g_lin + sgl_delta` BEFORE `LINP|`/`LLIN|`/`RHOG|`, solves ALL PoWs honestly -> MUST fail at LVCS (`8206`)!
        PreCommitSglShift { pub_delta: u64, sgl_delta: Kb4 },
        /// Post-LLIN SGL patch: computes `delta_lin = <A, W> - rhs_lin` AFTER `LLIN|` and retroactively patches
        /// `gkr_elems[g_sgl] = true_sum_g + delta_lin / rho_g`. Passes 100% if `SGL|` is ever omitted from `tr`; MUST fail `8390` when `SGL|` is absorbed!
        PostLlinSglPatch { pub_delta: u64 },
    }

    /// Full 5-stage Perfect-ZK prover with explicit bounded PoW/auth work budget.
    pub fn prove_audren_proof_with_budget<H: Sha256Backend>(
        h: H,
        wit: &AudrenSpendWitness,
        max_grind_iters: u32,
    ) -> Result<(Vec<u8>, AudrenComputedPublic), &'static str> {
        prove_audren_proof_internal(h, wit, max_grind_iters, None, 0)
    }

    /// Test-only full-transcript adaptive adversary for mutation-tested negative verification!
    #[cfg(test)]
    pub(crate) fn prove_audren_proof_with_forgery<H: Sha256Backend>(
        h: H,
        wit: &AudrenSpendWitness,
        mode: LinFoldForgeMode,
    ) -> Result<(Vec<u8>, AudrenComputedPublic), &'static str> {
        prove_audren_proof_internal(h, wit, DEFAULT_MAX_GRIND_ITERS, Some(mode), 0)
    }

    /// Test-only helper that simulates per-round `u16` PoW exhaustion on attempts `< fail_u16_below`.
    #[cfg(test)]
    pub(crate) fn prove_audren_proof_with_forced_u16_exhaustion<H: Sha256Backend>(
        h: H,
        wit: &AudrenSpendWitness,
        max_grind_iters: u32,
        fail_u16_below: u32,
    ) -> Result<(Vec<u8>, AudrenComputedPublic), &'static str> {
        prove_audren_proof_internal(h, wit, max_grind_iters, None, fail_u16_below)
    }

    #[cfg(not(test))]
    type LinFoldForgeOpt = Option<()>;
    #[cfg(test)]
    type LinFoldForgeOpt = Option<LinFoldForgeMode>;

    fn prove_audren_proof_internal<H: Sha256Backend>(
        h: H,
        wit: &AudrenSpendWitness,
        max_grind_iters: u32,
        forge: LinFoldForgeOpt,
        fail_u16_below: u32,
    ) -> Result<(Vec<u8>, AudrenComputedPublic), &'static str> {
        let (sw_p, n_halves) = suite_params(wit.suite_id).map_err(|_| "unknown suite_id")?;
        // Validate `target_auth_cap` BEFORE doing any expensive NTT / Merkle work!
        let auth_cap = resolve_auth_cap(&sw_p, wit.target_auth_cap)?;

        let log_m = if n_halves == 1 { 4 } else { 5 };
        let m_hashes = 16 * n_halves;
        let n_blks = sw_p.data_cols / 16;
        let w_rows = sw_p.data_rows - 4;
        let ml = mask_layout(n_halves);

        // Preflight witness & balance checks
        if wit.pub_total == 0 && (wit.pub_asset[0].0 != 0 || wit.pub_asset[1].0 != 0) {
            return Err("pub_asset must be [0, 0] when pub_total == 0");
        }
        if wit.pub_total > 0 && wit.pub_asset != wit.in1.asset_id {
            return Err("pub_asset mismatch with input asset");
        }
        let in_sum: u128 = if n_halves == 1 {
            if wit.in2.is_some() {
                return Err("1-in suite cannot take in2");
            }
            wit.in1.amount as u128
        } else {
            let in2 = wit.in2.as_ref().ok_or("2-in suite requires in2")?;
            if in2.asset_id != wit.in1.asset_id {
                return Err("in1 and in2 asset mismatch");
            }
            if in2.base_pos + in2.local_path == wit.in1.base_pos + wit.in1.local_path {
                return Err("duplicate input note position in 2-in merge");
            }
            wit.in1.amount as u128 + in2.amount as u128
        };
        let chg_amt = if wit.has_chg { wit.chg_amount } else { 0 };
        let bob_amt = if wit.has_bob { wit.bob_amount } else { 0 };
        if in_sum != (chg_amt as u128 + bob_amt as u128 + wit.pub_total as u128) {
            return Err("balance conservation violated");
        }

        // 1. Populate pre-mask witness matrix `w_data_base` (`0..w_rows` in `0..data_cols`) ONCE.
        let mut w_data_base = ZeroizeKbVec(vec![Kb::ZERO; w_rows * sw_p.data_cols]);
        let mut traces = Vec::with_capacity(m_hashes);

        let (nf1, cm_chg, cm_bob, pk_root0, h10_out0) = populate_half(
            &wit.in1, true, wit, &mut w_data_base, sw_p.data_cols, n_blks, 0, &mut traces,
        )?;
        let (nf2, pk_root1, h10_out1) = if let Some(ref in2) = wit.in2 {
            let (nf2, _, _, pr1, h10_1) = populate_half(
                in2, false, wit, &mut w_data_base, sw_p.data_cols, n_blks, 1, &mut traces,
            )?;
            (nf2, pr1, h10_1)
        } else {
            ([Kb::ZERO; 8], [Kb::ZERO; 8], [Kb::ZERO; 8])
        };
        let peak_roots = [pk_root0, pk_root1];
        let h10_outs = [h10_out0, h10_out1];
        // Commit `D10[half][0..8]` into `w_data_base` BEFORE `smallwood_commit` (ZERO extra rows!).
        for half in 0..n_halves {
            for l in 0..8 {
                let (dblk, dcol) = d10_cell(n_halves, half, l);
                write_block_cell(&mut w_data_base, sw_p.data_cols, n_blks, dblk, dcol, h10_outs[half][l]);
            }
        }

        // Populate 32 base-4 digits (`q ∈ {0, 1, 2, 3}`) & exact base-2^22 binary carry bits!
        let (cv0, cv1, _) = amount_to_limbs(chg_amt);
        let (bv0, bv1, _) = amount_to_limbs(bob_amt);
        let (pv0, pv1, _) = amount_to_limbs(wit.pub_total);
        let (in1_v0, in1_v1, _) = amount_to_limbs(wit.in1.amount);
        let (in2_v0, in2_v1, _) = if let Some(ref in2) = wit.in2 {
            amount_to_limbs(in2.amount)
        } else {
            (Kb::ZERO, Kb::ZERO, Kb::ZERO)
        };
        let out_v0_sum = cv0.0 as u64 + bv0.0 as u64 + pv0.0 as u64;
        let c0_out = (out_v0_sum / BASE_2_22) as u32;
        let out_v1_sum = cv1.0 as u64 + bv1.0 as u64 + pv1.0 as u64 + c0_out as u64;
        let c1_out = (out_v1_sum / BASE_2_22) as u32;
        let c0_a = u32::from(c0_out >= 1);
        let c0_b = u32::from(c0_out >= 2);
        let c1_a = u32::from(c1_out >= 1);
        let c1_b = u32::from(c1_out >= 2);
        debug_assert!(c0_out <= 2 && c1_out <= 2);

        let q_chg = amount_to_32_quats(chg_amt);
        let q_bob = amount_to_32_quats(bob_amt);
        for i in 0..16 {
            write_block_cell(&mut w_data_base, sw_p.data_cols, n_blks, BLK_TR_CLO, i, q_chg[i]);
            write_block_cell(&mut w_data_base, sw_p.data_cols, n_blks, BLK_TR_CHI, i, q_chg[16 + i]);
            write_block_cell(&mut w_data_base, sw_p.data_cols, n_blks, BLK_TR_BLO, i, q_bob[i]);
            write_block_cell(&mut w_data_base, sw_p.data_cols, n_blks, BLK_TR_BHI, i, q_bob[16 + i]);
        }
        write_block_cell(&mut w_data_base, sw_p.data_cols, n_blks, BLK_B1, 11, Kb(c0_a));
        write_block_cell(&mut w_data_base, sw_p.data_cols, n_blks, BLK_B1, 12, Kb(c0_b));
        write_block_cell(&mut w_data_base, sw_p.data_cols, n_blks, BLK_B1, 13, Kb(c1_a));
        write_block_cell(&mut w_data_base, sw_p.data_cols, n_blks, BLK_B1, 14, Kb(c1_b));
        if n_halves == 2 {
            let in_v0_sum = in1_v0.0 as u64 + in2_v0.0 as u64;
            let c0_in = (in_v0_sum / BASE_2_22) as u32;
            let in_v1_sum = in1_v1.0 as u64 + in2_v1.0 as u64 + c0_in as u64;
            let c1_in = (in_v1_sum / BASE_2_22) as u32;
            debug_assert!(c0_in <= 1 && c1_in <= 1);
            write_block_cell(&mut w_data_base, sw_p.data_cols, n_blks, HALF0_BLOCKS + BLK_B0, 11, Kb(c0_in));
            write_block_cell(&mut w_data_base, sw_p.data_cols, n_blks, HALF0_BLOCKS + BLK_B0, 12, Kb(c1_in));
        }

        // Validate computed public inputs with the EXACT same verifier preflight!
        #[cfg(test)]
        let forged_pub_total = match forge {
            Some(LinFoldForgeMode::PreCommitSglShift { pub_delta, .. })
            | Some(LinFoldForgeMode::PostLlinSglPatch { pub_delta }) => wit.pub_total + pub_delta,
            None => wit.pub_total,
        };
        #[cfg(not(test))]
        let forged_pub_total = {
            let _ = forge;
            wit.pub_total
        };
        let pub_in = AudrenPublicInputs {
            suite_id: wit.suite_id,
            domain_ctx: &wit.domain_ctx,
            forest_roots: &wit.forest_roots,
            forest_base_pos: &wit.forest_base_pos,
            nf1,
            nf2,
            cm_chg,
            has_chg: wit.has_chg,
            cm_bob,
            has_bob: wit.has_bob,
            pub_total: forged_pub_total,
            pub_asset: wit.pub_asset,
        };
        validate_public_inputs(&pub_in).map_err(|_| "computed public inputs failed validation")?;

        // Hash pre-mask `w_data_base` canonically in LE u32 limbs ONCE before the bounded PoW retry loop!
        let w_data_hash = {
            let mut w_le = ZeroizeBytesVec(Vec::with_capacity(w_data_base.len() * 4));
            for &x in w_data_base.iter() {
                w_le.0.extend_from_slice(&x.0.to_le_bytes());
            }
            Zeroizing::new(h.hash_one(&w_le.0))
        };
        let mut pub_hdr = [0u8; 19];
        pub_hdr[0] = pub_in.suite_id;
        pub_hdr[1] = pub_in.has_chg as u8;
        pub_hdr[2] = pub_in.has_bob as u8;
        pub_hdr[3..11].copy_from_slice(&pub_in.pub_total.to_le_bytes());
        pub_hdr[11..15].copy_from_slice(&pub_in.pub_asset[0].0.to_le_bytes());
        pub_hdr[15..19].copy_from_slice(&pub_in.pub_asset[1].0.to_le_bytes());
        let pub_f_hash = hash_gkr_forest_snapshot(h, pub_in.forest_roots, pub_in.forest_base_pos);
        let pub_nf1_b = digest_to_bytes(&pub_in.nf1);
        let pub_nf2_b = digest_to_bytes(&pub_in.nf2);
        let pub_chg_b = digest_to_bytes(&pub_in.cm_chg);
        let pub_bob_b = digest_to_bytes(&pub_in.cm_bob);
        let auth_cap_le = (auth_cap as u32).to_le_bytes();

        let run_attempt = |attempt: u32| -> Result<(Vec<u8>, AudrenComputedPublic), &'static str> {
        #[cfg(test)]
        if attempt < fail_u16_below {
            return Err(ERR_POW_U16_EXHAUSTED);
        }
        #[cfg(not(test))]
        let _ = fail_u16_below;

        let mut htr = HedgeTranscript::new(h, b"AUDREN-PROVER-HEDGE-V1|");
        htr.absorb_slices(
            b"PUB|",
            &[&pub_hdr, &pub_f_hash, &pub_nf1_b, &pub_nf2_b, &pub_chg_b, &pub_bob_b, pub_in.domain_ctx],
        );
        htr.absorb_slices(b"HSEED|", &[&wit.rng_seed]);
        htr.absorb_slices(b"HWIT|", &[&*w_data_hash]);
        htr.absorb_slices(b"HCAP|", &[&auth_cap_le]);
        let attempt_le = attempt.to_le_bytes();
        htr.absorb_slices(b"HATT|", &[&attempt_le]);
        let hedged_seed = htr.finalize();

        let mut w_data = ZeroizeKbVec(w_data_base.0.clone());
        let mut w_mat = ZeroizeKbVec(vec![Kb::ZERO; sw_p.data_rows * sw_p.row_len]);

        // 2. Sample ALL 100% Perfect-ZK masks (`M_14` + `G_Lin`) BEFORE SmallWood commitment (zeroized on drop!)
        let mut mask_prg = DetPrg::new(h, &hedged_seed, b"AUDREN-ZK-MASKS|");
        let mut m14 = ZeroizeKb4Vec(vec![Kb4::ZERO; ml.total_kb4]);
        for i in 0..ml.total_kb4 {
            let v = mask_prg.next_kb4();
            m14[i] = v;
            write_mask_kb4(&mut w_data, sw_p.data_cols, n_blks, ml.m14_blk_start, i, v);
        }
        for r in 0..w_rows {
            w_mat[r * sw_p.row_len..r * sw_p.row_len + sw_p.data_cols]
                .copy_from_slice(&w_data[r * sw_p.data_cols..(r + 1) * sw_p.data_cols]);
        }
        let mut a_lin = ZeroizeKb4Vec(vec![Kb4::ZERO; sw_p.data_cols]);
        for c in 0..sw_p.data_cols {
            let v = mask_prg.next_kb4();
            a_lin[c] = v;
            for l in 0..4 {
                w_mat[(w_rows + l) * sw_p.row_len + c] = v.0[l];
            }
        }
        let mut q_lin = ZeroizeKb4Vec(vec![Kb4::ZERO; sw_p.b_col]);
        for k in 0..sw_p.b_col {
            let v = mask_prg.next_kb4();
            q_lin[k] = v;
            for l in 0..4 {
                w_mat[(w_rows + l) * sw_p.row_len + sw_p.data_cols + k] = v.0[l];
            }
        }
        drop(mask_prg);

        // 3. Commit to full `w_mat` via SmallWood DECS+LVCS and run DECS prefix BEFORE GKR!
        let sw_state = smallwood_commit(h, &sw_p, &w_mat, &hedged_seed)?;
        let mut tr = FsTranscript::new(h, b"AUDREN-GKR|");
        absorb_public_inputs(h, &pub_in, &mut tr);
        tr.absorb_slices(b"COM|", &[&sw_state.salt, &sw_state.merkle_root]);
        let decs_bytes = smallwood_decs_prefix(&sw_state, &mut tr);

        let pow_expected = gkr_pow_bytes(n_halves, sw_p.b_col);
        let mut pow_bytes = Vec::with_capacity(pow_expected);
        let w_sc = w_pow_sc(n_halves);

        // 4. Init PoW + squeeze initial challenges (identical order to verifier)
        let init_nonce = tr.grind_absorb_pow_u16(b"INITP|", &[], W_POW_INIT)?;
        pow_bytes.extend_from_slice(&init_nonce.to_le_bytes());

        let mut gamma_8 = [Kb4::ZERO; 8];
        tr.squeeze_kb4(b"GAM8|", &mut gamma_8);
        let gamma_pos = tr.squeeze_kb4_one(b"GPOS|");
        let gamma_h = tr.squeeze_kb4_one(b"GH|");
        let mut q_h = [Kb4::ZERO; 5];
        tr.squeeze_kb4(b"QH|", &mut q_h[..log_m]);
        let mut q_b = [Kb4::ZERO; 3];
        tr.squeeze_kb4(b"QB|", &mut q_b);
        let mut q_j = [Kb4::ZERO; 2];
        tr.squeeze_kb4(b"QJ|", &mut q_j);
        let mut rho_r = [Kb4::ZERO; 4];
        tr.squeeze_kb4(b"RHOR|", &mut rho_r);
        let mut w_p_chk = [Kb4::ZERO; P2_RP];
        tr.squeeze_kb4(b"WPCHK|", &mut w_p_chk);

        let mut eq_qh = vec![Kb4::ZERO; m_hashes];
        build_eq_table(&q_h[..log_m], &mut eq_qh);
        let mut eq_qb = [Kb4::ZERO; 8];
        build_eq_table(&q_b, &mut eq_qb);
        let mut eq_qj = [Kb4::ZERO; 4];
        build_eq_table(&q_j, &mut eq_qj);
        let mut w_l_246 = [Kb4::ZERO; P2_T];
        for b in 0..8 {
            for j in 0..4 {
                w_l_246[b * 4 + j] = eq_qb[b].mul(eq_qj[j]);
            }
        }
        let mut a_s4 = [Kb4::ZERO; P2_T];
        let mut b_u3 = [Kb4::ZERO; P2_RP];
        let mut c_u1 = [Kb4::ZERO; P2_RP];
        let const_rc = partial_rounds_adjoint_bridge_into(&w_l_246, &w_p_chk, &mut a_s4, &mut b_u3, &mut c_u1);

        let mut v_246 = w_l_246;
        apply_m_ext_transpose_kb4(&mut v_246);
        let mut v_3 = a_s4;
        apply_m_ext_transpose_kb4(&mut v_3);
        let mut v_7 = [Kb4::ZERO; P2_T];
        v_7[..8].copy_from_slice(&gamma_8);
        apply_m_ext_transpose_kb4(&mut v_7);
        let mut v_a = [[Kb4::ZERO; P2_T]; 5];
        for l in 0..P2_T {
            v_a[0][l] = rho_r[0].mul(v_246[l]);
            v_a[1][l] = rho_r[1].mul(v_3[l]);
            v_a[2][l] = rho_r[2].mul(v_246[l]);
            v_a[3][l] = rho_r[3].mul(v_7[l]);
            v_a[4][l] = if l < P2_RP { rho_r[1].mul(b_u3[l]) } else { Kb4::ZERO };
        }

        // Compute TOP masked claims (`claim_forest_m` over `R_ext`, `claim_step_a_m`)
        let mut rg_flat = [Kb4::ZERO; FOREST_SUBTREES];
        for t in 0..FOREST_SUBTREES {
            rg_flat[t] = dot_kb4_base(&gamma_8, &wit.forest_roots[t])
                .add(gamma_pos.scale(Kb(wit.forest_base_pos[t])))
                .add(gamma_h.scale(Kb(forest_slot_height(t))));
        }
        let degs_f = [4usize, 2, 2, 2];
        let mut claim_forest_m = [Kb4::ZERO; 2];
        for half in 0..n_halves {
            let slot = if half == 0 { wit.in1.slot } else { wit.in2.as_ref().unwrap().slot } as usize;
            let sum_gf = eval_libra_mask_sum(&m14[ml.gf_off[half]..ml.gf_off[half] + 11], 4, 0, &degs_f, &[]);
            claim_forest_m[half] = rg_flat[slot].add(sum_gf);
        }

        // Build Step A tables (indexed as `h + m_hashes * (slot + 8 * b)`) and compute exact `real_sum_a`!
        let n_a = m_hashes * 64;
        let mut xa_tbl = ZeroizeKb4x4Vec(vec![[Kb4::ZERO; 4]; n_a]);
        let mut rca_tbl = vec![[Kb4::ZERO; 4]; n_a];
        let mut va_ng = vec![[Kb4::ZERO; 4]; 64];
        for slot in 0..5 {
            for b in 0..8 {
                for j in 0..4 {
                    va_ng[slot + 8 * b][j] = v_a[slot][b * 4 + j];
                }
            }
        }
        let mut real_sum_a = Kb4::ZERO;
        for h_i in 0..m_hashes {
            let tr_p2 = &traces[h_i];
            let tw = HALF_TWEAKS[h_i & 15];
            let mut s_h = Kb4::ZERO;
            for (slot, &r_round) in [1usize, 3, 5, 7].iter().enumerate() {
                for b in 0..8 {
                    let idx = h_i + m_hashes * (slot + 8 * b);
                    for j in 0..4 {
                        let lane = b * 4 + j;
                        let xv = Kb4::from_base(tr_p2.full_in[r_round][lane]);
                        let mut rc_b = Kb(crate::p2_consts::RC_EXT[r_round][lane]);
                        if r_round == 1 {
                            rc_b = rc_b.add(Kb(crate::p2_consts::TWEAK_RC[tw][lane]));
                        } else if r_round == 5 {
                            rc_b = rc_b.add(Kb(crate::p2_consts::TWEAK_RC_5[tw][lane]));
                        }
                        let rv = Kb4::from_base(rc_b);
                        xa_tbl[idx][j] = xv;
                        rca_tbl[idx][j] = rv;
                        s_h = s_h.add(v_a[slot][lane].mul(xv.add(rv).cube()));
                    }
                }
            }
            // slot 4 = W_part[0..P2_RP] (`P2_RP = 31` fits inside 8 blocks × 4 lanes!)
            for p in 0..P2_RP {
                let b = p >> 2;
                let j = p & 3;
                let idx = h_i + m_hashes * (4 + 8 * b);
                let xv = Kb4::from_base(tr_p2.part_u[p]);
                xa_tbl[idx][j] = xv;
                s_h = s_h.add(v_a[4][p].mul(xv.cube()));
            }
            real_sum_a = real_sum_a.add(eq_qh[h_i].mul(s_h));
        }

        let degs_a_1 = [6usize, 3, 3, 3, 4, 4, 4, 4, 4, 4];
        let degs_a_2 = [6usize, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4];
        let degs_a: &[usize] = if n_halves == 1 { &degs_a_1 } else { &degs_a_2 };
        let sum_ga = eval_libra_mask_sum(&m14[ml.ga_off..ml.ga_off + ml.ga_len], log_m + 6, log_m, degs_a, &q_h[..log_m]);
        let claim_step_a_m = real_sum_a.add(sum_ga);

        // Build NonLin tables & compute `claim_nl_m` BEFORE `TOP|` (prior to `RZ|`/`ZCH|`!)
        let mut ta = [[Kb4::ZERO; 16]; 2];
        for half in 0..n_halves {
            ta[half][0] = eq_qh[half * 16 + 12];
            for k in 1..MERKLE_DEPTH_4ARY {
                ta[half][k] = eq_qh[half * 16 + k - 1];
            }
        }
        let read_blk = |blk_id: usize, col: usize| -> Kb {
            let r = blk_id / n_blks;
            let c = (blk_id % n_blks) * 16 + col;
            w_data[r * sw_p.data_cols + c]
        };
        let mut nl_tbls = ZeroizeNonLinTables {
            h_tbl: [[[Kb4::ZERO; 16]; 12]; 2],
            tr_tbl: [[Kb4::ZERO; 16]; 4],
        };
        let h_tbl = &mut nl_tbls.h_tbl;
        for half in 0..n_halves {
            let hbase = half * HALF0_BLOCKS;
            let pr_g = dot_kb4_base(&gamma_8, &peak_roots[half]);
            let h10_g = dot_kb4_base(&gamma_8, &h10_outs[half]);
            for c in 0..16 {
                for ch in 0..4 {
                    let mut d = Kb4::ZERO;
                    for j in 0..8 {
                        d = d.add(gamma_8[j].scale(read_blk(hbase + BLK_WIN + ch * 8 + j, c)));
                    }
                    h_tbl[half][ch][c] = d;
                }
                h_tbl[half][4][c] = Kb4::from_base(read_blk(hbase + BLK_B0, c));
                h_tbl[half][5][c] = Kb4::from_base(read_blk(hbase + BLK_B1, c));
                h_tbl[half][6][c] = Kb4::from_base(read_blk(hbase + BLK_FROW, c));
                h_tbl[half][7][c] = Kb4::from_base(read_blk(hbase + BLK_FCOL, c));
                h_tbl[half][8][c] = Kb4::from_base(read_blk(hbase + BLK_ACT, c));
                h_tbl[half][9][c] = Kb4::from_base(read_blk(hbase + BLK_ACT_PREV, c));
                h_tbl[half][10][c] = pr_g;
                h_tbl[half][11][c] = h10_g;
            }
        }
        let tr_tbl = &mut nl_tbls.tr_tbl;
        for t in 0..4 {
            for c in 0..16 {
                tr_tbl[t][c] = Kb4::from_base(read_blk(BLK_TR_CLO + t, c));
            }
        }
        let mut real_nl_sum = Kb4::ZERO;
        for half in 0..n_halves {
            for c in 0..MERKLE_DEPTH_4ARY {
                let c0 = h_tbl[half][0][c];
                let c1 = h_tbl[half][1][c];
                let c2 = h_tbl[half][2][c];
                let c3 = h_tbl[half][3][c];
                let b0 = h_tbl[half][4][c];
                let b1 = h_tbl[half][5][c];
                let om0 = Kb4::ONE.sub(b0);
                let om1 = Kb4::ONE.sub(b1);
                let sel = om0.mul(om1).mul(c0)
                    .add(b0.mul(om1).mul(c1))
                    .add(om0.mul(b1).mul(c2))
                    .add(b0.mul(b1).mul(c3));
                real_nl_sum = real_nl_sum.sub(ta[half][c].mul(sel));
            }
        }
        let degs_nl = [9usize, 5, 5, 5];
        let gnl = &m14[ml.gnl_off..ml.gnl_off + ml.gnl_len];
        let sum_gnl = eval_libra_mask_sum(gnl, 4, 0, &degs_nl, &[]);
        let claim_nl_m = real_nl_sum.add(sum_gnl);

        let gkr_cnt = gkr_kb4_count(n_halves, sw_p.b_col);
        let mut gkr_elems = Vec::with_capacity(gkr_cnt);
        let g_top = gkr_elems.len();
        for half in 0..n_halves {
            gkr_elems.push(claim_forest_m[half]);
        }
        gkr_elems.push(claim_step_a_m);
        gkr_elems.push(claim_nl_m);
        absorb_kb4_slice(&mut tr, b"TOP|", &gkr_elems[g_top..]);

        // =====================================================================
        // STAGE 1: PROVE STEP A
        // =====================================================================
        let za = [m14[ml.za_off], m14[ml.za_off + 1], m14[ml.za_off + 2], m14[ml.za_off + 3]];
        let (u_a, s_a_tilde) = prove_hybrid_cubic_zk(
            log_m + 6,
            log_m,
            degs_a,
            &q_h[..log_m],
            xa_tbl,
            rca_tbl,
            va_ng,
            &m14[ml.ga_off..ml.ga_off + ml.ga_len],
            &za,
            b"SA|",
            b"UA|",
            w_sc,
            &mut gkr_elems,
            &mut pow_bytes,
            &mut tr,
        )?;
        let g_sae = gkr_elems.len();
        gkr_elems.extend_from_slice(&s_a_tilde);
        grind_kb4_slice_pow_u16(&mut tr, b"SAE|", &gkr_elems[g_sae..], W_POW_AE, &mut pow_bytes)?;

        let mut eq_uha = vec![Kb4::ZERO; m_hashes];
        build_eq_table(&u_a[..log_m], &mut eq_uha);
        let mut eq_ura = [Kb4::ZERO; 8];
        build_eq_table(&u_a[log_m..log_m + 3], &mut eq_ura);
        let mut eq_uba = [Kb4::ZERO; 8];
        build_eq_table(&u_a[log_m + 3..log_m + 6], &mut eq_uba);

        let mut r_ja = [Kb4::ZERO; 2];
        tr.squeeze_kb4(b"RJA|", &mut r_ja);
        let mut eq_ja = [Kb4::ZERO; 4];
        build_eq_table(&r_ja, &mut eq_ja);

        // Compute `val_part_m = eq_ura[4] * W_part(u_h_A, u_b_A, r_j_A) + m_part`
        let mut wp_eval_val = Kb4::ZERO;
        for h_i in 0..m_hashes {
            let mut s = Kb4::ZERO;
            for p in 0..P2_RP {
                s = s.add(eq_uba[p >> 2].mul(eq_ja[p & 3]).scale(traces[h_i].part_u[p]));
            }
            wp_eval_val = wp_eval_val.add(eq_uha[h_i].mul(s));
        }
        let val_part_m = eq_ura[4].mul(wp_eval_val).add(m14[ml.mpart_off]);

        // Compute Step B real sum (`sum_{r=0..3} eq_ura[r] * S_{2r+1}(u_h_A, u_b_A, r_j_A)`)
        let scale_r_odd = Kb4::ONE.sub(u_a[log_m + 2]);
        let (y0, y1, y2, y3) = (eq_ja[0], eq_ja[1], eq_ja[2], eq_ja[3]);
        let t0123 = y0.add(y1).add(y2).add(y3);
        let q_b_lanes = [
            t0123.add(y0).add(y3.add(y3)).mul(scale_r_odd),
            t0123.add(y0.add(y0)).add(y1).mul(scale_r_odd),
            t0123.add(y1.add(y1)).add(y2).mul(scale_r_odd),
            t0123.add(y2.add(y2)).add(y3).mul(scale_r_odd),
        ];
        let mut vb_ng = vec![[Kb4::ZERO; 4]; 8];
        for b in 0..8 {
            let sb = eq_uba[b].add(Kb4::ONE);
            for j in 0..4 {
                vb_ng[b][j] = q_b_lanes[j].mul(sb);
            }
        }
        let n_b = m_hashes * 32; // 4 slots × 8 blocks
        let mut xb_tbl = ZeroizeKb4x4Vec(vec![[Kb4::ZERO; 4]; n_b]);
        let mut rcb_tbl = vec![[Kb4::ZERO; 4]; n_b];
        let mut eq_ur_2 = [Kb4::ZERO; 4];
        build_eq_table(&u_a[log_m..log_m + 2], &mut eq_ur_2);
        let mut real_sum_b = Kb4::ZERO;
        for h_i in 0..m_hashes {
            let tr_p2 = &traces[h_i];
            for (slot, &r_round) in [0usize, 2, 4, 6].iter().enumerate() {
                let mut s_rb = Kb4::ZERO;
                for b in 0..8 {
                    let idx = h_i + m_hashes * (slot + 4 * b);
                    for j in 0..4 {
                        let lane = b * 4 + j;
                        let xv = Kb4::from_base(tr_p2.full_in[r_round][lane]);
                        let rv = Kb4::from_base(Kb(crate::p2_consts::RC_EXT[r_round][lane]));
                        xb_tbl[idx][j] = xv;
                        rcb_tbl[idx][j] = rv;
                        s_rb = s_rb.add(vb_ng[b][j].mul(xv.add(rv).cube()));
                    }
                }
                real_sum_b = real_sum_b.add(eq_uha[h_i].mul(eq_ur_2[slot]).mul(s_rb));
            }
        }

        let degs_b_1 = [6usize, 3, 3, 3, 3, 3, 4, 4, 4];
        let degs_b_2 = [6usize, 3, 3, 3, 3, 3, 3, 4, 4, 4];
        let degs_b: &[usize] = if n_halves == 1 { &degs_b_1 } else { &degs_b_2 };
        let mut r_g_b = [Kb4::ZERO; 7];
        r_g_b[..log_m].copy_from_slice(&u_a[..log_m]);
        r_g_b[log_m] = u_a[log_m];
        r_g_b[log_m + 1] = u_a[log_m + 1];
        let sum_gb = eval_libra_mask_sum(&m14[ml.gb_off..ml.gb_off + ml.gb_len], log_m + 5, log_m + 2, degs_b, &r_g_b[..log_m + 2]);
        let claim_step_b_m = real_sum_b.add(sum_gb);

        let g_pm = gkr_elems.len();
        gkr_elems.push(val_part_m);
        gkr_elems.push(claim_step_b_m);
        absorb_kb4_slice(&mut tr, b"PBM|", &gkr_elems[g_pm..]);

        // =====================================================================
        // STAGE 2: PROVE STEP B
        // =====================================================================
        let zb = [m14[ml.zb_off], m14[ml.zb_off + 1], m14[ml.zb_off + 2], m14[ml.zb_off + 3]];
        let (u_b, s_b_tilde) = prove_hybrid_cubic_zk(
            log_m + 5,
            log_m + 2,
            degs_b,
            &r_g_b[..log_m + 2],
            xb_tbl,
            rcb_tbl,
            vb_ng,
            &m14[ml.gb_off..ml.gb_off + ml.gb_len],
            &zb,
            b"SB|",
            b"UB|",
            w_sc,
            &mut gkr_elems,
            &mut pow_bytes,
            &mut tr,
        )?;
        let g_sbe = gkr_elems.len();
        gkr_elems.extend_from_slice(&s_b_tilde);
        grind_kb4_slice_pow_u16(&mut tr, b"SBE|", &gkr_elems[g_sbe..], W_POW_AE, &mut pow_bytes)?;

        let mut eq_uhb = vec![Kb4::ZERO; m_hashes];
        build_eq_table(&u_b[..log_m], &mut eq_uhb);
        let mut eq_urb = [Kb4::ZERO; 4];
        build_eq_table(&u_b[log_m..log_m + 2], &mut eq_urb);
        let mut eq_ubb = [Kb4::ZERO; 8];
        build_eq_table(&u_b[log_m + 2..log_m + 5], &mut eq_ubb);

        let mut r_jb = [Kb4::ZERO; 2];
        tr.squeeze_kb4(b"RJB|", &mut r_jb);
        let mut eq_jb = [Kb4::ZERO; 4];
        build_eq_table(&r_jb, &mut eq_jb);

        // =====================================================================
        // STAGE 3: PROVE 16×16 TENSOR FOREST (Per Half, degs = [4, 2, 2, 2])
        // =====================================================================
        let mut u_fa = [[Kb4::ZERO; 4]; 2];
        let mut eq_fa = [[Kb4::ZERO; 16]; 2];
        let mut rg_col = [[Kb4::ZERO; 16]; 2];
        let mut vr_tilde = [Kb4::ZERO; 2];
        let mut vg_tilde = [Kb4::ZERO; 2];
        let mut gf_eval_target = [Kb4::ZERO; 2];

        for half in 0..n_halves {
            let slot = if half == 0 { wit.in1.slot } else { wit.in2.as_ref().unwrap().slot } as usize;
            let row_idx = slot >> 4;
            let col_idx = slot & 15;
            let mut frow_cur = [Kb4::ZERO; 16];
            frow_cur[row_idx] = Kb4::ONE;
            let mut rg_cur = [Kb4::ZERO; 16];
            for r in 0..FOREST_DIM {
                rg_cur[r] = rg_flat[r * FOREST_DIM + col_idx];
            }
            let gf = &m14[ml.gf_off[half]..ml.gf_off[half] + 11];
            let z_fr = m14[ml.zf_off[half]];
            let z_fc = m14[ml.zf_off[half] + 1];

            let f_offs = [1usize, 5, 7, 9];
            let mut s_f = [Kb4::ZERO; 4];
            for k in 0..4 {
                let mut s = Kb4::ZERO;
                for t in 0..degs_f[k] { s = s.add(gf[f_offs[k] + t]); }
                s_f[k] = s;
            }
            let mut g_pref = gf[0];
            let mut len = 16usize;
            for k in 0..4 {
                let d = degs_f[k];
                let half_len = len >> 1;
                let p2_cur = Kb(1u32 << (3 - k));
                let p2_sub = if k < 3 { Kb(1u32 << (2 - k)) } else { Kb::ZERO };
                let mut g_suf = Kb4::ZERO;
                for i in (k + 1)..4 {
                    g_suf = g_suf.add(s_f[i].scale(p2_sub));
                }
                let g_base = g_pref.scale(p2_cur).add(g_suf);
                let mut vals = [Kb4::ZERO; 4];
                for pt_i in 0..d {
                    let t_u32 = if pt_i == 0 { 0u32 } else { (pt_i + 1) as u32 };
                    let t4 = Kb4::from_base(Kb(t_u32));
                    let om = Kb4::ONE.sub(t4);
                    let z_fac = if k == 0 { t4.mul(om) } else { Kb4::ZERO };
                    let mut acc = Kb4::ZERO;
                    for i in 0..half_len {
                        let i0 = i << 1;
                        let i1 = i0 + 1;
                        let mut vr = om.mul(frow_cur[i0]).add(t4.mul(frow_cur[i1]));
                        let mut vg = om.mul(rg_cur[i0]).add(t4.mul(rg_cur[i1]));
                        if k == 0 {
                            vr = vr.add(z_fac.mul(z_fr));
                            vg = vg.add(z_fac.mul(z_fc));
                        }
                        acc = acc.add(vr.mul(vg));
                    }
                    let mut gkt = Kb4::ZERO;
                    let mut tp = t4;
                    for t in 0..d {
                        gkt = gkt.add(gf[f_offs[k] + t].mul(tp));
                        if t + 1 < d { tp = tp.mul(t4); }
                    }
                    vals[pt_i] = acc.add(g_base).add(gkt.scale(p2_cur));
                }
                let g0 = gkr_elems.len();
                gkr_elems.extend_from_slice(&vals[..d]);
                grind_kb4_slice_pow_u16(&mut tr, b"FA|", &gkr_elems[g0..g0 + d], w_sc, &mut pow_bytes)?;
                let uk = tr.squeeze_kb4_one(b"UFA|");
                u_fa[half][k] = uk;
                let om_u = Kb4::ONE.sub(uk);
                let z_fac_u = if k == 0 { uk.mul(om_u) } else { Kb4::ZERO };
                for i in 0..half_len {
                    let i0 = i << 1;
                    let i1 = i0 + 1;
                    let mut vr = om_u.mul(frow_cur[i0]).add(uk.mul(frow_cur[i1]));
                    let mut vg = om_u.mul(rg_cur[i0]).add(uk.mul(rg_cur[i1]));
                    if k == 0 {
                        vr = vr.add(z_fac_u.mul(z_fr));
                        vg = vg.add(z_fac_u.mul(z_fc));
                    }
                    frow_cur[i] = vr;
                    rg_cur[i] = vg;
                }
                len = half_len;
                let mut tp = uk;
                for t in 0..d {
                    g_pref = g_pref.add(gf[f_offs[k] + t].mul(tp));
                    if t + 1 < d { tp = tp.mul(uk); }
                }
            }
            vr_tilde[half] = frow_cur[0];
            vg_tilde[half] = rg_cur[0];
            gf_eval_target[half] = g_pref;
            let g_fe = gkr_elems.len();
            gkr_elems.push(vr_tilde[half]);
            gkr_elems.push(vg_tilde[half]);
            absorb_kb4_slice(&mut tr, b"FE|", &gkr_elems[g_fe..]);

            build_eq_table(&u_fa[half], &mut eq_fa[half]);
            for col in 0..FOREST_DIM {
                let mut s = Kb4::ZERO;
                for r in 0..FOREST_DIM {
                    s = s.add(eq_fa[half][r].mul(rg_flat[r * FOREST_DIM + col]));
                }
                rg_col[half][col] = s;
            }
        }

        // =====================================================================
        // STAGE 4: PROVE NONLIN (`claim_nl_m` already committed in `TOP|`!)
        // =====================================================================
        let z_nonce = tr.grind_absorb_pow_u16(b"ZP|", &[], W_POW_Z)?;
        pow_bytes.extend_from_slice(&z_nonce.to_le_bytes());
        let mut r_z = [Kb4::ZERO; 4];
        tr.squeeze_kb4(b"RZ|", &mut r_z);
        let z_chal = tr.squeeze_kb4_one(b"ZCH|");

        let mut eq_rz = [Kb4::ZERO; 16];
        build_eq_table(&r_z, &mut eq_rz);

        let nl_offs = [1usize, 10, 15, 20];
        let mut s_nl = [Kb4::ZERO; 4];
        for k in 0..4 {
            let mut s = Kb4::ZERO;
            for t in 0..degs_nl[k] { s = s.add(gnl[nl_offs[k] + t]); }
            s_nl[k] = s;
        }
        let mut eq_10 = [Kb4::ZERO; 16];
        eq_10[10] = Kb4::ONE;
        let mut in_merkle = [Kb4::ZERO; 16];
        for c in 0..MERKLE_DEPTH_4ARY {
            in_merkle[c] = Kb4::ONE;
        }

        let mut g_pref_nl = gnl[0];
        let mut u_nl = [Kb4::ZERO; 4];
        let mut len = 16usize;
        let two = Kb4::from_base(Kb::TWO);
        let three = Kb4::from_base(Kb::THREE);
        for k in 0..4 {
            let d = degs_nl[k];
            let half_len = len >> 1;
            let p2_cur = Kb(1u32 << (3 - k));
            let p2_sub = if k < 3 { Kb(1u32 << (2 - k)) } else { Kb::ZERO };
            let mut g_suf = Kb4::ZERO;
            for i in (k + 1)..4 {
                g_suf = g_suf.add(s_nl[i].scale(p2_sub));
            }
            let g_base = g_pref_nl.scale(p2_cur).add(g_suf);
            let mut vals = [Kb4::ZERO; 9];
            for pt_i in 0..d {
                let t_u32 = if pt_i == 0 { 0u32 } else { (pt_i + 1) as u32 };
                let t4 = Kb4::from_base(Kb(t_u32));
                let om = Kb4::ONE.sub(t4);
                let z_fac = if k == 0 { t4.mul(om) } else { Kb4::ZERO };
                let mut acc = Kb4::ZERO;
                for i in 0..half_len {
                    let i0 = i << 1;
                    let i1 = i0 + 1;
                    let ez = om.mul(eq_rz[i0]).add(t4.mul(eq_rz[i1]));
                    let e10 = om.mul(eq_10[i0]).add(t4.mul(eq_10[i1]));
                    let inm = om.mul(in_merkle[i0]).add(t4.mul(in_merkle[i1]));
                    let mut zp = z_chal; // Start at z_chal^1 so zero-check polynomial has ZERO constant term in z_chal!
                    let mut zk = 0usize;
                    for half in 0..n_halves {
                        let tau = om.mul(ta[half][i0]).add(t4.mul(ta[half][i1]));
                        let mut ev = [Kb4::ZERO; 12];
                        for q in 0..12 {
                            let mut vq = om.mul(h_tbl[half][q][i0]).add(t4.mul(h_tbl[half][q][i1]));
                            if k == 0 {
                                vq = vq.add(z_fac.mul(m14[ml.znl_off + zk]));
                            }
                            ev[q] = vq;
                            zk += 1;
                        }
                        let [c0, c1, c2, c3, b0, b1, fr, fc, act, act_prev, pr_t, h10_t] = ev;
                        let om0 = Kb4::ONE.sub(b0);
                        let om1 = Kb4::ONE.sub(b1);
                        let sel = om0.mul(om1).mul(c0)
                            .add(b0.mul(om1).mul(c1))
                            .add(om0.mul(b1).mul(c2))
                            .add(b0.mul(b1).mul(c3));
                        acc = acc.sub(tau.mul(sel));
                        let om_act = Kb4::ONE.sub(act);
                        let mut zh = b0.mul(b0.sub(Kb4::ONE)).mul(zp); zp = zp.mul(z_chal);
                        zh = zh.add(b1.mul(b1.sub(Kb4::ONE)).mul(zp)); zp = zp.mul(z_chal);
                        zh = zh.add(fr.mul(fr.sub(Kb4::ONE)).mul(zp)); zp = zp.mul(z_chal);
                        zh = zh.add(fc.mul(fc.sub(Kb4::ONE)).mul(zp)); zp = zp.mul(z_chal);
                        zh = zh.add(act.mul(act.sub(Kb4::ONE)).mul(zp)); zp = zp.mul(z_chal);
                        zh = zh.add(act.mul(Kb4::ONE.sub(act_prev)).mul(zp)); zp = zp.mul(z_chal);
                        zh = zh.add(inm.mul(b0).mul(om_act).mul(zp)); zp = zp.mul(z_chal);
                        zh = zh.add(inm.mul(b1).mul(om_act).mul(zp)); zp = zp.mul(z_chal);
                        zh = zh.add(act_prev.sub(act).mul(c0.sub(pr_t)).mul(zp)); zp = zp.mul(z_chal);
                        zh = zh.add(e10.mul(act).mul(h10_t.sub(pr_t)).mul(zp)); zp = zp.mul(z_chal);
                        acc = acc.add(ez.mul(zh));
                    }
                    for t in 0..4 {
                        let mut tv = om.mul(tr_tbl[t][i0]).add(t4.mul(tr_tbl[t][i1]));
                        if k == 0 {
                            tv = tv.add(z_fac.mul(m14[ml.znl_off + zk]));
                        }
                        zk += 1;
                        let zt = tv.mul(tv.sub(Kb4::ONE)).mul(tv.sub(two)).mul(tv.sub(three));
                        acc = acc.add(ez.mul(zt.mul(zp)));
                        zp = zp.mul(z_chal);
                    }
                }
                let mut gkt = Kb4::ZERO;
                let mut tp = t4;
                for t in 0..d {
                    gkt = gkt.add(gnl[nl_offs[k] + t].mul(tp));
                    if t + 1 < d { tp = tp.mul(t4); }
                }
                vals[pt_i] = acc.add(g_base).add(gkt.scale(p2_cur));
            }
            let g0 = gkr_elems.len();
            gkr_elems.extend_from_slice(&vals[..d]);
            grind_kb4_slice_pow_u16(&mut tr, b"NL|", &gkr_elems[g0..g0 + d], w_sc, &mut pow_bytes)?;
            let uk = tr.squeeze_kb4_one(b"UNL|");
            u_nl[k] = uk;
            let om_u = Kb4::ONE.sub(uk);
            let z_fac_u = if k == 0 { uk.mul(om_u) } else { Kb4::ZERO };
            for i in 0..half_len {
                let i0 = i << 1;
                let i1 = i0 + 1;
                eq_rz[i] = om_u.mul(eq_rz[i0]).add(uk.mul(eq_rz[i1]));
                eq_10[i] = om_u.mul(eq_10[i0]).add(uk.mul(eq_10[i1]));
                in_merkle[i] = om_u.mul(in_merkle[i0]).add(uk.mul(in_merkle[i1]));
                let mut zk = 0usize;
                for half in 0..n_halves {
                    ta[half][i] = om_u.mul(ta[half][i0]).add(uk.mul(ta[half][i1]));
                    for q in 0..12 {
                        let mut vq = om_u.mul(h_tbl[half][q][i0]).add(uk.mul(h_tbl[half][q][i1]));
                        if k == 0 {
                            vq = vq.add(z_fac_u.mul(m14[ml.znl_off + zk]));
                        }
                        h_tbl[half][q][i] = vq;
                        zk += 1;
                    }
                }
                for t in 0..4 {
                    let mut tv = om_u.mul(tr_tbl[t][i0]).add(uk.mul(tr_tbl[t][i1]));
                    if k == 0 {
                        tv = tv.add(z_fac_u.mul(m14[ml.znl_off + zk]));
                    }
                    tr_tbl[t][i] = tv;
                    zk += 1;
                }
            }
            len = half_len;
            let mut tp = uk;
            for t in 0..d {
                g_pref_nl = g_pref_nl.add(gnl[nl_offs[k] + t].mul(tp));
                if t + 1 < d { tp = tp.mul(uk); }
            }
        }

        let mut nl_h_evals = [[Kb4::ZERO; 12]; 2];
        let g_nle = gkr_elems.len();
        for half in 0..n_halves {
            for q in 0..12 {
                nl_h_evals[half][q] = h_tbl[half][q][0];
                gkr_elems.push(nl_h_evals[half][q]);
            }
        }
        let nl_tr_evals = [tr_tbl[0][0], tr_tbl[1][0], tr_tbl[2][0], tr_tbl[3][0]];
        gkr_elems.extend_from_slice(&nl_tr_evals);
        absorb_kb4_slice(&mut tr, b"NLE|", &gkr_elems[g_nle..]);

        let mut eq_unl = [Kb4::ZERO; 16];
        build_eq_table(&u_nl, &mut eq_unl);

        let eval_libra_direct = |g_coeffs: &[Kb4], v: usize, degs: &[usize], u: &[Kb4]| -> Kb4 {
            let mut acc = g_coeffs[0];
            let mut idx = 1usize;
            for k in 0..v {
                let mut pw = u[k];
                for t in 0..degs[k] {
                    acc = acc.add(g_coeffs[idx].mul(pw));
                    idx += 1;
                    if t + 1 < degs[k] { pw = pw.mul(u[k]); }
                }
            }
            acc
        };
        let ga_eval_target = eval_libra_direct(&m14[ml.ga_off..ml.ga_off + ml.ga_len], log_m + 6, degs_a, &u_a);
        let gb_eval_target = eval_libra_direct(&m14[ml.gb_off..ml.gb_off + ml.gb_len], log_m + 5, degs_b, &u_b);
        let gnl_eval_target = g_pref_nl;

        // =====================================================================
        // STAGE 5: PROVE LINFOLD (`SGL|` BEFORE `LINP|`/`LLIN|`/`RHOG|`, `rho_g` scaling!)
        // =====================================================================
        let mut sum_g_lin = Kb4::ZERO;
        for &v in a_lin.iter() {
            sum_g_lin = sum_g_lin.add(v);
        }
        #[cfg(test)]
        if let Some(LinFoldForgeMode::PreCommitSglShift { sgl_delta, .. }) = forge {
            sum_g_lin = sum_g_lin.add(sgl_delta);
        }
        let g_sgl = gkr_elems.len();
        gkr_elems.push(sum_g_lin);
        absorb_kb4_slice(&mut tr, b"SGL|", &gkr_elems[g_sgl..]);

        let lin_nonce = tr.grind_absorb_pow_u32(b"LINP|", &[], w_pow_lin(n_halves))?;
        pow_bytes.extend_from_slice(&lin_nonce.to_le_bytes());
        let lin_chal = tr.squeeze_kb4_one(b"LLIN|");
        let rho_g = tr.squeeze_kb4_one(b"RHOG|");
        if rho_g == Kb4::ZERO {
            return Err("zero rho_g challenge");
        }
        let li = LinearInputs {
            pub_in: &pub_in,
            n_halves,
            gamma_8: &gamma_8,
            gamma_pos,
            gamma_h,
            q_h: &q_h[..log_m],
            eq_qh: &eq_qh,
            rho_r,
            w_l_246: &w_l_246,
            c_u1: &c_u1,
            const_rc,
            claim_step_a_m,
            u_a: &u_a,
            eq_uha: &eq_uha,
            eq_ura,
            eq_uba,
            eq_ja,
            ga_eval_target,
            s_a_tilde,
            val_part_m,
            claim_step_b_m,
            u_b: &u_b,
            eq_uhb: &eq_uhb,
            eq_urb,
            eq_ubb,
            eq_jb,
            gb_eval_target,
            s_b_tilde,
            claim_forest_m,
            u_fa,
            eq_fa: &eq_fa,
            rg_col: &rg_col,
            gf_eval_target,
            vr_tilde,
            vg_tilde,
            claim_nl_m,
            u_nl,
            eq_unl: &eq_unl,
            gnl_eval_target,
            nl_h_evals,
            nl_tr_evals,
            lin_chal,
        };

        let mut a_mat = vec![Kb4::ZERO; w_rows * sw_p.data_cols];
        let rhs_lin = {
            let mut psink = ProverSink {
                a_mat: &mut a_mat,
                data_cols: sw_p.data_cols,
                n_blks,
                m14_blk_start: ml.m14_blk_start,
            };
            emit_all_linear_constraints(&li, &mut psink)
        };
        #[cfg(test)]
        if let Some(LinFoldForgeMode::PostLlinSglPatch { .. }) = forge {
            // Adversarial path: compute post-LLIN linear residual `<A, W> - rhs_lin` and patch `SGL|` retroactively!
            // If `SGL|` were NOT absorbed in `tr` before `LINP|`/`LLIN|`/`RHOG|`, `verify_audren_proof` would return `Ok(())`!
            let mut actual_aw = Kb4::ZERO;
            for r in 0..w_rows {
                for c in 0..sw_p.data_cols {
                    actual_aw = actual_aw.add(a_mat[r * sw_p.data_cols + c].scale(w_data[r * sw_p.data_cols + c]));
                }
            }
            let delta_lin = actual_aw.sub(rhs_lin);
            let patch = delta_lin.mul(rho_g.inv().unwrap());
            gkr_elems[g_sgl] = sum_g_lin.add(patch);
        }
        let _ = rhs_lin;

        // Pad `A` and `P` to `n_lin_pow = 1 << b_col` columns (`data_cols..n_lin_pow` are zero!)
        let n_lin_pow = 1usize << sw_p.b_col;
        let mut cur_a = vec![Kb4::ZERO; w_rows * n_lin_pow];
        let mut cur_p = ZeroizeKb4Vec(vec![Kb4::ZERO; w_rows * n_lin_pow]);
        for r in 0..w_rows {
            for c in 0..sw_p.data_cols {
                cur_a[r * n_lin_pow + c] = a_mat[r * sw_p.data_cols + c];
                cur_p[r * n_lin_pow + c] = Kb4::from_base(w_data[r * sw_p.data_cols + c]);
            }
        }
        let mut cur_alin = ZeroizeKb4Vec(vec![Kb4::ZERO; n_lin_pow]);
        for c in 0..sw_p.data_cols {
            cur_alin[c] = rho_g.mul(a_lin[c]);
        }
        let mut q_lin_s = ZeroizeKb4Vec(vec![Kb4::ZERO; sw_p.b_col]);
        for k in 0..sw_p.b_col {
            q_lin_s[k] = rho_g.mul(q_lin[k]);
        }

        let mut u_lin = [Kb4::ZERO; 6];
        let mut q_pref = Kb4::ZERO;
        let mut cur_len = n_lin_pow;
        for k in 0..sw_p.b_col {
            let half = cur_len >> 1;
            let pow2_rem = Kb(1u32 << (sw_p.b_col - 1 - k));
            let mut v0 = Kb4::ZERO;
            let mut v2 = Kb4::ZERO;
            let two = Kb4::from_base(Kb::TWO);
            let neg1 = Kb4::from_base(Kb::NEG_ONE);
            for r in 0..w_rows {
                let row_a = &cur_a[r * cur_len..(r + 1) * cur_len];
                let row_p = &cur_p[r * cur_len..(r + 1) * cur_len];
                for i in 0..half {
                    let i0 = i << 1;
                    let i1 = i0 + 1;
                    v0 = v0.add(row_a[i0].mul(row_p[i0]));
                    let a2 = neg1.mul(row_a[i0]).add(two.mul(row_a[i1]));
                    let p2 = neg1.mul(row_p[i0]).add(two.mul(row_p[i1]));
                    v2 = v2.add(a2.mul(p2));
                }
            }
            // Add `G_Lin` mask contribution!
            let mut g0_lin = Kb4::ZERO;
            let mut g2_lin = Kb4::ZERO;
            for i in 0..half {
                let i0 = i << 1;
                let i1 = i0 + 1;
                g0_lin = g0_lin.add(cur_alin[i0]);
                g2_lin = g2_lin.add(neg1.mul(cur_alin[i0]).add(two.mul(cur_alin[i1])));
            }
            v0 = v0.add(g0_lin).add(q_pref.scale(pow2_rem));
            v2 = v2.add(g2_lin).add(q_pref.add(q_lin_s[k].add(q_lin_s[k])).scale(pow2_rem));

            let g0 = gkr_elems.len();
            gkr_elems.push(v0);
            gkr_elems.push(v2);
            grind_kb4_slice_pow_u16(&mut tr, b"LF|", &gkr_elems[g0..g0 + 2], w_sc, &mut pow_bytes)?;
            let uk = tr.squeeze_kb4_one(b"ULF|");
            u_lin[k] = uk;

            let om_u = Kb4::ONE.sub(uk);
            let mut nxt_a = vec![Kb4::ZERO; w_rows * half];
            let mut nxt_p = ZeroizeKb4Vec(vec![Kb4::ZERO; w_rows * half]);
            for r in 0..w_rows {
                let ra = &cur_a[r * cur_len..(r + 1) * cur_len];
                let rp = &cur_p[r * cur_len..(r + 1) * cur_len];
                let na = &mut nxt_a[r * half..(r + 1) * half];
                let np = &mut nxt_p[r * half..(r + 1) * half];
                for i in 0..half {
                    let i0 = i << 1;
                    let i1 = i0 + 1;
                    na[i] = om_u.mul(ra[i0]).add(uk.mul(ra[i1]));
                    np[i] = om_u.mul(rp[i0]).add(uk.mul(rp[i1]));
                }
            }
            cur_a = nxt_a;
            cur_p = nxt_p;
            let mut nxt_alin = ZeroizeKb4Vec(vec![Kb4::ZERO; half]);
            for i in 0..half {
                nxt_alin[i] = om_u.mul(cur_alin[i << 1]).add(uk.mul(cur_alin[(i << 1) + 1]));
            }
            cur_alin = nxt_alin;
            q_pref = q_pref.add(q_lin_s[k].mul(uk.mul(uk.sub(Kb4::ONE))));
            cur_len = half;
        }
        assert_eq!(gkr_elems.len(), gkr_cnt);
        assert_eq!(pow_bytes.len(), pow_expected);

        // 5. Build LVCS `(row_weights, col_weights)` and finish SmallWood opening!
        let mut eq_ulin = vec![Kb4::ZERO; n_lin_pow];
        build_eq_table(&u_lin[..sw_p.b_col], &mut eq_ulin);
        let mut col_weights = vec![Kb4::ZERO; sw_p.row_len];
        col_weights[..sw_p.data_cols].copy_from_slice(&eq_ulin[..sw_p.data_cols]);
        for k in 0..sw_p.b_col {
            col_weights[sw_p.data_cols + k] = u_lin[k].mul(u_lin[k].sub(Kb4::ONE));
        }
        let mut row_weights = vec![Kb4::ZERO; sw_p.data_rows];
        for r in 0..w_rows {
            row_weights[r] = cur_a[r];
        }
        let mut u_pow = rho_g;
        for l in 0..4 {
            row_weights[w_rows + l] = u_pow;
            u_pow = u_pow.mul_u();
        }

        let tail_bytes = smallwood_lvcs_open(
            h,
            &sw_state,
            &row_weights,
            &col_weights,
            &mut tr,
            wit.target_auth_cap,
            max_grind_iters,
        )?;
        // `w_data`, `w_mat` (ZeroizeKbVec) and `traces` (P2Trace::drop) zeroize unconditionally on drop.
        drop(w_data);
        drop(w_mat);

        // Serialize final wire proof:
        // `[salt: 16] [merkle_root: 32] [decs_Q] [gkr_kb4] [gkr_pow_bytes] [rho_pow: 2 || lvcs_Y || opened_cols || ctr || auth_cnt || auth_bytes]`
        let gkr_bytes_len = packed31_len(gkr_cnt * 4);
        let mut proof = Vec::with_capacity(48 + decs_bytes.len() + gkr_bytes_len + pow_bytes.len() + tail_bytes.len());
        proof.extend_from_slice(&sw_state.salt);
        proof.extend_from_slice(&sw_state.merkle_root);
        proof.extend_from_slice(&decs_bytes);
        pack_kb4(&gkr_elems, &mut proof);
        proof.extend_from_slice(&pow_bytes);
        proof.extend_from_slice(&tail_bytes);

        Ok((proof, AudrenComputedPublic { nf1, nf2, cm_chg, cm_bob }))
        };

        for attempt in 0u32..MAX_PROVER_POW_ATTEMPTS {
            match run_attempt(attempt) {
                Ok(res) => return Ok(res),
                Err(e) if e == ERR_POW_U16_EXHAUSTED && attempt + 1 < MAX_PROVER_POW_ATTEMPTS => continue,
                Err(e) => return Err(e),
            }
        }
        Err(ERR_POW_U16_EXHAUSTED)
    }

    /// Prove an off-chain `0-TX` **Mode 3 Post-Quantum Proof Permission (`audren-permission/v2`)**
    /// supporting **BOTH `1-in` (`in1 >= min_threshold`) AND `2-in` sum (`in1 + in2 >= min_threshold`)**
    /// bound to `(expires_at_slot, verifier_id, scope_id, verifier_challenge)` under `"AUDR-MODE3-PERM|"`!
    /// Returns `(proof, nf1, nf2, cm_rem)` — zero Solana TXs, `~0.2 ms` verification, 100% Perfect-ZK!
    #[allow(clippy::too_many_arguments)]
    pub fn prove_mode3_permission<H: Sha256Backend>(
        h: H,
        suite_id: u8,
        program_id: &[u8; 32],
        epoch: u32,
        forest_roots: [Digest; FOREST_SUBTREES],
        forest_base_pos: [u32; FOREST_SUBTREES],
        in1: AudrenInputWitness,
        in2: Option<AudrenInputWitness>,
        min_threshold: u64,
        expires_at_slot: u64,
        verifier_id: &[u8; 32],
        scope_id: u32,
        verifier_challenge: &[u8; 32],
        rng_seed: [u8; 32],
    ) -> Result<(Vec<u8>, Digest, Digest, Digest), &'static str> {
        if min_threshold == 0 {
            return Err("Mode 3 requires min_threshold > 0");
        }
        let (_, n_halves) = suite_params(suite_id).map_err(|_| "unknown suite_id")?;
        let total_in: u128 = if n_halves == 1 {
            if in2.is_some() {
                return Err("1-in suite cannot take in2");
            }
            in1.amount as u128
        } else {
            let second = in2.as_ref().ok_or("2-in suite requires in2")?;
            if second.base_pos + second.local_path == in1.base_pos + in1.local_path {
                return Err("duplicate input note position in 2-in Mode 3 permission");
            }
            in1.amount as u128 + second.amount as u128
        };
        if total_in < min_threshold as u128 {
            return Err("note balance is below min_threshold");
        }
        let rem_u128 = total_in - min_threshold as u128;
        if rem_u128 > u64::MAX as u128 {
            return Err("remainder exceeds single u64 note");
        }
        let rem_amount = rem_u128 as u64;
        let asset_id = in1.asset_id;
        let pk_in = hash_pk(&in1.spend_sk, &in1.nk);
        let rng_seed = Zeroizing::new(rng_seed);
        let ctx = compute_mode3_permission_domain_ctx(
            h,
            program_id,
            epoch,
            min_threshold,
            asset_id,
            expires_at_slot,
            verifier_id,
            scope_id,
            verifier_challenge,
        );
        let m3_in = encode_mode3_input_projection(&in1, in2.as_ref());
        let m3_f_hash = hash_gkr_forest_snapshot(h, &forest_roots, &forest_base_pos);
        let m3_hdr_flags = [suite_id, n_halves as u8];
        let m3_rem_le = rem_amount.to_le_bytes();
        let mut m3_htr = HedgeTranscript::new(h, b"AUDREN-MODE3-HEDGE-V1|");
        m3_htr.absorb_slices(b"M3SEED|", &[&*rng_seed]);
        m3_htr.absorb_slices(b"M3HDR|", &[&m3_hdr_flags, &m3_rem_le]);
        m3_htr.absorb_slices(b"M3IN|", &[&m3_in.0]);
        m3_htr.absorb_slices(b"M3FR|", &[&m3_f_hash]);
        m3_htr.absorb_slices(b"M3CTX|", &[&ctx]);
        let rem_rho_seed = m3_htr.finalize();
        drop(m3_in);

        let mut prg = DetPrg::new(h, &rem_rho_seed, b"AUDR-MODE3-REM-RHO|");
        let mut rem_rho = [Kb::ZERO; 8];
        for r in &mut rem_rho {
            *r = prg.next_kb();
        }
        drop(prg);
        drop(rem_rho_seed);
        let wit = AudrenSpendWitness {
            suite_id,
            domain_ctx: ctx.to_vec(),
            forest_roots,
            forest_base_pos,
            in1,
            in2,
            chg_owner_pk: pk_in,
            chg_rho: rem_rho,
            chg_amount: rem_amount,
            has_chg: true,
            bob_owner_pk: [Kb::ZERO; 8],
            bob_rho: [Kb::ZERO; 8],
            bob_amount: 0,
            has_bob: false,
            pub_total: min_threshold,
            pub_asset: asset_id,
            rng_seed: *rng_seed,
            target_auth_cap: None,
        };
        let (pf, pub_out) = prove_audren_proof(h, &wit)?;
        Ok((pf, pub_out.nf1, pub_out.nf2, pub_out.cm_chg))
    }

    /// Explicit Perfect Zero-Knowledge **PPT Simulator** (ZERO access to any witness!):
    /// Samples i.i.d. uniform `sim_gkr` in `Kb4`, grinds valid per-round/stage PoW nonces, and verifies
    /// that `verify_audren_proof` passes 100% of Stages 1–5 + LVCS and stops ONLY at the SmallWood opening PoW/Merkle check!
    pub fn simulate_zk_gkr_transcript<H: Sha256Backend>(
        h: H,
        pub_in: &AudrenPublicInputs<'_>,
        sim_seed: &[u8; 32],
    ) -> Result<Vec<Kb4>, u32> {
        let (sw_p, n_halves) = validate_public_inputs(pub_in)?;
        let log_m = if n_halves == 1 { 4 } else { 5 };
        let gkr_cnt = gkr_kb4_count(n_halves, sw_p.b_col);
        let w_sc = w_pow_sc(n_halves);
        let mut prg = DetPrg::new(h, sim_seed, b"AUDREN-GKR-SIM|");
        let mut sim_gkr = Vec::with_capacity(gkr_cnt);
        for _ in 0..gkr_cnt {
            sim_gkr.push(prg.next_kb4());
        }
        let mut salt = [0u8; 16];
        let mut root = [0u8; 32];
        for i in 0..4 {
            salt[i * 4..(i + 1) * 4].copy_from_slice(&prg.next_u32().to_le_bytes());
        }
        for i in 0..8 {
            root[i * 4..(i + 1) * 4].copy_from_slice(&prg.next_u32().to_le_bytes());
        }
        let mut decs_q = vec![Kb::ZERO; sw_p.eta * sw_p.deg_plus_1()];
        for x in &mut decs_q {
            *x = prg.next_kb();
        }
        let mut decs_bytes = Vec::with_capacity(sw_p.decs_bytes_len());
        crate::field::pack_kb31(&decs_q, &mut decs_bytes);

        // Replay Fiat–Shamir transcript on uniform `sim_gkr` to grind valid per-round/stage PoW nonces (ZERO witness!)
        let mut tr = FsTranscript::new(h, b"AUDREN-GKR|");
        absorb_public_inputs(h, pub_in, &mut tr);
        tr.absorb_slices(b"COM|", &[&salt, &root]);
        let mut sc = AudrenVerifyScratch::zeroed();
        verify_decs_prefix(&sw_p, &decs_bytes, &mut tr, &mut sc.sw)?;

        let mut pow_bytes = Vec::with_capacity(gkr_pow_bytes(n_halves, sw_p.b_col));
        let init_nonce = tr.grind_absorb_pow_u16(b"INITP|", &[], W_POW_INIT).map_err(|_| 8392u32)?;
        pow_bytes.extend_from_slice(&init_nonce.to_le_bytes());
        let mut dummy8 = [Kb4::ZERO; 8];
        tr.squeeze_kb4(b"GAM8|", &mut dummy8);
        let _ = tr.squeeze_kb4_one(b"GPOS|");
        let _ = tr.squeeze_kb4_one(b"GH|");
        tr.squeeze_kb4(b"QH|", &mut dummy8[..log_m]);
        tr.squeeze_kb4(b"QB|", &mut dummy8[..3]);
        tr.squeeze_kb4(b"QJ|", &mut dummy8[..2]);
        tr.squeeze_kb4(b"RHOR|", &mut dummy8[..4]);
        let mut dwp = [Kb4::ZERO; P2_RP];
        tr.squeeze_kb4(b"WPCHK|", &mut dwp);

        let mut pos = 0usize;
        let top_n = n_halves + 2;
        absorb_kb4_slice(&mut tr, b"TOP|", &sim_gkr[pos..pos + top_n]);
        pos += top_n;
        let degs_a_1 = [6usize, 3, 3, 3, 4, 4, 4, 4, 4, 4];
        let degs_a_2 = [6usize, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4];
        let degs_a: &[usize] = if n_halves == 1 { &degs_a_1 } else { &degs_a_2 };
        for &d in degs_a {
            grind_kb4_slice_pow_u16(&mut tr, b"SA|", &sim_gkr[pos..pos + d], w_sc, &mut pow_bytes).map_err(|_| 8392u32)?;
            let _ = tr.squeeze_kb4_one(b"UA|");
            pos += d;
        }
        grind_kb4_slice_pow_u16(&mut tr, b"SAE|", &sim_gkr[pos..pos + 4], W_POW_AE, &mut pow_bytes).map_err(|_| 8392u32)?;
        pos += 4;
        tr.squeeze_kb4(b"RJA|", &mut dummy8[..2]);
        absorb_kb4_slice(&mut tr, b"PBM|", &sim_gkr[pos..pos + 2]);
        pos += 2;
        let degs_b_1 = [6usize, 3, 3, 3, 3, 3, 4, 4, 4];
        let degs_b_2 = [6usize, 3, 3, 3, 3, 3, 3, 4, 4, 4];
        let degs_b: &[usize] = if n_halves == 1 { &degs_b_1 } else { &degs_b_2 };
        for &d in degs_b {
            grind_kb4_slice_pow_u16(&mut tr, b"SB|", &sim_gkr[pos..pos + d], w_sc, &mut pow_bytes).map_err(|_| 8392u32)?;
            let _ = tr.squeeze_kb4_one(b"UB|");
            pos += d;
        }
        grind_kb4_slice_pow_u16(&mut tr, b"SBE|", &sim_gkr[pos..pos + 4], W_POW_AE, &mut pow_bytes).map_err(|_| 8392u32)?;
        pos += 4;
        tr.squeeze_kb4(b"RJB|", &mut dummy8[..2]);
        for _ in 0..n_halves {
            for &d in &[4usize, 2, 2, 2] {
                grind_kb4_slice_pow_u16(&mut tr, b"FA|", &sim_gkr[pos..pos + d], w_sc, &mut pow_bytes).map_err(|_| 8392u32)?;
                let _ = tr.squeeze_kb4_one(b"UFA|");
                pos += d;
            }
            absorb_kb4_slice(&mut tr, b"FE|", &sim_gkr[pos..pos + 2]);
            pos += 2;
        }
        let z_nonce = tr.grind_absorb_pow_u16(b"ZP|", &[], W_POW_Z).map_err(|_| 8392u32)?;
        pow_bytes.extend_from_slice(&z_nonce.to_le_bytes());
        tr.squeeze_kb4(b"RZ|", &mut dummy8[..4]);
        let _ = tr.squeeze_kb4_one(b"ZCH|");
        for &d in &[9usize, 5, 5, 5] {
            grind_kb4_slice_pow_u16(&mut tr, b"NL|", &sim_gkr[pos..pos + d], w_sc, &mut pow_bytes).map_err(|_| 8392u32)?;
            let _ = tr.squeeze_kb4_one(b"UNL|");
            pos += d;
        }
        let nle_n = n_halves * 12 + 4;
        absorb_kb4_slice(&mut tr, b"NLE|", &sim_gkr[pos..pos + nle_n]);
        pos += nle_n;
        absorb_kb4_slice(&mut tr, b"SGL|", &sim_gkr[pos..pos + 1]);
        pos += 1;
        let lin_nonce = tr.grind_absorb_pow_u32(b"LINP|", &[], w_pow_lin(n_halves)).map_err(|_| 8392u32)?;
        pow_bytes.extend_from_slice(&lin_nonce.to_le_bytes());
        let _ = tr.squeeze_kb4_one(b"LLIN|");
        let _ = tr.squeeze_kb4_one(b"RHOG|");
        for _ in 0..sw_p.b_col {
            grind_kb4_slice_pow_u16(&mut tr, b"LF|", &sim_gkr[pos..pos + 2], w_sc, &mut pow_bytes).map_err(|_| 8392u32)?;
            let _ = tr.squeeze_kb4_one(b"ULF|");
            pos += 2;
        }
        debug_assert_eq!(pos, gkr_cnt);

        let dp1 = sw_p.deg_plus_1();
        let mut lvcs_vec = Vec::with_capacity(dp1);
        for _ in 0..dp1 {
            lvcs_vec.push(prg.next_kb4());
        }
        let mut yb_raw = [0u8; 16];
        for l in 0..4 {
            yb_raw[l * 4..(l + 1) * 4].copy_from_slice(&lvcs_vec[0].0[l].0.to_le_bytes());
        }
        let rho_nonce = tr.grind_absorb_pow_u16(b"SW_YB|", &yb_raw, crate::smallwood::SW_RHO_POW_BITS).map_err(|_| 8392u32)?;

        let mut gkr_bytes = Vec::with_capacity(packed31_len(gkr_cnt * 4));
        pack_kb4(&sim_gkr, &mut gkr_bytes);
        let mut lvcs_bytes = Vec::with_capacity(sw_p.lvcs_bytes_len());
        pack_kb4(&lvcs_vec, &mut lvcs_bytes);
        let mut cols_vec = Vec::with_capacity(sw_p.ell * sw_p.data_rows);
        for _ in 0..(sw_p.ell * sw_p.data_rows) {
            cols_vec.push(prg.next_kb());
        }
        let mut cols_bytes = Vec::with_capacity(sw_p.cols_bytes_len());
        crate::field::pack_kb31(&cols_vec, &mut cols_bytes);

        let mut fake_proof = Vec::new();
        fake_proof.extend_from_slice(&salt);
        fake_proof.extend_from_slice(&root);
        fake_proof.extend_from_slice(&decs_bytes);
        fake_proof.extend_from_slice(&gkr_bytes);
        fake_proof.extend_from_slice(&pow_bytes);
        fake_proof.extend_from_slice(&rho_nonce.to_le_bytes());
        fake_proof.extend_from_slice(&lvcs_bytes);
        fake_proof.extend_from_slice(&cols_bytes);
        fake_proof.extend_from_slice(&vec![0x5Au8; sw_p.ell * 32]); // 256-bit leaf_rand per opened leaf
        fake_proof.extend_from_slice(&0u32.to_le_bytes());
        fake_proof.push(0u8);
        // MUST pass 100% of Stages 1-5 + LVCS and fail strictly at SmallWood opening PoW/Merkle (`8213`/`8203`/`8206`), NEVER `Ok(())`!
        match verify_audren_proof(h, pub_in, &fake_proof, &mut sc) {
            Err(8213) | Err(8203) | Err(8206) => Ok(sim_gkr),
            Err(e) => Err(e),
            Ok(()) => Err(8398),
        }
    }
}

#[cfg(all(test, feature = "prover", feature = "wallet"))]
mod adaptive_negative_tests {
    use super::*;
    use super::prover::*;
    use crate::field::{pack_kb4, Kb, Kb4};
    use crate::poseidon2::hash_note_u64;
    use crate::sha_backend::HostSha256;
    use crate::wallet::{derive_asset_id, forest::RedundantForestClient, pq_wallet::AudrenIdentity};

    /// **Full-Transcript Adaptive Prover Negative Test (LinFold batching):**
    /// Builds a COMPLETE, all-PoWs-solved forged proof for an INVALID statement (`pub_total += 1`, minting 1 unit out of thin air!)
    /// using a pre-committed `sum_g_lin + sgl_delta` BEFORE `LINP|`/`LLIN|`/`RHOG|`.
    /// Every PoW (`INITP|`, `SA|`, `SAE|`, `SB|`, `SBE|`, `FP|`, `ZP|`, `NL|`, `LINP|`, `LF|`, SmallWood DECS/LVCS)
    /// passes 100%, and `verify_audren_proof` MUST reject at the final LVCS evaluation check (NOT a PoW error `8390`)!
    #[test]
    fn test_adaptive_sum_g_lin_forgery_rejected() {
        let alice = AudrenIdentity::from_seed([0x11u8; 32]);
        let usdc = derive_asset_id(HostSha256, &[0xAAu8; 32], 6, 0);
        let mut forest = RedundantForestClient::new();
        let rho1 = [Kb(101); 8];
        let gp1 = forest.append(hash_note_u64(&alice.owner_pk, &rho1, 50_000_000, usdc));

        let wit = AudrenSpendWitness {
            suite_id: SUITE_1IN_UNION,
            domain_ctx: b"ADAPTIVE-SGL-TEST".to_vec(),
            forest_roots: forest.forest_roots(),
            forest_base_pos: forest.forest_base_pos(),
            in1: forest.witness_for(alice.spend_sk, alice.nk(), rho1, 50_000_000, usdc, gp1),
            in2: None,
            chg_owner_pk: alice.owner_pk,
            chg_rho: [Kb(202); 8],
            chg_amount: 40_000_000,
            has_chg: true,
            bob_owner_pk: [Kb::ZERO; 8],
            bob_rho: [Kb::ZERO; 8],
            bob_amount: 0,
            has_bob: false,
            pub_total: 10_000_000,
            pub_asset: usdc,
            rng_seed: [0xC1u8; 32],
            target_auth_cap: None,
        };
        let (honest_pf, pc) = prove_audren_proof(HostSha256, &wit).expect("honest baseline");
        let pub_in = AudrenPublicInputs {
            suite_id: SUITE_1IN_UNION,
            domain_ctx: &wit.domain_ctx,
            forest_roots: &wit.forest_roots,
            forest_base_pos: &wit.forest_base_pos,
            nf1: pc.nf1,
            nf2: pc.nf2,
            cm_chg: pc.cm_chg,
            has_chg: true,
            cm_bob: pc.cm_bob,
            has_bob: false,
            pub_total: 10_000_000,
            pub_asset: usdc,
        };
        let mut sc = Box::new(AudrenVerifyScratch::zeroed());
        verify_audren_proof(HostSha256, &pub_in, &honest_pf, &mut sc).expect("honest passes");

        // 1. Full-transcript pre-committed counterfeit (ALL PoWs solved honestly, `pub_total += 1`, `sgl_delta = 777`!)
        // MUST pass every PoW (including SmallWood query PoW `8213`) and fail specifically at LVCS Merkle verification (`8206`)!
        let (forged_pf, forged_pc) = crate::gkr::prover::prove_audren_proof_with_forgery(
            HostSha256, &wit, LinFoldForgeMode::PreCommitSglShift { pub_delta: 1, sgl_delta: Kb4::from_base(Kb(777)) },
        ).unwrap();
        let mut bad_pub = pub_in;
        bad_pub.nf1 = forged_pc.nf1;
        bad_pub.cm_chg = forged_pc.cm_chg;
        bad_pub.pub_total = 10_000_001; // counterfeit +1!
        let err = verify_audren_proof(HostSha256, &bad_pub, &forged_pf, &mut sc)
            .expect_err("full-transcript pre-committed counterfeit MUST be rejected!");
        assert_eq!(err, 8206, "Must pass ALL PoWs and fail specifically at SmallWood LVCS evaluation check (8206)! got {}", err);

        // 2. Pure `sum_g_lin` lie (`pub_delta = 0`, `sgl_delta = 1`, all PoWs solved) -> MUST fail specifically at LVCS (`8206`)!
        let (forged_sgl_pf, _) = crate::gkr::prover::prove_audren_proof_with_forgery(
            HostSha256, &wit, LinFoldForgeMode::PreCommitSglShift { pub_delta: 0, sgl_delta: Kb4::ONE },
        ).unwrap();
        let err2 = verify_audren_proof(HostSha256, &pub_in, &forged_sgl_pf, &mut sc)
            .expect_err("sum_g_lin lie with solved PoWs MUST be rejected!");
        assert_eq!(err2, 8206, "Must fail specifically at LVCS evaluation check (8206)! got {}", err2);

        // 3. MUTATION-TESTING REGRESSION GUARD (post-LLIN SGL patch!):
        // Retroactively patches `gkr_elems[g_sgl] = true_sum_g + (<A,W> - rhs_lin) / rho_g` AFTER `LLIN|`/`RHOG|`.
        // If anyone ever removes or reorders `SGL|` after `LINP|`/`LLIN|`, this counterfeit proof PASSES `Ok(())`!
        // With `SGL|` absorbed BEFORE `LINP|`/`LLIN|`/`RHOG|`, `verify_audren_proof` MUST reject at `LINP|` (`8390`)!
        let (exploit_pf, exploit_pc) = crate::gkr::prover::prove_audren_proof_with_forgery(
            HostSha256, &wit, LinFoldForgeMode::PostLlinSglPatch { pub_delta: 1 },
        ).unwrap();
        let mut bad_pub_c1 = pub_in;
        bad_pub_c1.nf1 = exploit_pc.nf1;
        bad_pub_c1.cm_chg = exploit_pc.cm_chg;
        bad_pub_c1.pub_total = 10_000_001;
        let err3 = verify_audren_proof(HostSha256, &bad_pub_c1, &exploit_pf, &mut sc)
            .expect_err("Post-LLIN SGL patch exploit MUST be rejected by SGL|-before-LINP|!");
        assert_eq!(err3, 8390, "Retroactive SGL| patch MUST break LINP| transcript binding (8390)! got {}", err3);
    }

    /// **Adaptive Prover Negative Test (level-10 digest binding):**
    /// Verifies BOTH bindings hold on a height < 11 (`act[10] == 0`) note:
    /// (1) `d10_cell` is strictly bound in BOTH Step A TOP CLAIM and NonLin `q = 11` (tampering `h10_tilde`
    ///     `nl_h_evals[0][11]` breaks linear constraint `q = 11` even when `act[10] == 0`!);
    /// (2) `claim_nl_m` is committed in `TOP|` BEFORE `ZP|`/`RZ|`/`ZCH|` AND `zp` starts at `z_chal^1`,
    ///     so tampering `claim_nl_m` or setting non-binary `b0 = 2` ALWAYS fails NonLin + TOP CLAIM!
    #[test]
    fn test_adaptive_free_h10_and_claim_nl_forgery_rejected() {
        let alice = AudrenIdentity::from_seed([0x21u8; 32]);
        let usdc = derive_asset_id(HostSha256, &[0xBBu8; 32], 6, 0);
        let mut forest = RedundantForestClient::new();
        for i in 0u32..5 {
            forest.append([Kb(10 + i); 8]);
        }
        let rho1 = [Kb(303); 8];
        let gp1 = forest.append(hash_note_u64(&alice.owner_pk, &rho1, 25_000_000, usdc));
        let (_, h_gp1, _) = forest.find_peak_for(gp1).unwrap();
        assert!(h_gp1 < 11, "test requires height < 11 (`act[10] == 0`) where unbound h10_tilde would be free!");

        let wit = AudrenSpendWitness {
            suite_id: SUITE_1IN_UNION,
            domain_ctx: b"ADAPTIVE-H10-TEST".to_vec(),
            forest_roots: forest.forest_roots(),
            forest_base_pos: forest.forest_base_pos(),
            in1: forest.witness_for(alice.spend_sk, alice.nk(), rho1, 25_000_000, usdc, gp1),
            in2: None,
            chg_owner_pk: alice.owner_pk,
            chg_rho: [Kb(404); 8],
            chg_amount: 20_000_000,
            has_chg: true,
            bob_owner_pk: [Kb::ZERO; 8],
            bob_rho: [Kb::ZERO; 8],
            bob_amount: 0,
            has_bob: false,
            pub_total: 5_000_000,
            pub_asset: usdc,
            rng_seed: [0xC2u8; 32],
            target_auth_cap: None,
        };
        let (honest_pf, pc) = prove_audren_proof(HostSha256, &wit).expect("honest baseline");
        let (sw_p, n_halves) = suite_params(SUITE_1IN_UNION).unwrap();
        let pub_in = AudrenPublicInputs {
            suite_id: SUITE_1IN_UNION,
            domain_ctx: &wit.domain_ctx,
            forest_roots: &wit.forest_roots,
            forest_base_pos: &wit.forest_base_pos,
            nf1: pc.nf1,
            nf2: pc.nf2,
            cm_chg: pc.cm_chg,
            has_chg: true,
            cm_bob: pc.cm_bob,
            has_bob: false,
            pub_total: 5_000_000,
            pub_asset: usdc,
        };
        let mut sc = Box::new(AudrenVerifyScratch::zeroed());
        verify_audren_proof(HostSha256, &pub_in, &honest_pf, &mut sc).expect("honest passes");

        // Verify `d10_cell` is strictly non-overlapping with `M_14` across BOTH 1-in and 2-in!
        let ml1 = mask_layout(1);
        let last_m14_1 = (ml1.m14_blk_start + ((ml1.total_kb4 - 1) >> 2), ((ml1.total_kb4 - 1) & 3) * 4 + 3);
        assert_eq!(last_m14_1, (203, 3));
        assert_eq!(d10_cell(1, 0, 0), (203, 4));
        assert_eq!(d10_cell(1, 0, 7), (203, 11));
        let ml2 = mask_layout(2);
        let last_m14_2 = (ml2.m14_blk_start + ((ml2.total_kb4 - 1) >> 2), ((ml2.total_kb4 - 1) & 3) * 4 + 3);
        assert_eq!(last_m14_2, (375, 15));
        assert_eq!(d10_cell(2, 0, 0), (376, 0));
        assert_eq!(d10_cell(2, 1, 7), (376, 15));

        // Direct algebraic proof: perturbing `nl_h_evals[0][11]` (`h10_tilde`) changes `rhs_lin` in `emit_all_linear_constraints`
        // EVEN WHEN `eq_qh[10] == 0` AND `act[10] == 0` (proving `q = 11` independently pins `h10_tilde` to `D10`!).
        let mut li_base = LinearInputs {
            pub_in: &pub_in,
            n_halves: 1,
            gamma_8: &sc.st.gamma_8,
            gamma_pos: sc.st.gamma_pos,
            gamma_h: sc.st.gamma_h,
            q_h: &sc.st.q_h[..4],
            eq_qh: &sc.eq_qh[..16],
            rho_r: sc.st.rho_r,
            w_l_246: &sc.w_l_246,
            c_u1: &sc.c_u1,
            const_rc: sc.st.const_rc,
            claim_step_a_m: sc.st.claim_step_a_m,
            u_a: &sc.st.u_a[..10],
            eq_uha: &sc.eq_uha[..16],
            eq_ura: sc.st.eq_ura,
            eq_uba: sc.st.eq_uba,
            eq_ja: sc.st.eq_ja,
            ga_eval_target: sc.st.ga_eval_target,
            s_a_tilde: sc.st.s_a_tilde,
            val_part_m: sc.st.val_part_m,
            claim_step_b_m: sc.st.claim_step_b_m,
            u_b: &sc.st.u_b[..9],
            eq_uhb: &sc.eq_uhb[..16],
            eq_urb: sc.st.eq_urb,
            eq_ubb: sc.st.eq_ubb,
            eq_jb: sc.st.eq_jb,
            gb_eval_target: sc.st.gb_eval_target,
            s_b_tilde: sc.st.s_b_tilde,
            claim_forest_m: sc.st.claim_forest_m,
            u_fa: sc.st.u_fa,
            eq_fa: &sc.eq_fa,
            rg_col: &sc.rg_col,
            gf_eval_target: sc.st.gf_eval_target,
            vr_tilde: sc.st.vr_tilde,
            vg_tilde: sc.st.vg_tilde,
            claim_nl_m: sc.st.claim_nl_m,
            u_nl: sc.st.u_nl,
            eq_unl: &sc.eq_unl,
            gnl_eval_target: sc.st.gnl_eval_target,
            nl_h_evals: sc.st.nl_h_evals,
            nl_tr_evals: sc.st.nl_tr_evals,
            lin_chal: sc.st.lin_chal,
        };
        let rhs0 = emit_all_linear_constraints(&li_base, &mut RhsOnlySink);
        // Zero out `eq_qh[10]` to prove `h10_tilde` is NOT merely piggybacking on Step A TOP CLAIM!
        let mut eq_qh_no10 = [Kb4::ZERO; 16];
        eq_qh_no10.copy_from_slice(&sc.eq_qh[..16]);
        eq_qh_no10[10] = Kb4::ZERO;
        li_base.eq_qh = &eq_qh_no10;
        let rhs_no10_a = emit_all_linear_constraints(&li_base, &mut RhsOnlySink);
        li_base.nl_h_evals[0][11] = li_base.nl_h_evals[0][11].add(Kb4::ONE);
        let rhs_no10_b = emit_all_linear_constraints(&li_base, &mut RhsOnlySink);
        assert_ne!(
            rhs_no10_a, rhs_no10_b,
            "h10_tilde MUST be independently constrained by q=11 even if eq_qh[10]==0 and act[10]==0!"
        );
        // And verify `claim_nl_m` is at TOP position index `n_halves + 1 = 2`, so tampering it rejects!
        let gkr_cnt = gkr_kb4_count(n_halves, sw_p.b_col);
        let gkr_off = 48 + sw_p.decs_bytes_len();
        let gkr_len = crate::field::packed31_len(gkr_cnt * 4);
        let mut gkr = vec![Kb4::ZERO; gkr_cnt];
        crate::field::unpack_kb4(&honest_pf[gkr_off..gkr_off + gkr_len], gkr_cnt, &mut gkr).unwrap();
        let mut bad_gkr = gkr;
        bad_gkr[2] = bad_gkr[2].add(Kb4::ONE); // `claim_nl_m` inside `TOP|`!
        let mut bad_pf = honest_pf;
        let mut repacked = Vec::with_capacity(gkr_len);
        pack_kb4(&bad_gkr, &mut repacked);
        bad_pf[gkr_off..gkr_off + gkr_len].copy_from_slice(&repacked);
        assert!(verify_audren_proof(HostSha256, &pub_in, &bad_pf, &mut sc).is_err());
        let _ = rhs0;
    }

    /// **Duplicate-Note Negative Test:**
    /// Both `prove_mode3_permission` and `verify_mode3_permission` MUST reject duplicate note reuse (`nf1 == nf2`)!
    #[test]
    fn test_mode3_2in_duplicate_note_rejected() {
        let alice = AudrenIdentity::from_seed([0x31u8; 32]);
        let usdc = derive_asset_id(HostSha256, &[0xCCu8; 32], 6, 0);
        let mut forest = RedundantForestClient::new();
        let rho1 = [Kb(505); 8];
        let gp1 = forest.append(hash_note_u64(&alice.owner_pk, &rho1, 40_000_000, usdc));
        let f_roots = forest.forest_roots();
        let f_bp = forest.forest_base_pos();
        let prog = [0xABu8; 32];
        let vid = [0x99u8; 32];
        let chal = [0xCDu8; 32];

        // Prover MUST refuse proving `40M + 40M >= 70M` using the SAME note twice!
        assert!(prove_mode3_permission(
            HostSha256, SUITE_2IN_UNION, &prog, 0, f_roots, f_bp,
            forest.witness_for(alice.spend_sk, alice.nk(), rho1, 40_000_000, usdc, gp1),
            Some(forest.witness_for(alice.spend_sk, alice.nk(), rho1, 40_000_000, usdc, gp1)),
            70_000_000, 50_000, &vid, 1, &chal, [0x44u8; 32],
        ).is_err());

        // Verifier MUST reject `nf2 == nf1` AND `nf2 == 0` on `SUITE_2IN_UNION` with exact `Err(8305)`!
        let mut sc = Box::new(AudrenVerifyScratch::zeroed());
        let nf = [Kb(777); 8];
        assert_eq!(
            verify_mode3_permission(
                HostSha256, SUITE_2IN_UNION, &prog, 0, &f_roots, &f_bp,
                nf, nf, ZERO_NOTE_DIGEST, 70_000_000, usdc, 50_000, 100, &vid, 1, &chal, &[0u8; 16], &mut sc,
            ),
            Err(8305)
        );
        assert_eq!(
            verify_mode3_permission(
                HostSha256, SUITE_2IN_UNION, &prog, 0, &f_roots, &f_bp,
                nf, [Kb::ZERO; 8], ZERO_NOTE_DIGEST, 70_000_000, usdc, 50_000, 100, &vid, 1, &chal, &[0u8; 16], &mut sc,
            ),
            Err(8305)
        );
    }

    /// **Resumable 2-Stage Verifier Equivalence + Tamper Rejection + Split-`nk` Soundness Test:**
    #[test]
    fn test_2in_union_resumable_equivalence_and_nk_split_soundness() {
        let alice = AudrenIdentity::from_seed([0x31u8; 32]);
        let usdc = derive_asset_id(HostSha256, &[0xCCu8; 32], 6, 0);
        let mut forest = RedundantForestClient::new();
        let rho1 = [Kb(505); 8];
        let rho2 = [Kb(606); 8];
        let gp1 = forest.append(hash_note_u64(&alice.owner_pk, &rho1, 40_000_000, usdc));
        let gp2 = forest.append(hash_note_u64(&alice.owner_pk, &rho2, 50_000_000, usdc));

        let wit = AudrenSpendWitness {
            suite_id: SUITE_2IN_UNION,
            domain_ctx: b"AUDREN-RESUMABLE-2IN-UNION".to_vec(),
            forest_roots: forest.forest_roots(),
            forest_base_pos: forest.forest_base_pos(),
            in1: forest.witness_for(alice.spend_sk, alice.nk(), rho1, 40_000_000, usdc, gp1),
            in2: Some(forest.witness_for(alice.spend_sk, alice.nk(), rho2, 50_000_000, usdc, gp2)),
            chg_owner_pk: alice.owner_pk,
            chg_rho: [Kb(707); 8],
            chg_amount: 10_000_000,
            has_chg: true,
            bob_owner_pk: [Kb::ZERO; 8],
            bob_rho: [Kb::ZERO; 8],
            bob_amount: 0,
            has_bob: false,
            pub_total: 80_000_000,
            pub_asset: usdc,
            rng_seed: [0x99u8; 32],
            target_auth_cap: None,
        };
        let (pf, pc) = prove_audren_proof(HostSha256, &wit).expect("SUITE_2IN_UNION prove");
        assert!(pf.len() <= audren_max_proof_len(SUITE_2IN_UNION));
        let pub_in = AudrenPublicInputs {
            suite_id: SUITE_2IN_UNION,
            domain_ctx: &wit.domain_ctx,
            forest_roots: &wit.forest_roots,
            forest_base_pos: &wit.forest_base_pos,
            nf1: pc.nf1,
            nf2: pc.nf2,
            cm_chg: pc.cm_chg,
            has_chg: true,
            cm_bob: pc.cm_bob,
            has_bob: false,
            pub_total: 80_000_000,
            pub_asset: usdc,
        };
        let mut sc1 = Box::new(AudrenVerifyScratch::zeroed());
        verify_audren_proof(HostSha256, &pub_in, &pf, &mut sc1).expect("single-shot 2-in UNION verify");

        // 2-stage resumable verification via serialized checkpoint (exact Solana `ProofState` PDA flow!)
        let mut sc_a = Box::new(AudrenVerifyScratch::zeroed());
        let ckpt = verify_audren_stage1(HostSha256, &pub_in, &pf, &mut sc_a).expect("Stage 1 pass");
        let (sw_p, _) = suite_params(SUITE_2IN_UNION).unwrap();
        let rw = sc_a.row_weights[..sw_p.data_rows].to_vec();
        let cw = sc_a.col_weights[..sw_p.row_len].to_vec();
        let mut ckpt_buf = [0u8; AudrenStage1Checkpoint::SERIALIZED_LEN];
        ckpt.write_to(&mut ckpt_buf);
        let ckpt_rt = AudrenStage1Checkpoint::read_from(&ckpt_buf).expect("ckpt roundtrip");
        assert_eq!(ckpt, ckpt_rt);

        let mut sc_b = Box::new(AudrenVerifyScratch::zeroed());
        verify_audren_stage2(HostSha256, &ckpt_rt, &rw, &cw, &pf, &mut sc_b)
            .expect("Stage 2 resumable verify MUST match single-shot");

        let mut bad_ckpt = ckpt_rt;
        bad_ckpt.claim_final = bad_ckpt.claim_final.add(Kb4::ONE);
        assert!(verify_audren_stage2(HostSha256, &bad_ckpt, &rw, &cw, &pf, &mut sc_b).is_err());

        let mut bad_ckpt2 = ckpt_rt;
        bad_ckpt2.lin_tr_state[0] ^= 1;
        assert!(verify_audren_stage2(HostSha256, &bad_ckpt2, &rw, &cw, &pf, &mut sc_b).is_err());

        let mut bad_rw = rw.clone();
        bad_rw[0] = bad_rw[0].add(Kb4::ONE);
        assert!(verify_audren_stage2(HostSha256, &ckpt_rt, &bad_rw, &cw, &pf, &mut sc_b).is_err());

        let mut bad_pf = pf.clone();
        let last = bad_pf.len() - 1;
        bad_pf[last] ^= 0x01;
        assert!(verify_audren_stage2(HostSha256, &ckpt_rt, &rw, &cw, &bad_pf, &mut sc_b).is_err());

        // Split-`nk` Soundness: an attacker holding ONLY `FullViewingKey` (`nk` without `spend_sk`)
        // cannot satisfy the circuit with any wrong `spend_sk`!
        let mut bad_wit = wit;
        bad_wit.in1.spend_sk[0] = Kb((bad_wit.in1.spend_sk[0].0 + 1) % KB_P);
        assert!(prove_audren_proof(HostSha256, &bad_wit).is_err());
    }

    #[test]
    fn test_soundness_documentation_arithmetic_and_lin_chal_count() {
        struct LinChalCountSink {
            max_exp: usize,
            pows: Vec<Kb4>,
        }
        impl LinChalCountSink {
            fn new(lin_chal: Kb4, cap: usize) -> Self {
                let mut pows = Vec::with_capacity(cap);
                let mut cur = Kb4::ONE;
                for _ in 0..cap {
                    pows.push(cur);
                    cur = cur.mul(lin_chal);
                }
                Self { max_exp: 0, pows }
            }
            fn observe(&mut self, w: Kb4) {
                if let Some(pos) = self.pows.iter().position(|&p| p == w || p.neg() == w) {
                    if pos > self.max_exp {
                        self.max_exp = pos;
                    }
                }
            }
        }
        impl LinearSink for LinChalCountSink {
            fn is_rhs_only(&self) -> bool { false }
            fn predot_eq_halves(&self, _: &[Kb4], _: usize) -> [[Kb4; 3]; 2] { [[Kb4::ZERO; 3]; 2] }
            fn predot_eq4(&self, _: &[Kb4; 4]) -> [Kb4; 3] { [Kb4::ZERO; 3] }
            fn predot_rg_col(&self, _: usize, _: &[Kb4; 16]) -> [Kb4; 3] { [Kb4::ZERO; 3] }
            fn adjust_dots_cell(&self, d: &[Kb4; 3], _: usize, _: Kb4) -> [Kb4; 3] { *d }
            fn add_block_vec_dots(&mut self, _: usize, scale: Kb4, _: &[Kb4; 16], _: &[Kb4; 3]) { self.observe(scale); }
            fn add_block_rank1_dots(&mut self, _: usize, scale: Kb4, _: &[Kb4], _: &[Kb4; 16], _: &[Kb4; 3]) { self.observe(scale); }
            fn add_digest_rank1_dots(&mut self, _: usize, scale: Kb4, _: &[Kb4; 8], _: &[Kb4; 16], _: &[Kb4; 3]) { self.observe(scale); }
            fn add_block_base_vec(&mut self, _: usize, scale: Kb4, _: &[Kb; 16]) { self.observe(scale); }
            fn add_cell(&mut self, _: usize, _: usize, w: Kb4) { self.observe(w); }
            fn add_cell_diff(&mut self, _: usize, _: usize, _: usize, w: Kb4) { self.observe(w); }
            fn add_col_range_pow(&mut self, _: usize, len: usize, _: usize, lam: &mut Kb4, lin_chal: Kb4) {
                for _ in 0..len {
                    let w = *lam;
                    *lam = w.mul(lin_chal);
                    self.observe(w);
                }
            }
            fn add_col_pair_range_pow(&mut self, _: usize, len: usize, _: usize, _: usize, lam: &mut Kb4, lin_chal: Kb4) {
                for _ in 0..len {
                    let w1 = *lam;
                    *lam = w1.mul(lin_chal);
                    let w2 = *lam;
                    *lam = w2.mul(lin_chal);
                    self.observe(w1);
                    self.observe(w2);
                }
            }
            fn add_block_ones(&mut self, _: usize, w: Kb4) { self.observe(w); }
            fn add_mask_kb4(&mut self, _: usize, w: Kb4) { self.observe(w); }
        }

        let roots = [[Kb(1); 8]; FOREST_SUBTREES];
        let base_pos = [0u32; FOREST_SUBTREES];
        let lin_chal = Kb4::from_base(Kb(3)); // primitive root mod KoalaBear p
        let g8 = [Kb4::ONE; 8];
        let qh = [Kb4::ONE; 5];
        let eq32 = [Kb4::ONE; 32];
        let w32 = [Kb4::ONE; P2_T];
        let cu1 = [Kb4::ONE; P2_RP];
        let ua = [Kb4::ONE; 11];
        let ub = [Kb4::ONE; 10];
        let eq_fa = [[Kb4::ONE; 16]; 2];
        let rg_col = [[Kb4::ONE; 16]; 2];
        let eq_unl = [Kb4::ONE; 16];

        let mut max_constraints = [0usize; 2];
        for (idx, &(suite_id, n_halves)) in [(SUITE_1IN_UNION, 1usize), (SUITE_2IN_UNION, 2usize)].iter().enumerate() {
            let log_m = if n_halves == 1 { 4 } else { 5 };
            let m_hashes = 16 * n_halves;
            for has_chg in [false, true] {
                for has_bob in [false, true] {
                    for has_pub in [false, true] {
                        let pub_in = AudrenPublicInputs {
                            suite_id,
                            domain_ctx: b"ARITH-COUNT",
                            forest_roots: &roots,
                            forest_base_pos: &base_pos,
                            nf1: [Kb(2); 8],
                            nf2: if n_halves == 2 { [Kb(3); 8] } else { [Kb::ZERO; 8] },
                            cm_chg: if has_chg { [Kb(4); 8] } else { ZERO_NOTE_DIGEST },
                            has_chg,
                            cm_bob: if has_bob { [Kb(5); 8] } else { ZERO_NOTE_DIGEST },
                            has_bob,
                            pub_total: if has_pub { 100 } else { 0 },
                            pub_asset: if has_pub { [Kb(7), Kb(8)] } else { [Kb::ZERO; 2] },
                        };
                        let li = LinearInputs {
                            pub_in: &pub_in,
                            n_halves,
                            gamma_8: &g8,
                            gamma_pos: Kb4::ONE,
                            gamma_h: Kb4::ONE,
                            q_h: &qh[..log_m],
                            eq_qh: &eq32[..m_hashes],
                            rho_r: [Kb4::ONE; 4],
                            w_l_246: &w32,
                            c_u1: &cu1,
                            const_rc: Kb4::ZERO,
                            claim_step_a_m: Kb4::ONE,
                            u_a: &ua[..log_m + 6],
                            eq_uha: &eq32[..m_hashes],
                            eq_ura: [Kb4::ONE; 8],
                            eq_uba: [Kb4::ONE; 8],
                            eq_ja: [Kb4::ONE; 4],
                            ga_eval_target: Kb4::ONE,
                            s_a_tilde: [Kb4::ONE; 4],
                            val_part_m: Kb4::ONE,
                            claim_step_b_m: Kb4::ONE,
                            u_b: &ub[..log_m + 5],
                            eq_uhb: &eq32[..m_hashes],
                            eq_urb: [Kb4::ONE; 4],
                            eq_ubb: [Kb4::ONE; 8],
                            eq_jb: [Kb4::ONE; 4],
                            gb_eval_target: Kb4::ONE,
                            s_b_tilde: [Kb4::ONE; 4],
                            claim_forest_m: [Kb4::ONE; 2],
                            u_fa: [[Kb4::ONE; 4]; 2],
                            eq_fa: &eq_fa,
                            rg_col: &rg_col,
                            gf_eval_target: [Kb4::ONE; 2],
                            vr_tilde: [Kb4::ONE; 2],
                            vg_tilde: [Kb4::ONE; 2],
                            claim_nl_m: Kb4::ONE,
                            u_nl: [Kb4::ONE; 4],
                            eq_unl: &eq_unl,
                            gnl_eval_target: Kb4::ONE,
                            nl_h_evals: [[Kb4::ONE; 12]; 2],
                            nl_tr_evals: [Kb4::ONE; 4],
                            lin_chal,
                        };
                        let mut sink = LinChalCountSink::new(lin_chal, 512);
                        let rhs_full = emit_all_linear_constraints(&li, &mut sink);
                        let rhs_only = emit_all_linear_constraints(&li, &mut RhsOnlySink);
                        assert_eq!(rhs_full, rhs_only, "RhsOnlySink skip_cnt must match full sink");
                        let count = sink.max_exp + 1;
                        if count > max_constraints[idx] {
                            max_constraints[idx] = count;
                        }
                    }
                }
            }
        }
        assert_eq!(max_constraints, [152, 322], "LinFold max linear constraints must match documented 152 / 322");

        // Exact unrounded documentation-arithmetic verification (classical per-attempt model):
        let log2_binom = |n: u64, k: u64| -> f64 {
            let mut acc = 0.0f64;
            for i in 0..k {
                acc += ((n - i) as f64).log2() - ((i + 1) as f64).log2();
            }
            acc
        };
        let fmt2 = |bits: f64| -> String { std::format!("{bits:.2}") };
        let p = KB_P as f64;
        let kb4 = p.powi(4);
        let n_dom = 1u64 << SW_1IN_UNION.log_n;
        let k_deg1 = SW_1IN_UNION.deg_plus_1() as u64; // 45
        let ell = SW_1IN_UNION.ell as u64;             // 8
        let eta = SW_1IN_UNION.eta as f64;             // 26
        let pow_open = SW_1IN_UNION.pow_bits as f64;   // 19

        // DECS Theorem 1 + Lemma 1 (r = 0, s = 26, A = 48; divisor C(A-1, k) = C(47, 45) = 1,081):
        let sec_dec_a48 = eta * p.log2() - (log2_binom(n_dom, k_deg1 + 1) - log2_binom(47, k_deg1));
        let sec_open_a48 = log2_binom(n_dom, ell) - log2_binom(47, ell) + pow_open;
        assert_eq!(fmt2(sec_dec_a48), "133.60");
        assert_eq!(fmt2(sec_open_a48), "127.47");

        // Plain Eq. 14 substitution + 19-bit opening PoW:
        let sec_dec_eq14 = eta * p.log2() - log2_binom(n_dom, k_deg1 + 1);
        let sec_open_eq14 = log2_binom(n_dom, ell) - log2_binom(k_deg1 - 1, ell) + pow_open;
        assert_eq!(fmt2(sec_dec_eq14), "123.52");
        assert_eq!(fmt2(sec_open_eq14), "128.30");

        let eps_init = 32.0 / (kb4 * (1u64 << W_POW_INIT) as f64);
        let eps_ae = 2.0 / (kb4 * (1u64 << W_POW_AE) as f64);
        let eps_rho = 1.0 / (kb4 * (1u64 << crate::smallwood::SW_RHO_POW_BITS) as f64);
        assert_eq!(fmt2(-eps_init.log2()), "128.95");
        assert_eq!(fmt2(-eps_ae.log2()), "130.95");
        assert_eq!(fmt2(-eps_rho.log2()), "129.95");

        let expected = [
            (1usize, 116.0f64, 18.0f64, "128.10", "129.78", "129.71", "126.64", "125.99", "123.32"),
            (2usize, 132.0f64, 28.0f64, "128.91", "129.15", "129.62", "126.77", "126.07", "123.33"),
        ];
        for (idx, &(nh, deg_sum, deg_z, exp_sc, exp_z, exp_lin, exp_gkr, exp_a48, exp_eq14)) in expected.iter().enumerate() {
            let eps_sc = deg_sum / (kb4 * (1u64 << w_pow_sc(nh)) as f64);
            let eps_z = deg_z / (kb4 * (1u64 << W_POW_Z) as f64);
            // LinFold: (max_exp = count - 1) for lin_chal + 1 for RHOG| -> total numerator = count
            let eps_lin = (max_constraints[idx] as f64) / (kb4 * (1u64 << w_pow_lin(nh)) as f64);
            assert_eq!(fmt2(-eps_sc.log2()), exp_sc);
            assert_eq!(fmt2(-eps_z.log2()), exp_z);
            assert_eq!(fmt2(-eps_lin.log2()), exp_lin);
            assert!(-eps_init.log2() >= 128.09);
            assert!(-eps_ae.log2() >= 128.09);
            assert!(-eps_sc.log2() >= 128.09);
            assert!(-eps_z.log2() >= 128.09);
            assert!(-eps_lin.log2() >= 128.09);
            assert!(-eps_rho.log2() >= 128.09);

            let eps_gkr = eps_init + 2.0 * eps_ae + eps_sc + eps_z + eps_lin + eps_rho;
            assert_eq!(fmt2(-eps_gkr.log2()), exp_gkr);
            let eps_a48 = eps_gkr + 2.0f64.powf(-sec_dec_a48) + 2.0f64.powf(-sec_open_a48);
            assert_eq!(fmt2(-eps_a48.log2()), exp_a48);
            let eps_eq14 = eps_gkr + 2.0f64.powf(-sec_dec_eq14) + 2.0f64.powf(-sec_open_eq14);
            assert_eq!(fmt2(-eps_eq14.log2()), exp_eq14);
        }
    }

    #[test]
    fn test_prover_hedge_reroll_portable_forest_and_mode3_projection() {
        let alice = AudrenIdentity::from_seed([0x41u8; 32]);
        let usdc = derive_asset_id(HostSha256, &[0xDDu8; 32], 6, 0);
        let mut forest = RedundantForestClient::new();
        let rho1 = [Kb(101), Kb(102), Kb(103), Kb(104), Kb(105), Kb(106), Kb(107), Kb(108)];
        let rho2 = [Kb(201), Kb(202), Kb(203), Kb(204), Kb(205), Kb(206), Kb(207), Kb(208)];
        let gp1 = forest.append(hash_note_u64(&alice.owner_pk, &rho1, 50_000_000, usdc));
        let gp2 = forest.append(hash_note_u64(&alice.owner_pk, &rho2, 30_000_000, usdc));
        let roots = forest.forest_roots();
        let base_pos = forest.forest_base_pos();

        // 1. Portable vs native `hash_gkr_forest_snapshot` exact equality (and distinct from `AUDR-FOREST-SNAP|`)
        let h_native = hash_gkr_forest_snapshot(HostSha256, &roots, &base_pos);
        let h_portable = hash_gkr_forest_snapshot_portable(HostSha256, &roots, &base_pos);
        assert_eq!(h_native, h_portable);

        let make_wit = |ctx: &[u8], cap: Option<usize>| AudrenSpendWitness {
            suite_id: SUITE_1IN_UNION,
            domain_ctx: ctx.to_vec(),
            forest_roots: roots,
            forest_base_pos: base_pos,
            in1: forest.witness_for(alice.spend_sk, alice.nk(), rho1, 50_000_000, usdc, gp1),
            in2: None,
            chg_owner_pk: alice.owner_pk,
            chg_rho: [Kb(301); 8],
            chg_amount: 40_000_000,
            has_chg: true,
            bob_owner_pk: [Kb::ZERO; 8],
            bob_rho: [Kb::ZERO; 8],
            bob_amount: 0,
            has_bob: false,
            pub_total: 10_000_000,
            pub_asset: usdc,
            rng_seed: [0x5Au8; 32],
            target_auth_cap: cap,
        };

        // 2. Equivalent effective `target_auth_cap` (`None` vs `Some(max_auth_nodes)`) yields byte-identical proofs!
        let wit_none = make_wit(b"HEDGE-CTX-A", None);
        let wit_max = make_wit(b"HEDGE-CTX-A", Some(SW_1IN_UNION.max_auth_nodes));
        let (pf_none, pc_none) = prove_audren_proof(HostSha256, &wit_none).expect("prove None");
        let (pf_max, pc_max) = prove_audren_proof(HostSha256, &wit_max).expect("prove Some(max)");
        assert_eq!(pf_none, pf_max, "None and Some(max_auth_nodes) must produce identical hedged proofs");
        assert_eq!(pc_none.nf1, pc_max.nf1);

        // 3. Reusing the same rng_seed with a different domain_ctx produces distinct salt & proof bytes!
        let wit_ctx_b = make_wit(b"HEDGE-CTX-B", None);
        let (pf_b, _) = prove_audren_proof(HostSha256, &wit_ctx_b).expect("prove ctx B");
        assert_ne!(&pf_none[0..16], &pf_b[0..16], "hedged salt must differ when domain_ctx differs");

        // 4. Forced attempt-0 u16 PoW exhaustion retries on attempt 1 and succeeds with a valid, distinct proof!
        let (pf_retry, _) = prove_audren_proof_with_forced_u16_exhaustion(
            HostSha256, &wit_none, crate::smallwood::DEFAULT_MAX_GRIND_ITERS, 1,
        ).expect("attempt-1 retry must succeed");
        assert_ne!(&pf_none[0..16], &pf_retry[0..16], "attempt-1 salt must differ from attempt-0");
        let pub_in = AudrenPublicInputs {
            suite_id: SUITE_1IN_UNION,
            domain_ctx: &wit_none.domain_ctx,
            forest_roots: &wit_none.forest_roots,
            forest_base_pos: &wit_none.forest_base_pos,
            nf1: pc_none.nf1,
            nf2: pc_none.nf2,
            cm_chg: pc_none.cm_chg,
            has_chg: true,
            cm_bob: pc_none.cm_bob,
            has_bob: false,
            pub_total: 10_000_000,
            pub_asset: usdc,
        };
        let mut sc = Box::new(AudrenVerifyScratch::zeroed());
        verify_audren_proof(HostSha256, &pub_in, &pf_retry, &mut sc).expect("attempt-1 retried proof must verify");

        // 5. Exhausting all 4 attempts returns exact u16 PoW exhaustion error!
        let err_exhaust = prove_audren_proof_with_forced_u16_exhaustion(
            HostSha256, &wit_none, crate::smallwood::DEFAULT_MAX_GRIND_ITERS, 4,
        ).expect_err("4 exhausted attempts must fail");
        assert_eq!(err_exhaust, "per-round u16 PoW nonce exhausted (re-roll rng_seed)");

        // 6. Validation and budget errors propagate immediately without retry!
        let wit_bad_cap = make_wit(b"HEDGE-CTX-A", Some(1));
        assert!(prove_audren_proof(HostSha256, &wit_bad_cap).is_err());
        let err_budget = prove_audren_proof_with_budget(HostSha256, &wit_none, 1)
            .expect_err("1-iteration budget must fail immediately");
        assert_eq!(err_budget, "PoW + auth cap work budget exhausted");

        // 7. Exact `M3IN|` byte-layout fixture (121 B per input, excluding height & siblings) + Mode-3 hedge binding!
        let in1 = forest.witness_for(alice.spend_sk, alice.nk(), rho1, 50_000_000, usdc, gp1);
        let in2 = forest.witness_for(alice.spend_sk, alice.nk(), rho2, 30_000_000, usdc, gp2);
        let mut exp_in1 = Vec::with_capacity(121);
        exp_in1.extend_from_slice(&digest_to_bytes(&in1.spend_sk));
        exp_in1.extend_from_slice(&digest_to_bytes(&in1.nk));
        exp_in1.extend_from_slice(&digest_to_bytes(&in1.rho));
        exp_in1.extend_from_slice(&in1.amount.to_le_bytes());
        exp_in1.extend_from_slice(&in1.asset_id[0].0.to_le_bytes());
        exp_in1.extend_from_slice(&in1.asset_id[1].0.to_le_bytes());
        exp_in1.push(in1.slot);
        exp_in1.extend_from_slice(&in1.base_pos.to_le_bytes());
        exp_in1.extend_from_slice(&in1.local_path.to_le_bytes());
        assert_eq!(exp_in1.len(), 121);

        let proj_1 = super::prover::encode_mode3_input_projection(&in1, None);
        assert_eq!(proj_1.0, exp_in1);
        let proj_2 = super::prover::encode_mode3_input_projection(&in1, Some(&in2));
        assert_eq!(proj_2.0.len(), 242);
        assert_eq!(&proj_2.0[..121], exp_in1.as_slice());

        // Mode-3 `rem_cm` must change when `verifier_challenge` changes even with identical `rng_seed`!
        let prog = [0x11u8; 32];
        let vid = [0x22u8; 32];
        let (m3_pf_a, m3_nf1_a, m3_nf2_a, rem_a) = prove_mode3_permission(
            HostSha256, SUITE_1IN_UNION, &prog, 0, roots, base_pos,
            forest.witness_for(alice.spend_sk, alice.nk(), rho1, 50_000_000, usdc, gp1),
            None, 20_000_000, 100_000, &vid, 1, &[0xAAu8; 32], [0x77u8; 32],
        ).expect("mode3 A");
        let (m3_pf_b, m3_nf1_b, m3_nf2_b, rem_b) = prove_mode3_permission(
            HostSha256, SUITE_1IN_UNION, &prog, 0, roots, base_pos,
            forest.witness_for(alice.spend_sk, alice.nk(), rho1, 50_000_000, usdc, gp1),
            None, 20_000_000, 100_000, &vid, 1, &[0xBBu8; 32], [0x77u8; 32],
        ).expect("mode3 B");
        assert_eq!(m3_nf1_a, m3_nf1_b);
        assert_eq!(m3_nf2_a, m3_nf2_b);
        assert_ne!(rem_a, rem_b, "Mode-3 hedged rem_rho/rem_cm must depend on verifier_challenge");
        verify_mode3_permission(
            HostSha256, SUITE_1IN_UNION, &prog, 0, &roots, &base_pos,
            m3_nf1_a, m3_nf2_a, rem_a, 20_000_000, usdc, 100_000, 99_000, &vid, 1, &[0xAAu8; 32], &m3_pf_a, &mut sc,
        ).expect("mode3 A verifies");
        verify_mode3_permission(
            HostSha256, SUITE_1IN_UNION, &prog, 0, &roots, &base_pos,
            m3_nf1_b, m3_nf2_b, rem_b, 20_000_000, usdc, 100_000, 99_000, &vid, 1, &[0xBBu8; 32], &m3_pf_b, &mut sc,
        ).expect("mode3 B verifies");
    }

    /// Internal verifier helper error codes (`8303` `batch_inv_kb4`, `8391` `read_pow_u16`/`read_pow_u32`),
    /// Class-3 transcript-exceptional `v_eq_ga`/`v_eq_gb`/`rho_g` zero-divisor guards (`8311`–`8313`),
    /// and Class-4 fixed-layout GKR cursor structural invariant (`8399`).
    #[test]
    fn internal_verifier_helper_error_codes_and_invariants() {
        // 8303: batch_inv_kb4 rejects any zero factor cleanly
        let mut inv_out = [Kb4::ZERO; 8];
        assert_eq!(batch_inv_kb4(&[Kb4::ONE, Kb4::ZERO, Kb4::ONE], &mut inv_out), Err(8303));
        assert_eq!(batch_inv_kb4(&[Kb4::ONE, Kb4::from_base(Kb(3))], &mut inv_out), Ok(()));
        assert_eq!(inv_out[1].mul(Kb4::from_base(Kb(3))), Kb4::ONE);

        // 8391: read_pow_u16 and read_pow_u32 reject short slices cleanly
        let mut ppos = 0usize;
        assert_eq!(read_pow_u16(&[0u8; 1], &mut ppos), Err(8391));
        assert_eq!(read_pow_u32(&[0u8; 3], &mut ppos), Err(8391));
        assert_eq!(read_pow_u16(&[0x34, 0x12], &mut ppos), Ok(0x1234));
        assert_eq!(ppos, 2);

        // Class-3 transcript-exceptional: eval_eq_point zero-divisor check (`8311`, `8312`) & Kb4::ZERO.inv() (`8313`)
        assert_eq!(eval_eq_point(&[Kb4::ONE], &[Kb4::ZERO]), Kb4::ZERO);
        assert!(eval_eq_point(&[Kb4::ONE], &[Kb4::ZERO]).inv().is_none());
        assert!(Kb4::ZERO.inv().is_none());

        // Class-4 structural invariant `8399`: fixed-layout GKR counts match deterministic formulas for both suites
        for &(suite_id, n_halves) in &[(SUITE_1IN_UNION, 1usize), (SUITE_2IN_UNION, 2usize)] {
            let (sw_p, nh) = suite_params(suite_id).unwrap();
            assert_eq!(nh, n_halves);
            let cnt = gkr_kb4_count(nh, sw_p.b_col);
            let pow_b = gkr_pow_bytes(nh, sw_p.b_col);
            assert!(cnt > 0 && pow_b > 0);
        }
    }
}
