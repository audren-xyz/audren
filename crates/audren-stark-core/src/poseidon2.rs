//! Verbatim official Plonky3 `Poseidon2-KoalaBear-t32` (`R_F = 8`, `R_P = 31`, `alpha = 3`, `248`-bit digest)
//! with exact Plonky3 Grain-LFSR round constants & inverse-power-of-2 diagonal `V`,
//! post-Round-0-S-box domain-separation tweak (`TWEAK_RC`), and exact Adjoint-Bridge helpers for
//! Collapsed-Partial GKR!

use crate::field::{reduce_u38, reduce_u38_u64, reduce_u62_u64, Digest, Kb, Kb4, KB_P, KB_P_U64};
use crate::p2_consts::{RC_EXT, RC_INT, TWEAK_RC, TWEAK_RC_5};

pub const P2_T: usize = 32;
pub const P2_RF_HALF: usize = 4;
pub const P2_RF: usize = 8;
pub const P2_RP: usize = 31;

// Domain tweak indices (injected into Round 1 AFTER Round 0's non-linear x^3 S-box + M_ext!)
pub const TWK_MERKLE_BASE: usize = 0; // 0..=10 for 4-ary Merkle levels 0..=10
pub const TWK_PK: usize = 11;
pub const TWK_NOTE: usize = 12;
pub const TWK_NF: usize = 13;

/// Exact zero-multiply, zero-Barrett division by `2^k` (`1 <= k <= 24`) in KoalaBear `p = 1 + 127 * 2^24`.
/// Proof: for `x = hi * 2^k + lo` with `lo < 2^k`, `x / 2^k ≡ hi - 127 * lo * 2^(24 - k) (mod p)`.
#[inline(always)]
const fn div_pow2_u64(x: u64, k: u32) -> u64 {
    let hi = x >> k;
    let lo = x & ((1u64 << k) - 1);
    let sub = ((lo << 7) - lo) << (24 - k);
    if hi >= sub { hi - sub } else { hi + KB_P_U64 - sub }
}

/// Exact `(x / 2^k + sum) mod p` for canonical `x, sum < p`, `1 <= k <= 24` (ZERO multiplies, ZERO Barretts!).
#[inline(always)]
const fn add_div_pow2_sum(x: u64, k: u32, sum: u64) -> u64 {
    let hi = x >> k;
    let lo = x & ((1u64 << k) - 1);
    let sub = ((lo << 7) - lo) << (24 - k);
    let mut v = hi + sum;
    if v >= sub {
        v -= sub;
        if v >= KB_P_U64 { v - KB_P_U64 } else { v }
    } else {
        v + KB_P_U64 - sub
    }
}

/// Exact `(sum - x / 2^k) mod p` for canonical `x, sum < p`, `1 <= k <= 24` (ZERO multiplies, ZERO Barretts!).
#[inline(always)]
const fn sub_div_pow2_sum(x: u64, k: u32, sum: u64) -> u64 {
    let hi = x >> k;
    let lo = x & ((1u64 << k) - 1);
    let sub = ((lo << 7) - lo) << (24 - k);
    let mut v = sub + sum;
    if v >= hi {
        v -= hi;
        if v >= KB_P_U64 { v - KB_P_U64 } else { v }
    } else {
        v + KB_P_U64 - hi
    }
}

/// Verbatim official Plonky3 `KoalaBear32` internal diagonal `V` (`M_int = diag(V) + 1*1^T`):
/// `V = [-2, 1, 2, 1/2, 3, 4, -1/2, -3, -4,`
/// `     1/2^8, 1/4, 1/8, 1/16, 1/32, 1/64, 1/2^10, 1/2^12, 1/2^14, 1/2^16, 1/2^24,`
/// `    -1/2^8, -1/8, -1/16, -1/32, -1/64, -1/2^7, -1/2^9, -1/2^10, -1/2^12, -1/2^14, -1/2^16, -1/2^24]`.
pub const P2_INT_DIAG: [u32; P2_T] = {
    const fn pos(k: u32) -> u32 { div_pow2_u64(1, k) as u32 }
    const fn neg(k: u32) -> u32 { KB_P - (div_pow2_u64(1, k) as u32) }
    [
        KB_P - 2, 1, 2, pos(1), 3, 4, neg(1), KB_P - 3, KB_P - 4,
        pos(8), pos(2), pos(3), pos(4), pos(5), pos(6), pos(10), pos(12), pos(14), pos(16), pos(24),
        neg(8), neg(3), neg(4), neg(5), neg(6), neg(7), neg(9), neg(10), neg(12), neg(14), neg(16), neg(24),
    ]
};

/// Pre-added Round-1 constants `RC_EXT[1][l] + TWEAK_RC[twk][l]` so Round 1 needs ONE lookup + ZERO extra add!
const TWEAK_RC_R1: [[u32; P2_T]; 14] = {
    let mut out = [[0u32; P2_T]; 14];
    let mut t = 0;
    while t < 14 {
        let mut l = 0;
        while l < P2_T {
            let s = (RC_EXT[1][l] as u64) + (TWEAK_RC[t][l] as u64);
            out[t][l] = (if s >= KB_P_U64 { s - KB_P_U64 } else { s }) as u32;
            l += 1;
        }
        t += 1;
    }
    out
};

/// Pre-added Round-5 constants `RC_EXT[5][l] + TWEAK_RC_5[twk][l]` (35 nonlinear rounds after Round 1,
/// eliminating single-round tweak cancellation!).
const TWEAK_RC_R5: [[u32; P2_T]; 14] = {
    let mut out = [[0u32; P2_T]; 14];
    let mut t = 0;
    while t < 14 {
        let mut l = 0;
        while l < P2_T {
            let s = (RC_EXT[5][l] as u64) + (TWEAK_RC_5[t][l] as u64);
            out[t][l] = (if s >= KB_P_U64 { s - KB_P_U64 } else { s }) as u32;
            l += 1;
        }
        t += 1;
    }
    out
};

#[inline(always)]
const fn add_mod_u64(a: u64, b: u64) -> u64 {
    let s = a + b;
    if s >= KB_P_U64 { s - KB_P_U64 } else { s }
}

/// Apply Plonky3 external linear layer `M_ext = (I_8 + J_8) ⊗ M4` IN-PLACE on 32 canonical `u64` elements
/// (ZERO temporary `[u64; 32]` stack buffer -> eliminates 64 memory ops per call!).
#[inline(never)]
const fn apply_m_ext_u64(s: &mut [u64; P2_T]) {
    let mut sums = [0u64; 4];
    let mut b = 0;
    while b < 8 {
        let x0 = s[b * 4];
        let x1 = s[b * 4 + 1];
        let x2 = s[b * 4 + 2];
        let x3 = s[b * 4 + 3];
        let t01 = x0 + x1;
        let t23 = x2 + x3;
        let t0123 = t01 + t23;
        let y0 = t0123 + t01 + x1;       // <= 7*(p-1)
        let y1 = t0123 + x1 + (x2 << 1); // <= 7*(p-1)
        let y2 = t0123 + t23 + x3;       // <= 7*(p-1)
        let y3 = t0123 + x3 + (x0 << 1); // <= 7*(p-1)
        s[b * 4] = y0;
        s[b * 4 + 1] = y1;
        s[b * 4 + 2] = y2;
        s[b * 4 + 3] = y3;
        sums[0] += y0;
        sums[1] += y1;
        sums[2] += y2;
        sums[3] += y3;
        b += 1;
    }
    let mut b = 0;
    while b < 8 {
        s[b * 4] = reduce_u38_u64(s[b * 4] + sums[0]);
        s[b * 4 + 1] = reduce_u38_u64(s[b * 4 + 1] + sums[1]);
        s[b * 4 + 2] = reduce_u38_u64(s[b * 4 + 2] + sums[2]);
        s[b * 4 + 3] = reduce_u38_u64(s[b * 4 + 3] + sums[3]);
        b += 1;
    }
}

/// Apply Plonky3 external linear layer `M_ext = (I_8 + J_8) ⊗ M4` on 32 base elements.
#[inline]
pub const fn apply_m_ext_kb(s: &mut [Kb; P2_T]) {
    let mut raw = [0u64; P2_T];
    let mut i = 0;
    while i < P2_T {
        raw[i] = s[i].0 as u64;
        i += 1;
    }
    apply_m_ext_u64(&mut raw);
    let mut i = 0;
    while i < P2_T {
        s[i] = Kb(raw[i] as u32);
        i += 1;
    }
}

/// Apply `M_ext^T = (I_8 + J_8) ⊗ M4^T` on 32 `Kb4` extension elements (used by GKR verifier & prover!).
#[inline(never)]
pub fn apply_m_ext_transpose_kb4(s: &mut [Kb4; P2_T]) {
    let mut sums = [[0u64; 4]; 4];
    for b in 0..8 {
        for j in 0..4 {
            let v = s[b * 4 + j].0;
            sums[j][0] += v[0].0 as u64;
            sums[j][1] += v[1].0 as u64;
            sums[j][2] += v[2].0 as u64;
            sums[j][3] += v[3].0 as u64;
        }
    }
    let mut sums_c = [[0u64; 4]; 4];
    for j in 0..4 {
        sums_c[j] = [
            reduce_u38_u64(sums[j][0]),
            reduce_u38_u64(sums[j][1]),
            reduce_u38_u64(sums[j][2]),
            reduce_u38_u64(sums[j][3]),
        ];
    }
    for b in 0..8 {
        let mut y = [[0u64; 4]; 4];
        for j in 0..4 {
            for l in 0..4 {
                y[j][l] = (s[b * 4 + j].0[l].0 as u64) + sums_c[j][l]; // < 2*p
            }
        }
        for l in 0..4 {
            let (y0, y1, y2, y3) = (y[0][l], y[1][l], y[2][l], y[3][l]);
            let t0123 = y0 + y1 + y2 + y3;
            s[b * 4].0[l] = reduce_u38(t0123 + y0 + (y3 << 1));
            s[b * 4 + 1].0[l] = reduce_u38(t0123 + (y0 << 1) + y1);
            s[b * 4 + 2].0[l] = reduce_u38(t0123 + (y1 << 1) + y2);
            s[b * 4 + 3].0[l] = reduce_u38(t0123 + (y2 << 1) + y3);
        }
    }
}

/// Apply verbatim official Plonky3 symmetric `M_int = diag(V) + 1*1^T` on 32 canonical `u64` elements:
/// ALL 32 lanes use ZERO multiplications and ZERO Barrett reductions!
#[inline(never)]
const fn apply_m_int_u64(s: &mut [u64; P2_T]) {
    let mut acc = 0u64;
    let mut i = 0;
    while i < P2_T {
        acc += s[i];
        i += 1;
    }
    let sum = reduce_u38_u64(acc);

    s[0] = reduce_u38_u64(((KB_P_U64 - s[0]) << 1) + sum);
    s[1] = add_mod_u64(s[1], sum);
    s[2] = reduce_u38_u64((s[2] << 1) + sum);
    s[3] = add_div_pow2_sum(s[3], 1, sum);
    s[4] = reduce_u38_u64(s[4] + (s[4] << 1) + sum);
    s[5] = reduce_u38_u64((s[5] << 2) + sum);
    s[6] = sub_div_pow2_sum(s[6], 1, sum);
    let n7 = KB_P_U64 - s[7];
    s[7] = reduce_u38_u64(n7 + (n7 << 1) + sum);
    s[8] = reduce_u38_u64(((KB_P_U64 - s[8]) << 2) + sum);

    s[9] = add_div_pow2_sum(s[9], 8, sum);
    s[10] = add_div_pow2_sum(s[10], 2, sum);
    s[11] = add_div_pow2_sum(s[11], 3, sum);
    s[12] = add_div_pow2_sum(s[12], 4, sum);
    s[13] = add_div_pow2_sum(s[13], 5, sum);
    s[14] = add_div_pow2_sum(s[14], 6, sum);
    s[15] = add_div_pow2_sum(s[15], 10, sum);
    s[16] = add_div_pow2_sum(s[16], 12, sum);
    s[17] = add_div_pow2_sum(s[17], 14, sum);
    s[18] = add_div_pow2_sum(s[18], 16, sum);
    s[19] = add_div_pow2_sum(s[19], 24, sum);

    s[20] = sub_div_pow2_sum(s[20], 8, sum);
    s[21] = sub_div_pow2_sum(s[21], 3, sum);
    s[22] = sub_div_pow2_sum(s[22], 4, sum);
    s[23] = sub_div_pow2_sum(s[23], 5, sum);
    s[24] = sub_div_pow2_sum(s[24], 6, sum);
    s[25] = sub_div_pow2_sum(s[25], 7, sum);
    s[26] = sub_div_pow2_sum(s[26], 9, sum);
    s[27] = sub_div_pow2_sum(s[27], 10, sum);
    s[28] = sub_div_pow2_sum(s[28], 12, sum);
    s[29] = sub_div_pow2_sum(s[29], 14, sum);
    s[30] = sub_div_pow2_sum(s[30], 16, sum);
    s[31] = sub_div_pow2_sum(s[31], 24, sum);
}

/// Apply symmetric `M_int = diag(V) + 1*1^T` on 32 base elements.
#[inline]
pub const fn apply_m_int_kb(s: &mut [Kb; P2_T]) {
    let mut raw = [0u64; P2_T];
    let mut i = 0;
    while i < P2_T {
        raw[i] = s[i].0 as u64;
        i += 1;
    }
    apply_m_int_u64(&mut raw);
    let mut i = 0;
    while i < P2_T {
        s[i] = Kb(raw[i] as u32);
        i += 1;
    }
}

/// Apply verbatim official Plonky3 symmetric `M_int^T == M_int` on 32 `Kb4` elements:
/// ALL 32 lanes × 4 limbs use ZERO multiplications and ZERO Barrett reductions!
#[inline(never)]
pub fn apply_m_int_kb4(s: &mut [Kb4; P2_T]) {
    let mut acc = [0u64; 4];
    for i in 0..P2_T {
        let v = s[i].0;
        acc[0] += v[0].0 as u64;
        acc[1] += v[1].0 as u64;
        acc[2] += v[2].0 as u64;
        acc[3] += v[3].0 as u64;
    }
    let sum = [
        reduce_u38_u64(acc[0]),
        reduce_u38_u64(acc[1]),
        reduce_u38_u64(acc[2]),
        reduce_u38_u64(acc[3]),
    ];
    for l in 0..4 {
        let sm = sum[l];
        let v0 = s[0].0[l].0 as u64;
        s[0].0[l] = Kb(reduce_u38_u64(((KB_P_U64 - v0) << 1) + sm) as u32);
        let v1 = s[1].0[l].0 as u64;
        s[1].0[l] = Kb(add_mod_u64(v1, sm) as u32);
        let v2 = s[2].0[l].0 as u64;
        s[2].0[l] = Kb(reduce_u38_u64((v2 << 1) + sm) as u32);
        s[3].0[l] = Kb(add_div_pow2_sum(s[3].0[l].0 as u64, 1, sm) as u32);
        let v4 = s[4].0[l].0 as u64;
        s[4].0[l] = Kb(reduce_u38_u64(v4 + (v4 << 1) + sm) as u32);
        let v5 = s[5].0[l].0 as u64;
        s[5].0[l] = Kb(reduce_u38_u64((v5 << 2) + sm) as u32);
        s[6].0[l] = Kb(sub_div_pow2_sum(s[6].0[l].0 as u64, 1, sm) as u32);
        let n7 = KB_P_U64 - (s[7].0[l].0 as u64);
        s[7].0[l] = Kb(reduce_u38_u64(n7 + (n7 << 1) + sm) as u32);
        s[8].0[l] = Kb(reduce_u38_u64(((KB_P_U64 - (s[8].0[l].0 as u64)) << 2) + sm) as u32);

        s[9].0[l] = Kb(add_div_pow2_sum(s[9].0[l].0 as u64, 8, sm) as u32);
        s[10].0[l] = Kb(add_div_pow2_sum(s[10].0[l].0 as u64, 2, sm) as u32);
        s[11].0[l] = Kb(add_div_pow2_sum(s[11].0[l].0 as u64, 3, sm) as u32);
        s[12].0[l] = Kb(add_div_pow2_sum(s[12].0[l].0 as u64, 4, sm) as u32);
        s[13].0[l] = Kb(add_div_pow2_sum(s[13].0[l].0 as u64, 5, sm) as u32);
        s[14].0[l] = Kb(add_div_pow2_sum(s[14].0[l].0 as u64, 6, sm) as u32);
        s[15].0[l] = Kb(add_div_pow2_sum(s[15].0[l].0 as u64, 10, sm) as u32);
        s[16].0[l] = Kb(add_div_pow2_sum(s[16].0[l].0 as u64, 12, sm) as u32);
        s[17].0[l] = Kb(add_div_pow2_sum(s[17].0[l].0 as u64, 14, sm) as u32);
        s[18].0[l] = Kb(add_div_pow2_sum(s[18].0[l].0 as u64, 16, sm) as u32);
        s[19].0[l] = Kb(add_div_pow2_sum(s[19].0[l].0 as u64, 24, sm) as u32);

        s[20].0[l] = Kb(sub_div_pow2_sum(s[20].0[l].0 as u64, 8, sm) as u32);
        s[21].0[l] = Kb(sub_div_pow2_sum(s[21].0[l].0 as u64, 3, sm) as u32);
        s[22].0[l] = Kb(sub_div_pow2_sum(s[22].0[l].0 as u64, 4, sm) as u32);
        s[23].0[l] = Kb(sub_div_pow2_sum(s[23].0[l].0 as u64, 5, sm) as u32);
        s[24].0[l] = Kb(sub_div_pow2_sum(s[24].0[l].0 as u64, 6, sm) as u32);
        s[25].0[l] = Kb(sub_div_pow2_sum(s[25].0[l].0 as u64, 7, sm) as u32);
        s[26].0[l] = Kb(sub_div_pow2_sum(s[26].0[l].0 as u64, 9, sm) as u32);
        s[27].0[l] = Kb(sub_div_pow2_sum(s[27].0[l].0 as u64, 10, sm) as u32);
        s[28].0[l] = Kb(sub_div_pow2_sum(s[28].0[l].0 as u64, 12, sm) as u32);
        s[29].0[l] = Kb(sub_div_pow2_sum(s[29].0[l].0 as u64, 14, sm) as u32);
        s[30].0[l] = Kb(sub_div_pow2_sum(s[30].0[l].0 as u64, 16, sm) as u32);
        s[31].0[l] = Kb(sub_div_pow2_sum(s[31].0[l].0 as u64, 24, sm) as u32);
    }
}

/// Effective round constant for full round `r ∈ 0..8`, lane `l ∈ 0..32`, and tweak `twk ∈ 0..14`.
/// Rounds 1 AND 5 inject independent deterministic SHA-256 domain-separation tweaks (35 nonlinear rounds apart, so no single-round tweak cancellation exists!).
#[inline(always)]
pub const fn full_round_rc(r: usize, l: usize, twk: usize) -> Kb {
    if r == 1 {
        Kb(TWEAK_RC_R1[twk][l])
    } else if r == 5 {
        Kb(TWEAK_RC_R5[twk][l])
    } else {
        Kb(RC_EXT[r][l])
    }
}

#[inline(never)]
const fn full_round_sbox_u64(s: &mut [u64; P2_T], rcs: &[u32; P2_T]) {
    let mut l = 0;
    while l < P2_T {
        let u = add_mod_u64(s[l], rcs[l] as u64);
        let u2 = reduce_u62_u64(u.wrapping_mul(u));
        s[l] = reduce_u62_u64(u2.wrapping_mul(u));
        l += 1;
    }
}

/// Pure-`u64` Barrett `Poseidon2-t32` permutation (ZERO `lsh64/rsh64`, ZERO `to_monty`, hoisted `KB_BARRETT_MU`!).
#[inline(never)]
const fn poseidon2_permute_u64_in_place(s: &mut [u64; P2_T], twk: usize) {
    apply_m_ext_u64(s);

    // Top 4 full rounds (`r = 0..4`; `r = 1` uses pre-added `TWEAK_RC_R1[twk]`!)
    let mut r = 0;
    while r < P2_RF_HALF {
        let rcs: &[u32; P2_T] = if r == 1 { &TWEAK_RC_R1[twk] } else { &RC_EXT[r] };
        full_round_sbox_u64(s, rcs);
        apply_m_ext_u64(s);
        r += 1;
    }

    // 31 partial rounds
    let mut p = 0;
    while p < P2_RP {
        let u = add_mod_u64(s[0], RC_INT[p] as u64);
        let u2 = reduce_u62_u64(u.wrapping_mul(u));
        s[0] = reduce_u62_u64(u2.wrapping_mul(u));
        apply_m_int_u64(s);
        p += 1;
    }

    // Bottom 4 full rounds (`r = 4..8`; `r = 5` uses pre-added `TWEAK_RC_R5[twk]`!)
    let mut r = P2_RF_HALF;
    while r < P2_RF {
        let rcs: &[u32; P2_T] = if r == 5 { &TWEAK_RC_R5[twk] } else { &RC_EXT[r] };
        full_round_sbox_u64(s, rcs);
        apply_m_ext_u64(s);
        r += 1;
    }
}

/// Untweaked verbatim official Plonky3 `default_koalabear_poseidon2_32()` permutation (for KAT cross-checks).
#[inline(never)]
pub const fn poseidon2_permute_untweaked(s: [Kb; P2_T]) -> [Kb; P2_T] {
    let mut m = [0u64; P2_T];
    let mut i = 0;
    while i < P2_T {
        m[i] = s[i].0 as u64;
        i += 1;
    }
    apply_m_ext_u64(&mut m);
    let mut r = 0;
    while r < P2_RF_HALF {
        full_round_sbox_u64(&mut m, &RC_EXT[r]);
        apply_m_ext_u64(&mut m);
        r += 1;
    }
    let mut p = 0;
    while p < P2_RP {
        let u = add_mod_u64(m[0], RC_INT[p] as u64);
        let u2 = reduce_u62_u64(u.wrapping_mul(u));
        m[0] = reduce_u62_u64(u2.wrapping_mul(u));
        apply_m_int_u64(&mut m);
        p += 1;
    }
    let mut r = P2_RF_HALF;
    while r < P2_RF {
        full_round_sbox_u64(&mut m, &RC_EXT[r]);
        apply_m_ext_u64(&mut m);
        r += 1;
    }
    let mut out = [Kb::ZERO; P2_T];
    let mut i = 0;
    while i < P2_T {
        out[i] = Kb(m[i] as u32);
        i += 1;
    }
    out
}

/// Full forward `Poseidon2-t32` permutation with post-S-box domain tweak `twk`, returning canonical full state.
#[inline(never)]
pub const fn poseidon2_permute(s: [Kb; P2_T], twk: usize) -> [Kb; P2_T] {
    let mut m = [0u64; P2_T];
    let mut i = 0;
    while i < P2_T {
        m[i] = s[i].0 as u64;
        i += 1;
    }
    poseidon2_permute_u64_in_place(&mut m, twk);
    let mut out = [Kb::ZERO; P2_T];
    let mut i = 0;
    while i < P2_T {
        out[i] = Kb(m[i] as u32);
        i += 1;
    }
    out
}

/// Record the full trace of one `Poseidon2-t32` permutation for GKR proving:
/// - `full_in[r]` (`r = 0..8`): state BEFORE adding `full_round_rc(r, ., twk)` and cubing (`full_in[0] = M_ext(input)`!)
/// - `s4`: state entering the 31 partial rounds (`s4 = full_out[3]`)
/// - `part_u[0..31]`: exact partial-round S-box inputs `u_p = s_0 + RC_INT[p]` (committed in SmallWood-PCS!)
/// - `s35`: state exiting the 31 partial rounds (`s35 == full_in[4]`)
/// - `out_digest`: `trunc_8(perm_out + input)` (Davies–Meyer feed-forward!)
#[cfg(feature = "std")]
pub struct P2Trace {
    pub full_in: [[Kb; P2_T]; P2_RF],
    pub part_u: [Kb; P2_RP],
    pub perm_out: [Kb; P2_T],
    pub out_digest: Digest,
}

#[cfg(feature = "std")]
impl Drop for P2Trace {
    fn drop(&mut self) {
        for r in &mut self.full_in {
            for v in r.iter_mut() {
                unsafe { core::ptr::write_volatile(&mut v.0, 0); }
            }
        }
        for v in &mut self.part_u {
            unsafe { core::ptr::write_volatile(&mut v.0, 0); }
        }
        for v in &mut self.perm_out {
            unsafe { core::ptr::write_volatile(&mut v.0, 0); }
        }
        for v in &mut self.out_digest {
            unsafe { core::ptr::write_volatile(&mut v.0, 0); }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(feature = "std")]
pub fn poseidon2_trace(input: &[Kb; P2_T], twk: usize) -> P2Trace {
    let mut s = *input;
    apply_m_ext_kb(&mut s);
    let mut full_in = [[Kb::ZERO; P2_T]; P2_RF];
    for r in 0..P2_RF_HALF {
        full_in[r] = s;
        for l in 0..P2_T {
            s[l] = s[l].add(full_round_rc(r, l, twk)).cube();
        }
        apply_m_ext_kb(&mut s);
    }
    let mut part_u = [Kb::ZERO; P2_RP];
    for p in 0..P2_RP {
        let u = s[0].add(Kb(RC_INT[p]));
        part_u[p] = u;
        s[0] = u.cube();
        apply_m_int_kb(&mut s);
    }
    for r in P2_RF_HALF..P2_RF {
        full_in[r] = s;
        for l in 0..P2_T {
            s[l] = s[l].add(full_round_rc(r, l, twk)).cube();
        }
        apply_m_ext_kb(&mut s);
    }
    let mut out_digest = [Kb::ZERO; 8];
    for i in 0..8 {
        out_digest[i] = s[i].add(input[i]);
    }
    P2Trace { full_in, part_u, perm_out: s, out_digest }
}

/// Truncated Davies–Meyer `Poseidon2-t32` compression: `trunc_8(P(input, twk) + input)`.
#[inline(never)]
pub const fn poseidon2_compress(input: &[Kb; P2_T], twk: usize) -> Digest {
    let mut m = [0u64; P2_T];
    let mut i = 0;
    while i < P2_T {
        m[i] = input[i].0 as u64;
        i += 1;
    }
    poseidon2_permute_u64_in_place(&mut m, twk);
    let mut out = [Kb::ZERO; 8];
    let mut i = 0;
    while i < 8 {
        out[i] = Kb(add_mod_u64(m[i], input[i].0 as u64) as u32);
        i += 1;
    }
    out
}

/// 4-ary Merkle node hash at `level ∈ 0..=10`: `H_level(c0, c1, c2, c3)`.
#[inline]
pub const fn hash_merkle_4ary(level: usize, c0: &Digest, c1: &Digest, c2: &Digest, c3: &Digest) -> Digest {
    let mut inp = [Kb::ZERO; P2_T];
    let mut i = 0;
    while i < 8 {
        inp[i] = c0[i];
        inp[8 + i] = c1[i];
        inp[16 + i] = c2[i];
        inp[24 + i] = c3[i];
        i += 1;
    }
    poseidon2_compress(&inp, TWK_MERKLE_BASE + level)
}

/// Static public key with split viewing/nullifier key (`nk`) vs cold spend authority (`spend_sk`):
/// `pk = H_PK(spend_sk[0..8], nk[8..16], 0..0)`.
#[inline]
pub fn hash_pk(spend_sk: &Digest, nk: &Digest) -> Digest {
    for &x in spend_sk.iter().chain(nk.iter()) {
        assert!(x.0 < crate::field::KB_P, "non-canonical spend_sk/nk limb");
    }
    let mut inp = [Kb::ZERO; P2_T];
    inp[0..8].copy_from_slice(spend_sk);
    inp[8..16].copy_from_slice(nk);
    poseidon2_compress(&inp, TWK_PK)
}

/// Unified note commitment (full `u64` amounts via `(v0, v1, v2)` base-`2^22` limbs!):
/// `cm = H_NOTE(owner_pk[8], rho[8], v0, v1, v2, asset_id[2], 0..0)`.
#[inline]
pub fn hash_note(owner_pk: &Digest, rho: &Digest, v0: Kb, v1: Kb, v2: Kb, asset_id: [Kb; 2]) -> Digest {
    for &x in owner_pk.iter().chain(rho.iter()) {
        assert!(x.0 < crate::field::KB_P, "non-canonical digest limb in hash_note");
    }
    assert!(
        v0.0 < (1 << 22) && v1.0 < (1 << 22) && v2.0 < (1 << 20)
            && asset_id[0].0 < crate::field::KB_P && asset_id[1].0 < crate::field::KB_P,
        "non-canonical field limb in hash_note"
    );
    let mut inp = [Kb::ZERO; P2_T];
    inp[0..8].copy_from_slice(owner_pk);
    inp[8..16].copy_from_slice(rho);
    inp[16] = v0;
    inp[17] = v1;
    inp[18] = v2;
    inp[19] = asset_id[0];
    inp[20] = asset_id[1];
    poseidon2_compress(&inp, TWK_NOTE)
}

/// Convenience helper computing `hash_note` directly from a `u64` amount.
#[inline]
pub fn hash_note_u64(owner_pk: &Digest, rho: &Digest, amount: u64, asset_id: [Kb; 2]) -> Digest {
    let (v0, v1, v2) = crate::field::amount_to_limbs(amount);
    hash_note(owner_pk, rho, v0, v1, v2, asset_id)
}

/// Position-bound nullifier computed from the watch-only viewing/nullifier key `nk` (NO `spend_sk` required!):
/// `nf = H_NF(nk[0..8], rho[8..16], global_pos_30bit, 0..0)`.
/// Checked version rejecting non-canonical limbs or `global_pos >= 2^30`.
#[inline]
pub fn hash_nullifier_checked(nk: &Digest, rho: &Digest, global_pos: u32) -> Result<Digest, u32> {
    if global_pos >= (1 << 30) {
        return Err(8106);
    }
    for &x in nk.iter().chain(rho.iter()) {
        if x.0 >= crate::field::KB_P {
            return Err(8102);
        }
    }
    let mut inp = [Kb::ZERO; P2_T];
    inp[0..8].copy_from_slice(nk);
    inp[8..16].copy_from_slice(rho);
    inp[16] = Kb(global_pos);
    Ok(poseidon2_compress(&inp, TWK_NF))
}

#[inline]
pub fn hash_nullifier(nk: &Digest, rho: &Digest, global_pos: u32) -> Digest {
    hash_nullifier_checked(nk, rho, global_pos).expect("invalid hash_nullifier inputs")
}

/// Exact **Adjoint-Bridge** over all 31 partial rounds of `Poseidon2-t32`!
///
/// Given:
/// - `w_s28[0..32]`: linear claim weights on `s^{(35)}` (exiting partial rounds, entering round 4)
/// - `w_chk[0..31]`: random linear batching weights checking `u_p == s^{(4+p)}_0 + RC_INT[p]` for `p = 0..31`
///
/// Computes in ONE exact backward linear pass (`31 × apply_m_int_kb4`, `~6,000 CU` on Solana!):
/// - `a_s4[0..32]`: exact linear weights on `s^{(4)}` (entering partial rounds)
/// - `b_u3[0..31]`: exact linear weights on `u_p^3` (`p = 0..31`)
/// - `c_u1[0..31]`: exact linear weights on `u_p` (`c_u1[p] = -w_chk[p]`)
/// - `const_term`: exact constant offset `sum_p w_chk[p] * RC_INT[p]`
///
/// Identity (holds identically for EVERY valid partial-round execution):
/// ```text
///   sum_l w_s28[l]*s28[l] + sum_p w_chk[p]*(s_{4+p,0} + RC_INT[p] - u_p)
///     == sum_l a_s4[l]*s4[l] + sum_p b_u3[p]*u_p^3 + sum_p c_u1[p]*u_p + const_term
/// ```
#[inline(never)]
pub fn partial_rounds_adjoint_bridge_into(
    w_s28: &[Kb4; P2_T],
    w_chk: &[Kb4; P2_RP],
    a_s4_out: &mut [Kb4; P2_T],
    b_u3_out: &mut [Kb4; P2_RP],
    c_u1_out: &mut [Kb4; P2_RP],
) -> Kb4 {
    *a_s4_out = *w_s28;
    let mut const_term = Kb4::ZERO;
    let mut p = P2_RP;
    while p > 0 {
        p -= 1;
        apply_m_int_kb4(a_s4_out);
        b_u3_out[p] = a_s4_out[0];
        a_s4_out[0] = w_chk[p];
        c_u1_out[p] = w_chk[p].neg();
        const_term = const_term.add(w_chk[p].scale(Kb(RC_INT[p])));
    }
    const_term
}

#[inline]
pub fn partial_rounds_adjoint_bridge(
    w_s28: &[Kb4; P2_T],
    w_chk: &[Kb4; P2_RP],
) -> ([Kb4; P2_T], [Kb4; P2_RP], [Kb4; P2_RP], Kb4) {
    let mut a_s4 = [Kb4::ZERO; P2_T];
    let mut b_u3 = [Kb4::ZERO; P2_RP];
    let mut c_u1 = [Kb4::ZERO; P2_RP];
    let const_term = partial_rounds_adjoint_bridge_into(w_s28, w_chk, &mut a_s4, &mut b_u3, &mut c_u1);
    (a_s4, b_u3, c_u1, const_term)
}
