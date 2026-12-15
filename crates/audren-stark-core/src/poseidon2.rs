//! Canonical `#![no_std]` `Poseidon2-KB(t=16, d=3, R_F=8, R_P=20)` over KoalaBear (`p = 2^31 - 2^24 + 1`)
//! shared identically across the Host SDK, Option A AIR, and sBPFv3 on-chain pool!
//!
//! Uses Plonky3's KoalaBear `t=16` external MDS (4x4 circulant `[2,3,1,1]` blocks + cross-block sum),
//! Plonky3's KoalaBear `t=16` internal diagonal `V`, and deterministic nothing-up-my-sleeve round constants.

#![allow(clippy::needless_range_loop)]

use crate::field::{Kb, Kb4, KB_P, KB_P64};

pub const T: usize = 16;
pub const R_F_HALF: usize = 4;
pub const R_F: usize = 8;
pub const R_P: usize = 20;

/// Domain tags for sponge hashing (placed in `cap[0]`; `cap[1..8] = SPONGE_IV`).
pub const DOM_PK: u32 = 1;
pub const DOM_NK: u32 = 2;
pub const DOM_STEALTH: u32 = 3;
pub const DOM_NOTE: u32 = 4;
pub const DOM_NF: u32 = 5;
pub const DOM_BLIND_0: u32 = 6;
pub const DOM_BLIND_1: u32 = 7;
pub const DOM_BLIND_2: u32 = 8;

/// Non-zero nothing-up-my-sleeve sponge capacity IV (`cap[1..8]`), ensuring zero overlap with Merkle compression.
pub const SPONGE_IV: [u32; 7] = [
    0x1337_A001, 0x2448_B002, 0x3559_C003, 0x466A_D004,
    0x577B_E005, 0x688C_F006, 0x799D_0007,
];

const fn kb_neg(x: u32) -> u32 {
    if x == 0 { 0 } else { KB_P - x }
}

const fn kb_pow_const(mut base: u64, mut exp: u64) -> u32 {
    let mut res = 1u64;
    while exp > 0 {
        if (exp & 1) != 0 { res = (res * base) % KB_P64; }
        base = (base * base) % KB_P64;
        exp >>= 1;
    }
    res as u32
}

const fn kb_inv_pow2(k: u32) -> u32 {
    kb_pow_const(1u64 << k, (KB_P - 2) as u64)
}

/// Plonky3 KoalaBear `t=16` internal diagonal:
/// `[-2, 1, 2, 1/2, 3, 4, -1/2, -3, -4, 1/2^8, 1/8, 1/2^24, -1/2^8, -1/8, -1/16, -1/2^24]`
pub const INTERNAL_DIAG: [u32; T] = [
    kb_neg(2),
    1,
    2,
    kb_inv_pow2(1),
    3,
    4,
    kb_neg(kb_inv_pow2(1)),
    kb_neg(3),
    kb_neg(4),
    kb_inv_pow2(8),
    kb_inv_pow2(3),
    kb_inv_pow2(24),
    kb_neg(kb_inv_pow2(8)),
    kb_neg(kb_inv_pow2(3)),
    kb_neg(kb_inv_pow2(4)),
    kb_neg(kb_inv_pow2(24)),
];

/// Official Plonky3 Grain-LFSR external initial round constants for KoalaBear width-16
/// (`field_type=1, alpha=3, n=31, t=16, R_F=8, R_P=20`, sourced directly from `Plonky3/koala-bear/src/poseidon2.rs`).
pub const EXT_RC_INIT: [[u32; T]; R_F_HALF] = [
    [
        0x7ee56a48, 0x11367045, 0x12e41941, 0x7ebbc12b, 0x1970b7d5, 0x662b60e8, 0x3e4990c6,
        0x679f91f5, 0x350813bb, 0x00874ad4, 0x28a0081a, 0x18fa5872, 0x5f25b071, 0x5e5d5998,
        0x5e6fd3e7, 0x5b2e2660,
    ],
    [
        0x6f1837bf, 0x3fe6182b, 0x1edd7ac5, 0x57470d00, 0x43d486d5, 0x1982c70f, 0x0ea53af9,
        0x61d6165b, 0x51639c00, 0x2dec352c, 0x2950e531, 0x2d2cb947, 0x08256cef, 0x1a0109f6,
        0x1f51faf3, 0x5cef1c62,
    ],
    [
        0x3d65e50e, 0x33d91626, 0x133d5a1e, 0x0ff49b0d, 0x38900cd1, 0x2c22cc3f, 0x28852bb2,
        0x06c65a02, 0x7b2cf7bc, 0x68016e1a, 0x15e16bc0, 0x5248149a, 0x6dd212a0, 0x18d6830a,
        0x5001be82, 0x64dac34e,
    ],
    [
        0x5902b287, 0x426583a0, 0x0c921632, 0x3fe028a5, 0x245f8e49, 0x43bb297e, 0x7873dbd9,
        0x3cc987df, 0x286bb4ce, 0x640a8dcd, 0x512a8e36, 0x03a4cf55, 0x481837a2, 0x03d6da84,
        0x73726ac7, 0x760e7fdf,
    ],
];

/// Official Plonky3 Grain-LFSR external final round constants for KoalaBear width-16.
pub const EXT_RC_FINAL: [[u32; T]; R_F_HALF] = [
    [
        0x43e7dc24, 0x259a5d61, 0x27e85a3b, 0x1b9133fa, 0x343e5628, 0x485cd4c2, 0x16e269f5,
        0x165b60c6, 0x25f683d9, 0x124f81f9, 0x174331f9, 0x77344dc5, 0x5a821dba, 0x5fc4177f,
        0x54153bf5, 0x5e3f1194,
    ],
    [
        0x3bdbf191, 0x088c84a3, 0x68256c9b, 0x3c90bbc6, 0x6846166a, 0x03f4238d, 0x463335fb,
        0x5e3d3551, 0x6e59ae6f, 0x32d06cc0, 0x596293f3, 0x6c87edb2, 0x08fc60b5, 0x34bcca80,
        0x24f007f3, 0x62731c6f,
    ],
    [
        0x1e1db6c6, 0x0ca409bb, 0x585c1e78, 0x56e94edc, 0x16d22734, 0x18e11467, 0x7b2c3730,
        0x770075e4, 0x35d1b18c, 0x22be3db5, 0x4fb1fbb7, 0x477cb3ed, 0x7d5311c6, 0x5b62ae7d,
        0x559c5fa8, 0x77f15048,
    ],
    [
        0x3211570b, 0x490fef6a, 0x77ec311f, 0x2247171b, 0x4e0ac711, 0x2edf69c9, 0x3b5a8850,
        0x65809421, 0x5619b4aa, 0x362019a7, 0x6bf9d4ed, 0x5b413dff, 0x617e181e, 0x5e7ab57b,
        0x33ad7833, 0x3466c7ca,
    ],
];

/// Official Plonky3 Grain-LFSR internal round constants for KoalaBear width-16 (20 rounds).
pub const INT_RC: [u32; R_P] = [
    0x54dfeb5d, 0x7d40afd6, 0x722cb316, 0x106a4573, 0x45a7ccdb, 0x44061375, 0x154077a5, 0x45744faa,
    0x4eb5e5ee, 0x3794e83f, 0x47c7093c, 0x5694903c, 0x69cb6299, 0x373df84c, 0x46a0df58, 0x46b8758a,
    0x3241ebcb, 0x0b09d233, 0x1af42357, 0x1e66cec2,
];

// =============================================================================
// Base-field `Kb` Poseidon2 (used by Host SDK, Prover witness gen, and sBPFv3 on-chain!)
// =============================================================================

/// 4x4 HorizenLabs Poseidon2 MDS matrix `[[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]`.
#[inline(always)]
fn apply_mds4_kb(x: &mut [Kb; 4]) {
    let t01 = x[0].add(x[1]);
    let t23 = x[2].add(x[3]);
    let t0123 = t01.add(t23);
    let t01123 = t0123.add(x[1]);
    let t01233 = t0123.add(x[3]);
    let x0_2 = x[0].add(x[0]);
    let x2_2 = x[2].add(x[2]);
    x[3] = t01233.add(x0_2);
    x[1] = t01123.add(x2_2);
    x[0] = t01123.add(t01);
    x[2] = t01233.add(t23);
}

#[inline(always)]
pub fn apply_external_mds_kb(s: &mut [Kb; T]) {
    for blk in 0..4 {
        let mut v = [s[blk * 4], s[blk * 4 + 1], s[blk * 4 + 2], s[blk * 4 + 3]];
        apply_mds4_kb(&mut v);
        s[blk * 4] = v[0];
        s[blk * 4 + 1] = v[1];
        s[blk * 4 + 2] = v[2];
        s[blk * 4 + 3] = v[3];
    }
    let mut col_sum = [Kb::ZERO; 4];
    for j in 0..4 {
        col_sum[j] = s[j].add(s[4 + j]).add(s[8 + j]).add(s[12 + j]);
    }
    for i in 0..T {
        s[i] = s[i].add(col_sum[i & 3]);
    }
}

#[inline(always)]
pub fn apply_internal_mds_kb(s: &mut [Kb; T]) {
    let mut sum = Kb::ZERO;
    for i in 0..T {
        sum = sum.add(s[i]);
    }
    for i in 0..T {
        s[i] = s[i].mul(Kb(INTERNAL_DIAG[i])).add(sum);
    }
}

#[inline(never)]
pub fn poseidon2_permute_kb(s: &mut [Kb; T]) {
    // Textbook HorizenLabs Poseidon2: initial external MDS linear layer, then R_F/2 full rounds,
    // R_P partial rounds, and R_F/2 final full rounds.
    apply_external_mds_kb(s);
    for r in 0..R_F_HALF {
        for i in 0..T {
            s[i] = s[i].add(Kb(EXT_RC_INIT[r][i])).cube();
        }
        apply_external_mds_kb(s);
    }
    for r in 0..R_P {
        s[0] = s[0].add(Kb(INT_RC[r])).cube();
        apply_internal_mds_kb(s);
    }
    for r in 0..R_F_HALF {
        for i in 0..T {
            s[i] = s[i].add(Kb(EXT_RC_FINAL[r][i])).cube();
        }
        apply_external_mds_kb(s);
    }
}

/// Extension-field `Kb4` external MDS (used inside AIR OOD evaluation!).
#[inline(always)]
pub fn apply_external_mds_kb4(s: &mut [Kb4; T]) {
    for blk in 0..4 {
        let i0 = blk * 4;
        let x0 = s[i0];
        let x1 = s[i0 + 1];
        let x2 = s[i0 + 2];
        let x3 = s[i0 + 3];
        let t01 = x0.add(x1);
        let t23 = x2.add(x3);
        let t0123 = t01.add(t23);
        let t01123 = t0123.add(x1);
        let t01233 = t0123.add(x3);
        s[i0 + 3] = t01233.add(x0.add(x0));
        s[i0 + 1] = t01123.add(x2.add(x2));
        s[i0] = t01123.add(t01);
        s[i0 + 2] = t01233.add(t23);
    }
    let mut col_sum = [Kb4::ZERO; 4];
    for j in 0..4 {
        col_sum[j] = s[j].add(s[4 + j]).add(s[8 + j]).add(s[12 + j]);
    }
    for i in 0..T {
        s[i] = s[i].add(col_sum[i & 3]);
    }
}

/// Extension-field `Kb4` internal linear layer (used inside AIR OOD evaluation!).
#[inline(always)]
pub fn apply_internal_mds_kb4(s: &mut [Kb4; T]) {
    let mut sum = Kb4::ZERO;
    for i in 0..T {
        sum = sum.add(s[i]);
    }
    for i in 0..T {
        s[i] = s[i].scale(Kb(INTERNAL_DIAG[i])).add(sum);
    }
}

// =============================================================================
// Protocol Hash Primitives (Exact Match with Option A AIR & sBPFv3 Forest!)
// =============================================================================

pub type DigestKb = [Kb; 8];

#[inline(always)]
pub fn sponge_init(dom: u32) -> [Kb; T] {
    let mut s = [Kb::ZERO; T];
    s[8] = Kb(dom);
    for i in 0..7 {
        s[9 + i] = Kb(SPONGE_IV[i]);
    }
    s
}

#[inline(never)]
pub fn sponge_hash_1(dom: u32, b0: &DigestKb) -> DigestKb {
    let mut s = sponge_init(dom);
    for i in 0..8 { s[i] = b0[i]; }
    poseidon2_permute_kb(&mut s);
    [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]
}

#[inline(never)]
pub fn sponge_hash_2(dom: u32, b0: &DigestKb, b1: &DigestKb) -> DigestKb {
    let mut s = sponge_init(dom);
    for i in 0..8 { s[i] = b0[i]; }
    poseidon2_permute_kb(&mut s);
    for i in 0..8 { s[i] = s[i].add(b1[i]); }
    poseidon2_permute_kb(&mut s);
    [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]
}

#[inline(never)]
pub fn sponge_hash_3(dom: u32, b0: &DigestKb, b1: &DigestKb, b2: &DigestKb) -> DigestKb {
    let mut s = sponge_init(dom);
    for i in 0..8 { s[i] = b0[i]; }
    poseidon2_permute_kb(&mut s);
    for i in 0..8 { s[i] = s[i].add(b1[i]); }
    poseidon2_permute_kb(&mut s);
    for i in 0..8 { s[i] = s[i].add(b2[i]); }
    poseidon2_permute_kb(&mut s);
    [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]
}

/// Davies-Meyer 2-to-1 Merkle compression: `P2(left || right)[0..8] + left[0..8]`.
#[inline(never)]
pub fn merkle_compress_kb(left: &DigestKb, right: &DigestKb) -> DigestKb {
    let mut s = [Kb::ZERO; T];
    for i in 0..8 {
        s[i] = left[i];
        s[8 + i] = right[i];
    }
    poseidon2_permute_kb(&mut s);
    let mut out = [Kb::ZERO; 8];
    for i in 0..8 {
        out[i] = s[i].add(left[i]);
    }
    out
}

pub fn digest_to_bytes(d: &DigestKb) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..(i + 1) * 4].copy_from_slice(&d[i].to_le_bytes());
    }
    out
}

pub fn digest_from_bytes(b: &[u8]) -> Option<DigestKb> {
    if b.len() < 32 { return None; }
    let mut out = [Kb::ZERO; 8];
    for i in 0..8 {
        out[i] = Kb::from_canonical_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]])?;
    }
    Some(out)
}

pub fn u64_to_limbs16(v: u64) -> [Kb; 4] {
    [
        Kb((v & 0xFFFF) as u32),
        Kb(((v >> 16) & 0xFFFF) as u32),
        Kb(((v >> 32) & 0xFFFF) as u32),
        Kb(((v >> 48) & 0xFFFF) as u32),
    ]
}

/// `#![no_std]` canonical note commitment shared identically across Host SDK, AIR, and sBPFv3
/// dynamic DeFi output settlement (`ExecViaEscrowWithTicket`!):
/// `cm = Sponge(DOM_NOTE, stealth, asset_id, [limbs16(amount) || blind4])`.
#[inline(never)]
pub fn compute_note_cm_kb(
    stealth: &DigestKb,
    asset_id: &DigestKb,
    amount: u64,
    blind4: &[Kb; 4],
) -> DigestKb {
    let l = u64_to_limbs16(amount);
    let b2 = [l[0], l[1], l[2], l[3], blind4[0], blind4[1], blind4[2], blind4[3]];
    sponge_hash_3(DOM_NOTE, stealth, asset_id, &b2)
}

// =============================================================================
// Compile-time Depth-32 Binary Merkle Zero Hashes (`ZERO_HASHES_D32[0..=32]`)
// =============================================================================

const fn kb_add_c(a: u32, b: u32) -> u32 {
    let s = a + b;
    if s >= KB_P { s - KB_P } else { s }
}
const fn kb_mul_c(a: u32, b: u32) -> u32 {
    (((a as u64) * (b as u64)) % KB_P64) as u32
}
const fn kb_cube_c(a: u32) -> u32 {
    kb_mul_c(kb_mul_c(a, a), a)
}
const fn apply_ext_mds_c(mut s: [u32; T]) -> [u32; T] {
    let mut blk = 0;
    while blk < 4 {
        let i0 = blk * 4;
        let x0 = s[i0];
        let x1 = s[i0 + 1];
        let x2 = s[i0 + 2];
        let x3 = s[i0 + 3];
        let t01 = kb_add_c(x0, x1);
        let t23 = kb_add_c(x2, x3);
        let t0123 = kb_add_c(t01, t23);
        let t01123 = kb_add_c(t0123, x1);
        let t01233 = kb_add_c(t0123, x3);
        s[i0 + 3] = kb_add_c(t01233, kb_add_c(x0, x0));
        s[i0 + 1] = kb_add_c(t01123, kb_add_c(x2, x2));
        s[i0] = kb_add_c(t01123, t01);
        s[i0 + 2] = kb_add_c(t01233, t23);
        blk += 1;
    }
    let mut cs = [0u32; 4];
    let mut j = 0;
    while j < 4 {
        cs[j] = kb_add_c(kb_add_c(s[j], s[4 + j]), kb_add_c(s[8 + j], s[12 + j]));
        j += 1;
    }
    let mut i = 0;
    while i < T {
        s[i] = kb_add_c(s[i], cs[i & 3]);
        i += 1;
    }
    s
}
const fn apply_int_mds_c(mut s: [u32; T]) -> [u32; T] {
    let mut sum = 0u32;
    let mut i = 0;
    while i < T {
        sum = kb_add_c(sum, s[i]);
        i += 1;
    }
    let mut j = 0;
    while j < T {
        s[j] = kb_add_c(kb_mul_c(s[j], INTERNAL_DIAG[j]), sum);
        j += 1;
    }
    s
}
const fn permute_c(mut s: [u32; T]) -> [u32; T] {
    s = apply_ext_mds_c(s);
    let mut r = 0;
    while r < R_F_HALF {
        let mut i = 0;
        while i < T {
            s[i] = kb_cube_c(kb_add_c(s[i], EXT_RC_INIT[r][i]));
            i += 1;
        }
        s = apply_ext_mds_c(s);
        r += 1;
    }
    let mut r = 0;
    while r < R_P {
        s[0] = kb_cube_c(kb_add_c(s[0], INT_RC[r]));
        s = apply_int_mds_c(s);
        r += 1;
    }
    let mut r = 0;
    while r < R_F_HALF {
        let mut i = 0;
        while i < T {
            s[i] = kb_cube_c(kb_add_c(s[i], EXT_RC_FINAL[r][i]));
            i += 1;
        }
        s = apply_ext_mds_c(s);
        r += 1;
    }
    s
}
const fn compress_c(l: [u32; 8], r: [u32; 8]) -> [u32; 8] {
    let mut s = [0u32; T];
    let mut i = 0;
    while i < 8 {
        s[i] = l[i];
        s[8 + i] = r[i];
        i += 1;
    }
    let p = permute_c(s);
    let mut out = [0u32; 8];
    let mut j = 0;
    while j < 8 {
        out[j] = kb_add_c(p[j], l[j]);
        j += 1;
    }
    out
}
const fn build_zero_hashes_d32() -> [[u32; 8]; 33] {
    let mut z = [[0u32; 8]; 33];
    let mut lvl = 0;
    while lvl < 32 {
        z[lvl + 1] = compress_c(z[lvl], z[lvl]);
        lvl += 1;
    }
    z
}

/// Compile-time exact Depth-32 Davies-Meyer Plonky3 `Poseidon2-KB` zero hashes (`ZERO_HASHES_D32[32]` = empty root!).
pub const ZERO_HASHES_D32: [[u32; 8]; 33] = build_zero_hashes_d32();

#[inline(always)]
pub fn zero_digest_at(lvl: usize) -> DigestKb {
    let r = ZERO_HASHES_D32[lvl];
    [Kb(r[0]), Kb(r[1]), Kb(r[2]), Kb(r[3]), Kb(r[4]), Kb(r[5]), Kb(r[6]), Kb(r[7])]
}

#[cfg(test)]
mod p3_golden_tests {
    use super::*;

    /// Exact official golden test vector from `Plonky3/koala-bear/src/poseidon2.rs::test_default_koalabear_poseidon2_width_16`.
    #[test]
    fn test_matches_official_plonky3_golden_vector() {
        let mut s: [Kb; 16] = [
            894848333, 1437655012, 1200606629, 1690012884, 71131202, 1749206695, 1717947831,
            120589055, 19776022, 42382981, 1831865506, 724844064, 171220207, 1299207443, 227047920,
            1783754913,
        ].map(Kb);
        let expected: [Kb; 16] = [
            1934285469, 604889435, 133449501, 1026180808, 1830659359, 176667110, 1391183747,
            351743874, 1238264085, 1292768839, 2023573270, 1201586780, 1360691759, 1230682461,
            748270449, 651545025,
        ].map(Kb);
        poseidon2_permute_kb(&mut s);
        assert_eq!(s, expected, "MUST match official Plonky3 default_koalabear_poseidon2_16() bit-for-bit!");
        // Also verify compile-time ZERO_HASHES_D32 matches runtime merkle_compress_kb!
        let mut cur = [Kb::ZERO; 8];
        for lvl in 0..32 {
            assert_eq!(cur, zero_digest_at(lvl));
            cur = merkle_compress_kb(&cur, &cur);
        }
        assert_eq!(cur, zero_digest_at(32));
    }
}
