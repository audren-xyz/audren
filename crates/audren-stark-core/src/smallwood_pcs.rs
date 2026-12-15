//! `#![no_std]` Exact SmallWood DECS + Monomial-Basis Hiding-MLE LVCS Polynomial Commitment Scheme
//! over KoalaBear (`Kb` / `Kb4`) and `Hash256` (`sol_sha256` on sBPFv3; `HostSha256` on host/WASM).
//!
//! Architecture highlights:
//! 1. **Per-Leaf 256-Bit Random Masking (`SmallWood Theorem 2` alignment):**
//!    Each leaf `u in 0..N` carries an independent 256-bit randomizer `leaf_rand[u]` derived from a
//!    fresh secret 256-bit `leaf_key` (never emitted in the proof; opened only at the `ell` queried
//!    positions): `H_leaf(u) = SHA256("SWL3" || salt || le32(u) || leaf_rand[u] || col_b || mask_b)`.
//!    Zero extra SHA-256 compression blocks (`1,000 + 9 = 1,009 B <= 1,024 B = 16` blocks) and
//!    256-bit classical / 128-bit QROM unopened-leaf hiding!
//! 2. **Independent Double Post-Opening Batching `(rho_0, rho_1)` (`eta = 6` `Kb4` DECS + `2` LVCS):**
//!    Exact DECS POWERS algebraic exponent `208.856b` (`SW128-DB`) and exact double-batching
//!    `(7/q)^2 = 242.295b` classical / `121.147b` generic Grover with ZERO extra proof bytes!
//! 3. **Zero-Spill sBPFv3 Primitives:**
//!    - 4-way Radix-4 `horner_kb4_at_base` (`4x` fewer `mod64`s, `4*M^2 + M < u64::MAX` overflow-safe).
//!    - 1-`v`-at-a-time zero-spill `dot_base_bytes` / `dot_base_bytes_unchecked` (`<= 9` live regs).
//!    - Hoisted `add_scaled_vec` for LVCS `row_w` and `p_comb` updates.
//!    - Zero-copy `absorb_kb4_raw` transcript absorption.

#![allow(clippy::needless_range_loop)]

use crate::transcript::SwTranscript;
use crate::field::{Kb, Kb4, Kb4Const, KB_COSET_SHIFT};
use crate::merkle::{cap_bytes, verify_multiproof_to_cap, Hash256};

pub const MAX_SW_R: usize = 208;
pub const MAX_SW_C: usize = 32;
pub const MAX_SW_ELL: usize = 16;
pub const MAX_SW_ETA: usize = 7;
pub const MAX_SW_EVALS: usize = 2;
pub const MAX_SW_D: usize = MAX_SW_C + MAX_SW_ELL;
pub const LEAF_RAND_LEN: usize = 32;

#[derive(Clone, Copy, Debug)]
pub struct SwParams {
    pub r: usize,           // matrix rows (208 in full-ZK Depth-30)
    pub c: usize,           // matrix cols (32)
    pub log_n_eval: usize,  // log2(N), e.g. 15 (N=32,768) or 16 (N=65,536)
    pub ell: usize,         // opened columns (12 for SW128, 11 for SW128-N16, 15 for SW160)
    pub eta: usize,         // number of Kb4 DECS POWERS RLC polynomials (6)
    pub pow_bits: u32,      // PoW grinding bits on opening challenge (20)
    pub double_batch: bool, // false: 1x rho (121.1b); true: 2x independent (rho_0, rho_1) (242.3b / 121.1b Grover)
}

impl SwParams {
    pub const fn degree(&self) -> usize {
        self.c + self.ell - 1
    }
    pub const fn n_eval(&self) -> usize {
        1usize << self.log_n_eval
    }
    pub const fn capacity(&self) -> usize {
        self.r * self.c
    }
}

/// Parameter family `SW128` (`r=208, c=32, N=32,768, ell=12, d=43, eta=6, PoW=20`, single batch):
/// - Raw opening: `log2(C(32768,12)) - log2(C(43,12)) = 117.325b` (`+20` PoW = `137.325b` classical work)
/// - DECS POWERS algebraic: `6*(123.9547 - log2(208)) - log2(C(32768,45)) = 208.856b`
pub const SW_PARAMS_128: SwParams = SwParams {
    r: 208, c: 32, log_n_eval: 15, ell: 12, eta: 6, pow_bits: 20, double_batch: false,
};

/// Parameter family `SW128-DB` (recommended default; exact same proof bytes as `SW128`,
/// with independent double post-opening batching `242.295b` classical / `121.147b` generic Grover).
pub const SW_PARAMS_128_DB: SwParams = SwParams {
    r: 208, c: 32, log_n_eval: 15, ell: 12, eta: 6, pow_bits: 20, double_batch: true,
};

/// Parameter family `SW128-N16-DB` (`r=208, N=65,536, ell=11, d=42, eta=6, PoW=20`, double batch):
/// - Raw opening: `118.753b` (`+20` PoW = `138.753b` classical work)
/// - DECS POWERS algebraic: `6*(123.9547 - log2(208)) - log2(C(65536,44)) = 174.341b`
pub const SW_PARAMS_128_N16_DB: SwParams = SwParams {
    r: 208, c: 32, log_n_eval: 16, ell: 11, eta: 6, pow_bits: 20, double_batch: true,
};

/// Parameter family `SW160` (`r=208, c=32, N=32,768, ell=15, d=46, eta=6, PoW=20`, single batch):
/// - Raw opening: `145.849b` (`+20` PoW = `165.849b` classical work)
/// - DECS POWERS algebraic: `6*(123.9547 - log2(208)) - log2(C(32768,48)) = 180.525b`
pub const SW_PARAMS_160: SwParams = SwParams {
    r: 208, c: 32, log_n_eval: 15, ell: 15, eta: 6, pow_bits: 20, double_batch: false,
};

/// Parameter family `SW160-DB` (exact same proof bytes as `SW160`, double post-opening batching).
pub const SW_PARAMS_160_DB: SwParams = SwParams {
    r: 208, c: 32, log_n_eval: 15, ell: 15, eta: 6, pow_bits: 20, double_batch: true,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwVerifyError {
    BadParams,
    Truncated,
    NonCanonical,
    InvalidPow,
    ClaimMismatch,
    LvcsCheckFailed,
    MerkleFailed,
    EpsCommitMismatch,
}

/// Caller-supplied scratch for zero-heap `#![no_std]` sBPFv3 SmallWood verification (`~7.1 KiB`).
pub struct SwVerifyScratch {
    pub q_polys: [[Kb4; MAX_SW_D]; MAX_SW_EVALS],
    pub p_comb0: [Kb4; MAX_SW_D],
    pub p_comb1: [Kb4; MAX_SW_D],
    pub gamma_buf1: [Kb4; MAX_SW_R],
    pub queries: [u32; MAX_SW_ELL],
    pub leaf_hashes: [[u8; 32]; MAX_SW_ELL],
    pub gamma_roots: [Kb4; MAX_SW_ETA],
}

impl SwVerifyScratch {
    pub const fn zeroed() -> Self {
        Self {
            q_polys: [[Kb4::ZERO; MAX_SW_D]; MAX_SW_EVALS],
            p_comb0: [Kb4::ZERO; MAX_SW_D],
            p_comb1: [Kb4::ZERO; MAX_SW_D],
            gamma_buf1: [Kb4::ZERO; MAX_SW_R],
            queries: [0u32; MAX_SW_ELL],
            leaf_hashes: [[0u8; 32]; MAX_SW_ELL],
            gamma_roots: [Kb4::ZERO; MAX_SW_ETA],
        }
    }
}

#[inline(always)]
fn read_slice<'a>(buf: &'a [u8], off: &mut usize, len: usize) -> Result<&'a [u8], SwVerifyError> {
    let end = off.checked_add(len).ok_or(SwVerifyError::Truncated)?;
    if end > buf.len() {
        return Err(SwVerifyError::Truncated);
    }
    let s = &buf[*off..end];
    *off = end;
    Ok(s)
}

#[inline(always)]
fn read_kb4(buf: &[u8], off: &mut usize) -> Result<Kb4, SwVerifyError> {
    let s = read_slice(buf, off, 16)?;
    Kb4::from_bytes(s).ok_or(SwVerifyError::NonCanonical)
}

/// 4-way Radix-4 Horner evaluation of `Kb4[X]` at base-field `x in Kb` (`4x` fewer `mod64`s!).
/// Overflow safety: `a_l, x_k, c_l < p => 4*(p-1)^2 + (p-1) = 18.1596e18 < 18.4467e18 = u64::MAX`.
#[inline(never)]
fn horner_kb4_at_base(coeffs: &[Kb4], x: Kb) -> Kb4 {
    let p64 = crate::field::KB_P64;
    let n = coeffs.len();
    if n == 0 {
        return Kb4::ZERO;
    }
    let x1 = x.0 as u64;
    let x2 = (x1 * x1) % p64;
    let x3 = (x2 * x1) % p64;
    let x4 = (x2 * x2) % p64;

    let rem = n & 3;
    let mut i = n;
    let (mut a0, mut a1, mut a2, mut a3) = (0u64, 0u64, 0u64, 0u64);
    if rem != 0 {
        for _ in 0..rem {
            i -= 1;
            let c = coeffs[i].0;
            a0 = (a0 * x1 + c[0].0 as u64) % p64;
            a1 = (a1 * x1 + c[1].0 as u64) % p64;
            a2 = (a2 * x1 + c[2].0 as u64) % p64;
            a3 = (a3 * x1 + c[3].0 as u64) % p64;
        }
    }
    while i >= 4 {
        i -= 4;
        let c3 = coeffs[i + 3].0;
        let c2 = coeffs[i + 2].0;
        let c1 = coeffs[i + 1].0;
        let c0 = coeffs[i].0;
        a0 = (a0 * x4 + c3[0].0 as u64 * x3 + c2[0].0 as u64 * x2 + c1[0].0 as u64 * x1 + c0[0].0 as u64) % p64;
        a1 = (a1 * x4 + c3[1].0 as u64 * x3 + c2[1].0 as u64 * x2 + c1[1].0 as u64 * x1 + c0[1].0 as u64) % p64;
        a2 = (a2 * x4 + c3[2].0 as u64 * x3 + c2[2].0 as u64 * x2 + c1[2].0 as u64 * x1 + c0[2].0 as u64) % p64;
        a3 = (a3 * x4 + c3[3].0 as u64 * x3 + c2[3].0 as u64 * x2 + c1[3].0 as u64 * x1 + c0[3].0 as u64) % p64;
    }
    Kb4([Kb(a0 as u32), Kb(a1 as u32), Kb(a2 as u32), Kb(a3 as u32)])
}

/// Fused canonical-bytes check + zero-spill 1-`v`-at-a-time 4-term deferred `Kb4 . Kb` dot product (`len % 4 == 0`).
#[inline(never)]
fn dot_base_bytes(weights: &[Kb4], col_b: &[u8]) -> Option<Kb4> {
    let p = crate::field::KB_P;
    let p64 = crate::field::KB_P64;
    let (mut a0, mut a1, mut a2, mut a3) = (0u64, 0u64, 0u64, 0u64);
    for (wc, bc) in weights.chunks_exact(4).zip(col_b.chunks_exact(16)) {
        let v0 = u32::from_le_bytes([bc[0], bc[1], bc[2], bc[3]]);
        if v0 >= p { return None; }
        let v0 = v0 as u64;
        let w0 = wc[0].0;
        a0 += w0[0].0 as u64 * v0;
        a1 += w0[1].0 as u64 * v0;
        a2 += w0[2].0 as u64 * v0;
        a3 += w0[3].0 as u64 * v0;

        let v1 = u32::from_le_bytes([bc[4], bc[5], bc[6], bc[7]]);
        if v1 >= p { return None; }
        let v1 = v1 as u64;
        let w1 = wc[1].0;
        a0 += w1[0].0 as u64 * v1;
        a1 += w1[1].0 as u64 * v1;
        a2 += w1[2].0 as u64 * v1;
        a3 += w1[3].0 as u64 * v1;

        let v2 = u32::from_le_bytes([bc[8], bc[9], bc[10], bc[11]]);
        if v2 >= p { return None; }
        let v2 = v2 as u64;
        let w2 = wc[2].0;
        a0 += w2[0].0 as u64 * v2;
        a1 += w2[1].0 as u64 * v2;
        a2 += w2[2].0 as u64 * v2;
        a3 += w2[3].0 as u64 * v2;

        let v3 = u32::from_le_bytes([bc[12], bc[13], bc[14], bc[15]]);
        if v3 >= p { return None; }
        let v3 = v3 as u64;
        let w3 = wc[3].0;
        a0 = (a0 + w3[0].0 as u64 * v3) % p64;
        a1 = (a1 + w3[1].0 as u64 * v3) % p64;
        a2 = (a2 + w3[2].0 as u64 * v3) % p64;
        a3 = (a3 + w3[3].0 as u64 * v3) % p64;
    }
    Some(Kb4([Kb(a0 as u32), Kb(a1 as u32), Kb(a2 as u32), Kb(a3 as u32)]))
}

/// Zero-spill second-pass `Kb4 . Kb` dot product on ALREADY canonical-verified `col_b` (`len % 4 == 0`).
#[inline(never)]
fn dot_base_bytes_unchecked(weights: &[Kb4], col_b: &[u8]) -> Kb4 {
    let p64 = crate::field::KB_P64;
    let (mut a0, mut a1, mut a2, mut a3) = (0u64, 0u64, 0u64, 0u64);
    for (wc, bc) in weights.chunks_exact(4).zip(col_b.chunks_exact(16)) {
        let v0 = u32::from_le_bytes([bc[0], bc[1], bc[2], bc[3]]) as u64;
        let w0 = wc[0].0;
        a0 += w0[0].0 as u64 * v0;
        a1 += w0[1].0 as u64 * v0;
        a2 += w0[2].0 as u64 * v0;
        a3 += w0[3].0 as u64 * v0;

        let v1 = u32::from_le_bytes([bc[4], bc[5], bc[6], bc[7]]) as u64;
        let w1 = wc[1].0;
        a0 += w1[0].0 as u64 * v1;
        a1 += w1[1].0 as u64 * v1;
        a2 += w1[2].0 as u64 * v1;
        a3 += w1[3].0 as u64 * v1;

        let v2 = u32::from_le_bytes([bc[8], bc[9], bc[10], bc[11]]) as u64;
        let w2 = wc[2].0;
        a0 += w2[0].0 as u64 * v2;
        a1 += w2[1].0 as u64 * v2;
        a2 += w2[2].0 as u64 * v2;
        a3 += w2[3].0 as u64 * v2;

        let v3 = u32::from_le_bytes([bc[12], bc[13], bc[14], bc[15]]) as u64;
        let w3 = wc[3].0;
        a0 = (a0 + w3[0].0 as u64 * v3) % p64;
        a1 = (a1 + w3[1].0 as u64 * v3) % p64;
        a2 = (a2 + w3[2].0 as u64 * v3) % p64;
        a3 = (a3 + w3[3].0 as u64 * v3) % p64;
    }
    Kb4([Kb(a0 as u32), Kb(a1 as u32), Kb(a2 as u32), Kb(a3 as u32)])
}

/// Branchless hoisted geometric progression init: `buf[i] = g^{i+1}` for `i in 0..r`.
#[inline(never)]
fn init_geom_prog(buf: &mut [Kb4], g: Kb4) {
    let p64 = crate::field::KB_P64;
    let g0 = g.0[0].0 as u64;
    let g1 = g.0[1].0 as u64;
    let g2 = g.0[2].0 as u64;
    let g3 = g.0[3].0 as u64;
    let g1_3 = (g1 * 3) % p64;
    let g2_3 = (g2 * 3) % p64;
    let g3_3 = (g3 * 3) % p64;
    let (mut a0, mut a1, mut a2, mut a3) = (g0, g1, g2, g3);
    for slot in buf.iter_mut() {
        *slot = Kb4([Kb(a0 as u32), Kb(a1 as u32), Kb(a2 as u32), Kb(a3 as u32)]);
        let n0 = (a0 * g0 + a1 * g3_3 + a2 * g2_3 + a3 * g1_3) % p64;
        let n1 = (a0 * g1 + a1 * g0 + a2 * g3_3 + a3 * g2_3) % p64;
        let n2 = (a0 * g2 + a1 * g1 + a2 * g0 + a3 * g3_3) % p64;
        let n3 = (a0 * g3 + a1 * g2 + a2 * g1 + a3 * g0) % p64;
        a0 = n0; a1 = n1; a2 = n2; a3 = n3;
    }
}

/// Branchless hoisted geometric progression add: `buf[i] += start * g^i` for `i in 0..r`.
#[inline(never)]
fn add_geom_prog(buf: &mut [Kb4], start: Kb4, g: Kb4) {
    let p64 = crate::field::KB_P64;
    let g0 = g.0[0].0 as u64;
    let g1 = g.0[1].0 as u64;
    let g2 = g.0[2].0 as u64;
    let g3 = g.0[3].0 as u64;
    let g1_3 = (g1 * 3) % p64;
    let g2_3 = (g2 * 3) % p64;
    let g3_3 = (g3 * 3) % p64;
    let mut a0 = start.0[0].0 as u64;
    let mut a1 = start.0[1].0 as u64;
    let mut a2 = start.0[2].0 as u64;
    let mut a3 = start.0[3].0 as u64;
    for slot in buf.iter_mut() {
        let s = slot.0;
        *slot = Kb4([
            Kb(((s[0].0 as u64 + a0) % p64) as u32),
            Kb(((s[1].0 as u64 + a1) % p64) as u32),
            Kb(((s[2].0 as u64 + a2) % p64) as u32),
            Kb(((s[3].0 as u64 + a3) % p64) as u32),
        ]);
        let n0 = (a0 * g0 + a1 * g3_3 + a2 * g2_3 + a3 * g1_3) % p64;
        let n1 = (a0 * g1 + a1 * g0 + a2 * g3_3 + a3 * g2_3) % p64;
        let n2 = (a0 * g2 + a1 * g1 + a2 * g0 + a3 * g3_3) % p64;
        let n3 = (a0 * g3 + a1 * g2 + a2 * g1 + a3 * g0) % p64;
        a0 = n0; a1 = n1; a2 = n2; a3 = n3;
    }
}

/// Loop-hoisted `dst[i] += src[i] * scale` (hoists `3*scale_j % p` ONCE outside the loop!).
#[inline(never)]
fn add_scaled_vec(dst: &mut [Kb4], src: &[Kb4], scale: Kb4) {
    let p64 = crate::field::KB_P64;
    let b0 = scale.0[0].0 as u64;
    let b1 = scale.0[1].0 as u64;
    let b2 = scale.0[2].0 as u64;
    let b3 = scale.0[3].0 as u64;
    let b1_3 = (b1 * 3) % p64;
    let b2_3 = (b2 * 3) % p64;
    let b3_3 = (b3 * 3) % p64;
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        if *s == Kb4::ZERO {
            continue;
        }
        let a0 = s.0[0].0 as u64;
        let a1 = s.0[1].0 as u64;
        let a2 = s.0[2].0 as u64;
        let a3 = s.0[3].0 as u64;
        let cur = d.0;
        let r0 = (a0 * b0 + a1 * b3_3 + a2 * b2_3 + a3 * b1_3 + cur[0].0 as u64) % p64;
        let r1 = (a0 * b1 + a1 * b0 + a2 * b3_3 + a3 * b2_3 + cur[1].0 as u64) % p64;
        let r2 = (a0 * b2 + a1 * b1 + a2 * b0 + a3 * b3_3 + cur[2].0 as u64) % p64;
        let r3 = (a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + cur[3].0 as u64) % p64;
        *d = Kb4([Kb(r0 as u32), Kb(r1 as u32), Kb(r2 as u32), Kb(r3 as u32)]);
    }
}

/// Fused canonical-bytes check + hoisted dual `p_comb0/p_comb1` update (parses `eps_bytes` ONCE, 0 copy!).
#[inline(never)]
fn add_scaled_bytes_dual(
    p0: &mut [Kb4],
    p1: &mut [Kb4],
    bytes: &[u8],
    s0: Kb4,
    s1: Kb4,
    double_batch: bool,
) -> Result<(), SwVerifyError> {
    let c0 = Kb4Const::new(s0);
    let c1 = Kb4Const::new(s1);
    for k in 0..p0.len() {
        let o = k * 16;
        let v = Kb4::from_bytes(&bytes[o..o + 16]).ok_or(SwVerifyError::NonCanonical)?;
        p0[k] = c0.mul_add(v, p0[k]);
        if double_batch {
            p1[k] = c1.mul_add(v, p1[k]);
        }
    }
    Ok(())
}

/// Linear tensor evaluation query on committed matrix `M[R][C]`:
/// `col_w.len() <= C` gives the active bottom columns `0..col_w.len()` (columns `col_w.len()..C`
/// are constrained identically to zero in `Q_m`, saving `(C - col_w.len()) * 16` proof bytes).
pub struct SwEvalQuery<'a> {
    pub row_w: &'a [Kb4],
    pub col_w: &'a [Kb4],
    pub scale: Kb4,
}

#[inline(never)]
pub fn read_sw_commitment<'a, H: Hash256>(
    params: &SwParams,
    proof: &'a [u8],
    off: &mut usize,
    fs: &mut SwTranscript<H>,
) -> Result<([u8; 32], &'a [u8], [u8; 32]), SwVerifyError> {
    if params.r == 0 || params.r > MAX_SW_R || (params.r & 3) != 0
        || params.c == 0 || params.c > MAX_SW_C
        || params.ell == 0 || params.ell > MAX_SW_ELL
        || params.eta == 0 || params.eta > MAX_SW_ETA
        || params.degree() + 1 > MAX_SW_D
    {
        return Err(SwVerifyError::BadParams);
    }
    let salt_s = read_slice(proof, off, 32)?;
    let mut salt = [0u8; 32];
    salt.copy_from_slice(salt_s);
    let cap_len = cap_bytes(params.log_n_eval);
    let cap = read_slice(proof, off, cap_len)?;
    let eps_c_s = read_slice(proof, off, 32)?;
    let mut eps_commit = [0u8; 32];
    eps_commit.copy_from_slice(eps_c_s);

    fs.absorb(b"sw_salt", &salt);
    fs.absorb(b"sw_cap", cap);
    fs.absorb(b"sw_eps_com", &eps_commit);
    Ok((salt, cap, eps_commit))
}

#[inline(never)]
pub fn verify_sw_opening<H: Hash256>(
    hasher: H,
    params: &SwParams,
    salt: &[u8; 32],
    cap: &[u8],
    eps_commit: &[u8; 32],
    eval_queries: &[SwEvalQuery<'_>],
    combined_claim: Kb4,
    proof: &[u8],
    off: &mut usize,
    fs: &mut SwTranscript<H>,
    sc: &mut SwVerifyScratch,
    gamma_buf0: &mut [Kb4],
) -> Result<(), SwVerifyError> {
    verify_sw_opening_hook(
        hasher, params, salt, cap, eps_commit, eval_queries, combined_claim,
        proof, off, fs, sc, gamma_buf0, || {},
    )
}

#[inline(never)]
pub fn verify_sw_opening_hook<H: Hash256, F: FnMut()>(
    hasher: H,
    params: &SwParams,
    salt: &[u8; 32],
    cap: &[u8],
    eps_commit: &[u8; 32],
    eval_queries: &[SwEvalQuery<'_>],
    combined_claim: Kb4,
    proof: &[u8],
    off: &mut usize,
    fs: &mut SwTranscript<H>,
    sc: &mut SwVerifyScratch,
    gamma_buf0: &mut [Kb4],
    mut hook: F,
) -> Result<(), SwVerifyError> {
    let r = params.r;
    let c = params.c;
    let ell = params.ell;
    let eta = params.eta;
    let d1 = c + ell;
    let n_evals = eval_queries.len();
    if n_evals == 0 || n_evals > MAX_SW_EVALS || gamma_buf0.len() < r || (r & 3) != 0 {
        return Err(SwVerifyError::BadParams);
    }

    // 1. Derive DECS POWERS challenges strictly from `(salt, cap)` (bound before `eps_commit`!)
    let mut decs_fs = SwTranscript::<H>::new(hasher, b"AUDREN-SW-DECS|");
    decs_fs.absorb(b"salt", salt);
    decs_fs.absorb(b"cap", cap);
    for t in 0..eta {
        sc.gamma_roots[t] = decs_fs.squeeze_kb4();
    }

    // 2. Read LVCS response polynomials Q_m(X) (deg <= d, sparse bottom support `0..sc_cols`) and verify `combined_claim`!
    let mut combined_acc = Kb4::ZERO;
    for m in 0..n_evals {
        let eq = &eval_queries[m];
        let sc_cols = eq.col_w.len();
        if eq.row_w.len() != r || sc_cols == 0 || sc_cols > c {
            return Err(SwVerifyError::BadParams);
        }
        let lo_start = *off;
        let mut acc = Kb4::ZERO;
        for k in 0..sc_cols {
            let coeff = read_kb4(proof, off)?;
            sc.q_polys[m][k] = coeff;
            acc = coeff.mul_add(eq.col_w[k], acc);
        }
        let lo_end = *off;
        for k in sc_cols..c {
            sc.q_polys[m][k] = Kb4::ZERO;
        }
        let hi_start = *off;
        for k in c..d1 {
            sc.q_polys[m][k] = read_kb4(proof, off)?;
        }
        let hi_end = *off;
        combined_acc = eq.scale.mul_add(acc, combined_acc);
        fs.absorb_kb4_raw(b"sw_q_lo", &proof[lo_start..lo_end]);
        fs.absorb_kb4_raw(b"sw_q_hi", &proof[hi_start..hi_end]);
    }
    if combined_acc != combined_claim {
        return Err(SwVerifyError::ClaimMismatch);
    }

    // 3. Verify `eps_bytes` against pre-GKR `eps_commit` in ONE `sol_sha256`!
    let eps_bytes = read_slice(proof, off, eta * d1 * 16)?;
    let recomputed_eps = hasher.hash_slices(&[b"AUDREN-SW-EPS|", salt, cap, eps_bytes]);
    if recomputed_eps != *eps_commit {
        return Err(SwVerifyError::EpsCommitMismatch);
    }

    // 4. Verify PoW & sample `ell` distinct sorted leaf indices
    let pow_s = read_slice(proof, off, 8)?;
    let pow_nonce = u64::from_le_bytes(pow_s.try_into().unwrap());
    if !fs.verify_pow(pow_nonce, params.pow_bits) {
        return Err(SwVerifyError::InvalidPow);
    }
    if !fs.sample_distinct_sorted_queries(params.n_eval() as u32, ell, &mut sc.queries[..ell]) {
        return Err(SwVerifyError::BadParams);
    }
    hook();

    // 5. Pass 1: Zero-copy per-leaf-masked leaf hashing (`SWL3`, 16 SHA-256 blocks) & Merkle multiproof!
    let col_len = r * 4;
    let mask_len = eta * 16;
    let col_stride = col_len + mask_len + LEAF_RAND_LEN;
    let cols_bytes = read_slice(proof, off, ell * col_stride)?;
    for q in 0..ell {
        let idx_le = sc.queries[q].to_le_bytes();
        let base = q * col_stride;
        let col_b = &cols_bytes[base..base + col_len];
        let mask_b = &cols_bytes[base + col_len..base + col_len + mask_len];
        let rand_b = &cols_bytes[base + col_len + mask_len..base + col_stride];
        sc.leaf_hashes[q] = hasher.hash_slices(&[b"SWL3", salt, &idx_le, rand_b, col_b, mask_b]);
    }
    let sib_cnt_s = read_slice(proof, off, 2)?;
    let sib_cnt = u16::from_le_bytes([sib_cnt_s[0], sib_cnt_s[1]]) as usize;
    let sib_stream = read_slice(proof, off, sib_cnt * 32)?;
    let used = verify_multiproof_to_cap(
        hasher,
        params.log_n_eval,
        &sc.queries[..ell],
        &sc.leaf_hashes[..ell],
        sib_stream,
        cap,
    ).ok_or(SwVerifyError::MerkleFailed)?;
    if used != sib_stream.len() {
        return Err(SwVerifyError::MerkleFailed);
    }
    hook();

    // 6. Post-opening Fiat-Shamir batch challenge(s): 1x `rho0` (121.1b) or 2x independent `(rho0, rho1)` (242.3b / 121.1b Grover)!
    {
        let mut flat_lh = [0u8; MAX_SW_ELL * 32];
        for q in 0..ell {
            flat_lh[q * 32..(q + 1) * 32].copy_from_slice(&sc.leaf_hashes[q]);
        }
        fs.absorb(b"sw_lh", &flat_lh[..ell * 32]);
    }
    let rho0 = fs.squeeze_kb4();
    let mut u0 = [Kb4::ONE; MAX_SW_ETA + MAX_SW_EVALS];
    for idx in 1..(eta + n_evals) {
        u0[idx] = u0[idx - 1].mul(rho0);
    }
    let mut u1 = [Kb4::ONE; MAX_SW_ETA + MAX_SW_EVALS];
    if params.double_batch {
        let rho1 = fs.squeeze_kb4();
        for idx in 1..(eta + n_evals) {
            u1[idx] = u1[idx - 1].mul(rho1);
        }
    }

    // 7. Build combined polynomial(s) `p_comb0` (and `p_comb1` if `double_batch`) with zero-copy hoisted scaling!
    for k in 0..d1 {
        let o = k * 16;
        let c0 = Kb4::from_bytes(&eps_bytes[o..o + 16]).ok_or(SwVerifyError::NonCanonical)?;
        sc.p_comb0[k] = c0;
        if params.double_batch {
            sc.p_comb1[k] = c0;
        }
    }
    for t in 1..eta {
        let t_off = t * d1 * 16;
        add_scaled_bytes_dual(
            &mut sc.p_comb0[..d1],
            &mut sc.p_comb1[..d1],
            &eps_bytes[t_off..t_off + d1 * 16],
            u0[t],
            u1[t],
            params.double_batch,
        )?;
    }
    for m in 0..n_evals {
        let um0 = u0[eta + m];
        let um1 = u1[eta + m];
        let sc_cols = eval_queries[m].col_w.len();
        add_scaled_vec(&mut sc.p_comb0[..sc_cols], &sc.q_polys[m][..sc_cols], um0);
        add_scaled_vec(&mut sc.p_comb0[c..d1], &sc.q_polys[m][c..d1], um0);
        if params.double_batch {
            add_scaled_vec(&mut sc.p_comb1[..sc_cols], &sc.q_polys[m][..sc_cols], um1);
            add_scaled_vec(&mut sc.p_comb1[c..d1], &sc.q_polys[m][c..d1], um1);
        }
    }
    hook();

    // 8. Build combined weight vector(s) via hoisted geometric progressions + hoisted `add_scaled_vec`!
    init_geom_prog(&mut gamma_buf0[..r], sc.gamma_roots[0]);
    if params.double_batch {
        sc.gamma_buf1[..r].copy_from_slice(&gamma_buf0[..r]);
    }
    for t in 1..eta {
        let g = sc.gamma_roots[t];
        add_geom_prog(&mut gamma_buf0[..r], u0[t].mul(g), g);
        if params.double_batch {
            add_geom_prog(&mut sc.gamma_buf1[..r], u1[t].mul(g), g);
        }
    }
    for m in 0..n_evals {
        add_scaled_vec(&mut gamma_buf0[..r], eval_queries[m].row_w, u0[eta + m]);
        if params.double_batch {
            add_scaled_vec(&mut sc.gamma_buf1[..r], eval_queries[m].row_w, u1[eta + m]);
        }
    }
    hook();

    // 9. Pass 2: Verify every opened query `q` with zero-spill base dots, hoisted `u0/u1` & 4-way Radix-4 Horner!
    let mut u0_c = [Kb4Const::new(Kb4::ONE); MAX_SW_ETA];
    let mut u1_c = [Kb4Const::new(Kb4::ONE); MAX_SW_ETA];
    for t in 1..eta {
        u0_c[t] = Kb4Const::new(u0[t]);
        if params.double_batch {
            u1_c[t] = Kb4Const::new(u1[t]);
        }
    }
    let w_n = Kb::two_adic_root(params.log_n_eval);
    let shift = Kb(KB_COSET_SHIFT);
    for q in 0..ell {
        let xq = shift.mul(w_n.pow(sc.queries[q] as u64));
        let base = q * col_stride;
        let col_b = &cols_bytes[base..base + col_len];
        let mask_b = &cols_bytes[base + col_len..base + col_len + mask_len];

        if !params.double_batch {
            let dot = dot_base_bytes(&gamma_buf0[..r], col_b).ok_or(SwVerifyError::NonCanonical)?;
            let mut mask_comb = Kb4::from_bytes(&mask_b[0..16]).ok_or(SwVerifyError::NonCanonical)?;
            for t in 1..eta {
                let mt = Kb4::from_bytes(&mask_b[t * 16..(t + 1) * 16]).ok_or(SwVerifyError::NonCanonical)?;
                mask_comb = u0_c[t].mul_add(mt, mask_comb);
            }
            let poly_eval = horner_kb4_at_base(&sc.p_comb0[..d1], xq);
            if dot.add(mask_comb) != poly_eval {
                return Err(SwVerifyError::LvcsCheckFailed);
            }
        } else {
            let dot0 = dot_base_bytes(&gamma_buf0[..r], col_b).ok_or(SwVerifyError::NonCanonical)?;
            let dot1 = dot_base_bytes_unchecked(&sc.gamma_buf1[..r], col_b);
            let m0 = Kb4::from_bytes(&mask_b[0..16]).ok_or(SwVerifyError::NonCanonical)?;
            let mut mc0 = m0;
            let mut mc1 = m0;
            for t in 1..eta {
                let mt = Kb4::from_bytes(&mask_b[t * 16..(t + 1) * 16]).ok_or(SwVerifyError::NonCanonical)?;
                mc0 = u0_c[t].mul_add(mt, mc0);
                mc1 = u1_c[t].mul_add(mt, mc1);
            }
            if dot0.add(mc0) != horner_kb4_at_base(&sc.p_comb0[..d1], xq)
                || dot1.add(mc1) != horner_kb4_at_base(&sc.p_comb1[..d1], xq)
            {
                return Err(SwVerifyError::LvcsCheckFailed);
            }
        }
    }
    Ok(())
}

// =============================================================================
// Prover (`#[cfg(feature = "prover")]`)
// =============================================================================

#[cfg(feature = "prover")]
pub mod prover {
    extern crate alloc;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{SwParams, LEAF_RAND_LEN, MAX_SW_ELL};
    use crate::transcript::{SwCsprng, SwTranscript};
    use crate::field::{Kb, Kb4, KB_COSET_SHIFT};
    use crate::merkle::{cap_bits, path_depth, Hash256};
    use crate::prover::ntt_kb;

    pub struct SwCommitState {
        pub params: SwParams,
        pub salt: [u8; 32],
        pub leaf_key: [u8; 32],
        pub cap: Vec<u8>,
        pub eps_commit: [u8; 32],
        pub eps_bytes: Vec<u8>,
        pub row_polys: Vec<Vec<Kb>>,
        pub row_evals: Vec<Vec<Kb>>,
        pub mask_evals: Vec<Vec<Kb4>>,
        pub tree_layers: Vec<Vec<[u8; 32]>>,
    }

    #[inline(always)]
    pub fn derive_leaf_rand<H: Hash256>(hasher: H, leaf_key: &[u8; 32], idx: u32) -> [u8; LEAF_RAND_LEN] {
        let idx_le = idx.to_le_bytes();
        hasher.hash_slices(&[b"AUDREN-SW-LFK|", leaf_key, &idx_le])
    }

    pub fn coset_eval_kb(coeffs: &[Kb], log_n: usize) -> Vec<Kb> {
        let n = 1usize << log_n;
        let mut buf = vec![Kb::ZERO; n];
        let mut shift_pow = Kb::ONE;
        let shift = Kb(KB_COSET_SHIFT);
        for (i, &c) in coeffs.iter().enumerate() {
            buf[i] = c.mul(shift_pow);
            shift_pow = shift_pow.mul(shift);
        }
        ntt_kb(&mut buf, false);
        buf
    }

    pub fn build_merkle_tree<H: Hash256>(hasher: H, leaves: Vec<[u8; 32]>, log_n: usize) -> (Vec<Vec<[u8; 32]>>, Vec<u8>) {
        let pd = path_depth(log_n);
        let mut layers = Vec::with_capacity(pd + 1);
        layers.push(leaves);
        for _ in 0..pd {
            let prev = layers.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            for i in (0..prev.len()).step_by(2) {
                next.push(hasher.hash_slices(&[b"N", &prev[i], &prev[i + 1]]));
            }
            layers.push(next);
        }
        let cap_nodes = layers.last().unwrap();
        let mut cap = Vec::with_capacity(cap_nodes.len() * 32);
        for h in cap_nodes {
            cap.extend_from_slice(h);
        }
        debug_assert_eq!(cap_nodes.len(), 1usize << cap_bits(log_n));
        (layers, cap)
    }

    pub fn open_merkle_multiproof(layers: &[Vec<[u8; 32]>], sorted_queries: &[u32]) -> Vec<u8> {
        let pd = layers.len() - 1;
        let mut cur: Vec<u32> = sorted_queries.to_vec();
        let mut sibs = Vec::new();
        for lvl in 0..pd {
            let layer = &layers[lvl];
            let mut next = Vec::with_capacity(cur.len());
            let mut i = 0;
            while i < cur.len() {
                let idx = cur[i];
                if (idx & 1) == 0 && i + 1 < cur.len() && cur[i + 1] == (idx | 1) {
                    next.push(idx >> 1);
                    i += 2;
                } else {
                    let sib_idx = (idx ^ 1) as usize;
                    sibs.extend_from_slice(&layer[sib_idx]);
                    next.push(idx >> 1);
                    i += 1;
                }
            }
            cur = next;
        }
        sibs
    }

    pub fn sw_commit<H: Hash256>(
        hasher: H,
        params: SwParams,
        matrix_flat: &[Kb],
        rng: &mut SwCsprng<H>,
    ) -> SwCommitState {
        let r = params.r;
        let c = params.c;
        let ell = params.ell;
        let eta = params.eta;
        let d1 = c + ell;
        let n = params.n_eval();
        assert!(matrix_flat.len() <= r * c);

        let salt = rng.next_bytes32();
        let leaf_key = rng.next_bytes32();

        let mut row_polys = Vec::with_capacity(r);
        let mut row_evals = Vec::with_capacity(r);
        for i in 0..r {
            let mut poly = vec![Kb::ZERO; d1];
            for j in 0..c {
                let idx = i * c + j;
                if idx < matrix_flat.len() {
                    poly[j] = matrix_flat[idx];
                }
            }
            for k in 0..ell {
                poly[c + k] = rng.next_kb();
            }
            let evals = coset_eval_kb(&poly, params.log_n_eval);
            row_polys.push(poly);
            row_evals.push(evals);
        }

        let mut mask_polys = vec![vec![Kb4::ZERO; d1]; eta];
        let mut mask_evals = vec![vec![Kb4::ZERO; n]; eta];
        for t in 0..eta {
            for k in 0..d1 {
                mask_polys[t][k] = rng.next_kb4();
            }
            for lane in 0..4 {
                let mut lane_c = vec![Kb::ZERO; d1];
                for k in 0..d1 {
                    lane_c[k] = mask_polys[t][k].0[lane];
                }
                let ev = coset_eval_kb(&lane_c, params.log_n_eval);
                for u in 0..n {
                    mask_evals[t][u].0[lane] = ev[u];
                }
            }
        }

        let col_len = r * 4;
        let mask_len = eta * 16;
        let mut col_buf = vec![0u8; col_len + mask_len];
        let mut leaves = Vec::with_capacity(n);
        for u in 0..n {
            let idx_le = (u as u32).to_le_bytes();
            let leaf_rand = derive_leaf_rand(hasher, &leaf_key, u as u32);
            for i in 0..r {
                let o = i * 4;
                col_buf[o..o + 4].copy_from_slice(&row_evals[i][u].to_le_bytes());
            }
            for t in 0..eta {
                let o = col_len + t * 16;
                col_buf[o..o + 16].copy_from_slice(&mask_evals[t][u].to_le_bytes());
            }
            leaves.push(hasher.hash_slices(&[
                b"SWL3",
                &salt,
                &idx_le,
                &leaf_rand,
                &col_buf[..col_len],
                &col_buf[col_len..],
            ]));
        }
        let (tree_layers, cap) = build_merkle_tree(hasher, leaves, params.log_n_eval);

        let mut decs_fs = SwTranscript::<H>::new(hasher, b"AUDREN-SW-DECS|");
        decs_fs.absorb(b"salt", &salt);
        decs_fs.absorb(b"cap", &cap);
        let mut eps_bytes = Vec::with_capacity(eta * d1 * 16);
        for t in 0..eta {
            let g = decs_fs.squeeze_kb4();
            let mut full = mask_polys[t].clone();
            let mut gp = g;
            for i in 0..r {
                for k in 0..d1 {
                    full[k] = full[k].add(gp.scale(row_polys[i][k]));
                }
                gp = gp.mul(g);
            }
            for k in 0..d1 {
                eps_bytes.extend_from_slice(&full[k].to_le_bytes());
            }
        }
        let eps_commit = hasher.hash_slices(&[b"AUDREN-SW-EPS|", &salt, &cap, &eps_bytes]);

        SwCommitState {
            params, salt, leaf_key, cap, eps_commit, eps_bytes, row_polys, row_evals, mask_evals, tree_layers,
        }
    }

    pub fn write_sw_commitment<H: Hash256>(
        st: &SwCommitState,
        out: &mut Vec<u8>,
        fs: &mut SwTranscript<H>,
    ) {
        out.extend_from_slice(&st.salt);
        out.extend_from_slice(&st.cap);
        out.extend_from_slice(&st.eps_commit);
        fs.absorb(b"sw_salt", &st.salt);
        fs.absorb(b"sw_cap", &st.cap);
        fs.absorb(b"sw_eps_com", &st.eps_commit);
    }

    pub fn sw_open<H: Hash256>(
        hasher: H,
        st: &SwCommitState,
        row_ws: &[(&[Kb4], usize)],
        out: &mut Vec<u8>,
        fs: &mut SwTranscript<H>,
    ) {
        let r = st.params.r;
        let c = st.params.c;
        let ell = st.params.ell;
        let eta = st.params.eta;
        let d1 = c + ell;

        for &(rw, sc_cols) in row_ws {
            assert_eq!(rw.len(), r);
            assert!(sc_cols >= 1 && sc_cols <= c);
            let mut q_poly = vec![Kb4::ZERO; d1];
            for i in 0..r {
                let w = rw[i];
                if w != Kb4::ZERO {
                    for k in 0..d1 {
                        q_poly[k] = q_poly[k].add(w.scale(st.row_polys[i][k]));
                    }
                }
            }
            for k in sc_cols..c {
                assert_eq!(q_poly[k], Kb4::ZERO, "sparse Q_m has non-zero coefficient at col {k}!");
            }
            for k in 0..sc_cols {
                out.extend_from_slice(&q_poly[k].to_le_bytes());
            }
            for k in c..d1 {
                out.extend_from_slice(&q_poly[k].to_le_bytes());
            }
            fs.absorb_kb4(b"sw_q_lo", &q_poly[..sc_cols]);
            fs.absorb_kb4(b"sw_q_hi", &q_poly[c..d1]);
        }

        out.extend_from_slice(&st.eps_bytes);

        let fs_state = fs.state();
        let pow_bits = st.params.pow_bits;
        let mut nonce = 0u64;
        if pow_bits > 0 {
            loop {
                let nb = nonce.to_le_bytes();
                let d = hasher.hash_slices(&[b"POW", &fs_state, &nb]);
                let v = u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
                if v.leading_zeros() >= pow_bits {
                    break;
                }
                nonce += 1;
            }
        }
        assert!(fs.verify_pow(nonce, pow_bits));
        out.extend_from_slice(&nonce.to_le_bytes());

        let mut queries = [0u32; MAX_SW_ELL];
        assert!(fs.sample_distinct_sorted_queries(st.params.n_eval() as u32, ell, &mut queries[..ell]));

        for q in 0..ell {
            let u = queries[q] as usize;
            for i in 0..r {
                out.extend_from_slice(&st.row_evals[i][u].to_le_bytes());
            }
            for t in 0..eta {
                out.extend_from_slice(&st.mask_evals[t][u].to_le_bytes());
            }
            let leaf_rand = derive_leaf_rand(hasher, &st.leaf_key, queries[q]);
            out.extend_from_slice(&leaf_rand);
        }

        let sibs = open_merkle_multiproof(&st.tree_layers, &queries[..ell]);
        let sib_cnt = (sibs.len() / 32) as u16;
        out.extend_from_slice(&sib_cnt.to_le_bytes());
        out.extend_from_slice(&sibs);
    }
}
