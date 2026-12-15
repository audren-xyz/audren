//! `#![no_std]` KoalaBear (p = 2^31 - 2^24 + 1) & KB4 (x^4 - 3) with:
//! - Deferred-reduction 4-mod `Kb4::mul` and `lazy-horner` `Kb4::mul_add`
//! - Montgomery batch inversion (`batch_inv_kb4`, 1 single inversion for all Q queries!)
//! - Zero-heap, stack-safe for Solana sBPFv3 (`no_allocator!()`).

#![allow(clippy::needless_range_loop)]

pub const KB_P: u32 = 0x7F00_0001;
pub const KB_P64: u64 = KB_P as u64;
/// Generator g = 3; 2^24-th primitive root = 3^127 mod p = 1,791,270,792
pub const KB_TWO_ADIC_GEN: u32 = 1_791_270_792;
pub const KB_MAX_TWO_ADICITY: usize = 24;
pub const KB_COSET_SHIFT: u32 = 3;
pub const KB_COSET_SHIFT_INV: u32 = 710_235_478; // 3 * 710_235_478 = 2_130_706_434 = KB_P + 1
pub const KB_INV2: u32 = 1_065_353_217; // (KB_P + 1) / 2
pub const KB_INV4: u32 = 1_598_029_825; // (KB_INV2 + KB_P) / 2
const fn kb_pow_const(mut base: u64, mut exp: u64) -> u32 {
    let mut res = 1u64;
    while exp > 0 {
        if (exp & 1) != 0 { res = (res * base) % KB_P64; }
        base = (base * base) % KB_P64;
        exp >>= 1;
    }
    res as u32
}
/// 4th primitive root of unity: `KB_J = KB_TWO_ADIC_GEN^(2^22)`, satisfies `KB_J^2 == -1`.
pub const KB_J: u32 = kb_pow_const(KB_TWO_ADIC_GEN as u64, 1u64 << (KB_MAX_TWO_ADICITY - 2));

const _: () = assert!((KB_COSET_SHIFT as u64 * KB_COSET_SHIFT_INV as u64) % KB_P64 == 1);
const _: () = assert!((2u64 * KB_INV2 as u64) % KB_P64 == 1);
const _: () = assert!((4u64 * KB_INV4 as u64) % KB_P64 == 1);
const _: () = assert!((KB_J as u64 * KB_J as u64) % KB_P64 == KB_P64 - 1);
const _: () = assert!(4u128 * ((KB_P as u128 - 1) * (KB_P as u128 - 1)) + (KB_P as u128 - 1) < (u64::MAX as u128));

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kb(pub u32);

impl Kb {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    #[inline(always)]
    pub const fn new(v: u32) -> Self {
        Self(v % KB_P)
    }

    #[inline(always)]
    pub fn from_canonical_bytes(b: [u8; 4]) -> Option<Self> {
        let v = u32::from_le_bytes(b);
        if v < KB_P { Some(Self(v)) } else { None }
    }

    #[inline(always)]
    pub fn to_le_bytes(self) -> [u8; 4] {
        self.0.to_le_bytes()
    }

    #[inline(always)]
    pub fn add(self, rhs: Self) -> Self {
        #[cfg(any(target_os = "solana", target_arch = "bpf"))]
        { Self((((self.0 as u64) + (rhs.0 as u64)) % KB_P64) as u32) }
        #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
        { let s = self.0 + rhs.0; Self(if s >= KB_P { s - KB_P } else { s }) }
    }

    #[inline(always)]
    pub fn sub(self, rhs: Self) -> Self {
        #[cfg(any(target_os = "solana", target_arch = "bpf"))]
        { Self((((self.0 as u64) + KB_P64 - (rhs.0 as u64)) % KB_P64) as u32) }
        #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
        { Self(if self.0 >= rhs.0 { self.0 - rhs.0 } else { self.0 + KB_P - rhs.0 }) }
    }

    #[inline(always)]
    pub fn neg(self) -> Self {
        #[cfg(any(target_os = "solana", target_arch = "bpf"))]
        { Self(((KB_P64 - (self.0 as u64)) % KB_P64) as u32) }
        #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
        { if self.0 == 0 { Self::ZERO } else { Self(KB_P - self.0) } }
    }

    #[inline(always)]
    pub fn mul(self, rhs: Self) -> Self {
        Self((((self.0 as u64) * (rhs.0 as u64)) % KB_P64) as u32)
    }

    #[inline(always)]
    pub fn cube(self) -> Self {
        let x2 = self.mul(self);
        x2.mul(self)
    }

    #[inline(always)]
    pub fn mul3(self) -> Self {
        #[cfg(any(target_os = "solana", target_arch = "bpf"))]
        { Self((((self.0 as u64) * 3) % KB_P64) as u32) }
        #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
        { let d = self.add(self); d.add(self) }
    }

    #[inline(never)]
    pub fn pow(mut self, mut exp: u64) -> Self {
        let mut res = Self::ONE;
        while exp > 0 {
            if (exp & 1) != 0 { res = res.mul(self); }
            self = self.mul(self);
            exp >>= 1;
        }
        res
    }

    #[inline(never)]
    pub fn inv(self) -> Self {
        debug_assert!(self.0 != 0);
        self.pow((KB_P - 2) as u64)
    }

    #[inline(always)]
    pub fn two_adic_root(log_n: usize) -> Self {
        debug_assert!(log_n <= KB_MAX_TWO_ADICITY);
        Self(KB_TWO_ADIC_GEN).pow(1u64 << (KB_MAX_TWO_ADICITY - log_n))
    }
}

/// Degree-4 extension KB4 = KoalaBear[X] / (X^4 - 3) (~124-bit challenge field).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kb4(pub [Kb; 4]);

impl Kb4 {
    pub const ZERO: Self = Self([Kb::ZERO; 4]);
    pub const ONE: Self = Self([Kb::ONE, Kb::ZERO, Kb::ZERO, Kb::ZERO]);

    #[inline(always)]
    pub fn from_base(x: Kb) -> Self {
        Self([x, Kb::ZERO, Kb::ZERO, Kb::ZERO])
    }

    #[inline(always)]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 16 { return None; }
        Some(Self([
            Kb::from_canonical_bytes([b[0], b[1], b[2], b[3]])?,
            Kb::from_canonical_bytes([b[4], b[5], b[6], b[7]])?,
            Kb::from_canonical_bytes([b[8], b[9], b[10], b[11]])?,
            Kb::from_canonical_bytes([b[12], b[13], b[14], b[15]])?,
        ]))
    }

    #[inline(always)]
    pub fn to_le_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[i * 4..(i + 1) * 4].copy_from_slice(&self.0[i].to_le_bytes());
        }
        out
    }

    #[inline(always)]
    pub fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0].add(rhs.0[0]),
            self.0[1].add(rhs.0[1]),
            self.0[2].add(rhs.0[2]),
            self.0[3].add(rhs.0[3]),
        ])
    }

    #[inline(always)]
    pub fn sub(self, rhs: Self) -> Self {
        Self([
            self.0[0].sub(rhs.0[0]),
            self.0[1].sub(rhs.0[1]),
            self.0[2].sub(rhs.0[2]),
            self.0[3].sub(rhs.0[3]),
        ])
    }

    #[inline(always)]
    pub fn neg(self) -> Self {
        Self([self.0[0].neg(), self.0[1].neg(), self.0[2].neg(), self.0[3].neg()])
    }

    #[inline(always)]
    pub fn scale(self, s: Kb) -> Self {
        let s64 = s.0 as u64;
        Self([
            Kb(((self.0[0].0 as u64 * s64) % KB_P64) as u32),
            Kb(((self.0[1].0 as u64 * s64) % KB_P64) as u32),
            Kb(((self.0[2].0 as u64 * s64) % KB_P64) as u32),
            Kb(((self.0[3].0 as u64 * s64) % KB_P64) as u32),
        ])
    }

    /// Deferred-reduction `self * rhs` (hoistable `3*b_i % p` cuts loop-invariant `rhs` muls from 7 mods to 4!).
    #[inline(always)]
    pub fn mul(self, rhs: Self) -> Self {
        let a0 = self.0[0].0 as u64;
        let a1 = self.0[1].0 as u64;
        let a2 = self.0[2].0 as u64;
        let a3 = self.0[3].0 as u64;
        let b0 = rhs.0[0].0 as u64;
        let b1 = rhs.0[1].0 as u64;
        let b2 = rhs.0[2].0 as u64;
        let b3 = rhs.0[3].0 as u64;

        let b1_3 = (b1 * 3) % KB_P64;
        let b2_3 = (b2 * 3) % KB_P64;
        let b3_3 = (b3 * 3) % KB_P64;

        let r0 = (a0 * b0 + a1 * b3_3 + a2 * b2_3 + a3 * b1_3) % KB_P64;
        let r1 = (a0 * b1 + a1 * b0 + a2 * b3_3 + a3 * b2_3) % KB_P64;
        let r2 = (a0 * b2 + a1 * b1 + a2 * b0 + a3 * b3_3) % KB_P64;
        let r3 = (a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0) % KB_P64;
        Self([Kb(r0 as u32), Kb(r1 as u32), Kb(r2 as u32), Kb(r3 as u32)])
    }

    /// Aspis-style `lazy-horner` fused `self * rhs + addend` (4-mod when `rhs` is loop-invariant!).
    #[inline(always)]
    pub fn mul_add(self, rhs: Self, addend: Self) -> Self {
        let a0 = self.0[0].0 as u64;
        let a1 = self.0[1].0 as u64;
        let a2 = self.0[2].0 as u64;
        let a3 = self.0[3].0 as u64;
        let b0 = rhs.0[0].0 as u64;
        let b1 = rhs.0[1].0 as u64;
        let b2 = rhs.0[2].0 as u64;
        let b3 = rhs.0[3].0 as u64;

        let b1_3 = (b1 * 3) % KB_P64;
        let b2_3 = (b2 * 3) % KB_P64;
        let b3_3 = (b3 * 3) % KB_P64;

        let r0 = (a0 * b0 + a1 * b3_3 + a2 * b2_3 + a3 * b1_3 + addend.0[0].0 as u64) % KB_P64;
        let r1 = (a0 * b1 + a1 * b0 + a2 * b3_3 + a3 * b2_3 + addend.0[1].0 as u64) % KB_P64;
        let r2 = (a0 * b2 + a1 * b1 + a2 * b0 + a3 * b3_3 + addend.0[2].0 as u64) % KB_P64;
        let r3 = (a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + addend.0[3].0 as u64) % KB_P64;
        Self([Kb(r0 as u32), Kb(r1 as u32), Kb(r2 as u32), Kb(r3 as u32)])
    }

    /// Dedicated 10-mul squaring in `F_p[u]/(u^4 - 3)` (`-37.5%` muls vs schoolbook; max `3*M^2 < u64::MAX`).
    #[inline(always)]
    pub fn square(self) -> Self {
        let a0 = self.0[0].0 as u64;
        let a1 = self.0[1].0 as u64;
        let a2 = self.0[2].0 as u64;
        let a3 = self.0[3].0 as u64;

        let a0_2 = (a0 << 1) % KB_P64;
        let a1_2 = (a1 << 1) % KB_P64;
        let a2_2 = (a2 << 1) % KB_P64;
        let a2_3 = (a2 * 3) % KB_P64;
        let a3_3 = (a3 * 3) % KB_P64;

        let r0 = (a0 * a0 + a1_2 * a3_3 + a2 * a2_3) % KB_P64;
        let r1 = (a0_2 * a1 + a2_2 * a3_3) % KB_P64;
        let r2 = (a0_2 * a2 + a1 * a1 + a3 * a3_3) % KB_P64;
        let r3 = (a0_2 * a3 + a1_2 * a2) % KB_P64;
        Self([Kb(r0 as u32), Kb(r1 as u32), Kb(r2 as u32), Kb(r3 as u32)])
    }

    #[inline(always)]
    pub fn cube(self) -> Self {
        self.square().mul(self)
    }
}

/// Precomputed loop-invariant `Kb4` multiplier hoisting `3*b_i % p` ONCE outside loops!
#[derive(Clone, Copy)]
pub struct Kb4Const {
    b0: u64,
    b1: u64,
    b2: u64,
    b3: u64,
    b1_3: u64,
    b2_3: u64,
    b3_3: u64,
}

impl Kb4Const {
    #[inline(always)]
    pub fn new(rhs: Kb4) -> Self {
        let b0 = rhs.0[0].0 as u64;
        let b1 = rhs.0[1].0 as u64;
        let b2 = rhs.0[2].0 as u64;
        let b3 = rhs.0[3].0 as u64;
        Self {
            b0,
            b1,
            b2,
            b3,
            b1_3: (b1 * 3) % KB_P64,
            b2_3: (b2 * 3) % KB_P64,
            b3_3: (b3 * 3) % KB_P64,
        }
    }

    #[inline(always)]
    pub fn mul(&self, a: Kb4) -> Kb4 {
        let a0 = a.0[0].0 as u64;
        let a1 = a.0[1].0 as u64;
        let a2 = a.0[2].0 as u64;
        let a3 = a.0[3].0 as u64;
        let r0 = (a0 * self.b0 + a1 * self.b3_3 + a2 * self.b2_3 + a3 * self.b1_3) % KB_P64;
        let r1 = (a0 * self.b1 + a1 * self.b0 + a2 * self.b3_3 + a3 * self.b2_3) % KB_P64;
        let r2 = (a0 * self.b2 + a1 * self.b1 + a2 * self.b0 + a3 * self.b3_3) % KB_P64;
        let r3 = (a0 * self.b3 + a1 * self.b2 + a2 * self.b1 + a3 * self.b0) % KB_P64;
        Kb4([Kb(r0 as u32), Kb(r1 as u32), Kb(r2 as u32), Kb(r3 as u32)])
    }

    #[inline(always)]
    pub fn mul_add(&self, a: Kb4, addend: Kb4) -> Kb4 {
        let a0 = a.0[0].0 as u64;
        let a1 = a.0[1].0 as u64;
        let a2 = a.0[2].0 as u64;
        let a3 = a.0[3].0 as u64;
        let r0 = (a0 * self.b0 + a1 * self.b3_3 + a2 * self.b2_3 + a3 * self.b1_3 + addend.0[0].0 as u64) % KB_P64;
        let r1 = (a0 * self.b1 + a1 * self.b0 + a2 * self.b3_3 + a3 * self.b2_3 + addend.0[1].0 as u64) % KB_P64;
        let r2 = (a0 * self.b2 + a1 * self.b1 + a2 * self.b0 + a3 * self.b3_3 + addend.0[2].0 as u64) % KB_P64;
        let r3 = (a0 * self.b3 + a1 * self.b2 + a2 * self.b1 + a3 * self.b0 + addend.0[3].0 as u64) % KB_P64;
        Kb4([Kb(r0 as u32), Kb(r1 as u32), Kb(r2 as u32), Kb(r3 as u32)])
    }
}

impl Kb4 {

    #[inline(never)]
    pub fn inv(self) -> Option<Self> {
        if self == Self::ZERO { return None; }
        let conj = Self([self.0[0], self.0[1].neg(), self.0[2], self.0[3].neg()]);
        let prod = self.mul(conj);
        let u0 = prod.0[0];
        let u2 = prod.0[2];
        let norm = u0.mul(u0).sub(u2.mul(u2).mul3());
        if norm.0 == 0 { return None; }
        let norm_inv = norm.inv();
        let inv_even = Self([u0.mul(norm_inv), Kb::ZERO, u2.neg().mul(norm_inv), Kb::ZERO]);
        Some(conj.mul(inv_even))
    }

    #[inline(never)]
    pub fn pow(mut self, mut exp: u64) -> Self {
        let mut res = Self::ONE;
        while exp > 0 {
            if (exp & 1) != 0 { res = res.mul(self); }
            self = self.mul(self);
            exp >>= 1;
        }
        res
    }

    /// Base-field times `Kb4` dot product with 4-term deferred reduction (4x fewer mods!).
    #[inline(never)]
    pub fn dot_base_slice(weights: &[Kb4], vals: &[Kb]) -> Kb4 {
        debug_assert_eq!(weights.len(), vals.len());
        let mut a0: u64 = 0;
        let mut a1: u64 = 0;
        let mut a2: u64 = 0;
        let mut a3: u64 = 0;
        let n = vals.len();
        let mut i = 0;
        while i + 4 <= n {
            let v0 = vals[i].0 as u64;
            let v1 = vals[i + 1].0 as u64;
            let v2 = vals[i + 2].0 as u64;
            let v3 = vals[i + 3].0 as u64;
            let w0 = weights[i].0;
            let w1 = weights[i + 1].0;
            let w2 = weights[i + 2].0;
            let w3 = weights[i + 3].0;
            a0 = (a0 + w0[0].0 as u64 * v0 + w1[0].0 as u64 * v1 + w2[0].0 as u64 * v2 + w3[0].0 as u64 * v3) % KB_P64;
            a1 = (a1 + w0[1].0 as u64 * v0 + w1[1].0 as u64 * v1 + w2[1].0 as u64 * v2 + w3[1].0 as u64 * v3) % KB_P64;
            a2 = (a2 + w0[2].0 as u64 * v0 + w1[2].0 as u64 * v1 + w2[2].0 as u64 * v2 + w3[2].0 as u64 * v3) % KB_P64;
            a3 = (a3 + w0[3].0 as u64 * v0 + w1[3].0 as u64 * v1 + w2[3].0 as u64 * v2 + w3[3].0 as u64 * v3) % KB_P64;
            i += 4;
        }
        while i < n {
            let v = vals[i].0 as u64;
            let w = weights[i].0;
            a0 = (a0 + w[0].0 as u64 * v) % KB_P64;
            a1 = (a1 + w[1].0 as u64 * v) % KB_P64;
            a2 = (a2 + w[2].0 as u64 * v) % KB_P64;
            a3 = (a3 + w[3].0 as u64 * v) % KB_P64;
            i += 1;
        }
        Kb4([Kb(a0 as u32), Kb(a1 as u32), Kb(a2 as u32), Kb(a3 as u32)])
    }
}

/// Montgomery batch inversion in-place for `n <= 128` KB4 elements using ONLY 1 inversion!
/// Automatically takes a 16x faster base-field `Kb` path when all elements lie in `Kb` (prover LDE!).
/// Uses fixed stack scratch (`<= 2,048 B`), zero heap!
#[inline(never)]
pub fn batch_inv_kb4(vals: &mut [Kb4]) -> bool {
    let n = vals.len();
    if n == 0 { return true; }
    if n > 128 { return false; }
    let mut all_base = true;
    for i in 0..n {
        if vals[i].0[1].0 != 0 || vals[i].0[2].0 != 0 || vals[i].0[3].0 != 0 {
            all_base = false;
            break;
        }
    }
    if all_base {
        let mut prefix = [Kb::ONE; 128];
        let mut acc = Kb::ONE;
        for i in 0..n {
            let v = vals[i].0[0];
            if v.0 == 0 { return false; }
            prefix[i] = acc;
            acc = acc.mul(v);
        }
        let mut inv_acc = acc.inv();
        let mut i = n;
        while i > 0 {
            i -= 1;
            let v = vals[i].0[0];
            vals[i] = Kb4::from_base(inv_acc.mul(prefix[i]));
            inv_acc = inv_acc.mul(v);
        }
        return true;
    }
    let mut prefix = [Kb4::ONE; 128];
    let mut acc = Kb4::ONE;
    for i in 0..n {
        if vals[i] == Kb4::ZERO { return false; }
        prefix[i] = acc;
        acc = acc.mul(vals[i]);
    }
    let Some(mut inv_acc) = acc.inv() else { return false; };
    let mut i = n;
    while i > 0 {
        i -= 1;
        let v = vals[i];
        vals[i] = inv_acc.mul(prefix[i]);
        inv_acc = inv_acc.mul(v);
    }
    true
}
