//! KoalaBear prime field `F_p` (`p = 2^31 - 2^24 + 1 = 0x7f00_0001`),
//! quartic extension `Kb4 = F_p[u] / (u^4 - 3)`, and exact 31-bit bitstream packing.

/// KoalaBear prime `p = 2^31 - 2^24 + 1 = 2,130,706,433`.
pub const KB_P: u32 = 0x7f00_0001;
pub const KB_P_U64: u64 = 0x7f00_0001;
/// Irreducible non-residue `W = 3` (`u^4 - 3` is irreducible over `F_p`).
pub const KB4_W: u32 = 3;

/// Base-2^22 limb base for **FULL 64-bit `u64` amounts** (`0 ..= u64::MAX = 18,446,744,073,709,551,615`):
/// `v = v0 + 2^22 * v1 + 2^44 * v2` where `v0 < 2^22`, `v1 < 2^22`, `v2 < 2^20` (32 base-4 digits = 64 bits!).
pub const BASE_2_22: u64 = 1u64 << 22; // 4,194,304 << KB_P
pub const MAX_NOTE_AMOUNT: u64 = u64::MAX; // 18,446,744,073,709,551,615 (full u64!)

/// Exact 64-bit Barrett constant `floor(2^62 / KB_P)` = `0x8102_0407` (`2,164,392,967`).
/// By the exact bound `0 <= (x - q*p)/p < 1 + (2^s - 1)/p + x*e / (2^62 * p)` (where `e = 2^62 mod p`):
/// - For `s = 30`, `x < 2^62`: `0 <= (x - q*p)/p < 1.552 < 2.0` (1 branch, zero u64 overflow, zero u128!).
/// - For `s = 31`, `x <= 4 * (KB_P - 1)^2`: `0 <= (x - q*p)/p < 2.194 < 3.0` (2 branches, zero u64 overflow!).
pub const KB_BARRETT_MU: u64 = 0x8102_0407;

/// Exact zero-mul Solinas reduction returning `u64` in `0..KB_P` for ANY `0 <= v <= 65 * KB_P - 1`
/// (verified `r = (v & 0x7fff_ffff) + (v >> 31)*(2^24 - 1) < 2 * KB_P`, ZERO `lsh/rsh`!).
#[inline(always)]
pub const fn reduce_u38_u64(v: u64) -> u64 {
    let q = v >> 31;
    let r = (v & 0x7fff_ffff).wrapping_add(q << 24).wrapping_sub(q);
    if r >= KB_P_U64 { r.wrapping_sub(KB_P_U64) } else { r }
}

#[inline(always)]
pub const fn reduce_u38(v: u64) -> Kb {
    Kb(reduce_u38_u64(v) as u32)
}

/// Exact pure-`u64` Barrett reduction returning `u64` in `0..KB_P` for ANY `0 <= x < 2^62`
/// (`max r/p < 1.552 < 2.0`, ONLY 1 branch, ZERO `lsh64/rsh64`!).
#[inline(always)]
pub const fn reduce_u62_u64(x: u64) -> u64 {
    let q = ((x >> 30).wrapping_mul(KB_BARRETT_MU)) >> 32;
    let r = x.wrapping_sub(q.wrapping_mul(KB_P_U64));
    if r >= KB_P_U64 { r.wrapping_sub(KB_P_U64) } else { r }
}

#[inline(always)]
pub const fn reduce_u62(x: u64) -> Kb {
    Kb(reduce_u62_u64(x) as u32)
}

/// Exact pure-`u64` Barrett reduction returning `u64` in `0..KB_P` for ANY `0 <= x <= 4 * (KB_P - 1)^2`
/// (`(4*(p-1)^2 >> 31) * mu = 0xfdfffffde8380000 < 2^64`, `max r/p < 2.194 < 3.0`, ONLY 2 branches, ZERO `lsh64/rsh64`!).
#[inline(always)]
pub const fn reduce_u64_4p2_u64(x: u64) -> u64 {
    let q = ((x >> 31).wrapping_mul(KB_BARRETT_MU)) >> 31;
    let mut r = x.wrapping_sub(q.wrapping_mul(KB_P_U64));
    if r >= KB_P_U64 {
        r = r.wrapping_sub(KB_P_U64);
    }
    if r >= KB_P_U64 {
        r = r.wrapping_sub(KB_P_U64);
    }
    r
}

#[inline(always)]
pub const fn reduce_u64_4p2(x: u64) -> Kb {
    Kb(reduce_u64_4p2_u64(x) as u32)
}

/// Fast exact shift `x * 2^k mod KB_P` for `1 <= k <= 14`.
#[inline(always)]
pub const fn mul_pow2(x: Kb, k: u32) -> Kb {
    reduce_u62((x.0 as u64) << k)
}

/// Element of the KoalaBear prime field `F_p` stored canonically in `0..KB_P`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Hash)]
#[repr(transparent)]
pub struct Kb(pub u32);

impl Kb {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);
    pub const TWO: Self = Self(2);
    pub const THREE: Self = Self(3);
    pub const NEG_ONE: Self = Self(KB_P - 1);

    #[inline(always)]
    pub const fn new(v: u32) -> Self {
        Self(if v >= KB_P { v % KB_P } else { v })
    }

    #[inline(always)]
    pub const fn from_canonical(v: u32) -> Option<Self> {
        if v < KB_P { Some(Self(v)) } else { None }
    }

    #[inline(always)]
    pub const fn from_u64(v: u64) -> Self {
        Self((v % KB_P_U64) as u32)
    }

    #[inline(always)]
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    #[inline(always)]
    pub const fn add(self, rhs: Self) -> Self {
        let s = (self.0 as u64).wrapping_add(rhs.0 as u64);
        Self((if s >= KB_P_U64 { s.wrapping_sub(KB_P_U64) } else { s }) as u32)
    }

    #[inline(always)]
    pub const fn sub(self, rhs: Self) -> Self {
        let a = self.0 as u64;
        let b = rhs.0 as u64;
        Self((if a >= b { a.wrapping_sub(b) } else { a.wrapping_add(KB_P_U64).wrapping_sub(b) }) as u32)
    }

    #[inline(always)]
    pub const fn neg(self) -> Self {
        Self(if self.0 == 0 { 0 } else { KB_P.wrapping_sub(self.0) })
    }

    #[inline(always)]
    pub const fn double(self) -> Self {
        self.add(self)
    }

    #[inline(always)]
    pub const fn mul(self, rhs: Self) -> Self {
        reduce_u62((self.0 as u64).wrapping_mul(rhs.0 as u64))
    }

    #[inline(always)]
    pub const fn square(self) -> Self {
        self.mul(self)
    }

    #[inline(always)]
    pub const fn cube(self) -> Self {
        self.square().mul(self)
    }

    #[inline(always)]
    pub const fn half(self) -> Self {
        let v = self.0 as u64;
        Self((if (v & 1) == 0 { v >> 1 } else { (v + KB_P_U64) >> 1 }) as u32)
    }

    #[inline(always)]
    pub const fn mul_3(self) -> Self {
        self.double().add(self)
    }

    #[inline(always)]
    pub const fn sq_n(mut self, mut n: u32) -> Self {
        while n > 0 {
            self = self.square();
            n -= 1;
        }
        self
    }

    #[inline]
    pub const fn pow(self, mut exp: u32) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while exp > 0 {
            if (exp & 1) != 0 {
                acc = acc.mul(base);
            }
            base = base.square();
            exp >>= 1;
        }
        acc
    }

    /// Exact 42-mul addition-chain multiplicative inverse in `F_p` (`p - 2 = 0x7eff_ffff`).
    #[inline]
    pub const fn inv(self) -> Option<Self> {
        if self.0 == 0 {
            return None;
        }
        let x2 = self.square().mul(self);      // x^3
        let x3 = x2.square().mul(self);        // x^7
        let x6 = x3.sq_n(3).mul(x3);           // x^63
        let x12 = x6.sq_n(6).mul(x6);          // x^(2^12 - 1)
        let a = x6.sq_n(13).mul(x12);          // x^0x7efff
        Some(a.sq_n(12).mul(x12))              // x^0x7eff_ffff = x^(p - 2)
    }

    /// Fast power-of-2 shift `self * 2^k mod p` for small `k <= 31`.
    #[inline(always)]
    pub const fn shl_mod(self, k: u32) -> Self {
        reduce_u62((self.0 as u64) << k)
    }
}

/// Fast exact `2 * x mod KB_P` in `u64` for `x < KB_P_U64` (zero `u32` truncation shifts!).
#[inline(always)]
const fn double_u64(x: u64) -> u64 {
    let t = x << 1;
    if t >= KB_P_U64 { t.wrapping_sub(KB_P_U64) } else { t }
}

/// Fast exact `3 * x mod KB_P` in `u64` for `x < KB_P_U64` (zero `u32` truncation shifts, zero `lddw`!).
#[inline(always)]
const fn mul_3_u64(x: u64) -> u64 {
    let mut t = x.wrapping_add(x << 1);
    if t >= KB_P_U64 { t = t.wrapping_sub(KB_P_U64); }
    if t >= KB_P_U64 { t = t.wrapping_sub(KB_P_U64); }
    t
}

/// Exact final reduction of a bit-31 Solinas split accumulator `(lo, hi)` summing up to `128`
/// partial sums each `<= 4 * (KB_P - 1)^2` (`2^31 ≡ 2^24 - 1 mod KB_P`).
/// Exact upper bound for `<= 128` blocks: `((hi << 24) - hi) + lo <= 0xfbff_ff43_ffff_ff80 < 4 * (KB_P - 1)^2 < 2^64`!
#[inline(always)]
const fn reduce_solinas_split(lo: u64, hi: u64) -> Kb {
    reduce_u64_4p2(((hi << 24).wrapping_sub(hi)).wrapping_add(lo))
}

/// Element of the quartic extension `Kb4 = F_p[u] / (u^4 - 3)` (`log2(p^4) = 123.95` bits of support).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(C)]
pub struct Kb4(pub [Kb; 4]);

impl Kb4 {
    pub const ZERO: Self = Self([Kb::ZERO; 4]);
    pub const ONE: Self = Self([Kb::ONE, Kb::ZERO, Kb::ZERO, Kb::ZERO]);

    #[inline(always)]
    pub const fn from_base(x: Kb) -> Self {
        Self([x, Kb::ZERO, Kb::ZERO, Kb::ZERO])
    }

    /// Multiply by the extension basis generator `u` (`u^4 = 3`).
    #[inline(always)]
    pub const fn mul_u(self) -> Self {
        Self([self.0[3].mul_3(), self.0[0], self.0[1], self.0[2]])
    }

    #[inline(always)]
    pub const fn new(c0: Kb, c1: Kb, c2: Kb, c3: Kb) -> Self {
        Self([c0, c1, c2, c3])
    }

    #[inline(always)]
    pub const fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0].add(rhs.0[0]),
            self.0[1].add(rhs.0[1]),
            self.0[2].add(rhs.0[2]),
            self.0[3].add(rhs.0[3]),
        ])
    }

    #[inline(always)]
    pub const fn sub(self, rhs: Self) -> Self {
        Self([
            self.0[0].sub(rhs.0[0]),
            self.0[1].sub(rhs.0[1]),
            self.0[2].sub(rhs.0[2]),
            self.0[3].sub(rhs.0[3]),
        ])
    }

    #[inline(always)]
    pub const fn neg(self) -> Self {
        Self([self.0[0].neg(), self.0[1].neg(), self.0[2].neg(), self.0[3].neg()])
    }

    #[inline(always)]
    pub const fn scale(self, s: Kb) -> Self {
        let sv = s.0 as u64;
        Self([
            reduce_u62((self.0[0].0 as u64).wrapping_mul(sv)),
            reduce_u62((self.0[1].0 as u64).wrapping_mul(sv)),
            reduce_u62((self.0[2].0 as u64).wrapping_mul(sv)),
            reduce_u62((self.0[3].0 as u64).wrapping_mul(sv)),
        ])
    }

    /// Multiply two `Kb4` elements modulo `u^4 - 3` using **4** pure-`u64` Barrett reductions (down from 7!).
    /// Precomputing `3*b1, 3*b2, 3*b3 mod p` in `u64` (zero muls, zero `u32` shift-masks!) keeps every sum `<= 4*(KB_P - 1)^2 < 2^64`.
    #[inline(never)]
    pub const fn mul(self, rhs: Self) -> Self {
        let a0 = self.0[0].0 as u64;
        let a1 = self.0[1].0 as u64;
        let a2 = self.0[2].0 as u64;
        let a3 = self.0[3].0 as u64;
        let b0 = rhs.0[0].0 as u64;
        let b1 = rhs.0[1].0 as u64;
        let b2 = rhs.0[2].0 as u64;
        let b3 = rhs.0[3].0 as u64;
        let b1_3 = mul_3_u64(b1);
        let b2_3 = mul_3_u64(b2);
        let b3_3 = mul_3_u64(b3);

        let c0 = reduce_u64_4p2(
            a0.wrapping_mul(b0)
                .wrapping_add(a1.wrapping_mul(b3_3))
                .wrapping_add(a2.wrapping_mul(b2_3))
                .wrapping_add(a3.wrapping_mul(b1_3)),
        );
        let c1 = reduce_u64_4p2(
            a0.wrapping_mul(b1)
                .wrapping_add(a1.wrapping_mul(b0))
                .wrapping_add(a2.wrapping_mul(b3_3))
                .wrapping_add(a3.wrapping_mul(b2_3)),
        );
        let c2 = reduce_u64_4p2(
            a0.wrapping_mul(b2)
                .wrapping_add(a1.wrapping_mul(b1))
                .wrapping_add(a2.wrapping_mul(b0))
                .wrapping_add(a3.wrapping_mul(b3_3)),
        );
        let c3 = reduce_u64_4p2(
            a0.wrapping_mul(b3)
                .wrapping_add(a1.wrapping_mul(b2))
                .wrapping_add(a2.wrapping_mul(b1))
                .wrapping_add(a3.wrapping_mul(b0)),
        );
        Self([c0, c1, c2, c3])
    }

    /// Specialized 10-mul, **4-Barrett** pure-`u64` squaring in `Kb4` (down from 7 Barretts!).
    #[inline(never)]
    pub const fn square(self) -> Self {
        let a0 = self.0[0].0 as u64;
        let a1 = self.0[1].0 as u64;
        let a2 = self.0[2].0 as u64;
        let a3 = self.0[3].0 as u64;
        let a0_2 = double_u64(a0);
        let a1_2 = double_u64(a1);
        let a2_2 = double_u64(a2);
        let a2_3 = mul_3_u64(a2);
        let a3_3 = mul_3_u64(a3);

        let c0 = reduce_u64_4p2(
            a0.wrapping_mul(a0)
                .wrapping_add(a1_2.wrapping_mul(a3_3))
                .wrapping_add(a2.wrapping_mul(a2_3)),
        );
        let c1 = reduce_u64_4p2(
            a0_2.wrapping_mul(a1)
                .wrapping_add(a2_2.wrapping_mul(a3_3)),
        );
        let c2 = reduce_u64_4p2(
            a0_2.wrapping_mul(a2)
                .wrapping_add(a1.wrapping_mul(a1))
                .wrapping_add(a3.wrapping_mul(a3_3)),
        );
        let c3 = reduce_u64_4p2(
            a0_2.wrapping_mul(a3)
                .wrapping_add(a1_2.wrapping_mul(a2)),
        );
        Self([c0, c1, c2, c3])
    }

    #[inline(always)]
    pub const fn cube(self) -> Self {
        self.square().mul(self)
    }

    /// Exact multiplicative inverse in `Kb4 = F_p[u]/(u^4 - 3)`.
    #[inline(never)]
    pub const fn inv(self) -> Option<Self> {
        // Write x = E + u*O where E = a0 + a2*v, O = a1 + a3*v (v = u^2, v^2 = 3).
        // Norm in F_{p^2}: N = E^2 - v*O^2 = (n0, n1)
        let a0 = self.0[0];
        let a1 = self.0[1];
        let a2 = self.0[2];
        let a3 = self.0[3];

        // E^2 = (a0^2 + 3*a2^2) + (2*a0*a2)*v
        let e2_0 = a0.square().add(a2.square().mul_3());
        let e2_1 = a0.mul(a2).double();
        // O^2 = (a1^2 + 3*a3^2) + (2*a1*a3)*v
        // v*O^2 = 3*(2*a1*a3) + (a1^2 + 3*a3^2)*v
        let o2_0 = a1.square().add(a3.square().mul_3());
        let o2_1 = a1.mul(a3).double();
        let n0 = e2_0.sub(o2_1.mul_3());
        let n1 = e2_1.sub(o2_0);

        // Invert N = n0 + n1*v in F_{p^2}: N^{-1} = (n0 - n1*v) / (n0^2 - 3*n1^2)
        let denom = n0.square().sub(n1.square().mul_3());
        let inv_d = match denom.inv() {
            Some(v) => v,
            None => return None,
        };
        let in0 = n0.mul(inv_d);
        let in1 = n1.neg().mul(inv_d);

        // x^{-1} = (E - u*O) * (in0 + in1*v)
        // Even part: (a0 + a2*v)*(in0 + in1*v) = (a0*in0 + 3*a2*in1) + (a0*in1 + a2*in0)*v
        let r0 = a0.mul(in0).add(a2.mul(in1).mul_3());
        let r2 = a0.mul(in1).add(a2.mul(in0));
        // Odd part: -(a1 + a3*v)*(in0 + in1*v)
        let r1 = a1.mul(in0).add(a3.mul(in1).mul_3()).neg();
        let r3 = a1.mul(in1).add(a3.mul(in0)).neg();
        Some(Self([r0, r1, r2, r3]))
    }
}

/// Zero-Barrett-inner-loop, zero-spill pointer-incrementing `F_p` inner product `sum_i a[i] * b[i]`
/// via bit-31 Solinas split (`2^31 ≡ 2^24 - 1 mod KB_P`).
/// Uses ONLY 8 live registers -> ZERO stack spills on sBPFv3! Unrolls by 8 (2 quads) to halve loop overhead!
/// Exact for ANY `n` (`n <= 508` fast path reduces ONCE at the end; larger slices chunk every 508 elements).
#[inline(never)]
pub fn dot_kb_base(a: &[Kb], b: &[Kb]) -> Kb {
    let n = a.len();
    assert!(b.len() >= n);
    #[inline(always)]
    unsafe fn dot_chunk(pa_in: *const Kb, pb_in: *const Kb, len: usize) -> Kb {
        let mut pa = pa_in;
        let mut pb = pb_in;
        let (mut lo, mut hi) = (0u64, 0u64);
        let octs = len & !7;
        let pa_oct_end = pa.add(octs);
        while pa < pa_oct_end {
            let s0 = ((*pa).0 as u64).wrapping_mul((*pb).0 as u64)
                .wrapping_add(((*pa.add(1)).0 as u64).wrapping_mul((*pb.add(1)).0 as u64))
                .wrapping_add(((*pa.add(2)).0 as u64).wrapping_mul((*pb.add(2)).0 as u64))
                .wrapping_add(((*pa.add(3)).0 as u64).wrapping_mul((*pb.add(3)).0 as u64));
            lo = lo.wrapping_add(s0 & 0x7fff_ffff);
            hi = hi.wrapping_add(s0 >> 31);
            let s1 = ((*pa.add(4)).0 as u64).wrapping_mul((*pb.add(4)).0 as u64)
                .wrapping_add(((*pa.add(5)).0 as u64).wrapping_mul((*pb.add(5)).0 as u64))
                .wrapping_add(((*pa.add(6)).0 as u64).wrapping_mul((*pb.add(6)).0 as u64))
                .wrapping_add(((*pa.add(7)).0 as u64).wrapping_mul((*pb.add(7)).0 as u64));
            lo = lo.wrapping_add(s1 & 0x7fff_ffff);
            hi = hi.wrapping_add(s1 >> 31);
            pa = pa.add(8);
            pb = pb.add(8);
        }
        let mut rem_len = len & 7;
        if rem_len >= 4 {
            let s0 = ((*pa).0 as u64).wrapping_mul((*pb).0 as u64)
                .wrapping_add(((*pa.add(1)).0 as u64).wrapping_mul((*pb.add(1)).0 as u64))
                .wrapping_add(((*pa.add(2)).0 as u64).wrapping_mul((*pb.add(2)).0 as u64))
                .wrapping_add(((*pa.add(3)).0 as u64).wrapping_mul((*pb.add(3)).0 as u64));
            lo = lo.wrapping_add(s0 & 0x7fff_ffff);
            hi = hi.wrapping_add(s0 >> 31);
            pa = pa.add(4);
            pb = pb.add(4);
            rem_len -= 4;
        }
        if rem_len != 0 {
            let mut rem = 0u64;
            let mut k = 0usize;
            while k < rem_len {
                rem = rem.wrapping_add(((*pa.add(k)).0 as u64).wrapping_mul((*pb.add(k)).0 as u64));
                k += 1;
            }
            lo = lo.wrapping_add(rem & 0x7fff_ffff);
            hi = hi.wrapping_add(rem >> 31);
        }
        reduce_solinas_split(lo, hi)
    }

    if n <= 508 {
        return unsafe { dot_chunk(a.as_ptr(), b.as_ptr(), n) };
    }
    let mut total = 0u64;
    let mut pos = 0usize;
    while pos < n {
        let len = (n - pos).min(508);
        let c = unsafe { dot_chunk(a.as_ptr().add(pos), b.as_ptr().add(pos), len) };
        total = total.wrapping_add(c.0 as u64);
        pos += len;
    }
    reduce_u38(total)
}

/// Low-spill 4-accumulator pure-`u64` Barrett `Kb4 × Kb -> Kb4` inner product (`n <= 252` fast path skips 256-fold!).
#[inline(never)]
pub fn dot_kb4_base(ws: &[Kb4], xs: &[Kb]) -> Kb4 {
    let n = ws.len();
    assert!(xs.len() >= n);
    let mut a0 = 0u64;
    let mut a1 = 0u64;
    let mut a2 = 0u64;
    let mut a3 = 0u64;
    let mut i = 0usize;
    if n <= 252 {
        while i + 4 <= n {
            unsafe {
                let x0 = xs.get_unchecked(i).0 as u64;
                let x1 = xs.get_unchecked(i + 1).0 as u64;
                let x2 = xs.get_unchecked(i + 2).0 as u64;
                let x3 = xs.get_unchecked(i + 3).0 as u64;
                let w0 = ws.get_unchecked(i).0;
                let w1 = ws.get_unchecked(i + 1).0;
                let w2 = ws.get_unchecked(i + 2).0;
                let w3 = ws.get_unchecked(i + 3).0;
                a0 = a0.wrapping_add(reduce_u64_4p2_u64(
                    (w0[0].0 as u64).wrapping_mul(x0)
                        .wrapping_add((w1[0].0 as u64).wrapping_mul(x1))
                        .wrapping_add((w2[0].0 as u64).wrapping_mul(x2))
                        .wrapping_add((w3[0].0 as u64).wrapping_mul(x3)),
                ));
                a1 = a1.wrapping_add(reduce_u64_4p2_u64(
                    (w0[1].0 as u64).wrapping_mul(x0)
                        .wrapping_add((w1[1].0 as u64).wrapping_mul(x1))
                        .wrapping_add((w2[1].0 as u64).wrapping_mul(x2))
                        .wrapping_add((w3[1].0 as u64).wrapping_mul(x3)),
                ));
                a2 = a2.wrapping_add(reduce_u64_4p2_u64(
                    (w0[2].0 as u64).wrapping_mul(x0)
                        .wrapping_add((w1[2].0 as u64).wrapping_mul(x1))
                        .wrapping_add((w2[2].0 as u64).wrapping_mul(x2))
                        .wrapping_add((w3[2].0 as u64).wrapping_mul(x3)),
                ));
                a3 = a3.wrapping_add(reduce_u64_4p2_u64(
                    (w0[3].0 as u64).wrapping_mul(x0)
                        .wrapping_add((w1[3].0 as u64).wrapping_mul(x1))
                        .wrapping_add((w2[3].0 as u64).wrapping_mul(x2))
                        .wrapping_add((w3[3].0 as u64).wrapping_mul(x3)),
                ));
            }
            i += 4;
        }
    } else {
        while i + 4 <= n {
            unsafe {
                let x0 = xs.get_unchecked(i).0 as u64;
                let x1 = xs.get_unchecked(i + 1).0 as u64;
                let x2 = xs.get_unchecked(i + 2).0 as u64;
                let x3 = xs.get_unchecked(i + 3).0 as u64;
                let w0 = ws.get_unchecked(i).0;
                let w1 = ws.get_unchecked(i + 1).0;
                let w2 = ws.get_unchecked(i + 2).0;
                let w3 = ws.get_unchecked(i + 3).0;
                a0 = a0.wrapping_add(reduce_u64_4p2_u64(
                    (w0[0].0 as u64).wrapping_mul(x0)
                        .wrapping_add((w1[0].0 as u64).wrapping_mul(x1))
                        .wrapping_add((w2[0].0 as u64).wrapping_mul(x2))
                        .wrapping_add((w3[0].0 as u64).wrapping_mul(x3)),
                ));
                a1 = a1.wrapping_add(reduce_u64_4p2_u64(
                    (w0[1].0 as u64).wrapping_mul(x0)
                        .wrapping_add((w1[1].0 as u64).wrapping_mul(x1))
                        .wrapping_add((w2[1].0 as u64).wrapping_mul(x2))
                        .wrapping_add((w3[1].0 as u64).wrapping_mul(x3)),
                ));
                a2 = a2.wrapping_add(reduce_u64_4p2_u64(
                    (w0[2].0 as u64).wrapping_mul(x0)
                        .wrapping_add((w1[2].0 as u64).wrapping_mul(x1))
                        .wrapping_add((w2[2].0 as u64).wrapping_mul(x2))
                        .wrapping_add((w3[2].0 as u64).wrapping_mul(x3)),
                ));
                a3 = a3.wrapping_add(reduce_u64_4p2_u64(
                    (w0[3].0 as u64).wrapping_mul(x0)
                        .wrapping_add((w1[3].0 as u64).wrapping_mul(x1))
                        .wrapping_add((w2[3].0 as u64).wrapping_mul(x2))
                        .wrapping_add((w3[3].0 as u64).wrapping_mul(x3)),
                ));
            }
            i += 4;
            if (i & 255) == 0 {
                a0 = reduce_u38_u64(a0);
                a1 = reduce_u38_u64(a1);
                a2 = reduce_u38_u64(a2);
                a3 = reduce_u38_u64(a3);
            }
        }
    }
    let (mut r0, mut r1, mut r2, mut r3) = (0u64, 0u64, 0u64, 0u64);
    while i < n {
        unsafe {
            let x = xs.get_unchecked(i).0 as u64;
            let w = ws.get_unchecked(i).0;
            r0 = r0.wrapping_add((w[0].0 as u64).wrapping_mul(x));
            r1 = r1.wrapping_add((w[1].0 as u64).wrapping_mul(x));
            r2 = r2.wrapping_add((w[2].0 as u64).wrapping_mul(x));
            r3 = r3.wrapping_add((w[3].0 as u64).wrapping_mul(x));
        }
        i += 1;
    }
    if r0 > 0 { a0 = a0.wrapping_add(reduce_u64_4p2_u64(r0)); }
    if r1 > 0 { a1 = a1.wrapping_add(reduce_u64_4p2_u64(r1)); }
    if r2 > 0 { a2 = a2.wrapping_add(reduce_u64_4p2_u64(r2)); }
    if r3 > 0 { a3 = a3.wrapping_add(reduce_u64_4p2_u64(r3)); }
    Kb4([reduce_u38(a0), reduce_u38(a1), reduce_u38(a2), reduce_u38(a3)])
}

/// Zero-Barrett-inner-loop, pointer-incrementing `Kb4 × Kb4 -> Kb4` inner product (`n <= 128`) via bit-31 Solinas split!
/// Executes **EXACTLY 4 Barretts TOTAL** regardless of `n` with ZERO inner-loop branches!
#[inline(never)]
pub fn dot_kb4_kb4(a: &[Kb4], b: &[Kb4]) -> Kb4 {
    let n = a.len();
    assert!(b.len() >= n && n <= 128);
    let (mut lo0, mut hi0) = (0u64, 0u64);
    let (mut lo1, mut hi1) = (0u64, 0u64);
    let (mut lo2, mut hi2) = (0u64, 0u64);
    let (mut lo3, mut hi3) = (0u64, 0u64);
    unsafe {
        let mut pa = a.as_ptr();
        let mut pb = b.as_ptr();
        let pa_end = pa.add(n);
        while pa < pa_end {
            let x = (*pa).0;
            let y = (*pb).0;
            let a0 = x[0].0 as u64;
            let a1 = x[1].0 as u64;
            let a2 = x[2].0 as u64;
            let a3 = x[3].0 as u64;
            let b0 = y[0].0 as u64;
            let b1 = y[1].0 as u64;
            let b2 = y[2].0 as u64;
            let b3 = y[3].0 as u64;
            let b1_3 = mul_3_u64(b1);
            let b2_3 = mul_3_u64(b2);
            let b3_3 = mul_3_u64(b3);
            let s0 = a0.wrapping_mul(b0)
                .wrapping_add(a1.wrapping_mul(b3_3))
                .wrapping_add(a2.wrapping_mul(b2_3))
                .wrapping_add(a3.wrapping_mul(b1_3));
            lo0 = lo0.wrapping_add(s0 & 0x7fff_ffff);
            hi0 = hi0.wrapping_add(s0 >> 31);
            let s1 = a0.wrapping_mul(b1)
                .wrapping_add(a1.wrapping_mul(b0))
                .wrapping_add(a2.wrapping_mul(b3_3))
                .wrapping_add(a3.wrapping_mul(b2_3));
            lo1 = lo1.wrapping_add(s1 & 0x7fff_ffff);
            hi1 = hi1.wrapping_add(s1 >> 31);
            let s2 = a0.wrapping_mul(b2)
                .wrapping_add(a1.wrapping_mul(b1))
                .wrapping_add(a2.wrapping_mul(b0))
                .wrapping_add(a3.wrapping_mul(b3_3));
            lo2 = lo2.wrapping_add(s2 & 0x7fff_ffff);
            hi2 = hi2.wrapping_add(s2 >> 31);
            let s3 = a0.wrapping_mul(b3)
                .wrapping_add(a1.wrapping_mul(b2))
                .wrapping_add(a2.wrapping_mul(b1))
                .wrapping_add(a3.wrapping_mul(b0));
            lo3 = lo3.wrapping_add(s3 & 0x7fff_ffff);
            hi3 = hi3.wrapping_add(s3 >> 31);
            pa = pa.add(1);
            pb = pb.add(1);
        }
    }
    Kb4([
        reduce_solinas_split(lo0, hi0),
        reduce_solinas_split(lo1, hi1),
        reduce_solinas_split(lo2, hi2),
        reduce_solinas_split(lo3, hi3),
    ])
}

/// Checked number of packed bytes for `n` canonical 31-bit KoalaBear elements (`ceil(31*n / 8)`).
#[inline(always)]
pub const fn checked_packed31_len(n: usize) -> Option<usize> {
    match n.checked_mul(31) {
        Some(bits) => match bits.checked_add(7) {
            Some(x) => Some(x / 8),
            None => None,
        },
        None => None,
    }
}

/// Exact number of packed bytes for `n` canonical 31-bit KoalaBear elements (`ceil(31*n / 8)`).
#[inline(always)]
pub const fn packed31_len(n: usize) -> usize {
    match checked_packed31_len(n) {
        Some(v) => v,
        None => panic!("packed31_len overflow"),
    }
}

/// Pack `src.len()` canonical KoalaBear elements into `packed31_len(src.len())` bytes (little-endian bitstream).
#[cfg(feature = "std")]
pub fn pack_kb31(src: &[Kb], out: &mut std::vec::Vec<u8>) {
    let mut bit_buf: u64 = 0;
    let mut bits: u32 = 0;
    for &x in src {
        assert!(x.0 < KB_P, "non-canonical Kb element in pack_kb31");
        bit_buf |= (x.0 as u64) << bits;
        bits += 31;
        while bits >= 8 {
            out.push((bit_buf & 0xff) as u8);
            bit_buf >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        out.push((bit_buf & 0xff) as u8);
    }
}

/// Fast block-unrolled unpack of `count` canonical KoalaBear elements (`8` elems / `31` bytes per iteration!).
#[inline(never)]
pub fn unpack_kb31(src: &[u8], count: usize, dst: &mut [Kb]) -> Result<(), u32> {
    let need = checked_packed31_len(count).ok_or(8101u32)?;
    if src.len() != need || dst.len() < count {
        return Err(8101);
    }
    let mut idx = 0usize;
    let mut pos = 0usize;
    while idx + 8 <= count {
        let b = &src[pos..pos + 31];
        let w0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let w1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        let w2 = u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]);
        let w3 = u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], 0]);
        let v0 = (w0 & 0x7fff_ffff) as u32;
        let v1 = ((w0 >> 31) & 0x7fff_ffff) as u32;
        let v2 = (((w0 >> 62) | (w1 << 2)) & 0x7fff_ffff) as u32;
        let v3 = ((w1 >> 29) & 0x7fff_ffff) as u32;
        let v4 = (((w1 >> 60) | (w2 << 4)) & 0x7fff_ffff) as u32;
        let v5 = ((w2 >> 27) & 0x7fff_ffff) as u32;
        let v6 = (((w2 >> 58) | (w3 << 6)) & 0x7fff_ffff) as u32;
        let v7 = ((w3 >> 25) & 0x7fff_ffff) as u32;
        if v0 >= KB_P || v1 >= KB_P || v2 >= KB_P || v3 >= KB_P
            || v4 >= KB_P || v5 >= KB_P || v6 >= KB_P || v7 >= KB_P
        {
            return Err(8102);
        }
        dst[idx] = Kb(v0);
        dst[idx + 1] = Kb(v1);
        dst[idx + 2] = Kb(v2);
        dst[idx + 3] = Kb(v3);
        dst[idx + 4] = Kb(v4);
        dst[idx + 5] = Kb(v5);
        dst[idx + 6] = Kb(v6);
        dst[idx + 7] = Kb(v7);
        idx += 8;
        pos += 31;
    }
    let mut bit_buf: u64 = 0;
    let mut bits: u32 = 0;
    while idx < count {
        while bits < 31 {
            bit_buf |= (src[pos] as u64) << bits;
            pos += 1;
            bits += 8;
        }
        let v = (bit_buf & 0x7fff_ffff) as u32;
        if v >= KB_P {
            return Err(8102);
        }
        dst[idx] = Kb(v);
        bit_buf >>= 31;
        bits -= 31;
        idx += 1;
    }
    if bit_buf != 0 || pos != need {
        return Err(8103); // non-zero trailing padding bits rejected strictly!
    }
    Ok(())
}

#[cfg(feature = "std")]
pub fn pack_kb4(src: &[Kb4], out: &mut std::vec::Vec<u8>) {
    let mut flat = std::vec::Vec::with_capacity(src.len() * 4);
    for x in src {
        flat.extend_from_slice(&x.0);
    }
    pack_kb31(&flat, out);
}

#[inline(never)]
pub fn unpack_kb4(src: &[u8], count: usize, dst: &mut [Kb4]) -> Result<(), u32> {
    let elems = count.checked_mul(4).ok_or(8101u32)?;
    let need = checked_packed31_len(elems).ok_or(8101u32)?;
    if src.len() != need || dst.len() < count {
        return Err(8101);
    }
    let mut idx = 0usize;
    let mut pos = 0usize;
    while idx + 2 <= count {
        let b = &src[pos..pos + 31];
        let w0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let w1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        let w2 = u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]);
        let w3 = u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], 0]);
        let v0 = (w0 & 0x7fff_ffff) as u32;
        let v1 = ((w0 >> 31) & 0x7fff_ffff) as u32;
        let v2 = (((w0 >> 62) | (w1 << 2)) & 0x7fff_ffff) as u32;
        let v3 = ((w1 >> 29) & 0x7fff_ffff) as u32;
        let v4 = (((w1 >> 60) | (w2 << 4)) & 0x7fff_ffff) as u32;
        let v5 = ((w2 >> 27) & 0x7fff_ffff) as u32;
        let v6 = (((w2 >> 58) | (w3 << 6)) & 0x7fff_ffff) as u32;
        let v7 = ((w3 >> 25) & 0x7fff_ffff) as u32;
        if v0 >= KB_P || v1 >= KB_P || v2 >= KB_P || v3 >= KB_P
            || v4 >= KB_P || v5 >= KB_P || v6 >= KB_P || v7 >= KB_P
        {
            return Err(8102);
        }
        dst[idx] = Kb4([Kb(v0), Kb(v1), Kb(v2), Kb(v3)]);
        dst[idx + 1] = Kb4([Kb(v4), Kb(v5), Kb(v6), Kb(v7)]);
        idx += 2;
        pos += 31;
    }
    let mut bit_buf: u64 = 0;
    let mut bits: u32 = 0;
    while idx < count {
        let mut limbs = [Kb::ZERO; 4];
        for l in 0..4 {
            while bits < 31 {
                bit_buf |= (src[pos] as u64) << bits;
                pos += 1;
                bits += 8;
            }
            let v = (bit_buf & 0x7fff_ffff) as u32;
            if v >= KB_P {
                return Err(8102);
            }
            limbs[l] = Kb(v);
            bit_buf >>= 31;
            bits -= 31;
        }
        dst[idx] = Kb4(limbs);
        idx += 1;
    }
    if bit_buf != 0 || pos != need {
        return Err(8103);
    }
    Ok(())
}

/// Convert ANY `u64` amount (`0 ..= u64::MAX`) into three KoalaBear limbs `(v0, v1, v2)`:
/// `v0 = v & (2^22 - 1)`, `v1 = (v >> 22) & (2^22 - 1)`, `v2 = v >> 44` (`< 2^20`).
#[inline(always)]
pub const fn amount_to_limbs(v: u64) -> (Kb, Kb, Kb) {
    let v0 = (v & 0x003f_ffff) as u32;
    let v1 = ((v >> 22) & 0x003f_ffff) as u32;
    let v2 = (v >> 44) as u32;
    (Kb(v0), Kb(v1), Kb(v2))
}

/// Decompose ANY `u64` amount into exact 32 base-4 digits (`q[i] ∈ {0, 1, 2, 3}`, LSB-first:
/// `q[0..11]` = `v0`, `q[11..22]` = `v1`, `q[22..32]` = `v2`).
#[inline]
pub const fn amount_to_32_quats(v: u64) -> [Kb; 32] {
    let mut out = [Kb::ZERO; 32];
    let mut x = v;
    let mut i = 0;
    while i < 32 {
        out[i] = Kb((x & 3) as u32);
        x >>= 2;
        i += 1;
    }
    out
}

/// Canonical 32-byte digest (`8` KoalaBear limbs = `248` bits, LE `[u32; 8]`).
pub type Digest = [Kb; 8];

#[inline]
pub fn digest_to_bytes(d: &Digest) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..(i + 1) * 4].copy_from_slice(&d[i].0.to_le_bytes());
    }
    out
}

#[inline]
pub fn digest_from_bytes(b: &[u8]) -> Result<Digest, u32> {
    if b.len() != 32 {
        return Err(8105);
    }
    let mut out = [Kb::ZERO; 8];
    for i in 0..8 {
        let v = u32::from_le_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
        out[i] = Kb::from_canonical(v).ok_or(8102u32)?;
    }
    Ok(out)
}
