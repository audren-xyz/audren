//! `#![no_std]` Variable-Degree Gruen-eq & Standard Libra-ZK Sumcheck Engine over KoalaBear `Kb4`.
//!
//! Supports arbitrary per-round degrees `d in 2..=7` with ZERO verifier inversions so Libra §4.2
//! vanishing layer masks (`x_0(1-x_0) * delta`) only raise degree on masked round-0/round-1
//! variables while keeping all remaining rounds compact (`deg = 2, 3, or 4`).

#![allow(clippy::needless_range_loop)]

use crate::transcript::SwTranscript;
use crate::field::{Kb, Kb4, Kb4Const, KB_INV2};
use crate::merkle::Hash256;

pub const MAX_SC_DEG: usize = 7;

/// Evaluate multilinear `eq(r, x) = prod_i (r_i * x_i + (1 - r_i) * (1 - x_i))`.
#[inline(always)]
pub fn eq_eval_kb4(r: &[Kb4], x: &[Kb4]) -> Kb4 {
    let mut acc = Kb4::ONE;
    for i in 0..r.len() {
        let rx = r[i].mul(x[i]);
        let one_m_r = Kb4::ONE.sub(r[i]);
        let one_m_x = Kb4::ONE.sub(x[i]);
        acc = acc.mul(rx.add(one_m_r.mul(one_m_x)));
    }
    acc
}

/// Compute full `eq(r, b)` table of size `2^v` into `out` (zero-heap, zero inner bounds checks, LSB = `r[0]`).
#[inline(never)]
pub fn eval_eq_table_kb4(r: &[Kb4], out: &mut [Kb4]) {
    let v = r.len();
    out[0] = Kb4::ONE;
    for k in 0..v {
        let rk = Kb4Const::new(r[k]);
        let half = 1usize << k;
        let (lo_s, rest) = out.split_at_mut(half);
        let hi_s = &mut rest[..half];
        for (lo, hi_slot) in lo_s.iter_mut().zip(hi_s.iter_mut()) {
            let prev = *lo;
            let hi = rk.mul(prev);
            *lo = prev.sub(hi);
            *hi_slot = hi;
        }
    }
}

/// Compute base-field `eq(r, b)` table of size `2^v` over `Kb` (pure `u64` single-limb ops, zero spills!).
#[inline(never)]
pub fn eval_eq_table_kb(r: &[Kb], out: &mut [Kb]) {
    let p64 = crate::field::KB_P64;
    let v = r.len();
    out[0] = Kb::ONE;
    for k in 0..v {
        let rk = r[k].0 as u64;
        let half = 1usize << k;
        let (lo_s, rest) = out.split_at_mut(half);
        let hi_s = &mut rest[..half];
        for (lo, hi_slot) in lo_s.iter_mut().zip(hi_s.iter_mut()) {
            let prev = lo.0 as u64;
            let hi = (prev * rk) % p64;
            let l = (prev + p64 - hi) % p64;
            *lo = Kb(l as u32);
            *hi_slot = Kb(hi as u32);
        }
    }
}

/// Exact number of `Kb4` coefficients in a variable-degree separable Libra mask:
/// `G(x) = a_0 + sum_{k<v} sum_{d=1..=degs[k]} a_{k,d} * x_k^d`.
pub const fn libra_mask_len(degs: &[usize]) -> usize {
    let mut n = 1usize;
    let mut k = 0;
    while k < degs.len() {
        n += degs[k];
        k += 1;
    }
    n
}

/// Separable Libra ZK mask weights for per-variable degree schedule `degs`:
/// `w_out[0] = 1`, followed by `x_k^1, ..., x_k^{degs[k]}` for each `k`.
#[inline(never)]
pub fn libra_mask_weights_var(x: &[Kb4], degs: &[usize], w_out: &mut [Kb4]) -> usize {
    w_out[0] = Kb4::ONE;
    let mut pos = 1usize;
    for k in 0..x.len() {
        let d_max = degs[k];
        let xk = Kb4Const::new(x[k]);
        let mut xp = x[k];
        for d in 0..d_max {
            w_out[pos] = xp;
            pos += 1;
            if d + 1 < d_max {
                xp = xk.mul(xp);
            }
        }
    }
    pos
}

/// Verify a `v`-round **Gruen-eq** variable-degree (`degs[k] in 2..=7`) sumcheck with Libra ZK masking (ZERO inversions!):
/// Proves `sum_{b in {0,1}^v} eq(r_eq, b) * (F(b) + C_const + rho * G(b)) == claim + rho * h_mask`.
#[inline(never)]
pub fn verify_gruen_zk_sumcheck_var<H: Hash256>(
    r_eq: &[Kb4],
    degs: &[usize],
    claim: Kb4,
    proof: &[u8],
    off: &mut usize,
    fs: &mut SwTranscript<H>,
    ch_out: &mut [Kb4],
) -> Option<(Kb4, Kb4)> {
    let v = r_eq.len();
    if v != degs.len() || v > ch_out.len() || *off + 16 > proof.len() {
        return None;
    }
    let h_raw = &proof[*off..*off + 16];
    let h_mask = Kb4::from_bytes(h_raw)?;
    *off += 16;
    fs.absorb_kb4_raw(b"sc_hm", h_raw);
    let rho = fs.squeeze_kb4();

    let mut cur_claim = rho.mul_add(h_mask, claim);
    for k in 0..v {
        let deg = degs[k];
        if deg == 0 || deg > MAX_SC_DEG || *off + deg * 16 > proof.len() {
            return None;
        }
        let raw_start = *off;
        let mut cs = [Kb4::ZERO; MAX_SC_DEG];
        let mut sum_hi = Kb4::ZERO;
        for d in 0..deg {
            cs[d] = Kb4::from_bytes(&proof[*off..*off + 16])?;
            *off += 16;
            sum_hi = sum_hi.add(cs[d]);
        }
        fs.absorb_kb4_raw(b"sc_rg", &proof[raw_start..*off]);
        let ch = fs.squeeze_kb4();
        ch_out[k] = ch;

        // (1 - r_k)*c_0 + r_k*(c_0 + sum_hi) == cur_claim => c_0 = cur_claim - r_k * sum_hi
        let c0 = cur_claim.sub(r_eq[k].mul(sum_hi));
        let chc = Kb4Const::new(ch);
        let mut acc = cs[deg - 1];
        let mut d = deg - 1;
        while d > 0 {
            d -= 1;
            acc = chc.mul_add(acc, cs[d]);
        }
        cur_claim = chc.mul_add(acc, c0);
    }
    Some((rho, cur_claim))
}

/// Verify a `v`-round **standard** variable-degree (`degs[k] in 2..=7`) sumcheck with Libra ZK masking (ZERO inversions!):
/// Proves `sum_{b in {0,1}^v} (P(b) + rho * G(b)) == claim + rho * h_mask`.
#[inline(never)]
pub fn verify_std_zk_sumcheck_var<H: Hash256>(
    degs: &[usize],
    claim: Kb4,
    proof: &[u8],
    off: &mut usize,
    fs: &mut SwTranscript<H>,
    ch_out: &mut [Kb4],
) -> Option<(Kb4, Kb4)> {
    let v = degs.len();
    if v > ch_out.len() || *off + 16 > proof.len() {
        return None;
    }
    let h_raw = &proof[*off..*off + 16];
    let h_mask = Kb4::from_bytes(h_raw)?;
    *off += 16;
    fs.absorb_kb4_raw(b"sc_hm", h_raw);
    let rho = fs.squeeze_kb4();

    let inv2 = Kb(KB_INV2);
    let mut cur_claim = rho.mul_add(h_mask, claim);
    for k in 0..v {
        let deg = degs[k];
        if deg == 0 || deg > MAX_SC_DEG || *off + deg * 16 > proof.len() {
            return None;
        }
        let raw_start = *off;
        let mut cs = [Kb4::ZERO; MAX_SC_DEG];
        let mut sum_hi = Kb4::ZERO;
        for d in 0..deg {
            cs[d] = Kb4::from_bytes(&proof[*off..*off + 16])?;
            *off += 16;
            sum_hi = sum_hi.add(cs[d]);
        }
        fs.absorb_kb4_raw(b"sc_rs", &proof[raw_start..*off]);
        let ch = fs.squeeze_kb4();
        ch_out[k] = ch;

        // 2*c_0 + sum_hi == cur_claim
        let c0 = cur_claim.sub(sum_hi).scale(inv2);
        let chc = Kb4Const::new(ch);
        let mut acc = cs[deg - 1];
        let mut d = deg - 1;
        while d > 0 {
            d -= 1;
            acc = chc.mul_add(acc, cs[d]);
        }
        cur_claim = chc.mul_add(acc, c0);
    }
    Some((rho, cur_claim))
}

#[cfg(feature = "prover")]
pub mod prover {
    extern crate alloc;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{eval_eq_table_kb4, libra_mask_len, libra_mask_weights_var, MAX_SC_DEG};
    use crate::transcript::{SwCsprng, SwTranscript};
    use crate::field::{Kb, Kb4};
    use crate::merkle::Hash256;

    #[derive(Clone)]
    pub struct LibraMaskVar {
        pub degs: Vec<usize>,
        pub coeffs: Vec<Kb4>,
    }

    impl LibraMaskVar {
        pub fn sample<H: Hash256>(degs: &[usize], rng: &mut SwCsprng<H>) -> Self {
            let n = libra_mask_len(degs);
            let mut coeffs = Vec::with_capacity(n);
            for _ in 0..n {
                coeffs.push(rng.next_kb4());
            }
            Self { degs: degs.to_vec(), coeffs }
        }

        /// Exact `sum_{b in {0,1}^v} eq(r_eq, b) * G(b) = a_0 + sum_{k<v} r_k * (sum_{d=1..=degs[k]} a_{k,d})`.
        pub fn eval_sum_eq(&self, r_eq: &[Kb4]) -> Kb4 {
            let mut acc = self.coeffs[0];
            let mut pos = 1usize;
            for k in 0..self.degs.len() {
                let mut s = Kb4::ZERO;
                for _ in 0..self.degs[k] {
                    s = s.add(self.coeffs[pos]);
                    pos += 1;
                }
                acc = r_eq[k].mul_add(s, acc);
            }
            acc
        }

        /// Exact `sum_{b in {0,1}^v} G(b) = 2^v * a_0 + 2^{v-1} * sum_{k<v} sum_{d=1..=degs[k]} a_{k,d}`.
        pub fn eval_sum_std(&self) -> Kb4 {
            let v = self.degs.len();
            let pow_v = Kb(1u32 << v);
            let pow_vm1 = Kb(1u32 << (v - 1));
            let mut acc = self.coeffs[0].scale(pow_v);
            let mut pos = 1usize;
            for k in 0..v {
                let mut s = Kb4::ZERO;
                for _ in 0..self.degs[k] {
                    s = s.add(self.coeffs[pos]);
                    pos += 1;
                }
                acc = acc.add(s.scale(pow_vm1));
            }
            acc
        }

        pub fn eval_at(&self, x: &[Kb4]) -> Kb4 {
            let mut w = vec![Kb4::ZERO; self.coeffs.len()];
            libra_mask_weights_var(x, &self.degs, &mut w);
            let mut acc = Kb4::ZERO;
            for i in 0..w.len() {
                acc = w[i].mul_add(self.coeffs[i], acc);
            }
            acc
        }
    }

    /// Exact Newton divided-difference interpolation of `y[0..=deg]` at `x = 0, 1, ..., deg`
    /// returning monomial coefficients `[c_1, c_2, ..., c_deg]` (valid for any `deg in 1..=MAX_SC_DEG`!).
    pub fn interp_monomial_hi(y: &[Kb4], deg: usize) -> [Kb4; MAX_SC_DEG] {
        debug_assert!(deg >= 1 && deg <= MAX_SC_DEG && y.len() >= deg + 1);
        let mut dd = [Kb4::ZERO; MAX_SC_DEG + 1];
        for i in 0..=deg {
            dd[i] = y[i];
        }
        // Divided differences in-place: dd[k] = f[0, 1, ..., k]
        for k in 1..=deg {
            let inv_k = Kb(k as u32).inv();
            let mut i = deg;
            while i >= k {
                dd[i] = dd[i].sub(dd[i - 1]).scale(inv_k);
                i -= 1;
            }
        }
        // Convert Newton basis `sum_{k=0..=deg} dd[k] * prod_{j=0..k-1}(X - j)` to monomial `c[0..=deg]`
        let mut c = [Kb4::ZERO; MAX_SC_DEG + 1];
        let mut basis = [Kb4::ZERO; MAX_SC_DEG + 1];
        basis[0] = Kb4::ONE;
        for k in 0..=deg {
            for m in 0..=k {
                c[m] = c[m].add(dd[k].mul(basis[m]));
            }
            if k < deg {
                // Multiply basis by (X - k)
                let neg_k = Kb(k as u32).neg();
                let mut m = k + 1;
                while m > 0 {
                    basis[m] = basis[m - 1].add(basis[m].scale(neg_k));
                    m -= 1;
                }
                basis[0] = basis[0].scale(neg_k);
            }
        }
        let mut out = [Kb4::ZERO; MAX_SC_DEG];
        for d in 0..deg {
            out[d] = c[d + 1];
        }
        out
    }

    /// Prove a `v`-round **Gruen-eq** variable-degree ZK sumcheck:
    /// `sum_{b in {0,1}^v} eq(r_eq, b) * (F(b) + c_const + rho * G(b)) == claim + rho * h_mask`.
    /// `round_eval_fn(k, ch_so_far, eval_x)` returns `sum_{tail} eq(r_eq[k+1..], tail) * F(ch_so_far, eval_x, tail)`
    /// for `eval_x in 0..=degs[k]`.
    pub fn prove_gruen_zk_sumcheck_var<H, EvalF>(
        r_eq: &[Kb4],
        degs: &[usize],
        c_const: Kb4,
        mask: &LibraMaskVar,
        out: &mut Vec<u8>,
        fs: &mut SwTranscript<H>,
        mut round_eval_fn: EvalF,
    ) -> (Kb4, Vec<Kb4>)
    where
        H: Hash256,
        EvalF: FnMut(usize, &[Kb4], usize, &[Kb4]) -> Kb4,
    {
        let v = r_eq.len();
        assert_eq!(degs.len(), v);
        let h_mask = mask.eval_sum_eq(r_eq);
        out.extend_from_slice(&h_mask.to_le_bytes());
        fs.absorb_kb4(b"sc_hm", &[h_mask]);
        let rho = fs.squeeze_kb4();

        let mut ch = Vec::with_capacity(v);
        let mut mask_prefix = mask.coeffs[0];
        let mut mask_pos = 1usize;

        for k in 0..v {
            let deg = degs[k];
            let rem = v - 1 - k;
            let mut eq_tail = vec![Kb4::ZERO; 1usize << rem];
            eval_eq_table_kb4(&r_eq[k + 1..], &mut eq_tail);

            let mut mask_tail_sum = Kb4::ZERO;
            let mut tp = mask_pos + deg;
            for j in (k + 1)..v {
                let mut sj = Kb4::ZERO;
                for _ in 0..degs[j] {
                    sj = sj.add(mask.coeffs[tp]);
                    tp += 1;
                }
                mask_tail_sum = r_eq[j].mul_add(sj, mask_tail_sum);
            }

            let mut ys = [Kb4::ZERO; MAX_SC_DEG + 1];
            for e in 0..=deg {
                let f_val = round_eval_fn(k, &ch, e, &eq_tail);
                // Add c_const (sum_{tail} eq_tail = 1 -> contributes c_const for every eval point e!)
                let mut g_val = mask_prefix.add(mask_tail_sum);
                if e > 0 {
                    let ek = Kb(e as u32);
                    let mut ep = ek;
                    for d in 0..deg {
                        g_val = g_val.add(mask.coeffs[mask_pos + d].scale(ep));
                        if d + 1 < deg {
                            ep = ep.mul(ek);
                        }
                    }
                }
                ys[e] = f_val.add(c_const).add(rho.mul(g_val));
            }
            let cs = interp_monomial_hi(&ys[..=deg], deg);
            for d in 0..deg {
                out.extend_from_slice(&cs[d].to_le_bytes());
            }
            fs.absorb_kb4(b"sc_rg", &cs[..deg]);
            let rk = fs.squeeze_kb4();
            ch.push(rk);

            let mut rp = rk;
            for d in 0..deg {
                mask_prefix = rp.mul_add(mask.coeffs[mask_pos + d], mask_prefix);
                if d + 1 < deg {
                    rp = rp.mul(rk);
                }
            }
            mask_pos += deg;
        }
        (rho, ch)
    }

    /// Prove a `v`-round **standard** variable-degree ZK sumcheck:
    /// `sum_{b in {0,1}^v} (P(b) + c_const + rho * G(b)) == claim + rho * h_mask`.
    pub fn prove_std_zk_sumcheck_var<H, EvalF>(
        degs: &[usize],
        c_const: Kb4,
        mask: &LibraMaskVar,
        out: &mut Vec<u8>,
        fs: &mut SwTranscript<H>,
        mut round_eval_fn: EvalF,
    ) -> (Kb4, Vec<Kb4>)
    where
        H: Hash256,
        EvalF: FnMut(usize, &[Kb4], usize) -> Kb4,
    {
        let v = degs.len();
        let h_mask = mask.eval_sum_std();
        out.extend_from_slice(&h_mask.to_le_bytes());
        fs.absorb_kb4(b"sc_hm", &[h_mask]);
        let rho = fs.squeeze_kb4();

        let mut ch = Vec::with_capacity(v);
        let mut mask_prefix = mask.coeffs[0];
        let mut mask_pos = 1usize;

        for k in 0..v {
            let deg = degs[k];
            let rem = v - 1 - k;
            let pow_rem = Kb(1u32 << rem);
            let pow_rem_m1 = if rem > 0 { Kb(1u32 << (rem - 1)) } else { Kb::ZERO };
            let c_scaled = c_const.scale(pow_rem);

            let mut mask_tail_sum = Kb4::ZERO;
            let mut tp = mask_pos + deg;
            for j in (k + 1)..v {
                let mut sj = Kb4::ZERO;
                for _ in 0..degs[j] {
                    sj = sj.add(mask.coeffs[tp]);
                    tp += 1;
                }
                mask_tail_sum = mask_tail_sum.add(sj.scale(pow_rem_m1));
            }

            let mut ys = [Kb4::ZERO; MAX_SC_DEG + 1];
            for e in 0..=deg {
                let p_val = round_eval_fn(k, &ch, e);
                let mut g_at_e = mask_prefix;
                if e > 0 {
                    let ek = Kb(e as u32);
                    let mut ep = ek;
                    for d in 0..deg {
                        g_at_e = g_at_e.add(mask.coeffs[mask_pos + d].scale(ep));
                        if d + 1 < deg {
                            ep = ep.mul(ek);
                        }
                    }
                }
                let g_val = g_at_e.scale(pow_rem).add(mask_tail_sum);
                ys[e] = p_val.add(c_scaled).add(rho.mul(g_val));
            }
            let cs = interp_monomial_hi(&ys[..=deg], deg);
            for d in 0..deg {
                out.extend_from_slice(&cs[d].to_le_bytes());
            }
            fs.absorb_kb4(b"sc_rs", &cs[..deg]);
            let rk = fs.squeeze_kb4();
            ch.push(rk);

            let mut rp = rk;
            for d in 0..deg {
                mask_prefix = rp.mul_add(mask.coeffs[mask_pos + d], mask_prefix);
                if d + 1 < deg {
                    rp = rp.mul(rk);
                }
            }
            mask_pos += deg;
        }
        (rho, ch)
    }
}
