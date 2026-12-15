//! Host & `wasm32` prover helpers (`HostSha256` + radix-2 `ntt_kb`, `#[cfg(feature = "prover")]`).

use crate::field::Kb;
use crate::merkle::Hash256;

/// Host/WASM SHA-256 hasher implementing `Hash256` (matches Solana `sol_sha256` bit-for-bit).
#[derive(Clone, Copy, Default)]
pub struct HostSha256;

impl Hash256 for HostSha256 {
    fn hash_slices(&self, slices: &[&[u8]]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for s in slices {
            h.update(s);
        }
        let out = h.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        arr
    }
}

fn bit_reverse_permute<T>(a: &mut [T]) {
    let n = a.len();
    let log_n = n.trailing_zeros() as usize;
    for i in 0..n {
        let rev = i.reverse_bits() >> (usize::BITS as usize - log_n);
        if i < rev {
            a.swap(i, rev);
        }
    }
}

pub fn ntt_kb(a: &mut [Kb], inv: bool) {
    let n = a.len();
    assert!(n.is_power_of_two());
    if n <= 1 {
        return;
    }
    bit_reverse_permute(a);
    let mut len = 2usize;
    let mut step_log = 1usize;
    while len <= n {
        let mut w_len = Kb::two_adic_root(step_log);
        if inv {
            w_len = w_len.inv();
        }
        let half = len >> 1;
        for start in (0..n).step_by(len) {
            let mut w = Kb::ONE;
            for j in 0..half {
                let u = a[start + j];
                let v = a[start + j + half].mul(w);
                a[start + j] = u.add(v);
                a[start + j + half] = u.sub(v);
                w = w.mul(w_len);
            }
        }
        len <<= 1;
        step_log += 1;
    }
    if inv {
        let n_inv = Kb::new(n as u32).inv();
        for x in a.iter_mut() {
            *x = x.mul(n_inv);
        }
    }
}
