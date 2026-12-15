//! `#![no_std]` Versioned Parameter-Bound Fiat-Shamir Transcript & OS-Seeded SHA-256 CSPRNG
//! for Audren SmallWood+GKR (`sol_sha256` on sBPFv3; `HostSha256` on host/WASM).

#![allow(clippy::needless_range_loop)]

use crate::field::{Kb, Kb4, KB_P};
use crate::merkle::Hash256;

#[derive(Clone, Copy)]
pub struct SwTranscript<H: Hash256> {
    hasher: H,
    state: [u8; 32],
    counter: u32,
}

impl<H: Hash256> SwTranscript<H> {
    pub fn new(hasher: H, domain: &[u8]) -> Self {
        let state = hasher.hash_slices(&[b"AUDREN-SW-GKR-v1|", domain]);
        Self { hasher, state, counter: 0 }
    }

    #[inline(never)]
    pub fn absorb(&mut self, tag: &[u8], data: &[u8]) {
        self.state = self.hasher.hash_slices(&[b"A", &self.state, tag, data]);
        self.counter = 0;
    }

    #[inline(never)]
    pub fn absorb_kb4(&mut self, tag: &[u8], vals: &[Kb4]) {
        let mut buf = [0u8; 256];
        let mut off = 0usize;
        while off < vals.len() {
            let chunk = core::cmp::min(16, vals.len() - off);
            for i in 0..chunk {
                buf[i * 16..(i + 1) * 16].copy_from_slice(&vals[off + i].to_le_bytes());
            }
            self.state = self.hasher.hash_slices(&[b"E", &self.state, tag, &buf[..chunk * 16]]);
            off += chunk;
        }
        self.counter = 0;
    }

    /// Zero-copy transcript absorption of ALREADY-canonicalized `Kb4` little-endian bytes (`len == 16 * count`).
    /// Produces the exact bit-for-bit identical digest as `absorb_kb4(tag, vals)` without stack re-serialization!
    #[inline(never)]
    pub fn absorb_kb4_raw(&mut self, tag: &[u8], raw_bytes: &[u8]) {
        let mut off = 0usize;
        while off < raw_bytes.len() {
            let chunk = core::cmp::min(256, raw_bytes.len() - off);
            self.state = self.hasher.hash_slices(&[b"E", &self.state, tag, &raw_bytes[off..off + chunk]]);
            off += chunk;
        }
        self.counter = 0;
    }

    #[inline(never)]
    pub fn squeeze_bytes(&mut self) -> [u8; 32] {
        let ctr = self.counter.to_le_bytes();
        self.counter = self.counter.wrapping_add(1);
        self.hasher.hash_slices(&[b"S", &self.state, &ctr])
    }

    #[inline(never)]
    pub fn squeeze_kb4(&mut self) -> Kb4 {
        let mut out = [Kb::ZERO; 4];
        let mut filled = 0usize;
        while filled < 4 {
            let bytes = self.squeeze_bytes();
            let mut off = 0usize;
            while off + 4 <= 32 && filled < 4 {
                let v = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]) & 0x7FFF_FFFF;
                if v < KB_P {
                    out[filled] = Kb(v);
                    filled += 1;
                }
                off += 4;
            }
        }
        Kb4(out)
    }

    /// Squeeze 8 independent uniform `Kb` challenges (93.8% complete in a SINGLE `sol_sha256`!).
    #[inline(never)]
    pub fn squeeze_kb8(&mut self) -> [Kb; 8] {
        let mut out = [Kb::ZERO; 8];
        let mut filled = 0usize;
        while filled < 8 {
            let bytes = self.squeeze_bytes();
            let mut off = 0usize;
            while off + 4 <= 32 && filled < 8 {
                let v = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]) & 0x7FFF_FFFF;
                if v < KB_P {
                    out[filled] = Kb(v);
                    filled += 1;
                }
                off += 4;
            }
        }
        out
    }

    #[inline(never)]
    pub fn verify_pow(&mut self, nonce: u64, pow_bits: u32) -> bool {
        let nb = nonce.to_le_bytes();
        let digest = self.hasher.hash_slices(&[b"POW", &self.state, &nb]);
        self.absorb(b"pow_nonce", &nb);
        if pow_bits == 0 {
            return true;
        }
        let val = u64::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3],
            digest[4], digest[5], digest[6], digest[7],
        ]);
        val.leading_zeros() >= pow_bits
    }

    pub fn state(&self) -> [u8; 32] {
        self.state
    }

    #[inline(never)]
    pub fn sample_distinct_sorted_queries(&mut self, n: u32, q: usize, out: &mut [u32]) -> bool {
        if q == 0 || q > out.len() || (q as u32) > n || !n.is_power_of_two() {
            return false;
        }
        let mask = n - 1;
        let mut count = 0usize;
        while count < q {
            let bytes = self.squeeze_bytes();
            let mut off = 0usize;
            while off + 4 <= 32 && count < q {
                let idx = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]) & mask;
                off += 4;
                let mut dup = false;
                for j in 0..count {
                    if out[j] == idx {
                        dup = true;
                        break;
                    }
                }
                if !dup {
                    out[count] = idx;
                    count += 1;
                }
            }
        }
        for i in 1..q {
            let key = out[i];
            let mut j = i;
            while j > 0 && out[j - 1] > key {
                out[j] = out[j - 1];
                j -= 1;
            }
            out[j] = key;
        }
        true
    }
}

/// Cryptographic SHA-256 CTR PRNG seeded from 256-bit OS entropy (`OsRng` / `crypto.randomBytes(32)`).
#[cfg(feature = "prover")]
pub struct SwCsprng<H: Hash256> {
    hasher: H,
    seed: [u8; 32],
    counter: u64,
    buf: [u8; 32],
    pos: usize,
}

#[cfg(feature = "prover")]
impl<H: Hash256> SwCsprng<H> {
    pub fn from_seed(hasher: H, seed: [u8; 32]) -> Self {
        Self { hasher, seed, counter: 0, buf: [0u8; 32], pos: 32 }
    }

    fn refill(&mut self) {
        let c = self.counter.to_le_bytes();
        self.counter = self.counter.wrapping_add(1);
        self.buf = self.hasher.hash_slices(&[b"SW-CSPRNG-v1|", &self.seed, &c]);
        self.pos = 0;
    }

    pub fn next_bytes32(&mut self) -> [u8; 32] {
        self.refill();
        let out = self.buf;
        self.pos = 32;
        out
    }

    pub fn next_kb(&mut self) -> Kb {
        loop {
            if self.pos + 4 > 32 {
                self.refill();
            }
            let v = u32::from_le_bytes([
                self.buf[self.pos],
                self.buf[self.pos + 1],
                self.buf[self.pos + 2],
                self.buf[self.pos + 3],
            ]) & 0x7FFF_FFFF;
            self.pos += 4;
            if v < KB_P {
                return Kb(v);
            }
        }
    }

    pub fn next_kb4(&mut self) -> Kb4 {
        Kb4([self.next_kb(), self.next_kb(), self.next_kb(), self.next_kb()])
    }
}
