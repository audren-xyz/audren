//! Plug-in SHA-256 backend trait: `HostSha256` (host / WASM via `sha2`) and `SolSha256` (Solana `sol_sha256` syscall).

pub trait Sha256Backend: Copy {
    fn hash_slices(&self, slices: &[&[u8]]) -> [u8; 32];

    #[inline(always)]
    fn hash_one(&self, data: &[u8]) -> [u8; 32] {
        self.hash_slices(&[data])
    }

    #[inline(always)]
    fn marker(&self) {}
}

#[cfg(feature = "prover")]
#[derive(Clone, Copy, Debug, Default)]
pub struct HostSha256;

#[cfg(feature = "prover")]
impl Sha256Backend for HostSha256 {
    #[inline]
    fn hash_slices(&self, slices: &[&[u8]]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for s in slices {
            h.update(s);
        }
        h.finalize().into()
    }
}

/// Deterministic SHA-256 XOF stream for Fiat–Shamir challenges (`Kb` and `Kb4` elements).
pub struct FsTranscript<H: Sha256Backend> {
    h: H,
    state: [u8; 32],
}

impl<H: Sha256Backend> FsTranscript<H> {
    #[inline]
    pub fn new(h: H, domain: &[u8]) -> Self {
        let state = h.hash_one(domain);
        Self { h, state }
    }

    /// Resume a Fiat–Shamir transcript from a saved 32-byte authenticated state (2-stage resumable verifier).
    #[inline]
    pub fn from_state(h: H, state: [u8; 32]) -> Self {
        Self { h, state }
    }

    #[inline]
    pub fn absorb(&mut self, tag: &[u8], data: &[u8]) {
        let total = 32 + tag.len() + data.len();
        if total <= 256 {
            let mut buf = [0u8; 256];
            buf[0..32].copy_from_slice(&self.state);
            buf[32..32 + tag.len()].copy_from_slice(tag);
            buf[32 + tag.len()..total].copy_from_slice(data);
            self.state = self.h.hash_one(&buf[..total]);
        } else {
            self.state = self.h.hash_slices(&[&self.state, tag, data]);
        }
    }

    #[inline]
    pub fn absorb_slices(&mut self, tag: &[u8], slices: &[&[u8]]) {
        // Combine up to 8 slices cleanly without heap alloc; reject excess slices strictly (L3).
        assert!(slices.len() <= 8, "FsTranscript::absorb_slices supports at most 8 slices");
        let mut total = 32 + tag.len();
        for s in slices {
            total += s.len();
        }
        if total <= 256 {
            let mut buf = [0u8; 256];
            buf[0..32].copy_from_slice(&self.state);
            let mut off = 32 + tag.len();
            buf[32..off].copy_from_slice(tag);
            for s in slices {
                buf[off..off + s.len()].copy_from_slice(s);
                off += s.len();
            }
            self.state = self.h.hash_one(&buf[..off]);
            return;
        }
        let mut buf: [&[u8]; 10] = [&[]; 10];
        buf[0] = &self.state;
        buf[1] = tag;
        let n = slices.len();
        for i in 0..n {
            buf[2 + i] = slices[i];
        }
        self.state = self.h.hash_slices(&buf[..2 + n]);
    }

    #[inline]
    pub fn state(&self) -> [u8; 32] {
        self.state
    }

    /// Zero-extra-syscall per-round PoW verification (`w_bits <= 15`):
    /// Hashes `state || tag || data || nonce_le(2)` in ONE hash, enforces `(u32_le(d[0..4]) & mask) == 0`,
    /// and advances `self.state = d`!
    #[inline(never)]
    pub fn absorb_pow_u16(&mut self, tag: &[u8], data: &[u8], nonce: u16, w_bits: u8) -> Result<(), u32> {
        let nb = nonce.to_le_bytes();
        let total = 32 + tag.len() + data.len() + 2;
        let d = if total <= 256 {
            let mut buf = [0u8; 256];
            buf[0..32].copy_from_slice(&self.state);
            buf[32..32 + tag.len()].copy_from_slice(tag);
            let off = 32 + tag.len();
            buf[off..off + data.len()].copy_from_slice(data);
            buf[off + data.len()..total].copy_from_slice(&nb);
            self.h.hash_one(&buf[..total])
        } else {
            self.h.hash_slices(&[&self.state, tag, data, &nb])
        };
        if w_bits > 0 {
            let low = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
            let mask = (1u32 << w_bits) - 1;
            if (low & mask) != 0 {
                return Err(8390);
            }
        }
        self.state = d;
        Ok(())
    }

    /// Zero-extra-syscall per-stage PoW verification (`w_bits <= 24`) with `u32` nonce (zero miss chance).
    #[inline(never)]
    pub fn absorb_pow_u32(&mut self, tag: &[u8], data: &[u8], nonce: u32, w_bits: u8) -> Result<(), u32> {
        let nb = nonce.to_le_bytes();
        let total = 32 + tag.len() + data.len() + 4;
        let d = if total <= 256 {
            let mut buf = [0u8; 256];
            buf[0..32].copy_from_slice(&self.state);
            buf[32..32 + tag.len()].copy_from_slice(tag);
            let off = 32 + tag.len();
            buf[off..off + data.len()].copy_from_slice(data);
            buf[off + data.len()..total].copy_from_slice(&nb);
            self.h.hash_one(&buf[..total])
        } else {
            self.h.hash_slices(&[&self.state, tag, data, &nb])
        };
        if w_bits > 0 {
            let low = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
            let mask = (1u32 << w_bits) - 1;
            if (low & mask) != 0 {
                return Err(8390);
            }
        }
        self.state = d;
        Ok(())
    }

    /// Prover helper: grind a `u16` PoW nonce satisfying `w_bits` low zero bits and advance `self.state`.
    #[cfg(feature = "prover")]
    pub fn grind_absorb_pow_u16(&mut self, tag: &[u8], data: &[u8], w_bits: u8) -> Result<u16, &'static str> {
        let mask = if w_bits == 0 { 0u32 } else { (1u32 << w_bits) - 1 };
        let total = 32 + tag.len() + data.len() + 2;
        if total <= 256 {
            let mut buf = [0u8; 256];
            buf[0..32].copy_from_slice(&self.state);
            buf[32..32 + tag.len()].copy_from_slice(tag);
            let off = 32 + tag.len();
            buf[off..off + data.len()].copy_from_slice(data);
            let noff = off + data.len();
            for n in 0u32..=65535u32 {
                let nb = (n as u16).to_le_bytes();
                buf[noff] = nb[0];
                buf[noff + 1] = nb[1];
                let d = self.h.hash_one(&buf[..total]);
                let low = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
                if (low & mask) == 0 {
                    self.state = d;
                    return Ok(n as u16);
                }
            }
        } else {
            for n in 0u32..=65535u32 {
                let nb = (n as u16).to_le_bytes();
                let d = self.h.hash_slices(&[&self.state, tag, data, &nb]);
                let low = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
                if (low & mask) == 0 {
                    self.state = d;
                    return Ok(n as u16);
                }
            }
        }
        Err("per-round u16 PoW nonce exhausted (re-roll rng_seed)")
    }

    /// Prover helper: grind a `u32` PoW nonce satisfying `w_bits` low zero bits and advance `self.state`.
    #[cfg(feature = "prover")]
    pub fn grind_absorb_pow_u32(&mut self, tag: &[u8], data: &[u8], w_bits: u8) -> Result<u32, &'static str> {
        let mask = if w_bits == 0 { 0u32 } else { (1u32 << w_bits) - 1 };
        let total = 32 + tag.len() + data.len() + 4;
        if total <= 256 {
            let mut buf = [0u8; 256];
            buf[0..32].copy_from_slice(&self.state);
            buf[32..32 + tag.len()].copy_from_slice(tag);
            let off = 32 + tag.len();
            buf[off..off + data.len()].copy_from_slice(data);
            let noff = off + data.len();
            for n in 0u32..=(1u32 << 26) {
                let nb = n.to_le_bytes();
                buf[noff..noff + 4].copy_from_slice(&nb);
                let d = self.h.hash_one(&buf[..total]);
                let low = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
                if (low & mask) == 0 {
                    self.state = d;
                    return Ok(n);
                }
            }
        } else {
            for n in 0u32..=(1u32 << 26) {
                let nb = n.to_le_bytes();
                let d = self.h.hash_slices(&[&self.state, tag, data, &nb]);
                let low = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
                if (low & mask) == 0 {
                    self.state = d;
                    return Ok(n);
                }
            }
        }
        Err("per-stage u32 PoW nonce exhausted")
    }

    /// Squeeze `out.len()` canonical KoalaBear base elements (`< KB_P`) using rejection sampling
    /// and advance transcript state via duplex sponge (`self.state = last_blk` — eliminates extra `ADV|` syscall!).
    /// Coalesces `state || tag || ctr` into a single contiguous stack buffer so `sol_sha256` pays 1 slice instead of 3!
    #[inline(never)]
    pub fn squeeze_kb(&mut self, tag: &[u8], out: &mut [crate::field::Kb]) {
        let n = out.len();
        let tlen = tag.len();
        let use_buf = tlen <= 28;
        let mut in_buf = [0u8; 64];
        let in_len = 36 + tlen;
        if use_buf {
            in_buf[0..32].copy_from_slice(&self.state);
            in_buf[32..32 + tlen].copy_from_slice(tag);
        }
        let mut ctr: u32 = 0;
        let mut written = 0usize;
        let mut last_blk = self.state;
        while written < n {
            let ctr_b = ctr.to_le_bytes();
            let blk = if use_buf {
                in_buf[32 + tlen..in_len].copy_from_slice(&ctr_b);
                self.h.hash_one(&in_buf[..in_len])
            } else {
                self.h.hash_slices(&[&self.state, tag, &ctr_b])
            };
            last_blk = blk;
            ctr = ctr.wrapping_add(1);
            if written.wrapping_add(8) <= n {
                for ch in blk.chunks_exact(4) {
                    let v = u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]) & 0x7fff_ffff;
                    if v < crate::field::KB_P {
                        unsafe { *out.get_unchecked_mut(written) = crate::field::Kb(v); }
                        written = written.wrapping_add(1);
                    }
                }
            } else {
                for ch in blk.chunks_exact(4) {
                    let v = u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]) & 0x7fff_ffff;
                    if v < crate::field::KB_P {
                        out[written] = crate::field::Kb(v);
                        written = written.wrapping_add(1);
                        if written == n {
                            break;
                        }
                    }
                }
            }
        }
        self.state = last_blk;
    }

    #[inline]
    pub fn squeeze_kb4_one(&mut self, tag: &[u8]) -> crate::field::Kb4 {
        let mut limbs = [crate::field::Kb::ZERO; 4];
        self.squeeze_kb(tag, &mut limbs);
        crate::field::Kb4(limbs)
    }

    #[inline(never)]
    pub fn squeeze_kb4(&mut self, tag: &[u8], out: &mut [crate::field::Kb4]) {
        let tlen = tag.len();
        let use_buf = tlen <= 28;
        let mut in_buf = [0u8; 64];
        let in_len = 36 + tlen;
        if use_buf {
            in_buf[0..32].copy_from_slice(&self.state);
            in_buf[32..32 + tlen].copy_from_slice(tag);
        }
        let mut ctr: u32 = 0;
        let mut idx = 0usize;
        let mut limb = 0usize;
        let mut cur = [crate::field::Kb::ZERO; 4];
        let mut last_blk = self.state;
        while idx < out.len() {
            let ctr_b = ctr.to_le_bytes();
            let blk = if use_buf {
                in_buf[32 + tlen..in_len].copy_from_slice(&ctr_b);
                self.h.hash_one(&in_buf[..in_len])
            } else {
                self.h.hash_slices(&[&self.state, tag, &ctr_b])
            };
            last_blk = blk;
            ctr = ctr.wrapping_add(1);
            for i in 0..8 {
                let v = u32::from_le_bytes([blk[i * 4], blk[i * 4 + 1], blk[i * 4 + 2], blk[i * 4 + 3]]) & 0x7fff_ffff;
                if v < crate::field::KB_P {
                    cur[limb] = crate::field::Kb(v);
                    limb = limb.wrapping_add(1);
                    if limb == 4 {
                        out[idx] = crate::field::Kb4(cur);
                        idx = idx.wrapping_add(1);
                        limb = 0;
                        if idx == out.len() {
                            break;
                        }
                    }
                }
            }
        }
        self.state = last_blk;
    }
}
