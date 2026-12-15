//! Standard **RFC 8554 / NIST SP 800-208 `LMS_SHA256_M32_H10` + `LMOTS_SHA256_N32_W4`**
//! Hash-Based Signature implementation for the Audren Everyday Spending Card (`1,024` spends/card,
//! `2,496 B` compact wire signature, `256`-bit classical / `128`-bit quantum security, pure SHA-256).

use audren_core::{
    LMOTS_P, LMOTS_SIG_LEN, LMS_D_INTR, LMS_D_LEAF, LMS_D_MESG, LMS_D_PBLC, LMS_HEIGHT, LMS_LEAVES,
    LMS_TOTAL_SIG_LEN,
};
use crate::sha256_slices;

/// `LMOTS_SHA256_N32_W4` (`w = 4`, `p = 67`, `ls = 4`) nibble extraction + checksum (RFC 8554 §4.4).
#[inline]
pub fn lmots_coef_w4(q_hash: &[u8; 32], idx: usize, csum_be: [u8; 2]) -> u8 {
    if idx < 64 {
        let byte = q_hash[idx >> 1];
        if (idx & 1) == 0 {
            (byte >> 4) & 0x0F
        } else {
            byte & 0x0F
        }
    } else {
        let ci = idx - 64; // 0, 1, 2 (ls = 4 shifts checksum into top 12 bits)
        match ci {
            0 => (csum_be[0] >> 4) & 0x0F,
            1 => csum_be[0] & 0x0F,
            _ => (csum_be[1] >> 4) & 0x0F,
        }
    }
}

#[inline]
pub fn lmots_checksum_w4(q_hash: &[u8; 32]) -> [u8; 2] {
    let mut sum: u16 = 0;
    for &b in q_hash {
        sum += (15 - ((b >> 4) & 0x0F)) as u16;
        sum += (15 - (b & 0x0F)) as u16;
    }
    (sum << 4).to_be_bytes()
}

/// Deterministic `LMS_SHA256_M32_H10` signer backed by a 32-byte card master seed.
pub struct LmsCardKeypair {
    seed: [u8; 32],
    pub lms_i: [u8; 16],
    /// Full 1-indexed binary Merkle tree (`nodes[1]` is `root`, `nodes[1024..2048]` are leaves).
    nodes: Vec<[u8; 32]>,
}

impl LmsCardKeypair {
    /// Deterministically generate a `1,024`-spend `LMS_H10` card tree from `(card_seed, lms_i)`.
    pub fn generate(seed: [u8; 32], lms_i: [u8; 16]) -> Self {
        let n = LMS_LEAVES as usize;
        let mut nodes = vec![[0u8; 32]; 2 * n];
        for q in 0..LMS_LEAVES {
            let pk = Self::ots_public_key(&seed, &lms_i, q);
            let r = (n as u32) + q;
            nodes[r as usize] = sha256_slices(&[&lms_i, &r.to_be_bytes(), &LMS_D_LEAF, &pk]);
        }
        for r in (1..n).rev() {
            let l = nodes[r * 2];
            let rt = nodes[r * 2 + 1];
            nodes[r] = sha256_slices(&[&lms_i, &(r as u32).to_be_bytes(), &LMS_D_INTR, &l, &rt]);
        }
        Self { seed, lms_i, nodes }
    }

    #[inline]
    pub fn root(&self) -> [u8; 32] {
        self.nodes[1]
    }

    fn ots_secret_chain_start(seed: &[u8; 32], lms_i: &[u8; 16], q: u32, i: u16) -> [u8; 32] {
        sha256_slices(&[lms_i, &q.to_be_bytes(), &i.to_be_bytes(), &[0xFF], seed])
    }

    fn ots_public_key(seed: &[u8; 32], lms_i: &[u8; 16], q: u32) -> [u8; 32] {
        let q_be = q.to_be_bytes();
        let mut y_flat = [0u8; LMOTS_P * 32];
        for i in 0..LMOTS_P {
            let i_be = (i as u16).to_be_bytes();
            let mut tmp = Self::ots_secret_chain_start(seed, lms_i, q, i as u16);
            for j in 0..15u8 {
                tmp = sha256_slices(&[lms_i, &q_be, &i_be, &[j], &tmp]);
            }
            y_flat[i * 32..(i + 1) * 32].copy_from_slice(&tmp);
        }
        sha256_slices(&[lms_i, &q_be, &LMS_D_PBLC, &y_flat])
    }

    /// Sign `msg` at strictly monotonic one-time leaf index `q` (`0..1024`).
    /// Callers MUST durably persist `next_q = q + 1` BEFORE calling `sign`.
    pub fn sign(&self, q: u32, msg: &[u8], randomizer_c: [u8; 32]) -> Option<[u8; LMS_TOTAL_SIG_LEN]> {
        if q >= LMS_LEAVES {
            return None;
        }
        let q_be = q.to_be_bytes();
        let q_hash = sha256_slices(&[&self.lms_i, &q_be, &LMS_D_MESG, &randomizer_c, msg]);
        let csum = lmots_checksum_w4(&q_hash);

        let mut sig = [0u8; LMS_TOTAL_SIG_LEN];
        sig[0..32].copy_from_slice(&randomizer_c);
        for i in 0..LMOTS_P {
            let a = lmots_coef_w4(&q_hash, i, csum);
            let i_be = (i as u16).to_be_bytes();
            let mut tmp = Self::ots_secret_chain_start(&self.seed, &self.lms_i, q, i as u16);
            for j in 0..a {
                tmp = sha256_slices(&[&self.lms_i, &q_be, &i_be, &[j], &tmp]);
            }
            sig[32 + i * 32..32 + (i + 1) * 32].copy_from_slice(&tmp);
        }
        let mut node_num = (LMS_LEAVES as usize) + (q as usize);
        for h in 0..LMS_HEIGHT {
            let sib = self.nodes[node_num ^ 1];
            sig[LMOTS_SIG_LEN + h * 32..LMOTS_SIG_LEN + (h + 1) * 32].copy_from_slice(&sib);
            node_num >>= 1;
        }
        Some(sig)
    }
}

/// Stateless RFC 8554 `LMS_SHA256_M32_H10` + `LMOTS_SHA256_N32_W4` signature verifier.
pub fn verify_lms_h10(
    root: &[u8; 32],
    lms_i: &[u8; 16],
    q: u32,
    msg: &[u8],
    sig: &[u8],
) -> bool {
    if q >= LMS_LEAVES || sig.len() != LMS_TOTAL_SIG_LEN {
        return false;
    }
    let q_be = q.to_be_bytes();
    let c = &sig[0..32];
    let q_hash = sha256_slices(&[lms_i, &q_be, &LMS_D_MESG, c, msg]);
    let csum = lmots_checksum_w4(&q_hash);

    let mut kc_flat = [0u8; LMOTS_P * 32];
    for i in 0..LMOTS_P {
        let a = lmots_coef_w4(&q_hash, i, csum);
        let i_be = (i as u16).to_be_bytes();
        let mut tmp: [u8; 32] = sig[32 + i * 32..32 + (i + 1) * 32].try_into().unwrap();
        for j in a..15u8 {
            tmp = sha256_slices(&[lms_i, &q_be, &i_be, &[j], &tmp]);
        }
        kc_flat[i * 32..(i + 1) * 32].copy_from_slice(&tmp);
    }
    let pk = sha256_slices(&[lms_i, &q_be, &LMS_D_PBLC, &kc_flat]);

    let mut node_num = LMS_LEAVES + q;
    let mut cur = sha256_slices(&[lms_i, &node_num.to_be_bytes(), &LMS_D_LEAF, &pk]);
    for h in 0..LMS_HEIGHT {
        let sib = &sig[LMOTS_SIG_LEN + h * 32..LMOTS_SIG_LEN + (h + 1) * 32];
        let parent = node_num >> 1;
        cur = if (node_num & 1) == 0 {
            sha256_slices(&[lms_i, &parent.to_be_bytes(), &LMS_D_INTR, &cur, sib])
        } else {
            sha256_slices(&[lms_i, &parent.to_be_bytes(), &LMS_D_INTR, sib, &cur])
        };
        node_num = parent;
    }
    &cur == root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8554_lms_h10_sign_verify_and_tamper_reject() {
        let kp = LmsCardKeypair::generate([0x42; 32], [0x11; 16]);
        let msg = b"audren-coffee-5-usdc";
        let sig = kp.sign(7, msg, [0x99; 32]).unwrap();
        assert!(verify_lms_h10(&kp.root(), &kp.lms_i, 7, msg, &sig));
        assert!(!verify_lms_h10(&kp.root(), &kp.lms_i, 8, msg, &sig));
        assert!(!verify_lms_h10(&kp.root(), &kp.lms_i, 7, b"tampered", &sig));
        let mut bad = sig;
        bad[500] ^= 0x01;
        assert!(!verify_lms_h10(&kp.root(), &kp.lms_i, 7, msg, &bad));
    }
}
