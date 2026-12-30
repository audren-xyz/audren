//! BIP-350 Bech32m Address, Viewing Key & Bearer Cash Link Encoding for Audren (payload version byte `0x02`).
//!
//! - Short address (`aud1...`): `[0x02 | key_id(32) | solana_owner(32)]` (`65 B` payload). `key_id` commits to both
//!   receiving keys; the payer reads them from the directory entry of `solana_owner` and compares.
//! - Full offline address (`audpq1...`): `[0x02 | owner_pk(32) | xwing_pk(1,216)]` (`1,249 B` payload)
//! - Watch-only Full Viewing Key (`audfvk1...`): `[0x02 | fvk_bytes(192) | rem_cm(32) | proof]`; the proof shows that the
//!   nullifier key in it belongs to the wallet
//! - Merchant Incoming Viewing Key (`audivk1...`): `[0x02 | ivk_bytes(128)]` (`129 B` payload)
//! - Portable bearer link (`audb1...`): `[0x02 | bearer_seed(32) | asset_hint(2)]` (`35 B` payload)

use audren_core::{
    ADDRESS_PAYLOAD_VERSION, HRP_ADDRESS_COMPACT, HRP_ADDRESS_FULL, HRP_BEARER, HRP_FVK, HRP_IVK,
    PROOF_ASM_CAP, XWING_PK_LEN,
};
use audren_stark_core::field::digest_from_bytes;
use audren_stark_core::wallet::pq_wallet::{FVK_BYTES_LEN, IVK_BYTES_LEN};

use crate::FvkProof;

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk: u32 = 1;
    for &v in values {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if ((b >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        out.push(b >> 5);
    }
    out.push(0);
    for b in hrp.bytes() {
        out.push(b & 31);
    }
    out
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv: u32 = (1 << to) - 1;
    let mut out = Vec::new();
    for &v in data {
        if ((v as u32) >> from) != 0 {
            return None;
        }
        acc = (acc << from) | (v as u32);
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return None;
    }
    Some(out)
}

pub fn encode_bech32m(hrp: &str, payload: &[u8]) -> String {
    let data5 = convert_bits(payload, 8, 5, true).expect("8->5 conversion");
    let mut chk_in = hrp_expand(hrp);
    chk_in.extend_from_slice(&data5);
    chk_in.extend_from_slice(&[0u8; 6]);
    let pm = polymod(&chk_in) ^ BECH32M_CONST;
    let mut out = String::with_capacity(hrp.len() + 1 + data5.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for &d in &data5 {
        out.push(CHARSET[d as usize] as char);
    }
    for i in 0..6 {
        out.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
    }
    out
}

pub fn decode_bech32m(s: &str) -> Option<(String, Vec<u8>)> {
    let lower = s.to_ascii_lowercase();
    if s != lower && s != s.to_ascii_uppercase() {
        return None;
    }
    let pos = lower.rfind('1')?;
    if pos == 0 || pos + 7 > lower.len() {
        return None;
    }
    let hrp = &lower[..pos];
    let mut data5 = Vec::with_capacity(lower.len() - pos - 1);
    for b in lower[pos + 1..].bytes() {
        let idx = CHARSET.iter().position(|&c| c == b)? as u8;
        data5.push(idx);
    }
    let mut chk_in = hrp_expand(hrp);
    chk_in.extend_from_slice(&data5);
    if polymod(&chk_in) != BECH32M_CONST {
        return None;
    }
    let payload = convert_bits(&data5[..data5.len() - 6], 5, 8, false)?;
    Some((hrp.to_string(), payload))
}

/// `key_id` is [`crate::derive_key_id`] of the wallet's keys, `solana_owner` the address they are registered under.
pub fn encode_compact_address(key_id: &[u8; 32], solana_owner: &[u8; 32]) -> String {
    let mut buf = [0u8; 65];
    buf[0] = ADDRESS_PAYLOAD_VERSION;
    buf[1..33].copy_from_slice(key_id);
    buf[33..65].copy_from_slice(solana_owner);
    encode_bech32m(HRP_ADDRESS_COMPACT, &buf)
}

/// `(key_id, solana_owner)`
pub fn decode_compact_address(addr: &str) -> Option<([u8; 32], [u8; 32])> {
    let (hrp, p) = decode_bech32m(addr)?;
    if hrp != HRP_ADDRESS_COMPACT || p.len() != 65 || p[0] != ADDRESS_PAYLOAD_VERSION {
        return None;
    }
    Some((p[1..33].try_into().ok()?, p[33..65].try_into().ok()?))
}

pub fn encode_full_address(spend_pk: &[u8; 32], xwing_pk: &[u8; XWING_PK_LEN]) -> String {
    let mut buf = Vec::with_capacity(1 + 32 + XWING_PK_LEN);
    buf.push(ADDRESS_PAYLOAD_VERSION);
    buf.extend_from_slice(spend_pk);
    buf.extend_from_slice(xwing_pk);
    encode_bech32m(HRP_ADDRESS_FULL, &buf)
}

/// `(owner_pk, xwing_pk)` of an `audpq1…` address. `None` also when `owner_pk` is not a digest: nobody can own a note with it.
pub fn decode_full_address(addr: &str) -> Option<([u8; 32], [u8; XWING_PK_LEN])> {
    let (hrp, p) = decode_bech32m(addr)?;
    if hrp != HRP_ADDRESS_FULL || p.len() != 1 + 32 + XWING_PK_LEN || p[0] != ADDRESS_PAYLOAD_VERSION {
        return None;
    }
    let owner_pk: [u8; 32] = p[1..33].try_into().ok()?;
    digest_from_bytes(&owner_pk).ok()?;
    Some((owner_pk, p[33..].try_into().ok()?))
}

pub fn encode_bearer_link(bearer_seed: &[u8; 32], asset_hint: [u8; 2]) -> String {
    let mut buf = [0u8; 35];
    buf[0] = ADDRESS_PAYLOAD_VERSION;
    buf[1..33].copy_from_slice(bearer_seed);
    buf[33..35].copy_from_slice(&asset_hint);
    encode_bech32m(HRP_BEARER, &buf)
}

pub fn decode_bearer_link(link: &str) -> Option<([u8; 32], [u8; 2])> {
    let (hrp, p) = decode_bech32m(link)?;
    if hrp != HRP_BEARER || p.len() != 35 || p[0] != ADDRESS_PAYLOAD_VERSION {
        return None;
    }
    Some((p[1..33].try_into().ok()?, [p[33], p[34]]))
}

const FVK_PROOF_OFF: usize = 1 + FVK_BYTES_LEN + 32;

/// `proof` is what [`crate::prove_fvk`] made for this key.
pub fn encode_fvk(fvk_bytes: &[u8; FVK_BYTES_LEN], proof: &FvkProof) -> String {
    let mut buf = Vec::with_capacity(FVK_PROOF_OFF + proof.proof.len());
    buf.push(ADDRESS_PAYLOAD_VERSION);
    buf.extend_from_slice(fvk_bytes);
    buf.extend_from_slice(&proof.rem_cm);
    buf.extend_from_slice(&proof.proof);
    encode_bech32m(HRP_FVK, &buf)
}

/// Split an `audfvk1…` string into the key and its proof. This does not check the proof: read a key that somebody
/// presented with [`crate::verify_fvk`].
pub fn decode_fvk(encoded: &str) -> Option<([u8; FVK_BYTES_LEN], FvkProof)> {
    let (hrp, p) = decode_bech32m(encoded)?;
    if hrp != HRP_FVK
        || p.len() <= FVK_PROOF_OFF
        || p.len() > FVK_PROOF_OFF + PROOF_ASM_CAP
        || p[0] != ADDRESS_PAYLOAD_VERSION
    {
        return None;
    }
    let fvk_bytes = p[1..1 + FVK_BYTES_LEN].try_into().ok()?;
    let rem_cm = p[1 + FVK_BYTES_LEN..FVK_PROOF_OFF].try_into().ok()?;
    Some((fvk_bytes, FvkProof { rem_cm, proof: p[FVK_PROOF_OFF..].to_vec() }))
}

pub fn encode_ivk(ivk_bytes: &[u8; IVK_BYTES_LEN]) -> String {
    let mut buf = [0u8; 1 + IVK_BYTES_LEN];
    buf[0] = ADDRESS_PAYLOAD_VERSION;
    buf[1..].copy_from_slice(ivk_bytes);
    encode_bech32m(HRP_IVK, &buf)
}

pub fn decode_ivk(encoded: &str) -> Option<[u8; IVK_BYTES_LEN]> {
    let (hrp, p) = decode_bech32m(encoded)?;
    if hrp != HRP_IVK || p.len() != 1 + IVK_BYTES_LEN || p[0] != ADDRESS_PAYLOAD_VERSION {
        return None;
    }
    p[1..].try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bech32m_addresses_and_bearer_roundtrip() {
        let key_id = [0x12u8; 32];
        let owner = [0x34u8; 32];
        let a = encode_compact_address(&key_id, &owner);
        assert!(a.starts_with("aud1"));
        assert_eq!(decode_compact_address(&a), Some((key_id, owner)));
        let mut tampered = a.clone();
        tampered.pop();
        tampered.push('q');
        assert_ne!(tampered, a);
        assert!(decode_compact_address(&tampered).is_none());

        let xpk = [0x56u8; XWING_PK_LEN];
        let full = encode_full_address(&owner, &xpk);
        assert!(full.starts_with("audpq1"));
        assert_eq!(decode_full_address(&full), Some((owner, xpk)));
        assert!(decode_full_address(&encode_full_address(&[0xFF; 32], &xpk)).is_none(), "nobody can own a note with this key");

        let b = encode_bearer_link(&[0x78u8; 32], [0xAB, 0xCD]);
        assert!(b.starts_with("audb1"));
        assert_eq!(decode_bearer_link(&b), Some(([0x78u8; 32], [0xAB, 0xCD])));

        let fvk_raw = [0x91u8; FVK_BYTES_LEN];
        let proof = FvkProof { rem_cm: [0x55; 32], proof: vec![7; 1_000] };
        let fvk_str = encode_fvk(&fvk_raw, &proof);
        assert!(fvk_str.starts_with("audfvk1"));
        assert_eq!(decode_fvk(&fvk_str), Some((fvk_raw, proof)));
        assert!(decode_ivk(&fvk_str).is_none());

        let ivk_raw = [0x92u8; IVK_BYTES_LEN];
        let ivk_str = encode_ivk(&ivk_raw);
        assert!(ivk_str.starts_with("audivk1"));
        assert_eq!(decode_ivk(&ivk_str), Some(ivk_raw));
        assert!(decode_fvk(&ivk_str).is_none());
    }

    #[test]
    fn a_payload_of_another_version_or_length_is_refused() {
        let payload = |ver: u8, len: usize| {
            let mut p = vec![0x11u8; len];
            p[0] = ver;
            p
        };
        for ver in [0u8, 1, 3] {
            assert!(decode_compact_address(&encode_bech32m(HRP_ADDRESS_COMPACT, &payload(ver, 65))).is_none());
            assert!(decode_full_address(&encode_bech32m(HRP_ADDRESS_FULL, &payload(ver, 33 + XWING_PK_LEN))).is_none());
            assert!(decode_bearer_link(&encode_bech32m(HRP_BEARER, &payload(ver, 35))).is_none());
            assert!(decode_fvk(&encode_bech32m(HRP_FVK, &payload(ver, FVK_PROOF_OFF + 100))).is_none());
            assert!(decode_ivk(&encode_bech32m(HRP_IVK, &payload(ver, 1 + IVK_BYTES_LEN))).is_none());
        }
        let v = ADDRESS_PAYLOAD_VERSION;
        assert!(decode_compact_address(&encode_bech32m(HRP_ADDRESS_COMPACT, &payload(v, 65))).is_some());
        // A key without its proof is not a key.
        for len in [1, 1 + FVK_BYTES_LEN, FVK_PROOF_OFF, FVK_PROOF_OFF + PROOF_ASM_CAP + 1] {
            assert!(decode_fvk(&encode_bech32m(HRP_FVK, &payload(v, len))).is_none(), "{len}");
        }
        assert!(decode_fvk(&encode_bech32m(HRP_FVK, &payload(v, FVK_PROOF_OFF + 1))).is_some());
    }
}
