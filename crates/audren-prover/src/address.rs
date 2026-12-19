//! BIP-350 Bech32m Address, Viewing Key & Bearer Cash Link Encoding for Audren (`ver = 0x01`).
//!
//! - Compact address (`aud1...`): `[0x01 | owner_pk(32) | dir_owner(32)]` (`65 B` payload)
//! - Full offline address (`audpq1...`): `[0x01 | owner_pk(32) | xwing_pk(1,216)]` (`1,249 B` payload)
//! - Watch-only Full Viewing Key (`audfvk1...`): `[0x01 | fvk_bytes(192)]` (`193 B` payload)
//! - Merchant Incoming Viewing Key (`audivk1...`): `[0x01 | ivk_bytes(128)]` (`129 B` payload)
//! - Portable bearer link (`audb1...`): `[0x01 | bearer_seed(32) | asset_hint(2)]` (`35 B` payload)

use audren_core::{
    ADDRESS_PAYLOAD_VERSION, HRP_ADDRESS_COMPACT, HRP_ADDRESS_FULL, HRP_BEARER, HRP_FVK, HRP_IVK,
    XWING_PK_LEN,
};
use audren_stark_core::wallet::pq_wallet::{FVK_BYTES_LEN, IVK_BYTES_LEN};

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

pub fn encode_compact_address(spend_pk: &[u8; 32], kem_id: &[u8; 32]) -> String {
    let mut buf = [0u8; 65];
    buf[0] = ADDRESS_PAYLOAD_VERSION;
    buf[1..33].copy_from_slice(spend_pk);
    buf[33..65].copy_from_slice(kem_id);
    encode_bech32m(HRP_ADDRESS_COMPACT, &buf)
}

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

pub fn decode_full_address(addr: &str) -> Option<([u8; 32], [u8; XWING_PK_LEN])> {
    let (hrp, p) = decode_bech32m(addr)?;
    if hrp != HRP_ADDRESS_FULL || p.len() != 1 + 32 + XWING_PK_LEN || p[0] != ADDRESS_PAYLOAD_VERSION {
        return None;
    }
    Some((p[1..33].try_into().ok()?, p[33..].try_into().ok()?))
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

pub fn encode_fvk(fvk_bytes: &[u8; FVK_BYTES_LEN]) -> String {
    let mut buf = [0u8; 1 + FVK_BYTES_LEN];
    buf[0] = ADDRESS_PAYLOAD_VERSION;
    buf[1..].copy_from_slice(fvk_bytes);
    encode_bech32m(HRP_FVK, &buf)
}

pub fn decode_fvk(encoded: &str) -> Option<[u8; FVK_BYTES_LEN]> {
    let (hrp, p) = decode_bech32m(encoded)?;
    if hrp != HRP_FVK || p.len() != 1 + FVK_BYTES_LEN || p[0] != ADDRESS_PAYLOAD_VERSION {
        return None;
    }
    p[1..].try_into().ok()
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
        let spk = [0x12u8; 32];
        let kid = [0x34u8; 32];
        let a = encode_compact_address(&spk, &kid);
        assert!(a.starts_with("aud1"));
        assert_eq!(decode_compact_address(&a), Some((spk, kid)));
        let mut tampered = a.clone();
        tampered.pop();
        tampered.push('q');
        assert_ne!(tampered, a);
        assert!(decode_compact_address(&tampered).is_none());

        let xpk = [0x56u8; XWING_PK_LEN];
        let full = encode_full_address(&spk, &xpk);
        assert!(full.starts_with("audpq1"));
        assert_eq!(decode_full_address(&full), Some((spk, xpk)));

        let b = encode_bearer_link(&[0x78u8; 32], [0xAB, 0xCD]);
        assert!(b.starts_with("audb1"));
        assert_eq!(decode_bearer_link(&b), Some(([0x78u8; 32], [0xAB, 0xCD])));

        let fvk_raw = [0x91u8; FVK_BYTES_LEN];
        let fvk_str = encode_fvk(&fvk_raw);
        assert!(fvk_str.starts_with("audfvk1"));
        assert_eq!(decode_fvk(&fvk_str), Some(fvk_raw));
        assert!(decode_ivk(&fvk_str).is_none());

        let ivk_raw = [0x92u8; IVK_BYTES_LEN];
        let ivk_str = encode_ivk(&ivk_raw);
        assert!(ivk_str.starts_with("audivk1"));
        assert_eq!(decode_ivk(&ivk_str), Some(ivk_raw));
        assert!(decode_fvk(&ivk_str).is_none());
    }
}
