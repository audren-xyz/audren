//! Audren v2 Portable Bearer Note Capability with PQ-Symmetric Memos (`audren-bearer/v2`, Bech32m `audb1...`).
//!
//! - **100% hash-based / PQ symmetric confidentiality:** `secret` (32 B / 256-bit entropy -> 128-bit
//!   Grover security) derives domain-separated ephemeral `AudrenKeys` via HKDF-SHA256 and encrypts
//!   the on-chain `106 B` `MemoPage` entry strictly with `nk`-keyed ChaCha20-Poly1305 (`0 B` KEM
//!   overhead, zero X25519 or ML-KEM HNDL exposure).
//! - **Compact BIP-350 Bech32m (`audb1...`, version `0x02`):**
//!   `version(1=0x02) || flags(1) || pool_id(uvarint) || bundle_index(uvarint) || memo_index(uvarint) || secret(32)`
//!   (`<= 90` chars, distinct `audb` HRP).
//! - **Strict `#fragment`-only URI transport:** Rejects bearer secrets in `?query` or `/path`.
//! - **Deterministic HRW decoy-padded inspection:** Plans lexicographically sorted batches for
//!   `[BundlePage, MemoPage, SiblingPage?, ...decoys]` and `[NullifierPDA, ...decoy_nf_pdas]`.

use std::collections::BTreeSet;

use audren_circuits::{
    note::{compute_deposit_user_pre, compute_note_commitment, derive_asset_id, derive_stealth_owner},
    poseidon::{fr_from_be_bytes_strict, fr_to_be_bytes},
};
use audren_core::{
    instruction::{MEMO_META_FLAG_DYNAMIC, MEMO_META_FLAG_REFUND},
    layout::{
        read_32, read_u16, read_u32, read_u64, MemoMeta, SiblingRecord, BUNDLES_PER_PAGE,
        BUNDLE_MAGIC, BUNDLE_PAGE_LEN, BN_OFF_BUNDLES, DYN_MEMO_HEAD_LEN, MEMO_CT_LEN,
        MEMO_ENTRY_WIRE_LEN, MEMO_INDEX_NONE, MEMO_MAGIC, MEMO_META_LEN, MEMO_NOTES_PER_PAGE,
        MEMO_PAGE_LEN, MEMO_PAYMENT_ID_LEN, MM_OFF_CIPHERTEXTS, MM_OFF_EPHEMERAL_PKS, MM_OFF_METAS,
        MM_OFF_VIEW_TAGS, PG_OFF_COUNT, PG_OFF_MAGIC, PG_OFF_PAGE_SEQ, PG_OFF_POOL_ID,
        PG_OFF_VERSION, SB_OFF_RECORDS, SIBLINGS_PER_PAGE, SIBLING_MAGIC, SIBLING_PAGE_LEN,
    },
    AUDREN_PROGRAM_ID, MAX_BUNDLES, PROTOCOL_VERSION,
};
use hkdf::Hkdf;
use rand::{rngs::StdRng, SeedableRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use solana_address::Address;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    keys::{
        bech32m_create_checksum, bech32m_verify_checksum, convert_bits, derive_decoy_key,
        encrypt_self_note_memo_with_payment_id, format_payment_id, prepare_dynamic_self_note_memo,
        try_decrypt_memo_entry, AudrenKeys, BECH32_CHARSET,
    },
    pda::{derive_bundle_pda, derive_memo_pda, derive_nullifier_pda, derive_sibling_pda},
    store::{build_verified_owned_note, OwnedNote},
    ClientError,
};

pub const BEARER_SCHEMA: &str = "audren-bearer/v2";
pub const BEARER_VERSION_V2: u8 = 0x02;
pub const BEARER_HRP: &str = "audb";
pub const BEARER_MAX_BECH32M_LEN: usize = 96;

pub const BEARER_NETWORK_MAINNET: u8 = 0;
pub const BEARER_NETWORK_DEVNET: u8 = 1;
pub const BEARER_NETWORK_CUSTOM: u8 = 2;

pub const HKDF_SALT_BEARER_BRANCH: &[u8] = b"audren/pq1/bearer_branch";
pub const HKDF_SALT_BEARER_NOTE: &[u8] = b"audren/pq1/bearer_note";
pub const HKDF_INFO_BEARER_EPHEMERAL_SEED: &[u8] = b"audren/pq1/ephemeral_seed";
pub const KDF_DOMAIN_BEARER_PAGE_DECOY: &[u8] = b"audren/pq1/bearer_page_decoy";
pub const KDF_DOMAIN_BEARER_NF_DECOY: &[u8] = b"audren/pq1/bearer_nf_decoy";

pub const DEFAULT_BEARER_INSPECT_DECOY_NULLIFIERS: usize = 15;
pub const MAX_BEARER_INSPECT_DECOY_NULLIFIERS: usize = 63;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BearerNetwork {
    Mainnet = 0,
    Devnet = 1,
    Custom = 2,
}

impl BearerNetwork {
    pub fn from_u8(v: u8) -> Result<Self, ClientError> {
        match v {
            BEARER_NETWORK_MAINNET => Ok(Self::Mainnet),
            BEARER_NETWORK_DEVNET => Ok(Self::Devnet),
            BEARER_NETWORK_CUSTOM => Ok(Self::Custom),
            _ => Err(ClientError::InvalidEncoding("unsupported audb1 network flag")),
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BearerNoteStatus {
    Unclaimed,
    Spent,
}

#[derive(Clone, PartialEq, Eq)]
pub struct DecodedBearerNote {
    pub token: String,
    pub version: u8,
    pub network: BearerNetwork,
    pub pool_id: u32,
    pub bundle_index: u64,
    pub memo_index: u64,
    pub secret: [u8; 32],
}

impl Drop for DecodedBearerNote {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.token.zeroize();
    }
}

impl core::fmt::Debug for DecodedBearerNote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DecodedBearerNote")
            .field("token", &"<redacted>")
            .field("version", &self.version)
            .field("network", &self.network)
            .field("pool_id", &self.pool_id)
            .field("bundle_index", &self.bundle_index)
            .field("memo_index", &self.memo_index)
            .field("secret", &"<redacted>")
            .finish()
    }
}

#[derive(Clone)]
pub struct EncodeBearerNoteParams {
    pub network: BearerNetwork,
    pub pool_id: u32,
    pub bundle_index: u64,
    pub memo_index: u64,
    pub secret: [u8; 32],
}

impl Drop for EncodeBearerNoteParams {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// Prepared static PQ symmetric bearer note ready for v2 `Deposit` (`0x12`, using `user_pre`) or
/// `Transact` (`0x14`, using `stealth_owner` + `blinding`).
#[derive(Clone)]
pub struct PreparedBearerNote {
    pub stealth_owner: [u8; 32],
    pub tweak: Zeroizing<[u8; 32]>,
    pub blinding: Zeroizing<[u8; 32]>,
    pub user_pre: [u8; 32],
    pub commitment: [u8; 32],
    pub memo_106: [u8; MEMO_ENTRY_WIRE_LEN],
    pub amount: u64,
    pub mint: [u8; 32],
    pub payment_id: [u8; MEMO_PAYMENT_ID_LEN],
}

/// Prepared dynamic PQ symmetric bearer deposit (`AUDQDYN1` XOR-masked `106 B` memo) for `Deposit 0x20`.
#[derive(Clone)]
pub struct PreparedDynamicBearerDeposit {
    pub stealth_owner: [u8; 32],
    pub user_pre: [u8; 32],
    pub tweak: Zeroizing<[u8; 32]>,
    pub blinding: Zeroizing<[u8; 32]>,
    pub dyn_memo_head_34: [u8; DYN_MEMO_HEAD_LEN],
    pub dyn_mask_72: Zeroizing<[u8; MEMO_CT_LEN]>,
    pub dynamic_memo_input_106: [u8; MEMO_ENTRY_WIRE_LEN],
}

/// Verified on-chain v2 bearer note recovered from `[BundlePage, MemoPage, SiblingPage?, NullifierPDA]`.
#[derive(Clone, PartialEq, Eq)]
pub struct InspectedBearerNote {
    pub status: BearerNoteStatus,
    pub network: BearerNetwork,
    pub owned_note: OwnedNote,
    pub mint_b58: String,
    pub payment_id_display: Option<String>,
    pub nullifier_pda: Address,
}

/// Deterministic RPC batch plan for inspecting a bearer note's `BundlePage` + `MemoPage` (+ decoys).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BearerInspectPagePlan {
    pub bundle_page_seq: u64,
    pub memo_page_seq: u64,
    pub target_bundle_pda: Address,
    pub target_memo_pda: Address,
    pub addresses: Vec<String>,
    pub target_bundle_index: usize,
    pub target_memo_index: usize,
}

/// Deterministic RPC batch plan for checking a bearer note's `NullifierPDA` spend status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BearerInspectNullifierPlan {
    pub target_nullifier_pda: Address,
    pub addresses: Vec<String>,
    pub target_nullifier_index: usize,
}

pub fn derive_bearer_seed(
    master_seed: &[u8; 32],
    bearer_index: u32,
) -> Result<Zeroizing<[u8; 32]>, ClientError> {
    if *master_seed == [0u8; 32] {
        return Err(ClientError::Crypto("master_seed must be non-zero"));
    }
    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT_BEARER_BRANCH), master_seed);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&bearer_index.to_le_bytes(), &mut *out)
        .map_err(|_| ClientError::Crypto("hkdf expand bearer_branch failed"))?;
    if *out == [0u8; 32] {
        return Err(ClientError::Crypto("derived bearer seed is zero"));
    }
    Ok(out)
}

pub fn derive_bearer_keys(secret: &[u8; 32]) -> Result<AudrenKeys, ClientError> {
    if *secret == [0u8; 32] {
        return Err(ClientError::Crypto("bearer secret must be non-zero"));
    }
    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT_BEARER_NOTE), secret);
    let mut eph_seed = Zeroizing::new([0u8; 32]);
    hk.expand(HKDF_INFO_BEARER_EPHEMERAL_SEED, &mut *eph_seed)
        .map_err(|_| ClientError::Crypto("hkdf expand bearer ephemeral_seed failed"))?;
    AudrenKeys::from_seed(&eph_seed)
}

pub fn prepare_bearer_note(
    secret: &[u8; 32],
    rand_32: [u8; 32],
    amount: u64,
    mint_32: &[u8; 32],
    payment_id: [u8; MEMO_PAYMENT_ID_LEN],
) -> Result<PreparedBearerNote, ClientError> {
    if amount == 0 {
        return Err(ClientError::InvalidProofInput("bearer note amount must be > 0"));
    }
    let keys = derive_bearer_keys(secret)?;
    let fvk = keys.full_viewing_key();
    let mut rng = StdRng::from_seed(rand_32);
    let enc = encrypt_self_note_memo_with_payment_id(&fvk, amount, mint_32, &payment_id, &mut rng)?;
    let spk = keys.spend_pk_fr()?;
    let tw = fr_from_be_bytes_strict(&enc.tweak).ok_or(ClientError::InvalidFieldElement)?;
    let bl = fr_from_be_bytes_strict(&enc.blinding).ok_or(ClientError::InvalidFieldElement)?;
    let stealth = derive_stealth_owner(spk, tw);
    let user_pre = fr_to_be_bytes(&compute_deposit_user_pre(stealth, bl));
    let cm = fr_to_be_bytes(&compute_note_commitment(
        stealth,
        derive_asset_id(mint_32),
        amount,
        bl,
    ));
    Ok(PreparedBearerNote {
        stealth_owner: enc.stealth_owner,
        tweak: enc.tweak,
        blinding: enc.blinding,
        user_pre,
        commitment: cm,
        memo_106: enc.memo_entry,
        amount,
        mint: *mint_32,
        payment_id,
    })
}

pub fn prepare_dynamic_bearer_deposit(
    secret: &[u8; 32],
    rand_32: [u8; 32],
) -> Result<PreparedDynamicBearerDeposit, ClientError> {
    let keys = derive_bearer_keys(secret)?;
    let fvk = keys.full_viewing_key();
    let mut rng = StdRng::from_seed(rand_32);
    let prep = prepare_dynamic_self_note_memo(&fvk, &mut rng)?;
    Ok(PreparedDynamicBearerDeposit {
        stealth_owner: prep.stealth_owner,
        user_pre: prep.user_pre,
        tweak: prep.tweak,
        blinding: prep.blinding,
        dyn_memo_head_34: prep.dyn_memo_head,
        dyn_mask_72: prep.dyn_mask_72,
        dynamic_memo_input_106: prep.memo_input_106,
    })
}

fn encode_uvarint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
            out.push(byte);
        } else {
            out.push(byte);
            break;
        }
    }
}

fn decode_uvarint(buf: &[u8], off: &mut usize, max_val: u64) -> Result<u64, ClientError> {
    let mut val: u64 = 0;
    let mut shift: u32 = 0;
    let start = *off;
    loop {
        if *off >= buf.len() {
            return Err(ClientError::InvalidEncoding("truncated uvarint in audb1"));
        }
        let b = buf[*off];
        *off += 1;
        if *off - start > 1 && b == 0 {
            return Err(ClientError::InvalidEncoding("non-canonical uvarint in audb1"));
        }
        if shift >= 64 || (shift == 63 && (b & 0x7f) > 1) {
            return Err(ClientError::InvalidEncoding("uvarint overflow in audb1"));
        }
        val |= u64::from(b & 0x7f) << shift;
        if val > max_val {
            return Err(ClientError::InvalidEncoding("uvarint exceeds bounds in audb1"));
        }
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

pub fn encode_bearer_note(params: &EncodeBearerNoteParams) -> Result<String, ClientError> {
    if params.bundle_index >= MAX_BUNDLES {
        return Err(ClientError::InvalidEncoding("bearer bundle_index exceeds MAX_BUNDLES"));
    }
    if params.memo_index > MAX_BUNDLES * 4 {
        return Err(ClientError::InvalidEncoding("bearer memo_index exceeds maximum"));
    }
    if params.secret == [0u8; 32] {
        return Err(ClientError::Crypto("bearer secret must be non-zero"));
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(50));
    raw.push(BEARER_VERSION_V2);
    raw.push(params.network.as_u8());
    encode_uvarint(u64::from(params.pool_id), &mut raw);
    encode_uvarint(params.bundle_index, &mut raw);
    encode_uvarint(params.memo_index, &mut raw);
    raw.extend_from_slice(&params.secret);

    let data5 = Zeroizing::new(convert_bits(&raw, 8, 5, true)?);
    let checksum = bech32m_create_checksum(BEARER_HRP, &data5);
    let mut out = String::with_capacity(BEARER_HRP.len() + 1 + data5.len() + 6);
    out.push_str(BEARER_HRP);
    out.push('1');
    for &v in data5.iter().chain(checksum.iter()) {
        out.push(BECH32_CHARSET[v as usize] as char);
    }
    Ok(out)
}

fn decode_raw_audb1(raw_token: &str) -> Result<DecodedBearerNote, ClientError> {
    if raw_token.len() < 12 || raw_token.len() > BEARER_MAX_BECH32M_LEN || !raw_token.is_ascii() {
        return Err(ClientError::InvalidEncoding("invalid audb1 bearer length"));
    }
    if raw_token.bytes().any(|b| b.is_ascii_lowercase())
        && raw_token.bytes().any(|b| b.is_ascii_uppercase())
    {
        return Err(ClientError::InvalidEncoding("mixed case not allowed in audb1"));
    }
    let mut lower = Zeroizing::new(raw_token.to_ascii_lowercase());
    let sep = lower
        .rfind('1')
        .ok_or(ClientError::InvalidEncoding("missing bech32m separator"))?;
    if &lower[..sep] != BEARER_HRP || lower.len() - sep - 1 < 7 {
        return Err(ClientError::InvalidEncoding("invalid audb1 HRP"));
    }
    let mut data5 = Zeroizing::new(Vec::with_capacity(lower.len() - sep - 1));
    for b in lower[sep + 1..].bytes() {
        let pos = BECH32_CHARSET
            .iter()
            .position(|&c| c == b)
            .ok_or(ClientError::InvalidEncoding("invalid bech32m character in audb1"))?;
        data5.push(pos as u8);
    }
    if !bech32m_verify_checksum(BEARER_HRP, &data5) {
        return Err(ClientError::InvalidEncoding("invalid audb1 checksum"));
    }
    let raw = Zeroizing::new(convert_bits(&data5[..data5.len() - 6], 5, 8, false)?);
    if raw.len() < 37 || raw[0] != BEARER_VERSION_V2 || (raw[1] & !0b11) != 0 {
        return Err(ClientError::InvalidEncoding("unsupported audb1 version or flags"));
    }
    let network = BearerNetwork::from_u8(raw[1] & 0b11)?;
    let mut off = 2usize;
    let pool_id = decode_uvarint(&raw, &mut off, u64::from(u32::MAX))? as u32;
    let bundle_index = decode_uvarint(&raw, &mut off, MAX_BUNDLES - 1)?;
    let memo_index = decode_uvarint(&raw, &mut off, MAX_BUNDLES * 4)?;
    if raw.len() - off != 32 {
        return Err(ClientError::InvalidEncoding("invalid audb1 secret length"));
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&raw[off..off + 32]);
    if secret == [0u8; 32] {
        return Err(ClientError::Crypto("bearer secret must be non-zero"));
    }
    Ok(DecodedBearerNote {
        token: std::mem::take(&mut *lower),
        version: BEARER_VERSION_V2,
        network,
        pool_id,
        bundle_index,
        memo_index,
        secret,
    })
}

fn is_canonical_ipv4(host: &str) -> bool {
    let mut count = 0usize;
    for part in host.split('.') {
        count += 1;
        if count > 4 || part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if part.len() > 1 && part.starts_with('0') {
            return false;
        }
        if part.parse::<u8>().is_err() {
            return false;
        }
    }
    count == 4
}

fn is_numeric_tail_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(hex) = label.strip_prefix("0x").or_else(|| label.strip_prefix("0X")) {
        // WHATWG URL parses bare `0x` / `0X` as numeric IPv4 tail `0` and rejects hosts like `foo.0x`.
        return hex.is_empty() || hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

fn is_valid_punycode_label(rest: &str) -> bool {
    if rest.is_empty() {
        return false;
    }
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    let (basic, encoded) = match rest.rfind('-') {
        Some(pos) => (&rest[..pos], &rest[pos + 1..]),
        None => ("", rest),
    };
    if encoded.is_empty() || !basic.is_ascii() {
        return false;
    }
    let mut output: Vec<char> = basic.chars().collect();
    let mut n: u32 = 128;
    let mut i: u32 = 0;
    let mut bias: u32 = 72;
    let bytes = encoded.as_bytes();
    let mut pos = 0usize;
    let mut decoded_non_ascii = 0usize;
    while pos < bytes.len() {
        let old_i = i;
        let mut w: u32 = 1;
        let mut k: u32 = BASE;
        loop {
            if pos >= bytes.len() {
                return false;
            }
            let b = bytes[pos];
            pos += 1;
            let digit = match b {
                b'a'..=b'z' => (b - b'a') as u32,
                b'0'..=b'9' => (b - b'0') as u32 + 26,
                _ => return false,
            };
            let Some(delta) = digit.checked_mul(w) else {
                return false;
            };
            let Some(next_i) = i.checked_add(delta) else {
                return false;
            };
            i = next_i;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            let Some(next_w) = w.checked_mul(BASE - t) else {
                return false;
            };
            w = next_w;
            k += BASE;
        }
        let out_len_plus_1 = (output.len() as u32) + 1;
        // RFC 3492 adapt(i - old_i, out_len_plus_1, old_i == 0)
        let mut d = if old_i == 0 {
            (i - old_i) / DAMP
        } else {
            (i - old_i) >> 1
        };
        d += d / out_len_plus_1;
        let mut adapt_k: u32 = 0;
        while d > ((BASE - TMIN) * TMAX) / 2 {
            d /= BASE - TMIN;
            adapt_k += BASE;
        }
        bias = adapt_k + ((BASE - TMIN + 1) * d) / (d + SKEW);

        let Some(next_n) = n.checked_add(i / out_len_plus_1) else {
            return false;
        };
        n = next_n;
        i %= out_len_plus_1;
        if n < 128 {
            return false;
        }
        let Some(ch) = char::from_u32(n) else {
            return false;
        };
        // Reject C1 controls, whitespace, uppercase, and non-IDNA symbols (matching WHATWG UTS #46
        // rejection of e.g. `xn--a.example` decoding to U+0080).
        if ch.is_control()
            || ch.is_whitespace()
            || ch.is_uppercase()
            || (!ch.is_alphanumeric() && !matches!(ch, '\u{200C}' | '\u{200D}'))
        {
            return false;
        }
        output.insert(i as usize, ch);
        decoded_non_ascii += 1;
        i += 1;
    }
    decoded_non_ascii > 0 && output.len() <= 63
}

fn is_valid_https_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    if host.starts_with('[') && host.ends_with(']') {
        let inner = &host[1..host.len() - 1];
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    let labels_ok = host.split('.').all(|label| {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        if let Some(puny_rest) = label.strip_prefix("xn--") {
            return is_valid_punycode_label(puny_rest);
        }
        true
    });
    if !labels_ok {
        return false;
    }
    // Claude R10 F1 / Codex R10 #16: Enforce WHATWG URL "ends-in-a-number" rule identically
    // across Rust/Swift/Kotlin and TypeScript: any host whose last label is numeric (or 0x hex)
    // must be a strict canonical dotted-quad IPv4 address (rejecting e.g. 1.2.3.256, 1.2.3.4.5, 12345).
    if let Some(last) = host.rsplit('.').next() {
        if is_numeric_tail_label(last) {
            return is_canonical_ipv4(host);
        }
    }
    true
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p >= 1)
}

fn parse_host_and_port(auth: &str) -> Option<(&str, Option<&str>)> {
    if auth.is_empty() || auth.contains('@') {
        return None;
    }
    if auth.starts_with('[') {
        let close = auth.find(']')?;
        let host = &auth[..=close];
        let rest = &auth[close + 1..];
        if rest.is_empty() {
            Some((host, None))
        } else if let Some(p) = rest.strip_prefix(':') {
            is_valid_port(p).then_some((host, Some(p)))
        } else {
            None
        }
    } else if let Some((h, p)) = auth.split_once(':') {
        is_valid_port(p).then_some((h, Some(p)))
    } else {
        Some((auth, None))
    }
}

fn validate_bearer_claim_base_url(raw: &str) -> Result<(), ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('%')
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(ClientError::InvalidEncoding(
            "bearer claim base URL must not contain whitespace, backslash, query, fragment, or percent-encoding",
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let valid_origin = if let Some(rest) = lower.strip_prefix("https://") {
        let auth = rest.split('/').next().unwrap_or("");
        parse_host_and_port(auth).is_some_and(|(host, _)| is_valid_https_host(host))
    } else if let Some(rest) = lower.strip_prefix("http://") {
        let auth = rest.split('/').next().unwrap_or("");
        parse_host_and_port(auth)
            .is_some_and(|(host, _)| host == "localhost" || host == "127.0.0.1" || host == "[::1]")
    } else {
        false
    };
    if !valid_origin || lower.contains("audb1") {
        return Err(ClientError::InvalidEncoding("invalid bearer claim base URL"));
    }
    Ok(())
}

pub fn build_bearer_claim_uri(
    token: &str,
    base_url: Option<&str>,
) -> Result<String, ClientError> {
    let decoded = decode_raw_audb1(token.trim())?;
    match base_url {
        None => Ok(format!("audren:claim#{}", decoded.token)),
        Some(raw) => {
            validate_bearer_claim_base_url(raw)?;
            Ok(format!("{}#{}", raw.trim(), decoded.token))
        }
    }
}

pub fn decode_bearer_note(input: &str) -> Result<DecodedBearerNote, ClientError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ClientError::InvalidEncoding("empty bearer input"));
    }
    // Check scheme prefix strictly without copying/lowercasing the secret `#fragment` into heap!
    let has_prefix_ci = |p: &str| {
        trimmed.len() >= p.len()
            && trimmed.is_char_boundary(p.len())
            && trimmed[..p.len()].eq_ignore_ascii_case(p)
    };
    if has_prefix_ci("audren:") || has_prefix_ci("https://") || has_prefix_ci("http://") {
        let (before_hash, frag) = trimmed
            .split_once('#')
            .ok_or(ClientError::InvalidEncoding(
                "bearer claim URI must place audb1 strictly in #fragment",
            ))?;
        if has_prefix_ci("audren:") {
            if !before_hash.eq_ignore_ascii_case("audren:claim") {
                return Err(ClientError::InvalidEncoding(
                    "native bearer claim URI must use exact `audren:claim#<audb1...>` action",
                ));
            }
        } else {
            validate_bearer_claim_base_url(before_hash)?;
        }
        return decode_raw_audb1(frag.trim());
    }
    decode_raw_audb1(trimmed)
}

/// Plan decoy-padded RPC batch for inspecting a bearer note's `BundlePage` + `MemoPage`.
pub fn plan_bearer_inspect_pages(
    decoded: &DecodedBearerNote,
    program_id: Option<&Address>,
    total_bundles: u64,
    total_memos: u64,
) -> Result<BearerInspectPagePlan, ClientError> {
    let pid = program_id
        .copied()
        .unwrap_or_else(|| Address::new_from_array(AUDREN_PROGRAM_ID));
    let keys = derive_bearer_keys(&decoded.secret)?;
    let decoy_key = derive_decoy_key(&keys.nk)?;

    let b_seq = decoded.bundle_index / (BUNDLES_PER_PAGE as u64);
    let m_seq = decoded.memo_index / (MEMO_NOTES_PER_PAGE as u64);
    let (target_bundle_pda, _) = derive_bundle_pda(&pid, decoded.pool_id, b_seq);
    let (target_memo_pda, _) = derive_memo_pda(&pid, decoded.pool_id, m_seq);

    let mut set: BTreeSet<String> = BTreeSet::new();
    set.insert(target_bundle_pda.to_string());
    set.insert(target_memo_pda.to_string());

    let mut bundle_seqs: BTreeSet<u64> = BTreeSet::new();
    let mut memo_seqs: BTreeSet<u64> = BTreeSet::new();
    bundle_seqs.insert(b_seq);
    memo_seqs.insert(m_seq);

    let b_pages = total_bundles.div_ceil(BUNDLES_PER_PAGE as u64).max(b_seq + 1);
    let m_pages = total_memos.div_ceil(MEMO_NOTES_PER_PAGE as u64).max(m_seq + 1);
    for i in 0..3u64 {
        let mut h = Sha256::new();
        h.update(KDF_DOMAIN_BEARER_PAGE_DECOY);
        h.update(*decoy_key);
        h.update(i.to_le_bytes());
        let d: [u8; 32] = h.finalize().into();
        let db = u64::from_le_bytes(d[0..8].try_into().unwrap()) % b_pages;
        let dm = u64::from_le_bytes(d[8..16].try_into().unwrap()) % m_pages;
        bundle_seqs.insert(db);
        memo_seqs.insert(dm);
    }
    if b_pages > 1 && bundle_seqs.len() < 2 {
        bundle_seqs.insert((b_seq + 1) % b_pages);
    }
    if m_pages > 1 && memo_seqs.len() < 2 {
        memo_seqs.insert((m_seq + 1) % m_pages);
    }
    for db in bundle_seqs {
        set.insert(derive_bundle_pda(&pid, decoded.pool_id, db).0.to_string());
    }
    for dm in memo_seqs {
        set.insert(derive_memo_pda(&pid, decoded.pool_id, dm).0.to_string());
    }
    let addresses: Vec<String> = set.into_iter().collect();
    let target_bundle_index = addresses
        .iter()
        .position(|s| s == &target_bundle_pda.to_string())
        .unwrap();
    let target_memo_index = addresses
        .iter()
        .position(|s| s == &target_memo_pda.to_string())
        .unwrap();
    Ok(BearerInspectPagePlan {
        bundle_page_seq: b_seq,
        memo_page_seq: m_seq,
        target_bundle_pda,
        target_memo_pda,
        addresses,
        target_bundle_index,
        target_memo_index,
    })
}

/// Plan decoy-padded RPC batch for checking a bearer note's `NullifierPDA` spend status.
///
/// PRIVACY NOTE: Synthetic random decoy nullifier PDAs are always uninitialized on-chain, so once a
/// bearer note IS spent, the single existing account in the batch can be identified retroactively by
/// the RPC. Whenever possible, prefer checking spend status via [`CompactWalletStore`] sequential
/// `NullifierPage` streaming or supply real existing pool nullifier PDAs via
/// [`plan_bearer_inspect_nullifiers_with_decoys`].
pub fn plan_bearer_inspect_nullifiers(
    decoded: &DecodedBearerNote,
    nullifier_32: &[u8; 32],
    program_id: Option<&Address>,
    decoy_count: usize,
) -> Result<BearerInspectNullifierPlan, ClientError> {
    plan_bearer_inspect_nullifiers_with_decoys(decoded, nullifier_32, program_id, decoy_count, &[])
}

/// Plan decoy-padded RPC batch for checking a bearer note's `NullifierPDA` spend status using
/// caller-supplied real pool nullifier PDAs (e.g., sampled from recent on-chain `NullifierPDA`s)
/// so spent bearer notes remain indistinguishable from spent decoys.
pub fn plan_bearer_inspect_nullifiers_with_decoys(
    decoded: &DecodedBearerNote,
    nullifier_32: &[u8; 32],
    program_id: Option<&Address>,
    decoy_count: usize,
    real_decoy_pdas: &[Address],
) -> Result<BearerInspectNullifierPlan, ClientError> {
    let pid = program_id
        .copied()
        .unwrap_or_else(|| Address::new_from_array(AUDREN_PROGRAM_ID));
    let keys = derive_bearer_keys(&decoded.secret)?;
    let decoy_key = derive_decoy_key(&keys.nk)?;
    let (target_nullifier_pda, _) = derive_nullifier_pda(&pid, decoded.pool_id, nullifier_32);

    let cap = decoy_count.min(MAX_BEARER_INSPECT_DECOY_NULLIFIERS);
    let mut set: BTreeSet<String> = BTreeSet::new();
    set.insert(target_nullifier_pda.to_string());
    for d in real_decoy_pdas {
        if set.len() > cap {
            break;
        }
        set.insert(d.to_string());
    }
    let mut nonce = 0u64;
    while set.len() < 1 + cap {
        let mut h = Sha256::new();
        h.update(KDF_DOMAIN_BEARER_NF_DECOY);
        h.update(*decoy_key);
        h.update(nullifier_32);
        h.update(nonce.to_le_bytes());
        let nf_decoy = audren_core::mask_to_fr_be(h.finalize().into());
        set.insert(derive_nullifier_pda(&pid, decoded.pool_id, &nf_decoy).0.to_string());
        nonce += 1;
    }
    let addresses: Vec<String> = set.into_iter().collect();
    let target_nullifier_index = addresses
        .iter()
        .position(|s| s == &target_nullifier_pda.to_string())
        .unwrap();
    Ok(BearerInspectNullifierPlan {
        target_nullifier_pda,
        addresses,
        target_nullifier_index,
    })
}

/// Cryptographically verify an on-chain v2 bearer note from its raw `BundlePage`, `MemoPage`,
/// optional `SiblingPage` (when created by `Transact` / `ExecViaEscrow`), and `NullifierPDA` status.
#[allow(clippy::too_many_arguments)]
pub fn verify_bearer_note_from_accounts(
    decoded: &DecodedBearerNote,
    bundle_page_raw: &[u8],
    memo_page_raw: &[u8],
    sibling_page_raw: Option<&[u8]>,
    nullifier_pda_owned_by_program: bool,
    program_id: Option<&Address>,
) -> Result<InspectedBearerNote, ClientError> {
    let pid = program_id
        .copied()
        .unwrap_or_else(|| Address::new_from_array(AUDREN_PROGRAM_ID));
    let keys = derive_bearer_keys(&decoded.secret)?;
    let fvk = keys.full_viewing_key();

    let b_seq = decoded.bundle_index / (BUNDLES_PER_PAGE as u64);
    let b_slot = (decoded.bundle_index % (BUNDLES_PER_PAGE as u64)) as usize;
    if bundle_page_raw.len() != BUNDLE_PAGE_LEN
        || bundle_page_raw[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] != BUNDLE_MAGIC
        || bundle_page_raw[PG_OFF_VERSION] != PROTOCOL_VERSION
        || read_u32(bundle_page_raw, PG_OFF_POOL_ID) != decoded.pool_id
        || read_u64(bundle_page_raw, PG_OFF_PAGE_SEQ) != b_seq
        || (read_u16(bundle_page_raw, PG_OFF_COUNT) as usize) <= b_slot
    {
        return Err(ClientError::InvalidEncoding("invalid bearer BundlePage"));
    }
    let bundle_leaf = read_32(bundle_page_raw, BN_OFF_BUNDLES + b_slot * 32);

    let m_seq = decoded.memo_index / (MEMO_NOTES_PER_PAGE as u64);
    let m_slot = (decoded.memo_index % (MEMO_NOTES_PER_PAGE as u64)) as usize;
    if memo_page_raw.len() != MEMO_PAGE_LEN
        || memo_page_raw[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] != MEMO_MAGIC
        || memo_page_raw[PG_OFF_VERSION] != PROTOCOL_VERSION
        || read_u32(memo_page_raw, PG_OFF_POOL_ID) != decoded.pool_id
        || read_u64(memo_page_raw, PG_OFF_PAGE_SEQ) != m_seq
        || (read_u16(memo_page_raw, PG_OFF_COUNT) as usize) <= m_slot
    {
        return Err(ClientError::InvalidEncoding("invalid bearer MemoPage"));
    }
    let meta = MemoMeta::decode(
        &memo_page_raw[MM_OFF_METAS + m_slot * MEMO_META_LEN
            ..MM_OFF_METAS + (m_slot + 1) * MEMO_META_LEN],
    )
    .ok_or(ClientError::InvalidEncoding("corrupt bearer MemoMeta"))?;
    if u64::from(meta.bundle_index) != decoded.bundle_index {
        return Err(ClientError::InvalidEncoding(
            "bearer MemoMeta bundle_index mismatch",
        ));
    }

    let mut memo_entry = [0u8; MEMO_ENTRY_WIRE_LEN];
    memo_entry[0..2].copy_from_slice(
        &memo_page_raw[MM_OFF_VIEW_TAGS + m_slot * 2..MM_OFF_VIEW_TAGS + (m_slot + 1) * 2],
    );
    memo_entry[2..34].copy_from_slice(
        &memo_page_raw
            [MM_OFF_EPHEMERAL_PKS + m_slot * 32..MM_OFF_EPHEMERAL_PKS + (m_slot + 1) * 32],
    );
    memo_entry[34..106].copy_from_slice(
        &memo_page_raw
            [MM_OFF_CIPHERTEXTS + m_slot * MEMO_CT_LEN..MM_OFF_CIPHERTEXTS + (m_slot + 1) * MEMO_CT_LEN],
    );

    let is_dynamic = (meta.flags & MEMO_META_FLAG_DYNAMIC) != 0;
    let is_refund = (meta.flags & MEMO_META_FLAG_REFUND) != 0;
    let dec = try_decrypt_memo_entry(&fvk, &memo_entry, None, is_dynamic, is_refund)
        .ok_or(ClientError::Crypto("bearer memo decryption failed"))?;

    let sib_rec = if meta.sibling_index != MEMO_INDEX_NONE {
        let raw = sibling_page_raw
            .ok_or(ClientError::WitnessNotFound("SiblingPage required for bearer note"))?;
        let s_seq = u64::from(meta.sibling_index) / (SIBLINGS_PER_PAGE as u64);
        let s_slot = (u64::from(meta.sibling_index) % (SIBLINGS_PER_PAGE as u64)) as usize;
        if raw.len() != SIBLING_PAGE_LEN
            || raw[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] != SIBLING_MAGIC
            || raw[PG_OFF_VERSION] != PROTOCOL_VERSION
            || read_u32(raw, PG_OFF_POOL_ID) != decoded.pool_id
            || read_u64(raw, PG_OFF_PAGE_SEQ) != s_seq
            || (read_u16(raw, PG_OFF_COUNT) as usize) <= s_slot
        {
            return Err(ClientError::InvalidEncoding("invalid bearer SiblingPage"));
        }
        Some(
            SiblingRecord::decode(&raw[SB_OFF_RECORDS + s_slot * 192..SB_OFF_RECORDS + (s_slot + 1) * 192])
                .ok_or(ClientError::InvalidEncoding("corrupt bearer SiblingRecord"))?,
        )
    } else {
        None
    };

    let mut owned_note = build_verified_owned_note(
        decoded.pool_id,
        &fvk,
        decoded.memo_index,
        meta,
        &dec,
        bundle_leaf,
        sib_rec,
    )?;
    owned_note.spent = nullifier_pda_owned_by_program;
    let (nullifier_pda, _) = derive_nullifier_pda(&pid, decoded.pool_id, &owned_note.nullifier);
    let mint_b58 = bs58::encode(owned_note.mint).into_string();
    let payment_id_display = format_payment_id(&owned_note.payment_id);

    Ok(InspectedBearerNote {
        status: if nullifier_pda_owned_by_program {
            BearerNoteStatus::Spent
        } else {
            BearerNoteStatus::Unclaimed
        },
        network: decoded.network,
        owned_note,
        mint_b58,
        payment_id_display,
        nullifier_pda,
    })
}

/// Derive a decoy-padded `SiblingPage` RPC batch once `MemoMeta.sibling_index != MEMO_INDEX_NONE`,
/// avoiding fetching the target `SiblingPage` alone.
pub fn plan_bearer_inspect_siblings(
    decoded: &DecodedBearerNote,
    program_id: Option<&Address>,
    sibling_index: u32,
    total_siblings: u64,
) -> Result<(Address, Vec<String>, usize), ClientError> {
    let pid = program_id
        .copied()
        .unwrap_or_else(|| Address::new_from_array(AUDREN_PROGRAM_ID));
    let keys = derive_bearer_keys(&decoded.secret)?;
    let decoy_key = derive_decoy_key(&keys.nk)?;
    let s_seq = u64::from(sibling_index) / (SIBLINGS_PER_PAGE as u64);
    let (target_pda, _) = derive_sibling_pda(&pid, decoded.pool_id, s_seq);
    let mut set: BTreeSet<String> = BTreeSet::new();
    set.insert(target_pda.to_string());
    let s_pages = total_siblings.div_ceil(SIBLINGS_PER_PAGE as u64).max(s_seq + 1);
    for i in 0..3u64 {
        let mut h = Sha256::new();
        h.update(KDF_DOMAIN_BEARER_PAGE_DECOY);
        h.update(b"sibling");
        h.update(*decoy_key);
        h.update(i.to_le_bytes());
        let d: [u8; 32] = h.finalize().into();
        let ds = u64::from_le_bytes(d[0..8].try_into().unwrap()) % s_pages;
        set.insert(derive_sibling_pda(&pid, decoded.pool_id, ds).0.to_string());
    }
    if s_pages > 1 && set.len() < 2 {
        let fallback_seq = (s_seq + 1) % s_pages;
        set.insert(derive_sibling_pda(&pid, decoded.pool_id, fallback_seq).0.to_string());
    }
    let addresses: Vec<String> = set.into_iter().collect();
    let target_idx = addresses
        .iter()
        .position(|s| s == &target_pda.to_string())
        .unwrap();
    Ok((target_pda, addresses, target_idx))
}

/// Derive the `SiblingPage` PDA for a bearer note once `MemoMeta.sibling_index != MEMO_INDEX_NONE`.
pub fn derive_bearer_sibling_pda(
    program_id: &Address,
    pool_id: u32,
    sibling_index: u32,
) -> Address {
    let s_seq = u64::from(sibling_index) / (SIBLINGS_PER_PAGE as u64);
    derive_sibling_pda(program_id, pool_id, s_seq).0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_bearer_encode_decode_fragment_uri_and_note_prep_roundtrip() {
        let master = [0x77u8; 32];
        let secret = derive_bearer_seed(&master, 0).unwrap();
        let token = encode_bearer_note(&EncodeBearerNoteParams {
            network: BearerNetwork::Mainnet,
            pool_id: 0,
            bundle_index: 123,
            memo_index: 456,
            secret: *secret,
        })
        .unwrap();
        assert!(token.starts_with("audb1"));
        let decoded = decode_bearer_note(&token).unwrap();
        assert_eq!(decoded.bundle_index, 123);
        assert_eq!(decoded.memo_index, 456);
        assert_eq!(decoded.secret, *secret);

        let uri = build_bearer_claim_uri(&token, Some("https://audren.xyz/claim")).unwrap();
        assert_eq!(decode_bearer_note(&uri).unwrap().bundle_index, 123);
        assert!(decode_bearer_note(&format!("https://audren.xyz/claim?t={token}")).is_err());
        for bad in [
            "https:///evil.com",
            "https://ex_ample.com",
            "https://-bad-.com",
            "https://a..b",
            "https://evil.com\\x",
            "https://audren.xyz/foo\\bar",
            "https://bücher.example",
            "https://[1::2::3]/claim",
            "https://192.0.2.256/claim",
            "https://1.2.3/claim",
            "https://2130706433/claim",
            "https://192.0.02.1/claim",
            "https://foo.0x1/claim",
            "https://foo.0x/claim",
            "https://foo.0X/claim",
            "https://1.2.3.0x/claim",
            "https://xn--a.example/claim",
            "https://xn--.example/claim",
            "https://xn--abc-.example/claim",
        ] {
            assert!(build_bearer_claim_uri(&token, Some(bad)).is_err(), "must reject {bad}");
        }
        assert!(build_bearer_claim_uri(&token, Some("https://xn--bcher-kva.example/claim")).is_ok());
        assert!(build_bearer_claim_uri(&token, Some("https://[::1]/claim")).is_ok());
        assert!(build_bearer_claim_uri(&token, Some("https://192.0.2.1/claim")).is_ok());

        let prep = prepare_bearer_note(&secret, [0x99u8; 32], 50_000, &audren_core::WSOL_MINT, [0u8; 14])
            .unwrap();
        let keys = derive_bearer_keys(&secret).unwrap();
        let dec = try_decrypt_memo_entry(&keys.full_viewing_key(), &prep.memo_106, None, false, false)
            .expect("bearer key decrypts PQ symmetric bearer memo");
        assert_eq!(dec.amount, 50_000);
        assert_eq!(dec.stealth_owner, prep.stealth_owner);
    }
}
