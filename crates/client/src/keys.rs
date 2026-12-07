//! Canonical Audren v1 key hierarchy, BIP-350 Bech32m `aud1...` stealth addresses,
//! versioned `106 B` SoA note memos (`72 B` AEAD ciphertext with `34 B` header AAD),
//! Mode 1 `SelectiveDisclosureProof`, Mode 2 `FullViewingKey` (`spend_pk`, `nk`, `view_sk`, `view_pk`),
//! and deterministic `DefiSessionKeypair` for stateful account-bound Solana DeFi.

use core::str::FromStr;

use ark_bn254::Fr;
use ark_ff::PrimeField;
use audren_circuits::{
    note::{
        compute_note_commitment, compute_real_nullifier, derive_asset_id, derive_nullifier_key,
        derive_spend_pk, derive_stealth_owner,
    },
    poseidon::{fr_from_be_bytes_strict, fr_to_be_bytes},
};
use audren_core::{
    instruction::{
        KDF_DOMAIN_BLIND, KDF_DOMAIN_DYN_BLIND, KDF_DOMAIN_DYN_MASK, KDF_DOMAIN_DYN_TWEAK,
        KDF_DOMAIN_MEMO_KEY, KDF_DOMAIN_MEMO_NONCE, KDF_DOMAIN_REFUND_BLIND,
        KDF_DOMAIN_REFUND_MASK_0, KDF_DOMAIN_REFUND_MASK_1, KDF_DOMAIN_REFUND_MASK_2,
        KDF_DOMAIN_TWEAK, KDF_DOMAIN_VIEW_TAG,
    },
    layout::{
        DYN_MEMO_HEAD_LEN, DYN_MEMO_MAGIC, DYN_REFUND_MAGIC, MEMO_CT_LEN, MEMO_ENTRY_WIRE_LEN,
        MEMO_PAYMENT_ID_LEN, MEMO_PLAINTEXT_LEN, MEMO_VERSION_V1,
    },
};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use solana_address::Address;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret as X25519Sec};
use zeroize::{Zeroize, Zeroizing};

use crate::ClientError;

const ADDR_VERSION_V1: u8 = 0x01;
const ADDR_HRP: &str = "aud";
const BECH32M_CONST: u32 = 0x2bc8_30a3;
pub(crate) const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const MAX_BECH32M_LEN: usize = 128;
const X25519_PROBE_SCALAR: [u8; 32] = [0x09; 32];

/// Verify an X25519 public key is contributory (rejects all-zero and Curve25519 order-8 low-order
/// points using the fixed RFC 7748 probe scalar `[0x09; 32]`).
pub fn is_contributory_x25519_point(view_pk: &[u8; 32]) -> bool {
    X25519Sec::from(X25519_PROBE_SCALAR)
        .diffie_hellman(&X25519Pub::from(*view_pk))
        .was_contributory()
}

const HKDF_SALT_ROOT: &[u8] = b"audren/v1/root";
const HKDF_INFO_SPEND_SK: &[u8] = b"audren/v1/spend_sk";
const HKDF_INFO_VIEW_SK: &[u8] = b"audren/v1/view_sk";
const HKDF_SALT_SUBACCOUNT: &[u8] = b"audren/v1/subaccount";
const HKDF_SALT_DEFI_SESSION: &[u8] = b"audren/v1/defi_session";

/// Canonical HKDF salt & info for post-quantum symmetric self-note memos (`nk`-rooted).
pub const HKDF_SALT_SELF_MEMO_ROOT: &[u8] = b"audren/v1/self_memo_root";
pub const HKDF_INFO_SELF_MEMO_KEY: &[u8] = b"audren/v1/self_memo_key";
/// Canonical HKDF salt & info for post-quantum Rendezvous HRW decoy selection (`nk`-rooted).
pub const HKDF_SALT_DECOY_ROOT: &[u8] = b"audren/v1/decoy_root";
pub const HKDF_INFO_DECOY_KEY: &[u8] = b"audren/v1/decoy_key";
/// Canonical SHA-256 domain separator for symmetric self-memo shared secret derivation.
pub const KDF_DOMAIN_SELF_SHARED: &[u8] = b"audren/v1/self_shared";
const KDF_DOMAIN_HIT_DEDUP: &[u8] = b"audren/v1/hit_dedup";
const KDF_DOMAIN_HIT_DEDUP_SELF: &[u8] = b"audren/v1/hit_dedup_self";

/// Curve25519 field prime `p = 2^255 - 19` in 32-byte little-endian encoding.
const CURVE25519_P_LE: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

/// Validate a 32-byte big-endian BN254 nullifier key `nk`: must be non-zero and strictly `< r`.
pub fn validate_nk(nk: &[u8; 32]) -> Result<(), ClientError> {
    if *nk == [0u8; 32] || !audren_core::is_canonical_fr(nk) {
        return Err(ClientError::InvalidFieldElement);
    }
    Ok(())
}

/// Derive the 32-byte symmetric self-memo root key from `nk` via HKDF-SHA256:
/// `HKDF-SHA256(ikm = nk, salt = "audren/v1/self_memo_root", info = "audren/v1/self_memo_key")`.
pub fn derive_self_memo_key(nk: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, ClientError> {
    validate_nk(nk)?;
    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT_SELF_MEMO_ROOT), nk);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(HKDF_INFO_SELF_MEMO_KEY, &mut *out)
        .map_err(|_| ClientError::Crypto("hkdf expand self_memo_key failed"))?;
    Ok(out)
}

/// Derive the 32-byte Rendezvous HRW decoy key from `nk` via HKDF-SHA256:
/// `HKDF-SHA256(ikm = nk, salt = "audren/v1/decoy_root", info = "audren/v1/decoy_key")`.
pub fn derive_decoy_key(nk: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, ClientError> {
    validate_nk(nk)?;
    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT_DECOY_ROOT), nk);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(HKDF_INFO_DECOY_KEY, &mut *out)
        .map_err(|_| ClientError::Crypto("hkdf expand decoy_key failed"))?;
    Ok(out)
}

/// Returns `true` iff `u` (32-byte little-endian) is strictly `< 2^255 - 19` (canonical Curve25519
/// u-coordinate, rejecting bit-255 == 1 and the 19 non-canonical `[2^255 - 19 .. 2^255 - 1]` encodings).
#[inline]
fn is_canonical_curve25519_u(u: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if u[i] < CURVE25519_P_LE[i] {
            return true;
        }
        if u[i] > CURVE25519_P_LE[i] {
            return false;
        }
    }
    false
}

#[inline]
fn derive_self_shared(self_memo_key: &[u8; 32], epk: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(KDF_DOMAIN_SELF_SHARED);
    h.update(self_memo_key);
    h.update(epk);
    Zeroizing::new(h.finalize().into())
}

// =============================================================================
// Canonical BIP-350 Bech32m (zero dependencies, up to 128 chars for 65 B payload)
// =============================================================================

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, &g) in GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let bytes = hrp.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 2 + 1);
    for &b in bytes {
        out.push(b >> 5);
    }
    out.push(0);
    for &b in bytes {
        out.push(b & 31);
    }
    out
}

pub(crate) fn bech32m_create_checksum(hrp: &str, data: &[u8]) -> [u8; 6] {
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&values) ^ BECH32M_CONST;
    let mut out = [0u8; 6];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = ((polymod >> (5 * (5 - i))) & 31) as u8;
    }
    out
}

pub(crate) fn bech32m_verify_checksum(hrp: &str, data_with_checksum: &[u8]) -> bool {
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(data_with_checksum);
    bech32_polymod(&values) == BECH32M_CONST
}

pub(crate) fn convert_bits(
    data: &[u8],
    from_bits: u32,
    to_bits: u32,
    pad: bool,
) -> Result<Vec<u8>, ClientError> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv: u32 = (1 << to_bits) - 1;
    let max_acc: u32 = (1 << (from_bits + to_bits - 1)) - 1;
    let mut out = Vec::with_capacity((data.len() * from_bits as usize).div_ceil(to_bits as usize));

    for &value in data {
        let v = u32::from(value);
        if (v >> from_bits) != 0 {
            return Err(ClientError::InvalidEncoding("invalid bech32m bit group"));
        }
        acc = ((acc << from_bits) | v) & max_acc;
        bits += from_bits;
        while bits >= to_bits {
            bits -= to_bits;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }

    if pad {
        if bits > 0 {
            out.push(((acc << (to_bits - bits)) & maxv) as u8);
        }
    } else if bits >= from_bits || ((acc << (to_bits - bits)) & maxv) != 0 {
        return Err(ClientError::InvalidEncoding(
            "non-zero trailing pad bits in bech32m",
        ));
    }
    Ok(out)
}

pub(crate) fn bech32_char_value(b: u8) -> Option<u8> {
    BECH32_CHARSET
        .iter()
        .position(|&c| c == b)
        .map(|pos| pos as u8)
}

/// Full Audren shielded keypair derived deterministically from a 32-byte master seed.
#[derive(Clone)]
pub struct AudrenKeys {
    pub spend_sk: Fr,
    pub spend_pk: Fr,
    pub nk: Fr,
    pub view_sk: [u8; 32],
    pub view_pk: [u8; 32],
}

impl std::fmt::Debug for AudrenKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AudrenKeys")
            .field("spend_sk", &"<redacted>")
            .field("spend_pk", &bs58::encode(fr_to_be_bytes(&self.spend_pk)).into_string())
            .field("nk", &"<redacted>")
            .field("view_sk", &"<redacted>")
            .field("view_pk", &bs58::encode(self.view_pk).into_string())
            .finish()
    }
}

impl Drop for AudrenKeys {
    fn drop(&mut self) {
        self.spend_sk.zeroize();
        self.nk.zeroize();
        self.view_sk.zeroize();
    }
}

impl AudrenKeys {
    /// Derive `(spend_sk, spend_pk, nk, view_sk, view_pk)` from a 32-byte master seed via HKDF-SHA256.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT_ROOT), seed);

        let mut spend_raw = Zeroizing::new([0u8; 32]);
        hk.expand(HKDF_INFO_SPEND_SK, &mut *spend_raw)
            .expect("32-byte HKDF expand");
        let spend_masked = Zeroizing::new(audren_core::mask_to_fr_be(*spend_raw));
        let spend_sk = Fr::from_be_bytes_mod_order(&*spend_masked);

        let mut view_sk = Zeroizing::new([0u8; 32]);
        hk.expand(HKDF_INFO_VIEW_SK, &mut *view_sk)
            .expect("32-byte HKDF expand");
        let vsec = X25519Sec::from(*view_sk);
        let vpub = X25519Pub::from(&vsec);

        Self {
            spend_sk,
            spend_pk: derive_spend_pk(spend_sk),
            nk: derive_nullifier_key(spend_sk),
            view_sk: vsec.to_bytes(),
            view_pk: vpub.to_bytes(),
        }
    }

    /// Derive a cryptographically isolated sub-account (`account_index == 0` is primary).
    pub fn from_seed_subaccount(seed: &[u8; 32], account_index: u32) -> Self {
        if account_index == 0 {
            return Self::from_seed(seed);
        }
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT_SUBACCOUNT), seed);
        let mut child = Zeroizing::new([0u8; 32]);
        hk.expand(&account_index.to_le_bytes(), &mut *child)
            .expect("32-byte HKDF expand");
        Self::from_seed(&child)
    }

    /// Derive a read-only Mode 2 `FullViewingKey` scoped strictly to HD sub-account `account_index`
    /// (e.g. `#2 Merchant` or `#3 Payroll`), zeroizing temporary spend key material on drop.
    pub fn export_subaccount_full_viewing_key(seed: &[u8; 32], account_index: u32) -> FullViewingKey {
        Self::from_seed_subaccount(seed, account_index).full_viewing_key()
    }

    /// Generate a fresh random Audren keypair.
    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *seed);
        Self::from_seed(&seed)
    }

    /// Public BIP-350 Bech32m `aud1...` stealth meta-address (accepts SOL/WSOL, Classic SPL, and Token-2022).
    pub fn address(&self) -> AudrenAddress {
        AudrenAddress {
            spend_pk: fr_to_be_bytes(&self.spend_pk),
            view_pk: self.view_pk,
        }
    }

    /// Export Mode 2 read-only `FullViewingKey` (detects both incoming notes AND outgoing
    /// spends via `nk`, with zero spend authority).
    pub fn full_viewing_key(&self) -> FullViewingKey {
        FullViewingKey {
            spend_pk: fr_to_be_bytes(&self.spend_pk),
            nk: fr_to_be_bytes(&self.nk),
            view_sk: self.view_sk,
            view_pk: self.view_pk,
        }
    }

    /// Derive a deterministic Solana Ed25519 keypair for stateful account-bound DeFi protocols
    /// (lending borrows, perpetual margin accounts, CLMM LP NFTs).
    ///
    /// **Privacy Boundary (Honest Threat Model):** Each `session_index` produces an independent
    /// pseudonymous Solana wallet unlinkable to the user's primary public wallet or other sessions
    /// (when funded via relayed `Transact` WSOL unwrap and swept back via zero-dust
    /// `Deposit(DEPOSIT_FLAG_NATIVE_SOL | DEPOSIT_FLAG_FEE_FROM_AMOUNT)`). However, all positions
    /// and transactions executed BY that session wallet on external DeFi protocols remain public on Solana.
    pub fn derive_defi_session_keypair(seed: &[u8; 32], session_index: u32) -> DefiSessionKeypair {
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT_DEFI_SESSION), seed);
        let mut secret_seed = Zeroizing::new([0u8; 32]);
        hk.expand(&session_index.to_le_bytes(), &mut *secret_seed)
            .expect("32-byte HKDF expand");
        let signing = SigningKey::from_bytes(&secret_seed);
        let pubkey = signing.verifying_key().to_bytes();
        DefiSessionKeypair {
            session_index,
            secret_seed: *secret_seed,
            pubkey,
        }
    }
}

/// Deterministic Ed25519 keypair for stateful DeFi interactions (`session_index = 0, 1, 2, ...`).
/// Recoverable from the single 32-byte Audren master seed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefiSessionKeypair {
    pub session_index: u32,
    pub secret_seed: [u8; 32],
    pub pubkey: [u8; 32],
}

impl Drop for DefiSessionKeypair {
    fn drop(&mut self) {
        self.secret_seed.zeroize();
    }
}

impl std::fmt::Debug for DefiSessionKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DefiSessionKeypair")
            .field("session_index", &self.session_index)
            .field("pubkey", &bs58::encode(self.pubkey).into_string())
            .field("secret_seed", &"<redacted>")
            .finish()
    }
}

/// Public Audren v1 stealth address encoded as canonical BIP-350 Bech32m
/// (`hrp = "aud"`, 65-byte payload `[0x01 | spend_pk_be[32] | view_pk[32]]`, `114` chars total).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudrenAddress {
    pub spend_pk: [u8; 32],
    pub view_pk: [u8; 32],
}

impl AudrenAddress {
    pub fn encode(&self) -> Result<String, ClientError> {
        if !audren_core::is_canonical_fr(&self.spend_pk) {
            return Err(ClientError::InvalidFieldElement);
        }
        if !is_contributory_x25519_point(&self.view_pk) {
            return Err(ClientError::Crypto("low-order X25519 public key"));
        }
        let mut raw = [0u8; 65];
        raw[0] = ADDR_VERSION_V1;
        raw[1..33].copy_from_slice(&self.spend_pk);
        raw[33..65].copy_from_slice(&self.view_pk);
        let data5 = convert_bits(&raw, 8, 5, true)?;
        let checksum = bech32m_create_checksum(ADDR_HRP, &data5);
        let mut out = String::with_capacity(ADDR_HRP.len() + 1 + data5.len() + checksum.len());
        out.push_str(ADDR_HRP);
        out.push('1');
        for &v in &data5 {
            out.push(BECH32_CHARSET[v as usize] as char);
        }
        for &v in &checksum {
            out.push(BECH32_CHARSET[v as usize] as char);
        }
        Ok(out)
    }

    pub fn decode(s: &str) -> Result<Self, ClientError> {
        if s.is_empty() || s.len() > MAX_BECH32M_LEN {
            return Err(ClientError::InvalidEncoding(
                "invalid aud1 bech32m address length",
            ));
        }
        let mut has_lower = false;
        let mut has_upper = false;
        for b in s.bytes() {
            if !(33..=126).contains(&b) {
                return Err(ClientError::InvalidEncoding(
                    "invalid ASCII character in aud1 address",
                ));
            }
            if b.is_ascii_lowercase() {
                has_lower = true;
            } else if b.is_ascii_uppercase() {
                has_upper = true;
            }
        }
        if has_lower && has_upper {
            return Err(ClientError::InvalidEncoding(
                "mixed case not allowed in bech32m address",
            ));
        }
        let lower = s.to_ascii_lowercase();
        let sep = lower
            .rfind('1')
            .ok_or(ClientError::InvalidEncoding("missing bech32m separator"))?;
        if sep == 0 || lower.len() - sep - 1 < 6 {
            return Err(ClientError::InvalidEncoding(
                "malformed bech32m hrp or checksum",
            ));
        }
        let hrp = &lower[..sep];
        if hrp != ADDR_HRP {
            return Err(ClientError::InvalidEncoding(
                "address HRP must be \"aud\"",
            ));
        }
        let data_part = &lower[sep + 1..];
        let mut data_5bit = Vec::with_capacity(data_part.len());
        for b in data_part.bytes() {
            let v = bech32_char_value(b)
                .ok_or(ClientError::InvalidEncoding("invalid bech32m character"))?;
            data_5bit.push(v);
        }
        if !bech32m_verify_checksum(hrp, &data_5bit) {
            return Err(ClientError::InvalidEncoding(
                "invalid bech32m checksum in aud1 address",
            ));
        }
        let payload_5bit = &data_5bit[..data_5bit.len() - 6];
        let raw = convert_bits(payload_5bit, 5, 8, false)?;
        if raw.len() != 65 || raw[0] != ADDR_VERSION_V1 {
            return Err(ClientError::InvalidEncoding(
                "invalid aud1 address payload length or version",
            ));
        }
        let spend_pk: [u8; 32] = raw[1..33].try_into().unwrap();
        let view_pk: [u8; 32] = raw[33..65].try_into().unwrap();
        if !audren_core::is_canonical_fr(&spend_pk) {
            return Err(ClientError::InvalidFieldElement);
        }
        if !is_contributory_x25519_point(&view_pk) {
            return Err(ClientError::Crypto("low-order X25519 public key"));
        }
        Ok(Self { spend_pk, view_pk })
    }

    pub fn spend_pk_fr(&self) -> Result<Fr, ClientError> {
        fr_from_be_bytes_strict(&self.spend_pk).ok_or(ClientError::InvalidFieldElement)
    }
}

/// Returns `true` iff `encoded` is a syntactically and cryptographically valid BIP-350 Bech32m
/// `aud1...` stealth address (canonical BN254 `spend_pk < r` + contributory X25519 `view_pk`).
pub fn is_valid_audren_address(encoded: &str) -> bool {
    AudrenAddress::decode(encoded).is_ok()
}

/// Parameters for building a canonical `audren:<aud1...>[?...]` shielded payment request URI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudrenPaymentUriParams {
    /// Recipient BIP-350 Bech32m `aud1...` stealth meta-address.
    pub address: String,
    /// Optional SPL / Token-2022 / WSOL mint (32-byte Solana pubkey).
    pub mint: Option<[u8; 32]>,
    /// Optional requested amount in atomic base units (`1..=u64::MAX`).
    pub amount: Option<u64>,
    /// Optional 14-byte encrypted `payment_id` reference (all-zero is omitted).
    pub payment_id: Option<[u8; MEMO_PAYMENT_ID_LEN]>,
    /// Optional short display label (`<= 64` printable UTF-16 code units, non-encrypted UI context).
    pub label: Option<String>,
}

/// Parsed canonical `audren:<aud1...>[?...]` shielded payment request URI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedAudrenPaymentUri {
    /// Canonical lowercase BIP-350 Bech32m `aud1...` stealth meta-address.
    pub address: String,
    /// Optional 32-byte mint pubkey.
    pub mint: Option<[u8; 32]>,
    /// Optional canonical Base58 mint pubkey string.
    pub mint_b58: Option<String>,
    /// Optional requested amount in atomic base units (`1..=u64::MAX`).
    pub amount: Option<u64>,
    /// Optional canonical 14-byte `payment_id` ready for `encrypt_note_memo_with_payment_id`.
    pub payment_id: Option<[u8; MEMO_PAYMENT_ID_LEN]>,
    /// Optional human-readable UTF-8 label or `0x...` hex representation of `payment_id`.
    pub payment_id_display: Option<String>,
    /// Optional short display label (`<= 64` printable UTF-16 code units).
    pub label: Option<String>,
}

fn form_urlencode(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'*' | b'-' | b'.' | b'0'..=b'9' | b'A'..=b'Z' | b'_' | b'a'..=b'z' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => {
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn form_urldecode(s: &str) -> Result<String, ClientError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(ClientError::InvalidEncoding(
                        "truncated percent-escape in payment URI",
                    ));
                }
                let hi = hex_nibble(bytes[i + 1]).ok_or(ClientError::InvalidEncoding(
                    "invalid percent-escape in payment URI",
                ))?;
                let lo = hex_nibble(bytes[i + 2]).ok_or(ClientError::InvalidEncoding(
                    "invalid percent-escape in payment URI",
                ))?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out)
        .map_err(|_| ClientError::InvalidEncoding("invalid UTF-8 in payment URI query"))
}

fn format_payment_id_hex(payment_id: &[u8; MEMO_PAYMENT_ID_LEN]) -> String {
    let mut out = String::with_capacity(2 + MEMO_PAYMENT_ID_LEN * 2);
    out.push_str("0x");
    for &b in payment_id {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn validate_payment_uri_label(label: &str) -> Result<(), ClientError> {
    if label.encode_utf16().count() > 64 || label.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ClientError::InvalidEncoding(
            "payment URI label must be <= 64 printable characters",
        ));
    }
    Ok(())
}

/// Build a canonical shielded payment request / invoice URI matching TypeScript
/// `buildAudrenPaymentUri` byte-for-byte:
/// `audren:<aud1...>[?mint=...&amount=...&paymentId=...&label=...]`
pub fn build_audren_payment_uri(params: &AudrenPaymentUriParams) -> Result<String, ClientError> {
    let parsed_addr = AudrenAddress::decode(params.address.trim())?;
    let address = parsed_addr.encode()?;
    let mut query_parts: Vec<String> = Vec::with_capacity(4);

    if let Some(mint) = params.mint {
        query_parts.push(format!("mint={}", bs58::encode(mint).into_string()));
    }
    if let Some(amount) = params.amount {
        if amount == 0 {
            return Err(ClientError::InvalidEncoding(
                "payment URI amount must be in 1..=u64::MAX",
            ));
        }
        query_parts.push(format!("amount={amount}"));
    }
    if let Some(pid) = params.payment_id {
        if !is_zero_payment_id(&pid) {
            let encoded = match decode_payment_id_utf8(&pid) {
                Some(utf8)
                    if !utf8.to_ascii_lowercase().starts_with("0x") && utf8 == utf8.trim() =>
                {
                    utf8
                }
                _ => format_payment_id_hex(&pid),
            };
            query_parts.push(format!("paymentId={}", form_urlencode(&encoded)));
        }
    }
    if let Some(ref raw_label) = params.label {
        let clean = raw_label.trim();
        validate_payment_uri_label(clean)?;
        if !clean.is_empty() {
            query_parts.push(format!("label={}", form_urlencode(clean)));
        }
    }

    if query_parts.is_empty() {
        Ok(format!("audren:{address}"))
    } else {
        Ok(format!("audren:{address}?{}", query_parts.join("&")))
    }
}

/// Strictly parse a canonical `audren:<aud1...>[?mint=...&amount=...&paymentId=...&label=...]`
/// payment request URI. Rejects non-`audren:` schemes, duplicate canonical parameters, invalid
/// Bech32m addresses, invalid mints, zero/overflowing amounts, invalid `paymentId`s, and control
/// characters in `label`.
pub fn parse_audren_payment_uri(raw_input: &str) -> Result<ParsedAudrenPaymentUri, ClientError> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return Err(ClientError::InvalidEncoding(
            "payment URI must be a non-empty string",
        ));
    }
    let Some(rest_all) = trimmed
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("audren:"))
        .and_then(|_| trimmed.get(7..))
    else {
        return Err(ClientError::InvalidEncoding(
            "payment URI must start with audren:",
        ));
    };
    let rest = rest_all.split('#').next().unwrap_or(rest_all);
    let (raw_addr, query_opt) = match rest.find('?') {
        Some(idx) => (&rest[..idx], Some(&rest[idx + 1..])),
        None => (rest, None),
    };
    let parsed_addr = AudrenAddress::decode(raw_addr.trim())?;
    let address = parsed_addr.encode()?;

    let mut out = ParsedAudrenPaymentUri {
        address,
        mint: None,
        mint_b58: None,
        amount: None,
        payment_id: None,
        payment_id_display: None,
        label: None,
    };

    if let Some(query) = query_opt {
        let mut seen_mint = false;
        let mut seen_amount = false;
        let mut seen_payment_id = false;
        let mut seen_label = false;

        for segment in query.split('&') {
            if segment.is_empty() {
                continue;
            }
            let (raw_k, raw_v) = match segment.find('=') {
                Some(eq) => (&segment[..eq], &segment[eq + 1..]),
                None => (segment, ""),
            };
            let key = form_urldecode(raw_k)?;
            let val = form_urldecode(raw_v)?;
            let val_trimmed = val.trim();

            match key.as_str() {
                "mint" => {
                    if seen_mint {
                        return Err(ClientError::InvalidEncoding(
                            "duplicate mint parameter in payment URI",
                        ));
                    }
                    seen_mint = true;
                    if !val_trimmed.is_empty() {
                        let mint_addr = Address::from_str(val_trimmed).map_err(|_| {
                            ClientError::InvalidEncoding("invalid base58 mint in payment URI")
                        })?;
                        let mint_bytes = mint_addr.to_bytes();
                        out.mint = Some(mint_bytes);
                        out.mint_b58 = Some(mint_addr.to_string());
                    }
                }
                "amount" => {
                    if seen_amount {
                        return Err(ClientError::InvalidEncoding(
                            "duplicate amount parameter in payment URI",
                        ));
                    }
                    seen_amount = true;
                    if !val_trimmed.is_empty() {
                        if !val_trimmed.bytes().all(|b| b.is_ascii_digit()) {
                            return Err(ClientError::InvalidEncoding(
                                "payment URI amount must be a base-10 unsigned integer",
                            ));
                        }
                        let stripped = val_trimmed.trim_start_matches('0');
                        if stripped.is_empty() || stripped.len() > 20 {
                            return Err(ClientError::InvalidEncoding(
                                "payment URI amount must be in 1..=u64::MAX",
                            ));
                        }
                        let parsed = stripped.parse::<u64>().map_err(|_| {
                            ClientError::InvalidEncoding(
                                "payment URI amount must be in 1..=u64::MAX",
                            )
                        })?;
                        if parsed == 0 {
                            return Err(ClientError::InvalidEncoding(
                                "payment URI amount must be in 1..=u64::MAX",
                            ));
                        }
                        out.amount = Some(parsed);
                    }
                }
                "paymentId" => {
                    if seen_payment_id {
                        return Err(ClientError::InvalidEncoding(
                            "duplicate paymentId parameter in payment URI",
                        ));
                    }
                    seen_payment_id = true;
                    if !val_trimmed.is_empty() {
                        let pid = encode_payment_id(val_trimmed)?;
                        if !is_zero_payment_id(&pid) {
                            out.payment_id_display = format_payment_id(&pid);
                            out.payment_id = Some(pid);
                        }
                    }
                }
                "label" => {
                    if seen_label {
                        return Err(ClientError::InvalidEncoding(
                            "duplicate label parameter in payment URI",
                        ));
                    }
                    seen_label = true;
                    if !val_trimmed.is_empty() {
                        validate_payment_uri_label(val_trimmed)?;
                        out.label = Some(val_trimmed.to_owned());
                    }
                }
                _ => {}
            }
        }
    }

    Ok(out)
}

/// Mode 2 read-only `FullViewingKey` (`spend_pk`, `nk`, `view_sk`, `view_pk`).
///
/// Enables watch-only wallets, offline balance tracking, relayer hot-worker fee verification,
/// and compliance auditors to decrypt incoming notes AND compute exact spent nullifiers with
/// zero spend capability (`spend_sk` is never exposed). Zeroizes `nk` and `view_sk` on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FullViewingKey {
    pub spend_pk: [u8; 32],
    pub nk: [u8; 32],
    pub view_sk: [u8; 32],
    pub view_pk: [u8; 32],
}

impl Drop for FullViewingKey {
    fn drop(&mut self) {
        self.nk.zeroize();
        self.view_sk.zeroize();
    }
}

impl std::fmt::Debug for FullViewingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FullViewingKey")
            .field("spend_pk", &bs58::encode(self.spend_pk).into_string())
            .field("view_pk", &bs58::encode(self.view_pk).into_string())
            .field("nk", &"<redacted>")
            .field("view_sk", &"<redacted>")
            .finish()
    }
}

impl FullViewingKey {
    pub fn spend_pk_fr(&self) -> Result<Fr, ClientError> {
        fr_from_be_bytes_strict(&self.spend_pk).ok_or(ClientError::InvalidFieldElement)
    }

    pub fn nk_fr(&self) -> Result<Fr, ClientError> {
        validate_nk(&self.nk)?;
        fr_from_be_bytes_strict(&self.nk).ok_or(ClientError::InvalidFieldElement)
    }

    pub fn stealth_owner(&self, tweak: Fr) -> Result<Fr, ClientError> {
        Ok(derive_stealth_owner(self.spend_pk_fr()?, tweak))
    }

    pub fn real_nullifier(
        &self,
        note_cm: Fr,
        global_leaf_index: u64,
    ) -> Result<[u8; 32], ClientError> {
        let nf = compute_real_nullifier(self.nk_fr()?, note_cm, global_leaf_index);
        Ok(fr_to_be_bytes(&nf))
    }
}

/// Mode 1 per-transaction `SelectiveDisclosureProof`: proves the commitment preimage opening
/// `(stealth_owner, mint, amount, blinding)` at a specific on-chain `(pool_id, lane_id, leaf_index)`
/// in 1 Poseidon hash against `SubtreePage` without revealing `spend_sk`, `nk`, or `view_sk`.
///
/// Note: Mode 1 proves commitment opening (that the leaf commits to `mint` and `amount`), not
/// exclusive recipient ownership (any party who knows the opening preimage, such as the sender or
/// a public observer of `Deposit`/`ExecViaEscrow`, can construct the same opening).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectiveDisclosureProof {
    pub pool_id: u32,
    pub lane_id: u8,
    pub leaf_index: u64,
    pub stealth_owner: [u8; 32],
    pub mint: [u8; 32],
    pub amount: u64,
    pub blinding: [u8; 32],
    pub commitment: [u8; 32],
}

impl SelectiveDisclosureProof {
    pub fn verify_against_leaf(&self, onchain_subtree_leaf: &[u8; 32]) -> bool {
        if (self.lane_id as usize) >= audren_core::NUM_LANES
            || self.leaf_index >= audren_core::layout::MAX_LEAVES_PER_LANE
        {
            return false;
        }
        let Some(stealth) = fr_from_be_bytes_strict(&self.stealth_owner) else {
            return false;
        };
        let Some(blinding) = fr_from_be_bytes_strict(&self.blinding) else {
            return false;
        };
        let asset_id = derive_asset_id(&self.mint);
        let computed = compute_note_commitment(stealth, asset_id, self.amount, blinding);
        let computed_be = fr_to_be_bytes(&computed);
        computed_be == self.commitment && computed_be == *onchain_subtree_leaf
    }
}

/// Decrypted note fields recovered from a versioned `106 B` `MemoPage` entry and verified
/// against `SubtreePage` (supports static AEAD memos, `AUD1DYN1` dynamic outputs, and `AUD1RFD1`
/// dynamic leftover refunds). Redacts `tweak` and `blinding` in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct DecryptedMemo {
    pub tweak: Fr,
    pub blinding: Fr,
    pub amount: u64,
    pub mint: [u8; 32],
    pub memo_version: u8,
    pub memo_flags: u8,
    pub payment_id: [u8; MEMO_PAYMENT_ID_LEN],
    pub is_dynamic: bool,
}

impl Drop for DecryptedMemo {
    fn drop(&mut self) {
        self.tweak.zeroize();
        self.blinding.zeroize();
    }
}

impl std::fmt::Debug for DecryptedMemo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptedMemo")
            .field("tweak", &"<redacted>")
            .field("blinding", &"<redacted>")
            .field("amount", &self.amount)
            .field("mint", &bs58::encode(self.mint).into_string())
            .field("memo_version", &self.memo_version)
            .field("memo_flags", &self.memo_flags)
            .field("is_dynamic", &self.is_dynamic)
            .finish()
    }
}

fn sha256_labeled(label: &[u8], data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(label);
    h.update(data);
    h.finalize().into()
}

fn derive_view_tag(shared: &[u8; 32]) -> [u8; 2] {
    let vt_raw = sha256_labeled(KDF_DOMAIN_VIEW_TAG, shared);
    [vt_raw[0], vt_raw[1]]
}

fn derive_static_memo_secrets(
    shared: &[u8; 32],
) -> ([u8; 2], Zeroizing<[u8; 32]>, [u8; 12], Fr, Fr) {
    let view_tag = derive_view_tag(shared);
    let aead_key = Zeroizing::new(sha256_labeled(KDF_DOMAIN_MEMO_KEY, shared));
    let mut nonce_raw = Zeroizing::new(sha256_labeled(KDF_DOMAIN_MEMO_NONCE, shared));
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_raw[0..12]);
    nonce_raw.zeroize();

    let tw_raw = Zeroizing::new(audren_core::mask_to_fr_be(sha256_labeled(
        KDF_DOMAIN_TWEAK,
        shared,
    )));
    let bl_raw = Zeroizing::new(audren_core::mask_to_fr_be(sha256_labeled(
        KDF_DOMAIN_BLIND,
        shared,
    )));
    let tweak = Fr::from_be_bytes_mod_order(&*tw_raw);
    let blinding = Fr::from_be_bytes_mod_order(&*bl_raw);

    (view_tag, aead_key, nonce, tweak, blinding)
}

fn derive_dynamic_memo_secrets(shared: &[u8; 32]) -> ([u8; 2], Fr, Fr, [u8; MEMO_CT_LEN]) {
    let view_tag = derive_view_tag(shared);
    let tw_raw = Zeroizing::new(audren_core::mask_to_fr_be(sha256_labeled(
        KDF_DOMAIN_DYN_TWEAK,
        shared,
    )));
    let bl_raw = Zeroizing::new(audren_core::mask_to_fr_be(sha256_labeled(
        KDF_DOMAIN_DYN_BLIND,
        shared,
    )));
    let dyn_tweak = Fr::from_be_bytes_mod_order(&*tw_raw);
    let dyn_blinding = Fr::from_be_bytes_mod_order(&*bl_raw);

    let mut dyn_mask = [0u8; MEMO_CT_LEN];
    for block_idx in 0u8..3u8 {
        let mut h = Sha256::new();
        h.update(KDF_DOMAIN_DYN_MASK);
        h.update(shared);
        h.update([block_idx]);
        let digest = Zeroizing::new(<[u8; 32]>::from(h.finalize()));
        let start = (block_idx as usize) * 32;
        let take = (MEMO_CT_LEN - start).min(32);
        dyn_mask[start..start + take].copy_from_slice(&digest[..take]);
    }

    (view_tag, dyn_tweak, dyn_blinding, dyn_mask)
}

/// Returns `true` when all 14 bytes of `payment_id` are zero (no encrypted memo attached).
pub fn is_zero_payment_id(payment_id: &[u8; MEMO_PAYMENT_ID_LEN]) -> bool {
    payment_id.iter().all(|&b| b == 0)
}

/// Encode a printable UTF-8 label or invoice reference (up to `14` UTF-8 bytes, no embedded NULs
/// or ASCII control characters) into a canonical right-zero-padded 14-byte `payment_id` for
/// `encrypt_note_memo_with_payment_id`.
pub fn encode_payment_id_utf8(text: &str) -> Result<[u8; MEMO_PAYMENT_ID_LEN], ClientError> {
    let bytes = text.as_bytes();
    if bytes.len() > MEMO_PAYMENT_ID_LEN {
        return Err(ClientError::InvalidEncoding(
            "payment_id UTF-8 length exceeds 14 bytes",
        ));
    }
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(ClientError::InvalidEncoding(
            "payment_id UTF-8 text cannot contain NUL or ASCII control characters",
        ));
    }
    let mut out = [0u8; MEMO_PAYMENT_ID_LEN];
    out[..bytes.len()].copy_from_slice(bytes);
    Ok(out)
}

/// Encode a hex string (optional `0x` prefix, even length, up to 28 hex chars = 14 bytes) into a
/// canonical right-zero-padded 14-byte `payment_id`.
pub fn encode_payment_id_hex(hex_str: &str) -> Result<[u8; MEMO_PAYMENT_ID_LEN], ClientError> {
    let trimmed = hex_str.trim();
    let clean = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if !clean.len().is_multiple_of(2)
        || clean.len() > MEMO_PAYMENT_ID_LEN * 2
        || !clean.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(ClientError::InvalidEncoding(
            "payment_id hex must be even-length ASCII hex of at most 28 chars",
        ));
    }
    let mut out = [0u8; MEMO_PAYMENT_ID_LEN];
    for (i, chunk) in clean.as_bytes().chunks_exact(2).enumerate() {
        let s = core::str::from_utf8(chunk)
            .map_err(|_| ClientError::InvalidEncoding("payment_id hex must be ASCII"))?;
        out[i] = u8::from_str_radix(s, 16)
            .map_err(|_| ClientError::InvalidEncoding("invalid hex byte in payment_id"))?;
    }
    Ok(out)
}

/// Decode a 14-byte `payment_id` as printable UTF-8 after trimming trailing `0x00` padding.
/// Returns `None` if all-zero, contains ASCII control chars / embedded NUL, or is invalid UTF-8.
pub fn decode_payment_id_utf8(payment_id: &[u8; MEMO_PAYMENT_ID_LEN]) -> Option<String> {
    let mut end = MEMO_PAYMENT_ID_LEN;
    while end > 0 && payment_id[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        return None;
    }
    if payment_id[..end].iter().any(|&b| b < 0x20 || b == 0x7f) {
        return None;
    }
    core::str::from_utf8(&payment_id[..end])
        .ok()
        .map(str::to_owned)
}

/// Ergonomic 1-call encoder for Audren's 14-byte AEAD-encrypted `payment_id` field:
/// - `0x...` / `0X...` hex string (0..=28 hex chars) -> decoded via `encode_payment_id_hex`
/// - Any other printable UTF-8 string (0..=14 bytes) -> encoded via `encode_payment_id_utf8`
pub fn encode_payment_id(input: &str) -> Result<[u8; MEMO_PAYMENT_ID_LEN], ClientError> {
    if input.starts_with("0x") || input.starts_with("0X") {
        encode_payment_id_hex(input)
    } else {
        encode_payment_id_utf8(input)
    }
}

/// Format a 14-byte `payment_id` for wallet/merchant display (`None` if all-zero, UTF-8 string if
/// printable UTF-8, otherwise `"0x..."` 28-char lowercase hex).
pub fn format_payment_id(payment_id: &[u8; MEMO_PAYMENT_ID_LEN]) -> Option<String> {
    if is_zero_payment_id(payment_id) {
        return None;
    }
    if let Some(s) = decode_payment_id_utf8(payment_id) {
        return Some(s);
    }
    Some(format_payment_id_hex(payment_id))
}

/// Encrypt a versioned `106 B` SoA note memo (`view_tag[2] || epk[32] || ct[72]`) with zero
/// `payment_id` and `34 B` AEAD AAD (`view_tag || epk`).
/// Returns `(tweak, blinding, memo_106)` or `Err` if `recipient_view_pk` is a low-order X25519 point.
pub fn encrypt_note_memo(
    recipient_view_pk: &[u8; 32],
    eph_secret_32: [u8; 32],
    amount: u64,
    mint_32: &[u8; 32],
) -> Result<(Fr, Fr, [u8; MEMO_ENTRY_WIRE_LEN]), ClientError> {
    encrypt_note_memo_with_payment_id(
        recipient_view_pk,
        eph_secret_32,
        amount,
        mint_32,
        [0u8; MEMO_PAYMENT_ID_LEN],
    )
}

/// Encrypt a versioned `106 B` SoA note memo (`view_tag[2] || epk[32] || ct[72]`) with an explicit
/// 14-byte `payment_id` and `34 B` AEAD AAD (`view_tag || epk`).
/// Returns `(tweak, blinding, memo_106)` or `Err` if `recipient_view_pk` is a low-order X25519 point.
pub fn encrypt_note_memo_with_payment_id(
    recipient_view_pk: &[u8; 32],
    mut eph_secret_32: [u8; 32],
    amount: u64,
    mint_32: &[u8; 32],
    payment_id: [u8; MEMO_PAYMENT_ID_LEN],
) -> Result<(Fr, Fr, [u8; MEMO_ENTRY_WIRE_LEN]), ClientError> {
    let eph_sec = X25519Sec::from(eph_secret_32);
    eph_secret_32.zeroize();
    let eph_pub = X25519Pub::from(&eph_sec);
    let shared = eph_sec.diffie_hellman(&X25519Pub::from(*recipient_view_pk));
    if !shared.was_contributory() {
        return Err(ClientError::Crypto("low-order X25519 public key"));
    }
    let (vt, key, nonce, tweak, blinding) = derive_static_memo_secrets(shared.as_bytes());

    let mut plain = Zeroizing::new([0u8; MEMO_PLAINTEXT_LEN]);
    plain[0..8].copy_from_slice(&amount.to_le_bytes());
    plain[8..40].copy_from_slice(mint_32);
    plain[40] = MEMO_VERSION_V1;
    plain[41] = 0; // memo_flags
    plain[42..56].copy_from_slice(&payment_id);

    let mut aad = [0u8; DYN_MEMO_HEAD_LEN];
    aad[0..2].copy_from_slice(&vt);
    aad[2..34].copy_from_slice(eph_pub.as_bytes());

    let cipher = ChaCha20Poly1305::new((&*key).into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plain.as_slice(),
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| ClientError::Crypto("chacha20poly1305 encrypt failed"))?;
    debug_assert_eq!(ct.len(), MEMO_CT_LEN);

    let mut out = [0u8; MEMO_ENTRY_WIRE_LEN];
    out[0..34].copy_from_slice(&aad);
    out[34..MEMO_ENTRY_WIRE_LEN].copy_from_slice(&ct);
    Ok((tweak, blinding, out))
}

/// Encrypt a versioned `106 B` SoA self-note memo (`view_tag[2] || epk[32] || ct[72]`) using the
/// wallet's post-quantum symmetric `self_memo_key = HKDF(nk)` with zero `payment_id`.
/// Indistinguishable on-chain from X25519 memos (`epk = X25519(rand_32, G)`).
pub fn encrypt_self_note_memo(
    nk: &[u8; 32],
    rand_32: [u8; 32],
    amount: u64,
    mint_32: &[u8; 32],
) -> Result<(Fr, Fr, [u8; MEMO_ENTRY_WIRE_LEN]), ClientError> {
    encrypt_self_note_memo_with_payment_id(nk, rand_32, amount, mint_32, [0u8; MEMO_PAYMENT_ID_LEN])
}

/// Encrypt a versioned `106 B` SoA self-note memo (`view_tag[2] || epk[32] || ct[72]`) using the
/// wallet's post-quantum symmetric `self_memo_key = HKDF(nk)` with an explicit 14-byte `payment_id`.
/// Generates an indistinguishable Curve25519 ephemeral public point `epk = X25519(rand_32, G)`,
/// zeroizes `rand_32`, and derives `shared_self = SHA256("audren/v1/self_shared" || self_memo_key || epk)`.
pub fn encrypt_self_note_memo_with_payment_id(
    nk: &[u8; 32],
    mut rand_32: [u8; 32],
    amount: u64,
    mint_32: &[u8; 32],
    payment_id: [u8; MEMO_PAYMENT_ID_LEN],
) -> Result<(Fr, Fr, [u8; MEMO_ENTRY_WIRE_LEN]), ClientError> {
    let self_memo_key = derive_self_memo_key(nk)?;
    let eph_sec = X25519Sec::from(rand_32);
    rand_32.zeroize();
    let eph_pub = X25519Pub::from(&eph_sec);
    let epk_bytes = eph_pub.as_bytes();
    if *epk_bytes == [0u8; 32] {
        return Err(ClientError::Crypto("degenerate ephemeral X25519 point"));
    }
    let shared = derive_self_shared(&self_memo_key, epk_bytes);
    let (vt, key, nonce, tweak, blinding) = derive_static_memo_secrets(&shared);

    let mut plain = Zeroizing::new([0u8; MEMO_PLAINTEXT_LEN]);
    plain[0..8].copy_from_slice(&amount.to_le_bytes());
    plain[8..40].copy_from_slice(mint_32);
    plain[40] = MEMO_VERSION_V1;
    plain[41] = 0; // memo_flags
    plain[42..56].copy_from_slice(&payment_id);

    let mut aad = [0u8; DYN_MEMO_HEAD_LEN];
    aad[0..2].copy_from_slice(&vt);
    aad[2..34].copy_from_slice(epk_bytes);

    let cipher = ChaCha20Poly1305::new((&*key).into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plain.as_slice(),
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| ClientError::Crypto("chacha20poly1305 encrypt failed"))?;
    debug_assert_eq!(ct.len(), MEMO_CT_LEN);

    let mut out = [0u8; MEMO_ENTRY_WIRE_LEN];
    out[0..34].copy_from_slice(&aad);
    out[34..MEMO_ENTRY_WIRE_LEN].copy_from_slice(&ct);
    Ok((tweak, blinding, out))
}

/// Prepare domain-separated XOR-masked `AUD1DYN1` (`72 B`) dynamic memo inputs for `ExecViaEscrow`
/// addressed to a third-party recipient via X25519 (`0` plaintext markers at rest; uses
/// `audren/v1/dyn_tweak`, `audren/v1/dyn_blind`, `audren/v1/dyn_mask`).
pub fn prepare_dynamic_note_memo(
    recipient_view_pk: &[u8; 32],
    mut eph_secret_32: [u8; 32],
) -> Result<(Fr, Fr, [u8; DYN_MEMO_HEAD_LEN], [u8; MEMO_CT_LEN]), ClientError> {
    let eph_sec = X25519Sec::from(eph_secret_32);
    eph_secret_32.zeroize();
    let eph_pub = X25519Pub::from(&eph_sec);
    let shared = eph_sec.diffie_hellman(&X25519Pub::from(*recipient_view_pk));
    if !shared.was_contributory() {
        return Err(ClientError::Crypto("low-order X25519 public key"));
    }
    let (vt, dyn_tweak, dyn_blinding, dyn_mask) = derive_dynamic_memo_secrets(shared.as_bytes());

    let mut head = [0u8; DYN_MEMO_HEAD_LEN];
    head[0..2].copy_from_slice(&vt);
    head[2..34].copy_from_slice(eph_pub.as_bytes());
    Ok((dyn_tweak, dyn_blinding, head, dyn_mask))
}

/// Prepare domain-separated XOR-masked `AUD1DYN1` (`72 B`) dynamic self-note memo inputs for
/// `ExecViaEscrow` using the wallet's post-quantum symmetric `self_memo_key = HKDF(nk)`
/// (covers both `AUD1DYN1` outputs and `AUD1RFD1` leftover refunds; wire-indistinguishable from
/// X25519 dynamic memos).
pub fn prepare_dynamic_self_note_memo(
    nk: &[u8; 32],
    mut rand_32: [u8; 32],
) -> Result<(Fr, Fr, [u8; DYN_MEMO_HEAD_LEN], [u8; MEMO_CT_LEN]), ClientError> {
    let self_memo_key = derive_self_memo_key(nk)?;
    let eph_sec = X25519Sec::from(rand_32);
    rand_32.zeroize();
    let eph_pub = X25519Pub::from(&eph_sec);
    let epk_bytes = eph_pub.as_bytes();
    if *epk_bytes == [0u8; 32] {
        return Err(ClientError::Crypto("degenerate ephemeral X25519 point"));
    }
    let shared = derive_self_shared(&self_memo_key, epk_bytes);
    let (vt, dyn_tweak, dyn_blinding, dyn_mask) = derive_dynamic_memo_secrets(&shared);

    let mut head = [0u8; DYN_MEMO_HEAD_LEN];
    head[0..2].copy_from_slice(&vt);
    head[2..34].copy_from_slice(epk_bytes);
    Ok((dyn_tweak, dyn_blinding, head, dyn_mask))
}

/// Prepared dynamic-memo deposit payload ready for `Deposit` (`Tag 3`) with
/// `DEPOSIT_FLAG_DYNAMIC_MEMO` (`0x20`). The `106 B` `dynamic_memo_input_106` carries
/// `dyn_memo_head_34 (view_tag || epk) || dyn_mask_72`; the on-chain program XOR-masks
/// `AUD1DYN1 || committed_amount_le8 || mint_32 || [0; 24]` onto `dyn_mask_72` using the actual
/// post-transfer net vault balance delta (solving Token-2022 `TransferFeeConfig` and CPI
/// dynamic-amount deposits without knowing `committed_amount` at proof/builder time).
#[derive(Clone, PartialEq, Eq)]
pub struct DynamicDepositPrep {
    pub stealth_owner: Fr,
    pub blinding: Fr,
    pub dyn_memo_head_34: [u8; DYN_MEMO_HEAD_LEN],
    pub dyn_mask_72: [u8; MEMO_CT_LEN],
    pub dynamic_memo_input_106: [u8; MEMO_ENTRY_WIRE_LEN],
}

impl Drop for DynamicDepositPrep {
    fn drop(&mut self) {
        self.blinding = Fr::from(0u64);
        self.blinding.zeroize();
        self.dyn_mask_72.zeroize();
        self.dynamic_memo_input_106.zeroize();
    }
}

impl core::fmt::Debug for DynamicDepositPrep {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DynamicDepositPrep")
            .field("stealth_owner", &self.stealth_owner)
            .field("blinding", &"<redacted>")
            .field("dyn_memo_head_34", &self.dyn_memo_head_34)
            .field("dyn_mask_72", &"<redacted>")
            .field("dynamic_memo_input_106", &"<redacted>")
            .finish()
    }
}

/// Prepare a third-party dynamic-memo `Deposit` (`DEPOSIT_FLAG_DYNAMIC_MEMO`) addressed to any
/// BIP-350 Bech32m `aud1...` address. Uses X25519 key agreement with `recipient.view_pk` and
/// computes `stealth_owner = derive_stealth_owner(recipient.spend_pk, dyn_tweak)`.
pub fn prepare_dynamic_deposit_for_recipient(
    recipient_address: &str,
    eph_secret_32: [u8; 32],
) -> Result<DynamicDepositPrep, ClientError> {
    let addr = AudrenAddress::decode(recipient_address)?;
    let spend_pk = fr_from_be_bytes_strict(&addr.spend_pk)
        .ok_or(ClientError::InvalidFieldElement)?;
    let (dyn_tweak, blinding, dyn_memo_head_34, dyn_mask_72) =
        prepare_dynamic_note_memo(&addr.view_pk, eph_secret_32)?;
    let stealth_owner = derive_stealth_owner(spend_pk, dyn_tweak);
    let mut dynamic_memo_input_106 = [0u8; MEMO_ENTRY_WIRE_LEN];
    dynamic_memo_input_106[0..DYN_MEMO_HEAD_LEN].copy_from_slice(&dyn_memo_head_34);
    dynamic_memo_input_106[DYN_MEMO_HEAD_LEN..MEMO_ENTRY_WIRE_LEN].copy_from_slice(&dyn_mask_72);
    Ok(DynamicDepositPrep {
        stealth_owner,
        blinding,
        dyn_memo_head_34,
        dyn_mask_72,
        dynamic_memo_input_106,
    })
}

/// Prepare a post-quantum symmetric (`nk`-keyed) dynamic-memo self-`Deposit`
/// (`DEPOSIT_FLAG_DYNAMIC_MEMO`) for the wallet's own keys.
pub fn prepare_dynamic_self_deposit(
    keys: &AudrenKeys,
    rand_32: [u8; 32],
) -> Result<DynamicDepositPrep, ClientError> {
    let nk_be = Zeroizing::new(fr_to_be_bytes(&keys.nk));
    let (dyn_tweak, blinding, dyn_memo_head_34, dyn_mask_72) =
        prepare_dynamic_self_note_memo(&nk_be, rand_32)?;
    let stealth_owner = derive_stealth_owner(keys.spend_pk, dyn_tweak);
    let mut dynamic_memo_input_106 = [0u8; MEMO_ENTRY_WIRE_LEN];
    dynamic_memo_input_106[0..DYN_MEMO_HEAD_LEN].copy_from_slice(&dyn_memo_head_34);
    dynamic_memo_input_106[DYN_MEMO_HEAD_LEN..MEMO_ENTRY_WIRE_LEN].copy_from_slice(&dyn_mask_72);
    Ok(DynamicDepositPrep {
        stealth_owner,
        blinding,
        dyn_memo_head_34,
        dyn_mask_72,
        dynamic_memo_input_106,
    })
}

/// Public fixed RFC 7748 clamped Curve25519 scalar `8 * (2^251 + 1)` (`gcd(2^251 + 1, L) = 1`
/// and `gcd(2^251 + 1, L_twist) = 1`): multiplying any 32-byte Montgomery u-coordinate by this
/// scalar maps all 12 low-order points (curve + twist) to `None` and maps any two non-zero
/// `epk`s to the exact same 32-byte point iff they induce the same `x25519(view_sk, epk)` for
/// every clamped `view_sk` (collapsing all 16 Curve25519 torsion + bit-255 + `u + p` variants
/// completely publicly without touching `view_sk`).
const PUBLIC_CANON_EPK_SCALAR: [u8; 32] = [
    0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0x40,
];

/// Public, key-independent canonicalization of a Curve25519 ephemeral public key modulo cofactor 8
/// and bit-255 / `u + p` non-canonicality. Returns `None` for `[0; 32]` and all 12 low-order points.
pub fn canonicalize_public_epk(epk: &[u8; 32]) -> Option<[u8; 32]> {
    if *epk == [0u8; 32] {
        return None;
    }
    let canon_sec = X25519Sec::from(PUBLIC_CANON_EPK_SCALAR);
    let shared = canon_sec.diffie_hellman(&X25519Pub::from(*epk));
    if !shared.was_contributory() {
        return None;
    }
    Some(*shared.as_bytes())
}

/// Cached-key dual-branch view-tag prefilter (symmetric `self_memo_key` fast path for canonical
/// `epk < p`, falling back to X25519 for 3rd-party inbound notes and all RFC 7748 encodings).
pub(crate) fn check_memo_view_tag_with_key(
    fvk: &FullViewingKey,
    self_memo_key: &[u8; 32],
    view_tag: [u8; 2],
    epk: &[u8; 32],
) -> bool {
    if *epk == [0u8; 32] {
        return false;
    }
    if is_canonical_curve25519_u(epk) {
        let shared_self = derive_self_shared(self_memo_key, epk);
        if derive_view_tag(&shared_self) == view_tag {
            return is_contributory_x25519_point(epk);
        }
    }
    let vsec = X25519Sec::from(fvk.view_sk);
    let shared = vsec.diffie_hellman(&X25519Pub::from(*epk));
    if !shared.was_contributory() {
        return false;
    }
    derive_view_tag(shared.as_bytes()) == view_tag
}

/// Fast dual-branch (symmetric `self_memo_key` + X25519) 2-byte view-tag prefilter for SoA
/// `MemoPage` scanning. Rejects low-order Curve25519 ephemeral public keys and non-canonical `nk`.
pub fn check_memo_view_tag(fvk: &FullViewingKey, view_tag: [u8; 2], epk: &[u8; 32]) -> bool {
    let Ok(self_memo_key) = derive_self_memo_key(&fvk.nk) else {
        return false;
    };
    check_memo_view_tag_with_key(fvk, &self_memo_key, view_tag, epk)
}

fn try_decrypt_memo_payload_for_shared(
    shared: &[u8; 32],
    view_tag: [u8; 2],
    epk: &[u8; 32],
    ct72: &[u8; MEMO_CT_LEN],
    dedup_domain: &[u8],
) -> Option<(DecryptedMemo, Zeroizing<[u8; 32]>)> {
    let (exp_vt, key, nonce, tweak, blinding) = derive_static_memo_secrets(shared);
    if exp_vt != view_tag {
        return None;
    }

    let mut aad = [0u8; DYN_MEMO_HEAD_LEN];
    aad[0..2].copy_from_slice(&view_tag);
    aad[2..34].copy_from_slice(epk);

    let cipher = ChaCha20Poly1305::new((&*key).into());
    let mut is_refund = false;
    let candidate = if let Ok(plain_vec) = cipher.decrypt(
        Nonce::from_slice(&nonce),
        Payload {
            msg: ct72.as_slice(),
            aad: aad.as_slice(),
        },
    ) {
        let plain = Zeroizing::new(plain_vec);
        if plain.len() != MEMO_PLAINTEXT_LEN || plain[40] != MEMO_VERSION_V1 {
            return None;
        }
        let amount = u64::from_le_bytes(plain[0..8].try_into().unwrap());
        let mint: [u8; 32] = plain[8..40].try_into().unwrap();
        let memo_version = plain[40];
        let memo_flags = plain[41];
        let payment_id: [u8; MEMO_PAYMENT_ID_LEN] = plain[42..56].try_into().unwrap();
        DecryptedMemo {
            tweak,
            blinding,
            amount,
            mint,
            memo_version,
            memo_flags,
            payment_id,
            is_dynamic: false,
        }
    } else {
        let (_, dyn_tweak, dyn_blinding, mut dyn_mask) = derive_dynamic_memo_secrets(shared);
        let mut unmasked = Zeroizing::new([0u8; MEMO_CT_LEN]);
        for i in 0..MEMO_CT_LEN {
            unmasked[i] = ct72[i] ^ dyn_mask[i];
        }
        if unmasked[0..8] == DYN_MEMO_MAGIC && unmasked[48..72] == [0u8; 24] {
            dyn_mask.zeroize();
            let amount = u64::from_le_bytes(unmasked[8..16].try_into().unwrap());
            let mint: [u8; 32] = unmasked[16..48].try_into().unwrap();
            DecryptedMemo {
                tweak: dyn_tweak,
                blinding: dyn_blinding,
                amount,
                mint,
                memo_version: MEMO_VERSION_V1,
                memo_flags: 0,
                payment_id: [0u8; MEMO_PAYMENT_ID_LEN],
                is_dynamic: true,
            }
        } else {
            // Check lossless dynamic refund note (`AUD1RFD1`, `EXEC_FLAG_REFUND_LEFTOVER`)
            let m0 = Zeroizing::new(sha256_labeled(KDF_DOMAIN_REFUND_MASK_0, &dyn_mask));
            let m1 = Zeroizing::new(sha256_labeled(KDF_DOMAIN_REFUND_MASK_1, &dyn_mask));
            let m2 = Zeroizing::new(sha256_labeled(KDF_DOMAIN_REFUND_MASK_2, &dyn_mask));
            dyn_mask.zeroize();
            for i in 0..32 {
                unmasked[i] = ct72[i] ^ m0[i];
                unmasked[32 + i] = ct72[32 + i] ^ m1[i];
            }
            for i in 0..8 {
                unmasked[64 + i] = ct72[64 + i] ^ m2[i];
            }
            if unmasked[0..8] != DYN_REFUND_MAGIC || unmasked[48..72] != [0u8; 24] {
                return None;
            }
            let dyn_blind_be = Zeroizing::new(fr_to_be_bytes(&dyn_blinding));
            let rfd_raw = Zeroizing::new(audren_core::mask_to_fr_be(sha256_labeled(
                KDF_DOMAIN_REFUND_BLIND,
                &*dyn_blind_be,
            )));
            let refund_blinding = Fr::from_be_bytes_mod_order(&*rfd_raw);
            let amount = u64::from_le_bytes(unmasked[8..16].try_into().unwrap());
            let mint: [u8; 32] = unmasked[16..48].try_into().unwrap();
            is_refund = true;
            DecryptedMemo {
                tweak: dyn_tweak,
                blinding: refund_blinding,
                amount,
                mint,
                memo_version: MEMO_VERSION_V1,
                memo_flags: 1,
                payment_id: [0u8; MEMO_PAYMENT_ID_LEN],
                is_dynamic: true,
            }
        }
    };
    let dedup_tag = if is_refund {
        let mut h = Sha256::new();
        h.update(dedup_domain);
        h.update(shared);
        h.update([2u8]);
        Zeroizing::new(<[u8; 32]>::from(h.finalize()))
    } else {
        Zeroizing::new(sha256_labeled(dedup_domain, shared))
    };
    Some((candidate, dedup_tag))
}

#[inline]
fn verify_decrypted_memo_commitment(
    fvk: &FullViewingKey,
    candidate: &DecryptedMemo,
    onchain_cm_be: &[u8; 32],
) -> bool {
    let Ok(stealth) = fvk.stealth_owner(candidate.tweak) else {
        return false;
    };
    let asset_id = derive_asset_id(&candidate.mint);
    let expected_cm =
        compute_note_commitment(stealth, asset_id, candidate.amount, candidate.blinding);
    fr_to_be_bytes(&expected_cm) == *onchain_cm_be
}

/// Cached-key Pass 1C pre-filter for full `MemoPage` scans (`Strict` mode / incremental `Fast`):
/// checks symmetric `self_memo_key` (canonical `epk < p`) then falls back to X25519, returning a
/// domain-separated dedup tag without exposing any unverified note plaintext.
pub(crate) fn compute_memo_scan_dedup_tag_with_key(
    fvk: &FullViewingKey,
    self_memo_key: &[u8; 32],
    view_tag: [u8; 2],
    epk: &[u8; 32],
    ct72: &[u8; MEMO_CT_LEN],
) -> Option<Zeroizing<[u8; 32]>> {
    if *epk == [0u8; 32] {
        return None;
    }
    if is_canonical_curve25519_u(epk) {
        let shared_self = derive_self_shared(self_memo_key, epk);
        if derive_view_tag(&shared_self) == view_tag {
            if !is_contributory_x25519_point(epk) {
                return None;
            }
            if let Some((_, tag)) = try_decrypt_memo_payload_for_shared(
                &shared_self,
                view_tag,
                epk,
                ct72,
                KDF_DOMAIN_HIT_DEDUP_SELF,
            ) {
                return Some(tag);
            }
        }
    }
    let vsec = X25519Sec::from(fvk.view_sk);
    let shared = vsec.diffie_hellman(&X25519Pub::from(*epk));
    if !shared.was_contributory() {
        return None;
    }
    try_decrypt_memo_payload_for_shared(
        shared.as_bytes(),
        view_tag,
        epk,
        ct72,
        KDF_DOMAIN_HIT_DEDUP,
    )
    .map(|(_, tag)| tag)
}

/// Internal test helper for full `MemoPage` scans (derives `self_memo_key` from `fvk.nk`).
#[cfg(test)]
pub(crate) fn compute_memo_scan_dedup_tag(
    fvk: &FullViewingKey,
    view_tag: [u8; 2],
    epk: &[u8; 32],
    ct72: &[u8; MEMO_CT_LEN],
) -> Option<Zeroizing<[u8; 32]>> {
    let self_memo_key = derive_self_memo_key(&fvk.nk).ok()?;
    compute_memo_scan_dedup_tag_with_key(fvk, &self_memo_key, view_tag, epk, ct72)
}

/// Cached-key dual-branch memo decryption & mandatory `onchain_cm_be` commitment verification.
/// Verifies `onchain_cm_be` per branch (symmetric `self_memo_key` first for canonical `epk < p`,
/// then falling back to X25519) so a `1/65,536` view-tag collision or crafted AEAD payload under
/// one branch can never shadow a valid note under the other branch.
pub(crate) fn try_decrypt_and_verify_memo_entry_with_key(
    fvk: &FullViewingKey,
    self_memo_key: &[u8; 32],
    view_tag: [u8; 2],
    epk: &[u8; 32],
    ct72: &[u8; MEMO_CT_LEN],
    onchain_cm_be: &[u8; 32],
) -> Option<DecryptedMemo> {
    if *epk == [0u8; 32] {
        return None;
    }
    if is_canonical_curve25519_u(epk) {
        let shared_self = derive_self_shared(self_memo_key, epk);
        if derive_view_tag(&shared_self) == view_tag {
            if !is_contributory_x25519_point(epk) {
                return None;
            }
            if let Some((candidate, _)) = try_decrypt_memo_payload_for_shared(
                &shared_self,
                view_tag,
                epk,
                ct72,
                KDF_DOMAIN_HIT_DEDUP_SELF,
            ) {
                if verify_decrypted_memo_commitment(fvk, &candidate, onchain_cm_be) {
                    return Some(candidate);
                }
            }
        }
    }
    let vsec = X25519Sec::from(fvk.view_sk);
    let shared = vsec.diffie_hellman(&X25519Pub::from(*epk));
    if !shared.was_contributory() {
        return None;
    }
    let (candidate, _) = try_decrypt_memo_payload_for_shared(
        shared.as_bytes(),
        view_tag,
        epk,
        ct72,
        KDF_DOMAIN_HIT_DEDUP,
    )?;
    verify_decrypted_memo_commitment(fvk, &candidate, onchain_cm_be).then_some(candidate)
}

/// Post-quantum symmetric-only `nk`-keyed memo decryption & mandatory `onchain_cm_be` verification.
///
/// Strictly skips the classical X25519 ECDH branch and requires only `(spend_pk, nk)`. Handles
/// both static AEAD self-memos (`encrypt_self_note_memo_with_payment_id`) and dynamic XOR
/// self-memos (`prepare_dynamic_self_note_memo` -> `AUD1DYN1` / `AUD1RFD1`), enforcing canonical
/// Curve25519 `epk`, contributory point validation, AEAD AAD authentication, and exact leaf
/// commitment verification against `onchain_cm_be`.
pub fn try_decrypt_and_verify_self_memo_entry(
    spend_pk: &[u8; 32],
    nk: &[u8; 32],
    view_tag: [u8; 2],
    epk: &[u8; 32],
    ct72: &[u8; MEMO_CT_LEN],
    onchain_cm_be: &[u8; 32],
) -> Option<DecryptedMemo> {
    if *epk == [0u8; 32] || !is_canonical_curve25519_u(epk) {
        return None;
    }
    let self_memo_key = derive_self_memo_key(nk).ok()?;
    let shared_self = derive_self_shared(&self_memo_key, epk);
    if derive_view_tag(&shared_self) != view_tag {
        return None;
    }
    if !is_contributory_x25519_point(epk) {
        return None;
    }
    let (candidate, _) = try_decrypt_memo_payload_for_shared(
        &shared_self,
        view_tag,
        epk,
        ct72,
        KDF_DOMAIN_HIT_DEDUP_SELF,
    )?;
    let spend_pk_fr = fr_from_be_bytes_strict(spend_pk)?;
    let stealth = derive_stealth_owner(spend_pk_fr, candidate.tweak);
    let asset_id = derive_asset_id(&candidate.mint);
    let computed = compute_note_commitment(stealth, asset_id, candidate.amount, candidate.blinding);
    (fr_to_be_bytes(&computed) == *onchain_cm_be).then_some(candidate)
}

/// Decrypt or unmask a `106 B` `MemoPage` entry (`view_tag[2]`, `epk[32]`, `ct72[72]`) using
/// dual-branch (symmetric `self_memo_key` + X25519) recovery AND mandatorily verify
/// `compute_note_commitment(stealth_owner, derive_asset_id(mint), amount, blinding) == onchain_cm_be`
/// (from the local `SubtreePage` leaf) to block forged-memo balance poisoning.
/// Rejects low-order Curve25519 points (`!shared.was_contributory()`), tampered AAD headers,
/// unsupported memo versions, non-zero dynamic swap padding bytes, and invalid `fvk.nk`.
pub fn try_decrypt_and_verify_memo_entry(
    fvk: &FullViewingKey,
    view_tag: [u8; 2],
    epk: &[u8; 32],
    ct72: &[u8; MEMO_CT_LEN],
    onchain_cm_be: &[u8; 32],
) -> Option<DecryptedMemo> {
    let self_memo_key = derive_self_memo_key(&fvk.nk).ok()?;
    try_decrypt_and_verify_memo_entry_with_key(
        fvk,
        &self_memo_key,
        view_tag,
        epk,
        ct72,
        onchain_cm_be,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use audren_core::WSOL_MINT;

    /// RFC 7748 Curve25519 low-order point of order 8.
    const ORDER_8_POINT: [u8; 32] = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ];

    #[test]
    fn bech32m_aud1_address_roundtrip_and_strict_validation() {
        let keys = AudrenKeys::from_seed(&[0x11u8; 32]);
        let addr = keys.address();
        let encoded = addr.encode().unwrap();
        assert!(encoded.starts_with("aud1"));
        assert_eq!(encoded.len(), 114, "aud1 + 104 data chars + 6 checksum chars");

        // Lowercase and uppercase both decode identically
        assert_eq!(AudrenAddress::decode(&encoded).unwrap(), addr);
        assert_eq!(
            AudrenAddress::decode(&encoded.to_ascii_uppercase()).unwrap(),
            addr
        );

        // Leading / trailing whitespace rejected strictly
        assert!(AudrenAddress::decode(&format!(" {encoded}")).is_err());
        assert!(AudrenAddress::decode(&format!("{encoded} ")).is_err());
        assert!(AudrenAddress::decode(&format!("\n{encoded}\t")).is_err());

        // Single-character typo rejected
        let mut typo = encoded.as_bytes().to_vec();
        typo[10] = if typo[10] == b'q' { b'p' } else { b'q' };
        assert!(AudrenAddress::decode(&String::from_utf8(typo).unwrap()).is_err());

        // Mixed-case rejected
        let mut mixed = encoded.clone();
        let first = mixed.remove(0).to_ascii_uppercase();
        mixed.insert(0, first);
        assert!(AudrenAddress::decode(&mixed).is_err());

        // Wrong HRP rejected
        let mut raw = [0u8; 65];
        raw[0] = ADDR_VERSION_V1;
        raw[1..33].copy_from_slice(&addr.spend_pk);
        raw[33..65].copy_from_slice(&addr.view_pk);
        let data5 = convert_bits(&raw, 8, 5, true).unwrap();
        let bad_hrp_ck = bech32m_create_checksum("sol", &data5);
        let mut bad_hrp = String::from("sol1");
        for &v in data5.iter().chain(bad_hrp_ck.iter()) {
            bad_hrp.push(BECH32_CHARSET[v as usize] as char);
        }
        assert!(AudrenAddress::decode(&bad_hrp).is_err());

        // Bad version byte (0x02) with valid Bech32m checksum rejected
        raw[0] = 0x02;
        let bad_ver5 = convert_bits(&raw, 8, 5, true).unwrap();
        let bad_ver_ck = bech32m_create_checksum(ADDR_HRP, &bad_ver5);
        let mut bad_ver = String::from("aud1");
        for &v in bad_ver5.iter().chain(bad_ver_ck.iter()) {
            bad_ver.push(BECH32_CHARSET[v as usize] as char);
        }
        assert!(AudrenAddress::decode(&bad_ver).is_err());

        // Non-canonical spend_pk >= BN254_FR_MODULUS_BE rejected by both encode and decode
        assert!(matches!(
            AudrenAddress {
                spend_pk: audren_core::BN254_FR_MODULUS_BE,
                view_pk: addr.view_pk,
            }
            .encode(),
            Err(ClientError::InvalidFieldElement)
        ));
        raw[0] = ADDR_VERSION_V1;
        raw[1..33].copy_from_slice(&audren_core::BN254_FR_MODULUS_BE);
        let bad_fr5 = convert_bits(&raw, 8, 5, true).unwrap();
        let bad_fr_ck = bech32m_create_checksum(ADDR_HRP, &bad_fr5);
        let mut bad_fr = String::from("aud1");
        for &v in bad_fr5.iter().chain(bad_fr_ck.iter()) {
            bad_fr.push(BECH32_CHARSET[v as usize] as char);
        }
        assert!(matches!(
            AudrenAddress::decode(&bad_fr),
            Err(ClientError::InvalidFieldElement)
        ));

        // Low-order X25519 view_pk ([0; 32] and RFC 7748 order-8 point) rejected by both encode and decode
        for bad_vpk in [[0u8; 32], ORDER_8_POINT] {
            assert!(matches!(
                AudrenAddress {
                    spend_pk: addr.spend_pk,
                    view_pk: bad_vpk,
                }
                .encode(),
                Err(ClientError::Crypto(_))
            ));
            raw[0] = ADDR_VERSION_V1;
            raw[1..33].copy_from_slice(&addr.spend_pk);
            raw[33..65].copy_from_slice(&bad_vpk);
            let bad_vp5 = convert_bits(&raw, 8, 5, true).unwrap();
            let bad_vp_ck = bech32m_create_checksum(ADDR_HRP, &bad_vp5);
            let mut bad_vp = String::from("aud1");
            for &v in bad_vp5.iter().chain(bad_vp_ck.iter()) {
                bad_vp.push(BECH32_CHARSET[v as usize] as char);
            }
            assert!(matches!(
                AudrenAddress::decode(&bad_vp),
                Err(ClientError::Crypto(_))
            ));
        }

        // SelectiveDisclosureProof rejects lane_id >= 16
        let stealth_fr = derive_stealth_owner(keys.spend_pk, Fr::from(7u64));
        let blind_fr = Fr::from(9u64);
        let cm_fr = compute_note_commitment(stealth_fr, derive_asset_id(&WSOL_MINT), 1_000, blind_fr);
        let cm_be = fr_to_be_bytes(&cm_fr);
        let mut sd = SelectiveDisclosureProof {
            pool_id: 0,
            lane_id: 15,
            leaf_index: 0,
            stealth_owner: fr_to_be_bytes(&stealth_fr),
            mint: WSOL_MINT,
            amount: 1_000,
            blinding: fr_to_be_bytes(&blind_fr),
            commitment: cm_be,
        };
        assert!(sd.verify_against_leaf(&cm_be));
        sd.lane_id = 16;
        assert!(!sd.verify_against_leaf(&cm_be));
    }

    #[test]
    fn x25519_low_order_points_and_aad_and_dyn_padding_rejected() {
        let alice = AudrenKeys::from_seed(&[0x22u8; 32]);
        let fvk = alice.full_viewing_key();
        let zero_epk = [0u8; 32];

        for bad_pk in [&zero_epk, &ORDER_8_POINT] {
            assert!(encrypt_note_memo(bad_pk, [0x33u8; 32], 1_000, &WSOL_MINT).is_err());
            assert!(prepare_dynamic_note_memo(bad_pk, [0x33u8; 32]).is_err());
            let forged_vt = derive_view_tag(&[0u8; 32]);
            assert!(!check_memo_view_tag(&fvk, forged_vt, bad_pk));
            assert!(try_decrypt_and_verify_memo_entry(
                &fvk,
                forged_vt,
                bad_pk,
                &[0u8; MEMO_CT_LEN],
                &[0u8; 32],
            )
            .is_none());
        }

        // Static memo with payment_id round-trips and rejects tampered AAD
        let pid = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
        let (tw, bl, memo106) =
            encrypt_note_memo_with_payment_id(&alice.view_pk, [0x44u8; 32], 500_000, &WSOL_MINT, pid)
                .unwrap();
        let cm = compute_note_commitment(
            derive_stealth_owner(alice.spend_pk, tw),
            derive_asset_id(&WSOL_MINT),
            500_000,
            bl,
        );
        let cm_be = fr_to_be_bytes(&cm);
        let vt = [memo106[0], memo106[1]];
        let epk: [u8; 32] = memo106[2..34].try_into().unwrap();
        let ct72: [u8; MEMO_CT_LEN] = memo106[34..106].try_into().unwrap();
        let dec = try_decrypt_and_verify_memo_entry(&fvk, vt, &epk, &ct72, &cm_be).unwrap();
        assert_eq!(dec.amount, 500_000);
        assert_eq!(dec.mint, WSOL_MINT);
        assert_eq!(dec.memo_version, MEMO_VERSION_V1);
        assert_eq!(dec.memo_flags, 0);
        assert_eq!(dec.payment_id, pid);
        assert!(!dec.is_dynamic);

        // Dynamic note memo uses domain-separated tweak/blind and enforces zero 24 B tail
        let (dtw, dbl, dhead, dmask) = prepare_dynamic_note_memo(&alice.view_pk, [0x44u8; 32]).unwrap();
        assert_ne!(dtw, tw, "dyn_tweak must be domain-separated from static tweak");
        assert_ne!(dbl, bl, "dyn_blind must be domain-separated from static blinding");
        let dcm = compute_note_commitment(
            derive_stealth_owner(alice.spend_pk, dtw),
            derive_asset_id(&WSOL_MINT),
            999_999,
            dbl,
        );
        let dcm_be = fr_to_be_bytes(&dcm);
        let mut dplain = [0u8; MEMO_CT_LEN];
        dplain[0..8].copy_from_slice(&DYN_MEMO_MAGIC);
        dplain[8..16].copy_from_slice(&999_999u64.to_le_bytes());
        dplain[16..48].copy_from_slice(&WSOL_MINT);
        let mut dct = [0u8; MEMO_CT_LEN];
        for i in 0..MEMO_CT_LEN {
            dct[i] = dplain[i] ^ dmask[i];
        }
        let dvt = [dhead[0], dhead[1]];
        let depk: [u8; 32] = dhead[2..34].try_into().unwrap();
        let ddec = try_decrypt_and_verify_memo_entry(&fvk, dvt, &depk, &dct, &dcm_be).unwrap();
        assert!(ddec.is_dynamic);
        assert_eq!(ddec.amount, 999_999);

        // Flip any of the 24 zero-padding tail bytes -> MUST reject!
        let mut bad_dct = dct;
        bad_dct[48] ^= 0x01;
        assert!(try_decrypt_and_verify_memo_entry(&fvk, dvt, &depk, &bad_dct, &dcm_be).is_none());

        // Lossless dynamic refund note (`AUD1RFD1`, `EXEC_FLAG_REFUND_LEFTOVER`):
        // decrypts cleanly with separate dedup tag from `AUD1DYN1` using the same `epk`!
        let m0 = sha256_labeled(KDF_DOMAIN_REFUND_MASK_0, &dmask);
        let m1 = sha256_labeled(KDF_DOMAIN_REFUND_MASK_1, &dmask);
        let m2 = sha256_labeled(KDF_DOMAIN_REFUND_MASK_2, &dmask);
        let rfd_blind_be = audren_core::mask_to_fr_be(sha256_labeled(
            KDF_DOMAIN_REFUND_BLIND,
            &fr_to_be_bytes(&dbl),
        ));
        let rfd_blind = Fr::from_be_bytes_mod_order(&rfd_blind_be);
        let rfd_mint = [0xAAu8; 32];
        let rfd_cm = compute_note_commitment(
            derive_stealth_owner(alice.spend_pk, dtw),
            derive_asset_id(&rfd_mint),
            123_456,
            rfd_blind,
        );
        let rfd_cm_be = fr_to_be_bytes(&rfd_cm);
        let mut rplain = [0u8; MEMO_CT_LEN];
        rplain[0..8].copy_from_slice(&DYN_REFUND_MAGIC);
        rplain[8..16].copy_from_slice(&123_456u64.to_le_bytes());
        rplain[16..48].copy_from_slice(&rfd_mint);
        let mut rct = [0u8; MEMO_CT_LEN];
        for i in 0..32 {
            rct[i] = rplain[i] ^ m0[i];
            rct[32 + i] = rplain[32 + i] ^ m1[i];
        }
        for i in 0..8 {
            rct[64 + i] = rplain[64 + i] ^ m2[i];
        }
        let rdec = try_decrypt_and_verify_memo_entry(&fvk, dvt, &depk, &rct, &rfd_cm_be).unwrap();
        assert!(rdec.is_dynamic);
        assert_eq!(rdec.memo_flags, 1);
        assert_eq!(rdec.amount, 123_456);
        assert_eq!(rdec.mint, rfd_mint);
        assert_eq!(rdec.blinding, rfd_blind);
        let dyn_dedup = compute_memo_scan_dedup_tag(&fvk, dvt, &depk, &dct).unwrap();
        let rfd_dedup = compute_memo_scan_dedup_tag(&fvk, dvt, &depk, &rct).unwrap();
        assert_ne!(
            *dyn_dedup, *rfd_dedup,
            "AUD1DYN1 and AUD1RFD1 from the same ExecViaEscrow tx MUST NOT collide in Pass 1D dedup"
        );
        // Debug redaction check on DecryptedMemo
        let dbg = format!("{rdec:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains(&format!("{rfd_blind:?}")));

        // Ergonomic 14 B payment_id UTF-8 & hex codecs + sub-account Mode 2 FVK
        let inv_id = encode_payment_id_utf8("INV-2026-0042").unwrap();
        assert!(!is_zero_payment_id(&inv_id));
        assert_eq!(decode_payment_id_utf8(&inv_id).as_deref(), Some("INV-2026-0042"));
        assert_eq!(format_payment_id(&inv_id).as_deref(), Some("INV-2026-0042"));
        assert!(encode_payment_id_utf8("0123456789abcde").is_err()); // 15 bytes
        assert!(encode_payment_id_utf8("INV\0X").is_err());
        assert!(encode_payment_id_utf8("INV\n1").is_err()); // ASCII control char rejected symmetrically with decode

        let hex_id = encode_payment_id_hex("0xdeadbeef0102").unwrap();
        assert_eq!(hex_id[0..6], [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02]);
        assert!(decode_payment_id_utf8(&hex_id).is_none());
        assert_eq!(
            format_payment_id(&hex_id).as_deref(),
            Some("0xdeadbeef01020000000000000000")
        );
        assert!(encode_payment_id_hex("0x123").is_err());
        assert!(encode_payment_id_hex("0x+1+a").is_err()); // non-hex sign char rejected symmetrically with TS
        assert!(is_zero_payment_id(&[0u8; 14]));
        assert_eq!(format_payment_id(&[0u8; 14]), None);

        let sub2 = AudrenKeys::from_seed_subaccount(&[0x33u8; 32], 2);
        let sub2_fvk = AudrenKeys::export_subaccount_full_viewing_key(&[0x33u8; 32], 2);
        assert_eq!(sub2_fvk.spend_pk, sub2.full_viewing_key().spend_pk);
        assert_eq!(sub2_fvk.nk, sub2.full_viewing_key().nk);
        assert_eq!(sub2_fvk.view_pk, sub2.full_viewing_key().view_pk);

        // Canonical aud1... validation + audren:<aud1...> payment URI parity
        let addr_str = sub2.address().encode().unwrap();
        assert!(is_valid_audren_address(&addr_str));
        assert!(is_valid_audren_address(&addr_str.to_ascii_uppercase()));
        assert!(!is_valid_audren_address("not-an-aud1-address"));
        assert!(!is_valid_audren_address(&format!(" {addr_str} ")));

        let uri = build_audren_payment_uri(&AudrenPaymentUriParams {
            address: addr_str.clone(),
            mint: Some(WSOL_MINT),
            amount: Some(500_000_000),
            payment_id: Some(inv_id),
            label: Some("Acme Coffee".to_string()),
        })
        .unwrap();
        assert_eq!(
            uri,
            format!(
                "audren:{addr_str}?mint=So11111111111111111111111111111111111111112&amount=500000000&paymentId=INV-2026-0042&label=Acme+Coffee"
            )
        );
        let parsed = parse_audren_payment_uri(&uri).unwrap();
        assert_eq!(parsed.address, addr_str);
        assert_eq!(parsed.mint, Some(WSOL_MINT));
        assert_eq!(
            parsed.mint_b58.as_deref(),
            Some("So11111111111111111111111111111111111111112")
        );
        assert_eq!(parsed.amount, Some(500_000_000));
        assert_eq!(parsed.payment_id, Some(inv_id));
        assert_eq!(parsed.payment_id_display.as_deref(), Some("INV-2026-0042"));
        assert_eq!(parsed.label.as_deref(), Some("Acme Coffee"));

        // Lossless round-trip for 0x-prefixed UTF-8 and trailing-space payment IDs
        for edge in ["0x1234", "0xAlice", "INV-1 "] {
            let raw_pid = encode_payment_id_utf8(edge).unwrap();
            let edge_uri = build_audren_payment_uri(&AudrenPaymentUriParams {
                address: addr_str.clone(),
                mint: None,
                amount: None,
                payment_id: Some(raw_pid),
                label: None,
            })
            .unwrap();
            assert!(edge_uri.contains("paymentId=0x"));
            let reparsed = parse_audren_payment_uri(&edge_uri).unwrap();
            assert_eq!(reparsed.payment_id, Some(raw_pid));
            assert_eq!(reparsed.payment_id_display.as_deref(), Some(edge));
        }

        // Reject invalid schemes, duplicate params, zero/overflow amounts, control chars, and bad percent escapes
        assert!(parse_audren_payment_uri(&format!("https://audren.xyz/demo/?to={addr_str}")).is_err());
        assert!(parse_audren_payment_uri(&format!("audren:{addr_str}?amount=0")).is_err());
        assert!(parse_audren_payment_uri(&format!("audren:{addr_str}?amount=1&amount=2")).is_err());
        assert!(parse_audren_payment_uri(&format!("audren:{addr_str}?label=bad%0Aline")).is_err());
        assert!(parse_audren_payment_uri(&format!("audren:{addr_str}?label=%ZZ")).is_err());
        assert!(build_audren_payment_uri(&AudrenPaymentUriParams {
            address: addr_str.clone(),
            mint: None,
            amount: Some(0),
            payment_id: None,
            label: None,
        })
        .is_err());
    }

    #[test]
    fn pq_symmetric_self_memos_and_dual_branch_soundness() {
        let alice = AudrenKeys::from_seed(&[0x55u8; 32]);
        let fvk = alice.full_viewing_key();
        let nk = fvk.nk;

        // 1. Reject zero and non-canonical nk >= BN254_FR_MODULUS_BE
        assert!(derive_self_memo_key(&[0u8; 32]).is_err());
        assert!(derive_self_memo_key(&audren_core::BN254_FR_MODULUS_BE).is_err());
        assert!(derive_decoy_key(&[0u8; 32]).is_err());
        assert!(derive_decoy_key(&audren_core::BN254_FR_MODULUS_BE).is_err());
        assert!(encrypt_self_note_memo(&[0u8; 32], [0x11u8; 32], 100, &WSOL_MINT).is_err());
        assert!(prepare_dynamic_self_note_memo(&audren_core::BN254_FR_MODULUS_BE, [0x11u8; 32]).is_err());

        // 2. Domain separation between self_memo_key and decoy_key
        let smk = derive_self_memo_key(&nk).unwrap();
        let dk = derive_decoy_key(&nk).unwrap();
        assert_ne!(*smk, *dk);

        // 3. Static self-note memo with payment_id decrypts even if view_sk were zeroed/different!
        let pid = encode_payment_id_utf8("SELF-CHANGE-01").unwrap();
        let (tw, bl, memo106) =
            encrypt_self_note_memo_with_payment_id(&nk, [0x61u8; 32], 777_000, &WSOL_MINT, pid)
                .unwrap();
        let cm = compute_note_commitment(
            derive_stealth_owner(alice.spend_pk, tw),
            derive_asset_id(&WSOL_MINT),
            777_000,
            bl,
        );
        let cm_be = fr_to_be_bytes(&cm);
        let vt = [memo106[0], memo106[1]];
        let epk: [u8; 32] = memo106[2..34].try_into().unwrap();
        let ct72: [u8; MEMO_CT_LEN] = memo106[34..106].try_into().unwrap();
        assert!(is_canonical_curve25519_u(&epk));
        assert!(is_contributory_x25519_point(&epk));
        assert!(check_memo_view_tag(&fvk, vt, &epk));
        let dec = try_decrypt_and_verify_memo_entry(&fvk, vt, &epk, &ct72, &cm_be).unwrap();
        assert_eq!(dec.amount, 777_000);
        assert_eq!(dec.mint, WSOL_MINT);
        assert_eq!(dec.payment_id, pid);
        assert!(!dec.is_dynamic);

        // Corrupting view_sk still decrypts self-memo (purely nk-rooted symmetric!)
        let mut fvk_other_view = fvk.clone();
        fvk_other_view.view_sk[0] ^= 0xff;
        assert!(try_decrypt_and_verify_memo_entry(&fvk_other_view, vt, &epk, &ct72, &cm_be).is_some());

        // Non-canonical epk (bit 255 flipped) MUST NOT match symmetric branch!
        let mut epk_bit255 = epk;
        epk_bit255[31] |= 0x80;
        assert!(!is_canonical_curve25519_u(&epk_bit255));
        assert!(try_decrypt_and_verify_memo_entry(&fvk, vt, &epk_bit255, &ct72, &cm_be).is_none());

        // Low-order ORDER_8_POINT with matching symmetric view_tag MUST be rejected!
        let bad_self_shared = derive_self_shared(&smk, &ORDER_8_POINT);
        let bad_self_vt = derive_view_tag(&bad_self_shared);
        assert!(!check_memo_view_tag(&fvk, bad_self_vt, &ORDER_8_POINT));
        assert!(
            try_decrypt_and_verify_memo_entry(&fvk, bad_self_vt, &ORDER_8_POINT, &ct72, &cm_be)
                .is_none()
        );

        // 4. Dynamic self-note memo (`AUD1DYN1` + `AUD1RFD1`) roundtrip
        let (dtw, dbl, dhead, dmask) = prepare_dynamic_self_note_memo(&nk, [0x62u8; 32]).unwrap();
        let dvt = [dhead[0], dhead[1]];
        let depk: [u8; 32] = dhead[2..34].try_into().unwrap();
        let dcm_be = fr_to_be_bytes(&compute_note_commitment(
            derive_stealth_owner(alice.spend_pk, dtw),
            derive_asset_id(&WSOL_MINT),
            888_888,
            dbl,
        ));
        let mut dplain = [0u8; MEMO_CT_LEN];
        dplain[0..8].copy_from_slice(&DYN_MEMO_MAGIC);
        dplain[8..16].copy_from_slice(&888_888u64.to_le_bytes());
        dplain[16..48].copy_from_slice(&WSOL_MINT);
        let mut dct = [0u8; MEMO_CT_LEN];
        for i in 0..MEMO_CT_LEN {
            dct[i] = dplain[i] ^ dmask[i];
        }
        let ddec = try_decrypt_and_verify_memo_entry(&fvk, dvt, &depk, &dct, &dcm_be).unwrap();
        assert!(ddec.is_dynamic);
        assert_eq!(ddec.memo_flags, 0);
        assert_eq!(ddec.amount, 888_888);

        // Refund note on dynamic self-note memo
        let m0 = sha256_labeled(KDF_DOMAIN_REFUND_MASK_0, &dmask);
        let m1 = sha256_labeled(KDF_DOMAIN_REFUND_MASK_1, &dmask);
        let m2 = sha256_labeled(KDF_DOMAIN_REFUND_MASK_2, &dmask);
        let rfd_blind = Fr::from_be_bytes_mod_order(&audren_core::mask_to_fr_be(sha256_labeled(
            KDF_DOMAIN_REFUND_BLIND,
            &fr_to_be_bytes(&dbl),
        )));
        let rfd_cm_be = fr_to_be_bytes(&compute_note_commitment(
            derive_stealth_owner(alice.spend_pk, dtw),
            derive_asset_id(&WSOL_MINT),
            55_555,
            rfd_blind,
        ));
        let mut rplain = [0u8; MEMO_CT_LEN];
        rplain[0..8].copy_from_slice(&DYN_REFUND_MAGIC);
        rplain[8..16].copy_from_slice(&55_555u64.to_le_bytes());
        rplain[16..48].copy_from_slice(&WSOL_MINT);
        let mut rct = [0u8; MEMO_CT_LEN];
        for i in 0..32 {
            rct[i] = rplain[i] ^ m0[i];
            rct[32 + i] = rplain[32 + i] ^ m1[i];
        }
        for i in 0..8 {
            rct[64 + i] = rplain[64 + i] ^ m2[i];
        }
        let rdec = try_decrypt_and_verify_memo_entry(&fvk, dvt, &depk, &rct, &rfd_cm_be).unwrap();
        assert!(rdec.is_dynamic);
        assert_eq!(rdec.memo_flags, 1);
        assert_eq!(rdec.amount, 55_555);
        assert_ne!(
            *compute_memo_scan_dedup_tag(&fvk, dvt, &depk, &dct).unwrap(),
            *compute_memo_scan_dedup_tag(&fvk, dvt, &depk, &rct).unwrap()
        );

        // 5. Mined vt_self == vt_x collision: X25519 memo MUST still decrypt via fallthrough!
        let mut collision_eph = [0u8; 32];
        let mut found = false;
        for counter in 0u32..500_000 {
            collision_eph[0..4].copy_from_slice(&counter.to_le_bytes());
            collision_eph[4] = 0x7a;
            let eph_sec = X25519Sec::from(collision_eph);
            let eph_pub = X25519Pub::from(&eph_sec);
            let epk_c = eph_pub.as_bytes();
            let sh_x = eph_sec.diffie_hellman(&X25519Pub::from(alice.view_pk));
            let sh_self = derive_self_shared(&smk, epk_c);
            if derive_view_tag(sh_x.as_bytes()) == derive_view_tag(&sh_self) {
                found = true;
                break;
            }
        }
        assert!(found, "failed to mine a 16-bit vt_self == vt_x collision");
        let (ctw, cbl, cmemo) =
            encrypt_note_memo(&alice.view_pk, collision_eph, 321_000, &WSOL_MINT).unwrap();
        let ccm_be = fr_to_be_bytes(&compute_note_commitment(
            derive_stealth_owner(alice.spend_pk, ctw),
            derive_asset_id(&WSOL_MINT),
            321_000,
            cbl,
        ));
        let cvt = [cmemo[0], cmemo[1]];
        let cepk: [u8; 32] = cmemo[2..34].try_into().unwrap();
        let cct: [u8; MEMO_CT_LEN] = cmemo[34..106].try_into().unwrap();
        assert!(check_memo_view_tag(&fvk, cvt, &cepk));
        assert!(compute_memo_scan_dedup_tag(&fvk, cvt, &cepk, &cct).is_some());
        let cdec = try_decrypt_and_verify_memo_entry(&fvk, cvt, &cepk, &cct, &ccm_be)
            .expect("X25519 memo with colliding vt_self MUST fall through and verify!");
        assert_eq!(cdec.amount, 321_000);

        // 6. X25519 bit-255 non-canonical epk encoding still decrypts via X25519 branch
        let xeph_sk = X25519Sec::from([0x77u8; 32]);
        let mut xepk_b255 = *X25519Pub::from(&xeph_sk).as_bytes();
        xepk_b255[31] |= 0x80; // explicitly set high bit 255!
        let xshared = xeph_sk
            .diffie_hellman(&X25519Pub::from(alice.view_pk))
            .to_bytes();
        let (xvt, xaead_key, xnonce, xtw, xbl) = derive_static_memo_secrets(&xshared);
        let mut xpt = [0u8; MEMO_PLAINTEXT_LEN];
        xpt[0..8].copy_from_slice(&42_000u64.to_le_bytes());
        xpt[8..40].copy_from_slice(&WSOL_MINT);
        xpt[40] = MEMO_VERSION_V1;
        let mut xaad = [0u8; DYN_MEMO_HEAD_LEN];
        xaad[0..2].copy_from_slice(&xvt);
        xaad[2..34].copy_from_slice(&xepk_b255);
        let xct_vec = ChaCha20Poly1305::new((&*xaead_key).into())
            .encrypt(
                Nonce::from_slice(&xnonce),
                Payload {
                    msg: &xpt,
                    aad: &xaad,
                },
            )
            .unwrap();
        let xct: [u8; MEMO_CT_LEN] = xct_vec.try_into().unwrap();
        let xcm_be = fr_to_be_bytes(&compute_note_commitment(
            derive_stealth_owner(alice.spend_pk, xtw),
            derive_asset_id(&WSOL_MINT),
            42_000,
            xbl,
        ));
        let xdec = try_decrypt_and_verify_memo_entry(&fvk, xvt, &xepk_b255, &xct, &xcm_be)
            .expect("X25519 memo with non-canonical bit-255 epk MUST decrypt via X25519 branch");
        assert_eq!(xdec.amount, 42_000);
    }

    #[test]
    fn dynamic_deposit_prep_debug_redacts_secrets_and_drop_zeroizes() {
        let alice = AudrenKeys::from_seed(&[0x42u8; 32]);
        let prep = prepare_dynamic_self_deposit(&alice, [0x77u8; 32]).unwrap();
        let dbg = format!("{prep:?}");
        assert!(dbg.contains("blinding: \"<redacted>\""));
        assert!(dbg.contains("dyn_mask_72: \"<redacted>\""));
        assert!(dbg.contains("dynamic_memo_input_106: \"<redacted>\""));
        let blinding_str = format!("{:?}", prep.blinding);
        assert!(!dbg.contains(&blinding_str));
        let mask_snippet = format!("{:?}", &prep.dyn_mask_72[..8]);
        assert!(!dbg.contains(&mask_snippet));
        drop(prep);
    }

    #[test]
    fn parse_payment_uri_never_panics_on_multibyte_utf8_boundaries() {
        for bad in [
            "€€€€€€€€",
            "🔥🔥🔥",
            "a€€€€€",
            "ab€€€€€",
            "audren:€€€",
            "AUDREN:🔥?amount=1",
        ] {
            assert!(
                parse_audren_payment_uri(bad).is_err(),
                "must return Err without panicking for {bad:?}"
            );
        }
    }
}
