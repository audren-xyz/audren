//! Canonical Audren v2 key hierarchy (BLS12-381 + Hybrid PQ X-Wing `draft-connolly-cfrg-xwing-kem-11`),
//! dual BIP-350 Bech32m addresses (compact `aud1...` via `KemKeyRegistry` + zero-RPC `audpq1...`),
//! versioned `106 B` SoA note memos + `1,120 B` X-Wing capsules + PQ symmetric `nk`-keyed self-memos,
//! Mode 1 `SelectiveDisclosureProof`, Mode 2 `FullViewingKey`, and deterministic `DefiSessionKeypair`.

use core::str::FromStr;

use ark_bls12_381::Fr;
use audren_circuits::{
    note::{
        compute_deposit_user_pre, compute_note_commitment, derive_asset_id, derive_nullifier_key,
        derive_spend_pk, derive_stealth_owner,
    },
    poseidon::{fr_from_be_bytes_strict, fr_to_be_bytes},
};
use audren_core::{
    instruction::{
        KEM_ID_DOMAIN, KDF_DOMAIN_BLIND, KDF_DOMAIN_DYN_BLIND, KDF_DOMAIN_DYN_MASK,
        KDF_DOMAIN_DYN_TWEAK, KDF_DOMAIN_MEMO_KEY, KDF_DOMAIN_MEMO_NONCE, KDF_DOMAIN_REFUND_BLIND,
        KDF_DOMAIN_REFUND_MASK_0, KDF_DOMAIN_REFUND_MASK_1, KDF_DOMAIN_REFUND_MASK_2,
        KDF_DOMAIN_TWEAK, KDF_DOMAIN_VIEW_TAG, XWING_NOTE_HKDF_SALT,
    },
    layout::{
        DYN_MEMO_HEAD_LEN, DYN_MEMO_MAGIC, DYN_REFUND_MAGIC, MEMO_CT_LEN, MEMO_ENTRY_WIRE_LEN,
        MEMO_PAYMENT_ID_LEN, MEMO_PLAINTEXT_LEN, MEMO_VERSION_V2,
    },
    mask_to_fr_be, XWING_CT_LEN, XWING_PK_LEN,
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

use crate::{
    xwing::{
        validate_xwing_public_key, xwing_decapsulate, xwing_encapsulate_derand,
        xwing_encapsulate_with_rng, xwing_public_key_from_seed,
    },
    ClientError,
};

pub const ADDR_VERSION_V2: u8 = 0x02;
pub const ADDR_HRP_SHORT: &str = "aud";
pub const ADDR_HRP_FULL: &str = "audpq";
const BECH32M_CONST: u32 = 0x2bc8_30a3;
pub(crate) const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const MAX_SHORT_BECH32M_LEN: usize = 128;
const MAX_FULL_BECH32M_LEN: usize = 2_200;
const X25519_PROBE_SCALAR: [u8; 32] = [0x09; 32];

/// Verify an X25519 public key is contributory (rejects all-zero and Curve25519 order-8 low-order
/// points using the fixed RFC 7748 probe scalar `[0x09; 32]`).
pub fn is_contributory_x25519_point(view_pk: &[u8; 32]) -> bool {
    X25519Sec::from(X25519_PROBE_SCALAR)
        .diffie_hellman(&X25519Pub::from(*view_pk))
        .was_contributory()
}

pub const HKDF_SALT_ROOT: &[u8] = b"audren/pq1/root";
pub const HKDF_INFO_SPEND_SK: &[u8] = b"audren/pq1/spend_sk";
pub const HKDF_INFO_XWING_SEED: &[u8] = b"audren/pq1/xwing_sk";
pub const HKDF_SALT_SUBACCOUNT: &[u8] = b"audren/pq1/subaccount";
pub const HKDF_SALT_DEFI_SESSION: &[u8] = b"audren/pq1/defi_session";
pub const HKDF_SALT_SELF_MEMO_ROOT: &[u8] = b"audren/pq1/self_memo_root";
pub const HKDF_INFO_SELF_MEMO_KEY: &[u8] = b"audren/pq1/self_memo_key";
pub const HKDF_SALT_DECOY_ROOT: &[u8] = b"audren/pq1/decoy_root";
pub const HKDF_INFO_DECOY_KEY: &[u8] = b"audren/pq1/decoy_key";
pub const KDF_DOMAIN_SELF_SHARED: &[u8] = b"audren/pq1/self_shared";

/// Validate a 32-byte big-endian BLS12-381 nullifier key `nk`: must be non-zero and strictly `< r`.
pub fn validate_nk(nk: &[u8; 32]) -> Result<(), ClientError> {
    if *nk == [0u8; 32] || !audren_core::is_canonical_fr(nk) {
        return Err(ClientError::InvalidFieldElement);
    }
    Ok(())
}

/// Compute `SHA-256(xwing_pk[1,216])` (used both in compact `aud1...` addresses and `KemKeyRegistry` PDAs).
pub fn compute_kem_key_hash(xwing_pk: &[u8; XWING_PK_LEN]) -> [u8; 32] {
    Sha256::digest(xwing_pk).into()
}

/// Compute `kem_id = SHA-256("audren/pq1/kem_id" || xwing_ct[1,120])` (`32 B` stored in `MemoPage.epk`).
pub fn compute_kem_id(xwing_ct: &[u8; XWING_CT_LEN]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(KEM_ID_DOMAIN);
    h.update(xwing_ct);
    h.finalize().into()
}

/// Derive the 32-byte PQ symmetric self-memo root key from `nk` via HKDF-SHA256.
pub fn derive_self_memo_key(nk: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, ClientError> {
    validate_nk(nk)?;
    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT_SELF_MEMO_ROOT), nk);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(HKDF_INFO_SELF_MEMO_KEY, &mut *out)
        .map_err(|_| ClientError::Crypto("hkdf expand self_memo_key failed"))?;
    Ok(out)
}

/// Derive the 32-byte Rendezvous HRW decoy key from `nk` via HKDF-SHA256.
pub fn derive_decoy_key(nk: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, ClientError> {
    validate_nk(nk)?;
    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT_DECOY_ROOT), nk);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(HKDF_INFO_DECOY_KEY, &mut *out)
        .map_err(|_| ClientError::Crypto("hkdf expand decoy_key failed"))?;
    Ok(out)
}

#[inline]
fn derive_self_shared(self_memo_key: &[u8; 32], epk: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(KDF_DOMAIN_SELF_SHARED);
    h.update(self_memo_key);
    h.update(epk);
    Zeroizing::new(h.finalize().into())
}

#[inline]
fn derive_xwing_note_shared(
    xwing_ss: &[u8; 32],
    kem_id: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, ClientError> {
    let hk = Hkdf::<Sha256>::new(Some(XWING_NOTE_HKDF_SALT), xwing_ss);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(kem_id, &mut *out)
        .map_err(|_| ClientError::Crypto("hkdf expand xwing-note shared failed"))?;
    Ok(out)
}

#[inline]
fn sha256_domain(domain: &[u8], data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(data);
    h.finalize().into()
}

#[inline]
fn derive_view_tag(shared: &[u8; 32]) -> [u8; 2] {
    let d = sha256_domain(KDF_DOMAIN_VIEW_TAG, shared);
    [d[0], d[1]]
}

#[inline]
fn derive_memo_key_nonce(shared: &[u8; 32]) -> (Zeroizing<[u8; 32]>, [u8; 12]) {
    let key = Zeroizing::new(sha256_domain(KDF_DOMAIN_MEMO_KEY, shared));
    let n_full = sha256_domain(KDF_DOMAIN_MEMO_NONCE, shared);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&n_full[0..12]);
    (key, nonce)
}

#[inline]
fn derive_standard_tweak_blinding(shared: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let tw = Zeroizing::new(mask_to_fr_be(sha256_domain(KDF_DOMAIN_TWEAK, shared)));
    let bl = Zeroizing::new(mask_to_fr_be(sha256_domain(KDF_DOMAIN_BLIND, shared)));
    (tw, bl)
}

#[inline]
#[allow(clippy::type_complexity)]
fn derive_dynamic_params(
    shared: &[u8; 32],
    epk: &[u8; 32],
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>, Zeroizing<[u8; MEMO_CT_LEN]>), ClientError> {
    let tw = Zeroizing::new(mask_to_fr_be(sha256_domain(KDF_DOMAIN_DYN_TWEAK, shared)));
    let bl = Zeroizing::new(mask_to_fr_be(sha256_domain(KDF_DOMAIN_DYN_BLIND, shared)));
    let hk = Hkdf::<Sha256>::new(Some(KDF_DOMAIN_DYN_MASK), shared);
    let mut mask = Zeroizing::new([0u8; MEMO_CT_LEN]);
    hk.expand(epk, &mut *mask)
        .map_err(|_| ClientError::Crypto("hkdf expand dyn_mask failed"))?;
    Ok((tw, bl, mask))
}

/// Derive `ExecViaEscrow` deterministic refund blinding from `out_blinding`.
pub fn derive_refund_blinding(out_blinding: &[u8; 32]) -> [u8; 32] {
    mask_to_fr_be(sha256_domain(KDF_DOMAIN_REFUND_BLIND, out_blinding))
}

/// Derive the 72-byte `ExecViaEscrow` refund XOR mask from `dyn_mask_72` (matching on-chain `program/src/lib.rs`).
pub fn derive_refund_mask_72(dyn_mask_72: &[u8; MEMO_CT_LEN]) -> [u8; MEMO_CT_LEN] {
    let m0 = sha256_domain(KDF_DOMAIN_REFUND_MASK_0, dyn_mask_72);
    let m1 = sha256_domain(KDF_DOMAIN_REFUND_MASK_1, dyn_mask_72);
    let m2 = sha256_domain(KDF_DOMAIN_REFUND_MASK_2, dyn_mask_72);
    let mut out = [0u8; MEMO_CT_LEN];
    out[0..32].copy_from_slice(&m0);
    out[32..64].copy_from_slice(&m1);
    out[64..72].copy_from_slice(&m2[0..8]);
    out
}

// =============================================================================
// Canonical BIP-350 Bech32m (zero external dependencies)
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
    let mut values = Zeroizing::new(bech32_hrp_expand(hrp));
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
    let mut values = Zeroizing::new(bech32_hrp_expand(hrp));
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
    let mut ret = Vec::with_capacity((data.len() * from_bits as usize).div_ceil(to_bits as usize));
    for &v in data {
        let value = u32::from(v);
        if (value >> from_bits) != 0 {
            return Err(ClientError::InvalidEncoding("invalid bit group value"));
        }
        acc = (acc << from_bits) | value;
        bits += from_bits;
        while bits >= to_bits {
            bits -= to_bits;
            ret.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            ret.push(((acc << (to_bits - bits)) & maxv) as u8);
        }
    } else if bits >= from_bits || ((acc << (to_bits - bits)) & maxv) != 0 {
        return Err(ClientError::InvalidEncoding("non-zero bech32m trailing padding"));
    }
    Ok(ret)
}

pub(crate) fn bech32m_encode(hrp: &str, raw_bytes: &[u8]) -> Result<String, ClientError> {
    let data5 = convert_bits(raw_bytes, 8, 5, true)?;
    let checksum = bech32m_create_checksum(hrp, &data5);
    let mut out = String::with_capacity(hrp.len() + 1 + data5.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for &b in data5.iter().chain(checksum.iter()) {
        out.push(BECH32_CHARSET[b as usize] as char);
    }
    Ok(out)
}

pub(crate) fn bech32m_decode_raw(
    encoded: &str,
    expected_hrp: &str,
    max_len: usize,
) -> Result<Vec<u8>, ClientError> {
    if encoded.is_empty() || encoded.len() > max_len || !encoded.is_ascii() {
        return Err(ClientError::InvalidEncoding("invalid bech32m length or charset"));
    }
    let has_lower = encoded.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = encoded.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(ClientError::InvalidEncoding("mixed-case bech32m string"));
    }
    let lower = encoded.to_ascii_lowercase();
    let sep = lower
        .rfind('1')
        .ok_or(ClientError::InvalidEncoding("missing bech32m separator"))?;
    let hrp = &lower[..sep];
    let data_part = &lower[sep + 1..];
    if hrp != expected_hrp || data_part.len() < 7 {
        return Err(ClientError::InvalidEncoding("unexpected bech32m HRP or truncated data"));
    }
    let mut data5 = Vec::with_capacity(data_part.len());
    for b in data_part.bytes() {
        let pos = BECH32_CHARSET
            .iter()
            .position(|&c| c == b)
            .ok_or(ClientError::InvalidEncoding("invalid bech32m character"))?;
        data5.push(pos as u8);
    }
    if !bech32m_verify_checksum(hrp, &data5) {
        return Err(ClientError::InvalidEncoding("invalid bech32m checksum"));
    }
    let payload5 = &data5[..data5.len() - 6];
    convert_bits(payload5, 5, 8, false)
}

// =============================================================================
// AudrenKeys, FullViewingKey, DefiSessionKeypair
// =============================================================================

/// Complete Audren v2 root spend + hybrid PQ X-Wing viewing keypair.
#[derive(Clone)]
pub struct AudrenKeys {
    pub spend_sk: Zeroizing<[u8; 32]>,
    pub spend_pk: [u8; 32],
    pub nk: Zeroizing<[u8; 32]>,
    pub xwing_seed: Zeroizing<[u8; 32]>,
    pub xwing_pk: [u8; XWING_PK_LEN],
    pub kem_key_hash: [u8; 32],
}

impl core::fmt::Debug for AudrenKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AudrenKeys")
            .field("spend_sk", &"<redacted>")
            .field("spend_pk", &self.spend_pk)
            .field("nk", &"<redacted>")
            .field("xwing_seed", &"<redacted>")
            .field("kem_key_hash", &self.kem_key_hash)
            .finish()
    }
}

impl AudrenKeys {
    /// Deterministically derive v2 `AudrenKeys` from any 32-byte master seed via HKDF-SHA256.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, ClientError> {
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT_ROOT), seed);
        let mut spend_raw = Zeroizing::new([0u8; 32]);
        hk.expand(HKDF_INFO_SPEND_SK, &mut *spend_raw)
            .map_err(|_| ClientError::Crypto("hkdf expand spend_sk failed"))?;
        let mut spend_sk_bytes = Zeroizing::new(mask_to_fr_be(*spend_raw));
        let spend_sk_fr =
            fr_from_be_bytes_strict(&spend_sk_bytes).ok_or(ClientError::InvalidFieldElement)?;
        if spend_sk_fr == Fr::from(0u64) {
            spend_sk_bytes[31] = 1;
        }
        let spend_sk_fr =
            fr_from_be_bytes_strict(&spend_sk_bytes).ok_or(ClientError::InvalidFieldElement)?;

        let mut xwing_seed = Zeroizing::new([0u8; 32]);
        hk.expand(HKDF_INFO_XWING_SEED, &mut *xwing_seed)
            .map_err(|_| ClientError::Crypto("hkdf expand xwing_seed failed"))?;

        let spend_pk = fr_to_be_bytes(&derive_spend_pk(spend_sk_fr));
        let nk = Zeroizing::new(fr_to_be_bytes(&derive_nullifier_key(spend_sk_fr)));
        let xwing_pk = xwing_public_key_from_seed(&xwing_seed);
        let kem_key_hash = compute_kem_key_hash(&xwing_pk);

        Ok(Self {
            spend_sk: spend_sk_bytes,
            spend_pk,
            nk,
            xwing_seed,
            xwing_pk,
            kem_key_hash,
        })
    }

    /// Deterministically derive sub-account `index` (`0..u32::MAX`) from a 32-byte master seed.
    pub fn derive_subaccount(master_seed: &[u8; 32], index: u32) -> Result<Self, ClientError> {
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT_SUBACCOUNT), master_seed);
        let mut sub_seed = Zeroizing::new([0u8; 32]);
        hk.expand(&index.to_le_bytes(), &mut *sub_seed)
            .map_err(|_| ClientError::Crypto("hkdf expand subaccount failed"))?;
        Self::from_seed(&sub_seed)
    }

    pub fn spend_sk_fr(&self) -> Result<Fr, ClientError> {
        fr_from_be_bytes_strict(&self.spend_sk).ok_or(ClientError::InvalidFieldElement)
    }

    pub fn spend_pk_fr(&self) -> Result<Fr, ClientError> {
        fr_from_be_bytes_strict(&self.spend_pk).ok_or(ClientError::InvalidFieldElement)
    }

    pub fn nk_fr(&self) -> Result<Fr, ClientError> {
        fr_from_be_bytes_strict(&self.nk).ok_or(ClientError::InvalidFieldElement)
    }

    /// Compact `aud1...` address (`65 B` payload, resolves `xwing_pk` via `KemKeyRegistry`).
    pub fn address(&self) -> AudrenAddress {
        AudrenAddress {
            spend_pk: self.spend_pk,
            kem_key_hash: self.kem_key_hash,
        }
    }

    /// Self-contained zero-RPC `audpq1...` address (`1,249 B` payload, embeds full `1,216 B` `xwing_pk`).
    pub fn full_address(&self) -> AudrenFullAddress {
        AudrenFullAddress {
            spend_pk: self.spend_pk,
            xwing_pk: self.xwing_pk,
        }
    }

    /// Export Mode 2 `FullViewingKey` (`96 B`: `spend_pk + nk + xwing_seed`, zero spend authority).
    pub fn full_viewing_key(&self) -> FullViewingKey {
        FullViewingKey {
            spend_pk: self.spend_pk,
            nk: *self.nk,
            xwing_seed: *self.xwing_seed,
        }
    }

    /// Derive deterministic Ed25519 `DefiSessionKeypair` for account-bound Solana DeFi protocols.
    pub fn derive_defi_session_keypair(
        &self,
        protocol_tag: &str,
        session_nonce: u64,
    ) -> Result<DefiSessionKeypair, ClientError> {
        if protocol_tag.is_empty() || protocol_tag.len() > 64 {
            return Err(ClientError::InvalidEncoding("invalid protocol_tag length"));
        }
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT_DEFI_SESSION), &*self.spend_sk);
        let mut info = Vec::with_capacity(protocol_tag.len() + 9);
        info.extend_from_slice(protocol_tag.as_bytes());
        info.push(0);
        info.extend_from_slice(&session_nonce.to_le_bytes());
        let mut sk_bytes = Zeroizing::new([0u8; 32]);
        hk.expand(&info, &mut *sk_bytes)
            .map_err(|_| ClientError::Crypto("hkdf expand defi_session failed"))?;
        let signing = SigningKey::from_bytes(&sk_bytes);
        let pubkey = signing.verifying_key().to_bytes();
        Ok(DefiSessionKeypair {
            secret_key: sk_bytes,
            pubkey,
        })
    }
}

/// Deterministic Ed25519 session keypair derived from `AudrenKeys` for stateful Solana DeFi.
#[derive(Clone)]
pub struct DefiSessionKeypair {
    pub secret_key: Zeroizing<[u8; 32]>,
    pub pubkey: [u8; 32],
}

impl core::fmt::Debug for DefiSessionKeypair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DefiSessionKeypair")
            .field("secret_key", &"<redacted>")
            .field("pubkey", &self.pubkey)
            .finish()
    }
}

impl DefiSessionKeypair {
    pub fn address(&self) -> Address {
        Address::new_from_array(self.pubkey)
    }
}

/// Compact v2 Bech32m address (`aud1...`, version `0x02`, `spend_pk[32] || kem_key_hash[32]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudrenAddress {
    pub spend_pk: [u8; 32],
    pub kem_key_hash: [u8; 32],
}

impl AudrenAddress {
    pub fn validate(&self) -> Result<(), ClientError> {
        if self.spend_pk == [0u8; 32] || !audren_core::is_canonical_fr(&self.spend_pk) {
            return Err(ClientError::InvalidFieldElement);
        }
        if self.kem_key_hash == [0u8; 32] {
            return Err(ClientError::InvalidEncoding("zero kem_key_hash"));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<String, ClientError> {
        self.validate()?;
        let mut payload = [0u8; 65];
        payload[0] = ADDR_VERSION_V2;
        payload[1..33].copy_from_slice(&self.spend_pk);
        payload[33..65].copy_from_slice(&self.kem_key_hash);
        bech32m_encode(ADDR_HRP_SHORT, &payload)
    }

    pub fn decode(encoded: &str) -> Result<Self, ClientError> {
        let payload = bech32m_decode_raw(encoded, ADDR_HRP_SHORT, MAX_SHORT_BECH32M_LEN)?;
        if payload.len() != 65 || payload[0] != ADDR_VERSION_V2 {
            return Err(ClientError::InvalidEncoding("invalid aud1 v2 payload or version"));
        }
        let mut spend_pk = [0u8; 32];
        let mut kem_key_hash = [0u8; 32];
        spend_pk.copy_from_slice(&payload[1..33]);
        kem_key_hash.copy_from_slice(&payload[33..65]);
        let addr = Self {
            spend_pk,
            kem_key_hash,
        };
        addr.validate()?;
        Ok(addr)
    }

    /// Verify a fetched `KemKeyRegistry` `xwing_pk` matches this compact address's `kem_key_hash`.
    pub fn resolve_full(&self, xwing_pk: [u8; XWING_PK_LEN]) -> Result<AudrenFullAddress, ClientError> {
        validate_xwing_public_key(&xwing_pk)?;
        if compute_kem_key_hash(&xwing_pk) != self.kem_key_hash {
            return Err(ClientError::InvalidEncoding(
                "xwing_pk SHA-256 does not match address kem_key_hash",
            ));
        }
        Ok(AudrenFullAddress {
            spend_pk: self.spend_pk,
            xwing_pk,
        })
    }
}

/// Self-contained zero-RPC v2 Bech32m address (`audpq1...`, version `0x02`, `spend_pk[32] || xwing_pk[1,216]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudrenFullAddress {
    pub spend_pk: [u8; 32],
    pub xwing_pk: [u8; XWING_PK_LEN],
}

impl AudrenFullAddress {
    pub fn validate(&self) -> Result<(), ClientError> {
        if self.spend_pk == [0u8; 32] || !audren_core::is_canonical_fr(&self.spend_pk) {
            return Err(ClientError::InvalidFieldElement);
        }
        validate_xwing_public_key(&self.xwing_pk)
    }

    pub fn compact(&self) -> AudrenAddress {
        AudrenAddress {
            spend_pk: self.spend_pk,
            kem_key_hash: compute_kem_key_hash(&self.xwing_pk),
        }
    }

    pub fn encode(&self) -> Result<String, ClientError> {
        self.validate()?;
        let mut payload = Vec::with_capacity(1 + 32 + XWING_PK_LEN);
        payload.push(ADDR_VERSION_V2);
        payload.extend_from_slice(&self.spend_pk);
        payload.extend_from_slice(&self.xwing_pk);
        bech32m_encode(ADDR_HRP_FULL, &payload)
    }

    pub fn decode(encoded: &str) -> Result<Self, ClientError> {
        let payload = bech32m_decode_raw(encoded, ADDR_HRP_FULL, MAX_FULL_BECH32M_LEN)?;
        if payload.len() != 1 + 32 + XWING_PK_LEN || payload[0] != ADDR_VERSION_V2 {
            return Err(ClientError::InvalidEncoding(
                "invalid audpq1 v2 payload or version",
            ));
        }
        let mut spend_pk = [0u8; 32];
        let mut xwing_pk = [0u8; XWING_PK_LEN];
        spend_pk.copy_from_slice(&payload[1..33]);
        xwing_pk.copy_from_slice(&payload[33..33 + XWING_PK_LEN]);
        let full = Self { spend_pk, xwing_pk };
        full.validate()?;
        Ok(full)
    }
}

/// Parsed recipient address (either compact `aud1...` or zero-RPC `audpq1...`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum ParsedAudrenAddress {
    Compact(AudrenAddress),
    Full(AudrenFullAddress),
}

impl ParsedAudrenAddress {
    pub fn decode(encoded: &str) -> Result<Self, ClientError> {
        let lower = encoded.to_ascii_lowercase();
        if lower.starts_with("audpq1") {
            AudrenFullAddress::decode(encoded).map(Self::Full)
        } else if lower.starts_with("aud1") {
            AudrenAddress::decode(encoded).map(Self::Compact)
        } else {
            Err(ClientError::InvalidEncoding("address must start with aud1 or audpq1"))
        }
    }

    pub fn spend_pk(&self) -> [u8; 32] {
        match self {
            Self::Compact(a) => a.spend_pk,
            Self::Full(f) => f.spend_pk,
        }
    }

    pub fn kem_key_hash(&self) -> [u8; 32] {
        match self {
            Self::Compact(a) => a.kem_key_hash,
            Self::Full(f) => compute_kem_key_hash(&f.xwing_pk),
        }
    }

    pub fn canonical_string(&self) -> Result<String, ClientError> {
        match self {
            Self::Compact(a) => a.encode(),
            Self::Full(f) => f.encode(),
        }
    }
}

/// Returns `true` iff `encoded` is a valid Audren v2 `aud1...` or `audpq1...` Bech32m address.
pub fn is_valid_audren_address(encoded: &str) -> bool {
    ParsedAudrenAddress::decode(encoded).is_ok()
}

// =============================================================================
// Payment URIs (`audren:<aud1...|audpq1...>?amount=...&mint=...&memo=...`)
// =============================================================================

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AudrenPaymentUriParams {
    pub address: String,
    pub amount: Option<u64>,
    pub mint: Option<String>,
    pub memo: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAudrenPaymentUri {
    pub address: String,
    pub spend_pk: [u8; 32],
    pub kem_key_hash: [u8; 32],
    pub xwing_pk: Option<[u8; XWING_PK_LEN]>,
    pub amount: Option<u64>,
    pub mint: Option<String>,
    pub memo: Option<String>,
    pub payment_id: Option<[u8; MEMO_PAYMENT_ID_LEN]>,
}

fn percent_encode_uri_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode_uri_component(input: &str) -> Result<String, ClientError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ClientError::InvalidEncoding("truncated percent-escape"));
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or(ClientError::InvalidEncoding("invalid hex escape"))?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or(ClientError::InvalidEncoding("invalid hex escape"))?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ClientError::InvalidEncoding("invalid UTF-8 in URI"))
}

pub fn build_audren_payment_uri(params: &AudrenPaymentUriParams) -> Result<String, ClientError> {
    let parsed_addr = ParsedAudrenAddress::decode(&params.address)?;
    let canon_addr = parsed_addr.canonical_string()?;
    let mut query: Vec<String> = Vec::new();
    if let Some(amt) = params.amount {
        if amt == 0 {
            return Err(ClientError::InvalidEncoding("payment URI amount must be > 0"));
        }
        query.push(format!("amount={amt}"));
    }
    if let Some(ref mint_str) = params.mint {
        if mint_str.is_empty() || mint_str.trim() != mint_str {
            return Err(ClientError::InvalidEncoding("invalid mint pubkey in payment URI"));
        }
        let addr = Address::from_str(mint_str)
            .map_err(|_| ClientError::InvalidEncoding("invalid mint pubkey in payment URI"))?;
        query.push(format!("mint={addr}"));
    }
    if let Some(ref memo_str) = params.memo {
        let _ = encode_payment_id(memo_str)?;
        query.push(format!("memo={}", percent_encode_uri_component(memo_str)));
    }
    if query.is_empty() {
        Ok(format!("audren:{canon_addr}"))
    } else {
        Ok(format!("audren:{canon_addr}?{}", query.join("&")))
    }
}

pub fn parse_audren_payment_uri(raw_input: &str) -> Result<ParsedAudrenPaymentUri, ClientError> {
    if raw_input.len() > 4_096 {
        return Err(ClientError::InvalidEncoding("invalid payment URI length"));
    }
    // Trim ONLY ASCII whitespace [ \t\r\n] identically to TypeScript so BOM (U+FEFF) and
    // non-ASCII whitespace are rejected consistently across all 4 SDKs.
    let trimmed = raw_input.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'));
    if trimmed.is_empty() {
        return Err(ClientError::InvalidEncoding("invalid payment URI length"));
    }
    if trimmed.contains('#') {
        return Err(ClientError::InvalidEncoding(
            "payment URI must not contain a #fragment",
        ));
    }
    let body = if trimmed.len() >= 7 && trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"audren:") {
        let rest = &trimmed[7..];
        if rest.starts_with("//") {
            return Err(ClientError::InvalidEncoding("unexpected // in audren: URI"));
        }
        rest
    } else {
        return Err(ClientError::InvalidEncoding(
            "payment URI must start with audren:",
        ));
    };

    let (addr_part, query_opt) = match body.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (body, None),
    };
    let parsed_addr = ParsedAudrenAddress::decode(addr_part)?;
    let xwing_pk = match &parsed_addr {
        ParsedAudrenAddress::Full(f) => Some(f.xwing_pk),
        ParsedAudrenAddress::Compact(_) => None,
    };

    let mut amount: Option<u64> = None;
    let mut mint: Option<String> = None;
    let mut memo: Option<String> = None;
    let mut payment_id: Option<[u8; MEMO_PAYMENT_ID_LEN]> = None;

    if let Some(q) = query_opt {
        if q.is_empty() {
            return Err(ClientError::InvalidEncoding(
                "empty query string in audren: URI",
            ));
        }
        for pair in q.split('&') {
            if pair.is_empty() {
                return Err(ClientError::InvalidEncoding(
                    "empty query parameter in audren: URI",
                ));
            }
            let (k, v_enc) = pair
                .split_once('=')
                .ok_or(ClientError::InvalidEncoding("malformed query parameter"))?;
            if k.is_empty() {
                return Err(ClientError::InvalidEncoding("malformed query parameter"));
            }
            let v = percent_decode_uri_component(v_enc)?;
            match k {
                "amount" => {
                    if amount.is_some() {
                        return Err(ClientError::InvalidEncoding("duplicate amount param"));
                    }
                    let bytes = v.as_bytes();
                    if bytes.is_empty()
                        || !(b'1'..=b'9').contains(&bytes[0])
                        || !bytes.iter().all(u8::is_ascii_digit)
                    {
                        return Err(ClientError::InvalidEncoding("invalid amount integer"));
                    }
                    let n = v
                        .parse::<u64>()
                        .map_err(|_| ClientError::InvalidEncoding("invalid amount integer"))?;
                    amount = Some(n);
                }
                "mint" => {
                    if mint.is_some() {
                        return Err(ClientError::InvalidEncoding("duplicate mint param"));
                    }
                    if v.is_empty() || v != v.trim() {
                        return Err(ClientError::InvalidEncoding("invalid mint pubkey"));
                    }
                    let m = Address::from_str(&v)
                        .map_err(|_| ClientError::InvalidEncoding("invalid mint pubkey"))?;
                    mint = Some(m.to_string());
                }
                "memo" => {
                    if memo.is_some() {
                        return Err(ClientError::InvalidEncoding("duplicate memo param"));
                    }
                    let pid = encode_payment_id(&v)?;
                    memo = Some(v);
                    payment_id = Some(pid);
                }
                _ => return Err(ClientError::InvalidEncoding("unknown payment URI parameter")),
            }
        }
    }

    Ok(ParsedAudrenPaymentUri {
        address: parsed_addr.canonical_string()?,
        spend_pk: parsed_addr.spend_pk(),
        kem_key_hash: parsed_addr.kem_key_hash(),
        xwing_pk,
        amount,
        mint,
        memo,
        payment_id,
    })
}

// =============================================================================
// Mode 2 FullViewingKey & Mode 1 SelectiveDisclosureProof
// =============================================================================

/// Mode 2 `FullViewingKey` (`96 B`: `spend_pk + nk + xwing_seed`) — decrypts ALL incoming X-Wing
/// notes, all PQ symmetric self-notes, and detects all spent nullifiers with ZERO spend authority.
#[derive(Clone, Eq, Serialize, Deserialize)]
pub struct FullViewingKey {
    pub spend_pk: [u8; 32],
    pub nk: [u8; 32],
    pub xwing_seed: [u8; 32],
}

impl PartialEq for FullViewingKey {
    fn eq(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= self.spend_pk[i] ^ other.spend_pk[i];
            diff |= self.nk[i] ^ other.nk[i];
            diff |= self.xwing_seed[i] ^ other.xwing_seed[i];
        }
        diff == 0
    }
}

impl Drop for FullViewingKey {
    fn drop(&mut self) {
        self.nk.zeroize();
        self.xwing_seed.zeroize();
    }
}

impl core::fmt::Debug for FullViewingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FullViewingKey")
            .field("spend_pk", &self.spend_pk)
            .field("nk", &"<redacted>")
            .field("xwing_seed", &"<redacted>")
            .finish()
    }
}

impl FullViewingKey {
    pub fn xwing_pk(&self) -> [u8; XWING_PK_LEN] {
        xwing_public_key_from_seed(&self.xwing_seed)
    }

    pub fn kem_key_hash(&self) -> [u8; 32] {
        compute_kem_key_hash(&self.xwing_pk())
    }

    pub fn address(&self) -> AudrenAddress {
        AudrenAddress {
            spend_pk: self.spend_pk,
            kem_key_hash: self.kem_key_hash(),
        }
    }

    pub fn full_address(&self) -> AudrenFullAddress {
        AudrenFullAddress {
            spend_pk: self.spend_pk,
            xwing_pk: self.xwing_pk(),
        }
    }

    pub fn self_memo_key(&self) -> Result<Zeroizing<[u8; 32]>, ClientError> {
        derive_self_memo_key(&self.nk)
    }

    pub fn decoy_key(&self) -> Result<Zeroizing<[u8; 32]>, ClientError> {
        derive_decoy_key(&self.nk)
    }
}

/// Mode 1 `SelectiveDisclosureProof` (zero keys revealed; verifies single-note payment commitment
/// over BLS12-381 `Poseidon2(t=3)`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectiveDisclosureProof {
    pub recipient_spend_pk: [u8; 32],
    pub mint: [u8; 32],
    pub amount: u64,
    pub tweak: [u8; 32],
    pub effective_blinding: [u8; 32],
    pub stealth_owner: [u8; 32],
    pub commitment: [u8; 32],
    pub bundle_index: u64,
    pub slot_in_bundle: u8,
}

impl core::fmt::Debug for SelectiveDisclosureProof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SelectiveDisclosureProof")
            .field("amount", &self.amount)
            .field("bundle_index", &self.bundle_index)
            .field("slot_in_bundle", &self.slot_in_bundle)
            .field("tweak", &"<REDACTED>")
            .field("effective_blinding", &"<REDACTED>")
            .finish()
    }
}

impl SelectiveDisclosureProof {
    /// Verify internal cryptographic field consistency of this disclosure receipt
    /// (`stealth_owner == P2(recipient_spend_pk, tweak)` and `commitment == NoteCommit(...)`).
    ///
    /// IMPORTANT: Internal field consistency alone does NOT prove on-chain payment inclusion —
    /// anyone knowing `recipient_spend_pk` can construct a self-consistent off-chain receipt.
    /// Verifiers MUST ALSO call [`Self::verify_against_onchain_bundle`] against an authenticated
    /// on-chain `BundlePage` leaf (and `SiblingRecord` for `Transact`/`ExecViaEscrow`).
    pub fn verify_field_consistency(&self) -> bool {
        if self.amount == 0
            || self.bundle_index >= audren_core::MAX_BUNDLES
            || self.slot_in_bundle > 3
        {
            return false;
        }
        let Some(spk) = fr_from_be_bytes_strict(&self.recipient_spend_pk) else {
            return false;
        };
        let Some(tw) = fr_from_be_bytes_strict(&self.tweak) else {
            return false;
        };
        let Some(bl) = fr_from_be_bytes_strict(&self.effective_blinding) else {
            return false;
        };
        let stealth = derive_stealth_owner(spk, tw);
        if fr_to_be_bytes(&stealth) != self.stealth_owner {
            return false;
        }
        let asset_id = derive_asset_id(&self.mint);
        let cm = compute_note_commitment(stealth, asset_id, self.amount, bl);
        fr_to_be_bytes(&cm) == self.commitment
    }

    /// Verify BOTH internal cryptographic consistency AND exact match against an on-chain
    /// `BundlePage` leaf (and optional `SiblingRecord` for `Transact` / `ExecViaEscrow` bundles).
    ///
    /// Callers MUST supply `bundle_leaf_be` read from slot `self.bundle_index` of an authenticated
    /// `BundlePage` (matching `TreeState` / `GlobalRootHistory` from a trusted RPC or light client).
    pub fn verify_against_onchain_bundle(
        &self,
        bundle_leaf_be: &[u8; 32],
        sibling_record: Option<&audren_core::layout::SiblingRecord>,
    ) -> bool {
        use audren_circuits::note::{
            compute_deposit_bundle, compute_deposit_user_pre, compute_exec_bundle,
            compute_exec_out_pre, compute_exec_pre, compute_exec_rfd_pre, compute_pair01_nf,
            compute_transact_bundle,
        };
        use audren_core::layout::SiblingRecord;

        if !self.verify_field_consistency() {
            return false;
        }
        let Some(leaf_fr) = fr_from_be_bytes_strict(bundle_leaf_be) else {
            return false;
        };
        let Some(stealth) = fr_from_be_bytes_strict(&self.stealth_owner) else {
            return false;
        };
        let Some(bl) = fr_from_be_bytes_strict(&self.effective_blinding) else {
            return false;
        };
        let Some(cm) = fr_from_be_bytes_strict(&self.commitment) else {
            return false;
        };
        let asset_id = derive_asset_id(&self.mint);
        match sibling_record {
            None => {
                if self.slot_in_bundle != 0 {
                    return false;
                }
                let up = compute_deposit_user_pre(stealth, bl);
                compute_deposit_bundle(up, asset_id, self.amount, self.bundle_index) == leaf_fr
            }
            Some(SiblingRecord::Transact { cm0, cm1, cm2, nf0 }) => {
                let (Some(c0), Some(c1), Some(c2), Some(n0)) = (
                    fr_from_be_bytes_strict(cm0),
                    fr_from_be_bytes_strict(cm1),
                    fr_from_be_bytes_strict(cm2),
                    fr_from_be_bytes_strict(nf0),
                ) else {
                    return false;
                };
                if compute_transact_bundle(c0, c1, c2, n0) != leaf_fr {
                    return false;
                }
                match self.slot_in_bundle {
                    0 => cm == c0,
                    1 => cm == c1,
                    2 => cm == c2,
                    _ => false,
                }
            }
            Some(SiblingRecord::ExecViaEscrow {
                cm0,
                cm1,
                out_pre,
                rfd_pre,
                nf0,
                actual_out,
                net_refund,
                bundle_index,
                ..
            }) => {
                if *bundle_index != self.bundle_index {
                    return false;
                }
                let (Some(c0), Some(c1), Some(op), Some(rp), Some(n0)) = (
                    fr_from_be_bytes_strict(cm0),
                    fr_from_be_bytes_strict(cm1),
                    fr_from_be_bytes_strict(out_pre),
                    fr_from_be_bytes_strict(rfd_pre),
                    fr_from_be_bytes_strict(nf0),
                ) else {
                    return false;
                };
                let ep = compute_exec_pre(compute_pair01_nf(c0, c1, n0), op, rp);
                if compute_exec_bundle(ep, *actual_out, *net_refund, self.bundle_index) != leaf_fr {
                    return false;
                }
                match self.slot_in_bundle {
                    0 => self.amount > 0 && cm == c0,
                    1 => self.amount > 0 && cm == c1,
                    2 => {
                        self.amount > 0
                            && self.amount == *actual_out
                            && compute_exec_out_pre(stealth, asset_id, bl) == op
                    }
                    3 => {
                        self.amount > 0
                            && self.amount == *net_refund
                            && compute_exec_rfd_pre(stealth, asset_id, bl) == rp
                    }
                    _ => false,
                }
            }
        }
    }

    /// Serialize this Mode 1 selective-disclosure receipt to the canonical portable JSON schema
    /// shared across Rust, TypeScript (`serializeSelectiveDisclosureProof`), and the Web Vault
    /// (`protocolVersion`, `poolId`, stringified `bundleIndex`/`amount`, base58 `mint`, and lowercase hex scalars).
    pub fn to_canonical_json(&self, pool_id: u32) -> Result<String, ClientError> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct CanonicalReceipt<'a> {
            protocol_version: u8,
            pool_id: u32,
            bundle_index: String,
            slot_in_bundle: u8,
            recipient_spend_pk_hex: String,
            tweak_hex: String,
            effective_blinding_hex: String,
            stealth_owner_hex: String,
            mint: String,
            amount: String,
            commitment_hex: String,
            #[serde(skip)]
            _phantom: core::marker::PhantomData<&'a ()>,
        }
        let encode_hex32 = |bytes: &[u8; 32]| -> String {
            const LUT: &[u8; 16] = b"0123456789abcdef";
            let mut s = String::with_capacity(64);
            for &b in bytes {
                s.push(LUT[(b >> 4) as usize] as char);
                s.push(LUT[(b & 0x0f) as usize] as char);
            }
            s
        };
        let wire = CanonicalReceipt {
            protocol_version: audren_core::PROTOCOL_VERSION,
            pool_id,
            bundle_index: self.bundle_index.to_string(),
            slot_in_bundle: self.slot_in_bundle,
            recipient_spend_pk_hex: encode_hex32(&self.recipient_spend_pk),
            tweak_hex: encode_hex32(&self.tweak),
            effective_blinding_hex: encode_hex32(&self.effective_blinding),
            stealth_owner_hex: encode_hex32(&self.stealth_owner),
            mint: bs58::encode(self.mint).into_string(),
            amount: self.amount.to_string(),
            commitment_hex: encode_hex32(&self.commitment),
            _phantom: core::marker::PhantomData,
        };
        serde_json::to_string_pretty(&wire)
            .map_err(|_| ClientError::InvalidEncoding("failed to serialize canonical Mode 1 receipt"))
    }

    /// Parse a canonical portable Mode 1 receipt JSON string produced by Rust, TypeScript, or Web Vault.
    /// Strictly rejects duplicate top-level keys (including unknown extension fields) for parity with TS.
    pub fn from_canonical_json(json: &str) -> Result<(u32, Self), ClientError> {
        struct CanonicalReceiptDe {
            protocol_version: u8,
            pool_id: u32,
            bundle_index: String,
            slot_in_bundle: u8,
            recipient_spend_pk_hex: String,
            tweak_hex: String,
            effective_blinding_hex: String,
            stealth_owner_hex: String,
            mint: String,
            amount: String,
            commitment_hex: String,
        }
        impl<'de> serde::Deserialize<'de> for CanonicalReceiptDe {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                struct ReceiptVisitor;
                impl<'de> serde::de::Visitor<'de> for ReceiptVisitor {
                    type Value = CanonicalReceiptDe;

                    fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
                        formatter.write_str("a canonical Mode 1 receipt JSON object")
                    }

                    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
                    where
                        A: serde::de::MapAccess<'de>,
                    {
                        let mut seen = std::collections::HashSet::new();
                        let mut protocol_version: Option<u8> = None;
                        let mut pool_id: Option<u32> = None;
                        let mut bundle_index: Option<String> = None;
                        let mut slot_in_bundle: Option<u8> = None;
                        let mut recipient_spend_pk_hex: Option<String> = None;
                        let mut tweak_hex: Option<String> = None;
                        let mut effective_blinding_hex: Option<String> = None;
                        let mut stealth_owner_hex: Option<String> = None;
                        let mut mint: Option<String> = None;
                        let mut amount: Option<String> = None;
                        let mut commitment_hex: Option<String> = None;

                        while let Some(key) = map.next_key::<String>()? {
                            if !seen.insert(key.clone()) {
                                return Err(serde::de::Error::custom(format!(
                                    "duplicate field `{key}`"
                                )));
                            }
                            match key.as_str() {
                                "protocolVersion" => protocol_version = Some(map.next_value()?),
                                "poolId" => pool_id = Some(map.next_value()?),
                                "bundleIndex" => bundle_index = Some(map.next_value()?),
                                "slotInBundle" => slot_in_bundle = Some(map.next_value()?),
                                "recipientSpendPkHex" => {
                                    recipient_spend_pk_hex = Some(map.next_value()?)
                                }
                                "tweakHex" => tweak_hex = Some(map.next_value()?),
                                "effectiveBlindingHex" => {
                                    effective_blinding_hex = Some(map.next_value()?)
                                }
                                "stealthOwnerHex" => stealth_owner_hex = Some(map.next_value()?),
                                "mint" => mint = Some(map.next_value()?),
                                "amount" => amount = Some(map.next_value()?),
                                "commitmentHex" => commitment_hex = Some(map.next_value()?),
                                _ => {
                                    let _ = map.next_value::<serde::de::IgnoredAny>()?;
                                }
                            }
                        }

                        Ok(CanonicalReceiptDe {
                            protocol_version: protocol_version
                                .ok_or_else(|| serde::de::Error::missing_field("protocolVersion"))?,
                            pool_id: pool_id
                                .ok_or_else(|| serde::de::Error::missing_field("poolId"))?,
                            bundle_index: bundle_index
                                .ok_or_else(|| serde::de::Error::missing_field("bundleIndex"))?,
                            slot_in_bundle: slot_in_bundle
                                .ok_or_else(|| serde::de::Error::missing_field("slotInBundle"))?,
                            recipient_spend_pk_hex: recipient_spend_pk_hex.ok_or_else(|| {
                                serde::de::Error::missing_field("recipientSpendPkHex")
                            })?,
                            tweak_hex: tweak_hex
                                .ok_or_else(|| serde::de::Error::missing_field("tweakHex"))?,
                            effective_blinding_hex: effective_blinding_hex.ok_or_else(|| {
                                serde::de::Error::missing_field("effectiveBlindingHex")
                            })?,
                            stealth_owner_hex: stealth_owner_hex.ok_or_else(|| {
                                serde::de::Error::missing_field("stealthOwnerHex")
                            })?,
                            mint: mint.ok_or_else(|| serde::de::Error::missing_field("mint"))?,
                            amount: amount
                                .ok_or_else(|| serde::de::Error::missing_field("amount"))?,
                            commitment_hex: commitment_hex
                                .ok_or_else(|| serde::de::Error::missing_field("commitmentHex"))?,
                        })
                    }
                }
                deserializer.deserialize_map(ReceiptVisitor)
            }
        }
        let wire: CanonicalReceiptDe = serde_json::from_str(json)
            .map_err(|_| ClientError::InvalidEncoding("invalid canonical Mode 1 receipt JSON"))?;
        if wire.protocol_version != audren_core::PROTOCOL_VERSION {
            return Err(ClientError::InvalidEncoding(
                "unsupported Mode 1 receipt protocolVersion",
            ));
        }
        if wire.slot_in_bundle > 3 {
            return Err(ClientError::InvalidEncoding(
                "Mode 1 receipt slotInBundle must be in 0..=3",
            ));
        }
        let parse_u64_strict = |s: &str| -> Result<u64, ClientError> {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ClientError::InvalidEncoding("invalid decimal u64 in Mode 1 receipt"));
            }
            if s.len() > 1 && s.starts_with('0') {
                return Err(ClientError::InvalidEncoding("leading zeros disallowed in Mode 1 receipt u64"));
            }
            s.parse::<u64>()
                .map_err(|_| ClientError::InvalidEncoding("u64 overflow in Mode 1 receipt"))
        };
        let parse_hex32 = |s: &str| -> Result<[u8; 32], ClientError> {
            if s.len() != 64 || !s.is_ascii() {
                return Err(ClientError::InvalidEncoding("expected 64-char hex scalar in Mode 1 receipt"));
            }
            let nibble = |b: u8| -> Result<u8, ClientError> {
                match b {
                    b'0'..=b'9' => Ok(b - b'0'),
                    b'a'..=b'f' => Ok(b - b'a' + 10),
                    b'A'..=b'F' => Ok(b - b'A' + 10),
                    _ => Err(ClientError::InvalidEncoding("invalid hex scalar in Mode 1 receipt")),
                }
            };
            let raw = s.as_bytes();
            let mut arr = [0u8; 32];
            for i in 0..32 {
                arr[i] = (nibble(raw[i * 2])? << 4) | nibble(raw[i * 2 + 1])?;
            }
            Ok(arr)
        };
        let mint_vec = bs58::decode(wire.mint.trim())
            .into_vec()
            .map_err(|_| ClientError::InvalidEncoding("invalid base58 mint in Mode 1 receipt"))?;
        let mint: [u8; 32] = mint_vec
            .try_into()
            .map_err(|_| ClientError::InvalidEncoding("mint must decode to 32 bytes in Mode 1 receipt"))?;
        let proof = Self {
            recipient_spend_pk: parse_hex32(&wire.recipient_spend_pk_hex)?,
            mint,
            amount: parse_u64_strict(&wire.amount)?,
            tweak: parse_hex32(&wire.tweak_hex)?,
            effective_blinding: parse_hex32(&wire.effective_blinding_hex)?,
            stealth_owner: parse_hex32(&wire.stealth_owner_hex)?,
            commitment: parse_hex32(&wire.commitment_hex)?,
            bundle_index: parse_u64_strict(&wire.bundle_index)?,
            slot_in_bundle: wire.slot_in_bundle,
        };
        if !proof.verify_field_consistency() {
            return Err(ClientError::InvalidEncoding(
                "Mode 1 receipt failed cryptographic field consistency",
            ));
        }
        Ok((wire.pool_id, proof))
    }
}

// =============================================================================
// Payment ID Codecs (14-byte structured memo field)
// =============================================================================

pub fn is_zero_payment_id(payment_id: &[u8; MEMO_PAYMENT_ID_LEN]) -> bool {
    payment_id.iter().all(|&b| b == 0)
}

pub fn encode_payment_id_utf8(text: &str) -> Result<[u8; MEMO_PAYMENT_ID_LEN], ClientError> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > MEMO_PAYMENT_ID_LEN || bytes.contains(&0) {
        return Err(ClientError::InvalidEncoding(
            "UTF-8 payment_id must be 1..=14 bytes with no NUL bytes",
        ));
    }
    let mut out = [0u8; MEMO_PAYMENT_ID_LEN];
    out[..bytes.len()].copy_from_slice(bytes);
    Ok(out)
}

pub fn encode_payment_id_hex(hex_str: &str) -> Result<[u8; MEMO_PAYMENT_ID_LEN], ClientError> {
    let s = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    if !s.is_ascii()
        || s.is_empty()
        || s.len() > MEMO_PAYMENT_ID_LEN * 2
        || !s.len().is_multiple_of(2)
        || !s.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(ClientError::InvalidEncoding("invalid hex payment_id"));
    }
    let mut out = [0u8; MEMO_PAYMENT_ID_LEN];
    for i in 0..(s.len() / 2) {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| ClientError::InvalidEncoding("invalid hex digit in payment_id"))?;
    }
    if is_zero_payment_id(&out) {
        return Err(ClientError::InvalidEncoding("payment_id must not be all-zero"));
    }
    Ok(out)
}

pub fn decode_payment_id_utf8(payment_id: &[u8; MEMO_PAYMENT_ID_LEN]) -> Option<String> {
    let len = payment_id
        .iter()
        .rposition(|&b| b != 0)
        .map(|i| i + 1)
        .unwrap_or(0);
    if len == 0 {
        return None;
    }
    if payment_id[..len].contains(&0) {
        return None;
    }
    core::str::from_utf8(&payment_id[..len])
        .ok()
        .map(|s| s.to_string())
}

pub fn encode_payment_id(input: &str) -> Result<[u8; MEMO_PAYMENT_ID_LEN], ClientError> {
    if input.starts_with("0x") {
        encode_payment_id_hex(input)
    } else {
        encode_payment_id_utf8(input)
    }
}

pub fn format_payment_id(payment_id: &[u8; MEMO_PAYMENT_ID_LEN]) -> Option<String> {
    if is_zero_payment_id(payment_id) {
        return None;
    }
    if let Some(s) = decode_payment_id_utf8(payment_id) {
        if !s.is_empty()
            && s.chars().all(|c| !c.is_control() && c != '\u{FEFF}')
            && !s.starts_with("0x")
            && encode_payment_id(&s).ok().as_ref() == Some(payment_id)
        {
            return Some(s);
        }
    }
    let mut hex = String::with_capacity(2 + MEMO_PAYMENT_ID_LEN * 2);
    hex.push_str("0x");
    for b in payment_id {
        hex.push_str(&format!("{b:02x}"));
    }
    Some(hex)
}

// =============================================================================
// PQ Hybrid X-Wing (3rd-party) & PQ Symmetric `nk`-Keyed (Self) Note Memos
// =============================================================================

/// Result of encrypting a 3rd-party PQ X-Wing note memo.
#[derive(Clone)]
pub struct EncryptedXWingMemo {
    pub memo_entry: [u8; MEMO_ENTRY_WIRE_LEN],
    pub kem_ct: [u8; XWING_CT_LEN],
    pub stealth_owner: [u8; 32],
    pub tweak: Zeroizing<[u8; 32]>,
    pub blinding: Zeroizing<[u8; 32]>,
}

/// Result of encrypting a PQ symmetric `nk`-keyed self-memo (zero KEM capsule needed!).
#[derive(Clone)]
pub struct EncryptedSelfMemo {
    pub memo_entry: [u8; MEMO_ENTRY_WIRE_LEN],
    pub stealth_owner: [u8; 32],
    pub tweak: Zeroizing<[u8; 32]>,
    pub blinding: Zeroizing<[u8; 32]>,
}

/// Prepared dynamic memo (`Deposit 0x20` or `ExecViaEscrow` dynamic output/refund).
#[derive(Clone)]
pub struct DynamicMemoPrep {
    pub dyn_memo_head: [u8; DYN_MEMO_HEAD_LEN],
    pub dyn_mask_72: Zeroizing<[u8; MEMO_CT_LEN]>,
    pub memo_input_106: [u8; MEMO_ENTRY_WIRE_LEN],
    pub kem_ct: Option<[u8; XWING_CT_LEN]>,
    pub stealth_owner: [u8; 32],
    pub user_pre: [u8; 32],
    pub tweak: Zeroizing<[u8; 32]>,
    pub blinding: Zeroizing<[u8; 32]>,
}

/// Decrypted note memo plaintext + derived stealth secrets.
#[derive(Clone, PartialEq, Eq)]
pub struct DecryptedMemo {
    pub amount: u64,
    pub mint: [u8; 32],
    pub payment_id: [u8; MEMO_PAYMENT_ID_LEN],
    pub tweak: [u8; 32],
    pub blinding: [u8; 32],
    pub stealth_owner: [u8; 32],
    pub is_dynamic: bool,
    pub is_refund: bool,
    pub is_self_memo: bool,
}

impl Drop for DecryptedMemo {
    fn drop(&mut self) {
        self.tweak.zeroize();
        self.blinding.zeroize();
    }
}

impl core::fmt::Debug for DecryptedMemo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DecryptedMemo")
            .field("amount", &self.amount)
            .field("mint", &self.mint)
            .field("is_dynamic", &self.is_dynamic)
            .field("is_refund", &self.is_refund)
            .field("is_self_memo", &self.is_self_memo)
            .finish()
    }
}

#[allow(clippy::type_complexity)]
fn encrypt_memo_from_shared(
    recipient_spend_pk: &[u8; 32],
    epk: &[u8; 32],
    shared: &[u8; 32],
    amount: u64,
    mint: &[u8; 32],
    payment_id: &[u8; MEMO_PAYMENT_ID_LEN],
) -> Result<([u8; MEMO_ENTRY_WIRE_LEN], [u8; 32], Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), ClientError>
{
    let spk = fr_from_be_bytes_strict(recipient_spend_pk).ok_or(ClientError::InvalidFieldElement)?;
    let vt = derive_view_tag(shared);
    let (key, nonce_bytes) = derive_memo_key_nonce(shared);
    let (tweak, blinding) = derive_standard_tweak_blinding(shared);
    let tw_fr = fr_from_be_bytes_strict(&tweak).ok_or(ClientError::InvalidFieldElement)?;
    let stealth = fr_to_be_bytes(&derive_stealth_owner(spk, tw_fr));

    let mut plain = Zeroizing::new([0u8; MEMO_PLAINTEXT_LEN]);
    plain[0] = MEMO_VERSION_V2;
    plain[1..9].copy_from_slice(&amount.to_le_bytes());
    plain[9..41].copy_from_slice(mint);
    plain[41..55].copy_from_slice(payment_id);
    plain[55] = 0;

    let mut aad = [0u8; DYN_MEMO_HEAD_LEN];
    aad[0..2].copy_from_slice(&vt);
    aad[2..34].copy_from_slice(epk);

    let cipher = ChaCha20Poly1305::new((&*key).into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &*plain,
                aad: &aad,
            },
        )
        .map_err(|_| ClientError::Crypto("aead encrypt failed"))?;
    debug_assert_eq!(ct.len(), MEMO_CT_LEN);

    let mut entry = [0u8; MEMO_ENTRY_WIRE_LEN];
    entry[0..DYN_MEMO_HEAD_LEN].copy_from_slice(&aad);
    entry[DYN_MEMO_HEAD_LEN..MEMO_ENTRY_WIRE_LEN].copy_from_slice(&ct);
    Ok((entry, stealth, tweak, blinding))
}

/// Encrypt a 3rd-party PQ hybrid X-Wing note memo (deterministic `eseed[64]` variant for vectors).
pub fn encrypt_note_memo_derand(
    recipient: &AudrenFullAddress,
    amount: u64,
    mint: &[u8; 32],
    payment_id: &[u8; MEMO_PAYMENT_ID_LEN],
    eseed: &[u8; 64],
) -> Result<EncryptedXWingMemo, ClientError> {
    recipient.validate()?;
    let (ss, kem_ct) = xwing_encapsulate_derand(&recipient.xwing_pk, eseed)?;
    let kem_id = compute_kem_id(&kem_ct);
    let shared = derive_xwing_note_shared(&ss, &kem_id)?;
    let (memo_entry, stealth_owner, tweak, blinding) =
        encrypt_memo_from_shared(&recipient.spend_pk, &kem_id, &shared, amount, mint, payment_id)?;
    Ok(EncryptedXWingMemo {
        memo_entry,
        kem_ct,
        stealth_owner,
        tweak,
        blinding,
    })
}

/// Encrypt a 3rd-party PQ hybrid X-Wing note memo using `rng`.
pub fn encrypt_note_memo_with_payment_id<R: RngCore + CryptoRng>(
    recipient: &AudrenFullAddress,
    amount: u64,
    mint: &[u8; 32],
    payment_id: &[u8; MEMO_PAYMENT_ID_LEN],
    rng: &mut R,
) -> Result<EncryptedXWingMemo, ClientError> {
    let mut eseed = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut *eseed);
    encrypt_note_memo_derand(recipient, amount, mint, payment_id, &eseed)
}

/// Encrypt a PQ symmetric `nk`-keyed self-memo (`0 B` KEM overhead, zero X-Wing capsule!).
pub fn encrypt_self_note_memo_with_payment_id<R: RngCore + CryptoRng>(
    fvk: &FullViewingKey,
    amount: u64,
    mint: &[u8; 32],
    payment_id: &[u8; MEMO_PAYMENT_ID_LEN],
    rng: &mut R,
) -> Result<EncryptedSelfMemo, ClientError> {
    let self_key = fvk.self_memo_key()?;
    let mut epk = [0u8; 32];
    loop {
        rng.fill_bytes(&mut epk);
        if epk != [0u8; 32] {
            break;
        }
    }
    let shared = derive_self_shared(&self_key, &epk);
    let (memo_entry, stealth_owner, tweak, blinding) =
        encrypt_memo_from_shared(&fvk.spend_pk, &epk, &shared, amount, mint, payment_id)?;
    Ok(EncryptedSelfMemo {
        memo_entry,
        stealth_owner,
        tweak,
        blinding,
    })
}

/// Encrypt a real self-change output to the sender's OWN `AudrenFullAddress` (using their own
/// X-Wing public key) when a privacy-maximalist sender wants a 2-capsule constant-shape `Transact`
/// (1 recipient X-Wing capsule + 1 self-change X-Wing capsule) while keeping self-change 100%
/// seed-recoverable via the sender's `FullViewingKey`.
pub fn encrypt_self_change_with_xwing_padding<R: RngCore + CryptoRng>(
    sender_address: &AudrenFullAddress,
    amount: u64,
    mint: &[u8; 32],
    payment_id: &[u8; MEMO_PAYMENT_ID_LEN],
    rng: &mut R,
) -> Result<EncryptedXWingMemo, ClientError> {
    encrypt_note_memo_with_payment_id(sender_address, amount, mint, payment_id, rng)
}

/// Prepare a dynamic note memo (`Deposit 0x20` or `ExecViaEscrow` output) for a 3rd-party recipient (X-Wing).
pub fn prepare_dynamic_note_memo<R: RngCore + CryptoRng>(
    recipient: &AudrenFullAddress,
    rng: &mut R,
) -> Result<DynamicMemoPrep, ClientError> {
    recipient.validate()?;
    let (ss, kem_ct) = xwing_encapsulate_with_rng(&recipient.xwing_pk, rng)?;
    let kem_id = compute_kem_id(&kem_ct);
    let shared = derive_xwing_note_shared(&ss, &kem_id)?;
    let vt = derive_view_tag(&shared);
    let (tweak, blinding, dyn_mask_72) = derive_dynamic_params(&shared, &kem_id)?;
    let spk = fr_from_be_bytes_strict(&recipient.spend_pk).ok_or(ClientError::InvalidFieldElement)?;
    let tw_fr = fr_from_be_bytes_strict(&tweak).ok_or(ClientError::InvalidFieldElement)?;
    let bl_fr = fr_from_be_bytes_strict(&blinding).ok_or(ClientError::InvalidFieldElement)?;
    let st_fr = derive_stealth_owner(spk, tw_fr);
    let stealth_owner = fr_to_be_bytes(&st_fr);
    let user_pre = fr_to_be_bytes(&compute_deposit_user_pre(st_fr, bl_fr));

    let mut dyn_memo_head = [0u8; DYN_MEMO_HEAD_LEN];
    dyn_memo_head[0..2].copy_from_slice(&vt);
    dyn_memo_head[2..34].copy_from_slice(&kem_id);
    let mut memo_input_106 = [0u8; MEMO_ENTRY_WIRE_LEN];
    memo_input_106[0..DYN_MEMO_HEAD_LEN].copy_from_slice(&dyn_memo_head);
    memo_input_106[DYN_MEMO_HEAD_LEN..MEMO_ENTRY_WIRE_LEN].copy_from_slice(&*dyn_mask_72);

    Ok(DynamicMemoPrep {
        dyn_memo_head,
        dyn_mask_72,
        memo_input_106,
        kem_ct: Some(kem_ct),
        stealth_owner,
        user_pre,
        tweak,
        blinding,
    })
}

/// Prepare a PQ symmetric `nk`-keyed dynamic self-memo (for self-Deposit `0x20` or self-ExecViaEscrow; `0 B` KEM!).
pub fn prepare_dynamic_self_note_memo<R: RngCore + CryptoRng>(
    fvk: &FullViewingKey,
    rng: &mut R,
) -> Result<DynamicMemoPrep, ClientError> {
    let self_key = fvk.self_memo_key()?;
    let mut epk = [0u8; 32];
    loop {
        rng.fill_bytes(&mut epk);
        if epk != [0u8; 32] {
            break;
        }
    }
    let shared = derive_self_shared(&self_key, &epk);
    let vt = derive_view_tag(&shared);
    let (tweak, blinding, dyn_mask_72) = derive_dynamic_params(&shared, &epk)?;
    let spk = fr_from_be_bytes_strict(&fvk.spend_pk).ok_or(ClientError::InvalidFieldElement)?;
    let tw_fr = fr_from_be_bytes_strict(&tweak).ok_or(ClientError::InvalidFieldElement)?;
    let bl_fr = fr_from_be_bytes_strict(&blinding).ok_or(ClientError::InvalidFieldElement)?;
    let st_fr = derive_stealth_owner(spk, tw_fr);
    let stealth_owner = fr_to_be_bytes(&st_fr);
    let user_pre = fr_to_be_bytes(&compute_deposit_user_pre(st_fr, bl_fr));

    let mut dyn_memo_head = [0u8; DYN_MEMO_HEAD_LEN];
    dyn_memo_head[0..2].copy_from_slice(&vt);
    dyn_memo_head[2..34].copy_from_slice(&epk);
    let mut memo_input_106 = [0u8; MEMO_ENTRY_WIRE_LEN];
    memo_input_106[0..DYN_MEMO_HEAD_LEN].copy_from_slice(&dyn_memo_head);
    memo_input_106[DYN_MEMO_HEAD_LEN..MEMO_ENTRY_WIRE_LEN].copy_from_slice(&*dyn_mask_72);

    Ok(DynamicMemoPrep {
        dyn_memo_head,
        dyn_mask_72,
        memo_input_106,
        kem_ct: None,
        stealth_owner,
        user_pre,
        tweak,
        blinding,
    })
}

/// Fast 2-byte view-tag check for PQ symmetric self-memos (`kem_ct == None`).
pub fn check_self_memo_view_tag(
    fvk: &FullViewingKey,
    view_tag: [u8; 2],
    epk: &[u8; 32],
) -> bool {
    let Ok(self_key) = fvk.self_memo_key() else {
        return false;
    };
    let shared = derive_self_shared(&self_key, epk);
    derive_view_tag(&shared) == view_tag
}

/// Attempt to decrypt a `106 B` SoA memo entry (either 3rd-party X-Wing when `kem_ct` is `Some`,
/// or PQ symmetric `nk`-keyed self-memo when `kem_ct` is `None`), handling standard AEAD memos,
/// dynamic `AUDQDYN1` memos, and `ExecViaEscrow` `AUDQRFD1` lossless refund memos.
pub fn try_decrypt_memo_entry(
    fvk: &FullViewingKey,
    memo_entry: &[u8; MEMO_ENTRY_WIRE_LEN],
    kem_ct: Option<&[u8; XWING_CT_LEN]>,
    is_dynamic: bool,
    is_refund: bool,
) -> Option<DecryptedMemo> {
    let vt = [memo_entry[0], memo_entry[1]];
    let epk: [u8; 32] = memo_entry[2..34].try_into().ok()?;
    let ct: [u8; MEMO_CT_LEN] = memo_entry[34..106].try_into().ok()?;

    let (shared, is_self_memo) = if let Some(kct) = kem_ct {
        if compute_kem_id(kct) != epk {
            return None;
        }
        let ss = xwing_decapsulate(&fvk.xwing_seed, kct);
        (derive_xwing_note_shared(&ss, &epk).ok()?, false)
    } else {
        let self_key = fvk.self_memo_key().ok()?;
        (derive_self_shared(&self_key, &epk), true)
    };

    if derive_view_tag(&shared) != vt {
        return None;
    }

    let spk = fr_from_be_bytes_strict(&fvk.spend_pk)?;

    if is_dynamic {
        let (tweak, raw_blinding, dyn_mask_72) = derive_dynamic_params(&shared, &epk).ok()?;
        let effective_mask = if is_refund {
            derive_refund_mask_72(&dyn_mask_72)
        } else {
            *dyn_mask_72
        };
        let mut plain = [0u8; MEMO_CT_LEN];
        for i in 0..MEMO_CT_LEN {
            plain[i] = ct[i] ^ effective_mask[i];
        }
        let expected_magic = if is_refund {
            DYN_REFUND_MAGIC
        } else {
            DYN_MEMO_MAGIC
        };
        if plain[0..8] != expected_magic || plain[48..72].iter().any(|&b| b != 0) {
            return None;
        }
        let amount = u64::from_le_bytes(plain[8..16].try_into().ok()?);
        let mut mint = [0u8; 32];
        mint.copy_from_slice(&plain[16..48]);
        let blinding = if is_refund {
            derive_refund_blinding(&raw_blinding)
        } else {
            *raw_blinding
        };
        let tw_fr = fr_from_be_bytes_strict(&tweak)?;
        let stealth_owner = fr_to_be_bytes(&derive_stealth_owner(spk, tw_fr));
        return Some(DecryptedMemo {
            amount,
            mint,
            payment_id: [0u8; MEMO_PAYMENT_ID_LEN],
            tweak: *tweak,
            blinding,
            stealth_owner,
            is_dynamic: true,
            is_refund,
            is_self_memo,
        });
    }

    let (key, nonce_bytes) = derive_memo_key_nonce(&shared);
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ct,
                aad: &memo_entry[0..DYN_MEMO_HEAD_LEN],
            },
        )
        .ok()?;
    if plain.len() != MEMO_PLAINTEXT_LEN || plain[0] != MEMO_VERSION_V2 || plain[55] != 0 {
        return None;
    }
    let amount = u64::from_le_bytes(plain[1..9].try_into().ok()?);
    let mut mint = [0u8; 32];
    mint.copy_from_slice(&plain[9..41]);
    let mut payment_id = [0u8; MEMO_PAYMENT_ID_LEN];
    payment_id.copy_from_slice(&plain[41..55]);
    let (tweak, blinding) = derive_standard_tweak_blinding(&shared);
    let tw_fr = fr_from_be_bytes_strict(&tweak)?;
    let stealth_owner = fr_to_be_bytes(&derive_stealth_owner(spk, tw_fr));

    Some(DecryptedMemo {
        amount,
        mint,
        payment_id,
        tweak: *tweak,
        blinding: *blinding,
        stealth_owner,
        is_dynamic: false,
        is_refund: false,
        is_self_memo,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn v2_keys_dual_bech32m_uris_xwing_and_self_memos_roundtrip() {
        let mut rng = StdRng::from_seed([0x33u8; 32]);
        let alice = AudrenKeys::from_seed(&[0x11u8; 32]).unwrap();
        let bob = AudrenKeys::from_seed(&[0x22u8; 32]).unwrap();

        let short_s = bob.address().encode().unwrap();
        let full_s = bob.full_address().encode().unwrap();
        assert!(short_s.starts_with("aud1"));
        assert!(full_s.starts_with("audpq1"));
        assert!(is_valid_audren_address(&short_s));
        assert!(is_valid_audren_address(&full_s));
        assert_eq!(AudrenAddress::decode(&short_s).unwrap(), bob.address());
        assert_eq!(AudrenFullAddress::decode(&full_s).unwrap(), bob.full_address());

        // Payment URI works with both compact aud1... and full audpq1...
        let uri = build_audren_payment_uri(&AudrenPaymentUriParams {
            address: full_s.clone(),
            amount: Some(500_000),
            mint: None,
            memo: Some("inv-42".to_string()),
        })
        .unwrap();
        let parsed = parse_audren_payment_uri(&uri).unwrap();
        assert_eq!(parsed.amount, Some(500_000));
        assert_eq!(parsed.xwing_pk, Some(bob.xwing_pk));
        assert_eq!(parsed.memo.as_deref(), Some("inv-42"));
        // Strict URI & paymentId parity checks (BOM, >4096 raw length, signed hex, empty/zero memo)
        assert!(parse_audren_payment_uri(&format!("\u{FEFF}{uri}")).is_err());
        assert!(parse_audren_payment_uri(&format!("{}{uri}", " ".repeat(4_100))).is_err());
        assert!(parse_audren_payment_uri(&format!("audren:{short_s}?memo=")).is_err());
        assert!(parse_audren_payment_uri(&format!("audren:{short_s}?memo=0x00")).is_err());
        assert!(parse_audren_payment_uri(&format!("audren:{short_s}?memo=0x%2Bf")).is_err());

        // 3rd-party X-Wing memo roundtrip
        let pid = encode_payment_id("inv-42").unwrap();
        let enc = encrypt_note_memo_with_payment_id(
            &bob.full_address(),
            500_000,
            &audren_core::WSOL_MINT,
            &pid,
            &mut rng,
        )
        .unwrap();
        let dec = try_decrypt_memo_entry(&bob.full_viewing_key(), &enc.memo_entry, Some(&enc.kem_ct), false, false)
            .expect("bob decrypts X-Wing memo");
        assert_eq!(dec.amount, 500_000);
        assert_eq!(dec.stealth_owner, enc.stealth_owner);
        assert!(!dec.is_self_memo);
        assert!(try_decrypt_memo_entry(&alice.full_viewing_key(), &enc.memo_entry, Some(&enc.kem_ct), false, false).is_none());

        // PQ symmetric self-memo roundtrip (zero KEM capsule!)
        let self_enc = encrypt_self_note_memo_with_payment_id(
            &alice.full_viewing_key(),
            1_234_567,
            &audren_core::WSOL_MINT,
            &[0u8; MEMO_PAYMENT_ID_LEN],
            &mut rng,
        )
        .unwrap();
        let self_dec = try_decrypt_memo_entry(&alice.full_viewing_key(), &self_enc.memo_entry, None, false, false)
            .expect("alice decrypts PQ symmetric self-memo");
        assert_eq!(self_dec.amount, 1_234_567);
        assert!(self_dec.is_self_memo);
        assert!(try_decrypt_memo_entry(&bob.full_viewing_key(), &self_enc.memo_entry, None, false, false).is_none());
    }
}
