//! Audren Portable Bearer Note Capability (`audren-bearer/v1`, Bech32m `audb1...`).
//!
//! Protocol-neutral, zero-on-chain-change shielded bearer primitive built on frozen Audren `v1.7.0`:
//! - **100% hash-based / post-quantum symmetric confidentiality:** `secret` (32 B / 256-bit
//!   entropy -> 128-bit Grover security) derives domain-separated ephemeral keys via HKDF-SHA256
//!   and encrypts the on-chain `106 B` `MemoPage` entry strictly with `nk`-keyed symmetric
//!   ChaCha20-Poly1305 (`encrypt_self_note_memo_with_payment_id` or `prepare_dynamic_self_note_memo`
//!   for Token-2022 transfer-fee deposits) — zero X25519 ECDH HNDL exposure.
//! - **Compact BIP-350 Bech32m (`audb1...`):** `version(1=0x01) || flags(1) || pool_id(uvarint) ||
//!   lane_id(1) || leaf_index(uvarint) || secret(32)` -> `37..=46 B` raw (`71..=85` chars, always
//!   within BIP-350's 90-char strong 4-error BCH detection bound; distinct `audb` HRP prevents
//!   accidental cross-pasting with `aud1...` addresses).
//! - **Strict `#fragment`-only URI transport:** Rejects bearer secrets in `?query` or `/path`
//!   segments to eliminate HTTP log, `Referer`, and messaging unfurl-bot theft.
//! - **Deterministic HRW decoy-padded inspection:** Plans lexicographically sorted batches for
//!   `[SubtreePage, MemoPage, ...decoys]` and `[NullifierPDA, ...decoy_nf_pdas]` keyed on
//!   `derive_decoy_key(nk)` to prevent RPC metadata & set-intersection leaks.
//! - **Exact `NullifierPDA` spent semantics:** On Audren `v1.7.0`, spent `NullifierPDA` sentinels
//!   are `0 B` accounts owned by `AUDREN_PROGRAM_ID`. Callers MUST filter by `owner == program_id`
//!   (mapping 1-lamport SystemProgram dust to `false` / unspent and `owner == program_id` to `true`
//!   / spent).
//! - **Privacy boundaries (honest threat model):** Because the sender knows `secret` (and thus
//!   `NullifierPDA`), claiming directly to a public Solana address (`Transact(PUBLIC)`) reveals
//!   the public destination and amount to the sender and any party who saw `secret` or
//!   `NullifierPDA`. Claiming into a shielded `aud1...` vault (`Transact(PRIVATE)`) preserves
//!   forward privacy.

use std::collections::BTreeSet;

use ark_bn254::Fr;
use audren_circuits::{
    note::{compute_note_commitment, compute_real_nullifier, derive_asset_id, derive_stealth_owner},
    poseidon::fr_to_be_bytes,
};
use audren_core::{
    layout::{
        DYN_MEMO_HEAD_LEN, MAX_LEAVES_PER_LANE, MEMO_CT_LEN, MEMO_ENTRY_WIRE_LEN, MEMO_MAGIC,
        MEMO_NOTES_PER_PAGE, MEMO_PAGE_LEN, MEMO_PAYMENT_ID_LEN, MM_OFF_CIPHERTEXTS, MM_OFF_COUNT,
        MM_OFF_EPHEMERAL_PKS, MM_OFF_LANE_ID, MM_OFF_PAGE_SEQ, MM_OFF_POOL_ID, MM_OFF_VIEW_TAGS,
        SB_OFF_COUNT, SB_OFF_LANE_ID, SB_OFF_LEAVES, SB_OFF_PAGE_SEQ, SB_OFF_POOL_ID,
        SUBTREE_LEAVES, SUBTREE_MAGIC, SUBTREE_PAGE_LEN, read_32, read_u16, read_u32, read_u64,
    },
    AUDREN_PROGRAM_ID, DEFAULT_INITIAL_LANES, NUM_LANES, mask_to_fr_be,
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use solana_address::Address;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    ClientError,
    keys::{
        AudrenKeys, BECH32_CHARSET, bech32_char_value, bech32m_create_checksum,
        bech32m_verify_checksum, convert_bits, derive_decoy_key,
        encrypt_self_note_memo_with_payment_id, format_payment_id, is_zero_payment_id,
        prepare_dynamic_self_note_memo, try_decrypt_and_verify_self_memo_entry,
    },
    pda::{derive_memo_pda, derive_nullifier_pda, derive_subtree_pda},
    store::OwnedNote,
};

pub const BEARER_SCHEMA: &str = "audren-bearer/v1";
pub const BEARER_VERSION_V1: u8 = 0x01;
pub const BEARER_HRP: &str = "audb";
pub const BEARER_MAX_BECH32M_LEN: usize = 90;

pub const BEARER_NETWORK_MAINNET: u8 = 0;
pub const BEARER_NETWORK_DEVNET: u8 = 1;
pub const BEARER_NETWORK_CUSTOM: u8 = 2;

pub const HKDF_SALT_BEARER_BRANCH: &[u8] = b"audren/v1/bearer_branch";
pub const HKDF_SALT_BEARER_NOTE: &[u8] = b"audren/v1/bearer_note";
pub const HKDF_INFO_BEARER_EPHEMERAL_SEED: &[u8] = b"audren/v1/ephemeral_seed";
pub const KDF_DOMAIN_BEARER_PAGE_DECOY: &[u8] = b"audren/v1/bearer_page_decoy";
pub const KDF_DOMAIN_BEARER_NF_DECOY: &[u8] = b"audren/v1/bearer_nf_decoy";

pub const DEFAULT_BEARER_INSPECT_DECOY_NULLIFIERS: usize = 15;
pub const MAX_BEARER_INSPECT_DECOY_NULLIFIERS: usize = 63;
const MAX_BEARER_PAGE_DECOY_WINDOW: u64 = 1_024;
const BEARER_HISTORICAL_PAGE_DECOYS: usize = 3;

/// Canonical cluster network selector stored in `audb1...` `flags` bits `0..=1`.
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
            _ => Err(ClientError::InvalidEncoding(
                "unsupported audb1 bearer network flag",
            )),
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Live on-chain spend status of a verified bearer note.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BearerNoteStatus {
    Unclaimed,
    /// Spent either by a recipient claim or a sender reclaim (intentionally indistinguishable on-chain).
    Spent,
}

/// Decoded `audb1...` portable bearer note capability. Zeroizes `secret` on drop and redacts it in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct DecodedBearerNote {
    /// Canonical lowercase `audb1...` string.
    pub token: String,
    pub version: u8,
    pub network: BearerNetwork,
    pub pool_id: u32,
    pub lane_id: u8,
    pub leaf_index: u64,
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
            .field("lane_id", &self.lane_id)
            .field("leaf_index", &self.leaf_index)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Parameters for encoding a canonical `audb1...` portable bearer note capability.
#[derive(Clone)]
pub struct EncodeBearerNoteParams {
    pub network: BearerNetwork,
    pub pool_id: u32,
    pub lane_id: u8,
    pub leaf_index: u64,
    pub secret: [u8; 32],
}

impl Drop for EncodeBearerNoteParams {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl core::fmt::Debug for EncodeBearerNoteParams {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EncodeBearerNoteParams")
            .field("network", &self.network)
            .field("pool_id", &self.pool_id)
            .field("lane_id", &self.lane_id)
            .field("leaf_index", &self.leaf_index)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Prepared static PQ symmetric bearer note ready for `Deposit` (`Tag 3`) or `Transact` (`Tag 5`).
#[derive(Clone)]
pub struct PreparedBearerNote {
    pub stealth_owner: Fr,
    pub tweak: Fr,
    pub blinding: Fr,
    pub commitment: Fr,
    pub memo_106: [u8; MEMO_ENTRY_WIRE_LEN],
    pub amount: u64,
    pub mint: [u8; 32],
    pub payment_id: [u8; MEMO_PAYMENT_ID_LEN],
}

impl Drop for PreparedBearerNote {
    fn drop(&mut self) {
        self.tweak.zeroize();
        self.blinding.zeroize();
    }
}

impl core::fmt::Debug for PreparedBearerNote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedBearerNote")
            .field("stealth_owner", &bs58::encode(fr_to_be_bytes(&self.stealth_owner)).into_string())
            .field("tweak", &"<redacted>")
            .field("blinding", &"<redacted>")
            .field("commitment", &bs58::encode(fr_to_be_bytes(&self.commitment)).into_string())
            .field("amount", &self.amount)
            .field("mint", &bs58::encode(self.mint).into_string())
            .finish()
    }
}

/// Prepared dynamic PQ symmetric bearer deposit ready for `Deposit` (`Tag 3`) with
/// `DEPOSIT_FLAG_DYNAMIC_MEMO` (`0x20`, safe for Token-2022 `TransferFeeConfig` mints).
#[derive(Clone)]
pub struct PreparedDynamicBearerDeposit {
    pub stealth_owner: Fr,
    pub tweak: Fr,
    pub blinding: Fr,
    pub dyn_memo_head_34: [u8; DYN_MEMO_HEAD_LEN],
    pub dyn_mask_72: [u8; MEMO_CT_LEN],
    pub dynamic_memo_input_106: [u8; MEMO_ENTRY_WIRE_LEN],
}

impl Drop for PreparedDynamicBearerDeposit {
    fn drop(&mut self) {
        self.tweak.zeroize();
        self.blinding.zeroize();
        self.dyn_mask_72.zeroize();
        self.dynamic_memo_input_106.zeroize();
    }
}

impl core::fmt::Debug for PreparedDynamicBearerDeposit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedDynamicBearerDeposit")
            .field("stealth_owner", &bs58::encode(fr_to_be_bytes(&self.stealth_owner)).into_string())
            .field("tweak", &"<redacted>")
            .field("blinding", &"<redacted>")
            .field("dyn_memo_head_34", &self.dyn_memo_head_34.len())
            .field("dyn_mask_72", &"<redacted>")
            .field("dynamic_memo_input_106", &"<redacted>")
            .finish()
    }
}

/// Cryptographically verified on-chain bearer note recovered by `verify_bearer_note_from_accounts`.
/// Zeroizes `tweak` and `blinding` on drop and redacts them in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct InspectedBearerNote {
    pub status: BearerNoteStatus,
    pub network: BearerNetwork,
    pub pool_id: u32,
    pub lane_id: u8,
    pub leaf_index: u64,
    pub global_leaf_index: u64,
    pub mint: [u8; 32],
    pub mint_b58: String,
    pub amount: u64,
    pub payment_id: [u8; MEMO_PAYMENT_ID_LEN],
    pub payment_id_display: Option<String>,
    pub is_dynamic: bool,
    pub stealth_owner: [u8; 32],
    pub commitment: [u8; 32],
    pub nullifier: [u8; 32],
    pub nullifier_pda: Address,
    pub tweak: Fr,
    pub blinding: Fr,
}

impl Drop for InspectedBearerNote {
    fn drop(&mut self) {
        self.tweak.zeroize();
        self.blinding.zeroize();
    }
}

impl core::fmt::Debug for InspectedBearerNote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InspectedBearerNote")
            .field("status", &self.status)
            .field("network", &self.network)
            .field("pool_id", &self.pool_id)
            .field("lane_id", &self.lane_id)
            .field("leaf_index", &self.leaf_index)
            .field("mint_b58", &self.mint_b58)
            .field("amount", &self.amount)
            .field("payment_id_display", &self.payment_id_display)
            .field("is_dynamic", &self.is_dynamic)
            .field("nullifier_pda", &self.nullifier_pda.to_string())
            .field("tweak", &"<redacted>")
            .field("blinding", &"<redacted>")
            .finish()
    }
}

impl InspectedBearerNote {
    /// Convert a verified bearer note directly into a standard `OwnedNote` ready for
    /// `reconstruct_witness` / `JoinSplit4AryCircuit` (`omit_nf1 = true`) / `ExecViaEscrow`.
    pub fn to_owned_note(&self) -> OwnedNote {
        OwnedNote {
            pool_id: self.pool_id,
            lane_id: self.lane_id,
            leaf_index: self.leaf_index,
            global_leaf_index: self.global_leaf_index,
            mint: self.mint,
            amount: self.amount,
            tweak: fr_to_be_bytes(&self.tweak),
            blinding: fr_to_be_bytes(&self.blinding),
            stealth_owner: self.stealth_owner,
            commitment: self.commitment,
            nullifier: self.nullifier,
            payment_id: self.payment_id,
            is_dynamic: self.is_dynamic,
            spent: self.status == BearerNoteStatus::Spent,
            frozen_intra_siblings: None,
            frozen_intra_positions: None,
        }
    }
}

/// Deterministic RPC batch plan for inspecting a bearer note's `SubtreePage` + `MemoPage`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BearerInspectPagePlan {
    pub subtree_page_seq: u64,
    pub memo_page_seq: u64,
    pub target_subtree_pda: Address,
    pub target_memo_pda: Address,
    /// Lexicographically sorted Base58 addresses for a single `getMultipleAccounts` batch.
    pub addresses: Vec<String>,
    pub target_subtree_index: usize,
    pub target_memo_index: usize,
}

/// Deterministic RPC batch plan for checking a bearer note's `NullifierPDA` spend status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BearerInspectNullifierPlan {
    pub target_nullifier_pda: Address,
    /// Lexicographically sorted Base58 addresses for a single `getMultipleAccounts` batch.
    pub addresses: Vec<String>,
    pub target_nullifier_index: usize,
}

/// Recovered bearer note coordinates found by scanning a `(SubtreePage, MemoPage)` pair with a
/// sender-derived `secret` when local `(lane_id, leaf_index)` state was lost.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredBearerLocator {
    pub lane_id: u8,
    pub leaf_index: u64,
    pub mint: [u8; 32],
    pub amount: u64,
    pub commitment: [u8; 32],
    pub nullifier: [u8; 32],
    pub payment_id: [u8; MEMO_PAYMENT_ID_LEN],
    pub is_dynamic: bool,
}

/// Deterministically derive a 32-byte bearer secret for sender recovery from a wallet's 32-byte
/// master seed via `HKDF-SHA256(ikm = master_seed, salt = "audren/v1/bearer_branch", info = u32le(index))`.
///
/// One-way HKDF guarantees handing this `secret` to a recipient reveals zero information about
/// `master_seed` or any other bearer index.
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

/// Derive domain-separated ephemeral `AudrenKeys` from a 32-byte bearer `secret`:
/// `ephemeral_seed = HKDF-SHA256(ikm = secret, salt = "audren/v1/bearer_note", info = "audren/v1/ephemeral_seed")`,
/// then `AudrenKeys::from_seed(&ephemeral_seed)`.
pub fn derive_bearer_keys(secret: &[u8; 32]) -> Result<AudrenKeys, ClientError> {
    if *secret == [0u8; 32] {
        return Err(ClientError::Crypto("bearer secret must be non-zero"));
    }
    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT_BEARER_NOTE), secret);
    let mut eph_seed = Zeroizing::new([0u8; 32]);
    hk.expand(HKDF_INFO_BEARER_EPHEMERAL_SEED, &mut *eph_seed)
        .map_err(|_| ClientError::Crypto("hkdf expand bearer ephemeral_seed failed"))?;
    Ok(AudrenKeys::from_seed(&eph_seed))
}

/// Prepare a static post-quantum symmetric bearer note (`nk`-keyed ChaCha20-Poly1305 `106 B` memo)
/// ready for `Deposit` (`Tag 3`) or `Transact` (`Tag 5`, `cm0`).
pub fn prepare_bearer_note(
    secret: &[u8; 32],
    rand_32: [u8; 32],
    amount: u64,
    mint_32: &[u8; 32],
    payment_id: [u8; MEMO_PAYMENT_ID_LEN],
) -> Result<PreparedBearerNote, ClientError> {
    if amount == 0 {
        return Err(ClientError::InvalidProofInput(
            "bearer note amount must be > 0",
        ));
    }
    let keys = derive_bearer_keys(secret)?;
    let nk_be = Zeroizing::new(fr_to_be_bytes(&keys.nk));
    let (tweak, blinding, memo_106) =
        encrypt_self_note_memo_with_payment_id(&nk_be, rand_32, amount, mint_32, payment_id)?;
    let stealth_owner = derive_stealth_owner(keys.spend_pk, tweak);
    let asset_id = derive_asset_id(mint_32);
    let commitment = compute_note_commitment(stealth_owner, asset_id, amount, blinding);
    Ok(PreparedBearerNote {
        stealth_owner,
        tweak,
        blinding,
        commitment,
        memo_106,
        amount,
        mint: *mint_32,
        payment_id,
    })
}

/// Prepare a dynamic post-quantum symmetric bearer deposit (`AUD1DYN1` XOR-masked `106 B` memo)
/// for `Deposit` (`Tag 3`) with `DEPOSIT_FLAG_DYNAMIC_MEMO` (`0x20`, safe for Token-2022
/// `TransferFeeConfig` mints where net deposited amount is computed on-chain).
pub fn prepare_dynamic_bearer_deposit(
    secret: &[u8; 32],
    rand_32: [u8; 32],
) -> Result<PreparedDynamicBearerDeposit, ClientError> {
    let keys = derive_bearer_keys(secret)?;
    let nk_be = Zeroizing::new(fr_to_be_bytes(&keys.nk));
    let (tweak, blinding, dyn_memo_head_34, dyn_mask_72) =
        prepare_dynamic_self_note_memo(&nk_be, rand_32)?;
    let stealth_owner = derive_stealth_owner(keys.spend_pk, tweak);
    let mut dynamic_memo_input_106 = [0u8; MEMO_ENTRY_WIRE_LEN];
    dynamic_memo_input_106[..DYN_MEMO_HEAD_LEN].copy_from_slice(&dyn_memo_head_34);
    dynamic_memo_input_106[DYN_MEMO_HEAD_LEN..].copy_from_slice(&dyn_mask_72);
    Ok(PreparedDynamicBearerDeposit {
        stealth_owner,
        tweak,
        blinding,
        dyn_memo_head_34,
        dyn_mask_72,
        dynamic_memo_input_106,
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
            return Err(ClientError::InvalidEncoding(
                "truncated uvarint in audb1 bearer payload",
            ));
        }
        let b = buf[*off];
        *off += 1;
        // Reject non-minimal overlong LEB128 (final byte of a multi-byte varint must be != 0).
        if *off - start > 1 && b == 0 {
            return Err(ClientError::InvalidEncoding(
                "non-canonical overlong uvarint in audb1 bearer payload",
            ));
        }
        if shift >= 64 {
            return Err(ClientError::InvalidEncoding(
                "uvarint overflow in audb1 bearer payload",
            ));
        }
        let low = u64::from(b & 0x7f);
        if shift == 63 && low > 1 {
            return Err(ClientError::InvalidEncoding(
                "uvarint overflow in audb1 bearer payload",
            ));
        }
        val |= low << shift;
        if val > max_val {
            return Err(ClientError::InvalidEncoding(
                "uvarint exceeds bounds in audb1 bearer payload",
            ));
        }
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

/// Encode a canonical BIP-350 Bech32m `audb1...` portable bearer note capability.
///
/// Binary layout: `version(1=0x01) || flags(1) || pool_id(uvarint) || lane_id(1) ||
/// leaf_index(uvarint) || secret(32)` -> `71..=85` lowercase Bech32m characters.
pub fn encode_bearer_note(params: &EncodeBearerNoteParams) -> Result<String, ClientError> {
    if (params.lane_id as usize) >= NUM_LANES {
        return Err(ClientError::InvalidEncoding(
            "bearer lane_id must be in 0..16",
        ));
    }
    if params.leaf_index >= MAX_LEAVES_PER_LANE {
        return Err(ClientError::InvalidEncoding(
            "bearer leaf_index exceeds MAX_LEAVES_PER_LANE",
        ));
    }
    if params.secret == [0u8; 32] {
        return Err(ClientError::Crypto("bearer secret must be non-zero"));
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(46));
    raw.push(BEARER_VERSION_V1);
    raw.push(params.network.as_u8());
    encode_uvarint(u64::from(params.pool_id), &mut raw);
    raw.push(params.lane_id);
    encode_uvarint(params.leaf_index, &mut raw);
    raw.extend_from_slice(&params.secret);

    let data5 = Zeroizing::new(convert_bits(&raw, 8, 5, true)?);
    let checksum = bech32m_create_checksum(BEARER_HRP, &data5);
    let mut out = String::with_capacity(BEARER_HRP.len() + 1 + data5.len() + checksum.len());
    out.push_str(BEARER_HRP);
    out.push('1');
    for &v in data5.iter() {
        out.push(BECH32_CHARSET[v as usize] as char);
    }
    for &v in &checksum {
        out.push(BECH32_CHARSET[v as usize] as char);
    }
    debug_assert!(out.len() <= BEARER_MAX_BECH32M_LEN);
    Ok(out)
}

fn decode_raw_audb1(raw_token: &str) -> Result<DecodedBearerNote, ClientError> {
    if raw_token.len() < 12 || raw_token.len() > BEARER_MAX_BECH32M_LEN {
        return Err(ClientError::InvalidEncoding(
            "invalid audb1 bech32m bearer length",
        ));
    }
    let mut has_lower = false;
    let mut has_upper = false;
    for b in raw_token.bytes() {
        if !(33..=126).contains(&b) {
            return Err(ClientError::InvalidEncoding(
                "invalid ASCII character in audb1 bearer token",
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
            "mixed case not allowed in audb1 bech32m bearer token",
        ));
    }
    let lower = raw_token.to_ascii_lowercase();
    let sep = lower
        .rfind('1')
        .ok_or(ClientError::InvalidEncoding("missing bech32m separator"))?;
    if sep == 0 || lower.len() - sep - 1 < 6 {
        return Err(ClientError::InvalidEncoding(
            "malformed audb1 bech32m hrp or checksum",
        ));
    }
    let hrp = &lower[..sep];
    if hrp != BEARER_HRP {
        return Err(ClientError::InvalidEncoding(
            "bearer HRP must be \"audb\"",
        ));
    }
    let data_part = &lower[sep + 1..];
    let mut data_5bit = Zeroizing::new(Vec::with_capacity(data_part.len()));
    for b in data_part.bytes() {
        let v = bech32_char_value(b).ok_or(ClientError::InvalidEncoding(
            "invalid bech32m character in audb1 bearer token",
        ))?;
        data_5bit.push(v);
    }
    if !bech32m_verify_checksum(hrp, &data_5bit) {
        return Err(ClientError::InvalidEncoding(
            "invalid bech32m checksum in audb1 bearer token",
        ));
    }
    let payload_5bit = &data_5bit[..data_5bit.len() - 6];
    let raw = Zeroizing::new(convert_bits(payload_5bit, 5, 8, false)?);
    if raw.len() < 37 {
        return Err(ClientError::InvalidEncoding(
            "truncated audb1 bearer payload",
        ));
    }
    let version = raw[0];
    if version != BEARER_VERSION_V1 {
        return Err(ClientError::InvalidEncoding(
            "unsupported audb1 bearer version",
        ));
    }
    let flags = raw[1];
    if (flags & !0b11) != 0 {
        return Err(ClientError::InvalidEncoding(
            "reserved audb1 bearer flags must be zero",
        ));
    }
    let network = BearerNetwork::from_u8(flags & 0b11)?;
    let mut off = 2usize;
    let pool_id = decode_uvarint(&raw, &mut off, u64::from(u32::MAX))? as u32;
    if off >= raw.len() {
        return Err(ClientError::InvalidEncoding(
            "truncated lane_id in audb1 bearer payload",
        ));
    }
    let lane_id = raw[off];
    off += 1;
    if (lane_id as usize) >= NUM_LANES {
        return Err(ClientError::InvalidEncoding(
            "bearer lane_id must be in 0..16",
        ));
    }
    let leaf_index = decode_uvarint(&raw, &mut off, MAX_LEAVES_PER_LANE - 1)?;
    if raw.len() - off != 32 {
        return Err(ClientError::InvalidEncoding(
            "invalid audb1 bearer payload trailing length (expected 32-byte secret)",
        ));
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&raw[off..off + 32]);
    if secret == [0u8; 32] {
        return Err(ClientError::Crypto("bearer secret must be non-zero"));
    }
    Ok(DecodedBearerNote {
        token: lower,
        version,
        network,
        pool_id,
        lane_id,
        leaf_index,
        secret,
    })
}

fn is_loopback_http_origin(url_without_hash: &str) -> bool {
    let Some(prefix) = url_without_hash.get(..7) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case("http://") {
        return false;
    }
    let Some(rest) = url_without_hash.get(7..) else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        after_bracket.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

fn contains_audb1_raw_or_percent_decoded(s: &str) -> bool {
    if s.to_ascii_lowercase().contains("audb1") {
        return true;
    }
    let bytes = s.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                decoded.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&decoded)
        .to_ascii_lowercase()
        .contains("audb1")
}

fn validate_https_or_loopback_base_url(base_url: &str) -> Result<&str, ClientError> {
    let trimmed = base_url.trim();
    if trimmed.is_empty()
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(ClientError::InvalidEncoding(
            "bearer claim base URL must not contain whitespace, query, or fragment",
        ));
    }
    let is_https = trimmed.len() > 8
        && trimmed
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
    let is_loopback = is_loopback_http_origin(trimmed);
    if !is_https && !is_loopback {
        return Err(ClientError::InvalidEncoding(
            "bearer claim base URL must use https:// (or http://localhost for local dev)",
        ));
    }
    let scheme_len = if is_https { 8 } else { 7 };
    let authority = trimmed
        .get(scheme_len..)
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(ClientError::InvalidEncoding(
            "bearer claim base URL must have a valid host without embedded credentials",
        ));
    }
    if contains_audb1_raw_or_percent_decoded(trimmed) {
        return Err(ClientError::InvalidEncoding(
            "bearer claim base URL must not contain audb1 outside the #fragment",
        ));
    }
    Ok(trimmed)
}

/// Build a canonical `#fragment`-only bearer claim URI from an `audb1...` capability:
/// - `base_url == None` -> `audren:claim#<canonical_audb1...>`
/// - `base_url == Some("https://<host>/<path>")` -> `https://<host>/<path>#<canonical_audb1...>`
///
/// Rejects invalid `audb1...` tokens, non-HTTPS (non-loopback) base URLs, and query strings.
pub fn build_bearer_claim_uri(
    token: &str,
    base_url: Option<&str>,
) -> Result<String, ClientError> {
    let decoded = decode_raw_audb1(token.trim())?;
    match base_url {
        None => Ok(format!("audren:claim#{}", decoded.token)),
        Some(raw_base) => {
            let clean_base = validate_https_or_loopback_base_url(raw_base)?;
            Ok(format!("{clean_base}#{}", decoded.token))
        }
    }
}

/// Strictly decode a bare `audb1...` bearer token OR a `#fragment`-only claim URI
/// (`audren:claim#audb1...` or `https://<host>/<path>#audb1...`).
///
/// **Fail-closed security guard:** Unconditionally rejects bearer secrets placed in `?query`
/// strings or `/path` segments (preventing HTTP log, `Referer`, and unfurl-bot leakage).
pub fn decode_bearer_note(input: &str) -> Result<DecodedBearerNote, ClientError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ClientError::InvalidEncoding(
            "bearer note input must not be empty",
        ));
    }
    if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("audren:"))
    {
        let (before_hash, frag) = trimmed.split_once('#').ok_or(ClientError::InvalidEncoding(
            "audren:claim URI must place audb1 bearer token strictly in #fragment",
        ))?;
        if before_hash.contains('?') {
            return Err(ClientError::InvalidEncoding(
                "audren:claim URI must not contain query parameters",
            ));
        }
        let action = before_hash.get(7..).unwrap_or("").trim();
        if !action.eq_ignore_ascii_case("claim") {
            return Err(ClientError::InvalidEncoding(
                "bearer URI scheme must be audren:claim#<audb1...>",
            ));
        }
        return decode_raw_audb1(frag.trim());
    }
    if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        || trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        let (before_hash, frag) = trimmed.split_once('#').ok_or(ClientError::InvalidEncoding(
            "web bearer claim URL must place audb1 token strictly in #fragment (never query/path)",
        ))?;
        if !before_hash
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
            && !is_loopback_http_origin(before_hash)
        {
            return Err(ClientError::InvalidEncoding(
                "web bearer claim URL must use https:// (or http://localhost for local dev)",
            ));
        }
        if contains_audb1_raw_or_percent_decoded(before_hash) {
            return Err(ClientError::InvalidEncoding(
                "bearer token must never appear in URL path or query string",
            ));
        }
        return decode_raw_audb1(frag.trim());
    }
    decode_raw_audb1(trimmed)
}

/// Returns `true` iff `input` is a valid `audb1...` capability or `#fragment`-only claim URI.
pub fn is_valid_bearer_note(input: &str) -> bool {
    decode_bearer_note(input).is_ok()
}

fn hrw_page_score(
    decoy_key: &[u8; 32],
    pool_id: u32,
    kind: u8,
    lane_id: u8,
    seq: u64,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(KDF_DOMAIN_BEARER_PAGE_DECOY);
    h.update(decoy_key);
    h.update(pool_id.to_le_bytes());
    h.update([kind, lane_id]);
    h.update(seq.to_le_bytes());
    h.finalize().into()
}

fn select_historical_page_decoys(
    decoy_key: &[u8; 32],
    pool_id: u32,
    kind: u8,
    lane_id: u8,
    target_seq: u64,
    count: usize,
) -> Vec<u64> {
    if target_seq == 0 || count == 0 {
        return Vec::new();
    }
    let start_seq = target_seq.saturating_sub(MAX_BEARER_PAGE_DECOY_WINDOW);
    let mut scored: Vec<([u8; 32], u64)> = Vec::with_capacity((target_seq - start_seq) as usize);
    for seq in start_seq..target_seq {
        scored.push((hrw_page_score(decoy_key, pool_id, kind, lane_id, seq), seq));
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.into_iter().take(count).map(|(_, s)| s).collect()
}

/// Plan Call 1 (`SubtreePage` + `MemoPage`) addresses for inspecting a decoded bearer note.
///
/// In `strict_privacy == true` mode, pads the batch with deterministic `decoy_key`-keyed
/// guaranteed-live lane-0..active_lanes pages + top-3 historical HRW pages (`seq < target_seq`),
/// sorted lexicographically in a single `getMultipleAccounts` batch (`<= 16` accounts at 4 active
/// lanes, up to `<= 40` accounts when all 16 lanes are active).
pub fn plan_bearer_inspect_pages(
    decoded: &DecodedBearerNote,
    program_id: Option<&Address>,
    strict_privacy: bool,
    active_lanes_hint: Option<u8>,
) -> Result<BearerInspectPagePlan, ClientError> {
    let prog = program_id
        .copied()
        .unwrap_or_else(|| Address::new_from_array(AUDREN_PROGRAM_ID));
    let subtree_page_seq = decoded.leaf_index / (SUBTREE_LEAVES as u64);
    let memo_page_seq = decoded.leaf_index / (MEMO_NOTES_PER_PAGE as u64);
    let (target_subtree_pda, _) =
        derive_subtree_pda(&prog, decoded.pool_id, decoded.lane_id, subtree_page_seq);
    let (target_memo_pda, _) =
        derive_memo_pda(&prog, decoded.pool_id, decoded.lane_id, memo_page_seq);

    let target_sub_str = target_subtree_pda.to_string();
    let target_memo_str = target_memo_pda.to_string();

    let mut set = BTreeSet::new();
    set.insert(target_sub_str.clone());
    set.insert(target_memo_str.clone());

    if strict_privacy {
        let keys = derive_bearer_keys(&decoded.secret)?;
        let nk_be = Zeroizing::new(fr_to_be_bytes(&keys.nk));
        let decoy_key = derive_decoy_key(&nk_be)?;

        let hint = active_lanes_hint
            .unwrap_or(DEFAULT_INITIAL_LANES)
            .max(DEFAULT_INITIAL_LANES)
            .min(NUM_LANES as u8);
        let lanes_bound = hint.max(decoded.lane_id.saturating_add(1)).min(NUM_LANES as u8);

        for lane in 0..lanes_bound {
            let (sub0, _) = derive_subtree_pda(&prog, decoded.pool_id, lane, 0);
            let (memo0, _) = derive_memo_pda(&prog, decoded.pool_id, lane, 0);
            set.insert(sub0.to_string());
            set.insert(memo0.to_string());
        }
        for seq in select_historical_page_decoys(
            &decoy_key,
            decoded.pool_id,
            0,
            decoded.lane_id,
            subtree_page_seq,
            BEARER_HISTORICAL_PAGE_DECOYS,
        ) {
            let (pda, _) = derive_subtree_pda(&prog, decoded.pool_id, decoded.lane_id, seq);
            set.insert(pda.to_string());
        }
        for seq in select_historical_page_decoys(
            &decoy_key,
            decoded.pool_id,
            1,
            decoded.lane_id,
            memo_page_seq,
            BEARER_HISTORICAL_PAGE_DECOYS,
        ) {
            let (pda, _) = derive_memo_pda(&prog, decoded.pool_id, decoded.lane_id, seq);
            set.insert(pda.to_string());
        }
    }

    let addresses: Vec<String> = set.into_iter().collect();
    let target_subtree_index = addresses
        .iter()
        .position(|a| a == &target_sub_str)
        .expect("target subtree PDA present");
    let target_memo_index = addresses
        .iter()
        .position(|a| a == &target_memo_str)
        .expect("target memo PDA present");

    Ok(BearerInspectPagePlan {
        subtree_page_seq,
        memo_page_seq,
        target_subtree_pda,
        target_memo_pda,
        addresses,
        target_subtree_index,
        target_memo_index,
    })
}

/// Plan Call 2 (`NullifierPDA`) addresses for checking whether a verified bearer note is spent.
///
/// In `strict_privacy == true` mode, pads `[target_nullifier_pda]` with `decoy_count` (default 15,
/// max 63) deterministic canonical-Fr `NullifierPDA`s derived from `derive_decoy_key(nk)`, sorted
/// lexicographically for a single `getMultipleAccounts` call (zero set-intersection leak across
/// repeated previews).
pub fn plan_bearer_inspect_nullifiers(
    decoded: &DecodedBearerNote,
    nullifier: &[u8; 32],
    program_id: Option<&Address>,
    strict_privacy: bool,
    decoy_count: Option<usize>,
) -> Result<BearerInspectNullifierPlan, ClientError> {
    if *nullifier == [0u8; 32] || !audren_core::is_canonical_fr(nullifier) {
        return Err(ClientError::InvalidFieldElement);
    }
    let prog = program_id
        .copied()
        .unwrap_or_else(|| Address::new_from_array(AUDREN_PROGRAM_ID));
    let (target_nullifier_pda, _) = derive_nullifier_pda(&prog, decoded.pool_id, nullifier);
    let target_str = target_nullifier_pda.to_string();

    let mut set = BTreeSet::new();
    set.insert(target_str.clone());

    if strict_privacy {
        let want_decoys = decoy_count.unwrap_or(DEFAULT_BEARER_INSPECT_DECOY_NULLIFIERS);
        if want_decoys > MAX_BEARER_INSPECT_DECOY_NULLIFIERS {
            return Err(ClientError::InvalidProofInput(
                "bearer inspect decoy_count exceeds maximum 63",
            ));
        }
        let keys = derive_bearer_keys(&decoded.secret)?;
        let nk_be = Zeroizing::new(fr_to_be_bytes(&keys.nk));
        let decoy_key = derive_decoy_key(&nk_be)?;

        let mut counter: u32 = 0;
        while set.len() < 1 + want_decoys {
            let mut h = Sha256::new();
            h.update(KDF_DOMAIN_BEARER_NF_DECOY);
            h.update(*decoy_key);
            h.update(decoded.pool_id.to_le_bytes());
            h.update(counter.to_le_bytes());
            counter = counter
                .checked_add(1)
                .ok_or(ClientError::Crypto("bearer decoy counter overflow"))?;
            let cand_nf = mask_to_fr_be(h.finalize().into());
            if cand_nf == [0u8; 32] || cand_nf == *nullifier {
                continue;
            }
            let (cand_pda, _) = derive_nullifier_pda(&prog, decoded.pool_id, &cand_nf);
            set.insert(cand_pda.to_string());
        }
    }

    let addresses: Vec<String> = set.into_iter().collect();
    let target_nullifier_index = addresses
        .iter()
        .position(|a| a == &target_str)
        .expect("target nullifier PDA present");

    Ok(BearerInspectNullifierPlan {
        target_nullifier_pda,
        addresses,
        target_nullifier_index,
    })
}

/// Cryptographically verify and decrypt a bearer note from its raw on-chain `SubtreePage`,
/// `MemoPage`, and owner-verified `NullifierPDA` existence flag.
///
/// - Enforces strict `AUD1SB01` / `AUD1MM01` magic, `pool_id`, `lane_id`, `page_seq`, and `count`.
/// - Uses **post-quantum symmetric `nk`-only decryption** (`try_decrypt_and_verify_self_memo_entry`,
///   strictly skipping X25519 ECDH) and verifies `cm == SubtreePage[slot]` before trusting any field.
/// - `nullifier_account_exists` MUST reflect `account.is_some() && account.owner == program_id`
///   (spent Audren `NullifierPDA`s have `space = 0`; SystemProgram 1-lamport dust MUST be `false`).
pub fn verify_bearer_note_from_accounts(
    decoded: &DecodedBearerNote,
    subtree_page_data: &[u8],
    memo_page_data: &[u8],
    nullifier_account_exists: bool,
    program_id: Option<&Address>,
) -> Result<InspectedBearerNote, ClientError> {
    if subtree_page_data.len() != SUBTREE_PAGE_LEN || subtree_page_data[0..8] != SUBTREE_MAGIC {
        return Err(ClientError::InvalidEncoding(
            "invalid SubtreePage account header or length",
        ));
    }
    if memo_page_data.len() != MEMO_PAGE_LEN || memo_page_data[0..8] != MEMO_MAGIC {
        return Err(ClientError::InvalidEncoding(
            "invalid MemoPage account header or length",
        ));
    }
    let expected_sub_seq = decoded.leaf_index / (SUBTREE_LEAVES as u64);
    let expected_memo_seq = decoded.leaf_index / (MEMO_NOTES_PER_PAGE as u64);
    let sub_slot = (decoded.leaf_index % (SUBTREE_LEAVES as u64)) as usize;
    let memo_slot = (decoded.leaf_index % (MEMO_NOTES_PER_PAGE as u64)) as usize;

    if read_u32(subtree_page_data, SB_OFF_POOL_ID) != decoded.pool_id
        || subtree_page_data[SB_OFF_LANE_ID] != decoded.lane_id
        || read_u64(subtree_page_data, SB_OFF_PAGE_SEQ) != expected_sub_seq
    {
        return Err(ClientError::InvalidEncoding(
            "SubtreePage pool_id, lane_id, or page_seq mismatch",
        ));
    }
    let sub_count = usize::from(read_u16(subtree_page_data, SB_OFF_COUNT));
    if sub_count > SUBTREE_LEAVES || sub_slot >= sub_count {
        return Err(ClientError::WitnessNotFound(
            "bearer leaf_index not yet present in SubtreePage",
        ));
    }

    if read_u32(memo_page_data, MM_OFF_POOL_ID) != decoded.pool_id
        || memo_page_data[MM_OFF_LANE_ID] != decoded.lane_id
        || read_u64(memo_page_data, MM_OFF_PAGE_SEQ) != expected_memo_seq
    {
        return Err(ClientError::InvalidEncoding(
            "MemoPage pool_id, lane_id, or page_seq mismatch",
        ));
    }
    let memo_count = usize::from(read_u16(memo_page_data, MM_OFF_COUNT));
    if memo_count > MEMO_NOTES_PER_PAGE || memo_slot >= memo_count {
        return Err(ClientError::WitnessNotFound(
            "bearer leaf_index not yet present in MemoPage",
        ));
    }

    let onchain_cm = read_32(subtree_page_data, SB_OFF_LEAVES + sub_slot * 32);
    let vt_off = MM_OFF_VIEW_TAGS + memo_slot * 2;
    let view_tag = [memo_page_data[vt_off], memo_page_data[vt_off + 1]];
    let epk = read_32(memo_page_data, MM_OFF_EPHEMERAL_PKS + memo_slot * 32);
    let ct_off = MM_OFF_CIPHERTEXTS + memo_slot * MEMO_CT_LEN;
    let ct72: [u8; MEMO_CT_LEN] = memo_page_data[ct_off..ct_off + MEMO_CT_LEN]
        .try_into()
        .unwrap();

    let keys = derive_bearer_keys(&decoded.secret)?;
    let spend_pk_be = fr_to_be_bytes(&keys.spend_pk);
    let nk_be = Zeroizing::new(fr_to_be_bytes(&keys.nk));

    let dec = try_decrypt_and_verify_self_memo_entry(
        &spend_pk_be,
        &nk_be,
        view_tag,
        &epk,
        &ct72,
        &onchain_cm,
    )
    .ok_or(ClientError::Crypto(
        "bearer PQ self-memo decryption or on-chain commitment verification failed",
    ))?;

    let global_leaf_index = (u64::from(decoded.lane_id) << 36) | decoded.leaf_index;
    let stealth = derive_stealth_owner(keys.spend_pk, dec.tweak);
    let cm_fr = compute_note_commitment(stealth, derive_asset_id(&dec.mint), dec.amount, dec.blinding);
    let nf_fr = compute_real_nullifier(keys.nk, cm_fr, global_leaf_index);
    let nullifier = fr_to_be_bytes(&nf_fr);
    let prog = program_id
        .copied()
        .unwrap_or_else(|| Address::new_from_array(AUDREN_PROGRAM_ID));
    let (nullifier_pda, _) = derive_nullifier_pda(&prog, decoded.pool_id, &nullifier);

    let payment_id_display = if is_zero_payment_id(&dec.payment_id) {
        None
    } else {
        format_payment_id(&dec.payment_id)
    };

    Ok(InspectedBearerNote {
        status: if nullifier_account_exists {
            BearerNoteStatus::Spent
        } else {
            BearerNoteStatus::Unclaimed
        },
        network: decoded.network,
        pool_id: decoded.pool_id,
        lane_id: decoded.lane_id,
        leaf_index: decoded.leaf_index,
        global_leaf_index,
        mint: dec.mint,
        mint_b58: Address::new_from_array(dec.mint).to_string(),
        amount: dec.amount,
        payment_id: dec.payment_id,
        payment_id_display,
        is_dynamic: dec.is_dynamic,
        stealth_owner: fr_to_be_bytes(&stealth),
        commitment: onchain_cm,
        nullifier,
        nullifier_pda,
        tweak: dec.tweak,
        blinding: dec.blinding,
    })
}

/// Deterministic sender recovery helper: scan a matching `(SubtreePage, MemoPage)` pair for a note
/// belonging to `secret` (e.g., after re-deriving `secret = derive_bearer_seed(master_seed, idx)`
/// when local `(lane_id, leaf_index)` state was lost).
pub fn scan_pages_for_bearer_secret(
    secret: &[u8; 32],
    pool_id: u32,
    lane_id: u8,
    subtree_page_data: &[u8],
    memo_page_data: &[u8],
) -> Result<Option<RecoveredBearerLocator>, ClientError> {
    if (lane_id as usize) >= NUM_LANES {
        return Err(ClientError::InvalidEncoding("lane_id must be in 0..16"));
    }
    if subtree_page_data.len() != SUBTREE_PAGE_LEN || subtree_page_data[0..8] != SUBTREE_MAGIC {
        return Err(ClientError::InvalidEncoding(
            "invalid SubtreePage account header or length",
        ));
    }
    if memo_page_data.len() != MEMO_PAGE_LEN || memo_page_data[0..8] != MEMO_MAGIC {
        return Err(ClientError::InvalidEncoding(
            "invalid MemoPage account header or length",
        ));
    }
    if read_u32(subtree_page_data, SB_OFF_POOL_ID) != pool_id
        || subtree_page_data[SB_OFF_LANE_ID] != lane_id
        || read_u32(memo_page_data, MM_OFF_POOL_ID) != pool_id
        || memo_page_data[MM_OFF_LANE_ID] != lane_id
    {
        return Err(ClientError::InvalidEncoding(
            "SubtreePage or MemoPage pool_id/lane_id mismatch",
        ));
    }
    let sub_seq = read_u64(subtree_page_data, SB_OFF_PAGE_SEQ);
    let sub_count = usize::from(read_u16(subtree_page_data, SB_OFF_COUNT)).min(SUBTREE_LEAVES);
    let memo_seq = read_u64(memo_page_data, MM_OFF_PAGE_SEQ);
    let memo_count = usize::from(read_u16(memo_page_data, MM_OFF_COUNT)).min(MEMO_NOTES_PER_PAGE);

    let sub_start = sub_seq.saturating_mul(SUBTREE_LEAVES as u64);
    let sub_end = sub_start.saturating_add(sub_count as u64);
    let memo_start = memo_seq.saturating_mul(MEMO_NOTES_PER_PAGE as u64);
    let memo_end = memo_start.saturating_add(memo_count as u64);

    let overlap_start = sub_start.max(memo_start);
    let overlap_end = sub_end.min(memo_end);
    if overlap_start >= overlap_end {
        return Ok(None);
    }

    let keys = derive_bearer_keys(secret)?;
    let spend_pk_be = fr_to_be_bytes(&keys.spend_pk);
    let nk_be = Zeroizing::new(fr_to_be_bytes(&keys.nk));

    for leaf_index in overlap_start..overlap_end {
        let sub_slot = (leaf_index - sub_start) as usize;
        let memo_slot = (leaf_index - memo_start) as usize;
        let onchain_cm = read_32(subtree_page_data, SB_OFF_LEAVES + sub_slot * 32);
        let vt_off = MM_OFF_VIEW_TAGS + memo_slot * 2;
        let view_tag = [memo_page_data[vt_off], memo_page_data[vt_off + 1]];
        let epk = read_32(memo_page_data, MM_OFF_EPHEMERAL_PKS + memo_slot * 32);
        let ct_off = MM_OFF_CIPHERTEXTS + memo_slot * MEMO_CT_LEN;
        let ct72: [u8; MEMO_CT_LEN] = memo_page_data[ct_off..ct_off + MEMO_CT_LEN]
            .try_into()
            .unwrap();

        if let Some(dec) = try_decrypt_and_verify_self_memo_entry(
            &spend_pk_be,
            &nk_be,
            view_tag,
            &epk,
            &ct72,
            &onchain_cm,
        ) {
            let global_leaf_index = (u64::from(lane_id) << 36) | leaf_index;
            let stealth = derive_stealth_owner(keys.spend_pk, dec.tweak);
            let cm_fr =
                compute_note_commitment(stealth, derive_asset_id(&dec.mint), dec.amount, dec.blinding);
            let nf_fr = compute_real_nullifier(keys.nk, cm_fr, global_leaf_index);
            return Ok(Some(RecoveredBearerLocator {
                lane_id,
                leaf_index,
                mint: dec.mint,
                amount: dec.amount,
                commitment: onchain_cm,
                nullifier: fr_to_be_bytes(&nf_fr),
                payment_id: dec.payment_id,
                is_dynamic: dec.is_dynamic,
            }));
        }
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use audren_core::{
        layout::{DYN_MEMO_MAGIC, MM_OFF_MAGIC, SB_OFF_MAGIC},
        WSOL_MINT,
    };
    use crate::keys::{encode_payment_id_utf8, encrypt_note_memo};

    fn make_pages(
        pool_id: u32,
        lane_id: u8,
        leaf_index: u64,
        cm: &[u8; 32],
        memo_106: &[u8; MEMO_ENTRY_WIRE_LEN],
    ) -> (Vec<u8>, Vec<u8>) {
        let sub_seq = leaf_index / (SUBTREE_LEAVES as u64);
        let sub_slot = (leaf_index % (SUBTREE_LEAVES as u64)) as usize;
        let mut sub = vec![0u8; SUBTREE_PAGE_LEN];
        sub[SB_OFF_MAGIC..SB_OFF_MAGIC + 8].copy_from_slice(&SUBTREE_MAGIC);
        sub[SB_OFF_LANE_ID] = lane_id;
        sub[SB_OFF_COUNT..SB_OFF_COUNT + 2].copy_from_slice(&((sub_slot + 1) as u16).to_le_bytes());
        sub[SB_OFF_POOL_ID..SB_OFF_POOL_ID + 4].copy_from_slice(&pool_id.to_le_bytes());
        sub[SB_OFF_PAGE_SEQ..SB_OFF_PAGE_SEQ + 8].copy_from_slice(&sub_seq.to_le_bytes());
        sub[SB_OFF_LEAVES + sub_slot * 32..SB_OFF_LEAVES + (sub_slot + 1) * 32].copy_from_slice(cm);

        let memo_seq = leaf_index / (MEMO_NOTES_PER_PAGE as u64);
        let memo_slot = (leaf_index % (MEMO_NOTES_PER_PAGE as u64)) as usize;
        let mut memo = vec![0u8; MEMO_PAGE_LEN];
        memo[MM_OFF_MAGIC..MM_OFF_MAGIC + 8].copy_from_slice(&MEMO_MAGIC);
        memo[MM_OFF_LANE_ID] = lane_id;
        memo[MM_OFF_COUNT..MM_OFF_COUNT + 2].copy_from_slice(&((memo_slot + 1) as u16).to_le_bytes());
        memo[MM_OFF_POOL_ID..MM_OFF_POOL_ID + 4].copy_from_slice(&pool_id.to_le_bytes());
        memo[MM_OFF_PAGE_SEQ..MM_OFF_PAGE_SEQ + 8].copy_from_slice(&memo_seq.to_le_bytes());
        memo[MM_OFF_VIEW_TAGS + memo_slot * 2..MM_OFF_VIEW_TAGS + (memo_slot + 1) * 2]
            .copy_from_slice(&memo_106[0..2]);
        memo[MM_OFF_EPHEMERAL_PKS + memo_slot * 32..MM_OFF_EPHEMERAL_PKS + (memo_slot + 1) * 32]
            .copy_from_slice(&memo_106[2..34]);
        memo[MM_OFF_CIPHERTEXTS + memo_slot * MEMO_CT_LEN
            ..MM_OFF_CIPHERTEXTS + (memo_slot + 1) * MEMO_CT_LEN]
            .copy_from_slice(&memo_106[34..MEMO_ENTRY_WIRE_LEN]);
        (sub, memo)
    }

    #[test]
    fn bearer_encode_decode_uri_guards_and_domain_separation() {
        let master = [0x11u8; 32];
        let s0 = derive_bearer_seed(&master, 0).unwrap();
        let s1 = derive_bearer_seed(&master, 1).unwrap();
        assert_ne!(&*s0, &*s1);
        assert!(derive_bearer_seed(&[0u8; 32], 0).is_err());

        // Domain separation: passing master seed directly as bearer secret yields different keys than wallet keys
        let wallet_keys = AudrenKeys::from_seed(&master);
        let bearer_from_master = derive_bearer_keys(&master).unwrap();
        assert_ne!(wallet_keys.spend_pk, bearer_from_master.spend_pk);
        assert_ne!(wallet_keys.nk, bearer_from_master.nk);

        let token = encode_bearer_note(&EncodeBearerNoteParams {
            network: BearerNetwork::Mainnet,
            pool_id: 0,
            lane_id: 2,
            leaf_index: 300,
            secret: *s0,
        })
        .unwrap();
        assert!(token.starts_with("audb1"));
        assert!(token.len() <= 90, "audb1 length {} must stay <= 90 BIP-350 bound", token.len());
        assert!(is_valid_bearer_note(&token));
        assert!(is_valid_bearer_note(&token.to_ascii_uppercase()));
        // Distinct HRP: never valid as aud1 address!
        assert!(!crate::keys::is_valid_audren_address(&token));

        let dec = decode_bearer_note(&token).unwrap();
        assert_eq!(dec.version, BEARER_VERSION_V1);
        assert_eq!(dec.network, BearerNetwork::Mainnet);
        assert_eq!(dec.pool_id, 0);
        assert_eq!(dec.lane_id, 2);
        assert_eq!(dec.leaf_index, 300);
        assert_eq!(dec.secret, *s0);
        assert!(format!("{dec:?}").contains("<redacted>"));
        assert!(!format!("{dec:?}").contains(&token));

        // Strict #fragment-only URI wrapping & rejection of query/path secret leakage
        let native_uri = build_bearer_claim_uri(&token, None).unwrap();
        assert_eq!(native_uri, format!("audren:claim#{token}"));
        assert_eq!(decode_bearer_note(&native_uri).unwrap().secret, *s0);

        let web_uri = build_bearer_claim_uri(&token, Some("https://claim.example.com/v")).unwrap();
        assert_eq!(web_uri, format!("https://claim.example.com/v#{token}"));
        assert_eq!(decode_bearer_note(&web_uri).unwrap().secret, *s0);

        // Fail-closed on query/path leakage, insecure HTTP, mixed case, and max-width bounds
        assert!(decode_bearer_note(&format!("https://claim.example.com/?t={token}")).is_err());
        assert!(decode_bearer_note(&format!("https://claim.example.com/{token}")).is_err());
        assert!(decode_bearer_note(&format!("https://claim.example.com/{token}#{token}")).is_err());
        assert!(decode_bearer_note(&format!("http://evil.example.com/#{token}")).is_err());
        assert!(decode_bearer_note(&format!("audren:claim?t={token}#{token}")).is_err());
        assert!(decode_bearer_note(&format!("audren:pay#{token}")).is_err());
        assert!(decode_bearer_note(&format!("http://localhost:3000/claim#{token}")).is_ok());

        // Max u32 pool_id and max leaf_index still fit <= 90 chars
        let max_token = encode_bearer_note(&EncodeBearerNoteParams {
            network: BearerNetwork::Custom,
            pool_id: u32::MAX,
            lane_id: 15,
            leaf_index: MAX_LEAVES_PER_LANE - 1,
            secret: *s1,
        })
        .unwrap();
        assert!(max_token.len() <= BEARER_MAX_BECH32M_LEN);
        let max_dec = decode_bearer_note(&max_token).unwrap();
        assert_eq!(max_dec.network, BearerNetwork::Custom);
        assert_eq!(max_dec.pool_id, u32::MAX);
        assert_eq!(max_dec.lane_id, 15);
        assert_eq!(max_dec.leaf_index, MAX_LEAVES_PER_LANE - 1);
    }

    #[test]
    fn bearer_pq_only_verify_dynamic_deposit_decoys_and_sender_recovery() {
        let secret = *derive_bearer_seed(&[0x33u8; 32], 7).unwrap();
        let pid = encode_payment_id_utf8("Lunch split").unwrap();
        let prep = prepare_bearer_note(&secret, [0x44u8; 32], 25_000_000, &WSOL_MINT, pid).unwrap();
        let cm_be = fr_to_be_bytes(&prep.commitment);

        let token = encode_bearer_note(&EncodeBearerNoteParams {
            network: BearerNetwork::Devnet,
            pool_id: 0,
            lane_id: 1,
            leaf_index: 300,
            secret,
        })
        .unwrap();
        let dec = decode_bearer_note(&token).unwrap();
        let (sub, memo) = make_pages(0, 1, 300, &cm_be, &prep.memo_106);

        let inspected = verify_bearer_note_from_accounts(&dec, &sub, &memo, false, None).unwrap();
        assert_eq!(inspected.status, BearerNoteStatus::Unclaimed);
        assert_eq!(inspected.amount, 25_000_000);
        assert_eq!(inspected.mint, WSOL_MINT);
        assert_eq!(inspected.payment_id_display.as_deref(), Some("Lunch split"));
        assert!(!inspected.is_dynamic);
        assert!(!inspected.to_owned_note().spent);

        let spent = verify_bearer_note_from_accounts(&dec, &sub, &memo, true, None).unwrap();
        assert_eq!(spent.status, BearerNoteStatus::Spent);
        assert!(spent.to_owned_note().spent);

        // Deterministic HRW decoy plans are sorted, unique, and identical across calls
        let page_plan_a = plan_bearer_inspect_pages(&dec, None, true, None).unwrap();
        let page_plan_b = plan_bearer_inspect_pages(&dec, None, true, None).unwrap();
        assert_eq!(page_plan_a, page_plan_b);
        assert!(page_plan_a.addresses.len() >= 10);
        assert_eq!(
            page_plan_a.addresses[page_plan_a.target_subtree_index],
            page_plan_a.target_subtree_pda.to_string()
        );
        assert_eq!(
            page_plan_a.addresses[page_plan_a.target_memo_index],
            page_plan_a.target_memo_pda.to_string()
        );

        let nf_plan_a =
            plan_bearer_inspect_nullifiers(&dec, &inspected.nullifier, None, true, None).unwrap();
        let nf_plan_b =
            plan_bearer_inspect_nullifiers(&dec, &inspected.nullifier, None, true, None).unwrap();
        assert_eq!(nf_plan_a, nf_plan_b);
        assert_eq!(nf_plan_a.addresses.len(), 16);
        assert_eq!(
            nf_plan_a.addresses[nf_plan_a.target_nullifier_index],
            nf_plan_a.target_nullifier_pda.to_string()
        );

        // Sender recovery finds exact leaf_index from pages without needing stored locator
        let rec = scan_pages_for_bearer_secret(&secret, 0, 1, &sub, &memo)
            .unwrap()
            .expect("must recover bearer locator");
        assert_eq!(rec.leaf_index, 300);
        assert_eq!(rec.amount, 25_000_000);
        assert_eq!(rec.nullifier, inspected.nullifier);

        // Dynamic bearer deposit (AUD1DYN1 XOR-masked on-chain) verifies cleanly
        let dyn_prep = prepare_dynamic_bearer_deposit(&secret, [0x55u8; 32]).unwrap();
        let net_amt = 99_500_000u64;
        let dyn_cm = fr_to_be_bytes(&compute_note_commitment(
            dyn_prep.stealth_owner,
            derive_asset_id(&WSOL_MINT),
            net_amt,
            dyn_prep.blinding,
        ));
        let mut stamped_plain = [0u8; MEMO_CT_LEN];
        stamped_plain[0..8].copy_from_slice(&DYN_MEMO_MAGIC);
        stamped_plain[8..16].copy_from_slice(&net_amt.to_le_bytes());
        stamped_plain[16..48].copy_from_slice(&WSOL_MINT);
        let mut stamped_memo = [0u8; MEMO_ENTRY_WIRE_LEN];
        stamped_memo[..34].copy_from_slice(&dyn_prep.dyn_memo_head_34);
        for i in 0..MEMO_CT_LEN {
            stamped_memo[34 + i] = stamped_plain[i] ^ dyn_prep.dyn_mask_72[i];
        }
        let (dsub, dmemo) = make_pages(0, 1, 300, &dyn_cm, &stamped_memo);
        let dinsp = verify_bearer_note_from_accounts(&dec, &dsub, &dmemo, false, None).unwrap();
        assert!(dinsp.is_dynamic);
        assert_eq!(dinsp.amount, net_amt);
        assert_eq!(dinsp.payment_id_display, None);

        // Classical X25519 memo is strictly rejected on bearer notes (PQ-symmetric-only invariant)
        let bkeys = derive_bearer_keys(&secret).unwrap();
        let (tw, bl, x25519_memo) =
            encrypt_note_memo(&bkeys.view_pk, [0x66u8; 32], 10_000, &WSOL_MINT).unwrap();
        let x_cm = fr_to_be_bytes(&compute_note_commitment(
            derive_stealth_owner(bkeys.spend_pk, tw),
            derive_asset_id(&WSOL_MINT),
            10_000,
            bl,
        ));
        let (xsub, xmemo) = make_pages(0, 1, 300, &x_cm, &x25519_memo);
        assert!(verify_bearer_note_from_accounts(&dec, &xsub, &xmemo, false, None).is_err());
    }

    #[test]
    fn bearer_uri_parsers_never_panic_on_multibyte_utf8_boundaries() {
        let valid_tok = encode_bearer_note(&EncodeBearerNoteParams {
            network: BearerNetwork::Mainnet,
            pool_id: 0,
            lane_id: 0,
            leaf_index: 1,
            secret: [0x44u8; 32],
        })
        .unwrap();
        let hostile_inputs = [
            "€€€€€€€€",          // 3-byte chars crossing byte offsets 7 and 8
            "🔥🔥🔥#audb1",       // 4-byte emoji crossing byte offsets 7 and 8
            "a€€€€#x",            // offset 7 lands inside multi-byte char
            "ab€€€€#x",           // offset 8 lands inside multi-byte char
            "http://€€€#x",
            "https://€€€#x",
            "audren:€€€#x",
            "audren:claim#€€€",
            "https://claim.example/€€€#€€€",
        ];
        for bad in hostile_inputs {
            assert!(!is_valid_bearer_note(bad), "must reject {bad:?}");
            assert!(decode_bearer_note(bad).is_err(), "must return Err for {bad:?}");
            assert!(
                build_bearer_claim_uri(&valid_tok, Some(bad)).is_err(),
                "must reject hostile base URL {bad:?}"
            );
        }
        assert!(
            build_bearer_claim_uri(&valid_tok, Some("https://claim.example/audb1/claim")).is_err(),
            "base URL containing audb1 outside fragment must be rejected so builder/decoder agree"
        );
        assert!(
            build_bearer_claim_uri(&valid_tok, Some("https://claim.example/%61udb1/claim")).is_err(),
            "percent-encoded audb1 outside fragment must be rejected"
        );
        assert!(
            decode_bearer_note(&format!("https://claim.example/%61udb1#{valid_tok}")).is_err(),
            "percent-encoded audb1 before fragment must be rejected by decoder"
        );
    }
}
