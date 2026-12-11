//! Mode 3: Live Zero-Knowledge Proof of Holdings & Threshold Proofs (`audren-balance-proof/v2`).
//!
//! Reuses the frozen BLS12-381 `JoinSplitRedundantForestCircuit` (matching the pool's active
//! `vk_id`, `192 B` compressed proof) completely off-chain — ZERO on-chain changes, ZERO second
//! proving key — while verifying directly against on-chain `A_global` (`48 B` compressed
//! BLS12-381 G1) in `GlobalRootHistory` (`AUDQRT01`) or permanent `RootCheckpoint` (`AUDQCP01`),
//! with max 8 sub-proofs fitting cleanly inside `MAX_BALANCE_PROOF_HEADER_BYTES = 16,384 B`.
//!
//! Security & privacy semantics:
//! - Mode 3 proves control over `1..=16` distinct unspent notes of `mint` whose amounts sum to
//!   `>= min_threshold` (individual or collective holdings; not Sybil-resistant against key pooling
//!   or flash transfers).
//! - Live unspentness checks each backing note's `NullifierPDA` on Solana, disclosing those
//!   nullifier(s) to the verifier; rotate a note via a private self-transfer to break linkage to
//!   future spends.
//! - Always verify BOTH Groth16 cryptography and live on-chain roots/nullifiers via
//!   [`verify_threshold_balance_proof_end_to_end_with_vk`] /
//!   [`verify_threshold_balance_proof_end_to_end`] before accepting any holdings claim.

use std::collections::HashSet;
use std::sync::OnceLock;

use ark_bls12_381::{Bls12_381, Fq, Fq2, Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup};
use ark_ff::PrimeField;
use ark_groth16::{Proof, VerifyingKey};
use audren_circuits::{
    joinsplit::{JoinSplitInputWitness, JoinSplitOutputWitness, JoinSplitRedundantForestCircuit},
    load_canonical_joinsplit_keys,
    note::{
        compute_transact_bundle, derive_asset_id, pack_public_amounts_mode, JoinSplitDirectScalars,
    },
    poseidon::fr_from_be_bytes_strict,
};
use audren_core::{
    instruction::{GROTH16_PROOF_LEN, VK_ID_DEFAULT},
    layout::{GlobalRootHistory, RootCheckpoint},
    mask_to_fr_be, AUDREN_PROGRAM_ID, DIRECT_SCALAR_INPUTS, EPOCH_RING_LEN, ROOT_RING_EPOCH,
    ROOT_RING_SLOT, SLOT_RING_LEN, TOTAL_PEAKS,
};
use rand::{rngs::OsRng, CryptoRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use solana_address::Address;
use zeroize::Zeroizing;

use crate::{
    keys::AudrenKeys,
    pda::{derive_nullifier_pda, derive_root_checkpoint_pda, derive_roots_pda},
    prover::AudrenProver,
    store::{CompactWalletStore, OwnedNote, RootSnapshotChoice},
    ClientError,
};

pub const BALANCE_PROOF_SCHEMA: &str = "audren-balance-proof/v2";
pub const BALANCE_PROOF_CTX_DOMAIN: &[u8] = b"audren/pq1/balance_proof";
pub const GATEWAY_HOLDINGS_CHALLENGE_DOMAIN: &[u8] = b"audren/pq1/gateway_holdings_challenge";
pub const MAX_BALANCE_PROOF_SUB_PROOFS: usize = 8;
pub const MAX_VERIFIER_DOMAIN_BYTES: usize = 128;
pub const MAX_BALANCE_PROOF_HEADER_BYTES: usize = 16_384;

/// Cached canonical BLS12-381 `vk_id = 0` `VerifyingKey`.
pub fn vk_joinsplit_default() -> &'static VerifyingKey<Bls12_381> {
    static VK: OnceLock<VerifyingKey<Bls12_381>> = OnceLock::new();
    VK.get_or_init(|| load_canonical_joinsplit_keys().1)
}

/// Strict Zcash BE compressed BLS12-381 G1 decoder (enforces canonical `Fq`, on-curve, prime-order subgroup).
pub fn decode_zcash_g1_compressed(
    bytes: &[u8; 48],
    allow_infinity: bool,
) -> Result<G1Affine, ClientError> {
    let flag = bytes[0] & 0xe0;
    if (flag & 0x80) == 0 {
        return Err(ClientError::InvalidEncoding("BLS12-381 G1 compression bit unset"));
    }
    if (flag & 0x40) != 0 {
        if !allow_infinity || bytes[0] != 0xc0 || bytes[1..].iter().any(|&b| b != 0) {
            return Err(ClientError::InvalidEncoding("invalid BLS12-381 G1 infinity encoding"));
        }
        return Ok(G1Affine::identity());
    }
    let sign_bit = (flag & 0x20) != 0;
    let mut x_be = *bytes;
    x_be[0] &= 0x1f;
    let x = fq_from_be_strict(&x_be)?;
    let p = G1Affine::get_point_from_x_unchecked(x, sign_bit)
        .ok_or(ClientError::InvalidEncoding("BLS12-381 G1 point not on curve"))?;
    // Ensure lexicographic y selection matches Zcash convention (y > -y iff sign_bit)
    let y_pos = if (p.y > -p.y) == sign_bit { p.y } else { -p.y };
    let pt = G1Affine::new_unchecked(x, y_pos);
    if pt.is_zero() || !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err(ClientError::InvalidEncoding("invalid BLS12-381 G1 point or subgroup"));
    }
    Ok(pt)
}

/// Strict Zcash BE compressed BLS12-381 G2 decoder (enforces canonical `Fq2`, on-curve, prime-order subgroup).
pub fn decode_zcash_g2_compressed(bytes: &[u8; 96]) -> Result<G2Affine, ClientError> {
    let flag = bytes[0] & 0xe0;
    if (flag & 0x80) == 0 || (flag & 0x40) != 0 {
        return Err(ClientError::InvalidEncoding("invalid BLS12-381 G2 compressed flags"));
    }
    let sign_bit = (flag & 0x20) != 0;
    let mut xc1_be: [u8; 48] = bytes[0..48].try_into().unwrap();
    xc1_be[0] &= 0x1f;
    let xc0_be: [u8; 48] = bytes[48..96].try_into().unwrap();
    let xc1 = fq_from_be_strict(&xc1_be)?;
    let xc0 = fq_from_be_strict(&xc0_be)?;
    let x = Fq2::new(xc0, xc1);
    let p = G2Affine::get_point_from_x_unchecked(x, sign_bit)
        .ok_or(ClientError::InvalidEncoding("BLS12-381 G2 point not on curve"))?;
    let y_larger = if p.y.c1 != Fq::from(0u64) {
        p.y.c1 > -p.y.c1
    } else {
        p.y.c0 > -p.y.c0
    };
    let y = if y_larger == sign_bit { p.y } else { -p.y };
    let pt = G2Affine::new_unchecked(x, y);
    if pt.is_zero() || !pt.is_on_curve() || !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err(ClientError::InvalidEncoding("invalid BLS12-381 G2 point or subgroup"));
    }
    Ok(pt)
}

fn fq_from_be_strict(bytes: &[u8; 48]) -> Result<Fq, ClientError> {
    use ark_ff::BigInteger;
    let f = Fq::from_be_bytes_mod_order(bytes);
    if f.into_bigint().to_bytes_be().as_slice() != bytes.as_slice() {
        return Err(ClientError::InvalidEncoding("non-canonical BLS12-381 Fq coordinate"));
    }
    Ok(f)
}

/// Verify a `192 B` compressed BLS12-381 Groth16 proof directly against `a_global` (`48 B` Zcash
/// compressed G1) and the 17 direct scalar public inputs (`vk_id = 0`) using the exact same 3-pair
/// pairing equation as `program/src/verifier.rs`.
pub fn verify_groth16_proof_192_with_vk(
    vk: &VerifyingKey<Bls12_381>,
    proof_192: &[u8; GROTH16_PROOF_LEN],
    a_global_48: &[u8; 48],
    direct_scalars: &[Fr; DIRECT_SCALAR_INPUTS],
) -> Result<bool, ClientError> {
    if vk.gamma_abc_g1.len() != 1 + TOTAL_PEAKS + DIRECT_SCALAR_INPUTS {
        return Err(ClientError::InvalidEncoding(
            "verifying key gamma_abc_g1 length does not match Audren circuit",
        ));
    }
    let neg_a = decode_zcash_g1_compressed(proof_192[0..48].try_into().unwrap(), false)?;
    let b = decode_zcash_g2_compressed(proof_192[48..144].try_into().unwrap())?;
    let c = decode_zcash_g1_compressed(proof_192[144..192].try_into().unwrap(), false)?;
    let a_global = decode_zcash_g1_compressed(a_global_48, true)?;

    let mut acc = G1Projective::from(vk.gamma_abc_g1[0]) + G1Projective::from(a_global);
    for (r, &s) in direct_scalars.iter().enumerate() {
        if s != Fr::from(0u64) {
            acc += vk.gamma_abc_g1[1 + TOTAL_PEAKS + r] * s;
        }
    }
    let vk_x = acc.into_affine();

    let proof_neg_a = Proof::<Bls12_381> { a: -neg_a, b, c };
    let lhs = Bls12_381::multi_pairing(
        [neg_a, vk_x, proof_neg_a.c],
        [proof_neg_a.b, vk.gamma_g2, vk.delta_g2],
    );
    let rhs = Bls12_381::pairing(-vk.alpha_g1, vk.beta_g2);
    Ok(lhs == rhs)
}

pub fn validate_verifier_domain(domain: &str) -> Result<(), ClientError> {
    if domain.is_empty() || domain.len() > MAX_VERIFIER_DOMAIN_BYTES {
        return Err(ClientError::InvalidEncoding(
            "verifier_domain must be 1..=128 ASCII bytes",
        ));
    }
    if !domain.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(ClientError::InvalidEncoding(
            "verifier_domain must contain only printable non-whitespace ASCII",
        ));
    }
    Ok(())
}

pub fn derive_gateway_holdings_challenge(
    verifier_domain: &str,
    mint: &[u8; 32],
    bucket_index: u64,
) -> Result<[u8; 32], ClientError> {
    validate_verifier_domain(verifier_domain)?;
    let mint_b58 = bs58::encode(mint).into_string();
    let mut h = Sha256::new();
    h.update(GATEWAY_HOLDINGS_CHALLENGE_DOMAIN);
    h.update([0u8]);
    h.update(verifier_domain.as_bytes());
    h.update([0u8]);
    h.update(mint_b58.as_bytes());
    h.update(bucket_index.to_le_bytes());
    Ok(h.finalize().into())
}

/// Deterministic, prefix-free, Solana-unspendable Mode 3 `ctx_hash` (`32 B` BE BLS12-381 Fr).
#[allow(clippy::too_many_arguments)]
pub fn compute_balance_proof_ctx_hash(
    program_id: &[u8; 32],
    pool_id: u32,
    vk_id: u8,
    mint: &[u8; 32],
    min_threshold: u64,
    sub_threshold: u64,
    sub_index: u16,
    sub_count: u16,
    verifier_domain: &str,
    challenge: &[u8; 32],
    expires_at_unix: u64,
) -> Result<[u8; 32], ClientError> {
    if min_threshold == 0 || sub_threshold == 0 {
        return Err(ClientError::InvalidProofInput(
            "min_threshold and sub_threshold must be >= 1",
        ));
    }
    if sub_count == 0 || (sub_count as usize) > MAX_BALANCE_PROOF_SUB_PROOFS || sub_index >= sub_count {
        return Err(ClientError::InvalidProofInput("invalid sub_index / sub_count"));
    }
    validate_verifier_domain(verifier_domain)?;

    let mut h = Sha256::new();
    h.update(BALANCE_PROOF_CTX_DOMAIN);
    h.update(program_id);
    h.update(pool_id.to_le_bytes());
    h.update([vk_id]);
    h.update(mint);
    h.update(min_threshold.to_le_bytes());
    h.update(sub_threshold.to_le_bytes());
    h.update(sub_index.to_le_bytes());
    h.update(sub_count.to_le_bytes());
    h.update((verifier_domain.len() as u16).to_le_bytes());
    h.update(verifier_domain.as_bytes());
    h.update(challenge);
    h.update(expires_at_unix.to_le_bytes());
    Ok(mask_to_fr_be(h.finalize().into()))
}

fn serialize_u64_decimal<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&v.to_string())
}

fn deserialize_u64_decimal<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Flex {
        Str(String),
        Num(u64),
    }
    match Flex::deserialize(d)? {
        Flex::Str(s) => {
            let bytes = s.as_bytes();
            if bytes.is_empty()
                || !bytes.iter().all(u8::is_ascii_digit)
                || (bytes.len() > 1 && bytes[0] == b'0')
            {
                return Err(serde::de::Error::custom(
                    "expected canonical unsigned decimal u64 string (no sign, whitespace, or leading zeros)",
                ));
            }
            s.parse::<u64>().map_err(serde::de::Error::custom)
        }
        Flex::Num(n) => Ok(n),
    }
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn parse_hex_exact<const N: usize>(s: &str) -> Result<[u8; N], ClientError> {
    if s.len() != N * 2 || !s.is_ascii() {
        return Err(ClientError::InvalidEncoding("invalid hex length"));
    }
    let b = s.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = (b[i * 2] as char)
            .to_digit(16)
            .ok_or(ClientError::InvalidEncoding("invalid hex char"))?;
        let lo = (b[i * 2 + 1] as char)
            .to_digit(16)
            .ok_or(ClientError::InvalidEncoding("invalid hex char"))?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

fn parse_pubkey_b58(s: &str) -> Result<[u8; 32], ClientError> {
    let bytes = bs58::decode(s)
        .into_vec()
        .map_err(|_| ClientError::InvalidEncoding("invalid base58 pubkey"))?;
    bytes
        .try_into()
        .map_err(|_| ClientError::InvalidEncoding("pubkey must decode to 32 bytes"))
}

/// One 1-or-2-note BLS12-381 Groth16 sub-proof inside a Mode 3 `ThresholdBalanceProof`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThresholdBalanceSubProof {
    #[serde(
        serialize_with = "serialize_u64_decimal",
        deserialize_with = "deserialize_u64_decimal"
    )]
    pub sub_threshold: u64,
    pub a_global_hex: String,
    pub sha256_root_hex: String,
    pub root_ring_kind: u8,
    pub root_ring_idx: u8,
    pub nullifiers_hex: [String; 2],
    pub out_commitments_hex: [String; 3],
    pub b_inner_hex: String,
    pub proof_hex: String,
}

/// Portable, self-contained Mode 3 Live ZK Proof of Holdings (`audren-balance-proof/v2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThresholdBalanceProof {
    pub schema: String,
    pub program_id: String,
    pub pool_id: u32,
    pub vk_id: u8,
    pub mint: String,
    #[serde(
        serialize_with = "serialize_u64_decimal",
        deserialize_with = "deserialize_u64_decimal"
    )]
    pub min_threshold: u64,
    pub verifier_domain: String,
    pub challenge_hex: String,
    pub expires_at_unix: u64,
    pub proofs: Vec<ThresholdBalanceSubProof>,
}

impl ThresholdBalanceProof {
    pub fn from_json_str(json: &str) -> Result<Self, ClientError> {
        serde_json::from_str(json)
            .map_err(|_| ClientError::InvalidEncoding("invalid ThresholdBalanceProof JSON"))
    }

    pub fn to_json_string(&self) -> Result<String, ClientError> {
        serde_json::to_string(self)
            .map_err(|_| ClientError::InvalidEncoding("failed to serialize ThresholdBalanceProof"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalanceProofVerifyExpectation {
    pub program_id: [u8; 32],
    pub pool_id: u32,
    pub expected_vk_id: u8,
    pub mint: [u8; 32],
    pub min_threshold: u64,
    pub verifier_domain: String,
    pub challenge: [u8; 32],
    /// When `check_expiry` is `true`: if `now_unix_override` is `None`, live wall-clock
    /// `SystemTime::now()` is read on EVERY verification call (so long-lived verifier configs
    /// never freeze time). Set `with_now_unix(...)` for deterministic test clocks.
    pub now_unix_override: Option<u64>,
    pub check_expiry: bool,
    pub require_expiry: bool,
    /// When `false` (default, fail-closed), retired-VK checkpoints are rejected if the pool's
    /// live `GlobalRootHistory.vk_id` has rotated past `proof.vk_id`.
    pub allow_retired_vk_checkpoints: bool,
    pub max_sub_proofs: usize,
}

impl BalanceProofVerifyExpectation {
    pub fn new(
        mint: [u8; 32],
        min_threshold: u64,
        verifier_domain: impl Into<String>,
        challenge: [u8; 32],
    ) -> Self {
        Self {
            program_id: AUDREN_PROGRAM_ID,
            pool_id: 0,
            expected_vk_id: VK_ID_DEFAULT,
            mint,
            min_threshold,
            verifier_domain: verifier_domain.into(),
            challenge,
            now_unix_override: None,
            check_expiry: true,
            require_expiry: false,
            allow_retired_vk_checkpoints: false,
            max_sub_proofs: MAX_BALANCE_PROOF_SUB_PROOFS,
        }
    }

    pub fn with_expected_vk_id(mut self, vk_id: u8) -> Self {
        self.expected_vk_id = vk_id;
        self
    }

    pub fn with_now_unix(mut self, now_unix: u64) -> Self {
        self.now_unix_override = Some(now_unix);
        self.check_expiry = true;
        self
    }

    pub fn without_expiry_check(mut self) -> Self {
        self.now_unix_override = None;
        self.check_expiry = false;
        self
    }

    fn effective_now_unix(&self) -> Option<u64> {
        if !self.check_expiry {
            return None;
        }
        Some(self.now_unix_override.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(u64::MAX)
        }))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedBalanceProofSummary {
    pub program_id: [u8; 32],
    pub pool_id: u32,
    pub vk_id: u8,
    pub mint: [u8; 32],
    pub proven_threshold: u64,
    pub sum_sub_thresholds: u128,
    pub sub_proof_count: usize,
    pub unique_nullifiers: Vec<[u8; 32]>,
    pub roots: Vec<(u8, u8, [u8; 48], [u8; 32])>,
    pub expires_at_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalanceProofRpcAccounts {
    pub roots_pda: Address,
    pub checkpoint_pdas: Vec<([u8; 48], [u8; 32], Address)>,
    pub nullifier_pdas: Vec<([u8; 32], Address)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RootVerificationSource {
    RootHistory,
    Checkpoint,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRootProvenance {
    pub a_global: [u8; 48],
    pub root_slot: u64,
    pub source: RootVerificationSource,
    pub archived_slot: Option<u64>,
    /// `true` when on-chain state (`epoch_ring`, `slot_ring` tip, or `RootCheckpoint`) explicitly
    /// verified `sha256_root` alongside `a_global`; `false` for older `slot_ring` entries which
    /// retain only `a_global` + `slot`.
    pub sha256_root_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnChainBalanceProofResult {
    pub summary: VerifiedBalanceProofSummary,
    pub verified_at_slot: Option<u64>,
    pub roots: Vec<VerifiedRootProvenance>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdProofPlanChunk {
    pub notes: Vec<OwnedNote>,
    pub sub_threshold: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdProofPlan {
    pub min_threshold: u64,
    pub total_covered: u128,
    pub chunks: Vec<ThresholdProofPlanChunk>,
}

pub fn plan_threshold_balance_proof_excluding(
    same_mint_notes: &[OwnedNote],
    min_threshold: u64,
    max_sub_proofs: usize,
    stable_bundle_index: Option<u64>,
    exclude_nullifiers: &[[u8; 32]],
) -> Option<ThresholdProofPlan> {
    if min_threshold == 0 || max_sub_proofs == 0 || max_sub_proofs > MAX_BALANCE_PROOF_SUB_PROOFS {
        return None;
    }
    let excluded: HashSet<[u8; 32]> = exclude_nullifiers.iter().copied().collect();
    let mut seen = HashSet::new();
    let mut normalized = Vec::new();
    let mut expected_mint: Option<[u8; 32]> = None;
    let mut expected_pool: Option<u32> = None;
    for n in same_mint_notes {
        if n.spent || !n.authenticated || n.amount == 0 || excluded.contains(&n.nullifier) {
            continue;
        }
        match expected_mint {
            None => expected_mint = Some(n.mint),
            Some(m) if m != n.mint => return None,
            _ => {}
        }
        match expected_pool {
            None => expected_pool = Some(n.pool_id),
            Some(p) if p != n.pool_id => return None,
            _ => {}
        }
        if seen.insert((n.pool_id, n.bundle_index, n.slot_in_bundle)) {
            normalized.push(n.clone());
        }
    }
    if normalized.is_empty() {
        return None;
    }
    let settled: Vec<OwnedNote> = normalized
        .iter()
        .filter(|n| stable_bundle_index.map(|sb| n.bundle_index < sb).unwrap_or(true))
        .cloned()
        .collect();
    let req128 = min_threshold as u128;

    for pool in [&settled, &normalized] {
        if pool.is_empty() {
            continue;
        }
        let mut asc = pool.clone();
        asc.sort_by_key(|n| (n.amount, n.bundle_index, n.slot_in_bundle));
        if let Some(best) = asc.iter().find(|n| n.amount >= min_threshold) {
            return Some(ThresholdProofPlan {
                min_threshold,
                total_covered: best.amount as u128,
                chunks: vec![ThresholdProofPlanChunk {
                    notes: vec![best.clone()],
                    sub_threshold: min_threshold,
                }],
            });
        }
        let mut best_pair: Option<(u128, usize, usize)> = None;
        // Codex R10 #15: Exact O(n) two-pointer scan on ascending-sorted notes finds the minimum-overshoot
        // 2-note pair without O(n^2) stalls on heavily fragmented wallets.
        if asc.len() >= 2 {
            let mut lo = 0usize;
            let mut hi = asc.len() - 1;
            while lo < hi {
                let sum = (asc[lo].amount as u128) + (asc[hi].amount as u128);
                if sum >= req128 {
                    let excess = sum - req128;
                    if best_pair.is_none_or(|(be, bi, bj)| {
                        excess < be || (excess == be && (lo < bi || (lo == bi && hi < bj)))
                    }) {
                        best_pair = Some((excess, lo, hi));
                    }
                    hi -= 1;
                } else {
                    lo += 1;
                }
            }
        }
        if let Some((_, i, j)) = best_pair {
            return Some(ThresholdProofPlan {
                min_threshold,
                total_covered: (asc[i].amount as u128) + (asc[j].amount as u128),
                chunks: vec![ThresholdProofPlanChunk {
                    notes: vec![asc[i].clone(), asc[j].clone()],
                    sub_threshold: min_threshold,
                }],
            });
        }
        let mut desc = pool.clone();
        desc.sort_by(|a, b| b.amount.cmp(&a.amount).then_with(|| a.bundle_index.cmp(&b.bundle_index)));
        let mut chosen = Vec::new();
        let mut running = 0u128;
        for n in desc.into_iter().take(max_sub_proofs * 2) {
            running += n.amount as u128;
            chosen.push(n);
            if running >= req128 {
                break;
            }
        }
        if running >= req128 {
            let mut chunks = Vec::new();
            let mut remaining = min_threshold;
            let mut idx = 0;
            while idx < chosen.len() && remaining > 0 {
                let end = (idx + 2).min(chosen.len());
                let slice = &chosen[idx..end];
                let sum: u128 = slice.iter().map(|n| n.amount as u128).sum();
                let take = (remaining as u128).min(sum) as u64;
                chunks.push(ThresholdProofPlanChunk {
                    notes: slice.to_vec(),
                    sub_threshold: take,
                });
                remaining = remaining.saturating_sub(take);
                idx = end;
            }
            if remaining == 0 && chunks.len() <= max_sub_proofs {
                return Some(ThresholdProofPlan {
                    min_threshold,
                    total_covered: running,
                    chunks,
                });
            }
        }
    }
    None
}

/// Generate a complete Mode 3 `ThresholdBalanceProof` (`audren-balance-proof/v2`) directly from
/// `CompactWalletStore`, raw `TreeState`, and `GlobalRootHistory`.
#[allow(clippy::too_many_arguments)]
pub fn prove_threshold_balance_from_store_with_rng<R: RngCore + CryptoRng>(
    prover: &AudrenProver,
    keys: &AudrenKeys,
    store: &CompactWalletStore,
    tree_raw: &[u8],
    root_history: &GlobalRootHistory,
    program_id: &[u8; 32],
    mint: &[u8; 32],
    min_threshold: u64,
    verifier_domain: &str,
    challenge: &[u8; 32],
    expires_at_unix: u64,
    max_sub_proofs: usize,
    rng: &mut R,
) -> Result<ThresholdBalanceProof, ClientError> {
    let notes_for_mint: Vec<OwnedNote> = store
        .unspent_notes(Some(mint))
        .into_iter()
        .cloned()
        .collect();
    let tree_hdr = crate::scanner::decode_tree_header_with_optional_stable(tree_raw)?;
    let plan = plan_threshold_balance_proof_excluding(
        &notes_for_mint,
        min_threshold,
        max_sub_proofs,
        Some(tree_hdr.stable_bundle_index),
        &[],
    )
    .ok_or(ClientError::InvalidProofInput(
        "insufficient shielded balance to satisfy min_threshold",
    ))?;

    let spend_sk = Zeroizing::new(keys.spend_sk_fr()?);
    let tx_asset_id = derive_asset_id(mint);
    let sub_count = plan.chunks.len() as u16;
    let mut sub_proofs = Vec::with_capacity(plan.chunks.len());

    let sample_nz = |r: &mut R| -> Fr {
        loop {
            let mut b = [0u8; 32];
            r.fill_bytes(&mut b);
            let f = Fr::from_be_bytes_mod_order(&mask_to_fr_be(b));
            if f != Fr::from(0u64) {
                return f;
            }
        }
    };

    for (idx, chunk) in plan.chunks.iter().enumerate() {
        let note_refs: Vec<&OwnedNote> = chunk.notes.iter().collect();
        let (snap, mut paths): (RootSnapshotChoice, _) = store
            .build_witnesses_from_tree_and_roots_with_vk(
                &note_refs,
                tree_raw,
                root_history,
                &prover.vk,
            )?;
        let peaks_fr = snap.peaks_fr()?;

        let in0 = chunk.notes[0].to_input_witness(*spend_sk, paths.remove(0))?;
        let in1 = if chunk.notes.len() == 2 {
            chunk.notes[1].to_input_witness(*spend_sk, paths.remove(0))?
        } else {
            JoinSplitInputWitness::dummy(*spend_sk, tx_asset_id, sample_nz(rng))
        };

        let chunk_sum: u64 = chunk
            .notes
            .iter()
            .try_fold(0u64, |acc, n| acc.checked_add(n.amount))
            .ok_or(ClientError::InvalidProofInput("chunk note amounts overflow u64"))?;
        let excess = chunk_sum.saturating_sub(chunk.sub_threshold);
        let out0 = if excess > 0 {
            JoinSplitOutputWitness {
                is_active: true,
                stealth_owner: sample_nz(rng),
                asset_id: tx_asset_id,
                amount: excess,
                blinding: sample_nz(rng),
            }
        } else {
            JoinSplitOutputWitness::inactive(tx_asset_id)
        };

        let ctx_be = compute_balance_proof_ctx_hash(
            program_id,
            store.pool_id,
            root_history.vk_id,
            mint,
            min_threshold,
            chunk.sub_threshold,
            idx as u16,
            sub_count,
            verifier_domain,
            challenge,
            expires_at_unix,
        )?;
        let ctx_fr = fr_from_be_bytes_strict(&ctx_be).ok_or(ClientError::InvalidFieldElement)?;

        let mut circuit = JoinSplitRedundantForestCircuit {
            peaks: peaks_fr,
            tx_asset_id,
            public_asset_id: tx_asset_id,
            public_amount_out: chunk.sub_threshold,
            relayer_fee_amount: 0,
            ctx_hash: ctx_fr,
            omit_nf1: false,
            exec_params: None,
            canary_flag: Fr::from(0u64),
            inputs: [in0, in1],
            outputs: [
                out0,
                JoinSplitOutputWitness::inactive(tx_asset_id),
                JoinSplitOutputWitness::inactive(tx_asset_id),
            ],
        };
        let mut seed = Zeroizing::new([0u8; 32]);
        loop {
            rng.fill_bytes(&mut *seed);
            if *seed != [0u8; 32] {
                break;
            }
        }
        let prove_res = prover.try_prove_with_seed(circuit.clone(), *seed);
        circuit.zeroize_secrets();
        let bundle = prove_res?;
        if bundle.a_global != snap.a_global {
            return Err(ClientError::InvalidProofInput(
                "prover verifying key does not match on-chain GlobalRootHistory A_global",
            ));
        }

        sub_proofs.push(ThresholdBalanceSubProof {
            sub_threshold: chunk.sub_threshold,
            a_global_hex: to_hex(&snap.a_global),
            sha256_root_hex: to_hex(&snap.sha256_root),
            root_ring_kind: snap.ring_kind,
            root_ring_idx: snap.ring_idx,
            nullifiers_hex: [to_hex(&bundle.nf0), to_hex(&bundle.nf1)],
            out_commitments_hex: [
                to_hex(&bundle.cm0),
                to_hex(&bundle.cm1),
                to_hex(&bundle.cm2),
            ],
            b_inner_hex: to_hex(&bundle.b_inner),
            proof_hex: to_hex(&bundle.proof_192),
        });
    }

    Ok(ThresholdBalanceProof {
        schema: BALANCE_PROOF_SCHEMA.to_string(),
        program_id: bs58::encode(program_id).into_string(),
        pool_id: store.pool_id,
        vk_id: root_history.vk_id,
        mint: bs58::encode(mint).into_string(),
        min_threshold,
        verifier_domain: verifier_domain.to_string(),
        challenge_hex: to_hex(challenge),
        expires_at_unix,
        proofs: sub_proofs,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn prove_threshold_balance_from_store_os_rng(
    prover: &AudrenProver,
    keys: &AudrenKeys,
    store: &CompactWalletStore,
    tree_raw: &[u8],
    root_history: &GlobalRootHistory,
    program_id: &[u8; 32],
    mint: &[u8; 32],
    min_threshold: u64,
    verifier_domain: &str,
    challenge: &[u8; 32],
    expires_at_unix: u64,
    max_sub_proofs: usize,
) -> Result<ThresholdBalanceProof, ClientError> {
    let mut rng = OsRng;
    prove_threshold_balance_from_store_with_rng(
        prover,
        keys,
        store,
        tree_raw,
        root_history,
        program_id,
        mint,
        min_threshold,
        verifier_domain,
        challenge,
        expires_at_unix,
        max_sub_proofs,
        &mut rng,
    )
}

/// Step 1 of 2 (crypto-only): verify a Mode 3 `ThresholdBalanceProof` (`audren-balance-proof/v2`)
/// offline against `vk` (`proof.vk_id == expect.expected_vk_id`), enforcing distinct nullifiers,
/// threshold sum, live wall-clock expiry, and BLS12-381 Groth16 pairing checks.
///
/// SECURITY WARNING: This check alone does NOT verify that the claimed `a_global` exists on-chain
/// or that the notes are unspent. Always complete Step 2 via [`verify_balance_proof_on_chain_state`]
/// — or use the single-call [`verify_threshold_balance_proof_end_to_end_with_vk`].
pub fn verify_threshold_balance_proof_crypto_with_vk(
    vk: &VerifyingKey<Bls12_381>,
    proof: &ThresholdBalanceProof,
    expect: &BalanceProofVerifyExpectation,
) -> Result<VerifiedBalanceProofSummary, ClientError> {
    if proof.schema != BALANCE_PROOF_SCHEMA {
        return Err(ClientError::InvalidEncoding("unsupported balance proof schema"));
    }
    if proof.vk_id != expect.expected_vk_id {
        return Err(ClientError::InvalidEncoding("balance proof vk_id mismatch"));
    }
    let prog_id = parse_pubkey_b58(&proof.program_id)?;
    let mint = parse_pubkey_b58(&proof.mint)?;
    let challenge = parse_hex_exact::<32>(&proof.challenge_hex)?;
    if prog_id != expect.program_id
        || proof.pool_id != expect.pool_id
        || mint != expect.mint
        || proof.min_threshold < expect.min_threshold
        || proof.verifier_domain != expect.verifier_domain
        || challenge != expect.challenge
    {
        return Err(ClientError::InvalidProofInput(
            "balance proof parameters do not match expectation",
        ));
    }
    if expect.require_expiry && proof.expires_at_unix == 0 {
        return Err(ClientError::InvalidProofInput("balance proof expiry required"));
    }
    if let Some(now) = expect.effective_now_unix() {
        if proof.expires_at_unix != 0 && now > proof.expires_at_unix {
            return Err(ClientError::InvalidProofInput("balance proof expired"));
        }
    }
    let max_sub = expect.max_sub_proofs.clamp(1, MAX_BALANCE_PROOF_SUB_PROOFS);
    if proof.proofs.is_empty() || proof.proofs.len() > max_sub {
        return Err(ClientError::InvalidProofInput("invalid sub-proof count"));
    }

    let asset_id = derive_asset_id(&mint);
    let sub_count = proof.proofs.len() as u16;
    let mut sum_sub: u128 = 0;
    let mut seen_nfs: HashSet<[u8; 32]> = HashSet::new();
    let mut unique_nullifiers: Vec<[u8; 32]> = Vec::new();
    let mut roots: Vec<(u8, u8, [u8; 48], [u8; 32])> = Vec::new();

    for (idx, sp) in proof.proofs.iter().enumerate() {
        if sp.sub_threshold == 0 {
            return Err(ClientError::InvalidProofInput("sub_threshold must be >= 1"));
        }
        crate::instructions::validate_root_ring(sp.root_ring_kind, sp.root_ring_idx)?;
        let a_global = parse_hex_exact::<48>(&sp.a_global_hex)?;
        let sha256_root = parse_hex_exact::<32>(&sp.sha256_root_hex)?;
        let nf0_b = parse_hex_exact::<32>(&sp.nullifiers_hex[0])?;
        let nf1_b = parse_hex_exact::<32>(&sp.nullifiers_hex[1])?;
        if nf0_b == [0u8; 32] {
            return Err(ClientError::InvalidProofInput("nf0 must be non-zero"));
        }
        if !seen_nfs.insert(nf0_b) {
            return Err(ClientError::InvalidProofInput("duplicate nullifier across bundle"));
        }
        unique_nullifiers.push(nf0_b);
        if nf1_b != [0u8; 32] {
            if !seen_nfs.insert(nf1_b) {
                return Err(ClientError::InvalidProofInput("duplicate nullifier across bundle"));
            }
            unique_nullifiers.push(nf1_b);
        }

        let cm0_b = parse_hex_exact::<32>(&sp.out_commitments_hex[0])?;
        let cm1_b = parse_hex_exact::<32>(&sp.out_commitments_hex[1])?;
        let cm2_b = parse_hex_exact::<32>(&sp.out_commitments_hex[2])?;
        let b_inner_b = parse_hex_exact::<32>(&sp.b_inner_hex)?;
        let proof_192 = parse_hex_exact::<GROTH16_PROOF_LEN>(&sp.proof_hex)?;

        let nf0 = fr_from_be_bytes_strict(&nf0_b).ok_or(ClientError::InvalidFieldElement)?;
        let nf1 = fr_from_be_bytes_strict(&nf1_b).ok_or(ClientError::InvalidFieldElement)?;
        let cm0 = fr_from_be_bytes_strict(&cm0_b).ok_or(ClientError::InvalidFieldElement)?;
        let cm1 = fr_from_be_bytes_strict(&cm1_b).ok_or(ClientError::InvalidFieldElement)?;
        let cm2 = fr_from_be_bytes_strict(&cm2_b).ok_or(ClientError::InvalidFieldElement)?;
        let b_inner = fr_from_be_bytes_strict(&b_inner_b).ok_or(ClientError::InvalidFieldElement)?;

        let any_out = cm0_b != [0u8; 32] || cm1_b != [0u8; 32] || cm2_b != [0u8; 32];
        let exp_b_inner = if any_out {
            compute_transact_bundle(cm0, cm1, cm2, nf0)
        } else {
            Fr::from(0u64)
        };
        if b_inner != exp_b_inner {
            return Err(ClientError::InvalidProofInput("b_inner commitment mismatch"));
        }

        let ctx_be = compute_balance_proof_ctx_hash(
            &prog_id,
            proof.pool_id,
            proof.vk_id,
            &mint,
            proof.min_threshold,
            sp.sub_threshold,
            idx as u16,
            sub_count,
            &proof.verifier_domain,
            &challenge,
            proof.expires_at_unix,
        )?;
        let ctx_fr = fr_from_be_bytes_strict(&ctx_be).ok_or(ClientError::InvalidFieldElement)?;

        let scalars = JoinSplitDirectScalars {
            nf0,
            nf1,
            cm0,
            cm1,
            cm2,
            b_inner,
            exec_pre: Fr::from(0u64),
            out_pre: Fr::from(0u64),
            rfd_pre: Fr::from(0u64),
            public_asset_id: asset_id,
            out_asset_id: Fr::from(0u64),
            out_stealth_owner: Fr::from(0u64),
            out_blinding: Fr::from(0u64),
            rfd_blinding: Fr::from(0u64),
            packed_amounts_mode: pack_public_amounts_mode(sp.sub_threshold, 0, false),
            ctx_hash: ctx_fr,
            canary_flag: Fr::from(0u64),
        };
        let ok = verify_groth16_proof_192_with_vk(vk, &proof_192, &a_global, &scalars.to_array())?;
        if !ok {
            return Err(ClientError::Crypto("BLS12-381 Groth16 balance proof invalid"));
        }

        sum_sub += u128::from(sp.sub_threshold);
        roots.push((sp.root_ring_kind, sp.root_ring_idx, a_global, sha256_root));
    }

    if sum_sub < u128::from(proof.min_threshold) {
        return Err(ClientError::InvalidProofInput(
            "sum of sub_thresholds is below min_threshold",
        ));
    }

    Ok(VerifiedBalanceProofSummary {
        program_id: prog_id,
        pool_id: proof.pool_id,
        vk_id: proof.vk_id,
        mint,
        proven_threshold: proof.min_threshold,
        sum_sub_thresholds: sum_sub,
        sub_proof_count: proof.proofs.len(),
        unique_nullifiers,
        roots,
        expires_at_unix: proof.expires_at_unix,
    })
}

pub fn verify_threshold_balance_proof_crypto(
    proof: &ThresholdBalanceProof,
    expect: &BalanceProofVerifyExpectation,
) -> Result<VerifiedBalanceProofSummary, ClientError> {
    if expect.expected_vk_id != VK_ID_DEFAULT {
        return Err(ClientError::InvalidProofInput(
            "default verifier supports only vk_id = 0; call verify_threshold_balance_proof_crypto_with_vk for rotated keys",
        ));
    }
    verify_threshold_balance_proof_crypto_with_vk(vk_joinsplit_default(), proof, expect)
}

/// Derive all Solana accounts required for a single-batch `getMultipleAccounts` live verification.
pub fn derive_balance_proof_rpc_accounts(
    summary: &VerifiedBalanceProofSummary,
) -> BalanceProofRpcAccounts {
    let pid = Address::new_from_array(summary.program_id);
    let (roots_pda, _) = derive_roots_pda(&pid, summary.pool_id);
    let mut seen_roots = HashSet::new();
    let mut checkpoint_pdas = Vec::new();
    for &(_, _, a_global, sha256_root) in &summary.roots {
        if seen_roots.insert((a_global, sha256_root)) {
            let (cp_pda, _) = derive_root_checkpoint_pda(
                &pid,
                summary.pool_id,
                summary.vk_id,
                &a_global,
                &sha256_root,
            );
            checkpoint_pdas.push((a_global, sha256_root, cp_pda));
        }
    }
    let nullifier_pdas = summary
        .unique_nullifiers
        .iter()
        .map(|nf| (*nf, derive_nullifier_pda(&pid, summary.pool_id, nf).0))
        .collect();
    BalanceProofRpcAccounts {
        roots_pda,
        checkpoint_pdas,
        nullifier_pdas,
    }
}

/// Verify a `VerifiedBalanceProofSummary` against live on-chain `GlobalRootHistory`, optional
/// permanent `RootCheckpoint` accounts, and `NullifierPDA` unspentness (`owner != program_id`).
///
/// Fails closed if `history.vk_id != summary.vk_id` (retiring compromised/rotated keys).
pub fn verify_balance_proof_on_chain_state(
    summary: &VerifiedBalanceProofSummary,
    roots_raw: &[u8],
    checkpoints_raw: &[Option<&[u8]>],
    nullifiers_owned_by_program: &[bool],
    verified_at_slot: Option<u64>,
) -> Result<OnChainBalanceProofResult, ClientError> {
    verify_balance_proof_on_chain_state_with_policy(
        summary,
        roots_raw,
        checkpoints_raw,
        nullifiers_owned_by_program,
        verified_at_slot,
        false,
    )
}

/// Same as [`verify_balance_proof_on_chain_state`], with explicit control over whether archived
/// `RootCheckpoint`s from a retired `vk_id` are accepted (`allow_retired_vk_checkpoints = false`
/// is strongly recommended for live holdings verification).
pub fn verify_balance_proof_on_chain_state_with_policy(
    summary: &VerifiedBalanceProofSummary,
    roots_raw: &[u8],
    checkpoints_raw: &[Option<&[u8]>],
    nullifiers_owned_by_program: &[bool],
    verified_at_slot: Option<u64>,
    allow_retired_vk_checkpoints: bool,
) -> Result<OnChainBalanceProofResult, ClientError> {
    if nullifiers_owned_by_program.len() != summary.unique_nullifiers.len() {
        return Err(ClientError::InvalidEncoding("nullifier status slice length mismatch"));
    }
    if nullifiers_owned_by_program.iter().any(|&spent| spent) {
        return Err(ClientError::InvalidProofInput(
            "one or more proven notes have already been spent on-chain",
        ));
    }
    let history = crate::scanner::decode_global_root_history_boxed(roots_raw)?;
    crate::scanner::validate_global_root_history(&history, summary.pool_id)?;

    let active_vk_matches = history.vk_id == summary.vk_id;
    if !active_vk_matches && !allow_retired_vk_checkpoints {
        return Err(ClientError::InvalidProofInput(
            "balance proof vk_id has been retired on-chain by GlobalRootHistory",
        ));
    }

    let mut cp_map: std::collections::HashMap<([u8; 48], [u8; 32]), RootCheckpoint> =
        std::collections::HashMap::new();
    for raw in checkpoints_raw.iter().flatten() {
        if let Ok(cp) = crate::scanner::decode_root_checkpoint(raw) {
            let vk_allowed = cp.vk_id == summary.vk_id
                && (active_vk_matches || allow_retired_vk_checkpoints);
            if cp.pool_id == summary.pool_id && vk_allowed {
                cp_map.insert((cp.a_global, cp.sha256_root), cp);
            }
        }
    }

    let check_slot_entry = |idx: usize, a_global: [u8; 48], sha256_root: [u8; 32]| {
        let e = history.slot_ring[idx];
        if e.a_global != a_global {
            return None;
        }
        let is_tip = idx == (history.slot_cursor as usize);
        if is_tip && history.latest_sha256_root != sha256_root {
            return None;
        }
        Some(VerifiedRootProvenance {
            a_global,
            root_slot: e.slot,
            source: RootVerificationSource::RootHistory,
            archived_slot: None,
            sha256_root_verified: is_tip,
        })
    };

    let check_epoch_entry = |idx: usize, a_global: [u8; 48], sha256_root: [u8; 32]| {
        let e = history.epoch_ring[idx];
        if e.a_global != a_global || e.sha256_root != sha256_root {
            return None;
        }
        Some(VerifiedRootProvenance {
            a_global,
            root_slot: e.slot,
            source: RootVerificationSource::RootHistory,
            archived_slot: None,
            sha256_root_verified: true,
        })
    };

    let mut proven_roots = Vec::with_capacity(summary.roots.len());
    for &(ring_kind, ring_idx, a_global, sha256_root) in &summary.roots {
        // Prefer evidence that cryptographically authenticates BOTH `(a_global, sha256_root)`
        // (`epoch_ring`, `slot_ring` tip, or `RootCheckpoint`) before falling back to an older
        // `slot_ring` entry where only `a_global` is stored on-chain.
        let mut matched_full: Option<VerifiedRootProvenance> = None;
        let mut matched_slot_only: Option<VerifiedRootProvenance> = None;
        fn record_candidate(
            matched_full: &mut Option<VerifiedRootProvenance>,
            matched_slot_only: &mut Option<VerifiedRootProvenance>,
            cand: VerifiedRootProvenance,
        ) {
            if cand.sha256_root_verified {
                if matched_full.is_none() {
                    *matched_full = Some(cand);
                }
            } else if matched_slot_only.is_none() {
                *matched_slot_only = Some(cand);
            }
        }

        if active_vk_matches {
            if ring_kind == ROOT_RING_EPOCH
                && (ring_idx as usize) < (history.epoch_count as usize)
            {
                if let Some(m) = check_epoch_entry(ring_idx as usize, a_global, sha256_root) {
                    record_candidate(&mut matched_full, &mut matched_slot_only, m);
                }
            } else if ring_kind == ROOT_RING_SLOT
                && (ring_idx as usize) < (history.slot_count as usize)
            {
                if let Some(m) = check_slot_entry(ring_idx as usize, a_global, sha256_root) {
                    record_candidate(&mut matched_full, &mut matched_slot_only, m);
                }
            }
            if matched_full.is_none() {
                for i in 0..(history.epoch_count as usize).min(EPOCH_RING_LEN) {
                    if let Some(m) = check_epoch_entry(i, a_global, sha256_root) {
                        record_candidate(&mut matched_full, &mut matched_slot_only, m);
                        break;
                    }
                }
            }
            if matched_full.is_none() {
                if let Some(m) =
                    check_slot_entry(history.slot_cursor as usize, a_global, sha256_root)
                {
                    record_candidate(&mut matched_full, &mut matched_slot_only, m);
                }
            }
            if matched_full.is_none() && matched_slot_only.is_none() {
                for i in 0..(history.slot_count as usize).min(SLOT_RING_LEN) {
                    if let Some(m) = check_slot_entry(i, a_global, sha256_root) {
                        record_candidate(&mut matched_full, &mut matched_slot_only, m);
                        if matched_full.is_some() {
                            break;
                        }
                    }
                }
            }
        }
        if matched_full.is_none() {
            if let Some(cp) = cp_map.get(&(a_global, sha256_root)) {
                record_candidate(
                    &mut matched_full,
                    &mut matched_slot_only,
                    VerifiedRootProvenance {
                        a_global,
                        root_slot: cp.root_slot,
                        source: RootVerificationSource::Checkpoint,
                        archived_slot: Some(cp.archived_slot),
                        sha256_root_verified: true,
                    },
                );
            }
        }
        let prov = matched_full.or(matched_slot_only).ok_or(ClientError::WitnessNotFound(
            "proven A_global not found in GlobalRootHistory or RootCheckpoint",
        ))?;
        proven_roots.push(prov);
    }

    Ok(OnChainBalanceProofResult {
        summary: summary.clone(),
        verified_at_slot,
        roots: proven_roots,
    })
}

/// Recommended single-call Mode 3 verifier: checks BOTH BLS12-381 Groth16 cryptography AND live
/// on-chain `GlobalRootHistory` / `RootCheckpoint` / `NullifierPDA` unspentness together.
#[allow(clippy::too_many_arguments)]
pub fn verify_threshold_balance_proof_end_to_end_with_vk(
    vk: &VerifyingKey<Bls12_381>,
    proof: &ThresholdBalanceProof,
    expect: &BalanceProofVerifyExpectation,
    roots_raw: &[u8],
    checkpoints_raw: &[Option<&[u8]>],
    nullifiers_owned_by_program: &[bool],
    verified_at_slot: Option<u64>,
) -> Result<OnChainBalanceProofResult, ClientError> {
    let summary = verify_threshold_balance_proof_crypto_with_vk(vk, proof, expect)?;
    verify_balance_proof_on_chain_state_with_policy(
        &summary,
        roots_raw,
        checkpoints_raw,
        nullifiers_owned_by_program,
        verified_at_slot,
        expect.allow_retired_vk_checkpoints,
    )
}

/// Recommended single-call Mode 3 verifier against the canonical `vk_id = 0` key.
pub fn verify_threshold_balance_proof_end_to_end(
    proof: &ThresholdBalanceProof,
    expect: &BalanceProofVerifyExpectation,
    roots_raw: &[u8],
    checkpoints_raw: &[Option<&[u8]>],
    nullifiers_owned_by_program: &[bool],
    verified_at_slot: Option<u64>,
) -> Result<OnChainBalanceProofResult, ClientError> {
    if expect.expected_vk_id != VK_ID_DEFAULT {
        return Err(ClientError::InvalidProofInput(
            "default verifier supports only vk_id = 0; call verify_threshold_balance_proof_end_to_end_with_vk for rotated keys",
        ));
    }
    verify_threshold_balance_proof_end_to_end_with_vk(
        vk_joinsplit_default(),
        proof,
        expect,
        roots_raw,
        checkpoints_raw,
        nullifiers_owned_by_program,
        verified_at_slot,
    )
}

/// Encode a `ThresholdBalanceProof` into compact base64url (no padding) for HTTP headers
/// (`X-Audren-Holdings-Proof`), enforcing `<= MAX_BALANCE_PROOF_HEADER_BYTES = 16,384 B`.
pub fn encode_balance_proof_header(proof: &ThresholdBalanceProof) -> Result<String, ClientError> {
    let json = proof.to_json_string()?;
    let b64 = base64url_encode(json.as_bytes());
    if b64.len() > MAX_BALANCE_PROOF_HEADER_BYTES {
        return Err(ClientError::InvalidEncoding(
            "encoded balance proof header exceeds MAX_BALANCE_PROOF_HEADER_BYTES (16,384 B)",
        ));
    }
    Ok(b64)
}

pub fn decode_balance_proof_header(header: &str) -> Result<ThresholdBalanceProof, ClientError> {
    let trimmed = header.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_BALANCE_PROOF_HEADER_BYTES {
        return Err(ClientError::InvalidEncoding("invalid balance proof header length"));
    }
    let bytes = base64url_decode(trimmed)?;
    let json = core::str::from_utf8(&bytes)
        .map_err(|_| ClientError::InvalidEncoding("invalid UTF-8 in balance proof header"))?;
    ThresholdBalanceProof::from_json_str(json)
}

fn base64url_encode(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(T[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(T[(n & 63) as usize] as char);
        }
    }
    out
}

fn base64url_decode(s: &str) -> Result<Vec<u8>, ClientError> {
    let mut vals = Vec::with_capacity(s.len());
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(ClientError::InvalidEncoding("invalid base64url char")),
        };
        vals.push(v);
    }
    if vals.len() % 4 == 1 {
        return Err(ClientError::InvalidEncoding("invalid base64url length"));
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        let n = (u32::from(chunk[0]) << 18)
            | (u32::from(chunk[1]) << 12)
            | (if chunk.len() > 2 { u32::from(chunk[2]) << 6 } else { 0 })
            | (if chunk.len() > 3 { u32::from(chunk[3]) } else { 0 });
        out.push(((n >> 16) & 0xff) as u8);
        if chunk.len() > 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if chunk.len() > 3 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threshold_decimal_deserializer_rejects_non_canonical_sign_and_leading_zeros() {
        let base = serde_json::json!({
            "schema": "audren-balance-proof/v2",
            "programId": "AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3",
            "poolId": 0,
            "vkId": 0,
            "mint": "So11111111111111111111111111111111111111112",
            "minThreshold": "20000000000",
            "verifierDomain": "gateway.audren.xyz",
            "challengeHex": "00".repeat(32),
            "expiresAtUnix": 1900000000u64,
            "proofs": [{
                "subThreshold": "20000000000",
                "aGlobalHex": "00".repeat(48),
                "sha256RootHex": "00".repeat(32),
                "rootRingKind": 0,
                "rootRingIdx": 0,
                "nullifiersHex": ["00".repeat(32), "00".repeat(32)],
                "outCommitmentsHex": ["00".repeat(32), "00".repeat(32), "00".repeat(32)],
                "bInnerHex": "00".repeat(32),
                "proofHex": "00".repeat(192)
            }]
        });
        assert!(serde_json::from_value::<ThresholdBalanceProof>(base.clone()).is_ok());

        for bad in ["+20000000000", "020000000000", " 20000000000", "20000000000 ", ""] {
            let mut v_min = base.clone();
            v_min["minThreshold"] = serde_json::Value::String(bad.into());
            assert!(
                serde_json::from_value::<ThresholdBalanceProof>(v_min).is_err(),
                "minThreshold `{bad}` must be rejected"
            );
            let mut v_sub = base.clone();
            v_sub["proofs"][0]["subThreshold"] = serde_json::Value::String(bad.into());
            assert!(
                serde_json::from_value::<ThresholdBalanceProof>(v_sub).is_err(),
                "subThreshold `{bad}` must be rejected"
            );
        }
    }
}
