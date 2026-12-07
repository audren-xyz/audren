//! Mode 3: Live Zero-Knowledge Proof of Holdings & Threshold Proofs (`audren-balance-proof/v1`).
//!
//! Reuses the frozen `JoinSplit4AryCircuit` (`vk_id = 0`, `17,861` R1CS, `192 B` compressed BN254
//! Groth16 proof) completely off-chain — requiring ZERO on-chain program changes, ZERO new trusted
//! setup ceremony, and ZERO second proving key — to prove:
//!
//! - **Hidden Asset Ownership (`min_threshold = 1`):** *"I currently hold a non-zero shielded
//!   balance of asset `mint` in Pool #`pool_id`, without revealing how much."*
//! - **Threshold Holdings (`min_threshold = X`):** *"I currently hold at least `X` base units of
//!   asset `mint` (e.g. `>= 20 SOL` or `>= 300 USDC`), without revealing my exact balance, deposit
//!   history, `aud1...` address, or other assets."*
//! - **Multi-Note Bundles (`1..=8` sub-proofs = up to 16 notes):** Fragmented notes can satisfy a
//!   threshold without on-chain consolidation; the verifier enforces pairwise distinct non-zero
//!   nullifiers across the entire bundle (preventing double-counting) and verifies every backing
//!   `NullifierPDA` does not exist on-chain (preventing spent-note replay).
//!
//! # Soundness & Safety Invariants
//!
//! 1. **Non-zero threshold (`>= 1`):** In `JoinSplit4AryCircuit`, asset binding is enforced via
//!    `public_amount_out * (public_asset_id - tx_asset_id) == 0`. Requiring `sub_threshold >= 1`
//!    strictly guarantees `tx_asset_id == derive_asset_id(mint)`.
//! 2. **Provably unspendable on Solana:** `ctx_hash` uses the dedicated prefix-free domain
//!    `"audren/v1/balance_proof"` (disjoint from `"audren/v1/ctx"` and `"audren/v1/exec_ctx"`), so
//!    no verifier or attacker can ever broadcast a holdings proof as a `Transact` or
//!    `ExecViaEscrow` withdrawal.
//! 3. **Anti-replay & anti-splice:** `ctx_hash` binds `program_id`, `pool_id`, `vk_id`, `mint`,
//!    `min_threshold`, `sub_threshold`, `sub_index`, `sub_count`, `verifier_domain`, `challenge`,
//!    and `expires_at_unix`.
//! 4. **Zero PK required to verify:** Verification uses the embedded `576 B` `vk_id = 0` verifying
//!    key constants (matching `program/src/vk_generated.rs`) with full canonical `Fq`/`Fr`, G1/G2
//!    on-curve, non-infinity, and G2 prime-order subgroup validation.
//! 5. **Privacy boundary (honest disclosure):** By default, single-note proofs use padded 2-slot
//!    mode (`omit_nf1 = false`) with a random dummy `nf1` to hide 1-note vs 2-note arity, and
//!    dummy outputs use fresh random `stealth_owner` & `blinding` values unrelated to user keys.
//!    Because verifying live unspentness on Solana checks `NullifierPDA` non-existence, real note
//!    nullifier(s) `nf` are revealed to the verifier, who can recognize `nf` on-chain when that
//!    specific note is later spent (or correlate two colluding verifiers given proofs for the same
//!    unspent note). Rotating the note via a private `Transact` self-transfer isolates future
//!    spends.

use std::collections::HashSet;
use std::sync::OnceLock;

use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{prepare_verifying_key, Groth16, PreparedVerifyingKey, Proof, VerifyingKey};
use ark_serialize::CanonicalDeserialize;
use audren_circuits::{
    joinsplit::{JoinSplit4AryCircuit, JoinSplitInputWitness, JoinSplitOutputWitness},
    merkle::MerklePath4Ary,
    note::{derive_asset_id, JoinSplitPublicInputs},
    poseidon::{fr_from_be_bytes_strict, fr_to_be_bytes},
};
use audren_core::{
    instruction::{GROTH16_PROOF_LEN, VK_ID_DEFAULT},
    layout::{GlobalRootHistory, RootCheckpoint},
    mask_to_fr_be, AUDREN_PROGRAM_ID, EPOCH_RING_LEN, ROOT_RING_EPOCH, ROOT_RING_SLOT,
    SLOT_RING_LEN,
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
    store::{CompactWalletStore, OwnedNote},
    ClientError,
};

/// Canonical versioned schema identifier for Mode 3 ZK holdings proofs.
pub const BALANCE_PROOF_SCHEMA: &str = "audren-balance-proof/v1";

/// Dedicated SHA-256 domain separator for Mode 3 `ctx_hash` (strictly disjoint from
/// `"audren/v1/ctx"` and `"audren/v1/exec_ctx"` so proofs are unspendable on Solana).
pub const BALANCE_PROOF_CTX_DOMAIN: &[u8] = b"audren/v1/balance_proof";

/// Dedicated SHA-256 domain separator for stateless Gateway Mode 3 rotating challenges.
pub const GATEWAY_HOLDINGS_CHALLENGE_DOMAIN: &[u8] = b"audren/v1/gateway_holdings_challenge";

/// Maximum sub-proofs permitted in a single `ThresholdBalanceProof` bundle (up to 16 notes),
/// bounding verifier pairing CPU and RPC batch size.
pub const MAX_BALANCE_PROOF_SUB_PROOFS: usize = 8;

/// Maximum UTF-8 byte length of `verifier_domain` (printable ASCII, no whitespace/control chars).
pub const MAX_VERIFIER_DOMAIN_BYTES: usize = 128;

/// Maximum encoded HTTP header length (`X-Audren-Holdings-Proof`, base64url JSON).
pub const MAX_BALANCE_PROOF_HEADER_BYTES: usize = 16_384;

// Canonical `vk_id = 0` VerifyingKey constants copied verbatim from `program/src/vk_generated.rs`
// (`576 B` total — zero proving key needed to verify `192 B` Groth16 proofs).
pub const VK_JOINSPLIT_DEFAULT_IC_0: [u8; 64] = [
    4, 72, 223, 254, 35, 47, 89, 140, 173, 62, 248, 8, 235, 126, 82, 174, 127, 226, 128, 17, 87,
    39, 251, 142, 34, 215, 170, 102, 211, 245, 228, 177, 42, 61, 112, 160, 121, 130, 9, 214, 91,
    171, 35, 170, 189, 13, 150, 143, 193, 233, 127, 198, 62, 168, 177, 180, 167, 184, 222, 74,
    175, 226, 19, 75,
];

pub const VK_JOINSPLIT_DEFAULT_IC_1: [u8; 64] = [
    1, 121, 179, 220, 240, 77, 13, 4, 136, 177, 33, 96, 126, 154, 233, 80, 174, 214, 38, 209, 7,
    56, 74, 44, 138, 34, 219, 229, 127, 226, 34, 199, 32, 222, 83, 74, 131, 77, 186, 74, 249, 198,
    115, 30, 50, 136, 219, 151, 36, 63, 32, 149, 245, 104, 212, 26, 64, 48, 40, 135, 4, 0, 6, 243,
];

pub const VK_JOINSPLIT_DEFAULT_ALPHA_G1: [u8; 64] = [
    45, 77, 154, 167, 227, 2, 217, 223, 65, 116, 157, 85, 7, 148, 157, 5, 219, 234, 51, 251, 177,
    108, 100, 59, 34, 245, 153, 162, 190, 109, 242, 226, 20, 190, 221, 80, 60, 55, 206, 176, 97,
    216, 236, 96, 32, 159, 227, 69, 206, 137, 131, 10, 25, 35, 3, 1, 240, 118, 202, 255, 0, 77,
    25, 38,
];

pub const VK_JOINSPLIT_DEFAULT_BETA_G2: [u8; 128] = [
    9, 103, 3, 47, 203, 247, 118, 209, 175, 201, 133, 248, 136, 119, 241, 130, 211, 132, 128, 166,
    83, 242, 222, 202, 169, 121, 76, 188, 59, 243, 6, 12, 14, 24, 120, 71, 173, 76, 121, 131, 116,
    208, 214, 115, 43, 245, 1, 132, 125, 214, 139, 192, 224, 113, 36, 30, 2, 19, 188, 127, 193,
    61, 183, 171, 48, 76, 251, 209, 224, 138, 112, 74, 153, 245, 232, 71, 217, 63, 140, 60, 170,
    253, 222, 196, 107, 122, 13, 55, 157, 166, 154, 77, 17, 35, 70, 167, 23, 57, 193, 177, 164,
    87, 168, 199, 49, 49, 35, 210, 77, 47, 145, 146, 248, 150, 183, 198, 62, 234, 5, 169, 213,
    127, 6, 84, 122, 208, 206, 200,
];

pub const VK_JOINSPLIT_DEFAULT_GAMMA_G2: [u8; 128] = [
    25, 142, 147, 147, 146, 13, 72, 58, 114, 96, 191, 183, 49, 251, 93, 37, 241, 170, 73, 51, 53,
    169, 231, 18, 151, 228, 133, 183, 174, 243, 18, 194, 24, 0, 222, 239, 18, 31, 30, 118, 66,
    106, 0, 102, 94, 92, 68, 121, 103, 67, 34, 212, 247, 94, 218, 221, 70, 222, 189, 92, 217, 146,
    246, 237, 9, 6, 137, 208, 88, 95, 240, 117, 236, 158, 153, 173, 105, 12, 51, 149, 188, 75, 49,
    51, 112, 179, 142, 243, 85, 172, 218, 220, 209, 34, 151, 91, 18, 200, 94, 165, 219, 140, 109,
    235, 74, 171, 113, 128, 141, 203, 64, 143, 227, 209, 231, 105, 12, 67, 211, 123, 76, 230, 204,
    1, 102, 250, 125, 170,
];

pub const VK_JOINSPLIT_DEFAULT_DELTA_G2: [u8; 128] = [
    40, 10, 127, 15, 58, 6, 84, 101, 18, 14, 238, 0, 160, 113, 27, 138, 224, 193, 114, 17, 33,
    167, 10, 53, 107, 255, 117, 156, 177, 190, 227, 78, 7, 116, 127, 183, 131, 192, 35, 97, 48,
    34, 226, 27, 90, 213, 26, 204, 34, 5, 116, 208, 140, 156, 194, 154, 208, 43, 174, 120, 203,
    229, 251, 204, 44, 24, 210, 24, 208, 134, 51, 192, 144, 3, 56, 15, 164, 191, 110, 204, 206,
    227, 238, 137, 24, 70, 103, 244, 244, 131, 97, 93, 30, 190, 144, 253, 6, 107, 73, 5, 195, 14,
    182, 114, 19, 16, 227, 5, 49, 207, 142, 13, 139, 185, 9, 109, 98, 41, 66, 77, 143, 53, 177,
    140, 248, 124, 165, 65,
];

/// Strict canonical BN254 base-field (`Fq`) big-endian decoder rejecting `>= Fq::MODULUS`.
fn fq_from_be_bytes_strict(bytes: &[u8; 32]) -> Result<Fq, ClientError> {
    let f = Fq::from_be_bytes_mod_order(bytes);
    let roundtrip = f.into_bigint().to_bytes_be();
    if roundtrip.as_slice() != bytes.as_slice() {
        return Err(ClientError::InvalidEncoding(
            "non-canonical BN254 Fq coordinate",
        ));
    }
    Ok(f)
}

fn g1_from_be_uncompressed_strict(bytes: &[u8; 64]) -> Result<G1Affine, ClientError> {
    let x_bytes: [u8; 32] = bytes[0..32].try_into().unwrap();
    let y_bytes: [u8; 32] = bytes[32..64].try_into().unwrap();
    let x = fq_from_be_bytes_strict(&x_bytes)?;
    let y = fq_from_be_bytes_strict(&y_bytes)?;
    let p = G1Affine::new_unchecked(x, y);
    if p.is_zero() || !p.is_on_curve() || !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err(ClientError::InvalidEncoding("invalid BN254 G1 point"));
    }
    Ok(p)
}

fn g1_from_be_compressed_strict(bytes: &[u8; 32]) -> Result<G1Affine, ClientError> {
    let mut le = *bytes;
    le.reverse();
    let p = G1Affine::deserialize_compressed(&le[..])
        .map_err(|_| ClientError::InvalidEncoding("invalid compressed BN254 G1 point"))?;
    if p.is_zero() || !p.is_on_curve() || !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err(ClientError::InvalidEncoding(
            "invalid compressed BN254 G1 point",
        ));
    }
    Ok(p)
}

fn g2_from_be_uncompressed_strict(bytes: &[u8; 128]) -> Result<G2Affine, ClientError> {
    let xc1 = fq_from_be_bytes_strict(bytes[0..32].try_into().unwrap())?;
    let xc0 = fq_from_be_bytes_strict(bytes[32..64].try_into().unwrap())?;
    let yc1 = fq_from_be_bytes_strict(bytes[64..96].try_into().unwrap())?;
    let yc0 = fq_from_be_bytes_strict(bytes[96..128].try_into().unwrap())?;
    let p = G2Affine::new_unchecked(Fq2::new(xc0, xc1), Fq2::new(yc0, yc1));
    if p.is_zero() || !p.is_on_curve() || !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err(ClientError::InvalidEncoding(
            "invalid BN254 G2 point or subgroup",
        ));
    }
    Ok(p)
}

/// Construct the canonical `vk_id = 0` `VerifyingKey<Bn254>` directly from the `576 B` constants
/// (zero proving key required).
pub fn vk_joinsplit_default() -> VerifyingKey<Bn254> {
    VerifyingKey {
        alpha_g1: g1_from_be_uncompressed_strict(&VK_JOINSPLIT_DEFAULT_ALPHA_G1)
            .expect("canonical alpha_g1"),
        beta_g2: g2_from_be_uncompressed_strict(&VK_JOINSPLIT_DEFAULT_BETA_G2)
            .expect("canonical beta_g2"),
        gamma_g2: g2_from_be_uncompressed_strict(&VK_JOINSPLIT_DEFAULT_GAMMA_G2)
            .expect("canonical gamma_g2"),
        delta_g2: g2_from_be_uncompressed_strict(&VK_JOINSPLIT_DEFAULT_DELTA_G2)
            .expect("canonical delta_g2"),
        gamma_abc_g1: vec![
            g1_from_be_uncompressed_strict(&VK_JOINSPLIT_DEFAULT_IC_0).expect("canonical ic0"),
            g1_from_be_uncompressed_strict(&VK_JOINSPLIT_DEFAULT_IC_1).expect("canonical ic1"),
        ],
    }
}

fn prepared_vk_joinsplit_default() -> &'static PreparedVerifyingKey<Bn254> {
    static PVK: OnceLock<PreparedVerifyingKey<Bn254>> = OnceLock::new();
    PVK.get_or_init(|| prepare_verifying_key(&vk_joinsplit_default()))
}

/// Verify a `192 B` compressed Audren Groth16 proof (`(-A)_compressed_be || B_be || C_compressed_be`)
/// against canonical `vk_id = 0` and a canonical 32-byte BE `public_input_hash`.
///
/// Enforces canonical `Fq`/`Fr` bounds, G1/G2 curve membership, non-infinity, and G2 prime-order
/// subgroup membership. Does NOT load the 3.93 MB proving key.
pub fn verify_groth16_proof_192(
    proof_192: &[u8; GROTH16_PROOF_LEN],
    public_input_hash_be: &[u8; 32],
) -> Result<bool, ClientError> {
    let pub_hash = fr_from_be_bytes_strict(public_input_hash_be)
        .ok_or(ClientError::InvalidFieldElement)?;
    let neg_a_bytes: [u8; 32] = proof_192[0..32].try_into().unwrap();
    let b_bytes: [u8; 128] = proof_192[32..160].try_into().unwrap();
    let c_bytes: [u8; 32] = proof_192[160..192].try_into().unwrap();

    let neg_a = g1_from_be_compressed_strict(&neg_a_bytes)?;
    let a = -neg_a;
    let b = g2_from_be_uncompressed_strict(&b_bytes)?;
    let c = g1_from_be_compressed_strict(&c_bytes)?;

    let proof = Proof::<Bn254> { a, b, c };
    Groth16::<Bn254>::verify_proof(prepared_vk_joinsplit_default(), &proof, &[pub_hash])
        .map_err(|_| ClientError::Crypto("groth16 verification error"))
}

/// Validate `verifier_domain` (1..=128 bytes, printable non-whitespace ASCII `0x21..=0x7e`).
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

/// Derive a deterministic stateless 32-byte Mode 3 challenge for a Gateway
/// `(verifier_domain, mint, bucket_index)` with zero server-side nonce state.
///
/// Preimage: `SHA-256("audren/v1/gateway_holdings_challenge" || 0x00 || verifier_domain || 0x00 || base58(mint) || u64_le(bucket_index))`.
/// Matches TypeScript `deriveGatewayHoldingsChallenge`, Swift/Kotlin UniFFI, and Gateway v1 byte-for-byte.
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

/// Compute the deterministic, prefix-free, Solana-unspendable Mode 3 `ctx_hash` scalar (32 B BE).
///
/// Strictly domain-separated (`"audren/v1/balance_proof"`) from on-chain `Transact` (`"audren/v1/ctx"`)
/// and `ExecViaEscrow` (`"audren/v1/exec_ctx"`).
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
    if vk_id != VK_ID_DEFAULT {
        return Err(ClientError::InvalidProofInput(
            "balance proof vk_id must be 0",
        ));
    }
    if min_threshold == 0 || sub_threshold == 0 {
        return Err(ClientError::InvalidProofInput(
            "min_threshold and sub_threshold must be >= 1",
        ));
    }
    if sub_count == 0 || (sub_count as usize) > MAX_BALANCE_PROOF_SUB_PROOFS {
        return Err(ClientError::InvalidProofInput(
            "sub_count must be in 1..=8",
        ));
    }
    if sub_index >= sub_count {
        return Err(ClientError::InvalidProofInput(
            "sub_index must be < sub_count",
        ));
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
    let digest: [u8; 32] = h.finalize().into();
    Ok(mask_to_fr_be(digest))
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
        Flex::Str(s) => s.parse::<u64>().map_err(serde::de::Error::custom),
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

/// One 1-or-2-note Groth16 sub-proof inside a Mode 3 `ThresholdBalanceProof` bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThresholdBalanceSubProof {
    #[serde(
        serialize_with = "serialize_u64_decimal",
        deserialize_with = "deserialize_u64_decimal"
    )]
    pub sub_threshold: u64,
    pub super_root_hex: String,
    pub root_ring_kind: u8,
    pub root_ring_idx: u16,
    pub nullifiers_hex: [String; 2],
    pub out_commitments_hex: [String; 3],
    pub proof_hex: String,
}

/// Portable, self-contained Mode 3 Live ZK Proof of Holdings (`audren-balance-proof/v1`).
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
    /// Parse a `ThresholdBalanceProof` from canonical JSON.
    pub fn from_json_str(json: &str) -> Result<Self, ClientError> {
        serde_json::from_str(json)
            .map_err(|_| ClientError::InvalidEncoding("invalid ThresholdBalanceProof JSON"))
    }

    /// Serialize this `ThresholdBalanceProof` to compact canonical JSON.
    pub fn to_json_string(&self) -> Result<String, ClientError> {
        serde_json::to_string(self)
            .map_err(|_| ClientError::InvalidEncoding("failed to serialize ThresholdBalanceProof"))
    }
}

/// Verifier expectations for Mode 3 crypto + on-chain validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalanceProofVerifyExpectation {
    pub program_id: [u8; 32],
    pub pool_id: u32,
    pub mint: [u8; 32],
    pub min_threshold: u64,
    pub verifier_domain: String,
    pub challenge: [u8; 32],
    /// Current Unix timestamp in seconds (`None` disables wall-clock expiry check).
    pub now_unix: Option<u64>,
    /// When `true`, proofs with `expires_at_unix == 0` are rejected.
    pub require_expiry: bool,
    /// Maximum sub-proofs allowed (clamped to `1..=MAX_BALANCE_PROOF_SUB_PROOFS`).
    pub max_sub_proofs: usize,
}

impl BalanceProofVerifyExpectation {
    /// Construct a verifier expectation defaulting `now_unix` to the current wall-clock Unix time
    /// (fail-closed expiry check matching TypeScript & UniFFI). Call `.without_expiry_check()` only
    /// for deterministic offline test vectors.
    pub fn new(
        mint: [u8; 32],
        min_threshold: u64,
        verifier_domain: impl Into<String>,
        challenge: [u8; 32],
    ) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(u64::MAX);
        Self {
            program_id: AUDREN_PROGRAM_ID,
            pool_id: 0,
            mint,
            min_threshold,
            verifier_domain: verifier_domain.into(),
            challenge,
            now_unix: Some(now),
            require_expiry: false,
            max_sub_proofs: MAX_BALANCE_PROOF_SUB_PROOFS,
        }
    }

    /// Override the wall-clock Unix timestamp used for expiry validation.
    pub fn with_now_unix(mut self, now_unix: u64) -> Self {
        self.now_unix = Some(now_unix);
        self
    }

    /// Explicitly disable wall-clock expiry validation (for deterministic offline test vectors only).
    pub fn without_expiry_check(mut self) -> Self {
        self.now_unix = None;
        self
    }
}

/// Verified summary returned by `verify_threshold_balance_proof_crypto` and
/// `verify_threshold_balance_proof_on_chain`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedBalanceProofSummary {
    pub program_id: [u8; 32],
    pub pool_id: u32,
    pub mint: [u8; 32],
    pub proven_threshold: u64,
    pub sum_sub_thresholds: u128,
    pub sub_proof_count: usize,
    pub unique_nullifiers: Vec<[u8; 32]>,
    pub super_roots: Vec<(u8, u16, [u8; 32])>,
    pub expires_at_unix: u64,
}

/// Ordered Solana accounts required for 1-batch `getMultipleAccounts` live solvency verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalanceProofRpcAccounts {
    pub roots_pda: Address,
    /// `(super_root_32, root_checkpoint_pda)` in canonical deterministic proof order (deduplicated)
    /// for permanent `ArchiveRoot` (`AUD1CP01`) verification when a root has rolled off `GlobalRootHistory`.
    pub checkpoint_pdas: Vec<([u8; 32], Address)>,
    /// `(nullifier_32, nullifier_pda)` in canonical deterministic proof order (deduplicated).
    pub nullifier_pdas: Vec<([u8; 32], Address)>,
}

/// Whether a verified `super_root` was matched in live `GlobalRootHistory` (`AUD1RT01`) or a
/// permanent on-chain `RootCheckpoint` (`AUD1CP01`) PDA created via `ArchiveRoot`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RootVerificationSource {
    RootHistory,
    Checkpoint,
}

/// Verified on-chain provenance for one sub-proof `super_root`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRootProvenance {
    pub super_root: [u8; 32],
    pub root_slot: u64,
    pub source: RootVerificationSource,
    pub archived_slot: Option<u64>,
}

/// Extended live on-chain verification result including RPC snapshot slot and per-root provenance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnChainBalanceProofResult {
    pub summary: VerifiedBalanceProofSummary,
    pub verified_at_slot: Option<u64>,
    pub roots: Vec<VerifiedRootProvenance>,
}

/// One planned chunk (1 or 2 unspent notes) for `plan_threshold_balance_proof`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdProofPlanChunk {
    pub notes: Vec<OwnedNote>,
    pub sub_threshold: u64,
}

/// Deterministic multi-note plan for proving `>= min_threshold` without on-chain consolidation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdProofPlan {
    pub min_threshold: u64,
    pub total_covered: u128,
    pub chunks: Vec<ThresholdProofPlanChunk>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ThresholdCandidateNote {
    index: usize,
    amount: u64,
    epoch_settled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ThresholdIndexPlanChunk {
    note_indices: Vec<usize>,
    sub_threshold: u64,
}

fn plan_threshold_balance_indices(
    candidates: &[ThresholdCandidateNote],
    min_threshold: u64,
    max_sub_proofs: usize,
) -> Option<Vec<ThresholdIndexPlanChunk>> {
    if min_threshold == 0
        || max_sub_proofs == 0
        || max_sub_proofs > MAX_BALANCE_PROOF_SUB_PROOFS
    {
        return None;
    }
    let valid: Vec<ThresholdCandidateNote> = candidates
        .iter()
        .filter(|c| c.amount > 0)
        .cloned()
        .collect();
    if valid.is_empty() {
        return None;
    }
    let settled: Vec<ThresholdCandidateNote> =
        valid.iter().filter(|c| c.epoch_settled).cloned().collect();

    // Try epoch-settled notes first (longest GlobalRootHistory validity window), then all notes.
    for pool in [&settled, &valid] {
        if pool.is_empty() {
            continue;
        }
        let req128 = min_threshold as u128;

        // 1. Smallest single note >= min_threshold
        let mut asc = pool.clone();
        asc.sort_by(|a, b| a.amount.cmp(&b.amount).then_with(|| a.index.cmp(&b.index)));
        if let Some(best_single) = asc.iter().find(|n| n.amount >= min_threshold) {
            return Some(vec![ThresholdIndexPlanChunk {
                note_indices: vec![best_single.index],
                sub_threshold: min_threshold,
            }]);
        }

        // 2. Single pair with minimal excess >= min_threshold
        let mut best_pair: Option<(u128, usize, usize)> = None;
        for i in 0..asc.len() {
            for j in (i + 1)..asc.len() {
                let sum = (asc[i].amount as u128) + (asc[j].amount as u128);
                if sum >= req128 {
                    let excess = sum - req128;
                    let replace = match best_pair {
                        None => true,
                        Some((best_exc, bi, bj)) => {
                            excess < best_exc
                                || (excess == best_exc
                                    && (asc[i].index, asc[j].index) < (bi, bj))
                        }
                    };
                    if replace {
                        best_pair = Some((excess, asc[i].index, asc[j].index));
                    }
                }
            }
        }
        if let Some((_, idx_a, idx_b)) = best_pair {
            return Some(vec![ThresholdIndexPlanChunk {
                note_indices: vec![idx_a, idx_b],
                sub_threshold: min_threshold,
            }]);
        }

        // 3. Minimal disjoint bundle of pairs (largest notes first, capped at 2 * max_sub_proofs)
        let mut desc = pool.clone();
        desc.sort_by(|a, b| b.amount.cmp(&a.amount).then_with(|| a.index.cmp(&b.index)));
        let max_notes = max_sub_proofs * 2;
        let mut chosen: Vec<ThresholdCandidateNote> = Vec::new();
        let mut running: u128 = 0;
        for n in desc.into_iter().take(max_notes) {
            chosen.push(n.clone());
            running += n.amount as u128;
            if running >= req128 {
                break;
            }
        }
        if running >= req128 {
            let mut chunks: Vec<ThresholdIndexPlanChunk> = Vec::new();
            let mut remaining = min_threshold;
            let mut idx = 0;
            while idx < chosen.len() && remaining > 0 {
                let end = (idx + 2).min(chosen.len());
                let slice = &chosen[idx..end];
                let chunk_sum: u128 = slice.iter().map(|n| n.amount as u128).sum();
                let take = (remaining as u128).min(chunk_sum) as u64;
                chunks.push(ThresholdIndexPlanChunk {
                    note_indices: slice.iter().map(|n| n.index).collect(),
                    sub_threshold: take,
                });
                remaining = remaining.saturating_sub(take);
                idx = end;
            }
            if remaining == 0
                && !chunks.is_empty()
                && chunks.len() <= max_sub_proofs
                && chunks.iter().all(|c| c.sub_threshold >= 1)
            {
                return Some(chunks);
            }
        }
    }
    None
}

/// Plan 1..=`max_sub_proofs` disjoint chunks of unspent same-mint `OwnedNote`s covering
/// `min_threshold`, excluding any notes whose `nullifier` appears in `exclude_nullifiers`
/// (preferring epoch-settled notes and smallest qualifying single/pair notes).
///
/// Returns `None` if unspent non-zero notes mix multiple mints or pools, or if total provable
/// balance across up to `2 * max_sub_proofs` notes is below `min_threshold`.
pub fn plan_threshold_balance_proof_excluding(
    same_mint_notes: &[OwnedNote],
    min_threshold: u64,
    max_sub_proofs: usize,
    stable_lane_counts: Option<&[u64]>,
    exclude_nullifiers: &[[u8; 32]],
) -> Option<ThresholdProofPlan> {
    let excluded: Option<HashSet<[u8; 32]>> = if exclude_nullifiers.is_empty() {
        None
    } else {
        Some(exclude_nullifiers.iter().copied().collect())
    };
    let mut seen = HashSet::new();
    let mut normalized: Vec<OwnedNote> = Vec::new();
    let mut expected_mint: Option<[u8; 32]> = None;
    let mut expected_pool_id: Option<u32> = None;
    for n in same_mint_notes {
        if n.spent || n.amount == 0 {
            continue;
        }
        if excluded
            .as_ref()
            .is_some_and(|set| set.contains(&n.nullifier))
        {
            continue;
        }
        match expected_mint {
            None => expected_mint = Some(n.mint),
            Some(m) if m != n.mint => return None,
            _ => {}
        }
        match expected_pool_id {
            None => expected_pool_id = Some(n.pool_id),
            Some(p) if p != n.pool_id => return None,
            _ => {}
        }
        if seen.insert((n.pool_id, n.lane_id, n.leaf_index)) {
            normalized.push(n.clone());
        }
    }
    if normalized.is_empty() {
        return None;
    }
    let candidates: Vec<ThresholdCandidateNote> = normalized
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let settled = match stable_lane_counts {
                Some(counts) => counts
                    .get(n.lane_id as usize)
                    .map(|&c| n.leaf_index < c)
                    .unwrap_or(false),
                None => true,
            };
            ThresholdCandidateNote {
                index: i,
                amount: n.amount,
                epoch_settled: settled,
            }
        })
        .collect();
    let idx_chunks = plan_threshold_balance_indices(&candidates, min_threshold, max_sub_proofs)?;
    let mut chunks = Vec::with_capacity(idx_chunks.len());
    let mut total_covered: u128 = 0;
    for ch in idx_chunks {
        let notes: Vec<OwnedNote> = ch
            .note_indices
            .iter()
            .map(|&i| normalized[i].clone())
            .collect();
        total_covered += notes.iter().map(|n| n.amount as u128).sum::<u128>();
        chunks.push(ThresholdProofPlanChunk {
            notes,
            sub_threshold: ch.sub_threshold,
        });
    }
    Some(ThresholdProofPlan {
        min_threshold,
        total_covered,
        chunks,
    })
}

/// Plan 1..=`max_sub_proofs` disjoint chunks of unspent same-mint `OwnedNote`s covering
/// `min_threshold` (preferring epoch-settled notes and smallest qualifying single/pair notes).
///
/// Returns `None` if unspent non-zero notes mix multiple mints or pools, or if total provable
/// balance across up to `2 * max_sub_proofs` notes is below `min_threshold`.
pub fn plan_threshold_balance_proof(
    same_mint_notes: &[OwnedNote],
    min_threshold: u64,
    max_sub_proofs: usize,
    stable_lane_counts: Option<&[u64]>,
) -> Option<ThresholdProofPlan> {
    plan_threshold_balance_proof_excluding(
        same_mint_notes,
        min_threshold,
        max_sub_proofs,
        stable_lane_counts,
        &[],
    )
}

/// Prepared witness input for one sub-proof inside `prove_threshold_balance`.
#[derive(Clone)]
pub struct ThresholdSubProofWitnessInput {
    pub notes: Vec<OwnedNote>,
    pub merkle_paths: Vec<MerklePath4Ary>,
    pub sub_threshold: u64,
    pub super_root: [u8; 32],
    pub root_ring_kind: u8,
    pub root_ring_idx: u16,
}

fn random_fr<R: RngCore + CryptoRng>(rng: &mut R) -> Fr {
    let mut buf = [0u8; 32];
    rng.fill_bytes(&mut buf);
    let masked = mask_to_fr_be(buf);
    Fr::from_be_bytes_mod_order(&masked)
}

/// Generate a portable Mode 3 `ThresholdBalanceProof` (`audren-balance-proof/v1`) proving live
/// shielded ownership of `>= min_threshold` of `mint` across `1..=8` sub-proofs.
///
/// - Set `min_threshold = 1` to prove *"I hold hidden asset `mint` without revealing how much"*.
/// - Set `omit_nf1 = false` (recommended default) so 1-note sub-proofs emit a fresh random dummy
///   `nf1`, hiding 1-note vs 2-note arity from the verifier.
/// - Dummy output commitments use fresh random `stealth_owner` and `blinding` scalars completely
///   independent of `keys`.
fn validate_balance_proof_keys(keys: &AudrenKeys) -> Result<(), ClientError> {
    if keys.spend_sk == Fr::from(0u64) {
        return Err(ClientError::InvalidProofInput(
            "keys.spend_sk must be non-zero",
        ));
    }
    let expected_nk = audren_circuits::note::derive_nullifier_key(keys.spend_sk);
    let expected_nk_bytes = zeroize::Zeroizing::new(fr_to_be_bytes(&expected_nk));
    crate::keys::validate_nk(&expected_nk_bytes)?;
    if keys.nk != expected_nk {
        return Err(ClientError::InvalidProofInput(
            "keys.nk does not match derive_nullifier_key(keys.spend_sk)",
        ));
    }
    let expected_spend_pk = audren_circuits::note::derive_spend_pk(keys.spend_sk);
    if keys.spend_pk != expected_spend_pk {
        return Err(ClientError::InvalidProofInput(
            "keys.spend_pk does not match derive_spend_pk(keys.spend_sk)",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn prove_threshold_balance<R: RngCore + CryptoRng>(
    prover: &AudrenProver,
    keys: &AudrenKeys,
    program_id: &[u8; 32],
    pool_id: u32,
    mint: &[u8; 32],
    min_threshold: u64,
    verifier_domain: &str,
    challenge: [u8; 32],
    expires_at_unix: u64,
    omit_nf1: bool,
    sub_inputs: &[ThresholdSubProofWitnessInput],
    rng: &mut R,
) -> Result<ThresholdBalanceProof, ClientError> {
    validate_balance_proof_keys(keys)?;
    if min_threshold == 0 {
        return Err(ClientError::InvalidProofInput(
            "min_threshold must be >= 1 (use 1 to prove hidden asset ownership)",
        ));
    }
    if sub_inputs.is_empty() || sub_inputs.len() > MAX_BALANCE_PROOF_SUB_PROOFS {
        return Err(ClientError::InvalidProofInput(
            "sub_inputs length must be in 1..=8",
        ));
    }
    validate_verifier_domain(verifier_domain)?;

    // Fail fast before running any Groth16 proving if any note coordinate is duplicated.
    let mut seen_notes = HashSet::<(u8, u64)>::new();
    for sub in sub_inputs {
        if sub.notes.is_empty() || sub.notes.len() > 2 || sub.notes.len() != sub.merkle_paths.len()
        {
            return Err(ClientError::InvalidProofInput(
                "each sub-proof requires 1 or 2 notes with matching merkle_paths",
            ));
        }
        for n in &sub.notes {
            if !seen_notes.insert((n.lane_id, n.leaf_index)) {
                return Err(ClientError::InvalidProofInput(
                    "duplicate note across sub_inputs",
                ));
            }
        }
    }

    let asset_id = derive_asset_id(mint);
    let sub_count = sub_inputs.len() as u16;
    let mut sum_sub_thresholds: u128 = 0;
    let mut proofs = Vec::with_capacity(sub_inputs.len());

    for (idx, sub) in sub_inputs.iter().enumerate() {
        if sub.sub_threshold == 0 {
            return Err(ClientError::InvalidProofInput(
                "sub_threshold must be >= 1",
            ));
        }
        validate_ring_bounds(sub.root_ring_kind, sub.root_ring_idx)?;
        let super_root_fr = fr_from_be_bytes_strict(&sub.super_root)
            .ok_or(ClientError::InvalidFieldElement)?;

        let mut total_in: u128 = 0;
        for n in &sub.notes {
            if n.spent {
                return Err(ClientError::InvalidProofInput(
                    "sub-proof input note is already marked spent",
                ));
            }
            if n.amount == 0 {
                return Err(ClientError::InvalidProofInput(
                    "sub-proof input note amount must be > 0",
                ));
            }
            if n.mint != *mint {
                return Err(ClientError::InvalidProofInput(
                    "sub-proof note mint mismatch",
                ));
            }
            if n.pool_id != pool_id {
                return Err(ClientError::InvalidProofInput(
                    "sub-proof note pool_id mismatch",
                ));
            }
            total_in += n.amount as u128;
        }
        if total_in < sub.sub_threshold as u128 {
            return Err(ClientError::InvalidProofInput(
                "sub-proof notes do not cover sub_threshold",
            ));
        }
        let change_u128 = total_in - (sub.sub_threshold as u128);
        if change_u128 > u64::MAX as u128 {
            return Err(ClientError::InvalidProofInput(
                "sub-proof change exceeds u64::MAX",
            ));
        }
        let change = change_u128 as u64;

        let ctx_hash_be = compute_balance_proof_ctx_hash(
            program_id,
            pool_id,
            VK_ID_DEFAULT,
            mint,
            min_threshold,
            sub.sub_threshold,
            idx as u16,
            sub_count,
            verifier_domain,
            &challenge,
            expires_at_unix,
        )?;
        let ctx_hash_fr =
            fr_from_be_bytes_strict(&ctx_hash_be).ok_or(ClientError::InvalidFieldElement)?;

        let make_real_input =
            |n: &OwnedNote, path: &MerklePath4Ary| -> Result<JoinSplitInputWitness, ClientError> {
                let tweak =
                    fr_from_be_bytes_strict(&n.tweak).ok_or(ClientError::InvalidFieldElement)?;
                let blinding = fr_from_be_bytes_strict(&n.blinding)
                    .ok_or(ClientError::InvalidFieldElement)?;
                Ok(JoinSplitInputWitness {
                    spend_sk: keys.spend_sk,
                    tweak,
                    asset_id,
                    amount: n.amount,
                    blinding,
                    is_dummy: false,
                    merkle_path: path.clone(),
                })
            };

        let in0 = make_real_input(&sub.notes[0], &sub.merkle_paths[0])?;
        let (in1, effective_omit_nf1) = if sub.notes.len() == 2 {
            (make_real_input(&sub.notes[1], &sub.merkle_paths[1])?, false)
        } else {
            let dummy_blinding = random_fr(rng);
            (
                JoinSplitInputWitness {
                    spend_sk: keys.spend_sk,
                    tweak: Fr::from(0u64),
                    asset_id,
                    amount: 0,
                    blinding: dummy_blinding,
                    is_dummy: true,
                    merkle_path: MerklePath4Ary::default(),
                },
                omit_nf1,
            )
        };

        // Dummy outputs with fresh random stealth_owner + blinding so out_commitments leak 0 bits.
        let out0 = JoinSplitOutputWitness {
            stealth_owner: random_fr(rng),
            asset_id,
            amount: change,
            blinding: random_fr(rng),
        };
        let out1 = JoinSplitOutputWitness {
            stealth_owner: random_fr(rng),
            asset_id,
            amount: 0,
            blinding: random_fr(rng),
        };
        let out2 = JoinSplitOutputWitness {
            stealth_owner: random_fr(rng),
            asset_id,
            amount: 0,
            blinding: random_fr(rng),
        };

        let circuit = JoinSplit4AryCircuit::new_with_options(
            super_root_fr,
            asset_id,
            asset_id,
            sub.sub_threshold,
            0,
            ctx_hash_fr,
            effective_omit_nf1,
            [in0, in1],
            [out0, out1, out2],
        );
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *seed);
        let bundle = prover.try_prove_with_seed(circuit, *seed)?;

        sum_sub_thresholds += sub.sub_threshold as u128;
        proofs.push(ThresholdBalanceSubProof {
            sub_threshold: sub.sub_threshold,
            super_root_hex: to_hex(&sub.super_root),
            root_ring_kind: sub.root_ring_kind,
            root_ring_idx: sub.root_ring_idx,
            nullifiers_hex: [to_hex(&bundle.nf0), to_hex(&bundle.nf1)],
            out_commitments_hex: [
                to_hex(&bundle.cm0),
                to_hex(&bundle.cm1),
                to_hex(&bundle.cm2),
            ],
            proof_hex: to_hex(&bundle.proof_192),
        });
    }

    if sum_sub_thresholds < min_threshold as u128 {
        return Err(ClientError::InvalidProofInput(
            "sum of sub_thresholds is less than min_threshold",
        ));
    }

    let proof = ThresholdBalanceProof {
        schema: BALANCE_PROOF_SCHEMA.to_string(),
        program_id: bs58::encode(program_id).into_string(),
        pool_id,
        vk_id: VK_ID_DEFAULT,
        mint: bs58::encode(mint).into_string(),
        min_threshold,
        verifier_domain: verifier_domain.to_string(),
        challenge_hex: to_hex(&challenge),
        expires_at_unix,
        proofs,
    };

    // Defense-in-depth self-verification before returning.
    let exp = BalanceProofVerifyExpectation {
        program_id: *program_id,
        pool_id,
        mint: *mint,
        min_threshold,
        verifier_domain: verifier_domain.to_string(),
        challenge,
        now_unix: None,
        require_expiry: false,
        max_sub_proofs: MAX_BALANCE_PROOF_SUB_PROOFS,
    };
    verify_threshold_balance_proof_crypto(&proof, &exp)?;
    Ok(proof)
}

/// Parameters for one-call Mode 3 proving directly from a synced `CompactWalletStore` +
/// `GlobalRootHistory` (`prove_threshold_balance_from_store`).
#[derive(Clone, Debug)]
pub struct ProveHoldingsParams<'a> {
    pub program_id: [u8; 32],
    pub pool_id: u32,
    pub mint: [u8; 32],
    /// Minimum holdings threshold in atomic base units (`1` = disclosed token ownership, exact amount hidden).
    pub min_threshold: u64,
    pub verifier_domain: &'a str,
    pub challenge: [u8; 32],
    pub expires_at_unix: u64,
    /// Defaults to `false` (padded 2-nullifier mode hiding 1-note vs 2-note arity).
    pub omit_nf1: bool,
    pub max_sub_proofs: usize,
    /// Optional 32-byte nullifiers to exclude from note selection (e.g. in-flight or already-claimed notes).
    pub exclude_nullifiers: &'a [[u8; 32]],
}

impl<'a> ProveHoldingsParams<'a> {
    pub fn new(
        mint: [u8; 32],
        min_threshold: u64,
        verifier_domain: &'a str,
        challenge: [u8; 32],
        expires_at_unix: u64,
    ) -> Self {
        Self {
            program_id: AUDREN_PROGRAM_ID,
            pool_id: 0,
            mint,
            min_threshold,
            verifier_domain,
            challenge,
            expires_at_unix,
            omit_nf1: false,
            max_sub_proofs: MAX_BALANCE_PROOF_SUB_PROOFS,
            exclude_nullifiers: &[],
        }
    }

    pub fn with_exclude_nullifiers(mut self, exclude_nullifiers: &'a [[u8; 32]]) -> Self {
        self.exclude_nullifiers = exclude_nullifiers;
        self
    }
}

/// High-level one-call Mode 3 prover: plans epoch-settled notes from `store`, builds one shared
/// offline witness batch against `root_history`, proves every sub-proof, and returns a
/// self-verified portable `ThresholdBalanceProof`.
pub fn prove_threshold_balance_from_store<R: RngCore + CryptoRng>(
    prover: &AudrenProver,
    keys: &AudrenKeys,
    store: &CompactWalletStore,
    root_history: &GlobalRootHistory,
    params: &ProveHoldingsParams<'_>,
    rng: &mut R,
) -> Result<ThresholdBalanceProof, ClientError> {
    validate_balance_proof_keys(keys)?;
    if store.pool_id != params.pool_id {
        return Err(ClientError::InvalidProofInput("store pool_id mismatch"));
    }
    if params.min_threshold == 0 {
        return Err(ClientError::InvalidProofInput(
            "min_threshold must be >= 1 (use 1 to prove hidden asset ownership)",
        ));
    }
    validate_verifier_domain(params.verifier_domain)?;
    crate::scanner::validate_global_root_history(root_history, params.pool_id)?;

    if params.max_sub_proofs == 0 || params.max_sub_proofs > MAX_BALANCE_PROOF_SUB_PROOFS {
        return Err(ClientError::InvalidProofInput(
            "max_sub_proofs must be in 1..=MAX_BALANCE_PROOF_SUB_PROOFS",
        ));
    }

    let excluded: Option<HashSet<[u8; 32]>> = if params.exclude_nullifiers.is_empty() {
        None
    } else {
        Some(params.exclude_nullifiers.iter().copied().collect())
    };
    let same_mint: Vec<OwnedNote> = store
        .notes
        .iter()
        .filter(|n| {
            !n.spent
                && n.amount > 0
                && n.pool_id == params.pool_id
                && n.mint == params.mint
                && root_history
                    .latest_lane_counts
                    .get(n.lane_id as usize)
                    .is_some_and(|&cnt| n.leaf_index < cnt)
                && excluded
                    .as_ref()
                    .is_none_or(|set| !set.contains(&n.nullifier))
        })
        .cloned()
        .collect();
    let plan = match plan_threshold_balance_proof_excluding(
        &same_mint,
        params.min_threshold,
        params.max_sub_proofs,
        Some(&root_history.stable_lane_counts),
        &[],
    ) {
        Some(p) => p,
        None => {
            let total_avail: u128 = same_mint.iter().map(|n| n.amount as u128).sum();
            if total_avail >= params.min_threshold as u128 {
                return Err(ClientError::InvalidProofInput(
                    "balance meets min_threshold but is fragmented across too many notes (consolidate notes first)",
                ));
            }
            return Err(ClientError::InvalidProofInput(
                "insufficient unspent notes to satisfy min_threshold",
            ));
        }
    };

    let flat_notes: Vec<&OwnedNote> = plan
        .chunks
        .iter()
        .flat_map(|ch| ch.notes.iter())
        .collect();
    let (snapshot, _super_root_fr, paths) =
        store.build_witnesses_from_root_history(&flat_notes, root_history)?;

    let mut path_iter = paths.into_iter();
    let mut sub_inputs = Vec::with_capacity(plan.chunks.len());
    for chunk in plan.chunks {
        let mut chunk_paths = Vec::with_capacity(chunk.notes.len());
        for _ in 0..chunk.notes.len() {
            chunk_paths.push(
                path_iter
                    .next()
                    .ok_or(ClientError::WitnessNotFound("missing reconstructed path"))?,
            );
        }
        sub_inputs.push(ThresholdSubProofWitnessInput {
            notes: chunk.notes,
            merkle_paths: chunk_paths,
            sub_threshold: chunk.sub_threshold,
            super_root: snapshot.super_root,
            root_ring_kind: snapshot.ring_kind,
            root_ring_idx: snapshot.ring_idx as u16,
        });
    }

    prove_threshold_balance(
        prover,
        keys,
        &params.program_id,
        params.pool_id,
        &params.mint,
        params.min_threshold,
        params.verifier_domain,
        params.challenge,
        params.expires_at_unix,
        params.omit_nf1,
        &sub_inputs,
        rng,
    )
}

/// Convenience wrapper around `prove_threshold_balance_from_store` using OS CSPRNG (`OsRng`).
pub fn prove_threshold_balance_from_store_os_rng(
    prover: &AudrenProver,
    keys: &AudrenKeys,
    store: &CompactWalletStore,
    root_history: &GlobalRootHistory,
    params: &ProveHoldingsParams<'_>,
) -> Result<ThresholdBalanceProof, ClientError> {
    let mut rng = OsRng;
    prove_threshold_balance_from_store(prover, keys, store, root_history, params, &mut rng)
}

fn validate_ring_bounds(root_ring_kind: u8, root_ring_idx: u16) -> Result<(), ClientError> {
    match root_ring_kind {
        ROOT_RING_SLOT if (root_ring_idx as usize) < SLOT_RING_LEN => Ok(()),
        ROOT_RING_EPOCH if (root_ring_idx as usize) < EPOCH_RING_LEN => Ok(()),
        _ => Err(ClientError::InvalidProofInput(
            "invalid root_ring_kind or root_ring_idx",
        )),
    }
}

/// Pure offline cryptographic verification of a Mode 3 `ThresholdBalanceProof`.
///
/// Verifies schema, bindings, expiry, threshold sum, pairwise-distinct non-zero nullifiers,
/// canonical `Fr`/`Fq` bounds, G1/G2 curve + G2 prime-order subgroup checks, and every `192 B`
/// Groth16 pairing against `vk_id = 0` (`576 B` VK — no 3.93 MB proving key required).
///
/// **Important:** Offline crypto verification alone proves the notes existed in `super_root`.
/// Always follow with `verify_threshold_balance_proof_on_chain` (checking `GlobalRootHistory` and
/// `NullifierPDA` non-existence on Solana) to verify live unspentness!
pub fn verify_threshold_balance_proof_crypto(
    proof: &ThresholdBalanceProof,
    expected: &BalanceProofVerifyExpectation,
) -> Result<VerifiedBalanceProofSummary, ClientError> {
    if proof.schema != BALANCE_PROOF_SCHEMA {
        return Err(ClientError::InvalidEncoding(
            "unsupported balance proof schema",
        ));
    }
    if proof.vk_id != VK_ID_DEFAULT {
        return Err(ClientError::InvalidProofInput("unsupported vk_id"));
    }
    let program_id = parse_pubkey_b58(&proof.program_id)?;
    if program_id != expected.program_id {
        return Err(ClientError::InvalidProofInput("program_id mismatch"));
    }
    if proof.pool_id != expected.pool_id {
        return Err(ClientError::InvalidProofInput("pool_id mismatch"));
    }
    let mint = parse_pubkey_b58(&proof.mint)?;
    if mint != expected.mint {
        return Err(ClientError::InvalidProofInput("mint mismatch"));
    }
    validate_verifier_domain(&proof.verifier_domain)?;
    if proof.verifier_domain != expected.verifier_domain {
        return Err(ClientError::InvalidProofInput("verifier_domain mismatch"));
    }
    let challenge = parse_hex_exact::<32>(&proof.challenge_hex)?;
    if challenge != expected.challenge {
        return Err(ClientError::InvalidProofInput("challenge mismatch"));
    }
    if expected.require_expiry && proof.expires_at_unix == 0 {
        return Err(ClientError::InvalidProofInput(
            "expires_at_unix is required by verifier",
        ));
    }
    if let Some(now) = expected.now_unix {
        if proof.expires_at_unix != 0 && now > proof.expires_at_unix {
            return Err(ClientError::InvalidProofInput("balance proof expired"));
        }
    }
    if expected.min_threshold == 0 {
        return Err(ClientError::InvalidProofInput(
            "expected min_threshold must be >= 1",
        ));
    }
    if proof.min_threshold < expected.min_threshold {
        return Err(ClientError::InvalidProofInput(
            "proof min_threshold is below verifier requirement",
        ));
    }

    let cap = expected
        .max_sub_proofs
        .clamp(1, MAX_BALANCE_PROOF_SUB_PROOFS);
    if proof.proofs.is_empty() || proof.proofs.len() > cap {
        return Err(ClientError::InvalidProofInput(
            "invalid number of sub-proofs",
        ));
    }

    let sub_count = proof.proofs.len() as u16;
    let public_asset_id = derive_asset_id(&mint);
    let mut seen_nullifiers = HashSet::<[u8; 32]>::new();
    let mut unique_nullifiers = Vec::<[u8; 32]>::new();
    let mut super_roots = Vec::<(u8, u16, [u8; 32])>::with_capacity(proof.proofs.len());
    let mut sum_sub_thresholds: u128 = 0;

    for (idx, sub) in proof.proofs.iter().enumerate() {
        if sub.sub_threshold == 0 {
            return Err(ClientError::InvalidProofInput(
                "sub_threshold must be >= 1",
            ));
        }
        validate_ring_bounds(sub.root_ring_kind, sub.root_ring_idx)?;

        let super_root_bytes = parse_hex_exact::<32>(&sub.super_root_hex)?;
        let super_root = fr_from_be_bytes_strict(&super_root_bytes)
            .ok_or(ClientError::InvalidFieldElement)?;

        let nf0_bytes = parse_hex_exact::<32>(&sub.nullifiers_hex[0])?;
        if nf0_bytes == [0u8; 32] {
            return Err(ClientError::InvalidProofInput("nf0 must be non-zero"));
        }
        let nf0 = fr_from_be_bytes_strict(&nf0_bytes).ok_or(ClientError::InvalidFieldElement)?;
        if !seen_nullifiers.insert(nf0_bytes) {
            return Err(ClientError::InvalidProofInput(
                "duplicate nullifier across balance proof",
            ));
        }
        unique_nullifiers.push(nf0_bytes);

        let nf1_bytes = parse_hex_exact::<32>(&sub.nullifiers_hex[1])?;
        let nf1 = if nf1_bytes == [0u8; 32] {
            Fr::from(0u64)
        } else {
            let f = fr_from_be_bytes_strict(&nf1_bytes).ok_or(ClientError::InvalidFieldElement)?;
            if !seen_nullifiers.insert(nf1_bytes) {
                return Err(ClientError::InvalidProofInput(
                    "duplicate nullifier across balance proof",
                ));
            }
            unique_nullifiers.push(nf1_bytes);
            f
        };

        let mut out_cms = [Fr::from(0u64); 3];
        for (k, cm_hex) in sub.out_commitments_hex.iter().enumerate() {
            let cm_bytes = parse_hex_exact::<32>(cm_hex)?;
            out_cms[k] =
                fr_from_be_bytes_strict(&cm_bytes).ok_or(ClientError::InvalidFieldElement)?;
        }

        let ctx_hash_bytes = compute_balance_proof_ctx_hash(
            &program_id,
            proof.pool_id,
            proof.vk_id,
            &mint,
            proof.min_threshold,
            sub.sub_threshold,
            idx as u16,
            sub_count,
            &proof.verifier_domain,
            &challenge,
            proof.expires_at_unix,
        )?;
        let ctx_hash =
            fr_from_be_bytes_strict(&ctx_hash_bytes).ok_or(ClientError::InvalidFieldElement)?;

        let pub_in = JoinSplitPublicInputs {
            super_root,
            nullifiers: [nf0, nf1],
            out_commitments: out_cms,
            public_asset_id,
            public_amount_out: sub.sub_threshold,
            relayer_fee_amount: 0,
            ctx_hash,
        };
        let pub_hash_be = fr_to_be_bytes(&pub_in.compute_hash());
        let proof_192 = parse_hex_exact::<GROTH16_PROOF_LEN>(&sub.proof_hex)?;
        if !verify_groth16_proof_192(&proof_192, &pub_hash_be)? {
            return Err(ClientError::Crypto(
                "groth16 balance proof pairing verification failed",
            ));
        }

        sum_sub_thresholds += sub.sub_threshold as u128;
        super_roots.push((sub.root_ring_kind, sub.root_ring_idx, super_root_bytes));
    }

    if sum_sub_thresholds < proof.min_threshold as u128
        || sum_sub_thresholds < expected.min_threshold as u128
    {
        return Err(ClientError::InvalidProofInput(
            "sum of sub_thresholds does not satisfy min_threshold",
        ));
    }

    Ok(VerifiedBalanceProofSummary {
        program_id,
        pool_id: proof.pool_id,
        mint,
        proven_threshold: proof.min_threshold,
        sum_sub_thresholds,
        sub_proof_count: proof.proofs.len(),
        unique_nullifiers,
        super_roots,
        expires_at_unix: proof.expires_at_unix,
    })
}

/// Derive the exact `[GlobalRootHistory, ...unique RootCheckpointPDAs, ...unique NullifierPDAs]`
/// needed to verify a Mode 3 `ThresholdBalanceProof` live against Solana in a single
/// `getMultipleAccounts` RPC call (recommend `commitment = "finalized"`).
pub fn balance_proof_rpc_accounts(
    proof: &ThresholdBalanceProof,
) -> Result<BalanceProofRpcAccounts, ClientError> {
    if proof.schema != BALANCE_PROOF_SCHEMA {
        return Err(ClientError::InvalidEncoding(
            "unsupported balance proof schema",
        ));
    }
    if proof.proofs.is_empty() || proof.proofs.len() > MAX_BALANCE_PROOF_SUB_PROOFS {
        return Err(ClientError::InvalidProofInput(
            "invalid number of sub-proofs",
        ));
    }
    let program_id_bytes = parse_pubkey_b58(&proof.program_id)?;
    let program_id = Address::new_from_array(program_id_bytes);
    let (roots_pda, _) = derive_roots_pda(&program_id, proof.pool_id);

    let mut seen_roots = HashSet::<[u8; 32]>::new();
    let mut checkpoint_pdas = Vec::new();
    let mut seen = HashSet::<[u8; 32]>::new();
    let mut nullifier_pdas = Vec::new();
    for sub in &proof.proofs {
        let root = parse_hex_exact::<32>(&sub.super_root_hex)?;
        if root == [0u8; 32] || fr_from_be_bytes_strict(&root).is_none() {
            return Err(ClientError::InvalidFieldElement);
        }
        if seen_roots.insert(root) {
            let (cp_pda, _) = derive_root_checkpoint_pda(&program_id, proof.pool_id, &root);
            checkpoint_pdas.push((root, cp_pda));
        }
        for (slot, nf_hex) in sub.nullifiers_hex.iter().enumerate() {
            let nf = parse_hex_exact::<32>(nf_hex)?;
            if nf == [0u8; 32] {
                if slot == 0 {
                    return Err(ClientError::InvalidProofInput("nf0 must be non-zero"));
                }
                continue;
            }
            if fr_from_be_bytes_strict(&nf).is_none() {
                return Err(ClientError::InvalidFieldElement);
            }
            if !seen.insert(nf) {
                return Err(ClientError::InvalidProofInput(
                    "duplicate nullifier across balance proof",
                ));
            }
            let (pda, _) = derive_nullifier_pda(&program_id, proof.pool_id, &nf);
            nullifier_pdas.push((nf, pda));
        }
    }
    Ok(BalanceProofRpcAccounts {
        roots_pda,
        checkpoint_pdas,
        nullifier_pdas,
    })
}

fn lookup_root_in_history(
    rh: &GlobalRootHistory,
    ring_kind: u8,
    ring_idx: u16,
    root: &[u8; 32],
) -> Option<u64> {
    let hinted = match ring_kind {
        ROOT_RING_SLOT if ring_idx < rh.slot_count => Some(rh.slot_ring[ring_idx as usize]),
        ROOT_RING_EPOCH if ring_idx < rh.epoch_count => Some(rh.epoch_ring[ring_idx as usize]),
        _ => None,
    };
    if let Some(entry) = hinted {
        if entry.super_root != [0u8; 32] && entry.super_root == *root {
            return Some(entry.slot);
        }
    }
    for i in 0..(rh.slot_count as usize).min(SLOT_RING_LEN) {
        let e = rh.slot_ring[i];
        if e.super_root != [0u8; 32] && e.super_root == *root {
            return Some(e.slot);
        }
    }
    for i in 0..(rh.epoch_count as usize).min(EPOCH_RING_LEN) {
        let e = rh.epoch_ring[i];
        if e.super_root != [0u8; 32] && e.super_root == *root {
            return Some(e.slot);
        }
    }
    None
}

fn check_root_age_at_slot(
    provenance: &VerifiedRootProvenance,
    verified_at_slot: Option<u64>,
    max_root_age_slots: Option<u64>,
) -> Result<(), ClientError> {
    if let Some(max_age) = max_root_age_slots {
        let ref_slot = match verified_at_slot {
            Some(s) if s > 0 => s,
            _ => {
                return Err(ClientError::InvalidProofInput(
                    "verified_at_slot (> 0) is required when max_root_age_slots is set",
                ));
            }
        };
        if provenance
            .archived_slot
            .is_some_and(|archived_slot| archived_slot > ref_slot)
        {
            return Err(ClientError::InvalidProofInput(
                "root_slot exceeds verified_at_slot",
            ));
        }
        let age = ref_slot
            .checked_sub(provenance.root_slot)
            .ok_or(ClientError::InvalidProofInput(
                "root_slot exceeds verified_at_slot",
            ))?;
        if age > max_age {
            return Err(ClientError::InvalidProofInput(
                "super_root exceeds max_root_age_slots",
            ));
        }
    }
    Ok(())
}

/// Complete live solvency verification of a Mode 3 `ThresholdBalanceProof` against fetched Solana
/// account state, supporting both live `GlobalRootHistory` (`AUD1RT01`) AND permanent
/// `RootCheckpoint` (`AUD1CP01`) PDAs created by `ArchiveRoot` (`TAG_ARCHIVE_ROOT = 0x0A`).
///
/// **Caller security requirements (owner checks):**
/// - Callers MUST enforce `account.owner == expected.program_id` before passing
///   `root_history_account_data` (`Some(bytes)`) or any `checkpoint_accounts[i]` (`Some(bytes)`)
///   so attacker-owned accounts with forged bytes cannot be accepted.
/// - Callers MUST compute each `nullifier_account_exists[i]` with an owner check on 0-byte
///   `NullifierPDA`s: `exists = acc.map(|a| a.owner == program_id).unwrap_or(false)` (a spoofed
///   System-owned 0-byte account MUST NOT count as spent, and a valid Audren-owned 0-byte
///   `NullifierPDA` MUST count as spent).
///
/// - Pass `checkpoint_accounts` ordered identically to `balance_proof_rpc_accounts(proof)?.checkpoint_pdas`
///   (or empty `&[]` to require live `GlobalRootHistory` only).
/// - `verified_at_slot`: pass the RPC `result.context.slot` (from `getMultipleAccounts` at
///   `commitment = "finalized"`). Whenever `max_root_age_slots` is `Some(...)`, `verified_at_slot`
///   MUST be `Some(ref_slot)` with `ref_slot > 0` (no silent fallback to `GlobalRootHistory.latest_slot`,
///   which stays stale on quiet or paused pools), and both `root_slot <= ref_slot` and
///   `archived_slot <= ref_slot` are enforced via checked subtraction.
pub fn verify_threshold_balance_proof_on_chain_with_checkpoints(
    proof: &ThresholdBalanceProof,
    expected: &BalanceProofVerifyExpectation,
    root_history_account_data: Option<&[u8]>,
    checkpoint_accounts: &[Option<&[u8]>],
    nullifier_account_exists: &[bool],
    verified_at_slot: Option<u64>,
    max_root_age_slots: Option<u64>,
) -> Result<OnChainBalanceProofResult, ClientError> {
    let summary = verify_threshold_balance_proof_crypto(proof, expected)?;
    if nullifier_account_exists.len() != summary.unique_nullifiers.len() {
        return Err(ClientError::InvalidProofInput(
            "nullifier_account_exists length mismatch",
        ));
    }

    let rpc_accounts = balance_proof_rpc_accounts(proof)?;
    if !checkpoint_accounts.is_empty()
        && checkpoint_accounts.len() != rpc_accounts.checkpoint_pdas.len()
    {
        return Err(ClientError::InvalidProofInput(
            "checkpoint_accounts length mismatch",
        ));
    }

    let expected_program_addr = Address::new_from_array(expected.program_id);
    let (_, expected_roots_bump) = derive_roots_pda(&expected_program_addr, summary.pool_id);

    let rh = match root_history_account_data {
        Some(bytes) => {
            let decoded = GlobalRootHistory::decode_boxed(bytes).ok_or(
                ClientError::InvalidEncoding("invalid GlobalRootHistory account data"),
            )?;
            if decoded.pool_id != summary.pool_id {
                return Err(ClientError::InvalidProofInput(
                    "GlobalRootHistory pool_id mismatch",
                ));
            }
            if decoded.bump != expected_roots_bump {
                return Err(ClientError::InvalidProofInput(
                    "GlobalRootHistory bump mismatch",
                ));
            }
            Some(decoded)
        }
        None => None,
    };

    let mut decoded_checkpoints = std::collections::HashMap::<[u8; 32], RootCheckpoint>::new();
    for ((expected_root, _), maybe_bytes) in rpc_accounts
        .checkpoint_pdas
        .iter()
        .zip(checkpoint_accounts.iter())
    {
        if let Some(cp_bytes) = maybe_bytes {
            let cp = RootCheckpoint::decode(cp_bytes).ok_or(ClientError::InvalidEncoding(
                "invalid RootCheckpoint account data",
            ))?;
            let (_, expected_cp_bump) =
                derive_root_checkpoint_pda(&expected_program_addr, summary.pool_id, expected_root);
            if cp.pool_id != summary.pool_id || cp.super_root != *expected_root {
                return Err(ClientError::InvalidProofInput(
                    "RootCheckpoint pool_id or super_root mismatch",
                ));
            }
            if cp.bump != expected_cp_bump {
                return Err(ClientError::InvalidProofInput(
                    "RootCheckpoint bump mismatch",
                ));
            }
            decoded_checkpoints.insert(*expected_root, cp);
        }
    }

    let mut roots = Vec::with_capacity(summary.super_roots.len());
    for &(ring_kind, ring_idx, ref root) in &summary.super_roots {
        let provenance = if let Some(slot) = rh
            .as_ref()
            .and_then(|r| lookup_root_in_history(r, ring_kind, ring_idx, root))
        {
            VerifiedRootProvenance {
                super_root: *root,
                root_slot: slot,
                source: RootVerificationSource::RootHistory,
                archived_slot: None,
            }
        } else if let Some(cp) = decoded_checkpoints.get(root) {
            VerifiedRootProvenance {
                super_root: *root,
                root_slot: cp.root_slot,
                source: RootVerificationSource::Checkpoint,
                archived_slot: Some(cp.archived_slot),
            }
        } else {
            return Err(ClientError::InvalidProofInput(
                "super_root not found in GlobalRootHistory or RootCheckpoint",
            ));
        };

        check_root_age_at_slot(&provenance, verified_at_slot, max_root_age_slots)?;
        roots.push(provenance);
    }

    if nullifier_account_exists.iter().any(|&exists| exists) {
        return Err(ClientError::InvalidProofInput(
            "one or more backing notes are already spent on-chain",
        ));
    }

    Ok(OnChainBalanceProofResult {
        summary,
        verified_at_slot,
        roots,
    })
}

/// Complete live solvency verification of a Mode 3 `ThresholdBalanceProof` against fetched
/// `GlobalRootHistory` and `NullifierPDA` state at an explicit RPC `verified_at_slot`
/// (delegates to [`verify_threshold_balance_proof_on_chain_with_checkpoints`] with no checkpoint
/// fallback).
///
/// Use this function (or [`verify_threshold_balance_proof_on_chain_with_checkpoints`]) with
/// `verified_at_slot = Some(context_slot)` (`> 0`) whenever `max_root_age_slots` is `Some(...)`.
pub fn verify_threshold_balance_proof_on_chain_at_slot(
    proof: &ThresholdBalanceProof,
    expected: &BalanceProofVerifyExpectation,
    root_history_account_data: &[u8],
    nullifier_account_exists: &[bool],
    verified_at_slot: Option<u64>,
    max_root_age_slots: Option<u64>,
) -> Result<VerifiedBalanceProofSummary, ClientError> {
    verify_threshold_balance_proof_on_chain_with_checkpoints(
        proof,
        expected,
        Some(root_history_account_data),
        &[],
        nullifier_account_exists,
        verified_at_slot,
        max_root_age_slots,
    )
    .map(|res| res.summary)
}

/// Complete live solvency verification of a Mode 3 `ThresholdBalanceProof` against fetched
/// `GlobalRootHistory` and `NullifierPDA` state (delegates to
/// [`verify_threshold_balance_proof_on_chain_at_slot`] with `verified_at_slot = None`).
///
/// **Important (`max_root_age_slots`):** Because this convenience wrapper does not accept a live
/// RPC `verified_at_slot`, passing `max_root_age_slots = Some(...)` fails closed. Pass
/// `max_root_age_slots = None` here to verify `GlobalRootHistory` membership without a slot-age
/// cap, or call [`verify_threshold_balance_proof_on_chain_at_slot`] /
/// [`verify_threshold_balance_proof_on_chain_with_checkpoints`] with `verified_at_slot = Some(slot)`
/// (`> 0`) when enforcing `max_root_age_slots`.
pub fn verify_threshold_balance_proof_on_chain(
    proof: &ThresholdBalanceProof,
    expected: &BalanceProofVerifyExpectation,
    root_history_account_data: &[u8],
    nullifier_account_exists: &[bool],
    max_root_age_slots: Option<u64>,
) -> Result<VerifiedBalanceProofSummary, ClientError> {
    verify_threshold_balance_proof_on_chain_at_slot(
        proof,
        expected,
        root_history_account_data,
        nullifier_account_exists,
        None,
        max_root_age_slots,
    )
}

/// Per-asset requirement inside a multi-asset Mode 3 portfolio verification (`>= X SOL AND >= Y USDC`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortfolioHoldingsClaim {
    pub mint: [u8; 32],
    /// Minimum holdings threshold in atomic base units (`1` = disclosed token ownership, exact amount hidden).
    pub min_threshold: u64,
    /// Optional per-claim sub-proof cap overriding `PortfolioHoldingsExpectation::max_sub_proofs`.
    pub max_sub_proofs: Option<usize>,
}

/// Expected multi-asset portfolio verification policy (all claims share `(program_id, pool_id,
/// verifier_domain, challenge)` and must ALL succeed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortfolioHoldingsExpectation {
    pub program_id: [u8; 32],
    pub pool_id: u32,
    pub claims: Vec<PortfolioHoldingsClaim>,
    pub verifier_domain: String,
    pub challenge: [u8; 32],
    pub now_unix: Option<u64>,
    pub require_expiry: bool,
    pub max_sub_proofs: usize,
}

impl PortfolioHoldingsExpectation {
    /// Construct a fail-closed multi-asset expectation using canonical `AUDREN_PROGRAM_ID`,
    /// `pool_id = 0`, wall-clock `now_unix = SystemTime::now()`, and `max_sub_proofs = 8`.
    pub fn new(
        claims: Vec<PortfolioHoldingsClaim>,
        verifier_domain: impl Into<String>,
        challenge: [u8; 32],
    ) -> Self {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(u64::MAX);
        Self {
            program_id: AUDREN_PROGRAM_ID,
            pool_id: 0,
            claims,
            verifier_domain: verifier_domain.into(),
            challenge,
            now_unix: Some(now_unix),
            require_expiry: false,
            max_sub_proofs: MAX_BALANCE_PROOF_SUB_PROOFS,
        }
    }

    pub fn with_now_unix(mut self, now_unix: u64) -> Self {
        self.now_unix = Some(now_unix);
        self
    }

    pub fn without_expiry_check(mut self) -> Self {
        self.now_unix = None;
        self
    }
}

/// Deduplicated Solana RPC accounts required to verify a multi-asset Mode 3 portfolio in ONE
/// `getMultipleAccounts` batch (`roots_pda` shared across all claims, plus unique
/// `RootCheckpoint` and `NullifierPDA` addresses in deterministic encounter order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortfolioBalanceProofRpcAccounts {
    pub roots_pda: Address,
    pub checkpoint_pdas: Vec<([u8; 32], Address)>,
    pub nullifier_pdas: Vec<([u8; 32], Address)>,
}

/// Verified result returned by [`verify_portfolio_holdings_on_chain_with_checkpoints`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPortfolioHoldingsResult {
    pub program_id: [u8; 32],
    pub pool_id: u32,
    pub verifier_domain: String,
    pub challenge: [u8; 32],
    pub verified_at_slot: Option<u64>,
    /// Verified per-claim results aligned 1:1 with `expected.claims`.
    pub claims: Vec<OnChainBalanceProofResult>,
}

/// Derive the deduplicated `[GlobalRootHistory, ...unique RootCheckpoints, ...NullifierPDAs]`
/// across an entire multi-asset Mode 3 portfolio for single-batch `getMultipleAccounts` verification.
///
/// Rejects duplicate mints and duplicate non-zero nullifiers across `proofs`.
pub fn portfolio_balance_proof_rpc_accounts(
    proofs: &[ThresholdBalanceProof],
) -> Result<PortfolioBalanceProofRpcAccounts, ClientError> {
    if proofs.is_empty() {
        return Err(ClientError::InvalidProofInput(
            "portfolio proofs must not be empty",
        ));
    }
    let first = balance_proof_rpc_accounts(&proofs[0])?;
    let expected_program_id = proofs[0].program_id.as_str();
    let expected_pool_id = proofs[0].pool_id;

    let mut seen_mints = HashSet::<[u8; 32]>::with_capacity(proofs.len());
    let mut seen_roots = HashSet::<[u8; 32]>::new();
    let mut checkpoint_pdas = Vec::new();
    let mut seen_nfs = HashSet::<[u8; 32]>::new();
    let mut nullifier_pdas = Vec::new();

    for (idx, proof) in proofs.iter().enumerate() {
        let mint = parse_pubkey_b58(&proof.mint)?;
        if !seen_mints.insert(mint) {
            return Err(ClientError::InvalidProofInput(
                "duplicate mint across portfolio proofs",
            ));
        }
        let accs = if idx == 0 {
            first.clone()
        } else {
            if proof.program_id != expected_program_id || proof.pool_id != expected_pool_id {
                return Err(ClientError::InvalidProofInput(
                    "all portfolio proofs must target the same program_id and pool_id",
                ));
            }
            balance_proof_rpc_accounts(proof)?
        };
        for (root, pda) in accs.checkpoint_pdas {
            if seen_roots.insert(root) {
                checkpoint_pdas.push((root, pda));
            }
        }
        for (nf, pda) in accs.nullifier_pdas {
            if !seen_nfs.insert(nf) {
                return Err(ClientError::InvalidProofInput(
                    "duplicate nullifier across portfolio proofs",
                ));
            }
            nullifier_pdas.push((nf, pda));
        }
    }

    Ok(PortfolioBalanceProofRpcAccounts {
        roots_pda: first.roots_pda,
        checkpoint_pdas,
        nullifier_pdas,
    })
}

/// Complete live solvency verification of a multi-asset Mode 3 portfolio (`>= X SOL AND >= Y USDC`)
/// against ONE batched Solana `getMultipleAccounts` fetch (`GlobalRootHistory`, deduplicated
/// `RootCheckpoint` PDAs, and unique `NullifierPDA`s ordered identically to
/// [`portfolio_balance_proof_rpc_accounts`]).
///
/// **Caller security requirements (owner checks):**
/// - Callers MUST enforce `account.owner == expected.program_id` before passing
///   `root_history_account_data` (`Some(bytes)`) or any `checkpoint_accounts[i]` (`Some(bytes)`)
///   so attacker-owned accounts with forged bytes cannot be accepted.
/// - Callers MUST compute each `nullifier_account_exists[i]` with an owner check on 0-byte
///   `NullifierPDA`s: `exists = acc.map(|a| a.owner == program_id).unwrap_or(false)`.
///
/// 1. Verifies every Groth16 sub-proof offline fail-fast before decoding on-chain state and rejects
///    duplicate mints or duplicate nullifiers across claims.
/// 2. Matches proofs 1:1 against distinct `expected.claims` mints (regardless of input proof order).
/// 3. Decodes `GlobalRootHistory` and unique `RootCheckpoint` PDAs once (verifying canonical PDA
///    bumps), enforces fail-closed `max_root_age_slots` (strictly requiring
///    `verified_at_slot = Some(slot)` with `slot > 0` and checked subtraction against both
///    `root_slot` and checkpoint `archived_slot`), verifies every backing `NullifierPDA` is unspent,
///    and returns verified claims aligned 1:1 with `expected.claims`.
pub fn verify_portfolio_holdings_on_chain_with_checkpoints(
    proofs: &[ThresholdBalanceProof],
    expected: &PortfolioHoldingsExpectation,
    root_history_account_data: Option<&[u8]>,
    checkpoint_accounts: &[Option<&[u8]>],
    nullifier_account_exists: &[bool],
    verified_at_slot: Option<u64>,
    max_root_age_slots: Option<u64>,
) -> Result<VerifiedPortfolioHoldingsResult, ClientError> {
    if expected.claims.is_empty() {
        return Err(ClientError::InvalidProofInput(
            "expected.claims must not be empty",
        ));
    }
    if proofs.len() != expected.claims.len() {
        return Err(ClientError::InvalidProofInput(
            "portfolio proofs length must match expected.claims length",
        ));
    }
    validate_verifier_domain(&expected.verifier_domain)?;

    let mut claim_by_mint: std::collections::HashMap<[u8; 32], usize> =
        std::collections::HashMap::with_capacity(expected.claims.len());
    for (idx, claim) in expected.claims.iter().enumerate() {
        if claim_by_mint.insert(claim.mint, idx).is_some() {
            return Err(ClientError::InvalidProofInput(
                "duplicate mint in expected.claims",
            ));
        }
    }

    // Step 1: Fail-fast offline Groth16 verification + 1:1 mint matching + cross-claim nullifier uniqueness.
    let mut matched_summaries: Vec<Option<VerifiedBalanceProofSummary>> =
        vec![None; expected.claims.len()];
    let mut seen_portfolio_nullifiers = HashSet::<[u8; 32]>::new();
    for proof in proofs {
        let mint = parse_pubkey_b58(&proof.mint)?;
        let &claim_idx = claim_by_mint
            .get(&mint)
            .ok_or(ClientError::InvalidProofInput(
                "portfolio proof mint is not in expected.claims",
            ))?;
        if matched_summaries[claim_idx].is_some() {
            return Err(ClientError::InvalidProofInput(
                "duplicate portfolio proof supplied for the same mint",
            ));
        }
        let claim = &expected.claims[claim_idx];
        let claim_exp = BalanceProofVerifyExpectation {
            program_id: expected.program_id,
            pool_id: expected.pool_id,
            mint: claim.mint,
            min_threshold: claim.min_threshold,
            verifier_domain: expected.verifier_domain.clone(),
            challenge: expected.challenge,
            now_unix: expected.now_unix,
            require_expiry: expected.require_expiry,
            max_sub_proofs: claim.max_sub_proofs.unwrap_or(expected.max_sub_proofs),
        };
        let summary = verify_threshold_balance_proof_crypto(proof, &claim_exp)?;
        for &nf in &summary.unique_nullifiers {
            if !seen_portfolio_nullifiers.insert(nf) {
                return Err(ClientError::InvalidProofInput(
                    "duplicate nullifier across portfolio proofs",
                ));
            }
        }
        matched_summaries[claim_idx] = Some(summary);
    }

    // Step 2: Validate deduplicated RPC slices once.
    let rpc_accounts = portfolio_balance_proof_rpc_accounts(proofs)?;
    if !checkpoint_accounts.is_empty()
        && checkpoint_accounts.len() != rpc_accounts.checkpoint_pdas.len()
    {
        return Err(ClientError::InvalidProofInput(
            "checkpoint_accounts length mismatch",
        ));
    }
    if nullifier_account_exists.len() != rpc_accounts.nullifier_pdas.len() {
        return Err(ClientError::InvalidProofInput(
            "nullifier_account_exists length mismatch",
        ));
    }

    let expected_program_addr = Address::new_from_array(expected.program_id);
    let (_, expected_roots_bump) = derive_roots_pda(&expected_program_addr, expected.pool_id);

    let rh = match root_history_account_data {
        Some(bytes) => {
            let decoded = GlobalRootHistory::decode_boxed(bytes).ok_or(
                ClientError::InvalidEncoding("invalid GlobalRootHistory account data"),
            )?;
            if decoded.pool_id != expected.pool_id {
                return Err(ClientError::InvalidProofInput(
                    "GlobalRootHistory pool_id mismatch",
                ));
            }
            if decoded.bump != expected_roots_bump {
                return Err(ClientError::InvalidProofInput(
                    "GlobalRootHistory bump mismatch",
                ));
            }
            Some(decoded)
        }
        None => {
            if checkpoint_accounts.is_empty() {
                return Err(ClientError::InvalidEncoding(
                    "GlobalRootHistory account data required when no RootCheckpoint accounts supplied",
                ));
            }
            None
        }
    };

    let mut decoded_checkpoints = std::collections::HashMap::<[u8; 32], RootCheckpoint>::new();
    for (idx, &(expected_root, _)) in rpc_accounts.checkpoint_pdas.iter().enumerate() {
        if let Some(Some(raw)) = checkpoint_accounts.get(idx) {
            let cp = RootCheckpoint::decode(raw)
                .ok_or(ClientError::InvalidEncoding("invalid RootCheckpoint account data"))?;
            let (_, expected_cp_bump) =
                derive_root_checkpoint_pda(&expected_program_addr, expected.pool_id, &expected_root);
            if cp.pool_id != expected.pool_id || cp.super_root != expected_root {
                return Err(ClientError::InvalidProofInput(
                    "RootCheckpoint pool_id or super_root mismatch",
                ));
            }
            if cp.bump != expected_cp_bump {
                return Err(ClientError::InvalidProofInput(
                    "RootCheckpoint bump mismatch",
                ));
            }
            decoded_checkpoints.insert(expected_root, cp);
        }
    }

    let mut nf_exists_map =
        std::collections::HashMap::<[u8; 32], bool>::with_capacity(rpc_accounts.nullifier_pdas.len());
    for ((nf, _), &exists) in rpc_accounts
        .nullifier_pdas
        .iter()
        .zip(nullifier_account_exists.iter())
    {
        nf_exists_map.insert(*nf, exists);
    }

    let mut verified_claims = Vec::with_capacity(expected.claims.len());

    for opt_summary in matched_summaries {
        let summary = opt_summary.ok_or(ClientError::InvalidProofInput(
            "missing portfolio proof for expected claim",
        ))?;
        let mut roots = Vec::with_capacity(summary.super_roots.len());
        for &(ring_kind, ring_idx, ref root) in &summary.super_roots {
            let provenance = if let Some(slot) = rh
                .as_ref()
                .and_then(|r| lookup_root_in_history(r, ring_kind, ring_idx, root))
            {
                VerifiedRootProvenance {
                    super_root: *root,
                    root_slot: slot,
                    source: RootVerificationSource::RootHistory,
                    archived_slot: None,
                }
            } else if let Some(cp) = decoded_checkpoints.get(root) {
                VerifiedRootProvenance {
                    super_root: *root,
                    root_slot: cp.root_slot,
                    source: RootVerificationSource::Checkpoint,
                    archived_slot: Some(cp.archived_slot),
                }
            } else {
                return Err(ClientError::InvalidProofInput(
                    "super_root not found in GlobalRootHistory or RootCheckpoint",
                ));
            };

            check_root_age_at_slot(&provenance, verified_at_slot, max_root_age_slots)?;
            roots.push(provenance);
        }

        if summary
            .unique_nullifiers
            .iter()
            .any(|nf| nf_exists_map.get(nf).copied().unwrap_or(true))
        {
            return Err(ClientError::InvalidProofInput(
                "one or more backing notes are already spent on-chain",
            ));
        }

        verified_claims.push(OnChainBalanceProofResult {
            summary,
            verified_at_slot,
            roots,
        });
    }

    Ok(VerifiedPortfolioHoldingsResult {
        program_id: expected.program_id,
        pool_id: expected.pool_id,
        verifier_domain: expected.verifier_domain.clone(),
        challenge: expected.challenge,
        verified_at_slot,
        claims: verified_claims,
    })
}

const B64URL_ALPHA: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode_nopad(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(B64URL_ALPHA[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHA[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHA[((n >> 6) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHA[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(B64URL_ALPHA[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHA[((n >> 12) & 0x3f) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(B64URL_ALPHA[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHA[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHA[((n >> 6) & 0x3f) as usize] as char);
    }
    out
}

fn b64url_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn base64url_decode_nopad(s: &str) -> Result<Vec<u8>, ClientError> {
    let pad = s.bytes().rev().take_while(|&b| b == b'=').count();
    if pad > 2 || (pad > 0 && !s.len().is_multiple_of(4)) {
        return Err(ClientError::InvalidEncoding("invalid base64url padding"));
    }
    let s = &s[..s.len() - pad];
    let b = s.as_bytes();
    if b.len() % 4 == 1 {
        return Err(ClientError::InvalidEncoding("invalid base64url length"));
    }
    let mut out = Vec::with_capacity((b.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= b.len() {
        let v0 = b64url_val(b[i]).ok_or(ClientError::InvalidEncoding("invalid base64url char"))?;
        let v1 =
            b64url_val(b[i + 1]).ok_or(ClientError::InvalidEncoding("invalid base64url char"))?;
        let v2 =
            b64url_val(b[i + 2]).ok_or(ClientError::InvalidEncoding("invalid base64url char"))?;
        let v3 =
            b64url_val(b[i + 3]).ok_or(ClientError::InvalidEncoding("invalid base64url char"))?;
        let n = ((v0 as u32) << 18) | ((v1 as u32) << 12) | ((v2 as u32) << 6) | (v3 as u32);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    let rem = b.len() - i;
    if rem == 2 {
        let v0 = b64url_val(b[i]).ok_or(ClientError::InvalidEncoding("invalid base64url char"))?;
        let v1 =
            b64url_val(b[i + 1]).ok_or(ClientError::InvalidEncoding("invalid base64url char"))?;
        if (v1 & 0x0f) != 0 {
            return Err(ClientError::InvalidEncoding(
                "non-canonical base64url padding bits",
            ));
        }
        out.push((v0 << 2) | (v1 >> 4));
    } else if rem == 3 {
        let v0 = b64url_val(b[i]).ok_or(ClientError::InvalidEncoding("invalid base64url char"))?;
        let v1 =
            b64url_val(b[i + 1]).ok_or(ClientError::InvalidEncoding("invalid base64url char"))?;
        let v2 =
            b64url_val(b[i + 2]).ok_or(ClientError::InvalidEncoding("invalid base64url char"))?;
        if (v2 & 0x03) != 0 {
            return Err(ClientError::InvalidEncoding(
                "non-canonical base64url padding bits",
            ));
        }
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
    }
    Ok(out)
}

/// Encode a `ThresholdBalanceProof` as compact URL-safe base64 JSON suitable for the
/// `X-Audren-Holdings-Proof` HTTP header (`<= 16 KiB`).
pub fn encode_balance_proof_header(proof: &ThresholdBalanceProof) -> Result<String, ClientError> {
    let json = serde_json::to_vec(proof)
        .map_err(|_| ClientError::InvalidEncoding("failed to serialize balance proof"))?;
    let encoded = base64url_encode_nopad(&json);
    if encoded.len() > MAX_BALANCE_PROOF_HEADER_BYTES {
        return Err(ClientError::InvalidEncoding(
            "encoded balance proof header exceeds 16 KiB limit",
        ));
    }
    Ok(encoded)
}

/// Decode a compact URL-safe base64 JSON `X-Audren-Holdings-Proof` HTTP header (`<= 16 KiB`).
pub fn decode_balance_proof_header(header: &str) -> Result<ThresholdBalanceProof, ClientError> {
    let trimmed = header.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_BALANCE_PROOF_HEADER_BYTES {
        return Err(ClientError::InvalidEncoding(
            "balance proof header empty or exceeds 16 KiB limit",
        ));
    }
    let raw = base64url_decode_nopad(trimmed)?;
    let parsed: ThresholdBalanceProof = serde_json::from_slice(&raw)
        .map_err(|_| ClientError::InvalidEncoding("invalid balance proof JSON payload"))?;
    if parsed.schema != BALANCE_PROOF_SCHEMA {
        return Err(ClientError::InvalidEncoding(
            "unsupported balance proof schema",
        ));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use audren_circuits::{
        merkle::{
            build_historical_witness_4ary, compute_subtree_256_root, compute_super_root_4ary,
            zero_hashes_4ary,
        },
        note::{compute_note_commitment, compute_real_nullifier, derive_stealth_owner},
        poseidon::poseidon4,
    };
    use audren_core::{
        layout::{
            ROOTS_MAGIC, ROOT_HISTORY_LEN, RT_OFF_BUMP, RT_OFF_EPOCH_COUNT, RT_OFF_EPOCH_CURSOR,
            RT_OFF_EPOCH_INTERVAL, RT_OFF_EPOCH_RING, RT_OFF_LATEST_LANE_COUNTS,
            RT_OFF_LATEST_LANE_ROOTS, RT_OFF_LATEST_SLOT, RT_OFF_LATEST_SUPER_ROOT, RT_OFF_MAGIC,
            RT_OFF_POOL_ID, RT_OFF_SLOT_COUNT, RT_OFF_SLOT_CURSOR, RT_OFF_SLOT_RING,
            RT_OFF_STABLE_EPOCH_ID, RT_OFF_STABLE_LANE_COUNTS, RT_OFF_STABLE_LANE_ROOTS,
            RT_OFF_STABLE_SLOT, RT_OFF_STABLE_SUPER_ROOT, RT_OFF_VERSION,
        },
        NUM_LANES, PROTOCOL_VERSION, WSOL_MINT,
    };
    use rand::{rngs::StdRng, SeedableRng};

    fn dummy_owned_note(
        keys: &AudrenKeys,
        mint: [u8; 32],
        lane_id: u8,
        leaf_index: u64,
        amount: u64,
        seed_byte: u8,
    ) -> OwnedNote {
        let tweak = Fr::from(0x1000u64 + seed_byte as u64);
        let blinding = Fr::from(0x2000u64 + seed_byte as u64);
        let stealth = derive_stealth_owner(keys.spend_pk, tweak);
        let asset_id = derive_asset_id(&mint);
        let cm = compute_note_commitment(stealth, asset_id, amount, blinding);
        let global_leaf = ((lane_id as u64) << 36) | leaf_index;
        let nf = compute_real_nullifier(keys.nk, cm, global_leaf);
        OwnedNote {
            pool_id: 0,
            lane_id,
            leaf_index,
            global_leaf_index: global_leaf,
            mint,
            amount,
            tweak: fr_to_be_bytes(&tweak),
            blinding: fr_to_be_bytes(&blinding),
            stealth_owner: fr_to_be_bytes(&stealth),
            commitment: fr_to_be_bytes(&cm),
            nullifier: fr_to_be_bytes(&nf),
            payment_id: [0u8; 14],
            is_dynamic: false,
            spent: false,
            frozen_intra_siblings: None,
            frozen_intra_positions: None,
        }
    }

    #[test]
    fn vk_joinsplit_default_matches_canonical_pk_vk() {
        let prover = AudrenProver::from_canonical_pk();
        assert_eq!(vk_joinsplit_default(), prover.vk);
    }

    #[test]
    fn threshold_balance_proof_single_asset_and_multi_note_bundle_roundtrip() {
        let prover = AudrenProver::from_canonical_pk();
        let keys = AudrenKeys::from_seed(&[0x33u8; 32]);
        let mut rng = StdRng::seed_from_u64(0xABCD_1234);

        // 4 fragmented notes of 6 SOL = 24 SOL total on lane 0
        let notes: Vec<OwnedNote> = (0..4)
            .map(|i| dummy_owned_note(&keys, WSOL_MINT, 0, i as u64, 6_000_000_000, i as u8))
            .collect();
        let cms: Vec<Fr> = notes
            .iter()
            .map(|n| fr_from_be_bytes_strict(&n.commitment).unwrap())
            .collect();

        let zero_h = zero_hashes_4ary();
        let lane_roots = [zero_h[18]; 16];
        let paths: Vec<MerklePath4Ary> = (0..4)
            .map(|i| {
                build_historical_witness_4ary(0, i as u64, &lane_roots, 4, &[], &cms, Some(&cms))
            })
            .collect();
        // Compute exact super_root from path 0
        let super_root_fr = paths[0].compute_root(cms[0]);
        for i in 1..4 {
            assert_eq!(paths[i].compute_root(cms[i]), super_root_fr);
        }
        let super_root = fr_to_be_bytes(&super_root_fr);

        // 1. Prove hidden asset ownership (>= 1 lamport) via 1-note padded proof
        let plan_asset = plan_threshold_balance_proof(&notes, 1, 8, None).unwrap();
        assert_eq!(plan_asset.chunks.len(), 1);
        assert_eq!(plan_asset.chunks[0].notes.len(), 1);
        let challenge = [0x99u8; 32];
        let asset_proof = prove_threshold_balance(
            &prover,
            &keys,
            &AUDREN_PROGRAM_ID,
            0,
            &WSOL_MINT,
            1,
            "audren.xyz",
            challenge,
            2_000_000_000,
            false,
            &[ThresholdSubProofWitnessInput {
                notes: vec![notes[0].clone()],
                merkle_paths: vec![paths[0].clone()],
                sub_threshold: 1,
                super_root,
                root_ring_kind: ROOT_RING_EPOCH,
                root_ring_idx: 0,
            }],
            &mut rng,
        )
        .expect("asset ownership proof");
        // Padded mode hides 1-note vs 2-note arity (both nullifiers non-zero)
        assert_ne!(asset_proof.proofs[0].nullifiers_hex[1], "00".repeat(32));

        // Header encode/decode roundtrip
        let hdr = encode_balance_proof_header(&asset_proof).unwrap();
        let decoded = decode_balance_proof_header(&hdr).unwrap();
        assert_eq!(decoded, asset_proof);

        // 2. Prove >= 20 SOL across 4 x 6 SOL fragmented notes (2-proof bundle!)
        let plan_20 = plan_threshold_balance_proof(&notes, 20_000_000_000, 8, None).unwrap();
        assert_eq!(plan_20.chunks.len(), 2);
        assert_eq!(plan_20.chunks[0].sub_threshold, 12_000_000_000);
        assert_eq!(plan_20.chunks[1].sub_threshold, 8_000_000_000);
        let sub_inputs: Vec<ThresholdSubProofWitnessInput> = plan_20
            .chunks
            .iter()
            .map(|ch| {
                let ps: Vec<MerklePath4Ary> = ch
                    .notes
                    .iter()
                    .map(|n| paths[n.leaf_index as usize].clone())
                    .collect();
                ThresholdSubProofWitnessInput {
                    notes: ch.notes.clone(),
                    merkle_paths: ps,
                    sub_threshold: ch.sub_threshold,
                    super_root,
                    root_ring_kind: ROOT_RING_EPOCH,
                    root_ring_idx: 0,
                }
            })
            .collect();

        let bundle_proof = prove_threshold_balance(
            &prover,
            &keys,
            &AUDREN_PROGRAM_ID,
            0,
            &WSOL_MINT,
            20_000_000_000,
            "gateway.audren.xyz",
            challenge,
            2_000_000_000,
            false,
            &sub_inputs,
            &mut rng,
        )
        .expect("20 SOL bundle proof");

        // Verify satisfies >= 15 SOL verifier too
        let mut exp = BalanceProofVerifyExpectation::new(
            WSOL_MINT,
            15_000_000_000,
            "gateway.audren.xyz",
            challenge,
        );
        exp.now_unix = Some(1_900_000_000);
        exp.require_expiry = true;
        let summary = verify_threshold_balance_proof_crypto(&bundle_proof, &exp).unwrap();
        assert_eq!(summary.proven_threshold, 20_000_000_000);
        assert_eq!(summary.unique_nullifiers.len(), 4);

        // Live GlobalRootHistory check
        let mut rh_buf = vec![0u8; ROOT_HISTORY_LEN];
        rh_buf[RT_OFF_MAGIC..RT_OFF_MAGIC + 8].copy_from_slice(&ROOTS_MAGIC);
        rh_buf[RT_OFF_VERSION] = PROTOCOL_VERSION;
        rh_buf[RT_OFF_BUMP] = 254;
        rh_buf[RT_OFF_POOL_ID..RT_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
        rh_buf[RT_OFF_SLOT_CURSOR..RT_OFF_SLOT_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
        rh_buf[RT_OFF_EPOCH_CURSOR..RT_OFF_EPOCH_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
        rh_buf[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        rh_buf[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        rh_buf[RT_OFF_LATEST_SLOT..RT_OFF_LATEST_SLOT + 8].copy_from_slice(&120u64.to_le_bytes());
        rh_buf[RT_OFF_EPOCH_INTERVAL..RT_OFF_EPOCH_INTERVAL + 8]
            .copy_from_slice(&32u64.to_le_bytes());
        rh_buf[RT_OFF_LATEST_SUPER_ROOT..RT_OFF_LATEST_SUPER_ROOT + 32]
            .copy_from_slice(&super_root);
        rh_buf[RT_OFF_STABLE_SUPER_ROOT..RT_OFF_STABLE_SUPER_ROOT + 32]
            .copy_from_slice(&super_root);
        rh_buf[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 32].copy_from_slice(&super_root);
        rh_buf[RT_OFF_SLOT_RING + 32..RT_OFF_SLOT_RING + 40]
            .copy_from_slice(&100u64.to_le_bytes());
        rh_buf[RT_OFF_EPOCH_RING..RT_OFF_EPOCH_RING + 32].copy_from_slice(&super_root);
        rh_buf[RT_OFF_EPOCH_RING + 32..RT_OFF_EPOCH_RING + 40]
            .copy_from_slice(&100u64.to_le_bytes());

        let rpc_accs = balance_proof_rpc_accounts(&bundle_proof).unwrap();
        assert_eq!(rpc_accs.nullifier_pdas.len(), 4);
        // Fail closed when max_root_age_slots is set without an explicit verified_at_slot (> 0)
        assert!(verify_threshold_balance_proof_on_chain(
            &bundle_proof,
            &exp,
            &rh_buf,
            &[false, false, false, false],
            Some(50),
        )
        .is_err());
        verify_threshold_balance_proof_on_chain(
            &bundle_proof,
            &exp,
            &rh_buf,
            &[false, false, false, false],
            None,
        )
        .expect("live unspent verification without age cap passes");
        verify_threshold_balance_proof_on_chain_at_slot(
            &bundle_proof,
            &exp,
            &rh_buf,
            &[false, false, false, false],
            Some(120),
            Some(50),
        )
        .expect("live unspent verification with explicit verified_at_slot passes");

        // Negative: spent note MUST fail!
        assert!(verify_threshold_balance_proof_on_chain_at_slot(
            &bundle_proof,
            &exp,
            &rh_buf,
            &[false, true, false, false],
            Some(120),
            Some(50),
        )
        .is_err());

        // Negative: expired proof MUST fail!
        let mut exp_expired = exp.clone();
        exp_expired.now_unix = Some(2_000_000_001);
        assert!(verify_threshold_balance_proof_crypto(&bundle_proof, &exp_expired).is_err());

        // Negative: wrong verifier domain MUST fail!
        let mut exp_domain = exp.clone();
        exp_domain.verifier_domain = "evil.example".to_string();
        assert!(verify_threshold_balance_proof_crypto(&bundle_proof, &exp_domain).is_err());

        // Negative: wrong mint MUST fail!
        let mut exp_mint = exp.clone();
        exp_mint.mint = [0xABu8; 32];
        assert!(verify_threshold_balance_proof_crypto(&bundle_proof, &exp_mint).is_err());

        // Negative: spliced single sub-proof MUST fail (sub_count mismatch in ctx_hash)!
        let mut spliced = bundle_proof.clone();
        spliced.proofs.truncate(1);
        spliced.min_threshold = 12_000_000_000;
        let mut exp_spliced = exp.clone();
        exp_spliced.min_threshold = 12_000_000_000;
        assert!(verify_threshold_balance_proof_crypto(&spliced, &exp_spliced).is_err());

        // Negative: duplicate nullifier replay MUST fail!
        let mut dup = bundle_proof.clone();
        dup.proofs[1] = dup.proofs[0].clone();
        assert!(verify_threshold_balance_proof_crypto(&dup, &exp).is_err());

        // Negative: higher verifier threshold (25 SOL > 20 SOL) MUST fail!
        let mut exp_high = exp.clone();
        exp_high.min_threshold = 25_000_000_000;
        assert!(verify_threshold_balance_proof_crypto(&bundle_proof, &exp_high).is_err());

        // Negative: mixed mints & mixed pools rejected by planner
        let mut mixed_mint_notes = notes.clone();
        mixed_mint_notes[1].mint = [0xABu8; 32];
        assert!(plan_threshold_balance_proof(&mixed_mint_notes, 1, 8, None).is_none());
        let mut mixed_pool_notes = notes.clone();
        mixed_pool_notes[1].pool_id = 1;
        assert!(plan_threshold_balance_proof(&mixed_pool_notes, 1, 8, None).is_none());

        // Negative: duplicate note fails fast before proving
        assert!(prove_threshold_balance(
            &prover,
            &keys,
            &AUDREN_PROGRAM_ID,
            0,
            &WSOL_MINT,
            6_000_000_000,
            "audren.xyz",
            challenge,
            2_000_000_000,
            false,
            &[
                ThresholdSubProofWitnessInput {
                    notes: vec![notes[0].clone()],
                    merkle_paths: vec![paths[0].clone()],
                    sub_threshold: 3_000_000_000,
                    super_root,
                    root_ring_kind: ROOT_RING_EPOCH,
                    root_ring_idx: 0,
                },
                ThresholdSubProofWitnessInput {
                    notes: vec![notes[0].clone()],
                    merkle_paths: vec![paths[0].clone()],
                    sub_threshold: 3_000_000_000,
                    super_root,
                    root_ring_kind: ROOT_RING_EPOCH,
                    root_ring_idx: 0,
                },
            ],
            &mut rng,
        )
        .is_err());

        // Negative: excessive base64url padding rejected
        let padded_bad = format!("{hdr}===");
        assert!(decode_balance_proof_header(&padded_bad).is_err());
    }

    #[test]
    fn derive_gateway_challenge_and_prove_from_store_roundtrip() {
        let prover = AudrenProver::from_canonical_pk();
        let keys = AudrenKeys::from_seed(&[0x77u8; 32]);
        let mut rng = StdRng::seed_from_u64(0xCAFE_BABE);

        // Deterministic Gateway challenge check
        let chal = derive_gateway_holdings_challenge("gateway.audren.xyz", &WSOL_MINT, 42).unwrap();
        let mut expected_h = Sha256::new();
        expected_h.update(b"audren/v1/gateway_holdings_challenge");
        expected_h.update([0u8]);
        expected_h.update(b"gateway.audren.xyz");
        expected_h.update([0u8]);
        expected_h.update(bs58::encode(&WSOL_MINT).into_string().as_bytes());
        expected_h.update(42u64.to_le_bytes());
        let expected_chal: [u8; 32] = expected_h.finalize().into();
        assert_eq!(chal, expected_chal);
        assert!(derive_gateway_holdings_challenge("bad domain", &WSOL_MINT, 1).is_err());

        // Populate CompactWalletStore with 3 x 10 SOL notes on lane 0
        let mut store = CompactWalletStore::new(0, 0);
        let mut notes = Vec::new();
        let mut cms_fr = Vec::new();
        for i in 0..3 {
            let n = dummy_owned_note(&keys, WSOL_MINT, 0, i as u64, 10_000_000_000, i as u8);
            cms_fr.push(fr_from_be_bytes_strict(&n.commitment).unwrap());
            store.lanes[0].frontier_leaves.push(n.commitment);
            notes.push(n);
        }
        store.lanes[0].next_memo_leaf = 3;
        store.notes = notes;

        let zero_h = zero_hashes_4ary();
        let mut lane_roots_fr = [zero_h[18]; NUM_LANES];
        let mut cur = compute_subtree_256_root(&cms_fr, 3);
        for &zh in &zero_h[4..18] {
            cur = poseidon4(cur, zh, zh, zh);
        }
        lane_roots_fr[0] = cur;
        let super_root_fr = compute_super_root_4ary(&lane_roots_fr);
        let super_root = fr_to_be_bytes(&super_root_fr);

        let mut rh_buf = vec![0u8; ROOT_HISTORY_LEN];
        rh_buf[RT_OFF_MAGIC..RT_OFF_MAGIC + 8].copy_from_slice(&ROOTS_MAGIC);
        rh_buf[RT_OFF_VERSION] = PROTOCOL_VERSION;
        rh_buf[RT_OFF_BUMP] = 254;
        rh_buf[RT_OFF_POOL_ID..RT_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
        rh_buf[RT_OFF_SLOT_CURSOR..RT_OFF_SLOT_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
        rh_buf[RT_OFF_EPOCH_CURSOR..RT_OFF_EPOCH_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
        rh_buf[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        rh_buf[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        rh_buf[RT_OFF_LATEST_SLOT..RT_OFF_LATEST_SLOT + 8].copy_from_slice(&96u64.to_le_bytes());
        rh_buf[RT_OFF_STABLE_SLOT..RT_OFF_STABLE_SLOT + 8].copy_from_slice(&96u64.to_le_bytes());
        rh_buf[RT_OFF_STABLE_EPOCH_ID..RT_OFF_STABLE_EPOCH_ID + 8]
            .copy_from_slice(&3u64.to_le_bytes());
        rh_buf[RT_OFF_EPOCH_INTERVAL..RT_OFF_EPOCH_INTERVAL + 8]
            .copy_from_slice(&32u64.to_le_bytes());
        rh_buf[RT_OFF_LATEST_SUPER_ROOT..RT_OFF_LATEST_SUPER_ROOT + 32]
            .copy_from_slice(&super_root);
        rh_buf[RT_OFF_STABLE_SUPER_ROOT..RT_OFF_STABLE_SUPER_ROOT + 32]
            .copy_from_slice(&super_root);
        for l in 0..NUM_LANES {
            let lr = fr_to_be_bytes(&lane_roots_fr[l]);
            let cnt = if l == 0 { 3u64 } else { 0u64 };
            rh_buf[RT_OFF_LATEST_LANE_ROOTS + l * 32..RT_OFF_LATEST_LANE_ROOTS + (l + 1) * 32]
                .copy_from_slice(&lr);
            rh_buf[RT_OFF_STABLE_LANE_ROOTS + l * 32..RT_OFF_STABLE_LANE_ROOTS + (l + 1) * 32]
                .copy_from_slice(&lr);
            rh_buf[RT_OFF_LATEST_LANE_COUNTS + l * 8..RT_OFF_LATEST_LANE_COUNTS + (l + 1) * 8]
                .copy_from_slice(&cnt.to_le_bytes());
            rh_buf[RT_OFF_STABLE_LANE_COUNTS + l * 8..RT_OFF_STABLE_LANE_COUNTS + (l + 1) * 8]
                .copy_from_slice(&cnt.to_le_bytes());
        }
        rh_buf[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 32].copy_from_slice(&super_root);
        rh_buf[RT_OFF_SLOT_RING + 32..RT_OFF_SLOT_RING + 40].copy_from_slice(&96u64.to_le_bytes());
        rh_buf[RT_OFF_EPOCH_RING..RT_OFF_EPOCH_RING + 32].copy_from_slice(&super_root);
        rh_buf[RT_OFF_EPOCH_RING + 32..RT_OFF_EPOCH_RING + 40]
            .copy_from_slice(&96u64.to_le_bytes());

        let rh = GlobalRootHistory::decode_boxed(&rh_buf).unwrap();
        let params = ProveHoldingsParams::new(
            WSOL_MINT,
            25_000_000_000,
            "gateway.audren.xyz",
            chal,
            2_000_000_000,
        );
        let proof =
            prove_threshold_balance_from_store(&prover, &keys, &store, &rh, &params, &mut rng)
                .expect("1-call store proof");
        assert_eq!(proof.proofs.len(), 2);

        let exp = BalanceProofVerifyExpectation::new(
            WSOL_MINT,
            25_000_000_000,
            "gateway.audren.xyz",
            chal,
        );
        // P0-2 regression: default `BalanceProofVerifyExpectation::new` enforces wall-clock expiry!
        assert!(exp.now_unix.is_some());
        let summary = verify_threshold_balance_proof_on_chain_at_slot(
            &proof,
            &exp,
            &rh_buf,
            &vec![false; balance_proof_rpc_accounts(&proof).unwrap().nullifier_pdas.len()],
            Some(96),
            Some(10),
        )
        .expect("on-chain verify");
        assert_eq!(summary.proven_threshold, 25_000_000_000);

        // Expired proof MUST be rejected by default without caller manually setting `now_unix`,
        // while `.without_expiry_check()` explicitly disables wall-clock expiry for offline vectors.
        let expired_params = ProveHoldingsParams::new(
            WSOL_MINT,
            25_000_000_000,
            "gateway.audren.xyz",
            chal,
            1_700_000_000,
        );
        let expired_proof = prove_threshold_balance_from_store(
            &prover,
            &keys,
            &store,
            &rh,
            &expired_params,
            &mut rng,
        )
        .expect("expired proof builds");
        assert!(
            verify_threshold_balance_proof_crypto(&expired_proof, &exp).is_err(),
            "default BalanceProofVerifyExpectation::new must reject expired proofs fail-closed"
        );
        assert!(
            verify_threshold_balance_proof_crypto(
                &expired_proof,
                &exp.clone().without_expiry_check()
            )
            .is_ok(),
            "without_expiry_check must opt out explicitly for offline test vectors"
        );

        // P1-7 regression: invalid max_sub_proofs & fragmented notes return distinct errors.
        let mut bad_cap = params.clone();
        bad_cap.max_sub_proofs = 0;
        let err_cap = prove_threshold_balance_from_store(&prover, &keys, &store, &rh, &bad_cap, &mut rng)
            .unwrap_err();
        assert!(err_cap.to_string().contains("max_sub_proofs"));

        let mut frag_params = params.clone();
        frag_params.max_sub_proofs = 1; // 3 notes (10 + 10 + 10 = 30) need 2 sub-proofs for 25 SOL
        let err_frag =
            prove_threshold_balance_from_store(&prover, &keys, &store, &rh, &frag_params, &mut rng)
                .unwrap_err();
        assert!(err_frag.to_string().contains("fragmented"));

        // Round-3 Audit regression: mismatched keys.nk or keys.spend_pk MUST fail closed upfront!
        let mut bad_nk_keys = keys.clone();
        bad_nk_keys.nk = Fr::from(999u64);
        assert!(
            prove_threshold_balance_from_store(&prover, &bad_nk_keys, &store, &rh, &params, &mut rng)
                .is_err(),
            "mismatched keys.nk must be rejected upfront"
        );
        let mut zero_nk_keys = keys.clone();
        zero_nk_keys.nk = Fr::from(0u64);
        assert!(
            prove_threshold_balance_from_store(&prover, &zero_nk_keys, &store, &rh, &params, &mut rng)
                .is_err(),
            "zero keys.nk must be rejected upfront"
        );
        let mut bad_pk_keys = keys.clone();
        bad_pk_keys.spend_pk = Fr::from(777u64);
        assert!(
            prove_threshold_balance_from_store(&prover, &bad_pk_keys, &store, &rh, &params, &mut rng)
                .is_err(),
            "mismatched keys.spend_pk must be rejected upfront"
        );
    }

    #[test]
    fn exclude_nullifiers_and_multi_asset_portfolio_verification() {
        use audren_circuits::merkle::{compute_subtree_256_root, compute_super_root_4ary};
        use audren_circuits::poseidon::poseidon4;
        use audren_core::{
            layout::{
                RootCheckpoint, CP_OFF_ARCHIVED_SLOT, CP_OFF_BUMP, CP_OFF_POOL_ID,
                CP_OFF_ROOT_SLOT, CP_OFF_SUPER_ROOT, CP_OFF_VERSION, MEMO_PAYMENT_ID_LEN,
                ROOT_CHECKPOINT_LEN, ROOT_CHECKPOINT_MAGIC, ROOTS_MAGIC, ROOT_HISTORY_LEN,
                RT_OFF_BUMP, RT_OFF_EPOCH_COUNT, RT_OFF_EPOCH_CURSOR, RT_OFF_EPOCH_INTERVAL,
                RT_OFF_EPOCH_RING, RT_OFF_LATEST_LANE_COUNTS, RT_OFF_LATEST_LANE_ROOTS,
                RT_OFF_LATEST_SLOT, RT_OFF_LATEST_SUPER_ROOT, RT_OFF_POOL_ID, RT_OFF_SLOT_COUNT,
                RT_OFF_SLOT_CURSOR, RT_OFF_SLOT_RING, RT_OFF_STABLE_LANE_COUNTS,
                RT_OFF_STABLE_LANE_ROOTS, RT_OFF_STABLE_SLOT, RT_OFF_STABLE_SUPER_ROOT,
                RT_OFF_VERSION,
            },
            NUM_LANES, PROTOCOL_VERSION, WSOL_MINT, ZERO_HASHES_4ARY,
        };
        use crate::keys::DecryptedMemo;
        use rand::{rngs::StdRng, SeedableRng};

        let prover = AudrenProver::from_canonical_pk();
        let keys = AudrenKeys::from_seed(&[0x33u8; 32]);
        let fvk = keys.full_viewing_key();
        let mut rng = StdRng::from_seed([0x34u8; 32]);
        let usdc_mint = [0x44u8; 32];

        let mut store = CompactWalletStore::new(0, 1);
        let mut leaves = Vec::new();
        // Leaf 0: 10 SOL, Leaf 1: 20 SOL, Leaf 2: 500 USDC
        let specs = [
            (WSOL_MINT, 10_000_000_000u64, 101u64, 201u64),
            (WSOL_MINT, 20_000_000_000u64, 102u64, 202u64),
            (usdc_mint, 500_000_000u64, 103u64, 203u64),
        ];
        for (i, (mint, amount, tw_v, bl_v)) in specs.into_iter().enumerate() {
            let tw = Fr::from(tw_v);
            let bl = Fr::from(bl_v);
            let stealth = derive_stealth_owner(keys.spend_pk, tw);
            let cm = compute_note_commitment(stealth, derive_asset_id(&mint), amount, bl);
            let cm_be = fr_to_be_bytes(&cm);
            leaves.push(cm);
            let dec = DecryptedMemo {
                tweak: tw,
                blinding: bl,
                amount,
                mint,
                memo_version: 1,
                memo_flags: 0,
                payment_id: [0u8; MEMO_PAYMENT_ID_LEN],
                is_dynamic: false,
            };
            store.record_verified_memo(&fvk, 0, i as u64, &dec, cm_be).unwrap();
        }
        store.lanes[0].frontier_sub_seq = 0;
        store.lanes[0].frontier_leaves = leaves.iter().map(fr_to_be_bytes).collect();

        let mut lane0 = compute_subtree_256_root(&leaves, leaves.len());
        for zero_be in ZERO_HASHES_4ARY.iter().take(18).skip(4) {
            let z = fr_from_be_bytes_strict(zero_be).unwrap();
            lane0 = poseidon4(lane0, z, z, z);
        }
        let z18 = fr_from_be_bytes_strict(&ZERO_HASHES_4ARY[18]).unwrap();
        let mut lane_roots_fr = [z18; NUM_LANES];
        lane_roots_fr[0] = lane0;
        let super_root = fr_to_be_bytes(&compute_super_root_4ary(&lane_roots_fr));

        let mut rh_buf = vec![0u8; ROOT_HISTORY_LEN];
        rh_buf[0..8].copy_from_slice(&ROOTS_MAGIC);
        rh_buf[RT_OFF_VERSION] = PROTOCOL_VERSION;
        rh_buf[RT_OFF_BUMP] = 254;
        rh_buf[RT_OFF_POOL_ID..RT_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
        rh_buf[RT_OFF_EPOCH_INTERVAL..RT_OFF_EPOCH_INTERVAL + 8].copy_from_slice(&32u64.to_le_bytes());
        rh_buf[RT_OFF_STABLE_EPOCH_ID..RT_OFF_STABLE_EPOCH_ID + 8]
            .copy_from_slice(&(500u64 / 32).to_le_bytes());
        rh_buf[RT_OFF_LATEST_SLOT..RT_OFF_LATEST_SLOT + 8].copy_from_slice(&500u64.to_le_bytes());
        rh_buf[RT_OFF_STABLE_SLOT..RT_OFF_STABLE_SLOT + 8].copy_from_slice(&500u64.to_le_bytes());
        rh_buf[RT_OFF_SLOT_CURSOR..RT_OFF_SLOT_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
        rh_buf[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        rh_buf[RT_OFF_EPOCH_CURSOR..RT_OFF_EPOCH_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
        rh_buf[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        rh_buf[RT_OFF_LATEST_SUPER_ROOT..RT_OFF_LATEST_SUPER_ROOT + 32].copy_from_slice(&super_root);
        rh_buf[RT_OFF_STABLE_SUPER_ROOT..RT_OFF_STABLE_SUPER_ROOT + 32].copy_from_slice(&super_root);
        for l in 0..NUM_LANES {
            let lr = fr_to_be_bytes(&lane_roots_fr[l]);
            let cnt = if l == 0 { 3u64 } else { 0u64 };
            rh_buf[RT_OFF_LATEST_LANE_ROOTS + l * 32..RT_OFF_LATEST_LANE_ROOTS + (l + 1) * 32]
                .copy_from_slice(&lr);
            rh_buf[RT_OFF_STABLE_LANE_ROOTS + l * 32..RT_OFF_STABLE_LANE_ROOTS + (l + 1) * 32]
                .copy_from_slice(&lr);
            rh_buf[RT_OFF_LATEST_LANE_COUNTS + l * 8..RT_OFF_LATEST_LANE_COUNTS + (l + 1) * 8]
                .copy_from_slice(&cnt.to_le_bytes());
            rh_buf[RT_OFF_STABLE_LANE_COUNTS + l * 8..RT_OFF_STABLE_LANE_COUNTS + (l + 1) * 8]
                .copy_from_slice(&cnt.to_le_bytes());
        }
        rh_buf[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 32].copy_from_slice(&super_root);
        rh_buf[RT_OFF_SLOT_RING + 32..RT_OFF_SLOT_RING + 40].copy_from_slice(&500u64.to_le_bytes());
        rh_buf[RT_OFF_EPOCH_RING..RT_OFF_EPOCH_RING + 32].copy_from_slice(&super_root);
        rh_buf[RT_OFF_EPOCH_RING + 32..RT_OFF_EPOCH_RING + 40].copy_from_slice(&500u64.to_le_bytes());
        let rh = GlobalRootHistory::decode_boxed(&rh_buf).unwrap();

        // 1. plan_threshold_balance_proof_excluding skips excluded nullifier & picks next note
        let sol_notes: Vec<OwnedNote> = store.notes.iter().filter(|n| n.mint == WSOL_MINT).cloned().collect();
        let nf0 = sol_notes[0].nullifier;
        let nf1 = sol_notes[1].nullifier;
        let default_plan = plan_threshold_balance_proof(&sol_notes, 10_000_000_000, 8, None).unwrap();
        assert_eq!(default_plan.chunks[0].notes[0].leaf_index, 0);
        let excl_plan = plan_threshold_balance_proof_excluding(&sol_notes, 10_000_000_000, 8, None, &[nf0]).unwrap();
        assert_eq!(excl_plan.chunks[0].notes[0].leaf_index, 1);
        assert!(plan_threshold_balance_proof_excluding(&sol_notes, 10_000_000_000, 8, None, &[nf0, nf1]).is_none());

        // 2. Prove SOL (excluding leaf 0 so leaf 1 is chosen) & USDC portfolio proofs
        let chal = [0x99u8; 32];
        let excluded_sol = [nf0];
        let sol_params = ProveHoldingsParams::new(
            WSOL_MINT,
            15_000_000_000,
            "verifier.example",
            chal,
            2_000_000_000,
        )
        .with_exclude_nullifiers(&excluded_sol);
        let sol_proof = prove_threshold_balance_from_store(&prover, &keys, &store, &rh, &sol_params, &mut rng).unwrap();
        assert_eq!(sol_proof.proofs[0].nullifiers_hex[0], to_hex(&nf1));

        let usdc_params = ProveHoldingsParams::new(
            usdc_mint,
            250_000_000,
            "verifier.example",
            chal,
            2_000_000_000,
        );
        let usdc_proof = prove_threshold_balance_from_store(&prover, &keys, &store, &rh, &usdc_params, &mut rng).unwrap();

        // 3. Deduplicated RPC accounts & out-of-order [USDC, SOL] proofs vs [SOL, USDC] claims
        let proofs = vec![usdc_proof.clone(), sol_proof.clone()];
        let rpc_accs = portfolio_balance_proof_rpc_accounts(&proofs).unwrap();
        assert_eq!(rpc_accs.checkpoint_pdas.len(), 1, "shared super_root must deduplicate to 1 checkpoint PDA");
        assert_eq!(rpc_accs.nullifier_pdas.len(), 4);

        let exp = PortfolioHoldingsExpectation::new(
            vec![
                PortfolioHoldingsClaim { mint: WSOL_MINT, min_threshold: 15_000_000_000, max_sub_proofs: None },
                PortfolioHoldingsClaim { mint: usdc_mint, min_threshold: 250_000_000, max_sub_proofs: None },
            ],
            "verifier.example",
            chal,
        )
        .with_now_unix(1_900_000_000);

        let res = verify_portfolio_holdings_on_chain_with_checkpoints(
            &proofs,
            &exp,
            Some(&rh_buf),
            &[],
            &[false; 4],
            Some(550),
            Some(100),
        )
        .unwrap();
        assert_eq!(res.claims.len(), 2);
        // Output MUST align 1:1 with expected.claims: [SOL, USDC]
        assert_eq!(res.claims[0].summary.mint, WSOL_MINT);
        assert_eq!(res.claims[1].summary.mint, usdc_mint);

        // 4. Permanent RootCheckpoint-only verification (no GlobalRootHistory) + fail-closed max_root_age_slots
        let (_, canonical_cp_bump) = derive_root_checkpoint_pda(
            &Address::new_from_array(AUDREN_PROGRAM_ID),
            0,
            &super_root,
        );
        let mut cp_buf = vec![0u8; ROOT_CHECKPOINT_LEN];
        cp_buf[0..8].copy_from_slice(&ROOT_CHECKPOINT_MAGIC);
        cp_buf[CP_OFF_VERSION] = PROTOCOL_VERSION;
        cp_buf[CP_OFF_BUMP] = canonical_cp_bump;
        cp_buf[CP_OFF_POOL_ID..CP_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
        cp_buf[CP_OFF_ROOT_SLOT..CP_OFF_ROOT_SLOT + 8].copy_from_slice(&500u64.to_le_bytes());
        cp_buf[CP_OFF_ARCHIVED_SLOT..CP_OFF_ARCHIVED_SLOT + 8].copy_from_slice(&520u64.to_le_bytes());
        cp_buf[CP_OFF_SUPER_ROOT..CP_OFF_SUPER_ROOT + 32].copy_from_slice(&super_root);
        assert!(RootCheckpoint::decode(&cp_buf).is_some());

        // Fail closed when max_root_age_slots is set with neither verified_at_slot nor GlobalRootHistory
        assert!(verify_portfolio_holdings_on_chain_with_checkpoints(
            &proofs,
            &exp,
            None,
            &[Some(cp_buf.as_slice())],
            &[false; 4],
            None,
            Some(100),
        )
        .is_err());

        // Succeeds when verified_at_slot is within max_root_age_slots
        let cp_res = verify_portfolio_holdings_on_chain_with_checkpoints(
            &proofs,
            &exp,
            None,
            &[Some(cp_buf.as_slice())],
            &[false; 4],
            Some(550),
            Some(100),
        )
        .unwrap();
        assert_eq!(cp_res.claims[0].roots[0].source, RootVerificationSource::Checkpoint);
        assert_eq!(cp_res.claims[1].roots[0].source, RootVerificationSource::Checkpoint);

        // Rejects spent nullifier
        assert!(verify_portfolio_holdings_on_chain_with_checkpoints(
            &proofs,
            &exp,
            Some(&rh_buf),
            &[],
            &[false, false, true, false],
            Some(550),
            Some(100),
        )
        .is_err());

        // Rejects duplicate mint proofs
        assert!(verify_portfolio_holdings_on_chain_with_checkpoints(
            &[sol_proof.clone(), sol_proof],
            &exp,
            Some(&rh_buf),
            &[],
            &[false; 2],
            Some(550),
            Some(100),
        )
        .is_err());
    }

    #[test]
    fn balance_proof_hardening_max_age_bumps_duplicate_nullifiers_ahead_notes_and_zero_sk() {
        use audren_circuits::merkle::{compute_subtree_256_root, compute_super_root_4ary};
        use audren_circuits::poseidon::poseidon4;
        use audren_core::{
            layout::{
                CP_OFF_ARCHIVED_SLOT, CP_OFF_BUMP, CP_OFF_POOL_ID, CP_OFF_ROOT_SLOT,
                CP_OFF_SUPER_ROOT, CP_OFF_VERSION, MEMO_PAYMENT_ID_LEN, ROOT_CHECKPOINT_LEN,
                ROOT_CHECKPOINT_MAGIC, ROOTS_MAGIC, ROOT_HISTORY_LEN, RT_OFF_BUMP,
                RT_OFF_EPOCH_COUNT, RT_OFF_EPOCH_CURSOR, RT_OFF_EPOCH_INTERVAL, RT_OFF_EPOCH_RING,
                RT_OFF_LATEST_LANE_COUNTS, RT_OFF_LATEST_LANE_ROOTS, RT_OFF_LATEST_SLOT,
                RT_OFF_LATEST_SUPER_ROOT, RT_OFF_POOL_ID, RT_OFF_SLOT_COUNT, RT_OFF_SLOT_CURSOR,
                RT_OFF_SLOT_RING, RT_OFF_STABLE_LANE_COUNTS, RT_OFF_STABLE_LANE_ROOTS,
                RT_OFF_STABLE_SLOT, RT_OFF_STABLE_SUPER_ROOT, RT_OFF_VERSION,
            },
            BN254_FR_MODULUS_BE, NUM_LANES, PROTOCOL_VERSION, WSOL_MINT, ZERO_HASHES_4ARY,
        };
        use crate::keys::DecryptedMemo;

        let prover = AudrenProver::from_canonical_pk();
        let keys = AudrenKeys::from_seed(&[0x55u8; 32]);
        let fvk = keys.full_viewing_key();
        let usdc_mint = [0x66u8; 32];
        let chal = [0x88u8; 32];

        // Build store with 2 SOL notes (leaf 0, leaf 2 ahead of root_history) and 1 USDC note (leaf 1).
        // Root history only covers leaves 0..2 (`latest_lane_counts[0] = 2`), while store already
        // contains leaf 2 (50 SOL) ahead of `root_history`!
        let mut store = CompactWalletStore::new(0, 1);
        let specs = [
            (WSOL_MINT, 10_000_000_000u64, 301u64, 401u64),
            (usdc_mint, 500_000_000u64, 302u64, 402u64),
            (WSOL_MINT, 50_000_000_000u64, 303u64, 403u64), // leaf 2: ahead of root_history!
        ];
        let mut leaves = Vec::new();
        for (i, (mint, amount, tw_v, bl_v)) in specs.into_iter().enumerate() {
            let tw = Fr::from(tw_v);
            let bl = Fr::from(bl_v);
            let stealth = derive_stealth_owner(keys.spend_pk, tw);
            let cm = compute_note_commitment(stealth, derive_asset_id(&mint), amount, bl);
            let cm_be = fr_to_be_bytes(&cm);
            leaves.push(cm);
            let dec = DecryptedMemo {
                tweak: tw,
                blinding: bl,
                amount,
                mint,
                memo_version: 1,
                memo_flags: 0,
                payment_id: [0u8; MEMO_PAYMENT_ID_LEN],
                is_dynamic: false,
            };
            store.record_verified_memo(&fvk, 0, i as u64, &dec, cm_be).unwrap();
        }
        store.lanes[0].frontier_sub_seq = 0;
        store.lanes[0].frontier_leaves = leaves.iter().map(fr_to_be_bytes).collect();

        // Compute root_history covering ONLY the first 2 leaves (`count = 2`).
        let mut lane0 = compute_subtree_256_root(&leaves[..2], 2);
        for zero_be in ZERO_HASHES_4ARY.iter().take(18).skip(4) {
            let z = fr_from_be_bytes_strict(zero_be).unwrap();
            lane0 = poseidon4(lane0, z, z, z);
        }
        let z18 = fr_from_be_bytes_strict(&ZERO_HASHES_4ARY[18]).unwrap();
        let mut lane_roots_fr = [z18; NUM_LANES];
        lane_roots_fr[0] = lane0;
        let super_root = fr_to_be_bytes(&compute_super_root_4ary(&lane_roots_fr));

        let program_addr = Address::new_from_array(AUDREN_PROGRAM_ID);
        let (_, roots_bump) = derive_roots_pda(&program_addr, 0);
        let (_, cp_bump) = derive_root_checkpoint_pda(&program_addr, 0, &super_root);

        let mut rh_buf = vec![0u8; ROOT_HISTORY_LEN];
        rh_buf[0..8].copy_from_slice(&ROOTS_MAGIC);
        rh_buf[RT_OFF_VERSION] = PROTOCOL_VERSION;
        rh_buf[RT_OFF_BUMP] = roots_bump;
        rh_buf[RT_OFF_POOL_ID..RT_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
        rh_buf[RT_OFF_EPOCH_INTERVAL..RT_OFF_EPOCH_INTERVAL + 8].copy_from_slice(&32u64.to_le_bytes());
        rh_buf[RT_OFF_STABLE_EPOCH_ID..RT_OFF_STABLE_EPOCH_ID + 8]
            .copy_from_slice(&(500u64 / 32).to_le_bytes());
        rh_buf[RT_OFF_LATEST_SLOT..RT_OFF_LATEST_SLOT + 8].copy_from_slice(&500u64.to_le_bytes());
        rh_buf[RT_OFF_STABLE_SLOT..RT_OFF_STABLE_SLOT + 8].copy_from_slice(&500u64.to_le_bytes());
        rh_buf[RT_OFF_SLOT_CURSOR..RT_OFF_SLOT_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
        rh_buf[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        rh_buf[RT_OFF_EPOCH_CURSOR..RT_OFF_EPOCH_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
        rh_buf[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        rh_buf[RT_OFF_LATEST_SUPER_ROOT..RT_OFF_LATEST_SUPER_ROOT + 32].copy_from_slice(&super_root);
        rh_buf[RT_OFF_STABLE_SUPER_ROOT..RT_OFF_STABLE_SUPER_ROOT + 32].copy_from_slice(&super_root);
        for l in 0..NUM_LANES {
            let lr = fr_to_be_bytes(&lane_roots_fr[l]);
            let cnt = if l == 0 { 2u64 } else { 0u64 };
            rh_buf[RT_OFF_LATEST_LANE_ROOTS + l * 32..RT_OFF_LATEST_LANE_ROOTS + (l + 1) * 32]
                .copy_from_slice(&lr);
            rh_buf[RT_OFF_STABLE_LANE_ROOTS + l * 32..RT_OFF_STABLE_LANE_ROOTS + (l + 1) * 32]
                .copy_from_slice(&lr);
            rh_buf[RT_OFF_LATEST_LANE_COUNTS + l * 8..RT_OFF_LATEST_LANE_COUNTS + (l + 1) * 8]
                .copy_from_slice(&cnt.to_le_bytes());
            rh_buf[RT_OFF_STABLE_LANE_COUNTS + l * 8..RT_OFF_STABLE_LANE_COUNTS + (l + 1) * 8]
                .copy_from_slice(&cnt.to_le_bytes());
        }
        rh_buf[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 32].copy_from_slice(&super_root);
        rh_buf[RT_OFF_SLOT_RING + 32..RT_OFF_SLOT_RING + 40].copy_from_slice(&500u64.to_le_bytes());
        rh_buf[RT_OFF_EPOCH_RING..RT_OFF_EPOCH_RING + 32].copy_from_slice(&super_root);
        rh_buf[RT_OFF_EPOCH_RING + 32..RT_OFF_EPOCH_RING + 40].copy_from_slice(&500u64.to_le_bytes());
        let rh = GlobalRootHistory::decode_boxed(&rh_buf).unwrap();

        let mut cp_buf = vec![0u8; ROOT_CHECKPOINT_LEN];
        cp_buf[0..8].copy_from_slice(&ROOT_CHECKPOINT_MAGIC);
        cp_buf[CP_OFF_VERSION] = PROTOCOL_VERSION;
        cp_buf[CP_OFF_BUMP] = cp_bump;
        cp_buf[CP_OFF_POOL_ID..CP_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
        cp_buf[CP_OFF_ROOT_SLOT..CP_OFF_ROOT_SLOT + 8].copy_from_slice(&500u64.to_le_bytes());
        cp_buf[CP_OFF_ARCHIVED_SLOT..CP_OFF_ARCHIVED_SLOT + 8].copy_from_slice(&520u64.to_le_bytes());
        cp_buf[CP_OFF_SUPER_ROOT..CP_OFF_SUPER_ROOT + 32].copy_from_slice(&super_root);

        // A.5: `prove_threshold_balance_from_store` filters out leaf 2 (>= latest_lane_counts[0] = 2)
        //      so proving 5 SOL picks leaf 0 instead of failing on leaf 2, while proving 20 SOL fails cleanly.
        let sol_params = ProveHoldingsParams::new(WSOL_MINT, 5_000_000_000, "verifier.example", chal, 2_000_000_000);
        let mut rng_sol = StdRng::from_seed([0xAAu8; 32]);
        let sol_proof = prove_threshold_balance_from_store(&prover, &keys, &store, &rh, &sol_params, &mut rng_sol)
            .expect("leaf 2 ahead of root_history must be skipped so leaf 0 proves cleanly");
        let sol_params_too_big = ProveHoldingsParams::new(WSOL_MINT, 20_000_000_000, "verifier.example", chal, 2_000_000_000);
        assert!(
            prove_threshold_balance_from_store(&prover, &keys, &store, &rh, &sol_params_too_big, &mut rng_sol).is_err(),
            "leaf 2 ahead of root_history must not count toward provable threshold"
        );

        // A.6: `spend_sk == 0` rejected even when `nk` and `spend_pk` match `derive_*(0)`
        let zero_sk_keys = AudrenKeys {
            spend_sk: Fr::from(0u64),
            spend_pk: audren_circuits::note::derive_spend_pk(Fr::from(0u64)),
            nk: audren_circuits::note::derive_nullifier_key(Fr::from(0u64)),
            view_sk: [1u8; 32],
            view_pk: [1u8; 32],
        };
        let err_zero_sk =
            prove_threshold_balance_from_store(&prover, &zero_sk_keys, &store, &rh, &sol_params, &mut rng_sol)
                .unwrap_err();
        assert!(err_zero_sk.to_string().contains("spend_sk"));

        // A.2: fail-closed `max_root_age_slots` checks on single-proof verifier
        let exp_sol = BalanceProofVerifyExpectation::new(WSOL_MINT, 5_000_000_000, "verifier.example", chal)
            .with_now_unix(1_900_000_000);
        // None / Some(0) verified_at_slot MUST fail when max_root_age_slots is Some(...)
        assert!(verify_threshold_balance_proof_on_chain(&sol_proof, &exp_sol, &rh_buf, &[false, false], Some(100)).is_err());
        assert!(verify_threshold_balance_proof_on_chain_at_slot(&sol_proof, &exp_sol, &rh_buf, &[false, false], None, Some(100)).is_err());
        assert!(verify_threshold_balance_proof_on_chain_at_slot(&sol_proof, &exp_sol, &rh_buf, &[false, false], Some(0), Some(100)).is_err());
        // root_slot (500) > verified_at_slot (499) MUST fail (no saturating_sub underflow bypass!)
        let err_future_root = verify_threshold_balance_proof_on_chain_at_slot(
            &sol_proof,
            &exp_sol,
            &rh_buf,
            &[false, false],
            Some(499),
            Some(100),
        )
        .unwrap_err();
        assert!(err_future_root.to_string().contains("root_slot exceeds verified_at_slot"));
        // Checkpoint archived_slot (520) > verified_at_slot (510) MUST fail!
        let err_future_arch = verify_threshold_balance_proof_on_chain_with_checkpoints(
            &sol_proof,
            &exp_sol,
            None,
            &[Some(cp_buf.as_slice())],
            &[false, false],
            Some(510),
            Some(100),
        )
        .unwrap_err();
        assert!(err_future_arch.to_string().contains("root_slot exceeds verified_at_slot"));
        // Valid slot (>= archived_slot 520 and within age 100) passes!
        verify_threshold_balance_proof_on_chain_with_checkpoints(
            &sol_proof,
            &exp_sol,
            None,
            &[Some(cp_buf.as_slice())],
            &[false, false],
            Some(550),
            Some(100),
        )
        .expect("checkpoint within max_root_age_slots at valid verified_at_slot passes");

        // A.3: forged non-canonical bumps MUST be rejected for both GlobalRootHistory and RootCheckpoint
        let mut bad_rh_bump = rh_buf.clone();
        bad_rh_bump[RT_OFF_BUMP] = roots_bump.wrapping_sub(1);
        assert!(verify_threshold_balance_proof_on_chain_at_slot(
            &sol_proof,
            &exp_sol,
            &bad_rh_bump,
            &[false, false],
            Some(550),
            Some(100),
        )
        .is_err());
        let mut bad_cp_bump = cp_buf.clone();
        bad_cp_bump[CP_OFF_BUMP] = cp_bump.wrapping_sub(1);
        assert!(verify_threshold_balance_proof_on_chain_with_checkpoints(
            &sol_proof,
            &exp_sol,
            None,
            &[Some(bad_cp_bump.as_slice())],
            &[false, false],
            Some(550),
            Some(100),
        )
        .is_err());

        // A.4: `balance_proof_rpc_accounts` rejects non-canonical nullifier >= BN254_FR_MODULUS_BE
        let mut non_canon_nf_proof = sol_proof.clone();
        non_canon_nf_proof.proofs[0].nullifiers_hex[0] = to_hex(&BN254_FR_MODULUS_BE);
        assert!(balance_proof_rpc_accounts(&non_canon_nf_proof).is_err());

        // A.4: `portfolio_balance_proof_rpc_accounts` rejects duplicate mints
        assert!(portfolio_balance_proof_rpc_accounts(&[sol_proof.clone(), sol_proof.clone()]).is_err());

        // A.4: Two distinct-mint genuine Groth16 proofs sharing a dummy `nf1` (via identical RNG seed!)
        //      MUST be rejected by BOTH `portfolio_balance_proof_rpc_accounts` AND
        //      `verify_portfolio_holdings_on_chain_with_checkpoints`.
        let usdc_params = ProveHoldingsParams::new(usdc_mint, 100_000_000, "verifier.example", chal, 2_000_000_000);
        let mut rng_same_seed = StdRng::from_seed([0xAAu8; 32]);
        let usdc_proof_dup_nf1 =
            prove_threshold_balance_from_store(&prover, &keys, &store, &rh, &usdc_params, &mut rng_same_seed)
                .unwrap();
        assert_eq!(
            sol_proof.proofs[0].nullifiers_hex[1],
            usdc_proof_dup_nf1.proofs[0].nullifiers_hex[1],
            "identical RNG seed on 1-note padded proofs produces identical dummy nf1"
        );
        let err_rpc_dup = portfolio_balance_proof_rpc_accounts(&[sol_proof.clone(), usdc_proof_dup_nf1.clone()])
            .unwrap_err();
        assert!(err_rpc_dup.to_string().contains("duplicate nullifier across portfolio proofs"));

        let port_exp = PortfolioHoldingsExpectation::new(
            vec![
                PortfolioHoldingsClaim { mint: WSOL_MINT, min_threshold: 5_000_000_000, max_sub_proofs: None },
                PortfolioHoldingsClaim { mint: usdc_mint, min_threshold: 100_000_000, max_sub_proofs: None },
            ],
            "verifier.example",
            chal,
        )
        .with_now_unix(1_900_000_000);
        let err_port_dup = verify_portfolio_holdings_on_chain_with_checkpoints(
            &[sol_proof.clone(), usdc_proof_dup_nf1],
            &port_exp,
            Some(&rh_buf),
            &[],
            &[false; 4],
            Some(550),
            Some(100),
        )
        .unwrap_err();
        assert!(err_port_dup.to_string().contains("duplicate nullifier across portfolio proofs"));

        // Fresh RNG seed produces distinct dummy nf1 -> portfolio verifies cleanly, and rejects
        // bad verified_at_slot / bad bumps on portfolio verifier too!
        let mut rng_fresh = StdRng::from_seed([0xBBu8; 32]);
        let usdc_proof_ok =
            prove_threshold_balance_from_store(&prover, &keys, &store, &rh, &usdc_params, &mut rng_fresh)
                .unwrap();
        let valid_pair = [sol_proof, usdc_proof_ok];
        // Portfolio A.2 rejections: None, Some(0), root_slot > ref_slot, archived_slot > ref_slot
        assert!(verify_portfolio_holdings_on_chain_with_checkpoints(&valid_pair, &port_exp, Some(&rh_buf), &[], &[false; 4], None, Some(100)).is_err());
        assert!(verify_portfolio_holdings_on_chain_with_checkpoints(&valid_pair, &port_exp, Some(&rh_buf), &[], &[false; 4], Some(0), Some(100)).is_err());
        assert!(verify_portfolio_holdings_on_chain_with_checkpoints(&valid_pair, &port_exp, Some(&rh_buf), &[], &[false; 4], Some(499), Some(100)).is_err());
        assert!(verify_portfolio_holdings_on_chain_with_checkpoints(&valid_pair, &port_exp, None, &[Some(cp_buf.as_slice())], &[false; 4], Some(510), Some(100)).is_err());
        // Portfolio A.3 rejections: forged GlobalRootHistory bump & forged RootCheckpoint bump
        assert!(verify_portfolio_holdings_on_chain_with_checkpoints(&valid_pair, &port_exp, Some(&bad_rh_bump), &[], &[false; 4], Some(550), Some(100)).is_err());
        assert!(verify_portfolio_holdings_on_chain_with_checkpoints(&valid_pair, &port_exp, None, &[Some(bad_cp_bump.as_slice())], &[false; 4], Some(550), Some(100)).is_err());
        // Portfolio valid acceptance
        verify_portfolio_holdings_on_chain_with_checkpoints(&valid_pair, &port_exp, None, &[Some(cp_buf.as_slice())], &[false; 4], Some(550), Some(100))
            .expect("valid portfolio with canonical checkpoint bump & valid verified_at_slot passes");
    }
}
