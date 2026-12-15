//! `audren-prover` — Unified Native & WASM Post-Quantum Cryptography Suite for Audren.
//!
//! Zero elliptic-curve spend proofs, zero trusted setup (`0 B` proving key!).

pub mod address;
pub mod lms;
pub mod memos;
#[cfg(feature = "wasm")]
pub mod wasm;
#[cfg(feature = "xwing")]
pub mod xwing;

use audren_stark_core::gkr_joinsplit::prover::prove_joinsplit_sw_gkr;
use audren_stark_core::gkr_joinsplit::{verify_joinsplit_sw_gkr, GkrVerifyError, GkrVerifyScratch};
use audren_stark_core::poseidon2::{digest_from_bytes, DigestKb};
use audren_stark_core::prover::HostSha256;
use audren_stark_core::smallwood_pcs::{
    SwParams, SW_PARAMS_128, SW_PARAMS_128_DB, SW_PARAMS_128_N16_DB, SW_PARAMS_160,
    SW_PARAMS_160_DB,
};
use audren_stark_core::witness::{compute_public_inputs, OptionAWitness};
use audren_stark_core::OptionAPublicInputs;
use sha2::{Digest, Sha256};

/// Canonical proof profile selector (`mode = 2` = `SW128-DB` is the production default).
#[inline]
pub fn params_for_mode(mode: u8) -> Option<SwParams> {
    match mode {
        0 => Some(SW_PARAMS_128),
        1 => Some(SW_PARAMS_160),
        2 => Some(SW_PARAMS_128_DB),
        3 => Some(SW_PARAMS_160_DB),
        4 => Some(SW_PARAMS_128_N16_DB),
        _ => None,
    }
}

/// SHA-256 helper over multiple byte slices (matches Solana `sol_sha256` bit-for-bit).
pub fn sha256_slices(slices: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for s in slices {
        h.update(s);
    }
    h.finalize().into()
}

/// Canonical KoalaBear asset ID derivation from a 32-byte Solana mint address.
pub fn derive_asset_id_kb(mint: &[u8; 32]) -> DigestKb {
    let d = sha256_slices(&[audren_core::DOM_ASSET_ID, mint]);
    core::array::from_fn(|i| {
        audren_stark_core::field::Kb::new(u32::from_le_bytes(d[i * 4..i * 4 + 4].try_into().unwrap()))
    })
}

/// Generate a `SmallWood+GKR` (`TREE_DEPTH = 31`, `0 B` proving key) proof and its canonical `272 B` public inputs.
pub fn prove_joinsplit(
    mode: u8,
    witness: &OptionAWitness,
    root: DigestKb,
    csprng_seed: [u8; 32],
) -> Option<(Vec<u8>, OptionAPublicInputs)> {
    let params = params_for_mode(mode)?;
    let pub_in = compute_public_inputs(witness, root);
    let proof = prove_joinsplit_sw_gkr(HostSha256, params, witness, &pub_in, csprng_seed);
    Some((proof, pub_in))
}

/// Verify a `SmallWood+GKR` proof against its `272 B` serialized public inputs.
pub fn verify_joinsplit(
    mode: u8,
    proof: &[u8],
    pub_bytes: &[u8],
) -> Result<(), GkrVerifyError> {
    let params = params_for_mode(mode).ok_or(GkrVerifyError::BadPublicInputs)?;
    let mut scratch = Box::new(GkrVerifyScratch::zeroed());
    verify_joinsplit_sw_gkr(HostSha256, &params, proof, pub_bytes, &mut scratch)
}

/// Parse a canonical 32-byte KoalaBear digest (`8 * u32 < p`).
pub fn parse_digest_kb(bytes: &[u8]) -> Option<DigestKb> {
    digest_from_bytes(bytes)
}
