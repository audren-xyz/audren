//! Audren v2 Zero-BN254 BLS12-381 Groth16 Circuit & Prover Crate
//! (`JoinSplitRedundantForestCircuit`, unified `H = 26`, `52` pre-accumulated peaks + `17` direct
//! scalars = `69` public inputs, `2^15` BLS12-381 FFT domain, `192 B` compressed proof).
//!
//! Compiles identically to native Rust (for `audren-client` & `audren-ffi` Swift/Kotlin) and
//! `wasm32-unknown-unknown` (for `@audren-xyz/sdk/prover` in Node.js and Browser Web Workers).

pub mod joinsplit;
pub mod merkle;
pub mod note;
pub mod poseidon;
pub mod solana_export;

use ark_bls12_381::{Bls12_381, Fr};
use ark_ec::AffineRepr;
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, ProvingKey, VerifyingKey};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Valid};
use ark_snark::SNARK;
use audren_core::{TOTAL_PEAKS, TOTAL_PUBLIC_INPUTS};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};

use crate::{
    joinsplit::{
        ExecOutputParams, JoinSplitInputWitness, JoinSplitOutputWitness,
        JoinSplitRedundantForestCircuit,
    },
    merkle::{ForestMerklePath, FOREST_PATH_STEPS},
    poseidon::{fr_from_be_bytes_strict, fr_to_be_bytes},
};

/// Frozen Audren v2 BLS12-381 Phase-2 ceremony proving key pins (`ceremony/transcript.json`).
pub const CANONICAL_PK_SHA256: &str =
    "1ce92006cbe487e55395b194f409496e98abc9f4faf5e7935b31ffcb7747b3f6";
pub const CANONICAL_PK_BYTES: usize = 8_105_136;
pub const CANONICAL_PK_UNCOMPRESSED_SHA256: &str =
    "4a4eb5d81f9d5fef7e02afdbbb14f18be4e2c314cc64723753a2b90a82a0bf09";
pub const CANONICAL_PK_UNCOMPRESSED_BYTES: usize = 16_210_224;

/// Exact fixed byte lengths for the v2 WASM/FFI binary witness & proof ABI.
/// Per input:
///   spend_sk(32) + tweak(32) + asset_id(32) + amount(8) + blinding(32) + is_dummy(1)
///   + bundle_kind(1) + slot_in_bundle(1) + bundle_index(8) + sib_a(32) + sib_b(32) + sib_c(32)
///   + producer_nf0(32) + exec_other_out(8) + exec_other_rfd(8)
///   + peak_height(1) + peak_slot(1) + dirs(25) + siblings(25*32=800) = 1,118 B.
pub const WITNESS_INPUT_BYTES: usize =
    32 + 32 + 32 + 8 + 32 + 1 + 1 + 1 + 8 + 32 + 32 + 32 + 32 + 8 + 8 + 1 + 1 + FOREST_PATH_STEPS
        + (FOREST_PATH_STEPS * 32);
/// Per output: is_active(1) + stealth_owner(32) + asset_id(32) + amount(8) + blinding(32) = 105 B.
pub const WITNESS_OUTPUT_BYTES: usize = 1 + 32 + 32 + 8 + 32;
/// Header before inputs:
///   peaks(52*32 = 1,664) + tx_asset_id(32) + public_asset_id(32) + public_amount_out(8)
///   + relayer_fee_amount(8) + ctx_hash(32) + omit_nf1(1) + is_exec(1)
///   + out_asset_id(32) + out_stealth_owner(32) + out_blinding(32) + rfd_blinding(32) = 1,906 B.
pub const WITNESS_HEADER_BYTES: usize =
    (TOTAL_PEAKS * 32) + 32 + 32 + 8 + 8 + 32 + 1 + 1 + 32 + 32 + 32 + 32;
/// Total witness binary ABI length: `1,906 + 2 * 1,118 + 3 * 105 = 4,457 B`.
pub const WITNESS_TOTAL_BYTES: usize =
    WITNESS_HEADER_BYTES + (2 * WITNESS_INPUT_BYTES) + (3 * WITNESS_OUTPUT_BYTES);
/// Prove output binary ABI length: `proof_192 + 9 * 32 = 480 B`
/// (`proof_192 || nf0 || nf1 || cm0 || cm1 || cm2 || b_inner || exec_pre || out_pre || rfd_pre`).
pub const PROVE_OUTPUT_BYTES: usize = 192 + (9 * 32);

const _: () = assert!(WITNESS_INPUT_BYTES == 1_118);
const _: () = assert!(WITNESS_OUTPUT_BYTES == 105);
const _: () = assert!(WITNESS_HEADER_BYTES == 1_906);
const _: () = assert!(WITNESS_TOTAL_BYTES == 4_457);
const _: () = assert!(PROVE_OUTPUT_BYTES == 480);

/// Generate deterministic disposable dev keys for Phase 1 testing (NEVER for production).
#[cfg(not(target_arch = "wasm32"))]
pub fn generate_dev_joinsplit_keys(
    seed: [u8; 32],
) -> (ProvingKey<Bls12_381>, VerifyingKey<Bls12_381>) {
    let mut rng = ChaCha20Rng::from_seed(seed);
    let (pk, vk) =
        Groth16::<Bls12_381>::circuit_specific_setup(JoinSplitRedundantForestCircuit::empty_for_setup(), &mut rng)
            .expect("BLS12-381 dev setup");
    (pk, vk)
}

/// Load the embedded canonical `audren_joinsplit.pk` (`crates/audren-circuits/params/audren_joinsplit.pk`).
#[cfg(not(target_arch = "wasm32"))]
pub fn load_canonical_joinsplit_keys() -> (ProvingKey<Bls12_381>, VerifyingKey<Bls12_381>) {
    const EMBEDDED_PK: &[u8] = include_bytes!("../params/audren_joinsplit.pk");
    let pk = deserialize_pk_compressed_unchecked_verified(EMBEDDED_PK)
        .expect("embedded audren_joinsplit.pk must deserialize");
    let vk = pk.vk.clone();
    (pk, vk)
}

/// Serialize a `ProvingKey<Bls12_381>` to compressed bytes (`~7.55 MiB`).
pub fn serialize_pk_compressed(pk: &ProvingKey<Bls12_381>) -> Vec<u8> {
    let mut out = Vec::with_capacity(pk.compressed_size());
    pk.serialize_compressed(&mut out).expect("serialize pk");
    out
}

/// Serialize a `ProvingKey<Bls12_381>` to uncompressed bytes (`~15.1 MiB`) for near-instant
/// (~30 ms vs ~6.6 s) browser WASM cold loading with zero modular square roots.
pub fn serialize_pk_uncompressed(pk: &ProvingKey<Bls12_381>) -> Vec<u8> {
    let mut out = Vec::with_capacity(pk.uncompressed_size());
    pk.serialize_uncompressed(&mut out)
        .expect("serialize pk uncompressed");
    out
}

pub fn compressed_pk_size(pk: &ProvingKey<Bls12_381>) -> usize {
    pk.compressed_size()
}

pub fn uncompressed_pk_size(pk: &ProvingKey<Bls12_381>) -> usize {
    pk.uncompressed_size()
}

/// Exact R1CS shape constants for the frozen `JoinSplitRedundantForestCircuit` (`2^15` FFT domain).
pub const EXPECTED_DOMAIN_SIZE: usize = 32_768; // 2^15
pub const EXPECTED_NUM_INSTANCE: usize = 1 + TOTAL_PUBLIC_INPUTS; // 70
pub const EXPECTED_H_QUERY_LEN: usize = EXPECTED_DOMAIN_SIZE - 1; // 32,767
/// Exact R1CS witness count (`l_query.len()`) of `JoinSplitRedundantForestCircuit`.
pub const EXPECTED_L_QUERY_LEN: usize = 27_146; // exact witness count (verified by count_constraints)
/// Exact byte length of compressed / uncompressed canonical `ProvingKey<Bls12_381>`.
pub const EXPECTED_COMPRESSED_PK_BYTES: usize =
    (3 * 48)
        + (3 * 96)
        + 8
        + EXPECTED_NUM_INSTANCE * 48
        + 8
        + (EXPECTED_NUM_INSTANCE + EXPECTED_L_QUERY_LEN) * 48
        + 8
        + (EXPECTED_NUM_INSTANCE + EXPECTED_L_QUERY_LEN) * 48
        + 8
        + (EXPECTED_NUM_INSTANCE + EXPECTED_L_QUERY_LEN) * 96
        + 8
        + EXPECTED_H_QUERY_LEN * 48
        + 8
        + EXPECTED_L_QUERY_LEN * 48;
pub const EXPECTED_UNCOMPRESSED_PK_BYTES: usize =
    (3 * 96)
        + (3 * 192)
        + 8
        + EXPECTED_NUM_INSTANCE * 96
        + 8
        + (EXPECTED_NUM_INSTANCE + EXPECTED_L_QUERY_LEN) * 96
        + 8
        + (EXPECTED_NUM_INSTANCE + EXPECTED_L_QUERY_LEN) * 96
        + 8
        + (EXPECTED_NUM_INSTANCE + EXPECTED_L_QUERY_LEN) * 192
        + 8
        + EXPECTED_H_QUERY_LEN * 96
        + 8
        + EXPECTED_L_QUERY_LEN * 96;
/// WASM prover binary ABI version (`2` = v2 BLS12-381 unified H=26, 4,457 B witness, 480 B output).
pub const WASM_ABI_VERSION: u32 = 2;

/// Zero-allocation pre-validation of Arkworks `ProvingKey<Bls12_381>` wire layout & vector counts
/// BEFORE invoking generic deserialization so an untrusted handoff can NEVER trigger OOM reservation.
pub fn prevalidate_pk_wire_layout(bytes: &[u8], compressed: bool) -> Result<(), String> {
    let expected_bytes = if compressed {
        EXPECTED_COMPRESSED_PK_BYTES
    } else {
        EXPECTED_UNCOMPRESSED_PK_BYTES
    };
    if bytes.len() != expected_bytes {
        return Err(format!(
            "PK byte length {} != expected {} (compressed={})",
            bytes.len(),
            expected_bytes,
            compressed
        ));
    }
    let g1 = if compressed { 48usize } else { 96usize };
    let g2 = if compressed { 96usize } else { 192usize };
    let total_vars = EXPECTED_NUM_INSTANCE + EXPECTED_L_QUERY_LEN;
    let check_vec = |off: &mut usize, expected_len: usize, elem_size: usize, name: &str| -> Result<(), String> {
        let len_bytes: [u8; 8] = bytes
            .get(*off..*off + 8)
            .ok_or_else(|| format!("truncated PK before {name} length"))?
            .try_into()
            .unwrap();
        let len_u64 = u64::from_le_bytes(len_bytes);
        if len_u64 != expected_len as u64 {
            return Err(format!("PK {name} count {len_u64} != expected {expected_len}"));
        }
        *off = off
            .checked_add(8)
            .and_then(|v| v.checked_add(expected_len.checked_mul(elem_size)?))
            .ok_or_else(|| format!("PK {name} length overflow"))?;
        if *off > bytes.len() {
            return Err(format!("PK truncated inside {name}"));
        }
        Ok(())
    };
    // VerifyingKey: alpha_g1, beta_g2, gamma_g2, delta_g2, gamma_abc_g1
    let mut off = g1 + 3 * g2;
    check_vec(&mut off, EXPECTED_NUM_INSTANCE, g1, "gamma_abc_g1")?;
    // beta_g1, delta_g1
    off += 2 * g1;
    check_vec(&mut off, total_vars, g1, "a_query")?;
    check_vec(&mut off, total_vars, g1, "b_g1_query")?;
    check_vec(&mut off, total_vars, g2, "b_g2_query")?;
    check_vec(&mut off, EXPECTED_H_QUERY_LEN, g1, "h_query")?;
    check_vec(&mut off, EXPECTED_L_QUERY_LEN, g1, "l_query")?;
    if off != bytes.len() {
        return Err("PK wire layout length mismatch".to_string());
    }
    Ok(())
}

/// Structurally and cryptographically validate a deserialized `ProvingKey<Bls12_381>` for
/// `JoinSplitRedundantForestCircuit`, including full affine curve & prime-order subgroup
/// `Valid::check` on every PK/VK element and query vector plus exact QAP dimensions.
pub fn validate_joinsplit_pk(pk: &ProvingKey<Bls12_381>) -> Result<(), String> {
    validate_joinsplit_pk_shape(pk)?;
    pk.check().map_err(|e| format!("PK affine/subgroup validation failed: {e}"))?;
    Ok(())
}

/// Fast structural validation (for SHA-256-pinned canonical PK loads where all points are pre-verified).
fn validate_joinsplit_pk_shape(pk: &ProvingKey<Bls12_381>) -> Result<(), String> {
    if pk.vk.gamma_abc_g1.len() != EXPECTED_NUM_INSTANCE {
        return Err(format!(
            "PK gamma_abc_g1 len {} != expected {}",
            pk.vk.gamma_abc_g1.len(),
            EXPECTED_NUM_INSTANCE
        ));
    }
    if pk.h_query.len() != EXPECTED_H_QUERY_LEN {
        return Err(format!(
            "PK h_query len {} != expected {}",
            pk.h_query.len(),
            EXPECTED_H_QUERY_LEN
        ));
    }
    let expected_total_vars = EXPECTED_NUM_INSTANCE + EXPECTED_L_QUERY_LEN;
    if pk.l_query.len() != EXPECTED_L_QUERY_LEN
        || pk.a_query.len() != expected_total_vars
        || pk.b_g1_query.len() != expected_total_vars
        || pk.b_g2_query.len() != expected_total_vars
    {
        return Err("PK query vector length mismatch".to_string());
    }
    if pk.vk.alpha_g1.is_zero()
        || pk.beta_g1.is_zero()
        || pk.vk.beta_g2.is_zero()
        || pk.vk.gamma_g2.is_zero()
        || pk.delta_g1.is_zero()
        || pk.vk.delta_g2.is_zero()
        || pk.vk.delta_g2 == pk.vk.gamma_g2
    {
        return Err("PK has degenerate or zero group elements".to_string());
    }
    if pk.vk.gamma_abc_g1.iter().any(|p| p.is_zero()) {
        return Err("PK has zero IC element (unreferenced public input)".to_string());
    }
    Ok(())
}

/// Curve-checked compressed `ProvingKey<Bls12_381>` deserialization (for untrusted / freshly generated PKs).
pub fn deserialize_pk_compressed(bytes: &[u8]) -> Result<ProvingKey<Bls12_381>, String> {
    prevalidate_pk_wire_layout(bytes, true)?;
    let mut cursor = bytes;
    let pk =
        ProvingKey::<Bls12_381>::deserialize_compressed(&mut cursor).map_err(|e| e.to_string())?;
    if !cursor.is_empty() {
        return Err("trailing bytes after compressed proving key".to_string());
    }
    validate_joinsplit_pk(&pk)?;
    Ok(pk)
}

fn sha256_hex_str(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let mut actual_hex = String::with_capacity(64);
    for b in digest {
        actual_hex.push_str(&format!("{b:02x}"));
    }
    actual_hex
}

/// Canonical compressed PK deserialization using `deserialize_compressed_unchecked` ONLY when
/// BOTH byte length AND SHA-256 match the compile-time pinned `CANONICAL_PK_*` constants.
/// When `require_pin` is `true` and a pin is configured, any non-matching key is strictly rejected.
pub fn deserialize_canonical_pk_compressed(
    bytes: &[u8],
    require_pin: bool,
) -> Result<ProvingKey<Bls12_381>, String> {
    if CANONICAL_PK_BYTES > 0 {
        if bytes.len() == CANONICAL_PK_BYTES && sha256_hex_str(bytes) == CANONICAL_PK_SHA256 {
            let mut cursor = bytes;
            let pk = ProvingKey::<Bls12_381>::deserialize_compressed_unchecked(&mut cursor)
                .map_err(|e| e.to_string())?;
            if !cursor.is_empty() {
                return Err("trailing bytes after compressed proving key".to_string());
            }
            validate_joinsplit_pk_shape(&pk)?;
            return Ok(pk);
        }
        if require_pin {
            return Err("compressed PK length or SHA-256 does not match pinned canonical key".to_string());
        }
    } else if require_pin {
        return Err("compressed canonical PK pin is not configured".to_string());
    }
    deserialize_pk_compressed(bytes)
}

/// Curve-checked uncompressed `ProvingKey<Bls12_381>` deserialization (with full `Valid::check`).
pub fn deserialize_pk_uncompressed(bytes: &[u8]) -> Result<ProvingKey<Bls12_381>, String> {
    prevalidate_pk_wire_layout(bytes, false)?;
    let mut cursor = bytes;
    let pk = ProvingKey::<Bls12_381>::deserialize_uncompressed(&mut cursor)
        .map_err(|e| e.to_string())?;
    if !cursor.is_empty() {
        return Err("trailing bytes after uncompressed proving key".to_string());
    }
    validate_joinsplit_pk(&pk)?;
    Ok(pk)
}

/// Near-instant (~250 ms in single-threaded WASM) canonical uncompressed PK deserialization using
/// `deserialize_uncompressed_unchecked` ONLY when BOTH byte length AND SHA-256 match the
/// compile-time pinned `CANONICAL_PK_UNCOMPRESSED_*` constants.
pub fn deserialize_canonical_pk_uncompressed(
    bytes: &[u8],
    require_pin: bool,
) -> Result<ProvingKey<Bls12_381>, String> {
    if CANONICAL_PK_UNCOMPRESSED_BYTES > 0 {
        if bytes.len() == CANONICAL_PK_UNCOMPRESSED_BYTES
            && sha256_hex_str(bytes) == CANONICAL_PK_UNCOMPRESSED_SHA256
        {
            let mut cursor = bytes;
            let pk = ProvingKey::<Bls12_381>::deserialize_uncompressed_unchecked(&mut cursor)
                .map_err(|e| e.to_string())?;
            if !cursor.is_empty() {
                return Err("trailing bytes after uncompressed proving key".to_string());
            }
            validate_joinsplit_pk_shape(&pk)?;
            return Ok(pk);
        }
        if require_pin {
            return Err(
                "uncompressed PK length or SHA-256 does not match pinned canonical key".to_string(),
            );
        }
    } else if require_pin {
        return Err("uncompressed canonical PK pin is not configured".to_string());
    }
    deserialize_pk_uncompressed(bytes)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn deserialize_pk_compressed_unchecked_verified(
    bytes: &[u8],
) -> Result<ProvingKey<Bls12_381>, String> {
    deserialize_canonical_pk_compressed(bytes, true)
}

#[inline(never)]
fn zeroize_bytes(buf: &mut [u8]) {
    zeroize::Zeroize::zeroize(buf);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline(never)]
fn scrub_rng(rng: &mut ChaCha20Rng) {
    *rng = ChaCha20Rng::from_seed([0u8; 32]);
    core::hint::black_box(&*rng);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Shared fast pre-synthesis statement validation aligned 1:1 with both the circuit R1CS and the
/// on-chain sBPFv3 `Transact` (`0x14`) and `ExecViaEscrow` (`0x15`) handlers.
pub fn validate_joinsplit_statement(circuit: &JoinSplitRedundantForestCircuit) -> Result<(), String> {
    if circuit.peaks.len() != TOTAL_PEAKS {
        return Err("peaks length must equal 52".to_string());
    }
    if circuit.tx_asset_id == Fr::from(0u64) {
        return Err("tx_asset_id must be non-zero".to_string());
    }
    if circuit.public_amount_out.checked_add(circuit.relayer_fee_amount).is_none() {
        return Err("public_amount_out + relayer_fee_amount overflows u64".to_string());
    }
    if circuit.exec_params.is_some() {
        if circuit.public_amount_out == 0 {
            return Err("ExecViaEscrow requires non-zero public_amount_out (amount_in)".to_string());
        }
        if circuit.public_asset_id != circuit.tx_asset_id {
            return Err("ExecViaEscrow requires public_asset_id == tx_asset_id".to_string());
        }
        if circuit.outputs[2].is_active {
            return Err("ExecViaEscrow forbids active change slot 2".to_string());
        }
    } else if circuit.public_amount_out == 0 {
        if circuit.relayer_fee_amount > 0 {
            return Err("non-exec Transact with relayer_fee_amount > 0 requires public_amount_out > 0".to_string());
        }
        if circuit.public_asset_id != Fr::from(0u64) {
            return Err("private Transact with public_amount_out == 0 requires public_asset_id == 0".to_string());
        }
    } else if circuit.public_asset_id != circuit.tx_asset_id {
        return Err("public Transact requires public_asset_id == tx_asset_id".to_string());
    }
    for out in &circuit.outputs {
        if out.is_active && out.amount == 0 {
            return Err("active output requires positive amount (> 0)".to_string());
        }
        if !out.is_active && out.amount != 0 {
            return Err("inactive output must have amount == 0".to_string());
        }
    }
    for inp in &circuit.inputs {
        if inp.bundle_kind > 2
            || inp.slot_in_bundle > 3
            || inp.bundle_index >= (1u64 << 40)
            || inp.merkle_path.peak_height >= audren_core::FOREST_HEIGHT as u8
            || inp.merkle_path.peak_slot > 1
        {
            return Err("invalid input bundle or forest path bounds".to_string());
        }
    }
    Ok(())
}

/// Check full R1CS satisfaction before invoking `Groth16::prove`.
/// Note: arkworks' `ConstraintSystem` & `Groth16::prove` allocate internal witness vectors that
/// drop without custom zeroization; caller witness structs and RNG seeds are explicitly wiped.
pub fn check_joinsplit_satisfied(circuit: &JoinSplitRedundantForestCircuit) -> Result<(), String> {
    validate_joinsplit_statement(circuit)?;
    let cs = ConstraintSystem::<Fr>::new_ref();
    circuit
        .clone()
        .generate_constraints(cs.clone())
        .map_err(|e| format!("joinsplit synthesis failed: {e}"))?;
    if !cs
        .is_satisfied()
        .map_err(|e| format!("joinsplit satisfaction check failed: {e}"))?
    {
        return Err("unsatisfied joinsplit circuit witness".to_string());
    }
    Ok(())
}

/// Fallibly prove `JoinSplitRedundantForestCircuit` over BLS12-381, zeroizing secrets & RNG seed.
///
/// Assumes `pk` was already curve- and subgroup-validated at deserialization/setup time
/// (`deserialize_pk_*` / `deserialize_canonical_pk_*`) and checks fast structural PK shape here
/// (avoiding ~60,000 redundant BLS12-381 subgroup checks per proof on native & mobile devices).
pub fn try_prove_joinsplit(
    pk: &ProvingKey<Bls12_381>,
    mut circuit: JoinSplitRedundantForestCircuit,
    mut seed: [u8; 32],
) -> Result<Proof<Bls12_381>, String> {
    if seed == [0u8; 32] {
        circuit.zeroize_secrets();
        zeroize_bytes(&mut seed);
        return Err("proving RNG seed must be non-zero".to_string());
    }
    if let Err(err) = validate_joinsplit_pk_shape(pk) {
        circuit.zeroize_secrets();
        zeroize_bytes(&mut seed);
        return Err(err);
    }
    if let Err(err) = check_joinsplit_satisfied(&circuit) {
        circuit.zeroize_secrets();
        zeroize_bytes(&mut seed);
        return Err(err);
    }
    let mut rng = ChaCha20Rng::from_seed(seed);
    zeroize_bytes(&mut seed);
    let res = Groth16::<Bls12_381>::prove(pk, circuit, &mut rng).map_err(|e| e.to_string());
    scrub_rng(&mut rng);
    res
}

pub fn prove_joinsplit(
    pk: &ProvingKey<Bls12_381>,
    circuit: JoinSplitRedundantForestCircuit,
    seed: [u8; 32],
) -> Proof<Bls12_381> {
    try_prove_joinsplit(pk, circuit, seed).expect("prove joinsplit")
}

/// Off-chain BLS12-381 Groth16 verification over the full `69`-element public input vector.
pub fn verify_joinsplit_offchain(
    vk: &VerifyingKey<Bls12_381>,
    proof: &Proof<Bls12_381>,
    full_public_inputs: &[Fr],
) -> bool {
    if full_public_inputs.len() != TOTAL_PUBLIC_INPUTS {
        return false;
    }
    Groth16::<Bls12_381>::verify(vk, full_public_inputs, proof).unwrap_or(false)
}

/// Count exact R1CS constraints, witness variables, and instance variables.
pub fn count_constraints<C: ConstraintSynthesizer<Fr>>(circuit: C) -> (usize, usize, usize) {
    let cs = ConstraintSystem::<Fr>::new_ref();
    circuit.generate_constraints(cs.clone()).expect("synthesize");
    assert!(cs.is_satisfied().unwrap(), "circuit must be satisfied");
    (
        cs.num_constraints(),
        cs.num_witness_variables(),
        cs.num_instance_variables(),
    )
}

/// Encode `JoinSplitRedundantForestCircuit` into the exact `4,457 B` binary ABI.
/// Strictly asserts `peaks.len() == 52` and `canary_flag == 0` (canary is unsatisfiable).
pub fn encode_joinsplit_witness_bytes(c: &JoinSplitRedundantForestCircuit) -> Vec<u8> {
    assert_eq!(c.peaks.len(), TOTAL_PEAKS);
    assert_eq!(
        c.canary_flag,
        Fr::from(0u64),
        "ordinary witness ABI requires canary_flag == 0"
    );
    let mut buf = Vec::with_capacity(WITNESS_TOTAL_BYTES);
    for p in &c.peaks {
        buf.extend_from_slice(&fr_to_be_bytes(p));
    }
    buf.extend_from_slice(&fr_to_be_bytes(&c.tx_asset_id));
    buf.extend_from_slice(&fr_to_be_bytes(&c.public_asset_id));
    buf.extend_from_slice(&c.public_amount_out.to_le_bytes());
    buf.extend_from_slice(&c.relayer_fee_amount.to_le_bytes());
    buf.extend_from_slice(&fr_to_be_bytes(&c.ctx_hash));
    buf.push(u8::from(c.omit_nf1));
    if let Some(ep) = c.exec_params {
        buf.push(1);
        buf.extend_from_slice(&fr_to_be_bytes(&ep.out_asset_id));
        buf.extend_from_slice(&fr_to_be_bytes(&ep.out_stealth_owner));
        buf.extend_from_slice(&fr_to_be_bytes(&ep.out_blinding));
        buf.extend_from_slice(&fr_to_be_bytes(&ep.rfd_blinding));
    } else {
        buf.push(0);
        buf.extend_from_slice(&[0u8; 128]);
    }
    for inp in &c.inputs {
        buf.extend_from_slice(&fr_to_be_bytes(&inp.spend_sk));
        buf.extend_from_slice(&fr_to_be_bytes(&inp.tweak));
        buf.extend_from_slice(&fr_to_be_bytes(&inp.asset_id));
        buf.extend_from_slice(&inp.amount.to_le_bytes());
        buf.extend_from_slice(&fr_to_be_bytes(&inp.blinding));
        buf.push(u8::from(inp.is_dummy));
        buf.push(inp.bundle_kind);
        buf.push(inp.slot_in_bundle);
        buf.extend_from_slice(&inp.bundle_index.to_le_bytes());
        buf.extend_from_slice(&fr_to_be_bytes(&inp.sib_a));
        buf.extend_from_slice(&fr_to_be_bytes(&inp.sib_b));
        buf.extend_from_slice(&fr_to_be_bytes(&inp.sib_c));
        buf.extend_from_slice(&fr_to_be_bytes(&inp.producer_nf0));
        buf.extend_from_slice(&inp.exec_other_out_amount.to_le_bytes());
        buf.extend_from_slice(&inp.exec_other_rfd_amount.to_le_bytes());
        buf.push(inp.merkle_path.peak_height);
        buf.push(inp.merkle_path.peak_slot);
        for &d in &inp.merkle_path.dirs {
            buf.push(u8::from(d));
        }
        for s in &inp.merkle_path.siblings {
            buf.extend_from_slice(&fr_to_be_bytes(s));
        }
    }
    for out in &c.outputs {
        buf.push(u8::from(out.is_active));
        buf.extend_from_slice(&fr_to_be_bytes(&out.stealth_owner));
        buf.extend_from_slice(&fr_to_be_bytes(&out.asset_id));
        buf.extend_from_slice(&out.amount.to_le_bytes());
        buf.extend_from_slice(&fr_to_be_bytes(&out.blinding));
    }
    debug_assert_eq!(buf.len(), WITNESS_TOTAL_BYTES);
    buf
}

/// Decode the `4,457 B` binary witness ABI with strict `< r` canonical BLS12-381 `Fr` checks.
pub fn decode_joinsplit_witness_bytes(buf: &[u8]) -> Result<JoinSplitRedundantForestCircuit, i32> {
    if buf.len() != WITNESS_TOTAL_BYTES {
        return Err(-2);
    }
    let mut off = 0usize;
    let read_fr = |off: &mut usize| -> Result<Fr, i32> {
        let arr: [u8; 32] = buf[*off..*off + 32].try_into().map_err(|_| -2)?;
        *off += 32;
        fr_from_be_bytes_strict(&arr).ok_or(-3)
    };
    let read_u64 = |off: &mut usize| -> Result<u64, i32> {
        let arr: [u8; 8] = buf[*off..*off + 8].try_into().map_err(|_| -2)?;
        *off += 8;
        Ok(u64::from_le_bytes(arr))
    };
    let read_bool = |off: &mut usize| -> Result<bool, i32> {
        let b = buf[*off];
        *off += 1;
        match b {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(-3),
        }
    };

    let mut peaks = Vec::with_capacity(TOTAL_PEAKS);
    for _ in 0..TOTAL_PEAKS {
        peaks.push(read_fr(&mut off)?);
    }
    let tx_asset_id = read_fr(&mut off)?;
    let public_asset_id = read_fr(&mut off)?;
    let public_amount_out = read_u64(&mut off)?;
    let relayer_fee_amount = read_u64(&mut off)?;
    let ctx_hash = read_fr(&mut off)?;
    let omit_nf1 = read_bool(&mut off)?;
    let is_exec = read_bool(&mut off)?;
    let out_asset_id = read_fr(&mut off)?;
    let out_stealth_owner = read_fr(&mut off)?;
    let out_blinding = read_fr(&mut off)?;
    let rfd_blinding = read_fr(&mut off)?;
    let exec_params = if is_exec {
        Some(ExecOutputParams {
            out_asset_id,
            out_stealth_owner,
            out_blinding,
            rfd_blinding,
        })
    } else {
        if out_asset_id != Fr::from(0u64)
            || out_stealth_owner != Fr::from(0u64)
            || out_blinding != Fr::from(0u64)
            || rfd_blinding != Fr::from(0u64)
        {
            return Err(-3);
        }
        None
    };

    // Decode inputs directly into fixed stack array (ZERO intermediate Vec heap copies of secrets!).
    let mut inputs: [JoinSplitInputWitness; 2] = core::array::from_fn(|_| {
        JoinSplitInputWitness::dummy(Fr::from(0u64), Fr::from(0u64), Fr::from(0u64))
    });
    for slot in &mut inputs {
        let decode_one = |off: &mut usize| -> Result<JoinSplitInputWitness, i32> {
            let spend_sk = read_fr(off)?;
            let tweak = read_fr(off)?;
            let asset_id = read_fr(off)?;
            let amount = read_u64(off)?;
            let blinding = read_fr(off)?;
            let is_dummy = read_bool(off)?;
            let bundle_kind = buf[*off];
            *off += 1;
            let slot_in_bundle = buf[*off];
            *off += 1;
            if bundle_kind > 2 || slot_in_bundle > 3 {
                return Err(-3);
            }
            let bundle_index = read_u64(off)?;
            if bundle_index >= (1u64 << 40) {
                return Err(-3);
            }
            let sib_a = read_fr(off)?;
            let sib_b = read_fr(off)?;
            let sib_c = read_fr(off)?;
            let producer_nf0 = read_fr(off)?;
            let exec_other_out_amount = read_u64(off)?;
            let exec_other_rfd_amount = read_u64(off)?;
            let peak_height = buf[*off];
            *off += 1;
            let peak_slot = buf[*off];
            *off += 1;
            if peak_height >= audren_core::FOREST_HEIGHT as u8 || peak_slot > 1 {
                return Err(-3);
            }
            let mut dirs = [false; FOREST_PATH_STEPS];
            for d in &mut dirs {
                *d = read_bool(off)?;
            }
            let mut siblings = [Fr::from(0u64); FOREST_PATH_STEPS];
            for s in &mut siblings {
                *s = read_fr(off)?;
            }
            Ok(JoinSplitInputWitness {
                spend_sk,
                tweak,
                asset_id,
                amount,
                blinding,
                is_dummy,
                bundle_kind,
                slot_in_bundle,
                bundle_index,
                sib_a,
                sib_b,
                sib_c,
                producer_nf0,
                exec_other_out_amount,
                exec_other_rfd_amount,
                merkle_path: ForestMerklePath {
                    peak_height,
                    peak_slot,
                    siblings,
                    dirs,
                },
            })
        };
        match decode_one(&mut off) {
            Ok(w) => *slot = w,
            Err(code) => {
                for prev in &mut inputs {
                    prev.spend_sk = Fr::from(0u64);
                    prev.tweak = Fr::from(0u64);
                    prev.blinding = Fr::from(0u64);
                }
                return Err(code);
            }
        }
    }

    let mut outputs: [JoinSplitOutputWitness; 3] =
        core::array::from_fn(|_| JoinSplitOutputWitness::inactive(Fr::from(0u64)));
    for slot in &mut outputs {
        let is_active = match read_bool(&mut off) {
            Ok(v) => v,
            Err(code) => {
                for prev in &mut inputs {
                    prev.spend_sk = Fr::from(0u64);
                    prev.tweak = Fr::from(0u64);
                    prev.blinding = Fr::from(0u64);
                }
                return Err(code);
            }
        };
        let stealth_owner = match read_fr(&mut off) {
            Ok(v) => v,
            Err(code) => {
                for prev in &mut inputs {
                    prev.spend_sk = Fr::from(0u64);
                    prev.tweak = Fr::from(0u64);
                    prev.blinding = Fr::from(0u64);
                }
                return Err(code);
            }
        };
        let asset_id = match read_fr(&mut off) {
            Ok(v) => v,
            Err(code) => {
                for prev in &mut inputs {
                    prev.spend_sk = Fr::from(0u64);
                    prev.tweak = Fr::from(0u64);
                    prev.blinding = Fr::from(0u64);
                }
                return Err(code);
            }
        };
        let amount = match read_u64(&mut off) {
            Ok(v) => v,
            Err(code) => {
                for prev in &mut inputs {
                    prev.spend_sk = Fr::from(0u64);
                    prev.tweak = Fr::from(0u64);
                    prev.blinding = Fr::from(0u64);
                }
                return Err(code);
            }
        };
        let blinding = match read_fr(&mut off) {
            Ok(v) => v,
            Err(code) => {
                for prev in &mut inputs {
                    prev.spend_sk = Fr::from(0u64);
                    prev.tweak = Fr::from(0u64);
                    prev.blinding = Fr::from(0u64);
                }
                return Err(code);
            }
        };
        *slot = JoinSplitOutputWitness {
            is_active,
            stealth_owner,
            asset_id,
            amount,
            blinding,
        };
    }
    debug_assert_eq!(off, WITNESS_TOTAL_BYTES);

    let circuit = JoinSplitRedundantForestCircuit {
        peaks,
        tx_asset_id,
        public_asset_id,
        public_amount_out,
        relayer_fee_amount,
        ctx_hash,
        omit_nf1,
        exec_params,
        canary_flag: Fr::from(0u64),
        inputs,
        outputs,
    };
    if validate_joinsplit_statement(&circuit).is_err() {
        return Err(-3);
    }
    Ok(circuit)
}

#[allow(dead_code)]
fn prove_and_verify_abi_output(
    pk: &ProvingKey<Bls12_381>,
    pvk: &PreparedVerifyingKey<Bls12_381>,
    mut circuit: JoinSplitRedundantForestCircuit,
    mut seed: [u8; 32],
) -> Result<[u8; PROVE_OUTPUT_BYTES], i32> {
    if validate_joinsplit_pk_shape(pk).is_err() {
        circuit.zeroize_secrets();
        zeroize_bytes(&mut seed);
        return Err(-5);
    }
    if seed == [0u8; 32] {
        circuit.zeroize_secrets();
        return Err(-2);
    }
    if check_joinsplit_satisfied(&circuit).is_err() {
        circuit.zeroize_secrets();
        zeroize_bytes(&mut seed);
        return Err(-6);
    }
    let scalars = circuit.direct_scalars();
    let full_pub = circuit.full_public_inputs();
    let mut rng = ChaCha20Rng::from_seed(seed);
    zeroize_bytes(&mut seed);
    let proof_res = Groth16::<Bls12_381>::prove(pk, circuit, &mut rng).map_err(|_| -4);
    scrub_rng(&mut rng);
    let proof = proof_res?;
    if !Groth16::<Bls12_381>::verify_with_processed_vk(pvk, &full_pub, &proof).unwrap_or(false) {
        return Err(-6);
    }
    let wire = solana_export::proof_to_solana_compressed_192(&proof);
    let mut out = [0u8; PROVE_OUTPUT_BYTES];
    out[0..192].copy_from_slice(&wire);
    out[192..224].copy_from_slice(&fr_to_be_bytes(&scalars.nf0));
    out[224..256].copy_from_slice(&fr_to_be_bytes(&scalars.nf1));
    out[256..288].copy_from_slice(&fr_to_be_bytes(&scalars.cm0));
    out[288..320].copy_from_slice(&fr_to_be_bytes(&scalars.cm1));
    out[320..352].copy_from_slice(&fr_to_be_bytes(&scalars.cm2));
    out[352..384].copy_from_slice(&fr_to_be_bytes(&scalars.b_inner));
    out[384..416].copy_from_slice(&fr_to_be_bytes(&scalars.exec_pre));
    out[416..448].copy_from_slice(&fr_to_be_bytes(&scalars.out_pre));
    out[448..480].copy_from_slice(&fr_to_be_bytes(&scalars.rfd_pre));
    Ok(out)
}

/// Production `wasm32-unknown-unknown` BLS12-381 Groth16 prover exports for `@audren-xyz/sdk/prover`.
#[cfg(target_arch = "wasm32")]
mod wasm_exports {
    use super::*;
    use ark_groth16::prepare_verifying_key;
    use std::alloc::{alloc_zeroed, dealloc, Layout};
    use std::cell::RefCell;

    fn custom_rng(_buf: &mut [u8]) -> Result<(), getrandom::Error> {
        Err(getrandom::Error::UNSUPPORTED)
    }
    getrandom::register_custom_getrandom!(custom_rng);

    thread_local! {
        static CACHED_PK: RefCell<Option<(ProvingKey<Bls12_381>, PreparedVerifyingKey<Bls12_381>)>> =
            const { RefCell::new(None) };
    }

    #[inline]
    fn valid_wasm_range(ptr: usize, len: usize) -> bool {
        ptr != 0 && len > 0 && len <= isize::MAX as usize && ptr.checked_add(len).is_some()
    }

    #[no_mangle]
    pub extern "C" fn wasm_abi_version() -> u32 {
        WASM_ABI_VERSION
    }

    #[no_mangle]
    pub extern "C" fn wasm_witness_len() -> usize {
        WITNESS_TOTAL_BYTES
    }

    #[no_mangle]
    pub extern "C" fn wasm_prove_output_len() -> usize {
        PROVE_OUTPUT_BYTES
    }

    #[no_mangle]
    pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
        if len == 0 || len > isize::MAX as usize {
            return core::ptr::null_mut();
        }
        let Ok(layout) = Layout::from_size_align(len, 1) else {
            return core::ptr::null_mut();
        };
        unsafe { alloc_zeroed(layout) }
    }

    #[no_mangle]
    pub unsafe extern "C" fn wasm_dealloc(ptr: *mut u8, len: usize) {
        if ptr.is_null() || len == 0 || len > isize::MAX as usize {
            return;
        }
        // Scrub caller buffers (witness/seed) before releasing back to allocator.
        let slice = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
        zeroize_bytes(slice);
        if let Ok(layout) = Layout::from_size_align(len, 1) {
            unsafe { dealloc(ptr, layout) };
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn wasm_load_pk_compressed(ptr: *const u8, len: usize) -> i32 {
        if !valid_wasm_range(ptr as usize, len) {
            return -5;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        match deserialize_canonical_pk_compressed(slice, true) {
            Ok(pk) => {
                let pvk = prepare_verifying_key(&pk.vk);
                CACHED_PK.with(|c| *c.borrow_mut() = Some((pk, pvk)));
                0
            }
            Err(_) => -5,
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn wasm_load_pk_uncompressed(ptr: *const u8, len: usize) -> i32 {
        if !valid_wasm_range(ptr as usize, len) {
            return -5;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        match deserialize_canonical_pk_uncompressed(slice, true) {
            Ok(pk) => {
                let pvk = prepare_verifying_key(&pk.vk);
                CACHED_PK.with(|c| *c.borrow_mut() = Some((pk, pvk)));
                0
            }
            Err(_) => -5,
        }
    }

    /// Export the currently loaded ProvingKey as uncompressed bytes into a newly allocated WASM
    /// buffer (for optional client-side IndexedDB/OPFS caching after a compressed first load).
    #[no_mangle]
    pub extern "C" fn wasm_export_pk_uncompressed_len() -> usize {
        CACHED_PK.with(|c| {
            c.borrow()
                .as_ref()
                .map(|(pk, _)| pk.uncompressed_size())
                .unwrap_or(0)
        })
    }

    #[no_mangle]
    pub unsafe extern "C" fn wasm_export_pk_uncompressed(out_ptr: *mut u8, out_len: usize) -> i32 {
        if !valid_wasm_range(out_ptr as usize, out_len) {
            return -2;
        }
        CACHED_PK.with(|c| {
            let guard = c.borrow();
            let Some((pk, _)) = guard.as_ref() else {
                return -1;
            };
            if pk.uncompressed_size() != out_len {
                return -2;
            }
            let mut out = unsafe { std::slice::from_raw_parts_mut(out_ptr, out_len) };
            match pk.serialize_uncompressed(&mut out) {
                Ok(()) => 0,
                Err(_) => -4,
            }
        })
    }

    #[no_mangle]
    pub unsafe extern "C" fn wasm_prove_joinsplit(
        witness_ptr: *const u8,
        witness_len: usize,
        seed_ptr: *const u8,
        out_ptr: *mut u8,
        out_len: usize,
    ) -> i32 {
        if witness_len != WITNESS_TOTAL_BYTES
            || out_len != PROVE_OUTPUT_BYTES
            || !valid_wasm_range(witness_ptr as usize, witness_len)
            || !valid_wasm_range(seed_ptr as usize, 32)
            || !valid_wasm_range(out_ptr as usize, out_len)
        {
            return -2;
        }
        let witness = unsafe { std::slice::from_raw_parts(witness_ptr, witness_len) };
        let seed_slice = unsafe { std::slice::from_raw_parts(seed_ptr, 32) };
        let mut seed = [0u8; 32];
        seed.copy_from_slice(seed_slice);
        if seed == [0u8; 32] {
            return -2;
        }

        let circuit = match decode_joinsplit_witness_bytes(witness) {
            Ok(c) => c,
            Err(code) => {
                zeroize_bytes(&mut seed);
                return code;
            }
        };

        let rc = CACHED_PK.with(|c| {
            let guard = c.borrow();
            let Some((pk, pvk)) = guard.as_ref() else {
                let mut c_drop = circuit;
                c_drop.zeroize_secrets();
                return -1;
            };
            match prove_and_verify_abi_output(pk, pvk, circuit, seed) {
                Ok(encoded) => {
                    let out = unsafe { std::slice::from_raw_parts_mut(out_ptr, PROVE_OUTPUT_BYTES) };
                    out.copy_from_slice(&encoded);
                    0
                }
                Err(code) => code,
            }
        });
        zeroize_bytes(&mut seed);
        rc
    }

    /// Compute canonical HorizenLabs `POSEIDON2_BLS_3_PARAMS` standard compression
    /// `Tr_1(Perm(a, b, c) + (a, b, c)) = (Perm(a, b, c)[0] + a) mod r` (ePrint 2023/323 §4.1) over 3 × 32 B BE inputs.
    #[no_mangle]
    pub unsafe extern "C" fn wasm_poseidon2_hash3(
        inputs_96_ptr: *const u8,
        out_32_ptr: *mut u8,
    ) -> i32 {
        if !valid_wasm_range(inputs_96_ptr as usize, 96)
            || !valid_wasm_range(out_32_ptr as usize, 32)
        {
            return -2;
        }
        let inp = unsafe { std::slice::from_raw_parts(inputs_96_ptr, 96) };
        let a: [u8; 32] = inp[0..32].try_into().unwrap();
        let b: [u8; 32] = inp[32..64].try_into().unwrap();
        let c: [u8; 32] = inp[64..96].try_into().unwrap();
        let Some(digest) = audren_core::poseidon2::try_poseidon2_hash3(&a, &b, &c) else {
            return -3;
        };
        let out = unsafe { std::slice::from_raw_parts_mut(out_32_ptr, 32) };
        out.copy_from_slice(&digest);
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        merkle::RedundantForest,
        note::{
            compute_deposit_bundle, compute_deposit_user_pre, compute_exec_bundle,
            compute_exec_out_pre, compute_exec_pre, compute_exec_rfd_pre, compute_note_commitment,
            compute_pair01_nf, compute_transact_bundle, compute_transact_eff_blinding,
            derive_asset_id, derive_nullifier_key, derive_spend_pk, derive_stealth_owner,
        },
        solana_export::{compute_a_global_compressed, fq12_to_be_576},
    };
    use ark_ec::{pairing::Pairing, CurveGroup, VariableBaseMSM};
    use audren_core::instruction::{BUNDLE_KIND_DEPOSIT, BUNDLE_KIND_EXEC, BUNDLE_KIND_TRANSACT};

    #[test]
    fn sound_h26_circuit_fits_2_pow_15_and_verifies_all_3_bundle_kinds_plus_negative_cases() {
        let (c, w, inst) = count_constraints(JoinSplitRedundantForestCircuit::empty_for_setup());
        let fft_domain = (c + inst).next_power_of_two();
        println!(
            "Sound unified H=26 JoinSplitRedundantForestCircuit: {c} constraints | {w} witnesses | {inst} instance vars | FFT=2^{}",
            fft_domain.trailing_zeros()
        );
        assert_eq!(inst, 1 + TOTAL_PUBLIC_INPUTS);
        assert!(
            c + inst <= 32_768,
            "CRITICAL: R1CS ({c}) + instance ({inst}) = {} exceeds 2^15 (32,768) FFT domain!",
            c + inst
        );

        let (pk, vk) = generate_dev_joinsplit_keys([7u8; 32]);
        validate_joinsplit_pk(&pk).expect("all 70 IC points non-zero and valid");

        // Build unified forest containing:
        //   bundle 0: Deposit
        //   bundle 1: Transact (slots 0, 1, 2)
        //   bundle 2: ExecViaEscrow (slot 0 chg0, slot 1 chg1, slot 2 dyn_out, slot 3 dyn_rfd)
        let sk = Fr::from(12345u64);
        let spk = derive_spend_pk(sk);
        let _nk = derive_nullifier_key(sk);
        let asset_in = derive_asset_id(&[0x11u8; 32]);
        let asset_out = derive_asset_id(&[0x22u8; 32]);
        let mut forest = RedundantForest::new();

        // Bundle 0: Deposit (1000 asset_in)
        let tw_dep = Fr::from(101u64);
        let bl_dep = Fr::from(201u64);
        let st_dep = derive_stealth_owner(spk, tw_dep);
        let b0 = compute_deposit_bundle(compute_deposit_user_pre(st_dep, bl_dep), asset_in, 1000, 0);
        forest.append(b0).unwrap();

        // Bundle 1: Transact (3 notes in asset_in: 300, 400, 500)
        let nf0_prev = Fr::from(777_777u64);
        let tw_t = [Fr::from(301u64), Fr::from(302u64), Fr::from(303u64)];
        let bl_t_raw = [Fr::from(401u64), Fr::from(402u64), Fr::from(403u64)];
        let bl_t_eff: [Fr; 3] =
            core::array::from_fn(|j| compute_transact_eff_blinding(nf0_prev, j as u8, bl_t_raw[j]));
        let amt_t = [300u64, 400, 500];
        let cm_t: [Fr; 3] = core::array::from_fn(|j| {
            compute_note_commitment(derive_stealth_owner(spk, tw_t[j]), asset_in, amt_t[j], bl_t_eff[j])
        });
        let b1 = compute_transact_bundle(cm_t[0], cm_t[1], cm_t[2], nf0_prev);
        forest.append(b1).unwrap();

        // Bundle 2: ExecViaEscrow (chg0=100 asset_in, chg1=200 asset_in, dyn_out=900 asset_out, dyn_rfd=50 asset_in)
        let nf0_exec = Fr::from(888_888u64);
        let tw_e_chg0 = Fr::from(501u64);
        let bl_e_chg0 = compute_transact_eff_blinding(nf0_exec, 0, Fr::from(601u64));
        let cm_e0 = compute_note_commitment(derive_stealth_owner(spk, tw_e_chg0), asset_in, 100, bl_e_chg0);

        let tw_e_chg1 = Fr::from(502u64);
        let bl_e_chg1 = compute_transact_eff_blinding(nf0_exec, 1, Fr::from(602u64));
        let cm_e1 = compute_note_commitment(derive_stealth_owner(spk, tw_e_chg1), asset_in, 200, bl_e_chg1);

        let tw_e_out = Fr::from(503u64);
        let bl_e_out = Fr::from(603u64);
        let out_pre = compute_exec_out_pre(derive_stealth_owner(spk, tw_e_out), asset_out, bl_e_out);

        let tw_e_rfd = Fr::from(503u64);
        let bl_e_rfd = Fr::from(604u64);
        let rfd_pre = compute_exec_rfd_pre(derive_stealth_owner(spk, tw_e_rfd), asset_in, bl_e_rfd);

        let pair01_e = compute_pair01_nf(cm_e0, cm_e1, nf0_exec);
        let exec_pre = compute_exec_pre(pair01_e, out_pre, rfd_pre);
        let b2 = compute_exec_bundle(exec_pre, 900, 50, 2);
        forest.append(b2).unwrap();

        let peaks = forest.peaks.to_vec();

        // Test 1: Spend Deposit(0) + Transact(slot 2) -> ExecViaEscrow output!
        let circ_exec = JoinSplitRedundantForestCircuit {
            peaks: peaks.clone(),
            tx_asset_id: asset_in,
            public_asset_id: asset_in,
            public_amount_out: 1_200,
            relayer_fee_amount: 50,
            ctx_hash: Fr::from(9999u64),
            omit_nf1: false,
            exec_params: Some(ExecOutputParams {
                out_asset_id: asset_out,
                out_stealth_owner: derive_stealth_owner(spk, Fr::from(701u64)),
                out_blinding: Fr::from(702u64),
                rfd_blinding: Fr::from(703u64),
            }),
            canary_flag: Fr::from(0u64),
            inputs: [
                JoinSplitInputWitness {
                    spend_sk: sk,
                    tweak: tw_dep,
                    asset_id: asset_in,
                    amount: 1000,
                    blinding: bl_dep,
                    is_dummy: false,
                    bundle_kind: BUNDLE_KIND_DEPOSIT,
                    slot_in_bundle: 0,
                    bundle_index: 0,
                    sib_a: Fr::from(0u64),
                    sib_b: Fr::from(0u64),
                    sib_c: Fr::from(0u64),
                    producer_nf0: Fr::from(0u64),
                    exec_other_out_amount: 0,
                    exec_other_rfd_amount: 0,
                    merkle_path: forest.witness(0).unwrap(),
                },
                JoinSplitInputWitness {
                    spend_sk: sk,
                    tweak: tw_t[2],
                    asset_id: asset_in,
                    amount: 500,
                    blinding: bl_t_eff[2],
                    is_dummy: false,
                    bundle_kind: BUNDLE_KIND_TRANSACT,
                    slot_in_bundle: 2,
                    bundle_index: 0,
                    sib_a: Fr::from(0u64),
                    sib_b: compute_pair01_nf(cm_t[0], cm_t[1], nf0_prev),
                    sib_c: Fr::from(0u64),
                    producer_nf0: nf0_prev,
                    exec_other_out_amount: 0,
                    exec_other_rfd_amount: 0,
                    merkle_path: forest.witness(1).unwrap(),
                },
            ],
            outputs: [
                JoinSplitOutputWitness {
                    is_active: true,
                    stealth_owner: derive_stealth_owner(spk, Fr::from(801u64)),
                    asset_id: asset_in,
                    amount: 250,
                    blinding: Fr::from(802u64),
                },
                JoinSplitOutputWitness::inactive(asset_in),
                JoinSplitOutputWitness::inactive(asset_in),
            ],
        };
        let encoded_w = encode_joinsplit_witness_bytes(&circ_exec);
        let decoded_w = decode_joinsplit_witness_bytes(&encoded_w).expect("witness roundtrip");
        let proof = try_prove_joinsplit(&pk, decoded_w.clone(), [42u8; 32]).expect("prove exec");
        assert!(verify_joinsplit_offchain(&vk, &proof, &decoded_w.full_public_inputs()));
        assert_eq!(decoded_w.direct_scalars().b_inner, Fr::from(0u64));

        // Verify 3-pair prepared equation `e(-A, B) * e(L, gamma) * e(C, delta) == e(-alpha, beta)`
        let scalars_arr = decoded_w.direct_scalars().to_array();
        let a_global_proj =
            ark_bls12_381::G1Projective::msm_unchecked(&vk.gamma_abc_g1[1..1 + TOTAL_PEAKS], &peaks);
        let mut l_proj = ark_bls12_381::G1Projective::from(vk.gamma_abc_g1[0]) + a_global_proj;
        for (r, &s) in scalars_arr.iter().enumerate() {
            l_proj += ark_bls12_381::G1Projective::from(vk.gamma_abc_g1[1 + TOTAL_PEAKS + r]) * s;
        }
        let lhs_3pair = ark_bls12_381::Bls12_381::multi_pairing(
            [-proof.a, l_proj.into_affine(), proof.c],
            [proof.b, vk.gamma_g2, vk.delta_g2],
        )
        .0;
        let expected_gt = ark_bls12_381::Bls12_381::pairing(-vk.alpha_g1, vk.beta_g2).0;
        assert_eq!(fq12_to_be_576(&lhs_3pair), fq12_to_be_576(&expected_gt));
        assert_eq!(compute_a_global_compressed(&vk, &peaks).len(), 48);

        // Test 2: Spend Exec slot 2 (`dyn_out` in `asset_out`) in economy 1-in mode (`omit_nf1 = true`)
        let circ_spend_exec_out = JoinSplitRedundantForestCircuit {
            peaks: peaks.clone(),
            tx_asset_id: asset_out,
            public_asset_id: asset_out,
            public_amount_out: 900,
            relayer_fee_amount: 0,
            ctx_hash: Fr::from(123u64),
            omit_nf1: true,
            exec_params: None,
            canary_flag: Fr::from(0u64),
            inputs: [
                JoinSplitInputWitness {
                    spend_sk: sk,
                    tweak: tw_e_out,
                    asset_id: asset_out,
                    amount: 900,
                    blinding: bl_e_out,
                    is_dummy: false,
                    bundle_kind: BUNDLE_KIND_EXEC,
                    slot_in_bundle: 2,
                    bundle_index: 2,
                    sib_a: pair01_e,
                    sib_b: Fr::from(0u64),
                    sib_c: rfd_pre,
                    producer_nf0: nf0_exec,
                    exec_other_out_amount: 0,
                    exec_other_rfd_amount: 50,
                    merkle_path: forest.witness(2).unwrap(),
                },
                JoinSplitInputWitness::dummy(sk, asset_out, Fr::from(999u64)),
            ],
            outputs: [
                JoinSplitOutputWitness::inactive(asset_out),
                JoinSplitOutputWitness::inactive(asset_out),
                JoinSplitOutputWitness::inactive(asset_out),
            ],
        };
        check_joinsplit_satisfied(&circ_spend_exec_out).expect("spend Exec dyn_out");

        // Test 3: Spend Exec slot 0 (`chg0`) + Exec slot 3 (`dyn_rfd`) simultaneously!
        let circ_spend_exec_chg_rfd = JoinSplitRedundantForestCircuit {
            peaks: peaks.clone(),
            tx_asset_id: asset_in,
            public_asset_id: asset_in,
            public_amount_out: 150,
            relayer_fee_amount: 0,
            ctx_hash: Fr::from(456u64),
            omit_nf1: false,
            exec_params: None,
            canary_flag: Fr::from(0u64),
            inputs: [
                JoinSplitInputWitness {
                    spend_sk: sk,
                    tweak: tw_e_chg0,
                    asset_id: asset_in,
                    amount: 100,
                    blinding: bl_e_chg0,
                    is_dummy: false,
                    bundle_kind: BUNDLE_KIND_EXEC,
                    slot_in_bundle: 0,
                    bundle_index: 2,
                    sib_a: cm_e1,
                    sib_b: out_pre,
                    sib_c: rfd_pre,
                    producer_nf0: nf0_exec,
                    exec_other_out_amount: 900,
                    exec_other_rfd_amount: 50,
                    merkle_path: forest.witness(2).unwrap(),
                },
                JoinSplitInputWitness {
                    spend_sk: sk,
                    tweak: tw_e_rfd,
                    asset_id: asset_in,
                    amount: 50,
                    blinding: bl_e_rfd,
                    is_dummy: false,
                    bundle_kind: BUNDLE_KIND_EXEC,
                    slot_in_bundle: 3,
                    bundle_index: 2,
                    sib_a: pair01_e,
                    sib_b: out_pre,
                    sib_c: Fr::from(0u64),
                    producer_nf0: nf0_exec,
                    exec_other_out_amount: 900,
                    exec_other_rfd_amount: 0,
                    merkle_path: forest.witness(2).unwrap(),
                },
            ],
            outputs: [
                JoinSplitOutputWitness::inactive(asset_in),
                JoinSplitOutputWitness::inactive(asset_in),
                JoinSplitOutputWitness::inactive(asset_in),
            ],
        };
        check_joinsplit_satisfied(&circ_spend_exec_chg_rfd).expect("spend Exec chg0 + dyn_rfd");

        // Test 4: Exhaustively verify every one of the 52 peak indices selects the exact peak!
        for target_peak_idx in 0..TOTAL_PEAKS {
            let mut synthetic_peaks = vec![Fr::from(0u64); TOTAL_PEAKS];
            for (k, slot) in synthetic_peaks.iter_mut().enumerate() {
                *slot = Fr::from(1000u64 + k as u64);
            }
            let h = (target_peak_idx / 2) as u8;
            let s = (target_peak_idx % 2) as u8;
            let mut mp = ForestMerklePath {
                peak_height: h,
                peak_slot: s,
                siblings: [Fr::from(0u64); FOREST_PATH_STEPS],
                dirs: [false; FOREST_PATH_STEPS],
            };
            for step in 0..(h as usize) {
                mp.siblings[step] = Fr::from(5000u64 + step as u64);
                mp.dirs[step] = (step & 1) == 1;
            }
            synthetic_peaks[target_peak_idx] = mp.compute_peak(b0);
            let circ_peak = JoinSplitRedundantForestCircuit {
                peaks: synthetic_peaks,
                tx_asset_id: asset_in,
                public_asset_id: asset_in,
                public_amount_out: 1000,
                relayer_fee_amount: 0,
                ctx_hash: Fr::from(77u64),
                omit_nf1: true,
                exec_params: None,
                canary_flag: Fr::from(0u64),
                inputs: [
                    JoinSplitInputWitness {
                        spend_sk: sk,
                        tweak: tw_dep,
                        asset_id: asset_in,
                        amount: 1000,
                        blinding: bl_dep,
                        is_dummy: false,
                        bundle_kind: BUNDLE_KIND_DEPOSIT,
                        slot_in_bundle: 0,
                        bundle_index: 0,
                        sib_a: Fr::from(0u64),
                        sib_b: Fr::from(0u64),
                        sib_c: Fr::from(0u64),
                        producer_nf0: Fr::from(0u64),
                        exec_other_out_amount: 0,
                        exec_other_rfd_amount: 0,
                        merkle_path: mp,
                    },
                    JoinSplitInputWitness::dummy(sk, asset_in, Fr::from(888u64)),
                ],
                outputs: [
                    JoinSplitOutputWitness::inactive(asset_in),
                    JoinSplitOutputWitness::inactive(asset_in),
                    JoinSplitOutputWitness::inactive(asset_in),
                ],
            };
            check_joinsplit_satisfied(&circ_peak)
                .unwrap_or_else(|e| panic!("peak_idx {target_peak_idx} failed: {e}"));
        }

        // Negative Test A: Canary flag = 1 MUST be unsatisfiable!
        let mut bad_canary = circ_spend_exec_out.clone();
        bad_canary.canary_flag = Fr::from(1u64);
        assert!(check_joinsplit_satisfied(&bad_canary).is_err());

        // Negative Test B: Spending same note twice (`nf0 == nf1`) MUST fail!
        let mut dup_nf = circ_spend_exec_chg_rfd.clone();
        dup_nf.inputs[1] = dup_nf.inputs[0].clone();
        dup_nf.public_amount_out = 200;
        assert!(check_joinsplit_satisfied(&dup_nf).is_err());

        // Negative Test C: Amount inflation via blinding cancellation MUST fail!
        let mut inflated = circ_spend_exec_out.clone();
        inflated.inputs[0].amount += 1;
        inflated.inputs[0].blinding -= Fr::from(1u64);
        inflated.public_amount_out += 1;
        assert!(check_joinsplit_satisfied(&inflated).is_err());

        // Negative Test D: Inflating Exec `dyn_rfd` amount MUST fail!
        let mut bad_rfd = circ_spend_exec_chg_rfd.clone();
        bad_rfd.inputs[1].amount = 51;
        bad_rfd.public_amount_out = 151;
        assert!(check_joinsplit_satisfied(&bad_rfd).is_err());

        // Negative Test E: Cross-bundle Deposit vs Transact confusion MUST fail!
        let mut cross_bundle = circ_spend_exec_out.clone();
        cross_bundle.inputs[0].bundle_kind = BUNDLE_KIND_DEPOSIT;
        cross_bundle.inputs[0].slot_in_bundle = 0;
        assert!(check_joinsplit_satisfied(&cross_bundle).is_err());

        // Negative Test F: Tampered `producer_nf0` on Exec chg0 MUST fail R1CS!
        let mut bad_nf0 = circ_spend_exec_chg_rfd.clone();
        bad_nf0.inputs[0].producer_nf0 += Fr::from(1u64);
        assert!(check_joinsplit_satisfied(&bad_nf0).is_err());

        // Negative Test G: Fee-only non-Exec statement MUST fail R1CS directly!
        let mut fee_only = circ_spend_exec_out.clone();
        fee_only.public_amount_out = 0;
        fee_only.relayer_fee_amount = 900;
        assert!(validate_joinsplit_statement(&fee_only).is_err());
        let cs_fee = ConstraintSystem::<Fr>::new_ref();
        fee_only.generate_constraints(cs_fee.clone()).unwrap();
        assert!(!cs_fee.is_satisfied().unwrap());

        // Negative Test H: Private transfer with stale non-zero `public_asset_id` MUST fail R1CS directly!
        let mut stale_pub = JoinSplitRedundantForestCircuit::realistic_benchmark_instance();
        stale_pub.public_asset_id = stale_pub.tx_asset_id;
        assert!(validate_joinsplit_statement(&stale_pub).is_err());
        let cs_stale = ConstraintSystem::<Fr>::new_ref();
        stale_pub.generate_constraints(cs_stale.clone()).unwrap();
        assert!(!cs_stale.is_satisfied().unwrap());

        // Negative Test I: Zero-input Exec statement MUST fail R1CS directly!
        let mut zero_exec = circ_exec.clone();
        zero_exec.public_amount_out = 0;
        zero_exec.relayer_fee_amount = 0;
        zero_exec.outputs[0].amount = 1_500;
        assert!(validate_joinsplit_statement(&zero_exec).is_err());
        let cs_zexec = ConstraintSystem::<Fr>::new_ref();
        zero_exec.generate_constraints(cs_zexec.clone()).unwrap();
        assert!(!cs_zexec.is_satisfied().unwrap());

        // Negative Test J: Active zero-value output MUST fail both preflight AND R1CS directly
        // even when value conservation (`sum_in == sum_out`) is 100% satisfied!
        let mut zero_active_out = JoinSplitRedundantForestCircuit::realistic_benchmark_instance();
        let moved = zero_active_out.outputs[2].amount;
        zero_active_out.outputs[0].amount += moved;
        zero_active_out.outputs[2] = JoinSplitOutputWitness {
            is_active: true,
            stealth_owner: Fr::from(777u64),
            asset_id: zero_active_out.tx_asset_id,
            amount: 0,
            blinding: Fr::from(888u64),
        };
        assert!(validate_joinsplit_statement(&zero_active_out).is_err());
        let cs_zout = ConstraintSystem::<Fr>::new_ref();
        zero_active_out.generate_constraints(cs_zout.clone()).unwrap();
        assert!(!cs_zout.is_satisfied().unwrap());
    }
}
