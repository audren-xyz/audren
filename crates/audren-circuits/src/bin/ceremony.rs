//! Audren v2 BLS12-381 Groth16 Phase-2 MPC Ceremony Tool (BGM17 over Zcash `phase1radix2m15`).
//!
//! Independently verifiable Phase-2 Groth16 trusted setup for the frozen BLS12-381
//! `JoinSplitRedundantForestCircuit` (unified `H = 26`, `52` pre-accumulated peaks + `17` direct
//! scalars = `69` public inputs, `27,166` R1CS constraints, `27,146` witnesses, `2^15 = 32,768`
//! FFT domain, pure BLS12-381):
//!
//!   1. `init` — Parses & pairing-verifies official Zcash Powers of Tau (`phase1radix2m15`,
//!      87 public human contributors + #88 Bitcoin block beacon, exact `2^15` BLS12-381 domain),
//!      verifying BOTH published `BLAKE2b-512` and `SHA-256` digests plus full-table `32,768`-point
//!      Fiat-Shamir RLC pairing checks across `tau_g1`, `alpha_tau`, `beta_tau`, and `h_query`.
//!   2. `contribute` — Applies a BGM17 Phase-2 contribution (`delta_k` from OS CSPRNG using
//!      zero-heap-copy stack modular reduction), emits a Schnorr PoK + BLS12-381 pairing receipt
//!      JSON, verifies all `l_query` & `h_query` points via RLC pairings, and immediately zeroizes
//!      every secret scalar & entropy buffer.
//!   3. `beacon` — Cryptographically verifies a live drand Quicknet BLS12-381 RFC-9380 threshold
//!      signature (`e(sig, G2) == e(H_G1(SHA256(round_be8)), pk_quicknet)` and
//!      `SHA256(sig) == randomness`), folds in operator-recorded Solana Mainnet blockhash
//!      supplementary entropy, and applies `2^20` sequential SHA-256 iterations to derive the
//!      deterministic final beacon step.
//!   4. `finalize` — Independently verifies `--phase1`, `--initial`, and all `--steps` (requiring
//!      `>= 1` contribution and exactly one final authenticated drand+Solana beacon), writes
//!      `ceremony/transcript.json`, compressed `audren_joinsplit.pk`, uncompressed
//!      `audren_joinsplit.upk`, and `program/src/vk_generated.rs` (`VK_IS_CEREMONY_FROZEN = true`),
//!      and immediately re-verifies all written files end-to-end.
//!   5. `verify` — Strictly parses `ceremony/transcript.json` via `serde_json`
//!      (`#[serde(deny_unknown_fields)]`), requires `--phase1` (full Phase-1 -> Phase-2 QAP +
//!      R1CS matrix digest + RLC pairings), verifies every Schnorr PoK (rejecting identity `R`),
//!      verifies the drand Quicknet BLS12-381 signature + beacon inversion, verifies compressed &
//!      uncompressed PKs and `vk_generated.rs` byte-for-byte, and runs a live Groth16 proof test.
//!   6. `export` — Requires `--phase1` AND `--transcript`, re-verifying the complete ceremony
//!      including `vk_generated_rs_sha256` and `proving_key_uncompressed_sha256` before writing.

use std::{
    env, fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{compiler_fence, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use ark_bls12_381::{
    g1::Config as G1Config, Bls12_381, Fq, Fq2, Fr, G1Affine, G1Projective, G2Affine, G2Projective,
};
use ark_ec::{
    hashing::{
        curve_maps::wb::WBMap, map_to_curve_hasher::MapToCurveBasedHasher, HashToCurve,
    },
    pairing::Pairing,
    AffineRepr, CurveGroup,
};
use ark_ff::{
    field_hashers::DefaultFieldHasher, BigInteger, Field, One, PrimeField, Zero,
};
use ark_groth16::{Groth16, ProvingKey, VerifyingKey};
use ark_poly::{EvaluationDomain, GeneralEvaluationDomain};
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystem, OptimizationGoal, SynthesisMode,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use audren_circuits::{
    deserialize_pk_compressed,
    joinsplit::{
        JoinSplitInputWitness, JoinSplitOutputWitness, JoinSplitRedundantForestCircuit,
    },
    merkle::RedundantForest,
    note::{
        compute_deposit_bundle, compute_deposit_user_pre, derive_nullifier_key, derive_spend_pk,
        derive_stealth_owner,
    },
    prevalidate_pk_wire_layout, serialize_pk_uncompressed,
    solana_export::{
        proof_to_solana_compressed_192, render_vk_generated_rs, CANONICAL_VK_PROVENANCE_V2,
    },
    try_prove_joinsplit, validate_joinsplit_pk, verify_joinsplit_offchain,
};
use audren_core::TOTAL_PUBLIC_INPUTS;
use blake2::Blake2b512;
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

/// Official Zcash Powers of Tau `phase1radix2m15` (87 public contributors + #88 Bitcoin beacon,
/// exact `2^15 = 32,768` BLS12-381 domain, `18,874,656` bytes).
/// Source: https://download.z.cash/downloads/powersoftau/phase1radix2m15
const EXPECTED_PHASE1_SHA256: &str =
    "90a4fdbad4714f3126cd3665f6e229d935813c6d60f990c8e9b879ed16ddf933";
const EXPECTED_PHASE1_BLAKE2B512: &str = "6b28393195ebe14391e1e4f5d250b8321bb9d05b0ebabd5762494e68172ceaea4aaeea10e93d3cc036da12d6a813c3533e70576b2cc22f9cdd52446fdf8707db";
const EXPECTED_PHASE1_BYTES: usize = 18_874_656;
const EXPECTED_DOMAIN_SIZE: usize = 32_768; // 2^15
const EXPECTED_CONSTRAINTS: usize = 27_166;
const EXPECTED_WITNESSES: usize = 27_146;
const EXPECTED_INSTANCE: usize = 1 + TOTAL_PUBLIC_INPUTS; // 70
const BEACON_SHA256_ITERATIONS: usize = 1 << 20; // 1,048,576 sequential SHA-256 delay steps
const CANONICAL_CIRCUIT_NAME: &str = "JoinSplitRedundantForestCircuit";
const CANONICAL_PHASE1_NAME: &str = "Zcash Powers of Tau (phase1radix2m15, 87 contributors + #88 Bitcoin beacon)";
const CANONICAL_PHASE1_URL: &str = "https://download.z.cash/downloads/powersoftau/phase1radix2m15";
const CANONICAL_BEACON_NAME: &str = "drand_quicknet_and_solana_mainnet_blockhash_beacon";
const MAX_JSON_FILE_BYTES: usize = 1024 * 1024; // 1 MiB cap for transcripts & attestations
const MAX_ENTROPY_FILE_BYTES: usize = 1024 * 1024; // 1 MiB cap for optional --entropy-file

/// Official League of Entropy drand Quicknet (`bls-unchained-g1-rfc9380`) chain hash & BLS12-381 G2 public key.
const DRAND_QUICKNET_CHAIN_HASH: &str =
    "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971";
const DRAND_QUICKNET_PK_G2_HEX: &str = "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a";
const DRAND_QUICKNET_DST: &[u8] = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CircuitMeta {
    name: String,
    curve: String,
    constraints: usize,
    witnesses: usize,
    instance_variables: usize,
    domain_size: usize,
    r1cs_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Phase1Meta {
    name: String,
    source_url: String,
    bytes: usize,
    sha256: String,
    blake2b_512: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StepAttestation {
    kind: String,
    name: String,
    prev_pk_sha256: String,
    next_pk_sha256: String,
    pub_delta_g1: String,
    pub_delta_g2: String,
    pok_r_g1: String,
    pok_s: String,
    new_delta_g1: String,
    new_delta_g2: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    drand_chain_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    drand_round: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    drand_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    drand_randomness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    solana_mainnet_slot: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    solana_mainnet_blockhash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha256_delay_iterations: Option<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Phase2Meta {
    initial_pk_sha256: String,
    steps: Vec<StepAttestation>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FinalArtifactsMeta {
    proving_key_bytes: usize,
    proving_key_sha256: String,
    proving_key_uncompressed_bytes: usize,
    proving_key_uncompressed_sha256: String,
    vk_generated_rs_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CeremonyTranscript {
    schema: String,
    protocol_version: u8,
    provenance: String,
    circuit: CircuitMeta,
    phase1: Phase1Meta,
    phase2: Phase2Meta,
    final_artifacts: FinalArtifactsMeta,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let h = Sha256::digest(bytes);
    hex_encode(&h)
}

fn blake2b512_hex(bytes: &[u8]) -> String {
    let h = Blake2b512::digest(bytes);
    hex_encode(&h)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Vec<u8> {
    let s = s.trim();
    assert!(s.len().is_multiple_of(2), "odd hex length");
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16).expect("hex") as u8;
        let lo = (b[i + 1] as char).to_digit(16).expect("hex") as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_fr(val: &mut Fr) {
    unsafe { std::ptr::write_volatile(val as *mut Fr, Fr::zero()) };
    compiler_fence(Ordering::SeqCst);
}

/// Convert 64 big-endian bytes into `Fr` strictly on the stack (`ZERO` heap `Vec` allocation),
/// matching `Fr::from_be_bytes_mod_order` arithmetically while enabling complete stack scrubbing.
fn bytes64_be_to_fr_no_heap(bytes: &[u8; 64]) -> Fr {
    let two_64 = Fr::from(1u128 << 64);
    let two_128 = two_64 * two_64;
    let mut acc = Fr::from(0u64);
    for chunk_idx in 0..4 {
        let mut word = u128::from_be_bytes(
            bytes[chunk_idx * 16..(chunk_idx + 1) * 16]
                .try_into()
                .unwrap(),
        );
        let mut part = Fr::from(word);
        acc = acc * two_128 + part;
        zeroize_fr(&mut part);
        unsafe { std::ptr::write_volatile(&mut word, 0) };
    }
    compiler_fence(Ordering::SeqCst);
    acc
}

fn read_zcash_fq_strict(slice: &[u8]) -> Fq {
    assert_eq!(slice.len(), 48);
    let f = Fq::from_be_bytes_mod_order(slice);
    assert_eq!(
        f.into_bigint().to_bytes_be().as_slice(),
        slice,
        "non-canonical BLS12-381 Fq coordinate"
    );
    f
}

fn read_zcash_g1_uncompressed(slice: &[u8]) -> G1Affine {
    assert_eq!(slice.len(), 96);
    let flags = slice[0] & 0xe0;
    assert_eq!(flags & 0x80, 0, "expected uncompressed G1 in phase1radix2m15");
    if (flags & 0x40) != 0 {
        assert_eq!(slice[0], 0x40, "invalid G1 infinity flags");
        assert!(slice[1..].iter().all(|&b| b == 0), "non-zero G1 infinity payload");
        return G1Affine::identity();
    }
    assert_eq!(flags, 0, "unexpected G1 flag bits");
    let x = read_zcash_fq_strict(&slice[0..48]);
    let y = read_zcash_fq_strict(&slice[48..96]);
    let pt = G1Affine::new_unchecked(x, y);
    assert!(
        pt.is_on_curve() && pt.is_in_correct_subgroup_assuming_on_curve(),
        "invalid BLS12-381 G1 point in phase1radix2m15"
    );
    pt
}

fn read_zcash_g2_uncompressed(slice: &[u8]) -> G2Affine {
    assert_eq!(slice.len(), 192);
    let flags = slice[0] & 0xe0;
    assert_eq!(flags & 0x80, 0, "expected uncompressed G2 in phase1radix2m15");
    if (flags & 0x40) != 0 {
        assert_eq!(slice[0], 0x40, "invalid G2 infinity flags");
        assert!(slice[1..].iter().all(|&b| b == 0), "non-zero G2 infinity payload");
        return G2Affine::identity();
    }
    assert_eq!(flags, 0, "unexpected G2 flag bits");
    let xc1 = read_zcash_fq_strict(&slice[0..48]);
    let xc0 = read_zcash_fq_strict(&slice[48..96]);
    let yc1 = read_zcash_fq_strict(&slice[96..144]);
    let yc0 = read_zcash_fq_strict(&slice[144..192]);
    let pt = G2Affine::new_unchecked(Fq2::new(xc0, xc1), Fq2::new(yc0, yc1));
    assert!(
        pt.is_on_curve() && pt.is_in_correct_subgroup_assuming_on_curve(),
        "invalid BLS12-381 G2 point in phase1radix2m15"
    );
    pt
}

fn decode_zcash_g1_compressed_strict(bytes: &[u8]) -> G1Affine {
    assert_eq!(bytes.len(), 48, "expected 48 B Zcash compressed BLS12-381 G1");
    let flag = bytes[0] & 0xe0;
    assert_eq!(flag & 0x80, 0x80, "G1 compression bit unset");
    assert_eq!(flag & 0x40, 0, "G1 point must not be infinity");
    let sign = (flag & 0x20) != 0;
    let mut x_be = [0u8; 48];
    x_be.copy_from_slice(bytes);
    x_be[0] &= 0x1f;
    let x = read_zcash_fq_strict(&x_be);
    let p = G1Affine::get_point_from_x_unchecked(x, sign).expect("G1 point not on curve");
    let y = if (p.y > -p.y) == sign { p.y } else { -p.y };
    let pt = G1Affine::new_unchecked(x, y);
    assert!(
        !pt.is_zero() && pt.is_on_curve() && pt.is_in_correct_subgroup_assuming_on_curve(),
        "invalid compressed BLS12-381 G1 point"
    );
    pt
}

fn decode_zcash_g2_compressed_strict(bytes: &[u8]) -> G2Affine {
    assert_eq!(bytes.len(), 96, "expected 96 B Zcash compressed BLS12-381 G2");
    let flag = bytes[0] & 0xe0;
    assert_eq!(flag & 0x80, 0x80, "G2 compression bit unset");
    assert_eq!(flag & 0x40, 0, "G2 point must not be infinity");
    let sign = (flag & 0x20) != 0;
    let mut xc1_be = [0u8; 48];
    xc1_be.copy_from_slice(&bytes[0..48]);
    xc1_be[0] &= 0x1f;
    let xc1 = read_zcash_fq_strict(&xc1_be);
    let xc0 = read_zcash_fq_strict(&bytes[48..96]);
    let x = Fq2::new(xc0, xc1);
    let p = G2Affine::get_point_from_x_unchecked(x, sign).expect("G2 point not on curve");
    let y_larger = if p.y.c1 != Fq::zero() {
        p.y.c1 > -p.y.c1
    } else {
        p.y.c0 > -p.y.c0
    };
    let y = if y_larger == sign { p.y } else { -p.y };
    let pt = G2Affine::new_unchecked(x, y);
    assert!(
        !pt.is_zero() && pt.is_on_curve() && pt.is_in_correct_subgroup_assuming_on_curve(),
        "invalid compressed BLS12-381 G2 point"
    );
    pt
}

/// Strictly assert that `s` is an exact lowercase 64-char hex SHA-256 digest (`32 B`).
fn assert_canonical_sha256_hex(s: &str, label: &str) {
    assert_eq!(s.len(), 64, "{label} must be 64 lowercase hex characters");
    assert!(
        s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "{label} must contain only lowercase hex digits"
    );
}

/// Strictly assert exact lowercase hex of expected byte length `expected_bytes`.
fn assert_canonical_lower_hex(s: &str, expected_bytes: usize, label: &str) {
    assert_eq!(
        s.len(),
        expected_bytes * 2,
        "{label} must be {} lowercase hex characters",
        expected_bytes * 2
    );
    assert!(
        s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "{label} must contain only lowercase hex digits"
    );
}

/// Bounded file read enforcing `bytes.len() <= max_bytes` BEFORE allocating untrusted gigabytes.
fn read_bounded_file(path: &Path, max_bytes: usize, label: &str) -> Vec<u8> {
    let f = fs::File::open(path)
        .unwrap_or_else(|e| panic!("failed to open {label} ({}): {e}", path.display()));
    let mut out = Vec::new();
    f.take((max_bytes as u64) + 1)
        .read_to_end(&mut out)
        .unwrap_or_else(|e| panic!("failed to read {label} ({}): {e}", path.display()));
    assert!(
        out.len() <= max_bytes,
        "{label} ({}) exceeds maximum allowed size {max_bytes} bytes",
        path.display()
    );
    out
}

/// Lexical + nearest-existing-ancestor canonical path normalization for strict alias detection.
fn normalize_path_for_alias_check(raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if let Ok(canon) = fs::canonicalize(p) {
        return canon;
    }
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        env::current_dir().unwrap_or_default().join(p)
    };
    let mut cleaned = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                cleaned.pop();
            }
            other => cleaned.push(other.as_os_str()),
        }
    }
    let mut cur = cleaned.as_path();
    let mut tail = Vec::new();
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        match cur.parent() {
            Some(parent) => cur = parent,
            None => break,
        }
    }
    let mut base = fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf());
    for seg in tail.into_iter().rev() {
        base.push(seg);
    }
    base
}

fn write_file_exclusive(path: &str, bytes: &[u8]) {
    if let Some(parent) = Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).unwrap();
        }
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap_or_else(|e| panic!("refusing to overwrite existing output path '{path}': {e}"));
    f.write_all(bytes)
        .unwrap_or_else(|e| panic!("failed writing output path '{path}': {e}"));
}

#[cfg(unix)]
fn file_identity(path: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

#[cfg(not(unix))]
fn file_identity(_path: &str) -> Option<(u64, u64)> {
    None
}

fn assert_paths_distinct(paths: &[(&str, &str)]) {
    let norm: Vec<PathBuf> = paths
        .iter()
        .map(|(_, p)| normalize_path_for_alias_check(p))
        .collect();
    let ids: Vec<Option<(u64, u64)>> = paths.iter().map(|(_, p)| file_identity(p)).collect();
    for i in 0..paths.len() {
        for j in (i + 1)..paths.len() {
            assert_ne!(
                norm[i], norm[j],
                "paths must be distinct: {} ({}) aliases {} ({})",
                paths[i].0, paths[i].1, paths[j].0, paths[j].1
            );
            if let (Some(a), Some(b)) = (ids[i], ids[j]) {
                assert_ne!(
                    a, b,
                    "paths must not hard-link the same file: {} ({}) aliases {} ({})",
                    paths[i].0, paths[i].1, paths[j].0, paths[j].1
                );
            }
        }
    }
}

/// Cryptographically verify a League of Entropy drand Quicknet (`bls-unchained-g1-rfc9380`)
/// BLS12-381 threshold signature offline against the hardcoded Quicknet G2 public key!
fn verify_drand_quicknet_signature(round: u64, sig_hex: &str, randomness_hex: &str) {
    assert!(round > 0, "drand round must be > 0");
    assert_canonical_lower_hex(sig_hex, 48, "drand_signature");
    assert_canonical_lower_hex(randomness_hex, 32, "drand_randomness");
    let sig_bytes = hex_decode(sig_hex);
    let expected_randomness = sha256_hex(&sig_bytes);
    assert_eq!(
        randomness_hex,
        expected_randomness,
        "drand randomness != SHA-256(signature)!"
    );

    let sig_g1 = decode_zcash_g1_compressed_strict(&sig_bytes);
    let pk_g2 = decode_zcash_g2_compressed_strict(&hex_decode(DRAND_QUICKNET_PK_G2_HEX));
    let msg: [u8; 32] = Sha256::digest(round.to_be_bytes()).into();
    let hasher = MapToCurveBasedHasher::<
        G1Projective,
        DefaultFieldHasher<Sha256, 128>,
        WBMap<G1Config>,
    >::new(DRAND_QUICKNET_DST)
    .expect("RFC-9380 BLS12-381 G1 hasher");
    let h_g1 = hasher.hash(&msg).expect("hash_to_curve(drand round)");
    assert_eq!(
        Bls12_381::pairing(sig_g1, G2Affine::generator()),
        Bls12_381::pairing(h_g1, pk_g2),
        "drand Quicknet BLS12-381 threshold signature pairing verification FAILED!"
    );
}

struct ParsedPhase1 {
    sha256: String,
    blake2b_512: String,
    alpha_g1: G1Affine,
    beta_g1: G1Affine,
    beta_g2: G2Affine,
    lag_g1: Vec<G1Affine>,
    lag_g2: Vec<G2Affine>,
    alpha_lag_g1: Vec<G1Affine>,
    beta_lag_g1: Vec<G1Affine>,
    h_query: Vec<G1Affine>,
}

/// Parse & cryptographically verify Zcash `phase1radix2m15`:
/// - Published Zcash `BLAKE2b-512` AND `SHA-256` exact digests
/// - Every point checked for strict flags, canonical `Fq`, on-curve & prime-order subgroup
/// - Exact root-of-unity FFT verification against `ark_poly::GeneralEvaluationDomain::<Fr>::new(2^15)`
/// - Full-table Fiat-Shamir RLC pairing checks covering ALL `32,768` powers in `tau_g1`, `tau_g2`,
///   `alpha_tau`, `beta_tau`, and all `32,767` points in `h_query` (zero sampling gaps!).
fn parse_and_verify_phase1(path: &Path) -> ParsedPhase1 {
    let data = read_bounded_file(path, EXPECTED_PHASE1_BYTES, "phase1radix2m15");
    assert_eq!(
        data.len(),
        EXPECTED_PHASE1_BYTES,
        "phase1radix2m15 length mismatch ({} != {EXPECTED_PHASE1_BYTES})",
        data.len()
    );
    let blake2b_512 = blake2b512_hex(&data);
    assert_eq!(
        blake2b_512, EXPECTED_PHASE1_BLAKE2B512,
        "phase1radix2m15 BLAKE2b-512 mismatch!\n  got: {blake2b_512}\n  exp: {EXPECTED_PHASE1_BLAKE2B512}"
    );
    let sha256 = sha256_hex(&data);
    assert_eq!(
        sha256, EXPECTED_PHASE1_SHA256,
        "phase1radix2m15 SHA-256 mismatch!\n  got: {sha256}\n  exp: {EXPECTED_PHASE1_SHA256}"
    );

    let n = EXPECTED_DOMAIN_SIZE;
    let mut off = 0usize;
    let alpha_g1 = read_zcash_g1_uncompressed(&data[off..off + 96]);
    off += 96;
    let beta_g1 = read_zcash_g1_uncompressed(&data[off..off + 96]);
    off += 96;
    let beta_g2 = read_zcash_g2_uncompressed(&data[off..off + 192]);
    off += 192;

    let mut lag_g1 = Vec::with_capacity(n);
    for _ in 0..n {
        lag_g1.push(read_zcash_g1_uncompressed(&data[off..off + 96]));
        off += 96;
    }
    let mut lag_g2 = Vec::with_capacity(n);
    for _ in 0..n {
        lag_g2.push(read_zcash_g2_uncompressed(&data[off..off + 192]));
        off += 192;
    }
    let mut alpha_lag_g1 = Vec::with_capacity(n);
    for _ in 0..n {
        alpha_lag_g1.push(read_zcash_g1_uncompressed(&data[off..off + 96]));
        off += 96;
    }
    let mut beta_lag_g1 = Vec::with_capacity(n);
    for _ in 0..n {
        beta_lag_g1.push(read_zcash_g1_uncompressed(&data[off..off + 96]));
        off += 96;
    }
    let mut h_query = Vec::with_capacity(n - 1);
    for _ in 0..(n - 1) {
        h_query.push(read_zcash_g1_uncompressed(&data[off..off + 96]));
        off += 96;
    }
    assert_eq!(off, data.len(), "trailing bytes in phase1radix2m15");

    let domain = GeneralEvaluationDomain::<Fr>::new(n).expect("2^15 domain");
    assert_eq!(domain.size(), n);

    let mut tau_g1_proj: Vec<G1Projective> = lag_g1.iter().map(|p| p.into_group()).collect();
    domain.fft_in_place(&mut tau_g1_proj);
    let tau_g1 = G1Projective::normalize_batch(&tau_g1_proj);

    let mut tau_g2_proj: Vec<G2Projective> = lag_g2.iter().map(|p| p.into_group()).collect();
    domain.fft_in_place(&mut tau_g2_proj);
    let tau_g2 = G2Projective::normalize_batch(&tau_g2_proj);

    let mut alpha_tau_proj: Vec<G1Projective> =
        alpha_lag_g1.iter().map(|p| p.into_group()).collect();
    domain.fft_in_place(&mut alpha_tau_proj);
    let alpha_tau = G1Projective::normalize_batch(&alpha_tau_proj);

    let mut beta_tau_proj: Vec<G1Projective> =
        beta_lag_g1.iter().map(|p| p.into_group()).collect();
    domain.fft_in_place(&mut beta_tau_proj);
    let beta_tau = G1Projective::normalize_batch(&beta_tau_proj);

    let g1 = G1Affine::generator();
    let g2 = G2Affine::generator();
    assert_eq!(tau_g1[0], g1, "FFT(lag_g1)[0] != G1 generator");
    assert_eq!(tau_g2[0], g2, "FFT(lag_g2)[0] != G2 generator");
    assert_eq!(alpha_tau[0], alpha_g1, "FFT(alpha_lag_g1)[0] != alpha_g1");
    assert_eq!(beta_tau[0], beta_g1, "FFT(beta_lag_g1)[0] != beta_g1");
    assert_eq!(
        Bls12_381::pairing(tau_g1[1], g2),
        Bls12_381::pairing(g1, tau_g2[1]),
        "tauG1[1] / tauG2[1] pairing mismatch"
    );
    assert_eq!(
        Bls12_381::pairing(beta_g1, g2),
        Bls12_381::pairing(g1, beta_g2),
        "betaG1 / betaG2 pairing mismatch"
    );
    // Verify h_query[0] == (tau^N - 1) * G1
    let tau_n_g1 = (h_query[0].into_group() + g1.into_group()).into_affine();
    assert_eq!(
        Bls12_381::pairing(tau_n_g1, g2),
        Bls12_381::pairing(tau_g1[n - 1], tau_g2[1]),
        "h_query[0] + G1 != tau^N * G1!"
    );

    // Full-table Fiat-Shamir RLC pairing checks across EVERY consecutive ratio in all 5 tables!
    let rlc_g1_ratios = |tag: &[u8], pts: &[G1Affine]| {
        let coeffs = derive_rlc_scalars(tag, &sha256, &blake2b_512, pts.len() - 1);
        let mut lhs_acc = G1Projective::zero();
        let mut rhs_acc = G1Projective::zero();
        for (k, &c) in coeffs.iter().enumerate() {
            lhs_acc += pts[k + 1].into_group() * c;
            rhs_acc += pts[k].into_group() * c;
        }
        assert_eq!(
            Bls12_381::pairing(lhs_acc.into_affine(), g2),
            Bls12_381::pairing(rhs_acc.into_affine(), tau_g2[1]),
            "Phase-1 full-table G1 ratio RLC pairing failed for {:?}",
            core::str::from_utf8(tag)
        );
    };
    rlc_g1_ratios(b"audren/pq1/p1_tau_g1", &tau_g1);
    rlc_g1_ratios(b"audren/pq1/p1_alpha_tau", &alpha_tau);
    rlc_g1_ratios(b"audren/pq1/p1_beta_tau", &beta_tau);
    rlc_g1_ratios(b"audren/pq1/p1_h_query", &h_query);

    let g2_coeffs = derive_rlc_scalars(b"audren/pq1/p1_tau_g2", &sha256, &blake2b_512, n - 1);
    let mut g2_lhs = G2Projective::zero();
    let mut g2_rhs = G2Projective::zero();
    for (k, &c) in g2_coeffs.iter().enumerate() {
        g2_lhs += tau_g2[k + 1].into_group() * c;
        g2_rhs += tau_g2[k].into_group() * c;
    }
    assert_eq!(
        Bls12_381::pairing(g1, g2_lhs.into_affine()),
        Bls12_381::pairing(tau_g1[1], g2_rhs.into_affine()),
        "Phase-1 full-table G2 ratio RLC pairing failed"
    );

    ParsedPhase1 {
        sha256,
        blake2b_512,
        alpha_g1,
        beta_g1,
        beta_g2,
        lag_g1,
        lag_g2,
        alpha_lag_g1,
        beta_lag_g1,
        h_query,
    }
}

fn compute_r1cs_digest(
    matrices: &ark_relations::r1cs::ConstraintMatrices<Fr>,
    num_constraints: usize,
    num_witness: usize,
    num_instance: usize,
) -> String {
    let mut h = Sha256::new();
    h.update(b"audren/pq1/r1cs_digest_v2");
    h.update((num_constraints as u64).to_le_bytes());
    h.update((num_witness as u64).to_le_bytes());
    h.update((num_instance as u64).to_le_bytes());
    for (tag, mat) in [(0u8, &matrices.a), (1u8, &matrices.b), (2u8, &matrices.c)] {
        h.update([tag]);
        h.update((mat.len() as u64).to_le_bytes());
        for row in mat {
            h.update((row.len() as u64).to_le_bytes());
            for &(coeff, idx) in row {
                h.update((idx as u64).to_le_bytes());
                let mut cb = [0u8; 32];
                let raw = coeff.into_bigint().to_bytes_be();
                cb[32 - raw.len()..].copy_from_slice(&raw);
                h.update(cb);
            }
        }
    }
    hex_encode(&h.finalize())
}

fn build_initial_phase2_pk(phase1: &ParsedPhase1) -> (ProvingKey<Bls12_381>, String) {
    let cs = ConstraintSystem::<Fr>::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    cs.set_mode(SynthesisMode::Setup);
    JoinSplitRedundantForestCircuit::empty_for_setup()
        .generate_constraints(cs.clone())
        .expect("circuit setup synthesis failed");
    cs.finalize();

    let num_constraints = cs.num_constraints();
    let num_instance = cs.num_instance_variables();
    let num_witness = cs.num_witness_variables();
    assert_eq!(num_constraints, EXPECTED_CONSTRAINTS, "unexpected R1CS constraint count");
    assert_eq!(num_witness, EXPECTED_WITNESSES, "unexpected R1CS witness count");
    assert_eq!(num_instance, EXPECTED_INSTANCE, "unexpected R1CS instance count");

    let domain = GeneralEvaluationDomain::<Fr>::new(num_constraints + num_instance)
        .expect("domain creation failed");
    let n = domain.size();
    assert_eq!(n, EXPECTED_DOMAIN_SIZE);

    let matrices = cs.to_matrices().expect("R1CS matrices");
    let r1cs_digest = compute_r1cs_digest(&matrices, num_constraints, num_witness, num_instance);
    let qap_num_vars = (num_instance - 1) + num_witness;
    let total_vars = qap_num_vars + 1;

    let mut a_g1 = vec![G1Projective::zero(); total_vars];
    let mut b_g1 = vec![G1Projective::zero(); total_vars];
    let mut b_g2 = vec![G2Projective::zero(); total_vars];
    let mut abc_g1 = vec![G1Projective::zero(); total_vars];

    for k in 0..num_instance {
        a_g1[k] += phase1.lag_g1[num_constraints + k].into_group();
        abc_g1[k] += phase1.beta_lag_g1[num_constraints + k].into_group();
    }

    for i in 0..num_constraints {
        let li_g1 = phase1.lag_g1[i].into_group();
        let li_g2 = phase1.lag_g2[i].into_group();
        let a_li = phase1.alpha_lag_g1[i].into_group();
        let b_li = phase1.beta_lag_g1[i].into_group();

        for &(coeff, idx) in &matrices.a[i] {
            if coeff.is_one() {
                a_g1[idx] += li_g1;
                abc_g1[idx] += b_li;
            } else {
                a_g1[idx] += li_g1 * coeff;
                abc_g1[idx] += b_li * coeff;
            }
        }
        for &(coeff, idx) in &matrices.b[i] {
            if coeff.is_one() {
                b_g1[idx] += li_g1;
                b_g2[idx] += li_g2;
                abc_g1[idx] += a_li;
            } else {
                b_g1[idx] += li_g1 * coeff;
                b_g2[idx] += li_g2 * coeff;
                abc_g1[idx] += a_li * coeff;
            }
        }
        for &(coeff, idx) in &matrices.c[i] {
            if coeff.is_one() {
                abc_g1[idx] += li_g1;
            } else {
                abc_g1[idx] += li_g1 * coeff;
            }
        }
    }

    let a_query = G1Projective::normalize_batch(&a_g1);
    let b_g1_query = G1Projective::normalize_batch(&b_g1);
    let b_g2_query = G2Projective::normalize_batch(&b_g2);
    let abc_aff = G1Projective::normalize_batch(&abc_g1);
    let gamma_abc_g1 = abc_aff[..num_instance].to_vec();
    let l_query = abc_aff[num_instance..].to_vec();

    let vk = VerifyingKey::<Bls12_381> {
        alpha_g1: phase1.alpha_g1,
        beta_g2: phase1.beta_g2,
        gamma_g2: G2Affine::generator(),
        delta_g2: G2Affine::generator(),
        gamma_abc_g1,
    };

    let pk = ProvingKey::<Bls12_381> {
        vk,
        beta_g1: phase1.beta_g1,
        delta_g1: G1Affine::generator(),
        a_query,
        b_g1_query,
        b_g2_query,
        h_query: phase1.h_query.clone(),
        l_query,
    };
    (pk, r1cs_digest)
}

fn serialize_pk(pk: &ProvingKey<Bls12_381>) -> Vec<u8> {
    let mut out = Vec::with_capacity(pk.compressed_size());
    pk.serialize_compressed(&mut out).expect("serialize pk");
    out
}

fn deserialize_pk_raw(bytes: &[u8]) -> ProvingKey<Bls12_381> {
    prevalidate_pk_wire_layout(bytes, true).expect("prevalidate compressed PK wire layout");
    let mut cursor = bytes;
    let pk = ProvingKey::<Bls12_381>::deserialize_compressed(&mut cursor)
        .expect("deserialize_compressed pk");
    assert!(cursor.is_empty(), "trailing bytes after compressed pk");
    pk
}

fn deserialize_pk(bytes: &[u8]) -> ProvingKey<Bls12_381> {
    deserialize_pk_compressed(bytes).expect("deserialize_pk_compressed")
}

/// Branchless masked selection on BLS12-381 `Fq` (`bit` in `{0, 1}` -> `0 => a`, `1 => b`).
/// Note: branchless at the point and field-inversion level (no secret-dependent control flow in
/// our code, while underlying Arkworks `Fq`/`Fr` limb arithmetic is not audited constant-time;
/// always run `contribute` on an air-gapped contributor host).
#[inline(always)]
fn ct_select_fq(a: Fq, b: Fq, bit: u64) -> Fq {
    let mask = 0u64.wrapping_sub(bit & 1);
    let mut limbs = [0u64; 6];
    for (i, limb) in limbs.iter_mut().enumerate() {
        *limb = (a.0 .0[i] & !mask) | (b.0 .0[i] & mask);
    }
    Fq::new_unchecked(ark_ff::BigInt::new(limbs))
}

#[inline(always)]
fn ct_select_fq2(a: Fq2, b: Fq2, bit: u64) -> Fq2 {
    Fq2::new(
        ct_select_fq(a.c0, b.c0, bit),
        ct_select_fq(a.c1, b.c1, bit),
    )
}

#[inline(always)]
fn ct_select_g1(a: G1Projective, b: G1Projective, bit: u64) -> G1Projective {
    G1Projective::new_unchecked(
        ct_select_fq(a.x, b.x, bit),
        ct_select_fq(a.y, b.y, bit),
        ct_select_fq(a.z, b.z, bit),
    )
}

#[inline(always)]
fn ct_select_g2(a: G2Projective, b: G2Projective, bit: u64) -> G2Projective {
    G2Projective::new_unchecked(
        ct_select_fq2(a.x, b.x, bit),
        ct_select_fq2(a.y, b.y, bit),
        ct_select_fq2(a.z, b.z, bit),
    )
}

/// Fixed-schedule `Fr` inversion via Fermat's Little Theorem (`x^{r - 2} mod r`), executing a
/// public exponent schedule with ZERO secret-dependent branches (unlike Arkworks Euclidean inverse).
fn fr_inv_fermat(x: &Fr) -> Fr {
    assert!(!x.is_zero(), "cannot invert zero Fr");
    const R_MINUS_2: [u64; 4] = [
        0xfffffffe_ffffffff,
        0x53bda402_fffe5bfe,
        0x3339d808_09a1d805,
        0x73eda753_299d7d48,
    ];
    let mut acc = Fr::one();
    for &word in R_MINUS_2.iter().rev() {
        for bit in (0..64).rev() {
            acc = acc.square();
            if ((word >> bit) & 1) == 1 {
                acc *= *x;
            }
        }
    }
    acc
}

/// Fixed-schedule BLS12-381 base-field `Fq` inversion via Fermat's Little Theorem (`z^{q - 2} mod q`),
/// eliminating Arkworks' variable-iteration Euclidean `Fq::inverse()` during projective-to-affine
/// normalization of secret-derived delta and Schnorr nonce points.
fn fq_inv_fermat(z: &Fq) -> Fq {
    assert!(!z.is_zero(), "cannot invert zero Fq");
    // BLS12-381 q - 2 = 0x1a0111ea397fe69a_4b1ba7b6434bacd7_64774b84f38512bf_6730d2a0f6b0f624_1eabfffeb153ffff_b9feffffffffaaa9
    const Q_MINUS_2: [u64; 6] = [
        0xb9fe_ffff_ffff_aaa9,
        0x1eab_fffe_b153_ffff,
        0x6730_d2a0_f6b0_f624,
        0x6477_4b84_f385_12bf,
        0x4b1b_a7b6_434b_acd7,
        0x1a01_11ea_397f_e69a,
    ];
    let mut acc = Fq::one();
    for &word in Q_MINUS_2.iter().rev() {
        for bit in (0..64).rev() {
            acc = acc.square();
            if ((word >> bit) & 1) == 1 {
                acc *= *z;
            }
        }
    }
    acc
}

/// Fixed-schedule BLS12-381 `Fq2 = Fq[u]/(u^2 + 1)` inversion via `(c0 - c1*u) * (c0^2 + c1^2)^{q - 2}`.
fn fq2_inv_fermat(z: &Fq2) -> Fq2 {
    let norm = z.c0.square() + z.c1.square();
    let norm_inv = fq_inv_fermat(&norm);
    Fq2::new(z.c0 * norm_inv, -(z.c1 * norm_inv))
}

/// Convert Jacobian `G1Projective` -> `G1Affine` using `fq_inv_fermat` (zero variable-iteration inverse).
fn g1_to_affine_fermat(p: G1Projective) -> G1Affine {
    if p.z.is_zero() {
        return G1Affine::identity();
    }
    let zinv = fq_inv_fermat(&p.z);
    let zinv2 = zinv.square();
    let zinv3 = zinv2 * zinv;
    G1Affine::new_unchecked(p.x * zinv2, p.y * zinv3)
}

/// Convert Jacobian `G2Projective` -> `G2Affine` using `fq2_inv_fermat` (zero variable-iteration inverse).
fn g2_to_affine_fermat(p: G2Projective) -> G2Affine {
    if p.z.is_zero() {
        return G2Affine::identity();
    }
    let zinv = fq2_inv_fermat(&p.z);
    let zinv2 = zinv.square();
    let zinv3 = zinv2 * zinv;
    G2Affine::new_unchecked(p.x * zinv2, p.y * zinv3)
}

/// Montgomery batch normalization of `G1Projective` -> `G1Affine` using a SINGLE `fq_inv_fermat` call
/// (zero variable-iteration Euclidean `Fq::inverse()` on secret-derived `l_query` / `h_query` points!).
fn g1_normalize_batch_fermat(pts: &[G1Projective]) -> Vec<G1Affine> {
    if pts.is_empty() {
        return Vec::new();
    }
    let mut prefix = Vec::with_capacity(pts.len());
    let mut acc = Fq::one();
    for p in pts {
        prefix.push(acc);
        if !p.z.is_zero() {
            acc *= p.z;
        }
    }
    let mut inv_acc = fq_inv_fermat(&acc);
    let mut out = vec![G1Affine::identity(); pts.len()];
    for i in (0..pts.len()).rev() {
        let p = pts[i];
        if !p.z.is_zero() {
            let zinv = inv_acc * prefix[i];
            inv_acc *= p.z;
            let zinv2 = zinv.square();
            let zinv3 = zinv2 * zinv;
            out[i] = G1Affine::new_unchecked(p.x * zinv2, p.y * zinv3);
        }
    }
    out
}

/// Branchless (at the point level), zero-heap G1 scalar multiplication (`[scalar]base`) using a
/// masked-select double-and-add ladder offset by `2^256 * base` plus volatile stack limb scrubbing.
fn g1_mul_secret_no_heap(base: G1Affine, scalar: &Fr) -> G1Projective {
    use ark_ec::AdditiveGroup;
    if base.is_zero() {
        return G1Projective::zero();
    }
    let mut limbs: [u64; 4] = scalar.into_bigint().0;
    let base_proj = base.into_group();
    let mut offset = base_proj;
    for _ in 0..256 {
        offset.double_in_place();
    }
    let mut acc = base_proj;
    for limb_idx in (0..4).rev() {
        let mut word = limbs[limb_idx];
        for bit in (0..64).rev() {
            acc.double_in_place();
            let added = acc + base_proj;
            acc = ct_select_g1(acc, added, (word >> bit) & 1);
        }
        unsafe { std::ptr::write_volatile(&mut word, 0) };
    }
    for l in &mut limbs {
        unsafe { std::ptr::write_volatile(l, 0) };
    }
    compiler_fence(Ordering::SeqCst);
    acc - offset
}

/// Branchless (at the point level), zero-heap G2 scalar multiplication (`[scalar]base`).
fn g2_mul_secret_no_heap(base: G2Affine, scalar: &Fr) -> G2Projective {
    use ark_ec::AdditiveGroup;
    if base.is_zero() {
        return G2Projective::zero();
    }
    let mut limbs: [u64; 4] = scalar.into_bigint().0;
    let base_proj = base.into_group();
    let mut offset = base_proj;
    for _ in 0..256 {
        offset.double_in_place();
    }
    let mut acc = base_proj;
    for limb_idx in (0..4).rev() {
        let mut word = limbs[limb_idx];
        for bit in (0..64).rev() {
            acc.double_in_place();
            let added = acc + base_proj;
            acc = ct_select_g2(acc, added, (word >> bit) & 1);
        }
        unsafe { std::ptr::write_volatile(&mut word, 0) };
    }
    for l in &mut limbs {
        unsafe { std::ptr::write_volatile(l, 0) };
    }
    compiler_fence(Ordering::SeqCst);
    acc - offset
}

/// Strict 32-byte Base58 decoder for Solana Mainnet blockhashes.
fn decode_solana_blockhash_32(s: &str) -> [u8; 32] {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let trimmed = s.trim();
    assert!(!trimmed.is_empty(), "empty solana_mainnet_blockhash");
    let bytes = trimmed.as_bytes();
    let mut leading_ones = 0usize;
    while leading_ones < bytes.len() && bytes[leading_ones] == b'1' {
        leading_ones += 1;
    }
    let mut out = [0u8; 32];
    for &ch in bytes {
        let digit = ALPHABET
            .iter()
            .position(|&a| a == ch)
            .expect("invalid Base58 character in solana_mainnet_blockhash");
        let mut carry = digit;
        for j in (0..32).rev() {
            carry += 58 * (out[j] as usize);
            out[j] = (carry & 0xff) as u8;
            carry >>= 8;
        }
        assert_eq!(carry, 0, "solana_mainnet_blockhash overflows 32 bytes");
    }
    let first_nz = out.iter().position(|&b| b != 0).unwrap_or(32);
    assert_eq!(
        leading_ones, first_nz,
        "solana_mainnet_blockhash must decode to exactly 32 bytes"
    );
    out
}

fn affine_g1_hex(p: &G1Affine) -> String {
    let mut b = Vec::with_capacity(48);
    p.serialize_compressed(&mut b).unwrap();
    hex_encode(&b)
}

fn affine_g2_hex(p: &G2Affine) -> String {
    let mut b = Vec::with_capacity(96);
    p.serialize_compressed(&mut b).unwrap();
    hex_encode(&b)
}

fn g1_from_hex(s: &str) -> G1Affine {
    assert_canonical_lower_hex(s, 48, "compressed G1 point");
    let b = hex_decode(s);
    let mut cursor = b.as_slice();
    let p = G1Affine::deserialize_compressed(&mut cursor).expect("g1");
    assert!(cursor.is_empty(), "trailing bytes after G1 point");
    assert!(p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve());
    p
}

fn g2_from_hex(s: &str) -> G2Affine {
    assert_canonical_lower_hex(s, 96, "compressed G2 point");
    let b = hex_decode(s);
    let mut cursor = b.as_slice();
    let p = G2Affine::deserialize_compressed(&mut cursor).expect("g2");
    assert!(cursor.is_empty(), "trailing bytes after G2 point");
    assert!(p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve());
    p
}

fn fr_hex(f: &Fr) -> String {
    let mut b = f.into_bigint().to_bytes_be();
    if b.len() < 32 {
        let mut p = vec![0u8; 32 - b.len()];
        p.extend_from_slice(&b);
        b = p;
    }
    hex_encode(&b)
}

fn fr_from_hex(s: &str) -> Fr {
    assert_canonical_lower_hex(s, 32, "Fr scalar");
    let b = hex_decode(s);
    let f = Fr::from_be_bytes_mod_order(&b);
    let mut canon = [0u8; 32];
    let raw = f.into_bigint().to_bytes_be();
    canon[32 - raw.len()..].copy_from_slice(&raw);
    assert_eq!(canon.as_slice(), b.as_slice(), "non-canonical Fr in transcript");
    f
}

#[allow(clippy::too_many_arguments)]
fn schnorr_challenge(
    step_kind: &str,
    step_name: &str,
    prev_sha256: &str,
    next_sha256: &str,
    prev_delta_g1: &G1Affine,
    new_delta_g1: &G1Affine,
    pub_delta_g1: &G1Affine,
    r_g1: &G1Affine,
) -> Fr {
    let mut h = Sha256::new();
    h.update(b"audren/pq1/ceremony/phase2/schnorr_v2");
    h.update((step_kind.len() as u32).to_le_bytes());
    h.update(step_kind.as_bytes());
    h.update((step_name.len() as u32).to_le_bytes());
    h.update(step_name.as_bytes());
    h.update(prev_sha256.as_bytes());
    h.update(next_sha256.as_bytes());
    h.update(affine_g1_hex(prev_delta_g1).as_bytes());
    h.update(affine_g1_hex(new_delta_g1).as_bytes());
    h.update(affine_g1_hex(pub_delta_g1).as_bytes());
    h.update(affine_g1_hex(r_g1).as_bytes());
    Fr::from_be_bytes_mod_order(&h.finalize())
}

fn derive_rlc_scalars(
    domain_tag: &[u8],
    prev_sha256: &str,
    next_sha256: &str,
    len: usize,
) -> Vec<Fr> {
    let mut seed_h = Sha256::new();
    seed_h.update(domain_tag);
    seed_h.update(prev_sha256.as_bytes());
    seed_h.update(next_sha256.as_bytes());
    let base = Fr::from_be_bytes_mod_order(&seed_h.finalize());
    let mut out = Vec::with_capacity(len);
    let mut cur = Fr::one();
    for _ in 0..len {
        out.push(cur);
        cur *= base;
    }
    out
}

/// Apply a **secret** contributor `delta` using branchless point arithmetic and Fermat inversion.
fn apply_delta_secret(pk: &mut ProvingKey<Bls12_381>, delta: &Fr) {
    assert!(!delta.is_zero(), "delta must be non-zero");
    let mut delta_inv = fr_inv_fermat(delta);

    pk.delta_g1 = g1_to_affine_fermat(g1_mul_secret_no_heap(pk.delta_g1, delta));
    pk.vk.delta_g2 = g2_to_affine_fermat(g2_mul_secret_no_heap(pk.vk.delta_g2, delta));

    let l_proj: Vec<G1Projective> = pk
        .l_query
        .iter()
        .map(|&p| g1_mul_secret_no_heap(p, &delta_inv))
        .collect();
    pk.l_query = g1_normalize_batch_fermat(&l_proj);

    let h_proj: Vec<G1Projective> = pk
        .h_query
        .iter()
        .map(|&p| g1_mul_secret_no_heap(p, &delta_inv))
        .collect();
    pk.h_query = g1_normalize_batch_fermat(&h_proj);

    zeroize_fr(&mut delta_inv);
}

/// Apply a **public** deterministic beacon `delta` (or its inverse during verification).
/// Mathematically identical to `apply_delta_secret` without secret-protection overhead.
fn apply_delta_public(pk: &mut ProvingKey<Bls12_381>, delta: &Fr) {
    assert!(!delta.is_zero(), "delta must be non-zero");
    let delta_inv = delta.inverse().expect("public delta invertible");

    pk.delta_g1 = (pk.delta_g1.into_group() * *delta).into_affine();
    pk.vk.delta_g2 = (pk.vk.delta_g2.into_group() * *delta).into_affine();

    let l_proj: Vec<G1Projective> = pk
        .l_query
        .iter()
        .map(|&p| p.into_group() * delta_inv)
        .collect();
    pk.l_query = G1Projective::normalize_batch(&l_proj);

    let h_proj: Vec<G1Projective> = pk
        .h_query
        .iter()
        .map(|&p| p.into_group() * delta_inv)
        .collect();
    pk.h_query = G1Projective::normalize_batch(&h_proj);
}

fn derive_beacon_delta(
    prev_sha256: &str,
    drand_round: u64,
    drand_randomness_hex: &str,
    solana_slot: u64,
    solana_blockhash_b58: &str,
) -> Fr {
    let norm_rand = drand_randomness_hex.trim().to_ascii_lowercase();
    let rand_bytes = hex_decode(&norm_rand);
    assert_eq!(rand_bytes.len(), 32, "drand_randomness must be 32 raw bytes");
    let bh_bytes = decode_solana_blockhash_32(solana_blockhash_b58);

    let mut h = Sha256::new();
    h.update(b"audren/pq1/ceremony/phase2/beacon_v2");
    h.update(prev_sha256.as_bytes());
    h.update(drand_round.to_le_bytes());
    h.update(&rand_bytes);
    h.update(solana_slot.to_le_bytes());
    h.update(bh_bytes);
    let mut state: [u8; 32] = h.finalize().into();
    for _ in 0..BEACON_SHA256_ITERATIONS {
        state = Sha256::digest(state).into();
    }
    let mut d = Fr::from_be_bytes_mod_order(&state);
    if d.is_zero() || d.is_one() {
        d = Fr::from(2u64);
    }
    d
}

fn verify_phase1_and_rlc(
    prev: &ProvingKey<Bls12_381>,
    prev_sha: &str,
    next: &ProvingKey<Bls12_381>,
    next_sha: &str,
) {
    assert_eq!(prev.vk.alpha_g1, next.vk.alpha_g1, "alpha_g1 mutated!");
    assert_eq!(prev.vk.beta_g2, next.vk.beta_g2, "beta_g2 mutated!");
    assert_eq!(prev.vk.gamma_g2, next.vk.gamma_g2, "gamma_g2 mutated!");
    assert_eq!(prev.vk.gamma_abc_g1, next.vk.gamma_abc_g1, "gamma_abc_g1 mutated!");
    assert_eq!(prev.beta_g1, next.beta_g1, "beta_g1 mutated!");
    assert_eq!(prev.a_query, next.a_query, "a_query mutated!");
    assert_eq!(prev.b_g1_query, next.b_g1_query, "b_g1_query mutated!");
    assert_eq!(prev.b_g2_query, next.b_g2_query, "b_g2_query mutated!");
    assert_eq!(prev.l_query.len(), next.l_query.len(), "l_query length mutated!");
    assert_eq!(prev.h_query.len(), next.h_query.len(), "h_query length mutated!");

    let l_coeffs = derive_rlc_scalars(
        b"audren/pq1/ceremony/rlc_l",
        prev_sha,
        next_sha,
        prev.l_query.len(),
    );
    let mut l_prev_acc = G1Projective::zero();
    let mut l_next_acc = G1Projective::zero();
    for ((prev_pt, next_pt), &c) in prev
        .l_query
        .iter()
        .zip(next.l_query.iter())
        .zip(l_coeffs.iter())
    {
        l_prev_acc += prev_pt.into_group() * c;
        l_next_acc += next_pt.into_group() * c;
    }
    assert_eq!(
        Bls12_381::pairing(l_next_acc.into_affine(), next.vk.delta_g2),
        Bls12_381::pairing(l_prev_acc.into_affine(), prev.vk.delta_g2),
        "l_query inverse-delta scaling pairing check FAILED!"
    );

    let h_coeffs = derive_rlc_scalars(
        b"audren/pq1/ceremony/rlc_h",
        prev_sha,
        next_sha,
        prev.h_query.len(),
    );
    let mut h_prev_acc = G1Projective::zero();
    let mut h_next_acc = G1Projective::zero();
    for ((prev_pt, next_pt), &c) in prev
        .h_query
        .iter()
        .zip(next.h_query.iter())
        .zip(h_coeffs.iter())
    {
        h_prev_acc += prev_pt.into_group() * c;
        h_next_acc += next_pt.into_group() * c;
    }
    assert_eq!(
        Bls12_381::pairing(h_next_acc.into_affine(), next.vk.delta_g2),
        Bls12_381::pairing(h_prev_acc.into_affine(), prev.vk.delta_g2),
        "h_query inverse-delta scaling pairing check FAILED!"
    );
}

#[allow(clippy::too_many_arguments)]
fn verify_delta_step(
    step_kind: &str,
    step_name: &str,
    prev_sha: &str,
    next_sha: &str,
    prev_delta_g1: G1Affine,
    prev_delta_g2: G2Affine,
    next_delta_g1: G1Affine,
    next_delta_g2: G2Affine,
    pub_delta_g1: G1Affine,
    pub_delta_g2: G2Affine,
    pok_r_g1: G1Affine,
    pok_s: Fr,
) {
    assert!(!pub_delta_g1.is_zero() && !pub_delta_g2.is_zero(), "zero delta contribution!");
    assert!(!next_delta_g1.is_zero() && !next_delta_g2.is_zero(), "zero resulting delta!");
    assert!(!pok_r_g1.is_zero(), "degenerate identity Schnorr nonce R rejected!");
    assert!(!pok_s.is_zero(), "degenerate zero Schnorr response s rejected!");
    assert_ne!(prev_delta_g1, next_delta_g1, "identity contribution (delta=1) rejected!");

    let g1 = G1Affine::generator();
    let g2 = G2Affine::generator();
    let e = schnorr_challenge(
        step_kind,
        step_name,
        prev_sha,
        next_sha,
        &prev_delta_g1,
        &next_delta_g1,
        &pub_delta_g1,
        &pok_r_g1,
    );
    let lhs = (g1.into_group() * pok_s).into_affine();
    let rhs = (pok_r_g1.into_group() + pub_delta_g1.into_group() * e).into_affine();
    assert_eq!(lhs, rhs, "Schnorr PoK verification FAILED!");

    assert_eq!(
        Bls12_381::pairing(pub_delta_g1, g2),
        Bls12_381::pairing(g1, pub_delta_g2),
        "pub_delta G1/G2 pairing mismatch!"
    );
    assert_eq!(
        Bls12_381::pairing(next_delta_g1, g2),
        Bls12_381::pairing(prev_delta_g1, pub_delta_g2),
        "delta_g1 transition pairing mismatch!"
    );
    assert_eq!(
        Bls12_381::pairing(g1, next_delta_g2),
        Bls12_381::pairing(pub_delta_g1, prev_delta_g2),
        "delta_g2 transition pairing mismatch!"
    );
}

#[allow(clippy::too_many_arguments)]
fn verify_transition(
    step_kind: &str,
    step_name: &str,
    prev: &ProvingKey<Bls12_381>,
    prev_sha: &str,
    next: &ProvingKey<Bls12_381>,
    next_sha: &str,
    pub_delta_g1: G1Affine,
    pub_delta_g2: G2Affine,
    pok_r_g1: G1Affine,
    pok_s: Fr,
) {
    verify_delta_step(
        step_kind,
        step_name,
        prev_sha,
        next_sha,
        prev.delta_g1,
        prev.vk.delta_g2,
        next.delta_g1,
        next.vk.delta_g2,
        pub_delta_g1,
        pub_delta_g2,
        pok_r_g1,
        pok_s,
    );
    verify_phase1_and_rlc(prev, prev_sha, next, next_sha);
}

fn sanity_circuit() -> JoinSplitRedundantForestCircuit {
    let spend_sk = Fr::from(123_456u64);
    let spend_pk = derive_spend_pk(spend_sk);
    let _nk = derive_nullifier_key(spend_sk);
    let tweak = Fr::from(777u64);
    let blinding = Fr::from(888u64);
    let asset_id = Fr::from(0x55aa_1234u64);
    let amount = 1_000_000_000u64;
    let stealth = derive_stealth_owner(spend_pk, tweak);
    let user_pre = compute_deposit_user_pre(stealth, blinding);
    let b0 = compute_deposit_bundle(user_pre, asset_id, amount, 0);

    let mut forest = RedundantForest::new();
    forest.append(b0).unwrap();
    let path0 = forest.witness(0).unwrap();

    let in0 = JoinSplitInputWitness {
        spend_sk,
        tweak,
        asset_id,
        amount,
        blinding,
        is_dummy: false,
        bundle_kind: 0,
        slot_in_bundle: 0,
        bundle_index: 0,
        sib_a: Fr::zero(),
        sib_b: Fr::zero(),
        sib_c: Fr::zero(),
        producer_nf0: Fr::zero(),
        exec_other_out_amount: 0,
        exec_other_rfd_amount: 0,
        merkle_path: path0,
    };
    let in1 = JoinSplitInputWitness::dummy(spend_sk, asset_id, Fr::from(999u64));

    JoinSplitRedundantForestCircuit {
        peaks: forest.peaks.to_vec(),
        tx_asset_id: asset_id,
        public_asset_id: asset_id,
        public_amount_out: amount,
        relayer_fee_amount: 0,
        ctx_hash: Fr::from(42_4242u64),
        omit_nf1: true,
        exec_params: None,
        canary_flag: Fr::zero(),
        inputs: [in0, in1],
        outputs: [
            JoinSplitOutputWitness::inactive(asset_id),
            JoinSplitOutputWitness::inactive(asset_id),
            JoinSplitOutputWitness::inactive(asset_id),
        ],
    }
}

fn sanity_prove_and_verify(pk: &ProvingKey<Bls12_381>, allow_initial_delta_one: bool) {
    if !allow_initial_delta_one {
        validate_joinsplit_pk(pk).expect("validate_joinsplit_pk");
    }
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    if seed == [0u8; 32] {
        seed[0] = 1;
    }
    let circuit = sanity_circuit();
    let pub_inputs = circuit.full_public_inputs();
    let proof = if allow_initial_delta_one {
        let mut rng = ChaCha20Rng::from_seed(seed);
        Groth16::<Bls12_381>::prove(pk, circuit.clone(), &mut rng).expect("initial prove")
    } else {
        try_prove_joinsplit(pk, circuit.clone(), seed).expect("try_prove_joinsplit")
    };
    assert!(
        verify_joinsplit_offchain(&pk.vk, &proof, &pub_inputs),
        "BLS12-381 Groth16 sanity verification FAILED!"
    );

    let pk_bytes = serialize_pk(pk);
    let pk_rt = if allow_initial_delta_one {
        deserialize_pk_raw(&pk_bytes)
    } else {
        deserialize_pk(&pk_bytes)
    };
    let proof_rt = if allow_initial_delta_one {
        let mut rng = ChaCha20Rng::from_seed(seed);
        Groth16::<Bls12_381>::prove(&pk_rt, circuit, &mut rng).expect("roundtrip initial prove")
    } else {
        try_prove_joinsplit(&pk_rt, circuit, seed).expect("roundtrip prove")
    };
    assert!(verify_joinsplit_offchain(&pk_rt.vk, &proof_rt, &pub_inputs));
    let wire192 = proof_to_solana_compressed_192(&proof_rt);
    assert_eq!(wire192.len(), 192);
}

fn verify_beacon_step(
    step: &StepAttestation,
    prev_sha: &str,
    pub_g1: G1Affine,
    pub_g2: G2Affine,
    pok_r: G1Affine,
) -> Fr {
    let chain_hash = step
        .drand_chain_hash
        .as_deref()
        .expect("beacon missing drand_chain_hash");
    assert_eq!(chain_hash, DRAND_QUICKNET_CHAIN_HASH, "unexpected drand_chain_hash");
    let delay = step
        .sha256_delay_iterations
        .expect("beacon missing sha256_delay_iterations");
    assert_eq!(delay, BEACON_SHA256_ITERATIONS, "unexpected beacon delay iterations");
    let dr = step.drand_round.expect("beacon missing drand_round");
    let sig_hex = step
        .drand_signature
        .as_deref()
        .expect("beacon missing drand_signature");
    let drand_rand = step
        .drand_randomness
        .as_deref()
        .expect("beacon missing drand_randomness");
    verify_drand_quicknet_signature(dr, sig_hex, drand_rand);

    let slot = step
        .solana_mainnet_slot
        .expect("beacon missing solana_mainnet_slot");
    let bh = step
        .solana_mainnet_blockhash
        .as_deref()
        .expect("beacon missing solana_mainnet_blockhash");
    let _ = decode_solana_blockhash_32(bh);

    let exp_delta = derive_beacon_delta(prev_sha, dr, drand_rand, slot, bh);
    let g1 = G1Affine::generator();
    let g2 = G2Affine::generator();
    assert_eq!(
        (g1.into_group() * exp_delta).into_affine(),
        pub_g1,
        "beacon pub_delta_g1 does not match 2^20 SHA-256 drand+Solana derivation!"
    );
    assert_eq!(
        (g2.into_group() * exp_delta).into_affine(),
        pub_g2,
        "beacon pub_delta_g2 does not match 2^20 SHA-256 drand+Solana derivation!"
    );
    let exp_r_bytes = Sha256::digest(format!("audren/pq1/beacon/r/{prev_sha}/{dr}").as_bytes());
    let exp_r = Fr::from_be_bytes_mod_order(&exp_r_bytes);
    assert_eq!(
        (g1.into_group() * exp_r).into_affine(),
        pok_r,
        "beacon deterministic pok_r_g1 mismatch!"
    );
    exp_delta
}

const BEACON_ONLY_JSON_KEYS: [&str; 7] = [
    "drand_chain_hash",
    "drand_round",
    "drand_signature",
    "drand_randomness",
    "solana_mainnet_slot",
    "solana_mainnet_blockhash",
    "sha256_delay_iterations",
];

fn assert_raw_step_json_has_no_beacon_keys(raw_step: &serde_json::Value, label: &str) {
    let obj = raw_step
        .as_object()
        .unwrap_or_else(|| panic!("{label}: expected JSON object"));
    if obj.get("kind").and_then(|v| v.as_str()) == Some("contribution") {
        for key in BEACON_ONLY_JSON_KEYS {
            assert!(
                !obj.contains_key(key),
                "{label}: contribution step JSON must omit beacon key '{key}' (even as explicit null)"
            );
        }
    }
}

fn assert_contribution_has_no_beacon_fields(step: &StepAttestation, label: &str) {
    assert!(
        step.drand_chain_hash.is_none()
            && step.drand_round.is_none()
            && step.drand_signature.is_none()
            && step.drand_randomness.is_none()
            && step.solana_mainnet_slot.is_none()
            && step.solana_mainnet_blockhash.is_none()
            && step.sha256_delay_iterations.is_none(),
        "{label}: contribution step must not carry beacon metadata fields"
    );
}

fn verify_transcript(
    transcript_path: &str,
    pk_path: &str,
    upk_opt: Option<&str>,
    vk_rs_opt: Option<&str>,
    phase1_path: &str,
    expected_r1cs_sha256: Option<&str>,
) -> (ProvingKey<Bls12_381>, String, CeremonyTranscript) {
    let raw_bytes = read_bounded_file(Path::new(transcript_path), MAX_JSON_FILE_BYTES, "transcript");
    let raw_json = String::from_utf8(raw_bytes)
        .unwrap_or_else(|e| panic!("transcript {transcript_path} is not valid UTF-8: {e}"));
    let raw_val: serde_json::Value = serde_json::from_str(&raw_json)
        .unwrap_or_else(|e| panic!("transcript JSON parse failed: {e}"));
    if let Some(raw_steps) = raw_val
        .get("phase2")
        .and_then(|p| p.get("steps"))
        .and_then(|s| s.as_array())
    {
        for (idx, raw_step) in raw_steps.iter().enumerate() {
            assert_raw_step_json_has_no_beacon_keys(raw_step, &format!("Step #{}", idx + 1));
        }
    }
    let t: CeremonyTranscript = serde_json::from_str(&raw_json)
        .unwrap_or_else(|e| panic!("strict transcript JSON parse failed: {e}"));

    assert_eq!(t.schema, "audren-ceremony/v2", "unexpected transcript schema");
    assert_eq!(t.protocol_version, 2, "unexpected transcript protocol_version");
    assert_eq!(t.provenance, CANONICAL_VK_PROVENANCE_V2, "unexpected provenance string");
    assert_eq!(t.circuit.name, CANONICAL_CIRCUIT_NAME, "unexpected transcript circuit.name");
    assert_eq!(t.circuit.curve, "BLS12-381", "transcript curve must be BLS12-381");
    assert_eq!(t.circuit.constraints, EXPECTED_CONSTRAINTS);
    assert_eq!(t.circuit.witnesses, EXPECTED_WITNESSES);
    assert_eq!(t.circuit.instance_variables, EXPECTED_INSTANCE);
    assert_eq!(t.circuit.domain_size, EXPECTED_DOMAIN_SIZE);
    assert_canonical_sha256_hex(&t.circuit.r1cs_sha256, "circuit.r1cs_sha256");
    if let Some(exp_r1cs) = expected_r1cs_sha256 {
        assert_canonical_sha256_hex(exp_r1cs, "--expected-r1cs-sha256");
        assert_eq!(t.circuit.r1cs_sha256, exp_r1cs, "transcript r1cs_sha256 != --expected-r1cs-sha256");
    }
    assert_eq!(t.phase1.name, CANONICAL_PHASE1_NAME, "unexpected transcript phase1.name");
    assert_eq!(t.phase1.source_url, CANONICAL_PHASE1_URL, "unexpected transcript phase1.source_url");
    assert_eq!(t.phase1.bytes, EXPECTED_PHASE1_BYTES, "unexpected transcript phase1.bytes");
    assert_canonical_sha256_hex(&t.phase1.sha256, "phase1.sha256");
    assert_canonical_lower_hex(&t.phase1.blake2b_512, 64, "phase1.blake2b_512");
    assert_canonical_sha256_hex(&t.phase2.initial_pk_sha256, "phase2.initial_pk_sha256");
    assert!(!t.phase2.steps.is_empty(), "transcript has zero Phase-2 steps");

    let pk_bytes = read_bounded_file(
        Path::new(pk_path),
        audren_circuits::EXPECTED_COMPRESSED_PK_BYTES,
        "proving key",
    );
    let final_pk_sha = sha256_hex(&pk_bytes);
    assert_eq!(pk_bytes.len(), t.final_artifacts.proving_key_bytes, "PK byte length mismatch");
    assert_eq!(final_pk_sha, t.final_artifacts.proving_key_sha256, "PK SHA-256 mismatch");
    let final_pk = deserialize_pk(&pk_bytes);
    println!(
        "1. Loaded & curve-validated final BLS12-381 PK: {pk_path} ({} bytes, SHA-256: {final_pk_sha})",
        pk_bytes.len()
    );

    let expected_upk = serialize_pk_uncompressed(&final_pk);
    assert_eq!(
        expected_upk.len(),
        t.final_artifacts.proving_key_uncompressed_bytes,
        "transcript proving_key_uncompressed_bytes mismatch"
    );
    assert_eq!(
        sha256_hex(&expected_upk),
        t.final_artifacts.proving_key_uncompressed_sha256,
        "transcript proving_key_uncompressed_sha256 mismatch"
    );
    if let Some(upk_path) = upk_opt {
        let upk_bytes = read_bounded_file(
            Path::new(upk_path),
            audren_circuits::EXPECTED_UNCOMPRESSED_PK_BYTES,
            "uncompressed proving key",
        );
        assert_eq!(upk_bytes, expected_upk, "uncompressed PK file does not match compressed PK!");
        println!(
            "   OK: uncompressed PK ({upk_path}, {} bytes, SHA-256: {}) verified byte-for-byte.",
            upk_bytes.len(),
            t.final_artifacts.proving_key_uncompressed_sha256
        );
    }

    let mut cur_sha = t.phase2.initial_pk_sha256.clone();
    let mut cur_delta_g1 = G1Affine::generator();
    let mut cur_delta_g2 = G2Affine::generator();
    let mut contribution_count = 0usize;
    let mut beacon_count = 0usize;

    println!(
        "2. Verifying {} Phase-2 transcript steps (Schnorr PoKs + BLS12-381 pairings + Quicknet BLS beacon)...",
        t.phase2.steps.len()
    );
    for (idx, step) in t.phase2.steps.iter().enumerate() {
        let is_last = idx + 1 == t.phase2.steps.len();
        assert_canonical_sha256_hex(&step.prev_pk_sha256, "step.prev_pk_sha256");
        assert_canonical_sha256_hex(&step.next_pk_sha256, "step.next_pk_sha256");
        assert_eq!(
            step.prev_pk_sha256,
            cur_sha,
            "Step #{} prev_pk_sha256 chain break",
            idx + 1
        );
        let pub_g1 = g1_from_hex(&step.pub_delta_g1);
        let pub_g2 = g2_from_hex(&step.pub_delta_g2);
        let pok_r = g1_from_hex(&step.pok_r_g1);
        let pok_s = fr_from_hex(&step.pok_s);
        let new_g1 = g1_from_hex(&step.new_delta_g1);
        let new_g2 = g2_from_hex(&step.new_delta_g2);

        verify_delta_step(
            &step.kind,
            &step.name,
            &cur_sha,
            &step.next_pk_sha256,
            cur_delta_g1,
            cur_delta_g2,
            new_g1,
            new_g2,
            pub_g1,
            pub_g2,
            pok_r,
            pok_s,
        );

        match step.kind.as_str() {
            "contribution" => {
                assert!(
                    beacon_count == 0,
                    "no contribution step may appear after the final public beacon!"
                );
                assert_contribution_has_no_beacon_fields(step, &format!("Step #{}", idx + 1));
                contribution_count += 1;
            }
            "beacon" => {
                assert!(is_last, "public beacon step MUST be the final step in the transcript!");
                assert_eq!(step.name, CANONICAL_BEACON_NAME, "unexpected beacon step.name");
                beacon_count += 1;
                let exp_delta = verify_beacon_step(step, &cur_sha, pub_g1, pub_g2, pok_r);
                let inv_delta = exp_delta.inverse().expect("beacon delta invertible");
                let mut pre_beacon_pk = final_pk.clone();
                apply_delta_public(&mut pre_beacon_pk, &inv_delta);
                let recovered_pre_sha = sha256_hex(&serialize_pk(&pre_beacon_pk));
                assert_eq!(
                    recovered_pre_sha, cur_sha,
                    "inverting beacon delta on final PK did NOT recover committed pre-beacon PK SHA-256!"
                );
                println!("   OK: drand Quicknet BLS12-381 signature verified & inverted beacon -> exact pre-beacon PK ({recovered_pre_sha})");
            }
            other => panic!("unsupported transcript step kind: {other}"),
        }

        println!(
            "   Step #{} ({}: {}) Schnorr PoK + BLS12-381 pairings OK ({})",
            idx + 1,
            step.kind,
            step.name,
            step.next_pk_sha256
        );
        cur_sha = step.next_pk_sha256.clone();
        cur_delta_g1 = new_g1;
        cur_delta_g2 = new_g2;
    }

    assert!(
        contribution_count >= 1,
        "transcript must contain at least one private Phase-2 contribution"
    );
    assert_eq!(beacon_count, 1, "transcript must end with exactly one authenticated public beacon");
    assert_eq!(cur_sha, final_pk_sha, "transcript final step SHA-256 != final PK SHA-256");
    assert_eq!(final_pk.delta_g1, cur_delta_g1, "final PK delta_g1 mismatch");
    assert_eq!(final_pk.vk.delta_g2, cur_delta_g2, "final PK delta_g2 mismatch");

    println!(
        "3. Verifying Phase-1 Zcash phase1radix2m15 ({phase1_path}) (BLAKE2b-512 + SHA-256 + 32,768-point RLC + QAP)..."
    );
    let p1 = parse_and_verify_phase1(Path::new(phase1_path));
    assert_eq!(p1.sha256, t.phase1.sha256, "transcript phase1.sha256 mismatch");
    assert_eq!(p1.blake2b_512, t.phase1.blake2b_512, "transcript phase1.blake2b_512 mismatch");
    let (pk_0, r1cs_digest) = build_initial_phase2_pk(&p1);
    assert_eq!(r1cs_digest, t.circuit.r1cs_sha256, "R1CS matrix digest mismatch!");
    let pk_0_sha = sha256_hex(&serialize_pk(&pk_0));
    assert_eq!(
        pk_0_sha, t.phase2.initial_pk_sha256,
        "deterministic phase1radix2m15 + JoinSplitRedundantForestCircuit initial PK SHA-256 mismatch!"
    );
    println!(
        "   OK: deterministic Phase-1 -> Phase-2 initial PK matches transcript ({pk_0_sha}, R1CS: {r1cs_digest})"
    );
    verify_phase1_and_rlc(&pk_0, &t.phase2.initial_pk_sha256, &final_pk, &final_pk_sha);
    println!(
        "   OK: ALL Phase-1 elements invariant + Fiat-Shamir RLC pairings verified over all {} l_query & {} h_query points.",
        final_pk.l_query.len(),
        final_pk.h_query.len()
    );

    println!("4. Running live BLS12-381 Groth16 prove+verify against final ceremony PK...");
    sanity_prove_and_verify(&final_pk, false);
    println!("   OK: live BLS12-381 Groth16 prove + off-chain verify + 192 B wire export passed.");

    let expected_vk_rs = render_vk_generated_rs(
        &final_pk.vk,
        &final_pk_sha,
        CANONICAL_VK_PROVENANCE_V2,
        true,
    );
    let expected_vk_sha = sha256_hex(expected_vk_rs.as_bytes());
    assert_eq!(
        expected_vk_sha, t.final_artifacts.vk_generated_rs_sha256,
        "transcript vk_generated_rs_sha256 disagrees with deterministically rendered VerifyingKey!"
    );
    if let Some(vk_rs_path) = vk_rs_opt {
        let vk_bytes = read_bounded_file(Path::new(vk_rs_path), MAX_JSON_FILE_BYTES, "vk_generated.rs");
        let vk_rs = String::from_utf8(vk_bytes)
            .unwrap_or_else(|e| panic!("{vk_rs_path} is not valid UTF-8: {e}"));
        assert_eq!(
            vk_rs, expected_vk_rs,
            "{vk_rs_path} does NOT match deterministic ceremony VerifyingKey byte-for-byte!"
        );
        println!(
            "5. Verified {vk_rs_path} SHA-256 ({expected_vk_sha}) & VK_IS_CEREMONY_FROZEN = true byte-for-byte."
        );
    }

    println!("\nCEREMONY FULL PHASE-1 + PHASE-2 VERIFICATION PASSED 100% (final PK SHA-256: {final_pk_sha})");
    (final_pk, final_pk_sha, t)
}

fn validate_cli_flags(args: &[String], allowed_flags: &[&str]) {
    let mut seen: Vec<&str> = Vec::new();
    let mut i = 2usize;
    while i < args.len() {
        let flag = args[i].as_str();
        assert!(
            flag.starts_with("--") && !flag.contains('='),
            "unexpected or malformed CLI argument '{flag}' (pass `--flag value`, never `--flag=value`)"
        );
        assert!(
            allowed_flags.contains(&flag),
            "unsupported CLI flag '{flag}' for subcommand '{}'",
            args.get(1).map(String::as_str).unwrap_or("")
        );
        assert!(!seen.contains(&flag), "duplicate CLI flag '{flag}'");
        seen.push(flag);
        let val = args
            .get(i + 1)
            .unwrap_or_else(|| panic!("missing value for CLI flag {flag}"));
        assert!(
            !val.is_empty() && !val.starts_with('-'),
            "missing or flag-like value '{val}' for CLI flag {flag}"
        );
        i += 2;
    }
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().skip(2).any(|a| a == flag)
}

fn get_opt_arg(args: &[String], flag: &str) -> Option<String> {
    let mut found: Option<String> = None;
    let mut i = 2usize;
    while i < args.len() {
        if args[i] == flag {
            assert!(found.is_none(), "duplicate CLI flag {flag}");
            let val = args
                .get(i + 1)
                .unwrap_or_else(|| panic!("missing value for CLI flag {flag}"));
            assert!(
                !val.is_empty() && !val.starts_with('-'),
                "missing or flag-like value '{val}' for CLI flag {flag}"
            );
            found = Some(val.clone());
            i += 2;
        } else {
            i += 1;
        }
    }
    found
}

fn get_arg(args: &[String], flag: &str) -> String {
    get_opt_arg(args, flag).unwrap_or_else(|| panic!("missing required argument {flag}"))
}

fn verify_intermediate_chain(
    p1_path: &str,
    init_path: &str,
    steps_arg: &str,
    require_terminal_beacon: bool,
    forbid_beacon: bool,
    expected_r1cs_sha256: Option<&str>,
) -> (ParsedPhase1, String, String, ProvingKey<Bls12_381>, String, Vec<StepAttestation>) {
    println!("1. Verifying Zcash phase1radix2m15 ({p1_path})...");
    let p1 = parse_and_verify_phase1(Path::new(p1_path));
    let (expected_init, r1cs_digest) = build_initial_phase2_pk(&p1);
    if let Some(exp_r1cs) = expected_r1cs_sha256 {
        assert_canonical_sha256_hex(exp_r1cs, "--expected-r1cs-sha256");
        assert_eq!(r1cs_digest, exp_r1cs, "synthesized R1CS digest != --expected-r1cs-sha256");
    }
    let expected_init_bytes = serialize_pk(&expected_init);
    let actual_init_bytes = read_bounded_file(
        Path::new(init_path),
        audren_circuits::EXPECTED_COMPRESSED_PK_BYTES,
        "initial pk",
    );
    let init_sha = sha256_hex(&actual_init_bytes);
    assert_eq!(
        sha256_hex(&expected_init_bytes),
        init_sha,
        "initial phase2_0000.pk does NOT match deterministic phase1radix2m15 + R1CS derivation!"
    );
    println!("   OK: initial phase2_0000.pk matches phase1radix2m15 + frozen circuit byte-for-byte (R1CS: {r1cs_digest}).");

    let pairs: Vec<(&str, &str)> = if steps_arg.trim().is_empty() {
        Vec::new()
    } else {
        steps_arg
            .split(',')
            .map(|pair| pair.split_once(':').expect("step format pk:att.json"))
            .collect()
    };
    if require_terminal_beacon {
        assert!(!pairs.is_empty(), "zero ceremony steps supplied");
    }

    let mut cur_pk = expected_init;
    let mut cur_sha = init_sha.clone();
    let mut parsed_steps = Vec::with_capacity(pairs.len());
    let mut contribution_count = 0usize;
    let mut beacon_count = 0usize;

    for (idx, &(pk_p, att_p)) in pairs.iter().enumerate() {
        let is_last = idx + 1 == pairs.len();
        let att_bytes = read_bounded_file(Path::new(att_p), MAX_JSON_FILE_BYTES, "step attestation");
        let raw_step_val: serde_json::Value =
            serde_json::from_slice(&att_bytes).expect("StepAttestation JSON parse");
        assert_raw_step_json_has_no_beacon_keys(&raw_step_val, &format!("Step #{}", idx + 1));
        let step: StepAttestation =
            serde_json::from_slice(&att_bytes).expect("strict StepAttestation JSON parse");
        assert_canonical_sha256_hex(&step.prev_pk_sha256, "step.prev_pk_sha256");
        assert_canonical_sha256_hex(&step.next_pk_sha256, "step.next_pk_sha256");
        let next_bytes = read_bounded_file(
            Path::new(pk_p),
            audren_circuits::EXPECTED_COMPRESSED_PK_BYTES,
            "step pk",
        );
        let next_sha = sha256_hex(&next_bytes);
        let next_pk = deserialize_pk(&next_bytes);

        assert_eq!(step.prev_pk_sha256, cur_sha);
        assert_eq!(step.next_pk_sha256, next_sha);

        let pub_g1 = g1_from_hex(&step.pub_delta_g1);
        let pub_g2 = g2_from_hex(&step.pub_delta_g2);
        let pok_r = g1_from_hex(&step.pok_r_g1);
        let pok_s = fr_from_hex(&step.pok_s);
        let new_g1 = g1_from_hex(&step.new_delta_g1);
        let new_g2 = g2_from_hex(&step.new_delta_g2);
        assert_eq!(next_pk.delta_g1, new_g1);
        assert_eq!(next_pk.vk.delta_g2, new_g2);

        verify_transition(
            &step.kind,
            &step.name,
            &cur_pk,
            &cur_sha,
            &next_pk,
            &next_sha,
            pub_g1,
            pub_g2,
            pok_r,
            pok_s,
        );

        match step.kind.as_str() {
            "contribution" => {
                assert!(beacon_count == 0, "no contribution may follow the public beacon");
                assert_contribution_has_no_beacon_fields(&step, &format!("Step #{}", idx + 1));
                contribution_count += 1;
            }
            "beacon" => {
                assert!(
                    !forbid_beacon,
                    "verify-prefix requires an appendable contribution chain without a terminal beacon!"
                );
                assert!(is_last, "public beacon MUST be the final step");
                assert_eq!(step.name, CANONICAL_BEACON_NAME, "unexpected beacon step.name");
                beacon_count += 1;
                let exp_delta = verify_beacon_step(&step, &cur_sha, pub_g1, pub_g2, pok_r);
                let mut exp_next = cur_pk.clone();
                apply_delta_public(&mut exp_next, &exp_delta);
                assert_eq!(
                    sha256_hex(&serialize_pk(&exp_next)),
                    next_sha,
                    "beacon deterministic transition mismatch!"
                );
            }
            other => panic!("unsupported step kind: {other}"),
        }
        println!("   Step #{} ({}: {}) pairing-verified OK ({next_sha})", idx + 1, step.kind, step.name);
        parsed_steps.push(step);
        cur_pk = next_pk;
        cur_sha = next_sha;
    }

    if require_terminal_beacon {
        assert!(contribution_count >= 1, "at least one private contribution step is required");
        assert_eq!(beacon_count, 1, "exactly one final authenticated beacon step is required");
    }
    sanity_prove_and_verify(&cur_pk, pairs.is_empty());
    (p1, r1cs_digest, init_sha, cur_pk, cur_sha, parsed_steps)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("");
    match cmd {
        "init" => {
            validate_cli_flags(&args, &["--phase1", "--out", "--expected-r1cs-sha256"]);
            let p1_path = get_arg(&args, "--phase1");
            let out_path = get_arg(&args, "--out");
            let expected_r1cs = get_opt_arg(&args, "--expected-r1cs-sha256");
            assert_paths_distinct(&[("--phase1", &p1_path), ("--out", &out_path)]);
            println!("Parsing & pairing-verifying Zcash Powers of Tau ({p1_path})...");
            let p1 = parse_and_verify_phase1(Path::new(&p1_path));
            println!("  phase1radix2m15 BLAKE2b-512 verified: {}", p1.blake2b_512);
            println!("  phase1radix2m15 SHA-256 verified:     {}", p1.sha256);
            println!(
                "  Building initial Phase-2 ProvingKey for frozen JoinSplitRedundantForestCircuit ({EXPECTED_CONSTRAINTS} R1CS, N={EXPECTED_DOMAIN_SIZE})..."
            );
            let (pk, r1cs_digest) = build_initial_phase2_pk(&p1);
            if let Some(exp) = expected_r1cs.as_deref() {
                assert_canonical_sha256_hex(exp, "--expected-r1cs-sha256");
                assert_eq!(r1cs_digest, exp, "synthesized R1CS digest != --expected-r1cs-sha256");
            }
            println!("  R1CS matrix SHA-256 digest: {r1cs_digest}");
            println!("  Running BLS12-381 Groth16 prove+verify sanity check on initial Phase-2 parameters...");
            sanity_prove_and_verify(&pk, true);
            let bytes = serialize_pk(&pk);
            let sha = sha256_hex(&bytes);
            if let Some(parent) = Path::new(&out_path).parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&out_path, &bytes).unwrap();
            println!(
                "Wrote initial Phase-2 PK: {out_path} ({} bytes, SHA-256: {sha})",
                bytes.len()
            );
        }
        "verify-prefix" => {
            validate_cli_flags(
                &args,
                &["--phase1", "--initial", "--steps", "--expected-r1cs-sha256"],
            );
            let p1_path = get_arg(&args, "--phase1");
            let init_path = get_arg(&args, "--initial");
            let steps_arg = get_opt_arg(&args, "--steps").unwrap_or_default();
            let expected_r1cs = get_opt_arg(&args, "--expected-r1cs-sha256");
            let (_p1, r1cs_digest, _init_sha, _cur_pk, cur_sha, steps) = verify_intermediate_chain(
                &p1_path,
                &init_path,
                &steps_arg,
                false,
                true,
                expected_r1cs.as_deref(),
            );
            println!(
                "\nCEREMONY PREFIX VERIFICATION PASSED 100% (appendable chain, {} contribution(s), R1CS: {r1cs_digest}, current PK SHA-256: {cur_sha})",
                steps.len()
            );
        }
        "contribute" => {
            assert!(
                !args.iter().skip(2).any(|a| a == "--entropy" || a.starts_with("--entropy=")),
                "--entropy on argv leaks secret entropy via process lists; pass --entropy-file <path> instead"
            );
            validate_cli_flags(
                &args,
                &[
                    "--in",
                    "--out",
                    "--attestation",
                    "--name",
                    "--entropy-file",
                    "--expected-prev-sha256",
                ],
            );
            let in_path = get_arg(&args, "--in");
            let out_path = get_arg(&args, "--out");
            let att_path = get_arg(&args, "--attestation");
            let expected_prev_sha = get_opt_arg(&args, "--expected-prev-sha256");
            let name = get_opt_arg(&args, "--name").unwrap_or_else(|| "contributor".into());
            let entropy_file_opt = get_opt_arg(&args, "--entropy-file");
            let mut distinct_paths: Vec<(&str, &str)> = vec![
                ("--in", &in_path),
                ("--out", &out_path),
                ("--attestation", &att_path),
            ];
            if let Some(ref ef) = entropy_file_opt {
                distinct_paths.push(("--entropy-file", ef));
            }
            assert_paths_distinct(&distinct_paths);
            assert!(
                !Path::new(&out_path).exists(),
                "refusing to overwrite existing --out path '{out_path}'"
            );
            assert!(
                !Path::new(&att_path).exists(),
                "refusing to overwrite existing --attestation path '{att_path}'"
            );
            let mut extra_bytes = if let Some(ref ef) = entropy_file_opt {
                read_bounded_file(Path::new(ef), MAX_ENTROPY_FILE_BYTES, "--entropy-file")
            } else {
                Vec::new()
            };

            let prev_bytes = read_bounded_file(
                Path::new(&in_path),
                audren_circuits::EXPECTED_COMPRESSED_PK_BYTES,
                "prev pk",
            );
            let prev_sha = sha256_hex(&prev_bytes);
            if let Some(exp_prev) = expected_prev_sha.as_deref() {
                assert_canonical_sha256_hex(exp_prev, "--expected-prev-sha256");
                assert_eq!(
                    prev_sha, exp_prev,
                    "--in PK SHA-256 ({prev_sha}) != --expected-prev-sha256 ({exp_prev})!"
                );
            }
            let prev_pk = deserialize_pk_raw(&prev_bytes);

            let mut os_rand = [0u8; 64];
            rand::rngs::OsRng.fill_bytes(&mut os_rand);
            let now_ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            let mut h = Sha512::new();
            h.update(b"audren/pq1/ceremony/phase2/contribute_v2");
            h.update(os_rand);
            h.update(prev_sha.as_bytes());
            h.update(now_ns.to_le_bytes());
            h.update(&extra_bytes);
            let mut digest: [u8; 64] = h.finalize().into();
            let mut delta = bytes64_be_to_fr_no_heap(&digest);
            assert!(!delta.is_zero() && !delta.is_one());

            // Hedged Schnorr PoK nonce `r`: combines fresh `OsRng` bytes WITH `extra_bytes`
            // (supplemental entropy file), `digest` (derived delta seed), `name`, and `prev_sha`
            // so even a compromised/predictable `OsRng` cannot expose `delta` via `pok_s = r + e*delta`!
            let mut nonce_rand = [0u8; 64];
            rand::rngs::OsRng.fill_bytes(&mut nonce_rand);
            let mut nh = Sha512::new();
            nh.update(b"audren/pq1/ceremony/phase2/schnorr_nonce_v2");
            nh.update(nonce_rand);
            nh.update(digest);
            nh.update(&extra_bytes);
            nh.update(prev_sha.as_bytes());
            nh.update(name.as_bytes());
            let mut nonce_digest: [u8; 64] = nh.finalize().into();
            let mut r = bytes64_be_to_fr_no_heap(&nonce_digest);
            assert!(!r.is_zero());
            zeroize_bytes(&mut extra_bytes);
            zeroize_bytes(&mut nonce_digest);

            let pub_delta_g1 = g1_to_affine_fermat(g1_mul_secret_no_heap(G1Affine::generator(), &delta));
            let pub_delta_g2 = g2_to_affine_fermat(g2_mul_secret_no_heap(G2Affine::generator(), &delta));
            let pok_r_g1 = g1_to_affine_fermat(g1_mul_secret_no_heap(G1Affine::generator(), &r));

            let mut next_pk = prev_pk.clone();
            apply_delta_secret(&mut next_pk, &delta);

            let next_bytes = serialize_pk(&next_pk);
            let next_sha = sha256_hex(&next_bytes);

            let e = schnorr_challenge(
                "contribution",
                &name,
                &prev_sha,
                &next_sha,
                &prev_pk.delta_g1,
                &next_pk.delta_g1,
                &pub_delta_g1,
                &pok_r_g1,
            );
            let pok_s = r + e * delta;

            zeroize_fr(&mut delta);
            zeroize_fr(&mut r);
            zeroize_bytes(&mut os_rand);
            zeroize_bytes(&mut nonce_rand);
            zeroize_bytes(&mut digest);

            verify_transition(
                "contribution",
                &name,
                &prev_pk,
                &prev_sha,
                &next_pk,
                &next_sha,
                pub_delta_g1,
                pub_delta_g2,
                pok_r_g1,
                pok_s,
            );
            sanity_prove_and_verify(&next_pk, false);

            write_file_exclusive(&out_path, &next_bytes);
            let att = StepAttestation {
                kind: "contribution".into(),
                name: name.clone(),
                prev_pk_sha256: prev_sha,
                next_pk_sha256: next_sha.clone(),
                pub_delta_g1: affine_g1_hex(&pub_delta_g1),
                pub_delta_g2: affine_g2_hex(&pub_delta_g2),
                pok_r_g1: affine_g1_hex(&pok_r_g1),
                pok_s: fr_hex(&pok_s),
                new_delta_g1: affine_g1_hex(&next_pk.delta_g1),
                new_delta_g2: affine_g2_hex(&next_pk.vk.delta_g2),
                drand_chain_hash: None,
                drand_round: None,
                drand_signature: None,
                drand_randomness: None,
                solana_mainnet_slot: None,
                solana_mainnet_blockhash: None,
                sha256_delay_iterations: None,
            };
            let att_json = serde_json::to_string_pretty(&att).unwrap() + "\n";
            write_file_exclusive(&att_path, att_json.as_bytes());
            println!(
                "Contribution '{name}' applied, pairing-verified & toxic waste zeroized: {out_path} (SHA-256: {next_sha})"
            );
        }
        "beacon" => {
            validate_cli_flags(
                &args,
                &[
                    "--in",
                    "--out",
                    "--attestation",
                    "--drand-round",
                    "--drand-signature",
                    "--drand-randomness",
                    "--solana-slot",
                    "--solana-blockhash",
                ],
            );
            let in_path = get_arg(&args, "--in");
            let out_path = get_arg(&args, "--out");
            let att_path = get_arg(&args, "--attestation");
            assert_paths_distinct(&[
                ("--in", &in_path),
                ("--out", &out_path),
                ("--attestation", &att_path),
            ]);
            assert!(
                !Path::new(&out_path).exists(),
                "refusing to overwrite existing --out path '{out_path}'"
            );
            assert!(
                !Path::new(&att_path).exists(),
                "refusing to overwrite existing --attestation path '{att_path}'"
            );
            let drand_round: u64 =
                get_arg(&args, "--drand-round").parse().expect("drand round u64");
            let drand_signature = get_arg(&args, "--drand-signature").trim().to_ascii_lowercase();
            let drand_randomness = get_arg(&args, "--drand-randomness").trim().to_ascii_lowercase();
            let solana_slot: u64 =
                get_arg(&args, "--solana-slot").parse().expect("solana slot u64");
            let solana_blockhash = get_arg(&args, "--solana-blockhash").trim().to_string();

            // Cryptographically verify drand Quicknet BLS12-381 signature & 32 B Solana blockhash!
            verify_drand_quicknet_signature(drand_round, &drand_signature, &drand_randomness);
            let _ = decode_solana_blockhash_32(&solana_blockhash);

            let prev_bytes = read_bounded_file(
                Path::new(&in_path),
                audren_circuits::EXPECTED_COMPRESSED_PK_BYTES,
                "prev pk",
            );
            let prev_sha = sha256_hex(&prev_bytes);
            let prev_pk = deserialize_pk(&prev_bytes);

            let delta = derive_beacon_delta(
                &prev_sha,
                drand_round,
                &drand_randomness,
                solana_slot,
                &solana_blockhash,
            );
            let r_bytes =
                Sha256::digest(format!("audren/pq1/beacon/r/{prev_sha}/{drand_round}").as_bytes());
            let r = Fr::from_be_bytes_mod_order(&r_bytes);
            let pub_delta_g1 = (G1Affine::generator().into_group() * delta).into_affine();
            let pub_delta_g2 = (G2Affine::generator().into_group() * delta).into_affine();
            let pok_r_g1 = (G1Affine::generator().into_group() * r).into_affine();

            let mut next_pk = prev_pk.clone();
            apply_delta_public(&mut next_pk, &delta);

            let next_bytes = serialize_pk(&next_pk);
            let next_sha = sha256_hex(&next_bytes);
            let beacon_name = "drand_quicknet_and_solana_mainnet_blockhash_beacon";
            let e = schnorr_challenge(
                "beacon",
                beacon_name,
                &prev_sha,
                &next_sha,
                &prev_pk.delta_g1,
                &next_pk.delta_g1,
                &pub_delta_g1,
                &pok_r_g1,
            );
            let pok_s = r + e * delta;

            verify_transition(
                "beacon",
                beacon_name,
                &prev_pk,
                &prev_sha,
                &next_pk,
                &next_sha,
                pub_delta_g1,
                pub_delta_g2,
                pok_r_g1,
                pok_s,
            );
            sanity_prove_and_verify(&next_pk, false);

            write_file_exclusive(&out_path, &next_bytes);
            let att = StepAttestation {
                kind: "beacon".into(),
                name: beacon_name.into(),
                prev_pk_sha256: prev_sha,
                next_pk_sha256: next_sha.clone(),
                pub_delta_g1: affine_g1_hex(&pub_delta_g1),
                pub_delta_g2: affine_g2_hex(&pub_delta_g2),
                pok_r_g1: affine_g1_hex(&pok_r_g1),
                pok_s: fr_hex(&pok_s),
                new_delta_g1: affine_g1_hex(&next_pk.delta_g1),
                new_delta_g2: affine_g2_hex(&next_pk.vk.delta_g2),
                drand_chain_hash: Some(DRAND_QUICKNET_CHAIN_HASH.into()),
                drand_round: Some(drand_round),
                drand_signature: Some(drand_signature.trim().to_ascii_lowercase()),
                drand_randomness: Some(drand_randomness.trim().to_ascii_lowercase()),
                solana_mainnet_slot: Some(solana_slot),
                solana_mainnet_blockhash: Some(solana_blockhash.trim().into()),
                sha256_delay_iterations: Some(BEACON_SHA256_ITERATIONS),
            };
            let att_json = serde_json::to_string_pretty(&att).unwrap() + "\n";
            write_file_exclusive(&att_path, att_json.as_bytes());
            println!(
                "Public beacon finalized & drand Quicknet BLS12-381 signature verified: {out_path} ({} bytes, SHA-256: {next_sha})",
                next_bytes.len()
            );
        }
        "finalize" => {
            validate_cli_flags(
                &args,
                &[
                    "--phase1",
                    "--initial",
                    "--steps",
                    "--out-transcript",
                    "--out-pk",
                    "--out-upk",
                    "--out-vk",
                    "--expected-r1cs-sha256",
                ],
            );
            let p1_path = get_arg(&args, "--phase1");
            let init_path = get_arg(&args, "--initial");
            let steps_arg = get_arg(&args, "--steps");
            let out_transcript = get_arg(&args, "--out-transcript");
            let out_pk = get_arg(&args, "--out-pk");
            let out_upk = get_arg(&args, "--out-upk");
            let out_vk = get_arg(&args, "--out-vk");
            let expected_r1cs = get_opt_arg(&args, "--expected-r1cs-sha256");

            let mut all_paths: Vec<(&str, &str)> = vec![
                ("--phase1", &p1_path),
                ("--initial", &init_path),
                ("--out-transcript", &out_transcript),
                ("--out-pk", &out_pk),
                ("--out-upk", &out_upk),
                ("--out-vk", &out_vk),
            ];
            let step_pairs: Vec<(&str, &str)> = steps_arg
                .split(',')
                .map(|pair| pair.split_once(':').expect("step format pk:att.json"))
                .collect();
            for (sp, sa) in &step_pairs {
                all_paths.push(("step.pk", sp));
                all_paths.push(("step.att", sa));
            }
            assert_paths_distinct(&all_paths);

            let (p1, r1cs_digest, init_sha, final_pk, final_pk_sha, steps) =
                verify_intermediate_chain(
                    &p1_path,
                    &init_path,
                    &steps_arg,
                    true,
                    false,
                    expected_r1cs.as_deref(),
                );
            let pk_bytes = serialize_pk(&final_pk);
            let upk_bytes = serialize_pk_uncompressed(&final_pk);
            let upk_sha = sha256_hex(&upk_bytes);
            let vk_rs = render_vk_generated_rs(
                &final_pk.vk,
                &final_pk_sha,
                CANONICAL_VK_PROVENANCE_V2,
                true,
            );
            let vk_sha = sha256_hex(vk_rs.as_bytes());

            let transcript = CeremonyTranscript {
                schema: "audren-ceremony/v2".into(),
                protocol_version: 2,
                provenance: CANONICAL_VK_PROVENANCE_V2.into(),
                circuit: CircuitMeta {
                    name: CANONICAL_CIRCUIT_NAME.into(),
                    curve: "BLS12-381".into(),
                    constraints: EXPECTED_CONSTRAINTS,
                    witnesses: EXPECTED_WITNESSES,
                    instance_variables: EXPECTED_INSTANCE,
                    domain_size: EXPECTED_DOMAIN_SIZE,
                    r1cs_sha256: r1cs_digest,
                },
                phase1: Phase1Meta {
                    name: CANONICAL_PHASE1_NAME.into(),
                    source_url: CANONICAL_PHASE1_URL.into(),
                    bytes: EXPECTED_PHASE1_BYTES,
                    sha256: p1.sha256,
                    blake2b_512: p1.blake2b_512,
                },
                phase2: Phase2Meta {
                    initial_pk_sha256: init_sha,
                    steps,
                },
                final_artifacts: FinalArtifactsMeta {
                    proving_key_bytes: pk_bytes.len(),
                    proving_key_sha256: final_pk_sha.clone(),
                    proving_key_uncompressed_bytes: upk_bytes.len(),
                    proving_key_uncompressed_sha256: upk_sha.clone(),
                    vk_generated_rs_sha256: vk_sha.clone(),
                },
            };

            let outs = [&out_transcript, &out_pk, &out_upk, &out_vk];
            for p in outs {
                if let Some(parent) = Path::new(p).parent() {
                    fs::create_dir_all(parent).ok();
                }
            }
            let run_tag = format!(
                "{}_{}",
                std::process::id(),
                SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
            );
            let stage_dir = env::temp_dir().join(format!("audren_ceremony_stage_{run_tag}"));
            fs::create_dir(&stage_dir).expect("create exclusive staging dir");
            let stage_pk = stage_dir.join("audren_joinsplit.pk");
            let stage_upk = stage_dir.join("audren_joinsplit.upk");
            let stage_vk = stage_dir.join("vk_generated.rs");
            let stage_tr = stage_dir.join("transcript.json");
            let tr_json = serde_json::to_string_pretty(&transcript).unwrap() + "\n";
            fs::write(&stage_pk, &pk_bytes).unwrap();
            fs::write(&stage_upk, &upk_bytes).unwrap();
            fs::write(&stage_vk, &vk_rs).unwrap();
            fs::write(&stage_tr, &tr_json).unwrap();
            verify_transcript(
                stage_tr.to_str().unwrap(),
                stage_pk.to_str().unwrap(),
                Some(stage_upk.to_str().unwrap()),
                Some(stage_vk.to_str().unwrap()),
                &p1_path,
                expected_r1cs.as_deref(),
            );
            let publish_file = |src: &Path, dst: &str| {
                if fs::rename(src, dst).is_err() {
                    let tmp = format!("{dst}.tmp.{run_tag}");
                    fs::copy(src, &tmp).unwrap();
                    fs::rename(&tmp, dst).unwrap();
                    let _ = fs::remove_file(src);
                }
            };
            publish_file(&stage_pk, &out_pk);
            publish_file(&stage_upk, &out_upk);
            publish_file(&stage_vk, &out_vk);
            publish_file(&stage_tr, &out_transcript);
            let _ = fs::remove_dir_all(&stage_dir);
            // Re-verify the published destination paths together AND bind them to THIS run's
            // exact hashes so any concurrent/overlapping publication is rejected before exit 0.
            let (_ver_pk, ver_pk_sha, ver_tr) = verify_transcript(
                &out_transcript,
                &out_pk,
                Some(&out_upk),
                Some(&out_vk),
                &p1_path,
                expected_r1cs.as_deref(),
            );
            let published_tr_bytes =
                read_bounded_file(Path::new(&out_transcript), MAX_JSON_FILE_BYTES, "published transcript");
            let published_pk_bytes = read_bounded_file(
                Path::new(&out_pk),
                audren_circuits::EXPECTED_COMPRESSED_PK_BYTES,
                "published pk",
            );
            let published_upk_bytes = read_bounded_file(
                Path::new(&out_upk),
                audren_circuits::EXPECTED_UNCOMPRESSED_PK_BYTES,
                "published upk",
            );
            let published_vk_bytes =
                read_bounded_file(Path::new(&out_vk), MAX_JSON_FILE_BYTES, "published vk_generated.rs");
            assert_eq!(
                ver_pk_sha, final_pk_sha,
                "published PK SHA-256 ({ver_pk_sha}) changed after publish (expected {final_pk_sha})!"
            );
            assert_eq!(
                sha256_hex(&published_pk_bytes),
                final_pk_sha,
                "published PK file digest changed after publish!"
            );
            assert_eq!(
                sha256_hex(&published_upk_bytes),
                upk_sha,
                "published UPK file digest changed after publish!"
            );
            assert_eq!(
                sha256_hex(&published_vk_bytes),
                vk_sha,
                "published vk_generated.rs file digest changed after publish!"
            );
            assert_eq!(
                ver_tr.final_artifacts.proving_key_uncompressed_sha256, upk_sha,
                "published UPK SHA-256 changed after publish!"
            );
            assert_eq!(
                ver_tr.final_artifacts.vk_generated_rs_sha256, vk_sha,
                "published vk_generated.rs SHA-256 changed after publish!"
            );
            assert_eq!(
                sha256_hex(&published_tr_bytes),
                sha256_hex(tr_json.as_bytes()),
                "published transcript.json bytes changed after publish!"
            );
            println!(
                "FINALIZED & VERIFIED CEREMONY:\n  PK:  {out_pk} ({} B, sha256={final_pk_sha})\n  UPK: {out_upk} ({} B, sha256={upk_sha})\n  VK:  {out_vk} (sha256={vk_sha})\n  TR:  {out_transcript}",
                pk_bytes.len(),
                upk_bytes.len(),
            );
        }
        "verify" => {
            validate_cli_flags(
                &args,
                &[
                    "--phase1",
                    "--initial",
                    "--steps",
                    "--transcript",
                    "--pk",
                    "--upk",
                    "--vk-rs",
                    "--expected-r1cs-sha256",
                ],
            );
            let expected_r1cs = get_opt_arg(&args, "--expected-r1cs-sha256");
            let intermediate_mode = has_flag(&args, "--initial") || has_flag(&args, "--steps");
            let transcript_mode_flags =
                has_flag(&args, "--transcript") || has_flag(&args, "--pk") || has_flag(&args, "--upk");
            if intermediate_mode {
                assert!(
                    !transcript_mode_flags,
                    "cannot mix --initial/--steps with --transcript/--pk/--upk in `verify`!"
                );
                let p1_path = get_arg(&args, "--phase1");
                let init_path = get_arg(&args, "--initial");
                let steps_arg = get_arg(&args, "--steps");
                let vk_rs_opt = get_opt_arg(&args, "--vk-rs");
                let (_p1, _r1cs, _init_sha, cur_pk, cur_sha, _steps) = verify_intermediate_chain(
                    &p1_path,
                    &init_path,
                    &steps_arg,
                    true,
                    false,
                    expected_r1cs.as_deref(),
                );
                if let Some(vk_rs_path) = vk_rs_opt {
                    let vk_bytes = read_bounded_file(
                        Path::new(&vk_rs_path),
                        MAX_JSON_FILE_BYTES,
                        "vk_generated.rs",
                    );
                    let vk_rs = String::from_utf8(vk_bytes)
                        .unwrap_or_else(|e| panic!("{vk_rs_path} is not valid UTF-8: {e}"));
                    let expected_rs = render_vk_generated_rs(
                        &cur_pk.vk,
                        &cur_sha,
                        CANONICAL_VK_PROVENANCE_V2,
                        true,
                    );
                    assert_eq!(vk_rs, expected_rs, "{vk_rs_path} mismatch!");
                }
                println!("\nCEREMONY VERIFICATION PASSED 100% (final PK SHA-256: {cur_sha})");
            } else {
                let phase1_path = get_arg(&args, "--phase1");
                let transcript_path = get_opt_arg(&args, "--transcript")
                    .unwrap_or_else(|| "ceremony/transcript.json".into());
                let pk_path = get_opt_arg(&args, "--pk")
                    .unwrap_or_else(|| "crates/audren-circuits/params/audren_joinsplit.pk".into());
                let upk_opt = get_opt_arg(&args, "--upk");
                let vk_rs_path = get_opt_arg(&args, "--vk-rs")
                    .unwrap_or_else(|| "program/src/vk_generated.rs".into());
                verify_transcript(
                    &transcript_path,
                    &pk_path,
                    upk_opt.as_deref(),
                    Some(vk_rs_path.as_str()),
                    &phase1_path,
                    expected_r1cs.as_deref(),
                );
            }
        }
        "export" => {
            validate_cli_flags(
                &args,
                &[
                    "--phase1",
                    "--transcript",
                    "--pk",
                    "--out-vk",
                    "--out-upk",
                    "--expected-r1cs-sha256",
                ],
            );
            let phase1_path = get_arg(&args, "--phase1");
            let transcript_path = get_arg(&args, "--transcript");
            let pk_path = get_arg(&args, "--pk");
            let out_vk = get_arg(&args, "--out-vk");
            let out_upk_opt = get_opt_arg(&args, "--out-upk");
            let expected_r1cs = get_opt_arg(&args, "--expected-r1cs-sha256");

            let mut check_paths: Vec<(&str, &str)> = vec![
                ("--phase1", &phase1_path),
                ("--transcript", &transcript_path),
                ("--pk", &pk_path),
                ("--out-vk", &out_vk),
            ];
            if let Some(ref out_upk) = out_upk_opt {
                check_paths.push(("--out-upk", out_upk));
            }
            assert_paths_distinct(&check_paths);
            let (pk, pk_sha, t) = verify_transcript(
                &transcript_path,
                &pk_path,
                None,
                None,
                &phase1_path,
                expected_r1cs.as_deref(),
            );
            let rs = render_vk_generated_rs(&pk.vk, &pk_sha, CANONICAL_VK_PROVENANCE_V2, true);
            let vk_sha = sha256_hex(rs.as_bytes());
            assert_eq!(
                vk_sha, t.final_artifacts.vk_generated_rs_sha256,
                "rendered vk_generated.rs SHA-256 disagrees with transcript!"
            );
            fs::write(&out_vk, &rs).unwrap();
            println!(
                "Exported verified ceremony VerifyingKey -> {out_vk} (PK SHA-256: {pk_sha}, vk_generated.rs SHA-256: {vk_sha})"
            );
            if let Some(out_upk) = out_upk_opt {
                let upk_bytes = serialize_pk_uncompressed(&pk);
                let upk_sha = sha256_hex(&upk_bytes);
                assert_eq!(
                    upk_sha, t.final_artifacts.proving_key_uncompressed_sha256,
                    "rendered uncompressed PK SHA-256 disagrees with transcript!"
                );
                if let Some(parent) = Path::new(&out_upk).parent() {
                    fs::create_dir_all(parent).ok();
                }
                fs::write(&out_upk, &upk_bytes).unwrap();
                println!(
                    "Exported verified uncompressed PK -> {out_upk} ({} bytes, SHA-256: {upk_sha})",
                    upk_bytes.len()
                );
            }
        }
        _ => {
            eprintln!("Usage: ceremony <init|verify-prefix|contribute|beacon|finalize|verify|export> [args]");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quicknet_live_bls12_381_rfc9380_signature_verifies() {
        // Real live drand Quicknet round #34653226 fetched from api.drand.sh
        verify_drand_quicknet_signature(
            34_653_226,
            "aabe590f85177ed44cd13396a420aa31b880bddbe50c3da8ba10f9e4096b07ac07f26f437b2eaedd46891881d1fd0c5e",
            "480f15e548aaef60d86c88a5d30566f8e9afeef04cbd5648621ead51fe76b746",
        );
    }

    #[test]
    fn stack_bytes64_to_fr_matches_arkworks_exactly() {
        let mut buf = [0u8; 64];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        assert_eq!(bytes64_be_to_fr_no_heap(&buf), Fr::from_be_bytes_mod_order(&buf));
        let all_ff = [0xffu8; 64];
        assert_eq!(
            bytes64_be_to_fr_no_heap(&all_ff),
            Fr::from_be_bytes_mod_order(&all_ff)
        );
        // Verify branchless Fermat Fr/Fq/Fq2 inverses, G1/G2 scalar mul, and batch affine normalization
        // match Arkworks reference implementations bit-for-bit.
        let s = bytes64_be_to_fr_no_heap(&buf);
        assert_eq!(fr_inv_fermat(&s), s.inverse().unwrap());
        assert_eq!(fr_inv_fermat(&Fr::one()), Fr::one());
        assert_eq!(fr_inv_fermat(&(-Fr::one())), -Fr::one());
        let p1 = g1_mul_secret_no_heap(G1Affine::generator(), &s);
        let p2 = g2_mul_secret_no_heap(G2Affine::generator(), &s);
        assert_eq!(fq_inv_fermat(&p1.z), p1.z.inverse().unwrap());
        assert_eq!(fq2_inv_fermat(&p2.z), p2.z.inverse().unwrap());
        assert_eq!(g1_to_affine_fermat(p1), (G1Affine::generator().into_group() * s).into_affine());
        assert_eq!(g2_to_affine_fermat(p2), (G2Affine::generator().into_group() * s).into_affine());
        assert_eq!(g1_to_affine_fermat(G1Projective::zero()), G1Affine::identity());
        assert_eq!(g2_to_affine_fermat(G2Projective::zero()), G2Affine::identity());
        let batch_in = vec![
            p1,
            G1Projective::zero(),
            g1_mul_secret_no_heap(G1Affine::generator(), &Fr::from(7u64)),
            g1_mul_secret_no_heap(G1Affine::generator(), &(-s)),
        ];
        assert_eq!(
            g1_normalize_batch_fermat(&batch_in),
            G1Projective::normalize_batch(&batch_in)
        );
        assert_eq!(
            g1_to_affine_fermat(g1_mul_secret_no_heap(G1Affine::generator(), &Fr::one())),
            G1Affine::generator()
        );
        assert_eq!(
            g2_to_affine_fermat(g2_mul_secret_no_heap(G2Affine::generator(), &(-Fr::one()))),
            (-G2Affine::generator().into_group()).into_affine()
        );
        // Verify strict 32 B Base58 Solana blockhash validation
        assert_eq!(
            decode_solana_blockhash_32("11111111111111111111111111111111"),
            [0u8; 32]
        );
    }
}
