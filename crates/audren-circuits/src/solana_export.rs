//! Arkworks BLS12-381 Groth16 -> Solana `SIMD-0388` (`solana-bls12-381-syscall`) Zcash BE wire
//! & VerifyingKey conversion, including precomputed 3-pair `e(-alpha, beta)` `GT` target.

use ark_bls12_381::{Bls12_381, Fq, Fq12, Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{Proof, VerifyingKey};
use audren_core::{DIRECT_SCALAR_INPUTS, TOTAL_PEAKS, TOTAL_PUBLIC_INPUTS};
use core::ops::Neg;

/// Encode a BLS12-381 base-field element `Fq` into 48 big-endian bytes.
#[inline]
pub fn fq_to_be(f: &Fq) -> [u8; 48] {
    let bytes = f.into_bigint().to_bytes_be();
    let mut out = [0u8; 48];
    out.copy_from_slice(&bytes);
    out
}

/// Encode a BLS12-381 `G1Affine` point in Solana `SIMD-0388` (`solana-bls12-381-syscall`)
/// uncompressed BE format (`96 B`: `x || y`, or `[0x40, 0..0]` for the point at infinity).
pub fn g1_to_be_uncompressed(p: &G1Affine) -> [u8; 96] {
    let mut out = [0u8; 96];
    if p.is_zero() {
        out[0] = 0x40;
        return out;
    }
    out[0..48].copy_from_slice(&fq_to_be(&p.x));
    out[48..96].copy_from_slice(&fq_to_be(&p.y));
    out
}

/// Encode a BLS12-381 `G1Affine` point in Zcash / `SIMD-0388` compressed BE format (`48 B`):
/// - infinity: `[0xc0, 0x00, ..., 0x00]`
/// - finite: `x_be[48]` with `out[0] |= 0x80 | (if y > -y { 0x20 } else { 0 })`.
pub fn g1_to_zcash_be_compressed(p: &G1Affine) -> [u8; 48] {
    let mut out = [0u8; 48];
    if p.is_zero() {
        out[0] = 0xc0;
        return out;
    }
    out.copy_from_slice(&fq_to_be(&p.x));
    out[0] |= 0x80;
    if p.y > -p.y {
        out[0] |= 0x20;
    }
    out
}

/// Encode a BLS12-381 `G2Affine` point in Solana `SIMD-0388` (`solana-bls12-381-syscall`)
/// uncompressed BE format (`192 B`: `x.c1 || x.c0 || y.c1 || y.c0`, or `[0x40, 0..0]` for infinity).
pub fn g2_to_be_uncompressed(p: &G2Affine) -> [u8; 192] {
    let mut out = [0u8; 192];
    if p.is_zero() {
        out[0] = 0x40;
        return out;
    }
    out[0..48].copy_from_slice(&fq_to_be(&p.x.c1));
    out[48..96].copy_from_slice(&fq_to_be(&p.x.c0));
    out[96..144].copy_from_slice(&fq_to_be(&p.y.c1));
    out[144..192].copy_from_slice(&fq_to_be(&p.y.c0));
    out
}

/// Encode a BLS12-381 `G2Affine` point in Zcash / `SIMD-0388` compressed BE format (`96 B`):
/// - infinity: `[0xc0, 0x00, ..., 0x00]`
/// - finite: `x.c1_be[48] || x.c0_be[48]` with `out[0] |= 0x80 | (if y_is_larger { 0x20 } else { 0 })`.
pub fn g2_to_zcash_be_compressed(p: &G2Affine) -> [u8; 96] {
    let mut out = [0u8; 96];
    if p.is_zero() {
        out[0] = 0xc0;
        return out;
    }
    out[0..48].copy_from_slice(&fq_to_be(&p.x.c1));
    out[48..96].copy_from_slice(&fq_to_be(&p.x.c0));
    out[0] |= 0x80;
    let y_larger = if p.y.c1 != Fq::from(0u64) {
        p.y.c1 > -p.y.c1
    } else {
        p.y.c0 > -p.y.c0
    };
    if y_larger {
        out[0] |= 0x20;
    }
    out
}

/// Encode an `Fq12` (`GT`) element in Solana `SIMD-0388` (`blstrs` / `solana-bls12-381-syscall`)
/// big-endian 576-byte format:
/// `c1.c2.c1 || c1.c2.c0 || c1.c1.c1 || c1.c1.c0 || c1.c0.c1 || c1.c0.c0 ||
///  c0.c2.c1 || c0.c2.c0 || c0.c1.c1 || c0.c1.c0 || c0.c0.c1 || c0.c0.c0`.
/// (Notice `Fq12::ONE` has `c0.c0.c0 == 1`, placing `0x01` at byte `575`!)
pub fn fq12_to_be_576(f: &Fq12) -> [u8; 576] {
    let limbs: [&Fq; 12] = [
        &f.c1.c2.c1,
        &f.c1.c2.c0,
        &f.c1.c1.c1,
        &f.c1.c1.c0,
        &f.c1.c0.c1,
        &f.c1.c0.c0,
        &f.c0.c2.c1,
        &f.c0.c2.c0,
        &f.c0.c1.c1,
        &f.c0.c1.c0,
        &f.c0.c0.c1,
        &f.c0.c0.c0,
    ];
    let mut out = [0u8; 576];
    for (i, limb) in limbs.iter().enumerate() {
        out[i * 48..(i + 1) * 48].copy_from_slice(&fq_to_be(limb));
    }
    out
}

/// Encode an Arkworks BLS12-381 Groth16 proof into the exact **192-byte** compressed wire format:
/// `(-A)_g1_compressed[48] || B_g2_compressed[96] || C_g1_compressed[48]`.
pub fn proof_to_solana_compressed_192(proof: &Proof<Bls12_381>) -> [u8; 192] {
    let mut out = [0u8; 192];
    let neg_a = proof.a.neg();
    out[0..48].copy_from_slice(&g1_to_zcash_be_compressed(&neg_a));
    out[48..144].copy_from_slice(&g2_to_zcash_be_compressed(&proof.b));
    out[144..192].copy_from_slice(&g1_to_zcash_be_compressed(&proof.c));
    out
}

/// Independently compute the pre-accumulated `A_global` (`48 B` Zcash BE compressed G1) for any
/// `52`-element global peak vector against `vk.gamma_abc_g1[1..53]`.
pub fn compute_a_global_compressed(vk: &VerifyingKey<Bls12_381>, peaks: &[Fr]) -> [u8; 48] {
    assert_eq!(peaks.len(), TOTAL_PEAKS);
    assert_eq!(vk.gamma_abc_g1.len(), 1 + TOTAL_PUBLIC_INPUTS);
    let acc = G1Projective::msm_unchecked(&vk.gamma_abc_g1[1..1 + TOTAL_PEAKS], peaks);
    g1_to_zcash_be_compressed(&acc.into_affine())
}

pub const CANONICAL_VK_PROVENANCE_V2: &str =
    "Audren v2 BLS12-381 Groth16 Phase-2 BGM17 Ceremony over Zcash phase1radix2m15 + Authenticated drand Quicknet BLS12-381 Beacon & Recorded Solana Mainnet Blockhash";

/// Render `program/src/vk_generated.rs` for Audren v2 (`#no_std`, zero external deps):
/// - `VK_IS_CEREMONY_FROZEN` (`bool` — `true` ONLY when exported from a verified ceremony transcript)
/// - `VK_ALPHA_G1_UNCOMPRESSED` (`96 B`), `VK_BETA_G2_UNCOMPRESSED` (`192 B`)
/// - `VK_GAMMA_G2_UNCOMPRESSED` (`192 B`), `VK_DELTA_G2_UNCOMPRESSED` (`192 B`)
/// - `VK_E_NEG_ALPHA_BETA_GT` (`576 B` precomputed `e(-alpha, beta)` for 3-pair verification saving 13k CU!)
/// - `VK_IC_0_UNCOMPRESSED` (`96 B`)
/// - `VK_IC_DIRECT_UNCOMPRESSED` (`17 × 96 B = 1,632 B`, zero decompress on Transact/Exec!)
/// - `VK_IC_PEAKS_UNCOMPRESSED` (`52 × 96 B = 4,992 B`, zero decompress on bundle inserts!).
pub fn render_vk_generated_rs(
    vk: &VerifyingKey<Bls12_381>,
    pk_sha256: &str,
    provenance: &str,
    is_ceremony_frozen: bool,
) -> String {
    assert_eq!(
        vk.gamma_abc_g1.len(),
        1 + TOTAL_PUBLIC_INPUTS,
        "VK gamma_abc_g1 must contain 1 + 52 peaks + 17 direct scalars = 70 points"
    );

    let alpha_u = g1_to_be_uncompressed(&vk.alpha_g1);
    let beta_u = g2_to_be_uncompressed(&vk.beta_g2);
    let gamma_u = g2_to_be_uncompressed(&vk.gamma_g2);
    let delta_u = g2_to_be_uncompressed(&vk.delta_g2);
    let e_neg_alpha_beta = Bls12_381::pairing(vk.alpha_g1.neg(), vk.beta_g2).0;
    let e_neg_alpha_beta_576 = fq12_to_be_576(&e_neg_alpha_beta);
    let ic0_u = g1_to_be_uncompressed(&vk.gamma_abc_g1[0]);

    let fmt_bytes = |bytes: &[u8]| -> String {
        let mut s = String::with_capacity(bytes.len() * 6 + 2);
        s.push('[');
        for (i, &b) in bytes.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!("0x{b:02x}"));
        }
        s.push(']');
        s
    };

    let mut out = String::with_capacity(260_000);
    out.push_str("//! Auto-generated BLS12-381 Groth16 VerifyingKey for Audren v2\n");
    out.push_str("//! `JoinSplitRedundantForestCircuit` (`vk_id = 0`, unified `H = 26`, `52` uncompressed peaks + `17` direct scalars).\n");
    out.push_str("//!\n");
    out.push_str(&format!("//! Provenance: {provenance}\n"));
    out.push_str(&format!("//! ProvingKey compressed SHA-256: `{pk_sha256}`\n\n"));

    out.push_str("#[allow(dead_code)]\n");
    out.push_str(&format!(
        "pub const VK_IS_CEREMONY_FROZEN: bool = {is_ceremony_frozen};\n"
    ));
    out.push_str("#[allow(dead_code)]\n");
    out.push_str(&format!("pub const VK_PROVENANCE: &str = \"{provenance}\";\n"));
    out.push_str("#[allow(dead_code)]\n");
    out.push_str(&format!(
        "pub const PK_COMPRESSED_SHA256: &str = \"{pk_sha256}\";\n\n"
    ));

    out.push_str("#[allow(dead_code)]\n");
    out.push_str(&format!(
        "pub const VK_ALPHA_G1_UNCOMPRESSED: [u8; 96] = {};\n",
        fmt_bytes(&alpha_u)
    ));
    out.push_str("#[allow(dead_code)]\n");
    out.push_str(&format!(
        "pub const VK_BETA_G2_UNCOMPRESSED: [u8; 192] = {};\n",
        fmt_bytes(&beta_u)
    ));
    out.push_str("#[allow(dead_code)]\n");
    out.push_str(&format!(
        "pub const VK_GAMMA_G2_UNCOMPRESSED: [u8; 192] = {};\n",
        fmt_bytes(&gamma_u)
    ));
    out.push_str("#[allow(dead_code)]\n");
    out.push_str(&format!(
        "pub const VK_DELTA_G2_UNCOMPRESSED: [u8; 192] = {};\n",
        fmt_bytes(&delta_u)
    ));
    out.push_str("#[allow(dead_code)]\n");
    out.push_str(&format!(
        "pub const VK_E_NEG_ALPHA_BETA_GT: [u8; 576] = {};\n",
        fmt_bytes(&e_neg_alpha_beta_576)
    ));
    out.push_str(&format!(
        "pub const VK_IC_0_UNCOMPRESSED: [u8; 96] = {};\n\n",
        fmt_bytes(&ic0_u)
    ));

    out.push_str(&format!(
        "pub const VK_IC_DIRECT_UNCOMPRESSED: [[u8; 96]; {DIRECT_SCALAR_INPUTS}] = [\n"
    ));
    for r in 0..DIRECT_SCALAR_INPUTS {
        let pt = g1_to_be_uncompressed(&vk.gamma_abc_g1[1 + TOTAL_PEAKS + r]);
        out.push_str(&format!("    {},\n", fmt_bytes(&pt)));
    }
    out.push_str("];\n\n");

    out.push_str(&format!(
        "pub static VK_IC_PEAKS_UNCOMPRESSED: [[u8; 96]; {TOTAL_PEAKS}] = [\n"
    ));
    for p in 0..TOTAL_PEAKS {
        let pt = g1_to_be_uncompressed(&vk.gamma_abc_g1[1 + p]);
        out.push_str(&format!("    {},\n", fmt_bytes(&pt)));
    }
    out.push_str("];\n");
    out
}
