//! Native Solana SIMD-0388 BLS12-381 Groth16 verifier (`192 B` compressed proofs) and
//! incremental `A_global` pre-accumulated peak commitment updater.
//!
//! - Uses 3-pair prepared pairing check:
//!   `e(-A, B) * e(L, gamma) * e(C, delta) == VK_E_NEG_ALPHA_BETA_GT` (`576 B` exact GT match).
//! - Explicitly normalizes Zcash-format BE compressed (`[0xc0, 0..0]`) and uncompressed
//!   (`Anza solana-bls12-381-syscall` `[0x40, 0..0]` as well as zero sentinel `[0; 96]`)
//!   point-at-infinity encodings and rejects identity proof components before pairing.
//! - Zero BN254 / `alt_bn128` code or dependencies.

use audren_core::{
    instruction::{GROTH16_PROOF_LEN, VK_ID_DEFAULT},
    u64_to_be32, AudrenError, BLS12_381_G1_COMPRESSED_LEN, BLS12_381_G1_IDENTITY_COMPRESSED,
    DIRECT_SCALAR_INPUTS, TOTAL_PEAKS,
};
use pinocchio::error::ProgramError;

use crate::{
    poseidon::{ensure_canonical_fr, fr_sub_be},
    vk_generated,
};

#[cfg(feature = "test-vk-rotation")]
use crate::vk_rotation_test;

// Compile-time release safety gate: refuse to build a production program binary without a
// ceremony-frozen verifying key (`VK_IS_CEREMONY_FROZEN == true`) unless `--features dev-vk` is
// explicitly opted into for local Phase-1/Phase-2 testing.
#[cfg(not(feature = "dev-vk"))]
const _: () = assert!(
    vk_generated::VK_IS_CEREMONY_FROZEN,
    "REFUSING TO BUILD PRODUCTION BINARY WITH DISPOSABLE DEV VK: run `ceremony finalize` / `ceremony export --phase1 ...` first (or pass `--features dev-vk` for local tests only)."
);
#[cfg(all(not(feature = "dev-vk"), feature = "test-vk-rotation"))]
compile_error!("`test-vk-rotation` cannot be enabled without `dev-vk`");

/// Reference table for a compiled Groth16 BLS12-381 verifying key slot.
#[derive(Clone, Copy)]
struct VkSlot {
    #[cfg(target_os = "solana")]
    gamma_g2: &'static [u8; 192],
    #[cfg(target_os = "solana")]
    delta_g2: &'static [u8; 192],
    #[cfg(target_os = "solana")]
    e_neg_alpha_beta_gt: &'static [u8; 576],
    ic_0: &'static [u8; 96],
    ic_peaks: &'static [[u8; 96]; TOTAL_PEAKS],
    ic_direct: &'static [[u8; 96]; DIRECT_SCALAR_INPUTS],
}

#[inline(always)]
fn get_vk_slot(vk_id: u8) -> Result<VkSlot, ProgramError> {
    match vk_id {
        VK_ID_DEFAULT => Ok(VkSlot {
            #[cfg(target_os = "solana")]
            gamma_g2: &vk_generated::VK_GAMMA_G2_UNCOMPRESSED,
            #[cfg(target_os = "solana")]
            delta_g2: &vk_generated::VK_DELTA_G2_UNCOMPRESSED,
            #[cfg(target_os = "solana")]
            e_neg_alpha_beta_gt: &vk_generated::VK_E_NEG_ALPHA_BETA_GT,
            ic_0: &vk_generated::VK_IC_0_UNCOMPRESSED,
            ic_peaks: &vk_generated::VK_IC_PEAKS_UNCOMPRESSED,
            ic_direct: &vk_generated::VK_IC_DIRECT_UNCOMPRESSED,
        }),
        #[cfg(feature = "test-vk-rotation")]
        1 => Ok(VkSlot {
            #[cfg(target_os = "solana")]
            gamma_g2: &vk_rotation_test::VK_GAMMA_G2_UNCOMPRESSED,
            #[cfg(target_os = "solana")]
            delta_g2: &vk_rotation_test::VK_DELTA_G2_UNCOMPRESSED,
            #[cfg(target_os = "solana")]
            e_neg_alpha_beta_gt: &vk_rotation_test::VK_E_NEG_ALPHA_BETA_GT,
            ic_0: &vk_rotation_test::VK_IC_0_UNCOMPRESSED,
            ic_peaks: &vk_rotation_test::VK_IC_PEAKS_UNCOMPRESSED,
            ic_direct: &vk_rotation_test::VK_IC_DIRECT_UNCOMPRESSED,
        }),
        _ => Err(ProgramError::Custom(AudrenError::InvalidVkId as u32)),
    }
}

/// Returns `true` iff `vk_id` is compiled into this program binary.
#[inline(always)]
pub fn is_supported_vk_id(vk_id: u8) -> bool {
    get_vk_slot(vk_id).is_ok()
}

/// Canonical BLS12-381 base-field midpoint `(q - 1) / 2` in big-endian (`48 B`), used for
/// Zcash-format G1 point compression (`y > (q - 1) / 2` sets sign bit `0x20`).
pub const BLS12_381_FQ_HALF_BE: [u8; 48] = [
    0x0d, 0x00, 0x88, 0xf5, 0x1c, 0xbf, 0xf3, 0x4d, 0x25, 0x8d, 0xd3, 0xdb, 0x21, 0xa5, 0xd6,
    0x6b, 0xb2, 0x3b, 0xa5, 0xc2, 0x79, 0xc2, 0x89, 0x5f, 0xb3, 0x98, 0x69, 0x50, 0x7b, 0x58,
    0x7b, 0x12, 0x0f, 0x55, 0xff, 0xff, 0x58, 0xa9, 0xff, 0xff, 0xdc, 0xff, 0x7f, 0xff, 0xff,
    0xff, 0xd5, 0x55,
];

/// Canonical Zcash-format BE compressed BLS12-381 G2 point at infinity (`96 B`).
const BLS12_381_G2_IDENTITY_COMPRESSED: [u8; 96] = {
    let mut b = [0u8; 96];
    b[0] = 0xc0;
    b
};

/// Canonical Zcash-format BE uncompressed BLS12-381 G1 point at infinity (`96 B`: `[0x40, 0..0]`),
/// matching Anza `solana-bls12-381-syscall`.
const BLS12_381_G1_INFINITY_UNCOMPRESSED: [u8; 96] = {
    let mut b = [0u8; 96];
    b[0] = 0x40;
    b
};

/// Canonical Zcash-format BE uncompressed BLS12-381 G2 point at infinity (`192 B`: `[0x40, 0..0]`).
const BLS12_381_G2_INFINITY_UNCOMPRESSED: [u8; 192] = {
    let mut b = [0u8; 192];
    b[0] = 0x40;
    b
};

/// Single peak delta `(global_peak_idx, old_scalar_be, new_scalar_be)`.
#[derive(Clone, Copy)]
pub struct PeakDelta {
    pub global_idx: u16,
    pub old_val: [u8; 32],
    pub new_val: [u8; 32],
}

/// Returns `true` for BOTH Anza canonical uncompressed infinity (`[0x40, 0..0]`) and all-zero `[0; 96]`.
#[inline(always)]
fn is_infinity_g1_96(p: &[u8; 96]) -> bool {
    if p[0] != 0x00 && p[0] != 0x40 {
        return false;
    }
    let mut acc = 0u8;
    let mut i = 1;
    while i < 96 {
        acc |= p[i];
        i += 1;
    }
    acc == 0
}

#[inline(always)]
fn is_zero_32(s: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    let mut i = 0;
    while i < 32 {
        acc |= s[i];
        i += 1;
    }
    acc == 0
}

#[inline(always)]
fn be48_gt(a: &[u8], b: &[u8; 48]) -> bool {
    let mut i = 0;
    while i < 48 {
        if a[i] > b[i] {
            return true;
        }
        if a[i] < b[i] {
            return false;
        }
        i += 1;
    }
    false
}

/// Compress a valid affine big-endian BLS12-381 G1 point (`96 B`, `[0x40, 0..0]` or `[0; 96]` = infinity)
/// into Zcash-format BE compressed encoding (`48 B`, `[0xc0, 0..0]` = infinity).
#[inline(always)]
pub fn g1_compress_be(uncompressed: &[u8; 96]) -> [u8; BLS12_381_G1_COMPRESSED_LEN] {
    if is_infinity_g1_96(uncompressed) {
        return BLS12_381_G1_IDENTITY_COMPRESSED;
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(&uncompressed[0..48]);
    out[0] |= 0x80; // compression flag
    if be48_gt(&uncompressed[48..96], &BLS12_381_FQ_HALF_BE) {
        out[0] |= 0x20; // lexicographically-largest y-coordinate flag
    }
    out
}

/// Decompress a Zcash-format BE compressed BLS12-381 G1 point (`48 B` -> `96 B`),
/// normalizing compressed infinity `[0xc0, 0..0]` to Anza canonical `[0x40, 0..0]`.
#[inline(never)]
pub fn g1_decompress_be(compressed: &[u8; 48]) -> Result<[u8; 96], ProgramError> {
    if *compressed == BLS12_381_G1_IDENTITY_COMPRESSED {
        return Ok(BLS12_381_G1_INFINITY_UNCOMPRESSED);
    }
    #[cfg(target_os = "solana")]
    {
        use solana_define_syscall::{
            curve_constants::BLS12_381_G1_BE, definitions::sol_curve_decompress,
        };
        let mut out = [0u8; 96];
        let rc = unsafe {
            sol_curve_decompress(BLS12_381_G1_BE, compressed.as_ptr(), out.as_mut_ptr())
        };
        if rc != 0 {
            return Err(ProgramError::Custom(AudrenError::ProofVerificationFailed as u32));
        }
        Ok(out)
    }
    #[cfg(not(target_os = "solana"))]
    {
        let _ = compressed;
        Err(ProgramError::Custom(AudrenError::ProofVerificationFailed as u32))
    }
}

/// Decompress a Zcash-format BE compressed BLS12-381 G2 point (`96 B` -> `192 B`),
/// normalizing compressed infinity `[0xc0, 0..0]` to Anza canonical `[0x40, 0..0]`.
#[inline(never)]
pub fn g2_decompress_be(compressed: &[u8; 96]) -> Result<[u8; 192], ProgramError> {
    if *compressed == BLS12_381_G2_IDENTITY_COMPRESSED {
        return Ok(BLS12_381_G2_INFINITY_UNCOMPRESSED);
    }
    #[cfg(target_os = "solana")]
    {
        use solana_define_syscall::{
            curve_constants::BLS12_381_G2_BE, definitions::sol_curve_decompress,
        };
        let mut out = [0u8; 192];
        let rc = unsafe {
            sol_curve_decompress(BLS12_381_G2_BE, compressed.as_ptr(), out.as_mut_ptr())
        };
        if rc != 0 {
            return Err(ProgramError::Custom(AudrenError::ProofVerificationFailed as u32));
        }
        Ok(out)
    }
    #[cfg(not(target_os = "solana"))]
    {
        let _ = compressed;
        Err(ProgramError::Custom(AudrenError::ProofVerificationFailed as u32))
    }
}

/// Add two uncompressed BE BLS12-381 G1 points (`96 B` + `96 B` -> `96 B`) with identity short-circuit.
#[inline(never)]
pub fn g1_add_be(a: &[u8; 96], b: &[u8; 96]) -> Result<[u8; 96], ProgramError> {
    if is_infinity_g1_96(a) {
        return Ok(*b);
    }
    if is_infinity_g1_96(b) {
        return Ok(*a);
    }
    #[cfg(target_os = "solana")]
    {
        use solana_define_syscall::{
            curve_constants::{BLS12_381_G1_BE, GROUP_OP_ADD},
            definitions::sol_curve_group_op,
        };
        let mut out = [0u8; 96];
        let rc = unsafe {
            sol_curve_group_op(
                BLS12_381_G1_BE,
                GROUP_OP_ADD,
                a.as_ptr(),
                b.as_ptr(),
                out.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(ProgramError::Custom(AudrenError::ProofVerificationFailed as u32));
        }
        Ok(out)
    }
    #[cfg(not(target_os = "solana"))]
    {
        let _ = (a, b);
        Err(ProgramError::Custom(AudrenError::ProofVerificationFailed as u32))
    }
}

/// Scalar-multiply an uncompressed BE BLS12-381 G1 point by a strictly canonical `< r` scalar
/// (`32 B` * `96 B` -> `96 B`), zero-skipping zero scalars and identity points.
#[inline(never)]
pub fn g1_mul_be(scalar: &[u8; 32], point: &[u8; 96]) -> Result<[u8; 96], ProgramError> {
    ensure_canonical_fr(scalar)?;
    if is_zero_32(scalar) || is_infinity_g1_96(point) {
        return Ok(BLS12_381_G1_INFINITY_UNCOMPRESSED);
    }
    #[cfg(target_os = "solana")]
    {
        use solana_define_syscall::{
            curve_constants::{BLS12_381_G1_BE, GROUP_OP_MUL},
            definitions::sol_curve_group_op,
        };
        let mut out = [0u8; 96];
        let rc = unsafe {
            sol_curve_group_op(
                BLS12_381_G1_BE,
                GROUP_OP_MUL,
                scalar.as_ptr(),
                point.as_ptr(),
                out.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(ProgramError::Custom(AudrenError::ProofVerificationFailed as u32));
        }
        Ok(out)
    }
    #[cfg(not(target_os = "solana"))]
    {
        let _ = (scalar, point);
        Err(ProgramError::Custom(AudrenError::ProofVerificationFailed as u32))
    }
}

/// Recompute `(A_global_live, A_global_stable)` (`48 B` compressed G1 each) from scratch for all
/// `52` uncompressed peaks stored in `TreeState` (`live_peaks`, `stable_peaks`) under compiled
/// `vk_id`, deduplicating `g1_mul_be` whenever `live_peaks[j] == stable_peaks[j]`.
#[inline(never)]
pub fn compute_a_global_pair_from_peaks(
    vk_id: u8,
    live_peaks_1664: &[u8],
    stable_peaks_1664: &[u8],
) -> Result<([u8; 48], [u8; 48]), ProgramError> {
    if live_peaks_1664.len() != TOTAL_PEAKS * 32 || stable_peaks_1664.len() != TOTAL_PEAKS * 32 {
        return Err(ProgramError::Custom(AudrenError::InvalidTree as u32));
    }
    let vk = get_vk_slot(vk_id)?;
    let mut acc_live = BLS12_381_G1_INFINITY_UNCOMPRESSED;
    let mut acc_stable = BLS12_381_G1_INFINITY_UNCOMPRESSED;
    let mut i = 0usize;
    while i < TOTAL_PEAKS {
        let mut s_live = [0u8; 32];
        let mut s_stable = [0u8; 32];
        s_live.copy_from_slice(&live_peaks_1664[i * 32..(i + 1) * 32]);
        s_stable.copy_from_slice(&stable_peaks_1664[i * 32..(i + 1) * 32]);
        ensure_canonical_fr(&s_live)?;
        ensure_canonical_fr(&s_stable)?;
        let live_nz = !is_zero_32(&s_live);
        let stable_nz = !is_zero_32(&s_stable);
        if live_nz && s_live == s_stable {
            let term = g1_mul_be(&s_live, &vk.ic_peaks[i])?;
            acc_live = g1_add_be(&acc_live, &term)?;
            acc_stable = g1_add_be(&acc_stable, &term)?;
        } else {
            if live_nz {
                let term = g1_mul_be(&s_live, &vk.ic_peaks[i])?;
                acc_live = g1_add_be(&acc_live, &term)?;
            }
            if stable_nz {
                let term = g1_mul_be(&s_stable, &vk.ic_peaks[i])?;
                acc_stable = g1_add_be(&acc_stable, &term)?;
            }
        }
        i += 1;
    }
    Ok((g1_compress_be(&acc_live), g1_compress_be(&acc_stable)))
}

/// Incrementally update `A_global` (`48 B` compressed G1) for `1..=4` changed peak slots under `vk_id`:
/// `A_global' = A_global + sum_k ((new_k - old_k) mod r) * IC_peaks[idx_k]`.
#[inline(never)]
pub fn update_a_global_delta(
    vk_id: u8,
    prev_a_global_48: &[u8; 48],
    deltas: &[PeakDelta],
) -> Result<[u8; 48], ProgramError> {
    let vk = get_vk_slot(vk_id)?;
    let mut acc = g1_decompress_be(prev_a_global_48)?;
    for d in deltas {
        let idx = d.global_idx as usize;
        if idx >= TOTAL_PEAKS {
            return Err(ProgramError::Custom(AudrenError::InvalidTree as u32));
        }
        let diff = fr_sub_be(&d.new_val, &d.old_val)?;
        if is_zero_32(&diff) {
            continue;
        }
        let term = g1_mul_be(&diff, &vk.ic_peaks[idx])?;
        acc = g1_add_be(&acc, &term)?;
    }
    Ok(g1_compress_be(&acc))
}

/// Verify a `192 B` compressed BLS12-381 Groth16 proof (`(-A)_48 || B_96 || C_48`) against
/// pre-accumulated `a_global_48` (`sum_{j=0..52} peak_j * IC_peaks[j]`) and `17` direct scalars.
///
/// Enforces the exact 3-pair prepared pairing check:
/// `e(-A, B) * e(L, gamma) * e(C, delta) == VK_E_NEG_ALPHA_BETA_GT` (`576 B`).
#[inline(never)]
pub fn verify_joinsplit_proof_192(
    vk_id: u8,
    proof_192: &[u8; GROTH16_PROOF_LEN],
    a_global_48: &[u8; 48],
    direct_scalars: &[[u8; 32]; DIRECT_SCALAR_INPUTS],
) -> Result<(), ProgramError> {
    let vk = get_vk_slot(vk_id)?;

    // 1. Decompress proof points (syscalls strictly check on-curve & prime-order subgroup).
    //    Reject identity proof components explicitly before pairing.
    let neg_a_48: &[u8; 48] = proof_192[0..48].try_into().unwrap();
    let b_96: &[u8; 96] = proof_192[48..144].try_into().unwrap();
    let c_48: &[u8; 48] = proof_192[144..192].try_into().unwrap();
    if *neg_a_48 == BLS12_381_G1_IDENTITY_COMPRESSED
        || *b_96 == BLS12_381_G2_IDENTITY_COMPRESSED
        || *c_48 == BLS12_381_G1_IDENTITY_COMPRESSED
    {
        return Err(ProgramError::Custom(AudrenError::ProofVerificationFailed as u32));
    }

    let neg_a = g1_decompress_be(neg_a_48)?;
    let b_g2 = g2_decompress_be(b_96)?;
    let c_g1 = g1_decompress_be(c_48)?;

    // 2. Accumulate `L = IC_0 + A_global + sum_{i=0..17} direct_scalars[i] * IC_direct[i]`.
    let a_global = g1_decompress_be(a_global_48)?;
    let mut prepared_l = g1_add_be(vk.ic_0, &a_global)?;
    let mut i = 0;
    while i < DIRECT_SCALAR_INPUTS {
        let s = &direct_scalars[i];
        ensure_canonical_fr(s)?;
        if !is_zero_32(s) {
            let term = g1_mul_be(s, &vk.ic_direct[i])?;
            prepared_l = g1_add_be(&prepared_l, &term)?;
        }
        i += 1;
    }

    // 3. Execute 3-pair pairing map and verify exact 576 B target GT equality.
    verify_3pair_pairing_eq(&vk, &neg_a, &b_g2, &prepared_l, &c_g1)
}

/// Separate stack frame for the 3-pair BLS12-381 pairing map (`288 + 576 + 576 = 1,440 B` stack).
#[inline(never)]
fn verify_3pair_pairing_eq(
    vk: &VkSlot,
    neg_a: &[u8; 96],
    b_g2: &[u8; 192],
    prepared_l: &[u8; 96],
    c_g1: &[u8; 96],
) -> Result<(), ProgramError> {
    #[cfg(target_os = "solana")]
    {
        use solana_define_syscall::{
            curve_constants::BLS12_381_BE, definitions::sol_curve_pairing_map,
        };
        let mut g1s = [0u8; 96 * 3];
        g1s[0..96].copy_from_slice(neg_a);
        g1s[96..192].copy_from_slice(prepared_l);
        g1s[192..288].copy_from_slice(c_g1);

        let mut g2s = [0u8; 192 * 3];
        g2s[0..192].copy_from_slice(b_g2);
        g2s[192..384].copy_from_slice(vk.gamma_g2);
        g2s[384..576].copy_from_slice(vk.delta_g2);

        let mut gt_out = [0u8; 576];
        let rc = unsafe {
            sol_curve_pairing_map(BLS12_381_BE, 3, g1s.as_ptr(), g2s.as_ptr(), gt_out.as_mut_ptr())
        };
        if rc != 0 || gt_out != *vk.e_neg_alpha_beta_gt {
            return Err(ProgramError::Custom(AudrenError::ProofVerificationFailed as u32));
        }
        Ok(())
    }
    #[cfg(not(target_os = "solana"))]
    {
        let _ = (vk, neg_a, b_g2, prepared_l, c_g1);
        Err(ProgramError::Custom(AudrenError::ProofVerificationFailed as u32))
    }
}

/// Verify a `Tag 0x18 TripSoundnessCanary` proof against the provably unsatisfiable instance
/// (`peaks = 0` => `A_global = identity`, `ctx_hash = canary_ctx`, `canary_flag = 1`).
#[inline(never)]
pub fn verify_soundness_canary_192(
    vk_id: u8,
    proof_192: &[u8; GROTH16_PROOF_LEN],
    canary_ctx: [u8; 32],
) -> Result<(), ProgramError> {
    let mut scalars = [[0u8; 32]; DIRECT_SCALAR_INPUTS];
    scalars[15] = canary_ctx;
    scalars[16] = u64_to_be32(1);
    verify_joinsplit_proof_192(vk_id, proof_192, &BLS12_381_G1_IDENTITY_COMPRESSED, &scalars)
}
