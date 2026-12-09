//! In-program BLS12-381 `Poseidon2(t=3)` feed-forward wrappers (`audren_core::poseidon2` radix-2^29 kernel).
//!
//! Zero legacy BN-curve hash syscalls — every hash strictly rejects non-canonical inputs `>= r`
//! and applies standard Poseidon2 compression `Tr_1(Perm(a, b, c) + (a, b, c)) = (Perm(a, b, c)[0] + a) mod r` (ePrint 2023/323 §4.1).

use audren_core::{
    is_canonical_fr, pack_deposit_amt_pos_be32, pack_exec_amounts_pos_be32,
    poseidon2::{try_fr_sub_be, try_poseidon2_hash3},
    AudrenError, DOMAIN_EXEC_BUNDLE, DOMAIN_NODE,
};
use pinocchio::error::ProgramError;

#[inline(always)]
pub fn ensure_canonical_fr(bytes: &[u8; 32]) -> Result<(), ProgramError> {
    if is_canonical_fr(bytes) {
        Ok(())
    } else {
        Err(ProgramError::Custom(AudrenError::InvalidFieldElement as u32))
    }
}

#[inline(never)]
pub fn poseidon2_hash3(
    a: &[u8; 32],
    b: &[u8; 32],
    c: &[u8; 32],
) -> Result<[u8; 32], ProgramError> {
    try_poseidon2_hash3(a, b, c).ok_or(ProgramError::Custom(AudrenError::InvalidFieldElement as u32))
}

#[inline(always)]
pub fn fr_sub_be(a: &[u8; 32], b: &[u8; 32]) -> Result<[u8; 32], ProgramError> {
    try_fr_sub_be(a, b).ok_or(ProgramError::Custom(AudrenError::InvalidFieldElement as u32))
}

/// Deposit bundle hash (`1` Poseidon2 call on-chain):
/// `B_dep = H(user_pre, asset_id, committed_amount + (bundle_index << 64) + (0xD1 << 128))`.
#[inline(never)]
pub fn compute_deposit_bundle(
    user_pre: &[u8; 32],
    asset_id: &[u8; 32],
    committed_amount: u64,
    bundle_index: u64,
) -> Result<[u8; 32], ProgramError> {
    let amt_pos = pack_deposit_amt_pos_be32(committed_amount, bundle_index);
    poseidon2_hash3(user_pre, asset_id, &amt_pos)
}

/// ExecViaEscrow bundle hash (`1` Poseidon2 call on-chain):
/// `B_exec = H(exec_pre, actual_out + (net_refund << 64) + (bundle_index << 128), DOMAIN_EXEC_BUNDLE)`.
#[inline(never)]
pub fn compute_exec_bundle(
    exec_pre: &[u8; 32],
    actual_out: u64,
    net_refund: u64,
    bundle_index: u64,
) -> Result<[u8; 32], ProgramError> {
    let packed = pack_exec_amounts_pos_be32(actual_out, net_refund, bundle_index);
    poseidon2_hash3(exec_pre, &packed, &DOMAIN_EXEC_BUNDLE)
}

/// Regular Redundant Binary Forest internal node merge:
/// `H(left, right, DOMAIN_NODE)`.
#[inline(never)]
pub fn compute_forest_node(left: &[u8; 32], right: &[u8; 32]) -> Result<[u8; 32], ProgramError> {
    poseidon2_hash3(left, right, &DOMAIN_NODE)
}
