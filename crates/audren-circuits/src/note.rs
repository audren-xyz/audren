//! Canonical Audren v2 note commitments (separate-slot Poseidon2), key derivation,
//! 3-bundle-type constructors (`Deposit`, `Transact`, `ExecViaEscrow`), and position-bound nullifiers.

use ark_bls12_381::Fr;
use ark_ff::{AdditiveGroup, PrimeField};
use ark_r1cs_std::{
    alloc::AllocVar,
    boolean::Boolean,
    eq::EqGadget,
    fields::fp::FpVar,
    R1CSVar,
};
use ark_relations::r1cs::{ConstraintSystemRef, SynthesisError};
use audren_core::{
    instruction::ASSET_ID_DOMAIN, pack_deposit_amt_pos_be32, pack_exec_amounts_pos_be32,
    pack_public_amounts_mode_be32, DIRECT_SCALAR_INPUTS, DOMAIN_DEP_PRE, DOMAIN_DUMMY_NF,
    DOMAIN_EFF_BLIND, DOMAIN_EXEC_BUNDLE, DOMAIN_EX_NORFD, DOMAIN_EX_OUT, DOMAIN_EX_PRE,
    DOMAIN_EX_RFD, DOMAIN_EX_WITHRFD, DOMAIN_NF, DOMAIN_NF_INNER, DOMAIN_NK, DOMAIN_NOTE,
    DOMAIN_PAIR, DOMAIN_PAIR_NF, DOMAIN_PK, DOMAIN_RHO, DOMAIN_STEALTH, DOMAIN_TRIPLE,
};
use sha2::{Digest, Sha256};

use crate::poseidon::{domain_fr, fr_to_be_bytes, poseidon2_hash3, poseidon2_perm_t3, poseidon2_perm_t3_var};

/// Canonical BLS12-381 `asset_id` derived from a 32-byte Solana mint pubkey:
/// `asset_id = mask_to_fr_be(SHA-256("audren/pq1/asset" || mint_32))`.
#[inline]
pub fn derive_asset_id(mint: &[u8; 32]) -> Fr {
    let mut h = Sha256::new();
    h.update(ASSET_ID_DOMAIN);
    h.update(mint);
    let digest: [u8; 32] = h.finalize().into();
    let masked = audren_core::mask_to_fr_be(digest);
    Fr::from_be_bytes_mod_order(&masked)
}

/// Long-term spend public key: `spend_pk = P2(spend_sk, 0, DOMAIN_PK)`.
#[inline]
pub fn derive_spend_pk(spend_sk: Fr) -> Fr {
    poseidon2_hash3(spend_sk, Fr::from(0u64), domain_fr(&DOMAIN_PK))
}

/// Read-only nullifier key: `nk = P2(spend_sk, 0, DOMAIN_NK)`.
#[inline]
pub fn derive_nullifier_key(spend_sk: Fr) -> Fr {
    poseidon2_hash3(spend_sk, Fr::from(0u64), domain_fr(&DOMAIN_NK))
}

/// One-time stealth owner: `stealth_owner = P2(spend_pk, tweak, DOMAIN_STEALTH)`.
#[inline]
pub fn derive_stealth_owner(spend_pk: Fr, tweak: Fr) -> Fr {
    poseidon2_hash3(spend_pk, tweak, domain_fr(&DOMAIN_STEALTH))
}

/// Separate-slot multi-asset note commitment (immune to amount+blinding cancellation):
/// `pre = Perm(stealth_owner, asset_id, DOMAIN_NOTE)`
/// `cm  = Perm(pre[0] + amount, pre[1] + blinding, pre[2])[0]`.
#[inline]
pub fn compute_note_commitment(
    stealth_owner: Fr,
    asset_id: Fr,
    amount: u64,
    blinding: Fr,
) -> Fr {
    let pre = poseidon2_perm_t3([stealth_owner, asset_id, domain_fr(&DOMAIN_NOTE)]);
    poseidon2_perm_t3([pre[0] + Fr::from(amount), pre[1] + blinding, pre[2]])[0]
}

/// R1CS gadget for the separate-slot note commitment.
pub fn constrain_note_commitment(
    stealth_owner: &FpVar<Fr>,
    asset_id: &FpVar<Fr>,
    amount: &FpVar<Fr>,
    blinding: &FpVar<Fr>,
    rc: &[Fr; 192],
) -> Result<FpVar<Fr>, SynthesisError> {
    let pre = poseidon2_perm_t3_var(
        [
            stealth_owner.clone(),
            asset_id.clone(),
            FpVar::Constant(domain_fr(&DOMAIN_NOTE)),
        ],
        rc,
    )?;
    let out = poseidon2_perm_t3_var(
        [&pre[0] + amount, &pre[1] + blinding, pre[2].clone()],
        rc,
    )?;
    Ok(out[0].clone())
}

/// Zcash-style unique output blinding for `Transact` / `ExecViaEscrow` change slot `j ∈ {0, 1, 2}`:
/// `rho_j = P2(nf0, j, DOMAIN_RHO)`
/// `eff_blind_j = P2(blinding_j, rho_j, DOMAIN_EFF_BLIND)`.
#[inline]
pub fn compute_transact_eff_blinding(nf0: Fr, slot_j: u8, blinding: Fr) -> Fr {
    let rho = poseidon2_hash3(nf0, Fr::from(slot_j as u64), domain_fr(&DOMAIN_RHO));
    poseidon2_hash3(blinding, rho, domain_fr(&DOMAIN_EFF_BLIND))
}

/// Deposit pre-commitment computed off-chain (or in CPI):
/// `user_pre = P2(stealth_owner, blinding, DOMAIN_DEP_PRE)`.
#[inline]
pub fn compute_deposit_user_pre(stealth_owner: Fr, blinding: Fr) -> Fr {
    poseidon2_hash3(stealth_owner, blinding, domain_fr(&DOMAIN_DEP_PRE))
}

/// Deposit bundle hash computed on-chain (`1` Poseidon2 call with feed-forward + `0xD1 << 128` tag):
/// `B_dep = H(user_pre, asset_id, amount | (bundle_index << 64) | (0xD1 << 128))`.
#[inline]
pub fn compute_deposit_bundle(user_pre: Fr, asset_id: Fr, amount: u64, bundle_index: u64) -> Fr {
    let amt_pos = Fr::from_be_bytes_mod_order(&pack_deposit_amt_pos_be32(amount, bundle_index));
    poseidon2_hash3(user_pre, asset_id, amt_pos)
}

/// Pair commitment for slots `(0, 1)`: `pair01 = P2(cm0, cm1, DOMAIN_PAIR)`.
#[inline]
pub fn compute_pair01(cm0: Fr, cm1: Fr) -> Fr {
    poseidon2_hash3(cm0, cm1, domain_fr(&DOMAIN_PAIR))
}

/// Nullifier-bound pair commitment shared by `Transact` (`0x14`) and `ExecViaEscrow` (`0x15`):
/// `pair01_nf = P2(P2(cm0, cm1, DOMAIN_PAIR), nf0, DOMAIN_PAIR_NF)`.
///
/// Binding `nf0` directly into `B_inner` and `exec_pre` cryptographically authenticates EVERY field
/// of `SiblingRecord` (including `nf0`) against the public Merkle tree bundle leaf BEFORE decryption!
#[inline]
pub fn compute_pair01_nf(cm0: Fr, cm1: Fr, nf0: Fr) -> Fr {
    let pair01 = compute_pair01(cm0, cm1);
    poseidon2_hash3(pair01, nf0, domain_fr(&DOMAIN_PAIR_NF))
}

/// Transact 3-slot bundle hash (`B_inner = P2(P2(P2(cm0, cm1, D_PAIR), nf0, D_PAIR_NF), cm2, D_TRIPLE)`).
#[inline]
pub fn compute_transact_bundle(cm0: Fr, cm1: Fr, cm2: Fr, nf0: Fr) -> Fr {
    let pair01_nf = compute_pair01_nf(cm0, cm1, nf0);
    poseidon2_hash3(pair01_nf, cm2, domain_fr(&DOMAIN_TRIPLE))
}

/// ExecViaEscrow output & refund pre-commitments and bundle hash.
#[inline]
pub fn compute_exec_out_pre(stealth_owner: Fr, out_asset_id: Fr, out_blinding: Fr) -> Fr {
    let base = poseidon2_hash3(stealth_owner, out_asset_id, domain_fr(&DOMAIN_EX_PRE));
    poseidon2_hash3(base, out_blinding, domain_fr(&DOMAIN_EX_OUT))
}

#[inline]
pub fn compute_exec_rfd_pre(stealth_owner: Fr, in_asset_id: Fr, rfd_blinding: Fr) -> Fr {
    let base = poseidon2_hash3(stealth_owner, in_asset_id, domain_fr(&DOMAIN_EX_PRE));
    poseidon2_hash3(base, rfd_blinding, domain_fr(&DOMAIN_EX_RFD))
}

/// ExecViaEscrow pre-commitment binding `pair01_nf` (with producer `nf0`), `out_pre`, and `rfd_pre`.
#[inline]
pub fn compute_exec_pre(pair01_nf: Fr, out_pre: Fr, rfd_pre: Fr) -> Fr {
    let ex_no = poseidon2_hash3(pair01_nf, out_pre, domain_fr(&DOMAIN_EX_NORFD));
    poseidon2_hash3(ex_no, rfd_pre, domain_fr(&DOMAIN_EX_WITHRFD))
}

#[inline]
pub fn compute_exec_bundle(
    exec_pre: Fr,
    actual_out: u64,
    net_refund: u64,
    packed_pos: u64,
) -> Fr {
    let packed =
        Fr::from_be_bytes_mod_order(&pack_exec_amounts_pos_be32(actual_out, net_refund, packed_pos));
    poseidon2_hash3(exec_pre, packed, domain_fr(&DOMAIN_EXEC_BUNDLE))
}

/// Unified, sound bundle-content-and-slot-bound nullifier across ALL 3 bundle types:
/// `nf = P2(nk, P2(bundle_leaf, slot_in_bundle, DOMAIN_NF_INNER), DOMAIN_NF)`.
///
/// Uniqueness of `bundle_leaf`: Deposit and Exec leaves bind the on-chain assigned `bundle_index`;
/// Transact leaves bind output commitments whose effective blindings mix the unique spent `nf0`.
#[inline]
pub fn compute_real_nullifier(nk: Fr, bundle_leaf: Fr, slot_in_bundle: u8) -> Fr {
    let inner = poseidon2_hash3(
        bundle_leaf,
        Fr::from(slot_in_bundle as u64),
        domain_fr(&DOMAIN_NF_INNER),
    );
    poseidon2_hash3(nk, inner, domain_fr(&DOMAIN_NF))
}

/// Domain-separated dummy nullifier for an unused (`is_dummy == true`) input slot.
#[inline]
pub fn compute_dummy_nullifier(nk: Fr, blinding: Fr) -> Fr {
    poseidon2_hash3(nk, blinding, domain_fr(&DOMAIN_DUMMY_NF))
}

/// Pack `(public_amount_out, relayer_fee_amount, is_exec_mode)` into one `Fr`.
#[inline]
pub fn pack_public_amounts_mode(
    public_amount_out: u64,
    relayer_fee_amount: u64,
    is_exec_mode: bool,
) -> Fr {
    Fr::from_be_bytes_mod_order(&pack_public_amounts_mode_be32(
        public_amount_out,
        relayer_fee_amount,
        is_exec_mode,
    ))
}

/// R1CS gadget enforcing `value` fits strictly inside `[0, 2^BITS)` (`BITS <= 64`).
pub fn enforce_bits_range<const BITS: usize>(
    cs: ConstraintSystemRef<Fr>,
    value: &FpVar<Fr>,
) -> Result<Vec<Boolean<Fr>>, SynthesisError> {
    let val_u64 = value
        .value()
        .map(|f| {
            let bytes = fr_to_be_bytes(&f);
            u64::from_be_bytes(bytes[24..32].try_into().unwrap())
        })
        .unwrap_or(0);

    let mut bits = Vec::with_capacity(BITS);
    let mut reconstructed = FpVar::Constant(Fr::from(0u64));
    let mut coeff = Fr::from(1u64);
    for i in 0..BITS {
        let bit_val = ((val_u64 >> i) & 1) == 1;
        let bit = Boolean::new_witness(cs.clone(), || Ok(bit_val))?;
        reconstructed += FpVar::from(bit.clone()) * coeff;
        coeff.double_in_place();
        bits.push(bit);
    }
    value.enforce_equal(&reconstructed)?;
    Ok(bits)
}

/// Exact ordered 17 direct scalar public inputs verified alongside `A_global` (`52` uncompressed peaks).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinSplitDirectScalars {
    pub nf0: Fr,
    pub nf1: Fr,
    pub cm0: Fr,
    pub cm1: Fr,
    pub cm2: Fr,
    pub b_inner: Fr,
    pub exec_pre: Fr,
    pub out_pre: Fr,
    pub rfd_pre: Fr,
    pub public_asset_id: Fr,
    pub out_asset_id: Fr,
    pub out_stealth_owner: Fr,
    pub out_blinding: Fr,
    pub rfd_blinding: Fr,
    pub packed_amounts_mode: Fr,
    pub ctx_hash: Fr,
    pub canary_flag: Fr,
}

impl JoinSplitDirectScalars {
    #[inline]
    pub fn to_array(&self) -> [Fr; DIRECT_SCALAR_INPUTS] {
        [
            self.nf0,
            self.nf1,
            self.cm0,
            self.cm1,
            self.cm2,
            self.b_inner,
            self.exec_pre,
            self.out_pre,
            self.rfd_pre,
            self.public_asset_id,
            self.out_asset_id,
            self.out_stealth_owner,
            self.out_blinding,
            self.rfd_blinding,
            self.packed_amounts_mode,
            self.ctx_hash,
            self.canary_flag,
        ]
    }
}
