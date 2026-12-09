//! Sound Audren v2 2-in -> 3-out Multi-Asset Shielded Pool (MASP) BLS12-381 Groth16 circuit:
//! `JoinSplitRedundantForestCircuit` (unified `H = 26`, `52` pre-accumulated global peaks + `17`
//! direct scalar public inputs = `69` public inputs, fitting strictly inside `2^15`).

use ark_bls12_381::Fr;
use ark_ff::Field;
use ark_r1cs_std::{
    alloc::AllocVar,
    boolean::Boolean,
    eq::EqGadget,
    fields::{fp::FpVar, FieldVar},
    select::CondSelectGadget,
    R1CSVar,
};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use audren_core::{
    instruction::{BUNDLE_KIND_DEPOSIT, BUNDLE_KIND_EXEC, BUNDLE_KIND_TRANSACT},
    DOMAIN_DEP_PRE, DOMAIN_DUMMY_NF, DOMAIN_EFF_BLIND, DOMAIN_EXEC_BUNDLE, DOMAIN_EX_NORFD,
    DOMAIN_EX_OUT, DOMAIN_EX_PRE, DOMAIN_EX_RFD, DOMAIN_EX_WITHRFD, DOMAIN_NF, DOMAIN_NF_INNER,
    DOMAIN_NK, DOMAIN_NODE, DOMAIN_PAIR, DOMAIN_PAIR_NF, DOMAIN_PK, DOMAIN_RHO, DOMAIN_STEALTH,
    DOMAIN_TRIPLE, TOTAL_PEAKS,
};

use crate::{
    merkle::{ForestMerklePath, FOREST_PATH_STEPS},
    note::{
        compute_deposit_bundle, compute_deposit_user_pre, compute_dummy_nullifier,
        compute_exec_bundle, compute_exec_out_pre, compute_exec_pre, compute_exec_rfd_pre,
        compute_note_commitment, compute_pair01_nf, compute_real_nullifier,
        compute_transact_bundle, compute_transact_eff_blinding, constrain_note_commitment,
        derive_asset_id, derive_nullifier_key, derive_spend_pk, derive_stealth_owner,
        enforce_bits_range, pack_public_amounts_mode, JoinSplitDirectScalars,
    },
    poseidon::{domain_fr, poseidon2_dom_var, poseidon2_hash3_var, rc3_fr},
};

/// Input witness for one of the 2 spent shielded notes (supports Deposit, Transact, and Exec bundles).
#[derive(Clone)]
pub struct JoinSplitInputWitness {
    pub spend_sk: Fr,
    pub tweak: Fr,
    pub asset_id: Fr,
    pub amount: u64,
    /// Effective note blinding (for Transact/Exec change slots, `eff_blind = P2(blinding, rho_j)`;
    /// for Deposit and Exec dynamic out/refund slots, the note's direct blinding).
    pub blinding: Fr,
    pub is_dummy: bool,
    /// `0 = Deposit`, `1 = Transact`, `2 = ExecViaEscrow`.
    pub bundle_kind: u8,
    /// Slot inside bundle (`0` for Deposit; `0..=2` for Transact; `0..=3` for ExecViaEscrow).
    pub slot_in_bundle: u8,
    /// Global bundle index (`0..100_663_295`, 40-bit; hashed on-chain into Deposit & Exec bundles).
    pub bundle_index: u64,
    /// Bundle-opening siblings:
    /// - Deposit: `(0, 0, 0)`, `producer_nf0 = 0`
    /// - Transact slot 0/1: `(other_cm01, cm2, 0)` + `producer_nf0 = nf0`; slot 2: `(0, pair01_nf, 0)`
    /// - Exec slot 0/1: `(other_cm01, out_pre, rfd_pre)` + `producer_nf0 = nf0`;
    ///   slot 2: `(pair01_nf, 0, rfd_pre)`; slot 3: `(pair01_nf, out_pre, 0)`
    pub sib_a: Fr,
    pub sib_b: Fr,
    pub sib_c: Fr,
    /// Producer transaction's `nf0` (bound into `pair01_nf` for Transact & Exec slots 0/1; `0` otherwise).
    pub producer_nf0: Fr,
    /// For Exec bundles: the bundle's `actual_out` (ignored when `slot == 2`, where `amount` is used).
    pub exec_other_out_amount: u64,
    /// For Exec bundles: the bundle's `net_refund` (ignored when `slot == 3`, where `amount` is used).
    pub exec_other_rfd_amount: u64,
    /// Height-26 Regular Redundant Binary Forest inclusion path up to one of the `52` global peaks.
    pub merkle_path: ForestMerklePath,
}

impl core::fmt::Debug for JoinSplitInputWitness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JoinSplitInputWitness")
            .field("spend_sk", &"<redacted>")
            .field("tweak", &"<redacted>")
            .field("asset_id", &"<redacted>")
            .field("amount", &"<redacted>")
            .field("blinding", &"<redacted>")
            .field("is_dummy", &self.is_dummy)
            .field("bundle_kind", &self.bundle_kind)
            .field("slot_in_bundle", &self.slot_in_bundle)
            .field("bundle_index", &"<redacted>")
            .field("producer_nf0", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl JoinSplitInputWitness {
    pub fn dummy(spend_sk: Fr, asset_id: Fr, blinding: Fr) -> Self {
        Self {
            spend_sk,
            tweak: Fr::from(0u64),
            asset_id,
            amount: 0,
            blinding,
            is_dummy: true,
            bundle_kind: BUNDLE_KIND_DEPOSIT,
            slot_in_bundle: 0,
            bundle_index: 0,
            sib_a: Fr::from(0u64),
            sib_b: Fr::from(0u64),
            sib_c: Fr::from(0u64),
            producer_nf0: Fr::from(0u64),
            exec_other_out_amount: 0,
            exec_other_rfd_amount: 0,
            merkle_path: ForestMerklePath::default(),
        }
    }

    pub fn zeroize_secrets(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.spend_sk);
        zeroize::Zeroize::zeroize(&mut self.tweak);
        zeroize::Zeroize::zeroize(&mut self.asset_id);
        zeroize::Zeroize::zeroize(&mut self.amount);
        zeroize::Zeroize::zeroize(&mut self.blinding);
        zeroize::Zeroize::zeroize(&mut self.bundle_index);
        zeroize::Zeroize::zeroize(&mut self.sib_a);
        zeroize::Zeroize::zeroize(&mut self.sib_b);
        zeroize::Zeroize::zeroize(&mut self.sib_c);
        zeroize::Zeroize::zeroize(&mut self.producer_nf0);
        zeroize::Zeroize::zeroize(&mut self.exec_other_out_amount);
        zeroize::Zeroize::zeroize(&mut self.exec_other_rfd_amount);
        zeroize::Zeroize::zeroize(&mut self.merkle_path.peak_height);
        zeroize::Zeroize::zeroize(&mut self.merkle_path.peak_slot);
        for d in &mut self.merkle_path.dirs {
            *d = false;
        }
        for s in &mut self.merkle_path.siblings {
            zeroize::Zeroize::zeroize(s);
        }
    }
}

impl Drop for JoinSplitInputWitness {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl JoinSplitInputWitness {

    /// Reconstruct the exact bundle leaf hash `B` for this real input natively.
    pub fn compute_bundle_leaf(&self) -> Fr {
        let spend_pk = derive_spend_pk(self.spend_sk);
        let stealth = derive_stealth_owner(spend_pk, self.tweak);
        match self.bundle_kind {
            BUNDLE_KIND_DEPOSIT => {
                let user_pre = compute_deposit_user_pre(stealth, self.blinding);
                compute_deposit_bundle(user_pre, self.asset_id, self.amount, self.bundle_index)
            }
            BUNDLE_KIND_TRANSACT => {
                let cm = compute_note_commitment(stealth, self.asset_id, self.amount, self.blinding);
                match self.slot_in_bundle {
                    0 => compute_transact_bundle(cm, self.sib_a, self.sib_b, self.producer_nf0),
                    1 => compute_transact_bundle(self.sib_a, cm, self.sib_b, self.producer_nf0),
                    2 => {
                        crate::poseidon::poseidon2_hash3(self.sib_b, cm, domain_fr(&DOMAIN_TRIPLE))
                    }
                    _ => Fr::from(0u64),
                }
            }
            BUNDLE_KIND_EXEC => match self.slot_in_bundle {
                0 => {
                    let cm =
                        compute_note_commitment(stealth, self.asset_id, self.amount, self.blinding);
                    let pair01_nf = compute_pair01_nf(cm, self.sib_a, self.producer_nf0);
                    let ep = compute_exec_pre(pair01_nf, self.sib_b, self.sib_c);
                    compute_exec_bundle(
                        ep,
                        self.exec_other_out_amount,
                        self.exec_other_rfd_amount,
                        self.bundle_index,
                    )
                }
                1 => {
                    let cm =
                        compute_note_commitment(stealth, self.asset_id, self.amount, self.blinding);
                    let pair01_nf = compute_pair01_nf(self.sib_a, cm, self.producer_nf0);
                    let ep = compute_exec_pre(pair01_nf, self.sib_b, self.sib_c);
                    compute_exec_bundle(
                        ep,
                        self.exec_other_out_amount,
                        self.exec_other_rfd_amount,
                        self.bundle_index,
                    )
                }
                2 => {
                    let out_pre = compute_exec_out_pre(stealth, self.asset_id, self.blinding);
                    let ep = compute_exec_pre(self.sib_a, out_pre, self.sib_c);
                    compute_exec_bundle(
                        ep,
                        self.amount,
                        self.exec_other_rfd_amount,
                        self.bundle_index,
                    )
                }
                3 => {
                    let rfd_pre = compute_exec_rfd_pre(stealth, self.asset_id, self.blinding);
                    let ep = compute_exec_pre(self.sib_a, self.sib_b, rfd_pre);
                    compute_exec_bundle(
                        ep,
                        self.exec_other_out_amount,
                        self.amount,
                        self.bundle_index,
                    )
                }
                _ => Fr::from(0u64),
            },
            _ => Fr::from(0u64),
        }
    }
}

/// Output witness for one of the 3 shielded outputs.
#[derive(Clone)]
pub struct JoinSplitOutputWitness {
    pub is_active: bool,
    pub stealth_owner: Fr,
    pub asset_id: Fr,
    pub amount: u64,
    /// Raw sender-chosen blinding (in-circuit mixed with Zcash-style `rho_j = P2(nf0, j, D_RHO)`).
    pub blinding: Fr,
}

impl core::fmt::Debug for JoinSplitOutputWitness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JoinSplitOutputWitness")
            .field("is_active", &self.is_active)
            .field("stealth_owner", &"<redacted>")
            .field("asset_id", &"<redacted>")
            .field("amount", &"<redacted>")
            .field("blinding", &"<redacted>")
            .finish()
    }
}

impl JoinSplitOutputWitness {
    pub fn inactive(asset_id: Fr) -> Self {
        Self {
            is_active: false,
            stealth_owner: Fr::from(0u64),
            asset_id,
            amount: 0,
            blinding: Fr::from(0u64),
        }
    }

    pub fn zeroize_secrets(&mut self) {
        self.is_active = false;
        zeroize::Zeroize::zeroize(&mut self.stealth_owner);
        zeroize::Zeroize::zeroize(&mut self.asset_id);
        zeroize::Zeroize::zeroize(&mut self.amount);
        zeroize::Zeroize::zeroize(&mut self.blinding);
    }

    pub fn commitment_with_nf0(&self, nf0: Fr, slot_j: u8) -> Fr {
        if !self.is_active {
            return Fr::from(0u64);
        }
        let eff_blind = compute_transact_eff_blinding(nf0, slot_j, self.blinding);
        compute_note_commitment(self.stealth_owner, self.asset_id, self.amount, eff_blind)
    }
}

impl Drop for JoinSplitOutputWitness {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Optional `ExecViaEscrow` public statement parameters (`None` on `Transact`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecOutputParams {
    pub out_asset_id: Fr,
    pub out_stealth_owner: Fr,
    pub out_blinding: Fr,
    pub rfd_blinding: Fr,
}

/// Complete Audren v2 BLS12-381 `JoinSplitRedundantForestCircuit` witness (`52` peaks + `17` scalars).
#[derive(Clone)]
pub struct JoinSplitRedundantForestCircuit {
    /// All `52` global forest peaks (`H = 26`, 2 slots/level) pre-accumulated into `A_global`.
    pub peaks: Vec<Fr>,
    pub tx_asset_id: Fr,
    pub public_asset_id: Fr,
    pub public_amount_out: u64,
    pub relayer_fee_amount: u64,
    pub ctx_hash: Fr,
    pub omit_nf1: bool,
    pub exec_params: Option<ExecOutputParams>,
    pub canary_flag: Fr,
    pub inputs: [JoinSplitInputWitness; 2],
    pub outputs: [JoinSplitOutputWitness; 3],
}

impl core::fmt::Debug for JoinSplitRedundantForestCircuit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JoinSplitRedundantForestCircuit")
            .field("peaks_len", &self.peaks.len())
            .field("tx_asset_id", &"<redacted>")
            .field("public_asset_id", &self.public_asset_id)
            .field("public_amount_out", &self.public_amount_out)
            .field("relayer_fee_amount", &self.relayer_fee_amount)
            .field("ctx_hash", &self.ctx_hash)
            .field("omit_nf1", &self.omit_nf1)
            .field("exec_params", &self.exec_params)
            .field("canary_flag", &self.canary_flag)
            .field("inputs", &self.inputs)
            .field("outputs", &self.outputs)
            .finish()
    }
}

impl JoinSplitRedundantForestCircuit {
    pub fn zeroize_secrets(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.tx_asset_id);
        for inp in &mut self.inputs {
            inp.zeroize_secrets();
        }
        for out in &mut self.outputs {
            out.zeroize_secrets();
        }
    }

    /// Deterministic empty instance for Groth16 setup / R1CS synthesis (strictly satisfied).
    pub fn empty_for_setup() -> Self {
        let one = Fr::from(1u64);
        let zero = Fr::from(0u64);
        let inputs = [
            JoinSplitInputWitness::dummy(one, one, Fr::from(11u64)),
            JoinSplitInputWitness::dummy(one, one, Fr::from(22u64)),
        ];
        let outputs = [
            JoinSplitOutputWitness::inactive(one),
            JoinSplitOutputWitness::inactive(one),
            JoinSplitOutputWitness::inactive(one),
        ];
        Self {
            peaks: vec![zero; TOTAL_PEAKS],
            tx_asset_id: one,
            public_asset_id: zero,
            public_amount_out: 0,
            relayer_fee_amount: 0,
            ctx_hash: zero,
            omit_nf1: false,
            exec_params: None,
            canary_flag: zero,
            inputs,
            outputs,
        }
    }

    /// Compute the exact 17 direct scalar public inputs deterministically from this witness.
    pub fn direct_scalars(&self) -> JoinSplitDirectScalars {
        let mut nfs = [Fr::from(0u64); 2];
        for i in 0..2 {
            let inp = &self.inputs[i];
            let nk = derive_nullifier_key(inp.spend_sk);
            if i == 1 && self.omit_nf1 {
                nfs[1] = Fr::from(0u64);
            } else if inp.is_dummy {
                nfs[i] = compute_dummy_nullifier(nk, inp.blinding);
            } else {
                let leaf = inp.compute_bundle_leaf();
                nfs[i] = compute_real_nullifier(nk, leaf, inp.slot_in_bundle);
            }
        }
        let cms = [
            self.outputs[0].commitment_with_nf0(nfs[0], 0),
            self.outputs[1].commitment_with_nf0(nfs[0], 1),
            self.outputs[2].commitment_with_nf0(nfs[0], 2),
        ];
        let has_any_out =
            self.outputs[0].is_active || self.outputs[1].is_active || self.outputs[2].is_active;
        let pair01_nf = compute_pair01_nf(cms[0], cms[1], nfs[0]);
        let b_inner = if self.exec_params.is_none() && has_any_out {
            compute_transact_bundle(cms[0], cms[1], cms[2], nfs[0])
        } else {
            Fr::from(0u64)
        };
        let (is_exec_mode, out_asset_id, out_stealth_owner, out_blinding, rfd_blinding, exec_pre, out_pre, rfd_pre) =
            if let Some(ep) = self.exec_params {
                let op = compute_exec_out_pre(ep.out_stealth_owner, ep.out_asset_id, ep.out_blinding);
                let rp = compute_exec_rfd_pre(ep.out_stealth_owner, self.public_asset_id, ep.rfd_blinding);
                let ex = compute_exec_pre(pair01_nf, op, rp);
                (
                    true,
                    ep.out_asset_id,
                    ep.out_stealth_owner,
                    ep.out_blinding,
                    ep.rfd_blinding,
                    ex,
                    op,
                    rp,
                )
            } else {
                let z = Fr::from(0u64);
                (false, z, z, z, z, z, z, z)
            };

        JoinSplitDirectScalars {
            nf0: nfs[0],
            nf1: nfs[1],
            cm0: cms[0],
            cm1: cms[1],
            cm2: cms[2],
            b_inner,
            exec_pre,
            out_pre,
            rfd_pre,
            public_asset_id: self.public_asset_id,
            out_asset_id,
            out_stealth_owner,
            out_blinding,
            rfd_blinding,
            packed_amounts_mode: pack_public_amounts_mode(
                self.public_amount_out,
                self.relayer_fee_amount,
                is_exec_mode,
            ),
            ctx_hash: self.ctx_hash,
            canary_flag: self.canary_flag,
        }
    }

    /// Full ordered `69`-element Groth16 public input vector (`peaks[0..52] || direct_scalars[0..17]`).
    pub fn full_public_inputs(&self) -> Vec<Fr> {
        let mut out = Vec::with_capacity(audren_core::TOTAL_PUBLIC_INPUTS);
        out.extend_from_slice(&self.peaks);
        out.extend_from_slice(&self.direct_scalars().to_array());
        out
    }

    /// Realistic fully non-zero 2-in -> 3-out benchmark witness (no zero-MSM shortcuts).
    pub fn realistic_benchmark_instance() -> Self {
        let spend_sk = Fr::from(0x5544_3322_1100_9988u64);
        let spend_pk = derive_spend_pk(spend_sk);
        let asset_id = derive_asset_id(&[0xABu8; 32]);

        let mut forest = crate::merkle::RedundantForest::new();
        let tw0 = Fr::from(0x1111_2222_3333u64);
        let bl0 = Fr::from(0x4444_5555_6666u64);
        let st0 = derive_stealth_owner(spend_pk, tw0);
        let b0 = compute_deposit_bundle(compute_deposit_user_pre(st0, bl0), asset_id, 60_000_000, 0);
        forest.append(b0).unwrap();

        let tw1 = Fr::from(0x7777_8888_9999u64);
        let bl1 = Fr::from(0xAAAA_BBBB_CCCCu64);
        let st1 = derive_stealth_owner(spend_pk, tw1);
        let b1 = compute_deposit_bundle(compute_deposit_user_pre(st1, bl1), asset_id, 40_000_000, 1);
        forest.append(b1).unwrap();
        forest.append(Fr::from(999_999u64)).unwrap();

        let peaks = forest.peaks.to_vec();

        let bob_pk = derive_spend_pk(Fr::from(0x9876_5432_10FFu64));
        let relayer_pk = derive_spend_pk(Fr::from(0xDEAD_BEEF_CAFEu64));

        Self {
            peaks,
            tx_asset_id: asset_id,
            public_asset_id: Fr::from(0u64),
            public_amount_out: 0,
            relayer_fee_amount: 0,
            ctx_hash: Fr::from(42u64),
            omit_nf1: false,
            exec_params: None,
            canary_flag: Fr::from(0u64),
            inputs: [
                JoinSplitInputWitness {
                    spend_sk,
                    tweak: tw0,
                    asset_id,
                    amount: 60_000_000,
                    blinding: bl0,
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
                    spend_sk,
                    tweak: tw1,
                    asset_id,
                    amount: 40_000_000,
                    blinding: bl1,
                    is_dummy: false,
                    bundle_kind: BUNDLE_KIND_DEPOSIT,
                    slot_in_bundle: 0,
                    bundle_index: 1,
                    sib_a: Fr::from(0u64),
                    sib_b: Fr::from(0u64),
                    sib_c: Fr::from(0u64),
                    producer_nf0: Fr::from(0u64),
                    exec_other_out_amount: 0,
                    exec_other_rfd_amount: 0,
                    merkle_path: forest.witness(1).unwrap(),
                },
            ],
            outputs: [
                JoinSplitOutputWitness {
                    is_active: true,
                    stealth_owner: derive_stealth_owner(bob_pk, Fr::from(0x1001u64)),
                    asset_id,
                    amount: 75_000_000,
                    blinding: Fr::from(0x2001u64),
                },
                JoinSplitOutputWitness {
                    is_active: true,
                    stealth_owner: derive_stealth_owner(spend_pk, Fr::from(0x1002u64)),
                    asset_id,
                    amount: 24_750_000,
                    blinding: Fr::from(0x2002u64),
                },
                JoinSplitOutputWitness {
                    is_active: true,
                    stealth_owner: derive_stealth_owner(relayer_pk, Fr::from(0x1003u64)),
                    asset_id,
                    amount: 250_000,
                    blinding: Fr::from(0x2003u64),
                },
            ],
        }
    }
}

impl Drop for JoinSplitRedundantForestCircuit {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// 52-to-1 binary-tree mux over the `52` pre-accumulated global peak variables (`6` selector bits).
fn select_peak_var(
    vals: &[FpVar<Fr>],
    idx_bits: &[Boolean<Fr>],
) -> Result<FpVar<Fr>, SynthesisError> {
    let mut layer = vals.to_vec();
    for bit in idx_bits {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        let mut i = 0;
        while i < layer.len() {
            if i + 1 < layer.len() {
                next.push(bit.select(&layer[i + 1], &layer[i])?);
            } else {
                next.push(layer[i].clone());
            }
            i += 2;
        }
        layer = next;
        if layer.len() == 1 {
            break;
        }
    }
    Ok(layer[0].clone())
}

impl ConstraintSynthesizer<Fr> for JoinSplitRedundantForestCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        if self.peaks.len() != TOTAL_PEAKS {
            return Err(SynthesisError::AssignmentMissing);
        }
        let rc = rc3_fr();
        let zero = FpVar::Constant(Fr::from(0u64));
        let one = FpVar::Constant(Fr::from(1u64));
        let shift64 = FpVar::Constant(Fr::from(1u128 << 64));
        let shift128 = FpVar::Constant(Fr::from(1u128 << 64) * Fr::from(1u128 << 64));
        let dep_tag_shift128 =
            FpVar::Constant(Fr::from(0xD1u64) * Fr::from(1u128 << 64) * Fr::from(1u128 << 64));

        // 1. Allocate 52 public peak inputs (pre-accumulated on-chain into `A_global`)
        let mut peak_vars = Vec::with_capacity(TOTAL_PEAKS);
        for &p in &self.peaks {
            peak_vars.push(FpVar::new_input(cs.clone(), || Ok(p))?);
        }

        // 2. Allocate 17 direct scalar public inputs in canonical ABI order
        let scalars = self.direct_scalars();
        let nf0_pub = FpVar::new_input(cs.clone(), || Ok(scalars.nf0))?;
        let nf1_pub = FpVar::new_input(cs.clone(), || Ok(scalars.nf1))?;
        let cm0_pub = FpVar::new_input(cs.clone(), || Ok(scalars.cm0))?;
        let cm1_pub = FpVar::new_input(cs.clone(), || Ok(scalars.cm1))?;
        let cm2_pub = FpVar::new_input(cs.clone(), || Ok(scalars.cm2))?;
        let b_inner_pub = FpVar::new_input(cs.clone(), || Ok(scalars.b_inner))?;
        let exec_pre_pub = FpVar::new_input(cs.clone(), || Ok(scalars.exec_pre))?;
        let out_pre_pub = FpVar::new_input(cs.clone(), || Ok(scalars.out_pre))?;
        let rfd_pre_pub = FpVar::new_input(cs.clone(), || Ok(scalars.rfd_pre))?;
        let public_asset_pub = FpVar::new_input(cs.clone(), || Ok(scalars.public_asset_id))?;
        let out_asset_pub = FpVar::new_input(cs.clone(), || Ok(scalars.out_asset_id))?;
        let out_owner_pub = FpVar::new_input(cs.clone(), || Ok(scalars.out_stealth_owner))?;
        let out_blind_pub = FpVar::new_input(cs.clone(), || Ok(scalars.out_blinding))?;
        let rfd_blind_pub = FpVar::new_input(cs.clone(), || Ok(scalars.rfd_blinding))?;
        let packed_mode_pub = FpVar::new_input(cs.clone(), || Ok(scalars.packed_amounts_mode))?;
        let ctx_hash_pub = FpVar::new_input(cs.clone(), || Ok(scalars.ctx_hash))?;
        let canary_pub = FpVar::new_input(cs.clone(), || Ok(scalars.canary_flag))?;

        // Provably unsatisfiable soundness canary (`Tag 0x18` passes `canary_flag = 1`)
        canary_pub.enforce_equal(&zero)?;

        // Genuine quadratic reference to `ctx_hash` so its `gamma_abc_g1` entry is guaranteed non-zero
        let ctx_sq = &ctx_hash_pub * &ctx_hash_pub;
        let ctx_sq_copy = FpVar::new_witness(cs.clone(), || Ok(self.ctx_hash * self.ctx_hash))?;
        ctx_sq.enforce_equal(&ctx_sq_copy)?;

        // Transaction asset & public amount / mode decomposition
        let tx_asset_id = FpVar::new_witness(cs.clone(), || Ok(self.tx_asset_id))?;
        let tx_asset_inv = FpVar::new_witness(cs.clone(), || {
            Ok(self.tx_asset_id.inverse().unwrap_or(Fr::from(0u64)))
        })?;
        (&tx_asset_id * &tx_asset_inv).enforce_equal(&one)?;

        let public_amount_out =
            FpVar::new_witness(cs.clone(), || Ok(Fr::from(self.public_amount_out)))?;
        let relayer_fee_amount =
            FpVar::new_witness(cs.clone(), || Ok(Fr::from(self.relayer_fee_amount)))?;
        let is_exec_mode = Boolean::new_witness(cs.clone(), || Ok(self.exec_params.is_some()))?;
        let omit_nf1 = Boolean::new_witness(cs.clone(), || Ok(self.omit_nf1))?;

        let _ = enforce_bits_range::<64>(cs.clone(), &public_amount_out)?;
        let _ = enforce_bits_range::<64>(cs.clone(), &relayer_fee_amount)?;
        // Aggregate debit `public_amount_out + relayer_fee_amount` must fit in `u64` (matching
        // on-chain `checked_add` in both `Transact` and `ExecViaEscrow` handlers).
        let _ = enforce_bits_range::<64>(cs.clone(), &(&public_amount_out + &relayer_fee_amount))?;

        let recomputed_packed_mode = &public_amount_out
            + &relayer_fee_amount * &shift64
            + FpVar::from(is_exec_mode.clone()) * &shift128;
        recomputed_packed_mode.enforce_equal(&packed_mode_pub)?;

        // Strict public asset binding whenever public outflow, relayer fee, or ExecViaEscrow is active
        let pub_asset_diff = &public_asset_pub - &tx_asset_id;
        (&public_amount_out * &pub_asset_diff).enforce_equal(&zero)?;
        (&relayer_fee_amount * &pub_asset_diff).enforce_equal(&zero)?;
        (FpVar::from(is_exec_mode.clone()) * &pub_asset_diff).enforce_equal(&zero)?;

        // Statement alignment with on-chain `Transact` (`0x14`) & `ExecViaEscrow` (`0x15`):
        // - Private non-Exec mode (`!is_exec_mode && public_amount_out == 0`) forbids fee-only
        //   statements (`relayer_fee_amount == 0`) AND stale non-zero `public_asset_id == 0`.
        // - Exec mode (`is_exec_mode == 1`) requires strictly positive `public_amount_out >= 1`.
        let pub_amt_is_zero = public_amount_out.is_zero()?;
        let not_exec_mode_var = &one - FpVar::from(is_exec_mode.clone());
        let private_no_outflow = &not_exec_mode_var * FpVar::from(pub_amt_is_zero.clone());
        (&private_no_outflow * &relayer_fee_amount).enforce_equal(&zero)?;
        (&private_no_outflow * &public_asset_pub).enforce_equal(&zero)?;
        (FpVar::from(is_exec_mode.clone()) * FpVar::from(pub_amt_is_zero)).enforce_equal(&zero)?;

        // Precompute domain constants
        let d_pk = domain_fr(&DOMAIN_PK);
        let d_nk = domain_fr(&DOMAIN_NK);
        let d_stealth = domain_fr(&DOMAIN_STEALTH);
        let d_dep_pre = domain_fr(&DOMAIN_DEP_PRE);
        let d_pair = domain_fr(&DOMAIN_PAIR);
        let d_pair_nf = domain_fr(&DOMAIN_PAIR_NF);
        let d_triple = domain_fr(&DOMAIN_TRIPLE);
        let d_ex_pre = domain_fr(&DOMAIN_EX_PRE);
        let d_ex_out = domain_fr(&DOMAIN_EX_OUT);
        let d_ex_rfd = domain_fr(&DOMAIN_EX_RFD);
        let d_ex_norfd = domain_fr(&DOMAIN_EX_NORFD);
        let d_ex_withrfd = domain_fr(&DOMAIN_EX_WITHRFD);
        let d_exec_bundle = domain_fr(&DOMAIN_EXEC_BUNDLE);
        let d_nf_inner = domain_fr(&DOMAIN_NF_INNER);
        let d_nf = domain_fr(&DOMAIN_NF);
        let d_dummy_nf = domain_fr(&DOMAIN_DUMMY_NF);
        let d_node = domain_fr(&DOMAIN_NODE);
        let d_rho = domain_fr(&DOMAIN_RHO);
        let d_eff_blind = domain_fr(&DOMAIN_EFF_BLIND);

        // 3. Constrain 2 shielded inputs
        let nf_pubs = [nf0_pub.clone(), nf1_pub.clone()];
        let mut sum_in = FpVar::Constant(Fr::from(0u64));

        for (i, inp) in self.inputs.iter().enumerate() {
            let spend_sk = FpVar::new_witness(cs.clone(), || Ok(inp.spend_sk))?;
            let tweak = FpVar::new_witness(cs.clone(), || Ok(inp.tweak))?;
            let asset_id = FpVar::new_witness(cs.clone(), || Ok(inp.asset_id))?;
            let amount = FpVar::new_witness(cs.clone(), || Ok(Fr::from(inp.amount)))?;
            let blinding = FpVar::new_witness(cs.clone(), || Ok(inp.blinding))?;
            let is_dummy = Boolean::new_witness(cs.clone(), || Ok(inp.is_dummy))?;

            let checked_asset = FpVar::conditionally_select(&is_dummy, &tx_asset_id, &asset_id)?;
            checked_asset.enforce_equal(&tx_asset_id)?;

            let _ = enforce_bits_range::<64>(cs.clone(), &amount)?;
            let dummy_amt = FpVar::conditionally_select(&is_dummy, &amount, &zero)?;
            dummy_amt.enforce_equal(&zero)?;

            let bundle_index_var = FpVar::new_witness(cs.clone(), || Ok(Fr::from(inp.bundle_index)))?;
            let _ = enforce_bits_range::<40>(cs.clone(), &bundle_index_var)?;

            let spend_pk = poseidon2_dom_var(&spend_sk, &zero, d_pk, &rc)?;
            let nk = poseidon2_dom_var(&spend_sk, &zero, d_nk, &rc)?;
            let stealth = poseidon2_dom_var(&spend_pk, &tweak, d_stealth, &rc)?;
            let cm = constrain_note_commitment(&stealth, &asset_id, &amount, &blinding, &rc)?;

            // Hidden 3-bundle-type selector + path-derived slot bits (NEVER free!)
            let is_tx = Boolean::new_witness(cs.clone(), || Ok(inp.bundle_kind == BUNDLE_KIND_TRANSACT))?;
            let is_exec = Boolean::new_witness(cs.clone(), || Ok(inp.bundle_kind == BUNDLE_KIND_EXEC))?;
            (FpVar::from(is_tx.clone()) * FpVar::from(is_exec.clone())).enforce_equal(&zero)?;

            let s0 = Boolean::new_witness(cs.clone(), || Ok((inp.slot_in_bundle & 1) != 0))?;
            let s1 = Boolean::new_witness(cs.clone(), || Ok((inp.slot_in_bundle & 2) != 0))?;

            // Deposit forces s0 == 0 && s1 == 0; Transact forbids (s0 && s1)
            let is_dep_var = &one - FpVar::from(is_tx.clone()) - FpVar::from(is_exec.clone());
            (&is_dep_var * (FpVar::from(s0.clone()) + FpVar::from(s1.clone()))).enforce_equal(&zero)?;
            let s0_and_s1 = FpVar::from(s0.clone()) * FpVar::from(s1.clone());
            (FpVar::from(is_tx.clone()) * &s0_and_s1).enforce_equal(&zero)?;

            let sib_a = FpVar::new_witness(cs.clone(), || Ok(inp.sib_a))?;
            let sib_b = FpVar::new_witness(cs.clone(), || Ok(inp.sib_b))?;
            let sib_c = FpVar::new_witness(cs.clone(), || Ok(inp.sib_c))?;
            let producer_nf0 = FpVar::new_witness(cs.clone(), || Ok(inp.producer_nf0))?;

            // Kind 0 (Deposit): B_dep = H(P2(stealth, blind, D_DEP_PRE), asset_id, amount + bundle_index * 2^64 + 0xD1 * 2^128)
            let user_pre = poseidon2_dom_var(&stealth, &blinding, d_dep_pre, &rc)?;
            let amt_pos = &amount + &bundle_index_var * &shift64 + &dep_tag_shift128;
            let b_dep = poseidon2_hash3_var(&user_pre, &asset_id, &amt_pos, &rc)?;

            // Shared nullifier-bound pair01_nf for Transact (slot 0/1) & Exec (change slot 0/1)
            let left01 = s0.select(&sib_a, &cm)?;
            let right01 = s0.select(&cm, &sib_a)?;
            let pair01_raw = poseidon2_dom_var(&left01, &right01, d_pair, &rc)?;
            let pair01_nf = poseidon2_dom_var(&pair01_raw, &producer_nf0, d_pair_nf, &rc)?;

            // Kind 1 (Transact): B_tx = P2(top_l, top_r, D_TRIPLE)
            let top_l = s1.select(&sib_b, &pair01_nf)?;
            let top_r = s1.select(&cm, &sib_b)?;
            let b_tx = poseidon2_dom_var(&top_l, &top_r, d_triple, &rc)?;

            // Kind 2 (ExecViaEscrow, all 4 slots: 0=chg0, 1=chg1, 2=dyn_out, 3=dyn_rfd)
            let ex_base = poseidon2_dom_var(&stealth, &asset_id, d_ex_pre, &rc)?;
            let ex_dom_var = s0.select(&FpVar::Constant(d_ex_rfd), &FpVar::Constant(d_ex_out))?;
            let dyn_pre = poseidon2_hash3_var(&ex_base, &blinding, &ex_dom_var, &rc)?;

            let is_slot2 = s1.clone() & (!s0.clone());
            let is_slot3 = s1.clone() & s0.clone();

            let pair01_e = s1.select(&sib_a, &pair01_nf)?;
            let slot2_val = is_slot2.select(&dyn_pre, &sib_b)?;
            let ex_no_e = poseidon2_dom_var(&pair01_e, &slot2_val, d_ex_norfd, &rc)?;
            let slot3_val = is_slot3.select(&dyn_pre, &sib_c)?;
            let ex_with_e = poseidon2_dom_var(&ex_no_e, &slot3_val, d_ex_withrfd, &rc)?;

            let other_out_amt =
                FpVar::new_witness(cs.clone(), || Ok(Fr::from(inp.exec_other_out_amount)))?;
            let other_rfd_amt =
                FpVar::new_witness(cs.clone(), || Ok(Fr::from(inp.exec_other_rfd_amount)))?;
            let _ = enforce_bits_range::<64>(cs.clone(), &other_out_amt)?;
            let _ = enforce_bits_range::<64>(cs.clone(), &other_rfd_amt)?;

            let eff_out_amt = is_slot2.select(&amount, &other_out_amt)?;
            let eff_rfd_amt = is_slot3.select(&amount, &other_rfd_amt)?;
            let exec_packed = &eff_out_amt + &eff_rfd_amt * &shift64 + &bundle_index_var * &shift128;
            let b_exec = poseidon2_dom_var(&ex_with_e, &exec_packed, d_exec_bundle, &rc)?;

            let b_tx_or_dep = is_tx.select(&b_tx, &b_dep)?;
            let bundle_leaf = is_exec.select(&b_exec, &b_tx_or_dep)?;

            // Constrained slot tag & nullifier
            let slot_val = FpVar::from(s0) + FpVar::from(s1) * FpVar::Constant(Fr::from(2u64));
            let nf_inner = poseidon2_dom_var(&bundle_leaf, &slot_val, d_nf_inner, &rc)?;
            let real_nf = poseidon2_dom_var(&nk, &nf_inner, d_nf, &rc)?;
            let dummy_nf = poseidon2_dom_var(&nk, &blinding, d_dummy_nf, &rc)?;
            let raw_nf = is_dummy.select(&dummy_nf, &real_nf)?;

            if i == 0 {
                let nf0_inv = FpVar::new_witness(cs.clone(), || {
                    Ok(raw_nf.value()?.inverse().unwrap_or(Fr::from(0u64)))
                })?;
                (&raw_nf * &nf0_inv).enforce_equal(&one)?;
                raw_nf.enforce_equal(&nf_pubs[0])?;
            } else {
                let not_dummy1 = &one - FpVar::from(is_dummy.clone());
                (FpVar::from(omit_nf1.clone()) * &not_dummy1).enforce_equal(&zero)?;
                let final_nf1 = omit_nf1.select(&zero, &raw_nf)?;
                let nf1_nz_check = omit_nf1.select(&one, &final_nf1)?;
                let nf1_nz_inv = FpVar::new_witness(cs.clone(), || {
                    Ok(nf1_nz_check.value()?.inverse().unwrap_or(Fr::from(0u64)))
                })?;
                (&nf1_nz_check * &nf1_nz_inv).enforce_equal(&one)?;
                final_nf1.enforce_equal(&nf_pubs[1])?;
            }

            // Height-26 Regular Redundant Binary Forest inclusion proof (25 binary steps)
            let mut cur = bundle_leaf;
            let mut prev_active: Option<Boolean<Fr>> = None;
            let mut height_var = FpVar::Constant(Fr::from(0u64));
            for h in 0..FOREST_PATH_STEPS {
                let sib = FpVar::new_witness(cs.clone(), || Ok(inp.merkle_path.siblings[h]))?;
                let dir = Boolean::new_witness(cs.clone(), || Ok(inp.merkle_path.dirs[h]))?;
                let active =
                    Boolean::new_witness(cs.clone(), || Ok(h < inp.merkle_path.peak_height as usize))?;
                // Enforce prefix property: `active[h] == 1 => active[h-1] == 1`
                if let Some(prev) = prev_active {
                    let not_prev = &one - FpVar::from(prev);
                    (FpVar::from(active.clone()) * &not_prev).enforce_equal(&zero)?;
                }
                prev_active = Some(active.clone());
                height_var += FpVar::from(active.clone());

                let left = dir.select(&sib, &cur)?;
                let right = dir.select(&cur, &sib)?;
                let parent = poseidon2_dom_var(&left, &right, d_node, &rc)?;
                cur = active.select(&parent, &cur)?;
            }

            // Canonical peak index binding: `sel_idx == height * 2 + peak_slot` (`< 52`, 6 bits!)
            let slot_bit = Boolean::new_witness(cs.clone(), || Ok((inp.merkle_path.peak_slot & 1) == 1))?;
            let canonical_peak_idx =
                &height_var * FpVar::Constant(Fr::from(2u64)) + FpVar::from(slot_bit);

            let peak_idx_usize = inp.merkle_path.peak_index();
            let mut sel_bits = Vec::with_capacity(6);
            let mut sel_idx_var = FpVar::Constant(Fr::from(0u64));
            for b in 0..6 {
                let bit = Boolean::new_witness(cs.clone(), || Ok(((peak_idx_usize >> b) & 1) == 1))?;
                sel_idx_var += FpVar::from(bit.clone()) * FpVar::Constant(Fr::from(1u64 << b));
                sel_bits.push(bit);
            }
            sel_idx_var.enforce_equal(&canonical_peak_idx)?;

            let expected_peak = select_peak_var(&peak_vars, &sel_bits)?;
            // Enforce non-zero selected peak AND exact root equality whenever `!is_dummy`
            let peak_nz_check = is_dummy.select(&one, &expected_peak)?;
            let peak_nz_inv = FpVar::new_witness(cs.clone(), || {
                Ok(peak_nz_check.value()?.inverse().unwrap_or(Fr::from(0u64)))
            })?;
            (&peak_nz_check * &peak_nz_inv).enforce_equal(&one)?;

            let root_check = is_dummy.select(&expected_peak, &cur)?;
            root_check.enforce_equal(&expected_peak)?;

            sum_in += amount;
        }

        // Strict distinct nullifiers (`nf0 != nf1`)
        let nf_diff = &nf0_pub - &nf1_pub;
        let nf_diff_inv = FpVar::new_witness(cs.clone(), || {
            Ok((scalars.nf0 - scalars.nf1).inverse().unwrap_or(Fr::from(0u64)))
        })?;
        (&nf_diff * &nf_diff_inv).enforce_equal(&one)?;

        // 4. Constrain 3 shielded outputs with Zcash-style `rho_j = P2(nf0, j, D_RHO)`
        let cm_pubs = [cm0_pub, cm1_pub, cm2_pub];
        let mut sum_out = FpVar::Constant(Fr::from(0u64));
        let mut out_active_vars = Vec::with_capacity(3);
        let mut final_cms = Vec::with_capacity(3);

        for (j, out) in self.outputs.iter().enumerate() {
            let is_active = Boolean::new_witness(cs.clone(), || Ok(out.is_active))?;
            let out_owner = FpVar::new_witness(cs.clone(), || Ok(out.stealth_owner))?;
            let out_asset = FpVar::new_witness(cs.clone(), || Ok(out.asset_id))?;
            let out_amount = FpVar::new_witness(cs.clone(), || Ok(Fr::from(out.amount)))?;
            let out_blind = FpVar::new_witness(cs.clone(), || Ok(out.blinding))?;

            if j == 2 {
                // ExecViaEscrow has at most 2 change outputs (`cm2` must be inactive in exec mode)
                (FpVar::from(is_exec_mode.clone()) * FpVar::from(is_active.clone()))
                    .enforce_equal(&zero)?;
            }
            let _ = enforce_bits_range::<64>(cs.clone(), &out_amount)?;
            // Inactive outputs must have `amount == 0` and `cm == 0`; active outputs must have
            // strictly positive `amount >= 1` (eliminating 0-value output spam at the circuit level).
            let inactive_amt = is_active.select(&zero, &out_amount)?;
            inactive_amt.enforce_equal(&zero)?;
            let out_amt_is_zero = out_amount.is_zero()?;
            (FpVar::from(is_active.clone()) * FpVar::from(out_amt_is_zero)).enforce_equal(&zero)?;
            let checked_out_asset = is_active.select(&out_asset, &tx_asset_id)?;
            checked_out_asset.enforce_equal(&tx_asset_id)?;

            let rho = poseidon2_dom_var(&nf0_pub, &FpVar::Constant(Fr::from(j as u64)), d_rho, &rc)?;
            let eff_blind = poseidon2_dom_var(&out_blind, &rho, d_eff_blind, &rc)?;
            let raw_cm = constrain_note_commitment(&out_owner, &out_asset, &out_amount, &eff_blind, &rc)?;
            let final_cm = is_active.select(&raw_cm, &zero)?;
            final_cm.enforce_equal(&cm_pubs[j])?;

            sum_out += out_amount;
            out_active_vars.push(is_active);
            final_cms.push(final_cm);
        }

        // Strict value conservation: `sum_in == sum_out + public_amount_out + relayer_fee_amount`
        sum_in.enforce_equal(&(&sum_out + &public_amount_out + &relayer_fee_amount))?;

        // Verified Transact bundle leaf `b_inner` (`0` iff all 3 outputs inactive OR `is_exec_mode`)
        let has_any_out =
            out_active_vars[0].clone() | out_active_vars[1].clone() | out_active_vars[2].clone();
        let has_transact_out = (!is_exec_mode.clone()) & has_any_out;
        let pair01_raw_out = poseidon2_dom_var(&final_cms[0], &final_cms[1], d_pair, &rc)?;
        let pair01_out = poseidon2_dom_var(&pair01_raw_out, &nf0_pub, d_pair_nf, &rc)?;
        let raw_b_inner = poseidon2_dom_var(&pair01_out, &final_cms[2], d_triple, &rc)?;
        let expected_b_inner = has_transact_out.select(&raw_b_inner, &zero)?;
        expected_b_inner.enforce_equal(&b_inner_pub)?;

        // 5. ExecViaEscrow verified pre-commitments (`0`-clamped when `!is_exec_mode` -> 0 CU on Transact!)
        let raw_out_pre = poseidon2_dom_var(
            &poseidon2_dom_var(&out_owner_pub, &out_asset_pub, d_ex_pre, &rc)?,
            &out_blind_pub,
            d_ex_out,
            &rc,
        )?;
        let raw_rfd_pre = poseidon2_dom_var(
            &poseidon2_dom_var(&out_owner_pub, &public_asset_pub, d_ex_pre, &rc)?,
            &rfd_blind_pub,
            d_ex_rfd,
            &rc,
        )?;
        let raw_ex_no = poseidon2_dom_var(&pair01_out, &raw_out_pre, d_ex_norfd, &rc)?;
        let raw_exec_pre = poseidon2_dom_var(&raw_ex_no, &raw_rfd_pre, d_ex_withrfd, &rc)?;

        is_exec_mode.select(&raw_exec_pre, &zero)?.enforce_equal(&exec_pre_pub)?;
        is_exec_mode.select(&raw_out_pre, &zero)?.enforce_equal(&out_pre_pub)?;
        is_exec_mode.select(&raw_rfd_pre, &zero)?.enforce_equal(&rfd_pre_pub)?;

        // Zero-clamp Exec public fields when `!is_exec_mode`
        let not_exec = &one - FpVar::from(is_exec_mode);
        (&not_exec * &out_asset_pub).enforce_equal(&zero)?;
        (&not_exec * &out_owner_pub).enforce_equal(&zero)?;
        (&not_exec * &out_blind_pub).enforce_equal(&zero)?;
        (&not_exec * &rfd_blind_pub).enforce_equal(&zero)?;

        Ok(())
    }
}
