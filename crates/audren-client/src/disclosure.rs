//! Mode 1/2/3 Post-Quantum Selective Disclosure (`audren-balance-proof/v1`).
//!
//! - Mode 1: Single-payment disclosure receipt (proves a note commitment matches a disclosed amount/asset/blinding)
//! - Mode 2: Read-Only Viewing Key (`spend_pk`, `nk`, `self_ss`, `xwing_seed`) for full audit inspection without spend capability
//! - Mode 3: **Post-Quantum ZK Threshold Balance Proof** — proves live unspent shielded holdings `>= threshold`
//!   for a specific mint WITHOUT revealing exact balance or note secrets, using a real `SmallWood+GKR`
//!   proof bound to a domain-separated `ctx_hash` PLUS Depth-30 IMT non-membership witnesses for every proved note!

use audren_core::IMT_WITNESS_LEN;
use audren_prover::{prove_joinsplit, sha256_slices, verify_joinsplit};
use audren_stark_core::field::Kb;
use audren_stark_core::imt::verify_imt_non_membership;
use audren_stark_core::poseidon2::{digest_to_bytes, DigestKb};
use audren_stark_core::prover::HostSha256;
use audren_stark_core::witness::{InputNoteWitness, OptionAWitness, OutputNoteWitness};
use audren_stark_core::OptionAPublicInputs;

pub const DOM_MODE3_THRESHOLD: &[u8] = b"audren/pq/mode3_threshold|";

#[derive(Clone, Debug)]
pub struct ThresholdBalanceProof {
    pub proof: Vec<u8>,
    pub pub_bytes: [u8; audren_core::PUB_INPUT_LEN],
    pub imt_witness_0: [u8; IMT_WITNESS_LEN],
    pub imt_witness_1: [u8; IMT_WITNESS_LEN],
    pub threshold: u64,
    pub asset_id: [u8; 32],
    pub challenge: [u8; 32],
}

/// Generate a Mode 3 PQ ZK Threshold Balance Proof (`sum(input_notes) >= threshold`) hiding exact holdings!
#[allow(clippy::too_many_arguments)]
pub fn generate_mode3_threshold_proof(
    spend_sk: DigestKb,
    tx_asset_id: DigestKb,
    inputs: [InputNoteWitness; 2],
    cm_root: DigestKb,
    imt_witness_0: [u8; IMT_WITNESS_LEN],
    imt_witness_1: [u8; IMT_WITNESS_LEN],
    threshold: u64,
    challenge: [u8; 32],
    csprng_seed: [u8; 32],
) -> Option<ThresholdBalanceProof> {
    if threshold == 0 {
        return None;
    }
    let total = inputs[0].amount.checked_add(inputs[1].amount)?;
    let surplus = total.checked_sub(threshold)?;
    let ctx_hash = sha256_slices(&[
        DOM_MODE3_THRESHOLD,
        &digest_to_bytes(&tx_asset_id),
        &threshold.to_le_bytes(),
        &challenge,
    ]);
    let dummy_pk = core::array::from_fn(|i| Kb((i as u32) + 7));
    let dummy_bl = core::array::from_fn(|i| Kb((i as u32) + 19));
    let w = OptionAWitness {
        spend_sk,
        tx_asset_id,
        inputs,
        outputs: [
            // Surplus stays hidden inside output[0] while `pub_out == threshold` is publicly proven!
            OutputNoteWitness { recipient_pk: dummy_pk, amount: surplus, blind: dummy_bl },
            OutputNoteWitness { recipient_pk: dummy_pk, amount: 0, blind: dummy_bl },
            OutputNoteWitness { recipient_pk: dummy_pk, amount: 0, blind: dummy_bl },
        ],
        pub_out: threshold,
        fee: 0,
        ctx_hash,
    };
    let (proof, pub_in) = prove_joinsplit(2, &w, cm_root, csprng_seed)?;
    Some(ThresholdBalanceProof {
        proof,
        pub_bytes: pub_in.to_bytes(),
        imt_witness_0,
        imt_witness_1,
        threshold,
        asset_id: digest_to_bytes(&tx_asset_id),
        challenge,
    })
}

/// Generate a Mode 3 PQ ZK Threshold Balance Proof automatically deriving BOTH IMT non-membership witnesses
/// from the exact proven public-input nullifiers `(pi.nf0, pi.nf1)` against `imt` (works on populated IMTs!).
#[allow(clippy::too_many_arguments)]
pub fn generate_mode3_threshold_proof_with_imt(
    spend_sk: DigestKb,
    tx_asset_id: DigestKb,
    inputs: [InputNoteWitness; 2],
    cm_root: DigestKb,
    imt: &crate::trees::IndexedNullifierTree,
    threshold: u64,
    challenge: [u8; 32],
    csprng_seed: [u8; 32],
) -> Option<ThresholdBalanceProof> {
    if threshold == 0 {
        return None;
    }
    let total = inputs[0].amount.checked_add(inputs[1].amount)?;
    let surplus = total.checked_sub(threshold)?;
    let ctx_hash = sha256_slices(&[
        DOM_MODE3_THRESHOLD,
        &digest_to_bytes(&tx_asset_id),
        &threshold.to_le_bytes(),
        &challenge,
    ]);
    let dummy_pk = core::array::from_fn(|i| Kb((i as u32) + 7));
    let dummy_bl = core::array::from_fn(|i| Kb((i as u32) + 19));
    let w = OptionAWitness {
        spend_sk,
        tx_asset_id,
        inputs,
        outputs: [
            OutputNoteWitness { recipient_pk: dummy_pk, amount: surplus, blind: dummy_bl },
            OutputNoteWitness { recipient_pk: dummy_pk, amount: 0, blind: dummy_bl },
            OutputNoteWitness { recipient_pk: dummy_pk, amount: 0, blind: dummy_bl },
        ],
        pub_out: threshold,
        fee: 0,
        ctx_hash,
    };
    let (proof, pub_in) = prove_joinsplit(2, &w, cm_root, csprng_seed)?;
    let nf0 = digest_to_bytes(&pub_in.nf0);
    let nf1 = digest_to_bytes(&pub_in.nf1);
    let imt_witness_0 = imt.non_membership_witness(&nf0).ok()?;
    let imt_witness_1 = imt.non_membership_witness(&nf1).ok()?;
    Some(ThresholdBalanceProof {
        proof,
        pub_bytes: pub_in.to_bytes(),
        imt_witness_0,
        imt_witness_1,
        threshold,
        asset_id: digest_to_bytes(&tx_asset_id),
        challenge,
    })
}

/// Verify a Mode 3 PQ ZK Threshold Balance Proof offline against live `(cm_root, nf_root)` from `PoolState`!
pub fn verify_mode3_threshold_proof(
    tbp: &ThresholdBalanceProof,
    expected_cm_root: &[u8; 32],
    expected_nf_root: &[u8; 32],
) -> bool {
    let Some(pi) = OptionAPublicInputs::from_bytes(&tbp.pub_bytes) else {
        return false;
    };
    if digest_to_bytes(&pi.root) != *expected_cm_root {
        return false;
    }
    if digest_to_bytes(&pi.pub_asset_id) != tbp.asset_id || pi.pub_out != tbp.threshold || pi.fee != 0 {
        return false;
    }
    let exp_ctx = sha256_slices(&[
        DOM_MODE3_THRESHOLD,
        &tbp.asset_id,
        &tbp.threshold.to_le_bytes(),
        &tbp.challenge,
    ]);
    if pi.ctx_hash != exp_ctx {
        return false;
    }
    if verify_joinsplit(2, &tbp.proof, &tbp.pub_bytes).is_err() {
        return false;
    }
    let nf0 = digest_to_bytes(&pi.nf0);
    let nf1 = digest_to_bytes(&pi.nf1);
    if nf0 == nf1 {
        return false;
    }
    verify_imt_non_membership(&HostSha256, expected_nf_root, &nf0, &tbp.imt_witness_0)
        && verify_imt_non_membership(&HostSha256, expected_nf_root, &nf1, &tbp.imt_witness_1)
}
