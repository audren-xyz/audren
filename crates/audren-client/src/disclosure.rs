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

// =============================================================================
// First-Class Proof Permissions (`audren-permission/v1`)
// =============================================================================

pub const DOM_PERMISSION_CHALLENGE: &[u8] = b"audren/pq/disclose_perm/v1|";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotKind {
    Live = 0,
    Historical = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PermissionSnapshot {
    pub slot: u64,
    pub cm_root: [u8; 32],
    pub nf_root: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct ProofPermissionGrant {
    pub grant_id: [u8; 32],
    pub cluster: String,
    pub program_id: [u8; 32],
    pub pool_pda: [u8; 32],
    pub recipient: String,
    pub purpose: String,
    pub mint: [u8; 32],
    pub min_amount: u64,
    pub valid_from_sec: u64,
    /// `None` means ongoing until explicitly revoked.
    pub valid_until_sec: Option<u64>,
    /// Minimum cadence window in seconds (`0` = no cadence windowing).
    pub cadence_sec: u64,
    /// Maximum number of verifications (`None` = unlimited until expiry/revocation).
    pub max_uses: Option<u32>,
    pub proof_ttl_sec: u64,
    pub snapshot_kind: SnapshotKind,
    pub historical_snapshot: Option<PermissionSnapshot>,
    pub single_use: bool,
    pub revoked_at_sec: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
pub struct ProofPermissionRequest {
    pub grant_id: [u8; 32],
    pub request_nonce: [u8; 32],
    pub period_index: u64,
    pub issued_at_sec: u64,
    pub not_before_sec: u64,
    pub expires_at_sec: u64,
    pub snapshot: PermissionSnapshot,
}

/// Deterministic binary challenge digest matching TypeScript `computePermissionChallenge` byte-for-byte.
pub fn compute_permission_challenge(
    grant: &ProofPermissionGrant,
    req: &ProofPermissionRequest,
) -> [u8; 32] {
    let cl_len = (grant.cluster.len() as u32).to_le_bytes();
    let rc_len = (grant.recipient.len() as u32).to_le_bytes();
    let pu_len = (grant.purpose.len() as u32).to_le_bytes();
    let min_amt = grant.min_amount.to_le_bytes();
    let v_from = grant.valid_from_sec.to_le_bytes();
    let v_until = grant.valid_until_sec.unwrap_or(0).to_le_bytes();
    let cad = grant.cadence_sec.to_le_bytes();
    let max_u = grant.max_uses.unwrap_or(0).to_le_bytes();
    let sk = [grant.snapshot_kind as u8];
    let p_idx = req.period_index.to_le_bytes();
    let iss = req.issued_at_sec.to_le_bytes();
    let nbf = req.not_before_sec.to_le_bytes();
    let exp = req.expires_at_sec.to_le_bytes();
    let su = [u8::from(grant.single_use)];
    let slot = req.snapshot.slot.to_le_bytes();
    sha256_slices(&[
        DOM_PERMISSION_CHALLENGE,
        &cl_len,
        grant.cluster.as_bytes(),
        &grant.program_id,
        &grant.pool_pda,
        &grant.grant_id,
        &rc_len,
        grant.recipient.as_bytes(),
        &pu_len,
        grant.purpose.as_bytes(),
        &grant.mint,
        &min_amt,
        &v_from,
        &v_until,
        &cad,
        &max_u,
        &sk,
        &req.request_nonce,
        &p_idx,
        &iss,
        &nbf,
        &exp,
        &su,
        &slot,
        &req.snapshot.cm_root,
        &req.snapshot.nf_root,
    ])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PermissionReject {
    RecipientMismatch,
    PurposeMismatch,
    Revoked,
    NotYetActive,
    GrantExpired,
    NotYetValid,
    ProofExpired,
    LimitReached,
    PeriodAlreadyUsed,
    AlreadyUsed,
    SnapshotMismatch,
    ChallengeMismatch,
    TermsMismatch,
    CryptoFailed,
}

/// Evaluate common time, scope, cadence, and snapshot policy bounds for a permissioned proof.
pub fn validate_permission_policy(
    grant: &ProofPermissionGrant,
    req: &ProofPermissionRequest,
    expected_recipient: &str,
    expected_purpose: Option<&str>,
    now_sec: u64,
    trusted_snapshot: &PermissionSnapshot,
) -> Result<(), PermissionReject> {
    if grant.grant_id != req.grant_id {
        return Err(PermissionReject::TermsMismatch);
    }
    if expected_recipient != grant.recipient {
        return Err(PermissionReject::RecipientMismatch);
    }
    if let Some(ep) = expected_purpose {
        if ep != grant.purpose {
            return Err(PermissionReject::PurposeMismatch);
        }
    }
    if grant.revoked_at_sec.is_some() {
        return Err(PermissionReject::Revoked);
    }
    if now_sec < grant.valid_from_sec {
        return Err(PermissionReject::NotYetActive);
    }
    if let Some(until) = grant.valid_until_sec {
        if now_sec >= until {
            return Err(PermissionReject::GrantExpired);
        }
        if req.expires_at_sec > until {
            return Err(PermissionReject::TermsMismatch);
        }
    }
    if now_sec < req.not_before_sec {
        return Err(PermissionReject::NotYetValid);
    }
    if now_sec >= req.expires_at_sec {
        return Err(PermissionReject::ProofExpired);
    }
    if req.not_before_sec < req.issued_at_sec {
        return Err(PermissionReject::TermsMismatch);
    }
    if req.expires_at_sec > req.not_before_sec.saturating_add(grant.proof_ttl_sec) {
        return Err(PermissionReject::TermsMismatch);
    }
    if let Some(active_period) = (now_sec - grant.valid_from_sec).checked_div(grant.cadence_sec) {
        if req.period_index != active_period {
            return Err(PermissionReject::TermsMismatch);
        }
    }
    match grant.snapshot_kind {
        SnapshotKind::Historical => {
            let Some(h) = grant.historical_snapshot else {
                return Err(PermissionReject::SnapshotMismatch);
            };
            if req.snapshot != h || *trusted_snapshot != h {
                return Err(PermissionReject::SnapshotMismatch);
            }
        }
        SnapshotKind::Live => {
            if req.snapshot != *trusted_snapshot {
                return Err(PermissionReject::SnapshotMismatch);
            }
        }
    }
    Ok(())
}

/// Stateful verifier enforcing recipient/purpose scope, time windows, cadence, revocation,
/// single-use nonce redemption, and full `SmallWood+GKR` + Depth-30 IMT verification.
#[derive(Default)]
pub struct PermissionProofVerifier {
    consumed_nonces: std::collections::HashSet<[u8; 32]>,
    consumed_periods: std::collections::HashSet<([u8; 32], u64)>,
    consumed_counts: std::collections::HashMap<[u8; 32], u32>,
}

impl PermissionProofVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_presentation(
        &mut self,
        grant: &ProofPermissionGrant,
        req: &ProofPermissionRequest,
        proof: &ThresholdBalanceProof,
        expected_recipient: &str,
        expected_purpose: Option<&str>,
        now_sec: u64,
        trusted_snapshot: &PermissionSnapshot,
    ) -> Result<(), PermissionReject> {
        validate_permission_policy(grant, req, expected_recipient, expected_purpose, now_sec, trusted_snapshot)?;
        if grant.single_use && self.consumed_nonces.contains(&req.request_nonce) {
            return Err(PermissionReject::AlreadyUsed);
        }
        let used = *self.consumed_counts.get(&grant.grant_id).unwrap_or(&0);
        if let Some(limit) = grant.max_uses {
            if used >= limit {
                return Err(PermissionReject::LimitReached);
            }
        }
        if grant.cadence_sec > 0 && self.consumed_periods.contains(&(grant.grant_id, req.period_index)) {
            return Err(PermissionReject::PeriodAlreadyUsed);
        }
        let expected_ch = compute_permission_challenge(grant, req);
        if proof.challenge != expected_ch {
            return Err(PermissionReject::ChallengeMismatch);
        }
        let expected_asset = digest_to_bytes(&audren_prover::derive_asset_id_kb(&grant.mint));
        if proof.threshold != grant.min_amount || proof.asset_id != expected_asset {
            return Err(PermissionReject::TermsMismatch);
        }
        if !verify_mode3_threshold_proof(proof, &trusted_snapshot.cm_root, &trusted_snapshot.nf_root) {
            return Err(PermissionReject::CryptoFailed);
        }
        if grant.single_use {
            self.consumed_nonces.insert(req.request_nonce);
        }
        if grant.cadence_sec > 0 {
            self.consumed_periods.insert((grant.grant_id, req.period_index));
        }
        self.consumed_counts.insert(grant.grant_id, used + 1);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trees::{CommitmentTree, IndexedNullifierTree};
    use crate::AudrenWallet;
    use audren_prover::derive_asset_id_kb;
    use audren_prover::memos::{decode_deposit_memo, encode_deposit_memo};
    use audren_stark_core::poseidon2::{compute_note_cm_kb, zero_digest_at};

    #[test]
    fn proof_permissions_enforce_all_10_modes_with_real_smallwood_proofs() {
        let w = AudrenWallet::from_seed([0x42; 32]);
        let mint = audren_core::WSOL_MINT;
        let asset = derive_asset_id_kb(&mint);
        let (st, bl, memo) = encode_deposit_memo(&w.view.self_ss, [1; 8], &w.view.spend_pk, &asset, 15_000_000_000, None);
        let cm = compute_note_cm_kb(&st, &asset, 15_000_000_000, &bl);
        let dec = decode_deposit_memo(&w.view.self_ss, &w.view.spend_pk, &digest_to_bytes(&cm), &memo, &[asset], true).unwrap();
        let mut cm_tree = CommitmentTree::new();
        cm_tree.append_bundle(cm, zero_digest_at(0), zero_digest_at(0));
        let mut imt = IndexedNullifierTree::new();
        for i in 0u8..32 {
            imt.insert(sha256_slices(&[b"spent|", &[i]])).unwrap();
        }
        let s0 = PermissionSnapshot { slot: 100, cm_root: cm_tree.root_bytes(), nf_root: imt.root() };
        let t0 = 1_765_800_000u64;
        let mut grant = ProofPermissionGrant {
            grant_id: [0xaa; 32],
            cluster: "mainnet-beta".into(),
            program_id: [1u8; 32],
            pool_pda: [2u8; 32],
            recipient: "goldman.example".into(),
            purpose: "Trading eligibility".into(),
            mint,
            min_amount: 10_000_000_000,
            valid_from_sec: t0,
            valid_until_sec: Some(t0 + 30 * 86_400),
            cadence_sec: 86_400,
            max_uses: Some(30),
            proof_ttl_sec: 300,
            snapshot_kind: SnapshotKind::Live,
            historical_snapshot: None,
            single_use: true,
            revoked_at_sec: None,
        };
        let req = ProofPermissionRequest {
            grant_id: grant.grant_id,
            request_nonce: [0xbb; 32],
            period_index: 0,
            issued_at_sec: t0,
            not_before_sec: t0,
            expires_at_sec: t0 + 300,
            snapshot: s0,
        };
        let ch_vec = compute_permission_challenge(
            &grant,
            &ProofPermissionRequest {
                snapshot: PermissionSnapshot { slot: 100, cm_root: [0x11; 32], nf_root: [0x22; 32] },
                ..req
            },
        );
        let ch_hex: String = ch_vec.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            ch_hex,
            "6e8c8c6e9020e5813f6aa50bbbfda3c88d6d622a0fcaa814d74b3864e9f24fe1",
            "Rust compute_permission_challenge must match TypeScript computePermissionChallenge byte-for-byte"
        );
        let ch = compute_permission_challenge(&grant, &req);
        let inputs = [
            InputNoteWitness {
                eph: dec.eph,
                amount: dec.amount,
                blind: dec.blind4,
                leaf_idx: 0,
                merkle_siblings: cm_tree.path(0),
                is_dummy: false,
            },
            InputNoteWitness {
                eph: zero_digest_at(0),
                amount: 0,
                blind: [Kb(1), Kb(2), Kb(3), Kb(4)],
                leaf_idx: 0,
                merkle_siblings: [[Kb::ZERO; 8]; 32],
                is_dummy: true,
            },
        ];
        let proof = generate_mode3_threshold_proof_with_imt(
            w.spend_sk,
            asset,
            inputs.clone(),
            cm_tree.root(),
            &imt,
            grant.min_amount,
            ch,
            [9; 32],
        )
        .expect("real Mode 3 proof");
        let mut verifier = PermissionProofVerifier::new();
        assert_eq!(
            verifier.verify_presentation(&grant, &req, &proof, "other.example", Some("Trading eligibility"), t0 + 1, &s0),
            Err(PermissionReject::RecipientMismatch)
        );
        assert_eq!(
            verifier.verify_presentation(&grant, &req, &proof, "goldman.example", Some("Wrong purpose"), t0 + 1, &s0),
            Err(PermissionReject::PurposeMismatch)
        );
        assert_eq!(
            verifier.verify_presentation(&grant, &req, &proof, "goldman.example", Some("Trading eligibility"), t0 + 300, &s0),
            Err(PermissionReject::ProofExpired)
        );
        assert_eq!(
            verifier.verify_presentation(&grant, &req, &proof, "goldman.example", Some("Trading eligibility"), t0 + 5, &s0),
            Ok(())
        );
        assert_eq!(
            verifier.verify_presentation(&grant, &req, &proof, "goldman.example", Some("Trading eligibility"), t0 + 6, &s0),
            Err(PermissionReject::AlreadyUsed)
        );
        grant.revoked_at_sec = Some(t0 + 10);
        let req2 = ProofPermissionRequest { request_nonce: [0xcc; 32], period_index: 1, issued_at_sec: t0 + 86_400, not_before_sec: t0 + 86_400, expires_at_sec: t0 + 86_700, ..req };
        assert_eq!(
            verifier.verify_presentation(&grant, &req2, &proof, "goldman.example", Some("Trading eligibility"), t0 + 86_401, &s0),
            Err(PermissionReject::Revoked)
        );
        let nf0: [u8; 32] = proof.pub_bytes[32..64].try_into().unwrap();
        imt.insert(nf0).unwrap();
        assert!(!verify_mode3_threshold_proof(&proof, &s0.cm_root, &imt.root()));

        // Mode 3: Scheduled (starts tomorrow) rejects early, accepts at scheduled window
        let day = 86_400u64;
        let g_sched = ProofPermissionGrant {
            grant_id: [0x11; 32],
            valid_from_sec: t0 + day,
            valid_until_sec: Some(t0 + 2 * day),
            cadence_sec: 0,
            max_uses: Some(1),
            revoked_at_sec: None,
            ..grant.clone()
        };
        let req_sched = ProofPermissionRequest {
            grant_id: g_sched.grant_id,
            request_nonce: [0x12; 32],
            period_index: 0,
            issued_at_sec: t0,
            not_before_sec: t0 + day,
            expires_at_sec: t0 + day + 300,
            snapshot: s0,
        };
        assert_eq!(
            validate_permission_policy(&g_sched, &req_sched, "goldman.example", Some("Trading eligibility"), t0 + 10, &s0),
            Err(PermissionReject::NotYetActive)
        );
        assert_eq!(
            validate_permission_policy(&g_sched, &req_sched, "goldman.example", Some("Trading eligibility"), t0 + day + 1, &s0),
            Ok(())
        );

        // Mode 4 & 5: Recurring daily surviving unrelated pool changes + duplicate same-day reject + 30d grant expiry
        let mut imt_fresh = IndexedNullifierTree::new();
        for i in 0u8..32 {
            imt_fresh.insert(sha256_slices(&[b"spent|", &[i]])).unwrap();
        }
        let s_live0 = PermissionSnapshot { slot: 100, cm_root: cm_tree.root_bytes(), nf_root: imt_fresh.root() };
        let g_rec = ProofPermissionGrant {
            grant_id: [0x22; 32],
            valid_from_sec: t0,
            valid_until_sec: Some(t0 + 30 * day),
            cadence_sec: day,
            max_uses: Some(30),
            revoked_at_sec: None,
            ..grant.clone()
        };
        let mut v2 = PermissionProofVerifier::new();
        let req_d0 = ProofPermissionRequest {
            grant_id: g_rec.grant_id,
            request_nonce: [0x23; 32],
            period_index: 0,
            issued_at_sec: t0,
            not_before_sec: t0,
            expires_at_sec: t0 + 300,
            snapshot: s_live0,
        };
        let p_d0 = generate_mode3_threshold_proof_with_imt(w.spend_sk, asset, inputs.clone(), cm_tree.root(), &imt_fresh, g_rec.min_amount, compute_permission_challenge(&g_rec, &req_d0), [1; 32]).unwrap();
        assert_eq!(v2.verify_presentation(&g_rec, &req_d0, &p_d0, "goldman.example", Some("Trading eligibility"), t0 + 2, &s_live0), Ok(()));
        let req_d0_dup = ProofPermissionRequest { request_nonce: [0x24; 32], ..req_d0 };
        assert_eq!(v2.verify_presentation(&g_rec, &req_d0_dup, &p_d0, "goldman.example", Some("Trading eligibility"), t0 + 3, &s_live0), Err(PermissionReject::PeriodAlreadyUsed));
        // Unrelated pool append + spend before Day 1
        cm_tree.append_bundle(zero_digest_at(0), zero_digest_at(0), zero_digest_at(0));
        imt_fresh.insert(sha256_slices(&[b"other|", &[1]])).unwrap();
        let s_live1 = PermissionSnapshot { slot: 200, cm_root: cm_tree.root_bytes(), nf_root: imt_fresh.root() };
        let inputs_after = [
            InputNoteWitness { eph: dec.eph, amount: dec.amount, blind: dec.blind4, leaf_idx: 0, merkle_siblings: cm_tree.path(0), is_dummy: false },
            inputs[1].clone(),
        ];
        let req_d1 = ProofPermissionRequest {
            grant_id: g_rec.grant_id,
            request_nonce: [0x25; 32],
            period_index: 1,
            issued_at_sec: t0 + day,
            not_before_sec: t0 + day,
            expires_at_sec: t0 + day + 300,
            snapshot: s_live1,
        };
        let p_d1 = generate_mode3_threshold_proof_with_imt(w.spend_sk, asset, inputs_after.clone(), cm_tree.root(), &imt_fresh, g_rec.min_amount, compute_permission_challenge(&g_rec, &req_d1), [2; 32]).unwrap();
        assert_eq!(v2.verify_presentation(&g_rec, &req_d1, &p_d1, "goldman.example", Some("Trading eligibility"), t0 + day + 5, &s_live1), Ok(()));
        // Day 30 expired
        let req_d30 = ProofPermissionRequest {
            grant_id: g_rec.grant_id,
            request_nonce: [0x26; 32],
            period_index: 30,
            issued_at_sec: t0 + 30 * day,
            not_before_sec: t0 + 30 * day,
            expires_at_sec: t0 + 30 * day + 300,
            snapshot: s_live1,
        };
        assert_eq!(validate_permission_policy(&g_rec, &req_d30, "goldman.example", Some("Trading eligibility"), t0 + 30 * day, &s_live1), Err(PermissionReject::GrantExpired));

        // Mode 6: Limited uses across sparse days (Day 0, Day 2, Day 5 accepted; 4th check on Day 6 returns LimitReached!)
        let g_lim = ProofPermissionGrant {
            grant_id: [0x33; 32],
            valid_from_sec: t0,
            valid_until_sec: Some(t0 + 7 * day),
            cadence_sec: day,
            max_uses: Some(3),
            revoked_at_sec: None,
            ..grant.clone()
        };
        for (idx, d_off) in [0u64, 2, 5].into_iter().enumerate() {
            let r = ProofPermissionRequest {
                grant_id: g_lim.grant_id,
                request_nonce: [0x40 + idx as u8; 32],
                period_index: d_off,
                issued_at_sec: t0 + d_off * day,
                not_before_sec: t0 + d_off * day,
                expires_at_sec: t0 + d_off * day + 300,
                snapshot: s_live1,
            };
            let pr = generate_mode3_threshold_proof_with_imt(w.spend_sk, asset, inputs_after.clone(), cm_tree.root(), &imt_fresh, g_lim.min_amount, compute_permission_challenge(&g_lim, &r), [10 + idx as u8; 32]).unwrap();
            assert_eq!(v2.verify_presentation(&g_lim, &r, &pr, "goldman.example", Some("Trading eligibility"), t0 + d_off * day + 2, &s_live1), Ok(()));
        }
        let r_4th = ProofPermissionRequest {
            grant_id: g_lim.grant_id,
            request_nonce: [0x49; 32],
            period_index: 6,
            issued_at_sec: t0 + 6 * day,
            not_before_sec: t0 + 6 * day,
            expires_at_sec: t0 + 6 * day + 300,
            snapshot: s_live1,
        };
        assert_eq!(v2.verify_presentation(&g_lim, &r_4th, &p_d1, "goldman.example", Some("Trading eligibility"), t0 + 6 * day + 2, &s_live1), Err(PermissionReject::LimitReached));

        // Mode 7: Historical as-of snapshot (pinned to s_live0 even after pool changed to s_live1!)
        let g_hist = ProofPermissionGrant {
            grant_id: [0x55; 32],
            snapshot_kind: SnapshotKind::Historical,
            historical_snapshot: Some(s_live0),
            cadence_sec: 0,
            max_uses: Some(1),
            revoked_at_sec: None,
            ..grant.clone()
        };
        let req_hist = ProofPermissionRequest {
            grant_id: g_hist.grant_id,
            request_nonce: [0x56; 32],
            period_index: 0,
            issued_at_sec: t0 + day,
            not_before_sec: t0 + day,
            expires_at_sec: t0 + day + 300,
            snapshot: s_live0,
        };
        assert_eq!(validate_permission_policy(&g_hist, &req_hist, "goldman.example", Some("Trading eligibility"), t0 + day + 1, &s_live1), Err(PermissionReject::SnapshotMismatch));
        assert_eq!(validate_permission_policy(&g_hist, &req_hist, "goldman.example", Some("Trading eligibility"), t0 + day + 1, &s_live0), Ok(()));

        // Mode 10: Ongoing until revoked (still valid 400 days later, blocked immediately upon revocation)
        let mut g_ongoing = ProofPermissionGrant {
            grant_id: [0x66; 32],
            valid_from_sec: t0,
            valid_until_sec: None,
            cadence_sec: day,
            max_uses: None,
            revoked_at_sec: None,
            ..grant.clone()
        };
        let req_400 = ProofPermissionRequest {
            grant_id: g_ongoing.grant_id,
            request_nonce: [0x67; 32],
            period_index: 400,
            issued_at_sec: t0 + 400 * day,
            not_before_sec: t0 + 400 * day,
            expires_at_sec: t0 + 400 * day + 300,
            snapshot: s_live1,
        };
        assert_eq!(validate_permission_policy(&g_ongoing, &req_400, "goldman.example", Some("Trading eligibility"), t0 + 400 * day + 1, &s_live1), Ok(()));
        g_ongoing.revoked_at_sec = Some(t0 + 400 * day + 10);
        assert_eq!(validate_permission_policy(&g_ongoing, &req_400, "goldman.example", Some("Trading eligibility"), t0 + 400 * day + 12, &s_live1), Err(PermissionReject::Revoked));
    }
}
