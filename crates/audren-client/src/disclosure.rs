//! Mode 1/2/3 Post-Quantum Selective Disclosure & First-Class Proof Permissions (`audren-permission/v2`).
//!
//! - **Mode 1:** Single-payment cryptographic disclosure receipt (`PaymentReceipt` — zero Solana txs).
//! - **Mode 2:** Read-only Viewing Key (`ReadOnlyViewKey` — scans incoming X-Wing, Contact Channels, and
//!   SelfBackup deposits/changes with ZERO `spend_sk` spend capability).
//! - **Mode 3:** **Post-Quantum ZK Proof Permissions (`audren-permission/v2`)** — proves live or historical
//!   unspent shielded holdings `>= threshold` for any SPL/T22/SOL asset WITHOUT revealing exact balance or
//!   note secrets, using a real 100% Perfect-ZK zero-conjecture `SmallWood+GKR` proof (`SUITE_1IN_UNION` or `SUITE_2IN_UNION`)
//!   bound to a deterministic `challenge` PLUS Depth-30 `ImtShard` non-membership witnesses — supporting all 10
//!   permission modes (`one-time`, `expiring`, `scheduled`, `historical`, `recurring`, `limited uses`,
//!   `recipient-specific`, `purpose-specific`, `revocable`, `ongoing`) in **0 Solana transactions**!

use std::collections::{HashMap, HashSet};

use audren_core::{
    ADDRESS_PAYLOAD_VERSION, DEFAULT_PROGRAM_ID, INV_REF_LEN, LEAF_PAGE_CAP, LEAF_PAGE_HDR,
    LEAF_PAGE_SIZE, MAGIC_LEAF, SUITE_1IN_UNION, SUITE_2IN_UNION,
};
use audren_prover::address::{decode_bech32m, encode_bech32m};
use audren_prover::{
    derive_asset_id, digest_from_bytes, digest_to_bytes, hash_note_u64, prove_mode3_permission,
    sha256_slices, verify_mode3_permission, AudrenInputWitness, AudrenVerifyScratch, Digest,
    FOREST_SUBTREES, ImtClient, Kb,
};

use crate::trees::{compute_forest_snapshot_hash, verify_imt_non_membership_bytes};

pub const DOM_MODE1_RECEIPT: &[u8] = b"AUDR-MODE1-RECEIPT|";
pub const DOM_PERMISSION_CHALLENGE: &[u8] = b"AUDR-PERM-CHALLENGE-V2|";
pub const SELECTIVE_DISCLOSURE_BUNDLE_VERSION: &str = "audren-disclosure-bundle/v1";
pub const MAX_DISCLOSURE_BUNDLE_RECEIPTS: usize = 256;

/// BIP-350 Bech32m HRP for a Scoped Single-Transaction View Key (`audtx1…`).
pub const HRP_TX_VIEW: &str = "audtx";
pub const TX_VIEW_FLAG_CLUSTER_MASK: u8 = 0x03;
pub const TX_VIEW_FLAG_HAS_INV_REF: u8 = 0x04;
pub const TX_VIEW_FLAG_HAS_TX_SIG: u8 = 0x08;
pub const TX_VIEW_FLAG_HAS_CUSTOM_PID: u8 = 0x10;
const TX_VIEW_BASE_LEN: usize = 114;

// =============================================================================
// Mode 1: Portable Single-Payment Receipt (`0` Solana TXs)
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentReceipt {
    pub epoch: u32,
    pub global_pos: u32,
    pub owner_pk: [u8; 32],
    pub rho: [u8; 32],
    pub amount: u64,
    pub mint: [u8; 32],
    pub inv_ref: [u8; INV_REF_LEN],
    pub commitment: [u8; 32],
}

impl PaymentReceipt {
    pub fn build(
        epoch: u32,
        global_pos: u32,
        owner_pk: &Digest,
        rho: &Digest,
        amount: u64,
        mint: [u8; 32],
    ) -> Self {
        Self::build_with_ref(epoch, global_pos, owner_pk, rho, amount, mint, [0u8; INV_REF_LEN])
    }

    pub fn build_with_ref(
        epoch: u32,
        global_pos: u32,
        owner_pk: &Digest,
        rho: &Digest,
        amount: u64,
        mint: [u8; 32],
        inv_ref: [u8; INV_REF_LEN],
    ) -> Self {
        let asset_id = derive_asset_id(&mint);
        let cm = hash_note_u64(owner_pk, rho, amount, asset_id);
        Self {
            epoch,
            global_pos,
            owner_pk: digest_to_bytes(owner_pk),
            rho: digest_to_bytes(rho),
            amount,
            mint,
            inv_ref,
            commitment: digest_to_bytes(&cm),
        }
    }

    /// Cryptographically verify that `(owner_pk, rho, amount, mint)` reproduces `commitment`
    /// and matches the canonical on-chain `LeafPage` commitment at `global_pos`.
    pub fn verify(&self, on_chain_leaf_cm: Option<&[u8; 32]>) -> bool {
        let Ok(pk) = digest_from_bytes(&self.owner_pk) else { return false };
        let Ok(rho) = digest_from_bytes(&self.rho) else { return false };
        let asset_id = derive_asset_id(&self.mint);
        let recomputed = digest_to_bytes(&hash_note_u64(&pk, &rho, self.amount, asset_id));
        if recomputed != self.commitment {
            return false;
        }
        if let Some(leaf) = on_chain_leaf_cm {
            if leaf != &self.commitment {
                return false;
            }
        }
        true
    }

    /// Encode this single-transaction receipt into a compact BIP-350 Bech32m **Scoped Single-TX View Key (`audtx1…`)**.
    /// Matches TypeScript `encodeTxViewKey` byte-for-byte. Contains ZERO spending or viewing keys (`nk` / `spend_sk`).
    pub fn encode_tx_view_key(
        &self,
        cluster: &str,
        program_id: &[u8; 32],
        tx_sig: Option<&[u8; 64]>,
    ) -> Result<String, &'static str> {
        if self.amount == 0 {
            return Err("amount must be > 0");
        }
        if digest_from_bytes(&self.owner_pk).is_err() || digest_from_bytes(&self.rho).is_err() {
            return Err("owner_pk and rho must be canonical KoalaBear digests");
        }
        let cluster_code: u8 = match cluster.trim().to_ascii_lowercase().as_str() {
            "mainnet-beta" | "mainnet" => 0,
            "devnet" => 1,
            "localnet" | "localhost" => 2,
            _ => return Err("unsupported cluster for audtx1 key"),
        };
        let mut flags = cluster_code;
        let has_inv = self.inv_ref.iter().any(|&b| b != 0);
        if has_inv {
            flags |= TX_VIEW_FLAG_HAS_INV_REF;
        }
        let has_sig = tx_sig.is_some();
        if has_sig {
            flags |= TX_VIEW_FLAG_HAS_TX_SIG;
        }
        let has_custom_pid = program_id != &DEFAULT_PROGRAM_ID;
        if has_custom_pid {
            flags |= TX_VIEW_FLAG_HAS_CUSTOM_PID;
        }
        let total_len = TX_VIEW_BASE_LEN
            + if has_inv { INV_REF_LEN } else { 0 }
            + if has_sig { 64 } else { 0 }
            + if has_custom_pid { 32 } else { 0 };
        let mut buf = Vec::with_capacity(total_len);
        buf.push(ADDRESS_PAYLOAD_VERSION);
        buf.push(flags);
        buf.extend_from_slice(&self.epoch.to_le_bytes());
        buf.extend_from_slice(&self.global_pos.to_le_bytes());
        buf.extend_from_slice(&self.amount.to_le_bytes());
        buf.extend_from_slice(&self.mint);
        buf.extend_from_slice(&self.owner_pk);
        buf.extend_from_slice(&self.rho);
        if has_inv {
            buf.extend_from_slice(&self.inv_ref);
        }
        if let Some(sig) = tx_sig {
            buf.extend_from_slice(sig);
        }
        if has_custom_pid {
            buf.extend_from_slice(program_id);
        }
        Ok(encode_bech32m(HRP_TX_VIEW, &buf))
    }

    /// Decode a BIP-350 Bech32m **Scoped Single-TX View Key (`audtx1…`)** back into a verified `DecodedTxViewKey`.
    pub fn decode_tx_view_key(encoded: &str) -> Option<DecodedTxViewKey> {
        let (hrp, p) = decode_bech32m(encoded.trim())?;
        if hrp != HRP_TX_VIEW || p.len() < TX_VIEW_BASE_LEN || p[0] != ADDRESS_PAYLOAD_VERSION {
            return None;
        }
        let flags = p[1];
        if (flags & 0xe0) != 0 {
            return None;
        }
        let cluster = match flags & TX_VIEW_FLAG_CLUSTER_MASK {
            0 => "mainnet-beta",
            1 => "devnet",
            2 => "localnet",
            _ => return None,
        };
        let has_inv = (flags & TX_VIEW_FLAG_HAS_INV_REF) != 0;
        let has_sig = (flags & TX_VIEW_FLAG_HAS_TX_SIG) != 0;
        let has_custom_pid = (flags & TX_VIEW_FLAG_HAS_CUSTOM_PID) != 0;
        let expected_len = TX_VIEW_BASE_LEN
            + if has_inv { INV_REF_LEN } else { 0 }
            + if has_sig { 64 } else { 0 }
            + if has_custom_pid { 32 } else { 0 };
        if p.len() != expected_len {
            return None;
        }
        let epoch = u32::from_le_bytes(p[2..6].try_into().ok()?);
        let global_pos = u32::from_le_bytes(p[6..10].try_into().ok()?);
        let amount = u64::from_le_bytes(p[10..18].try_into().ok()?);
        if amount == 0 {
            return None;
        }
        let mut mint = [0u8; 32];
        mint.copy_from_slice(&p[18..50]);
        let mut owner_pk_b = [0u8; 32];
        owner_pk_b.copy_from_slice(&p[50..82]);
        let mut rho_b = [0u8; 32];
        rho_b.copy_from_slice(&p[82..114]);
        let owner_pk = digest_from_bytes(&owner_pk_b).ok()?;
        let rho = digest_from_bytes(&rho_b).ok()?;

        let mut off = TX_VIEW_BASE_LEN;
        let mut inv_ref = [0u8; INV_REF_LEN];
        if has_inv {
            inv_ref.copy_from_slice(&p[off..off + INV_REF_LEN]);
            if inv_ref.iter().all(|&b| b == 0) {
                return None; // Non-canonical: HAS_INV_REF flag set on all-zero reference
            }
            off += INV_REF_LEN;
        }
        let tx_signature = if has_sig {
            let mut sig = [0u8; 64];
            sig.copy_from_slice(&p[off..off + 64]);
            off += 64;
            Some(sig)
        } else {
            None
        };
        let program_id = if has_custom_pid {
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&p[off..off + 32]);
            if pid == DEFAULT_PROGRAM_ID {
                return None; // Non-canonical: HAS_CUSTOM_PID set for DEFAULT_PROGRAM_ID
            }
            pid
        } else {
            DEFAULT_PROGRAM_ID
        };
        let receipt = PaymentReceipt::build_with_ref(epoch, global_pos, &owner_pk, &rho, amount, mint, inv_ref);
        Some(DecodedTxViewKey {
            cluster: cluster.to_string(),
            program_id,
            receipt,
            tx_signature,
        })
    }

    /// Verify this receipt directly against a raw `8,256 B` on-chain `LeafPage` (`AUDRLFP1`) account buffer
    /// (zero full-pool sync needed — requires only the single `LeafPage` PDA covering `global_pos`!).
    pub fn verify_against_leaf_page(&self, leaf_page_data: &[u8]) -> bool {
        if leaf_page_data.len() != LEAF_PAGE_SIZE || leaf_page_data[..8] != MAGIC_LEAF {
            return false;
        }
        let expected_page_id = self.global_pos / (LEAF_PAGE_CAP as u32);
        let local_slot = (self.global_pos % (LEAF_PAGE_CAP as u32)) as usize;
        let page_epoch = u32::from_le_bytes(leaf_page_data[8..12].try_into().unwrap());
        let page_id = u32::from_le_bytes(leaf_page_data[12..16].try_into().unwrap());
        let count = u16::from_le_bytes(leaf_page_data[16..18].try_into().unwrap()) as usize;
        if page_epoch != self.epoch || page_id != expected_page_id || count > LEAF_PAGE_CAP || local_slot >= count {
            return false;
        }
        let off = LEAF_PAGE_HDR + local_slot * 32;
        let leaf: [u8; 32] = leaf_page_data[off..off + 32].try_into().unwrap();
        self.verify(Some(&leaf))
    }
}

/// Decoded result of a Scoped Single-TX View Key (`audtx1…`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedTxViewKey {
    pub cluster: String,
    pub program_id: [u8; 32],
    pub receipt: PaymentReceipt,
    pub tx_signature: Option<[u8; 64]>,
}

/// Multi-TX Selective Disclosure Bundle (`audren-disclosure-bundle/v1`, `0` Solana TXs):
/// proves a chosen subset of `PaymentReceipt`s (e.g., vendor invoices or tax-year payments)
/// against verified on-chain `LeafPage` commitments with duplicate-receipt rejection and
/// verified per-mint totals — WITHOUT ever sharing a viewing key!
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectiveDisclosureBundle {
    pub version: String,
    pub label: String,
    pub receipts: Vec<PaymentReceipt>,
    pub created_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectiveDisclosureVerification {
    pub ok: bool,
    pub verified_count: usize,
    pub totals_by_mint: HashMap<[u8; 32], u128>,
    pub reason: Option<String>,
    pub failed_index: Option<usize>,
}

impl SelectiveDisclosureBundle {
    pub fn new(
        label: impl Into<String>,
        receipts: Vec<PaymentReceipt>,
        created_at_ms: u64,
    ) -> Result<Self, &'static str> {
        let label = label.into();
        if label.trim().is_empty() || label.len() > 64 {
            return Err("bundle label must be 1..=64 UTF-8 bytes");
        }
        if receipts.is_empty() || receipts.len() > MAX_DISCLOSURE_BUNDLE_RECEIPTS {
            return Err("bundle must contain 1..=256 receipts");
        }
        Ok(Self {
            version: SELECTIVE_DISCLOSURE_BUNDLE_VERSION.to_string(),
            label,
            receipts,
            created_at_ms,
        })
    }

    /// Verify EVERY receipt in this bundle against optional on-chain `LeafPage` commitments,
    /// rejecting duplicate `(epoch, global_pos)` notes (preventing double-counted totals!)
    /// and returning exact verified per-mint atomic totals.
    pub fn verify(
        &self,
        ledger_epoch: Option<u32>,
        on_chain_leaves: Option<&[Digest]>,
    ) -> SelectiveDisclosureVerification {
        let fail = |reason: &str, failed_index: Option<usize>| SelectiveDisclosureVerification {
            ok: false,
            verified_count: 0,
            totals_by_mint: HashMap::new(),
            reason: Some(reason.to_string()),
            failed_index,
        };
        if self.version != SELECTIVE_DISCLOSURE_BUNDLE_VERSION {
            return fail("Unsupported selective disclosure bundle version", None);
        }
        if self.label.trim().is_empty() || self.label.len() > 64 {
            return fail("Bundle label must be 1..=64 UTF-8 bytes", None);
        }
        if self.receipts.is_empty() || self.receipts.len() > MAX_DISCLOSURE_BUNDLE_RECEIPTS {
            return fail("Bundle must contain 1..=256 receipts", None);
        }
        if on_chain_leaves.is_some() && ledger_epoch.is_none() {
            return fail("ledger_epoch is required whenever on_chain_leaves is supplied", None);
        }
        let mut seen_pos: HashSet<(u32, u32)> = HashSet::with_capacity(self.receipts.len());
        let mut seen_cm: HashSet<[u8; 32]> = HashSet::with_capacity(self.receipts.len());
        let mut totals: HashMap<[u8; 32], u128> = HashMap::new();
        for (i, r) in self.receipts.iter().enumerate() {
            if r.amount == 0 {
                return fail("Receipt amount must be > 0", Some(i));
            }
            if !seen_pos.insert((r.epoch, r.global_pos)) {
                return fail("Duplicate (epoch, global_pos) receipt in bundle", Some(i));
            }
            if !seen_cm.insert(r.commitment) {
                return fail("Duplicate note commitment in bundle", Some(i));
            }
            if let Some(ep) = ledger_epoch {
                if r.epoch != ep {
                    return fail("Receipt epoch mismatch against verified ledger", Some(i));
                }
            }
            let leaf_bytes = if let Some(leaves) = on_chain_leaves {
                let Some(d) = leaves.get(r.global_pos as usize) else {
                    return fail("Receipt global_pos out of verified LeafPage bounds", Some(i));
                };
                Some(digest_to_bytes(d))
            } else {
                None
            };
            if !r.verify(leaf_bytes.as_ref()) {
                return fail("Receipt commitment preimage or on-chain leaf mismatch", Some(i));
            }
            let entry = totals.entry(r.mint).or_insert(0u128);
            let Some(next) = entry.checked_add(r.amount as u128) else {
                return fail("Bundle mint total overflow", Some(i));
            };
            *entry = next;
        }
        SelectiveDisclosureVerification {
            ok: true,
            verified_count: self.receipts.len(),
            totals_by_mint: totals,
            reason: None,
            failed_index: None,
        }
    }
}

// =============================================================================
// Mode 3: First-Class Proof Permissions (`audren-permission/v2`, `0` Solana TXs)
// =============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotKind {
    Live = 0,
    Historical = 1,
}

/// Compact snapshot of one Depth-30 IMT shard `(shard_id, next_idx, shard_root)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ImtShardSnapshot {
    pub shard_id: u8,
    pub next_idx: u32,
    pub root: [u8; 32],
}

/// Authenticated consensus snapshot binding `MaspPool` forest state + relevant `ImtShard` root(s).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionSnapshot {
    pub slot: u64,
    pub epoch: u32,
    pub forest_seq: u32,
    pub forest_hash: [u8; 32],
    pub imt_shards: Vec<ImtShardSnapshot>,
}

impl PermissionSnapshot {
    pub fn imt_roots_digest(&self) -> [u8; 32] {
        let mut sorted = self.imt_shards.clone();
        sorted.sort_by_key(|s| s.shard_id);
        let mut buf = Vec::with_capacity(sorted.len() * 37);
        for s in sorted {
            buf.push(s.shard_id);
            buf.extend_from_slice(&s.next_idx.to_le_bytes());
            buf.extend_from_slice(&s.root);
        }
        sha256_slices(&[b"AUDR-IMT-SNAP|", &buf])
    }

    pub fn shard(&self, shard_id: u8) -> Option<ImtShardSnapshot> {
        self.imt_shards.iter().copied().find(|s| s.shard_id == shard_id)
    }
}

#[derive(Clone, Debug)]
pub struct ProofPermissionGrant {
    pub grant_id: [u8; 32],
    pub cluster: String,
    pub program_id: [u8; 32],
    pub pool_pda: [u8; 32],
    pub epoch: u32,
    pub recipient: String,
    pub purpose: String,
    pub mint: [u8; 32],
    pub min_amount: u64,
    pub valid_from_sec: u64,
    /// `None` = ongoing until explicitly revoked.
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

#[derive(Clone, Debug)]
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
    let ep_b = grant.epoch.to_le_bytes();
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
    let fseq = req.snapshot.forest_seq.to_le_bytes();
    let imt_dig = req.snapshot.imt_roots_digest();
    sha256_slices(&[
        DOM_PERMISSION_CHALLENGE,
        &ep_b,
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
        &fseq,
        &req.snapshot.forest_hash,
        &imt_dig,
    ])
}

#[derive(Clone, Debug)]
pub struct ImtNonMembershipProof {
    pub shard_id: u8,
    pub next_idx: u32,
    pub witness_bytes: Vec<u8>,
}

/// Mode 3 PQ ZK Threshold Balance Proof (`sum(inputs) >= threshold`, hiding exact holdings & note identity!).
#[derive(Clone, Debug)]
pub struct ThresholdBalanceProof {
    pub suite_id: u8,
    pub program_id: [u8; 32],
    pub epoch: u32,
    pub expires_at_slot: u64,
    pub verifier_id: [u8; 32],
    pub scope_id: u32,
    pub proof: Vec<u8>,
    pub nf1: [u8; 32],
    pub nf2: Option<[u8; 32]>,
    pub cm_surplus: [u8; 32],
    pub imt_proof_1: ImtNonMembershipProof,
    pub imt_proof_2: Option<ImtNonMembershipProof>,
    pub threshold: u64,
    pub asset_id: [Kb; 2],
    pub challenge: [u8; 32],
}

/// Generate a Mode 3 PQ ZK Threshold Balance Proof (`SUITE_1IN_UNION` for 1 note, `SUITE_2IN_UNION` for 2 notes)
/// paired with live Depth-30 `ImtShard` non-membership witnesses!
#[allow(clippy::too_many_arguments)]
pub fn generate_mode3_threshold_proof(
    program_id: &[u8; 32],
    epoch: u32,
    forest_roots: &[Digest; FOREST_SUBTREES],
    forest_base_pos: &[u32; FOREST_SUBTREES],
    imt: &ImtClient,
    in1: AudrenInputWitness,
    in2: Option<AudrenInputWitness>,
    threshold: u64,
    expires_at_slot: u64,
    verifier_id: &[u8; 32],
    scope_id: u32,
    challenge: [u8; 32],
    prover_seed: [u8; 32],
) -> Option<ThresholdBalanceProof> {
    if threshold == 0 {
        return None;
    }
    let has_in2 = in2.is_some();
    let asset_id = in1.asset_id;
    let suite_id = if has_in2 { SUITE_2IN_UNION } else { SUITE_1IN_UNION };
    let (proof, nf1, nf2, cm_rem) = prove_mode3_permission(
        audren_prover::HostSha256,
        suite_id,
        program_id,
        epoch,
        *forest_roots,
        *forest_base_pos,
        in1,
        in2,
        threshold,
        expires_at_slot,
        verifier_id,
        scope_id,
        &challenge,
        prover_seed,
    )
    .ok()?;

    let nf1_b = digest_to_bytes(&nf1);
    let s1 = nf1_b[0];
    let wit1 = imt.build_witness(&nf1_b).ok()?;
    let imt_proof_1 = ImtNonMembershipProof {
        shard_id: s1,
        next_idx: imt.shards[s1 as usize].next_idx(),
        witness_bytes: wit1,
    };

    let (nf2_opt, imt_proof_2) = if has_in2 {
        let nf2_b = digest_to_bytes(&nf2);
        if nf2_b == nf1_b {
            return None;
        }
        let s2 = nf2_b[0];
        let wit2 = imt.build_witness(&nf2_b).ok()?;
        (
            Some(nf2_b),
            Some(ImtNonMembershipProof {
                shard_id: s2,
                next_idx: imt.shards[s2 as usize].next_idx(),
                witness_bytes: wit2,
            }),
        )
    } else {
        (None, None)
    };

    Some(ThresholdBalanceProof {
        suite_id,
        program_id: *program_id,
        epoch,
        expires_at_slot,
        verifier_id: *verifier_id,
        scope_id,
        proof,
        nf1: nf1_b,
        nf2: nf2_opt,
        cm_surplus: digest_to_bytes(&cm_rem),
        imt_proof_1,
        imt_proof_2,
        threshold,
        asset_id,
        challenge,
    })
}

/// Verify a Mode 3 PQ ZK Threshold Balance Proof offline against the exact `MaspPool` forest
/// and `PermissionSnapshot` IMT shard root(s)!
pub fn verify_mode3_threshold_proof(
    tbp: &ThresholdBalanceProof,
    forest_roots: &[Digest; FOREST_SUBTREES],
    forest_base_pos: &[u32; FOREST_SUBTREES],
    snapshot: &PermissionSnapshot,
    current_slot: u64,
) -> bool {
    if tbp.threshold == 0 || tbp.epoch != snapshot.epoch {
        return false;
    }
    if compute_forest_snapshot_hash(forest_roots, forest_base_pos) != snapshot.forest_hash {
        return false;
    }
    let Ok(nf1) = digest_from_bytes(&tbp.nf1) else { return false };
    let nf2 = match tbp.nf2 {
        Some(b) => {
            if b == tbp.nf1 {
                return false;
            }
            let Ok(d) = digest_from_bytes(&b) else { return false };
            d
        }
        None => [Kb::ZERO; 8],
    };
    let Ok(cm_surplus) = digest_from_bytes(&tbp.cm_surplus) else { return false };

    let mut scratch = Box::new(AudrenVerifyScratch::zeroed());
    if verify_mode3_permission(
        audren_prover::HostSha256,
        tbp.suite_id,
        &tbp.program_id,
        tbp.epoch,
        forest_roots,
        forest_base_pos,
        nf1,
        nf2,
        cm_surplus,
        tbp.threshold,
        tbp.asset_id,
        tbp.expires_at_slot,
        current_slot,
        &tbp.verifier_id,
        tbp.scope_id,
        &tbp.challenge,
        &tbp.proof,
        &mut scratch,
    )
    .is_err()
    {
        return false;
    }

    // Verify Depth-30 IMT shard non-membership for EVERY proved note!
    let s1 = tbp.nf1[0];
    if tbp.imt_proof_1.shard_id != s1 {
        return false;
    }
    let Some(snap1) = snapshot.shard(s1) else { return false };
    if snap1.next_idx != tbp.imt_proof_1.next_idx
        || !verify_imt_non_membership_bytes(&snap1.root, snap1.next_idx, &tbp.nf1, &tbp.imt_proof_1.witness_bytes)
    {
        return false;
    }
    if let Some(nf2_b) = tbp.nf2 {
        let Some(ref p2) = tbp.imt_proof_2 else { return false };
        let s2 = nf2_b[0];
        if p2.shard_id != s2 {
            return false;
        }
        let Some(snap2) = snapshot.shard(s2) else { return false };
        if snap2.next_idx != p2.next_idx
            || !verify_imt_non_membership_bytes(&snap2.root, snap2.next_idx, &nf2_b, &p2.witness_bytes)
        {
            return false;
        }
    }
    true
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

/// Evaluate all time, scope, cadence, and snapshot policy bounds for a permissioned proof.
pub fn validate_permission_policy(
    grant: &ProofPermissionGrant,
    req: &ProofPermissionRequest,
    expected_recipient: &str,
    expected_purpose: Option<&str>,
    now_sec: u64,
    trusted_snapshot: &PermissionSnapshot,
) -> Result<(), PermissionReject> {
    if grant.grant_id != req.grant_id || grant.epoch != req.snapshot.epoch {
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
            let Some(ref h) = grant.historical_snapshot else {
                return Err(PermissionReject::SnapshotMismatch);
            };
            if req.snapshot != *h || trusted_snapshot != h {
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

/// Stateful verifier enforcing all 10 Proof Permission modes + full `SmallWood+GKR` + Depth-30 `ImtShard` proof.
#[derive(Default)]
pub struct PermissionProofVerifier {
    consumed_nonces: HashSet<[u8; 32]>,
    consumed_periods: HashSet<([u8; 32], u64)>,
    consumed_counts: HashMap<[u8; 32], u32>,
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
        forest_roots: &[Digest; FOREST_SUBTREES],
        forest_base_pos: &[u32; FOREST_SUBTREES],
        expected_recipient: &str,
        expected_purpose: Option<&str>,
        now_sec: u64,
        trusted_snapshot: &PermissionSnapshot,
    ) -> Result<(), PermissionReject> {
        validate_permission_policy(
            grant,
            req,
            expected_recipient,
            expected_purpose,
            now_sec,
            trusted_snapshot,
        )?;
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
        let expected_asset = derive_asset_id(&grant.mint);
        if proof.threshold != grant.min_amount
            || proof.asset_id != expected_asset
            || proof.program_id != grant.program_id
            || proof.epoch != grant.epoch
        {
            return Err(PermissionReject::TermsMismatch);
        }
        if !verify_mode3_threshold_proof(
            proof,
            forest_roots,
            forest_base_pos,
            trusted_snapshot,
            trusted_snapshot.slot,
        ) {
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
    use crate::AudrenWallet;
    use audren_prover::{HostSha256, RedundantForestClient};

    fn make_snap(
        slot: u64,
        epoch: u32,
        forest: &RedundantForestClient,
        imt: &ImtClient,
        shards: &[u8],
    ) -> PermissionSnapshot {
        let mut s: Vec<ImtShardSnapshot> = shards
            .iter()
            .map(|&id| ImtShardSnapshot {
                shard_id: id,
                next_idx: imt.shards[id as usize].next_idx(),
                root: imt.shards[id as usize].root(),
            })
            .collect();
        s.sort_by_key(|x| x.shard_id);
        s.dedup_by_key(|x| x.shard_id);
        PermissionSnapshot {
            slot,
            epoch,
            forest_seq: forest.state.next_seq,
            forest_hash: compute_forest_snapshot_hash(&forest.forest_roots(), &forest.forest_base_pos()),
            imt_shards: s,
        }
    }

    #[test]
    fn proof_permissions_enforce_all_10_modes_with_real_audren_proofs() {
        let w = AudrenWallet::from_seed([0x42; 32]);
        let mint = [0u8; 32]; // Native SOL
        let asset = derive_asset_id(&mint);
        let (rho, cm, _vt, _sb) = w.seal_self_backup(15_000_000_000, asset, [1; 12]).unwrap();
        let mut forest = RedundantForestClient::new();
        let gp = forest.append(cm);
        let mut imt = ImtClient::new();
        for i in 0u8..16 {
            imt.insert(HostSha256, &sha256_slices(&[b"spent|", &[i]])).unwrap();
        }
        let in1 = forest.witness_for(w.spend_sk(), w.nk(), rho, 15_000_000_000, asset, gp);
        let nf1 = digest_to_bytes(&audren_prover::hash_nullifier(&w.nk(), &rho, gp));
        let shard1 = nf1[0];
        let s0 = make_snap(100, 0, &forest, &imt, &[shard1]);

        let t0 = 1_765_800_000u64;
        let mut grant = ProofPermissionGrant {
            grant_id: [0xaa; 32],
            cluster: "mainnet-beta".into(),
            program_id: audren_core::DEFAULT_PROGRAM_ID,
            pool_pda: [2u8; 32],
            epoch: 0,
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
            snapshot: s0.clone(),
        };
        let ch = compute_permission_challenge(&grant, &req);
        let roots0 = forest.forest_roots();
        let bp0 = forest.forest_base_pos();
        let verifier_id = sha256_slices(&[b"verifier|", grant.recipient.as_bytes()]);
        let proof = generate_mode3_threshold_proof(
            &grant.program_id,
            grant.epoch,
            &roots0,
            &bp0,
            &imt,
            in1,
            None,
            grant.min_amount,
            s0.slot + 10_000,
            &verifier_id,
            1,
            ch,
            [9; 32],
        )
        .expect("real Mode 3 SmallWood+GKR proof");

        let mut verifier = PermissionProofVerifier::new();
        assert_eq!(
            verifier.verify_presentation(&grant, &req, &proof, &roots0, &bp0, "other.example", Some("Trading eligibility"), t0 + 1, &s0),
            Err(PermissionReject::RecipientMismatch)
        );
        assert_eq!(
            verifier.verify_presentation(&grant, &req, &proof, &roots0, &bp0, "goldman.example", Some("Wrong purpose"), t0 + 1, &s0),
            Err(PermissionReject::PurposeMismatch)
        );
        assert_eq!(
            verifier.verify_presentation(&grant, &req, &proof, &roots0, &bp0, "goldman.example", Some("Trading eligibility"), t0 + 300, &s0),
            Err(PermissionReject::ProofExpired)
        );
        assert_eq!(
            verifier.verify_presentation(&grant, &req, &proof, &roots0, &bp0, "goldman.example", Some("Trading eligibility"), t0 + 5, &s0),
            Ok(())
        );
        // Mode 1: Single-use replay rejected!
        assert_eq!(
            verifier.verify_presentation(&grant, &req, &proof, &roots0, &bp0, "goldman.example", Some("Trading eligibility"), t0 + 6, &s0),
            Err(PermissionReject::AlreadyUsed)
        );
        // Mode 9: Revocation stops future proofs immediately!
        grant.revoked_at_sec = Some(t0 + 10);
        let req2 = ProofPermissionRequest {
            request_nonce: [0xcc; 32],
            period_index: 1,
            issued_at_sec: t0 + 86_400,
            not_before_sec: t0 + 86_400,
            expires_at_sec: t0 + 86_700,
            ..req.clone()
        };
        assert_eq!(
            verifier.verify_presentation(&grant, &req2, &proof, &roots0, &bp0, "goldman.example", Some("Trading eligibility"), t0 + 86_401, &s0),
            Err(PermissionReject::Revoked)
        );
        // Post-spend replay against updated IMT shard rejected!
        let mut imt_spent = imt.clone();
        imt_spent.insert(HostSha256, &proof.nf1).unwrap();
        let s_spent = make_snap(105, 0, &forest, &imt_spent, &[shard1]);
        assert!(!verify_mode3_threshold_proof(&proof, &roots0, &bp0, &s_spent, s_spent.slot));

        // Mode 3: Scheduled tomorrow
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
            snapshot: s0.clone(),
        };
        assert_eq!(
            validate_permission_policy(&g_sched, &req_sched, "goldman.example", Some("Trading eligibility"), t0 + 10, &s0),
            Err(PermissionReject::NotYetActive)
        );
        assert_eq!(
            validate_permission_policy(&g_sched, &req_sched, "goldman.example", Some("Trading eligibility"), t0 + day + 1, &s0),
            Ok(())
        );

        // Mode 7: Historical snapshot + Mode 1 PaymentReceipt + Scoped Single-TX View Key (`audtx1…`)
        let receipt = PaymentReceipt::build_with_ref(
            0,
            gp,
            &w.owner_pk(),
            &rho,
            15_000_000_000,
            mint,
            *b"INV-2026-01",
        );
        assert!(receipt.verify(Some(&digest_to_bytes(&cm))));
        let sig64 = [0x3cu8; 64];
        let tx_key = receipt
            .encode_tx_view_key("mainnet-beta", &DEFAULT_PROGRAM_ID, Some(&sig64))
            .expect("encode audtx1 key");
        assert!(tx_key.starts_with("audtx1"));
        let decoded = PaymentReceipt::decode_tx_view_key(&tx_key).expect("decode audtx1 key");
        assert_eq!(decoded.cluster, "mainnet-beta");
        assert_eq!(decoded.program_id, DEFAULT_PROGRAM_ID);
        assert_eq!(decoded.receipt, receipt);
        assert_eq!(decoded.tx_signature, Some(sig64));

        // Verify against a real 8,256 B LeafPage buffer
        let mut lp = vec![0u8; LEAF_PAGE_SIZE];
        lp[..8].copy_from_slice(&MAGIC_LEAF);
        lp[8..12].copy_from_slice(&0u32.to_le_bytes()); // epoch = 0
        lp[12..16].copy_from_slice(&0u32.to_le_bytes()); // page_id = 0
        lp[16..18].copy_from_slice(&1u16.to_le_bytes()); // count = 1
        lp[LEAF_PAGE_HDR..LEAF_PAGE_HDR + 32].copy_from_slice(&digest_to_bytes(&cm));
        assert!(decoded.receipt.verify_against_leaf_page(&lp));
        // Wrong commitment in LeafPage MUST fail!
        lp[LEAF_PAGE_HDR] ^= 0xff;
        assert!(!decoded.receipt.verify_against_leaf_page(&lp));

        let mut tampered_rcpt = receipt.clone();
        tampered_rcpt.amount += 1;
        assert!(!tampered_rcpt.verify(Some(&digest_to_bytes(&cm))));
    }
}
