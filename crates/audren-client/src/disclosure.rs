//! Showing something about shielded money to somebody else. None of it needs a Solana transaction.
//!
//! - **Mode 1:** a receipt for one payment ([`PaymentReceipt`]), alone or in a [`SelectiveDisclosureBundle`].
//! - **Mode 2:** a viewing key ([`crate::ReadOnlyViewKey`]), which shows everything and cannot spend.
//! - **Mode 3:** a proof of holdings (`audren-permission/v2`): the holder has unspent notes of at least `min_amount` of one
//!   token, now or at an earlier snapshot. It shows neither the balance nor the notes. A [`ProofPermissionGrant`] says to
//!   whom, for what purpose, how long, how often and how many times, and can be revoked. The proof is bound to the challenge
//!   of one request, and comes with witnesses that the nullifiers of the notes are not in their shards.

use std::collections::{HashMap, HashSet};

use audren_core::{
    ADDRESS_PAYLOAD_VERSION, DEFAULT_PROGRAM_ID, INV_REF_LEN, LEAF_PAGE_CAP, LEAF_PAGE_HDR,
    LEAF_PAGE_SIZE, MAGIC_LEAF, SUITE_1IN_UNION, SUITE_2IN_UNION,
};
use audren_prover::address::{decode_bech32m, encode_bech32m};
use audren_prover::{
    digest_from_bytes, digest_to_bytes, hash_note_u64, imt_shard_of, prove_mode3_permission,
    sha256_slices, verify_mode3_permission, AssetRef, AudrenInputWitness, AudrenVerifyScratch, Digest,
    FOREST_SUBTREES, ImtClient, Kb,
};

use solana_address::Address;

use crate::pda::canonical_cluster_name;
use crate::trees::{asset_vaults_hold, compute_forest_snapshot_hash, verify_imt_unspent, ImtShardSnapshot, ParsedAssetVault};

pub const DOM_PERMISSION_CHALLENGE: &[u8] = b"AUDR-PERM-CHALLENGE-V2|";
pub const SELECTIVE_DISCLOSURE_BUNDLE_VERSION: &str = "audren-disclosure-bundle/v1";
pub const MAX_DISCLOSURE_BUNDLE_RECEIPTS: usize = 256;

/// BIP-350 Bech32m HRP for a Scoped Single-Transaction View Key (`audtx1…`).
pub const HRP_TX_VIEW: &str = "audtx";
pub const TX_VIEW_FLAG_CLUSTER_MASK: u8 = 0x03;
pub const TX_VIEW_FLAG_HAS_INV_REF: u8 = 0x04;
pub const TX_VIEW_FLAG_HAS_TX_SIG: u8 = 0x08;
pub const TX_VIEW_FLAG_HAS_CUSTOM_PID: u8 = 0x10;
const TX_VIEW_BASE_LEN: usize = 116;

// =============================================================================
// Mode 1: Portable Single-Payment Receipt (`0` Solana TXs)
// =============================================================================

/// The clusters an `audtx1…` key can name. The first two bits of its flags are the index.
pub const TX_VIEW_CLUSTERS: [&str; 3] = ["mainnet-beta", "devnet", "localnet"];

/// Opening of one shielded note, disclosed by someone who knows it (payer or payee).
///
/// A verified receipt proves that a note with this opening exists on-chain. It does not prove who
/// paid: the opening is known to the payer and the payee, and a deposit publishes it in its
/// transaction.
///
/// `commitment = H(owner_pk, rho, amount, asset.id())` binds only those four values, the decimals of the token included.
/// `epoch` and `global_pos` say where the note is claimed to live and are checked by the on-chain
/// verification methods. `inv_ref` is a presenter-supplied label: it is **not** part of the
/// commitment and no method here can authenticate it.
#[derive(Clone, PartialEq, Eq)]
pub struct PaymentReceipt {
    pub epoch: u32,
    pub global_pos: u32,
    pub owner_pk: [u8; 32],
    pub rho: [u8; 32],
    pub amount: u64,
    pub asset: AssetRef,
    pub inv_ref: [u8; INV_REF_LEN],
    pub commitment: [u8; 32],
}

impl std::fmt::Debug for PaymentReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentReceipt")
            .field("epoch", &self.epoch)
            .field("global_pos", &self.global_pos)
            .field("amount", &self.amount)
            .field("rho", &"<REDACTED>")
            .finish()
    }
}

/// The `audtx1…` key in `input`: the text itself, or the one a share link carries after `verify=`.
fn tx_view_key_text(input: &str) -> &str {
    let input = input.trim();
    let lower = input.to_ascii_lowercase();
    let Some(at) = ["#verify=audtx1", "&verify=audtx1", "?verify=audtx1"].iter().find_map(|mark| lower.find(mark)) else {
        return input;
    };
    let key = &input[at + "#verify=".len()..];
    &key[..key.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(key.len())]
}

impl PaymentReceipt {
    pub fn build(
        epoch: u32,
        global_pos: u32,
        owner_pk: &Digest,
        rho: &Digest,
        amount: u64,
        asset: AssetRef,
    ) -> Self {
        Self::build_with_ref(epoch, global_pos, owner_pk, rho, amount, asset, [0u8; INV_REF_LEN])
    }

    pub fn build_with_ref(
        epoch: u32,
        global_pos: u32,
        owner_pk: &Digest,
        rho: &Digest,
        amount: u64,
        asset: AssetRef,
        inv_ref: [u8; INV_REF_LEN],
    ) -> Self {
        let cm = hash_note_u64(owner_pk, rho, amount, asset.id());
        Self {
            epoch,
            global_pos,
            owner_pk: digest_to_bytes(owner_pk),
            rho: digest_to_bytes(rho),
            amount,
            asset,
            inv_ref,
            commitment: digest_to_bytes(&cm),
        }
    }

    /// `true` when `(owner_pk, rho, amount, asset)` hashes to `commitment`.
    ///
    /// This is internal consistency only. Anyone can fabricate a preimage-consistent receipt
    /// for a note that was never deposited, so this result must never be shown as "verified";
    /// use [`Self::verify_on_chain`] or [`Self::verify_against_leaf_page`] for that.
    pub fn is_preimage_consistent(&self) -> bool {
        let Ok(pk) = digest_from_bytes(&self.owner_pk) else { return false };
        let Ok(rho) = digest_from_bytes(&self.rho) else { return false };
        self.asset.is_possible()
            && digest_to_bytes(&hash_note_u64(&pk, &rho, self.amount, self.asset.id())) == self.commitment
    }

    /// Verify the receipt against the authenticated on-chain leaf commitment stored at
    /// `(self.epoch, self.global_pos)`.
    ///
    /// `on_chain_leaf_cm` must be the leaf the caller read at exactly that epoch and position
    /// (e.g. `AudrenLedgerState::leaves[global_pos]` of a ledger for `self.epoch`); this method
    /// cannot check where the 32 bytes came from.
    ///
    /// `asset_vaults` must hold the `AssetVault` of `self.asset`, read from
    /// [`crate::pda::asset_vault_pda`]`(program, epoch, asset.id())` and owned by the
    /// program. A commitment holds only a 62-bit id of the token, and the vault stores the full mint,
    /// so a receipt whose token has no such vault is refused ([`ParsedAssetVault::holds`]).
    ///
    /// A receipt for an amount of zero is never valid: such a note pays nobody.
    ///
    /// `true` says that a note with this opening exists. It does not say who was paid, so compare
    /// `owner_pk` with the recipient you expect.
    pub fn verify_on_chain(&self, on_chain_leaf_cm: &[u8; 32], asset_vaults: &[ParsedAssetVault]) -> bool {
        self.amount > 0
            && self.is_preimage_consistent()
            && on_chain_leaf_cm == &self.commitment
            && asset_vaults_hold(asset_vaults, self.epoch, &self.asset)
    }

    /// Encode this single-transaction receipt into a compact BIP-350 Bech32m **Scoped Single-TX View Key (`audtx1…`)**.
    /// Matches TypeScript `encodeTxViewKey` byte-for-byte. It holds no spending or viewing key.
    pub fn encode_tx_view_key(
        &self,
        cluster: &str,
        program_id: &[u8; 32],
        tx_sig: Option<&[u8; 64]>,
    ) -> Result<String, &'static str> {
        if self.amount == 0 {
            return Err("amount must be > 0");
        }
        if !self.asset.is_possible() {
            return Err("no token has this mint with these decimals and this attempt");
        }
        if digest_from_bytes(&self.owner_pk).is_err() || digest_from_bytes(&self.rho).is_err() {
            return Err("owner_pk and rho must be canonical KoalaBear digests");
        }
        let name = canonical_cluster_name(cluster);
        let cluster_code = match TX_VIEW_CLUSTERS.iter().position(|known| *known == name) {
            Some(code) => code as u8,
            None => return Err("unsupported cluster for audtx1 key"),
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
        buf.extend_from_slice(&self.asset.mint);
        buf.extend_from_slice(&[self.asset.decimals, self.asset.attempt]);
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

    /// Decode a BIP-350 Bech32m **Scoped Single-TX View Key (`audtx1…`)**, or a share link that carries
    /// one (`https://audren.xyz/demo/?mode=permissions&view=verify#verify=audtx1…`).
    ///
    /// Decoding checks the encoding and recomputes the commitment from the embedded opening; it
    /// proves nothing about the chain. `cluster`, `inv_ref` and `tx_signature` are
    /// presenter-supplied and unauthenticated.
    pub fn decode_tx_view_key(encoded: &str) -> Option<DecodedTxViewKey> {
        let (hrp, p) = decode_bech32m(tx_view_key_text(encoded))?;
        if hrp != HRP_TX_VIEW || p.len() < TX_VIEW_BASE_LEN || p[0] != ADDRESS_PAYLOAD_VERSION {
            return None;
        }
        let flags = p[1];
        if (flags & 0xe0) != 0 {
            return None;
        }
        let cluster = *TX_VIEW_CLUSTERS.get(usize::from(flags & TX_VIEW_FLAG_CLUSTER_MASK))?;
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
        let asset = AssetRef { mint: p[18..50].try_into().ok()?, decimals: p[50], attempt: p[51] };
        if !asset.is_possible() {
            return None;
        }
        let owner_pk = digest_from_bytes(p[52..84].try_into().ok()?).ok()?;
        let rho = digest_from_bytes(p[84..116].try_into().ok()?).ok()?;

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
        let receipt = PaymentReceipt::build_with_ref(epoch, global_pos, &owner_pk, &rho, amount, asset, inv_ref);
        Some(DecodedTxViewKey {
            cluster: cluster.to_string(),
            program_id,
            receipt,
            tx_signature,
        })
    }

    /// Verify this receipt against the raw data of the `LeafPage` (`AUDRLFP2`) account covering
    /// `global_pos`.
    ///
    /// `leaf_page_data` must be the data of the account at
    /// `leaf_page_pda(program, self.epoch, self.global_pos / 256)` **owned by the Audren
    /// program** on the cluster the payment is claimed on. The page is checked for size, magic,
    /// epoch, page id and that `global_pos` is populated, but a single page is not authenticated
    /// against the `MaspPool` roots: the result is as trustworthy as the RPC endpoint that
    /// served the page. Use [`crate::trees::verify_leaf_pages`] + [`Self::verify_on_chain`] for
    /// root-authenticated verification. `asset_vaults` and the limit on the recipient are those of
    /// [`Self::verify_on_chain`].
    pub fn verify_against_leaf_page(&self, leaf_page_data: &[u8], asset_vaults: &[ParsedAssetVault]) -> bool {
        if leaf_page_data.len() != LEAF_PAGE_SIZE || leaf_page_data[..8] != MAGIC_LEAF {
            return false;
        }
        let expected_page_id = self.global_pos / (LEAF_PAGE_CAP as u32);
        let local_slot = (self.global_pos % (LEAF_PAGE_CAP as u32)) as usize;
        let le32 = |o: usize| {
            u32::from_le_bytes([
                leaf_page_data[o],
                leaf_page_data[o + 1],
                leaf_page_data[o + 2],
                leaf_page_data[o + 3],
            ])
        };
        let page_epoch = le32(8);
        let page_id = le32(12);
        let count = u16::from_le_bytes([leaf_page_data[16], leaf_page_data[17]]) as usize;
        if page_epoch != self.epoch || page_id != expected_page_id || count > LEAF_PAGE_CAP || local_slot >= count {
            return false;
        }
        let off = LEAF_PAGE_HDR + local_slot * 32;
        let mut leaf = [0u8; 32];
        leaf.copy_from_slice(&leaf_page_data[off..off + 32]);
        self.verify_on_chain(&leaf, asset_vaults)
    }
}

/// Decoded content of a Scoped Single-TX View Key (`audtx1…`). Nothing in it is verified against
/// the chain; `cluster`, `receipt.inv_ref` and `tx_signature` are unauthenticated labels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedTxViewKey {
    pub cluster: String,
    pub program_id: [u8; 32],
    pub receipt: PaymentReceipt,
    pub tx_signature: Option<[u8; 64]>,
}

/// A bundle of receipts (`audren-disclosure-bundle/v1`), such as all invoices of a vendor or a tax year. The verifier checks
/// them against leaves it authenticated itself, and learns nothing about any other payment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectiveDisclosureBundle {
    pub version: String,
    pub label: String,
    pub receipts: Vec<PaymentReceipt>,
    pub created_at_ms: u64,
}

/// Why a bundle failed a structural / preimage-consistency check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectiveDisclosureFailure {
    pub reason: String,
    pub failed_index: Option<usize>,
}

/// Outcome of [`SelectiveDisclosureBundle::verify_on_chain`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectiveDisclosureVerification {
    pub ok: bool,
    pub verified_count: usize,
    pub totals_by_asset: HashMap<AssetRef, u128>,
    pub reason: Option<String>,
    pub failed_index: Option<usize>,
}

impl SelectiveDisclosureBundle {
    /// Assemble a bundle to hand to a verifier (stamped with the current bundle version).
    pub fn new(
        label: impl Into<String>,
        receipts: Vec<PaymentReceipt>,
        created_at_ms: u64,
    ) -> Result<Self, &'static str> {
        let label = label.into().trim().to_string();
        if label.is_empty() || label.len() > 64 {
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

    /// Rebuild a bundle exactly as received from a presenter, keeping the presenter's
    /// `version` string so the checks below can reject a version this build does not understand.
    pub fn from_received(
        version: impl Into<String>,
        label: impl Into<String>,
        receipts: Vec<PaymentReceipt>,
        created_at_ms: u64,
    ) -> Self {
        Self { version: version.into(), label: label.into(), receipts, created_at_ms }
    }

    /// Structural and preimage-consistency check: supported version, label and size bounds,
    /// non-zero amounts, no duplicate `(epoch, global_pos)` or commitment, and every receipt's
    /// opening hashes to its own commitment. Returns the per-token sums of the *claimed* amounts.
    ///
    /// Passing this check does **not** mean any payment exists on-chain; a bundle that has only
    /// passed this check must never be presented as verified.
    pub fn check_preimage_consistency(
        &self,
    ) -> Result<HashMap<AssetRef, u128>, SelectiveDisclosureFailure> {
        self.check(None)
    }

    /// Verify every receipt against the authenticated leaf commitments of `ledger_epoch`
    /// (`on_chain_leaves[global_pos]`, e.g. the leaves returned by
    /// [`crate::trees::verify_leaf_pages`]), rejecting duplicates and returning exact verified
    /// per-token atomic totals. `asset_vaults` must hold the on-chain `AssetVault` of every token in
    /// the bundle; see [`PaymentReceipt::verify_on_chain`].
    pub fn verify_on_chain(
        &self,
        ledger_epoch: u32,
        on_chain_leaves: &[Digest],
        asset_vaults: &[ParsedAssetVault],
    ) -> SelectiveDisclosureVerification {
        match self.check(Some((ledger_epoch, on_chain_leaves, asset_vaults))) {
            Ok(totals_by_asset) => SelectiveDisclosureVerification {
                ok: true,
                verified_count: self.receipts.len(),
                totals_by_asset,
                reason: None,
                failed_index: None,
            },
            Err(f) => SelectiveDisclosureVerification {
                ok: false,
                verified_count: 0,
                totals_by_asset: HashMap::new(),
                reason: Some(f.reason),
                failed_index: f.failed_index,
            },
        }
    }

    fn check(
        &self,
        chain: Option<(u32, &[Digest], &[ParsedAssetVault])>,
    ) -> Result<HashMap<AssetRef, u128>, SelectiveDisclosureFailure> {
        let fail = |reason: &str, failed_index: Option<usize>| SelectiveDisclosureFailure {
            reason: reason.to_string(),
            failed_index,
        };
        if self.version != SELECTIVE_DISCLOSURE_BUNDLE_VERSION {
            return Err(fail("Unsupported selective disclosure bundle version", None));
        }
        if !(1..=64).contains(&self.label.trim().len()) {
            return Err(fail("Bundle label must be 1..=64 UTF-8 bytes", None));
        }
        if self.receipts.is_empty() || self.receipts.len() > MAX_DISCLOSURE_BUNDLE_RECEIPTS {
            return Err(fail("Bundle must contain 1..=256 receipts", None));
        }
        let mut seen_pos: HashSet<(u32, u32)> = HashSet::with_capacity(self.receipts.len());
        let mut seen_cm: HashSet<[u8; 32]> = HashSet::with_capacity(self.receipts.len());
        let mut totals: HashMap<AssetRef, u128> = HashMap::new();
        for (i, r) in self.receipts.iter().enumerate() {
            if r.amount == 0 {
                return Err(fail("Receipt amount must be > 0", Some(i)));
            }
            if !seen_pos.insert((r.epoch, r.global_pos)) {
                return Err(fail("Duplicate (epoch, global_pos) receipt in bundle", Some(i)));
            }
            if !seen_cm.insert(r.commitment) {
                return Err(fail("Duplicate note commitment in bundle", Some(i)));
            }
            match chain {
                Some((ledger_epoch, leaves, asset_vaults)) => {
                    if r.epoch != ledger_epoch {
                        return Err(fail("Receipt epoch mismatch against verified ledger", Some(i)));
                    }
                    let Some(leaf) = leaves.get(r.global_pos as usize) else {
                        return Err(fail("Receipt global_pos out of verified LeafPage bounds", Some(i)));
                    };
                    if !asset_vaults_hold(asset_vaults, r.epoch, &r.asset) {
                        return Err(fail("No on-chain AssetVault confirms the token of this receipt", Some(i)));
                    }
                    if !r.verify_on_chain(&digest_to_bytes(leaf), asset_vaults) {
                        return Err(fail("Receipt commitment preimage or on-chain leaf mismatch", Some(i)));
                    }
                }
                None => {
                    if !r.is_preimage_consistent() {
                        return Err(fail("Receipt commitment preimage mismatch", Some(i)));
                    }
                }
            }
            let entry = totals.entry(r.asset).or_insert(0u128);
            let Some(next) = entry.checked_add(r.amount as u128) else {
                return Err(fail("Bundle token total overflow", Some(i)));
            };
            *entry = next;
        }
        Ok(totals)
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

/// The pool and the nullifier shards of a proof's notes as of ONE moment, `slot`. All of it must come from one read: with a
/// shard from before a spend and a pool from after it, a spent note and its change both look like current holdings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionSnapshot {
    pub slot: u64,
    pub epoch: u32,
    pub forest_seq: u32,
    pub forest_hash: [u8; 32],
    pub imt_shards: Vec<ImtShardSnapshot>,
}

impl PermissionSnapshot {
    /// Binds every listed shard, in the order of their ids:
    /// `shard_id(1) | next_idx(4) | root(32) | number of pending nullifiers(1) | pending nullifiers(32 each)`.
    pub fn imt_roots_digest(&self) -> [u8; 32] {
        let mut sorted: Vec<&ImtShardSnapshot> = self.imt_shards.iter().collect();
        sorted.sort_by_key(|s| s.shard_id);
        let mut buf = Vec::with_capacity(sorted.len() * 38);
        for s in sorted {
            buf.push(s.shard_id);
            buf.extend_from_slice(&s.next_idx.to_le_bytes());
            buf.extend_from_slice(&s.root);
            // A shard has at most 32. A longer list from outside gets a count that no real shard has.
            buf.push(u8::try_from(s.pending.len()).unwrap_or(u8::MAX));
            buf.extend_from_slice(s.pending.as_flattened());
        }
        sha256_slices(&[b"AUDR-IMT-SNAP|", &buf])
    }

    pub fn shard(&self, shard_id: u8) -> Option<&ImtShardSnapshot> {
        self.imt_shards.iter().find(|s| s.shard_id == shard_id)
    }

    /// `true` when both describe the same pool state: slot, epoch, forest sequence, forest hash
    /// and the same `ImtShard`s (compared by [`Self::imt_roots_digest`], so the order
    /// in which shards are listed does not matter).
    pub fn same_as(&self, other: &Self) -> bool {
        self.slot == other.slot
            && self.epoch == other.epoch
            && self.forest_seq == other.forest_seq
            && self.forest_hash == other.forest_hash
            && self.imt_shards.len() == other.imt_shards.len()
            && self.imt_roots_digest() == other.imt_roots_digest()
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
    pub asset: AssetRef,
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
    let cluster = canonical_cluster_name(&grant.cluster);
    let cl_len = (cluster.len() as u32).to_le_bytes();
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
        cluster.as_bytes(),
        &grant.program_id,
        &grant.pool_pda,
        &grant.grant_id,
        &rc_len,
        grant.recipient.as_bytes(),
        &pu_len,
        grant.purpose.as_bytes(),
        &grant.asset.mint,
        &[grant.asset.decimals, grant.asset.attempt],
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

/// Mode 3 PQ ZK Threshold Balance Proof (`sum(inputs) >= threshold`, hiding the exact holdings and
/// the note openings).
///
/// The proof carries the nullifier(s) `nf1` / `nf2` of the notes it was made over so the verifier
/// can check they are unspent. Whoever receives the proof can therefore recognise the later
/// on-chain spend of those notes; present it only to a verifier that may learn that link.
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

/// Makes a proof of holdings from one note (`SUITE_1IN_UNION`) or two (`SUITE_2IN_UNION`), with the witnesses that their
/// nullifiers are unspent. `None` when a note is spent, and when the threshold is zero or more than the notes are worth.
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

    let unspent = |nf: &[u8; 32]| {
        let shard_id = imt_shard_of(nf);
        Some(ImtNonMembershipProof {
            shard_id,
            next_idx: imt.shards[usize::from(shard_id)].next_idx(),
            witness_bytes: imt.build_witness(nf).ok()?,
        })
    };
    let nf1_b = digest_to_bytes(&nf1);
    let imt_proof_1 = unspent(&nf1_b)?;

    let (nf2_opt, imt_proof_2) = if has_in2 {
        let nf2_b = digest_to_bytes(&nf2);
        if nf2_b == nf1_b {
            return None;
        }
        (Some(nf2_b), Some(unspent(&nf2_b)?))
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

/// Slots per second used to turn a proof lifetime in seconds into the latest slot a proof may
/// name as its expiry: Solana's target rate, the same one the program's `SLOTS_PER_DAY` assumes.
pub const PERMISSION_MAX_SLOTS_PER_SEC: u64 = 5;

/// `scope_id` used by wallets and verifiers that do not negotiate a narrower scope.
pub const DEFAULT_PERMISSION_SCOPE_ID: u32 = 1;

/// Canonical 32-byte verifier identity a Mode 3 proof is bound to for a grant recipient:
/// `SHA256("verifier|" || recipient)`.
pub fn permission_verifier_id(recipient: &str) -> [u8; 32] {
    sha256_slices(&[b"verifier|", recipient.as_bytes()])
}

/// Everything a relying party requires of a Mode 3 proof. Every field is the verifier's own
/// value; nothing is taken from the proof being checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mode3Expectations {
    pub program_id: [u8; 32],
    pub epoch: u32,
    /// Token the holdings must be in. The proof is about exactly this one, decimals included.
    pub asset: AssetRef,
    /// The proof must prove at least this amount (`proof.threshold >= min_threshold`).
    pub min_threshold: u64,
    /// Identity the proof must have been made for (see [`permission_verifier_id`]).
    pub verifier_id: [u8; 32],
    pub scope_id: u32,
    /// The verifier's own freshly issued challenge.
    pub challenge: [u8; 32],
    /// Current slot read from the chain clock by the verifier.
    pub current_slot: u64,
    /// Latest `expires_at_slot` the verifier accepts; a proof valid further into the future than
    /// the verifier's policy allows is rejected.
    pub max_expires_at_slot: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode3Reject {
    ProgramMismatch,
    EpochMismatch,
    /// No `AssetVault` passed by the verifier holds `expected.asset` in the epoch.
    MintNotConfirmed,
    AssetMismatch,
    ThresholdBelowMinimum,
    VerifierMismatch,
    ScopeMismatch,
    ChallengeMismatch,
    Expired,
    ExpiryBeyondBound,
    SnapshotMismatch,
    MalformedProof,
    CryptoFailed,
    /// A proved note's nullifier is not shown absent from the trusted `ImtShard`: from its tree and from its queue.
    NotProvenUnspent,
}

/// Verify a Mode 3 PQ ZK Threshold Balance Proof against the verifier's own expectations, the
/// exact `MaspPool` forest and the trusted `PermissionSnapshot` IMT shard root(s).
///
/// Fails closed on any difference between the proof's self-declared terms and `expected`, so a
/// proof made for another verifier, scope, asset, program, challenge or a lower threshold is
/// rejected before any cryptography runs. `forest_roots` / `forest_base_pos` and `snapshot` must
/// come from the verifier's own read of the chain.
///
/// `asset_vaults` must hold the on-chain `AssetVault` of `expected.asset`, because the proof names its
/// token by a 62-bit id alone; see [`PaymentReceipt::verify_on_chain`].
pub fn verify_mode3_threshold_proof(
    tbp: &ThresholdBalanceProof,
    expected: &Mode3Expectations,
    forest_roots: &[Digest; FOREST_SUBTREES],
    forest_base_pos: &[u32; FOREST_SUBTREES],
    snapshot: &PermissionSnapshot,
    asset_vaults: &[ParsedAssetVault],
) -> Result<(), Mode3Reject> {
    if !asset_vaults_hold(asset_vaults, tbp.epoch, &expected.asset) {
        return Err(Mode3Reject::MintNotConfirmed);
    }
    self_check_mode3_threshold_proof(tbp, expected, forest_roots, forest_base_pos, snapshot)
}

/// For the wallet that made a proof, before it sends it: every check of
/// [`verify_mode3_threshold_proof`] except the token's `AssetVault`. It does not tell a relying party
/// which token was proved.
pub fn self_check_mode3_threshold_proof(
    tbp: &ThresholdBalanceProof,
    expected: &Mode3Expectations,
    forest_roots: &[Digest; FOREST_SUBTREES],
    forest_base_pos: &[u32; FOREST_SUBTREES],
    snapshot: &PermissionSnapshot,
) -> Result<(), Mode3Reject> {
    let asset_id = expected.asset.id();
    if tbp.program_id != expected.program_id {
        return Err(Mode3Reject::ProgramMismatch);
    }
    if tbp.epoch != expected.epoch || snapshot.epoch != expected.epoch {
        return Err(Mode3Reject::EpochMismatch);
    }
    if !expected.asset.is_possible() || tbp.asset_id != asset_id {
        return Err(Mode3Reject::AssetMismatch);
    }
    if tbp.threshold == 0 || expected.min_threshold == 0 || tbp.threshold < expected.min_threshold {
        return Err(Mode3Reject::ThresholdBelowMinimum);
    }
    if tbp.verifier_id != expected.verifier_id {
        return Err(Mode3Reject::VerifierMismatch);
    }
    if tbp.scope_id != expected.scope_id {
        return Err(Mode3Reject::ScopeMismatch);
    }
    if tbp.challenge != expected.challenge {
        return Err(Mode3Reject::ChallengeMismatch);
    }
    if expected.current_slot > tbp.expires_at_slot {
        return Err(Mode3Reject::Expired);
    }
    if tbp.expires_at_slot > expected.max_expires_at_slot {
        return Err(Mode3Reject::ExpiryBeyondBound);
    }
    if compute_forest_snapshot_hash(forest_roots, forest_base_pos) != snapshot.forest_hash {
        return Err(Mode3Reject::SnapshotMismatch);
    }
    let nf1 = digest_from_bytes(&tbp.nf1).map_err(|_| Mode3Reject::MalformedProof)?;
    let nf2 = match tbp.nf2 {
        Some(b) => {
            if b == tbp.nf1 {
                return Err(Mode3Reject::MalformedProof);
            }
            digest_from_bytes(&b).map_err(|_| Mode3Reject::MalformedProof)?
        }
        None => [Kb::ZERO; 8],
    };
    let cm_surplus = digest_from_bytes(&tbp.cm_surplus).map_err(|_| Mode3Reject::MalformedProof)?;

    let mut scratch = Box::new(AudrenVerifyScratch::zeroed());
    verify_mode3_permission(
        audren_prover::HostSha256,
        tbp.suite_id,
        &expected.program_id,
        expected.epoch,
        forest_roots,
        forest_base_pos,
        nf1,
        nf2,
        cm_surplus,
        tbp.threshold,
        asset_id,
        tbp.expires_at_slot,
        expected.current_slot,
        &expected.verifier_id,
        expected.scope_id,
        &expected.challenge,
        &tbp.proof,
        &mut scratch,
    )
    .map_err(|_| Mode3Reject::CryptoFailed)?;

    // Every proved note must be unspent.
    check_unspent(snapshot, &tbp.nf1, &tbp.imt_proof_1)?;
    if let Some(nf2_b) = tbp.nf2 {
        let Some(ref p2) = tbp.imt_proof_2 else {
            return Err(Mode3Reject::MalformedProof);
        };
        check_unspent(snapshot, &nf2_b, p2)?;
    }
    Ok(())
}

fn check_unspent(
    snapshot: &PermissionSnapshot,
    nf: &[u8; 32],
    proof: &ImtNonMembershipProof,
) -> Result<(), Mode3Reject> {
    let shard_id = imt_shard_of(nf);
    if proof.shard_id != shard_id {
        return Err(Mode3Reject::MalformedProof);
    }
    let Some(snap) = snapshot.shard(shard_id) else {
        return Err(Mode3Reject::SnapshotMismatch);
    };
    if snap.next_idx != proof.next_idx
        || !verify_imt_unspent(snap, nf, &proof.witness_bytes)
    {
        return Err(Mode3Reject::NotProvenUnspent);
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PermissionReject {
    /// No grant with this `grant_id` was accepted by [`PermissionProofVerifier::register_grant`].
    UnknownGrant,
    ProgramMismatch,
    ClusterMismatch,
    /// The grant names another epoch, or a pool address that is not this program's `MaspPool`.
    PoolMismatch,
    /// The grant is for another token, or no `AssetVault` passed by the verifier holds it.
    MintMismatch,
    /// The grant's threshold is below the relying party's minimum (or that minimum is zero).
    MinAmountMismatch,
    /// The grant's snapshot pinning is not the one the relying party requires: a historical grant
    /// where live proofs are required, a live grant where a pinned snapshot is required, a pinned
    /// snapshot other than the relying party's own, or a live grant that carries a snapshot.
    HistoricalSnapshotUntrusted,
    RecipientMismatch,
    /// Another purpose than the required one, or one longer than [`MAX_PERMISSION_PURPOSE_LEN`].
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
    /// The snapshot is older than [`PermissionProofVerifier::max_snapshot_age_slots`].
    SnapshotTooOld,
    /// The presented request is not one this verifier issued (unknown nonce, or its times or
    /// snapshot differ from the issued ones).
    UnissuedRequest,
    /// The grant has [`MAX_OPEN_REQUESTS_PER_GRANT`] unexpired requests.
    TooManyOpenRequests,
    ChallengeMismatch,
    TermsMismatch,
    VerifierMismatch,
    ScopeMismatch,
    CryptoFailed,
}

impl From<Mode3Reject> for PermissionReject {
    fn from(r: Mode3Reject) -> Self {
        match r {
            Mode3Reject::MintNotConfirmed => Self::MintMismatch,
            Mode3Reject::ProgramMismatch
            | Mode3Reject::EpochMismatch
            | Mode3Reject::AssetMismatch
            | Mode3Reject::ThresholdBelowMinimum
            | Mode3Reject::ExpiryBeyondBound => Self::TermsMismatch,
            Mode3Reject::VerifierMismatch => Self::VerifierMismatch,
            Mode3Reject::ScopeMismatch => Self::ScopeMismatch,
            Mode3Reject::ChallengeMismatch => Self::ChallengeMismatch,
            Mode3Reject::Expired => Self::ProofExpired,
            Mode3Reject::SnapshotMismatch => Self::SnapshotMismatch,
            Mode3Reject::MalformedProof
            | Mode3Reject::CryptoFailed
            | Mode3Reject::NotProvenUnspent => Self::CryptoFailed,
        }
    }
}

/// Longest `proof_ttl_sec` a relying party accepts unless it says otherwise (one hour).
pub const DEFAULT_MAX_PROOF_TTL_SEC: u64 = 3_600;

/// Most slots a live snapshot may lie behind the current slot unless the relying party says
/// otherwise (10 minutes at [`PERMISSION_MAX_SLOTS_PER_SEC`]).
pub const DEFAULT_MAX_SNAPSHOT_AGE_SLOTS: u64 = 3_000;

/// Longest `purpose` of a grant, in UTF-8 bytes.
pub const MAX_PERMISSION_PURPOSE_LEN: usize = 1_024;

/// The terms a relying party requires before it accepts proofs under a grant.
///
/// A grant object arrives from the wallet side. Every field of it that decides what a proof means
/// is compared with these values, which are the relying party's own, before the grant is used.
/// [`Self::new`] takes the three values only the relying party can know and sets the rest to the
/// strict defaults: mainnet-beta, the canonical program, epoch `0`, proofs against the live chain,
/// each request accepted once, proofs valid for at most one hour.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantExpectations {
    /// Token the holdings must be in ([`AssetRef::NATIVE_SOL`] for SOL).
    pub asset: AssetRef,
    /// Smallest threshold accepted (`>= 1`); the grant's `min_amount` must be at least this.
    pub min_amount: u64,
    /// Identity the proofs must be addressed to: this relying party.
    pub recipient: String,
    /// `None` accepts any purpose.
    pub purpose: Option<String>,
    pub cluster: String,
    pub program_id: [u8; 32],
    pub epoch: u32,
    /// `None`: the grant must be live, i.e. every proof holds against the chain as it is when
    /// verified. `Some(snapshot)`: the grant must be pinned to exactly this snapshot, which the
    /// relying party read from the chain itself. A proof against a past snapshot shows the funds
    /// existed then, not that they are still unspent.
    pub historical_snapshot: Option<PermissionSnapshot>,
    /// `true`: the grant must make every request single-use.
    pub single_use: bool,
    /// Longest proof lifetime accepted, in seconds.
    pub max_proof_ttl_sec: u64,
}

impl GrantExpectations {
    pub fn new(asset: AssetRef, min_amount: u64, recipient: impl Into<String>) -> Self {
        Self {
            asset,
            min_amount,
            recipient: recipient.into(),
            purpose: None,
            cluster: "mainnet-beta".to_string(),
            program_id: DEFAULT_PROGRAM_ID,
            epoch: 0,
            historical_snapshot: None,
            single_use: true,
            max_proof_ttl_sec: DEFAULT_MAX_PROOF_TTL_SEC,
        }
    }

    /// Compare a grant received from the wallet side with these expectations.
    pub fn check(&self, grant: &ProofPermissionGrant) -> Result<(), PermissionReject> {
        if grant.program_id != self.program_id {
            return Err(PermissionReject::ProgramMismatch);
        }
        if canonical_cluster_name(&grant.cluster) != canonical_cluster_name(&self.cluster) {
            return Err(PermissionReject::ClusterMismatch);
        }
        let pool = crate::pda::masp_pool_pda(&Address::new_from_array(self.program_id), self.epoch).0;
        if grant.epoch != self.epoch || grant.pool_pda != *pool.as_array() {
            return Err(PermissionReject::PoolMismatch);
        }
        if grant.asset != self.asset || !self.asset.is_possible() {
            return Err(PermissionReject::MintMismatch);
        }
        if self.min_amount == 0 || grant.min_amount < self.min_amount {
            return Err(PermissionReject::MinAmountMismatch);
        }
        match (&self.historical_snapshot, grant.snapshot_kind, &grant.historical_snapshot) {
            (None, SnapshotKind::Live, None) => {}
            (Some(own), SnapshotKind::Historical, Some(pinned)) if pinned.same_as(own) => {}
            _ => return Err(PermissionReject::HistoricalSnapshotUntrusted),
        }
        if grant.single_use != self.single_use {
            return Err(PermissionReject::TermsMismatch);
        }
        if grant.proof_ttl_sec == 0 || grant.proof_ttl_sec > self.max_proof_ttl_sec {
            return Err(PermissionReject::TermsMismatch);
        }
        if grant.recipient != self.recipient {
            return Err(PermissionReject::RecipientMismatch);
        }
        if grant.purpose.len() > MAX_PERMISSION_PURPOSE_LEN
            || self.purpose.as_ref().is_some_and(|p| *p != grant.purpose)
        {
            return Err(PermissionReject::PurposeMismatch);
        }
        Ok(())
    }
}

/// Evaluate all time, scope, cadence, and snapshot policy bounds for a permissioned proof.
///
/// `now_sec` and `trusted_snapshot` are the verifier's own clock and chain read.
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
    if req.expires_at_sec > req.not_before_sec.saturating_add(grant.proof_ttl_sec)
        || grant.valid_until_sec.is_some_and(|until| req.expires_at_sec > until)
    {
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
            if !req.snapshot.same_as(h) || !trusted_snapshot.same_as(h) {
                return Err(PermissionReject::SnapshotMismatch);
            }
        }
        SnapshotKind::Live => {
            if !req.snapshot.same_as(trusted_snapshot) {
                return Err(PermissionReject::SnapshotMismatch);
            }
        }
    }
    Ok(())
}

/// Most unexpired requests a [`PermissionProofVerifier`] keeps for one grant. Counted per grant, so
/// a customer who asks for many cannot block another.
pub const MAX_OPEN_REQUESTS_PER_GRANT: usize = 256;

struct IssuedRequest {
    challenge: [u8; 32],
    expires_at_sec: u64,
}

/// Stateful relying-party verifier for Proof Permissions: the grants it has accepted, the requests
/// it has issued, and the replay state of both.
///
/// A presentation is accepted only for a grant that passed [`Self::register_grant`] and a request
/// recorded by [`Self::register_issued_request`]; the nonce, times and snapshot of the request are
/// therefore the verifier's, never the presenter's.
///
/// All state lives in memory, so "once", "once per period" and `max_uses` hold within one object.
/// A relying party that restarts, or runs several instances, also keeps the grants, the issued
/// requests and a table of use keys with a unique constraint. When a presentation is accepted, insert
/// every key of [`PermissionVerdict::use_keys`] into that table in one transaction **before** granting
/// anything; if one is already there, the use was spent elsewhere and the presentation is refused.
/// After a restart, pass the stored keys to [`Self::register_used`], and register the grants and
/// open requests again.
pub struct PermissionProofVerifier {
    /// Most slots a live snapshot may lie behind the current slot; at first
    /// [`DEFAULT_MAX_SNAPSHOT_AGE_SLOTS`].
    pub max_snapshot_age_slots: u64,
    grants: HashMap<[u8; 32], ProofPermissionGrant>,
    /// Grant id -> `request_nonce` -> the requests this verifier issued for the grant.
    issued_requests: HashMap<[u8; 32], HashMap<[u8; 32], IssuedRequest>>,
    /// Every use key accepted here or passed to [`Self::register_used`].
    used: HashSet<String>,
    /// Grant id in hex -> the highest use number known for it.
    use_counts: HashMap<String, u64>,
    /// The relying party's clock as last passed in; tells [`Self::register_grant`] which grants ended.
    last_now_sec: u64,
    /// `last_now_sec` when the ended grants were last forgotten, so that many registrations stay cheap.
    swept_at_sec: Option<u64>,
}

impl Default for PermissionProofVerifier {
    fn default() -> Self {
        Self {
            max_snapshot_age_slots: DEFAULT_MAX_SNAPSHOT_AGE_SLOTS,
            grants: HashMap::new(),
            issued_requests: HashMap::new(),
            used: HashSet::new(),
            use_counts: HashMap::new(),
            last_now_sec: 0,
            swept_at_sec: None,
        }
    }
}

/// An accepted presentation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionVerdict {
    /// The scope the proof is bound to.
    pub scope_id: u32,
    /// What this acceptance used up, to be recorded before acting on it (see
    /// [`PermissionProofVerifier`]). The same strings as in every Audren SDK, in this order:
    /// `nonce:<request nonce>` when the grant is single-use, `period:<grant id>:<period index>` when
    /// it has a cadence, and `use:<grant id>:<n>` when it has `max_uses`, `n` being the highest use
    /// known so far plus one. Nonce and grant id are 64 lowercase hex digits. Empty for a grant with
    /// none of the three limits.
    pub use_keys: Vec<String>,
}

/// A string passed to [`PermissionProofVerifier::register_used`] is not a use key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidUseKey {
    pub index: usize,
}

impl std::fmt::Display for InvalidUseKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Not a permission use key (item {}); nothing was registered. Pass the use_keys of a verdict unchanged.",
            self.index
        )
    }
}

impl std::error::Error for InvalidUseKey {}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `None` when `key` is not a use key; for a `use:` key, its grant id and use number.
fn parse_use_key(key: &str) -> Option<Option<(&str, u64)>> {
    let id = |s: &str| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let number = |s: &str, max: usize| (1..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    match key.split(':').collect::<Vec<_>>()[..] {
        ["nonce", nonce] if id(nonce) => Some(None),
        ["period", grant, period] if id(grant) && number(period, 20) => Some(None),
        ["use", grant, n] if id(grant) && number(n, 15) && !n.starts_with('0') => Some(Some((grant, n.parse().ok()?))),
        _ => None,
    }
}

impl PermissionProofVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark uses as spent that another verifier, or this one before a restart, accepted: the
    /// [`PermissionVerdict::use_keys`] of its verdicts. Before or after [`Self::register_grant`], and
    /// any number of times. When one key is malformed, none is registered.
    pub fn register_used<S: AsRef<str>>(&mut self, use_keys: &[S]) -> Result<(), InvalidUseKey> {
        let parsed = use_keys
            .iter()
            .enumerate()
            .map(|(index, key)| parse_use_key(key.as_ref()).ok_or(InvalidUseKey { index }))
            .collect::<Result<Vec<_>, _>>()?;
        self.used.extend(use_keys.iter().map(|key| key.as_ref().to_owned()));
        for (grant, n) in parsed.into_iter().flatten() {
            let count = self.use_counts.entry(grant.to_owned()).or_insert(0);
            *count = n.max(*count);
        }
        Ok(())
    }

    /// Accept `grant` only if it matches what this relying party requires ([`GrantExpectations`]).
    /// On rejection nothing is registered.
    ///
    /// While a `grant_id` is registered, a second registration is refused with
    /// [`PermissionReject::TermsMismatch`], whatever terms it carries. The terms and a revocation
    /// recorded for a grant can therefore not be replaced by handing the verifier another copy of it.
    /// What was used under an id stays used, also after the grant has been removed.
    ///
    /// Also forgets the registered grants that had ended by the last `now_sec` of
    /// [`Self::verify_presentation`] or `issued_at_sec` of [`Self::register_issued_request`]; proofs
    /// for them are then refused as [`PermissionReject::UnknownGrant`]. A grant without an end stays
    /// until [`Self::remove_grant`].
    pub fn register_grant(
        &mut self,
        grant: ProofPermissionGrant,
        expected: &GrantExpectations,
    ) -> Result<(), PermissionReject> {
        let now_sec = self.last_now_sec;
        if self.swept_at_sec.replace(now_sec) != Some(now_sec) {
            self.grants.retain(|_, g| g.valid_until_sec.is_none_or(|until| now_sec < until));
            self.issued_requests.retain(|grant_id, _| self.grants.contains_key(grant_id));
        }
        if self.grants.contains_key(&grant.grant_id) {
            return Err(PermissionReject::TermsMismatch);
        }
        expected.check(&grant)?;
        self.grants.insert(grant.grant_id, grant);
        Ok(())
    }

    /// Record a request this relying party issued for a registered grant. `req.request_nonce`
    /// must be 32 fresh random bytes; `req.snapshot` is the pool state the relying party read
    /// (for a historical grant, the pinned snapshot).
    ///
    /// The request is accepted once per verifier object. Two objects that know the same request would
    /// each accept its proof once: record [`PermissionVerdict::use_keys`] in a shared table.
    ///
    /// Requests that expired by `req.issued_at_sec` can never be accepted and are dropped. A grant
    /// with [`MAX_OPEN_REQUESTS_PER_GRANT`] unexpired requests gets no further one.
    pub fn register_issued_request(&mut self, req: &ProofPermissionRequest) -> Result<(), PermissionReject> {
        self.last_now_sec = req.issued_at_sec;
        let grant = self.grants.get(&req.grant_id).ok_or(PermissionReject::UnknownGrant)?;
        let challenge = compute_permission_challenge(grant, req);
        let open = self.issued_requests.entry(req.grant_id).or_default();
        open.retain(|_, issued| issued.expires_at_sec > req.issued_at_sec);
        if open.len() >= MAX_OPEN_REQUESTS_PER_GRANT {
            return Err(PermissionReject::TooManyOpenRequests);
        }
        open.insert(req.request_nonce, IssuedRequest { challenge, expires_at_sec: req.expires_at_sec });
        Ok(())
    }

    /// Mark a registered grant revoked: every later presentation under it is rejected. Returns
    /// `false` when the grant is not registered.
    pub fn revoke_grant(&mut self, grant_id: &[u8; 32], now_sec: u64) -> bool {
        match self.grants.get_mut(grant_id) {
            Some(g) => {
                g.revoked_at_sec = Some(now_sec);
                true
            }
            None => false,
        }
    }

    /// Forget a grant and its open requests. Returns `false` when the grant is not registered.
    /// What was used under its id stays used.
    pub fn remove_grant(&mut self, grant_id: &[u8; 32]) -> bool {
        self.issued_requests.remove(grant_id);
        self.grants.remove(grant_id).is_some()
    }

    /// Verify `proof` as the answer to the presented request `req`.
    ///
    /// The grant is the registered one named by `req.grant_id`, and `req` must reproduce a request
    /// this verifier issued. Beyond [`validate_permission_policy`], the proof must be bound to
    /// `permission_verifier_id(&grant.recipient)`, to `expected_scope_id` (`None` accepts any
    /// scope and [`PermissionVerdict::scope_id`] says which; the request does not name one), to the
    /// challenge recomputed from the grant and the issued request, and must expire no earlier than
    /// `current_slot` and no later than
    /// `current_slot + grant.proof_ttl_sec * PERMISSION_MAX_SLOTS_PER_SEC`.
    ///
    /// `now_sec` and `current_slot` are the verifier's own readings of the chain clock; there is
    /// no fallback to a slot named by the presenter. `trusted_snapshot` is the verifier's own read
    /// of the pool (for a historical grant: of the pool as archived at the pinned snapshot), and
    /// `req.snapshot.slot` may not lie in the future of `current_slot`. For a live grant the snapshot
    /// may be at most [`Self::max_snapshot_age_slots`] old. `asset_vaults` must hold the on-chain
    /// `AssetVault` of the grant's token; see [`PaymentReceipt::verify_on_chain`].
    ///
    /// Record [`PermissionVerdict::use_keys`] before acting on the result.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_presentation(
        &mut self,
        req: &ProofPermissionRequest,
        proof: &ThresholdBalanceProof,
        forest_roots: &[Digest; FOREST_SUBTREES],
        forest_base_pos: &[u32; FOREST_SUBTREES],
        expected_scope_id: impl Into<Option<u32>>,
        now_sec: u64,
        current_slot: u64,
        trusted_snapshot: &PermissionSnapshot,
        asset_vaults: &[ParsedAssetVault],
    ) -> Result<PermissionVerdict, PermissionReject> {
        self.last_now_sec = now_sec;
        let grant = self.grants.get(&req.grant_id).ok_or(PermissionReject::UnknownGrant)?;
        validate_permission_policy(grant, req, &grant.recipient, None, now_sec, trusted_snapshot)?;
        if req.snapshot.slot > current_slot {
            return Err(PermissionReject::SnapshotMismatch);
        }
        if grant.snapshot_kind == SnapshotKind::Live
            && current_slot.saturating_sub(trusted_snapshot.slot) > self.max_snapshot_age_slots
        {
            return Err(PermissionReject::SnapshotTooOld);
        }
        if !asset_vaults_hold(asset_vaults, grant.epoch, &grant.asset) {
            return Err(PermissionReject::MintMismatch);
        }
        let grant_hex = hex32(&grant.grant_id);
        let nonce_use = format!("nonce:{}", hex32(&req.request_nonce));
        if grant.single_use && self.used.contains(&nonce_use) {
            return Err(PermissionReject::AlreadyUsed);
        }
        let use_count = self.use_counts.get(&grant_hex).copied().unwrap_or(0);
        if grant.max_uses.is_some_and(|limit| use_count >= u64::from(limit)) {
            return Err(PermissionReject::LimitReached);
        }
        let period_use = format!("period:{grant_hex}:{}", req.period_index);
        if grant.cadence_sec > 0 && self.used.contains(&period_use) {
            return Err(PermissionReject::PeriodAlreadyUsed);
        }
        let challenge = compute_permission_challenge(grant, req);
        let issued = self.issued_requests.get(&req.grant_id).and_then(|open| open.get(&req.request_nonce));
        if issued.map(|issued| issued.challenge) != Some(challenge) {
            return Err(PermissionReject::UnissuedRequest);
        }
        if proof.threshold != grant.min_amount {
            return Err(PermissionReject::TermsMismatch);
        }
        let expected = Mode3Expectations {
            program_id: grant.program_id,
            epoch: grant.epoch,
            asset: grant.asset,
            min_threshold: grant.min_amount,
            verifier_id: permission_verifier_id(&grant.recipient),
            scope_id: expected_scope_id.into().unwrap_or(proof.scope_id),
            challenge,
            current_slot,
            max_expires_at_slot: current_slot
                .saturating_add(grant.proof_ttl_sec.saturating_mul(PERMISSION_MAX_SLOTS_PER_SEC)),
        };
        verify_mode3_threshold_proof(proof, &expected, forest_roots, forest_base_pos, trusted_snapshot, asset_vaults)?;
        let mut use_keys = Vec::new();
        if grant.single_use {
            use_keys.push(nonce_use);
        }
        if grant.cadence_sec > 0 {
            use_keys.push(period_use);
        }
        if grant.max_uses.is_some() {
            use_keys.push(format!("use:{grant_hex}:{}", use_count + 1));
        }
        self.register_used(&use_keys).expect("the verifier writes well-formed use keys");
        Ok(PermissionVerdict { scope_id: proof.scope_id, use_keys })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trees::test_vault;
    use crate::AudrenWallet;
    use audren_prover::{HostSha256, RedundantForestClient};

    /// The on-chain vault of native SOL in `epoch`.
    fn sol_vault(epoch: u32) -> [ParsedAssetVault; 1] {
        [test_vault(epoch, &AssetRef::NATIVE_SOL)]
    }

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
                pending: imt.shards[id as usize].pending.iter().copied().collect(),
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

    /// One funded note, a pool snapshot at slot 100, a live single-use grant for
    /// `goldman.example` with a 300 s proof TTL, and one request issued under it.
    struct Fixture {
        wallet: AudrenWallet,
        asset: AssetRef,
        rho: Digest,
        cm: Digest,
        gp: u32,
        forest: RedundantForestClient,
        imt: ImtClient,
        snap: PermissionSnapshot,
        grant: ProofPermissionGrant,
        req: ProofPermissionRequest,
        t0: u64,
    }

    const SNAP_SLOT: u64 = 100;
    const AMOUNT: u64 = 15_000_000_000;

    fn fixture() -> Fixture {
        let wallet = AudrenWallet::from_seed([0x42; 32]);
        let asset = AssetRef::NATIVE_SOL;
        let (rho, cm, _vt, _sb) = wallet.seal_self_backup(AMOUNT, asset.id(), [1; 12]).unwrap();
        let mut forest = RedundantForestClient::new();
        let gp = forest.append(cm);
        let mut imt = ImtClient::new();
        for i in 0u8..16 {
            imt.claim(HostSha256, &sha256_slices(&[b"spent|", &[i]])).unwrap();
        }
        let nf1 = digest_to_bytes(&audren_prover::hash_nullifier(&wallet.nk(), &rho, gp));
        let snap = make_snap(SNAP_SLOT, 0, &forest, &imt, &[imt_shard_of(&nf1)]);
        let t0 = 1_765_800_000u64;
        let grant = ProofPermissionGrant {
            grant_id: [0xaa; 32],
            cluster: "mainnet-beta".into(),
            program_id: audren_core::DEFAULT_PROGRAM_ID,
            pool_pda: *crate::pda::masp_pool_pda(&Address::new_from_array(audren_core::DEFAULT_PROGRAM_ID), 0).0.as_array(),
            epoch: 0,
            recipient: "goldman.example".into(),
            purpose: "Trading eligibility".into(),
            asset,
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
            snapshot: snap.clone(),
        };
        Fixture { wallet, asset, rho, cm, gp, forest, imt, snap, grant, req, t0 }
    }

    impl Fixture {
        fn prove(&self, verifier_id: &[u8; 32], scope_id: u32, expires_at_slot: u64, seed: u8) -> ThresholdBalanceProof {
            self.prove_for(&self.grant, &self.req, verifier_id, scope_id, expires_at_slot, seed)
        }

        fn prove_for(
            &self,
            grant: &ProofPermissionGrant,
            req: &ProofPermissionRequest,
            verifier_id: &[u8; 32],
            scope_id: u32,
            expires_at_slot: u64,
            seed: u8,
        ) -> ThresholdBalanceProof {
            let in1 = self.forest.witness_for(
                self.wallet.spend_sk(),
                self.wallet.nk(),
                self.rho,
                AMOUNT,
                self.asset.id(),
                self.gp,
            );
            generate_mode3_threshold_proof(
                &grant.program_id,
                grant.epoch,
                &self.forest.forest_roots(),
                &self.forest.forest_base_pos(),
                &self.imt,
                in1,
                None,
                grant.min_amount,
                expires_at_slot,
                verifier_id,
                scope_id,
                compute_permission_challenge(grant, req),
                [seed; 32],
            )
            .expect("real Mode 3 SmallWood+GKR proof")
        }

        fn expectations(&self) -> Mode3Expectations {
            Mode3Expectations {
                program_id: self.grant.program_id,
                epoch: self.grant.epoch,
                asset: self.asset,
                min_threshold: self.grant.min_amount,
                verifier_id: permission_verifier_id(&self.grant.recipient),
                scope_id: DEFAULT_PERMISSION_SCOPE_ID,
                challenge: compute_permission_challenge(&self.grant, &self.req),
                current_slot: SNAP_SLOT,
                max_expires_at_slot: SNAP_SLOT + 300 * PERMISSION_MAX_SLOTS_PER_SEC,
            }
        }

        /// What `goldman.example` requires of a grant: 10 SOL, addressed to it, for this purpose.
        fn relying_party_terms(&self) -> GrantExpectations {
            GrantExpectations {
                purpose: Some("Trading eligibility".into()),
                ..GrantExpectations::new(self.asset, 10_000_000_000, "goldman.example")
            }
        }

        /// A relying party that accepted the fixture grant and issued the fixture request.
        fn verifier(&self) -> PermissionProofVerifier {
            let mut v = PermissionProofVerifier::new();
            v.register_grant(self.grant.clone(), &self.relying_party_terms()).expect("grant meets the terms");
            v.register_issued_request(&self.req).expect("grant is registered");
            v
        }

        fn present(
            &self,
            verifier: &mut PermissionProofVerifier,
            req: &ProofPermissionRequest,
            proof: &ThresholdBalanceProof,
            scope_id: u32,
            now_sec: u64,
            current_slot: u64,
        ) -> Result<(), PermissionReject> {
            self.verdict(verifier, req, proof, Some(scope_id), now_sec, current_slot).map(|_| ())
        }

        fn verdict(
            &self,
            verifier: &mut PermissionProofVerifier,
            req: &ProofPermissionRequest,
            proof: &ThresholdBalanceProof,
            scope_id: Option<u32>,
            now_sec: u64,
            current_slot: u64,
        ) -> Result<PermissionVerdict, PermissionReject> {
            verifier.verify_presentation(
                req,
                proof,
                &self.forest.forest_roots(),
                &self.forest.forest_base_pos(),
                scope_id,
                now_sec,
                current_slot,
                &self.snap,
                &sol_vault(0),
            )
        }
    }

    #[test]
    fn open_requests_are_bounded_per_grant_and_expired_ones_are_dropped() {
        let fx = fixture();
        let mut verifier = fx.verifier();
        let other = ProofPermissionGrant { grant_id: [0x77; 32], ..fx.grant.clone() };
        verifier.register_grant(other.clone(), &fx.relying_party_terms()).unwrap();
        let request = |grant_id: [u8; 32], n: usize| {
            let mut nonce = [0u8; 32];
            nonce[..8].copy_from_slice(&(n as u64 + 1).to_le_bytes());
            nonce[8..].copy_from_slice(&grant_id[8..]);
            ProofPermissionRequest { grant_id, request_nonce: nonce, ..fx.req.clone() }
        };
        for n in 1..MAX_OPEN_REQUESTS_PER_GRANT {
            verifier.register_issued_request(&request(fx.grant.grant_id, n)).unwrap();
        }
        let one_more = request(fx.grant.grant_id, 9_999);
        assert_eq!(verifier.register_issued_request(&one_more), Err(PermissionReject::TooManyOpenRequests));
        // Another grant is not affected.
        verifier.register_issued_request(&request(other.grant_id, 1)).unwrap();
        // Once the open requests have expired, the grant gets new ones and the table shrinks.
        let later = ProofPermissionRequest {
            issued_at_sec: fx.req.expires_at_sec,
            expires_at_sec: fx.req.expires_at_sec + 300,
            ..one_more
        };
        verifier.register_issued_request(&later).unwrap();
        let open = |grant: &ProofPermissionGrant| verifier.issued_requests[&grant.grant_id].len();
        assert_eq!((open(&fx.grant), open(&other)), (1, 1));
    }

    #[test]
    fn proof_permissions_enforce_policy_replay_and_revocation_with_real_audren_proofs() {
        let fx = fixture();
        let t0 = fx.t0;
        let vid = permission_verifier_id(&fx.grant.recipient);
        let proof = fx.prove(&vid, DEFAULT_PERMISSION_SCOPE_ID, SNAP_SLOT + 600, 9);
        let req = fx.req.clone();
        let roots0 = fx.forest.forest_roots();
        let bp0 = fx.forest.forest_base_pos();

        let mut verifier = fx.verifier();
        assert_eq!(fx.present(&mut verifier, &req, &proof, 1, t0 + 300, SNAP_SLOT), Err(PermissionReject::ProofExpired));
        assert_eq!(fx.present(&mut verifier, &req, &proof, 1, t0 + 5, SNAP_SLOT + 3), Ok(()));
        // A single-use request is accepted once.
        assert_eq!(fx.present(&mut verifier, &req, &proof, 1, t0 + 6, SNAP_SLOT + 5), Err(PermissionReject::AlreadyUsed));
        // Revocation stops every later proof, including one for a freshly issued request.
        let req2 = ProofPermissionRequest {
            request_nonce: [0xcc; 32],
            period_index: 1,
            issued_at_sec: t0 + 86_400,
            not_before_sec: t0 + 86_400,
            expires_at_sec: t0 + 86_700,
            ..req.clone()
        };
        verifier.register_issued_request(&req2).unwrap();
        assert!(verifier.revoke_grant(&fx.grant.grant_id, t0 + 10));
        assert!(!verifier.revoke_grant(&[0x77; 32], t0 + 10), "unknown grant");
        assert_eq!(fx.present(&mut verifier, &req2, &proof, 1, t0 + 86_401, SNAP_SLOT), Err(PermissionReject::Revoked));
        // The wallet's unrevoked copy of the grant cannot be registered over the revoked one, and
        // neither can a copy with other terms.
        assert_eq!(
            verifier.register_grant(fx.grant.clone(), &fx.relying_party_terms()),
            Err(PermissionReject::TermsMismatch)
        );
        let longer = ProofPermissionGrant { proof_ttl_sec: 3_600, max_uses: None, ..fx.grant.clone() };
        assert_eq!(verifier.register_grant(longer, &fx.relying_party_terms()), Err(PermissionReject::TermsMismatch));
        assert_eq!(fx.present(&mut verifier, &req2, &proof, 1, t0 + 86_401, SNAP_SLOT), Err(PermissionReject::Revoked));
        // The note was spent, and the spend still waits in the queue of its shard. The witness and the tree have not changed.
        let mut queued = fx.snap.clone();
        queued.imt_shards[0].pending.push(proof.nf1);
        assert_eq!(
            verify_mode3_threshold_proof(&proof, &fx.expectations(), &roots0, &bp0, &queued, &sol_vault(0)),
            Err(Mode3Reject::NotProvenUnspent)
        );
        // Then it is in the tree.
        let mut imt_spent = fx.imt.clone();
        imt_spent.claim(HostSha256, &proof.nf1).unwrap();
        let s_spent = make_snap(105, 0, &fx.forest, &imt_spent, &[imt_shard_of(&proof.nf1)]);
        assert_eq!(
            verify_mode3_threshold_proof(&proof, &fx.expectations(), &roots0, &bp0, &s_spent, &sol_vault(0)),
            Err(Mode3Reject::NotProvenUnspent)
        );

        // Scheduled for tomorrow.
        let day = 86_400u64;
        let g_sched = ProofPermissionGrant {
            grant_id: [0x11; 32],
            valid_from_sec: t0 + day,
            valid_until_sec: Some(t0 + 2 * day),
            cadence_sec: 0,
            max_uses: Some(1),
            revoked_at_sec: None,
            ..fx.grant.clone()
        };
        let req_sched = ProofPermissionRequest {
            grant_id: g_sched.grant_id,
            request_nonce: [0x12; 32],
            period_index: 0,
            issued_at_sec: t0,
            not_before_sec: t0 + day,
            expires_at_sec: t0 + day + 300,
            snapshot: fx.snap.clone(),
        };
        assert_eq!(
            validate_permission_policy(&g_sched, &req_sched, "goldman.example", Some("Trading eligibility"), t0 + 10, &fx.snap),
            Err(PermissionReject::NotYetActive)
        );
        assert_eq!(
            validate_permission_policy(&g_sched, &req_sched, "goldman.example", Some("Trading eligibility"), t0 + day + 1, &fx.snap),
            Ok(())
        );
        assert_eq!(
            validate_permission_policy(&g_sched, &req_sched, "other.example", None, t0 + day + 1, &fx.snap),
            Err(PermissionReject::RecipientMismatch)
        );
        assert_eq!(
            validate_permission_policy(&g_sched, &req_sched, "goldman.example", Some("Wrong purpose"), t0 + day + 1, &fx.snap),
            Err(PermissionReject::PurposeMismatch)
        );
    }

    #[test]
    fn a_grant_is_accepted_only_on_the_relying_partys_own_terms() {
        let fx = fixture();
        let terms = fx.relying_party_terms();
        assert_eq!(
            GrantExpectations::new(fx.asset, 1, "goldman.example"),
            GrantExpectations {
                asset: fx.asset,
                min_amount: 1,
                recipient: "goldman.example".into(),
                purpose: None,
                cluster: "mainnet-beta".into(),
                program_id: DEFAULT_PROGRAM_ID,
                epoch: 0,
                historical_snapshot: None,
                single_use: true,
                max_proof_ttl_sec: 3_600,
            }
        );
        assert_eq!(terms.check(&fx.grant), Ok(()));
        // Another spelling of the same cluster is the same grant, down to the challenge that is signed.
        let spelled = ProofPermissionGrant { cluster: "Mainnet".into(), ..fx.grant.clone() };
        assert_eq!(terms.check(&spelled), Ok(()));
        let request = fx.req.clone();
        assert_eq!(compute_permission_challenge(&spelled, &request), compute_permission_challenge(&fx.grant, &request));
        // A grant for more than the minimum is fine; any purpose is fine when none is required.
        assert_eq!(GrantExpectations { min_amount: 1, purpose: None, ..terms.clone() }.check(&fx.grant), Ok(()));
        assert_eq!(GrantExpectations { min_amount: fx.grant.min_amount, ..terms.clone() }.check(&fx.grant), Ok(()));

        let other_program = [7u8; 32];
        let other_pool = |pid: &[u8; 32], epoch: u32| *crate::pda::masp_pool_pda(&Address::new_from_array(*pid), epoch).0.as_array();
        let g = &fx.grant;
        // What the wallet side sent -> why the relying party refuses it.
        let from_wallet: Vec<(ProofPermissionGrant, PermissionReject)> = vec![
            (
                ProofPermissionGrant { program_id: other_program, pool_pda: other_pool(&other_program, 0), ..g.clone() },
                PermissionReject::ProgramMismatch,
            ),
            (ProofPermissionGrant { cluster: "devnet".into(), ..g.clone() }, PermissionReject::ClusterMismatch),
            (ProofPermissionGrant { cluster: "mainnet beta".into(), ..g.clone() }, PermissionReject::ClusterMismatch),
            (
                ProofPermissionGrant { epoch: 1, pool_pda: other_pool(&DEFAULT_PROGRAM_ID, 1), ..g.clone() },
                PermissionReject::PoolMismatch,
            ),
            (ProofPermissionGrant { pool_pda: [2u8; 32], ..g.clone() }, PermissionReject::PoolMismatch),
            // The right pool address under another epoch number: proofs would be checked for epoch 1.
            (ProofPermissionGrant { epoch: 1, ..g.clone() }, PermissionReject::PoolMismatch),
            (ProofPermissionGrant { asset: AssetRef { mint: [9u8; 32], ..g.asset }, ..g.clone() }, PermissionReject::MintMismatch),
            (ProofPermissionGrant { asset: AssetRef { decimals: 8, ..g.asset }, ..g.clone() }, PermissionReject::MintMismatch),
            (ProofPermissionGrant { asset: AssetRef { attempt: 1, ..g.asset }, ..g.clone() }, PermissionReject::MintMismatch),
            (ProofPermissionGrant { min_amount: 9_999_999_999, ..g.clone() }, PermissionReject::MinAmountMismatch),
            (ProofPermissionGrant { min_amount: 0, ..g.clone() }, PermissionReject::MinAmountMismatch),
            (
                ProofPermissionGrant { snapshot_kind: SnapshotKind::Historical, historical_snapshot: Some(fx.snap.clone()), ..g.clone() },
                PermissionReject::HistoricalSnapshotUntrusted,
            ),
            (
                ProofPermissionGrant { historical_snapshot: Some(fx.snap.clone()), ..g.clone() },
                PermissionReject::HistoricalSnapshotUntrusted,
            ),
            (
                ProofPermissionGrant { snapshot_kind: SnapshotKind::Historical, ..g.clone() },
                PermissionReject::HistoricalSnapshotUntrusted,
            ),
            (ProofPermissionGrant { single_use: false, ..g.clone() }, PermissionReject::TermsMismatch),
            (ProofPermissionGrant { proof_ttl_sec: 0, ..g.clone() }, PermissionReject::TermsMismatch),
            (ProofPermissionGrant { proof_ttl_sec: 3_601, ..g.clone() }, PermissionReject::TermsMismatch),
            (ProofPermissionGrant { recipient: "other.example".into(), ..g.clone() }, PermissionReject::RecipientMismatch),
            (ProofPermissionGrant { purpose: "Marketing".into(), ..g.clone() }, PermissionReject::PurposeMismatch),
        ];
        for (grant, want) in from_wallet {
            assert_eq!(terms.check(&grant), Err(want.clone()), "{want:?}");
            let mut v = PermissionProofVerifier::new();
            assert_eq!(v.register_grant(grant.clone(), &terms), Err(want));
            // Nothing was registered: a request under the refused grant cannot be issued.
            let req = ProofPermissionRequest { grant_id: grant.grant_id, ..fx.req.clone() };
            assert_eq!(v.register_issued_request(&req), Err(PermissionReject::UnknownGrant));
        }
        // A purpose is text the wallet side chooses, so its length is bounded.
        let any_purpose = GrantExpectations { purpose: None, ..terms.clone() };
        let with_purpose = |bytes: usize| ProofPermissionGrant { purpose: "é".repeat(bytes / 2) + &"x".repeat(bytes % 2), ..g.clone() };
        assert_eq!(any_purpose.check(&with_purpose(MAX_PERMISSION_PURPOSE_LEN)), Ok(()));
        assert_eq!(any_purpose.check(&with_purpose(1_025)), Err(PermissionReject::PurposeMismatch));
        // A relying party that states no minimum accepts nothing.
        assert_eq!(
            GrantExpectations { min_amount: 0, ..terms.clone() }.check(&fx.grant),
            Err(PermissionReject::MinAmountMismatch)
        );
        // The proof lifetime bound is the relying party's.
        let hour = ProofPermissionGrant { proof_ttl_sec: 3_600, ..g.clone() };
        assert_eq!(terms.check(&hour), Ok(()));
        assert_eq!(
            GrantExpectations { max_proof_ttl_sec: 299, ..terms.clone() }.check(&fx.grant),
            Err(PermissionReject::TermsMismatch)
        );
        assert_eq!(
            GrantExpectations { single_use: false, ..terms.clone() }.check(&ProofPermissionGrant { single_use: false, ..g.clone() }),
            Ok(())
        );

        // Historical grants: accepted only when pinned to the snapshot the relying party holds.
        let historical = ProofPermissionGrant {
            snapshot_kind: SnapshotKind::Historical,
            historical_snapshot: Some(fx.snap.clone()),
            ..g.clone()
        };
        let pinned_terms = GrantExpectations { historical_snapshot: Some(fx.snap.clone()), ..terms.clone() };
        assert_eq!(pinned_terms.check(&historical), Ok(()));
        assert_eq!(pinned_terms.check(&fx.grant), Err(PermissionReject::HistoricalSnapshotUntrusted), "live grant");
        let differs: Vec<PermissionSnapshot> = vec![
            PermissionSnapshot { slot: SNAP_SLOT + 1, ..fx.snap.clone() },
            PermissionSnapshot { epoch: 1, ..fx.snap.clone() },
            PermissionSnapshot { forest_seq: fx.snap.forest_seq + 1, ..fx.snap.clone() },
            PermissionSnapshot { forest_hash: [5u8; 32], ..fx.snap.clone() },
            PermissionSnapshot { imt_shards: vec![], ..fx.snap.clone() },
            PermissionSnapshot {
                imt_shards: vec![ImtShardSnapshot { root: [6u8; 32], ..fx.snap.imt_shards[0].clone() }],
                ..fx.snap.clone()
            },
            PermissionSnapshot {
                imt_shards: vec![ImtShardSnapshot { next_idx: fx.snap.imt_shards[0].next_idx + 1, ..fx.snap.imt_shards[0].clone() }],
                ..fx.snap.clone()
            },
            PermissionSnapshot {
                imt_shards: vec![ImtShardSnapshot { pending: vec![[1; 32]], ..fx.snap.imt_shards[0].clone() }],
                ..fx.snap.clone()
            },
        ];
        for own in differs {
            assert!(!own.same_as(&fx.snap));
            assert_eq!(
                GrantExpectations { historical_snapshot: Some(own), ..terms.clone() }.check(&historical),
                Err(PermissionReject::HistoricalSnapshotUntrusted)
            );
        }
        // The same two shards listed in another order are the same snapshot.
        let a = ImtShardSnapshot { shard_id: 3, next_idx: 4, root: [1u8; 32], pending: vec![[7; 32]] };
        let b = ImtShardSnapshot { shard_id: 9, next_idx: 2, root: [2u8; 32], pending: vec![] };
        let ab = PermissionSnapshot { imt_shards: vec![a.clone(), b.clone()], ..fx.snap.clone() };
        let ba = PermissionSnapshot { imt_shards: vec![b, a], ..fx.snap.clone() };
        assert!(ab.same_as(&ba));
    }

    #[test]
    fn a_presentation_must_answer_a_request_this_verifier_issued() {
        let fx = fixture();
        let t0 = fx.t0;
        let vid = permission_verifier_id(&fx.grant.recipient);
        let proof = fx.prove(&vid, DEFAULT_PERMISSION_SCOPE_ID, SNAP_SLOT + 600, 9);

        // No grant was ever accepted.
        assert_eq!(
            fx.present(&mut PermissionProofVerifier::new(), &fx.req, &proof, 1, t0 + 5, SNAP_SLOT),
            Err(PermissionReject::UnknownGrant)
        );

        // The grant is accepted, but the wallet answers a request it made up itself: its own
        // nonce, inside the grant's validity and proof lifetime, with a proof bound to exactly
        // that request. Everything about it is self-consistent.
        let mut verifier = PermissionProofVerifier::new();
        verifier.register_grant(fx.grant.clone(), &fx.relying_party_terms()).unwrap();
        let invented = ProofPermissionRequest { request_nonce: [0xee; 32], ..fx.req.clone() };
        let invented_proof = fx.prove_for(&fx.grant, &invented, &vid, DEFAULT_PERMISSION_SCOPE_ID, SNAP_SLOT + 600, 4);
        assert_eq!(
            fx.present(&mut verifier, &invented, &invented_proof, 1, t0 + 5, SNAP_SLOT),
            Err(PermissionReject::UnissuedRequest)
        );

        // The verifier issues the fixture request. Reusing its nonce with other times (a longer
        // window, still within the proof lifetime) is not the issued request either.
        verifier.register_issued_request(&fx.req).unwrap();
        let stretched = ProofPermissionRequest { not_before_sec: t0 + 100, expires_at_sec: t0 + 400, ..fx.req.clone() };
        let stretched_proof = fx.prove_for(&fx.grant, &stretched, &vid, DEFAULT_PERMISSION_SCOPE_ID, SNAP_SLOT + 600, 5);
        assert_eq!(
            fx.present(&mut verifier, &stretched, &stretched_proof, 1, t0 + 350, SNAP_SLOT),
            Err(PermissionReject::UnissuedRequest)
        );
        // None of the refusals consumed the issued request.
        assert_eq!(fx.present(&mut verifier, &fx.req, &proof, 1, t0 + 5, SNAP_SLOT), Ok(()));
    }

    /// The use keys of a verdict are what a relying party stores so that another instance, or the
    /// same one after a restart, does not accept the use again. Their text is shared by all SDKs.
    #[test]
    fn accepted_presentations_stay_accepted_once_across_restarts_and_instances() {
        let fx = fixture();
        let t0 = fx.t0;
        let vid = permission_verifier_id(&fx.grant.recipient);
        let id = "aa".repeat(32);
        let proof = fx.prove(&vid, DEFAULT_PERMISSION_SCOPE_ID, SNAP_SLOT + 600, 9);
        let mut first = fx.verifier();
        let verdict = fx.verdict(&mut first, &fx.req, &proof, None, t0 + 5, SNAP_SLOT).unwrap();
        assert_eq!(verdict.scope_id, DEFAULT_PERMISSION_SCOPE_ID);
        assert_eq!(verdict.use_keys, [format!("nonce:{}", "bb".repeat(32)), format!("period:{id}:0"), format!("use:{id}:1")]);

        // A second instance adopted the same request and was given the first one's keys.
        let mut second = fx.verifier();
        second.register_used(&verdict.use_keys).unwrap();
        assert_eq!(fx.present(&mut second, &fx.req, &proof, 1, t0 + 5, SNAP_SLOT), Err(PermissionReject::AlreadyUsed));

        // Each limit alone survives a restart, whether the keys or the grant are registered first.
        let base = ProofPermissionGrant { single_use: false, cadence_sec: 0, max_uses: None, ..fx.grant.clone() };
        let terms = GrantExpectations { single_use: false, ..fx.relying_party_terms() };
        let limits = [
            (ProofPermissionGrant { max_uses: Some(1), ..base.clone() }, format!("use:{id}:1"), PermissionReject::LimitReached),
            (ProofPermissionGrant { cadence_sec: 3_600, ..base.clone() }, format!("period:{id}:0"), PermissionReject::PeriodAlreadyUsed),
        ];
        let answer = |v: &mut PermissionProofVerifier, grant: &ProofPermissionGrant, nonce: [u8; 32], seed: u8| {
            let req = ProofPermissionRequest { request_nonce: nonce, ..fx.req.clone() };
            v.register_issued_request(&req).unwrap();
            let proof = fx.prove_for(grant, &req, &vid, DEFAULT_PERMISSION_SCOPE_ID, SNAP_SLOT + 600, seed);
            fx.verdict(v, &req, &proof, None, t0 + 5, SNAP_SLOT).map(|v| v.use_keys)
        };
        for (grant, key, want) in limits {
            let mut before = PermissionProofVerifier::new();
            before.register_grant(grant.clone(), &terms).unwrap();
            assert_eq!(answer(&mut before, &grant, [1; 32], 1), Ok(vec![key.clone()]));
            for keys_first in [true, false] {
                let mut after = PermissionProofVerifier::new();
                if keys_first {
                    after.register_used(&[&key]).unwrap();
                }
                after.register_grant(grant.clone(), &terms).unwrap();
                if !keys_first {
                    after.register_used(&[&key, &key]).unwrap();
                }
                assert_eq!(answer(&mut after, &grant, [2; 32], 2), Err(want.clone()));
            }
        }
        // A grant without limits uses nothing up.
        let mut unlimited = PermissionProofVerifier::new();
        unlimited.register_grant(base.clone(), &terms).unwrap();
        assert_eq!(answer(&mut unlimited, &base, [3; 32], 3), Ok(vec![]));
    }

    #[test]
    fn use_keys_are_registered_all_or_none_and_a_count_never_falls() {
        let id = "0a".repeat(32);
        let mut v = PermissionProofVerifier::new();
        let count = |v: &PermissionProofVerifier| v.use_counts.get(&id).copied();
        let good = format!("use:{id}:7");
        for bad in [
            String::new(),
            format!("use:{id}:0"),
            format!("use:{id}:07"),
            format!("use:{id}:1234567890123456"),
            format!("use:{id}"),
            format!("use:{id}:7:1"),
            format!("use:{id}:+7"),
            format!("USE:{id}:7"),
            format!("use:{}:7", id.to_uppercase()),
            format!("nonce:{id}:1"),
            format!("nonce:{}", &id[1..]),
            format!("period:{id}:"),
            format!("period:{id}:123456789012345678901"),
            format!(" nonce:{id}"),
            format!("nonce:{id}\n"),
        ] {
            assert_eq!(v.register_used(&[&good, &bad]), Err(InvalidUseKey { index: 1 }), "{bad:?}");
            assert!(v.used.is_empty() && count(&v).is_none());
        }
        v.register_used(&[good, format!("nonce:{id}"), format!("period:{id}:{}", u64::MAX)]).unwrap();
        assert_eq!((v.used.len(), count(&v)), (3, Some(7)));
        v.register_used(&[format!("use:{id}:3")]).unwrap();
        assert_eq!(count(&v), Some(7));
    }

    #[test]
    fn a_grant_that_ended_or_was_removed_is_forgotten_but_its_uses_are_not() {
        let fx = fixture();
        let t0 = fx.t0;
        let vid = permission_verifier_id(&fx.grant.recipient);
        let proof = fx.prove(&vid, DEFAULT_PERMISSION_SCOPE_ID, SNAP_SLOT + 600, 9);
        let mut v = fx.verifier();
        assert_eq!(fx.present(&mut v, &fx.req, &proof, 1, t0 + 5, SNAP_SLOT), Ok(()));
        assert!(v.remove_grant(&fx.grant.grant_id) && !v.remove_grant(&fx.grant.grant_id));
        assert!(v.issued_requests.is_empty());
        assert_eq!(fx.present(&mut v, &fx.req, &proof, 1, t0 + 5, SNAP_SLOT), Err(PermissionReject::UnknownGrant));
        // Agreed again under the same id: the request that was answered stays answered.
        v.register_grant(fx.grant.clone(), &fx.relying_party_terms()).unwrap();
        v.register_issued_request(&fx.req).unwrap();
        assert_eq!(fx.present(&mut v, &fx.req, &proof, 1, t0 + 5, SNAP_SLOT), Err(PermissionReject::AlreadyUsed));

        // Registering a grant forgets every one that had ended by the relying party's clock.
        let terms = fx.relying_party_terms();
        let grant = |id: u8, until: Option<u64>| ProofPermissionGrant { grant_id: [id; 32], valid_until_sec: until, ..fx.grant.clone() };
        v.register_grant(grant(1, Some(t0 + 60)), &terms).unwrap();
        v.register_grant(grant(2, None), &terms).unwrap();
        let at = |id: u8, issued_at_sec: u64| ProofPermissionRequest { grant_id: [id; 32], request_nonce: [id; 32], issued_at_sec, ..fx.req.clone() };
        v.register_issued_request(&at(1, t0 + 59)).unwrap();
        v.register_grant(grant(3, None), &terms).unwrap();
        assert_eq!((v.grants.len(), v.issued_requests.contains_key(&[1; 32])), (4, true));
        assert_eq!(fx.present(&mut v, &fx.req, &proof, 1, t0 + 60, SNAP_SLOT), Err(PermissionReject::AlreadyUsed));
        v.register_grant(grant(4, None), &terms).unwrap();
        assert_eq!((v.grants.len(), v.issued_requests.contains_key(&[1; 32])), (4, false));
        assert_eq!(v.register_issued_request(&at(1, t0)), Err(PermissionReject::UnknownGrant));
    }

    #[test]
    fn a_live_snapshot_may_be_3000_slots_old_and_the_scope_is_reported() {
        let fx = fixture();
        let t0 = fx.t0;
        let vid = permission_verifier_id(&fx.grant.recipient);
        let oldest = SNAP_SLOT + DEFAULT_MAX_SNAPSHOT_AGE_SLOTS;
        assert_eq!(oldest, 3_100);
        let proof = fx.prove(&vid, 7, oldest + 600, 9);
        let try_at = |v: &mut PermissionProofVerifier, scope: Option<u32>, slot: u64| {
            fx.verdict(v, &fx.req, &proof, scope, t0 + 5, slot).map(|v| v.scope_id)
        };
        assert_eq!(try_at(&mut fx.verifier(), Some(7), oldest), Ok(7));
        assert_eq!(try_at(&mut fx.verifier(), Some(7), oldest + 1), Err(PermissionReject::SnapshotTooOld));
        let mut patient = fx.verifier();
        patient.max_snapshot_age_slots += 1;
        assert_eq!(try_at(&mut patient, Some(7), oldest + 1), Ok(7));
        assert_eq!(try_at(&mut fx.verifier(), None, oldest), Ok(7), "no scope required: the verdict says which");
        assert_eq!(try_at(&mut fx.verifier(), Some(1), oldest), Err(PermissionReject::ScopeMismatch));
    }

    /// Two mints can share the 62-bit id a commitment and a proof carry. Only the vault tells them apart.
    #[test]
    fn nothing_is_accepted_as_a_token_without_the_vault_of_its_mint() {
        let fx = fixture();
        let receipt = PaymentReceipt::build(0, fx.gp, &fx.wallet.owner_pk(), &fx.rho, AMOUNT, fx.asset);
        let leaf = digest_to_bytes(&fx.cm);
        let bundle = SelectiveDisclosureBundle::new("Audit", vec![receipt.clone()], 1).unwrap();
        let proof = fx.prove(&permission_verifier_id(&fx.grant.recipient), DEFAULT_PERMISSION_SCOPE_ID, SNAP_SLOT + 600, 9);
        let (roots, bp) = (fx.forest.forest_roots(), fx.forest.forest_base_pos());
        let results = |vaults: &[ParsedAssetVault]| {
            let bundled = bundle.verify_on_chain(0, &[fx.cm], vaults);
            assert_eq!(bundled.failed_index, if bundled.ok { None } else { Some(0) });
            let permitted = fx.verifier().verify_presentation(
                &fx.req, &proof, &roots, &bp, None, fx.t0 + 5, SNAP_SLOT, &fx.snap, vaults,
            );
            assert!(matches!(permitted, Ok(_) | Err(PermissionReject::MintMismatch)));
            let proved = verify_mode3_threshold_proof(&proof, &fx.expectations(), &roots, &bp, &fx.snap, vaults);
            assert!(matches!(proved, Ok(()) | Err(Mode3Reject::MintNotConfirmed)));
            [receipt.verify_on_chain(&leaf, vaults), bundled.ok, permitted.is_ok(), proved.is_ok()]
        };
        let another = test_vault(0, &AssetRef::new([9; 32], 6));
        assert_eq!(results(&sol_vault(0)), [true; 4]);
        assert_eq!(results(&[another.clone(), sol_vault(0)[0].clone()]), [true; 4]);
        let refused = [
            vec![],
            vec![another],
            sol_vault(1).to_vec(),
            // The vault of a mint made to have the same id.
            vec![ParsedAssetVault { asset_id: fx.asset.id(), ..test_vault(0, &AssetRef::new([9; 32], 6)) }],
            vec![ParsedAssetVault { asset_kind: 1, ..sol_vault(0)[0].clone() }],
            vec![ParsedAssetVault { decimals: 8, ..sol_vault(0)[0].clone() }],
        ];
        for vaults in refused {
            assert_eq!(results(&vaults), [false; 4], "{vaults:?}");
        }
    }

    /// A two-note proof over an unspent dust note and a large note that was already spent cannot
    /// be passed off as fresh by leaving its second nullifier out, blank or duplicated.
    #[test]
    fn a_spent_second_note_cannot_be_hidden_by_the_shape_of_the_proof() {
        let wallet = AudrenWallet::from_seed([0x42u8; 32]);
        let asset = AssetRef::NATIVE_SOL.id();
        let notes = [(5u64, [1u8; 1]), (AMOUNT, [2u8; 1])].map(|(amount, tag)| {
            let rho = audren_prover::digest_from_seed(HostSha256, b"shape|", &tag);
            (amount, rho, hash_note_u64(&wallet.owner_pk(), &rho, amount, asset))
        });
        let forest = RedundantForestClient::from_leaf_commitments(&notes.map(|(_, _, cm)| cm)).unwrap();
        let nf = |i: usize| digest_to_bytes(&audren_prover::hash_nullifier(&wallet.nk(), &notes[i].1, i as u32));
        let witness = |i: usize| {
            forest.witness_for(wallet.spend_sk(), wallet.nk(), notes[i].1, notes[i].0, asset, i as u32)
        };
        let exp = Mode3Expectations {
            program_id: DEFAULT_PROGRAM_ID,
            epoch: 0,
            asset: AssetRef::NATIVE_SOL,
            min_threshold: AMOUNT,
            verifier_id: [7; 32],
            scope_id: 1,
            challenge: [8; 32],
            current_slot: SNAP_SLOT,
            max_expires_at_slot: SNAP_SLOT + 600,
        };
        let unspent = ImtClient::new();
        let proof = generate_mode3_threshold_proof(
            &exp.program_id, 0, &forest.forest_roots(), &forest.forest_base_pos(), &unspent, witness(0), Some(witness(1)),
            AMOUNT, SNAP_SLOT + 600, &exp.verifier_id, 1, exp.challenge, [9; 32],
        )
        .unwrap();
        assert_eq!((proof.nf1, proof.nf2), (nf(0), Some(nf(1))));
        let check = |p: &ThresholdBalanceProof, imt: &ImtClient| {
            let snap = make_snap(SNAP_SLOT, 0, &forest, imt, &[imt_shard_of(&nf(0)), imt_shard_of(&nf(1))]);
            verify_mode3_threshold_proof(p, &exp, &forest.forest_roots(), &forest.forest_base_pos(), &snap, &sol_vault(0))
        };
        assert_eq!(check(&proof, &unspent), Ok(()));

        let mut spent = ImtClient::new();
        spent.claim(HostSha256, &nf(1)).unwrap();
        assert!(check(&proof, &spent).is_err());
        let hidden = |nf2: Option<[u8; 32]>| ThresholdBalanceProof { nf2, imt_proof_2: None, ..proof.clone() };
        assert_eq!(check(&hidden(None), &spent), Err(Mode3Reject::CryptoFailed));
        assert_eq!(check(&hidden(Some([0; 32])), &spent), Err(Mode3Reject::CryptoFailed));
        assert_eq!(check(&hidden(Some(nf(0))), &spent), Err(Mode3Reject::MalformedProof));
        assert_eq!(check(&hidden(Some(nf(1))), &spent), Err(Mode3Reject::MalformedProof));
    }

    #[test]
    fn a_historical_grant_verifies_only_against_the_relying_partys_own_pinned_snapshot() {
        let fx = fixture();
        let t0 = fx.t0;
        let vid = permission_verifier_id(&fx.grant.recipient);
        let grant = ProofPermissionGrant {
            snapshot_kind: SnapshotKind::Historical,
            historical_snapshot: Some(fx.snap.clone()),
            ..fx.grant.clone()
        };
        let proof = fx.prove_for(&grant, &fx.req, &vid, DEFAULT_PERMISSION_SCOPE_ID, SNAP_SLOT + 600, 6);
        let terms = GrantExpectations { historical_snapshot: Some(fx.snap.clone()), ..fx.relying_party_terms() };

        let mut verifier = PermissionProofVerifier::new();
        verifier.register_grant(grant.clone(), &terms).unwrap();
        verifier.register_issued_request(&fx.req).unwrap();
        // The pool has moved on since the pinned snapshot: the live state is not what a
        // historical grant is checked against.
        let mut later = fx.forest.clone();
        later.append(fx.cm);
        let live = make_snap(SNAP_SLOT + 50, 0, &later, &fx.imt, &[imt_shard_of(&proof.nf1)]);
        assert_eq!(
            verifier.verify_presentation(
                &fx.req, &proof, &later.forest_roots(), &later.forest_base_pos(), 1, t0 + 5, SNAP_SLOT + 60, &live, &sol_vault(0),
            ),
            Err(PermissionReject::SnapshotMismatch)
        );
        assert_eq!(fx.present(&mut verifier, &fx.req, &proof, 1, t0 + 5, SNAP_SLOT + 60), Ok(()));

        // A relying party that archived the pool after the note was spent. The wallet pins its
        // grant to the earlier snapshot, in which the note still looks unspent: refused before any
        // proof is looked at.
        let mut imt_spent = fx.imt.clone();
        imt_spent.claim(HostSha256, &proof.nf1).unwrap();
        let after_spend = make_snap(SNAP_SLOT, 0, &fx.forest, &imt_spent, &[imt_shard_of(&proof.nf1)]);
        let terms_after_spend = GrantExpectations { historical_snapshot: Some(after_spend), ..terms };
        assert_eq!(
            PermissionProofVerifier::new().register_grant(grant, &terms_after_spend),
            Err(PermissionReject::HistoricalSnapshotUntrusted)
        );
    }

    #[test]
    fn mode3_verifier_takes_every_term_from_the_relying_party_not_from_the_proof() {
        let fx = fixture();
        let vid = permission_verifier_id(&fx.grant.recipient);
        let proof = fx.prove(&vid, DEFAULT_PERMISSION_SCOPE_ID, SNAP_SLOT + 600, 9);
        let roots = fx.forest.forest_roots();
        let bp = fx.forest.forest_base_pos();
        let check = |p: &ThresholdBalanceProof, e: &Mode3Expectations| {
            verify_mode3_threshold_proof(p, e, &roots, &bp, &fx.snap, &[sol_vault(0)[0].clone(), test_vault(0, &AssetRef::new([9; 32], 6))])
        };
        let exp = fx.expectations();
        assert_eq!(check(&proof, &exp), Ok(()));
        // A lower required minimum is satisfied by a proof of a higher threshold.
        assert_eq!(check(&proof, &Mode3Expectations { min_threshold: 1, ..exp.clone() }), Ok(()));

        // Each term the relying party did not ask for is rejected, whatever the proof declares.
        let cases: Vec<(Mode3Expectations, Mode3Reject)> = vec![
            (Mode3Expectations { program_id: [7u8; 32], ..exp.clone() }, Mode3Reject::ProgramMismatch),
            (Mode3Expectations { epoch: 1, ..exp.clone() }, Mode3Reject::EpochMismatch),
            (Mode3Expectations { asset: AssetRef::new([9u8; 32], 6), ..exp.clone() }, Mode3Reject::AssetMismatch),
            (
                Mode3Expectations { min_threshold: fx.grant.min_amount + 1, ..exp.clone() },
                Mode3Reject::ThresholdBelowMinimum,
            ),
            (Mode3Expectations { min_threshold: 0, ..exp.clone() }, Mode3Reject::ThresholdBelowMinimum),
            (
                Mode3Expectations { verifier_id: permission_verifier_id("other.example"), ..exp.clone() },
                Mode3Reject::VerifierMismatch,
            ),
            (Mode3Expectations { scope_id: 2, ..exp.clone() }, Mode3Reject::ScopeMismatch),
            (Mode3Expectations { challenge: [0x55; 32], ..exp.clone() }, Mode3Reject::ChallengeMismatch),
            (Mode3Expectations { current_slot: SNAP_SLOT + 601, ..exp.clone() }, Mode3Reject::Expired),
            (
                Mode3Expectations { max_expires_at_slot: SNAP_SLOT + 599, ..exp.clone() },
                Mode3Reject::ExpiryBeyondBound,
            ),
        ];
        for (e, want) in cases {
            assert_eq!(check(&proof, &e), Err(want), "{want:?}");
        }

        // Relabelling the proof's self-declared terms to match the verifier does not help: the
        // terms are bound into the zero-knowledge proof's domain.
        let relabelled: Vec<(ThresholdBalanceProof, Mode3Expectations)> = vec![
            (ThresholdBalanceProof { scope_id: 2, ..proof.clone() }, Mode3Expectations { scope_id: 2, ..exp.clone() }),
            (
                ThresholdBalanceProof { verifier_id: [3u8; 32], ..proof.clone() },
                Mode3Expectations { verifier_id: [3u8; 32], ..exp.clone() },
            ),
            (
                ThresholdBalanceProof { challenge: [0x55; 32], ..proof.clone() },
                Mode3Expectations { challenge: [0x55; 32], ..exp.clone() },
            ),
            (
                ThresholdBalanceProof { expires_at_slot: SNAP_SLOT + 700, ..proof.clone() },
                exp.clone(),
            ),
            (
                ThresholdBalanceProof { threshold: AMOUNT + 1, ..proof.clone() },
                Mode3Expectations { min_threshold: AMOUNT + 1, ..exp.clone() },
            ),
        ];
        for (p, e) in relabelled {
            assert_eq!(check(&p, &e), Err(Mode3Reject::CryptoFailed));
        }
    }

    #[test]
    fn verify_presentation_binds_verifier_scope_expiry_and_the_callers_chain_slot() {
        let fx = fixture();
        let t0 = fx.t0;
        let vid = permission_verifier_id(&fx.grant.recipient);
        let ok = |v: &mut PermissionProofVerifier, p: &ThresholdBalanceProof, scope: u32, slot: u64| {
            fx.present(v, &fx.req, p, scope, t0 + 5, slot)
        };

        // Made for the right challenge but for another verifier identity.
        let other_vid = fx.prove(&permission_verifier_id("other.example"), DEFAULT_PERMISSION_SCOPE_ID, SNAP_SLOT + 600, 1);
        assert_eq!(
            ok(&mut fx.verifier(), &other_vid, 1, SNAP_SLOT),
            Err(PermissionReject::VerifierMismatch)
        );

        // The grant's 300 s proof lifetime is 1,500 slots at 5 slots per second: a proof may name
        // an expiry up to exactly that far ahead of the verifier's slot, and not one slot more.
        assert_eq!(PERMISSION_MAX_SLOTS_PER_SEC, 5);
        let at_the_bound = fx.prove(&vid, DEFAULT_PERMISSION_SCOPE_ID, SNAP_SLOT + 1_500, 2);
        assert_eq!(ok(&mut fx.verifier(), &at_the_bound, 1, SNAP_SLOT), Ok(()));
        let past_the_bound = fx.prove(&vid, DEFAULT_PERMISSION_SCOPE_ID, SNAP_SLOT + 1_501, 2);
        assert_eq!(
            ok(&mut fx.verifier(), &past_the_bound, 1, SNAP_SLOT),
            Err(PermissionReject::TermsMismatch)
        );

        let proof = fx.prove(&vid, DEFAULT_PERMISSION_SCOPE_ID, SNAP_SLOT + 600, 3);
        // The relying party requires another scope.
        assert_eq!(ok(&mut fx.verifier(), &proof, 2, SNAP_SLOT), Err(PermissionReject::ScopeMismatch));
        // The chain clock, not the presenter's snapshot slot, decides slot expiry.
        assert_eq!(
            ok(&mut fx.verifier(), &proof, 1, SNAP_SLOT + 601),
            Err(PermissionReject::ProofExpired)
        );
        // A snapshot that claims a slot the chain has not reached yet.
        assert_eq!(
            ok(&mut fx.verifier(), &proof, 1, SNAP_SLOT - 1),
            Err(PermissionReject::SnapshotMismatch)
        );
        assert_eq!(ok(&mut fx.verifier(), &proof, 1, SNAP_SLOT + 600), Ok(()));
    }

    #[test]
    fn mode1_receipt_preimage_consistency_is_not_on_chain_verification() {
        let fx = fixture();
        let real = PaymentReceipt::build_with_ref(0, fx.gp, &fx.wallet.owner_pk(), &fx.rho, AMOUNT, fx.asset, *b"INV-2026-01");
        let real_leaf = digest_to_bytes(&fx.cm);
        assert!(real.is_preimage_consistent());
        assert!(real.verify_on_chain(&real_leaf, &sol_vault(0)));

        // A receipt for a note that was never deposited: perfectly self-consistent, and false
        // against every real leaf.
        let fake_rho = audren_prover::digest_from_seed(HostSha256, b"fake|", &[1]);
        let fabricated = PaymentReceipt::build(0, fx.gp, &fx.wallet.owner_pk(), &fake_rho, 1_000_000_000_000, fx.asset);
        assert!(fabricated.is_preimage_consistent());
        assert!(!fabricated.verify_on_chain(&real_leaf, &sol_vault(0)));

        let mut tampered = real.clone();
        tampered.amount += 1;
        assert!(!tampered.is_preimage_consistent());
        assert!(!tampered.verify_on_chain(&real_leaf, &sol_vault(0)));

        // A note of zero can exist on chain, but a receipt for it proves no payment.
        let nothing = PaymentReceipt::build(0, fx.gp, &fx.wallet.owner_pk(), &fake_rho, 0, fx.asset);
        assert!(nothing.is_preimage_consistent());
        assert!(!nothing.verify_on_chain(&nothing.commitment, &sol_vault(0)));

        // Scoped Single-TX View Key (`audtx1…`) round trip + single-LeafPage verification.
        let sig64 = [0x3cu8; 64];
        let tx_key = real
            .encode_tx_view_key("mainnet-beta", &DEFAULT_PROGRAM_ID, Some(&sig64))
            .expect("encode audtx1 key");
        assert!(tx_key.starts_with("audtx1"));
        let decoded = PaymentReceipt::decode_tx_view_key(&tx_key).expect("decode audtx1 key");
        assert_eq!(decoded.cluster, "mainnet-beta");
        assert_eq!(decoded.program_id, DEFAULT_PROGRAM_ID);
        assert_eq!(decoded.receipt, real);
        assert_eq!(decoded.tx_signature, Some(sig64));
        // Decimals and attempt travel in the key; ones that no token can have are refused.
        let (_, payload) = decode_bech32m(&tx_key).unwrap();
        assert_eq!(payload[18..52], [&[0u8; 32][..], &[9, 0]].concat());
        for (at, value) in [(50, 6), (51, 1)] {
            let mut p = payload.clone();
            p[at] = value;
            assert!(PaymentReceipt::decode_tx_view_key(&encode_bech32m(HRP_TX_VIEW, &p)).is_none());
        }
        let named = |cluster: &str| {
            let key = real.encode_tx_view_key(cluster, &DEFAULT_PROGRAM_ID, None).ok()?;
            Some(PaymentReceipt::decode_tx_view_key(&key)?.cluster)
        };
        assert_eq!(named(" Mainnet ").as_deref(), Some("mainnet-beta"));
        assert_eq!(named("Localnet").as_deref(), Some("localnet"));
        assert_eq!(named("testnet"), None);

        let mut lp = vec![0u8; LEAF_PAGE_SIZE];
        lp[..8].copy_from_slice(&MAGIC_LEAF);
        lp[16..18].copy_from_slice(&1u16.to_le_bytes()); // epoch = 0, page_id = 0, count = 1
        lp[LEAF_PAGE_HDR..LEAF_PAGE_HDR + 32].copy_from_slice(&real_leaf);
        assert!(decoded.receipt.verify_against_leaf_page(&lp, &sol_vault(0)));
        assert!(!fabricated.verify_against_leaf_page(&lp, &sol_vault(0)));
        // An address that merely holds lamports has no page data.
        assert!(!decoded.receipt.verify_against_leaf_page(&[], &sol_vault(0)));
        lp[LEAF_PAGE_HDR] ^= 0xff;
        assert!(!decoded.receipt.verify_against_leaf_page(&lp, &sol_vault(0)));
    }

    #[test]
    fn disclosure_bundle_needs_chain_leaves_to_verify_and_checks_the_supplied_version() {
        let fx = fixture();
        let real = PaymentReceipt::build(0, fx.gp, &fx.wallet.owner_pk(), &fx.rho, AMOUNT, fx.asset);
        let fake_rho = audren_prover::digest_from_seed(HostSha256, b"fake|", &[2]);
        let fabricated = PaymentReceipt::build(0, 0, &fx.wallet.owner_pk(), &fake_rho, 9_000_000_000_000, fx.asset);
        let leaves = [fx.cm];

        let honest = SelectiveDisclosureBundle::new("Audit", vec![real.clone()], 1).unwrap();
        let v = honest.verify_on_chain(0, &leaves, &sol_vault(0));
        assert!(v.ok && v.verified_count == 1);
        assert_eq!(v.totals_by_asset.get(&fx.asset).copied(), Some(AMOUNT as u128));
        assert!(!honest.verify_on_chain(1, &leaves, &sol_vault(1)).ok, "ledger of another epoch");

        // Self-consistent but never paid: passes the preimage check, fails on-chain verification.
        let forged = SelectiveDisclosureBundle::new("Audit", vec![fabricated], 1).unwrap();
        assert_eq!(
            forged.check_preimage_consistency().unwrap().get(&fx.asset).copied(),
            Some(9_000_000_000_000u128)
        );
        let v = forged.verify_on_chain(0, &leaves, &sol_vault(0));
        assert!(!v.ok && v.verified_count == 0 && v.totals_by_asset.is_empty());
        assert_eq!(v.failed_index, Some(0));

        // The presenter's version string is checked, not replaced by ours.
        let old = SelectiveDisclosureBundle::from_received("audren-disclosure-bundle/v0", "Audit", vec![real.clone()], 1);
        assert_eq!(
            old.check_preimage_consistency().unwrap_err().reason,
            "Unsupported selective disclosure bundle version"
        );
        assert!(!old.verify_on_chain(0, &leaves, &sol_vault(0)).ok);
        let current = SelectiveDisclosureBundle::from_received(SELECTIVE_DISCLOSURE_BUNDLE_VERSION, "Audit", vec![real.clone()], 1);
        assert!(current.verify_on_chain(0, &leaves, &sol_vault(0)).ok);

        // Spaces around a label do not count towards its 64 bytes, as in the TypeScript SDK.
        let label = "a".repeat(64);
        assert_eq!(SelectiveDisclosureBundle::new(format!(" {label} "), vec![real.clone()], 1).unwrap().label, label);
        for (text, ok) in [(format!("{label} "), true), (format!("{label}a"), false), ("  ".into(), false)] {
            let b = SelectiveDisclosureBundle::from_received(SELECTIVE_DISCLOSURE_BUNDLE_VERSION, text, vec![real.clone()], 1);
            assert_eq!(b.check_preimage_consistency().is_ok(), ok);
        }

        // A view key is read from the link it is shared as.
        let key = real.encode_tx_view_key("devnet", &[7; 32], None).unwrap();
        for text in [
            key.clone(),
            format!(" https://audren.xyz/demo/?mode=permissions&view=verify#verify={key}\n"),
            format!("https://audren.xyz/demo/?verify={key}&view=verify"),
            format!("https://audren.xyz/demo/#VERIFY={}", key.to_uppercase()),
        ] {
            let read = PaymentReceipt::decode_tx_view_key(&text);
            assert_eq!(read.map(|d| d.receipt.commitment), Some(real.commitment), "{text}");
        }
        for text in ["https://audren.xyz/demo/#verify=audtx1", "#verify=", "é#verify=audtx1é"] {
            assert!(PaymentReceipt::decode_tx_view_key(text).is_none());
        }

        let dup = SelectiveDisclosureBundle::from_received(SELECTIVE_DISCLOSURE_BUNDLE_VERSION, "Audit", vec![real.clone(), real], 1);
        assert_eq!(dup.check_preimage_consistency().unwrap_err().failed_index, Some(1));
    }
}
