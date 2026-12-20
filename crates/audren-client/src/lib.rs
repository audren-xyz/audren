//! `audren-client` — Official Rust SDK for **Audren** (`PROTOCOL_VERSION = 1`).
//!
//! Provides:
//! - Strict 3-tier key hierarchy: `AudrenWallet` (cold `spend_sk`), watch-only `ReadOnlyViewKey` (`FullViewingKey` / `audfvk1...`
//!   with `nk` for live spentness & DeFi tracking and ZERO `spend_sk`), and merchant `IncomingViewingKey` (`audivk1...`)
//! - Zero-indexer pure `getMultipleAccounts` (`gMA`) sync (`trees::AudrenLedgerState::from_gma_verified`)
//! - Hybrid X-Wing (`ML-KEM-768 + X25519`, `1,166 B`) + seed-recoverable rotatable `55 B` Contact Channels w/ 88-bit encrypted `inv_ref` + 24-bit view tags
//! - Unlinkable Ephemeral DeFi Keys + automatic on-chain dynamic output/refund recovery (including watch-only FVK tracking!)
//! - `1,024`-tap tweaked-SHA-256 WOTS+ Spending Cards (`0x0C`/`0x0F`/`0x11`/`0x12`) with deterministic stateless cold reclaim
//! - Mode 1/2/3 Post-Quantum Selective Disclosure & 10-mode Proof Permissions (`disclosure`)
//! - Canonical `audren_*` PDA derivations (`pda`) and complete `0x01..=0x16` Solana instruction builders (`ix`)

pub mod disclosure;
pub mod ix;
pub mod pda;
pub mod trees;

pub use audren_core;
pub use audren_prover;
pub use audren_stark_core;

use std::collections::{HashMap, HashSet};

use audren_core::{
    CARD_RECLAIM_SIG_LEN, INV_REF_LEN, MEMO_FLAG_CONTACT_CH, MEMO_FLAG_DEFI_DST,
    MEMO_FLAG_DEFI_REFUND, MEMO_FLAG_DEPOSIT_SB, MEMO_FLAG_SPEND_CHG_SB, SELF_BACKUP_LEN,
    STEALTH_XWING_MAIL_LEN, VIEW_TAG_LEN, WOTS_CHAINS, WOTS_N, WOTS_SIG_LEN, XWING_CT_LEN,
    XWING_PK_LEN,
};
use audren_prover::{
    address::{
        decode_bearer_link, decode_fvk, decode_ivk, encode_bearer_link, encode_compact_address,
        encode_full_address, encode_fvk, encode_ivk,
    },
    derive_asset_id, derive_bearer_note_keys, derive_card_id, digest_to_bytes, hash_nullifier,
    sha256_slices, AudrenIdentity, AudrenPublicAddress, ContactChannel, Digest,
    EphemeralDefiBundle, FullViewingKey, HostSha256, IncomingViewingKey, Kb, PqSpendingCard,
    CH_DIR_INIT_TO_RESP,
};
use audren_stark_core::wallet::pq_wallet::{send_stealth_xwing_deterministic, DecryptedNote};
use sha2::{Digest as Sha2Digest, Sha256};
use solana_address::Address;
use zeroize::{Zeroize, Zeroizing};

use crate::trees::{AudrenLedgerState, ParsedCardAccount};

/// Unspent shielded note recovered purely from Solana `getMultipleAccounts` (`gMA`) pages.
#[derive(Clone)]
pub struct RecoveredNote {
    pub global_pos: u32,
    pub amount: u64,
    pub asset_id: [Kb; 2],
    pub rho: Digest,
    pub cm: Digest,
    /// Optional 88-bit encrypted invoice reference (from SelfBackup, X-Wing mail, or Contact Channel).
    pub inv_ref: [u8; INV_REF_LEN],
    /// Populated by BOTH `AudrenWallet` and watch-only `ReadOnlyViewKey` (`FullViewingKey`) using `nk`!
    pub nullifier: Option<[u8; 32]>,
    /// Populated for unlinkable Ephemeral DeFi output/refund notes when recovered with cold `spend_sk`.
    pub ephem_spend_sk: Option<Digest>,
    /// Populated for unlinkable Ephemeral DeFi output/refund notes (available to BOTH cold wallet and watch-only FVK!).
    pub ephem_nk: Option<Digest>,
    pub source: NoteRecoverySource,
}

impl std::fmt::Debug for RecoveredNote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveredNote")
            .field("global_pos", &self.global_pos)
            .field("amount", &self.amount)
            .field("asset_id", &self.asset_id)
            .field("cm", &hex_short(&digest_to_bytes(&self.cm)))
            .field("source", &self.source)
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoteRecoverySource {
    SelfDeposit,
    SelfChange,
    XWingStealth,
    ContactChannel { rot_epoch: u32 },
    DefiOutput,
    DefiRefund,
    BearerClaim,
}

fn hex_short(b: &[u8; 32]) -> String {
    format!("{:02x}{:02x}{:02x}{:02x}..", b[0], b[1], b[2], b[3])
}

/// Mode 2 Watch-Only `FullViewingKey` Wrapper — scans ALL incoming X-Wing mails, rotated Contact Channels,
/// SelfBackup deposits/changes, AND Ephemeral DeFi outputs/refunds, computes exact nullifiers via `nk` to filter
/// spent notes, and holds **ZERO `spend_sk` spend authority**!
pub struct ReadOnlyViewKey {
    fvk: FullViewingKey,
}

impl std::fmt::Debug for ReadOnlyViewKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadOnlyViewKey")
            .field("owner_pk", &hex_short(&digest_to_bytes(&self.fvk.owner_pk)))
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

impl ReadOnlyViewKey {
    pub fn from_fvk(fvk: FullViewingKey) -> Self {
        Self { fvk }
    }

    pub fn from_bech32(encoded: &str) -> Result<Self, &'static str> {
        let raw = decode_fvk(encoded).ok_or("invalid audfvk1 Bech32m key")?;
        Ok(Self { fvk: FullViewingKey::from_bytes(&raw)? })
    }

    pub fn fvk(&self) -> &FullViewingKey {
        &self.fvk
    }

    pub fn owner_pk(&self) -> Digest {
        self.fvk.owner_pk
    }

    pub fn nk(&self) -> Digest {
        self.fvk.nk
    }

    pub fn fvk_bech32(&self) -> String {
        encode_fvk(&self.fvk.to_bytes())
    }

    pub fn ivk_bech32(&self) -> String {
        encode_ivk(&self.fvk.ivk.to_bytes())
    }

    pub fn export_ivk(&self) -> IncomingViewingKey {
        self.fvk.export_ivk()
    }

    pub fn compact_address(&self, dir_owner: &[u8; 32]) -> String {
        encode_compact_address(&digest_to_bytes(&self.fvk.owner_pk), dir_owner)
    }

    pub fn full_address(&self) -> String {
        encode_full_address(&digest_to_bytes(&self.fvk.owner_pk), &self.fvk.ivk.xwing_pk)
    }

    /// Scan `AudrenLedgerState` for ALL credits (X-Wing, rotated Contact Channels, SelfBackups, and watch-only DeFi)
    /// WITH exact nullifiers computed strictly from `nk` (ZERO `spend_sk`!).
    pub fn scan_credits(
        &self,
        ledger: &AudrenLedgerState,
        max_channel_rotations: u32,
    ) -> (Vec<RecoveredNote>, Vec<ContactChannel>) {
        let mut out = Vec::new();
        let mut channels: Vec<ContactChannel> = Vec::new();
        let mut seen_pos = HashSet::new();
        let scanner = self.fvk.ivk.build_xwing_scanner();

        // 1. Scan CiphertextPage for Hybrid X-Wing stealth mails -> recovers notes + ContactChannels!
        for entry in &ledger.mails {
            let expected_cm = ledger.leaves.get(entry.global_pos as usize);
            if let Some((note, ch)) = scanner.scan_mail(&entry.mail, expected_cm) {
                channels.push(ch);
                if seen_pos.insert(entry.global_pos) {
                    let nf = self.fvk.compute_nullifier_bytes(&note.rho, entry.global_pos).ok();
                    out.push(RecoveredNote {
                        global_pos: entry.global_pos,
                        amount: note.amount,
                        asset_id: note.asset_id,
                        rho: note.rho,
                        cm: note.cm,
                        inv_ref: note.inv_ref,
                        nullifier: nf,
                        ephem_spend_sk: None,
                        ephem_nk: None,
                        source: NoteRecoverySource::XWingStealth,
                    });
                }
            }
        }

        // 2. Scan CompactMemoPage for SelfBackup deposits/changes, ContactChannel repeat payments, AND watch-only DeFi!
        for memo in &ledger.memos {
            let Some(&leaf_cm) = ledger.leaves.get(memo.global_pos as usize) else {
                continue;
            };
            match memo.flags {
                MEMO_FLAG_DEPOSIT_SB | MEMO_FLAG_SPEND_CHG_SB => {
                    if let Some(note) = self.fvk.open_self_backup(
                        &memo.view_tag,
                        &memo.payload,
                        Some(&leaf_cm),
                    ) {
                        if seen_pos.insert(memo.global_pos) {
                            let nf = self.fvk.compute_nullifier_bytes(&note.rho, memo.global_pos).ok();
                            out.push(RecoveredNote {
                                global_pos: memo.global_pos,
                                amount: note.amount,
                                asset_id: note.asset_id,
                                rho: note.rho,
                                cm: note.cm,
                                inv_ref: note.inv_ref,
                                nullifier: nf,
                                ephem_spend_sk: None,
                                ephem_nk: None,
                                source: if memo.flags == MEMO_FLAG_DEPOSIT_SB {
                                    NoteRecoverySource::SelfDeposit
                                } else {
                                    NoteRecoverySource::SelfChange
                                },
                            });
                        }
                    }
                }
                MEMO_FLAG_CONTACT_CH => {
                    // `bob_ch55` on `0x04 SpendMasp` / `0x14 FinishResumableSpend` writes flag
                    // `MEMO_FLAG_CONTACT_CH` for both repeat ContactChannel payments and zero-KEM
                    // SelfBackup memos (bearer claim links & self-splits).
                    if let Some(note) = self.fvk.open_self_backup(
                        &memo.view_tag,
                        &memo.payload,
                        Some(&leaf_cm),
                    ) {
                        if seen_pos.insert(memo.global_pos) {
                            let nf = self.fvk.compute_nullifier_bytes(&note.rho, memo.global_pos).ok();
                            out.push(RecoveredNote {
                                global_pos: memo.global_pos,
                                amount: note.amount,
                                asset_id: note.asset_id,
                                rho: note.rho,
                                cm: note.cm,
                                inv_ref: note.inv_ref,
                                nullifier: nf,
                                ephem_spend_sk: None,
                                ephem_nk: None,
                                source: NoteRecoverySource::SelfChange,
                            });
                        }
                        continue;
                    }
                    for ch in &channels {
                        if let Some((rot_epoch, note)) = ch.open_payment_any_epoch(
                            CH_DIR_INIT_TO_RESP,
                            &memo.view_tag,
                            &memo.payload,
                            max_channel_rotations,
                            Some(&leaf_cm),
                        ) {
                            if seen_pos.insert(memo.global_pos) {
                                let nf = self.fvk.compute_nullifier_bytes(&note.rho, memo.global_pos).ok();
                                out.push(RecoveredNote {
                                    global_pos: memo.global_pos,
                                    amount: note.amount,
                                    asset_id: note.asset_id,
                                    rho: note.rho,
                                    cm: note.cm,
                                    inv_ref: note.inv_ref,
                                    nullifier: nf,
                                    ephem_spend_sk: None,
                                    ephem_nk: None,
                                    source: NoteRecoverySource::ContactChannel { rot_epoch },
                                });
                            }
                            break;
                        }
                    }
                }
                MEMO_FLAG_DEFI_DST | MEMO_FLAG_DEFI_REFUND => {
                    let is_refund = memo.flags == MEMO_FLAG_DEFI_REFUND;
                    if let Some(note) = self.fvk.open_defi_dyn_memo_watch_only(
                        is_refund,
                        &memo.view_tag,
                        &memo.payload,
                        leaf_cm,
                    ) {
                        if seen_pos.insert(memo.global_pos) {
                            let ephem_nk = note.ephem_nk.expect("ephem_nk");
                            let nf = digest_to_bytes(&hash_nullifier(&ephem_nk, &note.rho, memo.global_pos));
                            out.push(RecoveredNote {
                                global_pos: memo.global_pos,
                                amount: note.amount,
                                asset_id: note.asset_id,
                                rho: note.rho,
                                cm: note.cm,
                                inv_ref: note.inv_ref,
                                nullifier: Some(nf),
                                ephem_spend_sk: None,
                                ephem_nk: Some(ephem_nk),
                                source: if is_refund {
                                    NoteRecoverySource::DefiRefund
                                } else {
                                    NoteRecoverySource::DefiOutput
                                },
                            });
                        }
                    }
                }
                _ => {}
            }
        }
        out.sort_by_key(|n| n.global_pos);
        (out, channels)
    }

    /// Watch-only balance scan returning ONLY unspent notes filtered against `spent_nullifiers` (ZERO `spend_sk`!).
    pub fn scan_unspent_from_gma(
        &self,
        ledger: &AudrenLedgerState,
        spent_nullifiers: Option<&HashSet<[u8; 32]>>,
        max_channel_rotations: u32,
    ) -> (Vec<RecoveredNote>, Vec<ContactChannel>) {
        let (mut notes, chans) = self.scan_credits(ledger, max_channel_rotations);
        if let Some(spent) = spent_nullifiers {
            notes.retain(|n| n.nullifier.map(|nf| !spent.contains(&nf)).unwrap_or(true));
        }
        (notes, chans)
    }
}

/// Merchant-Only `IncomingViewingKey` (`audivk1...`) — scans incoming X-Wing & Contact Channel payments
/// (including 88-bit encrypted `inv_ref`!) with ZERO `spend_sk`, ZERO `nk`, and ZERO self-change visibility!
pub fn scan_incoming_with_ivk(
    ivk: &IncomingViewingKey,
    ledger: &AudrenLedgerState,
    max_channel_rotations: u32,
) -> (Vec<RecoveredNote>, Vec<ContactChannel>) {
    let mut out = Vec::new();
    let mut channels: Vec<ContactChannel> = Vec::new();
    let mut seen_pos = HashSet::new();
    let scanner = ivk.build_xwing_scanner();

    for entry in &ledger.mails {
        let expected_cm = ledger.leaves.get(entry.global_pos as usize);
        if let Some((note, ch)) = scanner.scan_mail(&entry.mail, expected_cm) {
            channels.push(ch);
            if seen_pos.insert(entry.global_pos) {
                out.push(RecoveredNote {
                    global_pos: entry.global_pos,
                    amount: note.amount,
                    asset_id: note.asset_id,
                    rho: note.rho,
                    cm: note.cm,
                    inv_ref: note.inv_ref,
                    nullifier: None,
                    ephem_spend_sk: None,
                    ephem_nk: None,
                    source: NoteRecoverySource::XWingStealth,
                });
            }
        }
    }
    for memo in &ledger.memos {
        if memo.flags != MEMO_FLAG_CONTACT_CH {
            continue;
        }
        let Some(&leaf_cm) = ledger.leaves.get(memo.global_pos as usize) else {
            continue;
        };
        for ch in &channels {
            if let Some((rot_epoch, note)) = ch.open_payment_any_epoch(
                CH_DIR_INIT_TO_RESP,
                &memo.view_tag,
                &memo.payload,
                max_channel_rotations,
                Some(&leaf_cm),
            ) {
                if seen_pos.insert(memo.global_pos) {
                    out.push(RecoveredNote {
                        global_pos: memo.global_pos,
                        amount: note.amount,
                        asset_id: note.asset_id,
                        rho: note.rho,
                        cm: note.cm,
                        inv_ref: note.inv_ref,
                        nullifier: None,
                        ephem_spend_sk: None,
                        ephem_nk: None,
                        source: NoteRecoverySource::ContactChannel { rot_epoch },
                    });
                }
                break;
            }
        }
    }
    out.sort_by_key(|n| n.global_pos);
    (out, channels)
}

/// Decode an `audivk1...` Bech32m merchant incoming viewing key.
pub fn decode_ivk_bech32(encoded: &str) -> Result<IncomingViewingKey, &'static str> {
    let raw = decode_ivk(encoded).ok_or("invalid audivk1 Bech32m key")?;
    IncomingViewingKey::from_bytes(&raw)
}

/// Domain separator for deterministic seed-recoverable sender bearer claim links
/// (scoped strictly by program ID, canonical cluster name, and pool epoch to prevent cross-cluster key reuse).
pub const DOM_BEARER_SENDER_SEED: &[u8] = b"AUDR-BEARER-SENDER-V2|";

/// Derive the deterministic 32-byte `bearer_seed` for a sender's `link_index`-th claim link
/// purely from their 32-byte wallet `master_seed`, scoped to `(program_id, cluster, epoch)`.
/// Binding `program_id`, `cluster`, and `epoch` ensures a Devnet or prior-epoch Claim Link
/// can NEVER collide with a Mainnet or future-epoch Claim Link even when sharing one recovery seed.
pub fn derive_sender_bearer_seed(
    master_seed: &[u8; 32],
    program_id: &[u8; 32],
    cluster: &str,
    epoch: u32,
    link_index: u64,
) -> [u8; 32] {
    let cluster_norm = cluster.trim();
    assert!(!cluster_norm.is_empty(), "cluster must be non-empty (e.g. \"mainnet-beta\" or \"devnet\")");
    let cl_bytes = cluster_norm.as_bytes();
    assert!(cl_bytes.len() <= u16::MAX as usize, "cluster identifier too long");
    let cl_len = (cl_bytes.len() as u16).to_le_bytes();
    sha256_slices(&[
        DOM_BEARER_SENDER_SEED,
        program_id,
        &cl_len,
        cl_bytes,
        &epoch.to_le_bytes(),
        master_seed,
        &link_index.to_le_bytes(),
    ])
}

/// Result of scanning an `AudrenLedgerState` for outbound seed-derived Bearer Claim Links.
#[derive(Debug)]
pub struct SenderBearerScanResult {
    pub links: Vec<DiscoveredBearerLink>,
    pub next_unused_index: u64,
    /// `true` when scanning stopped because `max_scan` was reached before encountering `gap_limit` empty slots.
    pub truncated: bool,
}

/// Discovered sender-created bearer claim link recovered purely from `master_seed` + on-chain `gMA` pages.
pub struct DiscoveredBearerLink {
    pub link_index: u64,
    pub bearer_seed: Zeroizing<[u8; 32]>,
    pub link: String,
    pub wallet: AudrenWallet,
    pub all_notes: Vec<RecoveredNote>,
    pub unspent_notes: Vec<RecoveredNote>,
}

impl std::fmt::Debug for DiscoveredBearerLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveredBearerLink")
            .field("link_index", &self.link_index)
            .field("total_notes", &self.all_notes.len())
            .field("unspent_notes", &self.unspent_notes.len())
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

/// Complete Audren Wallet derived deterministically from a single 32-byte `master_seed`.
pub struct AudrenWallet {
    master_seed: Zeroizing<[u8; 32]>,
    identity: AudrenIdentity,
}

impl std::fmt::Debug for AudrenWallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AudrenWallet")
            .field("owner_pk", &hex_short(&digest_to_bytes(&self.identity.owner_pk)))
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

impl AudrenWallet {
    pub fn from_seed(master_seed: [u8; 32]) -> Self {
        let identity = AudrenIdentity::from_seed(master_seed);
        Self { master_seed: Zeroizing::new(master_seed), identity }
    }

    pub fn identity(&self) -> &AudrenIdentity {
        &self.identity
    }

    pub fn spend_sk(&self) -> Digest {
        self.identity.spend_sk
    }

    pub fn nk(&self) -> Digest {
        self.identity.nk()
    }

    pub fn owner_pk(&self) -> Digest {
        self.identity.owner_pk
    }

    pub fn public_address(&self) -> AudrenPublicAddress {
        self.identity.public_address()
    }

    pub fn compact_address(&self, dir_owner: &[u8; 32]) -> String {
        encode_compact_address(&digest_to_bytes(&self.identity.owner_pk), dir_owner)
    }

    pub fn full_address(&self) -> String {
        encode_full_address(&digest_to_bytes(&self.identity.owner_pk), &self.identity.public_address().xwing_pk)
    }

    pub fn fvk_bech32(&self) -> String {
        encode_fvk(&self.identity.fvk.to_bytes())
    }

    pub fn ivk_bech32(&self) -> String {
        encode_ivk(&self.identity.fvk.ivk.to_bytes())
    }

    /// Export Mode 2 Watch-Only `FullViewingKey` (ZERO `spend_sk`!).
    pub fn read_only_view_key(&self) -> ReadOnlyViewKey {
        ReadOnlyViewKey::from_fvk(self.identity.export_fvk())
    }

    /// Export Merchant-Only `IncomingViewingKey` (ZERO `spend_sk`, ZERO `nk`!).
    pub fn incoming_view_key(&self) -> IncomingViewingKey {
        self.identity.export_ivk()
    }

    /// Seal a `55 B` SelfBackup memo using OS CSPRNG (zero `inv_ref`).
    #[allow(clippy::type_complexity)]
    pub fn seal_self_backup_random(
        &self,
        amount: u64,
        asset_id: [Kb; 2],
    ) -> Result<(Digest, Digest, [u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN]), &'static str> {
        self.identity.fvk.seal_self_backup_random(amount, asset_id, [0u8; INV_REF_LEN])
    }

    /// Seal a `55 B` SelfBackup memo with an explicit 88-bit `inv_ref` using OS CSPRNG.
    #[allow(clippy::type_complexity)]
    pub fn seal_self_backup_random_with_ref(
        &self,
        amount: u64,
        asset_id: [Kb; 2],
        inv_ref: [u8; INV_REF_LEN],
    ) -> Result<(Digest, Digest, [u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN]), &'static str> {
        self.identity.fvk.seal_self_backup_random(amount, asset_id, inv_ref)
    }

    /// Seal a `55 B` SelfBackup memo with an explicit 96-bit nonce (deterministic/test use, zero `inv_ref`).
    #[allow(clippy::type_complexity)]
    pub fn seal_self_backup(
        &self,
        amount: u64,
        asset_id: [Kb; 2],
        nonce: [u8; 12],
    ) -> Result<(Digest, Digest, [u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN]), &'static str> {
        self.identity.fvk.seal_self_backup_deterministic(amount, asset_id, [0u8; INV_REF_LEN], nonce)
    }

    /// Seal a `55 B` SelfBackup memo with an explicit 88-bit `inv_ref` and 96-bit nonce.
    #[allow(clippy::type_complexity)]
    pub fn seal_self_backup_with_ref(
        &self,
        amount: u64,
        asset_id: [Kb; 2],
        inv_ref: [u8; INV_REF_LEN],
        nonce: [u8; 12],
    ) -> Result<(Digest, Digest, [u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN]), &'static str> {
        self.identity.fvk.seal_self_backup_deterministic(amount, asset_id, inv_ref, nonce)
    }

    /// Derive a fresh unlinkable per-swap Ephemeral DeFi key bundle (OS CSPRNG).
    pub fn derive_defi_ephemeral_random(&self) -> Result<EphemeralDefiBundle, &'static str> {
        self.identity.derive_defi_ephemeral_random()
    }

    /// Derive an unlinkable per-swap Ephemeral DeFi key bundle from an explicit 96-bit nonce.
    pub fn derive_defi_ephemeral(&self, defi_nonce: [u8; 12]) -> Result<EphemeralDefiBundle, &'static str> {
        self.identity.derive_defi_ephemeral(defi_nonce)
    }

    /// Derive a deterministic `1,024`-tap Post-Quantum WOTS+ Spending Card (`card_nonce`)
    /// bound to `(asset_kind, mint_key, reclaim_dest, inactivity_slots)` with stateless cold-seed recovery!
    pub fn derive_spending_card(
        &self,
        card_nonce: u64,
        asset_kind: u8,
        mint_key: &[u8; 32],
        reclaim_dest: &[u8; 32],
        inactivity_slots: u64,
        persisted_next_tap: u16,
    ) -> PqSpendingCard {
        let cn = card_nonce.to_le_bytes();
        let mut card_seed = Zeroizing::new(sha256_slices(&[b"AUDR-CARD-SEED|", &*self.master_seed, &cn]));
        let mut recovery_seed = Zeroizing::new(sha256_slices(&[b"AUDR-CARD-RECOVER|", &*self.master_seed, &cn]));
        let nonce_32 = sha256_slices(&[b"AUDR-CARD-NONCE|", &cn]);
        let card_id = derive_card_id(
            HostSha256,
            &card_seed,
            &recovery_seed,
            &nonce_32,
            asset_kind,
            mint_key,
            reclaim_dest,
            inactivity_slots,
        );
        let card = PqSpendingCard::from_persisted_state(
            HostSha256,
            *card_seed,
            *recovery_seed,
            card_id,
            persisted_next_tap,
        );
        card_seed.zeroize();
        recovery_seed.zeroize();
        card
    }

    /// Derive the deterministic 32-byte `bearer_seed` for this wallet's `link_index`-th outbound Claim Link,
    /// strictly scoped to `(program_id, cluster, epoch)`.
    pub fn derive_sender_bearer_seed(
        &self,
        program_id: &[u8; 32],
        cluster: &str,
        epoch: u32,
        link_index: u64,
    ) -> [u8; 32] {
        derive_sender_bearer_seed(&self.master_seed, program_id, cluster, epoch, link_index)
    }

    /// Create a seed-recoverable outbound Bearer Claim Link (`audb1...`) at `link_index`,
    /// strictly scoped to `(program_id, cluster, epoch)`.
    pub fn create_sender_bearer_link(
        &self,
        program_id: &[u8; 32],
        cluster: &str,
        epoch: u32,
        link_index: u64,
        mint: &[u8; 32],
    ) -> (String, [u8; 32], Digest, Digest) {
        let seed = self.derive_sender_bearer_seed(program_id, cluster, epoch, link_index);
        let (link, owner_pk, rho) = Self::create_bearer_link(seed, mint);
        (link, seed, owner_pk, rho)
    }

    /// Scan `AudrenLedgerState` for outbound seed-derived Bearer Claim Links (`link_index = start_index..`),
    /// scoped to `(program_id, cluster, ledger.epoch)`.
    /// Uses BIP-44 style gap tracking over ALL funded notes (claimed OR unclaimed) so claimed links never
    /// hide later unclaimed links, and reports `next_unused_index` + `truncated` so callers can page past `max_scan`.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_sender_bearer_links(
        &self,
        ledger: &AudrenLedgerState,
        program_id: &[u8; 32],
        cluster: &str,
        spent_nullifiers: Option<&HashSet<[u8; 32]>>,
        start_index: u64,
        max_scan: u64,
        gap_limit: u64,
    ) -> SenderBearerScanResult {
        let mut found = Vec::new();
        let mut gap = 0u64;
        let cap = max_scan.clamp(1, 16_384);
        let effective_gap = gap_limit.max(1);
        let mut next_unused_index = start_index;
        let mut hit_gap = false;
        let candidate_memos: Vec<&crate::trees::CompactMemoEntry> = ledger
            .memos
            .iter()
            .filter(|m| {
                (m.global_pos as usize) < ledger.leaves.len()
                    && matches!(
                        m.flags,
                        MEMO_FLAG_DEPOSIT_SB | MEMO_FLAG_SPEND_CHG_SB | MEMO_FLAG_CONTACT_CH
                    )
            })
            .collect();
        for off in 0..cap {
            let link_index = start_index.saturating_add(off);
            let bearer_seed = self.derive_sender_bearer_seed(program_id, cluster, ledger.epoch, link_index);
            let id_seed = sha256_slices(&[b"AUDR-BEARER-ID|", &bearer_seed]);
            let self_bk = sha256_slices(&[b"AUDR-SELF-BK|", &id_seed]);
            let mut view_tag_hit = false;
            for m in &candidate_memos {
                let mut okm = [0u8; 67];
                hkdf_sha256_expand(&self_bk, &m.payload[..12], b"AUDREN-SELF|", &mut okm);
                if m.view_tag == okm[64..67] {
                    view_tag_hit = true;
                    break;
                }
            }
            if !view_tag_hit {
                gap += 1;
                if gap >= effective_gap {
                    hit_gap = true;
                    break;
                }
                continue;
            }
            let bearer_wallet = AudrenWallet::from_seed(id_seed);
            let (all_notes, _) = bearer_wallet.recover_all_from_gma(ledger, None, 0);
            if all_notes.is_empty() {
                gap += 1;
                if gap >= effective_gap {
                    hit_gap = true;
                    break;
                }
                continue;
            }
            gap = 0;
            next_unused_index = link_index.saturating_add(1);
            let unspent_notes: Vec<RecoveredNote> = match spent_nullifiers {
                Some(spent) => all_notes
                    .iter()
                    .filter(|n| n.nullifier.map(|nf| !spent.contains(&nf)).unwrap_or(true))
                    .cloned()
                    .collect(),
                None => all_notes.clone(),
            };
            let asset = all_notes[0].asset_id;
            let hint = [(asset[0].0 & 0xFF) as u8, ((asset[0].0 >> 8) & 0xFF) as u8];
            let link = encode_bearer_link(&bearer_seed, hint);
            found.push(DiscoveredBearerLink {
                link_index,
                bearer_seed: Zeroizing::new(bearer_seed),
                link,
                wallet: bearer_wallet,
                all_notes,
                unspent_notes,
            });
        }
        SenderBearerScanResult {
            links: found,
            next_unused_index,
            truncated: !hit_gap,
        }
    }

    /// Create a portable Bearer Claim Link (`audb1...`) + `(owner_pk, rho)` for gifting or claiming funds!
    pub fn create_bearer_link(
        bearer_seed: [u8; 32],
        mint: &[u8; 32],
    ) -> (String, Digest, Digest) {
        let asset = derive_asset_id(mint);
        let hint = [(asset[0].0 & 0xFF) as u8, ((asset[0].0 >> 8) & 0xFF) as u8];
        let link = encode_bearer_link(&bearer_seed, hint);
        let (id, rho) = derive_bearer_note_keys(&bearer_seed);
        (link, id.owner_pk, rho)
    }

    /// Decode a Bearer Claim Link (`audb1...`) into the one-time `(AudrenIdentity, rho, asset_hint)` needed to claim it.
    pub fn open_bearer_link(link: &str) -> Option<(AudrenIdentity, Digest, [u8; 2])> {
        let (seed, hint) = decode_bearer_link(link)?;
        let (id, rho) = derive_bearer_note_keys(&seed);
        Some((id, rho, hint))
    }

    /// Full 100% Zero-Indexer Cold Seed Recovery from `AudrenLedgerState`!
    /// Recovers ALL 5 shielded note classes purely from `master_seed`:
    /// 1. SelfBackup deposits & changes (`flags = 0 | 1`)
    /// 2. Hybrid X-Wing stealth mails (`CiphertextPage`) + discovered `ContactChannel`s
    /// 3. Rotated `55 B` Contact Channel repeat payments (`flags = 4`)
    /// 4. Ephemeral DeFi swap outputs (`flags = 2`) & partial-fill/timeout refunds (`flags = 3`) WITH `ephem_spend_sk` & `ephem_nk`!
    /// 5. Filters out spent notes when `spent_nullifiers` (e.g. from `NullifierPage` / `ImtClient`) is supplied.
    pub fn recover_all_from_gma(
        &self,
        ledger: &AudrenLedgerState,
        spent_nullifiers: Option<&HashSet<[u8; 32]>>,
        max_channel_rotations: u32,
    ) -> (Vec<RecoveredNote>, Vec<ContactChannel>) {
        let view = self.read_only_view_key();
        let (mut notes, channels) = view.scan_credits(ledger, max_channel_rotations);

        // Upgrade watch-only DeFi notes with cold `ephem_spend_sk` and full commitment authentication!
        let mut defi_by_pos: HashMap<u32, usize> = HashMap::new();
        for (i, n) in notes.iter().enumerate() {
            if matches!(n.source, NoteRecoverySource::DefiOutput | NoteRecoverySource::DefiRefund) {
                defi_by_pos.insert(n.global_pos, i);
            }
        }
        let mut invalid_defi_pos: HashSet<u32> = HashSet::new();
        for memo in &ledger.memos {
            if memo.flags != MEMO_FLAG_DEFI_DST && memo.flags != MEMO_FLAG_DEFI_REFUND {
                continue;
            }
            let Some(&leaf_cm) = ledger.leaves.get(memo.global_pos as usize) else {
                continue;
            };
            let is_refund = memo.flags == MEMO_FLAG_DEFI_REFUND;
            if let Some(&idx) = defi_by_pos.get(&memo.global_pos) {
                if let Some(auth_note) = self.identity.open_defi_dyn_memo(
                    is_refund,
                    &memo.view_tag,
                    &memo.payload,
                    &leaf_cm,
                ) {
                    let nk = auth_note.ephem_nk.expect("ephem_nk");
                    let nf = digest_to_bytes(&hash_nullifier(&nk, &auth_note.rho, memo.global_pos));
                    notes[idx].ephem_spend_sk = auth_note.ephem_spend_sk;
                    notes[idx].ephem_nk = Some(nk);
                    notes[idx].nullifier = Some(nf);
                } else {
                    invalid_defi_pos.insert(memo.global_pos);
                }
            }
        }
        if !invalid_defi_pos.is_empty() {
            notes.retain(|n| !invalid_defi_pos.contains(&n.global_pos));
        }

        // Filter out already-spent notes if caller provided known spent nullifiers
        if let Some(spent) = spent_nullifiers {
            notes.retain(|n| n.nullifier.map(|nf| !spent.contains(&nf)).unwrap_or(true));
        }

        notes.sort_by_key(|n| n.global_pos);
        (notes, channels)
    }

    /// Group recovered unspent note balances by canonical `asset_id`.
    pub fn balances_by_asset(notes: &[RecoveredNote]) -> HashMap<[Kb; 2], u128> {
        let mut map = HashMap::new();
        for n in notes {
            *map.entry(n.asset_id).or_insert(0u128) += n.amount as u128;
        }
        map
    }

    /// Fast 4-hash ownership matcher (`< 0.05 ms`) for any on-chain `CardAccount` (`AUDRCRD1`),
    /// verified against BOTH `card_id` AND `recovery_root` without building the 1,024-leaf WOTS+ tree.
    /// Works across arbitrary assets, arbitrary `inactivity_slots`, and custom cold-wallet `reclaim_dest`s.
    pub fn match_card_account(
        &self,
        parsed: &ParsedCardAccount,
        cluster: &str,
        max_nonce: u64,
        nonce_offsets: Option<&[u64]>,
    ) -> Option<MatchedCardAccount> {
        match_card_account_to_seed(&self.master_seed, parsed, cluster, max_nonce, nonce_offsets)
    }

    /// Derive deterministic `(nf1, defi_ticket_pda, escrow_auth_pda)` candidates for every spent note
    /// so an app can discover all open or expired 2-TX Heavy-DeFi escrow tickets (`AUDRTKT1`) in ONE
    /// batched `getMultipleAccounts` RPC call (zero `localStorage` required).
    pub fn derive_defi_ticket_candidates(
        program_id: &[u8; 32],
        epoch: u32,
        notes: &[RecoveredNote],
        spent_nullifiers: Option<&HashSet<[u8; 32]>>,
    ) -> Vec<DefiTicketCandidate> {
        let pid = Address::new_from_array(*program_id);
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for n in notes {
            let Some(nf1) = n.nullifier else {
                continue;
            };
            if let Some(spent) = spent_nullifiers {
                if !spent.contains(&nf1) {
                    continue;
                }
            }
            if !seen.insert(nf1) {
                continue;
            }
            let (ticket_pda, _) = crate::pda::defi_ticket_pda(&pid, epoch, &nf1);
            let (escrow_pda, _) = crate::pda::escrow_auth_pda(&pid, epoch, &nf1);
            out.push(DefiTicketCandidate {
                nf1,
                ticket_pda: *ticket_pda.as_array(),
                escrow_auth_pda: *escrow_pda.as_array(),
            });
        }
        out
    }

    /// Recover an outgoing seed-derived Contact Channel to a recipient purely from
    /// `(master_seed, program_id, cluster, epoch, recipient_owner_pk, recipient_xwing_pk)` + `AudrenLedgerState` (zero `localStorage`!).
    #[allow(clippy::too_many_arguments)]
    pub fn recover_outgoing_contact_channel(
        &self,
        program_id: &[u8; 32],
        cluster: &str,
        epoch: u32,
        recipient_owner_pk: &Digest,
        recipient_xwing_pk: &[u8; XWING_PK_LEN],
        ledger: &AudrenLedgerState,
        max_channels: u32,
        gap_limit: u32,
        max_rotations: u32,
    ) -> Option<RecoveredOutgoingContactChannel> {
        recover_outgoing_contact_channel(
            program_id,
            cluster,
            epoch,
            &self.master_seed,
            recipient_owner_pk,
            recipient_xwing_pk,
            ledger,
            max_channels,
            gap_limit,
            max_rotations,
        )
    }

    /// Send a seed-recoverable first-contact Hybrid X-Wing stealth mail (`1,166 B`), strictly scoped to
    /// `(program_id, cluster, epoch)`. Checks BOTH `reserved_indices` (local in-flight reservation) and
    /// `ledger.mails` so `channel_index` never reuses ChaCha20-Poly1305 `(key, nonce)` with distinct plaintext.
    #[allow(clippy::too_many_arguments)]
    pub fn send_stealth_xwing_seed_recoverable(
        &self,
        program_id: &[u8; 32],
        cluster: &str,
        epoch: u32,
        recipient_owner_pk: &Digest,
        recipient_xwing_pk: &[u8; XWING_PK_LEN],
        amount: u64,
        asset_id: [Kb; 2],
        inv_ref: [u8; INV_REF_LEN],
        ledger: &AudrenLedgerState,
        channel_index: Option<u32>,
        reserved_indices: Option<&HashSet<u32>>,
        max_channels: u32,
    ) -> Result<(Digest, Digest, [u8; STEALTH_XWING_MAIL_LEN], ContactChannel, u32), &'static str> {
        send_stealth_xwing_seed_recoverable(
            program_id,
            cluster,
            epoch,
            &self.master_seed,
            recipient_owner_pk,
            recipient_xwing_pk,
            amount,
            asset_id,
            inv_ref,
            ledger,
            channel_index,
            reserved_indices,
            max_channels,
        )
    }
}

const CARD_REC_LEAF_DOMAIN: u16 = 0xFFFF;

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        k_block[..32].copy_from_slice(&h.finalize());
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_out = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_out);
    let out: [u8; 32] = outer.finalize().into();
    k_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    out
}

fn hkdf_sha256_expand(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) {
    let prk = hmac_sha256(salt, ikm);
    let mut prev: [u8; 32] = [0u8; 32];
    let mut prev_len = 0usize;
    let mut offset = 0usize;
    let mut ctr = 1u8;
    while offset < out.len() {
        let mut msg = Vec::with_capacity(prev_len + info.len() + 1);
        msg.extend_from_slice(&prev[..prev_len]);
        msg.extend_from_slice(info);
        msg.push(ctr);
        prev = hmac_sha256(&prk, &msg);
        prev_len = 32;
        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&prev[..take]);
        offset += take;
        ctr = ctr.wrapping_add(1);
    }
}

fn card_wots_step(card_id: &[u8; 32], leaf_idx: u16, chain: u8, step: u8, val: &[u8; 16]) -> [u8; 16] {
    let mut buf = [0u8; 62];
    buf[0..10].copy_from_slice(b"AUDR-WOTS|");
    buf[10..42].copy_from_slice(card_id);
    buf[42..44].copy_from_slice(&leaf_idx.to_le_bytes());
    buf[44] = chain;
    buf[45] = step;
    buf[46..62].copy_from_slice(val);
    let d: [u8; 32] = Sha256::digest(buf).into();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

fn card_chain_secret(seed: &[u8; 32], card_id: &[u8; 32], leaf_idx: u16, chain: u8) -> [u8; 16] {
    let mut buf = [0u8; 77];
    buf[0..10].copy_from_slice(b"AUDR-WSK||");
    buf[10..42].copy_from_slice(seed);
    buf[42..74].copy_from_slice(card_id);
    buf[74..76].copy_from_slice(&leaf_idx.to_le_bytes());
    buf[76] = chain;
    let d: [u8; 32] = Sha256::digest(buf).into();
    buf.zeroize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

fn card_hash_wots_pk(card_id: &[u8; 32], leaf_idx: u16, pk_flat: &[u8; WOTS_SIG_LEN]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"AUDR-WPK||");
    h.update(card_id);
    h.update(leaf_idx.to_le_bytes());
    h.update(pk_flat);
    h.finalize().into()
}

fn card_digest_to_wots_digits(d: &[u8; 32]) -> [u8; WOTS_CHAINS] {
    let mut digits = [0u8; WOTS_CHAINS];
    let mut csum: u16 = 0;
    for i in 0..16 {
        let lo = d[i] & 0x0f;
        let hi = d[i] >> 4;
        digits[i * 2] = lo;
        digits[i * 2 + 1] = hi;
        csum += (15 - lo as u16) + (15 - hi as u16);
    }
    digits[32] = ((csum >> 8) & 0x0f) as u8;
    digits[33] = ((csum >> 4) & 0x0f) as u8;
    digits[34] = (csum & 0x0f) as u8;
    digits
}

/// Canonical cluster `card_nonce` offset (`devnet` offsets by `1_000_000` so shared seeds never collide with Mainnet).
pub fn cluster_card_nonce_offset(cluster: &str) -> u64 {
    if cluster.trim().eq_ignore_ascii_case("devnet") {
        1_000_000
    } else {
        0
    }
}

/// Compute a Spending Card's `32 B` `recovery_root` (`525` SHA-256 calls, `< 0.05 ms`) WITHOUT building
/// the 1,024-leaf WOTS+ Merkle tree (`537,600` hashes).
pub fn derive_card_recovery_root(recovery_seed: &[u8; 32], card_id: &[u8; 32]) -> [u8; 32] {
    let mut pk_flat = [0u8; WOTS_SIG_LEN];
    for ch in 0..WOTS_CHAINS {
        let mut cur = card_chain_secret(recovery_seed, card_id, CARD_REC_LEAF_DOMAIN, ch as u8);
        for s in 0..15u8 {
            cur = card_wots_step(card_id, CARD_REC_LEAF_DOMAIN, ch as u8, s, &cur);
        }
        pk_flat[ch * WOTS_N..(ch + 1) * WOTS_N].copy_from_slice(&cur);
    }
    card_hash_wots_pk(card_id, CARD_REC_LEAF_DOMAIN, &pk_flat)
}

/// Compute the deterministic `576 B` stateless Cold-Seed Lost-Phone Recovery signature (`0x11 CardReclaim mode=0`)
/// in `< 0.05 ms` WITHOUT building the 1,024-leaf WOTS+ tree. Matches `PqSpendingCard::sign_reclaim` byte-for-byte.
pub fn sign_card_cold_reclaim_fast(
    recovery_seed: &[u8; 32],
    card_id: &[u8; 32],
    card_pda: &[u8; 32],
    reclaim_dest: &[u8; 32],
) -> [u8; CARD_RECLAIM_SIG_LEN] {
    let r_hash = sha256_slices(&[b"AUDR-REC-R16||", recovery_seed, card_id, card_pda, reclaim_dest]);
    let mut rand16 = [0u8; 16];
    rand16.copy_from_slice(&r_hash[..16]);

    let mut msg = [0u8; 94];
    msg[0..14].copy_from_slice(b"AUDR-CARD-REC|");
    msg[14..46].copy_from_slice(card_pda);
    msg[46..62].copy_from_slice(&rand16);
    msg[62..94].copy_from_slice(reclaim_dest);
    let msg_hash: [u8; 32] = Sha256::digest(msg).into();
    let digits = card_digest_to_wots_digits(&msg_hash);

    let mut sig = [0u8; CARD_RECLAIM_SIG_LEN];
    sig[0..16].copy_from_slice(&rand16);
    for ch in 0..WOTS_CHAINS {
        let mut cur = card_chain_secret(recovery_seed, card_id, CARD_REC_LEAF_DOMAIN, ch as u8);
        for s in 0..digits[ch] {
            cur = card_wots_step(card_id, CARD_REC_LEAF_DOMAIN, ch as u8, s, &cur);
        }
        sig[16 + ch * WOTS_N..16 + (ch + 1) * WOTS_N].copy_from_slice(&cur);
    }
    sig
}

/// Result of matching an on-chain `CardAccount` (`AUDRCRD1`) to a 32-byte `master_seed`.
pub struct MatchedCardAccount {
    pub effective_card_nonce: u64,
    pub display_card_nonce: u64,
    pub nonce_offset: u64,
    pub card_seed: Zeroizing<[u8; 32]>,
    pub recovery_seed: Zeroizing<[u8; 32]>,
    pub nonce_32: [u8; 32],
}

impl std::fmt::Debug for MatchedCardAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MatchedCardAccount")
            .field("effective_card_nonce", &self.effective_card_nonce)
            .field("display_card_nonce", &self.display_card_nonce)
            .field("nonce_offset", &self.nonce_offset)
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

/// Fast 4-hash ownership matcher for any on-chain `ParsedCardAccount` (`AUDRCRD1`),
/// cryptographically verified against BOTH `card_id` AND `recovery_root`.
pub fn match_card_account_to_seed(
    master_seed: &[u8; 32],
    parsed: &ParsedCardAccount,
    cluster: &str,
    max_nonce: u64,
    nonce_offsets: Option<&[u64]>,
) -> Option<MatchedCardAccount> {
    let cap = max_nonce.clamp(1, 4096);
    let default_offsets: Vec<u64> = if cluster.trim().eq_ignore_ascii_case("devnet") {
        vec![1_000_000, 0]
    } else {
        vec![0]
    };
    let offsets = nonce_offsets.unwrap_or(&default_offsets);
    let mint_key = if parsed.asset_kind == 0 { [0u8; 32] } else { parsed.mint_key };

    for &nonce_offset in offsets {
        for display_card_nonce in 0..cap {
            let effective_card_nonce = nonce_offset.saturating_add(display_card_nonce);
            let cn = effective_card_nonce.to_le_bytes();
            let card_seed = Zeroizing::new(sha256_slices(&[b"AUDR-CARD-SEED|", master_seed, &cn]));
            let recovery_seed = Zeroizing::new(sha256_slices(&[b"AUDR-CARD-RECOVER|", master_seed, &cn]));
            let nonce_32 = sha256_slices(&[b"AUDR-CARD-NONCE|", &cn]);
            let cand_id = derive_card_id(
                HostSha256,
                &card_seed,
                &recovery_seed,
                &nonce_32,
                parsed.asset_kind,
                &mint_key,
                &parsed.reclaim_dest,
                parsed.inactivity_slots,
            );
            if cand_id != parsed.card_id {
                continue;
            }
            if derive_card_recovery_root(&recovery_seed, &cand_id) != parsed.recovery_root {
                continue;
            }
            return Some(MatchedCardAccount {
                effective_card_nonce,
                display_card_nonce,
                nonce_offset,
                card_seed,
                recovery_seed,
                nonce_32,
            });
        }
    }
    None
}

/// Deterministic `DefiTicket` + `EscrowAuth` PDA candidate derived from a spent note's `nf1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefiTicketCandidate {
    pub nf1: [u8; 32],
    pub ticket_pda: [u8; 32],
    pub escrow_auth_pda: [u8; 32],
}

/// Deterministically derive a fresh 64-byte X-Wing encapsulation seed for outgoing Contact Channel recovery
/// (`channel_index = 0, 1, ...`), strictly scoped to `(program_id, cluster, epoch)` (`AUDR-CHAN-COINS*-V2|`)
/// so shared wallet seeds never reuse ChaCha20-Poly1305 `(key, nonce)` across clusters or epochs.
#[allow(clippy::too_many_arguments)]
pub fn derive_deterministic_contact_channel_coins(
    program_id: &[u8; 32],
    cluster: &str,
    epoch: u32,
    sender_seed: &[u8; 32],
    recipient_owner_pk: &[u8; 32],
    recipient_xwing_pk: &[u8; XWING_PK_LEN],
    channel_index: u32,
) -> Result<[u8; 64], &'static str> {
    let cl = cluster.trim().as_bytes();
    if cl.is_empty() || cl.len() > u16::MAX as usize {
        return Err("cluster must be a non-empty string <= 65535 bytes");
    }
    let cl_len = (cl.len() as u16).to_le_bytes();
    let ep_buf = epoch.to_le_bytes();
    let ch_buf = channel_index.to_le_bytes();
    let p0 = sha256_slices(&[
        b"AUDR-CHAN-COINS0-V2|",
        program_id,
        &cl_len,
        cl,
        &ep_buf,
        sender_seed,
        recipient_owner_pk,
        recipient_xwing_pk,
        &ch_buf,
    ]);
    let p1 = sha256_slices(&[
        b"AUDR-CHAN-COINS1-V2|",
        program_id,
        &cl_len,
        cl,
        &ep_buf,
        sender_seed,
        recipient_owner_pk,
        recipient_xwing_pk,
        &ch_buf,
    ]);
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&p0);
    out[32..].copy_from_slice(&p1);
    Ok(out)
}

/// Outgoing Contact Channel recovered purely from `(program_id, cluster, epoch, sender_seed, recipient_address)` + `AudrenLedgerState`.
pub struct RecoveredOutgoingContactChannel {
    pub channel_index: u32,
    pub channel: ContactChannel,
    pub first_contact_global_pos: u32,
    pub repeat_payments: Vec<(u32, u32, DecryptedNote)>,
    pub next_rot_epoch: u32,
}

impl std::fmt::Debug for RecoveredOutgoingContactChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveredOutgoingContactChannel")
            .field("channel_index", &self.channel_index)
            .field("first_contact_global_pos", &self.first_contact_global_pos)
            .field("repeat_payments_len", &self.repeat_payments.len())
            .field("next_rot_epoch", &self.next_rot_epoch)
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

/// Recover an outgoing seed-derived Contact Channel purely from `(program_id, cluster, epoch, sender_seed, recipient_owner_pk, recipient_xwing_pk)` + `ledger`.
#[allow(clippy::too_many_arguments)]
pub fn recover_outgoing_contact_channel(
    program_id: &[u8; 32],
    cluster: &str,
    epoch: u32,
    sender_seed: &[u8; 32],
    recipient_owner_pk: &Digest,
    recipient_xwing_pk: &[u8; XWING_PK_LEN],
    ledger: &AudrenLedgerState,
    max_channels: u32,
    gap_limit: u32,
    max_rotations: u32,
) -> Option<RecoveredOutgoingContactChannel> {
    let cap = max_channels.clamp(1, 256);
    let eff_gap = gap_limit.max(1);
    let eff_rot = max_rotations.max(1);
    let owner_bytes = digest_to_bytes(recipient_owner_pk);
    let mut latest: Option<RecoveredOutgoingContactChannel> = None;
    let mut gap = 0u32;

    for channel_index in 0..cap {
        let coins = Zeroizing::new(
            derive_deterministic_contact_channel_coins(
                program_id,
                cluster,
                epoch,
                sender_seed,
                &owner_bytes,
                recipient_xwing_pk,
                channel_index,
            )
            .ok()?,
        );
        let (_rho, _cm, probe_mail, base_ch) = send_stealth_xwing_deterministic(
            recipient_owner_pk,
            recipient_xwing_pk,
            0,
            [Kb::ZERO, Kb::ZERO],
            [0u8; INV_REF_LEN],
            *coins,
        )
        .ok()?;
        let ct_xwing = &probe_mail[..XWING_CT_LEN];
        let Some(mail_hit) = ledger.mails.iter().find(|m| &m.mail[..XWING_CT_LEN] == ct_xwing) else {
            gap += 1;
            if gap >= eff_gap {
                break;
            }
            continue;
        };
        gap = 0;
        let mut repeat_payments = Vec::new();
        let mut max_used_epoch: Option<u32> = None;
        // Scan every CONTACT_CH memo from unmutated `base_ch` (rot_epoch = 0) so out-of-order lower-epoch memos are never missed!
        for memo in &ledger.memos {
            if memo.flags != MEMO_FLAG_CONTACT_CH {
                continue;
            }
            let Some(&expected_cm) = ledger.leaves.get(memo.global_pos as usize) else {
                continue;
            };
            if let Some((rot_ep, note)) = base_ch.open_payment_any_epoch(
                CH_DIR_INIT_TO_RESP,
                &memo.view_tag,
                &memo.payload,
                eff_rot,
                Some(&expected_cm),
            ) {
                max_used_epoch = Some(max_used_epoch.map_or(rot_ep, |m| m.max(rot_ep)));
                repeat_payments.push((memo.global_pos, rot_ep, note));
            }
        }
        let mut ready_ch = base_ch;
        if let Some(max_used) = max_used_epoch {
            let target_rot = max_used.saturating_add(1);
            while ready_ch.rot_epoch < target_rot {
                ready_ch.rotate();
            }
        }
        latest = Some(RecoveredOutgoingContactChannel {
            channel_index,
            next_rot_epoch: ready_ch.rot_epoch,
            channel: ready_ch,
            first_contact_global_pos: mail_hit.global_pos,
            repeat_payments,
        });
    }
    latest
}

/// Seed-recoverable first-contact X-Wing mail sender, strictly scoped to `(program_id, cluster, epoch)`.
/// Checks BOTH `reserved_indices` (local durable reservation prior to broadcast) and `ledger.mails` to prevent
/// ChaCha20-Poly1305 `(key, nonce)` reuse.
#[allow(clippy::too_many_arguments)]
pub fn send_stealth_xwing_seed_recoverable(
    program_id: &[u8; 32],
    cluster: &str,
    epoch: u32,
    sender_seed: &[u8; 32],
    recipient_owner_pk: &Digest,
    recipient_xwing_pk: &[u8; XWING_PK_LEN],
    amount: u64,
    asset_id: [Kb; 2],
    inv_ref: [u8; INV_REF_LEN],
    ledger: &AudrenLedgerState,
    channel_index: Option<u32>,
    reserved_indices: Option<&HashSet<u32>>,
    max_channels: u32,
) -> Result<(Digest, Digest, [u8; STEALTH_XWING_MAIL_LEN], ContactChannel, u32), &'static str> {
    let owner_bytes = digest_to_bytes(recipient_owner_pk);
    let cap = max_channels.clamp(1, 256);
    let ct_on_chain = |ct: &[u8]| ledger.mails.iter().any(|m| &m.mail[..XWING_CT_LEN] == ct);

    if let Some(idx) = channel_index {
        if reserved_indices.is_some_and(|r| r.contains(&idx)) {
            return Err("outgoing contact channel_index is already reserved locally");
        }
        let coins = Zeroizing::new(derive_deterministic_contact_channel_coins(
            program_id,
            cluster,
            epoch,
            sender_seed,
            &owner_bytes,
            recipient_xwing_pk,
            idx,
        )?);
        let (rho, cm, mail, ch) = send_stealth_xwing_deterministic(
            recipient_owner_pk,
            recipient_xwing_pk,
            amount,
            asset_id,
            inv_ref,
            *coins,
        )?;
        if ct_on_chain(&mail[..XWING_CT_LEN]) {
            return Err("outgoing contact channel_index already exists on-chain");
        }
        return Ok((rho, cm, mail, ch, idx));
    }

    for idx in 0..cap {
        if reserved_indices.is_some_and(|r| r.contains(&idx)) {
            continue;
        }
        let coins = Zeroizing::new(derive_deterministic_contact_channel_coins(
            program_id,
            cluster,
            epoch,
            sender_seed,
            &owner_bytes,
            recipient_xwing_pk,
            idx,
        )?);
        let (rho, cm, mail, ch) = send_stealth_xwing_deterministic(
            recipient_owner_pk,
            recipient_xwing_pk,
            amount,
            asset_id,
            inv_ref,
            *coins,
        )?;
        if ct_on_chain(&mail[..XWING_CT_LEN]) {
            continue;
        }
        return Ok((rho, cm, mail, ch, idx));
    }
    Err("no unused outgoing contact channel_index within scan range")
}

#[cfg(test)]
mod contact_ch_self_backup_tests {
    use super::*;
    use crate::trees::{CompactMemoEntry, ParsedMaspPool, ParsedPoolConfig};
    use audren_core::{ACTIVE_SLOTS, FOREST_SUBTREES, MERKLE_DEPTH_4ARY};
    use audren_prover::RedundantForestClient;

    #[test]
    fn recovers_self_backup_and_bearer_memo_under_contact_ch_flag() {
        let bearer_seed = [0x77u8; 32];
        let (link, _, _) = AudrenWallet::create_bearer_link(bearer_seed, &[0u8; 32]);
        let (bearer_id, _rho, _hint) = AudrenWallet::open_bearer_link(&link).expect("open bearer");
        let bearer_fvk = bearer_id.export_fvk();
        let asset_id = derive_asset_id(&[0u8; 32]);
        let (rho, cm, vt, payload) = bearer_fvk
            .seal_self_backup_deterministic(250_000, asset_id, *b"CLAIM-01\0\0\0", [9u8; 12])
            .expect("seal bearer self-backup");
        assert_ne!(rho, [Kb::ZERO; 8]);
        let bearer_view = ReadOnlyViewKey::from_fvk(bearer_fvk);

        let owner = AudrenWallet::from_seed([0x55u8; 32]);
        let (_s_rho, s_cm, s_vt, s_payload) = owner
            .identity()
            .export_fvk()
            .seal_self_backup_deterministic(750_000, asset_id, *b"SPLIT-01\0\0\0", [8u8; 12])
            .expect("seal owner self-split");

        let ledger = AudrenLedgerState {
            epoch: 0,
            pool: ParsedMaspPool {
                epoch: 0,
                pool_bump: 0,
                hist_bump: 0,
                sealed_count: 0,
                is_full: false,
                next_seq: 2,
                nf_count: 0,
                digits: [0u8; MERKLE_DEPTH_4ARY],
                active_base_pos: [0u32; ACTIVE_SLOTS],
                roots: [[Kb::ZERO; 8]; FOREST_SUBTREES],
            },
            config: ParsedPoolConfig {
                epoch: 0,
                cfg_bump: 0,
                paused: 0,
                timelock_delay_slots: 0,
                timelock_eta_slot: 0,
                authority: [0u8; 32],
                guardian: [0u8; 32],
                pending_authority: [0u8; 32],
                pending_action_hash: [0u8; 32],
                active_memo_page: 0,
                active_ct_page: 0,
                min_ckpt_interval_slots: 0,
            },
            forest: RedundantForestClient::new(),
            leaves: vec![cm, s_cm],
            memos: vec![
                CompactMemoEntry {
                    global_pos: 0,
                    flags: MEMO_FLAG_CONTACT_CH,
                    view_tag: vt,
                    payload,
                },
                CompactMemoEntry {
                    global_pos: 1,
                    flags: MEMO_FLAG_CONTACT_CH,
                    view_tag: s_vt,
                    payload: s_payload,
                },
            ],
            mails: vec![],
            imt_shards: HashMap::new(),
        };
        let (bearer_notes, _) = bearer_view.scan_credits(&ledger, 8);
        assert_eq!(bearer_notes.len(), 1);
        assert_eq!(bearer_notes[0].amount, 250_000);
        assert_eq!(bearer_notes[0].global_pos, 0);

        let (owner_notes, _) = owner.recover_all_from_gma(&ledger, None, 8);
        assert_eq!(owner_notes.len(), 1);
        assert_eq!(owner_notes[0].amount, 750_000);
        assert_eq!(owner_notes[0].global_pos, 1);
    }

    #[test]
    fn fast_card_discovery_reclaim_defi_tickets_and_outgoing_channels_work_end_to_end() {
        use crate::trees::CiphertextMailEntry;
        use audren_core::KEM_MODE_XWING;
        use audren_prover::{compute_card_config_hash, verify_card_reclaim_sig};

        let seed = [0x91u8; 32];
        let alice = AudrenWallet::from_seed(seed);
        let bob = AudrenWallet::from_seed([0x92u8; 32]);
        let pid = [0x11u8; 32];
        let mint = [0x22u8; 32];
        let reclaim = [0x33u8; 32];
        let inactivity = 864_000u64;

        // 1. Fast card recovery root, cold reclaim parity, and 4-hash matcher
        let full_card = alice.derive_spending_card(2, 1, &mint, &reclaim, inactivity, 0);
        assert_eq!(
            derive_card_recovery_root(&full_card.recovery_seed, &full_card.card_id),
            full_card.recovery_root
        );
        let cfg_hash = compute_card_config_hash(
            HostSha256,
            1,
            &mint,
            &full_card.root,
            &full_card.recovery_root,
            &reclaim,
            inactivity,
        );
        let (card_pda_addr, bump) =
            crate::pda::card_pda(&Address::new_from_array(pid), &full_card.card_id, &cfg_hash);
        let fast_sig = sign_card_cold_reclaim_fast(
            &full_card.recovery_seed,
            &full_card.card_id,
            card_pda_addr.as_array(),
            &reclaim,
        );
        let full_sig = full_card.sign_reclaim(HostSha256, card_pda_addr.as_array(), &reclaim);
        assert_eq!(fast_sig, full_sig);
        verify_card_reclaim_sig(
            HostSha256,
            &full_card.card_id,
            card_pda_addr.as_array(),
            &full_card.recovery_root,
            &reclaim,
            &fast_sig,
        )
        .expect("fast cold reclaim sig must verify");

        let parsed = ParsedCardAccount {
            card_id: full_card.card_id,
            wots_root: full_card.root,
            asset_kind: 1,
            decimals: 6,
            card_bump: bump,
            next_tap: 7,
            mint_key: mint,
            tok_prog_key: [0x44u8; 32],
            recovery_root: full_card.recovery_root,
            reclaim_dest: reclaim,
            inactivity_slots: inactivity,
            reclaim_after_slot: 999_000,
            card_ata_key: [0x55u8; 32],
            config_hash: cfg_hash,
        };
        let matched = alice
            .match_card_account(&parsed, "mainnet-beta", 16, None)
            .expect("must match own card");
        assert_eq!(matched.display_card_nonce, 2);
        assert_eq!(matched.effective_card_nonce, 2);
        assert!(bob.match_card_account(&parsed, "mainnet-beta", 16, None).is_none());

        // 2. Seed-recoverable Claim Link fast scan + Outgoing Contact Channel recovery + DeFi ticket candidates
        let asset_id = derive_asset_id(&mint);
        let (link0, link0_seed, _, _) =
            alice.create_sender_bearer_link(&pid, "mainnet-beta", 0, 0, &mint);
        let (bearer_id, _) = derive_bearer_note_keys(&link0_seed);
        let (_b_rho, b_cm, b_vt, b_payload) = bearer_id
            .export_fvk()
            .seal_self_backup_deterministic(2_500_000, asset_id, [0u8; 11], [7u8; 12])
            .expect("seal bearer");

        let mut ledger = AudrenLedgerState {
            epoch: 0,
            pool: ParsedMaspPool {
                epoch: 0,
                pool_bump: 0,
                hist_bump: 0,
                sealed_count: 0,
                is_full: false,
                next_seq: 0,
                nf_count: 0,
                digits: [0u8; MERKLE_DEPTH_4ARY],
                active_base_pos: [0u32; ACTIVE_SLOTS],
                roots: [[Kb::ZERO; 8]; FOREST_SUBTREES],
            },
            config: ParsedPoolConfig {
                epoch: 0,
                cfg_bump: 0,
                paused: 0,
                timelock_delay_slots: 0,
                timelock_eta_slot: 0,
                authority: [0u8; 32],
                guardian: [0u8; 32],
                pending_authority: [0u8; 32],
                pending_action_hash: [0u8; 32],
                active_memo_page: 0,
                active_ct_page: 0,
                min_ckpt_interval_slots: 0,
            },
            forest: RedundantForestClient::new(),
            leaves: vec![],
            memos: vec![],
            mails: vec![],
            imt_shards: HashMap::new(),
        };

        let (_m_rho, m_cm, mail1166, mut ch_out, ch_idx) = alice
            .send_stealth_xwing_seed_recoverable(
                &pid,
                "mainnet-beta",
                0,
                &bob.owner_pk(),
                &bob.public_address().xwing_pk,
                1_000_000,
                asset_id,
                *b"INV-001\0\0\0\0",
                &ledger,
                None,
                None,
                16,
            )
            .expect("seed-recoverable first contact");
        assert_eq!(ch_idx, 0);
        // Cross-cluster isolation: devnet MUST derive distinct X-Wing ciphertext!
        let (_, _, dev_mail, _, _) = alice
            .send_stealth_xwing_seed_recoverable(
                &pid,
                "devnet",
                0,
                &bob.owner_pk(),
                &bob.public_address().xwing_pk,
                1_000_000,
                asset_id,
                *b"INV-001\0\0\0\0",
                &ledger,
                None,
                None,
                16,
            )
            .expect("devnet first contact");
        assert_ne!(&mail1166[..XWING_CT_LEN], &dev_mail[..XWING_CT_LEN]);

        let (_r0_rho, r0_cm, r0_vt, r0_memo) = ch_out
            .seal_payment_deterministic(CH_DIR_INIT_TO_RESP, [1u8; 12], 2_000_000, asset_id, [0u8; 11])
            .expect("rep0");
        ch_out.rotate();
        let (_r1_rho, r1_cm, r1_vt, r1_memo) = ch_out
            .seal_payment_deterministic(CH_DIR_INIT_TO_RESP, [2u8; 12], 3_000_000, asset_id, [0u8; 11])
            .expect("rep1");

        // Place r1 (rot_epoch=1) BEFORE r0 (rot_epoch=0) to prove out-of-order lower-epoch memos are recovered!
        ledger.leaves = vec![b_cm, m_cm, r1_cm, r0_cm];
        ledger.pool.next_seq = 4;
        ledger.memos = vec![
            CompactMemoEntry { global_pos: 0, flags: MEMO_FLAG_CONTACT_CH, view_tag: b_vt, payload: b_payload },
            CompactMemoEntry { global_pos: 2, flags: MEMO_FLAG_CONTACT_CH, view_tag: r1_vt, payload: r1_memo },
            CompactMemoEntry { global_pos: 3, flags: MEMO_FLAG_CONTACT_CH, view_tag: r0_vt, payload: r0_memo },
        ];
        ledger.mails = vec![CiphertextMailEntry {
            global_pos: 1,
            kem_mode: KEM_MODE_XWING,
            view_tag: [mail1166[1120], mail1166[1121], mail1166[1122]],
            mail: mail1166,
        }];

        let scan = alice.scan_sender_bearer_links(&ledger, &pid, "mainnet-beta", None, 0, 32, 4);
        assert_eq!(scan.links.len(), 1);
        assert_eq!(scan.links[0].link, link0);
        assert_eq!(scan.next_unused_index, 1);

        let rec_ch = alice
            .recover_outgoing_contact_channel(
                &pid,
                "mainnet-beta",
                0,
                &bob.owner_pk(),
                &bob.public_address().xwing_pk,
                &ledger,
                16,
                4,
                32,
            )
            .expect("recover outgoing channel");
        assert_eq!(rec_ch.channel_index, 0);
        assert_eq!(rec_ch.first_contact_global_pos, 1);
        assert_eq!(rec_ch.repeat_payments.len(), 2);
        assert_eq!(rec_ch.next_rot_epoch, 2);
        // Different cluster MUST NOT match mainnet channel
        assert!(alice
            .recover_outgoing_contact_channel(
                &pid,
                "devnet",
                0,
                &bob.owner_pk(),
                &bob.public_address().xwing_pk,
                &ledger,
                16,
                4,
                32,
            )
            .is_none());

        // Pinning already-used channel_index=0 MUST fail closed
        assert!(alice
            .send_stealth_xwing_seed_recoverable(
                &pid,
                "mainnet-beta",
                0,
                &bob.owner_pk(),
                &bob.public_address().xwing_pk,
                999,
                asset_id,
                [0u8; 11],
                &ledger,
                Some(0),
                None,
                16,
            )
            .is_err());

        // Locally reserved in-flight index=1 MUST fail closed when pinned, and skip cleanly to 2 when auto-selected!
        let reserved = HashSet::from([1u32]);
        assert!(alice
            .send_stealth_xwing_seed_recoverable(
                &pid,
                "mainnet-beta",
                0,
                &bob.owner_pk(),
                &bob.public_address().xwing_pk,
                999,
                asset_id,
                [0u8; 11],
                &ledger,
                Some(1),
                Some(&reserved),
                16,
            )
            .is_err());
        let (_, _, _, _, next_idx) = alice
            .send_stealth_xwing_seed_recoverable(
                &pid,
                "mainnet-beta",
                0,
                &bob.owner_pk(),
                &bob.public_address().xwing_pk,
                999,
                asset_id,
                [0u8; 11],
                &ledger,
                None,
                Some(&reserved),
                16,
            )
            .expect("auto-skip reserved index");
        assert_eq!(next_idx, 2);

        // DeFi ticket candidate derivation from recovered notes
        let nf_sample = [0xAAu8; 32];
        let dummy_note = RecoveredNote {
            global_pos: 0,
            rho: [Kb::ZERO; 8],
            amount: 100,
            asset_id,
            cm: b_cm,
            inv_ref: [0u8; 11],
            ephem_spend_sk: None,
            ephem_nk: None,
            nullifier: Some(nf_sample),
            source: NoteRecoverySource::SelfDeposit,
        };
        let spent = HashSet::from([nf_sample]);
        let cands = AudrenWallet::derive_defi_ticket_candidates(&pid, 0, &[dummy_note], Some(&spent));
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].nf1, nf_sample);
    }
}
