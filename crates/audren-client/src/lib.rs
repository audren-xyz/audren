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
    INV_REF_LEN, MEMO_FLAG_CONTACT_CH, MEMO_FLAG_DEFI_DST, MEMO_FLAG_DEFI_REFUND,
    MEMO_FLAG_DEPOSIT_SB, MEMO_FLAG_SPEND_CHG_SB, SELF_BACKUP_LEN, VIEW_TAG_LEN,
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
use zeroize::{Zeroize, Zeroizing};

use crate::trees::AudrenLedgerState;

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
        for off in 0..cap {
            let link_index = start_index.saturating_add(off);
            let bearer_seed = self.derive_sender_bearer_seed(program_id, cluster, ledger.epoch, link_index);
            let id_seed = sha256_slices(&[b"AUDR-BEARER-ID|", &bearer_seed]);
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
}
