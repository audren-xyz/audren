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

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::ops::{Deref, RangeInclusive};
use std::sync::Mutex;

use audren_core::{
    CARD_PROOF_LEN, CARD_RECLAIM_SIG_LEN, DEFAULT_PROGRAM_ID, INV_REF_LEN, MEMO_FLAG_CONTACT_CH, MEMO_FLAG_DEFI_DST,
    MEMO_FLAG_DEFI_REFUND, MEMO_FLAG_DEPOSIT_SB, MEMO_FLAG_SPEND_CHG_SB, SELF_BACKUP_LEN,
    STEALTH_XWING_MAIL_LEN, VIEW_TAG_LEN, WOTS_CHAINS, WOTS_N, WOTS_SIG_LEN, XWING_CT_LEN,
    XWING_PK_LEN,
};
use audren_prover::{
    address::{
        decode_bearer_link, decode_fvk, decode_ivk, encode_bearer_link, encode_compact_address,
        encode_full_address, encode_fvk, encode_ivk,
    },
    compute_card_config_hash, ct_eq_3, derive_asset_id, derive_bearer_note_keys, derive_card_id,
    digest_to_bytes, hash_nullifier_checked, sha256_slices, AudrenIdentity, AudrenPublicAddress,
    ContactChannel, Digest, EphemeralDefiBundle, FullViewingKey, HostSha256, IncomingViewingKey,
    Kb, PqSpendingCard, Sha256Backend, XWingScanner, CH_DIR_INIT_TO_RESP,
};
pub use audren_prover::{DOM_CARD_SWAP_RAND16, DOM_CARD_TAP_RAND16};
pub use audren_stark_core::wallet::card_pq::compute_card_swap_reshield_dst;
use audren_stark_core::wallet::pq_wallet::{send_stealth_xwing_deterministic, DecryptedNote};
use sha2::{Digest as Sha2Digest, Sha256};
use solana_address::Address;
use zeroize::{Zeroize, Zeroizing};

use crate::disclosure::canonical_cluster_name;
use crate::trees::{
    AudrenLedgerState, CiphertextMailEntry, CompactMemoEntry, ParsedCardAccount, ParsedDefiTicket,
};

/// Last rotation epoch of a channel a recipient's scan looks at, unless it is given a larger
/// [`ChannelScanLimits::max_rotations`]. A sender whose channel is past it makes a new first contact.
pub const MAX_CHANNEL_ROTATIONS: u32 = 1_024;

/// How many rotation epochs past the last payment it found a recipient's scan looks by default, here
/// and in the TypeScript SDK. A sender must not skip more than that on a channel.
pub const DEFAULT_CHANNEL_ROTATION_GAP: u32 = 64;

/// Most Contact Channel trials one ledger scan runs unless the caller allows more
/// ([`ChannelScanLimits::max_trials`]).
pub const DEFAULT_MAX_CHANNEL_TRIALS: u64 = 1 << 23;

/// How far a ledger scan searches for repeat payments on Contact Channels.
///
/// Anyone who knows a wallet's address can open channels to it, and a memo does not say which
/// channel it belongs to, so every channel has to be tried against every memo. The scan therefore
/// runs in a fixed order and stops at a budget, and [`ScannedChannels::complete`] says when it did:
///
/// - One step tries one rotation epoch of one channel against every repeat memo that is still
///   unopened, and costs one trial per memo. No `(channel, epoch, memo)` is tried twice.
/// - The channel with the fewest epochs tried since its last payment goes next; among equals, the
///   one that has waited longest. A sender uses epochs `0, 1, 2, …` in turn, so those payments are
///   found first, after a single pass over the channels nobody ever paid on again.
/// - A channel is finished after `max_rotations` empty epochs following its last payment
///   (`max_rotations + 1` when it has none), and after epoch [`MAX_CHANNEL_ROTATIONS`] at the latest
///   (or `max_rotations`, when that is larger);
///   [`ScannedChannels::channels_at_rotation_limit`] counts the channels cut short by that.
/// - A step that would exceed `max_trials` is not started and ends the scan.
///
/// A plain `u32` converts into limits with that rotation depth and the default budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelScanLimits {
    /// Unused epochs in a row after which a channel is taken to have no further payment. A payment
    /// made after a longer run of unused epochs is not found, also when the scan is `complete`.
    pub max_rotations: u32,
    pub max_trials: u64,
}

impl From<u32> for ChannelScanLimits {
    fn from(max_rotations: u32) -> Self {
        Self { max_rotations, max_trials: DEFAULT_MAX_CHANNEL_TRIALS }
    }
}

/// The Contact Channels a scan opened (it dereferences to the slice of them), each rotated to the
/// highest epoch it was paid on, and whether each was searched to its full depth.
pub struct ScannedChannels {
    channels: Vec<ContactChannel>,
    /// `false`: the trial budget ran out, so repeat payments may be missing from the scanned notes.
    /// They are safe on chain. Scan again with [`ChannelScanLimits::max_trials`] of at least
    /// `trials_needed`, and do not present the balance as final before that. `true` covers the search
    /// as asked for, see [`ChannelScanLimits::max_rotations`].
    pub complete: bool,
    /// Trials the whole search takes as far as this scan could tell. Payments found later can
    /// extend it.
    pub trials_needed: u64,
    /// Channels paid on so close to epoch [`MAX_CHANNEL_ROTATIONS`] that this scan could not look
    /// `max_rotations` epochs past the last payment. `complete` does not cover them: if a payment from
    /// such a sender is missing, it is safe on chain, and the sender should make a new first contact.
    pub channels_at_rotation_limit: u32,
}

impl Deref for ScannedChannels {
    type Target = [ContactChannel];

    fn deref(&self) -> &Self::Target {
        &self.channels
    }
}

impl IntoIterator for ScannedChannels {
    type Item = ContactChannel;
    type IntoIter = std::vec::IntoIter<ContactChannel>;

    fn into_iter(self) -> Self::IntoIter {
        self.channels.into_iter()
    }
}

/// An 11-byte `inv_ref` as text to show (empty when all zero). The payer chose the bytes, so control,
/// zero-width and text-direction characters are left out. Two different references can therefore read
/// the same: compare the bytes, not this text, to tell which invoice was paid.
pub fn inv_ref_text(inv_ref: &[u8]) -> String {
    let end = inv_ref.iter().rposition(|&b| b != 0).map_or(0, |last| last + 1);
    String::from_utf8_lossy(&inv_ref[..end])
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
        })
        .collect()
}

/// Unspent shielded note recovered purely from Solana `getMultipleAccounts` (`gMA`) pages.
#[derive(Clone)]
pub struct RecoveredNote {
    pub global_pos: u32,
    pub amount: u64,
    /// 62-bit token id. A second mint with the same id can be made on purpose, so name the token
    /// from the pool's own vault ([`crate::trees::ParsedAssetVault::holds_mint`]), not from a list
    /// of ids alone.
    pub asset_id: [Kb; 2],
    pub rho: Digest,
    pub cm: Digest,
    /// Optional 88-bit encrypted invoice reference (from SelfBackup, X-Wing mail, or Contact Channel).
    /// Bytes the payer chose; show them with [`inv_ref_text`].
    pub inv_ref: [u8; INV_REF_LEN],
    /// Populated by BOTH `AudrenWallet` and watch-only `ReadOnlyViewKey` (`FullViewingKey`) using `nk`!
    pub nullifier: Option<[u8; 32]>,
    /// Populated for unlinkable Ephemeral DeFi output/refund notes when recovered with cold `spend_sk`.
    pub ephem_spend_sk: Option<Digest>,
    /// Populated for unlinkable Ephemeral DeFi output/refund notes (available to BOTH cold wallet and watch-only FVK!).
    pub ephem_nk: Option<Digest>,
    pub source: NoteRecoverySource,
    /// `true` when the decrypted opening `(owner, rho, amount, asset)` was re-hashed and equals
    /// the authenticated on-chain leaf commitment at `global_pos`.
    ///
    /// `false` only for Ephemeral DeFi notes seen through a watch-only `FullViewingKey`: the
    /// note owner key needs the cold `spend_sk`, so a viewing key can match them only on a
    /// 24-bit view tag plus an unauthenticated XOR mask. Any pool user can publish a DeFi memo
    /// that replays another wallet's `(defi_nonce, view_tag)`, so such a note's existence and
    /// amount are a hint, never a balance.
    pub commitment_authenticated: bool,
}

impl std::fmt::Debug for RecoveredNote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveredNote")
            .field("global_pos", &self.global_pos)
            .field("amount", &self.amount)
            .field("asset_id", &self.asset_id)
            .field("cm", &hex_short(&digest_to_bytes(&self.cm)))
            .field("source", &self.source)
            .field("commitment_authenticated", &self.commitment_authenticated)
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoteRecoverySource {
    SelfDeposit,
    SelfChange,
    XWingStealth,
    /// A payment on a channel one sender opened. Sender and recipient hold the same channel key, so
    /// either of them can have made the entry: it does not prove who paid.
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
///
/// A viewing key does not prove its own `nk`: `owner_pk = H_PK(spend_sk, nk)` can only be checked
/// with the cold `spend_sk`. Whoever wrote the key can put any `nk` in it, and every spent note then
/// looks unspent. Incoming payments and amounts stay verified against the chain; see
/// [`WatchOnlyScan::spent_status_proven`] for the rest.
pub struct ReadOnlyViewKey {
    fvk: FullViewingKey,
    /// The key was derived from its wallet's seed in this process.
    nk_proven: bool,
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
        Self { fvk, nk_proven: false }
    }

    pub fn from_bech32(encoded: &str) -> Result<Self, &'static str> {
        let raw = decode_fvk(encoded).ok_or("invalid audfvk1 Bech32m key")?;
        Ok(Self::from_fvk(FullViewingKey::from_bytes(&raw)?))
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

    /// Scan `AudrenLedgerState` for every credit visible to this viewing key (X-Wing mails,
    /// rotated Contact Channels, SelfBackups, and Ephemeral DeFi outputs/refunds), spent or not,
    /// with nullifiers computed from `nk`.
    ///
    /// Every returned note except Ephemeral DeFi ones has `commitment_authenticated == true`:
    /// its opening was re-hashed against the authenticated leaf at its position. Ephemeral DeFi
    /// notes are returned with `commitment_authenticated == false` (see [`RecoveredNote`]); use
    /// [`Self::scan_unspent_from_gma`] for balances.
    ///
    /// `limits` is a rotation depth or [`ChannelScanLimits`]. When the returned
    /// [`ScannedChannels::complete`] is `false`, repeat payments may be missing.
    pub fn scan_credits(
        &self,
        ledger: &AudrenLedgerState,
        limits: impl Into<ChannelScanLimits>,
    ) -> (Vec<RecoveredNote>, ScannedChannels) {
        let mut out = Vec::new();
        let mut seen_pos = HashSet::new();
        let scanner = self.fvk.ivk.build_xwing_scanner();

        let (channels, probes) = scan_authenticated_mails(&scanner, ledger, |pos, note| {
            if seen_pos.insert(pos) {
                let nf = self.fvk.compute_nullifier_bytes(&note.rho, pos).ok();
                out.push(recovered_note(pos, note, nf, NoteRecoverySource::XWingStealth, true));
            }
        });

        let mut defi_hints = Vec::new();
        let mut channel_memos = Vec::new();
        for memo in &ledger.memos {
            let Some(&leaf_cm) = ledger.leaves.get(memo.global_pos as usize) else {
                continue;
            };
            match memo.flags {
                MEMO_FLAG_DEPOSIT_SB | MEMO_FLAG_SPEND_CHG_SB => {
                    if let Some(note) =
                        self.fvk.open_self_backup(&memo.view_tag, &memo.payload, Some(&leaf_cm))
                    {
                        if seen_pos.insert(memo.global_pos) {
                            let nf = self.fvk.compute_nullifier_bytes(&note.rho, memo.global_pos).ok();
                            let source = if memo.flags == MEMO_FLAG_DEPOSIT_SB {
                                NoteRecoverySource::SelfDeposit
                            } else {
                                NoteRecoverySource::SelfChange
                            };
                            out.push(recovered_note(memo.global_pos, &note, nf, source, true));
                        }
                    }
                }
                MEMO_FLAG_CONTACT_CH => {
                    // `bob_ch55` on `0x04 SpendMasp` / `0x14 FinishResumableSpend` writes flag
                    // `MEMO_FLAG_CONTACT_CH` for both repeat ContactChannel payments and zero-KEM
                    // SelfBackup memos (bearer claim links & self-splits).
                    if let Some(note) =
                        self.fvk.open_self_backup(&memo.view_tag, &memo.payload, Some(&leaf_cm))
                    {
                        if seen_pos.insert(memo.global_pos) {
                            let nf = self.fvk.compute_nullifier_bytes(&note.rho, memo.global_pos).ok();
                            out.push(recovered_note(
                                memo.global_pos,
                                &note,
                                nf,
                                NoteRecoverySource::SelfChange,
                                true,
                            ));
                        }
                        continue;
                    }
                    channel_memos.push((memo, leaf_cm));
                }
                MEMO_FLAG_DEFI_DST | MEMO_FLAG_DEFI_REFUND => {
                    let is_refund = memo.flags == MEMO_FLAG_DEFI_REFUND;
                    let Some(note) = self.fvk.open_defi_dyn_memo_watch_only(
                        is_refund,
                        &memo.view_tag,
                        &memo.payload,
                        leaf_cm,
                    ) else {
                        continue;
                    };
                    let Some(ephem_nk) = note.ephem_nk else {
                        continue;
                    };
                    let Ok(nf) = hash_nullifier_checked(&ephem_nk, &note.rho, memo.global_pos) else {
                        continue;
                    };
                    let source = if is_refund {
                        NoteRecoverySource::DefiRefund
                    } else {
                        NoteRecoverySource::DefiOutput
                    };
                    defi_hints.push(recovered_note(
                        memo.global_pos,
                        &note,
                        Some(digest_to_bytes(&nf)),
                        source,
                        false,
                    ));
                }
                _ => {}
            }
        }
        let search = scan_channel_memos(probes, channel_memos, limits.into(), MAX_CHANNEL_ROTATIONS, |pos, rot_epoch, note| {
            if seen_pos.insert(pos) {
                let nf = self.fvk.compute_nullifier_bytes(&note.rho, pos).ok();
                out.push(recovered_note(pos, &note, nf, NoteRecoverySource::ContactChannel { rot_epoch }, true));
            }
        });
        // An unauthenticated hint never displaces or duplicates an authenticated note.
        for hint in defi_hints {
            if seen_pos.insert(hint.global_pos) {
                out.push(hint);
            }
        }
        out.sort_by_key(|n| n.global_pos);
        (out, search.of(channels))
    }

    /// Watch-only balance scan against an authenticated spent-nullifier set (the list returned
    /// by [`AudrenLedgerState::reconstruct_imt_from_nf_pages`]).
    ///
    /// `notes` holds only commitment-authenticated unspent notes. It is a verified balance only
    /// when `spent_status_proven` is `true`; for a key somebody presented, "unspent" is that
    /// person's claim, and current holdings need a Mode 3 proof ([`disclosure`]).
    /// Ephemeral DeFi notes, which a viewing key cannot authenticate, are reported separately in
    /// `unauthenticated_defi_notes` and are never part of `notes`.
    pub fn scan_unspent_from_gma(
        &self,
        ledger: &AudrenLedgerState,
        spent_nullifiers: &HashSet<[u8; 32]>,
        limits: impl Into<ChannelScanLimits>,
    ) -> WatchOnlyScan {
        let (all, channels) = self.scan_credits(ledger, limits);
        let (notes, unauthenticated_defi_notes) = all
            .into_iter()
            .filter(|n| n.nullifier.is_some_and(|nf| !spent_nullifiers.contains(&nf)))
            .partition(|n| n.commitment_authenticated);
        WatchOnlyScan { notes, unauthenticated_defi_notes, channels, spent_status_proven: self.nk_proven }
    }
}

/// Result of [`ReadOnlyViewKey::scan_unspent_from_gma`].
pub struct WatchOnlyScan {
    /// Unspent notes whose opening reproduces the authenticated on-chain leaf commitment.
    pub notes: Vec<RecoveredNote>,
    /// Unspent Ephemeral DeFi notes matched on view tag + mask only
    /// (`commitment_authenticated == false`): existence and amount are unverified hints.
    pub unauthenticated_defi_notes: Vec<RecoveredNote>,
    pub channels: ScannedChannels,
    /// `true` only when the viewing key came from [`AudrenWallet::read_only_view_key`], i.e. from
    /// the seed itself. `false` for every key read from bytes or text: its `nk` decides which notes
    /// count as spent and nothing on chain or in the key can confirm it, so whoever wrote the key can
    /// show spent notes in `notes` and `unauthenticated_defi_notes`. Received payments are still
    /// verified; do not grant credit or access on the unspent sum.
    pub spent_status_proven: bool,
}

impl std::fmt::Debug for WatchOnlyScan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchOnlyScan")
            .field("notes", &self.notes.len())
            .field("unauthenticated_defi_notes", &self.unauthenticated_defi_notes.len())
            .field("channels", &self.channels.len())
            .field("channels_complete", &self.channels.complete)
            .field("spent_status_proven", &self.spent_status_proven)
            .finish()
    }
}

fn recovered_note(
    global_pos: u32,
    note: &DecryptedNote,
    nullifier: Option<[u8; 32]>,
    source: NoteRecoverySource,
    commitment_authenticated: bool,
) -> RecoveredNote {
    RecoveredNote {
        global_pos,
        amount: note.amount,
        asset_id: note.asset_id,
        rho: note.rho,
        cm: note.cm,
        inv_ref: note.inv_ref,
        nullifier,
        ephem_spend_sk: note.ephem_spend_sk,
        ephem_nk: note.ephem_nk,
        source,
        commitment_authenticated,
    }
}

/// Decrypt every X-Wing mail addressed to `scanner`, reporting a note only when a leaf exists at
/// the mail's position and the decrypted opening reproduces that authenticated commitment.
/// Returns one Contact Channel per distinct KEM ciphertext, and a second copy of each for
/// [`scan_channel_memos`] to rotate.
fn scan_authenticated_mails(
    scanner: &XWingScanner,
    ledger: &AudrenLedgerState,
    mut on_note: impl FnMut(u32, &DecryptedNote),
) -> (Vec<ContactChannel>, Vec<ContactChannel>) {
    let mut channels = Vec::new();
    let mut probes = Vec::new();
    let mut seen_ct: HashSet<[u8; 32]> = HashSet::new();
    for entry in &ledger.mails {
        let Some(leaf_cm) = ledger.leaves.get(entry.global_pos as usize) else {
            continue;
        };
        let Some((note, ch)) = scanner.scan_mail(&entry.mail, Some(leaf_cm)) else {
            continue;
        };
        if seen_ct.insert(sha256_slices(&[&entry.mail[..XWING_CT_LEN]])) {
            if let Some((_, probe)) = scanner.scan_mail(&entry.mail, Some(leaf_cm)) {
                channels.push(ch);
                probes.push(probe);
            }
        }
        on_note(entry.global_pos, &note);
    }
    (channels, probes)
}

/// Every Contact Channel memo of the ledger with the leaf at its position.
fn channel_memos(ledger: &AudrenLedgerState) -> impl Iterator<Item = (&CompactMemoEntry, Digest)> {
    ledger
        .memos
        .iter()
        .filter(|memo| memo.flags == MEMO_FLAG_CONTACT_CH)
        .filter_map(|memo| Some((memo, *ledger.leaves.get(memo.global_pos as usize)?)))
}

/// How far a search got; the fields are those of [`ScannedChannels`].
struct ChannelSearch {
    complete: bool,
    trials_needed: u64,
    channels_at_rotation_limit: u32,
    /// Per channel the highest epoch it was paid on.
    paid_epochs: Vec<u32>,
}

impl ChannelSearch {
    fn of(self, mut channels: Vec<ContactChannel>) -> ScannedChannels {
        let Self { complete, trials_needed, channels_at_rotation_limit, paid_epochs } = self;
        for (channel, paid) in channels.iter_mut().zip(paid_epochs) {
            while channel.rot_epoch < paid {
                channel.rotate();
            }
        }
        ScannedChannels { channels, complete, trials_needed, channels_at_rotation_limit }
    }
}

/// Find the repeat payments of the channels `probes` among `memos` (each with the leaf at its
/// position), in the order and within the budget [`ChannelScanLimits`] describes, up to `last_epoch`.
fn scan_channel_memos(
    mut probes: Vec<ContactChannel>,
    mut memos: Vec<(&CompactMemoEntry, Digest)>,
    limits: ChannelScanLimits,
    last_epoch: u32,
    mut on_note: impl FnMut(u32, u32, DecryptedNote),
) -> ChannelSearch {
    let max_rot = limits.max_rotations;
    let last_epoch = last_epoch.max(max_rot);
    // Epochs a channel may stay empty before it is finished.
    let mut patience = vec![max_rot.saturating_add(1); probes.len()];
    let mut paid_epochs = vec![0; probes.len()];
    // `(empty epochs since the last payment, turn, channel)`, smallest first.
    let mut queue: BinaryHeap<Reverse<(u32, u64, usize)>> =
        (0..probes.len()).map(|i| Reverse((0, i as u64, i))).collect();
    let mut turn = probes.len() as u64;
    let mut trials = 0u64;

    while let Some(&Reverse((empty, _, i))) = queue.peek() {
        let step = memos.len() as u64;
        if step == 0 || trials.saturating_add(step) > limits.max_trials {
            break;
        }
        queue.pop();
        trials += step;
        let probe = &mut probes[i];
        memos.retain(|(memo, leaf_cm)| {
            match probe.open_payment(CH_DIR_INIT_TO_RESP, &memo.view_tag, &memo.payload, Some(leaf_cm)) {
                Some(note) => {
                    on_note(memo.global_pos, probe.rot_epoch, note);
                    false
                }
                None => true,
            }
        });
        let mut empty = empty + 1;
        if (memos.len() as u64) < step {
            empty = 0;
            patience[i] = max_rot.min(last_epoch - probe.rot_epoch);
            paid_epochs[i] = probe.rot_epoch;
        }
        if empty < patience[i] {
            probe.rotate();
            queue.push(Reverse((empty, turn, i)));
            turn += 1;
        }
    }

    let left = if memos.is_empty() {
        0
    } else {
        queue.iter().map(|&Reverse((empty, _, i))| u64::from(patience[i] - empty)).sum::<u64>()
    };
    ChannelSearch {
        complete: left == 0,
        trials_needed: trials.saturating_add(left.saturating_mul(memos.len() as u64)),
        channels_at_rotation_limit: patience.iter().filter(|epochs| **epochs < max_rot).count() as u32,
        paid_epochs,
    }
}

/// Merchant-Only `IncomingViewingKey` (`audivk1...`) — scans incoming X-Wing & Contact Channel payments
/// (including 88-bit encrypted `inv_ref`!) with ZERO `spend_sk`, ZERO `nk`, and ZERO self-change visibility.
///
/// A payment is only reported when a leaf exists at its position in the authenticated ledger and
/// its decrypted opening reproduces that leaf commitment. Returned notes carry no nullifier, so
/// this scan cannot tell spent from unspent. A key that decodes and finds payments says nothing about
/// whose key it is: compare `ivk.owner_pk` (and `ivk.xwing_pk`) with the address you expect.
///
/// `limits` is a rotation depth or [`ChannelScanLimits`]. When the returned
/// [`ScannedChannels::complete`] is `false`, repeat payments may be missing.
pub fn scan_incoming_with_ivk(
    ivk: &IncomingViewingKey,
    ledger: &AudrenLedgerState,
    limits: impl Into<ChannelScanLimits>,
) -> (Vec<RecoveredNote>, ScannedChannels) {
    let mut out = Vec::new();
    let mut seen_pos = HashSet::new();
    let scanner = ivk.build_xwing_scanner();

    let (channels, probes) = scan_authenticated_mails(&scanner, ledger, |pos, note| {
        if seen_pos.insert(pos) {
            out.push(recovered_note(pos, note, None, NoteRecoverySource::XWingStealth, true));
        }
    });
    let memos = channel_memos(ledger).collect();
    let search = scan_channel_memos(probes, memos, limits.into(), MAX_CHANNEL_ROTATIONS, |pos, rot_epoch, note| {
        if seen_pos.insert(pos) {
            out.push(recovered_note(pos, &note, None, NoteRecoverySource::ContactChannel { rot_epoch }, true));
        }
    });
    out.sort_by_key(|n| n.global_pos);
    (out, search.of(channels))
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
///
/// `cluster` is hashed byte-for-byte after trimming surrounding whitespace: callers must always
/// pass the same spelling (e.g. `"mainnet-beta"`) or previously created links stop being
/// discoverable. Fails when the trimmed label is empty or longer than 65,535 bytes.
pub fn derive_sender_bearer_seed(
    master_seed: &[u8; 32],
    program_id: &[u8; 32],
    cluster: &str,
    epoch: u32,
    link_index: u64,
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let cl_bytes = cluster.trim().as_bytes();
    if cl_bytes.is_empty() || cl_bytes.len() > u16::MAX as usize {
        return Err("cluster must be a non-empty string <= 65535 bytes (e.g. \"mainnet-beta\" or \"devnet\")");
    }
    let cl_len = (cl_bytes.len() as u16).to_le_bytes();
    Ok(Zeroizing::new(sha256_slices(&[
        DOM_BEARER_SENDER_SEED,
        program_id,
        &cl_len,
        cl_bytes,
        &epoch.to_le_bytes(),
        master_seed,
        &link_index.to_le_bytes(),
    ])))
}

/// Result of scanning an `AudrenLedgerState` for outbound seed-derived Bearer Claim Links.
#[derive(Debug)]
pub struct SenderBearerScanResult {
    pub links: Vec<DiscoveredBearerLink>,
    /// One past the highest index found, or `start_index`. The very last index has none after it.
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
        ReadOnlyViewKey { fvk: self.identity.export_fvk(), nk_proven: true }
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
    /// The keys are the same on every cluster: see [`cluster_card_nonces`] for the `card_nonce` to use on
    /// each, and [`sign_card_tap`] for `persisted_next_tap`.
    pub fn derive_spending_card(
        &self,
        card_nonce: u64,
        asset_kind: u8,
        mint_key: &[u8; 32],
        reclaim_dest: &[u8; 32],
        inactivity_slots: u64,
        persisted_next_tap: u16,
    ) -> SpendingCard {
        let cn = card_nonce.to_le_bytes();
        let card_seed = Zeroizing::new(sha256_slices(&[b"AUDR-CARD-SEED|", &*self.master_seed, &cn]));
        let recovery_seed = Zeroizing::new(sha256_slices(&[b"AUDR-CARD-RECOVER|", &*self.master_seed, &cn]));
        let nonce_32 = sha256_slices(&[b"AUDR-CARD-NONCE|", &cn]);
        let canon_mint = if asset_kind == 0 { [0u8; 32] } else { *mint_key };
        let card_id = derive_card_id(
            HostSha256,
            &card_seed,
            &recovery_seed,
            &nonce_32,
            asset_kind,
            &canon_mint,
            reclaim_dest,
            inactivity_slots,
        );
        let card =
            PqSpendingCard::from_persisted_state(HostSha256, *card_seed, *recovery_seed, card_id, persisted_next_tap);
        let config_hash = compute_card_config_hash(
            HostSha256,
            asset_kind,
            &canon_mint,
            &card.root,
            &card.recovery_root,
            reclaim_dest,
            inactivity_slots,
        );
        SpendingCard { card, config_hash, address: Address::default(), reclaim_dest: *reclaim_dest }
            .for_program(&Address::new_from_array(DEFAULT_PROGRAM_ID))
    }

    /// Derive a Spending Card verified against a canonical on-chain `expected_card_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn derive_spending_card_for_id(
        &self,
        card_nonce: u64,
        asset_kind: u8,
        mint_key: &[u8; 32],
        reclaim_dest: &[u8; 32],
        inactivity_slots: u64,
        expected_card_id: &[u8; 32],
        persisted_next_tap: u16,
    ) -> Result<SpendingCard, &'static str> {
        let card = self.derive_spending_card(
            card_nonce,
            asset_kind,
            mint_key,
            reclaim_dest,
            inactivity_slots,
            persisted_next_tap,
        );
        if card.card_id != *expected_card_id {
            return Err("expected_card_id does not match canonical derived card_id");
        }
        Ok(card)
    }

    /// Derive the deterministic 32-byte `bearer_seed` for this wallet's `link_index`-th outbound Claim Link,
    /// strictly scoped to `(program_id, cluster, epoch)` (see [`derive_sender_bearer_seed`]).
    pub fn derive_sender_bearer_seed(
        &self,
        program_id: &[u8; 32],
        cluster: &str,
        epoch: u32,
        link_index: u64,
    ) -> Result<Zeroizing<[u8; 32]>, &'static str> {
        derive_sender_bearer_seed(&self.master_seed, program_id, cluster, epoch, link_index)
    }

    /// Create a seed-recoverable outbound Bearer Claim Link (`audb1...`) at `link_index`,
    /// strictly scoped to `(program_id, cluster, epoch)`. Returns `(link, bearer_seed, owner_pk, rho)`;
    /// both the link string and the seed are bearer spend authority over the funded note.
    ///
    /// Fund it with [`Self::seal_bearer_funding_memo`], **not** with the returned `rho`: a note without
    /// that memo is found neither by [`Self::scan_sender_bearer_links`] nor by the person who opens the
    /// link, and the scan then hands out the same `link_index` again. Two people would hold one link.
    #[allow(clippy::type_complexity)]
    pub fn create_sender_bearer_link(
        &self,
        program_id: &[u8; 32],
        cluster: &str,
        epoch: u32,
        link_index: u64,
        mint: &[u8; 32],
    ) -> Result<(String, Zeroizing<[u8; 32]>, Digest, Digest), &'static str> {
        let seed = self.derive_sender_bearer_seed(program_id, cluster, epoch, link_index)?;
        let (link, owner_pk, rho) = Self::create_bearer_link(*seed, mint);
        Ok((link, seed, owner_pk, rho))
    }

    /// Scan `AudrenLedgerState` for outbound seed-derived Bearer Claim Links (`link_index = start_index..`),
    /// scoped to `(program_id, cluster, ledger.epoch)`.
    /// Uses BIP-44 style gap tracking over ALL funded notes (claimed OR unclaimed) so claimed links never
    /// hide later unclaimed links, and reports `next_unused_index` + `truncated` so callers can page past `max_scan`.
    ///
    /// Only links funded with [`Self::seal_bearer_funding_memo`] can be found. The index of a link funded
    /// any other way still looks unused.
    ///
    /// `spent_nullifiers` must be the authenticated set returned by
    /// [`AudrenLedgerState::reconstruct_imt_from_nf_pages`]; a link is reported claimable when at
    /// least one of its notes is absent from that set.
    ///
    /// Discovery reads `CompactMemoPage` payloads. Once caught up (`PoolConfig.auth_version == 1`),
    /// `PoolConfig.memo_chain_head` authenticates the exact covered prefix `[0..auth_memo_count)`
    /// when anchored to an honest RPC; uncovered active-page entries or a dishonest/stale RPC
    /// supplying both anchors and pages can still hide links and lower `next_unused_index`. A wallet
    /// that creates links must persist the highest `link_index` it has used and never go below it.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_sender_bearer_links(
        &self,
        ledger: &AudrenLedgerState,
        program_id: &[u8; 32],
        cluster: &str,
        spent_nullifiers: &HashSet<[u8; 32]>,
        start_index: u64,
        max_scan: u64,
        gap_limit: u64,
    ) -> Result<SenderBearerScanResult, &'static str> {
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
            let Some(link_index) = start_index.checked_add(off) else {
                hit_gap = true;
                break;
            };
            let bearer_seed = self.derive_sender_bearer_seed(program_id, cluster, ledger.epoch, link_index)?;
            let id_seed = Zeroizing::new(sha256_slices(&[b"AUDR-BEARER-ID|", &*bearer_seed]));
            let self_bk = Zeroizing::new(sha256_slices(&[b"AUDR-SELF-BK|", &*id_seed]));
            let mut view_tag_hit = false;
            for m in &candidate_memos {
                let mut okm = Zeroizing::new([0u8; 67]);
                hkdf_sha256_expand(&*self_bk, &m.payload[..12], b"AUDREN-SELF|", &mut *okm);
                if ct_eq_3(&m.view_tag, &[okm[64], okm[65], okm[66]]) {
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
            let bearer_wallet = AudrenWallet::from_seed(*id_seed);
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
            let unspent_notes: Vec<RecoveredNote> = all_notes
                .iter()
                .filter(|n| n.nullifier.is_some_and(|nf| !spent_nullifiers.contains(&nf)))
                .cloned()
                .collect();
            let asset = all_notes[0].asset_id;
            let hint = [(asset[0].0 & 0xFF) as u8, ((asset[0].0 >> 8) & 0xFF) as u8];
            let link = encode_bearer_link(&bearer_seed, hint);
            found.push(DiscoveredBearerLink {
                link_index,
                bearer_seed,
                link,
                wallet: bearer_wallet,
                all_notes,
                unspent_notes,
            });
        }
        Ok(SenderBearerScanResult {
            links: found,
            next_unused_index,
            truncated: !hit_gap,
        })
    }

    /// Create a portable Bearer Claim Link (`audb1...`) + `(owner_pk, rho)` for gifting or claiming funds!
    /// Fund it with [`Self::seal_bearer_funding_memo`], not with the returned `rho`: without that memo
    /// the person who opens the link does not find the note.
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

    /// Seal the note that funds a Bearer Claim Link, with the `55 B` memo by which both the sender's scan
    /// and the person who opens the link find it. Returns `(rho, commitment, view_tag, memo)`.
    ///
    /// Pay `amount` of `asset_id` to the link's `owner_pk` with this `rho`, and attach `view_tag` and
    /// `memo` to that output (`sb55` of [`crate::ix::ix_deposit_masp`], or the output's compact memo in a
    /// private spend). `inv_ref` is an optional encrypted reference, all zeros for none.
    ///
    /// `nonce`: `None` uses 12 fresh OS-CSPRNG bytes. The note's `rho` and the memo's key derive from it,
    /// so pass one only to reproduce a test vector.
    #[allow(clippy::type_complexity)]
    pub fn seal_bearer_funding_memo(
        bearer_seed: &[u8; 32],
        amount: u64,
        asset_id: [Kb; 2],
        inv_ref: [u8; INV_REF_LEN],
        nonce: Option<[u8; 12]>,
    ) -> Result<(Digest, Digest, [u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN]), &'static str> {
        if amount == 0 {
            return Err("amount must be > 0");
        }
        let (id, _) = derive_bearer_note_keys(bearer_seed);
        match nonce {
            Some(nonce) => id.fvk.seal_self_backup_deterministic(amount, asset_id, inv_ref, nonce),
            None => id.fvk.seal_self_backup_random(amount, asset_id, inv_ref),
        }
    }

    /// Decode a Bearer Claim Link (`audb1...`) into the one-time `(AudrenIdentity, rho, asset_hint)` needed to claim it.
    pub fn open_bearer_link(link: &str) -> Option<(AudrenIdentity, Digest, [u8; 2])> {
        let (seed, hint) = decode_bearer_link(link)?;
        let (id, rho) = derive_bearer_note_keys(&seed);
        Some((id, rho, hint))
    }

    /// Zero-indexer cold seed recovery from an authenticated `AudrenLedgerState`.
    /// Recovers all shielded note classes purely from `master_seed`:
    /// 1. SelfBackup deposits & changes (`flags = 0 | 1`)
    /// 2. Hybrid X-Wing stealth mails (`CiphertextPage`) + discovered `ContactChannel`s
    /// 3. Rotated `55 B` Contact Channel repeat payments (`flags = 4`)
    /// 4. Ephemeral DeFi swap outputs (`flags = 2`) & partial-fill/timeout refunds (`flags = 3`)
    ///    with `ephem_spend_sk` & `ephem_nk`
    ///
    /// Every returned note is commitment-authenticated: its opening, re-hashed with the owner key
    /// this seed derives, equals the authenticated leaf at its position. Entries that fail are
    /// dropped (they belong to someone else or were forged).
    ///
    /// `spent_nullifiers = Some(set)` returns only notes absent from `set`, which must be the
    /// authenticated list from [`AudrenLedgerState::reconstruct_imt_from_nf_pages`];
    /// `None` returns every credit, spent or not.
    ///
    /// `limits` is a rotation depth or [`ChannelScanLimits`]. When the returned
    /// [`ScannedChannels::complete`] is `false`, repeat payments may be missing from the notes: scan
    /// again with a larger budget before treating the balance as final.
    pub fn recover_all_from_gma(
        &self,
        ledger: &AudrenLedgerState,
        spent_nullifiers: Option<&HashSet<[u8; 32]>>,
        limits: impl Into<ChannelScanLimits>,
    ) -> (Vec<RecoveredNote>, ScannedChannels) {
        let view = self.read_only_view_key();
        let (mut notes, channels) = view.scan_credits(ledger, limits);
        // The viewing-key scan can only hint at Ephemeral DeFi notes; the cold key authenticates
        // them against the leaf below, so the hints are discarded.
        notes.retain(|n| n.commitment_authenticated);
        let mut seen_pos: HashSet<u32> = notes.iter().map(|n| n.global_pos).collect();

        for memo in &ledger.memos {
            if memo.flags != MEMO_FLAG_DEFI_DST && memo.flags != MEMO_FLAG_DEFI_REFUND {
                continue;
            }
            let Some(&leaf_cm) = ledger.leaves.get(memo.global_pos as usize) else {
                continue;
            };
            let is_refund = memo.flags == MEMO_FLAG_DEFI_REFUND;
            let Some(note) =
                self.identity.open_defi_dyn_memo(is_refund, &memo.view_tag, &memo.payload, &leaf_cm)
            else {
                continue;
            };
            let Some(ephem_nk) = note.ephem_nk else {
                continue;
            };
            let Ok(nf) = hash_nullifier_checked(&ephem_nk, &note.rho, memo.global_pos) else {
                continue;
            };
            if seen_pos.insert(memo.global_pos) {
                let source = if is_refund {
                    NoteRecoverySource::DefiRefund
                } else {
                    NoteRecoverySource::DefiOutput
                };
                notes.push(recovered_note(
                    memo.global_pos,
                    &note,
                    Some(digest_to_bytes(&nf)),
                    source,
                    true,
                ));
            }
        }

        if let Some(spent) = spent_nullifiers {
            notes.retain(|n| n.nullifier.is_some_and(|nf| !spent.contains(&nf)));
        }

        notes.sort_by_key(|n| n.global_pos);
        (notes, channels)
    }

    /// Sum note amounts by canonical `asset_id`. Notes with
    /// `commitment_authenticated == false` are never counted.
    pub fn balances_by_asset(notes: &[RecoveredNote]) -> HashMap<[Kb; 2], u128> {
        let mut map = HashMap::new();
        for n in notes.iter().filter(|n| n.commitment_authenticated) {
            *map.entry(n.asset_id).or_insert(0u128) += n.amount as u128;
        }
        map
    }

    /// Ownership matcher for an on-chain `CardAccount` (`AUDRCRD1`); see
    /// [`match_card_account_to_seed`] for its cost and for exactly which fields the match authenticates.
    pub fn match_card_account(
        &self,
        parsed: &ParsedCardAccount,
        cluster: &str,
        max_nonce: u64,
        nonce_offsets: Option<&[u64]>,
    ) -> Option<MatchedCardAccount> {
        match_card_account_to_seed(&self.master_seed, parsed, cluster, max_nonce, nonce_offsets)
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
        limits: impl Into<ChannelScanLimits>,
    ) -> Result<Option<RecoveredOutgoingContactChannel>, &'static str> {
        recover_outgoing_contact_channel(
            program_id,
            cluster,
            epoch,
            &self.master_seed,
            recipient_owner_pk,
            recipient_xwing_pk,
            ledger,
            limits,
        )
    }

    /// Send a seed-recoverable first-contact Hybrid X-Wing stealth mail (`1,166 B`), strictly scoped to
    /// `(program_id, cluster, epoch)`; see [`send_stealth_xwing_seed_recoverable`] for the
    /// `min_channel_index` contract that prevents AEAD `(key, nonce)` reuse.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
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
        min_channel_index: u32,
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
            min_channel_index,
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
    let prk = Zeroizing::new(hmac_sha256(salt, ikm));
    let mut prev = Zeroizing::new([0u8; 32]);
    let mut prev_len = 0usize;
    let mut offset = 0usize;
    let mut ctr = 1u8;
    while offset < out.len() {
        let mut msg = Zeroizing::new(Vec::with_capacity(prev_len + info.len() + 1));
        msg.extend_from_slice(&prev[..prev_len]);
        msg.extend_from_slice(info);
        msg.push(ctr);
        *prev = hmac_sha256(&*prk, &msg);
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
    let mut d: [u8; 32] = Sha256::digest(buf).into();
    buf.zeroize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    d.zeroize();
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

/// The card numbers that belong to a cluster: below `1_000_000` on `mainnet-beta`, `1_000_000` to
/// `1_999_999` on `devnet`, `2_000_000` and up on `localnet`. `None` for an unsupported cluster.
///
/// Card addresses and signatures carry no cluster id, and anyone can create a copy of a card on another
/// cluster from its public account. The ranges keep them apart: a wallet that opens only a cluster's own
/// numbers never signs, on one cluster, something that is valid for a card on another.
pub fn cluster_card_nonces(cluster: &str) -> Option<RangeInclusive<u64>> {
    match canonical_cluster_name(cluster)? {
        "mainnet-beta" => Some(0..=999_999),
        "devnet" => Some(1_000_000..=1_999_999),
        _ => Some(2_000_000..=u64::MAX),
    }
}

/// First card number of a cluster ([`cluster_card_nonces`]): pass `offset + n` as the `card_nonce` of
/// [`AudrenWallet::derive_spending_card`]. An unknown cluster is an error.
pub fn cluster_card_nonce_offset(cluster: &str) -> Result<u64, &'static str> {
    cluster_card_nonces(cluster)
        .map(|numbers| *numbers.start())
        .ok_or("unknown cluster: use mainnet-beta, devnet or localnet")
}

/// Compute a Spending Card's `32 B` `recovery_root` (`561` SHA-256 calls: 35 chain secrets, 35 × 15
/// chain steps and one public-key hash) without building the 1,024-leaf WOTS+ Merkle tree, which
/// takes that many for every leaf.
pub fn derive_card_recovery_root(recovery_seed: &[u8; 32], card_id: &[u8; 32]) -> [u8; 32] {
    let mut pk_flat = [0u8; WOTS_SIG_LEN];
    for ch in 0..WOTS_CHAINS {
        let mut cur = card_chain_secret(recovery_seed, card_id, CARD_REC_LEAF_DOMAIN, ch as u8);
        for s in 0..15u8 {
            let next = card_wots_step(card_id, CARD_REC_LEAF_DOMAIN, ch as u8, s, &cur);
            cur.zeroize();
            cur = next;
        }
        pk_flat[ch * WOTS_N..(ch + 1) * WOTS_N].copy_from_slice(&cur);
        cur.zeroize();
    }
    card_hash_wots_pk(card_id, CARD_REC_LEAF_DOMAIN, &pk_flat)
}

/// The `576 B` stateless Cold-Seed Lost-Phone Recovery signature (`0x11 CardReclaim mode=0`), without
/// building the 1,024-leaf WOTS+ tree. Matches `PqSpendingCard::sign_reclaim` byte-for-byte.
///
/// The recovery key is one-time, and a second signature over another `card_pda` breaks it. Callers go
/// through [`MatchedCardAccount::sign_cold_reclaim`], which derives the address itself.
fn sign_cold_reclaim_message(
    recovery_seed: &[u8; 32],
    card_id: &[u8; 32],
    card_pda: &[u8; 32],
    reclaim_dest: &[u8; 32],
) -> [u8; CARD_RECLAIM_SIG_LEN] {
    let mut r_hash = sha256_slices(&[b"AUDR-REC-R16||", recovery_seed, card_id, card_pda, reclaim_dest]);
    let mut rand16 = [0u8; 16];
    rand16.copy_from_slice(&r_hash[..16]);
    r_hash.zeroize();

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
            let next = card_wots_step(card_id, CARD_REC_LEAF_DOMAIN, ch as u8, s, &cur);
            cur.zeroize();
            cur = next;
        }
        sig[16 + ch * WOTS_N..16 + (ch + 1) * WOTS_N].copy_from_slice(&cur);
        cur.zeroize();
    }
    sig
}

/// Deterministic `rand16` for a `0x0F CardPay` tap (delegates to `audren_stark_core::wallet::card_pq::derive_card_tap_rand16`).
#[allow(clippy::too_many_arguments)]
pub fn derive_card_tap_rand16(
    card_seed: &[u8; 32],
    card_id: &[u8; 32],
    card_pda: &[u8; 32],
    leaf_idx: u16,
    expiry_slot: u64,
    recipient: &[u8; 32],
    relayer: &[u8; 32],
    amount: u64,
    fee: u64,
    flags: u8,
) -> [u8; 16] {
    audren_prover::derive_card_tap_rand16(
        HostSha256,
        card_seed,
        card_id,
        card_pda,
        leaf_idx,
        expiry_slot,
        recipient,
        relayer,
        amount,
        fee,
        flags,
    )
}

/// Deterministic `rand16` for a `0x12 CardSwap` (delegates to `audren_stark_core::wallet::card_pq::derive_card_swap_rand16`).
#[allow(clippy::too_many_arguments)]
pub fn derive_card_swap_rand16(
    card_seed: &[u8; 32],
    card_id: &[u8; 32],
    card_pda: &[u8; 32],
    leaf_idx: u16,
    expiry_slot: u64,
    dst_ata: &[u8; 32],
    router_prog: &[u8; 32],
    bound_payer: &[u8; 32],
    max_in: u64,
    min_out: u64,
    flags: u8,
    router_ix_hash: &[u8; 32],
    router_accs_hash: &[u8; 32],
) -> [u8; 16] {
    audren_prover::derive_card_swap_rand16(
        HostSha256,
        card_seed,
        card_id,
        card_pda,
        leaf_idx,
        expiry_slot,
        dst_ata,
        router_prog,
        bound_payer,
        max_in,
        min_out,
        flags,
        router_ix_hash,
        router_accs_hash,
    )
}

/// A Spending Card with its keys and the one address its keys and terms produce.
///
/// Every signature names a card address, and a WOTS+ key signs once. A signature for another address,
/// for example one an RPC endpoint returned, would be a second message under the same key, with which
/// anyone who sees both can forge a third. This type signs for its own address only; the read-only
/// parts of [`PqSpendingCard`] are reached through `Deref`.
pub struct SpendingCard {
    card: PqSpendingCard,
    config_hash: [u8; 32],
    address: Address,
    reclaim_dest: [u8; 32],
}

impl Deref for SpendingCard {
    type Target = PqSpendingCard;

    fn deref(&self) -> &Self::Target {
        &self.card
    }
}

impl std::fmt::Debug for SpendingCard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpendingCard").field("address", &self.address).field("secrets", &"<REDACTED>").finish()
    }
}

impl SpendingCard {
    /// The same card under another deployment of the program. A derived card belongs to the canonical one.
    pub fn for_program(mut self, program_id: &Address) -> Self {
        self.address = crate::pda::card_pda(program_id, &self.card.card_id, &self.config_hash).0;
        self
    }

    /// The card's address: the only one to load, pay from and reclaim.
    pub fn address(&self) -> Address {
        self.address
    }

    fn check_address(&self, card_pda: &[u8; 32]) -> Result<(), &'static str> {
        if card_pda == self.address.as_array() {
            Ok(())
        } else {
            Err("nothing was signed: card_pda is not this card's address. A card with another key, other terms or another program has its own address; use SpendingCard::address")
        }
    }

    /// [`PqSpendingCard::sign_tap_persisted`] for this card's own address; prefer [`sign_card_tap`].
    #[allow(clippy::too_many_arguments)]
    pub fn sign_tap_persisted<H: Sha256Backend, E, F: FnOnce(u16) -> Result<(), E>>(
        &mut self,
        h: H,
        card_pda: &[u8; 32],
        leaf_idx: u16,
        recipient: &[u8; 32],
        relayer: &[u8; 32],
        amount: u64,
        fee: u64,
        flags: u8,
        expiry_slot: u64,
        rand16: [u8; 16],
        persist_next_tap: F,
    ) -> Result<[u8; CARD_PROOF_LEN], Result<&'static str, E>> {
        self.check_address(card_pda).map_err(Ok)?;
        self.card.sign_tap_persisted(
            h, card_pda, leaf_idx, recipient, relayer, amount, fee, flags, expiry_slot, rand16, persist_next_tap,
        )
    }

    /// [`PqSpendingCard::sign_swap_persisted`] for this card's own address; prefer [`sign_card_swap`].
    #[allow(clippy::too_many_arguments)]
    pub fn sign_swap_persisted<H: Sha256Backend, E, F: FnOnce(u16) -> Result<(), E>>(
        &mut self,
        h: H,
        card_pda: &[u8; 32],
        leaf_idx: u16,
        dst_ata: &[u8; 32],
        router_prog: &[u8; 32],
        bound_payer: &[u8; 32],
        max_in: u64,
        min_out: u64,
        flags: u8,
        expiry_slot: u64,
        router_ix_hash: &[u8; 32],
        router_accs_hash: &[u8; 32],
        rand16: [u8; 16],
        persist_next_tap: F,
    ) -> Result<[u8; CARD_PROOF_LEN], Result<&'static str, E>> {
        self.check_address(card_pda).map_err(Ok)?;
        self.card.sign_swap_persisted(
            h,
            card_pda,
            leaf_idx,
            dst_ata,
            router_prog,
            bound_payer,
            max_in,
            min_out,
            flags,
            expiry_slot,
            router_ix_hash,
            router_accs_hash,
            rand16,
            persist_next_tap,
        )
    }

    /// The stateless `0x11 CardReclaim` signature (`mode = 0`) for this card's own address and the
    /// `reclaim_dest` it was opened with. The recovery key is one-time, so it signs nothing else.
    pub fn sign_reclaim<H: Sha256Backend>(
        &self,
        h: H,
        card_pda: &[u8; 32],
        reclaim_dest: &[u8; 32],
    ) -> Result<[u8; CARD_RECLAIM_SIG_LEN], &'static str> {
        self.check_address(card_pda)?;
        if *reclaim_dest != self.reclaim_dest {
            return Err("nothing was signed: a card can only be reclaimed to the reclaim_dest it was opened with");
        }
        Ok(self.card.sign_reclaim(h, card_pda, reclaim_dest))
    }
}

/// Sign a `0x0F CardPay` tap with the deterministic [`derive_card_tap_rand16`].
///
/// `card` must have been derived with the wallet's durably stored tap counter
/// ([`AudrenWallet::derive_spending_card`]): `leaf_idx` below that counter is rejected, and so is a
/// `card_pda` other than the card's own address. `persist_next_tap`
/// receives `leaf_idx + 1` and must store it durably **before** it returns; no signature byte is
/// produced if it fails.
///
/// One WOTS+ leaf may sign exactly one message. Two signatures over different messages under the
/// same `leaf_idx` let anyone who sees both forge a third and drain the card, so a different
/// payment (other recipient, amount, fee, flags, relayer or expiry) must always use a higher
/// `leaf_idx`. Re-signing the identical message is safe because it reproduces the same bytes.
///
/// The leaves belong to the card's keys, not to a network: the same seed and `card_nonce` give the same
/// leaves on every cluster and for every program id. One card number therefore needs one counter for all
/// of them. With a counter per cluster, a tap on devnet and a tap on mainnet use up the same leaf for two
/// messages. Use only the numbers of the cluster ([`cluster_card_nonces`]), which keeps them apart.
#[allow(clippy::too_many_arguments)]
pub fn sign_card_tap<E, F: FnOnce(u16) -> Result<(), E>>(
    card: &mut SpendingCard,
    card_pda: &[u8; 32],
    leaf_idx: u16,
    recipient: &[u8; 32],
    relayer: &[u8; 32],
    amount: u64,
    fee: u64,
    flags: u8,
    expiry_slot: u64,
    persist_next_tap: F,
) -> Result<[u8; CARD_PROOF_LEN], Result<&'static str, E>> {
    card.check_address(card_pda).map_err(Ok)?;
    card.card.sign_tap_persisted_deterministic(
        HostSha256,
        card_pda,
        leaf_idx,
        recipient,
        relayer,
        amount,
        fee,
        flags,
        expiry_slot,
        persist_next_tap,
    )
}

/// Sign a `0x12 CardSwap` with the deterministic [`derive_card_swap_rand16`]; the persistence
/// and one-message-per-leaf contract of [`sign_card_tap`] applies unchanged. Swaps and taps use up the
/// same leaves, so a card has one counter for both, and for every cluster.
#[allow(clippy::too_many_arguments)]
pub fn sign_card_swap<E, F: FnOnce(u16) -> Result<(), E>>(
    card: &mut SpendingCard,
    card_pda: &[u8; 32],
    leaf_idx: u16,
    dst_ata: &[u8; 32],
    router_prog: &[u8; 32],
    bound_payer: &[u8; 32],
    max_in: u64,
    min_out: u64,
    flags: u8,
    expiry_slot: u64,
    router_ix_hash: &[u8; 32],
    router_accs_hash: &[u8; 32],
    persist_next_tap: F,
) -> Result<[u8; CARD_PROOF_LEN], Result<&'static str, E>> {
    card.check_address(card_pda).map_err(Ok)?;
    card.card.sign_swap_persisted_deterministic(
        HostSha256,
        card_pda,
        leaf_idx,
        dst_ata,
        router_prog,
        bound_payer,
        max_in,
        min_out,
        flags,
        expiry_slot,
        router_ix_hash,
        router_accs_hash,
        persist_next_tap,
    )
}

/// Result of matching an on-chain `CardAccount` (`AUDRCRD1`) to a 32-byte `master_seed`.
pub struct MatchedCardAccount {
    pub effective_card_nonce: u64,
    pub display_card_nonce: u64,
    pub nonce_offset: u64,
    pub card_seed: Zeroizing<[u8; 32]>,
    pub recovery_seed: Zeroizing<[u8; 32]>,
    pub nonce_32: [u8; 32],
    // Private: `sign_cold_reclaim` must only ever see values that passed the match.
    card_id: [u8; 32],
    config_hash: [u8; 32],
    reclaim_dest: [u8; 32],
}

impl MatchedCardAccount {
    /// The card's one address under `program_id`. Pay, load and reclaim this address, and treat an
    /// account that was served under any other address as not this wallet's card.
    pub fn card_pda(&self, program_id: &Address) -> Address {
        crate::pda::card_pda(program_id, &self.card_id, &self.config_hash).0
    }

    /// Sign the card's cold reclaim (`0x11 CardReclaim mode=0`, `576 B`) for its own address and its
    /// own `reclaim_dest`. The signature is deterministic, so asking again returns the same bytes and
    /// the one-time recovery key never signs a second message for the same `program_id`.
    pub fn sign_cold_reclaim(&self, program_id: &Address) -> [u8; CARD_RECLAIM_SIG_LEN] {
        sign_cold_reclaim_message(
            &self.recovery_seed,
            &self.card_id,
            self.card_pda(program_id).as_array(),
            &self.reclaim_dest,
        )
    }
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

/// `wots_root` this process has already derived for a `card_id`, both public. A `card_id` is a hash of
/// the card's secrets, so an entry can only come from the seed that owns the card.
static CARD_ROOTS: Mutex<BTreeMap<[u8; 32], [u8; 32]>> = Mutex::new(BTreeMap::new());
const CARD_ROOTS_MAX: usize = 1_024;

/// The tap root the seed derives for one of its own cards. Building it takes about 573,000 SHA-256
/// calls, so it is kept: copies of a card that name another root cost one build in all, not one each.
fn own_card_wots_root(card_seed: &[u8; 32], recovery_seed: &[u8; 32], card_id: &[u8; 32]) -> [u8; 32] {
    let cached = CARD_ROOTS.lock().unwrap_or_else(|e| e.into_inner()).get(card_id).copied();
    if let Some(root) = cached {
        return root;
    }
    let root = PqSpendingCard::new(HostSha256, *card_seed, *recovery_seed, *card_id).root;
    let mut roots = CARD_ROOTS.lock().unwrap_or_else(|e| e.into_inner());
    if roots.len() >= CARD_ROOTS_MAX {
        roots.clear();
    }
    roots.insert(*card_id, root);
    root
}

/// Decide whether an on-chain `ParsedCardAccount` (`AUDRCRD1`) is this seed's own card.
///
/// Anyone can create an account that copies a card's public `card_id`, `recovery_root` and
/// `reclaim_dest` but carries their own tap root, so that they can spend what is loaded onto it. A
/// match therefore covers the whole configuration: this seed derives `card_id`, `recovery_root`
/// **and** `wots_root` for the account's `(asset_kind, mint_key, reclaim_dest, inactivity_slots)`,
/// and `config_hash` is the canonical hash of all of them. That fixes the card's address, see
/// [`MatchedCardAccount::card_pda`].
///
/// `next_tap`, `decimals`, `tok_prog_key`, `card_ata_key`, `reclaim_after_slot` and `card_bump` are
/// **not** covered: they are copied from the supplied account data and are exactly as trustworthy as
/// its source. In particular `next_tap` read from an RPC endpoint must never lower a wallet's
/// persisted tap counter.
///
/// Tries `max_nonce` (at most 4,096) numbers per offset. `nonce_offsets = None` means the cluster's
/// first number ([`cluster_card_nonce_offset`]). Numbers outside the cluster's range
/// ([`cluster_card_nonces`]) never match, also when an offset asks for them. An unsupported cluster
/// label matches nothing.
///
/// Cost: four SHA-256 calls per candidate number, so a foreign card is cheap to reject. The first
/// match of a card also builds its 1,024-leaf WOTS+ tree once per process.
pub fn match_card_account_to_seed(
    master_seed: &[u8; 32],
    parsed: &ParsedCardAccount,
    cluster: &str,
    max_nonce: u64,
    nonce_offsets: Option<&[u64]>,
) -> Option<MatchedCardAccount> {
    let cap = max_nonce.clamp(1, 4096);
    let numbers = cluster_card_nonces(cluster)?;
    let default_offsets = [*numbers.start()];
    let offsets = nonce_offsets.unwrap_or(&default_offsets);

    for &nonce_offset in offsets {
        for display_card_nonce in 0..cap {
            let effective_card_nonce = nonce_offset.saturating_add(display_card_nonce);
            if !numbers.contains(&effective_card_nonce) {
                continue;
            }
            let cn = effective_card_nonce.to_le_bytes();
            let card_seed = Zeroizing::new(sha256_slices(&[b"AUDR-CARD-SEED|", master_seed, &cn]));
            let recovery_seed = Zeroizing::new(sha256_slices(&[b"AUDR-CARD-RECOVER|", master_seed, &cn]));
            let nonce_32 = sha256_slices(&[b"AUDR-CARD-NONCE|", &cn]);
            let card_id = derive_card_id(
                HostSha256,
                &card_seed,
                &recovery_seed,
                &nonce_32,
                parsed.asset_kind,
                &parsed.mint_key,
                &parsed.reclaim_dest,
                parsed.inactivity_slots,
            );
            if card_id != parsed.card_id {
                continue;
            }
            let recovery_root = derive_card_recovery_root(&recovery_seed, &card_id);
            if recovery_root != parsed.recovery_root {
                return None;
            }
            let wots_root = own_card_wots_root(&card_seed, &recovery_seed, &card_id);
            let config_hash = compute_card_config_hash(
                HostSha256,
                parsed.asset_kind,
                &parsed.mint_key,
                &wots_root,
                &recovery_root,
                &parsed.reclaim_dest,
                parsed.inactivity_slots,
            );
            if wots_root != parsed.wots_root || config_hash != parsed.config_hash {
                return None;
            }
            return Some(MatchedCardAccount {
                effective_card_nonce,
                display_card_nonce,
                nonce_offset,
                card_seed,
                recovery_seed,
                nonce_32,
                card_id,
                config_hash,
                reclaim_dest: parsed.reclaim_dest,
            });
        }
    }
    None
}

/// Find the wallet's own open or expired 2-TX Heavy-DeFi escrow tickets (`AUDRTKT1`) among
/// **all** `DefiTicket` accounts of the program.
///
/// `ticket_accounts` is the raw data of every program-owned account returned by a
/// `getProgramAccounts` query filtered on `dataSize == DEFI_TICKET_SIZE` and the 8-byte
/// `AUDRTKT1` magic at offset 0. Fetching the whole (small, short-lived) ticket set and matching
/// locally keeps the query independent of what the wallet owns: asking an RPC endpoint for
/// ticket addresses derived from the wallet's own nullifiers would hand it the wallet's complete
/// spend history.
///
/// `own_nullifiers` holds the nullifiers of the wallet's notes, spent ones included (a ticket is
/// funded by spending a note; use [`AudrenWallet::recover_all_from_gma`] with
/// `spent_nullifiers = None`). An account is considered only when it has the exact ticket size,
/// magic and `epoch`; it matches when its stored `nf1` is one of `own_nullifiers`. The ticket and
/// escrow PDAs follow from `nf1` via [`crate::pda::defi_ticket_pda`] / [`crate::pda::escrow_auth_pda`].
pub fn match_defi_tickets(
    epoch: u32,
    ticket_accounts: &[&[u8]],
    own_nullifiers: &HashSet<[u8; 32]>,
) -> Vec<ParsedDefiTicket> {
    let mut seen = HashSet::new();
    ticket_accounts
        .iter()
        .filter_map(|data| ParsedDefiTicket::parse(data).ok())
        .filter(|t| t.epoch == epoch && own_nullifiers.contains(&t.nf1) && seen.insert(t.nf1))
        .collect()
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
) -> Result<Zeroizing<[u8; 64]>, &'static str> {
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
    let p0 = Zeroizing::new(p0);
    let p1 = Zeroizing::new(p1);
    let mut out = Zeroizing::new([0u8; 64]);
    out[..32].copy_from_slice(&*p0);
    out[32..].copy_from_slice(&*p1);
    Ok(out)
}

/// A payment found on a contact channel. Sender and recipient hold the same channel key, and the note
/// belongs to the recipient either way, so the recipient can make one that looks like the sender's.
pub struct ContactChannelRepeatPayment {
    pub global_pos: u32,
    pub rot_epoch: u32,
    pub note: DecryptedNote,
    /// Always `"either_side"`, as in the TypeScript SDK: label the entry accordingly, and do not present
    /// it as proof that the sender paid.
    pub created_by: &'static str,
}

/// Outgoing Contact Channel recovered purely from `(program_id, cluster, epoch, sender_seed, recipient_address)` + `AudrenLedgerState`.
pub struct RecoveredOutgoingContactChannel {
    pub channel_index: u32,
    pub channel: ContactChannel,
    pub first_contact_global_pos: u32,
    /// The payment that opened the channel. The recipient can replace its amount only by landing a copy
    /// while the sender's own transaction is still in flight.
    pub first_contact_note: DecryptedNote,
    /// Payments on this channel after the first, in ledger order. Either side of the channel can have
    /// made them: compare with the sender's own records before treating one as proof of a payment.
    pub repeat_payments: Vec<ContactChannelRepeatPayment>,
    /// First epoch after the last entry.
    pub next_rot_epoch: u32,
    /// Whether a recipient who scans [`DEFAULT_CHANNEL_ROTATION_GAP`] epochs deep finds a payment made
    /// on `channel`. When `false`, make a new first contact: the channel is past
    /// [`MAX_CHANNEL_ROTATIONS`], or a longer run of epochs was skipped on it, and the recipient sees
    /// nothing that comes after such a gap.
    pub recipient_can_follow: bool,
    /// `false`: the trial budget ran out (see [`ChannelScanLimits`]), so `repeat_payments` may be
    /// incomplete, here or in `earlier_channels`, and `next_rot_epoch` may be one that was already used.
    pub complete: bool,
    /// The channels this sender opened to the recipient before this one, newest first, each with its own
    /// payments (and with this list empty). Do not pay on them. A list of everything sent to the
    /// recipient needs them.
    pub earlier_channels: Vec<RecoveredOutgoingContactChannel>,
}

impl std::fmt::Debug for RecoveredOutgoingContactChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveredOutgoingContactChannel")
            .field("channel_index", &self.channel_index)
            .field("first_contact_global_pos", &self.first_contact_global_pos)
            .field("repeat_payments_len", &self.repeat_payments.len())
            .field("next_rot_epoch", &self.next_rot_epoch)
            .field("recipient_can_follow", &self.recipient_can_follow)
            .field("complete", &self.complete)
            .field("earlier_channels", &self.earlier_channels)
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

/// How many first contacts one sender can make with one recipient (per program, cluster and epoch).
/// Sending picks its index from this range and recovery looks at every index in it: indices are
/// skipped whenever a first contact did not land, so a run of missing ones never means that no later
/// one exists.
pub const CONTACT_CHANNEL_INDICES: u32 = 64;

/// Recover an outgoing seed-derived Contact Channel purely from `(program_id, cluster, epoch, sender_seed, recipient_owner_pk, recipient_xwing_pk)` + `ledger`.
/// The channel of the highest first-contact index established on chain is returned, with those of the
/// lower indices in its `earlier_channels`, and `Ok(None)` when there is none. The channels are searched
/// newest first within one trial budget. An empty cluster label or an invalid recipient key is an error, not "no channel".
///
/// Mail bytes are not checked by the program, so anyone can post a copy of a first contact they saw.
/// An index counts as established only by a mail that decrypts to the note at its own position, which
/// is also what the recipient requires before it opens the channel. When only copies landed, the
/// recipient does not have the channel, and paying on it would hide the payment from them.
///
/// The recipient can create entries that look like the sender's payments, see
/// [`RecoveredOutgoingContactChannel::repeat_payments`].
#[allow(clippy::too_many_arguments)]
pub fn recover_outgoing_contact_channel(
    program_id: &[u8; 32],
    cluster: &str,
    epoch: u32,
    sender_seed: &[u8; 32],
    recipient_owner_pk: &Digest,
    recipient_xwing_pk: &[u8; XWING_PK_LEN],
    ledger: &AudrenLedgerState,
    limits: impl Into<ChannelScanLimits>,
) -> Result<Option<RecoveredOutgoingContactChannel>, &'static str> {
    let mut limits = limits.into();
    limits.max_rotations = limits.max_rotations.max(1);
    let owner_bytes = digest_to_bytes(recipient_owner_pk);
    let mut channels = Vec::new();

    for channel_index in (0..CONTACT_CHANNEL_INDICES).rev() {
        let coins = derive_deterministic_contact_channel_coins(
            program_id,
            cluster,
            epoch,
            sender_seed,
            &owner_bytes,
            recipient_xwing_pk,
            channel_index,
        )?;
        let seal = |amount, asset_id, inv_ref| {
            send_stealth_xwing_deterministic(
                recipient_owner_pk,
                recipient_xwing_pk,
                amount,
                asset_id,
                inv_ref,
                *coins,
            )
        };
        let (_, _, probe_mail, mut ready_ch) = seal(0, [Kb::ZERO, Kb::ZERO], [0u8; INV_REF_LEN])?;
        let open_first_contact = |m: &CiphertextMailEntry| {
            if m.mail[..XWING_CT_LEN] != probe_mail[..XWING_CT_LEN] {
                return None;
            }
            // The probe sealed 27 zero bytes under the same key, so its body is the keystream. Sealing
            // what the mail then decrypts to reproduces a genuine mail in full, AEAD tag included.
            let mut pt = [0u8; 27];
            for (i, b) in pt.iter_mut().enumerate() {
                *b = m.mail[XWING_CT_LEN + VIEW_TAG_LEN + i] ^ probe_mail[XWING_CT_LEN + VIEW_TAG_LEN + i];
            }
            let word = |at: usize| Kb(u32::from_le_bytes([pt[at], pt[at + 1], pt[at + 2], pt[at + 3]]));
            let amount = u64::from(word(0).0) | u64::from(word(4).0) << 32;
            let mut inv_ref = [0u8; INV_REF_LEN];
            inv_ref.copy_from_slice(&pt[16..]);
            let asset_id = [word(8), word(12)];
            let (rho, cm, mail, _) = seal(amount, asset_id, inv_ref).ok()?;
            (mail == m.mail && ledger.leaves.get(m.global_pos as usize) == Some(&cm))
                .then_some((m.global_pos, DecryptedNote { rho, amount, asset_id, cm, inv_ref, ephem_spend_sk: None, ephem_nk: None }))
        };
        let Some((first_contact_global_pos, first_contact_note)) = ledger.mails.iter().find_map(open_first_contact) else {
            continue;
        };
        let (_, _, _, probe) = seal(0, [Kb::ZERO, Kb::ZERO], [0u8; INV_REF_LEN])?;
        let memos = channel_memos(ledger).collect();
        let mut repeat_payments = Vec::new();
        let search = scan_channel_memos(vec![probe], memos, limits, u32::MAX, |pos, rot_epoch, note| {
            repeat_payments.push(ContactChannelRepeatPayment { global_pos: pos, rot_epoch, note, created_by: "either_side" });
        });
        repeat_payments.sort_by_key(|payment| payment.global_pos);
        let next_rot_epoch = repeat_payments.iter().map(|payment| payment.rot_epoch + 1).max().unwrap_or(0);
        while ready_ch.rot_epoch < next_rot_epoch {
            ready_ch.rotate();
        }
        let mut epochs: Vec<u32> = repeat_payments.iter().map(|payment| payment.rot_epoch).chain([0, next_rot_epoch]).collect();
        epochs.sort_unstable();
        let recipient_can_follow = next_rot_epoch <= MAX_CHANNEL_ROTATIONS
            && epochs.windows(2).all(|pair| pair[1] - pair[0] <= DEFAULT_CHANNEL_ROTATION_GAP);
        // Of a complete search `trials_needed` is what it took.
        limits.max_trials = if search.complete { limits.max_trials.saturating_sub(search.trials_needed) } else { 0 };
        channels.push(RecoveredOutgoingContactChannel {
            channel_index,
            next_rot_epoch,
            recipient_can_follow,
            channel: ready_ch,
            first_contact_global_pos,
            first_contact_note,
            repeat_payments,
            complete: search.complete,
            earlier_channels: Vec::new(),
        });
    }
    let complete = channels.iter().all(|channel| channel.complete);
    let mut channels = channels.into_iter();
    Ok(channels.next().map(|newest| RecoveredOutgoingContactChannel { complete, earlier_channels: channels.collect(), ..newest }))
}

/// Seed-recoverable first-contact X-Wing mail sender, strictly scoped to `(program_id, cluster, epoch)`.
///
/// The KEM coins, and therefore the ChaCha20-Poly1305 key **and nonce** of the mail, are a pure
/// function of `(sender_seed, recipient, channel_index)`. Using one `channel_index` for two
/// different `(amount, asset_id, inv_ref)` plaintexts reuses the key/nonce pair, which reveals
/// the XOR of both plaintexts to every chain observer.
///
/// `min_channel_index` is the guard against that: the caller durably stores, per recipient,
/// `returned_index + 1` **before** broadcasting and passes it back on the next send. Indices
/// below the floor are never used, so a mail that an RPC endpoint withholds, or that has not
/// landed yet, can never cause reuse. `ledger.mails` is consulted in addition, but it is not
/// committed on-chain and cannot replace the floor.
///
/// A wallet restored from seed alone has no floor (`0`) and relies on `ledger.mails` being
/// complete; such a wallet should prefer the non-recoverable random-coin sender for the first
/// payment after restore whenever it cannot trust its RPC endpoint.
///
/// `channel_index = Some(i)` pins an index (rejected when `i < min_channel_index` or already on
/// chain). `None` selects one past the highest index seen on-chain within
/// `min_channel_index..CONTACT_CHANNEL_INDICES` (or `min_channel_index` when none is): holes
/// below a later on-chain index are never filled, because a hole is exactly what a withheld or
/// still in-flight mail looks like.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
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
    min_channel_index: u32,
) -> Result<(Digest, Digest, [u8; STEALTH_XWING_MAIL_LEN], ContactChannel, u32), &'static str> {
    let owner_bytes = digest_to_bytes(recipient_owner_pk);
    let ct_on_chain = |ct: &[u8]| ledger.mails.iter().any(|m| &m.mail[..XWING_CT_LEN] == ct);
    let seal = |idx: u32| {
        let coins = derive_deterministic_contact_channel_coins(
            program_id,
            cluster,
            epoch,
            sender_seed,
            &owner_bytes,
            recipient_xwing_pk,
            idx,
        )?;
        send_stealth_xwing_deterministic(
            recipient_owner_pk,
            recipient_xwing_pk,
            amount,
            asset_id,
            inv_ref,
            *coins,
        )
    };

    if let Some(idx) = channel_index {
        if idx >= CONTACT_CHANNEL_INDICES {
            return Err("outgoing contact channel_index is out of range");
        }
        if idx < min_channel_index {
            return Err("outgoing contact channel_index is below the caller's min_channel_index floor");
        }
        let (rho, cm, mail, ch) = seal(idx)?;
        if ct_on_chain(&mail[..XWING_CT_LEN]) {
            return Err("outgoing contact channel_index already exists on-chain");
        }
        return Ok((rho, cm, mail, ch, idx));
    }

    let mut next = min_channel_index;
    for idx in min_channel_index..CONTACT_CHANNEL_INDICES {
        let (_, _, mail, _) = seal(idx)?;
        if ct_on_chain(&mail[..XWING_CT_LEN]) {
            next = idx + 1;
        }
    }
    if next >= CONTACT_CHANNEL_INDICES {
        return Err("no unused outgoing contact channel_index within scan range");
    }
    let (rho, cm, mail, ch) = seal(next)?;
    Ok((rho, cm, mail, ch, next))
}

#[cfg(test)]
mod contact_ch_self_backup_tests {
    use super::*;
    use crate::trees::{CompactMemoEntry, ParsedMaspPool, ParsedPoolConfig};
    use audren_core::{ACTIVE_SLOTS, FOREST_SUBTREES, MERKLE_DEPTH_4ARY};
    use audren_prover::RedundantForestClient;
    use solana_address::Address;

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
        let full_card = alice
            .derive_spending_card(2, 1, &mint, &reclaim, inactivity, 0)
            .for_program(&Address::new_from_array(pid));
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
        let fast_sig = sign_cold_reclaim_message(
            &full_card.recovery_seed,
            &full_card.card_id,
            card_pda_addr.as_array(),
            &reclaim,
        );
        let full_sig = full_card.sign_reclaim(HostSha256, card_pda_addr.as_array(), &reclaim).unwrap();
        assert_eq!(fast_sig, full_sig);
        let program_id = Address::new_from_array(pid);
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
        assert_eq!(matched.card_pda(&program_id), card_pda_addr);
        assert_eq!(matched.sign_cold_reclaim(&program_id), full_sig);
        assert!(bob.match_card_account(&parsed, "mainnet-beta", 16, None).is_none());
        // A `config_hash` that is not the hash of the account's own fields is not a match.
        let mut inconsistent = parsed.clone();
        inconsistent.config_hash[0] ^= 1;
        assert!(alice.match_card_account(&inconsistent, "mainnet-beta", 16, None).is_none());

        // 2. Seed-recoverable Claim Link fast scan + Outgoing Contact Channel recovery + DeFi ticket candidates
        let asset_id = derive_asset_id(&mint);
        let (link0, link0_seed, _, _) =
            alice.create_sender_bearer_link(&pid, "mainnet-beta", 0, 0, &mint).unwrap();
        assert!(alice.create_sender_bearer_link(&pid, "  ", 0, 0, &mint).is_err());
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
                0,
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
                0,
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

        let scan = alice
            .scan_sender_bearer_links(&ledger, &pid, "mainnet-beta", &HashSet::new(), 0, 32, 4)
            .unwrap();
        assert!(alice.scan_sender_bearer_links(&ledger, &pid, "", &HashSet::new(), 0, 32, 4).is_err());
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
                32,
            )
            .expect("valid inputs")
            .expect("recover outgoing channel");
        assert_eq!(rec_ch.channel_index, 0);
        assert_eq!(rec_ch.first_contact_global_pos, 1);
        assert_eq!(rec_ch.repeat_payments.len(), 2);
        assert!(rec_ch.repeat_payments.iter().all(|payment| payment.created_by == "either_side"));
        assert_eq!(rec_ch.next_rot_epoch, 2);
        assert!(rec_ch.complete);
        // Different cluster MUST NOT match mainnet channel
        assert!(alice
            .recover_outgoing_contact_channel(
                &pid,
                "devnet",
                0,
                &bob.owner_pk(),
                &bob.public_address().xwing_pk,
                &ledger,
                32,
            )
            .unwrap()
            .is_none());

        // Pinning already-used channel_index=0 MUST fail closed
        let send = |ledger: &AudrenLedgerState, channel_index: Option<u32>, min_channel_index: u32| {
            alice.send_stealth_xwing_seed_recoverable(
                &pid,
                "mainnet-beta",
                0,
                &bob.owner_pk(),
                &bob.public_address().xwing_pk,
                999,
                asset_id,
                [0u8; 11],
                ledger,
                channel_index,
                min_channel_index,
            )
        };
        assert!(send(&ledger, Some(0), 0).is_err());

        // The caller-persisted floor decides, not the (unauthenticated) mail pages: an RPC that
        // withholds the index-0 mail cannot make the sender reuse index 0 and with it the AEAD
        // key + nonce of the first mail.
        let mut withheld = ledger.clone();
        withheld.mails.clear();
        let (_, _, reused_mail, _, reused_idx) = send(&withheld, None, 0).expect("no floor, no mails");
        assert_eq!(reused_idx, 0, "without a floor the withheld mail's index is selected again");
        assert_eq!(&reused_mail[..XWING_CT_LEN], &mail1166[..XWING_CT_LEN], "same KEM coins => same key and nonce");
        let (_, _, floored_mail, _, floored_idx) = send(&withheld, None, ch_idx + 1).expect("floor skips used index");
        assert_eq!(floored_idx, 1);
        assert_ne!(&floored_mail[..XWING_CT_LEN], &mail1166[..XWING_CT_LEN]);
        assert!(send(&withheld, Some(0), ch_idx + 1).is_err(), "pinned index below the floor is rejected");
        assert!(send(&withheld, None, CONTACT_CHANNEL_INDICES).is_err(), "a floor at the end of the range leaves no index");
        assert!(send(&withheld, Some(CONTACT_CHANNEL_INDICES), 0).is_err(), "recovery would never look at this index");
        // With the mail visible the automatic selection skips it as well.
        assert_eq!(send(&ledger, None, 0).unwrap().4, 1);
        assert_eq!(send(&ledger, None, 2).unwrap().4, 2);
        // A hole below a later on-chain index is what a withheld or in-flight mail looks like, so
        // automatic selection never fills it: with only index 2 visible, the next index is 3.
        let (_, _, mail_idx2, _, _) = send(&withheld, Some(2), 0).unwrap();
        let mut only_idx2 = withheld.clone();
        only_idx2.mails.push(CiphertextMailEntry {
            global_pos: 1,
            kem_mode: KEM_MODE_XWING,
            view_tag: [mail_idx2[1120], mail_idx2[1121], mail_idx2[1122]],
            mail: mail_idx2,
        });
        assert_eq!(send(&only_idx2, None, 0).unwrap().4, 3);

        // Recovery finds a first contact wherever the sender could have put it, however many before it never landed.
        let mut only_last = withheld.clone();
        let (_, last_cm, mail, _, last) = send(&withheld, Some(CONTACT_CHANNEL_INDICES - 1), 0).unwrap();
        only_last.leaves[1] = last_cm;
        only_last.mails.push(CiphertextMailEntry {
            global_pos: 1,
            kem_mode: KEM_MODE_XWING,
            view_tag: [mail[1120], mail[1121], mail[1122]],
            mail,
        });
        let found = alice
            .recover_outgoing_contact_channel(&pid, "mainnet-beta", 0, &bob.owner_pk(), &bob.public_address().xwing_pk, &only_last, 32)
            .unwrap()
            .expect("the last index is found");
        assert_eq!(found.channel_index, last);

        // DeFi escrow tickets are matched locally among ALL program tickets by the `nf1` stored
        // inside each account; nothing wallet-specific is ever derived into an RPC query.
        let own_nf = [0xAAu8; 32];
        let ticket = |epoch: u32, nf1: [u8; 32]| {
            let mut d = vec![0u8; audren_core::DEFI_TICKET_SIZE];
            d[0..8].copy_from_slice(&audren_core::MAGIC_TKT);
            d[8..12].copy_from_slice(&epoch.to_le_bytes());
            d[32..40].copy_from_slice(&777u64.to_le_bytes());
            d[56..88].copy_from_slice(&nf1);
            d
        };
        let mine = ticket(0, own_nf);
        let foreign = ticket(0, [0xBBu8; 32]);
        let other_epoch = ticket(1, own_nf);
        let mut bad_magic = ticket(0, own_nf);
        bad_magic[0] ^= 1;
        let lamports_only: Vec<u8> = Vec::new();
        let truncated = mine[..100].to_vec();
        let accounts: Vec<&[u8]> =
            vec![&foreign, &other_epoch, &bad_magic, &lamports_only, &truncated, &mine, &mine];
        let own = HashSet::from([own_nf]);
        let matched = match_defi_tickets(0, &accounts, &own);
        assert_eq!(matched.len(), 1, "only the wallet's own ticket of this epoch, once");
        assert_eq!((matched[0].epoch, matched[0].nf1), (0, own_nf), "a ticket of another epoch never matches");
        assert_eq!(matched[0].expiry_slot, 777);
        assert_eq!(match_defi_tickets(1, &accounts, &own).len(), 1);
        assert_eq!(match_defi_tickets(1, &accounts, &own)[0].epoch, 1);
        assert!(match_defi_tickets(2, &accounts, &own).is_empty());
        assert!(match_defi_tickets(0, &accounts, &HashSet::new()).is_empty());
    }
}

#[cfg(test)]
mod authenticated_scan_tests {
    use super::*;
    use crate::trees::test_support::{test_digest, Chain};
    use crate::trees::{CiphertextMailEntry, CompactMemoEntry, SnapshotFloors};
    use audren_core::KEM_MODE_XWING;
    use audren_prover::{hash_note_u64, verify_card_sig, verify_card_swap_sig};

    fn mail_entry(global_pos: u32, mail: [u8; STEALTH_XWING_MAIL_LEN]) -> CiphertextMailEntry {
        CiphertextMailEntry {
            global_pos,
            kem_mode: KEM_MODE_XWING,
            view_tag: [mail[XWING_CT_LEN], mail[XWING_CT_LEN + 1], mail[XWING_CT_LEN + 2]],
            mail,
        }
    }

    #[test]
    fn mail_is_only_credited_against_the_authenticated_leaf_at_its_position() {
        let bob = AudrenWallet::from_seed([0x92u8; 32]);
        let asset = derive_asset_id(&[0u8; 32]);
        let xwing_pk = bob.public_address().xwing_pk;
        let (_, real_cm, real_mail, _) =
            send_stealth_xwing_deterministic(&bob.owner_pk(), &xwing_pk, 5, asset, [0u8; INV_REF_LEN], [1u8; 64]).unwrap();
        // A third party posts a mail that decrypts, for Bob, to a 1,000,000,000,000 note, next to a
        // dust deposit whose real commitment is something else entirely.
        let (_, _fake_cm, fake_mail, _) = send_stealth_xwing_deterministic(
            &bob.owner_pk(),
            &xwing_pk,
            1_000_000_000_000,
            asset,
            [0u8; INV_REF_LEN],
            [2u8; 64],
        )
        .unwrap();
        let dust_cm = test_digest(77);

        let chain = Chain::new(
            &[real_cm, dust_cm],
            &[],
            &[mail_entry(0, real_mail), mail_entry(1, fake_mail)],
            &[],
        );
        let mut ledger = chain.ledger(SnapshotFloors::default()).unwrap();
        let ivk = bob.incoming_view_key();

        let assert_only_the_real_payment = |ledger: &AudrenLedgerState| {
            let (ivk_notes, ivk_channels) = scan_incoming_with_ivk(&ivk, ledger, 4);
            assert_eq!(ivk_notes.len(), 1, "merchant IVK scan");
            assert_eq!((ivk_notes[0].global_pos, ivk_notes[0].amount), (0, 5));
            assert_eq!(ivk_channels.len(), 1);
            let (cold_notes, cold_channels) = bob.recover_all_from_gma(ledger, None, 4);
            assert_eq!(cold_notes.len(), 1, "cold wallet scan");
            assert_eq!((cold_notes[0].global_pos, cold_notes[0].amount), (0, 5));
            assert!(cold_notes[0].commitment_authenticated);
            assert_eq!(cold_channels.len(), 1);
            let (view_notes, _) = bob.read_only_view_key().scan_credits(ledger, 4);
            assert_eq!(view_notes.len(), 1, "watch-only scan");
            assert_eq!(AudrenWallet::balances_by_asset(&view_notes).get(&asset).copied(), Some(5));
        };
        assert_only_the_real_payment(&ledger);

        // Entries whose position has no authenticated leaf (mail pages read after the pool, or
        // rewritten by the RPC) carry no commitment to check against and are never credited:
        // neither the forged amount nor extra copies of the real payment.
        for pos in [2u32, 3, 1 << 30, u32::MAX] {
            ledger.mails.push(mail_entry(pos, fake_mail));
            ledger.mails.push(mail_entry(pos, real_mail));
        }
        // Exact duplicates at the real position do not multiply the payment or the channel.
        ledger.mails.push(mail_entry(0, real_mail));
        ledger.mails.push(mail_entry(0, real_mail));
        assert_only_the_real_payment(&ledger);
    }

    #[test]
    fn watch_only_defi_notes_are_hints_until_the_cold_key_authenticates_them() {
        let alice = AudrenWallet::from_seed([0x91u8; 32]);
        let asset = derive_asset_id(&[0x22u8; 32]);
        let bundle = alice.derive_defi_ephemeral([7u8; 12]).unwrap();
        let defi_memo = |global_pos: u32, amount: u64| {
            let mut pt = [0u8; 16];
            pt[0..8].copy_from_slice(&amount.to_le_bytes());
            pt[8..12].copy_from_slice(&asset[0].0.to_le_bytes());
            pt[12..16].copy_from_slice(&asset[1].0.to_le_bytes());
            let mut payload = [0u8; SELF_BACKUP_LEN];
            payload[0..12].copy_from_slice(&bundle.defi_nonce);
            for i in 0..16 {
                payload[12 + i] = pt[i] ^ bundle.mask_dst[i];
            }
            CompactMemoEntry { global_pos, flags: MEMO_FLAG_DEFI_DST, view_tag: bundle.view_tag_dst, payload }
        };
        // Position 0: Alice's real swap output. Position 1: another pool user's note whose DeFi
        // memo replays Alice's public `(defi_nonce, view_tag)` with a mask chosen so that Alice's
        // viewing key decodes 9,000,000,000,000,000.
        let real_amount = 4_200_000u64;
        let real_cm = hash_note_u64(&bundle.ephem_pk, &bundle.dst_rho, real_amount, asset);
        let chain = Chain::new(
            &[real_cm, test_digest(5)],
            &[defi_memo(0, real_amount), defi_memo(1, 9_000_000_000_000_000)],
            &[],
            &[],
        );
        let ledger = chain.ledger(SnapshotFloors::default()).unwrap();

        // Viewing key: both are only hints and neither is a balance.
        let view = alice.read_only_view_key();
        let scan = view.scan_unspent_from_gma(&ledger, &HashSet::new(), 4);
        assert!(scan.notes.is_empty(), "no DeFi note may enter the watch-only balance");
        assert_eq!(scan.unauthenticated_defi_notes.len(), 2);
        assert!(scan.unauthenticated_defi_notes.iter().all(|n| !n.commitment_authenticated));
        let (credits, _) = view.scan_credits(&ledger, 4);
        assert_eq!(credits.len(), 2);
        assert!(AudrenWallet::balances_by_asset(&credits).is_empty());
        assert!(AudrenWallet::balances_by_asset(&scan.unauthenticated_defi_notes).is_empty());

        // Cold key: the real output is authenticated against its leaf, the replay is dropped.
        let (cold, _) = alice.recover_all_from_gma(&ledger, None, 4);
        assert_eq!(cold.len(), 1);
        assert_eq!((cold[0].global_pos, cold[0].amount), (0, real_amount));
        assert!(cold[0].commitment_authenticated && cold[0].ephem_spend_sk.is_some());
        assert_eq!(AudrenWallet::balances_by_asset(&cold).get(&asset).copied(), Some(real_amount as u128));
    }

    #[test]
    fn card_signing_is_deterministic_per_message_and_rejects_rewound_leaves() {
        let alice = AudrenWallet::from_seed([0x91u8; 32]);
        let reclaim = [0x33u8; 32];
        let recipient = [0x55u8; 32];
        let relayer = [0u8; 32];
        let card_at = |persisted_next_tap: u16| alice.derive_spending_card(0, 0, &[0u8; 32], &reclaim, 200, persisted_next_tap);
        let card_pda = card_at(0).address().to_bytes();
        let tap = |card: &mut SpendingCard, leaf: u16, amount: u64| {
            sign_card_tap(card, &card_pda, leaf, &recipient, &relayer, amount, 0, 0, 500, |_| Ok::<_, ()>(()))
        };

        // The same payment signed twice (a retry after a dropped transaction, or on a second
        // device restored from the seed) is the same 896 bytes: one message per one-time leaf.
        let mut card = card_at(0);
        let first = tap(&mut card, 0, 100).unwrap();
        let retry = tap(&mut card_at(0), 0, 100).unwrap();
        assert_eq!(first[..], retry[..]);
        verify_card_sig(HostSha256, &card.card_id, &card_pda, &card.root, 0, 500, &recipient, &relayer, 100, 0, 0, &first)
            .expect("deterministic tap signature verifies");
        assert_eq!(
            first[..16],
            derive_card_tap_rand16(&card.card_seed, &card.card_id, &card_pda, 0, 500, &recipient, &relayer, 100, 0, 0)
        );
        // Every signed field feeds the randomness.
        assert_ne!(
            first[..16],
            derive_card_tap_rand16(&card.card_seed, &card.card_id, &card_pda, 0, 500, &recipient, &relayer, 101, 0, 0)
        );
        assert_ne!(
            first[..16],
            derive_card_tap_rand16(&card.card_seed, &card.card_id, &card_pda, 1, 500, &recipient, &relayer, 100, 0, 0)
        );

        // The signer that produced leaf 0 has advanced and refuses leaf 0 again.
        assert!(tap(&mut card, 0, 101).is_err());
        // A signer restored from the persisted counter (1) refuses the consumed leaf for any
        // message and signs the next one.
        let mut restored = card_at(1);
        assert!(tap(&mut restored, 0, 100).is_err());
        assert!(tap(&mut restored, 0, 101).is_err());
        assert!(tap(&mut restored, 1, 101).is_ok());

        // The counter is handed to the persistence hook before any signature exists; if the
        // hook fails, nothing is signed and the leaf stays unused.
        let mut unpersisted = card_at(0);
        let mut seen = None;
        let res = sign_card_tap(&mut unpersisted, &card_pda, 0, &recipient, &relayer, 100, 0, 0, 500, |next| {
            seen = Some(next);
            Err::<(), &str>("disk full")
        });
        assert_eq!(res.err(), Some(Err("disk full")));
        assert_eq!(seen, Some(1));
        assert_eq!(unpersisted.next_tap(), 0);

        // Same contract for swaps.
        let swap = |card: &mut SpendingCard, min_out: u64| {
            sign_card_swap(
                card, &card_pda, 2, &[1u8; 32], &[2u8; 32], &[0u8; 32], 1_000, min_out, 0, 500, &[3u8; 32], &[4u8; 32],
                |_| Ok::<_, ()>(()),
            )
        };
        let s1 = swap(&mut card_at(2), 900).unwrap();
        let s2 = swap(&mut card_at(2), 900).unwrap();
        assert_eq!(s1[..], s2[..]);
        assert_ne!(s1[..16], swap(&mut card_at(2), 901).unwrap()[..16]);
        verify_card_swap_sig(
            HostSha256, &card.card_id, &card_pda, &card.root, 2, 500, &[1u8; 32], &[2u8; 32], &[0u8; 32],
            1_000, 900, 0, &[3u8; 32], &[4u8; 32], &s1,
        )
        .expect("deterministic swap signature verifies");
        assert!(swap(&mut card_at(3), 900).is_err());
    }

    /// Every signature names a card address, and each key signs one message. An address that some
    /// server returned must not become a second message under the same key.
    #[test]
    fn a_card_signs_only_for_its_own_address_and_destination() {
        let alice = AudrenWallet::from_seed([0x91u8; 32]);
        let (mint, reclaim) = ([0x22u8; 32], [0x33u8; 32]);
        let mut card = alice.derive_spending_card(0, 1, &mint, &reclaim, 200, 0);
        let own = card.address().to_bytes();
        let other_terms = alice.derive_spending_card(0, 1, &mint, &reclaim, 201, 0).address().to_bytes();
        let elsewhere = Address::new_from_array([0x11; 32]);
        let other_program = alice.derive_spending_card(0, 1, &mint, &reclaim, 200, 0).for_program(&elsewhere);
        assert_eq!(other_program.address(), crate::pda::card_pda(&elsewhere, &card.card_id, &card.config_hash).0);

        for foreign in [[0x44; 32], other_terms, other_program.address().to_bytes()] {
            let never = |_: u16| -> Result<(), ()> { panic!("a refused signature must not use up a tap") };
            let b = [1u8; 32];
            assert!(matches!(sign_card_tap(&mut card, &foreign, 0, &b, &b, 1, 0, 0, 500, never), Err(Ok(_))));
            assert!(matches!(card.sign_tap_persisted(HostSha256, &foreign, 0, &b, &b, 1, 0, 0, 500, [7; 16], never), Err(Ok(_))));
            assert!(matches!(sign_card_swap(&mut card, &foreign, 0, &b, &b, &b, 1, 1, 0, 500, &b, &b, never), Err(Ok(_))));
            assert!(matches!(
                card.sign_swap_persisted(HostSha256, &foreign, 0, &b, &b, &b, 1, 1, 0, 500, &b, &b, [7; 16], never),
                Err(Ok(_))
            ));
            assert!(card.sign_reclaim(HostSha256, &foreign, &reclaim).is_err());
        }
        assert!(card.sign_reclaim(HostSha256, &own, &[0x34; 32]).is_err());
        assert_eq!(card.next_tap(), 0);

        let signature = card.sign_reclaim(HostSha256, &own, &reclaim).unwrap();
        audren_prover::verify_card_reclaim_sig(HostSha256, &card.card_id, &own, &card.recovery_root, &reclaim, &signature).unwrap();
        assert!(sign_card_tap(&mut card, &own, 0, &[1; 32], &[0; 32], 1, 0, 0, 500, |_| Ok::<_, ()>(())).is_ok());
        assert!(other_program.sign_reclaim(HostSha256, other_program.address().as_array(), &reclaim).is_ok());
    }

    #[test]
    fn a_reference_is_shown_without_characters_that_change_how_it_reads() {
        let shown = |text: &str| {
            let mut inv_ref = [0u8; INV_REF_LEN];
            inv_ref[..text.len()].copy_from_slice(text.as_bytes());
            inv_ref_text(&inv_ref)
        };
        assert_eq!(shown("INV-2026-01"), "INV-2026-01");
        assert_eq!((shown(""), shown("é 7")), (String::new(), "é 7".to_string()));
        for hidden in [
            '\0', '\n', '\u{1b}', '\u{7f}', '\u{9f}', '\u{61c}', '\u{200b}', '\u{200f}', '\u{2028}', '\u{202e}', '\u{2060}',
            '\u{2069}', '\u{feff}',
        ] {
            assert_eq!(shown(&format!("A{hidden}1")), "A1", "{hidden:?}");
        }
        assert_eq!(inv_ref_text(&[b'A', 0xff, b'1', 0]), "A\u{fffd}1");
    }

    #[test]
    fn caller_supplied_rotation_depth_is_bounded_and_bad_cluster_is_an_error() {
        let alice = AudrenWallet::from_seed([0x91u8; 32]);
        let bob = AudrenWallet::from_seed([0x92u8; 32]);
        let asset = derive_asset_id(&[0u8; 32]);
        let xwing_pk = bob.public_address().xwing_pk;
        let (_, cm, mail, _) =
            send_stealth_xwing_deterministic(&bob.owner_pk(), &xwing_pk, 5, asset, [0u8; INV_REF_LEN], [1u8; 64]).unwrap();
        // One channel plus a Contact-Channel memo that belongs to nobody here: every rotation of
        // the channel is tried against it.
        let stranger = CompactMemoEntry {
            global_pos: 1,
            flags: MEMO_FLAG_CONTACT_CH,
            view_tag: [9, 9, 9],
            payload: [3u8; SELF_BACKUP_LEN],
        };
        let chain = Chain::new(&[cm, test_digest(1)], &[stranger], &[CiphertextMailEntry {
            global_pos: 0,
            kem_mode: KEM_MODE_XWING,
            view_tag: [mail[XWING_CT_LEN], mail[XWING_CT_LEN + 1], mail[XWING_CT_LEN + 2]],
            mail,
        }], &[]);
        let ledger = chain.ledger(SnapshotFloors::default()).unwrap();

        // `u32::MAX` rotations would be ~4 billion ratchet steps per foreign memo; the scan
        // returns because the depth is capped at `MAX_CHANNEL_ROTATIONS`.
        let (notes, channels) = scan_incoming_with_ivk(&bob.incoming_view_key(), &ledger, u32::MAX);
        assert_eq!((notes.len(), channels.len()), (1, 1));
        let (notes, _) = bob.recover_all_from_gma(&ledger, None, u32::MAX);
        assert_eq!(notes.len(), 1);
        assert!(recover_outgoing_contact_channel(
            &[0x11u8; 32], "mainnet-beta", 0, &[0x91u8; 32], &bob.owner_pk(), &xwing_pk, &ledger, u32::MAX,
        )
        .unwrap()
        .is_none());

        // An empty cluster label is reported, not asserted on and not mistaken for an empty result.
        assert!(alice
            .recover_outgoing_contact_channel(&[0x11u8; 32], " ", 0, &bob.owner_pk(), &xwing_pk, &ledger, 8)
            .is_err());
        assert!(derive_sender_bearer_seed(&[0x91u8; 32], &[0x11u8; 32], "", 0, 0).is_err());
        assert!(alice.derive_sender_bearer_seed(&[0x11u8; 32], " \t", 0, 0).is_err());
        assert!(alice.derive_sender_bearer_seed(&[0x11u8; 32], "devnet", 0, 0).is_ok());
    }

    /// Bob's ledger: `dust` first contacts from strangers, then one from a friend who has since paid
    /// again on the rotation epochs `friend_epochs`, between `strangers` memos of other people.
    fn channel_ledger(bob: &AudrenWallet, dust: u8, friend_epochs: &[u32], strangers: u32) -> AudrenLedgerState {
        let asset = derive_asset_id(&[0u8; 32]);
        let mut ledger = Chain::new(&[], &[], &[], &[]).ledger(SnapshotFloors::default()).unwrap();
        for i in 0..=dust {
            let (_, cm, mail, mut friend) = send_stealth_xwing_deterministic(
                &bob.owner_pk(), &bob.public_address().xwing_pk, 1, asset, [0u8; INV_REF_LEN], [i + 1; 64],
            )
            .unwrap();
            ledger.mails.push(mail_entry(ledger.leaves.len() as u32, mail));
            ledger.leaves.push(cm);
            if i < dust {
                continue;
            }
            for (k, &epoch) in friend_epochs.iter().enumerate() {
                while friend.rot_epoch < epoch {
                    friend.rotate();
                }
                let (_, cm, view_tag, payload) = friend
                    .seal_payment_deterministic(CH_DIR_INIT_TO_RESP, [k as u8 + 1; 12], 1_000 + k as u64, asset, [0u8; 11])
                    .unwrap();
                let global_pos = ledger.leaves.len() as u32;
                ledger.memos.push(CompactMemoEntry { global_pos, flags: MEMO_FLAG_CONTACT_CH, view_tag, payload });
                ledger.leaves.push(cm);
            }
        }
        for i in 0..strangers {
            let global_pos = ledger.leaves.len() as u32;
            ledger.memos.push(CompactMemoEntry {
                global_pos,
                flags: MEMO_FLAG_CONTACT_CH,
                view_tag: [9, 9, i as u8],
                payload: [i as u8; SELF_BACKUP_LEN],
            });
            ledger.leaves.push(test_digest(i));
        }
        ledger
    }

    #[test]
    fn a_bearer_link_is_found_by_both_sides_when_it_is_funded_with_its_memo() {
        let sender = AudrenWallet::from_seed([0x77u8; 32]);
        let (pid, mint) = ([0x11u8; 32], [0u8; 32]);
        let asset = derive_asset_id(&mint);
        let (link, seed, owner_pk, raw_rho) = sender.create_sender_bearer_link(&pid, "localnet", 0, 0, &mint).unwrap();
        let found = |ledger: &AudrenLedgerState| {
            let scan = sender.scan_sender_bearer_links(ledger, &pid, "localnet", &HashSet::new(), 0, 64, 20).unwrap();
            let (id, ..) = AudrenWallet::open_bearer_link(&link).unwrap();
            let (claimable, _) = ReadOnlyViewKey::from_fvk(id.export_fvk()).scan_credits(ledger, 0);
            (scan.links.len(), scan.next_unused_index, claimable.iter().map(|n| n.amount).collect::<Vec<_>>())
        };

        // The raw `rho` carries no memo: the note is on chain, but nobody finds it and the index looks free.
        let mut ledger = Chain::new(&[], &[], &[], &[]).ledger(SnapshotFloors::default()).unwrap();
        ledger.leaves.push(hash_note_u64(&owner_pk, &raw_rho, 500, asset));
        assert_eq!(found(&ledger), (0, 0, vec![]));

        // With the memo both sides find it, whichever kind of output carries it.
        for flags in [MEMO_FLAG_DEPOSIT_SB, MEMO_FLAG_SPEND_CHG_SB, MEMO_FLAG_CONTACT_CH] {
            let (rho, cm, view_tag, payload) =
                AudrenWallet::seal_bearer_funding_memo(&seed, 500, asset, [0u8; INV_REF_LEN], None).unwrap();
            assert_ne!(rho, raw_rho);
            assert_eq!(cm, hash_note_u64(&owner_pk, &rho, 500, asset));
            ledger.leaves = vec![cm];
            ledger.memos = vec![CompactMemoEntry { global_pos: 0, flags, view_tag, payload }];
            assert_eq!(found(&ledger), (1, 1, vec![500]));
        }

        // Every call seals a new note; only an explicit nonce repeats one.
        let seal = |amount, nonce| AudrenWallet::seal_bearer_funding_memo(&seed, amount, asset, [0u8; INV_REF_LEN], nonce);
        assert_ne!(seal(500, None).unwrap().0, seal(500, None).unwrap().0);

        // A scan that reaches the last index there is ends there and lists its link once.
        let (_, last_seed, ..) = sender.create_sender_bearer_link(&pid, "localnet", 0, u64::MAX, &mint).unwrap();
        let (_, cm, view_tag, payload) =
            AudrenWallet::seal_bearer_funding_memo(&last_seed, 500, asset, [0u8; INV_REF_LEN], None).unwrap();
        ledger.leaves = vec![cm];
        ledger.memos = vec![CompactMemoEntry { global_pos: 0, flags: MEMO_FLAG_DEPOSIT_SB, view_tag, payload }];
        let scan = sender.scan_sender_bearer_links(&ledger, &pid, "localnet", &HashSet::new(), u64::MAX - 1, 8, 8).unwrap();
        assert_eq!(scan.links.iter().map(|l| l.link_index).collect::<Vec<_>>(), [u64::MAX]);
        assert_eq!(seal(500, Some([1; 12])), seal(500, Some([1; 12])));
        assert!(seal(0, None).is_err());
    }

    fn repeat_amounts(notes: &[RecoveredNote]) -> Vec<u64> {
        notes
            .iter()
            .filter(|n| matches!(n.source, NoteRecoverySource::ContactChannel { .. }))
            .map(|n| n.amount)
            .collect()
    }

    #[test]
    fn dust_channels_cannot_hide_a_repeat_payment_and_a_spent_budget_is_reported() {
        let bob = AudrenWallet::from_seed([0x92u8; 32]);
        // 60 dust channels opened before the friend's, three repeat payments, 20 foreign memos.
        let ledger = channel_ledger(&bob, 60, &[0, 1, 2], 20);

        // One pass over the 61 channels and the friend's next epochs is all it takes to find them,
        // although searching every channel to its depth takes 257 times as much.
        let enough_for_the_friend = ChannelScanLimits { max_rotations: 256, max_trials: 23 * 64 };
        let (notes, channels) = bob.recover_all_from_gma(&ledger, None, enough_for_the_friend);
        assert_eq!(repeat_amounts(&notes), [1_000, 1_001, 1_002]);
        assert_eq!(channels.len(), 61);
        assert!(!channels.complete, "an unfinished search must say so");
        assert!(channels.trials_needed > enough_for_the_friend.max_trials);

        // The reported budget finishes the same search, on every scan surface.
        let full = ChannelScanLimits { max_trials: channels.trials_needed, ..enough_for_the_friend };
        let (notes, channels) = bob.recover_all_from_gma(&ledger, None, full);
        assert_eq!(repeat_amounts(&notes), [1_000, 1_001, 1_002]);
        assert!(channels.complete);
        assert_eq!(channels.trials_needed, full.max_trials);
        let (notes, channels) = scan_incoming_with_ivk(&bob.incoming_view_key(), &ledger, full);
        assert_eq!((repeat_amounts(&notes).len(), channels.complete), (3, true));
        let view = bob.read_only_view_key().scan_unspent_from_gma(&ledger, &HashSet::new(), full);
        assert_eq!((repeat_amounts(&view.notes).len(), view.channels.complete), (3, true));

        // A budget too small to find them all never looks like a finished scan.
        let too_small = ChannelScanLimits { max_rotations: 256, max_trials: 23 * 30 };
        let (notes, channels) = scan_incoming_with_ivk(&bob.incoming_view_key(), &ledger, too_small);
        assert!(repeat_amounts(&notes).is_empty());
        assert!(!channels.complete);

        // The search rotates no channel it found no payment on.
        assert!(channels.iter().all(|ch| ch.rot_epoch == 0));
    }

    #[test]
    fn a_returned_channel_opens_the_latest_payment() {
        let bob = AudrenWallet::from_seed([0x92u8; 32]);
        let ledger = channel_ledger(&bob, 1, &[0, 3, 5], 2);
        let last = ledger.memos.iter().find(|memo| memo.global_pos == 4).unwrap();
        let (_, by_wallet) = bob.recover_all_from_gma(&ledger, None, 8);
        let (_, by_ivk) = scan_incoming_with_ivk(&bob.incoming_view_key(), &ledger, 8);
        let (_, by_fvk) = bob.read_only_view_key().scan_credits(&ledger, 8);
        for channels in [by_wallet, by_ivk, by_fvk] {
            assert_eq!(channels.iter().map(|ch| ch.rot_epoch).collect::<Vec<_>>(), [0, 5]);
            let note = channels[1].open_payment(CH_DIR_INIT_TO_RESP, &last.view_tag, &last.payload, Some(&ledger.leaves[4]));
            assert_eq!(note.map(|n| n.amount), Some(1_002));
        }
    }

    #[test]
    fn repeat_payments_are_followed_past_the_first_window() {
        let bob = AudrenWallet::from_seed([0x92u8; 32]);
        // A window of 4 after each payment reaches 0, 4, 8 and both payments of epoch 12, not 17.
        let ledger = channel_ledger(&bob, 2, &[0, 4, 8, 12, 12, 17], 3);
        let (notes, channels) = bob.recover_all_from_gma(&ledger, None, 4);
        assert_eq!(repeat_amounts(&notes), [1_000, 1_001, 1_002, 1_003, 1_004]);
        assert!(channels.complete);
        // Without payments the search covers epochs 0 to 4.
        let reach = |epoch| repeat_amounts(&bob.recover_all_from_gma(&channel_ledger(&bob, 0, &[epoch], 1), None, 4).0).len();
        assert_eq!((reach(4), reach(5)), (1, 0));
    }

    #[test]
    fn a_scan_stops_at_the_last_epoch_and_names_the_channels_that_reach_it() {
        let bob = AudrenWallet::from_seed([0x92u8; 32]);
        assert_eq!(ChannelScanLimits::from(4), ChannelScanLimits { max_rotations: 4, max_trials: 8_388_608 });
        let scan = |epochs: &[u32], max_rotations: u32| {
            let (notes, channels) = bob.recover_all_from_gma(&channel_ledger(&bob, 1, epochs, 1), None, max_rotations);
            (repeat_amounts(&notes), channels.complete, channels.channels_at_rotation_limit)
        };
        assert_eq!(scan(&[1_000, 1_024, 1_025], 1_024), (vec![1_000, 1_001], true, 1));
        // Asked for more, it looks further, as in the TypeScript SDK.
        assert_eq!(scan(&[1_000, 1_024, 1_025], 1_025), (vec![1_000, 1_001, 1_002], true, 1));
        // A depth of 1,024 after a payment at epoch 1 would include epoch 1,025.
        assert_eq!(scan(&[1], 1_024), (vec![1_000], true, 1));
        assert_eq!(scan(&[0], 1_024), (vec![1_000], true, 0));
        assert_eq!(scan(&[], 1_024), (vec![], true, 0));
    }

    #[test]
    fn every_channel_opened_to_a_recipient_is_reported_with_its_payments() {
        let alice = AudrenWallet::from_seed([0x93u8; 32]);
        let bob = AudrenWallet::from_seed([0x94u8; 32]);
        let pid = [0x11u8; 32];
        let asset = derive_asset_id(&[0x22u8; 32]);
        let bob_xwing = bob.public_address().xwing_pk;
        let mut ledger = Chain::new(&[], &[], &[], &[]).ledger(SnapshotFloors::default()).unwrap();
        // Three first contacts, each followed by two payments on its channel.
        for index in 0..3u8 {
            let base = u64::from(index + 1) * 100;
            let (_, cm, mail, mut channel, used) = alice
                .send_stealth_xwing_seed_recoverable(
                    &pid, "mainnet-beta", 0, &bob.owner_pk(), &bob_xwing, base, asset, *b"INV-0000001", &ledger, None, 0,
                )
                .unwrap();
            assert_eq!(used, u32::from(index));
            ledger.mails.push(mail_entry(ledger.leaves.len() as u32, mail));
            ledger.leaves.push(cm);
            for n in 1..=2u8 {
                let (_, cm, view_tag, payload) = channel
                    .seal_payment_deterministic(CH_DIR_INIT_TO_RESP, [16 * index + n; 12], base + u64::from(n), asset, [0u8; 11])
                    .unwrap();
                ledger.memos.push(CompactMemoEntry { global_pos: ledger.leaves.len() as u32, flags: MEMO_FLAG_CONTACT_CH, view_tag, payload });
                ledger.leaves.push(cm);
                channel.rotate();
            }
        }
        let recover = |max_trials| {
            alice
                .recover_outgoing_contact_channel(
                    &pid, "mainnet-beta", 0, &bob.owner_pk(), &bob_xwing, &ledger, ChannelScanLimits { max_rotations: 8, max_trials },
                )
                .unwrap()
                .expect("three channels")
        };
        let listed = |found: &RecoveredOutgoingContactChannel| -> Vec<(u32, u64, Vec<u64>, bool)> {
            std::iter::once(found)
                .chain(&found.earlier_channels)
                .map(|ch| {
                    assert_eq!(ledger.leaves[ch.first_contact_global_pos as usize], ch.first_contact_note.cm);
                    let repeats = ch.repeat_payments.iter().map(|p| p.note.amount).collect();
                    (ch.channel_index, ch.first_contact_note.amount, repeats, ch.complete)
                })
                .collect()
        };
        let all = recover(DEFAULT_MAX_CHANNEL_TRIALS);
        assert_eq!(
            listed(&all),
            [(2, 300, vec![301, 302], true), (1, 200, vec![201, 202], true), (0, 100, vec![101, 102], true)]
        );
        assert_eq!((all.next_rot_epoch, &all.first_contact_note.inv_ref), (2, b"INV-0000001"));
        assert!(all.earlier_channels.iter().all(|ch| ch.earlier_channels.is_empty()));

        // One budget covers all of them, the channel to pay on first. A cut anywhere shows at the top.
        let newest = 6 + 5 + 8 * 4; // two payments found, then eight empty epochs of the four memos left
        let cut = recover(newest);
        assert_eq!(listed(&cut), [(2, 300, vec![301, 302], false), (1, 200, vec![], false), (0, 100, vec![], false)]);
        assert!(recover(newest + 2 * 43).complete);
        assert!(!recover(newest + 2 * 43 - 1).complete);
    }

    #[test]
    fn recovery_says_whether_the_recipient_reaches_the_next_payment() {
        let alice = AudrenWallet::from_seed([0x95u8; 32]);
        let bob = AudrenWallet::from_seed([0x96u8; 32]);
        let pid = [0x11u8; 32];
        let asset = derive_asset_id(&[0x22u8; 32]);
        let bob_xwing = bob.public_address().xwing_pk;
        let cases: [(&[u32], bool); 7] = [
            (&[], true),
            (&[0, 1], true),
            (&[64], true),
            (&[65], false),
            (&[64, 128], true),
            (&[64, 129], false),
            (&[64, 129, 130], false),
        ];
        for (epochs, expected) in cases {
            let mut ledger = Chain::new(&[], &[], &[], &[]).ledger(SnapshotFloors::default()).unwrap();
            let (_, cm, mail, mut channel, _) = alice
                .send_stealth_xwing_seed_recoverable(
                    &pid, "mainnet-beta", 0, &bob.owner_pk(), &bob_xwing, 1, asset, [0u8; 11], &ledger, None, 0,
                )
                .unwrap();
            ledger.mails.push(mail_entry(0, mail));
            ledger.leaves.push(cm);
            let mut pay = |ledger: &mut AudrenLedgerState, epoch: u32, amount: u64| {
                while channel.rot_epoch < epoch {
                    channel.rotate();
                }
                let (_, cm, view_tag, payload) =
                    channel.seal_payment_deterministic(CH_DIR_INIT_TO_RESP, [7u8; 12], amount, asset, [0u8; 11]).unwrap();
                ledger.memos.push(CompactMemoEntry { global_pos: ledger.leaves.len() as u32, flags: MEMO_FLAG_CONTACT_CH, view_tag, payload });
                ledger.leaves.push(cm);
            };
            for &epoch in epochs {
                pay(&mut ledger, epoch, 5);
            }
            let found = alice
                .recover_outgoing_contact_channel(&pid, "mainnet-beta", 0, &bob.owner_pk(), &bob_xwing, &ledger, 128)
                .unwrap()
                .expect("one channel");
            assert_eq!(found.next_rot_epoch, epochs.last().map_or(0, |last| last + 1));
            assert_eq!(found.recipient_can_follow, expected, "{epochs:?}");
            pay(&mut ledger, found.next_rot_epoch, 77);
            let (seen, _) = scan_incoming_with_ivk(&bob.identity.export_ivk(), &ledger, DEFAULT_CHANNEL_ROTATION_GAP);
            assert_eq!(seen.iter().any(|n| n.amount == 77), expected, "{epochs:?}: what the recipient sees");
        }
    }

    #[test]
    fn a_copied_first_contact_is_not_an_established_channel() {
        let alice = AudrenWallet::from_seed([0x91u8; 32]);
        let bob = AudrenWallet::from_seed([0x92u8; 32]);
        let pid = [0x11u8; 32];
        let asset = derive_asset_id(&[0x22u8; 32]);
        let bob_xwing = bob.public_address().xwing_pk;
        let empty = Chain::new(&[], &[], &[], &[]).ledger(SnapshotFloors::default()).unwrap();
        let send = |ledger: &AudrenLedgerState, index| {
            alice
                .send_stealth_xwing_seed_recoverable(
                    &pid, "mainnet-beta", 0, &bob.owner_pk(), &bob_xwing, 7_000_000_123, asset, *b"INV-7777777", ledger, index, 0,
                )
                .unwrap()
        };
        let recover = |ledger: &AudrenLedgerState| {
            alice
                .recover_outgoing_contact_channel(&pid, "mainnet-beta", 0, &bob.owner_pk(), &bob_xwing, ledger, 8)
                .unwrap()
        };
        let (_, cm0, mail0, _, _) = send(&empty, Some(0));
        let (_, _, mail1, _, _) = send(&empty, Some(1));

        // Someone posts a copy of the index-1 mail with their own deposit, and Alice's own
        // transaction never lands. Bob has no such channel, so Alice must not pay on it.
        let mut copied = empty.clone();
        copied.leaves = vec![test_digest(1)];
        copied.mails = vec![mail_entry(0, mail1)];
        assert!(scan_incoming_with_ivk(&bob.incoming_view_key(), &copied, 8).1.is_empty());
        assert!(recover(&copied).is_none());
        // The index stays used: its key and nonce are public in that copy.
        assert_eq!(send(&copied, None).4, 2);

        // An older channel that Bob does have is the one to pay on. A copy that landed before the
        // genuine mail, or one with a changed body at the genuine position, does not displace it.
        let mut tampered = mail0;
        tampered[STEALTH_XWING_MAIL_LEN - 1] ^= 1;
        copied.leaves.push(cm0);
        copied.mails.extend([mail_entry(0, mail0), mail_entry(1, tampered), mail_entry(1, mail0)]);
        let found = recover(&copied).expect("index 0 is established");
        assert_eq!((found.channel_index, found.first_contact_global_pos), (0, 1));
        copied.mails.pop();
        assert!(recover(&copied).is_none(), "a changed mail opens nothing for the recipient");
    }

    #[test]
    fn unspent_status_of_a_presented_viewing_key_is_not_proven() {
        let bob = AudrenWallet::from_seed([0x92u8; 32]);
        let mut ledger = channel_ledger(&bob, 0, &[], 0);
        ledger.memos.clear();
        let own = bob.read_only_view_key();
        let spent = HashSet::from([own.scan_credits(&ledger, 0).0[0].nullifier.unwrap()]);
        let scan = own.scan_unspent_from_gma(&ledger, &spent, 0);
        assert!(scan.notes.is_empty() && scan.spent_status_proven);

        // The same key with another `nk` shows the spent note as unspent.
        let mut raw = decode_fvk(&own.fvk_bech32()).unwrap();
        let nk_at = (0..=raw.len() - 32)
            .find(|&i| raw[i..i + 32] == digest_to_bytes(&own.nk()))
            .expect("the key carries nk");
        raw[nk_at..nk_at + 32].copy_from_slice(&digest_to_bytes(&test_digest(1)));
        let forged = ReadOnlyViewKey::from_bech32(&encode_fvk(&raw)).unwrap();
        assert_eq!(forged.full_address(), own.full_address());
        let scan = forged.scan_unspent_from_gma(&ledger, &spent, 0);
        assert_eq!(scan.notes.len(), 1);
        assert!(!scan.spent_status_proven, "nobody can tell this from an unspent note");
        // An honest key that travelled as text cannot be told apart either.
        let honest = ReadOnlyViewKey::from_bech32(&own.fvk_bech32()).unwrap();
        assert!(!honest.scan_unspent_from_gma(&ledger, &spent, 0).spent_status_proven);
    }

    #[test]
    fn a_card_matches_only_with_its_own_tap_root_and_its_clusters_numbers() {
        let alice = AudrenWallet::from_seed([0x91u8; 32]);
        let mint = [0x22u8; 32];
        let reclaim = [0x33u8; 32];
        let account = |card: &PqSpendingCard, wots_root: [u8; 32]| ParsedCardAccount {
            card_id: card.card_id,
            wots_root,
            asset_kind: 1,
            decimals: 6,
            card_bump: 0,
            next_tap: 0,
            mint_key: mint,
            tok_prog_key: [0x44u8; 32],
            recovery_root: card.recovery_root,
            reclaim_dest: reclaim,
            inactivity_slots: 864_000,
            reclaim_after_slot: 0,
            card_ata_key: [0x55u8; 32],
            config_hash: compute_card_config_hash(
                HostSha256, 1, &mint, &wots_root, &card.recovery_root, &reclaim, 864_000,
            ),
        };
        let mainnet_card = alice.derive_spending_card(3, 1, &mint, &reclaim, 864_000, 0);
        let devnet_card = alice.derive_spending_card(1_000_003, 1, &mint, &reclaim, 864_000, 0);
        let nonce = |parsed: &ParsedCardAccount, cluster: &str, offsets: Option<&[u64]>| {
            alice.match_card_account(parsed, cluster, 8, offsets).map(|m| m.effective_card_nonce)
        };

        // Someone else's tap root under Alice's public card id, recovery root and destination: a
        // consistent account at its own address, whose taps they can sign.
        let genuine = account(&mainnet_card, mainnet_card.root);
        for wots_root in [[0x66u8; 32], [0x67u8; 32]] {
            assert_eq!(nonce(&account(&mainnet_card, wots_root), "mainnet-beta", None), None);
        }
        assert_eq!(nonce(&genuine, "mainnet-beta", None), Some(3));

        // A reclaim signature names no cluster. On devnet a mainnet card number never matches, so
        // no devnet flow can produce the signature that is valid for the mainnet card.
        for offsets in [None, Some(&[0u64][..]), Some(&[1_000_000, 0][..])] {
            assert_eq!(nonce(&genuine, "devnet", offsets), None);
        }
        let on_devnet = account(&devnet_card, devnet_card.root);
        assert_eq!(nonce(&on_devnet, "devnet", None), Some(1_000_003));
        assert_eq!(nonce(&on_devnet, " Devnet ", Some(&[999_999])), Some(1_000_003));
        assert_eq!(nonce(&on_devnet, "mainnet-beta", None), None);
        // A label that is no cluster must not fall back to mainnet numbers.
        assert_eq!(nonce(&genuine, "devnt", None), None);
        assert_eq!(nonce(&genuine, "", None), None);
        // Every cluster has its own numbers, and an offset cannot reach into those of another.
        for (cluster, numbers) in
            [("mainnet", 0..=999_999), ("devnet", 1_000_000..=1_999_999), ("localhost", 2_000_000..=u64::MAX)]
        {
            assert_eq!(cluster_card_nonces(cluster), Some(numbers.clone()));
            assert_eq!(cluster_card_nonce_offset(cluster), Ok(*numbers.start()));
        }
        assert_eq!(cluster_card_nonces("testnet"), None);
        assert!(cluster_card_nonce_offset("testnet").is_err());
        let local_card = alice.derive_spending_card(2_000_003, 1, &mint, &reclaim, 864_000, 0);
        let on_localnet = account(&local_card, local_card.root);
        assert_eq!(nonce(&on_localnet, "localnet", None), Some(2_000_003));
        for (account, own) in [(&genuine, "mainnet-beta"), (&on_devnet, "devnet"), (&on_localnet, "localnet")] {
            for cluster in ["mainnet-beta", "devnet", "localnet"] {
                let found = nonce(account, cluster, Some(&[0, 1_000_000, 2_000_000]));
                assert_eq!(found.is_some(), cluster == own, "{own} card on {cluster}");
            }
        }
    }

    #[test]
    fn native_sol_spending_card_canonicalizes_to_zero_mint_only() {
        let seed = [0x44u8; 32];
        let wallet = AudrenWallet::from_seed(seed);
        let reclaim = [0x99u8; 32];
        let wsol_mint: [u8; 32] = [
            0x06, 0x9b, 0x88, 0x57, 0xfe, 0xab, 0x81, 0x84, 0xfb, 0x68, 0x7f, 0x63, 0x46, 0x18, 0xc0, 0x35,
            0xda, 0xc4, 0x39, 0xdc, 0x1a, 0xeb, 0x3b, 0x55, 0x98, 0xa0, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x01,
        ];

        let c_zero = wallet.derive_spending_card(0, 0, &[0u8; 32], &reclaim, 432_000, 0);
        let c_wsol = wallet.derive_spending_card(0, 0, &wsol_mint, &reclaim, 432_000, 0);
        assert_eq!(c_zero.card_id, c_wsol.card_id, "native SOL derive_spending_card must canonicalize WSOL_MINT to ZERO32");
        assert_eq!(c_zero.root, c_wsol.root);

        let canon_cfg_hash = compute_card_config_hash(
            HostSha256,
            0,
            &[0u8; 32],
            &c_zero.root,
            &c_zero.recovery_root,
            &reclaim,
            432_000,
        );
        let parsed = ParsedCardAccount {
            card_id: c_zero.card_id,
            wots_root: c_zero.root,
            asset_kind: 0,
            decimals: 9,
            card_bump: 0,
            next_tap: 0,
            mint_key: [0u8; 32],
            tok_prog_key: [0u8; 32],
            recovery_root: c_zero.recovery_root,
            reclaim_dest: reclaim,
            inactivity_slots: 432_000,
            reclaim_after_slot: 0,
            card_ata_key: [0u8; 32],
            config_hash: canon_cfg_hash,
        };
        let matched = match_card_account_to_seed(&seed, &parsed, "mainnet-beta", 4, Some(&[0]))
            .expect("canonical native SOL card must recover from master seed");
        assert_eq!(matched.display_card_nonce, 0);
        assert_eq!(matched.effective_card_nonce, 0);
        let resumed = wallet
            .derive_spending_card_for_id(0, 0, &[0u8; 32], &reclaim, 432_000, &c_zero.card_id, 0)
            .expect("derive_spending_card_for_id must resume canonical native SOL card");
        assert_eq!(resumed.card_id, c_zero.card_id);
        assert_eq!(resumed.root, c_zero.root);

        // Non-canonical WSOL_MINT-derived native SOL card_id must be rejected.
        let cn = 0u64.to_le_bytes();
        let card_seed = sha256_slices(&[b"AUDR-CARD-SEED|", &seed, &cn]);
        let rec_seed = sha256_slices(&[b"AUDR-CARD-RECOVER|", &seed, &cn]);
        let nonce32 = sha256_slices(&[b"AUDR-CARD-NONCE|", &cn]);
        let non_canon_id = derive_card_id(HostSha256, &card_seed, &rec_seed, &nonce32, 0, &wsol_mint, &reclaim, 432_000);
        assert!(wallet.derive_spending_card_for_id(0, 0, &[0u8; 32], &reclaim, 432_000, &non_canon_id, 0).is_err());
    }

    #[test]
    fn plan_proof_chunks_respects_solana_realloc_limits() {
        let proof = vec![9u8; 20_480];
        let (chunks, inline) = crate::ix::plan_proof_chunks(&proof, 12_000, 0).expect("chunk plan");
        assert!(inline.is_empty());
        let sizes: Vec<(usize, usize)> = chunks.iter().map(|(off, bytes)| (*off, bytes.len())).collect();
        assert_eq!(sizes, vec![(0, 10_192), (10_192, 10_240), (20_432, 48)]);
        assert!(
            crate::ix::plan_proof_chunks(&vec![9u8; 32_769], 10_240, 0).is_err(),
            "buffered proofs > 32,768 B must be rejected"
        );
    }
}
