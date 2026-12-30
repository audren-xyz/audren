//! `audren-client`: Rust SDK for **Audren** (protocol version 2).
//!
//! - Three kinds of keys: `AudrenWallet` (cold `spend_sk`), the watch-only `ReadOnlyViewKey` (`audfvk1...`, which carries a
//!   proof that its nullifier key belongs to the wallet) and the merchant `IncomingViewingKey` (`audivk1...`)
//! - Ledger from plain `getMultipleAccounts` reads, without an indexer (`trees::AudrenLedgerState::from_gma_verified`)
//! - Receiving directory: verified keys for a Solana address or an Audren address (`directory`)
//! - Hybrid X-Wing first payments (`ML-KEM-768 + X25519`, `1,166 B`) that open a Contact Channel for later ones (`55 B`),
//!   all found again from the seed
//! - One-time keys for private swaps, with recovery of outputs and refunds, and a key that cancels a swap
//! - Spending Cards with 1,024 WOTS+ signatures (`0x0C`/`0x0F`/`0x11`/`0x12`), found again from the seed
//! - Payment receipts, disclosure bundles and balance proofs (`disclosure`)
//! - PDA derivations (`pda`) and builders for the instructions `0x01..=0x17` (`ix`)

pub mod directory;
pub mod disclosure;
pub mod ix;
pub mod pda;
pub mod trees;

pub use audren_core;
pub use audren_prover;
pub use audren_stark_core;

use std::cmp::Reverse;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::ops::Deref;

use audren_core::{
    ASSET_NATIVE_SOL, ASSET_TOKEN_2022, CARD_FLAG_RE_SHIELD, CARD_PROOF_LEN, CARD_RECLAIM_SIG_LEN, INV_REF_LEN, MEMO_FLAG_CONTACT_CH, MEMO_FLAG_DEFI_DST,
    MEMO_FLAG_DEFI_REFUND, MEMO_FLAG_DEPOSIT_SB, MEMO_FLAG_SPEND_CHG_SB, SELF_BACKUP_LEN, STEALTH_XWING_MAIL_LEN,
    VIEW_TAG_LEN, XWING_CT_LEN,
};
use audren_prover::{
    address::{
        decode_bearer_link, decode_fvk, decode_ivk, encode_bearer_link, encode_compact_address,
        encode_full_address, encode_fvk, encode_ivk,
    },
    ct_eq_3, derive_bearer_note_keys, derive_card_id, digest_to_bytes, hash_nullifier_checked, open_card_number,
    prove_fvk, sha256_slices, verify_fvk, AudrenIdentity, AudrenPublicAddress, ContactChannel, Digest,
    EphemeralDefiBundle, FullViewingKey, HostSha256, IncomingViewingKey, Kb, PqSpendingCard, XWingScanner,
    CH_DIR_INIT_TO_RESP,
};
pub use audren_prover::{AssetRef, CardSwap, CardTap, CardTerms};
use audren_stark_core::fill_os_random;
pub use audren_stark_core::wallet::card_pq::compute_card_swap_reshield_dst;
use audren_stark_core::wallet::pq_wallet::{send_stealth_xwing_deterministic, DecryptedNote};
use sha2::{Digest as Sha2Digest, Sha256};
use solana_address::Address;
use zeroize::{Zeroize, Zeroizing};

use crate::ix::CardPublic;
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
    /// from the pool's own vault ([`crate::trees::asset_named_by_vaults`]), not from a list
    /// of ids alone.
    pub asset_id: [Kb; 2],
    pub rho: Digest,
    pub cm: Digest,
    /// Optional 88-bit encrypted invoice reference (from SelfBackup, X-Wing mail, or Contact Channel).
    /// Bytes the payer chose; show them with [`inv_ref_text`]. In the wallet's own change (`SelfChange`) they are not a
    /// reference to show: there they are the salt of the first contact the payment made ([`FirstContact::salt`]).
    pub inv_ref: [u8; INV_REF_LEN],
    /// Set when the note was found with `nk`: by the wallet or by its [`ReadOnlyViewKey`].
    pub nullifier: Option<[u8; 32]>,
    /// The one-time spending key of a swap's output or refund. Set only when the wallet itself found the note.
    pub ephem_spend_sk: Option<Digest>,
    /// The one-time nullifier key of a swap's output or refund. The wallet and its [`ReadOnlyViewKey`] both have it.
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

/// A watch-only `FullViewingKey`: finds incoming mails, Contact Channel payments, SelfBackup deposits and changes, and
/// DeFi outputs and refunds, and tells spent notes from unspent ones with `nk`. It cannot spend.
///
/// A key read from text ([`Self::from_bech32`]) comes with a proof that its `nk` belongs to its `owner_pk`, so its
/// spent status is proven too. The proof does not cover the keys that open the notes: whoever hands out wrong ones hides
/// notes. What a verified key shows is real, but it may not be everything.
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
    /// For a key derived in this process, or one that [`audren_prover::verify_fvk`] returned. Bytes from anybody else
    /// prove nothing: with a wrong `nk` in them, spent notes look unspent.
    pub fn from_fvk(fvk: FullViewingKey) -> Self {
        Self { fvk }
    }

    /// Reads an `audfvk1…` key somebody presented, and verifies its proof.
    pub fn from_bech32(encoded: &str) -> Result<Self, &'static str> {
        let (raw, proof) = decode_fvk(encoded.trim()).ok_or("invalid audfvk1 Bech32m key")?;
        Ok(Self::from_fvk(verify_fvk(&raw, &proof)?))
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

    pub fn ivk_bech32(&self) -> String {
        encode_ivk(&self.fvk.ivk.to_bytes())
    }

    pub fn export_ivk(&self) -> IncomingViewingKey {
        self.fvk.export_ivk()
    }

    /// The short address (`aud1…`) of a wallet whose keys are registered under `dir_owner`.
    pub fn compact_address(&self, dir_owner: &[u8; 32]) -> String {
        encode_compact_address(&directory::key_id(&self.fvk.public_address()), dir_owner)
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
    /// `notes` holds only commitment-authenticated unspent notes, so they are a verified balance; the wallet may have more.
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
        WatchOnlyScan { notes, unauthenticated_defi_notes, channels }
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
}

impl std::fmt::Debug for WatchOnlyScan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchOnlyScan")
            .field("notes", &self.notes.len())
            .field("unauthenticated_defi_notes", &self.unauthenticated_defi_notes.len())
            .field("channels", &self.channels.len())
            .field("channels_complete", &self.channels.complete)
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

/// Scans with an `IncomingViewingKey` (`audivk1...`), the key a merchant gives to a till: it finds incoming payments and their
/// references. It can neither spend nor see the wallet's own change.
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

/// Where the keys derived from a seed are for. They differ for every program, cluster and epoch, so one seed used on
/// devnet and on mainnet never has the same key twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyScope<'a> {
    pub program_id: &'a [u8; 32],
    /// Cluster name (`"mainnet-beta"`, `"devnet"`, `"localnet"`) or genesis hash. [`pda::canonical_cluster_name`] makes one
    /// name of all spellings of mainnet and devnet. Write the name of any other cluster always the same way: other text gives
    /// other keys.
    pub cluster: &'a str,
    pub epoch: u32,
}

impl KeyScope<'_> {
    /// `program_id | length of the canonical cluster name (u16) | that name | epoch (u32)`
    fn to_bytes(self) -> Result<Vec<u8>, &'static str> {
        let cluster = pda::canonical_cluster_name(self.cluster).as_bytes();
        let len = u16::try_from(cluster.len()).ok().filter(|len| *len > 0);
        let len = len.ok_or("cluster must be a name of 1 to 65535 bytes (\"mainnet-beta\", \"devnet\")")?;
        Ok([&self.program_id[..], &len.to_le_bytes(), cluster, &self.epoch.to_le_bytes()].concat())
    }

    fn check_ledger(&self, ledger: &AudrenLedgerState) -> Result<(), &'static str> {
        if self.epoch == ledger.epoch {
            Ok(())
        } else {
            Err("the ledger is of another epoch than the scope")
        }
    }
}

/// Domain tag of the seed of the sender's `n`-th claim link.
pub const DOM_BEARER_SENDER_SEED: &[u8] = b"AUDR-BEARER-SENDER-V3|";

/// The 32-byte `bearer_seed` of a sender's `link_index`-th claim link in `scope`, from the wallet seed alone.
pub fn derive_sender_bearer_seed(
    master_seed: &[u8; 32],
    scope: &KeyScope<'_>,
    link_index: u64,
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let scope = scope.to_bytes()?;
    Ok(Zeroizing::new(sha256_slices(&[DOM_BEARER_SENDER_SEED, &scope, master_seed, &link_index.to_le_bytes()])))
}

/// Result of scanning an `AudrenLedgerState` for outbound seed-derived Bearer Claim Links.
#[derive(Debug)]
pub struct SenderBearerScanResult {
    pub links: Vec<DiscoveredBearerLink>,
    /// One past the highest index found, or `start_index`. The very last index has none after it.
    pub next_unused_index: u64,
}

/// How many unused indexes in a row end a claim link scan, unless the caller has a reason for another number. A wallet skips the
/// index of a link whose funding may still land, so one restored from its seed can meet a run of unused ones before the next
/// funded link.
pub const BEARER_LINK_GAP_LIMIT: u64 = 100;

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

    /// The short address (`aud1…`) of this wallet. It works once the wallet's keys are registered under `dir_owner`
    /// ([`ix::ix_register_stealth_dir`]).
    pub fn compact_address(&self, dir_owner: &[u8; 32]) -> String {
        encode_compact_address(&directory::key_id(&self.public_address()), dir_owner)
    }

    pub fn full_address(&self) -> String {
        encode_full_address(&digest_to_bytes(&self.identity.owner_pk), &self.identity.public_address().xwing_pk)
    }

    /// The full viewing key as text (`audfvk1…`), with the proof that it is this wallet's. Takes as long as one spend proof.
    /// Whoever gets it sees every note, past and future, for good: it cannot be taken back.
    pub fn fvk_bech32(&self) -> Result<String, &'static str> {
        Ok(encode_fvk(&self.identity.fvk.to_bytes(), &prove_fvk(&self.identity)?))
    }

    pub fn ivk_bech32(&self) -> String {
        encode_ivk(&self.identity.fvk.ivk.to_bytes())
    }

    /// The key that shows everything and cannot spend.
    pub fn read_only_view_key(&self) -> ReadOnlyViewKey {
        ReadOnlyViewKey::from_fvk(self.identity.export_fvk())
    }

    /// The key that shows incoming payments only.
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

    /// Fresh one-time keys for one private swap (OS CSPRNG).
    pub fn derive_defi_ephemeral_random(&self) -> Result<EphemeralDefi, &'static str> {
        let mut defi_nonce = [0u8; 12];
        fill_os_random(&mut defi_nonce).map_err(|_| "OS CSPRNG unavailable")?;
        self.derive_defi_ephemeral(defi_nonce)
    }

    /// The one-time keys of the swap with this nonce. Use a nonce for one swap only.
    pub fn derive_defi_ephemeral(&self, defi_nonce: [u8; 12]) -> Result<EphemeralDefi, &'static str> {
        let bundle = self.identity.derive_defi_ephemeral(defi_nonce)?;
        let spend_sk = Zeroizing::new(digest_to_bytes(&self.identity.spend_sk));
        Ok(EphemeralDefi {
            bundle,
            escrow_salt: sha256_slices(&[b"AUDR-DEFI-SALT|", &*spend_sk, &defi_nonce]),
            cancel_key: Zeroizing::new(sha256_slices(&[b"AUDR-DEFI-CANCEL|", &*spend_sk, &defi_nonce])),
        })
    }

    /// The keys of an open swap ticket, from the seed and the ticket alone: what [`ix::ix_settle_defi_escrow`] needs to
    /// cancel it. `None` when the ticket is not this wallet's.
    pub fn defi_ephemeral_of_ticket(&self, ticket: &ParsedDefiTicket) -> Option<EphemeralDefi> {
        let keys = self.derive_defi_ephemeral(ticket.defi_nonce).ok()?;
        (keys.escrow_salt == ticket.escrow_salt && keys.cancel_hash() == ticket.cancel_hash).then_some(keys)
    }

    /// A new Spending Card with a random number. It exists on chain after [`ix::ix_init_spending_card`] with
    /// [`SpendingCard::public`], and [`Self::find_spending_cards`] then finds it again from the seed.
    pub fn new_spending_card(&self, terms: &CardTerms<'_>) -> Result<SpendingCard, &'static str> {
        let mut number = [0u8; 8];
        fill_os_random(&mut number).map_err(|_| "OS CSPRNG unavailable")?;
        self.spending_card(u64::from_le_bytes(number), terms, 0)
    }

    /// The wallet's Card with this number and these terms.
    ///
    /// `next_tap` is the next free signature as the device saved it. It must never be lower than what was signed before: two
    /// messages under one one-time key let anybody who sees both forge a third.
    pub fn spending_card(
        &self,
        card_number: u64,
        terms: &CardTerms<'_>,
        next_tap: u16,
    ) -> Result<SpendingCard, &'static str> {
        if terms.asset_kind > ASSET_TOKEN_2022 {
            return Err("the asset kind of a Card is 0 (native SOL), 1 (SPL Token) or 2 (Token-2022)");
        }
        if (terms.asset_kind == ASSET_NATIVE_SOL) != (*terms.mint == [0; 32]) {
            return Err("a Card for native SOL has a zero mint, and only that one");
        }
        Ok(SpendingCard {
            signer: PqSpendingCard::new(HostSha256, &self.master_seed, card_number, terms, next_tap),
            program_id: *terms.program_id,
            cluster_id: *terms.cluster_id,
            asset_kind: terms.asset_kind,
            mint: *terms.mint,
            inactivity_slots: terms.inactivity_slots,
        })
    }

    /// This wallet's own Cards among `accounts`: all `CardAccount`s of the program, read without telling the RPC which ones
    /// are of interest.
    ///
    /// Anyone can create an account that repeats everything public about a Card but the root of its keys, and so could
    /// spend what is loaded onto it. A Card is returned only when an account has exactly the configuration this seed derives,
    /// that root included, and [`SpendingCard::address`] is computed from it. Pay, load and reclaim only that address.
    ///
    /// Each Card starts at the `next_tap` of its account, which is only as trustworthy as the RPC. Raise it to the value the
    /// device saved ([`SpendingCard::advance_min_tap`]) before signing.
    ///
    /// One hash per foreign Card. An own Card takes about 573,000, once, however many copies of it exist.
    pub fn find_spending_cards(
        &self,
        program_id: &[u8; 32],
        cluster_id: &[u8; 32],
        accounts: &[ParsedCardAccount],
    ) -> Vec<SpendingCard> {
        let mut own: BTreeMap<[u8; 32], (SpendingCard, bool)> = BTreeMap::new();
        for account in accounts {
            let (card, on_chain) = match own.entry(account.card_id) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    let terms = CardTerms {
                        program_id,
                        cluster_id,
                        asset_kind: account.asset_kind,
                        mint: &account.mint_key,
                        reclaim_dest: &account.reclaim_dest,
                        inactivity_slots: account.inactivity_slots,
                    };
                    let card = open_card_number(HostSha256, &self.master_seed, &account.card_id, &account.hint)
                        .filter(|n| derive_card_id(HostSha256, &self.master_seed, *n, &terms) == account.card_id)
                        .and_then(|n| self.spending_card(n, &terms, 0).ok());
                    let Some(card) = card else { continue };
                    entry.insert((card, false))
                }
            };
            if account.config_hash == *card.config_hash() {
                card.advance_min_tap(account.next_tap);
                *on_chain = true;
            }
        }
        own.into_values().filter_map(|(card, on_chain)| on_chain.then_some(card)).collect()
    }

    /// The seed of this wallet's `link_index`-th claim link (see [`derive_sender_bearer_seed`]).
    pub fn derive_sender_bearer_seed(
        &self,
        scope: &KeyScope<'_>,
        link_index: u64,
    ) -> Result<Zeroizing<[u8; 32]>, &'static str> {
        derive_sender_bearer_seed(&self.master_seed, scope, link_index)
    }

    /// Create a seed-recoverable outbound Bearer Claim Link (`audb1...`) at `link_index` in `scope`. Returns `(link, bearer_seed, owner_pk, rho)`;
    /// both the link string and the seed are bearer spend authority over the funded note.
    ///
    /// Fund it with [`Self::seal_bearer_funding_memo`], **not** with the returned `rho`: a note without
    /// that memo is found neither by [`Self::scan_sender_bearer_links`] nor by the person who opens the
    /// link, and the scan then hands out the same `link_index` again. Two people would hold one link.
    #[allow(clippy::type_complexity)]
    pub fn create_sender_bearer_link(
        &self,
        scope: &KeyScope<'_>,
        link_index: u64,
        asset: &AssetRef,
    ) -> Result<(String, Zeroizing<[u8; 32]>, Digest, Digest), &'static str> {
        let seed = self.derive_sender_bearer_seed(scope, link_index)?;
        let (link, owner_pk, rho) = Self::create_bearer_link(*seed, asset);
        Ok((link, seed, owner_pk, rho))
    }

    /// Scan `AudrenLedgerState` for outbound seed-derived Bearer Claim Links (`link_index = start_index..`) of `scope`.
    /// Uses BIP-44 style gap tracking over ALL funded notes (claimed OR unclaimed) so claimed links never
    /// hide later unclaimed links.
    ///
    /// The scan ends after `gap_limit` unused indexes in a row ([`BEARER_LINK_GAP_LIMIT`]), and for no other reason: one cut short
    /// could name an index as unused that is in use, and whoever holds that link would get the second payment too. Only money
    /// paid to a link of this seed makes it longer.
    ///
    /// Only links funded with [`Self::seal_bearer_funding_memo`] can be found. The index of a link funded
    /// any other way still looks unused.
    ///
    /// `spent_nullifiers` must be the authenticated set returned by
    /// [`AudrenLedgerState::reconstruct_imt_from_nf_pages`]; a link is reported claimable when at
    /// least one of its notes is absent from that set.
    ///
    /// The memos are authenticated by `PoolConfig.memo_chain_head`, but only as well as the RPC that served the
    /// `PoolConfig`: a stale or dishonest one can still hide links and so lower `next_unused_index`. A wallet that creates
    /// links must persist the highest `link_index` it has used and never go below it.
    pub fn scan_sender_bearer_links(
        &self,
        ledger: &AudrenLedgerState,
        scope: &KeyScope<'_>,
        spent_nullifiers: &HashSet<[u8; 32]>,
        start_index: u64,
        gap_limit: u64,
    ) -> Result<SenderBearerScanResult, &'static str> {
        scope.check_ledger(ledger)?;
        if gap_limit == 0 {
            return Err("gap_limit must be at least 1");
        }
        let mut found = Vec::new();
        let mut gap = 0u64;
        let mut next_unused_index = start_index;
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
        for link_index in start_index..=u64::MAX {
            if gap == gap_limit {
                break;
            }
            let bearer_seed = self.derive_sender_bearer_seed(scope, link_index)?;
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
                continue;
            }
            let bearer_wallet = AudrenWallet::from_seed(*id_seed);
            let (all_notes, _) = bearer_wallet.recover_all_from_gma(ledger, None, 0);
            if all_notes.is_empty() {
                gap += 1;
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
        })
    }

    /// Makes a claim link (`audb1...`), with the `(owner_pk, rho)` of its note. Whoever has the link has the money.
    /// Fund it with [`Self::seal_bearer_funding_memo`], not with the returned `rho`: without that memo
    /// the person who opens the link does not find the note.
    pub fn create_bearer_link(
        bearer_seed: [u8; 32],
        asset: &AssetRef,
    ) -> (String, Digest, Digest) {
        let asset = asset.id();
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

    /// Pays somebody for the first time (see [`send_first_contact`]).
    pub fn send_first_contact(
        &self,
        scope: &KeyScope<'_>,
        recipient: &AudrenPublicAddress,
        amount: u64,
        asset_id: [Kb; 2],
        inv_ref: [u8; INV_REF_LEN],
    ) -> Result<FirstContact, &'static str> {
        send_first_contact(scope, &self.master_seed, recipient, amount, asset_id, inv_ref)
    }

    /// Finds the Contact Channel this wallet opened to a recipient, from its seed and the ledger alone (see
    /// [`recover_outgoing_contact_channel`]). The salts come from the wallet's own change notes. A payment without change
    /// left none on chain, so pass those from a wallet backup as `backup_salts`.
    pub fn recover_outgoing_contact_channel(
        &self,
        scope: &KeyScope<'_>,
        recipient: &AudrenPublicAddress,
        backup_salts: &[[u8; INV_REF_LEN]],
        ledger: &AudrenLedgerState,
        limits: impl Into<ChannelScanLimits>,
    ) -> Result<Option<RecoveredOutgoingContactChannel>, &'static str> {
        let own_change = ledger.memos.iter().filter(|memo| memo.flags == MEMO_FLAG_SPEND_CHG_SB).filter_map(|memo| {
            let leaf_cm = ledger.leaves.get(memo.global_pos as usize)?;
            Some(self.identity.fvk.open_self_backup(&memo.view_tag, &memo.payload, Some(leaf_cm))?.inv_ref)
        });
        let salts: Vec<_> = own_change.chain(backup_salts.iter().copied()).collect();
        recover_outgoing_contact_channel(scope, &self.master_seed, recipient, &salts, ledger, limits)
    }
}

/// One-time keys of one private swap. The parts that go on chain or into the proof are reached through `Deref`.
pub struct EphemeralDefi {
    bundle: EphemeralDefiBundle,
    /// Part of the escrow's address. Public once the swap is sent, and not before: an address that was only quoted can then
    /// not be linked to the note.
    pub escrow_salt: [u8; 32],
    /// Ends an open swap at once ([`ix::SettleAction::Cancel`]). Secret until then.
    pub cancel_key: Zeroizing<[u8; 32]>,
}

impl EphemeralDefi {
    /// What the ticket stores of [`Self::cancel_key`].
    pub fn cancel_hash(&self) -> [u8; 32] {
        sha256_slices(&[b"AUDR-TKT-CANCEL|", &*self.cancel_key])
    }
}

impl Deref for EphemeralDefi {
    type Target = EphemeralDefiBundle;

    fn deref(&self) -> &Self::Target {
        &self.bundle
    }
}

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

/// Why a Card signed nothing. No leaf was used up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardSignError<E> {
    /// The program refuses such a payment or swap, for this reason ([`ix::check_card_tap`], [`ix::check_card_swap`]).
    Refused(&'static str),
    /// The leaf was used before, or the Card has no such leaf.
    LeafUsed,
    /// `persist` failed.
    NotSaved(E),
}

impl<E> From<audren_prover::CardSignError<E>> for CardSignError<E> {
    fn from(err: audren_prover::CardSignError<E>) -> Self {
        match err {
            audren_prover::CardSignError::LeafUsed => Self::LeafUsed,
            audren_prover::CardSignError::NotSaved(err) => Self::NotSaved(err),
        }
    }
}

/// An own Spending Card: its signer and the terms its address commits to.
///
/// Each of the 1,024 leaves of a Card signs one message, and two messages under one leaf let anybody who sees both forge a
/// third. So every signature names the Card by its `config_hash`, which the signer computes from its own keys and terms,
/// and no method takes an address. A Card with the same number on another cluster or program has other keys. The read-only
/// parts of [`PqSpendingCard`] are reached through `Deref`.
pub struct SpendingCard {
    signer: PqSpendingCard,
    program_id: [u8; 32],
    cluster_id: [u8; 32],
    asset_kind: u8,
    mint: [u8; 32],
    inactivity_slots: u64,
}

impl Deref for SpendingCard {
    type Target = PqSpendingCard;

    fn deref(&self) -> &Self::Target {
        &self.signer
    }
}

impl std::fmt::Debug for SpendingCard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpendingCard").field("address", &self.address()).field("secrets", &"<REDACTED>").finish()
    }
}

impl SpendingCard {
    pub fn terms(&self) -> CardTerms<'_> {
        CardTerms {
            program_id: &self.program_id,
            cluster_id: &self.cluster_id,
            asset_kind: self.asset_kind,
            mint: &self.mint,
            reclaim_dest: self.signer.reclaim_dest(),
            inactivity_slots: self.inactivity_slots,
        }
    }

    /// What [`ix::ix_init_spending_card`] and [`ix::ix_card_sweep_closed`] need.
    pub fn public(&self) -> CardPublic<'_> {
        CardPublic {
            terms: self.terms(),
            card_id: self.signer.card_id(),
            wots_root: self.signer.wots_root(),
            recovery_root: self.signer.recovery_root(),
            hint: self.signer.hint(),
        }
    }

    /// The Card's address: the only one to load, pay from and reclaim.
    pub fn address(&self) -> Address {
        let program_id = Address::new_from_array(self.program_id);
        crate::pda::card_pda(&program_id, self.signer.card_id(), self.signer.config_hash()).0
    }

    /// Where the Card's money is: the Card itself for SOL, else its token account.
    pub fn funding_address(&self) -> Address {
        let card = self.address();
        if self.asset_kind == ASSET_NATIVE_SOL {
            card
        } else {
            pda::card_ata_pda(&Address::new_from_array(self.program_id), &card).0
        }
    }

    /// Raises the next free leaf, for example to the value the device saved. Never lowers it.
    pub fn advance_min_tap(&mut self, min_next_tap: u16) {
        self.signer.advance_min_tap(min_next_tap);
    }

    /// Signs a payment (`0x0F CardPay`). `persist` gets the new `next_tap` and must store it durably before it returns: when
    /// it fails, nothing is signed. The same payment always gets the same bytes.
    ///
    /// A payment that the program would refuse ([`ix::check_card_tap`]) is refused here, before `persist` is called.
    pub fn sign_tap<E>(
        &mut self,
        tap: &CardTap<'_>,
        persist: impl FnOnce(u16) -> Result<(), E>,
    ) -> Result<[u8; CARD_PROOF_LEN], CardSignError<E>> {
        ix::check_card_tap(tap).map_err(CardSignError::Refused)?;
        let own = [self.address().to_bytes(), self.funding_address().to_bytes()];
        if (tap.amount > 0 && own.contains(tap.recipient)) || (tap.fee > 0 && own.contains(tap.relayer)) {
            return Err(CardSignError::Refused("a Card cannot pay itself"));
        }
        Ok(self.signer.sign_tap(HostSha256, tap, persist)?)
    }

    /// Signs a swap (`0x12 CardSwap`). Swaps and taps use up the same leaves; `persist` as for [`Self::sign_tap`], and a swap
    /// that the program would refuse ([`ix::check_card_swap`]) uses up none.
    pub fn sign_swap<E>(
        &mut self,
        swap: &CardSwap<'_>,
        persist: impl FnOnce(u16) -> Result<(), E>,
    ) -> Result<[u8; CARD_PROOF_LEN], CardSignError<E>> {
        ix::check_card_swap(&self.program_id, swap).map_err(CardSignError::Refused)?;
        if self.asset_kind == ASSET_NATIVE_SOL {
            return Err(CardSignError::Refused("only a token Card can swap"));
        }
        if swap.flags & CARD_FLAG_RE_SHIELD == 0 && *swap.dst_ata == self.funding_address().to_bytes() {
            return Err(CardSignError::Refused("a Card cannot swap to its own token account"));
        }
        Ok(self.signer.sign_swap(HostSha256, swap, persist)?)
    }

    /// Signs the cold reclaim (`0x11 CardReclaim`, mode 0) to the Card's own `reclaim_dest`. Always the same bytes.
    pub fn sign_reclaim(&self) -> [u8; CARD_RECLAIM_SIG_LEN] {
        self.signer.sign_reclaim(HostSha256)
    }
}

/// Find the wallet's own open or expired 2-TX Heavy-DeFi escrow tickets (`AUDRTKT2`) among
/// **all** `DefiTicket` accounts of the program.
///
/// `ticket_accounts` is the raw data of every program-owned account returned by a
/// `getProgramAccounts` query filtered on `dataSize == DEFI_TICKET_SIZE` and the 8-byte
/// `AUDRTKT2` magic at offset 0. Fetching the whole (small, short-lived) ticket set and matching
/// locally keeps the query independent of what the wallet owns: asking an RPC endpoint for
/// ticket addresses derived from the wallet's own nullifiers would hand it the wallet's complete
/// spend history.
///
/// `own_nullifiers` holds the nullifiers of the wallet's notes, spent ones included (a ticket is
/// funded by spending a note; use [`AudrenWallet::recover_all_from_gma`] with
/// `spent_nullifiers = None`). An account is considered only when it has the exact ticket size,
/// magic and `epoch`; it matches when its stored `nf1` is one of `own_nullifiers`. The ticket and
/// escrow PDAs follow from the ticket via [`crate::pda::defi_ticket_pda`] / [`crate::pda::escrow_auth_pda`], and the keys
/// to cancel it from [`AudrenWallet::defi_ephemeral_of_ticket`].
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

/// The 64 bytes that decide the keys of one first contact. `salt` is 11 random bytes, new for every payment, so two first
/// contacts never share a key, whatever the sender's device forgot.
pub fn derive_first_contact_coins(
    scope: &KeyScope<'_>,
    sender_seed: &[u8; 32],
    recipient: &AudrenPublicAddress,
    salt: &[u8; INV_REF_LEN],
) -> Result<Zeroizing<[u8; 64]>, &'static str> {
    let scope = scope.to_bytes()?;
    let owner_pk = digest_to_bytes(&recipient.owner_pk);
    let half = |tag: &[u8]| {
        Zeroizing::new(sha256_slices(&[tag, &scope, sender_seed, &owner_pk, &recipient.xwing_pk, salt]))
    };
    let mut coins = Zeroizing::new([0u8; 64]);
    coins[..32].copy_from_slice(&*half(b"AUDR-CHAN-COINS0-V3|"));
    coins[32..].copy_from_slice(&*half(b"AUDR-CHAN-COINS1-V3|"));
    Ok(coins)
}

/// A first payment to somebody, ready to go into a spend or a deposit.
pub struct FirstContact {
    pub rho: Digest,
    pub cm: Digest,
    pub mail: [u8; STEALTH_XWING_MAIL_LEN],
    /// For the next payments to the same recipient.
    pub channel: ContactChannel,
    /// Store it as the `inv_ref` of this payment's change note ([`AudrenWallet::seal_self_backup_random_with_ref`]). Then the
    /// seed alone finds the channel again. When the payment leaves no change, only the wallet's own backup of it does.
    pub salt: [u8; INV_REF_LEN],
}

/// Pays somebody for the first time: a hybrid X-Wing mail (`1,166 B`) that also opens a Contact Channel for later payments.
///
/// Every call draws a new salt, so no key is ever used for two payments. `recipient` is what
/// [`directory::Recipient::keys`] verified, `inv_ref` a reference the recipient sees with the payment.
pub fn send_first_contact(
    scope: &KeyScope<'_>,
    sender_seed: &[u8; 32],
    recipient: &AudrenPublicAddress,
    amount: u64,
    asset_id: [Kb; 2],
    inv_ref: [u8; INV_REF_LEN],
) -> Result<FirstContact, &'static str> {
    let mut salt = [0u8; INV_REF_LEN];
    fill_os_random(&mut salt).map_err(|_| "OS CSPRNG unavailable")?;
    let coins = derive_first_contact_coins(scope, sender_seed, recipient, &salt)?;
    let (rho, cm, mail, channel) =
        send_stealth_xwing_deterministic(&recipient.owner_pk, &recipient.xwing_pk, amount, asset_id, inv_ref, *coins)?;
    Ok(FirstContact { rho, cm, mail, channel, salt })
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

/// A Contact Channel this sender opened, found again from the seed and the ledger.
pub struct RecoveredOutgoingContactChannel {
    /// The salt the channel was opened with.
    pub salt: [u8; INV_REF_LEN],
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

/// Finds the Contact Channels a sender opened to a recipient, from the sender's seed and the ledger alone. Nothing on chain
/// links the two for anybody else.
///
/// `salts` are the `inv_ref`s of the sender's own change notes ([`FirstContact::salt`]), and those from a wallet backup for
/// payments without change. Salts of other payments are tried too and find nothing. `Ok(None)` means that no first contact
/// was found; an empty cluster name or an invalid recipient key is an error.
///
/// The channel whose first payment landed last is returned, with the others in its `earlier_channels`. They are searched
/// newest first within one trial budget.
///
/// A mail is public before it lands, and a deposit can carry any mail bytes, so somebody may have placed a copy ahead of
/// the real one. For each salt the first mail counts that opens to the note at its own position, which is also what the
/// recipient requires before it opens the channel. When only copies landed, the recipient does not have the channel, and
/// paying on it would hide the payment from them.
///
/// The recipient can create entries that look like the sender's payments, see
/// [`RecoveredOutgoingContactChannel::repeat_payments`].
pub fn recover_outgoing_contact_channel(
    scope: &KeyScope<'_>,
    sender_seed: &[u8; 32],
    recipient: &AudrenPublicAddress,
    salts: &[[u8; INV_REF_LEN]],
    ledger: &AudrenLedgerState,
    limits: impl Into<ChannelScanLimits>,
) -> Result<Option<RecoveredOutgoingContactChannel>, &'static str> {
    scope.check_ledger(ledger)?;
    scope.to_bytes()?;
    let mut limits = limits.into();
    limits.max_rotations = limits.max_rotations.max(1);

    let mut mails_by_ct: HashMap<&[u8], Vec<&CiphertextMailEntry>> = HashMap::new();
    for entry in &ledger.mails {
        mails_by_ct.entry(&entry.mail[..XWING_CT_LEN]).or_default().push(entry);
    }

    let mut first_contacts = Vec::new();
    for salt in salts.iter().filter(|salt| **salt != [0; INV_REF_LEN]).collect::<BTreeSet<_>>() {
        let coins = derive_first_contact_coins(scope, sender_seed, recipient, salt)?;
        let seal = |amount, asset_id, inv_ref| {
            send_stealth_xwing_deterministic(
                &recipient.owner_pk,
                &recipient.xwing_pk,
                amount,
                asset_id,
                inv_ref,
                *coins,
            )
        };
        let (_, _, probe_mail, channel) = seal(0, [Kb::ZERO, Kb::ZERO], [0u8; INV_REF_LEN])?;
        let open_first_contact = |m: &&CiphertextMailEntry| {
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
        let candidates = mails_by_ct.get(&probe_mail[..XWING_CT_LEN]).into_iter().flatten();
        if let Some((global_pos, note)) = candidates.filter_map(open_first_contact).next() {
            let (_, _, _, probe) = seal(0, [Kb::ZERO, Kb::ZERO], [0u8; INV_REF_LEN])?;
            first_contacts.push((global_pos, *salt, note, channel, probe));
        }
    }
    first_contacts.sort_by_key(|(global_pos, ..)| Reverse(*global_pos));

    let mut channels = Vec::new();
    for (first_contact_global_pos, salt, first_contact_note, mut channel, probe) in first_contacts {
        let memos = channel_memos(ledger).collect();
        let mut repeat_payments = Vec::new();
        let search = scan_channel_memos(vec![probe], memos, limits, u32::MAX, |pos, rot_epoch, note| {
            repeat_payments.push(ContactChannelRepeatPayment { global_pos: pos, rot_epoch, note, created_by: "either_side" });
        });
        repeat_payments.sort_by_key(|payment| payment.global_pos);
        let next_rot_epoch = repeat_payments.iter().map(|payment| payment.rot_epoch + 1).max().unwrap_or(0);
        while channel.rot_epoch < next_rot_epoch {
            channel.rotate();
        }
        let mut epochs: Vec<u32> = repeat_payments.iter().map(|payment| payment.rot_epoch).chain([0, next_rot_epoch]).collect();
        epochs.sort_unstable();
        let recipient_can_follow = next_rot_epoch <= MAX_CHANNEL_ROTATIONS
            && epochs.windows(2).all(|pair| pair[1] - pair[0] <= DEFAULT_CHANNEL_ROTATION_GAP);
        // Of a complete search `trials_needed` is what it took.
        limits.max_trials = if search.complete { limits.max_trials.saturating_sub(search.trials_needed) } else { 0 };
        channels.push(RecoveredOutgoingContactChannel {
            salt,
            next_rot_epoch,
            recipient_can_follow,
            channel,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trees::test_support::{test_digest, Chain};
    use crate::trees::SnapshotFloors;
    use audren_core::{CLUSTER_ID_DEVNET, CLUSTER_ID_MAINNET, KEM_MODE_XWING};
    use audren_prover::{hash_note_u64, verify_card_reclaim_sig, verify_card_sig, verify_card_swap_sig};

    const PID: [u8; 32] = [0x11; 32];
    const TOKEN: AssetRef = AssetRef::new([0x22; 32], 6);
    const MAINNET: KeyScope<'static> = KeyScope { program_id: &PID, cluster: "mainnet-beta", epoch: 0 };
    const DEVNET: KeyScope<'static> = KeyScope { cluster: "devnet", ..MAINNET };

    fn empty_ledger() -> AudrenLedgerState {
        Chain::new(&[], &[], &[], &[]).ledger(SnapshotFloors::default()).unwrap()
    }

    /// Adds a leaf with its compact memo.
    fn push_memo(ledger: &mut AudrenLedgerState, flags: u8, cm: Digest, view_tag: [u8; 3], payload: [u8; SELF_BACKUP_LEN]) {
        ledger.memos.push(CompactMemoEntry { global_pos: ledger.leaves.len() as u32, flags, view_tag, payload });
        ledger.leaves.push(cm);
    }

    fn mail_entry(global_pos: u32, mail: [u8; STEALTH_XWING_MAIL_LEN]) -> CiphertextMailEntry {
        CiphertextMailEntry {
            global_pos,
            kem_mode: KEM_MODE_XWING,
            view_tag: [mail[XWING_CT_LEN], mail[XWING_CT_LEN + 1], mail[XWING_CT_LEN + 2]],
            mail,
        }
    }

    /// Lands a first contact the way the wallet sends it: the payment, then the change note that keeps its salt.
    fn land_first_contact(ledger: &mut AudrenLedgerState, sender: &AudrenWallet, first: &FirstContact) {
        ledger.mails.push(mail_entry(ledger.leaves.len() as u32, first.mail));
        ledger.leaves.push(first.cm);
        let (_, cm, view_tag, payload) =
            sender.seal_self_backup_random_with_ref(9, AssetRef::NATIVE_SOL.id(), first.salt).unwrap();
        push_memo(ledger, MEMO_FLAG_SPEND_CHG_SB, cm, view_tag, payload);
    }

    #[test]
    fn recovers_self_backup_and_bearer_memo_under_contact_ch_flag() {
        let asset = AssetRef::NATIVE_SOL;
        let (link, _, _) = AudrenWallet::create_bearer_link([0x77u8; 32], &asset);
        let (bearer_id, _rho, _hint) = AudrenWallet::open_bearer_link(&link).expect("open bearer");
        let bearer_fvk = bearer_id.export_fvk();
        let (_, cm, view_tag, payload) =
            bearer_fvk.seal_self_backup_deterministic(250_000, asset.id(), *b"CLAIM-01\0\0\0", [9u8; 12]).unwrap();
        let mut ledger = empty_ledger();
        push_memo(&mut ledger, MEMO_FLAG_CONTACT_CH, cm, view_tag, payload);
        let owner = AudrenWallet::from_seed([0x55u8; 32]);
        let (_, cm, view_tag, payload) = owner.seal_self_backup(750_000, asset.id(), [8u8; 12]).unwrap();
        push_memo(&mut ledger, MEMO_FLAG_CONTACT_CH, cm, view_tag, payload);

        let (notes, _) = ReadOnlyViewKey::from_fvk(bearer_fvk).scan_credits(&ledger, 8);
        assert_eq!(notes.iter().map(|n| (n.global_pos, n.amount)).collect::<Vec<_>>(), [(0, 250_000)]);
        let (notes, _) = owner.recover_all_from_gma(&ledger, None, 8);
        assert_eq!(notes.iter().map(|n| (n.global_pos, n.amount)).collect::<Vec<_>>(), [(1, 750_000)]);
    }

    #[test]
    fn the_keys_of_a_seed_differ_for_every_program_cluster_and_epoch() {
        let alice = AudrenWallet::from_seed([0x91u8; 32]);
        let bob = AudrenWallet::from_seed([0x92u8; 32]).public_address();
        let other_program = [0x12; 32];
        let scopes = [MAINNET, DEVNET, KeyScope { epoch: 1, ..MAINNET }, KeyScope { program_id: &other_program, ..MAINNET }];
        let mut seen = HashSet::new();
        for scope in scopes {
            assert!(seen.insert(*alice.derive_sender_bearer_seed(&scope, 0).unwrap()));
            for salt in [[1u8; 11], [2; 11]] {
                let coins = derive_first_contact_coins(&scope, &[0x91; 32], &bob, &salt).unwrap();
                assert!(seen.insert(coins[..32].try_into().unwrap()) && seen.insert(coins[32..].try_into().unwrap()));
            }
        }
        // Another spelling of the same cluster gives the same keys: money paid under one is found under the other.
        for cluster in [" mainnet-beta\n", "mainnet", "Mainnet-Beta", "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"] {
            let spelled = KeyScope { cluster, ..MAINNET };
            assert_eq!(alice.derive_sender_bearer_seed(&spelled, 0), alice.derive_sender_bearer_seed(&MAINNET, 0));
            let coins = |scope| derive_first_contact_coins(scope, &[0x91; 32], &bob, &[1; 11]).unwrap();
            assert_eq!(coins(&spelled), coins(&MAINNET));
        }

        // A missing cluster name is an error everywhere, and so is a ledger of another epoch.
        let ledger = empty_ledger();
        let too_long = "x".repeat(65_536);
        for cluster in ["", " \t", &too_long] {
            let scope = KeyScope { cluster, ..MAINNET };
            assert!(alice.derive_sender_bearer_seed(&scope, 0).is_err());
            assert!(alice.create_sender_bearer_link(&scope, 0, &TOKEN).is_err());
            assert!(alice.scan_sender_bearer_links(&ledger, &scope, &HashSet::new(), 0, 4).is_err());
            assert!(alice.send_first_contact(&scope, &bob, 1, TOKEN.id(), [0; 11]).is_err());
            assert!(alice.recover_outgoing_contact_channel(&scope, &bob, &[], &ledger, 8).is_err());
        }
        let later = KeyScope { epoch: 1, ..MAINNET };
        assert!(alice.scan_sender_bearer_links(&ledger, &later, &HashSet::new(), 0, 4).is_err());
        assert!(alice.recover_outgoing_contact_channel(&later, &bob, &[], &ledger, 8).is_err());
    }

    #[test]
    fn a_sender_finds_a_channel_again_from_the_seed_and_the_salt_in_the_change_note() {
        let alice = AudrenWallet::from_seed([0x91u8; 32]);
        let bob = AudrenWallet::from_seed([0x92u8; 32]).public_address();
        let recover = |scope: &KeyScope<'_>, salts: &[[u8; 11]], ledger: &AudrenLedgerState| {
            alice.recover_outgoing_contact_channel(scope, &bob, salts, ledger, 32).unwrap()
        };
        let send = || alice.send_first_contact(&MAINNET, &bob, 1_000_000, TOKEN.id(), *b"INV-001\0\0\0\0").unwrap();

        // The same payment twice never uses the same key twice.
        let (mut first, again) = (send(), send());
        assert_ne!(first.salt, again.salt);
        assert_ne!(first.mail[..XWING_CT_LEN], again.mail[..XWING_CT_LEN]);

        let mut ledger = empty_ledger();
        land_first_contact(&mut ledger, &alice, &first);
        let repeat = |channel: &ContactChannel, amount| {
            channel.seal_payment_deterministic(CH_DIR_INIT_TO_RESP, [amount as u8; 12], amount, TOKEN.id(), [0u8; 11]).unwrap()
        };
        let (_, cm0, view_tag0, payload0) = repeat(&first.channel, 2);
        first.channel.rotate();
        let (_, cm1, view_tag1, payload1) = repeat(&first.channel, 3);
        // The later rotation lands first, and both are found.
        push_memo(&mut ledger, MEMO_FLAG_CONTACT_CH, cm1, view_tag1, payload1);
        push_memo(&mut ledger, MEMO_FLAG_CONTACT_CH, cm0, view_tag0, payload0);

        let found = recover(&MAINNET, &[], &ledger).expect("the seed alone finds it");
        assert_eq!((found.salt, found.first_contact_global_pos), (first.salt, 0));
        assert_eq!((found.first_contact_note.amount, &found.first_contact_note.inv_ref), (1_000_000, b"INV-001\0\0\0\0"));
        assert_eq!(found.repeat_payments.iter().map(|p| (p.rot_epoch, p.note.amount)).collect::<Vec<_>>(), [(1, 3), (0, 2)]);
        assert!(found.repeat_payments.iter().all(|p| p.created_by == "either_side"));
        assert_eq!((found.next_rot_epoch, found.channel.rot_epoch, found.complete), (2, 2, true));
        // Neither another cluster nor another wallet sees one.
        assert!(recover(&DEVNET, &[], &ledger).is_none());
        let carol = AudrenWallet::from_seed([0x93u8; 32]);
        assert!(carol.recover_outgoing_contact_channel(&MAINNET, &bob, &[first.salt], &ledger, 32).unwrap().is_none());

        // Without a change note only a backup of the salt leads to the channel.
        let mut no_change = ledger.clone();
        no_change.memos.retain(|memo| memo.flags != MEMO_FLAG_SPEND_CHG_SB);
        assert!(recover(&MAINNET, &[], &no_change).is_none());
        assert!(recover(&MAINNET, &[again.salt, [0; 11]], &no_change).is_none(), "a payment that never landed");
        assert_eq!(recover(&MAINNET, &[first.salt], &no_change).unwrap().salt, first.salt);
    }

    #[test]
    fn swap_tickets_are_matched_locally_and_give_their_owner_the_cancel_key() {
        let alice = AudrenWallet::from_seed([0x91u8; 32]);
        let own_nf = [0xAAu8; 32];
        let keys = alice.derive_defi_ephemeral([7; 12]).unwrap();
        let ticket = |epoch: u32, nf1: [u8; 32]| {
            let mut d = vec![0u8; audren_core::DEFI_TICKET_SIZE];
            d[0..8].copy_from_slice(&audren_core::MAGIC_TKT);
            d[8..12].copy_from_slice(&epoch.to_le_bytes());
            d[32..40].copy_from_slice(&777u64.to_le_bytes());
            d[56..88].copy_from_slice(&nf1);
            d[248..394].copy_from_slice(&crate::ix::encode_defi_rec_bundle(&keys));
            d[480..512].copy_from_slice(&keys.escrow_salt);
            d[512..544].copy_from_slice(&keys.cancel_hash());
            d
        };
        let mine = ticket(0, own_nf);
        let (foreign, other_epoch) = (ticket(0, [0xBBu8; 32]), ticket(1, own_nf));
        let mut bad_magic = mine.clone();
        bad_magic[0] ^= 1;
        let accounts: Vec<&[u8]> = vec![&foreign, &other_epoch, &bad_magic, &[], &mine[..100], &mine, &mine];
        let own = HashSet::from([own_nf]);
        let matched = match_defi_tickets(0, &accounts, &own);
        assert_eq!(matched.len(), 1, "only the wallet's own ticket of this epoch, once");
        assert_eq!((matched[0].epoch, matched[0].nf1, matched[0].expiry_slot), (0, own_nf, 777));
        assert_eq!(match_defi_tickets(1, &accounts, &own)[0].epoch, 1);
        assert!(match_defi_tickets(2, &accounts, &own).is_empty());
        assert!(match_defi_tickets(0, &accounts, &HashSet::new()).is_empty());

        let again = alice.defi_ephemeral_of_ticket(&matched[0]).expect("the seed and the ticket give the keys");
        assert_eq!((again.cancel_key, again.escrow_salt), (keys.cancel_key.clone(), keys.escrow_salt));
        let bob = AudrenWallet::from_seed([0x92u8; 32]);
        assert!(bob.defi_ephemeral_of_ticket(&matched[0]).is_none());
        let other = alice.derive_defi_ephemeral([8; 12]).unwrap();
        assert!(other.escrow_salt != keys.escrow_salt && other.cancel_key != keys.cancel_key);
        assert_ne!(keys.escrow_salt, *keys.cancel_key);
    }

    #[test]
    fn mail_is_only_credited_against_the_authenticated_leaf_at_its_position() {
        let bob = AudrenWallet::from_seed([0x92u8; 32]);
        let asset = AssetRef::NATIVE_SOL.id();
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
        let asset = TOKEN.id();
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

    fn card_terms<'a>(cluster_id: &'a [u8; 32], reclaim_dest: &'a [u8; 32]) -> CardTerms<'a> {
        CardTerms { program_id: &PID, cluster_id, asset_kind: 1, mint: &TOKEN.mint, reclaim_dest, inactivity_slots: 200 }
    }

    /// What the program stores for a Card.
    fn card_account(card: &SpendingCard, next_tap: u16) -> ParsedCardAccount {
        ParsedCardAccount {
            card_id: *card.card_id(),
            wots_root: *card.wots_root(),
            asset_kind: card.terms().asset_kind,
            decimals: 6,
            card_bump: 0,
            next_tap,
            mint_key: *card.terms().mint,
            tok_prog_key: [0x44; 32],
            recovery_root: *card.recovery_root(),
            reclaim_dest: *card.terms().reclaim_dest,
            inactivity_slots: card.terms().inactivity_slots,
            reclaim_after_slot: 0,
            card_ata_key: [0x55; 32],
            config_hash: *card.config_hash(),
            hint: *card.hint(),
        }
    }

    #[test]
    fn a_card_signs_each_message_the_same_way_and_each_leaf_once() {
        let alice = AudrenWallet::from_seed([0x91u8; 32]);
        let terms = card_terms(&CLUSTER_ID_DEVNET, &[0x33; 32]);
        let card_at = |next_tap| alice.spending_card(5, &terms, next_tap).unwrap();
        let saved = |_: u16| Ok::<_, ()>(());
        let tap = CardTap {
            leaf_idx: 0, expiry_slot: 500, recipient: &[0x55; 32], relayer: &[0; 32], amount: 100, fee: 0, flags: 0,
        };

        // A retry, or a second device restored from the seed, produces the same bytes: one message per one-time leaf.
        let mut card = card_at(0);
        let first = card.sign_tap(&tap, saved).unwrap();
        assert_eq!(first, card_at(0).sign_tap(&tap, saved).unwrap());
        verify_card_sig(HostSha256, card.card_id(), card.config_hash(), card.wots_root(), &tap, &first).unwrap();
        assert_ne!(first[..16], card_at(0).sign_tap(&CardTap { amount: 101, ..tap }, saved).unwrap()[..16]);

        // A used leaf is refused, by this signer and by one restored from the saved counter.
        assert_eq!(card.sign_tap(&tap, saved), Err(CardSignError::LeafUsed));
        let mut restored = card_at(0);
        restored.advance_min_tap(1);
        assert_eq!(restored.sign_tap(&tap, saved), Err(CardSignError::LeafUsed));
        assert!(restored.sign_tap(&CardTap { leaf_idx: 1, ..tap }, saved).is_ok());

        // When the counter cannot be saved, nothing is signed and the leaf stays free.
        let mut unsaved = card_at(0);
        let mut seen = None;
        let failed = unsaved.sign_tap(&tap, |next| {
            seen = Some(next);
            Err("disk full")
        });
        assert_eq!((failed, seen, unsaved.next_tap()), (Err(CardSignError::NotSaved("disk full")), Some(1), 0));

        // Swaps use up the same leaves.
        let swap = CardSwap {
            leaf_idx: 2, expiry_slot: 500, dst_ata: &[1; 32], router_prog: &[2; 32], bound_payer: &[0; 32], max_in: 1_000,
            min_out: 900, flags: 0, router_ix_hash: &[3; 32], router_accs_hash: &[4; 32],
        };
        let signed = card.sign_swap(&swap, saved).unwrap();
        assert_eq!(signed, card_at(2).sign_swap(&swap, saved).unwrap());
        verify_card_swap_sig(HostSha256, card.card_id(), card.config_hash(), card.wots_root(), &swap, &signed).unwrap();
        assert_eq!(card.sign_tap(&CardTap { leaf_idx: 2, ..tap }, saved), Err(CardSignError::LeafUsed));

        let reclaim = card.sign_reclaim();
        assert_eq!(reclaim, card_at(9).sign_reclaim());
        verify_card_reclaim_sig(
            HostSha256, card.card_id(), card.config_hash(), card.recovery_root(), card.reclaim_dest(), &reclaim,
        )
        .unwrap();
    }

    #[test]
    fn a_card_uses_up_no_leaf_for_what_the_program_refuses() {
        let alice = AudrenWallet::from_seed([0x91u8; 32]);
        let terms = card_terms(&CLUSTER_ID_DEVNET, &[0x33; 32]);
        let mut card = alice.spending_card(5, &terms, 0).unwrap();
        let never_saved = |_: u16| -> Result<(), ()> { panic!("a leaf was used up") };
        let own_account = card.funding_address().to_bytes();
        assert_eq!(own_account, crate::pda::card_ata_pda(&Address::new_from_array(PID), &card.address()).0.to_bytes());

        let tap = CardTap {
            leaf_idx: 0, expiry_slot: 500, recipient: &[0x55; 32], relayer: &[0; 32], amount: 100, fee: 0, flags: 0,
        };
        for wrong in [
            CardTap { relayer: &[7; 32], ..tap },
            CardTap { fee: 5, ..tap },
            CardTap { flags: 2, ..tap },
            CardTap { relayer: &[7; 32], fee: 5, flags: 2, ..tap },
            CardTap { recipient: &own_account, ..tap },
            CardTap { relayer: &own_account, fee: 5, ..tap },
        ] {
            assert!(matches!(card.sign_tap(&wrong, never_saved), Err(CardSignError::Refused(_))));
        }
        let swap = CardSwap {
            leaf_idx: 0, expiry_slot: 500, dst_ata: &[1; 32], router_prog: &[2; 32], bound_payer: &[0; 32], max_in: 1_000,
            min_out: 900, flags: 0, router_ix_hash: &[3; 32], router_accs_hash: &[4; 32],
        };
        for wrong in [
            CardSwap { bound_payer: &[7; 32], ..swap },
            CardSwap { flags: 2, ..swap },
            CardSwap { router_prog: &PID, ..swap },
            CardSwap { dst_ata: &own_account, ..swap },
        ] {
            assert!(matches!(card.sign_swap(&wrong, never_saved), Err(CardSignError::Refused(_))));
        }
        let mut sol = alice.spending_card(5, &CardTerms { asset_kind: 0, mint: &[0; 32], ..terms }, 0).unwrap();
        assert_eq!(sol.funding_address(), sol.address());
        assert!(matches!(sol.sign_swap(&swap, never_saved), Err(CardSignError::Refused(_))));
        assert_eq!((card.next_tap(), sol.next_tap()), (0, 0));

        // With a fee, `relayer` is who gets it. Without one, flag 2 lets only this payer send it.
        assert!(card.sign_tap(&CardTap { relayer: &[7; 32], fee: 5, ..tap }, |_| Ok::<_, ()>(())).is_ok());
        assert!(card.sign_tap(&CardTap { leaf_idx: 1, relayer: &[7; 32], flags: 2, ..tap }, |_| Ok::<_, ()>(())).is_ok());
    }

    #[test]
    fn a_scan_for_claim_links_ends_at_the_gap_and_nowhere_else() {
        let alice = AudrenWallet::from_seed([0x91u8; 32]);
        let far = 16_390;
        let seed = alice.derive_sender_bearer_seed(&DEVNET, far).unwrap();
        let (_, cm, view_tag, payload) =
            AudrenWallet::seal_bearer_funding_memo(&seed, 7, TOKEN.id(), [0; 11], Some([1; 12])).unwrap();
        let mut ledger = empty_ledger();
        push_memo(&mut ledger, MEMO_FLAG_DEPOSIT_SB, cm, view_tag, payload);
        let scan = |start, gap| {
            let found = alice.scan_sender_bearer_links(&ledger, &DEVNET, &HashSet::new(), start, gap)?;
            Ok::<_, &str>((found.links.iter().map(|l| l.link_index).collect::<Vec<_>>(), found.next_unused_index))
        };
        // A scan that stopped earlier would name index 0 as the next one, and later an index that is in use.
        assert_eq!(scan(0, far + 1), Ok((vec![far], far + 1)));
        assert_eq!(scan(0, far), Ok((vec![], 0)));
        assert_eq!(scan(far - 9, 10), Ok((vec![far], far + 1)));
        assert_eq!(scan(u64::MAX - 1, 10), Ok((vec![], u64::MAX - 1)));
        assert!(scan(0, 0).is_err());
    }

    #[test]
    fn the_same_number_elsewhere_is_another_card() {
        let alice = AudrenWallet::from_seed([0x91u8; 32]);
        let reclaim = [0x33; 32];
        let devnet = alice.spending_card(5, &card_terms(&CLUSTER_ID_DEVNET, &reclaim), 0).unwrap();
        let mainnet = alice.spending_card(5, &card_terms(&CLUSTER_ID_MAINNET, &reclaim), 0).unwrap();
        assert_ne!(devnet.card_id(), mainnet.card_id());
        assert_ne!(devnet.address(), mainnet.address());
        assert_ne!(devnet.wots_root(), mainnet.wots_root());
        assert!(verify_card_reclaim_sig(
            HostSha256, mainnet.card_id(), mainnet.config_hash(), mainnet.recovery_root(), &reclaim, &devnet.sign_reclaim(),
        )
        .is_err());
        assert_eq!(devnet.address(), devnet.public().pda().0);
        assert_eq!(devnet.public().config_hash(), *devnet.config_hash());

        // Native SOL has one mint, the zero one, and no token has it.
        let terms = card_terms(&CLUSTER_ID_DEVNET, &reclaim);
        assert!(alice.spending_card(5, &CardTerms { asset_kind: 0, ..terms }, 0).is_err());
        assert!(alice.spending_card(5, &CardTerms { asset_kind: 7, ..terms }, 0).is_err());
        assert!(alice.spending_card(5, &CardTerms { mint: &[0; 32], ..terms }, 0).is_err());
        let sol = CardTerms { asset_kind: 0, mint: &[0; 32], ..terms };
        let (one, two) = (alice.new_spending_card(&sol).unwrap(), alice.new_spending_card(&sol).unwrap());
        assert_ne!(one.card_number(), two.card_number(), "numbers are random");
    }

    #[test]
    fn a_wallet_finds_its_own_cards_and_no_copy_of_them() {
        let alice = AudrenWallet::from_seed([0x91u8; 32]);
        let bob = AudrenWallet::from_seed([0x92u8; 32]);
        let terms = card_terms(&CLUSTER_ID_DEVNET, &[0x33; 32]);
        let card = alice.spending_card(u64::MAX - 5, &terms, 0).unwrap();
        let genuine = card_account(&card, 7);
        let find = |wallet: &AudrenWallet, cluster: &[u8; 32], accounts: &[ParsedCardAccount]| {
            let cards = wallet.find_spending_cards(&PID, cluster, accounts);
            cards.iter().map(|c| (c.card_number(), c.address(), c.next_tap())).collect::<Vec<_>>()
        };
        let expected = vec![(u64::MAX - 5, card.address(), 7)];
        assert_eq!(find(&alice, &CLUSTER_ID_DEVNET, std::slice::from_ref(&genuine)), expected);
        assert!(find(&bob, &CLUSTER_ID_DEVNET, std::slice::from_ref(&genuine)).is_empty());
        assert!(find(&alice, &CLUSTER_ID_MAINNET, std::slice::from_ref(&genuine)).is_empty());

        // Everything public about the Card, with a key tree somebody else can sign for: a consistent account at its own
        // address. It is not found, alone or beside the genuine one.
        let copy = |root: u8| {
            let wots_root = [root; 32];
            let config_hash = CardPublic { wots_root: &wots_root, ..card.public() }.config_hash();
            ParsedCardAccount { wots_root, config_hash, next_tap: 900, ..genuine.clone() }
        };
        assert!(find(&alice, &CLUSTER_ID_DEVNET, &[copy(1), copy(2)]).is_empty());
        assert_eq!(find(&alice, &CLUSTER_ID_DEVNET, &[copy(1), genuine.clone(), copy(2), genuine.clone()]), expected);

        // A changed field gives another `card_id` or no number at all.
        for changed in [
            ParsedCardAccount { reclaim_dest: [0x34; 32], ..genuine.clone() },
            ParsedCardAccount { inactivity_slots: 201, ..genuine.clone() },
            ParsedCardAccount { mint_key: [0x23; 32], ..genuine.clone() },
            ParsedCardAccount { hint: [0; 16], ..genuine.clone() },
            ParsedCardAccount { config_hash: [0; 32], ..genuine.clone() },
        ] {
            assert!(find(&alice, &CLUSTER_ID_DEVNET, &[changed]).is_empty());
        }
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
    fn the_rotation_depth_a_caller_asks_for_is_bounded() {
        let bob = AudrenWallet::from_seed([0x92u8; 32]);
        let asset = AssetRef::NATIVE_SOL.id();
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
    }

    /// Bob's ledger: `dust` first contacts from strangers, then one from a friend who has since paid
    /// again on the rotation epochs `friend_epochs`, between `strangers` memos of other people.
    fn channel_ledger(bob: &AudrenWallet, dust: u8, friend_epochs: &[u32], strangers: u32) -> AudrenLedgerState {
        let asset = AssetRef::NATIVE_SOL.id();
        let mut ledger = empty_ledger();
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
        let asset = AssetRef::NATIVE_SOL.id();
        let (link, seed, owner_pk, raw_rho) = sender.create_sender_bearer_link(&MAINNET, 0, &AssetRef::NATIVE_SOL).unwrap();
        let found = |ledger: &AudrenLedgerState| {
            let scan = sender.scan_sender_bearer_links(ledger, &MAINNET, &HashSet::new(), 0, 20).unwrap();
            let (id, ..) = AudrenWallet::open_bearer_link(&link).unwrap();
            let (claimable, _) = ReadOnlyViewKey::from_fvk(id.export_fvk()).scan_credits(ledger, 0);
            assert!(scan.links.iter().all(|l| l.link == link));
            assert!(sender.scan_sender_bearer_links(ledger, &DEVNET, &HashSet::new(), 0, 20).unwrap().links.is_empty());
            (scan.links.len(), scan.next_unused_index, claimable.iter().map(|n| n.amount).collect::<Vec<_>>())
        };

        // The raw `rho` carries no memo: the note is on chain, but nobody finds it and the index looks free.
        let mut ledger = empty_ledger();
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
        let (_, last_seed, ..) = sender.create_sender_bearer_link(&MAINNET, u64::MAX, &AssetRef::NATIVE_SOL).unwrap();
        let (_, cm, view_tag, payload) =
            AudrenWallet::seal_bearer_funding_memo(&last_seed, 500, asset, [0u8; INV_REF_LEN], None).unwrap();
        ledger.leaves = vec![cm];
        ledger.memos = vec![CompactMemoEntry { global_pos: 0, flags: MEMO_FLAG_DEPOSIT_SB, view_tag, payload }];
        let scan = sender.scan_sender_bearer_links(&ledger, &MAINNET, &HashSet::new(), u64::MAX - 1, 8).unwrap();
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
        let bob = AudrenWallet::from_seed([0x94u8; 32]).public_address();
        let mut ledger = empty_ledger();
        let mut salts = Vec::new();
        // Three first contacts, each followed by two payments on its channel.
        for index in 1..=3u8 {
            let base = u64::from(index) * 100;
            let mut first = alice.send_first_contact(&MAINNET, &bob, base, TOKEN.id(), *b"INV-0000001").unwrap();
            land_first_contact(&mut ledger, &alice, &first);
            salts.push(first.salt);
            for n in 1..=2u8 {
                let (_, cm, view_tag, payload) = first
                    .channel
                    .seal_payment_deterministic(CH_DIR_INIT_TO_RESP, [16 * index + n; 12], base + u64::from(n), TOKEN.id(), [0u8; 11])
                    .unwrap();
                push_memo(&mut ledger, MEMO_FLAG_CONTACT_CH, cm, view_tag, payload);
                first.channel.rotate();
            }
        }
        let recover = |max_trials| {
            alice
                .recover_outgoing_contact_channel(&MAINNET, &bob, &[], &ledger, ChannelScanLimits { max_rotations: 8, max_trials })
                .unwrap()
                .expect("three channels")
        };
        let listed = |found: &RecoveredOutgoingContactChannel| -> Vec<([u8; 11], u64, Vec<u64>, bool)> {
            std::iter::once(found)
                .chain(&found.earlier_channels)
                .map(|ch| {
                    assert_eq!(ledger.leaves[ch.first_contact_global_pos as usize], ch.first_contact_note.cm);
                    let repeats = ch.repeat_payments.iter().map(|p| p.note.amount).collect();
                    (ch.salt, ch.first_contact_note.amount, repeats, ch.complete)
                })
                .collect()
        };
        let all = recover(DEFAULT_MAX_CHANNEL_TRIALS);
        assert_eq!(
            listed(&all),
            [(salts[2], 300, vec![301, 302], true), (salts[1], 200, vec![201, 202], true), (salts[0], 100, vec![101, 102], true)]
        );
        assert_eq!((all.next_rot_epoch, &all.first_contact_note.inv_ref), (2, b"INV-0000001"));
        assert!(all.earlier_channels.iter().all(|ch| ch.earlier_channels.is_empty()));

        // One budget covers all of them, the channel to pay on first. A cut anywhere shows at the top.
        let newest = 6 + 5 + 8 * 4; // two payments found, then eight empty epochs of the four memos left
        let cut = recover(newest);
        assert_eq!(
            listed(&cut),
            [(salts[2], 300, vec![301, 302], false), (salts[1], 200, vec![], false), (salts[0], 100, vec![], false)]
        );
        assert!(recover(newest + 2 * 43).complete);
        assert!(!recover(newest + 2 * 43 - 1).complete);
    }

    #[test]
    fn recovery_says_whether_the_recipient_reaches_the_next_payment() {
        let alice = AudrenWallet::from_seed([0x95u8; 32]);
        let bob = AudrenWallet::from_seed([0x96u8; 32]);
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
            let mut ledger = empty_ledger();
            let mut first = alice.send_first_contact(&MAINNET, &bob.public_address(), 1, TOKEN.id(), [0u8; 11]).unwrap();
            land_first_contact(&mut ledger, &alice, &first);
            let mut pay = |ledger: &mut AudrenLedgerState, epoch: u32, amount: u64| {
                while first.channel.rot_epoch < epoch {
                    first.channel.rotate();
                }
                let (_, cm, view_tag, payload) = first
                    .channel
                    .seal_payment_deterministic(CH_DIR_INIT_TO_RESP, [7u8; 12], amount, TOKEN.id(), [0u8; 11])
                    .unwrap();
                push_memo(ledger, MEMO_FLAG_CONTACT_CH, cm, view_tag, payload);
            };
            for &epoch in epochs {
                pay(&mut ledger, epoch, 5);
            }
            let found = alice
                .recover_outgoing_contact_channel(&MAINNET, &bob.public_address(), &[], &ledger, 128)
                .unwrap()
                .expect("one channel");
            assert_eq!(found.next_rot_epoch, epochs.last().map_or(0, |last| last + 1));
            assert_eq!(found.recipient_can_follow, expected, "{epochs:?}");
            pay(&mut ledger, found.next_rot_epoch, 77);
            let (seen, _) = scan_incoming_with_ivk(&bob.incoming_view_key(), &ledger, DEFAULT_CHANNEL_ROTATION_GAP);
            assert_eq!(seen.iter().any(|n| n.amount == 77), expected, "{epochs:?}: what the recipient sees");
        }
    }

    #[test]
    fn a_copied_first_contact_is_not_an_established_channel() {
        let alice = AudrenWallet::from_seed([0x91u8; 32]);
        let bob = AudrenWallet::from_seed([0x92u8; 32]);
        let send = || {
            alice.send_first_contact(&MAINNET, &bob.public_address(), 7_000_000_123, TOKEN.id(), *b"INV-7777777").unwrap()
        };
        let (older, newer) = (send(), send());
        let recover = |ledger: &AudrenLedgerState| {
            alice
                .recover_outgoing_contact_channel(&MAINNET, &bob.public_address(), &[older.salt, newer.salt], ledger, 8)
                .unwrap()
        };

        // Someone posts a copy of the newer mail with their own deposit, and Alice's own transaction never lands. Bob has no
        // such channel, so Alice must not pay on it.
        let mut copied = empty_ledger();
        copied.leaves = vec![test_digest(1)];
        copied.mails = vec![mail_entry(0, newer.mail)];
        assert!(scan_incoming_with_ivk(&bob.incoming_view_key(), &copied, 8).1.is_empty());
        assert!(recover(&copied).is_none());

        // An older channel that Bob does have is the one to pay on. A copy that landed before the
        // genuine mail, or one with a changed body at the genuine position, does not displace it.
        let mut tampered = older.mail;
        tampered[STEALTH_XWING_MAIL_LEN - 1] ^= 1;
        copied.leaves.push(older.cm);
        copied.mails.extend([mail_entry(0, older.mail), mail_entry(1, tampered), mail_entry(1, older.mail)]);
        let found = recover(&copied).expect("the older one is established");
        assert_eq!((found.salt, found.first_contact_global_pos), (older.salt, 1));
        copied.mails.pop();
        assert!(recover(&copied).is_none(), "a changed mail opens nothing for the recipient");
    }

    #[test]
    fn a_presented_viewing_key_is_refused_unless_it_shows_spent_notes_as_spent() {
        let bob = AudrenWallet::from_seed([0x92u8; 32]);
        let mut ledger = channel_ledger(&bob, 0, &[], 0);
        ledger.memos.clear();
        let text = bob.fvk_bech32().unwrap();
        let view = ReadOnlyViewKey::from_bech32(&format!(" {text}\n")).unwrap();
        assert_eq!(view.full_address(), bob.full_address());
        assert_eq!(view.compact_address(&[5; 32]), bob.compact_address(&[5; 32]));
        let note = view.scan_credits(&ledger, 0).0[0].nullifier.unwrap();
        assert_eq!(view.scan_unspent_from_gma(&ledger, &HashSet::new(), 0).notes.len(), 1);
        assert!(view.scan_unspent_from_gma(&ledger, &HashSet::from([note]), 0).notes.is_empty());

        // With another `nk` in it the spent note would look unspent, so the key is refused.
        let (raw, proof) = decode_fvk(&text).unwrap();
        let mut forged = raw;
        forged[32..64].copy_from_slice(&digest_to_bytes(&test_digest(1)));
        assert_ne!(forged, raw);
        assert_eq!(raw[32..64], digest_to_bytes(&bob.nk()));
        assert!(ReadOnlyViewKey::from_bech32(&encode_fvk(&forged, &proof)).is_err());
        assert!(ReadOnlyViewKey::from_bech32("audfvk1qq").is_err());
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
