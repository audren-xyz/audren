//! `audren-client` — Official Rust SDK for **Audren** (`PROTOCOL_VERSION = 1`).
//!
//! Provides:
//! - `AudrenWallet` & `ReadOnlyViewKey` (100% deterministic from one 32-byte master seed; Mode 2 view keys
//!   NEVER contain `spend_sk`!)
//! - Zero-indexer pure `getMultipleAccounts` (`gMA`) sync (`trees::AudrenLedgerState::from_gma_verified`)
//! - Hybrid X-Wing (`ML-KEM-768 + X25519`) + seed-recoverable rotatable `44 B` Contact Channels + 24-bit view tags
//! - Unlinkable Ephemeral DeFi Keys + automatic on-chain dynamic output/refund recovery
//! - `1,024`-tap tweaked-SHA-256 WOTS+ Spending Cards (`0x0C`/`0x0F`/`0x11`/`0x12`) with deterministic stateless cold reclaim
//! - Mode 1/2/3 Post-Quantum Selective Disclosure & 10-mode Proof Permissions (`disclosure`)
//! - Canonical `audren_*` PDA derivations (`pda`) and complete `0x01..=0x12` Solana instruction builders (`ix`)

pub mod disclosure;
pub mod ix;
pub mod pda;
pub mod trees;

pub use audren_core;
pub use audren_prover;
pub use audren_stark_core;

use std::collections::{HashMap, HashSet};

use audren_core::{
    MEMO_FLAG_CONTACT_CH, MEMO_FLAG_DEFI_DST, MEMO_FLAG_DEFI_REFUND, MEMO_FLAG_DEPOSIT_SB,
    MEMO_FLAG_SPEND_CHG_SB, SELF_BACKUP_LEN, VIEW_TAG_LEN, XWING_PK_LEN,
};
use audren_prover::{
    address::{
        decode_bearer_link, encode_bearer_link, encode_compact_address, encode_full_address,
    },
    derive_asset_id, derive_bearer_note_keys, derive_card_id, derive_defi_ephemeral,
    derive_defi_ephemeral_random, digest_to_bytes, hash_nullifier, open_defi_dyn_memo,
    open_self_backup_with_view_key, receive_stealth_xwing_with_view_keys,
    seal_self_backup_deterministic, seal_self_backup_random, sha256_slices, AudrenIdentity,
    AudrenPublicAddress, ContactChannel, Digest, EphemeralDefiBundle, HostSha256, Kb,
    PqSpendingCard, CH_DIR_INIT_TO_RESP,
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
    /// Populated when recovered via a full `AudrenWallet` (empty `None` on Mode 2 read-only view scans).
    pub nullifier: Option<[u8; 32]>,
    /// Populated for unlinkable Ephemeral DeFi output/refund notes so the wallet can spend them immediately!
    pub ephem_spend_sk: Option<Digest>,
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

/// Mode 2 Read-Only Viewing Key — can scan & audit incoming X-Wing stealth mails, Contact Channels,
/// and SelfBackup deposits/changes from `gMA` pages with **ZERO `spend_sk` spend authority**!
pub struct ReadOnlyViewKey {
    pub owner_pk: Digest,
    pub xwing_pk: [u8; XWING_PK_LEN],
    self_view_key: Zeroizing<[u8; 32]>,
    kem768_seed: Zeroizing<[u8; 64]>,
    x25519_sk: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for ReadOnlyViewKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadOnlyViewKey")
            .field("owner_pk", &hex_short(&digest_to_bytes(&self.owner_pk)))
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

impl ReadOnlyViewKey {
    pub fn compact_address(&self, dir_owner: &[u8; 32]) -> String {
        encode_compact_address(&digest_to_bytes(&self.owner_pk), dir_owner)
    }

    pub fn full_address(&self) -> String {
        encode_full_address(&digest_to_bytes(&self.owner_pk), &self.xwing_pk)
    }

    /// Scan `AudrenLedgerState` for all incoming X-Wing stealth notes, rotated Contact Channel notes,
    /// and SelfBackup deposits/changes (strictly read-only — ZERO `spend_sk`!).
    /// Returns `(recovered_notes, discovered_contact_channels)`.
    pub fn scan_credits(
        &self,
        ledger: &AudrenLedgerState,
        max_channel_rotations: u32,
    ) -> (Vec<RecoveredNote>, Vec<ContactChannel>) {
        let mut out = Vec::new();
        let mut channels: Vec<ContactChannel> = Vec::new();
        let mut seen_pos = HashSet::new();

        // 1. Scan CiphertextPage for Hybrid X-Wing stealth mails -> recovers notes + ContactChannels!
        for entry in &ledger.mails {
            let expected_cm = ledger.leaves.get(entry.global_pos as usize);
            if let Some((note, ch)) = receive_stealth_xwing_with_view_keys(
                &self.owner_pk,
                &self.xwing_pk,
                &self.kem768_seed,
                &self.x25519_sk,
                &entry.mail,
                expected_cm,
            ) {
                channels.push(ch);
                if seen_pos.insert(entry.global_pos) {
                    out.push(RecoveredNote {
                        global_pos: entry.global_pos,
                        amount: note.amount,
                        asset_id: note.asset_id,
                        rho: note.rho,
                        cm: note.cm,
                        nullifier: None,
                        ephem_spend_sk: None,
                        source: NoteRecoverySource::XWingStealth,
                    });
                }
            }
        }

        // 2. Scan CompactMemoPage for SelfBackup deposits/changes + rotated ContactChannel repeat payments!
        for memo in &ledger.memos {
            let Some(&leaf_cm) = ledger.leaves.get(memo.global_pos as usize) else {
                continue;
            };
            match memo.flags {
                MEMO_FLAG_DEPOSIT_SB | MEMO_FLAG_SPEND_CHG_SB => {
                    if let Some(note) = open_self_backup_with_view_key(
                        &self.self_view_key,
                        &self.owner_pk,
                        &memo.view_tag,
                        &memo.payload,
                        Some(&leaf_cm),
                    ) {
                        if seen_pos.insert(memo.global_pos) {
                            out.push(RecoveredNote {
                                global_pos: memo.global_pos,
                                amount: note.amount,
                                asset_id: note.asset_id,
                                rho: note.rho,
                                cm: note.cm,
                                nullifier: None,
                                ephem_spend_sk: None,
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
                                    nullifier: None,
                                    ephem_spend_sk: None,
                                    source: NoteRecoverySource::ContactChannel { rot_epoch },
                                });
                            }
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
        (out, channels)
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

    /// Export Mode 2 Read-Only Viewing Key (ZERO `spend_sk`!).
    pub fn read_only_view_key(&self) -> ReadOnlyViewKey {
        let (self_view_key, kem768_seed, x25519_sk) = self.identity.export_view_secrets();
        ReadOnlyViewKey {
            owner_pk: self.identity.owner_pk,
            xwing_pk: self.identity.public_address().xwing_pk,
            self_view_key,
            kem768_seed,
            x25519_sk,
        }
    }

    /// Seal a `44 B` SelfBackup memo using OS CSPRNG.
    #[allow(clippy::type_complexity)]
    pub fn seal_self_backup_random(
        &self,
        amount: u64,
        asset_id: [Kb; 2],
    ) -> Result<(Digest, Digest, [u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN]), &'static str> {
        seal_self_backup_random(&self.identity.spend_sk, &self.identity.owner_pk, amount, asset_id)
    }

    /// Seal a `44 B` SelfBackup memo with an explicit 96-bit nonce (deterministic/test use).
    #[allow(clippy::type_complexity)]
    pub fn seal_self_backup(
        &self,
        amount: u64,
        asset_id: [Kb; 2],
        nonce: [u8; 12],
    ) -> Result<(Digest, Digest, [u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN]), &'static str> {
        seal_self_backup_deterministic(
            &self.identity.spend_sk,
            &self.identity.owner_pk,
            amount,
            asset_id,
            nonce,
        )
    }

    /// Derive a fresh unlinkable per-swap Ephemeral DeFi key bundle (OS CSPRNG).
    pub fn derive_defi_ephemeral_random(&self) -> Result<EphemeralDefiBundle, &'static str> {
        derive_defi_ephemeral_random(&self.identity.spend_sk)
    }

    /// Derive an unlinkable per-swap Ephemeral DeFi key bundle from an explicit 96-bit nonce.
    pub fn derive_defi_ephemeral(&self, defi_nonce: [u8; 12]) -> Result<EphemeralDefiBundle, &'static str> {
        derive_defi_ephemeral(&self.identity.spend_sk, defi_nonce)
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
    /// 3. Rotated `44 B` Contact Channel repeat payments (`flags = 4`)
    /// 4. Ephemeral DeFi swap outputs (`flags = 2`) & partial-fill/timeout refunds (`flags = 3`) WITH `ephem_spend_sk`!
    /// 5. Filters out spent notes when `spent_nullifiers` (e.g. from `ImtClient`) is supplied.
    pub fn recover_all_from_gma(
        &self,
        ledger: &AudrenLedgerState,
        spent_nullifiers: Option<&HashSet<[u8; 32]>>,
        max_channel_rotations: u32,
    ) -> (Vec<RecoveredNote>, Vec<ContactChannel>) {
        let view = self.read_only_view_key();
        let (mut notes, channels) = view.scan_credits(ledger, max_channel_rotations);
        let mut seen_pos: HashSet<u32> = notes.iter().map(|n| n.global_pos).collect();

        // Populate exact nullifiers for owner_pk notes (`hash_nullifier(spend_sk, rho, global_pos)`)
        for n in &mut notes {
            let nf = digest_to_bytes(&hash_nullifier(&self.identity.spend_sk, &n.rho, n.global_pos));
            n.nullifier = Some(nf);
        }

        // Recover Ephemeral DeFi output (`flags = 2`) and refund (`flags = 3`) dynamic memos!
        for memo in &ledger.memos {
            if memo.flags != MEMO_FLAG_DEFI_DST && memo.flags != MEMO_FLAG_DEFI_REFUND {
                continue;
            }
            let Some(&leaf_cm) = ledger.leaves.get(memo.global_pos as usize) else {
                continue;
            };
            let is_refund = memo.flags == MEMO_FLAG_DEFI_REFUND;
            if let Some(note) = open_defi_dyn_memo(
                &self.identity.spend_sk,
                is_refund,
                &memo.view_tag,
                &memo.payload,
                &leaf_cm,
            ) {
                if seen_pos.insert(memo.global_pos) {
                    let sk = note.ephem_spend_sk.expect("ephem_spend_sk");
                    let nf = digest_to_bytes(&hash_nullifier(&sk, &note.rho, memo.global_pos));
                    notes.push(RecoveredNote {
                        global_pos: memo.global_pos,
                        amount: note.amount,
                        asset_id: note.asset_id,
                        rho: note.rho,
                        cm: note.cm,
                        nullifier: Some(nf),
                        ephem_spend_sk: Some(sk),
                        source: if is_refund {
                            NoteRecoverySource::DefiRefund
                        } else {
                            NoteRecoverySource::DefiOutput
                        },
                    });
                }
            }
        }

        // Filter out already-spent notes if caller provided known spent nullifiers
        if let Some(spent) = spent_nullifiers {
            notes.retain(|n| n.nullifier.map(|nf| !spent.contains(&nf)).unwrap_or(true));
        }

        // Sort deterministically by `global_pos`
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
