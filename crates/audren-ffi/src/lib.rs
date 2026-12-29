//! Zero-panic UniFFI `0.32.2` native mobile bridge (Swift `AudrenSDK` & Kotlin `xyz.audren.sdk`)
//! for **Audren** (`PROTOCOL_VERSION = 1`).
//!
//! - **Zero elliptic-curve spend proofs:** zero-knowledge `SmallWood+GKR` over verbatim Plonky3
//!   `Poseidon2-KoalaBear-t32` (`0 B` proving key, `889,192,448` notes/epoch `O(1)` Redundant Forest)
//! - **Zero required off-chain indexer:** Pure Solana `getMultipleAccounts` (`gMA`) sync & 256-shard
//!   Depth-30 SHA-256 IMT non-membership witnesses (`$0` permanent nullifier rent)
//! - **Hybrid PQ Confidentiality:** IETF `ML-KEM-768 + X25519` X-Wing (`1,166 B` first contact) +
//!   Seed-Recoverable Rotatable `55 B` Contact Channels w/ 88-bit encrypted `inv_ref` + 24-bit View Tags +
//!   3-Tier Viewing Keys (`audfvk1`, `audivk1`) + Ephemeral DeFi Keys
//! - **1-TX Everyday Spending Cards:** `1,024`-tap tweaked-SHA-256 WOTS+ (`896 B` tap/swap sig) +
//!   deterministic stateless `576 B` cold-seed lost-phone recovery (`0x11 CardReclaim`)
//!
//! # Contract for every account-data parameter
//!
//! Every parameter documented as "raw account data" must be the data of an account the host
//! fetched at the canonical PDA **and whose owner is the Audren program**. Anyone can send
//! lamports to any address, so "the RPC returned an account" is not evidence of anything: such an
//! address has zero-length data and a foreign owner and must be passed as absent.
//!
//! # Secret hygiene
//!
//! Secret inputs (seeds, spend keys, nonces) are wiped from Rust memory before a call returns.
//! Secret-bearing records export redacted `Debug`/`Display`, which is what Kotlin `toString()`
//! and Swift `description` / `debugDescription` print. Secrets returned to the host live in
//! host-managed memory that Rust cannot wipe.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fmt;

use audren_client::disclosure::{
    canonical_cluster_name, compute_permission_challenge, generate_mode3_threshold_proof,
    permission_verifier_id, self_check_mode3_threshold_proof, GrantExpectations, ImtNonMembershipProof,
    ImtShardSnapshot, Mode3Expectations, PaymentReceipt, PermissionProofVerifier,
    PermissionSnapshot, ProofPermissionGrant, ProofPermissionRequest, SelectiveDisclosureBundle,
    SnapshotKind, ThresholdBalanceProof, DEFAULT_PERMISSION_SCOPE_ID,
};
use audren_client::ix::{
    compute_spend_ctx, encode_defi_rec_bundle, hash_defi_rec_bundle,
    hash_router_spec, normalize_router_accounts_for_hash, AccountMeta,
};
use audren_client::pda;
use audren_client::trees::{
    asset_vaults_hold_mint, compute_forest_snapshot_hash, verify_leaf_pages, AudrenLedgerState, LedgerError,
    ParsedAssetVault, ParsedCardAccount, ParsedCardState, ParsedDefiTicket, ParsedImtShard,
    ParsedMaspPool, ParsedPoolConfig, SnapshotFloors,
};
use audren_client::{
    cluster_card_nonces, derive_sender_bearer_seed as client_derive_sender_bearer_seed, inv_ref_text,
    match_card_account_to_seed, match_defi_tickets, sign_card_swap, sign_card_tap, AudrenWallet,
    ChannelScanLimits, MatchedCardAccount, RecoveredNote, DEFAULT_MAX_CHANNEL_TRIALS,
};
use audren_core::{
    CARD_MAX_TAPS, CARD_PROOF_LEN, CARD_RECLAIM_SIG_LEN, CHANNEL_MEMO_LEN, EPOCH_CAPACITY,
    IMT_DEPTH, INV_REF_LEN, MERKLE_DEPTH_4ARY, PROTOCOL_VERSION, SELF_BACKUP_LEN,
    STEALTH_XWING_MAIL_LEN, SUITE_1IN_UNION, SUITE_2IN_UNION, VIEW_TAG_LEN, XWING_CT_LEN,
    XWING_PK_LEN,
};
use audren_prover::address::{
    decode_bearer_link as core_decode_bearer, decode_compact_address as core_decode_compact,
    decode_full_address as core_decode_full, decode_fvk as core_decode_fvk,
    decode_ivk as core_decode_ivk, encode_bearer_link as core_encode_bearer,
    encode_compact_address as core_encode_compact, encode_full_address as core_encode_full,
    encode_fvk as core_encode_fvk, encode_ivk as core_encode_ivk,
};
use audren_prover::{
    compute_card_config_hash, derive_asset_id, digest_from_bytes, digest_to_bytes,
    hash_merkle_4ary, hash_note_u64, hash_nullifier_checked, hash_pk, kem_id_from_xwing_pk,
    prove_audren_proof, receive_stealth_xwing_identity, send_stealth_xwing_deterministic,
    verify_audren_proof, verify_card_reclaim_sig, verify_card_sig, verify_card_swap_sig,
    AudrenIdentity, AudrenPublicInputs, AudrenSpendWitness, AudrenVerifyScratch, Digest,
    FullViewingKey, HostSha256, ImtClient, Kb, RedundantForestClient, FVK_BYTES_LEN,
    IVK_BYTES_LEN,
};
use rand::rngs::OsRng;
use rand::RngCore;
use solana_address::Address;
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

// =============================================================================
// Error & Conversion Helpers (100% Zero-Panic!)
// =============================================================================

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum AudrenFfiError {
    #[error("Invalid input length or encoding: {reason}")]
    InvalidInput { reason: String },
    #[error("Cryptographic proof or verification failed: {reason}")]
    CryptoError { reason: String },
    #[error("Ledger or tree state error: {reason}")]
    StateError { reason: String },
    /// An account passed in is not what its address must hold (size, magic, epoch, page id, an
    /// impossible count), or a page list does not have the length `audren_plan_ledger_fetch`
    /// gave. No chain state produces this.
    #[error("Malformed account: {reason}")]
    MalformedAccount { reason: String },
    /// Every account is well formed, but together they do not describe one chain state. This is
    /// what a deposit, spend, or history catch-up landing between two reads looks like, and also
    /// what an endpoint withholding or substituting pages looks like. Read BOTH `MaspPool` and
    /// `PoolConfig` again: if either account's bytes changed, fetch everything again and retry
    /// (4 attempts in total); if neither changed, do not retry.
    #[error("Inconsistent snapshot: {reason}")]
    InconsistentSnapshot { reason: String },
    /// The snapshot is older than the one recorded in the `floors` passed in: a rolled-back or
    /// lagging endpoint.
    #[error("Stale snapshot: {reason}")]
    StaleSnapshot { reason: String },
    /// The accounts describe a ledger of `needed_pages` pages, more than the `max_pages` the
    /// caller allowed for one read. Either the endpoint reports absurd counters, or the pool has
    /// grown past the budget: pass a `max_pages` of at least `needed_pages` to read it.
    #[error("Ledger spans {needed_pages} pages, above the budget of {max_pages}")]
    PageBudgetExceeded { needed_pages: u64, max_pages: u32 },
}

impl From<LedgerError> for AudrenFfiError {
    fn from(e: LedgerError) -> Self {
        let reason = e.check().to_string();
        match e {
            LedgerError::Malformed(_) => Self::MalformedAccount { reason },
            LedgerError::InconsistentSnapshot(_) => Self::InconsistentSnapshot { reason },
            LedgerError::StaleBelowFloor(_) => Self::StaleSnapshot { reason },
        }
    }
}

fn err_in(msg: impl Into<String>) -> AudrenFfiError {
    AudrenFfiError::InvalidInput { reason: msg.into() }
}
fn err_crypto(msg: impl Into<String>) -> AudrenFfiError {
    AudrenFfiError::CryptoError { reason: msg.into() }
}
fn err_state(msg: impl Into<String>) -> AudrenFfiError {
    AudrenFfiError::StateError { reason: msg.into() }
}
fn err_malformed(msg: impl Into<String>) -> AudrenFfiError {
    AudrenFfiError::MalformedAccount { reason: msg.into() }
}

fn to_arr<const N: usize>(v: &[u8], label: &str) -> Result<[u8; N], AudrenFfiError> {
    v.try_into()
        .map_err(|_| err_in(format!("{label}: expected {N} bytes, got {}", v.len())))
}

/// Copy a secret received over the FFI into a fixed-size array that is wiped when dropped.
/// Every export wraps its secret parameters in `Zeroizing` as its first statement (see
/// `wipe_on_drop!`), so the caller-side buffer is wiped on every return path as well.
fn secret_arr<const N: usize>(v: &[u8], label: &str) -> Result<Zeroizing<[u8; N]>, AudrenFfiError> {
    if v.len() != N {
        return Err(err_in(format!("{label}: expected {N} bytes, got {}", v.len())));
    }
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(v);
    Ok(out)
}

fn to_digest(v: &[u8], label: &str) -> Result<Digest, AudrenFfiError> {
    let a = to_arr::<32>(v, label)?;
    digest_from_bytes(&a).map_err(|_| err_in(format!("{label}: non-canonical KoalaBear limb")))
}

/// [`to_digest`] for secret material: the byte buffers are wiped after parsing.
fn secret_digest(v: &[u8], label: &str) -> Result<Digest, AudrenFfiError> {
    let a = secret_arr::<32>(v, label)?;
    digest_from_bytes(&*a).map_err(|_| err_in(format!("{label}: non-canonical KoalaBear limb")))
}

fn to_asset_id(v: &[u8], label: &str) -> Result<[Kb; 2], AudrenFfiError> {
    let a = to_arr::<8>(v, label)?;
    let a0 = u32::from_le_bytes([a[0], a[1], a[2], a[3]]);
    let a1 = u32::from_le_bytes([a[4], a[5], a[6], a[7]]);
    if a0 >= audren_core::KB_P || a1 >= audren_core::KB_P {
        return Err(err_in(format!("{label}: non-canonical asset_id limb")));
    }
    Ok([Kb(a0), Kb(a1)])
}

fn asset_id_to_vec(a: [Kb; 2]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    out.extend_from_slice(&a[0].0.to_le_bytes());
    out.extend_from_slice(&a[1].0.to_le_bytes());
    out
}

fn parse_addr(s: &str, label: &str) -> Result<Address, AudrenFfiError> {
    let raw = bs58::decode(s)
        .into_vec()
        .map_err(|e| err_in(format!("{label}: invalid base58: {e}")))?;
    Ok(Address::new_from_array(to_arr::<32>(&raw, label)?))
}

fn opt_addr(s: Option<String>, label: &str) -> Result<Option<Address>, AudrenFfiError> {
    s.map(|v| parse_addr(&v, label)).transpose()
}

fn os_random<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut s = Zeroizing::new([0u8; N]);
    OsRng.fill_bytes(&mut *s);
    s
}

/// A caller-supplied secret of exactly `N` bytes, or `N` fresh OS-CSPRNG bytes when absent.
fn secret_or_random<const N: usize>(
    v: Option<&[u8]>,
    label: &str,
) -> Result<Zeroizing<[u8; N]>, AudrenFfiError> {
    match v {
        Some(v) => secret_arr::<N>(v, label),
        None => Ok(os_random::<N>()),
    }
}

fn wallet_from(master_seed: &[u8], label: &str) -> Result<AudrenWallet, AudrenFfiError> {
    Ok(AudrenWallet::from_seed(*secret_arr::<32>(master_seed, label)?))
}

fn valid_cluster(cluster: &str) -> Result<&str, AudrenFfiError> {
    let cl = cluster.trim();
    if cl.is_empty() || cl.len() > u16::MAX as usize {
        return Err(err_in("cluster must be a non-empty string (e.g. \"mainnet-beta\" or \"devnet\")"));
    }
    Ok(cl)
}

/// Rebind each named secret parameter into a `Zeroizing` wrapper. Used as the first statement of
/// an export so the buffers handed over by the host are wiped on every return path, including
/// early errors raised while parsing unrelated arguments.
macro_rules! wipe_on_drop {
    ($($name:ident),+ $(,)?) => {
        $(let $name = Zeroizing::new($name);)+
    };
}

/// Implements `Display` as the type's redacted `Debug`, so the exported `Display` (Kotlin
/// `toString()`, Swift `description`) can never print a secret field.
macro_rules! redacted_display {
    ($($t:ty),+ $(,)?) => {$(
        impl fmt::Display for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Debug::fmt(self, f)
            }
        }
    )+};
}

// =============================================================================
// Records (redacted `Debug`/`Display` exported for every secret-bearing type)
// =============================================================================

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiProtocolConstants {
    pub protocol_version: u8,
    pub merkle_depth_4ary: u32,
    pub epoch_capacity: u32,
    pub imt_depth: u32,
    pub xwing_pk_len: u32,
    pub xwing_ct_len: u32,
    pub stealth_xwing_mail_len: u32,
    pub self_backup_len: u32,
    pub channel_memo_len: u32,
    pub inv_ref_len: u32,
    pub card_max_taps: u16,
    pub card_proof_len: u32,
    pub card_reclaim_sig_len: u32,
    pub suite_1in_union: u8,
    pub suite_2in_union: u8,
    /// Exact data size of a `DefiTicket` account (the `dataSize` filter for
    /// `audren_match_defi_tickets`).
    pub defi_ticket_size: u32,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPdaResult {
    pub address: String,
    pub bytes: Vec<u8>,
    pub bump: u8,
}

/// Public and viewing-level keys of a wallet. Contains no spend authority: the cold `spend_sk`
/// is only ever returned by `audren_export_spend_key`.
#[derive(Clone, uniffi::Record)]
#[uniffi::export(Debug, Display)]
pub struct FfiWalletKeys {
    /// Viewing/nullifier key (secret: reveals which notes are spent).
    pub nk: Vec<u8>,
    pub owner_pk: Vec<u8>,
    pub xwing_pk: Vec<u8>,
    pub kem_id: Vec<u8>,
    pub full_address: String,
    /// Watch-only Full Viewing Key (secret: reveals every balance and payment).
    pub fvk_bech32: String,
    /// Merchant Incoming Viewing Key (secret: reveals every incoming payment).
    pub ivk_bech32: String,
}

impl fmt::Debug for FfiWalletKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiWalletKeys")
            .field("nk", &"<REDACTED>")
            .field("fvk_bech32", &"<REDACTED>")
            .field("ivk_bech32", &"<REDACTED>")
            .field("full_address", &self.full_address)
            .finish()
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiCompactAddress {
    pub owner_pk: Vec<u8>,
    pub dir_owner: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiFullAddress {
    pub owner_pk: Vec<u8>,
    pub xwing_pk: Vec<u8>,
}

#[derive(Clone, uniffi::Record)]
#[uniffi::export(Debug, Display)]
pub struct FfiBearerLink {
    /// Bearer spend authority over the linked note.
    pub bearer_seed: Vec<u8>,
    pub asset_hint: Vec<u8>,
    /// Owner key of the link's notes. To fund the link, pay it with the `rho` and memo from
    /// `audren_seal_bearer_funding_memo`.
    pub owner_pk: Vec<u8>,
    /// **Do not fund the link with this value.** It comes without a memo, and nobody finds a note that
    /// has none: not the sender's scan, not the person who opens the link.
    pub rho: Vec<u8>,
}

impl fmt::Debug for FfiBearerLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiBearerLink")
            .field("bearer_seed", &"<REDACTED>")
            .field("rho", &"<REDACTED>")
            .field("asset_hint", &self.asset_hint)
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
#[uniffi::export(Debug, Display)]
pub struct FfiXWingSendResult {
    pub rho: Vec<u8>,
    pub commitment: Vec<u8>,
    pub mail_1166: Vec<u8>,
}

impl fmt::Debug for FfiXWingSendResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiXWingSendResult")
            .field("rho", &"<REDACTED>")
            .field("mail_len", &self.mail_1166.len())
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
#[uniffi::export(Debug, Display)]
pub struct FfiSelfBackupResult {
    pub rho: Vec<u8>,
    pub commitment: Vec<u8>,
    pub view_tag: Vec<u8>,
    pub memo_55: Vec<u8>,
}

impl fmt::Debug for FfiSelfBackupResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiSelfBackupResult")
            .field("rho", &"<REDACTED>")
            .field("view_tag", &self.view_tag)
            .finish()
    }
}

/// A note whose decrypted opening reproduces the on-chain commitment the host supplied.
#[derive(Clone, uniffi::Record)]
#[uniffi::export(Debug, Display)]
pub struct FfiDecryptedNote {
    pub amount: u64,
    pub asset_id: Vec<u8>,
    pub rho: Vec<u8>,
    pub commitment: Vec<u8>,
    /// 88-bit invoice reference chosen by the sender (authenticated by the memo AEAD). Show it with
    /// `audren_inv_ref_text`.
    pub inv_ref: Vec<u8>,
}

impl fmt::Debug for FfiDecryptedNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiDecryptedNote")
            .field("amount", &self.amount)
            .field("rho", &"<REDACTED>")
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
#[uniffi::export(Debug, Display)]
pub struct FfiDefiEphemeralResult {
    pub defi_nonce: Vec<u8>,
    pub ephem_sk: Vec<u8>,
    pub ephem_nk: Vec<u8>,
    pub ephem_pk: Vec<u8>,
    pub dst_rho: Vec<u8>,
    pub refund_rho: Vec<u8>,
    pub rec_bundle_146: Vec<u8>,
    pub rec_bundle_hash: Vec<u8>,
}

impl fmt::Debug for FfiDefiEphemeralResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiDefiEphemeralResult")
            .field("ephem_sk", &"<REDACTED>")
            .field("ephem_nk", &"<REDACTED>")
            .field("dst_rho", &"<REDACTED>")
            .field("refund_rho", &"<REDACTED>")
            .finish()
    }
}

/// A shielded note recovered from an authenticated ledger. Its opening was re-hashed and equals
/// the authenticated on-chain leaf commitment at `global_pos`.
#[derive(Clone, uniffi::Record)]
#[uniffi::export(Debug, Display)]
pub struct FfiRecoveredNote {
    pub global_pos: u32,
    pub amount: u64,
    /// 62-bit token id. A second mint with the id of a well-known one can be made on purpose, so
    /// call `audren_asset_vault_holds_mint` before showing the amount under a token's name.
    pub asset_id: Vec<u8>,
    pub rho: Vec<u8>,
    pub commitment: Vec<u8>,
    /// Bytes the payer chose. Show them with `audren_inv_ref_text`.
    pub inv_ref: Vec<u8>,
    pub nullifier: Option<Vec<u8>>,
    /// Spend key of an Ephemeral DeFi output/refund note (secret).
    pub ephem_spend_sk: Option<Vec<u8>>,
    pub ephem_nk: Option<Vec<u8>>,
    /// Where the note was found. `ContactChannel` entries can have been made by either side, because
    /// sender and recipient hold the same channel key: they do not prove who paid.
    pub source_kind: String,
}

impl fmt::Debug for FfiRecoveredNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiRecoveredNote")
            .field("global_pos", &self.global_pos)
            .field("amount", &self.amount)
            .field("source_kind", &self.source_kind)
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

/// Raw data of one program-owned `ImtShard` PDA (`audren_pda_imt_shard(program, epoch, shard)`).
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiImtShardAccount {
    pub shard: u8,
    pub data: Vec<u8>,
}

/// The counters of the last snapshot a wallet accepted for one epoch. Opaque to the host: store
/// the value `audren_gma_recover_wallet` returns, keyed by `(cluster, program, epoch)`, and pass it
/// back as `FfiLedgerAccounts.floors` on the next read of that epoch.
///
/// All four counters only grow within an epoch, so a snapshot of the same epoch below any of them
/// is older than state the wallet already saw and fails with `StaleSnapshot`. They restart with
/// every epoch: floors recorded for another epoch are not applied, so the first read of a new
/// epoch is never rejected because of the previous one.
///
/// Store floors only from reads at `finalized` commitment. Counters from a `processed` or
/// `confirmed` read that the cluster later rolls back are ahead of the canonical chain, which then
/// fails as `StaleSnapshot` until it has passed that point.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiSnapshotFloors {
    /// Epoch the counters were recorded in.
    pub epoch: u32,
    /// `MaspPool.next_seq`.
    pub min_next_seq: u32,
    /// `MaspPool.nf_count`.
    pub min_nf_count: u32,
    /// `PoolConfig.active_memo_page`.
    pub min_active_memo_page: u32,
    /// `PoolConfig.active_ct_page`.
    pub min_active_ct_page: u32,
}

fn floors_from_ffi(f: Option<&FfiSnapshotFloors>) -> SnapshotFloors {
    f.map_or_else(SnapshotFloors::default, |f| SnapshotFloors {
        epoch: f.epoch,
        min_next_seq: f.min_next_seq,
        min_nf_count: f.min_nf_count,
        min_active_memo_page: f.min_active_memo_page,
        min_active_ct_page: f.min_active_ct_page,
    })
}

fn floors_to_ffi(f: SnapshotFloors) -> FfiSnapshotFloors {
    FfiSnapshotFloors {
        epoch: f.epoch,
        min_next_seq: f.min_next_seq,
        min_nf_count: f.min_nf_count,
        min_active_memo_page: f.min_active_memo_page,
        min_active_ct_page: f.min_active_ct_page,
    }
}

/// One consistent snapshot of the program-owned accounts of an epoch, as raw account data.
/// `audren_plan_ledger_fetch` gives the exact page counts for every field.
///
/// **Consistency.** Every account must describe the same chain state. Read `MaspPool` and
/// `PoolConfig` together in one `getMultipleAccounts` call, then every page the plan lists, at
/// one commitment. When a deposit, spend, or history catch-up lands in between, the call that
/// consumes this record fails with `InconsistentSnapshot` instead of returning a partial result.
/// What to do then:
///
/// 1. Read BOTH `MaspPool` and `PoolConfig` again.
/// 2. Either account's bytes differ from `pool_data` / `cfg_data`: the ledger or `PoolConfig`
///    history state moved while it was being read. Fetch every account again (start from
///    `audren_plan_ledger_fetch`) and repeat the call. Stop after 4 attempts in total.
/// 3. Neither account's bytes changed: this is not a race, and repeating the same read cannot
///    succeed. Do not retry; report the error (the endpoint is serving pages that cannot belong
///    together).
///
/// The same rule applies to `StaleSnapshot` and `MalformedAccount`: repeat only when `MaspPool` or
/// `PoolConfig` bytes changed.
///
/// **Ownership.** For each address pass the account's data only if its owner is the Audren
/// program; an address that does not exist, or that merely holds lamports, is "absent".
///
/// **Trust.** `MaspPool`, `PoolConfig` and the `ImtShard` accounts are the trust anchors: they
/// are whatever the RPC endpoint reports. Leaves authenticate against `MaspPool`, nullifiers
/// authenticate against `ImtShard`, and covered memo/mail prefixes authenticate against
/// `PoolConfig` rolling SHA-256 heads (`auth_version == 1`); an endpoint supplying both forged or
/// stale anchors and matching pages is only bounded by `floors`, and providers can refuse service.
/// Uncovered active records remain RPC-supplied (notes then appear on a later honest sync), and
/// on-chain commitments never make the wallet credit a note that is not in the forest (nor force a
/// sender to encrypt a usable memo).
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiLedgerAccounts {
    /// `MaspPool` PDA (`audren_pda_masp_pool`). The trust anchor of the whole snapshot.
    pub pool_data: Vec<u8>,
    /// `PoolConfig` PDA (`audren_pda_pool_config`).
    pub cfg_data: Vec<u8>,
    /// `LeafPage` PDAs `0, 1, 2, …` in order: exactly `ceil(next_seq / 256)` pages
    /// (`next_seq` = little-endian `u32` at `pool_data[16..20]`). Authenticated against the pool.
    pub leaf_pages: Vec<Vec<u8>>,
    /// `CompactMemoPage` PDAs `0..=active_memo_page` in order: exactly `active_memo_page + 1`
    /// slots (`active_memo_page` = little-endian `u32` at `cfg_data[160..164]`). Every page below
    /// the active one must be present and full. Only the last slot may be absent (`nil`/`null`
    /// or empty data) when the program has not initialised that page yet.
    pub memo_pages: Vec<Option<Vec<u8>>>,
    /// `CiphertextPage` PDAs `0..=active_ct_page` in order (`active_ct_page` = little-endian
    /// `u32` at `cfg_data[164..168]`), same rules as `memo_pages`.
    pub ct_pages: Vec<Option<Vec<u8>>>,
    /// `NullifierPage` PDAs `0, 1, 2, …` in order: exactly `ceil(nf_count / 256)` pages
    /// (`nf_count` = little-endian `u32` at `pool_data[32..36]`).
    pub nf_pages: Vec<Vec<u8>>,
    /// Every existing program-owned `ImtShard` PDA among shards `0..=255`. A shard that holds a
    /// nullifier and is missing here fails the call; shards that were never used do not exist
    /// on-chain and are simply omitted.
    pub imt_shards: Vec<FfiImtShardAccount>,
    /// The epoch being read: the one every address above was derived from (default `0`).
    /// Accounts that report another epoch fail with `MalformedAccount`, so an endpoint cannot
    /// answer a read of one epoch with the accounts of another.
    #[uniffi(default = 0)]
    pub epoch: u32,
    /// `FfiGmaScanResult.floors` of the wallet's previous accepted read of this epoch, as stored
    /// by the host; `nil`/`null` on the first read. A snapshot behind it is rejected with
    /// `StaleSnapshot`, so the RPC endpoint cannot roll the wallet back or serve an old
    /// `PoolConfig` that cuts the memo and mail page lists short.
    #[uniffi(default = None)]
    pub floors: Option<FfiSnapshotFloors>,
}

/// How many pages of each kind a wallet sync must fetch for one epoch. The plan depends only on
/// the pool's public counters, never on which notes a wallet owns, so following it reveals
/// nothing about the wallet. Page `i` of a family lives at `audren_pda_*_page(program, epoch, i)`.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiLedgerFetchPlan {
    pub epoch: u32,
    pub next_seq: u32,
    pub nf_count: u32,
    /// `LeafPage`s `0..leaf_page_count` (`audren_pda_leaf_page`): all must exist and be
    /// program-owned -> `FfiLedgerAccounts.leaf_pages`, in order.
    pub leaf_page_count: u32,
    /// `CompactMemoPage`s `0..memo_page_count` (`audren_pda_memo_page`): one slot each ->
    /// `FfiLedgerAccounts.memo_pages`; `nil`/`null` for an address that does not exist or is not
    /// program-owned (only legitimate for the last one).
    pub memo_page_count: u64,
    /// `CiphertextPage`s `0..ct_page_count` (`audren_pda_ct_page`), same rule as memo pages.
    pub ct_page_count: u64,
    /// `NullifierPage`s `0..nf_page_count` (`audren_pda_nf_page`): all must exist and be
    /// program-owned -> `FfiLedgerAccounts.nf_pages`, in order.
    pub nf_page_count: u32,
    /// Always 256: `ImtShard`s `0..=255` (`audren_pda_imt_shard`). Pass every one that exists and
    /// is program-owned as `FfiImtShardAccount { shard, data }`; skip the others.
    pub imt_shard_count: u32,
}

/// Result of an authenticated wallet recovery.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiGmaScanResult {
    /// The epoch that was read (`FfiLedgerAccounts.epoch`).
    pub epoch: u32,
    /// The counters of the accepted snapshot (`min_next_seq` is `MaspPool.next_seq`,
    /// `min_nf_count` is `MaspPool.nf_count`). Store it, replacing the previous value for this
    /// `(cluster, program, epoch)`, and pass it back as `FfiLedgerAccounts.floors` next time.
    pub floors: FfiSnapshotFloors,
    pub forest_snapshot_hash: Vec<u8>,
    pub discovered_channels: u32,
    /// `false` = the search for repeat payments stopped at `max_channel_trials`, so payments may be
    /// missing from both note lists. They are safe on chain. Show the balance as incomplete and call
    /// again with `max_channel_trials` of at least `channel_trials_needed`.
    /// `true` covers the search as asked for: a payment made after more than `max_channel_rotations`
    /// unused rotations in a row is found only with a larger `max_channel_rotations`.
    pub channel_scan_complete: bool,
    /// Trials the whole search takes as far as this call could tell.
    pub channel_trials_needed: u64,
    /// Channels paid on so close to rotation 1,024 (or `max_channel_rotations`, when that is larger), the
    /// last one searched, that this call could not look `max_channel_rotations` past the last payment. If a payment from such a sender is missing,
    /// it is safe on chain; ask the sender to pay again as a first contact from now on.
    pub channels_at_rotation_limit: u32,
    /// Notes whose nullifier is absent from the spent set authenticated against the on-chain
    /// `ImtShard` roots. This is the wallet balance once `channel_scan_complete` is `true`.
    pub unspent_notes: Vec<FfiRecoveredNote>,
    /// Notes whose nullifier is in the authenticated spent set (payment history; their
    /// nullifiers are the input of `audren_match_defi_tickets`).
    ///
    /// **Deciding whether a submitted spend landed.** A note appearing here proves the note was
    /// spent, not which transaction spent it: a retry, another device of the same wallet, or a
    /// spend to a different recipient all produce the same nullifier. Mark a pending operation
    /// settled only when its input note is here *and* an output note that operation created is
    /// in the ledger: its change note appears in `unspent_notes` / `spent_notes` with exactly the
    /// `commitment` the wallet computed when it built the spend. An operation that created no
    /// note this wallet can recover (a full exit, or a payment of the exact note amount) has no
    /// such witness in this result; confirm it by the status of its transaction signature.
    pub spent_notes: Vec<FfiRecoveredNote>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiCardDerived {
    pub card_id: Vec<u8>,
    pub wots_root: Vec<u8>,
    pub recovery_root: Vec<u8>,
    pub config_hash: Vec<u8>,
    pub card_pda: String,
    pub card_bump: u8,
    pub card_ata: String,
    pub card_ata_bump: u8,
}

#[derive(Clone, uniffi::Record)]
pub struct FfiSpendProofResult {
    pub proof: Vec<u8>,
    pub nf1: Vec<u8>,
    pub nf2: Vec<u8>,
    pub cm_chg: Vec<u8>,
    pub cm_bob: Vec<u8>,
}

impl fmt::Debug for FfiSpendProofResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiSpendProofResult")
            .field("proof_len", &self.proof.len())
            .finish()
    }
}

/// `(shard_id, next_idx, root)` of one `ImtShard` inside a `FfiPermissionSnapshot`.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiImtShardSnap {
    pub shard_id: u8,
    pub next_idx: u32,
    pub root: Vec<u8>,
}

/// Pool state a Mode 3 proof is made over: forest snapshot plus the `ImtShard` root(s) of the
/// proved note(s).
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPermissionSnapshot {
    /// Slot at which the prover read the pool. A verifier refuses one in the future of its own chain
    /// clock, and for a live grant one more than `max_snapshot_age_slots` behind it.
    pub slot: u64,
    pub epoch: u32,
    pub forest_seq: u32,
    pub forest_hash: Vec<u8>,
    pub imt_shards: Vec<FfiImtShardSnap>,
}

/// Terms of a Proof Permission agreed between wallet owner and relying party. Both sides must
/// hold identical terms: every field except `proof_ttl_sec` and `revoked_at_sec` is hashed into
/// the challenge (an absent `valid_until_sec` or `max_uses` hashes as `0`). The two unhashed
/// fields are therefore whatever the relying party's own copy says; its
/// `FfiGrantExpectations.max_proof_ttl_sec` bounds the proof lifetime.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPermissionGrant {
    pub grant_id: Vec<u8>,
    /// Cluster label, hashed verbatim (e.g. `"mainnet-beta"`, `"devnet"`).
    pub cluster: String,
    pub program_id: String,
    pub epoch: u32,
    /// Relying party the proof is restricted to; also determines the proof's verifier identity.
    pub recipient: String,
    pub purpose: String,
    pub mint_bytes: Vec<u8>,
    pub min_amount: u64,
    pub valid_from_sec: u64,
    /// `nil` = ongoing until revoked.
    pub valid_until_sec: Option<u64>,
    /// `0` = no cadence windowing.
    pub cadence_sec: u64,
    /// `nil` = unlimited.
    pub max_uses: Option<u32>,
    pub proof_ttl_sec: u64,
    /// Present for a historical-snapshot permission (the pinned snapshot); `nil` for a live one.
    pub historical_snapshot: Option<FfiPermissionSnapshot>,
    pub single_use: bool,
    pub revoked_at_sec: Option<u64>,
}

/// One proof request issued by the relying party.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPermissionRequest {
    pub grant_id: Vec<u8>,
    /// 32 fresh random bytes generated by the relying party for this request. Reusing a nonce
    /// makes an old proof replayable.
    pub request_nonce: Vec<u8>,
    pub period_index: u64,
    pub issued_at_sec: u64,
    pub not_before_sec: u64,
    pub expires_at_sec: u64,
    pub snapshot: FfiPermissionSnapshot,
}

/// The relying party's part of a request: everything except the snapshot, which the prover
/// fills in from its own authenticated ledger.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPermissionRequestTerms {
    /// 32 fresh random bytes generated by the relying party for this request.
    pub request_nonce: Vec<u8>,
    pub period_index: u64,
    pub issued_at_sec: u64,
    pub not_before_sec: u64,
    pub expires_at_sec: u64,
}

/// A Mode 3 threshold proof. It carries the nullifier(s) of the proved note(s): whoever receives
/// it can recognise the later on-chain spend of those notes.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiMode3Proof {
    pub suite_id: u8,
    pub program_id: String,
    pub epoch: u32,
    pub expires_at_slot: u64,
    pub verifier_id: Vec<u8>,
    pub scope_id: u32,
    pub proof: Vec<u8>,
    pub nf1: Vec<u8>,
    pub nf2: Option<Vec<u8>>,
    pub cm_surplus: Vec<u8>,
    pub imt_shard_1: u8,
    pub imt_next_idx_1: u32,
    pub imt_witness_1: Vec<u8>,
    pub imt_shard_2: Option<u8>,
    pub imt_next_idx_2: Option<u32>,
    pub imt_witness_2: Option<Vec<u8>>,
    pub threshold: u64,
    pub asset_id: Vec<u8>,
    pub challenge: Vec<u8>,
}

/// What the wallet sends back to the relying party.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiMode3Presentation {
    pub request: FfiPermissionRequest,
    pub proof: FfiMode3Proof,
}

/// What a relying party requires of a grant before it accepts a proof under it. Every value is
/// the relying party's own; the grant it is compared with came from the wallet side.
///
/// Only `mint_bytes`, `min_amount` and `recipient` have to be stated. Every `nil`/`null` field
/// takes the strict default written on it.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiGrantExpectations {
    /// Mint the holdings must be in (32 zero bytes for native SOL).
    pub mint_bytes: Vec<u8>,
    /// Smallest threshold accepted (`>= 1`). The grant's `min_amount` must be at least this.
    pub min_amount: u64,
    /// Identity the proofs must be addressed to: this relying party.
    pub recipient: String,
    /// `nil` = any purpose.
    #[uniffi(default = None)]
    pub purpose: Option<String>,
    /// `nil` = `"mainnet-beta"`.
    #[uniffi(default = None)]
    pub cluster: Option<String>,
    /// `nil` = the canonical Audren program.
    #[uniffi(default = None)]
    pub program_id: Option<String>,
    /// `nil` = epoch `0`.
    #[uniffi(default = None)]
    pub epoch: Option<u32>,
    /// `nil` = the grant must be live: the proof holds against the chain as it is now. Set it to
    /// accept a historical grant, to the exact snapshot the relying party itself read from the
    /// chain and archived; a grant pinned to any other snapshot is refused. A proof against a
    /// past snapshot shows the funds existed then, not that they are still unspent.
    #[uniffi(default = None)]
    pub historical_snapshot: Option<FfiPermissionSnapshot>,
    /// `nil` = `true`: the grant must make each request single-use.
    #[uniffi(default = None)]
    pub single_use: Option<bool>,
    /// Longest proof lifetime accepted, in seconds. `nil` = 3,600 (one hour).
    #[uniffi(default = None)]
    pub max_proof_ttl_sec: Option<u64>,
}

/// Outcome of `audren_verify_mode3_presentation`.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiPermissionVerdict {
    pub ok: bool,
    /// What this acceptance used up; empty unless `ok`. Before granting anything, insert all of them in
    /// one transaction into a table with a unique key. If one is already there, the use was spent
    /// before or on another server: refuse.
    ///
    /// `nonce:<request nonce>` for a single-use grant, `period:<grant id>:<period index>` for one with a
    /// cadence, `use:<grant id>:<n>` for one with `max_uses` (`n` = highest known use + 1). Nonce and
    /// grant id are 64 lowercase hex digits. Every Audren SDK writes the same strings.
    pub use_keys: Vec<String>,
    /// The scope the proof is bound to; `nil` unless `ok`.
    pub scope_id: Option<u32>,
    /// Stable rejection code; `nil` when `ok`.
    ///
    /// The grant is not what the relying party requires: `ProgramMismatch`, `ClusterMismatch`,
    /// `PoolMismatch`, `MintMismatch`, `MinAmountMismatch`, `HistoricalSnapshotUntrusted`,
    /// `RecipientMismatch`, `PurposeMismatch`, `TermsMismatch` (single-use setting or proof
    /// lifetime). The grant or request window: `Revoked`, `NotYetActive`, `GrantExpired`,
    /// `NotYetValid`, `ProofExpired`. Used up according to `used_keys`: `AlreadyUsed`, `LimitReached`,
    /// `PeriodAlreadyUsed`. The proof: `ChallengeMismatch`, `VerifierMismatch`, `ScopeMismatch`,
    /// `TermsMismatch`, `CryptoFailed`. The chain state: `MintMismatch` (also when the vault passed in is
    /// missing, of another epoch or holds another mint), `SnapshotMismatch`, `SnapshotTooOld`, and
    /// `ShardAccountMissing` when a shard the snapshot names has no program-owned `ImtShard`
    /// account in `imt_shards`, so the note cannot be shown unspent.
    pub code: Option<String>,
}

// =============================================================================
// Constants & PDAs
// =============================================================================

#[uniffi::export]
pub fn audren_protocol_constants() -> FfiProtocolConstants {
    FfiProtocolConstants {
        protocol_version: PROTOCOL_VERSION,
        merkle_depth_4ary: MERKLE_DEPTH_4ARY as u32,
        epoch_capacity: EPOCH_CAPACITY,
        imt_depth: IMT_DEPTH as u32,
        xwing_pk_len: XWING_PK_LEN as u32,
        xwing_ct_len: XWING_CT_LEN as u32,
        stealth_xwing_mail_len: STEALTH_XWING_MAIL_LEN as u32,
        self_backup_len: SELF_BACKUP_LEN as u32,
        channel_memo_len: CHANNEL_MEMO_LEN as u32,
        inv_ref_len: INV_REF_LEN as u32,
        card_max_taps: CARD_MAX_TAPS,
        card_proof_len: CARD_PROOF_LEN as u32,
        card_reclaim_sig_len: CARD_RECLAIM_SIG_LEN as u32,
        suite_1in_union: SUITE_1IN_UNION,
        suite_2in_union: SUITE_2IN_UNION,
        defi_ticket_size: audren_core::DEFI_TICKET_SIZE as u32,
    }
}

fn pda_res(pair: (Address, u8)) -> FfiPdaResult {
    FfiPdaResult {
        address: pair.0.to_string(),
        bytes: pair.0.as_ref().to_vec(),
        bump: pair.1,
    }
}

#[uniffi::export]
pub fn audren_derive_asset_id(mint_bytes: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    let m = to_arr::<32>(&mint_bytes, "mint_bytes")?;
    Ok(asset_id_to_vec(derive_asset_id(&m)))
}

#[uniffi::export]
pub fn audren_pda_pool_config(program_id: String, epoch: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::pool_config_pda(&parse_addr(&program_id, "program_id")?, epoch)))
}

#[uniffi::export]
pub fn audren_pda_masp_pool(program_id: String, epoch: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::masp_pool_pda(&parse_addr(&program_id, "program_id")?, epoch)))
}

#[uniffi::export]
pub fn audren_pda_root_hist(program_id: String, epoch: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::root_hist_pda(&parse_addr(&program_id, "program_id")?, epoch)))
}

#[uniffi::export]
pub fn audren_pda_checkpoint_ring(program_id: String, epoch: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::checkpoint_ring_pda(&parse_addr(&program_id, "program_id")?, epoch)))
}

#[uniffi::export]
pub fn audren_pda_imt_shard(program_id: String, epoch: u32, shard: u8) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::imt_shard_pda(&parse_addr(&program_id, "program_id")?, epoch, shard)))
}

#[uniffi::export]
pub fn audren_pda_asset_vault(program_id: String, epoch: u32, asset_id: Vec<u8>) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::asset_vault_pda(&parse_addr(&program_id, "program_id")?, epoch, to_asset_id(&asset_id, "asset_id")?)))
}

#[uniffi::export]
pub fn audren_pda_vault_auth(program_id: String, epoch: u32, asset_id: Vec<u8>) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::vault_auth_pda(&parse_addr(&program_id, "program_id")?, epoch, to_asset_id(&asset_id, "asset_id")?)))
}

#[uniffi::export]
pub fn audren_pda_vault_ata(program_id: String, epoch: u32, asset_id: Vec<u8>) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::vault_ata_pda(&parse_addr(&program_id, "program_id")?, epoch, to_asset_id(&asset_id, "asset_id")?)))
}

#[uniffi::export]
pub fn audren_pda_leaf_page(program_id: String, epoch: u32, page_id: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::leaf_page_pda(&parse_addr(&program_id, "program_id")?, epoch, page_id)))
}

#[uniffi::export]
pub fn audren_pda_nf_page(program_id: String, epoch: u32, page_id: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::nf_page_pda(&parse_addr(&program_id, "program_id")?, epoch, page_id)))
}

#[uniffi::export]
pub fn audren_pda_memo_page(program_id: String, epoch: u32, page_id: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::memo_page_pda(&parse_addr(&program_id, "program_id")?, epoch, page_id)))
}

#[uniffi::export]
pub fn audren_pda_ct_page(program_id: String, epoch: u32, page_id: u32) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::ct_page_pda(&parse_addr(&program_id, "program_id")?, epoch, page_id)))
}

#[uniffi::export]
pub fn audren_pda_stealth_dir(program_id: String, owner: String) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::stealth_dir_pda(&parse_addr(&program_id, "program_id")?, &parse_addr(&owner, "owner")?)))
}

#[uniffi::export]
pub fn audren_pda_proof_buf(program_id: String, authority: String, nonce: u64) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::proof_buf_pda(&parse_addr(&program_id, "program_id")?, &parse_addr(&authority, "authority")?, nonce)))
}

#[uniffi::export]
pub fn audren_pda_proof_state(program_id: String, payer: String, nonce: u64) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::proof_state_pda(&parse_addr(&program_id, "program_id")?, &parse_addr(&payer, "payer")?, nonce)))
}

#[uniffi::export]
pub fn audren_pda_escrow_auth(program_id: String, epoch: u32, nf1: Vec<u8>) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::escrow_auth_pda(&parse_addr(&program_id, "program_id")?, epoch, &to_arr::<32>(&nf1, "nf1")?)))
}

#[uniffi::export]
pub fn audren_pda_defi_ticket(program_id: String, epoch: u32, nf1: Vec<u8>) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::defi_ticket_pda(&parse_addr(&program_id, "program_id")?, epoch, &to_arr::<32>(&nf1, "nf1")?)))
}

#[uniffi::export]
pub fn audren_pda_card(program_id: String, card_id: Vec<u8>, config_hash: Vec<u8>) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::card_pda(
        &parse_addr(&program_id, "program_id")?,
        &to_arr::<32>(&card_id, "card_id")?,
        &to_arr::<32>(&config_hash, "config_hash")?,
    )))
}

#[uniffi::export]
pub fn audren_pda_card_ata(program_id: String, card_pda: String) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::card_ata_pda(&parse_addr(&program_id, "program_id")?, &parse_addr(&card_pda, "card_pda")?)))
}

// =============================================================================
// Wallet, Poseidon2, Addresses, X-Wing, Contact Channels, SelfBackup & DeFi
// =============================================================================

/// Derive a wallet's public address material and viewing keys from its 32-byte `master_seed`.
/// The result carries no spend authority.
#[uniffi::export]
pub fn audren_wallet_from_seed(master_seed: Vec<u8>) -> Result<FfiWalletKeys, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let w = wallet_from(&master_seed, "master_seed")?;
    let pub_addr = w.public_address();
    let kem_id = kem_id_from_xwing_pk(&pub_addr.xwing_pk);
    Ok(FfiWalletKeys {
        nk: digest_to_bytes(&w.nk()).to_vec(),
        owner_pk: digest_to_bytes(&w.owner_pk()).to_vec(),
        xwing_pk: pub_addr.xwing_pk.to_vec(),
        kem_id: kem_id.to_vec(),
        full_address: w.full_address(),
        fvk_bech32: w.fvk_bech32(),
        ivk_bech32: w.ivk_bech32(),
    })
}

/// Export the wallet's cold 32-byte `spend_sk`: full, irrevocable spend authority over every
/// note of the wallet.
///
/// Call it only at the moment a spend proof is built (`audren_prove_spend`,
/// `audren_prove_mode3_threshold`), keep the bytes in memory only, and overwrite them as soon as
/// the proof call returns. Never log, persist or transmit them.
#[uniffi::export]
pub fn audren_export_spend_key(master_seed: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let w = wallet_from(&master_seed, "master_seed")?;
    let sk = Zeroizing::new(digest_to_bytes(&w.spend_sk()));
    Ok(sk.to_vec())
}

#[uniffi::export]
pub fn audren_encode_fvk(fvk_bytes: Vec<u8>) -> Result<String, AudrenFfiError> {
    wipe_on_drop!(fvk_bytes);
    Ok(core_encode_fvk(&*secret_arr::<FVK_BYTES_LEN>(&fvk_bytes, "fvk_bytes")?))
}

#[uniffi::export]
pub fn audren_decode_fvk(encoded: String) -> Result<Vec<u8>, AudrenFfiError> {
    wipe_on_drop!(encoded);
    let raw = Zeroizing::new(core_decode_fvk(&encoded).ok_or_else(|| err_in("invalid audfvk1 key"))?);
    Ok(raw.to_vec())
}

#[uniffi::export]
pub fn audren_encode_ivk(ivk_bytes: Vec<u8>) -> Result<String, AudrenFfiError> {
    wipe_on_drop!(ivk_bytes);
    Ok(core_encode_ivk(&*secret_arr::<IVK_BYTES_LEN>(&ivk_bytes, "ivk_bytes")?))
}

#[uniffi::export]
pub fn audren_decode_ivk(encoded: String) -> Result<Vec<u8>, AudrenFfiError> {
    wipe_on_drop!(encoded);
    let raw = Zeroizing::new(core_decode_ivk(&encoded).ok_or_else(|| err_in("invalid audivk1 key"))?);
    Ok(raw.to_vec())
}

#[uniffi::export]
pub fn audren_encode_compact_address(owner_pk: Vec<u8>, dir_owner: Vec<u8>) -> Result<String, AudrenFfiError> {
    Ok(core_encode_compact(
        &to_arr::<32>(&owner_pk, "owner_pk")?,
        &to_arr::<32>(&dir_owner, "dir_owner")?,
    ))
}

#[uniffi::export]
pub fn audren_decode_compact_address(addr: String) -> Result<FfiCompactAddress, AudrenFfiError> {
    let (owner_pk, dir_owner) = core_decode_compact(&addr).ok_or_else(|| err_in("invalid aud1 address"))?;
    Ok(FfiCompactAddress { owner_pk: owner_pk.to_vec(), dir_owner: dir_owner.to_vec() })
}

#[uniffi::export]
pub fn audren_encode_full_address(owner_pk: Vec<u8>, xwing_pk: Vec<u8>) -> Result<String, AudrenFfiError> {
    Ok(core_encode_full(
        &to_arr::<32>(&owner_pk, "owner_pk")?,
        &to_arr::<XWING_PK_LEN>(&xwing_pk, "xwing_pk")?,
    ))
}

#[uniffi::export]
pub fn audren_decode_full_address(addr: String) -> Result<FfiFullAddress, AudrenFfiError> {
    let (owner_pk, xwing_pk) = core_decode_full(&addr).ok_or_else(|| err_in("invalid audpq1 address"))?;
    Ok(FfiFullAddress { owner_pk: owner_pk.to_vec(), xwing_pk: xwing_pk.to_vec() })
}

/// Encode a Bearer Claim Link (`audb1...`). The link string is bearer spend authority.
#[uniffi::export]
pub fn audren_encode_bearer_link(bearer_seed: Vec<u8>, asset_hint: Vec<u8>) -> Result<String, AudrenFfiError> {
    wipe_on_drop!(bearer_seed);
    Ok(core_encode_bearer(
        &*secret_arr::<32>(&bearer_seed, "bearer_seed")?,
        to_arr::<2>(&asset_hint, "asset_hint")?,
    ))
}

#[uniffi::export]
pub fn audren_decode_bearer_link(link: String) -> Result<FfiBearerLink, AudrenFfiError> {
    let link = Zeroizing::new(link);
    let (seed, hint) = core_decode_bearer(&link).ok_or_else(|| err_in("invalid audb1 bearer link"))?;
    let seed = Zeroizing::new(seed);
    let (id, rho) = audren_prover::derive_bearer_note_keys(&seed);
    Ok(FfiBearerLink {
        bearer_seed: seed.to_vec(),
        asset_hint: hint.to_vec(),
        owner_pk: digest_to_bytes(&id.owner_pk).to_vec(),
        rho: digest_to_bytes(&rho).to_vec(),
    })
}

#[uniffi::export]
pub fn audren_hash_pk(spend_sk: Vec<u8>, nk: Vec<u8>) -> Result<Vec<u8>, AudrenFfiError> {
    wipe_on_drop!(spend_sk, nk);
    Ok(digest_to_bytes(&hash_pk(&secret_digest(&spend_sk, "spend_sk")?, &secret_digest(&nk, "nk")?)).to_vec())
}

#[uniffi::export]
pub fn audren_hash_note(
    owner_pk: Vec<u8>,
    rho: Vec<u8>,
    amount: u64,
    asset_id: Vec<u8>,
) -> Result<Vec<u8>, AudrenFfiError> {
    wipe_on_drop!(rho);
    let cm = hash_note_u64(
        &to_digest(&owner_pk, "owner_pk")?,
        &secret_digest(&rho, "rho")?,
        amount,
        to_asset_id(&asset_id, "asset_id")?,
    );
    Ok(digest_to_bytes(&cm).to_vec())
}

#[uniffi::export]
pub fn audren_hash_nullifier(
    nk: Vec<u8>,
    rho: Vec<u8>,
    global_pos: u32,
) -> Result<Vec<u8>, AudrenFfiError> {
    wipe_on_drop!(nk, rho);
    let nf = hash_nullifier_checked(&secret_digest(&nk, "nk")?, &secret_digest(&rho, "rho")?, global_pos)
        .map_err(|_| err_in("global_pos >= 2^30"))?;
    Ok(digest_to_bytes(&nf).to_vec())
}

#[uniffi::export]
pub fn audren_hash_merkle_4ary(
    level: u8,
    c0: Vec<u8>,
    c1: Vec<u8>,
    c2: Vec<u8>,
    c3: Vec<u8>,
) -> Result<Vec<u8>, AudrenFfiError> {
    if (level as usize) >= MERKLE_DEPTH_4ARY {
        return Err(err_in("level >= 11"));
    }
    let out = hash_merkle_4ary(
        level as usize,
        &to_digest(&c0, "c0")?,
        &to_digest(&c1, "c1")?,
        &to_digest(&c2, "c2")?,
        &to_digest(&c3, "c3")?,
    );
    Ok(digest_to_bytes(&out).to_vec())
}

/// Build a `1,166 B` first-contact Hybrid X-Wing stealth mail for a recipient.
///
/// `coins_64` is the KEM encapsulation randomness (`mlkem_32 || x25519_32`). Pass `nil`/`null`:
/// 64 fresh OS-CSPRNG bytes are used. The mail's encryption key **and nonce** are a function of
/// the coins and the recipient key, so supplying the same coins for two different
/// `(amount, asset_id, inv_ref)` values reuses a key/nonce pair and reveals the XOR of both
/// plaintexts on-chain. Only supply coins to reproduce a test vector.
#[uniffi::export]
pub fn audren_xwing_send(
    bob_owner_pk: Vec<u8>,
    bob_xwing_pk: Vec<u8>,
    amount: u64,
    asset_id: Vec<u8>,
    inv_ref_11: Vec<u8>,
    coins_64: Option<Vec<u8>>,
) -> Result<FfiXWingSendResult, AudrenFfiError> {
    wipe_on_drop!(coins_64);
    let coins = secret_or_random::<64>(coins_64.as_deref(), "coins_64")?;
    let (rho, cm, mail, _) = send_stealth_xwing_deterministic(
        &to_digest(&bob_owner_pk, "bob_owner_pk")?,
        &to_arr::<XWING_PK_LEN>(&bob_xwing_pk, "bob_xwing_pk")?,
        amount,
        to_asset_id(&asset_id, "asset_id")?,
        to_arr::<INV_REF_LEN>(&inv_ref_11, "inv_ref_11")?,
        *coins,
    )
    .map_err(err_crypto)?;
    Ok(FfiXWingSendResult {
        rho: digest_to_bytes(&rho).to_vec(),
        commitment: digest_to_bytes(&cm).to_vec(),
        mail_1166: mail.to_vec(),
    })
}

/// Decrypt one X-Wing mail and return its note only if the decrypted opening reproduces
/// `on_chain_commitment`.
///
/// `on_chain_commitment` must be the 32-byte leaf the host read from the authenticated ledger at
/// the mail record's `global_pos`. A mail whose content does not hash to that leaf is rejected:
/// anyone can post a mail claiming any amount, and only the leaf says what was actually paid.
#[uniffi::export]
pub fn audren_xwing_receive(
    bob_master_seed: Vec<u8>,
    mail_1166: Vec<u8>,
    on_chain_commitment: Vec<u8>,
) -> Result<FfiDecryptedNote, AudrenFfiError> {
    wipe_on_drop!(bob_master_seed);
    let bob = AudrenIdentity::from_seed(*secret_arr::<32>(&bob_master_seed, "bob_master_seed")?);
    let leaf = to_digest(&on_chain_commitment, "on_chain_commitment")?;
    let (note, _) = receive_stealth_xwing_identity(
        &bob,
        &to_arr::<STEALTH_XWING_MAIL_LEN>(&mail_1166, "mail_1166")?,
        Some(&leaf),
    )
    .ok_or_else(|| err_crypto("X-Wing mail does not decrypt to the on-chain commitment"))?;
    Ok(FfiDecryptedNote {
        amount: note.amount,
        asset_id: asset_id_to_vec(note.asset_id),
        rho: digest_to_bytes(&note.rho).to_vec(),
        commitment: digest_to_bytes(&note.cm).to_vec(),
        inv_ref: note.inv_ref.to_vec(),
    })
}

/// Seal a `55 B` SelfBackup memo for a deposit or change note.
///
/// `nonce_12` is the memo nonce. Pass `nil`/`null`: 12 fresh OS-CSPRNG bytes are used. The note's
/// `rho`, encryption key and nonce all derive from it, so reusing a nonce under the same viewing
/// key reuses a key/nonce pair and produces two notes with the same `rho`. Only supply a nonce
/// to reproduce a test vector.
#[uniffi::export]
pub fn audren_self_backup_seal(
    fvk_bech32: String,
    amount: u64,
    asset_id: Vec<u8>,
    inv_ref_11: Vec<u8>,
    nonce_12: Option<Vec<u8>>,
) -> Result<FfiSelfBackupResult, AudrenFfiError> {
    wipe_on_drop!(fvk_bech32, nonce_12);
    let fvk = parse_fvk(&fvk_bech32)?;
    let nonce = secret_or_random::<12>(nonce_12.as_deref(), "nonce_12")?;
    let (rho, cm, vt, memo) = fvk
        .seal_self_backup_deterministic(
            amount,
            to_asset_id(&asset_id, "asset_id")?,
            to_arr::<INV_REF_LEN>(&inv_ref_11, "inv_ref_11")?,
            *nonce,
        )
        .map_err(err_crypto)?;
    Ok(FfiSelfBackupResult {
        rho: digest_to_bytes(&rho).to_vec(),
        commitment: digest_to_bytes(&cm).to_vec(),
        view_tag: vt.to_vec(),
        memo_55: memo.to_vec(),
    })
}

/// Decrypt one SelfBackup memo and return its note only if the decrypted opening reproduces
/// `on_chain_commitment` (the authenticated leaf at the memo entry's `global_pos`).
#[uniffi::export]
pub fn audren_self_backup_open(
    fvk_bech32: String,
    view_tag: Vec<u8>,
    memo_55: Vec<u8>,
    on_chain_commitment: Vec<u8>,
) -> Result<FfiDecryptedNote, AudrenFfiError> {
    wipe_on_drop!(fvk_bech32);
    let fvk = parse_fvk(&fvk_bech32)?;
    let leaf = to_digest(&on_chain_commitment, "on_chain_commitment")?;
    let note = fvk
        .open_self_backup(
            &to_arr::<VIEW_TAG_LEN>(&view_tag, "view_tag")?,
            &to_arr::<SELF_BACKUP_LEN>(&memo_55, "memo_55")?,
            Some(&leaf),
        )
        .ok_or_else(|| err_crypto("SelfBackup memo does not decrypt to the on-chain commitment"))?;
    Ok(FfiDecryptedNote {
        amount: note.amount,
        asset_id: asset_id_to_vec(note.asset_id),
        rho: digest_to_bytes(&note.rho).to_vec(),
        commitment: digest_to_bytes(&note.cm).to_vec(),
        inv_ref: note.inv_ref.to_vec(),
    })
}

fn parse_fvk(fvk_bech32: &str) -> Result<FullViewingKey, AudrenFfiError> {
    let raw = Zeroizing::new(core_decode_fvk(fvk_bech32).ok_or_else(|| err_in("invalid audfvk1 key"))?);
    FullViewingKey::from_bytes(&raw).map_err(err_in)
}

/// Derive the unlinkable per-swap Ephemeral DeFi key bundle.
///
/// `defi_nonce_12` selects the bundle. Pass `nil`/`null`: 12 fresh OS-CSPRNG bytes are used (the
/// nonce is returned and is published on-chain with the swap). Reusing a nonce for two swaps
/// reuses the output `rho`s and the amount masks, which links the swaps and reveals the XOR of
/// their amounts. Only supply a nonce to re-derive the keys of an existing swap.
#[uniffi::export]
pub fn audren_derive_defi_ephemeral(
    master_seed: Vec<u8>,
    defi_nonce_12: Option<Vec<u8>>,
) -> Result<FfiDefiEphemeralResult, AudrenFfiError> {
    wipe_on_drop!(master_seed, defi_nonce_12);
    let w = wallet_from(&master_seed, "master_seed")?;
    let nonce = secret_or_random::<12>(defi_nonce_12.as_deref(), "defi_nonce_12")?;
    let b = w.derive_defi_ephemeral(*nonce).map_err(err_crypto)?;
    let rec = encode_defi_rec_bundle(&b);
    let rec_h = hash_defi_rec_bundle(&rec);
    Ok(FfiDefiEphemeralResult {
        defi_nonce: b.defi_nonce.to_vec(),
        ephem_sk: digest_to_bytes(&b.ephem_sk).to_vec(),
        ephem_nk: digest_to_bytes(&b.ephem_nk).to_vec(),
        ephem_pk: digest_to_bytes(&b.ephem_pk).to_vec(),
        dst_rho: digest_to_bytes(&b.dst_rho).to_vec(),
        refund_rho: digest_to_bytes(&b.refund_rho).to_vec(),
        rec_bundle_146: rec.to_vec(),
        rec_bundle_hash: rec_h.to_vec(),
    })
}

// =============================================================================
// 1,024-Tap WOTS+ Spending Card (`0x0C` / `0x0F` / `0x11` / `0x12`)
// =============================================================================

/// Derive a Spending Card's public values from the seed.
///
/// `card_nonce` is the card's number, here and in every `audren_card_sign_*` call. **Use only the
/// numbers of the cluster you are on: mainnet below 1,000,000, devnet 1,000,000 to 1,999,999, localnet
/// 2,000,000 and up.** Card addresses and signatures carry no cluster id: with the same seed, a tap,
/// swap or reclaim signed on devnet for a mainnet number is also valid for that card on mainnet. These
/// calls do not know the cluster and cannot check it; `audren_match_card_account` finds a card only
/// under its cluster's numbers.
#[uniffi::export]
pub fn audren_card_derive(
    program_id: String,
    master_seed: Vec<u8>,
    card_nonce: u64,
    asset_kind: u8,
    mint_bytes: Vec<u8>,
    reclaim_dest: String,
    inactivity_slots: u64,
) -> Result<FfiCardDerived, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let pid = parse_addr(&program_id, "program_id")?;
    let w = wallet_from(&master_seed, "master_seed")?;
    let mint = to_arr::<32>(&mint_bytes, "mint_bytes")?;
    let canon_mint = if asset_kind == 0 { [0u8; 32] } else { mint };
    let rdest = parse_addr(&reclaim_dest, "reclaim_dest")?;
    let card = w.derive_spending_card(card_nonce, asset_kind, &canon_mint, rdest.as_array(), inactivity_slots, 0);
    let cfg_h = compute_card_config_hash(
        HostSha256,
        asset_kind,
        &canon_mint,
        &card.root,
        &card.recovery_root,
        rdest.as_array(),
        inactivity_slots,
    );
    let (cpda, cbump) = pda::card_pda(&pid, &card.card_id, &cfg_h);
    let (cata, cabump) = pda::card_ata_pda(&pid, &cpda);
    Ok(FfiCardDerived {
        card_id: card.card_id.to_vec(),
        wots_root: card.root.to_vec(),
        recovery_root: card.recovery_root.to_vec(),
        config_hash: cfg_h.to_vec(),
        card_pda: cpda.to_string(),
        card_bump: cbump,
        card_ata: cata.to_string(),
        card_ata_bump: cabump,
    })
}

/// Sign a `0x0F CardPay` tap (`896 B` WOTS+ proof).
///
/// **Each `leaf_idx` may sign exactly one payment.** Two signatures over *different* payments
/// under the same `leaf_idx` let anyone who sees both (a relayer or RPC endpoint that withheld
/// them) forge a third signature and drain the card.
///
/// - `persisted_next_tap`: the wallet's own durably stored tap counter for this card (`0` for a
///   new card). `leaf_idx` below it is rejected. Never lower it from chain data: an RPC endpoint
///   can report a stale on-chain counter.
/// - Before releasing the returned signature (broadcast, relayer, QR), durably store
///   `leaf_idx + 1` as the new `persisted_next_tap`.
/// - Store the returned signature together with the counter. To retry the *same* payment,
///   rebroadcast the stored bytes; never call again with a lower `persisted_next_tap`.
/// - Any change to recipient, relayer, amount, fee, flags or expiry is a different payment and
///   must use a higher `leaf_idx`. The earlier signature stays valid on-chain until its
///   `expiry_slot` passes or a higher leaf lands, so keep `expiry_slot` short.
/// - The counter belongs to the card's keys, not to a network. The same `card_nonce` has the same
///   one-time leaves on every cluster and for every `program_id`, so it needs **one** counter for all of
///   them: with a counter per cluster, a tap on devnet and a tap on mainnet sign two payments with one
///   leaf. Use only the cluster's own numbers (see `audren_card_derive`), which keeps the two apart.
///
/// Signing is deterministic (its `rand16` derives from the card secret, `leaf_idx` and the exact
/// payment). That is a second line of defence, not a substitute for the counter: a host that
/// calls twice with identical arguments before its counter advanced gets the same bytes instead
/// of a second signature under the same one-time leaf.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_card_sign_tap(
    program_id: String,
    master_seed: Vec<u8>,
    card_nonce: u64,
    asset_kind: u8,
    mint_bytes: Vec<u8>,
    reclaim_dest: String,
    inactivity_slots: u64,
    persisted_next_tap: u16,
    leaf_idx: u16,
    recipient: String,
    relayer: Option<String>,
    amount: u64,
    fee: u64,
    flags: u8,
    expiry_slot: u64,
) -> Result<Vec<u8>, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let pid = parse_addr(&program_id, "program_id")?;
    let w = wallet_from(&master_seed, "master_seed")?;
    let mint = to_arr::<32>(&mint_bytes, "mint_bytes")?;
    let rdest = parse_addr(&reclaim_dest, "reclaim_dest")?;
    let recip = parse_addr(&recipient, "recipient")?;
    let rel = opt_addr(relayer, "relayer")?.map(|a| *a.as_array()).unwrap_or([0u8; 32]);
    let mut card = w
        .derive_spending_card(card_nonce, asset_kind, &mint, rdest.as_array(), inactivity_slots, persisted_next_tap)
        .for_program(&pid);
    let cpda = card.address();
    let pf = sign_card_tap(
        &mut card, cpda.as_array(), leaf_idx, recip.as_array(), &rel,
        amount, fee, flags, expiry_slot, |_| Ok::<_, ()>(()),
    )
    .map_err(|_| err_state("leaf_idx is below persisted_next_tap or the card's 1,024 taps are exhausted"))?;
    Ok(pf.to_vec())
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_card_verify_tap(
    card_id: Vec<u8>,
    card_pda: String,
    wots_root: Vec<u8>,
    leaf_idx: u16,
    expiry_slot: u64,
    recipient: String,
    relayer: Option<String>,
    amount: u64,
    fee: u64,
    flags: u8,
    proof_896: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    let rel = opt_addr(relayer, "relayer")?.map(|a| *a.as_array()).unwrap_or([0u8; 32]);
    Ok(verify_card_sig(
        HostSha256,
        &to_arr::<32>(&card_id, "card_id")?,
        parse_addr(&card_pda, "card_pda")?.as_array(),
        &to_arr::<32>(&wots_root, "wots_root")?,
        leaf_idx,
        expiry_slot,
        parse_addr(&recipient, "recipient")?.as_array(),
        &rel,
        amount,
        fee,
        flags,
        &to_arr::<CARD_PROOF_LEN>(&proof_896, "proof_896")?,
    )
    .is_ok())
}

/// Sign a `0x12 CardSwap` (`896 B` WOTS+ proof). The one-payment-per-`leaf_idx` rule,
/// `persisted_next_tap` floor and deterministic-retry behaviour of `audren_card_sign_tap` apply
/// unchanged; any change to destination, router, payer, amounts, flags, expiry or router hashes
/// is a different message and must use a higher `leaf_idx`. Swaps and taps use up the same leaves: a
/// `card_nonce` has **one** counter for both, and for every cluster. Use only the cluster's own numbers
/// (see `audren_card_derive`).
///
/// Take `router_ix_hash` / `router_accs_hash` from `audren_hash_router_spec` (authority = the
/// card PDA) and build the transaction with the accounts it returns: the program hashes the
/// router accounts with the writable flags it sees at run time.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_card_sign_swap(
    program_id: String,
    master_seed: Vec<u8>,
    card_nonce: u64,
    asset_kind: u8,
    mint_bytes: Vec<u8>,
    reclaim_dest: String,
    inactivity_slots: u64,
    persisted_next_tap: u16,
    leaf_idx: u16,
    dst_ata: String,
    router_prog: String,
    bound_payer: Option<String>,
    max_in: u64,
    min_out: u64,
    flags: u8,
    expiry_slot: u64,
    router_ix_hash: Vec<u8>,
    router_accs_hash: Vec<u8>,
) -> Result<Vec<u8>, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let pid = parse_addr(&program_id, "program_id")?;
    let w = wallet_from(&master_seed, "master_seed")?;
    let mint = to_arr::<32>(&mint_bytes, "mint_bytes")?;
    let rdest = parse_addr(&reclaim_dest, "reclaim_dest")?;
    let bp = opt_addr(bound_payer, "bound_payer")?.map(|a| *a.as_array()).unwrap_or([0u8; 32]);
    let mut card = w
        .derive_spending_card(card_nonce, asset_kind, &mint, rdest.as_array(), inactivity_slots, persisted_next_tap)
        .for_program(&pid);
    let cpda = card.address();
    let pf = sign_card_swap(
        &mut card,
        cpda.as_array(),
        leaf_idx,
        parse_addr(&dst_ata, "dst_ata")?.as_array(),
        parse_addr(&router_prog, "router_prog")?.as_array(),
        &bp,
        max_in,
        min_out,
        flags,
        expiry_slot,
        &to_arr::<32>(&router_ix_hash, "router_ix_hash")?,
        &to_arr::<32>(&router_accs_hash, "router_accs_hash")?,
        |_| Ok::<_, ()>(()),
    )
    .map_err(|_| err_state("leaf_idx is below persisted_next_tap or the card's 1,024 taps are exhausted"))?;
    Ok(pf.to_vec())
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_card_verify_swap(
    card_id: Vec<u8>,
    card_pda: String,
    wots_root: Vec<u8>,
    leaf_idx: u16,
    expiry_slot: u64,
    dst_ata: String,
    router_prog: String,
    bound_payer: Option<String>,
    max_in: u64,
    min_out: u64,
    flags: u8,
    router_ix_hash: Vec<u8>,
    router_accs_hash: Vec<u8>,
    proof_896: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    let bp = opt_addr(bound_payer, "bound_payer")?.map(|a| *a.as_array()).unwrap_or([0u8; 32]);
    Ok(verify_card_swap_sig(
        HostSha256,
        &to_arr::<32>(&card_id, "card_id")?,
        parse_addr(&card_pda, "card_pda")?.as_array(),
        &to_arr::<32>(&wots_root, "wots_root")?,
        leaf_idx,
        expiry_slot,
        parse_addr(&dst_ata, "dst_ata")?.as_array(),
        parse_addr(&router_prog, "router_prog")?.as_array(),
        &bp,
        max_in,
        min_out,
        flags,
        &to_arr::<32>(&router_ix_hash, "router_ix_hash")?,
        &to_arr::<32>(&router_accs_hash, "router_accs_hash")?,
        &to_arr::<CARD_PROOF_LEN>(&proof_896, "proof_896")?,
    )
    .is_ok())
}

/// Sign the cold reclaim (`0x11 CardReclaim mode=0`) of the card these values derive, for its own
/// address. See `audren_card_derive` for the `card_nonce` to use on each cluster. To reclaim a card found on
/// chain, use `audren_card_sign_cold_reclaim`, which needs no card number.
#[uniffi::export]
pub fn audren_card_sign_reclaim(
    program_id: String,
    master_seed: Vec<u8>,
    card_nonce: u64,
    asset_kind: u8,
    mint_bytes: Vec<u8>,
    reclaim_dest: String,
    inactivity_slots: u64,
) -> Result<Vec<u8>, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let pid = parse_addr(&program_id, "program_id")?;
    let w = wallet_from(&master_seed, "master_seed")?;
    let mint = to_arr::<32>(&mint_bytes, "mint_bytes")?;
    let rdest = parse_addr(&reclaim_dest, "reclaim_dest")?;
    let card = w
        .derive_spending_card(card_nonce, asset_kind, &mint, rdest.as_array(), inactivity_slots, 0)
        .for_program(&pid);
    Ok(card.sign_reclaim(HostSha256, card.address().as_array(), rdest.as_array()).map_err(err_crypto)?.to_vec())
}

#[uniffi::export]
pub fn audren_card_verify_reclaim(
    card_id: Vec<u8>,
    card_pda: String,
    recovery_root: Vec<u8>,
    reclaim_dest: String,
    sig_576: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    Ok(verify_card_reclaim_sig(
        HostSha256,
        &to_arr::<32>(&card_id, "card_id")?,
        parse_addr(&card_pda, "card_pda")?.as_array(),
        &to_arr::<32>(&recovery_root, "recovery_root")?,
        parse_addr(&reclaim_dest, "reclaim_dest")?.as_array(),
        &to_arr::<CARD_RECLAIM_SIG_LEN>(&sig_576, "sig_576")?,
    )
    .is_ok())
}

// =============================================================================
// Authenticated Zero-Indexer gMA Sync
// =============================================================================

/// A ledger whose leaves are authenticated against `MaspPool` and whose spent-nullifier set is
/// authenticated against the on-chain `ImtShard` roots.
struct VerifiedLedger {
    ledger: AudrenLedgerState,
    imt: ImtClient,
    spent: HashSet<[u8; 32]>,
}

fn verify_ledger(acc: &FfiLedgerAccounts) -> Result<VerifiedLedger, AudrenFfiError> {
    verify_ledger_for_program(acc, &audren_core::DEFAULT_PROGRAM_ID)
}

fn verify_ledger_for_program(
    acc: &FfiLedgerAccounts,
    program_id: &[u8; 32],
) -> Result<VerifiedLedger, AudrenFfiError> {
    let leaf_pages: Vec<&[u8]> = acc.leaf_pages.iter().map(|v| v.as_slice()).collect();
    let memo_pages: Vec<Option<&[u8]>> = acc.memo_pages.iter().map(|o| o.as_deref()).collect();
    let ct_pages: Vec<Option<&[u8]>> = acc.ct_pages.iter().map(|o| o.as_deref()).collect();
    let mut ledger = AudrenLedgerState::from_gma_verified_for_program(
        program_id,
        acc.epoch,
        &acc.pool_data,
        &acc.cfg_data,
        &leaf_pages,
        &memo_pages,
        &ct_pages,
        floors_from_ffi(acc.floors.as_ref()),
    )?;
    let nf_pages: Vec<&[u8]> = acc.nf_pages.iter().map(|v| v.as_slice()).collect();
    let shards: Vec<(u8, &[u8])> = acc.imt_shards.iter().map(|s| (s.shard, s.data.as_slice())).collect();
    let (imt, nullifiers) = ledger.reconstruct_imt_from_nf_pages(&nf_pages, &shards)?;
    Ok(VerifiedLedger { ledger, imt, spent: nullifiers.into_iter().collect() })
}

fn ffi_note(n: RecoveredNote) -> FfiRecoveredNote {
    FfiRecoveredNote {
        global_pos: n.global_pos,
        amount: n.amount,
        asset_id: asset_id_to_vec(n.asset_id),
        rho: digest_to_bytes(&n.rho).to_vec(),
        commitment: digest_to_bytes(&n.cm).to_vec(),
        inv_ref: n.inv_ref.to_vec(),
        nullifier: n.nullifier.map(|x| x.to_vec()),
        ephem_spend_sk: n.ephem_spend_sk.map(|d| digest_to_bytes(&d).to_vec()),
        ephem_nk: n.ephem_nk.map(|d| digest_to_bytes(&d).to_vec()),
        source_kind: format!("{:?}", n.source),
    }
}

/// Split commitment-authenticated notes into `(unspent, spent)` against an authenticated spent
/// set. A note without a nullifier cannot be classified and is dropped.
fn partition_by_spentness(
    notes: Vec<RecoveredNote>,
    spent: &HashSet<[u8; 32]>,
) -> (Vec<FfiRecoveredNote>, Vec<FfiRecoveredNote>) {
    let mut unspent = Vec::new();
    let mut spent_out = Vec::new();
    for n in notes {
        let Some(nf) = n.nullifier else {
            continue;
        };
        if spent.contains(&nf) {
            spent_out.push(ffi_note(n));
        } else {
            unspent.push(ffi_note(n));
        }
    }
    (unspent, spent_out)
}

/// Most ledger pages one read spans unless the host allows more (`audren_plan_ledger_fetch`).
pub const DEFAULT_MAX_LEDGER_PAGES: u32 = 32_768;

/// Tell the host exactly how many pages of each kind to fetch for a wallet sync, from the raw
/// data of the program-owned `MaspPool` and `PoolConfig` PDAs (`audren_pda_masp_pool` /
/// `audren_pda_pool_config`), so no host has to decode account offsets by hand.
///
/// `epoch` is the epoch those two addresses were derived for (default `0`); accounts that report
/// another epoch are `MalformedAccount`.
///
/// Fetch the pages at the same commitment as those two accounts, keep an account's data only
/// when its owner is the Audren program, and assemble `FfiLedgerAccounts` as described on each
/// field of the returned plan, passing the very `pool_data` and `cfg_data` the plan was made from.
///
/// The ledger can move between this read and the page reads. The call that consumes the accounts
/// then fails with `InconsistentSnapshot`; `FfiLedgerAccounts` states exactly when to read again
/// (either `MaspPool` or `PoolConfig` bytes changed) and when not to (neither changed).
///
/// The page counts come from the RPC endpoint, so they are bounded before the host derives a
/// single address: `max_pages` is the most pages (leaf + nullifier + memo + mail) one read may
/// span; `nil`/`null` = 32,768 (a pool of several million notes). A ledger above it fails with
/// `PageBudgetExceeded`, which carries the number of pages needed. A pool whose `next_seq` exceeds
/// the epoch capacity is rejected as `MalformedAccount`.
#[uniffi::export(default(epoch = 0, max_pages = None))]
pub fn audren_plan_ledger_fetch(
    pool_data: Vec<u8>,
    cfg_data: Vec<u8>,
    epoch: u32,
    max_pages: Option<u32>,
) -> Result<FfiLedgerFetchPlan, AudrenFfiError> {
    let pool = ParsedMaspPool::parse(&pool_data).map_err(err_malformed)?;
    let cfg = ParsedPoolConfig::parse(&cfg_data).map_err(err_malformed)?;
    if pool.epoch != epoch {
        return Err(err_malformed("MaspPool reports a different epoch than the one requested"));
    }
    if cfg.epoch != epoch {
        return Err(err_malformed("PoolConfig reports a different epoch than the one requested"));
    }
    if pool.next_seq > EPOCH_CAPACITY {
        return Err(err_malformed("MaspPool.next_seq exceeds the epoch capacity"));
    }
    let memo_page_count = cfg.active_memo_page as u64 + 1;
    let ct_page_count = cfg.active_ct_page as u64 + 1;
    let needed_pages = pool.leaf_page_count() as u64 + pool.nf_page_count() as u64 + memo_page_count + ct_page_count;
    let max_pages = max_pages.unwrap_or(DEFAULT_MAX_LEDGER_PAGES);
    if needed_pages > max_pages as u64 {
        return Err(AudrenFfiError::PageBudgetExceeded { needed_pages, max_pages });
    }
    Ok(FfiLedgerFetchPlan {
        epoch: pool.epoch,
        next_seq: pool.next_seq,
        nf_count: pool.nf_count,
        leaf_page_count: pool.leaf_page_count(),
        memo_page_count,
        ct_page_count,
        nf_page_count: pool.nf_page_count(),
        imt_shard_count: 256,
    })
}

/// Recover a wallet's notes from one authenticated snapshot of the pool.
///
/// What is checked before any note is returned:
/// - the `LeafPage`s reproduce the `MaspPool` forest roots bit-for-bit;
/// - the `NullifierPage`s reproduce the `ImtShard` root of every shard that holds a nullifier,
///   so substituting nullifiers in the pages, or hiding a shard account, cannot make a spent note
///   look unspent (the `ImtShard` accounts themselves are trust anchors, see `FfiLedgerAccounts`);
/// - memo and mail pages are complete up to the active page, consistent with the pool, and
///   authenticated over the covered `PoolConfig` rolling SHA-256 prefix (`auth_version == 1`);
/// - every note's decrypted opening hashes to the authenticated leaf at its position;
/// - the snapshot is not behind `ledger.floors`.
///
/// A failed check is an error for the whole call, never a partial result, and the error variant
/// names the cause: `MalformedAccount` (an account is not what its address must hold),
/// `InconsistentSnapshot` (the accounts do not describe one chain state) or `StaleSnapshot` (older
/// than `ledger.floors`). Whether to read again is decided by one test, described on
/// `FfiLedgerAccounts`: repeat the whole read only when either `MaspPool` or `PoolConfig` bytes
/// changed since they were read, at most 4 attempts in total; when neither changed, do not retry.
///
/// On success, store `floors` from the result in place of the previous value for this epoch.
///
/// `max_channel_rotations` is how many rotations of each Contact Channel are searched after its last
/// payment (values above 1,024 are treated as 1,024). Anyone who knows the wallet's address can open
/// channels to it, so the search has a budget: `max_channel_trials` trials of one memo against one
/// rotation, `nil`/`null` = 8,388,608. Channels in use are searched first. When the budget runs out
/// the result says so in `channel_scan_complete`.
#[uniffi::export(default(max_channel_trials = None))]
pub fn audren_gma_recover_wallet(
    master_seed: Vec<u8>,
    ledger: FfiLedgerAccounts,
    max_channel_rotations: u32,
    max_channel_trials: Option<u64>,
) -> Result<FfiGmaScanResult, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let w = wallet_from(&master_seed, "master_seed")?;
    Ok(recover_wallet(&w, verify_ledger(&ledger)?, max_channel_rotations, max_channel_trials))
}

/// Program-aware variant of `audren_gma_recover_wallet` for custom deployments whose rolling
/// SHA-256 memo/mail history chains are bound to `program_id`.
#[uniffi::export(default(max_channel_trials = None))]
pub fn audren_gma_recover_wallet_for_program(
    master_seed: Vec<u8>,
    program_id: String,
    ledger: FfiLedgerAccounts,
    max_channel_rotations: u32,
    max_channel_trials: Option<u64>,
) -> Result<FfiGmaScanResult, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let w = wallet_from(&master_seed, "master_seed")?;
    let pid = parse_addr(&program_id, "program_id")?;
    let v = verify_ledger_for_program(&ledger, pid.as_array())?;
    Ok(recover_wallet(&w, v, max_channel_rotations, max_channel_trials))
}

fn recover_wallet(
    w: &AudrenWallet,
    v: VerifiedLedger,
    max_rotations: u32,
    max_channel_trials: Option<u64>,
) -> FfiGmaScanResult {
    let limits = ChannelScanLimits {
        max_rotations,
        max_trials: max_channel_trials.unwrap_or(DEFAULT_MAX_CHANNEL_TRIALS),
    };
    let (notes, channels) = w.recover_all_from_gma(&v.ledger, None, limits);
    let (unspent_notes, spent_notes) = partition_by_spentness(notes, &v.spent);
    FfiGmaScanResult {
        epoch: v.ledger.epoch,
        floors: floors_to_ffi(v.ledger.floors()),
        forest_snapshot_hash: v.ledger.forest_snapshot_hash().to_vec(),
        discovered_channels: channels.len() as u32,
        channel_scan_complete: channels.complete,
        channel_trials_needed: channels.trials_needed,
        channels_at_rotation_limit: channels.channels_at_rotation_limit,
        unspent_notes,
        spent_notes,
    }
}

// =============================================================================
// SmallWood+GKR Spend Prover / Verifier
// =============================================================================

/// Prove a 1-input shielded spend.
///
/// - `leaves`: every 32-byte note commitment of the epoch in `global_pos` order (the entries of
///   the authenticated `LeafPage`s). The proof only verifies on-chain if they reproduce the
///   live forest.
/// - `in1_spend_sk`: from `audren_export_spend_key` (or the note's `ephem_spend_sk`); wiped from
///   Rust memory before returning.
/// - `rng_seed`: prover randomness. Pass `nil`/`null`: 32 fresh OS-CSPRNG bytes are used. The
///   zero-knowledge property depends on this seed being fresh and secret; reusing a seed across
///   proofs can leak note secrets. Only supply it to reproduce a test vector.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_prove_spend(
    suite_id: u8,
    domain_ctx: Vec<u8>,
    leaves: Vec<Vec<u8>>,
    in1_spend_sk: Vec<u8>,
    in1_nk: Vec<u8>,
    in1_rho: Vec<u8>,
    in1_amount: u64,
    in1_asset_id: Vec<u8>,
    in1_global_pos: u32,
    chg_owner_pk: Option<Vec<u8>>,
    chg_rho: Option<Vec<u8>>,
    chg_amount: u64,
    bob_owner_pk: Option<Vec<u8>>,
    bob_rho: Option<Vec<u8>>,
    bob_amount: u64,
    pub_total: u64,
    pub_asset_id: Vec<u8>,
    rng_seed: Option<Vec<u8>>,
) -> Result<FfiSpendProofResult, AudrenFfiError> {
    wipe_on_drop!(in1_spend_sk, in1_nk, in1_rho, chg_rho, bob_rho, rng_seed);
    let spend_sk = secret_digest(&in1_spend_sk, "in1_spend_sk")?;
    let nk = secret_digest(&in1_nk, "in1_nk")?;
    let rho = secret_digest(&in1_rho, "in1_rho")?;
    let seed = secret_or_random::<32>(rng_seed.as_deref(), "rng_seed")?;
    let mut parsed_leaves = Vec::with_capacity(leaves.len());
    for l in &leaves {
        parsed_leaves.push(to_digest(l, "leaf")?);
    }
    let forest = RedundantForestClient::from_leaf_commitments(&parsed_leaves)
        .map_err(|e| err_state(format!("forest error {e}")))?;
    let in1 = forest
        .try_witness_for(spend_sk, nk, rho, in1_amount, to_asset_id(&in1_asset_id, "in1_asset_id")?, in1_global_pos)
        .map_err(|e| err_state(format!("witness error {e}")))?;
    let has_chg = chg_owner_pk.is_some();
    let has_bob = bob_owner_pk.is_some();
    let opt_digest = |v: Option<&[u8]>, label: &str| -> Result<Digest, AudrenFfiError> {
        match v {
            Some(v) => secret_digest(v, label),
            None => Ok([Kb::ZERO; 8]),
        }
    };
    let wit = AudrenSpendWitness {
        suite_id,
        domain_ctx,
        forest_roots: forest.forest_roots(),
        forest_base_pos: forest.forest_base_pos(),
        in1,
        in2: None,
        chg_owner_pk: opt_digest(chg_owner_pk.as_deref(), "chg_owner_pk")?,
        chg_rho: opt_digest(chg_rho.as_deref(), "chg_rho")?,
        chg_amount,
        has_chg,
        bob_owner_pk: opt_digest(bob_owner_pk.as_deref(), "bob_owner_pk")?,
        bob_rho: opt_digest(bob_rho.as_deref(), "bob_rho")?,
        bob_amount,
        has_bob,
        pub_total,
        pub_asset: to_asset_id(&pub_asset_id, "pub_asset_id")?,
        rng_seed: *seed,
        target_auth_cap: None,
    };
    let (proof, pub_out) = prove_audren_proof(HostSha256, &wit).map_err(err_crypto)?;
    Ok(FfiSpendProofResult {
        proof,
        nf1: digest_to_bytes(&pub_out.nf1).to_vec(),
        nf2: digest_to_bytes(&pub_out.nf2).to_vec(),
        cm_chg: digest_to_bytes(&pub_out.cm_chg).to_vec(),
        cm_bob: digest_to_bytes(&pub_out.cm_bob).to_vec(),
    })
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_verify_spend(
    suite_id: u8,
    domain_ctx: Vec<u8>,
    leaves: Vec<Vec<u8>>,
    nf1: Vec<u8>,
    nf2: Vec<u8>,
    cm_chg: Vec<u8>,
    has_chg: bool,
    cm_bob: Vec<u8>,
    has_bob: bool,
    pub_total: u64,
    pub_asset_id: Vec<u8>,
    proof: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    let mut parsed_leaves = Vec::with_capacity(leaves.len());
    for l in &leaves {
        parsed_leaves.push(to_digest(l, "leaf")?);
    }
    let forest = RedundantForestClient::from_leaf_commitments(&parsed_leaves)
        .map_err(|e| err_state(format!("forest error {e}")))?;
    let f_roots = forest.forest_roots();
    let f_bp = forest.forest_base_pos();
    let mut sc = Box::new(AudrenVerifyScratch::zeroed());
    let pub_in = AudrenPublicInputs {
        suite_id,
        domain_ctx: &domain_ctx,
        forest_roots: &f_roots,
        forest_base_pos: &f_bp,
        nf1: to_digest(&nf1, "nf1")?,
        nf2: to_digest(&nf2, "nf2")?,
        cm_chg: to_digest(&cm_chg, "cm_chg")?,
        has_chg,
        cm_bob: to_digest(&cm_bob, "cm_bob")?,
        has_bob,
        pub_total,
        pub_asset: to_asset_id(&pub_asset_id, "pub_asset_id")?,
    };
    Ok(verify_audren_proof(HostSha256, &pub_in, &proof, &mut sc).is_ok())
}

// =============================================================================
// Mode 1: Payment Receipts & Selective Disclosure Bundles
// =============================================================================

/// One disclosed note opening. `inv_ref_11` (may be empty) is a presenter-supplied label that no
/// check can authenticate: it is not part of the note commitment.
#[derive(Clone, uniffi::Record)]
#[uniffi::export(Debug, Display)]
pub struct FfiPaymentReceiptInput {
    pub epoch: u32,
    pub global_pos: u32,
    pub owner_pk: Vec<u8>,
    pub rho: Vec<u8>,
    pub amount: u64,
    pub mint_bytes: Vec<u8>,
    pub inv_ref_11: Vec<u8>,
    pub commitment: Vec<u8>,
}

impl fmt::Debug for FfiPaymentReceiptInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiPaymentReceiptInput")
            .field("epoch", &self.epoch)
            .field("global_pos", &self.global_pos)
            .field("amount", &self.amount)
            .field("rho", &"<REDACTED>")
            .finish()
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiMintTotal {
    pub mint_bytes: Vec<u8>,
    pub total_atomic: String,
}

/// Outcome of `audren_check_selective_disclosure_bundle_preimages`. `consistent == true` means
/// the bundle is well-formed and self-consistent; it says nothing about the chain and must not
/// be shown as a verified payment.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiSelectiveDisclosureCheck {
    pub consistent: bool,
    /// Per-mint sums of the amounts the presenter *claims* (unverified).
    pub claimed_totals_by_mint: Vec<FfiMintTotal>,
    pub reason: Option<String>,
    pub failed_index: Option<u32>,
}

/// Outcome of `audren_verify_selective_disclosure_bundle`. `ok == true` means every receipt
/// matches the leaf at its position in a forest authenticated against `MaspPool`.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiSelectiveDisclosureVerification {
    pub ok: bool,
    pub verified_count: u32,
    pub totals_by_mint: Vec<FfiMintTotal>,
    pub reason: Option<String>,
    pub failed_index: Option<u32>,
    /// The counters of the pool that was read (page counters carried over from the `floors`
    /// passed in). Store it and pass it back as `floors` on the next verification against this
    /// epoch, whatever `ok` says: it describes the chain, not the bundle.
    pub floors: FfiSnapshotFloors,
}

/// An 88-bit `inv_ref`, or zeros (none) when it is empty.
fn inv_ref_or_zero(v: &[u8]) -> Result<[u8; INV_REF_LEN], AudrenFfiError> {
    if v.is_empty() {
        return Ok([0u8; INV_REF_LEN]);
    }
    to_arr::<INV_REF_LEN>(v, "inv_ref_11")
}

fn receipt_from_ffi(r: FfiPaymentReceiptInput) -> Result<PaymentReceipt, AudrenFfiError> {
    let rho = Zeroizing::new(r.rho);
    Ok(PaymentReceipt {
        epoch: r.epoch,
        global_pos: r.global_pos,
        owner_pk: to_arr::<32>(&r.owner_pk, "owner_pk")?,
        rho: to_arr::<32>(&rho, "rho")?,
        amount: r.amount,
        mint: to_arr::<32>(&r.mint_bytes, "mint_bytes")?,
        inv_ref: inv_ref_or_zero(&r.inv_ref_11)?,
        commitment: to_arr::<32>(&r.commitment, "commitment")?,
    })
}

fn bundle_from_ffi(
    version: String,
    label: String,
    receipts: Vec<FfiPaymentReceiptInput>,
) -> Result<SelectiveDisclosureBundle, AudrenFfiError> {
    let parsed = receipts.into_iter().map(receipt_from_ffi).collect::<Result<Vec<_>, _>>()?;
    Ok(SelectiveDisclosureBundle::from_received(version, label, parsed, 0))
}

/// Vault accounts as the caller read them; empty data is an account that does not exist.
fn vaults_from_ffi<'a>(data: impl IntoIterator<Item = &'a Vec<u8>>) -> Result<Vec<ParsedAssetVault>, AudrenFfiError> {
    data.into_iter()
        .filter(|vault| !vault.is_empty())
        .map(|vault| ParsedAssetVault::parse(vault).map_err(err_malformed))
        .collect()
}

/// An `inv_ref` as text to show (empty when all zero). The payer chose the bytes, so control, zero-width
/// and text-direction characters are left out. Two different references can therefore read the same:
/// compare the bytes, not this text, to tell which invoice was paid.
#[uniffi::export]
pub fn audren_inv_ref_text(inv_ref: Vec<u8>) -> String {
    inv_ref_text(&inv_ref)
}

/// `true` when the pool's vault for a token in `epoch` holds exactly `mint_bytes` (32 zero bytes for
/// native SOL).
///
/// Notes, receipts and proofs name a token only by its 62-bit `asset_id`, and someone can make a
/// worthless mint with the id of a well-known one and register it first in an epoch. Call this once
/// per token and epoch before showing an amount under the token's name; when it is `false`, show the
/// token as unknown. The verifiers of receipts, bundles and threshold proofs make this check
/// themselves and need the same account.
///
/// `asset_vault_data` is the raw data of the program-owned account at
/// `audren_pda_asset_vault(program_id, epoch, audren_derive_asset_id(mint_bytes))`, or empty when
/// there is no such account (`false`).
#[uniffi::export]
pub fn audren_asset_vault_holds_mint(
    asset_vault_data: Vec<u8>,
    epoch: u32,
    mint_bytes: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    let mint = to_arr::<32>(&mint_bytes, "mint_bytes")?;
    Ok(asset_vaults_hold_mint(&vaults_from_ffi([&asset_vault_data])?, epoch, &mint))
}

fn sorted_totals(totals: std::collections::HashMap<[u8; 32], u128>) -> Vec<FfiMintTotal> {
    let mut out: Vec<FfiMintTotal> = totals
        .into_iter()
        .map(|(mint, tot)| FfiMintTotal {
            mint_bytes: mint.to_vec(),
            total_atomic: tot.to_string(),
        })
        .collect();
    out.sort_by(|a, b| a.mint_bytes.cmp(&b.mint_bytes));
    out
}

/// `true` when the receipt's `(owner_pk, rho, amount, mint)` hashes to its own `commitment`.
///
/// Internal consistency only: anyone can fabricate a consistent receipt for a note that was
/// never deposited. Never present this result as a verified payment; use
/// `audren_verify_payment_receipt`.
#[uniffi::export]
pub fn audren_payment_receipt_is_preimage_consistent(
    receipt: FfiPaymentReceiptInput,
) -> Result<bool, AudrenFfiError> {
    Ok(receipt_from_ffi(receipt)?.is_preimage_consistent())
}

/// Verify a payment receipt against the on-chain `LeafPage` that covers its position.
///
/// `leaf_page_data` is the raw data of the account at
/// `audren_pda_leaf_page(program_id, receipt.epoch, receipt.global_pos / 256)`, **owned by the
/// Audren program**, read from the cluster the payment is claimed on. Returns `true` only if the
/// page is for that epoch and page id, holds a leaf at `global_pos`, that leaf equals the commitment
/// recomputed from the receipt's opening, and the amount is more than 0.
///
/// A single page is not authenticated against the pool roots, so the result is as trustworthy
/// as the RPC endpoint that served it; `audren_verify_selective_disclosure_bundle` authenticates
/// the leaves against `MaspPool`. `inv_ref_11` is never verified. `true` does not say who was paid:
/// compare `receipt.owner_pk` with the recipient you expect.
///
/// `asset_vault_data`: the vault of `receipt.mint_bytes` in `receipt.epoch`, described on
/// `audren_asset_vault_holds_mint`. The leaf names the token only by a 62-bit id, so without the vault
/// (empty data), or when it holds another mint, the result is `false`.
#[uniffi::export]
pub fn audren_verify_payment_receipt(
    receipt: FfiPaymentReceiptInput,
    leaf_page_data: Vec<u8>,
    asset_vault_data: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    let vaults = vaults_from_ffi([&asset_vault_data])?;
    Ok(receipt_from_ffi(receipt)?.verify_against_leaf_page(&leaf_page_data, &vaults))
}

/// Structural and preimage-consistency check of a received bundle (supported `version`, label
/// and size bounds, no duplicate notes, every opening hashes to its commitment). Useful before
/// fetching chain data; it is not a verification of any payment.
#[uniffi::export]
pub fn audren_check_selective_disclosure_bundle_preimages(
    version: String,
    label: String,
    receipts: Vec<FfiPaymentReceiptInput>,
) -> Result<FfiSelectiveDisclosureCheck, AudrenFfiError> {
    let bundle = bundle_from_ffi(version, label, receipts)?;
    Ok(match bundle.check_preimage_consistency() {
        Ok(totals) => FfiSelectiveDisclosureCheck {
            consistent: true,
            claimed_totals_by_mint: sorted_totals(totals),
            reason: None,
            failed_index: None,
        },
        Err(f) => FfiSelectiveDisclosureCheck {
            consistent: false,
            claimed_totals_by_mint: Vec::new(),
            reason: Some(f.reason),
            failed_index: f.failed_index.map(|i| i as u32),
        },
    })
}

/// Verify a received Selective Disclosure Bundle against the chain.
///
/// - `version`, `label`, `receipts`: exactly as received from the presenter (an unsupported
///   `version` is rejected).
/// - `pool_data`: raw data of the program-owned `MaspPool` PDA of `epoch`.
/// - `leaf_pages`: raw data of the program-owned `LeafPage` PDAs `0, 1, 2, …` in order, exactly
///   `ceil(next_seq / 256)` pages. They are authenticated bit-for-bit against the pool roots.
/// - `asset_vaults`: raw data of the vault of every token in the bundle, in any order (see
///   `audren_asset_vault_holds_mint` for the address). A receipt whose mint has no matching vault
///   fails the bundle.
/// - `epoch`: the epoch those addresses were derived for (default `0`). A pool that reports
///   another epoch is `MalformedAccount`; receipts of another epoch do not verify.
/// - `floors`: the `floors` a previous verification (or wallet recovery) returned for this
///   epoch; an older pool is rejected (`StaleSnapshot`). `nil`/`null` = no bound.
///
/// `ok == true` means every receipt's opening equals the authenticated leaf at its
/// `(epoch, global_pos)`, no note is counted twice, and `totals_by_mint` are the exact verified
/// sums. Accounts that are malformed, inconsistent with each other or stale are an error (the
/// same three variants and retry rule as `FfiLedgerAccounts`); a bundle that fails verification
/// is `ok == false`.
#[allow(clippy::too_many_arguments)]
#[uniffi::export(default(epoch = 0, floors = None))]
pub fn audren_verify_selective_disclosure_bundle(
    version: String,
    label: String,
    receipts: Vec<FfiPaymentReceiptInput>,
    pool_data: Vec<u8>,
    leaf_pages: Vec<Vec<u8>>,
    asset_vaults: Vec<Vec<u8>>,
    epoch: u32,
    floors: Option<FfiSnapshotFloors>,
) -> Result<FfiSelectiveDisclosureVerification, AudrenFfiError> {
    let bundle = bundle_from_ffi(version, label, receipts)?;
    let pages: Vec<&[u8]> = leaf_pages.iter().map(|v| v.as_slice()).collect();
    let floors = floors_from_ffi(floors.as_ref());
    let (pool, _, leaves) = verify_leaf_pages(epoch, &pool_data, &pages, floors)?;
    let res = bundle.verify_on_chain(pool.epoch, &leaves, &vaults_from_ffi(&asset_vaults)?);
    Ok(FfiSelectiveDisclosureVerification {
        ok: res.ok,
        verified_count: res.verified_count as u32,
        totals_by_mint: sorted_totals(res.totals_by_mint),
        reason: res.reason,
        failed_index: res.failed_index.map(|i| i as u32),
        floors: floors_to_ffi(floors.advanced_to(&pool)),
    })
}

// =============================================================================
// Mode 3: Proof Permissions (`audren-permission/v2`)
// =============================================================================

fn snapshot_from_ffi(s: &FfiPermissionSnapshot) -> Result<PermissionSnapshot, AudrenFfiError> {
    let mut imt_shards = Vec::with_capacity(s.imt_shards.len());
    for sh in &s.imt_shards {
        imt_shards.push(ImtShardSnapshot {
            shard_id: sh.shard_id,
            next_idx: sh.next_idx,
            root: to_arr::<32>(&sh.root, "snapshot.imt_shards.root")?,
        });
    }
    Ok(PermissionSnapshot {
        slot: s.slot,
        epoch: s.epoch,
        forest_seq: s.forest_seq,
        forest_hash: to_arr::<32>(&s.forest_hash, "snapshot.forest_hash")?,
        imt_shards,
    })
}

fn snapshot_to_ffi(s: &PermissionSnapshot) -> FfiPermissionSnapshot {
    FfiPermissionSnapshot {
        slot: s.slot,
        epoch: s.epoch,
        forest_seq: s.forest_seq,
        forest_hash: s.forest_hash.to_vec(),
        imt_shards: s
            .imt_shards
            .iter()
            .map(|sh| FfiImtShardSnap { shard_id: sh.shard_id, next_idx: sh.next_idx, root: sh.root.to_vec() })
            .collect(),
    }
}

fn grant_from_ffi(g: &FfiPermissionGrant) -> Result<ProofPermissionGrant, AudrenFfiError> {
    let pid = parse_addr(&g.program_id, "grant.program_id")?;
    let historical_snapshot = g.historical_snapshot.as_ref().map(snapshot_from_ffi).transpose()?;
    Ok(ProofPermissionGrant {
        grant_id: to_arr::<32>(&g.grant_id, "grant.grant_id")?,
        cluster: g.cluster.clone(),
        program_id: *pid.as_array(),
        pool_pda: *pda::masp_pool_pda(&pid, g.epoch).0.as_array(),
        epoch: g.epoch,
        recipient: g.recipient.clone(),
        purpose: g.purpose.clone(),
        mint: to_arr::<32>(&g.mint_bytes, "grant.mint_bytes")?,
        min_amount: g.min_amount,
        valid_from_sec: g.valid_from_sec,
        valid_until_sec: g.valid_until_sec,
        cadence_sec: g.cadence_sec,
        max_uses: g.max_uses,
        proof_ttl_sec: g.proof_ttl_sec,
        snapshot_kind: if historical_snapshot.is_some() { SnapshotKind::Historical } else { SnapshotKind::Live },
        historical_snapshot,
        single_use: g.single_use,
        revoked_at_sec: g.revoked_at_sec,
    })
}

fn request_from_ffi(r: &FfiPermissionRequest) -> Result<ProofPermissionRequest, AudrenFfiError> {
    Ok(ProofPermissionRequest {
        grant_id: to_arr::<32>(&r.grant_id, "request.grant_id")?,
        request_nonce: to_arr::<32>(&r.request_nonce, "request.request_nonce")?,
        period_index: r.period_index,
        issued_at_sec: r.issued_at_sec,
        not_before_sec: r.not_before_sec,
        expires_at_sec: r.expires_at_sec,
        snapshot: snapshot_from_ffi(&r.snapshot)?,
    })
}

fn proof_to_ffi(t: ThresholdBalanceProof) -> FfiMode3Proof {
    let (imt_shard_2, imt_next_idx_2, imt_witness_2) = match t.imt_proof_2 {
        Some(p) => (Some(p.shard_id), Some(p.next_idx), Some(p.witness_bytes)),
        None => (None, None, None),
    };
    FfiMode3Proof {
        suite_id: t.suite_id,
        program_id: Address::new_from_array(t.program_id).to_string(),
        epoch: t.epoch,
        expires_at_slot: t.expires_at_slot,
        verifier_id: t.verifier_id.to_vec(),
        scope_id: t.scope_id,
        proof: t.proof,
        nf1: t.nf1.to_vec(),
        nf2: t.nf2.map(|x| x.to_vec()),
        cm_surplus: t.cm_surplus.to_vec(),
        imt_shard_1: t.imt_proof_1.shard_id,
        imt_next_idx_1: t.imt_proof_1.next_idx,
        imt_witness_1: t.imt_proof_1.witness_bytes,
        imt_shard_2,
        imt_next_idx_2,
        imt_witness_2,
        threshold: t.threshold,
        asset_id: asset_id_to_vec(t.asset_id),
        challenge: t.challenge.to_vec(),
    }
}

fn proof_from_ffi(p: FfiMode3Proof) -> Result<ThresholdBalanceProof, AudrenFfiError> {
    let nf2 = p.nf2.as_deref().map(|v| to_arr::<32>(v, "proof.nf2")).transpose()?;
    let imt_proof_2 = match (p.imt_shard_2, p.imt_next_idx_2, p.imt_witness_2) {
        (Some(shard_id), Some(next_idx), Some(witness_bytes)) => {
            Some(ImtNonMembershipProof { shard_id, next_idx, witness_bytes })
        }
        (None, None, None) => None,
        _ => return Err(err_in("proof: imt_shard_2, imt_next_idx_2 and imt_witness_2 must be all set or all absent")),
    };
    Ok(ThresholdBalanceProof {
        suite_id: p.suite_id,
        program_id: *parse_addr(&p.program_id, "proof.program_id")?.as_array(),
        epoch: p.epoch,
        expires_at_slot: p.expires_at_slot,
        verifier_id: to_arr::<32>(&p.verifier_id, "proof.verifier_id")?,
        scope_id: p.scope_id,
        proof: p.proof,
        nf1: to_arr::<32>(&p.nf1, "proof.nf1")?,
        nf2,
        cm_surplus: to_arr::<32>(&p.cm_surplus, "proof.cm_surplus")?,
        imt_proof_1: ImtNonMembershipProof {
            shard_id: p.imt_shard_1,
            next_idx: p.imt_next_idx_1,
            witness_bytes: p.imt_witness_1,
        },
        imt_proof_2,
        threshold: p.threshold,
        asset_id: to_asset_id(&p.asset_id, "proof.asset_id")?,
        challenge: to_arr::<32>(&p.challenge, "proof.challenge")?,
    })
}

/// The 32-byte challenge a Mode 3 proof must be bound to for `(grant, request)`; byte-identical
/// across Rust, TypeScript, Swift and Kotlin.
#[uniffi::export]
pub fn audren_compute_permission_challenge(
    grant: FfiPermissionGrant,
    request: FfiPermissionRequest,
) -> Result<Vec<u8>, AudrenFfiError> {
    Ok(compute_permission_challenge(&grant_from_ffi(&grant)?, &request_from_ffi(&request)?).to_vec())
}

/// Wallet side: answer a relying party's proof request with a Mode 3 threshold proof over one
/// unspent note (`in1_amount >= grant.min_amount` of `grant.mint_bytes`).
///
/// - `grant`: the permission terms the wallet owner approved.
/// - `request_terms`: the relying party's request. `request_nonce` must be the relying party's
///   fresh 32 random bytes; a wallet must never invent it, or the proof is replayable.
/// - `ledger`: the same authenticated account snapshot used for recovery. The proof is made
///   over its forest and `ImtShard` state, which become the request's snapshot.
/// - `snapshot_slot`: the RPC context slot at which `ledger` was read.
/// - `in1_spend_sk`: from `audren_export_spend_key` (or the note's `ephem_spend_sk`).
/// - `expires_at_slot`: last slot at which the proof is valid. A verifier rejects a proof that
///   expires later than its current slot plus `grant.proof_ttl_sec` x 5 slots (Solana's target rate of 5 slots per second).
/// - `scope_id`: scope agreed with the relying party; `nil`/`null` = the default scope `1`.
/// - `rng_seed`: prover randomness; pass `nil`/`null` for fresh OS-CSPRNG bytes (see
///   `audren_prove_spend`).
///
/// The returned proof carries the note's nullifier: the relying party can recognise the note's
/// later on-chain spend.
///
/// A note can be proved only once the `ImtShard` its nullifier falls in (`nullifier[0]`) has an
/// on-chain account, which the program creates with the first spend into that shard. Before
/// that the call fails with `StateError`; choose another note.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_prove_mode3_threshold(
    grant: FfiPermissionGrant,
    request_terms: FfiPermissionRequestTerms,
    ledger: FfiLedgerAccounts,
    snapshot_slot: u64,
    in1_spend_sk: Vec<u8>,
    in1_nk: Vec<u8>,
    in1_rho: Vec<u8>,
    in1_amount: u64,
    in1_global_pos: u32,
    expires_at_slot: u64,
    scope_id: Option<u32>,
    rng_seed: Option<Vec<u8>>,
) -> Result<FfiMode3Presentation, AudrenFfiError> {
    wipe_on_drop!(in1_spend_sk, in1_nk, in1_rho, rng_seed);
    let spend_sk = secret_digest(&in1_spend_sk, "in1_spend_sk")?;
    let nk = secret_digest(&in1_nk, "in1_nk")?;
    let rho = secret_digest(&in1_rho, "in1_rho")?;
    let seed = secret_or_random::<32>(rng_seed.as_deref(), "rng_seed")?;
    if expires_at_slot < snapshot_slot {
        return Err(err_in("expires_at_slot is before snapshot_slot: the proof would already be expired"));
    }
    let g = grant_from_ffi(&grant)?;
    let v = verify_ledger_for_program(&ledger, &g.program_id)?;
    if v.ledger.epoch != g.epoch {
        return Err(err_state("ledger epoch does not match grant.epoch"));
    }
    let asset_id = derive_asset_id(&g.mint);
    let nf1 = digest_to_bytes(
        &hash_nullifier_checked(&nk, &rho, in1_global_pos).map_err(|_| err_in("in1_global_pos >= 2^30"))?,
    );
    if v.spent.contains(&nf1) {
        return Err(err_state("the note is already spent"));
    }
    let in1 = v
        .ledger
        .forest
        .try_witness_for(spend_sk, nk, rho, in1_amount, asset_id, in1_global_pos)
        .map_err(|e| err_state(format!("witness error {e}")))?;
    // A relying party checks non-membership against the on-chain `ImtShard` account of the
    // nullifier's shard. The program creates that account with the shard's first spend, so until
    // then there is nothing on-chain to check against and the proof could never be accepted.
    if !v.ledger.imt_shards.contains_key(&nf1[0]) {
        return Err(err_state(format!(
            "the note's nullifier falls in ImtShard {} which has no on-chain account yet, so no relying party can verify it is unspent; prove over another note",
            nf1[0]
        )));
    }
    let shard = &v.imt.shards[nf1[0] as usize];
    let snapshot = PermissionSnapshot {
        slot: snapshot_slot,
        epoch: v.ledger.epoch,
        forest_seq: v.ledger.pool.next_seq,
        forest_hash: v.ledger.forest_snapshot_hash(),
        imt_shards: vec![ImtShardSnapshot { shard_id: nf1[0], next_idx: shard.next_idx(), root: shard.root() }],
    };
    if g.historical_snapshot.as_ref().is_some_and(|h| *h != snapshot) {
        return Err(err_state("ledger accounts do not match the grant's pinned historical snapshot"));
    }
    let req = ProofPermissionRequest {
        grant_id: g.grant_id,
        request_nonce: to_arr::<32>(&request_terms.request_nonce, "request_terms.request_nonce")?,
        period_index: request_terms.period_index,
        issued_at_sec: request_terms.issued_at_sec,
        not_before_sec: request_terms.not_before_sec,
        expires_at_sec: request_terms.expires_at_sec,
        snapshot,
    };
    let scope = scope_id.unwrap_or(DEFAULT_PERMISSION_SCOPE_ID);
    let verifier_id = permission_verifier_id(&g.recipient);
    let challenge = compute_permission_challenge(&g, &req);
    let roots = v.ledger.forest.forest_roots();
    let base_pos = v.ledger.forest.forest_base_pos();
    let tbp = generate_mode3_threshold_proof(
        &g.program_id,
        g.epoch,
        &roots,
        &base_pos,
        &v.imt,
        in1,
        None,
        g.min_amount,
        expires_at_slot,
        &verifier_id,
        scope,
        challenge,
        *seed,
    )
    .ok_or_else(|| err_crypto("Mode 3 threshold proof failed (note below threshold, wrong opening, or spent)"))?;
    let expected = Mode3Expectations {
        program_id: g.program_id,
        epoch: g.epoch,
        mint: g.mint,
        min_threshold: g.min_amount,
        verifier_id,
        scope_id: scope,
        challenge,
        current_slot: snapshot_slot,
        max_expires_at_slot: expires_at_slot,
    };
    self_check_mode3_threshold_proof(&tbp, &expected, &roots, &base_pos, &req.snapshot)
        .map_err(|e| err_crypto(format!("generated Mode 3 proof failed self-verification: {e:?}")))?;
    Ok(FfiMode3Presentation {
        request: FfiPermissionRequest {
            grant_id: req.grant_id.to_vec(),
            request_nonce: req.request_nonce.to_vec(),
            period_index: req.period_index,
            issued_at_sec: req.issued_at_sec,
            not_before_sec: req.not_before_sec,
            expires_at_sec: req.expires_at_sec,
            snapshot: snapshot_to_ffi(&req.snapshot),
        },
        proof: proof_to_ffi(tbp),
    })
}

fn grant_expectations_from_ffi(e: &FfiGrantExpectations) -> Result<GrantExpectations, AudrenFfiError> {
    let mut out = GrantExpectations::new(
        to_arr::<32>(&e.mint_bytes, "expectations.mint_bytes")?,
        e.min_amount,
        e.recipient.clone(),
    );
    out.purpose = e.purpose.clone();
    if let Some(cluster) = &e.cluster {
        out.cluster = cluster.clone();
    }
    if let Some(pid) = &e.program_id {
        out.program_id = *parse_addr(pid, "expectations.program_id")?.as_array();
    }
    if let Some(epoch) = e.epoch {
        out.epoch = epoch;
    }
    out.historical_snapshot = e.historical_snapshot.as_ref().map(snapshot_from_ffi).transpose()?;
    if let Some(single_use) = e.single_use {
        out.single_use = single_use;
    }
    if let Some(ttl) = e.max_proof_ttl_sec {
        out.max_proof_ttl_sec = ttl;
    }
    Ok(out)
}

fn rejected(code: impl Into<String>) -> FfiPermissionVerdict {
    FfiPermissionVerdict { ok: false, use_keys: Vec::new(), scope_id: None, code: Some(code.into()) }
}

/// Relying-party side: verify a Mode 3 presentation against the party's own terms and its own
/// read of the chain. Nothing the presenter declares is trusted.
///
/// - `expectations`: what the relying party requires (token, minimum amount, its own identity
///   and, unless stated otherwise, mainnet-beta, the canonical program, epoch `0`, a live grant,
///   single-use requests, proofs valid for at most one hour). `grant` is compared with it first;
///   a grant that differs is rejected with the code naming the field, before the proof is read.
/// - `grant`: the relying party's **stored copy** of the terms it agreed with the wallet owner
///   (kept from when the permission was set up, not a copy handed over with each proof). Its
///   validity window, revocation, `max_uses` and cadence are read from this value, and
///   `proof_ttl_sec` / `revoked_at_sec` are not bound by the challenge, so a presenter-supplied
///   copy would decide them.
/// - `issued_terms`: the request the relying party **itself issued** for this session (its own
///   record of the nonce and times). The nonce and times inside `presentation.request` are
///   ignored, so a proof made for any other request, including a replay of an earlier session
///   or a request the wallet made up, fails with `ChallengeMismatch`.
/// - `presentation`: the request + proof returned by the wallet. Only the proof and the pool
///   snapshot it was made over are taken from it, and the snapshot is checked against chain.
/// - `pool_data`: raw data of the program-owned `MaspPool` PDA
///   (`audren_pda_masp_pool(program, epoch)`), read by the relying party. A pool that reports
///   another epoch than `expectations.epoch` is `MalformedAccount`.
/// - `imt_shards`: the raw data of the program-owned `ImtShard` PDA of **every** shard named by
///   the snapshot (`presentation.request.snapshot.imt_shards`), each shard at most once (a shard
///   listed twice is `MalformedAccount`). A named shard that is not in the list, or whose entry
///   has empty data, is a rejection (`ShardAccountMissing`): "this account does not exist" is not
///   something an RPC answer can prove, so it never stands in for "this shard holds no
///   nullifiers".
/// - **Read them together.** For a live grant, fetch `MaspPool`, the named `ImtShard` accounts
///   and the `Clock` sysvar in ONE `getMultipleAccounts` call and take `current_slot` / `now_sec`
///   from that `Clock` account. Accounts and clock then belong to the same bank state; a shard
///   read from a node that lags the clock could still show a just-spent note as unspent.
/// - For a historical grant, `expectations.historical_snapshot` is the snapshot the relying
///   party archived, and `pool_data` / `imt_shards` are the account data it archived with it;
///   they must reproduce that snapshot exactly. The pinned snapshot is never taken from the
///   grant or the presentation alone.
/// - `asset_vault_data`: the vault of `expectations.mint_bytes`, described on
///   `audren_asset_vault_holds_mint`. The proof names its token only by a 62-bit id, so without the
///   vault (empty data), or when it holds another mint, the presentation is `MintMismatch`.
/// - `scope_id`: scope the relying party requires. The wallet chooses the scope and the request does not
///   name one, so pass it if you use scopes; `nil`/`null` accepts any, and the verdict says which.
/// - `now_sec`, `current_slot`: the relying party's own reading of the chain clock
///   (`Clock` sysvar / `getSlot` + block time). Both are required; there is no fallback to a
///   slot or time named by the presenter.
/// - `used_keys`: the stored `FfiPermissionVerdict.use_keys` of earlier acceptances under this grant
///   (all of them, or at least those with this request's nonce, this period and the highest `use:`
///   number). A string that is not a use key is `InvalidInput`.
/// - `max_snapshot_age_slots`: most slots a live snapshot may lie behind `current_slot`; `nil`/`null` =
///   3,000 (`SnapshotTooOld` beyond that). A proof says nothing about the time since its snapshot. Accounts
///   read together with the clock, as above, are current whatever slot the snapshot names: pass
///   `current_slot` then.
///
/// Checked, all fail-closed: the grant against `expectations`, grant validity window and
/// revocation, request window, challenge recomputed from `(grant, issued_terms, snapshot)`,
/// program, epoch, asset, threshold `== grant.min_amount`, verifier identity derived from
/// `grant.recipient`, scope, proof expiry within
/// `[current_slot, current_slot + grant.proof_ttl_sec x 5]`, pool forest and shard roots equal to
/// the snapshot, the zero-knowledge proof itself, and non-membership of the proved note's
/// nullifier.
///
/// This call keeps no state. Issue a fresh random `request_nonce` per session, and record the verdict's
/// `use_keys` as described there **before** granting anything: that insert, not `used_keys`, is what
/// stops two servers from accepting the same proof at the same moment.
#[allow(clippy::too_many_arguments)]
#[uniffi::export(default(used_keys = [], max_snapshot_age_slots = None))]
pub fn audren_verify_mode3_presentation(
    expectations: FfiGrantExpectations,
    grant: FfiPermissionGrant,
    issued_terms: FfiPermissionRequestTerms,
    presentation: FfiMode3Presentation,
    pool_data: Vec<u8>,
    imt_shards: Vec<FfiImtShardAccount>,
    asset_vault_data: Vec<u8>,
    scope_id: Option<u32>,
    now_sec: u64,
    current_slot: u64,
    used_keys: Vec<String>,
    max_snapshot_age_slots: Option<u64>,
) -> Result<FfiPermissionVerdict, AudrenFfiError> {
    let expected = grant_expectations_from_ffi(&expectations)?;
    let g = grant_from_ffi(&grant)?;
    let vaults = vaults_from_ffi([&asset_vault_data])?;
    let mut verifier = PermissionProofVerifier::new();
    if let Some(slots) = max_snapshot_age_slots {
        verifier.max_snapshot_age_slots = slots;
    }
    verifier.register_used(&used_keys).map_err(|e| err_in(format!("used_keys: {e}")))?;
    if let Err(r) = verifier.register_grant(g.clone(), &expected) {
        return Ok(rejected(format!("{r:?}")));
    }
    let presented_snapshot = snapshot_from_ffi(&presentation.request.snapshot)?;
    let req = ProofPermissionRequest {
        grant_id: g.grant_id,
        request_nonce: to_arr::<32>(&issued_terms.request_nonce, "issued_terms.request_nonce")?,
        period_index: issued_terms.period_index,
        issued_at_sec: issued_terms.issued_at_sec,
        not_before_sec: issued_terms.not_before_sec,
        expires_at_sec: issued_terms.expires_at_sec,
        snapshot: presented_snapshot,
    };
    let proof = proof_from_ffi(presentation.proof)?;
    let pool = ParsedMaspPool::parse(&pool_data).map_err(err_malformed)?;
    if pool.epoch != expected.epoch {
        return Err(err_malformed("MaspPool reports a different epoch than expectations.epoch"));
    }
    let roots = pool.roots;
    let base_pos = pool.forest_base_pos();

    let mut listed = [false; 256];
    for account in &imt_shards {
        if std::mem::replace(&mut listed[account.shard as usize], true) {
            return Err(err_malformed(format!("imt_shards lists shard {} more than once", account.shard)));
        }
    }

    // The trusted snapshot is rebuilt from the relying party's own accounts. Only the list of
    // shard ids to look at (and the informational slot) is taken from the snapshot being
    // checked; every root and counter comes from `pool_data` / `imt_shards`. For a historical
    // grant the snapshot being checked is the relying party's own pinned one.
    let claimed = expected.historical_snapshot.as_ref().unwrap_or(&req.snapshot);
    let mut shards = Vec::with_capacity(claimed.imt_shards.len());
    for named in &claimed.imt_shards {
        let Some(account) = imt_shards.iter().find(|a| a.shard == named.shard_id && !a.data.is_empty()) else {
            return Ok(rejected("ShardAccountMissing"));
        };
        let p = ParsedImtShard::parse(&account.data).map_err(err_malformed)?;
        if p.epoch != pool.epoch || p.shard != named.shard_id {
            return Err(err_malformed("ImtShard epoch/shard mismatch"));
        }
        shards.push(ImtShardSnapshot { shard_id: p.shard, next_idx: p.next_idx, root: p.root });
    }
    let trusted = PermissionSnapshot {
        slot: claimed.slot,
        epoch: pool.epoch,
        forest_seq: pool.next_seq,
        forest_hash: compute_forest_snapshot_hash(&roots, &base_pos),
        imt_shards: shards,
    };

    // The request is the relying party's own (`issued_terms`) completed with the presented
    // snapshot, which `verify_presentation` holds to `trusted`.
    verifier.register_issued_request(&req).map_err(|r| err_state(format!("{r:?}")))?;
    let verdict = verifier.verify_presentation(
        &req,
        &proof,
        &roots,
        &base_pos,
        scope_id,
        now_sec,
        current_slot,
        &trusted,
        &vaults,
    );
    Ok(match verdict {
        Ok(v) => FfiPermissionVerdict { ok: true, use_keys: v.use_keys, scope_id: Some(v.scope_id), code: None },
        Err(r) => rejected(format!("{r:?}")),
    })
}

// =============================================================================
// Router Account Normalisation & Hashing (`0x05`, `0x0D`/`0x0E`, `0x12`)
// =============================================================================

/// One account of the routed (DEX / lending / custom program) instruction.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiRouterAccount {
    pub pubkey: String,
    pub is_writable: bool,
}

/// The two hashes that bind a route, and the accounts as the program will see them.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiRouterSpec {
    /// `SHA-256(router_ix_data)`.
    pub router_ix_hash: Vec<u8>,
    /// `SHA-256(keys || writable flags)` over `accounts`.
    pub router_accs_hash: Vec<u8>,
    /// The route's accounts, same order, with the writable flag the program sees at run time
    /// and none of them a signer. Put exactly these into the transaction's router account list.
    pub accounts: Vec<FfiRouterAccount>,
}

/// Hash a route for `audren_card_sign_swap` (`0x12`) or a DeFi escrow (`0x05`, `0x0D`/`0x0E`),
/// over the account flags the program sees when the transaction runs.
///
/// Solana gives an account one writability for the whole transaction: writable in any position
/// means writable in every position. An account a route lists several times with different flags,
/// or one the rest of the transaction marks writable, is therefore writable in all its
/// occurrences. A hash taken over the flags as an aggregator listed them does not match on chain
/// and the swap or settlement is refused (`7125`).
///
/// - `router_ix_data`: the routed instruction's data.
/// - `router_accounts`: its accounts, in order, with the flags the route gave.
/// - `outer_writable`: every account the transaction marks writable outside the router list:
///   the fee payer, the Audren instruction's own writable accounts (for `0x12`: the card PDA,
///   the card token account, the destination token account, the source mint if passed writable)
///   and the writable accounts of any other instruction in the same transaction.
/// - `authority`: the CPI authority, hashed read-only in every occurrence: the card PDA
///   (`FfiCardDerived.card_pda`) for `0x12`, the escrow authority (`audren_pda_escrow_auth`) for
///   `0x05` / `0x0E`.
#[uniffi::export]
pub fn audren_hash_router_spec(
    router_ix_data: Vec<u8>,
    router_accounts: Vec<FfiRouterAccount>,
    outer_writable: Vec<String>,
    authority: String,
) -> Result<FfiRouterSpec, AudrenFfiError> {
    let authority = parse_addr(&authority, "authority")?;
    let mut listed = Vec::with_capacity(router_accounts.len());
    for a in &router_accounts {
        let pubkey = parse_addr(&a.pubkey, "router_accounts.pubkey")?;
        listed.push(AccountMeta { pubkey, is_signer: false, is_writable: a.is_writable });
    }
    let mut outer = Vec::with_capacity(outer_writable.len());
    for k in &outer_writable {
        outer.push(parse_addr(k, "outer_writable")?);
    }
    let normalized = normalize_router_accounts_for_hash(&listed, &outer, Some(&authority));
    let (router_ix_hash, router_accs_hash) = hash_router_spec(&router_ix_data, &normalized);
    Ok(FfiRouterSpec {
        router_ix_hash: router_ix_hash.to_vec(),
        router_accs_hash: router_accs_hash.to_vec(),
        accounts: normalized
            .iter()
            .map(|a| FfiRouterAccount { pubkey: a.pubkey.to_string(), is_writable: a.is_writable })
            .collect(),
    })
}

// =============================================================================
// Spend `domain_ctx` Helpers
// =============================================================================

type ViewTagAndMemo = ([u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN]);

/// Split a `3 B` view tag + `55 B` memo buffer into its two parts.
fn split_memo_58(v: Option<Vec<u8>>, label: &str) -> Result<Option<ViewTagAndMemo>, AudrenFfiError> {
    v.map(|b| {
        let arr = to_arr::<{ VIEW_TAG_LEN + SELF_BACKUP_LEN }>(&b, label)?;
        Ok((to_arr(&arr[..VIEW_TAG_LEN], label)?, to_arr(&arr[VIEW_TAG_LEN..], label)?))
    })
    .transpose()
}

/// The 32-byte `domain_ctx` a spend proof is bound to: everything of a `0x04 SpendMasp` or
/// `0x13 StartResumableSpend` instruction that the program checks against the proof.
///
/// Every value must be the one the instruction carries, or the program rejects the proof. The
/// arguments with a default are parts an instruction may leave out: the encrypted memos (`3 B`
/// view tag followed by the `55 B` memo, or the `1,166 B` X-Wing mail; for the recipient give one
/// of the two), the only relayer allowed to submit it, and the last slot at which it is valid.
#[allow(clippy::too_many_arguments)]
#[uniffi::export(default(
    sb55_58 = None, bob_ch55_58 = None, bob_xwing_1166 = None, bound_relayer = None, valid_until_slot = None
))]
pub fn audren_compute_spend_ctx(
    program_id: String,
    epoch: u32,
    suite_id: u8,
    flags: u8,
    target_seq: u32,
    pub_amount: u64,
    relayer_fee: u64,
    recipient: Option<String>,
    fee_dest: Option<String>,
    asset_vault: Option<String>,
    sb55_58: Option<Vec<u8>>,
    bob_ch55_58: Option<Vec<u8>>,
    bob_xwing_1166: Option<Vec<u8>>,
    bound_relayer: Option<String>,
    valid_until_slot: Option<u64>,
) -> Result<Vec<u8>, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    let recipient = opt_addr(recipient, "recipient")?;
    let fee_dest = opt_addr(fee_dest, "fee_dest")?;
    let asset_vault = opt_addr(asset_vault, "asset_vault")?;
    let sb = split_memo_58(sb55_58, "sb55_58")?;
    let bob_ch = split_memo_58(bob_ch55_58, "bob_ch55_58")?;
    let bob_xwing = bob_xwing_1166
        .map(|b| to_arr::<STEALTH_XWING_MAIL_LEN>(&b, "bob_xwing_1166"))
        .transpose()?;
    let bound = opt_addr(bound_relayer, "bound_relayer")?;
    Ok(compute_spend_ctx(
        &pid,
        epoch,
        suite_id,
        flags,
        target_seq,
        pub_amount,
        relayer_fee,
        recipient.as_ref(),
        fee_dest.as_ref(),
        asset_vault.as_ref(),
        sb.as_ref().map(|(vt, m)| (vt, m)),
        bob_ch.as_ref().map(|(vt, m)| (vt, m)),
        bob_xwing.as_ref(),
        bound.as_ref(),
        valid_until_slot,
    )
    .to_vec())
}

// =============================================================================
// Sender Bearer Claim Links
// =============================================================================

/// A seed-derived outbound Bearer Claim Link. `link` and `bearer_seed` are bearer spend
/// authority over the funded note.
#[derive(Clone, uniffi::Record)]
#[uniffi::export(Debug, Display)]
pub struct FfiSenderBearerLink {
    pub link_index: u64,
    pub link: String,
    pub bearer_seed: Vec<u8>,
    /// Owner key of the link's notes. To fund the link, pay it with the `rho` and memo from
    /// `audren_seal_bearer_funding_memo`.
    pub owner_pk: Vec<u8>,
    /// **Do not fund the link with this value.** It comes without a memo, and nobody finds a note that
    /// has none: not the person who opens the link, and not `audren_scan_sender_bearer_links`, which
    /// then hands out the same `link_index` again. Two people would hold one link.
    pub rho: Vec<u8>,
}

impl fmt::Debug for FfiSenderBearerLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiSenderBearerLink")
            .field("link_index", &self.link_index)
            .field("bearer_seed", &"<REDACTED>")
            .field("rho", &"<REDACTED>")
            .field("link", &"<REDACTED>")
            .finish()
    }
}

/// Derive the 32-byte seed of the wallet's `link_index`-th outbound claim link, scoped to
/// `(program_id, cluster, epoch)`. `cluster` is hashed verbatim after trimming whitespace:
/// always pass the same spelling (e.g. `"mainnet-beta"`) or earlier links stop being discoverable.
#[uniffi::export]
pub fn audren_derive_sender_bearer_seed(
    master_seed: Vec<u8>,
    program_id: String,
    cluster: String,
    epoch: u32,
    link_index: u64,
) -> Result<Vec<u8>, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let seed = secret_arr::<32>(&master_seed, "master_seed")?;
    let pid = parse_addr(&program_id, "program_id")?;
    let cl = valid_cluster(&cluster)?;
    let bearer = client_derive_sender_bearer_seed(&seed, pid.as_array(), cl, epoch, link_index).map_err(err_in)?;
    Ok(bearer.to_vec())
}

/// Create the wallet's `link_index`-th outbound claim link, scoped to `(program_id, cluster, epoch)`.
///
/// Nothing is funded yet. Call `audren_seal_bearer_funding_memo` with the returned `bearer_seed`, and pay
/// the note it describes to `owner_pk`. Take `link_index` from `next_unused_index` of
/// `audren_scan_sender_bearer_links`, and keep it above every index this wallet has used before.
#[uniffi::export]
pub fn audren_create_sender_bearer_link(
    master_seed: Vec<u8>,
    program_id: String,
    cluster: String,
    epoch: u32,
    link_index: u64,
    mint_bytes: Vec<u8>,
) -> Result<FfiSenderBearerLink, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let wallet = wallet_from(&master_seed, "master_seed")?;
    let pid = parse_addr(&program_id, "program_id")?;
    let cl = valid_cluster(&cluster)?;
    let mint = to_arr::<32>(&mint_bytes, "mint_bytes")?;
    let (link, bearer_seed, owner_pk, rho) = wallet
        .create_sender_bearer_link(pid.as_array(), cl, epoch, link_index, &mint)
        .map_err(err_in)?;
    Ok(FfiSenderBearerLink {
        link_index,
        link,
        bearer_seed: bearer_seed.to_vec(),
        owner_pk: digest_to_bytes(&owner_pk).to_vec(),
        rho: digest_to_bytes(&rho).to_vec(),
    })
}

/// Seal the note that funds a Bearer Claim Link, with the `55 B` memo by which both the sender's scan and
/// the person who opens the link find it. This is the way to fund a link.
///
/// Pay `amount` of `asset_id` to the link's `owner_pk` with the returned `rho`, and attach `view_tag` and
/// `memo_55` to that output of the deposit or private spend. Without them the money is on chain but
/// neither side finds it, and the sender's scan hands out the same link again.
///
/// - `bearer_seed`: from `audren_create_sender_bearer_link` or `audren_decode_bearer_link`.
/// - `amount`: atomic units, more than 0.
/// - `inv_ref_11`: encrypted reference; `nil`/`null` = none.
/// - `nonce_12`: `nil`/`null` = 12 fresh OS-CSPRNG bytes. Only supply one to reproduce a test vector: a
///   second note with the same nonce gets the same `rho` and encryption key.
#[uniffi::export(default(inv_ref_11 = None, nonce_12 = None))]
pub fn audren_seal_bearer_funding_memo(
    bearer_seed: Vec<u8>,
    amount: u64,
    asset_id: Vec<u8>,
    inv_ref_11: Option<Vec<u8>>,
    nonce_12: Option<Vec<u8>>,
) -> Result<FfiSelfBackupResult, AudrenFfiError> {
    wipe_on_drop!(bearer_seed, nonce_12);
    let seed = secret_arr::<32>(&bearer_seed, "bearer_seed")?;
    let asset = to_asset_id(&asset_id, "asset_id")?;
    let nonce = secret_or_random::<12>(nonce_12.as_deref(), "nonce_12")?;
    let inv_ref = inv_ref_or_zero(inv_ref_11.as_deref().unwrap_or_default())?;
    let (rho, cm, vt, memo) =
        AudrenWallet::seal_bearer_funding_memo(&seed, amount, asset, inv_ref, Some(*nonce)).map_err(err_in)?;
    Ok(FfiSelfBackupResult {
        rho: digest_to_bytes(&rho).to_vec(),
        commitment: digest_to_bytes(&cm).to_vec(),
        view_tag: vt.to_vec(),
        memo_55: memo.to_vec(),
    })
}

#[derive(Clone, uniffi::Record)]
#[uniffi::export(Debug, Display)]
pub struct FfiDiscoveredBearerLink {
    pub link_index: u64,
    /// `"claimable"` when at least one of the link's notes is absent from the authenticated
    /// spent set, `"claimed"` otherwise.
    pub status: String,
    pub link: String,
    pub bearer_seed: Vec<u8>,
    pub all_notes: Vec<FfiRecoveredNote>,
    pub unspent_notes: Vec<FfiRecoveredNote>,
}

impl fmt::Debug for FfiDiscoveredBearerLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiDiscoveredBearerLink")
            .field("link_index", &self.link_index)
            .field("status", &self.status)
            .field("unspent_count", &self.unspent_notes.len())
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiSenderBearerScanResult {
    pub links: Vec<FfiDiscoveredBearerLink>,
    /// One past the highest funded link index found. Link discovery reads memo pages (covered
    /// prefixes authenticate against `PoolConfig.memo_chain_head` when `auth_version == 1`, while
    /// uncovered active entries or a dishonest/stale RPC can still omit links): persist the
    /// highest index you have used and never create a link below `max(next_unused_index, persisted)`.
    /// A link that was funded without `audren_seal_bearer_funding_memo` is not found, and its index
    /// still looks unused.
    pub next_unused_index: u64,
    pub truncated: bool,
}

/// Rediscover the wallet's outbound claim links (`link_index = start_index..`) from one
/// authenticated snapshot (`ledger`, same contract as `audren_gma_recover_wallet`). Claimed /
/// claimable status is decided against the spent set authenticated by the `ImtShard` roots.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_scan_sender_bearer_links(
    master_seed: Vec<u8>,
    program_id: String,
    cluster: String,
    ledger: FfiLedgerAccounts,
    start_index: u64,
    max_scan: u64,
    gap_limit: u64,
) -> Result<FfiSenderBearerScanResult, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let wallet = wallet_from(&master_seed, "master_seed")?;
    let pid = parse_addr(&program_id, "program_id")?;
    let cl = valid_cluster(&cluster)?;
    let v = verify_ledger_for_program(&ledger, pid.as_array())?;
    let res = wallet
        .scan_sender_bearer_links(&v.ledger, pid.as_array(), cl, &v.spent, start_index, max_scan, gap_limit)
        .map_err(err_in)?;
    let links = res
        .links
        .into_iter()
        .map(|l| FfiDiscoveredBearerLink {
            link_index: l.link_index,
            status: if l.unspent_notes.is_empty() { "claimed" } else { "claimable" }.to_string(),
            link: l.link,
            bearer_seed: l.bearer_seed.to_vec(),
            all_notes: l.all_notes.into_iter().map(ffi_note).collect(),
            unspent_notes: l.unspent_notes.into_iter().map(ffi_note).collect(),
        })
        .collect();
    Ok(FfiSenderBearerScanResult {
        links,
        next_unused_index: res.next_unused_index,
        truncated: res.truncated,
    })
}

// =============================================================================
// Spending Card Discovery & Cold Reclaim
// =============================================================================

/// An on-chain `CardAccount` matched to the wallet seed.
///
/// Authenticated by the match: `card_id`, `wots_root`, `recovery_root`, `asset_kind`, `mint_bytes`,
/// `reclaim_dest`, `inactivity_slots` and `config_hash` are what the seed derives, and `card_pda` and
/// `card_ata` are the addresses that follow from them. Load, pay and reclaim only `card_pda`.
///
/// **Not** authenticated, copied from the supplied account data and only as trustworthy as the
/// RPC endpoint that served it: `account_next_tap`, `account_remaining_taps`, `decimals`,
/// `token_program_bytes`, `reclaim_after_slot`.
#[derive(Clone, uniffi::Record)]
#[uniffi::export(Debug, Display)]
pub struct FfiMatchedCardAccount {
    pub effective_card_nonce: u64,
    pub display_card_nonce: u64,
    pub nonce_offset: u64,
    pub asset_kind: u8,
    pub decimals: u8,
    /// Tap counter stored in the supplied account data (unauthenticated). Use
    /// `max(persisted_next_tap, account_next_tap)` as the signing floor; never let this value
    /// lower the wallet's persisted counter.
    ///
    /// **Deciding whether a tap landed.** A tap signed for leaf `tap_index` is confirmed only
    /// when this value equals `tap_index + 1`. The program accepts any leaf at or above its
    /// counter and then stores `leaf + 1`, so a higher value means a different tap landed (this
    /// one did not pay and can no longer be submitted) and a lower value means it has not landed.
    /// A closed card (`audren_match_card_account` returns `nil`/`null` for its tombstone) is no
    /// evidence that any tap was paid.
    pub account_next_tap: u16,
    /// `1024 - account_next_tap` (unauthenticated).
    pub account_remaining_taps: u16,
    pub mint_bytes: Vec<u8>,
    pub token_program_bytes: Vec<u8>,
    pub reclaim_dest: String,
    pub inactivity_slots: u64,
    pub reclaim_after_slot: u64,
    /// The card's one address under `program_id`.
    pub card_pda: String,
    pub card_ata: String,
    pub card_id: Vec<u8>,
    pub config_hash: Vec<u8>,
    pub wots_root: Vec<u8>,
    pub recovery_root: Vec<u8>,
    /// Secret: the card's one-time recovery key. `audren_card_sign_cold_reclaim` signs with it.
    pub recovery_seed: Vec<u8>,
}

impl fmt::Debug for FfiMatchedCardAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiMatchedCardAccount")
            .field("display_card_nonce", &self.display_card_nonce)
            .field("effective_card_nonce", &self.effective_card_nonce)
            .field("account_remaining_taps", &self.account_remaining_taps)
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

/// Match raw `CardAccount` data to the seed. `None` = closed, or not this wallet's card on `cluster`.
fn match_own_card(
    master_seed: &[u8],
    card_account_data: &[u8],
    cluster: &str,
    max_nonce: u64,
    nonce_offsets: Option<&[u64]>,
    card_address: Option<&str>,
    program_id: &Address,
) -> Result<Option<(MatchedCardAccount, Box<ParsedCardAccount>)>, AudrenFfiError> {
    let numbers =
        cluster_card_nonces(cluster).ok_or_else(|| err_in("cluster must be mainnet-beta, devnet or localnet"))?;
    if let Some(offset) = nonce_offsets.unwrap_or_default().iter().find(|offset| !numbers.contains(offset)) {
        return Err(err_in(format!(
            "nonce_offsets: card number {offset} does not belong to {cluster}. Mainnet cards are numbered below 1000000, \
             devnet cards from there to 1999999 and localnet cards from 2000000 up, because a signature made for one \
             cluster is valid for a copy of the card on another. Leave nonce_offsets out to use this cluster's numbers",
        )));
    }
    let seed = secret_arr::<32>(master_seed, "master_seed")?;
    let address = card_address.map(|a| parse_addr(a, "card_address")).transpose()?;
    let ParsedCardState::Active(parsed) = ParsedCardState::parse(card_account_data).map_err(err_state)? else {
        return Ok(None);
    };
    let Some(m) = match_card_account_to_seed(&seed, &parsed, cluster, max_nonce, nonce_offsets) else {
        return Ok(None);
    };
    let card_pda = m.card_pda(program_id);
    let ata_ok = parsed.asset_kind == audren_core::ASSET_NATIVE_SOL
        || parsed.card_ata_key == *pda::card_ata_pda(program_id, &card_pda).0.as_array();
    if !ata_ok || address.is_some_and(|a| a != card_pda) {
        return Ok(None);
    }
    Ok(Some((m, parsed)))
}

fn program_or_default(program_id: Option<String>) -> Result<Address, AudrenFfiError> {
    Ok(opt_addr(program_id, "program_id")?.unwrap_or(Address::new_from_array(audren_core::DEFAULT_PROGRAM_ID)))
}

/// Decide whether a `CardAccount` (`AUDRCRD1`, raw data of a program-owned account) is this seed's
/// own card. Returns `nil`/`null` for a foreign or closed card.
///
/// Anyone can create an account that copies a card's public `card_id`, recovery root and destination
/// but carries their own tap key, so a match covers the whole configuration; `FfiMatchedCardAccount`
/// lists exactly which fields. A foreign card costs four hashes per number tried. The first match of a
/// card takes about 0.1 s, because it derives the card's 1,024 tap keys.
///
/// - `cluster`: `"mainnet-beta"`, `"devnet"` or `"localnet"`; anything else is `InvalidInput`.
/// - `max_nonce`: card numbers tried per offset, at most 4,096.
/// - `nonce_offsets`: `nil`/`null` = the first number of the cluster's range (see
///   `audren_card_derive`). An offset outside that range is `InvalidInput`, and a number outside it
///   never matches.
/// - `card_address`: the address the account was read from. When it is passed, an account served
///   under any address but the card's own is not a match.
/// - `program_id`: `nil`/`null` = the canonical Audren program. A custom deployment must pass its own,
///   or its token cards do not match and `card_pda` is an address of another program.
#[uniffi::export(default(nonce_offsets = None, card_address = None, program_id = None))]
pub fn audren_match_card_account(
    master_seed: Vec<u8>,
    card_account_data: Vec<u8>,
    cluster: String,
    max_nonce: u64,
    nonce_offsets: Option<Vec<u64>>,
    card_address: Option<String>,
    program_id: Option<String>,
) -> Result<Option<FfiMatchedCardAccount>, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let pid = program_or_default(program_id)?;
    let Some((m, parsed)) = match_own_card(
        &master_seed, &card_account_data, &cluster, max_nonce, nonce_offsets.as_deref(), card_address.as_deref(), &pid,
    )?
    else {
        return Ok(None);
    };
    Ok(Some(FfiMatchedCardAccount {
        effective_card_nonce: m.effective_card_nonce,
        display_card_nonce: m.display_card_nonce,
        nonce_offset: m.nonce_offset,
        asset_kind: parsed.asset_kind,
        decimals: parsed.decimals,
        account_next_tap: parsed.next_tap,
        account_remaining_taps: CARD_MAX_TAPS.saturating_sub(parsed.next_tap),
        mint_bytes: parsed.mint_key.to_vec(),
        token_program_bytes: parsed.tok_prog_key.to_vec(),
        reclaim_dest: Address::new_from_array(parsed.reclaim_dest).to_string(),
        inactivity_slots: parsed.inactivity_slots,
        reclaim_after_slot: parsed.reclaim_after_slot,
        card_pda: m.card_pda(&pid).to_string(),
        card_ata: Address::new_from_array(parsed.card_ata_key).to_string(),
        card_id: parsed.card_id.to_vec(),
        config_hash: parsed.config_hash.to_vec(),
        wots_root: parsed.wots_root.to_vec(),
        recovery_root: parsed.recovery_root.to_vec(),
        recovery_seed: m.recovery_seed.to_vec(),
    }))
}

/// Cold-Seed Lost-Phone Recovery signature (`576 B`, `0x11 CardReclaim mode=0`) for a card found on
/// chain, from the seed alone.
///
/// The recovery key is one-time, and its signature names a card address but no cluster. This call
/// therefore decides itself what it signs: it matches the account to the seed as
/// `audren_match_card_account` does, derives the card's address, and signs only when that is
/// `card_address`. Anything else is an error and nothing is signed. The signature is deterministic, so
/// calling again for the same card returns the same bytes.
///
/// `card_account_data` is the raw data of the program-owned account at `card_address`. The other
/// parameters are those of `audren_match_card_account`, but without `nonce_offsets` the first million
/// numbers of the cluster are tried, which is all of them on mainnet and devnet. The usual card, with a
/// low number, is found at once; an account that is not this wallet's takes a second or more.
#[uniffi::export(default(nonce_offsets = None, program_id = None))]
pub fn audren_card_sign_cold_reclaim(
    master_seed: Vec<u8>,
    card_account_data: Vec<u8>,
    card_address: String,
    cluster: String,
    nonce_offsets: Option<Vec<u64>>,
    program_id: Option<String>,
) -> Result<Vec<u8>, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let pid = program_or_default(program_id)?;
    let numbers = nonce_offsets.or_else(|| {
        let first = *cluster_card_nonces(&cluster)?.start();
        Some((first..first + 1_000_000).step_by(4_096).collect())
    });
    let own = match_own_card(
        &master_seed, &card_account_data, &cluster, u64::MAX, numbers.as_deref(), Some(&card_address), &pid,
    )?;
    match own {
        Some((m, _)) => Ok(m.sign_cold_reclaim(&pid).to_vec()),
        None => Err(err_state(
            "this is not an open card of this wallet on this cluster: it is closed, or its keys, settings or \
             address differ from what the seed derives. Nothing was signed and no funds moved. Read the \
             account again, from another RPC endpoint if possible, and check cluster and card_address",
        )),
    }
}

/// Refuses every call; use `audren_card_sign_cold_reclaim`.
///
/// This function signed for any `card_pda` it was given. It cannot tell whether that is the wallet's
/// own card, and a signature for another address breaks the card's one-time recovery key.
#[uniffi::export]
pub fn audren_card_sign_cold_reclaim_fast(
    recovery_seed: Vec<u8>,
    card_id: Vec<u8>,
    card_pda: String,
    reclaim_dest: String,
) -> Result<Vec<u8>, AudrenFfiError> {
    wipe_on_drop!(recovery_seed);
    let _ = (recovery_seed, card_id, card_pda, reclaim_dest);
    Err(err_in(
        "audren_card_sign_cold_reclaim_fast no longer signs, because it cannot check that card_pda is this \
         wallet's own card. Nothing was signed and no funds moved. Call audren_card_sign_cold_reclaim with \
         the seed, the card account's data and its address",
    ))
}

// =============================================================================
// Heavy-DeFi Escrow Tickets (`AUDRTKT1`)
// =============================================================================

/// Parsed `DefiTicket` account (2-TX Heavy-DeFi escrow).
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiDefiTicket {
    pub epoch: u32,
    /// Nullifier of the note that funded the escrow; seeds the ticket and escrow PDAs.
    pub nf1: Vec<u8>,
    pub refund_leftover: bool,
    pub n_router: u8,
    pub swap_in_amount: u64,
    pub min_out: u64,
    /// After this slot the ticket can only be settled as a timeout refund.
    pub expiry_slot: u64,
    pub funded_delta: u64,
    pub src_vault: String,
    pub dst_vault: String,
    pub escrow_src_ata: String,
    pub escrow_dst_ata: String,
    pub router_prog: String,
    pub router_ix_hash: Vec<u8>,
    pub router_accs_hash: Vec<u8>,
}

/// One of the wallet's own escrow tickets, with the addresses needed to settle or refund it.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiMatchedDefiTicket {
    pub ticket: FfiDefiTicket,
    pub ticket_pda: String,
    pub escrow_auth_pda: String,
}

fn ticket_to_ffi(t: &ParsedDefiTicket) -> FfiDefiTicket {
    let addr = |k: &[u8; 32]| Address::new_from_array(*k).to_string();
    FfiDefiTicket {
        epoch: t.epoch,
        nf1: t.nf1.to_vec(),
        refund_leftover: t.refund_leftover,
        n_router: t.n_router,
        swap_in_amount: t.swap_in_amount,
        min_out: t.min_out,
        expiry_slot: t.expiry_slot,
        funded_delta: t.funded_delta,
        src_vault: addr(&t.src_vault),
        dst_vault: addr(&t.dst_vault),
        escrow_src_ata: addr(&t.escrow_src_ata),
        escrow_dst_ata: addr(&t.escrow_dst_ata),
        router_prog: addr(&t.router_prog),
        router_ix_hash: t.router_ix_hash.to_vec(),
        router_accs_hash: t.router_accs_hash.to_vec(),
    }
}

/// Parse the raw data of a program-owned `DefiTicket` account (exact size + `AUDRTKT1` magic).
/// Fails for anything else, including an address that merely holds lamports.
#[uniffi::export]
pub fn audren_parse_defi_ticket(ticket_account_data: Vec<u8>) -> Result<FfiDefiTicket, AudrenFfiError> {
    Ok(ticket_to_ffi(&ParsedDefiTicket::parse(&ticket_account_data).map_err(err_state)?))
}

/// Find the wallet's own open or expired DeFi escrow tickets without telling the RPC endpoint
/// which notes the wallet owns.
///
/// - `ticket_accounts`: the raw data of **every** `DefiTicket` account of the program, fetched
///   with one `getProgramAccounts(program_id)` call filtered by `dataSize = 480`
///   (`audren_protocol_constants().defi_ticket_size`) and
///   `memcmp(offset 0, "AUDRTKT1")`. The filter is the same for every wallet. Never look tickets
///   up by address: a ticket address is derived from a nullifier, so requesting the addresses of
///   your own notes would reveal your complete spend history to the RPC endpoint.
/// - `own_nullifiers`: the `nullifier` of every note returned by `audren_gma_recover_wallet`
///   (`spent_notes` and `unspent_notes`).
///
/// An account is considered only if it has the exact ticket size, magic and `epoch`; it matches
/// when its stored `nf1` is one of `own_nullifiers`.
///
/// Ticket contents are whatever the RPC endpoint returned for program-owned accounts: treat the
/// result as a list of escrows to act on, not as proof. The program re-validates every field
/// when the ticket is settled or refunded.
#[uniffi::export]
pub fn audren_match_defi_tickets(
    program_id: String,
    epoch: u32,
    ticket_accounts: Vec<Vec<u8>>,
    own_nullifiers: Vec<Vec<u8>>,
) -> Result<Vec<FfiMatchedDefiTicket>, AudrenFfiError> {
    let pid = parse_addr(&program_id, "program_id")?;
    let mut own = HashSet::with_capacity(own_nullifiers.len());
    for nf in &own_nullifiers {
        own.insert(to_arr::<32>(nf, "own_nullifier")?);
    }
    let accounts: Vec<&[u8]> = ticket_accounts.iter().map(|v| v.as_slice()).collect();
    Ok(match_defi_tickets(epoch, &accounts, &own)
        .iter()
        .map(|t| FfiMatchedDefiTicket {
            ticket: ticket_to_ffi(t),
            ticket_pda: pda::defi_ticket_pda(&pid, epoch, &t.nf1).0.to_string(),
            escrow_auth_pda: pda::escrow_auth_pda(&pid, epoch, &t.nf1).0.to_string(),
        })
        .collect())
}

// =============================================================================
// Scoped Single-TX View Keys (`audtx1…`)
// =============================================================================

/// Decoded content of an `audtx1…` key. Decoding checks the encoding and recomputes
/// `commitment` from the embedded opening; **nothing here is verified against the chain**.
/// `cluster`, `inv_ref` and `tx_signature` are presenter-supplied labels that no check can
/// authenticate.
#[derive(Clone, uniffi::Record)]
#[uniffi::export(Debug, Display)]
pub struct FfiTxViewKey {
    pub cluster: String,
    pub program_id: String,
    pub epoch: u32,
    pub global_pos: u32,
    pub amount: u64,
    pub mint_bytes: Vec<u8>,
    pub owner_pk: Vec<u8>,
    pub rho: Vec<u8>,
    pub commitment: Vec<u8>,
    /// Bytes the presenter chose. Show them with `audren_inv_ref_text`.
    pub inv_ref: Vec<u8>,
    pub tx_signature: Option<Vec<u8>>,
}

impl fmt::Debug for FfiTxViewKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiTxViewKey")
            .field("cluster", &self.cluster)
            .field("program_id", &self.program_id)
            .field("epoch", &self.epoch)
            .field("global_pos", &self.global_pos)
            .field("amount", &self.amount)
            .field("rho", &"<REDACTED>")
            .finish()
    }
}

/// Encode a single-transaction Mode 1 receipt into a compact BIP-350 Bech32m **Scoped Single-TX View Key (`audtx1…`)**.
/// Contains ZERO spending or viewing keys (`nk`/`spend_sk`); proves ONLY this 1 payment on Solana.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_encode_tx_view_key(
    cluster: String,
    program_id: String,
    epoch: u32,
    global_pos: u32,
    amount: u64,
    mint_bytes: Vec<u8>,
    owner_pk: Vec<u8>,
    rho: Vec<u8>,
    inv_ref: Option<Vec<u8>>,
    tx_signature: Option<Vec<u8>>,
) -> Result<String, AudrenFfiError> {
    wipe_on_drop!(rho);
    let pid = parse_addr(&program_id, "program_id")?;
    let mint = to_arr::<32>(&mint_bytes, "mint_bytes")?;
    let pk_d = to_digest(&owner_pk, "owner_pk")?;
    let rho_d = secret_digest(&rho, "rho")?;
    let inv = match inv_ref {
        Some(v) => {
            if v.len() > INV_REF_LEN {
                return Err(err_in("inv_ref must be 0..=11 bytes"));
            }
            let mut arr = [0u8; INV_REF_LEN];
            arr[..v.len()].copy_from_slice(&v);
            arr
        }
        None => [0u8; INV_REF_LEN],
    };
    let sig_arr = match tx_signature {
        Some(v) => Some(to_arr::<64>(&v, "tx_signature")?),
        None => None,
    };
    let receipt = PaymentReceipt::build_with_ref(epoch, global_pos, &pk_d, &rho_d, amount, mint, inv);
    receipt
        .encode_tx_view_key(&cluster, pid.as_array(), sig_arr.as_ref())
        .map_err(err_in)
}

/// Decode an `audtx1…` Scoped Single-TX View Key into its fields (see `FfiTxViewKey`: decoded,
/// not verified). Use `audren_verify_tx_view_key_leaf_page` to check it against the chain.
#[uniffi::export]
pub fn audren_decode_tx_view_key(encoded: String) -> Result<FfiTxViewKey, AudrenFfiError> {
    wipe_on_drop!(encoded);
    let dec = PaymentReceipt::decode_tx_view_key(&encoded)
        .ok_or_else(|| err_in("invalid audtx1 scoped transaction view key"))?;
    Ok(FfiTxViewKey {
        cluster: dec.cluster,
        program_id: Address::new_from_array(dec.program_id).to_string(),
        epoch: dec.receipt.epoch,
        global_pos: dec.receipt.global_pos,
        amount: dec.receipt.amount,
        mint_bytes: dec.receipt.mint.to_vec(),
        owner_pk: dec.receipt.owner_pk.to_vec(),
        rho: dec.receipt.rho.to_vec(),
        commitment: dec.receipt.commitment.to_vec(),
        inv_ref: dec.receipt.inv_ref.to_vec(),
        tx_signature: dec.tx_signature.map(|s| s.to_vec()),
    })
}

/// Verify an `audtx1…` Scoped Single-TX View Key against the on-chain `LeafPage` covering its
/// position.
///
/// - `leaf_page_data`: raw data of the account at
///   `audren_pda_leaf_page(program_id, key.epoch, key.global_pos / 256)`, **owned by the Audren
///   program**, read from `expected_cluster`.
/// - `expected_program_id`: program the verifier accepts; `nil`/`null` = the canonical Audren
///   program. A key naming any other program fails.
/// - `expected_cluster`: cluster the verifier read the page from (`"mainnet-beta"`, `"devnet"`,
///   `"localnet"`); `nil`/`null` = `"mainnet-beta"`. A key naming any other cluster fails, so a
///   payment made with free devnet funds cannot pass as a mainnet payment.
///
/// A single page is not authenticated against the pool roots: the result is as trustworthy as
/// the RPC endpoint that served the page. The key's `inv_ref` and `tx_signature` are never verified.
/// `true` does not say who was paid: compare the decoded `owner_pk` with the recipient you expect.
///
/// `asset_vault_data`: the vault of the decoded `mint_bytes`, as on `audren_verify_payment_receipt`.
/// Without it the result is `false`.
#[uniffi::export]
pub fn audren_verify_tx_view_key_leaf_page(
    encoded: String,
    leaf_page_data: Vec<u8>,
    asset_vault_data: Vec<u8>,
    expected_program_id: Option<String>,
    expected_cluster: Option<String>,
) -> Result<bool, AudrenFfiError> {
    wipe_on_drop!(encoded);
    let expected_pid = match expected_program_id {
        Some(ref s) => *parse_addr(s, "expected_program_id")?.as_array(),
        None => audren_core::DEFAULT_PROGRAM_ID,
    };
    let expected_cluster = canonical_cluster_name(expected_cluster.as_deref().unwrap_or("mainnet-beta"))
        .ok_or_else(|| err_in("expected_cluster must be mainnet-beta, devnet or localnet"))?;
    let Some(dec) = PaymentReceipt::decode_tx_view_key(&encoded) else {
        return Ok(false);
    };
    if dec.program_id != expected_pid || dec.cluster != expected_cluster {
        return Ok(false);
    }
    Ok(dec.receipt.verify_against_leaf_page(&leaf_page_data, &vaults_from_ffi([&asset_vault_data])?))
}

redacted_display!(
    FfiWalletKeys,
    FfiBearerLink,
    FfiXWingSendResult,
    FfiSelfBackupResult,
    FfiDecryptedNote,
    FfiDefiEphemeralResult,
    FfiRecoveredNote,
    FfiPaymentReceiptInput,
    FfiSenderBearerLink,
    FfiDiscoveredBearerLink,
    FfiMatchedCardAccount,
    FfiTxViewKey,
);

#[cfg(test)]
mod round3_card_tests {
    use super::*;

    #[test]
    fn native_sol_ffi_canonicalizes_wsol_mint_in_derive_tap_and_reclaim() {
        let pid = Address::new_from_array(audren_core::DEFAULT_PROGRAM_ID).to_string();
        let seed = vec![0x44u8; 32];
        let zero_mint = vec![0u8; 32];
        let wsol_mint = vec![
            0x06, 0x9b, 0x88, 0x57, 0xfe, 0xab, 0x81, 0x84, 0xfb, 0x68, 0x7f, 0x63, 0x46, 0x18, 0xc0, 0x35,
            0xda, 0xc4, 0x39, 0xdc, 0x1a, 0xeb, 0x3b, 0x55, 0x98, 0xa0, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x01,
        ];
        let owner = Address::new_from_array([0x77u8; 32]).to_string();

        let d_zero = audren_card_derive(pid.clone(), seed.clone(), 0, 0, zero_mint.clone(), owner.clone(), 432_000)
            .expect("derive zero");
        let d_wsol = audren_card_derive(pid.clone(), seed.clone(), 0, 0, wsol_mint.clone(), owner.clone(), 432_000)
            .expect("derive wsol");
        assert_eq!(d_zero.card_id, d_wsol.card_id);
        assert_eq!(d_zero.config_hash, d_wsol.config_hash);
        assert_eq!(d_zero.card_pda, d_wsol.card_pda);

        let tap_wsol = audren_card_sign_tap(
            pid.clone(), seed.clone(), 0, 0, wsol_mint.clone(), owner.clone(), 432_000, 0, 0, owner.clone(), None,
            1_000, 0, 0, 10_000,
        )
        .expect("sign tap");
        assert!(
            audren_card_verify_tap(
                d_zero.card_id.clone(), d_zero.card_pda.clone(), d_zero.wots_root.clone(), 0, 10_000,
                owner.clone(), None, 1_000, 0, 0, tap_wsol,
            )
            .expect("verify tap")
        );

        let rec_wsol = audren_card_sign_reclaim(pid, seed, 0, 0, wsol_mint, owner.clone(), 432_000)
            .expect("sign reclaim");
        assert!(
            audren_card_verify_reclaim(d_zero.card_id, d_zero.card_pda, d_zero.recovery_root, owner, rec_wsol)
                .expect("verify reclaim")
        );
    }
}
