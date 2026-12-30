//! UniFFI `0.32.2` bridge for mobile hosts (Swift `AudrenSDK`, Kotlin `xyz.audren.sdk`) to **Audren** protocol version 2.
//!
//! No call does network I/O: the host reads accounts and passes their raw data. No call panics on bad input: it returns an
//! [`AudrenFfiError`].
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

use std::collections::{HashMap, HashSet};
use std::fmt;

use audren_client::disclosure::{
    compute_permission_challenge, generate_mode3_threshold_proof,
    permission_verifier_id, self_check_mode3_threshold_proof, GrantExpectations, ImtNonMembershipProof,
    Mode3Expectations, PaymentReceipt, PermissionProofVerifier,
    PermissionSnapshot, ProofPermissionGrant, ProofPermissionRequest, SelectiveDisclosureBundle,
    SnapshotKind, ThresholdBalanceProof, DEFAULT_PERMISSION_SCOPE_ID, TX_VIEW_CLUSTERS,
};
use audren_client::ix::{
    card_reshield_tail, check_card_swap, check_card_tap, compute_spend_ctx, encode_defi_rec_bundle, hash_defi_rec_bundle,
    hash_router_spec, normalize_router_accounts_for_hash, AccountMeta,
};
use audren_client::directory::{self, DirectoryError, Recipient};
use audren_client::pda;
use audren_client::trees::{
    asset_named_by_vaults, compute_forest_snapshot_hash, CardTapStatus, imt_snapshot_for, verify_leaf_pages, AudrenLedgerState,
    ImtShardSnapshot, LedgerError, ParsedAssetVault, ParsedCardState, ParsedDefiTicket, ParsedImtShard, ParsedMaspPool, ParsedPoolConfig,
    SnapshotFloors,
};
use audren_client::{
    compute_card_swap_reshield_dst, inv_ref_text, match_defi_tickets, AudrenWallet, CardSignError, ChannelScanLimits, KeyScope,
    ReadOnlyViewKey, RecoveredNote, RecoveredOutgoingContactChannel, SpendingCard, DEFAULT_MAX_CHANNEL_TRIALS,
};
use audren_core::{
    CARD_ACCOUNT_SIZE, CARD_MAX_TAPS, CARD_PROOF_LEN, CARD_RECLAIM_SIG_LEN, CHANNEL_MEMO_LEN, DEFI_REC_LEN, EPOCH_CAPACITY,
    IMT_DEPTH, IMT_RING, IMT_SHARDS, INV_REF_LEN, MERKLE_DEPTH_4ARY, PROTOCOL_VERSION, SELF_BACKUP_LEN,
    STEALTH_XWING_MAIL_LEN, SUITE_1IN_UNION, SUITE_2IN_UNION, VIEW_TAG_LEN, XWING_CT_LEN,
    XWING_PK_LEN,
};
use audren_prover::address::{
    decode_bearer_link as core_decode_bearer, decode_compact_address as core_decode_compact,
    decode_full_address as core_decode_full, decode_ivk as core_decode_ivk, encode_bearer_link as core_encode_bearer,
    encode_compact_address as core_encode_compact, encode_full_address as core_encode_full,
    encode_ivk as core_encode_ivk,
};
use audren_prover::{
    digest_from_bytes, digest_to_bytes, hash_merkle_4ary, hash_note_u64, hash_nullifier_checked, hash_pk, imt_shard_of,
    prove_audren_proof, receive_stealth_xwing_identity, verify_audren_proof, verify_card_reclaim_sig, verify_card_sig,
    verify_card_swap_sig, AssetRef, AudrenIdentity, AudrenPublicAddress, AudrenPublicInputs, AudrenSpendWitness,
    AudrenVerifyScratch, CardSwap, CardTap, CardTerms, DecryptedNote, Digest, FullViewingKey, HostSha256, ImtClient, Kb,
    RedundantForestClient, FVK_BYTES_LEN, IVK_BYTES_LEN,
};
use rand::rngs::OsRng;
use rand::RngCore;
use solana_address::Address;
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

// =============================================================================
// Errors and conversions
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
    /// Every account is well formed, but together they do not describe one chain state. A deposit
    /// or a spend that lands between two reads looks like this, and so does an endpoint that
    /// withholds or substitutes pages. Read BOTH `MaspPool` and `PoolConfig` again: if either account's bytes changed, fetch everything again and retry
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
    /// The recipient cannot be paid privately; pay nothing. `reason` is a sentence to show to the user, `code` is one of
    /// `NotAnAddress`, `ViewingKey` (they gave a viewing key), `NotRegistered`, `Revoked` (switched off for good) and
    /// `KeysNotGenuine` (the RPC endpoint returned keys that are not the recipient's).
    #[error("{reason}")]
    Recipient { code: String, reason: String },
}

impl From<DirectoryError> for AudrenFfiError {
    fn from(e: DirectoryError) -> Self {
        Self::Recipient { code: format!("{e:?}"), reason: e.to_string() }
    }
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

/// A token as somebody describes it. Whether such a token can exist is for the caller to check.
fn asset_from_ffi(a: &FfiAsset) -> Result<AssetRef, AudrenFfiError> {
    Ok(AssetRef { mint: to_arr::<32>(&a.mint_bytes, "asset.mint_bytes")?, decimals: a.decimals, attempt: a.attempt })
}

/// A token the program could have a vault for.
fn possible_asset(a: &FfiAsset) -> Result<AssetRef, AudrenFfiError> {
    let asset = asset_from_ffi(a)?;
    if !asset.is_possible() {
        return Err(err_in("asset: native SOL has 9 decimals and attempt 0, and a token has attempt 0 to 3"));
    }
    Ok(asset)
}

fn asset_to_ffi(a: &AssetRef) -> FfiAsset {
    FfiAsset { mint_bytes: a.mint.to_vec(), decimals: a.decimals, attempt: a.attempt }
}

fn receiving_keys(k: &FfiReceivingKeys) -> Result<AudrenPublicAddress, AudrenFfiError> {
    Ok(AudrenPublicAddress {
        owner_pk: to_digest(&k.owner_pk, "owner_pk")?,
        xwing_pk: to_arr::<XWING_PK_LEN>(&k.xwing_pk, "xwing_pk")?,
    })
}

fn receiving_keys_to_ffi(k: &AudrenPublicAddress) -> FfiReceivingKeys {
    FfiReceivingKeys { owner_pk: digest_to_bytes(&k.owner_pk).to_vec(), xwing_pk: k.xwing_pk.to_vec() }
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

/// An address, or 32 zero bytes when there is none (the wire form of "anybody").
fn addr_or_zero(s: Option<&str>, label: &str) -> Result<[u8; 32], AudrenFfiError> {
    s.map_or(Ok([0; 32]), |s| Ok(*parse_addr(s, label)?.as_array()))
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

/// The 32-byte id of a cluster given by name or as its genesis hash.
fn cluster_id(cluster: &str) -> Result<[u8; 32], AudrenFfiError> {
    pda::cluster_id(cluster).map_err(err_in)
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
    /// Number of `ImtShard` accounts of an epoch.
    pub imt_shards: u32,
    /// Most spends one `ImtShard` holds that are not in its tree yet.
    pub imt_ring: u32,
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
    /// Exact data size of an open `CardAccount` (the `dataSize` filter for `audren_find_spending_cards`).
    pub card_account_size: u32,
}

/// A token, named by everything its 62-bit `asset_id` is made of.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiAsset {
    /// 32 zero bytes for native SOL.
    pub mint_bytes: Vec<u8>,
    /// Decimals of the mint; 9 for native SOL. Another number is another token.
    pub decimals: u8,
    /// `0`, unless a mint with the same id had registered in the pool first. `audren_asset_of_vault` reads it from the chain.
    #[uniffi(default = 0)]
    pub attempt: u8,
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
    /// Names both receiving keys at once: what a short address and the wallet's signature in the directory commit to.
    pub key_id: Vec<u8>,
    /// `audpq1…`: holds both receiving keys, so a payer needs no lookup.
    pub full_address: String,
    /// Full viewing key (`192 B`, secret: reveals every balance and payment), for use on this device. To give it to
    /// somebody, use `audren_export_fvk`.
    pub fvk: Vec<u8>,
    /// Merchant Incoming Viewing Key (secret: reveals every incoming payment).
    pub ivk_bech32: String,
}

impl fmt::Debug for FfiWalletKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiWalletKeys")
            .field("nk", &"<REDACTED>")
            .field("fvk", &"<REDACTED>")
            .field("ivk_bech32", &"<REDACTED>")
            .field("full_address", &self.full_address)
            .finish()
    }
}

/// The content of an `aud1…` address. It holds no keys: `audren_recipient_keys` looks them up and checks them.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiCompactAddress {
    /// The keys the entry of `solana_owner` must hold.
    pub key_id: Vec<u8>,
    pub solana_owner: String,
}

/// The two keys a payment is made to.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiReceivingKeys {
    pub owner_pk: Vec<u8>,
    pub xwing_pk: Vec<u8>,
}

/// An account as the host read it.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiAccount {
    /// Program that owns the account.
    pub owner: String,
    pub data: Vec<u8>,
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

/// A payment to somebody by X-Wing mail.
#[derive(Clone, uniffi::Record)]
#[uniffi::export(Debug, Display)]
pub struct FfiFirstContact {
    pub rho: Vec<u8>,
    pub commitment: Vec<u8>,
    pub mail_1166: Vec<u8>,
    /// Pass it as `inv_ref_11` of this payment's change note (`audren_self_backup_seal`). Then
    /// `audren_recover_outgoing_payments` finds this payment, and every later one on the channel it opened, from the seed
    /// alone. A payment without change leaves no such note: keep the salt in the wallet's backup.
    pub salt_11: Vec<u8>,
}

impl fmt::Debug for FfiFirstContact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiFirstContact")
            .field("rho", &"<REDACTED>")
            .field("salt_11", &"<REDACTED>")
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
    /// Part of the escrow's address (`audren_pda_escrow_auth`). Public once the swap is sent, and not before.
    pub escrow_salt: Vec<u8>,
    /// What the ticket stores of `cancel_key`.
    pub cancel_hash: Vec<u8>,
    /// Ends an open swap at once and refunds it (`0x0E SettleDefiEscrow`, mode 2). Secret until then.
    pub cancel_key: Vec<u8>,
}

impl fmt::Debug for FfiDefiEphemeralResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiDefiEphemeralResult")
            .field("ephem_sk", &"<REDACTED>")
            .field("ephem_nk", &"<REDACTED>")
            .field("dst_rho", &"<REDACTED>")
            .field("refund_rho", &"<REDACTED>")
            .field("cancel_key", &"<REDACTED>")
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
    /// 62-bit token id. `audren_asset_of_vault` tells which token it is; a second mint with the id of a well-known one can be
    /// made on purpose, so do not go by the id alone.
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
/// one commitment. When a deposit or a spend lands in between, the call that consumes this record
/// fails with `InconsistentSnapshot` instead of returning a partial result.
/// What to do then:
///
/// 1. Read BOTH `MaspPool` and `PoolConfig` again.
/// 2. Either account's bytes differ from `pool_data` / `cfg_data`: the ledger moved while it was
///    being read. Fetch every account again (start from `audren_plan_ledger_fetch`) and repeat the
///    call. Stop after 4 attempts in total.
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
/// authenticate against `ImtShard`, and memos and mails authenticate against the record counts and
/// rolling SHA-256 heads in `PoolConfig`. An endpoint that supplies both forged or stale anchors and
/// matching pages is only bounded by `floors`, and an endpoint can refuse service. The wallet never
/// credits a note that is not in the forest.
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
    /// Every existing program-owned `ImtShard` PDA among shards `0..=63`. A shard that holds a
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
    /// Always 64: `ImtShard`s `0..=63` (`audren_pda_imt_shard`). Pass every one that exists and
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
    /// The last rotation searched is 1,024, or `max_channel_rotations` when that is larger. This counts the channels paid on so
    /// close to it that the call could not look `max_channel_rotations` past the last payment. If a payment from such a sender
    /// is missing, it is safe on chain: search again with a larger number, and ask the sender to pay as a first contact from now
    /// on.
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

/// The terms a Spending Card is made with. They are part of its keys and its address: other terms are another Card.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiCardTerms {
    pub program_id: String,
    /// `"mainnet-beta"`, `"devnet"`, or a cluster's genesis hash as `getGenesisHash` returns it. A returned `FfiCard` has the
    /// name in the form of `audren_canonical_cluster_name`.
    pub cluster: String,
    /// `0` = native SOL, `1` = SPL Token, `2` = Token-2022.
    pub asset_kind: u8,
    /// 32 zero bytes for native SOL, and only for it.
    pub mint_bytes: Vec<u8>,
    /// The only address a reclaim can pay to.
    pub reclaim_dest: String,
    /// Slots without a payment after which anybody can send the Card's money to `reclaim_dest`. `0` = only the seed can.
    pub inactivity_slots: u64,
}

/// A Spending Card's public values.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiCard {
    /// Which of the wallet's Cards this is. The seed alone finds it again (`audren_find_spending_cards`).
    pub card_number: u64,
    pub terms: FfiCardTerms,
    pub card_id: Vec<u8>,
    pub wots_root: Vec<u8>,
    pub recovery_root: Vec<u8>,
    /// Goes into the Card's account. It tells the wallet the Card's number and is noise to everybody else.
    pub hint: Vec<u8>,
    pub config_hash: Vec<u8>,
    /// The Card's address: the only one to load, pay from and reclaim.
    pub card_pda: String,
    pub card_bump: u8,
    /// Token account of a token Card. A SOL Card holds its money itself.
    pub card_ata: String,
    pub card_ata_bump: u8,
}

/// An own Card found on chain.
///
/// `card` is derived from the seed. The other fields are copied from the account and are only as trustworthy as the RPC
/// endpoint that served it.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiFoundCard {
    pub card: FfiCard,
    /// Lowest leaf the program still accepts. Use `max(persisted_next_tap, account_next_tap)` as the signing floor, and
    /// never let this value lower the wallet's own counter. `audren_card_tap_status` tells from it whether a payment landed.
    pub account_next_tap: u16,
    /// `1024 - account_next_tap`.
    pub account_remaining_taps: u16,
    pub decimals: u8,
    pub token_program_bytes: Vec<u8>,
    /// First slot at which anybody can reclaim the Card to its `reclaim_dest`; the largest number when only the seed can.
    pub reclaim_after_slot: u64,
}

/// What the counter in a Card's account says about the payment or swap that was signed with one leaf.
///
/// The program accepts any leaf at or above its counter and then stores `leaf + 1`. It does not record which lower leaves were
/// used, so the counter alone cannot always tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCardTapStatus {
    /// It had not landed when the account was read, and still can until its `expiry_slot`.
    NotLanded,
    /// It landed.
    Landed,
    /// It can no longer land, and **whether it paid is unknown**: a later leaf landed, or the Card was closed. Look at the
    /// transaction history of the Card before paying again.
    Unknown,
}

/// What one `0x0F CardPay` signature says.
///
/// The program refuses some combinations whatever happens. `audren_card_sign_tap` refuses the same ones before it signs, so they
/// use up no leaf.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiCardTap {
    /// The one-time key that signs, `0..=1023`.
    pub leaf_idx: u16,
    /// The recipient's wallet for SOL, its token account for a token.
    pub recipient: String,
    pub amount: u64,
    /// Last slot at which the signature is valid. Keep it short.
    pub expiry_slot: u64,
    /// - With a `fee`: the account that receives it, for a token Card a token account. Anybody may submit the payment.
    /// - Without a fee and with flag `2`: the only payer that may submit it.
    /// - Otherwise leave it out, and anybody may submit it.
    #[uniffi(default = None)]
    pub relayer: Option<String>,
    /// Paid by the Card on top of `amount`.
    #[uniffi(default = 0)]
    pub fee: u64,
    /// Bits: `1` = close the Card when this payment leaves nothing on it, `2` = only `relayer` may submit it (not together with
    /// a fee).
    #[uniffi(default = 0)]
    pub flags: u8,
}

/// What one `0x12 CardSwap` signature says.
///
/// Take `router_ix_hash` / `router_accs_hash` from `audren_hash_router_spec` (authority = the Card's address) and build the
/// transaction with the accounts it returns: the program hashes the router accounts with the writable flags it sees at run
/// time. Only a Card that holds a token can swap. As with a payment, what the program would refuse whatever happens is refused
/// before it uses up a leaf.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiCardSwap {
    /// The one-time key that signs, `0..=1023`. Swaps and taps use up the same ones.
    pub leaf_idx: u16,
    /// The token account that gets the output. With flag `4`: `FfiCardReshield.dst_ata`.
    pub dst_ata: String,
    pub router_prog: String,
    pub max_in: u64,
    pub min_out: u64,
    pub router_ix_hash: Vec<u8>,
    pub router_accs_hash: Vec<u8>,
    /// Last slot at which the signature is valid. Keep it short.
    pub expiry_slot: u64,
    /// With flag `2`: the only payer that may submit it. Otherwise leave it out, and anybody may submit it.
    #[uniffi(default = None)]
    pub bound_payer: Option<String>,
    /// Bits: `1` = close the Card when this swap leaves nothing on it, `2` = only `bound_payer` may submit it, `4` = the output
    /// goes into the pool as a private note (`audren_card_reshield`).
    #[uniffi(default = 0)]
    pub flags: u8,
}

/// What a Card swap needs whose output goes into the pool.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FfiCardReshield {
    /// What the signature says: `FfiCardSwap.dst_ata`. It binds the vault, the epoch and the note, and is no account.
    pub dst_ata: String,
    /// The pool's token account for the bought token. The transaction has it as `dstAta`, and the route pays to it.
    pub vault_ata: String,
    /// Follows the route's data at the end of the `0x12 CardSwap` instruction.
    pub tail_100: Vec<u8>,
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

/// One `ImtShard` inside a `FfiPermissionSnapshot`. A note is spent when its nullifier is in the tree under `root` or in
/// `pending`.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiImtShardSnap {
    pub shard_id: u8,
    pub next_idx: u32,
    pub root: Vec<u8>,
    /// Nullifiers that are spent but not in the tree yet, oldest first.
    pub pending: Vec<Vec<u8>>,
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
    pub asset: FfiAsset,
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
/// Only `asset`, `min_amount` and `recipient` have to be stated. Every `nil`/`null` field
/// takes the strict default written on it.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiGrantExpectations {
    /// Token the holdings must be in.
    pub asset: FfiAsset,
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
    /// missing, of another epoch or holds another token), `SnapshotMismatch`, `SnapshotTooOld`, and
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
        imt_shards: IMT_SHARDS as u32,
        imt_ring: IMT_RING as u32,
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
        card_account_size: CARD_ACCOUNT_SIZE as u32,
    }
}

fn pda_res(pair: (Address, u8)) -> FfiPdaResult {
    FfiPdaResult {
        address: pair.0.to_string(),
        bytes: pair.0.as_ref().to_vec(),
        bump: pair.1,
    }
}

/// The 62-bit id under which the pool knows a token (`8 B`). Read the decimals from the mint account: a wrong number gives the
/// id of a token that does not exist.
#[uniffi::export]
pub fn audren_derive_asset_id(asset: FfiAsset) -> Result<Vec<u8>, AudrenFfiError> {
    Ok(asset_id_to_vec(possible_asset(&asset)?.id()))
}

/// The one name of a cluster. Keys and addresses are derived from it, so every function here that takes a cluster name does this
/// first: `"mainnet"`, `" Mainnet-Beta"` and mainnet's genesis hash all give `"mainnet-beta"`, and the same for devnet. Any other
/// name only loses the white space around it; always write the name of a cluster of your own the same way.
#[uniffi::export]
pub fn audren_canonical_cluster_name(cluster: String) -> String {
    pda::canonical_cluster_name(&cluster).to_string()
}

/// The 32-byte id of a cluster, its genesis hash. `cluster` is `"mainnet-beta"`, `"devnet"`, or the text that
/// `getGenesisHash` returns (the only way to name a local validator, which makes a new genesis on every start).
#[uniffi::export]
pub fn audren_cluster_id(cluster: String) -> Result<Vec<u8>, AudrenFfiError> {
    Ok(cluster_id(&cluster)?.to_vec())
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

/// `shard` is `nullifier[0] & 63`.
#[uniffi::export]
pub fn audren_pda_imt_shard(program_id: String, epoch: u32, shard: u8) -> Result<FfiPdaResult, AudrenFfiError> {
    if usize::from(shard) >= IMT_SHARDS {
        return Err(err_in("shard must be 0 to 63"));
    }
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

/// Escrow address of a swap. `escrow_salt` is `FfiDefiEphemeralResult.escrow_salt` of a new swap, or
/// `FfiDefiTicket.escrow_salt` of an open one.
#[uniffi::export]
pub fn audren_pda_escrow_auth(
    program_id: String,
    epoch: u32,
    nf1: Vec<u8>,
    escrow_salt: Vec<u8>,
) -> Result<FfiPdaResult, AudrenFfiError> {
    Ok(pda_res(pda::escrow_auth_pda(
        &parse_addr(&program_id, "program_id")?,
        epoch,
        &to_arr::<32>(&nf1, "nf1")?,
        &to_arr::<32>(&escrow_salt, "escrow_salt")?,
    )))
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
// Wallet, addresses, hashes, X-Wing mails, SelfBackup memos and one-time swap keys
// =============================================================================

/// Derive a wallet's public address material and viewing keys from its 32-byte `master_seed`.
/// The result carries no spend authority.
#[uniffi::export]
pub fn audren_wallet_from_seed(master_seed: Vec<u8>) -> Result<FfiWalletKeys, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let w = wallet_from(&master_seed, "master_seed")?;
    let pub_addr = w.public_address();
    Ok(FfiWalletKeys {
        nk: digest_to_bytes(&w.nk()).to_vec(),
        owner_pk: digest_to_bytes(&w.owner_pk()).to_vec(),
        xwing_pk: pub_addr.xwing_pk.to_vec(),
        key_id: directory::key_id(&pub_addr).to_vec(),
        full_address: w.full_address(),
        fvk: w.identity().fvk.to_bytes().to_vec(),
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

/// The wallet's full viewing key as text (`audfvk1…`, about 24 KB), to give to somebody.
///
/// Whoever has it sees every balance and payment, past and future, and it cannot be taken back. It holds a proof that its
/// parts belong together, so making it takes as long as one spend proof.
#[uniffi::export]
pub fn audren_export_fvk(master_seed: Vec<u8>) -> Result<String, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    wallet_from(&master_seed, "master_seed")?.fvk_bech32().map_err(err_crypto)
}

/// The `192 B` full viewing key in an `audfvk1…` text that somebody presented.
///
/// Verifies the proof in it first, and refuses a key whose proof does not hold: its nullifier key could belong to another
/// wallet, and spent notes would then look unspent.
#[uniffi::export]
pub fn audren_decode_fvk(encoded: String) -> Result<Vec<u8>, AudrenFfiError> {
    wipe_on_drop!(encoded);
    Ok(ReadOnlyViewKey::from_bech32(&encoded).map_err(err_in)?.fvk().to_bytes().to_vec())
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

/// The short address `aud1…`: the wallet's `key_id` and the Solana address it registered its keys under.
#[uniffi::export]
pub fn audren_encode_compact_address(key_id: Vec<u8>, solana_owner: String) -> Result<String, AudrenFfiError> {
    Ok(core_encode_compact(&to_arr::<32>(&key_id, "key_id")?, parse_addr(&solana_owner, "solana_owner")?.as_array()))
}

/// The content of an `aud1…` address. To pay it, use `audren_recipient_keys`.
#[uniffi::export]
pub fn audren_decode_compact_address(addr: String) -> Result<FfiCompactAddress, AudrenFfiError> {
    let (key_id, owner) = core_decode_compact(&addr).ok_or_else(|| err_in("invalid aud1 address"))?;
    Ok(FfiCompactAddress { key_id: key_id.to_vec(), solana_owner: Address::new_from_array(owner).to_string() })
}

/// The long address `audpq1…`, which holds both receiving keys.
#[uniffi::export]
pub fn audren_encode_full_address(keys: FfiReceivingKeys) -> Result<String, AudrenFfiError> {
    let keys = receiving_keys(&keys)?;
    Ok(core_encode_full(&digest_to_bytes(&keys.owner_pk), &keys.xwing_pk))
}

#[uniffi::export]
pub fn audren_decode_full_address(addr: String) -> Result<FfiReceivingKeys, AudrenFfiError> {
    let (owner_pk, xwing_pk) = core_decode_full(&addr).ok_or_else(|| err_in("invalid audpq1 address"))?;
    Ok(FfiReceivingKeys { owner_pk: owner_pk.to_vec(), xwing_pk: xwing_pk.to_vec() })
}

/// Names both receiving keys of a wallet at once (`32 B`).
#[uniffi::export]
pub fn audren_key_id(keys: FfiReceivingKeys) -> Result<Vec<u8>, AudrenFfiError> {
    Ok(directory::key_id(&receiving_keys(&keys)?).to_vec())
}

/// The text a Solana wallet signs to register its receiving keys (`0x06 RegisterStealthDir`), so that people can pay its
/// Solana address privately. Sign it with the wallet's "sign message".
///
/// Check the signature with `audren_verify_directory_signature` before you send the instruction. The program stores it
/// unchecked, and nobody pays to an entry whose signature is wrong. The keys of an entry can never be changed.
#[uniffi::export]
pub fn audren_directory_text(
    solana_owner: String,
    program_id: String,
    cluster: String,
    keys: FfiReceivingKeys,
) -> Result<String, AudrenFfiError> {
    Ok(directory::directory_text(
        &parse_addr(&solana_owner, "solana_owner")?,
        &parse_addr(&program_id, "program_id")?,
        &cluster_id(&cluster)?,
        &directory::key_id(&receiving_keys(&keys)?),
    ))
}

/// `true` when `signature_64` is the one of the Solana wallet `solana_owner` over `audren_directory_text` for exactly these
/// keys, this program and this cluster.
#[uniffi::export]
pub fn audren_verify_directory_signature(
    solana_owner: String,
    program_id: String,
    cluster: String,
    keys: FfiReceivingKeys,
    signature_64: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    Ok(directory::verify_directory_signature(
        &parse_addr(&solana_owner, "solana_owner")?,
        &parse_addr(&program_id, "program_id")?,
        &cluster_id(&cluster)?,
        &directory::key_id(&receiving_keys(&keys)?),
        &to_arr::<64>(&signature_64, "signature_64")?,
    ))
}

/// The account to read before `audren_recipient_keys`, or `nil`/`null` when there is nothing to read.
///
/// `recipient` is what the user typed or scanned: a Solana address, `aud1…` or `audpq1…`.
#[uniffi::export]
pub fn audren_recipient_directory_entry(
    recipient: String,
    program_id: String,
) -> Result<Option<String>, AudrenFfiError> {
    let program_id = parse_addr(&program_id, "program_id")?;
    Ok(Recipient::parse(&recipient)?.directory_entry(&program_id).map(|entry| entry.to_string()))
}

/// The recipient's receiving keys, checked. Pay to no others.
///
/// - `recipient`: what the user typed or scanned: a Solana address, `aud1…` or `audpq1…`.
/// - `entry`: the account at `audren_recipient_directory_entry`, `nil`/`null` when there is none.
///
/// An RPC endpoint can answer with any keys. For a Solana address the keys must therefore carry the signature of that wallet,
/// and for `aud1…` they must be the ones the address names. Everything else is an `AudrenFfiError::Recipient`, whose `reason`
/// can be shown to the user.
#[uniffi::export(default(entry = None))]
pub fn audren_recipient_keys(
    recipient: String,
    program_id: String,
    cluster: String,
    entry: Option<FfiAccount>,
) -> Result<FfiReceivingKeys, AudrenFfiError> {
    let program_id = parse_addr(&program_id, "program_id")?;
    let cluster_id = cluster_id(&cluster)?;
    let to = Recipient::parse(&recipient)?;
    let entry = entry.map(|e| Ok::<_, AudrenFfiError>((parse_addr(&e.owner, "entry.owner")?, e.data))).transpose()?;
    let keys = to.keys(entry.as_ref().map(|(owner, data)| (owner, &data[..])), &program_id, &cluster_id)?;
    Ok(receiving_keys_to_ffi(&keys))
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

/// Pay somebody by a `1,166 B` hybrid X-Wing mail.
///
/// - `cluster` / `epoch`: where the payment is made. The name goes into the keys, see `audren_canonical_cluster_name`.
/// - `recipient`: from `audren_recipient_keys`.
/// - `inv_ref_11`: a reference the recipient sees with the payment; `nil`/`null` = none.
///
/// Every call draws a new random salt, so no key is ever used for two payments. To send the same payment again, send the same
/// transaction again and do not call this a second time.
#[allow(clippy::too_many_arguments)]
#[uniffi::export(default(inv_ref_11 = None))]
pub fn audren_send_first_contact(
    master_seed: Vec<u8>,
    program_id: String,
    cluster: String,
    epoch: u32,
    recipient: FfiReceivingKeys,
    amount: u64,
    asset_id: Vec<u8>,
    inv_ref_11: Option<Vec<u8>>,
) -> Result<FfiFirstContact, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let wallet = wallet_from(&master_seed, "master_seed")?;
    let program_id = parse_addr(&program_id, "program_id")?;
    let sent = wallet
        .send_first_contact(
            &KeyScope { program_id: program_id.as_array(), cluster: &cluster, epoch },
            &receiving_keys(&recipient)?,
            amount,
            to_asset_id(&asset_id, "asset_id")?,
            inv_ref_or_zero(inv_ref_11.as_deref().unwrap_or_default())?,
        )
        .map_err(err_crypto)?;
    Ok(FfiFirstContact {
        rho: digest_to_bytes(&sent.rho).to_vec(),
        commitment: digest_to_bytes(&sent.cm).to_vec(),
        mail_1166: sent.mail.to_vec(),
        salt_11: sent.salt.to_vec(),
    })
}

fn decrypted_note(note: &DecryptedNote) -> FfiDecryptedNote {
    FfiDecryptedNote {
        amount: note.amount,
        asset_id: asset_id_to_vec(note.asset_id),
        rho: digest_to_bytes(&note.rho).to_vec(),
        commitment: digest_to_bytes(&note.cm).to_vec(),
        inv_ref: note.inv_ref.to_vec(),
    }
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
    Ok(decrypted_note(&note))
}

/// Seal a `55 B` SelfBackup memo for a deposit or change note.
///
/// `fvk` is `FfiWalletKeys.fvk`. `inv_ref_11` comes back with the note: for the change of a payment made with
/// `audren_send_first_contact`, pass its `salt_11`; `nil`/`null` = none.
///
/// `nonce_12` is the memo nonce. Pass `nil`/`null`: 12 fresh OS-CSPRNG bytes are used. The note's
/// `rho`, encryption key and nonce all derive from it, so reusing a nonce under the same viewing
/// key reuses a key/nonce pair and produces two notes with the same `rho`. Only supply a nonce
/// to reproduce a test vector.
#[uniffi::export(default(inv_ref_11 = None, nonce_12 = None))]
pub fn audren_self_backup_seal(
    fvk: Vec<u8>,
    amount: u64,
    asset_id: Vec<u8>,
    inv_ref_11: Option<Vec<u8>>,
    nonce_12: Option<Vec<u8>>,
) -> Result<FfiSelfBackupResult, AudrenFfiError> {
    wipe_on_drop!(fvk, nonce_12);
    let fvk = parse_fvk(&fvk)?;
    let nonce = secret_or_random::<12>(nonce_12.as_deref(), "nonce_12")?;
    let (rho, cm, vt, memo) = fvk
        .seal_self_backup_deterministic(
            amount,
            to_asset_id(&asset_id, "asset_id")?,
            inv_ref_or_zero(inv_ref_11.as_deref().unwrap_or_default())?,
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
/// `on_chain_commitment` (the authenticated leaf at the memo entry's `global_pos`). `fvk` is `FfiWalletKeys.fvk`, or what
/// `audren_decode_fvk` returned for a key somebody presented.
#[uniffi::export]
pub fn audren_self_backup_open(
    fvk: Vec<u8>,
    view_tag: Vec<u8>,
    memo_55: Vec<u8>,
    on_chain_commitment: Vec<u8>,
) -> Result<FfiDecryptedNote, AudrenFfiError> {
    wipe_on_drop!(fvk);
    let fvk = parse_fvk(&fvk)?;
    let leaf = to_digest(&on_chain_commitment, "on_chain_commitment")?;
    let note = fvk
        .open_self_backup(
            &to_arr::<VIEW_TAG_LEN>(&view_tag, "view_tag")?,
            &to_arr::<SELF_BACKUP_LEN>(&memo_55, "memo_55")?,
            Some(&leaf),
        )
        .ok_or_else(|| err_crypto("SelfBackup memo does not decrypt to the on-chain commitment"))?;
    Ok(decrypted_note(&note))
}

fn parse_fvk(fvk: &[u8]) -> Result<FullViewingKey, AudrenFfiError> {
    FullViewingKey::from_bytes(&*secret_arr::<FVK_BYTES_LEN>(fvk, "fvk")?).map_err(err_in)
}

/// The one-time keys of one private swap.
///
/// `defi_nonce_12` selects the swap. Pass `nil`/`null` for a new one: 12 fresh OS-CSPRNG bytes are used, and the result names
/// them. Use a nonce for one swap only: a second one would reuse the output `rho`s and the amount masks, which links the swaps
/// and reveals the XOR of their amounts. Pass one to get the keys of an existing swap back, for example
/// `FfiDefiTicket.defi_nonce` to cancel it with `cancel_key`.
#[uniffi::export(default(defi_nonce_12 = None))]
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
        escrow_salt: b.escrow_salt.to_vec(),
        cancel_hash: b.cancel_hash().to_vec(),
        cancel_key: b.cancel_key.to_vec(),
    })
}

// =============================================================================
// Spending Cards (`0x0C` / `0x0F` / `0x11` / `0x12`)
//
// Each of a Card's 1,024 leaves is a one-time key: two different messages signed with one leaf let anybody who sees both
// forge a third and empty the Card. So no function here signs for an address or a hash the caller names. Each derives the Card
// from the seed, the number and the terms, and signs for that one. The terms name the program and the cluster, so a Card on
// devnet has other keys than the Card with the same number on mainnet.
// =============================================================================

/// `FfiCardTerms` with every address parsed.
struct ParsedCardTerms {
    program_id: [u8; 32],
    cluster_id: [u8; 32],
    asset_kind: u8,
    mint: [u8; 32],
    reclaim_dest: [u8; 32],
    inactivity_slots: u64,
}

impl ParsedCardTerms {
    fn from_ffi(t: &FfiCardTerms) -> Result<Self, AudrenFfiError> {
        if t.asset_kind > audren_core::ASSET_TOKEN_2022 {
            return Err(err_in("terms.asset_kind must be 0 (native SOL), 1 (SPL Token) or 2 (Token-2022)"));
        }
        Ok(Self {
            program_id: *parse_addr(&t.program_id, "terms.program_id")?.as_array(),
            cluster_id: cluster_id(&t.cluster)?,
            asset_kind: t.asset_kind,
            mint: to_arr::<32>(&t.mint_bytes, "terms.mint_bytes")?,
            reclaim_dest: *parse_addr(&t.reclaim_dest, "terms.reclaim_dest")?.as_array(),
            inactivity_slots: t.inactivity_slots,
        })
    }

    fn as_core(&self) -> CardTerms<'_> {
        CardTerms {
            program_id: &self.program_id,
            cluster_id: &self.cluster_id,
            asset_kind: self.asset_kind,
            mint: &self.mint,
            reclaim_dest: &self.reclaim_dest,
            inactivity_slots: self.inactivity_slots,
        }
    }
}

fn own_card(
    master_seed: &[u8],
    card_number: u64,
    terms: &FfiCardTerms,
    next_tap: u16,
) -> Result<SpendingCard, AudrenFfiError> {
    let wallet = wallet_from(master_seed, "master_seed")?;
    wallet.spending_card(card_number, &ParsedCardTerms::from_ffi(terms)?.as_core(), next_tap).map_err(err_in)
}

fn card_to_ffi(card: &SpendingCard, cluster: &str) -> FfiCard {
    let terms = card.terms();
    let program_id = Address::new_from_array(*terms.program_id);
    let (card_pda, card_bump) = card.public().pda();
    let (card_ata, card_ata_bump) = pda::card_ata_pda(&program_id, &card_pda);
    FfiCard {
        card_number: card.card_number(),
        terms: FfiCardTerms {
            program_id: program_id.to_string(),
            cluster: pda::canonical_cluster_name(cluster).to_string(),
            asset_kind: terms.asset_kind,
            mint_bytes: terms.mint.to_vec(),
            reclaim_dest: Address::new_from_array(*terms.reclaim_dest).to_string(),
            inactivity_slots: terms.inactivity_slots,
        },
        card_id: card.card_id().to_vec(),
        wots_root: card.wots_root().to_vec(),
        recovery_root: card.recovery_root().to_vec(),
        hint: card.hint().to_vec(),
        config_hash: card.config_hash().to_vec(),
        card_pda: card_pda.to_string(),
        card_bump,
        card_ata: card_ata.to_string(),
        card_ata_bump,
    }
}

/// A Spending Card's public values, for `0x0C InitSpendingCard`. Takes about 0.1 s.
///
/// Leave `card_number` out to make a new Card: it gets a random number. The number need not be stored, because
/// `audren_find_spending_cards` finds the Card again from the seed.
#[uniffi::export(default(card_number = None))]
pub fn audren_card_derive(
    master_seed: Vec<u8>,
    terms: FfiCardTerms,
    card_number: Option<u64>,
) -> Result<FfiCard, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let number = card_number.unwrap_or_else(|| u64::from_le_bytes(*os_random::<8>()));
    Ok(card_to_ffi(&own_card(&master_seed, number, &terms, 0)?, &terms.cluster))
}

/// This wallet's own open Cards, from the seed alone.
///
/// - `card_accounts`: the raw data of **every** `CardAccount` of the program, fetched with one `getProgramAccounts(program_id)`
///   call filtered by `dataSize` (`audren_protocol_constants().card_account_size`) and `memcmp(offset 0, "AUDRCRD2")`. The
///   filter is the same for every wallet, so the RPC endpoint does not learn which Cards are yours. Data that is not a Card is
///   `MalformedAccount`; closed Cards are skipped.
/// - `cluster`: the cluster the accounts were read from, as in `FfiCardTerms.cluster`.
///
/// Anybody can create an account that repeats everything public about a Card but the root of its keys, and could then spend what
/// is loaded onto it. Only an account with exactly the configuration this seed derives is returned, and its address is computed
/// here. A foreign Card costs one hash, an own one about 0.1 s.
#[uniffi::export]
pub fn audren_find_spending_cards(
    master_seed: Vec<u8>,
    program_id: String,
    cluster: String,
    card_accounts: Vec<Vec<u8>>,
) -> Result<Vec<FfiFoundCard>, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let wallet = wallet_from(&master_seed, "master_seed")?;
    let program_id = parse_addr(&program_id, "program_id")?;
    let cluster_id = cluster_id(&cluster)?;
    let mut open = Vec::with_capacity(card_accounts.len());
    for data in &card_accounts {
        if let ParsedCardState::Active(account) = ParsedCardState::parse(data).map_err(err_malformed)? {
            open.push(*account);
        }
    }
    let cards = wallet.find_spending_cards(program_id.as_array(), &cluster_id, &open);
    Ok(cards
        .iter()
        .filter_map(|card| {
            let copies = open.iter().filter(|a| a.config_hash == *card.config_hash());
            let account = copies.max_by_key(|a| a.next_tap)?;
            Some(FfiFoundCard {
                card: card_to_ffi(card, &cluster),
                account_next_tap: account.next_tap,
                account_remaining_taps: CARD_MAX_TAPS.saturating_sub(account.next_tap),
                decimals: account.decimals,
                token_program_bytes: account.tok_prog_key.to_vec(),
                reclaim_after_slot: account.reclaim_after_slot,
            })
        })
        .collect())
}

/// Whether the payment or swap signed with `leaf_idx` landed.
///
/// `account_next_tap` is `FfiFoundCard.account_next_tap`, read after the signature was sent; `nil`/`null` when
/// `audren_find_spending_cards` does not return the Card any more.
///
/// Pay again only after `NotLanded`, and only when the `expiry_slot` of the first payment has passed, or with the stored bytes of
/// the first payment. `Unknown` is not a failed payment.
#[uniffi::export]
pub fn audren_card_tap_status(account_next_tap: Option<u16>, leaf_idx: u16) -> FfiCardTapStatus {
    match CardTapStatus::of(account_next_tap, leaf_idx) {
        CardTapStatus::NotLanded => FfiCardTapStatus::NotLanded,
        CardTapStatus::Landed => FfiCardTapStatus::Landed,
        CardTapStatus::Unknown => FfiCardTapStatus::Unknown,
    }
}

fn card_sign_error(err: CardSignError<()>) -> AudrenFfiError {
    match err {
        CardSignError::Refused(why) => err_in(format!("{why}. Nothing was signed")),
        // Nothing is saved here: `persisted_next_tap` is the counter of the host.
        CardSignError::LeafUsed | CardSignError::NotSaved(()) => {
            err_state("leaf_idx is below persisted_next_tap or the Card's 1,024 taps are used up. Nothing was signed")
        }
    }
}

/// A `CardTap` with every address parsed.
struct ParsedTap {
    recipient: [u8; 32],
    relayer: [u8; 32],
}

impl ParsedTap {
    fn from_ffi(t: &FfiCardTap) -> Result<Self, AudrenFfiError> {
        Ok(Self {
            recipient: *parse_addr(&t.recipient, "tap.recipient")?.as_array(),
            relayer: addr_or_zero(t.relayer.as_deref(), "tap.relayer")?,
        })
    }

    fn as_core<'a>(&'a self, t: &FfiCardTap) -> CardTap<'a> {
        CardTap {
            leaf_idx: t.leaf_idx,
            expiry_slot: t.expiry_slot,
            recipient: &self.recipient,
            relayer: &self.relayer,
            amount: t.amount,
            fee: t.fee,
            flags: t.flags,
        }
    }
}

/// A `CardSwap` with every address and hash parsed.
struct ParsedSwap {
    dst_ata: [u8; 32],
    router_prog: [u8; 32],
    bound_payer: [u8; 32],
    router_ix_hash: [u8; 32],
    router_accs_hash: [u8; 32],
}

impl ParsedSwap {
    fn from_ffi(s: &FfiCardSwap) -> Result<Self, AudrenFfiError> {
        Ok(Self {
            dst_ata: *parse_addr(&s.dst_ata, "swap.dst_ata")?.as_array(),
            router_prog: *parse_addr(&s.router_prog, "swap.router_prog")?.as_array(),
            bound_payer: addr_or_zero(s.bound_payer.as_deref(), "swap.bound_payer")?,
            router_ix_hash: to_arr::<32>(&s.router_ix_hash, "swap.router_ix_hash")?,
            router_accs_hash: to_arr::<32>(&s.router_accs_hash, "swap.router_accs_hash")?,
        })
    }

    fn as_core<'a>(&'a self, s: &FfiCardSwap) -> CardSwap<'a> {
        CardSwap {
            leaf_idx: s.leaf_idx,
            expiry_slot: s.expiry_slot,
            dst_ata: &self.dst_ata,
            router_prog: &self.router_prog,
            bound_payer: &self.bound_payer,
            max_in: s.max_in,
            min_out: s.min_out,
            flags: s.flags,
            router_ix_hash: &self.router_ix_hash,
            router_accs_hash: &self.router_accs_hash,
        }
    }
}

/// Sign a payment from a Card (`0x0F CardPay`, `896 B`).
///
/// **Each `leaf_idx` may sign exactly one payment or swap.** Two signatures over *different* messages with one leaf let
/// anyone who sees both (a relayer or RPC endpoint that withheld them) forge a third and empty the Card.
///
/// - `persisted_next_tap`: the wallet's own durably stored tap counter for this Card (`0` for a new one). A `leaf_idx` below
///   it is refused. Never lower it from chain data: an RPC endpoint can report a stale counter.
/// - Before releasing the signature (broadcast, relayer, QR), durably store `leaf_idx + 1` as the new `persisted_next_tap`,
///   and the signature with it. To send the *same* payment again, send the stored bytes; never call again with a lower
///   `persisted_next_tap`.
/// - Any change to recipient, relayer, amount, fee, flags or expiry is a different payment and must use a higher `leaf_idx`.
///   The earlier signature stays valid on chain until its `expiry_slot` passes or a higher leaf lands.
/// - A payment the program would refuse whatever happens (see `FfiCardTap`) is `InvalidInput`, and its leaf stays unused.
///
/// The same payment always gets the same bytes. That is a second line of defence, not a substitute for the counter: a host
/// that calls twice with identical arguments before its counter advanced gets no second signature with the same leaf.
#[uniffi::export]
pub fn audren_card_sign_tap(
    master_seed: Vec<u8>,
    card_number: u64,
    terms: FfiCardTerms,
    persisted_next_tap: u16,
    tap: FfiCardTap,
) -> Result<Vec<u8>, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let parsed = ParsedTap::from_ffi(&tap)?;
    let mut card = own_card(&master_seed, card_number, &terms, persisted_next_tap)?;
    let proof = card.sign_tap(&parsed.as_core(&tap), |_| Ok(())).map_err(card_sign_error)?;
    Ok(proof.to_vec())
}

/// `true` when `proof_896` is the signature of the Card with these public values (from its account) over `tap`, and `tap` is a
/// payment the program can accept (see `FfiCardTap`). It says nothing about the money on the Card or its counter.
#[uniffi::export]
pub fn audren_card_verify_tap(
    card_id: Vec<u8>,
    config_hash: Vec<u8>,
    wots_root: Vec<u8>,
    tap: FfiCardTap,
    proof_896: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    let parsed = ParsedTap::from_ffi(&tap)?;
    let message = parsed.as_core(&tap);
    let signed = verify_card_sig(
        HostSha256,
        &to_arr::<32>(&card_id, "card_id")?,
        &to_arr::<32>(&config_hash, "config_hash")?,
        &to_arr::<32>(&wots_root, "wots_root")?,
        &message,
        &to_arr::<CARD_PROOF_LEN>(&proof_896, "proof_896")?,
    )
    .is_ok();
    Ok(signed && check_card_tap(&message).is_ok())
}

/// Sign a swap from a Card (`0x12 CardSwap`, `896 B`). Everything said on `audren_card_sign_tap` applies: swaps and taps use
/// up the same leaves and share one `persisted_next_tap`.
#[uniffi::export]
pub fn audren_card_sign_swap(
    master_seed: Vec<u8>,
    card_number: u64,
    terms: FfiCardTerms,
    persisted_next_tap: u16,
    swap: FfiCardSwap,
) -> Result<Vec<u8>, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let parsed = ParsedSwap::from_ffi(&swap)?;
    let mut card = own_card(&master_seed, card_number, &terms, persisted_next_tap)?;
    let proof = card.sign_swap(&parsed.as_core(&swap), |_| Ok(())).map_err(card_sign_error)?;
    Ok(proof.to_vec())
}

/// `true` when `proof_896` is the signature of the Card with these public values (from its account) over `swap`, and `swap` is one
/// the program can accept (see `FfiCardSwap`).
#[uniffi::export]
pub fn audren_card_verify_swap(
    card_id: Vec<u8>,
    config_hash: Vec<u8>,
    wots_root: Vec<u8>,
    swap: FfiCardSwap,
    proof_896: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    let parsed = ParsedSwap::from_ffi(&swap)?;
    let message = parsed.as_core(&swap);
    let signed = verify_card_swap_sig(
        HostSha256,
        &to_arr::<32>(&card_id, "card_id")?,
        &to_arr::<32>(&config_hash, "config_hash")?,
        &to_arr::<32>(&wots_root, "wots_root")?,
        &message,
        &to_arr::<CARD_PROOF_LEN>(&proof_896, "proof_896")?,
    )
    .is_ok();
    // The program that owns the Card is not among the arguments. Its own address as router was refused when signing.
    Ok(signed && check_card_swap(&[0; 32], &message).is_ok())
}

/// What a Card swap needs to pay its output into the pool instead of a token account: sign it with flag `4` and `dst_ata`, and
/// put `tail_100` at the end of the instruction.
///
/// The output becomes a private note of this wallet for the amount that arrives. `audren_gma_recover_wallet` finds it again from
/// the seed.
///
/// - `dst_asset`: the token that is bought. It has a vault in the pool of `epoch`.
/// - `rec_bundle_146`: of a **new** `audren_derive_defi_ephemeral`. Never use the same one for two swaps.
/// - `n_router`: how many accounts the route has, `1..=64`.
#[uniffi::export]
pub fn audren_card_reshield(
    program_id: String,
    epoch: u32,
    dst_asset: FfiAsset,
    rec_bundle_146: Vec<u8>,
    n_router: u8,
) -> Result<FfiCardReshield, AudrenFfiError> {
    let program_id = parse_addr(&program_id, "program_id")?;
    let asset = possible_asset(&dst_asset)?;
    let rec = to_arr::<DEFI_REC_LEN>(&rec_bundle_146, "rec_bundle_146")?;
    let owner_pk = to_digest(&rec[0..32], "rec_bundle_146 owner key")?;
    let rho = to_digest(&rec[32..64], "rec_bundle_146 rho")?;
    let defi_nonce = to_arr::<12>(&rec[96..108], "rec_bundle_146 nonce")?;
    let view_tag = to_arr::<VIEW_TAG_LEN>(&rec[108..111], "rec_bundle_146 view tag")?;
    let mask = to_arr::<16>(&rec[114..130], "rec_bundle_146 mask")?;
    let tail = card_reshield_tail(&asset, n_router, epoch, &owner_pk, &rho, &defi_nonce, &view_tag, &mask).map_err(err_in)?;
    let vault_ata = pda::vault_ata_pda(&program_id, epoch, asset.id()).0;
    let dst = compute_card_swap_reshield_dst(
        HostSha256,
        vault_ata.as_array(),
        epoch,
        &digest_to_bytes(&owner_pk),
        &digest_to_bytes(&rho),
        &defi_nonce,
        &view_tag,
        &mask,
    );
    Ok(FfiCardReshield {
        dst_ata: Address::new_from_array(dst).to_string(),
        vault_ata: vault_ata.to_string(),
        tail_100: tail.to_vec(),
    })
}

/// Sign the reclaim of a Card from the seed alone (`0x11 CardReclaim`, mode 0, `576 B`), for example after a lost phone. It
/// closes the Card and sends its money to `terms.reclaim_dest`.
///
/// For a Card found on chain pass `card_number` and `terms` of `FfiFoundCard.card`. The same Card always gets the same bytes.
#[uniffi::export]
pub fn audren_card_sign_reclaim(
    master_seed: Vec<u8>,
    card_number: u64,
    terms: FfiCardTerms,
) -> Result<Vec<u8>, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    Ok(own_card(&master_seed, card_number, &terms, 0)?.sign_reclaim().to_vec())
}

/// `true` when `sig_576` closes the Card with these public values (from its account) to `reclaim_dest`.
#[uniffi::export]
pub fn audren_card_verify_reclaim(
    card_id: Vec<u8>,
    config_hash: Vec<u8>,
    recovery_root: Vec<u8>,
    reclaim_dest: String,
    sig_576: Vec<u8>,
) -> Result<bool, AudrenFfiError> {
    Ok(verify_card_reclaim_sig(
        HostSha256,
        &to_arr::<32>(&card_id, "card_id")?,
        &to_arr::<32>(&config_hash, "config_hash")?,
        &to_arr::<32>(&recovery_root, "recovery_root")?,
        parse_addr(&reclaim_dest, "reclaim_dest")?.as_array(),
        &to_arr::<CARD_RECLAIM_SIG_LEN>(&sig_576, "sig_576")?,
    )
    .is_ok())
}

// =============================================================================
// Reading the ledger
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
        imt_shard_count: IMT_SHARDS as u32,
    })
}

/// Recover a wallet's notes from one authenticated snapshot of the pool.
///
/// What is checked before any note is returned:
/// - the `LeafPage`s reproduce the `MaspPool` forest roots bit-for-bit;
/// - the `NullifierPage`s reproduce the tree root, the counters and the log of the last spends of
///   every `ImtShard` that holds a nullifier, so substituting nullifiers in the pages, or hiding a
///   shard account, cannot make a spent note look unspent (the `ImtShard` accounts themselves are
///   trust anchors, see `FfiLedgerAccounts`);
/// - memo and mail pages are complete up to the active page, consistent with the pool, and
///   reproduce the record counts and rolling SHA-256 heads in `PoolConfig`;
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
/// payment. No rotation above 1,024 is searched, unless this number is larger: then it is the last one. Channels that a
/// payment came on so late are counted in `channels_at_rotation_limit`. Anyone who knows the wallet's address can open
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

/// One payment this wallet made by first contact or on the channel it opened.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiOutgoingPayment {
    pub global_pos: u32,
    /// `inv_ref` is the reference this payment carries.
    pub note: FfiDecryptedNote,
}

/// A Contact Channel this wallet opened to a recipient, with what was paid on it.
#[derive(Clone, uniffi::Record)]
#[uniffi::export(Debug, Display)]
pub struct FfiOutgoingChannel {
    /// `FfiFirstContact.salt_11` of the payment that opened the channel.
    pub salt_11: Vec<u8>,
    pub first_payment: FfiOutgoingPayment,
    /// Later payments on the channel, by position. Sender and recipient hold the same key, so an entry here does not prove who
    /// paid: the recipient can add some.
    pub repeat_payments: Vec<FfiOutgoingPayment>,
}

impl fmt::Debug for FfiOutgoingChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiOutgoingChannel")
            .field("salt_11", &"<REDACTED>")
            .field("first_payment", &self.first_payment)
            .field("repeat_payments", &self.repeat_payments)
            .finish()
    }
}

/// What this wallet paid to one recipient.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiOutgoingPayments {
    /// Newest first. Empty: this seed and these salts show no payment to the recipient.
    pub channels: Vec<FfiOutgoingChannel>,
    /// `false`: the trial budget ran out, so `repeat_payments` may be incomplete. Call again with a larger
    /// `max_channel_trials`.
    pub complete: bool,
}

/// Finds what this wallet paid to one recipient, from its seed and the ledger alone: each payment made with
/// `audren_send_first_contact`, and the later ones on the channel it opened.
///
/// - `recipient`: the keys that were paid, from `audren_recipient_keys`.
/// - `backup_salts`: `FfiFirstContact.salt_11` of payments without change, from the wallet's backup. The salts of all others
///   are in the wallet's own change notes, if the payment was made as `salt_11` says.
/// - `ledger`, `max_channel_rotations`, `max_channel_trials`: as in `audren_gma_recover_wallet`.
#[uniffi::export(default(backup_salts = [], max_channel_trials = None))]
#[allow(clippy::too_many_arguments)]
pub fn audren_recover_outgoing_payments(
    master_seed: Vec<u8>,
    program_id: String,
    cluster: String,
    recipient: FfiReceivingKeys,
    ledger: FfiLedgerAccounts,
    max_channel_rotations: u32,
    backup_salts: Vec<Vec<u8>>,
    max_channel_trials: Option<u64>,
) -> Result<FfiOutgoingPayments, AudrenFfiError> {
    wipe_on_drop!(master_seed, backup_salts);
    let wallet = wallet_from(&master_seed, "master_seed")?;
    let program_id = parse_addr(&program_id, "program_id")?;
    let salts = backup_salts.iter().map(|s| to_arr::<INV_REF_LEN>(s, "backup_salts")).collect::<Result<Vec<_>, _>>()?;
    let scope = KeyScope { program_id: program_id.as_array(), cluster: &cluster, epoch: ledger.epoch };
    let v = verify_ledger_for_program(&ledger, program_id.as_array())?;
    let limits = ChannelScanLimits {
        max_rotations: max_channel_rotations,
        max_trials: max_channel_trials.unwrap_or(DEFAULT_MAX_CHANNEL_TRIALS),
    };
    let Some(mut newest) = wallet
        .recover_outgoing_contact_channel(&scope, &receiving_keys(&recipient)?, &salts, &v.ledger, limits)
        .map_err(err_in)?
    else {
        return Ok(FfiOutgoingPayments { channels: Vec::new(), complete: true });
    };
    let earlier = std::mem::take(&mut newest.earlier_channels);
    let complete = newest.complete && earlier.iter().all(|channel| channel.complete);
    Ok(FfiOutgoingPayments { channels: std::iter::once(newest).chain(earlier).map(outgoing_channel).collect(), complete })
}

fn outgoing_channel(channel: RecoveredOutgoingContactChannel) -> FfiOutgoingChannel {
    let payment = |global_pos, note: &DecryptedNote| FfiOutgoingPayment { global_pos, note: decrypted_note(note) };
    FfiOutgoingChannel {
        salt_11: channel.salt.to_vec(),
        first_payment: payment(channel.first_contact_global_pos, &channel.first_contact_note),
        repeat_payments: channel.repeat_payments.iter().map(|p| payment(p.global_pos, &p.note)).collect(),
    }
}

// =============================================================================
// SmallWood+GKR Spend Prover / Verifier
// =============================================================================

/// Both parts of an output note, or neither. A note with zeros in place of one part would be on chain, but nobody could find or
/// spend it.
fn output_note(
    name: &str,
    owner_pk: Option<&[u8]>,
    rho: Option<&[u8]>,
    amount: u64,
) -> Result<Option<(Digest, Digest)>, AudrenFfiError> {
    match (owner_pk, rho) {
        (Some(owner_pk), Some(rho)) => {
            Ok(Some((to_digest(owner_pk, &format!("{name}_owner_pk"))?, secret_digest(rho, &format!("{name}_rho"))?)))
        }
        (None, None) if amount == 0 => Ok(None),
        _ => Err(err_in(format!("{name}_owner_pk, {name}_rho and {name}_amount describe one note: give all of them or none"))),
    }
}

/// Prove a 1-input shielded spend.
///
/// - `chg_owner_pk`, `chg_rho`, `chg_amount`: the change note. Give all three, or `nil`/`null` and `0` for a spend without
///   change; one without the others is `InvalidInput`. `bob_…` is the recipient's note, with the same rule. Take `rho` from
///   what seals the memo of the note (`audren_self_backup_seal`, `audren_send_first_contact`,
///   `audren_seal_bearer_funding_memo`), or nobody finds the note.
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
    let chg = output_note("chg", chg_owner_pk.as_deref(), chg_rho.as_deref(), chg_amount)?;
    let bob = output_note("bob", bob_owner_pk.as_deref(), bob_rho.as_deref(), bob_amount)?;
    const NO_NOTE: (Digest, Digest) = ([Kb::ZERO; 8], [Kb::ZERO; 8]);
    let wit = AudrenSpendWitness {
        suite_id,
        domain_ctx,
        forest_roots: forest.forest_roots(),
        forest_base_pos: forest.forest_base_pos(),
        in1,
        in2: None,
        chg_owner_pk: chg.unwrap_or(NO_NOTE).0,
        chg_rho: chg.unwrap_or(NO_NOTE).1,
        chg_amount,
        has_chg: chg.is_some(),
        bob_owner_pk: bob.unwrap_or(NO_NOTE).0,
        bob_rho: bob.unwrap_or(NO_NOTE).1,
        bob_amount,
        has_bob: bob.is_some(),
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
// Mode 1: payment receipts and disclosure bundles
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
    pub asset: FfiAsset,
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
pub struct FfiAssetTotal {
    pub asset: FfiAsset,
    pub total_atomic: String,
}

/// Outcome of `audren_check_selective_disclosure_bundle_preimages`. `consistent == true` means
/// the bundle is well-formed and self-consistent; it says nothing about the chain and must not
/// be shown as a verified payment.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiSelectiveDisclosureCheck {
    pub consistent: bool,
    /// Per-token sums of the amounts the presenter *claims* (unverified).
    pub claimed_totals_by_asset: Vec<FfiAssetTotal>,
    pub reason: Option<String>,
    pub failed_index: Option<u32>,
}

/// Outcome of `audren_verify_selective_disclosure_bundle`. `ok == true` means every receipt
/// matches the leaf at its position in a forest authenticated against `MaspPool`.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiSelectiveDisclosureVerification {
    pub ok: bool,
    pub verified_count: u32,
    pub totals_by_asset: Vec<FfiAssetTotal>,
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
        asset: asset_from_ffi(&r.asset)?,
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

/// Which token `asset_id` is, according to the pool's vault for it in `epoch`; `nil`/`null` when the vault does not say.
///
/// Notes, receipts and proofs name a token only by its 62-bit `asset_id`, and someone can make a worthless mint with the id of
/// a well-known one and register it first in an epoch. Call this once per id and epoch, and show an amount under a token's
/// name only when `mint_bytes` of the result is that token's mint. On `nil`/`null` show the token as unknown. `decimals` is
/// part of the id, so an RPC endpoint cannot make up another number. The verifiers of receipts, bundles and threshold proofs
/// make this check themselves and need the same account.
///
/// `asset_vault_data` is the raw data of the program-owned account at `audren_pda_asset_vault(program_id, epoch, asset_id)`,
/// or empty when there is no such account.
#[uniffi::export]
pub fn audren_asset_of_vault(
    asset_vault_data: Vec<u8>,
    epoch: u32,
    asset_id: Vec<u8>,
) -> Result<Option<FfiAsset>, AudrenFfiError> {
    let asset_id = to_asset_id(&asset_id, "asset_id")?;
    Ok(asset_named_by_vaults(&vaults_from_ffi([&asset_vault_data])?, epoch, asset_id).map(|asset| asset_to_ffi(&asset)))
}

fn sorted_totals(totals: HashMap<AssetRef, u128>) -> Vec<FfiAssetTotal> {
    let mut totals: Vec<(AssetRef, u128)> = totals.into_iter().collect();
    totals.sort_by_key(|(asset, _)| *asset);
    totals
        .iter()
        .map(|(asset, total)| FfiAssetTotal { asset: asset_to_ffi(asset), total_atomic: total.to_string() })
        .collect()
}

/// `true` when the receipt's `(owner_pk, rho, amount, asset)` hashes to its own `commitment`.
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
/// `asset_vault_data`: the vault of `receipt.asset` in `receipt.epoch`, described on
/// `audren_asset_of_vault`. The leaf names the token only by a 62-bit id, so without the vault
/// (empty data), or when it holds another token, the result is `false`.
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
            claimed_totals_by_asset: sorted_totals(totals),
            reason: None,
            failed_index: None,
        },
        Err(f) => FfiSelectiveDisclosureCheck {
            consistent: false,
            claimed_totals_by_asset: Vec::new(),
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
///   `audren_asset_of_vault` for the address). A receipt whose token has no matching vault fails the
///   bundle.
/// - `epoch`: the epoch those addresses were derived for (default `0`). A pool that reports
///   another epoch is `MalformedAccount`; receipts of another epoch do not verify.
/// - `floors`: the `floors` a previous verification (or wallet recovery) returned for this
///   epoch; an older pool is rejected (`StaleSnapshot`). `nil`/`null` = no bound.
///
/// `ok == true` means every receipt's opening equals the authenticated leaf at its
/// `(epoch, global_pos)`, no note is counted twice, and `totals_by_asset` are the exact verified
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
        totals_by_asset: sorted_totals(res.totals_by_asset),
        reason: res.reason,
        failed_index: res.failed_index.map(|i| i as u32),
        floors: floors_to_ffi(floors.advanced_to(&pool)),
    })
}

// =============================================================================
// Mode 3: Proof Permissions
// =============================================================================

fn snapshot_from_ffi(s: &FfiPermissionSnapshot) -> Result<PermissionSnapshot, AudrenFfiError> {
    let mut imt_shards = Vec::with_capacity(s.imt_shards.len());
    for sh in &s.imt_shards {
        imt_shards.push(ImtShardSnapshot {
            shard_id: sh.shard_id,
            next_idx: sh.next_idx,
            root: to_arr::<32>(&sh.root, "snapshot.imt_shards.root")?,
            pending: sh
                .pending
                .iter()
                .map(|nf| to_arr::<32>(nf, "snapshot.imt_shards.pending"))
                .collect::<Result<_, _>>()?,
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
            .map(|sh| FfiImtShardSnap {
                shard_id: sh.shard_id,
                next_idx: sh.next_idx,
                root: sh.root.to_vec(),
                pending: sh.pending.iter().map(|nf| nf.to_vec()).collect(),
            })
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
        asset: asset_from_ffi(&g.asset)?,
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
/// unspent note (`in1_amount >= grant.min_amount` of `grant.asset`).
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
/// A note can be proved only once the `ImtShard` its nullifier falls in (`nullifier[0] & 63`) has an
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
    let asset_id = possible_asset(&grant.asset)?.id();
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
    let shard = imt_shard_of(&nf1);
    if !v.ledger.imt_shards.contains_key(&shard) {
        return Err(err_state(format!(
            "the note's nullifier falls in ImtShard {shard} which has no on-chain account yet, so no relying party can verify it is unspent; prove over another note"
        )));
    }
    let snapshot = PermissionSnapshot {
        slot: snapshot_slot,
        epoch: v.ledger.epoch,
        forest_seq: v.ledger.pool.next_seq,
        forest_hash: v.ledger.forest_snapshot_hash(),
        imt_shards: imt_snapshot_for(&v.imt, &[nf1]),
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
        asset: g.asset,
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
        possible_asset(&e.asset)?,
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
/// - `asset_vault_data`: the vault of `expectations.asset`, described on `audren_asset_of_vault`.
///   The proof names its token only by a 62-bit id, so without the vault (empty data), or when it
///   holds another token, the presentation is `MintMismatch`.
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
/// the snapshot, the zero-knowledge proof itself, and that the proved note's nullifier is neither in
/// the shard's tree nor waiting to go into it.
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
        shards.push(p.snapshot());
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
// Router accounts of a swap (`0x05`, `0x0D`/`0x0E`, `0x12`)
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
/// occurrences. A hash taken over the flags as an aggregator listed them does not match on chain,
/// and the transaction is refused: `0x0E` with `7125`, `0x12` as a wrong signature (`8601`), and `0x05`
/// as a wrong proof.
///
/// - `router_ix_data`: the routed instruction's data.
/// - `router_accounts`: its accounts, in order, with the flags the route gave.
/// - `outer_writable`: every account the transaction marks writable outside the router list:
///   the fee payer, the Audren instruction's own writable accounts (for `0x12`: the card PDA,
///   the card token account, the destination token account, and the source mint when the swap closes
///   a Token-2022 Card or passes it writable for another reason)
///   and the writable accounts of any other instruction in the same transaction.
/// - `authority`: the CPI authority, hashed read-only in every occurrence: the card PDA
///   (`FfiCard.card_pda`) for `0x12`, the escrow authority (`audren_pda_escrow_auth`) for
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
///
/// What the program would refuse is `InvalidInput`: a public amount without `recipient` or `asset_vault`, a fee without
/// `fee_dest` or `asset_vault`, two memos for one recipient, and `flags` that say something else than the parts that are given.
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
    .map_err(err_in)?
    .to_vec())
}

// =============================================================================
// Claim links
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

/// Create the wallet's `link_index`-th outbound claim link, scoped to `(program_id, cluster, epoch)`. The cluster name goes
/// into the key, see `audren_canonical_cluster_name`.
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
    asset: FfiAsset,
) -> Result<FfiSenderBearerLink, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let wallet = wallet_from(&master_seed, "master_seed")?;
    let pid = parse_addr(&program_id, "program_id")?;
    let scope = KeyScope { program_id: pid.as_array(), cluster: &cluster, epoch };
    let (link, bearer_seed, owner_pk, rho) =
        wallet.create_sender_bearer_link(&scope, link_index, &possible_asset(&asset)?).map_err(err_in)?;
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
    /// One past the highest funded link index found. A stale RPC endpoint can hide the latest links,
    /// so persist the highest index you have used and never create a link below
    /// `max(next_unused_index, persisted)`.
    /// A link that was funded without `audren_seal_bearer_funding_memo` is not found, and its index
    /// still looks unused.
    pub next_unused_index: u64,
}

/// Rediscover the wallet's outbound claim links (`link_index = start_index..`) from one
/// authenticated snapshot (`ledger`, same contract as `audren_gma_recover_wallet`). Claimed /
/// claimable status is decided against the spent set authenticated by the `ImtShard` roots.
///
/// The scan ends after `gap_limit` unused indexes in a row (at least 1), and for no other reason. Links before `start_index` are
/// not listed.
#[uniffi::export(default(start_index = 0, gap_limit = 100))]
pub fn audren_scan_sender_bearer_links(
    master_seed: Vec<u8>,
    program_id: String,
    cluster: String,
    ledger: FfiLedgerAccounts,
    start_index: u64,
    gap_limit: u64,
) -> Result<FfiSenderBearerScanResult, AudrenFfiError> {
    wipe_on_drop!(master_seed);
    let wallet = wallet_from(&master_seed, "master_seed")?;
    let pid = parse_addr(&program_id, "program_id")?;
    let scope = KeyScope { program_id: pid.as_array(), cluster: &cluster, epoch: ledger.epoch };
    let v = verify_ledger_for_program(&ledger, pid.as_array())?;
    let res = wallet
        .scan_sender_bearer_links(&v.ledger, &scope, &v.spent, start_index, gap_limit)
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
    })
}

// =============================================================================
// Swap tickets (`AUDRTKT2`)
// =============================================================================

/// Parsed `DefiTicket` account: a swap that was opened (`0x0D`) and not settled yet (`0x0E`).
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiDefiTicket {
    pub epoch: u32,
    /// Nullifier of the note that funded the escrow; seeds the ticket and escrow PDAs.
    pub nf1: Vec<u8>,
    pub refund_leftover: bool,
    pub n_router: u8,
    pub swap_in_amount: u64,
    pub min_out: u64,
    /// After this slot the swap can only be refunded.
    pub expiry_slot: u64,
    pub funded_delta: u64,
    pub src_vault: String,
    pub dst_vault: String,
    pub escrow_src_ata: String,
    pub escrow_dst_ata: String,
    pub router_prog: String,
    pub router_ix_hash: Vec<u8>,
    pub router_accs_hash: Vec<u8>,
    /// Which swap of the wallet this is. `audren_derive_defi_ephemeral(master_seed, defi_nonce)` gives its keys back, with the
    /// `cancel_key` that refunds it at once.
    pub defi_nonce: Vec<u8>,
    /// Part of the escrow's address.
    pub escrow_salt: Vec<u8>,
    /// Whoever knows its preimage may cancel the swap. For an own ticket it equals the `cancel_hash` of the derived keys.
    pub cancel_hash: Vec<u8>,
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
        defi_nonce: t.defi_nonce.to_vec(),
        escrow_salt: t.escrow_salt.to_vec(),
        cancel_hash: t.cancel_hash.to_vec(),
    }
}

/// Parse the raw data of a program-owned `DefiTicket` account (exact size + `AUDRTKT2` magic).
/// Anything else is `MalformedAccount`, including an address that merely holds lamports.
#[uniffi::export]
pub fn audren_parse_defi_ticket(ticket_account_data: Vec<u8>) -> Result<FfiDefiTicket, AudrenFfiError> {
    Ok(ticket_to_ffi(&ParsedDefiTicket::parse(&ticket_account_data).map_err(err_malformed)?))
}

/// Find the wallet's own open or expired swap tickets without telling the RPC endpoint
/// which notes the wallet owns.
///
/// - `ticket_accounts`: the raw data of **every** `DefiTicket` account of the program, fetched
///   with one `getProgramAccounts(program_id)` call filtered by `dataSize`
///   (`audren_protocol_constants().defi_ticket_size`) and
///   `memcmp(offset 0, "AUDRTKT2")`. The filter is the same for every wallet. Never look tickets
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
            escrow_auth_pda: pda::escrow_auth_pda(&pid, epoch, &t.nf1, &t.escrow_salt).0.to_string(),
        })
        .collect())
}

// =============================================================================
// View keys for one payment (`audtx1…`)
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
    pub asset: FfiAsset,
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

/// Encode the receipt of one payment as a **Scoped Single-TX View Key** (`audtx1…`). It shows this one payment and holds no
/// key that could show or spend anything else.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn audren_encode_tx_view_key(
    cluster: String,
    program_id: String,
    epoch: u32,
    global_pos: u32,
    amount: u64,
    asset: FfiAsset,
    owner_pk: Vec<u8>,
    rho: Vec<u8>,
    inv_ref: Option<Vec<u8>>,
    tx_signature: Option<Vec<u8>>,
) -> Result<String, AudrenFfiError> {
    wipe_on_drop!(rho);
    let pid = parse_addr(&program_id, "program_id")?;
    let asset = possible_asset(&asset)?;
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
    let receipt = PaymentReceipt::build_with_ref(epoch, global_pos, &pk_d, &rho_d, amount, asset, inv);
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
        asset: asset_to_ffi(&dec.receipt.asset),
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
/// `asset_vault_data`: the vault of the decoded `asset`, as on `audren_verify_payment_receipt`.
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
    let expected_cluster = pda::canonical_cluster_name(expected_cluster.as_deref().unwrap_or("mainnet-beta"));
    if !TX_VIEW_CLUSTERS.contains(&expected_cluster) {
        return Err(err_in("expected_cluster must be mainnet-beta, devnet or localnet"));
    }
    let Some(dec) = PaymentReceipt::decode_tx_view_key(&encoded) else {
        return Ok(false);
    };
    if dec.program_id != expected_pid || dec.cluster != expected_cluster {
        return Ok(false);
    }
    Ok(dec.receipt.verify_against_leaf_page(&leaf_page_data, &vaults_from_ffi([&asset_vault_data])?))
}

redacted_display!(
    FfiOutgoingChannel,
    FfiWalletKeys,
    FfiBearerLink,
    FfiFirstContact,
    FfiSelfBackupResult,
    FfiDecryptedNote,
    FfiDefiEphemeralResult,
    FfiRecoveredNote,
    FfiPaymentReceiptInput,
    FfiSenderBearerLink,
    FfiDiscoveredBearerLink,
    FfiTxViewKey,
);
