//! Canonical Solana Instruction Builders (`0x01..=0x17`), Fiat–Shamir `domain_ctx` Helpers,
//! and Adaptive `4 kB / 8 kB / 12 kB` Proof Upload Chunk Planner.

use audren_core::{
    is_valid_mlkem768_pk, ASSET_NATIVE_SOL, CARD_FLAG_CLOSE_CARD, CARD_FLAG_RE_SHIELD, CARD_PROOF_LEN,
    CARD_RECLAIM_SIG_LEN, CARD_RESHIELD_TAIL_LEN, CARD_SWEEP_CLOSED_LEN, DEFI_REC_LEN, DEP_DEFI_DST_MEMO_LEN,
    DEP_FLAG_HAS_DEFI_DST, DEP_FLAG_HAS_SB55, DEP_FLAG_HAS_XWING, EXEC_EXT_HAS_VALID_UNTIL,
    EXEC_EXT_USE_CHECKPOINT,
    EXEC_FLAG_AUTO_CLOSE_PROOF, EXEC_FLAG_BOUND_RELAYER, EXEC_FLAG_HAS_CHG, EXEC_FLAG_HAS_SB55,
    EXEC_FLAG_MEMO_PAGE2, EXEC_FLAG_PRIVATE_OUT, EXEC_FLAG_PROOF_IN_ACC,
    EXEC_FLAG_REFUND_LEFTOVER, FINISH_FLAG_AUTO_CLOSE_PROOF, FINISH_FLAG_HAS_MEMO_PAGE2,
    DIR_REVOKED, KB_P, KEM_MODE_XWING, MAX_ROUTER_ACCOUNTS, MLKEM768_EK_LEN,
    SELF_BACKUP_LEN,
    SPEND_EXT_HAS_MEMO_PAGE2, SPEND_EXT_HAS_PUB_AMOUNT, SPEND_EXT_HAS_RELAYER_FEE,
    SPEND_EXT_HAS_TARGET_SEQ, SPEND_EXT_HAS_VALID_UNTIL, SPEND_EXT_USE_CHECKPOINT,
    SPEND_FLAG_AUTO_CLOSE_PROOF, SPEND_FLAG_BOUND_RELAYER, SPEND_FLAG_HAS_BOB,
    SPEND_FLAG_HAS_BOB_CH55, SPEND_FLAG_HAS_BOB_XWING, SPEND_FLAG_HAS_CHG, SPEND_FLAG_HAS_SB55,
    SPEND_FLAG_PROOF_IN_ACC, STEALTH_XWING_MAIL_LEN, SUITE_2IN_UNION, SYSTEM_PROGRAM_ID,
    TKT_FLAG_AUTO_CLOSE_PROOF, TKT_FLAG_BOUND_RELAYER, TKT_FLAG_HAS_CHG, TKT_FLAG_HAS_SB55,
    TKT_FLAG_PROOF_IN_ACC, TKT_FLAG_REFUND_LEFTOVER, TKT_FLAG_USE_CHECKPOINT, TOKEN_2022_PROGRAM_ID, VIEW_TAG_LEN,
};
use audren_prover::{
    digest_to_bytes, imt_shard_of, imt_witness_len_at, sha256_slices, AssetRef, AudrenPublicAddress, CardTerms, Digest,
    EphemeralDefiBundle, HostSha256, Kb, CARD_HINT_LEN, IMT_SHARDS,
};
use solana_address::Address;
pub use solana_instruction::{AccountMeta, Instruction};

use crate::directory::{key_id, verify_directory_signature};
use crate::pda;

/// What a builder says when it was not given all the accounts that the other arguments call for, or when a length does not
/// fit the field that holds it.
type Built<T> = Result<T, &'static str>;

fn len_u8(len: usize) -> Built<u8> {
    u8::try_from(len).map_err(|_| "more items than the instruction can count")
}

fn len_u16(len: usize) -> Built<u16> {
    u16::try_from(len).map_err(|_| "a variable-length field is longer than 65,535 bytes")
}

fn checked_asset_id(asset_kind: u8, asset: &AssetRef) -> Built<[Kb; 2]> {
    if !asset.is_possible() || (asset_kind == ASSET_NATIVE_SOL) != asset.is_native_sol() {
        return Err("no vault can hold this mint with these decimals, attempt and asset kind");
    }
    Ok(asset.id())
}

/// How many accounts a route may have.
fn router_len(router_accs: &[AccountMeta]) -> Built<u8> {
    if router_accs.is_empty() || router_accs.len() > MAX_ROUTER_ACCOUNTS {
        return Err("a route has 1 to 64 accounts");
    }
    len_u8(router_accs.len())
}

const NO_MINT: &str = "a token instruction needs the mint";
const NO_TOKEN_PROG: &str = "a token instruction needs the token program";
const NO_CARD_ATA: &str = "a token Card instruction needs the Card's token account";
const NO_USER_ATA: &str = "a token deposit needs the depositor's token account";
const NO_RECIPIENT: &str = "a public amount needs a recipient";
const NO_FEE_DEST: &str = "a fee needs a destination";
const NO_MEMO_PAGE: &str = "a memo needs a memo page";
const NO_CT_PAGE: &str = "a first-contact mail needs a ciphertext page";

/// Compute exact `0x10 AdminControl` timelock action hash: `SHA256("AUDR-TL|" || epoch_le || sub_payload)`.
pub fn compute_timelock_hash(epoch: u32, sub_payload: &[u8]) -> [u8; 32] {
    sha256_slices(&[b"AUDR-TL|", &epoch.to_le_bytes(), sub_payload])
}

/// Serialize `EphemeralDefiBundle` into the canonical `146 B` on-chain `DefiRecBundle`.
pub fn encode_defi_rec_bundle(b: &EphemeralDefiBundle) -> [u8; DEFI_REC_LEN] {
    let mut out = [0u8; DEFI_REC_LEN];
    out[0..32].copy_from_slice(&digest_to_bytes(&b.ephem_pk));
    out[32..64].copy_from_slice(&digest_to_bytes(&b.dst_rho));
    out[64..96].copy_from_slice(&digest_to_bytes(&b.refund_rho));
    out[96..108].copy_from_slice(&b.defi_nonce);
    out[108..111].copy_from_slice(&b.view_tag_dst);
    out[111..114].copy_from_slice(&b.view_tag_ref);
    out[114..130].copy_from_slice(&b.mask_dst);
    out[130..146].copy_from_slice(&b.mask_ref);
    out
}

/// Compute `SHA256("AUDR-DEFI-REC|" || bundle_fields)` matching `program/src/defi.rs` byte-for-byte.
pub fn hash_defi_rec_bundle(rec: &[u8; DEFI_REC_LEN]) -> [u8; 32] {
    sha256_slices(&[b"AUDR-DEFI-REC|", rec])
}

/// `"VUS|" || valid_until_slot` as the program appends it to a `domain_ctx` preimage; empty when the
/// user set no expiry.
fn expiry_suffix(valid_until_slot: Option<u64>) -> Vec<u8> {
    valid_until_slot.map_or(Vec::new(), |slot| [b"VUS|".as_slice(), &slot.to_le_bytes()].concat())
}

/// Compute `0x04 SpendMasp` & `0x13 StartResumableSpend` 32-byte Fiat–Shamir `domain_ctx`
/// matching `program/src/spend.rs` and `program/src/resumable.rs` byte-for-byte,
/// including optional user-set `valid_until_slot` (`SPEND_EXT_HAS_VALID_UNTIL = 0x20`).
#[allow(clippy::too_many_arguments)]
pub fn compute_spend_ctx(
    program_id: &Address,
    epoch: u32,
    suite_id: u8,
    flags: u8,
    target_seq: u32,
    pub_amount: u64,
    relayer_fee: u64,
    recip: Option<&Address>,
    fee_dest: Option<&Address>,
    asset_vault: Option<&Address>,
    sb44: Option<(&[u8; VIEW_TAG_LEN], &[u8; SELF_BACKUP_LEN])>,
    bob_ch44: Option<(&[u8; VIEW_TAG_LEN], &[u8; SELF_BACKUP_LEN])>,
    bob_xwing: Option<&[u8; STEALTH_XWING_MAIL_LEN]>,
    bound_relayer: Option<&Address>,
    valid_until_slot: Option<u64>,
) -> [u8; 32] {
    let zero32 = [0u8; 32];
    let pub_total = pub_amount.saturating_add(relayer_fee);
    let recip_k: &[u8] = if pub_amount > 0 { recip.map(|a| a.as_ref()).unwrap_or(&zero32) } else { &zero32 };
    let fee_k: &[u8] = if relayer_fee > 0 { fee_dest.map(|a| a.as_ref()).unwrap_or(&zero32) } else { &zero32 };
    let vault_k: &[u8] = if pub_total > 0 { asset_vault.map(|a| a.as_ref()).unwrap_or(&zero32) } else { &zero32 };
    let sb_hash = match sb44 {
        Some((vt, s)) => sha256_slices(&[vt, s]),
        None => zero32,
    };
    let bob_mail_hash = if let Some((vt, s)) = bob_ch44 {
        sha256_slices(&[b"CH|", vt, s])
    } else if let Some(mail) = bob_xwing {
        sha256_slices(&[b"XW|", mail])
    } else {
        zero32
    };
    let bound_k: &[u8] = bound_relayer.map(|a| a.as_ref()).unwrap_or(&zero32);
    let semantic_flags = flags & !(SPEND_FLAG_PROOF_IN_ACC | SPEND_FLAG_AUTO_CLOSE_PROOF);
    sha256_slices(&[
        b"AUDR-SPEND-CTX|",
        program_id.as_ref(),
        &epoch.to_le_bytes(),
        &[suite_id, semantic_flags],
        &target_seq.to_le_bytes(),
        &pub_amount.to_le_bytes(),
        &relayer_fee.to_le_bytes(),
        recip_k,
        fee_k,
        vault_k,
        &sb_hash,
        &bob_mail_hash,
        bound_k,
        &expiry_suffix(valid_until_slot),
    ])
}

/// Accounts Solana never lets a transaction write (its native programs and sysvars): marking one
/// writable has no effect, and a program sees it as read-only. Same list as the validator's reserved
/// account keys.
pub const RESERVED_ACCOUNT_KEYS: [Address; 31] = [
    solana_address::address!("AddressLookupTab1e1111111111111111111111111"),
    solana_address::address!("BPFLoader2111111111111111111111111111111111"),
    solana_address::address!("BPFLoader1111111111111111111111111111111111"),
    solana_address::address!("BPFLoaderUpgradeab1e11111111111111111111111"),
    solana_address::address!("ComputeBudget111111111111111111111111111111"),
    solana_address::address!("Config1111111111111111111111111111111111111"),
    solana_address::address!("Ed25519SigVerify111111111111111111111111111"),
    solana_address::address!("Feature111111111111111111111111111111111111"),
    solana_address::address!("LoaderV411111111111111111111111111111111111"),
    solana_address::address!("KeccakSecp256k11111111111111111111111111111"),
    solana_address::address!("Secp256r1SigVerify1111111111111111111111111"),
    solana_address::address!("StakeConfig11111111111111111111111111111111"),
    solana_address::address!("Stake11111111111111111111111111111111111111"),
    solana_address::address!("11111111111111111111111111111111"),
    solana_address::address!("Vote111111111111111111111111111111111111111"),
    solana_address::address!("ZkE1Gama1Proof11111111111111111111111111111"),
    solana_address::address!("ZkTokenProof1111111111111111111111111111111"),
    solana_address::address!("SysvarC1ock11111111111111111111111111111111"),
    solana_address::address!("SysvarEpochRewards1111111111111111111111111"),
    solana_address::address!("SysvarEpochSchedu1e111111111111111111111111"),
    solana_address::address!("SysvarFees111111111111111111111111111111111"),
    solana_address::address!("Sysvar1nstructions1111111111111111111111111"),
    solana_address::address!("SysvarLastRestartS1ot1111111111111111111111"),
    solana_address::address!("SysvarRecentB1ockHashes11111111111111111111"),
    solana_address::address!("SysvarRent111111111111111111111111111111111"),
    solana_address::address!("SysvarRewards111111111111111111111111111111"),
    solana_address::address!("SysvarS1otHashes111111111111111111111111111"),
    solana_address::address!("SysvarS1otHistory11111111111111111111111111"),
    solana_address::address!("SysvarStakeHistory1111111111111111111111111"),
    solana_address::address!("NativeLoader1111111111111111111111111111111"),
    solana_address::address!("Sysvar1111111111111111111111111111111111111"),
];

/// Give every router account the writable flag the program sees at run time. Call it BEFORE
/// hashing the accounts ([`hash_router_spec`], [`compute_defi_ctx`]) and pass the returned metas,
/// unchanged, to the builder that performs the CPI ([`ix_exec_via_escrow_masp`],
/// [`ix_settle_defi_escrow`], [`ix_card_swap`]).
///
/// Solana decides writability per account for the whole transaction: an account that is writable
/// in ANY position is writable in every position. An account a route lists more than once
/// (writable here, read-only there) is therefore writable in all its occurrences, and so is an
/// account the surrounding transaction marks writable. The program hashes the flags it sees, so a
/// hash taken over the flags as an aggregator listed them does not match on chain and the
/// settlement is refused (`7125`), for a two-step ticket after the ticket is already open.
/// Native programs and sysvars ([`RESERVED_ACCOUNT_KEYS`]) are read-only whatever the route says.
///
/// - `router_accs`: the route's accounts, in order.
/// - `outer_writable`: every account the transaction marks writable outside the router list: the
///   fee payer, the writable accounts of the Audren instruction itself (escrow token accounts,
///   vault token accounts, a mint passed as writable, leaf and memo pages) and of any other
///   instruction in the same transaction.
/// - `demote_authority`: the CPI authority, which is hashed and passed read-only in every
///   occurrence: the escrow authority PDA for `0x05` / `0x0E`, the card PDA for `0x12`.
///
/// `is_signer` is cleared on every account (the program signs for the authority). The function is
/// idempotent.
pub fn normalize_router_accounts_for_hash(
    router_accs: &[AccountMeta],
    outer_writable: &[Address],
    demote_authority: Option<&Address>,
) -> Vec<AccountMeta> {
    let writable_somewhere: Vec<&Address> = router_accs.iter().filter(|a| a.is_writable).map(|a| &a.pubkey).collect();
    router_accs
        .iter()
        .map(|a| AccountMeta {
            pubkey: a.pubkey,
            is_signer: false,
            is_writable: demote_authority != Some(&a.pubkey)
                && !RESERVED_ACCOUNT_KEYS.contains(&a.pubkey)
                && (writable_somewhere.contains(&&a.pubkey) || outer_writable.contains(&a.pubkey)),
        })
        .collect()
}

/// Concatenated keys and writable flags of a router account list, as the program hashes them: an
/// account that is writable in any position of the list is writable in every position, except the
/// [`RESERVED_ACCOUNT_KEYS`], which never are.
fn router_keys_and_flags(router_accs: &[AccountMeta]) -> (Vec<u8>, Vec<u8>) {
    let mut keys = Vec::with_capacity(router_accs.len() * 32);
    let mut flags = Vec::with_capacity(router_accs.len());
    for a in router_accs {
        keys.extend_from_slice(a.pubkey.as_ref());
        let writable = !RESERVED_ACCOUNT_KEYS.contains(&a.pubkey) && router_accs.iter().any(|b| b.is_writable && b.pubkey == a.pubkey);
        flags.push(u8::from(writable));
    }
    (keys, flags)
}

/// Replace the `n` router metas at `accounts[at..at + n]` of a built instruction with their
/// normalised form ([`normalize_router_accounts_for_hash`]), taking every other writable account
/// of the instruction as the outer writable set. Metas that are already normalised are unchanged.
fn normalize_router_metas_in_place(accounts: &mut [AccountMeta], at: usize, n: usize, authority: &Address) {
    let outer: Vec<Address> = accounts
        .iter()
        .enumerate()
        .filter(|(i, a)| !(at..at + n).contains(i) && a.is_writable)
        .map(|(_, a)| a.pubkey)
        .collect();
    let normalized = normalize_router_accounts_for_hash(&accounts[at..at + n], &outer, Some(authority));
    accounts[at..at + n].clone_from_slice(&normalized);
}

/// Compute `(router_ix_hash, router_accs_hash)` for `0x05`, `0x0D/0x0E`, and `0x12 CardSwap`.
///
/// `router_accs` must be the output of [`normalize_router_accounts_for_hash`], and the same
/// metas must be given to the builder that performs the CPI: the program hashes the flags it sees
/// at run time and refuses a route whose hash differs (`7125`). A repeated account with mixed
/// flags is hashed as writable in every position even without normalising; an account made
/// writable by the rest of the transaction and the read-only CPI authority are only right after
/// normalising.
pub fn hash_router_spec(router_ix_data: &[u8], router_accs: &[AccountMeta]) -> ([u8; 32], [u8; 32]) {
    let ix_h = sha256_slices(&[router_ix_data]);
    let (keys, flags) = router_keys_and_flags(router_accs);
    let accs_h = sha256_slices(&[&keys, &flags]);
    (ix_h, accs_h)
}

/// Compute `0x05 ExecViaEscrowMasp` 32-byte Fiat–Shamir `domain_ctx` matching `program/src/defi.rs`,
/// including optional user-set `valid_until_slot` (`EXEC_EXT_HAS_VALID_UNTIL = 0x02`) and the `escrow_salt` behind the
/// escrow address.
#[allow(clippy::too_many_arguments)]
pub fn compute_defi_ctx(
    program_id: &Address,
    epoch: u32,
    suite_id: u8,
    flags: u8,
    target_seq: u32,
    swap_in_amount: u64,
    relayer_fee: u64,
    min_out: u64,
    src_vault: &Address,
    dst_vault: &Address,
    escrow_src_ata: &Address,
    escrow_dst_ata: &Address,
    rec_bundle: &[u8; DEFI_REC_LEN],
    fee_ata: Option<&Address>,
    router_prog: &Address,
    router_ix_data: &[u8],
    router_accs: &[AccountMeta],
    sb44: Option<(&[u8; VIEW_TAG_LEN], &[u8; SELF_BACKUP_LEN])>,
    bound_relayer: Option<&Address>,
    valid_until_slot: Option<u64>,
    escrow_salt: &[u8; 32],
) -> [u8; 32] {
    let zero32 = [0u8; 32];
    // The builder refuses a route with more than 64 accounts, so a count that does not fit here is never sent.
    let n_router = u8::try_from(router_accs.len()).unwrap_or(u8::MAX);
    let fee_k: &[u8] = if relayer_fee > 0 { fee_ata.map(|a| a.as_ref()).unwrap_or(&zero32) } else { &zero32 };
    let sb_hash = match sb44 {
        Some((vt, s)) => sha256_slices(&[vt, s]),
        None => zero32,
    };
    let rec_hash = hash_defi_rec_bundle(rec_bundle);
    let r_ix_hash = sha256_slices(&[router_ix_data]);
    let (keys, wflags) = router_keys_and_flags(router_accs);
    let bound_k: &[u8] = bound_relayer.map(|a| a.as_ref()).unwrap_or(&zero32);
    let semantic_flags =
        flags & !(EXEC_FLAG_PROOF_IN_ACC | EXEC_FLAG_AUTO_CLOSE_PROOF | EXEC_FLAG_MEMO_PAGE2);
    sha256_slices(&[
        b"AUDR-DEFI-CTX|",
        program_id.as_ref(),
        &epoch.to_le_bytes(),
        &[suite_id, semantic_flags, n_router],
        &target_seq.to_le_bytes(),
        &swap_in_amount.to_le_bytes(),
        &relayer_fee.to_le_bytes(),
        &min_out.to_le_bytes(),
        src_vault.as_ref(),
        dst_vault.as_ref(),
        escrow_src_ata.as_ref(),
        escrow_dst_ata.as_ref(),
        &rec_hash,
        fee_k,
        router_prog.as_ref(),
        &r_ix_hash,
        &keys,
        &wflags,
        &sb_hash,
        bound_k,
        &expiry_suffix(valid_until_slot),
        escrow_salt,
    ])
}

/// Compute `0x0D OpenDefiEscrow` 32-byte Fiat–Shamir `domain_ctx` matching `program/src/defi.rs`.
#[allow(clippy::too_many_arguments)]
pub fn compute_ticket_open_ctx(
    program_id: &Address,
    epoch: u32,
    suite_id: u8,
    flags: u8,
    n_router: u8,
    target_seq: u32,
    swap_in_amount: u64,
    relayer_fee: u64,
    min_out: u64,
    expiry_slot: u64,
    src_vault: &Address,
    dst_vault: &Address,
    escrow_src_ata: &Address,
    escrow_dst_ata: &Address,
    rec_bundle: &[u8; DEFI_REC_LEN],
    fee_ata: Option<&Address>,
    router_prog: &Address,
    router_ix_hash: &[u8; 32],
    router_accs_hash: &[u8; 32],
    sb44: Option<(&[u8; VIEW_TAG_LEN], &[u8; SELF_BACKUP_LEN])>,
    bound_relayer: Option<&Address>,
    escrow_salt: &[u8; 32],
    cancel_hash: &[u8; 32],
) -> [u8; 32] {
    let zero32 = [0u8; 32];
    let fee_k: &[u8] = if relayer_fee > 0 { fee_ata.map(|a| a.as_ref()).unwrap_or(&zero32) } else { &zero32 };
    let sb_hash = match sb44 {
        Some((vt, s)) => sha256_slices(&[vt, s]),
        None => zero32,
    };
    let rec_hash = hash_defi_rec_bundle(rec_bundle);
    let bound_k: &[u8] = bound_relayer.map(|a| a.as_ref()).unwrap_or(&zero32);
    let semantic_flags =
        flags & !(TKT_FLAG_PROOF_IN_ACC | TKT_FLAG_AUTO_CLOSE_PROOF | TKT_FLAG_USE_CHECKPOINT);
    sha256_slices(&[
        b"AUDR-TKT-OPEN|",
        program_id.as_ref(),
        &epoch.to_le_bytes(),
        &[suite_id, semantic_flags, n_router],
        &target_seq.to_le_bytes(),
        &swap_in_amount.to_le_bytes(),
        &relayer_fee.to_le_bytes(),
        &min_out.to_le_bytes(),
        &expiry_slot.to_le_bytes(),
        src_vault.as_ref(),
        dst_vault.as_ref(),
        escrow_src_ata.as_ref(),
        escrow_dst_ata.as_ref(),
        &rec_hash,
        fee_k,
        router_prog.as_ref(),
        router_ix_hash,
        router_accs_hash,
        &sb_hash,
        bound_k,
        escrow_salt,
        cancel_hash,
    ])
}

/// Adaptive proof chunking planner for `4 kB` (today), `8 kB` (`SIMD-0742`), and `12 kB` Solana transactions.
/// Returns `(uploaded_chunks_for_ProofBuf, inline_tail_bytes)`.
/// If `proof.len() <= max_inline_bytes`, returns `(vec![], proof.to_vec())` -> **true 1-TX inline execution!**
///
/// Fails when the proof does not fit inline and `max_chunk_bytes == 0`, since no number of
/// zero-length chunks can upload it.
#[allow(clippy::type_complexity)]
pub fn plan_proof_chunks(
    proof: &[u8],
    max_chunk_bytes: usize,
    max_inline_bytes: usize,
) -> Result<(Vec<(usize, Vec<u8>)>, Vec<u8>), &'static str> {
    if proof.len() <= max_inline_bytes {
        return Ok((Vec::new(), proof.to_vec()));
    }
    if max_chunk_bytes == 0 {
        return Err("max_chunk_bytes must be > 0 when the proof does not fit inline");
    }
    // On-chain `0x09 WriteProofChunk` allocates `48 + offset + len` on chunk 0 (capped at 10,240 B -> 10,192 B payload)
    // and grows via Solana `realloc` by at most 10,240 B per subsequent chunk (`program/src/lib.rs:1085-1119`).
    const MAX_FIRST_PROOF_CHUNK_BYTES: usize = 10_240 - 48;
    const MAX_SUBSEQUENT_PROOF_CHUNK_BYTES: usize = 10_240;
    const MAX_PROOF_BUF_BYTES: usize = 32_768;
    let buf_len = proof.len() - max_inline_bytes;
    if buf_len > MAX_PROOF_BUF_BYTES {
        return Err("buffered proof length exceeds on-chain MAX_PROOF_BUF_BYTES (32,768 B)");
    }
    let mut chunks = Vec::new();
    let mut off = 0usize;
    while off < buf_len {
        let cap = if off == 0 {
            max_chunk_bytes.min(MAX_FIRST_PROOF_CHUNK_BYTES)
        } else {
            max_chunk_bytes.min(MAX_SUBSEQUENT_PROOF_CHUNK_BYTES)
        };
        let end = (off + cap).min(buf_len);
        chunks.push((off, proof[off..end].to_vec()));
        off = end;
    }
    Ok((chunks, proof[buf_len..].to_vec()))
}

// =============================================================================
// Instruction Builders (`0x01 ..= 0x17`)
// =============================================================================

/// `0x01 InitMaspEpoch` (`89 B`) — initializes `MaspPool`, Dual-Ring `RootHistory`, `CheckpointRing`, & `PoolConfig`.
/// `cluster_id` is the genesis hash of the cluster; every later epoch must carry the same one.
pub fn ix_init_masp_epoch(
    pid: &Address,
    authority_payer: &Address,
    epoch: u32,
    timelock_delay_slots: u64,
    min_ckpt_interval_slots: u64,
    guardian: &Address,
    cluster_id: &[u8; 32],
) -> Instruction {
    let (pool, pool_bump) = pda::masp_pool_pda(pid, epoch);
    let (hist, hist_bump) = pda::root_hist_pda(pid, epoch);
    let (ckpt, ckpt_bump) = pda::checkpoint_ring_pda(pid, epoch);
    let (cfg, cfg_bump) = pda::pool_config_pda(pid, epoch);
    let auth_gate = if epoch == 0 {
        pda::program_data_pda(pid).0
    } else {
        pda::pool_config_pda(pid, epoch - 1).0
    };
    let mut data = Vec::with_capacity(89);
    data.push(0x01);
    data.extend_from_slice(&epoch.to_le_bytes());
    data.push(pool_bump);
    data.push(hist_bump);
    data.push(ckpt_bump);
    data.push(cfg_bump);
    data.extend_from_slice(&timelock_delay_slots.to_le_bytes());
    data.extend_from_slice(&min_ckpt_interval_slots.to_le_bytes());
    data.extend_from_slice(guardian.as_ref());
    data.extend_from_slice(cluster_id);
    Instruction::new_with_bytes(
        *pid,
        &data,
        vec![
            AccountMeta::new(*authority_payer, true),
            AccountMeta::new(pool, false),
            AccountMeta::new(hist, false),
            AccountMeta::new(ckpt, false),
            AccountMeta::new(cfg, false),
            AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
            AccountMeta::new_readonly(auth_gate, false),
        ],
    )
}

/// `0x02 RegisterAssetVault` (`84 B`): opens the pool for a token and creates its token account
/// (`PDA(["audren2_vata", ep, a0, a1])`). Anybody may do it with the default settings (`guard_enabled=false,
/// allow_freezable=true, min_deposit=1, vault_tvl_cap=0, deposit_attester=None`). Other settings need the pool authority.
///
/// `asset.attempt` is 0 for every normal token. Only when the vault of attempt 0 belongs to another mint with the same 62-bit
/// asset id is the token registered with attempt 1, and so on up to 3; the builder then adds the earlier vaults, which the
/// program checks. Native SOL is [`AssetRef::NATIVE_SOL`] and has no `token_prog`.
#[allow(clippy::too_many_arguments)]
pub fn ix_register_asset_vault(
    pid: &Address,
    payer_or_auth: &Address,
    epoch: u32,
    asset_kind: u8,
    asset: AssetRef,
    token_prog: Option<&Address>,
    guard_enabled: bool,
    allow_freezable: bool,
    min_deposit: u64,
    guard_max_out: u64,
    guard_max_single: u64,
    guard_window_slots: u64,
    vault_tvl_cap: u64,
    deposit_attester: Option<&Address>,
) -> Built<Instruction> {
    let asset_id = checked_asset_id(asset_kind, &asset)?;
    let (pool, _) = pda::masp_pool_pda(pid, epoch);
    let (cfg, _) = pda::pool_config_pda(pid, epoch);
    let (vault, vault_bump) = pda::asset_vault_pda(pid, epoch, asset_id);
    let (vauth, va_bump) = pda::vault_auth_pda(pid, epoch, asset_id);
    let (vata, vata_bump) = pda::vault_ata_pda(pid, epoch, asset_id);
    let att_bytes: [u8; 32] = deposit_attester.map(|a| *a.as_array()).unwrap_or([0u8; 32]);

    let mut data = Vec::with_capacity(84);
    data.push(0x02);
    data.extend_from_slice(&epoch.to_le_bytes());
    data.push(asset_kind);
    data.push(vault_bump);
    data.push(va_bump);
    data.push(if asset_kind == ASSET_NATIVE_SOL { 0 } else { vata_bump });
    data.push(u8::from(guard_enabled));
    data.push(u8::from(allow_freezable));
    data.extend_from_slice(&min_deposit.to_le_bytes());
    data.extend_from_slice(&guard_max_out.to_le_bytes());
    data.extend_from_slice(&guard_max_single.to_le_bytes());
    data.extend_from_slice(&guard_window_slots.to_le_bytes());
    data.extend_from_slice(&vault_tvl_cap.to_le_bytes());
    data.extend_from_slice(&att_bytes);
    data.push(asset.attempt);

    let mut accounts = vec![
        AccountMeta::new(*payer_or_auth, true),
        AccountMeta::new_readonly(pool, false),
        AccountMeta::new_readonly(cfg, false),
        AccountMeta::new(vault, false),
        AccountMeta::new(vauth, false),
        AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
    ];
    if asset_kind != ASSET_NATIVE_SOL {
        accounts.push(AccountMeta::new_readonly(Address::new_from_array(asset.mint), false));
        accounts.push(AccountMeta::new_readonly(*token_prog.ok_or(NO_TOKEN_PROG)?, false));
        accounts.push(AccountMeta::new(vata, false));
        for attempt in 0..asset.attempt {
            let earlier = AssetRef { attempt, ..asset }.id();
            accounts.push(AccountMeta::new_readonly(pda::asset_vault_pda(pid, epoch, earlier).0, false));
        }
    }
    Ok(Instruction::new_with_bytes(*pid, &data, accounts))
}

/// `0x03 DepositMasp` (native SOL or SPL/Token-2022, one transaction). Take `asset` from the vault
/// ([`crate::trees::ParsedAssetVault::asset`]).
#[allow(clippy::too_many_arguments)]
pub fn ix_deposit_masp(
    pid: &Address,
    depositor: &Address,
    epoch: u32,
    asset_kind: u8,
    asset: AssetRef,
    token_prog: Option<&Address>,
    user_ata: Option<&Address>,
    gross_amount: u64,
    owner_pk: &Digest,
    rho: &Digest,
    leaf_page_id: u32,
    sb55: Option<([u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN], u32)>,
    xwing_mail: Option<([u8; STEALTH_XWING_MAIL_LEN], u32)>,
    deposit_attester: Option<&Address>,
) -> Built<Instruction> {
    let asset_id = checked_asset_id(asset_kind, &asset)?;
    let (pool, _) = pda::masp_pool_pda(pid, epoch);
    let (hist, _) = pda::root_hist_pda(pid, epoch);
    let (cfg, _) = pda::pool_config_pda(pid, epoch);
    let (vault, _) = pda::asset_vault_pda(pid, epoch, asset_id);
    let (vauth, _) = pda::vault_auth_pda(pid, epoch, asset_id);
    let (vata, _) = pda::vault_ata_pda(pid, epoch, asset_id);
    let (leaf_page, _) = pda::leaf_page_pda(pid, epoch, leaf_page_id);

    let mut flags = 0u8;
    if sb55.is_some() {
        flags |= DEP_FLAG_HAS_SB55;
    }
    if xwing_mail.is_some() {
        flags |= DEP_FLAG_HAS_XWING;
    }

    let mut data = Vec::with_capacity(74 + VIEW_TAG_LEN + SELF_BACKUP_LEN + STEALTH_XWING_MAIL_LEN);
    data.push(0x03);
    data.push(flags);
    data.extend_from_slice(&gross_amount.to_le_bytes());
    data.extend_from_slice(&digest_to_bytes(owner_pk));
    data.extend_from_slice(&digest_to_bytes(rho));
    if let Some((vt, sb, _)) = sb55 {
        data.extend_from_slice(&vt);
        data.extend_from_slice(&sb);
    }
    if let Some((mail, _)) = xwing_mail {
        data.extend_from_slice(&mail);
    }

    let cfg_w = sb55.is_some() || xwing_mail.is_some();
    let mut accounts = vec![
        AccountMeta::new(*depositor, true),
        AccountMeta::new(pool, false),
        AccountMeta::new(hist, false),
        if cfg_w { AccountMeta::new(cfg, false) } else { AccountMeta::new_readonly(cfg, false) },
        AccountMeta::new(vault, false),
        if asset_kind == ASSET_NATIVE_SOL {
            AccountMeta::new(vauth, false)
        } else {
            AccountMeta::new_readonly(vauth, false)
        },
        AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
    ];
    if asset_kind != ASSET_NATIVE_SOL {
        accounts.push(AccountMeta::new(*user_ata.ok_or(NO_USER_ATA)?, false));
        accounts.push(AccountMeta::new(vata, false));
        accounts.push(AccountMeta::new_readonly(Address::new_from_array(asset.mint), false));
        accounts.push(AccountMeta::new_readonly(*token_prog.ok_or(NO_TOKEN_PROG)?, false));
    }
    accounts.push(AccountMeta::new(leaf_page, false));
    if let Some((_, _, mp_id)) = sb55 {
        accounts.push(AccountMeta::new(pda::memo_page_pda(pid, epoch, mp_id).0, false));
    }
    if let Some((_, cp_id)) = xwing_mail {
        accounts.push(AccountMeta::new(pda::ct_page_pda(pid, epoch, cp_id).0, false));
    }
    if let Some(att) = deposit_attester {
        accounts.push(AccountMeta::new_readonly(*att, true));
    }
    Ok(Instruction::new_with_bytes(*pid, &data, accounts))
}

/// `0x03 DepositMasp` with `DEP_FLAG_HAS_DEFI_DST = 0x04`: a deposit whose amount the depositor does not know in advance, such
/// as what another program just paid out. The program writes the memo for the amount that really arrived, after transfer fees.
#[allow(clippy::too_many_arguments)]
pub fn ix_deposit_masp_defi_dst(
    pid: &Address,
    depositor: &Address,
    epoch: u32,
    asset_kind: u8,
    asset: AssetRef,
    token_prog: Option<&Address>,
    user_ata: Option<&Address>,
    gross_amount: u64,
    owner_pk: &Digest,
    rho: &Digest,
    leaf_page_id: u32,
    defi_nonce: [u8; 12],
    view_tag: [u8; VIEW_TAG_LEN],
    mask_16: [u8; 16],
    memo_page_id: u32,
    xwing_mail: Option<([u8; STEALTH_XWING_MAIL_LEN], u32)>,
    deposit_attester: Option<&Address>,
) -> Built<Instruction> {
    let asset_id = checked_asset_id(asset_kind, &asset)?;
    let (pool, _) = pda::masp_pool_pda(pid, epoch);
    let (hist, _) = pda::root_hist_pda(pid, epoch);
    let (cfg, _) = pda::pool_config_pda(pid, epoch);
    let (vault, _) = pda::asset_vault_pda(pid, epoch, asset_id);
    let (vauth, _) = pda::vault_auth_pda(pid, epoch, asset_id);
    let (vata, _) = pda::vault_ata_pda(pid, epoch, asset_id);
    let (leaf_page, _) = pda::leaf_page_pda(pid, epoch, leaf_page_id);
    let (memo_page, _) = pda::memo_page_pda(pid, epoch, memo_page_id);

    let mut flags = DEP_FLAG_HAS_DEFI_DST;
    if xwing_mail.is_some() {
        flags |= DEP_FLAG_HAS_XWING;
    }

    let mut data = Vec::with_capacity(74 + DEP_DEFI_DST_MEMO_LEN + STEALTH_XWING_MAIL_LEN);
    data.push(0x03);
    data.push(flags);
    data.extend_from_slice(&gross_amount.to_le_bytes());
    data.extend_from_slice(&digest_to_bytes(owner_pk));
    data.extend_from_slice(&digest_to_bytes(rho));
    data.extend_from_slice(&defi_nonce);
    data.extend_from_slice(&view_tag);
    data.extend_from_slice(&mask_16);
    if let Some((mail, _)) = xwing_mail {
        data.extend_from_slice(&mail);
    }

    let mut accounts = vec![
        AccountMeta::new(*depositor, true),
        AccountMeta::new(pool, false),
        AccountMeta::new(hist, false),
        AccountMeta::new(cfg, false),
        AccountMeta::new(vault, false),
        if asset_kind == ASSET_NATIVE_SOL {
            AccountMeta::new(vauth, false)
        } else {
            AccountMeta::new_readonly(vauth, false)
        },
        AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
    ];
    if asset_kind != ASSET_NATIVE_SOL {
        accounts.push(AccountMeta::new(*user_ata.ok_or(NO_USER_ATA)?, false));
        accounts.push(AccountMeta::new(vata, false));
        accounts.push(AccountMeta::new_readonly(Address::new_from_array(asset.mint), false));
        accounts.push(AccountMeta::new_readonly(*token_prog.ok_or(NO_TOKEN_PROG)?, false));
    }
    accounts.push(AccountMeta::new(leaf_page, false));
    accounts.push(AccountMeta::new(memo_page, false));
    if let Some((_, cp_id)) = xwing_mail {
        accounts.push(AccountMeta::new(pda::ct_page_pda(pid, epoch, cp_id).0, false));
    }
    if let Some(att) = deposit_attester {
        accounts.push(AccountMeta::new_readonly(*att, true));
    }
    Ok(Instruction::new_with_bytes(*pid, &data, accounts))
}

/// Parameters for `0x04 SpendMasp` (single-TX zero-conjecture `SUITE_1IN_UNION`).
pub struct SpendMaspParams<'a> {
    pub pid: &'a Address,
    pub payer: &'a Address,
    pub epoch: u32,
    pub suite_id: u8,
    pub target_seq: Option<u32>,
    pub use_checkpoint: bool,
    pub live_next_seq: u32,
    pub live_nf_count: u32,
    pub nf1: [u8; 32],
    pub imt_wit1: &'a [u8],
    pub cm_chg: Option<Digest>,
    pub cm_bob: Option<Digest>,
    pub pub_amount: u64,
    pub relayer_fee: u64,
    pub asset_kind: u8,
    pub asset_id: [Kb; 2],
    pub mint: Option<&'a Address>,
    pub token_prog: Option<&'a Address>,
    pub recipient: Option<&'a Address>,
    pub fee_dest: Option<&'a Address>,
    pub sb55: Option<([u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN])>,
    pub bob_ch55: Option<([u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN])>,
    pub bob_xwing: Option<&'a [u8; STEALTH_XWING_MAIL_LEN]>,
    pub memo_page1: Option<u32>,
    pub memo_page2: Option<u32>,
    pub ct_page: Option<u32>,
    pub proof_buf: Option<(&'a Address, bool)>,
    pub proof_inline: &'a [u8],
    pub bound_relayer: Option<&'a Address>,
    pub valid_until_slot: Option<u64>,
}

/// `0x04 SpendMasp` builder (`SUITE_1IN_UNION`, optional `CheckpointRing` fallback & `valid_until_slot` expiry).
pub fn ix_spend_masp(p: &SpendMaspParams<'_>) -> Built<Instruction> {
    let has_chg = p.cm_chg.is_some();
    let has_bob = p.cm_bob.is_some();
    let has_sb55 = p.sb55.is_some();
    let has_bob_ch55 = p.bob_ch55.is_some();
    let has_bob_xwing = p.bob_xwing.is_some();
    let (proof_in_acc, auto_close) = match p.proof_buf {
        Some((_, ac)) => (true, ac),
        None => (false, false),
    };
    let mut flags = 0u8;
    if proof_in_acc { flags |= SPEND_FLAG_PROOF_IN_ACC; }
    if has_chg { flags |= SPEND_FLAG_HAS_CHG; }
    if has_bob { flags |= SPEND_FLAG_HAS_BOB; }
    if has_sb55 { flags |= SPEND_FLAG_HAS_SB55; }
    if has_bob_ch55 { flags |= SPEND_FLAG_HAS_BOB_CH55; }
    if has_bob_xwing { flags |= SPEND_FLAG_HAS_BOB_XWING; }
    if auto_close { flags |= SPEND_FLAG_AUTO_CLOSE_PROOF; }
    if p.bound_relayer.is_some() { flags |= SPEND_FLAG_BOUND_RELAYER; }

    let mut ext_flags = 0u8;
    if p.pub_amount > 0 { ext_flags |= SPEND_EXT_HAS_PUB_AMOUNT; }
    if p.relayer_fee > 0 { ext_flags |= SPEND_EXT_HAS_RELAYER_FEE; }
    if p.target_seq.is_some() { ext_flags |= SPEND_EXT_HAS_TARGET_SEQ; }
    if p.memo_page2.is_some() { ext_flags |= SPEND_EXT_HAS_MEMO_PAGE2; }
    if p.use_checkpoint { ext_flags |= SPEND_EXT_USE_CHECKPOINT; }
    if p.valid_until_slot.is_some() { ext_flags |= SPEND_EXT_HAS_VALID_UNTIL; }

    let mut data = Vec::with_capacity(264 + p.proof_inline.len());
    data.push(0x04);
    data.push(p.suite_id);
    data.push(flags);
    data.push(ext_flags);
    data.extend_from_slice(&len_u16(p.proof_inline.len())?.to_le_bytes());
    data.extend_from_slice(&p.nf1);
    data.extend_from_slice(&len_u16(p.imt_wit1.len())?.to_le_bytes());
    if let Some(ts) = p.target_seq {
        data.extend_from_slice(&ts.to_le_bytes());
    }
    if let Some(vus) = p.valid_until_slot {
        data.extend_from_slice(&vus.to_le_bytes());
    }
    if p.pub_amount > 0 {
        data.extend_from_slice(&p.pub_amount.to_le_bytes());
    }
    if p.relayer_fee > 0 {
        data.extend_from_slice(&p.relayer_fee.to_le_bytes());
    }
    if let Some(c) = p.cm_chg {
        data.extend_from_slice(&digest_to_bytes(&c));
    }
    if let Some(c) = p.cm_bob {
        data.extend_from_slice(&digest_to_bytes(&c));
    }
    data.extend_from_slice(p.imt_wit1);
    data.extend_from_slice(p.proof_inline);
    if let Some((vt, sb)) = p.sb55 {
        data.extend_from_slice(&vt);
        data.extend_from_slice(&sb);
    }
    if let Some((vt, ch)) = p.bob_ch55 {
        data.extend_from_slice(&vt);
        data.extend_from_slice(&ch);
    }
    if let Some(mail) = p.bob_xwing {
        data.extend_from_slice(mail);
    }
    if let Some(br) = p.bound_relayer {
        data.extend_from_slice(br.as_ref());
    }

    let (pool, _) = pda::masp_pool_pda(p.pid, p.epoch);
    let (hist, _) = pda::root_hist_pda(p.pid, p.epoch);
    let (cfg, _) = pda::pool_config_pda(p.pid, p.epoch);
    let (imt1, _) = pda::imt_shard_pda(p.pid, p.epoch, imt_shard_of(&p.nf1));
    let pool_w = has_chg || has_bob;
    let cfg_w = has_sb55 || has_bob_ch55 || has_bob_xwing;

    let mut accounts = vec![
        AccountMeta::new(*p.payer, true),
        AccountMeta::new(pool, false),
        if pool_w { AccountMeta::new(hist, false) } else { AccountMeta::new_readonly(hist, false) },
        if cfg_w { AccountMeta::new(cfg, false) } else { AccountMeta::new_readonly(cfg, false) },
        AccountMeta::new(imt1, false),
        AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
    ];
    if p.use_checkpoint {
        accounts.push(AccountMeta::new_readonly(pda::checkpoint_ring_pda(p.pid, p.epoch).0, false));
    }
    if p.pub_amount.saturating_add(p.relayer_fee) > 0 {
        let (vault, _) = pda::asset_vault_pda(p.pid, p.epoch, p.asset_id);
        let (vauth, _) = pda::vault_auth_pda(p.pid, p.epoch, p.asset_id);
        accounts.push(AccountMeta::new(vault, false));
        accounts.push(if p.asset_kind == ASSET_NATIVE_SOL {
            AccountMeta::new(vauth, false)
        } else {
            AccountMeta::new_readonly(vauth, false)
        });
        if p.asset_kind != ASSET_NATIVE_SOL {
            accounts.push(AccountMeta::new(pda::vault_ata_pda(p.pid, p.epoch, p.asset_id).0, false));
            accounts.push(AccountMeta::new_readonly(*p.mint.ok_or(NO_MINT)?, false));
            accounts.push(AccountMeta::new_readonly(*p.token_prog.ok_or(NO_TOKEN_PROG)?, false));
        }
        if p.pub_amount > 0 {
            accounts.push(AccountMeta::new(*p.recipient.ok_or(NO_RECIPIENT)?, false));
        }
        if p.relayer_fee > 0 {
            accounts.push(AccountMeta::new(*p.fee_dest.ok_or(NO_FEE_DEST)?, false));
        }
    }
    if has_chg || has_bob {
        let lp1 = p.live_next_seq >> 8;
        accounts.push(AccountMeta::new(pda::leaf_page_pda(p.pid, p.epoch, lp1).0, false));
        if has_chg && has_bob && (p.live_next_seq & 255) == 255 {
            accounts.push(AccountMeta::new(pda::leaf_page_pda(p.pid, p.epoch, lp1 + 1).0, false));
        }
    }
    if has_sb55 || has_bob_ch55 {
        let mp1 = p.memo_page1.ok_or(NO_MEMO_PAGE)?;
        accounts.push(AccountMeta::new(pda::memo_page_pda(p.pid, p.epoch, mp1).0, false));
        if let Some(mp2) = p.memo_page2 {
            accounts.push(AccountMeta::new(pda::memo_page_pda(p.pid, p.epoch, mp2).0, false));
        }
    }
    if has_bob_xwing {
        let cp = p.ct_page.ok_or(NO_CT_PAGE)?;
        accounts.push(AccountMeta::new(pda::ct_page_pda(p.pid, p.epoch, cp).0, false));
    }
    let nfp1 = p.live_nf_count >> 8;
    accounts.push(AccountMeta::new(pda::nf_page_pda(p.pid, p.epoch, nfp1).0, false));
    if let Some((pbuf, ac)) = p.proof_buf {
        accounts.push(if ac { AccountMeta::new(*pbuf, false) } else { AccountMeta::new_readonly(*pbuf, false) });
    }
    Ok(Instruction::new_with_bytes(*p.pid, &data, accounts))
}

/// Parameters for `0x05 ExecViaEscrowMasp` (`SUITE_1IN_UNION`).
///
/// `router_accs` is bound into the proof's `domain_ctx` ([`compute_defi_ctx`]) with the writable
/// flags the program sees at run time. Compute the context over
/// [`normalize_router_accounts_for_hash`]`(router_accs, outer_writable, Some(&escrow_auth))` and
/// pass the same metas here; [`ix_exec_via_escrow_masp`] emits them in normalised form whatever
/// flags were passed in.
pub struct ExecViaEscrowParams<'a> {
    pub pid: &'a Address,
    pub payer: &'a Address,
    pub epoch: u32,
    pub suite_id: u8,
    pub target_seq: u32,
    pub use_checkpoint: bool,
    pub live_next_seq: u32,
    pub live_nf_count: u32,
    pub nf1: [u8; 32],
    pub escrow_salt: [u8; 32],
    pub imt_wit1: &'a [u8],
    pub cm_chg: Option<Digest>,
    pub sb55: Option<([u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN])>,
    pub swap_in_amount: u64,
    pub relayer_fee: u64,
    pub min_out: u64,
    pub refund_leftover: bool,
    pub src_asset_id: [Kb; 2],
    pub src_mint: &'a Address,
    pub src_mint_writable: bool,
    pub src_tok_prog: &'a Address,
    pub escrow_src_ata: &'a Address,
    pub escrow_dst_ata: &'a Address,
    pub dst_asset_id: [Kb; 2],
    pub dst_mint: &'a Address,
    pub dst_mint_writable: bool,
    pub dst_tok_prog: &'a Address,
    pub router_prog: &'a Address,
    pub router_accs: &'a [AccountMeta],
    pub router_ix_data: &'a [u8],
    pub rec_bundle: [u8; DEFI_REC_LEN],
    pub fee_ata: Option<&'a Address>,
    pub memo_page1: u32,
    pub memo_page2: Option<u32>,
    pub proof_buf: Option<(&'a Address, bool)>,
    pub proof_inline: &'a [u8],
    pub bound_relayer: Option<&'a Address>,
    pub valid_until_slot: Option<u64>,
}

/// `0x05 ExecViaEscrowMasp` builder (`SUITE_1IN_UNION`, optional `CheckpointRing` fallback & `valid_until_slot` expiry).
pub fn ix_exec_via_escrow_masp(p: &ExecViaEscrowParams<'_>) -> Built<Instruction> {
    let (esc_auth, esc_bump) = pda::escrow_auth_pda(p.pid, p.epoch, &p.nf1, &p.escrow_salt);
    let mut flags = EXEC_FLAG_PRIVATE_OUT;
    if p.proof_buf.is_some() { flags |= EXEC_FLAG_PROOF_IN_ACC; }
    if p.cm_chg.is_some() { flags |= EXEC_FLAG_HAS_CHG; }
    if p.sb55.is_some() { flags |= EXEC_FLAG_HAS_SB55; }
    if matches!(p.proof_buf, Some((_, true))) { flags |= EXEC_FLAG_AUTO_CLOSE_PROOF; }
    if p.bound_relayer.is_some() { flags |= EXEC_FLAG_BOUND_RELAYER; }
    if p.refund_leftover { flags |= EXEC_FLAG_REFUND_LEFTOVER; }
    if p.memo_page2.is_some() { flags |= EXEC_FLAG_MEMO_PAGE2; }

    let mut exec_ext_flags = 0u8;
    if p.use_checkpoint { exec_ext_flags |= EXEC_EXT_USE_CHECKPOINT; }
    if p.valid_until_slot.is_some() { exec_ext_flags |= EXEC_EXT_HAS_VALID_UNTIL; }

    let mut data = Vec::with_capacity(552 + p.router_ix_data.len() + p.proof_inline.len());
    data.push(0x05);
    data.push(p.suite_id);
    data.push(flags);
    data.push(exec_ext_flags);
    data.push(esc_bump);
    data.push(router_len(p.router_accs)?);
    data.extend_from_slice(&p.swap_in_amount.to_le_bytes());
    data.extend_from_slice(&p.relayer_fee.to_le_bytes());
    data.extend_from_slice(&p.min_out.to_le_bytes());
    data.extend_from_slice(&len_u16(p.router_ix_data.len())?.to_le_bytes());
    data.extend_from_slice(&len_u16(p.proof_inline.len())?.to_le_bytes());
    data.extend_from_slice(&p.target_seq.to_le_bytes());
    data.extend_from_slice(&p.nf1);
    data.extend_from_slice(&len_u16(p.imt_wit1.len())?.to_le_bytes());
    data.extend_from_slice(&p.escrow_salt);
    if let Some(c) = p.cm_chg {
        data.extend_from_slice(&digest_to_bytes(&c));
    }
    data.extend_from_slice(&p.rec_bundle);
    data.extend_from_slice(p.imt_wit1);
    data.extend_from_slice(p.router_ix_data);
    data.extend_from_slice(p.proof_inline);
    if let Some((vt, sb)) = p.sb55 {
        data.extend_from_slice(&vt);
        data.extend_from_slice(&sb);
    }
    if let Some(br) = p.bound_relayer {
        data.extend_from_slice(br.as_ref());
    }
    if let Some(vus) = p.valid_until_slot {
        data.extend_from_slice(&vus.to_le_bytes());
    }

    let mut accounts = vec![
        AccountMeta::new(*p.payer, true),
        AccountMeta::new(pda::masp_pool_pda(p.pid, p.epoch).0, false),
        AccountMeta::new(pda::root_hist_pda(p.pid, p.epoch).0, false),
        AccountMeta::new(pda::pool_config_pda(p.pid, p.epoch).0, false),
        AccountMeta::new(pda::imt_shard_pda(p.pid, p.epoch, imt_shard_of(&p.nf1)).0, false),
        AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
        AccountMeta::new(pda::asset_vault_pda(p.pid, p.epoch, p.src_asset_id).0, false),
        AccountMeta::new_readonly(pda::vault_auth_pda(p.pid, p.epoch, p.src_asset_id).0, false),
        AccountMeta::new(pda::vault_ata_pda(p.pid, p.epoch, p.src_asset_id).0, false),
        if p.src_mint_writable {
            AccountMeta::new(*p.src_mint, false)
        } else {
            AccountMeta::new_readonly(*p.src_mint, false)
        },
        AccountMeta::new_readonly(*p.src_tok_prog, false),
        AccountMeta::new_readonly(esc_auth, false),
        AccountMeta::new(*p.escrow_src_ata, false),
        AccountMeta::new(*p.escrow_dst_ata, false),
        if p.dst_mint_writable {
            AccountMeta::new(*p.dst_mint, false)
        } else {
            AccountMeta::new_readonly(*p.dst_mint, false)
        },
        AccountMeta::new_readonly(*p.dst_tok_prog, false),
        AccountMeta::new_readonly(*p.router_prog, false),
    ];
    let router_at = accounts.len();
    accounts.extend_from_slice(p.router_accs);
    if p.use_checkpoint {
        accounts.push(AccountMeta::new_readonly(pda::checkpoint_ring_pda(p.pid, p.epoch).0, false));
    }
    if p.relayer_fee > 0 {
        accounts.push(AccountMeta::new(*p.fee_ata.ok_or(NO_FEE_DEST)?, false));
    }
    accounts.push(AccountMeta::new(pda::asset_vault_pda(p.pid, p.epoch, p.dst_asset_id).0, false));
    accounts.push(AccountMeta::new(pda::vault_ata_pda(p.pid, p.epoch, p.dst_asset_id).0, false));
    let lp1 = p.live_next_seq >> 8;
    accounts.push(AccountMeta::new(pda::leaf_page_pda(p.pid, p.epoch, lp1).0, false));
    let max_outputs = 1 + usize::from(p.cm_chg.is_some()) + usize::from(p.refund_leftover);
    if ((p.live_next_seq & 255) as usize + max_outputs) > 256 {
        accounts.push(AccountMeta::new(pda::leaf_page_pda(p.pid, p.epoch, lp1 + 1).0, false));
    }
    accounts.push(AccountMeta::new(pda::memo_page_pda(p.pid, p.epoch, p.memo_page1).0, false));
    if let Some(mp2) = p.memo_page2 {
        accounts.push(AccountMeta::new(pda::memo_page_pda(p.pid, p.epoch, mp2).0, false));
    }
    let nfp1 = p.live_nf_count >> 8;
    accounts.push(AccountMeta::new(pda::nf_page_pda(p.pid, p.epoch, nfp1).0, false));
    if let Some((pbuf, ac)) = p.proof_buf {
        accounts.push(if ac { AccountMeta::new(*pbuf, false) } else { AccountMeta::new_readonly(*pbuf, false) });
    }
    normalize_router_metas_in_place(&mut accounts, router_at, p.router_accs.len(), &esc_auth);
    Ok(Instruction::new_with_bytes(*p.pid, &data, accounts))
}

/// Adds the co-signature that an attested destination vault asks for (`AssetVault.deposit_attester != 0`) to
/// `0x05 ExecViaEscrowMasp`, `0x0D OpenDefiEscrow`, or `0x0E SettleDefiEscrow` in execute mode. Without it the program
/// answers `7148`. The refunds (`0x0E` modes 1 and 2) never need it.
///
/// Pass `deposit_attester` as read from the destination `AssetVault`: the all-zero key means the vault has none, and then
/// the instruction is returned as it is. Call it last, because the attester comes after all other accounts; only
/// `with_src_deposit_attester` may follow.
pub fn with_dst_deposit_attester(mut ix: Instruction, dst_deposit_attester: &Address) -> Instruction {
    let is_refund = matches!(ix.data[..], [0x0E, 1 | 2, ..]);
    if *dst_deposit_attester.as_array() != SYSTEM_PROGRAM_ID && !is_refund {
        ix.accounts.push(AccountMeta::new_readonly(*dst_deposit_attester, true));
    }
    ix
}

/// Adds the co-signature that an attested source vault asks for when `0x05 ExecViaEscrowMasp` or `0x0E SettleDefiEscrow`
/// in execute mode leaves input over, which becomes a new note. Without it such a swap answers `7148`; one that uses its
/// whole input does not need it, and neither do `0x0D` and the refunds.
///
/// Pass `deposit_attester` as read from the source `AssetVault`, and call it after `with_dst_deposit_attester`. Nothing is
/// added when the vault has none, or when the same key already signs for the destination vault.
pub fn with_src_deposit_attester(mut ix: Instruction, src_deposit_attester: &Address) -> Instruction {
    let can_leave_input = matches!(ix.data[..], [0x05, ..] | [0x0E, 0, ..]);
    let signs_already = ix.accounts.last().is_some_and(|a| a.is_signer && a.pubkey == *src_deposit_attester);
    if *src_deposit_attester.as_array() != SYSTEM_PROGRAM_ID && can_leave_input && !signs_already {
        ix.accounts.push(AccountMeta::new_readonly(*src_deposit_attester, true));
    }
    ix
}

/// `0x06 RegisterStealthDir` (`1,315 B`): publishes a wallet's receiving keys under its Solana address, for good. Sending the
/// same keys again replaces the signature; other keys are refused (`7150`).
///
/// `signature` is the Solana wallet's signature of [`crate::directory::directory_text`]. The program stores it without
/// checking it, and no payer accepts an entry with a wrong one, so a wrong one is refused here.
pub fn ix_register_stealth_dir(
    pid: &Address,
    cluster_id: &[u8; 32],
    owner: &Address,
    keys: &AudrenPublicAddress,
    signature: &[u8; 64],
) -> Built<Instruction> {
    let AudrenPublicAddress { owner_pk, xwing_pk } = keys;
    if owner_pk.iter().all(|x| x.0 == 0) {
        return Err("owner_pk must be non-zero");
    }
    if owner_pk.iter().any(|x| x.0 >= KB_P) {
        return Err("non-canonical owner_pk digest limb");
    }
    if xwing_pk.iter().all(|&b| b == 0) {
        return Err("xwing_pk must be non-zero");
    }
    if !is_valid_mlkem768_pk(&xwing_pk[..MLKEM768_EK_LEN]) {
        return Err("invalid ML-KEM-768 encapsulation key (FIPS 203 §7.2 coefficient >= 3329)");
    }
    if !verify_directory_signature(owner, pid, cluster_id, &key_id(keys), signature) {
        return Err("the signature is not the Solana wallet's over these receiving keys, program and network");
    }
    let entry = [&digest_to_bytes(owner_pk)[..], xwing_pk, signature].concat();
    Ok(stealth_dir_ix(pid, owner, KEM_MODE_XWING, &entry))
}

/// `0x06` revoke (`3 B`): clears the keys of the owner's entry for good. The address can never register keys again.
pub fn ix_revoke_stealth_dir(pid: &Address, owner: &Address) -> Instruction {
    stealth_dir_ix(pid, owner, DIR_REVOKED, &[])
}

fn stealth_dir_ix(pid: &Address, owner: &Address, state: u8, keys: &[u8]) -> Instruction {
    let (sdir, bump) = pda::stealth_dir_pda(pid, owner);
    let data = [&[0x06, state, bump], keys].concat();
    Instruction::new_with_bytes(
        *pid,
        &data,
        vec![
            AccountMeta::new(*owner, true),
            AccountMeta::new(sdir, false),
            AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
        ],
    )
}

/// `0x07 InitCiphertextPage` (`10 B`, idempotent)
pub fn ix_init_ciphertext_page(pid: &Address, payer: &Address, epoch: u32, page_id: u32) -> Instruction {
    let (cfg, _) = pda::pool_config_pda(pid, epoch);
    let (page, bump) = pda::ct_page_pda(pid, epoch, page_id);
    let mut data = [0u8; 10];
    data[0] = 0x07;
    data[1..5].copy_from_slice(&epoch.to_le_bytes());
    data[5..9].copy_from_slice(&page_id.to_le_bytes());
    data[9] = bump;
    Instruction::new_with_bytes(
        *pid,
        &data,
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new_readonly(cfg, false),
            AccountMeta::new(page, false),
            AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
        ],
    )
}

/// `0x08 InitCompactMemoPage` (`10 B`, idempotent)
pub fn ix_init_compact_memo_page(pid: &Address, payer: &Address, epoch: u32, page_id: u32) -> Instruction {
    let (cfg, _) = pda::pool_config_pda(pid, epoch);
    let (page, bump) = pda::memo_page_pda(pid, epoch, page_id);
    let mut data = [0u8; 10];
    data[0] = 0x08;
    data[1..5].copy_from_slice(&epoch.to_le_bytes());
    data[5..9].copy_from_slice(&page_id.to_le_bytes());
    data[9] = bump;
    Instruction::new_with_bytes(
        *pid,
        &data,
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new_readonly(cfg, false),
            AccountMeta::new(page, false),
            AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
        ],
    )
}

/// `0x09 WriteProofChunk` (`14 + chunk.len()` B)
pub fn ix_write_proof_chunk(
    pid: &Address,
    authority: &Address,
    nonce: u64,
    offset: u16,
    total_len: u16,
    chunk: &[u8],
) -> Instruction {
    let (pbuf, bump) = pda::proof_buf_pda(pid, authority, nonce);
    let mut data = Vec::with_capacity(14 + chunk.len());
    data.push(0x09);
    data.extend_from_slice(&nonce.to_le_bytes());
    data.push(bump);
    data.extend_from_slice(&offset.to_le_bytes());
    data.extend_from_slice(&total_len.to_le_bytes());
    data.extend_from_slice(chunk);
    Instruction::new_with_bytes(
        *pid,
        &data,
        vec![
            AccountMeta::new(*authority, true),
            AccountMeta::new(pbuf, false),
            AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
        ],
    )
}

/// `0x0A CloseProofBuf` (`1 B`)
pub fn ix_close_proof_buf(pid: &Address, authority: &Address, nonce: u64) -> Instruction {
    let (pbuf, _) = pda::proof_buf_pda(pid, authority, nonce);
    Instruction::new_with_bytes(
        *pid,
        &[0x0A],
        vec![AccountMeta::new(*authority, true), AccountMeta::new(pbuf, false)],
    )
}

/// `0x0B InitLeafPage` (`10 B`, idempotent)
pub fn ix_init_leaf_page(pid: &Address, payer: &Address, epoch: u32, page_id: u32) -> Instruction {
    let (page, bump) = pda::leaf_page_pda(pid, epoch, page_id);
    let mut data = [0u8; 10];
    data[0] = 0x0B;
    data[1..5].copy_from_slice(&epoch.to_le_bytes());
    data[5..9].copy_from_slice(&page_id.to_le_bytes());
    data[9] = bump;
    Instruction::new_with_bytes(
        *pid,
        &data,
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(page, false),
            AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
        ],
    )
}

/// The public values that a Card's address commits to. [`crate::SpendingCard::public`] gives those of an own Card; the
/// account of a Card holds them too ([`crate::trees::ParsedCardAccount`]).
#[derive(Clone, Copy)]
pub struct CardPublic<'a> {
    pub terms: CardTerms<'a>,
    pub card_id: &'a [u8; 32],
    pub wots_root: &'a [u8; 32],
    pub recovery_root: &'a [u8; 32],
    pub hint: &'a [u8; CARD_HINT_LEN],
}

impl CardPublic<'_> {
    pub fn config_hash(&self) -> [u8; 32] {
        self.terms.config_hash(HostSha256, self.card_id, self.wots_root, self.recovery_root, self.hint)
    }

    pub fn pda(&self) -> (Address, u8) {
        pda::card_pda(&Address::new_from_array(*self.terms.program_id), self.card_id, &self.config_hash())
    }
}

/// `0x0C InitSpendingCard` (`157 B`): creates the Card and, for a token, its token account
/// `PDA(["audren2_crda", card_pda])`. `epoch` names any live `PoolConfig`; the program takes the cluster id from it.
///
/// Returns the instruction, the Card's address, and the account to load (the Card itself for SOL, else its token account).
pub fn ix_init_spending_card(
    payer: &Address,
    epoch: u32,
    card: &CardPublic<'_>,
    allow_freezable: bool,
    token_prog: Option<&Address>,
) -> Built<(Instruction, Address, Address)> {
    let pid = Address::new_from_array(*card.terms.program_id);
    let is_sol = card.terms.asset_kind == ASSET_NATIVE_SOL;
    let (card_pda, card_bump) = card.pda();
    let (card_ata, card_ata_bump) = pda::card_ata_pda(&pid, &card_pda);

    let mut data = Vec::with_capacity(157);
    data.push(0x0C);
    data.push(card.terms.asset_kind);
    data.push(card_bump);
    data.push(u8::from(allow_freezable));
    data.push(if is_sol { 0 } else { card_ata_bump });
    data.extend_from_slice(card.card_id);
    data.extend_from_slice(card.wots_root);
    data.extend_from_slice(card.recovery_root);
    data.extend_from_slice(card.terms.reclaim_dest);
    data.extend_from_slice(&card.terms.inactivity_slots.to_le_bytes());
    data.extend_from_slice(card.hint);

    let mut accounts = vec![
        AccountMeta::new(*payer, true),
        AccountMeta::new(card_pda, false),
        AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
    ];
    if !is_sol {
        accounts.push(AccountMeta::new_readonly(Address::new_from_array(*card.terms.mint), false));
        accounts.push(AccountMeta::new_readonly(*token_prog.ok_or(NO_TOKEN_PROG)?, false));
        accounts.push(AccountMeta::new(card_ata, false));
        accounts.push(AccountMeta::new_readonly(Address::new_from_array(*card.terms.reclaim_dest), false));
    }
    accounts.push(AccountMeta::new_readonly(pda::pool_config_pda(&pid, epoch).0, false));
    let funding_addr = if is_sol { card_pda } else { card_ata };
    Ok((Instruction::new_with_bytes(pid, &data, accounts), card_pda, funding_addr))
}

/// Parameters for `0x0D OpenDefiEscrow` (`SUITE_1IN_UNION`).
///
/// `router_accs_hash` is stored in the ticket and checked by `0x0E` against the router accounts
/// as the program sees them then. Take it with [`hash_router_spec`] over
/// [`normalize_router_accounts_for_hash`]`(router_accs, outer_writable, Some(&escrow_auth))`,
/// where `outer_writable` is the writable set of the settling transaction: a hash over the flags
/// as an aggregator listed them leaves the ticket open and unsettleable until it expires.
pub struct OpenDefiEscrowParams<'a> {
    pub pid: &'a Address,
    pub payer: &'a Address,
    pub epoch: u32,
    pub suite_id: u8,
    pub target_seq: u32,
    pub use_checkpoint: bool,
    pub live_next_seq: u32,
    pub live_nf_count: u32,
    pub nf1: [u8; 32],
    pub escrow_salt: [u8; 32],
    /// Whoever knows its preimage may cancel the ticket ([`SettleAction::Cancel`]).
    pub cancel_hash: [u8; 32],
    pub imt_wit1: &'a [u8],
    pub cm_chg: Option<Digest>,
    pub sb55: Option<([u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN])>,
    pub swap_in_amount: u64,
    pub relayer_fee: u64,
    pub min_out: u64,
    pub expiry_slot: u64,
    pub refund_leftover: bool,
    pub n_router: u8,
    pub src_asset_id: [Kb; 2],
    pub src_mint: &'a Address,
    pub src_tok_prog: &'a Address,
    pub escrow_src_ata: &'a Address,
    pub escrow_dst_ata: &'a Address,
    pub dst_asset_id: [Kb; 2],
    pub router_prog: &'a Address,
    pub router_ix_hash: [u8; 32],
    pub router_accs_hash: [u8; 32],
    pub rec_bundle: [u8; DEFI_REC_LEN],
    pub fee_ata: Option<&'a Address>,
    pub memo_page: Option<u32>,
    pub proof_buf: Option<(&'a Address, bool)>,
    pub proof_inline: &'a [u8],
    pub bound_relayer: Option<&'a Address>,
}

/// `0x0D OpenDefiEscrow` (TX 1 of 2-TX Heavy-DeFi Ticket, `SUITE_1IN_UNION`, optional `CheckpointRing`)
pub fn ix_open_defi_escrow(p: &OpenDefiEscrowParams<'_>) -> Built<Instruction> {
    let (ticket_pda, ticket_bump) = pda::defi_ticket_pda(p.pid, p.epoch, &p.nf1);
    let (esc_auth, esc_bump) = pda::escrow_auth_pda(p.pid, p.epoch, &p.nf1, &p.escrow_salt);
    let has_chg = p.cm_chg.is_some();
    let has_sb55 = p.sb55.is_some();

    let mut flags = 0u8;
    if p.proof_buf.is_some() { flags |= TKT_FLAG_PROOF_IN_ACC; }
    if has_chg { flags |= TKT_FLAG_HAS_CHG; }
    if has_sb55 { flags |= TKT_FLAG_HAS_SB55; }
    if p.refund_leftover { flags |= TKT_FLAG_REFUND_LEFTOVER; }
    if matches!(p.proof_buf, Some((_, true))) { flags |= TKT_FLAG_AUTO_CLOSE_PROOF; }
    if p.bound_relayer.is_some() { flags |= TKT_FLAG_BOUND_RELAYER; }
    if p.use_checkpoint { flags |= TKT_FLAG_USE_CHECKPOINT; }

    let mut data = Vec::with_capacity(576 + p.proof_inline.len());
    data.push(0x0D);
    data.push(p.suite_id);
    data.push(flags);
    data.push(ticket_bump);
    data.push(esc_bump);
    data.push(p.n_router);
    data.extend_from_slice(&p.target_seq.to_le_bytes());
    data.extend_from_slice(&p.swap_in_amount.to_le_bytes());
    data.extend_from_slice(&p.relayer_fee.to_le_bytes());
    data.extend_from_slice(&p.min_out.to_le_bytes());
    data.extend_from_slice(&p.expiry_slot.to_le_bytes());
    data.extend_from_slice(&len_u16(p.proof_inline.len())?.to_le_bytes());
    data.extend_from_slice(&len_u16(p.imt_wit1.len())?.to_le_bytes());
    data.extend_from_slice(&p.nf1);
    data.extend_from_slice(p.router_prog.as_ref());
    data.extend_from_slice(&p.router_ix_hash);
    data.extend_from_slice(&p.router_accs_hash);
    data.extend_from_slice(&p.rec_bundle);
    data.extend_from_slice(&p.escrow_salt);
    data.extend_from_slice(&p.cancel_hash);
    if let Some(c) = p.cm_chg {
        data.extend_from_slice(&digest_to_bytes(&c));
    }
    data.extend_from_slice(p.imt_wit1);
    data.extend_from_slice(p.proof_inline);
    if let Some((vt, sb)) = p.sb55 {
        data.extend_from_slice(&vt);
        data.extend_from_slice(&sb);
    }
    if let Some(br) = p.bound_relayer {
        data.extend_from_slice(br.as_ref());
    }

    let (pool, _) = pda::masp_pool_pda(p.pid, p.epoch);
    let (hist, _) = pda::root_hist_pda(p.pid, p.epoch);
    let (cfg, _) = pda::pool_config_pda(p.pid, p.epoch);
    let mut accounts = vec![
        AccountMeta::new(*p.payer, true),
        AccountMeta::new(pool, false),
        if has_chg { AccountMeta::new(hist, false) } else { AccountMeta::new_readonly(hist, false) },
        if has_sb55 { AccountMeta::new(cfg, false) } else { AccountMeta::new_readonly(cfg, false) },
        AccountMeta::new(pda::imt_shard_pda(p.pid, p.epoch, imt_shard_of(&p.nf1)).0, false),
        AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
        AccountMeta::new(ticket_pda, false),
        AccountMeta::new(pda::asset_vault_pda(p.pid, p.epoch, p.src_asset_id).0, false),
        AccountMeta::new_readonly(pda::vault_auth_pda(p.pid, p.epoch, p.src_asset_id).0, false),
        AccountMeta::new(pda::vault_ata_pda(p.pid, p.epoch, p.src_asset_id).0, false),
        AccountMeta::new_readonly(*p.src_mint, false),
        AccountMeta::new_readonly(*p.src_tok_prog, false),
        AccountMeta::new_readonly(esc_auth, false),
        AccountMeta::new(*p.escrow_src_ata, false),
        AccountMeta::new_readonly(*p.escrow_dst_ata, false),
        AccountMeta::new_readonly(pda::asset_vault_pda(p.pid, p.epoch, p.dst_asset_id).0, false),
    ];
    if p.use_checkpoint {
        accounts.push(AccountMeta::new_readonly(pda::checkpoint_ring_pda(p.pid, p.epoch).0, false));
    }
    if p.relayer_fee > 0 {
        accounts.push(AccountMeta::new(*p.fee_ata.ok_or(NO_FEE_DEST)?, false));
    }
    if has_chg {
        accounts.push(AccountMeta::new(pda::leaf_page_pda(p.pid, p.epoch, p.live_next_seq >> 8).0, false));
    }
    if has_sb55 {
        accounts.push(AccountMeta::new(pda::memo_page_pda(p.pid, p.epoch, p.memo_page.ok_or(NO_MEMO_PAGE)?).0, false));
    }
    let nfp1 = p.live_nf_count >> 8;
    accounts.push(AccountMeta::new(pda::nf_page_pda(p.pid, p.epoch, nfp1).0, false));
    if let Some((pbuf, ac)) = p.proof_buf {
        accounts.push(if ac { AccountMeta::new(*pbuf, false) } else { AccountMeta::new_readonly(*pbuf, false) });
    }
    Ok(Instruction::new_with_bytes(*p.pid, &data, accounts))
}

/// What `0x0E SettleDefiEscrow` does with an open ticket.
#[derive(Clone, Copy, Debug)]
pub enum SettleAction<'a> {
    /// Run the route the ticket was opened with (mode 0).
    Execute { router_prog: &'a Address, router_accs: &'a [AccountMeta], router_ix_data: &'a [u8] },
    /// Give the input back after the ticket expired (mode 1). Anybody may send it.
    RefundExpired,
    /// Give the input back at any time (mode 2). Only the owner knows the key ([`crate::EphemeralDefi::cancel_key`]).
    Cancel { cancel_key: &'a [u8; 32] },
}

/// `0x0E SettleDefiEscrow` (TX 2 of 2-TX Heavy-DeFi Ticket): runs the swap or refunds it.
///
/// For [`SettleAction::Execute`] the program hashes the router
/// accounts with the writable flags it sees and compares the result with the `router_accs_hash`
/// stored when the ticket was opened; a difference is refused with `7125`. The builder therefore
/// emits the router metas in normalised form ([`normalize_router_accounts_for_hash`] with this
/// instruction's own writable accounts and the escrow authority read-only), whatever flags were
/// passed in. The hash given to `0x0D` must have been taken over the same normalised accounts.
#[allow(clippy::too_many_arguments)]
pub fn ix_settle_defi_escrow(
    pid: &Address,
    payer: &Address,
    epoch: u32,
    nf1: &[u8; 32],
    escrow_salt: &[u8; 32],
    src_asset_id: [Kb; 2],
    src_mint: &Address,
    src_mint_writable: bool,
    src_tok_prog: &Address,
    escrow_src_ata: &Address,
    escrow_dst_ata: &Address,
    dst_asset_id: [Kb; 2],
    dst_mint: &Address,
    dst_mint_writable: bool,
    dst_tok_prog: &Address,
    live_next_seq: u32,
    refund_leftover: bool,
    memo_page1: u32,
    memo_page2: Option<u32>,
    action: SettleAction<'_>,
) -> Built<Instruction> {
    let (ticket_pda, _) = pda::defi_ticket_pda(pid, epoch, nf1);
    let (esc_auth, _) = pda::escrow_auth_pda(pid, epoch, nf1, escrow_salt);
    let lp1 = live_next_seq >> 8;

    let mut accounts = vec![
        AccountMeta::new(*payer, true),
        AccountMeta::new(pda::masp_pool_pda(pid, epoch).0, false),
        AccountMeta::new(pda::root_hist_pda(pid, epoch).0, false),
        AccountMeta::new(pda::pool_config_pda(pid, epoch).0, false),
        AccountMeta::new(ticket_pda, false),
        AccountMeta::new(pda::asset_vault_pda(pid, epoch, src_asset_id).0, false),
        AccountMeta::new(pda::vault_ata_pda(pid, epoch, src_asset_id).0, false),
        if src_mint_writable { AccountMeta::new(*src_mint, false) } else { AccountMeta::new_readonly(*src_mint, false) },
        AccountMeta::new_readonly(*src_tok_prog, false),
        AccountMeta::new_readonly(esc_auth, false),
        AccountMeta::new(*escrow_src_ata, false),
        AccountMeta::new(*escrow_dst_ata, false),
        AccountMeta::new(pda::asset_vault_pda(pid, epoch, dst_asset_id).0, false),
        AccountMeta::new(pda::vault_ata_pda(pid, epoch, dst_asset_id).0, false),
        if dst_mint_writable { AccountMeta::new(*dst_mint, false) } else { AccountMeta::new_readonly(*dst_mint, false) },
        AccountMeta::new_readonly(*dst_tok_prog, false),
        AccountMeta::new(pda::leaf_page_pda(pid, epoch, lp1).0, false),
        AccountMeta::new(pda::memo_page_pda(pid, epoch, memo_page1).0, false),
    ];

    let mut data = vec![0x0E];
    match action {
        SettleAction::Execute { router_prog, router_accs, router_ix_data } => {
            router_len(router_accs)?;
            data.push(0);
            data.push(u8::from(memo_page2.is_some()));
            data.extend_from_slice(router_ix_data);
            if refund_leftover && (live_next_seq & 255) == 255 {
                accounts.push(AccountMeta::new(pda::leaf_page_pda(pid, epoch, lp1 + 1).0, false));
            }
            if let Some(mp2) = memo_page2 {
                accounts.push(AccountMeta::new(pda::memo_page_pda(pid, epoch, mp2).0, false));
            }
            accounts.push(AccountMeta::new_readonly(*router_prog, false));
            let router_at = accounts.len();
            accounts.extend_from_slice(router_accs);
            normalize_router_metas_in_place(&mut accounts, router_at, router_accs.len(), &esc_auth);
        }
        SettleAction::RefundExpired => data.push(1),
        SettleAction::Cancel { cancel_key } => {
            data.push(2);
            data.extend_from_slice(cancel_key);
        }
    }
    Ok(Instruction::new_with_bytes(*pid, &data, accounts))
}

/// `0x0F CardPay` (`924 B`): one transaction, no per-tap rent. `proof` comes from `SpendingCard::sign_tap`.
#[allow(clippy::too_many_arguments)]
pub fn ix_card_pay(
    pid: &Address,
    payer: &Address,
    card_pda: &Address,
    asset_kind: u8,
    card_ata: Option<&Address>,
    mint: Option<&Address>,
    mint_writable: bool,
    token_prog: Option<&Address>,
    recipient: &Address,
    fee_dest: Option<&Address>,
    flags: u8,
    leaf_idx: u16,
    amount: u64,
    fee: u64,
    expiry_slot: u64,
    proof: &[u8; CARD_PROOF_LEN],
) -> Built<Instruction> {
    let mut data = Vec::with_capacity(28 + CARD_PROOF_LEN);
    data.push(0x0F);
    data.push(flags);
    data.extend_from_slice(&leaf_idx.to_le_bytes());
    data.extend_from_slice(&amount.to_le_bytes());
    data.extend_from_slice(&fee.to_le_bytes());
    data.extend_from_slice(&expiry_slot.to_le_bytes());
    data.extend_from_slice(proof);

    let mut accounts = vec![AccountMeta::new(*payer, true), AccountMeta::new(*card_pda, false)];
    if asset_kind != ASSET_NATIVE_SOL {
        accounts.push(AccountMeta::new(*card_ata.ok_or(NO_CARD_ATA)?, false));
        // Closing a Token-2022 Card may harvest a withheld fee to the mint, which a stranger can cause at any time.
        let harvests = flags & CARD_FLAG_CLOSE_CARD != 0 && token_prog.is_some_and(|p| p.as_array() == &TOKEN_2022_PROGRAM_ID);
        accounts.push(if mint_writable || harvests {
            AccountMeta::new(*mint.ok_or(NO_MINT)?, false)
        } else {
            AccountMeta::new_readonly(*mint.ok_or(NO_MINT)?, false)
        });
        accounts.push(AccountMeta::new_readonly(*token_prog.ok_or(NO_TOKEN_PROG)?, false));
    }
    accounts.push(AccountMeta::new(*recipient, false));
    if fee > 0 {
        accounts.push(AccountMeta::new(*fee_dest.ok_or(NO_FEE_DEST)?, false));
    }
    Ok(Instruction::new_with_bytes(*pid, &data, accounts))
}

/// `0x10 AdminControl` (action `0..=4`)
pub fn ix_admin_control(
    pid: &Address,
    signer: &Address,
    epoch: u32,
    action: u8,
    extra_data: &[u8],
    asset_vault_opt: Option<&Address>,
) -> Instruction {
    let (cfg, _) = pda::pool_config_pda(pid, epoch);
    let mut data = Vec::with_capacity(6 + extra_data.len());
    data.push(0x10);
    data.push(action);
    data.extend_from_slice(&epoch.to_le_bytes());
    data.extend_from_slice(extra_data);
    let mut accounts = vec![AccountMeta::new(*signer, true), AccountMeta::new(cfg, false)];
    if let Some(v) = asset_vault_opt {
        accounts.push(AccountMeta::new(*v, false));
    }
    Instruction::new_with_bytes(*pid, &data, accounts)
}

/// `0x11 CardReclaim` (`mode=0`: `578 B` stateless deterministic cold-seed reclaim; `mode=1`: `2 B` inactivity timeout)
#[allow(clippy::too_many_arguments)]
pub fn ix_card_reclaim(
    pid: &Address,
    payer: &Address,
    card_pda: &Address,
    asset_kind: u8,
    card_ata: Option<&Address>,
    mint: Option<&Address>,
    mint_writable: bool,
    token_prog: Option<&Address>,
    reclaim_dest: &Address,
    cold_sig: Option<&[u8; CARD_RECLAIM_SIG_LEN]>,
) -> Built<Instruction> {
    let mut data = Vec::with_capacity(2 + CARD_RECLAIM_SIG_LEN);
    data.push(0x11);
    if let Some(sig) = cold_sig {
        data.push(0);
        data.extend_from_slice(sig);
    } else {
        data.push(1);
    }
    let mut accounts = vec![AccountMeta::new(*payer, true), AccountMeta::new(*card_pda, false)];
    if asset_kind != ASSET_NATIVE_SOL {
        accounts.push(AccountMeta::new(*card_ata.ok_or(NO_CARD_ATA)?, false));
        // Closing a Token-2022 Card may harvest a withheld fee to the mint, which a stranger can cause at any time.
        let harvests = token_prog.is_some_and(|p| p.as_array() == &TOKEN_2022_PROGRAM_ID);
        accounts.push(if mint_writable || harvests {
            AccountMeta::new(*mint.ok_or(NO_MINT)?, false)
        } else {
            AccountMeta::new_readonly(*mint.ok_or(NO_MINT)?, false)
        });
        accounts.push(AccountMeta::new_readonly(*token_prog.ok_or(NO_TOKEN_PROG)?, false));
    }
    accounts.push(AccountMeta::new(*reclaim_dest, false));
    Ok(Instruction::new_with_bytes(*pid, &data, accounts))
}

/// `0x11 CardReclaim` `mode=2` (`188 B`): sends SOL that reached a Card after it was closed to the Card's `reclaim_dest`.
///
/// Anyone may submit it. The Card's address commits to every value in `card`, so the program accepts only the Card's own
/// `reclaim_dest`.
pub fn ix_card_sweep_closed(payer: &Address, card: &CardPublic<'_>) -> Instruction {
    let (card_pda, card_bump) = card.pda();
    let mut data = Vec::with_capacity(CARD_SWEEP_CLOSED_LEN);
    data.extend_from_slice(&[0x11, 2, card_bump, card.terms.asset_kind]);
    data.extend_from_slice(card.card_id);
    data.extend_from_slice(card.terms.mint);
    data.extend_from_slice(card.wots_root);
    data.extend_from_slice(card.recovery_root);
    data.extend_from_slice(&card.terms.inactivity_slots.to_le_bytes());
    data.extend_from_slice(card.terms.cluster_id);
    data.extend_from_slice(card.hint);
    let accounts = vec![
        AccountMeta::new(*payer, true),
        AccountMeta::new(card_pda, false),
        AccountMeta::new(Address::new_from_array(*card.terms.reclaim_dest), false),
    ];
    Instruction::new_with_bytes(Address::new_from_array(*card.terms.program_id), &data, accounts)
}

/// `0x12 CardSwap` (`926 + router_ix.len()` B): swaps the money of a Card through another program (`<= 64` router accounts).
///
/// The card signature binds `router_accs_hash`. Take it with [`hash_router_spec`] over
/// [`normalize_router_accounts_for_hash`]`(router_accs, outer_writable, Some(card_pda))`: the
/// program hashes the flags it sees, with the card PDA read-only in every occurrence. The builder
/// emits the router metas in that normalised form, whatever flags were passed in.
#[allow(clippy::too_many_arguments)]
pub fn ix_card_swap(
    pid: &Address,
    payer: &Address,
    card_pda: &Address,
    card_ata: &Address,
    dst_ata: &Address,
    src_mint: &Address,
    src_mint_writable: bool,
    src_tok_prog: &Address,
    dst_mint: &Address,
    dst_tok_prog: &Address,
    router_prog: &Address,
    router_accs: &[AccountMeta],
    flags: u8,
    leaf_idx: u16,
    max_in: u64,
    min_out: u64,
    expiry_slot: u64,
    proof: &[u8; CARD_PROOF_LEN],
    router_ix_data: &[u8],
) -> Built<Instruction> {
    router_len(router_accs)?;
    let mut data = Vec::with_capacity(30 + CARD_PROOF_LEN + router_ix_data.len());
    data.push(0x12);
    data.push(flags);
    data.extend_from_slice(&leaf_idx.to_le_bytes());
    data.extend_from_slice(&max_in.to_le_bytes());
    data.extend_from_slice(&min_out.to_le_bytes());
    data.extend_from_slice(&expiry_slot.to_le_bytes());
    data.extend_from_slice(&len_u16(router_ix_data.len())?.to_le_bytes());
    data.extend_from_slice(proof);
    data.extend_from_slice(router_ix_data);

    let mut accounts = vec![
        AccountMeta::new(*payer, true),
        AccountMeta::new(*card_pda, false),
        AccountMeta::new(*card_ata, false),
        AccountMeta::new(*dst_ata, false),
        if src_mint_writable {
            AccountMeta::new(*src_mint, false)
        } else {
            AccountMeta::new_readonly(*src_mint, false)
        },
        AccountMeta::new_readonly(*src_tok_prog, false),
        AccountMeta::new_readonly(*dst_mint, false),
        AccountMeta::new_readonly(*dst_tok_prog, false),
        AccountMeta::new_readonly(*router_prog, false),
    ];
    let router_at = accounts.len();
    accounts.extend_from_slice(router_accs);
    normalize_router_metas_in_place(&mut accounts, router_at, router_accs.len(), card_pda);
    Ok(Instruction::new_with_bytes(*pid, &data, accounts))
}

/// Parameters of [`ix_card_swap_reshield`].
pub struct CardSwapReshieldParams<'a> {
    pub pid: &'a Address,
    pub payer: &'a Address,
    pub card_pda: &'a Address,
    pub card_ata: &'a Address,
    pub src_mint: &'a Address,
    pub src_mint_writable: bool,
    pub src_tok_prog: &'a Address,
    pub dst_asset: AssetRef,
    pub dst_tok_prog: &'a Address,
    pub router_prog: &'a Address,
    pub router_accs: &'a [AccountMeta],
    pub flags: u8,
    pub leaf_idx: u16,
    pub max_in: u64,
    pub min_out: u64,
    pub expiry_slot: u64,
    pub proof: &'a [u8; CARD_PROOF_LEN],
    pub router_ix_data: &'a [u8],
    pub epoch: u32,
    pub owner_pk: &'a Digest,
    pub rho: &'a Digest,
    pub defi_nonce: [u8; 12],
    pub view_tag: [u8; VIEW_TAG_LEN],
    pub mask_16: [u8; 16],
    pub leaf_page_id: u32,
    pub memo_page_id: u32,
    pub deposit_attester: Option<&'a Address>,
}

/// `0x12 CardSwap` with `CARD_FLAG_RE_SHIELD = 0x04` (`926 + router_ix.len() + 100` B): the output of the swap goes into the
/// pool, as a note for the amount that arrived, with a memo from which the wallet finds it again.
pub fn ix_card_swap_reshield(p: &CardSwapReshieldParams<'_>) -> Built<Instruction> {
    if (p.flags & CARD_FLAG_RE_SHIELD) == 0 || (p.flags & !0x07) != 0 {
        return Err("a swap into the pool needs CARD_FLAG_RE_SHIELD (0x04) in its signed flags (0x04..=0x07)");
    }
    let n_router = router_len(p.router_accs)?;
    if p.dst_asset.is_native_sol() || !p.dst_asset.is_possible() {
        return Err("a Card swap pays out a token");
    }
    let dst_asset_id = p.dst_asset.id();
    let (masp_pool, _) = pda::masp_pool_pda(p.pid, p.epoch);
    let (root_hist, _) = pda::root_hist_pda(p.pid, p.epoch);
    let (pool_cfg, _) = pda::pool_config_pda(p.pid, p.epoch);
    let (dst_vault, _) = pda::asset_vault_pda(p.pid, p.epoch, dst_asset_id);
    let (dst_vata, _) = pda::vault_ata_pda(p.pid, p.epoch, dst_asset_id);
    let (leaf_page, _) = pda::leaf_page_pda(p.pid, p.epoch, p.leaf_page_id);
    let (memo_page, _) = pda::memo_page_pda(p.pid, p.epoch, p.memo_page_id);

    let flags = p.flags;
    let mut data = Vec::with_capacity(30 + CARD_PROOF_LEN + p.router_ix_data.len() + CARD_RESHIELD_TAIL_LEN);
    data.push(0x12);
    data.push(flags);
    data.extend_from_slice(&p.leaf_idx.to_le_bytes());
    data.extend_from_slice(&p.max_in.to_le_bytes());
    data.extend_from_slice(&p.min_out.to_le_bytes());
    data.extend_from_slice(&p.expiry_slot.to_le_bytes());
    data.extend_from_slice(&len_u16(p.router_ix_data.len())?.to_le_bytes());
    data.extend_from_slice(p.proof);
    data.extend_from_slice(p.router_ix_data);
    data.push(n_router);
    data.extend_from_slice(&p.epoch.to_le_bytes());
    data.extend_from_slice(&digest_to_bytes(p.owner_pk));
    data.extend_from_slice(&digest_to_bytes(p.rho));
    data.extend_from_slice(&p.defi_nonce);
    data.extend_from_slice(&p.view_tag);
    data.extend_from_slice(&p.mask_16);

    let mut accounts = vec![
        AccountMeta::new(*p.payer, true),
        AccountMeta::new(*p.card_pda, false),
        AccountMeta::new(*p.card_ata, false),
        AccountMeta::new(dst_vata, false),
        if p.src_mint_writable {
            AccountMeta::new(*p.src_mint, false)
        } else {
            AccountMeta::new_readonly(*p.src_mint, false)
        },
        AccountMeta::new_readonly(*p.src_tok_prog, false),
        AccountMeta::new_readonly(Address::new_from_array(p.dst_asset.mint), false),
        AccountMeta::new_readonly(*p.dst_tok_prog, false),
        AccountMeta::new_readonly(*p.router_prog, false),
    ];
    let router_at = accounts.len();
    accounts.extend_from_slice(p.router_accs);
    normalize_router_metas_in_place(&mut accounts, router_at, p.router_accs.len(), p.card_pda);
    accounts.push(AccountMeta::new(masp_pool, false));
    accounts.push(AccountMeta::new(root_hist, false));
    accounts.push(AccountMeta::new(pool_cfg, false));
    accounts.push(AccountMeta::new(dst_vault, false));
    accounts.push(AccountMeta::new(leaf_page, false));
    accounts.push(AccountMeta::new(memo_page, false));
    if let Some(att) = p.deposit_attester {
        accounts.push(AccountMeta::new_readonly(*att, true));
    }
    Ok(Instruction::new_with_bytes(*p.pid, &data, accounts))
}

/// Parameters for `0x13 StartResumableSpend` (TX A of Zero-Conjecture 2-Stage Resumable Verification).
pub struct StartResumableSpendParams<'a> {
    pub pid: &'a Address,
    pub payer: &'a Address,
    pub epoch: u32,
    pub suite_id: u8,
    pub pstate_nonce: u64,
    pub ttl_slots: u64,
    pub target_seq: Option<u32>,
    pub use_checkpoint: bool,
    pub nf1: [u8; 32],
    pub nf2: Option<[u8; 32]>,
    pub cm_chg: Option<Digest>,
    pub cm_bob: Option<Digest>,
    pub pub_amount: u64,
    pub relayer_fee: u64,
    pub asset_id: [Kb; 2],
    pub recipient: Option<&'a Address>,
    pub fee_dest: Option<&'a Address>,
    pub sb55: Option<(&'a [u8; VIEW_TAG_LEN], &'a [u8; SELF_BACKUP_LEN])>,
    pub bob_ch55: Option<(&'a [u8; VIEW_TAG_LEN], &'a [u8; SELF_BACKUP_LEN])>,
    pub bob_xwing: Option<&'a [u8; STEALTH_XWING_MAIL_LEN]>,
    pub proof_buf: &'a Address,
    pub bound_relayer: Option<&'a Address>,
    pub valid_until_slot: Option<u64>,
}

/// `0x13 StartResumableSpend` builder (TX A — runs `verify_audren_stage1` and creates authenticated `ProofState` PDA).
pub fn ix_start_resumable_spend(p: &StartResumableSpendParams<'_>) -> Built<(Instruction, Address)> {
    let is_2in = p.suite_id == SUITE_2IN_UNION;
    let has_chg = p.cm_chg.is_some();
    let has_bob = p.cm_bob.is_some();
    let has_sb55 = p.sb55.is_some();
    let has_bob_ch55 = p.bob_ch55.is_some();
    let has_bob_xwing = p.bob_xwing.is_some();
    let (pstate, pstate_bump) = pda::proof_state_pda(p.pid, p.payer, p.pstate_nonce);

    let mut flags = 0u8;
    if has_chg { flags |= SPEND_FLAG_HAS_CHG; }
    if has_bob { flags |= SPEND_FLAG_HAS_BOB; }
    if has_sb55 { flags |= SPEND_FLAG_HAS_SB55; }
    if has_bob_ch55 { flags |= SPEND_FLAG_HAS_BOB_CH55; }
    if has_bob_xwing { flags |= SPEND_FLAG_HAS_BOB_XWING; }
    if p.bound_relayer.is_some() { flags |= SPEND_FLAG_BOUND_RELAYER; }

    let mut ext_flags = 0u8;
    if p.pub_amount > 0 { ext_flags |= SPEND_EXT_HAS_PUB_AMOUNT; }
    if p.relayer_fee > 0 { ext_flags |= SPEND_EXT_HAS_RELAYER_FEE; }
    if p.target_seq.is_some() { ext_flags |= SPEND_EXT_HAS_TARGET_SEQ; }
    if p.use_checkpoint { ext_flags |= SPEND_EXT_USE_CHECKPOINT; }
    if p.valid_until_slot.is_some() { ext_flags |= SPEND_EXT_HAS_VALID_UNTIL; }

    let mut data = Vec::with_capacity(328);
    data.push(0x13);
    data.push(p.suite_id);
    data.push(flags);
    data.push(ext_flags);
    data.extend_from_slice(&p.pstate_nonce.to_le_bytes());
    data.push(pstate_bump);
    data.extend_from_slice(&p.ttl_slots.to_le_bytes());
    data.extend_from_slice(&p.nf1);
    if let Some(ts) = p.target_seq {
        data.extend_from_slice(&ts.to_le_bytes());
    }
    if let Some(vus) = p.valid_until_slot {
        data.extend_from_slice(&vus.to_le_bytes());
    }
    if p.pub_amount > 0 {
        data.extend_from_slice(&p.pub_amount.to_le_bytes());
    }
    if p.relayer_fee > 0 {
        data.extend_from_slice(&p.relayer_fee.to_le_bytes());
    }
    if is_2in {
        data.extend_from_slice(&p.nf2.ok_or("a two-input spend needs both nullifiers")?);
    }
    if let Some(c) = p.cm_chg {
        data.extend_from_slice(&digest_to_bytes(&c));
    }
    if let Some(c) = p.cm_bob {
        data.extend_from_slice(&digest_to_bytes(&c));
    }
    if p.pub_amount > 0 {
        data.extend_from_slice(p.recipient.ok_or(NO_RECIPIENT)?.as_ref());
    }
    if p.relayer_fee > 0 {
        data.extend_from_slice(p.fee_dest.ok_or(NO_FEE_DEST)?.as_ref());
    }
    if let Some((vt, sb)) = p.sb55 {
        data.extend_from_slice(&sha256_slices(&[vt, sb]));
    }
    if let Some((vt, ch)) = p.bob_ch55 {
        data.extend_from_slice(&sha256_slices(&[b"CH|", vt, ch]));
    } else if let Some(mail) = p.bob_xwing {
        data.extend_from_slice(&sha256_slices(&[b"XW|", mail]));
    }
    if let Some(br) = p.bound_relayer {
        data.extend_from_slice(br.as_ref());
    }

    let hist_or_ckpt = if p.use_checkpoint {
        pda::checkpoint_ring_pda(p.pid, p.epoch).0
    } else {
        pda::root_hist_pda(p.pid, p.epoch).0
    };
    let mut accounts = vec![
        AccountMeta::new(*p.payer, true),
        AccountMeta::new_readonly(pda::masp_pool_pda(p.pid, p.epoch).0, false),
        AccountMeta::new_readonly(hist_or_ckpt, false),
        AccountMeta::new_readonly(pda::pool_config_pda(p.pid, p.epoch).0, false),
        AccountMeta::new_readonly(*p.proof_buf, false),
        AccountMeta::new(pstate, false),
        AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
    ];
    if p.pub_amount.saturating_add(p.relayer_fee) > 0 {
        accounts.push(AccountMeta::new_readonly(pda::asset_vault_pda(p.pid, p.epoch, p.asset_id).0, false));
    }
    Ok((Instruction::new_with_bytes(*p.pid, &data, accounts), pstate))
}

/// Parameters for `0x14 FinishResumableSpend` (TX B of Zero-Conjecture 2-Stage Resumable Verification).
pub struct FinishResumableSpendParams<'a> {
    pub pid: &'a Address,
    pub payer: &'a Address,
    pub epoch: u32,
    pub suite_id: u8,
    pub proof_state: &'a Address,
    pub proof_buf: &'a Address,
    pub auto_close_proof: bool,
    pub live_next_seq: u32,
    pub live_nf_count: u32,
    pub nf1: [u8; 32],
    pub imt_wit1: &'a [u8],
    pub nf2: Option<([u8; 32], &'a [u8])>,
    pub has_chg: bool,
    pub has_bob: bool,
    pub pub_amount: u64,
    pub relayer_fee: u64,
    pub asset_kind: u8,
    pub asset_id: [Kb; 2],
    pub mint: Option<&'a Address>,
    pub token_prog: Option<&'a Address>,
    pub recipient: Option<&'a Address>,
    pub fee_dest: Option<&'a Address>,
    pub sb55: Option<([u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN])>,
    pub bob_ch55: Option<([u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN])>,
    pub bob_xwing: Option<&'a [u8; STEALTH_XWING_MAIL_LEN]>,
    pub memo_page1: Option<u32>,
    pub memo_page2: Option<u32>,
    pub ct_page: Option<u32>,
}

/// `0x14 FinishResumableSpend` builder (TX B — runs `verify_audren_stage2`, inserts fresh IMT witnesses & `NullifierPage`s, settles outputs, & closes `ProofState`).
pub fn ix_finish_resumable_spend(p: &FinishResumableSpendParams<'_>) -> Built<Instruction> {
    let is_2in = p.suite_id == SUITE_2IN_UNION;
    let has_sb55 = p.sb55.is_some();
    let has_bob_ch55 = p.bob_ch55.is_some();
    let has_bob_xwing = p.bob_xwing.is_some();
    let mut fin_flags = 0u8;
    if p.auto_close_proof { fin_flags |= FINISH_FLAG_AUTO_CLOSE_PROOF; }
    if p.memo_page2.is_some() { fin_flags |= FINISH_FLAG_HAS_MEMO_PAGE2; }

    if p.nf2.is_some() != is_2in {
        return Err("a two-input spend needs both nullifiers, a one-input spend exactly one");
    }
    let (nf2_opt, wit2): (Option<[u8; 32]>, &[u8]) = match p.nf2 {
        Some((n, w)) => (Some(n), w),
        None => (None, &[]),
    };
    let mut data = Vec::with_capacity(6 + p.imt_wit1.len() + wit2.len() + 128);
    data.push(0x14);
    data.push(fin_flags);
    data.extend_from_slice(&len_u16(p.imt_wit1.len())?.to_le_bytes());
    data.extend_from_slice(&len_u16(wit2.len())?.to_le_bytes());
    data.extend_from_slice(p.imt_wit1);
    data.extend_from_slice(wit2);
    if let Some((vt, sb)) = p.sb55 {
        data.extend_from_slice(&vt);
        data.extend_from_slice(&sb);
    }
    if let Some((vt, ch)) = p.bob_ch55 {
        data.extend_from_slice(&vt);
        data.extend_from_slice(&ch);
    }
    if let Some(mail) = p.bob_xwing {
        data.extend_from_slice(mail);
    }

    let pool_w = p.has_chg || p.has_bob;
    let cfg_w = has_sb55 || has_bob_ch55 || has_bob_xwing;
    let (pool, _) = pda::masp_pool_pda(p.pid, p.epoch);
    let (hist, _) = pda::root_hist_pda(p.pid, p.epoch);
    let (cfg, _) = pda::pool_config_pda(p.pid, p.epoch);
    let (imt1, _) = pda::imt_shard_pda(p.pid, p.epoch, imt_shard_of(&p.nf1));

    let mut accounts = vec![
        AccountMeta::new(*p.payer, true),
        AccountMeta::new(pool, false),
        if pool_w { AccountMeta::new(hist, false) } else { AccountMeta::new_readonly(hist, false) },
        if cfg_w { AccountMeta::new(cfg, false) } else { AccountMeta::new_readonly(cfg, false) },
        AccountMeta::new(*p.proof_state, false),
        if p.auto_close_proof { AccountMeta::new(*p.proof_buf, false) } else { AccountMeta::new_readonly(*p.proof_buf, false) },
        AccountMeta::new(imt1, false),
        AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
    ];
    if let Some(nf2) = nf2_opt {
        let shard2 = imt_shard_of(&nf2);
        if shard2 != imt_shard_of(&p.nf1) {
            accounts.push(AccountMeta::new(pda::imt_shard_pda(p.pid, p.epoch, shard2).0, false));
        }
    }
    if p.pub_amount.saturating_add(p.relayer_fee) > 0 {
        let (vault, _) = pda::asset_vault_pda(p.pid, p.epoch, p.asset_id);
        let (vauth, _) = pda::vault_auth_pda(p.pid, p.epoch, p.asset_id);
        accounts.push(AccountMeta::new(vault, false));
        accounts.push(if p.asset_kind == ASSET_NATIVE_SOL {
            AccountMeta::new(vauth, false)
        } else {
            AccountMeta::new_readonly(vauth, false)
        });
        if p.asset_kind != ASSET_NATIVE_SOL {
            accounts.push(AccountMeta::new(pda::vault_ata_pda(p.pid, p.epoch, p.asset_id).0, false));
            accounts.push(AccountMeta::new_readonly(*p.mint.ok_or(NO_MINT)?, false));
            accounts.push(AccountMeta::new_readonly(*p.token_prog.ok_or(NO_TOKEN_PROG)?, false));
        }
        if p.pub_amount > 0 {
            accounts.push(AccountMeta::new(*p.recipient.ok_or(NO_RECIPIENT)?, false));
        }
        if p.relayer_fee > 0 {
            accounts.push(AccountMeta::new(*p.fee_dest.ok_or(NO_FEE_DEST)?, false));
        }
    }
    if p.has_chg || p.has_bob {
        let lp1 = p.live_next_seq >> 8;
        accounts.push(AccountMeta::new(pda::leaf_page_pda(p.pid, p.epoch, lp1).0, false));
        if p.has_chg && p.has_bob && (p.live_next_seq & 255) == 255 {
            accounts.push(AccountMeta::new(pda::leaf_page_pda(p.pid, p.epoch, lp1 + 1).0, false));
        }
    }
    if has_sb55 || has_bob_ch55 {
        let mp1 = p.memo_page1.ok_or(NO_MEMO_PAGE)?;
        accounts.push(AccountMeta::new(pda::memo_page_pda(p.pid, p.epoch, mp1).0, false));
        if let Some(mp2) = p.memo_page2 {
            accounts.push(AccountMeta::new(pda::memo_page_pda(p.pid, p.epoch, mp2).0, false));
        }
    }
    if has_bob_xwing {
        let cp = p.ct_page.ok_or(NO_CT_PAGE)?;
        accounts.push(AccountMeta::new(pda::ct_page_pda(p.pid, p.epoch, cp).0, false));
    }
    let nfp1 = p.live_nf_count >> 8;
    accounts.push(AccountMeta::new(pda::nf_page_pda(p.pid, p.epoch, nfp1).0, false));
    if is_2in && (p.live_nf_count & 255) == 255 {
        accounts.push(AccountMeta::new(pda::nf_page_pda(p.pid, p.epoch, nfp1 + 1).0, false));
    }
    Ok(Instruction::new_with_bytes(*p.pid, &data, accounts))
}

/// `0x15 CloseProofState` (`1 B`) — refunds 100% `ProofState` rent if TX B was aborted or expired.
pub fn ix_close_proof_state(pid: &Address, payer: &Address, proof_state: &Address) -> Instruction {
    Instruction::new_with_bytes(
        *pid,
        &[0x15],
        vec![AccountMeta::new(*payer, true), AccountMeta::new(*proof_state, false)],
    )
}

/// `0x16 PinCheckpoint` (`1 B`) — permissionless time-spaced pin of active forest peaks into `CheckpointRing`.
pub fn ix_pin_checkpoint(pid: &Address, epoch: u32) -> Instruction {
    Instruction::new_with_bytes(
        *pid,
        &[0x16],
        vec![
            AccountMeta::new_readonly(pda::masp_pool_pda(pid, epoch).0, false),
            AccountMeta::new_readonly(pda::pool_config_pda(pid, epoch).0, false),
            AccountMeta::new(pda::checkpoint_ring_pda(pid, epoch).0, false),
        ],
    )
}

/// `0x17 FoldNullifiers`: moves the oldest pending nullifiers of a shard into its tree. Anybody may send it; it needs no
/// signer besides the fee payer, and a witness that is no longer the next one is skipped.
///
/// `witnesses` comes from [`crate::trees::fold_witnesses`]. Set a compute budget of
/// `audren_core::CU_LIMIT_FOLD_NULLIFIERS` for each witness.
pub fn ix_fold_nullifiers(pid: &Address, epoch: u32, shard: u8, witnesses: &[Vec<u8>]) -> Built<Instruction> {
    if usize::from(shard) >= IMT_SHARDS {
        return Err("a nullifier shard is 0 to 63");
    }
    if witnesses.is_empty() {
        return Err("there is nothing to fold");
    }
    if witnesses.iter().any(|w| imt_witness_len_at(w) != Some(w.len())) {
        return Err("a nullifier witness has the wrong length");
    }
    let mut data = Vec::with_capacity(7 + witnesses.iter().map(Vec::len).sum::<usize>());
    data.push(0x17);
    data.extend_from_slice(&epoch.to_le_bytes());
    data.push(shard);
    data.push(len_u8(witnesses.len())?);
    for w in witnesses {
        data.extend_from_slice(w);
    }
    Ok(Instruction::new_with_bytes(*pid, &data, vec![AccountMeta::new(pda::imt_shard_pda(pid, epoch, shard).0, false)]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use audren_core::XWING_PK_LEN;
    use audren_prover::AudrenIdentity;

    fn key(b: u8) -> Address {
        Address::new_from_array([b; 32])
    }

    /// `sha256(keys || flags)` over the flags exactly as listed: what a caller that hashes an
    /// aggregator's account list by hand computes.
    fn hash_as_listed(accs: &[AccountMeta]) -> [u8; 32] {
        let keys: Vec<u8> = accs.iter().flat_map(|a| a.pubkey.as_ref().to_vec()).collect();
        let flags: Vec<u8> = accs.iter().map(|a| u8::from(a.is_writable)).collect();
        sha256_slices(&[&keys, &flags])
    }

    #[test]
    fn router_accounts_are_normalised_to_the_flags_the_program_sees() {
        let (pool, vault, mint, authority, token_prog) = (key(1), key(2), key(3), key(4), key(5));
        // One account listed four times: writable once, read-only three times.
        let listed = vec![
            AccountMeta::new(pool, false),
            AccountMeta::new_readonly(pool, false),
            AccountMeta::new(authority, true),
            AccountMeta::new_readonly(pool, false),
            AccountMeta::new_readonly(vault, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new_readonly(pool, false),
            AccountMeta::new_readonly(authority, false),
            AccountMeta::new_readonly(token_prog, false),
        ];
        let flags = |accs: &[AccountMeta]| accs.iter().map(|a| a.is_writable).collect::<Vec<_>>();

        // Writable in any position of the list means writable in every position.
        let n = normalize_router_accounts_for_hash(&listed, &[], None);
        assert_eq!(flags(&n), [true, true, true, true, false, false, true, true, false]);
        assert!(n.iter().all(|a| !a.is_signer), "the program signs for the authority");
        assert_eq!(n.iter().map(|a| a.pubkey).collect::<Vec<_>>(), listed.iter().map(|a| a.pubkey).collect::<Vec<_>>());

        // Accounts the rest of the transaction marks writable are writable here too.
        let n = normalize_router_accounts_for_hash(&listed, &[mint, key(9)], None);
        assert_eq!(flags(&n), [true, true, true, true, false, true, true, true, false]);

        // The CPI authority is read-only in every occurrence, whatever the route or the
        // transaction say about it.
        let n = normalize_router_accounts_for_hash(&listed, &[mint, authority], Some(&authority));
        assert_eq!(flags(&n), [true, true, false, true, false, true, true, false, false]);

        // Idempotent.
        assert_eq!(normalize_router_accounts_for_hash(&n, &[mint, authority], Some(&authority)), n);
        assert_eq!(normalize_router_accounts_for_hash(&n, &[], Some(&authority)), n);
    }

    #[test]
    fn router_hashes_treat_a_repeated_account_as_the_program_does() {
        let (pool, vault) = (key(1), key(2));
        let listed = vec![
            AccountMeta::new(pool, false),
            AccountMeta::new_readonly(pool, false),
            AccountMeta::new_readonly(vault, false),
            AccountMeta::new_readonly(pool, false),
            AccountMeta::new_readonly(pool, false),
        ];
        let normalized = normalize_router_accounts_for_hash(&listed, &[], None);
        let on_chain = hash_as_listed(&normalized);
        assert_ne!(hash_as_listed(&listed), on_chain, "the flags as listed are not what the program hashes");
        assert_eq!(hash_router_spec(b"route", &listed).1, on_chain);
        assert_eq!(hash_router_spec(b"route", &normalized).1, on_chain);

        let ctx = |accs: &[AccountMeta]| {
            compute_defi_ctx(
                &key(10), 0, 0, 0, u32::MAX, 1, 0, 1, &key(11), &key(12), &key(13), &key(14),
                &[0u8; DEFI_REC_LEN], None, &key(15), b"route", accs, None, None, None, &[3; 32],
            )
        };
        assert_eq!(ctx(&listed), ctx(&normalized));
        let mut other_flag = normalized.clone();
        other_flag[2].is_writable = true;
        assert_ne!(ctx(&other_flag), ctx(&normalized));
        assert_ne!(hash_router_spec(b"route", &other_flag).1, on_chain);
    }

    #[test]
    fn cpi_builders_emit_router_metas_in_normalised_form() {
        let (pid, payer, nf1, escrow_salt) = (key(20), key(21), [7u8; 32], [3u8; 32]);
        let esc_auth = pda::escrow_auth_pda(&pid, 0, &nf1, &escrow_salt).0;
        let (esc_src, esc_dst, src_mint, dst_mint, tok) = (key(30), key(31), key(32), key(33), key(34));
        let (pool, router) = (key(40), key(41));
        // The route marks the authority as a writable signer, repeats `pool` with mixed flags and
        // lists the destination mint read-only although the instruction passes it writable.
        let listed = vec![
            AccountMeta::new(esc_auth, true),
            AccountMeta::new(esc_src, false),
            AccountMeta::new(pool, false),
            AccountMeta::new_readonly(pool, false),
            AccountMeta::new_readonly(dst_mint, false),
            AccountMeta::new_readonly(tok, false),
        ];
        let asset = [Kb::ZERO; 2];
        let settle = |accs: &[AccountMeta]| {
            ix_settle_defi_escrow(
                &pid, &payer, 0, &nf1, &escrow_salt, asset, &src_mint, false, &tok, &esc_src, &esc_dst,
                asset, &dst_mint, true, &tok, 5, true, 0, None,
                SettleAction::Execute { router_prog: &router, router_accs: accs, router_ix_data: b"route" },
            )
            .unwrap()
        };
        let ix = settle(&listed);
        let emitted = &ix.accounts[ix.accounts.len() - listed.len()..];
        let outer: Vec<Address> =
            ix.accounts[..ix.accounts.len() - listed.len()].iter().filter(|a| a.is_writable).map(|a| a.pubkey).collect();
        assert!(outer.contains(&dst_mint) && outer.contains(&esc_src) && !outer.contains(&esc_auth));
        let normalized = normalize_router_accounts_for_hash(&listed, &outer, Some(&esc_auth));
        assert_eq!(emitted, normalized.as_slice());
        assert_eq!(
            emitted.iter().map(|a| (a.is_signer, a.is_writable)).collect::<Vec<_>>(),
            [(false, false), (false, true), (false, true), (false, true), (false, true), (false, false)]
        );
        // Metas that are already normalised pass through unchanged: the instruction is identical.
        assert_eq!(settle(&normalized), ix);

        // `0x05 ExecViaEscrowMasp`: the router metas sit in the middle of the account list.
        let exec = |accs: &[AccountMeta]| {
            ix_exec_via_escrow_masp(&ExecViaEscrowParams {
                pid: &pid, payer: &payer, epoch: 0, suite_id: 0, target_seq: u32::MAX, use_checkpoint: false,
                live_next_seq: 5, live_nf_count: 1, nf1, escrow_salt, imt_wit1: &[], cm_chg: None, sb55: None,
                swap_in_amount: 1, relayer_fee: 0, min_out: 1, refund_leftover: false,
                src_asset_id: asset, src_mint: &src_mint, src_mint_writable: false, src_tok_prog: &tok,
                escrow_src_ata: &esc_src, escrow_dst_ata: &esc_dst,
                dst_asset_id: asset, dst_mint: &dst_mint, dst_mint_writable: true, dst_tok_prog: &tok,
                router_prog: &router, router_accs: accs, router_ix_data: b"route",
                rec_bundle: [0u8; DEFI_REC_LEN], fee_ata: None, memo_page1: 0, memo_page2: None,
                proof_buf: None, proof_inline: &[], bound_relayer: None, valid_until_slot: None,
            })
            .unwrap()
        };
        let ix = exec(&listed);
        let at = ix.accounts.iter().position(|a| a.pubkey == router).unwrap() + 1;
        assert_eq!(&ix.accounts[at..at + listed.len()], normalized.as_slice());
        assert_eq!(exec(&normalized), ix);

        // `0x12 CardSwap`: the card PDA is the authority; the instruction itself passes it writable.
        let card_pda = key(50);
        let card_route = vec![
            AccountMeta::new(card_pda, true),
            AccountMeta::new(pool, false),
            AccountMeta::new_readonly(pool, false),
        ];
        let swap = |accs: &[AccountMeta]| {
            ix_card_swap(
                &pid, &payer, &card_pda, &key(51), &key(52), &src_mint, false, &tok, &dst_mint, &tok, &router, accs,
                0, 0, 1, 1, 9, &[0u8; CARD_PROOF_LEN], b"route",
            )
            .unwrap()
        };
        let ix = swap(&card_route);
        let emitted = &ix.accounts[ix.accounts.len() - 3..];
        assert_eq!(
            emitted.iter().map(|a| (a.is_signer, a.is_writable)).collect::<Vec<_>>(),
            [(false, false), (false, true), (false, true)]
        );
        assert_eq!(swap(emitted), ix);
    }

    #[test]
    fn proof_chunk_planner_covers_the_proof_exactly_and_rejects_zero_chunk_size() {
        let proof: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();

        let (chunks, tail) = plan_proof_chunks(&proof, 3_600, 3_200).unwrap();
        assert_eq!(tail, proof[6_800..]);
        assert_eq!(chunks.iter().map(|(off, _)| *off).collect::<Vec<_>>(), vec![0, 3_600]);
        let mut rebuilt: Vec<u8> = chunks.into_iter().flat_map(|(_, c)| c).collect();
        rebuilt.extend_from_slice(&tail);
        assert_eq!(rebuilt, proof);

        // Fits inline: no chunks, whatever the chunk size.
        assert_eq!(plan_proof_chunks(&proof, 0, 10_000).unwrap(), (Vec::new(), proof.clone()));
        // Does not fit inline and chunks cannot make progress: an error, not an endless loop.
        assert!(plan_proof_chunks(&proof, 0, 3_200).is_err());
    }

    /// SHA-256 over `flags || pubkey` of every account, then the data. `packages/sdk/test/instructions.test.mjs` pins the
    /// TypeScript builder to the same digests.
    fn digest(ix: &Instruction) -> String {
        let mut bytes = Vec::new();
        for meta in &ix.accounts {
            bytes.push(u8::from(meta.is_signer) | (u8::from(meta.is_writable) << 1));
            bytes.extend_from_slice(meta.pubkey.as_ref());
        }
        bytes.extend_from_slice(&ix.data);
        sha256_slices(&[&bytes]).iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sweep_of_a_closed_card_matches_the_typescript_builder() {
        let build = |asset_kind, mint: &[u8; 32]| {
            ix_card_sweep_closed(&key(1), &CardPublic {
                terms: CardTerms {
                    program_id: &audren_core::DEFAULT_PROGRAM_ID,
                    cluster_id: &audren_core::CLUSTER_ID_DEVNET,
                    asset_kind,
                    mint,
                    reclaim_dest: &[5; 32],
                    inactivity_slots: 77,
                },
                card_id: &[2; 32],
                wots_root: &[3; 32],
                recovery_root: &[4; 32],
                hint: &[6; CARD_HINT_LEN],
            })
        };
        assert_eq!(digest(&build(ASSET_NATIVE_SOL, &[0; 32])), "1cb947be56d077a5b475e2b393aaaa5d106897ccfbdfc8d9ebfba5f8483d01d8");
        assert_eq!(digest(&build(audren_core::ASSET_SPL_TOKEN, &[6; 32])), "a907e030c10507edd43c2a7e927b32f31dbdfb3a09bfaaf57e5980caec9ac4d5");
    }

    #[test]
    fn builders_refuse_what_the_program_would_refuse_instead_of_panicking() {
        let (pid, payer, tok) = (key(9), key(1), key(7));
        let register = |kind, asset: AssetRef, tok: Option<&Address>| {
            ix_register_asset_vault(&pid, &payer, 0, kind, asset, tok, false, true, 1, 0, 0, 0, 0, None)
        };
        let (sol, token) = (AssetRef::NATIVE_SOL, AssetRef::new([6; 32], 6));
        assert!(register(ASSET_NATIVE_SOL, sol, None).is_ok());
        assert!(register(ASSET_NATIVE_SOL, AssetRef { decimals: 6, ..sol }, None).is_err());
        assert!(register(ASSET_NATIVE_SOL, AssetRef { attempt: 1, ..sol }, None).is_err());
        assert!(register(ASSET_NATIVE_SOL, token, None).is_err());
        assert!(register(1, sol, Some(&tok)).is_err());
        assert!(register(1, token, None).is_err());
        assert!(register(1, AssetRef { attempt: 4, ..token }, Some(&tok)).is_err());
        // Attempt 2 brings the vaults of attempts 0 and 1, in this order.
        let ix = register(1, AssetRef { attempt: 2, ..token }, Some(&tok)).unwrap();
        assert_eq!((ix.data.len(), ix.data[83], ix.accounts.len()), (84, 2, 11));
        for (attempt, meta) in (0u8..).zip(&ix.accounts[9..]) {
            let id = AssetRef { attempt, ..token }.id();
            assert_eq!(*meta, AccountMeta::new_readonly(pda::asset_vault_pda(&pid, 0, id).0, false));
        }

        assert!(ix_fold_nullifiers(&pid, 0, 64, &[vec![0; 76 + 32]]).is_err());
        assert!(ix_fold_nullifiers(&pid, 0, 63, &[]).is_err());
        assert!(ix_fold_nullifiers(&pid, 0, 63, &[vec![0; 75]]).is_err());

        // Every refusal below is for its own reason: the wallet did sign each of these keys.
        let wallet = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let owner = Address::new_from_array(wallet.verifying_key().to_bytes());
        let register = |signed_for: &[u8; 32], keys: &AudrenPublicAddress| {
            let text = crate::directory::directory_text(&owner, &pid, signed_for, &key_id(keys));
            let signature = ed25519_dalek::Signer::sign(&wallet, text.as_bytes()).to_bytes();
            ix_register_stealth_dir(&pid, &[1; 32], &owner, keys, &signature)
        };
        let keys = AudrenIdentity::from_seed([9; 32]).fvk.public_address();
        assert_eq!(register(&[1; 32], &keys).unwrap().data.len(), 1_315);
        assert!(register(&[2; 32], &keys).unwrap_err().contains("signature"), "signed for another cluster");
        for (owner_pk, xwing_pk, why) in [
            ([Kb::ZERO; 8], keys.xwing_pk, "owner_pk must"),
            ([Kb(KB_P); 8], keys.xwing_pk, "non-canonical"),
            (keys.owner_pk, [0; XWING_PK_LEN], "xwing_pk must"),
            (keys.owner_pk, [0xff; XWING_PK_LEN], "ML-KEM"),
        ] {
            assert!(register(&[1; 32], &AudrenPublicAddress { owner_pk, xwing_pk }).unwrap_err().contains(why));
        }
        assert_eq!(ix_revoke_stealth_dir(&pid, &payer).data.len(), 3);
    }

    /// The program refuses a key with a coefficient of 3329 or more (FIPS 203, 7.2), so this check must see every one of them.
    #[test]
    fn every_ml_kem_coefficient_is_checked() {
        let key_with = |at: usize, value: u16| {
            // 12 bits per coefficient, two in three bytes. All others have the largest valid value.
            let mut coefficients = [3_328u16; 768];
            coefficients[at] = value;
            let mut key = [0u8; MLKEM768_EK_LEN];
            for (bytes, pair) in key.chunks_exact_mut(3).zip(coefficients.chunks_exact(2)) {
                let packed = u32::from(pair[0]) | u32::from(pair[1]) << 12;
                bytes.copy_from_slice(&packed.to_le_bytes()[..3]);
            }
            key
        };
        assert!(is_valid_mlkem768_pk(&key_with(0, 3_328)));
        for at in 0..768 {
            assert!(!is_valid_mlkem768_pk(&key_with(at, 3_329)), "coefficient {at}");
            assert!(!is_valid_mlkem768_pk(&key_with(at, 4_095)), "coefficient {at}");
        }
        assert!(!is_valid_mlkem768_pk(&key_with(0, 0)[1..]), "one byte short");
    }

    #[test]
    fn the_destination_attester_signs_last_and_only_when_the_program_asks() {
        let ix = |data: &[u8]| {
            Instruction::new_with_bytes(key(9), data, vec![AccountMeta::new(key(1), true), AccountMeta::new(key(2), false)])
        };
        for data in [&[0x05u8, 3][..], &[0x0D, 3], &[0x0E, 0, 0]] {
            let signed = with_dst_deposit_attester(ix(data), &key(7));
            assert_eq!(signed.accounts.last(), Some(&AccountMeta::new_readonly(key(7), true)));
            assert_eq!(signed.accounts[..2], ix(data).accounts[..]);
            assert_eq!(with_dst_deposit_attester(ix(data), &Address::default()), ix(data), "a vault without an attester");
        }
        for refund in [&[0x0E, 1][..], &[0x0E, 2, 5]] {
            assert_eq!(with_dst_deposit_attester(ix(refund), &key(7)), ix(refund));
        }
    }

    #[test]
    fn the_source_attester_signs_after_the_destination_attester_and_never_twice() {
        let ix = |data: &[u8]| Instruction::new_with_bytes(key(9), data, vec![AccountMeta::new(key(1), true)]);
        for data in [&[0x05u8, 3][..], &[0x0E, 0, 0]] {
            let dst = with_dst_deposit_attester(ix(data), &key(7));
            let both = with_src_deposit_attester(dst.clone(), &key(8));
            assert_eq!(both.accounts[1..], [AccountMeta::new_readonly(key(7), true), AccountMeta::new_readonly(key(8), true)]);
            assert_eq!(with_src_deposit_attester(dst.clone(), &key(7)), dst, "one signature serves both vaults");
            assert_eq!(with_src_deposit_attester(dst.clone(), &Address::default()), dst, "a vault without an attester");
        }
        for data in [&[0x0Du8, 3][..], &[0x0E, 1], &[0x0E, 2, 5]] {
            assert_eq!(with_src_deposit_attester(ix(data), &key(8)), ix(data));
        }
    }
}
