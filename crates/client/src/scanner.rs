//! Privacy-first zero-indexer ordinary-RPC account decoders, decoy-batched `KemKeyRegistry`
//! lookup planner, Rendezvous (HRW) decoy selector, and 2-pass `CompactWalletStore` synchronizer
//! for Audren v2 (`H = 26` unified Regular Redundant Binary Forest).

use std::collections::{BTreeSet, BinaryHeap};
use std::sync::OnceLock;

use ark_bls12_381::Bls12_381;
use ark_groth16::VerifyingKey;
use audren_core::{
    instruction::{MEMO_META_FLAG_HAS_KEM, VK_ID_DEFAULT},
    layout::{
        read_32, read_u16, read_u32, read_u64, GlobalRootHistory, MemoMeta, PoolGuardian,
        PoolState, RootCheckpoint, TreeStateHeader, VaultGuard, BUNDLES_PER_PAGE, BUNDLE_MAGIC,
        BUNDLE_PAGE_LEN, BN_OFF_BUNDLES, KEMS_PER_PAGE, KEM_KEY_MAGIC, KEM_KEY_REGISTRY_LEN,
        KR_OFF_MAGIC, KR_OFF_VERSION, KR_OFF_XWING_PK, MEMO_INDEX_NONE, MEMO_MAGIC, MEMO_META_LEN,
        MEMO_NOTES_PER_PAGE, MEMO_PAGE_LEN, MM_OFF_METAS, NF_PER_PAGE, PG_OFF_CLOSED_SLOT,
        PG_OFF_COUNT, PG_OFF_MAGIC, PG_OFF_PAGE_SEQ, PG_OFF_POOL_ID, PG_OFF_VERSION,
        SIBLINGS_PER_PAGE, SUBROOTS_PER_PAGE, SUBROOT_CHUNK_BUNDLES,
    },
    EPOCH_RING_LEN, MAX_ROOT_EPOCH_INTERVAL, PROTOCOL_VERSION, SLOT_RING_LEN, XWING_PK_LEN,
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use solana_address::Address;
use zeroize::Zeroizing;

use crate::{
    keys::{compute_kem_key_hash, FullViewingKey},
    pda::{
        derive_bundle_pda, derive_kem_key_registry_pda, derive_kem_pda, derive_memo_pda,
        derive_nf_page_pda, derive_roots_pda, derive_sibling_pda, derive_subroot_pda,
        derive_tree_pda,
    },
    store::CompactWalletStore,
    xwing::validate_xwing_public_key,
    ClientError,
};

pub const RPC_BATCH_CHUNK: usize = 100;
pub const STRICT_DECOY_PAGE_TARGET: usize = 8;
pub const MAX_SYNC_PAGES_PER_CALL: usize = 4_096;
/// Bounded per-call `MemoPage` batch (`256` pages = `20,480` memos, <= `~25 MiB` peak RAM even
/// if every memo carries a `1,120 B` X-Wing capsule).
pub const MAX_MEMO_SYNC_PAGES_PER_CALL: usize = 256;
/// Cap frontier BundlePage lookahead while memos are catching up so birthday-0 restore stays < 1 MiB.
const MAX_FRONTIER_BUNDLES_WHILE_CATCHING_UP: usize = 24_576;
const MAX_BUNDLE_PAGES_WHILE_CATCHING_UP: usize = 68;
const DECOY_DOMAIN_PQ1: &[u8] = b"audren/pq1/decoy";
const KEM_REGISTRY_DECOY_DOMAIN: &[u8] = b"audren/pq1/kem_lookup_decoy";

/// RPC privacy mode for `CompactWalletStore` synchronization.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SyncPrivacyMode {
    /// Default privacy-preserving mode: uniform full-page batches + Rendezvous HRW decoy padding
    /// on sealed `BundlePage` / `SiblingPage` / `KemEnvelopePage` fetches + unconditional Pass 2
    /// `NullifierPage` streaming.
    #[default]
    Strict,
    /// Opt-in minimal bandwidth mode for self-hosted / trusted RPCs.
    Fast,
}

#[derive(Clone, Debug, Default)]
pub struct SyncOptions {
    pub privacy_mode: SyncPrivacyMode,
    pub decoy_epoch_bucket: Option<u64>,
    /// Optional explicit Groth16 VerifyingKey for authenticating `TreeState` peaks against
    /// `GlobalRootHistory.A_global` (defaults to the canonical `vk_id = 0` VK; required when
    /// `GlobalRootHistory.vk_id != 0` after an in-place VK rotation!).
    pub verifying_key: Option<VerifyingKey<Bls12_381>>,
}

pub(crate) fn default_canonical_vk() -> &'static VerifyingKey<Bls12_381> {
    static VK0: OnceLock<VerifyingKey<Bls12_381>> = OnceLock::new();
    VK0.get_or_init(|| audren_circuits::load_canonical_joinsplit_keys().1)
}

/// Summary returned by [`sync_compact_store_with_batch`].
#[derive(Clone, Debug)]
pub struct SyncSummary {
    pub discovered_notes: usize,
    pub marked_spent: usize,
    /// `true` iff forest subroots/frontier, memos, AND `NullifierPage`s have all caught up to
    /// `tree_header` (when `false`, call `sync_compact_store_with_batch` again before relying on
    /// `unspent_notes()` / `balances()` for spendability at the returned head).
    pub fully_caught_up: bool,
    pub tree_header: TreeStateHeader,
    pub tree_raw: Vec<u8>,
    pub root_history: Box<GlobalRootHistory>,
}

/// Decoded `KemKeyRegistry` (`1,248 B`) account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedKemKeyRegistry {
    pub xwing_pk: [u8; XWING_PK_LEN],
    pub kem_key_hash: [u8; 32],
}

pub fn decode_pool_state(data: &[u8]) -> Result<PoolState, ClientError> {
    PoolState::decode(data).ok_or(ClientError::InvalidEncoding("invalid PoolState account"))
}

pub fn decode_pool_guardian(data: &[u8]) -> Result<PoolGuardian, ClientError> {
    PoolGuardian::decode(data).ok_or(ClientError::InvalidEncoding("invalid PoolGuardian account"))
}

pub fn decode_vault_guard(data: &[u8]) -> Result<VaultGuard, ClientError> {
    VaultGuard::decode(data).ok_or(ClientError::InvalidEncoding("invalid VaultGuard account"))
}

pub fn decode_tree_header(data: &[u8]) -> Result<TreeStateHeader, ClientError> {
    TreeStateHeader::decode(data).ok_or(ClientError::InvalidEncoding("invalid TreeState account"))
}

/// Decode `TreeStateHeader` strictly for `live` fields (including canonical `live_peaks`
/// and bijective `digits <-> live_peaks` + `subroot_count` checks) while clearing any damaged
/// `stable` snapshot fields (`stable_bundle_index > next_bundle_index`, non-canonical
/// `stable_peaks`, `stable_digits[h] > 2`, or broken `stable_digits <-> stable_peaks` bijection)
/// to `0` so sync, verification, page planning, and Mode 3 witness selection match TypeScript's
/// `decodeTreeStateWithOptionalStable` parity.
pub fn decode_tree_header_with_optional_stable(data: &[u8]) -> Result<TreeStateHeader, ClientError> {
    use audren_core::layout::{
        TREE_MAGIC, TREE_STATE_LEN, TR_OFF_BUMP, TR_OFF_DIGITS,
        TR_OFF_LIVE_PEAKS, TR_OFF_MAGIC, TR_OFF_NEXT_BUNDLE, TR_OFF_NEXT_KEM, TR_OFF_NEXT_MEMO,
        TR_OFF_NEXT_SIBLING, TR_OFF_NF_COUNT, TR_OFF_POOL_ID, TR_OFF_RENT_BUMP,
        TR_OFF_STABLE_BUNDLE_INDEX, TR_OFF_STABLE_DIGITS, TR_OFF_STABLE_EPOCH_ID,
        TR_OFF_STABLE_PEAKS, TR_OFF_SUBROOT_COUNT, TR_OFF_VERSION,
    };
    use crate::store::SUBROOT_CHUNK_LEVELS;
    if data.len() != TREE_STATE_LEN
        || data[TR_OFF_MAGIC..TR_OFF_MAGIC + 8] != TREE_MAGIC
        || data[TR_OFF_VERSION] != PROTOCOL_VERSION
    {
        return Err(ClientError::InvalidEncoding("invalid TreeState account"));
    }
    let next_bundle_index = read_u64(data, TR_OFF_NEXT_BUNDLE);
    if next_bundle_index > audren_core::MAX_BUNDLES {
        return Err(ClientError::InvalidEncoding("invalid TreeState account"));
    }
    let subroot_count = read_u64(data, TR_OFF_SUBROOT_COUNT);
    let mut stable_bundle_index = read_u64(data, TR_OFF_STABLE_BUNDLE_INDEX);
    let mut stable_epoch_id = read_u64(data, TR_OFF_STABLE_EPOCH_ID);
    let mut digits = [0u8; audren_core::FOREST_HEIGHT];
    let mut stable_digits = [0u8; audren_core::FOREST_HEIGHT];
    let mut stable_valid = stable_bundle_index <= next_bundle_index;

    let mut computed_live = 0u64;
    let mut computed_stable = 0u64;
    let mut computed_subroots = 0u64;
    for h in 0..audren_core::FOREST_HEIGHT {
        let d = data[TR_OFF_DIGITS + h];
        if d > 2 {
            return Err(ClientError::InvalidEncoding("invalid TreeState account"));
        }
        digits[h] = d;
        computed_live += (d as u64) << h;
        if h >= SUBROOT_CHUNK_LEVELS {
            computed_subroots += (d as u64) << (h - SUBROOT_CHUNK_LEVELS);
        }
        let sd = data[TR_OFF_STABLE_DIGITS + h];
        stable_digits[h] = sd;
        if sd > 2 {
            stable_valid = false;
        } else if stable_valid {
            computed_stable += (sd as u64) << h;
        }
        for slot in 0..2usize {
            let idx = 2 * h + slot;
            let lp = read_32(data, TR_OFF_LIVE_PEAKS + idx * 32);
            if !audren_core::is_canonical_fr(&lp) {
                return Err(ClientError::InvalidFieldElement);
            }
            if (slot < d as usize) != (lp != [0u8; 32]) {
                return Err(ClientError::InvalidEncoding(
                    "TreeState live_digits disagrees with occupied live_peaks",
                ));
            }
            if stable_valid {
                let sp = read_32(data, TR_OFF_STABLE_PEAKS + idx * 32);
                if !audren_core::is_canonical_fr(&sp) || (slot < sd as usize) != (sp != [0u8; 32]) {
                    stable_valid = false;
                }
            }
        }
    }
    if computed_live != next_bundle_index || subroot_count != computed_subroots {
        return Err(ClientError::InvalidEncoding(
            "TreeState live digits disagree with next_bundle_index/subroot_count",
        ));
    }
    if !stable_valid || computed_stable != stable_bundle_index {
        stable_bundle_index = 0;
        stable_epoch_id = 0;
        stable_digits = [0u8; audren_core::FOREST_HEIGHT];
    }
    Ok(TreeStateHeader {
        version: data[TR_OFF_VERSION],
        bump: data[TR_OFF_BUMP],
        rent_bump: data[TR_OFF_RENT_BUMP],
        pool_id: read_u32(data, TR_OFF_POOL_ID),
        next_bundle_index,
        next_sibling_index: read_u64(data, TR_OFF_NEXT_SIBLING),
        next_memo_index: read_u64(data, TR_OFF_NEXT_MEMO),
        next_kem_index: read_u64(data, TR_OFF_NEXT_KEM),
        nf_count: read_u64(data, TR_OFF_NF_COUNT),
        subroot_count,
        stable_bundle_index,
        stable_epoch_id,
        digits,
        stable_digits,
    })
}

pub fn decode_root_checkpoint(data: &[u8]) -> Result<RootCheckpoint, ClientError> {
    RootCheckpoint::decode(data)
        .ok_or(ClientError::InvalidEncoding("invalid RootCheckpoint account"))
}

pub fn decode_global_root_history(data: &[u8]) -> Result<GlobalRootHistory, ClientError> {
    GlobalRootHistory::decode(data)
        .ok_or(ClientError::InvalidEncoding("invalid GlobalRootHistory account"))
}

pub fn decode_global_root_history_boxed(
    data: &[u8],
) -> Result<Box<GlobalRootHistory>, ClientError> {
    GlobalRootHistory::decode_boxed(data)
        .ok_or(ClientError::InvalidEncoding("invalid GlobalRootHistory account"))
}

/// Decode and strictly validate a `KemKeyRegistry` (`1,248 B`) account, verifying its SHA-256
/// digest matches `expected_kem_key_hash` if supplied and its X-Wing key is valid/contributory.
pub fn decode_kem_key_registry(
    data: &[u8],
    expected_kem_key_hash: Option<&[u8; 32]>,
) -> Result<DecodedKemKeyRegistry, ClientError> {
    if data.len() != KEM_KEY_REGISTRY_LEN
        || data[KR_OFF_MAGIC..KR_OFF_MAGIC + 8] != KEM_KEY_MAGIC
        || data[KR_OFF_VERSION] != PROTOCOL_VERSION
    {
        return Err(ClientError::InvalidEncoding("invalid KemKeyRegistry account"));
    }
    let mut xwing_pk = [0u8; XWING_PK_LEN];
    xwing_pk.copy_from_slice(&data[KR_OFF_XWING_PK..KEM_KEY_REGISTRY_LEN]);
    validate_xwing_public_key(&xwing_pk)?;
    let kem_key_hash = compute_kem_key_hash(&xwing_pk);
    if let Some(exp) = expected_kem_key_hash {
        if &kem_key_hash != exp {
            return Err(ClientError::InvalidEncoding(
                "KemKeyRegistry xwing_pk hash mismatch",
            ));
        }
    }
    Ok(DecodedKemKeyRegistry {
        xwing_pk,
        kem_key_hash,
    })
}

/// Validate `GlobalRootHistory` (`AUDQRT01`) ring bounds, epoch consistency, and BLS12-381 G1
/// compressed point framing flags before trusting any root from an untrusted RPC.
pub fn validate_global_root_history(
    roots: &GlobalRootHistory,
    pool_id: u32,
) -> Result<(), ClientError> {
    if roots.pool_id != pool_id || roots.version != PROTOCOL_VERSION {
        return Err(ClientError::InvalidEncoding(
            "GlobalRootHistory header mismatch",
        ));
    }
    let slot_count = roots.slot_count as usize;
    let slot_cursor = roots.slot_cursor as usize;
    let epoch_count = roots.epoch_count as usize;
    let epoch_cursor = roots.epoch_cursor as usize;
    if !(1..=SLOT_RING_LEN).contains(&slot_count)
        || slot_cursor >= slot_count
        || !(1..=EPOCH_RING_LEN).contains(&epoch_count)
        || epoch_cursor >= epoch_count
    {
        return Err(ClientError::InvalidEncoding(
            "GlobalRootHistory ring cursor or count out of bounds",
        ));
    }
    if !(1..=MAX_ROOT_EPOCH_INTERVAL).contains(&roots.epoch_interval) {
        return Err(ClientError::InvalidEncoding(
            "GlobalRootHistory epoch_interval out of bounds",
        ));
    }
    if roots.stable_slot > roots.latest_slot {
        return Err(ClientError::InvalidEncoding(
            "GlobalRootHistory stable_slot exceeds latest_slot",
        ));
    }
    if (roots.latest_entry().a_global[0] & 0x80) == 0
        || (roots.stable_entry().a_global[0] & 0x80) == 0
    {
        return Err(ClientError::InvalidFieldElement);
    }
    Ok(())
}

/// Privacy-preserving decoy-batched `KemKeyRegistry` lookup plan for resolving compact `aud1...`
/// addresses via a single `getMultipleAccounts` call.
///
/// Privacy note: synthetic-hash decoys are typically unpopulated PDAs; for strong RPC-level
/// k-anonymity on populated lookups, prefer zero-RPC `audpq1...` addresses or call
/// [`plan_kem_key_registry_lookup_with_pool`] with real registered `KemKeyRegistry` PDAs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KemKeyLookupPlan {
    pub target_pda: Address,
    pub addresses: Vec<Address>,
    pub target_index: usize,
}

pub fn plan_kem_key_registry_lookup(
    program_id: &Address,
    target_kem_key_hash: &[u8; 32],
    decoy_key: &[u8; 32],
    decoy_count: usize,
) -> KemKeyLookupPlan {
    plan_kem_key_registry_lookup_with_pool(
        program_id,
        target_kem_key_hash,
        &[],
        decoy_key,
        decoy_count,
    )
}

/// Build a decoy-batched `KemKeyRegistry` lookup plan, deterministically selecting real decoy
/// PDAs from `candidate_existing_pdas` first (avoiding the account-existence oracle) before
/// padding any remaining slots with deterministic derived PDAs.
pub fn plan_kem_key_registry_lookup_with_pool(
    program_id: &Address,
    target_kem_key_hash: &[u8; 32],
    candidate_existing_pdas: &[Address],
    decoy_key: &[u8; 32],
    decoy_count: usize,
) -> KemKeyLookupPlan {
    let (target_pda, _) = derive_kem_key_registry_pda(program_id, target_kem_key_hash);
    let cap = decoy_count.min(31);
    let mut set: BTreeSet<Address> = BTreeSet::new();
    set.insert(target_pda);

    if !candidate_existing_pdas.is_empty() && cap > 0 {
        let mut scored: Vec<([u8; 32], Address)> = candidate_existing_pdas
            .iter()
            .copied()
            .filter(|a| a != &target_pda)
            .map(|a| {
                let mut h = Sha256::new();
                h.update(KEM_REGISTRY_DECOY_DOMAIN);
                h.update(decoy_key);
                h.update(target_kem_key_hash);
                h.update(a.as_ref());
                (h.finalize().into(), a)
            })
            .collect();
        scored.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        for (_, pda) in scored {
            if set.len() > cap {
                break;
            }
            set.insert(pda);
        }
    }

    let mut nonce = 0u64;
    while set.len() < 1 + cap {
        let mut h = Sha256::new();
        h.update(KEM_REGISTRY_DECOY_DOMAIN);
        h.update(decoy_key);
        h.update(target_kem_key_hash);
        h.update(nonce.to_le_bytes());
        let decoy_hash: [u8; 32] = h.finalize().into();
        let (pda, _) = derive_kem_key_registry_pda(program_id, &decoy_hash);
        set.insert(pda);
        nonce += 1;
    }
    let addresses: Vec<Address> = set.into_iter().collect();
    let target_index = addresses
        .iter()
        .position(|a| a == &target_pda)
        .unwrap_or(0);
    KemKeyLookupPlan {
        target_pda,
        addresses,
        target_index,
    }
}

/// Deterministic Rendezvous (HRW) decoy page sequence selection over `[start_seq..end_seq)`
/// keyed by the caller-provided 32-byte `decoy_key` (fresh per-sync CSPRNG key in strict RPC sync).
pub fn try_select_hrw_page_decoys(
    decoy_key: &[u8; 32],
    scope: &[u8],
    epoch_bucket: u64,
    start_seq: u64,
    end_seq: u64,
    already_selected: &BTreeSet<u64>,
    target_total: usize,
) -> Result<Vec<u64>, ClientError> {
    if start_seq > end_seq {
        return Err(ClientError::InvalidEncoding("start_seq > end_seq"));
    }
    let span = end_seq - start_seq;
    let capped_target = (target_total as u64).min(span) as usize;
    let already_in_range = already_selected
        .iter()
        .filter(|&&s| s >= start_seq && s < end_seq)
        .count();
    let need = capped_target.saturating_sub(already_in_range);
    if need == 0 {
        return Ok(Vec::new());
    }
    if span <= capped_target as u64 {
        return Ok((start_seq..end_seq)
            .filter(|s| !already_selected.contains(s))
            .collect());
    }
    // On giant pools (`span > 16_384`), deterministically sample uniformly across the ENTIRE
    // `[start_seq..end_seq)` range in O(target_total) time so older owned pages are NEVER exposed
    // as outliers outside a recent-only window.
    if span > 16_384 {
        let mut chosen: BTreeSet<u64> = BTreeSet::new();
        let mut ctr = 0u64;
        let max_iters = (need as u64).saturating_mul(64).max(256);
        while chosen.len() < need && ctr < max_iters {
            let mut h = Sha256::new();
            h.update(decoy_key);
            h.update(DECOY_DOMAIN_PQ1);
            h.update(scope);
            h.update(epoch_bucket.to_le_bytes());
            h.update(ctr.to_le_bytes());
            let d: [u8; 32] = h.finalize().into();
            let v = u64::from_le_bytes(d[0..8].try_into().unwrap());
            let candidate = start_seq + (v % span);
            if !already_selected.contains(&candidate) {
                chosen.insert(candidate);
            }
            ctr += 1;
        }
        // Deterministic linear-probe fallback so the attainable cover count `need` is ALWAYS met
        // even under pathological hash collisions.
        if chosen.len() < need {
            let mut h = Sha256::new();
            h.update(decoy_key);
            h.update(DECOY_DOMAIN_PQ1);
            h.update(scope);
            h.update(epoch_bucket.to_le_bytes());
            let d: [u8; 32] = h.finalize().into();
            let base_off = u64::from_le_bytes(d[0..8].try_into().unwrap()) % span;
            let mut step = 0u64;
            while chosen.len() < need && step < span {
                let candidate = start_seq + ((base_off + step) % span);
                if !already_selected.contains(&candidate) {
                    chosen.insert(candidate);
                }
                step += 1;
            }
        }
        return Ok(chosen.into_iter().collect());
    }

    let mut preimage = Zeroizing::new(Vec::with_capacity(
        32 + DECOY_DOMAIN_PQ1.len() + scope.len() + 16,
    ));
    preimage.extend_from_slice(decoy_key);
    preimage.extend_from_slice(DECOY_DOMAIN_PQ1);
    preimage.extend_from_slice(scope);
    preimage.extend_from_slice(&epoch_bucket.to_le_bytes());
    let seq_off = preimage.len();
    preimage.extend_from_slice(&0u64.to_le_bytes());

    #[derive(Eq, PartialEq)]
    struct Entry {
        score: [u8; 32],
        seq: u64,
    }
    impl Ord for Entry {
        fn cmp(&self, other: &Self) -> std::cmp::Ordering {
            other.score.cmp(&self.score).then_with(|| self.seq.cmp(&other.seq))
        }
    }
    impl PartialOrd for Entry {
        fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }

    let mut heap: BinaryHeap<Entry> = BinaryHeap::with_capacity(need);
    for s in start_seq..end_seq {
        if already_selected.contains(&s) {
            continue;
        }
        preimage[seq_off..seq_off + 8].copy_from_slice(&s.to_le_bytes());
        let score: [u8; 32] = Sha256::digest(preimage.as_slice()).into();
        let e = Entry { score, seq: s };
        if heap.len() < need {
            heap.push(e);
        } else if let Some(mut worst) = heap.peek_mut() {
            if e < *worst {
                *worst = e;
            }
        }
    }
    Ok(heap.into_sorted_vec().into_iter().map(|e| e.seq).collect())
}

fn fetch_batched<F>(fetch_batch: &mut F, addrs: &[Address]) -> Result<Vec<Option<Vec<u8>>>, ClientError>
where
    F: FnMut(&[Address]) -> Vec<Option<Vec<u8>>>,
{
    let mut out = Vec::with_capacity(addrs.len());
    for chunk in addrs.chunks(RPC_BATCH_CHUNK) {
        let resp = fetch_batch(chunk);
        if resp.len() != chunk.len() {
            return Err(ClientError::InvalidEncoding(
                "RPC batch fetcher returned truncated or mismatched response count",
            ));
        }
        out.extend(resp);
    }
    Ok(out)
}

/// Binary-search `MemoPage.closed_slot` to jump directly to a wallet's `birthday_slot` on fresh recovery.
fn find_birthday_memo_page<F>(
    fetch_batch: &mut F,
    program_id: &Address,
    pool_id: u32,
    total_memo_pages: u64,
    birthday_slot: u64,
) -> u64
where
    F: FnMut(&[Address]) -> Vec<Option<Vec<u8>>>,
{
    if birthday_slot == 0 || total_memo_pages <= 1 {
        return 0;
    }
    let mut lo = 0u64;
    let mut hi = total_memo_pages - 1;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let (pda, _) = derive_memo_pda(program_id, pool_id, mid);
        let resp = fetch_batch(&[pda]);
        let closed = if resp.len() == 1 {
            resp.into_iter()
                .next()
                .flatten()
                .filter(|b| {
                    b.len() == MEMO_PAGE_LEN
                        && b[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] == MEMO_MAGIC
                        && b[PG_OFF_VERSION] == PROTOCOL_VERSION
                        && read_u32(b, PG_OFF_POOL_ID) == pool_id
                        && read_u64(b, PG_OFF_PAGE_SEQ) == mid
                })
                .map(|b| read_u64(&b, PG_OFF_CLOSED_SLOT))
                .unwrap_or(0)
        } else {
            0
        };
        if closed > 0 && closed < birthday_slot {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo
}

/// Complete zero-indexer 2-pass synchronization of [`CompactWalletStore`] over any ordinary Solana
/// account batch fetcher (`getMultipleAccounts` or LiteSVM).
pub fn sync_compact_store_with_batch<F>(
    store: &mut CompactWalletStore,
    fvk: &FullViewingKey,
    program_id: &Address,
    mut fetch_batch: F,
    options: SyncOptions,
) -> Result<SyncSummary, ClientError>
where
    F: FnMut(&[Address]) -> Vec<Option<Vec<u8>>>,
{
    let pool_id = store.pool_id;
    let (tree_pda, _) = derive_tree_pda(program_id, pool_id);
    let (roots_pda, _) = derive_roots_pda(program_id, pool_id);
    let head = fetch_batch(&[tree_pda, roots_pda]);
    let tree_raw = head
        .first()
        .and_then(|o| o.clone())
        .ok_or(ClientError::WitnessNotFound("TreeState account missing"))?;
    let roots_raw = head
        .get(1)
        .and_then(|o| o.clone())
        .ok_or(ClientError::WitnessNotFound("GlobalRootHistory account missing"))?;

    let mut tree_hdr = decode_tree_header_with_optional_stable(&tree_raw)?;
    if tree_hdr.pool_id != pool_id {
        return Err(ClientError::InvalidEncoding("TreeState pool_id mismatch"));
    }
    if tree_hdr.next_bundle_index > audren_core::MAX_BUNDLES
        || tree_hdr.subroot_count > tree_hdr.next_bundle_index / SUBROOT_CHUNK_BUNDLES
        || tree_hdr.next_memo_index > audren_core::MAX_BUNDLES.saturating_mul(4)
    {
        return Err(ClientError::InvalidEncoding("TreeState counter exceeds protocol bounds"));
    }
    let root_history = decode_global_root_history_boxed(&roots_raw)?;
    validate_global_root_history(&root_history, pool_id)?;

    // Resolve the active Groth16 VK & unconditionally verify `TreeState.live_peaks` against
    // `GlobalRootHistory.A_global` UPFRONT — BEFORE fetching/decrypting ANY pages (ZERO
    // ownership-dependent failure oracle and ZERO forged-head store poisoning!).
    let vk_ref: &VerifyingKey<Bls12_381> = match options.verifying_key.as_ref() {
        Some(v) => v,
        None if root_history.vk_id == VK_ID_DEFAULT => default_canonical_vk(),
        None => {
            return Err(ClientError::InvalidProofInput(
                "SyncOptions.verifying_key is required after VK rotation (vk_id != 0)",
            ));
        }
    };
    if vk_ref.gamma_abc_g1.len() != 1 + audren_core::TOTAL_PUBLIC_INPUTS {
        return Err(ClientError::InvalidProofInput(
            "VerifyingKey gamma_abc_g1 length mismatch",
        ));
    }
    let (live_snap_head, stable_snap_head) =
        CompactWalletStore::snapshots_for_witness_selection(&tree_raw, &root_history)?;
    if stable_snap_head.is_none() {
        tree_hdr.stable_bundle_index = 0;
        tree_hdr.stable_epoch_id = 0;
        tree_hdr.stable_digits = [0u8; audren_core::FOREST_HEIGHT];
    }
    let expected_subroot_count: u64 = live_snap_head.digits
        [crate::store::SUBROOT_CHUNK_LEVELS..audren_core::FOREST_HEIGHT]
        .iter()
        .enumerate()
        .map(|(i, &d)| (d as u64) << i)
        .sum();
    if tree_hdr.subroot_count != expected_subroot_count {
        return Err(ClientError::InvalidEncoding(
            "TreeState subroot_count disagrees with live peak digits",
        ));
    }
    let head_peaks_fr = live_snap_head.peaks_fr()?;
    if crate::store::compute_a_global_cached(vk_ref, &live_snap_head.peaks, &head_peaks_fr)
        != live_snap_head.a_global
    {
        return Err(ClientError::WitnessNotFound(
            "TreeState live peaks A_global disagrees with GlobalRootHistory under active VK",
        ));
    }

    // Reject a regressing/lagging RPC head behind our already-synced local store so older valid
    // snapshots can never certify balances from a later head as `fully_caught_up`.
    let local_frontier_end = store
        .frontier_bundle_start
        .saturating_add(store.frontier_bundles.len() as u64);
    if tree_hdr.subroot_count < (store.finalized_subroots.len() as u64)
        || tree_hdr.next_bundle_index < local_frontier_end
        || tree_hdr.next_memo_index < store.next_memo_index
        || tree_hdr.nf_count < store.next_nf_index
        || store
            .notes
            .iter()
            .any(|n| n.bundle_index >= tree_hdr.next_bundle_index)
    {
        return Err(ClientError::WitnessNotFound(
            "RPC returned regressing TreeState head behind local wallet store",
        ));
    }

    // Fresh CSPRNG 32-byte decoy key per sync call across ALL passes (incl. freeze pass):
    // neither recomputable by the RPC from public TreeState nor linkable across sessions via wallet nk.
    let mut ephemeral_sync_decoy_key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut ephemeral_sync_decoy_key[..]);
    let epoch_bucket = options.decoy_epoch_bucket.unwrap_or(0);
    let mut highest_scanned_bundle_index: Option<u64> = None;

    // Operate on a working copy so any malformed/lying RPC response rolls back cleanly without
    // leaving `store` half-mutated or poisoned.
    let mut working = store.clone();

    // Pass 1A: Sync finalized height-8 SubrootPages
    let have_subroots = working.finalized_subroots.len() as u64;
    if tree_hdr.subroot_count > have_subroots {
        let start_sr = have_subroots / (SUBROOTS_PER_PAGE as u64);
        let end_sr = (tree_hdr.subroot_count - 1) / (SUBROOTS_PER_PAGE as u64);
        let seqs: Vec<u64> = (start_sr..=end_sr).take(MAX_SYNC_PAGES_PER_CALL).collect();
        let pdas: Vec<Address> = seqs
            .iter()
            .map(|&s| derive_subroot_pda(program_id, pool_id, s).0)
            .collect();
        let fetched = fetch_batched(&mut fetch_batch, &pdas)?;
        let mut pages: Vec<(u64, Vec<u8>)> = Vec::new();
        for (&seq, opt) in seqs.iter().zip(fetched) {
            let raw = opt.ok_or(ClientError::WitnessNotFound("SubrootPage missing"))?;
            pages.push((seq, raw));
        }
        let refs: Vec<(u64, &[u8])> = pages.iter().map(|(s, b)| (*s, b.as_slice())).collect();
        working.ingest_subroot_pages(&refs, Some(tree_hdr.subroot_count))?;
        if seqs.last() == Some(&end_sr)
            && (working.finalized_subroots.len() as u64) < tree_hdr.subroot_count
        {
            return Err(ClientError::InvalidEncoding(
                "tail SubrootPage truncated below TreeState.subroot_count",
            ));
        }
    }

    // Pass 1B: Sync frontier BundlePages starting at `working.frontier_bundle_start + working.frontier_bundles.len()`
    if working.next_memo_index == 0
        && working.notes.is_empty()
        && working.frontier_bundles.is_empty()
        && tree_hdr.stable_bundle_index >= SUBROOT_CHUNK_BUNDLES
        && working.birthday_slot > 0
    {
        // Fast-forward frontier_bundle_start to last finalized chunk below stable_bundle_index when fresh-recovering
        let safe_chunks = (tree_hdr.stable_bundle_index / SUBROOT_CHUNK_BUNDLES)
            .min(working.finalized_subroots.len() as u64);
        if safe_chunks > 0 {
            working.frontier_bundle_start = safe_chunks * SUBROOT_CHUNK_BUNDLES;
        }
    }
    let effective_frontier_end =
        working.frontier_bundle_start + working.frontier_bundles.len() as u64;
    let mut bundle_page_cache: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut fetched_bundle_seqs: BTreeSet<u64> = BTreeSet::new();
    let memos_catching_up = tree_hdr.next_memo_index > working.next_memo_index;
    let max_bundle_pages_this_pass = if memos_catching_up {
        if working.frontier_bundles.len() >= MAX_FRONTIER_BUNDLES_WHILE_CATCHING_UP {
            0
        } else {
            let room = MAX_FRONTIER_BUNDLES_WHILE_CATCHING_UP - working.frontier_bundles.len();
            room.div_ceil(BUNDLES_PER_PAGE)
                .clamp(1, MAX_BUNDLE_PAGES_WHILE_CATCHING_UP)
        }
    } else {
        MAX_MEMO_SYNC_PAGES_PER_CALL
    };
    if tree_hdr.next_bundle_index > effective_frontier_end && max_bundle_pages_this_pass > 0 {
        let start_bp = effective_frontier_end / (BUNDLES_PER_PAGE as u64);
        let end_bp = (tree_hdr.next_bundle_index - 1) / (BUNDLES_PER_PAGE as u64);
        let seqs: Vec<u64> = (start_bp..=end_bp)
            .take(max_bundle_pages_this_pass)
            .collect();
        let pdas: Vec<Address> = seqs
            .iter()
            .map(|&s| derive_bundle_pda(program_id, pool_id, s).0)
            .collect();
        let fetched = fetch_batched(&mut fetch_batch, &pdas)?;
        for (&seq, opt) in seqs.iter().zip(fetched) {
            let raw = opt.ok_or(ClientError::WitnessNotFound("BundlePage missing"))?;
            fetched_bundle_seqs.insert(seq);
            bundle_page_cache.push((seq, raw));
        }
        let refs: Vec<(u64, &[u8])> = bundle_page_cache
            .iter()
            .map(|(s, b)| (*s, b.as_slice()))
            .collect();
        working.ingest_bundle_pages_capped(&refs, Some(tree_hdr.next_bundle_index))?;
        // If we fetched through the tail page covering `next_bundle_index - 1`, the contiguous
        // frontier MUST reach `tree_hdr.next_bundle_index` (reject truncated tail BundlePage while
        // tolerating newer concurrent appends above `tree_hdr.next_bundle_index`!).
        if seqs.last() == Some(&end_bp)
            && working.frontier_bundle_start + (working.frontier_bundles.len() as u64)
                < tree_hdr.next_bundle_index
        {
            return Err(ClientError::InvalidEncoding(
                "tail BundlePage truncated below TreeState.next_bundle_index",
            ));
        }
    }

    // Authenticate EVERY covered subroot & frontier leaf against `TreeState.live_peaks` (which
    // already passed `A_global` VK verification above) BEFORE decrypting a single memo!
    // This eliminates BOTH ownership-dependent leaf checks AND forged frontier/subroot poisoning.
    working.verify_forest_against_tree_and_vk(&tree_raw, &root_history, vk_ref)?;

    // Pass 1C: Sync new MemoPages (+ needed KemEnvelopePages, BundlePages, SiblingPages).
    // When Pass 1A has not yet synced every finalized subroot, or Pass 1B stopped mid-catch-up
    // before `tree_hdr.next_bundle_index`, cap `authenticated_bundle_limit` at the last verified
    // complete 256-bundle chunk boundary so unverified leaves are NEVER decrypted!
    let mut discovered_notes = 0usize;
    let all_subroots_synced = (working.finalized_subroots.len() as u64) == expected_subroot_count;
    let raw_frontier_end = working.frontier_bundle_start + working.frontier_bundles.len() as u64;
    let authenticated_bundle_limit = if !all_subroots_synced {
        (working.finalized_subroots.len() as u64) * SUBROOT_CHUNK_BUNDLES
    } else if raw_frontier_end < tree_hdr.next_bundle_index {
        (raw_frontier_end / SUBROOT_CHUNK_BUNDLES) * SUBROOT_CHUNK_BUNDLES
    } else {
        raw_frontier_end
    };
    if tree_hdr.next_memo_index > working.next_memo_index {
        let total_memo_pages = tree_hdr
            .next_memo_index
            .div_ceil(MEMO_NOTES_PER_PAGE as u64);
        if working.next_memo_index == 0 && working.birthday_slot > 0 && total_memo_pages > 1 {
            let start_pg = find_birthday_memo_page(
                &mut fetch_batch,
                program_id,
                pool_id,
                total_memo_pages,
                working.birthday_slot,
            );
            working.next_memo_index = start_pg * (MEMO_NOTES_PER_PAGE as u64);
        }
        let start_mp = working.next_memo_index / (MEMO_NOTES_PER_PAGE as u64);
        let end_mp = (tree_hdr.next_memo_index - 1) / (MEMO_NOTES_PER_PAGE as u64);
        let mp_seqs: Vec<u64> = (start_mp..=end_mp)
            .take(MAX_MEMO_SYNC_PAGES_PER_CALL)
            .collect();
        let mp_pdas: Vec<Address> = mp_seqs
            .iter()
            .map(|&s| derive_memo_pda(program_id, pool_id, s).0)
            .collect();
        let mp_fetched = fetch_batched(&mut fetch_batch, &mp_pdas)?;
        let mut memo_pages: Vec<(u64, Vec<u8>)> = Vec::with_capacity(mp_seqs.len());
        let mut needed_kem_seqs: BTreeSet<u64> = BTreeSet::new();
        let mut needed_sib_seqs: BTreeSet<u64> = BTreeSet::new();
        let mut needed_extra_bundle_seqs: BTreeSet<u64> = BTreeSet::new();
        let mut memo_cap_limit = tree_hdr.next_memo_index;

        'mp_loop: for (&seq, opt) in mp_seqs.iter().zip(mp_fetched) {
            let raw = opt.ok_or(ClientError::WitnessNotFound("MemoPage missing"))?;
            if raw.len() != MEMO_PAGE_LEN
                || raw[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] != MEMO_MAGIC
                || raw[PG_OFF_VERSION] != PROTOCOL_VERSION
                || read_u32(&raw, PG_OFF_POOL_ID) != pool_id
                || read_u64(&raw, PG_OFF_PAGE_SEQ) != seq
            {
                return Err(ClientError::InvalidEncoding("invalid MemoPage"));
            }
            let cnt = read_u16(&raw, PG_OFF_COUNT) as usize;
            if cnt > MEMO_NOTES_PER_PAGE {
                return Err(ClientError::InvalidEncoding("MemoPage count out of range"));
            }
            let page_base = seq
                .checked_mul(MEMO_NOTES_PER_PAGE as u64)
                .ok_or(ClientError::InvalidEncoding("MemoPage seq overflow"))?;
            let page_cap = page_base
                .checked_add(MEMO_NOTES_PER_PAGE as u64)
                .ok_or(ClientError::InvalidEncoding("MemoPage end overflow"))?;
            let page_filled = page_base
                .checked_add(cnt as u64)
                .ok_or(ClientError::InvalidEncoding("MemoPage filled overflow"))?;
            let required_end = page_cap.min(tree_hdr.next_memo_index);
            if page_filled < required_end {
                return Err(ClientError::InvalidEncoding(
                    "MemoPage truncated below TreeState.next_memo_index",
                ));
            }
            let start_slot = working.next_memo_index.saturating_sub(page_base) as usize;
            let limit_slot = page_filled
                .min(tree_hdr.next_memo_index)
                .saturating_sub(page_base) as usize;
            for slot in start_slot..limit_slot {
                let meta_bytes = &raw[MM_OFF_METAS + slot * MEMO_META_LEN
                    ..MM_OFF_METAS + (slot + 1) * MEMO_META_LEN];
                if let Some(meta) = MemoMeta::decode(meta_bytes) {
                    let bi = u64::from(meta.bundle_index);
                    if bi >= tree_hdr.next_bundle_index {
                        return Err(ClientError::InvalidEncoding(
                            "MemoMeta bundle_index exceeds TreeState.next_bundle_index",
                        ));
                    }
                    highest_scanned_bundle_index = Some(
                        highest_scanned_bundle_index
                            .map_or(bi, |prev| prev.max(bi)),
                    );
                    // Never ingest unsealed tail memos beyond the contiguous frontier synced by
                    // Pass 1B; stop cleanly before them so the next pass syncs the frontier first.
                    let chunk_idx = bi / SUBROOT_CHUNK_BUNDLES;
                    let is_sealed_chunk = (chunk_idx as usize) < working.finalized_subroots.len();
                    if bi >= authenticated_bundle_limit && !is_sealed_chunk {
                        memo_cap_limit = page_base + slot as u64;
                        if slot > start_slot {
                            memo_pages.push((seq, raw));
                        }
                        break 'mp_loop;
                    }
                    if (meta.flags & MEMO_META_FLAG_HAS_KEM) != 0
                        && meta.kem_index != MEMO_INDEX_NONE
                    {
                        needed_kem_seqs.insert(u64::from(meta.kem_index) / (KEMS_PER_PAGE as u64));
                    }
                    if meta.sibling_index != MEMO_INDEX_NONE {
                        needed_sib_seqs
                            .insert(u64::from(meta.sibling_index) / (SIBLINGS_PER_PAGE as u64));
                    }
                    let in_frontier = bi >= working.frontier_bundle_start
                        && bi < authenticated_bundle_limit;
                    if !in_frontier && is_sealed_chunk {
                        let start_bi = chunk_idx * SUBROOT_CHUNK_BUNDLES;
                        let end_bi = start_bi + SUBROOT_CHUNK_BUNDLES - 1;
                        for bseq in (start_bi / (BUNDLES_PER_PAGE as u64))
                            ..=(end_bi / (BUNDLES_PER_PAGE as u64))
                        {
                            if !fetched_bundle_seqs.contains(&bseq) {
                                needed_extra_bundle_seqs.insert(bseq);
                            }
                        }
                    }
                }
            }
            memo_pages.push((seq, raw));
        }

        // In Strict mode, add fresh per-sync CSPRNG-keyed HRW decoys on KEM, Sibling, and sealed
        // Bundle fetches so the RPC can neither subtract decoys from TreeState nor fingerprint nk.
        if options.privacy_mode == SyncPrivacyMode::Strict {
            let total_kem_pages = tree_hdr
                .next_kem_index
                .div_ceil(KEMS_PER_PAGE as u64);
            if !needed_kem_seqs.is_empty() && total_kem_pages > 1 {
                for d in try_select_hrw_page_decoys(
                    &ephemeral_sync_decoy_key,
                    b"kem",
                    epoch_bucket,
                    0,
                    total_kem_pages,
                    &needed_kem_seqs,
                    STRICT_DECOY_PAGE_TARGET,
                )? {
                    needed_kem_seqs.insert(d);
                }
            }
            let total_sib_pages = tree_hdr
                .next_sibling_index
                .div_ceil(SIBLINGS_PER_PAGE as u64);
            if !needed_sib_seqs.is_empty() && total_sib_pages > 1 {
                for d in try_select_hrw_page_decoys(
                    &ephemeral_sync_decoy_key,
                    b"sib",
                    epoch_bucket,
                    0,
                    total_sib_pages,
                    &needed_sib_seqs,
                    STRICT_DECOY_PAGE_TARGET,
                )? {
                    needed_sib_seqs.insert(d);
                }
            }
            let total_bundle_pages = tree_hdr
                .next_bundle_index
                .div_ceil(BUNDLES_PER_PAGE as u64);
            if !needed_extra_bundle_seqs.is_empty() && total_bundle_pages > 1 {
                for d in try_select_hrw_page_decoys(
                    &ephemeral_sync_decoy_key,
                    b"bnd",
                    epoch_bucket,
                    0,
                    total_bundle_pages,
                    &needed_extra_bundle_seqs,
                    STRICT_DECOY_PAGE_TARGET,
                )? {
                    needed_extra_bundle_seqs.insert(d);
                }
            }
        }

        // Fetch any needed KEM, Sibling, and extra Bundle pages
        let kem_seqs: Vec<u64> = needed_kem_seqs.into_iter().collect();
        let mut kem_pages: Vec<(u64, Vec<u8>)> = Vec::with_capacity(kem_seqs.len());
        if !kem_seqs.is_empty() {
            let pdas: Vec<Address> = kem_seqs
                .iter()
                .map(|&s| derive_kem_pda(program_id, pool_id, s).0)
                .collect();
            for (&seq, opt) in kem_seqs
                .iter()
                .zip(fetch_batched(&mut fetch_batch, &pdas)?)
            {
                let raw = opt.ok_or(ClientError::WitnessNotFound("KemEnvelopePage missing"))?;
                kem_pages.push((seq, raw));
            }
        }

        let sib_seqs: Vec<u64> = needed_sib_seqs.into_iter().collect();
        let mut sib_pages: Vec<(u64, Vec<u8>)> = Vec::with_capacity(sib_seqs.len());
        if !sib_seqs.is_empty() {
            let pdas: Vec<Address> = sib_seqs
                .iter()
                .map(|&s| derive_sibling_pda(program_id, pool_id, s).0)
                .collect();
            for (&seq, opt) in sib_seqs
                .iter()
                .zip(fetch_batched(&mut fetch_batch, &pdas)?)
            {
                let raw = opt.ok_or(ClientError::WitnessNotFound("SiblingPage missing"))?;
                sib_pages.push((seq, raw));
            }
        }

        let extra_b_seqs: Vec<u64> = needed_extra_bundle_seqs.into_iter().collect();
        if !extra_b_seqs.is_empty() {
            let pdas: Vec<Address> = extra_b_seqs
                .iter()
                .map(|&s| derive_bundle_pda(program_id, pool_id, s).0)
                .collect();
            for (&seq, opt) in extra_b_seqs
                .iter()
                .zip(fetch_batched(&mut fetch_batch, &pdas)?)
            {
                let raw = opt.ok_or(ClientError::WitnessNotFound("BundlePage missing"))?;
                bundle_page_cache.push((seq, raw));
            }
        }

        let m_refs: Vec<(u64, &[u8])> = memo_pages.iter().map(|(s, b)| (*s, b.as_slice())).collect();
        let b_refs: Vec<(u64, &[u8])> = bundle_page_cache
            .iter()
            .map(|(s, b)| (*s, b.as_slice()))
            .collect();
        let s_refs: Vec<(u64, &[u8])> = sib_pages.iter().map(|(s, b)| (*s, b.as_slice())).collect();
        let k_refs: Vec<(u64, &[u8])> = kem_pages.iter().map(|(s, b)| (*s, b.as_slice())).collect();

        discovered_notes = working.ingest_memo_pages(
            fvk,
            &m_refs,
            &b_refs,
            &s_refs,
            &k_refs,
            Some(memo_cap_limit),
        )?;
    }

    // Freeze ANY pre-existing owned notes (spent or unspent) in newly sealed chunks whose
    // BundlePages weren't in frontier so `authenticate_notes_with_fvk` can always verify every note.
    let unfrozen_chunks: BTreeSet<u64> = working
        .notes
        .iter()
        .filter(|n| n.frozen_intra_siblings.is_none())
        .map(|n| n.bundle_index / SUBROOT_CHUNK_BUNDLES)
        .filter(|&c| (c as usize) < working.finalized_subroots.len())
        .collect();
    if !unfrozen_chunks.is_empty() {
        let mut needed_bp: BTreeSet<u64> = BTreeSet::new();
        for &c in &unfrozen_chunks {
            let start_bi = c * SUBROOT_CHUNK_BUNDLES;
            let end_bi = start_bi + SUBROOT_CHUNK_BUNDLES - 1;
            for bseq in (start_bi / (BUNDLES_PER_PAGE as u64))..=(end_bi / (BUNDLES_PER_PAGE as u64)) {
                needed_bp.insert(bseq);
            }
        }
        // In Strict privacy mode, split ownership-dependent BundlePage fetches into batches of at
        // most 4 real pages so EVERY batch reserves >= 4 cover/decoy pages (preventing zero-decoy
        // exposure when a wallet owns notes across >= 8 pages!).
        let real_seqs: Vec<u64> = needed_bp.into_iter().collect();
        let total_bundle_pages = tree_hdr
            .next_bundle_index
            .div_ceil(BUNDLES_PER_PAGE as u64);
        let window_epoch = epoch_bucket ^ (tree_hdr.next_bundle_index / SUBROOT_CHUNK_BUNDLES);
        let mut bmap: std::collections::HashMap<u64, [u8; 32]> = std::collections::HashMap::new();
        const MAX_REAL_PER_FREEZE_BATCH: usize = 4;
        for (batch_idx, chunk_real) in real_seqs.chunks(MAX_REAL_PER_FREEZE_BATCH).enumerate() {
            let mut batch_set: BTreeSet<u64> = chunk_real.iter().copied().collect();
            if options.privacy_mode == SyncPrivacyMode::Strict && total_bundle_pages > 1 {
                for d in try_select_hrw_page_decoys(
                    &ephemeral_sync_decoy_key,
                    b"frz",
                    window_epoch.wrapping_add(batch_idx as u64),
                    0,
                    total_bundle_pages,
                    &batch_set,
                    STRICT_DECOY_PAGE_TARGET,
                )? {
                    batch_set.insert(d);
                }
            }
            let seqs: Vec<u64> = batch_set.into_iter().collect();
            let pdas: Vec<Address> = seqs
                .iter()
                .map(|&s| derive_bundle_pda(program_id, pool_id, s).0)
                .collect();
            for (&seq, opt) in seqs
                .iter()
                .zip(fetch_batched(&mut fetch_batch, &pdas)?)
            {
                let raw = opt.ok_or(ClientError::WitnessNotFound("BundlePage missing for freeze"))?;
                if raw.len() != BUNDLE_PAGE_LEN
                    || raw[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] != BUNDLE_MAGIC
                    || raw[PG_OFF_VERSION] != PROTOCOL_VERSION
                    || read_u32(&raw, PG_OFF_POOL_ID) != pool_id
                    || read_u64(&raw, PG_OFF_PAGE_SEQ) != seq
                {
                    return Err(ClientError::InvalidEncoding("invalid BundlePage during freeze"));
                }
                let cnt = read_u16(&raw, PG_OFF_COUNT) as usize;
                if cnt > BUNDLES_PER_PAGE {
                    return Err(ClientError::InvalidEncoding(
                        "BundlePage count out of range during freeze",
                    ));
                }
                let base = seq
                    .checked_mul(BUNDLES_PER_PAGE as u64)
                    .ok_or(ClientError::InvalidEncoding("BundlePage seq overflow"))?;
                for i in 0..cnt {
                    let leaf = read_32(&raw, BN_OFF_BUNDLES + i * 32);
                    audren_circuits::poseidon::fr_from_be_bytes_strict(&leaf)
                        .ok_or(ClientError::InvalidFieldElement)?;
                    bmap.insert(base + i as u64, leaf);
                }
            }
        }
        for &c in &unfrozen_chunks {
            let start_bi = c * SUBROOT_CHUNK_BUNDLES;
            let mut chunk_fr = Vec::with_capacity(SUBROOT_CHUNK_BUNDLES as usize);
            let mut chunk_be = Vec::with_capacity(SUBROOT_CHUNK_BUNDLES as usize);
            for off in 0..SUBROOT_CHUNK_BUNDLES {
                let leaf = bmap
                    .get(&(start_bi + off))
                    .ok_or(ClientError::WitnessNotFound("incomplete 256-bundle chunk for freeze"))?;
                let fr = audren_circuits::poseidon::fr_from_be_bytes_strict(leaf)
                    .ok_or(ClientError::InvalidFieldElement)?;
                chunk_be.push(*leaf);
                chunk_fr.push(fr);
            }
            let (chunk_root, _) =
                crate::store::compute_binary_chunk_256_root_and_siblings(&chunk_fr, 0);
            if audren_circuits::poseidon::fr_to_be_bytes(&chunk_root)
                != working.finalized_subroots[c as usize]
            {
                return Err(ClientError::InvalidEncoding(
                    "BundlePage chunk root disagrees with finalized_subroots during freeze",
                ));
            }
            for note in &mut working.notes {
                if note.frozen_intra_siblings.is_none()
                    && note.bundle_index / SUBROOT_CHUNK_BUNDLES == c
                {
                    let offset = (note.bundle_index - start_bi) as usize;
                    if chunk_be[offset] != note.bundle_leaf {
                        return Err(ClientError::InvalidEncoding(
                            "owned note bundle_leaf disagrees with verified chunk during freeze",
                        ));
                    }
                    let (_root, sibs) =
                        crate::store::compute_binary_chunk_256_root_and_siblings(&chunk_fr, offset);
                    let mut sibs_be = [[0u8; 32]; crate::store::SUBROOT_CHUNK_LEVELS];
                    for i in 0..crate::store::SUBROOT_CHUNK_LEVELS {
                        sibs_be[i] = audren_circuits::poseidon::fr_to_be_bytes(&sibs[i]);
                    }
                    note.frozen_intra_siblings = Some(sibs_be);
                }
            }
        }
    }

    let memos_caught_up = working.next_memo_index >= tree_hdr.next_memo_index;
    if !memos_caught_up {
        if let Some(highest_bi) = highest_scanned_bundle_index {
            working.prune_frontier(highest_bi.min(tree_hdr.stable_bundle_index));
        }
    }

    // Only prune frontier chunks and stream NullifierPages once MemoPage recovery has caught up
    // to `tree_hdr.next_memo_index`; otherwise multi-pass recovery could drop frontier chunks or
    // discard spend prefixes for notes discovered in a subsequent pass.
    let mut marked_spent = 0usize;
    if memos_caught_up {
        working.prune_frontier(tree_hdr.stable_bundle_index);

        // Pass 2: Stream all new NullifierPages up to `tree_hdr.nf_count` AND unconditionally
        // reconcile a trailing 1-page (600-nullifier) reorg lookback window whenever
        // `tree_hdr.nf_count > 0` — independent of wallet note count (zero RPC ownership oracle)
        // and independent of catch-up gap — pinning exact `recheck_from` so older spends stay untouched.
        if tree_hdr.nf_count > 0 {
            let end_nf = (tree_hdr.nf_count - 1) / (NF_PER_PAGE as u64);
            let recheck_from = working.next_nf_index.saturating_sub(NF_PER_PAGE as u64);
            let start_nf = recheck_from / (NF_PER_PAGE as u64);
            let seqs: Vec<u64> = (start_nf..=end_nf).take(MAX_SYNC_PAGES_PER_CALL).collect();
            let pdas: Vec<Address> = seqs
                .iter()
                .map(|&s| derive_nf_page_pda(program_id, pool_id, s).0)
                .collect();
            let fetched = fetch_batched(&mut fetch_batch, &pdas)?;
            let mut nf_pages: Vec<(u64, Vec<u8>)> = Vec::with_capacity(seqs.len());
            for (&seq, opt) in seqs.iter().zip(fetched) {
                let raw = opt.ok_or(ClientError::WitnessNotFound("NullifierPage missing"))?;
                nf_pages.push((seq, raw));
            }
            let refs: Vec<(u64, &[u8])> =
                nf_pages.iter().map(|(s, b)| (*s, b.as_slice())).collect();
            let last_seq = *seqs.last().unwrap();
            let expected_pass_end = if last_seq == end_nf {
                tree_hdr.nf_count
            } else {
                (last_seq + 1) * (NF_PER_PAGE as u64)
            };
            marked_spent = working.reconcile_nullifier_pages_checked(
                &refs,
                recheck_from,
                Some(tree_hdr.nf_count),
                Some(expected_pass_end),
            )?;
            working.verified_nf_horizon = working.next_nf_index;
        }
    }

    // Promote unauthenticated notes ONLY after ALL THREE conditions hold:
    //   1. Forest frontier + subroots caught up to `tree_hdr.next_bundle_index`
    //   2. Memo recovery & NullifierPage catch-up reached `tree_hdr.nf_count` (zero stale-spent!)
    //   3. `TreeState` 52 peaks match `GlobalRootHistory.A_global` under the active Groth16 VK
    //      AND every note's full height-26 Merkle path matches its verified peak!
    let forest_caught_up = working.finalized_subroots.len() as u64 == tree_hdr.subroot_count
        && working.frontier_bundle_start + (working.frontier_bundles.len() as u64)
            >= tree_hdr.next_bundle_index;
    let nf_caught_up = memos_caught_up && working.next_nf_index >= tree_hdr.nf_count;
    let fully_caught_up = forest_caught_up && nf_caught_up;
    if fully_caught_up && !working.notes.is_empty() {
        working.authenticate_notes_with_fvk(fvk, &tree_raw, &root_history, vk_ref)?;
    }

    *store = working;

    Ok(SyncSummary {
        discovered_notes,
        marked_spent,
        fully_caught_up,
        tree_header: tree_hdr,
        tree_raw,
        root_history,
    })
}
