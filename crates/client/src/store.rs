//! Zero-indexer unified `CompactWalletStore` for Audren v2 (`H = 26` Regular Redundant Binary
//! Forest, `52` uncompressed peaks, `100,663,295` bundle capacity).
//!
//! Retains ONLY:
//! - Frozen 8-level binary intra-chunk siblings (`8 × 32 B = 256 B`) for each owned unspent note
//!   whose 256-bundle chunk has sealed into `SubrootPage`
//! - `32 B` finalized height-8 subroots (`~1.28 MB` total at 10M pool bundles)
//! - Unsealed frontier tail bundles (pruned once sealed & crossed by `stable_bundle_index`)
//! - Owned notes with verified bundle-opening siblings across all 3 bundle types (`Deposit`,
//!   `Transact` slots `0..=2`, `ExecViaEscrow` slots `0..=3`)

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};

use ark_bls12_381::Fr;
use audren_circuits::{
    joinsplit::JoinSplitInputWitness,
    merkle::{ForestMerklePath, FOREST_PATH_STEPS},
    note::{
        compute_deposit_bundle, compute_deposit_user_pre, compute_exec_bundle,
        compute_exec_out_pre, compute_exec_pre, compute_exec_rfd_pre, compute_note_commitment,
        compute_pair01_nf, compute_real_nullifier, compute_transact_bundle,
        compute_transact_eff_blinding, derive_asset_id, derive_stealth_owner,
    },
    poseidon::{domain_fr, fr_from_be_bytes_strict, fr_to_be_bytes, poseidon2_hash3},
    solana_export::{compute_a_global_compressed, g1_to_zcash_be_compressed},
};
use audren_core::{
    instruction::{
        BUNDLE_KIND_DEPOSIT, BUNDLE_KIND_EXEC, BUNDLE_KIND_TRANSACT, MEMO_META_FLAG_DYNAMIC,
        MEMO_META_FLAG_HAS_KEM, MEMO_META_FLAG_REFUND,
    },
    layout::{
        read_32, read_u16, read_u32, read_u64, GlobalRootHistory, MemoMeta, SiblingRecord,
        TreeStateHeader, BUNDLES_PER_PAGE, BUNDLE_MAGIC, BUNDLE_PAGE_LEN, BN_OFF_BUNDLES,
        KEMS_PER_PAGE, KEM_PAGE_LEN, KEM_PAGE_MAGIC, KM_OFF_CAPSULES, MEMO_CT_LEN,
        MEMO_ENTRY_WIRE_LEN, MEMO_INDEX_NONE, MEMO_MAGIC, MEMO_META_LEN, MEMO_NOTES_PER_PAGE,
        MEMO_PAGE_LEN, MEMO_PAYMENT_ID_LEN, MM_OFF_CIPHERTEXTS, MM_OFF_EPHEMERAL_PKS, MM_OFF_METAS,
        MM_OFF_VIEW_TAGS, NF_OFF_PREFIXES, NF_PAGE_LEN, NF_PAGE_MAGIC, NF_PER_PAGE, NF_PREFIX_LEN,
        PG_OFF_COUNT, PG_OFF_MAGIC, PG_OFF_PAGE_SEQ, PG_OFF_POOL_ID, PG_OFF_VERSION,
        SB_OFF_RECORDS, SIBLINGS_PER_PAGE, SIBLING_MAGIC, SIBLING_PAGE_LEN, SR_OFF_ROOTS,
        SUBROOTS_PER_PAGE, SUBROOT_CHUNK_BUNDLES, SUBROOT_MAGIC, SUBROOT_PAGE_LEN, TREE_MAGIC,
        TREE_STATE_LEN, TR_OFF_DIGITS, TR_OFF_LIVE_PEAKS, TR_OFF_MAGIC, TR_OFF_NEXT_BUNDLE,
        TR_OFF_POOL_ID, TR_OFF_STABLE_BUNDLE_INDEX, TR_OFF_STABLE_DIGITS, TR_OFF_STABLE_PEAKS,
        TR_OFF_SUBROOT_COUNT, TR_OFF_VERSION,
    },
    DOMAIN_NODE, FOREST_HEIGHT, MAX_BUNDLES, PROTOCOL_VERSION, ROOT_RING_EPOCH, ROOT_RING_SLOT,
    TOTAL_PEAKS, XWING_CT_LEN,
};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::{
    keys::{
        compute_kem_id, try_decrypt_memo_entry, DecryptedMemo, FullViewingKey,
        SelectiveDisclosureProof,
    },
    ClientError,
};

/// Height of one sealed `SubrootPage` chunk (`2^8 = 256` bundles).
pub const SUBROOT_CHUNK_LEVELS: usize = 8;
const MAX_SUBROOTS: u64 = MAX_BUNDLES / SUBROOT_CHUNK_BUNDLES;
/// Number of upper Poseidon2 binary levels above height-8 subroots (`h = 9..=25` -> `17` levels).
const UPPER_SUBROOT_LEVELS: usize = FOREST_HEIGHT - SUBROOT_CHUNK_LEVELS - 1;
/// Hard bounds on the process-wide public subroot Merkle cache (shared cleanly across repeated
/// Rust calls and Swift/Kotlin UniFFI JSON round-trips; stores ONLY public on-chain subroot hashes).
const SUBROOT_SLAB_SHIFT: usize = 10;
const SUBROOT_SLAB_NODES: usize = 1 << SUBROOT_SLAB_SHIFT; // 1,024 nodes = 32 KiB per slab
const SUBROOT_SLAB_MASK: usize = SUBROOT_SLAB_NODES - 1;
const MAX_SUBROOT_CACHE_ENTRIES: usize = 2;
const MAX_SUBROOT_CACHE_TOTAL_LEAVES: usize = 400_000;
const MAX_AGLOBAL_CACHE_ENTRIES: usize = 8;

/// Immutable, byte-verified upper Poseidon2 binary tree built over public `finalized_subroots`,
/// stored in reference-counted `1,024`-node slabs (`32 KiB` each) so:
/// - Extending by `+delta` subroots shares all complete prior slabs via `Arc::clone` (copying at
///   most the single `<= 32 KiB` partial tail slab per growing level + `O(delta + log N)` hashes),
/// - Peak `(h > 8, sr_start)` == `upper_node(h - 9, sr_start >> (h - 8))`,
/// - Witness sibling at height `h > 8` == `upper_node(h - 9, (sr_idx >> (h - 8)) ^ 1)`, and
/// - Every lookup validates exact byte equality against `level0_slabs` (`O(N)` `memcmp`), so any
///   in-place mutation, replacement, truncation, or untrusted JSON change invalidates immediately.
#[derive(Clone)]
struct SubrootTreeData {
    count: usize,
    level0_slabs: Vec<Arc<Vec<[u8; 32]>>>,
    upper_counts: [usize; UPPER_SUBROOT_LEVELS],
    /// `upper_slabs[l]` stores complete nodes at forest height `9 + l` (`l = 0..17`) in 1,024-node slabs.
    upper_slabs: [Vec<Arc<Vec<Fr>>>; UPPER_SUBROOT_LEVELS],
}

fn append_slabs_copy<T: Copy>(
    slabs: &mut Vec<Arc<Vec<T>>>,
    old_count: usize,
    new_items: &[T],
) {
    if new_items.is_empty() {
        return;
    }
    let full_slabs = old_count >> SUBROOT_SLAB_SHIFT;
    let old_tail = old_count & SUBROOT_SLAB_MASK;
    slabs.truncate(full_slabs + usize::from(old_tail > 0));
    let mut pos = 0usize;
    if old_tail > 0 {
        let take = (SUBROOT_SLAB_NODES - old_tail).min(new_items.len());
        let mut tail = Vec::with_capacity(old_tail + take);
        tail.extend_from_slice(&slabs[full_slabs][..old_tail]);
        tail.extend_from_slice(&new_items[..take]);
        slabs[full_slabs] = Arc::new(tail);
        pos += take;
    }
    while pos < new_items.len() {
        let take = SUBROOT_SLAB_NODES.min(new_items.len() - pos);
        let mut slab = Vec::with_capacity(take);
        slab.extend_from_slice(&new_items[pos..pos + take]);
        slabs.push(Arc::new(slab));
        pos += take;
    }
}

impl SubrootTreeData {
    fn empty() -> Self {
        Self {
            count: 0,
            level0_slabs: Vec::new(),
            upper_counts: [0; UPPER_SUBROOT_LEVELS],
            upper_slabs: std::array::from_fn(|_| Vec::new()),
        }
    }

    fn matches_prefix(&self, subroots: &[[u8; 32]], count: usize) -> bool {
        if self.count < count || subroots.len() < count {
            return false;
        }
        let mut idx = 0usize;
        for slab in &self.level0_slabs {
            if idx >= count {
                break;
            }
            let take = slab.len().min(count - idx);
            if slab[..take] != subroots[idx..idx + take] {
                return false;
            }
            idx += take;
        }
        idx == count
    }

    fn level0_bytes(&self, idx: usize) -> &[u8; 32] {
        &self.level0_slabs[idx >> SUBROOT_SLAB_SHIFT][idx & SUBROOT_SLAB_MASK]
    }

    fn upper_node(&self, level: usize, idx: usize) -> Fr {
        self.upper_slabs[level][idx >> SUBROOT_SLAB_SHIFT][idx & SUBROOT_SLAB_MASK]
    }

    fn extend_from(&mut self, subroots: &[[u8; 32]]) -> Result<(), ClientError> {
        let old_len = self.count;
        debug_assert!(subroots.len() >= old_len);
        // Validate every newly appended subroot as a canonical BLS12-381 scalar first.
        let mut new_frs = Vec::with_capacity(subroots.len() - old_len);
        for raw in &subroots[old_len..] {
            new_frs.push(fr_from_be_bytes_strict(raw).ok_or(ClientError::InvalidFieldElement)?);
        }
        append_slabs_copy(&mut self.level0_slabs, old_len, &subroots[old_len..]);
        self.count = subroots.len();
        let d_node = domain_fr(&DOMAIN_NODE);
        // Level 0 (`h = 9`): pair newly completed leaves from `level0_slabs`.
        let l0_old = self.upper_counts[0];
        let l0_target = self.count / 2;
        if l0_target > l0_old {
            let mut added = Vec::with_capacity(l0_target - l0_old);
            for k in l0_old..l0_target {
                let left_idx = 2 * k;
                let right_idx = left_idx + 1;
                let left = if left_idx >= old_len {
                    new_frs[left_idx - old_len]
                } else {
                    fr_from_be_bytes_strict(self.level0_bytes(left_idx))
                        .ok_or(ClientError::InvalidFieldElement)?
                };
                let right = if right_idx >= old_len {
                    new_frs[right_idx - old_len]
                } else {
                    fr_from_be_bytes_strict(self.level0_bytes(right_idx))
                        .ok_or(ClientError::InvalidFieldElement)?
                };
                added.push(poseidon2_hash3(left, right, d_node));
            }
            append_slabs_copy(&mut self.upper_slabs[0], l0_old, &added);
            self.upper_counts[0] = l0_target;
        }
        // Upper levels `l = 1..UPPER_SUBROOT_LEVELS` (`h = 10..=25`).
        for l in 1..UPPER_SUBROOT_LEVELS {
            let prev_len = self.upper_counts[l - 1];
            let cur_old = self.upper_counts[l];
            let cur_target = prev_len / 2;
            if cur_target <= cur_old {
                break;
            }
            let mut next_nodes = Vec::with_capacity(cur_target - cur_old);
            for j in cur_old..cur_target {
                let left = self.upper_node(l - 1, 2 * j);
                let right = self.upper_node(l - 1, 2 * j + 1);
                next_nodes.push(poseidon2_hash3(left, right, d_node));
            }
            append_slabs_copy(&mut self.upper_slabs[l], cur_old, &next_nodes);
            self.upper_counts[l] = cur_target;
        }
        Ok(())
    }
}

fn global_subroot_cache() -> &'static Mutex<Vec<Arc<SubrootTreeData>>> {
    static CACHE: OnceLock<Mutex<Vec<Arc<SubrootTreeData>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Vec::new()))
}

fn get_or_build_subroot_tree(subroots: &[[u8; 32]]) -> Result<Arc<SubrootTreeData>, ClientError> {
    if subroots.is_empty() {
        return Ok(Arc::new(SubrootTreeData::empty()));
    }
    let prefix_base: Option<Arc<SubrootTreeData>> = {
        let mut guard = global_subroot_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // 1. Exact or prefix hit (zero hashing, zero allocation; never evicts a longer matching tree).
        if let Some(pos) = guard
            .iter()
            .position(|entry| entry.matches_prefix(subroots, subroots.len()))
        {
            let hit = Arc::clone(&guard[pos]);
            if pos + 1 < guard.len() {
                let item = guard.remove(pos);
                guard.push(item);
            }
            return Ok(hit);
        }
        // 2. Longest strict prefix hit for O(delta + log N) hashing + slab-shared extension outside lock.
        guard
            .iter()
            .filter(|entry| {
                entry.count < subroots.len() && entry.matches_prefix(subroots, entry.count)
            })
            .max_by_key(|entry| entry.count)
            .cloned()
    };

    let mut built = match prefix_base {
        Some(base) => (*base).clone(),
        None => SubrootTreeData::empty(),
    };
    built.extend_from(subroots)?;
    let arc = Arc::new(built);

    if subroots.len() <= MAX_SUBROOT_CACHE_TOTAL_LEAVES {
        let mut guard = global_subroot_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // If another thread already cached an equal or longer matching tree while we worked, keep it.
        if guard
            .iter()
            .any(|entry| entry.matches_prefix(subroots, subroots.len()))
        {
            return Ok(arc);
        }
        // Replace any strict prefix superseded by this extension.
        guard.retain(|entry| {
            !(entry.count <= subroots.len() && entry.matches_prefix(subroots, entry.count))
        });
        while guard.len() >= MAX_SUBROOT_CACHE_ENTRIES
            || guard.iter().map(|e| e.count).sum::<usize>() + subroots.len()
                > MAX_SUBROOT_CACHE_TOTAL_LEAVES
        {
            if guard.is_empty() {
                break;
            }
            guard.remove(0);
        }
        guard.push(Arc::clone(&arc));
    }
    Ok(arc)
}

type AGlobalCacheEntry = ([u8; 32], [u8; 48]);

fn global_a_global_cache() -> &'static Mutex<Vec<AGlobalCacheEntry>> {
    static CACHE: OnceLock<Mutex<Vec<AGlobalCacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Vec::new()))
}

pub(crate) fn compute_a_global_cached(
    vk: &ark_groth16::VerifyingKey<ark_bls12_381::Bls12_381>,
    peaks_be: &[[u8; 32]; TOTAL_PEAKS],
    peaks_fr: &[Fr],
) -> [u8; 48] {
    let mut hasher = Sha256::new();
    hasher.update(b"audren/cache/a_global/v1");
    for pt in &vk.gamma_abc_g1[..1 + TOTAL_PEAKS] {
        hasher.update(g1_to_zcash_be_compressed(pt));
    }
    for pk in peaks_be {
        hasher.update(pk);
    }
    let key: [u8; 32] = hasher.finalize().into();

    {
        let mut guard = global_a_global_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = guard.iter().position(|(k, _)| *k == key) {
            let val = guard[pos].1;
            if pos + 1 < guard.len() {
                let item = guard.remove(pos);
                guard.push(item);
            }
            return val;
        }
    }

    let computed = compute_a_global_compressed(vk, peaks_fr);
    let mut guard = global_a_global_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(pos) = guard.iter().position(|(k, _)| *k == key) {
        guard.remove(pos);
    } else if guard.len() >= MAX_AGLOBAL_CACHE_ENTRIES {
        guard.remove(0);
    }
    guard.push((key, computed));
    computed
}

fn parse_canonical_u64_str(s: &str) -> Result<u64, String> {
    let bytes = s.as_bytes();
    let valid_canon = bytes == b"0"
        || (!bytes.is_empty()
            && (b'1'..=b'9').contains(&bytes[0])
            && bytes.iter().all(u8::is_ascii_digit));
    if !valid_canon {
        return Err("expected canonical base-10 u64 string".to_string());
    }
    s.parse::<u64>().map_err(|e| e.to_string())
}

fn deserialize_u64_str<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let s = String::deserialize(d)?;
    parse_canonical_u64_str(&s).map_err(serde::de::Error::custom)
}

fn deserialize_opt_u64_str<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    match Option::<String>::deserialize(d)? {
        None => Ok(None),
        Some(s) => parse_canonical_u64_str(&s).map(Some).map_err(serde::de::Error::custom),
    }
}

fn parse_hex_exact<const N: usize>(s: &str) -> Result<[u8; N], String> {
    if s.len() != N * 2 || !s.is_ascii() {
        return Err(format!("expected {} hex chars", N * 2));
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = (bytes[i * 2] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex digit".to_string())?;
        let lo = (bytes[i * 2 + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex digit".to_string())?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

fn deserialize_hex_exact<'de, D: Deserializer<'de>, const N: usize>(
    d: D,
) -> Result<[u8; N], D::Error> {
    let s = String::deserialize(d)?;
    parse_hex_exact::<N>(&s).map_err(serde::de::Error::custom)
}

fn deserialize_vec_hex_exact<'de, D: Deserializer<'de>, const N: usize>(
    d: D,
) -> Result<Vec<[u8; N]>, D::Error> {
    let items = Vec::<String>::deserialize(d)?;
    let mut out = Vec::with_capacity(items.len());
    for s in items {
        out.push(parse_hex_exact::<N>(&s).map_err(serde::de::Error::custom)?);
    }
    Ok(out)
}

fn deserialize_opt_frozen_sibs<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<[[u8; 32]; SUBROOT_CHUNK_LEVELS]>, D::Error> {
    let Some(items) = Option::<Vec<String>>::deserialize(d)? else {
        return Ok(None);
    };
    if items.len() != SUBROOT_CHUNK_LEVELS {
        return Err(serde::de::Error::custom("expected 8 frozen binary siblings"));
    }
    let mut out = [[0u8; 32]; SUBROOT_CHUNK_LEVELS];
    for (i, s) in items.into_iter().enumerate() {
        out[i] = parse_hex_exact::<32>(&s).map_err(serde::de::Error::custom)?;
    }
    Ok(Some(out))
}

/// Verified v2 root snapshot combining `TreeState` (`digits`, `peaks[52]`) with
/// `GlobalRootHistory` (`ring_kind`, `ring_idx`, `a_global`, `sha256_root`, `slot`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootSnapshotChoice {
    pub ring_kind: u8,
    pub ring_idx: u8,
    pub slot: u64,
    pub a_global: [u8; 48],
    pub sha256_root: [u8; 32],
    pub bundle_count: u64,
    pub digits: [u8; FOREST_HEIGHT],
    pub peaks: [[u8; 32]; TOTAL_PEAKS],
}

impl RootSnapshotChoice {
    pub fn peaks_fr(&self) -> Result<Vec<Fr>, ClientError> {
        self.peaks
            .iter()
            .map(|b| fr_from_be_bytes_strict(b).ok_or(ClientError::InvalidFieldElement))
            .collect()
    }
}

/// An owned shielded note tracked by `CompactWalletStore` (supports all 3 bundle kinds & all 8 slots).
#[derive(Clone, PartialEq, Eq)]
pub struct OwnedNote {
    pub pool_id: u32,
    pub bundle_index: u64,
    pub slot_in_bundle: u8,
    pub bundle_kind: u8,
    pub memo_index: u64,
    pub mint: [u8; 32],
    pub amount: u64,
    pub tweak: [u8; 32],
    /// Effective blinding for `JoinSplitInputWitness`:
    /// - `Deposit` & `Exec` slots 2/3: direct note blinding
    /// - `Transact` slots 0..=2 & `Exec` change slots 0..=1: `P2(raw_blinding, rho_j, DOMAIN_EFF_BLIND)`
    pub blinding: [u8; 32],
    pub stealth_owner: [u8; 32],
    pub commitment: [u8; 32],
    pub bundle_leaf: [u8; 32],
    pub nullifier: [u8; 32],
    pub sib_a: [u8; 32],
    pub sib_b: [u8; 32],
    pub sib_c: [u8; 32],
    pub producer_nf0: [u8; 32],
    pub exec_other_out_amount: u64,
    pub exec_other_rfd_amount: u64,
    pub payment_id: [u8; MEMO_PAYMENT_ID_LEN],
    pub is_dynamic: bool,
    pub is_refund: bool,
    pub spent: bool,
    /// Exact global `NullifierPage` index at which this note's spend was observed (enables safe
    /// snapshot rewind when low-level callers ingest nullifiers ahead of a `TreeState` snapshot).
    pub spent_nf_index: Option<u64>,
    /// `true` ONLY once the note's ownership (`FullViewingKey`), opening, height-26 Merkle path
    /// against verified `TreeState` peaks (`GlobalRootHistory.A_global`), AND full `NullifierPage`
    /// catch-up have all been verified via [`CompactWalletStore::authenticate_notes_with_fvk`].
    /// Trusted same-app round-trips via [`CompactWalletStore::from_json_bytes`] preserve persisted
    /// state; restoring from untrusted backups MUST use
    /// [`CompactWalletStore::from_untrusted_cache_with_birthday`], which retains only the
    /// `A_global`-verifiable forest cache and resyncs memos and nullifiers from scratch.
    pub authenticated: bool,
    /// Frozen 8-level binary intra-chunk siblings (`256 B`) populated once the 256-bundle chunk seals.
    pub frozen_intra_siblings: Option<[[u8; 32]; SUBROOT_CHUNK_LEVELS]>,
}

impl Drop for OwnedNote {
    fn drop(&mut self) {
        self.tweak.zeroize();
        self.blinding.zeroize();
    }
}

impl std::fmt::Debug for OwnedNote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedNote")
            .field("pool_id", &self.pool_id)
            .field("bundle_index", &self.bundle_index)
            .field("slot_in_bundle", &self.slot_in_bundle)
            .field("bundle_kind", &self.bundle_kind)
            .field("mint", &self.mint)
            .field("amount", &self.amount)
            .field("tweak", &"<redacted>")
            .field("blinding", &"<redacted>")
            .field("spent", &self.spent)
            .field("has_frozen_siblings", &self.frozen_intra_siblings.is_some())
            .finish()
    }
}

impl OwnedNote {
    /// Export a Mode 1 `SelectiveDisclosureProof` (zero keys revealed).
    pub fn selective_disclosure_proof(&self, recipient_spend_pk: [u8; 32]) -> SelectiveDisclosureProof {
        SelectiveDisclosureProof {
            recipient_spend_pk,
            mint: self.mint,
            amount: self.amount,
            tweak: self.tweak,
            effective_blinding: self.blinding,
            stealth_owner: self.stealth_owner,
            commitment: self.commitment,
            bundle_index: self.bundle_index,
            slot_in_bundle: self.slot_in_bundle,
        }
    }

    pub fn tweak_fr(&self) -> Result<Fr, ClientError> {
        fr_from_be_bytes_strict(&self.tweak).ok_or(ClientError::InvalidFieldElement)
    }

    pub fn blinding_fr(&self) -> Result<Fr, ClientError> {
        fr_from_be_bytes_strict(&self.blinding).ok_or(ClientError::InvalidFieldElement)
    }

    pub fn bundle_leaf_fr(&self) -> Result<Fr, ClientError> {
        fr_from_be_bytes_strict(&self.bundle_leaf).ok_or(ClientError::InvalidFieldElement)
    }

    pub fn asset_id_fr(&self) -> Fr {
        derive_asset_id(&self.mint)
    }

    /// Build a complete `JoinSplitInputWitness` ready for `JoinSplitRedundantForestCircuit`.
    pub fn to_input_witness(
        &self,
        spend_sk: Fr,
        merkle_path: ForestMerklePath,
    ) -> Result<JoinSplitInputWitness, ClientError> {
        Ok(JoinSplitInputWitness {
            spend_sk,
            tweak: self.tweak_fr()?,
            asset_id: self.asset_id_fr(),
            amount: self.amount,
            blinding: self.blinding_fr()?,
            is_dummy: false,
            bundle_kind: self.bundle_kind,
            slot_in_bundle: self.slot_in_bundle,
            bundle_index: self.bundle_index,
            sib_a: fr_from_be_bytes_strict(&self.sib_a).ok_or(ClientError::InvalidFieldElement)?,
            sib_b: fr_from_be_bytes_strict(&self.sib_b).ok_or(ClientError::InvalidFieldElement)?,
            sib_c: fr_from_be_bytes_strict(&self.sib_c).ok_or(ClientError::InvalidFieldElement)?,
            producer_nf0: fr_from_be_bytes_strict(&self.producer_nf0)
                .ok_or(ClientError::InvalidFieldElement)?,
            exec_other_out_amount: self.exec_other_out_amount,
            exec_other_rfd_amount: self.exec_other_rfd_amount,
            merkle_path,
        })
    }
}

/// Cryptographically verify a decrypted memo against its on-chain `BundlePage` leaf and (when
/// `Transact` or `ExecViaEscrow`) its verified `192 B` `SiblingRecord`, returning a spend-ready `OwnedNote`.
pub fn build_verified_owned_note(
    pool_id: u32,
    fvk: &FullViewingKey,
    memo_index: u64,
    meta: MemoMeta,
    dec: &DecryptedMemo,
    bundle_leaf_be: [u8; 32],
    sibling_record: Option<SiblingRecord>,
) -> Result<OwnedNote, ClientError> {
    if dec.amount == 0 {
        return Err(ClientError::InvalidEncoding("owned note amount must be > 0"));
    }
    let bundle_index = u64::from(meta.bundle_index);
    if bundle_index >= MAX_BUNDLES {
        return Err(ClientError::InvalidEncoding("bundle_index exceeds MAX_BUNDLES"));
    }
    let spk = fr_from_be_bytes_strict(&fvk.spend_pk).ok_or(ClientError::InvalidFieldElement)?;
    let nk = fr_from_be_bytes_strict(&fvk.nk).ok_or(ClientError::InvalidFieldElement)?;
    let tweak_fr = fr_from_be_bytes_strict(&dec.tweak).ok_or(ClientError::InvalidFieldElement)?;
    let raw_blind_fr =
        fr_from_be_bytes_strict(&dec.blinding).ok_or(ClientError::InvalidFieldElement)?;
    let bundle_leaf_fr =
        fr_from_be_bytes_strict(&bundle_leaf_be).ok_or(ClientError::InvalidFieldElement)?;
    let stealth = derive_stealth_owner(spk, tweak_fr);
    if fr_to_be_bytes(&stealth) != dec.stealth_owner {
        return Err(ClientError::InvalidEncoding("stealth_owner mismatch"));
    }
    let asset_id = derive_asset_id(&dec.mint);

    let (eff_blind_fr, sib_a, sib_b, sib_c, producer_nf0_fr, exec_other_out, exec_other_rfd) =
        match meta.bundle_kind {
            BUNDLE_KIND_DEPOSIT => {
                if meta.slot_in_bundle != 0 {
                    return Err(ClientError::InvalidEncoding("Deposit slot_in_bundle must be 0"));
                }
                let user_pre = compute_deposit_user_pre(stealth, raw_blind_fr);
                let exp_leaf =
                    compute_deposit_bundle(user_pre, asset_id, dec.amount, bundle_index);
                if exp_leaf != bundle_leaf_fr {
                    return Err(ClientError::InvalidEncoding("Deposit bundle leaf mismatch"));
                }
                (
                    raw_blind_fr,
                    Fr::from(0u64),
                    Fr::from(0u64),
                    Fr::from(0u64),
                    Fr::from(0u64),
                    0u64,
                    0u64,
                )
            }
            BUNDLE_KIND_TRANSACT => {
                let Some(SiblingRecord::Transact { cm0, cm1, cm2, nf0 }) = sibling_record else {
                    return Err(ClientError::InvalidEncoding(
                        "missing Transact SiblingRecord",
                    ));
                };
                let cm0_fr = fr_from_be_bytes_strict(&cm0).ok_or(ClientError::InvalidFieldElement)?;
                let cm1_fr = fr_from_be_bytes_strict(&cm1).ok_or(ClientError::InvalidFieldElement)?;
                let cm2_fr = fr_from_be_bytes_strict(&cm2).ok_or(ClientError::InvalidFieldElement)?;
                let nf0_fr = fr_from_be_bytes_strict(&nf0).ok_or(ClientError::InvalidFieldElement)?;
                if compute_transact_bundle(cm0_fr, cm1_fr, cm2_fr, nf0_fr) != bundle_leaf_fr {
                    return Err(ClientError::InvalidEncoding("Transact bundle leaf mismatch"));
                }
                let eff_blind =
                    compute_transact_eff_blinding(nf0_fr, meta.slot_in_bundle, raw_blind_fr);
                let cm = compute_note_commitment(stealth, asset_id, dec.amount, eff_blind);
                match meta.slot_in_bundle {
                    0 => {
                        if cm != cm0_fr {
                            return Err(ClientError::InvalidEncoding("Transact cm0 mismatch"));
                        }
                        (eff_blind, cm1_fr, cm2_fr, Fr::from(0u64), nf0_fr, 0, 0)
                    }
                    1 => {
                        if cm != cm1_fr {
                            return Err(ClientError::InvalidEncoding("Transact cm1 mismatch"));
                        }
                        (eff_blind, cm0_fr, cm2_fr, Fr::from(0u64), nf0_fr, 0, 0)
                    }
                    2 => {
                        if cm != cm2_fr {
                            return Err(ClientError::InvalidEncoding("Transact cm2 mismatch"));
                        }
                        (
                            eff_blind,
                            Fr::from(0u64),
                            compute_pair01_nf(cm0_fr, cm1_fr, nf0_fr),
                            Fr::from(0u64),
                            nf0_fr,
                            0,
                            0,
                        )
                    }
                    _ => return Err(ClientError::InvalidEncoding("invalid Transact slot_in_bundle")),
                }
            }
            BUNDLE_KIND_EXEC => {
                let Some(SiblingRecord::ExecViaEscrow {
                    cm0,
                    cm1,
                    out_pre,
                    rfd_pre,
                    nf0,
                    actual_out,
                    net_refund,
                    bundle_index: rec_bi,
                    ..
                }) = sibling_record
                else {
                    return Err(ClientError::InvalidEncoding(
                        "missing ExecViaEscrow SiblingRecord",
                    ));
                };
                if rec_bi != bundle_index {
                    return Err(ClientError::InvalidEncoding(
                        "ExecViaEscrow SiblingRecord bundle_index mismatch",
                    ));
                }
                let cm0_fr = fr_from_be_bytes_strict(&cm0).ok_or(ClientError::InvalidFieldElement)?;
                let cm1_fr = fr_from_be_bytes_strict(&cm1).ok_or(ClientError::InvalidFieldElement)?;
                let out_pre_fr =
                    fr_from_be_bytes_strict(&out_pre).ok_or(ClientError::InvalidFieldElement)?;
                let rfd_pre_fr =
                    fr_from_be_bytes_strict(&rfd_pre).ok_or(ClientError::InvalidFieldElement)?;
                let nf0_fr = fr_from_be_bytes_strict(&nf0).ok_or(ClientError::InvalidFieldElement)?;
                let pair01_nf = compute_pair01_nf(cm0_fr, cm1_fr, nf0_fr);
                let exec_pre = compute_exec_pre(pair01_nf, out_pre_fr, rfd_pre_fr);
                if compute_exec_bundle(exec_pre, actual_out, net_refund, bundle_index)
                    != bundle_leaf_fr
                {
                    return Err(ClientError::InvalidEncoding("Exec bundle leaf mismatch"));
                }
                match meta.slot_in_bundle {
                    0 => {
                        let eff_blind = compute_transact_eff_blinding(nf0_fr, 0, raw_blind_fr);
                        let cm = compute_note_commitment(stealth, asset_id, dec.amount, eff_blind);
                        if cm != cm0_fr {
                            return Err(ClientError::InvalidEncoding("Exec cm0 mismatch"));
                        }
                        (
                            eff_blind,
                            cm1_fr,
                            out_pre_fr,
                            rfd_pre_fr,
                            nf0_fr,
                            actual_out,
                            net_refund,
                        )
                    }
                    1 => {
                        let eff_blind = compute_transact_eff_blinding(nf0_fr, 1, raw_blind_fr);
                        let cm = compute_note_commitment(stealth, asset_id, dec.amount, eff_blind);
                        if cm != cm1_fr {
                            return Err(ClientError::InvalidEncoding("Exec cm1 mismatch"));
                        }
                        (
                            eff_blind,
                            cm0_fr,
                            out_pre_fr,
                            rfd_pre_fr,
                            nf0_fr,
                            actual_out,
                            net_refund,
                        )
                    }
                    2 => {
                        if dec.amount != actual_out {
                            return Err(ClientError::InvalidEncoding("Exec actual_out mismatch"));
                        }
                        if compute_exec_out_pre(stealth, asset_id, raw_blind_fr) != out_pre_fr {
                            return Err(ClientError::InvalidEncoding("Exec out_pre mismatch"));
                        }
                        (
                            raw_blind_fr,
                            pair01_nf,
                            Fr::from(0u64),
                            rfd_pre_fr,
                            nf0_fr,
                            actual_out,
                            net_refund,
                        )
                    }
                    3 => {
                        if dec.amount != net_refund {
                            return Err(ClientError::InvalidEncoding("Exec net_refund mismatch"));
                        }
                        if compute_exec_rfd_pre(stealth, asset_id, raw_blind_fr) != rfd_pre_fr {
                            return Err(ClientError::InvalidEncoding("Exec rfd_pre mismatch"));
                        }
                        (
                            raw_blind_fr,
                            pair01_nf,
                            out_pre_fr,
                            Fr::from(0u64),
                            nf0_fr,
                            actual_out,
                            net_refund,
                        )
                    }
                    _ => return Err(ClientError::InvalidEncoding("invalid Exec slot_in_bundle")),
                }
            }
            _ => return Err(ClientError::InvalidEncoding("unsupported bundle_kind")),
        };

    let commitment = fr_to_be_bytes(&compute_note_commitment(
        stealth,
        asset_id,
        dec.amount,
        eff_blind_fr,
    ));
    let nullifier = fr_to_be_bytes(&compute_real_nullifier(
        nk,
        bundle_leaf_fr,
        meta.slot_in_bundle,
    ));

    Ok(OwnedNote {
        pool_id,
        bundle_index,
        slot_in_bundle: meta.slot_in_bundle,
        bundle_kind: meta.bundle_kind,
        memo_index,
        mint: dec.mint,
        amount: dec.amount,
        tweak: dec.tweak,
        blinding: fr_to_be_bytes(&eff_blind_fr),
        stealth_owner: dec.stealth_owner,
        commitment,
        bundle_leaf: bundle_leaf_be,
        nullifier,
        sib_a: fr_to_be_bytes(&sib_a),
        sib_b: fr_to_be_bytes(&sib_b),
        sib_c: fr_to_be_bytes(&sib_c),
        producer_nf0: fr_to_be_bytes(&producer_nf0_fr),
        exec_other_out_amount: exec_other_out,
        exec_other_rfd_amount: exec_other_rfd,
        payment_id: dec.payment_id,
        is_dynamic: dec.is_dynamic,
        is_refund: dec.is_refund,
        spent: false,
        spent_nf_index: None,
        authenticated: false,
        frozen_intra_siblings: None,
    })
}

/// Extract 8-level binary intra-chunk siblings (`256` bundles) and compute the chunk's height-8 root.
pub fn compute_binary_chunk_256_root_and_siblings(
    chunk_256: &[Fr],
    offset: usize,
) -> (Fr, [Fr; SUBROOT_CHUNK_LEVELS]) {
    assert_eq!(chunk_256.len(), SUBROOT_CHUNK_BUNDLES as usize);
    assert!(offset < SUBROOT_CHUNK_BUNDLES as usize);
    let d_node = domain_fr(&DOMAIN_NODE);
    let mut layer: Vec<Fr> = chunk_256.to_vec();
    let mut pos = offset;
    let mut sibs = [Fr::from(0u64); SUBROOT_CHUNK_LEVELS];
    for s in sibs.iter_mut() {
        *s = layer[pos ^ 1];
        let mut next = Vec::with_capacity(layer.len() / 2);
        for pair in layer.chunks_exact(2) {
            next.push(poseidon2_hash3(pair[0], pair[1], d_node));
        }
        layer = next;
        pos >>= 1;
    }
    (layer[0], sibs)
}

/// Persistent, indexer-free unified Audren v2 wallet store (`H = 26`).
#[derive(Clone, Debug)]
pub struct CompactWalletStore {
    pub pool_id: u32,
    pub birthday_slot: u64,
    /// Sequential finalized height-8 (`256`-bundle) binary roots (`32 B` per 256 bundles).
    pub finalized_subroots: Vec<[u8; 32]>,
    /// Starting `bundle_index` of `frontier_bundles` (always a multiple of 256).
    pub frontier_bundle_start: u64,
    /// Unsealed tail bundles starting at `frontier_bundle_start`.
    pub frontier_bundles: Vec<[u8; 32]>,
    pub next_memo_index: u64,
    pub next_nf_index: u64,
    /// Highest `next_nf_index` scanned ONLY AFTER memos were proven caught up to a matching
    /// `TreeState` head. If a low-level caller advances `next_nf_index` ahead of memo recovery,
    /// discovering any new note automatically rewinds `next_nf_index` to this verified horizon so
    /// already-spent notes can never pass authentication as spendable.
    pub verified_nf_horizon: u64,
    pub notes: Vec<OwnedNote>,
}

fn enc_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalWireNote {
    pool_id: u32,
    bundle_index: String,
    slot_in_bundle: u8,
    bundle_kind: u8,
    memo_index: String,
    mint: String,
    amount: String,
    tweak: String,
    blinding: String,
    stealth_owner: String,
    commitment: String,
    bundle_leaf: String,
    nullifier: String,
    sib_a: String,
    sib_b: String,
    sib_c: String,
    producer_nf0: String,
    exec_other_out_amount: String,
    exec_other_rfd_amount: String,
    payment_id: String,
    is_dynamic: bool,
    is_refund: bool,
    spent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    spent_nf_index: Option<String>,
    authenticated: bool,
    frozen_intra_siblings: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalWireNoteDe {
    pool_id: u32,
    #[serde(deserialize_with = "deserialize_u64_str")]
    bundle_index: u64,
    slot_in_bundle: u8,
    bundle_kind: u8,
    #[serde(deserialize_with = "deserialize_u64_str")]
    memo_index: u64,
    #[serde(deserialize_with = "deserialize_hex_exact")]
    mint: [u8; 32],
    #[serde(deserialize_with = "deserialize_u64_str")]
    amount: u64,
    #[serde(deserialize_with = "deserialize_hex_exact")]
    tweak: [u8; 32],
    #[serde(deserialize_with = "deserialize_hex_exact")]
    blinding: [u8; 32],
    #[serde(deserialize_with = "deserialize_hex_exact")]
    stealth_owner: [u8; 32],
    #[serde(deserialize_with = "deserialize_hex_exact")]
    commitment: [u8; 32],
    #[serde(deserialize_with = "deserialize_hex_exact")]
    bundle_leaf: [u8; 32],
    #[serde(deserialize_with = "deserialize_hex_exact")]
    nullifier: [u8; 32],
    #[serde(deserialize_with = "deserialize_hex_exact")]
    sib_a: [u8; 32],
    #[serde(deserialize_with = "deserialize_hex_exact")]
    sib_b: [u8; 32],
    #[serde(deserialize_with = "deserialize_hex_exact")]
    sib_c: [u8; 32],
    #[serde(deserialize_with = "deserialize_hex_exact")]
    producer_nf0: [u8; 32],
    #[serde(deserialize_with = "deserialize_u64_str")]
    exec_other_out_amount: u64,
    #[serde(deserialize_with = "deserialize_u64_str")]
    exec_other_rfd_amount: u64,
    #[serde(deserialize_with = "deserialize_hex_exact")]
    payment_id: [u8; MEMO_PAYMENT_ID_LEN],
    is_dynamic: bool,
    is_refund: bool,
    spent: bool,
    #[serde(default, deserialize_with = "deserialize_opt_u64_str")]
    spent_nf_index: Option<u64>,
    authenticated: bool,
    #[serde(deserialize_with = "deserialize_opt_frozen_sibs")]
    frozen_intra_siblings: Option<[[u8; 32]; SUBROOT_CHUNK_LEVELS]>,
}

impl From<CanonicalWireNoteDe> for OwnedNote {
    fn from(n: CanonicalWireNoteDe) -> Self {
        Self {
            pool_id: n.pool_id,
            bundle_index: n.bundle_index,
            slot_in_bundle: n.slot_in_bundle,
            bundle_kind: n.bundle_kind,
            memo_index: n.memo_index,
            mint: n.mint,
            amount: n.amount,
            tweak: n.tweak,
            blinding: n.blinding,
            stealth_owner: n.stealth_owner,
            commitment: n.commitment,
            bundle_leaf: n.bundle_leaf,
            nullifier: n.nullifier,
            sib_a: n.sib_a,
            sib_b: n.sib_b,
            sib_c: n.sib_c,
            producer_nf0: n.producer_nf0,
            exec_other_out_amount: n.exec_other_out_amount,
            exec_other_rfd_amount: n.exec_other_rfd_amount,
            payment_id: n.payment_id,
            is_dynamic: n.is_dynamic,
            is_refund: n.is_refund,
            spent: n.spent,
            spent_nf_index: n.spent_nf_index,
            authenticated: n.authenticated,
            frozen_intra_siblings: n.frozen_intra_siblings,
        }
    }
}

impl From<&OwnedNote> for CanonicalWireNote {
    fn from(n: &OwnedNote) -> Self {
        Self {
            pool_id: n.pool_id,
            bundle_index: n.bundle_index.to_string(),
            slot_in_bundle: n.slot_in_bundle,
            bundle_kind: n.bundle_kind,
            memo_index: n.memo_index.to_string(),
            mint: enc_lower_hex(&n.mint),
            amount: n.amount.to_string(),
            tweak: enc_lower_hex(&n.tweak),
            blinding: enc_lower_hex(&n.blinding),
            stealth_owner: enc_lower_hex(&n.stealth_owner),
            commitment: enc_lower_hex(&n.commitment),
            bundle_leaf: enc_lower_hex(&n.bundle_leaf),
            nullifier: enc_lower_hex(&n.nullifier),
            sib_a: enc_lower_hex(&n.sib_a),
            sib_b: enc_lower_hex(&n.sib_b),
            sib_c: enc_lower_hex(&n.sib_c),
            producer_nf0: enc_lower_hex(&n.producer_nf0),
            exec_other_out_amount: n.exec_other_out_amount.to_string(),
            exec_other_rfd_amount: n.exec_other_rfd_amount.to_string(),
            payment_id: enc_lower_hex(&n.payment_id),
            is_dynamic: n.is_dynamic,
            is_refund: n.is_refund,
            spent: n.spent,
            spent_nf_index: n.spent_nf_index.map(|i| i.to_string()),
            authenticated: n.authenticated,
            frozen_intra_siblings: n
                .frozen_intra_siblings
                .as_ref()
                .map(|sibs| sibs.iter().map(|s| enc_lower_hex(s)).collect()),
        }
    }
}

impl Serialize for OwnedNote {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        CanonicalWireNote::from(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for OwnedNote {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        CanonicalWireNoteDe::deserialize(deserializer).map(OwnedNote::from)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalWireStore {
    version: u8,
    pool_id: u32,
    birthday_slot: String,
    finalized_subroots: Vec<String>,
    frontier_bundle_start: String,
    frontier_bundles: Vec<String>,
    next_memo_index: String,
    next_nf_index: String,
    verified_nf_horizon: String,
    notes: Vec<CanonicalWireNote>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalWireStoreDe {
    version: u8,
    pool_id: u32,
    #[serde(deserialize_with = "deserialize_u64_str")]
    birthday_slot: u64,
    #[serde(deserialize_with = "deserialize_vec_hex_exact")]
    finalized_subroots: Vec<[u8; 32]>,
    #[serde(deserialize_with = "deserialize_u64_str")]
    frontier_bundle_start: u64,
    #[serde(deserialize_with = "deserialize_vec_hex_exact")]
    frontier_bundles: Vec<[u8; 32]>,
    #[serde(deserialize_with = "deserialize_u64_str")]
    next_memo_index: u64,
    #[serde(deserialize_with = "deserialize_u64_str")]
    next_nf_index: u64,
    #[serde(default, deserialize_with = "deserialize_opt_u64_str")]
    verified_nf_horizon: Option<u64>,
    notes: Vec<CanonicalWireNoteDe>,
}

impl Serialize for CompactWalletStore {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = CanonicalWireStore {
            version: PROTOCOL_VERSION,
            pool_id: self.pool_id,
            birthday_slot: self.birthday_slot.to_string(),
            finalized_subroots: self.finalized_subroots.iter().map(|b| enc_lower_hex(b)).collect(),
            frontier_bundle_start: self.frontier_bundle_start.to_string(),
            frontier_bundles: self.frontier_bundles.iter().map(|b| enc_lower_hex(b)).collect(),
            next_memo_index: self.next_memo_index.to_string(),
            next_nf_index: self.next_nf_index.to_string(),
            verified_nf_horizon: self.verified_nf_horizon.to_string(),
            notes: self
                .notes
                .iter()
                .map(|n| CanonicalWireNote {
                    pool_id: n.pool_id,
                    bundle_index: n.bundle_index.to_string(),
                    slot_in_bundle: n.slot_in_bundle,
                    bundle_kind: n.bundle_kind,
                    memo_index: n.memo_index.to_string(),
                    mint: enc_lower_hex(&n.mint),
                    amount: n.amount.to_string(),
                    tweak: enc_lower_hex(&n.tweak),
                    blinding: enc_lower_hex(&n.blinding),
                    stealth_owner: enc_lower_hex(&n.stealth_owner),
                    commitment: enc_lower_hex(&n.commitment),
                    bundle_leaf: enc_lower_hex(&n.bundle_leaf),
                    nullifier: enc_lower_hex(&n.nullifier),
                    sib_a: enc_lower_hex(&n.sib_a),
                    sib_b: enc_lower_hex(&n.sib_b),
                    sib_c: enc_lower_hex(&n.sib_c),
                    producer_nf0: enc_lower_hex(&n.producer_nf0),
                    exec_other_out_amount: n.exec_other_out_amount.to_string(),
                    exec_other_rfd_amount: n.exec_other_rfd_amount.to_string(),
                    payment_id: enc_lower_hex(&n.payment_id),
                    is_dynamic: n.is_dynamic,
                    is_refund: n.is_refund,
                    spent: n.spent,
                    spent_nf_index: n.spent_nf_index.map(|i| i.to_string()),
                    authenticated: n.authenticated,
                    frozen_intra_siblings: n
                        .frozen_intra_siblings
                        .as_ref()
                        .map(|sibs| sibs.iter().map(|s| enc_lower_hex(s)).collect()),
                })
                .collect(),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CompactWalletStore {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = CanonicalWireStoreDe::deserialize(deserializer)?;
        Self::from_wire_de(raw).map_err(|e| serde::de::Error::custom(e.to_string()))
    }
}

impl CompactWalletStore {
    pub fn new(pool_id: u32, birthday_slot: u64) -> Self {
        Self {
            pool_id,
            birthday_slot,
            finalized_subroots: Vec::new(),
            frontier_bundle_start: 0,
            frontier_bundles: Vec::new(),
            next_memo_index: 0,
            next_nf_index: 0,
            verified_nf_horizon: 0,
            notes: Vec::new(),
        }
    }

    pub fn reset(&mut self, birthday_slot: u64) {
        self.birthday_slot = birthday_slot;
        self.finalized_subroots.clear();
        self.frontier_bundle_start = 0;
        self.frontier_bundles.clear();
        self.next_memo_index = 0;
        self.next_nf_index = 0;
        self.verified_nf_horizon = 0;
        self.notes.clear();
    }

    /// Serialize to the canonical cross-SDK v2 camelCase JSON format (`version: 2`, decimal
    /// u64 strings, lowercase hex byte fields) compatible with Rust, TypeScript, Swift, and Kotlin.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ClientError> {
        serde_json::to_vec(self).map_err(|_| ClientError::InvalidEncoding("serialize store"))
    }

    fn validate_invariants(mut self) -> Result<Self, ClientError> {
        if (self.finalized_subroots.len() as u64) > MAX_SUBROOTS {
            return Err(ClientError::InvalidEncoding(
                "finalized_subroots exceeds MAX_SUBROOTS",
            ));
        }
        if !self.frontier_bundle_start.is_multiple_of(SUBROOT_CHUNK_BUNDLES)
            || self.frontier_bundle_start > MAX_BUNDLES
            || self.frontier_bundle_start
                > (self.finalized_subroots.len() as u64).saturating_mul(SUBROOT_CHUNK_BUNDLES)
        {
            return Err(ClientError::InvalidEncoding(
                "frontier_bundle_start must be 256-aligned and contiguous with finalized_subroots",
            ));
        }
        for sr in &self.finalized_subroots {
            if !audren_core::is_canonical_fr(sr) {
                return Err(ClientError::InvalidFieldElement);
            }
        }
        for b in &self.frontier_bundles {
            if !audren_core::is_canonical_fr(b) {
                return Err(ClientError::InvalidFieldElement);
            }
        }
        let mut seen = HashSet::with_capacity(self.notes.len());
        for note in &self.notes {
            if note.pool_id != self.pool_id {
                return Err(ClientError::InvalidEncoding("store note pool_id mismatch"));
            }
            if note.bundle_index >= MAX_BUNDLES || note.slot_in_bundle > 3 || note.bundle_kind > 2 {
                return Err(ClientError::InvalidEncoding("store note coordinates out of range"));
            }
            if !seen.insert((note.bundle_index, note.slot_in_bundle)) {
                return Err(ClientError::InvalidEncoding(
                    "duplicate (bundle_index, slot_in_bundle) in store",
                ));
            }
            if !audren_core::is_canonical_fr(&note.tweak)
                || !audren_core::is_canonical_fr(&note.blinding)
                || !audren_core::is_canonical_fr(&note.stealth_owner)
                || !audren_core::is_canonical_fr(&note.commitment)
                || !audren_core::is_canonical_fr(&note.bundle_leaf)
                || !audren_core::is_canonical_fr(&note.nullifier)
                || !audren_core::is_canonical_fr(&note.sib_a)
                || !audren_core::is_canonical_fr(&note.sib_b)
                || !audren_core::is_canonical_fr(&note.sib_c)
                || !audren_core::is_canonical_fr(&note.producer_nf0)
            {
                return Err(ClientError::InvalidFieldElement);
            }
            if let Some(nf_idx) = note.spent_nf_index {
                if !note.spent || nf_idx >= self.next_nf_index {
                    return Err(ClientError::InvalidEncoding(
                        "store note spent_nf_index out of range",
                    ));
                }
            }
            if let Some(ref sibs) = note.frozen_intra_siblings {
                for s in sibs {
                    if !audren_core::is_canonical_fr(s) {
                        return Err(ClientError::InvalidFieldElement);
                    }
                }
            }
        }
        if self.verified_nf_horizon > self.next_nf_index {
            self.verified_nf_horizon = self.next_nf_index;
        }
        Ok(self)
    }

    fn from_wire_de(raw: CanonicalWireStoreDe) -> Result<Self, ClientError> {
        if raw.version != PROTOCOL_VERSION {
            return Err(ClientError::InvalidEncoding(
                "unsupported CompactWalletStore version (expected 2)",
            ));
        }
        let store = Self {
            pool_id: raw.pool_id,
            birthday_slot: raw.birthday_slot,
            finalized_subroots: raw.finalized_subroots,
            frontier_bundle_start: raw.frontier_bundle_start,
            frontier_bundles: raw.frontier_bundles,
            next_memo_index: raw.next_memo_index,
            next_nf_index: raw.next_nf_index,
            verified_nf_horizon: raw.verified_nf_horizon.unwrap_or(0),
            notes: raw.notes.into_iter().map(OwnedNote::from).collect(),
        };
        store.validate_invariants()
    }

    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ClientError> {
        let raw: CanonicalWireStoreDe = serde_json::from_slice(bytes)
            .map_err(|_| ClientError::InvalidEncoding("deserialize store"))?;
        Self::from_wire_de(raw)
    }

    /// Restore ONLY the `A_global`-verifiable forest cache (`finalized_subroots`,
    /// `frontier_bundle_start`, `frontier_bundles`) from an **untrusted** backup JSON while
    /// discarding cached notes, `payment_id` labels, `spent` flags, `next_memo_index`, and
    /// `next_nf_index` and resetting `birthday_slot = trusted_birthday_slot`.
    ///
    /// This ensures a tampered backup can NEVER omit a payment, relabel a `payment_id`, inject
    /// another wallet's note, or mask a spent note; the next sync verifies every cached subroot
    /// and frontier leaf against `GlobalRootHistory.A_global` and rebuilds notes/spendability from
    /// chain pages starting at `trusted_birthday_slot`.
    pub fn from_untrusted_cache_with_birthday(
        bytes: &[u8],
        expected_pool_id: u32,
        trusted_birthday_slot: u64,
    ) -> Result<Self, ClientError> {
        let mut store = Self::from_json_bytes(bytes)?;
        if store.pool_id != expected_pool_id {
            return Err(ClientError::InvalidEncoding(
                "untrusted backup pool_id disagrees with expected pool_id",
            ));
        }
        store.reset_for_rescan(trusted_birthday_slot);
        Ok(store)
    }

    /// Clear all memo- and nullifier-derived wallet state (`notes`, `next_memo_index`,
    /// `next_nf_index`) and set a trusted `birthday_slot`, preserving only the `A_global`-verifiable
    /// forest cache (`finalized_subroots` + `frontier_bundles`).
    pub fn reset_for_rescan(&mut self, trusted_birthday_slot: u64) {
        self.birthday_slot = trusted_birthday_slot;
        self.next_memo_index = 0;
        self.next_nf_index = 0;
        self.verified_nf_horizon = 0;
        self.notes.clear();
    }

    pub fn unspent_notes(&self, mint: Option<&[u8; 32]>) -> Vec<&OwnedNote> {
        self.notes
            .iter()
            .filter(|n| n.authenticated && !n.spent && mint.map(|m| &n.mint == m).unwrap_or(true))
            .collect()
    }

    pub fn notes_by_payment_id(
        &self,
        payment_id: &[u8; MEMO_PAYMENT_ID_LEN],
        include_spent: bool,
        mint: Option<&[u8; 32]>,
    ) -> Vec<&OwnedNote> {
        self.notes
            .iter()
            .filter(|n| {
                n.authenticated
                    && (include_spent || !n.spent)
                    && &n.payment_id == payment_id
                    && mint.map(|m| &n.mint == m).unwrap_or(true)
            })
            .collect()
    }

    pub fn balances(&self) -> BTreeMap<[u8; 32], u64> {
        let mut out = BTreeMap::new();
        for n in &self.notes {
            if n.authenticated && !n.spent {
                let entry = out.entry(n.mint).or_insert(0u64);
                *entry = entry.saturating_add(n.amount);
            }
        }
        out
    }

    /// Ingest `SubrootPage` accounts (`10,240 B`, 318 height-8 roots each) contiguously and atomically.
    pub fn ingest_subroot_pages(
        &mut self,
        subroot_pages: &[(u64, &[u8])],
        finalized_count: Option<u64>,
    ) -> Result<(), ClientError> {
        let max_roots = finalized_count.unwrap_or(MAX_SUBROOTS).min(MAX_SUBROOTS);
        let mut dedup: BTreeMap<u64, (&[u8], usize)> = BTreeMap::new();
        for &(page_seq, raw) in subroot_pages {
            if raw.len() != SUBROOT_PAGE_LEN
                || raw[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] != SUBROOT_MAGIC
                || raw[PG_OFF_VERSION] != PROTOCOL_VERSION
                || read_u32(raw, PG_OFF_POOL_ID) != self.pool_id
                || read_u64(raw, PG_OFF_PAGE_SEQ) != page_seq
            {
                return Err(ClientError::InvalidEncoding("invalid SubrootPage"));
            }
            let cnt = read_u16(raw, PG_OFF_COUNT) as usize;
            if cnt > SUBROOTS_PER_PAGE {
                return Err(ClientError::InvalidEncoding("SubrootPage count exceeds capacity"));
            }
            let base_idx_u64 = page_seq
                .checked_mul(SUBROOTS_PER_PAGE as u64)
                .ok_or(ClientError::InvalidEncoding("SubrootPage seq overflow"))?;
            if base_idx_u64 > MAX_SUBROOTS {
                return Err(ClientError::InvalidEncoding("SubrootPage seq out of range"));
            }
            for i in 0..cnt {
                let root = read_32(raw, SR_OFF_ROOTS + i * 32);
                fr_from_be_bytes_strict(&root).ok_or(ClientError::InvalidFieldElement)?;
                let idx = (base_idx_u64 + i as u64) as usize;
                if idx < self.finalized_subroots.len() && self.finalized_subroots[idx] != root {
                    return Err(ClientError::InvalidEncoding(
                        "SubrootPage conflicts with persisted finalized_subroots",
                    ));
                }
            }
            if let Some(&(prev_raw, prev_cnt)) = dedup.get(&page_seq) {
                for i in 0..prev_cnt.min(cnt) {
                    if read_32(prev_raw, SR_OFF_ROOTS + i * 32)
                        != read_32(raw, SR_OFF_ROOTS + i * 32)
                    {
                        return Err(ClientError::InvalidEncoding("conflicting duplicate SubrootPage"));
                    }
                }
                if cnt > prev_cnt {
                    dedup.insert(page_seq, (raw, cnt));
                }
            } else {
                dedup.insert(page_seq, (raw, cnt));
            }
        }

        let mut running_len = self.finalized_subroots.len();
        let mut validated: Vec<(usize, Vec<[u8; 32]>)> = Vec::with_capacity(dedup.len());
        for (page_seq, (raw, cnt)) in dedup {
            let base_idx = (page_seq * (SUBROOTS_PER_PAGE as u64)) as usize;
            if base_idx > running_len {
                return Err(ClientError::InvalidEncoding(
                    "SubrootPage sequence gap exceeds contiguous frontier",
                ));
            }
            let end_idx = ((base_idx as u64) + (cnt as u64)).min(max_roots) as usize;
            if end_idx <= base_idx {
                continue;
            }
            let mut roots = Vec::with_capacity(end_idx - base_idx);
            for i in 0..(end_idx - base_idx) {
                roots.push(read_32(raw, SR_OFF_ROOTS + i * 32));
            }
            running_len = running_len.max(end_idx);
            validated.push((base_idx, roots));
        }

        for (base_idx, roots) in validated {
            for (i, r) in roots.into_iter().enumerate() {
                let idx = base_idx + i;
                if idx == self.finalized_subroots.len() {
                    self.finalized_subroots.push(r);
                } else {
                    self.finalized_subroots[idx] = r;
                }
            }
        }
        Ok(())
    }

    /// Ingest `BundlePage` accounts (`10,240 B`, 318 bundles each) contiguously into the frontier
    /// buffer and freeze 8-level binary intra-chunk siblings for owned notes in complete 256-bundle chunks.
    pub fn ingest_bundle_pages(&mut self, bundle_pages: &[(u64, &[u8])]) -> Result<(), ClientError> {
        self.ingest_bundle_pages_capped(bundle_pages, None)
    }

    /// Same as [`Self::ingest_bundle_pages`], capping ingestion at `max_bundle_index` so newer
    /// concurrent appends on the tail `BundlePage` after sampling `TreeState` never cause spurious
    /// sync errors. Runs atomically on a staged clone so any error leaves `self` completely intact.
    pub fn ingest_bundle_pages_capped(
        &mut self,
        bundle_pages: &[(u64, &[u8])],
        max_bundle_index: Option<u64>,
    ) -> Result<(), ClientError> {
        let cap = max_bundle_index.unwrap_or(u64::MAX);
        let mut by_idx: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
        for &(page_seq, raw) in bundle_pages {
            if raw.len() != BUNDLE_PAGE_LEN
                || raw[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] != BUNDLE_MAGIC
                || raw[PG_OFF_VERSION] != PROTOCOL_VERSION
                || read_u32(raw, PG_OFF_POOL_ID) != self.pool_id
                || read_u64(raw, PG_OFF_PAGE_SEQ) != page_seq
            {
                return Err(ClientError::InvalidEncoding("invalid BundlePage"));
            }
            let cnt = read_u16(raw, PG_OFF_COUNT) as usize;
            if cnt > BUNDLES_PER_PAGE {
                return Err(ClientError::InvalidEncoding("BundlePage count exceeds capacity"));
            }
            let base = page_seq
                .checked_mul(BUNDLES_PER_PAGE as u64)
                .ok_or(ClientError::InvalidEncoding("BundlePage seq overflow"))?;
            for i in 0..cnt {
                let b_idx = base + i as u64;
                if b_idx >= cap {
                    break;
                }
                let leaf = read_32(raw, BN_OFF_BUNDLES + i * 32);
                fr_from_be_bytes_strict(&leaf).ok_or(ClientError::InvalidFieldElement)?;
                if let Some(prev) = by_idx.insert(b_idx, leaf) {
                    if prev != leaf {
                        return Err(ClientError::InvalidEncoding("conflicting duplicate BundlePage"));
                    }
                }
            }
        }

        // Validate continuity before mutating `self` so a gap or chunk-root error is 100% atomic.
        let cur_end = self.frontier_bundle_start + self.frontier_bundles.len() as u64;
        let mut to_append: Vec<[u8; 32]> = Vec::new();
        for (&idx, &leaf) in &by_idx {
            if idx < self.frontier_bundle_start {
                continue;
            }
            let rel = (idx - self.frontier_bundle_start) as usize;
            if rel < self.frontier_bundles.len() {
                if self.frontier_bundles[rel] != leaf {
                    return Err(ClientError::InvalidEncoding(
                        "BundlePage leaf mismatch against persisted frontier",
                    ));
                }
            } else if idx == cur_end + to_append.len() as u64 {
                to_append.push(leaf);
            } else if idx > cur_end + to_append.len() as u64 {
                return Err(ClientError::InvalidEncoding(
                    "BundlePage gap exceeds contiguous frontier",
                ));
            }
        }
        let mut staged = self.clone();
        staged.frontier_bundles.extend(to_append);
        staged.freeze_complete_frontier_chunks()?;
        *self = staged;
        Ok(())
    }

    /// Freeze 8-level binary intra-chunk siblings for any owned note in a complete 256-bundle chunk
    /// present in `frontier_bundles`, AND unconditionally authenticate EVERY complete 256-bundle
    /// frontier chunk against `finalized_subroots` (zero ownership-dependent oracle, atomic on error).
    pub fn freeze_complete_frontier_chunks(&mut self) -> Result<(), ClientError> {
        let complete_chunks = self.frontier_bundles.len() / (SUBROOT_CHUNK_BUNDLES as usize);
        if complete_chunks == 0 {
            return Ok(());
        }
        let mut pending_updates: Vec<(usize, [[u8; 32]; SUBROOT_CHUNK_LEVELS])> = Vec::new();
        for c in 0..complete_chunks {
            let chunk_start = self
                .frontier_bundle_start
                .checked_add((c as u64) * SUBROOT_CHUNK_BUNDLES)
                .ok_or(ClientError::InvalidEncoding("frontier chunk_start overflow"))?;
            let chunk_end = chunk_start
                .checked_add(SUBROOT_CHUNK_BUNDLES)
                .ok_or(ClientError::InvalidEncoding("frontier chunk_end overflow"))?;
            let chunk_slice = &self.frontier_bundles
                [c * (SUBROOT_CHUNK_BUNDLES as usize)..(c + 1) * (SUBROOT_CHUNK_BUNDLES as usize)];
            let chunk_idx = (chunk_start / SUBROOT_CHUNK_BUNDLES) as usize;
            let has_subroot = chunk_idx < self.finalized_subroots.len();
            let need_note_freeze = self.notes.iter().any(|n| {
                n.bundle_index >= chunk_start
                    && n.bundle_index < chunk_end
                    && n.frozen_intra_siblings.is_none()
            });
            if !has_subroot && !need_note_freeze {
                continue;
            }
            let frs: Vec<Fr> = chunk_slice
                .iter()
                .map(|b| fr_from_be_bytes_strict(b).ok_or(ClientError::InvalidFieldElement))
                .collect::<Result<_, _>>()?;
            if has_subroot {
                let (root, _) = compute_binary_chunk_256_root_and_siblings(&frs, 0);
                if self.finalized_subroots[chunk_idx] != fr_to_be_bytes(&root) {
                    return Err(ClientError::InvalidEncoding(
                        "frontier 256-bundle chunk root disagrees with finalized_subroots",
                    ));
                }
            }
            for (note_idx, note) in self.notes.iter().enumerate() {
                if note.bundle_index >= chunk_start
                    && note.bundle_index < chunk_end
                    && note.frozen_intra_siblings.is_none()
                {
                    let offset = (note.bundle_index - chunk_start) as usize;
                    if chunk_slice[offset] != note.bundle_leaf {
                        return Err(ClientError::InvalidEncoding(
                            "owned note bundle_leaf disagrees with frontier chunk",
                        ));
                    }
                    let (_root, sibs) = compute_binary_chunk_256_root_and_siblings(&frs, offset);
                    let mut sibs_be = [[0u8; 32]; SUBROOT_CHUNK_LEVELS];
                    for i in 0..SUBROOT_CHUNK_LEVELS {
                        sibs_be[i] = fr_to_be_bytes(&sibs[i]);
                    }
                    pending_updates.push((note_idx, sibs_be));
                }
            }
        }
        for (note_idx, sibs_be) in pending_updates {
            self.notes[note_idx].frozen_intra_siblings = Some(sibs_be);
        }
        Ok(())
    }

    /// Prune completely sealed 256-bundle chunks from the head of `frontier_bundles` once they are
    /// present in `finalized_subroots`, below `stable_bundle_index`, and every owned note inside
    /// them has frozen intra-chunk siblings.
    pub fn prune_frontier(&mut self, stable_bundle_index: u64) {
        let mut drop_chunks = 0usize;
        let total_chunks = self.frontier_bundles.len() / (SUBROOT_CHUNK_BUNDLES as usize);
        while drop_chunks < total_chunks {
            let chunk_start =
                self.frontier_bundle_start + (drop_chunks as u64) * SUBROOT_CHUNK_BUNDLES;
            let chunk_end = chunk_start + SUBROOT_CHUNK_BUNDLES;
            let chunk_idx = (chunk_start / SUBROOT_CHUNK_BUNDLES) as usize;
            if chunk_end > stable_bundle_index || chunk_idx >= self.finalized_subroots.len() {
                break;
            }
            let has_unfrozen = self.notes.iter().any(|n| {
                n.bundle_index >= chunk_start
                    && n.bundle_index < chunk_end
                    && n.frozen_intra_siblings.is_none()
            });
            if has_unfrozen {
                break;
            }
            drop_chunks += 1;
        }
        if drop_chunks > 0 {
            let drop_n = drop_chunks * (SUBROOT_CHUNK_BUNDLES as usize);
            self.frontier_bundles.drain(0..drop_n);
            self.frontier_bundle_start += drop_n as u64;
        }
    }

    /// Ingest `MemoPage`s, resolving X-Wing KEM capsules (only when `HAS_KEM` is set) and verifying
    /// every decrypted note cryptographically against authenticated `BundlePage` leaves and
    /// `SiblingPage` records across all 8 note types.
    ///
    /// Security invariants:
    /// - Caller-supplied `bundle_pages` may NEVER overwrite persisted `frontier_bundles` (conflicts fail closed).
    /// - Any bundle in a sealed 256-bundle chunk (`chunk_idx < finalized_subroots.len()`) is verified
    ///   against `finalized_subroots[chunk_idx]` whenever its full 256-leaf chunk is available (and
    ///   its `frozen_intra_siblings` are populated immediately on discovery).
    /// - A `SiblingRecord` whose reconstructed bundle leaf disagrees with the on-chain `BundlePage`
    ///   leaf fails the entire batch atomically (preventing a lying RPC from hiding real notes),
    ///   whereas a sender-crafted malformed memo ciphertext against an authentic leaf/sibling is
    ///   safely skipped so strangers cannot DoS wallet recovery.
    ///
    /// Returns the number of newly discovered owned notes.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_memo_pages(
        &mut self,
        fvk: &FullViewingKey,
        memo_pages: &[(u64, &[u8])],
        bundle_pages: &[(u64, &[u8])],
        sibling_pages: &[(u64, &[u8])],
        kem_pages: &[(u64, &[u8])],
        max_memo_index: Option<u64>,
    ) -> Result<usize, ClientError> {
        // Index persisted frontier bundles first; RPC-supplied BundlePages may NEVER overwrite them.
        let mut bundles_map: HashMap<u64, [u8; 32]> =
            HashMap::with_capacity(self.frontier_bundles.len());
        for (i, b) in self.frontier_bundles.iter().enumerate() {
            bundles_map.insert(self.frontier_bundle_start + i as u64, *b);
        }
        for &(seq, raw) in bundle_pages {
            if raw.len() != BUNDLE_PAGE_LEN
                || raw[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] != BUNDLE_MAGIC
                || raw[PG_OFF_VERSION] != PROTOCOL_VERSION
                || read_u32(raw, PG_OFF_POOL_ID) != self.pool_id
                || read_u64(raw, PG_OFF_PAGE_SEQ) != seq
            {
                return Err(ClientError::InvalidEncoding("invalid BundlePage"));
            }
            let cnt = read_u16(raw, PG_OFF_COUNT) as usize;
            if cnt > BUNDLES_PER_PAGE {
                return Err(ClientError::InvalidEncoding("BundlePage count out of range"));
            }
            let base = seq
                .checked_mul(BUNDLES_PER_PAGE as u64)
                .ok_or(ClientError::InvalidEncoding("BundlePage seq overflow"))?;
            for i in 0..cnt {
                let b_idx = base + i as u64;
                let leaf = read_32(raw, BN_OFF_BUNDLES + i * 32);
                fr_from_be_bytes_strict(&leaf).ok_or(ClientError::InvalidFieldElement)?;
                if let Some(&existing) = bundles_map.get(&b_idx) {
                    if existing != leaf {
                        return Err(ClientError::InvalidEncoding(
                            "BundlePage leaf conflicts with persisted frontier or duplicate page",
                        ));
                    }
                } else {
                    bundles_map.insert(b_idx, leaf);
                }
            }
        }

        let mut siblings_map: HashMap<u32, SiblingRecord> = HashMap::new();
        for &(seq, raw) in sibling_pages {
            if raw.len() != SIBLING_PAGE_LEN
                || raw[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] != SIBLING_MAGIC
                || raw[PG_OFF_VERSION] != PROTOCOL_VERSION
                || read_u32(raw, PG_OFF_POOL_ID) != self.pool_id
                || read_u64(raw, PG_OFF_PAGE_SEQ) != seq
            {
                return Err(ClientError::InvalidEncoding("invalid SiblingPage"));
            }
            let cnt = read_u16(raw, PG_OFF_COUNT) as usize;
            if cnt > SIBLINGS_PER_PAGE {
                return Err(ClientError::InvalidEncoding("SiblingPage count out of range"));
            }
            let base = seq
                .checked_mul(SIBLINGS_PER_PAGE as u64)
                .ok_or(ClientError::InvalidEncoding("SiblingPage seq overflow"))?;
            for i in 0..cnt {
                let rec_bytes = &raw[SB_OFF_RECORDS + i * 192..SB_OFF_RECORDS + (i + 1) * 192];
                let rec = SiblingRecord::decode(rec_bytes)
                    .ok_or(ClientError::InvalidEncoding("corrupt SiblingRecord"))?;
                if let Ok(idx_u32) = u32::try_from(base + i as u64) {
                    if let Some(&prev) = siblings_map.get(&idx_u32) {
                        if prev != rec {
                            return Err(ClientError::InvalidEncoding(
                                "conflicting duplicate SiblingPage",
                            ));
                        }
                    } else {
                        siblings_map.insert(idx_u32, rec);
                    }
                }
            }
        }

        // Borrow 1,120 B X-Wing capsule slices directly from `kem_pages` (zero capsule copies).
        let mut kems_map: HashMap<u32, &[u8; XWING_CT_LEN]> = HashMap::new();
        for &(seq, raw) in kem_pages {
            if raw.len() != KEM_PAGE_LEN
                || raw[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] != KEM_PAGE_MAGIC
                || raw[PG_OFF_VERSION] != PROTOCOL_VERSION
                || read_u32(raw, PG_OFF_POOL_ID) != self.pool_id
                || read_u64(raw, PG_OFF_PAGE_SEQ) != seq
            {
                return Err(ClientError::InvalidEncoding("invalid KemEnvelopePage"));
            }
            let cnt = read_u16(raw, PG_OFF_COUNT) as usize;
            if cnt > KEMS_PER_PAGE {
                return Err(ClientError::InvalidEncoding("KemEnvelopePage count out of range"));
            }
            let base = seq
                .checked_mul(KEMS_PER_PAGE as u64)
                .ok_or(ClientError::InvalidEncoding("KemEnvelopePage seq overflow"))?;
            for i in 0..cnt {
                let ct: &[u8; XWING_CT_LEN] = (&raw[KM_OFF_CAPSULES + i * XWING_CT_LEN
                    ..KM_OFF_CAPSULES + (i + 1) * XWING_CT_LEN])
                    .try_into()
                    .map_err(|_| ClientError::InvalidEncoding("invalid KEM slice"))?;
                if let Ok(idx_u32) = u32::try_from(base + i as u64) {
                    if let Some(&prev) = kems_map.get(&idx_u32) {
                        if prev != ct {
                            return Err(ClientError::InvalidEncoding(
                                "conflicting duplicate KemEnvelopePage",
                            ));
                        }
                    } else {
                        kems_map.insert(idx_u32, ct);
                    }
                }
            }
        }

        // Validate EVERY MemoPage header BEFORE sorting/deduplicating so validation is strictly
        // order-independent even when duplicate page sequences appear in the same batch.
        let mut sorted_raw: Vec<(u64, &[u8], usize)> = Vec::with_capacity(memo_pages.len());
        for &(seq, raw) in memo_pages {
            if raw.len() != MEMO_PAGE_LEN
                || raw[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] != MEMO_MAGIC
                || raw[PG_OFF_VERSION] != PROTOCOL_VERSION
                || read_u32(raw, PG_OFF_POOL_ID) != self.pool_id
                || read_u64(raw, PG_OFF_PAGE_SEQ) != seq
            {
                return Err(ClientError::InvalidEncoding("invalid MemoPage"));
            }
            let cnt = read_u16(raw, PG_OFF_COUNT) as usize;
            if cnt > MEMO_NOTES_PER_PAGE {
                return Err(ClientError::InvalidEncoding("MemoPage count out of range"));
            }
            sorted_raw.push((seq, raw, cnt));
        }
        sorted_raw.sort_by_key(|&(seq, _, _)| seq);
        let mut sorted_memos: Vec<(u64, &[u8])> = Vec::with_capacity(sorted_raw.len());
        let mut sorted_memo_counts: Vec<usize> = Vec::with_capacity(sorted_raw.len());
        for (seq, raw, c1) in sorted_raw {
            if let Some(&(prev_seq, prev_raw)) = sorted_memos.last() {
                if prev_seq == seq {
                    let c0 = *sorted_memo_counts.last().unwrap();
                    let overlap = c0.min(c1);
                    if prev_raw[MM_OFF_VIEW_TAGS..MM_OFF_VIEW_TAGS + overlap * 2]
                        != raw[MM_OFF_VIEW_TAGS..MM_OFF_VIEW_TAGS + overlap * 2]
                        || prev_raw[MM_OFF_EPHEMERAL_PKS..MM_OFF_EPHEMERAL_PKS + overlap * 32]
                            != raw[MM_OFF_EPHEMERAL_PKS..MM_OFF_EPHEMERAL_PKS + overlap * 32]
                        || prev_raw[MM_OFF_CIPHERTEXTS..MM_OFF_CIPHERTEXTS + overlap * MEMO_CT_LEN]
                            != raw[MM_OFF_CIPHERTEXTS..MM_OFF_CIPHERTEXTS + overlap * MEMO_CT_LEN]
                        || prev_raw[MM_OFF_METAS..MM_OFF_METAS + overlap * MEMO_META_LEN]
                            != raw[MM_OFF_METAS..MM_OFF_METAS + overlap * MEMO_META_LEN]
                    {
                        return Err(ClientError::InvalidEncoding(
                            "conflicting duplicate MemoPage in batch",
                        ));
                    }
                    if c1 > c0 {
                        *sorted_memos.last_mut().unwrap() = (seq, raw);
                        *sorted_memo_counts.last_mut().unwrap() = c1;
                    }
                    continue;
                }
            }
            sorted_memos.push((seq, raw));
            sorted_memo_counts.push(c1);
        }

        // Public sealed-chunk authentication BEFORE memo decryption!
        // Verify EVERY complete 256-bundle sealed chunk present in `bundles_map` against
        // `finalized_subroots` identically for owners and non-owners (ZERO decryption oracle!).
        let mut verified_chunks: HashMap<u64, Vec<Fr>> = HashMap::new();
        let mut candidate_chunks: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
        for &bi in bundles_map.keys() {
            let chunk_idx = bi / SUBROOT_CHUNK_BUNDLES;
            if (chunk_idx as usize) < self.finalized_subroots.len() {
                candidate_chunks.insert(chunk_idx);
            }
        }
        for chunk_idx in candidate_chunks {
            let start_bi = chunk_idx * SUBROOT_CHUNK_BUNDLES;
            let mut chunk_fr = Vec::with_capacity(SUBROOT_CHUNK_BUNDLES as usize);
            let mut have_all = true;
            for off in 0..SUBROOT_CHUNK_BUNDLES {
                if let Some(leaf_b) = bundles_map.get(&(start_bi + off)) {
                    let fr = fr_from_be_bytes_strict(leaf_b)
                        .ok_or(ClientError::InvalidFieldElement)?;
                    chunk_fr.push(fr);
                } else {
                    have_all = false;
                    break;
                }
            }
            if have_all {
                let (chunk_root, _) = compute_binary_chunk_256_root_and_siblings(&chunk_fr, 0);
                if fr_to_be_bytes(&chunk_root) != self.finalized_subroots[chunk_idx as usize] {
                    return Err(ClientError::InvalidEncoding(
                        "BundlePage sealed chunk root disagrees with finalized_subroots",
                    ));
                }
                verified_chunks.insert(chunk_idx, chunk_fr);
            }
        }

        let cap_memo = max_memo_index.unwrap_or(u64::MAX);
        let mut pending_next_memo = self.next_memo_index;
        let mut new_notes: Vec<OwnedNote> = Vec::new();
        let mut seen_coords: HashSet<(u64, u8)> = self
            .notes
            .iter()
            .map(|n| (n.bundle_index, n.slot_in_bundle))
            .collect();

        for (seq, raw) in sorted_memos {
            if raw.len() != MEMO_PAGE_LEN
                || raw[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] != MEMO_MAGIC
                || raw[PG_OFF_VERSION] != PROTOCOL_VERSION
                || read_u32(raw, PG_OFF_POOL_ID) != self.pool_id
                || read_u64(raw, PG_OFF_PAGE_SEQ) != seq
            {
                return Err(ClientError::InvalidEncoding("invalid MemoPage"));
            }
            let cnt = read_u16(raw, PG_OFF_COUNT) as usize;
            if cnt > MEMO_NOTES_PER_PAGE {
                return Err(ClientError::InvalidEncoding("MemoPage count out of range"));
            }
            let page_base = seq
                .checked_mul(MEMO_NOTES_PER_PAGE as u64)
                .ok_or(ClientError::InvalidEncoding("MemoPage seq overflow"))?;
            if page_base > pending_next_memo {
                return Err(ClientError::InvalidEncoding(
                    "MemoPage sequence gap exceeds next_memo_index",
                ));
            }
            let start_slot = pending_next_memo.saturating_sub(page_base) as usize;
            let limit_u64 = (page_base + cnt as u64).min(cap_memo);
            let limit_slot = limit_u64.saturating_sub(page_base) as usize;

            for slot in start_slot..limit_slot {
                let memo_idx = page_base + slot as u64;
                let meta_bytes =
                    &raw[MM_OFF_METAS + slot * MEMO_META_LEN..MM_OFF_METAS + (slot + 1) * MEMO_META_LEN];
                let meta = MemoMeta::decode(meta_bytes)
                    .ok_or(ClientError::InvalidEncoding("corrupt MemoMeta"))?;

                let mut memo_entry = [0u8; MEMO_ENTRY_WIRE_LEN];
                memo_entry[0..2].copy_from_slice(&raw[MM_OFF_VIEW_TAGS + slot * 2..MM_OFF_VIEW_TAGS + (slot + 1) * 2]);
                memo_entry[2..34].copy_from_slice(
                    &raw[MM_OFF_EPHEMERAL_PKS + slot * 32..MM_OFF_EPHEMERAL_PKS + (slot + 1) * 32],
                );
                memo_entry[34..106].copy_from_slice(
                    &raw[MM_OFF_CIPHERTEXTS + slot * MEMO_CT_LEN
                        ..MM_OFF_CIPHERTEXTS + (slot + 1) * MEMO_CT_LEN],
                );

                let has_kem = (meta.flags & MEMO_META_FLAG_HAS_KEM) != 0
                    && meta.kem_index != MEMO_INDEX_NONE;
                let kem_ct_opt = if has_kem {
                    let ct = *kems_map.get(&meta.kem_index).ok_or(
                        ClientError::WitnessNotFound("missing KemEnvelopePage for memo"),
                    )?;
                    // Public KEM digest check BEFORE decryption: detects a lying RPC's swapped
                    // KemEnvelopePage identically for all wallets (zero decryption-dependent oracle).
                    if compute_kem_id(ct) != memo_entry[2..34] {
                        return Err(ClientError::InvalidEncoding(
                            "KemEnvelopePage capsule digest disagrees with MemoPage kem_id",
                        ));
                    }
                    Some(ct)
                } else {
                    None
                };

                // Public BundlePage <-> SiblingRecord & sealed-chunk consistency checks BEFORE decryption!
                // 1. If `bi` lies in any sealed 256-bundle chunk (`chunk_idx < finalized_subroots.len()`),
                //    EVERY leaf of that chunk MUST be present and root-verified against
                //    `finalized_subroots[chunk_idx]` before decryption (eliminates partial-chunk
                //    forged-leaf decryption and ownership-dependent second-fetch oracles!).
                // 2. Because `nf0` is cryptographically bound into `pair01_nf` inside `B_inner` &
                //    `exec_pre`, EVERY field of `SiblingRecord` (including `nf0`) is authenticated
                //    against the public `BundlePage` leaf identically for all wallets!
                let bi = u64::from(meta.bundle_index);
                let chunk_idx = bi / SUBROOT_CHUNK_BUNDLES;
                if (chunk_idx as usize) < self.finalized_subroots.len()
                    && !verified_chunks.contains_key(&chunk_idx)
                {
                    return Err(ClientError::WitnessNotFound(
                        "incomplete sealed 256-bundle chunk for memo (all 256 leaves required before decryption)",
                    ));
                }
                let bundle_leaf = bundles_map.get(&bi).copied().ok_or(
                    ClientError::WitnessNotFound("missing BundlePage for memo"),
                )?;
                let bundle_leaf_fr = fr_from_be_bytes_strict(&bundle_leaf)
                    .ok_or(ClientError::InvalidFieldElement)?;
                let sib_opt = if meta.sibling_index != MEMO_INDEX_NONE {
                    Some(siblings_map.get(&meta.sibling_index).copied().ok_or(
                        ClientError::WitnessNotFound("missing SiblingPage for memo"),
                    )?)
                } else {
                    None
                };
                match meta.bundle_kind {
                    BUNDLE_KIND_TRANSACT => {
                        let Some(SiblingRecord::Transact { cm0, cm1, cm2, nf0 }) = sib_opt else {
                            return Err(ClientError::InvalidEncoding(
                                "missing or wrong-kind Transact SiblingRecord",
                            ));
                        };
                        let cm0_fr = fr_from_be_bytes_strict(&cm0)
                            .ok_or(ClientError::InvalidFieldElement)?;
                        let cm1_fr = fr_from_be_bytes_strict(&cm1)
                            .ok_or(ClientError::InvalidFieldElement)?;
                        let cm2_fr = fr_from_be_bytes_strict(&cm2)
                            .ok_or(ClientError::InvalidFieldElement)?;
                        let nf0_fr = fr_from_be_bytes_strict(&nf0)
                            .ok_or(ClientError::InvalidFieldElement)?;
                        if compute_transact_bundle(cm0_fr, cm1_fr, cm2_fr, nf0_fr) != bundle_leaf_fr
                        {
                            return Err(ClientError::InvalidEncoding(
                                "Transact SiblingRecord disagrees with BundlePage leaf",
                            ));
                        }
                    }
                    BUNDLE_KIND_EXEC => {
                        let Some(SiblingRecord::ExecViaEscrow {
                            cm0,
                            cm1,
                            out_pre,
                            rfd_pre,
                            nf0,
                            actual_out,
                            net_refund,
                            bundle_index: rec_bi,
                            ..
                        }) = sib_opt
                        else {
                            return Err(ClientError::InvalidEncoding(
                                "missing or wrong-kind ExecViaEscrow SiblingRecord",
                            ));
                        };
                        if rec_bi != bi {
                            return Err(ClientError::InvalidEncoding(
                                "ExecViaEscrow SiblingRecord bundle_index mismatch",
                            ));
                        }
                        let cm0_fr = fr_from_be_bytes_strict(&cm0)
                            .ok_or(ClientError::InvalidFieldElement)?;
                        let cm1_fr = fr_from_be_bytes_strict(&cm1)
                            .ok_or(ClientError::InvalidFieldElement)?;
                        let out_pre_fr = fr_from_be_bytes_strict(&out_pre)
                            .ok_or(ClientError::InvalidFieldElement)?;
                        let rfd_pre_fr = fr_from_be_bytes_strict(&rfd_pre)
                            .ok_or(ClientError::InvalidFieldElement)?;
                        let nf0_fr = fr_from_be_bytes_strict(&nf0)
                            .ok_or(ClientError::InvalidFieldElement)?;
                        let pair01_nf = compute_pair01_nf(cm0_fr, cm1_fr, nf0_fr);
                        let exec_pre = compute_exec_pre(pair01_nf, out_pre_fr, rfd_pre_fr);
                        if compute_exec_bundle(exec_pre, actual_out, net_refund, bi)
                            != bundle_leaf_fr
                        {
                            return Err(ClientError::InvalidEncoding(
                                "ExecViaEscrow SiblingRecord disagrees with BundlePage leaf",
                            ));
                        }
                    }
                    BUNDLE_KIND_DEPOSIT => {}
                    _ => {
                        return Err(ClientError::InvalidEncoding(
                            "unsupported bundle_kind in MemoMeta",
                        ));
                    }
                }

                let is_dynamic = (meta.flags & MEMO_META_FLAG_DYNAMIC) != 0;
                let is_refund = (meta.flags & MEMO_META_FLAG_REFUND) != 0;

                if let Some(dec) =
                    try_decrypt_memo_entry(fvk, &memo_entry, kem_ct_opt, is_dynamic, is_refund)
                {
                    if !seen_coords.contains(&(bi, meta.slot_in_bundle)) {
                        // Reuse the publicly verified sealed 256-bundle chunk cached above (zero
                        // ownership-dependent verification work or failure oracle!).
                        let chunk_idx = bi / SUBROOT_CHUNK_BUNDLES;
                        let frozen_sibs_opt = verified_chunks.get(&chunk_idx).map(|chunk_fr| {
                            let offset = (bi % SUBROOT_CHUNK_BUNDLES) as usize;
                            let (_, sibs) =
                                compute_binary_chunk_256_root_and_siblings(chunk_fr, offset);
                            let mut sibs_be = [[0u8; 32]; SUBROOT_CHUNK_LEVELS];
                            for i in 0..SUBROOT_CHUNK_LEVELS {
                                sibs_be[i] = fr_to_be_bytes(&sibs[i]);
                            }
                            sibs_be
                        });

                        // Both `bundle_leaf` AND every field of `SiblingRecord` (including `nf0`)
                        // are already cryptographically verified against the forest before decryption;
                        // if `build_verified_owned_note` fails here, it is a sender-crafted garbage
                        // memo against an authenticated leaf (skip safely!).
                        if let Ok(mut note) = build_verified_owned_note(
                            self.pool_id,
                            fvk,
                            memo_idx,
                            meta,
                            &dec,
                            bundle_leaf,
                            sib_opt,
                        ) {
                            if note.frozen_intra_siblings.is_none() {
                                note.frozen_intra_siblings = frozen_sibs_opt;
                            }
                            seen_coords.insert((bi, meta.slot_in_bundle));
                            new_notes.push(note);
                        }
                    }
                }
                pending_next_memo = memo_idx + 1;
            }
        }

        let discovered = new_notes.len();
        let mut staged = self.clone();
        staged.notes.extend(new_notes);
        staged.next_memo_index = pending_next_memo;
        if discovered > 0 && staged.next_nf_index > staged.verified_nf_horizon {
            // Rewind any unverified out-of-order nullifier cursor back to the last verified
            // memo-complete horizon, reconciling spend marks at or beyond the new cursor AND
            // de-authenticating any cleared spend so it NEVER reappears in spendable balances
            // before nullifier replay and verification complete (Codex R4 H1 + R5 M01).
            staged.rewind_nf_cursor(staged.verified_nf_horizon, true)?;
        }
        staged.freeze_complete_frontier_chunks()?;
        *self = staged;
        Ok(discovered)
    }

    /// Rewind `self.next_nf_index` back to `target_nf_index` atomically, clearing any spend marks
    /// observed at `spent_nf_index >= target_nf_index` and failing closed if a spent note lacks
    /// `spent_nf_index` so `spent_nf_index < next_nf_index` always holds across snapshots.
    /// When `clear_authenticated` is true (memo-discovery mid-sync rewind), any note whose observed
    /// spend was cleared is marked `authenticated = false` so it remains ineligible for spending
    /// (including across JSON save/reload) until nullifier replay and re-authentication complete.
    fn rewind_nf_cursor(
        &mut self,
        target_nf_index: u64,
        clear_authenticated: bool,
    ) -> Result<(), ClientError> {
        if self.next_nf_index <= target_nf_index {
            return Ok(());
        }
        for note in &mut self.notes {
            if note.spent {
                match note.spent_nf_index {
                    Some(idx) if idx >= target_nf_index => {
                        note.spent = false;
                        note.spent_nf_index = None;
                        if clear_authenticated {
                            note.authenticated = false;
                        }
                    }
                    Some(_) => {}
                    None => {
                        return Err(ClientError::InvalidEncoding(
                            "cannot rewind nullifier cursor past spent note without spent_nf_index",
                        ));
                    }
                }
            }
        }
        self.next_nf_index = target_nf_index;
        if self.verified_nf_horizon > target_nf_index {
            self.verified_nf_horizon = target_nf_index;
        }
        Ok(())
    }

    /// Verify that `self.finalized_subroots` and `self.frontier_bundles` reproduce EVERY covered
    /// peak in `TreeState.live_peaks` AND that `TreeState.live_peaks` match `GlobalRootHistory`
    /// under `vk` — unconditionally and identically for every wallet (ZERO ownership oracle!).
    pub fn verify_forest_against_tree_and_vk(
        &self,
        tree_raw: &[u8],
        roots: &GlobalRootHistory,
        vk: &ark_groth16::VerifyingKey<ark_bls12_381::Bls12_381>,
    ) -> Result<RootSnapshotChoice, ClientError> {
        if vk.gamma_abc_g1.len() != 1 + audren_core::TOTAL_PUBLIC_INPUTS {
            return Err(ClientError::InvalidProofInput(
                "VerifyingKey gamma_abc_g1 length mismatch",
            ));
        }
        let tree_hdr = crate::scanner::decode_tree_header_with_optional_stable(tree_raw)?;
        let (live_snap, _) = Self::snapshots_for_witness_selection(tree_raw, roots)?;
        let expected_subroot_count: u64 = live_snap.digits[SUBROOT_CHUNK_LEVELS..FOREST_HEIGHT]
            .iter()
            .enumerate()
            .map(|(i, &d)| (d as u64) << i)
            .sum();
        if tree_hdr.subroot_count != expected_subroot_count {
            return Err(ClientError::InvalidEncoding(
                "TreeState subroot_count disagrees with live peak digits",
            ));
        }
        let peaks_fr = live_snap.peaks_fr()?;
        if compute_a_global_cached(vk, &live_snap.peaks, &peaks_fr) != live_snap.a_global {
            return Err(ClientError::WitnessNotFound(
                "TreeState live peaks A_global disagrees with GlobalRootHistory under active VK",
            ));
        }

        let total: u64 = live_snap
            .digits
            .iter()
            .enumerate()
            .map(|(h, &d)| (d as u64) << h)
            .sum();
        if total != live_snap.bundle_count {
            return Err(ClientError::InvalidEncoding(
                "TreeState digits sum disagrees with next_bundle_index",
            ));
        }

        let d_node = domain_fr(&DOMAIN_NODE);
        if self.frontier_bundle_start
            > (self.finalized_subroots.len() as u64).saturating_mul(SUBROOT_CHUNK_BUNDLES)
        {
            return Err(ClientError::InvalidEncoding(
                "frontier_bundle_start leaves an unverified gap past finalized_subroots",
            ));
        }
        let frontier_end = self
            .frontier_bundle_start
            .checked_add(self.frontier_bundles.len() as u64)
            .ok_or(ClientError::InvalidEncoding("frontier_end overflow"))?;
        let subroot_tree = if !self.finalized_subroots.is_empty() {
            Some(get_or_build_subroot_tree(&self.finalized_subroots)?)
        } else {
            None
        };
        let mut cursor = 0u64;
        for h in (0..FOREST_HEIGHT).rev() {
            let size = 1u64 << h;
            for slot in 0..(live_snap.digits[h] as usize) {
                let end = cursor + size;
                let expected_peak = peaks_fr[2 * h + slot];
                if h < SUBROOT_CHUNK_LEVELS {
                    if cursor >= self.frontier_bundle_start && end <= frontier_end {
                        let lo = (cursor - self.frontier_bundle_start) as usize;
                        let hi = lo + (size as usize);
                        let mut layer: Vec<Fr> = self.frontier_bundles[lo..hi]
                            .iter()
                            .map(|b| {
                                fr_from_be_bytes_strict(b).ok_or(ClientError::InvalidFieldElement)
                            })
                            .collect::<Result<_, _>>()?;
                        while layer.len() > 1 {
                            let mut next = Vec::with_capacity(layer.len() / 2);
                            for pair in layer.chunks_exact(2) {
                                next.push(poseidon2_hash3(pair[0], pair[1], d_node));
                            }
                            layer = next;
                        }
                        if layer[0] != expected_peak {
                            return Err(ClientError::InvalidEncoding(
                                "frontier BundlePage leaves disagree with TreeState live peak",
                            ));
                        }
                    }
                } else {
                    let first_sr = (cursor / SUBROOT_CHUNK_BUNDLES) as usize;
                    let num_sr = (size / SUBROOT_CHUNK_BUNDLES) as usize;
                    if first_sr + num_sr <= self.finalized_subroots.len() {
                        debug_assert_eq!(first_sr & (num_sr - 1), 0);
                        let peak_val = if h == SUBROOT_CHUNK_LEVELS {
                            fr_from_be_bytes_strict(&self.finalized_subroots[first_sr])
                                .ok_or(ClientError::InvalidFieldElement)?
                        } else {
                            let tree = subroot_tree.as_ref().ok_or(ClientError::InvalidEncoding(
                                "missing subroot cache for upper peak",
                            ))?;
                            tree.upper_node(
                                h - SUBROOT_CHUNK_LEVELS - 1,
                                first_sr >> (h - SUBROOT_CHUNK_LEVELS),
                            )
                        };
                        if peak_val != expected_peak {
                            return Err(ClientError::InvalidEncoding(
                                "SubrootPage entries disagree with TreeState live peak",
                            ));
                        }
                    }
                }
                cursor = end;
            }
        }
        Ok(live_snap)
    }

    /// Re-verify that an [`OwnedNote`]'s stored `(stealth_owner, mint, amount, blinding, siblings)`
    /// cryptographically opens to both `note.commitment` and `note.bundle_leaf`.
    fn verify_owned_note_opening(note: &OwnedNote) -> Result<(), ClientError> {
        if note.amount == 0 {
            return Err(ClientError::InvalidEncoding("owned note amount must be > 0"));
        }
        let stealth = fr_from_be_bytes_strict(&note.stealth_owner)
            .ok_or(ClientError::InvalidFieldElement)?;
        let blind =
            fr_from_be_bytes_strict(&note.blinding).ok_or(ClientError::InvalidFieldElement)?;
        let leaf =
            fr_from_be_bytes_strict(&note.bundle_leaf).ok_or(ClientError::InvalidFieldElement)?;
        let sib_a = fr_from_be_bytes_strict(&note.sib_a).ok_or(ClientError::InvalidFieldElement)?;
        let sib_b = fr_from_be_bytes_strict(&note.sib_b).ok_or(ClientError::InvalidFieldElement)?;
        let sib_c = fr_from_be_bytes_strict(&note.sib_c).ok_or(ClientError::InvalidFieldElement)?;
        let nf0 =
            fr_from_be_bytes_strict(&note.producer_nf0).ok_or(ClientError::InvalidFieldElement)?;
        let asset_id = derive_asset_id(&note.mint);
        let cm = compute_note_commitment(stealth, asset_id, note.amount, blind);
        if fr_to_be_bytes(&cm) != note.commitment {
            return Err(ClientError::InvalidEncoding(
                "owned note commitment disagrees with opening",
            ));
        }
        let expected_leaf = match (note.bundle_kind, note.slot_in_bundle) {
            (BUNDLE_KIND_DEPOSIT, 0) => compute_deposit_bundle(
                compute_deposit_user_pre(stealth, blind),
                asset_id,
                note.amount,
                note.bundle_index,
            ),
            (BUNDLE_KIND_TRANSACT, 0) => compute_transact_bundle(cm, sib_a, sib_b, nf0),
            (BUNDLE_KIND_TRANSACT, 1) => compute_transact_bundle(sib_a, cm, sib_b, nf0),
            (BUNDLE_KIND_TRANSACT, 2) => {
                poseidon2_hash3(sib_b, cm, domain_fr(&audren_core::DOMAIN_TRIPLE))
            }
            (BUNDLE_KIND_EXEC, 0) => compute_exec_bundle(
                compute_exec_pre(compute_pair01_nf(cm, sib_a, nf0), sib_b, sib_c),
                note.exec_other_out_amount,
                note.exec_other_rfd_amount,
                note.bundle_index,
            ),
            (BUNDLE_KIND_EXEC, 1) => compute_exec_bundle(
                compute_exec_pre(compute_pair01_nf(sib_a, cm, nf0), sib_b, sib_c),
                note.exec_other_out_amount,
                note.exec_other_rfd_amount,
                note.bundle_index,
            ),
            (BUNDLE_KIND_EXEC, 2) => compute_exec_bundle(
                compute_exec_pre(sib_a, compute_exec_out_pre(stealth, asset_id, blind), sib_c),
                note.amount,
                note.exec_other_rfd_amount,
                note.bundle_index,
            ),
            (BUNDLE_KIND_EXEC, 3) => compute_exec_bundle(
                compute_exec_pre(sib_a, sib_b, compute_exec_rfd_pre(stealth, asset_id, blind)),
                note.exec_other_out_amount,
                note.amount,
                note.bundle_index,
            ),
            _ => {
                return Err(ClientError::InvalidEncoding(
                    "invalid owned note bundle_kind or slot_in_bundle",
                ));
            }
        };
        if expected_leaf != leaf {
            return Err(ClientError::InvalidEncoding(
                "owned note opening disagrees with bundle_leaf",
            ));
        }
        Ok(())
    }

    /// Cryptographically authenticate EVERY note in `self.notes` against ALL FOUR invariants:
    /// 1. The 52-peak `A_global` BLS12-381 accumulator in `GlobalRootHistory` under `vk` plus
    ///    exact `TreeState.subroot_count == sum_{h>=8} digits[h] * 2^(h-8)` and full forest &
    ///    `NullifierPage` catch-up (`finalized_subroots`, `frontier_bundles`, `next_nf_index`),
    /// 2. Strict `FullViewingKey` ownership (`stealth_owner == P2(fvk.spend_pk, tweak)` and
    ///    `nullifier == P2(fvk.nk, bundle_leaf, slot)` — verified on EVERY note, never skipped),
    /// 3. Full note opening (`commitment` & `bundle_leaf`) verification, AND
    /// 4. The note's full height-26 Merkle inclusion path up to the verified `TreeState` peak.
    ///
    /// TRUST BOUNDARY: This proves cryptographic consistency against the supplied `TreeState` and
    /// `GlobalRootHistory` accounts. Merchants or payment verifiers accepting incoming funds against
    /// an untrusted RPC MUST independently confirm the finalized `GlobalRootHistory` `a_global`
    /// accumulator for the expected `(program_id, pool_id, vk_id)` (not `latest_sha256_root` alone,
    /// since Poseidon forest paths anchor to `a_global`) AND independently verify nullifier
    /// unspentness against a second trusted RPC or finalized Solana snapshot.
    pub fn authenticate_notes_with_fvk(
        &mut self,
        fvk: &FullViewingKey,
        tree_raw: &[u8],
        roots: &GlobalRootHistory,
        vk: &ark_groth16::VerifyingKey<ark_bls12_381::Bls12_381>,
    ) -> Result<usize, ClientError> {
        let tree_hdr = crate::scanner::decode_tree_header_with_optional_stable(tree_raw)?;
        if tree_hdr.nf_count < self.verified_nf_horizon {
            return Err(ClientError::InvalidEncoding(
                "TreeState nf_count lags store verified_nf_horizon (cannot rewind verified spends)",
            ));
        }
        let live_snap = self.verify_forest_against_tree_and_vk(tree_raw, roots, vk)?;
        if (self.finalized_subroots.len() as u64) != tree_hdr.subroot_count
            || self
                .frontier_bundle_start
                .saturating_add(self.frontier_bundles.len() as u64)
                < tree_hdr.next_bundle_index
            || self.next_memo_index < tree_hdr.next_memo_index
            || self.next_nf_index < tree_hdr.nf_count
        {
            return Err(ClientError::WitnessNotFound(
                "wallet store has not caught up to TreeState forest, memo & nullifier head",
            ));
        }
        let spk = fr_from_be_bytes_strict(&fvk.spend_pk).ok_or(ClientError::InvalidFieldElement)?;
        let nk = fr_from_be_bytes_strict(&fvk.nk).ok_or(ClientError::InvalidFieldElement)?;
        let mut staged = self.clone();
        let mut promoted = 0usize;
        for i in 0..staged.notes.len() {
            // Verify FVK ownership, snapshot inclusion, opening, AND Merkle witness on EVERY note
            // so neither a prior flag nor an earlier snapshot can ever bypass authentication.
            if staged.notes[i].bundle_index >= tree_hdr.next_bundle_index {
                return Err(ClientError::WitnessNotFound(
                    "owned note bundle_index exceeds TreeState snapshot head",
                ));
            }
            let tweak = fr_from_be_bytes_strict(&staged.notes[i].tweak)
                .ok_or(ClientError::InvalidFieldElement)?;
            let leaf = fr_from_be_bytes_strict(&staged.notes[i].bundle_leaf)
                .ok_or(ClientError::InvalidFieldElement)?;
            let exp_stealth = fr_to_be_bytes(&derive_stealth_owner(spk, tweak));
            if staged.notes[i].stealth_owner != exp_stealth {
                return Err(ClientError::InvalidEncoding(
                    "owned note stealth_owner does not belong to FullViewingKey",
                ));
            }
            let exp_nf = fr_to_be_bytes(&compute_real_nullifier(
                nk,
                leaf,
                staged.notes[i].slot_in_bundle,
            ));
            if staged.notes[i].nullifier != exp_nf {
                return Err(ClientError::InvalidEncoding(
                    "owned note nullifier does not match FullViewingKey",
                ));
            }
            Self::verify_owned_note_opening(&staged.notes[i])?;
            staged.build_witness_for_note(&staged.notes[i], &live_snap)?;
            if !staged.notes[i].authenticated {
                staged.notes[i].authenticated = true;
                promoted += 1;
            }
        }
        // Reconcile any unverified nullifiers ingested past `tree_hdr.nf_count` back to the
        // authenticated snapshot head using the same single rewind helper as memo discovery.
        staged.rewind_nf_cursor(tree_hdr.nf_count, false)?;
        staged.verified_nf_horizon = staged.next_nf_index.min(tree_hdr.nf_count);
        *self = staged;
        Ok(promoted)
    }

    fn validate_and_dedup_nullifier_pages<'a>(
        &self,
        nf_pages: &[(u64, &'a [u8])],
    ) -> Result<Vec<(u64, &'a [u8])>, ClientError> {
        let mut validated: Vec<(u64, &'a [u8])> = Vec::with_capacity(nf_pages.len());
        for &(seq, raw) in nf_pages {
            if raw.len() != NF_PAGE_LEN
                || raw[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] != NF_PAGE_MAGIC
                || raw[PG_OFF_VERSION] != PROTOCOL_VERSION
                || read_u32(raw, PG_OFF_POOL_ID) != self.pool_id
                || read_u64(raw, PG_OFF_PAGE_SEQ) != seq
            {
                return Err(ClientError::InvalidEncoding("invalid NullifierPage"));
            }
            let cnt = read_u16(raw, PG_OFF_COUNT) as usize;
            if cnt > NF_PER_PAGE {
                return Err(ClientError::InvalidEncoding("NullifierPage count out of range"));
            }
            validated.push((seq, raw));
        }
        validated.sort_by_key(|&(seq, _)| seq);
        let mut sorted: Vec<(u64, &'a [u8])> = Vec::with_capacity(validated.len());
        for (seq, raw) in validated {
            if let Some(&(prev_seq, prev_raw)) = sorted.last() {
                if prev_seq == seq {
                    let c0 = read_u16(prev_raw, PG_OFF_COUNT) as usize;
                    let c1 = read_u16(raw, PG_OFF_COUNT) as usize;
                    let overlap = c0.min(c1);
                    if prev_raw[NF_OFF_PREFIXES..NF_OFF_PREFIXES + overlap * NF_PREFIX_LEN]
                        != raw[NF_OFF_PREFIXES..NF_OFF_PREFIXES + overlap * NF_PREFIX_LEN]
                    {
                        return Err(ClientError::InvalidEncoding(
                            "conflicting duplicate NullifierPage in batch",
                        ));
                    }
                    if c1 > c0 {
                        *sorted.last_mut().unwrap() = (seq, raw);
                    }
                    continue;
                }
            }
            sorted.push((seq, raw));
        }
        Ok(sorted)
    }

    /// Stream `NullifierPage`s (`9,664 B`, 600 × 16 B prefixes) contiguously, marking matching
    /// owned notes `spent = true` and discarding all stranger prefixes.
    pub fn ingest_nullifier_pages(
        &mut self,
        nf_pages: &[(u64, &[u8])],
        max_nf_index: Option<u64>,
    ) -> Result<usize, ClientError> {
        if nf_pages.is_empty() {
            return Ok(0);
        }
        let sorted = self.validate_and_dedup_nullifier_pages(nf_pages)?;

        let mut prefix_to_notes: HashMap<[u8; NF_PREFIX_LEN], Vec<usize>> = HashMap::new();
        for (i, n) in self.notes.iter().enumerate() {
            if !n.spent {
                let mut p = [0u8; NF_PREFIX_LEN];
                p.copy_from_slice(&n.nullifier[0..NF_PREFIX_LEN]);
                prefix_to_notes.entry(p).or_default().push(i);
            }
        }

        let cap_nf = max_nf_index.unwrap_or(u64::MAX);
        let mut pending_next_nf = self.next_nf_index;
        let mut to_mark: Vec<(usize, u64)> = Vec::new();

        for (seq, raw) in sorted {
            let cnt = read_u16(raw, PG_OFF_COUNT) as usize;
            let page_base = seq
                .checked_mul(NF_PER_PAGE as u64)
                .ok_or(ClientError::InvalidEncoding("NullifierPage seq overflow"))?;
            if page_base > pending_next_nf {
                return Err(ClientError::InvalidEncoding(
                    "NullifierPage sequence gap exceeds next_nf_index",
                ));
            }
            let start_slot = pending_next_nf.saturating_sub(page_base) as usize;
            let limit_u64 = (page_base + cnt as u64).min(cap_nf);
            let limit_slot = limit_u64.saturating_sub(page_base) as usize;

            for slot in start_slot..limit_slot {
                let nf_idx = page_base + slot as u64;
                let mut p = [0u8; NF_PREFIX_LEN];
                p.copy_from_slice(
                    &raw[NF_OFF_PREFIXES + slot * NF_PREFIX_LEN
                        ..NF_OFF_PREFIXES + (slot + 1) * NF_PREFIX_LEN],
                );
                if let Some(idxs) = prefix_to_notes.get(&p) {
                    for &ni in idxs {
                        to_mark.push((ni, nf_idx));
                    }
                }
                pending_next_nf = nf_idx + 1;
            }
        }

        let mut marked = 0usize;
        for (ni, nf_idx) in to_mark {
            if !self.notes[ni].spent {
                self.notes[ni].spent = true;
                self.notes[ni].spent_nf_index = Some(nf_idx);
                marked += 1;
            }
        }
        self.next_nf_index = pending_next_nf;
        Ok(marked)
    }

    /// Re-verify and reconcile a contiguous trailing window `[window_start, max_nf_index)` of
    /// `NullifierPage`s so equal-count fork changes (where `TreeState.nf_count` does not advance,
    /// or a recent unfinalized spend is rolled back / reordered on a fork) both mark newly present
    /// spends AND clear rolled-back spends whose `spent_nf_index` fell inside the re-checked window.
    ///
    /// Rejects `window_start > self.next_nf_index` (cannot skip unread pages), preserves spends
    /// recorded strictly before `window_start`, and validates every page header before deduplication.
    pub fn reconcile_nullifier_pages(
        &mut self,
        nf_pages: &[(u64, &[u8])],
        window_start: u64,
        max_nf_index: Option<u64>,
    ) -> Result<usize, ClientError> {
        self.reconcile_nullifier_pages_checked(nf_pages, window_start, max_nf_index, None)
    }

    /// Like [`Self::reconcile_nullifier_pages`], additionally failing closed before mutating any
    /// note or cursor if the supplied pages fail to contiguously cover `[window_start, min_scanned_end)`.
    pub fn reconcile_nullifier_pages_checked(
        &mut self,
        nf_pages: &[(u64, &[u8])],
        window_start: u64,
        max_nf_index: Option<u64>,
        min_scanned_end: Option<u64>,
    ) -> Result<usize, ClientError> {
        if window_start > self.next_nf_index {
            return Err(ClientError::InvalidEncoding(
                "NullifierPage reconciliation window_start exceeds next_nf_index",
            ));
        }
        let cap_nf = max_nf_index.unwrap_or(u64::MAX);
        if cap_nf < window_start {
            return Err(ClientError::InvalidEncoding(
                "NullifierPage reconciliation max_nf_index precedes window_start",
            ));
        }
        if let Some(min_end) = min_scanned_end {
            if min_end > cap_nf {
                return Err(ClientError::InvalidEncoding(
                    "NullifierPage reconciliation min_scanned_end exceeds max_nf_index",
                ));
            }
        }
        if nf_pages.is_empty() {
            if let Some(min_end) = min_scanned_end {
                if window_start < min_end {
                    return Err(ClientError::InvalidEncoding(
                        "tail NullifierPage truncated below expected reconciliation end",
                    ));
                }
            }
            return Ok(0);
        }

        let sorted = self.validate_and_dedup_nullifier_pages(nf_pages)?;

        let mut prefix_to_notes: HashMap<[u8; NF_PREFIX_LEN], Vec<usize>> = HashMap::new();
        for (i, n) in self.notes.iter().enumerate() {
            let mut p = [0u8; NF_PREFIX_LEN];
            p.copy_from_slice(&n.nullifier[0..NF_PREFIX_LEN]);
            prefix_to_notes.entry(p).or_default().push(i);
        }

        let mut cursor = window_start;
        let mut found_in_window: HashMap<usize, u64> = HashMap::new();

        for (seq, raw) in sorted {
            let cnt = read_u16(raw, PG_OFF_COUNT) as usize;
            let page_base = seq
                .checked_mul(NF_PER_PAGE as u64)
                .ok_or(ClientError::InvalidEncoding("NullifierPage seq overflow"))?;
            if page_base > cursor {
                return Err(ClientError::InvalidEncoding(
                    "NullifierPage sequence gap exceeds reconciliation window",
                ));
            }
            let start_slot = cursor.saturating_sub(page_base) as usize;
            let limit_u64 = (page_base + cnt as u64).min(cap_nf);
            let limit_slot = limit_u64.saturating_sub(page_base) as usize;

            for slot in start_slot..limit_slot {
                let nf_idx = page_base + slot as u64;
                let mut p = [0u8; NF_PREFIX_LEN];
                p.copy_from_slice(
                    &raw[NF_OFF_PREFIXES + slot * NF_PREFIX_LEN
                        ..NF_OFF_PREFIXES + (slot + 1) * NF_PREFIX_LEN],
                );
                if let Some(idxs) = prefix_to_notes.get(&p) {
                    for &ni in idxs {
                        found_in_window.entry(ni).or_insert(nf_idx);
                    }
                }
                cursor = nf_idx + 1;
            }
        }

        if let Some(min_end) = min_scanned_end {
            if cursor < min_end {
                return Err(ClientError::InvalidEncoding(
                    "tail NullifierPage truncated below expected reconciliation end",
                ));
            }
        }

        let mut marked = 0usize;
        for (ni, note) in self.notes.iter_mut().enumerate() {
            // Preserve spends verified strictly before `window_start` (never rewrite `spent_nf_index`).
            if note.spent && note.spent_nf_index.is_none_or(|idx| idx < window_start) {
                continue;
            }
            if let Some(&found_idx) = found_in_window.get(&ni) {
                if !note.spent {
                    note.spent = true;
                    note.spent_nf_index = Some(found_idx);
                    marked += 1;
                } else {
                    note.spent_nf_index = Some(found_idx);
                }
            } else if note.spent {
                if let Some(spent_idx) = note.spent_nf_index {
                    if spent_idx >= window_start && spent_idx < cursor {
                        note.spent = false;
                        note.spent_nf_index = None;
                    }
                }
            }
        }
        if cursor > self.next_nf_index {
            self.next_nf_index = cursor;
        }
        Ok(marked)
    }

    /// Decode live and stable `RootSnapshotChoice`s directly from raw `TreeState` (`4,816 B`) +
    /// `GlobalRootHistory` (`10,144 B`).
    pub fn snapshots_from_tree_and_roots(
        tree_raw: &[u8],
        roots: &GlobalRootHistory,
    ) -> Result<(RootSnapshotChoice, RootSnapshotChoice), ClientError> {
        let hdr = TreeStateHeader::decode(tree_raw)
            .ok_or(ClientError::InvalidEncoding("invalid TreeState account"))?;
        if hdr.pool_id != roots.pool_id || tree_raw.len() != TREE_STATE_LEN {
            return Err(ClientError::InvalidEncoding("TreeState / GlobalRootHistory pool_id mismatch"));
        }
        let mut live_peaks = [[0u8; 32]; TOTAL_PEAKS];
        let mut stable_peaks = [[0u8; 32]; TOTAL_PEAKS];
        for i in 0..TOTAL_PEAKS {
            live_peaks[i] = read_32(tree_raw, TR_OFF_LIVE_PEAKS + i * 32);
            stable_peaks[i] = read_32(tree_raw, TR_OFF_STABLE_PEAKS + i * 32);
            if !audren_core::is_canonical_fr(&live_peaks[i])
                || !audren_core::is_canonical_fr(&stable_peaks[i])
            {
                return Err(ClientError::InvalidFieldElement);
            }
        }
        // Bijectively bind `digits` to non-zero peak slots AND reconcile counters so verifying
        // `A_global` cryptographically authenticates `digits`, `subroot_count`, and `bundle_index`!
        let mut computed_live = 0u64;
        let mut computed_stable = 0u64;
        let mut computed_subroots = 0u64;
        for h in 0..FOREST_HEIGHT {
            if hdr.digits[h] > 2 || hdr.stable_digits[h] > 2 {
                return Err(ClientError::InvalidEncoding("TreeState digit exceeds 2"));
            }
            computed_live += (hdr.digits[h] as u64) << h;
            computed_stable += (hdr.stable_digits[h] as u64) << h;
            if h >= SUBROOT_CHUNK_LEVELS {
                computed_subroots += (hdr.digits[h] as u64) << (h - SUBROOT_CHUNK_LEVELS);
            }
            for slot in 0..2usize {
                let idx = 2 * h + slot;
                if (slot < hdr.digits[h] as usize) != (live_peaks[idx] != [0u8; 32]) {
                    return Err(ClientError::InvalidEncoding(
                        "TreeState live_digits disagrees with occupied live_peaks slots",
                    ));
                }
                if (slot < hdr.stable_digits[h] as usize) != (stable_peaks[idx] != [0u8; 32]) {
                    return Err(ClientError::InvalidEncoding(
                        "TreeState stable_digits disagrees with occupied stable_peaks slots",
                    ));
                }
            }
        }
        if computed_live != hdr.next_bundle_index || computed_stable != hdr.stable_bundle_index {
            return Err(ClientError::InvalidEncoding(
                "TreeState digits do not reconcile with bundle counters",
            ));
        }
        if hdr.subroot_count != computed_subroots {
            return Err(ClientError::InvalidEncoding(
                "TreeState subroot_count disagrees with live digits",
            ));
        }
        let latest_entry = roots
            .try_latest_entry()
            .ok_or(ClientError::InvalidEncoding("GlobalRootHistory slot cursor out of bounds"))?;
        let stable_entry = roots
            .try_stable_entry()
            .ok_or(ClientError::InvalidEncoding("GlobalRootHistory epoch cursor out of bounds"))?;
        let live = RootSnapshotChoice {
            ring_kind: ROOT_RING_SLOT,
            ring_idx: roots.slot_cursor as u8,
            slot: latest_entry.slot,
            a_global: latest_entry.a_global,
            sha256_root: roots.latest_sha256_root,
            bundle_count: hdr.next_bundle_index,
            digits: hdr.digits,
            peaks: live_peaks,
        };
        let stable = RootSnapshotChoice {
            ring_kind: ROOT_RING_EPOCH,
            ring_idx: roots.epoch_cursor as u8,
            slot: stable_entry.slot,
            a_global: stable_entry.a_global,
            sha256_root: stable_entry.sha256_root,
            bundle_count: hdr.stable_bundle_index,
            digits: hdr.stable_digits,
            peaks: stable_peaks,
        };
        Ok((live, stable))
    }

    /// Build the exact `ForestMerklePath` for `note` against `snapshot`, verifying
    /// `path.compute_peak(bundle_leaf) == snapshot.peaks[path.peak_index()]`.
    pub fn build_witness_for_note(
        &self,
        note: &OwnedNote,
        snapshot: &RootSnapshotChoice,
    ) -> Result<ForestMerklePath, ClientError> {
        if note.pool_id != self.pool_id {
            return Err(ClientError::InvalidEncoding("note pool_id mismatch"));
        }
        if snapshot.digits.iter().any(|&d| d > 2) {
            return Err(ClientError::InvalidEncoding(
                "RootSnapshotChoice contains invalid redundant binary digit (> 2)",
            ));
        }
        let total: u64 = snapshot
            .digits
            .iter()
            .enumerate()
            .map(|(h, &d)| (d as u64) << h)
            .sum();
        if total != snapshot.bundle_count {
            return Err(ClientError::InvalidEncoding("snapshot digits sum != bundle_count"));
        }
        if note.bundle_index >= total {
            return Err(ClientError::WitnessNotFound(
                "note not yet included in root snapshot",
            ));
        }

        // Locate the covering peak `(peak_h, peak_slot, start, size)`
        let mut cursor = 0u64;
        let mut found = None;
        for h in (0..FOREST_HEIGHT).rev() {
            let size = 1u64 << h;
            for slot in 0..(snapshot.digits[h] as usize) {
                let end = cursor + size;
                if note.bundle_index >= cursor && note.bundle_index < end {
                    found = Some((h, slot, cursor, size));
                    break;
                }
                cursor = end;
            }
            if found.is_some() {
                break;
            }
        }
        let (peak_h, peak_slot, start, size) =
            found.ok_or(ClientError::WitnessNotFound("covering peak not found"))?;
        let d_node = domain_fr(&DOMAIN_NODE);
        let mut siblings = [Fr::from(0u64); FOREST_PATH_STEPS];
        let mut dirs = [false; FOREST_PATH_STEPS];

        if peak_h < SUBROOT_CHUNK_LEVELS {
            // Peak is < 256 bundles -> build from `frontier_bundles` if retained, or use the
            // exact `peak_h`-prefix of `frozen_intra_siblings` when the sealed 256-bundle chunk
            // has already been pruned (every peak of height `h < 8` starts on a `2^h` boundary
            // strictly inside one 256-bundle chunk, and the final peak check below authenticates it).
            if start >= self.frontier_bundle_start
                && start + size <= self.frontier_bundle_start + self.frontier_bundles.len() as u64
            {
                let lo = (start - self.frontier_bundle_start) as usize;
                let hi = lo + size as usize;
                let mut layer: Vec<Fr> = self.frontier_bundles[lo..hi]
                    .iter()
                    .map(|b| fr_from_be_bytes_strict(b).ok_or(ClientError::InvalidFieldElement))
                    .collect::<Result<_, _>>()?;
                let mut pos = (note.bundle_index - start) as usize;
                for h in 0..peak_h {
                    dirs[h] = (pos & 1) == 1;
                    siblings[h] = layer[pos ^ 1];
                    let mut next = Vec::with_capacity(layer.len() / 2);
                    for pair in layer.chunks_exact(2) {
                        next.push(poseidon2_hash3(pair[0], pair[1], d_node));
                    }
                    layer = next;
                    pos >>= 1;
                }
            } else if let Some(ref frozen) = note.frozen_intra_siblings {
                let pos = (note.bundle_index - start) as usize;
                for h in 0..peak_h {
                    dirs[h] = ((pos >> h) & 1) == 1;
                    siblings[h] =
                        fr_from_be_bytes_strict(&frozen[h]).ok_or(ClientError::InvalidFieldElement)?;
                }
            } else {
                return Err(ClientError::WitnessNotFound(
                    "missing frontier BundlePage leaves and frozen intra siblings for small peak",
                ));
            }
        } else {
            // Peak is >= 256 bundles -> `start` is strictly 256-aligned; levels 0..8 come from
            // `frozen_intra_siblings` (or frontier buffer), levels 8..peak_h come from `finalized_subroots`!
            debug_assert_eq!(start % SUBROOT_CHUNK_BUNDLES, 0);
            let intra_sibs: [Fr; SUBROOT_CHUNK_LEVELS] = if let Some(ref frozen) =
                note.frozen_intra_siblings
            {
                let mut arr = [Fr::from(0u64); SUBROOT_CHUNK_LEVELS];
                for i in 0..SUBROOT_CHUNK_LEVELS {
                    arr[i] =
                        fr_from_be_bytes_strict(&frozen[i]).ok_or(ClientError::InvalidFieldElement)?;
                }
                arr
            } else {
                let chunk_start =
                    (note.bundle_index / SUBROOT_CHUNK_BUNDLES) * SUBROOT_CHUNK_BUNDLES;
                if chunk_start < self.frontier_bundle_start
                    || chunk_start + SUBROOT_CHUNK_BUNDLES
                        > self.frontier_bundle_start + self.frontier_bundles.len() as u64
                {
                    return Err(ClientError::WitnessNotFound(
                        "missing frozen intra-chunk siblings",
                    ));
                }
                let lo = (chunk_start - self.frontier_bundle_start) as usize;
                let frs: Vec<Fr> = self.frontier_bundles[lo..lo + SUBROOT_CHUNK_BUNDLES as usize]
                    .iter()
                    .map(|b| fr_from_be_bytes_strict(b).ok_or(ClientError::InvalidFieldElement))
                    .collect::<Result<_, _>>()?;
                compute_binary_chunk_256_root_and_siblings(
                    &frs,
                    (note.bundle_index - chunk_start) as usize,
                )
                .1
            };

            let intra_offset = (note.bundle_index % SUBROOT_CHUNK_BUNDLES) as usize;
            for h in 0..SUBROOT_CHUNK_LEVELS {
                dirs[h] = ((intra_offset >> h) & 1) == 1;
                siblings[h] = intra_sibs[h];
            }

            let sr_start = (start / SUBROOT_CHUNK_BUNDLES) as usize;
            let sr_count = (size / SUBROOT_CHUNK_BUNDLES) as usize;
            if sr_start + sr_count > self.finalized_subroots.len() {
                return Err(ClientError::WitnessNotFound("missing finalized subroots"));
            }
            if peak_h == SUBROOT_CHUNK_LEVELS {
                fr_from_be_bytes_strict(&self.finalized_subroots[sr_start])
                    .ok_or(ClientError::InvalidFieldElement)?;
            } else {
                debug_assert_eq!(sr_start & (sr_count - 1), 0);
                let subroot_tree = get_or_build_subroot_tree(&self.finalized_subroots)?;
                let sr_idx = (note.bundle_index / SUBROOT_CHUNK_BUNDLES) as usize;
                for h in SUBROOT_CHUNK_LEVELS..peak_h {
                    let level_shift = h - SUBROOT_CHUNK_LEVELS;
                    let node_idx = sr_idx >> level_shift;
                    dirs[h] = (node_idx & 1) == 1;
                    let sib_idx = node_idx ^ 1;
                    siblings[h] = if level_shift == 0 {
                        fr_from_be_bytes_strict(&self.finalized_subroots[sib_idx])
                            .ok_or(ClientError::InvalidFieldElement)?
                    } else {
                        subroot_tree.upper_node(level_shift - 1, sib_idx)
                    };
                }
            }
        }

        let path = ForestMerklePath {
            peak_height: peak_h as u8,
            peak_slot: peak_slot as u8,
            siblings,
            dirs,
        };
        let leaf_fr = note.bundle_leaf_fr()?;
        let expected_peak = fr_from_be_bytes_strict(&snapshot.peaks[path.peak_index()])
            .ok_or(ClientError::InvalidFieldElement)?;
        if path.compute_peak(leaf_fr) != expected_peak {
            return Err(ClientError::WitnessNotFound(
                "reconstructed forest peak root mismatch",
            ));
        }
        Ok(path)
    }

    /// Select ONE shared snapshot (preferring `stable` `epoch_ring`, falling back atomically to
    /// `live` `slot_ring` for freshly created notes, pruned pre-seal frontier leaves, or tampered
    /// `stable` peaks whose `A_global` disagrees with `GlobalRootHistory`), cryptographically verify
    /// all 52 peaks against `A_global` under `vk`, and build verified `ForestMerklePath`s for every note.
    pub fn snapshots_for_witness_selection(
        tree_raw: &[u8],
        roots: &GlobalRootHistory,
    ) -> Result<(RootSnapshotChoice, Option<RootSnapshotChoice>), ClientError> {
        if tree_raw.len() != TREE_STATE_LEN
            || tree_raw[TR_OFF_MAGIC..TR_OFF_MAGIC + 8] != TREE_MAGIC
            || tree_raw[TR_OFF_VERSION] != PROTOCOL_VERSION
        {
            return Err(ClientError::InvalidEncoding("invalid TreeState account"));
        }
        let pool_id = read_u32(tree_raw, TR_OFF_POOL_ID);
        if pool_id != roots.pool_id {
            return Err(ClientError::InvalidEncoding(
                "TreeState / GlobalRootHistory pool_id mismatch",
            ));
        }
        let next_bundle_index = read_u64(tree_raw, TR_OFF_NEXT_BUNDLE);
        if next_bundle_index > MAX_BUNDLES {
            return Err(ClientError::InvalidEncoding("TreeState next_bundle_index out of bounds"));
        }
        let subroot_count = read_u64(tree_raw, TR_OFF_SUBROOT_COUNT);
        let stable_bundle_index = read_u64(tree_raw, TR_OFF_STABLE_BUNDLE_INDEX);
        let mut digits = [0u8; FOREST_HEIGHT];
        let mut stable_digits = [0u8; FOREST_HEIGHT];
        let mut live_peaks = [[0u8; 32]; TOTAL_PEAKS];
        let mut stable_peaks = [[0u8; 32]; TOTAL_PEAKS];
        let mut stable_valid = stable_bundle_index <= next_bundle_index;

        for i in 0..TOTAL_PEAKS {
            live_peaks[i] = read_32(tree_raw, TR_OFF_LIVE_PEAKS + i * 32);
            if !audren_core::is_canonical_fr(&live_peaks[i]) {
                return Err(ClientError::InvalidFieldElement);
            }
            stable_peaks[i] = read_32(tree_raw, TR_OFF_STABLE_PEAKS + i * 32);
            if !audren_core::is_canonical_fr(&stable_peaks[i]) {
                stable_valid = false;
            }
        }

        let mut computed_live = 0u64;
        let mut computed_stable = 0u64;
        let mut computed_subroots = 0u64;
        for h in 0..FOREST_HEIGHT {
            let d = tree_raw[TR_OFF_DIGITS + h];
            if d > 2 {
                return Err(ClientError::InvalidEncoding("TreeState live digit exceeds 2"));
            }
            digits[h] = d;
            computed_live += (d as u64) << h;
            if h >= SUBROOT_CHUNK_LEVELS {
                computed_subroots += (d as u64) << (h - SUBROOT_CHUNK_LEVELS);
            }
            let sd = tree_raw[TR_OFF_STABLE_DIGITS + h];
            stable_digits[h] = sd;
            if sd > 2 {
                stable_valid = false;
            } else if stable_valid {
                computed_stable += (sd as u64) << h;
            }
            for slot in 0..2usize {
                let idx = 2 * h + slot;
                if (slot < d as usize) != (live_peaks[idx] != [0u8; 32]) {
                    return Err(ClientError::InvalidEncoding(
                        "TreeState live_digits disagrees with occupied live_peaks slots",
                    ));
                }
                if stable_valid && (slot < sd as usize) != (stable_peaks[idx] != [0u8; 32]) {
                    stable_valid = false;
                }
            }
        }
        if computed_live != next_bundle_index || subroot_count != computed_subroots {
            return Err(ClientError::InvalidEncoding(
                "TreeState live digits disagree with bundle/subroot counters",
            ));
        }
        if stable_valid && computed_stable != stable_bundle_index {
            stable_valid = false;
        }

        let latest_entry = roots
            .try_latest_entry()
            .ok_or(ClientError::InvalidEncoding("GlobalRootHistory slot cursor out of bounds"))?;
        let live = RootSnapshotChoice {
            ring_kind: ROOT_RING_SLOT,
            ring_idx: roots.slot_cursor as u8,
            slot: latest_entry.slot,
            a_global: latest_entry.a_global,
            sha256_root: roots.latest_sha256_root,
            bundle_count: next_bundle_index,
            digits,
            peaks: live_peaks,
        };
        let stable = if stable_valid {
            roots.try_stable_entry().map(|stable_entry| RootSnapshotChoice {
                ring_kind: ROOT_RING_EPOCH,
                ring_idx: roots.epoch_cursor as u8,
                slot: stable_entry.slot,
                a_global: stable_entry.a_global,
                sha256_root: stable_entry.sha256_root,
                bundle_count: stable_bundle_index,
                digits: stable_digits,
                peaks: stable_peaks,
            })
        } else {
            None
        };
        Ok((live, stable))
    }

    pub fn build_witnesses_from_tree_and_roots_with_vk(
        &self,
        notes: &[&OwnedNote],
        tree_raw: &[u8],
        roots: &GlobalRootHistory,
        vk: &ark_groth16::VerifyingKey<ark_bls12_381::Bls12_381>,
    ) -> Result<(RootSnapshotChoice, Vec<ForestMerklePath>), ClientError> {
        if notes.is_empty() {
            return Err(ClientError::InvalidEncoding("notes slice must not be empty"));
        }
        if vk.gamma_abc_g1.len() != 1 + audren_core::TOTAL_PUBLIC_INPUTS {
            return Err(ClientError::InvalidProofInput(
                "VerifyingKey gamma_abc_g1 length mismatch",
            ));
        }
        let (live, stable_opt) = Self::snapshots_for_witness_selection(tree_raw, roots)?;
        // Always authenticate the live TreeState head against GlobalRootHistory first so a valid
        // stable snapshot can never mask a tampered live head in standalone selector calls.
        let live_peaks_fr = live.peaks_fr()?;
        if compute_a_global_cached(vk, &live.peaks, &live_peaks_fr) != live.a_global {
            return Err(ClientError::WitnessNotFound(
                "TreeState live peaks A_global disagrees with GlobalRootHistory under active VK",
            ));
        }
        if let Some(stable) = stable_opt {
            let all_in_stable = notes.iter().all(|n| n.bundle_index < stable.bundle_count);
            if all_in_stable && stable.bundle_count > 0 {
                let stable_a_global_ok = stable
                    .peaks_fr()
                    .map(|p_fr| compute_a_global_cached(vk, &stable.peaks, &p_fr) == stable.a_global)
                    .unwrap_or(false);
                if stable_a_global_ok {
                    let mut paths = Vec::with_capacity(notes.len());
                    let mut ok = true;
                    for n in notes {
                        match self.build_witness_for_note(n, &stable) {
                            Ok(p) => paths.push(p),
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if ok {
                        return Ok((stable, paths));
                    }
                }
            }
        }
        let mut paths = Vec::with_capacity(notes.len());
        for n in notes {
            paths.push(self.build_witness_for_note(n, &live)?);
        }
        Ok((live, paths))
    }

    /// Select ONE shared snapshot under the canonical `vk_id = 0` verifying key (preferring `stable`
    /// `epoch_ring`, falling back atomically to `live` `slot_ring` for freshly created notes, pruned
    /// pre-seal frontier leaves, or tampered `stable` peaks) and build verified `ForestMerklePath`s.
    /// After a VK rotation (`roots.vk_id != 0`), call [`Self::build_witnesses_from_tree_and_roots_with_vk`].
    pub fn build_witnesses_from_tree_and_roots(
        &self,
        notes: &[&OwnedNote],
        tree_raw: &[u8],
        roots: &GlobalRootHistory,
    ) -> Result<(RootSnapshotChoice, Vec<ForestMerklePath>), ClientError> {
        if roots.vk_id != audren_core::instruction::VK_ID_DEFAULT {
            return Err(ClientError::InvalidProofInput(
                "build_witnesses_from_tree_and_roots_with_vk is required after VK rotation (vk_id != 0)",
            ));
        }
        self.build_witnesses_from_tree_and_roots_with_vk(
            notes,
            tree_raw,
            roots,
            crate::scanner::default_canonical_vk(),
        )
    }
}

// =============================================================================
// Unopinionated Coin Selection & Multi-Note Consolidation Planners
// =============================================================================

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteSelectionStrategy {
    /// Minimize nullifier rent & CU (`omit_nf1 = true` when 1 note covers the spend).
    #[default]
    Economy,
    /// Spend largest available note first (minimizing wallet fragmentation).
    LargestFirst,
    /// Opportunistically pair a second settled note to consolidate dust & hide 1-in vs 2-in arity.
    PrivacyConsolidate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpendPlan {
    Ready {
        inputs: Vec<OwnedNote>,
        total_input: u64,
        change_amount: u64,
        omit_nf1_recommended: bool,
    },
    NeedsConsolidation {
        merge_pairs: Vec<(OwnedNote, OwnedNote)>,
        rounds_needed: usize,
        max_single_tx_amount: u64,
        total_available: u64,
    },
    InsufficientBalance {
        total_available: u64,
        deficit: u64,
    },
}

fn same_owned_note(a: &OwnedNote, b: &OwnedNote) -> bool {
    a.pool_id == b.pool_id
        && a.bundle_index == b.bundle_index
        && a.slot_in_bundle == b.slot_in_bundle
        && a.commitment == b.commitment
        && a.nullifier == b.nullifier
}

fn cmp_note_asc(a: &OwnedNote, b: &OwnedNote) -> std::cmp::Ordering {
    a.amount
        .cmp(&b.amount)
        .then_with(|| a.bundle_index.cmp(&b.bundle_index))
        .then_with(|| a.slot_in_bundle.cmp(&b.slot_in_bundle))
}

fn cmp_note_desc(a: &OwnedNote, b: &OwnedNote) -> std::cmp::Ordering {
    b.amount
        .cmp(&a.amount)
        .then_with(|| a.bundle_index.cmp(&b.bundle_index))
        .then_with(|| a.slot_in_bundle.cmp(&b.slot_in_bundle))
}

fn is_note_epoch_settled(n: &OwnedNote, stable_bundle_index: Option<u64>) -> bool {
    match stable_bundle_index {
        Some(sb) => n.bundle_index < sb,
        None => true,
    }
}

fn normalize_same_mint_notes_excluding(
    notes: &[OwnedNote],
    exclude_nullifiers: &[[u8; 32]],
) -> Vec<OwnedNote> {
    let excluded: HashSet<[u8; 32]> = exclude_nullifiers.iter().copied().collect();
    let mut seen = HashSet::new();
    let mut expected_mint: Option<[u8; 32]> = None;
    let mut expected_pool: Option<u32> = None;
    let mut out = Vec::new();
    for n in notes {
        if n.spent || !n.authenticated || n.amount == 0 || excluded.contains(&n.nullifier) {
            continue;
        }
        match expected_mint {
            None => expected_mint = Some(n.mint),
            Some(m) if m != n.mint => return Vec::new(),
            _ => {}
        }
        match expected_pool {
            None => expected_pool = Some(n.pool_id),
            Some(p) if p != n.pool_id => return Vec::new(),
            _ => {}
        }
        if seen.insert((n.pool_id, n.bundle_index, n.slot_in_bundle)) {
            out.push(n.clone());
        }
    }
    out
}

/// O(N) two-pointer exact 2-note match on an ascending-sorted note slice.
/// Returns `[larger, smaller]` whose amounts sum to `target` exactly, or `None` if none exists.
fn find_exact_note_pair(sorted_asc: &[OwnedNote], target: u64) -> Option<Vec<OwnedNote>> {
    if sorted_asc.len() < 2 {
        return None;
    }
    let target128 = target as u128;
    let mut l = 0usize;
    let mut r = sorted_asc.len() - 1;
    while l < r {
        let sum = (sorted_asc[l].amount as u128) + (sorted_asc[r].amount as u128);
        if sum == target128 {
            return Some(vec![sorted_asc[r].clone(), sorted_asc[l].clone()]);
        }
        if sum < target128 {
            l += 1;
        } else {
            r -= 1;
        }
    }
    None
}

pub fn select_input_notes_excluding(
    same_mint_notes: &[OwnedNote],
    required_amount: u64,
    strategy: NoteSelectionStrategy,
    preferred_note: Option<&OwnedNote>,
    stable_bundle_index: Option<u64>,
    exclude_nullifiers: &[[u8; 32]],
) -> Option<Vec<OwnedNote>> {
    let normalized = normalize_same_mint_notes_excluding(same_mint_notes, exclude_nullifiers);
    if normalized.is_empty() {
        return None;
    }
    let mut asc = normalized.clone();
    asc.sort_by(cmp_note_asc);
    let mut desc = normalized;
    desc.sort_by(cmp_note_desc);
    let settled_asc: Vec<OwnedNote> = asc
        .iter()
        .filter(|n| is_note_epoch_settled(n, stable_bundle_index))
        .cloned()
        .collect();
    let settled_desc: Vec<OwnedNote> = desc
        .iter()
        .filter(|n| is_note_epoch_settled(n, stable_bundle_index))
        .cloned()
        .collect();
    let preferred = preferred_note
        .and_then(|p| asc.iter().find(|n| same_owned_note(n, p)))
        .cloned();
    if preferred_note.is_some() && preferred.is_none() {
        return None;
    }

    if asc.len() == 1 {
        let only = asc[0].clone();
        return if required_amount == 0 || only.amount >= required_amount {
            Some(vec![only])
        } else {
            None
        };
    }

    let req128 = required_amount as u128;
    let pair_covers =
        |a: &OwnedNote, b: &OwnedNote| (a.amount as u128) + (b.amount as u128) >= req128;

    match strategy {
        NoteSelectionStrategy::Economy => {
            if let Some(ref pref) = preferred {
                if required_amount == 0 || pref.amount >= required_amount {
                    return Some(vec![pref.clone()]);
                }
                let deficit = required_amount.saturating_sub(pref.amount);
                if let Some(p) = settled_asc
                    .iter()
                    .find(|n| !same_owned_note(n, pref) && n.amount >= deficit)
                    .or_else(|| {
                        asc.iter()
                            .find(|n| !same_owned_note(n, pref) && n.amount >= deficit)
                    })
                {
                    return Some(vec![pref.clone(), p.clone()]);
                }
                return None;
            }
            if required_amount == 0 {
                return Some(vec![settled_desc.first().unwrap_or(&desc[0]).clone()]);
            }
            // 1. Exact single-note zero-change match (1 nullifier, 1 output, zero change)
            if let Some(n) = settled_asc.iter().find(|n| n.amount == required_amount) {
                return Some(vec![n.clone()]);
            }
            if let Some(n) = asc.iter().find(|n| n.amount == required_amount) {
                return Some(vec![n.clone()]);
            }
            // 2. Exact 2-note zero-change match (2 nullifiers, 1 output, zero change; parity with TS SDK)
            if let Some(pair) = find_exact_note_pair(&settled_asc, required_amount) {
                return Some(pair);
            }
            if let Some(pair) = find_exact_note_pair(&asc, required_amount) {
                return Some(pair);
            }
            // 3. Smallest single covering note (1 nullifier, 2 outputs)
            if let Some(n) = settled_asc.iter().find(|n| n.amount >= required_amount) {
                return Some(vec![n.clone()]);
            }
            if let Some(n) = asc.iter().find(|n| n.amount >= required_amount) {
                return Some(vec![n.clone()]);
            }
            // 4. 2-note covering pair: largest primary + smallest partner covering the deficit
            if settled_desc.len() >= 2 && pair_covers(&settled_desc[0], &settled_desc[1]) {
                let primary = &settled_desc[0];
                let deficit = required_amount.saturating_sub(primary.amount);
                let partner = settled_asc
                    .iter()
                    .find(|n| !same_owned_note(n, primary) && n.amount >= deficit)
                    .unwrap_or(&settled_desc[1]);
                return Some(vec![primary.clone(), partner.clone()]);
            }
            if pair_covers(&desc[0], &desc[1]) {
                let primary = &desc[0];
                let deficit = required_amount.saturating_sub(primary.amount);
                let partner = asc
                    .iter()
                    .find(|n| !same_owned_note(n, primary) && n.amount >= deficit)
                    .unwrap_or(&desc[1]);
                return Some(vec![primary.clone(), partner.clone()]);
            }
            None
        }
        NoteSelectionStrategy::LargestFirst => {
            let has_preferred = preferred.is_some();
            let primary = preferred
                .or_else(|| settled_desc.first().cloned())
                .unwrap_or_else(|| desc[0].clone());
            if required_amount == 0 || primary.amount >= required_amount {
                return Some(vec![primary]);
            }
            let deficit = required_amount.saturating_sub(primary.amount);
            if let Some(p) = settled_desc
                .iter()
                .find(|n| !same_owned_note(n, &primary) && n.amount >= deficit)
                .or_else(|| {
                    desc.iter()
                        .find(|n| !same_owned_note(n, &primary) && n.amount >= deficit)
                })
            {
                return Some(vec![primary, p.clone()]);
            }
            if has_preferred {
                return None;
            }
            if pair_covers(&desc[0], &desc[1]) {
                return Some(vec![desc[0].clone(), desc[1].clone()]);
            }
            None
        }
        NoteSelectionStrategy::PrivacyConsolidate => {
            let has_preferred = preferred.is_some();
            let primary = preferred.unwrap_or_else(|| {
                if required_amount > 0 {
                    settled_asc
                        .iter()
                        .find(|n| n.amount >= required_amount)
                        .or_else(|| asc.iter().find(|n| n.amount >= required_amount))
                        .or_else(|| settled_desc.first())
                        .unwrap_or(&desc[0])
                        .clone()
                } else {
                    settled_desc.first().unwrap_or(&desc[0]).clone()
                }
            });
            let primary_settled = is_note_epoch_settled(&primary, stable_bundle_index);
            let others_asc: Vec<OwnedNote> = asc
                .iter()
                .filter(|n| !same_owned_note(n, &primary))
                .cloned()
                .collect();
            let settled_others_asc: Vec<OwnedNote> = settled_asc
                .iter()
                .filter(|n| !same_owned_note(n, &primary))
                .cloned()
                .collect();

            if required_amount == 0 || primary.amount >= required_amount {
                let can_pair = |partner: &OwnedNote| {
                    primary
                        .amount
                        .checked_add(partner.amount)
                        .and_then(|s| s.checked_sub(required_amount))
                        .is_some()
                };
                if let Some(partner) = settled_others_asc.first().filter(|p| can_pair(p)) {
                    return Some(vec![primary, partner.clone()]);
                }
                if !primary_settled {
                    if let Some(partner) = others_asc.first().filter(|p| can_pair(p)) {
                        return Some(vec![primary, partner.clone()]);
                    }
                }
                return Some(vec![primary]);
            }

            let deficit = required_amount.saturating_sub(primary.amount);
            if let Some(p) = settled_others_asc
                .iter()
                .find(|n| n.amount >= deficit)
                .or_else(|| others_asc.iter().find(|n| n.amount >= deficit))
            {
                return Some(vec![primary, p.clone()]);
            }
            if has_preferred {
                return None;
            }
            if settled_desc.len() >= 2 && pair_covers(&settled_desc[0], &settled_desc[1]) {
                return Some(vec![settled_desc[0].clone(), settled_desc[1].clone()]);
            }
            if pair_covers(&desc[0], &desc[1]) {
                return Some(vec![desc[0].clone(), desc[1].clone()]);
            }
            None
        }
    }
}

pub fn select_input_notes(
    same_mint_notes: &[OwnedNote],
    required_amount: u64,
    strategy: NoteSelectionStrategy,
    preferred_note: Option<&OwnedNote>,
    stable_bundle_index: Option<u64>,
) -> Option<Vec<OwnedNote>> {
    select_input_notes_excluding(
        same_mint_notes,
        required_amount,
        strategy,
        preferred_note,
        stable_bundle_index,
        &[],
    )
}

pub fn plan_consolidation_pairs_excluding(
    same_mint_notes: &[OwnedNote],
    max_pairs: usize,
    stable_bundle_index: Option<u64>,
    exclude_nullifiers: &[[u8; 32]],
) -> Vec<(OwnedNote, OwnedNote)> {
    let cap = max_pairs.clamp(1, 2);
    let mut sorted = normalize_same_mint_notes_excluding(same_mint_notes, exclude_nullifiers);
    sorted.sort_by(|a, b| {
        let sa = u8::from(!is_note_epoch_settled(a, stable_bundle_index));
        let sb = u8::from(!is_note_epoch_settled(b, stable_bundle_index));
        sa.cmp(&sb).then_with(|| cmp_note_asc(a, b))
    });
    let mut pairs = Vec::new();
    let mut i = 0;
    while i + 1 < sorted.len() && pairs.len() < cap {
        if sorted[i].amount.checked_add(sorted[i + 1].amount).is_some() {
            pairs.push((sorted[i].clone(), sorted[i + 1].clone()));
            i += 2;
        } else {
            i += 1;
        }
    }
    pairs
}

pub fn plan_consolidation_pairs(
    same_mint_notes: &[OwnedNote],
    max_pairs: usize,
    stable_bundle_index: Option<u64>,
) -> Vec<(OwnedNote, OwnedNote)> {
    plan_consolidation_pairs_excluding(same_mint_notes, max_pairs, stable_bundle_index, &[])
}

fn max_attainable_net_u128(
    normalized: &[OwnedNote],
    preferred: Option<&OwnedNote>,
    fee128: u128,
) -> u128 {
    if let Some(pref) = preferred {
        let mut others_desc: Vec<&OwnedNote> = normalized
            .iter()
            .filter(|n| !same_owned_note(n, pref))
            .collect();
        others_desc.sort_by(|a, b| cmp_note_desc(a, b));
        let mut best = pref.amount as u128;
        let mut acc_others: u128 = 0;
        for (idx, n) in others_desc.iter().enumerate() {
            acc_others += n.amount as u128;
            let k = idx + 1;
            if k == 1 {
                best = best.max((pref.amount as u128) + acc_others);
            } else {
                let fees = ((k - 1) as u128).saturating_mul(fee128);
                if acc_others > fees && (n.amount as u128) > fee128 {
                    let merged_other = (acc_others - fees).min(u64::MAX as u128);
                    best = best.max((pref.amount as u128) + merged_other);
                } else {
                    break;
                }
            }
        }
        return best;
    }

    let mut desc: Vec<&OwnedNote> = normalized.iter().collect();
    desc.sort_by(|a, b| cmp_note_desc(a, b));
    let mut best: u128 = 0;
    let mut acc: u128 = 0;
    for (idx, n) in desc.iter().enumerate() {
        acc += n.amount as u128;
        let k = idx + 1;
        if k <= 2 {
            best = best.max(acc);
        } else {
            let fees = ((k - 2) as u128).saturating_mul(fee128);
            if acc > fees && (n.amount as u128) > fee128 {
                let net = (acc - fees).min((u64::MAX as u128) * 2);
                best = best.max(net);
            } else {
                break;
            }
        }
    }
    best
}

#[allow(clippy::too_many_arguments)]
pub fn plan_multi_note_spend_with_fee_excluding(
    same_mint_notes: &[OwnedNote],
    required_amount: u64,
    strategy: NoteSelectionStrategy,
    preferred_note: Option<&OwnedNote>,
    stable_bundle_index: Option<u64>,
    max_batch_pairs: usize,
    consolidation_fee_per_tx: u64,
    exclude_nullifiers: &[[u8; 32]],
) -> SpendPlan {
    let normalized = normalize_same_mint_notes_excluding(same_mint_notes, exclude_nullifiers);
    let total_available_u128: u128 = normalized.iter().map(|n| n.amount as u128).sum();
    let total_available = total_available_u128.min(u64::MAX as u128) as u64;
    let fee128 = consolidation_fee_per_tx as u128;
    let req128 = required_amount as u128;

    let preferred = preferred_note
        .and_then(|p| normalized.iter().find(|n| same_owned_note(n, p)))
        .cloned();
    if preferred_note.is_some() && preferred.is_none() {
        return SpendPlan::InsufficientBalance {
            total_available,
            deficit: required_amount,
        };
    }

    let max_attainable = max_attainable_net_u128(&normalized, preferred.as_ref(), fee128);
    let exact_deficit = req128.saturating_sub(max_attainable).min(u64::MAX as u128) as u64;

    if normalized.is_empty() || req128 > total_available_u128 {
        return SpendPlan::InsufficientBalance {
            total_available,
            deficit: exact_deficit,
        };
    }

    if let Some(inputs) = select_input_notes(
        &normalized,
        required_amount,
        strategy,
        preferred_note,
        stable_bundle_index,
    ) {
        let total_input_u128: u128 = inputs.iter().map(|n| n.amount as u128).sum();
        let total_input = total_input_u128.min(u64::MAX as u128) as u64;
        let change_amount = total_input_u128
            .saturating_sub(required_amount as u128)
            .min(u64::MAX as u128) as u64;
        return SpendPlan::Ready {
            omit_nf1_recommended: strategy == NoteSelectionStrategy::Economy && inputs.len() == 1,
            change_amount,
            total_input,
            inputs,
        };
    }

    let max_allowed = if consolidation_fee_per_tx > 0 { 1 } else { 2 };
    let cap = max_batch_pairs.clamp(1, max_allowed);

    if let Some(pref) = preferred {
        let mut others_desc: Vec<OwnedNote> = normalized
            .into_iter()
            .filter(|n| !same_owned_note(n, &pref))
            .collect();
        others_desc.sort_by(cmp_note_desc);
        let max_single_tx_amount = ((pref.amount as u128)
            + (others_desc.first().map(|n| n.amount as u128).unwrap_or(0)))
        .min(u64::MAX as u128) as u64;
        if others_desc.len() < 2 {
            return SpendPlan::InsufficientBalance {
                total_available,
                deficit: exact_deficit,
            };
        }

        let mut needed_others_count = 0usize;
        let mut acc_others: u128 = 0;
        for n in &others_desc {
            acc_others += n.amount as u128;
            needed_others_count += 1;
            let est_merges = needed_others_count.saturating_sub(1) as u128;
            if needed_others_count >= 2
                && (pref.amount as u128) + acc_others
                    >= req128.saturating_add(est_merges.saturating_mul(fee128))
            {
                break;
            }
        }
        let est_merges = needed_others_count.saturating_sub(1) as u128;
        let total_needed = req128.saturating_add(est_merges.saturating_mul(fee128));
        if needed_others_count < 2 || (pref.amount as u128) + acc_others < total_needed {
            return SpendPlan::InsufficientBalance {
                total_available,
                deficit: exact_deficit,
            };
        }

        let merge_pool = &others_desc[..needed_others_count];
        let mut merge_pairs = Vec::new();
        let mut idx = merge_pool.len();
        while idx >= 2 && merge_pairs.len() < cap {
            let a = &merge_pool[idx - 2];
            let b = &merge_pool[idx - 1];
            let merged = (a.amount as u128) + (b.amount as u128);
            if merged > fee128 && merged - fee128 <= u64::MAX as u128 {
                merge_pairs.push((a.clone(), b.clone()));
                idx -= 2;
            } else {
                idx -= 1;
            }
        }
        if merge_pairs.is_empty() {
            return SpendPlan::InsufficientBalance {
                total_available,
                deficit: exact_deficit,
            };
        }

        let mut sim_others: Vec<u128> = merge_pool.iter().map(|n| n.amount as u128).collect();
        let mut rounds_needed = 0usize;
        let max_sim_rounds = merge_pool.len();
        while sim_others.len() > 1 && rounds_needed < max_sim_rounds {
            sim_others.sort_unstable_by(|a, b| b.cmp(a));
            if (pref.amount as u128) + sim_others[0] >= req128 {
                break;
            }
            rounds_needed += 1;
            let pairs_this_round = cap.min(sim_others.len() / 2);
            let start = sim_others.len() - pairs_this_round * 2;
            let mut next = Vec::with_capacity(start + pairs_this_round);
            next.extend_from_slice(&sim_others[..start]);
            let mut j = start;
            while j + 1 < sim_others.len() {
                let pair_total = sim_others[j] + sim_others[j + 1];
                if pair_total <= fee128 {
                    return SpendPlan::InsufficientBalance {
                        total_available,
                        deficit: exact_deficit,
                    };
                }
                let sum = pair_total - fee128;
                if sum > u64::MAX as u128 {
                    return SpendPlan::InsufficientBalance {
                        total_available,
                        deficit: exact_deficit,
                    };
                }
                next.push(sum);
                j += 2;
            }
            sim_others = next;
        }
        sim_others.sort_unstable_by(|a, b| b.cmp(a));
        if sim_others.is_empty()
            || (pref.amount as u128) + sim_others[0] < req128
            || rounds_needed == 0
        {
            return SpendPlan::InsufficientBalance {
                total_available,
                deficit: exact_deficit,
            };
        }
        return SpendPlan::NeedsConsolidation {
            merge_pairs,
            rounds_needed,
            max_single_tx_amount,
            total_available,
        };
    }

    let mut desc = normalized;
    desc.sort_by(cmp_note_desc);
    let max_single_tx_amount = ((desc.first().map(|n| n.amount as u128).unwrap_or(0))
        + (desc.get(1).map(|n| n.amount as u128).unwrap_or(0)))
    .min(u64::MAX as u128) as u64;

    let mut needed_count = 0usize;
    let mut acc: u128 = 0;
    for n in &desc {
        acc += n.amount as u128;
        needed_count += 1;
        let est_merges = needed_count.saturating_sub(2) as u128;
        if needed_count >= 3 && acc >= req128.saturating_add(est_merges.saturating_mul(fee128)) {
            break;
        }
    }
    let est_merges = needed_count.saturating_sub(2) as u128;
    let total_needed = req128.saturating_add(est_merges.saturating_mul(fee128));
    if needed_count < 3 || acc < total_needed {
        return SpendPlan::InsufficientBalance {
            total_available,
            deficit: exact_deficit,
        };
    }

    let merge_pool = &desc[..needed_count];
    let mut merge_pairs = Vec::new();
    let mut idx = merge_pool.len();
    while idx >= 2 && merge_pairs.len() < cap {
        let a = &merge_pool[idx - 2];
        let b = &merge_pool[idx - 1];
        let merged = (a.amount as u128) + (b.amount as u128);
        if merged > fee128 && merged - fee128 <= u64::MAX as u128 {
            merge_pairs.push((a.clone(), b.clone()));
            idx -= 2;
        } else {
            idx -= 1;
        }
    }
    if merge_pairs.is_empty() {
        return SpendPlan::InsufficientBalance {
            total_available,
            deficit: exact_deficit,
        };
    }

    let mut sim: Vec<u128> = merge_pool.iter().map(|n| n.amount as u128).collect();
    let mut rounds_needed = 0usize;
    let max_sim_rounds = merge_pool.len();
    while sim.len() > 2 && rounds_needed < max_sim_rounds {
        sim.sort_unstable_by(|a, b| b.cmp(a));
        if sim[0] + sim[1] >= req128 {
            break;
        }
        rounds_needed += 1;
        let pairs_this_round = cap.min(sim.len() / 2);
        let start = sim.len() - pairs_this_round * 2;
        let mut next = Vec::with_capacity(start + pairs_this_round);
        next.extend_from_slice(&sim[..start]);
        let mut j = start;
        while j + 1 < sim.len() {
            let pair_total = sim[j] + sim[j + 1];
            if pair_total <= fee128 {
                return SpendPlan::InsufficientBalance {
                    total_available,
                    deficit: exact_deficit,
                };
            }
            let sum = pair_total - fee128;
            if sum > u64::MAX as u128 {
                return SpendPlan::InsufficientBalance {
                    total_available,
                    deficit: exact_deficit,
                };
            }
            next.push(sum);
            j += 2;
        }
        sim = next;
    }
    sim.sort_unstable_by(|a, b| b.cmp(a));
    if sim.len() < 2 || sim[0] + sim[1] < req128 || rounds_needed == 0 {
        return SpendPlan::InsufficientBalance {
            total_available,
            deficit: exact_deficit,
        };
    }
    SpendPlan::NeedsConsolidation {
        merge_pairs,
        rounds_needed,
        max_single_tx_amount,
        total_available,
    }
}

pub fn plan_multi_note_spend(
    same_mint_notes: &[OwnedNote],
    required_amount: u64,
    strategy: NoteSelectionStrategy,
    preferred_note: Option<&OwnedNote>,
    stable_bundle_index: Option<u64>,
    max_batch_pairs: usize,
) -> SpendPlan {
    plan_multi_note_spend_with_fee_excluding(
        same_mint_notes,
        required_amount,
        strategy,
        preferred_note,
        stable_bundle_index,
        max_batch_pairs,
        0,
        &[],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use audren_circuits::merkle::RedundantForest;

    #[test]
    fn compact_store_subroots_and_frozen_intra_siblings_match_redundant_forest_over_700_bundles() {
        let mut forest = RedundantForest::new();
        let mut store = CompactWalletStore::new(0, 0);

        for i in 0..700u64 {
            let leaf = Fr::from(50_000 + i);
            forest.append(leaf).unwrap();
            store.frontier_bundles.push(fr_to_be_bytes(&leaf));
        }
        assert_eq!(forest.subroots.len(), 2);
        store.finalized_subroots = forest.subroots.iter().map(fr_to_be_bytes).collect();

        // Add synthetic owned notes at bundle 0, 255, 256, 511, 699
        for &bi in &[0u64, 255, 256, 511, 699] {
            store.notes.push(OwnedNote {
                pool_id: 0,
                bundle_index: bi,
                slot_in_bundle: 0,
                bundle_kind: BUNDLE_KIND_DEPOSIT,
                memo_index: bi,
                mint: audren_core::WSOL_MINT,
                amount: 1_000,
                tweak: fr_to_be_bytes(&Fr::from(1u64)),
                blinding: fr_to_be_bytes(&Fr::from(2u64)),
                stealth_owner: fr_to_be_bytes(&Fr::from(3u64)),
                commitment: fr_to_be_bytes(&Fr::from(4u64)),
                bundle_leaf: fr_to_be_bytes(&forest.bundles[bi as usize]),
                nullifier: fr_to_be_bytes(&Fr::from(1000 + bi)),
                sib_a: [0u8; 32],
                sib_b: [0u8; 32],
                sib_c: [0u8; 32],
                producer_nf0: [0u8; 32],
                exec_other_out_amount: 0,
                exec_other_rfd_amount: 0,
                payment_id: [0u8; MEMO_PAYMENT_ID_LEN],
                is_dynamic: false,
                is_refund: false,
                spent: false,
                spent_nf_index: None,
                authenticated: true,
                frozen_intra_siblings: None,
            });
        }

        store.freeze_complete_frontier_chunks().unwrap();
        // Notes in [0..512) must be frozen; note 699 is in unsealed chunk [512..700)
        assert!(store.notes[0].frozen_intra_siblings.is_some());
        assert!(store.notes[1].frozen_intra_siblings.is_some());
        assert!(store.notes[2].frozen_intra_siblings.is_some());
        assert!(store.notes[3].frozen_intra_siblings.is_some());
        assert!(store.notes[4].frozen_intra_siblings.is_none());

        // Prune sealed chunks [0..512) completely -> frontier retains ONLY 188 bundles!
        store.prune_frontier(512);
        assert_eq!(store.frontier_bundle_start, 512);
        assert_eq!(store.frontier_bundles.len(), 188);

        let mut peaks_be = [[0u8; 32]; TOTAL_PEAKS];
        for (dst, src) in peaks_be.iter_mut().zip(&forest.peaks) {
            *dst = fr_to_be_bytes(src);
        }
        let snap = RootSnapshotChoice {
            ring_kind: ROOT_RING_SLOT,
            ring_idx: 0,
            slot: 100,
            a_global: audren_core::BLS12_381_G1_IDENTITY_COMPRESSED,
            sha256_root: [0u8; 32],
            bundle_count: 700,
            digits: forest.digits,
            peaks: peaks_be,
        };

        // EVERY note (both frozen-and-pruned AND frontier) reconstructs the EXACT forest path!
        for note in &store.notes {
            let p_store = store.build_witness_for_note(note, &snap).unwrap();
            let p_ref = forest.witness(note.bundle_index as usize).unwrap();
            assert_eq!(p_store, p_ref);
            assert_eq!(
                p_store.compute_peak(note.bundle_leaf_fr().unwrap()),
                forest.peaks[p_store.peak_index()]
            );
        }

        // Also test small-peak (height 7 < 8) reconstruction AFTER frontier_bundles has been pruned:
        // At stable=320 bundles (128+128+64), notes in [0..256) sit under height-7 peaks while live=384
        // already sealed & pruned chunk 0.
        let mut f320 = RedundantForest::new();
        for i in 0..320u64 {
            f320.append(Fr::from(50_000 + i)).unwrap();
        }
        assert_eq!(f320.digits[7], 2);
        let mut peaks320 = [[0u8; 32]; TOTAL_PEAKS];
        for (dst, src) in peaks320.iter_mut().zip(&f320.peaks) {
            *dst = fr_to_be_bytes(src);
        }
        let snap320 = RootSnapshotChoice {
            ring_kind: ROOT_RING_EPOCH,
            ring_idx: 0,
            slot: 50,
            a_global: audren_core::BLS12_381_G1_IDENTITY_COMPRESSED,
            sha256_root: [0u8; 32],
            bundle_count: 320,
            digits: f320.digits,
            peaks: peaks320,
        };
        for note in &store.notes[..2] {
            let p_store = store.build_witness_for_note(note, &snap320).unwrap();
            let p_ref = f320.witness(note.bundle_index as usize).unwrap();
            assert_eq!(p_store.peak_height, 7);
            assert_eq!(p_store, p_ref);
        }
    }

    #[test]
    fn preferred_note_pinning_and_fee_feasibility() {
        let mk = |idx: u64, amount: u64| OwnedNote {
            pool_id: 0,
            bundle_index: idx,
            slot_in_bundle: 0,
            bundle_kind: BUNDLE_KIND_DEPOSIT,
            memo_index: idx,
            mint: [7u8; 32],
            amount,
            tweak: [1u8; 32],
            blinding: [2u8; 32],
            stealth_owner: [3u8; 32],
            commitment: [4u8; 32],
            bundle_leaf: [5u8; 32],
            nullifier: [(idx as u8) + 1; 32],
            sib_a: [0u8; 32],
            sib_b: [0u8; 32],
            sib_c: [0u8; 32],
            producer_nf0: [0u8; 32],
            exec_other_out_amount: 0,
            exec_other_rfd_amount: 0,
            payment_id: [0u8; 14],
            is_dynamic: false,
            is_refund: false,
            spent: false,
            spent_nf_index: None,
            authenticated: true,
            frozen_intra_siblings: None,
        };
        let pin = mk(0, 1);
        let a = mk(1, 500);
        let b = mk(2, 500);
        // Excluded/missing preferred note must NEVER be silently substituted
        assert!(select_input_notes_excluding(
            &[a.clone(), b.clone()],
            400,
            NoteSelectionStrategy::PrivacyConsolidate,
            Some(&pin),
            None,
            &[],
        )
        .is_none());
        assert!(select_input_notes_excluding(
            &[pin.clone(), a.clone()],
            400,
            NoteSelectionStrategy::PrivacyConsolidate,
            Some(&pin),
            None,
            &[pin.nullifier],
        )
        .is_none());
        // With pinned 1 + [500, 500], target 1000: fee=2 leaves 999 (unaffordable), fee=1 leaves 1000 (affordable)
        match plan_multi_note_spend_with_fee_excluding(
            &[pin.clone(), a.clone(), b.clone()],
            1000,
            NoteSelectionStrategy::PrivacyConsolidate,
            Some(&pin),
            None,
            2,
            2,
            &[],
        ) {
            SpendPlan::InsufficientBalance { deficit, .. } => assert_eq!(deficit, 1),
            other => panic!("expected InsufficientBalance, got {other:?}"),
        }
        match plan_multi_note_spend_with_fee_excluding(
            &[pin.clone(), a, b],
            1000,
            NoteSelectionStrategy::PrivacyConsolidate,
            Some(&pin),
            None,
            2,
            1,
            &[],
        ) {
            SpendPlan::NeedsConsolidation {
                merge_pairs,
                rounds_needed,
                ..
            } => {
                assert_eq!(merge_pairs.len(), 1);
                assert_eq!(rounds_needed, 1);
            }
            other => panic!("expected NeedsConsolidation, got {other:?}"),
        }
    }

    #[test]
    fn out_of_order_nullifier_rewind_and_canonical_v2_json_roundtrip() {
        use crate::keys::{encrypt_self_note_memo_with_payment_id, AudrenKeys};
        use audren_core::layout::MemoMeta;
        use rand::{rngs::StdRng, SeedableRng};

        let keys = AudrenKeys::from_seed(&[0x33u8; 32]).unwrap();
        let fvk = keys.full_viewing_key();
        let mint = [0x44u8; 32];
        let amount = 5_000_000u64;
        let asset_id = derive_asset_id(&mint);
        let mut rng = StdRng::from_seed([0x55u8; 32]);
        let memo_res =
            encrypt_self_note_memo_with_payment_id(&fvk, amount, &mint, &[0u8; 14], &mut rng)
                .unwrap();
        let stealth_fr = fr_from_be_bytes_strict(&memo_res.stealth_owner).unwrap();
        let blinding_fr = fr_from_be_bytes_strict(&memo_res.blinding).unwrap();
        let nk_fr = fr_from_be_bytes_strict(&keys.nk).unwrap();
        let user_pre = compute_deposit_user_pre(stealth_fr, blinding_fr);
        let bundle_leaf_fr = compute_deposit_bundle(user_pre, asset_id, amount, 0);
        let bundle_leaf = fr_to_be_bytes(&bundle_leaf_fr);
        let nf = fr_to_be_bytes(&compute_real_nullifier(nk_fr, bundle_leaf_fr, 0));

        // Build BundlePage #0 (count = 1)
        let mut bn_page = vec![0u8; BUNDLE_PAGE_LEN];
        bn_page[PG_OFF_MAGIC..PG_OFF_MAGIC + 8].copy_from_slice(&BUNDLE_MAGIC);
        bn_page[PG_OFF_VERSION] = PROTOCOL_VERSION;
        bn_page[PG_OFF_POOL_ID..PG_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
        bn_page[PG_OFF_PAGE_SEQ..PG_OFF_PAGE_SEQ + 8].copy_from_slice(&0u64.to_le_bytes());
        bn_page[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        bn_page[BN_OFF_BUNDLES..BN_OFF_BUNDLES + 32].copy_from_slice(&bundle_leaf);

        // Build MemoPage #0 (count = 1)
        let mut mm_page = vec![0u8; MEMO_PAGE_LEN];
        mm_page[PG_OFF_MAGIC..PG_OFF_MAGIC + 8].copy_from_slice(&MEMO_MAGIC);
        mm_page[PG_OFF_VERSION] = PROTOCOL_VERSION;
        mm_page[PG_OFF_POOL_ID..PG_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
        mm_page[PG_OFF_PAGE_SEQ..PG_OFF_PAGE_SEQ + 8].copy_from_slice(&0u64.to_le_bytes());
        mm_page[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        mm_page[MM_OFF_VIEW_TAGS..MM_OFF_VIEW_TAGS + 2]
            .copy_from_slice(&memo_res.memo_entry[0..2]);
        mm_page[MM_OFF_EPHEMERAL_PKS..MM_OFF_EPHEMERAL_PKS + 32]
            .copy_from_slice(&memo_res.memo_entry[2..34]);
        mm_page[MM_OFF_CIPHERTEXTS..MM_OFF_CIPHERTEXTS + MEMO_CT_LEN]
            .copy_from_slice(&memo_res.memo_entry[34..34 + MEMO_CT_LEN]);
        let meta = MemoMeta {
            bundle_index: 0,
            slot_in_bundle: 0,
            bundle_kind: BUNDLE_KIND_DEPOSIT,
            flags: 0,
            reserved: 0,
            sibling_index: MEMO_INDEX_NONE,
            kem_index: MEMO_INDEX_NONE,
        };
        let meta_bytes = meta.encode();
        mm_page[MM_OFF_METAS..MM_OFF_METAS + MEMO_META_LEN].copy_from_slice(&meta_bytes);

        // Build NullifierPage #0 containing the note's 16-byte nullifier prefix
        let mut nf_page = vec![0u8; NF_PAGE_LEN];
        nf_page[PG_OFF_MAGIC..PG_OFF_MAGIC + 8].copy_from_slice(&NF_PAGE_MAGIC);
        nf_page[PG_OFF_VERSION] = PROTOCOL_VERSION;
        nf_page[PG_OFF_POOL_ID..PG_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
        nf_page[PG_OFF_PAGE_SEQ..PG_OFF_PAGE_SEQ + 8].copy_from_slice(&0u64.to_le_bytes());
        nf_page[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        nf_page[NF_OFF_PREFIXES..NF_OFF_PREFIXES + NF_PREFIX_LEN]
            .copy_from_slice(&nf[..NF_PREFIX_LEN]);

        let mut store = CompactWalletStore::new(0, 0);
        // 1. Out-of-order: ingest NullifierPage BEFORE MemoPage
        let marked_early = store
            .ingest_nullifier_pages(&[(0, nf_page.as_slice())], None)
            .unwrap();
        assert_eq!(marked_early, 0);
        assert_eq!(store.next_nf_index, 1);
        assert_eq!(store.verified_nf_horizon, 0);

        // 2. Now ingest BundlePage + MemoPage: store must rewind next_nf_index back to verified_nf_horizon (0)
        store.ingest_bundle_pages(&[(0, bn_page.as_slice())]).unwrap();
        let discovered = store
            .ingest_memo_pages(
                &fvk,
                &[(0, mm_page.as_slice())],
                &[(0, bn_page.as_slice())],
                &[],
                &[],
                None,
            )
            .unwrap();
        assert_eq!(discovered, 1);
        assert_eq!(store.notes.len(), 1);
        assert!(!store.notes[0].spent);
        assert_eq!(
            store.next_nf_index, 0,
            "newly discovered note must rewind unverified next_nf_index to verified_nf_horizon"
        );

        // 3. Re-ingesting NullifierPage after rewind catches the spent note
        let marked_after = store
            .ingest_nullifier_pages(&[(0, nf_page.as_slice())], None)
            .unwrap();
        assert_eq!(marked_after, 1);
        assert!(store.notes[0].spent);
        assert_eq!(store.next_nf_index, 1);

        // 4. Canonical cross-SDK v2 JSON round-trip (version=2, camelCase, hex, decimal strings)
        let json_bytes = store.to_json_bytes().unwrap();
        let json_val: serde_json::Value = serde_json::from_slice(&json_bytes).unwrap();
        assert_eq!(json_val["version"], 2);
        assert_eq!(json_val["poolId"], 0);
        assert_eq!(json_val["nextMemoIndex"], "1");
        assert_eq!(json_val["nextNfIndex"], "1");
        assert_eq!(json_val["verifiedNfHorizon"], "0");
        assert!(json_val["notes"][0]["nullifier"].is_string());
        assert_eq!(json_val["notes"][0]["amount"], amount.to_string());
        let restored = CompactWalletStore::from_json_bytes(&json_bytes).unwrap();
        assert_eq!(restored.notes.len(), 1);
        assert!(restored.notes[0].spent);
        assert_eq!(restored.notes[0].nullifier, nf);
        assert_eq!(restored.next_nf_index, 1);

        // 5. Public Serde matches canonical v2 wire format and rejects bad/missing versions (L05)
        let serde_bytes = serde_json::to_vec(&store).unwrap();
        assert_eq!(serde_bytes, json_bytes);
        let serde_restored: CompactWalletStore = serde_json::from_slice(&serde_bytes).unwrap();
        assert_eq!(serde_restored.notes.len(), 1);
        assert_eq!(serde_restored.notes[0].nullifier, nf);

        for bad_ver in [0u64, 1u64, 3u64] {
            let mut bad = json_val.clone();
            bad["version"] = serde_json::json!(bad_ver);
            let bad_bytes = serde_json::to_vec(&bad).unwrap();
            assert!(
                matches!(
                    CompactWalletStore::from_json_bytes(&bad_bytes),
                    Err(ClientError::InvalidEncoding(msg)) if msg.contains("unsupported CompactWalletStore version")
                ),
                "must propagate specific unsupported version error for version={bad_ver}"
            );
            assert!(
                serde_json::from_slice::<CompactWalletStore>(&bad_bytes).is_err(),
                "serde must reject version={bad_ver}"
            );
        }
        {
            let mut missing_ver = json_val.clone();
            missing_ver.as_object_mut().unwrap().remove("version");
            let missing_bytes = serde_json::to_vec(&missing_ver).unwrap();
            assert!(CompactWalletStore::from_json_bytes(&missing_bytes).is_err());
            assert!(serde_json::from_slice::<CompactWalletStore>(&missing_bytes).is_err());
        }
        // Reject partial/non-canonical JSON (missing required fields, numeric u64s, snake_case) matching TS (L8)
        assert!(CompactWalletStore::from_json_bytes(br#"{"version":2,"poolId":0,"birthdaySlot":0}"#).is_err());
        assert!(CompactWalletStore::from_json_bytes(br#"{"version":2,"poolId":0,"birthdaySlot":"0"}"#).is_err());

        // 6. Reject non-canonical producerNf0 with specific InvalidFieldElement error (L07 + Claude L7)
        {
            let mut bad_nf0 = json_val.clone();
            bad_nf0["notes"][0]["producerNf0"] = serde_json::json!("ff".repeat(32));
            let bad_bytes = serde_json::to_vec(&bad_nf0).unwrap();
            assert!(
                matches!(
                    CompactWalletStore::from_json_bytes(&bad_bytes),
                    Err(ClientError::InvalidFieldElement)
                ),
                "must propagate InvalidFieldElement for non-canonical producerNf0"
            );
        }
    }

    #[test]
    fn authenticate_notes_reconciles_over_advanced_nf_cursor_to_snapshot_head() {
        use crate::keys::{encrypt_self_note_memo_with_payment_id, AudrenKeys};
        use crate::prover::AudrenProver;
        use ark_ff::Zero;
        use audren_circuits::solana_export::compute_a_global_compressed;
        use audren_core::layout::{
            GlobalRootHistory, MemoMeta, ROOTS_MAGIC, ROOT_HISTORY_LEN, RT_OFF_EPOCH_COUNT,
            RT_OFF_EPOCH_CURSOR, RT_OFF_EPOCH_INTERVAL, RT_OFF_EPOCH_RING, RT_OFF_LATEST_SLOT,
            RT_OFF_POOL_ID, RT_OFF_SLOT_COUNT, RT_OFF_SLOT_CURSOR, RT_OFF_SLOT_RING,
            RT_OFF_STABLE_EPOCH_ID, RT_OFF_STABLE_SLOT, RT_OFF_VERSION, RT_OFF_VK_ID, TREE_MAGIC,
            TREE_STATE_LEN, TR_OFF_DIGITS, TR_OFF_LIVE_PEAKS, TR_OFF_NEXT_BUNDLE, TR_OFF_NEXT_MEMO,
            TR_OFF_NF_COUNT, TR_OFF_POOL_ID, TR_OFF_STABLE_DIGITS, TR_OFF_STABLE_PEAKS,
            TR_OFF_SUBROOT_COUNT, TR_OFF_VERSION,
        };
        use audren_core::TOTAL_PEAKS;
        use rand::{rngs::StdRng, SeedableRng};

        let prover = AudrenProver::from_canonical_pk();
        let vk = &prover.vk;
        let keys = AudrenKeys::from_seed(&[0x42u8; 32]).unwrap();
        let fvk = keys.full_viewing_key();
        let mint = [0x44u8; 32];
        let amount = 5_000_000u64;
        let asset_id = derive_asset_id(&mint);
        let mut rng = StdRng::from_seed([0x55u8; 32]);
        let memo_res =
            encrypt_self_note_memo_with_payment_id(&fvk, amount, &mint, &[0u8; 14], &mut rng)
                .unwrap();
        let stealth_fr = fr_from_be_bytes_strict(&memo_res.stealth_owner).unwrap();
        let blinding_fr = fr_from_be_bytes_strict(&memo_res.blinding).unwrap();
        let user_pre = compute_deposit_user_pre(stealth_fr, blinding_fr);
        let bundle_leaf_fr = compute_deposit_bundle(user_pre, asset_id, amount, 0);
        let bundle_leaf = fr_to_be_bytes(&bundle_leaf_fr);

        let mut bn_page = vec![0u8; BUNDLE_PAGE_LEN];
        bn_page[PG_OFF_MAGIC..PG_OFF_MAGIC + 8].copy_from_slice(&BUNDLE_MAGIC);
        bn_page[PG_OFF_VERSION] = PROTOCOL_VERSION;
        bn_page[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        bn_page[BN_OFF_BUNDLES..BN_OFF_BUNDLES + 32].copy_from_slice(&bundle_leaf);

        let mut mm_page = vec![0u8; MEMO_PAGE_LEN];
        mm_page[PG_OFF_MAGIC..PG_OFF_MAGIC + 8].copy_from_slice(&MEMO_MAGIC);
        mm_page[PG_OFF_VERSION] = PROTOCOL_VERSION;
        mm_page[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        mm_page[MM_OFF_VIEW_TAGS..MM_OFF_VIEW_TAGS + 2].copy_from_slice(&memo_res.memo_entry[0..2]);
        mm_page[MM_OFF_EPHEMERAL_PKS..MM_OFF_EPHEMERAL_PKS + 32]
            .copy_from_slice(&memo_res.memo_entry[2..34]);
        mm_page[MM_OFF_CIPHERTEXTS..MM_OFF_CIPHERTEXTS + MEMO_CT_LEN]
            .copy_from_slice(&memo_res.memo_entry[34..34 + MEMO_CT_LEN]);
        let meta = MemoMeta {
            bundle_index: 0,
            slot_in_bundle: 0,
            bundle_kind: BUNDLE_KIND_DEPOSIT,
            flags: 0,
            reserved: 0,
            sibling_index: MEMO_INDEX_NONE,
            kem_index: MEMO_INDEX_NONE,
        };
        mm_page[MM_OFF_METAS..MM_OFF_METAS + MEMO_META_LEN].copy_from_slice(&meta.encode());

        let mut store = CompactWalletStore::new(0, 0);
        store.ingest_bundle_pages(&[(0, bn_page.as_slice())]).unwrap();
        store
            .ingest_memo_pages(&fvk, &[(0, mm_page.as_slice())], &[(0, bn_page.as_slice())], &[], &[], None)
            .unwrap();

        // Simulate store having ingested 2 nullifiers (slot 0 unrelated, slot 1 spending our note)
        // while the supplied TreeState snapshot only has nf_count = 1 (Codex M03):
        let mut nf_page = vec![0u8; NF_PAGE_LEN];
        nf_page[PG_OFF_MAGIC..PG_OFF_MAGIC + 8].copy_from_slice(&NF_PAGE_MAGIC);
        nf_page[PG_OFF_VERSION] = PROTOCOL_VERSION;
        nf_page[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&2u16.to_le_bytes());
        nf_page[NF_OFF_PREFIXES..NF_OFF_PREFIXES + NF_PREFIX_LEN].fill(0xAA);
        let note_nf = store.notes[0].nullifier;
        nf_page[NF_OFF_PREFIXES + NF_PREFIX_LEN..NF_OFF_PREFIXES + 2 * NF_PREFIX_LEN]
            .copy_from_slice(&note_nf[0..NF_PREFIX_LEN]);
        assert_eq!(store.ingest_nullifier_pages(&[(0, nf_page.as_slice())], None).unwrap(), 1);
        assert!(store.notes[0].spent);
        assert_eq!(store.notes[0].spent_nf_index, Some(1));
        assert_eq!(store.next_nf_index, 2);
        store.verified_nf_horizon = 0;

        let mut peaks = [Fr::zero(); TOTAL_PEAKS];
        peaks[0] = bundle_leaf_fr;
        let a_global_bytes = compute_a_global_compressed(vk, &peaks);

        let mut tree_raw = vec![0u8; TREE_STATE_LEN];
        tree_raw[0..8].copy_from_slice(&TREE_MAGIC);
        tree_raw[TR_OFF_VERSION] = PROTOCOL_VERSION;
        tree_raw[TR_OFF_POOL_ID..TR_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
        tree_raw[TR_OFF_NEXT_BUNDLE..TR_OFF_NEXT_BUNDLE + 8].copy_from_slice(&1u64.to_le_bytes());
        tree_raw[TR_OFF_NEXT_MEMO..TR_OFF_NEXT_MEMO + 8].copy_from_slice(&1u64.to_le_bytes());
        tree_raw[TR_OFF_NF_COUNT..TR_OFF_NF_COUNT + 8].copy_from_slice(&1u64.to_le_bytes());
        tree_raw[TR_OFF_SUBROOT_COUNT..TR_OFF_SUBROOT_COUNT + 8]
            .copy_from_slice(&0u64.to_le_bytes());
        tree_raw[TR_OFF_STABLE_BUNDLE_INDEX..TR_OFF_STABLE_BUNDLE_INDEX + 8]
            .copy_from_slice(&1u64.to_le_bytes());
        tree_raw[TR_OFF_DIGITS] = 1;
        tree_raw[TR_OFF_STABLE_DIGITS] = 1;
        tree_raw[TR_OFF_LIVE_PEAKS..TR_OFF_LIVE_PEAKS + 32].copy_from_slice(&bundle_leaf);
        tree_raw[TR_OFF_STABLE_PEAKS..TR_OFF_STABLE_PEAKS + 32].copy_from_slice(&bundle_leaf);

        let mut roots_raw = vec![0u8; ROOT_HISTORY_LEN];
        roots_raw[0..8].copy_from_slice(&ROOTS_MAGIC);
        roots_raw[RT_OFF_VERSION] = PROTOCOL_VERSION;
        roots_raw[RT_OFF_VK_ID] = 0;
        roots_raw[RT_OFF_POOL_ID..RT_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
        roots_raw[RT_OFF_SLOT_CURSOR..RT_OFF_SLOT_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
        roots_raw[RT_OFF_EPOCH_CURSOR..RT_OFF_EPOCH_CURSOR + 2]
            .copy_from_slice(&0u16.to_le_bytes());
        roots_raw[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        roots_raw[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        roots_raw[RT_OFF_LATEST_SLOT..RT_OFF_LATEST_SLOT + 8]
            .copy_from_slice(&100u64.to_le_bytes());
        roots_raw[RT_OFF_STABLE_EPOCH_ID..RT_OFF_STABLE_EPOCH_ID + 8]
            .copy_from_slice(&1u64.to_le_bytes());
        roots_raw[RT_OFF_STABLE_SLOT..RT_OFF_STABLE_SLOT + 8]
            .copy_from_slice(&64u64.to_le_bytes());
        roots_raw[RT_OFF_EPOCH_INTERVAL..RT_OFF_EPOCH_INTERVAL + 8]
            .copy_from_slice(&32u64.to_le_bytes());
        roots_raw[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 48].copy_from_slice(&a_global_bytes);
        roots_raw[RT_OFF_SLOT_RING + 48..RT_OFF_SLOT_RING + 56]
            .copy_from_slice(&100u64.to_le_bytes());
        roots_raw[RT_OFF_EPOCH_RING..RT_OFF_EPOCH_RING + 48].copy_from_slice(&a_global_bytes);
        roots_raw[RT_OFF_EPOCH_RING + 80..RT_OFF_EPOCH_RING + 88]
            .copy_from_slice(&64u64.to_le_bytes());
        let roots = GlobalRootHistory::decode(&roots_raw).unwrap();

        let promoted = store
            .authenticate_notes_with_fvk(&fvk, &tree_raw, &roots, vk)
            .unwrap();
        assert_eq!(promoted, 1);
        assert_eq!(
            store.next_nf_index, 1,
            "must reconcile over-advanced next_nf_index back to snapshot nf_count"
        );
        assert_eq!(
            store.verified_nf_horizon, 1,
            "verified_nf_horizon must never exceed snapshot nf_count"
        );
        assert!(
            !store.notes[0].spent && store.notes[0].spent_nf_index.is_none(),
            "Codex M03: rewinding snapshot below spent_nf_index must reverse the future spend mark"
        );
    }

    #[test]
    fn memo_discovery_rewind_reconciles_spent_nf_index_and_roundtrips_json() {
        use crate::keys::{encrypt_self_note_memo_with_payment_id, AudrenKeys, SelectiveDisclosureProof};
        use crate::prover::AudrenProver;
        use ark_ff::Zero;
        use audren_circuits::solana_export::compute_a_global_compressed;
        use audren_core::layout::{
            GlobalRootHistory, MemoMeta, ROOTS_MAGIC, ROOT_HISTORY_LEN, RT_OFF_EPOCH_COUNT,
            RT_OFF_EPOCH_CURSOR, RT_OFF_EPOCH_INTERVAL, RT_OFF_EPOCH_RING, RT_OFF_LATEST_SLOT,
            RT_OFF_POOL_ID, RT_OFF_SLOT_COUNT, RT_OFF_SLOT_CURSOR, RT_OFF_SLOT_RING,
            RT_OFF_STABLE_EPOCH_ID, RT_OFF_STABLE_SLOT, RT_OFF_VERSION, RT_OFF_VK_ID, TREE_MAGIC,
            TREE_STATE_LEN, TR_OFF_DIGITS, TR_OFF_LIVE_PEAKS, TR_OFF_NEXT_BUNDLE, TR_OFF_NEXT_MEMO,
            TR_OFF_NF_COUNT, TR_OFF_POOL_ID, TR_OFF_STABLE_DIGITS, TR_OFF_STABLE_PEAKS,
            TR_OFF_SUBROOT_COUNT, TR_OFF_VERSION,
        };
        use audren_core::TOTAL_PEAKS;
        use rand::{rngs::StdRng, SeedableRng};

        let prover = AudrenProver::from_canonical_pk();
        let vk = &prover.vk;
        let keys = AudrenKeys::from_seed(&[0x73u8; 32]).unwrap();
        let fvk = keys.full_viewing_key();
        let mint = [0x44u8; 32];
        let asset_id = derive_asset_id(&mint);
        let amount = 250_000u64;
        let mut rng = StdRng::from_seed([0x77u8; 32]);

        let mut bn_page = vec![0u8; BUNDLE_PAGE_LEN];
        bn_page[PG_OFF_MAGIC..PG_OFF_MAGIC + 8].copy_from_slice(&BUNDLE_MAGIC);
        bn_page[PG_OFF_VERSION] = PROTOCOL_VERSION;
        bn_page[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&2u16.to_le_bytes());

        let mut mm_page1 = vec![0u8; MEMO_PAGE_LEN];
        mm_page1[PG_OFF_MAGIC..PG_OFF_MAGIC + 8].copy_from_slice(&MEMO_MAGIC);
        mm_page1[PG_OFF_VERSION] = PROTOCOL_VERSION;
        mm_page1[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());

        let mut mm_page2 = vec![0u8; MEMO_PAGE_LEN];
        mm_page2[PG_OFF_MAGIC..PG_OFF_MAGIC + 8].copy_from_slice(&MEMO_MAGIC);
        mm_page2[PG_OFF_VERSION] = PROTOCOL_VERSION;
        mm_page2[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&2u16.to_le_bytes());

        let mut leaves = Vec::new();
        for idx in 0u32..2 {
            let memo_res =
                encrypt_self_note_memo_with_payment_id(&fvk, amount, &mint, &[0u8; 14], &mut rng)
                    .unwrap();
            let st = fr_from_be_bytes_strict(&memo_res.stealth_owner).unwrap();
            let bl = fr_from_be_bytes_strict(&memo_res.blinding).unwrap();
            let up = compute_deposit_user_pre(st, bl);
            let leaf_fr = compute_deposit_bundle(up, asset_id, amount, idx as u64);
            let leaf = fr_to_be_bytes(&leaf_fr);
            leaves.push(leaf_fr);
            let i = idx as usize;
            bn_page[BN_OFF_BUNDLES + i * 32..BN_OFF_BUNDLES + (i + 1) * 32].copy_from_slice(&leaf);

            let meta = MemoMeta {
                bundle_index: idx,
                slot_in_bundle: 0,
                bundle_kind: BUNDLE_KIND_DEPOSIT,
                flags: 0,
                reserved: 0,
                sibling_index: audren_core::layout::MEMO_INDEX_NONE,
                kem_index: audren_core::layout::MEMO_INDEX_NONE,
            };
            let target_pages: Vec<&mut Vec<u8>> = if idx == 0 {
                vec![&mut mm_page1, &mut mm_page2]
            } else {
                vec![&mut mm_page2]
            };
            for page in target_pages {
                page[MM_OFF_VIEW_TAGS + i * 2..MM_OFF_VIEW_TAGS + (i + 1) * 2]
                    .copy_from_slice(&memo_res.memo_entry[0..2]);
                page[MM_OFF_EPHEMERAL_PKS + i * 32..MM_OFF_EPHEMERAL_PKS + (i + 1) * 32]
                    .copy_from_slice(&memo_res.memo_entry[2..34]);
                page[MM_OFF_CIPHERTEXTS + i * MEMO_CT_LEN
                    ..MM_OFF_CIPHERTEXTS + (i + 1) * MEMO_CT_LEN]
                    .copy_from_slice(&memo_res.memo_entry[34..34 + MEMO_CT_LEN]);
                page[MM_OFF_METAS + i * MEMO_META_LEN..MM_OFF_METAS + (i + 1) * MEMO_META_LEN]
                    .copy_from_slice(&meta.encode());
            }
        }

        let mut store = CompactWalletStore::new(0, 0);
        store.ingest_bundle_pages(&[(0, bn_page.as_slice())]).unwrap();
        assert_eq!(
            store
                .ingest_memo_pages(&fvk, &[(0, mm_page1.as_slice())], &[(0, bn_page.as_slice())], &[], &[], None)
                .unwrap(),
            1
        );

        let mut nf_page = vec![0u8; NF_PAGE_LEN];
        nf_page[PG_OFF_MAGIC..PG_OFF_MAGIC + 8].copy_from_slice(&NF_PAGE_MAGIC);
        nf_page[PG_OFF_VERSION] = PROTOCOL_VERSION;
        nf_page[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        nf_page[NF_OFF_PREFIXES..NF_OFF_PREFIXES + NF_PREFIX_LEN]
            .copy_from_slice(&store.notes[0].nullifier[0..NF_PREFIX_LEN]);
        assert_eq!(store.ingest_nullifier_pages(&[(0, nf_page.as_slice())], None).unwrap(), 1);
        assert!(store.notes[0].spent);
        assert_eq!(store.notes[0].spent_nf_index, Some(0));
        assert_eq!(store.next_nf_index, 1);
        assert_eq!(store.verified_nf_horizon, 0);

        // Discovering deposit 1 rewinds `next_nf_index` back to `verified_nf_horizon = 0`.
        assert_eq!(
            store
                .ingest_memo_pages(&fvk, &[(0, mm_page2.as_slice())], &[(0, bn_page.as_slice())], &[], &[], None)
                .unwrap(),
            1
        );
        assert_eq!(store.next_nf_index, 0);
        assert!(!store.notes[0].spent && store.notes[0].spent_nf_index.is_none());

        // Snapshot MUST round-trip cleanly through canonical JSON without failing the restore invariant.
        let bytes = store.to_json_bytes().unwrap();
        let mut restored = CompactWalletStore::from_json_bytes(&bytes).unwrap();
        assert_eq!(restored.notes.len(), 2);
        assert_eq!(restored.next_nf_index, 0);

        // Authenticating against a zero-nullifier snapshot MUST yield full 500,000 unspent balance.
        let mut peaks = [Fr::zero(); TOTAL_PEAKS];
        peaks[2] = poseidon2_hash3(leaves[0], leaves[1], domain_fr(&audren_core::DOMAIN_NODE));
        let a_global_bytes = compute_a_global_compressed(vk, &peaks);
        let peak_bytes = fr_to_be_bytes(&peaks[2]);

        let mut tree_raw = vec![0u8; TREE_STATE_LEN];
        tree_raw[0..8].copy_from_slice(&TREE_MAGIC);
        tree_raw[TR_OFF_VERSION] = PROTOCOL_VERSION;
        tree_raw[TR_OFF_POOL_ID..TR_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
        tree_raw[TR_OFF_NEXT_BUNDLE..TR_OFF_NEXT_BUNDLE + 8].copy_from_slice(&2u64.to_le_bytes());
        tree_raw[TR_OFF_NEXT_MEMO..TR_OFF_NEXT_MEMO + 8].copy_from_slice(&2u64.to_le_bytes());
        tree_raw[TR_OFF_NF_COUNT..TR_OFF_NF_COUNT + 8].copy_from_slice(&0u64.to_le_bytes());
        tree_raw[TR_OFF_SUBROOT_COUNT..TR_OFF_SUBROOT_COUNT + 8].copy_from_slice(&0u64.to_le_bytes());
        tree_raw[TR_OFF_STABLE_BUNDLE_INDEX..TR_OFF_STABLE_BUNDLE_INDEX + 8]
            .copy_from_slice(&2u64.to_le_bytes());
        tree_raw[TR_OFF_DIGITS + 1] = 1;
        tree_raw[TR_OFF_STABLE_DIGITS + 1] = 1;
        tree_raw[TR_OFF_LIVE_PEAKS + 2 * 32..TR_OFF_LIVE_PEAKS + 3 * 32].copy_from_slice(&peak_bytes);
        tree_raw[TR_OFF_STABLE_PEAKS + 2 * 32..TR_OFF_STABLE_PEAKS + 3 * 32].copy_from_slice(&peak_bytes);

        let mut roots_raw = vec![0u8; ROOT_HISTORY_LEN];
        roots_raw[0..8].copy_from_slice(&ROOTS_MAGIC);
        roots_raw[RT_OFF_VERSION] = PROTOCOL_VERSION;
        roots_raw[RT_OFF_VK_ID] = 0;
        roots_raw[RT_OFF_POOL_ID..RT_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
        roots_raw[RT_OFF_SLOT_CURSOR..RT_OFF_SLOT_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
        roots_raw[RT_OFF_EPOCH_CURSOR..RT_OFF_EPOCH_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
        roots_raw[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        roots_raw[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        roots_raw[RT_OFF_LATEST_SLOT..RT_OFF_LATEST_SLOT + 8].copy_from_slice(&100u64.to_le_bytes());
        roots_raw[RT_OFF_STABLE_EPOCH_ID..RT_OFF_STABLE_EPOCH_ID + 8].copy_from_slice(&1u64.to_le_bytes());
        roots_raw[RT_OFF_STABLE_SLOT..RT_OFF_STABLE_SLOT + 8].copy_from_slice(&64u64.to_le_bytes());
        roots_raw[RT_OFF_EPOCH_INTERVAL..RT_OFF_EPOCH_INTERVAL + 8].copy_from_slice(&32u64.to_le_bytes());
        roots_raw[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 48].copy_from_slice(&a_global_bytes);
        roots_raw[RT_OFF_SLOT_RING + 48..RT_OFF_SLOT_RING + 56].copy_from_slice(&100u64.to_le_bytes());
        roots_raw[RT_OFF_EPOCH_RING..RT_OFF_EPOCH_RING + 48].copy_from_slice(&a_global_bytes);
        roots_raw[RT_OFF_EPOCH_RING + 80..RT_OFF_EPOCH_RING + 88].copy_from_slice(&64u64.to_le_bytes());
        let roots = GlobalRootHistory::decode(&roots_raw).unwrap();

        assert_eq!(restored.authenticate_notes_with_fvk(&fvk, &tree_raw, &roots, vk).unwrap(), 2);
        let unspent_total: u64 = restored.unspent_notes(None).iter().map(|n| n.amount).sum();
        assert_eq!(unspent_total, 500_000, "zero-nullifier snapshot must expose full 500,000 unspent units");

        // Codex R4 M6: canonical portable Mode 1 receipt JSON round-trip matching TypeScript & Web Vault
        let receipt = SelectiveDisclosureProof {
            recipient_spend_pk: fvk.spend_pk,
            mint: restored.notes[0].mint,
            amount: restored.notes[0].amount,
            tweak: restored.notes[0].tweak,
            effective_blinding: restored.notes[0].blinding,
            stealth_owner: restored.notes[0].stealth_owner,
            commitment: restored.notes[0].commitment,
            bundle_index: restored.notes[0].bundle_index,
            slot_in_bundle: restored.notes[0].slot_in_bundle,
        };
        let receipt_json = receipt.to_canonical_json(0).unwrap();
        assert!(receipt_json.contains("\"protocolVersion\": 2"));
        assert!(receipt_json.contains("\"commitmentHex\""));
        let (parsed_pool_id, parsed_receipt) =
            SelectiveDisclosureProof::from_canonical_json(&receipt_json).unwrap();
        assert_eq!(parsed_pool_id, 0);
        assert_eq!(parsed_receipt, receipt);

        // Codex R5 L02 / Claude R5 L4: 0x-prefixed hex scalars MUST be rejected in canonical Mode 1 JSON.
        let prefixed = receipt_json.replace("\"tweakHex\": \"", "\"tweakHex\": \"0x");
        assert!(
            SelectiveDisclosureProof::from_canonical_json(&prefixed).is_err(),
            "canonical Mode 1 parser must reject 0x-prefixed tweakHex"
        );
    }

    #[test]
    fn rewound_observed_spend_stays_unspendable_until_replay_and_planner_deficit_is_exact() {
        use crate::keys::{encrypt_self_note_memo_with_payment_id, AudrenKeys};
        use crate::prover::AudrenProver;
        use ark_ff::Zero;
        use audren_circuits::solana_export::compute_a_global_compressed;
        use audren_core::layout::{
            GlobalRootHistory, MemoMeta, ROOTS_MAGIC, ROOT_HISTORY_LEN, RT_OFF_EPOCH_COUNT,
            RT_OFF_EPOCH_INTERVAL, RT_OFF_EPOCH_RING, RT_OFF_LATEST_SLOT, RT_OFF_SLOT_COUNT,
            RT_OFF_SLOT_RING, RT_OFF_STABLE_EPOCH_ID, RT_OFF_STABLE_SLOT, RT_OFF_VERSION,
            TREE_MAGIC, TREE_STATE_LEN, TR_OFF_DIGITS, TR_OFF_LIVE_PEAKS, TR_OFF_NEXT_BUNDLE,
            TR_OFF_NEXT_MEMO, TR_OFF_NF_COUNT, TR_OFF_STABLE_DIGITS, TR_OFF_STABLE_PEAKS,
            TR_OFF_VERSION,
        };
        use audren_core::TOTAL_PEAKS;
        use rand::{rngs::StdRng, SeedableRng};

        // 1. Codex R5 M01: Spent note whose spend is cleared by memo-discovery rewind MUST NOT
        //    reappear in unspent_notes() / balances() (even across JSON save/reload) until replay.
        let prover = AudrenProver::from_canonical_pk();
        let vk = &prover.vk;
        let keys = AudrenKeys::from_seed(&[0x91u8; 32]).unwrap();
        let fvk = keys.full_viewing_key();
        let mint = [0x55u8; 32];
        let asset_id = derive_asset_id(&mint);
        let mut rng = StdRng::from_seed([0x92u8; 32]);

        let mut bn_page1 = vec![0u8; BUNDLE_PAGE_LEN];
        bn_page1[PG_OFF_MAGIC..PG_OFF_MAGIC + 8].copy_from_slice(&BUNDLE_MAGIC);
        bn_page1[PG_OFF_VERSION] = PROTOCOL_VERSION;
        bn_page1[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());

        let mut bn_page2 = vec![0u8; BUNDLE_PAGE_LEN];
        bn_page2[PG_OFF_MAGIC..PG_OFF_MAGIC + 8].copy_from_slice(&BUNDLE_MAGIC);
        bn_page2[PG_OFF_VERSION] = PROTOCOL_VERSION;
        bn_page2[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&2u16.to_le_bytes());

        let mut mm_page1 = vec![0u8; MEMO_PAGE_LEN];
        mm_page1[PG_OFF_MAGIC..PG_OFF_MAGIC + 8].copy_from_slice(&MEMO_MAGIC);
        mm_page1[PG_OFF_VERSION] = PROTOCOL_VERSION;
        mm_page1[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());

        let mut mm_page2 = vec![0u8; MEMO_PAGE_LEN];
        mm_page2[PG_OFF_MAGIC..PG_OFF_MAGIC + 8].copy_from_slice(&MEMO_MAGIC);
        mm_page2[PG_OFF_VERSION] = PROTOCOL_VERSION;
        mm_page2[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&2u16.to_le_bytes());

        let mut leaves = Vec::new();
        for idx in 0..2u64 {
            let memo_res =
                encrypt_self_note_memo_with_payment_id(&fvk, 250_000, &mint, &[0u8; 14], &mut rng)
                    .unwrap();
            let leaf_fr = compute_deposit_bundle(
                compute_deposit_user_pre(
                    fr_from_be_bytes_strict(&memo_res.stealth_owner).unwrap(),
                    fr_from_be_bytes_strict(&memo_res.blinding).unwrap(),
                ),
                asset_id,
                250_000,
                idx,
            );
            let leaf = fr_to_be_bytes(&leaf_fr);
            leaves.push(leaf_fr);
            let i = idx as usize;
            bn_page2[BN_OFF_BUNDLES + i * 32..BN_OFF_BUNDLES + (i + 1) * 32].copy_from_slice(&leaf);
            if idx == 0 {
                bn_page1[BN_OFF_BUNDLES..BN_OFF_BUNDLES + 32].copy_from_slice(&leaf);
            }
            let meta = MemoMeta {
                bundle_index: idx as u32,
                sibling_index: MEMO_INDEX_NONE,
                kem_index: MEMO_INDEX_NONE,
                slot_in_bundle: 0,
                bundle_kind: BUNDLE_KIND_DEPOSIT,
                flags: 0,
                reserved: 0,
            }
            .encode();
            let target_pages: Vec<&mut Vec<u8>> = if idx == 0 {
                vec![&mut mm_page1, &mut mm_page2]
            } else {
                vec![&mut mm_page2]
            };
            for page in target_pages {
                page[MM_OFF_VIEW_TAGS + i * 2..MM_OFF_VIEW_TAGS + (i + 1) * 2]
                    .copy_from_slice(&memo_res.memo_entry[0..2]);
                page[MM_OFF_EPHEMERAL_PKS + i * 32..MM_OFF_EPHEMERAL_PKS + (i + 1) * 32]
                    .copy_from_slice(&memo_res.memo_entry[2..34]);
                page[MM_OFF_CIPHERTEXTS + i * MEMO_CT_LEN..MM_OFF_CIPHERTEXTS + (i + 1) * MEMO_CT_LEN]
                    .copy_from_slice(&memo_res.memo_entry[34..34 + MEMO_CT_LEN]);
                page[MM_OFF_METAS + i * MEMO_META_LEN..MM_OFF_METAS + (i + 1) * MEMO_META_LEN]
                    .copy_from_slice(&meta);
            }
        }

        let mut store = CompactWalletStore::new(0, 0);
        store.ingest_bundle_pages(&[(0, bn_page1.as_slice())]).unwrap();
        assert_eq!(
            store
                .ingest_memo_pages(&fvk, &[(0, mm_page1.as_slice())], &[(0, bn_page1.as_slice())], &[], &[], Some(1))
                .unwrap(),
            1
        );

        let mut nf_page1 = vec![0u8; NF_PAGE_LEN];
        nf_page1[PG_OFF_MAGIC..PG_OFF_MAGIC + 8].copy_from_slice(&NF_PAGE_MAGIC);
        nf_page1[PG_OFF_VERSION] = PROTOCOL_VERSION;
        nf_page1[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        nf_page1[NF_OFF_PREFIXES..NF_OFF_PREFIXES + NF_PREFIX_LEN].fill(0xAA);
        store.ingest_nullifier_pages(&[(0, nf_page1.as_slice())], Some(1)).unwrap();

        let mut peaks1 = [Fr::zero(); TOTAL_PEAKS];
        peaks1[0] = leaves[0];
        let a_global1 = compute_a_global_compressed(vk, &peaks1);
        let mut tree1 = vec![0u8; TREE_STATE_LEN];
        tree1[0..8].copy_from_slice(&TREE_MAGIC);
        tree1[TR_OFF_VERSION] = PROTOCOL_VERSION;
        tree1[TR_OFF_NEXT_BUNDLE..TR_OFF_NEXT_BUNDLE + 8].copy_from_slice(&1u64.to_le_bytes());
        tree1[TR_OFF_NEXT_MEMO..TR_OFF_NEXT_MEMO + 8].copy_from_slice(&1u64.to_le_bytes());
        tree1[TR_OFF_NF_COUNT..TR_OFF_NF_COUNT + 8].copy_from_slice(&1u64.to_le_bytes());
        tree1[TR_OFF_STABLE_BUNDLE_INDEX..TR_OFF_STABLE_BUNDLE_INDEX + 8]
            .copy_from_slice(&1u64.to_le_bytes());
        tree1[TR_OFF_DIGITS] = 1;
        tree1[TR_OFF_STABLE_DIGITS] = 1;
        tree1[TR_OFF_LIVE_PEAKS..TR_OFF_LIVE_PEAKS + 32].copy_from_slice(&fr_to_be_bytes(&leaves[0]));
        tree1[TR_OFF_STABLE_PEAKS..TR_OFF_STABLE_PEAKS + 32].copy_from_slice(&fr_to_be_bytes(&leaves[0]));

        let mut roots1_raw = vec![0u8; ROOT_HISTORY_LEN];
        roots1_raw[0..8].copy_from_slice(&ROOTS_MAGIC);
        roots1_raw[RT_OFF_VERSION] = PROTOCOL_VERSION;
        roots1_raw[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        roots1_raw[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        roots1_raw[RT_OFF_LATEST_SLOT..RT_OFF_LATEST_SLOT + 8].copy_from_slice(&100u64.to_le_bytes());
        roots1_raw[RT_OFF_STABLE_EPOCH_ID..RT_OFF_STABLE_EPOCH_ID + 8].copy_from_slice(&1u64.to_le_bytes());
        roots1_raw[RT_OFF_STABLE_SLOT..RT_OFF_STABLE_SLOT + 8].copy_from_slice(&64u64.to_le_bytes());
        roots1_raw[RT_OFF_EPOCH_INTERVAL..RT_OFF_EPOCH_INTERVAL + 8].copy_from_slice(&32u64.to_le_bytes());
        roots1_raw[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 48].copy_from_slice(&a_global1);
        roots1_raw[RT_OFF_SLOT_RING + 48..RT_OFF_SLOT_RING + 56].copy_from_slice(&100u64.to_le_bytes());
        roots1_raw[RT_OFF_EPOCH_RING..RT_OFF_EPOCH_RING + 48].copy_from_slice(&a_global1);
        roots1_raw[RT_OFF_EPOCH_RING + 80..RT_OFF_EPOCH_RING + 88].copy_from_slice(&64u64.to_le_bytes());
        let roots1 = GlobalRootHistory::decode(&roots1_raw).unwrap();
        assert_eq!(store.authenticate_notes_with_fvk(&fvk, &tree1, &roots1, vk).unwrap(), 1);
        assert_eq!(store.verified_nf_horizon, 1);
        assert_eq!(store.unspent_notes(None).len(), 1);

        // Ingest note 0 spend at index 1
        let mut nf_page2 = nf_page1.clone();
        nf_page2[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&2u16.to_le_bytes());
        let note0_nf = store.notes[0].nullifier;
        nf_page2[NF_OFF_PREFIXES + NF_PREFIX_LEN..NF_OFF_PREFIXES + 2 * NF_PREFIX_LEN]
            .copy_from_slice(&note0_nf[0..NF_PREFIX_LEN]);
        assert_eq!(store.ingest_nullifier_pages(&[(0, nf_page2.as_slice())], None).unwrap(), 1);
        assert_eq!(store.unspent_notes(None).len(), 0);

        // Codex R6 M1: Stale snapshot with nf_count < verified_nf_horizon must be rejected and
        // never un-spend a previously verified spent note.
        let mut stale_store = store.clone();
        let mut tree1_spent = tree1.clone();
        tree1_spent[TR_OFF_NF_COUNT..TR_OFF_NF_COUNT + 8].copy_from_slice(&2u64.to_le_bytes());
        assert_eq!(stale_store.authenticate_notes_with_fvk(&fvk, &tree1_spent, &roots1, vk).unwrap(), 0);
        assert_eq!(stale_store.verified_nf_horizon, 2);
        assert!(stale_store.unspent_notes(None).is_empty());
        assert!(
            stale_store.authenticate_notes_with_fvk(&fvk, &tree1, &roots1, vk).is_err(),
            "authenticate_notes_with_fvk must reject stale snapshot below verified_nf_horizon"
        );
        assert_eq!(stale_store.verified_nf_horizon, 2);
        assert!(stale_store.unspent_notes(None).is_empty());

        // Ingest second owned memo before replaying nullifiers -> note 0 MUST stay unspendable!
        store.ingest_bundle_pages(&[(0, bn_page2.as_slice())]).unwrap();
        assert_eq!(
            store
                .ingest_memo_pages(&fvk, &[(0, mm_page2.as_slice())], &[(0, bn_page2.as_slice())], &[], &[], None)
                .unwrap(),
            1
        );
        assert_eq!(store.next_nf_index, 1);
        assert!(!store.notes[0].authenticated, "rewound spent note must be de-authenticated");
        assert!(store.unspent_notes(None).is_empty(), "spent note must not reappear in spendable balance");
        assert!(store.balances().is_empty());

        let reloaded = CompactWalletStore::from_json_bytes(&store.to_json_bytes().unwrap()).unwrap();
        assert!(reloaded.unspent_notes(None).is_empty(), "spent note must remain unspendable across JSON reload");

        // 2. Codex R5 M09: Planner deficit reflects highest attainable net spendable after merge fees.
        let mk = |bi: u64, amount: u64| OwnedNote {
            pool_id: 0,
            bundle_index: bi,
            slot_in_bundle: 0,
            bundle_kind: BUNDLE_KIND_DEPOSIT,
            memo_index: bi,
            mint,
            amount,
            tweak: [1u8; 32],
            blinding: [2u8; 32],
            stealth_owner: [3u8; 32],
            commitment: [4u8; 32],
            bundle_leaf: [5u8; 32],
            nullifier: [bi as u8 + 10; 32],
            sib_a: [0u8; 32],
            sib_b: [0u8; 32],
            sib_c: [0u8; 32],
            producer_nf0: [0u8; 32],
            exec_other_out_amount: 0,
            exec_other_rfd_amount: 0,
            payment_id: [0u8; 14],
            is_dynamic: false,
            is_refund: false,
            spent: false,
            spent_nf_index: None,
            authenticated: true,
            frozen_intra_siblings: None,
        };
        let notes = [mk(0, 8), mk(1, 8), mk(2, 1), mk(3, 1), mk(4, 1)];
        assert!(matches!(
            plan_multi_note_spend_with_fee_excluding(&notes, 16, NoteSelectionStrategy::Economy, None, None, 2, 2, &[]),
            SpendPlan::Ready { .. }
        ));
        match plan_multi_note_spend_with_fee_excluding(&notes, 17, NoteSelectionStrategy::Economy, None, None, 2, 2, &[]) {
            SpendPlan::InsufficientBalance { total_available, deficit } => {
                assert_eq!(total_available, 19);
                assert_eq!(deficit, 1);
            }
            other => panic!("expected InsufficientBalance(deficit=1), got {other:?}"),
        }
        match plan_multi_note_spend_with_fee_excluding(&notes, 20, NoteSelectionStrategy::Economy, None, None, 2, 2, &[]) {
            SpendPlan::InsufficientBalance { total_available, deficit } => {
                assert_eq!(total_available, 19);
                assert_eq!(deficit, 4);
            }
            other => panic!("expected InsufficientBalance(deficit=4), got {other:?}"),
        }

        // 3. Codex R34 #7: Native economy coin selection matches TS SDK exact 2-note & smallest-partner parity.
        let r34_notes = [mk(1, 8), mk(2, 7), mk(3, 2)];
        let sel_exact_pair = select_input_notes(&r34_notes, 10, NoteSelectionStrategy::Economy, None, None)
            .expect("exact 2-note economy match");
        assert_eq!(
            sel_exact_pair.iter().map(|n| n.amount).collect::<Vec<_>>(),
            vec![8, 2],
            "economy must pick exact zero-change pair [8, 2] over [8, 7]"
        );
        // Exact single note beats exact pair; settled pair beats unsettled pair.
        let r34_settled = [mk(1, 8), mk(2, 2), mk(50, 6), mk(51, 4)];
        let sel_settled_pair = select_input_notes(&r34_settled, 10, NoteSelectionStrategy::Economy, None, Some(10))
            .expect("settled exact pair");
        assert_eq!(
            sel_settled_pair.iter().map(|n| (n.bundle_index, n.amount)).collect::<Vec<_>>(),
            vec![(1, 8), (2, 2)]
        );
        // Covering pair chooses smallest partner covering deficit (not blindly desc[1]).
        let r34_cover = [mk(1, 10), mk(2, 8), mk(3, 5)];
        let sel_cover = select_input_notes(&r34_cover, 14, NoteSelectionStrategy::Economy, None, None)
            .expect("smallest-partner economy pair");
        assert_eq!(
            sel_cover.iter().map(|n| n.amount).collect::<Vec<_>>(),
            vec![10, 5],
            "economy covering pair must pick [10, 5] over [10, 8]"
        );
        // u64::MAX sum overflow safety.
        let r34_overflow = [mk(1, u64::MAX - 1), mk(2, 10), mk(3, 1)];
        let sel_max = select_input_notes(&r34_overflow, u64::MAX, NoteSelectionStrategy::Economy, None, None)
            .expect("exact pair summing to u64::MAX");
        assert_eq!(
            sel_max.iter().map(|n| n.amount).collect::<Vec<_>>(),
            vec![u64::MAX - 1, 1]
        );
    }

    #[test]
    fn subroot_merkle_cache_parity_tamper_reorg_and_constant_root_spend() {
        use crate::keys::AudrenKeys;
        use crate::prover::AudrenProver;
        use audren_core::layout::{
            ROOTS_MAGIC, ROOT_HISTORY_LEN, RT_OFF_EPOCH_COUNT, RT_OFF_EPOCH_CURSOR,
            RT_OFF_EPOCH_INTERVAL, RT_OFF_EPOCH_RING, RT_OFF_LATEST_SHA256_ROOT, RT_OFF_LATEST_SLOT,
            RT_OFF_POOL_ID, RT_OFF_SLOT_COUNT, RT_OFF_SLOT_CURSOR, RT_OFF_SLOT_RING,
            RT_OFF_STABLE_EPOCH_ID, RT_OFF_STABLE_SLOT, RT_OFF_VERSION, RT_OFF_VK_ID, TREE_MAGIC,
            TR_OFF_DIGITS, TR_OFF_NEXT_BUNDLE, TR_OFF_NEXT_MEMO, TR_OFF_NF_COUNT, TR_OFF_POOL_ID,
            TR_OFF_STABLE_BUNDLE_INDEX, TR_OFF_STABLE_DIGITS, TR_OFF_STABLE_EPOCH_ID,
            TR_OFF_SUBROOT_COUNT, TR_OFF_VERSION,
        };

        let keys = AudrenKeys::from_seed(&[0x77u8; 32]).unwrap();
        let fvk = keys.full_viewing_key();
        let prover = AudrenProver::from_canonical_pk();
        let vk = &prover.vk;
        let mint = [0x42u8; 32];
        let asset_id = derive_asset_id(&mint);
        let d_node = domain_fr(&DOMAIN_NODE);

        let fill_leaf = |seed: u64| -> [u8; 32] {
            let mut h = Sha256::new();
            h.update(b"rust-subroot-cache-test-");
            h.update(seed.to_le_bytes());
            let mut out: [u8; 32] = h.finalize().into();
            out[0] &= 0x3f;
            out
        };

        // Construct a realistic h = 12 (2^13 - 1 = 8,191 bundles, 31 subroots, 255 frontier bundles)
        // store with one owned Deposit note at bundle 0.
        let tweak_fr = Fr::from(101u64);
        let blind_fr = Fr::from(202u64);
        let stealth_fr = derive_stealth_owner(keys.spend_pk_fr().unwrap(), tweak_fr);
        let amount = 10_000_000u64;
        let leaf0_fr = compute_deposit_bundle(
            compute_deposit_user_pre(stealth_fr, blind_fr),
            asset_id,
            amount,
            0,
        );
        let leaf0_be = fr_to_be_bytes(&leaf0_fr);
        let mut chunk0_fr = Vec::with_capacity(256);
        chunk0_fr.push(leaf0_fr);
        for i in 1..256u64 {
            chunk0_fr.push(fr_from_be_bytes_strict(&fill_leaf(10_000 + i)).unwrap());
        }
        let (chunk0_root, chunk0_sibs) = compute_binary_chunk_256_root_and_siblings(&chunk0_fr, 0);
        let mut frozen_sibs = [[0u8; 32]; SUBROOT_CHUNK_LEVELS];
        for i in 0..SUBROOT_CHUNK_LEVELS {
            frozen_sibs[i] = fr_to_be_bytes(&chunk0_sibs[i]);
        }
        let cm = compute_note_commitment(stealth_fr, asset_id, amount, blind_fr);
        let nf = compute_real_nullifier(keys.nk_fr().unwrap(), leaf0_fr, 0);
        let note0 = OwnedNote {
            pool_id: 0,
            bundle_index: 0,
            slot_in_bundle: 0,
            bundle_kind: BUNDLE_KIND_DEPOSIT,
            memo_index: 0,
            mint,
            amount,
            tweak: fr_to_be_bytes(&tweak_fr),
            blinding: fr_to_be_bytes(&blind_fr),
            stealth_owner: fr_to_be_bytes(&stealth_fr),
            commitment: fr_to_be_bytes(&cm),
            bundle_leaf: leaf0_be,
            nullifier: fr_to_be_bytes(&nf),
            sib_a: [0u8; 32],
            sib_b: [0u8; 32],
            sib_c: [0u8; 32],
            producer_nf0: [0u8; 32],
            exec_other_out_amount: 0,
            exec_other_rfd_amount: 0,
            payment_id: [0u8; 14],
            is_dynamic: false,
            is_refund: false,
            spent: false,
            spent_nf_index: None,
            authenticated: false,
            frozen_intra_siblings: Some(frozen_sibs),
        };

        let reduce_naive = |items: &[[u8; 32]]| -> [u8; 32] {
            let mut layer: Vec<Fr> = items
                .iter()
                .map(|b| fr_from_be_bytes_strict(b).unwrap())
                .collect();
            while layer.len() > 1 {
                let mut next = Vec::with_capacity(layer.len() / 2);
                for pair in layer.chunks_exact(2) {
                    next.push(poseidon2_hash3(pair[0], pair[1], d_node));
                }
                layer = next;
            }
            fr_to_be_bytes(&layer[0])
        };

        let build_snapshot_accounts = |h_top: usize,
                                       subroots: &[[u8; 32]],
                                       frontier: &[[u8; 32]],
                                       nf_count: u64|
         -> (Vec<u8>, GlobalRootHistory) {
            let n_bundles: u64 = (1u64 << (h_top + 1)) - 1;
            let sub_n = (n_bundles >> 8) as usize;
            let frontier_start = n_bundles - 255;
            let mut tree = vec![0u8; TREE_STATE_LEN];
            tree[0..8].copy_from_slice(&TREE_MAGIC);
            tree[TR_OFF_VERSION] = PROTOCOL_VERSION;
            tree[TR_OFF_POOL_ID..TR_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
            tree[TR_OFF_NEXT_BUNDLE..TR_OFF_NEXT_BUNDLE + 8].copy_from_slice(&n_bundles.to_le_bytes());
            tree[TR_OFF_NEXT_MEMO..TR_OFF_NEXT_MEMO + 8].copy_from_slice(&n_bundles.to_le_bytes());
            tree[TR_OFF_NF_COUNT..TR_OFF_NF_COUNT + 8].copy_from_slice(&nf_count.to_le_bytes());
            tree[TR_OFF_SUBROOT_COUNT..TR_OFF_SUBROOT_COUNT + 8]
                .copy_from_slice(&(sub_n as u64).to_le_bytes());
            tree[TR_OFF_STABLE_EPOCH_ID..TR_OFF_STABLE_EPOCH_ID + 8]
                .copy_from_slice(&10u64.to_le_bytes());
            tree[TR_OFF_STABLE_BUNDLE_INDEX..TR_OFF_STABLE_BUNDLE_INDEX + 8]
                .copy_from_slice(&n_bundles.to_le_bytes());

            let mut peaks_fr = [Fr::from(0u64); TOTAL_PEAKS];
            let mut offset = 0usize;
            for j in (0..=h_top).rev() {
                let size = 1usize << j;
                let pk = if j >= 8 {
                    let start = offset / 256;
                    reduce_naive(&subroots[start..start + size / 256])
                } else {
                    let start = offset - (frontier_start as usize);
                    reduce_naive(&frontier[start..start + size])
                };
                tree[TR_OFF_DIGITS + j] = 1;
                tree[TR_OFF_STABLE_DIGITS + j] = 1;
                tree[TR_OFF_LIVE_PEAKS + j * 64..TR_OFF_LIVE_PEAKS + j * 64 + 32]
                    .copy_from_slice(&pk);
                tree[TR_OFF_STABLE_PEAKS + j * 64..TR_OFF_STABLE_PEAKS + j * 64 + 32]
                    .copy_from_slice(&pk);
                peaks_fr[j * 2] = fr_from_be_bytes_strict(&pk).unwrap();
                offset += size;
            }
            let ag = compute_a_global_compressed(vk, &peaks_fr);
            let mut rt = vec![0u8; ROOT_HISTORY_LEN];
            rt[0..8].copy_from_slice(&ROOTS_MAGIC);
            rt[RT_OFF_VERSION] = PROTOCOL_VERSION;
            rt[RT_OFF_VK_ID] = 0;
            rt[RT_OFF_POOL_ID..RT_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
            rt[RT_OFF_SLOT_CURSOR..RT_OFF_SLOT_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
            rt[RT_OFF_EPOCH_CURSOR..RT_OFF_EPOCH_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
            rt[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
            rt[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
            rt[RT_OFF_LATEST_SLOT..RT_OFF_LATEST_SLOT + 8].copy_from_slice(&500u64.to_le_bytes());
            rt[RT_OFF_STABLE_EPOCH_ID..RT_OFF_STABLE_EPOCH_ID + 8]
                .copy_from_slice(&10u64.to_le_bytes());
            rt[RT_OFF_STABLE_SLOT..RT_OFF_STABLE_SLOT + 8].copy_from_slice(&480u64.to_le_bytes());
            rt[RT_OFF_EPOCH_INTERVAL..RT_OFF_EPOCH_INTERVAL + 8]
                .copy_from_slice(&32u64.to_le_bytes());
            rt[RT_OFF_LATEST_SHA256_ROOT..RT_OFF_LATEST_SHA256_ROOT + 32].copy_from_slice(&[0x55u8; 32]);
            rt[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 48].copy_from_slice(&ag);
            rt[RT_OFF_SLOT_RING + 48..RT_OFF_SLOT_RING + 56].copy_from_slice(&500u64.to_le_bytes());
            rt[RT_OFF_EPOCH_RING..RT_OFF_EPOCH_RING + 48].copy_from_slice(&ag);
            rt[RT_OFF_EPOCH_RING + 48..RT_OFF_EPOCH_RING + 80].copy_from_slice(&[0x55u8; 32]);
            rt[RT_OFF_EPOCH_RING + 80..RT_OFF_EPOCH_RING + 88]
                .copy_from_slice(&480u64.to_le_bytes());
            let roots = GlobalRootHistory::decode(&rt).unwrap();
            (tree, roots)
        };

        let subroots: Vec<[u8; 32]> = (0..63u64)
            .map(|i| if i == 0 { fr_to_be_bytes(&chunk0_root) } else { fill_leaf(20_000 + i) })
            .collect();
        let frontier: Vec<[u8; 32]> = (0..255u64).map(|i| fill_leaf(30_000 + i)).collect();

        // 1. Warm h = 12 (31 subroots), verify witness, then extend incrementally to h = 13 (63 subroots).
        let (tree12, roots12) = build_snapshot_accounts(12, &subroots[..31], &frontier, 0);
        let mut store = CompactWalletStore::new(0, 0);
        store.finalized_subroots = subroots[..31].to_vec();
        store.frontier_bundle_start = (1u64 << 13) - 1 - 255;
        store.frontier_bundles = frontier.clone();
        store.next_memo_index = (1u64 << 13) - 1;
        store.notes = vec![note0.clone()];

        assert_eq!(store.authenticate_notes_with_fvk(&fvk, &tree12, &roots12, vk).unwrap(), 1);
        assert!(store.notes[0].authenticated && !store.notes[0].spent);

        // Repeat on JSON-reloaded store (simulates Swift/Kotlin UniFFI cross-call cache hit).
        let mut reloaded = CompactWalletStore::from_json_bytes(&store.to_json_bytes().unwrap()).unwrap();
        assert_eq!(reloaded.authenticate_notes_with_fvk(&fvk, &tree12, &roots12, vk).unwrap(), 0);
        let (snap12, paths12) = reloaded
            .build_witnesses_from_tree_and_roots(&[&reloaded.notes[0]], &tree12, &roots12)
            .unwrap();
        assert_eq!(paths12[0].peak_height, 12);
        assert_eq!(
            paths12[0].compute_peak(leaf0_fr),
            fr_from_be_bytes_strict(&snap12.peaks[paths12[0].peak_index()]).unwrap()
        );

        // 2. Unchanged root / changed nullifier count (Full Public Exit spending note0).
        let (tree12_spent, roots12_same) = build_snapshot_accounts(12, &subroots[..31], &frontier, 1);
        assert_eq!(
            roots12_same.try_latest_entry().unwrap().a_global,
            roots12.try_latest_entry().unwrap().a_global
        );
        let mut nf_page = vec![0u8; NF_PAGE_LEN];
        nf_page[0..8].copy_from_slice(&NF_PAGE_MAGIC);
        nf_page[8] = PROTOCOL_VERSION;
        nf_page[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        nf_page[NF_OFF_PREFIXES..NF_OFF_PREFIXES + NF_PREFIX_LEN]
            .copy_from_slice(&reloaded.notes[0].nullifier[..NF_PREFIX_LEN]);
        assert_eq!(reloaded.ingest_nullifier_pages(&[(0, nf_page.as_slice())], Some(1)).unwrap(), 1);
        assert_eq!(reloaded.authenticate_notes_with_fvk(&fvk, &tree12_spent, &roots12_same, vk).unwrap(), 0);
        assert!(reloaded.notes[0].spent);
        assert!(reloaded.unspent_notes(None).is_empty());

        // 3. Incremental extension from 31 -> 63 subroots (h = 12 -> h = 13) + prefix hit back on 31.
        let (tree13, roots13) = build_snapshot_accounts(13, &subroots, &frontier, 0);
        let mut store13 = store.clone();
        store13.finalized_subroots = subroots.clone();
        store13.frontier_bundle_start = (1u64 << 14) - 1 - 255;
        store13.next_memo_index = (1u64 << 14) - 1;
        assert_eq!(store13.authenticate_notes_with_fvk(&fvk, &tree13, &roots13, vk).unwrap(), 0);
        let (_, paths13) = store13
            .build_witnesses_from_tree_and_roots(&[&store13.notes[0]], &tree13, &roots13)
            .unwrap();
        assert_eq!(paths13[0].peak_height, 13);
        // Shorter 31-subroot store still hits prefix cleanly without invalidating 63-subroot tree.
        assert!(store.verify_forest_against_tree_and_vk(&tree12, &roots12, vk).is_ok());

        // 4. Tamper detection: in-place bit flip, middle replacement, truncation, wrong VK!
        let mut tampered_inplace = store13.clone();
        tampered_inplace.finalized_subroots[0][31] ^= 1;
        assert!(
            tampered_inplace.verify_forest_against_tree_and_vk(&tree13, &roots13, vk).is_err(),
            "in-place subroot bit flip must bypass cache and fail peak check"
        );
        let mut tampered_mid = store13.clone();
        tampered_mid.finalized_subroots[17][31] ^= 1;
        assert!(
            tampered_mid.verify_forest_against_tree_and_vk(&tree13, &roots13, vk).is_err(),
            "mid-array subroot mutation must fail peak check"
        );
        let mut truncated = store13.clone();
        truncated.finalized_subroots.truncate(16);
        assert!(
            truncated.build_witnesses_from_tree_and_roots(&[&truncated.notes[0]], &tree13, &roots13).is_err(),
            "truncated subroot cache must fail witness construction"
        );
        let mut bad_vk = vk.clone();
        bad_vk.gamma_abc_g1[1] = bad_vk.gamma_abc_g1[2];
        assert!(
            store13.verify_forest_against_tree_and_vk(&tree13, &roots13, &bad_vk).is_err(),
            "altered verifying key must miss A_global cache and reject"
        );

        // 5. Codex R35 #2: Tampered occupied stable peak outside note0's path MUST fall back to
        //    valid `live` snapshot instead of returning a stable snapshot whose A_global mismatches!
        let mut tree13_bad_stable = tree13.clone();
        // Flip a byte in stable peak at height 11 (note0 lives under peak height 13)
        tree13_bad_stable[TR_OFF_STABLE_PEAKS + (2 * 11) * 32 + 31] ^= 1;
        let (fallback_snap, fallback_paths) = store13
            .build_witnesses_from_tree_and_roots(&[&store13.notes[0]], &tree13_bad_stable, &roots13)
            .expect("must fall back cleanly to valid live snapshot");
        assert_eq!(fallback_snap.ring_kind, ROOT_RING_SLOT);
        assert_eq!(fallback_paths[0].peak_height, 13);
        // Tampering BOTH stable AND live peaks must fail closed!
        let mut tree13_both_bad = tree13_bad_stable.clone();
        tree13_both_bad[TR_OFF_LIVE_PEAKS + (2 * 11) * 32 + 31] ^= 1;
        assert!(
            store13
                .build_witnesses_from_tree_and_roots(&[&store13.notes[0]], &tree13_both_bad, &roots13)
                .is_err(),
            "tampered live A_global must fail closed"
        );

        // 6. Codex R35 #1: Equal-count fork forward (unspent -> spent) AND reverse (spent -> unspent)
        //    through full `sync_compact_store_with_batch`!
        let program_id = solana_address::Address::new_from_array(audren_core::AUDREN_PROGRAM_ID);
        let (tree_pda, _) = crate::pda::derive_tree_pda(&program_id, 0);
        let (roots_pda, _) = crate::pda::derive_roots_pda(&program_id, 0);
        let (nf0_pda, _) = crate::pda::derive_nf_page_pda(&program_id, 0, 0);
        let (tree_nf1, roots_nf1) = build_snapshot_accounts(12, &subroots[..31], &frontier, 1);
        let mut roots_nf1_raw = vec![0u8; ROOT_HISTORY_LEN];
        roots_nf1_raw[0..8].copy_from_slice(&ROOTS_MAGIC);
        roots_nf1_raw[8] = PROTOCOL_VERSION;
        roots_nf1_raw[RT_OFF_VK_ID] = audren_core::instruction::VK_ID_DEFAULT;
        roots_nf1_raw[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        roots_nf1_raw[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        roots_nf1_raw[RT_OFF_EPOCH_INTERVAL..RT_OFF_EPOCH_INTERVAL + 4]
            .copy_from_slice(&64u32.to_le_bytes());
        roots_nf1_raw[RT_OFF_LATEST_SLOT..RT_OFF_LATEST_SLOT + 8].copy_from_slice(&100u64.to_le_bytes());
        roots_nf1_raw[RT_OFF_STABLE_SLOT..RT_OFF_STABLE_SLOT + 8].copy_from_slice(&100u64.to_le_bytes());
        roots_nf1_raw[RT_OFF_STABLE_EPOCH_ID..RT_OFF_STABLE_EPOCH_ID + 8]
            .copy_from_slice(&1u64.to_le_bytes());
        roots_nf1_raw[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 48]
            .copy_from_slice(&roots_nf1.slot_ring[0].a_global);
        roots_nf1_raw[RT_OFF_SLOT_RING + 48..RT_OFF_SLOT_RING + 56]
            .copy_from_slice(&100u64.to_le_bytes());
        roots_nf1_raw[RT_OFF_EPOCH_RING..RT_OFF_EPOCH_RING + 48]
            .copy_from_slice(&roots_nf1.epoch_ring[0].a_global);
        roots_nf1_raw[RT_OFF_EPOCH_RING + 48..RT_OFF_EPOCH_RING + 80].fill(0x55);
        roots_nf1_raw[RT_OFF_EPOCH_RING + 80..RT_OFF_EPOCH_RING + 88]
            .copy_from_slice(&100u64.to_le_bytes());
        roots_nf1_raw[RT_OFF_LATEST_SHA256_ROOT..RT_OFF_LATEST_SHA256_ROOT + 32].fill(0x55);

        let mut nf_page_other = vec![0u8; NF_PAGE_LEN];
        nf_page_other[0..8].copy_from_slice(&NF_PAGE_MAGIC);
        nf_page_other[8] = PROTOCOL_VERSION;
        nf_page_other[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        nf_page_other[NF_OFF_PREFIXES..NF_OFF_PREFIXES + NF_PREFIX_LEN].fill(0xee);

        let mut fork_store = store.clone();
        let sync_fork = |st: &mut CompactWalletStore, nf_bytes: &[u8]| {
            crate::scanner::sync_compact_store_with_batch(
                st,
                &fvk,
                &program_id,
                |addrs| {
                    addrs
                        .iter()
                        .map(|a| {
                            if *a == tree_pda {
                                Some(tree_nf1.clone())
                            } else if *a == roots_pda {
                                Some(roots_nf1_raw.clone())
                            } else if *a == nf0_pda {
                                Some(nf_bytes.to_vec())
                            } else {
                                None
                            }
                        })
                        .collect()
                },
                crate::scanner::SyncOptions::default(),
            )
            .unwrap()
        };

        let s_a = sync_fork(&mut fork_store, &nf_page_other);
        assert!(s_a.fully_caught_up);
        assert_eq!(fork_store.unspent_notes(None).len(), 1);

        // Equal-count fork B containing note0's nullifier MUST mark spent!
        let s_b = sync_fork(&mut fork_store, &nf_page);
        assert!(s_b.fully_caught_up);
        assert_eq!(s_b.marked_spent, 1);
        assert!(fork_store.unspent_notes(None).is_empty());

        // Equal-count fork rollback back to Fork A MUST restore spendable!
        let s_a2 = sync_fork(&mut fork_store, &nf_page_other);
        assert!(s_a2.fully_caught_up);
        assert_eq!(fork_store.unspent_notes(None).len(), 1);

        // 7. Codex R36 #8 & #9: Zeroed occupied stable peak falls back to live; valid stable
        //    MUST NOT hide a tampered live A_global!
        let mut tree13_zero_stable = tree13.clone();
        tree13_zero_stable[TR_OFF_STABLE_PEAKS + (2 * 11) * 32..TR_OFF_STABLE_PEAKS + (2 * 11 + 1) * 32]
            .fill(0);
        let (zero_fb_snap, zero_fb_paths) = store13
            .build_witnesses_from_tree_and_roots(&[&store13.notes[0]], &tree13_zero_stable, &roots13)
            .expect("zeroed occupied stable peak must fall back cleanly to valid live");
        assert_eq!(zero_fb_snap.ring_kind, ROOT_RING_SLOT);
        assert_eq!(zero_fb_paths[0].peak_height, 13);

        let mut tree13_bad_live_only = tree13.clone();
        tree13_bad_live_only[TR_OFF_LIVE_PEAKS + (2 * 11) * 32 + 31] ^= 1;
        assert!(
            store13
                .build_witnesses_from_tree_and_roots(&[&store13.notes[0]], &tree13_bad_live_only, &roots13)
                .is_err(),
            "Codex R36 #9: valid stable snapshot must not hide tampered live A_global"
        );

        // 8. Codex R36 #1-#7: Nullifier reconciliation invariants + zero RPC ownership oracle
        let make_nf_page = |seq: u64, prefixes: &[[u8; NF_PREFIX_LEN]], pool_id: u32| -> Vec<u8> {
            let mut p = vec![0u8; NF_PAGE_LEN];
            p[0..8].copy_from_slice(&NF_PAGE_MAGIC);
            p[PG_OFF_VERSION] = PROTOCOL_VERSION;
            p[PG_OFF_POOL_ID..PG_OFF_POOL_ID + 4].copy_from_slice(&pool_id.to_le_bytes());
            p[PG_OFF_PAGE_SEQ..PG_OFF_PAGE_SEQ + 8].copy_from_slice(&seq.to_le_bytes());
            p[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&(prefixes.len() as u16).to_le_bytes());
            for (i, pref) in prefixes.iter().enumerate() {
                p[NF_OFF_PREFIXES + i * NF_PREFIX_LEN..NF_OFF_PREFIXES + (i + 1) * NF_PREFIX_LEN]
                    .copy_from_slice(pref);
            }
            p
        };
        let mut nf0_prefix = [0u8; NF_PREFIX_LEN];
        nf0_prefix.copy_from_slice(&store.notes[0].nullifier[..NF_PREFIX_LEN]);
        let dummy_prefix = [0xddu8; NF_PREFIX_LEN];

        // #1: Truncated equal-count tail MUST fail closed!
        let (tree_nf2, _) = build_snapshot_accounts(12, &subroots[..31], &frontier, 2);
        let p0_cnt2_unspent = make_nf_page(0, &[dummy_prefix, dummy_prefix], 0);
        let p0_cnt2_spent1 = make_nf_page(0, &[dummy_prefix, nf0_prefix], 0);
        let p0_cnt1_trunc = make_nf_page(0, &[dummy_prefix], 0);
        let mut r36_st = store.clone();
        crate::scanner::sync_compact_store_with_batch(
            &mut r36_st,
            &fvk,
            &program_id,
            |addrs| {
                addrs
                    .iter()
                    .map(|a| {
                        if *a == tree_pda { Some(tree_nf2.clone()) }
                        else if *a == roots_pda { Some(roots_nf1_raw.clone()) }
                        else if *a == nf0_pda { Some(p0_cnt2_unspent.clone()) }
                        else { None }
                    })
                    .collect()
            },
            crate::scanner::SyncOptions::default(),
        )
        .unwrap();
        assert_eq!(r36_st.next_nf_index, 2);
        assert!(
            crate::scanner::sync_compact_store_with_batch(
                &mut r36_st,
                &fvk,
                &program_id,
                |addrs| {
                    addrs
                        .iter()
                        .map(|a| {
                            if *a == tree_pda { Some(tree_nf2.clone()) }
                            else if *a == roots_pda { Some(roots_nf1_raw.clone()) }
                            else if *a == nf0_pda { Some(p0_cnt1_trunc.clone()) }
                            else { None }
                        })
                        .collect()
                },
                crate::scanner::SyncOptions::default(),
            )
            .is_err(),
            "Codex R36 #1: truncated equal-count tail must reject"
        );
        crate::scanner::sync_compact_store_with_batch(
            &mut r36_st,
            &fvk,
            &program_id,
            |addrs| {
                addrs
                    .iter()
                    .map(|a| {
                        if *a == tree_pda { Some(tree_nf2.clone()) }
                        else if *a == roots_pda { Some(roots_nf1_raw.clone()) }
                        else if *a == nf0_pda { Some(p0_cnt2_spent1.clone()) }
                        else { None }
                    })
                    .collect()
            },
            crate::scanner::SyncOptions::default(),
        )
        .unwrap();
        assert!(r36_st.unspent_notes(None).is_empty());
        assert_eq!(r36_st.notes[0].spent_nf_index, Some(1));

        // #6: Empty store vs note-owning store MUST issue identical RPC batch sequences!
        let mut empty_st = store.clone();
        empty_st.notes.clear();
        empty_st.next_nf_index = 2;
        empty_st.verified_nf_horizon = 2;
        let mut note_st = r36_st.clone();
        let mut empty_batches: Vec<Vec<solana_address::Address>> = Vec::new();
        let mut note_batches: Vec<Vec<solana_address::Address>> = Vec::new();
        crate::scanner::sync_compact_store_with_batch(
            &mut empty_st,
            &fvk,
            &program_id,
            |addrs| {
                empty_batches.push(addrs.to_vec());
                addrs.iter().map(|a| {
                    if *a == tree_pda { Some(tree_nf2.clone()) }
                    else if *a == roots_pda { Some(roots_nf1_raw.clone()) }
                    else if *a == nf0_pda { Some(p0_cnt2_spent1.clone()) }
                    else { None }
                }).collect()
            },
            crate::scanner::SyncOptions::default(),
        ).unwrap();
        crate::scanner::sync_compact_store_with_batch(
            &mut note_st,
            &fvk,
            &program_id,
            |addrs| {
                note_batches.push(addrs.to_vec());
                addrs.iter().map(|a| {
                    if *a == tree_pda { Some(tree_nf2.clone()) }
                    else if *a == roots_pda { Some(roots_nf1_raw.clone()) }
                    else if *a == nf0_pda { Some(p0_cnt2_spent1.clone()) }
                    else { None }
                }).collect()
            },
            crate::scanner::SyncOptions::default(),
        ).unwrap();
        assert_eq!(empty_batches, note_batches, "Codex R36 #6: strict mode must emit identical RPC batches");

        // #3: Non-aligned 600-entry lookback (1199 -> recheck_from=599) MUST NOT clear spent_nf_index=0!
        let full_other_600 = make_nf_page(0, &vec![dummy_prefix; NF_PER_PAGE], 0);
        let page1_599 = make_nf_page(1, &vec![dummy_prefix; 599], 0);
        let (nf1_pda, _) = crate::pda::derive_nf_page_pda(&program_id, 0, 1);
        let (tree_nf1199, _) = build_snapshot_accounts(12, &subroots[..31], &frontier, 1199);
        let mut old_spend_st = store.clone();
        old_spend_st.next_nf_index = 1199;
        old_spend_st.verified_nf_horizon = 1199;
        old_spend_st.notes[0].spent = true;
        old_spend_st.notes[0].spent_nf_index = Some(0);
        crate::scanner::sync_compact_store_with_batch(
            &mut old_spend_st,
            &fvk,
            &program_id,
            |addrs| {
                addrs.iter().map(|a| {
                    if *a == tree_pda { Some(tree_nf1199.clone()) }
                    else if *a == roots_pda { Some(roots_nf1_raw.clone()) }
                    else if *a == nf0_pda { Some(full_other_600.clone()) }
                    else if *a == nf1_pda { Some(page1_599.clone()) }
                    else { None }
                }).collect()
            },
            crate::scanner::SyncOptions::default(),
        ).unwrap();
        assert!(old_spend_st.notes[0].spent && old_spend_st.notes[0].spent_nf_index == Some(0));

        // #4: Aligned window [600, 601) MUST NOT overwrite older spent_nf_index=0!
        let mut align_st = store.clone();
        align_st.next_nf_index = 600;
        align_st.notes[0].spent = true;
        align_st.notes[0].spent_nf_index = Some(0);
        let page1_match = make_nf_page(1, &[nf0_prefix], 0);
        let page1_nomatch = make_nf_page(1, &[dummy_prefix], 0);
        align_st.reconcile_nullifier_pages(&[(1, page1_match.as_slice())], 600, Some(601)).unwrap();
        assert_eq!(align_st.notes[0].spent_nf_index, Some(0));
        align_st.reconcile_nullifier_pages(&[(1, page1_nomatch.as_slice())], 600, Some(601)).unwrap();
        assert!(align_st.notes[0].spent && align_st.notes[0].spent_nf_index == Some(0));

        // #5: Public reconcile_nullifier_pages MUST reject window_start > next_nf_index!
        let mut zero_st = store.clone();
        zero_st.next_nf_index = 0;
        assert!(zero_st.reconcile_nullifier_pages(&[(1, page1_nomatch.as_slice())], 600, Some(601)).is_err());
        assert_eq!(zero_st.next_nf_index, 0);

        // #7: Order-independent duplicate-page header validation in BOTH ingest & reconcile!
        let bad_pool_p0 = make_nf_page(0, &[dummy_prefix], 99);
        for pair in [
            [(0u64, p0_cnt1_trunc.as_slice()), (0u64, bad_pool_p0.as_slice())],
            [(0u64, bad_pool_p0.as_slice()), (0u64, p0_cnt1_trunc.as_slice())],
        ] {
            let mut s1 = store.clone();
            s1.next_nf_index = 0;
            assert!(s1.ingest_nullifier_pages(&pair, Some(1)).is_err());
            assert_eq!(s1.next_nf_index, 0);
            let mut s2 = store.clone();
            s2.next_nf_index = 0;
            assert!(s2.reconcile_nullifier_pages(&pair, 0, Some(1)).is_err());
            assert_eq!(s2.next_nf_index, 0);
        }

        // Codex R37 #3: Restored serialized checkpoint containing a SPENT note without
        // `frozen_intra_siblings` in sealed chunk 0 MUST recover BundlePage 0, freeze siblings,
        // authenticate, and complete sync cleanly!
        let mut spent_unfrozen_seed = store.clone();
        spent_unfrozen_seed.notes[0].spent = true;
        spent_unfrozen_seed.notes[0].spent_nf_index = Some(0);
        spent_unfrozen_seed.notes[0].authenticated = false;
        spent_unfrozen_seed.notes[0].frozen_intra_siblings = None;
        spent_unfrozen_seed.next_nf_index = 1;
        spent_unfrozen_seed.verified_nf_horizon = 1;
        let mut spent_restored =
            CompactWalletStore::from_json_bytes(&spent_unfrozen_seed.to_json_bytes().unwrap())
                .unwrap();
        let make_bp = |seq: u64| -> Vec<u8> {
            let mut bp = vec![0u8; BUNDLE_PAGE_LEN];
            bp[0..8].copy_from_slice(&BUNDLE_MAGIC);
            bp[PG_OFF_VERSION] = PROTOCOL_VERSION;
            bp[PG_OFF_PAGE_SEQ..PG_OFF_PAGE_SEQ + 8].copy_from_slice(&seq.to_le_bytes());
            if seq == 0 {
                bp[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&256u16.to_le_bytes());
                for (i, leaf) in chunk0_fr.iter().enumerate() {
                    bp[BN_OFF_BUNDLES + i * 32..BN_OFF_BUNDLES + (i + 1) * 32]
                        .copy_from_slice(&fr_to_be_bytes(leaf));
                }
            } else {
                bp[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
            }
            bp
        };
        let total_bp_pages = ((1u64 << 13) - 1) / (BUNDLES_PER_PAGE as u64) + 1;
        let bp_pda_to_seq: HashMap<solana_address::Address, u64> = (0..total_bp_pages)
            .map(|s| (crate::pda::derive_bundle_pda(&program_id, 0, s).0, s))
            .collect();
        let spent_nf_page0 = make_nf_page(0, &[nf0_prefix], 0);
        let spent_restore_res = crate::scanner::sync_compact_store_with_batch(
            &mut spent_restored,
            &fvk,
            &program_id,
            |addrs| {
                addrs
                    .iter()
                    .map(|a| {
                        if *a == tree_pda {
                            Some(tree_nf1.clone())
                        } else if *a == roots_pda {
                            Some(roots_nf1_raw.clone())
                        } else if *a == nf0_pda {
                            Some(spent_nf_page0.clone())
                        } else if let Some(&bp_seq) = bp_pda_to_seq.get(a) {
                            Some(make_bp(bp_seq))
                        } else {
                            None
                        }
                    })
                    .collect()
            },
            crate::scanner::SyncOptions::default(),
        )
        .unwrap();
        assert!(
            spent_restore_res.fully_caught_up,
            "Codex R37 #3: restored spent unfrozen note must sync cleanly"
        );
        assert!(spent_restored.notes[0].spent);
        assert!(spent_restored.notes[0].authenticated);
        assert!(spent_restored.notes[0].frozen_intra_siblings.is_some());

        // Codex R36 #2 & R37 #7: Large catch-up exceeding the 4,096-page cap (4,097 pages = 2,457,602
        // nullifiers) MUST reject truncated non-final page 4,095 without advancing cursor, then complete
        // cleanly in 2 passes while reconciling prior tip index 0!
        let large_head: u64 = 2_457_602;
        let (tree_large_nf, _) = build_snapshot_accounts(12, &subroots[..31], &frontier, large_head);
        let mut large_st = store.clone();
        large_st.next_nf_index = 1;
        large_st.verified_nf_horizon = 1;
        large_st.notes[0].spent = false;
        large_st.notes[0].spent_nf_index = None;
        let mut p0_fork_spent0 = full_other_600.clone();
        p0_fork_spent0[NF_OFF_PREFIXES..NF_OFF_PREFIXES + NF_PREFIX_LEN].copy_from_slice(&nf0_prefix);
        let end_seq_large = (large_head - 1) / (NF_PER_PAGE as u64); // 4096 (4,097 pages)
        let tail_cnt_large = (large_head - end_seq_large * (NF_PER_PAGE as u64)) as u16; // 2
        let pda_to_seq: HashMap<solana_address::Address, u64> = (0..=end_seq_large)
            .map(|s| (crate::pda::derive_nf_page_pda(&program_id, 0, s).0, s))
            .collect();
        let make_large_batch = |truncate_4095: bool| {
            let tree_large_nf = tree_large_nf.clone();
            let roots_nf1_raw = roots_nf1_raw.clone();
            let p0_fork_spent0 = p0_fork_spent0.clone();
            let full_other_600 = full_other_600.clone();
            let pda_to_seq = pda_to_seq.clone();
            move |addrs: &[solana_address::Address]| -> Vec<Option<Vec<u8>>> {
                addrs
                    .iter()
                    .map(|a| {
                        if *a == tree_pda {
                            Some(tree_large_nf.clone())
                        } else if *a == roots_pda {
                            Some(roots_nf1_raw.clone())
                        } else if let Some(&seq) = pda_to_seq.get(a) {
                            if seq == 0 {
                                Some(p0_fork_spent0.clone())
                            } else {
                                let mut p = full_other_600.clone();
                                p[PG_OFF_PAGE_SEQ..PG_OFF_PAGE_SEQ + 8]
                                    .copy_from_slice(&seq.to_le_bytes());
                                if truncate_4095 && seq == 4095 {
                                    p[PG_OFF_COUNT..PG_OFF_COUNT + 2]
                                        .copy_from_slice(&((NF_PER_PAGE - 1) as u16).to_le_bytes());
                                } else if seq == end_seq_large {
                                    p[PG_OFF_COUNT..PG_OFF_COUNT + 2]
                                        .copy_from_slice(&tail_cnt_large.to_le_bytes());
                                }
                                Some(p)
                            }
                        } else {
                            None
                        }
                    })
                    .collect()
            }
        };
        assert!(
            crate::scanner::sync_compact_store_with_batch(
                &mut large_st,
                &fvk,
                &program_id,
                make_large_batch(true),
                crate::scanner::SyncOptions::default(),
            )
            .is_err(),
            "Codex R37 #7: truncated non-final page 4095 must fail closed without advancing cursor"
        );
        assert_eq!(large_st.next_nf_index, 1);
        let large_res1 = crate::scanner::sync_compact_store_with_batch(
            &mut large_st,
            &fvk,
            &program_id,
            make_large_batch(false),
            crate::scanner::SyncOptions::default(),
        )
        .unwrap();
        assert!(!large_res1.fully_caught_up);
        assert_eq!(large_st.next_nf_index, 2_457_600);
        assert!(large_st.unspent_notes(None).is_empty());
        assert_eq!(large_st.notes[0].spent_nf_index, Some(0));
        let large_res2 = crate::scanner::sync_compact_store_with_batch(
            &mut large_st,
            &fvk,
            &program_id,
            make_large_batch(false),
            crate::scanner::SyncOptions::default(),
        )
        .unwrap();
        assert!(large_res2.fully_caught_up);
        assert_eq!(large_st.next_nf_index, 2_457_602);
        assert!(large_st.unspent_notes(None).is_empty());
        assert_eq!(large_st.notes[0].spent_nf_index, Some(0));

        // Codex R39 #1 / Claude R39 F1: Rust verify_forest, authenticate_notes, AND
        // sync_compact_store_with_batch MUST succeed via live fallback when an occupied stable
        // peak is zeroed (or stable_digits > 2), matching TypeScript parity!
        let mut tree_zero_stable = tree_nf1.clone();
        tree_zero_stable[TR_OFF_STABLE_PEAKS + (2 * 10) * 32..TR_OFF_STABLE_PEAKS + (2 * 10 + 1) * 32]
            .fill(0);
        let mut st_zero_stable = store.clone();
        assert!(
            st_zero_stable
                .verify_forest_against_tree_and_vk(&tree_zero_stable, &roots_nf1, vk)
                .is_ok(),
            "R39 #1: verify_forest_against_tree_and_vk must accept zeroed stable peak"
        );
        st_zero_stable.next_nf_index = 1;
        st_zero_stable.verified_nf_horizon = 1;
        assert!(
            st_zero_stable
                .authenticate_notes_with_fvk(&fvk, &tree_zero_stable, &roots_nf1, vk)
                .is_ok(),
            "R39 #1: authenticate_notes_with_fvk must accept zeroed stable peak"
        );
        let mut st_zero_sync = store.clone();
        let sync_zero_res = crate::scanner::sync_compact_store_with_batch(
            &mut st_zero_sync,
            &fvk,
            &program_id,
            |addrs| {
                addrs
                    .iter()
                    .map(|a| {
                        if *a == tree_pda {
                            Some(tree_zero_stable.clone())
                        } else if *a == roots_pda {
                            Some(roots_nf1_raw.clone())
                        } else if *a == nf0_pda {
                            Some(p0_cnt1_trunc.clone())
                        } else {
                            None
                        }
                    })
                    .collect()
            },
            crate::scanner::SyncOptions::default(),
        )
        .expect("R39 #1: sync_compact_store_with_batch must succeed when only stable peak is zeroed");
        assert!(sync_zero_res.fully_caught_up);
        assert_eq!(sync_zero_res.tree_header.stable_bundle_index, 0);
        assert_eq!(st_zero_sync.unspent_notes(None).len(), 1);

        // Also cover out-of-range stable_digits[0] = 3 (> 2) across verify, authenticate, and sync
        let mut tree_bad_stable_digit = tree_nf1.clone();
        tree_bad_stable_digit[TR_OFF_STABLE_DIGITS] = 3;
        let mut st_bad_digit = store.clone();
        assert!(
            st_bad_digit
                .verify_forest_against_tree_and_vk(&tree_bad_stable_digit, &roots_nf1, vk)
                .is_ok(),
            "R39 #1: verify_forest_against_tree_and_vk must accept stable_digits > 2 via live fallback"
        );
        st_bad_digit.next_nf_index = 1;
        st_bad_digit.verified_nf_horizon = 1;
        assert!(
            st_bad_digit
                .authenticate_notes_with_fvk(&fvk, &tree_bad_stable_digit, &roots_nf1, vk)
                .is_ok(),
            "R39 #1: authenticate_notes_with_fvk must accept stable_digits > 2 via live fallback"
        );
        let mut st_bad_digit_sync = store.clone();
        let sync_bad_digit_res = crate::scanner::sync_compact_store_with_batch(
            &mut st_bad_digit_sync,
            &fvk,
            &program_id,
            |addrs| {
                addrs
                    .iter()
                    .map(|a| {
                        if *a == tree_pda {
                            Some(tree_bad_stable_digit.clone())
                        } else if *a == roots_pda {
                            Some(roots_nf1_raw.clone())
                        } else if *a == nf0_pda {
                            Some(p0_cnt1_trunc.clone())
                        } else {
                            None
                        }
                    })
                    .collect()
            },
            crate::scanner::SyncOptions::default(),
        )
        .expect("R39 #1: sync_compact_store_with_batch must accept stable_digits > 2 via live fallback");
        assert!(sync_bad_digit_res.fully_caught_up);
        assert_eq!(sync_bad_digit_res.tree_header.stable_bundle_index, 0);
        assert!(sync_bad_digit_res.tree_header.stable_digits.iter().all(|&d| d == 0));
    }
}
