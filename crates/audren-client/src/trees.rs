//! Zero-Indexer `getMultipleAccounts` (`gMA`) Tree Reconstruction & Compact Ledger Parser.
//!
//! Rebuilds BOTH the Depth-31 `Poseidon2-KB` Commitment Tree AND the Depth-30 `SHA-256`
//! Indexed Nullifier Merkle Tree purely from `CompactLedgerPage` bytes (`AUDRLEDG`), and
//! verifies exact bit-for-bit root equality against on-chain `PoolState`.

use std::collections::{BTreeMap, HashMap, HashSet};

use audren_core::{
    COMPACT_DEP_MEMO_LEN, COMPACT_TX_MEMO_LEN, IMT_DEPTH, IMT_WITNESS_LEN, KEM_ENTRY_LEN,
    LEDGER_KIND_DEPOSIT, LEDGER_KIND_EXIT, LEDGER_KIND_TRANSACT, MAGIC_KEM_PAGE, MAGIC_LEDGER,
    MAGIC_POOL, PAGE_HDR_LEN, PAGE_LEN, POOL_LEN, POOL_OFF_CM_ROOT, POOL_OFF_KEM_SEQ,
    POOL_OFF_LEDGER_SEQ, POOL_OFF_NEXT_BUNDLE, POOL_OFF_NF_ROOT, TREE_DEPTH, XWING_CT_LEN,
};
use audren_stark_core::field::Kb;
use audren_stark_core::imt::{imt_leaf_hash, imt_node_hash, IMT_ZEROS};
use audren_stark_core::poseidon2::{
    digest_from_bytes, digest_to_bytes, merkle_compress_kb, zero_digest_at, DigestKb,
};
use audren_stark_core::prover::HostSha256;

/// Depth-31 `Poseidon2-KB` Sparse Commitment Merkle Tree (`536,870,912` 4-leaf bundles).
#[derive(Clone, Default)]
pub struct CommitmentTree {
    nodes: Vec<HashMap<u64, DigestKb>>,
    pub next_bundle_idx: u64,
}

impl CommitmentTree {
    pub fn new() -> Self {
        Self { nodes: (0..=TREE_DEPTH).map(|_| HashMap::new()).collect(), next_bundle_idx: 0 }
    }

    pub fn get(&self, lvl: usize, idx: u64) -> DigestKb {
        self.nodes[lvl].get(&idx).copied().unwrap_or_else(|| zero_digest_at(lvl))
    }

    pub fn root(&self) -> DigestKb {
        self.get(TREE_DEPTH, 0)
    }

    pub fn root_bytes(&self) -> [u8; 32] {
        digest_to_bytes(&self.root())
    }

    pub fn append_bundle(&mut self, c0: DigestKb, c1: DigestKb, c2: DigestKb) -> u64 {
        let b = self.next_bundle_idx;
        self.next_bundle_idx += 1;
        let base = b * 4;
        let z0 = zero_digest_at(0);
        for (i, c) in [c0, c1, c2, z0].iter().enumerate() {
            if *c != z0 {
                self.nodes[0].insert(base + i as u64, *c);
            }
        }
        let h01 = merkle_compress_kb(&c0, &c1);
        let h23 = if c2 == z0 { zero_digest_at(1) } else { merkle_compress_kb(&c2, &z0) };
        self.nodes[1].insert(base / 2, h01);
        self.nodes[1].insert(base / 2 + 1, h23);
        let mut cur = merkle_compress_kb(&h01, &h23);
        let mut pos = b;
        for lvl in 2..=TREE_DEPTH {
            self.nodes[lvl].insert(pos, cur);
            if lvl < TREE_DEPTH {
                let sib = self.get(lvl, pos ^ 1);
                cur = if (pos & 1) == 0 {
                    merkle_compress_kb(&cur, &sib)
                } else {
                    merkle_compress_kb(&sib, &cur)
                };
                pos >>= 1;
            }
        }
        b
    }

    pub fn path(&self, leaf_idx: u32) -> [DigestKb; 32] {
        let mut out = [[Kb::ZERO; 8]; 32];
        let mut p = leaf_idx as u64;
        for (lvl, slot) in out.iter_mut().enumerate().take(TREE_DEPTH) {
            *slot = self.get(lvl, p ^ 1);
            p >>= 1;
        }
        out
    }
}

/// Depth-30 `SHA-256` Indexed Nullifier Merkle Tree (`1,073,741,824` nullifiers).
#[derive(Clone)]
pub struct IndexedNullifierTree {
    nodes: Vec<HashMap<u64, [u8; 32]>>,
    leaves: Vec<([u8; 32], [u8; 32], u64)>,
    by_val: BTreeMap<[u8; 32], u64>,
}

impl Default for IndexedNullifierTree {
    fn default() -> Self {
        Self::new()
    }
}

impl IndexedNullifierTree {
    pub fn new() -> Self {
        let mut t = Self {
            nodes: (0..=IMT_DEPTH).map(|_| HashMap::new()).collect(),
            leaves: vec![([0u8; 32], [0u8; 32], 0)],
            by_val: BTreeMap::new(),
        };
        t.by_val.insert([0u8; 32], 0);
        t.set_node(0, imt_leaf_hash(&HostSha256, &[0u8; 32], &[0u8; 32], 0));
        t
    }

    fn node(&self, lvl: usize, idx: u64) -> [u8; 32] {
        self.nodes[lvl].get(&idx).copied().unwrap_or(IMT_ZEROS[lvl])
    }

    pub fn root(&self) -> [u8; 32] {
        self.node(IMT_DEPTH, 0)
    }

    pub fn contains(&self, nf: &[u8; 32]) -> bool {
        self.by_val.contains_key(nf)
    }

    fn set_node(&mut self, idx: u64, h: [u8; 32]) {
        let mut cur = h;
        let mut p = idx;
        for lvl in 0..IMT_DEPTH {
            self.nodes[lvl].insert(p, cur);
            let sib = self.node(lvl, p ^ 1);
            cur = if (p & 1) == 0 {
                imt_node_hash(&HostSha256, &cur, &sib)
            } else {
                imt_node_hash(&HostSha256, &sib, &cur)
            };
            p >>= 1;
        }
        self.nodes[IMT_DEPTH].insert(0, cur);
    }

    pub fn non_membership_witness(&self, nf: &[u8; 32]) -> Result<[u8; IMT_WITNESS_LEN], &'static str> {
        if nf == &[0u8; 32] || self.by_val.contains_key(nf) {
            return Err("nullifier invalid or already spent");
        }
        let (&lv, &li) = self.by_val.range(..*nf).next_back().ok_or("no predecessor")?;
        let (_, lnv, lni) = self.leaves[li as usize];
        let mut w = [0u8; IMT_WITNESS_LEN];
        w[0..8].copy_from_slice(&li.to_le_bytes());
        w[8..40].copy_from_slice(&lv);
        w[40..72].copy_from_slice(&lnv);
        w[72..80].copy_from_slice(&lni.to_le_bytes());
        let mut p = li;
        for lvl in 0..IMT_DEPTH {
            w[80 + lvl * 32..80 + (lvl + 1) * 32].copy_from_slice(&self.node(lvl, p ^ 1));
            p >>= 1;
        }
        Ok(w)
    }

    pub fn insert(&mut self, nf: [u8; 32]) -> Result<[u8; IMT_WITNESS_LEN], &'static str> {
        let w = self.non_membership_witness(&nf)?;
        let li = u64::from_le_bytes(w[0..8].try_into().unwrap());
        let (lv, lnv, lni) = self.leaves[li as usize];
        let n = self.leaves.len() as u64;
        self.leaves[li as usize] = (lv, nf, n);
        self.set_node(li, imt_leaf_hash(&HostSha256, &lv, &nf, n));
        self.leaves.push((nf, lnv, lni));
        self.by_val.insert(nf, n);
        self.set_node(n, imt_leaf_hash(&HostSha256, &nf, &lnv, lni));
        Ok(w)
    }

    /// Generate sequential witnesses `(w0, w1)` for a 2-nullifier transaction without mutating `self`.
    pub fn prepare_pair(
        &self,
        nf0: [u8; 32],
        nf1: [u8; 32],
    ) -> Result<([u8; IMT_WITNESS_LEN], [u8; IMT_WITNESS_LEN]), &'static str> {
        let mut sim = self.clone();
        let w0 = sim.insert(nf0)?;
        let w1 = sim.insert(nf1)?;
        Ok((w0, w1))
    }
}

#[derive(Clone, Debug)]
pub enum LedgerRecord {
    Deposit {
        bidx: u64,
        cm0: [u8; 32],
        memo21: [u8; COMPACT_DEP_MEMO_LEN],
    },
    Transact {
        bidx: u64,
        n_out: usize,
        nf0: [u8; 32],
        nf1: [u8; 32],
        cms: [[u8; 32]; 3],
        memos: Vec<[u8; COMPACT_TX_MEMO_LEN]>,
    },
    Exit {
        nf0: [u8; 32],
        nf1: [u8; 32],
    },
}

#[derive(Clone, Debug)]
pub struct KemEntry {
    pub bidx: u64,
    pub slot: u8,
    pub ct: [u8; XWING_CT_LEN],
}

/// Complete zero-indexer state reconstructed purely from Solana `getMultipleAccounts` (`gMA`) page bytes.
#[derive(Clone)]
pub struct GmaLedgerState {
    pub records: Vec<LedgerRecord>,
    pub kems: Vec<KemEntry>,
    pub cm_tree: CommitmentTree,
    pub imt: IndexedNullifierTree,
    pub spent_nfs: HashSet<[u8; 32]>,
}

impl GmaLedgerState {
    /// Reconstruct and root-verify ONLY the Commitment Tree and Depth-30 IMT from `CompactLedgerPage` slices.
    /// Used when only Merkle/IMT witnesses are needed (no X-Wing contact capsule scanning).
    pub fn from_ledger_pages_verified(
        pool_data: &[u8],
        ledger_pages: &[&[u8]],
    ) -> Result<Self, &'static str> {
        Self::from_pages_inner(pool_data, ledger_pages, &[], false)
    }

    /// Reconstruct full state from raw `CompactLedgerPage` and `KemPage` account byte slices (in ascending `seq` order)
    /// and verify exact bit-for-bit `(cm_root, nf_root)` consensus equality against `PoolState` bytes!
    pub fn from_pages_verified(
        pool_data: &[u8],
        ledger_pages: &[&[u8]],
        kem_pages: &[&[u8]],
    ) -> Result<Self, &'static str> {
        let opt_kems: Vec<Option<&[u8]>> = kem_pages.iter().copied().map(Some).collect();
        Self::from_pages_inner(pool_data, ledger_pages, &opt_kems, true)
    }

    /// Reconstruct full state when `KemPage` slots come directly from RPC `getMultipleAccounts` (`Option<&[u8]>`).
    /// Distinguishes an uninitialized `KemPage #0` (`&[None]` when `kem_seq == 0 && min_expected_kems == 0`)
    /// from an accidentally omitted page (`&[]`), while failing closed on any missing page when `kem_seq > 0`
    /// or any ledger `Transact` record references a KEM capsule.
    pub fn from_pages_verified_optional(
        pool_data: &[u8],
        ledger_pages: &[&[u8]],
        kem_pages: &[Option<&[u8]>],
    ) -> Result<Self, &'static str> {
        Self::from_pages_inner(pool_data, ledger_pages, kem_pages, true)
    }

    fn from_pages_inner(
        pool_data: &[u8],
        ledger_pages: &[&[u8]],
        kem_pages: &[Option<&[u8]>],
        require_kems: bool,
    ) -> Result<Self, &'static str> {
        if pool_data.len() < POOL_LEN || pool_data[0..8] != MAGIC_POOL {
            return Err("invalid PoolState");
        }
        let expected_ledger_seq =
            u32::from_le_bytes(pool_data[POOL_OFF_LEDGER_SEQ..POOL_OFF_LEDGER_SEQ + 4].try_into().unwrap()) as usize;
        let expected_kem_seq =
            u32::from_le_bytes(pool_data[POOL_OFF_KEM_SEQ..POOL_OFF_KEM_SEQ + 4].try_into().unwrap()) as usize;
        let expected_bundles =
            u64::from_le_bytes(pool_data[POOL_OFF_NEXT_BUNDLE..POOL_OFF_NEXT_BUNDLE + 8].try_into().unwrap());
        if (expected_bundles > 0 || !ledger_pages.is_empty()) && ledger_pages.len() != expected_ledger_seq + 1 {
            return Err("incomplete CompactLedgerPage sequence");
        }
        if require_kems && expected_kem_seq > 0 && kem_pages.len() != expected_kem_seq + 1 {
            return Err("incomplete KemPage sequence");
        }
        let mut cm_tree = CommitmentTree::new();
        let mut imt = IndexedNullifierTree::new();
        let mut spent_nfs = HashSet::new();
        let mut records = Vec::new();
        let z0 = zero_digest_at(0);
        let mut min_expected_kems = 0usize;

        for (expected_seq, d) in ledger_pages.iter().enumerate() {
            if d.len() != PAGE_LEN || d[0..8] != MAGIC_LEDGER {
                return Err("invalid CompactLedgerPage");
            }
            let seq = u32::from_le_bytes(d[8..12].try_into().unwrap()) as usize;
            if seq != expected_seq {
                return Err("ledger page sequence mismatch");
            }
            let cur = u32::from_le_bytes(d[12..16].try_into().unwrap()) as usize;
            if !(PAGE_HDR_LEN..=PAGE_LEN).contains(&cur) {
                return Err("invalid ledger cursor");
            }
            let mut p = PAGE_HDR_LEN;
            while p + 2 <= cur {
                let rlen = u16::from_le_bytes(d[p..p + 2].try_into().unwrap()) as usize;
                p += 2;
                if p + rlen > cur {
                    return Err("truncated ledger record");
                }
                let rec = &d[p..p + rlen];
                p += rlen;
                match rec[0] {
                    LEDGER_KIND_DEPOSIT => {
                        if rec.len() != 1 + 32 + COMPACT_DEP_MEMO_LEN {
                            return Err("bad deposit record len");
                        }
                        let cm0: [u8; 32] = rec[1..33].try_into().unwrap();
                        let memo21: [u8; COMPACT_DEP_MEMO_LEN] = rec[33..54].try_into().unwrap();
                        let c0 = digest_from_bytes(&cm0).ok_or("non-canonical cm0")?;
                        let bidx = cm_tree.append_bundle(c0, z0, z0);
                        records.push(LedgerRecord::Deposit { bidx, cm0, memo21 });
                    }
                    LEDGER_KIND_TRANSACT => {
                        let n_out = (rec[1] & 0x03) as usize;
                        min_expected_kems += ((rec[1] >> 2) & 0x03) as usize;
                        if n_out == 0 || n_out > 3 || rec.len() != 2 + 64 + n_out * (32 + COMPACT_TX_MEMO_LEN) {
                            return Err("bad transact record len");
                        }
                        let nf0: [u8; 32] = rec[2..34].try_into().unwrap();
                        let nf1: [u8; 32] = rec[34..66].try_into().unwrap();
                        imt.insert(nf0)?;
                        imt.insert(nf1)?;
                        spent_nfs.insert(nf0);
                        spent_nfs.insert(nf1);
                        let mut cms = [[0u8; 32]; 3];
                        let mut off = 66usize;
                        for cm in cms.iter_mut().take(n_out) {
                            *cm = rec[off..off + 32].try_into().unwrap();
                            off += 32;
                        }
                        let mut memos = Vec::with_capacity(n_out);
                        for _ in 0..n_out {
                            memos.push(rec[off..off + COMPACT_TX_MEMO_LEN].try_into().unwrap());
                            off += COMPACT_TX_MEMO_LEN;
                        }
                        let c0 = digest_from_bytes(&cms[0]).ok_or("non-canonical cm0")?;
                        let c1 = if n_out >= 2 { digest_from_bytes(&cms[1]).ok_or("non-canonical cm1")? } else { z0 };
                        let c2 = if n_out >= 3 { digest_from_bytes(&cms[2]).ok_or("non-canonical cm2")? } else { z0 };
                        let bidx = cm_tree.append_bundle(c0, c1, c2);
                        records.push(LedgerRecord::Transact { bidx, n_out, nf0, nf1, cms, memos });
                    }
                    LEDGER_KIND_EXIT => {
                        if rec.len() != 65 {
                            return Err("bad exit record len");
                        }
                        let nf0: [u8; 32] = rec[1..33].try_into().unwrap();
                        let nf1: [u8; 32] = rec[33..65].try_into().unwrap();
                        imt.insert(nf0)?;
                        imt.insert(nf1)?;
                        spent_nfs.insert(nf0);
                        spent_nfs.insert(nf1);
                        records.push(LedgerRecord::Exit { nf0, nf1 });
                    }
                    _ => return Err("unknown ledger record kind"),
                }
            }
        }

        if require_kems
            && (expected_bundles > 0 || expected_kem_seq > 0 || min_expected_kems > 0)
            && kem_pages.len() != expected_kem_seq + 1
        {
            return Err("incomplete KemPage sequence");
        }
        let mut kems = Vec::new();
        for (expected_seq, opt_d) in kem_pages.iter().enumerate() {
            let Some(d) = opt_d else {
                if expected_seq == 0 && expected_kem_seq == 0 && min_expected_kems == 0 {
                    // Explicitly confirmed uninitialized on-chain on a fresh self-deposit pool.
                    continue;
                }
                return Err("missing KemPage account");
            };
            if d.len() != PAGE_LEN || d[0..8] != MAGIC_KEM_PAGE {
                return Err("invalid KemPage");
            }
            let seq = u32::from_le_bytes(d[8..12].try_into().unwrap()) as usize;
            if seq != expected_seq {
                return Err("kem page sequence mismatch");
            }
            let cur = u32::from_le_bytes(d[12..16].try_into().unwrap()) as usize;
            if !(PAGE_HDR_LEN..=PAGE_LEN).contains(&cur) {
                return Err("invalid kem cursor");
            }
            let mut p = PAGE_HDR_LEN;
            while p + 2 <= cur {
                let rlen = u16::from_le_bytes(d[p..p + 2].try_into().unwrap()) as usize;
                p += 2;
                if rlen != KEM_ENTRY_LEN || p + rlen > cur {
                    return Err("bad kem entry");
                }
                let rec = &d[p..p + rlen];
                p += rlen;
                let bidx = u64::from_le_bytes(rec[0..8].try_into().unwrap());
                let slot = rec[8];
                let ct: [u8; XWING_CT_LEN] = rec[9..9 + XWING_CT_LEN].try_into().unwrap();
                kems.push(KemEntry { bidx, slot, ct });
            }
        }

        if require_kems && kems.len() < min_expected_kems {
            return Err("incomplete KEM recovery: missing X-Wing capsules");
        }
        if cm_tree.next_bundle_idx != expected_bundles {
            return Err("reconstructed bundle count mismatch against PoolState");
        }
        if cm_tree.root_bytes() != pool_data[POOL_OFF_CM_ROOT..POOL_OFF_CM_ROOT + 32] {
            return Err("reconstructed cm_root mismatch against PoolState");
        }
        if imt.root() != pool_data[POOL_OFF_NF_ROOT..POOL_OFF_NF_ROOT + 32] {
            return Err("reconstructed nf_root mismatch against PoolState");
        }
        Ok(Self { records, kems, cm_tree, imt, spent_nfs })
    }
}
