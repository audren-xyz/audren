//! Zero-Indexer `getMultipleAccounts` (`gMA`) Account Parsers & Verified Forest/IMT Sync.
//!
//! Reconstructs the `O(1)` `889,192,448`-note/epoch `RedundantForestClient` purely from sequential
//! `LeafPage` accounts (`AUDRLFP1`), parses sequential `CompactMemoPage` (`AUDRMEM1`) and
//! `CiphertextPage` (`AUDRCTP1`) accounts, and verifies exact bit-for-bit equality against on-chain
//! `MaspPool` (`AUDRMSP1`) and `ImtShard` (`AUDRIM30`) consensus state!

use std::collections::HashMap;

use audren_core::{
    ACTIVE_CKPT_HDR, ACTIVE_CKPT_SIZE, ACTIVE_SLOTS, ASSET_VAULT_SIZE, CARD_ACCOUNT_SIZE,
    CHECKPOINT_RING_SIZE, CKPT_RING_CAP, CKPT_RING_HDR, COMPACT_MEMO_CAP, COMPACT_MEMO_ENTRY,
    COMPACT_MEMO_HDR, COMPACT_MEMO_PAGE_SIZE, CT_PAGE_HDR, CT_PAGE_SIZE, CT_REC_HDR,
    DEFI_TICKET_SIZE, FOREST_SUBTREES, IMT_DEPTH, IMT_SHARD_SIZE, KEM_MODE_XWING, LEAF_PAGE_CAP,
    LEAF_PAGE_HDR, LEAF_PAGE_SIZE, MAGIC_CARD, MAGIC_CARD_CLOSED, MAGIC_CFG, MAGIC_CKPT,
    MAGIC_CMP, MAGIC_CTP, MAGIC_DIR, MAGIC_IMT, MAGIC_LEAF, MAGIC_NF_PAGE, MAGIC_POOL,
    MAGIC_PROOF_STATE, MAGIC_TKT, MAGIC_VAULT, MASP_ACT_BP_OFF, MASP_POOL_SIZE, MASP_ROOTS_OFF,
    MERKLE_DEPTH_4ARY, NF_PAGE_CAP, NF_PAGE_HDR, NF_PAGE_SIZE, POOL_CONFIG_SIZE, PROOF_STATE_SIZE,
    SELF_BACKUP_LEN, STEALTH_DIR_HDR, STEALTH_DIR_SIZE, STEALTH_XWING_MAIL_LEN, VIEW_TAG_LEN,
    XWING_PK_LEN,
};
use audren_prover::{
    digest_from_bytes, digest_to_bytes, hash_imt_leaf, hash_imt_node, imt_active_depth,
    sha256_slices, Digest, HostSha256, ImtClient, Kb, RedundantForestClient, EMPTY_IMT_NODES,
};

#[inline]
fn r_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn r_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn r_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedPoolConfig {
    pub epoch: u32,
    pub cfg_bump: u8,
    pub paused: u8,
    pub timelock_delay_slots: u64,
    pub timelock_eta_slot: u64,
    pub authority: [u8; 32],
    pub guardian: [u8; 32],
    pub pending_authority: [u8; 32],
    pub pending_action_hash: [u8; 32],
    pub active_memo_page: u32,
    pub active_ct_page: u32,
    pub min_ckpt_interval_slots: u64,
}

impl ParsedPoolConfig {
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() != POOL_CONFIG_SIZE || data[0..8] != MAGIC_CFG {
            return Err("invalid PoolConfig");
        }
        Ok(Self {
            epoch: r_u32(data, 8),
            cfg_bump: data[12],
            paused: data[13],
            timelock_delay_slots: r_u64(data, 16),
            timelock_eta_slot: r_u64(data, 24),
            authority: data[32..64].try_into().unwrap(),
            guardian: data[64..96].try_into().unwrap(),
            pending_authority: data[96..128].try_into().unwrap(),
            pending_action_hash: data[128..160].try_into().unwrap(),
            active_memo_page: r_u32(data, 160),
            active_ct_page: r_u32(data, 164),
            min_ckpt_interval_slots: r_u64(data, 168),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedCheckpointSlot {
    pub seq: u32,
    pub slot: u64,
    pub sealed_count: u8,
    pub digits: [u8; MERKLE_DEPTH_4ARY],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedCheckpointRing {
    pub epoch: u32,
    pub bump: u8,
    pub head: u8,
    pub count: u8,
    pub last_pin_slot: u64,
    pub entries: Vec<ParsedCheckpointSlot>,
}

impl ParsedCheckpointRing {
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() != CHECKPOINT_RING_SIZE || data[0..8] != MAGIC_CKPT {
            return Err("invalid CheckpointRing");
        }
        let count = data[14] as usize;
        if count > CKPT_RING_CAP {
            return Err("invalid CheckpointRing count");
        }
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let off = CKPT_RING_HDR + i * ACTIVE_CKPT_SIZE;
            let mut digits = [0u8; MERKLE_DEPTH_4ARY];
            digits.copy_from_slice(&data[off + 13..off + 13 + MERKLE_DEPTH_4ARY]);
            entries.push(ParsedCheckpointSlot {
                seq: r_u32(data, off),
                slot: r_u64(data, off + 4),
                sealed_count: data[off + 12],
                digits,
            });
            let _ = ACTIVE_CKPT_HDR;
        }
        Ok(Self {
            epoch: r_u32(data, 8),
            bump: data[12],
            head: data[13],
            count: data[14],
            last_pin_slot: r_u64(data, 16),
            entries,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedProofStateHeader {
    pub epoch: u32,
    pub suite_id: u8,
    pub flags: u8,
    pub ext_flags: u8,
    pub bump: u8,
    pub expiry_slot: u64,
    pub pub_amount: u64,
    pub relayer_fee: u64,
    pub payer: [u8; 32],
    pub proof_hash: [u8; 32],
    pub nf1: [u8; 32],
    pub nf2: [u8; 32],
    pub nonce: u64,
}

impl ParsedProofStateHeader {
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() != PROOF_STATE_SIZE || data[0..8] != MAGIC_PROOF_STATE {
            return Err("invalid ProofState");
        }
        Ok(Self {
            epoch: r_u32(data, 8),
            suite_id: data[12],
            flags: data[13],
            ext_flags: data[14],
            bump: data[15],
            expiry_slot: r_u64(data, 16),
            pub_amount: r_u64(data, 24),
            relayer_fee: r_u64(data, 32),
            payer: data[40..72].try_into().unwrap(),
            proof_hash: data[72..104].try_into().unwrap(),
            nf1: data[104..136].try_into().unwrap(),
            nf2: data[136..168].try_into().unwrap(),
            nonce: r_u64(data, 4272),
        })
    }
}

#[derive(Clone, Debug)]
pub struct ParsedMaspPool {
    pub epoch: u32,
    pub pool_bump: u8,
    pub hist_bump: u8,
    pub sealed_count: u8,
    pub is_full: bool,
    pub next_seq: u32,
    pub nf_count: u32,
    pub digits: [u8; MERKLE_DEPTH_4ARY],
    pub active_base_pos: [u32; ACTIVE_SLOTS],
    pub roots: [Digest; FOREST_SUBTREES],
}

impl ParsedMaspPool {
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() != MASP_POOL_SIZE || data[0..8] != MAGIC_POOL {
            return Err("invalid MaspPool");
        }
        let mut digits = [0u8; MERKLE_DEPTH_4ARY];
        digits.copy_from_slice(&data[20..20 + MERKLE_DEPTH_4ARY]);
        let mut active_base_pos = [0u32; ACTIVE_SLOTS];
        for (i, slot) in active_base_pos.iter_mut().enumerate() {
            *slot = r_u32(data, MASP_ACT_BP_OFF + i * 4);
        }
        let mut roots = [[Kb::ZERO; 8]; FOREST_SUBTREES];
        for (i, r) in roots.iter_mut().enumerate() {
            let off = MASP_ROOTS_OFF + i * 32;
            let raw: &[u8; 32] = data[off..off + 32].try_into().unwrap();
            *r = digest_from_bytes(raw).map_err(|_| "non-canonical forest root")?;
        }
        Ok(Self {
            epoch: r_u32(data, 8),
            pool_bump: data[12],
            hist_bump: data[13],
            sealed_count: data[14],
            is_full: data[15] != 0,
            next_seq: r_u32(data, 16),
            nf_count: r_u32(data, 32),
            digits,
            active_base_pos,
            roots,
        })
    }

    /// Number of `LeafPage` accounts (`0..=max_page`) needed to cover `0..next_seq`.
    pub fn leaf_page_count(&self) -> u32 {
        if self.next_seq == 0 {
            0
        } else {
            ((self.next_seq - 1) >> 8) + 1
        }
    }

    /// Number of `NullifierPage` accounts (`0..=max_page`) needed to cover `0..nf_count`.
    pub fn nf_page_count(&self) -> u32 {
        if self.nf_count == 0 {
            0
        } else {
            ((self.nf_count - 1) >> 8) + 1
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedImtShard {
    pub epoch: u32,
    pub shard: u8,
    pub bump: u8,
    pub next_idx: u32,
    pub root: [u8; 32],
    pub frontier: [[u8; 32]; IMT_DEPTH],
}

impl ParsedImtShard {
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() != IMT_SHARD_SIZE || data[0..8] != MAGIC_IMT {
            return Err("invalid ImtShard");
        }
        let mut frontier = [[0u8; 32]; IMT_DEPTH];
        for (k, slot) in frontier.iter_mut().enumerate() {
            let off = 64 + k * 32;
            slot.copy_from_slice(&data[off..off + 32]);
        }
        Ok(Self {
            epoch: r_u32(data, 8),
            shard: data[12],
            bump: data[13],
            next_idx: r_u32(data, 16),
            root: data[32..64].try_into().unwrap(),
            frontier,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAssetVault {
    pub epoch: u32,
    pub asset_id: [Kb; 2],
    pub asset_kind: u8,
    pub decimals: u8,
    pub vault_bump: u8,
    pub va_bump: u8,
    pub guard_enabled: bool,
    pub allow_freezable: bool,
    pub vata_bump: u8,
    pub mint_key: [u8; 32],
    pub tok_prog_key: [u8; 32],
    pub canon_vault_key: [u8; 32],
    pub min_deposit: u64,
    pub guard_max_out: u64,
    pub guard_max_single: u64,
    pub guard_window_slots: u64,
    pub win_start: u64,
    pub win_out: u64,
    pub win_in: u64,
    pub vault_tvl_cap: u64,
    pub tracked_tvl: u64,
    pub deposit_attester: [u8; 32],
}

impl ParsedAssetVault {
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() != ASSET_VAULT_SIZE || data[0..8] != MAGIC_VAULT {
            return Err("invalid AssetVault");
        }
        let a0 = r_u32(data, 12);
        let a1 = r_u32(data, 16);
        Ok(Self {
            epoch: r_u32(data, 8),
            asset_id: [Kb(a0), Kb(a1)],
            asset_kind: data[20],
            decimals: data[21],
            vault_bump: data[22],
            va_bump: data[23],
            guard_enabled: data[24] != 0,
            allow_freezable: data[25] != 0,
            vata_bump: data[26],
            mint_key: data[32..64].try_into().unwrap(),
            tok_prog_key: data[64..96].try_into().unwrap(),
            canon_vault_key: data[96..128].try_into().unwrap(),
            min_deposit: r_u64(data, 128),
            guard_max_out: r_u64(data, 136),
            guard_max_single: r_u64(data, 144),
            guard_window_slots: r_u64(data, 152),
            win_start: r_u64(data, 160),
            win_out: r_u64(data, 168),
            win_in: r_u64(data, 176),
            vault_tvl_cap: r_u64(data, 192),
            tracked_tvl: r_u64(data, 200),
            deposit_attester: data[208..240].try_into().unwrap(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedStealthDir {
    pub owner: [u8; 32],
    pub owner_pk: Digest,
    pub kem_mode: u8,
    pub bump: u8,
    pub xwing_pk: [u8; XWING_PK_LEN],
}

impl ParsedStealthDir {
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() != STEALTH_DIR_SIZE || data[0..8] != MAGIC_DIR {
            return Err("invalid StealthDir");
        }
        let pk_raw: [u8; 32] = data[40..72].try_into().unwrap();
        let owner_pk = digest_from_bytes(&pk_raw).map_err(|_| "non-canonical owner_pk")?;
        Ok(Self {
            owner: data[8..40].try_into().unwrap(),
            owner_pk,
            kem_mode: data[72],
            bump: data[73],
            xwing_pk: data[STEALTH_DIR_HDR..STEALTH_DIR_HDR + XWING_PK_LEN].try_into().unwrap(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedCardState {
    Tombstone,
    Active(Box<ParsedCardAccount>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedCardAccount {
    pub card_id: [u8; 32],
    pub wots_root: [u8; 32],
    pub asset_kind: u8,
    pub decimals: u8,
    pub card_bump: u8,
    pub next_tap: u16,
    pub mint_key: [u8; 32],
    pub tok_prog_key: [u8; 32],
    pub recovery_root: [u8; 32],
    pub reclaim_dest: [u8; 32],
    pub inactivity_slots: u64,
    pub reclaim_after_slot: u64,
    pub card_ata_key: [u8; 32],
    pub config_hash: [u8; 32],
}

impl ParsedCardState {
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() == audren_core::CARD_TOMBSTONE_SIZE && data[0..8] == MAGIC_CARD_CLOSED {
            return Ok(Self::Tombstone);
        }
        if data.len() != CARD_ACCOUNT_SIZE || data[0..8] != MAGIC_CARD {
            return Err("invalid CardAccount");
        }
        Ok(Self::Active(Box::new(ParsedCardAccount {
            card_id: data[8..40].try_into().unwrap(),
            wots_root: data[40..72].try_into().unwrap(),
            asset_kind: data[72],
            decimals: data[73],
            card_bump: data[74],
            next_tap: r_u16(data, 76),
            mint_key: data[80..112].try_into().unwrap(),
            tok_prog_key: data[112..144].try_into().unwrap(),
            recovery_root: data[144..176].try_into().unwrap(),
            reclaim_dest: data[176..208].try_into().unwrap(),
            inactivity_slots: r_u64(data, 208),
            reclaim_after_slot: r_u64(data, 216),
            card_ata_key: data[224..256].try_into().unwrap(),
            config_hash: data[256..288].try_into().unwrap(),
        })))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedDefiTicket {
    pub epoch: u32,
    pub ticket_bump: u8,
    pub escrow_bump: u8,
    pub refund_leftover: bool,
    pub n_router: u8,
    pub swap_in_amount: u64,
    pub min_out: u64,
    pub expiry_slot: u64,
    pub funded_delta: u64,
    pub nf1: [u8; 32],
    pub src_vault: [u8; 32],
    pub dst_vault: [u8; 32],
    pub escrow_src_ata: [u8; 32],
    pub escrow_dst_ata: [u8; 32],
    pub router_prog: [u8; 32],
    pub router_ix_hash: [u8; 32],
    pub router_accs_hash: [u8; 32],
}

impl ParsedDefiTicket {
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() != DEFI_TICKET_SIZE || data[0..8] != MAGIC_TKT {
            return Err("invalid DefiTicket");
        }
        Ok(Self {
            epoch: r_u32(data, 8),
            ticket_bump: data[12],
            escrow_bump: data[13],
            refund_leftover: data[14] != 0,
            n_router: data[15],
            swap_in_amount: r_u64(data, 16),
            min_out: r_u64(data, 24),
            expiry_slot: r_u64(data, 32),
            nf1: data[56..88].try_into().unwrap(),
            src_vault: data[88..120].try_into().unwrap(),
            dst_vault: data[120..152].try_into().unwrap(),
            router_prog: data[152..184].try_into().unwrap(),
            router_ix_hash: data[184..216].try_into().unwrap(),
            router_accs_hash: data[216..248].try_into().unwrap(),
            funded_delta: r_u64(data, 394),
            escrow_src_ata: data[402..434].try_into().unwrap(),
            escrow_dst_ata: data[434..466].try_into().unwrap(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactMemoEntry {
    pub global_pos: u32,
    pub flags: u8,
    pub view_tag: [u8; VIEW_TAG_LEN],
    pub payload: [u8; SELF_BACKUP_LEN],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CiphertextMailEntry {
    pub global_pos: u32,
    pub kem_mode: u8,
    pub view_tag: [u8; VIEW_TAG_LEN],
    pub mail: [u8; STEALTH_XWING_MAIL_LEN],
}

/// Deterministic 32-byte digest committing to an exact `MaspPool` snapshot `(forest_roots[256], forest_base_pos[256])`.
pub fn compute_forest_snapshot_hash(
    forest_roots: &[Digest; FOREST_SUBTREES],
    forest_base_pos: &[u32; FOREST_SUBTREES],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(FOREST_SUBTREES * 36);
    for r in forest_roots {
        buf.extend_from_slice(&digest_to_bytes(r));
    }
    for bp in forest_base_pos {
        buf.extend_from_slice(&bp.to_le_bytes());
    }
    sha256_slices(&[b"AUDR-FOREST-SNAP|", &buf])
}

/// Pure read-only verification of a Depth-30 `ImtShard` non-membership witness against an on-chain
/// `(shard_root, next_idx)` — zero state mutation, used by Mode 3 Proof Permissions!
pub fn verify_imt_non_membership_bytes(
    shard_root: &[u8; 32],
    next_idx: u32,
    nf: &[u8; 32],
    witness_bytes: &[u8],
) -> bool {
    if next_idx == 0 {
        return false;
    }
    let act_d = imt_active_depth(next_idx);
    if witness_bytes.len() != 72 + act_d * 32 {
        return false;
    }
    let low_val: [u8; 32] = witness_bytes[0..32].try_into().unwrap();
    let low_next_val: [u8; 32] = witness_bytes[32..64].try_into().unwrap();
    let low_next_idx = r_u32(witness_bytes, 64);
    let low_idx = r_u32(witness_bytes, 68);
    if low_idx >= next_idx || !(low_val < *nf && *nf < low_next_val) {
        return false;
    }
    let mut h = hash_imt_leaf(HostSha256, &low_val, &low_next_val, low_next_idx);
    for (k, &empty_node) in EMPTY_IMT_NODES.iter().enumerate().take(IMT_DEPTH) {
        let sib = if k < act_d {
            let off = 72 + k * 32;
            let mut s = [0u8; 32];
            s.copy_from_slice(&witness_bytes[off..off + 32]);
            s
        } else {
            empty_node
        };
        h = if ((low_idx >> k) & 1) == 0 {
            hash_imt_node(HostSha256, k as u8, &h, &sib)
        } else {
            hash_imt_node(HostSha256, k as u8, &sib, &h)
        };
    }
    h == *shard_root
}

/// Complete zero-indexer ledger state reconstructed purely from Solana `getMultipleAccounts` (`gMA`) page bytes.
#[derive(Clone)]
pub struct AudrenLedgerState {
    pub epoch: u32,
    pub pool: ParsedMaspPool,
    pub config: ParsedPoolConfig,
    pub forest: RedundantForestClient,
    pub leaves: Vec<Digest>,
    pub memos: Vec<CompactMemoEntry>,
    pub mails: Vec<CiphertextMailEntry>,
    pub imt_shards: HashMap<u8, ParsedImtShard>,
}

impl AudrenLedgerState {
    /// Reconstruct full state from raw `MaspPool`, `PoolConfig`, sequential `LeafPage`,
    /// optional sequential `CompactMemoPage`, and optional sequential `CiphertextPage` accounts,
    /// verifying exact bit-for-bit forest equality against on-chain `MaspPool`!
    pub fn from_gma_verified(
        pool_data: &[u8],
        cfg_data: &[u8],
        leaf_pages: &[&[u8]],
        memo_pages: &[Option<&[u8]>],
        ct_pages: &[Option<&[u8]>],
    ) -> Result<Self, &'static str> {
        let pool = ParsedMaspPool::parse(pool_data)?;
        let config = ParsedPoolConfig::parse(cfg_data)?;
        if pool.epoch != config.epoch {
            return Err("epoch mismatch between MaspPool and PoolConfig");
        }
        let epoch = pool.epoch;
        let expected_leaf_pages = pool.leaf_page_count() as usize;
        if leaf_pages.len() != expected_leaf_pages {
            return Err("incomplete LeafPage sequence");
        }

        let mut leaves = Vec::with_capacity(pool.next_seq as usize);
        for (expected_pid, d) in leaf_pages.iter().enumerate() {
            if d.len() != LEAF_PAGE_SIZE
                || d[0..8] != MAGIC_LEAF
                || r_u32(d, 8) != epoch
                || r_u32(d, 12) as usize != expected_pid
            {
                return Err("invalid LeafPage");
            }
            let count = r_u16(d, 16) as usize;
            if count > LEAF_PAGE_CAP {
                return Err("invalid LeafPage count");
            }
            let is_last = expected_pid + 1 == expected_leaf_pages;
            if !is_last && count != LEAF_PAGE_CAP {
                return Err("non-full interior LeafPage");
            }
            for s in 0..count {
                let off = LEAF_PAGE_HDR + s * 32;
                let raw: &[u8; 32] = d[off..off + 32].try_into().unwrap();
                leaves.push(digest_from_bytes(raw).map_err(|_| "non-canonical commitment")?);
            }
        }
        if leaves.len() != pool.next_seq as usize {
            return Err("LeafPage count mismatch against MaspPool.next_seq");
        }

        let forest = RedundantForestClient::from_leaf_commitments(&leaves)
            .map_err(|_| "RedundantForest reconstruction failed")?;
        if forest.state.next_seq != pool.next_seq
            || forest.state.sealed_count != pool.sealed_count
            || forest.state.digits != pool.digits
            || forest.state.active_base_pos != pool.active_base_pos
            || forest.state.roots != pool.roots
        {
            return Err("reconstructed RedundantForest mismatch against MaspPool");
        }

        let mut memos = Vec::new();
        for (expected_pid, opt_d) in memo_pages.iter().enumerate() {
            let Some(d) = opt_d else {
                if expected_pid as u32 == config.active_memo_page {
                    continue;
                }
                return Err("missing historical CompactMemoPage");
            };
            if d.len() != COMPACT_MEMO_PAGE_SIZE
                || d[0..8] != MAGIC_CMP
                || r_u32(d, 8) != epoch
                || r_u32(d, 12) as usize != expected_pid
            {
                return Err("invalid CompactMemoPage");
            }
            let count = r_u16(d, 16) as usize;
            if count > COMPACT_MEMO_CAP {
                return Err("invalid CompactMemoPage count");
            }
            for i in 0..count {
                let off = COMPACT_MEMO_HDR + i * COMPACT_MEMO_ENTRY;
                let global_pos = r_u32(d, off + 1);
                let flags = d[off + 5];
                let view_tag: [u8; VIEW_TAG_LEN] = d[off + 6..off + 9].try_into().unwrap();
                let payload: [u8; SELF_BACKUP_LEN] =
                    d[off + 9..off + 9 + SELF_BACKUP_LEN].try_into().unwrap();
                memos.push(CompactMemoEntry { global_pos, flags, view_tag, payload });
            }
        }

        let mut mails = Vec::new();
        for (expected_pid, opt_d) in ct_pages.iter().enumerate() {
            let Some(d) = opt_d else {
                if expected_pid as u32 == config.active_ct_page {
                    continue;
                }
                return Err("missing historical CiphertextPage");
            };
            if d.len() != CT_PAGE_SIZE
                || d[0..8] != MAGIC_CTP
                || r_u32(d, 8) != epoch
                || r_u32(d, 12) as usize != expected_pid
            {
                return Err("invalid CiphertextPage");
            }
            let write_off = r_u16(d, 16) as usize;
            let count = r_u16(d, 18) as usize;
            if !(CT_PAGE_HDR..=CT_PAGE_SIZE).contains(&write_off) {
                return Err("invalid CiphertextPage cursor");
            }
            let mut off = CT_PAGE_HDR;
            for _ in 0..count {
                if off + CT_REC_HDR > write_off {
                    return Err("truncated CiphertextPage record header");
                }
                let rec_len = r_u16(d, off) as usize;
                let kem_mode = d[off + 3];
                let global_pos = r_u32(d, off + 4);
                let view_tag: [u8; VIEW_TAG_LEN] = d[off + 8..off + 11].try_into().unwrap();
                if kem_mode != KEM_MODE_XWING
                    || rec_len != STEALTH_XWING_MAIL_LEN
                    || off + CT_REC_HDR + rec_len > write_off
                {
                    return Err("invalid CiphertextPage record");
                }
                let mail: [u8; STEALTH_XWING_MAIL_LEN] =
                    d[off + CT_REC_HDR..off + CT_REC_HDR + rec_len].try_into().unwrap();
                mails.push(CiphertextMailEntry { global_pos, kem_mode, view_tag, mail });
                off += CT_REC_HDR + rec_len;
            }
        }

        Ok(Self {
            epoch,
            pool,
            config,
            forest,
            leaves,
            memos,
            mails,
            imt_shards: HashMap::new(),
        })
    }

    /// Reconstruct ALL 256 Depth-30 `ImtShard` trees purely from sequential `NullifierPage` `gMA` accounts
    /// (`0..pool.nf_page_count()`), verifying exact count against `MaspPool.nf_count` and every provided
    /// on-chain `ImtShard` root & `next_idx`!
    pub fn reconstruct_imt_from_nf_pages(
        &mut self,
        nf_pages: &[&[u8]],
        imt_accounts: &[(u8, &[u8])],
    ) -> Result<(ImtClient, Vec<[u8; 32]>), &'static str> {
        let expected_pages = self.pool.nf_page_count() as usize;
        if nf_pages.len() != expected_pages {
            return Err("missing NullifierPage(s) for MaspPool.nf_count");
        }
        let mut imt = ImtClient::new();
        let mut nullifiers = Vec::with_capacity(self.pool.nf_count as usize);
        for (expected_pid, d) in nf_pages.iter().enumerate() {
            if d.len() != NF_PAGE_SIZE
                || d[0..8] != MAGIC_NF_PAGE
                || r_u32(d, 8) != self.epoch
                || r_u32(d, 12) as usize != expected_pid
            {
                return Err("invalid NullifierPage");
            }
            let count = r_u16(d, 16) as usize;
            if count > NF_PAGE_CAP {
                return Err("invalid NullifierPage count");
            }
            let is_last = expected_pid + 1 == expected_pages;
            if !is_last && count != NF_PAGE_CAP {
                return Err("non-full interior NullifierPage");
            }
            for s in 0..count {
                let off = NF_PAGE_HDR + s * 32;
                let nf: [u8; 32] = d[off..off + 32].try_into().unwrap();
                imt.insert(HostSha256, &nf).map_err(|_| "duplicate/invalid nullifier in NullifierPage")?;
                nullifiers.push(nf);
            }
        }
        if nullifiers.len() != self.pool.nf_count as usize {
            return Err("NullifierPage count mismatch against MaspPool.nf_count");
        }
        self.attach_and_verify_imt_shards(imt_accounts, Some(&imt))?;
        Ok((imt, nullifiers))
    }

    /// Attach & verify on-chain `ImtShard` account data from `gMA` against a client-side `ImtClient`.
    pub fn attach_and_verify_imt_shards(
        &mut self,
        imt_accounts: &[(u8, &[u8])],
        client_imt: Option<&ImtClient>,
    ) -> Result<(), &'static str> {
        for &(shard_id, raw) in imt_accounts {
            let parsed = ParsedImtShard::parse(raw)?;
            if parsed.epoch != self.epoch || parsed.shard != shard_id {
                return Err("ImtShard epoch/shard mismatch");
            }
            if let Some(c) = client_imt {
                let cs = &c.shards[shard_id as usize];
                if cs.next_idx() != parsed.next_idx || cs.root() != parsed.root {
                    return Err("ImtClient root/next_idx mismatch against on-chain ImtShard");
                }
            }
            self.imt_shards.insert(shard_id, parsed);
        }
        Ok(())
    }

    pub fn forest_snapshot_hash(&self) -> [u8; 32] {
        compute_forest_snapshot_hash(&self.forest.forest_roots(), &self.forest.forest_base_pos())
    }
}
