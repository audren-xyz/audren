//! Zero-Indexer `getMultipleAccounts` (`gMA`) Account Parsers & Verified Forest/IMT Sync.
//!
//! Reconstructs the `O(1)` `889,192,448`-note/epoch `RedundantForestClient` purely from sequential
//! `LeafPage` accounts (`AUDRLFP1`), parses sequential `CompactMemoPage` (`AUDRMEM1`) and
//! `CiphertextPage` (`AUDRCTP1`) accounts, and verifies exact bit-for-bit equality against on-chain
//! `MaspPool` (`AUDRMSP1`) and `ImtShard` (`AUDRIM30`) consensus state.
//!
//! # What the caller must pass
//!
//! The caller names the `epoch` it is reading: the one it derived every address from. A
//! `MaspPool` or `PoolConfig` that reports another epoch is rejected, so an endpoint cannot answer
//! a read of one epoch with the (internally consistent) accounts of another.
//!
//! Every `*_data` / page argument in this module is the **raw account data** of an account the
//! caller fetched at the canonical PDA (see [`crate::pda`]) and whose **owner is the Audren
//! program**. An address that merely holds lamports (anyone can fund any address) has zero-length
//! data and a foreign owner: it is not an Audren account and must be passed as absent
//! (`None` / zero-length), never as a page.
//!
//! # What is authenticated against what
//!
//! - `LeafPage`s: fully, against the `MaspPool` roots (every non-tail page must be full).
//! - `NullifierPage`s: fully, against the `ImtShard` root of every shard that holds a nullifier.
//! - `CompactMemoPage`s / `CiphertextPage`s: structurally (page sequence, fullness of every page
//!   below the active one and room left in the active one, strict record headers, entry positions
//!   inside the `MaspPool` snapshot) AND cryptographically over the covered prefix
//!   `[0..auth_memo_count)` / `[0..auth_ct_count)` against `PoolConfig.memo_chain_head` /
//!   `PoolConfig.ct_chain_head` when `auth_version == 1`. Uncovered active records are supplied by
//!   the RPC; a note is only ever credited when its decrypted opening reproduces the authenticated
//!   leaf commitment at its position (and on-chain commitments cannot force a sender to encrypt a
//!   usable memo).
//! - `MaspPool`, `PoolConfig` and the `ImtShard` accounts themselves are the trust anchors read
//!   from RPC: an endpoint that supplies both forged/stale anchors and matching pages is not
//!   detected here (and providers can refuse service). [`SnapshotFloors`] lets the caller reject a
//!   `MaspPool` / `PoolConfig` older than one it has already accepted for the same epoch.
//!
//! # Reading under concurrent writes
//!
//! All accounts of one call must describe the same chain state. A page or maintenance catch-up read
//! later than `MaspPool` / `PoolConfig` fails the call with [`LedgerError::InconsistentSnapshot`]
//! rather than being partially scanned. This crate performs no network I/O, so the retry is the
//! caller's: after a failed call, read BOTH `MaspPool` and `PoolConfig` again and compare their
//! bytes with the `pool_data` and `cfg_data` that were passed in.
//!
//! - Either account's bytes changed: the ledger or `PoolConfig` history state moved during the
//!   read. Fetch every account again and repeat the call, at most 4 attempts in total.
//! - Neither account's bytes changed: the failure is not a race. Do not retry; surface the error.
//!
//! [`LedgerError`] tells the three causes apart by variant, never by message text.

use std::collections::HashMap;

use audren_core::{
    ACTIVE_CKPT_SIZE, ACTIVE_SLOTS, ASSET_NATIVE_SOL, ASSET_VAULT_SIZE, CARD_ACCOUNT_SIZE,
    CHECKPOINT_RING_SIZE, CKPT_RING_CAP, CKPT_RING_HDR, COMPACT_MEMO_CAP, COMPACT_MEMO_ENTRY,
    COMPACT_MEMO_HDR, COMPACT_MEMO_PAGE_SIZE, CT_PAGE_CAP, CT_PAGE_HDR, CT_PAGE_SIZE, CT_REC_HDR,
    CT_REC_TOTAL, DEFAULT_PROGRAM_ID, DEFI_TICKET_SIZE, DOM_MAIL_CHAIN, DOM_MEMO_CHAIN,
    FOREST_SUBTREES, IMT_DEPTH, IMT_SHARD_SIZE, KEM_MODE_XWING, LEAF_PAGE_CAP, LEAF_PAGE_HDR,
    LEAF_PAGE_SIZE, MAGIC_CARD, MAGIC_CARD_CLOSED, MAGIC_CFG, MAGIC_CKPT, MAGIC_CMP, MAGIC_CTP,
    MAGIC_DIR, MAGIC_IMT, MAGIC_LEAF, MAGIC_NF_PAGE, MAGIC_POOL, MAGIC_PROOF_STATE, MAGIC_TKT,
    MAGIC_VAULT, MASP_ACT_BP_OFF, MASP_POOL_SIZE, MASP_ROOTS_OFF, MEMO_FLAG_CONTACT_CH,
    MERKLE_DEPTH_4ARY, NF_PAGE_CAP, NF_PAGE_HDR, NF_PAGE_SIZE, POOL_CFG_AUTH_CT_COUNT_OFF,
    POOL_CFG_AUTH_MEMO_COUNT_OFF, POOL_CFG_AUTH_VERSION_OFF, POOL_CFG_AUTH_VERSION_V1,
    POOL_CFG_CT_HEAD_OFF, POOL_CFG_MEMO_HEAD_OFF, POOL_CONFIG_SIZE, PROOF_STATE_SIZE,
    SELF_BACKUP_LEN, STEALTH_DIR_HDR, STEALTH_DIR_SIZE, STEALTH_XWING_MAIL_LEN, VIEW_TAG_LEN,
    XWING_PK_LEN,
};
use audren_prover::{
    build_full_base_pos, derive_asset_id, digest_from_bytes, digest_to_bytes, hash_imt_leaf, hash_imt_node,
    imt_active_depth, sha256_slices, Digest, HostSha256, ImtClient, Kb, RedundantForestClient,
    EMPTY_IMT_NODES, IMT_SHARDS, UNOCCUPIED_BASE_POS,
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

/// Copy the 32 bytes at `b[off..off + 32]` (callers have already checked the exact account length).
#[inline]
fn a32(b: &[u8], off: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&b[off..off + 32]);
    out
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

/// Rolling SHA-256 history-authentication fields stored in `PoolConfig[176..256]`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParsedPoolConfigHistory {
    pub auth_version: u8,
    pub auth_memo_count: u32,
    pub auth_ct_count: u32,
    pub memo_chain_head: [u8; 32],
    pub ct_chain_head: [u8; 32],
}

impl ParsedPoolConfigHistory {
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() != POOL_CONFIG_SIZE || data[0..8] != MAGIC_CFG {
            return Err("invalid PoolConfig");
        }
        let auth_version = data[POOL_CFG_AUTH_VERSION_OFF];
        if auth_version == 0 {
            if data[POOL_CFG_MEMO_HEAD_OFF..POOL_CONFIG_SIZE].iter().any(|&b| b != 0) {
                return Err("non-zero PoolConfig history reservation under auth_version == 0");
            }
            return Ok(Self::default());
        }
        if auth_version != POOL_CFG_AUTH_VERSION_V1 {
            return Err("unsupported PoolConfig auth_version");
        }
        if data[POOL_CFG_AUTH_VERSION_OFF + 1..POOL_CONFIG_SIZE].iter().any(|&b| b != 0) {
            return Err("non-zero PoolConfig reserved tail under auth_version == 1");
        }
        let memo_chain_head = a32(data, POOL_CFG_MEMO_HEAD_OFF);
        let ct_chain_head = a32(data, POOL_CFG_CT_HEAD_OFF);
        let auth_memo_count = r_u32(data, POOL_CFG_AUTH_MEMO_COUNT_OFF);
        let auth_ct_count = r_u32(data, POOL_CFG_AUTH_CT_COUNT_OFF);
        if auth_memo_count == 0 && memo_chain_head != [0u8; 32] {
            return Err("non-zero memo_chain_head for zero auth_memo_count");
        }
        if auth_ct_count == 0 && ct_chain_head != [0u8; 32] {
            return Err("non-zero ct_chain_head for zero auth_ct_count");
        }
        Ok(Self {
            auth_version,
            auth_memo_count,
            auth_ct_count,
            memo_chain_head,
            ct_chain_head,
        })
    }
}

/// One rolling SHA-256 history step matching the on-chain `PoolConfig` accumulator bit-for-bit:
/// `SHA256(stream_tag || program_id || (epoch_le32 || ordinal_le32) || prev_head || serialized_record)`.
#[inline]
pub fn compute_history_chain_step(
    stream_tag: &[u8],
    program_id: &[u8; 32],
    epoch: u32,
    ordinal: u32,
    prev_head: &[u8; 32],
    serialized_record: &[u8],
) -> [u8; 32] {
    let mut ep_ord = [0u8; 8];
    ep_ord[0..4].copy_from_slice(&epoch.to_le_bytes());
    ep_ord[4..8].copy_from_slice(&ordinal.to_le_bytes());
    sha256_slices(&[stream_tag, program_id, &ep_ord, prev_head, serialized_record])
}

impl ParsedPoolConfig {
    pub fn parse_with_history(data: &[u8]) -> Result<(Self, ParsedPoolConfigHistory), &'static str> {
        let history = ParsedPoolConfigHistory::parse(data)?;
        let cfg = Self {
            epoch: r_u32(data, 8),
            cfg_bump: data[12],
            paused: data[13],
            timelock_delay_slots: r_u64(data, 16),
            timelock_eta_slot: r_u64(data, 24),
            authority: a32(data, 32),
            guardian: a32(data, 64),
            pending_authority: a32(data, 96),
            pending_action_hash: a32(data, 128),
            active_memo_page: r_u32(data, 160),
            active_ct_page: r_u32(data, 164),
            min_ckpt_interval_slots: r_u64(data, 168),
        };
        Ok((cfg, history))
    }

    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        Self::parse_with_history(data).map(|(cfg, _)| cfg)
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
            payer: a32(data, 40),
            proof_hash: a32(data, 72),
            nf1: a32(data, 104),
            nf2: a32(data, 136),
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
            *r = digest_from_bytes(&a32(data, off)).map_err(|_| "non-canonical forest root")?;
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

    /// Full `256`-slot `forest_base_pos` vector (sealed slots derived from `sealed_count`, active
    /// slots copied from the account) matching the public inputs the on-chain verifier builds.
    pub fn forest_base_pos(&self) -> [u32; FOREST_SUBTREES] {
        let mut out = [UNOCCUPIED_BASE_POS; FOREST_SUBTREES];
        build_full_base_pos(&self.active_base_pos, self.sealed_count, &mut out);
        out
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
            root: a32(data, 32),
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
    /// Slot at which the current VaultGuard window started. The stored window is stale (and reads
    /// as empty for the next flow) once `now_slot >= win_start + guard_window_slots`.
    pub win_start: u64,
    /// Net outflow of the current window (outflows minus verified inflows, when positive). The
    /// guard rejects an exit that would make this exceed `guard_max_out`. At most one of
    /// `win_out` / `win_in` is non-zero.
    pub win_out: u64,
    /// Net inflow of the current window (verified inflows minus outflows, when positive): head
    /// room that later exits of the same window consume before `win_out` starts to grow.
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
            mint_key: a32(data, 32),
            tok_prog_key: a32(data, 64),
            canon_vault_key: a32(data, 96),
            min_deposit: r_u64(data, 128),
            guard_max_out: r_u64(data, 136),
            guard_max_single: r_u64(data, 144),
            guard_window_slots: r_u64(data, 152),
            win_start: r_u64(data, 160),
            win_out: r_u64(data, 168),
            win_in: r_u64(data, 176),
            vault_tvl_cap: r_u64(data, 192),
            tracked_tvl: r_u64(data, 200),
            deposit_attester: a32(data, 208),
        })
    }

    /// `true` when this vault holds `mint` (32 zero bytes for native SOL) in `epoch`.
    ///
    /// A note, receipt or threshold proof names its token only by the 62-bit `asset_id`. A second
    /// mint with the id of a well-known one takes about `2^62` hashes to find, and whoever registers
    /// it first in an epoch owns that id there. The vault stores the full mint, so check it before
    /// showing or accepting an amount as a named token. Read the vault from
    /// [`crate::pda::asset_vault_pda`]`(program, epoch, derive_asset_id(mint))`, owned by the program;
    /// when there is no such account, no note of that token exists in the epoch.
    pub fn holds_mint(&self, epoch: u32, mint: &[u8; 32]) -> bool {
        self.epoch == epoch
            && self.mint_key == *mint
            && (self.asset_kind == ASSET_NATIVE_SOL) == (*mint == [0u8; 32])
            && self.asset_id == derive_asset_id(mint)
    }
}

/// `true` when one of `vaults`, the on-chain vaults read for this check, holds `mint` in `epoch`
/// ([`ParsedAssetVault::holds_mint`]). Without a vault for the mint the answer is `false`.
pub fn asset_vaults_hold_mint(vaults: &[ParsedAssetVault], epoch: u32, mint: &[u8; 32]) -> bool {
    vaults.iter().any(|vault| vault.holds_mint(epoch, mint))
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
        let pk_raw: [u8; 32] = a32(data, 40);
        let owner_pk = digest_from_bytes(&pk_raw).map_err(|_| "non-canonical owner_pk")?;
        Ok(Self {
            owner: a32(data, 8),
            owner_pk,
            kem_mode: data[72],
            bump: data[73],
            xwing_pk: {
                let mut pk = [0u8; XWING_PK_LEN];
                pk.copy_from_slice(&data[STEALTH_DIR_HDR..STEALTH_DIR_HDR + XWING_PK_LEN]);
                pk
            },
        })
    }
}

/// State of a Spending Card PDA.
///
/// **Deciding whether a tap landed.** A tap signed for leaf `tap_index` is confirmed only by an
/// [`Active`](Self::Active) card whose `next_tap == tap_index + 1`. The program accepts any leaf
/// index at or above `next_tap` and then stores `leaf + 1`, so a higher `next_tap` means a
/// *different* tap landed (this one can no longer be submitted, and did not pay), and a lower one
/// means it has not landed yet. A [`Tombstone`](Self::Tombstone) carries no tap counter: a closed
/// card is no evidence that any particular tap was paid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedCardState {
    /// The card was closed (cold reclaim). The PDA is permanently retired.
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
    /// Lowest one-time leaf index the program still accepts; `leaf + 1` of the last tap that landed.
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
            card_id: a32(data, 8),
            wots_root: a32(data, 40),
            asset_kind: data[72],
            decimals: data[73],
            card_bump: data[74],
            next_tap: r_u16(data, 76),
            mint_key: a32(data, 80),
            tok_prog_key: a32(data, 112),
            recovery_root: a32(data, 144),
            reclaim_dest: a32(data, 176),
            inactivity_slots: r_u64(data, 208),
            reclaim_after_slot: r_u64(data, 216),
            card_ata_key: a32(data, 224),
            config_hash: a32(data, 256),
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
            nf1: a32(data, 56),
            src_vault: a32(data, 88),
            dst_vault: a32(data, 120),
            router_prog: a32(data, 152),
            router_ix_hash: a32(data, 184),
            router_accs_hash: a32(data, 216),
            funded_delta: r_u64(data, 394),
            escrow_src_ata: a32(data, 402),
            escrow_dst_ata: a32(data, 434),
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
    let low_val: [u8; 32] = a32(witness_bytes, 0);
    let low_next_val: [u8; 32] = a32(witness_bytes, 32);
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

/// Why a set of fetched accounts was not accepted as a ledger snapshot.
///
/// The variant is the contract; the carried text only names the check that failed (for logs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LedgerError {
    /// One account is not what its address must hold (size, magic, epoch, page id, a count above
    /// the page capacity, a non-canonical value, a duplicated nullifier or shard), or a page list
    /// does not have the length the supplied `MaspPool` / `PoolConfig` dictate. No chain state
    /// produces this; reading again returns the same result unless the endpoint changes its answer.
    Malformed(&'static str),
    /// Every account is well formed, but together they do not describe one chain state: pages
    /// disagree with the `MaspPool` / `PoolConfig` counters, roots, or rolling history heads, a
    /// page below the active one is not full or is missing, an entry points past
    /// `MaspPool.next_seq`, or a shard that holds nullifiers has no matching `ImtShard` account.
    /// This is what a write or history catch-up landing between two reads looks like; it is also
    /// what an endpoint withholding or substituting pages looks like. The two are told apart by
    /// re-reading BOTH `MaspPool` and `PoolConfig`: changed bytes in either account mean a race
    /// (fetch everything again), unchanged bytes in both mean the endpoint is serving an impossible
    /// set (stop).
    InconsistentSnapshot(&'static str),
    /// The snapshot is older than one the caller has already accepted for this epoch
    /// ([`SnapshotFloors`]): a rolled-back or lagging endpoint.
    StaleBelowFloor(&'static str),
}

impl LedgerError {
    /// Name of the check that failed.
    pub fn check(&self) -> &'static str {
        match self {
            Self::Malformed(m) | Self::InconsistentSnapshot(m) | Self::StaleBelowFloor(m) => m,
        }
    }
}

impl core::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let kind = match self {
            Self::Malformed(_) => "malformed account",
            Self::InconsistentSnapshot(_) => "inconsistent snapshot",
            Self::StaleBelowFloor(_) => "stale snapshot",
        };
        write!(f, "{kind}: {}", self.check())
    }
}

impl std::error::Error for LedgerError {}

use LedgerError::{InconsistentSnapshot as Inconsistent, Malformed, StaleBelowFloor as Stale};

/// The highest ledger counters a caller has accepted for one epoch, persisted by the caller and
/// passed back on the next read of that epoch.
///
/// `MaspPool.next_seq`, `MaspPool.nf_count`, `PoolConfig.active_memo_page` and
/// `PoolConfig.active_ct_page` only ever grow within an epoch. A snapshot of the same epoch with
/// any of them below the stored value is older than state the caller already saw, and is rejected
/// with [`LedgerError::StaleBelowFloor`]: the endpoint cannot roll the caller back, nor serve an
/// old `PoolConfig` to cut the memo or mail page list short.
///
/// All four counters restart with every epoch. The bounds therefore apply only when the epoch
/// being read equals [`Self::epoch`]; any other epoch is read without bounds, so the first read of
/// a new epoch is never rejected because of the previous epoch's counters. Store one value per
/// `(cluster, program, epoch)`.
///
/// `SnapshotFloors::default()` (all zero) bounds nothing: the first read of a fresh install.
/// After every accepted read, persist [`AudrenLedgerState::floors`] in its place.
///
/// Record floors only from reads at `finalized` commitment. Counters taken from a `processed` or
/// `confirmed` read that the cluster later rolls back are ahead of the canonical chain, which then
/// looks stale until it has passed that point.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SnapshotFloors {
    /// Epoch the four bounds were recorded in.
    pub epoch: u32,
    pub min_next_seq: u32,
    pub min_nf_count: u32,
    pub min_active_memo_page: u32,
    pub min_active_ct_page: u32,
}

impl SnapshotFloors {
    /// The floors to persist after a read that authenticated only the `MaspPool`
    /// ([`verify_leaf_pages`]): the pool's two counters, with the page floors of `self` carried
    /// over when they were recorded for the same epoch.
    pub fn advanced_to(&self, pool: &ParsedMaspPool) -> Self {
        let same_epoch = self.epoch == pool.epoch;
        Self {
            epoch: pool.epoch,
            min_next_seq: pool.next_seq,
            min_nf_count: pool.nf_count,
            min_active_memo_page: if same_epoch { self.min_active_memo_page } else { 0 },
            min_active_ct_page: if same_epoch { self.min_active_ct_page } else { 0 },
        }
    }

    fn check_pool(&self, pool: &ParsedMaspPool) -> Result<(), LedgerError> {
        if pool.epoch != self.epoch {
            return Ok(());
        }
        if pool.next_seq < self.min_next_seq {
            return Err(Stale("MaspPool.next_seq is behind min_next_seq"));
        }
        if pool.nf_count < self.min_nf_count {
            return Err(Stale("MaspPool.nf_count is behind min_nf_count"));
        }
        Ok(())
    }

    fn check_config(&self, config: &ParsedPoolConfig) -> Result<(), LedgerError> {
        if config.epoch != self.epoch {
            return Ok(());
        }
        if config.active_memo_page < self.min_active_memo_page {
            return Err(Stale("PoolConfig.active_memo_page is behind min_active_memo_page"));
        }
        if config.active_ct_page < self.min_active_ct_page {
            return Err(Stale("PoolConfig.active_ct_page is behind min_active_ct_page"));
        }
        Ok(())
    }
}

/// `true` when a fetched account slot holds no Audren page: either the address has no account
/// (`None`) or it only holds lamports (zero-length data, not owned by the program).
#[inline]
fn page_is_absent(page: Option<&[u8]>) -> bool {
    page.is_none_or(|d| d.is_empty())
}

/// Authenticate the complete ordered `LeafPage` sequence (`0..pool.leaf_page_count()`) against the
/// forest state committed in `MaspPool`, returning every note commitment in `global_pos` order
/// plus the reconstructed forest.
///
/// - `epoch`: the epoch the caller derived the addresses from; a `MaspPool` of another epoch is
///   [`LedgerError::Malformed`].
/// - `pool_data`: raw data of the program-owned `MaspPool` PDA.
/// - `leaf_pages`: raw data of the program-owned `LeafPage` PDAs `0, 1, 2, …` in order, exactly
///   `pool.leaf_page_count()` of them.
/// - `floors`: only `min_next_seq` / `min_nf_count` are checked here (no `PoolConfig` is read);
///   persist [`SnapshotFloors::advanced_to`] of the returned pool afterwards.
pub fn verify_leaf_pages(
    epoch: u32,
    pool_data: &[u8],
    leaf_pages: &[&[u8]],
    floors: SnapshotFloors,
) -> Result<(ParsedMaspPool, RedundantForestClient, Vec<Digest>), LedgerError> {
    let pool = ParsedMaspPool::parse(pool_data).map_err(Malformed)?;
    if pool.epoch != epoch {
        return Err(Malformed(POOL_OF_ANOTHER_EPOCH));
    }
    floors.check_pool(&pool)?;
    let (forest, leaves) = authenticate_leaf_pages(&pool, leaf_pages)?;
    Ok((pool, forest, leaves))
}

const POOL_OF_ANOTHER_EPOCH: &str = "MaspPool reports a different epoch than the one requested";
const CONFIG_OF_ANOTHER_EPOCH: &str = "PoolConfig reports a different epoch than the one requested";

fn authenticate_leaf_pages(
    pool: &ParsedMaspPool,
    leaf_pages: &[&[u8]],
) -> Result<(RedundantForestClient, Vec<Digest>), LedgerError> {
    let expected_leaf_pages = pool.leaf_page_count() as usize;
    if leaf_pages.len() != expected_leaf_pages {
        return Err(Malformed("incomplete LeafPage sequence"));
    }
    let mut leaves = Vec::with_capacity(leaf_pages.len() * LEAF_PAGE_CAP);
    for (expected_pid, d) in leaf_pages.iter().enumerate() {
        // The program creates a page with the first leaf it holds, so an address the pool counts
        // on and that has no data yet was read from an older state than the pool.
        if d.is_empty() {
            return Err(Inconsistent("missing LeafPage"));
        }
        if d.len() != LEAF_PAGE_SIZE
            || d[0..8] != MAGIC_LEAF
            || r_u32(d, 8) != pool.epoch
            || r_u32(d, 12) as usize != expected_pid
        {
            return Err(Malformed("invalid LeafPage"));
        }
        let count = r_u16(d, 16) as usize;
        if count > LEAF_PAGE_CAP {
            return Err(Malformed("invalid LeafPage count"));
        }
        let is_last = expected_pid + 1 == expected_leaf_pages;
        if !is_last && count != LEAF_PAGE_CAP {
            return Err(Inconsistent("non-full interior LeafPage"));
        }
        for s in 0..count {
            let off = LEAF_PAGE_HDR + s * 32;
            let mut raw = [0u8; 32];
            raw.copy_from_slice(&d[off..off + 32]);
            leaves.push(digest_from_bytes(&raw).map_err(|_| Malformed("non-canonical commitment"))?);
        }
    }
    if leaves.len() != pool.next_seq as usize {
        return Err(Inconsistent("LeafPage count mismatch against MaspPool.next_seq"));
    }
    let forest = RedundantForestClient::from_leaf_commitments(&leaves)
        .map_err(|_| Malformed("RedundantForest reconstruction failed"))?;
    if forest.state.next_seq != pool.next_seq
        || forest.state.sealed_count != pool.sealed_count
        || forest.state.digits != pool.digits
        || forest.state.active_base_pos != pool.active_base_pos
        || forest.state.roots != pool.roots
    {
        return Err(Inconsistent("reconstructed RedundantForest mismatch against MaspPool"));
    }
    Ok((forest, leaves))
}

/// Number of pages a strictly sequential page family must list: `0..=active_page`.
fn expected_page_list_len(active_page: u32) -> Result<usize, LedgerError> {
    (active_page as usize).checked_add(1).ok_or(Malformed("active page index overflow"))
}

fn parse_memo_pages(
    program_id: &[u8; 32],
    pool: &ParsedMaspPool,
    config: &ParsedPoolConfig,
    history: &ParsedPoolConfigHistory,
    memo_pages: &[Option<&[u8]>],
) -> Result<Vec<CompactMemoEntry>, LedgerError> {
    if memo_pages.len() != expected_page_list_len(config.active_memo_page)? {
        return Err(Malformed("CompactMemoPage list must hold exactly pages 0..=active_memo_page"));
    }
    let active = config.active_memo_page as usize;
    let mut memos = Vec::new();
    let mut chain_head = [0u8; 32];
    let mut ordinal: u32 = 0;
    for (pid, page) in memo_pages.iter().enumerate() {
        if page_is_absent(*page) {
            if pid == active {
                continue;
            }
            return Err(Inconsistent("missing historical CompactMemoPage"));
        }
        let d = page.unwrap_or_default();
        if d.len() != COMPACT_MEMO_PAGE_SIZE
            || d[0..8] != MAGIC_CMP
            || r_u32(d, 8) != pool.epoch
            || r_u32(d, 12) as usize != pid
        {
            return Err(Malformed("invalid CompactMemoPage"));
        }
        let count = r_u16(d, 16) as usize;
        if count > COMPACT_MEMO_CAP {
            return Err(Malformed("invalid CompactMemoPage count"));
        }
        if pid < active && count != COMPACT_MEMO_CAP {
            return Err(Inconsistent("non-full CompactMemoPage below active_memo_page"));
        }
        // The program advances `active_memo_page` in the very instruction that fills a page, so no
        // chain state has a full active page: this `PoolConfig` is older than the page, and the
        // entries of every later page would be missing from the result.
        if pid == active && count == COMPACT_MEMO_CAP {
            return Err(Inconsistent("full CompactMemoPage at active_memo_page (PoolConfig older than the page)"));
        }
        for i in 0..count {
            let off = COMPACT_MEMO_HDR + i * COMPACT_MEMO_ENTRY;
            if d[off] != 0 || d[off + 5] > MEMO_FLAG_CONTACT_CH {
                return Err(Malformed("invalid CompactMemoPage entry header"));
            }
            let global_pos = r_u32(d, off + 1);
            if global_pos >= pool.next_seq {
                return Err(Inconsistent("CompactMemoPage entry at or beyond MaspPool.next_seq"));
            }
            if history.auth_version == POOL_CFG_AUTH_VERSION_V1 && ordinal < history.auth_memo_count {
                chain_head = compute_history_chain_step(
                    DOM_MEMO_CHAIN,
                    program_id,
                    pool.epoch,
                    ordinal,
                    &chain_head,
                    &d[off..off + COMPACT_MEMO_ENTRY],
                );
            }
            ordinal = ordinal
                .checked_add(1)
                .ok_or(Malformed("CompactMemoPage ordinal overflow"))?;
            let mut view_tag = [0u8; VIEW_TAG_LEN];
            view_tag.copy_from_slice(&d[off + 6..off + 9]);
            let mut payload = [0u8; SELF_BACKUP_LEN];
            payload.copy_from_slice(&d[off + 9..off + 9 + SELF_BACKUP_LEN]);
            memos.push(CompactMemoEntry { global_pos, flags: d[off + 5], view_tag, payload });
        }
    }
    if history.auth_memo_count > ordinal {
        return Err(Inconsistent("PoolConfig.auth_memo_count exceeds observed CompactMemoPage entries"));
    }
    if history.auth_version == POOL_CFG_AUTH_VERSION_V1
        && history.auth_memo_count > 0
        && chain_head != history.memo_chain_head
    {
        return Err(Inconsistent("CompactMemoPage rolling SHA-256 chain head mismatch"));
    }
    Ok(memos)
}

fn parse_ct_pages(
    program_id: &[u8; 32],
    pool: &ParsedMaspPool,
    config: &ParsedPoolConfig,
    history: &ParsedPoolConfigHistory,
    ct_pages: &[Option<&[u8]>],
) -> Result<Vec<CiphertextMailEntry>, LedgerError> {
    if ct_pages.len() != expected_page_list_len(config.active_ct_page)? {
        return Err(Malformed("CiphertextPage list must hold exactly pages 0..=active_ct_page"));
    }
    let active = config.active_ct_page as usize;
    let mut mails = Vec::new();
    let mut chain_head = [0u8; 32];
    let mut ordinal: u32 = 0;
    for (pid, page) in ct_pages.iter().enumerate() {
        if page_is_absent(*page) {
            if pid == active {
                continue;
            }
            return Err(Inconsistent("missing historical CiphertextPage"));
        }
        let d = page.unwrap_or_default();
        if d.len() != CT_PAGE_SIZE
            || d[0..8] != MAGIC_CTP
            || r_u32(d, 8) != pool.epoch
            || r_u32(d, 12) as usize != pid
        {
            return Err(Malformed("invalid CiphertextPage"));
        }
        let write_off = r_u16(d, 16) as usize;
        let count = r_u16(d, 18) as usize;
        if !(CT_PAGE_HDR..=CT_PAGE_SIZE).contains(&write_off) || count > CT_PAGE_CAP {
            return Err(Malformed("invalid CiphertextPage cursor"));
        }
        let has_room = write_off + CT_REC_TOTAL <= CT_PAGE_SIZE;
        if pid < active && has_room {
            return Err(Inconsistent("CiphertextPage below active_ct_page still has room"));
        }
        // Same rule as for memo pages: `active_ct_page` moves on with the record that leaves no
        // room for another one.
        if pid == active && !has_room {
            return Err(Inconsistent("CiphertextPage at active_ct_page has no room (PoolConfig older than the page)"));
        }
        let mut off = CT_PAGE_HDR;
        for _ in 0..count {
            if off + CT_REC_HDR > write_off {
                return Err(Malformed("truncated CiphertextPage record header"));
            }
            let rec_len = r_u16(d, off) as usize;
            let tree_idx = d[off + 2];
            let kem_mode = d[off + 3];
            let global_pos = r_u32(d, off + 4);
            let pad = d[off + 11];
            if tree_idx != 0
                || kem_mode != KEM_MODE_XWING
                || rec_len != STEALTH_XWING_MAIL_LEN
                || pad != 0
                || off + CT_REC_HDR + rec_len > write_off
                || d[off + 8..off + 11] != d[off + CT_REC_HDR + 1_120..off + CT_REC_HDR + 1_123]
            {
                return Err(Malformed("invalid CiphertextPage record"));
            }
            if global_pos >= pool.next_seq {
                return Err(Inconsistent("CiphertextPage record at or beyond MaspPool.next_seq"));
            }
            if history.auth_version == POOL_CFG_AUTH_VERSION_V1 && ordinal < history.auth_ct_count {
                chain_head = compute_history_chain_step(
                    DOM_MAIL_CHAIN,
                    program_id,
                    pool.epoch,
                    ordinal,
                    &chain_head,
                    &d[off..off + CT_REC_TOTAL],
                );
            }
            ordinal = ordinal
                .checked_add(1)
                .ok_or(Malformed("CiphertextPage ordinal overflow"))?;
            let mut view_tag = [0u8; VIEW_TAG_LEN];
            view_tag.copy_from_slice(&d[off + 8..off + 11]);
            let mut mail = [0u8; STEALTH_XWING_MAIL_LEN];
            mail.copy_from_slice(&d[off + CT_REC_HDR..off + CT_REC_HDR + rec_len]);
            mails.push(CiphertextMailEntry { global_pos, kem_mode, view_tag, mail });
            off += CT_REC_HDR + rec_len;
        }
        // The program writes records back to back up to the cursor, so `count` records end
        // exactly at `write_off`; a lowered `count` cannot hide trailing records.
        if off != write_off {
            return Err(Malformed("CiphertextPage record count does not match its write cursor"));
        }
    }
    if history.auth_ct_count > ordinal {
        return Err(Inconsistent("PoolConfig.auth_ct_count exceeds observed CiphertextPage entries"));
    }
    if history.auth_version == POOL_CFG_AUTH_VERSION_V1
        && history.auth_ct_count > 0
        && chain_head != history.ct_chain_head
    {
        return Err(Inconsistent("CiphertextPage rolling SHA-256 chain head mismatch"));
    }
    Ok(mails)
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
    /// Reconstruct the ledger from one consistent snapshot of raw program-owned account data.
    ///
    /// - `epoch`: the epoch the caller derived every address from. Accounts that report another
    ///   epoch are [`LedgerError::Malformed`].
    /// - `pool_data` / `cfg_data`: the `MaspPool` and `PoolConfig` PDAs of that epoch.
    /// - `leaf_pages`: `LeafPage` PDAs `0..pool.leaf_page_count()` in order; authenticated
    ///   bit-for-bit against the `MaspPool` forest (every non-tail page must be full).
    /// - `memo_pages`: exactly `config.active_memo_page + 1` slots, one per `CompactMemoPage` PDA
    ///   `0..=active_memo_page`. Every page below `active_memo_page` must exist and hold exactly
    ///   `COMPACT_MEMO_CAP` entries, and the active page must hold fewer (a full active page means
    ///   `cfg_data` is older than the page). Only the active slot may be absent (`None` or
    ///   zero-length: the page PDA has not been initialised by the program yet).
    /// - `ct_pages`: exactly `config.active_ct_page + 1` slots with the same rules; every page
    ///   below `active_ct_page` must have no room left for another X-Wing mail record, and the
    ///   active page must have room.
    /// - `floors`: the value [`Self::floors`] returned for the caller's previous accepted read of
    ///   this epoch (`SnapshotFloors::default()` on the first read).
    ///
    /// Every memo and mail entry must reference a `global_pos < pool.next_seq`. A violation means
    /// the pages and the `MaspPool` were not read from the same chain state, so the call fails
    /// rather than scanning entries whose commitment cannot be checked. See the module
    /// documentation for when a failed call is worth repeating.
    pub fn from_gma_verified(
        epoch: u32,
        pool_data: &[u8],
        cfg_data: &[u8],
        leaf_pages: &[&[u8]],
        memo_pages: &[Option<&[u8]>],
        ct_pages: &[Option<&[u8]>],
        floors: SnapshotFloors,
    ) -> Result<Self, LedgerError> {
        Self::from_gma_verified_for_program(
            &DEFAULT_PROGRAM_ID,
            epoch,
            pool_data,
            cfg_data,
            leaf_pages,
            memo_pages,
            ct_pages,
            floors,
        )
    }

    /// Program-aware variant of [`Self::from_gma_verified`] for custom deployments whose rolling
    /// SHA-256 memo/mail history chains are bound to `program_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_gma_verified_for_program(
        program_id: &[u8; 32],
        epoch: u32,
        pool_data: &[u8],
        cfg_data: &[u8],
        leaf_pages: &[&[u8]],
        memo_pages: &[Option<&[u8]>],
        ct_pages: &[Option<&[u8]>],
        floors: SnapshotFloors,
    ) -> Result<Self, LedgerError> {
        let pool = ParsedMaspPool::parse(pool_data).map_err(Malformed)?;
        let (config, history) = ParsedPoolConfig::parse_with_history(cfg_data).map_err(Malformed)?;
        if pool.epoch != epoch {
            return Err(Malformed(POOL_OF_ANOTHER_EPOCH));
        }
        if config.epoch != epoch {
            return Err(Malformed(CONFIG_OF_ANOTHER_EPOCH));
        }
        floors.check_pool(&pool)?;
        floors.check_config(&config)?;
        let (forest, leaves) = authenticate_leaf_pages(&pool, leaf_pages)?;
        let memos = parse_memo_pages(program_id, &pool, &config, &history, memo_pages)?;
        let mails = parse_ct_pages(program_id, &pool, &config, &history, ct_pages)?;
        Ok(Self {
            epoch: pool.epoch,
            pool,
            config,
            forest,
            leaves,
            memos,
            mails,
            imt_shards: HashMap::new(),
        })
    }

    /// Reconstruct all 256 Depth-30 `ImtShard` trees from the complete ordered `NullifierPage`
    /// sequence and authenticate the result against on-chain `ImtShard` roots, returning the
    /// client IMT (for non-membership witnesses) and the authenticated spent-nullifier list.
    ///
    /// - `nf_pages`: raw data of the program-owned `NullifierPage` PDAs
    ///   `0..pool.nf_page_count()` in order (every non-tail page must be full; the total must
    ///   equal `MaspPool.nf_count`).
    /// - `imt_accounts`: `(shard_id, raw account data)` of the program-owned `ImtShard` PDAs.
    ///   **Every shard that holds at least one nullifier must be present** and must match the
    ///   reconstructed `(root, next_idx)`; a shard with no nullifier may be omitted (the program
    ///   creates shard accounts lazily). Entries with zero-length data are uninitialised
    ///   addresses and are treated as absent.
    ///
    /// Without this requirement an RPC endpoint could hide a shard account and substitute the
    /// nullifiers of that shard, making spent notes look unspent. The check authenticates the
    /// pages against the supplied `ImtShard` accounts; those accounts are a trust anchor.
    ///
    /// **Deciding whether a spend landed.** A note's nullifier in the returned list proves that
    /// the note was spent, not which transaction spent it: every spend of the same note (a retry,
    /// a competing wallet instance, a different recipient or amount) produces the same nullifier.
    /// Treat a submitted operation as settled only when its input nullifier is in this list *and*
    /// one of the output commitments that operation created is in [`Self::leaves`]. An operation
    /// with no output commitment (a full exit without change) has no such witness; confirm it by
    /// its transaction signature status instead.
    pub fn reconstruct_imt_from_nf_pages(
        &mut self,
        nf_pages: &[&[u8]],
        imt_accounts: &[(u8, &[u8])],
    ) -> Result<(ImtClient, Vec<[u8; 32]>), LedgerError> {
        let expected_pages = self.pool.nf_page_count() as usize;
        if nf_pages.len() != expected_pages {
            return Err(Malformed("missing NullifierPage(s) for MaspPool.nf_count"));
        }
        let mut imt = ImtClient::new();
        let mut nullifiers = Vec::with_capacity(nf_pages.len() * NF_PAGE_CAP);
        for (expected_pid, d) in nf_pages.iter().enumerate() {
            if d.is_empty() {
                return Err(Inconsistent("missing NullifierPage"));
            }
            if d.len() != NF_PAGE_SIZE
                || d[0..8] != MAGIC_NF_PAGE
                || r_u32(d, 8) != self.epoch
                || r_u32(d, 12) as usize != expected_pid
            {
                return Err(Malformed("invalid NullifierPage"));
            }
            let count = r_u16(d, 16) as usize;
            if count > NF_PAGE_CAP {
                return Err(Malformed("invalid NullifierPage count"));
            }
            let is_last = expected_pid + 1 == expected_pages;
            if !is_last && count != NF_PAGE_CAP {
                return Err(Inconsistent("non-full interior NullifierPage"));
            }
            for s in 0..count {
                let off = NF_PAGE_HDR + s * 32;
                let mut nf = [0u8; 32];
                nf.copy_from_slice(&d[off..off + 32]);
                imt.insert(HostSha256, &nf).map_err(|_| Malformed("duplicate/invalid nullifier in NullifierPage"))?;
                nullifiers.push(nf);
            }
        }
        if nullifiers.len() != self.pool.nf_count as usize {
            return Err(Inconsistent("NullifierPage count mismatch against MaspPool.nf_count"));
        }
        self.verify_imt_shards(imt_accounts, &imt)?;
        Ok((imt, nullifiers))
    }

    /// Check every supplied `ImtShard` account against the reconstructed client IMT and require
    /// an account for every shard the reconstruction populated.
    fn verify_imt_shards(
        &mut self,
        imt_accounts: &[(u8, &[u8])],
        client_imt: &ImtClient,
    ) -> Result<(), LedgerError> {
        let mut authenticated = [false; IMT_SHARDS];
        let mut parsed_shards = HashMap::new();
        for &(shard_id, raw) in imt_accounts {
            if raw.is_empty() {
                continue;
            }
            let parsed = ParsedImtShard::parse(raw).map_err(Malformed)?;
            if parsed.epoch != self.epoch || parsed.shard != shard_id {
                return Err(Malformed("ImtShard epoch/shard mismatch"));
            }
            if authenticated[shard_id as usize] {
                return Err(Malformed("duplicate ImtShard account"));
            }
            let cs = &client_imt.shards[shard_id as usize];
            if cs.next_idx() != parsed.next_idx || cs.root() != parsed.root {
                return Err(Inconsistent("NullifierPage reconstruction mismatch against on-chain ImtShard"));
            }
            authenticated[shard_id as usize] = true;
            parsed_shards.insert(shard_id, parsed);
        }
        for (shard_id, shard) in client_imt.shards.iter().enumerate() {
            if shard.next_idx() > 1 && !authenticated[shard_id] {
                return Err(Inconsistent("missing ImtShard account for a shard that holds nullifiers"));
            }
        }
        self.imt_shards = parsed_shards;
        Ok(())
    }

    /// The counters of this accepted snapshot, to persist and pass as `floors` on the next read
    /// of the same epoch.
    pub fn floors(&self) -> SnapshotFloors {
        SnapshotFloors {
            epoch: self.epoch,
            min_next_seq: self.pool.next_seq,
            min_nf_count: self.pool.nf_count,
            min_active_memo_page: self.config.active_memo_page,
            min_active_ct_page: self.config.active_ct_page,
        }
    }

    pub fn forest_snapshot_hash(&self) -> [u8; 32] {
        compute_forest_snapshot_hash(&self.forest.forest_roots(), &self.forest.forest_base_pos())
    }
}

/// Byte-exact builders for the on-chain account layouts, used by the unit tests of this crate to
/// play the role of an RPC endpoint (honest or hostile).
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use audren_core::{IMT_SHARD_SIZE, MASP_POOL_SIZE, POOL_CONFIG_SIZE};
    use audren_prover::{digest_from_seed, ImtShardClient};

    pub fn test_digest(i: u32) -> Digest {
        digest_from_seed(HostSha256, b"TEST-LEAF|", &i.to_le_bytes())
    }

    pub fn test_nullifier(i: u32) -> [u8; 32] {
        sha256_slices(&[b"TEST-NF|", &i.to_le_bytes()])
    }

    pub fn pool_bytes(epoch: u32, forest: &RedundantForestClient, nf_count: u32) -> Vec<u8> {
        let mut d = vec![0u8; MASP_POOL_SIZE];
        d[0..8].copy_from_slice(&MAGIC_POOL);
        d[8..12].copy_from_slice(&epoch.to_le_bytes());
        d[14] = forest.state.sealed_count;
        d[16..20].copy_from_slice(&forest.state.next_seq.to_le_bytes());
        d[20..20 + MERKLE_DEPTH_4ARY].copy_from_slice(&forest.state.digits);
        d[32..36].copy_from_slice(&nf_count.to_le_bytes());
        for (i, bp) in forest.state.active_base_pos.iter().enumerate() {
            d[MASP_ACT_BP_OFF + i * 4..MASP_ACT_BP_OFF + i * 4 + 4].copy_from_slice(&bp.to_le_bytes());
        }
        for (i, r) in forest.state.roots.iter().enumerate() {
            d[MASP_ROOTS_OFF + i * 32..MASP_ROOTS_OFF + (i + 1) * 32].copy_from_slice(&digest_to_bytes(r));
        }
        d
    }

    pub fn cfg_bytes(epoch: u32, active_memo_page: u32, active_ct_page: u32) -> Vec<u8> {
        let mut d = vec![0u8; POOL_CONFIG_SIZE];
        d[0..8].copy_from_slice(&MAGIC_CFG);
        d[8..12].copy_from_slice(&epoch.to_le_bytes());
        d[160..164].copy_from_slice(&active_memo_page.to_le_bytes());
        d[164..168].copy_from_slice(&active_ct_page.to_le_bytes());
        d
    }

    pub fn leaf_pages(epoch: u32, leaves: &[Digest]) -> Vec<Vec<u8>> {
        leaves
            .chunks(LEAF_PAGE_CAP)
            .enumerate()
            .map(|(pid, chunk)| {
                let mut d = vec![0u8; LEAF_PAGE_SIZE];
                d[0..8].copy_from_slice(&MAGIC_LEAF);
                d[8..12].copy_from_slice(&epoch.to_le_bytes());
                d[12..16].copy_from_slice(&(pid as u32).to_le_bytes());
                d[16..18].copy_from_slice(&(chunk.len() as u16).to_le_bytes());
                for (s, cm) in chunk.iter().enumerate() {
                    d[LEAF_PAGE_HDR + s * 32..LEAF_PAGE_HDR + (s + 1) * 32].copy_from_slice(&digest_to_bytes(cm));
                }
                d
            })
            .collect()
    }

    pub fn memo_page(epoch: u32, pid: u32, entries: &[CompactMemoEntry]) -> Vec<u8> {
        let mut d = vec![0u8; COMPACT_MEMO_PAGE_SIZE];
        d[0..8].copy_from_slice(&MAGIC_CMP);
        d[8..12].copy_from_slice(&epoch.to_le_bytes());
        d[12..16].copy_from_slice(&pid.to_le_bytes());
        d[16..18].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        for (i, e) in entries.iter().enumerate() {
            let off = COMPACT_MEMO_HDR + i * COMPACT_MEMO_ENTRY;
            d[off + 1..off + 5].copy_from_slice(&e.global_pos.to_le_bytes());
            d[off + 5] = e.flags;
            d[off + 6..off + 9].copy_from_slice(&e.view_tag);
            d[off + 9..off + 9 + SELF_BACKUP_LEN].copy_from_slice(&e.payload);
        }
        d
    }

    pub fn ct_page(epoch: u32, pid: u32, mails: &[CiphertextMailEntry]) -> Vec<u8> {
        let mut d = vec![0u8; CT_PAGE_SIZE];
        d[0..8].copy_from_slice(&MAGIC_CTP);
        d[8..12].copy_from_slice(&epoch.to_le_bytes());
        d[12..16].copy_from_slice(&pid.to_le_bytes());
        let mut off = CT_PAGE_HDR;
        for m in mails {
            d[off..off + 2].copy_from_slice(&(STEALTH_XWING_MAIL_LEN as u16).to_le_bytes());
            d[off + 3] = m.kem_mode;
            d[off + 4..off + 8].copy_from_slice(&m.global_pos.to_le_bytes());
            d[off + 8..off + 11].copy_from_slice(&m.view_tag);
            d[off + CT_REC_HDR..off + CT_REC_HDR + STEALTH_XWING_MAIL_LEN].copy_from_slice(&m.mail);
            off += CT_REC_HDR + STEALTH_XWING_MAIL_LEN;
        }
        d[16..18].copy_from_slice(&(off as u16).to_le_bytes());
        d[18..20].copy_from_slice(&(mails.len() as u16).to_le_bytes());
        d
    }

    pub fn nf_pages(epoch: u32, nullifiers: &[[u8; 32]]) -> Vec<Vec<u8>> {
        nullifiers
            .chunks(NF_PAGE_CAP)
            .enumerate()
            .map(|(pid, chunk)| {
                let mut d = vec![0u8; NF_PAGE_SIZE];
                d[0..8].copy_from_slice(&MAGIC_NF_PAGE);
                d[8..12].copy_from_slice(&epoch.to_le_bytes());
                d[12..16].copy_from_slice(&(pid as u32).to_le_bytes());
                d[16..18].copy_from_slice(&(chunk.len() as u16).to_le_bytes());
                for (s, nf) in chunk.iter().enumerate() {
                    d[NF_PAGE_HDR + s * 32..NF_PAGE_HDR + (s + 1) * 32].copy_from_slice(nf);
                }
                d
            })
            .collect()
    }

    pub fn imt_shard_bytes(epoch: u32, shard: u8, client: &ImtShardClient) -> Vec<u8> {
        let mut d = vec![0u8; IMT_SHARD_SIZE];
        d[0..8].copy_from_slice(&MAGIC_IMT);
        d[8..12].copy_from_slice(&epoch.to_le_bytes());
        d[12] = shard;
        d[16..20].copy_from_slice(&client.next_idx().to_le_bytes());
        d[32..64].copy_from_slice(&client.root());
        d
    }

    /// `(shard_id, account data)` for every shard of `imt` that holds a nullifier.
    pub fn populated_imt_shards(epoch: u32, imt: &ImtClient) -> Vec<(u8, Vec<u8>)> {
        imt.shards
            .iter()
            .enumerate()
            .filter(|(_, s)| s.next_idx() > 1)
            .map(|(i, s)| (i as u8, imt_shard_bytes(epoch, i as u8, s)))
            .collect()
    }

    /// Honest account set for a pool holding `leaves`, the given memo/mail entries on page 0 and
    /// the given nullifiers.
    #[derive(Clone)]
    pub struct Chain {
        /// Epoch the reader asks for (the one its addresses were derived from).
        pub epoch: u32,
        pub pool: Vec<u8>,
        pub cfg: Vec<u8>,
        pub leaf_pages: Vec<Vec<u8>>,
        pub memo_pages: Vec<Option<Vec<u8>>>,
        pub ct_pages: Vec<Option<Vec<u8>>>,
        pub nf_pages: Vec<Vec<u8>>,
        pub imt_shards: Vec<(u8, Vec<u8>)>,
    }

    impl Chain {
        pub fn new(
            leaves: &[Digest],
            memos: &[CompactMemoEntry],
            mails: &[CiphertextMailEntry],
            nullifiers: &[[u8; 32]],
        ) -> Self {
            let epoch = 0;
            let forest = RedundantForestClient::from_leaf_commitments(leaves).unwrap();
            let mut imt = ImtClient::new();
            for nf in nullifiers {
                imt.insert(HostSha256, nf).unwrap();
            }
            Self {
                epoch,
                pool: pool_bytes(epoch, &forest, nullifiers.len() as u32),
                cfg: cfg_bytes(epoch, 0, 0),
                leaf_pages: leaf_pages(epoch, leaves),
                memo_pages: vec![Some(memo_page(epoch, 0, memos))],
                ct_pages: vec![Some(ct_page(epoch, 0, mails))],
                nf_pages: nf_pages(epoch, nullifiers),
                imt_shards: populated_imt_shards(epoch, &imt),
            }
        }

        pub fn ledger(&self, floors: SnapshotFloors) -> Result<AudrenLedgerState, LedgerError> {
            let lp: Vec<&[u8]> = self.leaf_pages.iter().map(|v| v.as_slice()).collect();
            let mp: Vec<Option<&[u8]>> = self.memo_pages.iter().map(|o| o.as_deref()).collect();
            let cp: Vec<Option<&[u8]>> = self.ct_pages.iter().map(|o| o.as_deref()).collect();
            AudrenLedgerState::from_gma_verified(self.epoch, &self.pool, &self.cfg, &lp, &mp, &cp, floors)
        }

        pub fn spent_set(
            &self,
            ledger: &mut AudrenLedgerState,
        ) -> Result<std::collections::HashSet<[u8; 32]>, LedgerError> {
            let nf: Vec<&[u8]> = self.nf_pages.iter().map(|v| v.as_slice()).collect();
            let sh: Vec<(u8, &[u8])> = self.imt_shards.iter().map(|(s, d)| (*s, d.as_slice())).collect();
            Ok(ledger.reconstruct_imt_from_nf_pages(&nf, &sh)?.1.into_iter().collect())
        }
    }
}

/// An on-chain vault of `kind` with the asset id of `named` and the stored mint `stored`.
#[cfg(test)]
pub(crate) fn test_vault(epoch: u32, kind: u8, named: &[u8; 32], stored: &[u8; 32]) -> ParsedAssetVault {
    let id = derive_asset_id(named);
    let mut d = vec![0u8; ASSET_VAULT_SIZE];
    d[0..8].copy_from_slice(&MAGIC_VAULT);
    d[8..12].copy_from_slice(&epoch.to_le_bytes());
    d[12..16].copy_from_slice(&id[0].0.to_le_bytes());
    d[16..20].copy_from_slice(&id[1].0.to_le_bytes());
    d[20] = kind;
    d[32..64].copy_from_slice(stored);
    ParsedAssetVault::parse(&d).unwrap()
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;

    fn memo(pos: u32) -> CompactMemoEntry {
        CompactMemoEntry { global_pos: pos, flags: 0, view_tag: [1, 2, 3], payload: [7u8; SELF_BACKUP_LEN] }
    }

    fn mail(pos: u32) -> CiphertextMailEntry {
        let mut raw = [9u8; STEALTH_XWING_MAIL_LEN];
        raw[1_120..1_123].copy_from_slice(&[4, 5, 6]);
        CiphertextMailEntry {
            global_pos: pos,
            kem_mode: KEM_MODE_XWING,
            view_tag: [4, 5, 6],
            mail: raw,
        }
    }

    fn leaves(n: u32) -> Vec<Digest> {
        (0..n).map(test_digest).collect()
    }

    /// Mail records that fit one `CiphertextPage` before the program rolls over to the next.
    const CT_PAGE_FULL_RECORDS: usize = (CT_PAGE_SIZE - CT_PAGE_HDR) / (CT_REC_HDR + STEALTH_XWING_MAIL_LEN);

    #[test]
    fn honest_snapshot_is_accepted_and_entries_are_parsed() {
        let chain = Chain::new(&leaves(3), &[memo(0), memo(2)], &[mail(1)], &[]);
        let ledger = chain.ledger(SnapshotFloors::default()).unwrap();
        assert_eq!(ledger.leaves.len(), 3);
        assert_eq!(ledger.memos, vec![memo(0), memo(2)]);
        assert_eq!(ledger.mails, vec![mail(1)]);
        assert_eq!(ledger.pool.forest_base_pos(), ledger.forest.forest_base_pos());
    }

    #[test]
    fn memo_page_list_must_cover_exactly_zero_through_active_page() {
        let mut chain = Chain::new(&leaves(3), &[memo(0)], &[], &[]);
        chain.cfg = cfg_bytes(0, 1, 0);
        let full: Vec<CompactMemoEntry> = (0..COMPACT_MEMO_CAP).map(|_| memo(1)).collect();

        // Truncated list (an RPC that lowered nothing but simply returned fewer pages).
        chain.memo_pages = vec![Some(memo_page(0, 0, &full))];
        assert_eq!(
            chain.ledger(SnapshotFloors::default()).err(),
            Some(LedgerError::Malformed("CompactMemoPage list must hold exactly pages 0..=active_memo_page"))
        );
        // Empty list.
        chain.memo_pages = vec![];
        assert!(chain.ledger(SnapshotFloors::default()).is_err());
        // Extra page beyond the active one.
        chain.memo_pages = vec![
            Some(memo_page(0, 0, &full)),
            Some(memo_page(0, 1, &[memo(2)])),
            Some(memo_page(0, 2, &[])),
        ];
        assert!(chain.ledger(SnapshotFloors::default()).is_err());
        // Exactly active + 1 pages, interior page full.
        chain.memo_pages = vec![Some(memo_page(0, 0, &full)), Some(memo_page(0, 1, &[memo(2)]))];
        let ledger = chain.ledger(SnapshotFloors::default()).unwrap();
        assert_eq!(ledger.memos.len(), COMPACT_MEMO_CAP + 1);
    }

    #[test]
    fn memo_page_below_active_must_be_full() {
        let mut chain = Chain::new(&leaves(3), &[], &[], &[]);
        chain.cfg = cfg_bytes(0, 1, 0);
        // The RPC zeroes (or shortens) the count of a historical page to hide its notes.
        for hidden in [0usize, 1, COMPACT_MEMO_CAP - 1] {
            let short: Vec<CompactMemoEntry> = (0..hidden).map(|_| memo(0)).collect();
            chain.memo_pages = vec![Some(memo_page(0, 0, &short)), Some(memo_page(0, 1, &[]))];
            assert_eq!(
                chain.ledger(SnapshotFloors::default()).err(),
                Some(LedgerError::InconsistentSnapshot("non-full CompactMemoPage below active_memo_page")),
                "interior page with {hidden} entries",
            );
        }
    }

    #[test]
    fn only_the_active_page_slot_may_be_absent_and_zero_length_means_uninitialised() {
        let mut chain = Chain::new(&leaves(3), &[], &[], &[]);
        chain.cfg = cfg_bytes(0, 1, 1);
        let full_memo: Vec<CompactMemoEntry> = (0..COMPACT_MEMO_CAP).map(|_| memo(0)).collect();
        let full_ct: Vec<CiphertextMailEntry> = (0..CT_PAGE_FULL_RECORDS).map(|_| mail(0)).collect();
        let memo0 = memo_page(0, 0, &full_memo);
        let ct0 = ct_page(0, 0, &full_ct);

        // Active page PDA does not exist yet.
        chain.memo_pages = vec![Some(memo0.clone()), None];
        chain.ct_pages = vec![Some(ct0.clone()), None];
        assert!(chain.ledger(SnapshotFloors::default()).is_ok());

        // Active page PDA was sent lamports by a third party: it "exists" with zero-length data
        // and a foreign owner. That is an uninitialised page, not a malformed one.
        chain.memo_pages = vec![Some(memo0.clone()), Some(vec![])];
        chain.ct_pages = vec![Some(ct0.clone()), Some(vec![])];
        assert!(chain.ledger(SnapshotFloors::default()).is_ok());

        // A historical page can never be absent, in either form.
        for missing in [None, Some(vec![])] {
            chain.memo_pages = vec![missing.clone(), None];
            chain.ct_pages = vec![Some(ct0.clone()), None];
            assert_eq!(
                chain.ledger(SnapshotFloors::default()).err(),
                Some(LedgerError::InconsistentSnapshot("missing historical CompactMemoPage"))
            );
            chain.memo_pages = vec![Some(memo0.clone()), None];
            chain.ct_pages = vec![missing, None];
            assert_eq!(
                chain.ledger(SnapshotFloors::default()).err(),
                Some(LedgerError::InconsistentSnapshot("missing historical CiphertextPage"))
            );
        }
    }

    #[test]
    fn ciphertext_page_below_active_must_have_no_room_left() {
        let mut chain = Chain::new(&leaves(3), &[], &[], &[]);
        chain.cfg = cfg_bytes(0, 0, 1);
        for hidden in [0usize, CT_PAGE_FULL_RECORDS - 1] {
            let short: Vec<CiphertextMailEntry> = (0..hidden).map(|_| mail(0)).collect();
            chain.ct_pages = vec![Some(ct_page(0, 0, &short)), None];
            assert_eq!(
                chain.ledger(SnapshotFloors::default()).err(),
                Some(LedgerError::InconsistentSnapshot("CiphertextPage below active_ct_page still has room")),
                "interior page with {hidden} records",
            );
        }
        chain.ct_pages = vec![Some(ct_page(0, 0, &[]))];
        assert_eq!(
            chain.ledger(SnapshotFloors::default()).err(),
            Some(LedgerError::Malformed("CiphertextPage list must hold exactly pages 0..=active_ct_page"))
        );

        // A full historical page whose `count` is lowered (cursor left at "no room") would
        // otherwise still look full while hiding its trailing mails.
        let full: Vec<CiphertextMailEntry> = (0..CT_PAGE_FULL_RECORDS).map(|_| mail(0)).collect();
        let honest = ct_page(0, 0, &full);
        chain.ct_pages = vec![Some(honest.clone()), None];
        assert_eq!(chain.ledger(SnapshotFloors::default()).unwrap().mails.len(), CT_PAGE_FULL_RECORDS);
        for hidden_count in [0u16, 1, CT_PAGE_FULL_RECORDS as u16 - 1] {
            let mut lowered = honest.clone();
            lowered[18..20].copy_from_slice(&hidden_count.to_le_bytes());
            chain.ct_pages = vec![Some(lowered), None];
            assert_eq!(
                chain.ledger(SnapshotFloors::default()).err(),
                Some(LedgerError::Malformed("CiphertextPage record count does not match its write cursor"))
            );
        }
    }

    #[test]
    fn entries_beyond_the_pool_snapshot_are_an_error_not_a_skip() {
        // `next_seq == 3`: positions 3 and above have no authenticated leaf.
        for pos in [3u32, 4, u32::MAX] {
            let chain = Chain::new(&leaves(3), &[memo(pos)], &[], &[]);
            assert_eq!(
                chain.ledger(SnapshotFloors::default()).err(),
                Some(LedgerError::InconsistentSnapshot("CompactMemoPage entry at or beyond MaspPool.next_seq"))
            );
            let chain = Chain::new(&leaves(3), &[], &[mail(pos)], &[]);
            assert_eq!(
                chain.ledger(SnapshotFloors::default()).err(),
                Some(LedgerError::InconsistentSnapshot("CiphertextPage record at or beyond MaspPool.next_seq"))
            );
        }
        let chain = Chain::new(&leaves(3), &[memo(2)], &[mail(2)], &[]);
        assert!(chain.ledger(SnapshotFloors::default()).is_ok());
    }

    #[test]
    fn snapshot_behind_a_floor_of_its_own_epoch_is_stale() {
        let nfs: Vec<[u8; 32]> = (0..2).map(test_nullifier).collect();
        let mut chain = Chain::new(&leaves(3), &[], &[], &nfs);
        chain.cfg = cfg_bytes(0, 2, 1);
        let full_memo: Vec<CompactMemoEntry> = (0..COMPACT_MEMO_CAP).map(|_| memo(0)).collect();
        let full_ct: Vec<CiphertextMailEntry> = (0..CT_PAGE_FULL_RECORDS).map(|_| mail(0)).collect();
        chain.memo_pages = vec![Some(memo_page(0, 0, &full_memo)), Some(memo_page(0, 1, &full_memo)), None];
        chain.ct_pages = vec![Some(ct_page(0, 0, &full_ct)), None];

        // The counters of an accepted snapshot are exactly the floors to persist, and the same
        // snapshot passes its own floors.
        let at = chain.ledger(SnapshotFloors::default()).unwrap().floors();
        assert_eq!(
            at,
            SnapshotFloors { epoch: 0, min_next_seq: 3, min_nf_count: 2, min_active_memo_page: 2, min_active_ct_page: 1 }
        );
        assert!(chain.ledger(at).is_ok());

        let stale = |floors: SnapshotFloors| chain.ledger(floors).err();
        assert_eq!(
            stale(SnapshotFloors { min_next_seq: 4, ..at }),
            Some(LedgerError::StaleBelowFloor("MaspPool.next_seq is behind min_next_seq"))
        );
        assert_eq!(
            stale(SnapshotFloors { min_nf_count: 3, ..at }),
            Some(LedgerError::StaleBelowFloor("MaspPool.nf_count is behind min_nf_count"))
        );
        assert_eq!(
            stale(SnapshotFloors { min_active_memo_page: 3, ..at }),
            Some(LedgerError::StaleBelowFloor("PoolConfig.active_memo_page is behind min_active_memo_page"))
        );
        assert_eq!(
            stale(SnapshotFloors { min_active_ct_page: 2, ..at }),
            Some(LedgerError::StaleBelowFloor("PoolConfig.active_ct_page is behind min_active_ct_page"))
        );

        // An endpoint serving the previous `PoolConfig` (one page fewer in each family) together
        // with page lists that are complete for it hides every later memo and mail; the floors
        // recorded from the newer snapshot reject it.
        let mut old_cfg = Chain::new(&leaves(3), &[memo(0)], &[mail(0)], &nfs);
        old_cfg.cfg = cfg_bytes(0, 0, 0);
        assert!(old_cfg.ledger(SnapshotFloors::default()).is_ok());
        assert_eq!(
            old_cfg.ledger(at).err(),
            Some(LedgerError::StaleBelowFloor("PoolConfig.active_memo_page is behind min_active_memo_page"))
        );

        let lp: Vec<&[u8]> = chain.leaf_pages.iter().map(|v| v.as_slice()).collect();
        let (pool, _, _) = verify_leaf_pages(0, &chain.pool, &lp, at).unwrap();
        assert_eq!(
            verify_leaf_pages(0, &chain.pool, &lp, SnapshotFloors { min_next_seq: 4, ..at }).err(),
            Some(LedgerError::StaleBelowFloor("MaspPool.next_seq is behind min_next_seq"))
        );
        // After a pool-only read the pool counters advance and the page floors are kept, unless
        // they were recorded for another epoch.
        let older = SnapshotFloors { min_next_seq: 1, min_nf_count: 0, ..at };
        assert_eq!(older.advanced_to(&pool), at);
        assert_eq!(
            SnapshotFloors { epoch: 9, ..older }.advanced_to(&pool),
            SnapshotFloors { epoch: 0, min_next_seq: 3, min_nf_count: 2, min_active_memo_page: 0, min_active_ct_page: 0 }
        );
    }

    #[test]
    fn floors_of_another_epoch_do_not_bound_a_snapshot() {
        // Epoch 1 has just opened: 3 notes, no spends, page 0 of each family. The caller still
        // holds the counters it accepted for epoch 0, all far above the new epoch's.
        let epoch = 1;
        let forest = RedundantForestClient::from_leaf_commitments(&leaves(3)).unwrap();
        let chain = Chain {
            epoch,
            pool: pool_bytes(epoch, &forest, 0),
            cfg: cfg_bytes(epoch, 0, 0),
            leaf_pages: leaf_pages(epoch, &leaves(3)),
            memo_pages: vec![Some(memo_page(epoch, 0, &[memo(1)]))],
            ct_pages: vec![None],
            nf_pages: vec![],
            imt_shards: vec![],
        };
        let epoch0 = SnapshotFloors {
            epoch: 0,
            min_next_seq: 1_000,
            min_nf_count: 900,
            min_active_memo_page: 7,
            min_active_ct_page: 5,
        };
        let ledger = chain.ledger(epoch0).expect("another epoch's counters do not apply");
        assert_eq!(
            ledger.floors(),
            SnapshotFloors { epoch: 1, min_next_seq: 3, min_nf_count: 0, min_active_memo_page: 0, min_active_ct_page: 0 }
        );
        // The same numbers recorded for epoch 1 do bound it.
        assert!(matches!(
            chain.ledger(SnapshotFloors { epoch: 1, ..epoch0 }).err(),
            Some(LedgerError::StaleBelowFloor(_))
        ));
    }

    #[test]
    fn a_pool_config_older_than_its_pages_is_inconsistent() {
        let full_memo: Vec<CompactMemoEntry> = (0..COMPACT_MEMO_CAP).map(|_| memo(0)).collect();
        let full_ct: Vec<CiphertextMailEntry> = (0..CT_PAGE_FULL_RECORDS).map(|_| mail(0)).collect();

        // The chain: memo page 0 filled up and `active_memo_page` moved to 1, where one more memo
        // sits. The endpoint (or a read that fetched `PoolConfig` before that deposit) presents the
        // previous config, under which page 0 is the active page and page 1 is never asked for.
        let mut chain = Chain::new(&leaves(3), &[], &[], &[]);
        chain.cfg = cfg_bytes(0, 1, 0);
        chain.memo_pages = vec![Some(memo_page(0, 0, &full_memo)), Some(memo_page(0, 1, &[memo(2)]))];
        assert_eq!(chain.ledger(SnapshotFloors::default()).unwrap().memos.len(), COMPACT_MEMO_CAP + 1);
        chain.cfg = cfg_bytes(0, 0, 0);
        chain.memo_pages.truncate(1);
        assert_eq!(
            chain.ledger(SnapshotFloors::default()).err(),
            Some(LedgerError::InconsistentSnapshot(
                "full CompactMemoPage at active_memo_page (PoolConfig older than the page)"
            ))
        );
        // One entry short of full is an ordinary active page.
        chain.memo_pages = vec![Some(memo_page(0, 0, &full_memo[1..]))];
        assert!(chain.ledger(SnapshotFloors::default()).is_ok());

        // The same for the mail family.
        let mut chain = Chain::new(&leaves(3), &[], &[], &[]);
        chain.ct_pages = vec![Some(ct_page(0, 0, &full_ct))];
        assert_eq!(
            chain.ledger(SnapshotFloors::default()).err(),
            Some(LedgerError::InconsistentSnapshot(
                "CiphertextPage at active_ct_page has no room (PoolConfig older than the page)"
            ))
        );
        chain.ct_pages = vec![Some(ct_page(0, 0, &full_ct[1..]))];
        assert!(chain.ledger(SnapshotFloors::default()).is_ok());
    }

    #[test]
    fn accounts_of_another_epoch_are_not_the_requested_ledger() {
        // Epoch 1 exists on-chain and is perfectly consistent. The caller reads epoch 0 and the
        // endpoint answers with epoch 1's accounts at every address.
        let forest = RedundantForestClient::from_leaf_commitments(&leaves(3)).unwrap();
        let mut chain = Chain {
            epoch: 1,
            pool: pool_bytes(1, &forest, 0),
            cfg: cfg_bytes(1, 0, 0),
            leaf_pages: leaf_pages(1, &leaves(3)),
            memo_pages: vec![Some(memo_page(1, 0, &[memo(1)]))],
            ct_pages: vec![None],
            nf_pages: vec![],
            imt_shards: vec![],
        };
        assert!(chain.ledger(SnapshotFloors::default()).is_ok(), "read as epoch 1 it is an honest ledger");
        chain.epoch = 0;
        let wrong_pool = Some(LedgerError::Malformed("MaspPool reports a different epoch than the one requested"));
        assert_eq!(chain.ledger(SnapshotFloors::default()).err(), wrong_pool);
        // The caller's epoch-0 floors would not have applied to epoch 1 counters: the epoch check
        // is what stops this substitution.
        let epoch0_floors = SnapshotFloors { epoch: 0, min_next_seq: 1_000, min_nf_count: 900, min_active_memo_page: 7, min_active_ct_page: 5 };
        assert_eq!(chain.ledger(epoch0_floors).err(), wrong_pool);
        let lp: Vec<&[u8]> = chain.leaf_pages.iter().map(|v| v.as_slice()).collect();
        assert_eq!(verify_leaf_pages(0, &chain.pool, &lp, SnapshotFloors::default()).err(), wrong_pool);
        assert!(verify_leaf_pages(1, &chain.pool, &lp, SnapshotFloors::default()).is_ok());

        // The right pool with another epoch's PoolConfig.
        let mut chain = Chain::new(&leaves(3), &[memo(1)], &[], &[]);
        chain.cfg = cfg_bytes(1, 0, 0);
        assert_eq!(
            chain.ledger(SnapshotFloors::default()).err(),
            Some(LedgerError::Malformed("PoolConfig reports a different epoch than the one requested"))
        );
    }

    #[test]
    fn each_rejection_cause_has_its_own_variant() {
        let nfs: Vec<[u8; 32]> = (0..3).map(test_nullifier).collect();
        let honest = Chain::new(&leaves(300), &[memo(0)], &[mail(1)], &nfs);
        assert!(honest.ledger(SnapshotFloors::default()).is_ok());
        let kind = |c: &Chain| c.ledger(SnapshotFloors::default()).err();

        // Malformed: one account is not what its address must hold.
        let mut c = Chain::new(&leaves(300), &[memo(0)], &[mail(1)], &nfs);
        c.pool[0] ^= 1;
        assert!(matches!(kind(&c), Some(LedgerError::Malformed(_))), "MaspPool magic");
        let mut c = Chain::new(&leaves(300), &[memo(0)], &[mail(1)], &nfs);
        c.cfg.truncate(POOL_CONFIG_SIZE - 1);
        assert!(matches!(kind(&c), Some(LedgerError::Malformed(_))), "PoolConfig size");
        let mut c = Chain::new(&leaves(300), &[memo(0)], &[mail(1)], &nfs);
        c.cfg[8..12].copy_from_slice(&1u32.to_le_bytes());
        assert!(matches!(kind(&c), Some(LedgerError::Malformed(_))), "PoolConfig of another epoch");
        let mut c = Chain::new(&leaves(300), &[memo(0)], &[mail(1)], &nfs);
        c.leaf_pages[1][12..16].copy_from_slice(&7u32.to_le_bytes());
        assert!(matches!(kind(&c), Some(LedgerError::Malformed(_))), "LeafPage id");
        let mut c = Chain::new(&leaves(300), &[memo(0)], &[mail(1)], &nfs);
        c.leaf_pages.pop();
        assert!(matches!(kind(&c), Some(LedgerError::Malformed(_))), "LeafPage list length");
        let mut c = Chain::new(&leaves(300), &[memo(0)], &[mail(1)], &nfs);
        c.leaf_pages[0][16..18].copy_from_slice(&(LEAF_PAGE_CAP as u16 + 1).to_le_bytes());
        assert!(matches!(kind(&c), Some(LedgerError::Malformed(_))), "LeafPage count above capacity");

        // Inconsistent: well-formed accounts that were not read from one chain state.
        // The pool was read before two more deposits landed; the tail page was read after.
        let newer = Chain::new(&leaves(302), &[memo(0)], &[mail(1)], &nfs);
        let mut c = Chain::new(&leaves(300), &[memo(0)], &[mail(1)], &nfs);
        c.leaf_pages = newer.leaf_pages.clone();
        assert!(matches!(kind(&c), Some(LedgerError::InconsistentSnapshot(_))), "leaf tail ahead of the pool");
        // The pool was read after them; the tail page before.
        let mut c = Chain::new(&leaves(302), &[memo(0)], &[mail(1)], &nfs);
        c.leaf_pages = honest.leaf_pages.clone();
        assert!(matches!(kind(&c), Some(LedgerError::InconsistentSnapshot(_))), "leaf tail behind the pool");
        // A memo written by a deposit the pool snapshot does not contain yet.
        let c = Chain::new(&leaves(300), &[memo(300)], &[mail(1)], &nfs);
        assert!(matches!(kind(&c), Some(LedgerError::InconsistentSnapshot(_))), "memo ahead of the pool");
        // Same leaf count, one commitment replaced: the roots no longer match.
        let mut c = Chain::new(&leaves(300), &[memo(0)], &[mail(1)], &nfs);
        let other = leaf_pages(0, &[test_digest(9_999)]);
        c.leaf_pages[0][LEAF_PAGE_HDR..LEAF_PAGE_HDR + 32].copy_from_slice(&other[0][LEAF_PAGE_HDR..LEAF_PAGE_HDR + 32]);
        assert!(matches!(kind(&c), Some(LedgerError::InconsistentSnapshot(_))), "forest roots");

        // A leaf page the pool counts on, read from a node that does not have it yet.
        let mut c = Chain::new(&leaves(300), &[memo(0)], &[mail(1)], &nfs);
        c.leaf_pages[1].clear();
        assert_eq!(kind(&c), Some(LedgerError::InconsistentSnapshot("missing LeafPage")));

        // The nullifier read reports the same three causes.
        let spent_kind = |c: &Chain| {
            let mut ledger = c.ledger(SnapshotFloors::default()).unwrap();
            c.spent_set(&mut ledger).err()
        };
        assert_eq!(spent_kind(&honest), None);
        let mut c = Chain::new(&leaves(300), &[], &[], &nfs);
        c.nf_pages[0][0] ^= 1;
        assert!(matches!(spent_kind(&c), Some(LedgerError::Malformed(_))), "NullifierPage magic");
        let mut c = Chain::new(&leaves(300), &[], &[], &nfs);
        let dup = c.imt_shards[0].clone();
        c.imt_shards.push(dup);
        assert!(matches!(spent_kind(&c), Some(LedgerError::Malformed(_))), "ImtShard listed twice");
        // A fourth spend (in a shard the first three already use) landed after the pool was read
        // and before the nullifier page was.
        let same_shard = (3..).map(test_nullifier).find(|nf| nf[0] == nfs[0][0]).unwrap();
        let four: Vec<[u8; 32]> = nfs.iter().copied().chain([same_shard]).collect();
        let mut c = Chain::new(&leaves(300), &[], &[], &nfs);
        c.nf_pages = Chain::new(&leaves(300), &[], &[], &four).nf_pages;
        assert!(matches!(spent_kind(&c), Some(LedgerError::InconsistentSnapshot(_))), "nullifier tail ahead of the pool");
        let mut c = Chain::new(&leaves(300), &[], &[], &nfs);
        c.nf_pages[0].clear();
        assert_eq!(spent_kind(&c), Some(LedgerError::InconsistentSnapshot("missing NullifierPage")));
        // The shard accounts were read after that spend, the pool and page before.
        let mut c = Chain::new(&leaves(300), &[], &[], &nfs);
        c.imt_shards = Chain::new(&leaves(300), &[], &[], &four).imt_shards;
        assert!(matches!(spent_kind(&c), Some(LedgerError::InconsistentSnapshot(_))), "shard ahead of the pool");
    }

    #[test]
    fn nullifier_set_is_authenticated_against_every_populated_shard() {
        let nfs: Vec<[u8; 32]> = (0..40).map(test_nullifier).collect();
        let chain = Chain::new(&leaves(3), &[], &[], &nfs);
        let mut ledger = chain.ledger(SnapshotFloors::default()).unwrap();
        let spent = chain.spent_set(&mut ledger).unwrap();
        assert_eq!(spent.len(), 40);
        assert!(nfs.iter().all(|nf| spent.contains(nf)));
        assert_eq!(ledger.imt_shards.len(), chain.imt_shards.len());

        // The RPC replaces one spent nullifier with a value of its choosing (hiding a spend).
        let victim = nfs[7];
        let forged = test_nullifier(10_000);
        let mut tampered = Chain::new(&leaves(3), &[], &[], &nfs);
        let off = NF_PAGE_HDR + 7 * 32;
        tampered.nf_pages[0][off..off + 32].copy_from_slice(&forged);

        // With the honest shard accounts the substitution is caught.
        let mut ledger = tampered.ledger(SnapshotFloors::default()).unwrap();
        assert_eq!(
            tampered.spent_set(&mut ledger).err(),
            Some(LedgerError::InconsistentSnapshot("NullifierPage reconstruction mismatch against on-chain ImtShard"))
        );

        // The RPC also withholds the two shard accounts the substitution touches (reporting them
        // as non-existent, or as lamport-only addresses). That must not make the forged set pass.
        for hide_as_empty in [false, true] {
            let mut hidden = Chain::new(&leaves(3), &[], &[], &nfs);
            hidden.nf_pages[0][off..off + 32].copy_from_slice(&forged);
            hidden.imt_shards.retain(|(s, _)| *s != victim[0] && *s != forged[0]);
            if hide_as_empty {
                hidden.imt_shards.push((victim[0], vec![]));
                hidden.imt_shards.push((forged[0], vec![]));
            }
            let mut ledger = hidden.ledger(SnapshotFloors::default()).unwrap();
            assert_eq!(
                hidden.spent_set(&mut ledger).err(),
                Some(LedgerError::InconsistentSnapshot("missing ImtShard account for a shard that holds nullifiers"))
            );
        }

        // Supplying no shard accounts at all can never authenticate a non-empty nullifier set.
        let mut none = Chain::new(&leaves(3), &[], &[], &nfs);
        none.imt_shards.clear();
        let mut ledger = none.ledger(SnapshotFloors::default()).unwrap();
        assert!(none.spent_set(&mut ledger).is_err());

        // An empty pool needs no shard account.
        let empty = Chain::new(&leaves(3), &[], &[], &[]);
        let mut ledger = empty.ledger(SnapshotFloors::default()).unwrap();
        assert!(empty.spent_set(&mut ledger).unwrap().is_empty());
    }

    #[test]
    fn rolling_history_authentication_verifies_prefixes_rejects_tamper_and_binds_program_id() {
        let mut chain = Chain::new(&leaves(4), &[memo(0), memo(1), memo(2)], &[mail(0), mail(1)], &[]);
        let memo_page0 = chain.memo_pages[0].as_ref().unwrap();
        let ct_page0 = chain.ct_pages[0].as_ref().unwrap();

        let compute_memo_head = |pid: &[u8; 32], count: u32| -> [u8; 32] {
            let mut h = [0u8; 32];
            for ord in 0..count {
                let off = COMPACT_MEMO_HDR + (ord as usize) * COMPACT_MEMO_ENTRY;
                h = compute_history_chain_step(DOM_MEMO_CHAIN, pid, 0, ord, &h, &memo_page0[off..off + COMPACT_MEMO_ENTRY]);
            }
            h
        };
        let compute_ct_head = |pid: &[u8; 32], count: u32| -> [u8; 32] {
            let mut h = [0u8; 32];
            for ord in 0..count {
                let off = CT_PAGE_HDR + (ord as usize) * CT_REC_TOTAL;
                h = compute_history_chain_step(DOM_MAIL_CHAIN, pid, 0, ord, &h, &ct_page0[off..off + CT_REC_TOTAL]);
            }
            h
        };
        let apply_history = |cfg: &mut [u8], ver: u8, mc: u32, mh: [u8; 32], cc: u32, ch: [u8; 32]| {
            cfg[POOL_CFG_MEMO_HEAD_OFF..POOL_CFG_MEMO_HEAD_OFF + 32].copy_from_slice(&mh);
            cfg[POOL_CFG_CT_HEAD_OFF..POOL_CFG_CT_HEAD_OFF + 32].copy_from_slice(&ch);
            cfg[POOL_CFG_AUTH_MEMO_COUNT_OFF..POOL_CFG_AUTH_MEMO_COUNT_OFF + 4].copy_from_slice(&mc.to_le_bytes());
            cfg[POOL_CFG_AUTH_CT_COUNT_OFF..POOL_CFG_AUTH_CT_COUNT_OFF + 4].copy_from_slice(&cc.to_le_bytes());
            cfg[POOL_CFG_AUTH_VERSION_OFF] = ver;
        };

        // 1. Full authenticated prefix on canonical DEFAULT_PROGRAM_ID passes
        let mh3 = compute_memo_head(&DEFAULT_PROGRAM_ID, 3);
        let ch2 = compute_ct_head(&DEFAULT_PROGRAM_ID, 2);
        apply_history(&mut chain.cfg, POOL_CFG_AUTH_VERSION_V1, 3, mh3, 2, ch2);
        let (_, hist) = ParsedPoolConfig::parse_with_history(&chain.cfg).unwrap();
        assert_eq!(hist.auth_version, 1);
        assert_eq!(hist.auth_memo_count, 3);
        assert_eq!(hist.auth_ct_count, 2);
        assert!(chain.ledger(SnapshotFloors::default()).is_ok());

        // 2. Partial authenticated prefix (e.g. mid catch-up or rollback + new append) passes
        let mh2 = compute_memo_head(&DEFAULT_PROGRAM_ID, 2);
        let ch1 = compute_ct_head(&DEFAULT_PROGRAM_ID, 1);
        apply_history(&mut chain.cfg, POOL_CFG_AUTH_VERSION_V1, 2, mh2, 1, ch1);
        assert!(chain.ledger(SnapshotFloors::default()).is_ok());

        // 3. Tampering a byte inside the authenticated memo prefix is rejected as InconsistentSnapshot
        let mut bad_memo = chain.clone();
        bad_memo.memo_pages[0].as_mut().unwrap()[COMPACT_MEMO_HDR + 10] ^= 0x01;
        assert!(matches!(
            bad_memo.ledger(SnapshotFloors::default()).err(),
            Some(LedgerError::InconsistentSnapshot("CompactMemoPage rolling SHA-256 chain head mismatch"))
        ));

        // 4. Tampering a byte inside the authenticated mail prefix is rejected as InconsistentSnapshot
        let mut bad_ct = chain.clone();
        bad_ct.ct_pages[0].as_mut().unwrap()[CT_PAGE_HDR + CT_REC_HDR + 10] ^= 0x01;
        assert!(matches!(
            bad_ct.ledger(SnapshotFloors::default()).err(),
            Some(LedgerError::InconsistentSnapshot("CiphertextPage rolling SHA-256 chain head mismatch"))
        ));

        // 5. auth_count ahead of observed entries is rejected as InconsistentSnapshot
        let mut ahead = chain.clone();
        apply_history(&mut ahead.cfg, POOL_CFG_AUTH_VERSION_V1, 4, mh3, 2, ch2);
        assert!(matches!(
            ahead.ledger(SnapshotFloors::default()).err(),
            Some(LedgerError::InconsistentSnapshot("PoolConfig.auth_memo_count exceeds observed CompactMemoPage entries"))
        ));

        // 6. auth_version > 1 and non-zero v0 reservation fail closed as Malformed
        let mut bad_ver = chain.clone();
        bad_ver.cfg[POOL_CFG_AUTH_VERSION_OFF] = 2;
        assert!(matches!(bad_ver.ledger(SnapshotFloors::default()).err(), Some(LedgerError::Malformed(_))));
        let mut dirty_v0 = chain.clone();
        dirty_v0.cfg[POOL_CFG_AUTH_VERSION_OFF] = 0;
        assert!(matches!(dirty_v0.ledger(SnapshotFloors::default()).err(), Some(LedgerError::Malformed(_))));

        // 7. Strict record header checks: bad tree_idx, bad flags, mismatched mail view_tag, non-zero pad
        let mut bad_tree = Chain::new(&leaves(4), &[memo(0)], &[mail(0)], &[]);
        bad_tree.memo_pages[0].as_mut().unwrap()[COMPACT_MEMO_HDR] = 1;
        assert!(matches!(bad_tree.ledger(SnapshotFloors::default()).err(), Some(LedgerError::Malformed(_))));
        let mut bad_flag = Chain::new(&leaves(4), &[memo(0)], &[mail(0)], &[]);
        bad_flag.memo_pages[0].as_mut().unwrap()[COMPACT_MEMO_HDR + 5] = 5;
        assert!(matches!(bad_flag.ledger(SnapshotFloors::default()).err(), Some(LedgerError::Malformed(_))));
        let mut bad_vt = Chain::new(&leaves(4), &[memo(0)], &[mail(0)], &[]);
        bad_vt.ct_pages[0].as_mut().unwrap()[CT_PAGE_HDR + 8] ^= 0xff;
        assert!(matches!(bad_vt.ledger(SnapshotFloors::default()).err(), Some(LedgerError::Malformed(_))));
        let mut bad_pad = Chain::new(&leaves(4), &[memo(0)], &[mail(0)], &[]);
        bad_pad.ct_pages[0].as_mut().unwrap()[CT_PAGE_HDR + 11] = 1;
        assert!(matches!(bad_pad.ledger(SnapshotFloors::default()).err(), Some(LedgerError::Malformed(_))));

        // 8. Program-aware verification binds custom program_id
        let custom_pid = [0x7Au8; 32];
        let cmh = compute_memo_head(&custom_pid, 3);
        let cch = compute_ct_head(&custom_pid, 2);
        let mut custom_chain = Chain::new(&leaves(4), &[memo(0), memo(1), memo(2)], &[mail(0), mail(1)], &[]);
        apply_history(&mut custom_chain.cfg, POOL_CFG_AUTH_VERSION_V1, 3, cmh, 2, cch);
        let lp: Vec<&[u8]> = custom_chain.leaf_pages.iter().map(|v| v.as_slice()).collect();
        let mp: Vec<Option<&[u8]>> = custom_chain.memo_pages.iter().map(|o| o.as_deref()).collect();
        let cp: Vec<Option<&[u8]>> = custom_chain.ct_pages.iter().map(|o| o.as_deref()).collect();
        assert!(AudrenLedgerState::from_gma_verified_for_program(
            &custom_pid, 0, &custom_chain.pool, &custom_chain.cfg, &lp, &mp, &cp, SnapshotFloors::default()
        ).is_ok());
        assert!(custom_chain.ledger(SnapshotFloors::default()).is_err());
    }

    #[test]
    fn a_vault_vouches_only_for_the_mint_it_stores() {
        let mint = [0x22u8; 32];
        assert!(test_vault(3, 1, &mint, &mint).holds_mint(3, &mint));
        assert!(!test_vault(3, 1, &mint, &mint).holds_mint(4, &mint), "a vault of another epoch");
        // What a colliding mint looks like: the id of `mint`, another stored key.
        assert!(!test_vault(3, 1, &mint, &[0x23; 32]).holds_mint(3, &mint));
        assert!(!test_vault(3, 1, &[0x23; 32], &mint).holds_mint(3, &mint));
        assert!(test_vault(0, 0, &[0; 32], &[0; 32]).holds_mint(0, &[0; 32]));
        assert!(!test_vault(0, 1, &[0; 32], &[0; 32]).holds_mint(0, &[0; 32]));
        assert!(!test_vault(0, 0, &mint, &mint).holds_mint(0, &mint));
    }
}
