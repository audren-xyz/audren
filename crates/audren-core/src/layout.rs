//! Fixed-size, zero-copy account layouts for Audren (all `<= 10,240 B` CPI allocation cap,
//! zero `realloc`, SIMD-0460 compliant).

use crate::{
    is_canonical_fr, Bytes32, EPOCH_RING_LEN, LANE_DEPTH_4ARY, MAX_ROOT_EPOCH_INTERVAL, NUM_LANES,
    PROTOCOL_VERSION, ROOT_ENTRY_LEN, ROOT_RING_EPOCH, SLOT_RING_LEN,
};
#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
use crate::{ROOT_RING_SLOT, ZERO_HASHES_4ARY};
#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
use alloc::boxed::Box;

/// Solana maximum CPI account creation size (`10 KiB`).
pub const MAX_CPI_ACCOUNT_ALLOC: usize = 10_240;

/// Maximum note commitments per lane (`4^18 = 2^36 = 68,719,476,736`).
pub const MAX_LEAVES_PER_LANE: u64 = 1u64 << (LANE_DEPTH_4ARY * 2);

const _: () = assert!(MAX_LEAVES_PER_LANE == (1u64 << 36));

/// 4^4 = 256 note commitments per `SubtreePage`.
pub const SUBTREE_LEAVES: usize = 256;

/// 300 finalized 256-leaf subtree roots per `SubtreeRootPage`.
pub const SUBROOTS_PER_PAGE: usize = 300;

/// 96 versioned `106 B` SoA note memos per `MemoPage` (`64 + 96 * 106 = 10,240 B == MAX_CPI_ACCOUNT_ALLOC`).
pub const MEMO_NOTES_PER_PAGE: usize = 96;
pub const MEMO_PLAINTEXT_LEN: usize = 56;
pub const MEMO_VERSION_V1: u8 = 1;
pub const MEMO_PAYMENT_ID_LEN: usize = 14;
pub const MEMO_CT_LEN: usize = 72; // 56 B plaintext + 16 B Poly1305 tag
pub const MEMO_ENTRY_WIRE_LEN: usize = 2 + 32 + MEMO_CT_LEN; // 106 B
pub const DYN_MEMO_HEAD_LEN: usize = 2 + 32; // 34 B

/// 600 x 16-byte (128-bit) nullifier prefixes per `NullifierPage` (`64 + 600 * 16 = 9,664 B`).
pub const NF_PREFIX_LEN: usize = 16;
pub const NF_PER_PAGE: usize = 600;

/// 8-byte ASCII account magic headers (`AUD1*`).
pub const POOL_MAGIC: [u8; 8] = *b"AUD1PL01";
pub const LANE_RENT_MAGIC: [u8; 8] = *b"AUD1RV01";
pub const LANE_MAGIC: [u8; 8] = *b"AUD1LN01";
pub const SUBTREE_MAGIC: [u8; 8] = *b"AUD1SB01";
pub const SUBROOT_MAGIC: [u8; 8] = *b"AUD1SR01";
pub const MEMO_MAGIC: [u8; 8] = *b"AUD1MM01";
pub const NF_PAGE_MAGIC: [u8; 8] = *b"AUD1NF01";
pub const ROOTS_MAGIC: [u8; 8] = *b"AUD1RT01";
pub const GUARDIAN_MAGIC: [u8; 8] = *b"AUD1GD01";
pub const VAULT_GUARD_MAGIC: [u8; 8] = *b"AUD1VG01";
pub const ROOT_CHECKPOINT_MAGIC: [u8; 8] = *b"AUD1CP01";
pub const DYN_MEMO_MAGIC: [u8; 8] = *b"AUD1DYN1";
pub const DYN_REFUND_MAGIC: [u8; 8] = *b"AUD1RFD1";

/// Fixed account byte lengths (all `<= 10,240 B`, zero `realloc`).
pub const POOL_STATE_LEN: usize = 128;
pub const SENTINEL_LEN: usize = 16;
pub const GUARDIAN_LEN: usize = 64;
pub const VAULT_GUARD_LEN: usize = 96;
pub const ROOT_CHECKPOINT_LEN: usize = 64;
pub const LANE_STATE_LEN: usize = 64 + 32 + (LANE_DEPTH_4ARY * 3 * 32); // 1,824 B
pub const SUBTREE_PAGE_LEN: usize = 64 + (SUBTREE_LEAVES * 32); // 8,256 B
pub const SUBROOT_PAGE_LEN: usize = 64 + (SUBROOTS_PER_PAGE * 32); // 9,664 B
pub const MEMO_PAGE_LEN: usize = 64 + (MEMO_NOTES_PER_PAGE * MEMO_ENTRY_WIRE_LEN); // 10,240 B
pub const NF_PAGE_LEN: usize = 64 + (NF_PER_PAGE * NF_PREFIX_LEN); // 9,664 B
pub const ROOT_SNAPSHOT_LEN: usize = 32 + (NUM_LANES * 32) + (NUM_LANES * 8); // 672 B
pub const ROOT_HISTORY_LEN: usize = 192
    + (2 * ROOT_SNAPSHOT_LEN)
    + (SLOT_RING_LEN * ROOT_ENTRY_LEN)
    + (EPOCH_RING_LEN * ROOT_ENTRY_LEN); // 10,216 B

const _: () = assert!(POOL_STATE_LEN == 128);
const _: () = assert!(GUARDIAN_LEN == 64 && GUARDIAN_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(VAULT_GUARD_LEN == 96 && VAULT_GUARD_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(ROOT_CHECKPOINT_LEN == 64 && ROOT_CHECKPOINT_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(LANE_STATE_LEN == 1_824);
const _: () = assert!(SUBTREE_PAGE_LEN == 8_256 && SUBTREE_PAGE_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(SUBROOT_PAGE_LEN == 9_664 && SUBROOT_PAGE_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(MEMO_PAGE_LEN == 10_240 && MEMO_PAGE_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(NF_PAGE_LEN == 9_664 && NF_PAGE_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(ROOT_SNAPSHOT_LEN == 672);
const _: () = assert!(ROOT_HISTORY_LEN == 10_216 && ROOT_HISTORY_LEN <= MAX_CPI_ACCOUNT_ALLOC);

// --- PoolState offsets (128 B) ---
pub const PL_OFF_MAGIC: usize = 0; // 8
pub const PL_OFF_VERSION: usize = 8; // 1
pub const PL_OFF_BUMP: usize = 9; // 1
pub const PL_OFF_PAUSED: usize = 10; // 1
pub const PL_OFF_ACTIVE_LANES: usize = 11; // 1
pub const PL_OFF_POOL_ID: usize = 12; // 4 (u32)
pub const PL_OFF_ROOT_EPOCH_INTERVAL: usize = 16; // 8 (u64)
pub const PL_OFF_RESERVED_24: usize = 24; // 8 ([0; 8] reserved)
pub const PL_OFF_AUTHORITY: usize = 32; // 32
pub const PL_OFF_VAULT_AUTH_BUMP: usize = 64; // 1 (65..72 reserved [0; 7])
pub const PL_OFF_NOTE_RENT_FEE: usize = 72; // 8 (u64)
pub const PL_OFF_NF_RENT_FEE: usize = 80; // 8 (u64)
pub const PL_OFF_PENDING_AUTHORITY: usize = 88; // 32
pub const PL_OFF_AUTHORITY_EPOCH: usize = 120; // 4 (u32, incremented on AcceptAuthority; 124..128 reserved [0; 4])

// --- PoolGuardian offsets (64 B) ---
pub const GD_OFF_MAGIC: usize = 0; // 8 ("AUD1GD01")
pub const GD_OFF_VERSION: usize = 8; // 1
pub const GD_OFF_BUMP: usize = 9; // 1 (10..12 pad)
pub const GD_OFF_POOL_ID: usize = 12; // 4 (u32)
pub const GD_OFF_GUARDIAN: usize = 16; // 32 ([0; 32] = disabled)
pub const GD_OFF_AUTHORITY_EPOCH: usize = 48; // 4 (u32, must match PoolState.authority_epoch; 52..64 reserved [0; 12])

// --- VaultGuard offsets (96 B) ---
pub const VG_OFF_MAGIC: usize = 0; // 8 ("AUD1VG01")
pub const VG_OFF_VERSION: usize = 8; // 1
pub const VG_OFF_BUMP: usize = 9; // 1
pub const VG_OFF_ENABLED: usize = 10; // 1 (0 | 1; 11 pad)
pub const VG_OFF_POOL_ID: usize = 12; // 4 (u32)
pub const VG_OFF_MINT: usize = 16; // 32
pub const VG_OFF_MAX_OUTFLOW: usize = 48; // 8 (u64)
pub const VG_OFF_WINDOW_SLOTS: usize = 56; // 8 (u64)
pub const VG_OFF_USED_OUTFLOW: usize = 64; // 8 (u64)
pub const VG_OFF_LAST_SLOT: usize = 72; // 8 (u64)
pub const VG_OFF_MAX_SINGLE_TX: usize = 80; // 8 (u64; 0 = unlimited up to max_outflow; 88..96 reserved)

// --- RootCheckpoint offsets (64 B) ---
pub const CP_OFF_MAGIC: usize = 0; // 8 ("AUD1CP01")
pub const CP_OFF_VERSION: usize = 8; // 1
pub const CP_OFF_BUMP: usize = 9; // 1
pub const CP_OFF_RING_KIND: usize = 10; // 1 (0 = slot_ring, 1 = epoch_ring; byte 11 pad = 0)
pub const CP_OFF_POOL_ID: usize = 12; // 4 (u32)
pub const CP_OFF_SUPER_ROOT: usize = 16; // 32
pub const CP_OFF_ROOT_SLOT: usize = 48; // 8 (u64)
pub const CP_OFF_ARCHIVED_SLOT: usize = 56; // 8 (u64)

const _: () = assert!(CP_OFF_ARCHIVED_SLOT + 8 == ROOT_CHECKPOINT_LEN);

// --- LaneRentVault sentinel offsets (16 B) ---
pub const SN_OFF_MAGIC: usize = 0; // 8
pub const SN_OFF_POOL_ID: usize = 8; // 4
pub const SN_OFF_LANE_ID: usize = 12; // 1
pub const SN_OFF_BUMP: usize = 13; // 1

// --- LaneTreeState offsets (1,824 B) ---
pub const LN_OFF_MAGIC: usize = 0; // 8
pub const LN_OFF_VERSION: usize = 8; // 1
pub const LN_OFF_LANE_ID: usize = 9; // 1
pub const LN_OFF_BUMP: usize = 10; // 1
pub const LN_OFF_RENT_BUMP: usize = 11; // 1
pub const LN_OFF_POOL_ID: usize = 12; // 4 (u32)
pub const LN_OFF_NEXT_LEAF: usize = 16; // 8 (u64)
pub const LN_OFF_NF_COUNT: usize = 24; // 8 (u64)
pub const LN_OFF_CURRENT_ROOT: usize = 64; // 32
pub const LN_OFF_FRONTIER: usize = 96; // 18 * 3 * 32 = 1,728 B

// --- SubtreePage offsets (8,256 B) ---
pub const SB_OFF_MAGIC: usize = 0; // 8
pub const SB_OFF_LANE_ID: usize = 8; // 1
pub const SB_OFF_BUMP: usize = 9; // 1
pub const SB_OFF_COUNT: usize = 10; // 2 (u16: 0..=256)
pub const SB_OFF_POOL_ID: usize = 12; // 4 (u32)
pub const SB_OFF_PAGE_SEQ: usize = 16; // 8 (u64)
pub const SB_OFF_LEAVES: usize = 64; // 256 * 32 = 8,192 B

// --- SubtreeRootPage offsets (9,664 B) ---
pub const SR_OFF_MAGIC: usize = 0; // 8
pub const SR_OFF_LANE_ID: usize = 8; // 1
pub const SR_OFF_BUMP: usize = 9; // 1
pub const SR_OFF_COUNT: usize = 10; // 2 (u16: 0..=300)
pub const SR_OFF_POOL_ID: usize = 12; // 4 (u32)
pub const SR_OFF_ROOT_PAGE_SEQ: usize = 16; // 8 (u64)
pub const SR_OFF_ROOTS: usize = 64; // 300 * 32 = 9,600 B

// --- MemoPage offsets (10,240 B; Structure-of-Arrays) ---
pub const MM_OFF_MAGIC: usize = 0; // 8
pub const MM_OFF_LANE_ID: usize = 8; // 1
pub const MM_OFF_BUMP: usize = 9; // 1
pub const MM_OFF_COUNT: usize = 10; // 2 (u16: 0..=96)
pub const MM_OFF_POOL_ID: usize = 12; // 4 (u32)
pub const MM_OFF_PAGE_SEQ: usize = 16; // 8 (u64)
pub const MM_OFF_CREATED_SLOT: usize = 24; // 8 (u64)
pub const MM_OFF_CLOSED_SLOT: usize = 32; // 8 (u64)
pub const MM_OFF_VIEW_TAGS: usize = 64; // 96 * 2 = 192 B (64..256)
pub const MM_OFF_EPHEMERAL_PKS: usize = 64 + MEMO_NOTES_PER_PAGE * 2; // 256; 96 * 32 = 3,072 B (256..3,328)
pub const MM_OFF_CIPHERTEXTS: usize = MM_OFF_EPHEMERAL_PKS + MEMO_NOTES_PER_PAGE * 32; // 3,328; 96 * 72 = 6,912 B (3,328..10,240)

const _: () = assert!(MM_OFF_EPHEMERAL_PKS == 256);
const _: () = assert!(MM_OFF_CIPHERTEXTS == 3_328);
const _: () = assert!(MM_OFF_CIPHERTEXTS + MEMO_NOTES_PER_PAGE * MEMO_CT_LEN == MEMO_PAGE_LEN);

// --- NullifierPage offsets (9,664 B) ---
pub const NF_OFF_MAGIC: usize = 0; // 8
pub const NF_OFF_LANE_ID: usize = 8; // 1
pub const NF_OFF_BUMP: usize = 9; // 1
pub const NF_OFF_COUNT: usize = 10; // 2 (u16: 0..=600)
pub const NF_OFF_POOL_ID: usize = 12; // 4 (u32)
pub const NF_OFF_PAGE_SEQ: usize = 16; // 8 (u64)
pub const NF_OFF_CREATED_SLOT: usize = 24; // 8 (u64)
pub const NF_OFF_CLOSED_SLOT: usize = 32; // 8 (u64)
pub const NF_OFF_PREFIXES: usize = 64; // 600 * 16 = 9,600 B

// --- GlobalRootHistory offsets (10,216 B <= 10,240 B CPI cap) ---
pub const RT_OFF_MAGIC: usize = 0; // 8
pub const RT_OFF_VERSION: usize = 8; // 1
pub const RT_OFF_BUMP: usize = 9; // 1
pub const RT_OFF_SLOT_CURSOR: usize = 10; // 2 (u16: 0..128)
pub const RT_OFF_POOL_ID: usize = 12; // 4 (u32)
pub const RT_OFF_EPOCH_CURSOR: usize = 16; // 2 (u16: 0..89)
pub const RT_OFF_SLOT_COUNT: usize = 18; // 2 (u16: 1..=128)
pub const RT_OFF_EPOCH_COUNT: usize = 20; // 2 (u16: 1..=89)
pub const RT_OFF_SAME_SLOT_BUMPED: usize = 22; // 1 (u8: 0 or 1; byte 23 _pad = 0)
pub const RT_OFF_LATEST_SLOT: usize = 24; // 8 (u64)
pub const RT_OFF_STABLE_EPOCH_ID: usize = 32; // 8 (u64)
pub const RT_OFF_STABLE_SLOT: usize = 40; // 8 (u64)
pub const RT_OFF_EPOCH_INTERVAL: usize = 48; // 8 (u64: 1..=256)
// bytes 56..64: _reserved ([0; 8])
pub const RT_OFF_GROUP_ROOTS: usize = 64; // 4 * 32 = 128 B (64..192)
pub const RT_OFF_LATEST_SUPER_ROOT: usize = 192; // 32 B
pub const RT_OFF_LATEST_LANE_ROOTS: usize = 224; // 16 * 32 = 512 B
pub const RT_OFF_LATEST_LANE_COUNTS: usize = 736; // 16 * 8 = 128 B (ends 864)
pub const RT_OFF_STABLE_SUPER_ROOT: usize = 864; // 32 B
pub const RT_OFF_STABLE_LANE_ROOTS: usize = 896; // 16 * 32 = 512 B
pub const RT_OFF_STABLE_LANE_COUNTS: usize = 1_408; // 16 * 8 = 128 B (ends 1,536)
pub const RT_OFF_SLOT_RING: usize = 1_536; // 128 * 40 = 5,120 B (1,536..6,656)
pub const RT_OFF_EPOCH_RING: usize = 6_656; // 89 * 40 = 3,560 B (6,656..10,216)

const _: () = assert!(RT_OFF_GROUP_ROOTS + 4 * 32 == RT_OFF_LATEST_SUPER_ROOT);
const _: () = assert!(RT_OFF_LATEST_SUPER_ROOT + 32 == RT_OFF_LATEST_LANE_ROOTS);
const _: () = assert!(RT_OFF_LATEST_LANE_ROOTS + NUM_LANES * 32 == RT_OFF_LATEST_LANE_COUNTS);
const _: () = assert!(RT_OFF_LATEST_LANE_COUNTS + NUM_LANES * 8 == RT_OFF_STABLE_SUPER_ROOT);
const _: () = assert!(RT_OFF_STABLE_SUPER_ROOT - RT_OFF_LATEST_SUPER_ROOT == ROOT_SNAPSHOT_LEN);
const _: () = assert!(RT_OFF_STABLE_SUPER_ROOT + 32 == RT_OFF_STABLE_LANE_ROOTS);
const _: () = assert!(RT_OFF_STABLE_LANE_ROOTS + NUM_LANES * 32 == RT_OFF_STABLE_LANE_COUNTS);
const _: () = assert!(RT_OFF_STABLE_LANE_COUNTS + NUM_LANES * 8 == RT_OFF_SLOT_RING);
const _: () = assert!(RT_OFF_SLOT_RING - RT_OFF_STABLE_SUPER_ROOT == ROOT_SNAPSHOT_LEN);
const _: () = assert!(RT_OFF_SLOT_RING + SLOT_RING_LEN * ROOT_ENTRY_LEN == RT_OFF_EPOCH_RING);
const _: () = assert!(RT_OFF_EPOCH_RING + EPOCH_RING_LEN * ROOT_ENTRY_LEN == ROOT_HISTORY_LEN);

/// Little-endian integer readers (zero-copy, `no_std`).
#[inline(always)]
pub fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline(always)]
pub fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline(always)]
pub fn read_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

#[inline(always)]
pub fn read_32(b: &[u8], off: usize) -> Bytes32 {
    let mut out = [0u8; 32];
    out.copy_from_slice(&b[off..off + 32]);
    out
}

/// Decoded `PoolState` (`128 B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolState {
    pub version: u8,
    pub bump: u8,
    /// Operational pause level: `0` (`PAUSE_OPEN`), `1` (`PAUSE_SOFT`), or `2` (`PAUSE_HARD_FREEZE`).
    pub paused: u8,
    pub active_lanes: u8,
    pub pool_id: u32,
    pub root_epoch_interval: u64,
    pub authority: Bytes32,
    pub vault_auth_bump: u8,
    pub note_rent_fee: u64,
    pub nf_rent_fee: u64,
    pub pending_authority: Bytes32,
    pub authority_epoch: u32,
}

impl PoolState {
    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != POOL_STATE_LEN || data[PL_OFF_MAGIC..PL_OFF_MAGIC + 8] != POOL_MAGIC {
            return None;
        }
        let version = data[PL_OFF_VERSION];
        let paused = data[PL_OFF_PAUSED];
        let active_lanes = data[PL_OFF_ACTIVE_LANES];
        let root_epoch_interval = read_u64(data, PL_OFF_ROOT_EPOCH_INTERVAL);
        if version != PROTOCOL_VERSION
            || paused > crate::instruction::PAUSE_HARD_FREEZE
            || (active_lanes as usize) > NUM_LANES
            || !(1..=MAX_ROOT_EPOCH_INTERVAL).contains(&root_epoch_interval)
        {
            return None;
        }
        Some(Self {
            version,
            bump: data[PL_OFF_BUMP],
            paused,
            active_lanes,
            pool_id: read_u32(data, PL_OFF_POOL_ID),
            root_epoch_interval,
            authority: read_32(data, PL_OFF_AUTHORITY),
            vault_auth_bump: data[PL_OFF_VAULT_AUTH_BUMP],
            note_rent_fee: read_u64(data, PL_OFF_NOTE_RENT_FEE),
            nf_rent_fee: read_u64(data, PL_OFF_NF_RENT_FEE),
            pending_authority: read_32(data, PL_OFF_PENDING_AUTHORITY),
            authority_epoch: read_u32(data, PL_OFF_AUTHORITY_EPOCH),
        })
    }

    #[inline(always)]
    pub const fn is_paused(&self) -> bool {
        self.paused != crate::instruction::PAUSE_OPEN
    }

    #[inline(always)]
    pub const fn is_hard_frozen(&self) -> bool {
        self.paused == crate::instruction::PAUSE_HARD_FREEZE
    }
}

/// Decoded `PoolGuardian` (`64 B`) — pause-escalation-only emergency responder PDA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolGuardian {
    pub version: u8,
    pub bump: u8,
    pub pool_id: u32,
    pub guardian: Bytes32,
    pub authority_epoch: u32,
}

impl PoolGuardian {
    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != GUARDIAN_LEN || data[GD_OFF_MAGIC..GD_OFF_MAGIC + 8] != GUARDIAN_MAGIC {
            return None;
        }
        let version = data[GD_OFF_VERSION];
        if version != PROTOCOL_VERSION {
            return None;
        }
        Some(Self {
            version,
            bump: data[GD_OFF_BUMP],
            pool_id: read_u32(data, GD_OFF_POOL_ID),
            guardian: read_32(data, GD_OFF_GUARDIAN),
            authority_epoch: read_u32(data, GD_OFF_AUTHORITY_EPOCH),
        })
    }
}

/// Decoded `VaultGuard` (`96 B`) — per-mint rolling gross-outflow token-bucket circuit breaker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultGuard {
    pub version: u8,
    pub bump: u8,
    pub enabled: bool,
    pub pool_id: u32,
    pub mint: Bytes32,
    pub max_outflow: u64,
    pub window_slots: u64,
    pub used_outflow: u64,
    pub last_slot: u64,
    pub max_single_tx: u64,
}

impl VaultGuard {
    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != VAULT_GUARD_LEN
            || data[VG_OFF_MAGIC..VG_OFF_MAGIC + 8] != VAULT_GUARD_MAGIC
        {
            return None;
        }
        let version = data[VG_OFF_VERSION];
        let enabled_raw = data[VG_OFF_ENABLED];
        if version != PROTOCOL_VERSION || enabled_raw > 1 {
            return None;
        }
        Some(Self {
            version,
            bump: data[VG_OFF_BUMP],
            enabled: enabled_raw == 1,
            pool_id: read_u32(data, VG_OFF_POOL_ID),
            mint: read_32(data, VG_OFF_MINT),
            max_outflow: read_u64(data, VG_OFF_MAX_OUTFLOW),
            window_slots: read_u64(data, VG_OFF_WINDOW_SLOTS),
            used_outflow: read_u64(data, VG_OFF_USED_OUTFLOW),
            last_slot: read_u64(data, VG_OFF_LAST_SLOT),
            max_single_tx: read_u64(data, VG_OFF_MAX_SINGLE_TX),
        })
    }

    /// Compute decayed `used_outflow` at `now_slot` under this guard's current parameters
    /// (used when materializing prior debt before reconfiguring `VaultGuard`).
    #[inline]
    pub fn decayed_used(&self, now_slot: u64) -> u64 {
        if !self.enabled
            || self.max_outflow == 0
            || self.window_slots == 0
            || self.window_slots > crate::MAX_VAULT_GUARD_WINDOW_SLOTS
        {
            return self.used_outflow;
        }
        let elapsed = now_slot.saturating_sub(self.last_slot);
        if elapsed >= self.window_slots {
            0
        } else {
            let recovered = ((self.max_outflow as u128) * (elapsed as u128)
                / (self.window_slots as u128)) as u64;
            self.used_outflow.saturating_sub(recovered)
        }
    }

    /// Evaluate a gross public outflow of `amount` at `now_slot` against this `VaultGuard`.
    ///
    /// Returns `Some((next_used_outflow, next_last_slot))` if permitted, or `None` if the
    /// cap or configuration invariants are violated (`AudrenError::OutflowCapExceeded`).
    /// Uses pure integer `u128` arithmetic with zero sub-slot rounding starvation: `last_slot`
    /// only advances by the integer slots actually consumed by `recovered` tokens (preserving
    /// fractional elapsed slots for future transactions).
    #[inline]
    pub fn evaluate_outflow(&self, amount: u64, now_slot: u64) -> Option<(u64, u64)> {
        if !self.enabled {
            return Some((self.used_outflow, self.last_slot));
        }
        if self.max_outflow == 0
            || self.window_slots == 0
            || self.window_slots > crate::MAX_VAULT_GUARD_WINDOW_SLOTS
        {
            return None;
        }
        if self.max_single_tx > 0 && amount > self.max_single_tx {
            return None;
        }
        let elapsed = now_slot.saturating_sub(self.last_slot);
        let (current_used, new_last_slot) = if elapsed >= self.window_slots {
            (0u64, now_slot.max(self.last_slot))
        } else {
            let recovered = ((self.max_outflow as u128) * (elapsed as u128)
                / (self.window_slots as u128)) as u64;
            if recovered >= self.used_outflow {
                (0u64, now_slot.max(self.last_slot))
            } else if recovered > 0 {
                // `div_ceil` guarantees `1 <= consumed_slots <= elapsed` (never exceeds `now_slot`
                // and never rounds down to 0 when `max_outflow > window_slots`, making same-slot
                // multi-tx recovery replay impossible while bounding cumulative recovery <= M*dt/W).
                let consumed_slots = ((recovered as u128) * (self.window_slots as u128))
                    .div_ceil(self.max_outflow as u128) as u64;
                (
                    self.used_outflow - recovered,
                    self.last_slot.saturating_add(consumed_slots),
                )
            } else {
                // `recovered == 0 && recovered < self.used_outflow` implies `self.used_outflow > 0`,
                // so preserve `self.last_slot` to retain sub-unit elapsed slots.
                (self.used_outflow, self.last_slot)
            }
        };
        let next_used = current_used.checked_add(amount)?;
        if next_used > self.max_outflow {
            return None;
        }
        Some((next_used, new_last_slot))
    }
}

/// Decoded `RootCheckpoint` (`64 B`) — permanent, pause-exempt on-chain checkpoint of a
/// historical `GlobalRootHistory` super-root for indefinitely verifiable Mode 3 holdings proofs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootCheckpoint {
    pub version: u8,
    pub bump: u8,
    pub ring_kind: u8,
    pub pool_id: u32,
    pub super_root: Bytes32,
    pub root_slot: u64,
    pub archived_slot: u64,
}

impl RootCheckpoint {
    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != ROOT_CHECKPOINT_LEN
            || data[CP_OFF_MAGIC..CP_OFF_MAGIC + 8] != ROOT_CHECKPOINT_MAGIC
        {
            return None;
        }
        let version = data[CP_OFF_VERSION];
        let ring_kind = data[CP_OFF_RING_KIND];
        let super_root = read_32(data, CP_OFF_SUPER_ROOT);
        let root_slot = read_u64(data, CP_OFF_ROOT_SLOT);
        let archived_slot = read_u64(data, CP_OFF_ARCHIVED_SLOT);
        if version != PROTOCOL_VERSION
            || ring_kind > ROOT_RING_EPOCH
            || data[11] != 0
            || super_root == [0u8; 32]
            || !is_canonical_fr(&super_root)
            || archived_slot < root_slot
        {
            return None;
        }
        Some(Self {
            version,
            bump: data[CP_OFF_BUMP],
            ring_kind,
            pool_id: read_u32(data, CP_OFF_POOL_ID),
            super_root,
            root_slot,
            archived_slot,
        })
    }
}

/// Decoded `LaneTreeState` header (`64 B` + `32 B` current_root; frontier stays zero-copy on-chain).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaneTreeHeader {
    pub version: u8,
    pub lane_id: u8,
    pub bump: u8,
    pub rent_bump: u8,
    pub pool_id: u32,
    pub next_leaf: u64,
    pub nf_count: u64,
    pub current_root: Bytes32,
}

impl LaneTreeHeader {
    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != LANE_STATE_LEN || data[LN_OFF_MAGIC..LN_OFF_MAGIC + 8] != LANE_MAGIC {
            return None;
        }
        let version = data[LN_OFF_VERSION];
        let lane_id = data[LN_OFF_LANE_ID];
        let next_leaf = read_u64(data, LN_OFF_NEXT_LEAF);
        if version != PROTOCOL_VERSION
            || (lane_id as usize) >= NUM_LANES
            || next_leaf > MAX_LEAVES_PER_LANE
        {
            return None;
        }
        Some(Self {
            version,
            lane_id,
            bump: data[LN_OFF_BUMP],
            rent_bump: data[LN_OFF_RENT_BUMP],
            pool_id: read_u32(data, LN_OFF_POOL_ID),
            next_leaf,
            nf_count: read_u64(data, LN_OFF_NF_COUNT),
            current_root: read_32(data, LN_OFF_CURRENT_ROOT),
        })
    }
}

/// Single ring entry inside `GlobalRootHistory` (`40 B`: `super_root[32] || slot[8]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootEntry {
    pub super_root: Bytes32,
    pub slot: u64,
}

/// Selected witness snapshot from `GlobalRootHistory` (either `stable` in `epoch_ring` or
/// `latest` in `slot_ring`), directly consumable by witness reconstruction and transaction builders.
#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootSnapshotChoice {
    pub ring_kind: u8,
    pub ring_idx: u8,
    pub slot: u64,
    pub super_root: Bytes32,
    pub lane_roots: [Bytes32; NUM_LANES],
    pub lane_counts: [u64; NUM_LANES],
}

/// Zero-copy reader for one entry in `GlobalRootHistory.slot_ring` (`idx < 128`).
#[inline]
pub fn decode_slot_ring_entry(data: &[u8], idx: usize) -> Option<RootEntry> {
    if data.len() != ROOT_HISTORY_LEN
        || data[RT_OFF_MAGIC..RT_OFF_MAGIC + 8] != ROOTS_MAGIC
        || idx >= SLOT_RING_LEN
    {
        return None;
    }
    let off = RT_OFF_SLOT_RING + idx * ROOT_ENTRY_LEN;
    Some(RootEntry {
        super_root: read_32(data, off),
        slot: read_u64(data, off + 32),
    })
}

/// Zero-copy reader for one entry in `GlobalRootHistory.epoch_ring` (`idx < 89`).
#[inline]
pub fn decode_epoch_ring_entry(data: &[u8], idx: usize) -> Option<RootEntry> {
    if data.len() != ROOT_HISTORY_LEN
        || data[RT_OFF_MAGIC..RT_OFF_MAGIC + 8] != ROOTS_MAGIC
        || idx >= EPOCH_RING_LEN
    {
        return None;
    }
    let off = RT_OFF_EPOCH_RING + idx * ROOT_ENTRY_LEN;
    Some(RootEntry {
        super_root: read_32(data, off),
        slot: read_u64(data, off + 32),
    })
}

/// Decoded `GlobalRootHistory` (`10,216 B`, host/SDK only).
///
/// Gated out on `target_os = "solana"` so sBPFv3 programs can never accidentally place a 10 KiB
/// account struct on Solana's 4 KiB stack frame; on-chain code operates strictly zero-copy over
/// raw account slices using `RT_OFF_*`.
#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobalRootHistory {
    pub version: u8,
    pub bump: u8,
    pub slot_cursor: u16,
    pub pool_id: u32,
    pub epoch_cursor: u16,
    pub slot_count: u16,
    pub epoch_count: u16,
    pub same_slot_bumped: bool,
    pub latest_slot: u64,
    pub stable_epoch_id: u64,
    pub stable_slot: u64,
    pub epoch_interval: u64,
    pub group_roots: [Bytes32; 4],
    pub latest_super_root: Bytes32,
    pub latest_lane_roots: [Bytes32; NUM_LANES],
    pub latest_lane_counts: [u64; NUM_LANES],
    pub stable_super_root: Bytes32,
    pub stable_lane_roots: [Bytes32; NUM_LANES],
    pub stable_lane_counts: [u64; NUM_LANES],
    pub slot_ring: [RootEntry; SLOT_RING_LEN],
    pub epoch_ring: [RootEntry; EPOCH_RING_LEN],
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
impl GlobalRootHistory {
    /// Decode `GlobalRootHistory` directly into a heap-allocated `Box<Self>` so callers on
    /// stack-constrained mobile worker threads never hold multiple 10 KiB copies on the stack.
    #[inline(never)]
    pub fn decode_boxed(data: &[u8]) -> Option<Box<Self>> {
        Self::decode(data).map(Box::new)
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != ROOT_HISTORY_LEN || data[RT_OFF_MAGIC..RT_OFF_MAGIC + 8] != ROOTS_MAGIC {
            return None;
        }
        let version = data[RT_OFF_VERSION];
        let slot_cursor = read_u16(data, RT_OFF_SLOT_CURSOR);
        let epoch_cursor = read_u16(data, RT_OFF_EPOCH_CURSOR);
        let slot_count = read_u16(data, RT_OFF_SLOT_COUNT);
        let epoch_count = read_u16(data, RT_OFF_EPOCH_COUNT);
        let same_slot_bumped_raw = data[RT_OFF_SAME_SLOT_BUMPED];
        let epoch_interval = read_u64(data, RT_OFF_EPOCH_INTERVAL);

        if version != PROTOCOL_VERSION
            || slot_count < 1
            || (slot_count as usize) > SLOT_RING_LEN
            || slot_cursor >= slot_count
            || epoch_count < 1
            || (epoch_count as usize) > EPOCH_RING_LEN
            || epoch_cursor >= epoch_count
            || same_slot_bumped_raw > 1
            || !(1..=MAX_ROOT_EPOCH_INTERVAL).contains(&epoch_interval)
        {
            return None;
        }

        let mut group_roots = [ZERO_HASHES_4ARY[19]; 4];
        let mut g = 0;
        while g < 4 {
            group_roots[g] = read_32(data, RT_OFF_GROUP_ROOTS + g * 32);
            g += 1;
        }

        let mut latest_lane_roots = [ZERO_HASHES_4ARY[18]; NUM_LANES];
        let mut latest_lane_counts = [0u64; NUM_LANES];
        let mut stable_lane_roots = [ZERO_HASHES_4ARY[18]; NUM_LANES];
        let mut stable_lane_counts = [0u64; NUM_LANES];
        let mut i = 0;
        while i < NUM_LANES {
            latest_lane_roots[i] = read_32(data, RT_OFF_LATEST_LANE_ROOTS + i * 32);
            let lc = read_u64(data, RT_OFF_LATEST_LANE_COUNTS + i * 8);
            if lc > MAX_LEAVES_PER_LANE {
                return None;
            }
            latest_lane_counts[i] = lc;

            stable_lane_roots[i] = read_32(data, RT_OFF_STABLE_LANE_ROOTS + i * 32);
            let sc = read_u64(data, RT_OFF_STABLE_LANE_COUNTS + i * 8);
            if sc > MAX_LEAVES_PER_LANE {
                return None;
            }
            stable_lane_counts[i] = sc;
            i += 1;
        }

        let mut slot_ring = [RootEntry {
            super_root: [0u8; 32],
            slot: 0,
        }; SLOT_RING_LEN];
        let mut s = 0;
        while s < SLOT_RING_LEN {
            let off = RT_OFF_SLOT_RING + s * ROOT_ENTRY_LEN;
            slot_ring[s] = RootEntry {
                super_root: read_32(data, off),
                slot: read_u64(data, off + 32),
            };
            s += 1;
        }

        let mut epoch_ring = [RootEntry {
            super_root: [0u8; 32],
            slot: 0,
        }; EPOCH_RING_LEN];
        let mut e = 0;
        while e < EPOCH_RING_LEN {
            let off = RT_OFF_EPOCH_RING + e * ROOT_ENTRY_LEN;
            epoch_ring[e] = RootEntry {
                super_root: read_32(data, off),
                slot: read_u64(data, off + 32),
            };
            e += 1;
        }

        Some(Self {
            version: data[RT_OFF_VERSION],
            bump: data[RT_OFF_BUMP],
            slot_cursor,
            pool_id: read_u32(data, RT_OFF_POOL_ID),
            epoch_cursor,
            slot_count,
            epoch_count,
            same_slot_bumped: same_slot_bumped_raw != 0,
            latest_slot: read_u64(data, RT_OFF_LATEST_SLOT),
            stable_epoch_id: read_u64(data, RT_OFF_STABLE_EPOCH_ID),
            stable_slot: read_u64(data, RT_OFF_STABLE_SLOT),
            epoch_interval,
            group_roots,
            latest_super_root: read_32(data, RT_OFF_LATEST_SUPER_ROOT),
            latest_lane_roots,
            latest_lane_counts,
            stable_super_root: read_32(data, RT_OFF_STABLE_SUPER_ROOT),
            stable_lane_roots,
            stable_lane_counts,
            slot_ring,
            epoch_ring,
        })
    }

    /// Return the current entry at `slot_ring[slot_cursor]`.
    #[inline]
    pub fn latest_entry(&self) -> RootEntry {
        self.slot_ring[self.slot_cursor as usize]
    }

    /// Return the current entry at `epoch_ring[epoch_cursor]`.
    #[inline]
    pub fn stable_entry(&self) -> RootEntry {
        self.epoch_ring[self.epoch_cursor as usize]
    }

    /// Select the best witness snapshot covering every `(lane_id, leaf_index)` note to spend.
    ///
    /// Prefers the long-lived `stable` epoch snapshot (`ROOT_RING_EPOCH`) whenever all notes are
    /// included in `stable_lane_counts` (maximizing shared anonymity set & proving stability), and
    /// falls back to `latest` (`ROOT_RING_SLOT`) for instant 0-slot spendability of newly created notes.
    pub fn select_snapshot_for_notes(
        &self,
        lane_and_leaf_indices: &[(u8, u64)],
    ) -> Option<RootSnapshotChoice> {
        let slot_count = self.slot_count as usize;
        let slot_cursor = self.slot_cursor as usize;
        let epoch_count = self.epoch_count as usize;
        let epoch_cursor = self.epoch_cursor as usize;
        if slot_count == 0
            || slot_count > SLOT_RING_LEN
            || slot_cursor >= slot_count
            || epoch_count == 0
            || epoch_count > EPOCH_RING_LEN
            || epoch_cursor >= epoch_count
        {
            return None;
        }
        if self.stable_super_root == [0u8; 32]
            || self.latest_super_root == [0u8; 32]
            || self.stable_entry().super_root != self.stable_super_root
            || self.latest_entry().super_root != self.latest_super_root
            || self.stable_slot > self.latest_slot
            || self.stable_entry().slot != self.stable_slot
            || self.latest_entry().slot != self.latest_slot
        {
            return None;
        }
        let mut l = 0;
        while l < NUM_LANES {
            let sc = self.stable_lane_counts[l];
            let lc = self.latest_lane_counts[l];
            if lc > MAX_LEAVES_PER_LANE || sc > lc {
                return None;
            }
            if (lc == 0) != (self.latest_lane_roots[l] == ZERO_HASHES_4ARY[18]) {
                return None;
            }
            if (sc == 0) != (self.stable_lane_roots[l] == ZERO_HASHES_4ARY[18]) {
                return None;
            }
            if (sc == lc) != (self.stable_lane_roots[l] == self.latest_lane_roots[l]) {
                return None;
            }
            l += 1;
        }
        for &(lane_id, _) in lane_and_leaf_indices {
            if (lane_id as usize) >= NUM_LANES {
                return None;
            }
        }

        if lane_and_leaf_indices
            .iter()
            .all(|&(lane, leaf)| leaf < self.stable_lane_counts[lane as usize])
        {
            return Some(RootSnapshotChoice {
                ring_kind: ROOT_RING_EPOCH,
                ring_idx: self.epoch_cursor as u8,
                slot: self.stable_slot,
                super_root: self.stable_super_root,
                lane_roots: self.stable_lane_roots,
                lane_counts: self.stable_lane_counts,
            });
        }

        if lane_and_leaf_indices
            .iter()
            .all(|&(lane, leaf)| leaf < self.latest_lane_counts[lane as usize])
        {
            return Some(RootSnapshotChoice {
                ring_kind: ROOT_RING_SLOT,
                ring_idx: self.slot_cursor as u8,
                slot: self.latest_slot,
                super_root: self.latest_super_root,
                lane_roots: self.latest_lane_roots,
                lane_counts: self.latest_lane_counts,
            });
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        is_canonical_fr, mask_to_fr_be, pack_u64_pair_be32, u64_to_be32, BN254_FR_MODULUS_BE,
        DEFAULT_ROOT_EPOCH_INTERVAL,
    };

    fn make_valid_root_history() -> [u8; ROOT_HISTORY_LEN] {
        let mut buf = [0u8; ROOT_HISTORY_LEN];
        buf[RT_OFF_MAGIC..RT_OFF_MAGIC + 8].copy_from_slice(&ROOTS_MAGIC);
        buf[RT_OFF_VERSION] = crate::PROTOCOL_VERSION;
        buf[RT_OFF_BUMP] = 254;
        buf[RT_OFF_SLOT_CURSOR..RT_OFF_SLOT_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
        buf[RT_OFF_POOL_ID..RT_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
        buf[RT_OFF_EPOCH_CURSOR..RT_OFF_EPOCH_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
        buf[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        buf[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
        buf[RT_OFF_SAME_SLOT_BUMPED] = 0;
        buf[RT_OFF_LATEST_SLOT..RT_OFF_LATEST_SLOT + 8].copy_from_slice(&100u64.to_le_bytes());
        buf[RT_OFF_STABLE_EPOCH_ID..RT_OFF_STABLE_EPOCH_ID + 8]
            .copy_from_slice(&(96u64 / DEFAULT_ROOT_EPOCH_INTERVAL).to_le_bytes());
        buf[RT_OFF_STABLE_SLOT..RT_OFF_STABLE_SLOT + 8].copy_from_slice(&96u64.to_le_bytes());
        buf[RT_OFF_EPOCH_INTERVAL..RT_OFF_EPOCH_INTERVAL + 8]
            .copy_from_slice(&DEFAULT_ROOT_EPOCH_INTERVAL.to_le_bytes());

        let mut latest_sr = [0u8; 32];
        latest_sr[31] = 0xAA;
        let mut stable_sr = [0u8; 32];
        stable_sr[31] = 0xBB;
        let mut latest_lane0 = [0u8; 32];
        latest_lane0[31] = 0x11;
        let mut stable_lane0 = [0u8; 32];
        stable_lane0[31] = 0x22;

        buf[RT_OFF_LATEST_SUPER_ROOT..RT_OFF_LATEST_SUPER_ROOT + 32].copy_from_slice(&latest_sr);
        buf[RT_OFF_STABLE_SUPER_ROOT..RT_OFF_STABLE_SUPER_ROOT + 32].copy_from_slice(&stable_sr);
        for i in 0..NUM_LANES {
            let lr = if i == 0 { latest_lane0 } else { ZERO_HASHES_4ARY[18] };
            let sr = if i == 0 { stable_lane0 } else { ZERO_HASHES_4ARY[18] };
            buf[RT_OFF_LATEST_LANE_ROOTS + i * 32..RT_OFF_LATEST_LANE_ROOTS + (i + 1) * 32]
                .copy_from_slice(&lr);
            buf[RT_OFF_STABLE_LANE_ROOTS + i * 32..RT_OFF_STABLE_LANE_ROOTS + (i + 1) * 32]
                .copy_from_slice(&sr);
        }
        buf[RT_OFF_LATEST_LANE_COUNTS..RT_OFF_LATEST_LANE_COUNTS + 8]
            .copy_from_slice(&5u64.to_le_bytes());
        buf[RT_OFF_STABLE_LANE_COUNTS..RT_OFF_STABLE_LANE_COUNTS + 8]
            .copy_from_slice(&3u64.to_le_bytes());

        buf[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 32].copy_from_slice(&latest_sr);
        buf[RT_OFF_SLOT_RING + 32..RT_OFF_SLOT_RING + 40].copy_from_slice(&100u64.to_le_bytes());
        buf[RT_OFF_EPOCH_RING..RT_OFF_EPOCH_RING + 32].copy_from_slice(&stable_sr);
        buf[RT_OFF_EPOCH_RING + 32..RT_OFF_EPOCH_RING + 40].copy_from_slice(&96u64.to_le_bytes());
        buf
    }

    #[test]
    fn layout_invariants_hold() {
        assert_eq!(MM_OFF_VIEW_TAGS, 64);
        assert_eq!(MM_OFF_EPHEMERAL_PKS, 256);
        assert_eq!(MM_OFF_CIPHERTEXTS, 3_328);
        assert_eq!(MEMO_PAGE_LEN, 10_240);
        assert_eq!(MEMO_PAGE_LEN, MAX_CPI_ACCOUNT_ALLOC);
        assert_eq!(MM_OFF_CIPHERTEXTS + MEMO_NOTES_PER_PAGE * MEMO_CT_LEN, MEMO_PAGE_LEN);
        assert_eq!(ROOT_SNAPSHOT_LEN, 672);
        assert_eq!(ROOT_HISTORY_LEN, 10_216);
        assert_eq!(RT_OFF_LATEST_LANE_COUNTS + NUM_LANES * 8, RT_OFF_STABLE_SUPER_ROOT);
        assert_eq!(RT_OFF_STABLE_LANE_COUNTS + NUM_LANES * 8, RT_OFF_SLOT_RING);
        assert_eq!(RT_OFF_SLOT_RING + SLOT_RING_LEN * ROOT_ENTRY_LEN, RT_OFF_EPOCH_RING);
        assert_eq!(RT_OFF_EPOCH_RING + EPOCH_RING_LEN * ROOT_ENTRY_LEN, ROOT_HISTORY_LEN);
        assert!(is_canonical_fr(&[0u8; 32]));
        assert!(!is_canonical_fr(&BN254_FR_MODULUS_BE));
        assert!(is_canonical_fr(&mask_to_fr_be([0xFFu8; 32])));
        assert_eq!(u64_to_be32(42)[31], 42);
        let packed = pack_u64_pair_be32(100, 7);
        assert_eq!(&packed[16..24], &7u64.to_be_bytes());
        assert_eq!(&packed[24..32], &100u64.to_be_bytes());
    }

    #[test]
    fn decoders_enforce_strict_protocol_bounds() {
        // PoolState: strict version, paused (0..=2), active_lanes <= 16, and root_epoch_interval (1..=256)
        let mut pool = [0u8; POOL_STATE_LEN];
        pool[0..8].copy_from_slice(&POOL_MAGIC);
        pool[PL_OFF_VERSION] = PROTOCOL_VERSION;
        pool[PL_OFF_ACTIVE_LANES] = NUM_LANES as u8;
        pool[PL_OFF_ROOT_EPOCH_INTERVAL..PL_OFF_ROOT_EPOCH_INTERVAL + 8]
            .copy_from_slice(&DEFAULT_ROOT_EPOCH_INTERVAL.to_le_bytes());
        let decoded_pool = PoolState::decode(&pool).expect("valid pool must decode");
        assert_eq!(decoded_pool.root_epoch_interval, DEFAULT_ROOT_EPOCH_INTERVAL);

        let mut bad_pool = pool;
        bad_pool[PL_OFF_ACTIVE_LANES] = (NUM_LANES + 1) as u8;
        assert!(PoolState::decode(&bad_pool).is_none());

        let mut bad_pool = pool;
        bad_pool[PL_OFF_PAUSED] = 3;
        assert!(PoolState::decode(&bad_pool).is_none());

        let mut bad_pool = pool;
        bad_pool[PL_OFF_VERSION] = 0;
        assert!(PoolState::decode(&bad_pool).is_none());

        let mut bad_pool = pool;
        bad_pool[PL_OFF_ROOT_EPOCH_INTERVAL..PL_OFF_ROOT_EPOCH_INTERVAL + 8]
            .copy_from_slice(&0u64.to_le_bytes());
        assert!(PoolState::decode(&bad_pool).is_none());

        let mut bad_pool = pool;
        bad_pool[PL_OFF_ROOT_EPOCH_INTERVAL..PL_OFF_ROOT_EPOCH_INTERVAL + 8]
            .copy_from_slice(&(MAX_ROOT_EPOCH_INTERVAL + 1).to_le_bytes());
        assert!(PoolState::decode(&bad_pool).is_none());

        // LaneTreeHeader: strict version, lane_id < NUM_LANES and next_leaf <= MAX_LEAVES_PER_LANE (1 << 36)
        let mut lane = [0u8; LANE_STATE_LEN];
        lane[0..8].copy_from_slice(&LANE_MAGIC);
        lane[LN_OFF_VERSION] = PROTOCOL_VERSION;
        lane[LN_OFF_LANE_ID] = (NUM_LANES - 1) as u8;
        lane[LN_OFF_NEXT_LEAF..LN_OFF_NEXT_LEAF + 8]
            .copy_from_slice(&MAX_LEAVES_PER_LANE.to_le_bytes());
        assert!(LaneTreeHeader::decode(&lane).is_some());

        let mut bad_lane = lane;
        bad_lane[LN_OFF_VERSION] = 0;
        assert!(LaneTreeHeader::decode(&bad_lane).is_none());

        lane[LN_OFF_LANE_ID] = NUM_LANES as u8;
        assert!(LaneTreeHeader::decode(&lane).is_none());
        lane[LN_OFF_LANE_ID] = 0;
        lane[LN_OFF_NEXT_LEAF..LN_OFF_NEXT_LEAF + 8]
            .copy_from_slice(&(MAX_LEAVES_PER_LANE + 1).to_le_bytes());
        assert!(LaneTreeHeader::decode(&lane).is_none());

        // GlobalRootHistory: strict version, cursor, count, same_slot_bumped, epoch_interval, and lane_counts bounds
        let base = make_valid_root_history();
        let decoded = GlobalRootHistory::decode_boxed(&base).expect("valid root history must decode");
        assert_eq!(decoded.slot_count, 1);
        assert_eq!(decoded.epoch_count, 1);
        assert_eq!(decoded.epoch_interval, DEFAULT_ROOT_EPOCH_INTERVAL);
        assert_eq!(decode_slot_ring_entry(&base, 0), Some(decoded.latest_entry()));
        assert_eq!(decode_epoch_ring_entry(&base, 0), Some(decoded.stable_entry()));
        let mut bad_ver = base;
        bad_ver[RT_OFF_VERSION] = 0;
        assert!(GlobalRootHistory::decode(&bad_ver).is_none());
        assert!(decode_slot_ring_entry(&base, SLOT_RING_LEN).is_none());
        assert!(decode_epoch_ring_entry(&base, EPOCH_RING_LEN).is_none());

        // Snapshot selection: prefers stable epoch snapshot when covered, falls back to latest slot snapshot
        let choice_stable = decoded
            .select_snapshot_for_notes(&[(0, 2)])
            .expect("note 2 covered by stable");
        assert_eq!(choice_stable.ring_kind, ROOT_RING_EPOCH);
        assert_eq!(choice_stable.ring_idx, 0);
        assert_eq!(choice_stable.super_root, decoded.stable_super_root);

        let choice_latest = decoded
            .select_snapshot_for_notes(&[(0, 4)])
            .expect("note 4 covered by latest");
        assert_eq!(choice_latest.ring_kind, ROOT_RING_SLOT);
        assert_eq!(choice_latest.ring_idx, 0);
        assert_eq!(choice_latest.super_root, decoded.latest_super_root);

        assert!(decoded.select_snapshot_for_notes(&[(0, 5)]).is_none());
        assert!(decoded.select_snapshot_for_notes(&[(NUM_LANES as u8, 0)]).is_none());

        // Reject slot_count == 0, slot_count > 128, slot_cursor >= slot_count
        let mut bad = base;
        bad[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2].copy_from_slice(&0u16.to_le_bytes());
        assert!(GlobalRootHistory::decode(&bad).is_none());

        let mut bad = base;
        bad[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2]
            .copy_from_slice(&((SLOT_RING_LEN + 1) as u16).to_le_bytes());
        assert!(GlobalRootHistory::decode(&bad).is_none());

        let mut bad = base;
        bad[RT_OFF_SLOT_CURSOR..RT_OFF_SLOT_CURSOR + 2].copy_from_slice(&1u16.to_le_bytes());
        assert!(GlobalRootHistory::decode(&bad).is_none());

        // Reject epoch_count == 0, epoch_count > 89, epoch_cursor >= epoch_count
        let mut bad = base;
        bad[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2].copy_from_slice(&0u16.to_le_bytes());
        assert!(GlobalRootHistory::decode(&bad).is_none());

        let mut bad = base;
        bad[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2]
            .copy_from_slice(&((EPOCH_RING_LEN + 1) as u16).to_le_bytes());
        assert!(GlobalRootHistory::decode(&bad).is_none());

        let mut bad = base;
        bad[RT_OFF_EPOCH_CURSOR..RT_OFF_EPOCH_CURSOR + 2].copy_from_slice(&1u16.to_le_bytes());
        assert!(GlobalRootHistory::decode(&bad).is_none());

        // Reject same_slot_bumped > 1
        let mut bad = base;
        bad[RT_OFF_SAME_SLOT_BUMPED] = 2;
        assert!(GlobalRootHistory::decode(&bad).is_none());

        // Reject epoch_interval == 0 or > MAX_ROOT_EPOCH_INTERVAL
        let mut bad = base;
        bad[RT_OFF_EPOCH_INTERVAL..RT_OFF_EPOCH_INTERVAL + 8].copy_from_slice(&0u64.to_le_bytes());
        assert!(GlobalRootHistory::decode(&bad).is_none());

        let mut bad = base;
        bad[RT_OFF_EPOCH_INTERVAL..RT_OFF_EPOCH_INTERVAL + 8]
            .copy_from_slice(&(MAX_ROOT_EPOCH_INTERVAL + 1).to_le_bytes());
        assert!(GlobalRootHistory::decode(&bad).is_none());

        // Reject latest_lane_counts or stable_lane_counts > MAX_LEAVES_PER_LANE
        let mut bad = base;
        bad[RT_OFF_LATEST_LANE_COUNTS + 5 * 8..RT_OFF_LATEST_LANE_COUNTS + 6 * 8]
            .copy_from_slice(&(MAX_LEAVES_PER_LANE + 1).to_le_bytes());
        assert!(GlobalRootHistory::decode(&bad).is_none());

        let mut bad = base;
        bad[RT_OFF_STABLE_LANE_COUNTS + 3 * 8..RT_OFF_STABLE_LANE_COUNTS + 4 * 8]
            .copy_from_slice(&(MAX_LEAVES_PER_LANE + 1).to_le_bytes());
        assert!(GlobalRootHistory::decode(&bad).is_none());

        // Round-3 regression: select_snapshot_for_notes enforces hard preconditions BEFORE
        // checking note coverage (zero silent `stable -> latest` downgrade on tampered structs!)
        let mut bad_epoch_ring = decoded.clone();
        bad_epoch_ring.epoch_ring[0].super_root[0] ^= 1;
        assert!(bad_epoch_ring.select_snapshot_for_notes(&[(0, 2)]).is_none());

        let mut zero_stable_sr = decoded.clone();
        zero_stable_sr.stable_super_root = [0u8; 32];
        zero_stable_sr.epoch_ring[0].super_root = [0u8; 32];
        assert!(zero_stable_sr.select_snapshot_for_notes(&[(0, 2)]).is_none());

        let mut bad_slot_ring = decoded.clone();
        bad_slot_ring.slot_ring[0].super_root[0] ^= 1;
        assert!(bad_slot_ring.select_snapshot_for_notes(&[(0, 2)]).is_none());

        let mut zero_latest_sr = decoded.clone();
        zero_latest_sr.latest_super_root = [0u8; 32];
        zero_latest_sr.slot_ring[0].super_root = [0u8; 32];
        assert!(zero_latest_sr.select_snapshot_for_notes(&[(0, 2)]).is_none());

        let mut eight_byte_downgrade = decoded.clone();
        eight_byte_downgrade.stable_lane_counts[0] = 0; // stable_lane_roots[0] != ZERO_HASHES_4ARY[18]
        assert!(eight_byte_downgrade.select_snapshot_for_notes(&[(0, 2)]).is_none());

        let mut stable_gt_latest_cnt = decoded.clone();
        stable_gt_latest_cnt.stable_lane_counts[0] = 6;
        assert!(stable_gt_latest_cnt.select_snapshot_for_notes(&[(0, 2)]).is_none());

        let mut equal_cnt_diff_root = decoded.clone();
        equal_cnt_diff_root.stable_lane_counts[0] = 5;
        assert!(equal_cnt_diff_root.select_snapshot_for_notes(&[(0, 2)]).is_none());

        let mut stable_gt_latest_slot = decoded.clone();
        stable_gt_latest_slot.stable_slot = 101;
        stable_gt_latest_slot.epoch_ring[0].slot = 101;
        assert!(stable_gt_latest_slot.select_snapshot_for_notes(&[(0, 2)]).is_none());

        let mut bad_ring_slot = decoded.clone();
        bad_ring_slot.epoch_ring[0].slot = 95;
        assert!(bad_ring_slot.select_snapshot_for_notes(&[(0, 2)]).is_none());

        let mut bad_slot_ring_slot = decoded.clone();
        bad_slot_ring_slot.slot_ring[0].slot = 99;
        assert!(bad_slot_ring_slot.select_snapshot_for_notes(&[(0, 2)]).is_none());

        // Round-5 regression: decode_{slot,epoch}_ring_entry enforce ROOTS_MAGIC
        let zero_buf = [0u8; ROOT_HISTORY_LEN];
        assert!(decode_slot_ring_entry(&zero_buf, 0).is_none());
        assert!(decode_epoch_ring_entry(&zero_buf, 0).is_none());
        assert!(decode_slot_ring_entry(&base, 0).is_some());
        assert!(decode_epoch_ring_entry(&base, 0).is_some());
    }

    #[test]
    fn pool_state_pause_levels_and_guardian_decode() {
        let mut raw = [0u8; POOL_STATE_LEN];
        raw[PL_OFF_MAGIC..PL_OFF_MAGIC + 8].copy_from_slice(&POOL_MAGIC);
        raw[PL_OFF_VERSION] = PROTOCOL_VERSION;
        raw[PL_OFF_BUMP] = 250;
        raw[PL_OFF_ACTIVE_LANES] = 4;
        raw[PL_OFF_ROOT_EPOCH_INTERVAL..PL_OFF_ROOT_EPOCH_INTERVAL + 8]
            .copy_from_slice(&32u64.to_le_bytes());

        for lvl in 0..=2u8 {
            raw[PL_OFF_PAUSED] = lvl;
            let ps = PoolState::decode(&raw).expect("valid pause level");
            assert_eq!(ps.paused, lvl);
            assert_eq!(ps.is_paused(), lvl != 0);
            assert_eq!(ps.is_hard_frozen(), lvl == 2);
        }
        raw[PL_OFF_PAUSED] = 3;
        assert!(PoolState::decode(&raw).is_none());

        let mut gd = [0u8; GUARDIAN_LEN];
        gd[GD_OFF_MAGIC..GD_OFF_MAGIC + 8].copy_from_slice(&GUARDIAN_MAGIC);
        gd[GD_OFF_VERSION] = PROTOCOL_VERSION;
        gd[GD_OFF_BUMP] = 251;
        gd[GD_OFF_POOL_ID..GD_OFF_POOL_ID + 4].copy_from_slice(&7u32.to_le_bytes());
        gd[GD_OFF_GUARDIAN..GD_OFF_GUARDIAN + 32].copy_from_slice(&[0x42u8; 32]);
        let decoded = PoolGuardian::decode(&gd).expect("valid guardian");
        assert_eq!(decoded.pool_id, 7);
        assert_eq!(decoded.guardian, [0x42u8; 32]);
        gd[GD_OFF_VERSION] = 2;
        assert!(PoolGuardian::decode(&gd).is_none());
    }

    #[test]
    fn vault_guard_token_bucket_soundness_and_edge_cases() {
        // 1. Disabled guard always passes without mutating state
        let disabled = VaultGuard {
            version: PROTOCOL_VERSION,
            bump: 255,
            enabled: false,
            pool_id: 0,
            mint: [1u8; 32],
            max_outflow: 0,
            window_slots: 0,
            used_outflow: 50,
            last_slot: 100,
            max_single_tx: 0,
        };
        assert_eq!(disabled.evaluate_outflow(u64::MAX, 200), Some((50, 100)));

        // 2. Non-divisible high-rate bucket (max_outflow = 1000, window_slots = 3):
        //    proves same-slot replay CANNOT drain tokens past rate limit!
        let mut vg = VaultGuard {
            version: PROTOCOL_VERSION,
            bump: 255,
            enabled: true,
            pool_id: 0,
            mint: [2u8; 32],
            max_outflow: 1_000,
            window_slots: 3,
            used_outflow: 1_000,
            last_slot: 100,
            max_single_tx: 500,
        };
        // Exceeds per-tx cap
        assert!(vg.evaluate_outflow(501, 103).is_none());
        // Slot 101: recovers floor(1000 * 1 / 3) = 333, advances last_slot by ceil(333*3/1000) = 1
        let (used1, slot1) = vg.evaluate_outflow(333, 101).expect("333 fits");
        assert_eq!(used1, 1_000);
        assert_eq!(slot1, 101);
        vg.used_outflow = used1;
        vg.last_slot = slot1;
        // Second tx in SAME slot 101 must fail even for 1 token!
        assert!(vg.evaluate_outflow(1, 101).is_none());
        // After full window (>= 3 slots), bucket resets cleanly to 0
        let (used2, slot2) = vg.evaluate_outflow(500, 104).expect("full window reset");
        assert_eq!(used2, 500);
        assert_eq!(slot2, 104);

        // 3. Low-rate bucket (max_outflow = 100, window_slots = 1000):
        //    proves sub-slot ticks do NOT starve recovery!
        let mut slow = VaultGuard {
            version: PROTOCOL_VERSION,
            bump: 255,
            enabled: true,
            pool_id: 0,
            mint: [3u8; 32],
            max_outflow: 100,
            window_slots: 1_000,
            used_outflow: 50,
            last_slot: 0,
            max_single_tx: 0,
        };
        // At slot 5: recovered = 0, last_slot MUST remain 0 so progress isn't lost
        let (u5, s5) = slow.evaluate_outflow(10, 5).expect("10 fits");
        assert_eq!(u5, 60);
        assert_eq!(s5, 0);
        slow.used_outflow = u5;
        slow.last_slot = s5;
        // At slot 15: elapsed = 15, recovers 1, consumed_slots = 10 -> last_slot = 10 (keeps 5 fractional slots)
        let (u15, s15) = slow.evaluate_outflow(0, 15).expect("0 fits");
        assert_eq!(u15, 59);
        assert_eq!(s15, 10);

        // 4. u64::MAX extreme values with MAX_VAULT_GUARD_WINDOW_SLOTS never overflow u128,
        //    and window_slots > MAX_VAULT_GUARD_WINDOW_SLOTS fails closed.
        let extreme = VaultGuard {
            version: PROTOCOL_VERSION,
            bump: 255,
            enabled: true,
            pool_id: 0,
            mint: [4u8; 32],
            max_outflow: u64::MAX,
            window_slots: crate::MAX_VAULT_GUARD_WINDOW_SLOTS,
            used_outflow: u64::MAX,
            last_slot: 0,
            max_single_tx: 0,
        };
        let expected_rec =
            ((u64::MAX as u128) * 10u128 / (crate::MAX_VAULT_GUARD_WINDOW_SLOTS as u128)) as u64;
        let (ue, se) = extreme.evaluate_outflow(expected_rec, 10).expect("no u128 overflow");
        assert_eq!(ue, u64::MAX);
        assert_eq!(se, 10);
        assert!(extreme.evaluate_outflow(expected_rec + 1, 10).is_none());

        let mut bad_win = extreme;
        bad_win.window_slots = crate::MAX_VAULT_GUARD_WINDOW_SLOTS + 1;
        assert!(bad_win.evaluate_outflow(1, 10).is_none());
        assert_eq!(bad_win.decayed_used(10), bad_win.used_outflow);
        bad_win.window_slots = u64::MAX;
        assert!(bad_win.evaluate_outflow(1, 10).is_none());
        assert_eq!(bad_win.decayed_used(10), bad_win.used_outflow);

        // 4b. Lagging off-chain now_slot < last_slot NEVER regresses last_slot backwards
        let idle = VaultGuard {
            version: PROTOCOL_VERSION,
            bump: 255,
            enabled: true,
            pool_id: 0,
            mint: [5u8; 32],
            max_outflow: 1_000,
            window_slots: 100,
            used_outflow: 0,
            last_slot: 500,
            max_single_tx: 0,
        };
        let (u_lag, s_lag) = idle.evaluate_outflow(10, 490).expect("idle lag ok");
        assert_eq!(u_lag, 10);
        assert_eq!(s_lag, 500, "last_slot must stay monotonic when now_slot < last_slot");

        // 5. Decode validation
        let mut raw = [0u8; VAULT_GUARD_LEN];
        raw[VG_OFF_MAGIC..VG_OFF_MAGIC + 8].copy_from_slice(&VAULT_GUARD_MAGIC);
        raw[VG_OFF_VERSION] = PROTOCOL_VERSION;
        raw[VG_OFF_BUMP] = 252;
        raw[VG_OFF_ENABLED] = 1;
        raw[VG_OFF_POOL_ID..VG_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
        raw[VG_OFF_MINT..VG_OFF_MINT + 32].copy_from_slice(&[9u8; 32]);
        raw[VG_OFF_MAX_OUTFLOW..VG_OFF_MAX_OUTFLOW + 8].copy_from_slice(&1_000u64.to_le_bytes());
        raw[VG_OFF_WINDOW_SLOTS..VG_OFF_WINDOW_SLOTS + 8].copy_from_slice(&3_600u64.to_le_bytes());
        raw[VG_OFF_USED_OUTFLOW..VG_OFF_USED_OUTFLOW + 8].copy_from_slice(&250u64.to_le_bytes());
        raw[VG_OFF_LAST_SLOT..VG_OFF_LAST_SLOT + 8].copy_from_slice(&999u64.to_le_bytes());
        raw[VG_OFF_MAX_SINGLE_TX..VG_OFF_MAX_SINGLE_TX + 8].copy_from_slice(&500u64.to_le_bytes());
        let decoded = VaultGuard::decode(&raw).expect("valid vault guard");
        assert!(decoded.enabled);
        assert_eq!(decoded.max_outflow, 1_000);
        assert_eq!(decoded.window_slots, 3_600);
        assert_eq!(decoded.used_outflow, 250);
        assert_eq!(decoded.last_slot, 999);
        assert_eq!(decoded.max_single_tx, 500);
        raw[VG_OFF_ENABLED] = 2;
        assert!(VaultGuard::decode(&raw).is_none());
    }

    #[test]
    fn root_checkpoint_decode_enforces_strict_bounds() {
        let mut raw = [0u8; ROOT_CHECKPOINT_LEN];
        raw[CP_OFF_MAGIC..CP_OFF_MAGIC + 8].copy_from_slice(&ROOT_CHECKPOINT_MAGIC);
        raw[CP_OFF_VERSION] = PROTOCOL_VERSION;
        raw[CP_OFF_BUMP] = 253;
        raw[CP_OFF_RING_KIND] = ROOT_RING_EPOCH;
        raw[CP_OFF_POOL_ID..CP_OFF_POOL_ID + 4].copy_from_slice(&42u32.to_le_bytes());
        let sr = mask_to_fr_be([0xABu8; 32]);
        raw[CP_OFF_SUPER_ROOT..CP_OFF_SUPER_ROOT + 32].copy_from_slice(&sr);
        raw[CP_OFF_ROOT_SLOT..CP_OFF_ROOT_SLOT + 8].copy_from_slice(&1_000u64.to_le_bytes());
        raw[CP_OFF_ARCHIVED_SLOT..CP_OFF_ARCHIVED_SLOT + 8].copy_from_slice(&1_050u64.to_le_bytes());

        let cp = RootCheckpoint::decode(&raw).expect("valid root checkpoint");
        assert_eq!(cp.version, PROTOCOL_VERSION);
        assert_eq!(cp.bump, 253);
        assert_eq!(cp.ring_kind, ROOT_RING_EPOCH);
        assert_eq!(cp.pool_id, 42);
        assert_eq!(cp.super_root, sr);
        assert_eq!(cp.root_slot, 1_000);
        assert_eq!(cp.archived_slot, 1_050);

        // Reject bad ring_kind, non-zero pad, zero/non-canonical super_root, archived < root_slot
        let mut bad = raw;
        bad[CP_OFF_RING_KIND] = 2;
        assert!(RootCheckpoint::decode(&bad).is_none());

        let mut bad = raw;
        bad[11] = 1;
        assert!(RootCheckpoint::decode(&bad).is_none());

        let mut bad = raw;
        bad[CP_OFF_SUPER_ROOT..CP_OFF_SUPER_ROOT + 32].fill(0);
        assert!(RootCheckpoint::decode(&bad).is_none());

        let mut bad = raw;
        bad[CP_OFF_SUPER_ROOT..CP_OFF_SUPER_ROOT + 32].copy_from_slice(&BN254_FR_MODULUS_BE);
        assert!(RootCheckpoint::decode(&bad).is_none());

        let mut bad = raw;
        bad[CP_OFF_ARCHIVED_SLOT..CP_OFF_ARCHIVED_SLOT + 8].copy_from_slice(&999u64.to_le_bytes());
        assert!(RootCheckpoint::decode(&bad).is_none());
    }
}
