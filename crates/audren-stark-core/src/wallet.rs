//! **Audren Post-Quantum Shielded Protocol** — Shared `#![no_std]`:
//! 1. `O(1)` `<= 1`-Hash Regular Redundant 4-ary `16 × 16` Tensor Forest (`889,192,448` Notes/Epoch, Unbounded Multi-Epoch) + `1.6 KB` Active-Peaks `CheckpointRing`.
//! 2. `256`-Shard Depth-30 SHA-256 Indexed Merkle Tree (`ImtShardState` — `\$0.00` permanent nullifier rent, `1.07B` capacity PER SHARD > `889M` epoch capacity, ZERO `ins_path` wire bytes!).
//! 3. Strict 3-Tier Key Hierarchy (`AudrenIdentity` cold `spend_sk` -> watch-only `FullViewingKey` (`nk` + `self_backup_key` + `ivk`) -> merchant `IncomingViewingKey`) +
//!    IETF Hybrid X-Wing (`ML-KEM-768 + X25519` + `SHA3-256` combiner, `1,216 B` PK, `1,166 B` first-contact mail) +
//!    Seed-Recoverable Unidirectional Rotatable Contact Channels (`55 B` random-nonce repeat memos w/ 88-bit encrypted `inv_ref`!) + 24-bit PQ-safe View Tags +
//!    Per-Payment `PaymentReceipt` + Unlinkable Ephemeral DeFi Keys & On-Chain Dynamic Encrypted Memos!
//! 4. `1,024`-Tap Hash-Based WOTS+ Spending Card (`896 B` sig, skip-forward + `expiry_slot`, `1 TX` today) +
//!    100% Deterministic Stateless Cold-Seed Lost-Phone Recovery (`576 B` sig, `0x11 CardReclaim`)!

use crate::field::{digest_from_bytes, Digest, Kb, KB_P};
#[cfg(feature = "wallet")]
use crate::field::{amount_to_limbs, digest_to_bytes};
use crate::poseidon2::{hash_merkle_4ary, poseidon2_compress, P2_T, TWK_NOTE};
#[cfg(feature = "wallet")]
use crate::poseidon2::{hash_note, hash_pk};
use crate::sha_backend::Sha256Backend;
use crate::gkr::{FOREST_SUBTREES, MERKLE_DEPTH_4ARY};

pub const SUBTREE_CAPACITY: u32 = 1u32 << (2 * MERKLE_DEPTH_4ARY); // 4^11 = 4,194,304 notes/sealed subtree
pub const SEALED_SLOTS: usize = 212;                               // slots 0..212 = sealed height-11 subtrees
pub const ACTIVE_SLOT_BASE: usize = SEALED_SLOTS;                  // slots 212..256 = 11 levels × 4 active peaks
pub const ACTIVE_SLOTS: usize = MERKLE_DEPTH_4ARY * 4;             // 44 active frontier peak slots
pub const EPOCH_CAPACITY: u32 = SUBTREE_CAPACITY * (SEALED_SLOTS as u32); // 889,192,448 notes/epoch (unbounded multi-epoch!)

/// Canonical KoalaBear sentinel `< KB_P` strictly disjoint from all valid `global_pos ∈ [0, 889_192_448)`.
pub const UNOCCUPIED_BASE_POS: u32 = 1u32 << 30;

/// Compile-time sentinel digest for unoccupied forest slots.
/// Security against spending an unoccupied slot relies on TWO independent checks:
/// (1) `UNOCCUPIED_BASE_POS = 1 << 30` is strictly disjoint from valid `global_pos ∈ [0, EPOCH_CAPACITY)`,
///     and the circuit binds `base_pos[slot]` via `R_ext` + `local_path < 4^height`;
/// (2) `inp[0..8]` has no known `hash_pk(spend_sk)` preimage (and carries `amount = 0`).
pub const UNOCCUPIED_ROOT: Digest = {
    let mut inp = [Kb::ZERO; P2_T];
    inp[0] = Kb(0x4155_4452); // "AUDR"
    inp[1] = Kb(0x554E_4F43); // "UNOC"
    inp[2] = Kb(0x534C_4F54); // "SLOT"
    inp[3] = Kb(0x7EFE_CAFE);
    poseidon2_compress(&inp, TWK_NOTE)
};

/// Deterministic peak height (`0..=11`) from forest slot index `0..256` (zero storage needed!).
#[inline(always)]
pub const fn forest_slot_height(slot: usize) -> u32 {
    if slot < SEALED_SLOTS {
        MERKLE_DEPTH_4ARY as u32
    } else {
        ((slot - SEALED_SLOTS) >> 2) as u32
    }
}

/// Deterministic `base_pos` for all `256` forest slots from `(active_base_pos[44], sealed_count)`.
#[inline(never)]
pub fn build_full_base_pos(active_base_pos: &[u32; ACTIVE_SLOTS], sealed_count: u8, out: &mut [u32; FOREST_SUBTREES]) {
    let sc = sealed_count as usize;
    for s in 0..SEALED_SLOTS {
        out[s] = if s < sc { (s as u32) << (2 * MERKLE_DEPTH_4ARY) } else { UNOCCUPIED_BASE_POS };
    }
    for i in 0..ACTIVE_SLOTS {
        out[ACTIVE_SLOT_BASE + i] = active_base_pos[i];
    }
}

/// Exact `148`-byte reverse-delta record for one `append_one` mutation (`64 × 148 B + 32 B = 9,504 B <= 10 KB` CPI cap!).
/// Enables `< 3k CU` zero-hash bit-exact reconstruction of the `256`-root + `44`-`base_pos` forest at ANY of the last `64` appends!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForestUndoDelta {
    /// `0xFF` if 0-hash append, else `0..=10` (the level whose 4 peaks were merged into `dst_slot`).
    pub merged_k: u8,
    /// Level-0 slot (`0..=3`) where the new leaf `cm` was placed.
    pub leaf_slot0: u8,
    /// Destination slot (`0..255`) where merged parent was placed (only used if `merged_k != 0xFF`).
    pub dst_slot: u8,
    pub pad: u8,
    /// Former `active_base_pos` of the 4 merged children at level `merged_k`.
    pub old_base_pos: [u32; 4],
    /// Former `roots` of the 4 merged children at level `merged_k`.
    pub old_digests: [Digest; 4],
}

impl ForestUndoDelta {
    pub const SERIALIZED_LEN: usize = 148;

    pub const fn empty() -> Self {
        Self {
            merged_k: 0xFF,
            leaf_slot0: 0,
            dst_slot: 0,
            pad: 0,
            old_base_pos: [UNOCCUPIED_BASE_POS; 4],
            old_digests: [UNOCCUPIED_ROOT; 4],
        }
    }

    #[inline(never)]
    pub fn write_to(&self, dst: &mut [u8]) {
        dst[0] = self.merged_k;
        dst[1] = self.leaf_slot0;
        dst[2] = self.dst_slot;
        dst[3] = 0;
        for i in 0..4 {
            dst[4 + i * 4..8 + i * 4].copy_from_slice(&self.old_base_pos[i].to_le_bytes());
        }
        let mut off = 20;
        for c in 0..4 {
            for l in 0..8 {
                dst[off..off + 4].copy_from_slice(&self.old_digests[c][l].0.to_le_bytes());
                off += 4;
            }
        }
    }

    #[inline(never)]
    pub fn read_from(src: &[u8]) -> Result<Self, u32> {
        if src.len() < Self::SERIALIZED_LEN {
            return Err(8410);
        }
        let merged_k = src[0];
        let leaf_slot0 = src[1];
        let dst_slot = src[2];
        let mut old_base_pos = [UNOCCUPIED_BASE_POS; 4];
        for i in 0..4 {
            old_base_pos[i] = u32::from_le_bytes([src[4 + i * 4], src[5 + i * 4], src[6 + i * 4], src[7 + i * 4]]);
        }
        let mut old_digests = [UNOCCUPIED_ROOT; 4];
        let mut off = 20;
        for c in 0..4 {
            for l in 0..8 {
                let v = u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]]);
                if v >= KB_P {
                    return Err(8102);
                }
                old_digests[c][l] = Kb(v);
                off += 4;
            }
        }
        Ok(Self { merged_k, leaf_slot0, dst_slot, pad: 0, old_base_pos, old_digests })
    }
}

/// `#![no_std]` `O(1)` `<= 1`-Hash Regular Redundant 4-ary `16 × 16` Tensor Forest!
/// - `66.67%` of appends: **0 Poseidon2 hashes!**
/// - `33.33%` of appends: **1 Poseidon2 hash!**
/// - Hard worst-case: **<= 1 Poseidon2 hash EVER** across all `889,192,448` notes in the epoch!
#[derive(Clone, Copy)]
pub struct RedundantForest {
    pub roots: [Digest; FOREST_SUBTREES],
    pub active_base_pos: [u32; ACTIVE_SLOTS],
    pub digits: [u8; MERKLE_DEPTH_4ARY],
    pub sealed_count: u8,
    pub next_seq: u32,
}

impl RedundantForest {
    pub const fn empty() -> Self {
        Self {
            roots: [UNOCCUPIED_ROOT; FOREST_SUBTREES],
            active_base_pos: [UNOCCUPIED_BASE_POS; ACTIVE_SLOTS],
            digits: [0u8; MERKLE_DEPTH_4ARY],
            sealed_count: 0,
            next_seq: 0,
        }
    }

    /// Append ONE note commitment `cm` in `O(1)` (`<= 1` Poseidon2 hash EVER!), returning `(global_pos, undo_delta)`.
    #[inline(never)]
    pub fn append_one(&mut self, cm: Digest) -> Result<(u32, ForestUndoDelta), u32> {
        if self.next_seq >= EPOCH_CAPACITY {
            return Err(8400);
        }
        let mut undo = ForestUndoDelta::empty();

        // Phase 1: Flush the LOWEST level `k` with `digits[k] == 4` (if any) via EXACTLY 1 Poseidon2 hash!
        // Regular redundant radix-4 theorem guarantees `digits[k+1] < 4` ALWAYS and `digits[0] < 4` after this step!
        let mut merge_k: Option<usize> = None;
        for k in 0..MERKLE_DEPTH_4ARY {
            if self.digits[k] == 4 {
                merge_k = Some(k);
                break;
            }
        }
        if let Some(k) = merge_k {
            let base_slot = ACTIVE_SLOT_BASE + 4 * k;
            let base_act = 4 * k;
            let c0 = self.roots[base_slot];
            let c1 = self.roots[base_slot + 1];
            let c2 = self.roots[base_slot + 2];
            let c3 = self.roots[base_slot + 3];
            undo.merged_k = k as u8;
            undo.old_digests = [c0, c1, c2, c3];
            undo.old_base_pos = [
                self.active_base_pos[base_act],
                self.active_base_pos[base_act + 1],
                self.active_base_pos[base_act + 2],
                self.active_base_pos[base_act + 3],
            ];
            let parent = hash_merkle_4ary(k, &c0, &c1, &c2, &c3);
            let parent_bp = undo.old_base_pos[0];

            // Clear level `k`
            for s in 0..4 {
                self.roots[base_slot + s] = UNOCCUPIED_ROOT;
                self.active_base_pos[base_act + s] = UNOCCUPIED_BASE_POS;
            }
            self.digits[k] = 0;

            // Place `parent` at level `k + 1` (or seal into `roots[sealed_count]` if `k == 10`)
            if k + 1 < MERKLE_DEPTH_4ARY {
                let dst_s = self.digits[k + 1] as usize;
                if dst_s >= 4 {
                    return Err(8403);
                }
                let dst_act = 4 * (k + 1) + dst_s;
                let dst_slot = ACTIVE_SLOT_BASE + dst_act;
                self.roots[dst_slot] = parent;
                self.active_base_pos[dst_act] = parent_bp;
                self.digits[k + 1] = (dst_s + 1) as u8;
                undo.dst_slot = dst_slot as u8;
            } else {
                let sc = self.sealed_count as usize;
                if sc >= SEALED_SLOTS {
                    return Err(8400);
                }
                self.roots[sc] = parent;
                self.sealed_count = (sc + 1) as u8;
                undo.dst_slot = sc as u8;
            }
        }

        // Phase 2: Insert new height-0 leaf `cm` at level 0 (ZERO hashes!).
        let s0 = self.digits[0] as usize;
        if s0 >= 4 {
            return Err(8403);
        }
        let global_pos = self.next_seq;
        self.roots[ACTIVE_SLOT_BASE + s0] = cm;
        self.active_base_pos[s0] = global_pos;
        self.digits[0] = (s0 + 1) as u8;
        self.next_seq = global_pos + 1;
        undo.leaf_slot0 = s0 as u8;

        Ok((global_pos, undo))
    }

    /// Exact zero-hash inverse of `append_one`: unwinds ONE `ForestUndoDelta` in pure memory writes!
    #[inline(never)]
    pub fn unwind_one(&mut self, undo: &ForestUndoDelta) -> Result<(), u32> {
        if self.next_seq == 0 || self.digits[0] == 0 {
            return Err(8411);
        }
        let s0 = undo.leaf_slot0 as usize;
        if s0 >= 4 || (s0 + 1) as u8 != self.digits[0] {
            return Err(8411);
        }
        self.roots[ACTIVE_SLOT_BASE + s0] = UNOCCUPIED_ROOT;
        self.active_base_pos[s0] = UNOCCUPIED_BASE_POS;
        self.digits[0] -= 1;
        self.next_seq -= 1;

        if undo.merged_k != 0xFF {
            let k = undo.merged_k as usize;
            if k >= MERKLE_DEPTH_4ARY || self.digits[k] != 0 {
                return Err(8412);
            }
            let dst = undo.dst_slot as usize;
            if k + 1 < MERKLE_DEPTH_4ARY {
                if !(ACTIVE_SLOT_BASE..FOREST_SUBTREES).contains(&dst) || self.digits[k + 1] == 0 {
                    return Err(8412);
                }
                self.roots[dst] = UNOCCUPIED_ROOT;
                self.active_base_pos[dst - ACTIVE_SLOT_BASE] = UNOCCUPIED_BASE_POS;
                self.digits[k + 1] -= 1;
            } else {
                if dst >= SEALED_SLOTS || self.sealed_count == 0 || dst + 1 != self.sealed_count as usize {
                    return Err(8412);
                }
                self.roots[dst] = UNOCCUPIED_ROOT;
                self.sealed_count -= 1;
            }
            let base_slot = ACTIVE_SLOT_BASE + 4 * k;
            let base_act = 4 * k;
            for s in 0..4 {
                self.roots[base_slot + s] = undo.old_digests[s];
                self.active_base_pos[base_act + s] = undo.old_base_pos[s];
            }
            self.digits[k] = 4;
        }
        Ok(())
    }

    #[inline]
    pub fn full_base_pos(&self) -> [u32; FOREST_SUBTREES] {
        let mut out = [UNOCCUPIED_BASE_POS; FOREST_SUBTREES];
        build_full_base_pos(&self.active_base_pos, self.sealed_count, &mut out);
        out
    }
}

/// Derive a canonical 8-limb KoalaBear `Digest` from SHA-256 bytes via rejection sampling (`< KB_P`).
#[inline]
pub fn digest_from_seed<H: Sha256Backend>(h: H, tag: &[u8], seed: &[u8]) -> Digest {
    let mut out = [Kb::ZERO; 8];
    let mut ctr = 0u32;
    let mut filled = 0usize;
    while filled < 8 {
        let cb = ctr.to_le_bytes();
        let d = h.hash_slices(&[tag, seed, &cb]);
        ctr += 1;
        for chunk in d.chunks_exact(4) {
            if filled >= 8 {
                break;
            }
            let raw = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) & 0x7fff_ffff;
            if raw < KB_P {
                out[filled] = Kb(raw);
                filled += 1;
            }
        }
    }
    out
}

/// The asset a note is in: a 62-bit hash of the token's mint, its decimals and `attempt`.
///
/// `decimals` is part of it, so a wrong value for a token (from an RPC, for example) gives the id of a different asset
/// instead of a wrong amount. `attempt` is 0 for every token, unless the vault of attempt 0 belongs to another mint with
/// the same hash. The token then uses the next attempt, so nobody can keep a token out by grinding a colliding mint.
/// Native SOL has a zero mint, 9 decimals and attempt 0.
pub fn derive_asset_id<H: Sha256Backend>(h: H, mint: &[u8; 32], decimals: u8, attempt: u8) -> [Kb; 2] {
    let mut seed = [0u8; 34];
    seed[..32].copy_from_slice(mint);
    seed[32] = decimals;
    seed[33] = attempt;
    let d = digest_from_seed(h, b"AUDR-ASSET-ID2|", &seed);
    [d[0], d[1]]
}

// =============================================================================
// CLIENT-SIDE O(1) REDUNDANT 4-ARY 16×16 MASP FOREST TRACKER (`std`)
// =============================================================================

#[cfg(feature = "std")]
pub mod forest {
    use super::*;
    #[cfg(feature = "prover")]
    use crate::gkr::prover::AudrenInputWitness;
    use std::collections::HashMap;

    /// Complete `889,192,448`-note/epoch client mirror of on-chain `RedundantForest` with `O(1)` global-index witness lookup!
    #[derive(Clone)]
    pub struct RedundantForestClient {
        pub state: RedundantForest,
        /// `nodes[level]` maps `global_pos >> (2 * level)` -> `Digest` for all created nodes (`level = 0..=11`).
        nodes: [HashMap<u32, Digest>; MERKLE_DEPTH_4ARY + 1],
    }

    impl Default for RedundantForestClient {
        fn default() -> Self {
            Self::new()
        }
    }

    impl RedundantForestClient {
        pub fn new() -> Self {
            Self {
                state: RedundantForest::empty(),
                nodes: core::array::from_fn(|_| HashMap::new()),
            }
        }

        pub fn try_append(&mut self, cm: Digest) -> Result<(u32, ForestUndoDelta), u32> {
            let (global_pos, undo) = self.state.append_one(cm)?;
            if undo.merged_k != 0xFF {
                let k = undo.merged_k as usize;
                let parent_bp = undo.old_base_pos[0];
                let parent_digest = self.state.roots[undo.dst_slot as usize];
                self.nodes[k + 1].insert(parent_bp >> (2 * (k + 1)), parent_digest);
            }
            self.nodes[0].insert(global_pos, cm);
            Ok((global_pos, undo))
        }

        pub fn append(&mut self, cm: Digest) -> u32 {
            self.try_append(cm).expect("epoch full (889M notes)").0
        }

        /// Locate the unique current `(slot, height, base_pos)` peak owning `global_pos` (`O(1)` <= 44 checks).
        pub fn find_peak_for(&self, global_pos: u32) -> Result<(u8, u8, u32), u32> {
            if global_pos >= self.state.next_seq {
                return Err(8401);
            }
            let sealed_idx = (global_pos >> (2 * MERKLE_DEPTH_4ARY)) as usize;
            if sealed_idx < self.state.sealed_count as usize {
                return Ok((sealed_idx as u8, MERKLE_DEPTH_4ARY as u8, (sealed_idx as u32) << (2 * MERKLE_DEPTH_4ARY)));
            }
            for k in 0..MERKLE_DEPTH_4ARY {
                let span = 1u32 << (2 * k);
                let cnt = self.state.digits[k] as usize;
                for s in 0..cnt {
                    let act = 4 * k + s;
                    let bp = self.state.active_base_pos[act];
                    if global_pos >= bp && global_pos < bp + span {
                        return Ok(((ACTIVE_SLOT_BASE + act) as u8, k as u8, bp));
                    }
                }
            }
            Err(8402)
        }

        /// Build exact `AudrenInputWitness` for `global_pos` against `self`'s current snapshot (works at ANY height `0..=11`!).
        /// Takes BOTH cold `spend_sk` and viewing/nullifier key `nk` (split-key circuit).
        #[cfg(feature = "prover")]
        pub fn try_witness_for(
            &self,
            spend_sk: Digest,
            nk: Digest,
            rho: Digest,
            amount: u64,
            asset_id: [Kb; 2],
            global_pos: u32,
        ) -> Result<AudrenInputWitness, u32> {
            let (slot, height, base_pos) = self.find_peak_for(global_pos)?;
            let local_path = global_pos - base_pos;
            let mut siblings = [[[Kb::ZERO; 8]; 3]; MERKLE_DEPTH_4ARY];
            let h = height as usize;
            for k in 0..h {
                let idx_k = global_pos >> (2 * k);
                let ch_slot = (idx_k & 3) as usize;
                let base_k = idx_k & !3;
                let mut si = 0usize;
                for ch in 0..4 {
                    if ch != ch_slot {
                        siblings[k][si] = *self.nodes[k].get(&(base_k + ch as u32)).ok_or(8402u32)?;
                        si += 1;
                    }
                }
            }
            Ok(AudrenInputWitness {
                spend_sk,
                nk,
                rho,
                amount,
                asset_id,
                slot,
                height,
                base_pos,
                local_path,
                siblings,
            })
        }

        #[cfg(feature = "prover")]
        pub fn witness_for(
            &self,
            spend_sk: Digest,
            nk: Digest,
            rho: Digest,
            amount: u64,
            asset_id: [Kb; 2],
            global_pos: u32,
        ) -> AudrenInputWitness {
            self.try_witness_for(spend_sk, nk, rho, amount, asset_id, global_pos)
                .expect("missing node for global_pos")
        }

        /// Reconstruct an exact client mirror directly from an ordered slice of on-chain `LeafPage` commitments (ZERO indexer!).
        pub fn from_leaf_commitments(leaves: &[Digest]) -> Result<Self, u32> {
            let mut c = Self::new();
            for &cm in leaves {
                c.try_append(cm)?;
            }
            Ok(c)
        }

        #[inline]
        pub fn forest_roots(&self) -> [Digest; FOREST_SUBTREES] {
            self.state.roots
        }

        #[inline]
        pub fn forest_base_pos(&self) -> [u32; FOREST_SUBTREES] {
            self.state.full_base_pos()
        }
    }
}

/// Compact **Active-Peaks-Only Checkpoint (`1,648 B`)** (immune to 1-slot 200+ deposit-burst `RootHistory` eviction!).
/// Because the `212` sealed height-11 subtrees are permanently immutable once sealed, storing ONLY the `44` active
/// peaks (`44 × 32 = 1,408 B`) + `44` active base positions (`44 × 4 = 176 B`) + `64 B` header = **`1,648 B`**!
/// Six time-pinned checkpoints + `64 B` ring header = **`9,952 B <= 10,240 B`** (one single CPI-creatable Solana PDA!).
pub const ACTIVE_CKPT_HDR: usize = 64;
pub const ACTIVE_CKPT_SIZE: usize = ACTIVE_CKPT_HDR + ACTIVE_SLOTS * 32 + ACTIVE_SLOTS * 4; // 1,648 B!
pub const CKPT_RING_HDR: usize = 64;
pub const CKPT_RING_CAP: usize = 6;
pub const CKPT_RING_SIZE: usize = CKPT_RING_HDR + CKPT_RING_CAP * ACTIVE_CKPT_SIZE; // 9,952 B <= 10,240 B!

// =============================================================================
// SPENT NOTES: 64 SHARDS, EACH AN INDEXED MERKLE TREE (SHA-256, DEPTH 30) PLUS A SHORT QUEUE
// No rent per spend. `2^30` nullifiers fit into one shard, more than a whole epoch holds.
// =============================================================================

pub mod imt {
    use crate::sha_backend::Sha256Backend;
    pub use audren_core::{
        imt_shard_of, IMT_DEPTH, IMT_FRONTIER_OFF, IMT_LOG_OFF, IMT_MAX_LEAVES_PER_SHARD, IMT_RING, IMT_ROOTS_OFF, IMT_SHARDS,
        IMT_SHARD_SIZE, MAGIC_IMT,
    };

    /// Minimal pure-Rust `const fn` FIPS 180-4 SHA-256 (used ONLY at compile time to precompute
    /// `EMPTY_IMT_NODES`, `IMT_SENTINEL_LEAF`, and `IMT_INIT_ROOT` -> `0 CU` on Solana!).
    const K256: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    const fn sha256_const(msg: &[u8]) -> [u8; 32] {
        let mut h: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
        ];
        // Supports messages up to 119 bytes (sufficient for IMT empty/leaf/node hashes <= 78 bytes).
        let mut buf = [0u8; 128];
        let mut i = 0;
        while i < msg.len() {
            buf[i] = msg[i];
            i += 1;
        }
        buf[msg.len()] = 0x80;
        let blocks = if msg.len() + 9 <= 64 { 1 } else { 2 };
        let bit_len = (msg.len() as u64) * 8;
        let len_off = blocks * 64 - 8;
        let bl = bit_len.to_be_bytes();
        let mut j = 0;
        while j < 8 {
            buf[len_off + j] = bl[j];
            j += 1;
        }
        let mut blk = 0;
        while blk < blocks {
            let off = blk * 64;
            let mut w = [0u32; 64];
            let mut t = 0;
            while t < 16 {
                let p = off + t * 4;
                w[t] = u32::from_be_bytes([buf[p], buf[p + 1], buf[p + 2], buf[p + 3]]);
                t += 1;
            }
            while t < 64 {
                let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
                let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
                w[t] = w[t - 16].wrapping_add(s0).wrapping_add(w[t - 7]).wrapping_add(s1);
                t += 1;
            }
            let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
                (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
            let mut r = 0;
            while r < 64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[r]).wrapping_add(w[r]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
                r += 1;
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
            h[5] = h[5].wrapping_add(f);
            h[6] = h[6].wrapping_add(g);
            h[7] = h[7].wrapping_add(hh);
            blk += 1;
        }
        let mut out = [0u8; 32];
        let mut k = 0;
        while k < 8 {
            let b = h[k].to_be_bytes();
            out[k * 4] = b[0];
            out[k * 4 + 1] = b[1];
            out[k * 4 + 2] = b[2];
            out[k * 4 + 3] = b[3];
            k += 1;
        }
        out
    }

    const fn hash_imt_node_const(level: u8, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut buf = [0u8; 75];
        let tag = b"AUDR-IMTN|";
        let mut i = 0;
        while i < 10 { buf[i] = tag[i]; i += 1; }
        buf[10] = level;
        let mut j = 0;
        while j < 32 {
            buf[11 + j] = left[j];
            buf[43 + j] = right[j];
            j += 1;
        }
        sha256_const(&buf)
    }

    /// Precomputed empty subtree hashes at levels `0..30` (`0 CU` on Solana!).
    pub const EMPTY_IMT_NODES: [[u8; 32]; IMT_DEPTH] = {
        let mut nodes = [[0u8; 32]; IMT_DEPTH];
        nodes[0] = sha256_const(b"AUDR-IMTE|");
        let mut k = 1;
        while k < IMT_DEPTH {
            nodes[k] = hash_imt_node_const((k - 1) as u8, &nodes[k - 1], &nodes[k - 1]);
            k += 1;
        }
        nodes
    };

    /// Precomputed hash of sentinel leaf `0`: `(val = [0; 32], next_val = [0xFF; 32], next_idx = 0)`.
    pub const IMT_SENTINEL_LEAF: [u8; 32] = {
        let mut buf = [0u8; 78];
        let tag = b"AUDR-IMTL|";
        let mut i = 0;
        while i < 10 { buf[i] = tag[i]; i += 1; }
        let mut j = 0;
        while j < 32 { buf[42 + j] = 0xFF; j += 1; }
        sha256_const(&buf)
    };

    /// Precomputed initial root of an empty shard containing ONLY sentinel leaf `0` (`next_idx = 1`).
    pub const IMT_INIT_ROOT: [u8; 32] = {
        let mut cur = IMT_SENTINEL_LEAF;
        let mut k = 0;
        while k < IMT_DEPTH {
            cur = hash_imt_node_const(k as u8, &cur, &EMPTY_IMT_NODES[k]);
            k += 1;
        }
        cur
    };

    /// Exact active sibling depth `0..=30` needed on the wire for `low_path` when shard has `next_idx` leaves!
    #[inline(always)]
    pub const fn imt_active_depth(next_idx: u32) -> usize {
        if next_idx <= 1 {
            0
        } else {
            (32 - (next_idx - 1).leading_zeros()) as usize
        }
    }

    /// Fixed part of a witness: `low_val(32) low_next_val(32) low_next_idx(4) low_idx(4) base(4)`.
    pub const IMT_WITNESS_HDR: usize = 76;

    /// Length of a witness made from a tree that holds `base` nullifiers.
    #[inline(always)]
    pub const fn imt_witness_len(base: u32) -> usize {
        IMT_WITNESS_HDR + imt_active_depth(base + 1) * 32
    }

    #[inline(always)]
    pub fn hash_imt_leaf<H: Sha256Backend>(
        h: H,
        val: &[u8; 32],
        next_val: &[u8; 32],
        next_idx: u32,
    ) -> [u8; 32] {
        let ni = next_idx.to_le_bytes();
        h.hash_slices(&[b"AUDR-IMTL|", val, next_val, &ni])
    }

    #[inline(always)]
    pub fn hash_imt_node<H: Sha256Backend>(
        h: H,
        level: u8,
        left: &[u8; 32],
        right: &[u8; 32],
    ) -> [u8; 32] {
        let lv = [level];
        h.hash_slices(&[b"AUDR-IMTN|", &lv, left, right])
    }

    /// The nullifier was claimed before, or the witness does not show that it was not.
    pub const IMT_DOUBLE_SPEND: u32 = 8510;
    /// The shard holds as many nullifiers as it can.
    pub const IMT_FULL: u32 = 8511;
    /// The witness does not verify, or is older than the shard remembers.
    pub const IMT_BAD_WITNESS: u32 = 8512;
    /// The witness has the wrong length.
    pub const IMT_BAD_WITNESS_LEN: u32 = 8513;
    /// `IMT_RING` nullifiers wait to be folded into the tree.
    pub const IMT_QUEUE_FULL: u32 = 8514;

    struct Witness<'a> {
        low_val: &'a [u8; 32],
        low_next_val: &'a [u8; 32],
        low_next_idx: u32,
        low_idx: u32,
        base: u32,
        siblings: &'a [u8],
    }

    #[inline(always)]
    fn u32_at(b: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    }

    #[inline(always)]
    fn arr32(b: &[u8], off: usize) -> &[u8; 32] {
        b[off..off + 32].try_into().unwrap()
    }

    /// Length of the witness at the start of `bytes`, read from its own `base`. `None` when it is cut off.
    pub fn imt_witness_len_at(bytes: &[u8]) -> Option<usize> {
        if bytes.len() < IMT_WITNESS_HDR {
            return None;
        }
        let base = u32_at(bytes, 72);
        if base >= IMT_MAX_LEAVES_PER_SHARD {
            return None;
        }
        let len = imt_witness_len(base);
        (bytes.len() >= len).then_some(len)
    }

    fn parse_witness(bytes: &[u8]) -> Result<Witness<'_>, u32> {
        if imt_witness_len_at(bytes) != Some(bytes.len()) {
            return Err(IMT_BAD_WITNESS_LEN);
        }
        Ok(Witness {
            low_val: arr32(bytes, 0),
            low_next_val: arr32(bytes, 32),
            low_next_idx: u32_at(bytes, 64),
            low_idx: u32_at(bytes, 68),
            base: u32_at(bytes, 72),
            siblings: &bytes[IMT_WITNESS_HDR..],
        })
    }

    impl Witness<'_> {
        /// Whether `nf` lies strictly between two neighbours of a tree with `base` nullifiers (and the sentinel).
        #[inline(always)]
        fn leaves_room_for(&self, nf: &[u8; 32]) -> bool {
            self.low_idx <= self.base && self.low_val < nf && nf < self.low_next_val
        }

        #[inline(always)]
        fn sibling(&self, level: usize) -> &[u8; 32] {
            if (level + 1) * 32 <= self.siblings.len() {
                arr32(self.siblings, level * 32)
            } else {
                &EMPTY_IMT_NODES[level]
            }
        }

        #[inline(always)]
        fn parent<H: Sha256Backend>(&self, h: H, level: usize, node: &[u8; 32]) -> [u8; 32] {
            if ((self.low_idx >> level) & 1) == 0 {
                hash_imt_node(h, level as u8, node, self.sibling(level))
            } else {
                hash_imt_node(h, level as u8, self.sibling(level), node)
            }
        }

        /// Root of the tree in which the low leaf sits at `low_idx` below these siblings.
        #[inline(never)]
        fn root<H: Sha256Backend>(&self, h: H) -> [u8; 32] {
            let mut node = hash_imt_leaf(h, self.low_val, self.low_next_val, self.low_next_idx);
            for level in 0..IMT_DEPTH {
                node = self.parent(h, level, &node);
            }
            node
        }
    }

    /// One nullifier shard, worked on in place in its account bytes (`IMT_SHARD_SIZE`).
    ///
    /// Every claimed nullifier gets the next claim index. The first `folded = next_idx - 1` of them are in the tree, the
    /// rest are pending: spent, but not in the tree yet. The shard remembers the root after each of the last `IMT_RING`
    /// folds and the last `IMT_RING` claims. A claim therefore does not need a witness for the newest tree. It needs one
    /// for a remembered tree, and the shard itself compares the nullifier with everything claimed since that tree. Other
    /// spends that land in between cannot invalidate it.
    ///
    /// No nullifier is ever claimed twice: at each claim, everything claimed before is either in the tree the witness is
    /// for (which the witness excludes) or in the log after it (which is compared entry by entry).
    pub struct ImtShardMut<'a> {
        d: &'a mut [u8],
    }

    impl<'a> ImtShardMut<'a> {
        /// `d` must be the bytes of a shard account. The caller has checked owner, magic, epoch and address.
        pub fn new(d: &'a mut [u8]) -> Result<Self, u32> {
            if d.len() != IMT_SHARD_SIZE {
                return Err(IMT_BAD_WITNESS);
            }
            Ok(Self { d })
        }

        /// Writes an empty shard into zeroed account bytes.
        pub fn init(d: &'a mut [u8], epoch: u32, shard: u8, bump: u8) -> Result<Self, u32> {
            let mut s = Self::new(d)?;
            s.d.fill(0);
            s.d[0..8].copy_from_slice(&MAGIC_IMT);
            s.d[8..12].copy_from_slice(&epoch.to_le_bytes());
            s.d[12] = shard;
            s.d[13] = bump;
            s.set_u32(16, 1);
            s.set_32(32, &IMT_INIT_ROOT);
            s.set_32(IMT_FRONTIER_OFF, &IMT_SENTINEL_LEAF);
            s.set_32(IMT_ROOTS_OFF, &IMT_INIT_ROOT);
            Ok(s)
        }

        #[inline(always)]
        fn set_u32(&mut self, off: usize, v: u32) {
            self.d[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }

        #[inline(always)]
        fn set_32(&mut self, off: usize, v: &[u8; 32]) {
            self.d[off..off + 32].copy_from_slice(v);
        }

        /// Leaves of the tree, the sentinel included.
        #[inline(always)]
        pub fn next_idx(&self) -> u32 {
            u32_at(self.d, 16)
        }

        /// Nullifiers claimed in this shard so far.
        #[inline(always)]
        pub fn claimed(&self) -> u32 {
            u32_at(self.d, 20)
        }

        /// Root of the current tree.
        #[inline(always)]
        pub fn root(&self) -> [u8; 32] {
            *arr32(self.d, 32)
        }

        #[inline(always)]
        fn log_off(claim: u32) -> usize {
            IMT_LOG_OFF + (claim as usize % IMT_RING) * 32
        }

        #[inline(always)]
        fn root_off(folded: u32) -> usize {
            IMT_ROOTS_OFF + (folded as usize % IMT_RING) * 32
        }

        /// `(folded, claimed)`, checked: a shard never folds more than was claimed.
        #[inline(always)]
        fn counts(&self) -> Result<(u32, u32), u32> {
            let folded = self.next_idx().checked_sub(1).ok_or(IMT_BAD_WITNESS)?;
            let claimed = self.claimed();
            if claimed < folded || (claimed - folded) as usize > IMT_RING {
                return Err(IMT_BAD_WITNESS);
            }
            Ok((folded, claimed))
        }

        /// Marks `nf` as spent, or fails without changing anything. Returns its claim index.
        #[inline(never)]
        pub fn claim<H: Sha256Backend>(&mut self, h: H, nf: &[u8; 32], witness: &[u8]) -> Result<u32, u32> {
            let (folded, claimed) = self.counts()?;
            if (claimed - folded) as usize == IMT_RING {
                return Err(IMT_QUEUE_FULL);
            }
            if claimed >= IMT_MAX_LEAVES_PER_SHARD - 1 {
                return Err(IMT_FULL);
            }
            let w = parse_witness(witness)?;
            if w.base > folded || (folded - w.base) as usize >= IMT_RING || (claimed - w.base) as usize > IMT_RING {
                return Err(IMT_BAD_WITNESS);
            }
            for i in w.base..claimed {
                if arr32(self.d, Self::log_off(i)) == nf {
                    return Err(IMT_DOUBLE_SPEND);
                }
            }
            if !w.leaves_room_for(nf) {
                return Err(IMT_DOUBLE_SPEND);
            }
            if w.base == claimed {
                // The witness is for the newest tree and nothing is pending, so the nullifier goes straight into the tree.
                self.insert(h, nf, &w)?;
            } else if &w.root(h) != arr32(self.d, Self::root_off(w.base)) {
                return Err(IMT_BAD_WITNESS);
            }
            self.set_32(Self::log_off(claimed), nf);
            self.set_u32(20, claimed + 1);
            Ok(claimed)
        }

        /// Moves the oldest pending nullifier into the tree. `Ok(false)` when there is none, or when the witness is not for
        /// the current tree, because somebody else folded in the meantime: that is progress too, not an error.
        #[inline(never)]
        pub fn fold<H: Sha256Backend>(&mut self, h: H, witness: &[u8]) -> Result<bool, u32> {
            let (folded, claimed) = self.counts()?;
            let w = parse_witness(witness)?;
            if folded == claimed || w.base != folded {
                return Ok(false);
            }
            let nf = *arr32(self.d, Self::log_off(folded));
            if !w.leaves_room_for(&nf) {
                return Err(IMT_BAD_WITNESS);
            }
            self.insert(h, &nf, &w)?;
            Ok(true)
        }

        /// Inserts `nf` behind the low leaf of `w`, a witness for the CURRENT tree, and appends its own leaf. Fails without
        /// changing anything when the witness does not lead to the current root.
        #[inline(never)]
        fn insert<H: Sha256Backend>(&mut self, h: H, nf: &[u8; 32], w: &Witness) -> Result<(), u32> {
            let n = self.next_idx();
            let act_d = imt_active_depth(n);
            // Climb with the low leaf as it is and as it will be. Where a node on this path is also a stored frontier node,
            // the frontier needs the new value.
            let mut old_h = hash_imt_leaf(h, w.low_val, w.low_next_val, w.low_next_idx);
            let mut new_h = hash_imt_leaf(h, w.low_val, nf, n);
            let mut changed = [false; IMT_DEPTH];
            let mut value = [[0u8; 32]; IMT_DEPTH];
            for k in 0..IMT_DEPTH {
                if ((n >> k) & 1) == 1 && (w.low_idx >> k) == ((n >> k) - 1) {
                    if &old_h != arr32(self.d, IMT_FRONTIER_OFF + k * 32) {
                        return Err(IMT_BAD_WITNESS);
                    }
                    changed[k] = true;
                    value[k] = new_h;
                }
                old_h = w.parent(h, k, &old_h);
                if k < act_d {
                    new_h = w.parent(h, k, &new_h);
                }
            }
            if old_h != self.root() {
                return Err(IMT_BAD_WITNESS);
            }
            for k in 0..IMT_DEPTH {
                if changed[k] {
                    self.set_32(IMT_FRONTIER_OFF + k * 32, &value[k]);
                }
            }
            // Append the new leaf with the frontier alone.
            let mut cur = hash_imt_leaf(h, nf, w.low_next_val, w.low_next_idx);
            let first_left = n.trailing_ones() as usize;
            for k in 0..IMT_DEPTH {
                if k == first_left {
                    self.set_32(IMT_FRONTIER_OFF + k * 32, &cur);
                }
                cur = if ((n >> k) & 1) == 1 {
                    hash_imt_node(h, k as u8, arr32(self.d, IMT_FRONTIER_OFF + k * 32), &cur)
                } else {
                    hash_imt_node(h, k as u8, &cur, &EMPTY_IMT_NODES[k])
                };
            }
            self.set_u32(16, n + 1);
            self.set_32(32, &cur);
            // `n` nullifiers are in the tree now: the sentinel is leaf 0.
            self.set_32(Self::root_off(n), &cur);
            Ok(())
        }
    }

    #[cfg(feature = "std")]
    #[derive(Clone, Debug)]
    pub struct ImtLeaf {
        pub val: [u8; 32],
        pub next_val: [u8; 32],
        pub next_idx: u32,
    }

    /// Client mirror of one shard: the tree, and the nullifiers that are claimed but not folded into it yet.
    #[cfg(feature = "std")]
    #[derive(Clone)]
    pub struct ImtShardClient {
        /// Claimed and not in the tree yet, oldest first.
        pub pending: std::collections::VecDeque<[u8; 32]>,
        pub leaves: std::vec::Vec<ImtLeaf>,
        /// Sorted index `(val -> leaf_idx)` for `O(log n)` predecessor lookup.
        pub sorted: std::collections::BTreeMap<[u8; 32], u32>,
        /// Sparse Merkle node cache `nodes[level][node_idx]` (`level = 0..=IMT_DEPTH`).
        nodes: [std::collections::HashMap<u32, [u8; 32]>; IMT_DEPTH + 1],
    }

    #[cfg(feature = "std")]
    impl Default for ImtShardClient {
        fn default() -> Self {
            Self::new()
        }
    }

    #[cfg(feature = "std")]
    impl ImtShardClient {
        pub fn new() -> Self {
            let mut c = Self {
                pending: std::collections::VecDeque::new(),
                leaves: std::vec![ImtLeaf {
                    val: [0u8; 32],
                    next_val: [0xFFu8; 32],
                    next_idx: 0,
                }],
                sorted: std::collections::BTreeMap::new(),
                nodes: core::array::from_fn(|_| std::collections::HashMap::new()),
            };
            c.sorted.insert([0u8; 32], 0);
            c.nodes[0].insert(0, IMT_SENTINEL_LEAF);
            let mut cur = IMT_SENTINEL_LEAF;
            for k in 0..IMT_DEPTH {
                cur = hash_imt_node_const(k as u8, &cur, &EMPTY_IMT_NODES[k]);
                c.nodes[k + 1].insert(0, cur);
            }
            c
        }

        pub fn root(&self) -> [u8; 32] {
            *self.nodes[IMT_DEPTH].get(&0).unwrap_or(&IMT_INIT_ROOT)
        }

        pub fn next_idx(&self) -> u32 {
            self.leaves.len() as u32
        }

        /// Mirror of a shard with these claims (in `NullifierPage` order), of which the first `folded` are in the tree.
        pub fn from_claims<H: Sha256Backend>(h: H, claims: &[[u8; 32]], folded: usize) -> Result<Self, u32> {
            if folded > claims.len() || claims.len() - folded > IMT_RING {
                return Err(IMT_BAD_WITNESS);
            }
            let mut c = Self::new();
            for nf in &claims[..folded] {
                c.insert(h, nf)?;
            }
            for nf in &claims[folded..] {
                if c.contains(nf) {
                    return Err(IMT_DOUBLE_SPEND);
                }
                c.pending.push_back(*nf);
            }
            Ok(c)
        }

        /// Whether `nf` is spent: in the tree or pending.
        pub fn contains(&self, nf: &[u8; 32]) -> bool {
            self.sorted.contains_key(nf) || self.pending.contains(nf)
        }

        /// Repeats what the program does with a claim whose witness is for the current tree.
        pub fn claim<H: Sha256Backend>(&mut self, h: H, nf: &[u8; 32]) -> Result<(), u32> {
            if self.contains(nf) {
                return Err(IMT_DOUBLE_SPEND);
            }
            if self.pending.is_empty() {
                return self.insert(h, nf).map(|_| ());
            }
            if self.pending.len() >= IMT_RING {
                return Err(IMT_QUEUE_FULL);
            }
            self.pending.push_back(*nf);
            Ok(())
        }

        /// Folds up to `max` pending nullifiers and returns the witnesses that make the program do the same.
        pub fn fold<H: Sha256Backend>(&mut self, h: H, max: usize) -> Result<std::vec::Vec<std::vec::Vec<u8>>, u32> {
            let mut out = std::vec::Vec::new();
            while out.len() < max {
                let Some(nf) = self.pending.pop_front() else { break };
                out.push(self.build_witness(&nf)?);
                self.insert(h, &nf)?;
            }
            Ok(out)
        }

        fn node_at(&self, level: usize, idx: u32) -> [u8; 32] {
            self.nodes[level].get(&idx).copied().unwrap_or(EMPTY_IMT_NODES[level])
        }

        fn set_leaf_hash<H: Sha256Backend>(&mut self, h: H, idx: u32, hash: [u8; 32]) {
            self.nodes[0].insert(idx, hash);
            let mut cur = hash;
            let mut pos = idx;
            for k in 0..IMT_DEPTH {
                let sib = self.node_at(k, pos ^ 1);
                cur = if (pos & 1) == 0 {
                    hash_imt_node(h, k as u8, &cur, &sib)
                } else {
                    hash_imt_node(h, k as u8, &sib, &cur)
                };
                pos >>= 1;
                self.nodes[k + 1].insert(pos, cur);
            }
        }

        /// Witness that `nf` is not in the tree as it is now. Refuses a nullifier that is spent.
        pub fn build_witness(&self, nf: &[u8; 32]) -> Result<std::vec::Vec<u8>, u32> {
            if self.contains(nf) {
                return Err(8510);
            }
            let (&low_val, &low_idx) = self.sorted.range(..*nf).next_back().ok_or(8510u32)?;
            let leaf = &self.leaves[low_idx as usize];
            if !(leaf.val < *nf && *nf < leaf.next_val) {
                return Err(8510);
            }
            let act_d = imt_active_depth(self.next_idx());
            let mut out = std::vec::Vec::with_capacity(IMT_WITNESS_HDR + act_d * 32);
            out.extend_from_slice(&low_val);
            out.extend_from_slice(&leaf.next_val);
            out.extend_from_slice(&leaf.next_idx.to_le_bytes());
            out.extend_from_slice(&low_idx.to_le_bytes());
            out.extend_from_slice(&(self.next_idx() - 1).to_le_bytes());
            let mut pos = low_idx;
            for k in 0..act_d {
                out.extend_from_slice(&self.node_at(k, pos ^ 1));
                pos >>= 1;
            }
            Ok(out)
        }

        /// Witness for `nf`, then the claim itself.
        pub fn build_witness_and_claim<H: Sha256Backend>(&mut self, h: H, nf: &[u8; 32]) -> Result<std::vec::Vec<u8>, u32> {
            let wit = self.build_witness(nf)?;
            self.claim(h, nf)?;
            Ok(wit)
        }

        /// Puts `nf` into the tree.
        fn insert<H: Sha256Backend>(&mut self, h: H, nf: &[u8; 32]) -> Result<u32, u32> {
            if self.sorted.contains_key(nf) {
                return Err(8510);
            }
            let n = self.leaves.len() as u32;
            if n >= IMT_MAX_LEAVES_PER_SHARD {
                return Err(8511);
            }
            let (_, &low_idx) = self.sorted.range(..*nf).next_back().ok_or(8510u32)?;
            let (low_val, old_next_val, old_next_idx) = {
                let l = &mut self.leaves[low_idx as usize];
                if !(l.val < *nf && *nf < l.next_val) {
                    return Err(8510);
                }
                let onv = l.next_val;
                let oni = l.next_idx;
                l.next_val = *nf;
                l.next_idx = n;
                (l.val, onv, oni)
            };
            let upd_h = hash_imt_leaf(h, &low_val, nf, n);
            self.set_leaf_hash(h, low_idx, upd_h);

            self.leaves.push(ImtLeaf {
                val: *nf,
                next_val: old_next_val,
                next_idx: old_next_idx,
            });
            self.sorted.insert(*nf, n);
            let new_h = hash_imt_leaf(h, nf, &old_next_val, old_next_idx);
            self.set_leaf_hash(h, n, new_h);
            Ok(n)
        }
    }

    /// Client mirror of all shards.
    #[cfg(feature = "std")]
    #[derive(Clone)]
    pub struct ImtClient {
        pub shards: std::vec::Vec<ImtShardClient>,
    }

    #[cfg(feature = "std")]
    impl Default for ImtClient {
        fn default() -> Self {
            Self::new()
        }
    }

    #[cfg(feature = "std")]
    impl ImtClient {
        pub fn new() -> Self {
            Self {
                shards: (0..IMT_SHARDS).map(|_| ImtShardClient::new()).collect(),
            }
        }

        pub fn shard_of(&self, nf: &[u8; 32]) -> &ImtShardClient {
            &self.shards[imt_shard_of(nf) as usize]
        }

        fn shard_of_mut(&mut self, nf: &[u8; 32]) -> &mut ImtShardClient {
            &mut self.shards[imt_shard_of(nf) as usize]
        }

        /// Whether `nf` is spent: in a tree or pending.
        pub fn contains(&self, nf: &[u8; 32]) -> bool {
            self.shard_of(nf).contains(nf)
        }

        /// Witness for `nf` from the tree as it is now. For a spend with two inputs, build both before claiming either: a
        /// witness that already counts on the first input fails when anything else lands in the shard before it.
        pub fn build_witness(&self, nf: &[u8; 32]) -> Result<std::vec::Vec<u8>, u32> {
            self.shard_of(nf).build_witness(nf)
        }

        pub fn claim<H: Sha256Backend>(&mut self, h: H, nf: &[u8; 32]) -> Result<(), u32> {
            self.shard_of_mut(nf).claim(h, nf)
        }
    }

    /// Account bytes of a valid made-up shard whose tree has `active_depth = depth` (`1..=30`), and the witness for its leaf 0
    /// (the sentinel). For worst-case compute measurements without half a billion inserts.
    #[cfg(feature = "std")]
    pub fn build_synthetic_depth_shard_and_witness<H: Sha256Backend>(
        h: H,
        depth: usize,
        epoch: u32,
        shard: u8,
        bump: u8,
    ) -> (std::vec::Vec<u8>, std::vec::Vec<u8>) {
        assert!((1..=IMT_DEPTH).contains(&depth));
        let n: u32 = (1u32 << (depth - 1)) + 1;
        assert_eq!(imt_active_depth(n), depth);
        let synth_leaf = h.hash_one(b"AUDR-SYNTH-DEEP-LEAF|");

        let mut left_sub = IMT_SENTINEL_LEAF;
        for k in 0..(depth - 1) {
            left_sub = hash_imt_node(h, k as u8, &left_sub, &EMPTY_IMT_NODES[k]);
        }
        let mut right_sub = synth_leaf;
        for k in 0..(depth - 1) {
            right_sub = hash_imt_node(h, k as u8, &right_sub, &EMPTY_IMT_NODES[k]);
        }
        let mut cur = hash_imt_node(h, (depth - 1) as u8, &left_sub, &right_sub);
        for k in depth..IMT_DEPTH {
            cur = hash_imt_node(h, k as u8, &cur, &EMPTY_IMT_NODES[k]);
        }

        let mut frontier = [[0u8; 32]; IMT_DEPTH];
        if depth == 1 {
            frontier[1] = hash_imt_node(h, 0, &IMT_SENTINEL_LEAF, &synth_leaf);
        } else {
            frontier[0] = synth_leaf;
            frontier[depth - 1] = left_sub;
        }
        let mut state = std::vec![0u8; IMT_SHARD_SIZE];
        {
            let mut s = ImtShardMut::init(&mut state, epoch, shard, bump).unwrap();
            s.set_u32(16, n);
            s.set_u32(20, n - 1);
            s.set_32(32, &cur);
            s.set_32(ImtShardMut::root_off(n - 1), &cur);
            for (k, node) in frontier.iter().enumerate() {
                s.set_32(IMT_FRONTIER_OFF + k * 32, node);
            }
        }

        let mut wit = std::vec::Vec::with_capacity(IMT_WITNESS_HDR + depth * 32);
        wit.extend_from_slice(&[0u8; 32]);
        wit.extend_from_slice(&[0xFFu8; 32]);
        wit.extend_from_slice(&0u32.to_le_bytes());
        wit.extend_from_slice(&0u32.to_le_bytes());
        wit.extend_from_slice(&(n - 1).to_le_bytes());
        for k in 0..(depth - 1) {
            wit.extend_from_slice(&EMPTY_IMT_NODES[k]);
        }
        wit.extend_from_slice(&right_sub);
        assert_eq!(wit.len(), imt_witness_len(n - 1));
        (state, wit)
    }
}

// =============================================================================
// AUDREN WALLET CRYPTOGRAPHY (`feature = "wallet"`):
// - Strict 3-Tier Key Hierarchy: `AudrenIdentity` (cold `spend_sk`) ->
//   `FullViewingKey` (`nk` + `self_backup_key` + `ivk`, `192 B` serialized) ->
//   `IncomingViewingKey` (Hybrid X-Wing `ML-KEM-768 + X25519` + Contact Channels, `128 B` serialized)
// - 55-Byte AEAD Compact Memos carrying 88-bit Encrypted Merchant Invoice/Order Ref (`inv_ref[11]`, `$0` extra rent!)
// - 24-Bit PQ-Safe View Tags (`99.999994%` skip rate) + Cached `XWingScanner`
// - Per-Payment Cryptographic `PaymentReceipt` (verifiable directly against on-chain `LeafPage`!)
// - Unlinkable Ephemeral DeFi Keys & On-Chain Dynamic Encrypted Memos (both Cold Recovery & Watch-Only FVK!)
// =============================================================================

#[cfg(feature = "wallet")]
pub mod pq_wallet {
    use super::*;
    use crate::poseidon2::hash_nullifier_checked;
    use crate::sha_backend::HostSha256;
    use chacha20poly1305::{
        aead::{AeadInPlace, KeyInit},
        ChaCha20Poly1305, Key, Nonce, Tag,
    };
    use hkdf::Hkdf;
    use ml_kem::{
        Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768,
    };
    use sha2::Sha256;
    use sha3::{Digest as Sha3Digest, Sha3_256};
    use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
    use zeroize::Zeroizing;

    /// Exact IETF `draft-connolly-cfrg-xwing-kem` 6-byte domain label (`\./^\` = `0x5c2e2f2f5e5c`).
    pub const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

    pub const MLKEM768_EK_LEN: usize = 1184;
    pub const MLKEM768_CT_LEN: usize = 1088;
    pub const X25519_LEN: usize = 32;
    pub const XWING_PK_LEN: usize = MLKEM768_EK_LEN + X25519_LEN; // 1,216 B (`ek_768 || pk_X`)
    pub const XWING_CT_LEN: usize = MLKEM768_CT_LEN + X25519_LEN; // 1,120 B (`ct_768 || ct_X`)
    pub const VIEW_TAG_LEN: usize = 3;                             // 24-bit PQ-safe fast scan filter!
    pub const INV_REF_LEN: usize = 11;                             // 88-bit encrypted merchant invoice/order ref (`$0` extra rent!)
    /// `1,166 B` = `1,120 B X-Wing ct || 3 B view_tag || 27 B ct(amount(8)+asset(8)+inv_ref(11)) || 16 B Poly1305 tag`!
    pub const STEALTH_XWING_MAIL_LEN: usize = XWING_CT_LEN + VIEW_TAG_LEN + 27 + 16; // 1,166 B!
    /// `55 B` = `12 B random nonce || 27 B ct(amount(8)+asset(8)+inv_ref(11)) || 16 B Poly1305 tag`!
    /// Fits EXACTLY into `CompactMemoPage` entry bytes `[9..64]` (`64 B` total -> `$0` extra rent for 88-bit invoice ref!).
    pub const COMPACT_MEMO_PAYLOAD_LEN: usize = 55;
    pub const SELF_BACKUP_LEN: usize = COMPACT_MEMO_PAYLOAD_LEN;
    pub const CHANNEL_MEMO_LEN: usize = COMPACT_MEMO_PAYLOAD_LEN;
    pub const DEFI_MEMO_LEN: usize = COMPACT_MEMO_PAYLOAD_LEN;

    /// Canonical serialized byte lengths for watch-only viewing keys.
    pub const FVK_BYTES_LEN: usize = 192; // owner_pk(32) || nk(32) || self_backup_key(32) || kem768_seed(64) || x25519_sk(32)
    pub const IVK_BYTES_LEN: usize = 128; // owner_pk(32) || kem768_seed(64) || x25519_sk(32)

    /// Uniform fixed-work 3-byte equality helper for public 24-bit view tags.
    #[inline]
    pub fn ct_eq_3(a: &[u8; 3], b: &[u8; 3]) -> bool {
        ((a[0] ^ b[0]) | (a[1] ^ b[1]) | (a[2] ^ b[2])) == 0
    }

    #[inline(never)]
    pub fn zeroize_bytes(buf: &mut [u8]) {
        for b in buf.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    #[inline(never)]
    fn zeroize_digest(d: &mut Digest) {
        for x in d.iter_mut() {
            unsafe { core::ptr::write_volatile(&mut x.0, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    #[inline]
    fn check_canonical_digest(d: &Digest) -> Result<(), &'static str> {
        for &x in d {
            if x.0 >= KB_P {
                return Err("non-canonical digest limb");
            }
        }
        Ok(())
    }

    #[inline]
    fn check_canonical_asset(asset_id: [Kb; 2]) -> Result<(), &'static str> {
        if asset_id[0].0 >= KB_P || asset_id[1].0 >= KB_P {
            return Err("non-canonical asset_id limb");
        }
        Ok(())
    }

    #[inline]
    fn xwing_combine(ss_m: &[u8], ss_x: &[u8; 32], ct_x: &[u8; 32], pk_x: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        let mut h = Sha3_256::new();
        h.update(ss_m);
        h.update(ss_x);
        h.update(ct_x);
        h.update(pk_x);
        h.update(XWING_LABEL);
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&h.finalize());
        out
    }

    #[inline]
    fn derive_xwing_pk(kem768_seed: &[u8; 64], x25519_sk: &[u8; 32]) -> [u8; XWING_PK_LEN] {
        let dk768 = DecapsulationKey::<MlKem768>::from_seed((*kem768_seed).into());
        let sk_x = X25519StaticSecret::from(*x25519_sk);
        let pk_x = X25519PublicKey::from(&sk_x);
        let mut xwing_pk = [0u8; XWING_PK_LEN];
        xwing_pk[0..MLKEM768_EK_LEN].copy_from_slice(dk768.encapsulation_key().to_bytes().as_slice());
        xwing_pk[MLKEM768_EK_LEN..XWING_PK_LEN].copy_from_slice(pk_x.as_bytes());
        drop(dk768);
        drop(sk_x);
        xwing_pk
    }

    /// Published static Hybrid X-Wing address for `@bob` (`1,216 B` PK: `ML-KEM-768 || X25519` + `owner_pk`).
    #[derive(Clone, Debug)]
    pub struct AudrenPublicAddress {
        pub owner_pk: Digest,
        pub xwing_pk: [u8; XWING_PK_LEN],
    }

    /// **Capability 1: Read-Only `IncomingViewingKey` (`ivk`)** (for merchants, notifications, checkout reconciliation).
    /// Can decrypt incoming Hybrid X-Wing mails, derive incoming Contact Channels, and read 88-bit invoice IDs.
    /// **CANNOT** compute nullifiers (`nk`), **CANNOT** decrypt change/self-backups, and **CANNOT** spend!
    pub struct IncomingViewingKey {
        pub owner_pk: Digest,
        kem768_seed: Zeroizing<[u8; 64]>,
        x25519_sk: Zeroizing<[u8; 32]>,
        pub xwing_pk: [u8; XWING_PK_LEN],
    }

    impl IncomingViewingKey {
        pub fn public_address(&self) -> AudrenPublicAddress {
            AudrenPublicAddress {
                owner_pk: self.owner_pk,
                xwing_pk: self.xwing_pk,
            }
        }

        pub fn kem768_seed(&self) -> &[u8; 64] {
            &self.kem768_seed
        }

        pub fn x25519_sk(&self) -> &[u8; 32] {
            &self.x25519_sk
        }

        /// Serialize to `128 B` (`owner_pk(32) || kem768_seed(64) || x25519_sk(32)`).
        pub fn to_bytes(&self) -> Zeroizing<[u8; IVK_BYTES_LEN]> {
            let mut out = Zeroizing::new([0u8; IVK_BYTES_LEN]);
            out[0..32].copy_from_slice(&digest_to_bytes(&self.owner_pk));
            out[32..96].copy_from_slice(&*self.kem768_seed);
            out[96..128].copy_from_slice(&*self.x25519_sk);
            out
        }

        /// Deserialize from `128 B` canonical IVK bytes.
        pub fn from_bytes(bytes: &[u8; IVK_BYTES_LEN]) -> Result<Self, &'static str> {
            let pk_raw: [u8; 32] = bytes[0..32].try_into().unwrap();
            let owner_pk = digest_from_bytes(&pk_raw).map_err(|_| "non-canonical owner_pk")?;
            let kem768_seed = Zeroizing::new(bytes[32..96].try_into().unwrap());
            let x25519_sk = Zeroizing::new(bytes[96..128].try_into().unwrap());
            let xwing_pk = derive_xwing_pk(&kem768_seed, &x25519_sk);
            Ok(Self { owner_pk, kem768_seed, x25519_sk, xwing_pk })
        }

        /// Build a reusable scanner that caches the expanded ML-KEM-768 decapsulation key across batch scans!
        pub fn build_xwing_scanner(&self) -> XWingScanner {
            let dk768 = DecapsulationKey::<MlKem768>::from_seed((*self.kem768_seed).into());
            XWingScanner {
                owner_pk: self.owner_pk,
                dk768,
                x25519_sk: Zeroizing::new(*self.x25519_sk),
                xwing_pk: self.xwing_pk,
            }
        }
    }

    /// Reusable Hybrid X-Wing scanner with cached expanded `DecapsulationKey<MlKem768>` (eliminates repeated keygen!).
    pub struct XWingScanner {
        pub owner_pk: Digest,
        dk768: DecapsulationKey<MlKem768>,
        x25519_sk: Zeroizing<[u8; 32]>,
        pub xwing_pk: [u8; XWING_PK_LEN],
    }

    impl XWingScanner {
        pub fn scan_mail(
            &self,
            mail: &[u8; STEALTH_XWING_MAIL_LEN],
            expected_cm: Option<&Digest>,
        ) -> Option<(DecryptedNote, ContactChannel)> {
            let ct_m_arr: [u8; MLKEM768_CT_LEN] = mail[0..MLKEM768_CT_LEN].try_into().ok()?;
            let ct_x_arr: [u8; 32] = mail[MLKEM768_CT_LEN..XWING_CT_LEN].try_into().ok()?;
            let pk_x_arr: [u8; 32] = self.xwing_pk[MLKEM768_EK_LEN..XWING_PK_LEN].try_into().ok()?;

            let sk_x = X25519StaticSecret::from(*self.x25519_sk);
            let ss_x_raw = sk_x.diffie_hellman(&X25519PublicKey::from(ct_x_arr));
            let ss_x = Zeroizing::new(ss_x_raw.to_bytes());
            drop(sk_x);
            if *ss_x == [0u8; 32] {
                return None;
            }

            let ct_m: Ciphertext<MlKem768> = ct_m_arr.into();
            let mut ss_m = self.dk768.decapsulate(&ct_m);

            let ss_xwing = xwing_combine(ss_m.as_slice(), &ss_x, &ct_x_arr, &pk_x_arr);
            zeroize_bytes(ss_m.as_mut_slice());

            let ct_xwing: &[u8; XWING_CT_LEN] = mail[0..XWING_CT_LEN].try_into().ok()?;
            let wire_vt: &[u8; VIEW_TAG_LEN] = mail[XWING_CT_LEN..XWING_CT_LEN + VIEW_TAG_LEN].try_into().ok()?;
            let (rho, aead_key, nonce, exp_vt) = derive_xwing_note_keys(&ss_xwing, &self.xwing_pk, ct_xwing);
            if !ct_eq_3(wire_vt, &exp_vt) {
                return None;
            }

            let aad = HostSha256.hash_slices(&[b"AUDR-XW-AAD|", &digest_to_bytes(&self.owner_pk), ct_xwing, wire_vt]);
            let cipher = ChaCha20Poly1305::new(Key::from_slice(&*aead_key));
            let mut pt = Zeroizing::new([0u8; 27]);
            pt.copy_from_slice(&mail[XWING_CT_LEN + VIEW_TAG_LEN..XWING_CT_LEN + VIEW_TAG_LEN + 27]);
            let tag = Tag::from_slice(&mail[XWING_CT_LEN + VIEW_TAG_LEN + 27..STEALTH_XWING_MAIL_LEN]);
            cipher.decrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut *pt, tag).ok()?;

            let amount = u64::from_le_bytes(pt[0..8].try_into().ok()?);
            let a0 = u32::from_le_bytes(pt[8..12].try_into().ok()?);
            let a1 = u32::from_le_bytes(pt[12..16].try_into().ok()?);
            let inv_ref: [u8; INV_REF_LEN] = pt[16..27].try_into().ok()?;
            if a0 >= KB_P || a1 >= KB_P {
                return None;
            }
            let (v0, v1, v2) = amount_to_limbs(amount);
            let asset_id = [Kb(a0), Kb(a1)];
            let cm = hash_note(&self.owner_pk, &rho, v0, v1, v2, asset_id);
            if let Some(exp) = expected_cm {
                if &cm != exp {
                    return None;
                }
            }
            let channel = ContactChannel::from_xwing_ss(self.owner_pk, &ss_xwing, ct_xwing);
            Some((
                DecryptedNote {
                    rho,
                    amount,
                    asset_id,
                    cm,
                    inv_ref,
                    ephem_spend_sk: None,
                    ephem_nk: None,
                },
                channel,
            ))
        }
    }

    /// **Capability 2: Read-Only `FullViewingKey` (`fvk`)** (watch-only wallets, accounting, tax reporting!).
    /// Holds ZERO `spend_sk`! Can decrypt ALL incoming payments + ALL change/deposit `SelfBackup` memos + DeFi swap memos
    /// AND compute exact nullifiers `nf = H_NF(nk, rho, global_pos)` to determine spentness & exact live balance!
    pub struct FullViewingKey {
        pub owner_pk: Digest,
        pub nk: Digest,
        self_backup_key: Zeroizing<[u8; 32]>,
        pub ivk: IncomingViewingKey,
    }

    impl Drop for FullViewingKey {
        fn drop(&mut self) {
            zeroize_digest(&mut self.nk);
        }
    }

    impl FullViewingKey {
        pub fn public_address(&self) -> AudrenPublicAddress {
            self.ivk.public_address()
        }

        pub fn self_backup_key(&self) -> &[u8; 32] {
            &self.self_backup_key
        }

        /// Deterministic subkey for watch-only DeFi swap memo & nullifier recovery (independent of `spend_sk`!).
        pub fn defi_view_key(&self) -> Zeroizing<[u8; 32]> {
            Zeroizing::new(HostSha256.hash_slices(&[b"AUDR-DEFI-VK|", &*self.self_backup_key]))
        }

        /// Serialize to `192 B` (`owner_pk(32) || nk(32) || self_backup_key(32) || kem768_seed(64) || x25519_sk(32)`).
        pub fn to_bytes(&self) -> Zeroizing<[u8; FVK_BYTES_LEN]> {
            let mut out = Zeroizing::new([0u8; FVK_BYTES_LEN]);
            out[0..32].copy_from_slice(&digest_to_bytes(&self.owner_pk));
            out[32..64].copy_from_slice(&digest_to_bytes(&self.nk));
            out[64..96].copy_from_slice(&*self.self_backup_key);
            out[96..160].copy_from_slice(&*self.ivk.kem768_seed);
            out[160..192].copy_from_slice(&*self.ivk.x25519_sk);
            out
        }

        /// Deserialize from `192 B` canonical FVK bytes.
        pub fn from_bytes(bytes: &[u8; FVK_BYTES_LEN]) -> Result<Self, &'static str> {
            let pk_raw: [u8; 32] = bytes[0..32].try_into().unwrap();
            let nk_raw: [u8; 32] = bytes[32..64].try_into().unwrap();
            let owner_pk = digest_from_bytes(&pk_raw).map_err(|_| "non-canonical owner_pk")?;
            let nk = digest_from_bytes(&nk_raw).map_err(|_| "non-canonical nk")?;
            let self_backup_key = Zeroizing::new(bytes[64..96].try_into().unwrap());
            let mut ivk_bytes = Zeroizing::new([0u8; IVK_BYTES_LEN]);
            ivk_bytes[0..32].copy_from_slice(&pk_raw);
            ivk_bytes[32..128].copy_from_slice(&bytes[96..192]);
            let ivk = IncomingViewingKey::from_bytes(&ivk_bytes)?;
            Ok(Self { owner_pk, nk, self_backup_key, ivk })
        }

        /// Compute exact position-bound nullifier for any owned note using ONLY `FullViewingKey` (zero `spend_sk`!).
        pub fn compute_nullifier(&self, rho: &Digest, global_pos: u32) -> Result<Digest, u32> {
            hash_nullifier_checked(&self.nk, rho, global_pos)
        }

        /// Compute exact 32-byte nullifier bytes for IMT spentness lookup using ONLY `FullViewingKey`!
        pub fn compute_nullifier_bytes(&self, rho: &Digest, global_pos: u32) -> Result<[u8; 32], u32> {
            Ok(digest_to_bytes(&self.compute_nullifier(rho, global_pos)?))
        }

        /// Seal a `55 B` HD self-backup (deposit or change note + optional 88-bit `inv_ref`) using `FullViewingKey`!
        pub fn seal_self_backup_random(
            &self,
            amount: u64,
            asset_id: [Kb; 2],
            inv_ref: [u8; INV_REF_LEN],
        ) -> Result<(Digest, Digest, [u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN]), &'static str> {
            let mut nonce = [0u8; 12];
            crate::fill_os_random(&mut nonce).map_err(|_| "OS CSPRNG unavailable")?;
            self.seal_self_backup_deterministic(amount, asset_id, inv_ref, nonce)
        }

        /// Deterministic `55 B` HD self-backup (`nonce` MUST be fresh 96-bit random in production!).
        pub fn seal_self_backup_deterministic(
            &self,
            amount: u64,
            asset_id: [Kb; 2],
            inv_ref: [u8; INV_REF_LEN],
            nonce: [u8; 12],
        ) -> Result<(Digest, Digest, [u8; VIEW_TAG_LEN], [u8; SELF_BACKUP_LEN]), &'static str> {
            check_canonical_digest(&self.owner_pk)?;
            check_canonical_asset(asset_id)?;
            let (v0, v1, v2) = amount_to_limbs(amount);
            let h = HostSha256;
            let hk = Hkdf::<Sha256>::new(Some(&nonce), &*self.self_backup_key);
            let mut okm = Zeroizing::new([0u8; 67]); // rho_seed(32) || aead_key(32) || view_tag(3)
            hk.expand(b"AUDREN-SELF|", &mut *okm).expect("okm");
            let rho = digest_from_seed(h, b"AUDR-SELF-RHO|", &okm[0..32]);
            let mut aead_key = Zeroizing::new([0u8; 32]);
            aead_key.copy_from_slice(&okm[32..64]);
            let vt = [okm[64], okm[65], okm[66]];

            let cm = hash_note(&self.owner_pk, &rho, v0, v1, v2, asset_id);
            let mut pt = Zeroizing::new([0u8; 27]);
            pt[0..8].copy_from_slice(&amount.to_le_bytes());
            pt[8..12].copy_from_slice(&asset_id[0].0.to_le_bytes());
            pt[12..16].copy_from_slice(&asset_id[1].0.to_le_bytes());
            pt[16..27].copy_from_slice(&inv_ref);

            let aad = h.hash_slices(&[b"AUDR-SELF-AAD|", &digest_to_bytes(&self.owner_pk), &nonce, &vt]);
            let cipher = ChaCha20Poly1305::new(Key::from_slice(&*aead_key));
            let tag = cipher
                .encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut *pt)
                .map_err(|_| "self backup AEAD encrypt failed")?;

            let mut out = [0u8; SELF_BACKUP_LEN];
            out[0..12].copy_from_slice(&nonce);
            out[12..39].copy_from_slice(&*pt);
            out[39..55].copy_from_slice(tag.as_slice());
            Ok((rho, cm, vt, out))
        }

        /// Decrypt a `55 B` HD self-backup using ONLY `FullViewingKey` (zero `spend_sk`!) with fast 24-bit view-tag pre-filter!
        pub fn open_self_backup(
            &self,
            view_tag: &[u8; VIEW_TAG_LEN],
            backup: &[u8; SELF_BACKUP_LEN],
            expected_cm: Option<&Digest>,
        ) -> Option<DecryptedNote> {
            check_canonical_digest(&self.owner_pk).ok()?;
            let h = HostSha256;
            let nonce = &backup[0..12];
            let hk = Hkdf::<Sha256>::new(Some(nonce), &*self.self_backup_key);
            let mut okm = Zeroizing::new([0u8; 67]);
            hk.expand(b"AUDREN-SELF|", &mut *okm).ok()?;
            if !ct_eq_3(view_tag, &[okm[64], okm[65], okm[66]]) {
                return None;
            }
            let rho = digest_from_seed(h, b"AUDR-SELF-RHO|", &okm[0..32]);
            let mut aead_key = Zeroizing::new([0u8; 32]);
            aead_key.copy_from_slice(&okm[32..64]);

            let aad = h.hash_slices(&[b"AUDR-SELF-AAD|", &digest_to_bytes(&self.owner_pk), nonce, view_tag]);
            let cipher = ChaCha20Poly1305::new(Key::from_slice(&*aead_key));
            let mut pt = Zeroizing::new([0u8; 27]);
            pt.copy_from_slice(&backup[12..39]);
            let tag = Tag::from_slice(&backup[39..55]);
            cipher.decrypt_in_place_detached(Nonce::from_slice(nonce), &aad, &mut *pt, tag).ok()?;

            let amount = u64::from_le_bytes(pt[0..8].try_into().ok()?);
            let a0 = u32::from_le_bytes(pt[8..12].try_into().ok()?);
            let a1 = u32::from_le_bytes(pt[12..16].try_into().ok()?);
            let inv_ref: [u8; INV_REF_LEN] = pt[16..27].try_into().ok()?;
            if a0 >= KB_P || a1 >= KB_P {
                return None;
            }
            let (v0, v1, v2) = amount_to_limbs(amount);
            let asset_id = [Kb(a0), Kb(a1)];
            let cm = hash_note(&self.owner_pk, &rho, v0, v1, v2, asset_id);
            if let Some(exp) = expected_cm {
                if &cm != exp {
                    return None;
                }
            }
            Some(DecryptedNote {
                rho,
                amount,
                asset_id,
                cm,
                inv_ref,
                ephem_spend_sk: None,
                ephem_nk: None,
            })
        }

        /// Watch-only recovery of a DeFi swap output/refund dynamic memo using ONLY `FullViewingKey` (zero `spend_sk`!).
        /// Recovers `(amount, asset_id, rho, ephem_nk)` so watch-only wallets can track DeFi balances AND spentness!
        pub fn open_defi_dyn_memo_watch_only(
            &self,
            is_refund: bool,
            view_tag: &[u8; VIEW_TAG_LEN],
            memo: &[u8; DEFI_MEMO_LEN],
            onchain_cm: Digest,
        ) -> Option<DecryptedNote> {
            let defi_nonce: [u8; 12] = memo[0..12].try_into().ok()?;
            if memo[28..DEFI_MEMO_LEN].iter().any(|&b| b != 0) {
                return None;
            }
            let (ephem_nk, dst_rho, refund_rho, mask_dst, mask_ref, vt_dst, vt_ref) =
                derive_defi_view_parts(&self.defi_view_key(), defi_nonce);
            let (exp_vt, mask, rho) = if is_refund {
                (vt_ref, mask_ref, refund_rho)
            } else {
                (vt_dst, mask_dst, dst_rho)
            };
            if !ct_eq_3(view_tag, &exp_vt) {
                return None;
            }
            let mut pt = Zeroizing::new([0u8; 16]);
            for i in 0..16 {
                pt[i] = memo[12 + i] ^ mask[i];
            }
            let amount = u64::from_le_bytes(pt[0..8].try_into().ok()?);
            let a0 = u32::from_le_bytes(pt[8..12].try_into().ok()?);
            let a1 = u32::from_le_bytes(pt[12..16].try_into().ok()?);
            if a0 >= KB_P || a1 >= KB_P {
                return None;
            }
            Some(DecryptedNote {
                rho,
                amount,
                asset_id: [Kb(a0), Kb(a1)],
                cm: onchain_cm,
                inv_ref: [0u8; INV_REF_LEN],
                ephem_spend_sk: None,
                ephem_nk: Some(ephem_nk),
            })
        }

        /// Export an independent read-only clone of `IncomingViewingKey` (strips `nk` & `self_backup_key`!).
        pub fn export_ivk(&self) -> IncomingViewingKey {
            IncomingViewingKey {
                owner_pk: self.ivk.owner_pk,
                kem768_seed: Zeroizing::new(*self.ivk.kem768_seed),
                x25519_sk: Zeroizing::new(*self.ivk.x25519_sk),
                xwing_pk: self.ivk.xwing_pk,
            }
        }
    }

    /// **Capability 3: Per-Payment Cryptographic Receipt** (individual disclosure for exchanges, disputes, accounting).
    /// Discloses ONLY this one payment (`{epoch, global_pos, owner_pk, rho, amount, asset_id, inv_ref}`) — ZERO key leak!
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PaymentReceipt {
        pub epoch: u32,
        pub global_pos: u32,
        pub owner_pk: Digest,
        pub rho: Digest,
        pub amount: u64,
        pub asset_id: [Kb; 2],
        pub inv_ref: [u8; INV_REF_LEN],
    }

    impl PaymentReceipt {
        /// Verify this receipt directly against the canonical on-chain `LeafPage[global_pos]` commitment!
        pub fn verify_against_leaf(&self, onchain_leaf_cm: &Digest) -> bool {
            if check_canonical_digest(&self.owner_pk).is_err()
                || check_canonical_digest(&self.rho).is_err()
                || check_canonical_asset(self.asset_id).is_err()
            {
                return false;
            }
            let (v0, v1, v2) = amount_to_limbs(self.amount);
            hash_note(&self.owner_pk, &self.rho, v0, v1, v2, self.asset_id) == *onchain_leaf_cm
        }
    }

    /// Full user wallet identity (`spend_sk` kept strictly cold; `fvk` exported separately for watch-only/scanning!).
    pub struct AudrenIdentity {
        pub spend_sk: Digest,
        pub owner_pk: Digest,
        pub fvk: FullViewingKey,
    }

    impl Drop for AudrenIdentity {
        fn drop(&mut self) {
            zeroize_digest(&mut self.spend_sk);
        }
    }

    impl AudrenIdentity {
        pub fn from_seed(master_seed: [u8; 32]) -> Self {
            let seed = Zeroizing::new(master_seed);
            let h = HostSha256;
            let spend_sk = digest_from_seed(h, b"AUDR-SPEND-SK|", &*seed);
            let nk = digest_from_seed(h, b"AUDR-NULLIFIER-NK|", &*seed);
            let owner_pk = hash_pk(&spend_sk, &nk);
            let self_backup_key = Zeroizing::new(h.hash_slices(&[b"AUDR-SELF-BK|", &*seed]));

            let mut kem768_seed = Zeroizing::new([0u8; 64]);
            kem768_seed[0..32].copy_from_slice(&h.hash_slices(&[b"AUDR-XWING-M768-A|", &*seed]));
            kem768_seed[32..64].copy_from_slice(&h.hash_slices(&[b"AUDR-XWING-M768-B|", &*seed]));
            let x25519_sk = Zeroizing::new(h.hash_slices(&[b"AUDR-XWING-X25519|", &*seed]));
            let xwing_pk = derive_xwing_pk(&kem768_seed, &x25519_sk);

            let ivk = IncomingViewingKey {
                owner_pk,
                kem768_seed,
                x25519_sk,
                xwing_pk,
            };
            let fvk = FullViewingKey {
                owner_pk,
                nk,
                self_backup_key,
                ivk,
            };
            Self { spend_sk, owner_pk, fvk }
        }

        #[inline]
        pub fn nk(&self) -> Digest {
            self.fvk.nk
        }

        pub fn public_address(&self) -> AudrenPublicAddress {
            self.fvk.public_address()
        }

        /// Export an independent read-only `FullViewingKey` (zero `spend_sk`!).
        pub fn export_fvk(&self) -> FullViewingKey {
            FullViewingKey {
                owner_pk: self.fvk.owner_pk,
                nk: self.fvk.nk,
                self_backup_key: Zeroizing::new(*self.fvk.self_backup_key),
                ivk: self.fvk.export_ivk(),
            }
        }

        /// Export an independent read-only `IncomingViewingKey` (zero `spend_sk`, zero `nk`!).
        pub fn export_ivk(&self) -> IncomingViewingKey {
            self.fvk.export_ivk()
        }

        /// Derive a fresh OS-CSPRNG unlinkable ephemeral DeFi key bundle.
        pub fn derive_defi_ephemeral_random(&self) -> Result<EphemeralDefiBundle, &'static str> {
            derive_defi_ephemeral_random(&self.spend_sk, &self.fvk.defi_view_key())
        }

        /// Derive a deterministic unlinkable ephemeral DeFi key bundle for `defi_nonce`.
        pub fn derive_defi_ephemeral(&self, defi_nonce: [u8; 12]) -> Result<EphemeralDefiBundle, &'static str> {
            derive_defi_ephemeral(&self.spend_sk, &self.fvk.defi_view_key(), defi_nonce)
        }

        /// Cold-recover a DeFi swap output/refund with full commitment authentication & spend keys!
        pub fn open_defi_dyn_memo(
            &self,
            is_refund: bool,
            view_tag: &[u8; VIEW_TAG_LEN],
            memo: &[u8; DEFI_MEMO_LEN],
            expected_cm: &Digest,
        ) -> Option<DecryptedNote> {
            open_defi_dyn_memo(&self.spend_sk, &self.fvk.defi_view_key(), is_refund, view_tag, memo, expected_cm)
        }
    }

    /// Decrypted private note (`rho`, `ephem_spend_sk`, and `ephem_nk` zeroized on Drop!) including optional 88-bit `inv_ref`.
    #[derive(PartialEq, Eq)]
    pub struct DecryptedNote {
        pub rho: Digest,
        pub amount: u64,
        pub asset_id: [Kb; 2],
        pub cm: Digest,
        pub inv_ref: [u8; INV_REF_LEN],
        /// Populated for unlinkable ephemeral DeFi output/refund notes when recovered with cold `spend_sk`.
        pub ephem_spend_sk: Option<Digest>,
        /// Populated for unlinkable ephemeral DeFi output/refund notes (available to BOTH cold wallet and watch-only `fvk`!).
        pub ephem_nk: Option<Digest>,
    }

    impl Drop for DecryptedNote {
        fn drop(&mut self) {
            zeroize_digest(&mut self.rho);
            if let Some(ref mut sk) = self.ephem_spend_sk {
                zeroize_digest(sk);
            }
            if let Some(ref mut nk) = self.ephem_nk {
                zeroize_digest(nk);
            }
        }
    }

    /// Domain tag for unidirectional `ContactChannel` (`sender -> recipient`).
    pub const CH_DIR_INIT_TO_RESP: u8 = 0;

    /// Seed-recoverable rotatable Contact Channel derived from a Hybrid X-Wing handshake!
    /// Uses 96-bit CSPRNG random nonces, 24-bit view tags, 88-bit encrypted invoice ref (`inv_ref[11]`),
    /// and `open_payment_any_epoch` cold scan across rotations!
    pub struct ContactChannel {
        pub peer_owner_pk: Digest,
        pub rot_epoch: u32,
        ch_key: Zeroizing<[u8; 32]>,
    }

    impl ContactChannel {
        fn from_xwing_ss(peer_owner_pk: Digest, ss_xwing: &[u8; 32], ct_xwing: &[u8; XWING_CT_LEN]) -> Self {
            let h = HostSha256;
            let salt = h.hash_slices(&[b"AUDR-CH-SALT|", ct_xwing]);
            let hk = Hkdf::<Sha256>::new(Some(&salt), ss_xwing);
            let mut ch_key = Zeroizing::new([0u8; 32]);
            hk.expand(b"AUDREN-CONTACT-CH|", &mut *ch_key).expect("ch_key");
            Self { peer_owner_pk, rot_epoch: 0, ch_key }
        }

        /// One-way ratchet (`rot_epoch += 1`): a leaked key does not reveal earlier keys, but every later key follows from it.
        pub fn rotate(&mut self) {
            let next = HostSha256.hash_slices(&[
                b"AUDR-CH-ROTATE|",
                &*self.ch_key,
                &self.rot_epoch.to_le_bytes(),
            ]);
            *self.ch_key = next;
            self.rot_epoch = self.rot_epoch.wrapping_add(1);
        }

        /// Compute the 24-bit PQ-safe view tag for `(rot_epoch, dir, nonce_12)` (zero AEAD calls on non-matching records!).
        pub fn view_tag_for(&self, dir: u8, nonce: &[u8; 12]) -> [u8; VIEW_TAG_LEN] {
            let d = HostSha256.hash_slices(&[
                b"AUDR-VT-CH|",
                &*self.ch_key,
                &self.rot_epoch.to_le_bytes(),
                &[dir],
                nonce,
            ]);
            [d[0], d[1], d[2]]
        }

        /// Production OS-CSPRNG `55 B` repeat `@bob` payment memo (incl. 88-bit encrypted `inv_ref` at `$0` extra rent!).
        pub fn seal_payment_random(
            &self,
            dir: u8,
            amount: u64,
            asset_id: [Kb; 2],
            inv_ref: [u8; INV_REF_LEN],
        ) -> Result<(Digest, Digest, [u8; VIEW_TAG_LEN], [u8; CHANNEL_MEMO_LEN]), &'static str> {
            let mut nonce = [0u8; 12];
            crate::fill_os_random(&mut nonce).map_err(|_| "OS CSPRNG unavailable")?;
            self.seal_payment_deterministic(dir, nonce, amount, asset_id, inv_ref)
        }

        /// Low-level / test / WebCrypto-entropy-supplied `55 B` repeat `@bob` payment memo (`nonce` MUST be fresh 96-bit random!).
        pub fn seal_payment_deterministic(
            &self,
            dir: u8,
            nonce: [u8; 12],
            amount: u64,
            asset_id: [Kb; 2],
            inv_ref: [u8; INV_REF_LEN],
        ) -> Result<(Digest, Digest, [u8; VIEW_TAG_LEN], [u8; CHANNEL_MEMO_LEN]), &'static str> {
            check_canonical_digest(&self.peer_owner_pk)?;
            check_canonical_asset(asset_id)?;
            let (v0, v1, v2) = amount_to_limbs(amount);
            let h = HostSha256;

            let hk = Hkdf::<Sha256>::new(Some(&nonce), &*self.ch_key);
            let mut info = [0u8; 29];
            info[0..24].copy_from_slice(b"AUDREN-CONTACT-CH-PAY|||");
            info[24..28].copy_from_slice(&self.rot_epoch.to_le_bytes());
            info[28] = dir;
            let mut okm = Zeroizing::new([0u8; 64]);
            hk.expand(&info, &mut *okm).expect("okm");
            let rho = digest_from_seed(h, b"AUDR-CH-RHO|", &okm[0..32]);
            let mut aead_key = Zeroizing::new([0u8; 32]);
            aead_key.copy_from_slice(&okm[32..64]);

            let cm = hash_note(&self.peer_owner_pk, &rho, v0, v1, v2, asset_id);
            let mut pt = Zeroizing::new([0u8; 27]);
            pt[0..8].copy_from_slice(&amount.to_le_bytes());
            pt[8..12].copy_from_slice(&asset_id[0].0.to_le_bytes());
            pt[12..16].copy_from_slice(&asset_id[1].0.to_le_bytes());
            pt[16..27].copy_from_slice(&inv_ref);

            let rot_b = self.rot_epoch.to_le_bytes();
            let dir_b = [dir];
            let aad = h.hash_slices(&[b"AUDR-CH-AAD|", &digest_to_bytes(&self.peer_owner_pk), &rot_b, &dir_b, &nonce]);
            let cipher = ChaCha20Poly1305::new(Key::from_slice(&*aead_key));
            let tag = cipher
                .encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut *pt)
                .map_err(|_| "channel AEAD encrypt failed")?;

            let mut memo = [0u8; CHANNEL_MEMO_LEN];
            memo[0..12].copy_from_slice(&nonce);
            memo[12..39].copy_from_slice(&*pt);
            memo[39..55].copy_from_slice(tag.as_slice());
            let vt = self.view_tag_for(dir, &nonce);
            Ok((rho, cm, vt, memo))
        }

        /// Open a `55 B` Contact Channel repeat memo at the channel's CURRENT `rot_epoch` (fast 24-bit view-tag pre-filter!).
        pub fn open_payment(
            &self,
            dir: u8,
            view_tag: &[u8; VIEW_TAG_LEN],
            memo: &[u8; CHANNEL_MEMO_LEN],
            expected_cm: Option<&Digest>,
        ) -> Option<DecryptedNote> {
            let nonce: &[u8; 12] = memo[0..12].try_into().ok()?;
            if !ct_eq_3(&self.view_tag_for(dir, nonce), view_tag) {
                return None;
            }
            let h = HostSha256;
            let hk = Hkdf::<Sha256>::new(Some(nonce.as_slice()), &*self.ch_key);
            let mut info = [0u8; 29];
            info[0..24].copy_from_slice(b"AUDREN-CONTACT-CH-PAY|||");
            info[24..28].copy_from_slice(&self.rot_epoch.to_le_bytes());
            info[28] = dir;
            let mut okm = Zeroizing::new([0u8; 64]);
            hk.expand(&info, &mut *okm).ok()?;
            let rho = digest_from_seed(h, b"AUDR-CH-RHO|", &okm[0..32]);
            let mut aead_key = Zeroizing::new([0u8; 32]);
            aead_key.copy_from_slice(&okm[32..64]);

            let rot_b = self.rot_epoch.to_le_bytes();
            let dir_b = [dir];
            let aad = h.hash_slices(&[b"AUDR-CH-AAD|", &digest_to_bytes(&self.peer_owner_pk), &rot_b, &dir_b, nonce]);
            let cipher = ChaCha20Poly1305::new(Key::from_slice(&*aead_key));
            let mut pt = Zeroizing::new([0u8; 27]);
            pt.copy_from_slice(&memo[12..39]);
            let tag = Tag::from_slice(&memo[39..55]);
            cipher.decrypt_in_place_detached(Nonce::from_slice(nonce), &aad, &mut *pt, tag).ok()?;

            let amount = u64::from_le_bytes(pt[0..8].try_into().ok()?);
            let a0 = u32::from_le_bytes(pt[8..12].try_into().ok()?);
            let a1 = u32::from_le_bytes(pt[12..16].try_into().ok()?);
            let inv_ref: [u8; INV_REF_LEN] = pt[16..27].try_into().ok()?;
            if a0 >= KB_P || a1 >= KB_P {
                return None;
            }
            let (v0, v1, v2) = amount_to_limbs(amount);
            let asset_id = [Kb(a0), Kb(a1)];
            let cm = hash_note(&self.peer_owner_pk, &rho, v0, v1, v2, asset_id);
            if let Some(exp) = expected_cm {
                if &cm != exp {
                    return None;
                }
            }
            Some(DecryptedNote {
                rho,
                amount,
                asset_id,
                cm,
                inv_ref,
                ephem_spend_sk: None,
                ephem_nk: None,
            })
        }

        /// Seed-only cold recovery across rotated epochs without mutating `self`.
        pub fn open_payment_any_epoch(
            &self,
            dir: u8,
            view_tag: &[u8; VIEW_TAG_LEN],
            memo: &[u8; CHANNEL_MEMO_LEN],
            max_forward_rotations: u32,
            expected_cm: Option<&Digest>,
        ) -> Option<(u32, DecryptedNote)> {
            let mut probe = Self {
                peer_owner_pk: self.peer_owner_pk,
                rot_epoch: self.rot_epoch,
                ch_key: Zeroizing::new(*self.ch_key),
            };
            for step in 0..=max_forward_rotations {
                if let Some(note) = probe.open_payment(dir, view_tag, memo, expected_cm) {
                    return Some((probe.rot_epoch, note));
                }
                if step < max_forward_rotations {
                    probe.rotate();
                }
            }
            None
        }
    }

    fn derive_xwing_note_keys(
        ss_xwing: &[u8; 32],
        pk_bytes: &[u8; XWING_PK_LEN],
        ct_bytes: &[u8; XWING_CT_LEN],
    ) -> (Digest, Zeroizing<[u8; 32]>, [u8; 12], [u8; VIEW_TAG_LEN]) {
        let h = HostSha256;
        let pk_hash = h.hash_one(pk_bytes);
        let salt = h.hash_slices(&[b"AUDR-XW-SALT|", &pk_hash, ct_bytes]);
        let hk = Hkdf::<Sha256>::new(Some(&salt), ss_xwing);
        let mut okm = Zeroizing::new([0u8; 79]); // rho_seed(32) || aead_key(32) || nonce(12) || view_tag(3)
        hk.expand(b"AUDREN-XWING|", &mut *okm).expect("okm");
        let rho = digest_from_seed(h, b"AUDR-XW-RHO|", &okm[0..32]);
        let mut aead_key = Zeroizing::new([0u8; 32]);
        aead_key.copy_from_slice(&okm[32..64]);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&okm[64..76]);
        let vt = [okm[76], okm[77], okm[78]];
        (rho, aead_key, nonce, vt)
    }

    /// Production OS-CSPRNG offline `@bob` **Hybrid X-Wing (`ML-KEM-768 + X25519`)** stealth encapsulation!
    /// Returns `(rho, cm, mail_1166B, contact_channel)` — includes 88-bit encrypted `inv_ref`!
    pub fn send_stealth_xwing_random(
        bob_pk: &Digest,
        bob_xwing_pk: &[u8; XWING_PK_LEN],
        amount: u64,
        asset_id: [Kb; 2],
        inv_ref: [u8; INV_REF_LEN],
    ) -> Result<(Digest, Digest, [u8; STEALTH_XWING_MAIL_LEN], ContactChannel), &'static str> {
        let mut coins = Zeroizing::new([0u8; 64]);
        crate::fill_os_random(&mut *coins).map_err(|_| "OS CSPRNG unavailable")?;
        send_stealth_xwing_deterministic(bob_pk, bob_xwing_pk, amount, asset_id, inv_ref, *coins)
    }

    /// Low-level / test / WebCrypto-entropy-supplied Hybrid X-Wing encapsulation (`coins_64 = [mlkem_32 || x25519_32]`).
    pub fn send_stealth_xwing_deterministic(
        bob_pk: &Digest,
        bob_xwing_pk: &[u8; XWING_PK_LEN],
        amount: u64,
        asset_id: [Kb; 2],
        inv_ref: [u8; INV_REF_LEN],
        coins_64: [u8; 64],
    ) -> Result<(Digest, Digest, [u8; STEALTH_XWING_MAIL_LEN], ContactChannel), &'static str> {
        check_canonical_digest(bob_pk)?;
        check_canonical_asset(asset_id)?;
        let coins = Zeroizing::new(coins_64);
        let ek_arr: &[u8; MLKEM768_EK_LEN] = bob_xwing_pk[0..MLKEM768_EK_LEN].try_into().map_err(|_| "bad ek")?;
        let pk_x_arr: [u8; 32] = bob_xwing_pk[MLKEM768_EK_LEN..XWING_PK_LEN].try_into().map_err(|_| "bad pk_x")?;

        let ek = EncapsulationKey::<MlKem768>::new(ek_arr.into()).map_err(|_| "bad ML-KEM-768 ek")?;
        let m_coins = Zeroizing::new(<[u8; 32]>::try_from(&coins[0..32]).unwrap());
        let x_coins = Zeroizing::new(<[u8; 32]>::try_from(&coins[32..64]).unwrap());
        let (ct_m, mut ss_m) = ek.encapsulate_deterministic(&(*m_coins).into());

        let eph_sk_x = X25519StaticSecret::from(*x_coins);
        let ct_x = X25519PublicKey::from(&eph_sk_x).to_bytes();
        let bob_pk_x = X25519PublicKey::from(pk_x_arr);
        let ss_x_raw = eph_sk_x.diffie_hellman(&bob_pk_x);
        let ss_x = Zeroizing::new(ss_x_raw.to_bytes());
        drop(eph_sk_x);
        if *ss_x == [0u8; 32] {
            zeroize_bytes(ss_m.as_mut_slice());
            return Err("low-order X25519 public key rejected");
        }

        let ss_xwing = xwing_combine(ss_m.as_slice(), &ss_x, &ct_x, &pk_x_arr);
        zeroize_bytes(ss_m.as_mut_slice());

        let mut ct_xwing = [0u8; XWING_CT_LEN];
        ct_xwing[0..MLKEM768_CT_LEN].copy_from_slice(ct_m.as_slice());
        ct_xwing[MLKEM768_CT_LEN..XWING_CT_LEN].copy_from_slice(&ct_x);

        let (rho, aead_key, nonce, vt) = derive_xwing_note_keys(&ss_xwing, bob_xwing_pk, &ct_xwing);
        let (v0, v1, v2) = amount_to_limbs(amount);
        let cm = hash_note(bob_pk, &rho, v0, v1, v2, asset_id);

        let mut pt = Zeroizing::new([0u8; 27]);
        pt[0..8].copy_from_slice(&amount.to_le_bytes());
        pt[8..12].copy_from_slice(&asset_id[0].0.to_le_bytes());
        pt[12..16].copy_from_slice(&asset_id[1].0.to_le_bytes());
        pt[16..27].copy_from_slice(&inv_ref);

        let aad = HostSha256.hash_slices(&[b"AUDR-XW-AAD|", &digest_to_bytes(bob_pk), &ct_xwing, &vt]);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*aead_key));
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut *pt)
            .map_err(|_| "xwing AEAD encrypt failed")?;

        let mut mail = [0u8; STEALTH_XWING_MAIL_LEN];
        mail[0..XWING_CT_LEN].copy_from_slice(&ct_xwing);
        mail[XWING_CT_LEN..XWING_CT_LEN + VIEW_TAG_LEN].copy_from_slice(&vt);
        mail[XWING_CT_LEN + VIEW_TAG_LEN..XWING_CT_LEN + VIEW_TAG_LEN + 27].copy_from_slice(&*pt);
        mail[XWING_CT_LEN + VIEW_TAG_LEN + 27..STEALTH_XWING_MAIL_LEN].copy_from_slice(tag.as_slice());

        let channel = ContactChannel::from_xwing_ss(*bob_pk, &ss_xwing, &ct_xwing);
        Ok((rho, cm, mail, channel))
    }

    /// Scan/decrypt a `1,166 B` Hybrid X-Wing stealth mail using ONLY read-only `IncomingViewingKey` (zero `spend_sk`/`nk`!).
    pub fn receive_stealth_xwing(
        ivk: &IncomingViewingKey,
        mail: &[u8; STEALTH_XWING_MAIL_LEN],
        expected_cm: Option<&Digest>,
    ) -> Option<(DecryptedNote, ContactChannel)> {
        ivk.build_xwing_scanner().scan_mail(mail, expected_cm)
    }

    /// Convenience wrapper scanning a `1,166 B` Hybrid X-Wing stealth mail directly from `AudrenIdentity`.
    pub fn receive_stealth_xwing_identity(
        bob: &AudrenIdentity,
        mail: &[u8; STEALTH_XWING_MAIL_LEN],
        expected_cm: Option<&Digest>,
    ) -> Option<(DecryptedNote, ContactChannel)> {
        receive_stealth_xwing(&bob.fvk.ivk, mail, expected_cm)
    }

    /// Unlinkable per-swap ephemeral DeFi key bundle (prevents static `owner_pk` linkability AND
    /// enables 100% seed-only cold recovery AND watch-only `FullViewingKey` balance/spentness tracking!).
    pub struct EphemeralDefiBundle {
        pub defi_nonce: [u8; 12],
        pub ephem_sk: Digest,
        pub ephem_nk: Digest,
        pub ephem_pk: Digest,
        pub dst_rho: Digest,
        pub refund_rho: Digest,
        pub view_tag_dst: [u8; VIEW_TAG_LEN],
        pub view_tag_ref: [u8; VIEW_TAG_LEN],
        pub mask_dst: [u8; 16],
        pub mask_ref: [u8; 16],
    }

    impl Drop for EphemeralDefiBundle {
        fn drop(&mut self) {
            zeroize_digest(&mut self.ephem_sk);
            zeroize_digest(&mut self.ephem_nk);
            zeroize_digest(&mut self.dst_rho);
            zeroize_digest(&mut self.refund_rho);
            zeroize_bytes(&mut self.mask_dst);
            zeroize_bytes(&mut self.mask_ref);
        }
    }

    #[inline]
    fn derive_defi_view_parts(
        defi_view_key: &[u8; 32],
        defi_nonce: [u8; 12],
    ) -> (Digest, Digest, Digest, [u8; 16], [u8; 16], [u8; VIEW_TAG_LEN], [u8; VIEW_TAG_LEN]) {
        let h = HostSha256;
        let hk = Hkdf::<Sha256>::new(Some(&defi_nonce), defi_view_key);
        let mut okm = Zeroizing::new([0u8; 134]); // ephem_nk(32) || dst_rho(32) || ref_rho(32) || mask_dst(16) || mask_ref(16) || vt_dst(3) || vt_ref(3)
        hk.expand(b"AUDREN-DEFI-EPHEM|", &mut *okm).expect("defi okm");
        let ephem_nk = digest_from_seed(h, b"AUDR-DEFI-NK|", &okm[0..32]);
        let dst_rho = digest_from_seed(h, b"AUDR-DEFI-DRHO|", &okm[32..64]);
        let refund_rho = digest_from_seed(h, b"AUDR-DEFI-RRHO|", &okm[64..96]);
        let mut mask_dst = [0u8; 16];
        let mut mask_ref = [0u8; 16];
        mask_dst.copy_from_slice(&okm[96..112]);
        mask_ref.copy_from_slice(&okm[112..128]);
        let view_tag_dst = [okm[128], okm[129], okm[130]];
        let view_tag_ref = [okm[131], okm[132], okm[133]];
        (ephem_nk, dst_rho, refund_rho, mask_dst, mask_ref, view_tag_dst, view_tag_ref)
    }

    /// Production OS-CSPRNG ephemeral DeFi key derivation (fresh 96-bit random `defi_nonce`).
    pub fn derive_defi_ephemeral_random(
        spend_sk: &Digest,
        defi_view_key: &[u8; 32],
    ) -> Result<EphemeralDefiBundle, &'static str> {
        let mut nonce = [0u8; 12];
        crate::fill_os_random(&mut nonce).map_err(|_| "OS CSPRNG unavailable")?;
        derive_defi_ephemeral(spend_sk, defi_view_key, nonce)
    }

    /// Derive a fresh unlinkable per-swap ephemeral DeFi key + dynamic memo masks from `(spend_sk, defi_view_key, defi_nonce)`.
    /// `ephem_sk` requires cold `spend_sk`; `ephem_nk`, `dst_rho`, `refund_rho`, `mask_*`, `view_tag_*` derive from `defi_view_key` (`FullViewingKey`)!
    pub fn derive_defi_ephemeral(
        spend_sk: &Digest,
        defi_view_key: &[u8; 32],
        defi_nonce: [u8; 12],
    ) -> Result<EphemeralDefiBundle, &'static str> {
        check_canonical_digest(spend_sk)?;
        let h = HostSha256;
        let sk_b = Zeroizing::new(digest_to_bytes(spend_sk));
        let sk_seed = Zeroizing::new(h.hash_slices(&[b"AUDR-DEFI-SK-SEED|", &*sk_b, &defi_nonce]));
        let ephem_sk = digest_from_seed(h, b"AUDR-DEFI-SK|", &*sk_seed);
        let (ephem_nk, dst_rho, refund_rho, mask_dst, mask_ref, view_tag_dst, view_tag_ref) =
            derive_defi_view_parts(defi_view_key, defi_nonce);
        let ephem_pk = hash_pk(&ephem_sk, &ephem_nk);

        Ok(EphemeralDefiBundle {
            defi_nonce,
            ephem_sk,
            ephem_nk,
            ephem_pk,
            dst_rho,
            refund_rho,
            view_tag_dst,
            view_tag_ref,
            mask_dst,
            mask_ref,
        })
    }

    /// Cold-recover a DeFi swap output (`is_refund = false`, `flags = 2`) OR partial-fill / timeout refund
    /// (`is_refund = true`, `flags = 3`) from an on-chain `CompactMemoPage` entry + canonical `LeafPage` commitment!
    /// Returns `DecryptedNote` WITH `ephem_spend_sk` and `ephem_nk` so the wallet can spend it immediately!
    pub fn open_defi_dyn_memo(
        spend_sk: &Digest,
        defi_view_key: &[u8; 32],
        is_refund: bool,
        view_tag: &[u8; VIEW_TAG_LEN],
        memo: &[u8; DEFI_MEMO_LEN],
        expected_cm: &Digest,
    ) -> Option<DecryptedNote> {
        let defi_nonce: [u8; 12] = memo[0..12].try_into().ok()?;
        let b = derive_defi_ephemeral(spend_sk, defi_view_key, defi_nonce).ok()?;
        let (exp_vt, mask, rho) = if is_refund {
            (b.view_tag_ref, b.mask_ref, b.refund_rho)
        } else {
            (b.view_tag_dst, b.mask_dst, b.dst_rho)
        };
        if !ct_eq_3(view_tag, &exp_vt) {
            return None;
        }
        let mut pt = Zeroizing::new([0u8; 16]);
        for i in 0..16 {
            pt[i] = memo[12 + i] ^ mask[i];
        }
        let amount = u64::from_le_bytes(pt[0..8].try_into().ok()?);
        let a0 = u32::from_le_bytes(pt[8..12].try_into().ok()?);
        let a1 = u32::from_le_bytes(pt[12..16].try_into().ok()?);
        if a0 >= KB_P || a1 >= KB_P {
            return None;
        }
        let (v0, v1, v2) = amount_to_limbs(amount);
        let asset_id = [Kb(a0), Kb(a1)];
        let cm = hash_note(&b.ephem_pk, &rho, v0, v1, v2, asset_id);
        if &cm != expected_cm {
            return None;
        }
        Some(DecryptedNote {
            rho,
            amount,
            asset_id,
            cm,
            inv_ref: [0u8; INV_REF_LEN],
            ephem_spend_sk: Some(b.ephem_sk),
            ephem_nk: Some(b.ephem_nk),
        })
    }
}

/// Helper re-export for digest byte parsing inside `#![no_std]` program.
#[inline]
pub fn parse_digest_bytes(b: &[u8; 32]) -> Result<Digest, u32> {
    digest_from_bytes(b)
}

// =============================================================================
// 100% POST-QUANTUM HASH-BASED SPENDING CARD (`WOTS+ W=16, N=16 B, H=10 -> 1,024 TAPS`)
// + COLD-SEED LOST-PHONE RECOVERY (`0x11 CardReclaim`)!
// 1-TX EVEN TODAY ON SOLANA 4 KB (~1.3 KB WIRE, < 60k CU, $0.0005/COFFEE, 0 NULLIFIER RENT!)
// =============================================================================

pub mod card_pq {
    use crate::sha_backend::Sha256Backend;
    pub use audren_core::CARD_HINT_LEN;

    pub const CARD_TREE_HEIGHT: usize = 10;     // 2^10 = 1,024 taps per Spending Card!
    pub const CARD_MAX_TAPS: u16 = 1u16 << CARD_TREE_HEIGHT;
    pub const WOTS_N: usize = 16;               // NIST Cat-1 / 128-bit classical PQ tweaked chains (FIPS 205 / SLH-DSA-128s grade)
    pub const WOTS_CHAINS: usize = 35;          // 32 message nibbles + 3 checksum nibbles
    pub const WOTS_SIG_LEN: usize = WOTS_CHAINS * WOTS_N; // 560 B
    pub const CARD_PROOF_LEN: usize = 16 + WOTS_SIG_LEN + CARD_TREE_HEIGHT * 32; // 16 + 560 + 320 = 896 B!
    /// Cold reclaim: `rand16 || WOTS+ signature`. A Card signs exactly one such message in its life, `(config_hash,
    /// reclaim_dest)`, so repeating it from the seed gives the same bytes and never reuses the one-time key.
    pub const CARD_RECLAIM_SIG_LEN: usize = 16 + WOTS_SIG_LEN; // 576 B!
    const REC_LEAF_DOMAIN: u16 = 0xFFFF;

    /// The terms a Card is bound to for life. They go into its key tree (`card_id`), its address and every signature
    /// (`config_hash`), so a signature is worth nothing on another cluster, for another program or for a Card with other terms.
    #[derive(Clone, Copy)]
    pub struct CardTerms<'a> {
        pub program_id: &'a [u8; 32],
        /// Genesis hash of the cluster.
        pub cluster_id: &'a [u8; 32],
        pub asset_kind: u8,
        /// Zero for native SOL.
        pub mint: &'a [u8; 32],
        pub reclaim_dest: &'a [u8; 32],
        /// `0` = the seed alone can reclaim.
        pub inactivity_slots: u64,
    }

    impl CardTerms<'_> {
        /// Name of the Card's key tree.
        #[inline(never)]
        pub fn card_id<H: Sha256Backend>(
            &self,
            h: H,
            card_seed: &[u8; 32],
            recovery_seed: &[u8; 32],
            nonce_32: &[u8; 32],
        ) -> [u8; 32] {
            h.hash_slices(&[
                b"AUDR-CARD-ID2|",
                self.program_id,
                self.cluster_id,
                card_seed,
                recovery_seed,
                nonce_32,
                &[self.asset_kind],
                self.mint,
                self.reclaim_dest,
                &self.inactivity_slots.to_le_bytes(),
            ])
        }

        /// Last seed of the `CardAccount` address, and what every signature of the Card is bound to.
        #[inline(never)]
        pub fn config_hash<H: Sha256Backend>(
            &self,
            h: H,
            card_id: &[u8; 32],
            wots_root: &[u8; 32],
            recovery_root: &[u8; 32],
            hint: &[u8; CARD_HINT_LEN],
        ) -> [u8; 32] {
            h.hash_slices(&[
                b"AUDR-CARD-CFG2|",
                self.program_id,
                self.cluster_id,
                card_id,
                &[self.asset_kind],
                self.mint,
                wots_root,
                recovery_root,
                self.reclaim_dest,
                &self.inactivity_slots.to_le_bytes(),
                hint,
            ])
        }
    }

    #[inline(always)]
    fn wots_step<H: Sha256Backend>(
        h: H,
        card_id: &[u8; 32],
        leaf_idx: u16,
        chain: u8,
        step: u8,
        val: &[u8; 16],
    ) -> [u8; 16] {
        let mut buf = [0u8; 62];
        buf[0..10].copy_from_slice(b"AUDR-WOTS|");
        buf[10..42].copy_from_slice(card_id);
        buf[42..44].copy_from_slice(&leaf_idx.to_le_bytes());
        buf[44] = chain;
        buf[45] = step;
        buf[46..62].copy_from_slice(val);
        let d = h.hash_one(&buf);
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        out
    }

    #[inline(always)]
    fn digest_to_wots_digits(d: &[u8; 32]) -> [u8; WOTS_CHAINS] {
        let mut digits = [0u8; WOTS_CHAINS];
        let mut csum: u32 = 0;
        for i in 0..16 {
            let lo = d[i] & 0x0f;
            let hi = d[i] >> 4;
            digits[i * 2] = lo;
            digits[i * 2 + 1] = hi;
            csum += (15 - lo as u32) + (15 - hi as u32);
        }
        digits[32] = ((csum >> 8) & 0x0f) as u8;
        digits[33] = ((csum >> 4) & 0x0f) as u8;
        digits[34] = (csum & 0x0f) as u8;
        digits
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn wots_msg_digits<H: Sha256Backend>(
        h: H,
        config_hash: &[u8; 32],
        rand16: &[u8; 16],
        tap: &CardTap,
    ) -> [u8; WOTS_CHAINS] {
        let mut buf = [0u8; 153];
        buf[0..14].copy_from_slice(b"AUDR-CARD-MSG|");
        buf[14..46].copy_from_slice(config_hash);
        buf[46..48].copy_from_slice(&tap.leaf_idx.to_le_bytes());
        buf[48..56].copy_from_slice(&tap.expiry_slot.to_le_bytes());
        buf[56..72].copy_from_slice(rand16);
        buf[72..104].copy_from_slice(tap.recipient);
        buf[104..136].copy_from_slice(tap.relayer);
        buf[136..144].copy_from_slice(&tap.amount.to_le_bytes());
        buf[144..152].copy_from_slice(&tap.fee.to_le_bytes());
        buf[152] = tap.flags;
        let d = h.hash_one(&buf);
        digest_to_wots_digits(&d)
    }

    /// Deterministic single-message reclaim digest binding ONLY immutable `(config_hash, reclaim_dest, rand16)`.
    /// Eliminates fee/expiry/dest malleability so stateless seed restores NEVER produce a second distinct WOTS+ message!
    #[inline(never)]
    fn wots_reclaim_digits<H: Sha256Backend>(
        h: H,
        config_hash: &[u8; 32],
        rand16: &[u8; 16],
        reclaim_dest: &[u8; 32],
    ) -> [u8; WOTS_CHAINS] {
        let mut buf = [0u8; 94];
        buf[0..14].copy_from_slice(b"AUDR-CARD-REC|");
        buf[14..46].copy_from_slice(config_hash);
        buf[46..62].copy_from_slice(rand16);
        buf[62..94].copy_from_slice(reclaim_dest);
        let d = h.hash_one(&buf);
        digest_to_wots_digits(&d)
    }

    /// Domain-separated `dst_ata` commitment for `0x12 CardSwap` with `CARD_FLAG_RE_SHIELD = 0x04`.
    /// Binds the canonical MASP vault ATA and every shielded note + dynamic memo recovery field into
    /// the WOTS+ signature so no relayer can substitute `epoch`, `owner_pk`, `rho`, or memo material.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn compute_card_swap_reshield_dst<H: Sha256Backend>(
        h: H,
        dst_ata: &[u8; 32],
        epoch: u32,
        owner_pk: &[u8; 32],
        rho: &[u8; 32],
        defi_nonce: &[u8; 12],
        vt_dst: &[u8; 3],
        mask_dst: &[u8; 16],
    ) -> [u8; 32] {
        let ep_b = epoch.to_le_bytes();
        h.hash_slices(&[
            b"AUDR-CSWP-SHD|",
            dst_ata,
            &ep_b,
            owner_pk,
            rho,
            defi_nonce,
            vt_dst,
            mask_dst,
        ])
    }

    /// WOTS+ digest for `0x12 CardSwap` over `(config_hash, leaf_idx, expiry_slot, rand16, dst_ata, router_prog, bound_payer, max_in, min_out, flags, router_ix_hash, router_accs_hash)`.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn wots_swap_digits<H: Sha256Backend>(
        h: H,
        config_hash: &[u8; 32],
        rand16: &[u8; 16],
        swap: &CardSwap,
    ) -> [u8; WOTS_CHAINS] {
        let mut buf = [0u8; 249];
        buf[0..14].copy_from_slice(b"AUDR-CARD-SWP|");
        buf[14..46].copy_from_slice(config_hash);
        buf[46..48].copy_from_slice(&swap.leaf_idx.to_le_bytes());
        buf[48..56].copy_from_slice(&swap.expiry_slot.to_le_bytes());
        buf[56..72].copy_from_slice(rand16);
        buf[72..104].copy_from_slice(swap.dst_ata);
        buf[104..136].copy_from_slice(swap.router_prog);
        buf[136..168].copy_from_slice(swap.bound_payer);
        buf[168..176].copy_from_slice(&swap.max_in.to_le_bytes());
        buf[176..184].copy_from_slice(&swap.min_out.to_le_bytes());
        buf[184] = swap.flags;
        buf[185..217].copy_from_slice(swap.router_ix_hash);
        buf[217..249].copy_from_slice(swap.router_accs_hash);
        let d = h.hash_one(&buf);
        digest_to_wots_digits(&d)
    }

    #[inline(never)]
    fn hash_wots_pk<H: Sha256Backend>(
        h: H,
        card_id: &[u8; 32],
        leaf_idx: u16,
        pk_flat: &[u8; WOTS_SIG_LEN],
    ) -> [u8; 32] {
        let mut buf = [0u8; 44 + WOTS_SIG_LEN];
        buf[0..10].copy_from_slice(b"AUDR-WPK||");
        buf[10..42].copy_from_slice(card_id);
        buf[42..44].copy_from_slice(&leaf_idx.to_le_bytes());
        buf[44..44 + WOTS_SIG_LEN].copy_from_slice(pk_flat);
        h.hash_one(&buf)
    }

    #[inline(always)]
    fn hash_card_node<H: Sha256Backend>(
        h: H,
        tag: &[u8; 8],
        card_id: &[u8; 32],
        level: u8,
        pos: u16,
        left: &[u8; 32],
        right: &[u8; 32],
    ) -> [u8; 32] {
        let mut buf = [0u8; 107];
        buf[0..8].copy_from_slice(tag);
        buf[8..40].copy_from_slice(card_id);
        buf[40] = level;
        buf[41..43].copy_from_slice(&pos.to_le_bytes());
        buf[43..75].copy_from_slice(left);
        buf[75..107].copy_from_slice(right);
        h.hash_one(&buf)
    }

    /// Whether `proof` is a signature of `digits` with leaf `leaf_idx` of the key tree `expected_root`.
    #[inline(never)]
    fn verify_leaf_sig<H: Sha256Backend>(
        h: H,
        card_id: &[u8; 32],
        expected_root: &[u8; 32],
        leaf_idx: u16,
        digits: &[u8; WOTS_CHAINS],
        proof: &[u8],
    ) -> Result<(), u32> {
        let mut pk_flat = [0u8; WOTS_SIG_LEN];
        for ch in 0..WOTS_CHAINS {
            let mut cur = [0u8; 16];
            let off = 16 + ch * WOTS_N;
            cur.copy_from_slice(&proof[off..off + WOTS_N]);
            for s in digits[ch]..15u8 {
                cur = wots_step(h, card_id, leaf_idx, ch as u8, s, &cur);
            }
            pk_flat[ch * WOTS_N..(ch + 1) * WOTS_N].copy_from_slice(&cur);
        }
        let mut node = hash_wots_pk(h, card_id, leaf_idx, &pk_flat);
        let mut idx = leaf_idx;
        for lvl in 0..CARD_TREE_HEIGHT {
            let mut sib = [0u8; 32];
            let off = CARD_RECLAIM_SIG_LEN + lvl * 32;
            sib.copy_from_slice(&proof[off..off + 32]);
            let par = idx >> 1;
            node = if (idx & 1) == 0 {
                hash_card_node(h, b"AUDR-CN|", card_id, lvl as u8, par, &node, &sib)
            } else {
                hash_card_node(h, b"AUDR-CN|", card_id, lvl as u8, par, &sib, &node)
            };
            idx = par;
        }
        if &node != expected_root {
            return Err(8601);
        }
        Ok(())
    }

    fn proof_rand16(leaf_idx: u16, proof: &[u8]) -> Result<[u8; 16], u32> {
        if leaf_idx >= CARD_MAX_TAPS || proof.len() != CARD_PROOF_LEN {
            return Err(8600);
        }
        Ok(proof[..16].try_into().unwrap())
    }

    /// Checks the signature of a `0x0F CardPay`.
    #[inline(never)]
    pub fn verify_card_sig<H: Sha256Backend>(
        h: H,
        card_id: &[u8; 32],
        config_hash: &[u8; 32],
        expected_root: &[u8; 32],
        tap: &CardTap,
        proof: &[u8],
    ) -> Result<(), u32> {
        let rand16 = proof_rand16(tap.leaf_idx, proof)?;
        let digits = wots_msg_digits(h, config_hash, &rand16, tap);
        verify_leaf_sig(h, card_id, expected_root, tap.leaf_idx, &digits, proof)
    }

    /// Checks the signature of a `0x12 CardSwap`.
    #[inline(never)]
    pub fn verify_card_swap_sig<H: Sha256Backend>(
        h: H,
        card_id: &[u8; 32],
        config_hash: &[u8; 32],
        expected_root: &[u8; 32],
        swap: &CardSwap,
        proof: &[u8],
    ) -> Result<(), u32> {
        let rand16 = proof_rand16(swap.leaf_idx, proof)?;
        let digits = wots_swap_digits(h, config_hash, &rand16, swap);
        verify_leaf_sig(h, card_id, expected_root, swap.leaf_idx, &digits, proof)
    }

    /// Zero-alloc `#![no_std]` Solana verifier for instant Cold-Seed Lost-Phone Recovery (`0x11 CardReclaim mode=0`, `576 B`!).
    /// Deterministic single-message WOTS+ signature over immutable `(config_hash, card.reclaim_dest)` at domain `0xFFFF`!
    #[inline(never)]
    pub fn verify_card_reclaim_sig<H: Sha256Backend>(
        h: H,
        card_id: &[u8; 32],
        config_hash: &[u8; 32],
        expected_recovery_root: &[u8; 32],
        reclaim_dest: &[u8; 32],
        sig: &[u8],
    ) -> Result<(), u32> {
        if sig.len() != CARD_RECLAIM_SIG_LEN {
            return Err(8602);
        }
        let mut rand16 = [0u8; 16];
        rand16.copy_from_slice(&sig[0..16]);
        let digits = wots_reclaim_digits(h, config_hash, &rand16, reclaim_dest);
        let mut pk_flat = [0u8; WOTS_SIG_LEN];
        for ch in 0..WOTS_CHAINS {
            let mut cur = [0u8; 16];
            let off = 16 + ch * WOTS_N;
            cur.copy_from_slice(&sig[off..off + WOTS_N]);
            for s in digits[ch]..15u8 {
                cur = wots_step(h, card_id, REC_LEAF_DOMAIN, ch as u8, s, &cur);
            }
            pk_flat[ch * WOTS_N..(ch + 1) * WOTS_N].copy_from_slice(&cur);
        }
        let node = hash_wots_pk(h, card_id, REC_LEAF_DOMAIN, &pk_flat);
        if &node != expected_recovery_root {
            return Err(8603);
        }
        Ok(())
    }

    /// Secrets of one Card. They follow from the wallet seed and the Card's number alone.
    #[cfg(feature = "prover")]
    struct CardSecrets {
        card_seed: [u8; 32],
        recovery_seed: [u8; 32],
        nonce_32: [u8; 32],
    }

    #[cfg(feature = "prover")]
    impl CardSecrets {
        fn derive<H: Sha256Backend>(h: H, master_seed: &[u8; 32], card_number: u64) -> Self {
            let n = card_number.to_le_bytes();
            Self {
                card_seed: h.hash_slices(&[b"AUDR-CARD-SEED|", master_seed, &n]),
                recovery_seed: h.hash_slices(&[b"AUDR-CARD-RECOVER|", master_seed, &n]),
                nonce_32: h.hash_slices(&[b"AUDR-CARD-NONCE|", &n]),
            }
        }
    }

    #[cfg(feature = "prover")]
    impl Drop for CardSecrets {
        fn drop(&mut self) {
            volatile_wipe(&mut self.card_seed);
            volatile_wipe(&mut self.recovery_seed);
        }
    }

    /// `card_id` of the wallet's Card with this number and these terms: four hashes, where building the Card takes half a
    /// million. Discovery uses it to reject a copied account cheaply.
    #[cfg(feature = "prover")]
    pub fn derive_card_id<H: Sha256Backend>(h: H, master_seed: &[u8; 32], card_number: u64, terms: &CardTerms) -> [u8; 32] {
        let s = CardSecrets::derive(h, master_seed, card_number);
        terms.card_id(h, &s.card_seed, &s.recovery_seed, &s.nonce_32)
    }

    #[cfg(feature = "prover")]
    fn hint_pad<H: Sha256Backend>(h: H, master_seed: &[u8; 32], card_id: &[u8; 32]) -> [u8; 32] {
        h.hash_slices(&[b"AUDR-CARD-HINT|", master_seed, card_id])
    }

    /// The encrypted Card number that a `CardAccount` carries, so that the seed alone finds the Card again.
    #[cfg(feature = "prover")]
    pub fn seal_card_number<H: Sha256Backend>(
        h: H,
        master_seed: &[u8; 32],
        card_id: &[u8; 32],
        card_number: u64,
    ) -> [u8; CARD_HINT_LEN] {
        let pad = hint_pad(h, master_seed, card_id);
        let mut hint = [0u8; CARD_HINT_LEN];
        hint.copy_from_slice(&pad[..CARD_HINT_LEN]);
        for (b, n) in hint.iter_mut().zip(card_number.to_le_bytes()) {
            *b ^= n;
        }
        hint
    }

    /// The Card number in `hint`, or `None` when the Card is not of this wallet.
    #[cfg(feature = "prover")]
    pub fn open_card_number<H: Sha256Backend>(
        h: H,
        master_seed: &[u8; 32],
        card_id: &[u8; 32],
        hint: &[u8; CARD_HINT_LEN],
    ) -> Option<u64> {
        let pad = hint_pad(h, master_seed, card_id);
        if hint[8..] != pad[8..CARD_HINT_LEN] {
            return None;
        }
        Some(u64::from_le_bytes(core::array::from_fn(|i| hint[i] ^ pad[i])))
    }

    /// Signer of one Spending Card (`1,024` signatures).
    ///
    /// Each signature uses up one leaf of the key tree, and two different messages under one leaf would give the key
    /// away. So the next free leaf (`next_tap`) only grows, and every signing function saves it through its `persist`
    /// argument BEFORE it computes a signature. The signer knows its Card's terms and takes no address or hash from outside.
    #[cfg(feature = "prover")]
    pub struct PqSpendingCard {
        secrets: CardSecrets,
        card_number: u64,
        card_id: [u8; 32],
        root: [u8; 32],
        recovery_root: [u8; 32],
        hint: [u8; CARD_HINT_LEN],
        config_hash: [u8; 32],
        reclaim_dest: [u8; 32],
        next_tap: u16,
        tree: std::vec::Vec<[u8; 32]>,
    }

    /// Why nothing was signed.
    #[cfg(feature = "prover")]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum CardSignError<E> {
        /// The leaf was used before, or the Card has no such leaf.
        LeafUsed,
        /// `persist` failed.
        NotSaved(E),
    }

    #[cfg(feature = "prover")]
    #[inline(never)]
    fn volatile_wipe(buf: &mut [u8]) {
        for b in buf.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0); }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    /// What one `0x0F CardPay` signature says.
    #[derive(Clone, Copy)]
    pub struct CardTap<'a> {
        pub leaf_idx: u16,
        pub expiry_slot: u64,
        pub recipient: &'a [u8; 32],
        pub relayer: &'a [u8; 32],
        pub amount: u64,
        pub fee: u64,
        pub flags: u8,
    }

    /// What one `0x12 CardSwap` signature says.
    #[derive(Clone, Copy)]
    pub struct CardSwap<'a> {
        pub leaf_idx: u16,
        pub expiry_slot: u64,
        pub dst_ata: &'a [u8; 32],
        pub router_prog: &'a [u8; 32],
        /// Zero = anyone may send it.
        pub bound_payer: &'a [u8; 32],
        pub max_in: u64,
        pub min_out: u64,
        pub flags: u8,
        pub router_ix_hash: &'a [u8; 32],
        pub router_accs_hash: &'a [u8; 32],
    }

    #[cfg(feature = "prover")]
    impl PqSpendingCard {
        fn chain_secret<H: Sha256Backend>(h: H, seed: &[u8; 32], card_id: &[u8; 32], leaf_idx: u16, chain: u8) -> [u8; 16] {
            let mut buf = [0u8; 77];
            buf[0..10].copy_from_slice(b"AUDR-WSK||");
            buf[10..42].copy_from_slice(seed);
            buf[42..74].copy_from_slice(card_id);
            buf[74..76].copy_from_slice(&leaf_idx.to_le_bytes());
            buf[76] = chain;
            let mut d = h.hash_one(&buf);
            volatile_wipe(&mut buf);
            let mut out = [0u8; 16];
            out.copy_from_slice(&d[..16]);
            volatile_wipe(&mut d);
            out
        }

        /// One-time public key of `leaf_idx` under `seed`.
        fn leaf_pk<H: Sha256Backend>(h: H, seed: &[u8; 32], card_id: &[u8; 32], leaf_idx: u16) -> [u8; 32] {
            let mut pk_flat = [0u8; WOTS_SIG_LEN];
            for ch in 0..WOTS_CHAINS {
                let mut cur = Self::chain_secret(h, seed, card_id, leaf_idx, ch as u8);
                for s in 0..15u8 {
                    let next = wots_step(h, card_id, leaf_idx, ch as u8, s, &cur);
                    volatile_wipe(&mut cur);
                    cur = next;
                }
                pk_flat[ch * WOTS_N..(ch + 1) * WOTS_N].copy_from_slice(&cur);
            }
            hash_wots_pk(h, card_id, leaf_idx, &pk_flat)
        }

        /// `rand16 || signature` of `digits` with the one-time key of `leaf_idx` under `seed`.
        fn sign_digits<H: Sha256Backend>(
            h: H,
            seed: &[u8; 32],
            card_id: &[u8; 32],
            leaf_idx: u16,
            rand16: &[u8; 16],
            digits: &[u8; WOTS_CHAINS],
        ) -> [u8; CARD_RECLAIM_SIG_LEN] {
            let mut sig = [0u8; CARD_RECLAIM_SIG_LEN];
            sig[..16].copy_from_slice(rand16);
            for ch in 0..WOTS_CHAINS {
                let mut cur = Self::chain_secret(h, seed, card_id, leaf_idx, ch as u8);
                for s in 0..digits[ch] {
                    let next = wots_step(h, card_id, leaf_idx, ch as u8, s, &cur);
                    volatile_wipe(&mut cur);
                    cur = next;
                }
                let off = 16 + ch * WOTS_N;
                sig[off..off + WOTS_N].copy_from_slice(&cur);
            }
            sig
        }

        /// The Card with this number of the wallet. `next_tap` is the next free leaf as saved on the device, or on chain when
        /// that is higher; `0` for a new Card. A new Card needs a random `card_number`.
        pub fn new<H: Sha256Backend>(
            h: H,
            master_seed: &[u8; 32],
            card_number: u64,
            terms: &CardTerms,
            next_tap: u16,
        ) -> Self {
            let secrets = CardSecrets::derive(h, master_seed, card_number);
            let card_id = terms.card_id(h, &secrets.card_seed, &secrets.recovery_seed, &secrets.nonce_32);
            let n = CARD_MAX_TAPS as usize;
            let mut tree = std::vec![[0u8; 32]; 2 * n];
            for leaf in 0..n {
                tree[n + leaf] = Self::leaf_pk(h, &secrets.card_seed, &card_id, leaf as u16);
            }
            for lvl in 0..CARD_TREE_HEIGHT {
                let nodes = 1usize << (CARD_TREE_HEIGHT - 1 - lvl);
                for pos in 0..nodes {
                    let dst = nodes + pos;
                    tree[dst] = hash_card_node(
                        h, b"AUDR-CN|", &card_id, lvl as u8, pos as u16, &tree[dst * 2], &tree[dst * 2 + 1],
                    );
                }
            }
            let root = tree[1];
            let recovery_root = Self::leaf_pk(h, &secrets.recovery_seed, &card_id, REC_LEAF_DOMAIN);
            let hint = seal_card_number(h, master_seed, &card_id, card_number);
            Self {
                config_hash: terms.config_hash(h, &card_id, &root, &recovery_root, &hint),
                reclaim_dest: *terms.reclaim_dest,
                secrets,
                card_number,
                card_id,
                root,
                recovery_root,
                hint,
                next_tap,
                tree,
            }
        }

        pub fn card_number(&self) -> u64 {
            self.card_number
        }

        pub fn card_id(&self) -> &[u8; 32] {
            &self.card_id
        }

        pub fn wots_root(&self) -> &[u8; 32] {
            &self.root
        }

        pub fn recovery_root(&self) -> &[u8; 32] {
            &self.recovery_root
        }

        pub fn hint(&self) -> &[u8; CARD_HINT_LEN] {
            &self.hint
        }

        pub fn config_hash(&self) -> &[u8; 32] {
            &self.config_hash
        }

        pub fn reclaim_dest(&self) -> &[u8; 32] {
            &self.reclaim_dest
        }

        /// Next free leaf.
        pub fn next_tap(&self) -> u16 {
            self.next_tap
        }

        /// Raises the next free leaf, for example to the value on chain. Never lowers it.
        pub fn advance_min_tap(&mut self, min_next_tap: u16) {
            self.next_tap = self.next_tap.max(min_next_tap);
        }

        fn use_leaf<E>(&mut self, leaf_idx: u16, persist: impl FnOnce(u16) -> Result<(), E>) -> Result<(), CardSignError<E>> {
            if leaf_idx < self.next_tap || leaf_idx >= CARD_MAX_TAPS {
                return Err(CardSignError::LeafUsed);
            }
            persist(leaf_idx + 1).map_err(CardSignError::NotSaved)?;
            self.next_tap = leaf_idx + 1;
            Ok(())
        }

        /// Signs a payment (`0x0F CardPay`). `persist` gets the new `next_tap` and must save it durably before it returns.
        pub fn sign_tap<H: Sha256Backend, E>(
            &mut self,
            h: H,
            tap: &CardTap,
            persist: impl FnOnce(u16) -> Result<(), E>,
        ) -> Result<[u8; CARD_PROOF_LEN], CardSignError<E>> {
            self.use_leaf(tap.leaf_idx, persist)?;
            let rand16 = first16(h, &[
                b"AUDR-TAP-R16||",
                &self.secrets.card_seed,
                &self.card_id,
                &self.config_hash,
                &tap.leaf_idx.to_le_bytes(),
                &tap.expiry_slot.to_le_bytes(),
                tap.recipient,
                tap.relayer,
                &tap.amount.to_le_bytes(),
                &tap.fee.to_le_bytes(),
                &[tap.flags],
            ]);
            let digits = wots_msg_digits(h, &self.config_hash, &rand16, tap);
            Ok(self.prove(h, tap.leaf_idx, &rand16, &digits))
        }

        /// Signs a swap (`0x12 CardSwap`). `persist` gets the new `next_tap` and must save it durably before it returns.
        pub fn sign_swap<H: Sha256Backend, E>(
            &mut self,
            h: H,
            swap: &CardSwap,
            persist: impl FnOnce(u16) -> Result<(), E>,
        ) -> Result<[u8; CARD_PROOF_LEN], CardSignError<E>> {
            self.use_leaf(swap.leaf_idx, persist)?;
            let rand16 = first16(h, &[
                b"AUDR-SWP-R16||",
                &self.secrets.card_seed,
                &self.card_id,
                &self.config_hash,
                &swap.leaf_idx.to_le_bytes(),
                &swap.expiry_slot.to_le_bytes(),
                swap.dst_ata,
                swap.router_prog,
                swap.bound_payer,
                &swap.max_in.to_le_bytes(),
                &swap.min_out.to_le_bytes(),
                &[swap.flags],
                swap.router_ix_hash,
                swap.router_accs_hash,
            ]);
            let digits = wots_swap_digits(h, &self.config_hash, &rand16, swap);
            Ok(self.prove(h, swap.leaf_idx, &rand16, &digits))
        }

        /// Signs the cold reclaim (`0x11` mode 0): everything on the Card goes to its `reclaim_dest`, and the Card closes.
        pub fn sign_reclaim<H: Sha256Backend>(&self, h: H) -> [u8; CARD_RECLAIM_SIG_LEN] {
            let seed = &self.secrets.recovery_seed;
            let rand16 = first16(h, &[b"AUDR-REC-R16||", seed, &self.card_id, &self.config_hash, &self.reclaim_dest]);
            let digits = wots_reclaim_digits(h, &self.config_hash, &rand16, &self.reclaim_dest);
            Self::sign_digits(h, seed, &self.card_id, REC_LEAF_DOMAIN, &rand16, &digits)
        }

        fn prove<H: Sha256Backend>(
            &self,
            h: H,
            leaf_idx: u16,
            rand16: &[u8; 16],
            digits: &[u8; WOTS_CHAINS],
        ) -> [u8; CARD_PROOF_LEN] {
            let mut proof = [0u8; CARD_PROOF_LEN];
            proof[..CARD_RECLAIM_SIG_LEN]
                .copy_from_slice(&Self::sign_digits(h, &self.secrets.card_seed, &self.card_id, leaf_idx, rand16, digits));
            let mut idx = (CARD_MAX_TAPS as usize) + (leaf_idx as usize);
            for lvl in 0..CARD_TREE_HEIGHT {
                let off = CARD_RECLAIM_SIG_LEN + lvl * 32;
                proof[off..off + 32].copy_from_slice(&self.tree[idx ^ 1]);
                idx >>= 1;
            }
            proof
        }
    }

    #[cfg(feature = "prover")]
    fn first16<H: Sha256Backend>(h: H, parts: &[&[u8]]) -> [u8; 16] {
        let mut d = h.hash_slices(parts);
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        volatile_wipe(&mut d);
        out
    }
}
