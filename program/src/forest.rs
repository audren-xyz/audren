//! Audren v2 Unified Regular Redundant Binary Forest (`H = 26`, `52` uncompressed peaks,
//! `100,663,295` bundle capacity, CoW `stable_peaks`, sequential height-8 `SubrootPage` emission,
//! parallel 14-level 4-ary `SHA-256` commitment tree) and inline `GlobalRootHistory` dual-ring
//! manager (`AUDQRT01`, `10,144 B`).

use pinocchio::{
    cpi::Seed,
    error::ProgramError,
    AccountView, Address, ProgramResult,
};

use crate::{
    create_pda_safe_with_rent, err, sha256_v,
    poseidon::compute_forest_node,
    state::*,
    verifier::{compute_a_global_pair_from_peaks, update_a_global_delta, PeakDelta},
    RentParams,
};

/// Result of appending one bundle leaf `B` into the unified Regular Redundant Binary Forest
/// and parallel 14-level 4-ary `SHA-256` frontier.
pub struct ForestAppendResult {
    pub bundle_index: u64,
    pub deltas: [PeakDelta; 4],
    pub delta_len: usize,
    pub new_sha256_root: [u8; 32],
}

/// Compute `SHA-256("audren/pq1/sha_node" || c0 || c1 || c2 || c3)`.
#[inline(never)]
pub fn sha256_node_4ary(
    c0: &[u8; 32],
    c1: &[u8; 32],
    c2: &[u8; 32],
    c3: &[u8; 32],
) -> [u8; 32] {
    sha256_v(&[SHA256_NODE_DOMAIN, c0, c1, c2, c3])
}

/// Update the unified 14-level 4-ary `SHA-256` frontier (`4^14 = 268,435,456 > 100,663,295`)
/// in place for `bundle_index` and return the new global SHA-256 commitment root.
#[inline(never)]
fn update_sha256_frontier(
    tree_data: &mut [u8],
    bundle_index: u64,
    bundle_leaf: &[u8; 32],
) -> [u8; 32] {
    let mut cur = *bundle_leaf;
    let mut idx = bundle_index;
    let mut lvl = 0usize;
    while lvl < SHA256_TREE_DEPTH_4ARY {
        let pos = (idx & 3) as usize;
        let base = TR_OFF_SHA256_FRONTIER + lvl * 3 * 32;
        if pos < 3 {
            tree_data[base + pos * 32..base + (pos + 1) * 32].copy_from_slice(&cur);
        }
        let z = SHA256_ZERO_HASHES_4ARY[lvl];
        let c0 = if pos == 0 { cur } else { read_32(tree_data, base) };
        let c1 = if pos < 1 {
            z
        } else if pos == 1 {
            cur
        } else {
            read_32(tree_data, base + 32)
        };
        let c2 = if pos < 2 {
            z
        } else if pos == 2 {
            cur
        } else {
            read_32(tree_data, base + 64)
        };
        let c3 = if pos == 3 { cur } else { z };
        cur = sha256_node_4ary(&c0, &c1, &c2, &c3);
        idx >>= 2;
        lvl += 1;
    }
    cur
}

/// Append one canonical bundle leaf `B` into `tree_acc` (Regular Redundant Binary Forest +
/// CoW `stable_peaks` snapshot + 14-level SHA-256 frontier), `bundle_acc` (with optional
/// `next_bundle_opt` rollover), and (on height-7 -> 8 merges) `subroot_acc`.
///
/// Strictly enforces `next_bundle < MAX_BUNDLES` (`PoolFull`) and validates all target pages
/// BEFORE mutating any state.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn append_bundle_in_place(
    program_id: &Address,
    pool_id: u32,
    target_stable_epoch_id: u64,
    tree_acc: &mut AccountView,
    bundle_acc: &mut AccountView,
    next_bundle_opt: Option<&mut AccountView>,
    subroot_acc: &mut AccountView,
    bundle_leaf: &[u8; 32],
    slot: u64,
) -> Result<ForestAppendResult, ProgramError> {
    if !tree_acc.is_writable() {
        return Err(err(AudrenError::InvalidAccount));
    }

    // 1. Read tree header & enforce capacity BEFORE any mutation
    let (bundle_index, subroot_count, tree_stable_epoch_id, lowest_two) = {
        let td = tree_acc.try_borrow()?;
        let nb = read_u64(&td, TR_OFF_NEXT_BUNDLE);
        if nb >= MAX_BUNDLES {
            return Err(err(AudrenError::PoolFull));
        }
        let sr = read_u64(&td, TR_OFF_SUBROOT_COUNT);
        let se = read_u64(&td, TR_OFF_STABLE_EPOCH_ID);
        let mut lt: Option<usize> = None;
        let mut h = 0usize;
        while h < FOREST_HEIGHT {
            if td[TR_OFF_DIGITS + h] == 2 {
                lt = Some(h);
                break;
            }
            h += 1;
        }
        if lt == Some(FOREST_HEIGHT - 1) {
            return Err(err(AudrenError::PoolFull));
        }
        (nb, sr, se, lt)
    };

    // 2. Resolve & validate `BundlePage` (primary or `next_bundle_opt` rollover) BEFORE mutating tree state
    let b_seq = bundle_index / (BUNDLES_PER_PAGE as u64);
    let b_slot = (bundle_index % (BUNDLES_PER_PAGE as u64)) as usize;
    let primary_matches = {
        if !bundle_acc.owned_by(program_id) {
            return Err(err(AudrenError::BundlePageMismatch));
        }
        let bd = bundle_acc.try_borrow()?;
        if bd.len() != BUNDLE_PAGE_LEN
            || bd[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] != BUNDLE_MAGIC
            || bd[PG_OFF_VERSION] != PROTOCOL_VERSION
            || read_u32(&bd, PG_OFF_POOL_ID) != pool_id
        {
            return Err(err(AudrenError::BundlePageMismatch));
        }
        read_u64(&bd, PG_OFF_PAGE_SEQ) == b_seq
    };
    let target_bundle = if primary_matches {
        bundle_acc
    } else {
        next_bundle_opt.ok_or_else(|| err(AudrenError::BundlePageFull))?
    };
    let (exp_bp, _) = bundle_pda(program_id, pool_id, b_seq);
    if target_bundle.address() != &exp_bp
        || !target_bundle.is_writable()
        || !target_bundle.owned_by(program_id)
    {
        return Err(err(AudrenError::BundlePageMismatch));
    }
    {
        let bd = target_bundle.try_borrow()?;
        if bd.len() != BUNDLE_PAGE_LEN
            || bd[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] != BUNDLE_MAGIC
            || bd[PG_OFF_VERSION] != PROTOCOL_VERSION
            || read_u32(&bd, PG_OFF_POOL_ID) != pool_id
            || read_u64(&bd, PG_OFF_PAGE_SEQ) != b_seq
        {
            return Err(err(AudrenError::BundlePageMismatch));
        }
        let cnt = read_u16(&bd, PG_OFF_COUNT) as usize;
        if cnt >= BUNDLES_PER_PAGE {
            return Err(err(AudrenError::BundlePageFull));
        }
        if cnt != b_slot {
            return Err(err(AudrenError::BundlePageMismatch));
        }
    }

    // 3. If this insert triggers an `h == 7` merge (producing the next sequential height-8 subroot),
    //    verify `SubrootPage` BEFORE mutating tree state so failure is atomic.
    let emits_subroot = lowest_two == Some(7);
    let sr_seq = subroot_count / (SUBROOTS_PER_PAGE as u64);
    let sr_slot = (subroot_count % (SUBROOTS_PER_PAGE as u64)) as usize;
    if emits_subroot {
        if !subroot_acc.is_writable() || !subroot_acc.owned_by(program_id) {
            return Err(err(AudrenError::SubrootPageMismatch));
        }
        let (exp_sr, _) = subroot_pda(program_id, pool_id, sr_seq);
        if subroot_acc.address() != &exp_sr {
            return Err(err(AudrenError::SubrootPageMismatch));
        }
        let srd = subroot_acc.try_borrow()?;
        if srd.len() != SUBROOT_PAGE_LEN
            || srd[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] != SUBROOT_MAGIC
            || srd[PG_OFF_VERSION] != PROTOCOL_VERSION
            || read_u32(&srd, PG_OFF_POOL_ID) != pool_id
            || read_u64(&srd, PG_OFF_PAGE_SEQ) != sr_seq
            || (read_u16(&srd, PG_OFF_COUNT) as usize) != sr_slot
        {
            return Err(err(AudrenError::SubrootPageMismatch));
        }
    }

    // 4. Perform CoW `live_peaks -> stable_peaks` snapshot if epoch advanced,
    //    then execute the O(1) Regular Redundant Binary Forest step (at most 1 Poseidon2 merge!)
    //    and record the 1..=4 changed global peak slots.
    let mut deltas = [PeakDelta {
        global_idx: 0,
        old_val: [0u8; 32],
        new_val: [0u8; 32],
    }; 4];
    let mut delta_len = 0usize;

    let mut push_delta = |slot_idx: usize, old_v: [u8; 32], new_v: [u8; 32]| {
        if old_v != new_v {
            let gidx = slot_idx as u16;
            let mut i = 0;
            while i < delta_len {
                if deltas[i].global_idx == gidx {
                    deltas[i].new_val = new_v;
                    return;
                }
                i += 1;
            }
            deltas[delta_len] = PeakDelta {
                global_idx: gidx,
                old_val: old_v,
                new_val: new_v,
            };
            delta_len += 1;
        }
    };

    let (new_sha256_root, emitted_subroot_val) = {
        let mut td = tree_acc.try_borrow_mut()?;

        // CoW snapshot BEFORE mutating live peaks!
        if tree_stable_epoch_id < target_stable_epoch_id {
            let mut tmp_digits = [0u8; FOREST_HEIGHT];
            tmp_digits.copy_from_slice(&td[TR_OFF_DIGITS..TR_OFF_DIGITS + FOREST_HEIGHT]);
            td[TR_OFF_STABLE_DIGITS..TR_OFF_STABLE_DIGITS + FOREST_HEIGHT]
                .copy_from_slice(&tmp_digits);
            td.copy_within(
                TR_OFF_LIVE_PEAKS..TR_OFF_LIVE_PEAKS + TOTAL_PEAKS * 32,
                TR_OFF_STABLE_PEAKS,
            );
            td[TR_OFF_STABLE_EPOCH_ID..TR_OFF_STABLE_EPOCH_ID + 8]
                .copy_from_slice(&target_stable_epoch_id.to_le_bytes());
            td[TR_OFF_STABLE_BUNDLE_INDEX..TR_OFF_STABLE_BUNDLE_INDEX + 8]
                .copy_from_slice(&bundle_index.to_le_bytes());
        }

        let mut emitted_sr: Option<[u8; 32]> = None;

        // Step A: merge lowest `digits[h] == 2` if present
        if let Some(h) = lowest_two {
            let s0 = h * 2;
            let s1 = h * 2 + 1;
            let left = read_32(&td, TR_OFF_LIVE_PEAKS + s0 * 32);
            let right = read_32(&td, TR_OFF_LIVE_PEAKS + s1 * 32);
            let merged = compute_forest_node(&left, &right)?;

            td[TR_OFF_LIVE_PEAKS + s0 * 32..TR_OFF_LIVE_PEAKS + (s0 + 1) * 32].fill(0);
            td[TR_OFF_LIVE_PEAKS + s1 * 32..TR_OFF_LIVE_PEAKS + (s1 + 1) * 32].fill(0);
            td[TR_OFF_DIGITS + h] = 0;
            push_delta(s0, left, [0u8; 32]);
            push_delta(s1, right, [0u8; 32]);

            let nh = h + 1;
            let nd = td[TR_OFF_DIGITS + nh] as usize;
            if nd >= 2 {
                return Err(err(AudrenError::PoolFull));
            }
            let target_slot = nh * 2 + nd;
            let old_target = read_32(&td, TR_OFF_LIVE_PEAKS + target_slot * 32);
            td[TR_OFF_LIVE_PEAKS + target_slot * 32..TR_OFF_LIVE_PEAKS + (target_slot + 1) * 32]
                .copy_from_slice(&merged);
            td[TR_OFF_DIGITS + nh] = (nd + 1) as u8;
            push_delta(target_slot, old_target, merged);

            if h == 7 {
                emitted_sr = Some(merged);
            }
        }

        // Step B: place new `bundle_leaf` at height 0
        let d0 = td[TR_OFF_DIGITS] as usize;
        if d0 >= 2 {
            return Err(err(AudrenError::PoolFull));
        }
        let leaf_slot = d0;
        let old_leaf_slot = read_32(&td, TR_OFF_LIVE_PEAKS + leaf_slot * 32);
        td[TR_OFF_LIVE_PEAKS + leaf_slot * 32..TR_OFF_LIVE_PEAKS + (leaf_slot + 1) * 32]
            .copy_from_slice(bundle_leaf);
        td[TR_OFF_DIGITS] = (d0 + 1) as u8;
        push_delta(leaf_slot, old_leaf_slot, *bundle_leaf);

        // Step C: advance `next_bundle_index` (and `subroot_count` if emitted) + update SHA-256 frontier
        let next_nb = bundle_index + 1;
        td[TR_OFF_NEXT_BUNDLE..TR_OFF_NEXT_BUNDLE + 8].copy_from_slice(&next_nb.to_le_bytes());
        if emitted_sr.is_some() {
            let next_sr = subroot_count + 1;
            td[TR_OFF_SUBROOT_COUNT..TR_OFF_SUBROOT_COUNT + 8]
                .copy_from_slice(&next_sr.to_le_bytes());
        }
        let sha_root = update_sha256_frontier(&mut td, bundle_index, bundle_leaf);
        (sha_root, emitted_sr)
    };

    // 5. Write `bundle_leaf` into `BundlePage`
    {
        let mut bd = target_bundle.try_borrow_mut()?;
        if b_slot == 0 {
            bd[PG_OFF_CREATED_SLOT..PG_OFF_CREATED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        }
        let off = BN_OFF_BUNDLES + b_slot * 32;
        bd[off..off + 32].copy_from_slice(bundle_leaf);
        let new_cnt = b_slot + 1;
        bd[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&(new_cnt as u16).to_le_bytes());
        if new_cnt == BUNDLES_PER_PAGE {
            bd[PG_OFF_CLOSED_SLOT..PG_OFF_CLOSED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        }
    }

    // 6. Write height-8 subroot into `SubrootPage` if emitted
    if let Some(sr_val) = emitted_subroot_val {
        let mut srd = subroot_acc.try_borrow_mut()?;
        if sr_slot == 0 {
            srd[PG_OFF_CREATED_SLOT..PG_OFF_CREATED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        }
        let off = SR_OFF_ROOTS + sr_slot * 32;
        srd[off..off + 32].copy_from_slice(&sr_val);
        let new_cnt = sr_slot + 1;
        srd[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&(new_cnt as u16).to_le_bytes());
        if new_cnt == SUBROOTS_PER_PAGE {
            srd[PG_OFF_CLOSED_SLOT..PG_OFF_CLOSED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        }
    }

    Ok(ForestAppendResult {
        bundle_index,
        deltas,
        delta_len,
        new_sha256_root,
    })
}

/// Initialize the v2 `GlobalRootHistory` (`10,144 B`, `AUDQRT01`) PDA atomically inside `InitPool`.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn init_root_history_account_v2(
    program_id: &Address,
    pool_id: u32,
    epoch_interval: u64,
    now_slot: u64,
    payer: &AccountView,
    roots_acc: &mut AccountView,
    sys_prog: &AccountView,
    rent: RentParams,
) -> ProgramResult {
    let (exp_roots, r_bump) = roots_pda(program_id, pool_id);
    if roots_acc.address() != &exp_roots {
        return Err(err(AudrenError::InvalidPda));
    }
    let pool_le = pool_id.to_le_bytes();
    let rb = [r_bump];
    create_pda_safe_with_rent(
        payer,
        roots_acc,
        sys_prog,
        ROOT_HISTORY_LEN,
        program_id,
        &[Seed::from(ROOTS_SEED), Seed::from(&pool_le), Seed::from(&rb)],
        rent,
    )?;

    let empty_global_sha = SHA256_ZERO_HASHES_4ARY[SHA256_TREE_DEPTH_4ARY];
    let init_epoch_id = now_slot / epoch_interval;

    let mut rd = roots_acc.try_borrow_mut()?;
    rd[RT_OFF_MAGIC..RT_OFF_MAGIC + 8].copy_from_slice(&ROOTS_MAGIC);
    rd[RT_OFF_VERSION] = PROTOCOL_VERSION;
    rd[RT_OFF_BUMP] = r_bump;
    rd[RT_OFF_VK_ID] = VK_ID_DEFAULT;
    rd[RT_OFF_SAME_SLOT_BUMPED] = 0;
    rd[RT_OFF_POOL_ID..RT_OFF_POOL_ID + 4].copy_from_slice(&pool_le);
    rd[RT_OFF_SLOT_CURSOR..RT_OFF_SLOT_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
    rd[RT_OFF_EPOCH_CURSOR..RT_OFF_EPOCH_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
    rd[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    rd[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    rd[RT_OFF_LATEST_SLOT..RT_OFF_LATEST_SLOT + 8].copy_from_slice(&now_slot.to_le_bytes());
    rd[RT_OFF_STABLE_EPOCH_ID..RT_OFF_STABLE_EPOCH_ID + 8]
        .copy_from_slice(&init_epoch_id.to_le_bytes());
    rd[RT_OFF_STABLE_SLOT..RT_OFF_STABLE_SLOT + 8].copy_from_slice(&now_slot.to_le_bytes());
    rd[RT_OFF_EPOCH_INTERVAL..RT_OFF_EPOCH_INTERVAL + 8]
        .copy_from_slice(&epoch_interval.to_le_bytes());
    rd[RT_OFF_LATEST_SHA256_ROOT..RT_OFF_LATEST_SHA256_ROOT + 32]
        .copy_from_slice(&empty_global_sha);

    // Slot ring entry 0: (identity G1, now_slot)
    rd[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 48]
        .copy_from_slice(&BLS12_381_G1_IDENTITY_COMPRESSED);
    rd[RT_OFF_SLOT_RING + 48..RT_OFF_SLOT_RING + 56].copy_from_slice(&now_slot.to_le_bytes());

    // Epoch ring entry 0: (identity G1, empty_global_sha, now_slot, pad[8] = 0)
    rd[RT_OFF_EPOCH_RING..RT_OFF_EPOCH_RING + 48]
        .copy_from_slice(&BLS12_381_G1_IDENTITY_COMPRESSED);
    rd[RT_OFF_EPOCH_RING + 48..RT_OFF_EPOCH_RING + 80].copy_from_slice(&empty_global_sha);
    rd[RT_OFF_EPOCH_RING + 80..RT_OFF_EPOCH_RING + 88].copy_from_slice(&now_slot.to_le_bytes());
    rd[RT_OFF_EPOCH_RING + 88..RT_OFF_EPOCH_RING + EPOCH_ENTRY_LEN].fill(0);

    Ok(())
}

/// Verify `GlobalRootHistory` PDA, magic, version, `pool_id`, and return `(vk_id, epoch_interval, stable_epoch_id)`.
#[inline(never)]
pub fn verify_roots_pda_v2(
    program_id: &Address,
    pool_id: u32,
    roots_acc: &AccountView,
) -> Result<(u8, u64, u64), ProgramError> {
    if !roots_acc.owned_by(program_id) {
        return Err(err(AudrenError::InvalidAccount));
    }
    let rd = roots_acc.try_borrow()?;
    if rd.len() != ROOT_HISTORY_LEN
        || rd[RT_OFF_MAGIC..RT_OFF_MAGIC + 8] != ROOTS_MAGIC
        || rd[RT_OFF_VERSION] != PROTOCOL_VERSION
        || read_u32(&rd, RT_OFF_POOL_ID) != pool_id
    {
        return Err(err(AudrenError::InvalidAccount));
    }
    let pool_le = pool_id.to_le_bytes();
    let rb = [rd[RT_OFF_BUMP]];
    let exp = Address::create_program_address(&[ROOTS_SEED, &pool_le, &rb], program_id)
        .map_err(|_| err(AudrenError::InvalidPda))?;
    if roots_acc.address() != &exp {
        return Err(err(AudrenError::InvalidPda));
    }
    let epoch_interval = read_u64(&rd, RT_OFF_EPOCH_INTERVAL);
    if !(1..=MAX_ROOT_EPOCH_INTERVAL).contains(&epoch_interval) {
        return Err(err(AudrenError::InvalidAccount));
    }
    Ok((
        rd[RT_OFF_VK_ID],
        epoch_interval,
        read_u64(&rd, RT_OFF_STABLE_EPOCH_ID),
    ))
}

/// Verify `GlobalRootHistory` and load the compressed `48 B` `A_global` at `(ring_kind, ring_idx)`,
/// additionally enforcing `vk_id == roots.vk_id`.
#[inline(never)]
pub fn verify_and_load_global_root_v2(
    program_id: &Address,
    pool_id: u32,
    vk_id: u8,
    roots_acc: &AccountView,
    ring_kind: u8,
    ring_idx: u8,
) -> Result<[u8; 48], ProgramError> {
    let (roots_vk_id, _, _) = verify_roots_pda_v2(program_id, pool_id, roots_acc)?;
    if vk_id != roots_vk_id {
        return Err(err(AudrenError::InvalidVkId));
    }
    let rd = roots_acc.try_borrow()?;
    let idx = ring_idx as usize;
    match ring_kind {
        ROOT_RING_SLOT => {
            let cnt = read_u16(&rd, RT_OFF_SLOT_COUNT) as usize;
            if cnt == 0 || cnt > SLOT_RING_LEN || idx >= cnt {
                return Err(err(AudrenError::RootIndexOutOfBounds));
            }
            let off = RT_OFF_SLOT_RING + idx * SLOT_ENTRY_LEN;
            Ok(read_48(&rd, off))
        }
        ROOT_RING_EPOCH => {
            let cnt = read_u16(&rd, RT_OFF_EPOCH_COUNT) as usize;
            if cnt == 0 || cnt > EPOCH_RING_LEN || idx >= cnt {
                return Err(err(AudrenError::RootIndexOutOfBounds));
            }
            let off = RT_OFF_EPOCH_RING + idx * EPOCH_ENTRY_LEN;
            Ok(read_48(&rd, off))
        }
        _ => Err(err(AudrenError::InvalidRootRing)),
    }
}

/// Update `GlobalRootHistory` inline after appending a bundle:
/// 1. If `cur_epoch_id > roots.stable_epoch_id`, push the PRE-INSERT
///    `(prev_a_global, prev_sha256_root, prev_latest_slot)` into `epoch_ring`
///    (matching `TreeState`'s CoW `stable_peaks` snapshot atomically!).
/// 2. Compute `new_a_global = update_a_global_delta(prev_a_global, deltas)` (uncompressed peaks!).
/// 3. Write `res.new_sha256_root` into `latest_sha256_root`.
/// 4. Write `(new_a_global, now_slot)` into `slot_ring` (with same-slot spend protection).
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn update_global_root_history_v2(
    program_id: &Address,
    pool_id: u32,
    expected_vk_id: u8,
    roots_acc: &mut AccountView,
    res: &ForestAppendResult,
    now_slot: u64,
    spent_slot_ring_idx: Option<u8>,
) -> ProgramResult {
    let (roots_vk_id, epoch_interval, prev_stable_epoch_id) =
        verify_roots_pda_v2(program_id, pool_id, roots_acc)?;
    if roots_vk_id != expected_vk_id {
        return Err(err(AudrenError::InvalidVkId));
    }
    if !roots_acc.is_writable() {
        return Err(err(AudrenError::InvalidAccount));
    }

    let (
        prev_a_global,
        prev_sha256_root,
        prev_latest_slot,
        mut slot_cursor,
        mut slot_count,
        mut same_slot_bumped,
        mut epoch_cursor,
        mut epoch_count,
    ) = {
        let rd = roots_acc.try_borrow()?;
        let sc = read_u16(&rd, RT_OFF_SLOT_CURSOR) as usize;
        let s_cnt = read_u16(&rd, RT_OFF_SLOT_COUNT) as usize;
        let ec = read_u16(&rd, RT_OFF_EPOCH_CURSOR) as usize;
        let e_cnt = read_u16(&rd, RT_OFF_EPOCH_COUNT) as usize;
        if s_cnt == 0
            || s_cnt > SLOT_RING_LEN
            || sc >= s_cnt
            || e_cnt == 0
            || e_cnt > EPOCH_RING_LEN
            || ec >= e_cnt
        {
            return Err(err(AudrenError::RootHistoryMismatch));
        }
        let tip_off = RT_OFF_SLOT_RING + sc * SLOT_ENTRY_LEN;
        (
            read_48(&rd, tip_off),
            read_32(&rd, RT_OFF_LATEST_SHA256_ROOT),
            read_u64(&rd, RT_OFF_LATEST_SLOT),
            sc,
            s_cnt,
            rd[RT_OFF_SAME_SLOT_BUMPED],
            ec,
            e_cnt,
        )
    };

    let new_a_global =
        update_a_global_delta(roots_vk_id, &prev_a_global, &res.deltas[..res.delta_len])?;

    let mut rd = roots_acc.try_borrow_mut()?;

    // 1. CoW epoch advance: snapshot PRE-INSERT global state into `epoch_ring`!
    let cur_epoch_id = now_slot / epoch_interval;
    if cur_epoch_id > prev_stable_epoch_id {
        epoch_cursor = (epoch_cursor + 1) % EPOCH_RING_LEN;
        if epoch_count < EPOCH_RING_LEN {
            epoch_count += 1;
        }
        let e_off = RT_OFF_EPOCH_RING + epoch_cursor * EPOCH_ENTRY_LEN;
        rd[e_off..e_off + 48].copy_from_slice(&prev_a_global);
        rd[e_off + 48..e_off + 80].copy_from_slice(&prev_sha256_root);
        rd[e_off + 80..e_off + 88].copy_from_slice(&prev_latest_slot.to_le_bytes());
        rd[e_off + 88..e_off + EPOCH_ENTRY_LEN].fill(0);

        rd[RT_OFF_EPOCH_CURSOR..RT_OFF_EPOCH_CURSOR + 2]
            .copy_from_slice(&(epoch_cursor as u16).to_le_bytes());
        rd[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2]
            .copy_from_slice(&(epoch_count as u16).to_le_bytes());
        rd[RT_OFF_STABLE_EPOCH_ID..RT_OFF_STABLE_EPOCH_ID + 8]
            .copy_from_slice(&cur_epoch_id.to_le_bytes());
        rd[RT_OFF_STABLE_SLOT..RT_OFF_STABLE_SLOT + 8]
            .copy_from_slice(&prev_latest_slot.to_le_bytes());
    }

    // 2. Write updated 14-level 4-ary `latest_sha256_root`
    rd[RT_OFF_LATEST_SHA256_ROOT..RT_OFF_LATEST_SHA256_ROOT + 32]
        .copy_from_slice(&res.new_sha256_root);

    // 3. Advance `slot_ring` cursor on new slot OR same-slot spend protection
    if now_slot > prev_latest_slot {
        slot_cursor = (slot_cursor + 1) % SLOT_RING_LEN;
        if slot_count < SLOT_RING_LEN {
            slot_count += 1;
        }
        same_slot_bumped = 0;
    } else if now_slot == prev_latest_slot
        && spent_slot_ring_idx == Some(slot_cursor as u8)
        && same_slot_bumped == 0
    {
        slot_cursor = (slot_cursor + 1) % SLOT_RING_LEN;
        if slot_count < SLOT_RING_LEN {
            slot_count += 1;
        }
        same_slot_bumped = 1;
    }

    let s_off = RT_OFF_SLOT_RING + slot_cursor * SLOT_ENTRY_LEN;
    rd[s_off..s_off + 48].copy_from_slice(&new_a_global);
    rd[s_off + 48..s_off + 56].copy_from_slice(&now_slot.to_le_bytes());

    rd[RT_OFF_SLOT_CURSOR..RT_OFF_SLOT_CURSOR + 2]
        .copy_from_slice(&(slot_cursor as u16).to_le_bytes());
    rd[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2]
        .copy_from_slice(&(slot_count as u16).to_le_bytes());
    rd[RT_OFF_SAME_SLOT_BUMPED] = same_slot_bumped;
    rd[RT_OFF_LATEST_SLOT..RT_OFF_LATEST_SLOT + 8].copy_from_slice(&now_slot.to_le_bytes());

    Ok(())
}

/// Atomically rotate `GlobalRootHistory` to compiled verifying key `new_vk_id` in place by
/// recomputing `A_global_live` and `A_global_stable` from the raw `52` uncompressed peaks stored
/// in `TreeState` (`live_peaks` & `stable_peaks`). Preserves `latest_sha256_root`,
/// `stable_sha256_root`, `stable_epoch_id`, and `stable_slot`; every existing shielded note
/// remains spendable in-place under `new_vk_id` with zero user migration.
#[inline(never)]
pub fn rotate_root_history_vk_v2(
    program_id: &Address,
    pool_id: u32,
    new_vk_id: u8,
    tree_acc: &AccountView,
    roots_acc: &mut AccountView,
    now_slot: u64,
) -> ProgramResult {
    let _ = verify_roots_pda_v2(program_id, pool_id, roots_acc)?;
    if !roots_acc.is_writable() {
        return Err(err(AudrenError::InvalidAccount));
    }
    if !tree_acc.owned_by(program_id) {
        return Err(err(AudrenError::InvalidAccount));
    }
    let (new_a_live, new_a_stable) = {
        let td = tree_acc.try_borrow()?;
        if td.len() != TREE_STATE_LEN
            || td[TR_OFF_MAGIC..TR_OFF_MAGIC + 8] != TREE_MAGIC
            || td[TR_OFF_VERSION] != PROTOCOL_VERSION
            || read_u32(&td, TR_OFF_POOL_ID) != pool_id
        {
            return Err(err(AudrenError::InvalidTree));
        }
        let pool_le = pool_id.to_le_bytes();
        let tb = [td[TR_OFF_BUMP]];
        let exp_tree = Address::create_program_address(&[TREE_SEED, &pool_le, &tb], program_id)
            .map_err(|_| err(AudrenError::InvalidPda))?;
        if tree_acc.address() != &exp_tree {
            return Err(err(AudrenError::InvalidPda));
        }
        let live_peaks = &td[TR_OFF_LIVE_PEAKS..TR_OFF_LIVE_PEAKS + TOTAL_PEAKS * 32];
        let stable_peaks = &td[TR_OFF_STABLE_PEAKS..TR_OFF_STABLE_PEAKS + TOTAL_PEAKS * 32];
        compute_a_global_pair_from_peaks(new_vk_id, live_peaks, stable_peaks)?
    };

    let mut rd = roots_acc.try_borrow_mut()?;
    let ec = read_u16(&rd, RT_OFF_EPOCH_CURSOR) as usize;
    let e_cnt = read_u16(&rd, RT_OFF_EPOCH_COUNT) as usize;
    if e_cnt == 0 || e_cnt > EPOCH_RING_LEN || ec >= e_cnt {
        return Err(err(AudrenError::RootHistoryMismatch));
    }
    let prev_e_off = RT_OFF_EPOCH_RING + ec * EPOCH_ENTRY_LEN;
    let prev_stable_sha = read_32(&rd, prev_e_off + 48);
    let prev_stable_slot = read_u64(&rd, prev_e_off + 80);
    let prev_latest_slot = read_u64(&rd, RT_OFF_LATEST_SLOT);
    let eff_slot = now_slot.max(prev_latest_slot);

    rd[RT_OFF_VK_ID] = new_vk_id;
    rd[RT_OFF_SAME_SLOT_BUMPED] = 0;
    rd[RT_OFF_SLOT_CURSOR..RT_OFF_SLOT_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
    rd[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    rd[RT_OFF_EPOCH_CURSOR..RT_OFF_EPOCH_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
    rd[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    rd[RT_OFF_LATEST_SLOT..RT_OFF_LATEST_SLOT + 8].copy_from_slice(&eff_slot.to_le_bytes());

    rd[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 48].copy_from_slice(&new_a_live);
    rd[RT_OFF_SLOT_RING + 48..RT_OFF_SLOT_RING + 56].copy_from_slice(&eff_slot.to_le_bytes());

    rd[RT_OFF_EPOCH_RING..RT_OFF_EPOCH_RING + 48].copy_from_slice(&new_a_stable);
    rd[RT_OFF_EPOCH_RING + 48..RT_OFF_EPOCH_RING + 80].copy_from_slice(&prev_stable_sha);
    rd[RT_OFF_EPOCH_RING + 80..RT_OFF_EPOCH_RING + 88]
        .copy_from_slice(&prev_stable_slot.to_le_bytes());
    rd[RT_OFF_EPOCH_RING + 88..RT_OFF_EPOCH_RING + EPOCH_ENTRY_LEN].fill(0);

    Ok(())
}
