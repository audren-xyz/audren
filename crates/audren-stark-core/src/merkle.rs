//! Zero-heap `#![no_std]` Deduplicated Merkle Multiproof Verifier (Aspis W22 optimization!).
//!
//! Verifies up to `MAX_Q = 64` queried leaves in one bottom-up sweep up to a `CAP_BITS = 4`
//! cap (16 nodes). Whenever two active nodes share a parent, they are hashed together directly
//! without reading a sibling from the proof — cutting both proof bytes AND `sol_sha256`/`sol_blake3`
//! calls by ~25-35%!

#![allow(clippy::needless_range_loop)]

pub const CAP_BITS: usize = 4;
pub const MAX_Q: usize = 64;

pub trait Hash256: Copy {
    fn hash_slices(&self, slices: &[&[u8]]) -> [u8; 32];
}

#[inline(always)]
pub const fn cap_bits(tree_depth: usize) -> usize {
    if tree_depth > CAP_BITS { CAP_BITS } else { tree_depth }
}

#[inline(always)]
pub const fn path_depth(tree_depth: usize) -> usize {
    tree_depth - cap_bits(tree_depth)
}

#[inline(always)]
pub const fn cap_bytes(tree_depth: usize) -> usize {
    (1usize << cap_bits(tree_depth)) * 32
}

/// Sort and deduplicate `(idx, hash)` pairs in-place (insertion sort — tiny & fast for n <= 64!).
/// If two entries have the same `idx`, their hashes MUST be equal (returns `false` on conflict).
#[inline(never)]
fn sort_and_dedup(idxs: &mut [u32], hashes: &mut [[u8; 32]], len: usize) -> Option<usize> {
    if len == 0 { return Some(0); }
    for i in 1..len {
        let key_idx = idxs[i];
        let key_h = hashes[i];
        let mut j = i;
        while j > 0 && idxs[j - 1] > key_idx {
            idxs[j] = idxs[j - 1];
            hashes[j] = hashes[j - 1];
            j -= 1;
        }
        idxs[j] = key_idx;
        hashes[j] = key_h;
    }
    let mut out = 1usize;
    for i in 1..len {
        if idxs[i] == idxs[out - 1] {
            if hashes[i] != hashes[out - 1] {
                return None;
            }
        } else {
            idxs[out] = idxs[i];
            hashes[out] = hashes[i];
            out += 1;
        }
    }
    Some(out)
}

/// Verify a deduplicated Merkle multiproof up to `cap_bytes`.
/// Returns `Ok(bytes_consumed_from_siblings)` on success.
/// Stack footprint: `64*4 + 64*32 = 2,304 B` (well under sBPFv3's 4,096 B frame!).
#[inline(never)]
pub fn verify_multiproof_to_cap<H: Hash256>(
    hasher: H,
    tree_depth: usize,
    raw_idxs: &[u32],
    raw_leaf_hashes: &[[u8; 32]],
    siblings_stream: &[u8],
    cap: &[u8],
) -> Option<usize> {
    let n = raw_idxs.len();
    if n == 0 || n > MAX_Q || raw_leaf_hashes.len() != n || cap.len() != cap_bytes(tree_depth) {
        return None;
    }
    let max_idx = 1u32.checked_shl(tree_depth as u32)?;
    let mut idxs = [0u32; MAX_Q];
    let mut hashes = [[0u8; 32]; MAX_Q];
    for i in 0..n {
        if raw_idxs[i] >= max_idx {
            return None;
        }
        idxs[i] = raw_idxs[i];
        hashes[i] = raw_leaf_hashes[i];
    }
    let mut count = sort_and_dedup(&mut idxs, &mut hashes, n)?;
    let pd = path_depth(tree_depth);
    let mut sib_off = 0usize;

    for _lvl in 0..pd {
        let mut next_count = 0usize;
        let mut i = 0usize;
        while i < count {
            let cur_idx = idxs[i];
            if (cur_idx & 1) == 0 && i + 1 < count && idxs[i + 1] == (cur_idx | 1) {
                // Both left and right siblings are present! Zero proof bytes consumed!
                let parent = hasher.hash_slices(&[b"N", &hashes[i], &hashes[i + 1]]);
                idxs[next_count] = cur_idx >> 1;
                hashes[next_count] = parent;
                next_count += 1;
                i += 2;
            } else {
                if sib_off + 32 > siblings_stream.len() {
                    return None;
                }
                let sib = &siblings_stream[sib_off..sib_off + 32];
                sib_off += 32;
                let parent = if (cur_idx & 1) == 0 {
                    hasher.hash_slices(&[b"N", &hashes[i], sib])
                } else {
                    hasher.hash_slices(&[b"N", sib, &hashes[i]])
                };
                idxs[next_count] = cur_idx >> 1;
                hashes[next_count] = parent;
                next_count += 1;
                i += 1;
            }
        }
        count = next_count;
    }

    // Verify every surviving root against the committed cap
    for i in 0..count {
        let off = (idxs[i] as usize) * 32;
        if off + 32 > cap.len() || hashes[i] != cap[off..off + 32] {
            return None;
        }
    }
    Some(sib_off)
}
