//! Unified Regular Redundant Binary Forest (`H = 26`, `52` peaks, `100,663,295` bundle capacity)
//! Merkle inclusion path, deterministic simulator, and witness extractor.

use ark_bls12_381::Fr;
use audren_core::{DOMAIN_NODE, FOREST_HEIGHT, MAX_BUNDLES, TOTAL_PEAKS};

use crate::poseidon::{domain_fr, poseidon2_hash3};

/// Number of binary Merkle path steps needed to reach any peak at height `h ∈ 0..=25`.
pub const FOREST_PATH_STEPS: usize = FOREST_HEIGHT - 1; // 25

/// Binary Merkle inclusion proof from a bundle hash `B` to one of the `52` global peaks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForestMerklePath {
    /// Peak height (`0..26`), equal to the number of `true` prefix bits in `active_levels`.
    pub peak_height: u8,
    /// Peak slot at `peak_height` (`0 | 1`).
    pub peak_slot: u8,
    /// Binary siblings from height `0..25` (entries at `h >= peak_height` are `0`).
    pub siblings: [Fr; FOREST_PATH_STEPS],
    /// Direction bits (`false` = current node is left child, `true` = right child).
    pub dirs: [bool; FOREST_PATH_STEPS],
}

impl Default for ForestMerklePath {
    fn default() -> Self {
        Self {
            peak_height: 0,
            peak_slot: 0,
            siblings: [Fr::from(0u64); FOREST_PATH_STEPS],
            dirs: [false; FOREST_PATH_STEPS],
        }
    }
}

impl ForestMerklePath {
    /// Global peak index in `0..52`: `peak_height * 2 + peak_slot`.
    #[inline]
    pub fn peak_index(&self) -> usize {
        (self.peak_height as usize) * 2 + (self.peak_slot as usize)
    }

    /// Compute the peak root obtained by hashing `bundle_leaf` up `peak_height` active levels.
    /// Panics if `peak_height >= FOREST_HEIGHT` (call `try_compute_peak` for untrusted paths).
    pub fn compute_peak(&self, bundle_leaf: Fr) -> Fr {
        self.try_compute_peak(bundle_leaf)
            .expect("ForestMerklePath peak_height >= FOREST_HEIGHT")
    }

    /// Fallible peak computation rejecting out-of-range `peak_height` or `peak_slot`.
    pub fn try_compute_peak(&self, bundle_leaf: Fr) -> Option<Fr> {
        let ph = self.peak_height as usize;
        if ph >= FOREST_HEIGHT || self.peak_slot > 1 {
            return None;
        }
        let d_node = domain_fr(&DOMAIN_NODE);
        let mut cur = bundle_leaf;
        for h in 0..ph {
            let (l, r) = if self.dirs[h] {
                (self.siblings[h], cur)
            } else {
                (cur, self.siblings[h])
            };
            cur = poseidon2_hash3(l, r, d_node);
        }
        Some(cur)
    }
}

/// Exact deterministic description of a single peak slot's modified value on an insert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeakUpdate {
    pub slot_idx: usize,
    pub old_val: Fr,
    pub new_val: Fr,
}

/// Deterministic unified Regular Redundant Binary Forest (`H = 26`, `52` peaks).
/// Mirrors the on-chain sBPFv3 forest transition rule bit-for-bit (`O(1)` worst-case:
/// at most `1` `Poseidon2(t=3)` merge hash and `1..=4` modified peak slots).
#[derive(Clone, Debug)]
pub struct RedundantForest {
    pub digits: [u8; FOREST_HEIGHT],
    pub peaks: [Fr; TOTAL_PEAKS],
    pub bundles: Vec<Fr>,
    pub subroots: Vec<Fr>,
}

impl Default for RedundantForest {
    fn default() -> Self {
        Self::new()
    }
}

impl RedundantForest {
    pub fn new() -> Self {
        Self {
            digits: [0u8; FOREST_HEIGHT],
            peaks: [Fr::from(0u64); TOTAL_PEAKS],
            bundles: Vec::new(),
            subroots: Vec::new(),
        }
    }

    /// Append one bundle hash `bundle_leaf`, returning `(bundle_index, peak_updates[1..=4])`.
    pub fn append(&mut self, bundle_leaf: Fr) -> Result<(u64, Vec<PeakUpdate>), &'static str> {
        if (self.bundles.len() as u64) >= MAX_BUNDLES {
            return Err("pool full");
        }
        let d_node = domain_fr(&DOMAIN_NODE);
        let zero = Fr::from(0u64);
        let mut updates: Vec<PeakUpdate> = Vec::with_capacity(4);

        let merge_h = self.digits.iter().position(|&d| d == 2);
        if let Some(h) = merge_h {
            if h + 1 >= FOREST_HEIGHT {
                return Err("pool full");
            }
            let left = self.peaks[2 * h];
            let right = self.peaks[2 * h + 1];
            let merged = poseidon2_hash3(left, right, d_node);

            if h == 0 {
                let d1 = self.digits[1] as usize;
                if d1 >= 2 {
                    return Err("corrupt forest digit invariant at h=1");
                }
                updates.push(PeakUpdate {
                    slot_idx: 0,
                    old_val: left,
                    new_val: bundle_leaf,
                });
                updates.push(PeakUpdate {
                    slot_idx: 1,
                    old_val: right,
                    new_val: zero,
                });
                updates.push(PeakUpdate {
                    slot_idx: 2 + d1,
                    old_val: self.peaks[2 + d1],
                    new_val: merged,
                });
                self.peaks[0] = bundle_leaf;
                self.peaks[1] = zero;
                self.peaks[2 + d1] = merged;
                self.digits[0] = 1;
                self.digits[1] += 1;
            } else {
                let d_next = self.digits[h + 1] as usize;
                let d0 = self.digits[0] as usize;
                if d_next >= 2 || d0 >= 2 {
                    return Err("corrupt forest digit invariant");
                }
                updates.push(PeakUpdate {
                    slot_idx: 2 * h,
                    old_val: left,
                    new_val: zero,
                });
                updates.push(PeakUpdate {
                    slot_idx: 2 * h + 1,
                    old_val: right,
                    new_val: zero,
                });
                updates.push(PeakUpdate {
                    slot_idx: 2 * (h + 1) + d_next,
                    old_val: self.peaks[2 * (h + 1) + d_next],
                    new_val: merged,
                });
                updates.push(PeakUpdate {
                    slot_idx: d0,
                    old_val: self.peaks[d0],
                    new_val: bundle_leaf,
                });
                self.peaks[2 * h] = zero;
                self.peaks[2 * h + 1] = zero;
                self.peaks[2 * (h + 1) + d_next] = merged;
                self.peaks[d0] = bundle_leaf;
                self.digits[h] = 0;
                self.digits[h + 1] += 1;
                self.digits[0] += 1;
            }

            if h == 7 {
                self.subroots.push(merged);
            }
        } else {
            let d0 = self.digits[0] as usize;
            if d0 >= 2 {
                return Err("corrupt forest digit invariant at h=0");
            }
            updates.push(PeakUpdate {
                slot_idx: d0,
                old_val: self.peaks[d0],
                new_val: bundle_leaf,
            });
            self.peaks[d0] = bundle_leaf;
            self.digits[0] += 1;
        }

        let idx = self.bundles.len() as u64;
        self.bundles.push(bundle_leaf);
        Ok((idx, updates))
    }

    /// Reconstruct the exact `ForestMerklePath` for `bundle_index` at `snapshot_digits`.
    pub fn witness_at_snapshot(
        bundles: &[Fr],
        snapshot_digits: &[u8; FOREST_HEIGHT],
        bundle_index: usize,
    ) -> Option<ForestMerklePath> {
        if snapshot_digits.iter().any(|&d| d > 2) {
            return None;
        }
        let total: usize = snapshot_digits
            .iter()
            .enumerate()
            .map(|(h, &d)| (d as usize) << h)
            .sum();
        if bundle_index >= total || total > bundles.len() {
            return None;
        }
        let mut cursor = 0usize;
        let mut found = None;
        for h in (0..FOREST_HEIGHT).rev() {
            let size = 1usize << h;
            for slot in 0..(snapshot_digits[h] as usize) {
                let end = cursor + size;
                if bundle_index >= cursor && bundle_index < end {
                    if slot > 1 {
                        return None;
                    }
                    found = Some((h, slot, cursor, size));
                    break;
                }
                cursor = end;
            }
            if found.is_some() {
                break;
            }
        }
        let (peak_h, peak_slot, start, size) = found?;
        let d_node = domain_fr(&DOMAIN_NODE);

        let mut layer: Vec<Fr> = bundles[start..start + size].to_vec();
        let mut pos = bundle_index - start;
        let mut siblings = [Fr::from(0u64); FOREST_PATH_STEPS];
        let mut dirs = [false; FOREST_PATH_STEPS];
        for h in 0..peak_h {
            let is_right = (pos & 1) == 1;
            dirs[h] = is_right;
            siblings[h] = layer[pos ^ 1];
            let mut next = Vec::with_capacity(layer.len() / 2);
            for pair in layer.chunks_exact(2) {
                next.push(poseidon2_hash3(pair[0], pair[1], d_node));
            }
            layer = next;
            pos >>= 1;
        }
        Some(ForestMerklePath {
            peak_height: peak_h as u8,
            peak_slot: peak_slot as u8,
            siblings,
            dirs,
        })
    }

    pub fn witness(&self, bundle_index: usize) -> Option<ForestMerklePath> {
        Self::witness_at_snapshot(&self.bundles, &self.digits, bundle_index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redundant_forest_witnesses_and_subroots_exact_over_600_inserts() {
        let mut forest = RedundantForest::new();
        for i in 0..600u64 {
            let leaf = Fr::from(10_000 + i);
            let (idx, updates) = forest.append(leaf).unwrap();
            assert_eq!(idx, i);
            assert!((1..=4).contains(&updates.len()));
            for &check_idx in &[0usize, (i as usize) / 2, i as usize] {
                let path = forest.witness(check_idx).unwrap();
                let root = path.compute_peak(forest.bundles[check_idx]);
                assert_eq!(root, forest.peaks[path.peak_index()]);
                assert!(path.peak_index() < TOTAL_PEAKS);
            }
        }
        assert!(!forest.subroots.is_empty());
        let d_node = domain_fr(&DOMAIN_NODE);
        let mut layer = forest.bundles[0..256].to_vec();
        while layer.len() > 1 {
            layer = layer
                .chunks_exact(2)
                .map(|p| poseidon2_hash3(p[0], p[1], d_node))
                .collect();
        }
        assert_eq!(forest.subroots[0], layer[0]);
    }
}
