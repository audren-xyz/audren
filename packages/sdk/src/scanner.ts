/**
 * Indexer-free ordinary Solana RPC (`getMultipleAccounts`) 2-pass sync & historical witness
 * reconstruction with privacy-preserving defaults (`privacyMode: 'strict'`):
 *
 *   1. `SubtreeRootPage` fast sync (`126 KB` / 1M notes vs `32.3 MB` of sealed `SubtreePage`s).
 *   2. Default `'strict'` mode fetches full `10,240 B` `MemoPage`s in uniform 100-account batches
 *      (never revealing view-tag hits via `dataSlice` -> single-page re-fetch), fetches
 *      `SubtreePage`s covering newly synced leaves uniformly on incremental syncs (`<= 25` pages /
 *      `<= 25` subtrees), and uses deterministic wallet-keyed decoy selection
 *      (`SHA256(decoyKey || "audren/v1/decoy" || epochBucket)` where `decoyKey = HKDF(nk)`) with a fixed uniform batch count
 *      independent of hit count on large catch-ups (`> 25` pages) so repeated syncs cannot be
 *      intersected.
 *   3. Opt-in `'fast'` mode (for bandwidth-constrained cold recovery over self-hosted/trusted RPCs)
 *      uses `MemoPage` SoA `dataSlice` (`[0..3,328]`) on large catch-ups (`> 25` pages), while
 *      still fetching full `MemoPage`s directly on small incremental syncs (`<= 25` pages).
 *   4. Optional `birthdaySlot` binary search on `64 B` page headers (`closedSlot < birthdaySlot`).
 *   5. `reconstructWitness()` / `reconstructWitnessesForNotes()` decoy-pads `SubtreePage` fetches
 *      across active lanes up to `min(16, totalSubtrees)` and canonically sorts by 32-byte PDA
 *      address so spending never issues a pinpoint single-page fetch.
 *
 * Pass 1 ingests tree subroots, memos, and frontier leaves across ALL active lanes first so every
 * owned note is present in `store.notes`. Pass 2 ALWAYS executes unconditionally on every sync
 * (even after a transient Pass 1D `SubtreePage` miss — preventing a Pass 1D -> Pass 2 drop oracle),
 * streaming ALL new `NullifierPage`s up to `laneHdr.nfCount` in uniform 100-account batches
 * (zero early-exit when 0 unspent notes exist or after the last unspent note is spent), matching
 * against an `O(owned_unspent_notes)` map and discarding stranger prefixes immediately.
 */

import { sha256 } from '@noble/hashes/sha2.js';
import {
  AUDREN_PROGRAM_ID,
  EPOCH_RING_LEN,
  LANE_DEPTH_4ARY,
  MAX_ROOT_EPOCH_INTERVAL,
  MEMO_CT_LEN,
  MEMO_NOTES_PER_PAGE,
  MEMO_PAGE_HEADER_LEN,
  MEMO_PAGE_LEN,
  MEMO_PAGE_SCAN_SLICE_LEN,
  MM_OFF_CIPHERTEXTS,
  NF_PAGE_HEADER_LEN,
  NF_PER_PAGE,
  NUM_LANES,
  OPEN_PAGE_KIND_MEMO,
  OPEN_PAGE_KIND_NULLIFIER,
  OPEN_PAGE_KIND_SUBROOT,
  OPEN_PAGE_KIND_SUBTREE,
  OPEN_PAGE_MEMO_LOOKAHEAD_SLOT,
  OPEN_PAGE_NF_LOOKAHEAD_SLOT,
  OPEN_PAGE_SUBROOT_LOOKAHEAD_SLOT,
  OPEN_PAGE_SUBTREE_LOOKAHEAD_SLOT,
  ROOT_RING_EPOCH,
  ROOT_RING_SLOT,
  SLOT_RING_LEN,
  SUBROOTS_PER_PAGE,
  SUBTREE_LEAVES,
  SUBTREE_LEVELS_4ARY,
  ZERO_HASHES_4ARY,
} from './constants.js';
import {
  canonicalizePublicEpk,
  checkMemoViewTagWithKey,
  computeMemoScanDedupTagWithKey,
  deriveDecoyKey,
  deriveSelfMemoKey,
  tryDecryptAndVerifyMemoEntryWithKey,
  type DecryptedMemo,
} from './crypto.js';
import { buildOpenPageInstruction, type AudrenInstruction } from './instructions.js';
import type { FullViewingKey } from './keys.js';
import {
  MAX_LEAVES_PER_LANE,
  decodeGlobalRootHistory,
  decodeLaneHeader,
  decodeMemoPage,
  decodeMemoPageHeader,
  decodeMemoPageScanSlice,
  decodeNullifierPageHeader,
  decodePoolGuardian,
  decodePoolState,
  decodeSubtreePage,
  decodeSubtreeRootPage,
  decodeVaultGuard,
  selectRootSnapshotForNotes,
  type DecodedGlobalRootHistory,
  type DecodedLaneHeader,
  type DecodedMemoPage,
  type DecodedPoolGuardian,
  type DecodedPoolState,
  type DecodedVaultGuard,
  type RootSnapshotChoice,
} from './layout.js';
import {
  base58Decode,
  base58Encode,
  deriveGuardianPdaSync,
  deriveLanePdaSync,
  deriveMemoPdaSync,
  deriveNfPagePdaSync,
  derivePoolPdaSync,
  deriveRootsPdaSync,
  deriveSubrootPdaSync,
  deriveSubtreePdaSync,
  deriveVaultGuardPdaSync,
  toPubkeyBytes,
} from './pda.js';
import {
  computeSubtree256Root,
  computeSuperRoot4Ary,
  frFromBeBytesStrict,
  frToBeBytes,
  poseidon4,
} from './poseidon.js';
import {
  buildHistoricalWitness4Ary,
  computeMerkleRoot4Ary,
  extractIntraSubtreeSiblings,
  type CompactWalletStore,
  type MerklePath4Ary,
} from './store.js';

const RPC_BATCH_CHUNK = 100;
const utf8Encoder = new TextEncoder();
const DECOY_DOMAIN_BYTES = utf8Encoder.encode('audren/v1/decoy');
const DECOY_LARGE_DOMAIN_BYTES = utf8Encoder.encode('audren/v1/hrw_large_dyadic');
const LARGE_HRW_HEIGHT = 62;
const LN2_Q32 = 2_977_044_472n; // round(ln(2) * 2^32)
const DECOY_SCOPE_SYNC_BYTES = utf8Encoder.encode('sync');
const DECOY_SCOPE_WITNESS_PREFIX = utf8Encoder.encode('witness');

/** Maximum new `MemoPage`s fetched as an incremental sync (`<= ~256 KB`). */
export const INCREMENTAL_FULL_MEMO_PAGE_THRESHOLD = 25;
/** Maximum newly synced `SubtreePage`s fetched uniformly on incremental sync in `'strict'` mode. */
export const INCREMENTAL_UNIFORM_SUBTREE_THRESHOLD = 25;
/** Minimum sealed `SubtreePage` anonymity set size when decoy-padding in `'strict'` mode. */
export const STRICT_DECOY_SEALED_SUBTREE_TARGET = 16;
/** Maximum publicly-duplicated `canonEpk` sealed `SubtreePage`s resolved per sync call in `'strict'` mode. */
export const MAX_PUBLIC_DUP_SUBTREES = 64;
/** Maximum pages fetched per pass in a single `syncCompactStoreWithRpc` call (prevents untrusted-RPC OOM/hang). */
export const MAX_SYNC_PAGES_PER_CALL = 4_096;
/** Maximum total `SubtreeRootPage`s fetched in a single `reconstructWitness` call (`4,096 * 300 = 1.22M` subtrees). */
export const MAX_WITNESS_SR_PAGES = 4_096;
/** Maximum total sealed subtrees scanned by `selectHrwSealedDecoys` (`262,144 * 256 = 67M` notes). */
export const MAX_HRW_SEALED_SUBTREES = 262_144;

function computeLaneRootFromSubrootsAndFrontier(
  finalizedSubroots: readonly bigint[],
  frontierLeaves?: readonly bigint[],
  frontierRem = 0,
): bigint {
  let levelNodes: bigint[] = [...finalizedSubroots];
  if (frontierRem > 0) {
    if (!frontierLeaves || frontierLeaves.length < frontierRem) {
      throw new Error('Missing frontier SubtreePage leaves');
    }
    levelNodes.push(computeSubtree256Root(frontierLeaves, frontierRem));
  }
  if (levelNodes.length === 0) {
    return ZERO_HASHES_4ARY[LANE_DEPTH_4ARY]!;
  }
  for (let h = SUBTREE_LEVELS_4ARY; h < LANE_DEPTH_4ARY; h++) {
    const zeroAtH = ZERO_HASHES_4ARY[h]!;
    const nextLen = Math.ceil(levelNodes.length / 4);
    const nextLevel = new Array<bigint>(nextLen);
    for (let g = 0; g < nextLen; g++) {
      const base = g * 4;
      nextLevel[g] = poseidon4(
        base < levelNodes.length ? levelNodes[base]! : zeroAtH,
        base + 1 < levelNodes.length ? levelNodes[base + 1]! : zeroAtH,
        base + 2 < levelNodes.length ? levelNodes[base + 2]! : zeroAtH,
        base + 3 < levelNodes.length ? levelNodes[base + 3]! : zeroAtH,
      );
    }
    levelNodes = nextLevel;
  }
  return levelNodes[0]!;
}

export type SyncPrivacyMode = 'strict' | 'fast';

function compareBytes32(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < 32; i++) {
    const diff = a[i]! - b[i]!;
    if (diff !== 0) return diff;
  }
  return 0;
}

/**
 * Derive deterministic watermark-bound HRW decoy scope for Pass 1D catch-up syncs matching
 * `crates/client/src/scanner.rs::make_sync_decoy_scope` bit-for-bit:
 * `"sync" || laneCount(1) || sorted(laneId(1) || startLeaf_le8(8))...`.
 */
function makeSyncDecoyScope(startLeavesByLane: ReadonlyArray<{ laneId: number; startLeaf: bigint }>): Uint8Array {
  const byLane = new Map<number, bigint>();
  for (const { laneId, startLeaf } of startLeavesByLane) {
    byLane.set(laneId, startLeaf);
  }
  const sorted = [...byLane.entries()].sort((a, b) => a[0] - b[0]);
  const out = new Uint8Array(DECOY_SCOPE_SYNC_BYTES.byteLength + 1 + sorted.length * 9);
  out.set(DECOY_SCOPE_SYNC_BYTES, 0);
  let off = DECOY_SCOPE_SYNC_BYTES.byteLength;
  out[off++] = sorted.length & 0xff;
  const dv = new DataView(out.buffer);
  for (const [laneId, startLeaf] of sorted) {
    out[off++] = laneId & 0xff;
    dv.setBigUint64(off, startLeaf, true);
    off += 8;
  }
  return out;
}

/**
 * Derive order-independent HRW decoy scope across all input notes' `(laneId, pageSeq)` targets
 * matching `crates/client/src/scanner.rs::make_witness_decoy_scope_for_notes` bit-for-bit.
 */
function makeWitnessDecoyScopeForNotes(
  notes: ReadonlyArray<{ laneId: number; leafIndex: bigint }>,
  subSize: bigint,
): Uint8Array {
  const pageMap = new Map<string, { laneId: number; pageSeq: bigint }>();
  for (const n of notes) {
    const pageSeq = n.leafIndex / subSize;
    const key = `${n.laneId}:${pageSeq.toString()}`;
    if (!pageMap.has(key)) {
      pageMap.set(key, { laneId: n.laneId, pageSeq });
    }
  }
  const pages = [...pageMap.values()].sort((a, b) => {
    if (a.laneId !== b.laneId) return a.laneId - b.laneId;
    return a.pageSeq < b.pageSeq ? -1 : a.pageSeq > b.pageSeq ? 1 : 0;
  });
  if (pages.length === 1) {
    const single = pages[0]!;
    const out = new Uint8Array(DECOY_SCOPE_WITNESS_PREFIX.byteLength + 1 + 8);
    out.set(DECOY_SCOPE_WITNESS_PREFIX, 0);
    out[DECOY_SCOPE_WITNESS_PREFIX.byteLength] = single.laneId & 0xff;
    new DataView(out.buffer).setBigUint64(
      DECOY_SCOPE_WITNESS_PREFIX.byteLength + 1,
      single.pageSeq,
      true,
    );
    return out;
  }
  const count = Math.min(pages.length, 0xffff);
  const out = new Uint8Array(DECOY_SCOPE_WITNESS_PREFIX.byteLength + 2 + pages.length * 9);
  out.set(DECOY_SCOPE_WITNESS_PREFIX, 0);
  let off = DECOY_SCOPE_WITNESS_PREFIX.byteLength;
  const dv = new DataView(out.buffer);
  dv.setUint16(off, count, true);
  off += 2;
  for (const p of pages) {
    out[off++] = p.laneId & 0xff;
    dv.setBigUint64(off, p.pageSeq, true);
    off += 8;
  }
  return out;
}

function assertU64OrSafeInt(v: bigint | number, label: string): bigint {
  if (typeof v === 'bigint') {
    if (v < 0n || v > U64_MAX) {
      throw new RangeError(`${label} must be a u64 bigint in 0..=2^64-1, got ${String(v)}`);
    }
    return v;
  }
  if (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0) {
    return BigInt(v);
  }
  throw new RangeError(
    `${label} must be a non-negative safe integer or u64 bigint, got ${String(v)}`,
  );
}

const DEC_UINT_RE = /^\d+$/;

/**
 * Deterministic Rendezvous (Highest Random Weight) sealed `SubtreePage` decoy selection matching
 * `crates/client/src/scanner.rs::try_select_hrw_sealed_decoys_in_ranges` bit-for-bit:
 *
 *   `score = SHA256(decoyKey[32] || "audren/v1/decoy" || scope || epochBucket_le8 || laneId || pageSeq_le8)`
 *
 * Supports optional `startSeq` per lane (default `0n`) so Pass 1D catch-up syncs restrict decoys
 * strictly to the RPC-visible scanned window `[startSeq .. sealedCount)`.
 */
export function selectHrwSealedDecoys(params: {
  decoyKey: Uint8Array;
  scope: Uint8Array;
  epochBucket: bigint;
  sealedByLane: ReadonlyArray<{ laneId: number; startSeq?: bigint; sealedCount: bigint }>;
  alreadySelected: ReadonlySet<string>;
  targetSealed: number;
}): Array<{ laneId: number; pageSeq: bigint }> {
  if (!params || typeof params !== 'object') {
    throw new RangeError('selectHrwSealedDecoys params must be an object');
  }
  const { decoyKey, scope, epochBucket, sealedByLane, alreadySelected, targetSealed } = params;
  if (!(decoyKey instanceof Uint8Array) || decoyKey.byteLength !== 32) {
    throw new RangeError(
      `decoyKey must be a 32-byte Uint8Array, got ${decoyKey instanceof Uint8Array ? decoyKey.byteLength : String(decoyKey)}`,
    );
  }
  if (!(scope instanceof Uint8Array)) {
    throw new RangeError(`scope must be a Uint8Array, got ${String(scope)}`);
  }
  if (typeof epochBucket !== 'bigint' || epochBucket < 0n || epochBucket > U64_MAX) {
    throw new RangeError(`epochBucket must be a u64 bigint, got ${String(epochBucket)}`);
  }
  if (!Array.isArray(sealedByLane)) {
    throw new RangeError('sealedByLane must be an array');
  }
  if (!Number.isInteger(targetSealed) || targetSealed < 0) {
    throw new RangeError(`targetSealed must be a non-negative integer, got ${String(targetSealed)}`);
  }
  let totalSealed = 0n;
  let alreadySealedCount = 0;
  const seenLanes = new Set<number>();
  const normalizedRanges: Array<{ laneId: number; startSeq: bigint; endSeq: bigint }> = [];
  for (const entry of sealedByLane) {
    if (!entry || typeof entry !== 'object') {
      throw new RangeError('sealedByLane entries must be objects');
    }
    const { laneId, sealedCount } = entry;
    const startSeq = entry.startSeq ?? 0n;
    if (!Number.isInteger(laneId) || laneId < 0 || laneId >= NUM_LANES) {
      throw new RangeError(`sealedByLane laneId must be 0..${NUM_LANES - 1}, got ${String(laneId)}`);
    }
    if (seenLanes.has(laneId)) {
      throw new RangeError(`Duplicate laneId ${laneId} in sealedByLane`);
    }
    seenLanes.add(laneId);
    if (typeof startSeq !== 'bigint' || startSeq < 0n || startSeq > U64_MAX) {
      throw new RangeError(`startSeq must be a non-negative u64 bigint, got ${String(startSeq)}`);
    }
    if (typeof sealedCount !== 'bigint' || sealedCount < 0n || sealedCount > U64_MAX) {
      throw new RangeError(
        `sealedCount must be a non-negative u64 bigint, got ${String(sealedCount)}`,
      );
    }
    if (startSeq > sealedCount) {
      throw new RangeError(`startSeq (${startSeq}) exceeds sealedCount (${sealedCount})`);
    }
    normalizedRanges.push({ laneId, startSeq, endSeq: sealedCount });
    totalSealed += sealedCount - startSeq;
    if (totalSealed > BigInt(MAX_HRW_SEALED_SUBTREES)) {
      throw new RangeError(
        `Total sealed subtrees (${totalSealed}) exceeds HRW operational bound (${MAX_HRW_SEALED_SUBTREES})`,
      );
    }
    for (const key of alreadySelected) {
      if (typeof key !== 'string') continue;
      const sep = key.indexOf(':');
      if (sep <= 0) continue;
      const laneStr = key.slice(0, sep);
      const seqStr = key.slice(sep + 1);
      if (!DEC_UINT_RE.test(laneStr) || !DEC_UINT_RE.test(seqStr)) continue;
      const kLane = Number(laneStr);
      if (kLane === laneId) {
        const kSeq = BigInt(seqStr);
        if (kSeq >= startSeq && kSeq < sealedCount) alreadySealedCount++;
      }
    }
  }
  const cappedTarget = Number(
    totalSealed < BigInt(targetSealed) ? totalSealed : BigInt(targetSealed),
  );
  const need = cappedTarget - alreadySealedCount;
  if (need <= 0) return [];

  if (totalSealed <= BigInt(cappedTarget)) {
    const out: Array<{ laneId: number; pageSeq: bigint }> = [];
    for (const { laneId, startSeq, endSeq } of normalizedRanges) {
      for (let s = startSeq; s < endSeq; s++) {
        if (!alreadySelected.has(`${laneId}:${s.toString()}`)) {
          out.push({ laneId, pageSeq: s });
        }
      }
    }
    return out;
  }

  const preimageLen = 32 + DECOY_DOMAIN_BYTES.byteLength + scope.byteLength + 8 + 1 + 8;
  const preimage = new Uint8Array(preimageLen);
  const dv = new DataView(preimage.buffer);
  let off = 0;
  preimage.set(decoyKey, off);
  off += 32;
  preimage.set(DECOY_DOMAIN_BYTES, off);
  off += DECOY_DOMAIN_BYTES.byteLength;
  preimage.set(scope, off);
  off += scope.byteLength;
  dv.setBigUint64(off, epochBucket, true);
  off += 8;
  const laneOff = off;
  const seqOff = off + 1;

  // Bounded top-`need` list kept sorted descending by `(score, -laneId, -pageSeq)` so `top[need - 1]`
  // is the current threshold.
  const top: Array<{ score: Uint8Array; laneId: number; pageSeq: bigint }> = [];
  const beats = (
    scoreA: Uint8Array,
    laneA: number,
    seqA: bigint,
    b: { score: Uint8Array; laneId: number; pageSeq: bigint },
  ): boolean => {
    const cmp = compareBytes32(scoreA, b.score);
    if (cmp !== 0) return cmp > 0;
    if (laneA !== b.laneId) return laneA < b.laneId;
    return seqA < b.pageSeq;
  };

  try {
    for (const { laneId, startSeq, endSeq } of normalizedRanges) {
      preimage[laneOff] = laneId & 0xff;
      for (let s = startSeq; s < endSeq; s++) {
        if (alreadySelected.has(`${laneId}:${s.toString()}`)) continue;
        dv.setBigUint64(seqOff, s, true);
        const score = sha256(preimage);
        if (top.length === need && !beats(score, laneId, s, top[need - 1]!)) {
          continue;
        }
        let insertAt = top.length;
        while (insertAt > 0 && beats(score, laneId, s, top[insertAt - 1]!)) {
          insertAt--;
        }
        top.splice(insertAt, 0, { score, laneId, pageSeq: s });
        if (top.length > need) {
          top.pop();
        }
      }
    }
  } finally {
    preimage.fill(0);
  }
  return top.map(({ laneId, pageSeq }) => ({ laneId, pageSeq }));
}

/**
 * Hit-independent O(`targetSealed`) deterministic uniform decoy sampler across ALL sealed
 * subtrees `[0 .. fc_l)` on ALL active lanes when `totalSealed > MAX_HRW_SEALED_SUBTREES`.
 *
 * Matches `crates/client/src/scanner.rs::select_large_pool_hrw_sealed_decoys` bit-for-bit.
 */
export function selectLargePoolHrwSealedDecoys(params: {
  decoyKey: Uint8Array;
  scope: Uint8Array;
  epochBucket: bigint;
  sealedByLane: ReadonlyArray<{ laneId: number; sealedCount: bigint }>;
  alreadySelected: ReadonlySet<string>;
  targetSealed: number;
}): Array<{ laneId: number; pageSeq: bigint }> {
  if (!params || typeof params !== 'object') {
    throw new RangeError('selectLargePoolHrwSealedDecoys params must be an object');
  }
  const { decoyKey, scope, epochBucket, sealedByLane, alreadySelected, targetSealed } = params;
  if (!(decoyKey instanceof Uint8Array) || decoyKey.byteLength !== 32) {
    throw new RangeError(
      `decoyKey must be a 32-byte Uint8Array, got ${decoyKey instanceof Uint8Array ? decoyKey.byteLength : String(decoyKey)}`,
    );
  }
  if (!(scope instanceof Uint8Array)) {
    throw new RangeError(`scope must be a Uint8Array, got ${String(scope)}`);
  }
  if (typeof epochBucket !== 'bigint' || epochBucket < 0n || epochBucket > U64_MAX) {
    throw new RangeError(`epochBucket must be a u64 bigint, got ${String(epochBucket)}`);
  }
  if (!Array.isArray(sealedByLane)) {
    throw new RangeError('sealedByLane must be an array');
  }
  if (!Number.isInteger(targetSealed) || targetSealed < 0) {
    throw new RangeError(`targetSealed must be a non-negative integer, got ${String(targetSealed)}`);
  }

  const seenLanes = new Set<number>();
  const fcByLane = new Array<bigint>(NUM_LANES).fill(0n);
  const activeLanes: Array<{ laneId: number; sealedCount: bigint }> = [];
  let totalSealed = 0n;
  let alreadySealedCount = 0;
  for (const entry of sealedByLane) {
    if (!entry || typeof entry !== 'object') {
      throw new RangeError('sealedByLane entries must be objects');
    }
    const { laneId, sealedCount } = entry;
    if (!Number.isInteger(laneId) || laneId < 0 || laneId >= NUM_LANES) {
      throw new RangeError(`sealedByLane laneId must be 0..${NUM_LANES - 1}, got ${String(laneId)}`);
    }
    if (seenLanes.has(laneId)) {
      throw new RangeError(`Duplicate laneId ${laneId} in sealedByLane`);
    }
    seenLanes.add(laneId);
    if (typeof sealedCount !== 'bigint' || sealedCount < 0n || sealedCount > U64_MAX) {
      throw new RangeError(
        `sealedCount must be a non-negative u64 bigint, got ${String(sealedCount)}`,
      );
    }
    totalSealed += sealedCount;
    if (totalSealed > U64_MAX) {
      throw new RangeError('sealed subtree count overflow');
    }
    fcByLane[laneId] = sealedCount;
    if (sealedCount > 0n) {
      activeLanes.push({ laneId, sealedCount });
    }
    for (const key of alreadySelected) {
      if (typeof key !== 'string') continue;
      const sep = key.indexOf(':');
      if (sep <= 0) continue;
      const laneStr = key.slice(0, sep);
      const seqStr = key.slice(sep + 1);
      if (!DEC_UINT_RE.test(laneStr) || !DEC_UINT_RE.test(seqStr)) continue;
      if (Number(laneStr) === laneId && BigInt(seqStr) < sealedCount) {
        alreadySealedCount++;
      }
    }
  }
  if (totalSealed === 0n || totalSealed > 1n << BigInt(LARGE_HRW_HEIGHT)) return [];
  activeLanes.sort((a, b) => a.laneId - b.laneId);

  const cappedTarget = Number(
    totalSealed < BigInt(targetSealed) ? totalSealed : BigInt(targetSealed),
  );
  const need = cappedTarget - alreadySealedCount;
  if (need <= 0) return [];

  const exp1Q32 = (raw: bigint): bigint => {
    const rNz = raw === 0n ? 1n : raw;
    let k = 0n;
    let m = rNz;
    const msb = 1n << 63n;
    while ((m & msb) === 0n) {
      m <<= 1n;
      k++;
    }
    const gQ32 = ((1n << 64n) - m) >> 32n;
    let term = 1n << 32n;
    let sum = 0n;
    for (let j = 1n; j <= 24n; j++) {
      term = (term * gQ32) >> 32n;
      sum += term / j;
    }
    return k * LN2_Q32 + sum;
  };

  interface DyadicHeapNode {
    s: bigint;
    laneId: number;
    level: number;
    nodeIdx: bigint;
  }
  const cmpNode = (a: DyadicHeapNode, b: DyadicHeapNode): number => {
    if (a.s !== b.s) return a.s < b.s ? -1 : 1;
    if (a.laneId !== b.laneId) return a.laneId - b.laneId;
    if (a.level !== b.level) return a.level - b.level;
    return a.nodeIdx < b.nodeIdx ? -1 : a.nodeIdx > b.nodeIdx ? 1 : 0;
  };
  const heap: DyadicHeapNode[] = [];
  const heapPush = (node: DyadicHeapNode): void => {
    heap.push(node);
    let idx = heap.length - 1;
    while (idx > 0) {
      const parent = (idx - 1) >> 1;
      if (cmpNode(heap[idx]!, heap[parent]!) < 0) {
        const tmp = heap[idx]!;
        heap[idx] = heap[parent]!;
        heap[parent] = tmp;
        idx = parent;
      } else {
        break;
      }
    }
  };
  const heapPop = (): DyadicHeapNode | undefined => {
    if (heap.length === 0) return undefined;
    const top = heap[0]!;
    const last = heap.pop()!;
    if (heap.length > 0) {
      heap[0] = last;
      let idx = 0;
      const len = heap.length;
      while (true) {
        const l = idx * 2 + 1;
        const r = l + 1;
        let best = idx;
        if (l < len && cmpNode(heap[l]!, heap[best]!) < 0) best = l;
        if (r < len && cmpNode(heap[r]!, heap[best]!) < 0) best = r;
        if (best === idx) break;
        const tmp = heap[idx]!;
        heap[idx] = heap[best]!;
        heap[best] = tmp;
        idx = best;
      }
    }
    return top;
  };

  const preimageLen =
    DECOY_LARGE_DOMAIN_BYTES.byteLength + 32 + 4 + scope.byteLength + 8 + 1 + 1 + 8;
  const preimage = new Uint8Array(preimageLen);
  const dv = new DataView(preimage.buffer);
  let off = 0;
  preimage.set(DECOY_LARGE_DOMAIN_BYTES, off);
  off += DECOY_LARGE_DOMAIN_BYTES.byteLength;
  preimage.set(decoyKey, off);
  off += 32;
  dv.setUint32(off, scope.byteLength, true);
  off += 4;
  preimage.set(scope, off);
  off += scope.byteLength;
  dv.setBigUint64(off, epochBucket, true);
  off += 8;
  const laneOff = off;

  const hashNode = (laneId: number, level: number, nodeIdx: bigint): Uint8Array => {
    preimage[laneOff] = laneId & 0xff;
    preimage[laneOff + 1] = level & 0xff;
    dv.setBigUint64(laneOff + 2, nodeIdx, true);
    return sha256(preimage);
  };

  const out: Array<{ laneId: number; pageSeq: bigint }> = [];
  try {
    for (const { laneId } of activeLanes) {
      const digest = hashNode(laneId, LARGE_HRW_HEIGHT + 1, 0n);
      const raw = new DataView(digest.buffer, digest.byteOffset, 8).getBigUint64(0, true);
      heapPush({ s: exp1Q32(raw), laneId, level: LARGE_HRW_HEIGHT, nodeIdx: 0n });
    }
    while (out.length < need) {
      const top = heapPop();
      if (!top) break;
      if (top.level === 0) {
        const key = `${top.laneId}:${top.nodeIdx.toString()}`;
        if (!alreadySelected.has(key)) {
          out.push({ laneId: top.laneId, pageSeq: top.nodeIdx });
        }
        continue;
      }
      const digest = hashNode(top.laneId, top.level, top.nodeIdx);
      const raw = new DataView(digest.buffer, digest.byteOffset, 8).getBigUint64(0, true);
      const winnerRight = (digest[8]! & 1) !== 0;
      const shift = BigInt(LARGE_HRW_HEIGHT + 1 - top.level);
      const sLoser = top.s + (exp1Q32(raw) << shift);
      const childLevel = top.level - 1;
      const leftIdx = top.nodeIdx << 1n;
      const rightIdx = leftIdx | 1n;
      const fc = fcByLane[top.laneId]!;

      heapPush({
        s: winnerRight ? sLoser : top.s,
        laneId: top.laneId,
        level: childLevel,
        nodeIdx: leftIdx,
      });

      const rightLo = rightIdx << BigInt(childLevel);
      if (rightLo < fc) {
        heapPush({
          s: winnerRight ? top.s : sLoser,
          laneId: top.laneId,
          level: childLevel,
          nodeIdx: rightIdx,
        });
      }
    }
  } finally {
    preimage.fill(0);
  }
  return out;
}

export interface AccountBatchFetchOptions {
  dataSlice?: { offset: number; length: number };
}

export type AccountBatchFetcher = (
  addresses: readonly string[],
  options?: AccountBatchFetchOptions,
) => Promise<(Uint8Array | null)[]>;

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Internal marker tagging unowned `AccountBatchFetcher` functions that strip `owner` and map 0-byte accounts to `null`. */
export const AUDREN_UNOWNED_BATCH_FETCHER = Symbol.for('audren.unownedBatchFetcher');

/** Ordinary Solana JSON-RPC `getMultipleAccounts` batch fetcher (chunks by 100 accounts, supports `dataSlice` and timeouts/abort signals). */
export function createSolanaRpcBatchFetcher(
  rpcUrl: string,
  commitment: 'confirmed' | 'finalized' = 'confirmed',
  options?: {
    timeoutMs?: number;
    signal?: AbortSignal;
    headers?: Record<string, string>;
    fetch?: typeof globalThis.fetch;
  },
): AccountBatchFetcher {
  const timeoutMs = options?.timeoutMs ?? 30_000;
  const customFetch = options?.fetch;
  const extraHeaders = options?.headers;
  const fetcher: AccountBatchFetcher = async (
    addresses: readonly string[],
    fetchOptions?: AccountBatchFetchOptions,
  ) => {
    const fetchFn = customFetch ?? globalThis.fetch;
    const out: (Uint8Array | null)[] = new Array(addresses.length).fill(null);
    const rpcCfg: Record<string, unknown> = { encoding: 'base64', commitment };
    if (fetchOptions?.dataSlice) {
      rpcCfg.dataSlice = {
        offset: fetchOptions.dataSlice.offset,
        length: fetchOptions.dataSlice.length,
      };
    }
    for (let off = 0; off < addresses.length; off += RPC_BATCH_CHUNK) {
      const chunk = addresses.slice(off, off + RPC_BATCH_CHUNK);
      let res!: Response;
      for (let attempt = 0; attempt < 2; attempt++) {
        const signal =
          options?.signal ??
          (typeof AbortSignal !== 'undefined' &&
          typeof AbortSignal.timeout === 'function' &&
          timeoutMs > 0
            ? AbortSignal.timeout(timeoutMs)
            : undefined);
        res = await fetchFn(rpcUrl, {
          method: 'POST',
          headers: {
            ...extraHeaders,
            'content-type': 'application/json',
          },
          redirect: 'manual',
          ...(signal ? { signal } : {}),
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            method: 'getMultipleAccounts',
            params: [chunk, rpcCfg],
          }),
        });
        if (
          attempt === 0 &&
          (res.status === 429 || res.status === 502 || res.status === 503) &&
          !options?.signal?.aborted
        ) {
          await res.body?.cancel?.().catch(() => {});
          await new Promise<void>((resolve, reject) => {
            const sig = options?.signal;
            if (sig?.aborted) {
              reject(sig.reason ?? new DOMException('Aborted', 'AbortError'));
              return;
            }
            const onAbort = () => {
              clearTimeout(timer);
              reject(sig?.reason ?? new DOMException('Aborted', 'AbortError'));
            };
            const timer = setTimeout(() => {
              sig?.removeEventListener('abort', onAbort);
              resolve();
            }, 350);
            sig?.addEventListener('abort', onAbort, { once: true });
          });
          if (options?.signal?.aborted) {
            throw options.signal.reason ?? new DOMException('Aborted', 'AbortError');
          }
          continue;
        }
        break;
      }
      if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
        await res.body?.cancel?.().catch(() => {});
        throw new Error(
          `Solana RPC getMultipleAccounts returned unexpected HTTP ${res.status || 302} redirect`,
        );
      }
      if (!res.ok) {
        await res.body?.cancel?.().catch(() => {});
        const hint =
          res.status === 429
            ? ' (rate-limited by RPC provider; retry shortly or use a dedicated RPC endpoint)'
            : res.status >= 500
              ? ' (Solana RPC upstream error; retry shortly)'
              : '';
        throw new Error(`Solana RPC getMultipleAccounts HTTP ${res.status}${hint}`);
      }
      const json: unknown = await res.json();
      if (!json || typeof json !== 'object' || Array.isArray(json)) {
        throw new Error('Solana RPC getMultipleAccounts returned invalid JSON-RPC response');
      }
      const rpcResp = json as {
        result?: { value?: unknown } | null;
        error?: { message?: unknown } | unknown;
      };
      if (rpcResp.error !== undefined && rpcResp.error !== null) {
        const msg =
          typeof rpcResp.error === 'object' &&
          'message' in rpcResp.error &&
          (rpcResp.error as { message?: unknown }).message !== undefined
            ? String((rpcResp.error as { message?: unknown }).message)
            : String(rpcResp.error);
        throw new Error(`Solana RPC error: ${msg}`);
      }
      const values =
        rpcResp.result && typeof rpcResp.result === 'object' ? rpcResp.result.value : undefined;
      if (!Array.isArray(values) || values.length !== chunk.length) {
        throw new Error(
          `Solana RPC getMultipleAccounts invalid result.value (expected ${chunk.length} entries, got ${Array.isArray(values) ? values.length : String(values)})`,
        );
      }
      for (let i = 0; i < chunk.length; i++) {
        const acc = values[i];
        if (acc === null) {
          out[off + i] = null;
          continue;
        }
        if (
          !acc ||
          typeof acc !== 'object' ||
          !Array.isArray((acc as { data?: unknown }).data) ||
          typeof (acc as { data: unknown[] }).data[0] !== 'string'
        ) {
          throw new Error(`Solana RPC getMultipleAccounts invalid account entry at index ${i}`);
        }
        const b64 = (acc as { data: [string, unknown] }).data[0];
        out[off + i] = b64 ? base64ToBytes(b64) : null;
      }
    }
    return out;
  };
  Object.defineProperty(fetcher, AUDREN_UNOWNED_BATCH_FETCHER, {
    value: true,
    enumerable: false,
  });
  return fetcher;
}

/**
 * Fetch `PoolState` + all `NUM_LANES` (16) `LaneTreeState` headers atomically in ONE
 * 17-account `getMultipleAccounts` RPC batch (eliminating `InitLane` expansion snapshot skew
 * and saving 1 RPC round-trip on every sync).
 */
export async function fetchPoolAndLanes(
  fetchBatch: AccountBatchFetcher,
  poolId = 0,
  programId = AUDREN_PROGRAM_ID,
): Promise<{ pool: DecodedPoolState; lanes: DecodedLaneHeader[] }> {
  const poolPda = derivePoolPdaSync(poolId, programId).address;
  const batchAddrs: string[] = [poolPda];
  for (let l = 0; l < NUM_LANES; l++) {
    batchAddrs.push(deriveLanePdaSync(poolId, l, programId).address);
  }
  const raws = await fetchBatch(batchAddrs);
  if (raws.length !== batchAddrs.length) {
    throw new Error(
      `Phase 0 batch response length mismatch (expected ${batchAddrs.length}, got ${raws.length})`,
    );
  }
  const poolRaw = raws[0];
  if (!poolRaw) throw new Error(`PoolState account missing at ${poolPda}`);
  const pool = decodePoolState(poolRaw);
  if (pool.poolId !== poolId) {
    throw new Error(`PoolState poolId mismatch (expected ${poolId}, got ${pool.poolId})`);
  }

  const lanes: DecodedLaneHeader[] = [];
  for (let l = 0; l < pool.activeLanes; l++) {
    const raw = raws[1 + l];
    if (!raw) throw new Error(`LaneTreeState #${l} missing`);
    const hdr = decodeLaneHeader(raw);
    if (hdr.laneId !== l) {
      throw new Error(`LaneTreeState #${l} laneId mismatch (got ${hdr.laneId})`);
    }
    if (hdr.poolId !== poolId) {
      throw new Error(`LaneTreeState #${l} poolId mismatch (expected ${poolId}, got ${hdr.poolId})`);
    }
    lanes.push(hdr);
  }
  return { pool, lanes };
}

/**
 * Fetch and decode a pool's optional `PoolGuardian` PDA (`AUD1GD01`, `64 B`).
 * Returns `null` when the guardian account is not initialized on-chain.
 */
export async function fetchPoolGuardian(
  rpcUrl: string | AccountBatchFetcher,
  poolId = 0,
  programId = AUDREN_PROGRAM_ID,
): Promise<DecodedPoolGuardian | null> {
  if (!Number.isInteger(poolId) || poolId < 0 || poolId > U32_MAX) {
    throw new RangeError(`Invalid poolId ${poolId}`);
  }
  const fetchBatch =
    typeof rpcUrl === 'function' ? rpcUrl : createSolanaRpcBatchFetcher(rpcUrl, 'confirmed');
  const guardianPda = deriveGuardianPdaSync(poolId, programId).address;
  const raws = await fetchBatch([guardianPda]);
  if (raws.length !== 1) {
    throw new Error(`PoolGuardian batch response length mismatch (expected 1, got ${raws.length})`);
  }
  const raw = raws[0];
  if (!raw || raw.byteLength === 0) {
    return null;
  }
  const decoded = decodePoolGuardian(raw);
  if (decoded.poolId !== poolId) {
    throw new Error(`PoolGuardian poolId mismatch (expected ${poolId}, got ${decoded.poolId})`);
  }
  return decoded;
}

/**
 * Fetch and decode a per-mint `VaultGuard` PDA (`AUD1VG01`, `96 B`).
 * Returns `null` when no guard has been configured for `(poolId, mint)` on-chain.
 */
export async function fetchVaultGuard(
  rpcUrl: string | AccountBatchFetcher,
  poolId: number,
  mint: string | Uint8Array,
  programId = AUDREN_PROGRAM_ID,
): Promise<DecodedVaultGuard | null> {
  if (!Number.isInteger(poolId) || poolId < 0 || poolId > U32_MAX) {
    throw new RangeError(`Invalid poolId ${poolId}`);
  }
  const mintB58 = base58Encode(toPubkeyBytes(mint));
  const fetchBatch =
    typeof rpcUrl === 'function' ? rpcUrl : createSolanaRpcBatchFetcher(rpcUrl, 'confirmed');
  const guardPda = deriveVaultGuardPdaSync(poolId, mintB58, programId).address;
  const raws = await fetchBatch([guardPda]);
  if (raws.length !== 1) {
    throw new Error(`VaultGuard batch response length mismatch (expected 1, got ${raws.length})`);
  }
  const raw = raws[0];
  if (!raw || raw.byteLength === 0) {
    return null;
  }
  const decoded = decodeVaultGuard(raw);
  if (decoded.poolId !== poolId || decoded.mint !== mintB58) {
    throw new Error(
      `VaultGuard metadata mismatch (expected pool=${poolId} mint=${mintB58}, got pool=${decoded.poolId} mint=${decoded.mint})`,
    );
  }
  return decoded;
}

function bytes32Hex(b: Uint8Array): string {
  let out = '';
  for (let i = 0; i < b.byteLength; i++) {
    out += b[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

interface MemoHitCandidate {
  laneId: number;
  memoSeq: bigint;
  slot: number;
  leafIdx: bigint;
}

/**
 * Incrementally sync `CompactWalletStore` across all active lanes via ordinary `getMultipleAccounts`
 * calls using 2-pass sync (`SubtreeRootPage` fast sync + privacy-first `'strict'` full-`MemoPage`
 * batches & deterministic wallet-keyed decoy-padded `SubtreePage` fetches, or explicit opt-in
 * `'fast'` SoA `dataSlice` on `> 25` pages + optional `birthdaySlot` header binary search +
 * unconditional zero-early-exit `NullifierPage` streaming).
 */
export async function syncCompactStoreWithRpc(params: {
  store: CompactWalletStore;
  fvk: FullViewingKey;
  fetchBatch: AccountBatchFetcher;
  programId?: string;
  birthdaySlot?: bigint | number;
  latestRootHistory?: DecodedGlobalRootHistory | RootSnapshotChoice;
  privacyMode?: SyncPrivacyMode;
  decoyEpochBucket?: bigint;
}): Promise<{
  pool: DecodedPoolState;
  lanes: DecodedLaneHeader[];
  discoveredNotes: number;
  incomplete: boolean;
}> {
  if (!params || typeof params !== 'object') {
    throw new RangeError('syncCompactStoreWithRpc params must be an object');
  }
  if (!params.store || typeof params.store !== 'object' || !Array.isArray(params.store.lanes)) {
    throw new RangeError('syncCompactStoreWithRpc requires a valid CompactWalletStore');
  }
  if (
    !params.fvk ||
    typeof params.fvk !== 'object' ||
    !(params.fvk.viewSk instanceof Uint8Array) ||
    params.fvk.viewSk.byteLength !== 32 ||
    !(params.fvk.spendPk instanceof Uint8Array) ||
    params.fvk.spendPk.byteLength !== 32 ||
    !(params.fvk.nk instanceof Uint8Array) ||
    params.fvk.nk.byteLength !== 32
  ) {
    throw new RangeError(
      'syncCompactStoreWithRpc requires fvk with 32-byte Uint8Array viewSk, spendPk, and nk',
    );
  }
  // Fail closed BEFORE any RPC if `fvk.spendPk` is non-canonical (>= BN254 Fr modulus).
  frFromBeBytesStrict(params.fvk.spendPk);
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const poolId = params.store.poolId;
  const privacyMode: SyncPrivacyMode =
    params.privacyMode === undefined ? 'strict' : params.privacyMode;
  if (privacyMode !== 'strict' && privacyMode !== 'fast') {
    throw new RangeError(`Invalid privacyMode: ${String(privacyMode)}`);
  }
  const storeWasGenesis = params.store.lanes.every((ln) => ln.nextMemoLeaf === 0n);
  const storedBirthdaySlot = assertU64OrSafeInt(params.store.birthdaySlot, 'store.birthdaySlot');
  const requestedBirthdaySlot =
    params.birthdaySlot !== undefined
      ? assertU64OrSafeInt(params.birthdaySlot, 'birthdaySlot')
      : storedBirthdaySlot;
  // Once any lane has advanced past genesis, never let a repeated loop parameter raise a lowered
  // persisted birthday floor (prevents multi-round ghost balances after Pass 1B subtree rounding).
  const birthdaySlot =
    storeWasGenesis || requestedBirthdaySlot <= storedBirthdaySlot
      ? requestedBirthdaySlot
      : storedBirthdaySlot;
  if (
    params.decoyEpochBucket !== undefined &&
    (typeof params.decoyEpochBucket !== 'bigint' ||
      params.decoyEpochBucket < 0n ||
      params.decoyEpochBucket > U64_MAX)
  ) {
    throw new RangeError(`Invalid decoyEpochBucket: ${String(params.decoyEpochBucket)}`);
  }
  if (params.store.lanes.length !== NUM_LANES) {
    throw new Error(`Invalid CompactWalletStore: expected ${NUM_LANES} lanes`);
  }
  if (params.latestRootHistory !== undefined) {
    if (!params.latestRootHistory || typeof params.latestRootHistory !== 'object') {
      throw new RangeError('latestRootHistory must be a GlobalRootHistory or RootSnapshotChoice');
    }
    if ('slotRing' in params.latestRootHistory || 'stableLaneCounts' in params.latestRootHistory) {
      validateGlobalRootHistory(params.latestRootHistory as DecodedGlobalRootHistory, poolId);
    } else {
      validateRootSnapshotChoice(params.latestRootHistory);
    }
  }
  const selfMemoKey = deriveSelfMemoKey(params.fvk.nk);
  let decoyKey: Uint8Array;
  try {
    decoyKey = deriveDecoyKey(params.fvk.nk);
  } catch (err) {
    selfMemoKey.fill(0);
    throw err;
  }

  try {
  const { pool, lanes } = await fetchPoolAndLanes(params.fetchBatch, poolId, programId);

  const subSize = BigInt(SUBTREE_LEAVES);
  const srSize = BigInt(SUBROOTS_PER_PAGE);
  const memoSize = BigInt(MEMO_NOTES_PER_PAGE);
  const nfSize = BigInt(NF_PER_PAGE);

  // =========================================================================
  // PASS 1A: Fast-sync finalized level-4 subroots via `SubtreeRootPage`
  //          (lazy RPC_BATCH_CHUNK windowing, contiguous buffering, zero
  //          early store mutation, strict header & canonical-Fr validation).
  // =========================================================================
  interface SrCursor {
    laneId: number;
    nextSr: bigint;
    endSr: bigint;
    finalizedCount: bigint;
    stopped: boolean;
  }
  const srCursors: SrCursor[] = [];
  const pass1aNewSubroots = new Map<number, Uint8Array[]>();
  for (const laneHdr of lanes) {
    const l = laneHdr.laneId;
    const laneState = params.store.lanes[l]!;
    pass1aNewSubroots.set(l, []);
    const finalizedCount = laneHdr.nextLeaf / subSize;
    const existingLen = BigInt(laneState.finalizedSubroots.length);
    if (finalizedCount > existingLen) {
      srCursors.push({
        laneId: l,
        nextSr: existingLen / srSize,
        endSr: (finalizedCount - 1n) / srSize,
        finalizedCount,
        stopped: false,
      });
    }
  }

  let srPagesFetched = 0;
  let anyPass1aRpcLag = false;
  while (srPagesFetched < MAX_SYNC_PAGES_PER_CALL) {
    const chunk: Array<{ cursor: SrCursor; rootPageSeq: bigint; addr: string }> = [];
    for (const cursor of srCursors) {
      while (
        !cursor.stopped &&
        cursor.nextSr <= cursor.endSr &&
        chunk.length < RPC_BATCH_CHUNK &&
        srPagesFetched + chunk.length < MAX_SYNC_PAGES_PER_CALL
      ) {
        const rp = cursor.nextSr;
        cursor.nextSr = rp + 1n;
        chunk.push({
          cursor,
          rootPageSeq: rp,
          addr: deriveSubrootPdaSync(poolId, cursor.laneId, rp, programId).address,
        });
      }
      if (
        chunk.length >= RPC_BATCH_CHUNK ||
        srPagesFetched + chunk.length >= MAX_SYNC_PAGES_PER_CALL
      ) {
        break;
      }
    }
    if (chunk.length === 0) break;
    srPagesFetched += chunk.length;
    const raws = await params.fetchBatch(chunk.map((r) => r.addr));
    for (let i = 0; i < chunk.length; i++) {
      const { cursor, rootPageSeq } = chunk[i]!;
      if (cursor.stopped) continue;
      const raw = raws[i];
      const pass1aBuf = pass1aNewSubroots.get(cursor.laneId)!;
      const curLen = BigInt(
        params.store.lanes[cursor.laneId]!.finalizedSubroots.length + pass1aBuf.length,
      );
      const base = rootPageSeq * srSize;
      const expectedOnPage = Number(
        cursor.finalizedCount - base < srSize ? cursor.finalizedCount - base : srSize,
      );
      if (!raw) {
        cursor.stopped = true;
        anyPass1aRpcLag = true;
        continue;
      }
      const dec = decodeSubtreeRootPage(raw);
      if (dec.poolId !== poolId || dec.laneId !== cursor.laneId || dec.rootPageSeq !== rootPageSeq) {
        throw new Error(
          `SubtreeRootPage header mismatch (expected pool=${poolId}, lane=${cursor.laneId}, seq=${rootPageSeq})`,
        );
      }
      const existingSubroots = params.store.lanes[cursor.laneId]!.finalizedSubroots;
      for (let k = 0; k < dec.roots.length; k++) {
        frFromBeBytesStrict(dec.roots[k]!);
        const subIdxBig = base + BigInt(k);
        if (subIdxBig < BigInt(existingSubroots.length)) {
          if (compareBytes32(existingSubroots[Number(subIdxBig)]!, dec.roots[k]!) !== 0) {
            throw new Error(
              `SubtreeRootPage subroot mismatch against persisted finalizedSubroots at index ${subIdxBig}`,
            );
          }
        }
      }
      const startInPage = curLen > base ? Number(curLen - base) : 0;
      const avail = Math.min(dec.count, expectedOnPage);
      if (avail < startInPage) {
        cursor.stopped = true;
        anyPass1aRpcLag = true;
        continue;
      }
      for (let k = startInPage; k < avail; k++) {
        pass1aBuf.push(new Uint8Array(dec.roots[k]!));
      }
      if (dec.count < expectedOnPage) {
        cursor.stopped = true;
        anyPass1aRpcLag = true;
      }
    }
  }

  const lookupVerifiedSubroot = (laneId: number, subSeq: bigint): Uint8Array | undefined => {
    const existing = params.store.lanes[laneId]!.finalizedSubroots;
    const existingLen = BigInt(existing.length);
    if (subSeq < existingLen) {
      return existing[Number(subSeq)];
    }
    const buf = pass1aNewSubroots.get(laneId);
    const off = subSeq - existingLen;
    if (buf && off >= 0n && off < BigInt(buf.length)) {
      return buf[Number(off)];
    }
    return undefined;
  };

  // =========================================================================
  // PASS 1B: Optional `birthdaySlot` binary search on `64 B` `MemoPage` headers
  //          (deferred commit so Pass 1D misses preserve zero store mutation).
  // =========================================================================
  const scanStartLeafByLane = new Map<number, bigint>();
  const pass1bSkippedLanes = new Set<number>();
  for (const laneHdr of lanes) {
    scanStartLeafByLane.set(laneHdr.laneId, params.store.lanes[laneHdr.laneId]!.nextMemoLeaf);
  }
  if (birthdaySlot > 0n) {
    const bsStates: Array<{ laneId: number; nextLeaf: bigint; lo: bigint; hi: bigint }> = [];
    for (const laneHdr of lanes) {
      const l = laneHdr.laneId;
      const laneState = params.store.lanes[l]!;
      if (laneHdr.nextLeaf > 0n && laneState.nextMemoLeaf === 0n) {
        const targetMemoMax = (laneHdr.nextLeaf - 1n) / memoSize;
        if (targetMemoMax > 2n) {
          bsStates.push({ laneId: l, nextLeaf: laneHdr.nextLeaf, lo: 0n, hi: targetMemoMax + 1n });
        }
      }
    }
    while (bsStates.some((s) => s.lo < s.hi)) {
      const active = bsStates.filter((s) => s.lo < s.hi);
      const mids = active.map((s) => s.lo + ((s.hi - s.lo) >> 1n));
      const addrs = active.map(
        (s, i) => deriveMemoPdaSync(poolId, s.laneId, mids[i]!, programId).address,
      );
      const raws = await params.fetchBatch(addrs, {
        dataSlice: { offset: 0, length: MEMO_PAGE_HEADER_LEN },
      });
      for (let i = 0; i < active.length; i++) {
        const st = active[i]!;
        const mid = mids[i]!;
        const raw = raws[i];
        if (raw) {
          const hdr = decodeMemoPageHeader(raw);
          if (hdr.poolId !== poolId || hdr.laneId !== st.laneId || hdr.pageSeq !== mid) {
            throw new Error(
              `MemoPage header mismatch (expected pool=${poolId}, lane=${st.laneId}, seq=${mid})`,
            );
          }
          if (hdr.count === MEMO_NOTES_PER_PAGE && hdr.closedSlot > 0n && hdr.closedSlot < birthdaySlot) {
            st.lo = mid + 1n;
          } else {
            st.hi = mid;
          }
        } else {
          st.hi = mid;
        }
      }
    }
    for (const st of bsStates) {
      if (st.lo > 0n) {
        const skipTo = st.lo * memoSize;
        scanStartLeafByLane.set(st.laneId, skipTo < st.nextLeaf ? skipTo : st.nextLeaf);
        pass1bSkippedLanes.add(st.laneId);
      }
    }
  }

  // Compute total new MemoPages and newly synced SubtreePages across all active lanes (post-Pass 1B)
  let totalNewMemoPages = 0n;
  let totalNewSubtrees = 0n;
  for (const laneHdr of lanes) {
    const l = laneHdr.laneId;
    const startLeaf = scanStartLeafByLane.get(l) ?? params.store.lanes[l]!.nextMemoLeaf;
    if (laneHdr.nextLeaf > 0n && startLeaf < laneHdr.nextLeaf) {
      const startMemo = startLeaf / memoSize;
      const targetMemoMax = (laneHdr.nextLeaf - 1n) / memoSize;
      totalNewMemoPages += targetMemoMax - startMemo + 1n;
      const startSub = startLeaf / subSize;
      const endSub = (laneHdr.nextLeaf - 1n) / subSize;
      totalNewSubtrees += endSub - startSub + 1n;
    }
  }

  const isIncrementalMemoSync = totalNewMemoPages <= BigInt(INCREMENTAL_FULL_MEMO_PAGE_THRESHOLD);
  // In `'strict'` mode we NEVER use `dataSlice` + targeted hit re-fetch for MemoPages.
  // Even in opt-in `'fast'` mode, small incremental syncs (`<= 25` pages) fetch full MemoPages directly.
  const useMemoDataSlice = privacyMode === 'fast' && !isIncrementalMemoSync;
  const fetchNewSubtreesUniformly =
    privacyMode === 'strict' &&
    isIncrementalMemoSync &&
    totalNewSubtrees <= BigInt(INCREMENTAL_UNIFORM_SUBTREE_THRESHOLD);
  const strictSubtreeAtomic = privacyMode === 'strict' && !fetchNewSubtreesUniformly;

  // Pass 1B subtree-boundary alignment (`'strict'` non-uniform mode): when Pass 1B skips into the
  // middle of a sealed `256`-leaf subtree (`skipTo < finalizedCount * 256`), align `startLeaf`
  // down to the exact `256`-leaf boundary so distinct `MemoPage` skip points inside the same
  // subtree can NEVER share `startSub` while scanning different subsets of leaves.
  const pass1bRoundedDownStartMemo = new Map<number, bigint>();
  if (strictSubtreeAtomic) {
    for (const laneHdr of lanes) {
      const l = laneHdr.laneId;
      const finalizedLeaves = (laneHdr.nextLeaf / subSize) * subSize;
      const skipTo = scanStartLeafByLane.get(l);
      if (skipTo !== undefined && skipTo < finalizedLeaves) {
        const aligned = (skipTo / subSize) * subSize;
        if (pass1bSkippedLanes.has(l) && aligned < skipTo) {
          pass1bRoundedDownStartMemo.set(l, aligned / memoSize);
        }
        scanStartLeafByLane.set(l, aligned);
      }
    }
  }

  // =========================================================================
  // PASS 1C: Lazily stream `MemoPage`s across ALL active lanes in 100-account windows
  // =========================================================================
  interface MemoCursor {
    laneId: number;
    nextMemo: bigint;
    endMemo: bigint;
    nextLeaf: bigint;
    stopped: boolean;
  }
  const hitsByLane = new Map<number, MemoHitCandidate[]>();
  const scannedWatermarkByLane = new Map<number, bigint>();
  const inlineFullMemos = new Map<string, DecodedMemoPage>();
  const neededFullMemos = new Map<string, { laneId: number; memoSeq: bigint; addr: string }>();
  const memoCursors: MemoCursor[] = [];

  for (const laneHdr of lanes) {
    const l = laneHdr.laneId;
    const startLeaf = scanStartLeafByLane.get(l) ?? params.store.lanes[l]!.nextMemoLeaf;
    scannedWatermarkByLane.set(l, startLeaf);
    hitsByLane.set(l, []);
    if (laneHdr.nextLeaf === 0n || startLeaf >= laneHdr.nextLeaf) continue;
    const startMemo = startLeaf / memoSize;
    const endMemo = (laneHdr.nextLeaf - 1n) / memoSize;
    memoCursors.push({
      laneId: l,
      nextMemo: startMemo,
      endMemo,
      nextLeaf: laneHdr.nextLeaf,
      stopped: false,
    });
  }

  type PublicEpkSubtrees =
    | { multi: false; laneId: number; subSeq: bigint }
    | { multi: true; set: Map<string, { laneId: number; subSeq: bigint }> };
  const publicEpkSubtrees = new Map<string, PublicEpkSubtrees>();
  const roundedDownCreatedSlots = new Map<number, bigint>();

  let memoPagesFetched = 0;
  let anyPass1cRpcDrop = false;
  while (memoPagesFetched < MAX_SYNC_PAGES_PER_CALL) {
    const chunk: Array<{ cursor: MemoCursor; memoSeq: bigint; addr: string }> = [];
    for (const cursor of memoCursors) {
      while (
        !cursor.stopped &&
        cursor.nextMemo <= cursor.endMemo &&
        chunk.length < RPC_BATCH_CHUNK &&
        memoPagesFetched + chunk.length < MAX_SYNC_PAGES_PER_CALL
      ) {
        const m = cursor.nextMemo;
        cursor.nextMemo = m + 1n;
        chunk.push({
          cursor,
          memoSeq: m,
          addr: deriveMemoPdaSync(poolId, cursor.laneId, m, programId).address,
        });
      }
      if (
        chunk.length >= RPC_BATCH_CHUNK ||
        memoPagesFetched + chunk.length >= MAX_SYNC_PAGES_PER_CALL
      ) {
        break;
      }
    }
    if (chunk.length === 0) break;
    memoPagesFetched += chunk.length;
    const chunkAddrs = chunk.map((item) => item.addr);
    const raws = useMemoDataSlice
      ? await params.fetchBatch(chunkAddrs, {
          dataSlice: { offset: 0, length: MEMO_PAGE_SCAN_SLICE_LEN },
        })
      : await params.fetchBatch(chunkAddrs);

    for (let i = 0; i < chunk.length; i++) {
      const item = chunk[i]!;
      const cursor = item.cursor;
      if (cursor.stopped) continue;
      const raw = raws[i];
      if (!raw) {
        cursor.stopped = true;
        anyPass1cRpcDrop = true;
        continue;
      }
      if (!useMemoDataSlice && (!(raw instanceof Uint8Array) || raw.byteLength !== MEMO_PAGE_LEN)) {
        throw new Error(
          `Invalid full MemoPage account (len=${raw instanceof Uint8Array ? raw.byteLength : String(raw)})`,
        );
      }
      const scan = decodeMemoPageScanSlice(raw);
      if (
        scan.poolId !== poolId ||
        scan.laneId !== cursor.laneId ||
        scan.pageSeq !== item.memoSeq
      ) {
        throw new Error(
          `MemoPage header mismatch (expected pool=${poolId}, lane=${cursor.laneId}, seq=${item.memoSeq})`,
        );
      }
      const wm = scannedWatermarkByLane.get(cursor.laneId)!;
      const pageBase = item.memoSeq * memoSize;
      const startSlot = wm > pageBase ? Number(wm - pageBase) : 0;
      const maxForSnapshot = Math.min(
        MEMO_NOTES_PER_PAGE,
        cursor.nextLeaf > pageBase ? Number(cursor.nextLeaf - pageBase) : 0,
      );
      const limitSlot = Math.min(scan.count, maxForSnapshot);
      if (pass1bRoundedDownStartMemo.get(cursor.laneId) === item.memoSeq && limitSlot >= startSlot) {
        roundedDownCreatedSlots.set(cursor.laneId, scan.createdSlot);
      }

      // Never skip a mid-scan `MemoPage` via `closedSlot < birthdaySlot`: Pass 1B already skips
      // pre-birthday prefixes via binary search, and honoring unauthenticated `closedSlot`
      // mid-stream would let an adversarial RPC toggle single-page visibility while holding
      // `actualEndSub` constant.
      const laneHits = hitsByLane.get(cursor.laneId)!;
      const laneFc = cursor.nextLeaf / subSize;
      let pageMatched = false;
      for (let slot = startSlot; slot < limitSlot; slot++) {
        const vt = scan.viewTags[slot]!;
        const epk = scan.ephemeralPks[slot]!;
        const leafIdx = pageBase + BigInt(slot);
        if (strictSubtreeAtomic) {
          const subSeq = leafIdx / subSize;
          if (subSeq < laneFc) {
            const canonEpk = canonicalizePublicEpk(epk);
            if (canonEpk) {
              const canonHex = bytes32Hex(canonEpk);
              const existing = publicEpkSubtrees.get(canonHex);
              if (!existing) {
                publicEpkSubtrees.set(canonHex, {
                  multi: false,
                  laneId: cursor.laneId,
                  subSeq,
                });
              } else if (!existing.multi) {
                if (existing.laneId !== cursor.laneId || existing.subSeq !== subSeq) {
                  const set = new Map<string, { laneId: number; subSeq: bigint }>();
                  set.set(`${existing.laneId}:${existing.subSeq.toString()}`, {
                    laneId: existing.laneId,
                    subSeq: existing.subSeq,
                  });
                  set.set(`${cursor.laneId}:${subSeq.toString()}`, {
                    laneId: cursor.laneId,
                    subSeq,
                  });
                  publicEpkSubtrees.set(canonHex, { multi: true, set });
                }
              } else {
                existing.set.set(`${cursor.laneId}:${subSeq.toString()}`, {
                  laneId: cursor.laneId,
                  subSeq,
                });
              }
            }
          }
        }
        if (checkMemoViewTagWithKey(params.fvk.viewSk, selfMemoKey, vt, epk)) {
          // When the full `10,240 B` `MemoPage` is already fetched (`'strict'` mode and
          // incremental `'fast'` mode), verify AEAD / `AUD1DYN1` immediately to reject
          // false positives and single-copy `(vt, epk, junkCt)` probes.
          if (scan.hasCiphertexts && raw.byteLength === MEMO_PAGE_LEN) {
            const ctOff = MM_OFF_CIPHERTEXTS + slot * MEMO_CT_LEN;
            const ct72 = raw.subarray(ctOff, ctOff + MEMO_CT_LEN);
            if (!computeMemoScanDedupTagWithKey(params.fvk.viewSk, selfMemoKey, vt, epk, ct72)) {
              continue;
            }
          }
          pageMatched = true;
          laneHits.push({
            laneId: cursor.laneId,
            memoSeq: item.memoSeq,
            slot,
            leafIdx,
          });
        }
      }
      if (pageMatched) {
        const memoKey = `${cursor.laneId}:${item.memoSeq.toString()}`;
        if (scan.hasCiphertexts && raw.byteLength === MEMO_PAGE_LEN) {
          inlineFullMemos.set(memoKey, decodeMemoPage(raw));
        } else if (!neededFullMemos.has(memoKey)) {
          neededFullMemos.set(memoKey, {
            laneId: cursor.laneId,
            memoSeq: item.memoSeq,
            addr: item.addr,
          });
        }
      }
      const nextWm = pageBase + BigInt(limitSlot);
      if (nextWm > wm) {
        scannedWatermarkByLane.set(cursor.laneId, nextWm);
      }
      if (scan.count < maxForSnapshot) {
        cursor.stopped = true;
        anyPass1cRpcDrop = true;
      }
    }
  }

  // =========================================================================
  // PASS 1D: Fetch full `MemoPage`s (fast-mode >25 pages only) & `SubtreePage`s
  // =========================================================================
  const fetchedFullMemos = new Map<string, DecodedMemoPage>(inlineFullMemos);
  const fullMemoList = [...neededFullMemos.entries()];
  for (let off = 0; off < fullMemoList.length; off += RPC_BATCH_CHUNK) {
    const chunk = fullMemoList.slice(off, off + RPC_BATCH_CHUNK);
    const raws = await params.fetchBatch(chunk.map(([, req]) => req.addr));
    for (let i = 0; i < chunk.length; i++) {
      const [key, req] = chunk[i]!;
      const raw = raws[i];
      if (raw) {
        const dec = decodeMemoPage(raw);
        if (dec.poolId !== poolId || dec.laneId !== req.laneId || dec.pageSeq !== req.memoSeq) {
          throw new Error(
            `MemoPage header mismatch (expected pool=${poolId}, lane=${req.laneId}, seq=${req.memoSeq})`,
          );
        }
        fetchedFullMemos.set(key, dec);
      }
    }
  }

  // Determine `SubtreePage`s needed across all active lanes:
  //   - In `'strict'` incremental sync (`<= 25` MemoPages & `<= 25` newly synced SubtreePages),
  //     fetch all SubtreePages covering newly synced leaves uniformly so hits are never revealed.
  //   - In `'strict'` large catch-up (`> 25` MemoPages or `> 25` SubtreePages) OR whenever an
  //     older unfrozen/hit sealed subtree outside the uniform window is requested, ALWAYS fetch a
  //     fixed uniform batch count of sealed `SubtreePage`s (multiples of 16, minimum 16 even on
  //     0 hits) using Rendezvous (HRW) decoy selection so repeated syncs and `+1` subtree growth
  //     cannot be intersected and 0-hit vs 1..16-hit syncs are indistinguishable.
  const neededSubtrees = new Map<
    string,
    { laneId: number; subSeq: bigint; addr: string; addrBytes: Uint8Array }
  >();
  // Publicly-known, hit-independent sealed `SubtreePage`s (`uniformNewSubtrees` sealed pages +
  // `hasScannedSealedFrontier` old frontiers): NEVER counted against the private 16-subtree decoy
  // budget so neither `M = 1..16` returning frontiers nor `U = 1..25` uniform new subtrees can
  // cannibalize decoys or create a 0-vs-1-note / 1-of-1 pinpoint oracle.
  const publicSealedSubtrees = new Map<string, { laneId: number; subSeq: bigint }>();
  const addNeededSubtree = (laneId: number, subSeq: bigint): boolean => {
    const key = `${laneId}:${subSeq.toString()}`;
    if (neededSubtrees.has(key)) return false;
    const pda = deriveSubtreePdaSync(poolId, laneId, subSeq, programId);
    neededSubtrees.set(key, {
      laneId,
      subSeq,
      addr: pda.address,
      addrBytes: pda.addressBytes,
    });
    return true;
  };

  if (fetchNewSubtreesUniformly) {
    for (const laneHdr of lanes) {
      const l = laneHdr.laneId;
      const finalizedCount = laneHdr.nextLeaf / subSize;
      const startLeaf = scanStartLeafByLane.get(l) ?? params.store.lanes[l]!.nextMemoLeaf;
      if (laneHdr.nextLeaf > 0n && startLeaf < laneHdr.nextLeaf) {
        const startSub = startLeaf / subSize;
        const endSub = (laneHdr.nextLeaf - 1n) / subSize;
        for (let s = startSub; s <= endSub; s++) {
          addNeededSubtree(l, s);
          if (s < finalizedCount) {
            publicSealedSubtrees.set(`${l}:${s.toString()}`, { laneId: l, subSeq: s });
          }
        }
      }
    }
  }

  let hasHitCorrelatedSealedSubtree = false;
  const finalizedByLane = new Map<number, bigint>();
  const frontierRemByLane = new Map<number, number>();
  const startSubByLane = new Map<number, bigint>();
  const actualEndSubByLane = new Map<number, bigint>();
  const windowedRangesByLane: Array<{ laneId: number; startSeq: bigint; sealedCount: bigint }> = [];
  let totalSealedSubtrees = 0n;
  let windowSealedSubtrees = 0n;

  // Public, note-independent non-lagging predicate across ALL locally persisted lanes:
  // blocks O(log N) lagging-`nextLeaf` binary-search & decoy-domain shrink oracles on legacy
  // `locallyFinalizedUnfrozen` notes.
  let allLocalLanesNonLagging = true;
  for (let l = 0; l < NUM_LANES; l++) {
    const localLen = BigInt(params.store.lanes[l]!.finalizedSubroots.length);
    if (localLen === 0n) continue;
    const hdr = lanes.find((h) => h.laneId === l);
    if (!hdr || hdr.nextLeaf / subSize < localLen) {
      allLocalLanesNonLagging = false;
      break;
    }
  }

  for (const laneHdr of lanes) {
    const l = laneHdr.laneId;
    const laneState = params.store.lanes[l]!;
    const finalizedCount = laneHdr.nextLeaf / subSize;
    const frontierRem = Number(laneHdr.nextLeaf % subSize);
    const startLeaf = scanStartLeafByLane.get(l) ?? laneState.nextMemoLeaf;
    const rawStartSub = startLeaf / subSize;
    const startSub = rawStartSub < finalizedCount ? rawStartSub : finalizedCount;
    const scannedLeaf = scannedWatermarkByLane.get(l) ?? startLeaf;
    let actualEndSub = startSub;
    if (scannedLeaf > startLeaf) {
      // Subtree-boundary atomicity (`'strict'` non-uniform mode): only sealed subtrees whose full
      // 256-leaf range was scanned (`(s + 1) * 256 <= scannedLeaf`) enter Pass 1D. Eliminates
      // sub-subtree `MemoPage`-drop and `MM_OFF_COUNT` binary-search oracles.
      const rawEndSub = strictSubtreeAtomic
        ? scannedLeaf / subSize
        : (scannedLeaf + subSize - 1n) / subSize;
      const cappedSub = rawEndSub < finalizedCount ? rawEndSub : finalizedCount;
      actualEndSub = cappedSub > startSub ? cappedSub : startSub;
    }
    finalizedByLane.set(l, finalizedCount);
    frontierRemByLane.set(l, frontierRem);
    startSubByLane.set(l, startSub);
    actualEndSubByLane.set(l, actualEndSub);
    totalSealedSubtrees += finalizedCount;
  }

  // Public, key-independent cross-subtree duplicate `canonEpk` resolution (`'strict'` non-uniform
  // mode): if any Curve25519 `canonEpk` (collapsing all 16 torsion + bit-255 + `u + p` variants)
  // appears in >= 2 distinct sealed subtrees inside `[startSub .. actualEndSub)`, BOTH 0-note and
  // N-note wallets identically schedule up to `MAX_PUBLIC_DUP_SUBTREES` (64) such subtrees in
  // `publicSealedSubtrees` (ascending `(laneId, subSeq)` order) and cap overflowing lanes'
  // `actualEndSub` & `verifiedWatermark` at the minimum deferred duplicate `subSeq`.
  const dupEndSubCap = new Map<number, bigint>();
  if (strictSubtreeAtomic) {
    const publicDupMap = new Map<string, { laneId: number; subSeq: bigint }>();
    for (const tracker of publicEpkSubtrees.values()) {
      if (!tracker.multi) continue;
      const inWindow: Array<{ key: string; laneId: number; subSeq: bigint }> = [];
      for (const [k, v] of tracker.set.entries()) {
        const sStart = startSubByLane.get(v.laneId) ?? 0n;
        const sEnd = actualEndSubByLane.get(v.laneId) ?? sStart;
        if (v.subSeq >= sStart && v.subSeq < sEnd) {
          inWindow.push({ key: k, laneId: v.laneId, subSeq: v.subSeq });
        }
      }
      if (inWindow.length >= 2) {
        for (const item of inWindow) {
          publicDupMap.set(item.key, { laneId: item.laneId, subSeq: item.subSeq });
        }
      }
    }
    const sortedPublicDups = [...publicDupMap.values()].sort((a, b) =>
      a.laneId !== b.laneId
        ? a.laneId - b.laneId
        : a.subSeq < b.subSeq
          ? -1
          : a.subSeq > b.subSeq
            ? 1
            : 0,
    );
    for (let idx = 0; idx < sortedPublicDups.length; idx++) {
      const { laneId: lid, subSeq: s } = sortedPublicDups[idx]!;
      if (idx < MAX_PUBLIC_DUP_SUBTREES) {
        addNeededSubtree(lid, s);
        publicSealedSubtrees.set(`${lid}:${s.toString()}`, { laneId: lid, subSeq: s });
      } else {
        const cur = dupEndSubCap.get(lid);
        if (cur === undefined || s < cur) {
          dupEndSubCap.set(lid, s);
        }
      }
    }
    for (const [lid, capSub] of dupEndSubCap.entries()) {
      const sStart = startSubByLane.get(lid) ?? 0n;
      const curEnd = actualEndSubByLane.get(lid) ?? sStart;
      const minEnd = curEnd < capSub ? curEnd : capSub;
      actualEndSubByLane.set(lid, minEnd > sStart ? minEnd : sStart);
    }
  }
  publicEpkSubtrees.clear();

  for (const laneHdr of lanes) {
    const l = laneHdr.laneId;
    const laneState = params.store.lanes[l]!;
    const finalizedCount = finalizedByLane.get(l) ?? 0n;
    const frontierRem = frontierRemByLane.get(l) ?? 0;
    const startLeaf = scanStartLeafByLane.get(l) ?? laneState.nextMemoLeaf;
    const startSub = startSubByLane.get(l) ?? 0n;
    const scannedLeaf = scannedWatermarkByLane.get(l) ?? startLeaf;
    const actualEndSub = actualEndSubByLane.get(l) ?? startSub;
    windowedRangesByLane.push({ laneId: l, startSeq: startSub, sealedCount: actualEndSub });
    windowSealedSubtrees += actualEndSub - startSub;

    if (frontierRem > 0) {
      addNeededSubtree(l, finalizedCount);
    }
    // Uniform sealed-frontier freeze (scheduled BEFORE hits/notes so it is registered in
    // `publicSealedSubtrees`): ONLY when this wallet had previously memo-scanned leaves inside
    // `frontierSubSeq` (`nextMemoLeaf > frontierSubSeq * 256 && frontierSubSeq >= startSub`) AND
    // that frontier page has sealed on-chain (`frontierSubSeq < finalizedCount`), fetch it
    // uniformly across BOTH 0-note and N-note wallets and mark it public so it never cannibalizes
    // the private 16-subtree decoy budget.
    const frontierSeq = laneState.frontierSubSeq;
    const hasScannedSealedFrontier =
      laneState.frontierLeaves.length > 0 &&
      frontierSeq < finalizedCount &&
      laneState.nextMemoLeaf > frontierSeq * subSize &&
      frontierSeq >= startSub;
    const allowPass1aCatchupSealedFrontier =
      srPagesFetched >= MAX_SYNC_PAGES_PER_CALL &&
      !anyPass1aRpcLag &&
      memoPagesFetched >= MAX_SYNC_PAGES_PER_CALL &&
      !anyPass1cRpcDrop &&
      Boolean(lookupVerifiedSubroot(l, frontierSeq));
    if (
      hasScannedSealedFrontier &&
      ((privacyMode === 'fast' && Boolean(lookupVerifiedSubroot(l, frontierSeq))) ||
        (privacyMode === 'strict' &&
          ((scannedLeaf > startLeaf && frontierSeq < actualEndSub) ||
            allowPass1aCatchupSealedFrontier)))
    ) {
      addNeededSubtree(l, frontierSeq);
      publicSealedSubtrees.set(`${l}:${frontierSeq.toString()}`, { laneId: l, subSeq: frontierSeq });
    }
    const hits = hitsByLane.get(l);
    if (hits) {
      for (const hit of hits) {
        const hitSubSeq = hit.leafIdx / subSize;
        if (strictSubtreeAtomic && hitSubSeq < finalizedCount) {
          // Defer hits in an incompletely scanned tail or dup-capped sealed subtree to the next
          // sync (`verifiedWatermark` is capped at `actualEndSub * 256` so zero notes are lost).
          if (hitSubSeq >= actualEndSub) {
            continue;
          }
        }
        addNeededSubtree(l, hitSubSeq);
        if (hitSubSeq < finalizedCount && !publicSealedSubtrees.has(`${l}:${hitSubSeq.toString()}`)) {
          hasHitCorrelatedSealedSubtree = true;
        }
      }
    }
    // Unfrozen `store.notes` guard: in `'strict'` mode, ONLY schedule unfrozen sealed notes that
    // EITHER (a) were ALREADY locally finalized & scanned in `store` prior to this sync AND ALL
    // locally persisted lanes are non-lagging (`allLocalLanesNonLagging`, blocking O(log N)
    // lagging-`nextLeaf` binary-search & decoy-domain shrink oracles), OR (b) lie strictly inside
    // this sync's verified Pass 1C scanned window `[startSub .. actualEndSub)` with
    // `scannedLeaf > startLeaf`.
    const strictUnfrozenOk = scannedLeaf > startLeaf;
    const localFinalizedLen = BigInt(laneState.finalizedSubroots.length);
    const localNextMemoLeaf = laneState.nextMemoLeaf;
    for (const note of params.store.notes) {
      if (note.laneId === l && !note.frozenIntraSiblings) {
        const noteSubSeq = note.leafIndex / subSize;
        const locallyFinalizedUnfrozen =
          allLocalLanesNonLagging &&
          noteSubSeq < localFinalizedLen &&
          noteSubSeq < localNextMemoLeaf / subSize;
        const newlyScannedUnfrozen =
          strictUnfrozenOk &&
          noteSubSeq >= startSub &&
          noteSubSeq < actualEndSub &&
          (privacyMode === 'strict' || Boolean(lookupVerifiedSubroot(l, noteSubSeq)));
        if (
          noteSubSeq < finalizedCount &&
          (locallyFinalizedUnfrozen ||
            newlyScannedUnfrozen ||
            (privacyMode === 'fast' && Boolean(lookupVerifiedSubroot(l, noteSubSeq))))
        ) {
          addNeededSubtree(l, noteSubSeq);
          if (!publicSealedSubtrees.has(`${l}:${noteSubSeq.toString()}`)) {
            hasHitCorrelatedSealedSubtree = true;
          }
        }
      }
    }
  }

  const persistedWatermarks: Array<{ laneId: number; startLeaf: bigint }> = Array.from(
    { length: NUM_LANES },
    (_, l) => ({ laneId: l, startLeaf: params.store.lanes[l]!.nextMemoLeaf }),
  );
  const epochBucket = params.decoyEpochBucket ?? 0n;

  // Rendezvous (HRW) wallet-keyed decoy padding for `'strict'` mode:
  // - Sizes the private anonymity bucket strictly ON TOP of `publicSealedSubtrees`
  //   (`uniformNewSubtrees` sealed entries + `hasScannedSealedFrontier` old frontiers) so
  //   publicly-known returning frontiers or uniform incremental pages NEVER cannibalize the
  //   16-subtree decoy budget.
  // - Windowed strictly to the actual hit-independent Pass 1C scanned ceiling
  //   `[startSub_l .. actualEndSub_l)` derived from `scannedWatermarkByLane`.
  // - Scoped strictly to ALL 16 persisted `store.lanes[0..NUM_LANES].nextMemoLeaf` watermarks.
  const shouldDecoyPad =
    privacyMode === 'strict' &&
    totalSealedSubtrees > 0n &&
    (hasHitCorrelatedSealedSubtree || (!fetchNewSubtreesUniformly && totalNewMemoPages > 0n));

  if (shouldDecoyPad) {
    const syncScope = makeSyncDecoyScope(persistedWatermarks);
    const laneCount = BigInt(Math.max(1, lanes.length));
    const perLaneMaxSpan = BigInt(MAX_HRW_SEALED_SUBTREES) / laneCount;
    const batchUnit = STRICT_DECOY_SEALED_SUBTREE_TARGET;

    const countAllSealedNeeded = (): bigint => {
      let c = 0n;
      for (const req of neededSubtrees.values()) {
        if (req.subSeq < (finalizedByLane.get(req.laneId) ?? 0n)) c++;
      }
      return c;
    };

    let hasOutsideWindowSealed = false;
    for (const [key, req] of neededSubtrees.entries()) {
      const fc = finalizedByLane.get(req.laneId) ?? 0n;
      if (req.subSeq < fc && !publicSealedSubtrees.has(key)) {
        const sStart = startSubByLane.get(req.laneId) ?? 0n;
        const sEnd = actualEndSubByLane.get(req.laneId) ?? sStart;
        if (req.subSeq < sStart || req.subSeq >= sEnd) {
          hasOutsideWindowSealed = true;
          break;
        }
      }
    }

    const padScannedWindow = (): void => {
      let winPublicCount = 0;
      for (const pub of publicSealedSubtrees.values()) {
        const sStart = startSubByLane.get(pub.laneId) ?? 0n;
        const sEnd = actualEndSubByLane.get(pub.laneId) ?? sStart;
        if (pub.subSeq >= sStart && pub.subSeq < sEnd) winPublicCount++;
      }
      let winAlreadyCount = 0;
      for (const req of neededSubtrees.values()) {
        const sStart = startSubByLane.get(req.laneId) ?? 0n;
        const sEnd = actualEndSubByLane.get(req.laneId) ?? sStart;
        if (req.subSeq >= sStart && req.subSeq < sEnd) winAlreadyCount++;
      }
      const winPrivateCount = Math.max(0, winAlreadyCount - winPublicCount);
      const winPrivateBuckets = Math.max(1, Math.ceil(winPrivateCount / batchUnit));
      const winPrivateTarget = BigInt(winPrivateBuckets) * BigInt(batchUnit);
      const winDesiredTotal = BigInt(winPublicCount) + winPrivateTarget;
      const rawNeedBig = winDesiredTotal > BigInt(winAlreadyCount)
        ? winDesiredTotal - BigInt(winAlreadyCount)
        : 0n;
      const globalAvailBig = totalSealedSubtrees > countAllSealedNeeded()
        ? totalSealedSubtrees - countAllSealedNeeded()
        : 0n;
      const winNeedNew = Number(rawNeedBig < globalAvailBig ? rawNeedBig : globalAvailBig);
      if (winNeedNew <= 0) return;

      const winAvailable = windowSealedSubtrees > BigInt(winAlreadyCount)
        ? windowSealedSubtrees - BigInt(winAlreadyCount)
        : 0n;
      if (winAvailable >= BigInt(winNeedNew)) {
        if (windowSealedSubtrees > BigInt(MAX_HRW_SEALED_SUBTREES)) {
          throw new RangeError(
            `Total sealed subtrees (${windowSealedSubtrees}) exceeds HRW operational bound (${MAX_HRW_SEALED_SUBTREES})`,
          );
        }
        const decoys = selectHrwSealedDecoys({
          decoyKey,
          scope: syncScope,
          epochBucket,
          sealedByLane: windowedRangesByLane,
          alreadySelected: new Set(neededSubtrees.keys()),
          targetSealed: winAlreadyCount + winNeedNew,
        });
        for (const d of decoys) {
          addNeededSubtree(d.laneId, d.pageSeq);
        }
      } else {
        // Step 2a: include EVERY sealed subtree in the RPC-visible scanned window uniformly.
        let addedTotal = 0;
        for (const r of windowedRangesByLane) {
          for (let seq = r.startSeq; seq < r.sealedCount; seq++) {
            if (addNeededSubtree(r.laneId, seq)) addedTotal++;
          }
        }
        const scaledTail = winDesiredTotal * 64n;
        const minTail = scaledTail > 1024n ? scaledTail : 1024n;
        const tailPerLane = minTail < perLaneMaxSpan ? minTail : perLaneMaxSpan;
        if (addedTotal < winNeedNew) {
          // Step 2b: bounded downward tail `[startSub - tail .. startSub)`
          const remainingDown = winNeedNew - addedTotal;
          const tailRanges = lanes.map((h) => {
            const startSub = startSubByLane.get(h.laneId) ?? 0n;
            const low = startSub > tailPerLane ? startSub - tailPerLane : 0n;
            return { laneId: h.laneId, startSeq: low, sealedCount: startSub };
          });
          let inTailAlready = 0;
          for (const req of neededSubtrees.values()) {
            for (const r of tailRanges) {
              if (req.laneId === r.laneId && req.subSeq >= r.startSeq && req.subSeq < r.sealedCount) {
                inTailAlready++;
                break;
              }
            }
          }
          const decoys = selectHrwSealedDecoys({
            decoyKey,
            scope: syncScope,
            epochBucket,
            sealedByLane: tailRanges,
            alreadySelected: new Set(neededSubtrees.keys()),
            targetSealed: inTailAlready + remainingDown,
          });
          for (const d of decoys) {
            if (addNeededSubtree(d.laneId, d.pageSeq)) addedTotal++;
          }
        }
        if (addedTotal < winNeedNew) {
          // Step 2c: bounded upward tail `[actualEndSub .. min(fc, actualEndSub + tail))`
          const remainingUp = winNeedNew - addedTotal;
          const upRanges = lanes.map((h) => {
            const fc = finalizedByLane.get(h.laneId) ?? 0n;
            const sEnd = actualEndSubByLane.get(h.laneId) ?? 0n;
            const hiCand = sEnd + tailPerLane;
            return { laneId: h.laneId, startSeq: sEnd, sealedCount: hiCand < fc ? hiCand : fc };
          });
          let inUpAlready = 0;
          for (const req of neededSubtrees.values()) {
            for (const r of upRanges) {
              if (req.laneId === r.laneId && req.subSeq >= r.startSeq && req.subSeq < r.sealedCount) {
                inUpAlready++;
                break;
              }
            }
          }
          const decoys = selectHrwSealedDecoys({
            decoyKey,
            scope: syncScope,
            epochBucket,
            sealedByLane: upRanges,
            alreadySelected: new Set(neededSubtrees.keys()),
            targetSealed: inUpAlready + remainingUp,
          });
          for (const d of decoys) {
            addNeededSubtree(d.laneId, d.pageSeq);
          }
        }
      }
    };

    if (!hasOutsideWindowSealed) {
      padScannedWindow();
    } else {
      // Branch 3 (`hasOutsideWindowSealed === true`): only reachable via locally persisted
      // `locallyFinalizedUnfrozen` legacy notes (`noteSubSeq < localFc_l` and
      // `note.leafIndex < localNextMemoLeaf <= startLeaf`).
      // Partition strictly into TWO disjoint domains whenever Pass 1C also scanned a non-uniform
      // sealed window (`willPadWindow`):
      //   - `L' = ⋃_l [0 .. legacyFc_l)` where `legacyFc_l = min(localFc_l, startSub_l)` on lanes
      //     with `actualEndSub_l > startSub_l` (and `localFc_l` otherwise). Disjoint from `W` by
      //     construction AND covers every outside-window legacy note.
      //   - `W  = ⋃_l [startSub_l .. actualEndSub_l)` padded independently via `padScannedWindow`.
      // Neither `uniformNewSubtrees`, returning frontiers, nor in-window hits can ever cannibalize
      // `L'`, and forged `laneHdr.nextLeaf = 2^19..2^26` with empty Pass 1C (`windowSealedSubtrees === 0n`)
      // leaves `willPadWindow === false` and 0% decoy rotation.
      const willPadWindow = !fetchNewSubtreesUniformly && windowSealedSubtrees > 0n;
      const localFcByLane = new Map<number, bigint>();
      const localFinalizedRanges: Array<{
        laneId: number;
        startSeq: bigint;
        sealedCount: bigint;
      }> = [];
      let localFinalizedTotal = 0n;
      for (const h of lanes) {
        const fc = finalizedByLane.get(h.laneId) ?? 0n;
        const sStart = startSubByLane.get(h.laneId) ?? 0n;
        const sEnd = actualEndSubByLane.get(h.laneId) ?? sStart;
        const laneState = params.store.lanes[h.laneId]!;
        // Bound `L'` strictly by full-subtree floor `localScannedFc = nextMemoLeaf / subSize`
        // (matching `locallyFinalizedUnfrozen` & `padScannedWindow` Step 2b `[0..startSub)`):
        // guarantees `L' ⊆ [0..startSub)` is unconditionally disjoint from `W`, eliminates
        // unscanned-lane dilution AND mid-subtree boundary singleton pinpoint / rotation.
        const localScannedFc = laneState.nextMemoLeaf / subSize;
        const storedLen = BigInt(laneState.finalizedSubroots.length);
        const minStoredFc = storedLen < fc ? storedLen : fc;
        const rawLocalFc = minStoredFc < localScannedFc ? minStoredFc : localScannedFc;
        const legacyFc =
          willPadWindow && sEnd > sStart && sStart < rawLocalFc ? sStart : rawLocalFc;
        localFcByLane.set(h.laneId, legacyFc);
        localFinalizedRanges.push({ laneId: h.laneId, startSeq: 0n, sealedCount: legacyFc });
        localFinalizedTotal += legacyFc;
      }
      let publicInLocal = 0;
      for (const pub of publicSealedSubtrees.values()) {
        if (pub.subSeq < (localFcByLane.get(pub.laneId) ?? 0n)) publicInLocal++;
      }
      let alreadyInLocal = 0;
      for (const req of neededSubtrees.values()) {
        if (req.subSeq < (localFcByLane.get(req.laneId) ?? 0n)) alreadyInLocal++;
      }
      const privateInLocal = Math.max(0, alreadyInLocal - publicInLocal);
      const localPrivateBuckets = Math.max(1, Math.ceil(privateInLocal / batchUnit));
      const localPrivateTarget = BigInt(localPrivateBuckets) * BigInt(batchUnit);
      const localTargetBig = BigInt(publicInLocal) + localPrivateTarget;

      if (localFinalizedTotal >= localTargetBig) {
        const localTarget = Number(localTargetBig);
        if (alreadyInLocal < localTarget) {
          const decoys =
            localFinalizedTotal <= BigInt(MAX_HRW_SEALED_SUBTREES)
              ? selectHrwSealedDecoys({
                  decoyKey,
                  scope: syncScope,
                  epochBucket,
                  sealedByLane: localFinalizedRanges,
                  alreadySelected: new Set(neededSubtrees.keys()),
                  targetSealed: localTarget,
                })
              : selectLargePoolHrwSealedDecoys({
                  decoyKey,
                  scope: syncScope,
                  epochBucket,
                  sealedByLane: lanes.map((h) => ({
                    laneId: h.laneId,
                    sealedCount: localFcByLane.get(h.laneId) ?? 0n,
                  })),
                  alreadySelected: new Set(neededSubtrees.keys()),
                  targetSealed: localTarget,
                });
          for (const d of decoys) {
            addNeededSubtree(d.laneId, d.pageSeq);
          }
        }
        if (willPadWindow) {
          padScannedWindow();
        }
      } else {
        // Tiny legacy store (`localFinalizedTotal < localTarget`): include ALL of `L'` uniformly;
        // if a non-uniform Pass 1C window was also scanned, pad `W` FIRST so Step 3A's upward
        // fallback never overlaps `W` or splits `W`'s 16-subtree bucket.
        for (const r of localFinalizedRanges) {
          for (let seq = 0n; seq < r.sealedCount; seq++) {
            addNeededSubtree(r.laneId, seq);
          }
        }
        if (willPadWindow) {
          padScannedWindow();
        }
        const allSealedNow = countAllSealedNeeded();
        const nonPublicSealedNow =
          allSealedNow > BigInt(publicSealedSubtrees.size)
            ? allSealedNow - BigInt(publicSealedSubtrees.size)
            : 0n;
        const rawLegacyNeed =
          localPrivateTarget > nonPublicSealedNow ? localPrivateTarget - nonPublicSealedNow : 0n;
        const globalAvail =
          totalSealedSubtrees > allSealedNow ? totalSealedSubtrees - allSealedNow : 0n;
        let remainingLegacy = Number(rawLegacyNeed < globalAvail ? rawLegacyNeed : globalAvail);
        if (remainingLegacy > 0) {
          const scaledTail = localPrivateTarget * 64n;
          const minTail = scaledTail > 1024n ? scaledTail : 1024n;
          const tailPerLane = minTail < perLaneMaxSpan ? minTail : perLaneMaxSpan;
          const upRanges = lanes.map((h) => {
            const fc = finalizedByLane.get(h.laneId) ?? 0n;
            const lfc = localFcByLane.get(h.laneId) ?? 0n;
            const hiCand = lfc + tailPerLane;
            return { laneId: h.laneId, startSeq: lfc, sealedCount: hiCand < fc ? hiCand : fc };
          });
          let inUpCount = 0;
          for (const req of neededSubtrees.values()) {
            for (const r of upRanges) {
              if (req.laneId === r.laneId && req.subSeq >= r.startSeq && req.subSeq < r.sealedCount) {
                inUpCount++;
                break;
              }
            }
          }
          const decoys = selectHrwSealedDecoys({
            decoyKey,
            scope: syncScope,
            epochBucket,
            sealedByLane: upRanges,
            alreadySelected: new Set(neededSubtrees.keys()),
            targetSealed: inUpCount + remainingLegacy,
          });
          for (const d of decoys) {
            if (addNeededSubtree(d.laneId, d.pageSeq) && remainingLegacy > 0) {
              remainingLegacy--;
            }
          }
        }
        if (remainingLegacy > 0) {
          const sealedAfterUp = Number(countAllSealedNeeded());
          const decoys = selectLargePoolHrwSealedDecoys({
            decoyKey,
            scope: syncScope,
            epochBucket,
            sealedByLane: lanes.map((h) => ({
              laneId: h.laneId,
              sealedCount: finalizedByLane.get(h.laneId) ?? 0n,
            })),
            alreadySelected: new Set(neededSubtrees.keys()),
            targetSealed: sealedAfterUp + remainingLegacy,
          });
          for (const d of decoys) {
            addNeededSubtree(d.laneId, d.pageSeq);
          }
        }
      }
    }
  }

  const fetchedSubtrees = new Map<string, { leaves: Uint8Array[]; frLeaves: bigint[] }>();
  // Canonical public 32-byte PDA order (matching Rust `scanner.rs` bit-for-bit): reveals 0 bits of
  // insertion order (hits vs decoys vs frontiers) and 0 bits of `nk` / `decoyKey` wallet identity.
  const subListWithKeys = [...neededSubtrees.entries()]
    .map(([key, req]) => ({ key, req }))
    .sort((a, b) => compareBytes32(a.req.addrBytes, b.req.addrBytes));

  // Privacy & integrity invariant: uniformly validate EVERY fetched SubtreePage (both
  // hits AND decoys) for exact header `(poolId, laneId, pageSeq)`, strict canonical Fr on ALL
  // `0..count` leaves, and exact Poseidon root parity against Pass 1A's verified SubtreeRootPage
  // BEFORE any store mutation and BEFORE Pass 2 executes.
  let anyPass1dRpcMissing = false;
  let anyPass1dSubrootUnavailable = false;
  for (let off = 0; off < subListWithKeys.length; off += RPC_BATCH_CHUNK) {
    const chunk = subListWithKeys.slice(off, off + RPC_BATCH_CHUNK);
    const raws = await params.fetchBatch(chunk.map((item) => item.req.addr));
    for (let i = 0; i < chunk.length; i++) {
      const item = chunk[i]!;
      const raw = raws[i];
      if (!raw) {
        anyPass1dRpcMissing = true;
        continue;
      }
      const sub = decodeSubtreePage(raw);
      if (
        sub.poolId !== poolId ||
        sub.laneId !== item.req.laneId ||
        sub.pageSeq !== item.req.subSeq
      ) {
        throw new Error(
          `SubtreePage header mismatch (expected pool=${poolId}, lane=${item.req.laneId}, seq=${item.req.subSeq})`,
        );
      }
      const frLeaves = sub.leaves.map((b) => frFromBeBytesStrict(b));
      // Enforce append-only prefix immutability against persisted `frontierLeaves` and
      // `prevSealedLeaves` (note-independent; blocks single-leaf frontier rewrite oracles and
      // permanent `finalizedSubroots` poisoning while remaining safe on honest lagging RPC
      // replicas whose truncated prefix still matches).
      const laneStore = params.store.lanes[item.req.laneId]!;
      if (laneStore.frontierLeaves.length > 0 && item.req.subSeq === laneStore.frontierSubSeq) {
        const prefixLen = Math.min(sub.leaves.length, laneStore.frontierLeaves.length);
        for (let k = 0; k < prefixLen; k++) {
          if (compareBytes32(sub.leaves[k]!, laneStore.frontierLeaves[k]!) !== 0) {
            throw new Error(
              'SubtreePage frontier prefix mismatch against persisted frontierLeaves',
            );
          }
        }
      }
      if (
        laneStore.prevSealedLeaves.length > 0 &&
        laneStore.prevSealedSubSeq === item.req.subSeq
      ) {
        const prefixLen = Math.min(sub.leaves.length, laneStore.prevSealedLeaves.length);
        for (let k = 0; k < prefixLen; k++) {
          if (compareBytes32(sub.leaves[k]!, laneStore.prevSealedLeaves[k]!) !== 0) {
            throw new Error(
              'SubtreePage prefix mismatch against persisted prevSealedLeaves',
            );
          }
        }
      }
      const fc = finalizedByLane.get(item.req.laneId) ?? 0n;
      const expectedMinLeaves =
        item.req.subSeq < fc ? SUBTREE_LEAVES : (frontierRemByLane.get(item.req.laneId) ?? 0);
      if (sub.leaves.length < expectedMinLeaves) {
        anyPass1dRpcMissing = true;
        continue;
      } else if (item.req.subSeq < fc) {
        const expectedSubrootBe = lookupVerifiedSubroot(item.req.laneId, item.req.subSeq);
        if (!expectedSubrootBe) {
          anyPass1dSubrootUnavailable = true;
          continue;
        }
        const expectedSubrootFr = frFromBeBytesStrict(expectedSubrootBe);
        if (computeSubtree256Root(frLeaves, SUBTREE_LEAVES) !== expectedSubrootFr) {
          throw new Error('SubtreePage root mismatch against SubtreeRootPage');
        }
      } else if (
        sub.leaves.length === SUBTREE_LEAVES &&
        item.req.subSeq < BigInt(laneStore.finalizedSubroots.length)
      ) {
        // Even if Phase 0 `laneHdr.nextLeaf` lagged below persisted `finalizedSubroots`, any
        // fetched 256-leaf page covering an immutable local subroot MUST match it.
        const expectedSubrootFr = frFromBeBytesStrict(
          laneStore.finalizedSubroots[Number(item.req.subSeq)]!,
        );
        if (computeSubtree256Root(frLeaves, SUBTREE_LEAVES) !== expectedSubrootFr) {
          throw new Error('SubtreePage root mismatch against persisted finalizedSubroots');
        }
      }
      if (item.req.subSeq >= fc) {
        // Cap live-advancing frontier SubtreePage to Phase 0 `frontierRem` so unverified trailing
        // leaves beyond `laneHdr.nextLeaf` are never exposed to memo verification or committed.
        fetchedSubtrees.set(item.key, {
          leaves: sub.leaves.slice(0, expectedMinLeaves),
          frLeaves: frLeaves.slice(0, expectedMinLeaves),
        });
      } else {
        fetchedSubtrees.set(item.key, { leaves: sub.leaves, frLeaves });
      }
    }
  }

  // Cryptographic lane-root verification: before verifying memos or committing Pass 1A/1D state
  // to `store`, verify EVERY active lane with `nextLeaf > 0` by rolling up
  // `allFinalizedSubroots[..finalizedCount]` + `frontierFrLeaves[..frontierRem]` against Phase 0
  // `LaneTreeState.currentRoot`. If Pass 1A stopped short of `finalizedCount` (transient RPC lag),
  // withhold committing Pass 1A/1D for this sync cycle rather than committing unverified leaves.
  let anyPass1aIncomplete = false;
  const pass1aVerifiedLanes = new Set<number>();
  for (const laneHdr of lanes) {
    const l = laneHdr.laneId;
    const finalizedCount = laneHdr.nextLeaf / subSize;
    const frontierRem = Number(laneHdr.nextLeaf % subSize);
    if (finalizedCount === 0n && frontierRem === 0) {
      const expectedEmpty = frFromBeBytesStrict(laneHdr.currentRoot);
      if (expectedEmpty !== ZERO_HASHES_4ARY[LANE_DEPTH_4ARY]) {
        throw new Error(`Empty lane ${l} carries non-zero currentRoot`);
      }
      pass1aVerifiedLanes.add(l);
      continue;
    }

    const expectedLaneRootFr = frFromBeBytesStrict(laneHdr.currentRoot);
    const existingSubroots = params.store.lanes[l]!.finalizedSubroots;
    const pass1aBuf = pass1aNewSubroots.get(l) ?? [];
    const totalAvailable = BigInt(existingSubroots.length + pass1aBuf.length);
    if (totalAvailable < finalizedCount) {
      anyPass1aIncomplete = true;
      continue;
    }

    let frontierFrSlice: bigint[] | undefined;
    if (frontierRem > 0) {
      const frontierFetched = fetchedSubtrees.get(`${l}:${finalizedCount.toString()}`);
      if (!frontierFetched || frontierFetched.frLeaves.length < frontierRem) {
        anyPass1dRpcMissing = true;
        continue;
      }
      frontierFrSlice = frontierFetched.frLeaves.slice(0, frontierRem);
    }

    const fcNum = Number(finalizedCount);
    const allFinalizedFr = new Array<bigint>(fcNum);
    const takeExisting = Math.min(existingSubroots.length, fcNum);
    for (let k = 0; k < takeExisting; k++) {
      allFinalizedFr[k] = frFromBeBytesStrict(existingSubroots[k]!);
    }
    for (let k = takeExisting; k < fcNum; k++) {
      allFinalizedFr[k] = frFromBeBytesStrict(pass1aBuf[k - existingSubroots.length]!);
    }

    const computedLaneRootFr = computeLaneRootFromSubrootsAndFrontier(
      allFinalizedFr,
      frontierFrSlice,
      frontierRem,
    );
    if (computedLaneRootFr !== expectedLaneRootFr) {
      throw new Error(`Lane #${l} root mismatch against LaneTreeState.currentRoot`);
    }
    pass1aVerifiedLanes.add(l);
  }

  let discoveredNotes = 0;
  const pendingVerifiedMemos: Array<{
    laneId: number;
    leafIdx: bigint;
    decrypted: DecryptedMemo;
    cmBe: Uint8Array;
  }> = [];
  const pendingWatermarks = new Map<number, bigint>();
  const publicWatermarks = new Map<number, bigint>();
  const holdSealedFrontierLanes = new Set<number>();

  for (const laneHdr of lanes) {
    const l = laneHdr.laneId;
    const laneState = params.store.lanes[l]!;
    const oldFrontierSubSeq = laneState.frontierSubSeq;
    const oldFrontierLeaves = laneState.frontierLeaves;
    const oldNextMemoLeaf = laneState.nextMemoLeaf;
    const finalizedCount = laneHdr.nextLeaf / subSize;
    const startLeaf = scanStartLeafByLane.get(l) ?? oldNextMemoLeaf;
    const startSub = startSubByLane.get(l) ?? 0n;

    // Returning-wallet privacy & liveness invariant: ONLY hold a sealed frontier page if this
    // wallet had actually memo-scanned leaves inside `oldFrontierSubSeq` prior to this sync
    // (`oldNextMemoLeaf > oldFrontierSubSeq * 256 && oldFrontierSubSeq >= startSub`) AND
    // `(l, oldFrontierSubSeq)` was not fetched in Pass 1D. Never hold a never-memo-scanned
    // frontier (eliminates permanent livelocks on `> 786k`-note fresh catch-ups and Pass 1B
    // `birthdaySlot` skips while preserving 100% 0-note vs N-note uniformity).
    const holdSealedFrontier =
      oldFrontierLeaves.length > 0 &&
      oldFrontierSubSeq < finalizedCount &&
      oldNextMemoLeaf > oldFrontierSubSeq * subSize &&
      oldFrontierSubSeq >= startSub &&
      !fetchedSubtrees.has(`${l}:${oldFrontierSubSeq.toString()}`);
    if (holdSealedFrontier) {
      holdSealedFrontierLanes.add(l);
    }

    // Verify all view-tag candidates for this lane in ascending leaf order into a temporary buffer;
    // `store` is ONLY mutated below when `!anyPass1dSubtreeMissing` so any dropped Pass 1D page
    // (hit OR decoy) leaves `store` and `discoveredNotes` 100% untouched.
    let verifiedWatermark = scannedWatermarkByLane.get(l) ?? oldNextMemoLeaf;
    if (strictSubtreeAtomic) {
      const finalizedLeaves = finalizedCount * subSize;
      if (dupEndSubCap.has(l) || verifiedWatermark < finalizedLeaves) {
        const actualEndSub = actualEndSubByLane.get(l) ?? 0n;
        const endLeaf = actualEndSub * subSize;
        const atomicCap = endLeaf > startLeaf ? endLeaf : startLeaf;
        if (verifiedWatermark > atomicCap) {
          verifiedWatermark = atomicCap;
        }
      }
    }
    if (holdSealedFrontier && verifiedWatermark > oldNextMemoLeaf) {
      verifiedWatermark = oldNextMemoLeaf;
    }
    if (pass1bRoundedDownStartMemo.has(l) && !roundedDownCreatedSlots.has(l)) {
      verifiedWatermark = oldNextMemoLeaf;
    }
    // Snapshot hit-independent public watermark BEFORE inspecting private view-tag hits so Pass 2
    // and `committedBirthdayFloor` can NEVER leak a 1-bit hit/drop oracle.
    publicWatermarks.set(l, verifiedWatermark);
    const hits = hitsByLane.get(l) ?? [];
    for (const hit of hits) {
      if (hit.leafIdx >= verifiedWatermark) break;
      const memoPage = fetchedFullMemos.get(`${l}:${hit.memoSeq.toString()}`);
      const subSeq = hit.leafIdx / subSize;
      const subSlot = Number(hit.leafIdx % subSize);
      const subLeaves =
        fetchedSubtrees.get(`${l}:${subSeq.toString()}`)?.leaves ??
        (subSeq === oldFrontierSubSeq ? oldFrontierLeaves : undefined);

      if (
        !memoPage ||
        hit.slot >= memoPage.entries.length ||
        !subLeaves ||
        subSlot >= subLeaves.length
      ) {
        // Cap nextMemoLeaf watermark on transient RPC miss (never skip Pass 2!).
        if (hit.leafIdx < verifiedWatermark) verifiedWatermark = hit.leafIdx;
        break;
      }
      const entry = memoPage.entries[hit.slot]!;
      const cmBe = subLeaves[subSlot]!;
      const dec = tryDecryptAndVerifyMemoEntryWithKey(
        params.fvk,
        selfMemoKey,
        entry.viewTag,
        entry.ephemeralPk,
        entry.ciphertext,
        cmBe,
      );
      if (dec) {
        pendingVerifiedMemos.push({
          laneId: l,
          leafIdx: hit.leafIdx,
          decrypted: dec,
          cmBe,
        });
      }
    }
    pendingWatermarks.set(l, verifiedWatermark);
  }

  // Privacy & atomicity invariant: if ANY Pass 1A `SubtreeRootPage` stopped short of
  // `finalizedCount` OR ANY Pass 1D `SubtreePage` fetch returned `null` (or truncated) —
  // whether for a hit page OR a decoy/batch page — uniformly withhold ALL Pass 1A/1B/1D store
  // mutations (`finalizedSubroots`, `notes`, `discoveredNotes`, `nextMemoLeaf`, note freezing,
  // and frontier updates) across ALL lanes. Precompute ALL frozen intra-subtree witnesses BEFORE
  // mutating `store` so a validation error can NEVER leave partially mutated store state!
  const pass1Incomplete =
    anyPass1dRpcMissing || anyPass1dSubrootUnavailable || anyPass1aIncomplete;
  if (
    pass1Incomplete &&
    anyPass1aIncomplete &&
    srPagesFetched >= MAX_SYNC_PAGES_PER_CALL &&
    !anyPass1aRpcLag &&
    !anyPass1dRpcMissing
  ) {
    // Public, note-independent Pass 1A forward progress: when total unsynced `SubtreeRootPage`s
    // across active lanes exceed `MAX_SYNC_PAGES_PER_CALL` (4,096), commit `finalizedSubroots`
    // for every lane whose full `SubtreeRootPage` set already passed cryptographic verification
    // against `LaneTreeState.currentRoot` and does not hold an unverified sealed frontier
    // (preserving `frontierLeaves` prefix immutability before persisting the sealed subroot).
    for (const laneHdr of lanes) {
      const l = laneHdr.laneId;
      if (!pass1aVerifiedLanes.has(l) || holdSealedFrontierLanes.has(l)) continue;
      if (laneHdr.nextLeaf / subSize < BigInt(params.store.lanes[l]!.finalizedSubroots.length)) {
        continue;
      }
      const newRoots = pass1aNewSubroots.get(l);
      if (newRoots && newRoots.length > 0) {
        params.store.lanes[l]!.finalizedSubroots.push(...newRoots);
      }
    }
  }
  if (!pass1Incomplete) {
    if (pendingVerifiedMemos.length > 0) {
      frFromBeBytesStrict(params.fvk.spendPk);
      frFromBeBytesStrict(params.fvk.nk);
    }

    const precomputedExistingFreezes: Array<{
      noteIndex: number;
      siblingsBe: Uint8Array[][];
      positions: number[];
    }> = [];
    for (let ni = 0; ni < params.store.notes.length; ni++) {
      const note = params.store.notes[ni]!;
      if (note.frozenIntraSiblings) continue;
      const subSeq = note.leafIndex / subSize;
      const fc = finalizedByLane.get(note.laneId) ?? 0n;
      if (subSeq >= fc) continue;
      const fetched = fetchedSubtrees.get(`${note.laneId}:${subSeq.toString()}`);
      if (fetched && fetched.frLeaves.length === SUBTREE_LEAVES) {
        const offset = Number(note.leafIndex % subSize);
        if (
          offset < fetched.leaves.length &&
          compareBytes32(fetched.leaves[offset]!, note.commitment) === 0
        ) {
          const { siblings, positions } = extractIntraSubtreeSiblings(
            fetched.frLeaves,
            SUBTREE_LEAVES,
            offset,
          );
          precomputedExistingFreezes.push({
            noteIndex: ni,
            siblingsBe: siblings.map((lvl) => lvl.map((x) => frToBeBytes(x))),
            positions,
          });
        }
      }
    }

    const precomputedNewFreezes = new Map<
      string,
      { siblingsBe: Uint8Array[][]; positions: number[] }
    >();
    for (const m of pendingVerifiedMemos) {
      const subSeq = m.leafIdx / subSize;
      const fc = finalizedByLane.get(m.laneId) ?? 0n;
      if (subSeq >= fc) continue;
      const fetched = fetchedSubtrees.get(`${m.laneId}:${subSeq.toString()}`);
      if (fetched && fetched.frLeaves.length === SUBTREE_LEAVES) {
        const offset = Number(m.leafIdx % subSize);
        if (
          offset < fetched.leaves.length &&
          compareBytes32(fetched.leaves[offset]!, m.cmBe) === 0
        ) {
          const { siblings, positions } = extractIntraSubtreeSiblings(
            fetched.frLeaves,
            SUBTREE_LEAVES,
            offset,
          );
          precomputedNewFreezes.set(`${m.laneId}:${m.leafIdx.toString()}`, {
            siblingsBe: siblings.map((lvl) => lvl.map((x) => frToBeBytes(x))),
            positions,
          });
        }
      }
    }

    // Public, note-independent lagging-lane guard: never commit newly verified memos or advance
    // `nextMemoLeaf` for a lane whose Phase 0 `finalizedCount` lags behind already-persisted
    // immutable `finalizedSubroots` (blocks forged unsealed-frontier note injection inside an
    // already-finalized subtree).
    const laggingLanes = new Set<number>();
    for (const laneHdr of lanes) {
      if (
        laneHdr.nextLeaf / subSize <
        BigInt(params.store.lanes[laneHdr.laneId]!.finalizedSubroots.length)
      ) {
        laggingLanes.add(laneHdr.laneId);
      }
    }

    // All validations & precomputations succeeded: commit atomically to `store`.
    for (const laneHdr of lanes) {
      const l = laneHdr.laneId;
      if (holdSealedFrontierLanes.has(l) || laggingLanes.has(l)) continue;
      const newRoots = pass1aNewSubroots.get(l);
      if (newRoots && newRoots.length > 0) {
        params.store.lanes[l]!.finalizedSubroots.push(...newRoots);
      }
    }

    for (const f of precomputedExistingFreezes) {
      const note = params.store.notes[f.noteIndex]!;
      note.frozenIntraSiblings = f.siblingsBe;
      note.frozenIntraPositions = f.positions;
    }

    for (const m of pendingVerifiedMemos) {
      if (laggingLanes.has(m.laneId)) continue;
      if (
        params.store.recordVerifiedMemo({
          fvk: params.fvk,
          laneId: m.laneId,
          leafIdx: m.leafIdx,
          decrypted: m.decrypted,
          cmBe: m.cmBe,
        })
      ) {
        discoveredNotes++;
        const frozen = precomputedNewFreezes.get(`${m.laneId}:${m.leafIdx.toString()}`);
        if (frozen) {
          const added = params.store.notes[params.store.notes.length - 1]!;
          added.frozenIntraSiblings = frozen.siblingsBe;
          added.frozenIntraPositions = frozen.positions;
        }
      }
    }

    // Public, note-independent birthday-slot floor persistence (placed after all fallible Fr /
    // witness precomputation, matching Rust `scanner.rs`): lower `store.birthdaySlot` only for
    // rounded-down lanes whose `startMemo` was actually fetched and advanced in Pass 1C.
    let committedBirthdayFloor = birthdaySlot;
    for (const lid of pass1bRoundedDownStartMemo.keys()) {
      const wm = publicWatermarks.get(lid) ?? 0n;
      if (wm > 0n && !laggingLanes.has(lid)) {
        const cs = roundedDownCreatedSlots.get(lid);
        if (cs === undefined) {
          committedBirthdayFloor = 0n;
          break;
        }
        if (cs < committedBirthdayFloor) {
          committedBirthdayFloor = cs;
        }
      }
    }
    if (
      storeWasGenesis &&
      params.birthdaySlot !== undefined &&
      params.store.birthdaySlot === 0n &&
      birthdaySlot > 0n
    ) {
      params.store.birthdaySlot = committedBirthdayFloor;
    } else if (params.store.birthdaySlot > committedBirthdayFloor) {
      params.store.birthdaySlot = committedBirthdayFloor;
    }

    for (const [laneId, verifiedWatermark] of pendingWatermarks) {
      if (laggingLanes.has(laneId)) continue;
      const laneState = params.store.lanes[laneId]!;
      if (verifiedWatermark > laneState.nextMemoLeaf) {
        laneState.nextMemoLeaf = verifiedWatermark;
      }
    }

    for (const laneHdr of lanes) {
      const l = laneHdr.laneId;
      if (holdSealedFrontierLanes.has(l)) continue;
      const laneState = params.store.lanes[l]!;
      const oldFrontierSubSeq = laneState.frontierSubSeq;
      const oldFrontierLeaves = laneState.frontierLeaves;
      const finalizedCount = laneHdr.nextLeaf / subSize;
      const frontierRem = Number(laneHdr.nextLeaf % subSize);
      const finalizedSubrootsLen = BigInt(laneState.finalizedSubroots.length);

      // Retain at most 1 just-sealed page (`prevSealedSubSeq`/`prevSealedLeaves`) for pre-seal root snapshots
      // (monotonicity-guarded so lagging RPC replicas never regress `prevSealedSubSeq`).
      if (finalizedCount > 0n) {
        const latestSealedSeq = finalizedCount - 1n;
        const prevSealedAdvances =
          (laneState.prevSealedSubSeq === null || latestSealedSeq >= laneState.prevSealedSubSeq) &&
          finalizedCount >= oldFrontierSubSeq &&
          finalizedCount >= finalizedSubrootsLen;
        if (prevSealedAdvances) {
          const latestSealedLeaves = fetchedSubtrees.get(
            `${l}:${latestSealedSeq.toString()}`,
          )?.leaves;
          if (latestSealedLeaves && latestSealedLeaves.length === SUBTREE_LEAVES) {
            laneState.prevSealedSubSeq = latestSealedSeq;
            laneState.prevSealedLeaves = latestSealedLeaves.map((b) => new Uint8Array(b));
          } else if (
            oldFrontierSubSeq === latestSealedSeq &&
            oldFrontierLeaves.length > 0 &&
            laneState.prevSealedSubSeq !== latestSealedSeq
          ) {
            laneState.prevSealedSubSeq = oldFrontierSubSeq;
            laneState.prevSealedLeaves = oldFrontierLeaves;
          }
        }
      }

      // Update live unsealed frontier (monotonicity-guarded against lagging RPC replicas).
      if (frontierRem > 0) {
        const frontierAdvances =
          finalizedCount >= finalizedSubrootsLen &&
          (finalizedCount > laneState.frontierSubSeq ||
            (finalizedCount === laneState.frontierSubSeq &&
              frontierRem > laneState.frontierLeaves.length));
        if (frontierAdvances) {
          const frontierLeaves = fetchedSubtrees.get(`${l}:${finalizedCount.toString()}`)?.leaves;
          if (frontierLeaves && frontierLeaves.length >= frontierRem) {
            laneState.frontierSubSeq = finalizedCount;
            laneState.frontierLeaves = frontierLeaves
              .slice(0, frontierRem)
              .map((b) => new Uint8Array(b));
          }
        }
      } else if (
        finalizedCount > laneState.frontierSubSeq &&
        finalizedCount >= finalizedSubrootsLen
      ) {
        laneState.frontierSubSeq = finalizedCount;
        laneState.frontierLeaves = [];
      }
    }
  }

  if (!pass1Incomplete && params.latestRootHistory !== undefined) {
    params.store.pruneSealedBeforeSnapshot(params.latestRootHistory);
  }

  // =========================================================================
  // PASS 2: ALWAYS stream ALL new `NullifierPage`s unconditionally (ZERO oracle!)
  // =========================================================================
  // Even if Pass 1D experienced a transient `SubtreePage` miss, Pass 2 MUST STILL fetch every
  // `NullifierPage` uniformly so an adversarial RPC cannot drop a `SubtreePage` and observe
  // whether Pass 2 was skipped. If ANY Pass 1A/1D page was missing OR any lane had an
  // unverified miss, we guarantee unconditional rollback of `nextNfIndex` across ALL lanes on
  // BOTH normal return and error exits.
  // Public, note-independent completeness & Phase 0 monotonicity gate across ALL `0..NUM_LANES`:
  // never commit `nextNfIndex` if ANY lane still has persisted on-chain leaves ahead of
  // `nextMemoLeaf` OR if Phase 0 lags behind ANY lane's previously observed monotonic high-water
  // marks (`activeLanes`, `nextLeaf`, `nfCount`). Blocks permanent cross-lane spend-detection
  // loss for BOTH interrupted catch-up wallets AND caught-up returning wallets.
  let allPersistedLeavesScanned = true;
  for (let l = 0; l < NUM_LANES; l++) {
    const lane = params.store.lanes[l]!;
    const persistedSealed = BigInt(lane.finalizedSubroots.length) * subSize;
    const persistedFrontier =
      lane.frontierLeaves.length === 0
        ? 0n
        : lane.frontierSubSeq * subSize + BigInt(lane.frontierLeaves.length);
    const persistedCeil =
      persistedSealed > persistedFrontier ? persistedSealed : persistedFrontier;
    if (lane.nextMemoLeaf < persistedCeil) {
      allPersistedLeavesScanned = false;
      break;
    }
    const localLeafHwm =
      persistedCeil > lane.nextMemoLeaf ? persistedCeil : lane.nextMemoLeaf;
    if (localLeafHwm > 0n || lane.nextNfIndex > 0n) {
      const hdr = lanes.find((h) => h.laneId === l);
      if (!hdr || hdr.nextLeaf < localLeafHwm || hdr.nfCount < lane.nextNfIndex) {
        allPersistedLeavesScanned = false;
        break;
      }
    }
  }
  const allLanesCaughtUp =
    !pass1Incomplete &&
    allPersistedLeavesScanned &&
    lanes.every((h) => params.store.lanes[h.laneId]!.nextMemoLeaf >= h.nextLeaf);
  const savedNextNfIndex = new Map<number, bigint>();
  for (const laneHdr of lanes) {
    savedNextNfIndex.set(laneHdr.laneId, params.store.lanes[laneHdr.laneId]!.nextNfIndex);
  }
  const savedSpent = params.store.notes.map((n) => n.spent);
  let pass2Succeeded = false;

  try {
    const nfStartIdxByLane = new Map<number, bigint>();
    for (const laneHdr of lanes) {
      nfStartIdxByLane.set(laneHdr.laneId, params.store.lanes[laneHdr.laneId]!.nextNfIndex);
    }

    // Optional birthdaySlot binary search on `64 B` NullifierPage headers for fresh wallets
    // (runs uniformly regardless of owned-note balance so RPC cannot infer first receipt;
    // keeps working start index local so Pass 2 errors never leak mutated `nextNfIndex`).
    // When Pass 1B subtree-boundary alignment rounded any lane down to an earlier `256`-leaf
    // boundary, lower `effectiveNfBirthdaySlot` to the minimum `createdSlot` across those
    // rounded-down starting MemoPages so cross-lane and multi-NullifierPage spends are never skipped.
    let effectiveNfBirthdaySlot = birthdaySlot;
    if (effectiveNfBirthdaySlot > 0n && pass1bRoundedDownStartMemo.size > 0) {
      for (const lid of pass1bRoundedDownStartMemo.keys()) {
        const wm = publicWatermarks.get(lid) ?? 0n;
        const laneLagging =
          (finalizedByLane.get(lid) ?? 0n) < BigInt(params.store.lanes[lid]!.finalizedSubroots.length);
        if (wm === 0n || laneLagging) continue;
        const cs = roundedDownCreatedSlots.get(lid);
        if (cs === undefined) {
          effectiveNfBirthdaySlot = 0n;
          break;
        }
        if (cs < effectiveNfBirthdaySlot) {
          effectiveNfBirthdaySlot = cs;
        }
      }
    }
    if (effectiveNfBirthdaySlot > 0n) {
      const nfBsStates: Array<{ laneId: number; nfCount: bigint; lo: bigint; hi: bigint }> = [];
      for (const laneHdr of lanes) {
        const l = laneHdr.laneId;
        const startIdx = nfStartIdxByLane.get(l) ?? params.store.lanes[l]!.nextNfIndex;
        if (laneHdr.nfCount > 0n && startIdx === 0n) {
          const targetNfMax = (laneHdr.nfCount - 1n) / nfSize;
          if (targetNfMax > 2n) {
            nfBsStates.push({ laneId: l, nfCount: laneHdr.nfCount, lo: 0n, hi: targetNfMax + 1n });
          }
        }
      }
      while (nfBsStates.some((s) => s.lo < s.hi)) {
        const active = nfBsStates.filter((s) => s.lo < s.hi);
        const mids = active.map((s) => s.lo + ((s.hi - s.lo) >> 1n));
        const addrs = active.map(
          (s, i) => deriveNfPagePdaSync(poolId, s.laneId, mids[i]!, programId).address,
        );
        const raws = await params.fetchBatch(addrs, {
          dataSlice: { offset: 0, length: NF_PAGE_HEADER_LEN },
        });
        for (let i = 0; i < active.length; i++) {
          const st = active[i]!;
          const mid = mids[i]!;
          const raw = raws[i];
          if (raw) {
            const hdr = decodeNullifierPageHeader(raw);
            if (hdr.poolId !== poolId || hdr.laneId !== st.laneId || hdr.pageSeq !== mid) {
              throw new Error(
                `NullifierPage header mismatch (expected pool=${poolId}, lane=${st.laneId}, seq=${mid})`,
              );
            }
            if (
              hdr.count === NF_PER_PAGE &&
              hdr.closedSlot > 0n &&
              hdr.closedSlot < effectiveNfBirthdaySlot
            ) {
              st.lo = mid + 1n;
            } else {
              st.hi = mid;
            }
          } else {
            st.hi = mid;
          }
        }
      }
      for (const st of nfBsStates) {
        if (st.lo > 0n) {
          const skipTo = st.lo * nfSize;
          nfStartIdxByLane.set(st.laneId, skipTo < st.nfCount ? skipTo : st.nfCount);
        }
      }
    }

    // Advance `nextNfIndex` to each lane's verified birthday-skip watermark before streaming
    // contiguous NullifierPages (rolled back unconditionally on Pass 2 error or `!allLanesCaughtUp`).
    for (const [l, startIdx] of nfStartIdxByLane) {
      const laneState = params.store.lanes[l]!;
      if (startIdx > laneState.nextNfIndex) {
        laneState.nextNfIndex = startIdx;
      }
    }

    // Lazily stream ALL new NullifierPages up to `laneHdr.nfCount` in uniform 100-account windows.
    // NEVER skip when 0 unspent notes exist, NEVER skip on Pass 1D miss, and NEVER break early
    // when the last unspent note is marked spent — stranger prefixes are discarded immediately.
    interface NfCursor {
      laneId: number;
      nextNf: bigint;
      endNf: bigint;
      maxNfIndex: bigint;
      stopped: boolean;
    }
    const nfCursors: NfCursor[] = [];
    for (const laneHdr of lanes) {
      const l = laneHdr.laneId;
      const startIdx = nfStartIdxByLane.get(l) ?? params.store.lanes[l]!.nextNfIndex;
      if (laneHdr.nfCount === 0n || startIdx >= laneHdr.nfCount) continue;
      nfCursors.push({
        laneId: l,
        nextNf: startIdx / nfSize,
        endNf: (laneHdr.nfCount - 1n) / nfSize,
        maxNfIndex: laneHdr.nfCount,
        stopped: false,
      });
    }

    let nfPagesFetched = 0;
    while (nfPagesFetched < MAX_SYNC_PAGES_PER_CALL) {
      const chunk: Array<{ cursor: NfCursor; pageSeq: bigint; addr: string }> = [];
      for (const cursor of nfCursors) {
        while (
          !cursor.stopped &&
          cursor.nextNf <= cursor.endNf &&
          chunk.length < RPC_BATCH_CHUNK &&
          nfPagesFetched + chunk.length < MAX_SYNC_PAGES_PER_CALL
        ) {
          const n = cursor.nextNf;
          cursor.nextNf = n + 1n;
          chunk.push({
            cursor,
            pageSeq: n,
            addr: deriveNfPagePdaSync(poolId, cursor.laneId, n, programId).address,
          });
        }
        if (
          chunk.length >= RPC_BATCH_CHUNK ||
          nfPagesFetched + chunk.length >= MAX_SYNC_PAGES_PER_CALL
        ) {
          break;
        }
      }
      if (chunk.length === 0) break;
      nfPagesFetched += chunk.length;
      const raws = await params.fetchBatch(chunk.map((q) => q.addr));
      for (let i = 0; i < chunk.length; i++) {
        const item = chunk[i]!;
        const cursor = item.cursor;
        if (cursor.stopped) continue;
        const raw = raws[i];
        if (!raw) {
          cursor.stopped = true;
          continue;
        }
        const hdr = decodeNullifierPageHeader(raw);
        if (
          hdr.poolId !== poolId ||
          hdr.laneId !== cursor.laneId ||
          hdr.pageSeq !== item.pageSeq
        ) {
          throw new Error(
            `NullifierPage header mismatch (expected pool=${poolId}, lane=${cursor.laneId}, seq=${item.pageSeq})`,
          );
        }
        const pageBase = item.pageSeq * nfSize;
        const expectedCap = Math.min(
          NF_PER_PAGE,
          cursor.maxNfIndex > pageBase ? Number(cursor.maxNfIndex - pageBase) : 0,
        );
        params.store.ingestNullifierPage({
          laneId: cursor.laneId,
          pageSeq: item.pageSeq,
          raw,
          maxNfIndex: cursor.maxNfIndex,
        });
        if (hdr.count < expectedCap) {
          cursor.stopped = true;
        }
      }
    }

    pass2Succeeded = true;
  } finally {
    // On Pass 2 error, roll back BOTH `nextNfIndex` and `note.spent` atomically across all lanes.
    // On Pass 1 incomplete (`!allLanesCaughtUp`), unconditionally restore `nextNfIndex`.
    if (!pass2Succeeded) {
      for (const [l, prevIdx] of savedNextNfIndex) {
        params.store.lanes[l]!.nextNfIndex = prevIdx;
      }
      for (let i = 0; i < savedSpent.length && i < params.store.notes.length; i++) {
        params.store.notes[i]!.spent = savedSpent[i]!;
      }
    } else if (!allLanesCaughtUp) {
      for (const [l, prevIdx] of savedNextNfIndex) {
        params.store.lanes[l]!.nextNfIndex = prevIdx;
      }
    }
  }

  const allNullifiersCaughtUp = lanes.every(
    (h) => params.store.lanes[h.laneId]!.nextNfIndex >= h.nfCount,
  );
  return {
    pool,
    lanes,
    discoveredNotes,
    incomplete: pass1Incomplete || !allLanesCaughtUp || !allNullifiersCaughtUp,
  };
  } finally {
    selfMemoKey.fill(0);
    decoyKey.fill(0);
  }
}

const U32_MAX = 0xffff_ffff;
const U64_MAX = 0xffff_ffff_ffff_ffffn;
const ZERO_LANE_ROOT_BE = frToBeBytes(ZERO_HASHES_4ARY[LANE_DEPTH_4ARY]!);

function isAllZero32(b: unknown): boolean {
  if (!(b instanceof Uint8Array) || b.byteLength !== 32) return true;
  for (let i = 0; i < 32; i++) {
    if (b[i] !== 0) return false;
  }
  return true;
}

function verifyRootSnapshotIntegrity(
  superRoot: Uint8Array,
  laneRoots: ReadonlyArray<Uint8Array>,
): void {
  if (!(superRoot instanceof Uint8Array) || superRoot.byteLength !== 32 || isAllZero32(superRoot)) {
    throw new Error('GlobalRootHistory superRoot must not be all-zero');
  }
  if (!Array.isArray(laneRoots) || laneRoots.length !== NUM_LANES) {
    throw new RangeError(`Root snapshot must have ${NUM_LANES} laneRoots`);
  }
  const superRootFr = frFromBeBytesStrict(superRoot);
  const laneRootsFr = laneRoots.map((b, l) => {
    if (!(b instanceof Uint8Array) || b.byteLength !== 32) {
      throw new RangeError(`Root snapshot laneRoots[${l}] must be 32 bytes`);
    }
    return frFromBeBytesStrict(b);
  });
  if (computeSuperRoot4Ary(laneRootsFr) !== superRootFr) {
    throw new Error('Reconstructed Merkle root mismatch');
  }
}

/**
 * Strictly validate a decoded `GlobalRootHistory` before trusting any root or lane count from an
 * untrusted RPC: enforces u32 `poolId`, ring cursor/count and ring-array bounds, `epochInterval`,
 * `stableSlot <= latestSlot`, `stableEpochId === stableSlot / epochInterval`, `NUM_LANES` arrays,
 * `0..=MAX_LEAVES_PER_LANE` counts, `stableLaneCounts[l] <= latestLaneCounts[l]`, non-zero
 * `latest`/`stable` super-roots, ring cursor `superRoot` & `slot` equality, full canonical BN254
 * `Fr` + 4-ary super-root integrity for BOTH `latest` and `stable` snapshots, zero-count
 * `ZERO_HASHES_4ARY[18]` lane roots, and equal-count lane-root equality.
 */
export function validateGlobalRootHistory(history: DecodedGlobalRootHistory, poolId: number): void {
  if (!Number.isInteger(poolId) || poolId < 0 || poolId > U32_MAX) {
    throw new RangeError(`Invalid poolId ${String(poolId)}`);
  }
  if (!history || typeof history !== 'object') {
    throw new RangeError('GlobalRootHistory must be an object');
  }
  if (
    !Number.isInteger(history.poolId) ||
    history.poolId < 0 ||
    history.poolId > U32_MAX ||
    history.poolId !== poolId
  ) {
    throw new Error(
      `GlobalRootHistory header mismatch (expected pool=${poolId}, got pool=${String(history.poolId)})`,
    );
  }
  if (
    !Number.isInteger(history.slotCount) ||
    history.slotCount < 1 ||
    history.slotCount > SLOT_RING_LEN ||
    !Number.isInteger(history.slotCursor) ||
    history.slotCursor < 0 ||
    history.slotCursor >= history.slotCount ||
    !Number.isInteger(history.epochCount) ||
    history.epochCount < 1 ||
    history.epochCount > EPOCH_RING_LEN ||
    !Number.isInteger(history.epochCursor) ||
    history.epochCursor < 0 ||
    history.epochCursor >= history.epochCount ||
    !Array.isArray(history.slotRing) ||
    history.slotRing.length < history.slotCount ||
    !Array.isArray(history.epochRing) ||
    history.epochRing.length < history.epochCount
  ) {
    throw new Error('GlobalRootHistory ring cursor or count out of bounds');
  }
  if (
    typeof history.epochInterval !== 'bigint' ||
    history.epochInterval < 1n ||
    history.epochInterval > MAX_ROOT_EPOCH_INTERVAL
  ) {
    throw new RangeError(
      `GlobalRootHistory epochInterval out of range: ${String(history.epochInterval)}`,
    );
  }
  if (
    typeof history.latestSlot !== 'bigint' ||
    history.latestSlot < 0n ||
    history.latestSlot > U64_MAX ||
    typeof history.stableSlot !== 'bigint' ||
    history.stableSlot < 0n ||
    history.stableSlot > U64_MAX ||
    typeof history.stableEpochId !== 'bigint' ||
    history.stableEpochId < 0n ||
    history.stableEpochId > U64_MAX
  ) {
    throw new RangeError('GlobalRootHistory slot/epoch header fields must be u64 bigints');
  }
  if (history.stableSlot > history.latestSlot) {
    throw new Error(
      `GlobalRootHistory stableSlot (${history.stableSlot}) exceeds latestSlot (${history.latestSlot})`,
    );
  }
  if (history.stableEpochId !== history.stableSlot / history.epochInterval) {
    throw new Error(
      `GlobalRootHistory stableEpochId mismatch (expected ${history.stableSlot / history.epochInterval}, got ${history.stableEpochId})`,
    );
  }
  if (
    !Array.isArray(history.latestLaneRoots) ||
    history.latestLaneRoots.length !== NUM_LANES ||
    !Array.isArray(history.stableLaneRoots) ||
    history.stableLaneRoots.length !== NUM_LANES ||
    !Array.isArray(history.latestLaneCounts) ||
    history.latestLaneCounts.length !== NUM_LANES ||
    !Array.isArray(history.stableLaneCounts) ||
    history.stableLaneCounts.length !== NUM_LANES
  ) {
    throw new RangeError(`GlobalRootHistory must have ${NUM_LANES} lanes`);
  }
  for (let l = 0; l < NUM_LANES; l++) {
    const lr = history.latestLaneRoots[l];
    const sr = history.stableLaneRoots[l];
    if (!(lr instanceof Uint8Array) || lr.byteLength !== 32) {
      throw new RangeError(`GlobalRootHistory latestLaneRoots[${l}] must be 32 bytes`);
    }
    if (!(sr instanceof Uint8Array) || sr.byteLength !== 32) {
      throw new RangeError(`GlobalRootHistory stableLaneRoots[${l}] must be 32 bytes`);
    }
    const lc = history.latestLaneCounts[l];
    if (typeof lc !== 'bigint' || lc < 0n || lc > MAX_LEAVES_PER_LANE) {
      throw new RangeError(`GlobalRootHistory latestLaneCounts[${l}] out of range: ${String(lc)}`);
    }
    const sc = history.stableLaneCounts[l];
    if (typeof sc !== 'bigint' || sc < 0n || sc > MAX_LEAVES_PER_LANE) {
      throw new RangeError(`GlobalRootHistory stableLaneCounts[${l}] out of range: ${String(sc)}`);
    }
    if (sc > lc) {
      throw new Error(
        `GlobalRootHistory stableLaneCounts[${l}] (${sc}) exceeds latestLaneCounts[${l}] (${lc})`,
      );
    }
  }
  if (
    !(history.latestSuperRoot instanceof Uint8Array) ||
    history.latestSuperRoot.byteLength !== 32 ||
    isAllZero32(history.latestSuperRoot)
  ) {
    throw new Error('GlobalRootHistory latestSuperRoot must be a non-zero 32-byte root');
  }
  if (
    !(history.stableSuperRoot instanceof Uint8Array) ||
    history.stableSuperRoot.byteLength !== 32 ||
    isAllZero32(history.stableSuperRoot)
  ) {
    throw new Error('GlobalRootHistory stableSuperRoot must be a non-zero 32-byte root');
  }
  const latestEntry = history.slotRing[history.slotCursor];
  if (
    !latestEntry ||
    typeof latestEntry !== 'object' ||
    !(latestEntry.superRoot instanceof Uint8Array) ||
    latestEntry.superRoot.byteLength !== 32 ||
    compareBytes32(latestEntry.superRoot, history.latestSuperRoot) !== 0
  ) {
    throw new Error('GlobalRootHistory slotRing[slotCursor] superRoot mismatch');
  }
  if (typeof latestEntry.slot !== 'bigint' || latestEntry.slot !== history.latestSlot) {
    throw new Error('GlobalRootHistory slotRing[slotCursor] slot mismatch');
  }
  const stableEntry = history.epochRing[history.epochCursor];
  if (
    !stableEntry ||
    typeof stableEntry !== 'object' ||
    !(stableEntry.superRoot instanceof Uint8Array) ||
    stableEntry.superRoot.byteLength !== 32 ||
    compareBytes32(stableEntry.superRoot, history.stableSuperRoot) !== 0
  ) {
    throw new Error('GlobalRootHistory epochRing[epochCursor] superRoot mismatch');
  }
  if (typeof stableEntry.slot !== 'bigint' || stableEntry.slot !== history.stableSlot) {
    throw new Error('GlobalRootHistory epochRing[epochCursor] slot mismatch');
  }
  verifyRootSnapshotIntegrity(history.latestSuperRoot, history.latestLaneRoots);
  verifyRootSnapshotIntegrity(history.stableSuperRoot, history.stableLaneRoots);
  for (let l = 0; l < NUM_LANES; l++) {
    const lc = history.latestLaneCounts[l]!;
    const sc = history.stableLaneCounts[l]!;
    const lr = history.latestLaneRoots[l]!;
    const sr = history.stableLaneRoots[l]!;
    if ((lc === 0n) !== (compareBytes32(lr, ZERO_LANE_ROOT_BE) === 0)) {
      throw new Error(
        `GlobalRootHistory latestLaneRoots[${l}] must equal ZERO_HASHES_4ARY[18] iff count is 0`,
      );
    }
    if ((sc === 0n) !== (compareBytes32(sr, ZERO_LANE_ROOT_BE) === 0)) {
      throw new Error(
        `GlobalRootHistory stableLaneRoots[${l}] must equal ZERO_HASHES_4ARY[18] iff count is 0`,
      );
    }
    if ((sc === lc) !== (compareBytes32(sr, lr) === 0)) {
      throw new Error(
        `GlobalRootHistory stableLaneRoots[${l}] must equal latestLaneRoots[${l}] iff counts match`,
      );
    }
  }
}

/**
 * Strictly validate a `RootSnapshotChoice`: runtime shape, ring kind/index bounds, u64 `slot`,
 * non-zero canonical BN254 `Fr` `superRoot` & `laneRoots`, `computeSuperRoot4Ary(laneRoots) === superRoot`,
 * `laneCounts[l]` in `0n..=MAX_LEAVES_PER_LANE`, and `laneCounts[l] === 0n <=> laneRoots[l] === ZERO_HASHES_4ARY[18]`.
 */
export function validateRootSnapshotChoice(snapshot: RootSnapshotChoice): void {
  if (!snapshot || typeof snapshot !== 'object') {
    throw new RangeError('RootSnapshotChoice must be an object');
  }
  if (snapshot.ringKind === ROOT_RING_SLOT) {
    if (!Number.isInteger(snapshot.ringIdx) || snapshot.ringIdx < 0 || snapshot.ringIdx >= SLOT_RING_LEN) {
      throw new RangeError(
        `Invalid RootSnapshotChoice ringIdx=${String(snapshot.ringIdx)} for ROOT_RING_SLOT`,
      );
    }
  } else if (snapshot.ringKind === ROOT_RING_EPOCH) {
    if (!Number.isInteger(snapshot.ringIdx) || snapshot.ringIdx < 0 || snapshot.ringIdx >= EPOCH_RING_LEN) {
      throw new RangeError(
        `Invalid RootSnapshotChoice ringIdx=${String(snapshot.ringIdx)} for ROOT_RING_EPOCH`,
      );
    }
  } else {
    throw new RangeError(`Invalid RootSnapshotChoice ringKind=${String(snapshot.ringKind)}`);
  }
  if (typeof snapshot.slot !== 'bigint' || snapshot.slot < 0n || snapshot.slot > U64_MAX) {
    throw new RangeError(`Invalid RootSnapshotChoice slot=${String(snapshot.slot)}`);
  }
  if (
    !(snapshot.superRoot instanceof Uint8Array) ||
    snapshot.superRoot.byteLength !== 32 ||
    isAllZero32(snapshot.superRoot)
  ) {
    throw new RangeError('RootSnapshotChoice superRoot must be a non-zero 32-byte root');
  }
  if (
    !Array.isArray(snapshot.laneRoots) ||
    snapshot.laneRoots.length !== NUM_LANES ||
    !Array.isArray(snapshot.laneCounts) ||
    snapshot.laneCounts.length !== NUM_LANES
  ) {
    throw new RangeError(`RootSnapshotChoice must have ${NUM_LANES} lanes`);
  }
  for (let l = 0; l < NUM_LANES; l++) {
    const lr = snapshot.laneRoots[l];
    if (!(lr instanceof Uint8Array) || lr.byteLength !== 32) {
      throw new RangeError(`RootSnapshotChoice laneRoots[${l}] must be 32 bytes`);
    }
    const c = snapshot.laneCounts[l];
    if (typeof c !== 'bigint' || c < 0n || c > MAX_LEAVES_PER_LANE) {
      throw new RangeError(`RootSnapshotChoice laneCounts[${l}] out of range: ${String(c)}`);
    }
  }
  verifyRootSnapshotIntegrity(snapshot.superRoot, snapshot.laneRoots);
  for (let l = 0; l < NUM_LANES; l++) {
    if ((snapshot.laneCounts[l]! === 0n) !== (compareBytes32(snapshot.laneRoots[l]!, ZERO_LANE_ROOT_BE) === 0)) {
      throw new Error(
        `RootSnapshotChoice laneRoots[${l}] must equal ZERO_HASHES_4ARY[18] iff count is 0`,
      );
    }
  }
}

/**
 * Fetch and strictly validate `GlobalRootHistory` using a `finalized`-first + `confirmed`-fallback
 * strategy:
 * - Reads `finalized` first for maximum reorg-proof proving stability (`ROOT_RING_EPOCH` when
 *   covered, else `ROOT_RING_SLOT`).
 * - Seamlessly falls back to `confirmed` when a freshly deposited note in `requiredNotes` is not
 *   yet included in the `finalized` root history (enabling instant 0-slot spendability).
 */
export async function fetchGlobalRootHistory(params: {
  poolId?: number;
  programId?: string;
  fetchFinalized?: AccountBatchFetcher;
  fetchConfirmed?: AccountBatchFetcher;
  rpcUrl?: string;
  requiredNotes?: ReadonlyArray<{ laneId: number; leafIndex: bigint }>;
}): Promise<{
  history: DecodedGlobalRootHistory;
  snapshot: RootSnapshotChoice;
  commitment: 'finalized' | 'confirmed';
}> {
  const poolId = params.poolId ?? 0;
  if (!Number.isInteger(poolId) || poolId < 0 || poolId > U32_MAX) {
    throw new RangeError(`Invalid poolId ${poolId}`);
  }
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const requiredNotes = params.requiredNotes ?? [];
  for (const n of requiredNotes) {
    if (!Number.isInteger(n.laneId) || n.laneId < 0 || n.laneId >= NUM_LANES) {
      throw new RangeError(`Invalid requiredNotes laneId ${n.laneId}`);
    }
    if (typeof n.leafIndex !== 'bigint' || n.leafIndex < 0n) {
      throw new RangeError(`Invalid requiredNotes leafIndex ${String(n.leafIndex)}`);
    }
  }

  const fetchFinalized =
    params.fetchFinalized ??
    (params.rpcUrl ? createSolanaRpcBatchFetcher(params.rpcUrl, 'finalized') : undefined);
  const fetchConfirmed =
    params.fetchConfirmed ??
    (params.rpcUrl ? createSolanaRpcBatchFetcher(params.rpcUrl, 'confirmed') : undefined);
  if (!fetchFinalized && !fetchConfirmed) {
    throw new Error('fetchGlobalRootHistory requires rpcUrl or fetchFinalized/fetchConfirmed');
  }

  const rootsAddr = deriveRootsPdaSync(poolId, programId).address;
  const decodeAndSelect = (raw: Uint8Array): { history: DecodedGlobalRootHistory; snapshot: RootSnapshotChoice | null } => {
    const history = decodeGlobalRootHistory(raw);
    validateGlobalRootHistory(history, poolId);
    const snapshot = selectRootSnapshotForNotes(history, requiredNotes);
    return { history, snapshot };
  };

  let finalizedHistory: DecodedGlobalRootHistory | null = null;
  let finalizedSlotFallback: {
    history: DecodedGlobalRootHistory;
    snapshot: RootSnapshotChoice;
  } | null = null;
  if (fetchFinalized) {
    const [raw] = await fetchFinalized([rootsAddr]);
    if (raw) {
      const { history, snapshot } = decodeAndSelect(raw);
      finalizedHistory = history;
      if (snapshot) {
        if (snapshot.ringKind === ROOT_RING_EPOCH) {
          return { history, snapshot, commitment: 'finalized' };
        }
        finalizedSlotFallback = { history, snapshot };
      }
    }
  }

  if (fetchConfirmed) {
    const [raw] = await fetchConfirmed([rootsAddr]);
    if (!raw) {
      if (finalizedSlotFallback) {
        return { ...finalizedSlotFallback, commitment: 'finalized' };
      }
      throw new Error(`GlobalRootHistory missing at ${rootsAddr}`);
    }
    const { history: confirmedHistory, snapshot: confirmedSnapshot } = decodeAndSelect(raw);
    if (!confirmedSnapshot) {
      if (finalizedSlotFallback) {
        return { ...finalizedSlotFallback, commitment: 'finalized' };
      }
      throw new Error('Required notes not yet included in GlobalRootHistory');
    }
    if (finalizedHistory) {
      let confirmedNotBehind =
        confirmedHistory.epochInterval === finalizedHistory.epochInterval &&
        confirmedHistory.latestSlot >= finalizedHistory.latestSlot &&
        confirmedHistory.stableSlot >= finalizedHistory.stableSlot;
      let confirmedStrictlyAhead = confirmedHistory.latestSlot > finalizedHistory.latestSlot;
      for (let l = 0; l < NUM_LANES; l++) {
        const confLatest = confirmedHistory.latestLaneCounts[l]!;
        const finLatest = finalizedHistory.latestLaneCounts[l]!;
        const confStable = confirmedHistory.stableLaneCounts[l]!;
        const finStable = finalizedHistory.stableLaneCounts[l]!;
        const confLatestRoot = confirmedHistory.latestLaneRoots[l]!;
        const finLatestRoot = finalizedHistory.latestLaneRoots[l]!;
        const confStableRoot = confirmedHistory.stableLaneRoots[l]!;
        const finStableRoot = finalizedHistory.stableLaneRoots[l]!;
        if (
          confLatest < finLatest ||
          confStable < finStable ||
          (confLatest === finLatest && compareBytes32(confLatestRoot, finLatestRoot) !== 0) ||
          (confStable === finStable && compareBytes32(confStableRoot, finStableRoot) !== 0) ||
          (confStable === finLatest && compareBytes32(confStableRoot, finLatestRoot) !== 0) ||
          (confLatest === finStable && compareBytes32(confLatestRoot, finStableRoot) !== 0)
        ) {
          confirmedNotBehind = false;
        }
        if (confLatest > finLatest) {
          confirmedStrictlyAhead = true;
        }
      }
      if (finalizedSlotFallback) {
        const finChoice = finalizedSlotFallback.snapshot;
        const confirmedSlotEntry = confirmedHistory.slotRing[finChoice.ringIdx];
        const slotEntryEvicted =
          !confirmedSlotEntry ||
          compareBytes32(confirmedSlotEntry.superRoot, finChoice.superRoot) !== 0;
        const upgradeToConfirmed =
          confirmedNotBehind &&
          confirmedStrictlyAhead &&
          (confirmedSnapshot.ringKind === ROOT_RING_EPOCH ||
            (confirmedSnapshot.ringKind === ROOT_RING_SLOT &&
              (confirmedSnapshot.slot > finChoice.slot ||
                confirmedSnapshot.ringIdx !== finChoice.ringIdx ||
                slotEntryEvicted)));
        if (upgradeToConfirmed) {
          return {
            history: confirmedHistory,
            snapshot: confirmedSnapshot,
            commitment: 'confirmed',
          };
        }
        return { ...finalizedSlotFallback, commitment: 'finalized' };
      }
      if (!confirmedNotBehind) {
        throw new Error('Confirmed GlobalRootHistory lags behind finalized snapshot');
      }
    }
    return {
      history: confirmedHistory,
      snapshot: confirmedSnapshot,
      commitment: 'confirmed',
    };
  }

  if (finalizedSlotFallback) {
    return { ...finalizedSlotFallback, commitment: 'finalized' };
  }

  throw new Error(
    finalizedHistory
      ? 'Required notes not yet included in finalized GlobalRootHistory'
      : `GlobalRootHistory missing at ${rootsAddr}`,
  );
}

export interface ReconstructedWitnessResult {
  roots: DecodedGlobalRootHistory | null;
  snapshot: RootSnapshotChoice;
  rootRingKind: number;
  rootRingIdx: number;
  superRoot: bigint;
  snapshotSlot: bigint;
  laneRoots: Uint8Array[];
  laneCounts: bigint[];
  path: MerklePath4Ary;
}

export interface ReconstructedWitnessesBatchResult {
  roots: DecodedGlobalRootHistory | null;
  snapshot: RootSnapshotChoice;
  rootRingKind: number;
  rootRingIdx: number;
  superRoot: bigint;
  snapshotSlot: bigint;
  laneRoots: Uint8Array[];
  laneCounts: bigint[];
  paths: MerklePath4Ary[];
}

/**
 * Reconstruct 4-ary Depth-20 Merkle witnesses for one or more notes in a SINGLE uniform,
 * decoy-padded `getMultipleAccounts` batch against `GlobalRootHistory` (`deriveRootsPdaSync(poolId)`),
 * matching Rust `crates/client/src/scanner.rs::reconstruct_witness_for_notes_with_batch` bit-for-bit.
 *
 * Supports multi-note snapshot selection (`allInputNotes` or pre-selected `rootSnapshot`) so
 * 2-input `Transact` / `ExecViaEscrow` and multi-instruction batches all prove against the exact
 * same `(rootRingKind, rootRingIdx, superRoot)`.
 *
 * In default `'strict'` mode, eliminates `laneId`, input-count, and pinpoint-spend correlation:
 * - Requires a 32-byte `decoyKey` derived from `nk` (preventing fresh-key retry intersection).
 * - Fetches ALL active lanes' `SubtreeRootPage`s uniformly (never capped by `neededSrPages`).
 * - Fetches ALL active lanes' unsealed frontier `SubtreePage`s uniformly across all active lanes.
 * - Fetches `min(16 * buckets, totalSealed)` sealed `SubtreePage`s via Rendezvous (HRW) hashing
 *   with order-independent decoy scope so retries stay identical while distinct spends use independent decoys.
 * - Canonically sorts the combined batch by 32-byte PDA address, fetches in 100-account chunks,
 *   and uniformly validates EVERY fetched page (both target AND decoy/non-target lanes) so an
 *   adversarial RPC dropping half the batch cannot learn which lane or page is the user's.
 * - Verifies `computeMerkleRoot4Ary(path, targetLeaf) === superRoot` before returning.
 */
export async function reconstructWitnessesForNotes(params: {
  fetchBatch: AccountBatchFetcher;
  poolId: number;
  notes: ReadonlyArray<{ laneId: number; leafIndex: bigint }>;
  allInputNotes?: ReadonlyArray<{ laneId: number; leafIndex: bigint }>;
  rootSnapshot?: RootSnapshotChoice;
  rootHistory?: DecodedGlobalRootHistory;
  programId?: string;
  privacyMode?: SyncPrivacyMode;
  nk?: Uint8Array;
  decoyEpochBucket?: bigint;
}): Promise<ReconstructedWitnessesBatchResult> {
  if (!params || typeof params !== 'object') {
    throw new RangeError('reconstructWitnessesForNotes params must be an object');
  }
  if (!Array.isArray(params.notes) || params.notes.length === 0) {
    throw new RangeError('reconstructWitnessesForNotes requires a non-empty notes array');
  }
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const privacyMode: SyncPrivacyMode =
    params.privacyMode === undefined ? 'strict' : params.privacyMode;
  if (privacyMode !== 'strict' && privacyMode !== 'fast') {
    throw new RangeError(`Invalid privacyMode: ${String(privacyMode)}`);
  }
  if (!Number.isInteger(params.poolId) || params.poolId < 0 || params.poolId > U32_MAX) {
    throw new RangeError(`Invalid poolId ${params.poolId}`);
  }
  for (const n of params.notes) {
    if (!n || typeof n !== 'object') {
      throw new RangeError('Each note must be an object with laneId and leafIndex');
    }
    if (!Number.isInteger(n.laneId) || n.laneId < 0 || n.laneId >= NUM_LANES) {
      throw new RangeError(`Invalid laneId ${String(n.laneId)}`);
    }
    if (typeof n.leafIndex !== 'bigint' || n.leafIndex < 0n) {
      throw new RangeError(`Invalid leafIndex ${String(n.leafIndex)}`);
    }
  }
  if (params.allInputNotes) {
    for (const n of params.allInputNotes) {
      if (!Number.isInteger(n.laneId) || n.laneId < 0 || n.laneId >= NUM_LANES) {
        throw new RangeError(`Invalid allInputNotes laneId ${n.laneId}`);
      }
      if (typeof n.leafIndex !== 'bigint' || n.leafIndex < 0n) {
        throw new RangeError(`Invalid allInputNotes leafIndex ${String(n.leafIndex)}`);
      }
    }
  }
  if (params.rootSnapshot !== undefined) {
    validateRootSnapshotChoice(params.rootSnapshot);
  }
  if (
    params.decoyEpochBucket !== undefined &&
    (typeof params.decoyEpochBucket !== 'bigint' ||
      params.decoyEpochBucket < 0n ||
      params.decoyEpochBucket > U64_MAX)
  ) {
    throw new RangeError(`Invalid decoyEpochBucket: ${String(params.decoyEpochBucket)}`);
  }
  let decoyKey: Uint8Array | null = null;
  if (privacyMode === 'strict') {
    if (!(params.nk instanceof Uint8Array) || params.nk.byteLength !== 32) {
      throw new RangeError(
        "reconstructWitness requires a 32-byte Uint8Array nk in 'strict' mode (use privacyMode: 'fast' for trusted/local RPCs)",
      );
    }
    decoyKey = deriveDecoyKey(params.nk);
  }

  try {
  const subSize = BigInt(SUBTREE_LEAVES);
  const srSize = BigInt(SUBROOTS_PER_PAGE);

  let roots: DecodedGlobalRootHistory | null = params.rootHistory ?? null;
  let chosen: RootSnapshotChoice;
  const notesToCover: Array<{ laneId: number; leafIndex: bigint }> = [
    ...params.notes,
    ...(params.allInputNotes ?? []),
  ];

  if (params.rootSnapshot !== undefined) {
    if (params.rootHistory !== undefined) {
      validateGlobalRootHistory(params.rootHistory, params.poolId);
      const ringEntries =
        params.rootSnapshot.ringKind === ROOT_RING_SLOT
          ? params.rootHistory.slotRing
          : params.rootHistory.epochRing;
      const ringEntry = ringEntries[params.rootSnapshot.ringIdx];
      let rootMatches =
        Boolean(ringEntry) &&
        ringEntry!.slot === params.rootSnapshot.slot &&
        ringEntry!.superRoot.byteLength === params.rootSnapshot.superRoot.byteLength;
      if (rootMatches) {
        for (let i = 0; i < ringEntry!.superRoot.byteLength; i++) {
          if (ringEntry!.superRoot[i] !== params.rootSnapshot.superRoot[i]) {
            rootMatches = false;
            break;
          }
        }
      }
      if (!rootMatches) {
        throw new Error(
          'Supplied rootSnapshot is stale or mismatched against supplied rootHistory ring entry',
        );
      }
    }
    chosen = params.rootSnapshot;
    for (const n of notesToCover) {
      if (n.leafIndex >= chosen.laneCounts[n.laneId]!) {
        throw new Error('leafIdx >= snapshot lane count');
      }
    }
  } else {
    if (params.rootHistory === undefined) {
      const rootsAddr = deriveRootsPdaSync(params.poolId, programId).address;
      const [rootsRaw] = await params.fetchBatch([rootsAddr]);
      if (!rootsRaw) throw new Error(`GlobalRootHistory missing at ${rootsAddr}`);
      roots = decodeGlobalRootHistory(rootsRaw);
    }
    validateGlobalRootHistory(roots as DecodedGlobalRootHistory, params.poolId);
    const selected = selectRootSnapshotForNotes(roots as DecodedGlobalRootHistory, notesToCover);
    if (!selected) {
      throw new Error('leafIdx >= GlobalRootHistory lane count');
    }
    chosen = selected;
  }

  for (const n of params.notes) {
    if (n.leafIndex >= chosen.laneCounts[n.laneId]!) {
      throw new Error('leafIdx >= snapshot lane count');
    }
  }

  const snapLaneRootsFr = chosen.laneRoots.map((b) => frFromBeBytesStrict(b));
  const superRoot = frFromBeBytesStrict(chosen.superRoot);
  if (computeSuperRoot4Ary(snapLaneRootsFr) !== superRoot) {
    throw new Error('Reconstructed Merkle root mismatch');
  }

  if (privacyMode === 'strict') {
    let totalSrPages = 0;
    for (let l = 0; l < NUM_LANES; l++) {
      const laneSealed = chosen.laneCounts[l]! / subSize;
      if (laneSealed > 0n) {
        totalSrPages += Math.ceil(Number(laneSealed) / SUBROOTS_PER_PAGE);
      }
    }
    if (totalSrPages > MAX_WITNESS_SR_PAGES) {
      throw new RangeError(
        `Root snapshot requires ${totalSrPages} SubtreeRootPages across active lanes (exceeds witness bound ${MAX_WITNESS_SR_PAGES})`,
      );
    }
  }

  const srExpected = new Map<string, { laneId: number; rootPageSeq: bigint; expectedMin: number }>();
  const subExpected = new Map<string, { laneId: number; pageSeq: bigint; expectedMin: number }>();
  const seenTargetLanes = new Set<number>();
  let targetSrPagesBound = 0;

  for (const n of params.notes) {
    const snapCount = chosen.laneCounts[n.laneId]!;
    const targetPageIdx = n.leafIndex / subSize;
    const frontierPageIdx = snapCount / subSize;
    const frontierRem = Number(snapCount % subSize);

    if (!seenTargetLanes.has(n.laneId)) {
      seenTargetLanes.add(n.laneId);
      const neededSrPages = Math.ceil(Number(frontierPageIdx) / SUBROOTS_PER_PAGE);
      targetSrPagesBound += neededSrPages;
      if (targetSrPagesBound > MAX_WITNESS_SR_PAGES) {
        throw new RangeError(
          `Root snapshot requires ${targetSrPagesBound} SubtreeRootPages (exceeds witness bound ${MAX_WITNESS_SR_PAGES})`,
        );
      }
      for (let rp = 0; rp < neededSrPages; rp++) {
        const rpBig = BigInt(rp);
        const rem = frontierPageIdx - rpBig * srSize;
        const expectedMin = Number(rem < srSize ? rem : srSize);
        const addr = deriveSubrootPdaSync(params.poolId, n.laneId, rpBig, programId).address;
        if (!srExpected.has(addr)) {
          srExpected.set(addr, { laneId: n.laneId, rootPageSeq: rpBig, expectedMin });
        }
      }
    }

    const targetSubAddr = deriveSubtreePdaSync(
      params.poolId,
      n.laneId,
      targetPageIdx,
      programId,
    ).address;
    const targetExpectedMin = targetPageIdx < frontierPageIdx ? SUBTREE_LEAVES : frontierRem;
    const prevTarget = subExpected.get(targetSubAddr);
    subExpected.set(targetSubAddr, {
      laneId: n.laneId,
      pageSeq: targetPageIdx,
      expectedMin: prevTarget ? Math.max(prevTarget.expectedMin, targetExpectedMin) : targetExpectedMin,
    });

    if (frontierRem > 0 && frontierPageIdx !== targetPageIdx) {
      const frontierSubAddr = deriveSubtreePdaSync(
        params.poolId,
        n.laneId,
        frontierPageIdx,
        programId,
      ).address;
      const prevF = subExpected.get(frontierSubAddr);
      subExpected.set(frontierSubAddr, {
        laneId: n.laneId,
        pageSeq: frontierPageIdx,
        expectedMin: prevF ? Math.max(prevF.expectedMin, frontierRem) : frontierRem,
      });
    }
  }

  if (privacyMode === 'strict') {
    const sealedByLane: Array<{ laneId: number; sealedCount: bigint }> = [];
    const alreadySealed = new Set<string>();
    for (const n of params.notes) {
      const frontierPageIdx = chosen.laneCounts[n.laneId]! / subSize;
      const targetPageIdx = n.leafIndex / subSize;
      if (targetPageIdx < frontierPageIdx) {
        alreadySealed.add(`${n.laneId}:${targetPageIdx.toString()}`);
      }
    }
    let totalSealed = 0n;

    for (let l = 0; l < NUM_LANES; l++) {
      const cnt = chosen.laneCounts[l]!;
      const laneSealed = cnt / subSize;
      const laneFrontierRem = Number(cnt % subSize);
      sealedByLane.push({ laneId: l, sealedCount: laneSealed });
      totalSealed += laneSealed;

      if (laneSealed > 0n) {
        const laneSrPages = Math.ceil(Number(laneSealed) / SUBROOTS_PER_PAGE);
        for (let rp = 0; rp < laneSrPages; rp++) {
          const rpBig = BigInt(rp);
          const rem = laneSealed - rpBig * srSize;
          const expectedMin = Number(rem < srSize ? rem : srSize);
          const addr = deriveSubrootPdaSync(params.poolId, l, rpBig, programId).address;
          if (!srExpected.has(addr)) {
            srExpected.set(addr, { laneId: l, rootPageSeq: rpBig, expectedMin });
          }
        }
      }

      if (laneFrontierRem > 0) {
        const addr = deriveSubtreePdaSync(params.poolId, l, laneSealed, programId).address;
        if (!subExpected.has(addr)) {
          subExpected.set(addr, {
            laneId: l,
            pageSeq: laneSealed,
            expectedMin: laneFrontierRem,
          });
        }
      }
    }

    if (totalSealed > 0n) {
      const buckets = Math.max(1, Math.ceil(alreadySealed.size / STRICT_DECOY_SEALED_SUBTREE_TARGET));
      const desiredBig = BigInt(buckets * STRICT_DECOY_SEALED_SUBTREE_TARGET);
      const targetSealed = Number(totalSealed < desiredBig ? totalSealed : desiredBig);
      const epochBucket = params.decoyEpochBucket ?? 0n;
      const witnessScope = makeWitnessDecoyScopeForNotes(params.notes, subSize);
      const decoys =
        totalSealed <= BigInt(MAX_HRW_SEALED_SUBTREES)
          ? selectHrwSealedDecoys({
              decoyKey: decoyKey!,
              scope: witnessScope,
              epochBucket,
              sealedByLane,
              alreadySelected: alreadySealed,
              targetSealed,
            })
          : selectLargePoolHrwSealedDecoys({
              decoyKey: decoyKey!,
              scope: witnessScope,
              epochBucket,
              sealedByLane,
              alreadySelected: alreadySealed,
              targetSealed,
            });
      for (const d of decoys) {
        const addr = deriveSubtreePdaSync(params.poolId, d.laneId, d.pageSeq, programId).address;
        if (!subExpected.has(addr)) {
          subExpected.set(addr, {
            laneId: d.laneId,
            pageSeq: d.pageSeq,
            expectedMin: SUBTREE_LEAVES,
          });
        }
      }
    }
  }

  // Canonical public 32-byte PDA order: reveals 0 bits of target vs decoy vs frontier roles
  // and 0 bits of `nk` / `decoyKey`, while staying 100% deterministic across retries.
  const addrsWithBytes = [...srExpected.keys(), ...subExpected.keys()]
    .map((addr) => ({ addr, bytes: base58Decode(addr) }))
    .sort((a, b) => compareBytes32(a.bytes, b.bytes));
  const addrs = addrsWithBytes.map((x) => x.addr);

  const rawByAddr = new Map<string, Uint8Array | null>();
  for (let off = 0; off < addrs.length; off += RPC_BATCH_CHUNK) {
    const chunk = addrs.slice(off, off + RPC_BATCH_CHUNK);
    const raws = await params.fetchBatch(chunk);
    for (let i = 0; i < chunk.length; i++) {
      rawByAddr.set(chunk[i]!, raws[i] ?? null);
    }
  }

  const decodedSrFrByKey = new Map<string, bigint[]>();
  const decodedSubFrByKey = new Map<string, bigint[]>();
  for (const addr of addrs) {
    const srExp = srExpected.get(addr);
    if (srExp) {
      const srRaw = rawByAddr.get(addr);
      if (!srRaw) throw new Error('SubtreeRootPage missing');
      const sr = decodeSubtreeRootPage(srRaw);
      if (
        sr.poolId !== params.poolId ||
        sr.laneId !== srExp.laneId ||
        sr.rootPageSeq !== srExp.rootPageSeq
      ) {
        throw new Error('SubtreeRootPage header mismatch');
      }
      if (sr.count < srExp.expectedMin) {
        throw new Error('SubtreeRootPage truncated');
      }
      decodedSrFrByKey.set(
        `${srExp.laneId}:${srExp.rootPageSeq.toString()}`,
        sr.roots.map((b) => frFromBeBytesStrict(b)),
      );
      continue;
    }
    const subExp = subExpected.get(addr);
    if (subExp) {
      const subRaw = rawByAddr.get(addr);
      if (!subRaw) throw new Error('SubtreePage missing');
      const sub = decodeSubtreePage(subRaw);
      if (
        sub.poolId !== params.poolId ||
        sub.laneId !== subExp.laneId ||
        sub.pageSeq !== subExp.pageSeq
      ) {
        throw new Error('SubtreePage header mismatch');
      }
      if (sub.count < subExp.expectedMin) {
        throw new Error('SubtreePage truncated');
      }
      decodedSubFrByKey.set(
        `${subExp.laneId}:${subExp.pageSeq.toString()}`,
        sub.leaves.map((b) => frFromBeBytesStrict(b)),
      );
    }
  }

  if (privacyMode === 'strict') {
    for (const subExp of subExpected.values()) {
      const laneSealed = chosen.laneCounts[subExp.laneId]! / subSize;
      if (subExp.pageSeq < laneSealed) {
        const leavesFr = decodedSubFrByKey.get(`${subExp.laneId}:${subExp.pageSeq.toString()}`);
        const srSeq = subExp.pageSeq / srSize;
        const srSlot = Number(subExp.pageSeq % srSize);
        const srRootsFr = decodedSrFrByKey.get(`${subExp.laneId}:${srSeq.toString()}`);
        if (
          !leavesFr ||
          leavesFr.length < SUBTREE_LEAVES ||
          !srRootsFr ||
          srSlot >= srRootsFr.length
        ) {
          throw new Error('Reconstructed Merkle root mismatch');
        }
        if (computeSubtree256Root(leavesFr, SUBTREE_LEAVES) !== srRootsFr[srSlot]) {
          throw new Error('Reconstructed Merkle root mismatch');
        }
      }
    }

    for (let l = 0; l < NUM_LANES; l++) {
      const cnt = chosen.laneCounts[l]!;
      if (cnt === 0n) {
        if (snapLaneRootsFr[l] !== ZERO_HASHES_4ARY[LANE_DEPTH_4ARY]) {
          throw new Error('Reconstructed Merkle root mismatch');
        }
        continue;
      }
      const laneSealed = cnt / subSize;
      const laneFrontierRem = Number(cnt % subSize);
      const laneSrPages = Math.ceil(Number(laneSealed) / SUBROOTS_PER_PAGE);
      const laneFinalizedRoots: bigint[] = [];
      for (let rp = 0; rp < laneSrPages; rp++) {
        const srRootsFr = decodedSrFrByKey.get(`${l}:${rp}`);
        if (!srRootsFr) throw new Error('SubtreeRootPage missing');
        for (const r of srRootsFr) {
          if (laneFinalizedRoots.length === Number(laneSealed)) break;
          laneFinalizedRoots.push(r);
        }
      }
      if (laneFinalizedRoots.length !== Number(laneSealed)) {
        throw new Error('SubtreeRootPage missing finalized roots');
      }
      const laneFrontierLeaves =
        laneFrontierRem > 0
          ? decodedSubFrByKey.get(`${l}:${laneSealed.toString()}`)
          : undefined;
      const computedLaneRoot = computeLaneRootFromSubrootsAndFrontier(
        laneFinalizedRoots,
        laneFrontierLeaves,
        laneFrontierRem,
      );
      if (computedLaneRoot !== snapLaneRootsFr[l]) {
        throw new Error('Reconstructed Merkle root mismatch');
      }
    }
  }

  const paths: MerklePath4Ary[] = [];
  for (const n of params.notes) {
    const snapCount = chosen.laneCounts[n.laneId]!;
    const targetPageIdx = n.leafIndex / subSize;
    const targetOffset = Number(n.leafIndex % subSize);
    const frontierPageIdx = snapCount / subSize;
    const frontierRem = Number(snapCount % subSize);
    const neededSrPages = Math.ceil(Number(frontierPageIdx) / SUBROOTS_PER_PAGE);

    const finalizedRoots: bigint[] = [];
    for (let rp = 0; rp < neededSrPages; rp++) {
      const srRootsFr = decodedSrFrByKey.get(`${n.laneId}:${rp}`);
      if (!srRootsFr) throw new Error('SubtreeRootPage missing');
      for (const r of srRootsFr) {
        if (finalizedRoots.length === Number(frontierPageIdx)) break;
        finalizedRoots.push(r);
      }
    }
    if (finalizedRoots.length !== Number(frontierPageIdx)) {
      throw new Error('SubtreeRootPage missing finalized roots');
    }

    const targetLeaves = decodedSubFrByKey.get(`${n.laneId}:${targetPageIdx.toString()}`);
    const targetExpectedMin = targetPageIdx < frontierPageIdx ? SUBTREE_LEAVES : frontierRem;
    if (!targetLeaves) throw new Error('SubtreePage missing');
    if (targetLeaves.length < targetExpectedMin || targetOffset >= targetExpectedMin) {
      throw new Error('SubtreePage truncated');
    }

    let frontierLeaves: bigint[] | undefined;
    if (frontierRem > 0) {
      frontierLeaves = decodedSubFrByKey.get(`${n.laneId}:${frontierPageIdx.toString()}`);
      if (!frontierLeaves) throw new Error('SubtreePage missing');
      if (frontierLeaves.length < frontierRem) {
        throw new Error('SubtreePage truncated');
      }
    }

    const path = buildHistoricalWitness4Ary({
      laneId: n.laneId,
      targetLeafIdx: n.leafIndex,
      laneRoots: snapLaneRootsFr,
      laneLeafCount: snapCount,
      finalizedSubtreeRoots: finalizedRoots,
      targetPageLeaves: targetLeaves,
      frontierPageLeaves: frontierLeaves,
    });
    if (computeMerkleRoot4Ary(path, targetLeaves[targetOffset]!) !== superRoot) {
      throw new Error('Reconstructed Merkle root mismatch');
    }
    paths.push(path);
  }

  return {
    roots,
    snapshot: chosen,
    rootRingKind: chosen.ringKind,
    rootRingIdx: chosen.ringIdx,
    superRoot,
    snapshotSlot: chosen.slot,
    laneRoots: chosen.laneRoots,
    laneCounts: chosen.laneCounts,
    paths,
  };
  } finally {
    decoyKey?.fill(0);
  }
}

/**
 * Reconstruct a 4-ary Depth-20 Merkle witness for a single note (thin wrapper around
 * `reconstructWitnessesForNotes`). For multi-note spends, prefer calling
 * `reconstructWitnessesForNotes` directly so all inputs share ONE decoy-padded RPC batch.
 */
export async function reconstructWitness(params: {
  fetchBatch: AccountBatchFetcher;
  poolId: number;
  laneId: number;
  leafIdx: bigint;
  allInputNotes?: ReadonlyArray<{ laneId: number; leafIndex: bigint }>;
  rootSnapshot?: RootSnapshotChoice;
  rootHistory?: DecodedGlobalRootHistory;
  programId?: string;
  privacyMode?: SyncPrivacyMode;
  nk?: Uint8Array;
  decoyEpochBucket?: bigint;
}): Promise<ReconstructedWitnessResult> {
  if (!params || typeof params !== 'object') {
    throw new RangeError('reconstructWitness params must be an object');
  }
  const batch = await reconstructWitnessesForNotes({
    fetchBatch: params.fetchBatch,
    poolId: params.poolId,
    notes: [{ laneId: params.laneId, leafIndex: params.leafIdx }],
    allInputNotes: params.allInputNotes,
    rootSnapshot: params.rootSnapshot,
    rootHistory: params.rootHistory,
    programId: params.programId,
    privacyMode: params.privacyMode,
    nk: params.nk,
    decoyEpochBucket: params.decoyEpochBucket,
  });
  return {
    roots: batch.roots,
    snapshot: batch.snapshot,
    rootRingKind: batch.rootRingKind,
    rootRingIdx: batch.rootRingIdx,
    superRoot: batch.superRoot,
    snapshotSlot: batch.snapshotSlot,
    laneRoots: batch.laneRoots,
    laneCounts: batch.laneCounts,
    path: batch.paths[0]!,
  };
}

export interface ScanRecentNotesTipParams {
  fetchBatch: AccountBatchFetcher;
  store: CompactWalletStore;
  fvk: FullViewingKey;
  poolId: number;
  programId?: string;
}

export interface ScanRecentNotesTipResult {
  pool: DecodedPoolState;
  lanes: DecodedLaneHeader[];
  discoveredNotes: number;
  scannedPages: number;
  /**
   * `true` when any active lane has crossed a subtree boundary (missing `SubtreeRootPage`s),
   * has an unscanned memo gap before its tip `MemoPage`, or returned lagging/missing tip pages —
   * callers should run `syncCompactStoreWithRpc` to catch up cleanly.
   */
  needsFullSync: boolean;
}

/**
 * Low-latency privacy-preserving tip scanner: fetches `PoolState` + all 16 `LaneTreeState`
 * PDAs in ONE atomic `getMultipleAccounts` batch (`17` accounts), then in ONE uniform
 * canonically-sorted `getMultipleAccounts` batch (`<= 48` accounts for 16 lanes, `< 100`
 * RPC batch cap) fetches the active tip `MemoPage` and active tip `SubtreePage`(s) across ALL
 * `activeLanes` (zero single-lane leakage).
 *
 * Cryptographically authenticates every fetched tip `SubtreePage` against `LaneTreeState.currentRoot`
 * (recomputing the lane root from `store.lanes[l].finalizedSubroots` + fetched tip leaves) BEFORE
 * mutating `store.notes` or any lane state. Refuses to advance `nextMemoLeaf` over any preceding
 * unscanned gap, and marks `needsFullSync: true` without mutating any lane that has crossed a
 * subtree boundary behind `store.lanes[l].finalizedSubroots`.
 */
export async function scanRecentNotesTip(
  params: ScanRecentNotesTipParams,
): Promise<ScanRecentNotesTipResult> {
  if (!params || typeof params !== 'object') {
    throw new RangeError('scanRecentNotesTip params must be an object');
  }
  if (typeof params.fetchBatch !== 'function') {
    throw new RangeError('scanRecentNotesTip requires a fetchBatch function');
  }
  if (
    !params.store ||
    typeof params.store !== 'object' ||
    !Array.isArray(params.store.lanes) ||
    params.store.lanes.length !== NUM_LANES
  ) {
    throw new RangeError(
      `scanRecentNotesTip requires a valid CompactWalletStore with ${NUM_LANES} lanes`,
    );
  }
  if (!Number.isInteger(params.poolId) || params.poolId < 0 || params.poolId > U32_MAX) {
    throw new RangeError(`Invalid poolId: ${String(params.poolId)}`);
  }
  if (params.poolId !== params.store.poolId) {
    throw new RangeError(
      `scanRecentNotesTip poolId mismatch: params.poolId=${params.poolId} !== store.poolId=${params.store.poolId}`,
    );
  }
  if (
    !params.fvk ||
    typeof params.fvk !== 'object' ||
    !(params.fvk.viewSk instanceof Uint8Array) ||
    params.fvk.viewSk.byteLength !== 32 ||
    !(params.fvk.spendPk instanceof Uint8Array) ||
    params.fvk.spendPk.byteLength !== 32 ||
    !(params.fvk.nk instanceof Uint8Array) ||
    params.fvk.nk.byteLength !== 32
  ) {
    throw new RangeError(
      'scanRecentNotesTip requires fvk with 32-byte Uint8Array viewSk, spendPk, and nk',
    );
  }
  // Fail closed BEFORE any RPC calls on non-canonical `spendPk` or invalid/zero `nk`.
  frFromBeBytesStrict(params.fvk.spendPk);
  const selfMemoKey = deriveSelfMemoKey(params.fvk.nk);

  try {
    const programId = params.programId ?? AUDREN_PROGRAM_ID;
    const poolPda = derivePoolPdaSync(params.poolId, programId).address;
    const headerAddrs: string[] = [poolPda];
    for (let l = 0; l < NUM_LANES; l++) {
      headerAddrs.push(deriveLanePdaSync(params.poolId, l, programId).address);
    }
    const headerRaws = await params.fetchBatch(headerAddrs);
    if (!Array.isArray(headerRaws) || headerRaws.length !== headerAddrs.length) {
      throw new Error(
        `Phase 0 batch response length mismatch (expected ${headerAddrs.length}, got ${Array.isArray(headerRaws) ? headerRaws.length : String(headerRaws)})`,
      );
    }
    const poolRaw = headerRaws[0];
    if (!poolRaw) {
      throw new Error(`PoolState not found for Pool #${params.poolId}`);
    }
    const pool = decodePoolState(poolRaw);
    if (pool.poolId !== params.poolId) {
      throw new Error(
        `PoolState header mismatch: expected poolId=${params.poolId}, got ${pool.poolId}`,
      );
    }
    const activeLanes = Math.min(pool.activeLanes, NUM_LANES);
    if (activeLanes === 0) {
      return { pool, lanes: [], discoveredNotes: 0, scannedPages: 0, needsFullSync: false };
    }

    const lanes: DecodedLaneHeader[] = [];
    for (let l = 0; l < activeLanes; l++) {
      const raw = headerRaws[l + 1];
      if (!raw) throw new Error(`LaneTreeState missing for lane ${l}`);
      const laneHdr = decodeLaneHeader(raw);
      if (laneHdr.poolId !== params.poolId || laneHdr.laneId !== l) {
        throw new Error(
          `LaneTreeState header mismatch for lane ${l}: got pool=${laneHdr.poolId} lane=${laneHdr.laneId}`,
        );
      }
      lanes.push(laneHdr);
    }

    const hasAnyNewLeaves = lanes.some((laneHdr) => {
      const laneState = params.store.lanes[laneHdr.laneId]!;
      return laneHdr.nextLeaf > 0n && laneHdr.nextLeaf > laneState.nextMemoLeaf;
    });
    if (!hasAnyNewLeaves) {
      return { pool, lanes, discoveredNotes: 0, scannedPages: 0, needsFullSync: false };
    }

    const memoSize = BigInt(MEMO_NOTES_PER_PAGE);
    const subSize = BigInt(SUBTREE_LEAVES);

    type TipFetchEntry = {
      address: string;
      pubkeyBytes: Uint8Array;
      kind: 'memo' | 'sub';
      laneId: number;
      seq: bigint;
    };
    const fetchList: TipFetchEntry[] = [];

    for (const laneHdr of lanes) {
      if (laneHdr.nextLeaf === 0n) continue;
      const lastLeaf = laneHdr.nextLeaf - 1n;
      const memoSeq = lastLeaf / memoSize;
      const memoStartLeaf = memoSeq * memoSize;
      const subStartSeq = memoStartLeaf / subSize;
      const subEndSeq = lastLeaf / subSize;
      const memoAddr = deriveMemoPdaSync(params.poolId, laneHdr.laneId, memoSeq, programId).address;
      fetchList.push({
        address: memoAddr,
        pubkeyBytes: base58Decode(memoAddr),
        kind: 'memo',
        laneId: laneHdr.laneId,
        seq: memoSeq,
      });
      for (let s = subStartSeq; s <= subEndSeq; s++) {
        const subAddr = deriveSubtreePdaSync(params.poolId, laneHdr.laneId, s, programId).address;
        fetchList.push({
          address: subAddr,
          pubkeyBytes: base58Decode(subAddr),
          kind: 'sub',
          laneId: laneHdr.laneId,
          seq: s,
        });
      }
    }

    if (fetchList.length === 0) {
      return { pool, lanes, discoveredNotes: 0, scannedPages: 0, needsFullSync: false };
    }

    // Canonical 32-byte PDA sort order so RPC never learns lane priority or wallet focus.
    fetchList.sort((a, b) => compareBytes32(a.pubkeyBytes, b.pubkeyBytes));
    const fetchAddresses = fetchList.map((e) => e.address);
    const fetchedRaws = await params.fetchBatch(fetchAddresses);
    if (!Array.isArray(fetchedRaws) || fetchedRaws.length !== fetchAddresses.length) {
      throw new Error(
        `Tip batch response length mismatch (expected ${fetchAddresses.length}, got ${Array.isArray(fetchedRaws) ? fetchedRaws.length : String(fetchedRaws)})`,
      );
    }

    const memoPages = new Map<number, { seq: bigint; page: DecodedMemoPage }>();
    const subPages = new Map<string, Uint8Array[]>();
    for (let i = 0; i < fetchList.length; i++) {
      const entry = fetchList[i]!;
      const raw = fetchedRaws[i];
      if (!raw) continue;
      if (entry.kind === 'memo') {
        const page = decodeMemoPage(raw);
        if (
          page.poolId !== params.poolId ||
          page.laneId !== entry.laneId ||
          page.pageSeq !== entry.seq
        ) {
          throw new Error(
            `MemoPage header mismatch for lane ${entry.laneId} seq ${entry.seq.toString()}`,
          );
        }
        memoPages.set(entry.laneId, { seq: entry.seq, page });
      } else {
        const sub = decodeSubtreePage(raw);
        if (
          sub.poolId !== params.poolId ||
          sub.laneId !== entry.laneId ||
          sub.pageSeq !== entry.seq
        ) {
          throw new Error(
            `SubtreePage header mismatch for lane ${entry.laneId} seq ${entry.seq.toString()}`,
          );
        }
        subPages.set(`${entry.laneId}:${entry.seq.toString()}`, sub.leaves);
      }
    }

    // Phase 1: Cryptographically authenticate EVERY lane's tip SubtreePage(s) against
    // `LaneTreeState.currentRoot` BEFORE mutating `store.notes` or any lane state.
    let needsFullSync = false;
    type VerifiedLanePlan = {
      laneHdr: DecodedLaneHeader;
      tipMemo: { seq: bigint; page: DecodedMemoPage };
      tipSubSeq: bigint;
      countInTip: number;
      tipSubLeaves: Uint8Array[];
      tipSubrootFr: bigint;
      prevSubSeq: bigint | null;
      prevSubLeaves: Uint8Array[] | null;
      memoStartLeaf: bigint;
      maxLeaf: bigint;
    };
    const verifiedPlans: VerifiedLanePlan[] = [];

    for (const laneHdr of lanes) {
      const l = laneHdr.laneId;
      const laneState = params.store.lanes[l]!;
      if (laneHdr.nextLeaf === 0n || laneHdr.nextLeaf <= laneState.nextMemoLeaf) {
        continue;
      }

      const lastLeaf = laneHdr.nextLeaf - 1n;
      const tipSubSeq = lastLeaf / subSize;
      const countInTip = Number(laneHdr.nextLeaf - tipSubSeq * subSize);

      // Store has crossed a subtree boundary and is behind on SubtreeRootPages (or inconsistent frontier).
      if (
        BigInt(laneState.finalizedSubroots.length) !== tipSubSeq ||
        laneState.frontierSubSeq > tipSubSeq
      ) {
        needsFullSync = true;
        continue;
      }

      const tipMemo = memoPages.get(l);
      const tipSubLeaves = subPages.get(`${l}:${tipSubSeq.toString()}`);
      if (!tipMemo || !tipSubLeaves || tipSubLeaves.length < countInTip) {
        needsFullSync = true;
        continue;
      }

      const expectedLaneRootFr = frFromBeBytesStrict(laneHdr.currentRoot);
      const finalizedFr = laneState.finalizedSubroots.map((b) => frFromBeBytesStrict(b));
      const tipSubFr = tipSubLeaves.slice(0, countInTip).map((b) => frFromBeBytesStrict(b));
      const tipSubrootFr = computeSubtree256Root(tipSubFr, countInTip);
      const computedLaneRootFr = computeLaneRootFromSubrootsAndFrontier(
        [...finalizedFr, tipSubrootFr],
        undefined,
        0,
      );
      if (computedLaneRootFr !== expectedLaneRootFr) {
        throw new Error(
          `SubtreePage leaves failed LaneTreeState.currentRoot verification (lane ${l}, seq ${tipSubSeq.toString()})`,
        );
      }

      if (laneState.frontierSubSeq === tipSubSeq && laneState.frontierLeaves.length > 0) {
        const prefixLen = Math.min(countInTip, laneState.frontierLeaves.length);
        for (let k = 0; k < prefixLen; k++) {
          if (compareBytes32(tipSubLeaves[k]!, laneState.frontierLeaves[k]!) !== 0) {
            throw new Error(
              `SubtreePage leaves failed LaneTreeState.currentRoot verification: frontier prefix mismatch (lane ${l}, seq ${tipSubSeq.toString()})`,
            );
          }
        }
      }

      const memoStartLeaf = tipMemo.seq * memoSize;
      const subStartSeq = memoStartLeaf / subSize;
      let prevSubSeq: bigint | null = null;
      let prevSubLeaves: Uint8Array[] | null = null;
      if (subStartSeq < tipSubSeq) {
        prevSubSeq = subStartSeq;
        const candidatePrev = subPages.get(`${l}:${subStartSeq.toString()}`);
        if (candidatePrev) {
          if (candidatePrev.length !== SUBTREE_LEAVES) {
            throw new Error(
              `SubtreePage leaves failed LaneTreeState.currentRoot verification (lane ${l}, seq ${subStartSeq.toString()})`,
            );
          }
          const prevFr = candidatePrev.map((b) => frFromBeBytesStrict(b));
          const prevSubrootFr = computeSubtree256Root(prevFr, SUBTREE_LEAVES);
          if (prevSubrootFr !== finalizedFr[Number(subStartSeq)]!) {
            throw new Error(
              `SubtreePage leaves failed LaneTreeState.currentRoot verification (lane ${l}, seq ${subStartSeq.toString()})`,
            );
          }
          prevSubLeaves = candidatePrev;
        } else {
          needsFullSync = true;
        }
      }

      const maxLeaf =
        laneHdr.nextLeaf < memoStartLeaf + BigInt(tipMemo.page.entries.length)
          ? laneHdr.nextLeaf
          : memoStartLeaf + BigInt(tipMemo.page.entries.length);
      if (maxLeaf < laneHdr.nextLeaf || laneState.nextMemoLeaf < memoStartLeaf) {
        needsFullSync = true;
      }

      verifiedPlans.push({
        laneHdr,
        tipMemo,
        tipSubSeq,
        countInTip,
        tipSubLeaves,
        tipSubrootFr,
        prevSubSeq,
        prevSubLeaves,
        memoStartLeaf,
        maxLeaf,
      });
    }

    // Phase 2: All authenticated lanes verified cleanly — commit memos, frontier/sealed state, and watermarks.
    let discoveredNotes = 0;
    for (const plan of verifiedPlans) {
      const {
        laneHdr,
        tipMemo,
        tipSubSeq,
        countInTip,
        tipSubLeaves,
        tipSubrootFr,
        prevSubSeq,
        prevSubLeaves,
        memoStartLeaf,
        maxLeaf,
      } = plan;
      const l = laneHdr.laneId;
      const laneState = params.store.lanes[l]!;
      const existingWatermark = laneState.nextMemoLeaf;

      let allEntriesVerified = true;
      for (let leaf = memoStartLeaf; leaf < maxLeaf; leaf++) {
        const memoSlot = Number(leaf - memoStartLeaf);
        const subSeq = leaf / subSize;
        const subOffset = Number(leaf % subSize);
        const subLeaves =
          subSeq === tipSubSeq
            ? tipSubLeaves
            : prevSubSeq !== null && subSeq === prevSubSeq
              ? prevSubLeaves
              : null;
        if (!subLeaves || subOffset >= subLeaves.length) {
          allEntriesVerified = false;
          continue;
        }
        const entry = tipMemo.page.entries[memoSlot]!;
        if (!checkMemoViewTagWithKey(params.fvk.viewSk, selfMemoKey, entry.viewTag, entry.ephemeralPk)) {
          continue;
        }
        const cmBe = subLeaves[subOffset]!;
        const dec = tryDecryptAndVerifyMemoEntryWithKey(
          params.fvk,
          selfMemoKey,
          entry.viewTag,
          entry.ephemeralPk,
          entry.ciphertext,
          cmBe,
        );
        if (
          dec &&
          params.store.recordVerifiedMemo({
            fvk: params.fvk,
            laneId: l,
            leafIdx: leaf,
            decrypted: dec,
            cmBe,
          })
        ) {
          discoveredNotes += 1;
        }
      }

      if (prevSubSeq !== null && prevSubLeaves !== null) {
        params.store.freezeOwnedNotesInSubtreePage(l, prevSubSeq, prevSubLeaves);
      }

      // Only advance `nextMemoLeaf` when there is ZERO unscanned gap before `memoStartLeaf` AND
      // every leaf up to `maxLeaf` was cryptographically verified (never jump over gaps!).
      if (allEntriesVerified && existingWatermark >= memoStartLeaf && maxLeaf > existingWatermark) {
        laneState.nextMemoLeaf = maxLeaf;
      }

      // Update authenticated frontier / finalized subtree matching `ingestLanePages` invariants
      // (never overwrite a held 256-leaf sealed frontier page before `nextMemoLeaf` finishes it).
      const verifiedTipCopy = tipSubLeaves.slice(0, countInTip).map((b) => new Uint8Array(b));
      const memoSubSeq = laneState.nextMemoLeaf / subSize;
      if (countInTip === SUBTREE_LEAVES) {
        laneState.finalizedSubroots[Number(tipSubSeq)] = frToBeBytes(tipSubrootFr);
        params.store.freezeOwnedNotesInSubtreePage(l, tipSubSeq, verifiedTipCopy);
        const pageEndLeaf = (tipSubSeq + 1n) * subSize;
        if (laneState.nextMemoLeaf >= pageEndLeaf) {
          if (tipSubSeq >= laneState.frontierSubSeq) {
            laneState.prevSealedSubSeq = tipSubSeq;
            laneState.prevSealedLeaves = verifiedTipCopy;
            laneState.frontierSubSeq = tipSubSeq + 1n;
            laneState.frontierLeaves = [];
          }
        } else if (
          tipSubSeq === memoSubSeq &&
          tipSubSeq >= laneState.frontierSubSeq &&
          (tipSubSeq > laneState.frontierSubSeq ||
            verifiedTipCopy.length > laneState.frontierLeaves.length)
        ) {
          laneState.frontierSubSeq = tipSubSeq;
          laneState.frontierLeaves = verifiedTipCopy;
        }
      } else if (
        tipSubSeq <= memoSubSeq &&
        (tipSubSeq > laneState.frontierSubSeq ||
          (tipSubSeq === laneState.frontierSubSeq &&
            verifiedTipCopy.length > laneState.frontierLeaves.length))
      ) {
        laneState.frontierSubSeq = tipSubSeq;
        laneState.frontierLeaves = verifiedTipCopy;
      }
    }

    return {
      pool,
      lanes,
      discoveredNotes,
      scannedPages: fetchList.length,
      needsFullSync,
    };
  } finally {
    selfMemoKey.fill(0);
  }
}

export interface PlannedOpenPageEntry {
  laneId: number;
  pageKind: number;
  pageSeq: bigint;
  reason: 'rollover' | 'lookahead';
  instruction: AudrenInstruction;
}

/**
 * Plan idempotent `OpenPage` (`Tag 2`) pre-instructions proactively for every active lane whose
 * `SubtreePage` (`256`), `MemoPage` (`96`), `SubtreeRootPage` (`300`), or `NullifierPage` (`600`)
 * is at rollover OR at/above the clamped on-chain lookahead slot (`>= 90%`, matching
 * `OPEN_PAGE_*_LOOKAHEAD_SLOT` on-chain so lookahead instructions never revert with `PageSeqOutOfRange`).
 *
 * Eliminates rollover contention before heavy traffic hits page boundaries; safe to broadcast
 * permissionlessly because `OpenPage` is idempotent and funded from `LaneRentVault`.
 */
export function planProactiveOpenPages(params: {
  poolId: number;
  payer: string;
  lanes: readonly DecodedLaneHeader[];
  /** Fractional occupancy threshold in `(0, 1]` triggering proactive lookahead (default `0.90`, clamped to on-chain minimums). */
  lookaheadRatio?: number;
  /** Optional payer deficit cap for `'rollover'` entries (default `0n`; `'lookahead'` is always `0n`). */
  mandatoryMaxPayerDeficit?: bigint;
  programId?: string;
}): PlannedOpenPageEntry[] {
  const ratio = params.lookaheadRatio ?? 0.9;
  if (typeof ratio !== 'number' || !Number.isFinite(ratio) || ratio <= 0 || ratio > 1) {
    throw new RangeError(`lookaheadRatio must be in (0, 1], got ${String(params.lookaheadRatio)}`);
  }
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const rolloverDeficit = params.mandatoryMaxPayerDeficit ?? 0n;
  const subSize = BigInt(SUBTREE_LEAVES);
  const memoSize = BigInt(MEMO_NOTES_PER_PAGE);
  const subrootSize = BigInt(SUBROOTS_PER_PAGE);
  const nfSize = BigInt(NF_PER_PAGE);

  const maxSubPages = MAX_LEAVES_PER_LANE / subSize;
  const maxSrPages = (maxSubPages + subrootSize - 1n) / subrootSize;
  const maxMemoPages = (MAX_LEAVES_PER_LANE + memoSize - 1n) / memoSize;

  const subThreshold = BigInt(
    Math.max(Number(OPEN_PAGE_SUBTREE_LOOKAHEAD_SLOT), Math.floor(SUBTREE_LEAVES * ratio)),
  );
  const memoThreshold = BigInt(
    Math.max(Number(OPEN_PAGE_MEMO_LOOKAHEAD_SLOT), Math.floor(MEMO_NOTES_PER_PAGE * ratio)),
  );
  const subrootThreshold = BigInt(
    Math.max(Number(OPEN_PAGE_SUBROOT_LOOKAHEAD_SLOT), Math.floor(SUBROOTS_PER_PAGE * ratio)),
  );
  const nfThreshold = BigInt(
    Math.max(Number(OPEN_PAGE_NF_LOOKAHEAD_SLOT), Math.floor(NF_PER_PAGE * ratio)),
  );

  const seen = new Set<string>();
  const planned: PlannedOpenPageEntry[] = [];

  const maybePush = (laneId: number, pageKind: number, pageSeq: bigint, reason: 'rollover' | 'lookahead') => {
    const key = `${laneId}:${pageKind}:${pageSeq.toString()}`;
    if (seen.has(key)) return;
    seen.add(key);
    planned.push({
      laneId,
      pageKind,
      pageSeq,
      reason,
      instruction: buildOpenPageInstruction({
        programId,
        payer: params.payer,
        poolId: params.poolId,
        laneId,
        pageKind,
        pageSeq,
        maxPayerDeficit: reason === 'rollover' ? rolloverDeficit : 0n,
      }),
    });
  };

  for (const lane of params.lanes) {
    const l = lane.laneId;
    if (
      typeof lane.nextLeaf !== 'bigint' ||
      lane.nextLeaf < 0n ||
      lane.nextLeaf > MAX_LEAVES_PER_LANE
    ) {
      throw new RangeError(`Invalid lane.nextLeaf for lane ${l}: ${String(lane.nextLeaf)}`);
    }
    if (typeof lane.nfCount !== 'bigint' || lane.nfCount < 0n || lane.nfCount > U64_MAX) {
      throw new RangeError(`Invalid lane.nfCount for lane ${l}: ${String(lane.nfCount)}`);
    }

    if (lane.nextLeaf < MAX_LEAVES_PER_LANE) {
      // SubtreePage (256 leaves/page)
      const subSeq = lane.nextLeaf / subSize;
      const subPos = lane.nextLeaf % subSize;
      if (subSeq > 0n && subPos === 0n) {
        maybePush(l, OPEN_PAGE_KIND_SUBTREE, subSeq, 'rollover');
      } else if (subPos >= subThreshold && subSeq + 1n < maxSubPages) {
        maybePush(l, OPEN_PAGE_KIND_SUBTREE, subSeq + 1n, 'lookahead');
      }

      // MemoPage (96 notes/page)
      const memoSeq = lane.nextLeaf / memoSize;
      const memoPos = lane.nextLeaf % memoSize;
      if (memoSeq > 0n && memoPos === 0n) {
        maybePush(l, OPEN_PAGE_KIND_MEMO, memoSeq, 'rollover');
      } else if (memoPos >= memoThreshold && memoSeq + 1n < maxMemoPages) {
        maybePush(l, OPEN_PAGE_KIND_MEMO, memoSeq + 1n, 'lookahead');
      }

      // SubtreeRootPage (300 finalized subtree roots/page)
      const finalizedSubtrees = lane.nextLeaf / subSize;
      const srSeq = finalizedSubtrees / subrootSize;
      const srPos = finalizedSubtrees % subrootSize;
      if (srSeq > 0n && srPos === 0n) {
        maybePush(l, OPEN_PAGE_KIND_SUBROOT, srSeq, 'rollover');
      } else if (srPos >= subrootThreshold && srSeq + 1n < maxSrPages) {
        maybePush(l, OPEN_PAGE_KIND_SUBROOT, srSeq + 1n, 'lookahead');
      }
    }

    // NullifierPage (600 prefixes/page)
    const nfSeq = lane.nfCount / nfSize;
    const nfPos = lane.nfCount % nfSize;
    if (nfSeq > 0n && nfPos === 0n) {
      maybePush(l, OPEN_PAGE_KIND_NULLIFIER, nfSeq, 'rollover');
    } else if (nfPos >= nfThreshold && nfSeq < U64_MAX) {
      maybePush(l, OPEN_PAGE_KIND_NULLIFIER, nfSeq + 1n, 'lookahead');
    }
  }

  return planned;
}
