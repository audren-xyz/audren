/**
 * Zero-indexer unified `CompactWalletStore` for Audren v2 (`H = 26` Regular Redundant Binary
 * Forest, `52` uncompressed peaks, `100,663,295` bundle capacity) matching
 * `crates/client/src/store.rs` bit-for-bit.
 *
 * Retains ONLY:
 * - Frozen 8-level binary intra-chunk siblings (`8 × 32 B = 256 B`) for each owned unspent note
 *   whose 256-bundle chunk has sealed into `SubrootPage`
 * - `32 B` finalized height-8 subroots (`~1.28 MB` total at 10M pool bundles)
 * - Unsealed frontier tail bundles (pruned once sealed & crossed by `stableBundleIndex`)
 * - Owned notes with verified bundle-opening siblings across all 3 bundle types (`Deposit`,
 *   `Transact` slots `0..=2`, `ExecViaEscrow` slots `0..=3`)
 */

import {
  BN_OFF_BUNDLES,
  BUNDLES_PER_PAGE,
  BUNDLE_KIND_DEPOSIT,
  BUNDLE_KIND_EXEC,
  BUNDLE_KIND_TRANSACT,
  BUNDLE_MAGIC,
  BUNDLE_PAGE_LEN,
  DOMAIN_TRIPLE,
  FOREST_HEIGHT,
  FOREST_PATH_STEPS,
  KEMS_PER_PAGE,
  KEM_PAGE_LEN,
  KEM_PAGE_MAGIC,
  KM_OFF_CAPSULES,
  MAX_BUNDLES,
  MEMO_CT_LEN,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_INDEX_NONE,
  MEMO_MAGIC,
  MEMO_META_FLAG_DYNAMIC,
  MEMO_META_FLAG_HAS_KEM,
  MEMO_META_FLAG_REFUND,
  MEMO_META_LEN,
  MEMO_NOTES_PER_PAGE,
  MEMO_PAGE_LEN,
  MEMO_PAYMENT_ID_LEN,
  MM_OFF_CIPHERTEXTS,
  MM_OFF_EPHEMERAL_PKS,
  MM_OFF_METAS,
  MM_OFF_VIEW_TAGS,
  NF_OFF_PREFIXES,
  NF_PAGE_LEN,
  NF_PAGE_MAGIC,
  NF_PER_PAGE,
  NF_PREFIX_LEN,
  PG_OFF_COUNT,
  PG_OFF_MAGIC,
  PG_OFF_PAGE_SEQ,
  PG_OFF_POOL_ID,
  PG_OFF_VERSION,
  PROTOCOL_VERSION,
  ROOT_RING_EPOCH,
  ROOT_RING_SLOT,
  SB_OFF_RECORDS,
  SIBLINGS_PER_PAGE,
  SIBLING_MAGIC,
  SIBLING_PAGE_LEN,
  SIBLING_RECORD_LEN,
  SR_OFF_ROOTS,
  SUBROOTS_PER_PAGE,
  SUBROOT_CHUNK_BUNDLES,
  SUBROOT_CHUNK_LEVELS,
  SUBROOT_MAGIC,
  SUBROOT_PAGE_LEN,
  VK_ID_DEFAULT,
  XWING_CT_LEN,
} from './constants.js';
import { attachSecretRedaction, tryDecryptMemoEntry, type DecryptedMemo } from './crypto.js';
import {
  verifySelectiveDisclosureFieldConsistency,
  type FullViewingKey,
  type SelectiveDisclosureProof,
} from './keys.js';
import {
  decodeMemoMeta,
  decodeSiblingRecord,
  decodeTreeState,
  decodeTreeStateWithOptionalStable,
  type GlobalRootHistory,
  type MemoMeta,
  type SiblingRecord,
} from './layout.js';
import { base58Decode, base58Encode } from './pda.js';
import {
  computeBinaryChunk256RootAndSiblings,
  computeDepositBundle,
  computeDepositUserPre,
  computeExecBundle,
  computeExecOutPre,
  computeExecPre,
  computeExecRfdPre,
  computeNoteCommitment,
  computePair01Nf,
  computeRealNullifier,
  computeTransactBundle,
  computeTransactEffBlinding,
  deriveAssetId,
  deriveStealthOwner,
  forestPathPeakIndex,
  frFromBeBytesStrict,
  frToBeBytes,
  isCanonicalFr,
  poseidon2Hash3,
  poseidon2Node,
  verifyForestPathPeak,
  type ForestMerklePath,
} from './poseidon.js';
import { computeAGlobalCompressed } from './vk-constants.js';
import { computeKemId } from './xwing.js';

const asciiDecoder = new TextDecoder('ascii');
const MAX_SUBROOTS = MAX_BUNDLES / SUBROOT_CHUNK_BUNDLES;
const U64_MAX = 0xffff_ffff_ffff_ffffn;
const UPPER_SUBROOT_LEVELS = FOREST_HEIGHT - SUBROOT_CHUNK_LEVELS - 1; // 17 levels: h = 9..25
const SUBROOT_SLAB_SHIFT = 10;
const SUBROOT_SLAB_NODES = 1 << SUBROOT_SLAB_SHIFT; // 1,024 nodes = 32 KiB per slab
const SUBROOT_SLAB_MASK = SUBROOT_SLAB_NODES - 1;
const MAX_SUBROOT_CACHE_ENTRIES = 2;
const MAX_SUBROOT_CACHE_TOTAL_LEAVES = 400_000;
const MAX_AGLOBAL_CACHE_ENTRIES = 8;
const MAX_FRONTIER_CACHE_ENTRIES = 8;

/**
 * Immutable, byte-verified upper Poseidon2 binary tree over public on-chain `finalizedSubroots`,
 * stored in packed 32-byte slabs (`1,024` nodes = `32 KiB` per slab) so:
 * - Packed slab buffers stay `<= 25.60 MB` (`~25.71–25.80 MB` total retained RAM including
 *   V8 object/typed-array headers in Node 25 at the `400,000`-subroot cap, zero boxed `bigint` bloat),
 * - Incremental `+delta` extensions share all complete prior slabs by reference (copying at most
 *   one `<= 32 KiB` partial tail slab per growing level, e.g., `228,832 B` across 15 growing levels
 *   on the `32,767 -> 32,768` power-of-two carry, plus `O(delta + log N)` hashes), and
 * - Every lookup verifies exact byte equality (`O(N)` `memcmp`) against `level0Slabs` so any
 *   in-place mutation, replacement, or truncation invalidates immediately.
 *
 * Stores ONLY public on-chain subroot/node hashes (zero secret key material).
 */
interface SubrootTreeCacheEntry {
  count: number;
  level0Slabs: Uint8Array[];
  upperCounts: number[];
  /** `upperSlabs[l]` holds packed 32-byte BE slabs of complete nodes at height `9 + l` (`l = 0..16`). */
  upperSlabs: Uint8Array[][];
}

const subrootTreeCache: SubrootTreeCacheEntry[] = [];
const aGlobalCache: Array<{ key: Uint8Array; value: Uint8Array }> = [];
const verifiedFrontierCache: Uint8Array[] = [];

function readSlabNodeFr(slabs: readonly Uint8Array[], idx: number): bigint {
  const slab = slabs[idx >>> SUBROOT_SLAB_SHIFT]!;
  const off = (idx & SUBROOT_SLAB_MASK) * 32;
  return frFromBeBytesStrict(slab.subarray(off, off + 32));
}

function appendBytesToSlabs(
  baseSlabs: readonly Uint8Array[],
  oldCount: number,
  items: readonly Uint8Array[],
  startIdx: number,
): Uint8Array[] {
  const addCount = items.length - startIdx;
  if (addCount <= 0) return baseSlabs.slice();
  const fullSlabs = oldCount >>> SUBROOT_SLAB_SHIFT;
  const oldTail = oldCount & SUBROOT_SLAB_MASK;
  const out = baseSlabs.slice(0, fullSlabs);
  let pos = startIdx;
  if (oldTail > 0) {
    const take = Math.min(SUBROOT_SLAB_NODES - oldTail, items.length - pos);
    const tail = new Uint8Array((oldTail + take) * 32);
    tail.set(baseSlabs[fullSlabs]!.subarray(0, oldTail * 32), 0);
    for (let i = 0; i < take; i++) {
      tail.set(items[pos + i]!, (oldTail + i) * 32);
    }
    out.push(tail);
    pos += take;
  }
  while (pos < items.length) {
    const take = Math.min(SUBROOT_SLAB_NODES, items.length - pos);
    const slab = new Uint8Array(take * 32);
    for (let i = 0; i < take; i++) {
      slab.set(items[pos + i]!, i * 32);
    }
    out.push(slab);
    pos += take;
  }
  return out;
}

function subrootsMatchPrefix(
  subroots: readonly Uint8Array[],
  level0Slabs: readonly Uint8Array[],
  count: number,
): boolean {
  let idx = 0;
  for (let sIdx = 0; idx < count; sIdx++) {
    const slab = level0Slabs[sIdx]!;
    const slabNodes = Math.min(slab.byteLength >>> 5, count - idx);
    for (let k = 0; k < slabNodes; k++) {
      const s = subroots[idx]!;
      if (!(s instanceof Uint8Array) || s.byteLength !== 32) return false;
      const off = k * 32;
      for (let j = 0; j < 32; j++) {
        if (s[j] !== slab[off + j]) return false;
      }
      idx += 1;
    }
  }
  return true;
}

function buildOrExtendSubrootTree(
  base: SubrootTreeCacheEntry | null,
  subroots: readonly Uint8Array[],
): SubrootTreeCacheEntry {
  const oldLen = base ? base.count : 0;
  const newLen = subroots.length;
  const newFrs = new Array<bigint>(newLen - oldLen);
  for (let i = oldLen; i < newLen; i++) {
    newFrs[i - oldLen] = frFromBeBytesStrict(subroots[i]!);
  }
  const level0Slabs = appendBytesToSlabs(base ? base.level0Slabs : [], oldLen, subroots, oldLen);
  const upperCounts = base
    ? base.upperCounts.slice()
    : new Array<number>(UPPER_SUBROOT_LEVELS).fill(0);
  const upperSlabs: Uint8Array[][] = base
    ? base.upperSlabs.map((layer) => layer.slice())
    : Array.from({ length: UPPER_SUBROOT_LEVELS }, () => []);

  const l0Old = upperCounts[0]!;
  const l0Target = newLen >>> 1;
  const l0AddedFr: bigint[] = [];
  const l0AddedBytes: Uint8Array[] = [];
  for (let k = l0Old; k < l0Target; k++) {
    const leftIdx = 2 * k;
    const rightIdx = leftIdx + 1;
    const left =
      leftIdx >= oldLen ? newFrs[leftIdx - oldLen]! : readSlabNodeFr(level0Slabs, leftIdx);
    const right =
      rightIdx >= oldLen ? newFrs[rightIdx - oldLen]! : readSlabNodeFr(level0Slabs, rightIdx);
    const node = poseidon2Node(left, right);
    l0AddedFr.push(node);
    l0AddedBytes.push(frToBeBytes(node));
  }
  if (l0AddedBytes.length > 0) {
    upperSlabs[0] = appendBytesToSlabs(upperSlabs[0]!, l0Old, l0AddedBytes, 0);
    upperCounts[0] = l0Target;
  }

  let prevOld = l0Old;
  let prevAddedFr = l0AddedFr;
  for (let l = 1; l < UPPER_SUBROOT_LEVELS; l++) {
    const prevCount = upperCounts[l - 1]!;
    const curOld = upperCounts[l]!;
    const curTarget = prevCount >>> 1;
    if (curTarget <= curOld) break;
    const prevSlabs = upperSlabs[l - 1]!;
    const addedFr: bigint[] = [];
    const addedBytes: Uint8Array[] = [];
    for (let j = curOld; j < curTarget; j++) {
      const leftIdx = 2 * j;
      const rightIdx = leftIdx + 1;
      const left =
        leftIdx >= prevOld ? prevAddedFr[leftIdx - prevOld]! : readSlabNodeFr(prevSlabs, leftIdx);
      const right =
        rightIdx >= prevOld
          ? prevAddedFr[rightIdx - prevOld]!
          : readSlabNodeFr(prevSlabs, rightIdx);
      const node = poseidon2Node(left, right);
      addedFr.push(node);
      addedBytes.push(frToBeBytes(node));
    }
    upperSlabs[l] = appendBytesToSlabs(upperSlabs[l]!, curOld, addedBytes, 0);
    upperCounts[l] = curTarget;
    prevOld = curOld;
    prevAddedFr = addedFr;
  }
  return { count: newLen, level0Slabs, upperCounts, upperSlabs };
}

function getOrBuildSubrootTree(subroots: readonly Uint8Array[]): SubrootTreeCacheEntry {
  const n = subroots.length;
  if (n === 0) {
    return {
      count: 0,
      level0Slabs: [],
      upperCounts: new Array<number>(UPPER_SUBROOT_LEVELS).fill(0),
      upperSlabs: Array.from({ length: UPPER_SUBROOT_LEVELS }, () => []),
    };
  }
  // 1. Exact or prefix hit (0 Poseidon2 hashes; never evicts a longer matching tree).
  for (let i = subrootTreeCache.length - 1; i >= 0; i--) {
    const entry = subrootTreeCache[i]!;
    if (entry.count >= n && subrootsMatchPrefix(subroots, entry.level0Slabs, n)) {
      if (i !== subrootTreeCache.length - 1) {
        subrootTreeCache.splice(i, 1);
        subrootTreeCache.push(entry);
      }
      return entry;
    }
  }
  // 2. Longest strict prefix hit for O(delta + log N) incremental hashing + slab-shared extension.
  let bestPrefix: SubrootTreeCacheEntry | null = null;
  for (const entry of subrootTreeCache) {
    if (
      entry.count < n &&
      (!bestPrefix || entry.count > bestPrefix.count) &&
      subrootsMatchPrefix(subroots, entry.level0Slabs, entry.count)
    ) {
      bestPrefix = entry;
    }
  }
  const built = buildOrExtendSubrootTree(bestPrefix, subroots);
  if (n <= MAX_SUBROOT_CACHE_TOTAL_LEAVES) {
    // Drop any strict prefix superseded by this extension.
    for (let i = subrootTreeCache.length - 1; i >= 0; i--) {
      const entry = subrootTreeCache[i]!;
      if (entry.count <= n && subrootsMatchPrefix(subroots, entry.level0Slabs, entry.count)) {
        subrootTreeCache.splice(i, 1);
      }
    }
    let totalLeaves = subrootTreeCache.reduce((sum, e) => sum + e.count, 0);
    while (
      subrootTreeCache.length > 0 &&
      (subrootTreeCache.length >= MAX_SUBROOT_CACHE_ENTRIES ||
        totalLeaves + n > MAX_SUBROOT_CACHE_TOTAL_LEAVES)
    ) {
      const evicted = subrootTreeCache.shift()!;
      totalLeaves -= evicted.count;
    }
    subrootTreeCache.push(built);
  }
  return built;
}

function clone32Packed(src: readonly Uint8Array[]): Uint8Array[] {
  const n = src.length;
  if (n === 0) return [];
  const buf = new Uint8Array(n * 32);
  const out = new Array<Uint8Array>(n);
  for (let i = 0; i < n; i++) {
    const item = src[i]!;
    if (!(item instanceof Uint8Array) || item.byteLength !== 32) {
      throw new RangeError(`Expected 32-byte entry at index ${i}`);
    }
    const off = i * 32;
    buf.set(item, off);
    out[i] = buf.subarray(off, off + 32);
  }
  return out;
}

/**
 * Pure-function byte-exact cache for `computeAGlobalCompressed` over the frozen VK (`vkId = 0`).
 * Keys on all 52 × 32 B canonical live peak bytes (`1,664 B`) so any single-bit change forces
 * full BLS12-381 G1 recomputation. Stores only public peak/accumulator bytes.
 */
export function computeAGlobalCompressedCached(peaksBe: readonly Uint8Array[]): Uint8Array {
  const key = new Uint8Array(peaksBe.length * 32);
  for (let i = 0; i < peaksBe.length; i++) {
    const p = peaksBe[i]!;
    if (!(p instanceof Uint8Array) || p.byteLength !== 32) {
      throw new RangeError(`Expected 32-byte peak at index ${i}`);
    }
    key.set(p, i * 32);
  }
  for (let i = aGlobalCache.length - 1; i >= 0; i--) {
    const hit = aGlobalCache[i]!;
    if (bytesEqual(hit.key, key)) {
      if (i !== aGlobalCache.length - 1) {
        aGlobalCache.splice(i, 1);
        aGlobalCache.push(hit);
      }
      return copyOwnedBytes(hit.value);
    }
  }
  const peaksFr = peaksBe.map((b) => frFromBeBytesStrict(b));
  const computed = computeAGlobalCompressed(peaksFr);
  if (aGlobalCache.length >= MAX_AGLOBAL_CACHE_ENTRIES) {
    aGlobalCache.shift();
  }
  aGlobalCache.push({ key, value: copyOwnedBytes(computed) });
  return computed;
}

function buildFrontierVerificationKey(
  frontierBundleStart: bigint,
  expectedSubrootCount: bigint,
  frontierBundles: readonly Uint8Array[],
  digits: Uint8Array,
  peaks: readonly Uint8Array[],
): Uint8Array | null {
  if (frontierBundles.length > 512) return null;
  const headerLen = 16 + SUBROOT_CHUNK_LEVELS + SUBROOT_CHUNK_LEVELS * 2 * 32;
  const key = new Uint8Array(headerLen + frontierBundles.length * 32);
  const view = new DataView(key.buffer);
  view.setBigUint64(0, frontierBundleStart, true);
  view.setBigUint64(8, expectedSubrootCount, true);
  let off = 16;
  for (let h = 0; h < SUBROOT_CHUNK_LEVELS; h++) {
    key[off++] = digits[h]!;
  }
  for (let i = 0; i < SUBROOT_CHUNK_LEVELS * 2; i++) {
    const p = peaks[i]!;
    if (!(p instanceof Uint8Array) || p.byteLength !== 32) return null;
    key.set(p, off);
    off += 32;
  }
  for (let i = 0; i < frontierBundles.length; i++) {
    const b = frontierBundles[i]!;
    if (!(b instanceof Uint8Array) || b.byteLength !== 32) return null;
    key.set(b, off);
    off += 32;
  }
  return key;
}

export interface RootSnapshotChoice {
  ringKind: number;
  ringIdx: number;
  slot: bigint;
  aGlobal: Uint8Array; // 48 B compressed G1
  sha256Root: Uint8Array; // 32 B
  bundleCount: bigint;
  digits: Uint8Array; // 26 B
  peaks: Uint8Array[]; // 52 × 32 B BE Fr
}

export interface OwnedNote {
  poolId: number;
  bundleIndex: bigint;
  slotInBundle: number;
  bundleKind: number;
  memoIndex: bigint;
  mint: Uint8Array; // 32 B
  amount: bigint;
  tweak: Uint8Array; // 32 B BE Fr
  /** Effective blinding for JoinSplitInputWitness (already mixed with rho_j for Transact/Exec change slots). */
  blinding: Uint8Array; // 32 B BE Fr
  stealthOwner: Uint8Array; // 32 B BE Fr
  commitment: Uint8Array; // 32 B BE Fr
  bundleLeaf: Uint8Array; // 32 B BE Fr
  nullifier: Uint8Array; // 32 B BE Fr
  sibA: Uint8Array; // 32 B BE Fr
  sibB: Uint8Array; // 32 B BE Fr
  sibC: Uint8Array; // 32 B BE Fr
  producerNf0: Uint8Array; // 32 B BE Fr
  execOtherOutAmount: bigint;
  execOtherRfdAmount: bigint;
  paymentId: Uint8Array; // 14 B
  isDynamic: boolean;
  isRefund: boolean;
  spent: boolean;
  /** Exact global `NullifierPage` index at which this note's spend was observed (enables safe snapshot rewind). */
  spentNfIndex?: bigint | null;
  /** `true` ONLY once FVK ownership, opening, height-26 Merkle witness against verified `A_global`, and nullifier catch-up are verified. */
  authenticated: boolean;
  /** Frozen 8-level binary intra-chunk siblings (8 × 32 B) once the 256-bundle chunk seals. */
  frozenIntraSiblings: Uint8Array[] | null;
}

export interface SerializedOwnedNote {
  poolId: number;
  bundleIndex: string;
  slotInBundle: number;
  bundleKind: number;
  memoIndex: string;
  mint: string;
  amount: string;
  tweak: string;
  blinding: string;
  stealthOwner: string;
  commitment: string;
  bundleLeaf: string;
  nullifier: string;
  sibA: string;
  sibB: string;
  sibC: string;
  producerNf0: string;
  execOtherOutAmount: string;
  execOtherRfdAmount: string;
  paymentId: string;
  isDynamic: boolean;
  isRefund: boolean;
  spent: boolean;
  spentNfIndex?: string | null;
  authenticated: boolean;
  frozenIntraSiblings: string[] | null;
}

export interface SerializedCompactWalletStore {
  version: 2;
  poolId: number;
  birthdaySlot: string;
  finalizedSubroots: string[];
  frontierBundleStart: string;
  frontierBundles: string[];
  nextMemoIndex: string;
  nextNfIndex: string;
  verifiedNfHorizon?: string;
  notes: SerializedOwnedNote[];
}

export interface PageInput {
  pageSeq: bigint | number;
  data: Uint8Array;
}

function bytesToHex(b: Uint8Array): string {
  let out = '';
  for (let i = 0; i < b.byteLength; i++) out += b[i]!.toString(16).padStart(2, '0');
  return out;
}

function hexToBytesExact(hex: string, expectedLen: number, label: string): Uint8Array {
  if (typeof hex !== 'string' || hex.length !== expectedLen * 2 || !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new RangeError(`Invalid ${label}: expected ${expectedLen * 2} hex chars`);
  }
  const out = new Uint8Array(expectedLen);
  for (let i = 0; i < expectedLen; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

function sliceEqual(a: Uint8Array, aOff: number, b: Uint8Array, bOff: number, len: number): boolean {
  let diff = 0;
  for (let i = 0; i < len; i++) diff |= a[aOff + i]! ^ b[bOff + i]!;
  return diff === 0;
}

function toBigSeq(seq: bigint | number): bigint {
  if (typeof seq === 'bigint') {
    if (seq < 0n || seq > U64_MAX) throw new RangeError(`pageSeq out of u64 range: ${seq}`);
    return seq;
  }
  if (!Number.isSafeInteger(seq) || seq < 0) throw new RangeError(`pageSeq invalid: ${seq}`);
  return BigInt(seq);
}

function readMagic(raw: Uint8Array): string {
  return asciiDecoder.decode(raw.subarray(PG_OFF_MAGIC, PG_OFF_MAGIC + 8));
}

function parseStrictU64(raw: string | number | bigint, label: string): bigint {
  let v: bigint;
  if (typeof raw === 'bigint') {
    v = raw;
  } else if (typeof raw === 'string') {
    if (!/^(0|[1-9]\d*)$/.test(raw)) {
      throw new RangeError(`${label} must be a canonical base-10 u64 integer string`);
    }
    v = BigInt(raw);
  } else if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw < 0) {
      throw new RangeError(`${label} must be a non-negative safe integer`);
    }
    v = BigInt(raw);
  } else {
    throw new RangeError(`${label} must be a valid u64 integer`);
  }
  if (v < 0n || v > U64_MAX) {
    throw new RangeError(`${label} out of u64 bounds`);
  }
  return v;
}

/** Strict JSON u64 parser: requires a canonical base-10 string to prevent silent IEEE-754 rounding. */
function parseStrictJsonU64(raw: unknown, label: string): bigint {
  if (typeof raw !== 'string') {
    throw new RangeError(`${label} must be a canonical base-10 u64 string in serialized JSON`);
  }
  return parseStrictU64(raw, label);
}

function redactOwnedNote(note: OwnedNote): OwnedNote {
  return attachSecretRedaction(
    note,
    ['tweak', 'blinding'],
    () => ({
      poolId: note.poolId,
      bundleIndex: note.bundleIndex.toString(),
      slotInBundle: note.slotInBundle,
      bundleKind: note.bundleKind,
      memoIndex: note.memoIndex.toString(),
      amount: note.amount.toString(),
      spent: note.spent,
      tweak: '[REDACTED]',
      blinding: '[REDACTED]',
    }),
    'OwnedNote',
  );
}

/** Always allocate an owned Uint8Array copy (immune to Node.js Buffer.prototype.slice aliasing). */
function copyOwnedBytes(src: Uint8Array): Uint8Array {
  return new Uint8Array(src);
}

function cloneNote(n: OwnedNote): OwnedNote {
  return redactOwnedNote({
    poolId: n.poolId,
    bundleIndex: n.bundleIndex,
    slotInBundle: n.slotInBundle,
    bundleKind: n.bundleKind,
    memoIndex: n.memoIndex,
    mint: copyOwnedBytes(n.mint),
    amount: n.amount,
    tweak: copyOwnedBytes(n.tweak),
    blinding: copyOwnedBytes(n.blinding),
    stealthOwner: copyOwnedBytes(n.stealthOwner),
    commitment: copyOwnedBytes(n.commitment),
    bundleLeaf: copyOwnedBytes(n.bundleLeaf),
    nullifier: copyOwnedBytes(n.nullifier),
    sibA: copyOwnedBytes(n.sibA),
    sibB: copyOwnedBytes(n.sibB),
    sibC: copyOwnedBytes(n.sibC),
    producerNf0: copyOwnedBytes(n.producerNf0),
    execOtherOutAmount: n.execOtherOutAmount,
    execOtherRfdAmount: n.execOtherRfdAmount,
    paymentId: copyOwnedBytes(n.paymentId),
    isDynamic: n.isDynamic,
    isRefund: n.isRefund,
    spent: n.spent,
    spentNfIndex: n.spentNfIndex ?? null,
    authenticated: n.authenticated,
    frozenIntraSiblings: n.frozenIntraSiblings ? n.frozenIntraSiblings.map((s) => copyOwnedBytes(s)) : null,
  });
}

/** Export a Mode 1 `SelectiveDisclosureProof` (zero keys revealed) for an owned note. */
export function exportSelectiveDisclosureProof(
  note: OwnedNote,
  recipientSpendPk: Uint8Array,
): SelectiveDisclosureProof {
  if (!(recipientSpendPk instanceof Uint8Array) || recipientSpendPk.byteLength !== 32) {
    throw new RangeError('recipientSpendPk must be 32 bytes');
  }
  const proof: SelectiveDisclosureProof = {
    recipientSpendPk: copyOwnedBytes(recipientSpendPk),
    mint: copyOwnedBytes(note.mint),
    amount: note.amount,
    tweak: copyOwnedBytes(note.tweak),
    effectiveBlinding: copyOwnedBytes(note.blinding),
    stealthOwner: copyOwnedBytes(note.stealthOwner),
    commitment: copyOwnedBytes(note.commitment),
    bundleIndex: note.bundleIndex,
    slotInBundle: note.slotInBundle,
  };
  // Redact console inspection (util.inspect) while keeping all fields accessible for explicit
  // portable JSON serialization via `serializeSelectiveDisclosureProof(proof, poolId)` (because
  // `amount` and `bundleIndex` are `bigint`, plain `JSON.stringify(proof)` throws a TypeError).
  Object.defineProperty(proof, Symbol.for('nodejs.util.inspect.custom'), {
    value: () =>
      `SelectiveDisclosureProof ${JSON.stringify({
        amount: proof.amount.toString(),
        bundleIndex: proof.bundleIndex.toString(),
        slotInBundle: proof.slotInBundle,
        tweak: '[REDACTED]',
        effectiveBlinding: '[REDACTED]',
      })}`,
    enumerable: false,
    configurable: true,
  });
  return proof;
}

/** Canonical portable Mode 1 receipt JSON shape shared across Rust, TypeScript, and Web Vault. */
export interface SelectiveDisclosureReceiptJson {
  protocolVersion: number;
  poolId: number;
  bundleIndex: string;
  slotInBundle: number;
  recipientSpendPkHex: string;
  tweakHex: string;
  effectiveBlindingHex: string;
  stealthOwnerHex: string;
  mint: string;
  amount: string;
  commitmentHex: string;
}

/**
 * Serialize a Mode 1 `SelectiveDisclosureProof` into the canonical portable JSON string shared
 * across Rust (`SelectiveDisclosureProof::to_canonical_json`), TypeScript, and the Web Vault.
 */
export function serializeSelectiveDisclosureProof(
  proof: SelectiveDisclosureProof,
  poolId = 0,
): string {
  if (!Number.isInteger(poolId) || poolId < 0 || poolId > 0xffff_ffff) {
    throw new RangeError('poolId must be an unsigned 32-bit integer');
  }
  const wire: SelectiveDisclosureReceiptJson = {
    protocolVersion: PROTOCOL_VERSION,
    poolId,
    bundleIndex: proof.bundleIndex.toString(),
    slotInBundle: proof.slotInBundle,
    recipientSpendPkHex: bytesToHex(proof.recipientSpendPk),
    tweakHex: bytesToHex(proof.tweak),
    effectiveBlindingHex: bytesToHex(proof.effectiveBlinding),
    stealthOwnerHex: bytesToHex(proof.stealthOwner),
    mint: base58Encode(proof.mint),
    amount: proof.amount.toString(),
    commitmentHex: bytesToHex(proof.commitment),
  };
  return JSON.stringify(wire, null, 2);
}

/**
 * Validate raw JSON text for a Mode 1 receipt BEFORE using `JSON.parse` values:
 * - Reject duplicate top-level object keys (including Unicode-escaped duplicates), matching Rust serde.
 * - Reject non-integer numeric tokens (`0.0`, `1e0`, `-0`, etc.) for integer fields
 *   `protocolVersion`, `poolId`, and `slotInBundle`, matching Rust typed deserialization.
 */
function validateStrictMode1ReceiptJsonText(rawJson: string): void {
  const n = rawJson.length;
  let i = 0;
  const skipWs = () => {
    while (i < n && (rawJson[i] === ' ' || rawJson[i] === '\t' || rawJson[i] === '\n' || rawJson[i] === '\r')) {
      i++;
    }
  };
  const readStringToken = (): string => {
    const start = i;
    i++; // opening quote
    while (i < n) {
      const ch = rawJson[i]!;
      if (ch === '\\') {
        i += 2;
      } else if (ch === '"') {
        i++;
        return rawJson.slice(start, i);
      } else {
        i++;
      }
    }
    throw new Error('Unterminated string in Mode 1 receipt JSON');
  };
  const readValueToken = (): string => {
    skipWs();
    const start = i;
    const ch = rawJson[i];
    if (ch === '"') return readStringToken();
    if (ch === '{' || ch === '[') {
      let depth = 0;
      while (i < n) {
        const c = rawJson[i]!;
        if (c === '"') {
          readStringToken();
          continue;
        }
        if (c === '{' || c === '[') depth++;
        else if (c === '}' || c === ']') {
          depth--;
          if (depth === 0) {
            i++;
            return rawJson.slice(start, i);
          }
        }
        i++;
      }
      throw new Error('Unterminated nested value in Mode 1 receipt JSON');
    }
    while (
      i < n &&
      rawJson[i] !== ',' &&
      rawJson[i] !== '}' &&
      rawJson[i] !== ']' &&
      rawJson[i] !== ' ' &&
      rawJson[i] !== '\t' &&
      rawJson[i] !== '\n' &&
      rawJson[i] !== '\r'
    ) {
      i++;
    }
    return rawJson.slice(start, i);
  };

  skipWs();
  if (rawJson[i] !== '{') {
    throw new Error('Mode 1 receipt JSON must be an object');
  }
  i++;
  skipWs();
  const seenKeys = new Set<string>();
  const strictIntKeys = new Set(['protocolVersion', 'poolId', 'slotInBundle']);
  if (rawJson[i] === '}') return;
  while (i < n) {
    skipWs();
    if (rawJson[i] !== '"') break;
    const keyTok = readStringToken();
    const key = JSON.parse(keyTok) as string;
    if (seenKeys.has(key)) {
      throw new Error(`Mode 1 receipt JSON contains duplicate field "${key}"`);
    }
    seenKeys.add(key);
    skipWs();
    if (rawJson[i] !== ':') break;
    i++;
    const valTok = readValueToken();
    if (strictIntKeys.has(key) && !/^(?:0|[1-9]\d*)$/.test(valTok)) {
      throw new Error(`Mode 1 receipt ${key} must be a canonical unsigned integer token`);
    }
    skipWs();
    if (rawJson[i] === ',') {
      i++;
    } else {
      break;
    }
  }
}

/**
 * Parse and cryptographically field-verify a canonical portable Mode 1 receipt JSON string
 * produced by Rust, TypeScript, or the Web Vault.
 */
export function parseSelectiveDisclosureProofJson(
  rawJson: string | SelectiveDisclosureReceiptJson,
): { protocolVersion: number; poolId: number; proof: SelectiveDisclosureProof } {
  let data: SelectiveDisclosureReceiptJson;
  if (typeof rawJson === 'string') {
    data = JSON.parse(rawJson) as SelectiveDisclosureReceiptJson;
    validateStrictMode1ReceiptJsonText(rawJson);
  } else {
    data = rawJson;
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error('Mode 1 receipt JSON must be an object');
  }
  if (data.protocolVersion !== PROTOCOL_VERSION) {
    throw new Error(`Unsupported Mode 1 receipt protocolVersion (expected ${PROTOCOL_VERSION})`);
  }
  if (!Number.isInteger(data.poolId) || data.poolId < 0 || data.poolId > 0xffff_ffff) {
    throw new Error('Mode 1 receipt poolId must be a uint32 integer');
  }
  if (!Number.isInteger(data.slotInBundle) || data.slotInBundle < 0 || data.slotInBundle > 3) {
    throw new Error('Mode 1 receipt slotInBundle must be in 0..=3');
  }
  if (typeof data.mint !== 'string' || data.mint.trim().length === 0) {
    throw new Error('Mode 1 receipt mint must be a non-empty base58 string');
  }
  const mintBytes = base58Decode(data.mint.trim());
  if (mintBytes.byteLength !== 32) {
    throw new Error('Mode 1 receipt mint must decode to 32 bytes');
  }
  const proof: SelectiveDisclosureProof = {
    recipientSpendPk: hexToBytesExact(data.recipientSpendPkHex, 32, 'recipientSpendPkHex'),
    mint: mintBytes,
    amount: parseStrictJsonU64(data.amount, 'amount'),
    tweak: hexToBytesExact(data.tweakHex, 32, 'tweakHex'),
    effectiveBlinding: hexToBytesExact(data.effectiveBlindingHex, 32, 'effectiveBlindingHex'),
    stealthOwner: hexToBytesExact(data.stealthOwnerHex, 32, 'stealthOwnerHex'),
    commitment: hexToBytesExact(data.commitmentHex, 32, 'commitmentHex'),
    bundleIndex: parseStrictJsonU64(data.bundleIndex, 'bundleIndex'),
    slotInBundle: data.slotInBundle,
  };
  if (!verifySelectiveDisclosureFieldConsistency(proof)) {
    throw new Error('Mode 1 receipt failed cryptographic field consistency');
  }
  Object.defineProperty(proof, Symbol.for('nodejs.util.inspect.custom'), {
    value: () =>
      `SelectiveDisclosureProof ${JSON.stringify({
        amount: proof.amount.toString(),
        bundleIndex: proof.bundleIndex.toString(),
        slotInBundle: proof.slotInBundle,
        tweak: '[REDACTED]',
        effectiveBlinding: '[REDACTED]',
      })}`,
    enumerable: false,
    configurable: true,
  });
  return { protocolVersion: data.protocolVersion, poolId: data.poolId, proof };
}

/**
 * Cryptographically verify a decrypted memo against its on-chain `BundlePage` leaf and (when
 * `Transact` or `ExecViaEscrow`) its verified `192 B` `SiblingRecord`, returning a spend-ready `OwnedNote`.
 */
export function buildVerifiedOwnedNote(params: {
  poolId: number;
  fvk: FullViewingKey;
  memoIndex: bigint;
  meta: MemoMeta;
  dec: DecryptedMemo;
  bundleLeafBe: Uint8Array;
  siblingRecord: SiblingRecord | null;
}): OwnedNote {
  const { poolId, fvk, memoIndex, meta, dec, bundleLeafBe, siblingRecord } = params;
  if (dec.amount <= 0n || dec.amount > U64_MAX) {
    throw new Error('owned note amount must be positive u64');
  }
  const bundleIndex = BigInt(meta.bundleIndex >>> 0);
  if (bundleIndex >= MAX_BUNDLES) {
    throw new Error('bundleIndex exceeds MAX_BUNDLES');
  }
  const spk = frFromBeBytesStrict(fvk.spendPk);
  const nk = frFromBeBytesStrict(fvk.nk);
  const tweakFr = frFromBeBytesStrict(dec.tweak);
  const rawBlindFr = frFromBeBytesStrict(dec.blinding);
  const bundleLeafFr = frFromBeBytesStrict(bundleLeafBe);
  const stealth = deriveStealthOwner(spk, tweakFr);
  if (!bytesEqual(frToBeBytes(stealth), dec.stealthOwner)) {
    throw new Error('stealthOwner mismatch');
  }
  const assetId = deriveAssetId(dec.mint);

  let effBlindFr: bigint;
  let sibA = 0n;
  let sibB = 0n;
  let sibC = 0n;
  let producerNf0Fr = 0n;
  let execOtherOut = 0n;
  let execOtherRfd = 0n;

  if (meta.bundleKind === BUNDLE_KIND_DEPOSIT) {
    if (meta.slotInBundle !== 0) throw new Error('Deposit slotInBundle must be 0');
    const userPre = computeDepositUserPre(stealth, rawBlindFr);
    if (computeDepositBundle(userPre, assetId, dec.amount, bundleIndex) !== bundleLeafFr) {
      throw new Error('Deposit bundle leaf mismatch');
    }
    effBlindFr = rawBlindFr;
  } else if (meta.bundleKind === BUNDLE_KIND_TRANSACT) {
    if (!siblingRecord || siblingRecord.kind !== 'transact') {
      throw new Error('missing Transact SiblingRecord');
    }
    const cm0Fr = frFromBeBytesStrict(siblingRecord.cm0);
    const cm1Fr = frFromBeBytesStrict(siblingRecord.cm1);
    const cm2Fr = frFromBeBytesStrict(siblingRecord.cm2);
    const nf0Fr = frFromBeBytesStrict(siblingRecord.nf0);
    if (computeTransactBundle(cm0Fr, cm1Fr, cm2Fr, nf0Fr) !== bundleLeafFr) {
      throw new Error('Transact bundle leaf mismatch');
    }
    effBlindFr = computeTransactEffBlinding(nf0Fr, meta.slotInBundle, rawBlindFr);
    const cm = computeNoteCommitment(stealth, assetId, dec.amount, effBlindFr);
    producerNf0Fr = nf0Fr;
    if (meta.slotInBundle === 0) {
      if (cm !== cm0Fr) throw new Error('Transact cm0 mismatch');
      sibA = cm1Fr;
      sibB = cm2Fr;
    } else if (meta.slotInBundle === 1) {
      if (cm !== cm1Fr) throw new Error('Transact cm1 mismatch');
      sibA = cm0Fr;
      sibB = cm2Fr;
    } else if (meta.slotInBundle === 2) {
      if (cm !== cm2Fr) throw new Error('Transact cm2 mismatch');
      sibB = computePair01Nf(cm0Fr, cm1Fr, nf0Fr);
    } else {
      throw new Error('invalid Transact slotInBundle');
    }
  } else if (meta.bundleKind === BUNDLE_KIND_EXEC) {
    if (!siblingRecord || siblingRecord.kind !== 'exec') {
      throw new Error('missing ExecViaEscrow SiblingRecord');
    }
    if (siblingRecord.bundleIndex !== bundleIndex) {
      throw new Error('ExecViaEscrow SiblingRecord bundleIndex mismatch');
    }
    const cm0Fr = frFromBeBytesStrict(siblingRecord.cm0);
    const cm1Fr = frFromBeBytesStrict(siblingRecord.cm1);
    const outPreFr = frFromBeBytesStrict(siblingRecord.outPre);
    const rfdPreFr = frFromBeBytesStrict(siblingRecord.rfdPre);
    const nf0Fr = frFromBeBytesStrict(siblingRecord.nf0);
    const pair01Nf = computePair01Nf(cm0Fr, cm1Fr, nf0Fr);
    const execPre = computeExecPre(pair01Nf, outPreFr, rfdPreFr);
    if (
      computeExecBundle(execPre, siblingRecord.actualOut, siblingRecord.netRefund, bundleIndex) !==
      bundleLeafFr
    ) {
      throw new Error('Exec bundle leaf mismatch');
    }
    producerNf0Fr = nf0Fr;
    execOtherOut = siblingRecord.actualOut;
    execOtherRfd = siblingRecord.netRefund;
    if (meta.slotInBundle === 0) {
      effBlindFr = computeTransactEffBlinding(nf0Fr, 0, rawBlindFr);
      const cm = computeNoteCommitment(stealth, assetId, dec.amount, effBlindFr);
      if (cm !== cm0Fr) throw new Error('Exec cm0 mismatch');
      sibA = cm1Fr;
      sibB = outPreFr;
      sibC = rfdPreFr;
    } else if (meta.slotInBundle === 1) {
      effBlindFr = computeTransactEffBlinding(nf0Fr, 1, rawBlindFr);
      const cm = computeNoteCommitment(stealth, assetId, dec.amount, effBlindFr);
      if (cm !== cm1Fr) throw new Error('Exec cm1 mismatch');
      sibA = cm0Fr;
      sibB = outPreFr;
      sibC = rfdPreFr;
    } else if (meta.slotInBundle === 2) {
      if (dec.amount !== siblingRecord.actualOut) throw new Error('Exec actualOut mismatch');
      if (computeExecOutPre(stealth, assetId, rawBlindFr) !== outPreFr) {
        throw new Error('Exec outPre mismatch');
      }
      effBlindFr = rawBlindFr;
      sibA = pair01Nf;
      sibC = rfdPreFr;
    } else if (meta.slotInBundle === 3) {
      if (dec.amount !== siblingRecord.netRefund) throw new Error('Exec netRefund mismatch');
      if (computeExecRfdPre(stealth, assetId, rawBlindFr) !== rfdPreFr) {
        throw new Error('Exec rfdPre mismatch');
      }
      effBlindFr = rawBlindFr;
      sibA = pair01Nf;
      sibB = outPreFr;
    } else {
      throw new Error('invalid Exec slotInBundle');
    }
  } else {
    throw new Error(`unsupported bundleKind: ${meta.bundleKind}`);
  }

  const commitment = frToBeBytes(computeNoteCommitment(stealth, assetId, dec.amount, effBlindFr));
  const nullifier = frToBeBytes(computeRealNullifier(nk, bundleLeafFr, meta.slotInBundle));

  return redactOwnedNote({
    poolId,
    bundleIndex,
    slotInBundle: meta.slotInBundle,
    bundleKind: meta.bundleKind,
    memoIndex,
    mint: copyOwnedBytes(dec.mint),
    amount: dec.amount,
    tweak: copyOwnedBytes(dec.tweak),
    blinding: frToBeBytes(effBlindFr),
    stealthOwner: copyOwnedBytes(dec.stealthOwner),
    commitment,
    bundleLeaf: copyOwnedBytes(bundleLeafBe),
    nullifier,
    sibA: frToBeBytes(sibA),
    sibB: frToBeBytes(sibB),
    sibC: frToBeBytes(sibC),
    producerNf0: frToBeBytes(producerNf0Fr),
    execOtherOutAmount: execOtherOut,
    execOtherRfdAmount: execOtherRfd,
    paymentId: copyOwnedBytes(dec.paymentId),
    isDynamic: dec.isDynamic,
    isRefund: dec.isRefund,
    spent: false,
    spentNfIndex: null,
    authenticated: false,
    frozenIntraSiblings: null,
  });
}

function verifyOwnedNoteOpening(note: OwnedNote): void {
  if (note.amount <= 0n || note.amount > U64_MAX) {
    throw new Error('owned note amount must be > 0');
  }
  const stealth = frFromBeBytesStrict(note.stealthOwner);
  const blind = frFromBeBytesStrict(note.blinding);
  const leaf = frFromBeBytesStrict(note.bundleLeaf);
  const sibA = frFromBeBytesStrict(note.sibA);
  const sibB = frFromBeBytesStrict(note.sibB);
  const sibC = frFromBeBytesStrict(note.sibC);
  const nf0 = frFromBeBytesStrict(note.producerNf0);
  const assetId = deriveAssetId(note.mint);
  const cm = computeNoteCommitment(stealth, assetId, note.amount, blind);
  if (!bytesEqual(frToBeBytes(cm), note.commitment)) {
    throw new Error('owned note commitment disagrees with opening');
  }

  let expectedLeaf: bigint;
  if (note.bundleKind === BUNDLE_KIND_DEPOSIT && note.slotInBundle === 0) {
    expectedLeaf = computeDepositBundle(
      computeDepositUserPre(stealth, blind),
      assetId,
      note.amount,
      note.bundleIndex,
    );
  } else if (note.bundleKind === BUNDLE_KIND_TRANSACT && note.slotInBundle === 0) {
    expectedLeaf = computeTransactBundle(cm, sibA, sibB, nf0);
  } else if (note.bundleKind === BUNDLE_KIND_TRANSACT && note.slotInBundle === 1) {
    expectedLeaf = computeTransactBundle(sibA, cm, sibB, nf0);
  } else if (note.bundleKind === BUNDLE_KIND_TRANSACT && note.slotInBundle === 2) {
    expectedLeaf = poseidon2Hash3(sibB, cm, DOMAIN_TRIPLE);
  } else if (note.bundleKind === BUNDLE_KIND_EXEC && note.slotInBundle === 0) {
    expectedLeaf = computeExecBundle(
      computeExecPre(computePair01Nf(cm, sibA, nf0), sibB, sibC),
      note.execOtherOutAmount,
      note.execOtherRfdAmount,
      note.bundleIndex,
    );
  } else if (note.bundleKind === BUNDLE_KIND_EXEC && note.slotInBundle === 1) {
    expectedLeaf = computeExecBundle(
      computeExecPre(computePair01Nf(sibA, cm, nf0), sibB, sibC),
      note.execOtherOutAmount,
      note.execOtherRfdAmount,
      note.bundleIndex,
    );
  } else if (note.bundleKind === BUNDLE_KIND_EXEC && note.slotInBundle === 2) {
    expectedLeaf = computeExecBundle(
      computeExecPre(sibA, computeExecOutPre(stealth, assetId, blind), sibC),
      note.amount,
      note.execOtherRfdAmount,
      note.bundleIndex,
    );
  } else if (note.bundleKind === BUNDLE_KIND_EXEC && note.slotInBundle === 3) {
    expectedLeaf = computeExecBundle(
      computeExecPre(sibA, sibB, computeExecRfdPre(stealth, assetId, blind)),
      note.execOtherOutAmount,
      note.amount,
      note.bundleIndex,
    );
  } else {
    throw new Error('invalid owned note bundleKind or slotInBundle');
  }
  if (expectedLeaf !== leaf) {
    throw new Error('owned note opening disagrees with bundleLeaf');
  }
}

export class CompactWalletStore {
  readonly poolId: number;
  birthdaySlot: bigint;
  finalizedSubroots: Uint8Array[] = [];
  frontierBundleStart = 0n;
  frontierBundles: Uint8Array[] = [];
  nextMemoIndex = 0n;
  nextNfIndex = 0n;
  /** Highest `nextNfIndex` scanned strictly after memos caught up to a matching `TreeState` head. */
  verifiedNfHorizon = 0n;
  notes: OwnedNote[] = [];
  private _generation = 0;

  constructor(poolId = 0, birthdaySlot = 0n) {
    if (!Number.isInteger(poolId) || poolId < 0 || poolId > 0xffff_ffff) {
      throw new RangeError(`poolId must be u32, got ${poolId}`);
    }
    this.poolId = poolId;
    this.birthdaySlot = parseStrictU64(birthdaySlot, 'birthdaySlot');
  }

  /** Monotonic generation counter incremented by `reset()` / `resetForRescan()` so in-flight scans cannot overwrite a reset store. */
  get generation(): number {
    return this._generation;
  }

  clone(): CompactWalletStore {
    const c = new CompactWalletStore(this.poolId, this.birthdaySlot);
    c.finalizedSubroots = clone32Packed(this.finalizedSubroots);
    c.frontierBundleStart = this.frontierBundleStart;
    c.frontierBundles = clone32Packed(this.frontierBundles);
    c.nextMemoIndex = this.nextMemoIndex;
    c.nextNfIndex = this.nextNfIndex;
    c.verifiedNfHorizon = this.verifiedNfHorizon;
    c.notes = this.notes.map(cloneNote);
    return c;
  }

  reset(birthdaySlot = 0n): void {
    const nextBirthday = parseStrictU64(birthdaySlot, 'birthdaySlot');
    for (const n of this.notes) {
      n.tweak.fill(0);
      n.blinding.fill(0);
    }
    this.birthdaySlot = nextBirthday;
    this.finalizedSubroots = [];
    this.frontierBundleStart = 0n;
    this.frontierBundles = [];
    this.nextMemoIndex = 0n;
    this.nextNfIndex = 0n;
    this.verifiedNfHorizon = 0n;
    this.notes = [];
    this._generation += 1;
  }

  /**
   * Clear all memo- and nullifier-derived wallet state (`notes`, `nextMemoIndex`, `nextNfIndex`)
   * and set a trusted `birthdaySlot`, preserving ONLY the `A_global`-verifiable forest cache.
   */
  resetForRescan(trustedBirthdaySlot: bigint): void {
    const nextBirthday = parseStrictU64(trustedBirthdaySlot, 'trustedBirthdaySlot');
    for (const n of this.notes) {
      n.tweak.fill(0);
      n.blinding.fill(0);
    }
    this.birthdaySlot = nextBirthday;
    this.nextMemoIndex = 0n;
    this.nextNfIndex = 0n;
    this.verifiedNfHorizon = 0n;
    this.notes = [];
    this._generation += 1;
  }

  toJSON(): SerializedCompactWalletStore {
    return {
      version: 2,
      poolId: this.poolId,
      birthdaySlot: this.birthdaySlot.toString(),
      finalizedSubroots: this.finalizedSubroots.map(bytesToHex),
      frontierBundleStart: this.frontierBundleStart.toString(),
      frontierBundles: this.frontierBundles.map(bytesToHex),
      nextMemoIndex: this.nextMemoIndex.toString(),
      nextNfIndex: this.nextNfIndex.toString(),
      verifiedNfHorizon: this.verifiedNfHorizon.toString(),
      notes: this.notes.map((n) => ({
        poolId: n.poolId,
        bundleIndex: n.bundleIndex.toString(),
        slotInBundle: n.slotInBundle,
        bundleKind: n.bundleKind,
        memoIndex: n.memoIndex.toString(),
        mint: bytesToHex(n.mint),
        amount: n.amount.toString(),
        tweak: bytesToHex(n.tweak),
        blinding: bytesToHex(n.blinding),
        stealthOwner: bytesToHex(n.stealthOwner),
        commitment: bytesToHex(n.commitment),
        bundleLeaf: bytesToHex(n.bundleLeaf),
        nullifier: bytesToHex(n.nullifier),
        sibA: bytesToHex(n.sibA),
        sibB: bytesToHex(n.sibB),
        sibC: bytesToHex(n.sibC),
        producerNf0: bytesToHex(n.producerNf0),
        execOtherOutAmount: n.execOtherOutAmount.toString(),
        execOtherRfdAmount: n.execOtherRfdAmount.toString(),
        paymentId: bytesToHex(n.paymentId),
        isDynamic: n.isDynamic,
        isRefund: n.isRefund,
        spent: n.spent,
        ...(n.spentNfIndex !== undefined && n.spentNfIndex !== null
          ? { spentNfIndex: n.spentNfIndex.toString() }
          : {}),
        authenticated: n.authenticated,
        frozenIntraSiblings: n.frozenIntraSiblings ? n.frozenIntraSiblings.map(bytesToHex) : null,
      })),
    };
  }

  toJsonString(): string {
    return JSON.stringify(this.toJSON());
  }

  static fromJSON(raw: SerializedCompactWalletStore | string): CompactWalletStore {
    const data: SerializedCompactWalletStore =
      typeof raw === 'string' ? (JSON.parse(raw) as SerializedCompactWalletStore) : raw;
    if (!data || typeof data !== 'object' || data.version !== 2) {
      throw new Error('Invalid or unsupported CompactWalletStore version (expected v2)');
    }
    if (
      typeof data.poolId !== 'number' ||
      !Number.isInteger(data.poolId) ||
      data.poolId < 0 ||
      data.poolId > 0xffff_ffff
    ) {
      throw new Error('Invalid or missing CompactWalletStore poolId (expected uint32)');
    }
    const store = new CompactWalletStore(data.poolId, parseStrictJsonU64(data.birthdaySlot, 'birthdaySlot'));
    if (BigInt(data.finalizedSubroots.length) > MAX_SUBROOTS) {
      throw new Error('finalizedSubroots exceeds MAX_SUBROOTS');
    }
    store.finalizedSubroots = data.finalizedSubroots.map((h, i) => {
      const b = hexToBytesExact(h, 32, `finalizedSubroots[${i}]`);
      if (!isCanonicalFr(b)) throw new Error(`Non-canonical Fr at finalizedSubroots[${i}]`);
      return b;
    });
    store.frontierBundleStart = parseStrictJsonU64(data.frontierBundleStart, 'frontierBundleStart');
    if (
      store.frontierBundleStart % SUBROOT_CHUNK_BUNDLES !== 0n ||
      store.frontierBundleStart > MAX_BUNDLES ||
      store.frontierBundleStart > BigInt(store.finalizedSubroots.length) * SUBROOT_CHUNK_BUNDLES
    ) {
      throw new Error('frontierBundleStart must be 256-aligned and contiguous with finalizedSubroots');
    }
    store.frontierBundles = data.frontierBundles.map((h, i) => {
      const b = hexToBytesExact(h, 32, `frontierBundles[${i}]`);
      if (!isCanonicalFr(b)) throw new Error(`Non-canonical Fr at frontierBundles[${i}]`);
      return b;
    });
    store.nextMemoIndex = parseStrictJsonU64(data.nextMemoIndex, 'nextMemoIndex');
    store.nextNfIndex = parseStrictJsonU64(data.nextNfIndex, 'nextNfIndex');
    const parsedHorizon =
      data.verifiedNfHorizon !== undefined
        ? parseStrictJsonU64(data.verifiedNfHorizon, 'verifiedNfHorizon')
        : 0n;
    store.verifiedNfHorizon = parsedHorizon > store.nextNfIndex ? store.nextNfIndex : parsedHorizon;

    const seen = new Set<string>();
    store.notes = data.notes.map((sn, i) => {
      if (sn.poolId !== store.poolId) {
        throw new Error(`store note[${i}] poolId mismatch`);
      }
      const bundleIndex = parseStrictJsonU64(sn.bundleIndex, `notes[${i}].bundleIndex`);
      if (bundleIndex >= MAX_BUNDLES || !Number.isInteger(sn.slotInBundle) || sn.slotInBundle < 0 || sn.slotInBundle > 3 || !Number.isInteger(sn.bundleKind) || sn.bundleKind < 0 || sn.bundleKind > 2) {
        throw new Error(`store note[${i}] coordinates out of range`);
      }
      const key = `${bundleIndex}:${sn.slotInBundle}`;
      if (seen.has(key)) throw new Error(`duplicate (${key}) in store`);
      seen.add(key);

      const tweak = hexToBytesExact(sn.tweak, 32, `notes[${i}].tweak`);
      const blinding = hexToBytesExact(sn.blinding, 32, `notes[${i}].blinding`);
      const stealthOwner = hexToBytesExact(sn.stealthOwner, 32, `notes[${i}].stealthOwner`);
      const commitment = hexToBytesExact(sn.commitment, 32, `notes[${i}].commitment`);
      const bundleLeaf = hexToBytesExact(sn.bundleLeaf, 32, `notes[${i}].bundleLeaf`);
      const nullifier = hexToBytesExact(sn.nullifier, 32, `notes[${i}].nullifier`);
      const sibA = hexToBytesExact(sn.sibA, 32, `notes[${i}].sibA`);
      const sibB = hexToBytesExact(sn.sibB, 32, `notes[${i}].sibB`);
      const sibC = hexToBytesExact(sn.sibC, 32, `notes[${i}].sibC`);
      const producerNf0 = hexToBytesExact(sn.producerNf0, 32, `notes[${i}].producerNf0`);
      for (const f of [tweak, blinding, stealthOwner, commitment, bundleLeaf, nullifier, sibA, sibB, sibC, producerNf0]) {
        if (!isCanonicalFr(f)) throw new Error(`Non-canonical Fr field in notes[${i}]`);
      }
      let frozenIntraSiblings: Uint8Array[] | null = null;
      if (sn.frozenIntraSiblings !== null) {
        if (sn.frozenIntraSiblings.length !== SUBROOT_CHUNK_LEVELS) {
          throw new Error(`notes[${i}].frozenIntraSiblings must have length ${SUBROOT_CHUNK_LEVELS}`);
        }
        frozenIntraSiblings = sn.frozenIntraSiblings.map((h, j) => {
          const b = hexToBytesExact(h, 32, `notes[${i}].frozenIntraSiblings[${j}]`);
          if (!isCanonicalFr(b)) throw new Error(`Non-canonical Fr in frozenIntraSiblings`);
          return b;
        });
      }
      if (
        typeof sn.isDynamic !== 'boolean' ||
        typeof sn.isRefund !== 'boolean' ||
        typeof sn.spent !== 'boolean' ||
        typeof sn.authenticated !== 'boolean'
      ) {
        throw new TypeError(
          `store note[${i}] boolean flags (isDynamic, isRefund, spent, authenticated) must be JSON booleans`,
        );
      }
      let spentNfIndex: bigint | null = null;
      if (sn.spentNfIndex !== undefined && sn.spentNfIndex !== null) {
        spentNfIndex = parseStrictJsonU64(sn.spentNfIndex, `notes[${i}].spentNfIndex`);
        if (!sn.spent || spentNfIndex >= store.nextNfIndex) {
          throw new RangeError(`store note[${i}] spentNfIndex out of range`);
        }
      }
      return redactOwnedNote({
        poolId: sn.poolId,
        bundleIndex,
        slotInBundle: sn.slotInBundle,
        bundleKind: sn.bundleKind,
        memoIndex: parseStrictJsonU64(sn.memoIndex, `notes[${i}].memoIndex`),
        mint: hexToBytesExact(sn.mint, 32, `notes[${i}].mint`),
        amount: parseStrictJsonU64(sn.amount, `notes[${i}].amount`),
        tweak,
        blinding,
        stealthOwner,
        commitment,
        bundleLeaf,
        nullifier,
        sibA,
        sibB,
        sibC,
        producerNf0,
        execOtherOutAmount: parseStrictJsonU64(sn.execOtherOutAmount, `notes[${i}].execOtherOutAmount`),
        execOtherRfdAmount: parseStrictJsonU64(sn.execOtherRfdAmount, `notes[${i}].execOtherRfdAmount`),
        paymentId: hexToBytesExact(sn.paymentId, MEMO_PAYMENT_ID_LEN, `notes[${i}].paymentId`),
        isDynamic: sn.isDynamic,
        isRefund: sn.isRefund,
        spent: sn.spent,
        spentNfIndex,
        authenticated: sn.authenticated,
        frozenIntraSiblings,
      });
    });
    return store;
  }

  /**
   * Restore ONLY the `A_global`-verifiable forest cache from an untrusted backup JSON while
   * discarding cached notes, payment IDs, spent flags, and scan cursors and setting `trustedBirthdaySlot`.
   */
  static fromUntrustedCacheWithBirthday(
    raw: SerializedCompactWalletStore | string,
    expectedPoolId: number,
    trustedBirthdaySlot: bigint,
  ): CompactWalletStore {
    const store = CompactWalletStore.fromJSON(raw);
    if (store.poolId !== expectedPoolId) {
      throw new Error('untrusted backup poolId disagrees with expectedPoolId');
    }
    store.resetForRescan(trustedBirthdaySlot);
    return store;
  }

  unspentNotes(mint?: Uint8Array | null): OwnedNote[] {
    return this.notes.filter(
      (n) => n.authenticated && !n.spent && (!mint || bytesEqual(n.mint, mint)),
    );
  }

  notesByPaymentId(
    paymentId: Uint8Array,
    includeSpent = false,
    mint?: Uint8Array | null,
  ): OwnedNote[] {
    return this.notes.filter(
      (n) =>
        n.authenticated &&
        (includeSpent || !n.spent) &&
        bytesEqual(n.paymentId, paymentId) &&
        (!mint || bytesEqual(n.mint, mint)),
    );
  }

  /** Authenticated unspent balances keyed by Base58 Solana mint address. */
  balances(): Map<string, bigint> {
    const out = new Map<string, bigint>();
    for (const n of this.notes) {
      if (n.authenticated && !n.spent) {
        const key = base58Encode(n.mint);
        out.set(key, (out.get(key) ?? 0n) + n.amount);
      }
    }
    return out;
  }

  /** Ingest `SubrootPage` accounts (`10,240 B`, 318 height-8 roots each) contiguously and atomically. */
  ingestSubrootPages(subrootPages: readonly PageInput[], finalizedCount?: bigint | null): void {
    const maxRoots = finalizedCount != null && finalizedCount < MAX_SUBROOTS ? finalizedCount : MAX_SUBROOTS;
    const dedup = new Map<bigint, { raw: Uint8Array; cnt: number }>();

    for (const { pageSeq: rawSeq, data: raw } of subrootPages) {
      const pageSeq = toBigSeq(rawSeq);
      if (raw.byteLength !== SUBROOT_PAGE_LEN) throw new Error('invalid SubrootPage length');
      const v = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
      if (
        readMagic(raw) !== SUBROOT_MAGIC ||
        raw[PG_OFF_VERSION] !== PROTOCOL_VERSION ||
        v.getUint32(PG_OFF_POOL_ID, true) !== this.poolId ||
        v.getBigUint64(PG_OFF_PAGE_SEQ, true) !== pageSeq
      ) {
        throw new Error('invalid SubrootPage header');
      }
      const cnt = v.getUint16(PG_OFF_COUNT, true);
      if (cnt > SUBROOTS_PER_PAGE) throw new Error('SubrootPage count exceeds capacity');
      const baseIdx = pageSeq * BigInt(SUBROOTS_PER_PAGE);
      if (baseIdx > MAX_SUBROOTS) throw new Error('SubrootPage seq out of range');
      for (let i = 0; i < cnt; i++) {
        const root = raw.subarray(SR_OFF_ROOTS + i * 32, SR_OFF_ROOTS + (i + 1) * 32);
        if (!isCanonicalFr(root)) throw new Error('Non-canonical Fr in SubrootPage');
        const idx = Number(baseIdx) + i;
        if (idx < this.finalizedSubroots.length && !bytesEqual(this.finalizedSubroots[idx]!, root)) {
          throw new Error('SubrootPage conflicts with persisted finalizedSubroots');
        }
      }
      const prev = dedup.get(pageSeq);
      if (prev) {
        const overlap = Math.min(prev.cnt, cnt);
        if (!sliceEqual(prev.raw, SR_OFF_ROOTS, raw, SR_OFF_ROOTS, overlap * 32)) {
          throw new Error('conflicting duplicate SubrootPage');
        }
        if (cnt > prev.cnt) dedup.set(pageSeq, { raw, cnt });
      } else {
        dedup.set(pageSeq, { raw, cnt });
      }
    }

    const sortedSeqs = [...dedup.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    let runningLen = this.finalizedSubroots.length;
    const validated: Array<{ baseIdx: number; roots: Uint8Array[] }> = [];
    for (const seq of sortedSeqs) {
      const { raw, cnt } = dedup.get(seq)!;
      const baseIdx = Number(seq * BigInt(SUBROOTS_PER_PAGE));
      if (baseIdx > runningLen) {
        throw new Error('SubrootPage sequence gap exceeds contiguous frontier');
      }
      const endBig = BigInt(baseIdx + cnt) < maxRoots ? BigInt(baseIdx + cnt) : maxRoots;
      const endIdx = Number(endBig);
      if (endIdx <= baseIdx) continue;
      const roots: Uint8Array[] = [];
      for (let i = 0; i < endIdx - baseIdx; i++) {
        roots.push(copyOwnedBytes(raw.subarray(SR_OFF_ROOTS + i * 32, SR_OFF_ROOTS + (i + 1) * 32)));
      }
      runningLen = Math.max(runningLen, endIdx);
      validated.push({ baseIdx, roots });
    }

    for (const { baseIdx, roots } of validated) {
      for (let i = 0; i < roots.length; i++) {
        const idx = baseIdx + i;
        if (idx === this.finalizedSubroots.length) {
          this.finalizedSubroots.push(roots[i]!);
        } else {
          this.finalizedSubroots[idx] = roots[i]!;
        }
      }
    }
  }

  /** Ingest `BundlePage` accounts contiguously and atomically, freezing complete 256-bundle chunks. */
  ingestBundlePages(bundlePages: readonly PageInput[], maxBundleIndex?: bigint | null): void {
    const cap = maxBundleIndex ?? U64_MAX;
    const byIdx = new Map<bigint, Uint8Array>();

    for (const { pageSeq: rawSeq, data: raw } of bundlePages) {
      const pageSeq = toBigSeq(rawSeq);
      if (raw.byteLength !== BUNDLE_PAGE_LEN) throw new Error('invalid BundlePage length');
      const v = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
      if (
        readMagic(raw) !== BUNDLE_MAGIC ||
        raw[PG_OFF_VERSION] !== PROTOCOL_VERSION ||
        v.getUint32(PG_OFF_POOL_ID, true) !== this.poolId ||
        v.getBigUint64(PG_OFF_PAGE_SEQ, true) !== pageSeq
      ) {
        throw new Error('invalid BundlePage header');
      }
      const cnt = v.getUint16(PG_OFF_COUNT, true);
      if (cnt > BUNDLES_PER_PAGE) throw new Error('BundlePage count exceeds capacity');
      const base = pageSeq * BigInt(BUNDLES_PER_PAGE);
      for (let i = 0; i < cnt; i++) {
        const bIdx = base + BigInt(i);
        if (bIdx >= cap) break;
        const leaf = copyOwnedBytes(raw.subarray(BN_OFF_BUNDLES + i * 32, BN_OFF_BUNDLES + (i + 1) * 32));
        if (!isCanonicalFr(leaf)) throw new Error('Non-canonical Fr in BundlePage');
        const prev = byIdx.get(bIdx);
        if (prev && !bytesEqual(prev, leaf)) {
          throw new Error('conflicting duplicate BundlePage');
        }
        byIdx.set(bIdx, leaf);
      }
    }

    const sortedIdxs = [...byIdx.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const curEnd = this.frontierBundleStart + BigInt(this.frontierBundles.length);
    const toAppend: Uint8Array[] = [];
    for (const idx of sortedIdxs) {
      if (idx < this.frontierBundleStart) continue;
      const leaf = byIdx.get(idx)!;
      const rel = Number(idx - this.frontierBundleStart);
      if (rel < this.frontierBundles.length) {
        if (!bytesEqual(this.frontierBundles[rel]!, leaf)) {
          throw new Error('BundlePage leaf mismatch against persisted frontier');
        }
      } else if (idx === curEnd + BigInt(toAppend.length)) {
        toAppend.push(leaf);
      } else if (idx > curEnd + BigInt(toAppend.length)) {
        throw new Error('BundlePage gap exceeds contiguous frontier');
      }
    }

    const staged = this.clone();
    for (const leaf of toAppend) staged.frontierBundles.push(copyOwnedBytes(leaf));
    staged.freezeCompleteFrontierChunks();
    this.adopt(staged);
  }

  /**
   * Freeze 8-level binary intra-chunk siblings for owned notes in complete 256-bundle frontier chunks,
   * AND unconditionally authenticate EVERY complete chunk against `finalizedSubroots`.
   */
  freezeCompleteFrontierChunks(): void {
    const chunkSize = Number(SUBROOT_CHUNK_BUNDLES);
    const completeChunks = Math.floor(this.frontierBundles.length / chunkSize);
    if (completeChunks === 0) return;

    const pendingUpdates: Array<{ noteIdx: number; sibs: Uint8Array[] }> = [];
    for (let c = 0; c < completeChunks; c++) {
      const chunkStart = this.frontierBundleStart + BigInt(c) * SUBROOT_CHUNK_BUNDLES;
      const chunkEnd = chunkStart + SUBROOT_CHUNK_BUNDLES;
      const chunkSlice = this.frontierBundles.slice(c * chunkSize, (c + 1) * chunkSize);
      const chunkIdx = Number(chunkStart / SUBROOT_CHUNK_BUNDLES);
      const hasSubroot = chunkIdx < this.finalizedSubroots.length;
      const needNoteFreeze = this.notes.some(
        (n) =>
          n.bundleIndex >= chunkStart &&
          n.bundleIndex < chunkEnd &&
          n.frozenIntraSiblings === null,
      );
      if (!hasSubroot && !needNoteFreeze) continue;

      const frs = chunkSlice.map((b) => frFromBeBytesStrict(b));
      if (hasSubroot) {
        const { root } = computeBinaryChunk256RootAndSiblings(frs, 0);
        if (!bytesEqual(this.finalizedSubroots[chunkIdx]!, frToBeBytes(root))) {
          throw new Error('frontier 256-bundle chunk root disagrees with finalizedSubroots');
        }
      }
      for (let noteIdx = 0; noteIdx < this.notes.length; noteIdx++) {
        const note = this.notes[noteIdx]!;
        if (
          note.bundleIndex >= chunkStart &&
          note.bundleIndex < chunkEnd &&
          note.frozenIntraSiblings === null
        ) {
          const offset = Number(note.bundleIndex - chunkStart);
          if (!bytesEqual(chunkSlice[offset]!, note.bundleLeaf)) {
            throw new Error('owned note bundleLeaf disagrees with frontier chunk');
          }
          const { siblings } = computeBinaryChunk256RootAndSiblings(frs, offset);
          pendingUpdates.push({ noteIdx, sibs: siblings.map((s) => frToBeBytes(s)) });
        }
      }
    }
    for (const { noteIdx, sibs } of pendingUpdates) {
      this.notes[noteIdx]!.frozenIntraSiblings = sibs;
    }
  }

  /**
   * Prune sealed 256-bundle chunks from the head of `frontierBundles` once finalized, below
   * `stableBundleIndex`, and every unspent owned note inside them has frozen intra-chunk siblings.
   */
  pruneFrontier(stableBundleIndex: bigint): void {
    const chunkSize = Number(SUBROOT_CHUNK_BUNDLES);
    const totalChunks = Math.floor(this.frontierBundles.length / chunkSize);
    let dropChunks = 0;
    while (dropChunks < totalChunks) {
      const chunkStart = this.frontierBundleStart + BigInt(dropChunks) * SUBROOT_CHUNK_BUNDLES;
      const chunkEnd = chunkStart + SUBROOT_CHUNK_BUNDLES;
      const chunkIdx = Number(chunkStart / SUBROOT_CHUNK_BUNDLES);
      if (chunkEnd > stableBundleIndex || chunkIdx >= this.finalizedSubroots.length) break;
      const hasUnfrozen = this.notes.some(
        (n) =>
          n.bundleIndex >= chunkStart &&
          n.bundleIndex < chunkEnd &&
          n.frozenIntraSiblings === null,
      );
      if (hasUnfrozen) break;
      dropChunks++;
    }
    if (dropChunks > 0) {
      const dropN = dropChunks * chunkSize;
      this.frontierBundles.splice(0, dropN);
      this.frontierBundleStart += BigInt(dropN);
    }
  }

  /**
   * Ingest `MemoPage`s, verifying public sealed-chunk roots, `KemEnvelopePage` digests, and
   * `BundlePage <-> SiblingRecord` hashes BEFORE memo decryption (zero ownership oracle).
   * Returns the number of newly discovered owned notes.
   */
  ingestMemoPages(params: {
    fvk: FullViewingKey;
    memoPages: readonly PageInput[];
    bundlePages: readonly PageInput[];
    siblingPages: readonly PageInput[];
    kemPages: readonly PageInput[];
    maxMemoIndex?: bigint | null;
  }): number {
    const bundlesMap = new Map<bigint, Uint8Array>();
    for (let i = 0; i < this.frontierBundles.length; i++) {
      bundlesMap.set(this.frontierBundleStart + BigInt(i), this.frontierBundles[i]!);
    }
    for (const { pageSeq: rawSeq, data: raw } of params.bundlePages) {
      const seq = toBigSeq(rawSeq);
      if (raw.byteLength !== BUNDLE_PAGE_LEN) throw new Error('invalid BundlePage');
      const v = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
      if (
        readMagic(raw) !== BUNDLE_MAGIC ||
        raw[PG_OFF_VERSION] !== PROTOCOL_VERSION ||
        v.getUint32(PG_OFF_POOL_ID, true) !== this.poolId ||
        v.getBigUint64(PG_OFF_PAGE_SEQ, true) !== seq
      ) {
        throw new Error('invalid BundlePage header');
      }
      const cnt = v.getUint16(PG_OFF_COUNT, true);
      if (cnt > BUNDLES_PER_PAGE) throw new Error('BundlePage count out of range');
      const base = seq * BigInt(BUNDLES_PER_PAGE);
      for (let i = 0; i < cnt; i++) {
        const bi = base + BigInt(i);
        const leaf = copyOwnedBytes(
          raw.subarray(BN_OFF_BUNDLES + i * 32, BN_OFF_BUNDLES + (i + 1) * 32),
        );
        if (!isCanonicalFr(leaf)) throw new Error('Non-canonical Fr in BundlePage');
        const existing = bundlesMap.get(bi);
        if (existing) {
          if (!bytesEqual(existing, leaf)) {
            throw new Error('BundlePage leaf conflicts with persisted frontier or duplicate page');
          }
        } else {
          bundlesMap.set(bi, leaf);
        }
      }
    }

    const siblingsMap = new Map<number, SiblingRecord>();
    for (const { pageSeq: rawSeq, data: raw } of params.siblingPages) {
      const seq = toBigSeq(rawSeq);
      if (raw.byteLength !== SIBLING_PAGE_LEN) throw new Error('invalid SiblingPage');
      const v = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
      if (
        readMagic(raw) !== SIBLING_MAGIC ||
        raw[PG_OFF_VERSION] !== PROTOCOL_VERSION ||
        v.getUint32(PG_OFF_POOL_ID, true) !== this.poolId ||
        v.getBigUint64(PG_OFF_PAGE_SEQ, true) !== seq
      ) {
        throw new Error('invalid SiblingPage header');
      }
      const cnt = v.getUint16(PG_OFF_COUNT, true);
      if (cnt > SIBLINGS_PER_PAGE) throw new Error('SiblingPage count out of range');
      const base = seq * BigInt(SIBLINGS_PER_PAGE);
      for (let i = 0; i < cnt; i++) {
        const off = SB_OFF_RECORDS + i * SIBLING_RECORD_LEN;
        const rec = decodeSiblingRecord(raw, off);
        if (!rec) throw new Error('corrupt SiblingRecord');
        const idxBig = base + BigInt(i);
        if (idxBig <= 0xffff_ffffn) {
          const idx = Number(idxBig);
          const prev = siblingsMap.get(idx);
          if (prev) {
            if (!siblingRecordsEqual(prev, rec)) throw new Error('conflicting duplicate SiblingPage');
          } else {
            siblingsMap.set(idx, rec);
          }
        }
      }
    }

    const kemsMap = new Map<number, Uint8Array>();
    for (const { pageSeq: rawSeq, data: raw } of params.kemPages) {
      const seq = toBigSeq(rawSeq);
      if (raw.byteLength !== KEM_PAGE_LEN) throw new Error('invalid KemEnvelopePage');
      const v = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
      if (
        readMagic(raw) !== KEM_PAGE_MAGIC ||
        raw[PG_OFF_VERSION] !== PROTOCOL_VERSION ||
        v.getUint32(PG_OFF_POOL_ID, true) !== this.poolId ||
        v.getBigUint64(PG_OFF_PAGE_SEQ, true) !== seq
      ) {
        throw new Error('invalid KemEnvelopePage header');
      }
      const cnt = v.getUint16(PG_OFF_COUNT, true);
      if (cnt > KEMS_PER_PAGE) throw new Error('KemEnvelopePage count out of range');
      const base = seq * BigInt(KEMS_PER_PAGE);
      for (let i = 0; i < cnt; i++) {
        const ct = raw.subarray(KM_OFF_CAPSULES + i * XWING_CT_LEN, KM_OFF_CAPSULES + (i + 1) * XWING_CT_LEN);
        const idxBig = base + BigInt(i);
        if (idxBig <= 0xffff_ffffn) {
          const idx = Number(idxBig);
          const prev = kemsMap.get(idx);
          if (prev) {
            if (!bytesEqual(prev, ct)) throw new Error('conflicting duplicate KemEnvelopePage');
          } else {
            kemsMap.set(idx, ct);
          }
        }
      }
    }

    // Validate EVERY MemoPage header BEFORE sorting/deduplicating so header validation is
    // strictly order-independent even when duplicate pageSeqs appear in the same batch.
    const sortedRaw = params.memoPages
      .map((p) => {
        const seq = toBigSeq(p.pageSeq);
        const raw = p.data;
        if (!(raw instanceof Uint8Array) || raw.byteLength !== MEMO_PAGE_LEN) {
          throw new Error('invalid MemoPage length');
        }
        const v = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
        if (
          readMagic(raw) !== MEMO_MAGIC ||
          raw[PG_OFF_VERSION] !== PROTOCOL_VERSION ||
          v.getUint32(PG_OFF_POOL_ID, true) !== this.poolId ||
          v.getBigUint64(PG_OFF_PAGE_SEQ, true) !== seq
        ) {
          throw new Error('invalid MemoPage header');
        }
        const cnt = v.getUint16(PG_OFF_COUNT, true);
        if (cnt > MEMO_NOTES_PER_PAGE) {
          throw new Error('MemoPage count out of range');
        }
        return { seq, raw, cnt };
      })
      .sort((a, b) => (a.seq < b.seq ? -1 : a.seq > b.seq ? 1 : 0));
    const sortedMemos: Array<{ seq: bigint; raw: Uint8Array; cnt: number }> = [];
    for (const item of sortedRaw) {
      const last = sortedMemos[sortedMemos.length - 1];
      if (last && last.seq === item.seq) {
        const overlap = Math.min(last.cnt, item.cnt);
        if (
          !sliceEqual(last.raw, MM_OFF_VIEW_TAGS, item.raw, MM_OFF_VIEW_TAGS, overlap * 2) ||
          !sliceEqual(last.raw, MM_OFF_EPHEMERAL_PKS, item.raw, MM_OFF_EPHEMERAL_PKS, overlap * 32) ||
          !sliceEqual(last.raw, MM_OFF_CIPHERTEXTS, item.raw, MM_OFF_CIPHERTEXTS, overlap * MEMO_CT_LEN) ||
          !sliceEqual(last.raw, MM_OFF_METAS, item.raw, MM_OFF_METAS, overlap * MEMO_META_LEN)
        ) {
          throw new Error('conflicting duplicate MemoPage in batch');
        }
        if (item.cnt > last.cnt) sortedMemos[sortedMemos.length - 1] = item;
        continue;
      }
      sortedMemos.push(item);
    }

    // Public sealed-chunk authentication BEFORE decryption (zero ownership oracle)
    const verifiedChunks = new Map<bigint, bigint[]>();
    const candidateChunks = new Set<bigint>();
    for (const bi of bundlesMap.keys()) {
      const chunkIdx = bi / SUBROOT_CHUNK_BUNDLES;
      if (Number(chunkIdx) < this.finalizedSubroots.length) candidateChunks.add(chunkIdx);
    }
    for (const chunkIdx of candidateChunks) {
      const startBi = chunkIdx * SUBROOT_CHUNK_BUNDLES;
      const chunkFr: bigint[] = [];
      let haveAll = true;
      for (let off = 0n; off < SUBROOT_CHUNK_BUNDLES; off++) {
        const leafB = bundlesMap.get(startBi + off);
        if (!leafB) {
          haveAll = false;
          break;
        }
        chunkFr.push(frFromBeBytesStrict(leafB));
      }
      if (haveAll) {
        const { root } = computeBinaryChunk256RootAndSiblings(chunkFr, 0);
        if (!bytesEqual(frToBeBytes(root), this.finalizedSubroots[Number(chunkIdx)]!)) {
          throw new Error('BundlePage sealed chunk root disagrees with finalizedSubroots');
        }
        verifiedChunks.set(chunkIdx, chunkFr);
      }
    }

    const capMemo = params.maxMemoIndex ?? U64_MAX;
    let pendingNextMemo = this.nextMemoIndex;
    const newNotes: OwnedNote[] = [];
    const seenCoords = new Set<string>(this.notes.map((n) => `${n.bundleIndex}:${n.slotInBundle}`));

    for (const { seq, raw } of sortedMemos) {
      if (raw.byteLength !== MEMO_PAGE_LEN) throw new Error('invalid MemoPage length');
      const v = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
      if (
        readMagic(raw) !== MEMO_MAGIC ||
        raw[PG_OFF_VERSION] !== PROTOCOL_VERSION ||
        v.getUint32(PG_OFF_POOL_ID, true) !== this.poolId ||
        v.getBigUint64(PG_OFF_PAGE_SEQ, true) !== seq
      ) {
        throw new Error('invalid MemoPage header');
      }
      const cnt = v.getUint16(PG_OFF_COUNT, true);
      if (cnt > MEMO_NOTES_PER_PAGE) throw new Error('MemoPage count out of range');
      const pageBase = seq * BigInt(MEMO_NOTES_PER_PAGE);
      if (pageBase > pendingNextMemo) {
        throw new Error('MemoPage sequence gap exceeds nextMemoIndex');
      }
      const startSlot = pendingNextMemo > pageBase ? Number(pendingNextMemo - pageBase) : 0;
      const pageEnd = pageBase + BigInt(cnt);
      const limitU64 = pageEnd < capMemo ? pageEnd : capMemo;
      const limitSlot = limitU64 > pageBase ? Number(limitU64 - pageBase) : 0;

      for (let slot = startSlot; slot < limitSlot; slot++) {
        const memoIdx = pageBase + BigInt(slot);
        const meta = decodeMemoMeta(raw, MM_OFF_METAS + slot * MEMO_META_LEN);
        if (!meta) throw new Error('corrupt MemoMeta');

        const memoEntry = new Uint8Array(MEMO_ENTRY_WIRE_LEN);
        memoEntry.set(raw.subarray(MM_OFF_VIEW_TAGS + slot * 2, MM_OFF_VIEW_TAGS + (slot + 1) * 2), 0);
        memoEntry.set(
          raw.subarray(MM_OFF_EPHEMERAL_PKS + slot * 32, MM_OFF_EPHEMERAL_PKS + (slot + 1) * 32),
          2,
        );
        memoEntry.set(
          raw.subarray(
            MM_OFF_CIPHERTEXTS + slot * MEMO_CT_LEN,
            MM_OFF_CIPHERTEXTS + (slot + 1) * MEMO_CT_LEN,
          ),
          34,
        );

        const hasKem = (meta.flags & MEMO_META_FLAG_HAS_KEM) !== 0 && meta.kemIndex !== MEMO_INDEX_NONE;
        let kemCtOpt: Uint8Array | null = null;
        if (hasKem) {
          const ct = kemsMap.get(meta.kemIndex);
          if (!ct) throw new Error('missing KemEnvelopePage for memo');
          if (!bytesEqual(computeKemId(ct), memoEntry.subarray(2, 34))) {
            throw new Error('KemEnvelopePage capsule digest disagrees with MemoPage kem_id');
          }
          kemCtOpt = ct;
        }

        const bi = BigInt(meta.bundleIndex >>> 0);
        const chunkIdx = bi / SUBROOT_CHUNK_BUNDLES;
        if (Number(chunkIdx) < this.finalizedSubroots.length && !verifiedChunks.has(chunkIdx)) {
          throw new Error(
            'incomplete sealed 256-bundle chunk for memo (all 256 leaves required before decryption)',
          );
        }
        const bundleLeaf = bundlesMap.get(bi);
        if (!bundleLeaf) throw new Error('missing BundlePage for memo');
        const bundleLeafFr = frFromBeBytesStrict(bundleLeaf);

        let sibOpt: SiblingRecord | null = null;
        if (meta.siblingIndex !== MEMO_INDEX_NONE) {
          sibOpt = siblingsMap.get(meta.siblingIndex) ?? null;
          if (!sibOpt) throw new Error('missing SiblingPage for memo');
        }

        // Public BundlePage <-> SiblingRecord check BEFORE decryption
        if (meta.bundleKind === BUNDLE_KIND_TRANSACT) {
          if (!sibOpt || sibOpt.kind !== 'transact') {
            throw new Error('missing or wrong-kind Transact SiblingRecord');
          }
          if (
            computeTransactBundle(
              frFromBeBytesStrict(sibOpt.cm0),
              frFromBeBytesStrict(sibOpt.cm1),
              frFromBeBytesStrict(sibOpt.cm2),
              frFromBeBytesStrict(sibOpt.nf0),
            ) !== bundleLeafFr
          ) {
            throw new Error('Transact SiblingRecord disagrees with BundlePage leaf');
          }
        } else if (meta.bundleKind === BUNDLE_KIND_EXEC) {
          if (!sibOpt || sibOpt.kind !== 'exec') {
            throw new Error('missing or wrong-kind ExecViaEscrow SiblingRecord');
          }
          if (sibOpt.bundleIndex !== bi) {
            throw new Error('ExecViaEscrow SiblingRecord bundleIndex mismatch');
          }
          const pair01Nf = computePair01Nf(
            frFromBeBytesStrict(sibOpt.cm0),
            frFromBeBytesStrict(sibOpt.cm1),
            frFromBeBytesStrict(sibOpt.nf0),
          );
          const execPre = computeExecPre(
            pair01Nf,
            frFromBeBytesStrict(sibOpt.outPre),
            frFromBeBytesStrict(sibOpt.rfdPre),
          );
          if (computeExecBundle(execPre, sibOpt.actualOut, sibOpt.netRefund, bi) !== bundleLeafFr) {
            throw new Error('ExecViaEscrow SiblingRecord disagrees with BundlePage leaf');
          }
        } else if (meta.bundleKind !== BUNDLE_KIND_DEPOSIT) {
          throw new Error('unsupported bundleKind in MemoMeta');
        }

        const isDynamic = (meta.flags & MEMO_META_FLAG_DYNAMIC) !== 0;
        const isRefund = (meta.flags & MEMO_META_FLAG_REFUND) !== 0;
        const dec = tryDecryptMemoEntry(params.fvk, memoEntry, kemCtOpt, isDynamic, isRefund);
        if (dec) {
          const coordKey = `${bi}:${meta.slotInBundle}`;
          if (!seenCoords.has(coordKey)) {
            const verifiedChunk = verifiedChunks.get(chunkIdx);
            const frozenSibs = verifiedChunk
              ? computeBinaryChunk256RootAndSiblings(
                  verifiedChunk,
                  Number(bi % SUBROOT_CHUNK_BUNDLES),
                ).siblings.map((s) => frToBeBytes(s))
              : null;
            try {
              const note = buildVerifiedOwnedNote({
                poolId: this.poolId,
                fvk: params.fvk,
                memoIndex: memoIdx,
                meta,
                dec,
                bundleLeafBe: bundleLeaf,
                siblingRecord: sibOpt,
              });
              if (!note.frozenIntraSiblings) note.frozenIntraSiblings = frozenSibs;
              seenCoords.add(coordKey);
              newNotes.push(note);
            } catch {
              // Sender-crafted malformed memo against an already-authenticated leaf/sibling -> skip safely
            }
          }
        }
        pendingNextMemo = memoIdx + 1n;
      }
    }

    const staged = this.clone();
    for (const note of newNotes) staged.notes.push(note);
    staged.nextMemoIndex = pendingNextMemo;
    if (newNotes.length > 0 && staged.nextNfIndex > staged.verifiedNfHorizon) {
      // Rewind any out-of-order unverified nullifier cursor back to the last verified memo-complete
      // horizon, reconciling spend marks at or beyond the new cursor AND de-authenticating any
      // cleared spend so it NEVER reappears in spendable balances before replay completes (Codex R4 H1 + R5 M01).
      staged.rewindNfCursor(staged.verifiedNfHorizon, true);
    }
    staged.freezeCompleteFrontierChunks();
    this.adopt(staged);
    return newNotes.length;
  }

  /**
   * Atomically rewind `this.nextNfIndex` to `targetNfIndex`, clearing spend marks observed at
   * `spentNfIndex >= targetNfIndex` and failing closed if a spent note lacks `spentNfIndex`.
   * When `clearAuthenticated` is true (memo-discovery mid-sync rewind), any note whose observed
   * spend was cleared is marked `authenticated = false` so it remains ineligible for spending
   * (including across JSON save/reload) until nullifier replay and re-authentication complete.
   */
  private rewindNfCursor(targetNfIndex: bigint, clearAuthenticated: boolean): void {
    if (this.nextNfIndex <= targetNfIndex) return;
    for (const note of this.notes) {
      if (note.spent) {
        if (note.spentNfIndex === undefined || note.spentNfIndex === null) {
          throw new Error('cannot rewind nullifier cursor past spent note without spentNfIndex');
        }
        if (note.spentNfIndex >= targetNfIndex) {
          note.spent = false;
          note.spentNfIndex = null;
          if (clearAuthenticated) {
            note.authenticated = false;
          }
        }
      }
    }
    this.nextNfIndex = targetNfIndex;
    if (this.verifiedNfHorizon > targetNfIndex) {
      this.verifiedNfHorizon = targetNfIndex;
    }
  }

  /**
   * Verify that `this.finalizedSubroots` and `this.frontierBundles` reproduce EVERY covered peak
   * in `TreeState.livePeaks` AND that `TreeState.livePeaks` matches `GlobalRootHistory.aGlobal`
   * under the frozen verifying key (`vkId = 0`) — identically for every wallet (zero oracle).
   */
  verifyForestAgainstTreeAndVk(
    treeRaw: Uint8Array,
    roots: GlobalRootHistory,
  ): RootSnapshotChoice {
    const treeHdr = decodeTreeStateWithOptionalStable(treeRaw);
    const { live: liveSnap } = CompactWalletStore.snapshotsForWitnessSelection(treeRaw, roots);
    let expectedSubrootCount = 0n;
    for (let h = SUBROOT_CHUNK_LEVELS; h < FOREST_HEIGHT; h++) {
      expectedSubrootCount += BigInt(liveSnap.digits[h]!) << BigInt(h - SUBROOT_CHUNK_LEVELS);
    }
    if (treeHdr.subrootCount !== expectedSubrootCount) {
      throw new Error('TreeState subrootCount disagrees with live peak digits');
    }
    const computedAGlobal = computeAGlobalCompressedCached(liveSnap.peaks);
    if (!bytesEqual(computedAGlobal, liveSnap.aGlobal)) {
      throw new Error('TreeState live peaks A_global disagrees with GlobalRootHistory under active VK');
    }

    if (this.frontierBundleStart > BigInt(this.finalizedSubroots.length) * SUBROOT_CHUNK_BUNDLES) {
      throw new Error('frontierBundleStart leaves an unverified gap past finalizedSubroots');
    }
    const frontierEnd = this.frontierBundleStart + BigInt(this.frontierBundles.length);
    const subrootTree =
      this.finalizedSubroots.length > 0 ? getOrBuildSubrootTree(this.finalizedSubroots) : null;
    const frontierKey = buildFrontierVerificationKey(
      this.frontierBundleStart,
      expectedSubrootCount,
      this.frontierBundles,
      liveSnap.digits,
      liveSnap.peaks,
    );
    let frontierVerifiedHit = false;
    if (frontierKey) {
      for (let i = verifiedFrontierCache.length - 1; i >= 0; i--) {
        if (bytesEqual(verifiedFrontierCache[i]!, frontierKey)) {
          frontierVerifiedHit = true;
          if (i !== verifiedFrontierCache.length - 1) {
            const [item] = verifiedFrontierCache.splice(i, 1);
            verifiedFrontierCache.push(item!);
          }
          break;
        }
      }
    }
    let cursor = 0n;
    for (let h = FOREST_HEIGHT - 1; h >= 0; h--) {
      const size = 1n << BigInt(h);
      const d = liveSnap.digits[h]!;
      for (let slot = 0; slot < d; slot++) {
        const end = cursor + size;
        const expectedPeak = frFromBeBytesStrict(liveSnap.peaks[2 * h + slot]!);
        if (h < SUBROOT_CHUNK_LEVELS) {
          if (!frontierVerifiedHit && cursor >= this.frontierBundleStart && end <= frontierEnd) {
            const lo = Number(cursor - this.frontierBundleStart);
            const hi = lo + Number(size);
            let layer = this.frontierBundles.slice(lo, hi).map((b) => frFromBeBytesStrict(b));
            while (layer.length > 1) {
              const next: bigint[] = [];
              for (let i = 0; i < layer.length; i += 2) {
                next.push(poseidon2Node(layer[i]!, layer[i + 1]!));
              }
              layer = next;
            }
            if (layer[0] !== expectedPeak) {
              throw new Error('frontier BundlePage leaves disagree with TreeState live peak');
            }
          }
        } else {
          const firstSr = Number(cursor / SUBROOT_CHUNK_BUNDLES);
          const numSr = Number(size / SUBROOT_CHUNK_BUNDLES);
          if (firstSr + numSr <= this.finalizedSubroots.length) {
            const peakVal =
              h === SUBROOT_CHUNK_LEVELS
                ? frFromBeBytesStrict(this.finalizedSubroots[firstSr]!)
                : readSlabNodeFr(
                    subrootTree!.upperSlabs[h - SUBROOT_CHUNK_LEVELS - 1]!,
                    firstSr >>> (h - SUBROOT_CHUNK_LEVELS),
                  );
            if (peakVal !== expectedPeak) {
              throw new Error('SubrootPage entries disagree with TreeState live peak');
            }
          }
        }
        cursor = end;
      }
    }
    if (frontierKey && !frontierVerifiedHit) {
      if (verifiedFrontierCache.length >= MAX_FRONTIER_CACHE_ENTRIES) {
        verifiedFrontierCache.shift();
      }
      verifiedFrontierCache.push(frontierKey);
    }
    return liveSnap;
  }

  /**
   * Cryptographically authenticate EVERY note in `this.notes` against ALL FOUR invariants:
   * 1. Verified `A_global` accumulator + exact `subrootCount` + full forest/memo/nullifier catch-up,
   * 2. Strict `FullViewingKey` ownership (`stealthOwner` & `nullifier`),
   * 3. Full note opening (`commitment` & `bundleLeaf`), AND
   * 4. Full height-26 Merkle witness against the verified `TreeState` peaks.
   */
  authenticateNotesWithFvk(
    fvk: FullViewingKey,
    treeRaw: Uint8Array,
    roots: GlobalRootHistory,
  ): number {
    const treeHdr = decodeTreeStateWithOptionalStable(treeRaw);
    if (treeHdr.nfCount < this.verifiedNfHorizon) {
      throw new Error(
        'TreeState nfCount lags store verifiedNfHorizon (cannot rewind verified spends)',
      );
    }
    const liveSnap = this.verifyForestAgainstTreeAndVk(treeRaw, roots);
    if (
      BigInt(this.finalizedSubroots.length) !== treeHdr.subrootCount ||
      this.frontierBundleStart + BigInt(this.frontierBundles.length) < treeHdr.nextBundleIndex ||
      this.nextMemoIndex < treeHdr.nextMemoIndex ||
      this.nextNfIndex < treeHdr.nfCount
    ) {
      throw new Error('wallet store has not caught up to TreeState forest, memo & nullifier head');
    }
    const spk = frFromBeBytesStrict(fvk.spendPk);
    const nk = frFromBeBytesStrict(fvk.nk);
    const staged = this.clone();
    let promoted = 0;
    for (const note of staged.notes) {
      if (note.bundleIndex >= treeHdr.nextBundleIndex) {
        throw new Error('owned note bundleIndex exceeds TreeState snapshot head');
      }
      const tweak = frFromBeBytesStrict(note.tweak);
      const leaf = frFromBeBytesStrict(note.bundleLeaf);
      if (!bytesEqual(note.stealthOwner, frToBeBytes(deriveStealthOwner(spk, tweak)))) {
        throw new Error('owned note stealthOwner does not belong to FullViewingKey');
      }
      if (!bytesEqual(note.nullifier, frToBeBytes(computeRealNullifier(nk, leaf, note.slotInBundle)))) {
        throw new Error('owned note nullifier does not match FullViewingKey');
      }
      verifyOwnedNoteOpening(note);
      staged.buildWitnessForNote(note, liveSnap);
      if (!note.authenticated) {
        note.authenticated = true;
        promoted++;
      }
    }
    // Reconcile any unverified nullifiers ingested past `treeHdr.nfCount` back to the
    // authenticated snapshot head using the same single rewind helper as memo discovery.
    staged.rewindNfCursor(treeHdr.nfCount, false);
    staged.verifiedNfHorizon =
      staged.nextNfIndex < treeHdr.nfCount ? staged.nextNfIndex : treeHdr.nfCount;
    this.adopt(staged);
    return promoted;
  }

  private validateAndDeduplicateNullifierPages(
    nfPages: readonly PageInput[],
  ): Array<{ seq: bigint; raw: Uint8Array; cnt: number }> {
    const validated = nfPages
      .map((p) => {
        const seq = toBigSeq(p.pageSeq);
        const raw = p.data;
        if (!(raw instanceof Uint8Array) || raw.byteLength !== NF_PAGE_LEN) {
          throw new Error('invalid NullifierPage length');
        }
        const v = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
        if (
          readMagic(raw) !== NF_PAGE_MAGIC ||
          raw[PG_OFF_VERSION] !== PROTOCOL_VERSION ||
          v.getUint32(PG_OFF_POOL_ID, true) !== this.poolId ||
          v.getBigUint64(PG_OFF_PAGE_SEQ, true) !== seq
        ) {
          throw new Error('invalid NullifierPage header');
        }
        const cnt = v.getUint16(PG_OFF_COUNT, true);
        if (cnt > NF_PER_PAGE) throw new Error('NullifierPage count out of range');
        return { seq, raw, cnt };
      })
      .sort((a, b) => (a.seq < b.seq ? -1 : a.seq > b.seq ? 1 : 0));
    const sorted: Array<{ seq: bigint; raw: Uint8Array; cnt: number }> = [];
    for (const item of validated) {
      const last = sorted[sorted.length - 1];
      if (last && last.seq === item.seq) {
        const overlap = Math.min(last.cnt, item.cnt);
        if (
          !sliceEqual(last.raw, NF_OFF_PREFIXES, item.raw, NF_OFF_PREFIXES, overlap * NF_PREFIX_LEN)
        ) {
          throw new Error('conflicting duplicate NullifierPage in batch');
        }
        if (item.cnt > last.cnt) sorted[sorted.length - 1] = item;
        continue;
      }
      sorted.push(item);
    }
    return sorted;
  }

  /** Stream `NullifierPage`s (`9,664 B`, 600 × 16 B prefixes) contiguously and atomically. */
  ingestNullifierPages(nfPages: readonly PageInput[], maxNfIndex?: bigint | null): number {
    if (nfPages.length === 0) return 0;
    const sorted = this.validateAndDeduplicateNullifierPages(nfPages);

    const prefixToNotes = new Map<string, number[]>();
    for (let i = 0; i < this.notes.length; i++) {
      const n = this.notes[i]!;
      if (!n.spent) {
        const key = bytesToHex(n.nullifier.subarray(0, NF_PREFIX_LEN));
        const list = prefixToNotes.get(key);
        if (list) list.push(i);
        else prefixToNotes.set(key, [i]);
      }
    }

    const capNf = maxNfIndex ?? U64_MAX;
    let pendingNextNf = this.nextNfIndex;
    const toMark: Array<{ ni: number; nfIdx: bigint }> = [];

    for (const { seq, raw, cnt } of sorted) {
      const pageBase = seq * BigInt(NF_PER_PAGE);
      if (pageBase > pendingNextNf) {
        throw new Error('NullifierPage sequence gap exceeds nextNfIndex');
      }
      const startSlot = pendingNextNf > pageBase ? Number(pendingNextNf - pageBase) : 0;
      const pageEnd = pageBase + BigInt(cnt);
      const limitU64 = pageEnd < capNf ? pageEnd : capNf;
      const limitSlot = limitU64 > pageBase ? Number(limitU64 - pageBase) : 0;

      for (let slot = startSlot; slot < limitSlot; slot++) {
        const nfIdx = pageBase + BigInt(slot);
        const off = NF_OFF_PREFIXES + slot * NF_PREFIX_LEN;
        const key = bytesToHex(raw.subarray(off, off + NF_PREFIX_LEN));
        const idxs = prefixToNotes.get(key);
        if (idxs) {
          for (const ni of idxs) toMark.push({ ni, nfIdx });
        }
        pendingNextNf = nfIdx + 1n;
      }
    }

    let marked = 0;
    for (const { ni, nfIdx } of toMark) {
      if (!this.notes[ni]!.spent) {
        this.notes[ni]!.spent = true;
        this.notes[ni]!.spentNfIndex = nfIdx;
        marked++;
      }
    }
    this.nextNfIndex = pendingNextNf;
    return marked;
  }

  /**
   * Re-verify and reconcile a contiguous trailing window `[windowStart, capNf)` of `NullifierPage`s
   * so equal-count fork changes (where `TreeState.nfCount` does not advance, or a recent spend is
   * rolled back / reordered on a fork) both mark newly present spends AND unmark rolled-back spends
   * whose `spentNfIndex` fell inside the re-checked window.
   *
   * Security invariants:
   * - `windowStart` must never exceed `this.nextNfIndex` (cannot skip unread pages).
   * - If `minScannedEnd` is supplied, the supplied pages must contiguously cover `[windowStart, minScannedEnd)`
   *   before any note state or cursor is mutated.
   * - Notes already marked spent strictly before `windowStart` (or with unknown index) are never overwritten or cleared.
   */
  reconcileNullifierPages(
    nfPages: readonly PageInput[],
    windowStart: bigint,
    maxNfIndex?: bigint | null,
    minScannedEnd?: bigint | null,
  ): number {
    const startIdx = parseStrictU64(windowStart, 'windowStart');
    if (startIdx > this.nextNfIndex) {
      throw new Error('NullifierPage reconciliation windowStart exceeds nextNfIndex');
    }
    const capNf =
      maxNfIndex !== undefined && maxNfIndex !== null
        ? parseStrictU64(maxNfIndex, 'maxNfIndex')
        : U64_MAX;
    if (capNf < startIdx) {
      throw new Error('NullifierPage reconciliation maxNfIndex precedes windowStart');
    }
    const minEnd =
      minScannedEnd !== undefined && minScannedEnd !== null
        ? parseStrictU64(minScannedEnd, 'minScannedEnd')
        : null;
    if (minEnd !== null && minEnd > capNf) {
      throw new Error('NullifierPage reconciliation minScannedEnd exceeds maxNfIndex');
    }
    if (nfPages.length === 0) {
      if (minEnd !== null && startIdx < minEnd) {
        throw new Error('tail NullifierPage truncated below expected reconciliation end');
      }
      return 0;
    }

    const sorted = this.validateAndDeduplicateNullifierPages(nfPages);

    const prefixToNotes = new Map<string, number[]>();
    for (let i = 0; i < this.notes.length; i++) {
      const key = bytesToHex(this.notes[i]!.nullifier.subarray(0, NF_PREFIX_LEN));
      const arr = prefixToNotes.get(key);
      if (arr) arr.push(i);
      else prefixToNotes.set(key, [i]);
    }

    let cursor = startIdx;
    const foundInWindow = new Map<number, bigint>();

    for (const { seq, raw, cnt } of sorted) {
      const pageBase = seq * BigInt(NF_PER_PAGE);
      if (pageBase > cursor) {
        throw new Error('NullifierPage sequence gap exceeds reconciliation window');
      }
      const startSlot = cursor > pageBase ? Number(cursor - pageBase) : 0;
      const pageEnd = pageBase + BigInt(cnt);
      const limitU64 = pageEnd < capNf ? pageEnd : capNf;
      const limitSlot = limitU64 > pageBase ? Number(limitU64 - pageBase) : 0;

      for (let slot = startSlot; slot < limitSlot; slot++) {
        const nfIdx = pageBase + BigInt(slot);
        const off = NF_OFF_PREFIXES + slot * NF_PREFIX_LEN;
        const key = bytesToHex(raw.subarray(off, off + NF_PREFIX_LEN));
        const idxs = prefixToNotes.get(key);
        if (idxs) {
          for (const ni of idxs) {
            if (!foundInWindow.has(ni)) foundInWindow.set(ni, nfIdx);
          }
        }
        cursor = nfIdx + 1n;
      }
    }

    if (minEnd !== null && cursor < minEnd) {
      throw new Error('tail NullifierPage truncated below expected reconciliation end');
    }

    let marked = 0;
    for (let ni = 0; ni < this.notes.length; ni++) {
      const note = this.notes[ni]!;
      // Preserve spends verified strictly prior to `windowStart` (never rewrite their spentNfIndex).
      if (
        note.spent &&
        (note.spentNfIndex === null || note.spentNfIndex === undefined || note.spentNfIndex < startIdx)
      ) {
        continue;
      }
      const foundIdx = foundInWindow.get(ni);
      if (foundIdx !== undefined) {
        if (!note.spent) {
          note.spent = true;
          note.spentNfIndex = foundIdx;
          marked++;
        } else {
          note.spentNfIndex = foundIdx;
        }
      } else if (
        note.spent &&
        note.spentNfIndex !== null &&
        note.spentNfIndex !== undefined &&
        note.spentNfIndex >= startIdx &&
        note.spentNfIndex < cursor
      ) {
        note.spent = false;
        note.spentNfIndex = null;
      }
    }
    if (cursor > this.nextNfIndex) {
      this.nextNfIndex = cursor;
    }
    return marked;
  }

  /** Decode live (`slotRing`) and stable (`epochRing`) `RootSnapshotChoice`s directly from `TreeState` + `GlobalRootHistory`. */
  static snapshotsFromTreeAndRoots(
    treeRaw: Uint8Array,
    roots: GlobalRootHistory,
  ): { live: RootSnapshotChoice; stable: RootSnapshotChoice } {
    const hdr = decodeTreeState(treeRaw);
    if (hdr.poolId !== roots.poolId) {
      throw new Error('TreeState / GlobalRootHistory poolId mismatch');
    }
    const latestEntry = roots.slotRing[roots.slotCursor];
    const stableEntry = roots.epochRing[roots.epochCursor];
    if (!latestEntry || !stableEntry) {
      throw new Error('GlobalRootHistory cursor out of bounds');
    }
    return {
      live: {
        ringKind: ROOT_RING_SLOT,
        ringIdx: roots.slotCursor,
        slot: latestEntry.slot,
        aGlobal: copyOwnedBytes(latestEntry.aGlobal),
        sha256Root: copyOwnedBytes(roots.latestSha256Root),
        bundleCount: hdr.nextBundleIndex,
        digits: copyOwnedBytes(hdr.digits),
        peaks: hdr.livePeaks.map((p) => copyOwnedBytes(p)),
      },
      stable: {
        ringKind: ROOT_RING_EPOCH,
        ringIdx: roots.epochCursor,
        slot: stableEntry.slot,
        aGlobal: copyOwnedBytes(stableEntry.aGlobal),
        sha256Root: copyOwnedBytes(stableEntry.sha256Root),
        bundleCount: hdr.stableBundleIndex,
        digits: copyOwnedBytes(hdr.stableDigits),
        peaks: hdr.stablePeaks.map((p) => copyOwnedBytes(p)),
      },
    };
  }

  /** Build & cryptographically verify the exact `ForestMerklePath` for `note` against `snapshot`. */
  buildWitnessForNote(note: OwnedNote, snapshot: RootSnapshotChoice): ForestMerklePath {
    if (note.poolId !== this.poolId) throw new Error('note poolId mismatch');
    let total = 0n;
    for (let h = 0; h < FOREST_HEIGHT; h++) {
      const d = snapshot.digits[h]!;
      if (d > 2) throw new Error('RootSnapshotChoice contains invalid digit (> 2)');
      total += BigInt(d) << BigInt(h);
    }
    if (total !== snapshot.bundleCount) {
      throw new Error('snapshot digits sum != bundleCount');
    }
    if (note.bundleIndex >= total) {
      throw new Error('note not yet included in root snapshot');
    }

    let cursor = 0n;
    let found: { peakH: number; peakSlot: number; start: bigint; size: bigint } | null = null;
    for (let h = FOREST_HEIGHT - 1; h >= 0; h--) {
      const size = 1n << BigInt(h);
      const d = snapshot.digits[h]!;
      for (let slot = 0; slot < d; slot++) {
        const end = cursor + size;
        if (note.bundleIndex >= cursor && note.bundleIndex < end) {
          found = { peakH: h, peakSlot: slot, start: cursor, size };
          break;
        }
        cursor = end;
      }
      if (found) break;
    }
    if (!found) throw new Error('covering peak not found');

    const { peakH, peakSlot, start, size } = found;
    const siblings = new Array<bigint>(FOREST_PATH_STEPS).fill(0n);
    const dirs = new Array<boolean>(FOREST_PATH_STEPS).fill(false);

    if (peakH < SUBROOT_CHUNK_LEVELS) {
      const frontierEnd = this.frontierBundleStart + BigInt(this.frontierBundles.length);
      if (start >= this.frontierBundleStart && start + size <= frontierEnd) {
        const lo = Number(start - this.frontierBundleStart);
        const hi = lo + Number(size);
        let layer = this.frontierBundles.slice(lo, hi).map((b) => frFromBeBytesStrict(b));
        let pos = Number(note.bundleIndex - start);
        for (let h = 0; h < peakH; h++) {
          dirs[h] = (pos & 1) === 1;
          siblings[h] = layer[pos ^ 1]!;
          const next: bigint[] = [];
          for (let i = 0; i < layer.length; i += 2) {
            next.push(poseidon2Node(layer[i]!, layer[i + 1]!));
          }
          layer = next;
          pos >>>= 1;
        }
      } else if (note.frozenIntraSiblings) {
        const pos = Number(note.bundleIndex - start);
        for (let h = 0; h < peakH; h++) {
          dirs[h] = ((pos >>> h) & 1) === 1;
          siblings[h] = frFromBeBytesStrict(note.frozenIntraSiblings[h]!);
        }
      } else {
        throw new Error('missing frontier BundlePage leaves and frozen intra siblings for small peak');
      }
    } else {
      let intraSibs: bigint[];
      if (note.frozenIntraSiblings) {
        intraSibs = note.frozenIntraSiblings.map((s) => frFromBeBytesStrict(s));
      } else {
        const chunkStart = (note.bundleIndex / SUBROOT_CHUNK_BUNDLES) * SUBROOT_CHUNK_BUNDLES;
        const frontierEnd = this.frontierBundleStart + BigInt(this.frontierBundles.length);
        if (chunkStart < this.frontierBundleStart || chunkStart + SUBROOT_CHUNK_BUNDLES > frontierEnd) {
          throw new Error('missing frozen intra-chunk siblings');
        }
        const lo = Number(chunkStart - this.frontierBundleStart);
        const frs = this.frontierBundles
          .slice(lo, lo + Number(SUBROOT_CHUNK_BUNDLES))
          .map((b) => frFromBeBytesStrict(b));
        intraSibs = computeBinaryChunk256RootAndSiblings(
          frs,
          Number(note.bundleIndex - chunkStart),
        ).siblings;
      }

      const intraOffset = Number(note.bundleIndex % SUBROOT_CHUNK_BUNDLES);
      for (let h = 0; h < SUBROOT_CHUNK_LEVELS; h++) {
        dirs[h] = ((intraOffset >>> h) & 1) === 1;
        siblings[h] = intraSibs[h]!;
      }

      const srStart = Number(start / SUBROOT_CHUNK_BUNDLES);
      const srCount = Number(size / SUBROOT_CHUNK_BUNDLES);
      if (srStart + srCount > this.finalizedSubroots.length) {
        throw new Error('missing finalized subroots');
      }
      if (peakH === SUBROOT_CHUNK_LEVELS) {
        frFromBeBytesStrict(this.finalizedSubroots[srStart]!);
      } else {
        const subrootTree = getOrBuildSubrootTree(this.finalizedSubroots);
        const srIdx = Number(note.bundleIndex / SUBROOT_CHUNK_BUNDLES);
        for (let h = SUBROOT_CHUNK_LEVELS; h < peakH; h++) {
          const levelShift = h - SUBROOT_CHUNK_LEVELS;
          const nodeIdx = srIdx >>> levelShift;
          dirs[h] = (nodeIdx & 1) === 1;
          const sibIdx = nodeIdx ^ 1;
          siblings[h] =
            levelShift === 0
              ? frFromBeBytesStrict(this.finalizedSubroots[sibIdx]!)
              : readSlabNodeFr(subrootTree.upperSlabs[levelShift - 1]!, sibIdx);
        }
      }
    }

    const path: ForestMerklePath = { peakHeight: peakH, peakSlot, dirs, siblings };
    const leafFr = frFromBeBytesStrict(note.bundleLeaf);
    const expectedPeak = frFromBeBytesStrict(snapshot.peaks[forestPathPeakIndex(path)]!);
    if (verifyForestPathPeak(leafFr, path) !== expectedPeak) {
      throw new Error('reconstructed forest peak root mismatch');
    }
    return path;
  }

  static snapshotsForWitnessSelection(
    treeRaw: Uint8Array,
    roots: GlobalRootHistory,
  ): { live: RootSnapshotChoice; stable: RootSnapshotChoice | null } {
    const hdr = decodeTreeStateWithOptionalStable(treeRaw);
    if (hdr.poolId !== roots.poolId) {
      throw new Error('TreeState / GlobalRootHistory poolId mismatch');
    }
    const latestEntry = roots.slotRing[roots.slotCursor];
    if (!latestEntry) {
      throw new Error('GlobalRootHistory slotCursor out of bounds');
    }
    const stableEntry = roots.epochRing[roots.epochCursor];
    return {
      live: {
        ringKind: ROOT_RING_SLOT,
        ringIdx: roots.slotCursor,
        slot: latestEntry.slot,
        aGlobal: copyOwnedBytes(latestEntry.aGlobal),
        sha256Root: copyOwnedBytes(roots.latestSha256Root),
        bundleCount: hdr.nextBundleIndex,
        digits: copyOwnedBytes(hdr.digits),
        peaks: hdr.livePeaks.map((p) => copyOwnedBytes(p)),
      },
      stable:
        hdr.stable && stableEntry
          ? {
              ringKind: ROOT_RING_EPOCH,
              ringIdx: roots.epochCursor,
              slot: stableEntry.slot,
              aGlobal: copyOwnedBytes(stableEntry.aGlobal),
              sha256Root: copyOwnedBytes(stableEntry.sha256Root),
              bundleCount: hdr.stable.stableBundleIndex,
              digits: copyOwnedBytes(hdr.stable.stableDigits),
              peaks: hdr.stable.stablePeaks.map((p) => copyOwnedBytes(p)),
            }
          : null,
    };
  }

  /**
   * Select ONE shared snapshot (preferring `stable` `epochRing`, falling back atomically to `live`
   * `slotRing` for freshly created notes or when `stable` peaks/digits are corrupted or disagree
   * with `stable.aGlobal`) and build verified `ForestMerklePath`s for every note.
   *
   * Always cryptographically verifies that ALL 52 `live` peaks accumulate to `live.aGlobal` under
   * the active VK first, and also verifies all 52 `stable` peaks against `stable.aGlobal` before
   * returning `stable`, so neither tampered `live` heads nor tampered `stable` peaks are ever accepted.
   */
  buildWitnessesFromTreeAndRoots(
    notes: readonly OwnedNote[],
    treeRaw: Uint8Array,
    roots: GlobalRootHistory,
    options?: { computeAGlobal?: (peaks: readonly Uint8Array[]) => Uint8Array },
  ): { snapshot: RootSnapshotChoice; paths: ForestMerklePath[] } {
    if (notes.length === 0) throw new Error('notes slice must not be empty');
    const aGlobalFn =
      options?.computeAGlobal ??
      (roots.vkId === VK_ID_DEFAULT
        ? computeAGlobalCompressedCached
        : (() => {
            throw new Error(
              'buildWitnessesFromTreeAndRoots requires options.computeAGlobal after VK rotation (vkId != 0)',
            );
          })());
    const { live, stable } = CompactWalletStore.snapshotsForWitnessSelection(treeRaw, roots);
    // Always authenticate the live TreeState head against GlobalRootHistory first so a valid
    // stable snapshot can never mask a tampered live head in standalone selector calls.
    if (!bytesEqual(aGlobalFn(live.peaks), live.aGlobal)) {
      throw new Error(
        'TreeState live peaks A_global disagrees with GlobalRootHistory under active VK',
      );
    }
    if (stable !== null && stable.bundleCount > 0n && notes.every((n) => n.bundleIndex < stable.bundleCount)) {
      try {
        if (!bytesEqual(aGlobalFn(stable.peaks), stable.aGlobal)) {
          throw new Error('TreeState stable peaks A_global disagrees with GlobalRootHistory');
        }
        const paths = notes.map((n) => this.buildWitnessForNote(n, stable));
        return { snapshot: stable, paths };
      } catch {
        // Fall through cleanly to already-verified `live`
      }
    }
    const paths = notes.map((n) => this.buildWitnessForNote(n, live));
    return { snapshot: live, paths };
  }

  private adopt(other: CompactWalletStore): void {
    this.birthdaySlot = other.birthdaySlot;
    this.finalizedSubroots = other.finalizedSubroots;
    this.frontierBundleStart = other.frontierBundleStart;
    this.frontierBundles = other.frontierBundles;
    this.nextMemoIndex = other.nextMemoIndex;
    this.nextNfIndex = other.nextNfIndex;
    this.verifiedNfHorizon = other.verifiedNfHorizon;
    this.notes = other.notes;
  }
}

function siblingRecordsEqual(a: SiblingRecord, b: SiblingRecord): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind === 'transact' && b.kind === 'transact') {
    return (
      bytesEqual(a.cm0, b.cm0) &&
      bytesEqual(a.cm1, b.cm1) &&
      bytesEqual(a.cm2, b.cm2) &&
      bytesEqual(a.nf0, b.nf0)
    );
  }
  if (a.kind === 'exec' && b.kind === 'exec') {
    return (
      bytesEqual(a.cm0, b.cm0) &&
      bytesEqual(a.cm1, b.cm1) &&
      bytesEqual(a.outPre, b.outPre) &&
      bytesEqual(a.rfdPre, b.rfdPre) &&
      bytesEqual(a.nf0, b.nf0) &&
      a.actualOut === b.actualOut &&
      a.netRefund === b.netRefund &&
      a.bundleIndex === b.bundleIndex &&
      a.flags === b.flags
    );
  }
  return false;
}
