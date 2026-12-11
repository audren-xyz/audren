/**
 * Fixed-size, zero-copy Audren v2 (`AUDQ*`) account decoders matching
 * `crates/audren-core/src/layout.rs` byte-for-byte.
 */

import {
  BN_OFF_BUNDLES,
  BUNDLES_PER_PAGE,
  BUNDLE_KIND_DEPOSIT,
  BUNDLE_KIND_EXEC,
  BUNDLE_KIND_TRANSACT,
  BUNDLE_MAGIC,
  BUNDLE_PAGE_LEN,
  CP_OFF_ARCHIVED_SLOT,
  CP_OFF_A_GLOBAL,
  CP_OFF_BUMP,
  CP_OFF_MAGIC,
  CP_OFF_POOL_ID,
  CP_OFF_RING_KIND,
  CP_OFF_ROOT_SLOT,
  CP_OFF_SHA256_ROOT,
  CP_OFF_VERSION,
  CP_OFF_VK_ID,
  EPOCH_ENTRY_LEN,
  EPOCH_RING_LEN,
  FOREST_HEIGHT,
  GD_OFF_AUTHORITY_EPOCH,
  GD_OFF_BUMP,
  GD_OFF_GUARDIAN,
  GD_OFF_MAGIC,
  GD_OFF_POOL_ID,
  GD_OFF_VERSION,
  GUARDIAN_LEN,
  GUARDIAN_MAGIC,
  KEMS_PER_PAGE,
  KEM_KEY_MAGIC,
  KEM_KEY_REGISTRY_LEN,
  KEM_PAGE_LEN,
  KEM_PAGE_MAGIC,
  KM_OFF_CAPSULES,
  KR_OFF_BUMP,
  KR_OFF_MAGIC,
  KR_OFF_VERSION,
  KR_OFF_XWING_PK,
  MAX_BUNDLES,
  MAX_ROOT_EPOCH_INTERVAL,
  MAX_TIMELOCK_DELAY_SLOTS,
  MAX_VAULT_GUARD_WINDOW_SLOTS,
  MEMO_CT_LEN,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_INDEX_NONE,
  MEMO_MAGIC,
  MEMO_META_FLAG_DYNAMIC,
  MEMO_META_FLAG_HAS_KEM,
  MEMO_META_FLAG_HAS_SIBLING,
  MEMO_META_FLAG_REFUND,
  MEMO_META_LEN,
  MEMO_NOTES_PER_PAGE,
  MEMO_PAGE_LEN,
  MM_OFF_CIPHERTEXTS,
  MM_OFF_EPHEMERAL_PKS,
  MM_OFF_METAS,
  MM_OFF_VIEW_TAGS,
  NF_OFF_PREFIXES,
  NF_PAGE_LEN,
  NF_PAGE_MAGIC,
  NF_PER_PAGE,
  NF_PREFIX_LEN,
  PAUSE_HARD_FREEZE,
  PG_OFF_BUMP,
  PG_OFF_CLOSED_SLOT,
  PG_OFF_COUNT,
  PG_OFF_CREATED_SLOT,
  PG_OFF_MAGIC,
  PG_OFF_PAGE_SEQ,
  PG_OFF_POOL_ID,
  PG_OFF_VERSION,
  PL_OFF_AUTHORITY,
  PL_OFF_AUTHORITY_EPOCH,
  PL_OFF_BUMP,
  PL_OFF_KEM_RENT_FEE,
  PL_OFF_MAGIC,
  PL_OFF_NF_RENT_FEE,
  PL_OFF_NOTE_RENT_FEE,
  PL_OFF_PAUSED,
  PL_OFF_PENDING_AUTHORITY,
  PL_OFF_POOL_ID,
  PL_OFF_RENT_VAULT_BUMP,
  PL_OFF_ROOT_EPOCH_INTERVAL,
  PL_OFF_TIMELOCK_ACTION_HASH,
  PL_OFF_TIMELOCK_DELAY_SLOTS,
  PL_OFF_TIMELOCK_ETA_SLOT,
  PL_OFF_TIMELOCK_PENDING_KIND,
  PL_OFF_VAULT_AUTH_BUMP,
  PL_OFF_VERSION,
  PL_OFF_VK_ID,
  POOL_MAGIC,
  POOL_STATE_LEN,
  PROTOCOL_VERSION,
  ROOTS_MAGIC,
  ROOT_CHECKPOINT_LEN,
  ROOT_CHECKPOINT_MAGIC,
  ROOT_HISTORY_LEN,
  ROOT_RING_EPOCH,
  RT_OFF_BUMP,
  RT_OFF_EPOCH_COUNT,
  RT_OFF_EPOCH_CURSOR,
  RT_OFF_EPOCH_INTERVAL,
  RT_OFF_EPOCH_RING,
  RT_OFF_LATEST_SHA256_ROOT,
  RT_OFF_LATEST_SLOT,
  RT_OFF_MAGIC,
  RT_OFF_POOL_ID,
  RT_OFF_SAME_SLOT_BUMPED,
  RT_OFF_SLOT_COUNT,
  RT_OFF_SLOT_CURSOR,
  RT_OFF_SLOT_RING,
  RT_OFF_STABLE_EPOCH_ID,
  RT_OFF_STABLE_SLOT,
  RT_OFF_VERSION,
  RT_OFF_VK_ID,
  SB_OFF_RECORDS,
  SIBLINGS_PER_PAGE,
  SIBLING_MAGIC,
  SIBLING_PAGE_LEN,
  SIBLING_RECORD_LEN,
  SLOT_ENTRY_LEN,
  SLOT_RING_LEN,
  SR_OFF_ROOTS,
  SUBROOTS_PER_PAGE,
  SUBROOT_MAGIC,
  SUBROOT_PAGE_LEN,
  TIMELOCK_KIND_RENOUNCE_AUTHORITY,
  TOTAL_PEAKS,
  TREE_MAGIC,
  TREE_STATE_LEN,
  TR_OFF_BUMP,
  TR_OFF_DIGITS,
  TR_OFF_LIVE_PEAKS,
  TR_OFF_MAGIC,
  TR_OFF_NEXT_BUNDLE,
  TR_OFF_NEXT_KEM,
  TR_OFF_NEXT_MEMO,
  TR_OFF_NEXT_SIBLING,
  TR_OFF_NF_COUNT,
  TR_OFF_POOL_ID,
  TR_OFF_RENT_BUMP,
  TR_OFF_STABLE_BUNDLE_INDEX,
  TR_OFF_STABLE_DIGITS,
  TR_OFF_STABLE_EPOCH_ID,
  TR_OFF_STABLE_PEAKS,
  TR_OFF_SUBROOT_COUNT,
  TR_OFF_VERSION,
  VAULT_GUARD_LEN,
  VAULT_GUARD_MAGIC,
  VG_OFF_BUMP,
  VG_OFF_ENABLED,
  VG_OFF_LAST_SLOT,
  VG_OFF_MAGIC,
  VG_OFF_MAX_OUTFLOW,
  VG_OFF_MAX_SINGLE_TX,
  VG_OFF_MINT,
  VG_OFF_POOL_ID,
  VG_OFF_USED_OUTFLOW,
  VG_OFF_VERSION,
  VG_OFF_WINDOW_SLOTS,
  XWING_CT_LEN,
  XWING_PK_LEN,
} from './constants.js';
import { base58Encode } from './pda.js';
import { isCanonicalFr } from './poseidon.js';
import { computeKemKeyHash, validateXWingPublicKey } from './xwing.js';

const asciiDecoder = new TextDecoder('ascii');
const U64_MAX = 0xffff_ffff_ffff_ffffn;

function readMagic(data: Uint8Array, off = 0): string {
  return asciiDecoder.decode(data.subarray(off, off + 8));
}

function dv(data: Uint8Array): DataView {
  return new DataView(data.buffer, data.byteOffset, data.byteLength);
}

function isZeroSlice(b: Uint8Array, start: number, end: number): boolean {
  for (let i = start; i < end; i++) {
    if (b[i] !== 0) return false;
  }
  return true;
}

// =============================================================================
// MemoMeta (16 B) & SiblingRecord (192 B)
// =============================================================================

export interface MemoMeta {
  bundleIndex: number; // u32
  siblingIndex: number; // u32 (MEMO_INDEX_NONE if absent)
  kemIndex: number; // u32 (MEMO_INDEX_NONE if absent)
  bundleKind: number; // 0 = Deposit, 1 = Transact, 2 = ExecViaEscrow
  slotInBundle: number;
  flags: number;
  reserved: number;
}

export function encodeMemoMeta(m: MemoMeta): Uint8Array {
  const out = new Uint8Array(MEMO_META_LEN);
  const v = dv(out);
  v.setUint32(0, m.bundleIndex >>> 0, true);
  v.setUint32(4, m.siblingIndex >>> 0, true);
  v.setUint32(8, m.kemIndex >>> 0, true);
  out[12] = m.bundleKind & 0xff;
  out[13] = m.slotInBundle & 0xff;
  out[14] = m.flags & 0xff;
  out[15] = m.reserved & 0xff;
  return out;
}

export function decodeMemoMeta(raw: Uint8Array, off = 0): MemoMeta | null {
  if (!(raw instanceof Uint8Array) || raw.byteLength < off + MEMO_META_LEN) return null;
  const v = dv(raw);
  const bundleIndex = v.getUint32(off, true);
  const siblingIndex = v.getUint32(off + 4, true);
  const kemIndex = v.getUint32(off + 8, true);
  const bundleKind = raw[off + 12]!;
  const slotInBundle = raw[off + 13]!;
  const flags = raw[off + 14]!;
  const reserved = raw[off + 15]!;

  if (reserved !== 0 || (flags & ~0x0f) !== 0) return null;
  const isDynamic = (flags & MEMO_META_FLAG_DYNAMIC) !== 0;
  const hasKem = (flags & MEMO_META_FLAG_HAS_KEM) !== 0;
  const hasSibling = (flags & MEMO_META_FLAG_HAS_SIBLING) !== 0;
  const isRefund = (flags & MEMO_META_FLAG_REFUND) !== 0;

  if (hasKem ? kemIndex === MEMO_INDEX_NONE : kemIndex !== MEMO_INDEX_NONE) return null;
  if (hasSibling ? siblingIndex === MEMO_INDEX_NONE : siblingIndex !== MEMO_INDEX_NONE) return null;

  if (bundleKind === BUNDLE_KIND_DEPOSIT) {
    if (slotInBundle !== 0 || hasSibling || isRefund) return null;
  } else if (bundleKind === BUNDLE_KIND_TRANSACT) {
    if (slotInBundle > 2 || !hasSibling || isDynamic || isRefund) return null;
  } else if (bundleKind === BUNDLE_KIND_EXEC) {
    if (!hasSibling) return null;
    if (slotInBundle === 0 || slotInBundle === 1) {
      if (isDynamic || isRefund || hasKem) return null;
    } else if (slotInBundle === 2) {
      if (!isDynamic || isRefund) return null;
    } else if (slotInBundle === 3) {
      if (!isDynamic || !isRefund) return null;
    } else {
      return null;
    }
  } else {
    return null;
  }

  return { bundleIndex, siblingIndex, kemIndex, bundleKind, slotInBundle, flags, reserved };
}

export type SiblingRecord =
  | {
      kind: 'transact';
      cm0: Uint8Array;
      cm1: Uint8Array;
      cm2: Uint8Array;
      nf0: Uint8Array;
    }
  | {
      kind: 'exec';
      cm0: Uint8Array;
      cm1: Uint8Array;
      outPre: Uint8Array;
      rfdPre: Uint8Array;
      nf0: Uint8Array;
      actualOut: bigint;
      netRefund: bigint;
      bundleIndex: bigint;
      flags: number;
    };

function copySlice(data: Uint8Array, start: number, end: number): Uint8Array {
  return new Uint8Array(data.subarray(start, end));
}

export function decodeSiblingRecord(raw: Uint8Array, off = 0): SiblingRecord | null {
  if (!(raw instanceof Uint8Array) || raw.byteLength < off + SIBLING_RECORD_LEN) return null;
  const slice = raw.subarray(off, off + SIBLING_RECORD_LEN);
  const kind = slice[184]!;
  if (kind === BUNDLE_KIND_TRANSACT) {
    const cm0 = copySlice(slice, 0, 32);
    const cm1 = copySlice(slice, 32, 64);
    const cm2 = copySlice(slice, 64, 96);
    const nf0 = copySlice(slice, 96, 128);
    if (
      !isCanonicalFr(cm0) ||
      !isCanonicalFr(cm1) ||
      !isCanonicalFr(cm2) ||
      !isCanonicalFr(nf0) ||
      !isZeroSlice(slice, 128, 184) ||
      !isZeroSlice(slice, 185, SIBLING_RECORD_LEN)
    ) {
      return null;
    }
    return { kind: 'transact', cm0, cm1, cm2, nf0 };
  }
  if (kind === BUNDLE_KIND_EXEC) {
    const cm0 = copySlice(slice, 0, 32);
    const cm1 = copySlice(slice, 32, 64);
    const outPre = copySlice(slice, 64, 96);
    const rfdPre = copySlice(slice, 96, 128);
    const nf0 = copySlice(slice, 128, 160);
    if (
      !isCanonicalFr(cm0) ||
      !isCanonicalFr(cm1) ||
      !isCanonicalFr(outPre) ||
      !isCanonicalFr(rfdPre) ||
      !isCanonicalFr(nf0)
    ) {
      return null;
    }
    const v = dv(slice);
    const actualOut = v.getBigUint64(160, true);
    const netRefund = v.getBigUint64(168, true);
    const bundleIndex = v.getBigUint64(176, true);
    const flags = slice[185]!;
    const expectedFlags =
      (!isZeroSlice(cm0, 0, 32) ? 1 : 0) |
      (!isZeroSlice(cm1, 0, 32) ? 2 : 0) |
      (actualOut > 0n ? 4 : 0) |
      (netRefund > 0n ? 8 : 0);
    if (flags !== expectedFlags || !isZeroSlice(slice, 186, SIBLING_RECORD_LEN)) {
      return null;
    }
    return {
      kind: 'exec',
      cm0,
      cm1,
      outPre,
      rfdPre,
      nf0,
      actualOut,
      netRefund,
      bundleIndex,
      flags,
    };
  }
  return null;
}

// =============================================================================
// Core State Accounts (`PoolState`, `TreeState`, `GlobalRootHistory`, Guards, Checkpoint, Registry)
// =============================================================================

export interface PoolState {
  version: number;
  bump: number;
  paused: number;
  poolId: number;
  rootEpochInterval: bigint;
  vkId: number;
  vaultAuthBump: number;
  timelockPendingKind: number;
  rentVaultBump: number;
  authorityEpoch: number;
  authority: string;
  authorityBytes: Uint8Array;
  pendingAuthority: string;
  pendingAuthorityBytes: Uint8Array;
  noteRentFee: bigint;
  nfRentFee: bigint;
  kemRentFee: bigint;
  timelockDelaySlots: bigint;
  timelockEtaSlot: bigint;
  timelockActionHash: Uint8Array;
}

export function decodePoolState(data: Uint8Array): PoolState {
  if (!(data instanceof Uint8Array) || data.byteLength !== POOL_STATE_LEN) {
    throw new Error(`Invalid PoolState length: expected ${POOL_STATE_LEN}, got ${data?.byteLength}`);
  }
  if (readMagic(data, PL_OFF_MAGIC) !== POOL_MAGIC) {
    throw new Error(`Invalid PoolState magic: expected ${POOL_MAGIC}`);
  }
  const v = dv(data);
  const version = data[PL_OFF_VERSION]!;
  const paused = data[PL_OFF_PAUSED]!;
  const rootEpochInterval = v.getBigUint64(PL_OFF_ROOT_EPOCH_INTERVAL, true);
  const timelockPendingKind = data[PL_OFF_TIMELOCK_PENDING_KIND]!;
  const timelockDelaySlots = v.getBigUint64(PL_OFF_TIMELOCK_DELAY_SLOTS, true);
  if (
    version !== PROTOCOL_VERSION ||
    paused > PAUSE_HARD_FREEZE ||
    rootEpochInterval < 1n ||
    rootEpochInterval > MAX_ROOT_EPOCH_INTERVAL ||
    timelockPendingKind > TIMELOCK_KIND_RENOUNCE_AUTHORITY ||
    timelockDelaySlots > MAX_TIMELOCK_DELAY_SLOTS
  ) {
    throw new Error('PoolState header invariants violated');
  }
  const authorityBytes = copySlice(data, PL_OFF_AUTHORITY, PL_OFF_AUTHORITY + 32);
  const pendingAuthorityBytes = copySlice(
    data,
    PL_OFF_PENDING_AUTHORITY,
    PL_OFF_PENDING_AUTHORITY + 32,
  );
  return {
    version,
    bump: data[PL_OFF_BUMP]!,
    paused,
    poolId: v.getUint32(PL_OFF_POOL_ID, true),
    rootEpochInterval,
    vkId: data[PL_OFF_VK_ID]!,
    vaultAuthBump: data[PL_OFF_VAULT_AUTH_BUMP]!,
    timelockPendingKind,
    rentVaultBump: data[PL_OFF_RENT_VAULT_BUMP]!,
    authorityEpoch: v.getUint32(PL_OFF_AUTHORITY_EPOCH, true),
    authority: base58Encode(authorityBytes),
    authorityBytes,
    pendingAuthority: base58Encode(pendingAuthorityBytes),
    pendingAuthorityBytes,
    noteRentFee: v.getBigUint64(PL_OFF_NOTE_RENT_FEE, true),
    nfRentFee: v.getBigUint64(PL_OFF_NF_RENT_FEE, true),
    kemRentFee: v.getBigUint64(PL_OFF_KEM_RENT_FEE, true),
    timelockDelaySlots,
    timelockEtaSlot: v.getBigUint64(PL_OFF_TIMELOCK_ETA_SLOT, true),
    timelockActionHash: copySlice(data, PL_OFF_TIMELOCK_ACTION_HASH, PL_OFF_TIMELOCK_ACTION_HASH + 32),
  };
}

export interface TreeState {
  version: number;
  bump: number;
  rentBump: number;
  poolId: number;
  nextBundleIndex: bigint;
  nextSiblingIndex: bigint;
  nextMemoIndex: bigint;
  nextKemIndex: bigint;
  nfCount: bigint;
  subrootCount: bigint;
  stableEpochId: bigint;
  stableBundleIndex: bigint;
  digits: Uint8Array; // 26 bytes (0 | 1 | 2)
  stableDigits: Uint8Array; // 26 bytes (0 | 1 | 2)
  livePeaks: Uint8Array[]; // 52 * 32 B
  stablePeaks: Uint8Array[]; // 52 * 32 B
}

export function decodeTreeState(data: Uint8Array): TreeState {
  if (!(data instanceof Uint8Array) || data.byteLength !== TREE_STATE_LEN) {
    throw new Error(`Invalid TreeState length: expected ${TREE_STATE_LEN}, got ${data?.byteLength}`);
  }
  if (readMagic(data, TR_OFF_MAGIC) !== TREE_MAGIC) {
    throw new Error(`Invalid TreeState magic: expected ${TREE_MAGIC}`);
  }
  const version = data[TR_OFF_VERSION]!;
  if (version !== PROTOCOL_VERSION) {
    throw new Error(`Unsupported TreeState version: ${version}`);
  }
  const v = dv(data);
  const nextBundleIndex = v.getBigUint64(TR_OFF_NEXT_BUNDLE, true);
  const stableBundleIndex = v.getBigUint64(TR_OFF_STABLE_BUNDLE_INDEX, true);
  if (nextBundleIndex > MAX_BUNDLES || stableBundleIndex > nextBundleIndex) {
    throw new Error('TreeState bundle counts out of bounds');
  }
  const digits = copySlice(data, TR_OFF_DIGITS, TR_OFF_DIGITS + FOREST_HEIGHT);
  const stableDigits = copySlice(data, TR_OFF_STABLE_DIGITS, TR_OFF_STABLE_DIGITS + FOREST_HEIGHT);
  const livePeaks: Uint8Array[] = new Array(TOTAL_PEAKS);
  const stablePeaks: Uint8Array[] = new Array(TOTAL_PEAKS);
  for (let i = 0; i < TOTAL_PEAKS; i++) {
    const lp = copySlice(data, TR_OFF_LIVE_PEAKS + i * 32, TR_OFF_LIVE_PEAKS + (i + 1) * 32);
    const sp = copySlice(data, TR_OFF_STABLE_PEAKS + i * 32, TR_OFF_STABLE_PEAKS + (i + 1) * 32);
    if (!isCanonicalFr(lp) || !isCanonicalFr(sp)) {
      throw new Error(`Non-canonical BLS12-381 scalar at TreeState peak ${i}`);
    }
    livePeaks[i] = lp;
    stablePeaks[i] = sp;
  }
  // Bijectively bind `digits` ↔ non-zero peak slots so verifying `A_global` cryptographically
  // authenticates `digits`, `subrootCount`, and `nextBundleIndex`!
  let computedLive = 0n;
  let computedStable = 0n;
  let computedSubroots = 0n;
  for (let h = 0; h < FOREST_HEIGHT; h++) {
    const d = digits[h]!;
    const sd = stableDigits[h]!;
    if (d > 2 || sd > 2) throw new Error(`TreeState digit exceeds 2 at height ${h}`);
    computedLive += BigInt(d) << BigInt(h);
    computedStable += BigInt(sd) << BigInt(h);
    if (h >= 8) {
      computedSubroots += BigInt(d) << BigInt(h - 8);
    }
    for (let slot = 0; slot < 2; slot++) {
      const idx = 2 * h + slot;
      if ((slot < d) !== !isZeroSlice(livePeaks[idx]!, 0, 32)) {
        throw new Error(`TreeState live_digits disagrees with occupied live_peaks at h=${h}, slot=${slot}`);
      }
      if ((slot < sd) !== !isZeroSlice(stablePeaks[idx]!, 0, 32)) {
        throw new Error(`TreeState stable_digits disagrees with occupied stable_peaks at h=${h}, slot=${slot}`);
      }
    }
  }
  const subrootCount = v.getBigUint64(TR_OFF_SUBROOT_COUNT, true);
  if (computedLive !== nextBundleIndex || computedStable !== stableBundleIndex) {
    throw new Error('TreeState digits do not reconcile with bundle counters');
  }
  if (subrootCount !== computedSubroots) {
    throw new Error(`TreeState subrootCount (${subrootCount}) disagrees with live digits (${computedSubroots})`);
  }

  return {
    version,
    bump: data[TR_OFF_BUMP]!,
    rentBump: data[TR_OFF_RENT_BUMP]!,
    poolId: v.getUint32(TR_OFF_POOL_ID, true),
    nextBundleIndex,
    nextSiblingIndex: v.getBigUint64(TR_OFF_NEXT_SIBLING, true),
    nextMemoIndex: v.getBigUint64(TR_OFF_NEXT_MEMO, true),
    nextKemIndex: v.getBigUint64(TR_OFF_NEXT_KEM, true),
    nfCount: v.getBigUint64(TR_OFF_NF_COUNT, true),
    subrootCount,
    stableEpochId: v.getBigUint64(TR_OFF_STABLE_EPOCH_ID, true),
    stableBundleIndex,
    digits,
    stableDigits,
    livePeaks,
    stablePeaks,
  };
}

export interface TreeStateWithOptionalStable {
  version: number;
  bump: number;
  rentBump: number;
  poolId: number;
  nextBundleIndex: bigint;
  nextSiblingIndex: bigint;
  nextMemoIndex: bigint;
  nextKemIndex: bigint;
  nfCount: bigint;
  subrootCount: bigint;
  stableEpochId: bigint;
  digits: Uint8Array;
  livePeaks: Uint8Array[];
  stable: {
    stableBundleIndex: bigint;
    stableDigits: Uint8Array;
    stablePeaks: Uint8Array[];
  } | null;
}

/**
 * Decode `TreeState` strictly for `live` snapshot fields while treating any `stable` snapshot
 * corruption (out-of-bounds counter/digit, non-canonical peak, or occupied-slot mismatch) as
 * `stable: null` so witness selection can verify and fall back cleanly to valid `live` data.
 */
export function decodeTreeStateWithOptionalStable(data: Uint8Array): TreeStateWithOptionalStable {
  if (!(data instanceof Uint8Array) || data.byteLength !== TREE_STATE_LEN) {
    throw new Error(`Invalid TreeState length: expected ${TREE_STATE_LEN}, got ${data?.byteLength}`);
  }
  if (readMagic(data, TR_OFF_MAGIC) !== TREE_MAGIC) {
    throw new Error(`Invalid TreeState magic: expected ${TREE_MAGIC}`);
  }
  const version = data[TR_OFF_VERSION]!;
  if (version !== PROTOCOL_VERSION) {
    throw new Error(`Unsupported TreeState version: ${version}`);
  }
  const v = dv(data);
  const nextBundleIndex = v.getBigUint64(TR_OFF_NEXT_BUNDLE, true);
  if (nextBundleIndex > MAX_BUNDLES) {
    throw new Error('TreeState bundle counts out of bounds');
  }
  const stableBundleIndex = v.getBigUint64(TR_OFF_STABLE_BUNDLE_INDEX, true);
  const digits = copySlice(data, TR_OFF_DIGITS, TR_OFF_DIGITS + FOREST_HEIGHT);
  const stableDigits = copySlice(data, TR_OFF_STABLE_DIGITS, TR_OFF_STABLE_DIGITS + FOREST_HEIGHT);
  const livePeaks: Uint8Array[] = new Array(TOTAL_PEAKS);
  const stablePeaks: Uint8Array[] = new Array(TOTAL_PEAKS);
  let stableValid = stableBundleIndex <= nextBundleIndex;
  for (let i = 0; i < TOTAL_PEAKS; i++) {
    const lp = copySlice(data, TR_OFF_LIVE_PEAKS + i * 32, TR_OFF_LIVE_PEAKS + (i + 1) * 32);
    if (!isCanonicalFr(lp)) {
      throw new Error(`Non-canonical BLS12-381 scalar at TreeState live peak ${i}`);
    }
    livePeaks[i] = lp;
    const sp = copySlice(data, TR_OFF_STABLE_PEAKS + i * 32, TR_OFF_STABLE_PEAKS + (i + 1) * 32);
    if (!isCanonicalFr(sp)) {
      stableValid = false;
    }
    stablePeaks[i] = sp;
  }
  let computedLive = 0n;
  let computedStable = 0n;
  let computedSubroots = 0n;
  for (let h = 0; h < FOREST_HEIGHT; h++) {
    const d = digits[h]!;
    if (d > 2) throw new Error(`TreeState live digit exceeds 2 at height ${h}`);
    computedLive += BigInt(d) << BigInt(h);
    if (h >= 8) {
      computedSubroots += BigInt(d) << BigInt(h - 8);
    }
    const sd = stableDigits[h]!;
    if (sd > 2) {
      stableValid = false;
    } else if (stableValid) {
      computedStable += BigInt(sd) << BigInt(h);
    }
    for (let slot = 0; slot < 2; slot++) {
      const idx = 2 * h + slot;
      if ((slot < d) !== !isZeroSlice(livePeaks[idx]!, 0, 32)) {
        throw new Error(`TreeState live_digits disagrees with occupied live_peaks at h=${h}, slot=${slot}`);
      }
      if (stableValid && (slot < sd) !== !isZeroSlice(stablePeaks[idx]!, 0, 32)) {
        stableValid = false;
      }
    }
  }
  const subrootCount = v.getBigUint64(TR_OFF_SUBROOT_COUNT, true);
  if (computedLive !== nextBundleIndex) {
    throw new Error('TreeState live digits do not reconcile with nextBundleIndex');
  }
  if (subrootCount !== computedSubroots) {
    throw new Error(`TreeState subrootCount (${subrootCount}) disagrees with live digits (${computedSubroots})`);
  }
  if (stableValid && computedStable !== stableBundleIndex) {
    stableValid = false;
  }

  return {
    version,
    bump: data[TR_OFF_BUMP]!,
    rentBump: data[TR_OFF_RENT_BUMP]!,
    poolId: v.getUint32(TR_OFF_POOL_ID, true),
    nextBundleIndex,
    nextSiblingIndex: v.getBigUint64(TR_OFF_NEXT_SIBLING, true),
    nextMemoIndex: v.getBigUint64(TR_OFF_NEXT_MEMO, true),
    nextKemIndex: v.getBigUint64(TR_OFF_NEXT_KEM, true),
    nfCount: v.getBigUint64(TR_OFF_NF_COUNT, true),
    subrootCount,
    stableEpochId: v.getBigUint64(TR_OFF_STABLE_EPOCH_ID, true),
    digits,
    livePeaks,
    stable: stableValid ? { stableBundleIndex, stableDigits, stablePeaks } : null,
  };
}

export interface SlotRootEntry {
  aGlobal: Uint8Array; // 48 B compressed G1
  slot: bigint;
}

export interface EpochRootEntry {
  aGlobal: Uint8Array; // 48 B compressed G1
  sha256Root: Uint8Array; // 32 B
  slot: bigint;
}

export interface GlobalRootHistory {
  version: number;
  bump: number;
  vkId: number;
  sameSlotBumped: boolean;
  poolId: number;
  slotCursor: number;
  epochCursor: number;
  slotCount: number;
  epochCount: number;
  latestSlot: bigint;
  stableEpochId: bigint;
  stableSlot: bigint;
  epochInterval: bigint;
  latestSha256Root: Uint8Array; // 32 B
  slotRing: SlotRootEntry[];
  epochRing: EpochRootEntry[];
}

export function decodeGlobalRootHistory(data: Uint8Array): GlobalRootHistory {
  if (!(data instanceof Uint8Array) || data.byteLength !== ROOT_HISTORY_LEN) {
    throw new Error(
      `Invalid GlobalRootHistory length: expected ${ROOT_HISTORY_LEN}, got ${data?.byteLength}`,
    );
  }
  if (readMagic(data, RT_OFF_MAGIC) !== ROOTS_MAGIC) {
    throw new Error(`Invalid GlobalRootHistory magic: expected ${ROOTS_MAGIC}`);
  }
  const v = dv(data);
  const version = data[RT_OFF_VERSION]!;
  const sameSlotRaw = data[RT_OFF_SAME_SLOT_BUMPED]!;
  const slotCursor = v.getUint16(RT_OFF_SLOT_CURSOR, true);
  const epochCursor = v.getUint16(RT_OFF_EPOCH_CURSOR, true);
  const slotCount = v.getUint16(RT_OFF_SLOT_COUNT, true);
  const epochCount = v.getUint16(RT_OFF_EPOCH_COUNT, true);
  const epochInterval = v.getBigUint64(RT_OFF_EPOCH_INTERVAL, true);
  if (
    version !== PROTOCOL_VERSION ||
    sameSlotRaw > 1 ||
    slotCount < 1 ||
    slotCount > SLOT_RING_LEN ||
    slotCursor >= slotCount ||
    epochCount < 1 ||
    epochCount > EPOCH_RING_LEN ||
    epochCursor >= epochCount ||
    epochInterval < 1n ||
    epochInterval > MAX_ROOT_EPOCH_INTERVAL
  ) {
    throw new Error('GlobalRootHistory header invariants violated');
  }
  const slotRing: SlotRootEntry[] = new Array(slotCount);
  for (let i = 0; i < slotCount; i++) {
    const off = RT_OFF_SLOT_RING + i * SLOT_ENTRY_LEN;
    slotRing[i] = {
      aGlobal: copySlice(data, off, off + 48),
      slot: v.getBigUint64(off + 48, true),
    };
  }
  const epochRing: EpochRootEntry[] = new Array(epochCount);
  for (let i = 0; i < epochCount; i++) {
    const off = RT_OFF_EPOCH_RING + i * EPOCH_ENTRY_LEN;
    epochRing[i] = {
      aGlobal: copySlice(data, off, off + 48),
      sha256Root: copySlice(data, off + 48, off + 80),
      slot: v.getBigUint64(off + 80, true),
    };
  }
  return {
    version,
    bump: data[RT_OFF_BUMP]!,
    vkId: data[RT_OFF_VK_ID]!,
    sameSlotBumped: sameSlotRaw === 1,
    poolId: v.getUint32(RT_OFF_POOL_ID, true),
    slotCursor,
    epochCursor,
    slotCount,
    epochCount,
    latestSlot: v.getBigUint64(RT_OFF_LATEST_SLOT, true),
    stableEpochId: v.getBigUint64(RT_OFF_STABLE_EPOCH_ID, true),
    stableSlot: v.getBigUint64(RT_OFF_STABLE_SLOT, true),
    epochInterval,
    latestSha256Root: copySlice(data, RT_OFF_LATEST_SHA256_ROOT, RT_OFF_LATEST_SHA256_ROOT + 32),
    slotRing,
    epochRing,
  };
}

export interface PoolGuardian {
  version: number;
  bump: number;
  poolId: number;
  guardian: string;
  guardianBytes: Uint8Array;
  authorityEpoch: number;
}

export function decodePoolGuardian(data: Uint8Array): PoolGuardian {
  if (!(data instanceof Uint8Array) || data.byteLength !== GUARDIAN_LEN) {
    throw new Error(`Invalid PoolGuardian length: expected ${GUARDIAN_LEN}, got ${data?.byteLength}`);
  }
  if (readMagic(data, GD_OFF_MAGIC) !== GUARDIAN_MAGIC || data[GD_OFF_VERSION] !== PROTOCOL_VERSION) {
    throw new Error('Invalid PoolGuardian magic or version');
  }
  const v = dv(data);
  const guardianBytes = copySlice(data, GD_OFF_GUARDIAN, GD_OFF_GUARDIAN + 32);
  return {
    version: data[GD_OFF_VERSION]!,
    bump: data[GD_OFF_BUMP]!,
    poolId: v.getUint32(GD_OFF_POOL_ID, true),
    guardian: base58Encode(guardianBytes),
    guardianBytes,
    authorityEpoch: v.getUint32(GD_OFF_AUTHORITY_EPOCH, true),
  };
}

export interface VaultGuard {
  version: number;
  bump: number;
  enabled: boolean;
  poolId: number;
  mint: string;
  mintBytes: Uint8Array;
  maxOutflow: bigint;
  windowSlots: bigint;
  usedOutflow: bigint;
  lastSlot: bigint;
  maxSingleTx: bigint;
}

export function decodeVaultGuard(data: Uint8Array): VaultGuard {
  if (!(data instanceof Uint8Array) || data.byteLength !== VAULT_GUARD_LEN) {
    throw new Error(`Invalid VaultGuard length: expected ${VAULT_GUARD_LEN}, got ${data?.byteLength}`);
  }
  if (readMagic(data, VG_OFF_MAGIC) !== VAULT_GUARD_MAGIC || data[VG_OFF_VERSION] !== PROTOCOL_VERSION) {
    throw new Error('Invalid VaultGuard magic or version');
  }
  const enabledRaw = data[VG_OFF_ENABLED]!;
  if (enabledRaw > 1) throw new Error('Invalid VaultGuard enabled flag');
  const v = dv(data);
  const mintBytes = copySlice(data, VG_OFF_MINT, VG_OFF_MINT + 32);
  return {
    version: data[VG_OFF_VERSION]!,
    bump: data[VG_OFF_BUMP]!,
    enabled: enabledRaw === 1,
    poolId: v.getUint32(VG_OFF_POOL_ID, true),
    mint: base58Encode(mintBytes),
    mintBytes,
    maxOutflow: v.getBigUint64(VG_OFF_MAX_OUTFLOW, true),
    windowSlots: v.getBigUint64(VG_OFF_WINDOW_SLOTS, true),
    usedOutflow: v.getBigUint64(VG_OFF_USED_OUTFLOW, true),
    lastSlot: v.getBigUint64(VG_OFF_LAST_SLOT, true),
    maxSingleTx: v.getBigUint64(VG_OFF_MAX_SINGLE_TX, true),
  };
}

/** Exact integer token-bucket decay matching `crates/audren-core::VaultGuard::decayed_used`. */
export function decayedVaultGuardUsed(guard: VaultGuard, nowSlot: bigint): bigint {
  if (!guard.enabled || guard.maxOutflow === 0n || guard.windowSlots === 0n) {
    return guard.usedOutflow;
  }
  if (nowSlot <= guard.lastSlot) return guard.usedOutflow;
  const elapsed = nowSlot - guard.lastSlot;
  if (elapsed >= guard.windowSlots) return 0n;
  const recovered = (guard.maxOutflow * elapsed) / guard.windowSlots;
  return guard.usedOutflow > recovered ? guard.usedOutflow - recovered : 0n;
}

/** Exact evaluation matching `crates/audren-core::VaultGuard::evaluate_outflow`. */
export function evaluateVaultGuardOutflow(
  guard: VaultGuard,
  amount: bigint,
  nowSlot: bigint,
): { allowed: boolean; nextUsedOutflow: bigint; nextLastSlot: bigint } {
  if (!guard.enabled) {
    return { allowed: true, nextUsedOutflow: guard.usedOutflow, nextLastSlot: guard.lastSlot };
  }
  if (
    guard.maxOutflow === 0n ||
    guard.windowSlots === 0n ||
    guard.windowSlots > MAX_VAULT_GUARD_WINDOW_SLOTS
  ) {
    return { allowed: false, nextUsedOutflow: guard.usedOutflow, nextLastSlot: guard.lastSlot };
  }
  if (guard.maxSingleTx > 0n && amount > guard.maxSingleTx) {
    return { allowed: false, nextUsedOutflow: guard.usedOutflow, nextLastSlot: guard.lastSlot };
  }
  let decayed = guard.usedOutflow;
  let nextSlot = guard.lastSlot;
  if (nowSlot > guard.lastSlot) {
    const elapsed = nowSlot - guard.lastSlot;
    if (elapsed >= guard.windowSlots) {
      decayed = 0n;
      nextSlot = nowSlot;
    } else {
      const recovered = (guard.maxOutflow * elapsed) / guard.windowSlots;
      if (recovered >= guard.usedOutflow) {
        decayed = 0n;
        nextSlot = nowSlot;
      } else if (recovered > 0n) {
        decayed = guard.usedOutflow - recovered;
        const slotsConsumed = (recovered * guard.windowSlots + guard.maxOutflow - 1n) / guard.maxOutflow;
        nextSlot = guard.lastSlot + slotsConsumed;
        if (nextSlot > nowSlot) nextSlot = nowSlot;
      }
    }
  }
  const nextUsed = decayed + amount;
  if (nextUsed > U64_MAX || nextUsed > guard.maxOutflow) {
    return { allowed: false, nextUsedOutflow: decayed, nextLastSlot: nextSlot };
  }
  return { allowed: true, nextUsedOutflow: nextUsed, nextLastSlot: nextSlot };
}

export interface RootCheckpoint {
  version: number;
  vkId: number;
  ringKind: number;
  bump: number;
  poolId: number;
  rootSlot: bigint;
  aGlobal: Uint8Array; // 48 B
  sha256Root: Uint8Array; // 32 B
  archivedSlot: bigint;
}

export function decodeRootCheckpoint(data: Uint8Array): RootCheckpoint {
  if (!(data instanceof Uint8Array) || data.byteLength !== ROOT_CHECKPOINT_LEN) {
    throw new Error(
      `Invalid RootCheckpoint length: expected ${ROOT_CHECKPOINT_LEN}, got ${data?.byteLength}`,
    );
  }
  if (
    readMagic(data, CP_OFF_MAGIC) !== ROOT_CHECKPOINT_MAGIC ||
    data[CP_OFF_VERSION] !== PROTOCOL_VERSION
  ) {
    throw new Error('Invalid RootCheckpoint magic or version');
  }
  const ringKind = data[CP_OFF_RING_KIND]!;
  if (ringKind > ROOT_RING_EPOCH) {
    throw new Error(`Invalid RootCheckpoint ringKind: ${ringKind}`);
  }
  const aGlobal = copySlice(data, CP_OFF_A_GLOBAL, CP_OFF_A_GLOBAL + 48);
  if ((aGlobal[0]! & 0x80) === 0) {
    throw new Error('RootCheckpoint aGlobal missing Zcash compressed flag');
  }
  const v = dv(data);
  return {
    version: data[CP_OFF_VERSION]!,
    vkId: data[CP_OFF_VK_ID]!,
    ringKind,
    bump: data[CP_OFF_BUMP]!,
    poolId: v.getUint32(CP_OFF_POOL_ID, true),
    rootSlot: v.getBigUint64(CP_OFF_ROOT_SLOT, true),
    aGlobal,
    sha256Root: copySlice(data, CP_OFF_SHA256_ROOT, CP_OFF_SHA256_ROOT + 32),
    archivedSlot: v.getBigUint64(CP_OFF_ARCHIVED_SLOT, true),
  };
}

export interface KemKeyRegistry {
  version: number;
  bump: number;
  xwingPk: Uint8Array;
  kemKeyHash: Uint8Array;
}

export function decodeKemKeyRegistry(
  data: Uint8Array,
  expectedKemKeyHash?: Uint8Array,
): KemKeyRegistry {
  if (!(data instanceof Uint8Array) || data.byteLength !== KEM_KEY_REGISTRY_LEN) {
    throw new Error(
      `Invalid KemKeyRegistry length: expected ${KEM_KEY_REGISTRY_LEN}, got ${data?.byteLength}`,
    );
  }
  if (readMagic(data, KR_OFF_MAGIC) !== KEM_KEY_MAGIC || data[KR_OFF_VERSION] !== PROTOCOL_VERSION) {
    throw new Error('Invalid KemKeyRegistry magic or version');
  }
  const xwingPk = copySlice(data, KR_OFF_XWING_PK, KR_OFF_XWING_PK + XWING_PK_LEN);
  validateXWingPublicKey(xwingPk);
  const kemKeyHash = computeKemKeyHash(xwingPk);
  if (expectedKemKeyHash) {
    if (expectedKemKeyHash.byteLength !== 32) {
      throw new RangeError('expectedKemKeyHash must be 32 bytes');
    }
    let diff = 0;
    for (let i = 0; i < 32; i++) diff |= kemKeyHash[i]! ^ expectedKemKeyHash[i]!;
    if (diff !== 0) {
      throw new Error('KemKeyRegistry xwingPk SHA-256 mismatch');
    }
  }
  return {
    version: data[KR_OFF_VERSION]!,
    bump: data[KR_OFF_BUMP]!,
    xwingPk,
    kemKeyHash,
  };
}

// =============================================================================
// 6 Page Decoders (`BundlePage`, `SiblingPage`, `SubrootPage`, `MemoPage`, `KemEnvelopePage`, `NullifierPage`)
// =============================================================================

export interface PageCommonHeader {
  version: number;
  bump: number;
  count: number;
  poolId: number;
  pageSeq: bigint;
  createdSlot: bigint;
  closedSlot: bigint;
}

function decodePageHeader(
  data: Uint8Array,
  expectedLen: number,
  expectedMagic: string,
  maxCount: number,
): PageCommonHeader {
  if (!(data instanceof Uint8Array) || data.byteLength !== expectedLen) {
    throw new Error(`Invalid ${expectedMagic} page length: expected ${expectedLen}, got ${data?.byteLength}`);
  }
  if (readMagic(data, PG_OFF_MAGIC) !== expectedMagic || data[PG_OFF_VERSION] !== PROTOCOL_VERSION) {
    throw new Error(`Invalid ${expectedMagic} page magic or version`);
  }
  const v = dv(data);
  const count = v.getUint16(PG_OFF_COUNT, true);
  if (count > maxCount) {
    throw new Error(`${expectedMagic} count ${count} exceeds ${maxCount}`);
  }
  return {
    version: data[PG_OFF_VERSION]!,
    bump: data[PG_OFF_BUMP]!,
    count,
    poolId: v.getUint32(PG_OFF_POOL_ID, true),
    pageSeq: v.getBigUint64(PG_OFF_PAGE_SEQ, true),
    createdSlot: v.getBigUint64(PG_OFF_CREATED_SLOT, true),
    closedSlot: v.getBigUint64(PG_OFF_CLOSED_SLOT, true),
  };
}

export interface BundlePage extends PageCommonHeader {
  bundles: Uint8Array[]; // count * 32 B
}

export function decodeBundlePage(data: Uint8Array): BundlePage {
  const hdr = decodePageHeader(data, BUNDLE_PAGE_LEN, BUNDLE_MAGIC, BUNDLES_PER_PAGE);
  const bundles: Uint8Array[] = new Array(hdr.count);
  for (let i = 0; i < hdr.count; i++) {
    const off = BN_OFF_BUNDLES + i * 32;
    const b = copySlice(data, off, off + 32);
    if (!isCanonicalFr(b)) throw new Error(`BundlePage non-canonical Fr at slot ${i}`);
    bundles[i] = b;
  }
  return { ...hdr, bundles };
}

export interface SiblingPage extends PageCommonHeader {
  records: SiblingRecord[];
}

export function decodeSiblingPage(data: Uint8Array): SiblingPage {
  const hdr = decodePageHeader(data, SIBLING_PAGE_LEN, SIBLING_MAGIC, SIBLINGS_PER_PAGE);
  const records: SiblingRecord[] = new Array(hdr.count);
  for (let i = 0; i < hdr.count; i++) {
    const rec = decodeSiblingRecord(data, SB_OFF_RECORDS + i * SIBLING_RECORD_LEN);
    if (!rec) throw new Error(`Invalid SiblingRecord at slot ${i}`);
    records[i] = rec;
  }
  return { ...hdr, records };
}

export interface SubrootPage extends PageCommonHeader {
  subroots: Uint8Array[]; // count * 32 B
}

export function decodeSubrootPage(data: Uint8Array): SubrootPage {
  const hdr = decodePageHeader(data, SUBROOT_PAGE_LEN, SUBROOT_MAGIC, SUBROOTS_PER_PAGE);
  const subroots: Uint8Array[] = new Array(hdr.count);
  for (let i = 0; i < hdr.count; i++) {
    const off = SR_OFF_ROOTS + i * 32;
    const r = copySlice(data, off, off + 32);
    if (!isCanonicalFr(r)) throw new Error(`SubrootPage non-canonical Fr at slot ${i}`);
    subroots[i] = r;
  }
  return { ...hdr, subroots };
}

export interface MemoPageSlot {
  viewTag: Uint8Array; // 2 B
  epk: Uint8Array; // 32 B (kem_id for X-Wing, random epk for PQ self-memo)
  ciphertext: Uint8Array; // 72 B
  entry106: Uint8Array; // 106 B wire form (`vt[2] || epk[32] || ct[72]`)
  meta: MemoMeta;
}

export interface MemoPage extends PageCommonHeader {
  entries: MemoPageSlot[];
}

export function decodeMemoPage(data: Uint8Array): MemoPage {
  const hdr = decodePageHeader(data, MEMO_PAGE_LEN, MEMO_MAGIC, MEMO_NOTES_PER_PAGE);
  const entries: MemoPageSlot[] = new Array(hdr.count);
  for (let i = 0; i < hdr.count; i++) {
    const viewTag = copySlice(data, MM_OFF_VIEW_TAGS + i * 2, MM_OFF_VIEW_TAGS + (i + 1) * 2);
    const epk = copySlice(
      data,
      MM_OFF_EPHEMERAL_PKS + i * 32,
      MM_OFF_EPHEMERAL_PKS + (i + 1) * 32,
    );
    const ciphertext = copySlice(
      data,
      MM_OFF_CIPHERTEXTS + i * MEMO_CT_LEN,
      MM_OFF_CIPHERTEXTS + (i + 1) * MEMO_CT_LEN,
    );
    const entry106 = new Uint8Array(MEMO_ENTRY_WIRE_LEN);
    entry106.set(viewTag, 0);
    entry106.set(epk, 2);
    entry106.set(ciphertext, 34);
    const meta = decodeMemoMeta(data, MM_OFF_METAS + i * MEMO_META_LEN);
    if (!meta) throw new Error(`Invalid MemoMeta at slot ${i}`);
    entries[i] = { viewTag, epk, ciphertext, entry106, meta };
  }
  return { ...hdr, entries };
}

export interface KemEnvelopePage extends PageCommonHeader {
  capsules: Uint8Array[]; // count * 1,120 B
}

export function decodeKemEnvelopePage(data: Uint8Array): KemEnvelopePage {
  const hdr = decodePageHeader(data, KEM_PAGE_LEN, KEM_PAGE_MAGIC, KEMS_PER_PAGE);
  const capsules: Uint8Array[] = new Array(hdr.count);
  for (let i = 0; i < hdr.count; i++) {
    const off = KM_OFF_CAPSULES + i * XWING_CT_LEN;
    capsules[i] = copySlice(data, off, off + XWING_CT_LEN);
  }
  return { ...hdr, capsules };
}

export interface NullifierPage extends PageCommonHeader {
  prefixes: Uint8Array[]; // count * 16 B
}

export function decodeNullifierPage(data: Uint8Array): NullifierPage {
  const hdr = decodePageHeader(data, NF_PAGE_LEN, NF_PAGE_MAGIC, NF_PER_PAGE);
  const prefixes: Uint8Array[] = new Array(hdr.count);
  for (let i = 0; i < hdr.count; i++) {
    const off = NF_OFF_PREFIXES + i * NF_PREFIX_LEN;
    prefixes[i] = copySlice(data, off, off + NF_PREFIX_LEN);
  }
  return { ...hdr, prefixes };
}
