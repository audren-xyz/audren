/**
 * Builders for all 10 unified Audren v2 instructions (`0x10..=0x19`), exact SHA-256 `ctx_hash`
 * transcripts, selective timelock action hashes, zero-crank `OpenPage` planning across all 6 page
 * kinds, and calibrated Compute Unit budget helpers matching `crates/client/src/instructions.rs`
 * and `program/src/lib.rs` bit-for-bit.
 */

import { sha256 } from '@noble/hashes/sha2.js';
import {
  ARCHIVE_ROOT_WIRE_LEN,
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  ASSOCIATED_TOKEN_PROGRAM_ID,
  AUDREN_PROGRAM_ID,
  BLS12_381_G1_COMPRESSED_LEN,
  BUNDLES_PER_PAGE,
  CLASSIC_TOKEN_PROGRAM_ID,
  CTX_DOMAIN_EXEC_VIA_ESCROW,
  CTX_DOMAIN_ROUTER_ACCOUNTS,
  CTX_DOMAIN_TRANSACT,
  CU_LIMIT_ARCHIVE_ROOT,
  CU_LIMIT_DEPOSIT,
  CU_LIMIT_DEPOSIT_HOOK,
  CU_LIMIT_EXEC_VIA_ESCROW_BASE,
  CU_LIMIT_INIT_POOL,
  CU_LIMIT_OPEN_PAGE,
  CU_LIMIT_REGISTER_KEM_KEY,
  CU_LIMIT_ROTATE_VK,
  CU_LIMIT_TRANSACT_FULL_EXIT,
  CU_LIMIT_TRANSACT_PRIVATE,
  CU_LIMIT_TRANSACT_WITHDRAW,
  CU_LIMIT_TRANSACT_WITHDRAW_HOOK,
  CU_LIMIT_TRIP_SOUNDNESS_CANARY,
  DEPOSIT_FLAG_DYNAMIC_MEMO,
  DEPOSIT_FLAG_FEE_FROM_AMOUNT,
  DEPOSIT_FLAG_KEM_CAPSULE,
  DEPOSIT_FLAG_NATIVE_SOL,
  DEPOSIT_FLAG_NEXT_BUNDLE,
  DEPOSIT_FLAG_NEXT_KEM,
  DEPOSIT_FLAG_NEXT_MEMO,
  DEPOSIT_FLAG_SEPARATE_RENT_PAYER,
  DYN_MEMO_HEAD_LEN,
  EPOCH_RING_LEN,
  EXEC_EXT_CTX_BOUND_MASK,
  EXEC_EXT_FLAG_NATIVE_SOL_OUT,
  EXEC_EXT_FLAG_NEXT_BUNDLE,
  EXEC_EXT_FLAG_NEXT_KEM,
  EXEC_EXT_FLAG_NEXT_SIBLING,
  EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS,
  EXEC_FLAG_EXTENDED,
  EXEC_FLAG_FEE_ON_OUTPUT,
  EXEC_FLAG_NATIVE_SOL_IN,
  EXEC_FLAG_NEXT_MEMO,
  EXEC_FLAG_NEXT_NF,
  EXEC_FLAG_OUT_KEM_CAPSULE,
  EXEC_FLAG_REFUND_LEFTOVER,
  EXEC_FLAG_ZERO_OUTPUT,
  GROTH16_PROOF_LEN,
  KEMS_PER_PAGE,
  MAX_ROOT_EPOCH_INTERVAL,
  MAX_TIMELOCK_DELAY_SLOTS,
  MAX_TX_CU_LIMIT,
  MAX_VAULT_GUARD_WINDOW_SLOTS,
  MEMO_CT_LEN,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_NOTES_PER_PAGE,
  NF_PER_PAGE,
  NUM_ESCROW_SHARDS,
  OPEN_PAGE_BUNDLE_LOOKAHEAD_SLOT,
  OPEN_PAGE_KEM_LOOKAHEAD_SLOT,
  OPEN_PAGE_KIND_BUNDLE,
  OPEN_PAGE_KIND_KEM,
  OPEN_PAGE_KIND_MEMO,
  OPEN_PAGE_KIND_NULLIFIER,
  OPEN_PAGE_KIND_SIBLING,
  OPEN_PAGE_KIND_SUBROOT,
  OPEN_PAGE_MEMO_LOOKAHEAD_SLOT,
  OPEN_PAGE_NF_LOOKAHEAD_SLOT,
  OPEN_PAGE_SIBLING_LOOKAHEAD_SLOT,
  OPEN_PAGE_SUBROOT_LOOKAHEAD_SLOT,
  OPEN_PAGE_WIRE_LEN,
  PAUSE_HARD_FREEZE,
  ROOT_RING_EPOCH,
  ROOT_RING_SLOT,
  SIBLINGS_PER_PAGE,
  SLOT_RING_LEN,
  SOUNDNESS_CANARY_DOMAIN,
  SUBROOTS_PER_PAGE,
  SUBROOT_CHUNK_BUNDLES,
  SYSTEM_PROGRAM_ID,
  TAG_ARCHIVE_ROOT,
  TAG_DEPOSIT,
  TAG_EXEC_VIA_ESCROW,
  TAG_INIT_POOL,
  TAG_OPEN_PAGE,
  TAG_REGISTER_KEM_KEY,
  TAG_SET_PAUSED,
  TAG_TRANSACT,
  TAG_TRIP_SOUNDNESS_CANARY,
  TAG_UPDATE_POOL,
  TIMELOCK_ACTION_DOMAIN,
  TIMELOCK_KIND_ACCEPT_AUTHORITY,
  TIMELOCK_KIND_LOOSEN_VAULT_GUARD,
  TIMELOCK_KIND_REDUCE_DELAY,
  TIMELOCK_KIND_RENOUNCE_AUTHORITY,
  TIMELOCK_KIND_ROTATE_VK,
  TIMELOCK_KIND_SET_GUARDIAN,
  TIMELOCK_KIND_UNPAUSE,
  TRANSACT_FLAG_NEXT_BUNDLE,
  TRANSACT_FLAG_NEXT_KEM,
  TRANSACT_FLAG_NEXT_MEMO,
  TRANSACT_FLAG_NEXT_NF,
  TRANSACT_FLAG_NEXT_SIBLING,
  UPDATE_POOL_ACCEPT_AUTHORITY,
  UPDATE_POOL_CANCEL_TIMELOCK,
  UPDATE_POOL_PARAMS,
  UPDATE_POOL_PROPOSE_AUTHORITY,
  UPDATE_POOL_QUEUE_TIMELOCK,
  UPDATE_POOL_RENOUNCE_AUTHORITY,
  UPDATE_POOL_ROTATE_VK,
  UPDATE_POOL_SET_GUARDIAN,
  UPDATE_POOL_SET_TIMELOCK_DELAY,
  UPDATE_POOL_SET_VAULT_GUARD,
  WITHDRAW_FLAG_UNWRAP_WSOL,
  WSOL_MINT,
  XWING_CT_LEN,
} from './constants.js';
import { deriveRefundBlinding } from './crypto.js';
import type { TreeState } from './layout.js';
import {
  base58Encode,
  deriveBundlePdaSync,
  deriveEscrowPdaSync,
  deriveGuardianPdaSync,
  deriveKemKeyRegistryPdaSync,
  deriveKemPdaSync,
  deriveMemoPdaSync,
  deriveNfPagePdaSync,
  deriveNullifierPdaSync,
  derivePoolPdaSync,
  deriveRentVaultPdaSync,
  deriveRootCheckpointPdaSync,
  deriveRootsPdaSync,
  deriveSiblingPdaSync,
  deriveSubrootPdaSync,
  deriveTreePdaSync,
  deriveUnwrapPdaSync,
  deriveVaultAuthPdaSync,
  deriveVaultGuardPdaSync,
  toPubkeyBytes,
} from './pda.js';
import { bytes32ToFrMasked, isCanonicalFr, maskToFrBe } from './poseidon.js';
import type { RouterAccountMeta } from './swap.js';
import { computeKemKeyHash, validateXWingPublicKey } from './xwing.js';

const utf8Encoder = new TextEncoder();

export interface AudrenInstruction {
  programId: string;
  accounts: RouterAccountMeta[];
  data: Uint8Array;
}

export interface ExecViaEscrowOptions {
  feeOnOutput?: boolean;
  refundLeftover?: boolean;
  zeroOutput?: boolean;
  nativeSolIn?: boolean;
  nativeSolOut?: boolean;
  separateHookAccounts?: boolean;
}

export interface ExecCtxWritableAccounts {
  payer?: string | Uint8Array | null;
  escrowInAta?: string | Uint8Array | null;
  escrowOutAta?: string | Uint8Array | null;
  vaultInAta?: string | Uint8Array | null;
  vaultOutAta?: string | Uint8Array | null;
  extraWritable?: ReadonlyArray<string | Uint8Array>;
}

export interface TransactPublicOutflow {
  mint: string | Uint8Array;
  vaultAta: string | Uint8Array;
  tokenProgram?: string | Uint8Array;
  recipient: string | Uint8Array;
  relayerFeeRecipient?: string | Uint8Array;
  unwrapWsol?: boolean;
}

export type UpdatePoolAction =
  | {
      kind: 'params';
      noteRentFee: bigint;
      nfRentFee: bigint;
      kemRentFee: bigint;
    }
  | {
      kind: 'proposeAuthority';
      pendingAuthority: string | Uint8Array;
    }
  | {
      kind: 'acceptAuthority';
    }
  | {
      kind: 'renounceAuthority';
    }
  | {
      kind: 'setGuardian';
      guardian: string | Uint8Array;
      rentPayer?: string | Uint8Array | null;
    }
  | {
      kind: 'setVaultGuard';
      mint: string | Uint8Array;
      enabled: boolean;
      maxOutflow: bigint;
      windowSlots: bigint;
      maxSingleTx: bigint;
      resetUsed?: boolean;
      rentPayer?: string | Uint8Array | null;
    }
  | {
      kind: 'setTimelockDelay';
      newDelaySlots: bigint;
    }
  | {
      kind: 'queueTimelock';
      timelockKind: number;
      actionHash: Uint8Array;
    }
  | {
      kind: 'cancelTimelock';
      asGuardian?: boolean;
    }
  | {
      kind: 'rotateVk';
      newVkId: number;
    };

function concat(...parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) {
    if (!(p instanceof Uint8Array)) {
      throw new RangeError(`Expected Uint8Array chunk, got ${String(p)}`);
    }
    len += p.byteLength;
  }
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

const U8_MAX = 0xff;
const U16_MAX = 0xffff;
const U32_MAX = 0xffff_ffff;
const U64_MAX = 0xffff_ffff_ffff_ffffn;

function assertU8(n: number, label: string): void {
  if (!Number.isInteger(n) || n < 0 || n > U8_MAX) {
    throw new RangeError(`${label} must be a u8 integer in 0..=${U8_MAX}, got ${n}`);
  }
}

function assertU16(n: number, label: string): void {
  if (!Number.isInteger(n) || n < 0 || n > U16_MAX) {
    throw new RangeError(`${label} must be a u16 integer in 0..=${U16_MAX}, got ${n}`);
  }
}

function assertU32(n: number, label: string): void {
  if (!Number.isInteger(n) || n < 0 || n > U32_MAX) {
    throw new RangeError(`${label} must be a u32 integer in 0..=${U32_MAX}, got ${n}`);
  }
}

function assertU64(n: bigint, label: string): void {
  if (typeof n !== 'bigint' || n < 0n || n > U64_MAX) {
    throw new RangeError(`${label} must be a u64 bigint in 0..=2^64-1, got ${String(n)}`);
  }
}

function assertU64OrSafeInt(v: bigint | number, label: string): bigint {
  if (typeof v === 'bigint') {
    assertU64(v, label);
    return v;
  }
  if (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0) {
    return BigInt(v);
  }
  throw new RangeError(`${label} must be a non-negative safe integer or u64 bigint, got ${String(v)}`);
}

function assertNonNegativeSafeInt(v: number, label: string): number {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) {
    throw new RangeError(`${label} must be a non-negative safe integer, got ${String(v)}`);
  }
  return v;
}

function assertEscrowShard(n: number): void {
  if (!Number.isInteger(n) || n < 0 || n >= NUM_ESCROW_SHARDS) {
    throw new RangeError(`escrowShard must be an integer in 0..${NUM_ESCROW_SHARDS - 1}, got ${n}`);
  }
}

export function validateRootRing(rootRingKind: number, rootRingIdx: number): void {
  if (rootRingKind === ROOT_RING_SLOT) {
    if (!Number.isInteger(rootRingIdx) || rootRingIdx < 0 || rootRingIdx >= SLOT_RING_LEN) {
      throw new RangeError(
        `rootRingIdx must be an integer in 0..${SLOT_RING_LEN - 1} for ROOT_RING_SLOT, got ${rootRingIdx}`,
      );
    }
  } else if (rootRingKind === ROOT_RING_EPOCH) {
    if (!Number.isInteger(rootRingIdx) || rootRingIdx < 0 || rootRingIdx >= EPOCH_RING_LEN) {
      throw new RangeError(
        `rootRingIdx must be an integer in 0..${EPOCH_RING_LEN - 1} for ROOT_RING_EPOCH, got ${rootRingIdx}`,
      );
    }
  } else {
    throw new RangeError(
      `rootRingKind must be ROOT_RING_SLOT (${ROOT_RING_SLOT}) or ROOT_RING_EPOCH (${ROOT_RING_EPOCH}), got ${rootRingKind}`,
    );
  }
}

function u16le(n: number, label = 'u16'): Uint8Array {
  assertU16(n, label);
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n, true);
  return b;
}

function u32le(n: number, label = 'u32'): Uint8Array {
  assertU32(n, label);
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
}

function u64le(n: bigint, label = 'u64'): Uint8Array {
  assertU64(n, label);
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, true);
  return b;
}

function isAllZero32(b: Uint8Array): boolean {
  if (!(b instanceof Uint8Array) || b.byteLength !== 32) return false;
  for (let i = 0; i < 32; i++) if (b[i] !== 0) return false;
  return true;
}

function assertLen(bytes: Uint8Array, expected: number, label: string): void {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== expected) {
    throw new RangeError(
      `${label} must be a ${expected}-byte Uint8Array, got ${bytes instanceof Uint8Array ? bytes.byteLength : String(bytes)}`,
    );
  }
}

function bytesEqual32(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== 32 || b.byteLength !== 32) return false;
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

function popcount3(mask: number): number {
  return (mask & 1) + ((mask >>> 1) & 1) + ((mask >>> 2) & 1);
}

function pubkeyToB58(pk: string | Uint8Array): string {
  return base58Encode(toPubkeyBytes(pk));
}

function divCeil(a: bigint, b: bigint): bigint {
  return (a + b - 1n) / b;
}

function boundExtFlags(options?: ExecViaEscrowOptions): number {
  return (
    (options?.nativeSolOut ? EXEC_EXT_FLAG_NATIVE_SOL_OUT : 0) |
    (options?.separateHookAccounts ? EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS : 0)
  );
}

function boundExecFlags(options: ExecViaEscrowOptions | undefined, hasOutKem: boolean): number {
  return (
    (hasOutKem ? EXEC_FLAG_OUT_KEM_CAPSULE : 0) |
    (options?.feeOnOutput ? EXEC_FLAG_FEE_ON_OUTPUT : 0) |
    (options?.refundLeftover ? EXEC_FLAG_REFUND_LEFTOVER : 0) |
    (options?.zeroOutput ? EXEC_FLAG_ZERO_OUTPUT : 0) |
    (options?.nativeSolIn ? EXEC_FLAG_NATIVE_SOL_IN : 0)
  );
}

// =============================================================================
// Selective Timelock Action Hashes
// =============================================================================

const TIMELOCK_ACTION_DOMAIN_BYTES = utf8Encoder.encode(TIMELOCK_ACTION_DOMAIN);

export function timelockHashUnpause(
  poolId: number,
  targetPause: number,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): Uint8Array {
  assertU8(targetPause, 'targetPause');
  return sha256(
    concat(
      TIMELOCK_ACTION_DOMAIN_BYTES,
      toPubkeyBytes(programId),
      u32le(poolId, 'poolId'),
      new Uint8Array([TIMELOCK_KIND_UNPAUSE, targetPause]),
    ),
  );
}

export function timelockHashLoosenVaultGuard(params: {
  poolId: number;
  mint: string | Uint8Array;
  enabled: boolean;
  maxOutflow: bigint;
  windowSlots: bigint;
  maxSingleTx: bigint;
  resetUsed: boolean;
  programId?: string | Uint8Array;
}): Uint8Array {
  return sha256(
    concat(
      TIMELOCK_ACTION_DOMAIN_BYTES,
      toPubkeyBytes(params.programId ?? AUDREN_PROGRAM_ID),
      u32le(params.poolId, 'poolId'),
      new Uint8Array([TIMELOCK_KIND_LOOSEN_VAULT_GUARD]),
      toPubkeyBytes(params.mint),
      new Uint8Array([params.enabled ? 1 : 0]),
      u64le(params.maxOutflow, 'maxOutflow'),
      u64le(params.windowSlots, 'windowSlots'),
      u64le(params.maxSingleTx, 'maxSingleTx'),
      new Uint8Array([params.resetUsed ? 1 : 0]),
    ),
  );
}

export function timelockHashReduceDelay(
  poolId: number,
  newDelaySlots: bigint,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): Uint8Array {
  return sha256(
    concat(
      TIMELOCK_ACTION_DOMAIN_BYTES,
      toPubkeyBytes(programId),
      u32le(poolId, 'poolId'),
      new Uint8Array([TIMELOCK_KIND_REDUCE_DELAY]),
      u64le(newDelaySlots, 'newDelaySlots'),
    ),
  );
}

export function timelockHashRotateVk(
  poolId: number,
  newVkId: number,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): Uint8Array {
  assertU8(newVkId, 'newVkId');
  return sha256(
    concat(
      TIMELOCK_ACTION_DOMAIN_BYTES,
      toPubkeyBytes(programId),
      u32le(poolId, 'poolId'),
      new Uint8Array([TIMELOCK_KIND_ROTATE_VK, newVkId]),
    ),
  );
}

export function timelockHashSetGuardian(
  poolId: number,
  newGuardian: string | Uint8Array,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): Uint8Array {
  return sha256(
    concat(
      TIMELOCK_ACTION_DOMAIN_BYTES,
      toPubkeyBytes(programId),
      u32le(poolId, 'poolId'),
      new Uint8Array([TIMELOCK_KIND_SET_GUARDIAN]),
      toPubkeyBytes(newGuardian),
    ),
  );
}

export function timelockHashAcceptAuthority(
  poolId: number,
  newAuthority: string | Uint8Array,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): Uint8Array {
  return sha256(
    concat(
      TIMELOCK_ACTION_DOMAIN_BYTES,
      toPubkeyBytes(programId),
      u32le(poolId, 'poolId'),
      new Uint8Array([TIMELOCK_KIND_ACCEPT_AUTHORITY]),
      toPubkeyBytes(newAuthority),
    ),
  );
}

export function timelockHashRenounceAuthority(
  poolId: number,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): Uint8Array {
  return sha256(
    concat(
      TIMELOCK_ACTION_DOMAIN_BYTES,
      toPubkeyBytes(programId),
      u32le(poolId, 'poolId'),
      new Uint8Array([TIMELOCK_KIND_RENOUNCE_AUTHORITY]),
    ),
  );
}

// =============================================================================
// Calibrated Compute Unit Budget Helpers
// =============================================================================

export const CU_PER_PDA_BUMP_ITERATION = 1_500;
export const CU_LIMIT_CREATE_ATA_CLASSIC = 30_000;
export const CU_LIMIT_CREATE_ATA_TOKEN_2022 = 45_000;
export const CU_LIMIT_EXEC_VIA_ESCROW_T22_LEG = 30_000;

function nonNegativeInt(n: number | undefined, label = 'count'): number {
  if (n === undefined) return 0;
  if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) {
    throw new RangeError(`${label} must be a non-negative finite number, got ${String(n)}`);
  }
  return Math.trunc(n);
}

export function computeBumpCuMargin(bumps: readonly number[]): number {
  if (!Array.isArray(bumps)) {
    throw new RangeError('bumps must be an array of u8 integers in 0..=255');
  }
  let total = 0;
  for (let i = 0; i < bumps.length; i++) {
    const b = bumps[i]!;
    if (typeof b !== 'number' || !Number.isInteger(b) || b < 0 || b > U8_MAX) {
      throw new RangeError(`bumps[${i}] must be a u8 integer in 0..=${U8_MAX}, got ${String(b)}`);
    }
    total = Math.min(MAX_TX_CU_LIMIT, total + (U8_MAX - b) * CU_PER_PDA_BUMP_ITERATION);
  }
  return total;
}

export function recommendedInitPoolCuLimit(): number {
  return CU_LIMIT_INIT_POOL;
}

export function recommendedRegisterKemKeyCuLimit(): number {
  return CU_LIMIT_REGISTER_KEM_KEY;
}

export function recommendedArchiveRootCuLimit(): number {
  return CU_LIMIT_ARCHIVE_ROOT;
}

export function recommendedTripSoundnessCanaryCuLimit(): number {
  return CU_LIMIT_TRIP_SOUNDNESS_CANARY;
}

export function recommendedRotateVkCuLimit(): number {
  return CU_LIMIT_ROTATE_VK;
}

export function recommendedOpenPageCuLimit(params?: {
  openPageCount?: number;
  bumps?: readonly number[];
}): number {
  const openPages = params?.openPageCount === undefined ? 1 : nonNegativeInt(params.openPageCount);
  const bumpMargin = params?.bumps !== undefined ? computeBumpCuMargin(params.bumps) : 0;
  return Math.min(MAX_TX_CU_LIMIT, openPages * CU_LIMIT_OPEN_PAGE + bumpMargin);
}

export function recommendedDepositCuLimit(params?: {
  hasTransferHook?: boolean;
  openPageCount?: number;
  createAtaCount?: number;
  createToken2022AtaCount?: number;
  bumps?: readonly number[];
}): number {
  const base = params?.hasTransferHook ? CU_LIMIT_DEPOSIT_HOOK : CU_LIMIT_DEPOSIT;
  const openPages = nonNegativeInt(params?.openPageCount);
  const classicAtas = nonNegativeInt(params?.createAtaCount);
  const t22Atas = nonNegativeInt(params?.createToken2022AtaCount);
  const bumpMargin = params?.bumps !== undefined ? computeBumpCuMargin(params.bumps) : 0;
  return Math.min(
    MAX_TX_CU_LIMIT,
    base +
      openPages * CU_LIMIT_OPEN_PAGE +
      classicAtas * CU_LIMIT_CREATE_ATA_CLASSIC +
      t22Atas * CU_LIMIT_CREATE_ATA_TOKEN_2022 +
      bumpMargin,
  );
}

export function recommendedTransactCuLimit(params: {
  assetMode: number;
  outputMask?: number;
  hasTransferHook?: boolean;
  openPageCount?: number;
  createAtaCount?: number;
  createToken2022AtaCount?: number;
  bumps?: readonly number[];
}): number {
  if (params.assetMode !== ASSET_MODE_PRIVATE && params.assetMode !== ASSET_MODE_PUBLIC) {
    throw new RangeError(`Invalid assetMode ${params.assetMode} (expected 0=PRIVATE or 1=PUBLIC)`);
  }
  const base =
    params.assetMode === ASSET_MODE_PUBLIC
      ? params.hasTransferHook
        ? CU_LIMIT_TRANSACT_WITHDRAW_HOOK
        : params.outputMask === 0
          ? CU_LIMIT_TRANSACT_FULL_EXIT
          : CU_LIMIT_TRANSACT_WITHDRAW
      : CU_LIMIT_TRANSACT_PRIVATE;
  const openPages = nonNegativeInt(params.openPageCount);
  const classicAtas = nonNegativeInt(params.createAtaCount);
  const t22Atas = nonNegativeInt(params.createToken2022AtaCount);
  const bumpMargin = params.bumps !== undefined ? computeBumpCuMargin(params.bumps) : 0;
  return Math.min(
    MAX_TX_CU_LIMIT,
    base +
      openPages * CU_LIMIT_OPEN_PAGE +
      classicAtas * CU_LIMIT_CREATE_ATA_CLASSIC +
      t22Atas * CU_LIMIT_CREATE_ATA_TOKEN_2022 +
      bumpMargin,
  );
}

export function recommendedExecViaEscrowCuLimit(params?: {
  routerCuLimit?: number;
  hasToken2022Leg?: boolean;
  openPageCount?: number;
  createAtaCount?: number;
  createToken2022AtaCount?: number;
  bumps?: readonly number[];
}): number {
  const routerCu = nonNegativeInt(params?.routerCuLimit);
  const t22LegCu = params?.hasToken2022Leg ? CU_LIMIT_EXEC_VIA_ESCROW_T22_LEG : 0;
  const openPages = nonNegativeInt(params?.openPageCount);
  const classicAtas = nonNegativeInt(params?.createAtaCount);
  const t22Atas = nonNegativeInt(params?.createToken2022AtaCount);
  const bumpMargin = params?.bumps !== undefined ? computeBumpCuMargin(params.bumps) : 0;
  return Math.min(
    MAX_TX_CU_LIMIT,
    CU_LIMIT_EXEC_VIA_ESCROW_BASE +
      t22LegCu +
      routerCu +
      openPages * CU_LIMIT_OPEN_PAGE +
      classicAtas * CU_LIMIT_CREATE_ATA_CLASSIC +
      t22Atas * CU_LIMIT_CREATE_ATA_TOKEN_2022 +
      bumpMargin,
  );
}

// =============================================================================
// Rent Fee & Unified 6-Page Rollover / Auto-Open Planning
// =============================================================================

/**
 * Deterministic `Deposit` (`DEPOSIT_FLAG_FEE_FROM_AMOUNT`) rent fee matching
 * `program/src/custody.rs::deterministic_deposit_rent_fee` bit-for-bit.
 */
export function deterministicDepositRentFee(params: {
  noteRentFeeCap: bigint;
  kemRentFeeCap: bigint;
  hasKem: boolean;
  page10kRent: bigint;
  memoRent: bigint;
  kemRent: bigint;
}): bigint {
  assertU64(params.noteRentFeeCap, 'noteRentFeeCap');
  assertU64(params.kemRentFeeCap, 'kemRentFeeCap');
  assertU64(params.page10kRent, 'page10kRent');
  assertU64(params.memoRent, 'memoRent');
  assertU64(params.kemRent, 'kemRent');
  if (params.noteRentFeeCap === 0n && (!params.hasKem || params.kemRentFeeCap === 0n)) {
    return 0n;
  }
  const p10 = params.page10kRent > 0n ? params.page10kRent : 1n;
  const mRent = params.memoRent > 0n ? params.memoRent : 1n;
  const kRent = params.kemRent > 0n ? params.kemRent : 1n;
  const livePerNote =
    divCeil(p10, BigInt(BUNDLES_PER_PAGE)) +
    divCeil(p10, BigInt(SIBLINGS_PER_PAGE)) +
    divCeil(p10, SUBROOT_CHUNK_BUNDLES * BigInt(SUBROOTS_PER_PAGE)) +
    divCeil(mRent, BigInt(MEMO_NOTES_PER_PAGE));
  const noteFee = params.noteRentFeeCap < livePerNote ? params.noteRentFeeCap : livePerNote;
  const kemFee =
    params.hasKem && params.kemRentFeeCap > 0n
      ? params.kemRentFeeCap < divCeil(kRent, BigInt(KEMS_PER_PAGE))
        ? params.kemRentFeeCap
        : divCeil(kRent, BigInt(KEMS_PER_PAGE))
      : 0n;
  const total = noteFee + kemFee;
  return total > U64_MAX ? U64_MAX : total;
}

export interface PageRolloverPlan {
  bundleSeq: bigint;
  siblingSeq: bigint;
  subrootSeq: bigint;
  memoSeq: bigint;
  kemSeq: bigint;
  nfSeq: bigint;
  nextBundleSeq?: bigint;
  nextSiblingSeq?: bigint;
  nextMemoSeq?: bigint;
  nextKemSeq?: bigint;
  nextNfSeq?: bigint;
}

/**
 * Compute primary & atomic rollover page sequences across all 6 unified v2 page kinds matching
 * `crates/client/src/instructions.rs::compute_page_rollovers` bit-for-bit.
 */
export function computePageRollovers(params: {
  tree: Pick<
    TreeState,
    'nextBundleIndex' | 'nextSiblingIndex' | 'subrootCount' | 'nextMemoIndex' | 'nextKemIndex' | 'nfCount'
  >;
  numBundles: number;
  numSiblings: number;
  numMemos: number;
  numKems: number;
  numNfs: number;
  includeBurstLookahead?: boolean;
}): PageRolloverPlan {
  const bCap = BigInt(BUNDLES_PER_PAGE);
  const sCap = BigInt(SIBLINGS_PER_PAGE);
  const srCap = BigInt(SUBROOTS_PER_PAGE);
  const mCap = BigInt(MEMO_NOTES_PER_PAGE);
  const kCap = BigInt(KEMS_PER_PAGE);
  const nCap = BigInt(NF_PER_PAGE);
  const look = Boolean(params.includeBurstLookahead);

  const rolloverFor = (cur: bigint, count: number, cap: bigint, lookahead: bigint): bigint | undefined => {
    const c = assertNonNegativeSafeInt(count, 'count');
    if (c === 0) return undefined;
    const seq = cur / cap;
    const slot = cur % cap;
    const lastSeq = (cur + BigInt(c - 1)) / cap;
    return lastSeq > seq || (look && slot >= lookahead) ? seq + 1n : undefined;
  };

  return {
    bundleSeq: params.tree.nextBundleIndex / bCap,
    siblingSeq: params.tree.nextSiblingIndex / sCap,
    subrootSeq: params.tree.subrootCount / srCap,
    memoSeq: params.tree.nextMemoIndex / mCap,
    kemSeq: params.tree.nextKemIndex / kCap,
    nfSeq: params.tree.nfCount / nCap,
    nextBundleSeq: rolloverFor(
      params.tree.nextBundleIndex,
      params.numBundles,
      bCap,
      OPEN_PAGE_BUNDLE_LOOKAHEAD_SLOT,
    ),
    nextSiblingSeq: rolloverFor(
      params.tree.nextSiblingIndex,
      params.numSiblings,
      sCap,
      OPEN_PAGE_SIBLING_LOOKAHEAD_SLOT,
    ),
    nextMemoSeq: rolloverFor(
      params.tree.nextMemoIndex,
      params.numMemos,
      mCap,
      OPEN_PAGE_MEMO_LOOKAHEAD_SLOT,
    ),
    nextKemSeq: rolloverFor(
      params.tree.nextKemIndex,
      params.numKems,
      kCap,
      OPEN_PAGE_KEM_LOOKAHEAD_SLOT,
    ),
    nextNfSeq: rolloverFor(params.tree.nfCount, params.numNfs, nCap, OPEN_PAGE_NF_LOOKAHEAD_SLOT),
  };
}

export interface AutoOpenPageTarget {
  pageKind: number;
  pageSeq: bigint;
  pda: string;
  mandatory: boolean;
}

/**
 * Plan zero-crank idempotent `OpenPage` (`0x11`) targets across all 6 unified v2 page kinds at
 * exact rollover (mandatory) and per-kind on-chain lookahead thresholds (`286/318` bundle &
 * subroot, `47/53` sibling, `72/80` memo, `540/600` nullifier, `6/9` KEM; `maxPayerDeficit = 0n`).
 */
export function planAutoOpenPages(params: {
  programId?: string | Uint8Array;
  poolId?: number;
  tree: Pick<
    TreeState,
    | 'nextBundleIndex'
    | 'nextSiblingIndex'
    | 'subrootCount'
    | 'nextMemoIndex'
    | 'nextKemIndex'
    | 'nfCount'
    | 'digits'
  >;
  numBundles: number;
  numSiblings: number;
  numMemos: number;
  numKems: number;
  numNfs: number;
  existingPages?: ReadonlySet<string> | ReadonlyArray<string>;
}): AutoOpenPageTarget[] {
  const poolId = params.poolId ?? 0;
  assertU32(poolId, 'poolId');
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const existing: ReadonlySet<string> | null =
    params.existingPages === undefined
      ? null
      : params.existingPages instanceof Set
        ? params.existingPages
        : new Set(params.existingPages);

  const targets: AutoOpenPageTarget[] = [];
  const seenIdx = new Map<string, number>();
  const maybePush = (pageKind: number, pageSeq: bigint, pda: string, mandatory: boolean) => {
    if (existing?.has(pda)) return;
    const key = `${pageKind}:${pageSeq.toString()}`;
    const prev = seenIdx.get(key);
    if (prev !== undefined) {
      if (mandatory) targets[prev]!.mandatory = true;
      return;
    }
    seenIdx.set(key, targets.length);
    targets.push({ pageKind, pageSeq, pda, mandatory });
  };

  const checkKind = (
    kind: number,
    cur: bigint,
    adds: number,
    cap: bigint,
    lookahead: bigint,
    deriveFn: (pid: number, seq: bigint, prog: string | Uint8Array) => { address: string },
  ) => {
    const n = assertNonNegativeSafeInt(adds, 'adds');
    if (n === 0) return;
    const curSeq = cur / cap;
    const slot = cur % cap;
    const rem = cap - slot;
    if (curSeq > 0n && slot === 0n) {
      maybePush(kind, curSeq, deriveFn(poolId, curSeq, programId).address, true);
    }
    const mandatoryNext = rem < BigInt(n);
    if (mandatoryNext || slot >= lookahead) {
      const nextSeq = curSeq + 1n;
      maybePush(kind, nextSeq, deriveFn(poolId, nextSeq, programId).address, mandatoryNext);
    }
  };

  checkKind(
    OPEN_PAGE_KIND_BUNDLE,
    params.tree.nextBundleIndex,
    params.numBundles,
    BigInt(BUNDLES_PER_PAGE),
    OPEN_PAGE_BUNDLE_LOOKAHEAD_SLOT,
    deriveBundlePdaSync,
  );
  checkKind(
    OPEN_PAGE_KIND_SIBLING,
    params.tree.nextSiblingIndex,
    params.numSiblings,
    BigInt(SIBLINGS_PER_PAGE),
    OPEN_PAGE_SIBLING_LOOKAHEAD_SLOT,
    deriveSiblingPdaSync,
  );
  checkKind(
    OPEN_PAGE_KIND_MEMO,
    params.tree.nextMemoIndex,
    params.numMemos,
    BigInt(MEMO_NOTES_PER_PAGE),
    OPEN_PAGE_MEMO_LOOKAHEAD_SLOT,
    deriveMemoPdaSync,
  );
  checkKind(
    OPEN_PAGE_KIND_KEM,
    params.tree.nextKemIndex,
    params.numKems,
    BigInt(KEMS_PER_PAGE),
    OPEN_PAGE_KEM_LOOKAHEAD_SLOT,
    deriveKemPdaSync,
  );
  checkKind(
    OPEN_PAGE_KIND_NULLIFIER,
    params.tree.nfCount,
    params.numNfs,
    BigInt(NF_PER_PAGE),
    OPEN_PAGE_NF_LOOKAHEAD_SLOT,
    deriveNfPagePdaSync,
  );

  if (params.numBundles > 0) {
    // Codex R10 #11: Simulate each sequential bundle append through the Regular Redundant Binary
    // Forest digit state (matching `program/src/forest.rs:252-302`) so multi-bundle batches whose
    // 2nd+ append carries at h=7 across a SubrootPage boundary emit the mandatory SubrootPage target.
    const srCap = BigInt(SUBROOTS_PER_PAGE);
    const simDigits = Array.from(params.tree.digits);
    let simSrCount = params.tree.subrootCount;
    for (let step = 0; step < params.numBundles; step++) {
      let firstTwo = -1;
      for (let h = 0; h < simDigits.length; h++) {
        if (simDigits[h] === 2) {
          firstTwo = h;
          break;
        }
      }
      if (firstTwo >= 0) {
        simDigits[firstTwo] = 0;
        if (firstTwo + 1 < simDigits.length) {
          simDigits[firstTwo + 1] = (simDigits[firstTwo + 1] ?? 0) + 1;
        }
        if (firstTwo === 7) {
          const srSeq = simSrCount / srCap;
          const srSlot = simSrCount % srCap;
          if (srSeq > 0n && srSlot === 0n) {
            maybePush(
              OPEN_PAGE_KIND_SUBROOT,
              srSeq,
              deriveSubrootPdaSync(poolId, srSeq, programId).address,
              true,
            );
          }
          simSrCount += 1n;
        }
      }
      simDigits[0] = (simDigits[0] ?? 0) + 1;
    }
    // Codex R10 #4: Check proactive SubrootPage lookahead against the PRE-append
    // `params.tree.subrootCount` (matching on-chain `program/src/lib.rs:596-597, 631-632`), NOT
    // post-append `simSrCount`, so prepended `OpenPage(Subroot, curSeq + 1)` is never rejected
    // with `PageSeqOutOfRange` at boundaries like `next_bundle = 73,343` (`subroot = 285`).
    const curSrSeq = params.tree.subrootCount / srCap;
    const curSrSlot = params.tree.subrootCount % srCap;
    if (curSrSlot >= OPEN_PAGE_SUBROOT_LOOKAHEAD_SLOT) {
      maybePush(
        OPEN_PAGE_KIND_SUBROOT,
        curSrSeq + 1n,
        deriveSubrootPdaSync(poolId, curSrSeq + 1n, programId).address,
        false,
      );
    }
  }

  return targets;
}

export function buildAutoOpenPageInstructions(params: {
  programId?: string | Uint8Array;
  payer: string | Uint8Array;
  poolId: number;
  tree: Pick<
    TreeState,
    | 'nextBundleIndex'
    | 'nextSiblingIndex'
    | 'subrootCount'
    | 'nextMemoIndex'
    | 'nextKemIndex'
    | 'nfCount'
    | 'digits'
  >;
  numBundles: number;
  numSiblings: number;
  numMemos: number;
  numKems: number;
  numNfs: number;
  existingPages?: ReadonlySet<string> | ReadonlyArray<string>;
  includeProactive?: boolean;
  mandatoryMaxPayerDeficit?: bigint;
}): AudrenInstruction[] {
  const includeProactive = params.includeProactive ?? true;
  const mandatoryMaxPayerDeficit = params.mandatoryMaxPayerDeficit ?? U64_MAX;
  return planAutoOpenPages(params)
    .filter((t) => t.mandatory || includeProactive)
    .map((t) =>
      buildOpenPageInstruction({
        programId: params.programId,
        payer: params.payer,
        pageKind: t.pageKind,
        poolId: params.poolId,
        pageSeq: t.pageSeq,
        maxPayerDeficit: t.mandatory ? mandatoryMaxPayerDeficit : 0n,
      }),
    );
}

/** Convert an `AudrenInstruction` (base58 pubkeys) into a binary `V1Instruction` for `compileV1Message`. */
export function toV1Instruction(ix: AudrenInstruction): {
  programId: Uint8Array;
  accounts: { pubkey: Uint8Array; isSigner: boolean; isWritable: boolean }[];
  data: Uint8Array;
} {
  return {
    programId: toPubkeyBytes(ix.programId),
    accounts: ix.accounts.map((a) => ({
      pubkey: toPubkeyBytes(a.pubkey),
      isSigner: a.isSigner,
      isWritable: a.isWritable,
    })),
    data: ix.data,
  };
}

/** Build a canonical SPL Associated Token Account `CreateIdempotent` (`data = [1]`) instruction. */
export function buildCreateAtaIdempotentInstruction(params: {
  payer: string | Uint8Array;
  ata: string | Uint8Array;
  owner: string | Uint8Array;
  mint: string | Uint8Array;
  tokenProgram?: string | Uint8Array;
}): AudrenInstruction {
  return {
    programId: ASSOCIATED_TOKEN_PROGRAM_ID,
    accounts: [
      { pubkey: pubkeyToB58(params.payer), isSigner: true, isWritable: true },
      { pubkey: pubkeyToB58(params.ata), isSigner: false, isWritable: true },
      { pubkey: pubkeyToB58(params.owner), isSigner: false, isWritable: false },
      { pubkey: pubkeyToB58(params.mint), isSigner: false, isWritable: false },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
      {
        pubkey: pubkeyToB58(params.tokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID),
        isSigner: false,
        isWritable: false,
      },
    ],
    data: new Uint8Array([1]),
  };
}

// =============================================================================
// Exact `ctx_hash` & Canary Context Transcripts
// =============================================================================

export function computeTransactCtxHash(params: {
  programId?: string | Uint8Array;
  poolId: number;
  vkId: number;
  outputMask: number;
  kemMask: number;
  assetMode: number;
  unwrapWsol?: boolean;
  recipientKey?: string | Uint8Array;
  relayerFeeKey?: string | Uint8Array;
  publicAssetId?: Uint8Array;
  publicAmountOut?: bigint;
  relayerFeeAmount?: bigint;
  memosBytes: Uint8Array;
}): bigint {
  assertU32(params.poolId, 'poolId');
  assertU8(params.vkId, 'vkId');
  assertU8(params.outputMask, 'outputMask');
  assertU8(params.kemMask, 'kemMask');
  const unwrapWsol = Boolean(params.unwrapWsol);
  if (
    (params.outputMask & ~0b111) !== 0 ||
    (params.kemMask & ~params.outputMask) !== 0 ||
    popcount3(params.kemMask) > 2
  ) {
    throw new RangeError('invalid outputMask or kemMask');
  }
  if (params.assetMode !== ASSET_MODE_PRIVATE && params.assetMode !== ASSET_MODE_PUBLIC) {
    throw new RangeError('invalid assetMode');
  }
  const recipientKey = params.recipientKey ? toPubkeyBytes(params.recipientKey) : new Uint8Array(32);
  const relayerFeeKey = params.relayerFeeKey
    ? toPubkeyBytes(params.relayerFeeKey)
    : new Uint8Array(32);
  const publicAssetId = params.publicAssetId ?? new Uint8Array(32);
  assertLen(publicAssetId, 32, 'publicAssetId');
  const publicAmountOut = params.publicAmountOut ?? 0n;
  const relayerFeeAmount = params.relayerFeeAmount ?? 0n;
  assertU64(publicAmountOut, 'publicAmountOut');
  assertU64(relayerFeeAmount, 'relayerFeeAmount');

  if (relayerFeeAmount === 0n && !isAllZero32(relayerFeeKey)) {
    throw new RangeError('relayerFeeKey must be zero when relayerFeeAmount == 0');
  }
  if (relayerFeeAmount > 0n && isAllZero32(relayerFeeKey)) {
    throw new RangeError('relayerFeeKey must be non-zero when relayerFeeAmount > 0');
  }
  if (params.assetMode === ASSET_MODE_PUBLIC && publicAmountOut === 0n) {
    throw new RangeError('public Transact requires publicAmountOut > 0');
  }
  if (
    params.assetMode === ASSET_MODE_PRIVATE &&
    (unwrapWsol ||
      !isAllZero32(recipientKey) ||
      !isAllZero32(publicAssetId) ||
      publicAmountOut !== 0n ||
      relayerFeeAmount !== 0n)
  ) {
    throw new RangeError('private Transact requires zero public outflow fields');
  }
  const expectedMemosLen = popcount3(params.outputMask) * MEMO_ENTRY_WIRE_LEN;
  if (!(params.memosBytes instanceof Uint8Array) || params.memosBytes.byteLength !== expectedMemosLen) {
    throw new RangeError(`memosBytes length mismatch: expected ${expectedMemosLen}`);
  }

  const digest = sha256(
    concat(
      utf8Encoder.encode(CTX_DOMAIN_TRANSACT),
      toPubkeyBytes(params.programId ?? AUDREN_PROGRAM_ID),
      u32le(params.poolId, 'poolId'),
      new Uint8Array([
        params.vkId,
        params.outputMask,
        params.kemMask,
        params.assetMode,
        unwrapWsol ? 1 : 0,
      ]),
      recipientKey,
      relayerFeeKey,
      publicAssetId,
      u64le(publicAmountOut, 'publicAmountOut'),
      u64le(relayerFeeAmount, 'relayerFeeAmount'),
      params.memosBytes,
    ),
  );
  return bytes32ToFrMasked(digest);
}

export function hashRouterAccountsForCtx(params: {
  routerAccounts: readonly RouterAccountMeta[];
  escrowPda: string | Uint8Array;
  escrowWritable: boolean;
  relayerFeeRecipient?: string | Uint8Array | null;
  writableCtx?: ExecCtxWritableAccounts;
}): Uint8Array {
  if (
    !Array.isArray(params.routerAccounts) ||
    params.routerAccounts.length === 0 ||
    params.routerAccounts.length > 64
  ) {
    throw new RangeError('routerAccounts count must be 1..=64');
  }
  const promoted = new Set<string>();
  for (const m of params.routerAccounts) {
    if (m.isWritable) promoted.add(pubkeyToB58(m.pubkey));
  }
  if (params.escrowWritable) promoted.add(pubkeyToB58(params.escrowPda));
  if (params.relayerFeeRecipient) promoted.add(pubkeyToB58(params.relayerFeeRecipient));
  const ctx = params.writableCtx;
  if (ctx) {
    for (const opt of [
      ctx.payer,
      ctx.escrowInAta,
      ctx.escrowOutAta,
      ctx.vaultInAta,
      ctx.vaultOutAta,
    ]) {
      if (opt) promoted.add(pubkeyToB58(opt));
    }
    if (ctx.extraWritable) {
      for (const extra of ctx.extraWritable) promoted.add(pubkeyToB58(extra));
    }
  }

  const chunks: Uint8Array[] = [
    utf8Encoder.encode(CTX_DOMAIN_ROUTER_ACCOUNTS),
    u16le(params.routerAccounts.length, 'routerAccounts.length'),
  ];
  for (const m of params.routerAccounts) {
    const b58 = pubkeyToB58(m.pubkey);
    chunks.push(toPubkeyBytes(b58));
    chunks.push(new Uint8Array([m.isWritable || promoted.has(b58) ? 1 : 0]));
  }
  return sha256(concat(...chunks));
}

export function computeExecCtxHash(params: {
  programId?: string | Uint8Array;
  poolId: number;
  vkId: number;
  escrowShard: number;
  changeMask: number;
  options?: ExecViaEscrowOptions;
  hasOutKem?: boolean;
  assetIn: Uint8Array;
  amountIn: bigint;
  relayerFeeAmount?: bigint;
  relayerFeeKey?: string | Uint8Array;
  assetOut: Uint8Array;
  minAmountOut: bigint;
  routerProgram: string | Uint8Array;
  routerAccounts: readonly RouterAccountMeta[];
  writableCtx?: ExecCtxWritableAccounts;
  outStealthOwner: Uint8Array;
  outBlinding: Uint8Array;
  rfdBlinding?: Uint8Array;
  dynMemoHead: Uint8Array;
  dynMask72: Uint8Array;
  routerIxData: Uint8Array;
  changeMemos: Uint8Array;
}): bigint {
  assertU32(params.poolId, 'poolId');
  assertU8(params.vkId, 'vkId');
  assertEscrowShard(params.escrowShard);
  assertU8(params.changeMask, 'changeMask');
  if ((params.changeMask & ~0b11) !== 0) {
    throw new RangeError('changeMask must be in 0..=3');
  }
  assertLen(params.assetIn, 32, 'assetIn');
  assertLen(params.assetOut, 32, 'assetOut');
  assertLen(params.outStealthOwner, 32, 'outStealthOwner');
  assertLen(params.outBlinding, 32, 'outBlinding');
  assertLen(params.dynMemoHead, DYN_MEMO_HEAD_LEN, 'dynMemoHead');
  assertLen(params.dynMask72, MEMO_CT_LEN, 'dynMask72');
  assertU64(params.amountIn, 'amountIn');
  assertU64(params.minAmountOut, 'minAmountOut');
  const relayerFeeAmount = params.relayerFeeAmount ?? 0n;
  assertU64(relayerFeeAmount, 'relayerFeeAmount');
  const opts = params.options ?? {};
  const hasOutKem = Boolean(params.hasOutKem);
  if (params.amountIn === 0n) {
    throw new RangeError('amountIn must be > 0');
  }
  if (opts.feeOnOutput && (relayerFeeAmount === 0n || opts.zeroOutput)) {
    throw new RangeError('feeOnOutput requires relayerFeeAmount > 0 and zeroOutput == false');
  }
  if (opts.zeroOutput && (params.minAmountOut !== 0n || opts.nativeSolOut || hasOutKem)) {
    throw new RangeError('zeroOutput requires minAmountOut == 0, nativeSolOut == false, and no outKemCt');
  }
  const relayerFeeKey = params.relayerFeeKey ? toPubkeyBytes(params.relayerFeeKey) : new Uint8Array(32);

  if (relayerFeeAmount === 0n && !isAllZero32(relayerFeeKey)) {
    throw new RangeError('relayerFeeKey must be zero when relayerFeeAmount == 0');
  }
  if (relayerFeeAmount > 0n && isAllZero32(relayerFeeKey)) {
    throw new RangeError('relayerFeeKey must be non-zero when relayerFeeAmount > 0');
  }
  const expectedRfdBlinding =
    opts.zeroOutput && !opts.refundLeftover
      ? new Uint8Array(32)
      : deriveRefundBlinding(params.outBlinding);
  const rfdBlinding = params.rfdBlinding ?? expectedRfdBlinding;
  assertLen(rfdBlinding, 32, 'rfdBlinding');
  if (!bytesEqual32(rfdBlinding, expectedRfdBlinding)) {
    throw new RangeError('rfdBlinding must match canonical on-chain derivation');
  }

  const numChanges = popcount3(params.changeMask);
  if (
    !(params.changeMemos instanceof Uint8Array) ||
    params.changeMemos.byteLength !== numChanges * MEMO_ENTRY_WIRE_LEN
  ) {
    throw new RangeError('changeMemos length mismatch');
  }
  if (!(params.routerIxData instanceof Uint8Array) || params.routerIxData.byteLength > U16_MAX) {
    throw new RangeError('routerIxData must be a Uint8Array of length <= 65535');
  }

  const programIdBytes = toPubkeyBytes(params.programId ?? AUDREN_PROGRAM_ID);
  const escrowPda = deriveEscrowPdaSync(params.poolId, params.escrowShard, programIdBytes).address;
  const routerAccsHash = hashRouterAccountsForCtx({
    routerAccounts: params.routerAccounts,
    escrowPda,
    escrowWritable: Boolean(opts.nativeSolIn || opts.nativeSolOut),
    relayerFeeRecipient: isAllZero32(relayerFeeKey) ? null : relayerFeeKey,
    writableCtx: params.writableCtx,
  });

  const bFlags =
    boundExecFlags(opts, Boolean(params.hasOutKem)) &
    ~(EXEC_FLAG_NEXT_MEMO | EXEC_FLAG_NEXT_NF | EXEC_FLAG_EXTENDED);
  const bExtFlags = boundExtFlags(opts) & EXEC_EXT_CTX_BOUND_MASK;

  const digest = sha256(
    concat(
      utf8Encoder.encode(CTX_DOMAIN_EXEC_VIA_ESCROW),
      programIdBytes,
      u32le(params.poolId, 'poolId'),
      new Uint8Array([params.vkId, params.escrowShard, params.changeMask, bFlags, bExtFlags]),
      params.assetIn,
      u64le(params.amountIn, 'amountIn'),
      u64le(relayerFeeAmount, 'relayerFeeAmount'),
      relayerFeeKey,
      params.assetOut,
      u64le(params.minAmountOut, 'minAmountOut'),
      toPubkeyBytes(params.routerProgram),
      routerAccsHash,
      params.outStealthOwner,
      params.outBlinding,
      rfdBlinding,
      params.dynMemoHead,
      params.dynMask72,
      u16le(params.routerIxData.byteLength, 'routerIxData.length'),
      params.routerIxData,
      params.changeMemos,
    ),
  );
  return bytes32ToFrMasked(digest);
}

/** Exact `TripSoundnessCanary` (`0x18`) `ctx_hash` scalar (`32 B` BE) matching `program/src/lib.rs`. */
export function computeSoundnessCanaryCtx(
  poolId: number,
  vkId: number,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): Uint8Array {
  assertU32(poolId, 'poolId');
  assertU8(vkId, 'vkId');
  return maskToFrBe(
    sha256(
      concat(
        utf8Encoder.encode(SOUNDNESS_CANARY_DOMAIN),
        toPubkeyBytes(programId),
        u32le(poolId, 'poolId'),
        new Uint8Array([vkId]),
      ),
    ),
  );
}

// =============================================================================
// 0x10 InitPool
// =============================================================================

export function buildInitPoolInstruction(params: {
  programId?: string | Uint8Array;
  feePayer: string | Uint8Array;
  poolId: number;
  authority: string | Uint8Array;
  rootEpochInterval: bigint;
  noteRentFee: bigint;
  nfRentFee: bigint;
  kemRentFee: bigint;
  timelockDelaySlots?: bigint;
  /** Required when `poolId === 0` (BPF-Loader-Upgradeable ProgramData account). */
  programData?: string | Uint8Array;
  /** Optional separate upgrade authority signer when `feePayer != upgradeAuthority`. */
  upgradeAuthoritySigner?: string | Uint8Array | null;
}): AudrenInstruction {
  assertU32(params.poolId, 'poolId');
  const programId = pubkeyToB58(params.programId ?? AUDREN_PROGRAM_ID);
  const feePayer = pubkeyToB58(params.feePayer);
  const authorityBytes = toPubkeyBytes(params.authority);
  if (isAllZero32(authorityBytes)) {
    throw new RangeError('pool authority must be non-zero');
  }
  assertU64(params.rootEpochInterval, 'rootEpochInterval');
  if (params.rootEpochInterval < 1n || params.rootEpochInterval > MAX_ROOT_EPOCH_INTERVAL) {
    throw new RangeError(`rootEpochInterval must be in 1..=${MAX_ROOT_EPOCH_INTERVAL}`);
  }
  const timelockDelaySlots = params.timelockDelaySlots ?? 0n;
  assertU64(timelockDelaySlots, 'timelockDelaySlots');
  if (timelockDelaySlots > MAX_TIMELOCK_DELAY_SLOTS) {
    throw new RangeError(`timelockDelaySlots exceeds maximum ${MAX_TIMELOCK_DELAY_SLOTS}`);
  }
  if (params.poolId === 0 && !params.programData) {
    throw new RangeError('poolId === 0 requires programData (BPF-Loader-Upgradeable ProgramData account)');
  }

  const data = concat(
    new Uint8Array([TAG_INIT_POOL]),
    u32le(params.poolId, 'poolId'),
    authorityBytes,
    u64le(params.rootEpochInterval, 'rootEpochInterval'),
    u64le(params.noteRentFee, 'noteRentFee'),
    u64le(params.nfRentFee, 'nfRentFee'),
    u64le(params.kemRentFee, 'kemRentFee'),
    u64le(timelockDelaySlots, 'timelockDelaySlots'),
  );

  const accounts: RouterAccountMeta[] = [
    { pubkey: feePayer, isSigner: true, isWritable: true },
    { pubkey: derivePoolPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveRootsPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveTreePdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveRentVaultPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveBundlePdaSync(params.poolId, 0n, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveSiblingPdaSync(params.poolId, 0n, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveSubrootPdaSync(params.poolId, 0n, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveMemoPdaSync(params.poolId, 0n, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveKemPdaSync(params.poolId, 0n, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveNfPagePdaSync(params.poolId, 0n, programId).address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];
  if (params.poolId === 0) {
    accounts.push({ pubkey: programId, isSigner: false, isWritable: false });
    accounts.push({ pubkey: pubkeyToB58(params.programData!), isSigner: false, isWritable: false });
    if (params.upgradeAuthoritySigner) {
      const ua = pubkeyToB58(params.upgradeAuthoritySigner);
      if (ua !== feePayer) {
        accounts.push({ pubkey: ua, isSigner: true, isWritable: false });
      }
    }
  }
  return { programId, accounts, data };
}

// =============================================================================
// 0x11 OpenPage
// =============================================================================

export function buildOpenPageInstruction(params: {
  programId?: string | Uint8Array;
  payer: string | Uint8Array;
  pageKind: number;
  poolId: number;
  pageSeq: bigint | number;
  maxPayerDeficit: bigint;
}): AudrenInstruction {
  const programId = pubkeyToB58(params.programId ?? AUDREN_PROGRAM_ID);
  assertU32(params.poolId, 'poolId');
  const pageSeq = assertU64OrSafeInt(params.pageSeq, 'pageSeq');
  assertU64(params.maxPayerDeficit, 'maxPayerDeficit');

  let pagePda: string;
  switch (params.pageKind) {
    case OPEN_PAGE_KIND_BUNDLE:
      pagePda = deriveBundlePdaSync(params.poolId, pageSeq, programId).address;
      break;
    case OPEN_PAGE_KIND_SIBLING:
      pagePda = deriveSiblingPdaSync(params.poolId, pageSeq, programId).address;
      break;
    case OPEN_PAGE_KIND_SUBROOT:
      pagePda = deriveSubrootPdaSync(params.poolId, pageSeq, programId).address;
      break;
    case OPEN_PAGE_KIND_MEMO:
      pagePda = deriveMemoPdaSync(params.poolId, pageSeq, programId).address;
      break;
    case OPEN_PAGE_KIND_KEM:
      pagePda = deriveKemPdaSync(params.poolId, pageSeq, programId).address;
      break;
    case OPEN_PAGE_KIND_NULLIFIER:
      pagePda = deriveNfPagePdaSync(params.poolId, pageSeq, programId).address;
      break;
    default:
      throw new RangeError(`invalid OpenPage kind: ${params.pageKind}`);
  }

  const data = concat(
    new Uint8Array([TAG_OPEN_PAGE, params.pageKind]),
    u32le(params.poolId, 'poolId'),
    u64le(pageSeq, 'pageSeq'),
    u64le(params.maxPayerDeficit, 'maxPayerDeficit'),
  );
  if (data.byteLength !== OPEN_PAGE_WIRE_LEN) {
    throw new Error(`OpenPage wire length mismatch: ${data.byteLength}`);
  }

  return {
    programId,
    accounts: [
      {
        pubkey: pubkeyToB58(params.payer),
        isSigner: true,
        isWritable: params.maxPayerDeficit > 0n,
      },
      { pubkey: derivePoolPdaSync(params.poolId, programId).address, isSigner: false, isWritable: false },
      { pubkey: deriveTreePdaSync(params.poolId, programId).address, isSigner: false, isWritable: false },
      { pubkey: deriveRentVaultPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
      { pubkey: pagePda, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data,
  };
}

// =============================================================================
// 0x12 Deposit
// =============================================================================

export function buildDepositInstruction(params: {
  programId?: string | Uint8Array;
  depositor: string | Uint8Array;
  poolId: number;
  mint: string | Uint8Array;
  sourceAccount: string | Uint8Array;
  vaultAta: string | Uint8Array;
  tokenProgram?: string | Uint8Array;
  amount: bigint;
  userPre: Uint8Array;
  memo106: Uint8Array;
  kemCt?: Uint8Array | null;
  nativeSol?: boolean;
  feeFromAmount?: boolean;
  dynamicMemo?: boolean;
  separateRentPayer?: string | Uint8Array | null;
  bundleSeq: bigint | number;
  subrootSeq: bigint | number;
  memoSeq: bigint | number;
  kemSeq?: bigint | number | null;
  nextBundleSeq?: bigint | number | null;
  nextMemoSeq?: bigint | number | null;
  nextKemSeq?: bigint | number | null;
  hookAccounts?: readonly RouterAccountMeta[];
}): AudrenInstruction {
  const programId = pubkeyToB58(params.programId ?? AUDREN_PROGRAM_ID);
  assertU32(params.poolId, 'poolId');
  assertU64(params.amount, 'amount');
  if (params.amount === 0n) throw new RangeError('deposit amount must be > 0');
  assertLen(params.userPre, 32, 'userPre');
  if (isAllZero32(params.userPre) || !isCanonicalFr(params.userPre)) {
    throw new RangeError('userPre must be a non-zero canonical BLS12-381 Fr scalar');
  }
  assertLen(params.memo106, MEMO_ENTRY_WIRE_LEN, 'memo106');

  const depositor = pubkeyToB58(params.depositor);
  const mint = pubkeyToB58(params.mint);
  const sourceAccount = pubkeyToB58(params.sourceAccount);
  const vaultAta = pubkeyToB58(params.vaultAta);
  const tokenProgram = pubkeyToB58(params.tokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID);
  const nativeSol = Boolean(params.nativeSol);
  const feeFromAmount = Boolean(params.feeFromAmount);
  const dynamicMemo = Boolean(params.dynamicMemo);
  const separateRentPayer = params.separateRentPayer ? pubkeyToB58(params.separateRentPayer) : null;
  const kemCt = params.kemCt ?? null;
  if (kemCt !== null) assertLen(kemCt, XWING_CT_LEN, 'kemCt');

  if (feeFromAmount && (!nativeSol || separateRentPayer !== null || !dynamicMemo)) {
    throw new RangeError(
      'feeFromAmount requires nativeSol + dynamicMemo and excludes separateRentPayer',
    );
  }
  if (
    nativeSol &&
    (mint !== WSOL_MINT || tokenProgram !== CLASSIC_TOKEN_PROGRAM_ID || sourceAccount !== depositor)
  ) {
    throw new RangeError(
      'nativeSol deposit requires WSOL mint, Classic SPL Token program, and sourceAccount === depositor',
    );
  }
  if (params.nextKemSeq != null && kemCt === null) {
    throw new RangeError('nextKemSeq requires kemCt');
  }

  const hasKem = kemCt !== null;
  const flags =
    (params.nextBundleSeq != null ? DEPOSIT_FLAG_NEXT_BUNDLE : 0) |
    (params.nextMemoSeq != null ? DEPOSIT_FLAG_NEXT_MEMO : 0) |
    (feeFromAmount ? DEPOSIT_FLAG_FEE_FROM_AMOUNT : 0) |
    (nativeSol ? DEPOSIT_FLAG_NATIVE_SOL : 0) |
    (separateRentPayer !== null ? DEPOSIT_FLAG_SEPARATE_RENT_PAYER : 0) |
    (dynamicMemo ? DEPOSIT_FLAG_DYNAMIC_MEMO : 0) |
    (hasKem ? DEPOSIT_FLAG_KEM_CAPSULE : 0) |
    (params.nextKemSeq != null ? DEPOSIT_FLAG_NEXT_KEM : 0);

  const chunks: Uint8Array[] = [
    new Uint8Array([TAG_DEPOSIT]),
    u32le(params.poolId, 'poolId'),
    new Uint8Array([flags]),
    u64le(params.amount, 'amount'),
    params.userPre,
    params.memo106,
  ];
  if (kemCt !== null) chunks.push(kemCt);
  const data = concat(...chunks);

  const bundleSeq = assertU64OrSafeInt(params.bundleSeq, 'bundleSeq');
  const subrootSeq = assertU64OrSafeInt(params.subrootSeq, 'subrootSeq');
  const memoSeq = assertU64OrSafeInt(params.memoSeq, 'memoSeq');

  const depositorWritable = separateRentPayer === null || nativeSol;
  const accounts: RouterAccountMeta[] = [
    { pubkey: depositor, isSigner: true, isWritable: depositorWritable },
    { pubkey: derivePoolPdaSync(params.poolId, programId).address, isSigner: false, isWritable: false },
    { pubkey: deriveRootsPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveVaultAuthPdaSync(params.poolId, programId).address, isSigner: false, isWritable: false },
    { pubkey: mint, isSigner: false, isWritable: false },
    { pubkey: sourceAccount, isSigner: sourceAccount === depositor, isWritable: true },
    { pubkey: vaultAta, isSigner: false, isWritable: true },
    { pubkey: tokenProgram, isSigner: false, isWritable: false },
    { pubkey: deriveTreePdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveRentVaultPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveBundlePdaSync(params.poolId, bundleSeq, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveSubrootPdaSync(params.poolId, subrootSeq, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveMemoPdaSync(params.poolId, memoSeq, programId).address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];

  if (hasKem) {
    if (params.kemSeq == null) throw new RangeError('kemSeq required when kemCt is provided');
    accounts.push({
      pubkey: deriveKemPdaSync(params.poolId, assertU64OrSafeInt(params.kemSeq, 'kemSeq'), programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (params.nextBundleSeq != null) {
    accounts.push({
      pubkey: deriveBundlePdaSync(params.poolId, assertU64OrSafeInt(params.nextBundleSeq, 'nextBundleSeq'), programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (params.nextMemoSeq != null) {
    accounts.push({
      pubkey: deriveMemoPdaSync(params.poolId, assertU64OrSafeInt(params.nextMemoSeq, 'nextMemoSeq'), programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (params.nextKemSeq != null) {
    accounts.push({
      pubkey: deriveKemPdaSync(params.poolId, assertU64OrSafeInt(params.nextKemSeq, 'nextKemSeq'), programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (separateRentPayer !== null) {
    accounts.push({ pubkey: separateRentPayer, isSigner: true, isWritable: true });
  }
  if (params.hookAccounts) {
    for (const h of params.hookAccounts) {
      accounts.push({ pubkey: pubkeyToB58(h.pubkey), isSigner: false, isWritable: h.isWritable });
    }
  }

  return { programId, accounts, data };
}

// =============================================================================
// 0x13 RegisterKemKey
// =============================================================================

export function buildRegisterKemKeyInstruction(params: {
  programId?: string | Uint8Array;
  payer: string | Uint8Array;
  xwingPk: Uint8Array;
}): AudrenInstruction {
  const programId = pubkeyToB58(params.programId ?? AUDREN_PROGRAM_ID);
  validateXWingPublicKey(params.xwingPk);
  const pkHash = computeKemKeyHash(params.xwingPk);
  const registryPda = deriveKemKeyRegistryPdaSync(pkHash, programId).address;
  const data = concat(new Uint8Array([TAG_REGISTER_KEM_KEY]), params.xwingPk);
  return {
    programId,
    accounts: [
      { pubkey: pubkeyToB58(params.payer), isSigner: true, isWritable: true },
      { pubkey: registryPda, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data,
  };
}

// =============================================================================
// 0x14 Transact
// =============================================================================

export function buildTransactInstruction(params: {
  programId?: string | Uint8Array;
  payer: string | Uint8Array;
  poolId: number;
  vkId: number;
  outputMask: number;
  kemMask: number;
  rootRingKind: number;
  rootRingIdx: number;
  proof192: Uint8Array;
  nf0: Uint8Array;
  nf1: Uint8Array;
  cm0: Uint8Array;
  cm1: Uint8Array;
  cm2: Uint8Array;
  bInner: Uint8Array;
  publicAmountOut?: bigint;
  relayerFeeAmount?: bigint;
  memos: readonly Uint8Array[];
  kemCts?: readonly Uint8Array[];
  bundleSeq: bigint | number;
  siblingSeq: bigint | number;
  subrootSeq: bigint | number;
  memoSeq: bigint | number;
  nfPageSeq: bigint | number;
  kemSeq?: bigint | number | null;
  nextBundleSeq?: bigint | number | null;
  nextSiblingSeq?: bigint | number | null;
  nextMemoSeq?: bigint | number | null;
  nextKemSeq?: bigint | number | null;
  nextNfSeq?: bigint | number | null;
  publicOutflow?: TransactPublicOutflow | null;
  hookAccounts?: readonly RouterAccountMeta[];
}): AudrenInstruction {
  const programId = pubkeyToB58(params.programId ?? AUDREN_PROGRAM_ID);
  assertU32(params.poolId, 'poolId');
  assertU8(params.vkId, 'vkId');
  assertU8(params.outputMask, 'outputMask');
  assertU8(params.kemMask, 'kemMask');
  validateRootRing(params.rootRingKind, params.rootRingIdx);
  if (
    (params.outputMask & ~0b111) !== 0 ||
    (params.kemMask & ~params.outputMask) !== 0 ||
    popcount3(params.kemMask) > 2
  ) {
    throw new RangeError('invalid outputMask or kemMask');
  }
  const numOutputs = popcount3(params.outputMask);
  const numKems = popcount3(params.kemMask);
  const kemCts = params.kemCts ?? [];
  if (params.memos.length !== numOutputs || kemCts.length !== numKems) {
    throw new RangeError('memos or kemCts count mismatch');
  }
  for (let i = 0; i < params.memos.length; i++) {
    assertLen(params.memos[i]!, MEMO_ENTRY_WIRE_LEN, `memos[${i}]`);
  }
  for (let i = 0; i < kemCts.length; i++) {
    assertLen(kemCts[i]!, XWING_CT_LEN, `kemCts[${i}]`);
  }
  assertLen(params.proof192, GROTH16_PROOF_LEN, 'proof192');
  assertLen(params.nf0, 32, 'nf0');
  assertLen(params.nf1, 32, 'nf1');
  assertLen(params.cm0, 32, 'cm0');
  assertLen(params.cm1, 32, 'cm1');
  assertLen(params.cm2, 32, 'cm2');
  assertLen(params.bInner, 32, 'bInner');

  if (params.nextKemSeq != null && numKems === 0) {
    throw new RangeError('nextKemSeq requires kemMask != 0');
  }
  if (
    numOutputs === 0 &&
    (params.nextBundleSeq != null ||
      params.nextSiblingSeq != null ||
      params.nextMemoSeq != null ||
      params.nextKemSeq != null)
  ) {
    throw new RangeError('output-page rollovers are forbidden on full exits (outputMask == 0)');
  }

  const publicAmountOut = params.publicAmountOut ?? 0n;
  const relayerFeeAmount = params.relayerFeeAmount ?? 0n;
  assertU64(publicAmountOut, 'publicAmountOut');
  assertU64(relayerFeeAmount, 'relayerFeeAmount');

  const out = params.publicOutflow ?? null;
  let assetMode: number;
  if (out !== null) {
    if (publicAmountOut === 0n) {
      throw new RangeError('public Transact requires publicAmountOut > 0');
    }
    const feeRec = out.relayerFeeRecipient ? toPubkeyBytes(out.relayerFeeRecipient) : new Uint8Array(32);
    if (relayerFeeAmount > 0n && isAllZero32(feeRec)) {
      throw new RangeError('public Transact with relayerFeeAmount > 0 requires non-zero relayerFeeRecipient');
    }
    assetMode = ASSET_MODE_PUBLIC;
  } else {
    if (publicAmountOut !== 0n || relayerFeeAmount !== 0n) {
      throw new RangeError('private Transact requires publicAmountOut == 0 and relayerFeeAmount == 0');
    }
    assetMode = ASSET_MODE_PRIVATE;
  }

  const unwrapWsol = Boolean(out?.unwrapWsol);
  const rolloverFlags =
    (params.nextMemoSeq != null ? TRANSACT_FLAG_NEXT_MEMO : 0) |
    (params.nextKemSeq != null ? TRANSACT_FLAG_NEXT_KEM : 0) |
    (params.nextNfSeq != null ? TRANSACT_FLAG_NEXT_NF : 0) |
    (unwrapWsol ? WITHDRAW_FLAG_UNWRAP_WSOL : 0) |
    (params.nextBundleSeq != null ? TRANSACT_FLAG_NEXT_BUNDLE : 0) |
    (params.nextSiblingSeq != null ? TRANSACT_FLAG_NEXT_SIBLING : 0);

  const data = concat(
    new Uint8Array([TAG_TRANSACT]),
    u32le(params.poolId, 'poolId'),
    new Uint8Array([
      params.vkId,
      params.outputMask,
      assetMode,
      rolloverFlags,
      params.kemMask,
      params.rootRingKind,
      params.rootRingIdx,
    ]),
    params.proof192,
    params.nf0,
    params.nf1,
    params.cm0,
    params.cm1,
    params.cm2,
    params.bInner,
    u64le(publicAmountOut, 'publicAmountOut'),
    u64le(relayerFeeAmount, 'relayerFeeAmount'),
    ...params.memos,
    ...kemCts,
  );

  const writesOutputs = numOutputs > 0;
  const nf1Meta: RouterAccountMeta = !isAllZero32(params.nf1)
    ? {
        pubkey: deriveNullifierPdaSync(params.poolId, params.nf1, programId).address,
        isSigner: false,
        isWritable: true,
      }
    : { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false };

  const accounts: RouterAccountMeta[] = [
    { pubkey: pubkeyToB58(params.payer), isSigner: true, isWritable: true },
    { pubkey: derivePoolPdaSync(params.poolId, programId).address, isSigner: false, isWritable: false },
    { pubkey: deriveRootsPdaSync(params.poolId, programId).address, isSigner: false, isWritable: writesOutputs },
    { pubkey: deriveNullifierPdaSync(params.poolId, params.nf0, programId).address, isSigner: false, isWritable: true },
    nf1Meta,
    { pubkey: deriveTreePdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveRentVaultPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
    {
      pubkey: deriveBundlePdaSync(params.poolId, assertU64OrSafeInt(params.bundleSeq, 'bundleSeq'), programId).address,
      isSigner: false,
      isWritable: writesOutputs,
    },
    {
      pubkey: deriveSiblingPdaSync(params.poolId, assertU64OrSafeInt(params.siblingSeq, 'siblingSeq'), programId).address,
      isSigner: false,
      isWritable: writesOutputs,
    },
    {
      pubkey: deriveSubrootPdaSync(params.poolId, assertU64OrSafeInt(params.subrootSeq, 'subrootSeq'), programId).address,
      isSigner: false,
      isWritable: writesOutputs,
    },
    {
      pubkey: deriveMemoPdaSync(params.poolId, assertU64OrSafeInt(params.memoSeq, 'memoSeq'), programId).address,
      isSigner: false,
      isWritable: writesOutputs,
    },
    {
      pubkey: deriveNfPagePdaSync(params.poolId, assertU64OrSafeInt(params.nfPageSeq, 'nfPageSeq'), programId).address,
      isSigner: false,
      isWritable: true,
    },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];

  if (out !== null) {
    const mint = pubkeyToB58(out.mint);
    const feeRecipient = out.relayerFeeRecipient
      ? pubkeyToB58(out.relayerFeeRecipient)
      : SYSTEM_PROGRAM_ID;
    accounts.push(
      { pubkey: deriveVaultAuthPdaSync(params.poolId, programId).address, isSigner: false, isWritable: false },
      { pubkey: mint, isSigner: false, isWritable: false },
      { pubkey: pubkeyToB58(out.vaultAta), isSigner: false, isWritable: true },
      { pubkey: pubkeyToB58(out.tokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID), isSigner: false, isWritable: false },
      { pubkey: pubkeyToB58(out.recipient), isSigner: false, isWritable: true },
      { pubkey: feeRecipient, isSigner: false, isWritable: relayerFeeAmount > 0n },
      { pubkey: deriveVaultGuardPdaSync(params.poolId, mint, programId).address, isSigner: false, isWritable: true },
    );
    if (out.unwrapWsol) {
      accounts.push({
        pubkey: deriveUnwrapPdaSync(params.poolId, params.nf0, programId).address,
        isSigner: false,
        isWritable: true,
      });
    }
  }

  if (numKems > 0) {
    if (params.kemSeq == null) throw new RangeError('kemSeq required when kemMask != 0');
    accounts.push({
      pubkey: deriveKemPdaSync(params.poolId, assertU64OrSafeInt(params.kemSeq, 'kemSeq'), programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (params.nextBundleSeq != null) {
    accounts.push({
      pubkey: deriveBundlePdaSync(params.poolId, assertU64OrSafeInt(params.nextBundleSeq, 'nextBundleSeq'), programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (params.nextSiblingSeq != null) {
    accounts.push({
      pubkey: deriveSiblingPdaSync(params.poolId, assertU64OrSafeInt(params.nextSiblingSeq, 'nextSiblingSeq'), programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (params.nextMemoSeq != null) {
    accounts.push({
      pubkey: deriveMemoPdaSync(params.poolId, assertU64OrSafeInt(params.nextMemoSeq, 'nextMemoSeq'), programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (params.nextKemSeq != null) {
    accounts.push({
      pubkey: deriveKemPdaSync(params.poolId, assertU64OrSafeInt(params.nextKemSeq, 'nextKemSeq'), programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (params.nextNfSeq != null) {
    accounts.push({
      pubkey: deriveNfPagePdaSync(params.poolId, assertU64OrSafeInt(params.nextNfSeq, 'nextNfSeq'), programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (params.hookAccounts) {
    for (const h of params.hookAccounts) {
      accounts.push({ pubkey: pubkeyToB58(h.pubkey), isSigner: false, isWritable: h.isWritable });
    }
  }

  return { programId, accounts, data };
}

// =============================================================================
// 0x15 ExecViaEscrow
// =============================================================================

export function buildExecViaEscrowInstruction(params: {
  programId?: string | Uint8Array;
  payer: string | Uint8Array;
  poolId: number;
  vkId: number;
  escrowShard: number;
  changeMask: number;
  options?: ExecViaEscrowOptions;
  rootRingKind: number;
  rootRingIdx: number;
  proof192: Uint8Array;
  nf0: Uint8Array;
  nf1: Uint8Array;
  cm0: Uint8Array;
  cm1: Uint8Array;
  execPre: Uint8Array;
  outPre: Uint8Array;
  rfdPre: Uint8Array;
  amountIn: bigint;
  minAmountOut: bigint;
  relayerFeeAmount?: bigint;
  outStealthOwner: Uint8Array;
  outBlinding: Uint8Array;
  dynMemoHead: Uint8Array;
  dynMask72: Uint8Array;
  routerProgram: string | Uint8Array;
  routerIxData: Uint8Array;
  routerAccounts: readonly RouterAccountMeta[];
  hookAccounts?: readonly RouterAccountMeta[];
  changeMemos: readonly Uint8Array[];
  outKemCt?: Uint8Array | null;
  mintIn: string | Uint8Array;
  vaultInAta: string | Uint8Array;
  escrowInSlot: string | Uint8Array;
  tokenProgIn?: string | Uint8Array;
  feeInAta?: string | Uint8Array | null;
  mintOut: string | Uint8Array;
  vaultOutAta: string | Uint8Array;
  escrowOutSlot: string | Uint8Array;
  tokenProgOut?: string | Uint8Array;
  feeOutAta?: string | Uint8Array | null;
  bundleSeq: bigint | number;
  siblingSeq: bigint | number;
  subrootSeq: bigint | number;
  memoSeq: bigint | number;
  nfPageSeq: bigint | number;
  kemSeq?: bigint | number | null;
  nextBundleSeq?: bigint | number | null;
  nextSiblingSeq?: bigint | number | null;
  nextMemoSeq?: bigint | number | null;
  nextKemSeq?: bigint | number | null;
  nextNfSeq?: bigint | number | null;
}): AudrenInstruction {
  const programId = pubkeyToB58(params.programId ?? AUDREN_PROGRAM_ID);
  assertU32(params.poolId, 'poolId');
  assertU8(params.vkId, 'vkId');
  assertEscrowShard(params.escrowShard);
  assertU8(params.changeMask, 'changeMask');
  validateRootRing(params.rootRingKind, params.rootRingIdx);
  if ((params.changeMask & ~0b11) !== 0) {
    throw new RangeError('changeMask must be in 0..=3');
  }
  const numChanges = popcount3(params.changeMask);
  if (params.changeMemos.length !== numChanges) {
    throw new RangeError('changeMemos count mismatch');
  }
  for (let i = 0; i < params.changeMemos.length; i++) {
    assertLen(params.changeMemos[i]!, MEMO_ENTRY_WIRE_LEN, `changeMemos[${i}]`);
  }
  assertLen(params.proof192, GROTH16_PROOF_LEN, 'proof192');
  assertLen(params.nf0, 32, 'nf0');
  assertLen(params.nf1, 32, 'nf1');
  assertLen(params.cm0, 32, 'cm0');
  assertLen(params.cm1, 32, 'cm1');
  assertLen(params.execPre, 32, 'execPre');
  assertLen(params.outPre, 32, 'outPre');
  assertLen(params.rfdPre, 32, 'rfdPre');
  assertLen(params.outStealthOwner, 32, 'outStealthOwner');
  assertLen(params.outBlinding, 32, 'outBlinding');
  assertLen(params.dynMemoHead, DYN_MEMO_HEAD_LEN, 'dynMemoHead');
  assertLen(params.dynMask72, MEMO_CT_LEN, 'dynMask72');
  assertU64(params.amountIn, 'amountIn');
  assertU64(params.minAmountOut, 'minAmountOut');
  const relayerFeeAmount = params.relayerFeeAmount ?? 0n;
  assertU64(relayerFeeAmount, 'relayerFeeAmount');

  if (!(params.routerIxData instanceof Uint8Array) || params.routerIxData.byteLength > U16_MAX) {
    throw new RangeError('routerIxData must be a Uint8Array of length <= 65535');
  }
  const opts = params.options ?? {};
  const outKemCt = params.outKemCt ?? null;
  if (outKemCt !== null) assertLen(outKemCt, XWING_CT_LEN, 'outKemCt');
  const hasOutKem = outKemCt !== null;
  if (params.amountIn === 0n) {
    throw new RangeError('amountIn must be > 0');
  }
  if (opts.feeOnOutput && (relayerFeeAmount === 0n || opts.zeroOutput)) {
    throw new RangeError('feeOnOutput requires relayerFeeAmount > 0 and zeroOutput == false');
  }
  if (opts.zeroOutput && (params.minAmountOut !== 0n || opts.nativeSolOut || hasOutKem)) {
    throw new RangeError('zeroOutput requires minAmountOut == 0, nativeSolOut == false, and no outKemCt');
  }
  if (
    bytesEqual32(toPubkeyBytes(params.mintIn), toPubkeyBytes(params.mintOut)) &&
    Boolean(opts.nativeSolIn) === Boolean(opts.nativeSolOut) &&
    !opts.zeroOutput &&
    Boolean(opts.refundLeftover)
  ) {
    throw new RangeError(
      'same-mint ExecViaEscrow with matching native-SOL mode cannot combine positive output with refundLeftover',
    );
  }
  if (params.nextKemSeq != null && !hasOutKem) {
    throw new RangeError('nextKemSeq requires outKemCt');
  }
  const hookAccounts = params.hookAccounts ?? [];
  if (!opts.separateHookAccounts && hookAccounts.length > 0) {
    throw new RangeError('hookAccounts requires options.separateHookAccounts = true');
  }

  const extFlags =
    boundExtFlags(opts) |
    (params.nextBundleSeq != null ? EXEC_EXT_FLAG_NEXT_BUNDLE : 0) |
    (params.nextSiblingSeq != null ? EXEC_EXT_FLAG_NEXT_SIBLING : 0) |
    (params.nextKemSeq != null ? EXEC_EXT_FLAG_NEXT_KEM : 0);

  const flags =
    boundExecFlags(opts, hasOutKem) |
    (params.nextMemoSeq != null ? EXEC_FLAG_NEXT_MEMO : 0) |
    (params.nextNfSeq != null ? EXEC_FLAG_NEXT_NF : 0) |
    (extFlags !== 0 ? EXEC_FLAG_EXTENDED : 0);

  const chunks: Uint8Array[] = [
    new Uint8Array([TAG_EXEC_VIA_ESCROW]),
    u32le(params.poolId, 'poolId'),
    new Uint8Array([
      params.vkId,
      params.escrowShard,
      params.changeMask,
      flags,
      params.rootRingKind,
      params.rootRingIdx,
    ]),
    params.proof192,
    params.nf0,
    params.nf1,
    params.cm0,
    params.cm1,
    params.execPre,
    params.outPre,
    params.rfdPre,
    u64le(params.amountIn, 'amountIn'),
    u64le(params.minAmountOut, 'minAmountOut'),
    u64le(relayerFeeAmount, 'relayerFeeAmount'),
    params.outStealthOwner,
    params.outBlinding,
    params.dynMemoHead,
    params.dynMask72,
    u16le(params.routerIxData.byteLength, 'routerIxData.length'),
  ];
  if (extFlags !== 0) {
    chunks.push(new Uint8Array([extFlags]));
    if (opts.separateHookAccounts) {
      assertU8(params.routerAccounts.length, 'routerAccounts.length');
      chunks.push(new Uint8Array([params.routerAccounts.length]));
    }
  }
  chunks.push(params.routerIxData, ...params.changeMemos);
  if (outKemCt !== null) chunks.push(outKemCt);
  const data = concat(...chunks);

  const vaultAuth = deriveVaultAuthPdaSync(params.poolId, programId).address;
  const escrowPda = deriveEscrowPdaSync(params.poolId, params.escrowShard, programId).address;
  const mintIn = pubkeyToB58(params.mintIn);
  const mintOut = pubkeyToB58(params.mintOut);
  const vaultGuardIn = deriveVaultGuardPdaSync(params.poolId, mintIn, programId).address;
  const needsRootWrite = !(opts.zeroOutput && params.changeMask === 0 && !opts.refundLeftover);
  const escrowWritable = Boolean(opts.nativeSolIn || opts.nativeSolOut);

  const nf1Meta: RouterAccountMeta = !isAllZero32(params.nf1)
    ? {
        pubkey: deriveNullifierPdaSync(params.poolId, params.nf1, programId).address,
        isSigner: false,
        isWritable: true,
      }
    : { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false };

  const accounts: RouterAccountMeta[] = [
    { pubkey: pubkeyToB58(params.payer), isSigner: true, isWritable: true },
    { pubkey: derivePoolPdaSync(params.poolId, programId).address, isSigner: false, isWritable: false },
    { pubkey: deriveRootsPdaSync(params.poolId, programId).address, isSigner: false, isWritable: needsRootWrite },
    { pubkey: deriveNullifierPdaSync(params.poolId, params.nf0, programId).address, isSigner: false, isWritable: true },
    nf1Meta,
    { pubkey: deriveTreePdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveRentVaultPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
    {
      pubkey: deriveBundlePdaSync(params.poolId, assertU64OrSafeInt(params.bundleSeq, 'bundleSeq'), programId).address,
      isSigner: false,
      isWritable: needsRootWrite,
    },
    {
      pubkey: deriveSiblingPdaSync(params.poolId, assertU64OrSafeInt(params.siblingSeq, 'siblingSeq'), programId).address,
      isSigner: false,
      isWritable: needsRootWrite,
    },
    {
      pubkey: deriveSubrootPdaSync(params.poolId, assertU64OrSafeInt(params.subrootSeq, 'subrootSeq'), programId).address,
      isSigner: false,
      isWritable: needsRootWrite,
    },
    {
      pubkey: deriveMemoPdaSync(params.poolId, assertU64OrSafeInt(params.memoSeq, 'memoSeq'), programId).address,
      isSigner: false,
      isWritable: needsRootWrite,
    },
    {
      pubkey: deriveNfPagePdaSync(params.poolId, assertU64OrSafeInt(params.nfPageSeq, 'nfPageSeq'), programId).address,
      isSigner: false,
      isWritable: true,
    },
    { pubkey: escrowPda, isSigner: false, isWritable: escrowWritable },
    { pubkey: pubkeyToB58(params.routerProgram), isSigner: false, isWritable: false },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];

  // in_leg (6 | 7)
  accounts.push(
    { pubkey: vaultAuth, isSigner: false, isWritable: false },
    { pubkey: mintIn, isSigner: false, isWritable: false },
    { pubkey: pubkeyToB58(params.vaultInAta), isSigner: false, isWritable: true },
    { pubkey: pubkeyToB58(params.escrowInSlot), isSigner: false, isWritable: true },
    { pubkey: pubkeyToB58(params.tokenProgIn ?? CLASSIC_TOKEN_PROGRAM_ID), isSigner: false, isWritable: false },
    { pubkey: vaultGuardIn, isSigner: false, isWritable: true },
  );
  if (relayerFeeAmount > 0n && !opts.feeOnOutput) {
    if (!params.feeInAta) throw new RangeError('feeInAta required when feeOnOutput == false');
    accounts.push({ pubkey: pubkeyToB58(params.feeInAta), isSigner: false, isWritable: true });
  }

  // out_leg (5 | 6)
  accounts.push(
    { pubkey: vaultAuth, isSigner: false, isWritable: false },
    { pubkey: mintOut, isSigner: false, isWritable: false },
    { pubkey: pubkeyToB58(params.vaultOutAta), isSigner: false, isWritable: true },
    { pubkey: pubkeyToB58(params.escrowOutSlot), isSigner: false, isWritable: true },
    { pubkey: pubkeyToB58(params.tokenProgOut ?? CLASSIC_TOKEN_PROGRAM_ID), isSigner: false, isWritable: false },
  );
  if (relayerFeeAmount > 0n && opts.feeOnOutput) {
    if (!params.feeOutAta) throw new RangeError('feeOutAta required when feeOnOutput == true');
    accounts.push({ pubkey: pubkeyToB58(params.feeOutAta), isSigner: false, isWritable: true });
  }

  // kem_page?
  if (hasOutKem) {
    if (params.kemSeq == null) throw new RangeError('kemSeq required when outKemCt is provided');
    accounts.push({
      pubkey: deriveKemPdaSync(params.poolId, assertU64OrSafeInt(params.kemSeq, 'kemSeq'), programId).address,
      isSigner: false,
      isWritable: true,
    });
  }

  // roll_leg: next_bundle?, next_sibling?, next_memo?, next_kem?, next_nf?
  if (params.nextBundleSeq != null) {
    accounts.push({
      pubkey: deriveBundlePdaSync(params.poolId, assertU64OrSafeInt(params.nextBundleSeq, 'nextBundleSeq'), programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (params.nextSiblingSeq != null) {
    accounts.push({
      pubkey: deriveSiblingPdaSync(params.poolId, assertU64OrSafeInt(params.nextSiblingSeq, 'nextSiblingSeq'), programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (params.nextMemoSeq != null) {
    accounts.push({
      pubkey: deriveMemoPdaSync(params.poolId, assertU64OrSafeInt(params.nextMemoSeq, 'nextMemoSeq'), programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (params.nextKemSeq != null) {
    accounts.push({
      pubkey: deriveKemPdaSync(params.poolId, assertU64OrSafeInt(params.nextKemSeq, 'nextKemSeq'), programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (params.nextNfSeq != null) {
    accounts.push({
      pubkey: deriveNfPagePdaSync(params.poolId, assertU64OrSafeInt(params.nextNfSeq, 'nextNfSeq'), programId).address,
      isSigner: false,
      isWritable: true,
    });
  }

  const hookWritable = new Set<string>();
  if (opts.separateHookAccounts) {
    for (const h of hookAccounts) {
      if (h.isWritable) hookWritable.add(pubkeyToB58(h.pubkey));
    }
  }
  for (const m of params.routerAccounts) {
    const pk = pubkeyToB58(m.pubkey);
    if (m.isSigner && pk !== escrowPda) {
      throw new RangeError(`routerAccounts may not require a non-escrow CPI signer: ${pk}`);
    }
    accounts.push({
      pubkey: pk,
      isSigner: false,
      isWritable: m.isWritable || hookWritable.has(pk),
    });
  }
  if (opts.separateHookAccounts) {
    for (const h of hookAccounts) {
      accounts.push({ pubkey: pubkeyToB58(h.pubkey), isSigner: false, isWritable: h.isWritable });
    }
  }

  const distinctKeys = new Set<string>([programId]);
  for (const m of accounts) distinctKeys.add(m.pubkey);
  if (distinctKeys.size > 64) {
    throw new RangeError(
      `ExecViaEscrow instruction exceeds Solana 64-account distinct transaction ceiling (${distinctKeys.size} keys)`,
    );
  }

  return { programId, accounts, data };
}

// =============================================================================
// 0x16 SetPaused
// =============================================================================

export function buildSetPausedInstruction(params: {
  programId?: string | Uint8Array;
  signer: string | Uint8Array;
  poolId: number;
  pauseLevel: number;
  asGuardian?: boolean;
}): AudrenInstruction {
  const programId = pubkeyToB58(params.programId ?? AUDREN_PROGRAM_ID);
  assertU32(params.poolId, 'poolId');
  assertU8(params.pauseLevel, 'pauseLevel');
  if (params.pauseLevel > PAUSE_HARD_FREEZE) {
    throw new RangeError('pauseLevel must be 0..=2');
  }
  const data = concat(
    new Uint8Array([TAG_SET_PAUSED]),
    u32le(params.poolId, 'poolId'),
    new Uint8Array([params.pauseLevel]),
  );
  const accounts: RouterAccountMeta[] = [
    { pubkey: pubkeyToB58(params.signer), isSigner: true, isWritable: false },
    { pubkey: derivePoolPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
  ];
  if (params.asGuardian) {
    accounts.push({
      pubkey: deriveGuardianPdaSync(params.poolId, programId).address,
      isSigner: false,
      isWritable: false,
    });
  }
  return { programId, accounts, data };
}

// =============================================================================
// 0x17 UpdatePool
// =============================================================================

export function buildUpdatePoolInstruction(params: {
  programId?: string | Uint8Array;
  signer: string | Uint8Array;
  poolId: number;
  action: UpdatePoolAction;
}): AudrenInstruction {
  const programId = pubkeyToB58(params.programId ?? AUDREN_PROGRAM_ID);
  assertU32(params.poolId, 'poolId');
  const poolPda = derivePoolPdaSync(params.poolId, programId).address;

  const chunks: Uint8Array[] = [new Uint8Array([TAG_UPDATE_POOL]), u32le(params.poolId, 'poolId')];
  const accounts: RouterAccountMeta[] = [
    { pubkey: pubkeyToB58(params.signer), isSigner: true, isWritable: false },
    { pubkey: poolPda, isSigner: false, isWritable: true },
  ];

  const act = params.action;
  switch (act.kind) {
    case 'params':
      chunks.push(
        new Uint8Array([UPDATE_POOL_PARAMS]),
        u64le(act.noteRentFee, 'noteRentFee'),
        u64le(act.nfRentFee, 'nfRentFee'),
        u64le(act.kemRentFee, 'kemRentFee'),
      );
      break;
    case 'proposeAuthority':
      chunks.push(new Uint8Array([UPDATE_POOL_PROPOSE_AUTHORITY]), toPubkeyBytes(act.pendingAuthority));
      break;
    case 'acceptAuthority':
      chunks.push(new Uint8Array([UPDATE_POOL_ACCEPT_AUTHORITY]));
      break;
    case 'renounceAuthority':
      chunks.push(new Uint8Array([UPDATE_POOL_RENOUNCE_AUTHORITY]));
      break;
    case 'setGuardian':
      chunks.push(new Uint8Array([UPDATE_POOL_SET_GUARDIAN]), toPubkeyBytes(act.guardian));
      if (!act.rentPayer) accounts[0]!.isWritable = true;
      accounts.push(
        { pubkey: deriveGuardianPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
        { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
      );
      if (act.rentPayer) {
        accounts.push({ pubkey: pubkeyToB58(act.rentPayer), isSigner: true, isWritable: true });
      }
      break;
    case 'setVaultGuard': {
      assertU64(act.maxOutflow, 'maxOutflow');
      assertU64(act.windowSlots, 'windowSlots');
      assertU64(act.maxSingleTx, 'maxSingleTx');
      if (
        act.enabled &&
        (act.maxOutflow === 0n ||
          act.windowSlots === 0n ||
          act.windowSlots > MAX_VAULT_GUARD_WINDOW_SLOTS ||
          (act.maxSingleTx > 0n && act.maxSingleTx > act.maxOutflow))
      ) {
        throw new RangeError('invalid VaultGuard bounds');
      }
      const mint = pubkeyToB58(act.mint);
      chunks.push(
        new Uint8Array([UPDATE_POOL_SET_VAULT_GUARD, act.enabled ? 1 : 0]),
        u64le(act.maxOutflow, 'maxOutflow'),
        u64le(act.windowSlots, 'windowSlots'),
        u64le(act.maxSingleTx, 'maxSingleTx'),
        new Uint8Array([act.resetUsed ? 1 : 0]),
      );
      if (!act.rentPayer) accounts[0]!.isWritable = true;
      accounts.push(
        { pubkey: deriveVaultGuardPdaSync(params.poolId, mint, programId).address, isSigner: false, isWritable: true },
        { pubkey: mint, isSigner: false, isWritable: false },
        { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
      );
      if (act.rentPayer) {
        accounts.push({ pubkey: pubkeyToB58(act.rentPayer), isSigner: true, isWritable: true });
      }
      break;
    }
    case 'setTimelockDelay':
      assertU64(act.newDelaySlots, 'newDelaySlots');
      if (act.newDelaySlots > MAX_TIMELOCK_DELAY_SLOTS) {
        throw new RangeError(`timelock delay exceeds maximum ${MAX_TIMELOCK_DELAY_SLOTS}`);
      }
      chunks.push(new Uint8Array([UPDATE_POOL_SET_TIMELOCK_DELAY]), u64le(act.newDelaySlots, 'newDelaySlots'));
      break;
    case 'queueTimelock':
      assertU8(act.timelockKind, 'timelockKind');
      assertLen(act.actionHash, 32, 'actionHash');
      if (
        act.timelockKind < TIMELOCK_KIND_UNPAUSE ||
        act.timelockKind > TIMELOCK_KIND_RENOUNCE_AUTHORITY ||
        isAllZero32(act.actionHash)
      ) {
        throw new RangeError('invalid timelockKind or zero actionHash');
      }
      chunks.push(new Uint8Array([UPDATE_POOL_QUEUE_TIMELOCK, act.timelockKind]), act.actionHash);
      break;
    case 'cancelTimelock':
      chunks.push(new Uint8Array([UPDATE_POOL_CANCEL_TIMELOCK]));
      if (act.asGuardian) {
        accounts.push({
          pubkey: deriveGuardianPdaSync(params.poolId, programId).address,
          isSigner: false,
          isWritable: false,
        });
      }
      break;
    case 'rotateVk':
      assertU8(act.newVkId, 'newVkId');
      chunks.push(new Uint8Array([UPDATE_POOL_ROTATE_VK, act.newVkId]));
      accounts.push(
        { pubkey: deriveTreePdaSync(params.poolId, programId).address, isSigner: false, isWritable: false },
        { pubkey: deriveRootsPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
      );
      break;
  }

  return { programId, accounts, data: concat(...chunks) };
}

// =============================================================================
// 0x18 TripSoundnessCanary
// =============================================================================

export function buildTripSoundnessCanaryInstruction(params: {
  programId?: string | Uint8Array;
  poolId: number;
  vkId: number;
  proof192: Uint8Array;
}): AudrenInstruction {
  const programId = pubkeyToB58(params.programId ?? AUDREN_PROGRAM_ID);
  assertU32(params.poolId, 'poolId');
  assertU8(params.vkId, 'vkId');
  assertLen(params.proof192, GROTH16_PROOF_LEN, 'proof192');
  const data = concat(
    new Uint8Array([TAG_TRIP_SOUNDNESS_CANARY]),
    u32le(params.poolId, 'poolId'),
    new Uint8Array([params.vkId]),
    params.proof192,
  );
  return {
    programId,
    accounts: [
      { pubkey: derivePoolPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
    ],
    data,
  };
}

// =============================================================================
// 0x19 ArchiveRoot
// =============================================================================

export function buildArchiveRootInstruction(params: {
  programId?: string | Uint8Array;
  payer: string | Uint8Array;
  poolId: number;
  vkId: number;
  ringKind: number;
  ringIdx: number;
  expectedAGlobal: Uint8Array;
  expectedSha256Root: Uint8Array;
}): AudrenInstruction {
  const programId = pubkeyToB58(params.programId ?? AUDREN_PROGRAM_ID);
  assertU32(params.poolId, 'poolId');
  assertU8(params.vkId, 'vkId');
  validateRootRing(params.ringKind, params.ringIdx);
  assertLen(params.expectedAGlobal, BLS12_381_G1_COMPRESSED_LEN, 'expectedAGlobal');
  assertLen(params.expectedSha256Root, 32, 'expectedSha256Root');
  if ((params.expectedAGlobal[0]! & 0x80) === 0) {
    throw new RangeError('expectedAGlobal must be a compressed BLS12-381 G1 point');
  }

  const rootsPda = deriveRootsPdaSync(params.poolId, programId).address;
  const checkpointPda = deriveRootCheckpointPdaSync(
    params.poolId,
    params.vkId,
    params.expectedAGlobal,
    params.expectedSha256Root,
    programId,
  ).address;

  const data = concat(
    new Uint8Array([TAG_ARCHIVE_ROOT]),
    u32le(params.poolId, 'poolId'),
    new Uint8Array([params.ringKind, params.ringIdx]),
    params.expectedAGlobal,
    params.expectedSha256Root,
  );
  if (data.byteLength !== ARCHIVE_ROOT_WIRE_LEN) {
    throw new Error(`ArchiveRoot wire length mismatch: ${data.byteLength}`);
  }

  return {
    programId,
    accounts: [
      { pubkey: pubkeyToB58(params.payer), isSigner: true, isWritable: true },
      { pubkey: rootsPda, isSigner: false, isWritable: false },
      { pubkey: checkpointPda, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data,
  };
}
