/**
 * Builders for all 11 Audren v1 instructions (`0x00..=0x0A`) and exact SHA-256 `ctx_hash`
 * transcripts matching `crates/client/src/instructions.rs` and `program/src/lib.rs` bit-for-bit.
 */

import { sha256 } from '@noble/hashes/sha2.js';
import {
  ARCHIVE_ROOT_WIRE_LEN,
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  ASSOCIATED_TOKEN_PROGRAM_ID,
  AUDREN_PROGRAM_ID,
  BN254_FR_MODULUS,
  CLASSIC_TOKEN_PROGRAM_ID,
  CTX_DOMAIN_EXEC_VIA_ESCROW,
  CTX_DOMAIN_ROUTER_ACCOUNTS,
  CTX_DOMAIN_TRANSACT,
  CU_LIMIT_ARCHIVE_ROOT,
  CU_LIMIT_DEPOSIT,
  CU_LIMIT_DEPOSIT_HOOK,
  CU_LIMIT_EXEC_VIA_ESCROW_BASE,
  CU_LIMIT_OPEN_PAGE,
  CU_LIMIT_TRANSACT_FULL_EXIT,
  CU_LIMIT_TRANSACT_PRIVATE,
  CU_LIMIT_TRANSACT_WITHDRAW,
  CU_LIMIT_TRANSACT_WITHDRAW_HOOK,
  CU_LIMIT_TRIP_SOUNDNESS_CANARY,
  DEFAULT_ROOT_EPOCH_INTERVAL,
  DEPOSIT_FLAG_DYNAMIC_MEMO,
  DEPOSIT_FLAG_FEE_FROM_AMOUNT,
  DEPOSIT_FLAG_NATIVE_SOL,
  DEPOSIT_FLAG_SEPARATE_RENT_PAYER,
  DYN_MEMO_HEAD_LEN,
  EPOCH_RING_LEN,
  EXEC_EXT_FLAG_NATIVE_SOL_OUT,
  EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS,
  EXEC_FLAG_EXTENDED,
  EXEC_FLAG_FEE_ON_OUTPUT,
  EXEC_FLAG_NATIVE_SOL_IN,
  EXEC_FLAG_REFUND_LEFTOVER,
  EXEC_FLAG_ZERO_OUTPUT,
  GROTH16_PROOF_LEN,
  MAX_ROOT_EPOCH_INTERVAL,
  MAX_VAULT_GUARD_WINDOW_SLOTS,
  MAX_TX_CU_LIMIT,
  MEMO_CT_LEN,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_NOTES_PER_PAGE,
  NF_PER_PAGE,
  NUM_ESCROW_SHARDS,
  NUM_LANES,
  OPEN_PAGE_KIND_MEMO,
  OPEN_PAGE_KIND_NULLIFIER,
  OPEN_PAGE_KIND_SUBROOT,
  OPEN_PAGE_KIND_SUBTREE,
  PAUSE_HARD_FREEZE,
  ROOT_RING_EPOCH,
  ROOT_RING_SLOT,
  SLOT_RING_LEN,
  SOUNDNESS_CANARY_DOMAIN,
  SUBROOTS_PER_PAGE,
  SUBTREE_LEAVES,
  SYSTEM_PROGRAM_ID,
  TAG_ARCHIVE_ROOT,
  TAG_DEPOSIT,
  TAG_EXEC_VIA_ESCROW,
  TAG_INIT_LANE,
  TAG_INIT_POOL,
  TAG_INIT_ROOT_HISTORY,
  TAG_OPEN_PAGE,
  TAG_SET_PAUSED,
  TAG_TRANSACT,
  TAG_TRIP_SOUNDNESS_CANARY,
  TAG_UPDATE_POOL,
  UPDATE_POOL_ACCEPT_AUTHORITY,
  UPDATE_POOL_PARAMS,
  UPDATE_POOL_PROPOSE_AUTHORITY,
  UPDATE_POOL_RENOUNCE_AUTHORITY,
  UPDATE_POOL_SET_GUARDIAN,
  UPDATE_POOL_SET_VAULT_GUARD,
  VK_ID_DEFAULT,
  WITHDRAW_FLAG_UNWRAP_WSOL,
  WSOL_MINT,
} from './constants.js';
import { MAX_LEAVES_PER_LANE } from './layout.js';
import {
  base58Encode,
  deriveAssociatedTokenAddressSync,
  deriveEscrowPdaSync,
  deriveGuardianPdaSync,
  deriveLanePdaSync,
  deriveLaneRentVaultPdaSync,
  deriveMemoPdaSync,
  deriveNfPagePdaSync,
  deriveNullifierPdaSync,
  derivePoolPdaSync,
  deriveRootCheckpointPdaSync,
  deriveRootsPdaSync,
  deriveSubrootPdaSync,
  deriveSubtreePdaSync,
  deriveUnwrapPdaSync,
  deriveVaultAuthPdaSync,
  deriveVaultGuardPdaSync,
  toPubkeyBytes,
} from './pda.js';
import { bytes32ToFrMasked, frToBeBytes, isCanonicalFr, maskToFrBe } from './poseidon.js';
import { prepareEscrowAccountsForAudren, type RouterAccountMeta } from './swap.js';

const utf8Encoder = new TextEncoder();

export interface AudrenInstruction {
  programId: string;
  accounts: RouterAccountMeta[];
  data: Uint8Array;
}

export interface EscrowTokenLeg {
  mint: string;
  vaultAta?: string;
  escrowAta?: string;
  tokenProgram?: string;
}

export type UpdatePoolAction =
  | {
      kind: 'params';
      noteRentFee: bigint;
      nfRentFee: bigint;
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
      /** 32-byte guardian pubkey (`SYSTEM_PROGRAM_ID` / all-zero disables the guardian). */
      guardian: string | Uint8Array;
    }
  | {
      kind: 'setVaultGuard';
      mint: string | Uint8Array;
      enabled: boolean;
      maxOutflow: bigint;
      windowSlots: bigint;
      maxSingleTx: bigint;
      resetUsed?: boolean;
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

function assertLaneId(n: number, label = 'laneId'): void {
  if (!Number.isInteger(n) || n < 0 || n >= NUM_LANES) {
    throw new RangeError(`${label} must be an integer in 0..${NUM_LANES - 1}, got ${n}`);
  }
}

function assertEscrowShard(n: number): void {
  if (!Number.isInteger(n) || n < 0 || n >= NUM_ESCROW_SHARDS) {
    throw new RangeError(`escrowShard must be an integer in 0..${NUM_ESCROW_SHARDS - 1}, got ${n}`);
  }
}

function assertRootRing(rootRingKind: number, rootRingIdx: number): void {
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

function assertRootEpochInterval(n: bigint): void {
  assertU64(n, 'rootEpochInterval');
  if (n < 1n || n > MAX_ROOT_EPOCH_INTERVAL) {
    throw new RangeError(
      `rootEpochInterval must be in 1..=${MAX_ROOT_EPOCH_INTERVAL}, got ${n}`,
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

function assertUint8Array(bytes: Uint8Array, label: string): void {
  if (!(bytes instanceof Uint8Array)) {
    throw new RangeError(`${label} must be a Uint8Array, got ${String(bytes)}`);
  }
}

function assertLen(bytes: Uint8Array, expected: number, label: string): void {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== expected) {
    throw new RangeError(
      `${label} must be a ${expected}-byte Uint8Array, got ${bytes instanceof Uint8Array ? bytes.byteLength : String(bytes)}`,
    );
  }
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

function assertNonNegativeSafeInt(v: number, label: string): number {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) {
    throw new RangeError(`${label} must be a non-negative safe integer, got ${String(v)}`);
  }
  return v;
}

function pubkeyToB58(pk: string | Uint8Array): string {
  return base58Encode(toPubkeyBytes(pk));
}

function bytesEqual32(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== 32 || b.byteLength !== 32) return false;
  for (let i = 0; i < 32; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function divCeil(a: bigint, b: bigint): bigint {
  return (a + b - 1n) / b;
}

/** Deterministic per-note `LaneRentVault` fee matching `deterministic_note_rent_fee` on-chain. */
export function deterministicNoteRentFee(
  poolNoteRentFeeCap: bigint,
  subRent: bigint,
  srRent: bigint,
  memoRent: bigint,
): bigint {
  assertU64(poolNoteRentFeeCap, 'poolNoteRentFeeCap');
  assertU64(subRent, 'subRent');
  assertU64(srRent, 'srRent');
  assertU64(memoRent, 'memoRent');
  const live =
    divCeil(subRent > 0n ? subRent : 1n, BigInt(SUBTREE_LEAVES)) +
    divCeil(srRent > 0n ? srRent : 1n, BigInt(SUBTREE_LEAVES * SUBROOTS_PER_PAGE)) +
    divCeil(memoRent > 0n ? memoRent : 1n, BigInt(MEMO_NOTES_PER_PAGE));
  return poolNoteRentFeeCap < live ? poolNoteRentFeeCap : live;
}

export interface PageRolloverPlan {
  outSubSeq: number;
  outRootSeq: number;
  outMemoSeq: number;
  nfPageSeq: number;
  nextSubSeq?: number;
  nextRootSeq?: number;
  nextMemoSeq?: number;
  nextNfSeq?: number;
}

/**
 * Compute primary page sequences and atomic rollover page sequences matching
 * `append_leaf_and_memo` and `append_nullifier_prefix` in `program/src/lib.rs` byte-for-byte.
 *
 * @remarks Returns `number` fields in `PageRolloverPlan` for JSON ergonomics. Wrap values with
 * `BigInt(...)` when forwarding them into instruction builders (`buildDepositInstruction`,
 * `buildTransactInstruction`, `buildExecViaEscrowInstruction`) or PDA derivations, which require `bigint`.
 */
export function computePageRollovers(params: {
  leafCount: bigint | number;
  outputCount: number;
  nfCount: bigint | number;
  spentNullifiers: number;
}): PageRolloverPlan {
  if (!params || typeof params !== 'object') {
    throw new RangeError('computePageRollovers params must be an object');
  }
  const leafCount = assertU64OrSafeInt(params.leafCount, 'leafCount');
  const nfCount = assertU64OrSafeInt(params.nfCount, 'nfCount');
  const outputCount = assertNonNegativeSafeInt(params.outputCount, 'outputCount');
  const spentNullifiers = assertNonNegativeSafeInt(params.spentNullifiers, 'spentNullifiers');

  const subSize = BigInt(SUBTREE_LEAVES);
  const srSize = BigInt(SUBROOTS_PER_PAGE);
  const memoSize = BigInt(MEMO_NOTES_PER_PAGE);
  const nfSize = BigInt(NF_PER_PAGE);

  const outSubSeqBig = leafCount / subSize;
  const outRootSeqBig = outSubSeqBig / srSize;
  const outMemoSeqBig = leafCount / memoSize;
  const nfPageSeqBig = nfCount / nfSize;

  const plan: PageRolloverPlan = {
    outSubSeq: Number(outSubSeqBig),
    outRootSeq: Number(outRootSeqBig),
    outMemoSeq: Number(outMemoSeqBig),
    nfPageSeq: Number(nfPageSeqBig),
  };

  if (outputCount > 0) {
    const lastLeaf = leafCount + BigInt(outputCount - 1);
    const lastSubSeqBig = lastLeaf / subSize;
    const lastRootSeqBig = lastSubSeqBig / srSize;
    const lastMemoSeqBig = lastLeaf / memoSize;
    if (lastSubSeqBig > outSubSeqBig) plan.nextSubSeq = Number(lastSubSeqBig);
    if (lastRootSeqBig > outRootSeqBig) plan.nextRootSeq = Number(lastRootSeqBig);
    if (lastMemoSeqBig > outMemoSeqBig) plan.nextMemoSeq = Number(lastMemoSeqBig);
  }

  if (spentNullifiers > 0) {
    const lastNf = nfCount + BigInt(spentNullifiers - 1);
    const lastNfSeqBig = lastNf / nfSize;
    if (lastNfSeqBig > nfPageSeqBig) plan.nextNfSeq = Number(lastNfSeqBig);
  }

  return plan;
}

/** Auto-`OpenPage` proactive pre-open thresholds (`>= 90%` full, matching on-chain `OpenPage` bounds). */
export const AUTO_OPEN_SUBTREE_REM_THRESHOLD = 26;
export const AUTO_OPEN_MEMO_REM_THRESHOLD = 10;
export const AUTO_OPEN_NF_REM_THRESHOLD = 60;
export const AUTO_OPEN_SUBROOT_SLOT_THRESHOLD = 280;

export interface AutoOpenPageTarget {
  pageKind: number;
  pageSeq: bigint;
  pda: string;
  /** `true` for mandatory rollover pages required by the tx; `false` for proactive `>= 90%` lookaheads (pass `maxPayerDeficit: 0n`). */
  mandatory: boolean;
}

/**
 * Zero-crank Auto-`OpenPage` planner: returns every idempotent `OpenPage` (`Tag 2`) target
 * required for a lane when it is at an exact rollover boundary (`mandatory: true`) OR `>= 90%` full
 * (`mandatory: false`: `subRem <= 26`, `memoRem <= 10`, `nfRem <= 60`, `subrootSlot >= 280`) and
 * the target page PDA is not present in `existingPages`.
 */
export function planAutoOpenPages(params: {
  programId?: string;
  poolId?: number;
  laneId: number;
  nextLeaf: bigint | number;
  nfCount: bigint | number;
  numOutputs: number;
  numNfs: number;
  existingPages?: ReadonlySet<string> | ReadonlyArray<string>;
}): AutoOpenPageTarget[] {
  if (!params || typeof params !== 'object') {
    throw new RangeError('planAutoOpenPages params must be an object');
  }
  const poolId = params.poolId ?? 0;
  assertU32(poolId, 'poolId');
  assertLaneId(params.laneId, 'laneId');
  const nextLeaf = assertU64OrSafeInt(params.nextLeaf, 'nextLeaf');
  const nfCount = assertU64OrSafeInt(params.nfCount, 'nfCount');
  const numOutputs = assertNonNegativeSafeInt(params.numOutputs, 'numOutputs');
  const numNfs = assertNonNegativeSafeInt(params.numNfs, 'numNfs');
  const programId = params.programId ?? AUDREN_PROGRAM_ID;

  const existing: ReadonlySet<string> | null =
    params.existingPages === undefined
      ? null
      : params.existingPages instanceof Set
        ? params.existingPages
        : new Set(params.existingPages);

  const targets: AutoOpenPageTarget[] = [];
  const seenIdx = new Map<string, number>();
  const addCandidate = (pageKind: number, pageSeq: bigint, pda: string, mandatory: boolean) => {
    if (existing?.has(pda)) return;
    const prevIdx = seenIdx.get(pda);
    if (prevIdx !== undefined) {
      if (mandatory) targets[prevIdx]!.mandatory = true;
      return;
    }
    seenIdx.set(pda, targets.length);
    targets.push({ pageKind, pageSeq, pda, mandatory });
  };

  if (numOutputs > 0 && nextLeaf < MAX_LEAVES_PER_LANE) {
    const subSize = BigInt(SUBTREE_LEAVES);
    const srSize = BigInt(SUBROOTS_PER_PAGE);
    const memoSize = BigInt(MEMO_NOTES_PER_PAGE);
    const maxSubPages = MAX_LEAVES_PER_LANE / subSize;
    const maxSrPages = divCeil(maxSubPages, srSize);
    const maxMemoPages = divCeil(MAX_LEAVES_PER_LANE, memoSize);

    const curSubSeq = nextLeaf / subSize;
    const subUsed = Number(nextLeaf % subSize);
    const subRem = SUBTREE_LEAVES - subUsed;
    if (curSubSeq > 0n && subUsed === 0) {
      addCandidate(
        OPEN_PAGE_KIND_SUBTREE,
        curSubSeq,
        deriveSubtreePdaSync(poolId, params.laneId, curSubSeq, programId).address,
        true,
      );
    }
    const subMandatoryNext = subRem < numOutputs;
    if (subMandatoryNext || subRem <= AUTO_OPEN_SUBTREE_REM_THRESHOLD) {
      const nextSubSeq = curSubSeq + 1n;
      if (nextSubSeq < maxSubPages) {
        addCandidate(
          OPEN_PAGE_KIND_SUBTREE,
          nextSubSeq,
          deriveSubtreePdaSync(poolId, params.laneId, nextSubSeq, programId).address,
          subMandatoryNext,
        );
      }
    }

    const curRootSeq = curSubSeq / srSize;
    const subrootSlot = Number(curSubSeq % srSize);
    if (curRootSeq > 0n && subrootSlot === 0) {
      addCandidate(
        OPEN_PAGE_KIND_SUBROOT,
        curRootSeq,
        deriveSubrootPdaSync(poolId, params.laneId, curRootSeq, programId).address,
        true,
      );
    }
    // A single transaction appends at most 3 outputs (<< 256), so crossing from SubtreePage #299
    // into #300 seals #299 into `curRootSeq` and writes leaf 0 of #300 without touching `curRootSeq + 1`.
    // `curRootSeq + 1` is therefore proactive at `subrootSlot >= 280` (and becomes mandatory at `subrootSlot === 0`).
    if (subrootSlot >= AUTO_OPEN_SUBROOT_SLOT_THRESHOLD) {
      const nextRootSeq = curRootSeq + 1n;
      if (nextRootSeq < maxSrPages) {
        addCandidate(
          OPEN_PAGE_KIND_SUBROOT,
          nextRootSeq,
          deriveSubrootPdaSync(poolId, params.laneId, nextRootSeq, programId).address,
          false,
        );
      }
    }

    const curMemoSeq = nextLeaf / memoSize;
    const memoUsed = Number(nextLeaf % memoSize);
    const memoRem = MEMO_NOTES_PER_PAGE - memoUsed;
    if (curMemoSeq > 0n && memoUsed === 0) {
      addCandidate(
        OPEN_PAGE_KIND_MEMO,
        curMemoSeq,
        deriveMemoPdaSync(poolId, params.laneId, curMemoSeq, programId).address,
        true,
      );
    }
    const memoMandatoryNext = memoRem < numOutputs;
    if (memoMandatoryNext || memoRem <= AUTO_OPEN_MEMO_REM_THRESHOLD) {
      const nextMemoSeq = curMemoSeq + 1n;
      if (nextMemoSeq < maxMemoPages) {
        addCandidate(
          OPEN_PAGE_KIND_MEMO,
          nextMemoSeq,
          deriveMemoPdaSync(poolId, params.laneId, nextMemoSeq, programId).address,
          memoMandatoryNext,
        );
      }
    }
  }

  if (numNfs > 0) {
    const nfSize = BigInt(NF_PER_PAGE);
    const curNfSeq = nfCount / nfSize;
    const nfUsed = Number(nfCount % nfSize);
    const nfRem = NF_PER_PAGE - nfUsed;
    if (curNfSeq > 0n && nfUsed === 0) {
      addCandidate(
        OPEN_PAGE_KIND_NULLIFIER,
        curNfSeq,
        deriveNfPagePdaSync(poolId, params.laneId, curNfSeq, programId).address,
        true,
      );
    }
    const nfMandatoryNext = nfRem < numNfs;
    if (nfMandatoryNext || nfRem <= AUTO_OPEN_NF_REM_THRESHOLD) {
      const nextNfSeq = curNfSeq + 1n;
      addCandidate(
        OPEN_PAGE_KIND_NULLIFIER,
        nextNfSeq,
        deriveNfPagePdaSync(poolId, params.laneId, nextNfSeq, programId).address,
        nfMandatoryNext,
      );
    }
  }

  return targets;
}

/**
 * Build idempotent `OpenPage` (`Tag 2`) pre-instructions returned by `planAutoOpenPages` so
 * wallets and relayers keep lanes provisioned with zero external cranking.
 *
 * Proactive (`!mandatory`) lookahead instructions ALWAYS set `maxPayerDeficit = 0n` so
 * `LaneRentVault` bears 100% of rent and TOCTOU drains revert cleanly instead of debiting `payer`.
 * Pass `includeProactive: false` when `LaneRentVault` is known to be underfunded.
 */
export function buildAutoOpenPageInstructions(params: {
  programId?: string;
  payer: string;
  poolId: number;
  laneId: number;
  nextLeaf: bigint | number;
  nfCount: bigint | number;
  numOutputs: number;
  numNfs: number;
  existingPages?: ReadonlySet<string> | ReadonlyArray<string>;
  includeProactive?: boolean;
  mandatoryMaxPayerDeficit?: bigint;
}): AudrenInstruction[] {
  const includeProactive = params.includeProactive ?? true;
  const mandatoryMaxPayerDeficit = params.mandatoryMaxPayerDeficit ?? U64_MAX;
  const targets = planAutoOpenPages({
    programId: params.programId,
    poolId: params.poolId,
    laneId: params.laneId,
    nextLeaf: params.nextLeaf,
    nfCount: params.nfCount,
    numOutputs: params.numOutputs,
    numNfs: params.numNfs,
    existingPages: params.existingPages,
  });
  return targets
    .filter((t) => t.mandatory || includeProactive)
    .map((t) =>
      buildOpenPageInstruction({
        programId: params.programId,
        payer: params.payer,
        pageKind: t.pageKind,
        poolId: params.poolId,
        laneId: params.laneId,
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

const CU_LIMIT_CREATE_ATA_CLASSIC = 30_000;
const CU_LIMIT_CREATE_ATA_TOKEN_2022 = 45_000;
const CU_LIMIT_EXEC_VIA_ESCROW_T22_LEG = 25_000;
/** Compute Unit cost per failed `find_program_address` bump iteration on Solana (`1,500` CU). */
export const CU_PER_PDA_BUMP_ITERATION = 1_500;

function nonNegativeInt(n: number | undefined, label = 'count'): number {
  if (n === undefined) return 0;
  if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) {
    throw new RangeError(`${label} must be a non-negative finite number, got ${String(n)}`);
  }
  return Math.trunc(n);
}

/**
 * Compute extra Compute Unit headroom for non-255 PDA bumps (`sum((255 - bump) * 1_500)`),
 * validating every bump is a `u8` integer in `0..=255` and capping safely at `1,400,000` CU.
 */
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

/** Recommended tight Compute Unit limit for standalone or batched `OpenPage` (`Tag 2`) instructions. */
export function recommendedOpenPageCuLimit(params?: {
  openPageCount?: number;
  bumps?: readonly number[];
}): number {
  const openPages =
    params?.openPageCount === undefined ? 1 : nonNegativeInt(params.openPageCount);
  const bumpMargin = params?.bumps !== undefined ? computeBumpCuMargin(params.bumps) : 0;
  return Math.min(MAX_TX_CU_LIMIT, openPages * CU_LIMIT_OPEN_PAGE + bumpMargin);
}

/** Recommended tight Compute Unit limit for `Deposit` (`Tag 3`) plus any prepended `OpenPage` / ATA setup instructions. */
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

/** Recommended tight Compute Unit limit for `Transact` (`Tag 5`) plus any prepended `OpenPage` / ATA setup instructions. */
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

/** Recommended tight Compute Unit limit for `ExecViaEscrow` (`Tag 6`) plus router CU, optional Token-2022 leg headroom, and any prepended `OpenPage` / ATA setup instructions. */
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

/**
 * Build a canonical SPL Associated Token Account `CreateIdempotent` (`data = [1]`) instruction
 * supporting both Classic SPL Token and SPL Token-2022 mints.
 */
export function buildCreateAtaIdempotentInstruction(params: {
  payer: string;
  ata: string;
  owner: string;
  mint: string;
  tokenProgram?: string;
}): AudrenInstruction {
  return {
    programId: ASSOCIATED_TOKEN_PROGRAM_ID,
    accounts: [
      { pubkey: params.payer, isSigner: true, isWritable: true },
      { pubkey: params.ata, isSigner: false, isWritable: true },
      { pubkey: params.owner, isSigner: false, isWritable: false },
      { pubkey: params.mint, isSigner: false, isWritable: false },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
      {
        pubkey: params.tokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID,
        isSigner: false,
        isWritable: false,
      },
    ],
    data: new Uint8Array([1]),
  };
}

/** Exact `Transact` (`Tag 5`) `ctx_hash` matching `program/src/lib.rs` bit-for-bit (binds `vkId`). */
export function computeTransactCtxHash(params: {
  programId?: string;
  poolId: number;
  vkId?: number;
  outLaneId: number;
  outputMask: number;
  assetMode: number;
  unwrapWsol: boolean;
  recipient?: string | Uint8Array | null;
  relayerFeeRecipient?: string | Uint8Array | null;
  publicAssetId: Uint8Array;
  publicAmountOut: bigint;
  relayerFeeAmount: bigint;
  memosBytes: Uint8Array;
}): bigint {
  assertLen(params.publicAssetId, 32, 'publicAssetId');
  assertUint8Array(params.memosBytes, 'memosBytes');
  assertU32(params.poolId, 'poolId');
  const vkId = params.vkId ?? VK_ID_DEFAULT;
  assertU8(vkId, 'vkId');
  assertLaneId(params.outLaneId, 'outLaneId');
  if (!Number.isInteger(params.outputMask) || params.outputMask < 0 || params.outputMask > 0b111) {
    throw new RangeError(`outputMask must be an integer in 0..=7, got ${params.outputMask}`);
  }
  if (params.assetMode !== ASSET_MODE_PRIVATE && params.assetMode !== ASSET_MODE_PUBLIC) {
    throw new RangeError(`Invalid assetMode ${params.assetMode} (expected 0=PRIVATE or 1=PUBLIC)`);
  }
  if (params.unwrapWsol && params.assetMode !== ASSET_MODE_PUBLIC) {
    throw new Error('unwrapWsol requires ASSET_MODE_PUBLIC');
  }
  assertU64(params.publicAmountOut, 'publicAmountOut');
  assertU64(params.relayerFeeAmount, 'relayerFeeAmount');
  if (params.assetMode === ASSET_MODE_PUBLIC && params.publicAmountOut === 0n) {
    throw new RangeError('ASSET_MODE_PUBLIC requires publicAmountOut > 0');
  }
  if (
    params.assetMode === ASSET_MODE_PRIVATE &&
    (params.publicAmountOut > 0n || params.relayerFeeAmount > 0n)
  ) {
    throw new RangeError('ASSET_MODE_PRIVATE requires publicAmountOut === 0n and relayerFeeAmount === 0n');
  }
  const expectedMemosLen =
    ((params.outputMask & 1) + ((params.outputMask >> 1) & 1) + ((params.outputMask >> 2) & 1)) *
    MEMO_ENTRY_WIRE_LEN;
  // Exact equality is enforced in `buildTransactInstruction`; here we require whole 106-byte memo
  // entries bounded by `popcount(outputMask) * 106` (preserving compatibility with frozen
  // `spec/test-vectors.json` `transact_private_ctx_hash_hex` & `groth16.proof_192_hex`).
  if (
    params.memosBytes.byteLength % MEMO_ENTRY_WIRE_LEN !== 0 ||
    params.memosBytes.byteLength > expectedMemosLen
  ) {
    throw new RangeError(
      `memosBytes length must be a multiple of ${MEMO_ENTRY_WIRE_LEN} and <= popcount(outputMask) * ${MEMO_ENTRY_WIRE_LEN} (${expectedMemosLen}), got ${params.memosBytes.byteLength}`,
    );
  }
  const programBytes = toPubkeyBytes(params.programId ?? AUDREN_PROGRAM_ID);
  if (params.publicAmountOut > 0n && !params.recipient) {
    throw new Error('recipient is required when publicAmountOut > 0');
  }
  if (params.relayerFeeAmount > 0n && !params.relayerFeeRecipient) {
    throw new Error('relayerFeeRecipient is required when relayerFeeAmount > 0');
  }
  const recBytes =
    params.publicAmountOut > 0n ? toPubkeyBytes(params.recipient!) : new Uint8Array(32);
  const feeRecBytes =
    params.relayerFeeAmount > 0n ? toPubkeyBytes(params.relayerFeeRecipient!) : new Uint8Array(32);
  const preimage = concat(
    utf8Encoder.encode(CTX_DOMAIN_TRANSACT),
    programBytes,
    u32le(params.poolId, 'poolId'),
    new Uint8Array([
      vkId,
      params.outLaneId,
      params.outputMask,
      params.assetMode,
      params.unwrapWsol ? 1 : 0,
    ]),
    recBytes,
    feeRecBytes,
    params.publicAssetId,
    u64le(params.publicAmountOut, 'publicAmountOut'),
    u64le(params.relayerFeeAmount, 'relayerFeeAmount'),
    params.memosBytes,
  );
  return bytes32ToFrMasked(sha256(preimage));
}

/** Exact `router_accounts` hash matching `hash_router_accounts_arena` in `program/src/lib.rs`. */
export function computeRouterAccountsHash(routerAccounts: readonly RouterAccountMeta[]): Uint8Array {
  if (!Array.isArray(routerAccounts)) {
    throw new RangeError('routerAccounts must be an array');
  }
  assertU16(routerAccounts.length, 'routerAccounts.length');
  const parts: Uint8Array[] = [
    utf8Encoder.encode(CTX_DOMAIN_ROUTER_ACCOUNTS),
    u16le(routerAccounts.length, 'routerAccounts.length'),
  ];
  for (const acc of routerAccounts) {
    if (!acc || typeof acc !== 'object') {
      throw new RangeError('Each routerAccounts entry must be an object');
    }
    parts.push(toPubkeyBytes(acc.pubkey));
    parts.push(new Uint8Array([acc.isWritable ? 1 : 0]));
  }
  return sha256(concat(...parts));
}

/**
 * Exact `ExecViaEscrow` (`Tag 6`) `ctx_hash` matching `program/src/lib.rs` bit-for-bit
 * (binds `vkId`, protocol-neutral Native SOL / SPL / Token-2022 execution flags, `72 B` `dynMemoMask`).
 *
 * Applies Solana's transaction-wide writability promotion across `escrowPda`,
 * `relayerFeeRecipient`, `extraWritablePubkeys`, and duplicate writable `routerAccounts`
 * before hashing `router_accounts` so PDA/duplicate accounts match on-chain `AccountView::is_writable()`.
 */
export function computeExecCtxHash(params: {
  programId?: string;
  poolId: number;
  vkId?: number;
  outLaneId: number;
  escrowShard: number;
  changeMask: number;
  feeOnOutput: boolean;
  /** Mint a lossless `AUD1RFD1` shielded refund note for any unconsumed input leftover. */
  refundLeftover?: boolean;
  /** Pure-outflow action (`actual_out == 0`, e.g. loan repayment, margin top-up, burn). */
  zeroOutput?: boolean;
  /** Unwrap WSOL via 1-shot `audren_unwrap` PDA so external CPI spends Native SOL from `escrow`. */
  nativeSolIn?: boolean;
  /** External CPI delivers Native SOL to `escrow`, wrapped atomically via `SyncNative` into `vault_wsol_ata`. */
  nativeSolOut?: boolean;
  /** Separate Token-2022 `TransferHook` accounts from `routerAccounts`. */
  separateHookAccounts?: boolean;
  /** Optional `TransferHook` accounts (writable entries promoted onto `routerAccounts` matching Solana tx writability union). */
  hookAccounts?: readonly RouterAccountMeta[];
  assetIn: Uint8Array;
  amountIn: bigint;
  relayerFeeAmount: bigint;
  relayerFeeRecipient?: string | Uint8Array | null;
  assetOut: Uint8Array;
  minAmountOut: bigint;
  routerProg: string | Uint8Array;
  routerAccounts: readonly RouterAccountMeta[];
  /** Optional writable instruction accounts promoted onto `routerAccounts` matching `buildExecViaEscrowInstruction` & Solana runtime writability merge. */
  payer?: string | Uint8Array | null;
  escrowInAta?: string | Uint8Array | null;
  escrowOutAta?: string | Uint8Array | null;
  vaultInAta?: string | Uint8Array | null;
  vaultOutAta?: string | Uint8Array | null;
  extraWritablePubkeys?: readonly (string | Uint8Array)[];
  outStealthOwner: Uint8Array;
  outBlinding: Uint8Array;
  dynMemoHead: Uint8Array;
  dynMemoMask: Uint8Array;
  routerIxData: Uint8Array;
  changeMemos: Uint8Array;
}): bigint {
  assertLen(params.assetIn, 32, 'assetIn');
  assertLen(params.assetOut, 32, 'assetOut');
  assertLen(params.outStealthOwner, 32, 'outStealthOwner');
  assertLen(params.outBlinding, 32, 'outBlinding');
  if (!isCanonicalFr(params.outStealthOwner)) {
    throw new RangeError('outStealthOwner must be a canonical BN254 Fr scalar (< modulus)');
  }
  if (!isCanonicalFr(params.outBlinding)) {
    throw new RangeError('outBlinding must be a canonical BN254 Fr scalar (< modulus)');
  }
  assertLen(params.dynMemoHead, DYN_MEMO_HEAD_LEN, 'dynMemoHead');
  assertLen(params.dynMemoMask, MEMO_CT_LEN, 'dynMemoMask');
  assertUint8Array(params.routerIxData, 'routerIxData');
  assertUint8Array(params.changeMemos, 'changeMemos');
  if (!Array.isArray(params.routerAccounts)) {
    throw new RangeError('routerAccounts must be an array');
  }
  assertU32(params.poolId, 'poolId');
  const vkId = params.vkId ?? VK_ID_DEFAULT;
  assertU8(vkId, 'vkId');
  assertLaneId(params.outLaneId, 'outLaneId');
  assertEscrowShard(params.escrowShard);
  if (!Number.isInteger(params.changeMask) || params.changeMask < 0 || params.changeMask > 0b11) {
    throw new RangeError(`changeMask must be an integer in 0..=3, got ${params.changeMask}`);
  }
  const refundLeftover = Boolean(params.refundLeftover);
  const zeroOutput = Boolean(params.zeroOutput);
  const nativeSolIn = Boolean(params.nativeSolIn);
  const nativeSolOut = Boolean(params.nativeSolOut);
  const separateHookAccounts = Boolean(params.separateHookAccounts);
  assertU64(params.amountIn, 'amountIn');
  assertU64(params.relayerFeeAmount, 'relayerFeeAmount');
  assertU64(params.minAmountOut, 'minAmountOut');
  if (params.routerAccounts.length === 0 || params.routerAccounts.length > 64) {
    throw new RangeError(
      `routerAccounts.length must be in 1..=64, got ${params.routerAccounts.length}`,
    );
  }
  const hookAccounts = params.hookAccounts ?? [];
  if (!separateHookAccounts && hookAccounts.length > 0) {
    throw new Error('hookAccounts requires separateHookAccounts: true');
  }
  if (hookAccounts.length > 64) {
    throw new RangeError(`hookAccounts.length must be <= 64, got ${hookAccounts.length}`);
  }
  assertU16(params.routerIxData.byteLength, 'routerIxData.byteLength');
  const numChanges = (params.changeMask & 1) + ((params.changeMask >> 1) & 1);
  if (params.changeMemos.byteLength !== numChanges * MEMO_ENTRY_WIRE_LEN) {
    throw new RangeError(
      `changeMemos length must equal popcount(changeMask) * ${MEMO_ENTRY_WIRE_LEN} (${numChanges * MEMO_ENTRY_WIRE_LEN}), got ${params.changeMemos.byteLength}`,
    );
  }
  if (params.relayerFeeAmount > 0n && !params.relayerFeeRecipient) {
    throw new Error('relayerFeeRecipient is required when relayerFeeAmount > 0');
  }
  if (params.feeOnOutput && (params.relayerFeeAmount === 0n || zeroOutput)) {
    throw new Error('feeOnOutput requires relayerFeeAmount > 0 and !zeroOutput');
  }
  if (zeroOutput && (params.minAmountOut !== 0n || nativeSolOut)) {
    throw new Error('zeroOutput requires minAmountOut === 0n and !nativeSolOut');
  }
  const sameMint = bytesEqual32(params.assetIn, params.assetOut);
  const escrowAliases = sameMint && nativeSolIn === nativeSolOut;
  if (escrowAliases && !zeroOutput && refundLeftover) {
    throw new Error(
      'refundLeftover cannot be combined with same-mint non-zero-output ExecViaEscrow',
    );
  }
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const programBytes = toPubkeyBytes(programId);
  const escrowPda = deriveEscrowPdaSync(params.poolId, params.escrowShard, programId).address;
  const extraWritable: string[] = [];
  if (params.payer) extraWritable.push(pubkeyToB58(params.payer));
  if (params.escrowInAta) extraWritable.push(pubkeyToB58(params.escrowInAta));
  if (params.escrowOutAta) extraWritable.push(pubkeyToB58(params.escrowOutAta));
  if (params.vaultInAta) extraWritable.push(pubkeyToB58(params.vaultInAta));
  if (params.vaultOutAta) extraWritable.push(pubkeyToB58(params.vaultOutAta));
  if (params.relayerFeeAmount > 0n && params.relayerFeeRecipient) {
    extraWritable.push(pubkeyToB58(params.relayerFeeRecipient));
  }
  if (params.hookAccounts) {
    for (const ha of params.hookAccounts) {
      if (ha.isWritable) extraWritable.push(pubkeyToB58(ha.pubkey));
    }
  }
  if (params.extraWritablePubkeys) {
    for (const pk of params.extraWritablePubkeys) {
      extraWritable.push(pubkeyToB58(pk));
    }
  }
  const normalizedRouterAccounts = prepareEscrowAccountsForAudren(
    params.routerAccounts,
    escrowPda,
    extraWritable,
  );
  const routerAccsHash = computeRouterAccountsHash(normalizedRouterAccounts);
  const feeRecBytes =
    params.relayerFeeAmount > 0n ? toPubkeyBytes(params.relayerFeeRecipient!) : new Uint8Array(32);

  const extFlags =
    (nativeSolOut ? EXEC_EXT_FLAG_NATIVE_SOL_OUT : 0) |
    (separateHookAccounts ? EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS : 0);
  const execFlags =
    (params.feeOnOutput ? EXEC_FLAG_FEE_ON_OUTPUT : 0) |
    (refundLeftover ? EXEC_FLAG_REFUND_LEFTOVER : 0) |
    (zeroOutput ? EXEC_FLAG_ZERO_OUTPUT : 0) |
    (nativeSolIn ? EXEC_FLAG_NATIVE_SOL_IN : 0) |
    (extFlags !== 0 ? EXEC_FLAG_EXTENDED : 0);
  const execFlagsHi = execFlags >> 3;
  const flagsSlice =
    extFlags !== 0
      ? new Uint8Array([vkId, params.outLaneId, params.escrowShard, params.changeMask, execFlagsHi, extFlags])
      : new Uint8Array([vkId, params.outLaneId, params.escrowShard, params.changeMask, execFlagsHi]);

  const preimage = concat(
    utf8Encoder.encode(CTX_DOMAIN_EXEC_VIA_ESCROW),
    programBytes,
    u32le(params.poolId, 'poolId'),
    flagsSlice,
    params.assetIn,
    u64le(params.amountIn, 'amountIn'),
    u64le(params.relayerFeeAmount, 'relayerFeeAmount'),
    feeRecBytes,
    params.assetOut,
    u64le(params.minAmountOut, 'minAmountOut'),
    toPubkeyBytes(params.routerProg),
    routerAccsHash,
    params.outStealthOwner,
    params.outBlinding,
    params.dynMemoHead,
    params.dynMemoMask,
    u16le(params.routerIxData.byteLength, 'routerIxData.byteLength'),
    params.routerIxData,
    params.changeMemos,
  );
  return bytes32ToFrMasked(sha256(preimage));
}

// =============================================================================
// 10 Canonical Audren v1 Instruction Builders (0x00..=0x09)
// =============================================================================

/** Tag 0: `InitPool` (4 accounts including `GlobalRootHistory`, 29 B). */
export function buildInitPoolInstruction(params: {
  programId?: string;
  payer: string;
  poolId: number;
  rootEpochInterval?: bigint;
  noteRentFee: bigint;
  nfRentFee: bigint;
}): AudrenInstruction {
  const rootEpochInterval = params.rootEpochInterval ?? DEFAULT_ROOT_EPOCH_INTERVAL;
  assertU32(params.poolId, 'poolId');
  assertRootEpochInterval(rootEpochInterval);
  assertU64(params.noteRentFee, 'noteRentFee');
  assertU64(params.nfRentFee, 'nfRentFee');
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const data = concat(
    new Uint8Array([TAG_INIT_POOL]),
    u32le(params.poolId, 'poolId'),
    u64le(rootEpochInterval, 'rootEpochInterval'),
    u64le(params.noteRentFee, 'noteRentFee'),
    u64le(params.nfRentFee, 'nfRentFee'),
  );
  return {
    programId,
    accounts: [
      { pubkey: params.payer, isSigner: true, isWritable: true },
      { pubkey: derivePoolPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
      { pubkey: deriveRootsPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data,
  };
}

/** Tag 1: `InitLane` (9 accounts, 6 B). */
export function buildInitLaneInstruction(params: {
  programId?: string;
  authority: string;
  poolId: number;
  laneId: number;
}): AudrenInstruction {
  assertU32(params.poolId, 'poolId');
  assertLaneId(params.laneId, 'laneId');
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const data = concat(
    new Uint8Array([TAG_INIT_LANE]),
    u32le(params.poolId, 'poolId'),
    new Uint8Array([params.laneId]),
  );
  return {
    programId,
    accounts: [
      { pubkey: params.authority, isSigner: true, isWritable: true },
      { pubkey: derivePoolPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
      { pubkey: deriveLanePdaSync(params.poolId, params.laneId, programId).address, isSigner: false, isWritable: true },
      { pubkey: deriveLaneRentVaultPdaSync(params.poolId, params.laneId, programId).address, isSigner: false, isWritable: true },
      { pubkey: deriveSubtreePdaSync(params.poolId, params.laneId, 0n, programId).address, isSigner: false, isWritable: true },
      { pubkey: deriveSubrootPdaSync(params.poolId, params.laneId, 0n, programId).address, isSigner: false, isWritable: true },
      { pubkey: deriveMemoPdaSync(params.poolId, params.laneId, 0n, programId).address, isSigner: false, isWritable: true },
      { pubkey: deriveNfPagePdaSync(params.poolId, params.laneId, 0n, programId).address, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data,
  };
}

/** Tag 2: `OpenPage` (6 accounts, 23 B). */
export function buildOpenPageInstruction(params: {
  programId?: string;
  payer: string;
  pageKind: number;
  poolId: number;
  laneId: number;
  pageSeq: bigint;
  /** Maximum lamports `payer` consents to cover if `LaneRentVault` cannot cover full page rent (default `0n` fail-closed, matching UniFFI Swift/Kotlin; pass an explicit budget or `U64_MAX` for mandatory rollovers). */
  maxPayerDeficit?: bigint;
}): AudrenInstruction {
  assertU32(params.poolId, 'poolId');
  assertLaneId(params.laneId, 'laneId');
  assertU64(params.pageSeq, 'pageSeq');
  const maxPayerDeficit = params.maxPayerDeficit ?? 0n;
  assertU64(maxPayerDeficit, 'maxPayerDeficit');
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  let pagePda: string;
  if (params.pageKind === OPEN_PAGE_KIND_SUBTREE) {
    pagePda = deriveSubtreePdaSync(params.poolId, params.laneId, params.pageSeq, programId).address;
  } else if (params.pageKind === OPEN_PAGE_KIND_SUBROOT) {
    pagePda = deriveSubrootPdaSync(params.poolId, params.laneId, params.pageSeq, programId).address;
  } else if (params.pageKind === OPEN_PAGE_KIND_MEMO) {
    pagePda = deriveMemoPdaSync(params.poolId, params.laneId, params.pageSeq, programId).address;
  } else if (params.pageKind === OPEN_PAGE_KIND_NULLIFIER) {
    pagePda = deriveNfPagePdaSync(params.poolId, params.laneId, params.pageSeq, programId).address;
  } else {
    throw new RangeError(`Invalid pageKind ${params.pageKind}`);
  }
  const data = concat(
    new Uint8Array([TAG_OPEN_PAGE, params.pageKind]),
    u32le(params.poolId, 'poolId'),
    new Uint8Array([params.laneId]),
    u64le(params.pageSeq, 'pageSeq'),
    u64le(maxPayerDeficit, 'maxPayerDeficit'),
  );
  return {
    programId,
    accounts: [
      { pubkey: params.payer, isSigner: true, isWritable: true },
      { pubkey: derivePoolPdaSync(params.poolId, programId).address, isSigner: false, isWritable: false },
      { pubkey: deriveLanePdaSync(params.poolId, params.laneId, programId).address, isSigner: false, isWritable: false },
      { pubkey: deriveLaneRentVaultPdaSync(params.poolId, params.laneId, programId).address, isSigner: false, isWritable: true },
      { pubkey: pagePda, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data,
  };
}

/**
 * Tag 3: Unified `Deposit` (14 fixed accounts with writable `GlobalRootHistory` at `[2]` +
 * optional rollover + optional hook accounts, 185 B).
 *
 * - Set `nativeSol: true` to deposit Native SOL atomically via `SyncNative` into the pool's
 *   canonical WSOL `vault_auth` ATA (`mint` defaults to `WSOL_MINT`, `sourceAccount` defaults to
 *   `depositor`, `tokenProgram` defaults to `CLASSIC_TOKEN_PROGRAM_ID`, `feeFromAmount` optional).
 * - Omit `nativeSol` (or `false`) for Classic SPL / Token-2022 deposits (`mint` and `sourceAccount`
 *   required; `vaultAta` auto-derives the canonical `vault_auth` ATA when omitted).
 */
export function buildDepositInstruction(params: {
  programId?: string;
  depositor: string;
  poolId: number;
  laneId: number;
  subPageSeq: bigint;
  rootPageSeq: bigint;
  memoPageSeq: bigint;
  nativeSol?: boolean;
  feeFromAmount?: boolean;
  mint?: string;
  sourceAccount?: string;
  vaultAta?: string;
  tokenProgram?: string;
  rollover?: { nextSubSeq?: bigint | null; nextMemoSeq?: bigint | null };
  amount: bigint;
  stealthOwner: bigint | Uint8Array;
  blinding: bigint | Uint8Array;
  memo: Uint8Array;
  /** Optional separate lane-rent payer (`DEPOSIT_FLAG_SEPARATE_RENT_PAYER = 0x10`). When set with `!nativeSol`, `depositor` is marked read-only signer (enabling 0-lamport PDA CPI deposits). */
  rentPayer?: string;
  /** When `true`, sets `DEPOSIT_FLAG_DYNAMIC_MEMO = 0x20` (`memo` must be `dynHead34 || dynMask72` with non-zero `epk` and `dynMask72`). */
  dynamicMemo?: boolean;
  hookAccounts?: readonly RouterAccountMeta[];
}): AudrenInstruction {
  assertLen(params.memo, MEMO_ENTRY_WIRE_LEN, 'memo');
  assertU32(params.poolId, 'poolId');
  assertLaneId(params.laneId, 'laneId');
  assertU64(params.subPageSeq, 'subPageSeq');
  assertU64(params.rootPageSeq, 'rootPageSeq');
  assertU64(params.memoPageSeq, 'memoPageSeq');
  assertU64(params.amount, 'amount');
  if (params.amount === 0n) {
    throw new RangeError('amount must be > 0');
  }
  toPubkeyBytes(params.depositor);
  const nativeSol = Boolean(params.nativeSol);
  const feeFromAmount = Boolean(params.feeFromAmount);
  const separateRentPayer = params.rentPayer !== undefined;
  const dynamicMemo = Boolean(params.dynamicMemo);
  if (feeFromAmount && !nativeSol) {
    throw new Error('feeFromAmount is only valid when nativeSol is true');
  }
  if (feeFromAmount && separateRentPayer) {
    throw new Error('feeFromAmount cannot be combined with separate rentPayer');
  }
  if (params.rentPayer !== undefined) {
    toPubkeyBytes(params.rentPayer);
  }
  if (dynamicMemo) {
    let epkNonZero = false;
    for (let i = 2; i < DYN_MEMO_HEAD_LEN; i++) {
      if (params.memo[i] !== 0) {
        epkNonZero = true;
        break;
      }
    }
    if (!epkNonZero) {
      throw new Error('dynamicMemo requires non-zero ephemeral pubkey');
    }
    let maskNonZero = false;
    for (let i = DYN_MEMO_HEAD_LEN; i < MEMO_ENTRY_WIRE_LEN; i++) {
      if (params.memo[i] !== 0) {
        maskNonZero = true;
        break;
      }
    }
    if (!maskNonZero) {
      throw new Error('dynamicMemo requires non-zero 72-byte XOR mask');
    }
  }

  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  toPubkeyBytes(programId);
  const vaultAuth = deriveVaultAuthPdaSync(params.poolId, programId).address;

  let mint: string;
  let sourceAccount: string;
  let tokenProgram: string;
  if (nativeSol) {
    mint = params.mint ?? WSOL_MINT;
    if (mint !== WSOL_MINT) {
      throw new Error(`nativeSol deposit requires WSOL_MINT (${WSOL_MINT})`);
    }
    tokenProgram = params.tokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID;
    if (tokenProgram !== CLASSIC_TOKEN_PROGRAM_ID) {
      throw new Error('nativeSol deposit requires CLASSIC_TOKEN_PROGRAM_ID');
    }
    sourceAccount = params.sourceAccount ?? params.depositor;
    if (sourceAccount !== params.depositor) {
      throw new Error('nativeSol deposit requires sourceAccount === depositor');
    }
  } else {
    if (!params.mint) throw new Error('mint is required for SPL / Token-2022 deposit');
    if (!params.sourceAccount) {
      throw new Error('sourceAccount (depositor token account) is required for SPL / Token-2022 deposit');
    }
    mint = params.mint;
    sourceAccount = params.sourceAccount;
    tokenProgram = params.tokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID;
    toPubkeyBytes(mint);
    toPubkeyBytes(sourceAccount);
    toPubkeyBytes(tokenProgram);
  }

  const vaultAta =
    params.vaultAta ??
    deriveAssociatedTokenAddressSync(vaultAuth, mint, tokenProgram).address;
  if (params.vaultAta) toPubkeyBytes(params.vaultAta);

  const nextSubSeq = params.rollover?.nextSubSeq ?? null;
  const nextMemoSeq = params.rollover?.nextMemoSeq ?? null;
  if (nextSubSeq != null) assertU64(nextSubSeq, 'rollover.nextSubSeq');
  if (nextMemoSeq != null) assertU64(nextMemoSeq, 'rollover.nextMemoSeq');
  const flags =
    (nextSubSeq != null ? 1 : 0) |
    (nextMemoSeq != null ? 2 : 0) |
    (feeFromAmount ? DEPOSIT_FLAG_FEE_FROM_AMOUNT : 0) |
    (nativeSol ? DEPOSIT_FLAG_NATIVE_SOL : 0) |
    (separateRentPayer ? DEPOSIT_FLAG_SEPARATE_RENT_PAYER : 0) |
    (dynamicMemo ? DEPOSIT_FLAG_DYNAMIC_MEMO : 0);

  let stealthBytes: Uint8Array;
  if (typeof params.stealthOwner === 'bigint') {
    if (params.stealthOwner < 0n || params.stealthOwner >= BN254_FR_MODULUS) {
      throw new RangeError('stealthOwner must be a canonical BN254 Fr scalar in 0..r-1');
    }
    stealthBytes = frToBeBytes(params.stealthOwner);
  } else {
    assertLen(params.stealthOwner, 32, 'stealthOwner');
    if (!isCanonicalFr(params.stealthOwner)) {
      throw new RangeError('stealthOwner must be a canonical BN254 Fr scalar (< modulus)');
    }
    stealthBytes = params.stealthOwner;
  }
  let blindBytes: Uint8Array;
  if (typeof params.blinding === 'bigint') {
    if (params.blinding < 0n || params.blinding >= BN254_FR_MODULUS) {
      throw new RangeError('blinding must be a canonical BN254 Fr scalar in 0..r-1');
    }
    if (params.blinding === 0n) {
      throw new RangeError('blinding must be non-zero');
    }
    blindBytes = frToBeBytes(params.blinding);
  } else {
    assertLen(params.blinding, 32, 'blinding');
    if (!isCanonicalFr(params.blinding)) {
      throw new RangeError('blinding must be a canonical BN254 Fr scalar (< modulus)');
    }
    let allZero = true;
    for (let i = 0; i < 32; i++) {
      if (params.blinding[i] !== 0) {
        allZero = false;
        break;
      }
    }
    if (allZero) {
      throw new RangeError('blinding must be non-zero');
    }
    blindBytes = params.blinding;
  }

  const data = concat(
    new Uint8Array([TAG_DEPOSIT]),
    u32le(params.poolId),
    new Uint8Array([params.laneId, flags]),
    u64le(params.amount),
    stealthBytes,
    blindBytes,
    params.memo,
  );

  const depositorWritable = nativeSol || !separateRentPayer;
  const accounts: RouterAccountMeta[] = [
    { pubkey: params.depositor, isSigner: true, isWritable: depositorWritable },
    { pubkey: derivePoolPdaSync(params.poolId, programId).address, isSigner: false, isWritable: false },
    { pubkey: deriveRootsPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
    { pubkey: vaultAuth, isSigner: false, isWritable: false },
    { pubkey: mint, isSigner: false, isWritable: false },
    { pubkey: sourceAccount, isSigner: nativeSol, isWritable: true },
    { pubkey: vaultAta, isSigner: false, isWritable: true },
    { pubkey: tokenProgram, isSigner: false, isWritable: false },
    { pubkey: deriveLanePdaSync(params.poolId, params.laneId, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveLaneRentVaultPdaSync(params.poolId, params.laneId, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveSubtreePdaSync(params.poolId, params.laneId, params.subPageSeq, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveSubrootPdaSync(params.poolId, params.laneId, params.rootPageSeq, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveMemoPdaSync(params.poolId, params.laneId, params.memoPageSeq, programId).address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];

  if (nextSubSeq != null) {
    accounts.push({
      pubkey: deriveSubtreePdaSync(params.poolId, params.laneId, nextSubSeq, programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (nextMemoSeq != null) {
    accounts.push({
      pubkey: deriveMemoPdaSync(params.poolId, params.laneId, nextMemoSeq, programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (params.rentPayer !== undefined) {
    accounts.push({
      pubkey: params.rentPayer,
      isSigner: true,
      isWritable: true,
    });
  }
  if (params.hookAccounts) accounts.push(...params.hookAccounts);
  return { programId, accounts, data };
}

/** Tag 4: `InitRootHistory` (`4 + activeLanes` accounts, 13 B). */
export function buildInitRootHistoryInstruction(params: {
  programId?: string;
  authority: string;
  poolId: number;
  rootEpochInterval?: bigint;
  activeLanes: number;
}): AudrenInstruction {
  const rootEpochInterval = params.rootEpochInterval ?? DEFAULT_ROOT_EPOCH_INTERVAL;
  assertU32(params.poolId, 'poolId');
  assertRootEpochInterval(rootEpochInterval);
  if (!Number.isInteger(params.activeLanes) || params.activeLanes < 0 || params.activeLanes > NUM_LANES) {
    throw new RangeError(`activeLanes must be an integer in 0..=${NUM_LANES}, got ${params.activeLanes}`);
  }
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const data = concat(
    new Uint8Array([TAG_INIT_ROOT_HISTORY]),
    u32le(params.poolId, 'poolId'),
    u64le(rootEpochInterval, 'rootEpochInterval'),
  );
  const accounts: RouterAccountMeta[] = [
    { pubkey: params.authority, isSigner: true, isWritable: true },
    { pubkey: derivePoolPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveRootsPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];
  for (let l = 0; l < params.activeLanes; l++) {
    accounts.push({
      pubkey: deriveLanePdaSync(params.poolId, l, programId).address,
      isSigner: false,
      isWritable: false,
    });
  }
  return { programId, accounts, data };
}

/**
 * Tag 5: `Transact` (`380 + num_outputs * 106 B`).
 * Supports `ASSET_MODE_PRIVATE` (0) and `ASSET_MODE_PUBLIC` (1, including `unwrapWsol: true`
 * atomic WSOL -> Native SOL unwrapping and pause-exempt full exits with read-only `roots`).
 */
export function buildTransactInstruction(params: {
  programId?: string;
  payer: string;
  poolId: number;
  vkId?: number;
  rootRingKind: number;
  rootRingIdx: number;
  outLaneId: number;
  outSubSeq: bigint;
  outRootSeq: bigint;
  outMemoSeq: bigint;
  outNfSeq: bigint;
  outputMask: number;
  assetMode: number;
  unwrapWsol?: boolean;
  publicOutflow?: { mint: string; vaultAta?: string; tokenProgram?: string } | null;
  rollover?: { nextSubSeq?: bigint | null; nextMemoSeq?: bigint | null; nextNfSeq?: bigint | null };
  proof192: Uint8Array;
  nf0: Uint8Array;
  nf1: Uint8Array;
  cm0: Uint8Array;
  cm1: Uint8Array;
  cm2: Uint8Array;
  publicAmountOut: bigint;
  relayerFeeAmount: bigint;
  recipient?: string;
  relayerFeeRecipient?: string;
  memosBytes: Uint8Array;
  hookAccounts?: readonly RouterAccountMeta[];
}): AudrenInstruction {
  assertLen(params.proof192, GROTH16_PROOF_LEN, 'proof192');
  assertLen(params.nf0, 32, 'nf0');
  if (isAllZero32(params.nf0)) {
    throw new RangeError('nf0 must not be all-zero');
  }
  assertLen(params.nf1, 32, 'nf1');
  assertLen(params.cm0, 32, 'cm0');
  assertLen(params.cm1, 32, 'cm1');
  assertLen(params.cm2, 32, 'cm2');
  assertUint8Array(params.memosBytes, 'memosBytes');
  assertU32(params.poolId, 'poolId');
  const vkId = params.vkId ?? VK_ID_DEFAULT;
  assertU8(vkId, 'vkId');
  assertRootRing(params.rootRingKind, params.rootRingIdx);
  assertLaneId(params.outLaneId, 'outLaneId');
  assertU64(params.outSubSeq, 'outSubSeq');
  assertU64(params.outRootSeq, 'outRootSeq');
  assertU64(params.outMemoSeq, 'outMemoSeq');
  assertU64(params.outNfSeq, 'outNfSeq');
  if (!Number.isInteger(params.outputMask) || params.outputMask < 0 || params.outputMask > 0b111) {
    throw new RangeError(`outputMask must be an integer in 0..=7, got ${params.outputMask}`);
  }
  const expectedMemosLen =
    ((params.outputMask & 1) + ((params.outputMask >> 1) & 1) + ((params.outputMask >> 2) & 1)) *
    MEMO_ENTRY_WIRE_LEN;
  if (params.memosBytes.byteLength !== expectedMemosLen) {
    throw new RangeError(
      `memosBytes length must equal popcount(outputMask) * ${MEMO_ENTRY_WIRE_LEN} (${expectedMemosLen}), got ${params.memosBytes.byteLength}`,
    );
  }
  toPubkeyBytes(params.payer);
  if (params.recipient) toPubkeyBytes(params.recipient);
  if (params.relayerFeeRecipient) toPubkeyBytes(params.relayerFeeRecipient);
  if (params.assetMode !== ASSET_MODE_PRIVATE && params.assetMode !== ASSET_MODE_PUBLIC) {
    throw new RangeError(`Invalid assetMode ${params.assetMode} (expected 0=PRIVATE or 1=PUBLIC)`);
  }
  const unwrapWsol = Boolean(params.unwrapWsol);
  if (unwrapWsol && params.assetMode !== ASSET_MODE_PUBLIC) {
    throw new Error('unwrapWsol requires ASSET_MODE_PUBLIC');
  }
  assertU64(params.publicAmountOut, 'publicAmountOut');
  assertU64(params.relayerFeeAmount, 'relayerFeeAmount');
  if (params.assetMode === ASSET_MODE_PUBLIC && params.publicAmountOut === 0n) {
    throw new RangeError('ASSET_MODE_PUBLIC requires publicAmountOut > 0');
  }
  if (
    params.assetMode === ASSET_MODE_PRIVATE &&
    (params.publicAmountOut > 0n || params.relayerFeeAmount > 0n)
  ) {
    throw new RangeError('ASSET_MODE_PRIVATE requires publicAmountOut === 0n and relayerFeeAmount === 0n');
  }
  if (params.publicAmountOut > 0n && !params.recipient) {
    throw new Error('recipient is required when publicAmountOut > 0');
  }
  if (params.relayerFeeAmount > 0n && !params.relayerFeeRecipient) {
    throw new Error('relayerFeeRecipient is required when relayerFeeAmount > 0');
  }

  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const rSub = params.rollover?.nextSubSeq ?? null;
  const rMemo = params.rollover?.nextMemoSeq ?? null;
  const rNf = params.rollover?.nextNfSeq ?? null;
  if (rSub != null) assertU64(rSub, 'rollover.nextSubSeq');
  if (rMemo != null) assertU64(rMemo, 'rollover.nextMemoSeq');
  if (rNf != null) assertU64(rNf, 'rollover.nextNfSeq');
  const flags =
    (rSub != null ? 1 : 0) |
    (rMemo != null ? 2 : 0) |
    (rNf != null ? 4 : 0) |
    (unwrapWsol ? WITHDRAW_FLAG_UNWRAP_WSOL : 0);

  const data = concat(
    new Uint8Array([TAG_TRANSACT]),
    u32le(params.poolId, 'poolId'),
    new Uint8Array([
      vkId,
      params.outLaneId,
      params.outputMask,
      params.assetMode,
      flags,
      params.rootRingKind,
      params.rootRingIdx,
    ]),
    params.proof192,
    params.nf0,
    params.nf1,
    params.cm0,
    params.cm1,
    params.cm2,
    u64le(params.publicAmountOut),
    u64le(params.relayerFeeAmount),
    params.memosBytes,
  );

  const nf1Meta: RouterAccountMeta = isAllZero32(params.nf1)
    ? { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false }
    : {
        pubkey: deriveNullifierPdaSync(params.poolId, params.nf1, programId).address,
        isSigner: false,
        isWritable: true,
      };

  const hasOutputs = params.outputMask !== 0;
  const accounts: RouterAccountMeta[] = [
    { pubkey: params.payer, isSigner: true, isWritable: true },
    { pubkey: derivePoolPdaSync(params.poolId, programId).address, isSigner: false, isWritable: false },
    {
      pubkey: deriveRootsPdaSync(params.poolId, programId).address,
      isSigner: false,
      isWritable: hasOutputs,
    },
    { pubkey: deriveNullifierPdaSync(params.poolId, params.nf0, programId).address, isSigner: false, isWritable: true },
    nf1Meta,
    { pubkey: deriveLanePdaSync(params.poolId, params.outLaneId, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveLaneRentVaultPdaSync(params.poolId, params.outLaneId, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveSubtreePdaSync(params.poolId, params.outLaneId, params.outSubSeq, programId).address, isSigner: false, isWritable: hasOutputs },
    { pubkey: deriveSubrootPdaSync(params.poolId, params.outLaneId, params.outRootSeq, programId).address, isSigner: false, isWritable: hasOutputs },
    { pubkey: deriveMemoPdaSync(params.poolId, params.outLaneId, params.outMemoSeq, programId).address, isSigner: false, isWritable: hasOutputs },
    { pubkey: deriveNfPagePdaSync(params.poolId, params.outLaneId, params.outNfSeq, programId).address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];

  const rec = params.recipient ?? SYSTEM_PROGRAM_ID;
  const feeRec = params.relayerFeeRecipient ?? SYSTEM_PROGRAM_ID;

  if (params.assetMode === ASSET_MODE_PUBLIC) {
    const outflow =
      params.publicOutflow ??
      (unwrapWsol ? { mint: WSOL_MINT, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID } : null);
    if (!outflow) {
      throw new Error('publicOutflow is required for ASSET_MODE_PUBLIC');
    }
    const vaultAuth = deriveVaultAuthPdaSync(params.poolId, programId).address;
    const tokenProgram = outflow.tokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID;
    if (unwrapWsol) {
      if (outflow.mint !== WSOL_MINT) {
        throw new Error(`unwrapWsol requires WSOL_MINT (${WSOL_MINT})`);
      }
      if (tokenProgram !== CLASSIC_TOKEN_PROGRAM_ID) {
        throw new Error('unwrapWsol requires CLASSIC_TOKEN_PROGRAM_ID');
      }
    }
    const vaultAta =
      outflow.vaultAta ??
      deriveAssociatedTokenAddressSync(vaultAuth, outflow.mint, tokenProgram).address;
    accounts.push({ pubkey: vaultAuth, isSigner: false, isWritable: false });
    accounts.push({ pubkey: outflow.mint, isSigner: false, isWritable: false });
    accounts.push({ pubkey: vaultAta, isSigner: false, isWritable: true });
    accounts.push({ pubkey: tokenProgram, isSigner: false, isWritable: false });
    accounts.push({ pubkey: rec, isSigner: false, isWritable: true });
    accounts.push({ pubkey: feeRec, isSigner: false, isWritable: params.relayerFeeAmount > 0n });
    accounts.push({
      pubkey: deriveVaultGuardPdaSync(params.poolId, outflow.mint, programId).address,
      isSigner: false,
      isWritable: true,
    });
    if (unwrapWsol) {
      accounts.push({
        pubkey: deriveUnwrapPdaSync(params.poolId, params.nf0, programId).address,
        isSigner: false,
        isWritable: true,
      });
    }
  }

  if (rSub != null) {
    accounts.push({
      pubkey: deriveSubtreePdaSync(params.poolId, params.outLaneId, rSub, programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (rMemo != null) {
    accounts.push({
      pubkey: deriveMemoPdaSync(params.poolId, params.outLaneId, rMemo, programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (rNf != null) {
    accounts.push({
      pubkey: deriveNfPagePdaSync(params.poolId, params.outLaneId, rNf, programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (params.hookAccounts) accounts.push(...params.hookAccounts);
  return { programId, accounts, data };
}

/**
 * Tag 6: `ExecViaEscrow` (`560 + ext + routerIxData.length + num_changes * 106 B`).
 * Protocol-neutral shielded DeFi CPI supporting SPL, Token-2022 (including separate `TransferHook`
 * accounts), Native SOL input/output (`nativeSolIn`/`nativeSolOut`), lossless partial-fill
 * refunds (`refundLeftover`), same-mint yield/lending, and zero-output actions (`zeroOutput`).
 */
export function buildExecViaEscrowInstruction(params: {
  programId?: string;
  payer: string;
  poolId: number;
  vkId?: number;
  rootRingKind: number;
  rootRingIdx: number;
  outLaneId: number;
  outSubSeq: bigint;
  outRootSeq: bigint;
  outMemoSeq: bigint;
  outNfSeq: bigint;
  escrowShard: number;
  changeMask: number;
  feeOnOutput?: boolean;
  refundLeftover?: boolean;
  zeroOutput?: boolean;
  nativeSolIn?: boolean;
  nativeSolOut?: boolean;
  separateHookAccounts?: boolean;
  hookAccounts?: readonly RouterAccountMeta[];
  inLeg: EscrowTokenLeg;
  outLeg: EscrowTokenLeg;
  relayerFeeAmount: bigint;
  relayerFeeRecipient?: string | null;
  rollover?: { nextSubSeq?: bigint | null; nextMemoSeq?: bigint | null; nextNfSeq?: bigint | null };
  proof192: Uint8Array;
  nf0: Uint8Array;
  nf1: Uint8Array;
  cm0: Uint8Array;
  cm1: Uint8Array;
  cm2: Uint8Array;
  amountIn: bigint;
  minAmountOut: bigint;
  outStealthOwner: Uint8Array;
  outBlinding: Uint8Array;
  dynMemoHead: Uint8Array;
  dynMemoMask: Uint8Array;
  routerProg: string;
  routerIxData: Uint8Array;
  routerAccounts: readonly RouterAccountMeta[];
  extraWritablePubkeys?: readonly string[];
  changeMemos: Uint8Array;
}): AudrenInstruction {
  assertLen(params.proof192, GROTH16_PROOF_LEN, 'proof192');
  assertLen(params.nf0, 32, 'nf0');
  if (isAllZero32(params.nf0)) {
    throw new RangeError('nf0 must not be all-zero');
  }
  assertLen(params.nf1, 32, 'nf1');
  assertLen(params.cm0, 32, 'cm0');
  assertLen(params.cm1, 32, 'cm1');
  assertLen(params.cm2, 32, 'cm2');
  assertLen(params.outStealthOwner, 32, 'outStealthOwner');
  assertLen(params.outBlinding, 32, 'outBlinding');
  if (!isCanonicalFr(params.outStealthOwner)) {
    throw new RangeError('outStealthOwner must be a canonical BN254 Fr scalar (< modulus)');
  }
  if (!isCanonicalFr(params.outBlinding)) {
    throw new RangeError('outBlinding must be a canonical BN254 Fr scalar (< modulus)');
  }
  assertLen(params.dynMemoHead, DYN_MEMO_HEAD_LEN, 'dynMemoHead');
  assertLen(params.dynMemoMask, MEMO_CT_LEN, 'dynMemoMask');
  assertUint8Array(params.routerIxData, 'routerIxData');
  assertUint8Array(params.changeMemos, 'changeMemos');
  if (!Array.isArray(params.routerAccounts)) {
    throw new RangeError('routerAccounts must be an array');
  }
  assertU32(params.poolId, 'poolId');
  const vkId = params.vkId ?? VK_ID_DEFAULT;
  assertU8(vkId, 'vkId');
  assertRootRing(params.rootRingKind, params.rootRingIdx);
  assertLaneId(params.outLaneId, 'outLaneId');
  assertU64(params.outSubSeq, 'outSubSeq');
  assertU64(params.outRootSeq, 'outRootSeq');
  assertU64(params.outMemoSeq, 'outMemoSeq');
  assertU64(params.outNfSeq, 'outNfSeq');
  assertEscrowShard(params.escrowShard);
  if (!Number.isInteger(params.changeMask) || params.changeMask < 0 || params.changeMask > 0b11) {
    throw new RangeError(`changeMask must be an integer in 0..=3, got ${params.changeMask}`);
  }
  const feeOnOutput = Boolean(params.feeOnOutput);
  const refundLeftover = Boolean(params.refundLeftover);
  const zeroOutput = Boolean(params.zeroOutput);
  const nativeSolIn = Boolean(params.nativeSolIn);
  const nativeSolOut = Boolean(params.nativeSolOut);
  const separateHookAccounts = Boolean(params.separateHookAccounts);
  assertU64(params.amountIn, 'amountIn');
  if (params.amountIn === 0n) {
    throw new RangeError('amountIn must be > 0');
  }
  toPubkeyBytes(params.payer);
  toPubkeyBytes(params.routerProg);
  toPubkeyBytes(params.inLeg.mint);
  toPubkeyBytes(params.outLeg.mint);
  if (params.relayerFeeRecipient) toPubkeyBytes(params.relayerFeeRecipient);
  assertU64(params.minAmountOut, 'minAmountOut');
  assertU64(params.relayerFeeAmount, 'relayerFeeAmount');
  assertU16(params.routerIxData.byteLength, 'routerIxData.byteLength');
  if (params.routerAccounts.length === 0 || params.routerAccounts.length > 64) {
    throw new RangeError(
      `routerAccounts.length must be in 1..=64, got ${params.routerAccounts.length}`,
    );
  }
  const hookAccounts = params.hookAccounts ?? [];
  if (!separateHookAccounts && hookAccounts.length > 0) {
    throw new Error('hookAccounts requires separateHookAccounts: true');
  }
  if (hookAccounts.length > 64) {
    throw new RangeError(`hookAccounts.length must be <= 64, got ${hookAccounts.length}`);
  }
  const numChanges = (params.changeMask & 1) + ((params.changeMask >> 1) & 1);
  if (params.changeMemos.byteLength !== numChanges * MEMO_ENTRY_WIRE_LEN) {
    throw new RangeError(
      `changeMemos length must equal popcount(changeMask) * ${MEMO_ENTRY_WIRE_LEN} (${numChanges * MEMO_ENTRY_WIRE_LEN}), got ${params.changeMemos.byteLength}`,
    );
  }
  if (params.relayerFeeAmount > 0n && !params.relayerFeeRecipient) {
    throw new Error('relayerFeeRecipient is required when relayerFeeAmount > 0');
  }
  if (feeOnOutput && (params.relayerFeeAmount === 0n || zeroOutput)) {
    throw new Error('feeOnOutput requires relayerFeeAmount > 0 and !zeroOutput');
  }
  if (zeroOutput && (params.minAmountOut !== 0n || nativeSolOut)) {
    throw new Error('zeroOutput requires minAmountOut === 0n and !nativeSolOut');
  }
  const inTokenProg = params.inLeg.tokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID;
  const outTokenProg = params.outLeg.tokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID;
  if (nativeSolIn && (params.inLeg.mint !== WSOL_MINT || inTokenProg !== CLASSIC_TOKEN_PROGRAM_ID)) {
    throw new Error('nativeSolIn requires WSOL_MINT and CLASSIC_TOKEN_PROGRAM_ID');
  }
  if (nativeSolOut && (params.outLeg.mint !== WSOL_MINT || outTokenProg !== CLASSIC_TOKEN_PROGRAM_ID)) {
    throw new Error('nativeSolOut requires WSOL_MINT and CLASSIC_TOKEN_PROGRAM_ID');
  }
  const sameMint = params.inLeg.mint === params.outLeg.mint;
  const escrowAliases = sameMint && nativeSolIn === nativeSolOut;
  if (escrowAliases && !zeroOutput && refundLeftover) {
    throw new Error(
      'refundLeftover cannot be combined with same-mint non-zero-output ExecViaEscrow',
    );
  }
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const vaultAuth = deriveVaultAuthPdaSync(params.poolId, programId).address;
  const escrowPda = deriveEscrowPdaSync(params.poolId, params.escrowShard, programId).address;
  const rSub = params.rollover?.nextSubSeq ?? null;
  const rMemo = params.rollover?.nextMemoSeq ?? null;
  const rNf = params.rollover?.nextNfSeq ?? null;
  if (rSub != null) assertU64(rSub, 'rollover.nextSubSeq');
  if (rMemo != null) assertU64(rMemo, 'rollover.nextMemoSeq');
  if (rNf != null) assertU64(rNf, 'rollover.nextNfSeq');
  const extFlags =
    (nativeSolOut ? EXEC_EXT_FLAG_NATIVE_SOL_OUT : 0) |
    (separateHookAccounts ? EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS : 0);
  const flags =
    (rSub != null ? 1 : 0) |
    (rMemo != null ? 2 : 0) |
    (rNf != null ? 4 : 0) |
    (feeOnOutput ? EXEC_FLAG_FEE_ON_OUTPUT : 0) |
    (refundLeftover ? EXEC_FLAG_REFUND_LEFTOVER : 0) |
    (zeroOutput ? EXEC_FLAG_ZERO_OUTPUT : 0) |
    (nativeSolIn ? EXEC_FLAG_NATIVE_SOL_IN : 0) |
    (extFlags !== 0 ? EXEC_FLAG_EXTENDED : 0);

  const extHeader =
    extFlags === 0
      ? new Uint8Array(0)
      : separateHookAccounts
        ? new Uint8Array([extFlags, params.routerAccounts.length])
        : new Uint8Array([extFlags]);

  const data = concat(
    new Uint8Array([TAG_EXEC_VIA_ESCROW]),
    u32le(params.poolId, 'poolId'),
    new Uint8Array([
      vkId,
      params.outLaneId,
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
    params.cm2,
    u64le(params.amountIn),
    u64le(params.minAmountOut),
    u64le(params.relayerFeeAmount),
    params.outStealthOwner,
    params.outBlinding,
    params.dynMemoHead,
    params.dynMemoMask,
    u16le(params.routerIxData.byteLength),
    extHeader,
    params.routerIxData,
    params.changeMemos,
  );

  const nf1Meta: RouterAccountMeta = isAllZero32(params.nf1)
    ? { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false }
    : {
        pubkey: deriveNullifierPdaSync(params.poolId, params.nf1, programId).address,
        isSigner: false,
        isWritable: true,
      };

  const inVaultAta =
    params.inLeg.vaultAta ??
    deriveAssociatedTokenAddressSync(vaultAuth, params.inLeg.mint, inTokenProg).address;
  const inEscrowAta =
    params.inLeg.escrowAta ??
    (nativeSolIn
      ? deriveUnwrapPdaSync(params.poolId, params.nf0, programId).address
      : deriveAssociatedTokenAddressSync(escrowPda, params.inLeg.mint, inTokenProg).address);

  const outVaultAta =
    params.outLeg.vaultAta ??
    deriveAssociatedTokenAddressSync(vaultAuth, params.outLeg.mint, outTokenProg).address;
  const outEscrowAta =
    params.outLeg.escrowAta ??
    (nativeSolOut || (zeroOutput && nativeSolIn && sameMint)
      ? escrowPda
      : deriveAssociatedTokenAddressSync(escrowPda, params.outLeg.mint, outTokenProg).address);

  const needsRootWrite = !(zeroOutput && params.changeMask === 0 && !refundLeftover);
  const accounts: RouterAccountMeta[] = [
    { pubkey: params.payer, isSigner: true, isWritable: true },
    { pubkey: derivePoolPdaSync(params.poolId, programId).address, isSigner: false, isWritable: false },
    { pubkey: deriveRootsPdaSync(params.poolId, programId).address, isSigner: false, isWritable: needsRootWrite },
    { pubkey: deriveNullifierPdaSync(params.poolId, params.nf0, programId).address, isSigner: false, isWritable: true },
    nf1Meta,
    { pubkey: deriveLanePdaSync(params.poolId, params.outLaneId, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveLaneRentVaultPdaSync(params.poolId, params.outLaneId, programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveSubtreePdaSync(params.poolId, params.outLaneId, params.outSubSeq, programId).address, isSigner: false, isWritable: needsRootWrite },
    { pubkey: deriveSubrootPdaSync(params.poolId, params.outLaneId, params.outRootSeq, programId).address, isSigner: false, isWritable: needsRootWrite },
    { pubkey: deriveMemoPdaSync(params.poolId, params.outLaneId, params.outMemoSeq, programId).address, isSigner: false, isWritable: needsRootWrite },
    { pubkey: deriveNfPagePdaSync(params.poolId, params.outLaneId, params.outNfSeq, programId).address, isSigner: false, isWritable: true },
    { pubkey: escrowPda, isSigner: false, isWritable: true },
    { pubkey: params.routerProg, isSigner: false, isWritable: false },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    // Input leg
    { pubkey: vaultAuth, isSigner: false, isWritable: false },
    { pubkey: params.inLeg.mint, isSigner: false, isWritable: false },
    { pubkey: inVaultAta, isSigner: false, isWritable: true },
    { pubkey: inEscrowAta, isSigner: false, isWritable: true },
    { pubkey: inTokenProg, isSigner: false, isWritable: false },
    {
      pubkey: deriveVaultGuardPdaSync(params.poolId, params.inLeg.mint, programId).address,
      isSigner: false,
      isWritable: true,
    },
  ];

  if (params.relayerFeeAmount > 0n && !feeOnOutput) {
    accounts.push({ pubkey: params.relayerFeeRecipient!, isSigner: false, isWritable: true });
  }

  // Output leg
  accounts.push(
    { pubkey: vaultAuth, isSigner: false, isWritable: false },
    { pubkey: params.outLeg.mint, isSigner: false, isWritable: false },
    { pubkey: outVaultAta, isSigner: false, isWritable: true },
    { pubkey: outEscrowAta, isSigner: false, isWritable: true },
    { pubkey: outTokenProg, isSigner: false, isWritable: false },
  );

  if (params.relayerFeeAmount > 0n && feeOnOutput) {
    accounts.push({ pubkey: params.relayerFeeRecipient!, isSigner: false, isWritable: true });
  }

  if (rSub != null) {
    accounts.push({
      pubkey: deriveSubtreePdaSync(params.poolId, params.outLaneId, rSub, programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (rMemo != null) {
    accounts.push({
      pubkey: deriveMemoPdaSync(params.poolId, params.outLaneId, rMemo, programId).address,
      isSigner: false,
      isWritable: true,
    });
  }
  if (rNf != null) {
    accounts.push({
      pubkey: deriveNfPagePdaSync(params.poolId, params.outLaneId, rNf, programId).address,
      isSigner: false,
      isWritable: true,
    });
  }

  const precedingWritable = accounts.filter((a) => a.isWritable).map((a) => a.pubkey);
  if (params.hookAccounts) {
    for (const ha of params.hookAccounts) {
      if (ha.isWritable) precedingWritable.push(ha.pubkey);
    }
  }
  const normalizedRouterAccounts = prepareEscrowAccountsForAudren(
    params.routerAccounts,
    escrowPda,
    params.extraWritablePubkeys
      ? [...precedingWritable, ...params.extraWritablePubkeys]
      : precedingWritable,
  );
  accounts.push(...normalizedRouterAccounts);
  if (separateHookAccounts && params.hookAccounts) {
    for (const ha of params.hookAccounts) {
      accounts.push({
        pubkey: ha.pubkey,
        isSigner: false,
        isWritable: ha.isWritable,
      });
    }
  }
  return { programId, accounts, data };
}

/**
 * Tag 7: `SetPaused` (2 or 3 accounts, 6 B).
 * `pauseLevel`: `0` (`PAUSE_OPEN`), `1` (`PAUSE_SOFT`), or `2` (`PAUSE_HARD_FREEZE`).
 * Set `useGuardianPda: true` when signing with the pool's escalation-only `PoolGuardian`.
 */
export function buildSetPausedInstruction(params: {
  programId?: string;
  signer: string;
  poolId: number;
  pauseLevel: number;
  useGuardianPda?: boolean;
}): AudrenInstruction {
  if (!Number.isInteger(params.pauseLevel) || params.pauseLevel < 0 || params.pauseLevel > PAUSE_HARD_FREEZE) {
    throw new RangeError(
      `pauseLevel must be 0 (PAUSE_OPEN), 1 (PAUSE_SOFT), or 2 (PAUSE_HARD_FREEZE), got ${String(params.pauseLevel)}`,
    );
  }
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  toPubkeyBytes(programId);
  toPubkeyBytes(params.signer);
  const data = concat(
    new Uint8Array([TAG_SET_PAUSED]),
    u32le(params.poolId, 'poolId'),
    new Uint8Array([params.pauseLevel]),
  );
  const accounts: RouterAccountMeta[] = [
    { pubkey: params.signer, isSigner: true, isWritable: false },
    { pubkey: derivePoolPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
  ];
  if (params.useGuardianPda !== undefined && typeof params.useGuardianPda !== 'boolean') {
    throw new RangeError(`useGuardianPda must be a boolean, got ${String(params.useGuardianPda)}`);
  }
  if (params.useGuardianPda) {
    accounts.push({
      pubkey: deriveGuardianPdaSync(params.poolId, programId).address,
      isSigner: false,
      isWritable: false,
    });
  }
  return {
    programId,
    accounts,
    data,
  };
}

/**
 * Tag 8: `UpdatePool`.
 * Sub-actions: `params` (22 B, 2 accounts), `proposeAuthority` (38 B, 2 accounts),
 * `acceptAuthority` (6 B, 2 accounts), `renounceAuthority` (6 B, 2 accounts, requires `paused == 0`),
 * `setGuardian` (38 B, 4 accounts), `setVaultGuard` (32 B, 5 accounts).
 */
export function buildUpdatePoolInstruction(params: {
  programId?: string;
  signer: string;
  poolId: number;
  action: UpdatePoolAction;
}): AudrenInstruction {
  if (!params || typeof params !== 'object' || !params.action || typeof params.action !== 'object') {
    throw new RangeError('buildUpdatePoolInstruction requires a valid action object');
  }
  const signer = base58Encode(toPubkeyBytes(params.signer));
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const poolPda = derivePoolPdaSync(params.poolId, programId).address;
  let data: Uint8Array;
  let accounts: RouterAccountMeta[];
  switch (params.action.kind) {
    case 'params':
      data = concat(
        new Uint8Array([TAG_UPDATE_POOL]),
        u32le(params.poolId, 'poolId'),
        new Uint8Array([UPDATE_POOL_PARAMS]),
        u64le(params.action.noteRentFee, 'noteRentFee'),
        u64le(params.action.nfRentFee, 'nfRentFee'),
      );
      accounts = [
        { pubkey: signer, isSigner: true, isWritable: false },
        { pubkey: poolPda, isSigner: false, isWritable: true },
      ];
      break;
    case 'proposeAuthority':
      data = concat(
        new Uint8Array([TAG_UPDATE_POOL]),
        u32le(params.poolId, 'poolId'),
        new Uint8Array([UPDATE_POOL_PROPOSE_AUTHORITY]),
        toPubkeyBytes(params.action.pendingAuthority),
      );
      accounts = [
        { pubkey: signer, isSigner: true, isWritable: false },
        { pubkey: poolPda, isSigner: false, isWritable: true },
      ];
      break;
    case 'acceptAuthority':
      data = concat(
        new Uint8Array([TAG_UPDATE_POOL]),
        u32le(params.poolId, 'poolId'),
        new Uint8Array([UPDATE_POOL_ACCEPT_AUTHORITY]),
      );
      accounts = [
        { pubkey: signer, isSigner: true, isWritable: false },
        { pubkey: poolPda, isSigner: false, isWritable: true },
      ];
      break;
    case 'renounceAuthority':
      data = concat(
        new Uint8Array([TAG_UPDATE_POOL]),
        u32le(params.poolId, 'poolId'),
        new Uint8Array([UPDATE_POOL_RENOUNCE_AUTHORITY]),
      );
      accounts = [
        { pubkey: signer, isSigner: true, isWritable: false },
        { pubkey: poolPda, isSigner: false, isWritable: true },
      ];
      break;
    case 'setGuardian':
      data = concat(
        new Uint8Array([TAG_UPDATE_POOL]),
        u32le(params.poolId, 'poolId'),
        new Uint8Array([UPDATE_POOL_SET_GUARDIAN]),
        toPubkeyBytes(params.action.guardian),
      );
      accounts = [
        { pubkey: signer, isSigner: true, isWritable: true },
        { pubkey: poolPda, isSigner: false, isWritable: false },
        { pubkey: deriveGuardianPdaSync(params.poolId, programId).address, isSigner: false, isWritable: true },
        { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
      ];
      break;
    case 'setVaultGuard': {
      const { mint, enabled, maxOutflow, windowSlots, maxSingleTx, resetUsed = false } = params.action;
      if (typeof enabled !== 'boolean') {
        throw new RangeError(`setVaultGuard.enabled must be a boolean, got ${String(enabled)}`);
      }
      if (typeof resetUsed !== 'boolean') {
        throw new RangeError(`setVaultGuard.resetUsed must be a boolean, got ${String(resetUsed)}`);
      }
      const mintBytes = toPubkeyBytes(mint);
      if (
        enabled &&
        (maxOutflow <= 0n ||
          windowSlots <= 0n ||
          windowSlots > MAX_VAULT_GUARD_WINDOW_SLOTS ||
          (maxSingleTx > 0n && maxSingleTx > maxOutflow))
      ) {
        throw new RangeError(
          'enabled VaultGuard requires maxOutflow > 0, 0 < windowSlots <= MAX_VAULT_GUARD_WINDOW_SLOTS, and maxSingleTx <= maxOutflow',
        );
      }
      data = concat(
        new Uint8Array([TAG_UPDATE_POOL]),
        u32le(params.poolId, 'poolId'),
        new Uint8Array([UPDATE_POOL_SET_VAULT_GUARD]),
        new Uint8Array([enabled ? 1 : 0]),
        u64le(maxOutflow, 'maxOutflow'),
        u64le(windowSlots, 'windowSlots'),
        u64le(maxSingleTx, 'maxSingleTx'),
        new Uint8Array([resetUsed ? 1 : 0]),
      );
      accounts = [
        { pubkey: signer, isSigner: true, isWritable: true },
        { pubkey: poolPda, isSigner: false, isWritable: false },
        { pubkey: deriveVaultGuardPdaSync(params.poolId, mintBytes, programId).address, isSigner: false, isWritable: true },
        { pubkey: base58Encode(mintBytes), isSigner: false, isWritable: false },
        { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
      ];
      break;
    }
    default:
      throw new RangeError(
        `Unknown UpdatePool action kind: ${String((params.action as { kind?: unknown }).kind)}`,
      );
  }
  return {
    programId,
    accounts,
    data,
  };
}

/**
 * Compute the canonical BN254 Fr public input for `TripSoundnessCanary` (`TAG_TRIP_SOUNDNESS_CANARY = 0x09`):
 * `maskToFrBe(SHA-256("audren/v1/soundness_canary" || programId || poolId_le4 || vkId))`.
 */
export function computeSoundnessCanaryPublicInput(
  programId: string | Uint8Array,
  poolId: number,
  vkId = VK_ID_DEFAULT,
): Uint8Array {
  assertU8(vkId, 'vkId');
  const preimage = concat(
    utf8Encoder.encode(SOUNDNESS_CANARY_DOMAIN),
    toPubkeyBytes(programId),
    u32le(poolId, 'poolId'),
    new Uint8Array([vkId]),
  );
  return maskToFrBe(sha256(preimage));
}

/**
 * Tag 9: `TripSoundnessCanary` (1 account: `pool(w)`, `198 B`).
 * Permissionless cryptographic circuit breaker: anyone presenting a valid Groth16 proof for
 * `computeSoundnessCanaryPublicInput(programId, poolId, vkId)` immediately sets
 * `PoolState.paused = PAUSE_HARD_FREEZE` (`2`).
 */
export function buildTripSoundnessCanaryInstruction(params: {
  programId?: string;
  poolId: number;
  vkId?: number;
  proof192: Uint8Array;
}): AudrenInstruction {
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const vkId = params.vkId ?? VK_ID_DEFAULT;
  assertU8(vkId, 'vkId');
  if (!(params.proof192 instanceof Uint8Array) || params.proof192.byteLength !== GROTH16_PROOF_LEN) {
    throw new RangeError(
      `proof192 must be a ${GROTH16_PROOF_LEN}-byte Uint8Array, got ${params.proof192 instanceof Uint8Array ? params.proof192.byteLength : String(params.proof192)}`,
    );
  }
  const data = concat(
    new Uint8Array([TAG_TRIP_SOUNDNESS_CANARY]),
    u32le(params.poolId, 'poolId'),
    new Uint8Array([vkId]),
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

/** Recommended Compute Unit limit for `TripSoundnessCanary` (`TAG_TRIP_SOUNDNESS_CANARY = 0x09`). */
export function recommendedCuLimitTripSoundnessCanary(): number {
  return CU_LIMIT_TRIP_SOUNDNESS_CANARY;
}

/**
 * Tag 10: `ArchiveRoot` (`TAG_ARCHIVE_ROOT = 0x0A`, `39 B`, 4 accounts:
 * `[payer(w,s), roots(r), checkpoint(w), systemProgram(r)]`).
 *
 * Permissionless, idempotent, pause-exempt instruction that permanently pins a live
 * `GlobalRootHistory` `super_root` into a `64 B` `RootCheckpoint` (`AUD1CP01`) PDA with
 * read-only `GlobalRootHistory` (zero global write-lock contention).
 */
export function buildArchiveRootInstruction(params: {
  programId?: string;
  payer: string;
  poolId: number;
  ringKind: number;
  ringIdx: number;
  expectedSuperRoot: Uint8Array;
}): AudrenInstruction {
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  toPubkeyBytes(programId);
  toPubkeyBytes(params.payer);
  assertU32(params.poolId, 'poolId');
  if (params.ringKind !== ROOT_RING_SLOT && params.ringKind !== ROOT_RING_EPOCH) {
    throw new RangeError(`ringKind must be 0 (SLOT) or 1 (EPOCH), got ${String(params.ringKind)}`);
  }
  const maxIdx = params.ringKind === ROOT_RING_SLOT ? SLOT_RING_LEN : EPOCH_RING_LEN;
  if (!Number.isInteger(params.ringIdx) || params.ringIdx < 0 || params.ringIdx >= maxIdx) {
    throw new RangeError(`ringIdx must be in 0..${maxIdx - 1}, got ${String(params.ringIdx)}`);
  }
  assertLen(params.expectedSuperRoot, 32, 'expectedSuperRoot');
  let allZero = true;
  for (let i = 0; i < 32; i++) {
    if (params.expectedSuperRoot[i] !== 0) {
      allZero = false;
      break;
    }
  }
  if (allZero || !isCanonicalFr(params.expectedSuperRoot)) {
    throw new RangeError('expectedSuperRoot must be a non-zero canonical BN254 Fr scalar');
  }
  const data = concat(
    new Uint8Array([TAG_ARCHIVE_ROOT]),
    u32le(params.poolId, 'poolId'),
    new Uint8Array([params.ringKind, params.ringIdx]),
    params.expectedSuperRoot,
  );
  if (data.byteLength !== ARCHIVE_ROOT_WIRE_LEN) {
    throw new Error(`ArchiveRoot wire length mismatch (${data.byteLength})`);
  }
  return {
    programId,
    accounts: [
      { pubkey: params.payer, isSigner: true, isWritable: true },
      { pubkey: deriveRootsPdaSync(params.poolId, programId).address, isSigner: false, isWritable: false },
      {
        pubkey: deriveRootCheckpointPdaSync(params.poolId, params.expectedSuperRoot, programId).address,
        isSigner: false,
        isWritable: true,
      },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data,
  };
}

/** Recommended Compute Unit limit for `ArchiveRoot` (`TAG_ARCHIVE_ROOT = 0x0A`). */
export function recommendedArchiveRootCuLimit(params?: { bumps?: readonly number[] }): number {
  const bumpMargin = params?.bumps !== undefined ? computeBumpCuMargin(params.bumps) : 0;
  return Math.min(MAX_TX_CU_LIMIT, CU_LIMIT_ARCHIVE_ROOT + bumpMargin);
}
