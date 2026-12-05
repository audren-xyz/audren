import { base58Encode, toPubkeyBytes } from './pda.js';
import type { OwnedNote } from './store.js';

/**
 * Unopinionated UTXO note selection & multi-note consolidation planner for Audren wallets.
 *
 * Low-level callers can always pick any 1 or 2 `OwnedNote`s manually and pass them directly
 * to `buildTransactInstruction` / `buildExecViaEscrowInstruction`. Higher-level wallets can
 * compose `selectInputNotes`, `planConsolidationPairs`, and `planMultiNoteSpend` to handle
 * fragmented balances (for example, holding `[0.03, 0.02, 0.01]` and paying `0.005`, `0.045`,
 * or `0.055`) naturally with zero duplicate wallet-side logic.
 */

export type NoteSelectionStrategy = 'privacy_consolidate' | 'economy' | 'largest_first';

export interface SelectInputNotesOptions {
  /**
   * Selection strategy:
   * - `'privacy_consolidate'` (default): prefers epoch-settled notes to keep spends in the
   *   long-lived `ROOT_RING_EPOCH`, and opportunistically pairs a second small settled note
   *   when `notes.length >= 2` for free automatic 2->1 defragmentation.
   * - `'economy'`: prefers the smallest single covering note so 1-note spends can set
   *   `omitNf1 = true` and save 1 `NullifierPDA` rent.
   * - `'largest_first'`: prioritizes the largest available notes first.
   */
  strategy?: NoteSelectionStrategy;
  /** Optional caller-pinned primary note (must exist in `sameMintNotes`). */
  preferredNote?: OwnedNote | null;
  /** Optional `GlobalRootHistory.stableLaneCounts` to prefer epoch-settled notes over fresh slot-ring notes. */
  stableLaneCounts?: readonly bigint[] | null;
  /**
   * Optional iterable (e.g. Array or Set) of in-flight / reserved 32-byte nullifiers (64-char hex
   * or `Uint8Array`) to exclude from selection so concurrent transactions never pick the same note
   * twice. Fails closed with `RangeError` if a bare string/Uint8Array or any malformed entry is passed.
   */
  excludeNullifiers?: Iterable<string | Uint8Array> | null;
}

export type MultiNoteSpendPlan =
  | {
      status: 'ready';
      inputs: OwnedNote[];
      totalInput: bigint;
      changeAmount: bigint;
      omitNf1Recommended: boolean;
    }
  | {
      status: 'needs_consolidation';
      /** Up to `maxBatchPairs` (default 4) disjoint 2->1 pairs ready for 1 Solana Transaction v1 merge batch. */
      mergePairs: Array<[OwnedNote, OwnedNote]>;
      /** Estimated consolidation rounds needed before a single 2-input JoinSplit covers `requiredAmount`. */
      roundsNeeded: number;
      /** Maximum spendable today in 1 transaction without consolidating (sum of top 2 notes). */
      maxSingleTxAmount: bigint;
      totalAvailable: bigint;
    }
  | {
      status: 'insufficient_balance';
      totalAvailable: bigint;
      deficit: bigint;
    };

const U64_MAX = 0xffff_ffff_ffff_ffffn;

function sameOwnedNote(a: OwnedNote, b: OwnedNote): boolean {
  return a.poolId === b.poolId && a.laneId === b.laneId && a.leafIndex === b.leafIndex;
}

function sameMintBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function bytesToLowerHex32(b: Uint8Array): string {
  let out = '';
  for (let i = 0; i < b.byteLength; i++) {
    out += b[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

function normalizeExcludeNullifiers(
  exclude: Iterable<string | Uint8Array> | null | undefined,
): Set<string> | null {
  if (exclude === null || exclude === undefined) return null;
  if (
    typeof exclude === 'string' ||
    exclude instanceof Uint8Array ||
    ArrayBuffer.isView(exclude) ||
    typeof (exclude as Iterable<unknown>)[Symbol.iterator] !== 'function'
  ) {
    throw new RangeError(
      'excludeNullifiers must be an iterable (e.g. Array or Set) of 32-byte Uint8Array or 64-char hex strings',
    );
  }
  const set = new Set<string>();
  let i = 0;
  for (const raw of exclude) {
    if (raw instanceof Uint8Array) {
      if (raw.byteLength !== 32) {
        throw new RangeError(
          `excludeNullifiers[${i}] must be a 32-byte Uint8Array, got ${raw.byteLength} bytes`,
        );
      }
      set.add(bytesToLowerHex32(raw));
    } else if (typeof raw === 'string') {
      const trimmed = raw.trim();
      const body = trimmed.startsWith('0x') || trimmed.startsWith('0X') ? trimmed.slice(2) : trimmed;
      if (!/^[0-9a-fA-F]{64}$/.test(body)) {
        throw new RangeError(
          `excludeNullifiers[${i}] must be a 64-character hex nullifier`,
        );
      }
      set.add(body.toLowerCase());
    } else {
      throw new RangeError(`excludeNullifiers[${i}] must be a 32-byte Uint8Array or 64-char hex string`);
    }
    i += 1;
  }
  return set.size === 0 ? null : set;
}

/**
 * Filter unspent positive-amount notes, deduplicate by `(poolId, laneId, leafIndex)`, drop
 * caller-excluded in-flight nullifiers, and verify single-poolId & single-mint homogeneity so
 * callers can never double-spend a duplicate note, waste slots on 0-amount notes, or mix pools /
 * mints inside a JoinSplit plan.
 */
function normalizeSameMintNotes(
  notes: readonly OwnedNote[],
  excludeNullifiers?: Iterable<string | Uint8Array> | null,
): OwnedNote[] {
  const excluded = normalizeExcludeNullifiers(excludeNullifiers);
  const seen = new Set<string>();
  const out: OwnedNote[] = [];
  let expectedPoolId: number | null = null;
  let expectedMint: Uint8Array | null = null;
  for (const n of notes) {
    if (n.spent || n.amount <= 0n) continue;
    if (excluded !== null && excluded.has(bytesToLowerHex32(n.nullifier))) continue;
    const key = `${n.poolId}:${n.laneId}:${n.leafIndex}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (expectedPoolId === null) {
      expectedPoolId = n.poolId;
    } else if (n.poolId !== expectedPoolId) {
      throw new Error(
        'All notes passed to note selection / spend planning must share the same poolId',
      );
    }
    if (expectedMint === null) {
      expectedMint = n.mint;
    } else if (!sameMintBytes(expectedMint, n.mint)) {
      throw new Error('All notes passed to note selection / spend planning must share the same mint');
    }
    out.push(n);
  }
  return out;
}

function clampBatchPairs(maxPairs: number | undefined): number {
  const n = typeof maxPairs === 'number' && Number.isFinite(maxPairs) ? Math.trunc(maxPairs) : 4;
  return Math.max(1, Math.min(4, n));
}

function isEpochSettled(
  note: OwnedNote,
  stableLaneCounts: readonly bigint[] | null | undefined,
): boolean {
  if (!stableLaneCounts || note.laneId < 0 || note.laneId >= stableLaneCounts.length) {
    return true;
  }
  const stableCount = stableLaneCounts[note.laneId];
  return stableCount !== undefined && note.leafIndex < stableCount;
}

function cmpAsc(a: OwnedNote, b: OwnedNote): number {
  if (a.amount !== b.amount) return a.amount < b.amount ? -1 : 1;
  if (a.leafIndex !== b.leafIndex) return a.leafIndex < b.leafIndex ? -1 : 1;
  return a.laneId - b.laneId;
}

function cmpDesc(a: OwnedNote, b: OwnedNote): number {
  if (a.amount !== b.amount) return a.amount > b.amount ? -1 : 1;
  if (a.leafIndex !== b.leafIndex) return a.leafIndex < b.leafIndex ? -1 : 1;
  return a.laneId - b.laneId;
}

/**
 * Filter unspent notes to a single mint (Base58 pubkey, 64-char hex, or 32-byte Uint8Array).
 * Throws `RangeError` if `mint` is not a valid 32-byte Solana mint pubkey.
 */
export function filterNotesByMint(
  notes: readonly OwnedNote[],
  mint: string | Uint8Array,
): OwnedNote[] {
  let targetBytes: Uint8Array;
  if (typeof mint === 'string') {
    const trimmed = mint.trim();
    const hexBody = trimmed.startsWith('0x') || trimmed.startsWith('0X') ? trimmed.slice(2) : trimmed;
    if (/^[0-9a-fA-F]{64}$/.test(hexBody)) {
      targetBytes = new Uint8Array(32);
      for (let i = 0; i < 32; i++) {
        targetBytes[i] = Number.parseInt(hexBody.slice(i * 2, i * 2 + 2), 16);
      }
    } else {
      try {
        targetBytes = toPubkeyBytes(trimmed);
      } catch (err) {
        throw new RangeError(
          `Invalid mint pubkey "${trimmed}": ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }
  } else {
    try {
      targetBytes = toPubkeyBytes(mint);
    } catch (err) {
      throw new RangeError(
        `Invalid mint bytes: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }
  const target = base58Encode(targetBytes);
  return notes.filter((n) => !n.spent && base58Encode(n.mint) === target);
}

/**
 * Select 1 or 2 same-mint notes covering `requiredAmount` under the requested strategy.
 * Returns `null` when `requiredAmount` exceeds the largest 2-note pair (call `planMultiNoteSpend`
 * to plan 1-tx parallel 2->1 consolidation before spending).
 */
export function selectInputNotes(
  sameMintNotes: readonly OwnedNote[],
  requiredAmount: bigint,
  options: SelectInputNotesOptions = {},
): OwnedNote[] | null {
  if (requiredAmount < 0n) {
    throw new RangeError('requiredAmount must be non-negative');
  }
  const normalized = normalizeSameMintNotes(sameMintNotes, options.excludeNullifiers);
  if (normalized.length === 0) return null;
  const strategy: NoteSelectionStrategy = options.strategy ?? 'privacy_consolidate';

  const asc = [...normalized].sort(cmpAsc);
  const desc = [...normalized].sort(cmpDesc);
  const settledAsc = asc.filter((n) => isEpochSettled(n, options.stableLaneCounts));
  const settledDesc = desc.filter((n) => isEpochSettled(n, options.stableLaneCounts));
  const preferred = options.preferredNote
    ? (normalized.find((n) => sameOwnedNote(n, options.preferredNote!)) ?? null)
    : null;

  if (normalized.length === 1) {
    const only = asc[0]!;
    return requiredAmount <= 0n || only.amount >= requiredAmount ? [only] : null;
  }

  if (strategy === 'economy') {
    if (preferred && (requiredAmount <= 0n || preferred.amount >= requiredAmount)) {
      return [preferred];
    }
    if (requiredAmount <= 0n) return [settledDesc[0] ?? desc[0]!];
    const smallestSettledCovering = settledAsc.find((n) => n.amount >= requiredAmount);
    if (smallestSettledCovering) return [smallestSettledCovering];
    const smallestCovering = asc.find((n) => n.amount >= requiredAmount);
    if (smallestCovering) return [smallestCovering];
    if (preferred) {
      const deficit = requiredAmount - preferred.amount;
      const settledPartner = settledAsc.find(
        (n) => !sameOwnedNote(n, preferred) && n.amount >= deficit,
      );
      if (settledPartner) return [preferred, settledPartner];
      const partner = asc.find((n) => !sameOwnedNote(n, preferred) && n.amount >= deficit);
      if (partner) return [preferred, partner];
    }
    if (
      settledDesc.length >= 2 &&
      settledDesc[0]!.amount + settledDesc[1]!.amount >= requiredAmount
    ) {
      return [settledDesc[0]!, settledDesc[1]!];
    }
    if (desc[0]!.amount + desc[1]!.amount >= requiredAmount) {
      return [desc[0]!, desc[1]!];
    }
    return null;
  }

  if (strategy === 'largest_first') {
    const primary = preferred ?? settledDesc[0] ?? desc[0]!;
    if (requiredAmount <= 0n || primary.amount >= requiredAmount) {
      return [primary];
    }
    const deficit = requiredAmount - primary.amount;
    const othersDesc = desc.filter((n) => !sameOwnedNote(n, primary));
    const settledOthersDesc = settledDesc.filter((n) => !sameOwnedNote(n, primary));
    const partner =
      settledOthersDesc.find((n) => n.amount >= deficit) ??
      othersDesc.find((n) => n.amount >= deficit);
    if (partner) return [primary, partner];
    if (desc[0]!.amount + desc[1]!.amount >= requiredAmount) {
      return [desc[0]!, desc[1]!];
    }
    return null;
  }

  // Default `'privacy_consolidate'`: prefer epoch-settled notes so spends stay in `ROOT_RING_EPOCH`,
  // and opportunistically pair the smallest remaining epoch-settled note for free 2->1 consolidation.
  const primary =
    preferred ??
    (requiredAmount > 0n
      ? (settledAsc.find((n) => n.amount >= requiredAmount) ??
        asc.find((n) => n.amount >= requiredAmount) ??
        settledDesc[0] ??
        desc[0]!)
      : (settledDesc[0] ?? desc[0]!));
  const primarySettled = isEpochSettled(primary, options.stableLaneCounts);
  const othersAsc = asc.filter((n) => !sameOwnedNote(n, primary));
  const settledOthersAsc = settledAsc.filter((n) => !sameOwnedNote(n, primary));

  if (requiredAmount <= 0n || primary.amount >= requiredAmount) {
    const canPairWithoutChangeOverflow = (partner: OwnedNote): boolean => {
      const changeAmount =
        requiredAmount > 0n
          ? primary.amount + partner.amount - requiredAmount
          : primary.amount + partner.amount;
      return changeAmount <= U64_MAX;
    };
    if (settledOthersAsc.length > 0 && canPairWithoutChangeOverflow(settledOthersAsc[0]!)) {
      return [primary, settledOthersAsc[0]!];
    }
    if (!primarySettled && othersAsc.length > 0 && canPairWithoutChangeOverflow(othersAsc[0]!)) {
      return [primary, othersAsc[0]!];
    }
    return [primary];
  }

  const deficit = requiredAmount - primary.amount;
  const bestSettledPartner = settledOthersAsc.find((n) => n.amount >= deficit);
  if (bestSettledPartner) return [primary, bestSettledPartner];
  const bestPartner = othersAsc.find((n) => n.amount >= deficit);
  if (bestPartner) return [primary, bestPartner];

  if (
    settledDesc.length >= 2 &&
    settledDesc[0]!.amount + settledDesc[1]!.amount >= requiredAmount
  ) {
    return [settledDesc[0]!, settledDesc[1]!];
  }
  if (desc[0]!.amount + desc[1]!.amount >= requiredAmount) {
    return [desc[0]!, desc[1]!];
  }
  return null;
}

/**
 * Plan disjoint 2->1 note merge pairs (up to `maxPairs`, default `4` matching a single
 * Solana Transaction v1 `0x81` batch of 4 parallel private `Transact` merges).
 * Pairs smallest/oldest notes first to eliminate UTXO dust fragmentation quickly while skipping
 * any pair whose merged sum would overflow Solana's `u64` note amount ceiling.
 */
export function planConsolidationPairs(
  sameMintNotes: readonly OwnedNote[],
  maxPairs = 4,
  options?: {
    stableLaneCounts?: readonly bigint[] | null;
    excludeNullifiers?: Iterable<string | Uint8Array> | null;
  },
): Array<[OwnedNote, OwnedNote]> {
  const cap = clampBatchPairs(maxPairs);
  const sorted = normalizeSameMintNotes(sameMintNotes, options?.excludeNullifiers).sort((a, b) => {
    const sa = isEpochSettled(a, options?.stableLaneCounts) ? 0 : 1;
    const sb = isEpochSettled(b, options?.stableLaneCounts) ? 0 : 1;
    if (sa !== sb) return sa - sb;
    return cmpAsc(a, b);
  });
  const pairs: Array<[OwnedNote, OwnedNote]> = [];
  let i = 0;
  while (i + 1 < sorted.length && pairs.length < cap) {
    if (sorted[i]!.amount + sorted[i + 1]!.amount <= U64_MAX) {
      pairs.push([sorted[i]!, sorted[i + 1]!]);
      i += 2;
    } else {
      i += 1;
    }
  }
  return pairs;
}

/**
 * Full multi-note spend planner handling single-tx spends, opportunistic 2->1 consolidation,
 * optional per-merge consolidation fees, and fragmented balances spanning >= 3 notes
 * (e.g. `[0.03, 0.02, 0.01]` paying `0.055`).
 */
export function planMultiNoteSpend(
  sameMintNotes: readonly OwnedNote[],
  requiredAmount: bigint,
  options: SelectInputNotesOptions & {
    maxBatchPairs?: number;
    /** Optional per-merge fee deducted from the same mint during each 2->1 consolidation step (default `0n`). */
    consolidationFeePerTx?: bigint;
  } = {},
): MultiNoteSpendPlan {
  if (requiredAmount < 0n) {
    throw new RangeError('requiredAmount must be non-negative');
  }
  const feePerMerge = options.consolidationFeePerTx ?? 0n;
  if (feePerMerge < 0n) {
    throw new RangeError('consolidationFeePerTx must be non-negative');
  }
  const normalized = normalizeSameMintNotes(sameMintNotes, options.excludeNullifiers);
  const totalAvailable = normalized.reduce((sum, n) => sum + n.amount, 0n);
  if (normalized.length === 0 || requiredAmount > totalAvailable) {
    return {
      status: 'insufficient_balance',
      totalAvailable,
      deficit: requiredAmount > totalAvailable ? requiredAmount - totalAvailable : 0n,
    };
  }

  const selected = selectInputNotes(normalized, requiredAmount, options);
  if (selected) {
    const totalInput = selected.reduce((sum, n) => sum + n.amount, 0n);
    const strategy: NoteSelectionStrategy = options.strategy ?? 'privacy_consolidate';
    return {
      status: 'ready',
      inputs: selected,
      totalInput,
      changeAmount: totalInput >= requiredAmount ? totalInput - requiredAmount : 0n,
      omitNf1Recommended: strategy === 'economy' && selected.length === 1,
    };
  }

  const desc = [...normalized].sort(cmpDesc);
  const maxSingleTxAmount = (desc[0]?.amount ?? 0n) + (desc[1]?.amount ?? 0n);
  const maxBatchPairs = clampBatchPairs(options.maxBatchPairs);

  // Pick shortest descending prefix covering `requiredAmount + estMerges * consolidationFeePerTx`.
  let acc = 0n;
  let neededCount = 0;
  for (const n of desc) {
    acc += n.amount;
    neededCount += 1;
    const estMerges = BigInt(Math.max(0, neededCount - 2));
    if (acc >= requiredAmount + estMerges * feePerMerge) break;
  }
  const estMerges = BigInt(Math.max(0, neededCount - 2));
  const totalNeededWithFees = requiredAmount + estMerges * feePerMerge;
  if (acc < totalNeededWithFees) {
    return {
      status: 'insufficient_balance',
      totalAvailable,
      deficit: totalNeededWithFees - acc,
    };
  }

  const mergePool = desc.slice(0, neededCount);
  const mergePairs: Array<[OwnedNote, OwnedNote]> = [];
  let idx = mergePool.length - 1;
  while (idx >= 1 && mergePairs.length < maxBatchPairs) {
    const a = mergePool[idx - 1]!;
    const b = mergePool[idx]!;
    const merged = a.amount + b.amount;
    if (merged > feePerMerge && merged - feePerMerge <= U64_MAX) {
      mergePairs.push([a, b]);
      idx -= 2;
    } else {
      idx -= 1;
    }
  }
  if (mergePairs.length === 0) {
    return {
      status: 'insufficient_balance',
      totalAvailable,
      deficit: requiredAmount > maxSingleTxAmount ? requiredAmount - maxSingleTxAmount : 0n,
    };
  }

  let simulated = mergePool.map((n) => n.amount);
  let roundsNeeded = 0;
  while (simulated.length > 2) {
    simulated.sort((a, b) => (a > b ? -1 : a < b ? 1 : 0));
    if (simulated[0]! + simulated[1]! >= requiredAmount) break;
    roundsNeeded += 1;
    const pairsThisRound = Math.min(maxBatchPairs, Math.floor(simulated.length / 2));
    const next: bigint[] = [];
    const startIdx = simulated.length - pairsThisRound * 2;
    for (let i = 0; i < startIdx; i++) next.push(simulated[i]!);
    for (let i = startIdx; i + 1 < simulated.length; i += 2) {
      const merged = simulated[i]! + simulated[i + 1]!;
      const net = merged > feePerMerge ? merged - feePerMerge : 0n;
      if (net > U64_MAX) {
        return { status: 'insufficient_balance', totalAvailable, deficit: 0n };
      }
      next.push(net);
    }
    simulated = next;
    if (roundsNeeded > 64) break;
  }
  roundsNeeded = Math.max(1, roundsNeeded);

  return {
    status: 'needs_consolidation',
    mergePairs,
    roundsNeeded,
    maxSingleTxAmount,
    totalAvailable,
  };
}
