import { base58Encode, toPubkeyBytes } from './pda.js';
import type { OwnedNote } from './store.js';

/**
 * Unopinionated UTXO note selection & multi-note consolidation planner for Audren v2 wallets.
 *
 * Low-level callers can always pick any 1 or 2 `OwnedNote`s manually and pass them directly
 * to `buildTransactInstruction` / `buildExecViaEscrowInstruction`. Higher-level wallets can
 * compose `selectInputNotes`, `planConsolidationPairs`, and `planMultiNoteSpend` to handle
 * fragmented balances naturally with zero duplicate wallet-side logic.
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
  /** Optional `TreeStateHeader.stableBundleIndex` to prefer epoch-settled notes over fresh slot-ring notes. */
  stableBundleIndex?: bigint | null;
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
      /** Up to `maxBatchPairs` (default 2, or 1 when paid cm2 consolidation fees apply) disjoint 2->1 pairs ready for 1 Solana Transaction v1 merge batch. */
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
  return (
    a.poolId === b.poolId &&
    a.bundleIndex === b.bundleIndex &&
    a.slotInBundle === b.slotInBundle &&
    sameMintBytes(a.commitment, b.commitment) &&
    sameMintBytes(a.nullifier, b.nullifier)
  );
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
        throw new RangeError(`excludeNullifiers[${i}] must be a 64-character hex nullifier`);
      }
      set.add(body.toLowerCase());
    } else {
      throw new RangeError(
        `excludeNullifiers[${i}] must be a 32-byte Uint8Array or 64-char hex string`,
      );
    }
    i += 1;
  }
  return set.size === 0 ? null : set;
}

/**
 * Filter unspent positive-amount notes, deduplicate by `(poolId, bundleIndex, slotInBundle)`, drop
 * caller-excluded in-flight nullifiers, and verify single-poolId & single-mint homogeneity.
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
    if (n.spent || !n.authenticated || n.amount <= 0n) continue;
    if (excluded !== null && excluded.has(bytesToLowerHex32(n.nullifier))) continue;
    const key = `${n.poolId}:${n.bundleIndex}:${n.slotInBundle}`;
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

function clampBatchPairs(maxPairs: number | undefined, feePerMerge = 0n): number {
  const maxAllowed = feePerMerge > 0n ? 1 : 2;
  const n = typeof maxPairs === 'number' && Number.isFinite(maxPairs) ? Math.trunc(maxPairs) : maxAllowed;
  return Math.max(1, Math.min(maxAllowed, n));
}

function isEpochSettled(note: OwnedNote, stableBundleIndex: bigint | null | undefined): boolean {
  if (stableBundleIndex === null || stableBundleIndex === undefined) {
    return true;
  }
  return note.bundleIndex < stableBundleIndex;
}

function cmpAsc(a: OwnedNote, b: OwnedNote): number {
  if (a.amount !== b.amount) return a.amount < b.amount ? -1 : 1;
  if (a.bundleIndex !== b.bundleIndex) return a.bundleIndex < b.bundleIndex ? -1 : 1;
  return a.slotInBundle - b.slotInBundle;
}

function cmpDesc(a: OwnedNote, b: OwnedNote): number {
  if (a.amount !== b.amount) return a.amount > b.amount ? -1 : 1;
  if (a.bundleIndex !== b.bundleIndex) return a.bundleIndex < b.bundleIndex ? -1 : 1;
  return a.slotInBundle - b.slotInBundle;
}

/**
 * O(N) two-pointer exact 2-note match on an ascending-sorted note array.
 * Returns `[larger, smaller]` whose amounts sum to `target` exactly, or `null` if none exists.
 */
function findExactNotePair(
  sortedAsc: readonly OwnedNote[],
  target: bigint,
): [OwnedNote, OwnedNote] | null {
  let l = 0;
  let r = sortedAsc.length - 1;
  while (l < r) {
    const sum = sortedAsc[l]!.amount + sortedAsc[r]!.amount;
    if (sum === target) {
      return [sortedAsc[r]!, sortedAsc[l]!];
    }
    if (sum < target) {
      l += 1;
    } else {
      r -= 1;
    }
  }
  return null;
}

/**
 * Filter unspent notes to a single mint (Base58 pubkey, 64-char hex, or 32-byte Uint8Array).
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
  const settledAsc = asc.filter((n) => isEpochSettled(n, options.stableBundleIndex));
  const settledDesc = desc.filter((n) => isEpochSettled(n, options.stableBundleIndex));
  const preferred = options.preferredNote
    ? (normalized.find((n) => sameOwnedNote(n, options.preferredNote!)) ?? null)
    : null;
  if (options.preferredNote && !preferred) {
    return null;
  }

  if (normalized.length === 1) {
    const only = asc[0]!;
    return requiredAmount <= 0n || only.amount >= requiredAmount ? [only] : null;
  }

  if (strategy === 'economy') {
    if (preferred) {
      if (requiredAmount <= 0n || preferred.amount >= requiredAmount) {
        return [preferred];
      }
      const deficit = requiredAmount - preferred.amount;
      const settledPartner = settledAsc.find(
        (n) => !sameOwnedNote(n, preferred) && n.amount >= deficit,
      );
      if (settledPartner) return [preferred, settledPartner];
      const partner = asc.find((n) => !sameOwnedNote(n, preferred) && n.amount >= deficit);
      if (partner) return [preferred, partner];
      return null;
    }
    if (requiredAmount <= 0n) return [settledDesc[0] ?? desc[0]!];
    // 1. Exact single-note zero-change match (1 nullifier, 1 output, zero change)
    const exactSettledSingle = settledAsc.find((n) => n.amount === requiredAmount);
    if (exactSettledSingle) return [exactSettledSingle];
    const exactSingle = asc.find((n) => n.amount === requiredAmount);
    if (exactSingle) return [exactSingle];
    // 2. Exact 2-note zero-change match (2 nullifiers, 1 output, zero change — avoids creating
    //    change and saves the 2nd output fee, preventing false AMOUNT_TOO_SMALL rejections).
    const exactSettledPair = findExactNotePair(settledAsc, requiredAmount);
    if (exactSettledPair) return exactSettledPair;
    const exactPair = findExactNotePair(asc, requiredAmount);
    if (exactPair) return exactPair;
    // 3. Smallest single covering note (1 nullifier, 2 outputs)
    const smallestSettledCovering = settledAsc.find((n) => n.amount >= requiredAmount);
    if (smallestSettledCovering) return [smallestSettledCovering];
    const smallestCovering = asc.find((n) => n.amount >= requiredAmount);
    if (smallestCovering) return [smallestCovering];
    // 4. 2-note covering pair: largest primary + smallest partner covering the deficit
    if (
      settledDesc.length >= 2 &&
      settledDesc[0]!.amount + settledDesc[1]!.amount >= requiredAmount
    ) {
      const primary = settledDesc[0]!;
      const deficit = requiredAmount - primary.amount;
      const partner = settledAsc.find((n) => !sameOwnedNote(n, primary) && n.amount >= deficit);
      return [primary, partner ?? settledDesc[1]!];
    }
    if (desc[0]!.amount + desc[1]!.amount >= requiredAmount) {
      const primary = desc[0]!;
      const deficit = requiredAmount - primary.amount;
      const partner = asc.find((n) => !sameOwnedNote(n, primary) && n.amount >= deficit);
      return [primary, partner ?? desc[1]!];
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
    if (preferred) return null;
    if (desc[0]!.amount + desc[1]!.amount >= requiredAmount) {
      return [desc[0]!, desc[1]!];
    }
    return null;
  }

  // In `privacy_consolidate` mode, an exact 2-note zero-change pair achieves maximum UTXO
  // consolidation (`2 -> 0`, net `-2` notes) and avoids a 2nd output fee / change UTXO.
  if (!preferred && requiredAmount > 0n) {
    const exactSettledPair = findExactNotePair(settledAsc, requiredAmount);
    if (exactSettledPair) return exactSettledPair;
    const exactPair = findExactNotePair(asc, requiredAmount);
    if (exactPair) return exactPair;
  }

  const primary =
    preferred ??
    (requiredAmount > 0n
      ? (settledAsc.find((n) => n.amount >= requiredAmount) ??
        asc.find((n) => n.amount >= requiredAmount) ??
        settledDesc[0] ??
        desc[0]!)
      : (settledDesc[0] ?? desc[0]!));
  const primarySettled = isEpochSettled(primary, options.stableBundleIndex);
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

  if (preferred) return null;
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
 * Plan disjoint 2->1 note merge pairs (up to `maxPairs`, default `2`, matching Gateway/Relay `MAX_BATCH_SIZE = 2`).
 */
export function planConsolidationPairs(
  sameMintNotes: readonly OwnedNote[],
  maxPairs = 2,
  options?: {
    stableBundleIndex?: bigint | null;
    excludeNullifiers?: Iterable<string | Uint8Array> | null;
  },
): Array<[OwnedNote, OwnedNote]> {
  const cap = clampBatchPairs(maxPairs);
  const sorted = normalizeSameMintNotes(sameMintNotes, options?.excludeNullifiers).sort((a, b) => {
    const sa = isEpochSettled(a, options?.stableBundleIndex) ? 0 : 1;
    const sb = isEpochSettled(b, options?.stableBundleIndex) ? 0 : 1;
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
 * optional per-merge consolidation fees, and fragmented balances spanning >= 3 notes.
 */
function maxAttainableNetAmount(
  normalized: readonly OwnedNote[],
  preferred: OwnedNote | null,
  feePerMerge: bigint,
): bigint {
  if (preferred) {
    const othersDesc = normalized
      .filter((n) => !sameOwnedNote(n, preferred))
      .sort(cmpDesc);
    let best = preferred.amount;
    let accOthers = 0n;
    for (let i = 0; i < othersDesc.length; i++) {
      const n = othersDesc[i]!;
      accOthers += n.amount;
      const k = i + 1;
      if (k === 1) {
        const cand = preferred.amount + accOthers;
        if (cand > best) best = cand;
      } else {
        const fees = BigInt(k - 1) * feePerMerge;
        if (accOthers > fees && n.amount > feePerMerge) {
          const mergedOther = accOthers - fees > U64_MAX ? U64_MAX : accOthers - fees;
          const cand = preferred.amount + mergedOther;
          if (cand > best) best = cand;
        } else {
          break;
        }
      }
    }
    return best;
  }

  const desc = [...normalized].sort(cmpDesc);
  let best = 0n;
  let acc = 0n;
  const maxTwoNotes = U64_MAX * 2n;
  for (let i = 0; i < desc.length; i++) {
    const n = desc[i]!;
    acc += n.amount;
    const k = i + 1;
    if (k <= 2) {
      if (acc > best) best = acc;
    } else {
      const fees = BigInt(k - 2) * feePerMerge;
      if (acc > fees && n.amount > feePerMerge) {
        const net = acc - fees > maxTwoNotes ? maxTwoNotes : acc - fees;
        if (net > best) best = net;
      } else {
        break;
      }
    }
  }
  return best;
}

export function planMultiNoteSpend(
  sameMintNotes: readonly OwnedNote[],
  requiredAmount: bigint,
  options: SelectInputNotesOptions & {
    maxBatchPairs?: number;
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

  const preferred = options.preferredNote
    ? (normalized.find((n) => sameOwnedNote(n, options.preferredNote!)) ?? null)
    : null;
  if (options.preferredNote && !preferred) {
    return {
      status: 'insufficient_balance',
      totalAvailable,
      deficit: requiredAmount,
    };
  }

  const maxAttainable = maxAttainableNetAmount(normalized, preferred, feePerMerge);
  const exactDeficit = requiredAmount > maxAttainable ? requiredAmount - maxAttainable : 0n;

  if (normalized.length === 0 || requiredAmount > totalAvailable) {
    return {
      status: 'insufficient_balance',
      totalAvailable,
      deficit: exactDeficit,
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

  const maxBatchPairs = clampBatchPairs(options.maxBatchPairs, feePerMerge);

  if (preferred) {
    const othersDesc = normalized
      .filter((n) => !sameOwnedNote(n, preferred))
      .sort(cmpDesc);
    const maxSingleTxAmount = preferred.amount + (othersDesc[0]?.amount ?? 0n);
    if (othersDesc.length < 2) {
      return {
        status: 'insufficient_balance',
        totalAvailable,
        deficit: exactDeficit,
      };
    }

    let accOthers = 0n;
    let neededOthersCount = 0;
    for (const n of othersDesc) {
      accOthers += n.amount;
      neededOthersCount += 1;
      const estMerges = BigInt(Math.max(0, neededOthersCount - 1));
      if (neededOthersCount >= 2 && preferred.amount + accOthers >= requiredAmount + estMerges * feePerMerge) {
        break;
      }
    }
    const estMerges = BigInt(Math.max(0, neededOthersCount - 1));
    const totalNeededWithFees = requiredAmount + estMerges * feePerMerge;
    if (neededOthersCount < 2 || preferred.amount + accOthers < totalNeededWithFees) {
      return {
        status: 'insufficient_balance',
        totalAvailable,
        deficit: exactDeficit,
      };
    }

    const mergePool = othersDesc.slice(0, neededOthersCount);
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
        deficit: exactDeficit,
      };
    }

    let simOthers = mergePool.map((n) => n.amount);
    let roundsNeeded = 0;
    const maxSimRounds = mergePool.length;
    while (simOthers.length > 1 && roundsNeeded < maxSimRounds) {
      simOthers.sort((a, b) => (a > b ? -1 : a < b ? 1 : 0));
      if (preferred.amount + simOthers[0]! >= requiredAmount) break;
      roundsNeeded += 1;
      const pairsThisRound = Math.min(maxBatchPairs, Math.floor(simOthers.length / 2));
      const next: bigint[] = [];
      const startIdx = simOthers.length - pairsThisRound * 2;
      for (let i = 0; i < startIdx; i++) next.push(simOthers[i]!);
      for (let i = startIdx; i + 1 < simOthers.length; i += 2) {
        const merged = simOthers[i]! + simOthers[i + 1]!;
        if (merged <= feePerMerge) {
          return {
            status: 'insufficient_balance',
            totalAvailable,
            deficit: exactDeficit,
          };
        }
        const net = merged - feePerMerge;
        if (net > U64_MAX) {
          return { status: 'insufficient_balance', totalAvailable, deficit: exactDeficit };
        }
        next.push(net);
      }
      simOthers = next;
    }
    simOthers.sort((a, b) => (a > b ? -1 : a < b ? 1 : 0));
    if (simOthers.length === 0 || preferred.amount + simOthers[0]! < requiredAmount || roundsNeeded === 0) {
      return {
        status: 'insufficient_balance',
        totalAvailable,
        deficit: exactDeficit,
      };
    }

    return {
      status: 'needs_consolidation',
      mergePairs,
      roundsNeeded,
      maxSingleTxAmount,
      totalAvailable,
    };
  }

  const desc = [...normalized].sort(cmpDesc);
  const maxSingleTxAmount = (desc[0]?.amount ?? 0n) + (desc[1]?.amount ?? 0n);

  let acc = 0n;
  let neededCount = 0;
  for (const n of desc) {
    acc += n.amount;
    neededCount += 1;
    const estMerges = BigInt(Math.max(0, neededCount - 2));
    if (neededCount >= 3 && acc >= requiredAmount + estMerges * feePerMerge) break;
  }
  const estMerges = BigInt(Math.max(0, neededCount - 2));
  const totalNeededWithFees = requiredAmount + estMerges * feePerMerge;
  if (neededCount < 3 || acc < totalNeededWithFees) {
    return {
      status: 'insufficient_balance',
      totalAvailable,
      deficit: exactDeficit,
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
      deficit: exactDeficit,
    };
  }

  let simulated = mergePool.map((n) => n.amount);
  let roundsNeeded = 0;
  const maxSimRounds = mergePool.length;
  while (simulated.length > 2 && roundsNeeded < maxSimRounds) {
    simulated.sort((a, b) => (a > b ? -1 : a < b ? 1 : 0));
    if (simulated[0]! + simulated[1]! >= requiredAmount) break;
    roundsNeeded += 1;
    const pairsThisRound = Math.min(maxBatchPairs, Math.floor(simulated.length / 2));
    const next: bigint[] = [];
    const startIdx = simulated.length - pairsThisRound * 2;
    for (let i = 0; i < startIdx; i++) next.push(simulated[i]!);
    for (let i = startIdx; i + 1 < simulated.length; i += 2) {
      const merged = simulated[i]! + simulated[i + 1]!;
      if (merged <= feePerMerge) {
        return {
          status: 'insufficient_balance',
          totalAvailable,
          deficit: exactDeficit,
        };
      }
      const net = merged - feePerMerge;
      if (net > U64_MAX) {
        return { status: 'insufficient_balance', totalAvailable, deficit: exactDeficit };
      }
      next.push(net);
    }
    simulated = next;
  }
  simulated.sort((a, b) => (a > b ? -1 : a < b ? 1 : 0));
  if (simulated.length < 2 || simulated[0]! + simulated[1]! < requiredAmount || roundsNeeded === 0) {
    return {
      status: 'insufficient_balance',
      totalAvailable,
      deficit: exactDeficit,
    };
  }

  return {
    status: 'needs_consolidation',
    mergePairs,
    roundsNeeded,
    maxSingleTxAmount,
    totalAvailable,
  };
}
