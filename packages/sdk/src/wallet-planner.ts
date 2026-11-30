import { base58Encode } from './pda.js';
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
  /** Shorthand alias: `economyMode: true` maps to `strategy: 'economy'` when `strategy` is omitted. */
  economyMode?: boolean;
  /** Optional caller-pinned primary note (must exist in `sameMintNotes`). */
  preferredNote?: OwnedNote | null;
  /** Optional `GlobalRootHistory.stableLaneCounts` to prefer epoch-settled notes over fresh slot-ring notes. */
  stableLaneCounts?: readonly bigint[] | null;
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

function sameOwnedNote(a: OwnedNote, b: OwnedNote): boolean {
  return a.poolId === b.poolId && a.laneId === b.laneId && a.leafIndex === b.leafIndex;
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
 * Filter unspent notes to a single base58 mint string (or 32-byte mint array).
 */
export function filterNotesByMint(
  notes: readonly OwnedNote[],
  mint: string | Uint8Array,
): OwnedNote[] {
  const target = typeof mint === 'string' ? mint : base58Encode(mint);
  return notes.filter((n) => base58Encode(n.mint) === target);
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
  if (sameMintNotes.length === 0) return null;
  const strategy: NoteSelectionStrategy =
    options.strategy ?? (options.economyMode ? 'economy' : 'privacy_consolidate');

  const asc = [...sameMintNotes].sort(cmpAsc);
  const desc = [...sameMintNotes].sort(cmpDesc);
  const settledAsc = asc.filter((n) => isEpochSettled(n, options.stableLaneCounts));
  const settledDesc = desc.filter((n) => isEpochSettled(n, options.stableLaneCounts));
  const preferred =
    options.preferredNote && sameMintNotes.some((n) => sameOwnedNote(n, options.preferredNote!))
      ? options.preferredNote
      : null;

  if (sameMintNotes.length === 1) {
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
    if (settledOthersAsc.length > 0) {
      return [primary, settledOthersAsc[0]!];
    }
    return primarySettled ? [primary] : [primary, othersAsc[0]!];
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
 * Pairs smallest/oldest notes first to eliminate UTXO dust fragmentation quickly.
 */
export function planConsolidationPairs(
  sameMintNotes: readonly OwnedNote[],
  maxPairs = 4,
  options?: { stableLaneCounts?: readonly bigint[] | null },
): Array<[OwnedNote, OwnedNote]> {
  const cap = Math.max(1, Math.min(4, Math.trunc(maxPairs)));
  const sorted = [...sameMintNotes].sort((a, b) => {
    const sa = isEpochSettled(a, options?.stableLaneCounts) ? 0 : 1;
    const sb = isEpochSettled(b, options?.stableLaneCounts) ? 0 : 1;
    if (sa !== sb) return sa - sb;
    return cmpAsc(a, b);
  });
  const pairs: Array<[OwnedNote, OwnedNote]> = [];
  for (let i = 0; i + 1 < sorted.length && pairs.length < cap; i += 2) {
    pairs.push([sorted[i]!, sorted[i + 1]!]);
  }
  return pairs;
}

/**
 * Full multi-note spend planner handling single-tx spends, opportunistic 2->1 consolidation,
 * and fragmented balances spanning >= 3 notes (e.g. `[0.03, 0.02, 0.01]` paying `0.055`).
 */
export function planMultiNoteSpend(
  sameMintNotes: readonly OwnedNote[],
  requiredAmount: bigint,
  options: SelectInputNotesOptions & { maxBatchPairs?: number } = {},
): MultiNoteSpendPlan {
  const totalAvailable = sameMintNotes.reduce((sum, n) => sum + n.amount, 0n);
  if (requiredAmount > totalAvailable) {
    return {
      status: 'insufficient_balance',
      totalAvailable,
      deficit: requiredAmount - totalAvailable,
    };
  }

  const selected = selectInputNotes(sameMintNotes, requiredAmount, options);
  if (selected) {
    const totalInput = selected.reduce((sum, n) => sum + n.amount, 0n);
    const strategy: NoteSelectionStrategy =
      options.strategy ?? (options.economyMode ? 'economy' : 'privacy_consolidate');
    return {
      status: 'ready',
      inputs: selected,
      totalInput,
      changeAmount: totalInput >= requiredAmount ? totalInput - requiredAmount : 0n,
      omitNf1Recommended: strategy === 'economy' && selected.length === 1,
    };
  }

  // Required amount is <= totalAvailable, but spans >= 3 notes.
  // Plan 2->1 parallel merges (pairing largest/necessary notes so the resulting top-2 pair covers
  // `requiredAmount` in the fewest possible rounds!).
  const desc = [...sameMintNotes].sort(cmpDesc);
  const maxSingleTxAmount = (desc[0]?.amount ?? 0n) + (desc[1]?.amount ?? 0n);
  const maxBatchPairs = Math.max(1, Math.min(4, Math.trunc(options.maxBatchPairs ?? 4)));

  // Pick the shortest prefix of descending notes whose sum >= requiredAmount, then pair them
  // (up to `maxBatchPairs` pairs per Tx v1) so 1 consolidation tx unlocks the target spend directly!
  let acc = 0n;
  let neededCount = 0;
  for (const n of desc) {
    acc += n.amount;
    neededCount += 1;
    if (acc >= requiredAmount) break;
  }
  // If neededCount is odd (e.g. 3 notes: [0.03, 0.02, 0.01] for 0.055), merge the 2 smallest of the
  // needed prefix ([0.02, 0.01] -> 0.03) leaving [0.03, 0.03] -> 1 single merge unlocks 0.06!
  const mergePool = desc.slice(0, neededCount);
  const mergePairs: Array<[OwnedNote, OwnedNote]> = [];
  let idx = mergePool.length - 1;
  while (idx >= 1 && mergePairs.length < maxBatchPairs) {
    mergePairs.push([mergePool[idx - 1]!, mergePool[idx]!]);
    idx -= 2;
  }
  // Estimate rounds needed by simulating pairing merges of size `maxBatchPairs` per tx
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
      next.push(simulated[i]! + simulated[i + 1]!);
    }
    simulated = next;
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
