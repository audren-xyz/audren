import { SUITE_1IN_UNION, SUITE_2IN_UNION, type AssetIdKb, type NoteSelectionSuccess, type ProofSuiteId, type RecoveredNote } from "@audren-xyz/sdk";

/** Counts the nullifier shards a choice of notes would be the first to use, or `undefined` when that is not known. */
export type CountNewShards = (notes: readonly RecoveredNote[]) => number | undefined;

/** What a quote was given for: the proof suite and the nullifier shards the payment opens. */
interface QuoteKind {
  suiteId: ProofSuiteId;
  newImtShards: number | undefined;
}

/** A quote with the notes it was given for. */
export interface QuotedNotes<Q> extends QuoteKind {
  spends: readonly RecoveredNote[];
  quote: Q;
  fee: bigint;
}

type Answer<Q> = { quote: Q; fee: bigint } | { refused: unknown };

interface Choice {
  spends: RecoveredNote[];
  value: bigint;
}

/** What the given notes hold together. */
export const totalOf = (notes: readonly RecoveredNote[]): bigint => notes.reduce((sum, n) => sum + n.amount, 0n);

/** An asset's notes that hold anything, smallest first; equal amounts in ledger order. */
export function notesOfAsset(notes: readonly RecoveredNote[], assetId: AssetIdKb): RecoveredNote[] {
  return notes
    .filter((n) => n.amount > 0n && n.assetId[0] === assetId[0] && n.assetId[1] === assetId[1])
    .sort((a, b) => (a.amount < b.amount ? -1 : a.amount > b.amount ? 1 : a.globalPos - b.globalPos));
}

/** The asset's largest notes, at most two, the larger one first. */
export function largestTwoNotes(notes: readonly RecoveredNote[], assetId: AssetIdKb): RecoveredNote[] {
  return notesOfAsset(notes, assetId)
    .sort((a, b) => (a.amount !== b.amount ? (b.amount > a.amount ? 1 : -1) : a.globalPos - b.globalPos))
    .slice(0, 2);
}

/** What the two largest of one asset's notes hold together: the most that one proof can spend. */
export function largestTwoTotal(notes: readonly RecoveredNote[]): bigint {
  return notes.length === 0 ? 0n : totalOf(largestTwoNotes(notes, notes[0].assetId));
}

/** One or two chosen notes as the selection a payment of `gross` (amount plus fee) makes. */
export function selectionOf(spends: readonly RecoveredNote[], gross: bigint): NoteSelectionSuccess {
  const totalSelected = totalOf(spends);
  if (spends.length < 1 || spends.length > 2 || totalSelected < gross) throw new RangeError("The chosen notes do not cover the payment.");
  return {
    ok: true,
    selected: [...spends] as [RecoveredNote] | [RecoveredNote, RecoveredNote],
    totalSelected,
    change: totalSelected - gross,
    exactMatch: totalSelected === gross,
  };
}

/** Calls `visit` with every choice of one note, or of two (the larger first). */
function eachChoice(notes: readonly RecoveredNote[], size: 1 | 2, visit: (total: bigint, choice: () => RecoveredNote[]) => void): void {
  for (let i = 0; i < notes.length; i++) {
    if (size === 1) {
      visit(notes[i].amount, () => [notes[i]]);
      continue;
    }
    for (let j = i + 1; j < notes.length; j++) visit(notes[i].amount + notes[j].amount, () => [notes[j], notes[i]]);
  }
}

/** A refusal that concerns this kind of payment only: another choice of notes may still be accepted. */
export function refusesThisKind(err: unknown): boolean {
  const code = (err as { code?: unknown } | null)?.code;
  return code === "DAILY_BUDGET_REACHED" || code === "TX_TOO_LARGE";
}

/**
 * The quotes of one payment while its notes are being chosen. The fee depends on how many notes are spent
 * and how many nullifier shards they open, and which notes cover the payment depends on the fee. Every
 * choice is therefore judged by the quote of its own kind, each kind is asked for once, and a result
 * always pairs a quote with notes it was given for.
 *
 * All methods take the notes of one asset, as `notesOfAsset` returns them.
 */
export class NoteQuotes<Q> {
  private readonly answers = new Map<string, Answer<Q>>();

  constructor(
    private readonly source: {
      countNewShards?: CountNewShards;
      fetchQuote: (suiteId: ProofSuiteId, newImtShards: number | undefined) => Promise<Q>;
      feeOf: (quote: Q) => bigint;
    },
  ) {}

  private kindOf(spends: readonly RecoveredNote[]): QuoteKind {
    return { suiteId: spends.length === 2 ? SUITE_2IN_UNION : SUITE_1IN_UNION, newImtShards: this.source.countNewShards?.(spends) };
  }

  private known(spends: readonly RecoveredNote[]): Answer<Q> | undefined {
    const { suiteId, newImtShards } = this.kindOf(spends);
    return this.answers.get(`${suiteId}|${newImtShards}`);
  }

  private async answerFor(spends: readonly RecoveredNote[]): Promise<Answer<Q>> {
    const known = this.known(spends);
    if (known) return known;
    const { suiteId, newImtShards } = this.kindOf(spends);
    let answer: Answer<Q>;
    try {
      const quote = await this.source.fetchQuote(suiteId, newImtShards);
      answer = { quote, fee: this.source.feeOf(quote) };
    } catch (err) {
      if (!refusesThisKind(err)) throw err;
      answer = { refused: err };
    }
    this.answers.set(`${suiteId}|${newImtShards}`, answer);
    return answer;
  }

  /** The quote for exactly these notes. */
  async quoteFor(spends: readonly RecoveredNote[]): Promise<QuotedNotes<Q>> {
    const answer = await this.answerFor(spends);
    if ("refused" in answer) throw answer.refused;
    return { ...this.kindOf(spends), spends, ...answer };
  }

  /** The smallest choice that may pay `amount` and its own fee: a kind with no quote yet counts as free. */
  private smallest(notes: readonly RecoveredNote[], size: 1 | 2, amount: bigint): Choice | null {
    const best: { choice: Choice | null } = { choice: null };
    eachChoice(notes, size, (total, choice) => {
      if (total < amount || (best.choice && total >= best.choice.value)) return;
      const spends = choice();
      const known = this.known(spends);
      if (known && ("refused" in known || total < amount + known.fee)) return;
      best.choice = { spends, value: total };
    });
    return best.choice;
  }

  /** The choice that may leave the most after its own fee: a kind with no quote yet counts as free. */
  private largest(notes: readonly RecoveredNote[], size: 1 | 2): Choice | null {
    const best: { choice: Choice | null } = { choice: null };
    eachChoice(notes, size, (total, choice) => {
      if (total <= (best.choice?.value ?? 0n)) return;
      const spends = choice();
      const known = this.known(spends);
      if (known && "refused" in known) return;
      const value = known ? total - known.fee : total;
      if (value > (best.choice?.value ?? 0n)) best.choice = { spends, value };
    });
    return best.choice;
  }

  /** The smallest one note, else the smallest two, that pay `amount` and their own fee; `null` when none do. */
  async cover(notes: readonly RecoveredNote[], amount: bigint): Promise<QuotedNotes<Q> | null> {
    let refused: { error: unknown } | null = null;
    for (const size of [1, 2] as const) {
      for (;;) {
        const smallest = this.smallest(notes, size, amount);
        if (!smallest) break;
        const answer = await this.answerFor(smallest.spends);
        if ("refused" in answer) refused ??= { error: answer.refused };
        else if (smallest.value >= amount + answer.fee) return this.quoteFor(smallest.spends);
      }
    }
    if (refused) throw refused.error;
    return null;
  }

  /** One or two notes that are exactly `amount` plus their own fee (of at most `maxFee`, if given); `null` when there are none. */
  async exact(notes: readonly RecoveredNote[], amount: bigint, maxFee?: bigint): Promise<QuotedNotes<Q> | null> {
    for (;;) {
      const found: { match: RecoveredNote[] | null; unasked: RecoveredNote[] | null } = { match: null, unasked: null };
      for (const size of [1, 2] as const) {
        eachChoice(notes, size, (total, choice) => {
          if (found.match || total < amount || (maxFee !== undefined && total > amount + maxFee)) return;
          const spends = choice();
          const known = this.known(spends);
          if (!known) found.unasked ??= spends;
          else if (!("refused" in known) && total === amount + known.fee) found.match = spends;
        });
      }
      if (found.match) return this.quoteFor(found.match);
      if (!found.unasked) return null;
      await this.answerFor(found.unasked);
    }
  }

  /** One or two notes worth exactly `amount`, the choice with the lowest fee; `null` when no such notes are worth more than their fee. */
  async wholes(notes: readonly RecoveredNote[], amount: bigint): Promise<QuotedNotes<Q> | null> {
    const byKind = new Map<string, RecoveredNote[]>();
    for (const size of [1, 2] as const) {
      eachChoice(notes, size, (total, choice) => {
        if (total !== amount) return;
        const spends = choice();
        const { suiteId, newImtShards } = this.kindOf(spends);
        const kind = `${suiteId}|${newImtShards}`;
        if (!byKind.has(kind)) byKind.set(kind, spends);
      });
    }
    let refused: { error: unknown } | null = null;
    let best: { spends: RecoveredNote[]; fee: bigint } | null = null;
    for (const spends of byKind.values()) {
      const answer = await this.answerFor(spends);
      if ("refused" in answer) refused ??= { error: answer.refused };
      else if (answer.fee < (best?.fee ?? amount)) best = { spends, fee: answer.fee };
    }
    if (best) return this.quoteFor(best.spends);
    if (refused) throw refused.error;
    return null;
  }

  /** The one or two notes that pay the most after their own fee; `null` when no choice is worth more than its fee. */
  async most(notes: readonly RecoveredNote[]): Promise<QuotedNotes<Q> | null> {
    let refused: { error: unknown } | null = null;
    for (;;) {
      const one = this.largest(notes, 1);
      const two = this.largest(notes, 2);
      const best = two && (!one || two.value >= one.value) ? two : one;
      if (!best) {
        if (refused) throw refused.error;
        return null;
      }
      if (this.known(best.spends)) return this.quoteFor(best.spends);
      const answer = await this.answerFor(best.spends);
      if ("refused" in answer) refused ??= { error: answer.refused };
    }
  }
}

/**
 * Chooses the notes that pay `amount`. A payment that spends its notes whole creates no change, takes
 * less ledger space and costs less than one that leaves change, so the two are quoted apart: notes that
 * are exactly the amount plus the fee without change come first, then the smallest that cover the amount
 * plus the fee with change. A gateway that refuses one of the two leaves the other. `null` when nothing
 * covers the payment.
 */
export async function quotePayment<Q>(
  notes: readonly RecoveredNote[],
  amount: bigint,
  quotes: { whole: NoteQuotes<Q>; withChange: NoteQuotes<Q> },
): Promise<(QuotedNotes<Q> & { whole: boolean }) | null> {
  let covered: QuotedNotes<Q> | null = null;
  let refused: { error: unknown } | null = null;
  try {
    covered = await quotes.withChange.cover(notes, amount);
  } catch (err) {
    if (!refusesThisKind(err)) throw err;
    refused = { error: err };
  }
  const exact = await quotes.whole.exact(notes, amount, covered?.fee);
  if (exact) return { ...exact, whole: true };
  if (refused) throw refused.error;
  return covered && { ...covered, whole: false };
}
