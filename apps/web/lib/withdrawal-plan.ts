import {
  ASSET_KIND,
  CARD_MAX_TAPS,
  DEFAULT_PROGRAM_ID,
  PAUSE_STATE,
  PqSpendingCard,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  WSOL_MINT,
  bytesEqual,
  cardAtaPda,
  cardPda,
  compileLegacyMessage,
  computeCardConfigHash,
  computeToken2022TransferFee,
  deriveAssetId,
  deriveCardSeedsFromMaster,
  formatTokenAmount,
  matchesDerivedCardId,
  parseTokenAmount,
  parseU64Decimal,
  pubkeyBytes,
  selectSpendableNotes,
  type AssetIdKb,
  type GatewayQuoteRequest,
  type AudrenLedgerState,
  type NoteSelectionResult,
  type ParsedCardAccount,
  type ProofSuiteId,
  type RecoveredNote,
  type SolanaInstruction,
} from "@audren-xyz/sdk";
import { NoteQuotes, largestTwoNotes, largestTwoTotal, notesOfAsset, quotePayment, refusesThisKind, selectionOf, totalOf, type CountNewShards, type QuotedNotes } from "./note-quotes";
import { hasOriginWebLocks, runExclusive } from "./named-lock";

type ResolvedWithdrawalRoute =
  | "full_exit"
  | "partial_spend_payout"
  | "blocked"
  | "insufficient_balance"
  | "consolidate_first";

interface PaymentPlan {
  route: ResolvedWithdrawalRoute;
  selection: NoteSelectionResult;
  summary: string;
}

/** The route of a payout without a relay fee: the wallet pays the network itself, or the pool is paused. */
function planWithoutFee(selection: NoteSelectionResult, poolPauseState: number): PaymentPlan {
  if (poolPauseState >= PAUSE_STATE.HARD) {
    return {
      route: "blocked",
      selection,
      summary: "The pool is paused, so withdrawals are closed for now. Your notes stay yours and can be withdrawn once the pool reopens.",
    };
  }
  return selection.ok && selection.exactMatch ? grossExitPlan(selection) : planWithFee(selection, poolPauseState);
}

/** The amount is exactly one or two notes: they leave as a whole and the fee comes out of the payout. */
function grossExitPlan(selection: NoteSelectionResult): PaymentPlan {
  return {
    route: "full_exit",
    selection,
    summary: "Whole notes leave your Vault, so no private change is created. This also works during a Soft Pause, within the token’s withdrawal cap.",
  };
}

/** The route of a payout whose fee is paid on top, for the notes chosen to cover amount plus fee. */
function planWithFee(withFeeSel: NoteSelectionResult, poolPauseState: number): PaymentPlan {
  if (withFeeSel.ok) {
    if (withFeeSel.exactMatch) {
      return {
        route: "full_exit",
        selection: withFeeSel,
        summary: "Your notes cover the amount and the fee exactly, so no private change is created.",
      };
    }
    if (poolPauseState === PAUSE_STATE.SOFT) return softPausedPlan(withFeeSel);
    return {
      route: "partial_spend_payout",
      selection: withFeeSel,
      summary: "The recipient is paid publicly and the rest returns to your Vault as private change.",
    };
  }

  if (withFeeSel.needsConsolidation) {
    // A merge leaves the merged amount in the Vault as private change, which a Soft Pause closes too.
    if (poolPauseState === PAUSE_STATE.SOFT) return softPausedPlan(withFeeSel);
    return {
      route: "consolidate_first",
      selection: withFeeSel,
      summary: "This amount needs 3 or more notes, and one withdrawal spends at most 2. Merge 2 notes first, then withdraw.",
    };
  }

  return insufficientPlan(withFeeSel);
}

function insufficientPlan(selection: NoteSelectionResult): PaymentPlan {
  return {
    route: "insufficient_balance",
    selection,
    summary: "Your Vault balance is too low for this withdrawal, including any relay fee. Withdraw less or deposit more.",
  };
}

function softPausedPlan(selection: NoteSelectionResult): PaymentPlan {
  return {
    route: "blocked",
    selection,
    summary: "Soft Pause is active: only withdrawals of one or two whole notes are open, within the token’s withdrawal cap. Enter the exact value of your notes or choose Max available now.",
  };
}

export interface WithdrawalQuoteInfo {
  operation: "exit" | "spend";
  feeAmt: bigint;
  /** Token the gateway said the fee is quoted in (the System Program address for native SOL). */
  feeMint?: string;
  feeDest?: string;
  quoteId?: string;
  /** Server-advertised quote expiry timestamp in ms (from `GatewayQuoteResponse.expiresAtMs`). */
  expiresAtMs?: number;
  /** Client timestamp when the quote was fetched. */
  quotedAtMs?: number;
}

const QUOTE_REUSE_SAFETY_MARGIN_MS = 15_000;
const QUOTE_FALLBACK_MAX_AGE_MS = 40_000;

export interface WithdrawalPreviewContext {
  mint: string;
  /** The amount asked for, or `null` for the most that one withdrawal can pay out. */
  targetAmt: bigint | null;
  dstOwner: string;
  gatewayUrl: string;
  dstAtaMissing: boolean;
  notesKey: string;
  poolPauseState: number;
  transferFeeKey: string;
  decimals?: number;
  tokenProgram?: string;
}

export function formatWithdrawalNotesKey(notes: readonly RecoveredNote[]): string {
  return notes.map((n) => `${n.globalPos}:${n.amount}`).join(",");
}

/**
 * Strict user-facing decimal parser for Web Vault inputs.
 * Rejects commas (preventing European decimal commas like "0,01" from parsing as "001" = 1.00)
 * and non-decimal syntax before delegating to `parseTokenAmount`.
 */
export function parseStrictWebAmount(raw: string, decimals: number): bigint {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error("Enter an amount greater than 0.");
  if (trimmed.includes(",")) {
    throw new Error("Use a period (.) for decimals — commas are not allowed.");
  }
  if (!/^(?:\d+(?:\.\d*)?|\.\d+)$/.test(trimmed)) {
    throw new Error("Enter a valid decimal number using digits and an optional period (.).");
  }
  if (decimals > 18) {
    throw new Error(`This token uses ${decimals} decimal places. The web wallet supports up to 18. Choose another token.`);
  }
  const fraction = trimmed.split(".")[1];
  if (fraction && fraction.length > decimals) {
    throw new Error(decimals === 0 ? "Enter a whole number for this token." : `Use at most ${decimals} decimal places for this token.`);
  }
  try {
    return parseTokenAmount(trimmed, decimals);
  } catch (error) {
    if (error instanceof Error && error.message.includes("u64")) {
      throw new Error(`Enter at most ${formatTokenAmount((1n << 64n) - 1n, decimals)} for this token.`);
    }
    throw error;
  }
}

export function formatTransferFeeKey(params: {
  hasTransferFee?: boolean;
  transferFeeBps?: number;
  transferFeeMax?: bigint;
  transferFeeEpochUnknown?: boolean;
}): string {
  if (!params.hasTransferFee) return "0:0:";
  return `1:${params.transferFeeBps ?? 0}:${params.transferFeeMax?.toString() ?? ""}${params.transferFeeEpochUnknown ? ":epoch-unknown" : ""}`;
}

/**
 * Returns true when an already-displayed preview plan holds a live, non-expiring gateway quote
 * with enough margin (>= 15s) to prove & submit cleanly without triggering an unnecessary re-quote.
 */
export function isWithdrawalQuoteReusable(
  plan: ResolvedWithdrawalPlan | null,
  nowMs = Date.now(),
): boolean {
  if (!plan || !plan.quote || !plan.quote.quoteId) return false;
  if (plan.route !== "full_exit" && plan.route !== "partial_spend_payout") return false;
  if (!plan.plan.selection.ok) return false;
  const { expiresAtMs, quotedAtMs } = plan.quote;
  if (typeof quotedAtMs === "number" && Number.isFinite(quotedAtMs) && nowMs - quotedAtMs >= 55_000) {
    return false;
  }
  if (typeof expiresAtMs === "number" && Number.isFinite(expiresAtMs) && expiresAtMs > 0) {
    return expiresAtMs - nowMs >= QUOTE_REUSE_SAFETY_MARGIN_MS;
  }
  if (typeof quotedAtMs === "number" && Number.isFinite(quotedAtMs) && quotedAtMs > 0) {
    return nowMs - quotedAtMs <= QUOTE_FALLBACK_MAX_AGE_MS;
  }
  return false;
}

/**
 * Gate deciding whether `handleFullExit` may reuse the displayed preview quote without re-quoting.
 * Requires fresh on-chain `notesKey`, `poolPauseState`, `transferFeeKey`, and `dstAtaMissing`
 * to match the displayed preview 100%, and the notes to open as many nullifier shards as were quoted,
 * in addition to `isWithdrawalQuoteReusable`.
 */
export function canReuseWithdrawalPreview(params: {
  preview: (WithdrawalPreviewContext & { plan: ResolvedWithdrawalPlan }) | null;
  fresh: WithdrawalPreviewContext;
  isDirect: boolean;
  /** Counts with the ledger the withdrawal is about to be made on: another spend may have opened a shard since. */
  countNewShards?: CountNewShards;
  nowMs?: number;
}): boolean {
  const { preview, fresh, isDirect, nowMs } = params;
  if (isDirect || !preview) return false;
  const selection = preview.plan.plan.selection;
  if (selection.ok && preview.plan.newImtShards !== params.countNewShards?.(selection.selected)) return false;
  if (
    preview.transferFeeKey.endsWith(":epoch-unknown") ||
    fresh.transferFeeKey.endsWith(":epoch-unknown")
  ) {
    return false;
  }
  if (
    preview.mint !== fresh.mint ||
    preview.targetAmt !== fresh.targetAmt ||
    preview.dstOwner !== fresh.dstOwner ||
    preview.gatewayUrl !== fresh.gatewayUrl ||
    preview.dstAtaMissing !== fresh.dstAtaMissing ||
    preview.notesKey !== fresh.notesKey ||
    preview.poolPauseState !== fresh.poolPauseState ||
    preview.transferFeeKey !== fresh.transferFeeKey ||
    (preview.decimals !== undefined && fresh.decimals !== undefined && preview.decimals !== fresh.decimals) ||
    (preview.tokenProgram !== undefined && fresh.tokenProgram !== undefined && preview.tokenProgram !== fresh.tokenProgram)
  ) {
    return false;
  }
  return isWithdrawalQuoteReusable(preview.plan, nowMs);
}

export interface ResolvedWithdrawalPlan {
  route: ResolvedWithdrawalRoute;
  plan: PaymentPlan;
  quote: WithdrawalQuoteInfo | null;
  /** The new nullifier shards the quote was given for. */
  newImtShards?: number;
  feeAmt: bigint;
  /** Exact withdrawal amount passed into `0x04 SpendMasp` (`pubOut` = `targetAmt`, or `totalSelected - feeAmt` on exact gross exit). */
  targetAmt: bigint;
  selectedTotal: bigint;
  privateChange: bigint;
  pubOut: bigint;
  recipientNet: bigint;
  transferFeeHops: 0 | 1;
  transferFeeBps: number;
  transferFeeMax?: bigint;
  transferFeeKey: string;
  summary: string;
}

/** Unselected notes and any private change both stay in the Vault. */
export function withdrawalAmounts(
  preview: Pick<ResolvedWithdrawalPlan, "route" | "selectedTotal" | "privateChange" | "recipientNet" | "pubOut" | "feeAmt"> | null,
  balance: bigint,
) {
  if (!preview || (preview.route !== "full_exit" && preview.route !== "partial_spend_payout")) return null;
  const debit = preview.selectedTotal - preview.privateChange;
  const issuerFee = preview.pubOut - preview.recipientNet;
  if (preview.recipientNet <= 0n || issuerFee < 0n || debit > balance || debit !== preview.pubOut + preview.feeAmt) return null;
  return { debit, issuerFee, remaining: balance - debit };
}

function finalizeResolved(params: {
  route: ResolvedWithdrawalRoute;
  plan: PaymentPlan;
  quote: WithdrawalQuoteInfo | null;
  targetAmt: bigint;
  mint: string;
  hasTransferFee?: boolean;
  transferFeeBps?: number;
  transferFeeMax?: bigint;
  transferFeeEpochUnknown?: boolean;
}): ResolvedWithdrawalPlan {
  const feeAmt = params.quote?.feeAmt ?? 0n;
  const selectedTotal = params.plan.selection.ok ? params.plan.selection.totalSelected : 0n;
  const isSol = params.mint === WSOL_MINT;
  const effectiveBps = !isSol ? (params.transferFeeBps ?? 0) : 0;
  const effectiveMax = !isSol ? params.transferFeeMax : undefined;
  const transferFeeKey = formatTransferFeeKey({
    hasTransferFee: !isSol && params.hasTransferFee,
    transferFeeBps: effectiveBps,
    transferFeeMax: effectiveMax,
    transferFeeEpochUnknown: !isSol && params.transferFeeEpochUnknown,
  });
  const applyT22 =
    !isSol &&
    Boolean(params.hasTransferFee) &&
    effectiveBps > 0 &&
    effectiveMax !== 0n;

  if (params.route === "full_exit" && params.plan.selection.ok) {
    const pubOut = selectedTotal > feeAmt ? selectedTotal - feeAmt : 0n;
    const h1 = applyT22
      ? computeToken2022TransferFee(pubOut, effectiveBps, effectiveMax)
      : 0n;
    const recipientNet = pubOut > h1 ? pubOut - h1 : 0n;
    if (recipientNet <= 0n) {
      return {
        route: "insufficient_balance",
        plan: params.plan,
        quote: params.quote,
        feeAmt,
        targetAmt: params.targetAmt,
        selectedTotal,
        privateChange: 0n,
        pubOut: 0n,
        recipientNet: 0n,
        transferFeeHops: applyT22 ? 1 : 0,
        transferFeeBps: effectiveBps,
        transferFeeMax: effectiveMax,
        transferFeeKey,
        summary: "Net payout after fees is 0 — withdraw a larger amount or switch submission route.",
      };
    }
    return {
      route: "full_exit",
      plan: params.plan,
      quote: params.quote,
      feeAmt,
      targetAmt: params.targetAmt,
      selectedTotal,
      privateChange: 0n,
      pubOut,
      recipientNet,
      transferFeeHops: applyT22 ? 1 : 0,
      transferFeeBps: effectiveBps,
      transferFeeMax: effectiveMax,
      transferFeeKey,
      summary: params.plan.summary,
    };
  }

  if (params.route === "partial_spend_payout" && params.plan.selection.ok) {
    const pubOut = params.targetAmt;
    const privateChange = selectedTotal >= pubOut + feeAmt ? selectedTotal - pubOut - feeAmt : 0n;
    const h1 = applyT22
      ? computeToken2022TransferFee(pubOut, effectiveBps, effectiveMax)
      : 0n;
    const recipientNet = pubOut > h1 ? pubOut - h1 : 0n;
    if (recipientNet <= 0n) {
      return {
        route: "insufficient_balance",
        plan: params.plan,
        quote: params.quote,
        feeAmt,
        targetAmt: params.targetAmt,
        selectedTotal,
        privateChange: 0n,
        pubOut: 0n,
        recipientNet: 0n,
        transferFeeHops: applyT22 ? 1 : 0,
        transferFeeBps: effectiveBps,
        transferFeeMax: effectiveMax,
        transferFeeKey,
        summary: "Net payout after Token-2022 transfer fees is 0 — enter a larger withdrawal amount.",
      };
    }
    return {
      route: "partial_spend_payout",
      plan: params.plan,
      quote: params.quote,
      feeAmt,
      targetAmt: params.targetAmt,
      selectedTotal,
      privateChange,
      pubOut,
      recipientNet,
      transferFeeHops: applyT22 ? 1 : 0,
      transferFeeBps: effectiveBps,
      transferFeeMax: effectiveMax,
      transferFeeKey,
      summary:
        privateChange === 0n
          ? "Your notes cover the amount and the fee exactly, so no private change is created."
          : params.plan.summary,
    };
  }

  return {
    route: params.route,
    plan: params.plan,
    quote: params.quote,
    feeAmt,
    targetAmt: params.targetAmt,
    selectedTotal,
    privateChange: 0n,
    pubOut: 0n,
    recipientNet: 0n,
    transferFeeHops: 0,
    transferFeeBps: effectiveBps,
    transferFeeMax: effectiveMax,
    transferFeeKey,
    summary: params.plan.summary,
  };
}

/**
 * Plans a withdrawal. The live preview and the click both call it, so that what is shown is what is sent.
 *
 * What holds for every asset (SOL, SPL Token, Token-2022) and pool state:
 * 1. The same inputs give the same route, relay fee, private change, Token-2022 hop count and net payout.
 * 2. When `route === "full_exit"`, `quote.operation` is `"exit"` (`quote` is `null` in Direct Self-Pay).
 * 3. When `route === "partial_spend_payout"`, `quote.operation` is `"spend"` (`quote` is `null` in Direct Self-Pay).
 * 4. When one or two whole notes are exactly the amount plus the exit fee, the plan is that full exit, unless a
 *    payment with private change costs less.
 * 5. The quote is the one given for the selected notes: as many of them, opening as many nullifier shards.
 * 6. Without an amount, the notes chosen are the one or two that pay out the most after their own fee.
 */
export async function resolveWithdrawalPlan(params: {
  mint: string;
  /** The amount to pay out, or `null` for the most that one withdrawal can. */
  targetAmt: bigint | null;
  notes: readonly RecoveredNote[];
  poolPauseState: number;
  isDirect: boolean;
  hasTransferFee?: boolean;
  transferFeeBps?: number;
  transferFeeMax?: bigint;
  transferFeeEpochUnknown?: boolean;
  countNewShards?: CountNewShards;
  fetchQuote?: (op: "exit" | "spend", suiteId: ProofSuiteId, newImtShards: number | undefined) => Promise<WithdrawalQuoteInfo>;
}): Promise<ResolvedWithdrawalPlan> {
  const { mint, notes, poolPauseState, isDirect } = params;
  const assetId = deriveAssetId(mint);
  const assetNotes = notesOfAsset(notes, assetId);
  const targetAmt = params.targetAmt ?? largestTwoTotal(assetNotes);
  const t22Opts = {
    hasTransferFee: params.hasTransferFee,
    transferFeeBps: params.transferFeeBps,
    transferFeeMax: params.transferFeeMax,
    transferFeeEpochUnknown: params.transferFeeEpochUnknown,
  };

  if (poolPauseState >= PAUSE_STATE.HARD || isDirect || !params.fetchQuote) {
    const plan = planWithoutFee(selectSpendableNotes(assetNotes, assetId, targetAmt), poolPauseState);
    return finalizeResolved({ route: plan.route, plan, quote: null, targetAmt, mint, ...t22Opts });
  }

  const fetchQuote = params.fetchQuote;
  const quotesFor = (op: "exit" | "spend") =>
    new NoteQuotes<WithdrawalQuoteInfo>({
      countNewShards: params.countNewShards,
      fetchQuote: (suiteId, newImtShards) => fetchQuote(op, suiteId, newImtShards),
      feeOf: (quote) => quote.feeAmt,
    });
  const exits = quotesFor("exit");
  const spends = quotesFor("spend");
  const resolved = (
    route: ResolvedWithdrawalRoute,
    plan: PaymentPlan,
    quoted: QuotedNotes<WithdrawalQuoteInfo> | null,
    amount = targetAmt,
  ): ResolvedWithdrawalPlan => ({
    ...finalizeResolved({ route, plan, quote: quoted?.quote ?? null, targetAmt: amount, mint, ...t22Opts }),
    ...(quoted?.newImtShards !== undefined ? { newImtShards: quoted.newImtShards } : {}),
  });
  /** What a gateway refused for one choice of notes; reported only when no other choice pays the withdrawal. */
  let refusal: { error: unknown } | null = null;
  const unlessRefused = async <T>(ask: Promise<T>): Promise<T | null> => {
    try {
      return await ask;
    } catch (err) {
      if (!refusesThisKind(err)) throw err;
      refusal ??= { error: err };
      return null;
    }
  };

  if (params.targetAmt === null) {
    const most = await exits.most(assetNotes);
    if (most) {
      const total = totalOf(most.spends);
      return resolved("full_exit", grossExitPlan(selectionOf(most.spends, total)), most, total);
    }
  }

  // The amount is exactly one or two notes: they leave as a whole.
  const gross = selectSpendableNotes(assetNotes, assetId, targetAmt);
  if (gross.ok && gross.exactMatch) {
    const whole = await unlessRefused(exits.wholes(assetNotes, targetAmt));
    if (whole) return resolved("full_exit", grossExitPlan(selectionOf(whole.spends, targetAmt)), whole);
  }

  // While the pool is softly paused only an exit without change is open.
  const softPaused = poolPauseState === PAUSE_STATE.SOFT;
  const paid = softPaused
    ? await exits.exact(assetNotes, targetAmt).then((exact) => exact && { ...exact, whole: true })
    : await unlessRefused(quotePayment(assetNotes, targetAmt, { whole: exits, withChange: spends }));
  if (paid) {
    return resolved(paid.whole ? "full_exit" : "partial_spend_payout", planWithFee(selectionOf(paid.spends, targetAmt + paid.fee), poolPauseState), paid);
  }

  // Nothing pays it. The quote shown is the one of the notes that come closest.
  if (refusal && gross.ok && (gross.exactMatch || !softPaused)) throw (refusal as { error: unknown }).error;
  const quoted = await unlessRefused((softPaused ? exits : spends).quoteFor(gross.ok ? gross.selected : largestTwoNotes(assetNotes, assetId)));
  const selection = quoted ? selectSpendableNotes(assetNotes, assetId, targetAmt + quoted.fee) : gross;
  const plan = !selection.ok ? planWithFee(selection, poolPauseState) : softPaused ? softPausedPlan(selection) : insufficientPlan(selection);
  const route = plan.route === "insufficient_balance" || plan.route === "consolidate_first" ? plan.route : "blocked";
  return resolved(route, plan, quoted);
}

type WithdrawalQuoteDriftResult =
  | { ok: true }
  | { ok: false; reason: string; changes: string[] };

interface WithdrawalFormatOptions {
  decimals: number;
  symbol: string;
}

function fmtDriftPair(before: bigint, after: bigint, fmt?: WithdrawalFormatOptions): string {
  if (!fmt) return `${before} → ${after}`;
  const fullPrecision = Math.max(6, fmt.decimals);
  const bFull = formatTokenAmount(before, fmt.decimals, fullPrecision);
  const aFull = formatTokenAmount(after, fmt.decimals, fullPrecision);
  return `${bFull} ${fmt.symbol} → ${aFull} ${fmt.symbol}`;
}

function fmtRouteLabel(route: ResolvedWithdrawalRoute): string {
  if (route === "full_exit") return "Full Exit";
  if (route === "partial_spend_payout") return "Partial Withdrawal";
  return route;
}

/**
 * Compares the withdrawal terms shown to the user in the preview against the freshly resolved click plan.
 * Any difference in route, Token-2022 hop count, selected notes, payer mode, or non-favorable fee/payout
 * change is reported; a strictly lower relay fee under identical route, notes, payer mode, and target
 * (with non-decreasing net payout and private change) is allowed without forcing an extra click.
 */
export function checkWithdrawalQuoteDrift(
  preview: ResolvedWithdrawalPlan,
  fresh: ResolvedWithdrawalPlan,
  fmt?: WithdrawalFormatOptions,
): WithdrawalQuoteDriftResult {
  const changes: string[] = [];
  if (fresh.route !== preview.route) {
    changes.push(`route changed (${fmtRouteLabel(preview.route)} → ${fmtRouteLabel(fresh.route)})`);
  }
  if (fresh.transferFeeHops !== preview.transferFeeHops) {
    changes.push(`Token-2022 transfer hops changed (${preview.transferFeeHops} → ${fresh.transferFeeHops})`);
  }
  if (fresh.transferFeeKey !== preview.transferFeeKey) {
    const fmtCap = (cap?: bigint) =>
      cap === undefined
        ? ""
        : fmt
          ? ` (cap ${formatTokenAmount(cap, fmt.decimals, Math.max(6, fmt.decimals))} ${fmt.symbol})`
          : ` (cap ${cap})`;
    const prevRate = `${(preview.transferFeeBps / 100).toFixed(2)}%${fmtCap(preview.transferFeeMax)}`;
    const freshRate = `${(fresh.transferFeeBps / 100).toFixed(2)}%${fmtCap(fresh.transferFeeMax)}`;
    if (fresh.transferFeeKey.endsWith(":epoch-unknown")) {
      changes.push("Token-2022 issuer fee unconfirmed");
    } else if (preview.transferFeeKey.endsWith(":epoch-unknown")) {
      changes.push(`Token-2022 issuer fee confirmed at ${freshRate}`);
    } else if (prevRate === freshRate) {
      changes.push(`Token-2022 issuer fee settings updated (${freshRate})`);
    } else {
      changes.push(`Token-2022 transfer fee config changed (${prevRate} → ${freshRate})`);
    }
  }
  const prevSel = preview.plan.selection.ok ? formatWithdrawalNotesKey(preview.plan.selection.selected) : "";
  const freshSel = fresh.plan.selection.ok ? formatWithdrawalNotesKey(fresh.plan.selection.selected) : "";
  const strictlyFavorableFeeDrop =
    changes.length === 0 &&
    prevSel === freshSel &&
    Boolean(preview.quote) === Boolean(fresh.quote) &&
    preview.quote?.feeMint === fresh.quote?.feeMint &&
    preview.targetAmt === fresh.targetAmt &&
    fresh.feeAmt < preview.feeAmt &&
    fresh.recipientNet >= preview.recipientNet &&
    fresh.privateChange >= preview.privateChange;
  if (!strictlyFavorableFeeDrop) {
    if (fresh.feeAmt !== preview.feeAmt) {
      changes.push(`relay fee changed (${fmtDriftPair(preview.feeAmt, fresh.feeAmt, fmt)})`);
    }
    if (fresh.recipientNet !== preview.recipientNet) {
      changes.push(`recipient net changed (${fmtDriftPair(preview.recipientNet, fresh.recipientNet, fmt)})`);
    }
    if (fresh.privateChange !== preview.privateChange) {
      changes.push(`private change changed (${fmtDriftPair(preview.privateChange, fresh.privateChange, fmt)})`);
    }
  }
  if (prevSel !== freshSel) {
    changes.push("selected shielded notes changed");
  }
  if (changes.length > 0) {
    return {
      ok: false,
      changes,
      reason: changes.join("; "),
    };
  }
  return { ok: true };
}

type WithdrawalExecutionCheck =
  | { status: "proceed"; plan: ResolvedWithdrawalPlan }
  | { status: "reconfirm"; freshPlan: ResolvedWithdrawalPlan; reason: string; changes: string[] }
  | { status: "blocked"; plan: ResolvedWithdrawalPlan; reason: string };

/**
 * Execution confirmation gate shared by `handleFullExit` and CI regression tests:
 * - Blocks unexecutable states (`blocked`, `insufficient_balance`, `consolidate_first`).
 * - Requires explicit reconfirmation whenever live terms drifted from the displayed preview
 *   (or when clicking Withdraw in gateway mode before a preview was displayed).
 */
export function verifyWithdrawalExecutionPlan(params: {
  previewPlan: ResolvedWithdrawalPlan | null;
  freshPlan: ResolvedWithdrawalPlan;
  isDirect: boolean;
  /** Pre-click expected gross withdrawal target (blocks silent Direct Self-Pay growth when preview was null). */
  expectedTargetAmt?: bigint | null;
  format?: WithdrawalFormatOptions;
  /** Optional current wall-clock ms; when supplied, forces explicit reconfirmation if `previewPlan.quote` had expired. */
  nowMs?: number;
  /** Optional button label for user-facing reconfirmation text (e.g. "Full Exit WSOL", "Withdraw USDC"). */
  actionLabel?: string;
  /** True when recipient, gateway, payer mode, or target changed relative to the displayed preview. */
  contextChanged?: boolean;
}): WithdrawalExecutionCheck {
  const { previewPlan, freshPlan, isDirect, expectedTargetAmt, format, nowMs, actionLabel = "Withdraw", contextChanged = false } = params;
  if (freshPlan.transferFeeKey.endsWith(":epoch-unknown")) {
    return { status: "blocked", plan: freshPlan, reason: "Check the current issuer fee before withdrawing. Try again in a moment." };
  }
  if (
    freshPlan.route === "blocked" ||
    freshPlan.route === "insufficient_balance" ||
    freshPlan.route === "consolidate_first" ||
    !freshPlan.plan.selection.ok
  ) {
    return { status: "blocked", plan: freshPlan, reason: freshPlan.summary };
  }
  if (freshPlan.recipientNet <= 0n) {
    return {
      status: "blocked",
      plan: freshPlan,
      reason: "Net payout after fees is 0 — withdraw a larger amount or switch submission route.",
    };
  }
  if (!previewPlan) {
    if (!isDirect) {
      return {
        status: "reconfirm",
        freshPlan,
        changes: ["preview quote loaded"],
        reason:
          `Live withdrawal quote just loaded — review the route, fee, and net payout below, then click ${actionLabel} again to confirm.`,
      };
    }
    if (
      expectedTargetAmt !== undefined &&
      expectedTargetAmt !== null &&
      freshPlan.targetAmt !== expectedTargetAmt
    ) {
      const targetChange = `withdrawal amount changed (${fmtDriftPair(expectedTargetAmt, freshPlan.targetAmt, format)})`;
      return {
        status: "reconfirm",
        freshPlan,
        changes: [targetChange],
        reason: `Live shielded notes changed before submission (${targetChange}). Review the updated withdrawal preview below and click ${actionLabel} again to confirm.`,
      };
    }
    if (freshPlan.transferFeeKey.startsWith("1:")) {
      return {
        status: "reconfirm",
        freshPlan,
        changes: ["live Token-2022 transfer fee loaded"],
        reason:
          `Live Token-2022 transfer fee just loaded — review the route, transfer fee, and net payout below, then click ${actionLabel} again to confirm.`,
      };
    }
    return { status: "proceed", plan: freshPlan };
  }
  if (
    !isDirect &&
    nowMs !== undefined &&
    typeof previewPlan.quote?.expiresAtMs === "number" &&
    previewPlan.quote.expiresAtMs > 0 &&
    nowMs >= previewPlan.quote.expiresAtMs
  ) {
    return {
      status: "reconfirm",
      freshPlan,
      changes: ["previous quote expired"],
      reason:
        `Previous withdrawal quote expired — refreshed with a live quote below. Review the updated preview and click ${actionLabel} again to confirm.`,
    };
  }
  if (contextChanged) {
    return {
      status: "reconfirm",
      freshPlan,
      changes: ["withdrawal parameters changed"],
      reason: `Withdrawal terms updated for the new destination or route — review the updated preview below and click ${actionLabel} again to confirm.`,
    };
  }
  const drift = checkWithdrawalQuoteDrift(previewPlan, freshPlan, format);
  if (!drift.ok) {
    return {
      status: "reconfirm",
      freshPlan,
      changes: drift.changes,
      reason: `Review the live withdrawal preview below (${drift.reason}). Click ${actionLabel} again to confirm.`,
    };
  }
  return { status: "proceed", plan: freshPlan };
}

export interface SendFeePreviewRecord {
  mint: string;
  kemCount: number;
  suiteId?: ProofSuiteId;
  gatewayUrl: string;
  feeLam: bigint;
  /** Token the gateway said the fee is quoted in (the System Program address for native SOL). */
  feeMint?: string;
  /** Notes the quoted spend would consume (1 or 2), or `null` when the balance cannot cover amount plus fee. */
  selectedNotes?: number | null;
  /** The notes the quote was given for (`formatWithdrawalNotesKey`); absent when none cover the payment. */
  notesKey?: string;
  /** New nullifier shards the quote was given for. */
  newImtShards?: number;
  /** Private notes the payment creates, change included, that the quote was given for. */
  nOut: NotesCreated;
  quoteId?: string;
  feeAta?: string;
  expiresAtMs?: number;
  quotedAtMs?: number;
}

/** Private notes each kind of payment creates, change included. A quote prices the ledger space they take. */
export const NOTES_CREATED = { payment: 2, merge: 1, claim: 1, publicPayout: 1, cardTap: 0 } as const;
export type NotesCreated = (typeof NOTES_CREATED)[keyof typeof NOTES_CREATED];

/** The notes a payment creates when it spends its notes whole: all but the change. */
const withoutChange = (nOut: NotesCreated): NotesCreated => (nOut === 2 ? 1 : 0);

/**
 * The request for the price of a Vault spend or exit. Everything its price depends on has to be given
 * here: what a request leaves out, a gateway prices as the dearer case.
 */
export function vaultQuoteRequest(p: {
  mint: string;
  suiteId: ProofSuiteId;
  /** Private notes the spend creates, change included. One that creates none is an exit. */
  nOut: NotesCreated;
  /** Messages to a first contact: 0 or 1. */
  kemCount: number;
  newImtShards: number | undefined;
  createRecipientAta?: boolean;
}): GatewayQuoteRequest {
  const { mint, suiteId, nOut, kemCount, newImtShards, createRecipientAta } = p;
  return {
    operation: nOut > 0 ? "spend" : "exit",
    mint,
    suiteId,
    ...(nOut > 0 ? { nOut, hasXwing: kemCount > 0 } : {}),
    newImtShards,
    ...(createRecipientAta ? { createRecipientAta } : {}),
  };
}

/** The record of a quote the wallet shows: its terms, and the payment and notes it was given for. */
export function quotePreview(
  quote: { totalFeeAtomic: string; feeMint?: string; quoteId?: string; feeDest?: string; expiresAtMs?: number },
  given: {
    mint: string;
    kemCount: number;
    nOut: NotesCreated;
    gatewayUrl: string;
    suiteId: ProofSuiteId;
    newImtShards: number | undefined;
    /** The notes the payment spends, or `null` when none cover it. */
    spends: readonly RecoveredNote[] | null;
  },
): SendFeePreviewRecord {
  const { spends, ...terms } = given;
  return {
    ...terms,
    selectedNotes: spends ? spends.length : null,
    ...(spends ? { notesKey: formatWithdrawalNotesKey(spends) } : {}),
    feeLam: gatewayAmount(quote.totalFeeAtomic),
    feeMint: quote.feeMint,
    quoteId: quote.quoteId,
    feeAta: quote.feeDest,
    expiresAtMs: quote.expiresAtMs,
    quotedAtMs: Date.now(),
  };
}

/**
 * How many nullifier shards the given notes would be the first to use, or `undefined` when that is not
 * known. Sent with a quote request, so that a gateway charges for opening exactly those.
 */
export function newImtShardsOf(ledger: Pick<AudrenLedgerState, "imt"> | null, notes: readonly RecoveredNote[]): number | undefined {
  if (!ledger) return undefined;
  const nullifiers = notes.flatMap((n) => (n.nullifierBytes ? [n.nullifierBytes] : []));
  return nullifiers.length === 0 || nullifiers.length !== notes.length ? undefined : ledger.imt.countNewShards(nullifiers);
}

/** Combining always spends exactly the two chosen notes into one private output. */
export async function resolveMergeFeeQuote<TQuote>(
  topTwo: readonly RecoveredNote[], countNewShards: CountNewShards, fetchQuote: FetchSpendQuote<TQuote>,
) {
  if (topTwo.length !== 2) throw new Error("Combining needs two notes of the same asset.");
  const newImtShards = countNewShards(topTwo);
  const nOut = NOTES_CREATED.merge;
  const quote = await fetchQuote(SUITE_2IN_UNION, newImtShards, nOut);
  return { suiteId: SUITE_2IN_UNION as ProofSuiteId, quote, selection: null, newImtShards, nOut };
}

/** Asks for the price of a payment that spends notes of this kind and creates `nOut` notes. */
type FetchSpendQuote<Q> = (suiteId: ProofSuiteId, newImtShards: number | undefined, nOut: NotesCreated) => Promise<Q>;

/**
 * Chooses the notes of a private payment together with the Gateway quote for exactly those notes: ones
 * the payment spends whole, else the smallest note that pays the amount and its own fee, else the
 * smallest pair that does. Shared by the live fee preview and the submission, so that what is shown is
 * what is sent. When nothing covers the payment, the quote is the one for the largest notes and
 * `selection` says what is missing.
 */
export async function resolveSpendFeeQuote<TQuote extends { totalFeeAtomic: string }>(params: {
  notes: readonly RecoveredNote[];
  assetId: AssetIdKb;
  targetAmount: bigint;
  /** Private notes the payment creates when it leaves change, the change included. */
  nOut: NotesCreated;
  countNewShards?: CountNewShards;
  fetchQuote: FetchSpendQuote<TQuote>;
}): Promise<{
  suiteId: ProofSuiteId;
  quote: TQuote;
  selection: NoteSelectionResult;
  /** The number of new shards the quote was given for. */
  newImtShards: number | undefined;
  /** The number of created notes the quote was given for. */
  nOut: NotesCreated;
}> {
  const { notes, assetId, nOut } = params;
  const amount = params.targetAmount > 0n ? params.targetAmount : 1n;
  const withChange = quotesOfSpend(params.countNewShards, params.fetchQuote, nOut);
  const whole = quotesOfSpend(params.countNewShards, params.fetchQuote, withoutChange(nOut));
  const paid = await quotePayment(notesOfAsset(notes, assetId), amount, { whole, withChange });
  const quoted = paid ?? (await withChange.quoteFor(largestTwoNotes(notes, assetId)));
  return {
    suiteId: quoted.suiteId,
    quote: quoted.quote,
    selection: paid ? selectionOf(paid.spends, amount + paid.fee) : selectSpendableNotes(notes, assetId, amount + quoted.fee),
    newImtShards: quoted.newImtShards,
    nOut: paid?.whole ? withoutChange(nOut) : nOut,
  };
}

function quotesOfSpend<TQuote extends { totalFeeAtomic: string }>(
  countNewShards: CountNewShards | undefined,
  fetchQuote: FetchSpendQuote<TQuote>,
  nOut: NotesCreated,
): NoteQuotes<TQuote> {
  return new NoteQuotes({
    countNewShards,
    fetchQuote: (suiteId, newImtShards) => fetchQuote(suiteId, newImtShards, nOut),
    feeOf: (quote) => gatewayAmount(quote.totalFeeAtomic),
  });
}

/**
 * The one parser for an amount a gateway supplied (fees, rent). Only an unsigned 64-bit decimal string
 * is an amount; anything else is refused, never coerced.
 */
export function gatewayAmount(value: unknown, field = "fee"): bigint {
  const parsed = parseU64Decimal(value);
  if (parsed === null) {
    throw new RangeError(`The gateway sent a ${field} that is not a valid amount. Nothing was sent.`);
  }
  return parsed;
}

/**
 * What a previewed fee pays for, said only when it is true: "2-note merge" appears only when two notes
 * are really selected for the spend, and nothing is claimed about notes when no selection exists.
 */
export function feeBasisLabel(params: { selectedNotes?: number | null; kemCount?: number; channel?: boolean }): string {
  const parts: string[] = [];
  if (params.selectedNotes === 2) parts.push("2-note merge");
  if (params.channel) parts.push((params.kemCount ?? 0) > 0 ? "first-contact handshake" : "compact channel");
  return parts.length > 0 ? ` (${parts.join(" · ")})` : "";
}

type SendFeeConfirmationCheck =
  | { status: "proceed" }
  | { status: "reconfirm"; reason: string };

/**
 * Returns true when the displayed Send quote still matches the exact `(mint, kemCount, nOut, gatewayUrl)`
 * being executed and has enough margin (>= 15s) before expiry to reuse without re-quoting.
 */
export function isSendQuoteReusable(params: {
  preview: SendFeePreviewRecord | null;
  mint: string;
  kemCount: number;
  /** Private notes the payment creates, change included. */
  nOut: NotesCreated;
  gatewayUrl: string;
  nowMs?: number;
}): boolean {
  const { preview, mint, kemCount, nOut, gatewayUrl, nowMs = Date.now() } = params;
  if (!preview || !preview.quoteId) return false;
  if (preview.feeLam > 0n && !preview.feeAta) return false;
  if (preview.mint !== mint || preview.kemCount !== kemCount || preview.nOut !== nOut || preview.gatewayUrl !== gatewayUrl) {
    return false;
  }
  if (typeof preview.quotedAtMs === "number" && Number.isFinite(preview.quotedAtMs) && nowMs - preview.quotedAtMs >= 55_000) {
    return false;
  }
  if (typeof preview.expiresAtMs === "number" && Number.isFinite(preview.expiresAtMs) && preview.expiresAtMs > 0) {
    return preview.expiresAtMs - nowMs >= QUOTE_REUSE_SAFETY_MARGIN_MS;
  }
  if (typeof preview.quotedAtMs === "number" && Number.isFinite(preview.quotedAtMs) && preview.quotedAtMs > 0) {
    return nowMs - preview.quotedAtMs <= QUOTE_FALLBACK_MAX_AGE_MS;
  }
  return false;
}

/**
 * The notes the displayed quote was given for, or `null` when the wallet no longer holds one of them or
 * they no longer open as many nullifier shards. A payment reuses a quote only with these notes.
 */
export function quotedNotes(
  preview: Pick<SendFeePreviewRecord, "notesKey" | "newImtShards">,
  notes: readonly RecoveredNote[],
  countNewShards: CountNewShards,
): RecoveredNote[] | null {
  if (!preview.notesKey) return null;
  const spends: RecoveredNote[] = [];
  for (const key of preview.notesKey.split(",")) {
    const note = notes.find((n) => formatWithdrawalNotesKey([n]) === key);
    if (!note) return null;
    spends.push(note);
  }
  return countNewShards(spends) === preview.newImtShards ? spends : null;
}

/**
 * The displayed quote and its notes, when the payment can be sent on them as shown: the quote is still
 * good, the wallet still holds the notes, they cover the amount plus the fee, and the quote is for the
 * number of notes the payment then creates.
 */
export function shownQuote(params: {
  preview: SendFeePreviewRecord | null;
  mint: string;
  kemCount: number;
  /** Private notes the payment creates when it leaves change, the change included. */
  nOut: NotesCreated;
  gatewayUrl: string;
  nowMs: number;
  amount: bigint;
  notes: readonly RecoveredNote[];
  countNewShards: CountNewShards;
}): { fee: SendFeePreviewRecord; spends: RecoveredNote[] } | null {
  const { preview: fee, amount } = params;
  const spends = fee && quotedNotes(fee, params.notes, params.countNewShards);
  if (!fee || !spends) return null;
  const change = totalOf(spends) - amount - fee.feeLam;
  const nOut = change === 0n ? withoutChange(params.nOut) : params.nOut;
  return change >= 0n && isSendQuoteReusable({ ...params, nOut }) ? { fee, spends } : null;
}

/**
 * Confirmation gate for Send (`0x04 SpendMasp`) and Card loads/taps: requires explicit reconfirmation
 * whenever a non-zero live relay fee just loaded, expired, changed context (`mint`, `kemCount`,
 * `gatewayUrl`), or increased relative to the displayed preview. Free (`0`) quotes and strictly lower
 * fees under the same non-expired context proceed without forcing an extra click.
 */
export function verifySendFeeConfirmation(params: {
  preview: SendFeePreviewRecord | null;
  fresh: SendFeePreviewRecord;
  format?: WithdrawalFormatOptions;
  /** Optional button label for user-facing reconfirmation text (e.g. "Send", "Load Card", "Pay", "Create Claim Link"). */
  actionLabel?: string;
  /** Optional current wall-clock ms; when supplied, forces explicit reconfirmation if `preview` had expired. */
  nowMs?: number;
}): SendFeeConfirmationCheck {
  const { preview, fresh, format, nowMs, actionLabel = "Send" } = params;
  const freshLabel = format
    ? `${formatTokenAmount(fresh.feeLam, format.decimals, Math.max(6, format.decimals))} ${format.symbol}`
    : `${fresh.feeLam}`;
  if (!preview) {
    if (fresh.feeLam === 0n) {
      return { status: "proceed" };
    }
    return {
      status: "reconfirm",
      reason: `Live fee quote loaded (${freshLabel}) — review the fee below, then click ${actionLabel} again to confirm.`,
    };
  }
  if (
    preview.mint !== fresh.mint ||
    preview.kemCount !== fresh.kemCount ||
    preview.gatewayUrl !== fresh.gatewayUrl
  ) {
    return {
      status: "reconfirm",
      reason: `Live fee quote loaded (${freshLabel}) — review the fee below, then click ${actionLabel} again to confirm.`,
    };
  }
  if (
    nowMs !== undefined &&
    typeof preview.expiresAtMs === "number" &&
    preview.expiresAtMs > 0 &&
    nowMs >= preview.expiresAtMs
  ) {
    return {
      status: "reconfirm",
      reason: `Previous quote expired — refreshed live fee (${freshLabel}). Review the fee below, then click ${actionLabel} again to confirm.`,
    };
  }
  if (fresh.feeLam > preview.feeLam) {
    return {
      status: "reconfirm",
      reason: `Live fee changed before submission (${fmtDriftPair(preview.feeLam, fresh.feeLam, format)}). Review the updated fee below and click ${actionLabel} again to confirm.`,
    };
  }
  return { status: "proceed" };
}

// =============================================================================
// Spending Card tap counters, saved Claim Links and open swap tickets
// =============================================================================

export const CARD_TAP_FLOOR_PREFIX = "audren_demo_card_tap_floor_v1:";
/** Separate local-only sealed key recording whether this browser created the card locally or imported it. NEVER exported in backups. */
export const CARD_PROVENANCE_PREFIX = "audren_demo_card_prov_v1:";
/** Sealed wallet-local restore generation incremented on every raw-seed or backup restore to invalidate prior local card provenance. */
export const WALLET_RESTORE_GEN_KEY = "audren_demo_wallet_restore_gen_v1";
export const SAVED_BEARER_LINKS_KEY = "audren_demo_bearer_links_v1";

/** Wallet-level restore-generation lock name (MUST be acquired outermost, BEFORE vault lock and per-card locks). */
export function walletRestoreGenLockName(walletId: string): string {
  return `audren-wallet-restore-gen:${walletId}`;
}
const PENDING_DEFI_TICKETS_KEY = "audren_demo_defi_tickets_v2";

/**
 * Computes exact Direct Self-Pay temporary burner funding in lamports from the live Solana
 * rent-per-byte rate and every temporary or rollover account the session may initialize
 * (ProofBuf, ProofState, LeafPage 8,256 B, CompactMemoPage 8,256 B, CiphertextPage 9,600 B,
 * ATAs, AssetVault, DefiTicket), plus tx-fee headroom. Unused SOL & auto-closed temporary rent
 * sweep back to the user's connected wallet immediately after settlement.
 */
export function computeDirectSelfPayFundingLamports(params: {
  accountDataSizes: readonly number[];
  txCount: number;
  rentLamportsPerByte: bigint;
  minBaselineLamports?: bigint;
  safetyBufferLamports?: bigint;
}): bigint {
  const lpb = params.rentLamportsPerByte > 0n ? params.rentLamportsPerByte : 6_960n;
  let rentTotal = 0n;
  for (const sz of params.accountDataSizes) {
    if (Number.isFinite(sz) && sz >= 0) {
      rentTotal += (128n + BigInt(Math.ceil(sz))) * lpb;
    }
  }
  const txFees = BigInt(Math.max(1, Math.ceil(params.txCount))) * 25_000n;
  const safety = params.safetyBufferLamports ?? 5_000_000n;
  const computed = rentTotal + txFees + safety;
  const baseline = params.minBaselineLamports ?? 0n;
  return computed > baseline ? computed : baseline;
}

/**
 * Why Solana would refuse this payment of SOL, or null. An address that holds nothing yet must receive at least
 * the rent minimum of an empty account (`minimum`) in its first payment. SOL sent to an account of the Audren
 * program itself (`programAccount`), such as a closed Card, may not be movable by anyone.
 */
export function firstSolPaymentRefusal(p: {
  lamports: bigint;
  recipientExists: boolean;
  minimum: bigint;
  programAccount?: boolean;
}): string | null {
  if (p.programAccount) {
    return "This address is a Spending Card or another Audren account, not a Solana wallet, and SOL sent there could be lost. Enter a wallet address. To load a Card, use the Card tab. Nothing was sent.";
  }
  if (p.recipientExists || p.lamports >= p.minimum) return null;
  return `The recipient's Solana wallet is empty, and Solana accepts no first payment below ${formatTokenAmount(p.minimum, 9)} SOL. Nothing was sent.`;
}

/**
 * Derives live Solana lamports-per-byte rent rate from a single `getMinimumBalanceForRentExemption(1024)`
 * RPC response (ceiling division by `128 + 1024 = 1152`), falling back safely to 6,960 lam/B.
 */
export function lamportsPerByteFromRent1024(rentFor1024Bytes: bigint | null | undefined): bigint {
  if (typeof rentFor1024Bytes !== "bigint" || rentFor1024Bytes <= 0n) return 6_960n;
  return (rentFor1024Bytes + 1_151n) / 1_152n;
}

/**
 * The most an asset can pay in one spend after the relay fee, over every choice of one or two notes, each
 * with its own fee. It spends the notes whole, so the fee is the one of a payment without change. A second
 * note worth less than the extra fee it causes does not lower the maximum.
 */
export async function computeMaxSpendableWithFee<Q extends { totalFeeAtomic: string }>(params: {
  notes: readonly RecoveredNote[];
  assetId: AssetIdKb;
  /** Private notes such a payment creates when it leaves change, the change included. */
  nOut: NotesCreated;
  countNewShards?: CountNewShards;
  /** Absent when the wallet pays the network itself, outside the amount. */
  fetchQuote?: FetchSpendQuote<Q>;
}): Promise<{ maxAmount: bigint; suiteId: ProofSuiteId; spends: readonly RecoveredNote[]; nOut: NotesCreated; quote?: Q; newImtShards?: number }> {
  const largest = largestTwoNotes(params.notes, params.assetId);
  const suiteId = largest.length === 2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;
  const nOut = withoutChange(params.nOut);
  const total = totalOf(largest);
  if (total === 0n || !params.fetchQuote) return { maxAmount: total, suiteId, spends: largest, nOut };
  const best = await quotesOfSpend(params.countNewShards, params.fetchQuote, nOut).most(notesOfAsset(params.notes, params.assetId));
  if (!best) return { maxAmount: 0n, suiteId, spends: [], nOut };
  return {
    maxAmount: totalOf(best.spends) - best.fee,
    suiteId: best.suiteId,
    spends: best.spends,
    nOut,
    quote: best.quote,
    ...(best.newImtShards !== undefined ? { newImtShards: best.newImtShards } : {}),
  };
}

interface BackupContactsRestorePlan {
  /** Contact arrays to store, each under the network it belongs to. */
  byCluster: Partial<Record<"mainnet-beta" | "devnet", unknown[]>>;
}

/**
 * Reads the contact channels of a backup. A channel belongs to one network, so only contacts stored
 * per network (`permissionsState.contactsByCluster`) are restored; nothing is ever assigned to a network
 * by guessing.
 */
export function planScopedBackupContactsRestore(params: { permissionsState: unknown }): BackupContactsRestorePlan {
  const perm =
    params.permissionsState && typeof params.permissionsState === "object"
      ? (params.permissionsState as { contactsByCluster?: Record<string, unknown> })
      : undefined;
  const byCluster: Partial<Record<"mainnet-beta" | "devnet", unknown[]>> = {};
  if (perm?.contactsByCluster && typeof perm.contactsByCluster === "object") {
    for (const c of ["mainnet-beta", "devnet"] as const) {
      const arr = perm.contactsByCluster[c];
      if (Array.isArray(arr)) byCluster[c] = arr;
    }
  }
  return { byCluster };
}

export interface InspectableCardStorage extends Pick<Storage, "getItem" | "setItem" | "removeItem"> {
  readonly length?: number;
  key?(index: number): string | null;
  hasEntry?(name: string): boolean;
}

const CANONICAL_UINT_RE = /^(0|[1-9]\d*)$/;

export type CardTapFloorRead =
  | { status: "absent"; floor: 0 }
  | { status: "valid"; floor: number }
  | { status: "malformed" }
  | { status: "unreadable" };

/**
 * Inspects a Spending Card's persisted numeric tap floor (`CARD_TAP_FLOOR_PREFIX`), distinguishing
 * absent, unreadable/indeterminate (sealed entry present but undecryptable or throwing), malformed,
 * and valid canonical decimal integers in `0..=1024`.
 */
export function inspectCardTapFloor(storage: InspectableCardStorage | null, cardAddress: string): CardTapFloorRead {
  if (!storage) return { status: "unreadable" };
  const key = `${CARD_TAP_FLOOR_PREFIX}${cardAddress}`;
  try {
    const raw = storage.getItem(key);
    if (raw === null) {
      if (typeof storage.hasEntry === "function" && storage.hasEntry(key)) {
        return { status: "unreadable" };
      }
      return { status: "absent", floor: 0 };
    }
    if (!CANONICAL_UINT_RE.test(raw)) return { status: "malformed" };
    const val = Number(raw);
    if (!Number.isSafeInteger(val) || val < 0 || val > CARD_MAX_TAPS) return { status: "malformed" };
    return { status: "valid", floor: val };
  } catch {
    return { status: "unreadable" };
  }
}

export function readCardTapFloor(storage: InspectableCardStorage | null, cardAddress: string): number {
  const res = inspectCardTapFloor(storage, cardAddress);
  return res.status === "valid" ? res.floor : 0;
}

export type WalletRestoreGenerationRead =
  | { status: "absent"; generation: 0 }
  | { status: "valid"; generation: number }
  | { status: "unreadable" };

export function readWalletRestoreGeneration(storage: InspectableCardStorage | null): WalletRestoreGenerationRead {
  if (!storage) return { status: "unreadable" };
  try {
    const raw = storage.getItem(WALLET_RESTORE_GEN_KEY);
    if (raw === null) {
      if (typeof storage.hasEntry === "function" && storage.hasEntry(WALLET_RESTORE_GEN_KEY)) {
        return { status: "unreadable" };
      }
      return { status: "absent", generation: 0 };
    }
    if (!CANONICAL_UINT_RE.test(raw)) return { status: "unreadable" };
    const val = Number(raw);
    if (!Number.isSafeInteger(val) || val < 0) return { status: "unreadable" };
    return { status: "valid", generation: val };
  } catch {
    return { status: "unreadable" };
  }
}

/**
 * Advances and reads back the wallet-local restore generation BEFORE activating a restored seed,
 * atomically invalidating all prior local Spending Card signing provenance for that wallet (including
 * cards omitted from older backups). Fails closed if storage cannot persist or read back the update.
 */
export function advanceWalletRestoreGeneration(
  storage: InspectableCardStorage | null,
): { ok: true; generation: number } | { ok: false; reason: string } {
  if (!storage) return { ok: false, reason: "Browser storage is unavailable." };
  const cur = readWalletRestoreGeneration(storage);
  const next = cur.status === "valid" || cur.status === "absent" ? cur.generation + 1 : Math.max(1, Date.now());
  const nextStr = String(next);
  try {
    storage.setItem(WALLET_RESTORE_GEN_KEY, nextStr);
    const verify = storage.getItem(WALLET_RESTORE_GEN_KEY);
    if (verify !== nextStr) {
      return { ok: false, reason: "Restore generation read-back mismatch." };
    }
    return { ok: true, generation: next };
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * Starts the restore of a seed or backup by advancing the restore generation, or throws, and then the restore must
 * stop: without the new generation this browser would still take Cards it made earlier for its own, and could sign
 * with a one-time key that another device has used meanwhile. Without any storage no Card is ever payable here, so
 * there is nothing to invalidate.
 */
export function startWalletRestore(storage: InspectableCardStorage | null): void {
  if (!storage || advanceWalletRestoreGeneration(storage).ok) return;
  throw new Error(
    "Nothing was restored, because this browser could not store the record that keeps older Spending Cards from signing twice. Your funds are safe. Free some browser storage or use another browser, then restore again.",
  );
}

export type CardProvenanceRead =
  | { status: "absent" }
  | { status: "local"; generation: number }
  | { status: "imported" }
  | { status: "unreadable" };

export function readCardProvenance(storage: InspectableCardStorage | null, cardAddress: string): CardProvenanceRead {
  if (!storage) return { status: "unreadable" };
  const key = `${CARD_PROVENANCE_PREFIX}${cardAddress}`;
  try {
    const raw = storage.getItem(key);
    if (raw === null) {
      if (typeof storage.hasEntry === "function" && storage.hasEntry(key)) {
        return { status: "unreadable" };
      }
      return { status: "absent" };
    }
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return { status: "unreadable" };
    const rec = parsed as { kind?: unknown; generation?: unknown };
    if (rec.kind === "imported") return { status: "imported" };
    if (
      rec.kind === "local" &&
      typeof rec.generation === "number" &&
      Number.isSafeInteger(rec.generation) &&
      rec.generation >= 0
    ) {
      return { status: "local", generation: rec.generation };
    }
    return { status: "unreadable" };
  } catch {
    return { status: "unreadable" };
  }
}

/**
 * Records local Spending Card creation under `audren-card-tap:${cardAddress}`: preserves `max(existingValidFloor, 0)`,
 * writes and reads back the plain decimal floor FIRST, then writes and reads back `"local"` provenance bound to the
 * current restore generation LAST so an interrupted write leaves the card fail-closed (reclaim-only).
 */
export function markCardLocalCreated(
  storage: InspectableCardStorage | null,
  cardAddress: string,
  generation: number,
): { ok: true; floor: number } | { ok: false; reason: string } {
  if (!storage) return { ok: false, reason: "Browser storage is unavailable." };
  if (!Number.isSafeInteger(generation) || generation < 0) {
    return { ok: false, reason: "Invalid restore generation." };
  }
  const existing = inspectCardTapFloor(storage, cardAddress);
  if (existing.status === "unreadable" || existing.status === "malformed") {
    return { ok: false, reason: "Existing card tap floor is unreadable or malformed." };
  }
  const floor = Math.max(existing.floor, 0);
  const floorKey = `${CARD_TAP_FLOOR_PREFIX}${cardAddress}`;
  const provKey = `${CARD_PROVENANCE_PREFIX}${cardAddress}`;
  const floorStr = String(floor);
  const provStr = JSON.stringify({ kind: "local", generation });
  try {
    storage.setItem(floorKey, floorStr);
    if (storage.getItem(floorKey) !== floorStr) {
      return { ok: false, reason: "Tap floor read-back mismatch." };
    }
    storage.setItem(provKey, provStr);
    if (storage.getItem(provKey) !== provStr) {
      return { ok: false, reason: "Card provenance read-back mismatch." };
    }
    return { ok: true, floor };
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * Exports all valid numeric Spending Card tap floors (`0..=1024`, preserving explicit `"0"`) plus
 * `__nonce__:` entries for encrypted vault backups. Local-only provenance and restore generation
 * keys are intentionally excluded from portable backups.
 */
export function exportCardTapFloorsStrict(
  storage: InspectableCardStorage | null,
  nonceMap: Record<string, number>,
): Record<string, number> {
  const out: Record<string, number> = {};
  if (storage && typeof storage.length === "number" && typeof storage.key === "function") {
    for (let i = 0; i < storage.length; i++) {
      const k = storage.key(i);
      if (k && k.startsWith(CARD_TAP_FLOOR_PREFIX)) {
        const cardAddr = k.slice(CARD_TAP_FLOOR_PREFIX.length);
        const r = inspectCardTapFloor(storage, cardAddr);
        if (r.status === "valid" && r.floor >= 0) {
          out[cardAddr] = r.floor;
        }
      }
    }
  }
  for (const [k, v] of Object.entries(nonceMap)) {
    if (Number.isInteger(v) && v >= 0) out[`__nonce__:${k}`] = v;
  }
  return out;
}

/**
 * Restores Spending Card tap floors from an encrypted backup under per-card locks (`audren-card-tap:${cardPda}`).
 * Persists `"imported"` provenance BEFORE merging each numeric floor via `max`, and writes explicit `"0"` when
 * no prior floor exists so zero-floor backups round-trip cleanly without marking cards locally exclusive.
 */
export async function restoreCardTapFloorsLocked(
  storage: InspectableCardStorage | null,
  raw: Record<string, number> | undefined,
  withCardLock: <T>(cardPdaAddress: string, fn: () => T | Promise<T>) => Promise<T>,
): Promise<{
  nonces: Record<string, number>;
  attemptedFloors: number;
  failedFloors: number;
}> {
  const nonces: Record<string, number> = {};
  let attemptedFloors = 0;
  let failedFloors = 0;
  if (!raw || typeof raw !== "object") {
    return { nonces, attemptedFloors, failedFloors };
  }
  for (const [k, v] of Object.entries(raw)) {
    if (!Number.isInteger(v) || v < 0) continue;
    if (k.startsWith("__nonce__:")) {
      nonces[k.slice("__nonce__:".length)] = v;
      continue;
    }
    if (v > CARD_MAX_TAPS) continue;
    attemptedFloors += 1;
    if (!storage) {
      failedFloors += 1;
      continue;
    }
    try {
      await withCardLock(k, () => {
        const provKey = `${CARD_PROVENANCE_PREFIX}${k}`;
        const provStr = JSON.stringify({ kind: "imported" });
        storage.setItem(provKey, provStr);
        if (storage.getItem(provKey) !== provStr) {
          throw new Error("provenance read-back mismatch");
        }
        const existing = inspectCardTapFloor(storage, k);
        if (existing.status === "unreadable") {
          throw new Error("existing floor unreadable");
        }
        const target = existing.status === "valid" ? Math.max(existing.floor, v) : v;
        const shouldWrite = existing.status !== "valid" || target > existing.floor;
        if (shouldWrite) {
          const floorKey = `${CARD_TAP_FLOOR_PREFIX}${k}`;
          const targetStr = String(target);
          storage.setItem(floorKey, targetStr);
          if (storage.getItem(floorKey) !== targetStr) {
            throw new Error("floor read-back mismatch");
          }
        }
      });
    } catch {
      failedFloors += 1;
    }
  }
  return { nonces, attemptedFloors, failedFloors };
}

export type CardTapEligibilityStatus =
  | "exclusive"
  | "exhausted"
  | "no_storage"
  | "no_web_locks"
  | "imported"
  | "stale_generation"
  | "legacy_unknown"
  | "unreadable_state";

export interface CardTapEligibility {
  exclusive: boolean;
  status: CardTapEligibilityStatus;
  safeNextTap: number;
  remainingTaps: number;
  reason?: string;
}

/**
 * Fail-closed Spending Card signing-provenance state machine.
 * Tapping (`0x0F` / `0x12`) requires:
 *   1. Working durable storage (`storage !== null`) and readable restore generation,
 *   2. Enforceable origin-wide Web Locks (`navigator.locks.request`),
 *   3. A valid canonical numeric floor (`0..=1024`, including `"0"`),
 *   4. A verified `"local"` provenance record matching the current wallet-local restore generation,
 *   5. Remaining taps (`Math.max(chainNextTap, floor) < 1024`).
 * All other states remain reclaim-only via zero-wait deterministic `0x11 CardReclaim mode=0`.
 */
export function evaluateCardTapEligibility(params: {
  storage: InspectableCardStorage | null;
  cardAddress: string;
  chainNextTap: number;
  originWebLocks?: boolean;
}): CardTapEligibility {
  const chainTap = Math.max(0, Math.min(CARD_MAX_TAPS, Math.trunc(params.chainNextTap)));
  if (!params.storage) {
    return {
      exclusive: false,
      status: "no_storage",
      safeNextTap: chainTap,
      remainingTaps: Math.max(0, CARD_MAX_TAPS - chainTap),
      reason:
        "Protected browser storage is unavailable, so this Card is reclaim-only here. Reclaim funds back to your wallet and open a fresh Card in a browser with durable storage and Web Locks.",
    };
  }
  const webLocksOk = params.originWebLocks ?? hasOriginWebLocks();
  const floorRead = inspectCardTapFloor(params.storage, params.cardAddress);
  const effectiveFloor = floorRead.status === "valid" ? floorRead.floor : 0;
  const safeNextTap = Math.max(chainTap, effectiveFloor);
  const remainingTaps = Math.max(0, CARD_MAX_TAPS - safeNextTap);

  if (!webLocksOk) {
    return {
      exclusive: false,
      status: "no_web_locks",
      safeNextTap,
      remainingTaps,
      reason:
        "This browser does not support origin-wide Web Locks to prevent concurrent tabs from reusing a one-time signature. Reclaim this Card and open a fresh Card in a browser with durable storage and Web Locks.",
    };
  }

  const genRead = readWalletRestoreGeneration(params.storage);
  const provRead = readCardProvenance(params.storage, params.cardAddress);
  if (
    genRead.status === "unreadable" ||
    floorRead.status === "unreadable" ||
    floorRead.status === "malformed" ||
    provRead.status === "unreadable"
  ) {
    return {
      exclusive: false,
      status: "unreadable_state",
      safeNextTap,
      remainingTaps,
      reason:
        "This Card's local signing state could not be verified safely, so tapping is disabled. Reclaim remaining funds via instant cold-seed recovery and open a fresh Card.",
    };
  }

  if (provRead.status === "imported") {
    return {
      exclusive: false,
      status: "imported",
      safeNextTap,
      remainingTaps,
      reason:
        "This Card was restored from a backup or another device and is reclaim-only to prevent one-time signature reuse. Reclaim remaining funds (instant, zero wait) and open a fresh Card.",
    };
  }

  if (provRead.status === "absent" || floorRead.status === "absent") {
    return {
      exclusive: false,
      status: "legacy_unknown",
      safeNextTap,
      remainingTaps,
      reason:
        "This Card lacks verified exclusive local provenance in this browser, so tapping is disabled to protect its one-time signatures. Reclaim remaining funds (instant, zero wait) and open a fresh Card.",
    };
  }

  if (provRead.generation !== genRead.generation) {
    return {
      exclusive: false,
      status: "stale_generation",
      safeNextTap,
      remainingTaps,
      reason:
        "This wallet seed was restored in this browser after this Card was created, so this Card is now reclaim-only to prevent cross-device signature reuse. Reclaim remaining funds and open a fresh Card.",
    };
  }

  if (safeNextTap >= CARD_MAX_TAPS) {
    return {
      exclusive: false,
      status: "exhausted",
      safeNextTap: CARD_MAX_TAPS,
      remainingTaps: 0,
      reason: "All 1,024 one-time taps on this Card have been used. Reclaim remaining funds and open a fresh Card.",
    };
  }

  return {
    exclusive: true,
    status: "exclusive",
    safeNextTap,
    remainingTaps,
  };
}

/**
 * Verifies full wallet-derived ownership binding of an on-chain 288-byte active Spending Card:
 * exact `cardId`, `wotsRoot` (signing root), `recoveryRoot`, `configHash`, canonical `cardPda`,
 * and canonical `cardAtaPda`. Must run before cold reclaim (when uncached), funding, or tapping
 * so a look-alike account carrying this wallet's `cardId`/`recoveryRoot` with a foreign `wotsRoot`
 * can never be mistaken for this wallet's card.
 */
export function verifyDiscoveredCardOwnership(params: {
  masterSeed32: Uint8Array;
  effectiveCardNonce: number;
  parsedCard: ParsedCardAccount;
  cardPdaAddress: string;
  programId?: string;
}): { ok: true; signer: PqSpendingCard } | { ok: false; reason: string } {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const p = params.parsedCard;
  const isSol = p.assetKind === ASSET_KIND.NATIVE_SOL;
  const mintKey = isSol ? new Uint8Array(32) : pubkeyBytes(p.mintKey);
  const { cardSeed, recoverySeed, nonce32 } = deriveCardSeedsFromMaster(params.masterSeed32, params.effectiveCardNonce);
  const expectedCardId = matchesDerivedCardId({
    cardSeed,
    recoverySeed,
    nonce32,
    assetKind: p.assetKind,
    mintKey,
    reclaimDest: p.reclaimDest,
    inactivitySlots: p.inactivitySlots,
    expectedCardId: p.cardId,
  });
  if (!expectedCardId) {
    return { ok: false, reason: "On-chain cardId does not match this wallet's derived Spending Card." };
  }
  const signer = PqSpendingCard.fromPersistedState(cardSeed, recoverySeed, expectedCardId, p.nextTap);
  if (!bytesEqual(signer.recoveryRoot, p.recoveryRoot)) {
    return { ok: false, reason: "On-chain recoveryRoot does not match this wallet's recovery key." };
  }
  if (!bytesEqual(signer.root, p.wotsRoot)) {
    return { ok: false, reason: "On-chain signing root (wotsRoot) belongs to a different key — look-alike Card rejected." };
  }
  const expectedCfgHash = computeCardConfigHash({
    assetKind: p.assetKind,
    mintKey,
    wotsRoot: signer.root,
    recoveryRoot: signer.recoveryRoot,
    reclaimDest: p.reclaimDest,
    inactivitySlots: p.inactivitySlots,
  });
  if (!bytesEqual(expectedCfgHash, p.configHash)) {
    return { ok: false, reason: "On-chain configHash does not match derived Card parameters." };
  }
  const expectedPda = signer.bindToCard({ ...p, mintKey, programId: pid });
  if (expectedPda !== params.cardPdaAddress) {
    return { ok: false, reason: "Card address does not match canonical PDA for these parameters." };
  }
  if (!isSol && p.cardAtaKey !== cardAtaPda(pid, expectedPda).address) {
    return { ok: false, reason: "Card token account does not match canonical card_ata PDA." };
  }
  return { ok: true, signer };
}

/**
 * Preflights exact serialized wire size for optional atomic `[...(ataIx), 0x11 CardReclaim, 0x0C InitSpendingCard]`,
 * returning `"atomic"` when the complete signed legacy transaction fits `<= 1,232 B` (or `"split_2tx"` otherwise).
 */
export function selectAtomicOrSplitReclaimPlan(params: {
  feePayer: string;
  recentBlockhash: string;
  reclaimIxs: readonly SolanaInstruction[];
  replaceIxs: readonly SolanaInstruction[];
  maxLegacyBytes?: number;
}): { mode: "atomic"; wireBytes: number } | { mode: "split_2tx"; combinedWireBytes: number } {
  const maxBytes = params.maxLegacyBytes ?? 1_232;
  const combined = [...params.reclaimIxs, ...params.replaceIxs];
  const compiled = compileLegacyMessage({
    feePayer: params.feePayer,
    recentBlockhash: params.recentBlockhash,
    instructions: combined,
  });
  const sigCountBytes = compiled.numRequiredSignatures < 128 ? 1 : 2;
  const wireBytes = sigCountBytes + compiled.numRequiredSignatures * 64 + compiled.messageBytes.byteLength;
  if (wireBytes <= maxBytes) {
    return { mode: "atomic", wireBytes };
  }
  return { mode: "split_2tx", combinedWireBytes: wireBytes };
}

/**
 * Fail-closed WOTS+ one-time tap reservation: persists `Math.max(chainNextTap, storedFloor) + 1`
 * as a canonical decimal string and reads it back BEFORE returning the leaf index to sign.
 * Throws if storage is unavailable, unreadable, or refuses writes so a failed tap retry can NEVER
 * reuse a WOTS+ leaf index (only valid on locally exclusive cards guarded by origin-wide Web Locks).
 */
export function reserveCardTapFloor(
  storage: InspectableCardStorage | null,
  cardAddress: string,
  nextTapToPersist: number,
): void {
  if (!storage) {
    throw new Error("Browser storage is unavailable — cannot safely advance one-time Spending Card counter without risking signature reuse.");
  }
  const key = `${CARD_TAP_FLOOR_PREFIX}${cardAddress}`;
  const inspected = inspectCardTapFloor(storage, cardAddress);
  if (inspected.status === "unreadable" || inspected.status === "malformed") {
    throw new Error(
      "Stored Spending Card counter is unreadable or malformed — tapping disabled to prevent one-time signature reuse. Reclaim remaining funds and open a fresh Card.",
    );
  }
  const prev = inspected.floor;
  if (prev >= nextTapToPersist) {
    throw new Error(
      `One-time Spending Card tap #${nextTapToPersist - 1} was already reserved (stored floor is ${prev}) — possibly in another tab. Refresh Card status before retrying.`,
    );
  }
  const expectedStr = String(nextTapToPersist);
  try {
    storage.setItem(key, expectedStr);
    const readBackRaw = storage.getItem(key);
    const readBack = readBackRaw !== null && CANONICAL_UINT_RE.test(readBackRaw) ? Number(readBackRaw) : -1;
    if (!Number.isSafeInteger(readBack) || readBack < nextTapToPersist) {
      throw new Error("read-back mismatch");
    }
  } catch (err) {
    throw new Error(
      `Could not durably save Spending Card tap counter (${err instanceof Error ? err.message : String(err)}). Reclaim this Card and open a fresh one in a browser with durable storage and Web Locks.`,
    );
  }
}

export type BearerLinkStatus = "outstanding" | "pending" | "claimed";

export interface SavedBearerLinkRecord {
  link: string;
  amountLabel: string;
  symbol: string;
  cluster: "mainnet-beta" | "devnet";
  createdAtMs: number;
  status?: BearerLinkStatus;
  archived?: boolean;
  linkIndex?: number;
  walletOwnerPkHex?: string;
}

/** Until its payment is on Solana a link is worth nothing, and a payment that never leaves frees it for reuse, so it is not shown. */
export const claimLinkIsFunded = (record: Pick<SavedBearerLinkRecord, "status">): boolean => record.status !== "pending";

export function loadBearerLinks(storage: Storage | null): SavedBearerLinkRecord[] {
  if (!storage) return [];
  try {
    const raw = storage.getItem(SAVED_BEARER_LINKS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as SavedBearerLinkRecord[]) : [];
  } catch {
    return [];
  }
}

/**
 * Persists ALL saved bearer links without silent truncation or silent storage-error swallowing.
 * Throws if browser storage rejects the write so unredeemed bearer seeds can never be lost silently.
 */
export function persistBearerLinksStrict(storage: Storage | null, links: readonly SavedBearerLinkRecord[]): void {
  if (!storage) {
    throw new Error("Browser storage is unavailable — cannot safely save your Claim Link before broadcasting. Enable storage or export a backup first.");
  }
  const serialized = JSON.stringify(links);
  try {
    storage.setItem(SAVED_BEARER_LINKS_KEY, serialized);
    if (storage.getItem(SAVED_BEARER_LINKS_KEY) !== serialized) {
      throw new Error("read-back verification failed");
    }
  } catch (err) {
    throw new Error(
      `Could not durably save Claim Link before broadcasting (${err instanceof Error ? err.message : String(err)}). Clear space or export a backup before creating more links.`,
    );
  }
}

/** Names of the locks that keep one tab from overwriting a record another tab has just stored. */
const BEARER_LINKS_LOCK = "audren:bearer_links_v1";
const DEFI_TICKETS_LOCK = "audren:defi_tickets_v1";

export function mergeBearerLinkLists(
  persisted: readonly SavedBearerLinkRecord[],
  inMemory: readonly SavedBearerLinkRecord[],
): SavedBearerLinkRecord[] {
  const byLink = new Map<string, SavedBearerLinkRecord>();
  for (const r of inMemory) {
    if (r && typeof r.link === "string" && r.link.length > 0) byLink.set(r.link, r);
  }
  for (const r of persisted) {
    if (r && typeof r.link === "string" && r.link.length > 0) byLink.set(r.link, r);
  }
  return Array.from(byLink.values()).sort((a, b) => (b.createdAtMs ?? 0) - (a.createdAtMs ?? 0));
}

export async function mutateBearerLinksLocked(
  storage: Storage | null,
  mutator: (current: SavedBearerLinkRecord[]) => SavedBearerLinkRecord[],
  opts?: { strict?: boolean; fallbackLinks?: readonly SavedBearerLinkRecord[] },
): Promise<{ links: SavedBearerLinkRecord[]; persisted: boolean; error?: string }> {
  return await runExclusive(BEARER_LINKS_LOCK, () => {
    const persisted = loadBearerLinks(storage);
    const current = opts?.fallbackLinks ? mergeBearerLinkLists(persisted, opts.fallbackLinks) : persisted;
    const next = mutator(current);
    if (opts?.strict !== false) {
      persistBearerLinksStrict(storage, next);
      return { links: next, persisted: true };
    }
    try {
      persistBearerLinksStrict(storage, next);
      return { links: next, persisted: true };
    } catch (err) {
      return { links: next, persisted: false, error: err instanceof Error ? err.message : String(err) };
    }
  });
}

export async function upsertBearerLinkStrictLocked(
  storage: Storage | null,
  record: SavedBearerLinkRecord,
): Promise<SavedBearerLinkRecord[]> {
  const res = await mutateBearerLinksLocked(storage, (existing) => {
    const idx = existing.findIndex((r) => r.link === record.link);
    return idx >= 0
      ? existing.map((r, i) => (i === idx ? { ...r, ...record, createdAtMs: r.createdAtMs || record.createdAtMs } : r))
      : [record, ...existing];
  });
  return res.links;
}

/**
 * Atomically reserves the next unused deterministic Claim Link index for `(cluster, walletOwnerPkHex)`
 * under the cross-tab storage lock BEFORE proof generation or broadcast so concurrent tabs never derive
 * the same bearer seed. Records of other wallets do not count. A link whose payment never left the browser is
 * removed from the list, which frees its index; one whose outcome is unknown stays and keeps it.
 */
export async function reserveNextBearerLinkIndexLocked<T>(
  storage: Storage | null,
  opts: {
    cluster: "mainnet-beta" | "devnet";
    walletOwnerPkHex: string;
    minIndex: bigint;
    buildForIndex: (linkIndex: bigint) => { record: SavedBearerLinkRecord; payload: T };
  },
): Promise<{ linkIndex: bigint; record: SavedBearerLinkRecord; payload: T; links: SavedBearerLinkRecord[] }> {
  return await runExclusive(BEARER_LINKS_LOCK, () => {
    const existing = loadBearerLinks(storage);
    const maxSavedIdx = existing.reduce((m, item) => {
      if (item.cluster !== opts.cluster) return m;
      if (item.walletOwnerPkHex !== opts.walletOwnerPkHex) return m;
      if (typeof item.linkIndex === "number" && Number.isInteger(item.linkIndex) && item.linkIndex >= m) {
        return item.linkIndex + 1;
      }
      return m;
    }, 0);
    const linkIndex = opts.minIndex > BigInt(maxSavedIdx) ? opts.minIndex : BigInt(maxSavedIdx);
    const built = opts.buildForIndex(linkIndex);
    const record: SavedBearerLinkRecord = {
      ...built.record,
      cluster: opts.cluster,
      linkIndex: Number(linkIndex),
      walletOwnerPkHex: opts.walletOwnerPkHex,
    };
    const idx = existing.findIndex((r) => r.link === record.link);
    const next =
      idx >= 0
        ? existing.map((r, i) => (i === idx ? { ...r, ...record, createdAtMs: r.createdAtMs || record.createdAtMs } : r))
        : [record, ...existing];
    persistBearerLinksStrict(storage, next);
    return { linkIndex, record, payload: built.payload, links: next };
  });
}

export async function mergeRestoredBearerLinksLocked(
  storage: Storage | null,
  restored: readonly SavedBearerLinkRecord[] | undefined,
): Promise<{ links: SavedBearerLinkRecord[]; persisted: boolean; error?: string }> {
  return await runExclusive(BEARER_LINKS_LOCK, () => mergeRestoredBearerLinks(storage, restored));
}

export function mergeRestoredBearerLinks(
  storage: Storage | null,
  restored: readonly SavedBearerLinkRecord[] | undefined,
): { links: SavedBearerLinkRecord[]; persisted: boolean; error?: string } {
  const current = loadBearerLinks(storage);
  if (!Array.isArray(restored) || restored.length === 0) return { links: current, persisted: true };
  const merged = mergeBearerLinkLists(current, restored);
  if (!storage) {
    return { links: merged, persisted: false, error: "Browser storage is unavailable" };
  }
  try {
    persistBearerLinksStrict(storage, merged);
    return { links: merged, persisted: true };
  } catch (err) {
    return {
      links: merged,
      persisted: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export interface PendingDefiTicketRecord {
  cluster: "mainnet-beta" | "devnet";
  ticketAddress: string;
  nf1Hex: string;
  srcAssetId: [number, number];
  srcMint: string;
  srcTokProg: string;
  escrowSrcAta: string;
  escrowDstAta: string;
  dstAssetId: [number, number];
  dstMint: string;
  dstTokProg: string;
  expirySlot: string;
  srcSymbol: string;
  dstSymbol: string;
  createdAtMs?: number;
  status?: "prepared" | "submitted" | "open";
}

export function loadPendingDefiTickets(storage: Storage | null): PendingDefiTicketRecord[] {
  if (!storage) return [];
  const list: PendingDefiTicketRecord[] = [];
  const seen = new Set<string>();
  const add = (rec: PendingDefiTicketRecord | null | undefined) => {
    if (!rec || !rec.ticketAddress || !rec.cluster) return;
    const k = `${rec.cluster}:${rec.ticketAddress}`;
    if (seen.has(k)) return;
    seen.add(k);
    list.push(rec);
  };
  try {
    const raw = storage.getItem(PENDING_DEFI_TICKETS_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) for (const r of parsed) add(r as PendingDefiTicketRecord);
    }
  } catch {
    // ignore corrupt entry
  }
  return list;
}

function savePendingDefiTicketsStrict(storage: Storage | null, list: readonly PendingDefiTicketRecord[]): void {
  if (!storage) {
    throw new Error("Browser storage is unavailable — cannot safely save DeFi escrow recovery record before broadcasting.");
  }
  try {
    if (list.length === 0) {
      storage.removeItem(PENDING_DEFI_TICKETS_KEY);
    } else {
      const serialized = JSON.stringify(list);
      storage.setItem(PENDING_DEFI_TICKETS_KEY, serialized);
      if (storage.getItem(PENDING_DEFI_TICKETS_KEY) !== serialized) {
        throw new Error("read-back verification failed");
      }
    }
  } catch (err) {
    throw new Error(
      `Could not durably save DeFi escrow recovery journal (${err instanceof Error ? err.message : String(err)}). Enable storage before swapping.`,
    );
  }
}

export function upsertPendingDefiTicket(
  storage: Storage | null,
  record: PendingDefiTicketRecord,
): PendingDefiTicketRecord[] {
  const existing = loadPendingDefiTickets(storage);
  const k = `${record.cluster}:${record.ticketAddress}`;
  const prior = existing.find((r) => `${r.cluster}:${r.ticketAddress}` === k);
  if (
    prior &&
    record.status === "prepared" &&
    (prior.status === "open" || prior.dstMint !== record.dstMint || prior.srcMint !== record.srcMint)
  ) {
    throw new Error(
      "Another swap escrow ticket is already active for this note — settle or refund it before starting a new swap.",
    );
  }
  const filtered = existing.filter((r) => `${r.cluster}:${r.ticketAddress}` !== k);
  const next = [record, ...filtered];
  savePendingDefiTicketsStrict(storage, next);
  return next;
}

export function removePendingDefiTicket(
  storage: Storage | null,
  cluster: "mainnet-beta" | "devnet",
  ticketAddress: string,
  preparedBy?: PendingDefiTicketRecord,
): PendingDefiTicketRecord[] {
  const existing = loadPendingDefiTickets(storage);
  if (preparedBy) {
    // Another tab or a sync may already have established that the escrow is
    // open. A failed preparation must never erase that recovery record.
    const current = existing.find((r) => r.cluster === cluster && r.ticketAddress === ticketAddress);
    if (current?.status !== "prepared" || current.createdAtMs !== preparedBy.createdAtMs ||
        current.expirySlot !== preparedBy.expirySlot || current.dstMint !== preparedBy.dstMint) return existing;
  }
  const next = existing.filter((r) => !(r.cluster === cluster && r.ticketAddress === ticketAddress));
  try {
    savePendingDefiTicketsStrict(storage, next);
  } catch {
    // Best effort on removal
  }
  return next;
}

export async function upsertPendingDefiTicketLocked(
  storage: Storage | null,
  record: PendingDefiTicketRecord,
): Promise<PendingDefiTicketRecord[]> {
  return await runExclusive(DEFI_TICKETS_LOCK, () => upsertPendingDefiTicket(storage, record));
}

export async function removePendingDefiTicketLocked(
  storage: Storage | null,
  cluster: "mainnet-beta" | "devnet",
  ticketAddress: string,
  preparedBy?: PendingDefiTicketRecord,
): Promise<PendingDefiTicketRecord[]> {
  return await runExclusive(DEFI_TICKETS_LOCK, () =>
    removePendingDefiTicket(storage, cluster, ticketAddress, preparedBy),
  );
}
