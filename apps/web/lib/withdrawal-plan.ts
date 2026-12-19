import {
  PAUSE_STATE,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  WSOL_MINT,
  computeToken2022TransferFee,
  deriveAssetId,
  formatTokenAmount,
  parseTokenAmount,
  selectSpendableNotes,
  stealthDirPda,
  type AssetIdKb,
  type NoteSelectionResult,
  type ProofSuiteId,
  type RecoveredNote,
} from "@audren-xyz/sdk";

export type PaymentPlanRoute =
  | "full_exit"
  | "partial_spend_payout"
  | "blocked"
  | "insufficient_balance"
  | "consolidate_first";

export interface PaymentPlan {
  route: PaymentPlanRoute;
  selection: NoteSelectionResult;
  feeDeductedFromExit: boolean;
  summary: string;
  privacyNote: string;
}

function planPaymentRoute(params: {
  intent: "public_payout";
  mint: string;
  amount: bigint;
  feeAtomic: bigint;
  notes: readonly RecoveredNote[];
  poolPauseState: number;
}): PaymentPlan {
  const { mint, amount, feeAtomic, notes, poolPauseState } = params;
  const assetId = deriveAssetId(mint);
  if (poolPauseState >= PAUSE_STATE.HARD) {
    const sel = selectSpendableNotes(notes, assetId, amount);
    return {
      route: "blocked",
      selection: sel,
      feeDeductedFromExit: false,
      summary: "Pool is hard-frozen by governance — withdrawals are temporarily paused.",
      privacyNote: "Your shielded notes remain intact and verifiable via seed recovery.",
    };
  }

  // First check exact 1-or-2-note match for full exit (gross == amount, fee deducted from exit).
  const grossSel = selectSpendableNotes(notes, assetId, amount);
  if (grossSel.ok && grossSel.exactMatch && grossSel.totalSelected > feeAtomic) {
    return {
      route: "full_exit",
      selection: grossSel,
      feeDeductedFromExit: true,
      summary: "Full public exit via SpendMasp (zero private change; stays open under Soft Pause).",
      privacyNote: "Public payout amount and recipient are visible on Solana; input note origin stays hidden.",
    };
  }

  // Next check `amount + feeAtomic` (exact match -> zero-change full exit; surplus -> partial spend with private change).
  const withFeeSel = selectSpendableNotes(notes, assetId, amount + feeAtomic);
  if (withFeeSel.ok) {
    if (withFeeSel.exactMatch) {
      return {
        route: "full_exit",
        selection: withFeeSel,
        feeDeductedFromExit: false,
        summary: "Full public exit via SpendMasp (exact note match, zero private change).",
        privacyNote: "Public payout amount and recipient are visible on Solana; input note origin stays hidden.",
      };
    }
    if (poolPauseState === PAUSE_STATE.SOFT) {
      return {
        route: "blocked",
        selection: withFeeSel,
        feeDeductedFromExit: false,
        summary: "Soft Pause is active — full exits (exact 1-or-2-note balance with zero private change) remain open; partial payouts with new private change are paused.",
        privacyNote: "Select an exact note balance or leave amount blank for a full exit.",
      };
    }
    return {
      route: "partial_spend_payout",
      selection: withFeeSel,
      feeDeductedFromExit: false,
      summary: "Direct partial public withdrawal via SpendMasp (single-hop payout + private change back to your Vault).",
      privacyNote: "Public payout amount and recipient are visible on Solana; your remaining Vault change stays private.",
    };
  }

  if (withFeeSel.needsConsolidation) {
    return {
      route: "consolidate_first",
      selection: withFeeSel,
      feeDeductedFromExit: false,
      summary: "Balance spans 3+ small notes — merge 2 notes privately first (2-in/1-out SpendMasp), then withdraw.",
      privacyNote: "Merging keeps your combined balance completely shielded.",
    };
  }

  return {
    route: "insufficient_balance",
    selection: withFeeSel,
    feeDeductedFromExit: false,
    summary: "Insufficient shielded balance to cover withdrawal amount plus relay fee.",
    privacyNote: "Shield additional funds or lower the withdrawal amount.",
  };
}

export interface WithdrawalQuoteInfo {
  operation: "exit" | "spend";
  feeAmt: bigint;
  feeDest?: string;
  feeAta?: string;
  quoteId?: string;
  ataRentLam: bigint;
  /** Server-advertised quote expiry timestamp in ms (from `GatewayQuoteResponse.expiresAtMs`). */
  expiresAtMs?: number;
  /** Client timestamp when the quote was fetched. */
  quotedAtMs?: number;
  /** Gateway pricing mode (`cost-recovery` vs `subsidized`). */
  pricingMode?: "cost-recovery" | "subsidized";
  /** Gateway pricing source (`native-sol`, `stablecoin`, `jupiter-price`, `operator-rate`, `subsidized`). */
  pricingSource?: string;
}

export const QUOTE_REUSE_SAFETY_MARGIN_MS = 15_000;
export const QUOTE_FALLBACK_MAX_AGE_MS = 40_000;

export interface WithdrawalPreviewContext {
  mint: string;
  targetAmt: bigint;
  dstOwner: string;
  gatewayUrl: string;
  dstAtaMissing: boolean;
  escrowAtaMissing: boolean;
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
 * Strictly filters recovered unspent notes to those belonging to `mint` with positive amount,
 * preserving recovery order so single-asset operations (e.g. blank-amount Withdraw) never mix
 * WSOL/other-asset notes returned by `AudrenLedgerState.recoverFromLedger`.
 */
export function filterNotesByMint(notes: readonly RecoveredNote[], mint: string): RecoveredNote[] {
  const aid = deriveAssetId(mint);
  return notes.filter((n) => n.amount > 0n && n.assetId[0] === aid[0] && n.assetId[1] === aid[1]);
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
  return parseTokenAmount(trimmed, decimals);
}

/**
 * Shared SSOT for blank-amount self-split (preview + execution): halves the spendable balance
 * remaining after relay fees so displayed private change matches the verified proof to the exact atomic unit.
 */
export function computeDefaultSelfSplitAmount(balance: bigint, feeAtomic: bigint): bigint {
  return balance > feeAtomic ? (balance - feeAtomic) / 2n : 0n;
}

/**
 * Default gross withdrawal target when the user leaves the Exit amount blank ("Full exit").
 * Sums up to the 2 largest unspent notes so 1-note and 2-note vaults exit 100% of their
 * balance in a single atomic `0x04 SpendMasp` full-exit proof (1 fee instead of 2), while 3+ note vaults
 * atomically exit their 2 largest notes (exact 2-input gross match) and leave smaller notes
 * safely untouched in the Vault.
 */
export function defaultFullExitTarget(notes: readonly RecoveredNote[]): bigint | null {
  const positive = notes.filter((n) => n.amount > 0n);
  if (positive.length === 0) return null;
  if (positive.length === 1) return positive[0].amount;
  let max1 = 0n;
  let max2 = 0n;
  for (const n of positive) {
    if (n.amount >= max1) {
      max2 = max1;
      max1 = n.amount;
    } else if (n.amount > max2) {
      max2 = n.amount;
    }
  }
  return max1 + max2;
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
 * Requires fresh on-chain `notesKey`, `poolPauseState`, `transferFeeKey`, and `[dstAtaMissing, escrowAtaMissing]`
 * to match the displayed preview 100%, in addition to `isWithdrawalQuoteReusable`.
 */
export function canReuseWithdrawalPreview(params: {
  preview: (WithdrawalPreviewContext & { plan: ResolvedWithdrawalPlan }) | null;
  fresh: WithdrawalPreviewContext;
  isDirect: boolean;
  nowMs?: number;
}): boolean {
  const { preview, fresh, isDirect, nowMs } = params;
  if (isDirect || !preview) return false;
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
    preview.escrowAtaMissing !== fresh.escrowAtaMissing ||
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

export type ResolvedWithdrawalRoute =
  | "full_exit"
  | "partial_spend_payout"
  | "blocked"
  | "insufficient_balance"
  | "consolidate_first";

export interface ResolvedWithdrawalPlan {
  route: ResolvedWithdrawalRoute;
  plan: PaymentPlan;
  quote: WithdrawalQuoteInfo | null;
  feeAmt: bigint;
  /** Exact withdrawal amount passed into `0x04 SpendMasp` (`pubOut` = `targetAmt`, or `totalSelected - feeAmt` on exact gross exit). */
  targetAmt: bigint;
  selectedTotal: bigint;
  privateChange: bigint;
  pubOut: bigint;
  recipientNet: bigint;
  transferFeeHops: 0 | 1;
  transferFeeWithheld: bigint;
  transferFeeBps: number;
  transferFeeMax?: bigint;
  transferFeeKey: string;
  summary: string;
  privacyNote: string;
}

function anyOneOrTwoNoteSumInRange(
  notes: readonly RecoveredNote[],
  mint: string,
  loExclusive: bigint,
  hiInclusive: bigint,
): boolean {
  if (hiInclusive <= loExclusive) return false;
  const aid = deriveAssetId(mint);
  const eligible: bigint[] = [];
  for (const n of notes) {
    if (n.amount > 0n && n.assetId[0] === aid[0] && n.assetId[1] === aid[1]) {
      eligible.push(n.amount);
    }
  }
  for (let i = 0; i < eligible.length; i++) {
    if (eligible[i] > loExclusive && eligible[i] <= hiInclusive) return true;
    for (let j = i + 1; j < eligible.length; j++) {
      const s = eligible[i] + eligible[j];
      if (s > loExclusive && s <= hiInclusive) return true;
    }
  }
  return false;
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
        transferFeeWithheld: h1,
        transferFeeBps: effectiveBps,
        transferFeeMax: effectiveMax,
        transferFeeKey,
        summary: "Net payout after fees is 0 — withdraw a larger amount or switch submission route.",
        privacyNote: params.plan.privacyNote,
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
      transferFeeWithheld: h1,
      transferFeeBps: effectiveBps,
      transferFeeMax: effectiveMax,
      transferFeeKey,
      summary: params.plan.summary,
      privacyNote: params.plan.privacyNote,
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
        transferFeeWithheld: h1,
        transferFeeBps: effectiveBps,
        transferFeeMax: effectiveMax,
        transferFeeKey,
        summary: "Net payout after Token-2022 transfer fees is 0 — enter a larger withdrawal amount.",
        privacyNote: params.plan.privacyNote,
      };
    }
    const zeroChangeSummary =
      privateChange === 0n
        ? "Exact-amount public withdrawal via SpendMasp (zero private change left in Vault)."
        : params.plan.summary;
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
      transferFeeWithheld: h1,
      transferFeeBps: effectiveBps,
      transferFeeMax: effectiveMax,
      transferFeeKey,
      summary: zeroChangeSummary,
      privacyNote:
        "Public payout amount and recipient are visible on Solana; your remaining Vault balance stays private.",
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
    transferFeeWithheld: 0n,
    transferFeeBps: effectiveBps,
    transferFeeMax: effectiveMax,
    transferFeeKey,
    summary: params.plan.summary,
    privacyNote: params.plan.privacyNote,
  };
}

/**
 * Single Source of Truth for BOTH live withdrawal preview AND actual withdrawal execution.
 *
 * Invariants guaranteed across ALL assets (SOL, Classic SPL, Token-2022) and ALL pool states:
 * 1. Preview and click execution ALWAYS agree 100% on route (`0x04 SpendMasp` full exit vs partial/escrow payout),
 *    relay fee, private change, Token-2022 hop count (1 vs 2), and exact net recipient proceeds.
 * 2. When `route === "full_exit"`, `quote.operation` is ALWAYS `"exit"` (or `null` in Direct Self-Pay).
 * 3. When `route === "one_way_escrow_payout"`, `quote.operation` is ALWAYS `"swap"` (or `null` in Direct Self-Pay).
 * 4. Multi-note exact exits (`[100, 20]` or `[60, 40, 20]` requesting `100 - exitFee`) ALWAYS discover the
 *    cheaper exact `0x04 SpendMasp` full exit without unnecessarily selecting escrow or demanding consolidation!
 */
export async function resolveWithdrawalPlan(params: {
  mint: string;
  targetAmt: bigint;
  notes: readonly RecoveredNote[];
  poolPauseState: number;
  isDirect: boolean;
  hasTransferFee?: boolean;
  transferFeeBps?: number;
  transferFeeMax?: bigint;
  transferFeeEpochUnknown?: boolean;
  fetchQuote?: (op: "exit" | "spend", suiteId: ProofSuiteId) => Promise<WithdrawalQuoteInfo>;
}): Promise<ResolvedWithdrawalPlan> {
  const { mint, targetAmt, notes, poolPauseState, isDirect } = params;
  const t22Opts = {
    hasTransferFee: params.hasTransferFee,
    transferFeeBps: params.transferFeeBps,
    transferFeeMax: params.transferFeeMax,
    transferFeeEpochUnknown: params.transferFeeEpochUnknown,
  };

  const initialPlan = planPaymentRoute({
    intent: "public_payout",
    mint,
    amount: targetAmt,
    feeAtomic: 0n,
    notes,
    poolPauseState,
  });

  if (poolPauseState >= PAUSE_STATE.HARD) {
    return finalizeResolved({
      route: "blocked",
      plan: initialPlan,
      quote: null,
      targetAmt,
      mint,
      ...t22Opts,
    });
  }

  if (isDirect || !params.fetchQuote) {
    const r: ResolvedWithdrawalRoute =
      initialPlan.route === "full_exit"
        ? "full_exit"
        : initialPlan.route === "partial_spend_payout"
          ? "partial_spend_payout"
          : initialPlan.route === "blocked"
            ? "blocked"
            : initialPlan.route === "consolidate_first"
              ? "consolidate_first"
              : "insufficient_balance";
    return finalizeResolved({
      route: r,
      plan: initialPlan,
      quote: null,
      targetAmt,
      mint,
      ...t22Opts,
    });
  }

  const suiteForPlan = (p: PaymentPlan): ProofSuiteId =>
    p.selection.ok && p.selection.selected.length === 2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;

  const quoteAndPlan = async (
    op: "exit" | "spend",
    initialSuite: ProofSuiteId,
  ): Promise<{ quote: WithdrawalQuoteInfo; plan: PaymentPlan }> => {
    const q1 = await params.fetchQuote!(op, initialSuite);
    const p1 = planPaymentRoute({
      intent: "public_payout",
      mint,
      amount: targetAmt,
      feeAtomic: q1.feeAmt,
      notes,
      poolPauseState,
    });
    const actualSuite = suiteForPlan(p1);
    if (actualSuite !== initialSuite && p1.selection.ok) {
      const q2 = await params.fetchQuote!(op, actualSuite);
      const p2 = planPaymentRoute({
        intent: "public_payout",
        mint,
        amount: targetAmt,
        feeAtomic: q2.feeAmt,
        notes,
        poolPauseState,
      });
      return { quote: q2, plan: p2 };
    }
    return { quote: q1, plan: p1 };
  };

  const initialSuite = suiteForPlan(initialPlan);

  // Case I: Exact gross match or Soft Pause -> quote `exit` FIRST!
  if (initialPlan.route === "full_exit" || poolPauseState === PAUSE_STATE.SOFT) {
    const { quote: exitQ, plan: exitPlan } = await quoteAndPlan("exit", initialSuite);
    if (exitPlan.route === "full_exit") {
      return finalizeResolved({
        route: "full_exit",
        plan: exitPlan,
        quote: exitQ,
        targetAmt,
        mint,
        ...t22Opts,
      });
    }
    if (poolPauseState === PAUSE_STATE.SOFT) {
      const softRoute: ResolvedWithdrawalRoute =
        exitPlan.route === "insufficient_balance" ? "insufficient_balance" : "blocked";
      return finalizeResolved({
        route: softRoute,
        plan: exitPlan,
        quote: exitQ,
        targetAmt,
        mint,
        ...t22Opts,
      });
    }
    const { quote: spendQ, plan: spendPlan } = await quoteAndPlan("spend", suiteForPlan(exitPlan));
    if (spendPlan.route === "partial_spend_payout" || (spendPlan.route === "full_exit" && !spendPlan.feeDeductedFromExit)) {
      return finalizeResolved({
        route: "partial_spend_payout",
        plan: spendPlan,
        quote: spendQ,
        targetAmt,
        mint,
        ...t22Opts,
      });
    }
    const fallbackRoute: ResolvedWithdrawalRoute =
      spendPlan.route === "consolidate_first"
        ? "consolidate_first"
        : spendPlan.route === "blocked"
          ? "blocked"
          : "insufficient_balance";
    return finalizeResolved({
      route: fallbackRoute,
      plan: spendPlan,
      quote: spendQ,
      targetAmt,
      mint,
      ...t22Opts,
    });
  }

  // Case II: Live pool & non-exact gross amount -> quote `spend`, and check if any 1-or-2-note sum
  // falls in `(targetAmt, targetAmt + spendQ.feeAmt]` where `exit` avoids change completely.
  const { quote: spendQ, plan: spendPlan } = await quoteAndPlan("spend", initialSuite);

  const couldBeExactExit =
    spendPlan.route === "full_exit" ||
    spendPlan.route === "insufficient_balance" ||
    spendPlan.route === "consolidate_first" ||
    anyOneOrTwoNoteSumInRange(notes, mint, targetAmt, targetAmt + spendQ.feeAmt);

  if (couldBeExactExit) {
    const { quote: exitQ, plan: exitPlan } = await quoteAndPlan("exit", suiteForPlan(spendPlan));
    if (exitPlan.route === "full_exit") {
      return finalizeResolved({
        route: "full_exit",
        plan: exitPlan,
        quote: exitQ,
        targetAmt,
        mint,
        ...t22Opts,
      });
    }
  }

  if (spendPlan.route === "partial_spend_payout" || (spendPlan.route === "full_exit" && !spendPlan.feeDeductedFromExit)) {
    return finalizeResolved({
      route: "partial_spend_payout",
      plan: spendPlan,
      quote: spendQ,
      targetAmt,
      mint,
      ...t22Opts,
    });
  }

  const endRoute: ResolvedWithdrawalRoute =
    spendPlan.route === "consolidate_first"
      ? "consolidate_first"
      : spendPlan.route === "blocked"
        ? "blocked"
        : "insufficient_balance";
  return finalizeResolved({
    route: endRoute,
    plan: spendPlan,
    quote: spendQ,
    targetAmt,
    mint,
    ...t22Opts,
  });
}

export type WithdrawalQuoteDriftResult =
  | { ok: true }
  | { ok: false; reason: string; changes: string[] };

export interface WithdrawalFormatOptions {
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
  if (route === "partial_spend_payout") return "Partial Withdrawal (SpendMasp)";
  return route;
}

/**
 * Compares the withdrawal terms shown to the user in the preview against the freshly resolved click plan.
 * Fails closed whenever route, Token-2022 hop count, relay fee, recipient net, or private change differs,
 * guaranteeing that a live quote/price change between preview and click can NEVER silently alter payout terms!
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
    changes.push(`Token-2022 transfer fee config changed (${prevRate} → ${freshRate})`);
  }
  if (fresh.feeAmt !== preview.feeAmt) {
    changes.push(`relay fee changed (${fmtDriftPair(preview.feeAmt, fresh.feeAmt, fmt)})`);
  }
  if (fresh.recipientNet !== preview.recipientNet) {
    changes.push(`recipient net changed (${fmtDriftPair(preview.recipientNet, fresh.recipientNet, fmt)})`);
  }
  if (fresh.privateChange !== preview.privateChange) {
    changes.push(`private change changed (${fmtDriftPair(preview.privateChange, fresh.privateChange, fmt)})`);
  }
  const prevSel = preview.plan.selection.ok ? formatWithdrawalNotesKey(preview.plan.selection.selected) : "";
  const freshSel = fresh.plan.selection.ok ? formatWithdrawalNotesKey(fresh.plan.selection.selected) : "";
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

export type WithdrawalExecutionCheck =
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
}): WithdrawalExecutionCheck {
  const { previewPlan, freshPlan, isDirect, expectedTargetAmt, format, nowMs } = params;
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
          "Live withdrawal quote just loaded — review the route, fee, and net payout below, then click Withdraw again to confirm.",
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
        reason: `Live shielded notes changed before submission (${targetChange}). Review the updated withdrawal preview below and click Withdraw again to confirm.`,
      };
    }
    if (freshPlan.transferFeeKey.startsWith("1:")) {
      return {
        status: "reconfirm",
        freshPlan,
        changes: ["live Token-2022 transfer fee loaded"],
        reason:
          "Live Token-2022 transfer fee just loaded — review the route, transfer fee, and net payout below, then click Withdraw again to confirm.",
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
        "Previous withdrawal quote expired — refreshed with a live quote below. Review the updated preview and click Withdraw again to confirm.",
    };
  }
  const drift = checkWithdrawalQuoteDrift(previewPlan, freshPlan, format);
  if (!drift.ok) {
    return {
      status: "reconfirm",
      freshPlan,
      changes: drift.changes,
      reason: `Live withdrawal quote changed before submission (${drift.reason}). Review the updated withdrawal preview below and click Withdraw again to confirm.`,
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
  quoteId?: string;
  feeAta?: string;
  expiresAtMs?: number;
  quotedAtMs?: number;
  pricingMode?: "cost-recovery" | "subsidized";
  pricingSource?: string;
}

/**
 * Resolves the exact spend proof suite (`SUITE_1IN_UNION` vs `SUITE_2IN_UNION`) and live Gateway
 * quote for a private send or Card load, including the 1->2 note fee-bump case where `targetAmount`
 * alone fits in 1 note but `targetAmount + fee` requires merging 2 notes. Shared by both the live
 * fee preview and submission handler so previews always match execution on the first click.
 */
export async function resolveSpendFeeQuote<TQuote extends { totalFeeAtomic: string | number | bigint }>(params: {
  notes: readonly RecoveredNote[];
  assetId: AssetIdKb;
  targetAmount: bigint;
  fetchQuote: (suiteId: ProofSuiteId) => Promise<TQuote>;
}): Promise<{ suiteId: ProofSuiteId; quote: TQuote }> {
  const { notes, assetId, targetAmount, fetchQuote } = params;
  const preSel = targetAmount > 0n ? selectSpendableNotes(notes, assetId, targetAmount) : null;
  let suiteId: ProofSuiteId = preSel?.ok && preSel.selected.length === 2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;
  let quote = await fetchQuote(suiteId);
  const fee1 = BigInt(quote.totalFeeAtomic);
  const probeAmt = (targetAmount > 0n ? targetAmount : 1n) + fee1;
  const postSel = selectSpendableNotes(notes, assetId, probeAmt);
  const actualSuiteId: ProofSuiteId = postSel.ok && postSel.selected.length === 2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;
  if (actualSuiteId !== suiteId) {
    suiteId = actualSuiteId;
    quote = await fetchQuote(actualSuiteId);
  }
  return { suiteId, quote };
}

export type SendFeeConfirmationCheck =
  | { status: "proceed" }
  | { status: "reconfirm"; reason: string };

/**
 * Returns true when the displayed Send quote still matches the exact `(mint, kemCount, gatewayUrl)`
 * being executed and has enough margin (>= 15s) before expiry to reuse without re-quoting.
 */
export function isSendQuoteReusable(params: {
  preview: SendFeePreviewRecord | null;
  mint: string;
  kemCount: number;
  gatewayUrl: string;
  nowMs?: number;
}): boolean {
  const { preview, mint, kemCount, gatewayUrl, nowMs = Date.now() } = params;
  if (!preview || !preview.quoteId) return false;
  if (preview.feeLam > 0n && !preview.feeAta) return false;
  if (preview.mint !== mint || preview.kemCount !== kemCount || preview.gatewayUrl !== gatewayUrl) {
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
 * Confirmation gate for Send (`0x04 SpendMasp`): requires explicit reconfirmation whenever the live
 * relay fee just loaded or changed relative to the displayed preview so Send can NEVER silently
 * execute at a higher fee than shown to the user.
 */
export function verifySendFeeConfirmation(params: {
  preview: SendFeePreviewRecord | null;
  fresh: SendFeePreviewRecord;
  format?: WithdrawalFormatOptions;
  /** Optional current wall-clock ms; when supplied, forces explicit reconfirmation if `preview` had expired. */
  nowMs?: number;
}): SendFeeConfirmationCheck {
  const { preview, fresh, format, nowMs } = params;
  const freshLabel = format
    ? `${formatTokenAmount(fresh.feeLam, format.decimals, Math.max(6, format.decimals))} ${format.symbol}`
    : `${fresh.feeLam}`;
  if (
    !preview ||
    preview.mint !== fresh.mint ||
    preview.kemCount !== fresh.kemCount ||
    preview.gatewayUrl !== fresh.gatewayUrl
  ) {
    return {
      status: "reconfirm",
      reason: `Live send fee quote loaded (${freshLabel}) — review the fee and private change below, then click Send again to confirm.`,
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
      reason: `Previous send quote expired — refreshed live fee (${freshLabel}). Review the fee and private change below, then click Send again to confirm.`,
    };
  }
  if (fresh.feeLam !== preview.feeLam) {
    return {
      status: "reconfirm",
      reason: `Live send fee changed before submission (${fmtDriftPair(preview.feeLam, fresh.feeLam, format)}). Review the updated fee below and click Send again to confirm.`,
    };
  }
  return { status: "proceed" };
}

/**
 * Derives the on-chain `StealthDir` PDA for a Solana owner pubkey (or 32-byte key).
 */
export function stealthDirAddressFromOwner(programId: string, owner: string | Uint8Array): string {
  return stealthDirPda(programId, owner).address;
}

/**
 * Serializes user-controlled Send form inputs into a stable intent key.
 * Intentionally excludes background RPC/pool state (`nextBundleIdx`, `mintRegistry`, `activeDescriptor`)
 * so Token-2022 metadata refreshes or busy pool activity never cancel a legitimate user click,
 * while ANY user edit (amount, recipient, mint, tab, cluster, seed, gateway/direct) immediately invalidates an in-flight click.
 */
export function buildSendIntentKey(params: {
  mode: string;
  walletTab: string;
  cluster: string;
  seedHex: string;
  mint: string;
  amountInput: string;
  recipientInput: string;
  submissionMode: string;
  gatewayUrl: string;
}): string {
  return JSON.stringify([
    params.mode,
    params.walletTab,
    params.cluster,
    params.seedHex,
    params.mint,
    params.amountInput.trim(),
    params.recipientInput.trim(),
    params.submissionMode,
    params.gatewayUrl,
  ]);
}

/**
 * Serializes user-controlled Exit form inputs into a stable intent key.
 * Intentionally excludes background RPC/pool state (`nextBundleIdx`, `mintRegistry`, `activeDescriptor`)
 * so Token-2022 metadata refreshes or busy pool activity never cancel a legitimate user click,
 * while ANY user edit (amount, destination, mint, tab, cluster, seed, gateway/direct) immediately invalidates an in-flight click.
 */
export function buildExitIntentKey(params: {
  mode: string;
  walletTab: string;
  cluster: string;
  seedHex: string;
  mint: string;
  amountInput: string;
  dstOwner: string;
  submissionMode: string;
  gatewayUrl: string;
}): string {
  return JSON.stringify([
    params.mode,
    params.walletTab,
    params.cluster,
    params.seedHex,
    params.mint,
    params.amountInput.trim(),
    params.dstOwner.trim(),
    params.submissionMode,
    params.gatewayUrl,
  ]);
}

export const PENDING_OPS_STORAGE_KEY = "audren_demo_pending_ops_v1";
export const PENDING_OP_EPOCH_KEY = "audren_demo_pending_op_v2_epoch";
export const PENDING_OP_V2_PREFIX = "audren_demo_pending_op_v2:";
export const PENDING_OP_EP_PREFIX = "audren_demo_pending_op_v2:ep:";
export const RECEIPTS_V1_KEY = "audren_demo_receipts_v1";
export const RECEIPTS_V2_PREFIX = "audren_demo_receipts_v2:";
export const RECEIPT_EP_PREFIX = "audren_demo_receipt_v2:ep:";
export const CONTACTS_V1_KEY = "audren_demo_contacts_v1";
export const CONTACTS_V2_PREFIX = "audren_demo_contacts_v2:";
export const CONTACT_EP_PREFIX = "audren_demo_contact_v2:ep:";
export const SEED_V1_KEY = "audren_demo_seed_hex";
export const SEED_BACKED_UP_V1_KEY = "audren_demo_seed_backed_up";
export const SEED_EP_PREFIX = "audren_demo_seed_v2:ep:";
export const EPOCH_COMMITTED_PREFIX = "audren_demo_epoch_committed_v2:";
export const CONTACT_CLAIM_PREFIX = "audren_demo_contact_claim_v1:";
export const CONTACT_FLOOR_PREFIX = "audren_demo_contact_floor_v1:";
export const CARD_FLOOR_PREFIX = "audren_demo_card_floor_v1:";
export const CARD_CLAIM_PREFIX = "audren_demo_card_claim_v1:";
export const CARDS_V1_KEY = "audren_demo_card_indices_v1";
export const CARDS_EP_PREFIX = "audren_demo_cards_v2:ep:";
export const PERMS_V1_KEY = "audren_demo_permissions_v1";
export const PERMS_EP_PREFIX = "audren_demo_perms_v2:ep:";
export const PERM_GRANT_EP_PREFIX = "audren_demo_perm_g_v2:ep:";
export const PERM_NONCE_EP_PREFIX = "audren_demo_perm_n_v2:ep:";
export const PERM_REV_PREFIX = "audren_demo_perm_rev_v1:";
export const MAX_SAFE_UNCONFIRMED_CONTACT_GAP = 14;
export const CONTACT_CLAIM_TTL_MS = 300_000;

/**
 * Finite strict allowlist of Gateway error codes thrown strictly BEFORE `executor.relayVault`
 * can broadcast a single transaction to Solana, paired with their exact allowed HTTP status classes:
 * - `BUFFERS_BUSY` and `SOL_PRICE_UNAVAILABLE`: strictly HTTP `503` (or omitted status)
 * - All other listed pre-broadcast refusal codes: strictly HTTP `400..499` (or omitted status)
 * Intentionally EXCLUDES `GATEWAY_ERROR` (HTTP 400 fallback for untyped errors such as
 * post-broadcast confirmation timeouts!), `RPC_UNAVAILABLE`, `500 INVALID_REQUEST`, and unknown codes so
 * post-broadcast failures ALWAYS advance the established contact counter safely!
 */
export const DEFINITE_GATEWAY_PRE_BROADCAST_503_CODES = new Set<string>([
  "BUFFERS_BUSY",
  "SOL_PRICE_UNAVAILABLE",
]);

export const DEFINITE_GATEWAY_PRE_BROADCAST_CODES = new Set<string>([
  "ORIGIN_NOT_ALLOWED",
  "RATE_LIMITED",
  "NOT_FOUND",
  "BUFFERS_BUSY",
  "INVALID_REQUEST",
  "INVALID_OPERATION_ID",
  "PAYLOAD_TOO_LARGE",
  "INVALID_SETTLEMENT_IX",
  "INVALID_CARD_INSTRUCTION",
  "MINT_NOT_ALLOWED",
  "UNSUPPORTED_MINT",
  "UNPRICED_MINT",
  "CARD_SPL_ONLY",
  "DAILY_SPONSOR_CAP_REACHED",
  "FEE_REQUIRED",
  "QUOTE_OPERATION_MISMATCH",
  "QUOTE_MINT_MISMATCH",
  "QUOTE_SCOPE_MISMATCH",
  "INVALID_FEE_ACCOUNT",
  "INSUFFICIENT_FEE",
  "CARD_ATA_SPONSORSHIP_DISABLED",
  "SOL_PRICE_UNAVAILABLE",
]);

export function isDefiniteGatewayPreBroadcastRefusal(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const code = "code" in err ? (err as { code?: unknown }).code : undefined;
  if (typeof code !== "string" || !DEFINITE_GATEWAY_PRE_BROADCAST_CODES.has(code)) return false;
  const status = "status" in err ? (err as { status?: unknown }).status : undefined;
  if (status === undefined) return true;
  if (typeof status !== "number" || !Number.isFinite(status)) return false;
  if (DEFINITE_GATEWAY_PRE_BROADCAST_503_CODES.has(code)) {
    return status === 503;
  }
  return status >= 400 && status < 500;
}

export function shouldReuseSavedContactChannel(
  entry: { unconfirmedGap?: number } | null | undefined,
  maxGap = MAX_SAFE_UNCONFIRMED_CONTACT_GAP,
): boolean {
  if (!entry) return false;
  const gap = typeof entry.unconfirmedGap === "number" && Number.isFinite(entry.unconfirmedGap)
    ? Math.max(0, Math.trunc(entry.unconfirmedGap))
    : 0;
  return gap < maxGap;
}
export const PENDING_OP_LANE_INIT = "init";
export const PENDING_OP_LANE_SUB = "sub";
export const PENDING_OP_LANE_CANCEL = "cancel";
export const PENDING_OP_LANE_DONE = "done";
export const PENDING_OP_LANE_DONE_SIGS = "done_sigs";
export const PENDING_OP_LANE_DONE_SIG = "done_sig";
export const PENDING_OP_LANE_DONE_SLOT = "done_slot";
export const PENDING_OP_LANE_DONE_FULL = "done_full";
export const PENDING_OP_LANE_DONE_META = "done_meta";
const ALL_PENDING_OP_LANES = [
  PENDING_OP_LANE_INIT,
  PENDING_OP_LANE_SUB,
  PENDING_OP_LANE_CANCEL,
  PENDING_OP_LANE_DONE,
  PENDING_OP_LANE_DONE_SIGS,
  PENDING_OP_LANE_DONE_SIG,
  PENDING_OP_LANE_DONE_SLOT,
  PENDING_OP_LANE_DONE_FULL,
  PENDING_OP_LANE_DONE_META,
] as const;
export const MAX_PENDING_OPS = 20;

export interface PendingOpLike {
  operationId: string;
  status: string;
  updatedAtMs: number;
  createdAtMs?: number;
  signatures?: string[];
  finalSignature?: string;
  slot?: number;
  errorMessage?: string;
}

export interface PendingOpsStorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem?(key: string): void;
  readonly length?: number;
  key?(index: number): string | null;
}

function mergeSigArrays(primary?: readonly string[], secondary?: readonly string[]): string[] | undefined {
  if (!primary && !secondary) return undefined;
  const out: string[] = [];
  const seen = new Set<string>();
  for (const s of primary ?? []) {
    if (s && !seen.has(s)) {
      seen.add(s);
      out.push(s);
    }
  }
  for (const s of secondary ?? []) {
    if (s && !seen.has(s)) {
      seen.add(s);
      out.push(s);
    }
  }
  return out;
}

function isPendingOpLike(x: unknown): x is PendingOpLike {
  return (
    x !== null &&
    typeof x === "object" &&
    typeof (x as { operationId?: unknown }).operationId === "string" &&
    typeof (x as { status?: unknown }).status === "string" &&
    typeof (x as { updatedAtMs?: unknown }).updatedAtMs === "number"
  );
}

function comparePendingOpsNewestFirst<T extends PendingOpLike>(a: T, b: T): number {
  const ca = a.createdAtMs ?? 0;
  const cb = b.createdAtMs ?? 0;
  if (cb !== ca) return cb - ca;
  return b.operationId.localeCompare(a.operationId);
}

function epochNamespaceTag(epoch: string): string {
  const cleaned = epoch.replace(/[^a-zA-Z0-9_-]/g, "");
  return cleaned.length > 0 ? cleaned : "0";
}

function laneNameForOp(op: PendingOpLike): string {
  if (op.status === "confirmed") {
    const hasFinalSig = Boolean(op.finalSignature);
    const hasSlot = op.slot !== undefined;
    const hasSigs = Boolean(op.signatures && op.signatures.length > 0);
    if (hasFinalSig && hasSlot) return PENDING_OP_LANE_DONE_FULL;
    if (hasFinalSig) return PENDING_OP_LANE_DONE_SIG;
    if (hasSlot) return PENDING_OP_LANE_DONE_SLOT;
    if (hasSigs) return PENDING_OP_LANE_DONE_SIGS;
    return PENDING_OP_LANE_DONE;
  }
  if (op.status === "cancelled_local") return PENDING_OP_LANE_CANCEL;
  if (op.status === "submitted") return PENDING_OP_LANE_SUB;
  return PENDING_OP_LANE_INIT;
}

function laneKeyForOp(op: PendingOpLike, epoch = ""): string {
  return `${PENDING_OP_EP_PREFIX}${epochNamespaceTag(epoch)}:${laneNameForOp(op)}:${op.operationId}`;
}

function storageSupportsDisjointV2(storage: PendingOpsStorageLike | null | undefined): storage is PendingOpsStorageLike & {
  readonly length: number;
  key(index: number): string | null;
} {
  return Boolean(storage && typeof storage.length === "number" && typeof storage.key === "function");
}

function listStorageKeysSnapshot(storage: PendingOpsStorageLike & { readonly length: number; key(i: number): string | null }): string[] {
  // Native browser `Storage` (`window.localStorage`) supports `Object.keys(storage)` which snapshots
  // the internal key table in one atomic engine call, immune to WebKit/Blink `storage.key(i)` index
  // reordering if another tab removes an unrelated key mid-iteration!
  if (typeof Storage !== "undefined" && storage instanceof Storage) {
    try {
      return Object.keys(storage);
    } catch {
      // fall back to stabilized loop below
    }
  }
  const union = new Set<string>();
  let prevSignature = "";
  for (let pass = 0; pass < 3; pass += 1) {
    const passKeys: string[] = [];
    const n = storage.length;
    for (let i = 0; i < n; i++) {
      const k = storage.key(i);
      if (typeof k === "string") {
        passKeys.push(k);
        union.add(k);
      }
    }
    const sig = `${n}:${passKeys.length}:${passKeys.join("\0")}`;
    if (pass > 0 && sig === prevSignature && storage.length === n) break;
    if (pass === 0 && storage.length === n) {
      prevSignature = sig;
      // One fast confirmation pass only if length changed or non-native mock; break immediately if stable
      if (storage.length === n && passKeys.length === n) {
        // Re-check length after loop: if unchanged and all indices non-null, run one quick second pass
        // to union any keys shifted by an in-loop mutation
        const secondLen = storage.length;
        if (secondLen === n) {
          // Run one quick second pass to union any keys shifted by an in-loop mutation
          for (let j = 0; j < secondLen; j++) {
            const k2 = storage.key(j);
            if (typeof k2 === "string") union.add(k2);
          }
          break;
        }
      }
    }
    prevSignature = sig;
  }
  return Array.from(union);
}

function confirmationMetaRichness(op: PendingOpLike): number {
  const hasFinalSig = Boolean(op.finalSignature);
  const hasSlot = op.slot !== undefined;
  const hasSigs = Boolean(op.signatures && op.signatures.length > 0);
  if (hasFinalSig && hasSlot) return 3;
  if (hasFinalSig) return 2;
  if (hasSlot || hasSigs) return 1;
  return 0;
}

/**
 * Monotonic, metadata-preserving CRDT join of two snapshots of the same `PendingOperationRecord`:
 * - Status lattice: `confirmed` > `cancelled_local` > newer `updatedAtMs`.
 * - Metadata (`finalSignature`, `slot`, `signatures`) prefers strictly richer metadata
 *   (`finalSignature + slot` > `finalSignature` > `slot/sigs` > bare) so a later signature-only `spentNfs`
 *   reconciliation can NEVER overwrite a fuller settled `(finalSignature, slot)` record; at equal richness,
 *   the fresher `updatedAtMs` record wins (falling back to the other when undefined).
 */
export function mergePendingOpRecords<T extends PendingOpLike>(current: T, incoming: T): T {
  let statusWinner: T;
  let statusLoser: T;
  if (current.status === "confirmed") {
    statusWinner = current;
    statusLoser = incoming;
  } else if (incoming.status === "confirmed") {
    statusWinner = incoming;
    statusLoser = current;
  } else if (current.status === "cancelled_local") {
    statusWinner = current;
    statusLoser = incoming;
  } else if (incoming.status === "cancelled_local") {
    statusWinner = incoming;
    statusLoser = current;
  } else if (current.updatedAtMs > incoming.updatedAtMs) {
    statusWinner = current;
    statusLoser = incoming;
  } else {
    statusWinner = incoming;
    statusLoser = current;
  }

  const curRich = confirmationMetaRichness(current);
  const incRich = confirmationMetaRichness(incoming);
  let fresh: T;
  if (curRich !== incRich) {
    fresh = curRich > incRich ? current : incoming;
  } else if (current.updatedAtMs > incoming.updatedAtMs) {
    fresh = current;
  } else if (incoming.updatedAtMs > current.updatedAtMs) {
    fresh = incoming;
  } else {
    fresh = statusWinner;
  }
  const stale = fresh === current ? incoming : current;

  const mergedSigs = mergeSigArrays(fresh.signatures, stale.signatures);
  const mergedCreated =
    typeof current.createdAtMs === "number" && typeof incoming.createdAtMs === "number"
      ? Math.min(current.createdAtMs, incoming.createdAtMs)
      : (current.createdAtMs ?? incoming.createdAtMs);
  const mergedUpdated = Math.max(current.updatedAtMs, incoming.updatedAtMs);
  const isTerminal = statusWinner.status === "confirmed" || statusWinner.status === "cancelled_local";

  return {
    ...statusLoser,
    ...stale,
    ...fresh,
    status: statusWinner.status,
    ...(mergedSigs !== undefined ? { signatures: mergedSigs } : {}),
    finalSignature: fresh.finalSignature ?? stale.finalSignature,
    slot: fresh.slot ?? stale.slot,
    ...(mergedCreated !== undefined ? { createdAtMs: mergedCreated } : {}),
    updatedAtMs: mergedUpdated,
    errorMessage: isTerminal ? undefined : (fresh.errorMessage ?? stale.errorMessage),
  };
}

/**
 * Merges an async `reconcilePendingOperations` snapshot into current `pendingOps` state:
 * - preserves newly added operations present in `current`
 * - does NOT resurrect pruned/replaced operations absent from `current`
 * - keeps `confirmed` strictly terminal (and lets authoritative on-chain `confirmed` win)
 * - NEVER regresses `cancelled_local` or overwrites newer tx metadata (`signatures`, `finalSignature`, `slot`, `updatedAtMs`).
 */
export function mergeReconciledPendingOps<T extends PendingOpLike>(
  current: readonly T[],
  reconciled: readonly T[],
): T[] {
  const recById = new Map<string, T>();
  for (const op of reconciled) recById.set(op.operationId, op);
  const merged: T[] = [];
  for (const cur of current) {
    const rec = recById.get(cur.operationId);
    if (!rec) {
      merged.push(cur);
      continue;
    }
    merged.push(mergePendingOpRecords(cur, rec));
  }
  return merged;
}

export function readPendingOpsFromStorage<T extends PendingOpLike>(
  storage: PendingOpsStorageLike | null | undefined,
  explicitEpoch?: string,
): { present: boolean; epoch: string; ops: T[] } {
  if (!storage) return { present: false, epoch: "", ops: [] };
  const byId = new Map<string, T>();
  let present = false;
  let epoch = explicitEpoch ?? "";
  if (explicitEpoch === undefined) {
    try {
      epoch = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
    } catch {
      epoch = "";
    }
  }
  const epTag = epochNamespaceTag(epoch);
  const epPrefix = `${PENDING_OP_EP_PREFIX}${epTag}:`;

  const foldRecord = (rec: T) => {
    const prev = byId.get(rec.operationId);
    byId.set(rec.operationId, prev ? mergePendingOpRecords(prev, rec) : rec);
  };

  // 1. Fold ONLY disjoint keys belonging to the active epoch namespace `ep:<epTag>:*`!
  //    Stale writes from any superseded epoch live in a completely disjoint namespace and can NEVER pollute or delete this epoch.
  if (storageSupportsDisjointV2(storage)) {
    try {
      const keys = listStorageKeysSnapshot(storage);
      for (const k of keys) {
        const isCurrentEpKey = k.startsWith(epPrefix);
        // Backwards compatibility before first restore (`epoch === ""`): also fold un-epoched v2 keys.
        const isLegacyUnEpochedV2 =
          epoch === "" &&
          k.startsWith(PENDING_OP_V2_PREFIX) &&
          !k.startsWith(PENDING_OP_EP_PREFIX) &&
          k !== `${PENDING_OP_V2_PREFIX}epoch`;
        if (!isCurrentEpKey && !isLegacyUnEpochedV2) continue;
        present = true;
        const raw = storage.getItem(k);
        if (!raw) continue;
        try {
          const parsed = JSON.parse(raw);
          if (isPendingOpLike(parsed)) foldRecord(parsed as T);
        } catch {
          // ignore malformed entry
        }
      }
    } catch {
      // ignore storage enumeration errors
    }
  }

  // 2. Also fold any legacy v1 array key ONLY in the initial epoch (`epoch === ""`)
  if (epoch === "") {
    try {
      const rawLegacy = storage.getItem(PENDING_OPS_STORAGE_KEY);
      if (rawLegacy !== null) {
        const parsed = JSON.parse(rawLegacy);
        if (Array.isArray(parsed)) {
          present = true;
          for (const item of parsed) {
            if (isPendingOpLike(item)) foldRecord(item as T);
          }
        }
      }
    } catch {
      // ignore malformed legacy cache
    }
  }

  return {
    present,
    epoch,
    ops: [...byId.values()].sort(comparePendingOpsNewestFirst),
  };
}

function evictOpIdsFromV2(
  storage: PendingOpsStorageLike & { removeItem(key: string): void },
  epoch: string,
  evictIds: readonly string[],
): void {
  const epTag = epochNamespaceTag(epoch);
  for (const opId of evictIds) {
    for (const lane of ALL_PENDING_OP_LANES) {
      storage.removeItem(`${PENDING_OP_EP_PREFIX}${epTag}:${lane}:${opId}`);
      if (epoch === "") {
        storage.removeItem(`${PENDING_OP_V2_PREFIX}${lane}:${opId}`);
      }
    }
  }
}

function pruneExcessV2Keys<T extends PendingOpLike>(
  storage: PendingOpsStorageLike | null | undefined,
  epoch: string,
  rankedAll: readonly T[],
  limit: number,
): void {
  if (!storage || typeof storage.removeItem !== "function" || !storageSupportsDisjointV2(storage)) return;
  const removableStorage = storage as PendingOpsStorageLike & { removeItem(key: string): void };
  // Direct key-name eviction strictly scoped to `epoch` (immune to concurrent `storage.key(i)` shifts AND
  // mathematically incapable of ever deleting a key from any newer restored epoch!).
  if (rankedAll.length > limit) {
    try {
      evictOpIdsFromV2(removableStorage, epoch, rankedAll.slice(limit).map((x) => x.operationId));
    } catch {
      // best-effort pruning only
    }
  }
  // Migrate & retire legacy v1 array key ONLY inside the initial epoch (`epoch === ""`)
  if (epoch !== "") return;
  let migratedLegacy = false;
  try {
    const rawLegacy = storage.getItem(PENDING_OPS_STORAGE_KEY);
    if (rawLegacy !== null) {
      const parsed = JSON.parse(rawLegacy);
      if (Array.isArray(parsed)) {
        const keepTop = new Map(rankedAll.slice(0, limit).map((x) => [x.operationId, x]));
        let allSurvivorsPersisted = true;
        for (const item of parsed) {
          if (!isPendingOpLike(item)) continue;
          const survivor = keepTop.get(item.operationId);
          if (!survivor) continue;
          try {
            storage.setItem(laneKeyForOp(survivor, epoch), JSON.stringify(survivor));
            migratedLegacy = true;
          } catch {
            allSurvivorsPersisted = false;
          }
        }
        if (allSurvivorsPersisted) {
          removableStorage.removeItem(PENDING_OPS_STORAGE_KEY);
        }
      }
    }
  } catch {
    // ignore malformed legacy cache
  }
  // Re-check raw storage inside `epoch` after legacy migration so a concurrently evicted legacy op is immediately cleaned up!
  if (migratedLegacy) {
    try {
      const recheck = readPendingOpsFromStorage<T>(storage, epoch);
      if (recheck.ops.length > limit) {
        evictOpIdsFromV2(removableStorage, epoch, recheck.ops.slice(limit).map((x) => x.operationId));
      }
    } catch {
      // best-effort recheck only
    }
  }
}

export function foldPendingOps<T extends PendingOpLike>(
  lists: ReadonlyArray<readonly T[]>,
  limit?: number,
): T[] {
  const byId = new Map<string, T>();
  for (const list of lists) {
    for (const item of list) {
      const prev = byId.get(item.operationId);
      byId.set(item.operationId, prev ? mergePendingOpRecords(prev, item) : item);
    }
  }
  const sorted = [...byId.values()].sort(comparePendingOpsNewestFirst);
  return limit !== undefined ? sorted.slice(0, limit) : sorted;
}

/**
 * Lock-free cross-tab CRDT upsert into the epoch-isolated pending-operations journal returning BOTH `{ ops, epoch }`
 * atomically so callers NEVER pair a newer epoch with stale operations from an earlier epoch!
 * - Writes `op` exclusively into its epoch namespace `ep:<epoch>:<lane>:<opId>`.
 * - Prunes strictly against PERSISTED storage records (`liveNow.ops`), so unsaved in-memory records from a
 *   prior quota failure NEVER cause a later smaller write to evict a persisted record below `limit`.
 */
function writeOpInEpochWithFallback<T extends PendingOpLike>(
  storage: PendingOpsStorageLike,
  epoch: string,
  op: T,
): boolean {
  const laneKey = laneKeyForOp(op, epoch);
  const initKey = `${PENDING_OP_EP_PREFIX}${epochNamespaceTag(epoch)}:${PENDING_OP_LANE_INIT}:${op.operationId}`;
  const fullJson = JSON.stringify(op);
  try {
    storage.setItem(laneKey, fullJson);
    if (op.status === "cancelled_local" && laneKey !== initKey) {
      try {
        storage.removeItem?.(initKey);
      } catch {
        // ignore
      }
    }
    return true;
  } catch {
    // Under zero-headroom quota, a definite pre-broadcast cancellation (`cancelled_local`, never submitted on-chain!)
    // removes its own `:init:` uploading entry FIRST to free space, retries full JSON, and if still 8 B tight
    // writes a minimal valid `cancelled_local` tombstone (strictly smaller than any real `:init:` record!) so
    // reload ALWAYS sees `cancelled_local` (never `uploading` and never vanished!).
    if (op.status === "cancelled_local" && laneKey !== initKey) {
      try {
        if (storage.getItem(initKey) !== null) {
          storage.removeItem?.(initKey);
        }
      } catch {
        // ignore
      }
      try {
        storage.setItem(laneKey, fullJson);
        return true;
      } catch {
        try {
          const compactTombstone = JSON.stringify({
            operationId: op.operationId,
            status: "cancelled_local",
            updatedAtMs: op.updatedAtMs,
          });
          storage.setItem(laneKey, compactTombstone);
          return true;
        } catch {
          return false;
        }
      }
    }
    return false;
  }
}

export function upsertPendingOpsJournalState<T extends PendingOpLike>(params: {
  storage?: PendingOpsStorageLike | null;
  memoryOps: readonly T[];
  op: T;
  expectedEpoch?: string;
  limit?: number;
}): { ops: T[]; epoch: string } {
  const limit = params.limit ?? MAX_PENDING_OPS;
  const storedBefore = readPendingOpsFromStorage<T>(params.storage);
  // Reject stale-epoch writes for a DIFFERENT wallet, EXCEPT when `op.operationId` was carried forward
  // into `storedBefore.epoch` by a concurrent same-seed restore (so a terminal `cancelled_local` or
  // `confirmed` update never leaves that carried operation stuck as `uploading`!).
  let targetEpoch = params.expectedEpoch ?? storedBefore.epoch;
  if (params.storage && params.expectedEpoch !== undefined && storedBefore.epoch !== params.expectedEpoch) {
    const carriedInLive = storedBefore.ops.some((x) => x.operationId === params.op.operationId);
    if (!carriedInLive) {
      return { ops: storedBefore.ops.slice(0, limit), epoch: storedBefore.epoch };
    }
    targetEpoch = storedBefore.epoch;
  }
  const foldedBefore = foldPendingOps([storedBefore.ops, params.memoryOps, [params.op]]);
  const mergedOp = foldedBefore.find((x) => x.operationId === params.op.operationId) ?? params.op;
  const inTopBefore = foldedBefore.slice(0, limit).some((x) => x.operationId === mergedOp.operationId);

  if (params.storage) {
    if (storageSupportsDisjointV2(params.storage)) {
      const wroteOk = inTopBefore ? writeOpInEpochWithFallback(params.storage, targetEpoch, mergedOp) : false;
      let liveNow = readPendingOpsFromStorage<T>(params.storage);
      if (liveNow.epoch !== targetEpoch) {
        if (wroteOk && typeof params.storage.removeItem === "function") {
          try {
            params.storage.removeItem(laneKeyForOp(mergedOp, targetEpoch));
          } catch {
            // ignore
          }
        }
        // Retry up to 3 times if concurrent same-seed epoch flips happened mid-write while `mergedOp` was carried forward!
        for (let attempt = 0; attempt < 3; attempt += 1) {
          if (!liveNow.ops.some((x) => x.operationId === mergedOp.operationId)) break;
          const retryEpoch = liveNow.epoch;
          const retryOk = writeOpInEpochWithFallback(params.storage, retryEpoch, mergedOp);
          const afterCarry = readPendingOpsFromStorage<T>(params.storage);
          if (afterCarry.epoch === retryEpoch) {
            if (retryOk) {
              pruneExcessV2Keys(params.storage, retryEpoch, afterCarry.ops, limit);
            }
            return { ops: afterCarry.ops.slice(0, limit), epoch: retryEpoch };
          }
          if (retryOk && typeof params.storage.removeItem === "function") {
            try {
              params.storage.removeItem(laneKeyForOp(mergedOp, retryEpoch));
            } catch {
              // ignore
            }
          }
          liveNow = afterCarry;
        }
        return { ops: liveNow.ops.slice(0, limit), epoch: liveNow.epoch };
      }
      // Prune strictly against PERSISTED records (`liveNow.ops`), NEVER counting unsaved in-memory ops!
      if (wroteOk || !inTopBefore) {
        pruneExcessV2Keys(params.storage, targetEpoch, liveNow.ops, limit);
      }
      const foldedAfter = foldPendingOps([liveNow.ops, params.memoryOps, [mergedOp]]);
      return { ops: foldedAfter.slice(0, limit), epoch: targetEpoch };
    }
    const nextLegacy = foldedBefore.slice(0, limit);
    try {
      params.storage.setItem(PENDING_OPS_STORAGE_KEY, JSON.stringify(nextLegacy));
    } catch {
      // Ignore quota/storage write errors; caller retains merged in-memory state.
    }
    return { ops: nextLegacy, epoch: targetEpoch };
  }

  return { ops: foldedBefore.slice(0, limit), epoch: targetEpoch };
}

export function upsertPendingOpsJournal<T extends PendingOpLike>(params: {
  storage?: PendingOpsStorageLike | null;
  memoryOps: readonly T[];
  op: T;
  expectedEpoch?: string;
  limit?: number;
}): T[] {
  return upsertPendingOpsJournalState(params).ops;
}

/**
 * Lock-free cross-tab CRDT commit for an async `reconcilePendingOperations` pass returning `{ ops, epoch }` atomically.
 * - Strictly scoped to `targetEpoch` (`ep:<targetEpoch>:*`) so concurrent backup restores in a newer epoch
 *   are mathematically isolated and NEVER overwritten or pruned.
 * - Prunes strictly against PERSISTED records (`liveNow.ops`) so quota-retained in-memory records never
 *   evict persisted records below `limit`.
 */
export function reconcilePendingOpsJournalState<T extends PendingOpLike>(params: {
  storage?: PendingOpsStorageLike | null;
  memoryOps: readonly T[];
  reconciledOps: readonly T[];
  expectedEpoch?: string;
  limit?: number;
}): { ops: T[]; epoch: string } {
  const limit = params.limit ?? MAX_PENDING_OPS;
  const storedBefore = readPendingOpsFromStorage<T>(params.storage);
  // Only reject stale-epoch reconciliation when backed by live persisted storage; session-only mode (`storage === null`)
  // keeps its own in-memory epoch and MUST NEVER discard memory operations!
  if (params.storage && params.expectedEpoch !== undefined && storedBefore.epoch !== params.expectedEpoch) {
    return { ops: storedBefore.ops.slice(0, limit), epoch: storedBefore.epoch };
  }
  const targetEpoch = params.expectedEpoch ?? storedBefore.epoch;
  const storedBeforeById = new Map(storedBefore.ops.map((x) => [x.operationId, x]));
  const baseTop = foldPendingOps([storedBefore.ops, params.memoryOps], limit);
  const merged = mergeReconciledPendingOps(baseTop, params.reconciledOps).sort(comparePendingOpsNewestFirst);

  if (params.storage) {
    if (storageSupportsDisjointV2(params.storage)) {
      const writtenKeys: string[] = [];
      for (const op of merged) {
        const storedPrev = storedBeforeById.get(op.operationId);
        const needsWrite =
          !storedPrev ||
          storedPrev.status !== op.status ||
          storedPrev.finalSignature !== op.finalSignature ||
          storedPrev.slot !== op.slot ||
          (storedPrev.signatures?.length ?? 0) !== (op.signatures?.length ?? 0);
        if (!needsWrite) continue;
        const key = laneKeyForOp(op, targetEpoch);
        try {
          params.storage.setItem(key, JSON.stringify(op));
          writtenKeys.push(key);
        } catch {
          // Ignore quota/storage write errors cleanly.
        }
      }
      const liveNow = readPendingOpsFromStorage<T>(params.storage);
      if (liveNow.epoch !== targetEpoch) {
        if (typeof params.storage.removeItem === "function") {
          for (const k of writtenKeys) {
            try {
              params.storage.removeItem(k);
            } catch {
              // ignore
            }
          }
        }
        return { ops: liveNow.ops.slice(0, limit), epoch: liveNow.epoch };
      }
      // Prune strictly against PERSISTED records (`liveNow.ops`)!
      pruneExcessV2Keys(params.storage, targetEpoch, liveNow.ops, limit);
      const foldedAfter = foldPendingOps([liveNow.ops, merged]);
      return { ops: foldedAfter.slice(0, limit), epoch: targetEpoch };
    }
    const nextLegacy = merged.slice(0, limit);
    try {
      params.storage.setItem(PENDING_OPS_STORAGE_KEY, JSON.stringify(nextLegacy));
    } catch {
      // Ignore quota/storage write errors cleanly.
    }
    return { ops: nextLegacy, epoch: targetEpoch };
  }

  return { ops: merged.slice(0, limit), epoch: targetEpoch };
}

export function reconcilePendingOpsJournal<T extends PendingOpLike>(params: {
  storage?: PendingOpsStorageLike | null;
  memoryOps: readonly T[];
  reconciledOps: readonly T[];
  expectedEpoch?: string;
  limit?: number;
}): T[] {
  return reconcilePendingOpsJournalState(params).ops;
}

export interface ContactChannelLike {
  spendPkHex: string;
  channelSsHex: string;
  nextCounter: number;
  /** Consecutive unconfirmed/ambiguous counter advances on this channel (persisted so reload never resets lookahead safety!). */
  unconfirmedGap?: number;
  address?: string;
  label?: string;
  createdAtMs: number;
  updatedAtMs: number;
}

function isContactChannelLike(x: unknown): x is ContactChannelLike {
  return (
    x !== null &&
    typeof x === "object" &&
    typeof (x as { spendPkHex?: unknown }).spendPkHex === "string" &&
    typeof (x as { channelSsHex?: unknown }).channelSsHex === "string" &&
    typeof (x as { nextCounter?: unknown }).nextCounter === "number"
  );
}

/**
 * Monotonic merge of two saved-contact lists:
 * - For the same `(spendPkHex, channelSsHex)` channel, ALWAYS preserves `Math.max(a.nextCounter, b.nextCounter)`
 *   so stale tabs or re-imported older backups can NEVER roll back a repeat-channel payment counter!
 * - For different `channelSsHex` under the same `spendPkHex`, keeps the newer `updatedAtMs` handshake.
 */
export function mergeContactChannels<T extends ContactChannelLike>(
  base: readonly T[],
  incoming: readonly T[],
): T[] {
  const byPk = new Map<string, T>();
  const add = (entry: T) => {
    const pk = entry.spendPkHex.toLowerCase();
    const ss = entry.channelSsHex.toLowerCase();
    const normGap =
      typeof entry.unconfirmedGap === "number" && Number.isFinite(entry.unconfirmedGap)
        ? Math.max(0, Math.trunc(entry.unconfirmedGap))
        : 0;
    const norm: T = {
      ...entry,
      spendPkHex: pk,
      channelSsHex: ss,
      nextCounter: Math.max(0, Math.trunc(entry.nextCounter)),
      ...(normGap > 0 ? { unconfirmedGap: normGap } : { unconfirmedGap: undefined }),
    };
    const prev = byPk.get(pk);
    if (!prev) {
      byPk.set(pk, norm);
      return;
    }
    if (prev.channelSsHex === ss) {
      const newer = norm.updatedAtMs >= prev.updatedAtMs ? norm : prev;
      const older = newer === norm ? prev : norm;
      const prevGap =
        typeof prev.unconfirmedGap === "number" && Number.isFinite(prev.unconfirmedGap)
          ? Math.max(0, Math.trunc(prev.unconfirmedGap))
          : 0;
      const mergedGap =
        norm.nextCounter > prev.nextCounter
          ? normGap
          : prev.nextCounter > norm.nextCounter
            ? prevGap
            : Math.min(prevGap, normGap);
      byPk.set(pk, {
        ...older,
        ...newer,
        spendPkHex: pk,
        channelSsHex: ss,
        nextCounter: Math.max(prev.nextCounter, norm.nextCounter),
        ...(mergedGap > 0 ? { unconfirmedGap: mergedGap } : { unconfirmedGap: undefined }),
        address: newer.address ?? older.address,
        label: newer.label ?? older.label,
        createdAtMs: Math.min(prev.createdAtMs ?? norm.createdAtMs ?? 0, norm.createdAtMs ?? prev.createdAtMs ?? 0),
        updatedAtMs: Math.max(prev.updatedAtMs ?? 0, norm.updatedAtMs ?? 0),
      });
    } else if ((norm.updatedAtMs ?? 0) >= (prev.updatedAtMs ?? 0)) {
      byPk.set(pk, norm);
    }
  };
  for (const e of base) add(e);
  for (const e of incoming) add(e);
  return [...byPk.values()];
}

export function receiptsKeyForEpoch(epoch: string): string {
  return `${RECEIPTS_V2_PREFIX}${epochNamespaceTag(epoch)}`;
}

export function contactsKeyForEpoch(epoch: string): string {
  return `${CONTACTS_V2_PREFIX}${epochNamespaceTag(epoch)}`;
}

export function receiptItemKey(epoch: string, sig: string): string {
  return `${RECEIPT_EP_PREFIX}${epochNamespaceTag(epoch)}:${sig}`;
}

export function contactItemKey(
  epoch: string,
  spendPkHex: string,
  nextCounter: number,
  channelSsHex?: string,
): string {
  const ssTag = channelSsHex ? `:${channelSsHex.toLowerCase().slice(0, 12)}` : "";
  return `${CONTACT_EP_PREFIX}${epochNamespaceTag(epoch)}:${spendPkHex.toLowerCase()}${ssTag}:${Math.max(0, Math.trunc(nextCounter))}`;
}

export function contactFloorKey(spendPkHex: string, channelSsHex: string): string {
  return `${CONTACT_FLOOR_PREFIX}${spendPkHex.toLowerCase()}:${channelSsHex.toLowerCase().slice(0, 12)}`;
}

export interface ContactChannelFloor {
  minNextCounter: number;
  unconfirmedGap: number;
  opId?: string;
  provisional?: boolean;
}

/**
 * Reads the permanent, non-expiring, epoch-independent monotonic counter floor for a specific
 * 256-bit `(spendPkHex, channelSsHex)` channel. Survives tab crashes, reloads, 5+ minute waits,
 * session-only mode, and wallet switches without ever contaminating another wallet!
 */
export function readContactChannelFloor(
  storage: PendingOpsStorageLike | null | undefined,
  spendPkHex: string,
  channelSsHex: string,
): ContactChannelFloor | null {
  if (!storage) return null;
  try {
    const raw = storage.getItem(contactFloorKey(spendPkHex, channelSsHex));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as {
      minNextCounter?: unknown;
      unconfirmedGap?: unknown;
      opId?: unknown;
      provisional?: unknown;
    };
    if (typeof parsed.minNextCounter !== "number" || !Number.isFinite(parsed.minNextCounter)) return null;
    const unconfirmedGap =
      typeof parsed.unconfirmedGap === "number" && Number.isFinite(parsed.unconfirmedGap)
        ? Math.max(0, Math.trunc(parsed.unconfirmedGap))
        : 0;
    return {
      minNextCounter: Math.max(0, Math.trunc(parsed.minNextCounter)),
      unconfirmedGap,
      ...(typeof parsed.opId === "string" && parsed.opId.length > 0 ? { opId: parsed.opId } : {}),
      ...(parsed.provisional === true ? { provisional: true } : {}),
    };
  } catch {
    return null;
  }
}

/**
 * Lifts every contact channel monotonically against its permanent disk counter floor so an older
 * backup, a session-only tab behind disk, a reload after a crashed relay, or a wallet switch back
 * can NEVER reuse an already-broadcast repeat-channel payment counter!
 * Pass `includeProvisional: false` when persisting a concurrent restore snapshot or handling a
 * sibling-tab `storage` event so a pre-broadcast provisional advance that may be reverted on a
 * definite Gateway refusal never freezes permanently into another tab's memory or restored epoch.
 */
export function applyContactFloors<T extends ContactChannelLike>(
  storage: PendingOpsStorageLike | null | undefined,
  contacts: readonly T[],
  opts?: { includeProvisional?: boolean; includeProvisionalForSpendPkHex?: string },
): T[] {
  if (!storage || contacts.length === 0) return [...contacts];
  const includeAllProvisional = opts?.includeProvisional !== false;
  const scopedPk = opts?.includeProvisionalForSpendPkHex?.toLowerCase() ?? null;
  return contacts.map((c) => {
    const floor = readContactChannelFloor(storage, c.spendPkHex, c.channelSsHex);
    const allowProvisional =
      includeAllProvisional || (scopedPk !== null && c.spendPkHex.toLowerCase() === scopedPk);
    if (!floor || (!allowProvisional && floor.provisional)) return c;
    const cCtr = Math.max(0, Math.trunc(c.nextCounter));
    const cGap =
      typeof c.unconfirmedGap === "number" && Number.isFinite(c.unconfirmedGap)
        ? Math.max(0, Math.trunc(c.unconfirmedGap))
        : 0;
    if (floor.minNextCounter > cCtr) {
      return {
        ...c,
        nextCounter: floor.minNextCounter,
        ...(floor.unconfirmedGap > 0 ? { unconfirmedGap: floor.unconfirmedGap } : { unconfirmedGap: undefined }),
      };
    }
    if (floor.minNextCounter === cCtr) {
      // Confirmed floor (`unconfirmedGap === 0`) resets a stale unconfirmed gap; otherwise keep conservative max gap
      const mergedGap = floor.unconfirmedGap === 0 ? 0 : Math.max(cGap, floor.unconfirmedGap);
      if (mergedGap !== cGap) {
        return {
          ...c,
          ...(mergedGap > 0 ? { unconfirmedGap: mergedGap } : { unconfirmedGap: undefined }),
        };
      }
    }
    return c;
  });
}

export function advanceContactChannelFloor(params: {
  storage?: PendingOpsStorageLike | null;
  spendPkHex: string;
  channelSsHex: string;
  nextCounter: number;
  unconfirmedGap: number;
  opId?: string;
  provisional?: boolean;
}): { persisted: boolean; minNextCounter: number } {
  const normNext = Math.max(0, Math.trunc(params.nextCounter));
  const normGap = Math.max(0, Math.trunc(params.unconfirmedGap));
  const isProvisional = params.provisional === true;
  if (!params.storage) return { persisted: false, minNextCounter: normNext };
  const key = contactFloorKey(params.spendPkHex, params.channelSsHex);
  const cur = readContactChannelFloor(params.storage, params.spendPkHex, params.channelSsHex);
  if (cur && cur.minNextCounter > normNext) {
    return { persisted: true, minNextCounter: cur.minNextCounter };
  }
  if (cur && cur.minNextCounter === normNext) {
    const nextGap = normGap === 0 ? 0 : Math.max(cur.unconfirmedGap, normGap);
    const nextProvisional = isProvisional && cur.provisional === true;
    if (
      nextGap === cur.unconfirmedGap &&
      nextProvisional === Boolean(cur.provisional) &&
      (normGap === 0 ? !cur.opId : true)
    ) {
      return { persisted: true, minNextCounter: cur.minNextCounter };
    }
    try {
      const payload: Record<string, unknown> = { minNextCounter: normNext, unconfirmedGap: nextGap };
      if (nextProvisional) {
        payload.provisional = true;
        if (cur.opId || params.opId) payload.opId = cur.opId ?? params.opId;
      }
      params.storage.setItem(key, JSON.stringify(payload));
      return { persisted: true, minNextCounter: normNext };
    } catch {
      return { persisted: false, minNextCounter: cur.minNextCounter };
    }
  }
  try {
    const payload: Record<string, unknown> = { minNextCounter: normNext, unconfirmedGap: normGap };
    if (isProvisional) {
      payload.provisional = true;
      if (params.opId) payload.opId = params.opId;
    } else if (normGap > 0 && params.opId) {
      payload.opId = params.opId;
    }
    params.storage.setItem(key, JSON.stringify(payload));
    return { persisted: true, minNextCounter: normNext };
  } catch {
    return { persisted: false, minNextCounter: cur?.minNextCounter ?? 0 };
  }
}

/**
 * Safely reverts a pre-broadcast floor bump ONLY if this exact `opId` owns the current floor
 * (`cur.opId === opId && cur.minNextCounter === expectedNextCounter`), used strictly when a
 * Gateway returns a definite pre-broadcast refusal (`isDefiniteGatewayPreBroadcastRefusal`)
 * so zero counters are burned on rejected requests while never regressing another operation!
 */
export function revertContactChannelFloorIfOwned(params: {
  storage?: PendingOpsStorageLike | null;
  spendPkHex: string;
  channelSsHex: string;
  expectedNextCounter: number;
  revertToCounter: number;
  revertGap: number;
  opId: string;
}): boolean {
  if (!params.storage) return false;
  const key = contactFloorKey(params.spendPkHex, params.channelSsHex);
  const cur = readContactChannelFloor(params.storage, params.spendPkHex, params.channelSsHex);
  if (!cur || cur.opId !== params.opId || cur.minNextCounter !== Math.max(0, Math.trunc(params.expectedNextCounter))) {
    return false;
  }
  const toCtr = Math.max(0, Math.trunc(params.revertToCounter));
  const toGap = Math.max(0, Math.trunc(params.revertGap));
  try {
    if (toCtr <= 0 && toGap <= 0 && typeof params.storage.removeItem === "function") {
      params.storage.removeItem(key);
    } else {
      params.storage.setItem(key, JSON.stringify({ minNextCounter: toCtr, unconfirmedGap: toGap }));
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Browser-process-level cross-tab mutual exclusion via W3C Web Locks API (`navigator.locks`)
 * keyed strictly by recipient `spendPkHex`:
 * - Immune to channel-replacement races between initial peek and locked reload (both old and new
 *   channels for the same recipient serialize on the exact same `spendPkHex` lock!).
 * - Eliminates multi-process Chrome/WebKit `localStorage` IPC lag (even while one tab is busy
 *   for 400–650 ms inside synchronous `prover.prove()`).
 * - Uses `{ ifAvailable: true }` so a second concurrent tab immediately receives `{ acquired: false }`
 *   with zero deadlock and zero waiting.
 */
export async function withContactChannelLock<T>(params: {
  spendPkHex: string;
  channelSsHex?: string;
  fn: () => Promise<T>;
}): Promise<{ acquired: true; value: T } | { acquired: false }> {
  const lockName = `audren_contact_lock_v1:${params.spendPkHex.toLowerCase()}`;
  const locks =
    typeof navigator !== "undefined" &&
    navigator !== null &&
    typeof navigator.locks?.request === "function"
      ? navigator.locks
      : null;
  if (!locks) {
    const value = await params.fn();
    return { acquired: true, value };
  }
  let acquired = false;
  let value!: T;
  await locks.request(lockName, { ifAvailable: true }, async (lock) => {
    if (!lock) return;
    acquired = true;
    value = await params.fn();
  });
  return acquired ? { acquired: true, value } : { acquired: false };
}

export function contactClaimPrefix(
  spendPkHex: string,
  channelSsHex: string,
  counter: number,
): string {
  return `${CONTACT_CLAIM_PREFIX}${spendPkHex.toLowerCase()}:${channelSsHex.toLowerCase().slice(0, 12)}:${Math.max(0, Math.trunc(counter))}:`;
}

export function contactClaimKey(
  _epoch: string,
  spendPkHex: string,
  channelSsHex: string,
  counter: number,
  opId?: string,
): string {
  // Scoped strictly by the cryptographically unique 256-bit `(spendPkHex, channelSsHex, counter)` channel tuple
  // (NOT epoch!) with both a fixed key (O(1), immune to enumeration shifts) and a disjoint per-caller `opId` key.
  const prefix = contactClaimPrefix(spendPkHex, channelSsHex, counter);
  return opId ? `${prefix}${opId}` : prefix.slice(0, -1);
}

const CONTACT_CLAIM_DEFAULT_RESERVE_BYTES = 1024;

function readActiveClaimOpIdAtKey(
  storage: PendingOpsStorageLike,
  key: string,
  nowMs: number,
): string | null {
  try {
    const raw = storage.getItem(key);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as { opId?: unknown; expiresAtMs?: unknown };
    if (
      typeof parsed.opId === "string" &&
      parsed.opId.length > 0 &&
      typeof parsed.expiresAtMs === "number" &&
      parsed.expiresAtMs > nowMs
    ) {
      return parsed.opId;
    }
  } catch {
    // ignore malformed claim
  }
  return null;
}

function listActiveClaimOpIds(
  storage: PendingOpsStorageLike,
  spendPkHex: string,
  channelSsHex: string,
  counter: number,
  nowMs: number,
): string[] {
  const prefix = contactClaimPrefix(spendPkHex, channelSsHex, counter);
  const fixedKey = prefix.slice(0, -1);
  const active = new Set<string>();
  const fixedOp = readActiveClaimOpIdAtKey(storage, fixedKey, nowMs);
  if (fixedOp) active.add(fixedOp);
  if (storageSupportsDisjointV2(storage)) {
    for (const k of listStorageKeysSnapshot(storage)) {
      if (k.startsWith(prefix)) {
        const id = readActiveClaimOpIdAtKey(storage, k, nowMs);
        if (id) active.add(id);
      }
    }
  }
  return Array.from(active);
}

export function hasActiveContactCounterClaim(params: {
  storage?: PendingOpsStorageLike | null;
  epoch: string;
  spendPkHex: string;
  channelSsHex: string;
  counter: number;
  excludeOpId?: string;
  nowMs?: number;
}): boolean {
  if (!params.storage) return false;
  const nowMs = params.nowMs ?? Date.now();
  const active = listActiveClaimOpIds(
    params.storage,
    params.spendPkHex,
    params.channelSsHex,
    params.counter,
    nowMs,
  );
  return active.some((id) => !params.excludeOpId || id !== params.excludeOpId);
}

/**
 * Two-key (`fixedKey` + disjoint `opId` key) cross-tab claim with pre-reserved quota for `(spendPkHex, channelSsHex, counter)`:
 * - Checks BOTH the permanent non-expiring `contactFloor` AND the live disk epoch counter using `>` (never `!==`).
 * - Writes disjoint `...:counter:<opId>` + padded fixed `...:counter` (reserving `reserveBytes` in the fixed key's
 *   padding delta), re-verifying fixed ownership AND stabilized active claims so neither interleaved single-key writes
 *   nor WebKit `storage.key(i)` index shifts can grant dual ownership!
 * - Survives same-seed epoch flips (`e0 -> e1`) and fails closed (`reason: "storage_full"`) on quota errors.
 */
export function acquireContactCounterClaim(params: {
  storage?: PendingOpsStorageLike | null;
  epoch: string;
  spendPkHex: string;
  channelSsHex: string;
  counter: number;
  opId: string;
  reserveBytes?: number;
  nowMs?: number;
  ttlMs?: number;
}): { acquired: boolean; reason?: "counter_moved" | "claimed_by_other" | "storage_full" } {
  if (!params.storage) return { acquired: true };
  const nowMs = params.nowMs ?? Date.now();
  const ttlMs = params.ttlMs ?? CONTACT_CLAIM_TTL_MS;
  const checkLiveCounterAdvancedPast = (): boolean => {
    const floor = readContactChannelFloor(params.storage, params.spendPkHex, params.channelSsHex);
    if (floor && floor.minNextCounter > params.counter) return true;
    const liveEpoch = params.storage!.getItem(PENDING_OP_EPOCH_KEY) ?? "";
    const liveContacts = readContactsForEpoch(params.storage, liveEpoch, {
      includeProvisionalFloors: false,
      includeProvisionalForSpendPkHex: params.spendPkHex,
    });
    const liveEntry = liveContacts.find((c) => c.spendPkHex.toLowerCase() === params.spendPkHex.toLowerCase());
    return Boolean(
      liveEntry &&
        liveEntry.channelSsHex.toLowerCase() === params.channelSsHex.toLowerCase() &&
        liveEntry.nextCounter > params.counter,
    );
  };
  if (checkLiveCounterAdvancedPast()) {
    return { acquired: false, reason: "counter_moved" };
  }
  const useDisjoint = storageSupportsDisjointV2(params.storage);
  const fixedKey = contactClaimKey(params.epoch, params.spendPkHex, params.channelSsHex, params.counter);
  const disjointKey = useDisjoint
    ? contactClaimKey(params.epoch, params.spendPkHex, params.channelSsHex, params.counter, params.opId)
    : null;
  const fixedActiveBefore = readActiveClaimOpIdAtKey(params.storage, fixedKey, nowMs);
  if (fixedActiveBefore && fixedActiveBefore !== params.opId) {
    return { acquired: false, reason: "claimed_by_other" };
  }
  if (
    hasActiveContactCounterClaim({
      storage: params.storage,
      epoch: params.epoch,
      spendPkHex: params.spendPkHex,
      channelSsHex: params.channelSsHex,
      counter: params.counter,
      excludeOpId: params.opId,
      nowMs,
    })
  ) {
    return { acquired: false, reason: "claimed_by_other" };
  }
  if (typeof params.storage.removeItem === "function") {
    const prefix = contactClaimPrefix(params.spendPkHex, params.channelSsHex, params.counter);
    const candidates = new Set<string>([fixedKey]);
    if (storageSupportsDisjointV2(params.storage)) {
      for (const k of listStorageKeysSnapshot(params.storage)) {
        if (k.startsWith(prefix)) candidates.add(k);
      }
    }
    for (const k of candidates) {
      try {
        const raw = params.storage.getItem(k);
        if (!raw) continue;
        const parsed = JSON.parse(raw) as { expiresAtMs?: unknown };
        if (typeof parsed.expiresAtMs !== "number" || parsed.expiresAtMs <= nowMs) {
          params.storage.removeItem(k);
        }
      } catch {
        try {
          params.storage.removeItem(k);
        } catch {
          // ignore
        }
      }
    }
  }
  const basePayload = JSON.stringify({ opId: params.opId, expiresAtMs: nowMs + ttlMs });
  // Guarantee `paddedPayload.length - basePayload.length >= reserve` so shrinking `fixedKey` in-place via
  // `shrinkContactCounterClaimForCommit` frees AT LEAST `reserve` bytes (full contact record + floor)
  // while keeping BOTH keys 100% active & locked!
  const reserve = Math.max(
    CONTACT_CLAIM_DEFAULT_RESERVE_BYTES,
    Math.trunc(params.reserveBytes ?? CONTACT_CLAIM_DEFAULT_RESERVE_BYTES),
  );
  const padLen = Math.max(0, reserve - 9);
  const paddedPayload =
    padLen > 0
      ? JSON.stringify({ opId: params.opId, expiresAtMs: nowMs + ttlMs, pad: "0".repeat(padLen) })
      : basePayload;
  const rollbackOwnKeys = () => {
    try {
      if (disjointKey) params.storage?.removeItem?.(disjointKey);
      if (readActiveClaimOpIdAtKey(params.storage!, fixedKey, 0) === params.opId) {
        params.storage?.removeItem?.(fixedKey);
      }
    } catch {
      // ignore
    }
  };
  try {
    if (disjointKey) {
      params.storage.setItem(disjointKey, basePayload);
      const fixedMid = readActiveClaimOpIdAtKey(params.storage, fixedKey, nowMs);
      if (fixedMid && fixedMid !== params.opId) {
        try {
          params.storage.removeItem?.(disjointKey);
        } catch {
          // ignore
        }
        return { acquired: false, reason: "claimed_by_other" };
      }
    }
    params.storage.setItem(fixedKey, paddedPayload);
    const fixedAfter = readActiveClaimOpIdAtKey(params.storage, fixedKey, nowMs);
    if (!fixedAfter) {
      rollbackOwnKeys();
      return { acquired: false, reason: "storage_full" };
    }
    if (fixedAfter !== params.opId) {
      if (disjointKey) {
        try {
          params.storage.removeItem?.(disjointKey);
        } catch {
          // ignore
        }
      }
      return { acquired: false, reason: "claimed_by_other" };
    }
    const activeAfterWrite = listActiveClaimOpIds(
      params.storage,
      params.spendPkHex,
      params.channelSsHex,
      params.counter,
      nowMs,
    );
    if (activeAfterWrite.length !== 1 || activeAfterWrite[0] !== params.opId) {
      rollbackOwnKeys();
      return { acquired: false, reason: "claimed_by_other" };
    }
    if (checkLiveCounterAdvancedPast()) {
      rollbackOwnKeys();
      return { acquired: false, reason: "counter_moved" };
    }
  } catch {
    rollbackOwnKeys();
    return { acquired: false, reason: "storage_full" };
  }
  return { acquired: true };
}

/**
 * Shrinks a padded claim IN-PLACE (keeping the claim 100% active & locked!) to free reserved bytes
 * right before writing the permanent `contactFloor` or retrying `saveContactsForEpoch` under tight quota.
 */
export function shrinkContactCounterClaimForCommit(params: {
  storage?: PendingOpsStorageLike | null;
  epoch: string;
  spendPkHex: string;
  channelSsHex: string;
  counter: number;
  opId: string;
  keepPadBytes?: number;
  nowMs?: number;
  ttlMs?: number;
}): boolean {
  if (!params.storage) return false;
  const nowMs = params.nowMs ?? Date.now();
  const ttlMs = params.ttlMs ?? CONTACT_CLAIM_TTL_MS;
  const fixedKey = contactClaimKey(params.epoch, params.spendPkHex, params.channelSsHex, params.counter);
  try {
    const raw = params.storage.getItem(fixedKey);
    if (!raw) return false;
    const parsed = JSON.parse(raw) as { opId?: unknown; expiresAtMs?: unknown };
    if (parsed.opId !== params.opId) return false;
    const exp = typeof parsed.expiresAtMs === "number" && parsed.expiresAtMs > nowMs ? parsed.expiresAtMs : nowMs + ttlMs;
    const keepPad = Math.max(0, Math.trunc(params.keepPadBytes ?? 0));
    const padLen = keepPad > 9 ? keepPad - 9 : 0;
    const nextPayload =
      padLen > 0
        ? JSON.stringify({ opId: params.opId, expiresAtMs: exp, pad: "0".repeat(padLen) })
        : JSON.stringify({ opId: params.opId, expiresAtMs: exp });
    if (nextPayload.length <= raw.length) {
      params.storage.setItem(fixedKey, nextPayload);
    }
    return true;
  } catch {
    return false;
  }
}

export function releaseContactCounterClaim(params: {
  storage?: PendingOpsStorageLike | null;
  epoch: string;
  spendPkHex: string;
  channelSsHex: string;
  counter: number;
  opId: string;
}): void {
  if (!params.storage || typeof params.storage.removeItem !== "function") return;
  const fixedKey = contactClaimKey(params.epoch, params.spendPkHex, params.channelSsHex, params.counter);
  const keysToCheck = [fixedKey];
  if (storageSupportsDisjointV2(params.storage)) {
    keysToCheck.push(contactClaimKey(params.epoch, params.spendPkHex, params.channelSsHex, params.counter, params.opId));
  }
  for (const key of keysToCheck) {
    try {
      const raw = params.storage.getItem(key);
      if (!raw) continue;
      const parsed = JSON.parse(raw) as { opId?: unknown };
      if (parsed.opId === params.opId) {
        params.storage.removeItem(key);
      }
    } catch {
      // ignore
    }
  }
}

export function cardFloorKey(cardPda: string): string {
  return `${CARD_FLOOR_PREFIX}${cardPda}`;
}

/**
 * Reads the permanent, non-expiring, epoch-independent monotonic LMS one-time index floor
 * for a specific `cardPda` (cryptographically derived from the wallet's seed + LMS root,
 * so it can NEVER collide across wallets!). Prevents LMS index reuse after wallet switches
 * (`Wallet A tap #0,#1,#2 -> New seed B -> Restore A -> next tap MUST be #3, never #0`).
 */
export function readCardFloor(
  storage: PendingOpsStorageLike | null | undefined,
  cardPda: string,
): number {
  if (!storage || !cardPda) return 0;
  try {
    const raw = storage.getItem(cardFloorKey(cardPda));
    if (!raw) return 0;
    const parsed = JSON.parse(raw) as { minNextIndex?: unknown };
    if (typeof parsed.minNextIndex === "number" && Number.isFinite(parsed.minNextIndex)) {
      return Math.max(0, Math.trunc(parsed.minNextIndex));
    }
  } catch {
    // ignore malformed floor
  }
  return 0;
}

export function advanceCardFloor(
  storage: PendingOpsStorageLike | null | undefined,
  cardPda: string,
  nextIndex: number,
): boolean {
  const normNext = Math.max(0, Math.trunc(nextIndex));
  if (!storage || !cardPda || normNext <= 0) return false;
  const cur = readCardFloor(storage, cardPda);
  if (cur >= normNext) return true;
  try {
    storage.setItem(cardFloorKey(cardPda), JSON.stringify({ minNextIndex: normNext }));
    return true;
  } catch {
    return false;
  }
}

export function applyCardFloors(
  storage: PendingOpsStorageLike | null | undefined,
  cards: Record<string, number>,
): Record<string, number> {
  const out: Record<string, number> = { ...cards };
  if (!storage) return out;
  for (const [pda, idx] of Object.entries(out)) {
    const floor = readCardFloor(storage, pda);
    if (floor > idx) out[pda] = floor;
  }
  return out;
}

const CARD_CLAIM_TTL_MS = 60_000;

function cardClaimPrefix(cardPda: string, index: number): string {
  return `${CARD_CLAIM_PREFIX}${cardPda}:${Math.max(0, Math.trunc(index))}:`;
}

/**
 * Browser-kernel W3C Web Lock (`navigator.locks`) keyed strictly by `cardPda`:
 * eliminates multi-process Chrome/WebKit `localStorage` IPC lag when two tabs tap
 * the same one-time tweaked-SHA-256 WOTS+ Spending Card concurrently.
 */
export async function withCardTapLock<T>(params: {
  cardPda: string;
  fn: () => Promise<T> | T;
}): Promise<{ acquired: true; value: T } | { acquired: false }> {
  const lockName = `audren_card_lock_v1:${params.cardPda}`;
  const locks =
    typeof navigator !== "undefined" &&
    navigator !== null &&
    typeof navigator.locks?.request === "function"
      ? navigator.locks
      : null;
  if (!locks) {
    const value = await params.fn();
    return { acquired: true, value };
  }
  let acquired = false;
  let value!: T;
  await locks.request(lockName, { ifAvailable: true }, async (lock) => {
    if (!lock) return;
    acquired = true;
    value = await params.fn();
  });
  return acquired ? { acquired: true, value } : { acquired: false };
}

/**
 * Synchronous 2-key (`fixedKey` + disjoint `opId` key) exclusive reservation + permanent floor advance
 * for a one-time tweaked-SHA-256 WOTS+ Spending Card index:
 * - Guarantees two concurrent tabs / worker threads NEVER sign the same one-time WOTS+ index `q`!
 * - Advances and persists `cardFloorKey(cardPda) = q + 1` BEFORE returning `{ reserved: true, index: q }`,
 *   failing closed (`reason: "storage_full"`) if storage quota rejects the permanent floor!
 */
export function reserveCardTapIndex(params: {
  storage?: PendingOpsStorageLike | null;
  cardPda: string;
  minIndex: number;
  opId: string;
  maxIndex?: number;
  nowMs?: number;
}): { reserved: true; index: number } | { reserved: false; reason: "busy" | "storage_full" | "storage_unavailable" | "exhausted" } {
  const minIdx = Math.max(0, Math.trunc(params.minIndex));
  const maxIdx = params.maxIndex ?? 1024;
  // Fail closed when durable storage is unavailable: never sign a one-time tweaked-SHA-256 WOTS+ index
  // without first persisting its permanent monotonic floor!
  if (!params.storage) {
    return { reserved: false, reason: "storage_unavailable" };
  }
  const nowMs = params.nowMs ?? Date.now();
  const useDisjoint = storageSupportsDisjointV2(params.storage);
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const q = Math.max(minIdx, readCardFloor(params.storage, params.cardPda));
    if (q >= maxIdx) return { reserved: false, reason: "exhausted" };
    const prefix = cardClaimPrefix(params.cardPda, q);
    const fixedKey = prefix.slice(0, -1);
    const disjointKey = useDisjoint ? `${prefix}${params.opId}` : null;
    const payload = JSON.stringify({ opId: params.opId, expiresAtMs: nowMs + CARD_CLAIM_TTL_MS });
    const cleanup = () => {
      try {
        if (disjointKey) params.storage?.removeItem?.(disjointKey);
        if (readActiveClaimOpIdAtKey(params.storage!, fixedKey, 0) === params.opId) {
          params.storage?.removeItem?.(fixedKey);
        }
      } catch {
        // ignore
      }
    };
    const fixedBefore = readActiveClaimOpIdAtKey(params.storage, fixedKey, nowMs);
    if (fixedBefore && fixedBefore !== params.opId) {
      if (readCardFloor(params.storage, params.cardPda) > q) continue;
      return { reserved: false, reason: "busy" };
    }
    try {
      if (disjointKey) {
        params.storage.setItem(disjointKey, payload);
        const fixedMid = readActiveClaimOpIdAtKey(params.storage, fixedKey, nowMs);
        if (fixedMid && fixedMid !== params.opId) {
          try {
            params.storage.removeItem?.(disjointKey);
          } catch {
            // ignore
          }
          if (readCardFloor(params.storage, params.cardPda) > q) continue;
          return { reserved: false, reason: "busy" };
        }
      }
      params.storage.setItem(fixedKey, payload);
      const fixedAfter = readActiveClaimOpIdAtKey(params.storage, fixedKey, nowMs);
      if (fixedAfter !== params.opId) {
        if (disjointKey) {
          try {
            params.storage.removeItem?.(disjointKey);
          } catch {
            // ignore
          }
        }
        if (readCardFloor(params.storage, params.cardPda) > q) continue;
        return { reserved: false, reason: "busy" };
      }
      if (storageSupportsDisjointV2(params.storage)) {
        const active = new Set<string>();
        if (fixedAfter) active.add(fixedAfter);
        for (const k of listStorageKeysSnapshot(params.storage)) {
          if (k.startsWith(prefix)) {
            const id = readActiveClaimOpIdAtKey(params.storage, k, nowMs);
            if (id) active.add(id);
          }
        }
        if (active.size !== 1 || !active.has(params.opId)) {
          cleanup();
          if (readCardFloor(params.storage, params.cardPda) > q) continue;
          return { reserved: false, reason: "busy" };
        }
      }
      if (readCardFloor(params.storage, params.cardPda) > q) {
        cleanup();
        continue;
      }
      if (!advanceCardFloor(params.storage, params.cardPda, q + 1)) {
        // Free temporary claim keys and fail closed BEFORE signing if storage quota rejected the permanent floor!
        cleanup();
        return { reserved: false, reason: "storage_full" };
      }
      cleanup();
      return { reserved: true, index: q };
    } catch {
      cleanup();
      return { reserved: false, reason: "storage_full" };
    }
  }
  return { reserved: false, reason: "busy" };
}

export function cardsKeyForEpoch(epoch: string): string {
  return `${CARDS_EP_PREFIX}${epochNamespaceTag(epoch)}`;
}

function normalizeCardIndicesMap(raw: unknown): Record<string, number> {
  if (!raw || typeof raw !== "object") return {};
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof v === "number" && Number.isFinite(v)) {
      out[k] = Math.max(0, Math.trunc(v));
    }
  }
  return out;
}

export function readCardsForEpoch(
  storage: PendingOpsStorageLike | null | undefined,
  epoch: string,
): Record<string, number> {
  if (!storage) return {};
  try {
    const merged: Record<string, number> = {};
    const rawV2 = storage.getItem(cardsKeyForEpoch(epoch));
    if (rawV2 !== null) {
      for (const [pda, idx] of Object.entries(normalizeCardIndicesMap(JSON.parse(rawV2)))) {
        merged[pda] = Math.max(merged[pda] ?? 0, idx);
      }
    }
    if (epoch === "") {
      // Strictly read-only (0 storage writes): `replacePendingOpsJournal` migrates `CARDS_V1_KEY` into
      // permanent per-`cardPda` floors atomically before `deleteEpochs` ever removes `CARDS_V1_KEY`.
      const rawV1 = storage.getItem(CARDS_V1_KEY);
      if (rawV1 !== null) {
        const legacy = normalizeCardIndicesMap(JSON.parse(rawV1));
        for (const [pda, idx] of Object.entries(legacy)) {
          merged[pda] = Math.max(merged[pda] ?? 0, idx);
        }
      }
    }
    return applyCardFloors(storage, merged);
  } catch {
    // ignore malformed card cache
  }
  return {};
}

export function saveCardsForEpoch(params: {
  storage?: PendingOpsStorageLike | null;
  epoch: string;
  cards: Record<string, number>;
}): { cards: Record<string, number>; epoch: string; epochChanged: boolean; persisted: boolean } {
  const norm = normalizeCardIndicesMap(params.cards);
  if (!params.storage) {
    return { cards: norm, epoch: params.epoch, epochChanged: false, persisted: false };
  }
  const liveEpoch = params.storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
  if (liveEpoch !== params.epoch) {
    return {
      cards: readCardsForEpoch(params.storage, liveEpoch),
      epoch: liveEpoch,
      epochChanged: true,
      persisted: false,
    };
  }
  const merged: Record<string, number> = applyCardFloors(params.storage, {
    ...readCardsForEpoch(params.storage, params.epoch),
  });
  for (const [k, v] of Object.entries(norm)) {
    merged[k] = Math.max(merged[k] ?? 0, v);
  }
  const key = cardsKeyForEpoch(params.epoch);
  let wroteOk = false;
  try {
    params.storage.setItem(key, JSON.stringify(merged));
    wroteOk = true;
  } catch {
    // ignore quota error
  }
  const postEpoch = params.storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
  if (postEpoch !== params.epoch) {
    if (wroteOk) {
      try {
        params.storage.removeItem?.(key);
      } catch {
        // ignore
      }
    }
    return {
      cards: readCardsForEpoch(params.storage, postEpoch),
      epoch: postEpoch,
      epochChanged: true,
      persisted: false,
    };
  }
  for (const [pda, idx] of Object.entries(merged)) {
    advanceCardFloor(params.storage, pda, idx);
  }
  const postFloorEpoch = params.storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
  if (postFloorEpoch !== params.epoch) {
    return { cards: merged, epoch: postFloorEpoch, epochChanged: true, persisted: wroteOk };
  }
  return { cards: merged, epoch: params.epoch, epochChanged: false, persisted: wroteOk };
}

export interface PermissionGrantLike {
  grantIdHex: string;
  revokedAtSec: number | null;
}

export interface SerializedPermissionStoreLike {
  controller?: {
    version?: string;
    grants?: readonly PermissionGrantLike[];
    issuedCounts?: Record<string, number>;
    issuedPeriods?: readonly string[];
  };
  verifier?: {
    version?: string;
    grants?: readonly PermissionGrantLike[];
    consumedNonces?: readonly string[];
    consumedPeriods?: readonly string[];
    consumedCounts?: Record<string, number>;
  };
}

/**
 * Monotonic CRDT join of two serialized permission stores belonging to the SAME wallet:
 * - Grants are unioned by `grantIdHex`.
 * - Revocation (`revokedAtSec !== null`) is strictly monotonic and permanent across BOTH
 *   `controller` and `verifier` (earliest revocation timestamp wins) — a second tab or an
 *   older same-seed backup can NEVER resurrect a revoked grant!
 * - `issuedCounts` / `consumedCounts` take `Math.max`; `issuedPeriods`, `consumedNonces`,
 *   and `consumedPeriods` take set union.
 */
export function mergePermissionStates<T extends SerializedPermissionStoreLike>(
  a: T | null | undefined,
  b: T | null | undefined,
): T | null {
  if (!a) return b ? (JSON.parse(JSON.stringify(b)) as T) : null;
  if (!b) return JSON.parse(JSON.stringify(a)) as T;
  const revokedAtById = new Map<string, number>();
  const recordRevoked = (grants?: readonly PermissionGrantLike[]) => {
    for (const g of grants ?? []) {
      if (!g || typeof g.grantIdHex !== "string") continue;
      if (typeof g.revokedAtSec === "number" && Number.isFinite(g.revokedAtSec)) {
        const prev = revokedAtById.get(g.grantIdHex);
        revokedAtById.set(g.grantIdHex, prev === undefined ? g.revokedAtSec : Math.min(prev, g.revokedAtSec));
      }
    }
  };
  recordRevoked(a.controller?.grants);
  recordRevoked(a.verifier?.grants);
  recordRevoked(b.controller?.grants);
  recordRevoked(b.verifier?.grants);

  const mergeGrantLists = (
    l1?: readonly PermissionGrantLike[],
    l2?: readonly PermissionGrantLike[],
  ): PermissionGrantLike[] => {
    const byId = new Map<string, PermissionGrantLike>();
    for (const src of [l1 ?? [], l2 ?? []]) {
      for (const g of src) {
        if (!g || typeof g.grantIdHex !== "string") continue;
        const rev = revokedAtById.get(g.grantIdHex);
        const existing = byId.get(g.grantIdHex);
        byId.set(g.grantIdHex, {
          ...(existing ?? {}),
          ...g,
          revokedAtSec: rev !== undefined ? rev : null,
        });
      }
    }
    return Array.from(byId.values());
  };

  const mergeCounts = (
    c1?: Record<string, number>,
    c2?: Record<string, number>,
  ): Record<string, number> => {
    const out: Record<string, number> = {};
    for (const src of [c1 ?? {}, c2 ?? {}]) {
      for (const [k, v] of Object.entries(src)) {
        if (typeof v === "number" && Number.isFinite(v)) {
          out[k] = Math.max(out[k] ?? 0, Math.max(0, Math.trunc(v)));
        }
      }
    }
    return out;
  };

  const unionStrings = (s1?: readonly string[], s2?: readonly string[]): string[] =>
    Array.from(new Set([...(s1 ?? []), ...(s2 ?? [])]));

  return {
    controller: {
      version: b.controller?.version ?? a.controller?.version ?? "audren-permission-store/v1",
      grants: mergeGrantLists(a.controller?.grants, b.controller?.grants),
      issuedCounts: mergeCounts(a.controller?.issuedCounts, b.controller?.issuedCounts),
      issuedPeriods: unionStrings(a.controller?.issuedPeriods, b.controller?.issuedPeriods),
    },
    verifier: {
      version: b.verifier?.version ?? a.verifier?.version ?? "audren-permission-verifier/v1",
      grants: mergeGrantLists(a.verifier?.grants, b.verifier?.grants),
      consumedNonces: unionStrings(a.verifier?.consumedNonces, b.verifier?.consumedNonces),
      consumedPeriods: unionStrings(a.verifier?.consumedPeriods, b.verifier?.consumedPeriods),
      consumedCounts: mergeCounts(a.verifier?.consumedCounts, b.verifier?.consumedCounts),
    },
  } as unknown as T;
}

export function permsKeyForEpoch(epoch: string): string {
  return `${PERMS_EP_PREFIX}${epochNamespaceTag(epoch)}`;
}

export function permGrantKey(epoch: string, grantIdHex: string): string {
  return `${PERM_GRANT_EP_PREFIX}${epochNamespaceTag(epoch)}:${grantIdHex.toLowerCase()}`;
}

export function permNonceKey(epoch: string, nonceHex: string): string {
  return `${PERM_NONCE_EP_PREFIX}${epochNamespaceTag(epoch)}:${nonceHex.toLowerCase()}`;
}

export function permRevocationKey(grantIdHex: string): string {
  return `${PERM_REV_PREFIX}${grantIdHex.toLowerCase()}`;
}

export function readPermissionRevocation(
  storage: PendingOpsStorageLike | null | undefined,
  grantIdHex: string,
): number | null {
  if (!storage || !grantIdHex) return null;
  try {
    const raw = storage.getItem(permRevocationKey(grantIdHex));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as { revokedAtSec?: unknown };
    if (typeof parsed.revokedAtSec === "number" && Number.isFinite(parsed.revokedAtSec)) {
      return parsed.revokedAtSec;
    }
  } catch {
    // ignore malformed tombstone
  }
  return null;
}

export function writePermissionRevocation(
  storage: PendingOpsStorageLike | null | undefined,
  grantIdHex: string,
  revokedAtSec: number,
): boolean {
  if (!storage || !grantIdHex || !Number.isFinite(revokedAtSec)) return false;
  const existing = readPermissionRevocation(storage, grantIdHex);
  if (existing !== null && existing <= revokedAtSec) return true;
  try {
    storage.setItem(permRevocationKey(grantIdHex), JSON.stringify({ revokedAtSec }));
    return true;
  } catch {
    return false;
  }
}

/**
 * Applies all permanent per-`grantIdHex` revocation tombstones (`audren_demo_perm_rev_v1:<grantIdHex>`)
 * AND any still-unmigrated legacy/deferred revocation records (`PERMS_V1_KEY` / superseded `PERMS_EP_PREFIX`
 * / `PERM_GRANT_EP_PREFIX`, matched strictly by the grant's unique 256-bit `grantIdHex`!) to BOTH
 * `controller.grants` and `verifier.grants` so revocations are indestructible across epochs,
 * concurrent worker writes, persistent quota failures, and older same-seed backup restores!
 */
export function applyPermissionRevocations<T extends SerializedPermissionStoreLike>(
  storage: PendingOpsStorageLike | null | undefined,
  perms: T | null | undefined,
): T | null {
  if (!perms) return null;
  const copy = JSON.parse(JSON.stringify(perms)) as T;
  if (!storage) return copy;
  const targetIds = new Set<string>();
  const revokedAtById = new Map<string, number>();
  const record = (id: string, ts: number) => {
    const prev = revokedAtById.get(id);
    revokedAtById.set(id, prev === undefined ? ts : Math.min(prev, ts));
  };
  const collect = (grants?: readonly PermissionGrantLike[]) => {
    for (const g of grants ?? []) {
      if (!g || typeof g.grantIdHex !== "string") continue;
      targetIds.add(g.grantIdHex);
      const diskRev = readPermissionRevocation(storage, g.grantIdHex);
      if (diskRev !== null) record(g.grantIdHex, diskRev);
      if (typeof g.revokedAtSec === "number" && Number.isFinite(g.revokedAtSec)) {
        record(g.grantIdHex, g.revokedAtSec);
      }
    }
  };
  collect(copy.controller?.grants);
  collect(copy.verifier?.grants);
  // Check any preserved legacy/deferred permission keys for unmigrated revocations matching ONLY `targetIds`
  // (strictly read-only: performs 0 storage writes so reads never consume quota ahead of a user action!).
  if (targetIds.size > 0 && storageSupportsDisjointV2(storage)) {
    const unrevokedIds = new Set(Array.from(targetIds).filter((id) => !revokedAtById.has(id)));
    if (unrevokedIds.size > 0) {
      const scanGrants = (grants?: readonly PermissionGrantLike[]) => {
        for (const g of grants ?? []) {
          if (!g || typeof g.grantIdHex !== "string" || !targetIds.has(g.grantIdHex)) continue;
          if (typeof g.revokedAtSec === "number" && Number.isFinite(g.revokedAtSec)) {
            record(g.grantIdHex, g.revokedAtSec);
          }
        }
      };
      for (const k of listStorageKeysSnapshot(storage)) {
        if (k !== PERMS_V1_KEY && !k.startsWith(PERMS_EP_PREFIX) && !k.startsWith(PERM_GRANT_EP_PREFIX)) continue;
        try {
          const raw = storage.getItem(k);
          if (!raw) continue;
          const parsed = JSON.parse(raw) as SerializedPermissionStoreLike;
          scanGrants(parsed.controller?.grants);
          scanGrants(parsed.verifier?.grants);
        } catch {
          // ignore malformed permission entry
        }
      }
    }
  }
  if (revokedAtById.size === 0) return copy;
  const patch = (grants?: readonly PermissionGrantLike[]) =>
    (grants ?? []).map((g) => {
      const rev = revokedAtById.get(g.grantIdHex);
      return rev !== undefined ? { ...g, revokedAtSec: rev } : g;
    });
  if (copy.controller) {
    copy.controller = { ...copy.controller, grants: patch(copy.controller.grants) };
  }
  if (copy.verifier) {
    copy.verifier = { ...copy.verifier, grants: patch(copy.verifier.grants) };
  }
  return copy;
}

/**
 * Promotes any legacy/deferred revocations sitting in non-active permission keys into permanent
 * `audren_demo_perm_rev_v1:<grantIdHex>` tombstones, removing orphaned non-active permission keys
 * ONLY once every revocation inside them is durably persisted as a tombstone!
 */
function migrateOrphanedPermissionRevocations(
  storage: PendingOpsStorageLike,
  activeEpochsToKeep: ReadonlySet<string>,
): { allPersisted: boolean; failedIds: Map<string, number> } {
  const failedIds = new Map<string, number>();
  if (!storageSupportsDisjointV2(storage)) return { allPersisted: true, failedIds };
  // CRITICAL ORDERING: Snapshot candidate permission keys FIRST, THEN read in-progress staging markers
  // (`committedMarker === "0"`) and active live epoch so a concurrent restore that starts staging AFTER
  // we snapshot keys can NEVER have its new grant keys deleted!
  const candidateKeys = listStorageKeysSnapshot(storage);
  const activeTags = new Set(Array.from(activeEpochsToKeep).map((ep) => epochNamespaceTag(ep)));
  const liveEpochNow = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
  activeTags.add(epochNamespaceTag(liveEpochNow));
  const liveSeedNow = readSeedForEpoch(storage, liveEpochNow)?.seedHex?.toLowerCase();
  for (const k of listStorageKeysSnapshot(storage)) {
    if (!k.startsWith(EPOCH_COMMITTED_PREFIX)) continue;
    const ep = k.slice(EPOCH_COMMITTED_PREFIX.length);
    const marker = storage.getItem(k);
    if (marker === "0" || marker === "r" || marker === "t") {
      activeTags.add(epochNamespaceTag(ep));
    } else if (marker === "1" && liveSeedNow) {
      // Preserve any committed superseded epoch matching the active wallet seed (kept intact
      // when a concurrent restore hit persistent quota on `deferredPermsCatchUp`).
      try {
        const rawS = storage.getItem(seedKeyForEpoch(ep));
        if (rawS) {
          const parsedS = JSON.parse(rawS) as { seedHex?: unknown };
          if (typeof parsedS.seedHex === "string" && parsedS.seedHex.toLowerCase() === liveSeedNow) {
            activeTags.add(epochNamespaceTag(ep));
          }
        }
      } catch {
        // ignore malformed seed entry
      }
    }
  }
  if (liveSeedNow && readSeedForEpoch(storage, "")?.seedHex?.toLowerCase() === liveSeedNow) {
    activeTags.add("0");
  }
  const keyTag = (k: string): string | null => {
    if (k === PERMS_V1_KEY) return "0";
    if (k.startsWith(PERMS_EP_PREFIX)) return k.slice(PERMS_EP_PREFIX.length);
    if (k.startsWith(PERM_GRANT_EP_PREFIX)) {
      const rest = k.slice(PERM_GRANT_EP_PREFIX.length);
      const sep = rest.indexOf(":");
      return sep > 0 ? rest.slice(0, sep) : null;
    }
    if (k.startsWith(PERM_NONCE_EP_PREFIX)) {
      const rest = k.slice(PERM_NONCE_EP_PREFIX.length);
      const sep = rest.indexOf(":");
      return sep > 0 ? rest.slice(0, sep) : null;
    }
    return null;
  };
  for (const k of candidateKeys) {
    const tag = keyTag(k);
    if (tag === null || activeTags.has(tag)) continue;
    let keyAllOk = true;
    if (!k.startsWith(PERM_NONCE_EP_PREFIX)) {
      try {
        const raw = storage.getItem(k);
        if (raw) {
          const parsed = JSON.parse(raw) as SerializedPermissionStoreLike;
          const { revocations } = splitPermissionStoreToPerGrant(parsed);
          for (const [id, revTs] of revocations.entries()) {
            if (!writePermissionRevocation(storage, id, revTs)) {
              keyAllOk = false;
              const prev = failedIds.get(id);
              failedIds.set(id, prev === undefined ? revTs : Math.min(prev, revTs));
            }
          }
        }
      } catch {
        // ignore malformed orphaned perm entry
      }
    }
    if (keyAllOk && typeof storage.removeItem === "function") {
      // Re-check live epoch AND staging marker right before deleting so an active or in-progress epoch is NEVER touched!
      const liveNowTag = epochNamespaceTag(storage.getItem(PENDING_OP_EPOCH_KEY) ?? "");
      const liveMarker = tag !== "0" ? storage.getItem(`${EPOCH_COMMITTED_PREFIX}${tag}`) : null;
      const isStaging = liveMarker === "0" || liveMarker === "r" || liveMarker === "t";
      if (tag !== liveNowTag && !activeTags.has(tag) && !isStaging) {
        try {
          storage.removeItem(k);
        } catch {
          // ignore
        }
      }
    }
  }
  return { allPersisted: failedIds.size === 0, failedIds };
}

function splitPermissionStoreToPerGrant(
  perms: SerializedPermissionStoreLike,
): {
  perGrant: Map<string, SerializedPermissionStoreLike>;
  revocations: Map<string, number>;
  nonces: string[];
} {
  const perGrant = new Map<string, SerializedPermissionStoreLike>();
  const revocations = new Map<string, number>();
  const cById = new Map<string, PermissionGrantLike>();
  const vById = new Map<string, PermissionGrantLike>();
  const allIds = new Set<string>();
  for (const g of perms.controller?.grants ?? []) {
    if (!g || typeof g.grantIdHex !== "string") continue;
    allIds.add(g.grantIdHex);
    cById.set(g.grantIdHex, g);
    if (typeof g.revokedAtSec === "number" && Number.isFinite(g.revokedAtSec)) {
      const prev = revocations.get(g.grantIdHex);
      revocations.set(g.grantIdHex, prev === undefined ? g.revokedAtSec : Math.min(prev, g.revokedAtSec));
    }
  }
  for (const g of perms.verifier?.grants ?? []) {
    if (!g || typeof g.grantIdHex !== "string") continue;
    allIds.add(g.grantIdHex);
    vById.set(g.grantIdHex, g);
    if (typeof g.revokedAtSec === "number" && Number.isFinite(g.revokedAtSec)) {
      const prev = revocations.get(g.grantIdHex);
      revocations.set(g.grantIdHex, prev === undefined ? g.revokedAtSec : Math.min(prev, g.revokedAtSec));
    }
  }
  for (const id of allIds) {
    const rev = revocations.get(id);
    const cg = cById.get(id);
    const vg = vById.get(id);
    const normCg = cg ? { ...cg, revokedAtSec: rev !== undefined ? rev : cg.revokedAtSec } : undefined;
    const normVg = vg ? { ...vg, revokedAtSec: rev !== undefined ? rev : vg.revokedAtSec } : undefined;
    const issuedCnt = perms.controller?.issuedCounts?.[id];
    const consumedCnt = perms.verifier?.consumedCounts?.[id];
    const prefix = `${id}:`;
    const issuedPeriods = (perms.controller?.issuedPeriods ?? []).filter((p) => p.startsWith(prefix));
    const consumedPeriods = (perms.verifier?.consumedPeriods ?? []).filter((p) => p.startsWith(prefix));
    perGrant.set(id, {
      controller: {
        version: perms.controller?.version ?? "audren-permission-store/v1",
        grants: normCg ? [normCg] : [],
        issuedCounts: typeof issuedCnt === "number" ? { [id]: issuedCnt } : {},
        issuedPeriods,
      },
      verifier: {
        version: perms.verifier?.version ?? "audren-permission-verifier/v1",
        grants: normVg ? [normVg] : [],
        consumedNonces: [],
        consumedPeriods,
        consumedCounts: typeof consumedCnt === "number" ? { [id]: consumedCnt } : {},
      },
    });
  }
  const nonces = Array.from(new Set((perms.verifier?.consumedNonces ?? []).filter((n) => typeof n === "string" && n.length > 0)));
  return { perGrant, revocations, nonces };
}

function readPermsSingleEpochRaw(
  storage: PendingOpsStorageLike,
  epoch: string,
): { merged: SerializedPermissionStoreLike | null; nonces: Set<string> } {
  let merged: SerializedPermissionStoreLike | null = null;
  const nonces = new Set<string>();
  const grantPrefix = `${PERM_GRANT_EP_PREFIX}${epochNamespaceTag(epoch)}:`;
  const noncePrefix = `${PERM_NONCE_EP_PREFIX}${epochNamespaceTag(epoch)}:`;
  if (storageSupportsDisjointV2(storage)) {
    try {
      for (const k of listStorageKeysSnapshot(storage)) {
        if (k.startsWith(grantPrefix)) {
          const raw = storage.getItem(k);
          if (!raw) continue;
          try {
            const parsed = JSON.parse(raw) as SerializedPermissionStoreLike;
            merged = mergePermissionStates(merged, parsed);
          } catch {
            // ignore malformed grant item
          }
        } else if (k.startsWith(noncePrefix)) {
          const n = k.slice(noncePrefix.length);
          if (n.length > 0) nonces.add(n);
        }
      }
    } catch {
      // ignore enumeration error
    }
  }
  try {
    const rawV2 = storage.getItem(permsKeyForEpoch(epoch));
    if (rawV2 !== null) {
      merged = mergePermissionStates(merged, JSON.parse(rawV2) as SerializedPermissionStoreLike);
    }
    if (epoch === "") {
      const rawV1 = storage.getItem(PERMS_V1_KEY);
      if (rawV1 !== null) {
        merged = mergePermissionStates(merged, JSON.parse(rawV1) as SerializedPermissionStoreLike);
      }
    }
  } catch {
    // ignore malformed permission store
  }
  return { merged, nonces };
}

export function readPermsForEpoch<T = unknown>(
  storage: PendingOpsStorageLike | null | undefined,
  epoch: string,
  opts?: { includeDeferredSameSeedEpochs?: boolean },
): T | null {
  if (!storage) return null;
  let { merged, nonces } = readPermsSingleEpochRaw(storage, epoch);
  // Fold any preserved committed superseded epochs belonging to the EXACT SAME wallet seed
  // (left intact when a deferred permission catch-up hit persistent quota!) so reloads and
  // subsequent exports NEVER lose a sibling grant or nonce!
  if (opts?.includeDeferredSameSeedEpochs !== false && storageSupportsDisjointV2(storage)) {
    const curSeed = readSeedForEpoch(storage, epoch)?.seedHex?.toLowerCase();
    if (curSeed) {
      const seenEpochs = new Set<string>([epoch]);
      const extraEpochs: string[] = [];
      for (const k of listStorageKeysSnapshot(storage)) {
        if (k.startsWith(EPOCH_COMMITTED_PREFIX) && storage.getItem(k) === "1") {
          const ep = k.slice(EPOCH_COMMITTED_PREFIX.length);
          if (!seenEpochs.has(ep)) {
            seenEpochs.add(ep);
            extraEpochs.push(ep);
          }
        }
      }
      const legacyEpochSeed = readSeedForEpoch(storage, "")?.seedHex?.toLowerCase() ?? null;
      if (!seenEpochs.has("") && legacyEpochSeed === curSeed) {
        extraEpochs.push("");
      }
      for (const ep of extraEpochs) {
        let epSeed: string | null = null;
        if (ep === "") {
          epSeed = legacyEpochSeed;
        } else {
          try {
            const rawS = storage.getItem(seedKeyForEpoch(ep));
            if (rawS) {
              const p = JSON.parse(rawS) as { seedHex?: unknown };
              if (typeof p.seedHex === "string") epSeed = p.seedHex.toLowerCase();
            }
          } catch {
            epSeed = null;
          }
        }
        if (epSeed !== curSeed) continue;
        const extra = readPermsSingleEpochRaw(storage, ep);
        if (extra.merged) merged = mergePermissionStates(merged, extra.merged);
        for (const n of extra.nonces) nonces.add(n);
      }
    }
  }
  if (!merged) return null;
  if (nonces.size > 0 && merged.verifier) {
    merged = {
      ...merged,
      verifier: {
        ...merged.verifier,
        consumedNonces: Array.from(new Set([...(merged.verifier.consumedNonces ?? []), ...nonces])),
      },
    };
  }
  const hasGrants =
    (merged.controller?.grants?.length ?? 0) > 0 || (merged.verifier?.grants?.length ?? 0) > 0;
  if (!hasGrants) return null;
  return applyPermissionRevocations(storage, merged) as unknown as T;
}

/**
 * Lock-free disjoint per-grant + permanent revocation-tombstone persistence for Proof Permissions:
 * - Every revocation writes its permanent 25 B tombstone (`audren_demo_perm_rev_v1:<grantIdHex>`) FIRST,
 *   failing closed (`false`) if storage quota rejects it!
 * - Each grant writes to its own strictly disjoint key (`audren_demo_perm_g_v2:ep:<ep>:<grantIdHex>`),
 *   and each redeemed nonce writes to `audren_demo_perm_n_v2:ep:<ep>:<nonceHex>`, so concurrent tabs/workers
 *   approving Grant B while revoking Grant A write ZERO overlapping keys (0 lost revocations, 0 lost grants)!
 */
export function writePermsForEpoch(params: {
  storage?: PendingOpsStorageLike | null;
  epoch: string;
  perms: unknown | null;
  expectedSeedHex?: string;
}): boolean {
  if (!params.storage) return false;
  const writeIntoEpoch = (storage: PendingOpsStorageLike, targetEpoch: string): boolean => {
    if (params.perms === null || params.perms === undefined) {
      if (storageSupportsDisjointV2(storage) && typeof storage.removeItem === "function") {
        const gPre = `${PERM_GRANT_EP_PREFIX}${epochNamespaceTag(targetEpoch)}:`;
        const nPre = `${PERM_NONCE_EP_PREFIX}${epochNamespaceTag(targetEpoch)}:`;
        for (const k of listStorageKeysSnapshot(storage)) {
          if (k.startsWith(gPre) || k.startsWith(nPre)) {
            storage.removeItem(k);
          }
        }
      }
      storage.removeItem?.(permsKeyForEpoch(targetEpoch));
      if (targetEpoch === "") storage.removeItem?.(PERMS_V1_KEY);
      return true;
    }
    const incoming = params.perms as SerializedPermissionStoreLike;
    const { perGrant, revocations, nonces } = splitPermissionStoreToPerGrant(incoming);
    // Step 1: Persist EVERY permanent revocation tombstone FIRST (strictly disjoint & fail-closed on quota!).
    for (const [id, revTs] of revocations.entries()) {
      if (!writePermissionRevocation(storage, id, revTs)) {
        return false;
      }
    }
    if (storageSupportsDisjointV2(storage)) {
      // Step 2: Write ONLY disjoint per-grant keys that `gStore` ITSELF changed — NEVER rewrite an
      // unrelated grant because another worker wrote a revocation tombstone (`readPermsForEpoch` applies
      // permanent tombstones dynamically on every read!), keeping concurrent writes 100% disjoint!
      for (const [id, gStore] of perGrant.entries()) {
        const gKey = permGrantKey(targetEpoch, id);
        let existingGrant: SerializedPermissionStoreLike | null = null;
        try {
          const rawExisting = storage.getItem(gKey);
          if (rawExisting) existingGrant = JSON.parse(rawExisting) as SerializedPermissionStoreLike;
        } catch {
          existingGrant = null;
        }
        const mergedLocal = mergePermissionStates(existingGrant, gStore) ?? gStore;
        const nextJson = JSON.stringify(mergedLocal);
        if (existingGrant && JSON.stringify(existingGrant) === nextJson) continue;
        storage.setItem(gKey, nextJson);
      }
      for (const n of nonces) {
        const nKey = permNonceKey(targetEpoch, n);
        if (storage.getItem(nKey) === null) {
          storage.setItem(nKey, "1");
        }
      }
      return true;
    }
    const existing = readPermsForEpoch<SerializedPermissionStoreLike>(storage, targetEpoch);
    const merged = applyPermissionRevocations(
      storage,
      existing ? mergePermissionStates(existing, incoming) : incoming,
    );
    storage.setItem(permsKeyForEpoch(targetEpoch), JSON.stringify(merged));
    return true;
  };

  let targetEpoch = params.epoch;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const liveEpoch = params.storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
    if (liveEpoch !== targetEpoch) {
      if (!params.expectedSeedHex) return false;
      const liveSeed = readSeedForEpoch(params.storage, liveEpoch)?.seedHex?.toLowerCase();
      if (!liveSeed || liveSeed !== params.expectedSeedHex.toLowerCase()) return false;
      targetEpoch = liveEpoch;
    } else if (params.expectedSeedHex) {
      // Enforce `expectedSeedHex` even when `liveEpoch === targetEpoch` so a caller passing an epoch
      // that already belongs to a different wallet can NEVER mix permissions across wallets!
      const targetSeed = readSeedForEpoch(params.storage, targetEpoch)?.seedHex?.toLowerCase();
      if (!targetSeed || targetSeed !== params.expectedSeedHex.toLowerCase()) return false;
    }
    try {
      const ok = writeIntoEpoch(params.storage, targetEpoch);
      if (!ok) return false;
    } catch {
      return false;
    }
    const postEpoch = params.storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
    if (postEpoch === targetEpoch) return true;
    if (!params.expectedSeedHex) return false;
    const postSeed = readSeedForEpoch(params.storage, postEpoch)?.seedHex?.toLowerCase();
    if (!postSeed || postSeed !== params.expectedSeedHex.toLowerCase()) return false;
    targetEpoch = postEpoch;
  }
  return false;
}

export function seedKeyForEpoch(epoch: string): string {
  return `${SEED_EP_PREFIX}${epochNamespaceTag(epoch)}`;
}

export function readSeedForEpoch(
  storage: PendingOpsStorageLike | null | undefined,
  epoch: string,
): { seedHex: string; backedUp: boolean } | null {
  if (!storage) return null;
  try {
    const rawV2 = storage.getItem(seedKeyForEpoch(epoch));
    if (rawV2 !== null) {
      const parsed = JSON.parse(rawV2) as { seedHex?: unknown; backedUp?: unknown };
      if (parsed && typeof parsed.seedHex === "string" && /^[0-9a-f]{64}$/i.test(parsed.seedHex)) {
        return { seedHex: parsed.seedHex.toLowerCase(), backedUp: Boolean(parsed.backedUp) };
      }
    }
    // Fall back to legacy v1 seed key when `seedKeyForEpoch(epoch)` is absent (smooth upgrade for existing browsers).
    // Any restore that committed `seed` wrote `seedKeyForEpoch(nextEpoch)` BEFORE flipping the epoch key, so it hits the v2 branch above.
    const rawV1 = storage.getItem(SEED_V1_KEY);
    if (rawV1 && /^[0-9a-f]{64}$/i.test(rawV1)) {
      const backed = storage.getItem(SEED_BACKED_UP_V1_KEY);
      return { seedHex: rawV1.toLowerCase(), backedUp: backed?.toLowerCase() === rawV1.toLowerCase() };
    }
  } catch {
    // ignore malformed seed entry
  }
  return null;
}

/**
 * Double-checks that the currently active epoch pointer (`PENDING_OP_EPOCH_KEY`) points to a wallet whose
 * seed equals `expectedSeedHex` BOTH before and after reading the seed record (O(1), zero key enumeration).
 * Returns the verified active epoch string on match, or `null` if another tab switched wallets or flipped
 * the epoch pointer mid-read!
 */
export function readVerifiedActiveEpochForSeed(
  storage: PendingOpsStorageLike | null | undefined,
  expectedSeedHex: string,
): string | null {
  if (!storage) return null;
  const normExpected = expectedSeedHex.toLowerCase();
  try {
    const epBefore = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
    const seed = readSeedForEpoch(storage, epBefore)?.seedHex?.toLowerCase();
    if (!seed || seed !== normExpected) return null;
    const epAfter = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
    return epAfter === epBefore ? epBefore : null;
  } catch {
    return null;
  }
}

export function isActiveEpochSeedMatching(
  storage: PendingOpsStorageLike | null | undefined,
  expectedSeedHex: string,
): boolean {
  return readVerifiedActiveEpochForSeed(storage, expectedSeedHex) !== null;
}

function findCommittedExplicitRealWalletEpoch(
  storage: PendingOpsStorageLike,
  excludeEpoch: string,
  sampleSeedHex?: string,
): string | null {
  if (!storageSupportsDisjointV2(storage)) return null;
  const normSample = sampleSeedHex?.toLowerCase();
  const isReal = (rec: { seedHex: string } | null | undefined): boolean =>
    Boolean(rec && rec.seedHex && (!normSample || rec.seedHex.toLowerCase() !== normSample));
  const parseEpochTs = (ep: string): number => {
    const m = /^e(\d+)_/.exec(ep);
    return m ? Number(m[1]) : 0;
  };
  let winningEpoch: string | null = null;
  let winningTs = -1;
  const considerCandidate = (ep: string) => {
    if (ep === excludeEpoch) return;
    let rec: { seedHex: string; backedUp: boolean } | null = null;
    if (ep === "") {
      rec = readSeedForEpoch(storage, "");
    } else {
      try {
        const rawS = storage.getItem(seedKeyForEpoch(ep));
        if (rawS) {
          const p = JSON.parse(rawS) as { seedHex?: unknown; backedUp?: unknown };
          if (typeof p.seedHex === "string" && /^[0-9a-f]{64}$/i.test(p.seedHex)) {
            rec = { seedHex: p.seedHex.toLowerCase(), backedUp: Boolean(p.backedUp) };
          }
        }
      } catch {
        rec = null;
      }
    }
    if (!isReal(rec)) return;
    const ts = ep === "" ? 0 : Math.max(1, parseEpochTs(ep));
    if (winningEpoch === null || ts >= winningTs) {
      winningEpoch = ep;
      winningTs = ts;
    }
  };
  for (const k of listStorageKeysSnapshot(storage)) {
    if (k.startsWith(EPOCH_COMMITTED_PREFIX)) {
      const marker = storage.getItem(k);
      // Match ONLY committed (`"1"`) OR 100%-staged ready-to-flip (`"r"`) explicit real-seed wallets
      // — NEVER promote an incomplete `"0"` staging epoch or another tentative `"t"` hydration!
      if (marker === "1" || marker === "r") {
        considerCandidate(k.slice(EPOCH_COMMITTED_PREFIX.length));
      }
    } else if (k === SEED_V1_KEY || k === seedKeyForEpoch("")) {
      considerCandidate("");
    }
  }
  return winningEpoch;
}

/**
 * Reads a consistent double-checked snapshot of the active wallet epoch (`PENDING_OP_EPOCH_KEY`) and all of
 * its associated state (seed, pending ops, contacts, receipts, cards, permissions). Retries if another tab
 * flips `PENDING_OP_EPOCH_KEY` mid-read, and if the active pointer references an interrupted tentative (`"t"`)
 * hydration epoch while a committed (`"1"`) or fully-staged (`"r"`) explicit wallet exists on disk,
 * startup recovery prefers that explicit wallet over the interrupted tentative epoch!
 */
export function readConsistentActiveWalletSnapshot<
  TOp extends PendingOpLike = PendingOpLike,
  TReceipt extends { sig: string; timestampMs?: number } = { sig: string; timestampMs?: number },
  TContact extends ContactChannelLike = ContactChannelLike,
  TPerms = unknown,
>(
  storage: PendingOpsStorageLike | null | undefined,
  opts?: { receiptsLimit?: number; maxAttempts?: number; sampleSeedHex?: string },
): {
  epoch: string;
  consistent: boolean;
  recoveredFromTentative: boolean;
  tentativeEpoch: string | null;
  seed: { seedHex: string; backedUp: boolean } | null;
  pending: { present: boolean; epoch: string; ops: TOp[] };
  contacts: TContact[];
  receipts: TReceipt[];
  cards: Record<string, number>;
  perms: TPerms | null;
} {
  if (!storage) {
    return {
      epoch: "",
      consistent: true,
      recoveredFromTentative: false,
      tentativeEpoch: null,
      seed: null,
      pending: { present: false, epoch: "", ops: [] },
      contacts: [],
      receipts: [],
      cards: {},
      perms: null,
    };
  }
  const receiptsLimit = opts?.receiptsLimit ?? 25;
  const maxAttempts = Math.max(1, opts?.maxAttempts ?? 5);
  let lastEpoch = "";
  let lastRecovered = false;
  let lastTentative: string | null = null;
  let lastSeed: { seedHex: string; backedUp: boolean } | null = null;
  let lastPending: { present: boolean; epoch: string; ops: TOp[] } = { present: false, epoch: "", ops: [] };
  let lastContacts: TContact[] = [];
  let lastReceipts: TReceipt[] = [];
  let lastCards: Record<string, number> = {};
  let lastPerms: TPerms | null = null;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    let epBefore = "";
    try {
      epBefore = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
    } catch {
      epBefore = "";
    }
    let effectiveEpoch = epBefore;
    let recoveredFromTentative = false;
    let tentativeEpoch: string | null = null;
    if (epBefore !== "" && storage.getItem(`${EPOCH_COMMITTED_PREFIX}${epBefore}`) === "t") {
      const explicitWinner = findCommittedExplicitRealWalletEpoch(storage, epBefore, opts?.sampleSeedHex);
      if (explicitWinner !== null) {
        effectiveEpoch = explicitWinner;
        recoveredFromTentative = true;
        tentativeEpoch = epBefore;
      }
    }
    const seed = readSeedForEpoch(storage, effectiveEpoch);
    const pending = readPendingOpsFromStorage<TOp>(storage, effectiveEpoch);
    const contacts = readContactsForEpoch<TContact>(storage, effectiveEpoch, { includeProvisionalFloors: false });
    const receipts = readReceiptsForEpoch<TReceipt>(storage, effectiveEpoch, receiptsLimit);
    const cards = readCardsForEpoch(storage, effectiveEpoch);
    const perms = readPermsForEpoch<TPerms>(storage, effectiveEpoch);
    let epAfter = "";
    try {
      epAfter = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
    } catch {
      epAfter = "";
    }
    lastEpoch = effectiveEpoch;
    lastRecovered = recoveredFromTentative;
    lastTentative = tentativeEpoch;
    lastSeed = seed;
    lastPending = pending;
    lastContacts = contacts;
    lastReceipts = receipts;
    lastCards = cards;
    lastPerms = perms;
    if (epAfter === epBefore) {
      return {
        epoch: effectiveEpoch,
        consistent: true,
        recoveredFromTentative,
        tentativeEpoch,
        seed,
        pending,
        contacts,
        receipts,
        cards,
        perms,
      };
    }
  }
  return {
    epoch: lastEpoch,
    consistent: false,
    recoveredFromTentative: lastRecovered,
    tentativeEpoch: lastTentative,
    seed: lastSeed,
    pending: lastPending,
    contacts: lastContacts,
    receipts: lastReceipts,
    cards: lastCards,
    perms: lastPerms,
  };
}

/**
 * Repairs an interrupted tentative (`"t"`) hydration epoch INSIDE `withWalletPublishLock`:
 * - ALWAYS re-reads a fresh consistent snapshot from `storage` inside the lock (never trusting a pre-lock
 *   snapshot!) so an overlapping import that rolled back before the lock was acquired can NEVER be promoted
 *   into a dangling epoch pointer or cause the live tentative seed to be deleted.
 * - If an explicit committed (`"1"`) or ready (`"r"`) wallet is still present on disk, restores the pointer
 *   to that explicit epoch (promoting `"r"` -> `"1"` if needed) and removes the interrupted `"t"` keys.
 * - If NO explicit wallet exists and the active epoch is a lone `"t"` wallet, promotes `"t"` -> `"1"`.
 */
export function repairRecoveredTentativeEpoch<
  TOp extends PendingOpLike = PendingOpLike,
  TReceipt extends { sig: string; timestampMs?: number } = { sig: string; timestampMs?: number },
  TContact extends ContactChannelLike = ContactChannelLike,
  TPerms = unknown,
>(
  storage: PendingOpsStorageLike | null | undefined,
  opts?: { receiptsLimit?: number; sampleSeedHex?: string; allowWrite?: boolean },
): {
  repaired: boolean;
  snapshot: ReturnType<typeof readConsistentActiveWalletSnapshot<TOp, TReceipt, TContact, TPerms>>;
} {
  const snap = readConsistentActiveWalletSnapshot<TOp, TReceipt, TContact, TPerms>(storage, opts);
  if (!storage || !snap.consistent || opts?.allowWrite === false) {
    return { repaired: false, snapshot: snap };
  }
  if (snap.recoveredFromTentative && snap.tentativeEpoch) {
    const livePtr = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
    const tentMarker = storage.getItem(`${EPOCH_COMMITTED_PREFIX}${snap.tentativeEpoch}`);
    const explicitSeedHex = readSeedForEpoch(storage, snap.epoch)?.seedHex;
    const explicitMarkerOk =
      snap.epoch === "" ||
      (() => {
        const m = storage.getItem(`${EPOCH_COMMITTED_PREFIX}${snap.epoch}`);
        return m === "1" || m === "r";
      })();
    if (livePtr === snap.tentativeEpoch && tentMarker === "t" && explicitSeedHex && explicitMarkerOk) {
      try {
        if (snap.epoch) {
          storage.setItem(PENDING_OP_EPOCH_KEY, snap.epoch);
          if (storage.getItem(`${EPOCH_COMMITTED_PREFIX}${snap.epoch}`) === "r") {
            storage.setItem(`${EPOCH_COMMITTED_PREFIX}${snap.epoch}`, "1");
          }
        } else {
          storage.removeItem?.(PENDING_OP_EPOCH_KEY);
        }
        // Verify the exact repaired epoch + seed BEFORE deleting the tentative epoch keys so a concurrent
        // lockless tab changing the pointer mid-repair (even to a same-seed epoch!) never causes
        // `snap.tentativeEpoch` to be deleted or stale epoch data to be adopted!
        if (readVerifiedActiveEpochForSeed(storage, explicitSeedHex) !== snap.epoch) {
          return { repaired: false, snapshot: snap };
        }
        storage.removeItem?.(seedKeyForEpoch(snap.tentativeEpoch));
        storage.removeItem?.(`${EPOCH_COMMITTED_PREFIX}${snap.tentativeEpoch}`);
        return {
          repaired: true,
          snapshot: { ...snap, recoveredFromTentative: false, tentativeEpoch: null },
        };
      } catch {
        return { repaired: false, snapshot: snap };
      }
    }
    return { repaired: false, snapshot: snap };
  }
  if (snap.epoch !== "" && snap.seed) {
    const mKey = `${EPOCH_COMMITTED_PREFIX}${snap.epoch}`;
    if ((storage.getItem(PENDING_OP_EPOCH_KEY) ?? "") === snap.epoch && storage.getItem(mKey) === "t") {
      try {
        storage.setItem(mKey, "1");
        return { repaired: true, snapshot: snap };
      } catch {
        // ignore quota error on 1-byte promotion
      }
    }
  }
  return { repaired: false, snapshot: snap };
}

export const WALLET_PUBLISH_LOCK_NAME = "audren_wallet_publish_v1";

/**
 * Serializes wallet publication boundaries (initial fresh-wallet creation, seed restore/switch,
 * and encrypted backup import) across browser tabs via W3C Web Locks (`mode: "exclusive"`, queued
 * — never skipping a user action). Falls back cleanly when `navigator.locks` is unavailable or rejects.
 */
export async function withWalletPublishLock<T>(params: {
  fn: (ctx: { locked: boolean }) => Promise<T> | T;
  locks?: {
    request: (
      name: string,
      options: { mode?: "exclusive" | "shared" },
      callback: (lock: unknown) => Promise<void> | void,
    ) => Promise<void>;
  } | null;
}): Promise<T> {
  const locks =
    params.locks !== undefined
      ? params.locks
      : typeof navigator !== "undefined" &&
          navigator !== null &&
          typeof navigator.locks?.request === "function"
        ? navigator.locks
        : null;
  if (!locks) {
    return await params.fn({ locked: false });
  }
  let result!: T;
  let ran = false;
  try {
    await locks.request(WALLET_PUBLISH_LOCK_NAME, { mode: "exclusive" }, async () => {
      ran = true;
      result = await params.fn({ locked: true });
    });
    return result;
  } catch (err) {
    if (ran) throw err;
    return await params.fn({ locked: false });
  }
}

export function writeSeedForEpoch(params: {
  storage?: PendingOpsStorageLike | null;
  epoch: string;
  seedHex: string;
  backedUp: boolean;
}): boolean {
  if (!params.storage) return true;
  const liveEpoch = params.storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
  if (liveEpoch !== params.epoch) return false;
  try {
    const normSeed = params.seedHex.toLowerCase();
    // Never overwrite an existing epoch that already belongs to a DIFFERENT wallet seed!
    const existingSeed = readSeedForEpoch(params.storage, params.epoch);
    if (existingSeed && existingSeed.seedHex.toLowerCase() !== normSeed) {
      return false;
    }
    params.storage.setItem(
      seedKeyForEpoch(params.epoch),
      JSON.stringify({ seedHex: normSeed, backedUp: params.backedUp }),
    );
    if (params.epoch === "") {
      params.storage.setItem(SEED_V1_KEY, normSeed);
      if (params.backedUp) params.storage.setItem(SEED_BACKED_UP_V1_KEY, normSeed);
      else params.storage.removeItem?.(SEED_BACKED_UP_V1_KEY);
    }
    return true;
  } catch {
    return false;
  }
}

function compareReceiptsNewestFirst<T extends { sig: string; timestampMs?: number }>(a: T, b: T): number {
  const ta = a.timestampMs ?? 0;
  const tb = b.timestampMs ?? 0;
  if (tb !== ta) return tb - ta;
  return b.sig.localeCompare(a.sig);
}

export function readReceiptsForEpoch<T extends { sig: string; timestampMs?: number }>(
  storage: PendingOpsStorageLike | null | undefined,
  epoch: string,
  limit = 25,
): T[] {
  if (!storage) return [];
  const bySig = new Map<string, T>();
  const add = (r: T) => {
    if (!r || typeof r.sig !== "string" || !r.sig) return;
    const prev = bySig.get(r.sig);
    if (!prev || (r.timestampMs ?? 0) >= (prev.timestampMs ?? 0)) {
      bySig.set(r.sig, r);
    }
  };
  const itemPrefix = `${RECEIPT_EP_PREFIX}${epochNamespaceTag(epoch)}:`;
  if (storageSupportsDisjointV2(storage)) {
    try {
      for (const k of listStorageKeysSnapshot(storage)) {
        if (!k.startsWith(itemPrefix)) continue;
        const raw = storage.getItem(k);
        if (!raw) continue;
        try {
          add(JSON.parse(raw) as T);
        } catch {
          // ignore malformed item
        }
      }
    } catch {
      // ignore enumeration errors
    }
  }
  try {
    const rawArr = storage.getItem(receiptsKeyForEpoch(epoch));
    if (rawArr !== null) {
      const parsed = JSON.parse(rawArr);
      if (Array.isArray(parsed)) for (const item of parsed) add(item as T);
    }
    if (epoch === "") {
      const rawV1 = storage.getItem(RECEIPTS_V1_KEY);
      if (rawV1 !== null) {
        const parsed = JSON.parse(rawV1);
        if (Array.isArray(parsed)) for (const item of parsed) add(item as T);
      }
    }
  } catch {
    // ignore malformed receipt cache
  }
  return [...bySig.values()].sort(compareReceiptsNewestFirst).slice(0, limit);
}

/**
 * Lock-free per-receipt epoch-isolated persistence (`audren_demo_receipt_v2:ep:<epoch>:<sig>`):
 * - Concurrent appends write to strictly disjoint keys -> ZERO lost receipts across tabs!
 * - Folds persisted receipts + in-memory receipts so a prior quota-failed write is not dropped on the next append.
 * - Prunes strictly persisted keys beyond `limit` ONLY when the write succeeded.
 */
export function appendReceiptForEpoch<T extends { sig: string; timestampMs?: number }>(params: {
  storage?: PendingOpsStorageLike | null;
  epoch: string;
  memoryReceipts: readonly T[];
  receipt: T;
  limit?: number;
}): { receipts: T[]; epoch: string; epochChanged: boolean } {
  const limit = params.limit ?? 25;
  const liveEpoch = params.storage?.getItem(PENDING_OP_EPOCH_KEY) ?? "";
  if (params.storage && liveEpoch !== params.epoch) {
    return {
      receipts: readReceiptsForEpoch<T>(params.storage, liveEpoch, limit),
      epoch: liveEpoch,
      epochChanged: true,
    };
  }
  const foldList = (lists: ReadonlyArray<readonly T[]>) => {
    const bySig = new Map<string, T>();
    for (const l of lists) {
      for (const item of l) {
        if (!item || typeof item.sig !== "string" || !item.sig) continue;
        const prev = bySig.get(item.sig);
        if (!prev || (item.timestampMs ?? 0) >= (prev.timestampMs ?? 0)) bySig.set(item.sig, item);
      }
    }
    return [...bySig.values()].sort(compareReceiptsNewestFirst);
  };

  if (params.storage && storageSupportsDisjointV2(params.storage)) {
    const itemKey = receiptItemKey(params.epoch, params.receipt.sig);
    let wroteOk = false;
    try {
      params.storage.setItem(itemKey, JSON.stringify(params.receipt));
      wroteOk = true;
    } catch {
      // ignore quota error; retain in-memory state cleanly
    }
    const postEpoch = params.storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
    if (postEpoch !== params.epoch) {
      if (wroteOk) {
        try {
          params.storage.removeItem?.(itemKey);
        } catch {
          // ignore
        }
      }
      return {
        receipts: readReceiptsForEpoch<T>(params.storage, postEpoch, limit),
        epoch: postEpoch,
        epochChanged: true,
      };
    }
    const persistedNow = readReceiptsForEpoch<T>(params.storage, params.epoch, Number.MAX_SAFE_INTEGER);
    if (wroteOk && persistedNow.length > limit && typeof params.storage.removeItem === "function") {
      for (const old of persistedNow.slice(limit)) {
        try {
          params.storage.removeItem(receiptItemKey(params.epoch, old.sig));
        } catch {
          // ignore
        }
      }
    }
    const mergedMem = foldList([persistedNow, params.memoryReceipts, [params.receipt]]).slice(0, limit);
    return { receipts: mergedMem, epoch: params.epoch, epochChanged: false };
  }

  const stored = params.storage ? readReceiptsForEpoch<T>(params.storage, params.epoch, limit) : [];
  const next = foldList([stored, params.memoryReceipts, [params.receipt]]).slice(0, limit);
  if (params.storage) {
    try {
      params.storage.setItem(receiptsKeyForEpoch(params.epoch), JSON.stringify(next));
    } catch {
      // ignore quota error
    }
  }
  return { receipts: next, epoch: params.epoch, epochChanged: false };
}

export function readContactsForEpoch<T extends ContactChannelLike>(
  storage: PendingOpsStorageLike | null | undefined,
  epoch: string,
  opts?: { includeProvisionalFloors?: boolean; includeProvisionalForSpendPkHex?: string },
): T[] {
  if (!storage) return [];
  const rawList: T[] = [];
  const itemPrefix = `${CONTACT_EP_PREFIX}${epochNamespaceTag(epoch)}:`;
  if (storageSupportsDisjointV2(storage)) {
    try {
      for (const k of listStorageKeysSnapshot(storage)) {
        if (!k.startsWith(itemPrefix)) continue;
        const raw = storage.getItem(k);
        if (!raw) continue;
        try {
          const parsed = JSON.parse(raw);
          if (isContactChannelLike(parsed)) rawList.push(parsed as T);
        } catch {
          // ignore malformed contact item
        }
      }
    } catch {
      // ignore enumeration errors
    }
  }
  try {
    const rawV2 = storage.getItem(contactsKeyForEpoch(epoch));
    if (rawV2 !== null) {
      const parsed = JSON.parse(rawV2);
      if (Array.isArray(parsed)) {
        for (const item of parsed) if (isContactChannelLike(item)) rawList.push(item as T);
      }
    }
    if (epoch === "") {
      const rawV1 = storage.getItem(CONTACTS_V1_KEY);
      if (rawV1 !== null) {
        const parsed = JSON.parse(rawV1);
        if (Array.isArray(parsed)) {
          for (const item of parsed) if (isContactChannelLike(item)) rawList.push(item as T);
        }
      }
    }
  } catch {
    // ignore malformed contact cache
  }
  return applyContactFloors(storage, mergeContactChannels<T>([], rawList), {
    includeProvisional: opts?.includeProvisionalFloors !== false,
    includeProvisionalForSpendPkHex: opts?.includeProvisionalForSpendPkHex,
  });
}

/**
 * Lock-free per-contact per-counter monotonic persistence (`audren_demo_contact_v2:ep:<epoch>:<spendPkHex>:<nextCounter>`):
 * - Concurrent saves to different contacts OR different counters of the same contact write to STRICTLY DISJOINT keys,
 *   making `2 -> 1` counter regressions and lost-contact overwrites mathematically IMPOSSIBLE!
 * - If a backup restore flipped `PENDING_OP_EPOCH_KEY` while a Send was in flight:
 *   NEVER inserts unknown channels into the restored wallet, AND if the restored epoch already holds the EXACT SAME
 *   `(spendPkHex, channelSsHex)` channel at a lower `nextCounter`, bumps that channel's counter monotonically so the
 *   next Send never reuses a spent counter!
 */
export function saveContactsForEpoch<T extends ContactChannelLike>(params: {
  storage?: PendingOpsStorageLike | null;
  epoch: string;
  memoryContacts: readonly T[];
  updates: readonly T[];
}): { contacts: T[]; epoch: string; epochChanged: boolean; persisted: boolean } {
  const writeDisjointEntries = (
    storage: PendingOpsStorageLike,
    targetEpoch: string,
    entries: readonly T[],
  ): Array<{ key: string; pk: string; ss: string; ctr: number }> => {
    const written: Array<{ key: string; pk: string; ss: string; ctr: number }> = [];
    for (const entry of entries) {
      const pk = entry.spendPkHex.toLowerCase();
      const ss = entry.channelSsHex.toLowerCase();
      const ctr = Math.max(0, Math.trunc(entry.nextCounter));
      const key = contactItemKey(targetEpoch, pk, ctr, ss);
      try {
        storage.setItem(key, JSON.stringify({ ...entry, spendPkHex: pk, channelSsHex: ss, nextCounter: ctr }));
        written.push({ key, pk, ss, ctr });
      } catch {
        // ignore quota error
      }
    }
    return written;
  };

  const cleanupLowerCounters = (
    storage: PendingOpsStorageLike,
    targetEpoch: string,
    written: ReadonlyArray<{ key: string; pk: string; ss: string; ctr: number }>,
  ) => {
    if (!storageSupportsDisjointV2(storage) || typeof storage.removeItem !== "function" || written.length === 0) return;
    const prefix = `${CONTACT_EP_PREFIX}${epochNamespaceTag(targetEpoch)}:`;
    const snapshot = listStorageKeysSnapshot(storage);
    for (const item of written) {
      const pkPrefix = `${prefix}${item.pk}:`;
      for (const k of snapshot) {
        if (!k.startsWith(pkPrefix) || k === item.key) continue;
        const lastColon = k.lastIndexOf(":");
        if (lastColon <= pkPrefix.length - 1) continue;
        const prevCtr = Number(k.slice(lastColon + 1));
        if (!Number.isInteger(prevCtr) || prevCtr >= item.ctr) continue;
        const rawOld = storage.getItem(k);
        if (!rawOld) continue;
        try {
          const parsedOld = JSON.parse(rawOld) as ContactChannelLike;
          if (parsedOld.channelSsHex?.toLowerCase() === item.ss) {
            storage.removeItem(k);
          }
        } catch {
          // ignore
        }
      }
    }
  };

  const bumpMatchingChannelsInEpoch = (
    storage: PendingOpsStorageLike,
    initialLiveEpoch: string,
  ): { contacts: T[]; epoch: string; persisted: boolean } => {
    let curEpoch = initialLiveEpoch;
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const liveContacts = readContactsForEpoch<T>(storage, curEpoch, { includeProvisionalFloors: false });
      const liveByPk = new Map(liveContacts.map((c) => [c.spendPkHex.toLowerCase(), c]));
      const bumps: T[] = [];
      for (const u of params.updates) {
        const pk = u.spendPkHex.toLowerCase();
        const ss = u.channelSsHex.toLowerCase();
        const match = liveByPk.get(pk);
        if (match && match.channelSsHex.toLowerCase() === ss) {
          const uGap =
            typeof u.unconfirmedGap === "number" && Number.isFinite(u.unconfirmedGap)
              ? Math.max(0, Math.trunc(u.unconfirmedGap))
              : 0;
          const matchGap =
            typeof match.unconfirmedGap === "number" && Number.isFinite(match.unconfirmedGap)
              ? Math.max(0, Math.trunc(match.unconfirmedGap))
              : 0;
          if (u.nextCounter > match.nextCounter || (u.nextCounter === match.nextCounter && uGap < matchGap)) {
            bumps.push({
              ...match,
              nextCounter: Math.max(match.nextCounter, Math.trunc(u.nextCounter)),
              ...(uGap > 0 ? { unconfirmedGap: uGap } : { unconfirmedGap: undefined }),
              updatedAtMs: Math.max(match.updatedAtMs ?? 0, u.updatedAtMs ?? 0),
            });
          }
        }
      }
      if (bumps.length === 0) {
        // Re-check live epoch in case a second concurrent restore flipped & deleted `curEpoch`
        // between reading `curEpoch` and reading its contacts!
        const checkEpoch = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
        if (checkEpoch !== curEpoch) {
          curEpoch = checkEpoch;
          continue;
        }
        return { contacts: liveContacts, epoch: curEpoch, persisted: true };
      }
      if (storageSupportsDisjointV2(storage)) {
        const written = writeDisjointEntries(storage, curEpoch, bumps);
        const postEpoch = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
        if (postEpoch !== curEpoch) {
          if (typeof storage.removeItem === "function") {
            for (const w of written) {
              try {
                storage.removeItem(w.key);
              } catch {
                // ignore
              }
            }
          }
          curEpoch = postEpoch;
          continue;
        }
        cleanupLowerCounters(storage, curEpoch, written);
        const afterDisk = readContactsForEpoch<T>(storage, curEpoch, { includeProvisionalFloors: false });
        return { contacts: mergeContactChannels(afterDisk, bumps), epoch: curEpoch, persisted: written.length === bumps.length };
      }
      const mergedLive = mergeContactChannels(liveContacts, bumps);
      let legacyOk = false;
      try {
        storage.setItem(contactsKeyForEpoch(curEpoch), JSON.stringify(mergedLive));
        legacyOk = true;
      } catch {
        // ignore
      }
      return { contacts: mergedLive, epoch: curEpoch, persisted: legacyOk };
    }
    return { contacts: readContactsForEpoch<T>(storage, curEpoch, { includeProvisionalFloors: false }), epoch: curEpoch, persisted: false };
  };

  const liveEpoch = params.storage?.getItem(PENDING_OP_EPOCH_KEY) ?? "";
  if (params.storage && liveEpoch !== params.epoch) {
    const bumped = bumpMatchingChannelsInEpoch(params.storage, liveEpoch);
    return { contacts: bumped.contacts, epoch: bumped.epoch, epochChanged: true, persisted: bumped.persisted };
  }

  if (params.storage && storageSupportsDisjointV2(params.storage)) {
    const storedBefore = readContactsForEpoch<T>(params.storage, params.epoch, { includeProvisionalFloors: false });
    const mergedBefore = mergeContactChannels(mergeContactChannels(storedBefore, params.memoryContacts), params.updates);
    const updatePks = new Set(params.updates.map((u) => u.spendPkHex.toLowerCase()));
    const toWrite = mergedBefore.filter((c) => updatePks.has(c.spendPkHex.toLowerCase()));
    const written = writeDisjointEntries(params.storage, params.epoch, toWrite);

    const postEpoch = params.storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
    if (postEpoch !== params.epoch) {
      if (typeof params.storage.removeItem === "function") {
        for (const w of written) {
          try {
            params.storage.removeItem(w.key);
          } catch {
            // ignore
          }
        }
      }
      const bumped = bumpMatchingChannelsInEpoch(params.storage, postEpoch);
      return { contacts: bumped.contacts, epoch: bumped.epoch, epochChanged: true, persisted: bumped.persisted };
    }
    cleanupLowerCounters(params.storage, params.epoch, written);
    const storedAfter = readContactsForEpoch<T>(params.storage, params.epoch, { includeProvisionalFloors: false });
    const finalMerged = mergeContactChannels(mergeContactChannels(storedAfter, params.memoryContacts), params.updates);
    return { contacts: finalMerged, epoch: params.epoch, epochChanged: false, persisted: written.length === toWrite.length };
  }

  const stored = params.storage ? readContactsForEpoch<T>(params.storage, params.epoch, { includeProvisionalFloors: false }) : [];
  const merged = mergeContactChannels(mergeContactChannels(stored, params.memoryContacts), params.updates);
  let legacyOk = Boolean(params.storage);
  if (params.storage) {
    try {
      params.storage.setItem(contactsKeyForEpoch(params.epoch), JSON.stringify(merged));
    } catch {
      legacyOk = false;
    }
  }
  return { contacts: merged, epoch: params.epoch, epochChanged: false, persisted: legacyOk };
}

/**
 * Replaces the persisted wallet state (pendingOps + receipts + contacts + seed) atomically under ONE brand-new epoch
 * (used by Encrypted Backup Restore and explicit Seed Switch):
 * - Allocates a brand-new disjoint epoch namespace (`ep:<nextEpoch>:*`), writing all per-op, per-receipt,
 *   per-contact, and seed keys BEFORE atomically flipping `PENDING_OP_EPOCH_KEY = nextEpoch`.
 * - Step 3 cleanup strictly deletes ONLY keys belonging to `prevEpoch` and `preFlipEpoch` (strictly `!== nextEpoch`),
 *   so overlapping concurrent restores clean up already-superseded epochs while NEVER deleting an in-progress restore!
 * - On mid-write quota failure, deletes ONLY partial `nextEpoch` keys (ZERO quota needed; previous epoch untouched!).
 */
export function replacePendingOpsJournal<T extends PendingOpLike>(params: {
  storage?: PendingOpsStorageLike | null;
  ops: readonly T[];
  receipts?: readonly ({ sig: string; timestampMs?: number } & Record<string, unknown>)[];
  contacts?: readonly ContactChannelLike[];
  cards?: Record<string, number>;
  seed?: { seedHex: string; backedUp: boolean };
  perms?: unknown | null;
  limit?: number;
  /**
   * When `true` (used by first-load hydration fresh-wallet creation), aborts and yields cleanly without
   * deleting or overwriting any existing real wallet if another tab concurrently publishes a wallet
   * before, during staging, or immediately before our atomic epoch flip!
   */
  onlyIfEmptyWallet?: boolean;
  /** Optional public sample seed hex that is NOT considered a real user wallet when `onlyIfEmptyWallet` is true. */
  sampleSeedHex?: string;
}): {
  persisted: boolean;
  epoch: string;
  ops: T[];
  contacts?: ContactChannelLike[];
  cards?: Record<string, number>;
  perms?: SerializedPermissionStoreLike | null;
  catchUpPersisted?: boolean;
  abortedDueToExistingWallet?: boolean;
} {
  const limit = params.limit ?? MAX_PENDING_OPS;
  const next = foldPendingOps([params.ops], limit);
  const nextEpoch = `e${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
  const normalizedInputContacts =
    params.contacts !== undefined
      ? applyContactFloors(params.storage, mergeContactChannels([], params.contacts), { includeProvisional: false })
      : undefined;
  const normalizedInputCards =
    params.cards !== undefined ? applyCardFloors(params.storage, normalizeCardIndicesMap(params.cards)) : undefined;
  const normalizedInputPerms =
    params.perms !== undefined
      ? params.perms === null
        ? null
        : applyPermissionRevocations(params.storage, params.perms as SerializedPermissionStoreLike)
      : undefined;
  if (!params.storage) {
    return {
      persisted: true,
      epoch: nextEpoch,
      ops: next,
      contacts: normalizedInputContacts,
      cards: normalizedInputCards,
      perms: normalizedInputPerms,
    };
  }
  if (storageSupportsDisjointV2(params.storage)) {
    const storage = params.storage;
    const normSampleSeed = params.sampleSeedHex?.toLowerCase();
    const isRealWalletSeed = (rec: { seedHex: string } | null | undefined): boolean =>
      Boolean(rec && rec.seedHex && (!normSampleSeed || rec.seedHex.toLowerCase() !== normSampleSeed));
    const prevEpoch = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
    if (params.onlyIfEmptyWallet && isRealWalletSeed(readSeedForEpoch(storage, prevEpoch))) {
      const existing = readPendingOpsFromStorage<T>(storage, prevEpoch);
      return {
        persisted: false,
        abortedDueToExistingWallet: true,
        epoch: prevEpoch,
        ops: existing.ops.slice(0, limit),
      };
    }
    const writtenNewKeys: string[] = [];
    let epochFlipped = false;
    let flipPrevEpoch = prevEpoch;

    const deleteEpochs = (
      epochs: readonly string[],
      cleanReceipts: boolean,
      cleanContacts: boolean,
      cleanSeed: boolean,
      cleanCards: boolean,
      cleanPerms: boolean,
      preserveLegacyCardsV1 = false,
      preserveCommittedMarker = false,
    ) => {
      if (typeof storage.removeItem !== "function" || epochs.length === 0) return;
      const prefixes = epochs.map((ep) => {
        const tag = epochNamespaceTag(ep);
        return {
          ep,
          opPrefix: `${PENDING_OP_EP_PREFIX}${tag}:`,
          receiptPrefix: `${RECEIPT_EP_PREFIX}${tag}:`,
          receiptLegacy: receiptsKeyForEpoch(ep),
          contactPrefix: `${CONTACT_EP_PREFIX}${tag}:`,
          contactLegacy: contactsKeyForEpoch(ep),
          seedKey: seedKeyForEpoch(ep),
          cardsKey: cardsKeyForEpoch(ep),
          permsKey: permsKeyForEpoch(ep),
          permGrantPrefix: `${PERM_GRANT_EP_PREFIX}${tag}:`,
          permNoncePrefix: `${PERM_NONCE_EP_PREFIX}${tag}:`,
          committedKey: `${EPOCH_COMMITTED_PREFIX}${ep}`,
        };
      });
      const cleanV1 = epochs.includes("");
      const nowForClaims = Date.now();
      for (const k of listStorageKeysSnapshot(storage)) {
        // Re-read the active live epoch so cleanup can NEVER delete ANY key belonging to the currently active wallet!
        const activeNow = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
        let shouldRemove = false;
        if (
          (cleanContacts && k.startsWith(CONTACT_CLAIM_PREFIX)) ||
          (cleanCards && k.startsWith(CARD_CLAIM_PREFIX))
        ) {
          // Prune ONLY expired claims so active in-flight claims survive same-seed epoch flips!
          try {
            const rawClaim = storage.getItem(k);
            const parsedClaim = rawClaim ? (JSON.parse(rawClaim) as { expiresAtMs?: unknown }) : null;
            if (!parsedClaim || typeof parsedClaim.expiresAtMs !== "number" || parsedClaim.expiresAtMs <= nowForClaims) {
              shouldRemove = true;
            }
          } catch {
            shouldRemove = true;
          }
        }
        if (!shouldRemove) {
          for (const p of prefixes) {
            if (p.ep === activeNow) continue;
            if (
              k.startsWith(p.opPrefix) ||
              (cleanReceipts && (k.startsWith(p.receiptPrefix) || k === p.receiptLegacy)) ||
              (cleanContacts && (k.startsWith(p.contactPrefix) || k === p.contactLegacy)) ||
              (cleanSeed && k === p.seedKey) ||
              (cleanCards && k === p.cardsKey) ||
              (cleanPerms && (k === p.permsKey || k.startsWith(p.permGrantPrefix) || k.startsWith(p.permNoncePrefix))) ||
              (!preserveCommittedMarker && p.ep !== "" && k === p.committedKey)
            ) {
              shouldRemove = true;
              break;
            }
          }
        }
        if (
          !shouldRemove &&
          cleanV1 &&
          activeNow !== "" &&
          (k === PENDING_OPS_STORAGE_KEY ||
            (cleanReceipts && k === RECEIPTS_V1_KEY) ||
            (cleanContacts && k === CONTACTS_V1_KEY) ||
            (cleanSeed && (k === SEED_V1_KEY || k === SEED_BACKED_UP_V1_KEY)) ||
            (cleanCards && !preserveLegacyCardsV1 && k === CARDS_V1_KEY) ||
            (cleanPerms && k === PERMS_V1_KEY) ||
            (k.startsWith(PENDING_OP_V2_PREFIX) && !k.startsWith(PENDING_OP_EP_PREFIX)))
        ) {
          shouldRemove = true;
        }
        if (shouldRemove) {
          try {
            storage.removeItem(k);
          } catch {
            // ignore cleanup errors
          }
        }
      }
    };

    const removeLowerCounterKeysInEpoch = (targetEpoch: string, b: ContactChannelLike, keepKey: string) => {
      if (typeof storage.removeItem !== "function") return;
      const pkPrefix = `${CONTACT_EP_PREFIX}${epochNamespaceTag(targetEpoch)}:${b.spendPkHex.toLowerCase()}:`;
      for (const k of listStorageKeysSnapshot(storage)) {
        if (!k.startsWith(pkPrefix) || k === keepKey) continue;
        const lastColon = k.lastIndexOf(":");
        if (lastColon <= pkPrefix.length - 1) continue;
        const prevCtr = Number(k.slice(lastColon + 1));
        if (!Number.isInteger(prevCtr) || prevCtr >= b.nextCounter) continue;
        const rawOld = storage.getItem(k);
        if (!rawOld) continue;
        try {
          const parsedOld = JSON.parse(rawOld) as ContactChannelLike;
          if (parsedOld.channelSsHex?.toLowerCase() === b.channelSsHex.toLowerCase()) {
            storage.removeItem(k);
          }
        } catch {
          // ignore
        }
      }
    };

    const committedMarkerKey = `${EPOCH_COMMITTED_PREFIX}${nextEpoch}`;
    try {
      // Step 1: Write all replacement keys under the brand-new disjoint `nextEpoch` namespace (zero collisions!)
      // Pre-allocate the 1-byte commit marker as `"0"` (explicit staging) or `"t"` (tentative `onlyIfEmptyWallet`
      // fresh-hydration staging) BEFORE flipping so marking `"1"` post-flip overwrites in-place with ZERO extra
      // bytes AND explicit publications can distinguish tentative hydration from another explicit wallet switch!
      storage.setItem(committedMarkerKey, params.onlyIfEmptyWallet ? "t" : "0");
      writtenNewKeys.push(committedMarkerKey);
      for (const op of next) {
        const key = laneKeyForOp(op, nextEpoch);
        storage.setItem(key, JSON.stringify(op));
        writtenNewKeys.push(key);
      }
      if (params.receipts !== undefined) {
        for (const r of params.receipts.slice(0, 25)) {
          if (!r || typeof r.sig !== "string" || !r.sig) continue;
          const rKey = receiptItemKey(nextEpoch, r.sig);
          storage.setItem(rKey, JSON.stringify(r));
          writtenNewKeys.push(rKey);
        }
      }
      if (normalizedInputContacts !== undefined) {
        for (const c of normalizedInputContacts) {
          const cKey = contactItemKey(nextEpoch, c.spendPkHex, c.nextCounter, c.channelSsHex);
          storage.setItem(cKey, JSON.stringify(c));
          writtenNewKeys.push(cKey);
        }
      }
      if (params.seed !== undefined) {
        const sKey = seedKeyForEpoch(nextEpoch);
        storage.setItem(
          sKey,
          JSON.stringify({ seedHex: params.seed.seedHex.toLowerCase(), backedUp: params.seed.backedUp }),
        );
        writtenNewKeys.push(sKey);
      }
      if (normalizedInputCards !== undefined) {
        const cardKey = cardsKeyForEpoch(nextEpoch);
        storage.setItem(cardKey, JSON.stringify(normalizedInputCards));
        writtenNewKeys.push(cardKey);
      }
      if (params.perms !== undefined && params.perms !== null) {
        const permObj = applyPermissionRevocations(storage, params.perms as SerializedPermissionStoreLike);
        if (permObj) {
          const { perGrant, revocations, nonces } = splitPermissionStoreToPerGrant(permObj);
          for (const [id, revTs] of revocations.entries()) {
            if (!writePermissionRevocation(storage, id, revTs)) {
              throw new Error("QuotaExceededError");
            }
          }
          for (const [id, gStore] of perGrant.entries()) {
            const gKey = permGrantKey(nextEpoch, id);
            storage.setItem(gKey, JSON.stringify(gStore));
            writtenNewKeys.push(gKey);
          }
          for (const n of nonces) {
            const nKey = permNonceKey(nextEpoch, n);
            storage.setItem(nKey, "1");
            writtenNewKeys.push(nKey);
          }
        }
      }
      // Step 2: Capture immediately superseded epoch right before the atomic commit flip!
      flipPrevEpoch = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
      if (params.onlyIfEmptyWallet) {
        const preFlipSeed = readSeedForEpoch(storage, flipPrevEpoch);
        const recheckPreFlipEpoch = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
        if (isRealWalletSeed(preFlipSeed) || recheckPreFlipEpoch !== flipPrevEpoch) {
          if (typeof storage.removeItem === "function") {
            for (const k of writtenNewKeys) {
              try {
                storage.removeItem(k);
              } catch {
                // ignore rollback error
              }
            }
          }
          const latestEp = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
          const restoredActual = readPendingOpsFromStorage<T>(storage, latestEp);
          return {
            persisted: false,
            abortedDueToExistingWallet: true,
            epoch: latestEp,
            ops: restoredActual.ops.slice(0, limit),
          };
        }
      } else {
        // ALL staged records (ops, receipts, contacts, seed, cards, perms) are now 100% written on disk:
        // advance pre-allocated `"0"` (incomplete staging) -> `"r"` (ready-to-flip, 0 extra bytes!) so
        // `onlyIfEmptyWallet` ONLY yields to fully staged (`"r"`) or committed (`"1"`) explicit publications
        // and NEVER promotes an interrupted or quota-failing `"0"` staging epoch!
        storage.setItem(committedMarkerKey, "r");
      }
      storage.setItem(PENDING_OP_EPOCH_KEY, nextEpoch);
      epochFlipped = true;
    } catch {
      // Roll back with ZERO extra quota: delete ONLY partial `nextEpoch` keys; previous epoch was NEVER touched!
      try {
        if (epochFlipped || (storage.getItem(PENDING_OP_EPOCH_KEY) ?? "") === nextEpoch) {
          if (flipPrevEpoch) storage.setItem(PENDING_OP_EPOCH_KEY, flipPrevEpoch);
          else storage.removeItem?.(PENDING_OP_EPOCH_KEY);
        }
        if (typeof storage.removeItem === "function") {
          for (const k of writtenNewKeys) storage.removeItem(k);
        }
      } catch {
        // ignore secondary rollback failure
      }
      const restoredActual = readPendingOpsFromStorage<T>(storage);
      return { persisted: false, epoch: restoredActual.epoch, ops: restoredActual.ops.slice(0, limit) };
    }

    // Post-flip safety net for `onlyIfEmptyWallet` (e.g. if another tab committed a real wallet in the
    // micro-window after our final pre-commit epoch read when `navigator.locks` is unavailable):
    // BEFORE marking our own commit marker `"1"` or deleting ANY epoch, yield to any committed (`"1"`)
    // or 100%-staged ready-to-flip (`"r"`) explicit real wallet (NEVER incomplete `"0"` or tentative `"t"`).
    if (params.onlyIfEmptyWallet) {
      const winningExistingEpoch = findCommittedExplicitRealWalletEpoch(storage, nextEpoch, params.sampleSeedHex);
      if (winningExistingEpoch !== null) {
        try {
          if ((storage.getItem(PENDING_OP_EPOCH_KEY) ?? "") === nextEpoch) {
            if (winningExistingEpoch) storage.setItem(PENDING_OP_EPOCH_KEY, winningExistingEpoch);
            else storage.removeItem?.(PENDING_OP_EPOCH_KEY);
          }
          if (typeof storage.removeItem === "function") {
            for (const k of writtenNewKeys) {
              try {
                storage.removeItem(k);
              } catch {
                // ignore
              }
            }
          }
        } catch {
          // ignore
        }
        const liveYieldEpoch = storage.getItem(PENDING_OP_EPOCH_KEY) ?? winningExistingEpoch;
        return {
          persisted: false,
          abortedDueToExistingWallet: true,
          epoch: liveYieldEpoch,
          ops: readPendingOpsFromStorage<T>(storage, liveYieldEpoch).ops.slice(0, limit),
        };
      }
    }

    // Post-commit phase (epochFlipped === true): flip pre-allocated `"0"` marker to `"1"` ONLY if it still exists
    // (0 extra bytes! Skipping if another restore already superseded & removed our marker avoids recreating keys).
    try {
      if (storage.getItem(committedMarkerKey) !== null) {
        storage.setItem(committedMarkerKey, "1");
      }
    } catch {
      // ignore
    }

    let finalOps = next;
    let finalContacts = normalizedInputContacts;
    let finalCards = normalizedInputCards ? { ...normalizedInputCards } : undefined;
    let finalPerms = normalizedInputPerms;
    const cleanPermsFlag = params.perms !== undefined || params.seed !== undefined;

    // CRITICAL ORDERING: Enumerate committed (`=== "1"`) markers FIRST, THEN read `liveEpochAfterFlip`
    // right before removing it from `supersededSet` so a concurrent restore D that committed between
    // reading `liveEpochAfterFlip` and listing markers can NEVER be misclassified as superseded!
    const supersededSet = new Set<string>([prevEpoch, flipPrevEpoch]);
    for (const k of listStorageKeysSnapshot(storage)) {
      if (k.startsWith(EPOCH_COMMITTED_PREFIX) && storage.getItem(k) === "1") {
        supersededSet.add(k.slice(EPOCH_COMMITTED_PREFIX.length));
      } else if (
        k === SEED_V1_KEY ||
        k === SEED_BACKED_UP_V1_KEY ||
        k === PERMS_V1_KEY ||
        k === CARDS_V1_KEY ||
        k === CONTACTS_V1_KEY ||
        k === RECEIPTS_V1_KEY ||
        k === PENDING_OPS_STORAGE_KEY ||
        (k.startsWith(PENDING_OP_V2_PREFIX) && !k.startsWith(PENDING_OP_EP_PREFIX)) ||
        k.startsWith(`${PENDING_OP_EP_PREFIX}0:`) ||
        k.startsWith(`${RECEIPT_EP_PREFIX}0:`) ||
        k.startsWith(`${CONTACT_EP_PREFIX}0:`) ||
        k.startsWith(`${PERM_GRANT_EP_PREFIX}0:`) ||
        k.startsWith(`${PERM_NONCE_EP_PREFIX}0:`) ||
        k === seedKeyForEpoch("") ||
        k === permsKeyForEpoch("") ||
        k === cardsKeyForEpoch("") ||
        k === contactsKeyForEpoch("") ||
        k === receiptsKeyForEpoch("")
      ) {
        // Legacy epoch `""` has no `committedMarker` key; include it whenever any legacy v1/epoch-0
        // key remains on disk so preserved legacy epochs are folded and cleaned up once space recovers!
        supersededSet.add("");
      }
    }
    let liveEpochAfterFlip = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
    if (
      !params.onlyIfEmptyWallet &&
      liveEpochAfterFlip !== nextEpoch &&
      storage.getItem(`${EPOCH_COMMITTED_PREFIX}${liveEpochAfterFlip}`) === "t"
    ) {
      // A tentative `onlyIfEmptyWallet` hydration flipped right after our explicit publication:
      // re-assert our explicit `nextEpoch` so we NEVER self-delete during cleanup and hydration cleanly yields!
      try {
        storage.setItem(PENDING_OP_EPOCH_KEY, nextEpoch);
        liveEpochAfterFlip = nextEpoch;
      } catch {
        // ignore
      }
    }
    supersededSet.delete(liveEpochAfterFlip);
    const supersededEpochs = Array.from(supersededSet);

    // Step 2b (Reverse-direction op, counter & card safety): BEFORE deleting superseded epochs, fold any
    // terminal op transitions (`cancelled_local`/`confirmed`), contact counter advances, AND same-seed card
    // index advances that landed in `supersededEpochs` between Step 1 staging and our atomic epoch flip, AND
    // preserve every superseded epoch's card indices (including legacy `CARDS_V1_KEY`!) into permanent floors!
    const deferredBumps: Array<{ targetEpoch: string; entry: ContactChannelLike }> = [];
    const deferredOps: Array<{ targetEpoch: string; op: T }> = [];
    let deferredCardCatchUp: { targetEpoch: string; cards: Record<string, number> } | null = null;
    let deferredPermsCatchUp: { targetEpoch: string; perms: SerializedPermissionStoreLike } | null = null;
    const deferredCardFloors = new Map<string, number>();
    const deferredLegacyV1Floors = new Map<string, number>();
    const deferredPermRevocations = new Map<string, number>();
    if (supersededEpochs.length > 0) {
      for (const ep of supersededEpochs) {
        const epCards = readCardsForEpoch(storage, ep);
        for (const [pda, idx] of Object.entries(epCards)) {
          if (!advanceCardFloor(storage, pda, idx)) {
            deferredCardFloors.set(pda, Math.max(deferredCardFloors.get(pda) ?? 0, idx));
          }
        }
        // Preserve every superseded revocation into permanent `audren_demo_perm_rev_v1:<grantId>` tombstones
        // BEFORE `deleteEpochs` so persistent quota failure on epoch catch-up can NEVER un-revoke a grant!
        const epPerms = readPermsForEpoch<SerializedPermissionStoreLike>(storage, ep, {
          includeDeferredSameSeedEpochs: false,
        });
        if (epPerms) {
          const { revocations } = splitPermissionStoreToPerGrant(epPerms);
          for (const [id, revTs] of revocations.entries()) {
            if (!writePermissionRevocation(storage, id, revTs)) {
              const prev = deferredPermRevocations.get(id);
              deferredPermRevocations.set(id, prev === undefined ? revTs : Math.min(prev, revTs));
            }
          }
        }
      }
    }
    // Unconditionally preserve any leftover legacy v1 card indices into permanent floors BEFORE `deleteEpochs`!
    // If quota rejects any legacy floor BEFORE cleanup, defer `CARDS_V1_KEY` deletion until AFTER cleanup frees space!
    try {
      const rawLegacyV1 = storage.getItem(CARDS_V1_KEY);
      if (rawLegacyV1 !== null) {
        for (const [pda, idx] of Object.entries(normalizeCardIndicesMap(JSON.parse(rawLegacyV1)))) {
          if (!advanceCardFloor(storage, pda, idx)) {
            deferredCardFloors.set(pda, Math.max(deferredCardFloors.get(pda) ?? 0, idx));
            deferredLegacyV1Floors.set(pda, Math.max(deferredLegacyV1Floors.get(pda) ?? 0, idx));
          }
        }
      }
    } catch {
      // ignore malformed legacy card entry
    }
    if (supersededEpochs.length > 0) {
      const targetEpochForBump = liveEpochAfterFlip;
      const targetIsSelf = targetEpochForBump === nextEpoch;
      const targetSeedHex =
        targetIsSelf && params.seed
          ? params.seed.seedHex.toLowerCase()
          : readSeedForEpoch(storage, targetEpochForBump)?.seedHex?.toLowerCase();
      const targetOpsList = readPendingOpsFromStorage<T>(storage, targetEpochForBump).ops;
      const targetOpsById = new Map(targetOpsList.map((o) => [o.operationId, o]));
      const catchUpOpsById = new Map<string, T>();
      const targetContacts =
        finalContacts !== undefined
          ? readContactsForEpoch<ContactChannelLike>(storage, targetEpochForBump, { includeProvisionalFloors: false })
          : [];
      const targetByPk = new Map(targetContacts.map((c) => [c.spendPkHex.toLowerCase(), c]));
      const catchUpBumps: ContactChannelLike[] = [];
      // CRITICAL: When `targetIsSelf === false` (another restore won the epoch flip!), start STRICTLY
      // from the winner's `readCardsForEpoch(storage, targetEpochForBump)` — NEVER spread our losing
      // wallet's `finalCards` into the winner's epoch!
      const targetCardsMerged: Record<string, number> =
        finalCards !== undefined
          ? targetIsSelf
            ? { ...readCardsForEpoch(storage, targetEpochForBump), ...finalCards }
            : { ...readCardsForEpoch(storage, targetEpochForBump) }
          : {};
      let cardsAdvanced = false;
      let mergedTargetPerms = readPermsForEpoch<SerializedPermissionStoreLike>(storage, targetEpochForBump, {
        includeDeferredSameSeedEpochs: false,
      });
      let permsAdvanced = false;

      for (const ep of supersededEpochs) {
        const oldSeedHex = readSeedForEpoch(storage, ep)?.seedHex?.toLowerCase();
        const sameSeedAsTarget = Boolean(targetSeedHex && oldSeedHex && targetSeedHex === oldSeedHex);
        if (sameSeedAsTarget) {
          const oldPerms = readPermsForEpoch<SerializedPermissionStoreLike>(storage, ep, {
            includeDeferredSameSeedEpochs: false,
          });
          if (oldPerms) {
            const nextPerms = mergePermissionStates(mergedTargetPerms, oldPerms);
            if (JSON.stringify(nextPerms) !== JSON.stringify(mergedTargetPerms)) {
              mergedTargetPerms = nextPerms;
              permsAdvanced = true;
            }
          }
        }
        const sameWalletForOps = sameSeedAsTarget || (!targetSeedHex && !oldSeedHex);
        if (sameWalletForOps && targetOpsById.size > 0) {
          const oldOps = readPendingOpsFromStorage<T>(storage, ep).ops;
          for (const oldOp of oldOps) {
            const curOp = targetOpsById.get(oldOp.operationId);
            if (!curOp) continue;
            const merged = mergePendingOpRecords(curOp, oldOp);
            if (
              merged.status !== curOp.status ||
              merged.finalSignature !== curOp.finalSignature ||
              merged.slot !== curOp.slot ||
              (merged.signatures?.length ?? 0) !== (curOp.signatures?.length ?? 0)
            ) {
              targetOpsById.set(oldOp.operationId, merged);
              catchUpOpsById.set(oldOp.operationId, merged);
            }
          }
        }
        if (finalContacts !== undefined) {
          const oldContacts = readContactsForEpoch<ContactChannelLike>(storage, ep, { includeProvisionalFloors: false });
          for (const oldC of oldContacts) {
            const pk = oldC.spendPkHex.toLowerCase();
            const ss = oldC.channelSsHex.toLowerCase();
            const cur = targetByPk.get(pk);
            if (cur && cur.channelSsHex.toLowerCase() === ss) {
              const oldGap =
                typeof oldC.unconfirmedGap === "number" && Number.isFinite(oldC.unconfirmedGap)
                  ? Math.max(0, Math.trunc(oldC.unconfirmedGap))
                  : 0;
              const curGap =
                typeof cur.unconfirmedGap === "number" && Number.isFinite(cur.unconfirmedGap)
                  ? Math.max(0, Math.trunc(cur.unconfirmedGap))
                  : 0;
              if (oldC.nextCounter > cur.nextCounter || (oldC.nextCounter === cur.nextCounter && oldGap < curGap)) {
                const bumped: ContactChannelLike = {
                  ...cur,
                  nextCounter: Math.max(cur.nextCounter, Math.trunc(oldC.nextCounter)),
                  ...(oldGap > 0 ? { unconfirmedGap: oldGap } : { unconfirmedGap: undefined }),
                  updatedAtMs: Math.max(cur.updatedAtMs ?? 0, oldC.updatedAtMs ?? 0),
                };
                targetByPk.set(pk, bumped);
                catchUpBumps.push(bumped);
              }
            } else if (!cur && sameSeedAsTarget) {
              targetByPk.set(pk, oldC);
              catchUpBumps.push(oldC);
            }
          }
        }
        if (finalCards !== undefined && sameSeedAsTarget) {
          const oldCards = readCardsForEpoch(storage, ep);
          for (const [pda, idx] of Object.entries(oldCards)) {
            if (idx > (targetCardsMerged[pda] ?? 0)) {
              targetCardsMerged[pda] = idx;
              cardsAdvanced = true;
            }
          }
        }
      }

      if (catchUpOpsById.size > 0) {
        for (const op of catchUpOpsById.values()) {
          if (!writeOpInEpochWithFallback(storage, targetEpochForBump, op)) {
            deferredOps.push({ targetEpoch: targetEpochForBump, op });
          }
        }
        if (targetIsSelf) {
          finalOps = foldPendingOps([finalOps, Array.from(catchUpOpsById.values())], limit);
        }
      }

      if (catchUpBumps.length > 0 && finalContacts !== undefined) {
        const mergedBumps = mergeContactChannels([], catchUpBumps);
        for (const b of mergedBumps) {
          const bKey = contactItemKey(targetEpochForBump, b.spendPkHex, b.nextCounter, b.channelSsHex);
          let wroteBump = false;
          try {
            storage.setItem(bKey, JSON.stringify(b));
            wroteBump = true;
          } catch {
            deferredBumps.push({ targetEpoch: targetEpochForBump, entry: b });
          }
          if (wroteBump) {
            removeLowerCounterKeysInEpoch(targetEpochForBump, b, bKey);
          }
        }
        // Only merge target bumps into our own return value when WE are the active epoch (`targetIsSelf`),
        // so a losing restore B never gets winner A's contacts mixed into B's in-memory state!
        if (targetIsSelf) {
          finalContacts = mergeContactChannels(finalContacts, mergedBumps);
        }
      }

      if (cardsAdvanced && finalCards !== undefined) {
        if (targetIsSelf) {
          finalCards = targetCardsMerged;
        }
        try {
          storage.setItem(cardsKeyForEpoch(targetEpochForBump), JSON.stringify(targetCardsMerged));
        } catch {
          deferredCardCatchUp = { targetEpoch: targetEpochForBump, cards: targetCardsMerged };
        }
      }

      if (permsAdvanced && mergedTargetPerms) {
        if (targetIsSelf) {
          finalPerms = mergedTargetPerms;
        }
        if (
          !writePermsForEpoch({
            storage,
            epoch: targetEpochForBump,
            perms: mergedTargetPerms,
            expectedSeedHex: targetSeedHex,
          })
        ) {
          deferredPermsCatchUp = { targetEpoch: targetEpochForBump, perms: mergedTargetPerms };
        }
      }
    }

    // Step 3: Clean up ALL superseded epochs (strictly skipping whichever epoch is active right now,
    // and preserving `CARDS_V1_KEY` / superseded perms + seed + committedMarker until deferred
    // revocations & sibling grants/nonces persist after cleanup!).
    const hadDeferredPermCatchUp = deferredPermsCatchUp !== null;
    if (hadDeferredPermCatchUp) {
      // Ensure any superseded epoch we are deliberately preserving has its 1-byte commit marker set to `"1"`
      // (in-place 0-extra-byte overwrite if an overlapping restore hadn't flipped `"0"` -> `"1"` yet).
      for (const ep of supersededEpochs) {
        if (!ep) continue;
        const mKey = `${EPOCH_COMMITTED_PREFIX}${ep}`;
        const curM = storage.getItem(mKey);
        if (curM === "0" || curM === "r") {
          try {
            storage.setItem(mKey, "1");
          } catch {
            // ignore
          }
        }
      }
    }
    const hadDeferredPermWork = deferredPermRevocations.size > 0 || hadDeferredPermCatchUp;
    deleteEpochs(
      supersededEpochs,
      params.receipts !== undefined,
      params.contacts !== undefined,
      params.seed !== undefined && !hadDeferredPermCatchUp,
      params.cards !== undefined,
      cleanPermsFlag && !hadDeferredPermWork,
      deferredLegacyV1Floors.size > 0,
      hadDeferredPermCatchUp,
    );

    // Retry any quota-deferred catch-up writes now that `deleteEpochs` freed the superseded epoch's storage!
    let catchUpPersisted = true;
    for (const [id, revTs] of deferredPermRevocations.entries()) {
      if (!writePermissionRevocation(storage, id, revTs)) {
        catchUpPersisted = false;
      } else {
        deferredPermRevocations.delete(id);
      }
    }
    for (const [pda, idx] of deferredCardFloors.entries()) {
      if (!advanceCardFloor(storage, pda, idx)) {
        catchUpPersisted = false;
      } else {
        deferredLegacyV1Floors.delete(pda);
      }
    }
    if (params.cards !== undefined && supersededEpochs.includes("") && deferredLegacyV1Floors.size === 0) {
      const liveForLegacy = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
      if (liveForLegacy !== "" && storage.getItem(CARDS_V1_KEY) !== null) {
        try {
          storage.removeItem?.(CARDS_V1_KEY);
        } catch {
          // ignore
        }
      }
    }
    for (const item of deferredOps) {
      const liveForOp = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
      if (liveForOp === item.targetEpoch) {
        if (!writeOpInEpochWithFallback(storage, liveForOp, item.op)) {
          catchUpPersisted = false;
        }
      } else {
        const liveOpsNow = readPendingOpsFromStorage<T>(storage, liveForOp).ops;
        if (liveOpsNow.some((x) => x.operationId === item.op.operationId)) {
          if (!writeOpInEpochWithFallback(storage, liveForOp, item.op)) {
            catchUpPersisted = false;
          }
        }
      }
    }
    for (const item of deferredBumps) {
      const liveForRetry = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
      const retryEpoch = liveForRetry === item.targetEpoch ? item.targetEpoch : liveForRetry;
      if (retryEpoch !== item.targetEpoch) {
        const moved = saveContactsForEpoch({
          storage,
          epoch: item.targetEpoch,
          memoryContacts: [],
          updates: [item.entry],
        });
        if (!moved.persisted) catchUpPersisted = false;
        continue;
      }
      const bKey = contactItemKey(retryEpoch, item.entry.spendPkHex, item.entry.nextCounter, item.entry.channelSsHex);
      let wroteRetry = false;
      try {
        storage.setItem(bKey, JSON.stringify(item.entry));
        wroteRetry = true;
      } catch {
        // Leave existing lower counter key intact rather than erasing the contact!
        catchUpPersisted = false;
      }
      if (wroteRetry) {
        removeLowerCounterKeysInEpoch(retryEpoch, item.entry, bKey);
      }
    }
    if (deferredCardCatchUp) {
      const savedCardRetry = saveCardsForEpoch({
        storage,
        epoch: deferredCardCatchUp.targetEpoch,
        cards: deferredCardCatchUp.cards,
      });
      if (!savedCardRetry.persisted) catchUpPersisted = false;
    }
    let deferredPermsRetryOk = true;
    if (deferredPermsCatchUp) {
      const targetSeedRetry = readSeedForEpoch(storage, deferredPermsCatchUp.targetEpoch)?.seedHex;
      if (
        !writePermsForEpoch({
          storage,
          epoch: deferredPermsCatchUp.targetEpoch,
          perms: deferredPermsCatchUp.perms,
          expectedSeedHex: targetSeedRetry,
        })
      ) {
        deferredPermsRetryOk = false;
        catchUpPersisted = false;
      }
    }
    // ONLY clean up superseded perm/seed/committed keys AFTER BOTH `deferredPermRevocations`
    // AND `deferredPermsCatchUp` have been retried (keeping superseded epoch seed + committed marker + perms
    // intact if catch-up still hit persistent quota so reload & subsequent restore recover 100% of grants & nonces!).
    if (hadDeferredPermWork && deferredPermRevocations.size === 0 && deferredPermsRetryOk) {
      deleteEpochs(
        supersededEpochs,
        false,
        false,
        params.seed !== undefined && hadDeferredPermCatchUp,
        false,
        cleanPermsFlag,
        false,
        false,
      );
    }
    const liveForOrphanPerms = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
    const keepForOrphanPerms = new Set<string>([
      liveForOrphanPerms,
      nextEpoch,
      ...(!deferredPermsRetryOk ? supersededEpochs : []),
    ]);
    const orphanMig = migrateOrphanedPermissionRevocations(storage, keepForOrphanPerms);
    if (!orphanMig.allPersisted) {
      catchUpPersisted = false;
    }
    if (finalCards !== undefined) {
      for (const [pda, idx] of Object.entries(finalCards)) {
        advanceCardFloor(storage, pda, idx);
      }
    }

    // Final self-clean check: if a concurrent restore flipped EPOCH while we were running Step 3, clean up our own superseded `nextEpoch`!
    // CRITICAL: If the winning restore deliberately preserved `nextEpoch` because persistent quota blocked
    // permission catch-up, try copying `nextEpoch`'s permissions into `endLiveEpoch` FIRST; if quota still
    // rejects it (or any revocation tombstone fails), preserve `nextEpoch`'s seed, commit marker, and perm keys!
    let endLiveEpoch = storage.getItem(PENDING_OP_EPOCH_KEY) ?? "";
    if (
      !params.onlyIfEmptyWallet &&
      endLiveEpoch !== nextEpoch &&
      storage.getItem(`${EPOCH_COMMITTED_PREFIX}${endLiveEpoch}`) === "t"
    ) {
      // Do NOT let a tentative `onlyIfEmptyWallet` hydration cause an explicit publication to self-delete!
      try {
        storage.setItem(PENDING_OP_EPOCH_KEY, nextEpoch);
        endLiveEpoch = nextEpoch;
      } catch {
        // ignore
      }
    }
    if (endLiveEpoch !== nextEpoch && endLiveEpoch !== liveEpochAfterFlip) {
      const endLiveOps = readPendingOpsFromStorage<T>(storage, endLiveEpoch).ops;
      const endLiveOpIds = new Set(endLiveOps.map((x) => x.operationId));
      for (const op of readPendingOpsFromStorage<T>(storage, nextEpoch).ops) {
        if (endLiveOpIds.has(op.operationId) && (op.status === "cancelled_local" || op.status === "confirmed")) {
          writeOpInEpochWithFallback(storage, endLiveEpoch, op);
        }
      }
      if (finalContacts !== undefined && finalContacts.length > 0) {
        const finalMoved = saveContactsForEpoch({
          storage,
          epoch: nextEpoch,
          memoryContacts: [],
          updates: finalContacts,
        });
        if (!finalMoved.persisted) catchUpPersisted = false;
      }
      let preserveSelfPerms = false;
      const selfPerms = readPermsForEpoch<SerializedPermissionStoreLike>(storage, nextEpoch, {
        includeDeferredSameSeedEpochs: false,
      });
      if (selfPerms) {
        const { revocations: selfRevocations } = splitPermissionStoreToPerGrant(selfPerms);
        for (const [id, revTs] of selfRevocations.entries()) {
          if (!writePermissionRevocation(storage, id, revTs)) {
            preserveSelfPerms = true;
            catchUpPersisted = false;
          }
        }
        const selfSeedHex =
          params.seed?.seedHex.toLowerCase() ?? readSeedForEpoch(storage, nextEpoch)?.seedHex?.toLowerCase();
        const endLiveSeedHex = readSeedForEpoch(storage, endLiveEpoch)?.seedHex?.toLowerCase();
        if (selfSeedHex && endLiveSeedHex && selfSeedHex === endLiveSeedHex) {
          const endLivePerms = readPermsForEpoch<SerializedPermissionStoreLike>(storage, endLiveEpoch, {
            includeDeferredSameSeedEpochs: false,
          });
          const mergedEndPerms = mergePermissionStates(endLivePerms, selfPerms);
          if (mergedEndPerms && JSON.stringify(mergedEndPerms) !== JSON.stringify(endLivePerms)) {
            if (
              !writePermsForEpoch({
                storage,
                epoch: endLiveEpoch,
                perms: mergedEndPerms,
                expectedSeedHex: endLiveSeedHex,
              })
            ) {
              preserveSelfPerms = true;
              catchUpPersisted = false;
            }
          }
        }
      }
      const selfMarker = storage.getItem(committedMarkerKey);
      if (preserveSelfPerms && (selfMarker === "0" || selfMarker === "r")) {
        try {
          storage.setItem(committedMarkerKey, "1");
        } catch {
          // ignore
        }
      }
      deleteEpochs(
        [nextEpoch],
        params.receipts !== undefined,
        params.contacts !== undefined,
        params.seed !== undefined && !preserveSelfPerms,
        params.cards !== undefined,
        cleanPermsFlag && !preserveSelfPerms,
        false,
        preserveSelfPerms,
      );
    }

    if (endLiveEpoch === nextEpoch) {
      // Fold any concurrent post-flip terminal op updates (`cancelled_local`/`confirmed`), counter advances,
      // or card advances that landed directly in `nextEpoch` while Step 2b / Step 3 ran!
      const liveNextOps = readPendingOpsFromStorage<T>(storage, nextEpoch).ops;
      if (liveNextOps.length > 0) {
        finalOps = foldPendingOps([finalOps, liveNextOps], limit);
      }
      if (finalContacts !== undefined) {
        const liveNextContacts = readContactsForEpoch<ContactChannelLike>(storage, nextEpoch, {
          includeProvisionalFloors: false,
        });
        if (liveNextContacts.length > 0) {
          finalContacts = mergeContactChannels(finalContacts, liveNextContacts);
        }
      }
      if (finalCards !== undefined) {
        const liveNextCards = readCardsForEpoch(storage, nextEpoch);
        for (const [pda, idx] of Object.entries(liveNextCards)) {
          finalCards[pda] = Math.max(finalCards[pda] ?? 0, idx);
        }
      }
      const liveNextPerms = readPermsForEpoch<SerializedPermissionStoreLike>(storage, nextEpoch);
      if (liveNextPerms) {
        finalPerms = mergePermissionStates(finalPerms, liveNextPerms);
      }
    }

    return {
      persisted: true,
      epoch: nextEpoch,
      ops: finalOps,
      contacts: finalContacts,
      cards: finalCards,
      perms: finalPerms,
      catchUpPersisted,
    };
  }
  try {
    params.storage.setItem(PENDING_OPS_STORAGE_KEY, JSON.stringify(next));
    if (params.receipts !== undefined) {
      params.storage.setItem(RECEIPTS_V1_KEY, JSON.stringify(params.receipts.slice(0, 25)));
    }
    if (normalizedInputContacts !== undefined) {
      params.storage.setItem(CONTACTS_V1_KEY, JSON.stringify(normalizedInputContacts));
    }
    if (params.seed !== undefined) {
      params.storage.setItem(SEED_V1_KEY, params.seed.seedHex.toLowerCase());
      if (params.seed.backedUp) params.storage.setItem(SEED_BACKED_UP_V1_KEY, params.seed.seedHex.toLowerCase());
      else params.storage.removeItem?.(SEED_BACKED_UP_V1_KEY);
    }
    if (normalizedInputCards !== undefined) {
      params.storage.setItem(CARDS_V1_KEY, JSON.stringify(normalizedInputCards));
    }
    if (params.perms !== undefined) {
      if (params.perms === null) params.storage.removeItem?.(PERMS_V1_KEY);
      else params.storage.setItem(PERMS_V1_KEY, JSON.stringify(params.perms));
    } else if (params.seed !== undefined) {
      params.storage.removeItem?.(PERMS_V1_KEY);
    }
    return {
      persisted: true,
      epoch: nextEpoch,
      ops: next,
      contacts: normalizedInputContacts,
      cards: normalizedInputCards,
    };
  } catch {
    const restoredActual = readPendingOpsFromStorage<T>(params.storage);
    return { persisted: false, epoch: restoredActual.epoch, ops: restoredActual.ops.slice(0, limit) };
  }
}
