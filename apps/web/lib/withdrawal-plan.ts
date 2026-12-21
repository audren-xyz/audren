import {
  PAUSE_STATE,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  WSOL_MINT,
  computeToken2022TransferFee,
  deriveAssetId,
  formatTokenAmount,
  parseTokenAmount,
  parseU64Decimal,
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
  /** Token the gateway said the fee is quoted in (the System Program address for native SOL). */
  feeMint?: string;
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
 * Requires fresh on-chain `notesKey`, `poolPauseState`, `transferFeeKey`, and `dstAtaMissing`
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
 * 1. Preview and click execution ALWAYS agree 100% on route (`0x04 SpendMasp` full exit vs partial payout),
 *    relay fee, private change, Token-2022 hop count, and exact net recipient proceeds.
 * 2. When `route === "full_exit"`, `quote.operation` is ALWAYS `"exit"` (or `null` in Direct Self-Pay).
 * 3. When `route === "partial_spend_payout"`, `quote.operation` is ALWAYS `"spend"` (or `null` in Direct Self-Pay).
 * 4. Multi-note exact exits (`[100, 20]` or `[60, 40, 20]` requesting `100 - exitFee`) ALWAYS discover the
 *    cheaper exact `0x04 SpendMasp` full exit without demanding unnecessary consolidation.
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
  /** Token the gateway said the fee is quoted in (the System Program address for native SOL). */
  feeMint?: string;
  /** Notes the quoted spend would consume (1 or 2), or `null` when the balance cannot cover amount plus fee. */
  selectedNotes?: number | null;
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
export async function resolveSpendFeeQuote<TQuote extends { totalFeeAtomic: string }>(params: {
  notes: readonly RecoveredNote[];
  assetId: AssetIdKb;
  targetAmount: bigint;
  fetchQuote: (suiteId: ProofSuiteId) => Promise<TQuote>;
}): Promise<{ suiteId: ProofSuiteId; quote: TQuote; selection: ReturnType<typeof selectSpendableNotes> }> {
  const { notes, assetId, targetAmount, fetchQuote } = params;
  const probeTarget = targetAmount > 0n ? targetAmount : 1n;
  const preSel = targetAmount > 0n ? selectSpendableNotes(notes, assetId, targetAmount) : null;
  const firstSuite: ProofSuiteId = preSel?.ok && preSel.selected.length === 2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;
  const qFirst = await fetchQuote(firstSuite);
  const fee1 = gatewayAmount(qFirst.totalFeeAtomic);

  if (firstSuite === SUITE_1IN_UNION) {
    const selSingle = selectSpendableNotes(notes, assetId, probeTarget + fee1, { maxInputs: 1 });
    if (selSingle.ok) {
      return { suiteId: SUITE_1IN_UNION, quote: qFirst, selection: selSingle };
    }
    const qTwo = await fetchQuote(SUITE_2IN_UNION);
    const fee2 = gatewayAmount(qTwo.totalFeeAtomic);
    const selTwo = selectSpendableNotes(notes, assetId, probeTarget + fee2, { maxInputs: 2 });
    if (selTwo.ok && selTwo.selected.length === 1) {
      // Defensive: if a single note somehow covers target+fee2, it also covers target+fee1 when fee1 <= fee2
      const retrySingle = selectSpendableNotes(notes, assetId, probeTarget + fee1, { maxInputs: 1 });
      if (retrySingle.ok) {
        return { suiteId: SUITE_1IN_UNION, quote: qFirst, selection: retrySingle };
      }
    }
    return { suiteId: SUITE_2IN_UNION, quote: qTwo, selection: selTwo };
  }

  // firstSuite === SUITE_2IN_UNION: check strictly with maxInputs: 2; NEVER downgrade to SUITE_1IN_UNION when insufficient!
  const selTwo = selectSpendableNotes(notes, assetId, probeTarget + fee1, { maxInputs: 2 });
  if (selTwo.ok && selTwo.selected.length === 1) {
    // Re-evaluating under the 2-in fee collapsed back to a single large note (e.g. [4M, 6.65M, 20M]):
    // settle cleanly on the cheaper 1-in quote with maxInputs: 1 so quote suite and note count stay identical!
    const qOne = await fetchQuote(SUITE_1IN_UNION);
    const feeOne = gatewayAmount(qOne.totalFeeAtomic);
    const selOne = selectSpendableNotes(notes, assetId, probeTarget + feeOne, { maxInputs: 1 });
    if (selOne.ok) {
      return { suiteId: SUITE_1IN_UNION, quote: qOne, selection: selOne };
    }
  }
  return { suiteId: SUITE_2IN_UNION, quote: qFirst, selection: selTwo };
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

/** How many notes a resolved fee quote would actually spend; `null` when no selection covers amount plus fee. */
export function selectedNoteCount(selection: { ok: boolean; selected?: readonly unknown[] }): number | null {
  return selection.ok && selection.selected ? selection.selected.length : null;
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
  /** Optional button label for user-facing reconfirmation text (e.g. "Send", "Load Card", "Pay", "Create Claim Link"). */
  actionLabel?: string;
  /** Optional current wall-clock ms; when supplied, forces explicit reconfirmation if `preview` had expired. */
  nowMs?: number;
}): SendFeeConfirmationCheck {
  const { preview, fresh, format, nowMs, actionLabel = "Send" } = params;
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
  if (fresh.feeLam !== preview.feeLam) {
    return {
      status: "reconfirm",
      reason: `Live fee changed before submission (${fmtDriftPair(preview.feeLam, fresh.feeLam, format)}). Review the updated fee below and click ${actionLabel} again to confirm.`,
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


// =============================================================================
// Production Card WOTS+ Tap Safety, Durable Claim Links & Multi-Ticket DeFi Journal
// =============================================================================

export const CARD_TAP_FLOOR_PREFIX = "audren_demo_card_tap_floor_v1:";
export const SAVED_BEARER_LINKS_KEY = "audren_demo_bearer_links_v1";
export const PENDING_DEFI_TICKETS_KEY = "audren_demo_defi_tickets_v2";
const LEGACY_PENDING_DEFI_TICKET_KEY = "audren_demo_defi_ticket_v1";

/**
 * Separates Devnet and Mainnet Spending Card derivations into disjoint nonce domains so a
 * WOTS+ signature broadcast on Devnet can never match or replay against a Mainnet Card PDA.
 */
export function clusterCardNonceOffset(cluster: "mainnet-beta" | "devnet"): number {
  return cluster === "devnet" ? 1_000_000 : 0;
}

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
 * Derives live Solana lamports-per-byte rent rate from a single `getMinimumBalanceForRentExemption(1024)`
 * RPC response (ceiling division by `128 + 1024 = 1152`), falling back safely to 6,960 lam/B.
 */
export function lamportsPerByteFromRent1024(rentFor1024Bytes: bigint | null | undefined): bigint {
  if (typeof rentFor1024Bytes !== "bigint" || rentFor1024Bytes <= 0n) return 6_960n;
  return (rentFor1024Bytes + 1_151n) / 1_152n;
}

/**
 * Computes the true spendable maximum for an asset without overshooting when 2 notes are needed
 * (where a 2-input Gateway quote is larger than a 1-input preview quote) and without letting a
 * dust second note reduce the spendable maximum below spending only the largest single note.
 */
export async function computeMaxSpendableWithFee<Q extends { totalFeeAtomic: string }>(params: {
  notes: readonly { assetId: readonly [number, number]; amount: bigint }[];
  assetId: readonly [number, number];
  currentPreviewFee: bigint;
  currentPreviewSuiteId?: ProofSuiteId;
  fetchSuite1Quote?: () => Promise<Q>;
  fetchSuite2Quote?: () => Promise<Q>;
}): Promise<{
  maxAmount: bigint;
  feeLam: bigint;
  suiteId: ProofSuiteId;
  fetchedQuote?: Q;
  /** @deprecated Alias kept for compatibility when SUITE_2IN_UNION was fetched. */
  fetchedSuite2Quote?: Q;
}> {
  const matching = params.notes
    .filter((n) => n.assetId[0] === params.assetId[0] && n.assetId[1] === params.assetId[1])
    .sort((a, b) => (b.amount > a.amount ? 1 : b.amount < a.amount ? -1 : 0));
  if (matching.length === 0) {
    return { maxAmount: 0n, feeLam: 0n, suiteId: SUITE_1IN_UNION };
  }
  const top1 = matching[0].amount;
  const needSuite1Fetch = Boolean(params.fetchSuite1Quote) && params.currentPreviewSuiteId !== SUITE_1IN_UNION;
  const needSuite2Fetch =
    matching.length >= 2 && Boolean(params.fetchSuite2Quote) && params.currentPreviewSuiteId !== SUITE_2IN_UNION;

  const [q1, q2] = await Promise.all([
    needSuite1Fetch ? params.fetchSuite1Quote!() : Promise.resolve(undefined),
    needSuite2Fetch ? params.fetchSuite2Quote!() : Promise.resolve(undefined),
  ]);

  const fee1 = q1
    ? gatewayAmount(q1.totalFeeAtomic)
    : params.currentPreviewSuiteId === SUITE_1IN_UNION || !params.fetchSuite1Quote
      ? params.currentPreviewFee
      : 0n;
  const max1 = top1 > fee1 ? top1 - fee1 : 0n;

  if (matching.length === 1) {
    return { maxAmount: max1, feeLam: fee1, suiteId: SUITE_1IN_UNION, fetchedQuote: q1 };
  }

  const gross2 = top1 + matching[1].amount;
  const fee2 = q2
    ? gatewayAmount(q2.totalFeeAtomic)
    : params.currentPreviewSuiteId === SUITE_2IN_UNION || !params.fetchSuite2Quote
      ? params.currentPreviewFee
      : fee1;
  const max2 = gross2 > fee2 ? gross2 - fee2 : 0n;

  if (max1 > max2) {
    return { maxAmount: max1, feeLam: fee1, suiteId: SUITE_1IN_UNION, fetchedQuote: q1 };
  }
  return {
    maxAmount: max2,
    feeLam: fee2,
    suiteId: SUITE_2IN_UNION,
    fetchedQuote: q2,
    fetchedSuite2Quote: q2,
  };
}

export interface BackupContactsRestorePlan {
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

export function readCardTapFloor(storage: Storage | null, cardAddress: string): number {
  if (!storage) return 0;
  try {
    const raw = Number(storage.getItem(`${CARD_TAP_FLOOR_PREFIX}${cardAddress}`) ?? "0");
    return Number.isInteger(raw) && raw >= 0 ? raw : 0;
  } catch {
    return 0;
  }
}

/**
 * Fail-closed WOTS+ one-time tap reservation: persists `Math.max(chainNextTap, storedFloor) + 1`
 * and reads it back BEFORE returning the leaf index to sign. Throws if storage is unavailable
 * or refuses writes so a failed tap retry can NEVER reuse a WOTS+ leaf index.
 */
export function reserveCardTapFloor(storage: Storage | null, cardAddress: string, nextTapToPersist: number): void {
  if (!storage) {
    throw new Error("Browser storage is unavailable — cannot safely advance one-time Spending Card counter without risking signature reuse.");
  }
  const key = `${CARD_TAP_FLOOR_PREFIX}${cardAddress}`;
  const prev = readCardTapFloor(storage, cardAddress);
  if (prev >= nextTapToPersist) {
    throw new Error(
      `One-time Spending Card tap #${nextTapToPersist - 1} was already reserved (stored floor is ${prev}) — possibly in another tab. Refresh Card status before retrying.`,
    );
  }
  try {
    storage.setItem(key, String(nextTapToPersist));
    const readBack = Number(storage.getItem(key) ?? "-1");
    if (!Number.isInteger(readBack) || readBack < nextTapToPersist) {
      throw new Error("read-back mismatch");
    }
  } catch (err) {
    throw new Error(
      `Could not durably save Spending Card tap counter (${err instanceof Error ? err.message : String(err)}). Enable browser storage before tapping.`,
    );
  }
}

export type BearerLinkStatus = "outstanding" | "pending" | "claimed" | "failed";

export interface SavedBearerLinkRecord {
  link: string;
  amountLabel: string;
  symbol: string;
  cluster: "mainnet-beta" | "devnet";
  createdAtMs: number;
  status?: BearerLinkStatus;
  operationId?: string;
  archived?: boolean;
  linkIndex?: number;
  walletOwnerPkHex?: string;
}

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

const localStorageLockQueues = new Map<string, Promise<unknown>>();

/**
 * Serializes cross-tab (via Web Locks API when available) and in-tab localStorage read-modify-write
 * sequences so concurrent tabs never drop newly created Claim Links or pending DeFi tickets.
 */
export async function withStorageRecordLock<T>(lockName: string, fn: () => T | Promise<T>): Promise<T> {
  const nav = typeof navigator !== "undefined" ? (navigator as Navigator & { locks?: { request: <R>(name: string, cb: () => Promise<R>) => Promise<R> } }) : null;
  if (nav?.locks?.request) {
    return await nav.locks.request(lockName, async () => await fn());
  }
  const prev = localStorageLockQueues.get(lockName) ?? Promise.resolve();
  let release!: () => void;
  const next = new Promise<void>((r) => {
    release = r;
  });
  const tail = prev.then(() => next);
  localStorageLockQueues.set(lockName, tail);
  await prev;
  try {
    return await fn();
  } finally {
    release();
    if (localStorageLockQueues.get(lockName) === tail) {
      localStorageLockQueues.delete(lockName);
    }
  }
}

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
  return await withStorageRecordLock("audren:bearer_links_v1", () => {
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

export function upsertBearerLinkStrict(
  storage: Storage | null,
  record: SavedBearerLinkRecord,
): SavedBearerLinkRecord[] {
  const existing = loadBearerLinks(storage);
  const idx = existing.findIndex((r) => r.link === record.link);
  const next =
    idx >= 0
      ? existing.map((r, i) => (i === idx ? { ...r, ...record, createdAtMs: r.createdAtMs || record.createdAtMs } : r))
      : [record, ...existing];
  persistBearerLinksStrict(storage, next);
  return next;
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
 * the same bearer seed, while ignoring records belonging to other wallets or failed pre-broadcast attempts.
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
  return await withStorageRecordLock("audren:bearer_links_v1", () => {
    const existing = loadBearerLinks(storage);
    const maxSavedIdx = existing.reduce((m, item) => {
      if (item.cluster !== opts.cluster) return m;
      if (item.walletOwnerPkHex !== opts.walletOwnerPkHex) return m;
      if (item.status === "failed") return m;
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
  return await withStorageRecordLock("audren:bearer_links_v1", () => mergeRestoredBearerLinks(storage, restored));
}

export function mergeRestoredBearerLinks(
  storage: Storage | null,
  restored: readonly SavedBearerLinkRecord[] | undefined,
): { links: SavedBearerLinkRecord[]; persisted: boolean; error?: string } {
  const current = loadBearerLinks(storage);
  if (!Array.isArray(restored) || restored.length === 0) return { links: current, persisted: true };
  const byLink = new Map<string, SavedBearerLinkRecord>();
  for (const r of restored) {
    if (r && typeof r.link === "string" && r.link.length > 0) byLink.set(r.link, r);
  }
  for (const r of current) {
    if (r && typeof r.link === "string" && r.link.length > 0) byLink.set(r.link, r);
  }
  const merged = Array.from(byLink.values()).sort((a, b) => (b.createdAtMs ?? 0) - (a.createdAtMs ?? 0));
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
  try {
    const legacy = storage.getItem(LEGACY_PENDING_DEFI_TICKET_KEY);
    if (legacy) add(JSON.parse(legacy) as PendingDefiTicketRecord);
  } catch {
    // ignore corrupt legacy entry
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
      storage.removeItem(LEGACY_PENDING_DEFI_TICKET_KEY);
    } else {
      const serialized = JSON.stringify(list);
      storage.setItem(PENDING_DEFI_TICKETS_KEY, serialized);
      if (storage.getItem(PENDING_DEFI_TICKETS_KEY) !== serialized) {
        throw new Error("read-back verification failed");
      }
      storage.removeItem(LEGACY_PENDING_DEFI_TICKET_KEY);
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
): PendingDefiTicketRecord[] {
  const existing = loadPendingDefiTickets(storage);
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
  return await withStorageRecordLock("audren:defi_tickets_v1", () => upsertPendingDefiTicket(storage, record));
}

export async function removePendingDefiTicketLocked(
  storage: Storage | null,
  cluster: "mainnet-beta" | "devnet",
  ticketAddress: string,
): Promise<PendingDefiTicketRecord[]> {
  return await withStorageRecordLock("audren:defi_tickets_v1", () =>
    removePendingDefiTicket(storage, cluster, ticketAddress),
  );
}
