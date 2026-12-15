import {
  PAUSE_STATE,
  WSOL_MINT,
  bytesEqual,
  computeToken2022TransferFee,
  deriveAssetIdKb,
  digestToBytes,
  formatTokenAmount,
  planPaymentRoute,
  type PaymentPlan,
  type RecoveredNote,
} from "@audren-xyz/sdk";

export interface WithdrawalQuoteInfo {
  operation: "exit" | "swap";
  feeAmt: bigint;
  feeAta?: string;
  quoteId?: string;
  ataRentLam: bigint;
  /** Server-advertised quote expiry timestamp in ms (from `GatewayQuoteResponse.expiresAtMs`). */
  expiresAtMs?: number;
  /** Client timestamp when the quote was fetched. */
  quotedAtMs?: number;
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
}

export function formatWithdrawalNotesKey(notes: readonly RecoveredNote[]): string {
  return notes.map((n) => `${n.leafIdx}:${n.amount}`).join(",");
}

/**
 * Strictly filters recovered unspent notes to those belonging to `mint` with positive amount,
 * preserving recovery order so single-asset operations (e.g. blank-amount Withdraw) never mix
 * WSOL/other-asset notes returned by `wallet.recoverAllFromGma`.
 */
export function filterNotesByMint(notes: readonly RecoveredNote[], mint: string): RecoveredNote[] {
  const aidBytes = digestToBytes(deriveAssetIdKb(mint));
  return notes.filter((n) => n.amount > 0n && bytesEqual(digestToBytes(n.assetId), aidBytes));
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
  if (plan.route !== "full_exit" && plan.route !== "one_way_escrow_payout") return false;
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
    preview.transferFeeKey !== fresh.transferFeeKey
  ) {
    return false;
  }
  return isWithdrawalQuoteReusable(preview.plan, nowMs);
}

export type ResolvedWithdrawalRoute =
  | "full_exit"
  | "one_way_escrow_payout"
  | "blocked"
  | "insufficient_balance"
  | "consolidate_first";

export interface ResolvedWithdrawalPlan {
  route: ResolvedWithdrawalRoute;
  plan: PaymentPlan;
  quote: WithdrawalQuoteInfo | null;
  feeAmt: bigint;
  /** Exact withdrawal amount passed into `0x0A` (or `totalSelected - feeAmt` on `0x0B`). */
  targetAmt: bigint;
  selectedTotal: bigint;
  privateChange: bigint;
  pubOut: bigint;
  recipientNet: bigint;
  transferFeeHops: 0 | 1 | 2;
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
  const aidBytes = digestToBytes(deriveAssetIdKb(mint));
  const eligible: bigint[] = [];
  for (const n of notes) {
    if (n.amount > 0n && bytesEqual(digestToBytes(n.assetId), aidBytes)) {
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
    return {
      route: "full_exit",
      plan: params.plan,
      quote: params.quote,
      feeAmt,
      targetAmt: params.targetAmt,
      selectedTotal,
      privateChange: 0n,
      pubOut,
      recipientNet: pubOut > h1 ? pubOut - h1 : 0n,
      transferFeeHops: applyT22 ? 1 : 0,
      transferFeeWithheld: h1,
      transferFeeBps: effectiveBps,
      transferFeeMax: effectiveMax,
      transferFeeKey,
      summary: params.plan.summary,
      privacyNote: params.plan.privacyNote,
    };
  }

  if (params.route === "one_way_escrow_payout" && params.plan.selection.ok) {
    const pubOut = params.targetAmt;
    const privateChange = selectedTotal >= pubOut + feeAmt ? selectedTotal - pubOut - feeAmt : 0n;
    const h1 = applyT22
      ? computeToken2022TransferFee(pubOut, effectiveBps, effectiveMax)
      : 0n;
    const afterH1 = pubOut > h1 ? pubOut - h1 : 0n;
    const h2 = applyT22
      ? computeToken2022TransferFee(afterH1, effectiveBps, effectiveMax)
      : 0n;
    const recipientNet = afterH1 > h2 ? afterH1 - h2 : 0n;
    const zeroChangeSummary =
      privateChange === 0n
        ? "Exact-amount payout via one-way escrow (zero private change left in Vault)."
        : params.plan.summary;
    return {
      route: "one_way_escrow_payout",
      plan: params.plan,
      quote: params.quote,
      feeAmt,
      targetAmt: params.targetAmt,
      selectedTotal,
      privateChange,
      pubOut,
      recipientNet,
      transferFeeHops: applyT22 ? 2 : 0,
      transferFeeWithheld: h1 + h2,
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
 * 1. Preview and click execution ALWAYS agree 100% on route (`0x0B Full Exit` vs `0x0A Escrow`),
 *    relay fee, private change, Token-2022 hop count (1 vs 2), and exact net recipient proceeds.
 * 2. When `route === "full_exit"`, `quote.operation` is ALWAYS `"exit"` (or `null` in Direct Self-Pay).
 * 3. When `route === "one_way_escrow_payout"`, `quote.operation` is ALWAYS `"swap"` (or `null` in Direct Self-Pay).
 * 4. Multi-note exact exits (`[100, 20]` or `[60, 40, 20]` requesting `100 - exitFee`) ALWAYS discover the
 *    cheaper exact `0x0B Full Exit` without unnecessarily selecting escrow or demanding consolidation!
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
  fetchQuote?: (op: "exit" | "swap") => Promise<WithdrawalQuoteInfo>;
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

  if (poolPauseState >= PAUSE_STATE.HARD_FREEZE) {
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
        : initialPlan.route === "one_way_escrow_payout"
          ? "one_way_escrow_payout"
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

  // Case I: Exact gross match or Soft Pause -> quote `exit` FIRST!
  if (initialPlan.route === "full_exit" || poolPauseState === PAUSE_STATE.SOFT) {
    const exitQ = await params.fetchQuote("exit");
    const exitPlan = planPaymentRoute({
      intent: "public_payout",
      mint,
      amount: targetAmt,
      feeAtomic: exitQ.feeAmt,
      notes,
      poolPauseState,
    });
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
    // Pool is Open and `targetAmt <= exitFee` shifted a small exact note (e.g. [0.01, 100] req 0.01) to escrow!
    const swapQ = await params.fetchQuote("swap");
    const swapPlan = planPaymentRoute({
      intent: "public_payout",
      mint,
      amount: targetAmt,
      feeAtomic: swapQ.feeAmt,
      notes,
      poolPauseState,
    });
    if (swapPlan.route === "one_way_escrow_payout") {
      return finalizeResolved({
        route: "one_way_escrow_payout",
        plan: swapPlan,
        quote: swapQ,
        targetAmt,
        mint,
        ...t22Opts,
      });
    }
    if (swapPlan.route === "full_exit" && !swapPlan.feeDeductedFromExit) {
      // `targetAmt + swapFee === totalSelected`: execute zero-change 0x0A escrow under swapQ!
      return finalizeResolved({
        route: "one_way_escrow_payout",
        plan: swapPlan,
        quote: swapQ,
        targetAmt,
        mint,
        ...t22Opts,
      });
    }
    const fallbackRoute: ResolvedWithdrawalRoute =
      swapPlan.route === "consolidate_first"
        ? "consolidate_first"
        : swapPlan.route === "blocked"
          ? "blocked"
          : "insufficient_balance";
    return finalizeResolved({
      route: fallbackRoute,
      plan: swapPlan,
      quote: swapQ,
      targetAmt,
      mint,
      ...t22Opts,
    });
  }

  // Case II: Open pool & non-exact gross amount -> quote `swap` first, then check whether any 1-or-2-note sum
  // falls in `(targetAmt, targetAmt + swapQ.feeAmt]` (the exact mathematical window where `exitFee <= swapFee`
  // can satisfy `targetAmt + exitFee === noteSum`!).
  const swapQ = await params.fetchQuote("swap");
  const swapPlan = planPaymentRoute({
    intent: "public_payout",
    mint,
    amount: targetAmt,
    feeAtomic: swapQ.feeAmt,
    notes,
    poolPauseState,
  });

  const couldBeExactExit =
    swapPlan.route === "full_exit" ||
    swapPlan.route === "insufficient_balance" ||
    swapPlan.route === "consolidate_first" ||
    anyOneOrTwoNoteSumInRange(notes, mint, targetAmt, targetAmt + swapQ.feeAmt);

  if (couldBeExactExit) {
    const exitQ = await params.fetchQuote("exit");
    const exitPlan = planPaymentRoute({
      intent: "public_payout",
      mint,
      amount: targetAmt,
      feeAtomic: exitQ.feeAmt,
      notes,
      poolPauseState,
    });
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

  if (swapPlan.route === "one_way_escrow_payout") {
    return finalizeResolved({
      route: "one_way_escrow_payout",
      plan: swapPlan,
      quote: swapQ,
      targetAmt,
      mint,
      ...t22Opts,
    });
  }

  if (swapPlan.route === "full_exit" && !swapPlan.feeDeductedFromExit) {
    // `targetAmt + swapQ.feeAmt === totalSelected`, while `exitFee < swapFee` did not yield an exact Full Exit:
    // execute zero-change `0x0A ExecViaEscrow` under `swapQ` so preview & execution agree 100% (including 2-hop T22 net!).
    return finalizeResolved({
      route: "one_way_escrow_payout",
      plan: swapPlan,
      quote: swapQ,
      targetAmt,
      mint,
      ...t22Opts,
    });
  }

  const endRoute: ResolvedWithdrawalRoute =
    swapPlan.route === "consolidate_first"
      ? "consolidate_first"
      : swapPlan.route === "blocked"
        ? "blocked"
        : "insufficient_balance";
  return finalizeResolved({
    route: endRoute,
    plan: swapPlan,
    quote: swapQ,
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
  const b6 = formatTokenAmount(before, fmt.decimals, 6);
  const a6 = formatTokenAmount(after, fmt.decimals, 6);
  if (b6 !== a6) {
    return `${b6} ${fmt.symbol} → ${a6} ${fmt.symbol}`;
  }
  // Fall back to full token precision whenever 6-decimal truncation would print identical strings (e.g., 1-lamport SOL delta).
  const fullPrecision = Math.max(6, fmt.decimals);
  const bFull = formatTokenAmount(before, fmt.decimals, fullPrecision);
  const aFull = formatTokenAmount(after, fmt.decimals, fullPrecision);
  return `${bFull} ${fmt.symbol} → ${aFull} ${fmt.symbol}`;
}

function fmtRouteLabel(route: ResolvedWithdrawalRoute): string {
  if (route === "full_exit") return "Full Exit";
  if (route === "one_way_escrow_payout") return "Escrow Payout";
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
  format?: WithdrawalFormatOptions;
}): WithdrawalExecutionCheck {
  const { previewPlan, freshPlan, isDirect, format } = params;
  if (
    freshPlan.route === "blocked" ||
    freshPlan.route === "insufficient_balance" ||
    freshPlan.route === "consolidate_first" ||
    !freshPlan.plan.selection.ok
  ) {
    return { status: "blocked", plan: freshPlan, reason: freshPlan.summary };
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
