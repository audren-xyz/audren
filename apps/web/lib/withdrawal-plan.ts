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
}): ResolvedWithdrawalPlan {
  const feeAmt = params.quote?.feeAmt ?? 0n;
  const selectedTotal = params.plan.selection.ok ? params.plan.selection.totalSelected : 0n;
  const isSol = params.mint === WSOL_MINT;
  const applyT22 =
    !isSol &&
    Boolean(params.hasTransferFee) &&
    (params.transferFeeBps ?? 0) > 0 &&
    params.transferFeeMax !== 0n;

  if (params.route === "full_exit" && params.plan.selection.ok) {
    const pubOut = selectedTotal > feeAmt ? selectedTotal - feeAmt : 0n;
    const h1 = applyT22
      ? computeToken2022TransferFee(pubOut, params.transferFeeBps ?? 0, params.transferFeeMax)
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
      summary: params.plan.summary,
      privacyNote: params.plan.privacyNote,
    };
  }

  if (params.route === "one_way_escrow_payout" && params.plan.selection.ok) {
    const pubOut = params.targetAmt;
    const privateChange = selectedTotal >= pubOut + feeAmt ? selectedTotal - pubOut - feeAmt : 0n;
    const h1 = applyT22
      ? computeToken2022TransferFee(pubOut, params.transferFeeBps ?? 0, params.transferFeeMax)
      : 0n;
    const afterH1 = pubOut > h1 ? pubOut - h1 : 0n;
    const h2 = applyT22
      ? computeToken2022TransferFee(afterH1, params.transferFeeBps ?? 0, params.transferFeeMax)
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
  fetchQuote?: (op: "exit" | "swap") => Promise<WithdrawalQuoteInfo>;
}): Promise<ResolvedWithdrawalPlan> {
  const { mint, targetAmt, notes, poolPauseState, isDirect } = params;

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
      hasTransferFee: params.hasTransferFee,
      transferFeeBps: params.transferFeeBps,
      transferFeeMax: params.transferFeeMax,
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
      hasTransferFee: params.hasTransferFee,
      transferFeeBps: params.transferFeeBps,
      transferFeeMax: params.transferFeeMax,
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
        hasTransferFee: params.hasTransferFee,
        transferFeeBps: params.transferFeeBps,
        transferFeeMax: params.transferFeeMax,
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
        hasTransferFee: params.hasTransferFee,
        transferFeeBps: params.transferFeeBps,
        transferFeeMax: params.transferFeeMax,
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
        hasTransferFee: params.hasTransferFee,
        transferFeeBps: params.transferFeeBps,
        transferFeeMax: params.transferFeeMax,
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
        hasTransferFee: params.hasTransferFee,
        transferFeeBps: params.transferFeeBps,
        transferFeeMax: params.transferFeeMax,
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
      hasTransferFee: params.hasTransferFee,
      transferFeeBps: params.transferFeeBps,
      transferFeeMax: params.transferFeeMax,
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
        hasTransferFee: params.hasTransferFee,
        transferFeeBps: params.transferFeeBps,
        transferFeeMax: params.transferFeeMax,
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
      hasTransferFee: params.hasTransferFee,
      transferFeeBps: params.transferFeeBps,
      transferFeeMax: params.transferFeeMax,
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
      hasTransferFee: params.hasTransferFee,
      transferFeeBps: params.transferFeeBps,
      transferFeeMax: params.transferFeeMax,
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
    hasTransferFee: params.hasTransferFee,
    transferFeeBps: params.transferFeeBps,
    transferFeeMax: params.transferFeeMax,
  });
}

export type WithdrawalQuoteDriftResult =
  | { ok: true }
  | { ok: false; reason: string; changes: string[] };

export interface WithdrawalFormatOptions {
  decimals: number;
  symbol: string;
}

function fmtDriftAmount(amount: bigint, fmt?: WithdrawalFormatOptions): string {
  if (!fmt) return amount.toString();
  return `${formatTokenAmount(amount, fmt.decimals, 6)} ${fmt.symbol}`;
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
  if (fresh.feeAmt !== preview.feeAmt) {
    changes.push(`relay fee changed (${fmtDriftAmount(preview.feeAmt, fmt)} → ${fmtDriftAmount(fresh.feeAmt, fmt)})`);
  }
  if (fresh.recipientNet !== preview.recipientNet) {
    changes.push(
      `recipient net changed (${fmtDriftAmount(preview.recipientNet, fmt)} → ${fmtDriftAmount(fresh.recipientNet, fmt)})`,
    );
  }
  if (fresh.privateChange !== preview.privateChange) {
    changes.push(
      `private change changed (${fmtDriftAmount(preview.privateChange, fmt)} → ${fmtDriftAmount(fresh.privateChange, fmt)})`,
    );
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
