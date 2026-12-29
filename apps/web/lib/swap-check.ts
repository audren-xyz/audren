import { SYSTEM_PROGRAM_ID, computeToken2022TransferFee, type SwapOutputCheck } from "@audren-xyz/sdk";

/** Prices move: after this long a swap quote is fetched again before the user commits to it. */
export const SWAP_QUOTE_TTL_MS = 60_000;

/** Whether a quote is too old to act on. A clock that was set back makes it too old as well. */
export function swapQuoteExpired(quotedAtMs: number, nowMs: number): boolean {
  const age = nowMs - quotedAtMs;
  return !(age >= 0 && age <= SWAP_QUOTE_TTL_MS);
}

/** The price impact an aggregator reports. A missing one is not zero. */
export function priceImpactText(pct: unknown): string {
  const value = typeof pct === "number" ? pct : typeof pct === "string" && pct.trim() !== "" ? Number(pct) : NaN;
  return Number.isFinite(value) ? `${value.toFixed(4).replace(/\.?0+$/, "") || "0"}%` : "not reported";
}

/**
 * Why a swap must not pay into this vault, or null. A vault with a deposit attester accepts only deposits that this
 * key co-signs, so the swap would lock the funds and could not complete.
 */
export function swapDestinationRefusal(vault: { depositAttester: string } | null, symbol: string): string | null {
  if (!vault || vault.depositAttester === SYSTEM_PROGRAM_ID) return null;
  return `The ${symbol} vault only takes deposits that its operator co-signs, so a swap into ${symbol} cannot complete. Nothing was sent. Choose another output token.`;
}

/**
 * Which routes the wallet can swap through. A route may go through other tokens inside the router's own accounts. One
 * that needs an account of the escrow for a third token is refused, because nothing closes it.
 */
const SWAP_ROUTE_LIMITS = { maxAccounts: 28, requireNoIntermediateEscrowAtas: true } as const;

export const EXTRA_ACCOUNT_REFUSAL =
  "This route needs an extra token account that the swap could not close afterwards. Nothing was sent and your funds have not moved. Get a new quote from another aggregator, or try another amount.";

/** The failure of a route's planning, in words for the user when the SDK's own are about accounts they never see. */
export function planFailure(error: unknown): unknown {
  const text = error instanceof Error ? error.message : "";
  return /intermediate escrow ATA|names a token that is no address/.test(text) ? new Error(EXTRA_ACCOUNT_REFUSAL, { cause: error }) : error;
}

interface SwapToken {
  mint: string;
  tokenProgram: string;
  isToken2022: boolean;
}

/**
 * What an aggregator is asked for. The quote and the plan both use this, so that a price on display is always one of a
 * route the wallet can execute.
 */
export function swapRouteRequest(input: SwapToken, output: SwapToken, amount: bigint, slippageBps: number) {
  return {
    inputMint: input.mint,
    outputMint: output.mint,
    amount,
    slippageBps,
    inputTokenProgram: input.tokenProgram,
    outputTokenProgram: output.tokenProgram,
    useSharedAccounts: !input.isToken2022 && !output.isToken2022,
    ...SWAP_ROUTE_LIMITS,
  };
}

export interface TransferFeeTerms {
  bps: number;
  max: bigint;
}

function netOfFee(amount: bigint, fee: TransferFeeTerms): bigint {
  return fee.bps > 0 ? amount - computeToken2022TransferFee(amount, fee.bps, fee.max) : amount;
}

export interface PlannedRoute {
  quote: { outAmount: bigint; minOut: bigint };
  outputCheck: SwapOutputCheck;
}

/**
 * What the route built for this swap credits to the Vault: the output of its test run, or the quoted one when it was
 * not tested. Null when the route's own minimum is below the one the user agreed to: the swap's escrow enforces that
 * one, so such a route could lock the funds and then fail.
 */
export function routeCredit(route: PlannedRoute, fee: TransferFeeTerms, agreedMinimum: bigint): bigint | null {
  if (netOfFee(route.quote.minOut, fee) < agreedMinimum) return null;
  return netOfFee(route.outputCheck.tested ? route.outputCheck.outAmount : route.quote.outAmount, fee);
}

/** Says whether the route was tried out before the swap locked anything. `credit` is the amount with its symbol. */
export function routeCheckText(check: SwapOutputCheck, credit: string): string {
  return check.tested
    ? `Route tried out on Solana before the swap: it credits about ${credit}.`
    : "This route could not be tried out before the swap. Your minimum still holds: if the route fails, the swap closes and your funds return to your Vault.";
}
