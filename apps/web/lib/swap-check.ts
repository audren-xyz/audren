import { SYSTEM_PROGRAM_ID, computeToken2022TransferFee, deriveDefiEphemeral, digestEqual, type AudrenWallet, type RecoveredNote } from "@audren-xyz/sdk";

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

/** The aggregator has no route that works right now. Nothing was sent, and another aggregator's route may work. */
export class SwapRouteFailure extends Error {
  constructor(cause?: unknown) {
    super("The aggregator has no route that works right now. Nothing was sent and your funds have not moved.", { cause });
    this.name = "SwapRouteFailure";
  }
}

/** Tells a route that does not work from everything else that can stop the planning of a swap. */
export function planFailure(error: unknown): unknown {
  const text = error instanceof Error ? error.message : "";
  return /^(No aggregator produced a route that works|All swap aggregators failed to quote)/.test(text) ? new SwapRouteFailure(error) : error;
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

/**
 * What the route built for this swap credits to the Vault, from its test run on Solana. Null when the route's own
 * minimum is below the one the user agreed to: the swap's escrow enforces that one, so such a route would only fail.
 */
export function routeCredit(
  route: { quote: { minOut: bigint }; testedOutAmount: bigint },
  fee: TransferFeeTerms,
  agreedMinimum: bigint,
): bigint | null {
  return netOfFee(route.quote.minOut, fee) < agreedMinimum ? null : netOfFee(route.testedOutAmount, fee);
}

/**
 * What a swap left in the Vault: its output, its returned input, or null while the wallet has found neither. A completed
 * swap can return unused input as well. The program writes one of these two notes in the moment it closes the escrow.
 */
export function swapResult(
  wallet: Pick<AudrenWallet, "spendSk" | "defiViewKey">,
  defiNonce: Uint8Array,
  notes: readonly Pick<RecoveredNote, "rho">[],
): "completed" | "returned" | null {
  const { dstRho, refundRho } = deriveDefiEphemeral(wallet.spendSk, wallet.defiViewKey, defiNonce);
  if (notes.some((n) => digestEqual(n.rho, dstRho))) return "completed";
  return notes.some((n) => digestEqual(n.rho, refundRho)) ? "returned" : null;
}

/** Reads the notes until they show how a swap ended. Null when they do not within about half a minute. */
export async function awaitSwapResult(
  read: () => Promise<ReturnType<typeof swapResult>>,
  { tries = 10, waitMs = 3_000 } = {},
): Promise<ReturnType<typeof swapResult>> {
  for (let left = tries; ; left--) {
    // An RPC that fails or lags behind says nothing about the swap.
    const result = await read().catch(() => null);
    if (result !== null || left <= 1) return result;
    await new Promise((resolve) => setTimeout(resolve, waitMs));
  }
}
