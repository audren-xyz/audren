import { SYSTEM_PROGRAM_ID, computeToken2022TransferFee, deriveDefiEphemeral, digestEqual, formatTokenAmount, type AudrenWallet, type RecoveredNote } from "@audren-xyz/sdk";
import { loadOutcomes, type SettlementDeps } from "./settlement";
import type { PendingDefiTicketRecord } from "./withdrawal-plan";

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
 * What the route built for this swap credits to the Vault, from its test run on Solana. Null when that is below the
 * minimum the user agreed to. The swap signs that minimum and its escrow enforces it, so the route's own minimum,
 * which follows a price that is a few seconds newer, may lie a little below it.
 */
export function routeCredit(route: { testedOutAmount: bigint }, fee: TransferFeeTerms, agreedMinimum: bigint): bigint | null {
  const credit = netOfFee(route.testedOutAmount, fee);
  return credit < agreedMinimum ? null : credit;
}

/** How a swap ended, and how much came into the Vault with it. */
export interface SwapResult {
  outcome: "completed" | "returned";
  amount: bigint;
}

/**
 * What a swap left in the Vault: its output, its returned input, or null while the wallet has found neither. A completed
 * swap can return unused input as well. The program writes one of these two notes in the moment it closes the escrow.
 */
export function swapResult(
  wallet: Pick<AudrenWallet, "spendSk" | "defiViewKey">,
  defiNonce: Uint8Array,
  notes: readonly Pick<RecoveredNote, "rho" | "amount">[],
): SwapResult | null {
  const { dstRho, refundRho } = deriveDefiEphemeral(wallet.spendSk, wallet.defiViewKey, defiNonce);
  const output = notes.find((n) => digestEqual(n.rho, dstRho));
  if (output) return { outcome: "completed", amount: output.amount };
  const refund = notes.find((n) => digestEqual(n.rho, refundRho));
  return refund ? { outcome: "returned", amount: refund.amount } : null;
}

/**
 * Reads the notes until they show how a swap ended, for about half a minute. "open": the last read showed no result.
 * "unread": Solana could not be read, which says nothing about the swap.
 */
export async function awaitSwapResult(
  read: () => Promise<SwapResult | null>,
  { tries = 10, waitMs = 3_000 } = {},
): Promise<SwapResult | "open" | "unread"> {
  for (let left = tries; ; left--) {
    const result = await read().catch(() => "unread" as const);
    if (result !== null && result !== "unread") return result;
    if (left <= 1) return result ?? "open";
    await new Promise((resolve) => setTimeout(resolve, waitMs));
  }
}

/**
 * Whether a swap that Solana listed, and that has no record here, ended while the refresh was waiting for that list.
 * `before` is what was stored when the refresh began, and when that was. A swap whose note was spent here longer ago
 * has lost its record some other way, and is shown.
 */
export const swapEndedSince = (
  { storage, scope }: Pick<SettlementDeps, "storage" | "scope">,
  before: { atMs: number; tickets: readonly PendingDefiTicketRecord[] },
  found: PendingDefiTicketRecord,
): boolean =>
  before.tickets.some((t) => t.cluster === found.cluster && t.ticketAddress === found.ticketAddress) ||
  // A time that has not come yet is from before the clock was set back.
  loadOutcomes(storage, scope).some((o) => o.atMs >= before.atMs && o.atMs <= Date.now() && o.spentHex?.includes(found.nf1Hex));

/**
 * The notice about a swap that has not ended. `unsettled`: it is not known yet whether the payment that opens its escrow
 * landed. A swap that is still only prepared when nothing follows that payment any more was never seen open.
 */
export function swapNoticeText(swap: Pick<PendingDefiTicketRecord, "status" | "failure">, unsettled: boolean): string {
  const failure = swap.failure ? ` What stopped it: ${swap.failure}` : "";
  if (swap.status === "open") {
    return `holds the funds of this swap. Cancel it to get them back into your Vault now. If you leave it open, an Audren gateway returns the funds after the swap expires.${failure}`;
  }
  if (unsettled) return "is not on Solana yet. The wallet keeps checking. If the swap never opens, its funds have not moved.";
  if (swap.status === "prepared") {
    return "may not have opened, and the wallet no longer follows the payment that opens it. If it opens before it expires, you can cancel it here. If you swap again before then, both swaps can go through.";
  }
  return `took the funds of this swap, but Solana does not show it open right now. The wallet keeps checking how it ended. Do not swap again until then.${failure}`;
}

/** What to tell the owner of a swap that has ended. `result` is what the Vault shows, `decimals` those of the token paid in. */
export function closedSwapText(swap: Pick<PendingDefiTicketRecord, "srcSymbol" | "dstSymbol" | "status">, result: SwapResult | null, decimals: number | undefined): string {
  const name = `Your ${swap.srcSymbol} → ${swap.dstSymbol} swap`;
  if (result?.outcome === "completed") return `${name} completed. The ${swap.dstSymbol} is in your Vault.`;
  if (result) return `${name} did not go through. ${returnedText(swap.srcSymbol, result.amount, decimals)}`;
  if (swap.status === "prepared") return `${name} has expired. The wallet never saw it open on Solana. Your balance shows whether you still have the ${swap.srcSymbol}.`;
  return `${name} is closed. Your balance shows the ${swap.dstSymbol} if it completed, or your ${swap.srcSymbol} if not.`;
}

/** What came back. A token that takes a fee on every transfer took it on the way into the swap and back, so that is less than was paid in. */
export const returnedText = (symbol: string, amount: bigint, decimals: number | undefined): string =>
  decimals === undefined ? `Your ${symbol} is back in your Vault.` : `${formatTokenAmount(amount, decimals)} ${symbol} came back to your Vault.`;
