/** Helpers for the SDK's own modules. `index.ts` does not export them. */

import { CARD_FLAGS, MAX_ROUTER_ACCOUNTS, SYSTEM_PROGRAM_ID } from "./constants.js";

const U64_MAX = 0xffff_ffff_ffff_ffffn;

/**
 * Whether the program has not created an account at this address yet. Anybody can send lamports to such an address: it then
 * belongs to the system program and holds no data, which means the same as no account.
 */
export function isNotCreated(account: { data: Uint8Array; owner?: string } | null | undefined): account is null | undefined {
  return !account || (account.owner === SYSTEM_PROGRAM_ID && account.data.length === 0);
}

/** Longest a long computation keeps the thread before timers, input and rendering get a turn. */
const SLICE_MS = 16;

/** Splits a long computation: between two steps, `if (slice.isOver()) await slice.next()`. */
export class TimeSlice {
  private start = performance.now();

  isOver(): boolean {
    return performance.now() - this.start > SLICE_MS;
  }

  async next(): Promise<void> {
    await new Promise<void>((resolve) => setTimeout(resolve, 0));
    this.start = performance.now();
  }
}

/** Whether a value from outside can be the name of a cluster at all. */
export function isClusterName(value: unknown): value is string {
  return typeof value === "string" && /\P{White_Space}/u.test(value);
}

/** What the program demands of every card payment. The signer checks it before it uses up a tap, the builder before it builds. */
export function checkCardPayment({ flags, amount, fee }: { flags: number; amount: bigint; fee: bigint }): void {
  const { CLOSE_CARD, BIND_PAYER } = CARD_FLAGS;
  if (!Number.isInteger(flags) || (flags & ~(CLOSE_CARD | BIND_PAYER)) !== 0) {
    throw new RangeError(`The flags of a card payment are CARD_FLAGS.CLOSE_CARD and CARD_FLAGS.BIND_PAYER, got ${flags}`);
  }
  if (amount < 0n || fee < 0n || amount + fee > U64_MAX) {
    throw new RangeError("The amount and the fee of a card payment must be 0 or more, and together at most 2^64-1");
  }
  if (fee > 0n && (flags & BIND_PAYER) !== 0) {
    throw new RangeError("A card payment with a fee cannot also set CARD_FLAGS.BIND_PAYER. With a fee the signature names the account that receives it. Leave out BIND_PAYER.");
  }
  if (amount === 0n && fee === 0n && (flags & CLOSE_CARD) === 0) {
    throw new RangeError("A card payment needs an amount or a fee, unless it closes the card (CARD_FLAGS.CLOSE_CARD)");
  }
}

/** The same for a card swap. */
export function checkCardSwap({ flags, maxIn, minOut }: { flags: number; maxIn: bigint; minOut: bigint }): void {
  if (!Number.isInteger(flags) || (flags & ~(CARD_FLAGS.CLOSE_CARD | CARD_FLAGS.BIND_PAYER | CARD_FLAGS.RE_SHIELD)) !== 0) {
    throw new RangeError(`The flags of a card swap are CARD_FLAGS.CLOSE_CARD, BIND_PAYER and RE_SHIELD, got ${flags}`);
  }
  if (maxIn <= 0n || maxIn > U64_MAX || minOut <= 0n || minOut > U64_MAX) {
    throw new RangeError("maxIn and minOut of a card swap must be between 1 and 2^64-1");
  }
}

export function checkRouterCount(nRouter: number): void {
  if (!Number.isInteger(nRouter) || nRouter < 1 || nRouter > MAX_ROUTER_ACCOUNTS) {
    throw new RangeError(`A swap needs 1..=${MAX_ROUTER_ACCOUNTS} router accounts, got ${nRouter}`);
  }
}

/** The same for a swap out of the pool. */
export function checkPoolSwap({ nRouter, swapInAmount, minOut }: { nRouter: number; swapInAmount: bigint; minOut: bigint }): void {
  checkRouterCount(nRouter);
  if (swapInAmount <= 0n || minOut <= 0n) throw new RangeError("swapInAmount and minOut of a swap must be at least 1");
}
