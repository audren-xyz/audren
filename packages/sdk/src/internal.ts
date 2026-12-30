/** Helpers for the SDK's own modules. `index.ts` does not export them. */

import { CARD_FLAGS, MAX_PSTATE_TTL_SLOTS, MAX_ROUTER_ACCOUNTS, SYSTEM_PROGRAM_ID } from "./constants.js";
import { base58Encode, bytesEqual, canonicalClusterName, clusterId, type ClusterRef } from "./pda.js";
import type { SpendOutcome } from "./trees.js";

const U64_MAX = 0xffff_ffff_ffff_ffffn;

/**
 * Whether the program has not created an account at this address yet. Anybody can send lamports to such an address: it then
 * belongs to the system program and holds no data, which means the same as no account.
 */
export function isNotCreated(account: { data: Uint8Array; owner?: string } | null | undefined): account is null | undefined {
  return !account || (account.owner === SYSTEM_PROGRAM_ID && account.data.length === 0);
}

/** What a token account says, or `undefined` when `account` is not one of `tokenProgram`: its balance is then unknown, not zero. */
export function readTokenAccount(
  account: { data: Uint8Array; owner: string } | null | undefined,
  tokenProgram: string,
): { mint: string; owner: string; amount: bigint; state: "initialized" | "frozen" | "uninitialized" } | undefined {
  if (!account || account.owner !== tokenProgram || account.data.length < 165) return undefined;
  const { data } = account;
  return {
    mint: base58Encode(data.subarray(0, 32)),
    owner: base58Encode(data.subarray(32, 64)),
    amount: new DataView(data.buffer, data.byteOffset, data.byteLength).getBigUint64(64, true),
    state: data[108] === 1 ? "initialized" : data[108] === 2 ? "frozen" : "uninitialized",
  };
}

/** The balance of the account that `owner` has for `mint`, or `undefined` when `account` is not that account. */
export function tokenBalance(
  account: { data: Uint8Array; owner: string } | null | undefined,
  expected: { mint: string; owner: string; tokenProgram: string },
): bigint | undefined {
  const token = readTokenAccount(account, expected.tokenProgram);
  return token?.mint === expected.mint && token.owner === expected.owner ? token.amount : undefined;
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

/**
 * The one rule by which a payment is judged from the chain. A spent note alone says only that something spent it: the notes
 * the payment creates show that it was this payment.
 *
 * `outputs` says for each of those notes whether it is on chain, and is left out when nobody looked. With `sameView` it is as
 * recent as `spent`. `tooLate` says that both were read after the last slot in which the payment could land.
 */
export function judgeSpend({ spent, outputs, sameView, tooLate }: {
  spent: readonly boolean[];
  outputs?: readonly boolean[];
  sameView: boolean;
  tooLate: boolean;
}): SpendOutcome {
  if (!spent.includes(true)) return tooLate ? "failed" : "open";
  // Solana takes both notes of a payment at once, so one alone was taken by something else.
  if (spent.includes(false)) return "failed";
  if (outputs?.length === 0) return "spent";
  if (outputs?.every(Boolean)) return "landed";
  return outputs && (sameView || tooLate) ? "failed" : "open";
}

/** The cluster id of a pool. A cluster with a name must be the one the pool was made for; a local one has only the pool's. */
export function poolCluster(pool: { clusterId: Uint8Array }, cluster: ClusterRef): Uint8Array {
  const isLocal = typeof cluster === "string" && canonicalClusterName(cluster) === "localnet";
  if (!isLocal && !bytesEqual(clusterId(cluster), pool.clusterId)) {
    throw new Error(
      `This RPC serves an Audren pool of another Solana network than ${typeof cluster === "string" ? cluster : base58Encode(cluster)}. ` +
        "Nothing was changed; check the RPC address and try again.",
    );
  }
  return pool.clusterId;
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
export function checkCardSwap({ programId, routerProg, cardAta, dstAta, flags, maxIn, minOut }: {
  programId: string;
  routerProg: string;
  cardAta: string;
  dstAta: string;
  flags: number;
  maxIn: bigint;
  minOut: bigint;
}): void {
  if (routerProg === programId || routerProg === SYSTEM_PROGRAM_ID) {
    throw new RangeError("routerProg must be the swap program of the route. The Audren program and the System Program are refused");
  }
  if (dstAta === SYSTEM_PROGRAM_ID) throw new RangeError("dstAta is missing: the token account that gets the output of the swap");
  if (dstAta === cardAta) {
    throw new RangeError("dstAta is the card's own token account, which pays for the swap. Pass the account that gets the output");
  }
  if (!Number.isInteger(flags) || (flags & ~(CARD_FLAGS.CLOSE_CARD | CARD_FLAGS.BIND_PAYER | CARD_FLAGS.RE_SHIELD)) !== 0) {
    throw new RangeError(`The flags of a card swap are CARD_FLAGS.CLOSE_CARD, BIND_PAYER and RE_SHIELD, got ${flags}`);
  }
  if (maxIn <= 0n || maxIn > U64_MAX || minOut <= 0n || minOut > U64_MAX) {
    throw new RangeError("maxIn and minOut of a card swap must be between 1 and 2^64-1");
  }
}

/** How long an upload of a two-part proof may stay open. */
export function checkProofStateTtl(ttlSlots: bigint): void {
  if (ttlSlots < 1n || ttlSlots > MAX_PSTATE_TTL_SLOTS) {
    throw new RangeError(`ttlSlots must be between 1 and ${MAX_PSTATE_TTL_SLOTS} slots, got ${ttlSlots}. Leave it out for 600, about four minutes`);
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
