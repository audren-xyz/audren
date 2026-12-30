/** Helpers for the SDK's own modules. `index.ts` does not export them. */

import { SYSTEM_PROGRAM_ID } from "./constants.js";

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
