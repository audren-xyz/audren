/**
 * Slot arithmetic used for messages and sanity checks. Every "about N minutes" the wallet shows is
 * derived from this one constant: the target slot time the Audren program's own slot-denominated limits
 * are written against (`program/src/helpers.rs`: 5 slots per second, 432,000 slots per day).
 */
export const SLOT_SECONDS = 0.2;

/** Minutes that `slots` take at the target slot time, rounded up, never below one. */
export function slotsToMinutes(slots: bigint | number): number {
  const n = typeof slots === "bigint" ? Number(slots) : slots;
  return Math.max(1, Math.ceil((Math.max(0, n) * SLOT_SECONDS) / 60));
}

/** Raised when an RPC reports a slot that cannot follow from the slots this wallet has already read. */
export class ImplausibleSlotError extends Error {
  constructor() {
    super(
      "Solana RPC reported a slot that does not fit the slots this wallet read earlier, so the wallet did not use it. The payment was not sent. Try again, or use another RPC.",
    );
    this.name = "ImplausibleSlotError";
  }
}

/** Slots an honest chain can advance per second: twice the target rate. */
const MAX_SLOTS_PER_SECOND = 2 / SLOT_SECONDS;
/** Slack for commitment levels and for nodes that are a little apart. */
const SLOT_SLACK = 1_500;

/**
 * Remembers the slots a wallet session has read and refuses a slot that is implausibly far from them.
 * An expiry is computed from a slot the RPC reports; one overstated slot would otherwise tie funds up
 * for as long as the RPC cared to claim. The first slot of a session has nothing to be compared with: it
 * is taken from the RPC the user chose, which the wallet already relies on to learn what is settled.
 */
export function createSlotClock(now: () => number = () => Date.now()) {
  let base: { slot: number; atMs: number } | null = null;
  const plausible = (slot: number): boolean => {
    if (!Number.isSafeInteger(slot) || slot < 0) return false;
    if (!base) return true;
    const elapsedSeconds = Math.max(0, (now() - base.atMs) / 1000);
    return slot <= base.slot + Math.ceil(elapsedSeconds * MAX_SLOTS_PER_SECOND) + SLOT_SLACK && slot + SLOT_SLACK >= base.slot;
  };
  return {
    /** Records a slot read by the way (for example the context slot of an account read). An implausible one is ignored. */
    observe(slot: number): void {
      if (plausible(slot) && (!base || slot >= base.slot)) base = { slot, atMs: now() };
    },
    /** Returns `slot` when it fits the slots read so far (and records it); throws `ImplausibleSlotError` otherwise. */
    accept(slot: number): number {
      if (!plausible(slot)) throw new ImplausibleSlotError();
      if (!base || slot >= base.slot) base = { slot, atMs: now() };
      return slot;
    },
  };
}
