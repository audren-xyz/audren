/**
 * First-contact channel indices already handed out, per network, wallet and recipient.
 *
 * A first-contact payment derives its encryption key and nonce from a channel index. An index is used
 * once: the floor is raised and read back BEFORE the payment is proven or broadcast, so a payment that
 * timed out, was withheld by a relay, or is hidden by a ledger source can never lead to the same index
 * (and key and nonce) being used for a different payment.
 */

export interface FloorStore {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

export interface ChannelScope {
  cluster: string;
  /** The sending wallet's owner key, hex. */
  walletId: string;
  /** The recipient's owner key, hex. */
  recipientId: string;
}

export const CHANNEL_FLOOR_PREFIX = "audren_channel_floor_v1:";

function floorKey(scope: ChannelScope): string {
  return `${CHANNEL_FLOOR_PREFIX}${scope.cluster}:${scope.walletId}:${scope.recipientId}`;
}

/** Raised when the stored floor exists but is not a number the wallet wrote: no index can be shown to be unused. */
export class ChannelFloorUnreadableError extends Error {
  constructor() {
    super(
      "Nothing was sent. The record of earlier first-contact payments to this recipient cannot be read, so the wallet cannot tell which one-time encryption slots are already used. Pay this recipient with a claim link instead.",
    );
    this.name = "ChannelFloorUnreadableError";
  }
}

/** Lowest channel index the wallet may still use for this recipient. Throws when the stored value cannot be read. */
export function loadChannelFloor(store: FloorStore, scope: ChannelScope): number {
  const raw = store.getItem(floorKey(scope));
  if (raw === null) return 0;
  if (!/^\d{1,9}$/.test(raw)) throw new ChannelFloorUnreadableError();
  return Number(raw);
}

/** Raised before anything is proven or sent when the used channel index could not be stored. */
export class ChannelFloorNotStoredError extends Error {
  constructor() {
    super(
      "Nothing was sent. This browser could not store the record that keeps a first-contact payment's encryption from being reused (site storage is full or blocked). Free up storage for this site and try again.",
    );
    this.name = "ChannelFloorNotStoredError";
  }
}

/** Runs `fn` while no other tab is taking a channel index for the same wallet and recipient. */
export type FloorLock = <T>(name: string, fn: () => T | Promise<T>) => Promise<T>;

const browserLock: FloorLock = <T,>(name: string, fn: () => T | Promise<T>): Promise<T> => {
  const locks = typeof navigator !== "undefined" ? navigator.locks : undefined;
  if (locks?.request) return locks.request(name, async () => fn()) as Promise<T>;
  return Promise.resolve().then(fn);
};

/**
 * Seals a first-contact payment at an index at or above the stored floor, then moves the floor past
 * that index and reads it back. Returns the sealed payment only when the new floor is stored. The whole
 * step runs under a lock per wallet and recipient, so two tabs never take the same index.
 */
export function sealFirstContact<T extends { channelIndex: number }>(
  store: FloorStore,
  scope: ChannelScope,
  seal: (minChannelIndex: number) => T,
  lock: FloorLock = browserLock,
): Promise<T> {
  return lock(`audren-channel-floor:${floorKey(scope)}`, () => {
    const floor = loadChannelFloor(store, scope);
    const sealed = seal(floor);
    if (!Number.isSafeInteger(sealed.channelIndex) || sealed.channelIndex < floor) {
      throw new RangeError("first-contact channel index is below the stored floor");
    }
    const next = String(sealed.channelIndex + 1);
    try {
      store.setItem(floorKey(scope), next);
    } catch {
      throw new ChannelFloorNotStoredError();
    }
    if (store.getItem(floorKey(scope)) !== next) throw new ChannelFloorNotStoredError();
    return sealed;
  });
}
