import { runExclusive } from "./named-lock";
/**
 * First-contact channel indices already handed out, per network, wallet and recipient.
 *
 * A first-contact payment can derive its encryption key and nonce from the wallet seed and a channel index.
 * Two payments sealed at one index share a key and a nonce, and whoever holds both ciphertexts (a relay that
 * withheld the first one) learns how the two payments differ. So an index is used once, by one browser:
 *
 * - Only the browser that created the seed takes indices, and only while the seed was never restored in it.
 *   It is the one place that knows every index in use. The floor is raised and read back BEFORE the payment
 *   is proven or broadcast, so a payment that timed out, was withheld or is hidden by a ledger source cannot
 *   lead to the same index again.
 * - Everywhere else (a restored seed or backup, or a wallet from before this record existed) a missing floor
 *   means "unknown", not zero, and a stored one is only a lower bound: another copy of the seed may have used
 *   higher indices in payments that no ledger shows. Such a wallet seals first contacts with fresh randomness,
 *   which cannot repeat a key and nonce whatever was sent before.
 */

interface FloorStore {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

interface OriginStore extends FloorStore {
  removeItem(key: string): void;
}

interface ChannelScope {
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

const SEED_CREATED_HERE_PREFIX = "audren_seed_created_here_v1:";

/** Records that this browser generated the wallet's seed. Call it only right after generating the seed. */
export function recordSeedCreatedHere(store: FloorStore, walletId: string): void {
  try {
    store.setItem(SEED_CREATED_HERE_PREFIX + walletId, "1");
  } catch {
    // Without the record the wallet seals first contacts with fresh randomness, which is always safe.
  }
}

/**
 * Must run before a restored seed becomes active, also when it is the seed already in use: another copy of it
 * may have made payments this browser knows nothing about. Throws when the record cannot be removed.
 */
export function forgetSeedCreatedHere(store: OriginStore, walletId: string): void {
  const key = SEED_CREATED_HERE_PREFIX + walletId;
  store.removeItem(key);
  if (store.getItem(key) !== null) {
    throw new Error("Nothing was restored. This browser could not update its record of this Vault (site storage is blocked). Allow storage for this site and try again.");
  }
}

/** True only when every seed-derived first contact of this wallet was made, and recorded, in this browser. */
export function seedCreatedHere(store: FloorStore, walletId: string): boolean {
  return store.getItem(SEED_CREATED_HERE_PREFIX + walletId) === "1";
}

/** One past the highest index this browser used for this recipient, or `null` without a record. Throws when it cannot be read. */
export function loadChannelFloor(store: FloorStore, scope: ChannelScope): number | null {
  const raw = store.getItem(floorKey(scope));
  if (raw === null) return null;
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
type FloorLock = <T>(name: string, fn: () => T | Promise<T>) => Promise<T>;

/**
 * Seals a first-contact payment without ever repeating a key and nonce (see the top of this file).
 *
 * In the browser that created the seed, `fromSeed` seals at an index at or above the stored floor, the floor
 * is moved past that index and read back, and the payment is returned only when the new floor is stored.
 * The step runs under a lock per wallet and recipient, so two tabs never take the same index. In every other
 * case `fresh` seals with new randomness.
 */
export function sealFirstContact<T>(
  store: FloorStore,
  scope: ChannelScope,
  seal: { fromSeed: (minChannelIndex: number) => T & { channelIndex: number }; fresh: () => T },
  lock: FloorLock = runExclusive,
): Promise<T> {
  return lock(`audren-channel-floor:${floorKey(scope)}`, () => {
    if (!seedCreatedHere(store, scope.walletId)) return seal.fresh();
    const floor = loadChannelFloor(store, scope) ?? 0;
    const sealed = seal.fromSeed(floor);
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
