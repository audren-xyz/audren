/**
 * Per-wallet view of a storage.
 *
 * Everything a wallet records about its own activity (contact channels, Card counters, claim links,
 * receipts, pending swap tickets) is kept under the wallet that produced it. A browser that restores
 * another seed therefore starts with none of the previous wallet's records, and gets its own back when
 * the first seed is restored again. Record names still carry the network where they are network-specific.
 */

import type { ListStore } from "./stored-list";

interface ScopeBase {
  readonly length: number;
  key(index: number): string | null;
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
  /** Present on the sealed vault storage: the backing-store key of an entry. */
  storedKeyFor?(name: string): string;
  /** Present on sealed vault storage: true when ciphertext exists on disk even if unreadable. */
  hasEntry?(name: string): boolean;
  rawEntry?(name: string): string | null;
}

export interface WalletStorage extends Storage {
  /** Backing-store key of this wallet's entry `name`, for matching cross-tab `storage` events. */
  storedKeyFor(name: string): string;
  /** True when a backing-store entry exists for this wallet's `name` (distinguishes absent vs unreadable). */
  hasEntry(name: string): boolean;
  /** What the backing store holds for this wallet's `name`, also when it does not open. */
  rawEntry(name: string): string | null;
}

const WALLET_SCOPE_PREFIX = "audren_wallet_v2:";

const WALLET_ID = /^[0-9a-f]{64}$/;

/** The name under which the base storage keeps entry `name` of wallet `walletId`. */
export function walletEntryName(walletId: string, name: string): string {
  if (!WALLET_ID.test(walletId)) throw new RangeError("wallet id must be the owner key in lowercase hex");
  return `${WALLET_SCOPE_PREFIX}${walletId}:${name}`;
}

/**
 * One wallet's entries of a store that is always there: the sealed vault while it is open, else the memory of this tab.
 * The names are those of `walletScopedStorage`.
 */
export function walletRecordStore(base: ListStore, walletId: string): ListStore {
  const prefix = walletEntryName(walletId, "");
  return {
    getItem: (name) => base.getItem(prefix + name),
    setItem: (name, value) => base.setItem(prefix + name, value),
    removeItem: (name) => base.removeItem(prefix + name),
    rawEntry: (name) => (base.rawEntry ? base.rawEntry(prefix + name) : base.getItem(prefix + name)),
  };
}

/** The view of `base` that holds only the records of the wallet `walletId` (its owner key, lowercase hex). */
export function walletScopedStorage(base: ScopeBase, walletId: string): WalletStorage {
  const prefix = walletEntryName(walletId, "");
  const names = (): string[] => {
    const out: string[] = [];
    for (let i = 0; i < base.length; i++) {
      const k = base.key(i);
      if (k !== null && k.startsWith(prefix)) out.push(k.slice(prefix.length));
    }
    return out;
  };
  const api = {
    get length(): number {
      return names().length;
    },
    key: (index: number): string | null => names()[index] ?? null,
    getItem: (name: string): string | null => base.getItem(prefix + name),
    setItem: (name: string, value: string): void => base.setItem(prefix + name, value),
    removeItem: (name: string): void => base.removeItem(prefix + name),
    clear(): void {
      for (const name of names()) base.removeItem(prefix + name);
    },
    storedKeyFor: (name: string): string => (base.storedKeyFor ? base.storedKeyFor(prefix + name) : prefix + name),
    hasEntry: (name: string): boolean => (base.hasEntry ? base.hasEntry(prefix + name) : base.getItem(prefix + name) !== null),
    rawEntry: (name: string): string | null => (base.rawEntry ? base.rawEntry(prefix + name) : base.getItem(prefix + name)),
  };
  return api as WalletStorage;
}
