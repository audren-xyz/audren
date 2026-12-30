import {
  SEED_STORAGE_KEY,
  WRAPPED_STORAGE_KEY_NAME,
  hydrateVaultSeedExclusive,
  openSealedVault,
  persistVaultSeed,
  resetSealedVault,
  type BackingStorage,
  type DeviceKeyStore,
  type ExclusiveRunner,
  type PassphraseChange,
  type SealedStorage,
  type SealedVault,
  type VaultInput,
} from "./sealed-storage";
import { createSessionRecordStore } from "./settlement";
import type { ListStore } from "./stored-list";
import { runExclusive } from "./named-lock";

/**
 * Browser wiring for the sealed vault: `localStorage` holds ciphertext, IndexedDB holds the
 * non-extractable device key. The opened vault is a per-tab singleton; until it is open, and whenever
 * it cannot be opened, `getVaultStorage()` is `null` and the wallet keeps its state in memory only.
 */

const DB_NAME = "audren-vault";
const STORE_NAME = "keys";
const DEVICE_KEY_ID = "device-key-v1";
const ACCEPTED_KEYS_ID = "accepted-storage-keys-v1";
const OPEN_LOCK_NAME = "audren-vault-open-v1";

function browserBacking(): BackingStorage | null {
  if (typeof window === "undefined") return null;
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

function browserSubtle(): SubtleCrypto | null {
  return typeof globalThis.crypto !== "undefined" && globalThis.crypto.subtle ? globalThis.crypto.subtle : null;
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(STORE_NAME)) req.result.createObjectStore(STORE_NAME);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("IndexedDB open failed"));
    req.onblocked = () => reject(new Error("IndexedDB open blocked"));
  });
}

async function readEntry<T>(id: string): Promise<T | null> {
  const db = await openDb();
  try {
    return await new Promise<T | null>((resolve, reject) => {
      const req = db.transaction(STORE_NAME, "readonly").objectStore(STORE_NAME).get(id);
      req.onsuccess = () => resolve((req.result as T | undefined) ?? null);
      req.onerror = () => reject(req.error ?? new Error("IndexedDB read failed"));
    });
  } finally {
    db.close();
  }
}

async function writeEntry(id: string, value: unknown): Promise<void> {
  const db = await openDb();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readwrite");
      tx.objectStore(STORE_NAME).put(value, id);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("IndexedDB write failed"));
      tx.onabort = () => reject(tx.error ?? new Error("IndexedDB write aborted"));
    });
  } finally {
    db.close();
  }
}

function browserDeviceKeys(): DeviceKeyStore | null {
  try {
    // A browser that blocks site storage may refuse even to name it.
    if (!globalThis.indexedDB) return null;
  } catch {
    return null;
  }
  return {
    get: () => readEntry<CryptoKey>(DEVICE_KEY_ID),
    put: (key) => writeEntry(DEVICE_KEY_ID, key),
    async getAcceptedKeys() {
      const ids = await readEntry<unknown>(ACCEPTED_KEYS_ID);
      return Array.isArray(ids) && ids.every((id) => typeof id === "string") ? (ids as string[]) : null;
    },
    putAcceptedKeys: (ids) => writeEntry(ACCEPTED_KEYS_ID, ids),
  };
}

/**
 * One lock for everything that reads and then writes the key record or the seed slot, so tabs opened
 * together agree on one key hierarchy and one seed. Without the Web Locks API the work runs directly.
 */
const exclusive: ExclusiveRunner = <T,>(fn: () => T | Promise<T>): Promise<T> => {
  if (typeof navigator !== "undefined" && navigator.locks?.request) {
    return navigator.locks.request(OPEN_LOCK_NAME, async () => fn()) as Promise<T>;
  }
  return Promise.resolve().then(fn);
};

function deps(): VaultInput {
  return { backing: browserBacking(), deviceKeys: browserDeviceKeys(), subtle: browserSubtle(), lock: exclusive };
}

let current: SealedVault | null = null;
let opening: Promise<SealedVault> | null = null;

export type VaultStorageStatus = SealedVault["status"];

function settle(work: Promise<SealedVault>): Promise<SealedVault> {
  return work
    .catch((): SealedVault => ({ status: "unavailable" }))
    .then((vault) => {
      current = vault;
      return vault;
    });
}

/** Opens the vault once per tab. Never rejects. A vault with a passphrase stays closed until `unlockVaultStorage`. */
export function openVaultStorage(): Promise<SealedVault> {
  if (!opening) opening = settle(Promise.resolve().then(() => openSealedVault(deps())));
  return opening;
}

type VaultUnlock = "opened" | "wrong_passphrase" | "unreadable";

/** Opens a passphrase-locked vault. Changes nothing unless the passphrase opens the stored data. */
export async function unlockVaultStorage(passphrase: string): Promise<VaultUnlock> {
  const vault = await openVaultStorage();
  if (vault.status === "ready") return "opened";
  if (vault.status !== "passphrase_required") return "unreadable";
  const res = await vault.unlock(passphrase);
  if (!res.ok) return res.reason;
  current = res.vault;
  opening = Promise.resolve(res.vault);
  return "opened";
}

/** Replaces a vault that can no longer be opened with an empty one. Explicit user action only. */
export function resetVaultStorage(): Promise<SealedVault> {
  opening = settle(Promise.resolve().then(() => resetSealedVault(deps())));
  return opening;
}

/**
 * Loads the wallet seed from the open vault, or creates and stores one, inside the same lock that
 * guards key creation. With no open vault the seed lives in memory only.
 */
export function hydrateSeedFromVault(newSeedHex: () => string): Promise<{ seedHex: string; persisted: boolean; unreadable?: true }> {
  return hydrateVaultSeedExclusive(exclusive, getVaultStorage, newSeedHex);
}

/**
 * Stores a restored seed in the open vault, inside the same lock, and reports whether it will be there on
 * the next visit. A vault that was sealed again elsewhere no longer keeps what this tab writes.
 */
export function storeSeedInVault(seedHex: string): Promise<boolean> {
  return exclusive(() => {
    const storage = getVaultStorage();
    return storage !== null && storage.isCurrent() && persistVaultSeed(storage, seedHex);
  });
}

/** The sealed storage, or `null` while the vault is not open. All wallet persistence goes through this. */
export function getVaultStorage(): SealedStorage | null {
  return current?.status === "ready" ? current.storage : null;
}

const sessionRecords = createSessionRecordStore();
const currentRecords = (): ListStore => getVaultStorage() ?? sessionRecords;
/** Delegates every call to the storage that is current at that moment, so a holder never keeps a replaced one. */
const liveRecords: ListStore = {
  getItem: (key) => currentRecords().getItem(key),
  setItem: (key, value) => currentRecords().setItem(key, value),
  removeItem: (key) => currentRecords().removeItem(key),
  rawEntry: (key) => (getVaultStorage() ? getVaultStorage()!.rawEntry(key) : sessionRecords.getItem(key)),
};

/**
 * Where records that guard against paying twice or reusing a one-time value are kept: the sealed vault
 * when it is open, otherwise a store that lives as long as this tab (the same lifetime as an in-memory
 * seed). The returned object can be held: each call reaches whichever storage is current then.
 */
export function getRecordStore(): ListStore {
  return liveRecords;
}

/** Raised when a guarded write finds that this tab's vault was sealed again under another key elsewhere. */
class VaultReplacedError extends Error {
  constructor() {
    super(
      "This wallet's stored data was replaced in another tab: its passphrase lock was changed, or it was reset. This tab can no longer record what it sends, so it stopped here. Reload this page.",
    );
    this.name = "VaultReplacedError";
  }
}

/**
 * Runs a read-modify-write of a record that guards against paying twice (an unresolved payment, a Card
 * tap counter) or against losing money (the key of a temporary signer that
 * is about to be funded): alone among the holders of `name`, and never while the vault is being sealed
 * again under a new key. The vault lock is held shared here and exclusive by a passphrase change, so a
 * write either precedes the change and is carried over, or follows it and is refused here when this tab
 * still holds the replaced key.
 */
export function guardedVaultWrite<T>(name: string, fn: () => T | Promise<T>): Promise<T> {
  const vault = current;
  if (vault?.status !== "ready") return runExclusive(name, fn);
  const guarded = async (): Promise<T> => {
    if (!vault.storage.isCurrent()) throw new VaultReplacedError();
    return runExclusive(name, fn);
  };
  if (typeof navigator !== "undefined" && navigator.locks?.request) {
    return navigator.locks.request(OPEN_LOCK_NAME, { mode: "shared" }, guarded) as Promise<T>;
  }
  return guarded();
}

/** Whether the open vault requires a passphrase. */
export function vaultPassphraseSet(): boolean {
  return current?.status === "ready" && current.passphraseSet;
}

/** Sets, changes (`next` given) or removes (`next` null) the passphrase of the open vault. */
export async function changeVaultPassphrase(next: string | null, currentPassphrase?: string): Promise<PassphraseChange> {
  if (current?.status !== "ready") return { ok: false, reason: "not_stored" };
  return current.setPassphrase(next, currentPassphrase);
}

/** True when a cross-tab `storage` event concerns the sealed entry called `name`. */
function isVaultStorageEventFor(event: StorageEvent, name: string): boolean {
  const storage = getVaultStorage();
  return Boolean(storage && event.key !== null && event.key === storage.storedKeyFor(name));
}

/**
 * Calls `onReplaced` when another tab replaces what this tab's wallet was loaded from: the vault's key
 * record (a passphrase was set, changed or removed, or the vault was reset) or the stored seed. The
 * tab's in-memory wallet is then no longer the stored one, and the caller reloads the page.
 *
 * The first creation of a key record, and a seed slot that still holds the seed this tab loaded, are not
 * replacements: tabs opened together on a first visit agree on both without reloading each other.
 */
export function watchVaultIdentity(params: {
  mode: string;
  target: Pick<Window, "addEventListener" | "removeEventListener"> | null;
  /** The seed this tab loaded from storage, or `null` when it holds none from storage. */
  loadedSeedHex: () => string | null;
  onReplaced: () => void;
}): () => void {
  const { target } = params;
  if (!target || params.mode === "sandbox") return () => {};
  const listener = (event: Event) => {
    const e = event as StorageEvent;
    if (e.key === WRAPPED_STORAGE_KEY_NAME) {
      if (e.oldValue !== null && e.oldValue !== e.newValue) params.onReplaced();
      return;
    }
    if (!isVaultStorageEventFor(e, SEED_STORAGE_KEY)) return;
    const loaded = params.loadedSeedHex();
    if (loaded !== null && getVaultStorage()?.getItem(SEED_STORAGE_KEY) !== loaded) params.onReplaced();
  };
  target.addEventListener("storage", listener);
  return () => target.removeEventListener("storage", listener);
}

/**
 * Follows changes that another tab makes to one sealed entry. Sandbox mode never touches browser
 * storage, so in that mode nothing is registered and the returned function does nothing.
 */
export function watchVaultEntry(params: {
  mode: string;
  target: Pick<Window, "addEventListener" | "removeEventListener"> | null;
  name: string;
  onChange: () => void;
}): () => void {
  const { target } = params;
  if (!target || params.mode === "sandbox") return () => {};
  const listener = (event: Event) => {
    if (isVaultStorageEventFor(event as StorageEvent, params.name)) params.onChange();
  };
  target.addEventListener("storage", listener);
  return () => target.removeEventListener("storage", listener);
}
