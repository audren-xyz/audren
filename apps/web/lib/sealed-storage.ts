import {
  bytesToHex,
  chacha20Poly1305DecryptDetached,
  chacha20Poly1305EncryptDetached,
  hkdfSha256,
} from "@audren-xyz/sdk";

/**
 * Wallet data at rest.
 *
 * Everything the wallet keeps in the browser (the recovery seed, claim links, contact channels, temporary
 * signer keys, counters) is written through `SealedStorage`: a synchronous `Storage` whose backing store
 * only ever receives ciphertext under blinded key names. The 32-byte storage key exists in memory only;
 * its persisted copy is wrapped by a non-extractable WebCrypto key held in IndexedDB.
 *
 * What that achieves: no wallet secret sits in plain page storage, and a script or extension that only
 * reads `localStorage` gets ciphertext. What it does not achieve: the browser keeps the device key in
 * its profile, so someone who can read the browser profile on disk can recover the storage key, and
 * code running inside this site's origin can use the keys exactly as the wallet does.
 *
 * A user who wants more can set a passphrase. Setting, changing or removing it creates a NEW storage
 * key, seals every entry again under that key, deletes the entries of the previous key, and stops
 * accepting the previous key (the list of accepted keys lives with the device key, not with the
 * ciphertext). A key record saved earlier therefore opens nothing afterwards, and neither does an
 * earlier copy of the whole ciphertext store written back into this browser. The new key is wrapped under a key derived
 * from the passphrase (`VAULT_PASSPHRASE_KDF`) and then under the device key.
 *
 * What the passphrase achieves: the data written while it is set does not open without it. Its limits: a
 * copy of the browser profile allows unlimited offline guessing, so a weak passphrase gives little; and
 * whatever was stored BEFORE the passphrase was set stays readable. That is not only so in an earlier copy
 * of the profile: the browser's storage files are append-only logs that keep replaced and deleted values
 * until it compacts them, which no page can bring about. A seed is therefore protected only when it was
 * stored for the first time after the passphrase was set (`PASSPHRASE_LIMIT_NOTE`).
 */

/** What every text about the passphrase has to say about a seed that is older than the passphrase. */
export const PASSPHRASE_LIMIT_NOTE =
  "It does not fully protect a seed this browser stored before the passphrase was set: the browser’s files, and earlier copies of them, can still hold the old data. For full protection, set the passphrase first, then restore a different seed here and move your funds to it.";

export interface BackingStorage {
  readonly length: number;
  key(index: number): string | null;
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export interface SealedStorage extends Storage {
  /** Backing-store key under which `name` is kept, for matching cross-tab `storage` events. */
  storedKeyFor(name: string): string;
  /** Backing-store keys of sealed entries this storage key cannot open (written under another key). */
  foreignEntries(): string[];
  /** True when the backing store holds something under `name`'s key, whether or not it opens. */
  hasEntry(name: string): boolean;
  /**
   * What the backing store holds under `name`'s key, still sealed. `null` once the vault was sealed again under another
   * key: nothing opens here then, and that is no damage.
   */
  rawEntry(name: string): string | null;
  /**
   * False once the vault was sealed again under another key (a passphrase change or a reset, in this tab
   * or another): what this object writes from then on is read by nobody.
   */
  isCurrent(): boolean;
}

export const SEALED_ENTRY_PREFIX = "audren.sealed.";
export const WRAPPED_STORAGE_KEY_NAME = "audren.vault.wrapped-key.v1";

const NONCE_LEN = 12;
const TAG_LEN = 16;
const utf8 = (s: string) => new TextEncoder().encode(s);

function toB64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromB64(text: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) return null;
  try {
    const bin = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function randomBytes(len: number): Uint8Array {
  const b = new Uint8Array(len);
  globalThis.crypto.getRandomValues(b);
  return b;
}

function seal(key: Uint8Array, aad: string, plaintext: Uint8Array): string {
  const nonce = randomBytes(NONCE_LEN);
  const { ciphertext, tag } = chacha20Poly1305EncryptDetached(key, nonce, utf8(aad), plaintext);
  const out = new Uint8Array(NONCE_LEN + ciphertext.length + TAG_LEN);
  out.set(nonce, 0);
  out.set(ciphertext, NONCE_LEN);
  out.set(tag, NONCE_LEN + ciphertext.length);
  return toB64(out);
}

function open(key: Uint8Array, aad: string, sealed: string): Uint8Array | null {
  const raw = fromB64(sealed);
  if (!raw || raw.length < NONCE_LEN + TAG_LEN) return null;
  return chacha20Poly1305DecryptDetached(
    key,
    raw.subarray(0, NONCE_LEN),
    utf8(aad),
    raw.subarray(NONCE_LEN, raw.length - TAG_LEN),
    raw.subarray(raw.length - TAG_LEN),
  );
}

/** The parts of a sealed entry, `v1.<name>.<value>`, or null for anything else. */
function sealedParts(raw: string | null): string[] | null {
  const parts = raw?.split(".") ?? [];
  return parts.length === 3 && parts[0] === "v1" ? parts : null;
}

/**
 * Builds the sealed view over `backing`.
 *
 * Each entry is stored as `v1.<sealed name>.<sealed value>` under `audren.sealed.<keyed hash of name>`.
 * Name and value are authenticated against the stored key, so an entry moved, swapped or edited in the
 * backing store reads as absent. There is no plaintext read path: a value that does not open is `null`.
 */
export function createSealedStorage(backing: BackingStorage, storageKey32: Uint8Array): SealedStorage {
  if (storageKey32.length !== 32) throw new RangeError("storage key must be 32 bytes");
  const encKey = hkdfSha256(storageKey32, undefined, utf8("audren-sealed-storage/v1/encrypt"), 32);
  const idKey = hkdfSha256(storageKey32, undefined, utf8("audren-sealed-storage/v1/name"), 32);
  const idCache = new Map<string, string>();
  const nameCache = new Map<string, string | null>();

  const storedKeyFor = (name: string): string => {
    let id = idCache.get(name);
    if (!id) {
      id = `${SEALED_ENTRY_PREFIX}${bytesToHex(hkdfSha256(idKey, undefined, utf8(name), 16))}`;
      idCache.set(name, id);
    }
    return id;
  };

  const nameOf = (storedKey: string): string | null => {
    if (nameCache.has(storedKey)) return nameCache.get(storedKey) ?? null;
    let name: string | null = null;
    const raw = backing.getItem(storedKey);
    const parts = sealedParts(raw);
    if (parts) {
      const opened = open(encKey, `name|${storedKey}`, parts[1]);
      const candidate = opened ? new TextDecoder().decode(opened) : null;
      // A name is only accepted at the stored key derived from it.
      if (candidate !== null && storedKeyFor(candidate) === storedKey) name = candidate;
    }
    if (raw !== null) nameCache.set(storedKey, name);
    return name;
  };

  const names = (): string[] => {
    const out: string[] = [];
    for (let i = 0; i < backing.length; i++) {
      const k = backing.key(i);
      if (!k || !k.startsWith(SEALED_ENTRY_PREFIX)) continue;
      const name = nameOf(k);
      if (name !== null) out.push(name);
    }
    return out;
  };

  const api = {
    get length(): number {
      return names().length;
    },
    key(index: number): string | null {
      return names()[index] ?? null;
    },
    getItem(name: string): string | null {
      const storedKey = storedKeyFor(name);
      const raw = backing.getItem(storedKey);
      if (raw === null) return null;
      const parts = sealedParts(raw);
      if (!parts) return null;
      const opened = open(encKey, `value|${storedKey}`, parts[2]);
      return opened ? new TextDecoder().decode(opened) : null;
    },
    setItem(name: string, value: string): void {
      const storedKey = storedKeyFor(name);
      const sealedName = seal(encKey, `name|${storedKey}`, utf8(name));
      const sealedValue = seal(encKey, `value|${storedKey}`, utf8(String(value)));
      backing.setItem(storedKey, `v1.${sealedName}.${sealedValue}`);
      nameCache.set(storedKey, name);
    },
    removeItem(name: string): void {
      const storedKey = storedKeyFor(name);
      backing.removeItem(storedKey);
      nameCache.delete(storedKey);
    },
    clear(): void {
      for (const name of names()) api.removeItem(name);
    },
    storedKeyFor,
    hasEntry: (name: string): boolean => backing.getItem(storedKeyFor(name)) !== null,
    rawEntry: (name: string): string | null => (api.isCurrent() ? backing.getItem(storedKeyFor(name)) : null),
    isCurrent: (): boolean => api.getItem(LOCK_POLICY_ENTRY) !== null,
    foreignEntries(): string[] {
      const out: string[] = [];
      for (let i = 0; i < backing.length; i++) {
        const k = backing.key(i);
        // An entry that is not even in the sealed form is damaged, not foreign: it stays for `rawEntry`.
        if (k && k.startsWith(SEALED_ENTRY_PREFIX) && nameOf(k) === null && sealedParts(backing.getItem(k))) out.push(k);
      }
      return out;
    },
  };
  return api as SealedStorage;
}

// =============================================================================
// Key hierarchy: device key (non-extractable, IndexedDB) wraps the storage key;
// an optional passphrase wraps it a second time
// =============================================================================

export interface DeviceKeyStore {
  /** Returns the device key, or `null` when none has been created. Rejects when the store cannot be read. */
  get(): Promise<CryptoKey | null>;
  put(key: CryptoKey): Promise<void>;
  /**
   * Ids (`storageKeyId`) of the storage keys this browser accepts: one, or two while a passphrase change
   * is in progress. Kept next to the device key, outside the store that holds the ciphertext, so that
   * writing an earlier copy of that store back does not bring an earlier key back into use.
   */
  getAcceptedKeys(): Promise<string[] | null>;
  putAcceptedKeys(ids: string[]): Promise<void>;
}

/** Public identifier of a storage key. It reveals nothing usable about the key. */
export function storageKeyId(storageKey32: Uint8Array): string {
  return bytesToHex(hkdfSha256(storageKey32, undefined, utf8("audren-sealed-storage/v1/key-id"), 16));
}

/** Runs `fn` while no other tab of this browser profile is inside the same lock. */
export type ExclusiveRunner = <T>(fn: () => T | Promise<T>) => Promise<T>;

const runDirectly: ExclusiveRunner = async (fn) => fn();

/** The only place the passphrase key derivation is defined. */
export const VAULT_PASSPHRASE_KDF = {
  name: "PBKDF2",
  hash: "SHA-256",
  iterations: 600_000,
  saltBytes: 16,
} as const;
export const MIN_VAULT_PASSPHRASE_LENGTH = 8;
/** Upper bound accepted when reading a stored iteration count, so a tampered record cannot stall the page. */
const MAX_STORED_KDF_ITERATIONS = 10_000_000;

/**
 * Sealed entry that states how this storage key is meant to be wrapped. A vault only opens when the
 * wrapped key record that produced the key agrees with it, so a device-only record never opens a vault
 * whose own data says a passphrase is required.
 */
export const LOCK_POLICY_ENTRY = "audren.vault.lock-policy";
type LockPolicy = "device" | "passphrase";

export type PassphraseChange =
  | { ok: true }
  | {
      ok: false;
      /** `changed_elsewhere`: another tab replaced the vault key since this tab opened it; nothing was written. */
      reason: "wrong_passphrase" | "too_short" | "not_stored" | "changed_elsewhere";
    };

export interface ReadyVault {
  status: "ready";
  /** The sealed storage under the current key. Read it each time: a passphrase change replaces it. */
  readonly storage: SealedStorage;
  /** True while the stored key record requires a passphrase. */
  readonly passphraseSet: boolean;
  /**
   * Sets, changes or removes the passphrase. `next` is the new passphrase, or `null` to remove it.
   * While a passphrase is set, `current` must be that passphrase. Every entry is sealed again under a
   * new storage key and the previous key's entries are deleted. Nothing is changed unless every check
   * and every write succeeds.
   */
  setPassphrase(next: string | null, current?: string): Promise<PassphraseChange>;
}

export type UnlockResult =
  | { ok: true; vault: ReadyVault }
  /** `unreadable`: the passphrase may be right, but the stored data does not belong to the key it opens. */
  | { ok: false; reason: "wrong_passphrase" | "unreadable" };

export type SealedVault =
  | ReadyVault
  /** The vault is locked with a passphrase. `unlock` opens it; a wrong passphrase changes nothing. */
  | { status: "passphrase_required"; unlock(passphrase: string): Promise<UnlockResult> }
  /** WebCrypto, IndexedDB or browser storage cannot be used. The wallet runs from memory only. */
  | { status: "unavailable" }
  /**
   * Sealed data exists but the stored key record does not open it: the record or the device key is
   * missing or damaged, or the record belongs to an earlier key. Nothing is overwritten; the wallet runs
   * from memory only.
   */
  | { status: "locked" };

export interface VaultInput {
  backing: BackingStorage | null;
  deviceKeys: DeviceKeyStore | null;
  subtle: SubtleCrypto | null;
  /** Cross-tab lock around every read-modify-write of the key record. Defaults to running directly. */
  lock?: ExclusiveRunner;
}

interface VaultDeps {
  backing: BackingStorage;
  deviceKeys: DeviceKeyStore;
  subtle: SubtleCrypto;
  lock: ExclusiveRunner;
}

function hasSealedEntries(backing: BackingStorage): boolean {
  for (let i = 0; i < backing.length; i++) {
    if (backing.key(i)?.startsWith(SEALED_ENTRY_PREFIX)) return true;
  }
  return false;
}

async function aesSeal(subtle: SubtleCrypto, key: CryptoKey, plaintext: Uint8Array): Promise<Uint8Array> {
  const iv = randomBytes(12);
  const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: iv as BufferSource }, key, plaintext as BufferSource));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv, 0);
  out.set(ct, iv.length);
  return out;
}

async function aesOpen(subtle: SubtleCrypto, key: CryptoKey, sealed: Uint8Array): Promise<Uint8Array | null> {
  if (sealed.length < 12 + 16) return null;
  try {
    return new Uint8Array(
      await subtle.decrypt({ name: "AES-GCM", iv: sealed.subarray(0, 12) as BufferSource }, key, sealed.subarray(12) as BufferSource),
    );
  } catch {
    return null;
  }
}

async function passphraseKey(subtle: SubtleCrypto, passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const material = await subtle.importKey("raw", utf8(passphrase.normalize("NFKC")) as BufferSource, VAULT_PASSPHRASE_KDF.name, false, [
    "deriveKey",
  ]);
  return subtle.deriveKey(
    { name: VAULT_PASSPHRASE_KDF.name, hash: VAULT_PASSPHRASE_KDF.hash, salt: salt as BufferSource, iterations },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Stored forms of the wrapped storage key:
 * - `d1.<device-wrapped key>`: opens with the device key alone.
 * - `p1.<iterations>.<salt>.<passphrase-wrapped(device-wrapped key)>`: needs the passphrase and the device key.
 */
type WrappedRecord =
  | { lock: "device"; inner: Uint8Array }
  | { lock: "passphrase"; iterations: number; salt: Uint8Array; outer: Uint8Array };

function parseWrapped(value: string): WrappedRecord | null {
  const parts = value.split(".");
  if (parts[0] === "d1" && parts.length === 2) {
    const inner = fromB64(parts[1]);
    return inner ? { lock: "device", inner } : null;
  }
  if (parts[0] === "p1" && parts.length === 4 && /^\d{1,8}$/.test(parts[1])) {
    const iterations = Number(parts[1]);
    const salt = fromB64(parts[2]);
    const outer = fromB64(parts[3]);
    if (!salt || !outer || salt.length !== VAULT_PASSPHRASE_KDF.saltBytes) return null;
    if (iterations < VAULT_PASSPHRASE_KDF.iterations || iterations > MAX_STORED_KDF_ITERATIONS) return null;
    return { lock: "passphrase", iterations, salt, outer };
  }
  return null;
}

function storedRecord(deps: VaultDeps): WrappedRecord | null {
  const raw = deps.backing.getItem(WRAPPED_STORAGE_KEY_NAME);
  return raw === null ? null : parseWrapped(raw);
}

async function openInner(deps: VaultDeps, deviceKey: CryptoKey, inner: Uint8Array): Promise<Uint8Array | null> {
  const storageKey = await aesOpen(deps.subtle, deviceKey, inner);
  return storageKey && storageKey.length === 32 ? storageKey : null;
}

/** The storage key the stored record wraps, or `null` when the record (with `passphrase`, if it needs one) does not open. */
async function unwrapStored(deps: VaultDeps, deviceKey: CryptoKey, record: WrappedRecord, passphrase: string): Promise<Uint8Array | null> {
  if (record.lock === "device") return openInner(deps, deviceKey, record.inner);
  const key = await passphraseKey(deps.subtle, passphrase, record.salt, record.iterations);
  const inner = await aesOpen(deps.subtle, key, record.outer);
  return inner ? openInner(deps, deviceKey, inner) : null;
}

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((v, i) => v === b[i]);

/**
 * Admits a storage key that a wrapped record of kind `lock` produced. The key is accepted only when
 * - this browser's device key store lists it as a current key, so a key record (and entries) from an
 *   earlier copy of the storage does not open after the key was replaced; and
 * - the vault's own sealed policy entry names the same kind of record, so a device-only record never
 *   opens a vault whose data says a passphrase is required. An empty vault gets the entry written.
 * Entries the accepted key cannot open are what an interrupted passphrase change left behind and are
 * removed, and the accepted list is brought back to this one key.
 */
async function admit(deps: VaultDeps, deviceKey: CryptoKey, storageKey: Uint8Array, lock: LockPolicy): Promise<ReadyVault | null> {
  const id = storageKeyId(storageKey);
  const accepted = await deps.deviceKeys.getAcceptedKeys();
  if (!accepted || !accepted.includes(id)) return null;
  const storage = createSealedStorage(deps.backing, storageKey);
  const policy = storage.getItem(LOCK_POLICY_ENTRY);
  if (policy === null) {
    if (hasSealedEntries(deps.backing)) return null;
    storage.setItem(LOCK_POLICY_ENTRY, lock);
    if (storage.getItem(LOCK_POLICY_ENTRY) !== lock) return null;
  } else if (policy !== lock) {
    return null;
  }
  if (accepted.length !== 1) await deps.deviceKeys.putAcceptedKeys([id]);
  for (const stale of storage.foreignEntries()) deps.backing.removeItem(stale);
  return readyVault(deps, deviceKey, storageKey, storage);
}

function readyVault(deps: VaultDeps, deviceKey: CryptoKey, firstKey: Uint8Array, firstStorage: SealedStorage): ReadyVault {
  let storageKey = firstKey;
  let storage = firstStorage;
  const writeRecord = (value: string): boolean => {
    try {
      deps.backing.setItem(WRAPPED_STORAGE_KEY_NAME, value);
      return deps.backing.getItem(WRAPPED_STORAGE_KEY_NAME) === value;
    } catch {
      return false;
    }
  };
  return {
    status: "ready",
    get storage(): SealedStorage {
      return storage;
    },
    get passphraseSet(): boolean {
      return storedRecord(deps)?.lock === "passphrase";
    },
    setPassphrase(next, current) {
      return deps.lock(async (): Promise<PassphraseChange> => {
        const record = storedRecord(deps);
        if (!record) return { ok: false, reason: "changed_elsewhere" };
        const wrappedNow = await unwrapStored(deps, deviceKey, record, current ?? "");
        if (!wrappedNow) {
          // A tab that opened the vault before a passphrase was set has no passphrase to offer.
          return { ok: false, reason: record.lock === "passphrase" && current !== undefined ? "wrong_passphrase" : "changed_elsewhere" };
        }
        if (!sameBytes(wrappedNow, storageKey)) return { ok: false, reason: "changed_elsewhere" };
        if (next !== null && next.normalize("NFKC").length < MIN_VAULT_PASSPHRASE_LENGTH) return { ok: false, reason: "too_short" };

        const nextKey = randomBytes(32);
        const nextStorage = createSealedStorage(deps.backing, nextKey);
        const nextPolicy: LockPolicy = next === null ? "device" : "passphrase";
        const inner = await aesSeal(deps.subtle, deviceKey, nextKey);
        let wrapped = `d1.${toB64(inner)}`;
        if (next !== null) {
          const salt = randomBytes(VAULT_PASSPHRASE_KDF.saltBytes);
          const key = await passphraseKey(deps.subtle, next, salt, VAULT_PASSPHRASE_KDF.iterations);
          wrapped = `p1.${VAULT_PASSPHRASE_KDF.iterations}.${toB64(salt)}.${toB64(await aesSeal(deps.subtle, key, inner))}`;
        }
        const written: string[] = [];
        const undo = async (): Promise<PassphraseChange> => {
          for (const name of written) nextStorage.removeItem(name);
          await deps.deviceKeys.putAcceptedKeys([storageKeyId(storageKey)]).catch(() => {});
          return { ok: false, reason: "not_stored" };
        };
        // Until the change is complete both keys are accepted, so stopping at any point leaves a vault that opens.
        try {
          await deps.deviceKeys.putAcceptedKeys([storageKeyId(storageKey), storageKeyId(nextKey)]);
        } catch {
          return { ok: false, reason: "not_stored" };
        }
        // From here to the switch nothing is awaited: a value this page writes while the passphrase key is being
        // derived is in the copy, and none can be written between the copy and the switch and then be deleted.
        const names: string[] = [];
        for (let i = 0; i < storage.length; i++) {
          const name = storage.key(i);
          if (name !== null && name !== LOCK_POLICY_ENTRY) names.push(name);
        }
        const previousKeys = [...names, LOCK_POLICY_ENTRY].map((name) => storage.storedKeyFor(name));
        try {
          for (const name of [...names, LOCK_POLICY_ENTRY]) {
            const value = name === LOCK_POLICY_ENTRY ? nextPolicy : storage.getItem(name);
            if (value === null) continue;
            written.push(name);
            nextStorage.setItem(name, value);
            if (nextStorage.getItem(name) !== value) return undo();
          }
        } catch {
          return undo();
        }
        // The record is the switch: before it is written the previous key is in force and the new entries
        // are removed again; after it, the previous key is no longer accepted and its entries are deleted.
        if (!writeRecord(wrapped)) return undo();
        storageKey = nextKey;
        storage = nextStorage;
        for (const k of previousKeys) deps.backing.removeItem(k);
        await deps.deviceKeys.putAcceptedKeys([storageKeyId(nextKey)]).catch(() => {});
        return { ok: true };
      });
    },
  };
}

async function createKeys(deps: VaultDeps, existingDeviceKey: CryptoKey | null): Promise<SealedVault> {
  let deviceKey = existingDeviceKey;
  if (!deviceKey) {
    deviceKey = (await deps.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"])) as CryptoKey;
    await deps.deviceKeys.put(deviceKey);
  }
  const storageKey = randomBytes(32);
  const wrapped = `d1.${toB64(await aesSeal(deps.subtle, deviceKey, storageKey))}`;
  // The key is accepted before its record exists: stopped in between, the next visit finds no record and starts over.
  // The other way round it would find a record whose key was never accepted, and the empty vault would stay locked.
  await deps.deviceKeys.putAcceptedKeys([storageKeyId(storageKey)]);
  deps.backing.setItem(WRAPPED_STORAGE_KEY_NAME, wrapped);
  if (deps.backing.getItem(WRAPPED_STORAGE_KEY_NAME) !== wrapped) return { status: "unavailable" };
  return (await admit(deps, deviceKey, storageKey, "device")) ?? { status: "unavailable" };
}

function vaultDeps(input: VaultInput): VaultDeps | null {
  if (!input.backing || !input.deviceKeys || !input.subtle) return null;
  return { backing: input.backing, deviceKeys: input.deviceKeys, subtle: input.subtle, lock: input.lock ?? runDirectly };
}

/**
 * Opens the sealed vault, creating its keys on first use.
 *
 * Existing sealed data is never overwritten by this function: when the wrapped key or the device key is
 * missing, does not open, or opens a key the stored data does not belong to, the result is `locked` and
 * the stored ciphertext stays untouched. A vault with a passphrase is returned as `passphrase_required`
 * and opens only through `unlock`, which reads the key record again at that moment.
 */
export async function openSealedVault(input: VaultInput): Promise<SealedVault> {
  const deps = vaultDeps(input);
  if (!deps) return { status: "unavailable" };
  try {
    return await deps.lock(async (): Promise<SealedVault> => {
      const raw = deps.backing.getItem(WRAPPED_STORAGE_KEY_NAME);
      const deviceKey = await deps.deviceKeys.get();
      if (raw === null) {
        if (hasSealedEntries(deps.backing)) return { status: "locked" };
        return createKeys(deps, deviceKey);
      }
      const record = parseWrapped(raw);
      if (!record || !deviceKey) return { status: "locked" };
      if (record.lock === "device") {
        const storageKey = await openInner(deps, deviceKey, record.inner);
        return (storageKey && (await admit(deps, deviceKey, storageKey, "device"))) || { status: "locked" };
      }
      return {
        status: "passphrase_required",
        unlock: (passphrase) =>
          deps
            .lock(async (): Promise<UnlockResult> => {
              const now = storedRecord(deps);
              if (!now || now.lock !== "passphrase") return { ok: false, reason: "unreadable" };
              const storageKey = await unwrapStored(deps, deviceKey, now, passphrase);
              if (!storageKey) return { ok: false, reason: "wrong_passphrase" };
              const vault = await admit(deps, deviceKey, storageKey, "passphrase");
              return vault ? { ok: true, vault } : { ok: false, reason: "unreadable" };
            })
            .catch((): UnlockResult => ({ ok: false, reason: "unreadable" })),
      };
    });
  } catch {
    return { status: "unavailable" };
  }
}

/**
 * Discards every sealed entry and starts a new key hierarchy without a passphrase. Only called on an
 * explicit user action (restoring a seed or backup into a browser whose sealed data cannot be opened).
 */
export async function resetSealedVault(input: VaultInput): Promise<SealedVault> {
  const deps = vaultDeps(input);
  if (!deps) return { status: "unavailable" };
  try {
    return await deps.lock(async (): Promise<SealedVault> => {
      const doomed: string[] = [];
      for (let i = 0; i < deps.backing.length; i++) {
        const k = deps.backing.key(i);
        if (k && (k.startsWith(SEALED_ENTRY_PREFIX) || k === WRAPPED_STORAGE_KEY_NAME)) doomed.push(k);
      }
      for (const k of doomed) deps.backing.removeItem(k);
      return createKeys(deps, null);
    });
  } catch {
    return { status: "unavailable" };
  }
}

// =============================================================================
// Seed hydration
// =============================================================================

export const SEED_STORAGE_KEY = "audren_demo_seed_hex";
const SEED_HEX = /^[0-9a-f]{64}$/i;

type SeedStore = Pick<Storage, "getItem" | "setItem"> & { hasEntry?(name: string): boolean };

/**
 * Loads the wallet seed from sealed storage, or creates and stores a new one. With no storage the seed
 * lives in memory only and `persisted` is `false`, which makes the wallet ask for a backup before funds
 * are shielded. The seed is written through `storage` and nowhere else.
 *
 * A new seed is stored only where the seed slot is empty. A slot that holds something the wallet cannot
 * read as a seed (it failed to open, or reading it failed) may be the only copy of the user's seed: it
 * is left untouched, the new seed stays in memory, and the result says `unreadable`.
 */
export function hydrateVaultSeed(
  storage: SeedStore | null,
  newSeedHex: () => string,
): { seedHex: string; persisted: boolean; unreadable?: true } {
  let stored: string | null = null;
  let unreadable = false;
  try {
    stored = storage?.getItem(SEED_STORAGE_KEY) ?? null;
  } catch {
    unreadable = true;
  }
  if (stored !== null && SEED_HEX.test(stored)) return { seedHex: stored, persisted: true };
  if (stored !== null || storage?.hasEntry?.(SEED_STORAGE_KEY)) unreadable = true;
  const seedHex = newSeedHex();
  if (!SEED_HEX.test(seedHex)) throw new RangeError("seed must be 64 hex characters");
  if (unreadable) return { seedHex, persisted: false, unreadable: true };
  return { seedHex, persisted: persistVaultSeed(storage, seedHex) };
}

/**
 * Hydrates the seed while `lock` is held, so two tabs that open together cannot both find the slot empty
 * and each write a seed of their own: the second one reads what the first one stored.
 */
export function hydrateVaultSeedExclusive(
  lock: ExclusiveRunner,
  storage: () => SeedStore | null,
  newSeedHex: () => string,
): Promise<{ seedHex: string; persisted: boolean; unreadable?: true }> {
  return lock(() => hydrateVaultSeed(storage(), newSeedHex));
}

/** Stores a seed and reports whether it reads back. */
export function persistVaultSeed(storage: Pick<Storage, "getItem" | "setItem"> | null, seedHex: string): boolean {
  if (!storage) return false;
  try {
    storage.setItem(SEED_STORAGE_KEY, seedHex);
    return storage.getItem(SEED_STORAGE_KEY) === seedHex;
  } catch {
    return false;
  }
}

/** True when any key or value of `backing` contains a 64-hex run, the shape of an unencrypted seed. */
export function containsSeedShapedText(backing: BackingStorage): boolean {
  const seedShape = /[0-9a-fA-F]{64}/;
  for (let i = 0; i < backing.length; i++) {
    const k = backing.key(i);
    if (k === null) continue;
    if (seedShape.test(k) || seedShape.test(backing.getItem(k) ?? "")) return true;
  }
  return false;
}
