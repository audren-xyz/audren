import assert from "node:assert/strict";
import test from "node:test";
import { encryptVaultBackup } from "@audren-xyz/sdk";
import { loadLib, memoryStorage } from "./helpers/load-lib.mjs";

const {
  LOCK_POLICY_ENTRY,
  MIN_VAULT_PASSPHRASE_LENGTH,
  VAULT_PASSPHRASE_KDF,
  SEALED_ENTRY_PREFIX,
  SEED_STORAGE_KEY,
  WRAPPED_STORAGE_KEY_NAME,
  containsSeedShapedText,
  createSealedStorage,
  hydrateVaultSeed,
  hydrateVaultSeedExclusive,
  openSealedVault,
  resetSealedVault,
  storageKeyId,
} = await loadLib("sealed-storage");

const SEED = "0123456789abcdef".repeat(4);
const key32 = () => crypto.getRandomValues(new Uint8Array(32));

function deviceKeyStore() {
  let key = null;
  return {
    puts: 0,
    /** Ids of the storage keys this browser accepts, as the vault last stored them. */
    accepted: null,
    /** Set to make the next writes of the accepted list fail, as IndexedDB can. */
    failAcceptedWrites: false,
    async get() {
      return key;
    },
    async put(k) {
      key = k;
      this.puts++;
    },
    async getAcceptedKeys() {
      return this.accepted;
    },
    async putAcceptedKeys(ids) {
      if (this.failAcceptedWrites) throw new Error("IndexedDB write failed");
      this.accepted = [...ids];
    },
    drop() {
      key = null;
    },
  };
}

test("Sealed storage round-trips values and the backing store holds no plaintext names or values", () => {
  const backing = memoryStorage();
  const sealed = createSealedStorage(backing, key32());
  sealed.setItem(SEED_STORAGE_KEY, SEED);
  sealed.setItem("audren_demo_card_tap_floor_v1:CardPdaAddress", "17");
  assert.equal(sealed.getItem(SEED_STORAGE_KEY), SEED);
  assert.equal(sealed.getItem("audren_demo_card_tap_floor_v1:CardPdaAddress"), "17");
  assert.equal(sealed.getItem("missing"), null);

  const dump = JSON.stringify(Array.from(backing.map.entries()));
  assert.equal(dump.includes(SEED), false);
  assert.equal(dump.toLowerCase().includes(SEED), false);
  assert.equal(dump.includes("audren_demo"), false, "entry names are blinded");
  assert.equal(dump.includes("CardPdaAddress"), false);
  assert.equal(containsSeedShapedText(backing), false);
  for (const k of backing.map.keys()) assert.ok(k.startsWith(SEALED_ENTRY_PREFIX));

  assert.deepEqual([sealed.key(0), sealed.key(1)].sort(), [SEED_STORAGE_KEY, "audren_demo_card_tap_floor_v1:CardPdaAddress"].sort());
  assert.equal(sealed.length, 2);
  sealed.removeItem(SEED_STORAGE_KEY);
  assert.equal(sealed.getItem(SEED_STORAGE_KEY), null);
  assert.equal(sealed.length, 1);
});

test("Encrypting the same value twice gives different ciphertext", () => {
  const backing = memoryStorage();
  const sealed = createSealedStorage(backing, key32());
  sealed.setItem("k", "v");
  const first = backing.getItem(sealed.storedKeyFor("k"));
  sealed.setItem("k", "v");
  assert.notEqual(backing.getItem(sealed.storedKeyFor("k")), first);
});

test("A backup file costs at least as much to guess as the wallet's own passphrase lock", async () => {
  const backup = await encryptVaultBackup({ seedHex: SEED, contacts: [], cardNextTap: {}, pendingOps: [], history: [] }, "correct horse battery");
  assert.ok(backup.iterations >= VAULT_PASSPHRASE_KDF.iterations, `${backup.iterations} iterations`);
  assert.equal(JSON.stringify(backup).includes(SEED), false);
});

test("Tampered, swapped, plaintext or foreign-key entries read as absent", () => {
  const backing = memoryStorage();
  const sealed = createSealedStorage(backing, key32());
  sealed.setItem("a", "alpha");
  sealed.setItem("b", "beta");
  const ka = sealed.storedKeyFor("a");
  const kb = sealed.storedKeyFor("b");

  const original = backing.getItem(ka);
  const flipped = original.slice(0, -2) + (original.at(-2) === "A" ? "B" : "A") + original.slice(-1);
  assert.notEqual(flipped, original, "the test must change the stored entry");
  backing.setItem(ka, flipped);
  assert.equal(sealed.getItem("a"), null, "edited ciphertext is rejected");

  backing.setItem(ka, backing.getItem(kb));
  assert.equal(sealed.getItem("a"), null, "an entry copied from another key is rejected");
  assert.equal(sealed.getItem("b"), "beta");

  backing.setItem(ka, SEED);
  assert.equal(sealed.getItem("a"), null, "there is no plaintext read path");
  backing.setItem(SEED_STORAGE_KEY, SEED);
  assert.equal(sealed.getItem(SEED_STORAGE_KEY), null, "an unsealed entry under the logical name is ignored");

  const otherKey = createSealedStorage(backing, key32());
  assert.equal(otherKey.getItem("b"), null);
  assert.equal(otherKey.length, 0);
});

test("Opening the vault creates a non-extractable device key and a wrapped storage key, and reopens to the same data", async () => {
  const backing = memoryStorage();
  const deviceKeys = deviceKeyStore();
  const deps = { backing, deviceKeys, subtle: crypto.subtle };

  const first = await openSealedVault(deps);
  assert.equal(first.status, "ready");
  const deviceKey = await deviceKeys.get();
  assert.equal(deviceKey.extractable, false);
  await assert.rejects(crypto.subtle.exportKey("raw", deviceKey));
  assert.ok(backing.getItem(WRAPPED_STORAGE_KEY_NAME));

  const { seedHex, persisted } = hydrateVaultSeed(first.storage, () => SEED);
  assert.equal(seedHex, SEED);
  assert.equal(persisted, true);
  assert.equal(containsSeedShapedText(backing), false, "nothing seed-shaped reaches the backing store");
  assert.equal(JSON.stringify(Array.from(backing.map.entries())).includes(SEED), false);

  const second = await openSealedVault(deps);
  assert.equal(second.status, "ready");
  assert.equal(deviceKeys.puts, 1);
  assert.deepEqual(hydrateVaultSeed(second.storage, () => "f".repeat(64)), { seedHex: SEED, persisted: true });
});

test("Without WebCrypto, IndexedDB or storage the seed stays in memory and nothing is written", async () => {
  const backing = memoryStorage();
  for (const deps of [
    { backing, deviceKeys: null, subtle: crypto.subtle },
    { backing, deviceKeys: deviceKeyStore(), subtle: null },
    { backing: null, deviceKeys: deviceKeyStore(), subtle: crypto.subtle },
    { backing, deviceKeys: { get: async () => Promise.reject(new Error("idb blocked")), put: async () => {} }, subtle: crypto.subtle },
  ]) {
    const vault = await openSealedVault(deps);
    assert.equal(vault.status, "unavailable");
  }
  assert.deepEqual(hydrateVaultSeed(null, () => SEED), { seedHex: SEED, persisted: false });
  assert.equal(backing.length, 0, "no plaintext fallback");
});

test("Sealed data whose key is gone is reported as locked and left untouched until an explicit reset", async () => {
  const backing = memoryStorage();
  const deviceKeys = deviceKeyStore();
  const deps = { backing, deviceKeys, subtle: crypto.subtle };
  const first = await openSealedVault(deps);
  hydrateVaultSeed(first.storage, () => SEED);
  const dump = () => JSON.stringify(Array.from(backing.map.entries()).sort());
  const before = dump();

  deviceKeys.drop();
  assert.equal((await openSealedVault(deps)).status, "locked");
  assert.equal(dump(), before);

  const wrapped = backing.getItem(WRAPPED_STORAGE_KEY_NAME);
  backing.removeItem(WRAPPED_STORAGE_KEY_NAME);
  assert.equal((await openSealedVault(deps)).status, "locked", "sealed entries without their wrapped key");

  const otherDevice = deviceKeyStore();
  await openSealedVault({ backing: memoryStorage(), deviceKeys: otherDevice, subtle: crypto.subtle });
  backing.setItem(WRAPPED_STORAGE_KEY_NAME, wrapped);
  assert.equal(
    (await openSealedVault({ ...deps, deviceKeys: otherDevice })).status,
    "locked",
    "a wrapped key that a different device key cannot open",
  );
  assert.equal(dump(), before);

  const fresh = await resetSealedVault(deps);
  assert.equal(fresh.status, "ready");
  assert.equal(fresh.storage.getItem(SEED_STORAGE_KEY), null);
  assert.deepEqual([fresh.storage.key(0), fresh.storage.length], [LOCK_POLICY_ENTRY, 1], "nothing but the new vault's own lock policy");
});

test("A passphrase lock: set, wrong, right, change, remove", async () => {
  const backing = memoryStorage();
  const deviceKeys = deviceKeyStore();
  const deps = { backing, deviceKeys, subtle: crypto.subtle };
  const first = await openSealedVault(deps);
  hydrateVaultSeed(first.storage, () => SEED);
  assert.equal(first.passphraseSet, false);

  assert.deepEqual(await first.setPassphrase("short"), { ok: false, reason: "too_short" });
  assert.equal(first.passphraseSet, false);
  assert.deepEqual(await first.setPassphrase("correct horse battery"), { ok: true });
  assert.equal(first.passphraseSet, true);

  const stored = backing.getItem(WRAPPED_STORAGE_KEY_NAME).split(".");
  assert.equal(stored[0], "p1");
  assert.equal(Number(stored[1]), VAULT_PASSPHRASE_KDF.iterations);
  assert.ok(VAULT_PASSPHRASE_KDF.iterations >= 600_000 && VAULT_PASSPHRASE_KDF.hash === "SHA-256" && VAULT_PASSPHRASE_KDF.name === "PBKDF2");
  assert.equal(Buffer.from(stored[2], "base64url").length, VAULT_PASSPHRASE_KDF.saltBytes);
  assert.equal(VAULT_PASSPHRASE_KDF.saltBytes, 16);
  assert.ok(MIN_VAULT_PASSPHRASE_LENGTH >= 8);

  const locked = await openSealedVault(deps);
  assert.equal(locked.status, "passphrase_required", "the device key alone no longer opens the vault");
  assert.equal(locked.storage, undefined);
  const before = JSON.stringify(Array.from(backing.map.entries()).sort());
  assert.deepEqual(await locked.unlock("correct horse batterz"), { ok: false, reason: "wrong_passphrase" });
  assert.deepEqual(await locked.unlock(""), { ok: false, reason: "wrong_passphrase" });
  assert.equal(JSON.stringify(Array.from(backing.map.entries()).sort()), before, "a wrong passphrase changes nothing");

  const opened = await locked.unlock("correct horse battery");
  assert.equal(opened.ok, true);
  assert.equal(opened.vault.storage.getItem(SEED_STORAGE_KEY), SEED);
  assert.equal(opened.vault.passphraseSet, true);

  assert.deepEqual(await opened.vault.setPassphrase("another long phrase", "not the current one"), { ok: false, reason: "wrong_passphrase" });
  assert.deepEqual(await opened.vault.setPassphrase(null, "not the current one"), { ok: false, reason: "wrong_passphrase" });
  assert.deepEqual(await opened.vault.setPassphrase("another long phrase", "correct horse battery"), { ok: true });
  const relocked = await openSealedVault(deps);
  assert.deepEqual(await relocked.unlock("correct horse battery"), { ok: false, reason: "wrong_passphrase" }, "the old passphrase stops working");
  const reopened = await relocked.unlock("another long phrase");
  assert.equal(reopened.vault.storage.getItem(SEED_STORAGE_KEY), SEED);

  assert.deepEqual(await reopened.vault.setPassphrase(null, "another long phrase"), { ok: true });
  const plain = await openSealedVault(deps);
  assert.equal(plain.status, "ready");
  assert.equal(plain.passphraseSet, false);
  assert.equal(plain.storage.getItem(SEED_STORAGE_KEY), SEED);
});

test("A passphrase record with weakened parameters or without the device key does not open", async () => {
  const backing = memoryStorage();
  const deviceKeys = deviceKeyStore();
  const deps = { backing, deviceKeys, subtle: crypto.subtle };
  const vault = await openSealedVault(deps);
  await vault.setPassphrase("correct horse battery");
  const good = backing.getItem(WRAPPED_STORAGE_KEY_NAME);

  const parts = good.split(".");
  backing.setItem(WRAPPED_STORAGE_KEY_NAME, ["p1", "1000", parts[2], parts[3]].join("."));
  assert.equal((await openSealedVault(deps)).status, "locked", "an iteration count below the stated minimum is refused");

  backing.setItem(WRAPPED_STORAGE_KEY_NAME, good);
  const otherDevice = deviceKeyStore();
  await openSealedVault({ backing: memoryStorage(), deviceKeys: otherDevice, subtle: crypto.subtle });
  const foreign = await openSealedVault({ ...deps, deviceKeys: otherDevice });
  assert.equal(foreign.status, "passphrase_required");
  assert.deepEqual(
    await foreign.unlock("correct horse battery"),
    { ok: false, reason: "wrong_passphrase" },
    "the passphrase alone, without this browser's device key, does not open it",
  );

  backing.setItem = () => {
    throw new Error("QuotaExceededError");
  };
  const stuck = await (await openSealedVault(deps)).unlock("correct horse battery");
  assert.deepEqual(await stuck.vault.setPassphrase("another long phrase", "correct horse battery"), { ok: false, reason: "not_stored" });
});

const sealedKeys = (backing) => Array.from(backing.map.keys()).filter((k) => k.startsWith(SEALED_ENTRY_PREFIX)).sort();
const dumpOf = (backing) => JSON.stringify(Array.from(backing.map.entries()).sort());
const b64url = (bytes) => Buffer.from(bytes).toString("base64url");

/** A `d1.` key record for `storageKey`, wrapped the way the vault wraps it: `iv || AES-GCM(deviceKey, storageKey)`. */
async function deviceRecordFor(deviceKey, storageKey) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, deviceKey, storageKey));
  return `d1.${b64url(Buffer.concat([iv, ct]))}`;
}

test("Setting, changing or removing the passphrase seals every entry again under a new key", async () => {
  const backing = memoryStorage();
  const vault = await openSealedVault({ backing, deviceKeys: deviceKeyStore(), subtle: crypto.subtle });
  hydrateVaultSeed(vault.storage, () => SEED);
  vault.storage.setItem("contacts", "[1,2,3]");

  let previousStorage = vault.storage;
  let previousKeys = sealedKeys(backing);
  let previousRecord = backing.getItem(WRAPPED_STORAGE_KEY_NAME);
  for (const [next, current] of [
    ["correct horse battery", undefined],
    ["another long phrase", "correct horse battery"],
    [null, "another long phrase"],
  ]) {
    assert.deepEqual(await vault.setPassphrase(next, current), { ok: true });
    const keys = sealedKeys(backing);
    assert.equal(keys.length, previousKeys.length, "the same entries, and nothing left over");
    assert.deepEqual(keys.filter((k) => previousKeys.includes(k)), [], "no entry of the previous key remains");
    assert.notEqual(backing.getItem(WRAPPED_STORAGE_KEY_NAME), previousRecord);
    assert.equal(vault.storage.getItem(SEED_STORAGE_KEY), SEED);
    assert.equal(vault.storage.getItem("contacts"), "[1,2,3]");
    assert.equal(vault.storage.getItem(LOCK_POLICY_ENTRY), next === null ? "device" : "passphrase");
    assert.equal(previousStorage.getItem(SEED_STORAGE_KEY), null, "the previous key opens nothing that is stored now");
    assert.equal(previousStorage.isCurrent(), false, "and its holder can tell that what it writes would be read by nobody");
    assert.equal(vault.storage.isCurrent(), true);
    previousStorage = vault.storage;
    previousKeys = keys;
    previousRecord = backing.getItem(WRAPPED_STORAGE_KEY_NAME);
  }
});

test("A record written while the passphrase key is being derived is in the vault afterwards", async () => {
  const backing = memoryStorage();
  const deps = { backing, deviceKeys: deviceKeyStore(), subtle: crypto.subtle };
  const vault = await openSealedVault(deps);
  hydrateVaultSeed(vault.storage, () => SEED);
  // Writes at every turn of the event loop until the change is done, as a payment in progress would.
  let changing = true;
  let written = 0;
  const change = vault.setPassphrase("correct horse battery").finally(() => (changing = false));
  while (changing) {
    vault.storage.setItem(`receipt-${written}`, String(written));
    written++;
    await new Promise((resolve) => setImmediate(resolve));
  }
  assert.deepEqual(await change, { ok: true });
  assert.ok(written > 1, "the change took long enough for writes in between");
  const reopened = (await (await openSealedVault(deps)).unlock("correct horse battery")).vault.storage;
  for (let i = 0; i < written; i++) assert.equal(reopened.getItem(`receipt-${i}`), String(i), `record ${i} of ${written}`);
  assert.equal(reopened.getItem(SEED_STORAGE_KEY), SEED);
});

test("A vault whose creation stops half-way opens on the next visit instead of staying locked", async () => {
  const backing = memoryStorage();
  const deviceKeys = deviceKeyStore();
  const deps = { backing, deviceKeys, subtle: crypto.subtle };
  const set = backing.setItem.bind(backing);
  backing.setItem = (name, value) => {
    if (name === WRAPPED_STORAGE_KEY_NAME) throw new Error("the tab was closed here");
    set(name, value);
  };
  await openSealedVault(deps).catch(() => {});
  backing.setItem = set;
  const put = deviceKeys.putAcceptedKeys.bind(deviceKeys);
  deviceKeys.putAcceptedKeys = async () => {
    throw new Error("the tab was closed here");
  };
  await openSealedVault(deps).catch(() => {});
  deviceKeys.putAcceptedKeys = put;
  const next = await openSealedVault(deps);
  assert.equal(next.status, "ready");
  next.storage.setItem("contacts", "[1]");
  assert.equal((await openSealedVault(deps)).storage.getItem("contacts"), "[1]");
});

test("A key record saved before the passphrase was set opens nothing when it is written back", async () => {
  const backing = memoryStorage();
  const deps = { backing, deviceKeys: deviceKeyStore(), subtle: crypto.subtle };
  const vault = await openSealedVault(deps);
  hydrateVaultSeed(vault.storage, () => SEED);
  const copiedEarlier = backing.getItem(WRAPPED_STORAGE_KEY_NAME); // read by an extension, or kept in an old profile copy
  assert.ok(copiedEarlier.startsWith("d1."));

  assert.deepEqual(await vault.setPassphrase("correct horse battery"), { ok: true });
  const lockedRecord = backing.getItem(WRAPPED_STORAGE_KEY_NAME);
  backing.setItem(WRAPPED_STORAGE_KEY_NAME, copiedEarlier);
  const before = dumpOf(backing);

  const reopened = await openSealedVault(deps);
  assert.equal(reopened.status, "locked", "it neither opens without a prompt nor starts an empty wallet over the data");
  assert.equal(reopened.storage, undefined);
  assert.equal(dumpOf(backing), before, "nothing was overwritten or removed");

  backing.setItem(WRAPPED_STORAGE_KEY_NAME, lockedRecord);
  const prompt = await openSealedVault(deps);
  assert.equal(prompt.status, "passphrase_required");
  const opened = await prompt.unlock("correct horse battery");
  assert.equal(opened.vault.storage.getItem(SEED_STORAGE_KEY), SEED, "the real record still opens the data");
});

test("An earlier copy of the whole storage written back after the key was replaced does not open", async () => {
  const backing = memoryStorage();
  const deviceKeys = deviceKeyStore();
  const deps = { backing, deviceKeys, subtle: crypto.subtle };
  const vault = await openSealedVault(deps);
  hydrateVaultSeed(vault.storage, () => SEED);
  const earlierCopy = new Map(backing.map); // the key record and every sealed entry, as an extension could copy them

  assert.deepEqual(await vault.setPassphrase("correct horse battery"), { ok: true });
  assert.equal(deviceKeys.accepted.length, 1, "only the new key is accepted once the change is complete");
  for (const k of Array.from(backing.map.keys())) backing.removeItem(k);
  for (const [k, v] of earlierCopy) backing.setItem(k, v);
  const before = dumpOf(backing);

  const reopened = await openSealedVault(deps);
  assert.equal(reopened.status, "locked", "the earlier key is no longer one this browser accepts");
  assert.equal(dumpOf(backing), before);

  // The same holds without a passphrase in play: a removed lock also replaces the key.
  const plain = memoryStorage();
  const plainKeys = deviceKeyStore();
  const plainDeps = { backing: plain, deviceKeys: plainKeys, subtle: crypto.subtle };
  const first = await openSealedVault(plainDeps);
  await first.setPassphrase("correct horse battery");
  const whileLocked = new Map(plain.map);
  await first.setPassphrase(null, "correct horse battery");
  for (const k of Array.from(plain.map.keys())) plain.removeItem(k);
  for (const [k, v] of whileLocked) plain.setItem(k, v);
  const prompt = await openSealedVault(plainDeps);
  assert.equal(prompt.status, "passphrase_required");
  assert.deepEqual(await prompt.unlock("correct horse battery"), { ok: false, reason: "unreadable" });
});

test("A passphrase change that stops part-way leaves a vault that opens, with one key in force", async () => {
  // Stopped after the new key record was written, before the previous key was retired.
  const backing = memoryStorage();
  const deviceKeys = deviceKeyStore();
  const deps = { backing, deviceKeys, subtle: crypto.subtle };
  const vault = await openSealedVault(deps);
  hydrateVaultSeed(vault.storage, () => SEED);
  const firstKey = deviceKeys.accepted[0];
  const acceptedWrites = [];
  const put = deviceKeys.putAcceptedKeys.bind(deviceKeys);
  deviceKeys.putAcceptedKeys = async (ids) => {
    acceptedWrites.push(ids.length);
    if (acceptedWrites.length === 2) throw new Error("the tab was closed here");
    return put(ids);
  };
  assert.deepEqual(await vault.setPassphrase("correct horse battery"), { ok: true });
  assert.deepEqual(acceptedWrites, [2, 1], "both keys are accepted before anything is re-sealed");
  assert.equal(deviceKeys.accepted.length, 2);
  const opened = await (await openSealedVault(deps)).unlock("correct horse battery");
  assert.equal(opened.vault.storage.getItem(SEED_STORAGE_KEY), SEED);
  assert.equal(deviceKeys.accepted.length, 1);
  assert.notEqual(deviceKeys.accepted[0], firstKey, "opening completes the change: only the new key remains accepted");

  // Stopped before the new key record could be written: the previous key stays in force and nothing is lost.
  const other = memoryStorage();
  const otherKeys = deviceKeyStore();
  const otherDeps = { backing: other, deviceKeys: otherKeys, subtle: crypto.subtle };
  const second = await openSealedVault(otherDeps);
  hydrateVaultSeed(second.storage, () => SEED);
  const keyBefore = otherKeys.accepted[0];
  const entriesBefore = sealedKeys(other);
  const set = other.setItem.bind(other);
  other.setItem = (k, v) => {
    if (k === WRAPPED_STORAGE_KEY_NAME) throw new Error("QuotaExceededError");
    set(k, v);
  };
  assert.deepEqual(await second.setPassphrase("correct horse battery"), { ok: false, reason: "not_stored" });
  other.setItem = set;
  assert.deepEqual(otherKeys.accepted, [keyBefore]);
  assert.deepEqual(sealedKeys(other), entriesBefore, "the entries written for the new key were removed again");
  const still = await openSealedVault(otherDeps);
  assert.equal(still.status, "ready");
  assert.equal(still.storage.getItem(SEED_STORAGE_KEY), SEED);

  // The accepted list cannot be written at all: nothing is changed.
  otherKeys.failAcceptedWrites = true;
  assert.deepEqual(await still.setPassphrase("correct horse battery"), { ok: false, reason: "not_stored" });
  assert.deepEqual(sealedKeys(other), entriesBefore);
});

test("A device-only key record does not open a vault whose own data says a passphrase is required", async () => {
  const build = async (policy) => {
    const backing = memoryStorage();
    const deviceKeys = deviceKeyStore();
    const deps = { backing, deviceKeys, subtle: crypto.subtle };
    await openSealedVault(deps); // creates the device key
    for (const k of Array.from(backing.map.keys())) backing.removeItem(k);
    const storageKey = key32();
    const sealed = createSealedStorage(backing, storageKey);
    sealed.setItem(LOCK_POLICY_ENTRY, policy);
    sealed.setItem(SEED_STORAGE_KEY, SEED);
    deviceKeys.accepted = [storageKeyId(storageKey)];
    backing.setItem(WRAPPED_STORAGE_KEY_NAME, await deviceRecordFor(await deviceKeys.get(), storageKey));
    return openSealedVault(deps);
  };
  const consistent = await build("device");
  assert.equal(consistent.status, "ready", "the same construction opens when the data agrees with a device-only record");
  assert.equal(consistent.storage.getItem(SEED_STORAGE_KEY), SEED);
  assert.equal((await build("passphrase")).status, "locked");
});

test("Sealed data without its lock policy entry is not adopted by writing a new one", async () => {
  const backing = memoryStorage();
  const deps = { backing, deviceKeys: deviceKeyStore(), subtle: crypto.subtle };
  const vault = await openSealedVault(deps);
  hydrateVaultSeed(vault.storage, () => SEED);
  backing.removeItem(vault.storage.storedKeyFor(LOCK_POLICY_ENTRY));
  const before = dumpOf(backing);
  assert.equal((await openSealedVault(deps)).status, "locked");
  assert.equal(dumpOf(backing), before, "no policy is written over data whose policy is unknown");
});

test("Entries left behind by an interrupted passphrase change are removed when the vault opens", async () => {
  const backing = memoryStorage();
  const deps = { backing, deviceKeys: deviceKeyStore(), subtle: crypto.subtle };
  const vault = await openSealedVault(deps);
  hydrateVaultSeed(vault.storage, () => SEED);
  const own = sealedKeys(backing);
  // A change that stopped before its key record was written leaves entries no stored key can open.
  createSealedStorage(backing, key32()).setItem(SEED_STORAGE_KEY, "f".repeat(64));
  assert.equal(sealedKeys(backing).length, own.length + 1);

  const reopened = await openSealedVault(deps);
  assert.equal(reopened.status, "ready");
  assert.deepEqual(sealedKeys(backing), own);
  assert.equal(reopened.storage.getItem(SEED_STORAGE_KEY), SEED);
});

test("A tab that still holds the earlier key cannot change the lock, and unlocking uses the key record stored at that moment", async () => {
  const backing = memoryStorage();
  const deps = { backing, deviceKeys: deviceKeyStore(), subtle: crypto.subtle };
  const tabA = await openSealedVault(deps);
  const tabB = await openSealedVault(deps);
  hydrateVaultSeed(tabA.storage, () => SEED);

  assert.deepEqual(await tabA.setPassphrase("correct horse battery"), { ok: true });
  const afterA = dumpOf(backing);
  assert.equal(tabB.passphraseSet, true, "the stored record is read each time");
  assert.deepEqual(await tabB.setPassphrase("tab b wants this one"), { ok: false, reason: "changed_elsewhere" });
  assert.deepEqual(await tabB.setPassphrase("tab b wants this one", "correct horse battery"), { ok: false, reason: "changed_elsewhere" });
  assert.deepEqual(await tabB.setPassphrase(null, "correct horse battery"), { ok: false, reason: "changed_elsewhere" });
  assert.equal(dumpOf(backing), afterA, "the stale tab wrote nothing");

  const prompt = await openSealedVault(deps); // a third tab, showing the unlock prompt
  assert.deepEqual(await tabA.setPassphrase("another long phrase", "correct horse battery"), { ok: true });
  assert.deepEqual(await prompt.unlock("correct horse battery"), { ok: false, reason: "wrong_passphrase" }, "the replaced passphrase no longer opens it");
  const opened = await prompt.unlock("another long phrase");
  assert.equal(opened.ok, true);
  assert.equal(opened.vault.storage.getItem(SEED_STORAGE_KEY), SEED);
});

test("The key record and the seed slot are only read and written while the vault lock is held", async () => {
  let held = 0;
  const lock = async (fn) => {
    held++;
    try {
      return await fn();
    } finally {
      held--;
    }
  };
  const inner = memoryStorage();
  const outsideLock = [];
  const watched = (name) => name === WRAPPED_STORAGE_KEY_NAME;
  const backing = {
    get length() {
      return inner.length;
    },
    key: (i) => inner.key(i),
    getItem: (k) => {
      if (watched(k) && held === 0) outsideLock.push(`read ${k}`);
      return inner.getItem(k);
    },
    setItem: (k, v) => {
      if (watched(k) && held === 0) outsideLock.push(`write ${k}`);
      inner.setItem(k, v);
    },
    removeItem: (k) => inner.removeItem(k),
  };
  const deps = { backing, deviceKeys: deviceKeyStore(), subtle: crypto.subtle, lock };
  const vault = await openSealedVault(deps);
  assert.deepEqual(await vault.setPassphrase("correct horse battery"), { ok: true });
  const prompt = await openSealedVault(deps);
  const opened = await prompt.unlock("correct horse battery");
  assert.deepEqual(await opened.vault.setPassphrase(null, "correct horse battery"), { ok: true });
  await resetSealedVault(deps);
  assert.deepEqual(outsideLock, []);

  // Two tabs that open together both find the seed slot empty unless reading and writing it is one locked step.
  const seedAccess = [];
  const seedStore = {
    getItem: (k) => (seedAccess.push(held > 0), inner.getItem(`seed:${k}`)),
    setItem: (k, v) => (seedAccess.push(held > 0), inner.setItem(`seed:${k}`, v)),
  };
  const first = await hydrateVaultSeedExclusive(lock, () => seedStore, () => SEED);
  const second = await hydrateVaultSeedExclusive(lock, () => seedStore, () => "f".repeat(64));
  assert.deepEqual(first, { seedHex: SEED, persisted: true });
  assert.deepEqual(second, { seedHex: SEED, persisted: true }, "the second tab loads the seed the first one stored");
  assert.ok(seedAccess.length >= 4 && seedAccess.every(Boolean), "every access to the seed slot happened inside the lock");
});

test("A seed slot that holds something unreadable is never overwritten with a new seed", async () => {
  const backing = memoryStorage();
  const deps = { backing, deviceKeys: deviceKeyStore(), subtle: crypto.subtle };
  const vault = await openSealedVault(deps);
  hydrateVaultSeed(vault.storage, () => SEED);
  const seedKey = vault.storage.storedKeyFor(SEED_STORAGE_KEY);

  // The stored entry no longer opens (damaged on disk).
  const original = backing.getItem(seedKey);
  backing.setItem(seedKey, `${original.slice(0, -3)}AAA`);
  const damaged = backing.getItem(seedKey);
  const reopened = await openSealedVault(deps);
  const first = hydrateVaultSeed(reopened.storage, () => "f".repeat(64));
  assert.deepEqual(first, { seedHex: "f".repeat(64), persisted: false, unreadable: true });
  assert.equal(backing.getItem(seedKey), damaged, "the slot is left exactly as it was");

  // Reading the slot fails once.
  backing.setItem(seedKey, original);
  const flaky = { getItem: () => { throw new Error("storage read failed"); }, setItem: () => assert.fail("never written"), hasEntry: () => true };
  assert.deepEqual(hydrateVaultSeed(flaky, () => "f".repeat(64)), { seedHex: "f".repeat(64), persisted: false, unreadable: true });

  // The slot holds a value that is not a seed.
  reopened.storage.setItem(SEED_STORAGE_KEY, "not a seed");
  assert.equal(hydrateVaultSeed(reopened.storage, () => "f".repeat(64)).unreadable, true);
  assert.equal(reopened.storage.getItem(SEED_STORAGE_KEY), "not a seed");

  // An empty slot is the one case in which a new seed is stored.
  const empty = await openSealedVault({ backing: memoryStorage(), deviceKeys: deviceKeyStore(), subtle: crypto.subtle });
  assert.deepEqual(hydrateVaultSeed(empty.storage, () => SEED), { seedHex: SEED, persisted: true });
});
