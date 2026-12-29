import assert from "node:assert/strict";
import test from "node:test";
import { loadLib } from "./helpers/load-lib.mjs";

const { getRecordStore, getVaultStorage, guardedVaultWrite, watchVaultEntry, watchVaultIdentity } = await loadLib("vault-storage");
const { WRAPPED_STORAGE_KEY_NAME } = await loadLib("sealed-storage");

function fakeWindow() {
  const listeners = [];
  return {
    listeners,
    addEventListener: (type, fn) => listeners.push([type, fn]),
    removeEventListener: (type, fn) => {
      const i = listeners.findIndex((l) => l[0] === type && l[1] === fn);
      if (i >= 0) listeners.splice(i, 1);
    },
  };
}

test("Sandbox mode registers no storage listener; wallet mode registers one and removes it", () => {
  const sandbox = fakeWindow();
  const stop = watchVaultEntry({ mode: "sandbox", target: sandbox, name: "links", onChange: () => assert.fail("never called") });
  assert.equal(sandbox.listeners.length, 0);
  stop();

  const wallet = fakeWindow();
  const stopWallet = watchVaultEntry({ mode: "wallet", target: wallet, name: "links", onChange: () => {} });
  assert.deepEqual(wallet.listeners.map((l) => l[0]), ["storage"]);
  stopWallet();
  assert.equal(wallet.listeners.length, 0);

  assert.doesNotThrow(() => watchVaultEntry({ mode: "wallet", target: null, name: "links", onChange: () => {} })());
});

test("Without an open vault, guard records live in a store that reads back what was written", () => {
  assert.equal(getVaultStorage(), null);
  const store = getRecordStore();
  store.setItem("k", "v");
  assert.equal(getRecordStore().getItem("k"), "v");
  store.removeItem("k");
  assert.equal(store.getItem("k"), null);
});

test("A tab notices when another tab replaces the vault's key record, and reloads from storage", () => {
  const win = fakeWindow();
  let replaced = 0;
  const stop = watchVaultIdentity({ mode: "wallet", target: win, loadedSeedHex: () => "ab".repeat(32), onReplaced: () => replaced++ });
  const fire = (event) => win.listeners.forEach(([, fn]) => fn(event));

  fire({ key: WRAPPED_STORAGE_KEY_NAME, oldValue: null, newValue: "d1.first" });
  assert.equal(replaced, 0, "the first creation of the record, by a tab opened at the same time, replaces nothing");
  fire({ key: "audren.sealed.something-else", oldValue: "a", newValue: "b" });
  fire({ key: null, oldValue: null, newValue: null });
  assert.equal(replaced, 0);

  fire({ key: WRAPPED_STORAGE_KEY_NAME, oldValue: "d1.first", newValue: "p1.600000.salt.wrapped" });
  assert.equal(replaced, 1, "a passphrase was set in another tab");
  fire({ key: WRAPPED_STORAGE_KEY_NAME, oldValue: "p1.600000.salt.wrapped", newValue: null });
  assert.equal(replaced, 2, "the vault was reset in another tab");
  fire({ key: WRAPPED_STORAGE_KEY_NAME, oldValue: "d1.same", newValue: "d1.same" });
  assert.equal(replaced, 2);

  stop();
  assert.equal(win.listeners.length, 0);
  const sandbox = fakeWindow();
  watchVaultIdentity({ mode: "sandbox", target: sandbox, loadedSeedHex: () => null, onReplaced: () => assert.fail("never called") })();
  assert.equal(sandbox.listeners.length, 0, "sandbox mode registers nothing");
});

test("Guarded record writes with the same name run one after the other, and a failing one frees the next", async () => {
  let inside = 0;
  let overlapped = false;
  const order = [];
  const section = (label, ms) => async () => {
    if (++inside > 1) overlapped = true;
    order.push(`${label} in`);
    await new Promise((r) => setTimeout(r, ms));
    order.push(`${label} out`);
    inside--;
    return label;
  };
  const results = await Promise.all([
    guardedVaultWrite("audren-test-record", section("a", 15)),
    guardedVaultWrite("audren-test-record", section("b", 1)),
    guardedVaultWrite("audren-test-record", () => {
      throw new Error("write refused");
    }).catch((e) => e.message),
    guardedVaultWrite("audren-test-record", section("c", 1)),
  ]);
  assert.deepEqual(results, ["a", "b", "write refused", "c"]);
  assert.equal(overlapped, false);
  assert.deepEqual(order, ["a in", "a out", "b in", "b out", "c in", "c out"]);
});

test("A browser that refuses even the name of its storage still opens a wallet, for this tab only", async (t) => {
  const { hydrateSeedFromVault, openVaultStorage, resetVaultStorage, storeSeedInVault } = await loadLib("vault-storage");
  const deny = { configurable: true, get: () => { throw new DOMException("The operation is insecure.", "SecurityError"); } };
  const before = ["window", "indexedDB"].map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]);
  t.after(() => before.forEach(([name, d]) => (d ? Object.defineProperty(globalThis, name, d) : delete globalThis[name])));
  Object.defineProperty(globalThis, "window", { configurable: true, value: Object.defineProperty({}, "localStorage", deny) });
  Object.defineProperty(globalThis, "indexedDB", deny);

  assert.equal((await openVaultStorage()).status, "unavailable");
  assert.equal((await resetVaultStorage()).status, "unavailable");
  const seed = "ab".repeat(32);
  assert.deepEqual(await hydrateSeedFromVault(() => seed), { seedHex: seed, persisted: false });
  assert.equal(await storeSeedInVault(seed), false);
});
