import assert from "node:assert/strict";
import test from "node:test";
import { loadLib, memoryStorage } from "./helpers/load-lib.mjs";

const { walletEntryName, walletScopedStorage } = await loadLib("wallet-scope");
const { createSealedStorage } = await loadLib("sealed-storage");

const WALLET_A = "a1".repeat(32);
const WALLET_B = "b2".repeat(32);
const CONTACTS = "audren_demo_contacts_v4:mainnet-beta";

test("A restored seed starts with none of the previous wallet's records, and the first wallet gets its own back", () => {
  const base = memoryStorage();
  const walletA = walletScopedStorage(base, WALLET_A);
  walletA.setItem(CONTACTS, '[{"peer":"bob","channel":"a-to-bob"}]');
  walletA.setItem("audren_demo_card_tap_floor_v1:CardOfA", "17");
  base.setItem("audren_demo_seed_hex", "seed of whichever wallet is active");

  // Another seed is restored in the same browser.
  const walletB = walletScopedStorage(base, WALLET_B);
  assert.equal(walletB.getItem(CONTACTS), null, "wallet B never sees wallet A's channel to Bob");
  assert.equal(walletB.getItem("audren_demo_card_tap_floor_v1:CardOfA"), null);
  assert.equal(walletB.length, 0);
  assert.equal(walletB.key(0), null);
  walletB.setItem(CONTACTS, '[{"peer":"bob","channel":"b-to-bob"}]');

  // The first seed is restored again.
  const again = walletScopedStorage(base, WALLET_A);
  assert.equal(again.getItem(CONTACTS), '[{"peer":"bob","channel":"a-to-bob"}]');
  assert.equal(again.getItem("audren_demo_card_tap_floor_v1:CardOfA"), "17");
  assert.deepEqual([again.key(0), again.key(1)].sort(), ["audren_demo_card_tap_floor_v1:CardOfA", CONTACTS].sort());
  assert.equal(again.length, 2, "only this wallet's own records are listed; the seed slot and wallet B's records are not");

  walletB.clear();
  assert.equal(walletB.length, 0);
  assert.equal(again.length, 2, "clearing one wallet's records leaves the other's");
  assert.equal(base.getItem("audren_demo_seed_hex"), "seed of whichever wallet is active");

  again.removeItem(CONTACTS);
  assert.equal(again.getItem(CONTACTS), null);
});

test("Per-wallet records stay sealed, and a change to one can be matched to its backing entry", () => {
  const backing = memoryStorage();
  const sealed = createSealedStorage(backing, crypto.getRandomValues(new Uint8Array(32)));
  const walletA = walletScopedStorage(sealed, WALLET_A);
  walletA.setItem("links", "[]");
  const dump = JSON.stringify(Array.from(backing.map.entries()));
  assert.equal(dump.includes(WALLET_A), false, "the wallet's id does not appear in the backing store");
  assert.equal(walletA.storedKeyFor("links"), sealed.storedKeyFor(walletEntryName(WALLET_A, "links")));
  assert.ok(backing.getItem(walletA.storedKeyFor("links")));
  assert.notEqual(walletA.storedKeyFor("links"), walletScopedStorage(sealed, WALLET_B).storedKeyFor("links"));
});

test("A wallet id that is not an owner key in lowercase hex is refused", () => {
  for (const bad of ["", "wallet-a", WALLET_A.toUpperCase(), WALLET_A.slice(2), `${WALLET_A}:`]) {
    assert.throws(() => walletScopedStorage(memoryStorage(), bad), RangeError, JSON.stringify(bad));
    assert.throws(() => walletEntryName(bad, "x"), RangeError);
  }
});
