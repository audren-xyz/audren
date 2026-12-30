import assert from "node:assert/strict";
import test from "node:test";
import { loadLib, memoryStorage } from "./helpers/load-lib.mjs";

const { hasUnseenDamage, markDamageSeen, readStoredList, writeStoredList } = await loadLib("stored-list");
const { damagedListNotices, dismissDamagedList } = await loadLib("damaged-lists");
const { InDoubtBlockError, RecordNotStoredError, guardNewSpend, loadInDoubtSpends, recordLists, recordScope, saveInDoubtSpends, unreadNewsIds } = await loadLib("settlement");
const { SAVED_BEARER_LINKS_KEY, loadBearerLinks, mutateBearerLinksLocked } = await loadLib("withdrawal-plan");
const { walletRecordStore } = await loadLib("wallet-scope");
const { LOCK_POLICY_ENTRY, createSealedStorage } = await loadLib("sealed-storage");

const isNumber = (v) => typeof v === "number";
const KEY = "list";
const copies = (store, key = KEY) => JSON.parse(store.getItem(`${key}:damaged`) ?? "[]").map((c) => c.raw);

test("A damaged list is not an empty one: what can be read is used, and a copy is kept before anything is written", () => {
  for (const [raw, items] of [["{not json", []], ['{"a":1}', []], ['[1,"two",3]', [1, 3]]]) {
    const store = memoryStorage();
    store.setItem(KEY, raw);
    assert.deepEqual(readStoredList(store, KEY, isNumber), { items, damaged: true });
    assert.equal(hasUnseenDamage(store, KEY, isNumber), true);
    assert.equal(store.getItem(KEY), raw, "reading changes nothing");

    assert.equal(writeStoredList(store, KEY, isNumber, [...items, 9]), true);
    assert.deepEqual(readStoredList(store, KEY, isNumber), { items: [...items, 9], damaged: false });
    assert.deepEqual(copies(store), [raw]);
    assert.equal(hasUnseenDamage(store, KEY, isNumber), true, "the user still has to hear of it");

    // The same list damaged once more is another copy. The first one stays.
    store.setItem(KEY, "again");
    assert.equal(writeStoredList(store, KEY, isNumber, []), true);
    assert.deepEqual(copies(store), [raw, "again"]);
    assert.equal(markDamageSeen(store, KEY, isNumber), true);
    assert.equal(hasUnseenDamage(store, KEY, isNumber), false);
    assert.deepEqual(copies(store), [raw, "again"]);
  }
  const sound = memoryStorage();
  assert.equal(writeStoredList(sound, KEY, isNumber, [1]), true);
  assert.equal(writeStoredList(sound, KEY, isNumber, []), true);
  assert.equal(sound.length, 0);
});

test("A damaged list is not written over when the copy cannot be stored", () => {
  const store = memoryStorage();
  store.setItem(KEY, "damaged");
  const set = store.setItem.bind(store);
  store.setItem = (key, value) => {
    if (key.endsWith(":damaged")) throw new Error("QuotaExceededError");
    set(key, value);
  };
  assert.equal(writeStoredList(store, KEY, isNumber, [1]), false);
  assert.equal(store.getItem(KEY), "damaged");
  assert.equal(markDamageSeen(store, KEY, isNumber), false);
});

test("Damaged records of payments stop the next payment until the user has read about them", async () => {
  const scope = recordScope("devnet", "aa".repeat(32));
  const storage = memoryStorage();
  const [spends] = recordLists(scope);
  storage.setItem(spends.key, "[{");
  const deps = { storage, scope, readEvidence: async () => assert.fail("nothing to read"), readCard: async () => assert.fail("nothing to read"), findTransaction: async () => assert.fail("nothing to read") };
  const pay = () => guardNewSpend(deps, { nullifiersHex: ["bb".repeat(32)], intentKey: "x", recipientIds: ["bob"] });
  await assert.rejects(pay(), (e) => e instanceof InDoubtBlockError && e.reason === "unread_news");
  assert.equal(unreadNewsIds(storage, scope).size, 1);

  const stores = { cluster: "devnet", walletId: "aa".repeat(32), shared: storage, own: walletRecordStore(storage, "aa".repeat(32)) };
  const [notice, ...others] = damagedListNotices(stores);
  assert.deepEqual(others, []);
  assert.match(notice.text, /^The record of your latest payments in this browser is damaged\. .*wait that long, then check your balance and the recipient before you pay again\. The browser keeps a copy/);
  // Without room for the copy the notice stays, and the user hears why.
  const set = storage.setItem;
  storage.setItem = () => { throw new Error("QuotaExceededError"); };
  assert.throws(() => dismissDamagedList(stores, notice.id), (e) => e instanceof RecordNotStoredError && /^The notice stays\. .*Free up storage for this site, or export a backup/.test(e.message));
  storage.setItem = set;
  assert.equal(damagedListNotices(stores).length, 1);
  dismissDamagedList(stores, notice.id);
  assert.deepEqual(damagedListNotices(stores), []);
  assert.equal(storage.getItem(spends.key), "[{", "the damaged list itself is still there");
  await assert.doesNotReject(pay());
  // One entry that cannot be read does not take the others with it.
  const good = { nfHex: "cc".repeat(32), intentKey: "y", recipientIds: [], sinceNfCount: 0, sinceNextSeq: 0, attempts: [{ nullifiersHex: ["cc".repeat(32)], outputCommitmentsHex: [], validUntilSlot: "9", signerBound: false, label: "x", standing: "pending", viaGateway: true, createdAtMs: 1 }] };
  storage.setItem(spends.key, JSON.stringify([good, { nfHex: 5 }]));
  assert.deepEqual(loadInDoubtSpends(storage, scope), [good]);
  assert.equal(damagedListNotices(stores).length, 1, "new damage is new news");
  assert.equal(saveInDoubtSpends(storage, scope, [good]), true);
  assert.deepEqual(copies(storage, spends.key), ["[{", JSON.stringify([good, { nfHex: 5 }])]);
});

test("The next claim link does not write over a damaged list of links", async () => {
  const storage = memoryStorage();
  const own = walletRecordStore(storage, "aa".repeat(32));
  own.setItem(SAVED_BEARER_LINKS_KEY, "damaged");
  const link = { link: "audb1x", amountLabel: "1", symbol: "SOL", cluster: "devnet", createdAtMs: 1, status: "pending" };
  const res = await mutateBearerLinksLocked(own, (links) => [link, ...links]);
  assert.equal(res.persisted, true);
  assert.deepEqual(loadBearerLinks(own), [link]);
  assert.deepEqual(copies(own, SAVED_BEARER_LINKS_KEY), ["damaged"]);
  const stores = { cluster: "devnet", walletId: "aa".repeat(32), shared: storage, own };
  assert.match(damagedListNotices(stores)[0].text, /claim links in this browser is damaged, so some can be missing\. Their funds are safe/);
});

test("An entry of the sealed vault that no longer opens counts as damaged, not as missing", () => {
  const backing = memoryStorage();
  const sealed = createSealedStorage(backing, new Uint8Array(32).fill(7));
  sealed.setItem(LOCK_POLICY_ENTRY, "{}");
  const wallet = walletRecordStore(sealed, "aa".repeat(32));
  assert.equal(writeStoredList(wallet, KEY, isNumber, [1, 2]), true);
  const name = [...backing.map.keys()].at(-1);
  const cut = backing.map.get(name).slice(0, -6);
  backing.map.set(name, cut);
  assert.equal(wallet.getItem(KEY), null);
  assert.deepEqual(readStoredList(wallet, KEY, isNumber), { items: [], damaged: true });
  assert.equal(writeStoredList(wallet, KEY, isNumber, [3]), true);
  assert.deepEqual([wallet.getItem(KEY), copies(wallet)], ["[3]", [cut]]);
});
