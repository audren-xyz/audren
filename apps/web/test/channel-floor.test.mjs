import assert from "node:assert/strict";
import test from "node:test";
import { loadLib, memoryStorage } from "./helpers/load-lib.mjs";

const { CHANNEL_FLOOR_PREFIX, ChannelFloorNotStoredError, ChannelFloorUnreadableError, loadChannelFloor, sealFirstContact } =
  await loadLib("channel-floor");

const scope = { cluster: "mainnet-beta", walletId: "aa", recipientId: "bb" };
/** Stands in for the SDK: picks the lowest index that is at or above the floor and not on chain. */
const sealer = (onChain) => (calls) => (minChannelIndex) => {
  let index = minChannelIndex;
  while (onChain.has(index)) index++;
  calls.push(minChannelIndex);
  return { channelIndex: index, mail: `mail#${index}` };
};

test("A first-contact payment that timed out is never followed by one with the same channel index", async () => {
  const store = memoryStorage();
  const onChain = new Set();
  const calls = [];
  const seal = sealer(onChain)(calls);

  const first = await sealFirstContact(store, scope, seal);
  assert.equal(first.channelIndex, 0);
  assert.equal(loadChannelFloor(store, scope), 1, "the floor is stored before the payment is proven or sent");

  // The first payment never appears on chain. The next one must still take a higher index.
  const second = await sealFirstContact(store, scope, seal);
  assert.equal(second.channelIndex, 1);
  assert.deepEqual(calls, [0, 1]);
  assert.equal(loadChannelFloor(store, scope), 2);

  onChain.add(2).add(3);
  assert.equal((await sealFirstContact(store, scope, seal)).channelIndex, 4);
  assert.equal(loadChannelFloor(store, scope), 5);

  assert.equal(loadChannelFloor(store, { ...scope, recipientId: "cc" }), 0, "one floor per recipient");
  assert.equal(loadChannelFloor(store, { ...scope, walletId: "dd" }), 0, "one floor per wallet");
  assert.equal(loadChannelFloor(store, { ...scope, cluster: "devnet" }), 0, "one floor per network");
});

test("A floor that cannot be stored blocks the payment", async () => {
  const calls = [];
  const seal = sealer(new Set())(calls);
  const full = memoryStorage();
  full.setItem = () => {
    throw new Error("QuotaExceededError");
  };
  await assert.rejects(sealFirstContact(full, scope, seal), (e) => e instanceof ChannelFloorNotStoredError && /Nothing was sent/.test(e.message));

  const silent = memoryStorage();
  silent.setItem = () => {};
  await assert.rejects(sealFirstContact(silent, scope, seal), ChannelFloorNotStoredError, "a write that does not read back counts as not stored");

  const store = memoryStorage();
  await assert.rejects(sealFirstContact(store, scope, () => ({ channelIndex: -1 })), RangeError);
  await sealFirstContact(store, scope, seal);
  await assert.rejects(sealFirstContact(store, scope, () => ({ channelIndex: 0 })), RangeError, "an index below the floor is never accepted");
});

test("A stored floor that cannot be read stops the payment instead of counting as zero", async () => {
  const store = memoryStorage();
  const key = `${CHANNEL_FLOOR_PREFIX}${scope.cluster}:${scope.walletId}:${scope.recipientId}`;
  let sealed = 0;
  for (const damaged of ["", "seven", "-1", "1.5", "12345678901234567890"]) {
    store.setItem(key, damaged);
    assert.throws(() => loadChannelFloor(store, scope), ChannelFloorUnreadableError, JSON.stringify(damaged));
    await assert.rejects(
      sealFirstContact(store, scope, () => (sealed++, { channelIndex: 0 })),
      (e) => e instanceof ChannelFloorUnreadableError && /Nothing was sent/.test(e.message) && /claim link/.test(e.message),
    );
    assert.equal(store.getItem(key), damaged, "the damaged record is left as it is");
  }
  assert.equal(sealed, 0, "no index was taken");
});

test("Two tabs taking an index for the same recipient do so one after the other", async () => {
  const store = memoryStorage();
  const names = [];
  let inside = 0;
  let overlapped = false;
  /** A lock the way a browser provides it: one holder per name at a time. */
  const queues = new Map();
  const lock = (name, fn) => {
    names.push(name);
    const run = (queues.get(name) ?? Promise.resolve()).then(async () => {
      if (++inside > 1) overlapped = true;
      try {
        return await fn();
      } finally {
        inside--;
      }
    });
    queues.set(name, run.catch(() => {}));
    return run;
  };
  const seal = (minChannelIndex) => ({ channelIndex: minChannelIndex });
  const [a, b] = await Promise.all([sealFirstContact(store, scope, seal, lock), sealFirstContact(store, scope, seal, lock)]);
  assert.deepEqual([a.channelIndex, b.channelIndex], [0, 1]);
  assert.equal(overlapped, false);
  assert.equal(new Set(names).size, 1);
  assert.match(names[0], /mainnet-beta:aa:bb$/, "the lock is per network, wallet and recipient");

  // Reading the floor happens inside the lock: a holder that started first decides what the next one sees.
  const order = [];
  let release;
  const gate = new Promise((r) => (release = r));
  const slowLock = (name, fn) => (order.length === 0 ? (order.push("first waits"), gate.then(fn)) : (order.push("second runs"), Promise.resolve().then(fn)));
  const first = sealFirstContact(store, scope, seal, slowLock);
  const second = await sealFirstContact(store, scope, seal, slowLock);
  release();
  assert.equal(second.channelIndex, 2);
  assert.equal((await first).channelIndex, 3, "the floor is read when the lock is held, not when the payment was started");
});
