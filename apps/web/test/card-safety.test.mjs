import assert from "node:assert/strict";
import test from "node:test";
import { CARD_ACCOUNT_SIZE, CARD_NUMBERS, CARD_TOMBSTONE_SIZE, MAGIC, clusterCardNonceOffset } from "@audren-xyz/sdk";
import { loadLib, memoryStorage, readSource } from "./helpers/load-lib.mjs";

const { browserCardStart, cardForLoad, isCardOfNetwork, randomCardNumber, shownCardNumber, CARD_LOAD_PREPARATION_SLOTS } = await loadLib("card-safety");
const { firstSolPaymentRefusal } = await loadLib("withdrawal-plan");
const PID = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";

/** A CardAccount as the program lays it out: inactivity_slots at 208, reclaim_after_slot at 216. */
function card({ inactivity = 432_000n, reclaimAfter = 10_000n } = {}) {
  const data = new Uint8Array(CARD_ACCOUNT_SIZE);
  data.set(new TextEncoder().encode(MAGIC.CARD));
  const view = new DataView(data.buffer);
  view.setBigUint64(208, inactivity, true);
  view.setBigUint64(216, reclaimAfter, true);
  return { owner: PID, data };
}

test("SOL is never loaded onto a Card that is closed or that anyone may close before the load lands", () => {
  const load = (info, landsBySlot = 9_999n, isNativeSol = true) => cardForLoad(info, { programId: PID, isNativeSol, landsBySlot });
  assert.equal(load(card()).card.reclaimAfterSlot, 10_000n, "the fixture matches the account layout");
  assert.equal(load(card()).refusal, undefined);
  // The program lets anyone close the Card from `reclaim_after_slot` on.
  for (const landsBySlot of [10_000n, 10_001n, 9_999_999n]) {
    const { card: none, refusal } = load(card(), landsBySlot);
    assert.equal(none, null);
    assert.match(refusal, /anyone may close it/);
    assert.match(refusal, /Your Vault balance is unchanged/);
    assert.match(refusal, /Reclaim the Card and open a fresh one/);
  }
  assert.ok(load(card({ inactivity: 0n, reclaimAfter: 0n }), 9_999_999n).card, "a Card without a timeout cannot be closed by others");
  assert.ok(load(card(), 9_999_999n, false).card, "a token load to a closed Card fails and stays in the Vault");

  const tombstone = new Uint8Array(CARD_TOMBSTONE_SIZE);
  tombstone.set(new TextEncoder().encode(MAGIC.CARD_CLOSED));
  for (const isNativeSol of [true, false]) {
    for (const info of [null, { owner: PID, data: tombstone }, { ...card(), owner: "11111111111111111111111111111111" }]) {
      assert.match(load(info, 0n, isNativeSol).refusal, /closed on Solana/);
    }
  }
  assert.ok(CARD_LOAD_PREPARATION_SLOTS > 0n);
});

test("On devnet the wallet signs only for devnet-numbered Cards, and on mainnet only for its own", () => {
  const devnet = clusterCardNonceOffset("devnet");
  assert.equal(isCardOfNetwork("devnet", devnet), true);
  assert.equal(isCardOfNetwork("devnet", devnet + 255), true);
  assert.equal(isCardOfNetwork("mainnet-beta", 0), true);
  for (const mainnetNumber of [0, 7, 255]) assert.equal(isCardOfNetwork("devnet", mainnetNumber), false, "a mainnet Card recreated on devnet");
  assert.equal(isCardOfNetwork("mainnet-beta", devnet), false);
  assert.equal(isCardOfNetwork("devnet", NaN), false);
});

test("SOL is not paid out to an account of the Audren program, such as a closed Card", () => {
  const p = { lamports: 5n, recipientExists: true, minimum: 1n };
  assert.equal(firstSolPaymentRefusal(p), null);
  assert.match(firstSolPaymentRefusal({ ...p, programAccount: true }), /Nothing was sent/);
  assert.equal(firstSolPaymentRefusal({ ...p, programAccount: false }), null);
});

test("Each browser starts at its own random Card number, which stays inside the range a seed scan covers", () => {
  const seen = new Set(Array.from({ length: 200 }, () => randomCardNumber()));
  assert.ok(seen.size > 60, "two browsers with one seed rarely start at the same number");
  for (const n of seen) assert.ok(Number.isInteger(n) && n >= 0 && n < CARD_NUMBERS);

  const browser = memoryStorage();
  const start = browserCardStart(browser);
  assert.equal(browserCardStart(browser), start, "a browser keeps its start");
  const starts = new Set(Array.from({ length: 40 }, () => browserCardStart(memoryStorage())));
  assert.ok(starts.size > 15, "it is not the lowest free number everywhere");
  for (const damaged of ["-1", "256", "1e2", "abc", "1.5"]) {
    const n = browserCardStart({ getItem: () => damaged, setItem() {} });
    assert.ok(Number.isInteger(n) && n >= 0 && n < CARD_NUMBERS, damaged);
  }
  assert.ok(browserCardStart(null) >= 0);
});

test("The Card on display is the user's choice, then one this browser can pay from, then its own start", () => {
  assert.equal(shownCardNumber({ chosen: 4, payable: [0], start: 90 }), 4);
  assert.equal(shownCardNumber({ chosen: 0, payable: [7], start: 90 }), 0);
  assert.equal(shownCardNumber({ payable: [0, 3], start: 90 }), 0, "a Card opened before this change stays in front");
  assert.equal(shownCardNumber({ payable: [], start: 90 }), 90);

  const src = readSource("components/DemoExperience.tsx");
  const starts = src.match(/startDisplayNonce: [^,\n]+/g);
  assert.equal(starts?.length, 4);
  for (const s of starts) assert.equal(s, "startDisplayNonce: randomCardNumber()", "a search from a shared number gives two browsers one Card");
  assert.doesNotMatch(src, /cardRestore\.nonces/, "a backup must not hand its Card number to a second browser");
});
