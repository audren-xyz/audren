import assert from "node:assert/strict";
import test from "node:test";
import { CARD_ACCOUNT_SIZE, CARD_TOMBSTONE_SIZE, MAGIC, parseCardState } from "@audren-xyz/sdk";
import { loadLib } from "./helpers/load-lib.mjs";

const { cardForLoad, CARD_LOAD_PREPARATION_SLOTS } = await loadLib("card-safety");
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

test("SOL is not paid out to an account of the Audren program, such as a closed Card", () => {
  const p = { lamports: 5n, recipientExists: true, minimum: 1n };
  assert.equal(firstSolPaymentRefusal(p), null);
  assert.match(firstSolPaymentRefusal({ ...p, programAccount: true }), /Nothing was sent/);
  assert.equal(firstSolPaymentRefusal({ ...p, programAccount: false }), null);
});
