import assert from "node:assert/strict";
import test from "node:test";
import { loadLib } from "./helpers/load-lib.mjs";

const { runCardDemoTap } = await loadLib("card-demo");

test("The sandbox Card reports what its checks found", async () => {
  const card = { seed: new Uint8Array(32).fill(6), nextTap: 0 };
  const first = await runCardDemoTap(card);
  assert.equal(first.ok, true);
  assert.equal(first.tapNumber, 1);
  assert.equal(card.nextTap, 1);
  assert.match(first.detail, /a changed amount fails · sending payment #1 again fails \(next is #2\) · reclaim from the seed works/);
  assert.equal((await runCardDemoTap(card)).tapNumber, 2);

  const forgetful = { seed: card.seed, get nextTap() { return 0; }, set nextTap(_) {} };
  const failed = await runCardDemoTap(forgetful);
  assert.equal(failed.ok, false, "a counter that does not move lets a payment through twice");
  assert.match(failed.detail, /PAYMENT #1 WAS ACCEPTED TWICE/);
  assert.doesNotMatch(failed.detail, /again fails/);
});
