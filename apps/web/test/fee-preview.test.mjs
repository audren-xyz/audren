import assert from "node:assert/strict";
import test from "node:test";
import { loadLib } from "./helpers/load-lib.mjs";

const { FEE_PREVIEW_DELAY_MS, isCompletePayment, scheduleFeePreview } = await loadLib("fee-preview");

/** Timers under the test's control. */
function clock() {
  let now = 0;
  let nextId = 1;
  const pending = new Map();
  const deferred = [];
  return {
    timers: {
      set: (fn, ms) => (pending.set(nextId, { at: now + ms, fn }), nextId++),
      clear: (id) => pending.delete(id),
      defer: (fn) => deferred.push(fn),
    },
    advance(ms) {
      now += ms;
      for (const fn of deferred.splice(0)) fn();
      for (const [id, t] of Array.from(pending)) {
        if (t.at <= now) {
          pending.delete(id);
          t.fn();
        }
      }
    },
  };
}

test("A payment is complete once it has an amount and, where one is needed, a valid recipient", () => {
  assert.equal(isCompletePayment({ amountAtomic: 0n }), false);
  assert.equal(isCompletePayment({ amountAtomic: 1n }), true, "a payment with no recipient field (Card load, claim link)");
  assert.equal(isCompletePayment({ amountAtomic: 1n, recipientValid: false }), false);
  assert.equal(isCompletePayment({ amountAtomic: 1n, recipientValid: true }), true);
  assert.equal(isCompletePayment({ amountAtomic: 0n, recipientValid: true }), false);
});

test("Typing does not ask the gateway once per keystroke: one request, after the form has stopped changing", () => {
  const c = clock();
  const asked = [];
  let cancelPrevious = () => {};
  // The user types "12.5" into the amount field, one character every 120 ms.
  for (const typed of ["1", "12", "12.", "12.5"]) {
    cancelPrevious();
    cancelPrevious = scheduleFeePreview({ complete: true, ask: () => asked.push(typed), clear: () => {}, timers: c.timers });
    c.advance(120);
  }
  assert.deepEqual(asked, []);
  c.advance(FEE_PREVIEW_DELAY_MS);
  assert.deepEqual(asked, ["12.5"]);
  assert.ok(FEE_PREVIEW_DELAY_MS >= 500);
});

test("An incomplete payment asks nothing and clears the preview on show", () => {
  const c = clock();
  let asked = 0;
  let cleared = 0;
  scheduleFeePreview({ complete: false, ask: () => asked++, clear: () => cleared++, timers: c.timers });
  c.advance(10 * FEE_PREVIEW_DELAY_MS);
  assert.equal(asked, 0);
  assert.equal(cleared, 1);

  // A form that changed again before the clearing ran leaves that to the newer state.
  const cancel = scheduleFeePreview({ complete: false, ask: () => asked++, clear: () => cleared++, timers: c.timers });
  cancel();
  c.advance(1);
  assert.equal(cleared, 1);

  const cancelComplete = scheduleFeePreview({ complete: true, ask: () => asked++, clear: () => cleared++, timers: c.timers });
  cancelComplete();
  c.advance(10 * FEE_PREVIEW_DELAY_MS);
  assert.equal(asked, 0, "a cancelled preview never asks");
});
