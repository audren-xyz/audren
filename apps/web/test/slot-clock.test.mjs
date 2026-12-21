import assert from "node:assert/strict";
import test from "node:test";
import { loadLib } from "./helpers/load-lib.mjs";

const { ImplausibleSlotError, SLOT_SECONDS, createSlotClock, slotsToMinutes } = await loadLib("slot-clock");

test("Minutes shown for a number of slots all come from the one slot time", () => {
  const perMinute = 60 / SLOT_SECONDS;
  assert.equal(slotsToMinutes(perMinute), 1);
  assert.equal(slotsToMinutes(perMinute + 1), 2, "rounded up");
  assert.equal(slotsToMinutes(BigInt(perMinute) * 6n), 6);
  assert.equal(slotsToMinutes(0), 1, "never less than a minute");
  assert.equal(slotsToMinutes(-50n), 1);
});

test("A slot far from the slots already read is refused; one that fits is accepted", () => {
  let nowMs = 0;
  const clock = createSlotClock(() => nowMs);
  assert.equal(clock.accept(1_000_000), 1_000_000, "the first slot has nothing to be compared with");

  nowMs += 60_000; // one minute later the chain has advanced by about 60 / SLOT_SECONDS slots
  const expected = 1_000_000 + 60 / SLOT_SECONDS;
  assert.equal(clock.accept(expected), expected);
  assert.equal(clock.accept(expected - 200), expected - 200, "a node a little behind is still plausible");

  nowMs += 1_000;
  assert.throws(() => clock.accept(expected + 5_000_000), ImplausibleSlotError, "an overstated slot would tie funds up for as long as it claims");
  assert.throws(() => clock.accept(expected - 50_000), ImplausibleSlotError);
  for (const bad of [-1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 2]) assert.throws(() => clock.accept(bad), ImplausibleSlotError);
  assert.match(new ImplausibleSlotError().message, /The payment was not sent/);

  // A refused slot does not become the new reference.
  assert.equal(clock.accept(expected + 10), expected + 10);
});

test("Slots seen in passing are remembered, and an implausible one among them is ignored", () => {
  let nowMs = 0;
  const clock = createSlotClock(() => nowMs);
  clock.observe(500_000);
  clock.observe(900_000_000); // ignored: it does not fit the slot read a moment ago
  nowMs += 2_000;
  assert.throws(() => clock.accept(900_000_100), ImplausibleSlotError);
  assert.equal(clock.accept(500_010), 500_010);
});
