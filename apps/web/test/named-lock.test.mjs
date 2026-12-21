import test from "node:test";
import assert from "node:assert/strict";
import { loadLib } from "./helpers/load-lib.mjs";

const { runExclusive } = await loadLib("named-lock");

async function exercise() {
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
    runExclusive("audren-test-lock", section("a", 15)),
    runExclusive("audren-test-lock", section("b", 1)),
    runExclusive("audren-test-lock", () => {
      throw new Error("refused");
    }).catch((e) => e.message),
    runExclusive("audren-test-lock", section("c", 1)),
    runExclusive("audren-test-other", section("x", 1)),
  ]);
  return { results, overlappedSameName: overlapped && !order.includes("x in"), order };
}

test("Callers of one name run one after the other, a failing one frees the next, and another name is not held up", async () => {
  const { results, order } = await exercise();
  assert.deepEqual(results, ["a", "b", "refused", "c", "x"]);
  const sameName = order.filter((step) => !step.startsWith("x"));
  assert.deepEqual(sameName, ["a in", "a out", "b in", "b out", "c in", "c out"]);
  assert.ok(order.indexOf("x in") < order.indexOf("a out"), "a different name does not wait for this one");
});

test("Without the Web Locks API the callers in this tab are still run one after the other", async () => {
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { value: {}, configurable: true });
  try {
    const { results, order } = await exercise();
    assert.deepEqual(results, ["a", "b", "refused", "c", "x"]);
    assert.deepEqual(order.filter((step) => !step.startsWith("x")), ["a in", "a out", "b in", "b out", "c in", "c out"]);
  } finally {
    if (descriptor) Object.defineProperty(globalThis, "navigator", descriptor);
    else delete globalThis.navigator;
  }
});
