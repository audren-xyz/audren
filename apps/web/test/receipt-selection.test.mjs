import assert from "node:assert/strict";
import test from "node:test";
import { loadLib } from "./helpers/load-lib.mjs";

const { receiptSelection } = await loadLib("receipt-selection");
const items = ["a", "b", "c"].map(id => ({ id, receipt: { txSignature: "tx-" + id, amount: "sensitive-value" } }));
const ids = items.map(item => item.id);

test("Changing the bundle or its signature option retires the previous manual copy", () => {
  const scope = (list = items, selected = ids, label = "Audit", signature = true, cluster = "devnet") =>
    receiptSelection(list, selected, cluster, label, signature).copyScope;
  assert.ok(scope());
  assert.doesNotMatch(scope(), /sensitive-value/);
  assert.notEqual(scope(), scope(items, ["a", "b"]));
  assert.notEqual(scope(), scope(items, ids, "Updated"));
  assert.notEqual(scope(), scope(items, ids, "Audit", false));
  assert.notEqual(scope(), scope(items, ids, "Audit", true, "mainnet-beta"));
  const changed = [...items.slice(0, 2), { id: "c", receipt: { txSignature: "changed" } }];
  assert.notEqual(scope(), scope(changed));
  assert.equal(scope(items, ids, "Audit", false), scope(changed, ids, "Audit", false));
  assert.doesNotMatch(scope(items, ids, "Audit", false), /tx-/);
});

test("Losing a selected receipt cannot silently shorten the bundle during sync", () => {
  const pending = receiptSelection(items.slice(1), ids, "devnet", "Audit", true);
  assert.equal(pending.missingReceipts, 1);
  assert.equal(pending.copyScope, "");
  assert.deepEqual([...pending.validSelectedSet], ["b", "c"]);
  const restored = receiptSelection(items, ids, "devnet", "Audit", true);
  assert.equal(restored.missingReceipts, 0);
  assert.deepEqual(restored.selectedItems, items);
  assert.ok(restored.copyScope);
  assert.equal(receiptSelection(items, [], "devnet", "Audit", true).copyScope, "");
});
