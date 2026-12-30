// "Did my payment land?" decides whether somebody pays twice. A spent note alone does not answer it: another payment may have
// used the note.
import assert from "node:assert/strict";
import { test } from "node:test";
import * as sdk from "../dist/index.js";
import { buildMockLedgerAccounts } from "./mock-ledger.mjs";

const digest = (label) => sdk.digestFromSeed("outcome", sdk.sha256Slices(sdk.utf8(label)));
const nullifier = (label) => sdk.digestToBytes(digest(label));
const before = [digest("deposit 1"), digest("deposit 2")];
const [change, paid] = [digest("change"), digest("paid")];
const [n1, n2] = [nullifier("note 1"), nullifier("note 2")];

/** An RPC that serves this pool as it is at `slot`. */
function rpcAt(slot, { leaves = before, nullifiers = [] } = {}) {
  const { accounts } = buildMockLedgerAccounts({ leaves, nullifiers });
  return { accounts, getMultipleAccountsWithContext: async (keys) => ({ slot, accounts: keys.map((k) => accounts.get(k) ?? null) }) };
}
const ledger = { epoch: 0, pool: { nfCount: 0, nextSeq: before.length } };
const record = (spend) => sdk.recordSpend(ledger, { nullifiers: [n1], outputs: [change, paid], validUntilSlot: 500n, ...spend });

test("a record of a payment survives being stored as JSON, and an incomplete one is refused", async () => {
  const stored = JSON.parse(JSON.stringify(record({ nullifiers: [n1, n2] })));
  assert.deepEqual(stored, record({ nullifiers: [n1, n2] }));
  assert.deepEqual([stored.nullifiers.length, stored.outputs.length, stored.sinceNfCount, stored.sinceNextSeq, stored.validUntilSlot], [2, 2, 0, 2, 500]);
  assert.deepEqual(record({ outputs: [undefined, paid] }).outputs, [sdk.bytesToHex(sdk.digestToBytes(paid))]);
  assert.throws(() => record({ nullifiers: [] }), /not the complete record/);
  for (const missing of ["nullifiers", "outputs", "validUntilSlot", "sinceNfCount", "sinceNextSeq"]) {
    const { [missing]: _, ...partial } = stored;
    await assert.rejects(sdk.findSpendOutcome(rpcAt(900, { leaves: [...before, change], nullifiers: [n1] }), partial), RangeError, missing);
  }
});

test("a payment has landed only when its own notes are on chain, not when its note is spent", async () => {
  const outcome = (rpc, spend) => sdk.findSpendOutcome(rpc, record(spend));
  const ours = { leaves: [...before, change, paid], nullifiers: [n1] };
  const another = { leaves: [...before, digest("somebody else's"), digest("more")], nullifiers: [n1] };
  assert.equal(await outcome(rpcAt(400, ours)), "landed");
  assert.equal(await outcome(rpcAt(9_000, ours)), "landed", "however long ago");
  assert.equal(await outcome(rpcAt(400, another)), "failed", "a withdrawal of the same note was faster");
  assert.equal(await outcome(rpcAt(400, { ...ours, leaves: [...before, change] })), "failed", "half of it is not it");

  // Not spent: it can land up to and including its last slot.
  for (const [slot, answer] of [[1, "open"], [500, "open"], [501, "failed"]]) assert.equal(await outcome(rpcAt(slot)), answer, `slot ${slot}`);

  // Two notes are taken together or not at all.
  const two = { nullifiers: [n1, n2] };
  assert.equal(await outcome(rpcAt(400, { ...ours, nullifiers: [n2, n1] }), two), "landed");
  assert.equal(await outcome(rpcAt(400, { ...another, nullifiers: [nullifier("other"), n2] }), two), "failed", "the second note went elsewhere");

  // The withdrawal of a whole note creates none to recognize it by.
  const whole = { outputs: [] };
  assert.equal(await outcome(rpcAt(400, { nullifiers: [n1] }), whole), "spent");
  assert.equal(await outcome(rpcAt(400), whole), "open");
  assert.equal(await outcome(rpcAt(501), whole), "failed");
});

test("the answer describes one moment, and is not given without one", async () => {
  // The payment lands between two reads: the pool is from before, one of its pages from after.
  const others = { leaves: [...before, digest("x")], nullifiers: [nullifier("y")] };
  const old = rpcAt(400, others);
  const later = rpcAt(401, { leaves: [...others.leaves, change, paid], nullifiers: [...others.nullifiers, n1] });
  const nfPage = sdk.nfPagePda(sdk.DEFAULT_PROGRAM_ID, 0, 0).address;
  const between = { getMultipleAccountsWithContext: async (keys) => (keys[0] === nfPage ? later : old).getMultipleAccountsWithContext(keys) };
  assert.equal(await sdk.findSpendOutcome(between, record()), "open", "its note is spent and its outputs are missing, but only because of the order of the reads");
  assert.equal(await sdk.findSpendOutcome(later, record()), "landed");

  const { accounts } = rpcAt(900);
  await assert.rejects(sdk.findSpendOutcome({ getMultipleAccountsRich: async (keys) => keys.map((k) => accounts.get(k) ?? null) }, record()), /which slot an answer describes/);
  await assert.rejects(sdk.findSpendOutcome(rpcAt(900, { leaves: [before[0]] }), record()), /older than the reference point/);
  await assert.rejects(sdk.findSpendOutcome({ getMultipleAccountsWithContext: async (keys) => ({ slot: 900, accounts: keys.map(() => null) }) }, record()), /missing on RPC/);
});

test("the journal of operations judges two uses of one note by the same rule", async () => {
  const hex = sdk.bytesToHex;
  const op = (operationId, extra) => ({
    operationId, cluster: "mainnet-beta", kind: "spend", label: "x", mint: "x", amountAtomic: "1", status: "submitted", signatures: [], gatewayUrl: "https://gw.example",
    nullifier1Hex: hex(n1), validUntilSlot: 500, createdAtMs: 1, updatedAtMs: 1, ...extra,
  });
  const withdrawal = op("w");
  const payment = op("p", { outputCommitmentsHex: [hex(sdk.digestToBytes(paid))] });
  const settle = async (ops, evidence) => (await sdk.reconcilePendingOperations(ops, new Set([hex(n1)]), { asOfSlot: 400, oneLedger: true, ...evidence })).map((o) => o.status);
  const leaves = (...cms) => ({ hasLeafCommitment: (cm) => cms.some((c) => hex(sdk.digestToBytes(c)) === cm) });

  assert.deepEqual(await settle([withdrawal, payment], leaves(paid)), ["failed", "confirmed"]);
  assert.deepEqual(await settle([payment, withdrawal], leaves(change)), ["failed", "confirmed"]);
  assert.deepEqual(await settle([withdrawal, payment], {}), ["submitted", "submitted"], "nobody looked for the notes yet");
  assert.deepEqual(await settle([withdrawal, op("w2")], leaves()), ["outcome_unknown", "outcome_unknown"], "nothing on chain tells them apart");
  assert.deepEqual(await settle([withdrawal, op("w2", { status: "proving" })], leaves()), ["confirmed", "proving"], "one that never left the wallet took nothing");
  assert.deepEqual(await settle([withdrawal, op("w2", { status: "failed", settledBy: "chain" })], leaves()), ["confirmed", "failed"]);
  const both = op("two", { nullifier2Hex: hex(n2), outputCommitmentsHex: payment.outputCommitmentsHex });
  assert.deepEqual(await settle([both], leaves(paid)), ["failed"], "its second note is not spent, so what took the first was something else");
});
