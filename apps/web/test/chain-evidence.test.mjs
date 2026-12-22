import assert from "node:assert/strict";
import test from "node:test";
import {
  LEAF_PAGE_HDR,
  LEAF_PAGE_SIZE,
  MASP_POOL_SIZE,
  NF_PAGE_HDR,
  NF_PAGE_SIZE,
  hexToBytes,
  leafPagePda,
  maspPoolPda,
  nfPagePda,
} from "@audren-xyz/sdk";
import { loadLib } from "./helpers/load-lib.mjs";

const { EvidenceUnavailableError, readCardView, readSpendEvidence } = await loadLib("settlement");

const PID = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";
const NF_A = "aa".repeat(32);
const NF_B = "bb".repeat(32);
const OUT_1 = "11".repeat(32);
const OUT_2 = "22".repeat(32);

function page(magic, size, pageId, count) {
  const d = new Uint8Array(size);
  d.set(new TextEncoder().encode(magic), 0);
  const dv = new DataView(d.buffer);
  dv.setUint32(8, 0, true);
  dv.setUint32(12, pageId, true);
  dv.setUint16(16, count, true);
  return d;
}

/** A pool with 42 notes and one spent nullifier (NF_A), whose spend created OUT_1 at position 40. */
function chainRpc({ slot = 900, blockHeight = 7_000, nfCount = 1 } = {}) {
  const pool = new Uint8Array(MASP_POOL_SIZE);
  pool.set(new TextEncoder().encode("AUDRMSP1"), 0);
  new DataView(pool.buffer).setUint32(16, 42, true);
  new DataView(pool.buffer).setUint32(32, nfCount, true);
  const nfPage = page("AUDRNFP1", NF_PAGE_SIZE, 0, 1);
  nfPage.set(hexToBytes(NF_A), NF_PAGE_HDR);
  const leafPage = page("AUDRLFP1", LEAF_PAGE_SIZE, 0, 42);
  leafPage.set(hexToBytes(OUT_1), LEAF_PAGE_HDR + 40 * 32);
  const accounts = new Map([
    [maspPoolPda(PID, 0).address, pool],
    [nfPagePda(PID, 0, 0).address, nfPage],
    [leafPagePda(PID, 0, 0).address, leafPage],
  ]);
  const calls = [];
  const read = (keys) => keys.map((k) => (accounts.has(k) ? { owner: PID, lamports: 1n, executable: false, data: accounts.get(k) } : null));
  return {
    calls,
    getAccountInfo: async (k) => read([k])[0],
    getMultipleAccountsRich: async (keys) => read(keys),
    getMultipleAccountsWithContext: async (keys, _commitment, opts) => {
      calls.push(["gma", opts?.minContextSlot]);
      return { slot, accounts: read(keys) };
    },
    getEpochInfo: async (commitment) => {
      calls.push(["getEpochInfo", commitment]);
      return { epoch: 1, slotIndex: 0, slotsInEpoch: 432_000, absoluteSlot: slot - 5, blockHeight };
    },
  };
}

const entry = (nfHex, outs, over = {}) => ({
  nfHex,
  intentKey: "k",
  recipientIds: [],
  sinceNfCount: 0,
  sinceNextSeq: 40,
  attempts: [{ nullifiersHex: [nfHex], outputCommitmentsHex: outs, validUntilSlot: "700", signerBound: false, label: "x", standing: "refused", viaGateway: true, createdAtMs: 0, ...over }],
});

test("A spent note is attributed to a recorded proof only when all of that proof's outputs are among the appended leaves", async () => {
  const rpc = chainRpc();
  const { evidence, view } = await readSpendEvidence(rpc, [entry(NF_A, [OUT_1]), entry(NF_B, [OUT_2])], { programId: PID, epoch: 0 });
  assert.equal(evidence[0].spent, true);
  assert.deepEqual([...evidence[0].outputsOnChain], [OUT_1]);
  assert.equal(evidence[1].spent, false);

  // One of two outputs found: the read does not show this proof landed, and cannot show that it did not.
  const partial = await readSpendEvidence(chainRpc(), [entry(NF_A, [OUT_1, OUT_2])], { programId: PID, epoch: 0 });
  assert.deepEqual(partial.evidence[0], { spent: true, outputsOnChain: null, spentInputs: new Set([NF_A]) });

  // Two proofs recorded for the note: the one whose outputs are all there is the one that landed.
  const twoAttempts = entry(NF_A, [OUT_2]);
  twoAttempts.attempts.push({ ...twoAttempts.attempts[0], outputCommitmentsHex: [OUT_1] });
  const second = await readSpendEvidence(chainRpc(), [twoAttempts], { programId: PID, epoch: 0 });
  assert.deepEqual([...second.evidence[0].outputsOnChain], [OUT_1]);
  assert.equal(view.asOfSlot, 900n);
  assert.equal(view.blockHeight, undefined, "no block height is fetched when no self-signed transaction is tracked");
  assert.equal(rpc.calls.some((c) => c[0] === "getEpochInfo"), false);
});

test("Outputs appended before the proof was built do not count as this proof's outputs", async () => {
  const later = entry(NF_A, [OUT_1]);
  later.sinceNextSeq = 41;
  const { evidence } = await readSpendEvidence(chainRpc(), [later], { programId: PID, epoch: 0 });
  assert.deepEqual(evidence[0], { spent: true, outputsOnChain: null, spentInputs: new Set([NF_A]) });
});

test("Leaves answered from just before the slot that spent the note do not turn a landed payment into a foreign spend", async () => {
  // The nullifier pages come from a node that has the spend; the pool and leaf pages from one a slot behind,
  // where this payment's output is not appended yet. Both answers satisfy the minimum slot the wallet asks for.
  const rpc = chainRpc();
  const behind = new Uint8Array(LEAF_PAGE_SIZE);
  behind.set(new TextEncoder().encode("AUDRLFP1"), 0);
  new DataView(behind.buffer).setUint16(16, 40, true);
  const leafKey = leafPagePda(PID, 0, 0).address;
  const poolKey = maspPoolPda(PID, 0).address;
  const base = rpc.getMultipleAccountsWithContext;
  const olderPool = async () => {
    const pool = new Uint8Array(MASP_POOL_SIZE);
    pool.set(new TextEncoder().encode("AUDRMSP1"), 0);
    new DataView(pool.buffer).setUint32(16, 40, true);
    new DataView(pool.buffer).setUint32(32, 1, true);
    return pool;
  };
  let leafReads = 0;
  const lagging = async (keys, commitment, opts) => {
    const res = await base(keys, commitment, opts);
    if (!keys.includes(leafKey) && leafReads === 0) return res;
    leafReads++;
    const pool = await olderPool();
    return {
      slot: res.slot,
      accounts: keys.map((k, i) => (k === leafKey ? { ...res.accounts[i], data: behind } : k === poolKey && res.accounts[i] ? { ...res.accounts[i], data: pool } : res.accounts[i])),
    };
  };
  rpc.getMultipleAccountsWithContext = lagging;
  rpc.getMultipleAccountsRich = async (keys) => (await lagging(keys, "confirmed", undefined)).accounts;
  rpc.getAccountInfo = async (k) => (await lagging([k], "confirmed", undefined)).accounts[0];
  const { evidence } = await readSpendEvidence(rpc, [entry(NF_A, [OUT_1])], { programId: PID, epoch: 0 });
  assert.ok(leafReads > 0, "the leaf read was answered by the node that is behind");
  assert.equal(evidence[0].spent, true);
  assert.equal(evidence[0].outputsOnChain, null, "absence of the outputs is not concluded from this read");
});

test("For a self-signed transaction the block height and the read are tied to one slot", async () => {
  const rpc = chainRpc({ slot: 900, blockHeight: 7_000 });
  const { view } = await readSpendEvidence(rpc, [entry(NF_B, [OUT_2], { signerBound: true, lastValidBlockHeight: "6000", viaGateway: false })], { programId: PID, epoch: 0 });
  assert.equal(view.blockHeight, 7_000n);
  assert.equal(view.asOfSlot, 900n);
  assert.deepEqual(rpc.calls[0], ["getEpochInfo", "confirmed"]);
  assert.equal(rpc.calls.find((c) => c[0] === "gma")[1], 895, "the account read may not be older than the slot the height was read at");
});

test("An RPC view older than the reference point is unusable, not 'not spent'", async () => {
  const stale = entry(NF_B, [OUT_2]);
  stale.sinceNfCount = 5;
  await assert.rejects(readSpendEvidence(chainRpc({ nfCount: 1 }), [stale], { programId: PID, epoch: 0 }), EvidenceUnavailableError);
  const down = chainRpc();
  down.getMultipleAccountsWithContext = async () => {
    throw new Error("503");
  };
  await assert.rejects(readSpendEvidence(down, [entry(NF_A, [OUT_1])], { programId: PID, epoch: 0 }), EvidenceUnavailableError);
});

test("A spent note with no recorded output needs no leaf read, and offers nothing to attribute it by", async () => {
  const rpc = chainRpc();
  const { evidence } = await readSpendEvidence(rpc, [entry(NF_A, [])], { programId: PID, epoch: 0 });
  assert.equal(evidence[0].spent, true);
  assert.equal(evidence[0].outputsOnChain.size, 0);

  // Of the two notes this proof spends only one is seen spent. A short read cannot say more than that.
  const pair = await readSpendEvidence(chainRpc(), [entry(NF_A, [], { nullifiersHex: [NF_A, NF_B] })], { programId: PID, epoch: 0 });
  assert.equal(pair.evidence[0].spent, true);
  assert.equal(pair.evidence[0].outputsOnChain, null);
  assert.deepEqual([...pair.evidence[0].spentInputs], [NF_A]);
});

test("A card read says closed only for a closed-card account; an account the node does not show is unknown", async () => {
  const none = { getMultipleAccountsWithContext: async () => ({ slot: 77, accounts: [null] }) };
  assert.deepEqual(await readCardView(none, "CardPda", PID), { state: "unknown", asOfSlot: 77n }, "a node that lags behind returns no account for a card that exists");
  const tombstone = new Uint8Array(16);
  tombstone.set(new TextEncoder().encode("AUDRCDCL"), 0);
  const closed = { getMultipleAccountsWithContext: async () => ({ slot: 78, accounts: [{ owner: PID, lamports: 1n, executable: false, data: tombstone }] }) };
  assert.deepEqual(await readCardView(closed, "CardPda", PID), { state: "closed", asOfSlot: 78n });
  const foreign = { getMultipleAccountsWithContext: async () => ({ slot: 79, accounts: [{ owner: "SomeoneElse", lamports: 1n, executable: false, data: new Uint8Array(288) }] }) };
  assert.deepEqual(await readCardView(foreign, "CardPda", PID), { state: "unknown", asOfSlot: 79n });
  const garbled = { getMultipleAccountsWithContext: async () => ({ slot: 80, accounts: [{ owner: PID, lamports: 1n, executable: false, data: new Uint8Array(5) }] }) };
  assert.deepEqual(await readCardView(garbled, "CardPda", PID), { state: "unknown", asOfSlot: 80n });
});
