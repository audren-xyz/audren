import assert from "node:assert/strict";
import test from "node:test";
import {
  SYSTEM_PROGRAM_ID,
  base58Encode,
  buildAndSignLegacyTransaction,
  buildAndSignV1Transaction,
  buildSystemTransferIx,
  generateEd25519Signer,
} from "@audren-xyz/sdk";
import { loadLib } from "./helpers/load-lib.mjs";

const { confirmSentTransaction, signatureFromSignedWire, wireUsesBlockhash } = await loadLib("tx-signature");

const BLOCKHASH = base58Encode(new Uint8Array(32).fill(3));

test("The tracked signature is read from the signed bytes for legacy and Transaction v1 layouts", () => {
  const payer = generateEd25519Signer().signer;
  const ix = buildSystemTransferIx({ from: payer.publicKey, to: SYSTEM_PROGRAM_ID, lamports: 1n });

  const legacy = buildAndSignLegacyTransaction({ feePayer: payer, recentBlockhash: BLOCKHASH, instructions: [ix] });
  assert.equal(signatureFromSignedWire(legacy.wireBytes), legacy.signature);
  assert.equal(legacy.wireBytes[0], 1, "legacy wire starts with the signature count");

  const v1 = buildAndSignV1Transaction({
    feePayer: payer,
    recentBlockhash: BLOCKHASH,
    instructions: [ix],
    config: { computeUnitLimit: 200_000, priorityFeeLamports: 1_000n },
  });
  assert.equal(v1.wireBytes[0], 0x81);
  assert.equal(signatureFromSignedWire(v1.wireBytes), v1.signature);
});

test("A blockhash the wallet replaced while signing is noticed in both layouts", () => {
  const payer = generateEd25519Signer().signer;
  const instructions = [buildSystemTransferIx({ from: payer.publicKey, to: SYSTEM_PROGRAM_ID, lamports: 1n })];
  const other = base58Encode(new Uint8Array(32).fill(4));
  for (const build of [buildAndSignLegacyTransaction, buildAndSignV1Transaction]) {
    const { wireBytes } = build({ feePayer: payer, recentBlockhash: BLOCKHASH, instructions, config: { computeUnitLimit: 200_000, priorityFeeLamports: 1_000n } });
    assert.deepEqual([wireUsesBlockhash(wireBytes, BLOCKHASH), wireUsesBlockhash(wireBytes, other)], [true, false]);
  }
});

test("With several signers the first signature is the transaction's own", () => {
  const sigA = new Uint8Array(64).fill(7);
  const sigB = new Uint8Array(64).fill(9);
  const message = new Uint8Array(120).fill(1);

  const legacy = new Uint8Array(1 + 128 + message.length);
  legacy[0] = 2;
  legacy.set(sigA, 1);
  legacy.set(sigB, 65);
  legacy.set(message, 129);
  assert.equal(signatureFromSignedWire(legacy), base58Encode(sigA));

  const v1Message = new Uint8Array(120).fill(1);
  v1Message[0] = 0x81;
  v1Message[1] = 2;
  const v1 = new Uint8Array(v1Message.length + 128);
  v1.set(v1Message, 0);
  v1.set(sigA, v1Message.length);
  v1.set(sigB, v1Message.length + 64);
  assert.equal(signatureFromSignedWire(v1), base58Encode(sigA));
});

test("Bytes without a real signature give no signature to track", () => {
  const unsignedLegacy = new Uint8Array(200);
  unsignedLegacy[0] = 1;
  assert.equal(signatureFromSignedWire(unsignedLegacy), null, "an all-zero placeholder is not a signature");
  assert.equal(signatureFromSignedWire(new Uint8Array(10)), null);
  assert.equal(signatureFromSignedWire(new Uint8Array([0, ...new Uint8Array(100)])), null, "zero signatures");
  const shortV1 = new Uint8Array(66).fill(5);
  shortV1[0] = 0x81;
  shortV1[1] = 1;
  assert.equal(signatureFromSignedWire(shortV1), null);
});

test("A transaction that is not confirmed in time is looked up again, and sending it again is not advised", async () => {
  const wait = (confirm, outcome) =>
    confirmSentTransaction({ confirmTransaction: confirm, getSignatureOutcomes: async () => { if (!outcome) throw new Error("rpc down"); return [{ outcome, slot: 7 }]; } }, "sig-1");
  const timedOut = async () => { throw new Error("confirmation timed out"); };
  assert.equal((await wait(async () => ({ slot: 1, confirmationStatus: "confirmed" }), null)).slot, 1);
  assert.equal((await wait(timedOut, "landed")).slot, 7);
  await assert.rejects(wait(async () => { throw new Error("Transaction sig-1 failed on-chain: {}"); }, "failed"), /failed on-chain/);
  for (const outcome of ["unknown", null]) {
    await assert.rejects(wait(timedOut, outcome), (e) => /signature sig-1/.test(e.message) && /may still have gone through/.test(e.message) && !/submit again/i.test(e.message));
  }
});

test("Lost send acknowledgement still tracks the signed payment. A rejected preflight remains an error", async () => {
  const { sendSignedWalletTransaction } = await loadLib("tx-signature");
  const bytes = new Uint8Array([9]);
  const sent = [];
  const transport = { sendRawTransaction: async (wire, options) => {
    sent.push([wire, options.expectedSignature]);
    throw new Error("connection closed after submission");
  } };
  assert.deepEqual(await sendSignedWalletTransaction(transport, bytes, "known-payment"), { acknowledged: false });
  assert.deepEqual(sent, [[bytes, "known-payment"]]);
  for (const error of [new RangeError("bad input"), new Error("Solana RPC sendTransaction error (-32002): Simulation failed"),
    new Error("Solana RPC sendTransaction error (-32602): invalid parameters")]) {
    await assert.rejects(sendSignedWalletTransaction({ sendRawTransaction: async () => { throw error; } }, bytes, "known-payment"), error);
  }
  const ok = { sendRawTransaction: async () => "known-payment" };
  assert.deepEqual(await sendSignedWalletTransaction(ok, bytes, "known-payment"), { acknowledged: true });
});

test("A check the wallet extension added is named as what stopped the transaction, and only that one", async () => {
  const { sendSignedWalletTransaction } = await loadLib("tx-signature");
  const { explainOperationError } = await loadLib("gateway-url");
  const landed = (message) => confirmSentTransaction({
    confirmTransaction: async () => { throw new Error(message); }, getSignatureOutcomes: async () => [{ outcome: "failed" }],
  }, "sig-1").catch((e) => explainOperationError(e));
  const refused = (message) => sendSignedWalletTransaction({ sendRawTransaction: async () => { throw new Error(message); } }, new Uint8Array(1), "sig-1")
    .catch((e) => explainOperationError(e));
  // As Phantom's check failed on mainnet: 0.0001 USDC arrived between its simulation and the transaction.
  const guard = /wallet's own safety check stopped.*No funds moved.*Start again/;
  assert.match(await landed('Transaction sig-1 failed on-chain: {"InstructionError":[2,{"Custom":6402}]}'), guard);
  assert.match(await refused("Solana RPC sendTransaction error (-32002): Transaction simulation failed: Error processing Instruction 2: custom program error: 0x1902"), guard);
  for (const other of ['{"InstructionError":[2,{"Custom":64020}]}', '{"InstructionError":[6402,{"Custom":1}]}']) {
    assert.doesNotMatch(await landed(`Transaction sig-1 failed on-chain: ${other}`), guard);
  }
});

test("An approval given after the transaction expired is not sent: the wallet is asked again with a fresh one", async () => {
  const { signInTime, ApprovedTooLateError } = await loadLib("tx-signature");
  const hashes = [1, 2, 3, 4].map((b) => new Uint8Array(32).fill(b));
  // Each ask takes `tookMs`; the chain is at `height` afterwards. Blockhash n expires after block n * 1000.
  async function run(tookMs, heights, signedWith = (hash) => hash, deadline = {}) {
    let clock = 0, asked = 0, looked = 0, askedAgain = 0;
    const rpc = { getBlockHeight: async () => { const h = heights[looked++]; if (h === undefined) throw new Error("rpc down"); return h; }, getSlot: async () => deadline.slot };
    const prepare = async () => ({ blockhash: base58Encode(hashes[asked]), lastValidBlockHeight: (asked + 1) * 1000, n: ++asked });
    const sign = async ({ n }) => { clock += tookMs[n - 1]; return new Uint8Array([7, ...signedWith(hashes[n - 1]), 7]); };
    const result = await signInTime(rpc, prepare, sign, () => { askedAgain++; }, deadline.validUntilSlot, () => clock).catch((e) => e);
    return { used: result.prepared?.n ?? result.constructor, asked, looked, askedAgain };
  }
  assert.deepEqual(await run([5_000], []), { used: 1, asked: 1, looked: 0, askedAgain: 0 }, "a quick approval costs no request");
  assert.deepEqual(await run([50_000], [1000]), { used: 1, asked: 1, looked: 1, askedAgain: 0 }, "still valid in its last block");
  assert.deepEqual(await run([90_000, 5_000], [1001]), { used: 2, asked: 2, looked: 1, askedAgain: 1 });
  assert.deepEqual(await run([90_000, 90_000, 90_000], [1001, 2001, 3001]), { used: ApprovedTooLateError, asked: 3, looked: 3, askedAgain: 2 });
  assert.deepEqual(await run([90_000], []), { used: 1, asked: 1, looked: 1, askedAgain: 0 }, "no answer about the height: Solana decides");
  assert.deepEqual(await run([90_000], [9999], () => new Uint8Array(32).fill(99)), { used: 1, asked: 1, looked: 0, askedAgain: 0 }, "the wallet put in its own blockhash");
  // A proof or Card signature has its own deadline. A second approval that cannot settle in time is not asked for.
  const inTime = { slot: 850, validUntilSlot: 1_000n }, tooClose = { slot: 851, validUntilSlot: 1_000n };
  assert.deepEqual(await run([90_000, 5_000], [1001], undefined, inTime), { used: 2, asked: 2, looked: 1, askedAgain: 1 });
  assert.deepEqual(await run([90_000, 5_000], [1001], undefined, tooClose), { used: ApprovedTooLateError, asked: 1, looked: 1, askedAgain: 0 });
  const late = new ApprovedTooLateError();
  assert.match(late.message, /was not sent.*start again and approve within a minute/);
  assert.equal(late.__audrenWalletPromptRejected, true, "callers treat it as not sent");
});

test("Card replacement keeps the confirmed reclaim separate from a cancelled or uncertain second approval", async () => {
  const { replaceCardInTwoSteps } = await loadLib("tx-signature");
  let replaceCalls = 0;
  const reclaim = async () => "closed";
  const replace = async () => { replaceCalls++; return "opened"; };
  const fail = async () => { throw new Error("reclaim unavailable"); };
  await assert.rejects(replaceCardInTwoSteps(fail, replace), /reclaim unavailable/);
  assert.equal(replaceCalls, 0);
  for (const cause of [new Error("User declined"), new Error("Confirmation not available")]) {
    const partial = await replaceCardInTwoSteps(reclaim, async () => { throw cause; });
    assert.deepEqual(partial, { complete: false, signatures: ["closed"], cause });
  }
  assert.deepEqual(await replaceCardInTwoSteps(reclaim, replace), { complete: true, signatures: ["closed", "opened"] });
});
