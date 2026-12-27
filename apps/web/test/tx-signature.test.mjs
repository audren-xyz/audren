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
