import assert from "node:assert/strict";
import test from "node:test";
import * as sdk from "@audren-xyz/sdk";
import { loadLib } from "./helpers/load-lib.mjs";

const { findPaymentTransaction, transactionInstructions } = await loadLib("payment-transaction");

const { signer } = sdk.generateEd25519Signer();
const key = () => sdk.generateEd25519Signer().signer.publicKey;
const PID = sdk.DEFAULT_PROGRAM_ID;
const [RECIPIENT, FEE_DEST, MERCHANT, MINT] = [key(), key(), key(), key()];
const nf = (byte) => new Uint8Array(32).fill(byte);
const hex = (byte) => Buffer.from(nf(byte)).toString("hex");
const digest = Array(8).fill(7);
const SOL_ID = sdk.deriveAssetId(sdk.NATIVE_SOL_ASSET.mint, 9, 0);
const common = { payer: signer.publicKey, epoch: 0, assetId: SOL_ID, pubAmount: 10_778_803n, relayerFee: 221_197n, recipient: RECIPIENT, feeDest: FEE_DEST };

const one = (over = {}) =>
  sdk.ixSpendMasp({
    ...common, suiteId: sdk.SUITE_1IN_UNION, targetSeq: 9, validUntilSlot: 700n, liveNextSeq: 9, liveNfCount: 3, nf1: nf(1), imtWit1: new Uint8Array(40).fill(3),
    assetKind: sdk.ASSET_KIND.NATIVE_SOL, proofInline: new Uint8Array(90).fill(4), boundRelayer: signer.publicKey, ...over,
  });
const token = { assetKind: sdk.ASSET_KIND.SPL_TOKEN, assetId: sdk.deriveAssetId(MINT, 6, 0), mint: MINT, tokenProg: sdk.SPL_TOKEN_PROGRAM_ID };
const token2022 = { ...token, assetKind: sdk.ASSET_KIND.TOKEN_2022, tokenProg: sdk.TOKEN_2022_PROGRAM_ID };
const ASSETS = { SOL: {}, SPL: token, "Token-2022": token2022 };
const start = (over = {}) =>
  sdk.ixStartResumableSpend({
    ...common, suiteId: sdk.SUITE_2IN_UNION, pstateNonce: 1n, targetSeq: 9, validUntilSlot: 700n, nf1: nf(1), nf2: nf(2), proofBuf: key(), boundRelayer: signer.publicKey, ...over,
  });
const finish = (proofState, over = {}) =>
  sdk.ixFinishResumableSpend({
    ...common, suiteId: sdk.SUITE_2IN_UNION, proofState, proofBuf: key(), liveNextSeq: 9, liveNfCount: 3, nf1: nf(1), imtWit1: new Uint8Array(40), nf2: { nf: nf(2), imtWit: new Uint8Array(40) },
    assetKind: sdk.ASSET_KIND.NATIVE_SOL, ...over,
  });
const cardPay = (over = {}) =>
  sdk.ixCardPay({
    payer: signer.publicKey, cardPda: CARD, assetKind: sdk.ASSET_KIND.NATIVE_SOL, recipient: MERCHANT, feeDest: FEE_DEST, flags: 0, leafIdx: 300, amount: 2_000_000n, fee: 5_000n,
    expirySlot: 900n, proof: new Uint8Array(sdk.CARD_PROOF_LEN), ...over,
  });
const CARD = key();
const CARD_ATA = sdk.cardAtaPda(PID, CARD).address;
/** The same instruction with more accounts behind its own. The program ignores them. */
const withMore = (ix, ...accounts) => ({ ...ix, keys: [...ix.keys, ...accounts.map((pubkey) => ({ pubkey, isSigner: false, isWritable: true }))] });

const wire = (instructions, config = {}) =>
  sdk.buildAndSignV1Transaction({
    feePayer: signer, recentBlockhash: key(), instructions: Array.isArray(instructions) ? instructions : [instructions], config: { computeUnitLimit: 1_000, ...config }, maxWireSize: 8_192,
  }).wireBytes;

/** An RPC that has these transactions: name to an instruction, a list of them, or `{ failed }`. */
const ledger = (transactions) => {
  const reads = [];
  return {
    reads,
    call: async (method, [signature, config]) => {
      assert.deepEqual([method, config], ["getTransaction", { encoding: "base64", commitment: "confirmed", maxSupportedTransactionVersion: 2 }]);
      reads.push(signature);
      const held = transactions[signature];
      if (held instanceof Error) throw held;
      if (!held) return null;
      const bytes = held.bytes ?? wire(held.failed ?? held);
      return { meta: { err: held.failed ? { InstructionError: [0, { Custom: 7141 }] } : null }, transaction: [Buffer.from(bytes).toString("base64"), "base64"] };
    },
  };
};
const waits = [];
const find = (transactions, terms, signatures = Object.keys(transactions)) =>
  findPaymentTransaction(ledger(transactions), PID, signatures, terms, async (ms) => void waits.push(ms));

const ONE = { nullifiersHex: [hex(1)], to: RECIPIENT, amount: "10778803" };
const TWO = { ...ONE, nullifiersHex: [hex(1), hex(2)] };
const TAP = { cardPda: CARD, leafIdx: 300, to: MERCHANT, amount: "2000000" };

test("The reader finds every instruction as the SDK wrote it", () => {
  const written = [sdk.buildSystemTransferIx({ from: signer.publicKey, to: RECIPIENT, lamports: 5n }), one(), finish(key())];
  for (const config of [{}, { priorityFeeLamports: 2_000n }, { priorityFeeLamports: 2_000n, heapSize: 262_144 }]) {
    const read = transactionInstructions(wire(written, config));
    assert.deepEqual(read.map((ix) => [ix.programId, ix.accounts, Buffer.from(ix.data).toString("hex")]), written.map((ix) => [ix.programId, ix.keys.map((k) => k.pubkey), Buffer.from(ix.data).toString("hex")]));
  }
  const whole = wire(one());
  assert.throws(() => transactionInstructions(whole.slice(0, -70)), /cut off/);
  assert.throws(() => transactionInstructions(whole.slice(1)), /version 1 or 2/);
});

test("A withdrawal is recognized by its notes, amount and recipient, and by nothing less", async () => {
  // Every layout the program knows: with and without a fee, a deadline, a checkpoint; SOL and tokens.
  for (const over of [{}, { relayerFee: 0n }, { validUntilSlot: undefined }, { targetSeq: undefined }, { useCheckpoint: true }, token, { ...token, useCheckpoint: true, relayerFee: 0n }]) {
    assert.equal(await find({ settling: one(over) }, ONE), "settling", Object.keys(over).join(", "));
  }
  const others = {
    "another note": one({ nf1: nf(8) }),
    "another amount": one({ pubAmount: 10_778_804n }),
    "another recipient": one({ recipient: key() }),
    "the recipient gets only the fee": one({ recipient: key(), feeDest: RECIPIENT }),
    "it leaves change": one({ cmChg: digest }),
    "it pays somebody inside the pool": one({ cmBob: digest }),
    "only a fee of that amount": one({ pubAmount: 0n, relayerFee: 10_778_803n, feeDest: RECIPIENT }),
    "it failed": { failed: one() },
    "another program": { ...one(), programId: key() },
    "a proof upload": sdk.ixWriteProofChunk({ authority: signer.publicKey, nonce: 1n, offset: 0, totalLen: 40, chunk: new Uint8Array(40) }),
    "bytes that are no transaction": { bytes: new Uint8Array(80).fill(1) },
  };
  for (const [why, ix] of Object.entries(others)) assert.equal(await find({ settling: ix }, ONE), null, why);
  assert.equal(await find({ ...others, right: one() }, ONE, ["right", "another note", "it failed"]), "right", "the others do not hide it");
  assert.deepEqual(waits, [], "what was read is not read again");
});

test("A withdrawal of two notes is recognized by both of its transactions", async () => {
  const first = start();
  const settling = finish(first.proofStateAddress);
  assert.equal(await find({ upload: one({ nf1: nf(9) }), first: first.instruction, settling }, TWO), "settling");
  assert.equal(await find({ first: first.instruction, failed: { failed: settling }, settling }, TWO), "settling");
  const other = (over) => start(over).instruction;
  assert.equal(await find({ first: other({ relayerFee: 0n }), settling }, TWO), "settling", "without a fee");
  const cases = {
    "only the proof was checked": { first: first.instruction },
    "the second one failed": { first: first.instruction, settling: { failed: settling } },
    "the first one failed": { first: { failed: first.instruction }, settling },
    "it settles another proof": { first: first.instruction, settling: finish(key()) },
    "one other note": { first: other({ nf2: nf(8) }), settling },
    "another amount": { first: other({ pubAmount: 1n }), settling },
    "another recipient": { first: other({ recipient: key() }), settling },
    "it leaves change": { first: other({ cmChg: digest }), settling },
  };
  for (const [why, transactions] of Object.entries(cases)) assert.equal(await find(transactions, TWO), null, why);
  assert.equal(await find({ first: first.instruction, settling }, ONE), null, "it spends one note more than was asked for");
});

test("Every real withdrawal is found: SOL, SPL and Token-2022, one and two notes, self-paid and through a gateway", async () => {
  const nullifier = (byte, shard) => { const n = nf(byte); for (let i = 0; i < 256; i++) { n[0] = i; if (sdk.imtShardOf(n) === shard) return n; } };
  const shard = sdk.imtShardOf(nf(1));
  const routes = {
    "self-paid": { relayerFee: 0n, feeDest: undefined },
    gateway: {},
    "gateway without a deadline": { validUntilSlot: undefined, targetSeq: undefined },
  };
  let found = 0;
  for (const [name, asset] of Object.entries(ASSETS)) {
    for (const [route, over] of Object.entries(routes)) {
      for (const proof of [{}, { proofBuf: { address: key(), autoClose: true }, proofInline: new Uint8Array(0) }]) {
        assert.equal(await find({ settling: one({ ...asset, ...over, ...proof }) }, ONE), "settling", `one note, ${name}, ${route}`);
        found++;
      }
      // Whether both nullifiers are in one shard, and whether the page of nullifiers is full, moves the accounts.
      for (const second of [nullifier(2, shard), nullifier(2, (shard + 1) % 64)]) {
        for (const liveNfCount of [3, 255]) {
          const nf2 = second;
          const first = start({ ...asset, ...over, nf2 });
          const settling = finish(first.proofStateAddress, { ...asset, ...over, nf2: { nf: nf2, imtWit: new Uint8Array(40) }, liveNfCount });
          const terms = { ...TWO, nullifiersHex: [hex(1), Buffer.from(nf2).toString("hex")] };
          assert.equal(await find({ first: first.instruction, settling }, terms), "settling", `two notes, ${name}, ${route}, ${liveNfCount}`);
          found++;
        }
      }
    }
  }
  assert.equal(found, 54);
});

test("A transaction that pays somebody else is not this withdrawal, wherever it also names the recipient", async () => {
  // SOL goes to the account right behind the vault's. The place of a token's recipient is three further on.
  const paysOther = one({ recipient: key(), relayerFee: 0n, feeDest: undefined });
  assert.equal(await find({ settling: withMore(paysOther, key(), RECIPIENT) }, ONE), null);
  for (let more = 0; more < 6; more++) {
    assert.equal(await find({ settling: withMore(paysOther, ...Array(more).fill(RECIPIENT)) }, ONE), null, `${more} more`);
    assert.equal(await find({ settling: withMore(one({ ...token, recipient: key() }), ...Array(more).fill(RECIPIENT)) }, ONE), null, `token, ${more} more`);
  }
  assert.equal(await find({ settling: one({ ...token, recipient: key(), feeDest: RECIPIENT }) }, ONE), null, "the recipient gets only the fee");
  // A gateway can make the same proof state again for another payment of the same notes, and settle that.
  const first = start();
  for (const asset of Object.values(ASSETS)) {
    const other = finish(first.proofStateAddress, { ...asset, recipient: key() });
    assert.equal(await find({ first: first.instruction, settling: other }, TWO), null);
    assert.equal(await find({ first: first.instruction, settling: withMore(other, ...Array(6).fill(RECIPIENT)) }, TWO), null);
  }
});

test("A Card payment is recognized by Card, tap number, recipient and amount", async () => {
  assert.equal(await find({ tap: cardPay() }, TAP), "tap");
  for (const [name, asset] of Object.entries(ASSETS)) {
    for (const over of [{}, { fee: 0n, flags: sdk.CARD_FLAGS.BIND_PAYER }, { flags: 1 }]) {
      assert.equal(await find({ tap: cardPay({ ...asset, cardAta: CARD_ATA, ...over }) }, TAP), "tap", `${name} ${Object.keys(over)}`);
    }
  }
  // Somebody else is paid, and the merchant stands where the recipient of the other kind of token would.
  const paid = cardPay({ recipient: key(), fee: 0n });
  assert.equal(await find({ tap: withMore(paid, key(), key(), MERCHANT) }, TAP), null, "SOL");
  assert.equal(await find({ tap: cardPay({ ...token, cardAta: CARD_ATA, recipient: key(), feeDest: MERCHANT }) }, TAP), null, "a token");
  const others = { card: { cardPda: key() }, tap: { leafIdx: 301 }, recipient: { recipient: key() }, "fee only": { recipient: key(), feeDest: MERCHANT }, amount: { amount: 1n } };
  for (const [why, over] of Object.entries(others)) assert.equal(await find({ tap: cardPay(over) }, TAP), null, why);
  assert.equal(await find({ tap: { failed: cardPay() } }, TAP), null);
});

test("The wallet's own transaction counts when it succeeded, and an RPC that is behind is asked again", async () => {
  assert.equal(await find({ first: { failed: one() }, second: finish(key()) }, null), "second");
  assert.equal(await find({ only: { failed: one() } }, null), null);

  waits.length = 0;
  const late = { settling: undefined };
  const rpc = ledger(late);
  const wait = async (ms) => { waits.push(ms); if (waits.length === 2) late.settling = one(); };
  assert.equal(await findPaymentTransaction(rpc, PID, ["settling"], ONE, wait), "settling");
  assert.deepEqual([rpc.reads.length, waits], [3, [1_500, 1_500]]);

  const silent = ledger({ settling: new Error("HTTP 429") });
  assert.equal(await findPaymentTransaction(silent, PID, ["settling"], ONE, async () => {}), null);
  assert.equal(silent.reads.length, 4, "it gives up");

  // A gateway can name as many as it likes.
  const many = ledger({});
  await findPaymentTransaction(many, PID, Array.from({ length: 500 }, (_, i) => `s${i}`), ONE, async () => {});
  assert.deepEqual(many.reads.slice(0, 7), ["s499", "s498", "s497", "s496", "s495", "s494", "s499"]);
});
