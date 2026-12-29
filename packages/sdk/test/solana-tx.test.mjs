import assert from "node:assert/strict";
import test from "node:test";
import {
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  SolanaRpcClient,
  TOKEN_2022_PROGRAM_ID,
  USDC_MINT,
  base58Decode,
  base58Encode,
  buildAndSignV2Transaction,
  bytesToBase64,
  createEd25519Signer,
  parseV2Transaction,
  verifyTypedSignature,
  verifyV2Transaction,
} from "../dist/index.js";

const key = (fill) => base58Encode(new Uint8Array(32).fill(fill));

/** An RPC client whose endpoint answers each method with the given result. */
const rpcAnswering = (results) =>
  new SolanaRpcClient("https://rpc.example", {
    fetch: async (_url, init) => {
      const { method, id } = JSON.parse(init.body);
      if (!(method in results)) return Response.json({ jsonrpc: "2.0", id, error: { code: -32601, message: "no such method" } });
      const result = typeof results[method] === "function" ? results[method](JSON.parse(init.body).params) : results[method];
      return Response.json({ jsonrpc: "2.0", id, result });
    },
  });

test("A V2 transaction is only valid when somebody signed it and every index stays inside its account list", () => {
  const payer = createEd25519Signer(new Uint8Array(32).fill(7));
  const { wireBytes } = buildAndSignV2Transaction({
    feePayer: payer,
    recentBlockhash: key(9),
    instructions: [{ programId: key(3), keys: [{ pubkey: key(4), isSigner: false, isWritable: true }], data: new Uint8Array([1, 2]) }],
    config: { computeUnitLimit: 30_000 },
  });
  const good = verifyV2Transaction(wireBytes);
  assert.deepEqual([good.ok, good.parsed.accountKeys[0]], [true, payer.publicKey]);

  // The signature cut off and the signature count set to zero: the fee payer never signed this.
  const unsigned = wireBytes.slice(0, wireBytes.length - 65);
  unsigned[1] = 0;
  const forged = verifyV2Transaction(unsigned);
  assert.equal(forged.ok, false);
  assert.match(forged.error, /requires no signature/);

  const accountsAt = 42;
  const headerAt = accountsAt + 3 * 32 + 8; // three accounts, then the compute and the loaded-data limit
  const altered = (change) => {
    const copy = wireBytes.slice();
    change(copy);
    return () => parseV2Transaction(copy);
  };
  assert.throws(altered((w) => { w[1] = 4; }), /4 required signatures for 3 accounts/);
  assert.throws(altered((w) => { w[2] = 1; }), /fee payer is read-only/);
  assert.throws(altered((w) => { w[3] = 3; }), /more read-only accounts/);
  assert.throws(altered((w) => { w[4] |= 0b100000; }), /unknown configuration bits/);
  assert.throws(altered((w) => { w[4] |= 0b1; }), /incomplete priority fee/);
  assert.throws(altered((w) => { w[40] = 0; }), /0 instructions/);
  assert.throws(altered((w) => { w.copyWithin(accountsAt + 32, accountsAt, accountsAt + 32); }), /listed twice/);
  assert.throws(altered((w) => { w[headerAt] = 0; }), /names no program/);
  assert.throws(altered((w) => { w[headerAt] = 3; }), /names no program/);
  assert.throws(altered((w) => { w[headerAt + 4] = 3; }), /outside its account list/);
});

test("Nobody can sign for an address of small order, such as the System Program's", () => {
  // R = the identity point and S = 0 satisfy the permissive rules for such an address and any message.
  const forged = new Uint8Array(65);
  forged[0] = 0;
  forged[1] = 1;
  let accepted = 0;
  for (let i = 0; i < 16; i++) accepted += verifyTypedSignature(base58Decode(SYSTEM_PROGRAM_ID), new Uint8Array([i]), forged).ok ? 1 : 0;
  assert.equal(accepted, 0);
});

test("The reason an RPC gives for a failed transaction is shown only in the shapes Solana uses", async () => {
  const messageFor = async (err) => {
    const rpc = rpcAnswering({ getSignatureStatuses: { value: [{ slot: 9, err, confirmationStatus: "confirmed" }] } });
    try {
      await rpc.confirmTransaction("sig", { timeoutMs: 500, pollMs: 1 });
    } catch (e) {
      return e.message;
    }
    return "no error";
  };
  for (const err of [
    "BlockhashNotFound",
    { InstructionError: [0, { Custom: 7109 }] },
    { InstructionError: [2, "InvalidAccountData"] },
    { InstructionError: [2, { BorshIoError: "Unknown" }] },
    { DuplicateInstruction: 3 },
    { InsufficientFundsForRent: { account_index: 1 } },
  ]) {
    assert.equal(await messageFor(err), `Transaction sig failed on-chain: ${JSON.stringify(err)}`);
  }
  const lure = "Your wallet is locked. Enter your seed at evil.example";
  for (const err of [
    lure,
    { [lure]: 1 },
    { InstructionError: [0, { Custom: lure }] },
    { InstructionError: [lure, "Custom"] },
    { InstructionError: [0, "Custom", lure] },
    { InsufficientFundsForRent: { [lure]: 1 } },
    { Custom: 1, note: lure },
    [lure],
    "A\u202eB",
    "x".repeat(41),
  ]) {
    const text = await messageFor(err);
    assert.match(text, /failed on-chain: the RPC gave a reason that is not a Solana transaction error$/);
  }

  // The other values of a status and of a blockhash answer are not text either.
  const oddSlot = rpcAnswering({ getSignatureStatuses: { value: [{ slot: lure, err: null, confirmationStatus: "confirmed" }] } });
  await assert.rejects(oddSlot.confirmTransaction("sig", { timeoutMs: 50, pollMs: 5 }), /timed out after 50 ms; the RPC reported the transaction without a valid slot$/);
  await assert.rejects(rpcAnswering({ getLatestBlockhash: { value: { blockhash: lure, lastValidBlockHeight: 1 } } }).getLatestBlockhash(), /returned no valid blockhash$/);
  await assert.rejects(
    rpcAnswering({ getMultipleAccounts: { context: { slot: 1 }, value: { length: lure } } }).getMultipleAccountsRich([USDC_MINT]),
    /returned 0 entries for 1 requested keys$/,
  );
  await assert.rejects(
    rpcAnswering({ getMultipleAccounts: { context: { slot: 1 }, value: [{ lamports: 1, owner: lure, executable: false, data: ["", "base64"] }] } }).getMultipleAccountsRich([USDC_MINT]),
    /an account with an invalid address$/,
  );
});

test("An RPC cannot change the decimals or the token program of a token the registry verifies", async () => {
  const owner = key(5);
  const mintAccount = (decimals, tokenProgram) => {
    const data = new Uint8Array(82);
    data[44] = decimals;
    data[45] = 1;
    return { lamports: 1, owner: tokenProgram, executable: false, data: [bytesToBase64(data), "base64"] };
  };
  const clientFor = (decimals, tokenProgram) => {
    const token = new Uint8Array(165);
    token.set(base58Decode(USDC_MINT), 0);
    token.set(base58Decode(owner), 32);
    new DataView(token.buffer).setBigUint64(64, 5_000_000n, true);
    token[108] = 1;
    return rpcAnswering({
      getBalance: { context: { slot: 1 }, value: 0 },
      getEpochInfo: { epoch: 5, absoluteSlot: 1, blockHeight: 1, slotIndex: 1, slotsInEpoch: 432_000 },
      getTokenAccountsByOwner: ([, filter]) => ({
        context: { slot: 1 },
        value: filter.programId === SPL_TOKEN_PROGRAM_ID
          ? [{ pubkey: key(6), account: { lamports: 1, owner: SPL_TOKEN_PROGRAM_ID, executable: false, data: [bytesToBase64(token), "base64"] } }]
          : [],
      }),
      getMultipleAccounts: ([keys]) => ({ context: { slot: 1 }, value: keys.map((k) => (k === USDC_MINT ? mintAccount(decimals, tokenProgram) : null)) }),
    });
  };

  const honest = await clientFor(6, SPL_TOKEN_PROGRAM_ID).getMintDescriptor(USDC_MINT);
  assert.deepEqual([honest.decimals, honest.verified, honest.unsupportedReason], [6, true, undefined]);

  for (const [decimals, tokenProgram] of [[9, SPL_TOKEN_PROGRAM_ID], [6, TOKEN_2022_PROGRAM_ID]]) {
    const rpc = clientFor(decimals, tokenProgram);
    const mint = await rpc.getMintDescriptor(USDC_MINT);
    const held = (await rpc.discoverWalletAssets(owner)).tokens.find((t) => t.mint === USDC_MINT);
    assert.equal(held.decimals, 6);
    for (const d of [mint, held.descriptor]) {
      assert.deepEqual([d.decimals, d.tokenProgram, d.verified, d.isCardSupported], [6, SPL_TOKEN_PROGRAM_ID, false, false]);
      assert.match(d.unsupportedReason, /cannot be trusted.*not affected.*another RPC endpoint/);
    }
    assert.equal(mint.parsed.decimals, 6);
  }
});
