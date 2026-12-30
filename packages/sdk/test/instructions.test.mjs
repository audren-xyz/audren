import assert from "node:assert/strict";
import { test } from "node:test";
import * as sdk from "../dist/index.js";

const key = (byte) => sdk.base58Encode(new Uint8Array(32).fill(byte));
const bytes = (byte, length = 32) => new Uint8Array(length).fill(byte);
/** SHA-256 over `flags || pubkey` of every account, then the data. The Rust builders are pinned to the same digests. */
const digest = (ix) =>
  sdk.bytesToHex(
    sdk.sha256Slices(
      ...ix.keys.flatMap((k) => [new Uint8Array([Number(k.isSigner) | (Number(k.isWritable) << 1)]), sdk.pubkeyBytes(k.pubkey)]),
      ix.data,
    ),
  );

const cardOf = (terms) => ({
  terms: { cluster: "devnet", reclaimDest: key(5), inactivitySlots: 77n, ...terms },
  cardId: bytes(2), root: bytes(3), recoveryRoot: bytes(4), hint: bytes(6, 16),
});

test("ixCardSweepClosed names the closed Card by its own parameters", () => {
  const solCard = cardOf({ assetKind: sdk.ASSET_KIND.NATIVE_SOL, mintKey: sdk.SYSTEM_PROGRAM_ID });
  const tokenCard = cardOf({ assetKind: sdk.ASSET_KIND.SPL_TOKEN, mintKey: key(6) });
  const sol = sdk.ixCardSweepClosed({ payer: key(1), card: solCard });
  const token = sdk.ixCardSweepClosed({ payer: key(1), card: tokenCard });
  assert.equal(digest(sol), "1cb947be56d077a5b475e2b393aaaa5d106897ccfbdfc8d9ebfba5f8483d01d8");
  assert.equal(digest(token), "a907e030c10507edd43c2a7e927b32f31dbdfb3a09bfaaf57e5980caec9ac4d5");
  for (const [ix, card] of [[sol, solCard], [token, tokenCard]]) {
    assert.equal(ix.data.length, 188);
    const opened = sdk.ixInitSpendingCard({ payer: key(1), card, tokenProg: sdk.SPL_TOKEN_PROGRAM_ID });
    assert.equal(ix.keys[1].pubkey, opened.cardAddress, "same address as the Card that was opened");
    assert.equal(opened.instruction.data.length, 157);
    assert.deepEqual(opened.instruction.data.slice(141), card.hint);
    const { pubkey, isWritable } = opened.instruction.keys.at(-1);
    assert.deepEqual([pubkey, isWritable], [sdk.poolConfigPda(sdk.DEFAULT_PROGRAM_ID, 0).address, false], "the pool tells the cluster");
  }
  for (const field of ["cardId", "root", "recoveryRoot", "hint"]) {
    assert.throws(() => sdk.ixCardSweepClosed({ payer: key(1), card: { ...solCard, [field]: bytes(1, 31) } }), RangeError, field);
  }
});

test("a vault is registered under its attempt, and brings the vaults that were there before", () => {
  const register = (asset, tokenProg = sdk.SPL_TOKEN_PROGRAM_ID) => sdk.ixRegisterAssetVault({ payerOrAuth: key(1), epoch: 0, asset, tokenProg });
  const token = { mint: key(6), decimals: 6 };
  const vault = (attempt, decimals = 6) => sdk.assetVaultPda(sdk.DEFAULT_PROGRAM_ID, 0, sdk.deriveAssetId(key(6), decimals, attempt)).address;

  const first = register(token);
  assert.deepEqual([first.data.length, first.data[83], first.keys.length], [84, 0, 9]);
  assert.equal(first.keys[3].pubkey, vault(0));
  const third = register({ ...token, attempt: 2 });
  assert.equal(third.data[83], 2);
  assert.equal(third.keys[3].pubkey, vault(2));
  assert.deepEqual(third.keys.slice(9), [vault(0), vault(1)].map((pubkey) => ({ pubkey, isSigner: false, isWritable: false })));
  assert.equal(new Set([vault(0), vault(1), vault(2), vault(0, 9)]).size, 4, "attempt and decimals are part of the id");

  assert.equal(register(sdk.NATIVE_SOL_ASSET, undefined).data.length, 84);
  assert.throws(() => register({ ...token, attempt: 4 }), RangeError);
  assert.throws(() => register({ mint: key(6) }), /decimals/);
  assert.throws(() => register({ ...sdk.NATIVE_SOL_ASSET, decimals: 6 }), RangeError);
  assert.throws(() => register({ ...sdk.NATIVE_SOL_ASSET, attempt: 1 }), RangeError);
  assert.throws(() => sdk.ixRegisterAssetVault({ payerOrAuth: key(1), epoch: 0, asset: token }), /tokenProg|token program/i);
});

test("a pool is opened for one cluster, written at the end of the instruction", () => {
  const open = (cluster) => sdk.ixInitMaspEpoch({ authorityPayer: key(1), epoch: 0, timelockDelaySlots: 100n, guardian: key(2), cluster });
  assert.deepEqual(open("devnet").data.slice(-32), sdk.base58Decode(sdk.CLUSTER_ID_DEVNET));
  assert.deepEqual(open(bytes(9)).data.slice(-32), bytes(9));
  assert.deepEqual(open("mainnet-beta").data, open(sdk.CLUSTER_ID_MAINNET).data);
  for (const unknown of ["localnet", "testnet", bytes(0), bytes(1, 31)]) assert.throws(() => open(unknown), Error, String(unknown));
});

test("fold instructions carry whole witnesses of one shard", () => {
  const witness = new sdk.ImtClient().buildWitness(bytes(5));
  const fold = (shard, witnesses) => sdk.ixFoldNullifiers({ epoch: 3, shard, witnesses });
  const ix = fold(5, [witness, witness]);
  assert.deepEqual([...ix.data.slice(0, 7)], [0x17, 3, 0, 0, 0, 5, 2]);
  assert.equal(ix.data.length, 7 + 2 * witness.length);
  assert.deepEqual(ix.keys, [{ pubkey: sdk.imtShardPda(sdk.DEFAULT_PROGRAM_ID, 3, 5).address, isSigner: false, isWritable: true }]);
  assert.throws(() => fold(64, [witness]), RangeError);
  assert.throws(() => fold(5, []), RangeError);
  assert.throws(() => fold(5, [witness.slice(0, 75)]), RangeError);
});

test("the attester of the destination vault signs last, and only where the program asks", () => {
  const attester = key(9);
  const assets = { srcAssetId: [1, 2], dstAssetId: [3, 4], srcMint: key(10), dstMint: key(11) };
  const programs = { srcTokProg: sdk.SPL_TOKEN_PROGRAM_ID, dstTokProg: sdk.SPL_TOKEN_PROGRAM_ID };
  const routerAccs = [{ pubkey: key(12), isSigner: false, isWritable: true }];
  const common = {
    ...assets, ...programs, payer: key(1), epoch: 0, nf1: bytes(7), liveNextSeq: 5, refundLeftover: false,
    escrowSalt: bytes(8), escrowSrcAta: key(13), escrowDstAta: key(14), memoPage1: 0,
  };
  const spend = {
    ...common, suiteId: sdk.SUITE_1IN_UNION, targetSeq: 0xffff_ffff, liveNfCount: 0, imtWit1: bytes(0, 64), swapInAmount: 10n,
    relayerFee: 0n, minOut: 1n, routerProg: key(15), recBundle: bytes(0, 146), proofInline: bytes(0, 8),
    proofBuf: { address: key(16), autoClose: true },
  };
  const router = { routerProg: key(15), routerAccs, routerIxData: bytes(1, 4) };
  const builders = {
    exec: (extra) => sdk.ixExecViaEscrowMasp({ ...spend, ...router, ...extra }),
    open: (extra) =>
      sdk.ixOpenDefiEscrow({ ...spend, expirySlot: 100n, nRouter: 1, routerIxHash: bytes(0), routerAccsHash: bytes(0), cancelHash: bytes(9), ...extra }),
    settle: (extra) => sdk.ixSettleDefiEscrow({ ...common, executeRouter: router, ...extra }),
  };
  for (const [name, build] of Object.entries(builders)) {
    const plain = build({});
    const attested = build({ dstDepositAttester: attester });
    assert.deepEqual(attested.keys, [...plain.keys, { pubkey: attester, isSigner: true, isWritable: false }], name);
    assert.deepEqual(attested.data, plain.data, name);
    // What parseAssetVault returns for a vault without an attester.
    assert.deepEqual(build({ dstDepositAttester: sdk.SYSTEM_PROGRAM_ID }), plain, name);
    if (name === "open") continue;
    // The source vault's attester signs after it, and never twice.
    const source = { pubkey: key(17), isSigner: true, isWritable: false };
    assert.deepEqual(build({ srcDepositAttester: key(17) }).keys, [...plain.keys, source], name);
    assert.deepEqual(build({ dstDepositAttester: attester, srcDepositAttester: key(17) }).keys, [...attested.keys, source], name);
    assert.deepEqual(build({ dstDepositAttester: attester, srcDepositAttester: attester }), attested, name);
    assert.deepEqual(build({ srcDepositAttester: sdk.SYSTEM_PROGRAM_ID }), plain, name);
  }
  const refund = sdk.ixSettleDefiEscrow({ ...common, dstDepositAttester: attester, srcDepositAttester: attester });
  assert.ok(refund.keys.every((k) => k.pubkey !== attester), "the timeout refund needs nobody's signature");
});

test("a swap ticket is opened with its salt and cancel hash, and ended by the key behind it", () => {
  const spendSk = sdk.AudrenWallet.fromSeed(bytes(1)).spendSk;
  const nonce = bytes(2, 12);
  const [escrowSalt, cancelKey] = [sdk.deriveEscrowSalt(spendSk, nonce), sdk.deriveTicketCancelKey(spendSk, nonce)];
  const cancelHash = sdk.ticketCancelHash(cancelKey);
  const tok = sdk.SPL_TOKEN_PROGRAM_ID;
  const common = {
    payer: key(1), epoch: 0, nf1: bytes(7), liveNextSeq: 5, refundLeftover: false, memoPage1: 0, escrowSalt,
    srcAssetId: [1, 2], dstAssetId: [3, 4], srcMint: key(10), dstMint: key(11), srcTokProg: tok, dstTokProg: tok, escrowSrcAta: key(13), escrowDstAta: key(14),
  };
  const open = (extra) => sdk.ixOpenDefiEscrow({
    ...common, suiteId: sdk.SUITE_1IN_UNION, targetSeq: 0xffff_ffff, liveNfCount: 0, imtWit1: bytes(0, 76), swapInAmount: 10n, relayerFee: 0n, minOut: 1n,
    routerProg: key(15), recBundle: bytes(0, 146), proofInline: bytes(0, 8), expirySlot: 100n, nRouter: 1, routerIxHash: bytes(0), routerAccsHash: bytes(0), cancelHash, ...extra,
  });
  const opened = open({});
  assert.deepEqual(opened.data.slice(320, 352), escrowSalt);
  assert.deepEqual(opened.data.slice(352, 384), cancelHash);
  assert.throws(() => open({ cancelHash: bytes(0) }), /cancelHash/);
  assert.throws(() => open({ escrowSalt: undefined }), /escrowSalt/);
  const authority = sdk.escrowAuthPda(sdk.DEFAULT_PROGRAM_ID, 0, common.nf1, escrowSalt).address;
  assert.ok(opened.keys.some((k) => k.pubkey === authority));
  assert.notEqual(authority, sdk.escrowAuthPda(sdk.DEFAULT_PROGRAM_ID, 0, common.nf1, bytes(8)).address, "the salt is part of the address");

  const cancel = sdk.ixSettleDefiEscrow({ ...common, cancelKey });
  assert.deepEqual([...cancel.data], [0x0e, 2, ...cancelKey]);
  const refund = sdk.ixSettleDefiEscrow(common);
  assert.deepEqual([...refund.data], [0x0e, 1]);
  assert.deepEqual(cancel.keys, refund.keys);
  assert.throws(() => sdk.ixSettleDefiEscrow({ ...common, cancelKey: cancelKey.slice(1) }), /cancelKey/);
  assert.throws(
    () => sdk.ixSettleDefiEscrow({ ...common, cancelKey, executeRouter: { routerProg: key(15), routerAccs: [], routerIxData: bytes(1) } }),
    /not both/,
  );

  // The owner finds the key again from the ticket alone; for a ticket of somebody else there is none.
  const wallet = sdk.AudrenWallet.fromSeed(bytes(1));
  assert.deepEqual(wallet.ticketCancelKey({ defiNonce: nonce, cancelHash }), cancelKey);
  assert.equal(wallet.ticketCancelKey({ defiNonce: bytes(3, 12), cancelHash }), null);
  assert.equal(sdk.AudrenWallet.fromSeed(bytes(2)).ticketCancelKey({ defiNonce: nonce, cancelHash }), null);
});

test("the first half of a split spend is read back at the program's offsets, and says null for what it does not have", () => {
  // As `ix_start_resumable_spend` writes the account: one value of its own per field, and the filler of a missing note is not zero.
  const account = ({ suite = sdk.SUITE_2IN_UNION, flags = 0xff, ext = 0x03 } = {}) => {
    const data = new Uint8Array(sdk.PROOF_STATE_SIZE);
    const dv = new DataView(data.buffer);
    data.set(sdk.utf8("AUDRPST2"), 0);
    dv.setUint32(8, 3, true);
    data.set([suite, flags, ext, 254], 12);
    [[16, 900n], [24, 70n], [32, 5n], [4272, 42n]].forEach(([off, v]) => dv.setBigUint64(off, v, true));
    for (let off = 40; off < 424; off += 32) data.fill(off / 8, off, off + 32);
    return data;
  };
  const at = (off) => bytes(off / 8);
  const addr = (off) => sdk.base58Encode(at(off));
  const always = { epoch: 3, bump: 254, expirySlot: 900n, pubAmount: 70n, relayerFee: 5n, payer: addr(40), proofHash: at(72), nf1: at(104), nonce: 42n };
  assert.deepEqual(sdk.parseProofStateHeader(account()), {
    ...always, suiteId: 3, flags: 0xff, extFlags: 3, nf2: at(136), cmChg: at(168), cmBob: at(200), recipient: addr(232), feeDest: addr(264),
    boundRelayer: addr(296), assetVault: addr(328), sbHash: at(360), bobMailHash: at(392),
  });

  const none = { nf2: null, cmChg: null, cmBob: null, recipient: null, feeDest: null, boundRelayer: null, assetVault: null, sbHash: null, bobMailHash: null };
  const only = (suite, flags, ext, fields) =>
    assert.deepEqual(sdk.parseProofStateHeader(account({ suite, flags, ext })), { ...always, suiteId: suite, flags, extFlags: ext, ...none, ...fields });
  const { HAS_CHG, HAS_BOB, HAS_SB55, HAS_BOB_CH55, HAS_BOB_XWING, BOUND_RELAYER, AUTO_CLOSE_PROOF, PROOF_IN_ACC } = sdk.SPEND_FLAGS;
  const { HAS_PUB_AMOUNT, HAS_RELAYER_FEE, HAS_TARGET_SEQ, USE_CHECKPOINT, HAS_VALID_UNTIL, HAS_MEMO_PAGE2 } = sdk.SPEND_EXT_FLAGS;
  const one = sdk.SUITE_1IN_UNION;
  only(one, AUTO_CLOSE_PROOF | PROOF_IN_ACC, HAS_TARGET_SEQ | USE_CHECKPOINT | HAS_VALID_UNTIL | HAS_MEMO_PAGE2, {});
  only(sdk.SUITE_2IN_UNION, 0, 0, { nf2: at(136) });
  only(one, HAS_CHG, 0, { cmChg: at(168) });
  only(one, HAS_CHG | HAS_SB55, 0, { cmChg: at(168), sbHash: at(360) });
  only(one, HAS_BOB, 0, { cmBob: at(200) });
  for (const mail of [HAS_BOB_CH55, HAS_BOB_XWING]) only(one, HAS_BOB | mail, 0, { cmBob: at(200), bobMailHash: at(392) });
  only(one, BOUND_RELAYER, 0, { boundRelayer: addr(296) });
  only(one, 0, HAS_PUB_AMOUNT, { recipient: addr(232), assetVault: addr(328) });
  only(one, 0, HAS_RELAYER_FEE, { feeDest: addr(264), assetVault: addr(328) });

  assert.throws(() => sdk.parseProofStateHeader(account().slice(1)), /Invalid ProofState/);
  assert.throws(() => sdk.parseProofStateHeader(account().fill(0, 7, 8)), /Invalid ProofState/);
});

// The proof covers the fee account. Without it the hash used to cover zeros, and the program refused the finished proof.
const everyField = {
  epoch: 0, suiteId: sdk.SUITE_1IN_UNION, flags: 0, targetSeq: 5, liveNextSeq: 5, liveNfCount: 0, payer: key(1), nf1: bytes(2), imtWit1: bytes(3, 76),
  assetKind: sdk.ASSET_KIND.NATIVE_SOL, assetId: [1, 2], pubAmount: 0n, relayerFee: 7n, fee: 7n, amount: 100n, swapInAmount: 100n, minOut: 50n, expirySlot: 1_000n,
  srcVault: key(4), dstVault: key(5), assetVault: key(4), escrowSrcAta: key(6), escrowDstAta: key(7), srcAssetId: [1, 2], dstAssetId: [3, 4], srcMint: key(8), dstMint: key(9),
  srcTokProg: sdk.SPL_TOKEN_PROGRAM_ID, dstTokProg: sdk.SPL_TOKEN_PROGRAM_ID, routerProg: key(10), routerIxData: bytes(1, 4), routerAccs: [{ pubkey: key(22), isSigner: false, isWritable: true }], nRouter: 1,
  routerIxHash: bytes(11), routerAccsHash: bytes(12), recBundle: bytes(13, 146), escrowSalt: bytes(14), cancelHash: bytes(15), refundLeftover: true, memoPage1: 0,
  proofInline: new Uint8Array(0), pstateNonce: 1n, proofState: key(16), proofBuf: undefined, cardPda: key(17), leafIdx: 0, proof: bytes(18, sdk.CARD_PROOF_LEN),
};
const RECIPIENT = key(20), FEE_DEST = key(21);
for (const [name, build] of Object.entries({
  computeSpendCtx: sdk.computeSpendCtx,
  computeDefiCtx: sdk.computeDefiCtx,
  computeTicketOpenCtx: sdk.computeTicketOpenCtx,
  ixSpendMasp: sdk.ixSpendMasp,
  ixExecViaEscrowMasp: sdk.ixExecViaEscrowMasp,
  ixOpenDefiEscrow: sdk.ixOpenDefiEscrow,
  ixCardPay: (p) => sdk.ixCardPay({ recipient: RECIPIENT, ...p }),
  ixStartResumableSpend: (p) => sdk.ixStartResumableSpend({ ...p, proofBuf: key(19) }).instruction,
  ixFinishResumableSpend: (p) => sdk.ixFinishResumableSpend({ ...p, proofBuf: key(19) }),
})) {
  test(`${name} refuses a fee without the account that receives it`, () => {
    assert.throws(() => build(everyField), /^Error: feeDest is missing.*`feeDest` of the gateway's quote/);
    const holds = (out, address) =>
      out instanceof Uint8Array || out.keys.some((k) => k.pubkey === address) || Buffer.from(out.data).includes(Buffer.from(sdk.base58Decode(address)));
    const paid = build({ ...everyField, feeDest: FEE_DEST });
    assert.ok(holds(paid, FEE_DEST));
    if (paid instanceof Uint8Array) assert.notDeepEqual(build({ ...everyField, feeDest: RECIPIENT }), paid, "the proof is bound to the fee account");
    build({ ...everyField, relayerFee: 0n, fee: 0n });

    if (!["computeSpendCtx", "ixSpendMasp", "ixStartResumableSpend", "ixFinishResumableSpend"].includes(name)) return;
    const withdrawal = { ...everyField, relayerFee: 0n, pubAmount: 9n };
    assert.throws(() => build(withdrawal), /^Error: recipient is missing/);
    assert.ok(holds(build({ ...withdrawal, recipient: RECIPIENT }), RECIPIENT));
    if (name === "computeSpendCtx") assert.throws(() => build({ ...withdrawal, recipient: RECIPIENT, assetVault: undefined }), /^Error: assetVault is missing.*assetVaultPda/);
  });
}

const refuses = (build, cases) => {
  build({});
  for (const [what, extra, message] of cases) assert.throws(() => build(extra), message, what);
};
const router = (count) => Array.from({ length: count }, () => ({ pubkey: key(22), isSigner: false, isWritable: true }));

test("a payment carries one kind of message for its recipient, in the proof as in the instruction", () => {
  const spend = { ...everyField, relayerFee: 0n, cmBob: sdk.digestFromSeed("t", bytes(1)) };
  const both = { bobCh55: { viewTag: bytes(1, 3), memo55: bytes(2, 55) }, bobXwing: bytes(3, 1166) };
  for (const build of [sdk.computeSpendCtx, sdk.ixSpendMasp, (p) => sdk.ixStartResumableSpend({ ...p, proofBuf: key(19) }), (p) => sdk.ixFinishResumableSpend({ ...p, hasBob: true, proofBuf: key(19) })]) {
    assert.throws(() => build({ ...spend, ...both, memoPage1: 0, ctPage: 0 }), /both bobCh55 and bobXwing/);
  }
});

test("a swap names 1 to 64 router accounts, before anybody makes a proof for it", () => {
  const swap = { ...everyField, relayerFee: 0n };
  const counts = [["none", 0], ["too many", 65], ["one that wraps around to 1", 257]];
  for (const build of [sdk.computeTicketOpenCtx, sdk.ixOpenDefiEscrow]) {
    refuses((extra) => build({ ...swap, ...extra }), counts.map(([what, nRouter]) => [what, { nRouter }, /1\.\.=64 router accounts/]));
  }
  for (const build of [sdk.computeDefiCtx, sdk.ixExecViaEscrowMasp]) {
    refuses((extra) => build({ ...swap, ...extra }), counts.map(([what, n]) => [what, { routerAccs: router(n) }, /1\.\.=64 router accounts/]));
  }
  for (const build of [sdk.computeTicketOpenCtx, sdk.computeDefiCtx, sdk.ixOpenDefiEscrow, sdk.ixExecViaEscrowMasp]) {
    refuses((extra) => build({ ...swap, ...extra }), [["nothing to sell", { swapInAmount: 0n }, /swapInAmount/], ["no lower limit", { minOut: 0n }, /minOut/]]);
  }
});

test("the upload of a two-part proof stays open for 1 to 3,600 slots", () => {
  const start = (ttlSlots) => sdk.ixStartResumableSpend({ ...everyField, relayerFee: 0n, proofBuf: key(19), ttlSlots }).instruction.data.slice(13, 21);
  for (const ttl of [1n, 3_600n]) assert.deepEqual(start(ttl), sdk.u64le(ttl));
  assert.deepEqual(start(undefined), sdk.u64le(600n));
  for (const ttl of [0n, -1n, 3_601n, 70_000n]) assert.throws(() => start(ttl), /ttlSlots must be between 1 and 3600/, String(ttl));
});

test("a pool is not opened with settings that the program refuses", () => {
  const open = (extra) => sdk.ixInitMaspEpoch({ authorityPayer: key(1), epoch: 0, timelockDelaySlots: 100n, guardian: key(2), cluster: "devnet", ...extra });
  refuses(open, [
    ["no guardian", { guardian: sdk.SYSTEM_PROGRAM_ID }, /guardian/],
    ["a time lock that is too short", { timelockDelaySlots: 99n }, /timelockDelaySlots/],
    ["one that is too long", { timelockDelaySlots: sdk.MAX_TIMELOCK_SLOTS + 1n }, /timelockDelaySlots/],
    ["no time between checkpoints", { minCkptIntervalSlots: 0n }, /minCkptIntervalSlots/],
    ["more than a day between them", { minCkptIntervalSlots: sdk.SLOTS_PER_DAY + 1n }, /minCkptIntervalSlots/],
  ]);
});

test("a piece of a proof lies inside the proof", () => {
  const write = (extra) => sdk.ixWriteProofChunk({ authority: key(1), nonce: 1n, offset: 60, totalLen: 64, chunk: bytes(1, 4), ...extra });
  refuses(write, [
    ["past the end", { offset: 61 }, /64/],
    ["an empty proof", { offset: 0, totalLen: 0, chunk: bytes(1, 0) }, /totalLen/],
    ["a proof larger than the program stores", { totalLen: sdk.PROOF_ASM_CAP + 1 }, /totalLen/],
  ]);
});

test("a card payment or swap that the program always refuses is not built", () => {
  const { BIND_PAYER, CLOSE_CARD, RE_SHIELD } = sdk.CARD_FLAGS;
  const pay = (extra) => sdk.ixCardPay({ ...everyField, fee: 0n, flags: 0, recipient: RECIPIENT, ...extra });
  refuses(pay, [
    ["a fee together with BIND_PAYER", { fee: 1n, feeDest: FEE_DEST, flags: BIND_PAYER }, /BIND_PAYER/],
    ["nothing to pay", { amount: 0n }, /amount/],
    ["a swap flag", { flags: RE_SHIELD }, /flags/],
  ]);
  pay({ amount: 0n, flags: CLOSE_CARD });

  const swap = (extra) =>
    sdk.ixCardSwap({ ...everyField, cardAta: key(23), dstAta: key(24), routerAccs: router(1), maxIn: 5n, minOut: 1n, flags: 0, ...extra });
  refuses(swap, [["no route", { routerAccs: [] }, /1\.\.=64 router accounts/], ["nothing to sell", { maxIn: 0n }, /maxIn/], ["no lower limit", { minOut: 0n }, /minOut/], ["no way back into the pool", { flags: RE_SHIELD }, /reShield/],
    ["the output into the card's own token account", { dstAta: key(23) }, /card's own token account/], ["the System Program as router", { routerProg: sdk.SYSTEM_PROGRAM_ID }, /routerProg/],
    ["Audren as router", { routerProg: sdk.DEFAULT_PROGRAM_ID }, /routerProg/], ["a program that is itself the router", { programId: everyField.routerProg }, /routerProg/]]);
  // Closing a Token-2022 account writes to its mint.
  const mintWritable = (extra) => swap(extra).keys.find((k) => k.pubkey === everyField.srcMint).isWritable;
  const token2022 = { srcTokProg: sdk.TOKEN_2022_PROGRAM_ID };
  assert.deepEqual([{ ...token2022, flags: CLOSE_CARD }, token2022, { flags: CLOSE_CARD }].map(mintWritable), [true, false, false]);
});
