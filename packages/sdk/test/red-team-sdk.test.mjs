// Red-team / blue-team regression tests for @audren-xyz/sdk covering every finding from
// Antigravity + Codex GPT-6.3 Astra max functional correctness & security triage.
import test from "node:test";
import assert from "node:assert/strict";
import {
  ASSET_KIND,
  AudrenLedgerState,
  AudrenWallet,
  COMPACT_MEMO_CAP,
  DEFAULT_PROGRAM_ID,
  ImtShardClient,
  POOL_CFG_AUTH_MEMO_COUNT_OFF,
  PqSpendingCard,
  SPEND_FLAGS,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  WSOL_MINT,
  assetIdToBytes,
  base58Encode,
  bytesEqual,
  computeDefiCtx,
  computeSpendCtx,
  computeTicketOpenCtx,
  deriveNativeSolAssetId,
  imtShardOf,
  imtShardPda,
  ixFinishResumableSpend,
  ixInitSpendingCard,
  ixSpendMasp,
  ixStartResumableSpend,
  planProofChunks,
  sendStealthXwingDeterministic,
  syncLedgerFromGateway,
} from "../dist/index.js";
import { buildMockLedgerAccounts } from "./mock-ledger.mjs";
import { serializeMode3ProveWire, serializeMode3VerifyWire, serializeSpendPublicWire, serializeSpendWitnessWire } from "../dist/prover-entry.js";

const fill = (b, n = 32) => new Uint8Array(n).fill(b);
const fakeKey = (b) => base58Encode(fill(b));

test("Alpha #3: computeSpendCtx, computeDefiCtx, and computeTicketOpenCtx normalize inactive keys to ZERO32", () => {
  const someAddr = fakeKey(0x42);
  const sBase = computeSpendCtx({
    epoch: 0, suiteId: SUITE_1IN_UNION, flags: SPEND_FLAGS.HAS_CHG, targetSeq: 5, pubAmount: 0n, relayerFee: 0n,
  });
  const sWithInactive = computeSpendCtx({
    epoch: 0, suiteId: SUITE_1IN_UNION, flags: SPEND_FLAGS.HAS_CHG, targetSeq: 5, pubAmount: 0n, relayerFee: 0n,
    recipient: someAddr, feeDest: someAddr, assetVault: someAddr,
  });
  assert.equal(bytesEqual(sBase, sWithInactive), true, "inactive recipient/feeDest/assetVault must normalize to ZERO32");

  const dBase = computeDefiCtx({
    epoch: 0, suiteId: SUITE_1IN_UNION, flags: 8, targetSeq: 5, swapInAmount: 100n, relayerFee: 0n, minOut: 50n,
    srcVault: fakeKey(1), dstVault: fakeKey(2), escrowSrcAta: fakeKey(3), escrowDstAta: fakeKey(4),
    recBundle: new Uint8Array(146), routerProg: fakeKey(5), routerIxData: new Uint8Array([1]), routerAccs: [{ pubkey: fakeKey(7), isSigner: false, isWritable: false }], escrowSalt: fill(6),
  });
  const dWithInactiveFee = computeDefiCtx({
    epoch: 0, suiteId: SUITE_1IN_UNION, flags: 8, targetSeq: 5, swapInAmount: 100n, relayerFee: 0n, minOut: 50n,
    srcVault: fakeKey(1), dstVault: fakeKey(2), escrowSrcAta: fakeKey(3), escrowDstAta: fakeKey(4),
    recBundle: new Uint8Array(146), feeDest: someAddr, routerProg: fakeKey(5), routerIxData: new Uint8Array([1]), routerAccs: [{ pubkey: fakeKey(7), isSigner: false, isWritable: false }], escrowSalt: fill(6),
  });
  assert.equal(bytesEqual(dBase, dWithInactiveFee), true, "0x05 feeDest with relayerFee=0 must normalize to ZERO32");

  const tBase = computeTicketOpenCtx({
    epoch: 0, suiteId: SUITE_1IN_UNION, flags: 0, nRouter: 1, targetSeq: 5, swapInAmount: 100n, relayerFee: 0n,
    minOut: 50n, expirySlot: 1000n, srcVault: fakeKey(1), dstVault: fakeKey(2), escrowSrcAta: fakeKey(3),
    escrowDstAta: fakeKey(4), recBundle: new Uint8Array(146), routerProg: fakeKey(5),
    routerIxHash: new Uint8Array(32), routerAccsHash: new Uint8Array(32), escrowSalt: fill(6), cancelHash: fill(7),
  });
  const tWithInactiveFee = computeTicketOpenCtx({
    epoch: 0, suiteId: SUITE_1IN_UNION, flags: 0, nRouter: 1, targetSeq: 5, swapInAmount: 100n, relayerFee: 0n,
    minOut: 50n, expirySlot: 1000n, srcVault: fakeKey(1), dstVault: fakeKey(2), escrowSrcAta: fakeKey(3),
    escrowDstAta: fakeKey(4), recBundle: new Uint8Array(146), feeDest: someAddr, routerProg: fakeKey(5),
    routerIxHash: new Uint8Array(32), routerAccsHash: new Uint8Array(32), escrowSalt: fill(6), cancelHash: fill(7),
  });
  assert.equal(bytesEqual(tBase, tWithInactiveFee), true, "0x0D feeDest with relayerFee=0 must normalize to ZERO32");
});

test("Alpha #4 & #2b: a gateway's pages are checked against the chain, and a foreign account is no nullifier shard", async () => {
  const alice = AudrenWallet.fromSeed(fill(0x55));
  const mails = Array.from({ length: 9 }, (_, i) => sendStealthXwingDeterministic(alice.ownerPk, alice.xwingPk, 1_000n, deriveNativeSolAssetId(), fill(i + 1, 64)));
  const spent = [fill(0x21)];
  const chain = buildMockLedgerAccounts({ leaves: mails.map((m) => m.cm), mails: mails.map((m, i) => ({ globalPos: i, mail: m.mail1166 })), nullifiers: spent });
  const b64 = (u) => (u ? Buffer.from(u).toString("base64") : null);
  const gateway = (ctPage0) => ({
    async ledgerPages() {
      const pages = (list) => list.map((data, pageId) => ({ pageId, dataBase64: b64(data) }));
      return {
        protocol: "audren-gateway/v1", epoch: 0, programId: DEFAULT_PROGRAM_ID, cluster: "mainnet-beta",
        snapshotNextSeq: 9, nextSeq: 9, nfCount: 1, leafPageCount: 1, nfPageCount: 1, memoPageCount: 1, ctPageCount: 2,
        poolBase64: b64(chain.poolData), configBase64: b64(chain.cfgData), checkpointRingBase64: null,
        leafPages: pages(chain.leafPages), nfPages: pages(chain.nfPages), memoPages: pages(chain.memoPages), ctPages: pages([ctPage0, chain.ctPages[1]]),
        hasMore: false, nextCursor: { fromLeafPage: 1, fromNfPage: 1, fromMemoPage: 1, fromCtPage: 2 },
      };
    },
  });
  const rpcWith = (extra = {}) => {
    const read = (k) => (k in extra ? extra[k] : (chain.accounts.get(k) ?? null));
    return { getAccountInfo: async (k) => read(k), getMultipleAccountsRich: async (ks) => ks.map(read) };
  };
  const honest = await syncLedgerFromGateway(gateway(chain.ctPages[0]), { rpc: rpcWith() });
  assert.deepEqual([honest.mails.length, honest.imt.contains(spent[0])], [9, true]);
  const forged = chain.ctPages[0].slice();
  forged[200] ^= 1;
  await assert.rejects(syncLedgerFromGateway(gateway(forged), { rpc: rpcWith() }), /history mismatch/);

  const shard = imtShardPda(DEFAULT_PROGRAM_ID, 0, imtShardOf(spent[0])).address;
  const account = chain.accounts.get(shard);
  for (const other of [{ ...account, owner: SYSTEM_PROGRAM_ID }, null]) {
    await assert.rejects(syncLedgerFromGateway(gateway(chain.ctPages[0]), { rpc: rpcWith({ [shard]: other }) }), /ImtShard|shard/i);
  }
});

test("Alpha #5: fromGmaVerified treats zero-length active memo/ct pages as absent while rejecting empty historical pages", () => {
  const { poolData, cfgData } = buildMockLedgerAccounts({ leaves: [] });

  const state = AudrenLedgerState.fromGmaVerified({
    programId: DEFAULT_PROGRAM_ID,
    poolData,
    cfgData,
    leafPages: [],
    nfPages: [],
    memoPages: [new Uint8Array(0)],
    ctPages: [new Uint8Array(0)],
  });
  assert.equal(state.memos.length, 0);
  assert.equal(state.mails.length, 0);

  // Empty historical page (page 0 when activeMemoPage = 1) MUST still be rejected!
  const cfgHist = new Uint8Array(cfgData);
  new DataView(cfgHist.buffer).setUint32(160, 1, true);
  new DataView(cfgHist.buffer).setUint32(POOL_CFG_AUTH_MEMO_COUNT_OFF, COMPACT_MEMO_CAP, true);
  assert.throws(
    () =>
      AudrenLedgerState.fromGmaVerified({
        programId: DEFAULT_PROGRAM_ID,
        poolData,
        cfgData: cfgHist,
        leafPages: [],
        nfPages: [],
        memoPages: [new Uint8Array(0), null],
        ctPages: [null],
      }),
    /Invalid CompactMemoPage #0/,
  );
});

const cardTerms = { cluster: "mainnet-beta", assetKind: ASSET_KIND.NATIVE_SOL, mintKey: SYSTEM_PROGRAM_ID, reclaimDest: fakeKey(0x99), inactivitySlots: 432_000n };
const tokenTerms = { assetKind: ASSET_KIND.SPL_TOKEN, mintKey: WSOL_MINT };
const newCard = (seed, terms = {}) => PqSpendingCard.fromSeed({ masterSeed: fill(seed), cardNumber: 5n, terms: { ...cardTerms, ...terms } });

test("Alpha #6 & Low #9: PqSpendingCard never regresses nextTap during concurrent advanceMinTap and validates amounts before persisting", async () => {
  const card = newCard(0x11);
  // Out-of-range amount MUST reject BEFORE persistNextTap runs!
  let persisted = 0;
  await assert.rejects(
    () =>
      card.signTapPersisted({
        recipient: fakeKey(2),
        relayer: SYSTEM_PROGRAM_ID,
        amount: -1n,
        fee: 0n,
        flags: 0,
        expirySlot: 1000n,
        persistNextTap: () => { persisted += 1; },
      }),
    RangeError,
  );
  assert.equal(persisted, 0, "invalid amount must not consume or persist a tap index");
  assert.equal(card.nextTap, 0);

  // Concurrent advanceMinTap(10) while persistNextTap is awaiting MUST NOT regress _nextTap to 1 or return index 0!
  let releasePersist;
  const firstSign = card.signTapPersisted({
    recipient: fakeKey(2),
    relayer: SYSTEM_PROGRAM_ID,
    amount: 500n,
    fee: 0n,
    flags: 0,
    expirySlot: 1000n,
    persistNextTap: async (n) => {
      if (n === 1) {
        await new Promise((r) => { releasePersist = r; });
      }
    },
  });
  // Yield once so persistNextTap(1) starts, then advance on-chain floor to 10
  await new Promise((r) => setImmediate(r));
  card.advanceMinTap(10);
  releasePersist();
  const res = await firstSign;
  assert.ok(res.leafIdx >= 10, `expected leafIdx >= 10 after advanceMinTap(10), got ${res.leafIdx}`);
  assert.ok(card.nextTap >= 11, `expected nextTap >= 11 after signing, got ${card.nextTap}`);
});

test("Alpha #7: a native SOL card is one card, however its mint is written", () => {
  const cards = [WSOL_MINT, SYSTEM_PROGRAM_ID, fill(0)].map((mintKey) => newCard(0x44, { mintKey }));
  for (const card of cards) {
    assert.equal(card.address, cards[0].address);
    const init = ixInitSpendingCard({ payer: fakeKey(1), card });
    assert.deepEqual([init.cardAddress, init.cardAtaAddress], [card.address, card.address], "its funding address is the card itself");
  }
});

test("Alpha #8: WASM proving serializers reject overflowing and negative integers instead of truncating", () => {
  const dummyIn = {
    spendSk: new Uint32Array(8), nk: new Uint32Array(8), rho: new Uint32Array(8),
    amount: 10n, assetId: [1, 2], slot: 0, height: 0, basePos: 0, localPath: 0, siblings: [],
  };
  const baseSpend = {
    forestRoots: Array.from({ length: 256 }, () => new Uint32Array(8)),
    forestBasePos: new Uint32Array(256),
    domainCtx: new Uint8Array(32),
    in1: dummyIn,
    chgAmount: 0n, hasChg: false, bobAmount: 0n, hasBob: false, pubTotal: 10n, pubAsset: [1, 2],
  };
  assert.throws(() => serializeSpendWitnessWire({ ...baseSpend, in1: { ...dummyIn, amount: -1n } }), RangeError);
  assert.throws(() => serializeSpendWitnessWire({ ...baseSpend, pubTotal: 1n << 64n }), RangeError);
  assert.throws(() => serializeSpendWitnessWire({ ...baseSpend, chgAmount: 1n << 64n }), RangeError);

  // The wire has zeros where a field is missing, and nobody can find a note that was made with zeros for `rho`.
  const digest = new Uint32Array(8).fill(1);
  for (const [has, owner, rho, amount] of [["hasChg", "chgOwnerPk", "chgRho", "chgAmount"], ["hasBob", "bobOwnerPk", "bobRho", "bobAmount"]]) {
    const output = { [has]: true, [owner]: digest, [rho]: digest, [amount]: 5n };
    const build = (extra) => () => serializeSpendWitnessWire({ ...baseSpend, ...output, ...extra });
    build({})();
    for (const missing of [owner, rho, amount]) assert.throws(build({ [missing]: undefined }), new RegExp(missing), `${has} without ${missing}`);
    assert.throws(build({ [has]: false }), new RegExp(has), `an amount without ${has}`);
    assert.throws(build({ [has]: undefined, [owner]: undefined, [rho]: undefined }), new RegExp(has), "an amount for nobody");
  }

  const baseMode3 = {
    programId: DEFAULT_PROGRAM_ID, epoch: 0,
    forestRoots: baseSpend.forestRoots, forestBasePos: baseSpend.forestBasePos,
    in1: dummyIn, minThreshold: 1n, expiresAtSlot: 100n,
    verifierId: new Uint8Array(32).fill(1), scopeId: 1, verifierChallenge: new Uint8Array(32).fill(2),
  };
  assert.throws(() => serializeMode3ProveWire({ ...baseMode3, epoch: 0x1_0000_0000 }), RangeError);
  assert.throws(() => serializeMode3ProveWire({ ...baseMode3, minThreshold: -1n }), RangeError);
  assert.throws(() => serializeMode3ProveWire({ ...baseMode3, expiresAtSlot: 1n << 64n }), RangeError);
  assert.throws(() => serializeMode3ProveWire({ ...baseMode3, scopeId: -1 }), RangeError);
});

test("Alpha #9: planProofChunks rejects maxChunkBytes <= 0 and caps chunk 0 at 10,192 B", () => {
  const proof = new Uint8Array(15_103).fill(7);
  assert.throws(() => planProofChunks(proof, 0, 0), RangeError);
  assert.throws(() => planProofChunks(proof, -100, 0), RangeError);
  const plan = planProofChunks(proof, 10_240, 0);
  assert.equal(plan.chunks[0].offset, 0);
  assert.equal(plan.chunks[0].data.length, 10_192, "first chunk must fit 10,240 - 48 B ProofBuf header = 10,192 B");
  assert.equal(plan.chunks[1].offset, 10_192);
  assert.equal(plan.chunks[1].data.length, 15_103 - 10_192);
});

test("Alpha Low #1-#5: SDK builders reject invalid suite/checkpoint/flag combos and IMT rejects malformed nullifiers", () => {
  const nf1 = new Uint8Array(32).fill(0x11);
  const solAsset = deriveNativeSolAssetId();
  // Low #1: 0x04 rejects suite 3
  assert.throws(
    () =>
      ixSpendMasp({
        payer: fakeKey(1), epoch: 0, suiteId: SUITE_2IN_UNION, liveNextSeq: 1, liveNfCount: 0,
        nf1, imtWit1: new Uint8Array(76), assetKind: ASSET_KIND.NATIVE_SOL, assetId: solAsset, proofInline: new Uint8Array(0),
      }),
    /SUITE_1IN_UNION/,
  );
  // Low #2: 0x14 requires nf2 with non-empty witness for suite 3
  assert.throws(
    () =>
      ixFinishResumableSpend({
        payer: fakeKey(1), epoch: 0, suiteId: SUITE_2IN_UNION, proofState: fakeKey(2), proofBuf: fakeKey(3),
        liveNextSeq: 1, liveNfCount: 0, nf1, imtWit1: new Uint8Array(76),
        assetKind: ASSET_KIND.NATIVE_SOL, assetId: solAsset,
      }),
    /nf2|witness/i,
  );
  // Low #3: useCheckpoint requires explicit non-sentinel targetSeq (0 allowed, undefined/0xffffffff rejected)
  assert.throws(
    () =>
      ixSpendMasp({
        payer: fakeKey(1), epoch: 0, suiteId: SUITE_1IN_UNION, useCheckpoint: true, targetSeq: 0xffff_ffff,
        liveNextSeq: 1, liveNfCount: 0, nf1, imtWit1: new Uint8Array(76), assetKind: ASSET_KIND.NATIVE_SOL,
        assetId: solAsset, proofInline: new Uint8Array(0),
      }),
    /targetSeq|checkpoint/i,
  );
  // targetSeq = 0 with useCheckpoint = true MUST succeed!
  assert.doesNotThrow(() =>
    ixSpendMasp({
      payer: fakeKey(1), epoch: 0, suiteId: SUITE_1IN_UNION, useCheckpoint: true, targetSeq: 0,
      liveNextSeq: 1, liveNfCount: 0, nf1, imtWit1: new Uint8Array(76), assetKind: ASSET_KIND.NATIVE_SOL,
      assetId: solAsset, proofInline: new Uint8Array(0),
    }),
  );
  // Low #4: incompatible sb55 without cmChg
  assert.throws(
    () =>
      ixStartResumableSpend({
        payer: fakeKey(1), epoch: 0, suiteId: SUITE_1IN_UNION, pstateNonce: 1n, nf1, assetId: solAsset,
        sb55: { viewTag: new Uint8Array(3), backup55: new Uint8Array(55) }, proofBuf: fakeKey(2),
      }),
    /cmChg|sb55/i,
  );
  // Low #5: ImtShardClient rejects invalid width, all-zero, and all-0xff nullifiers
  const shard = new ImtShardClient();
  assert.throws(() => shard.claim(new Uint8Array(31).fill(1)), RangeError);
  assert.throws(() => shard.claim(new Uint8Array(32).fill(0)), /interval|sentinel|predecessor|present/i);
  assert.throws(() => shard.claim(new Uint8Array(32).fill(0xff)), /interval|sentinel|upper/i);
});

test("Round 2 & 3 Blue Team: strict consumed-leaf prevention, bounded retries, strict public/private serializers & chunk cap", async () => {
  // HIGH #1: Independent advanceMinTap(1) while persistNextTap(1) is awaiting MUST NOT return consumed leaf 0!
  const raceTapCard = newCard(0x51);
  let releaseTapPersist;
  const pendingTap = raceTapCard.signTapPersisted({
    recipient: fakeKey(2),
    relayer: SYSTEM_PROGRAM_ID,
    amount: 100n,
    fee: 0n,
    flags: 0,
    expirySlot: 10_000n,
    persistNextTap: async (n) => {
      if (n === 1) await new Promise((r) => { releaseTapPersist = r; });
    },
  });
  await new Promise((r) => setImmediate(r));
  raceTapCard.advanceMinTap(1);
  releaseTapPersist();
  const tapRes = await pendingTap;
  assert.equal(tapRes.leafIdx, 1, "independent advanceMinTap(1) during persistNextTap(1) must retry and return leaf 1, never consumed leaf 0");
  assert.equal(raceTapCard.nextTap, 2);

  // Same guarantee for signSwapPersisted!
  const raceSwapCard = newCard(0x54, tokenTerms);
  let releaseSwapPersist;
  const pendingSwap = raceSwapCard.signSwapPersisted({
    dstAta: fakeKey(2),
    routerProg: fakeKey(3),
    boundPayer: SYSTEM_PROGRAM_ID,
    maxIn: 100n,
    minOut: 1n,
    flags: 0,
    expirySlot: 10_000n,
    routerIxHash: new Uint8Array(32).fill(1),
    routerAccsHash: new Uint8Array(32).fill(2),
    persistNextTap: async (n) => {
      if (n === 1) await new Promise((r) => { releaseSwapPersist = r; });
    },
  });
  await new Promise((r) => setImmediate(r));
  raceSwapCard.advanceMinTap(1);
  releaseSwapPersist();
  const swapRes = await pendingSwap;
  assert.equal(swapRes.leafIdx, 1, "signSwapPersisted must never return consumed leaf 0 after advanceMinTap(1)");
  assert.equal(raceSwapCard.nextTap, 2);

  // Pathological callback calling advanceMinTap(n) on every persist must abort after bounded retries, NOT exhaust 1,024 taps
  const raceCard = newCard(0x61);
  await assert.rejects(
    () =>
      raceCard.signTapPersisted({
        recipient: fakeKey(2),
        relayer: SYSTEM_PROGRAM_ID,
        amount: 100n,
        fee: 0n,
        flags: 0,
        expirySlot: 10_000n,
        persistNextTap: (n) => {
          raceCard.advanceMinTap(n);
        },
      }),
    /advanced repeatedly|advanceMinTap/i,
  );
  assert.ok(raceCard.nextTap < 10, `bounded retries must not exhaust 1,024 taps (nextTap=${raceCard.nextTap})`);

  // LOW #4: serializer rejects non-canonical assetId limbs (>= KoalaBear p) and > 65,535-byte domainCtx
  const dummyIn = {
    spendSk: new Uint32Array(8), nk: new Uint32Array(8), rho: new Uint32Array(8),
    amount: 10n, assetId: [1, 2], slot: 0, height: 0, basePos: 0, localPath: 0, siblings: [],
  };
  const baseSpend = {
    forestRoots: Array.from({ length: 256 }, () => new Uint32Array(8)),
    forestBasePos: new Uint32Array(256),
    domainCtx: new Uint8Array(32),
    in1: dummyIn,
    chgAmount: 0n, hasChg: false, bobAmount: 0n, hasBob: false, pubTotal: 10n, pubAsset: [1, 2],
  };
  assert.throws(() => serializeSpendWitnessWire({ ...baseSpend, pubAsset: [4294967297, 0] }), RangeError);
  assert.throws(() => serializeSpendWitnessWire({ ...baseSpend, pubAsset: [0x7f00_0001, 0] }), RangeError);
  assert.throws(() => serializeSpendWitnessWire({ ...baseSpend, domainCtx: new Uint8Array(65_536) }), RangeError);
  // Round 3 LOW #1: public verification serializers & assetIdToBytes must also reject non-canonical limbs!
  assert.throws(() => assetIdToBytes([4294967297, 0]), RangeError);
  assert.throws(
    () =>
      serializeSpendPublicWire({
        forestRoots: baseSpend.forestRoots,
        forestBasePos: baseSpend.forestBasePos,
        domainCtx: new Uint8Array(32),
        nf1: new Uint8Array(32).fill(1),
        hasChg: false,
        hasBob: false,
        pubTotal: 10n,
        pubAsset: [4294967297, 0],
      }),
    RangeError,
  );
  assert.throws(
    () =>
      serializeMode3VerifyWire({
        programId: DEFAULT_PROGRAM_ID,
        epoch: 0,
        forestRoots: baseSpend.forestRoots,
        forestBasePos: baseSpend.forestBasePos,
        nf1: new Uint8Array(32).fill(1),
        remCm: new Uint8Array(32).fill(2),
        minThreshold: 1n,
        assetId: [4294967297, 0],
        expiresAtSlot: 100n,
        currentSlot: 50n,
        verifierId: new Uint8Array(32).fill(3),
        scopeId: 1,
        verifierChallenge: new Uint8Array(32).fill(4),
      }),
    RangeError,
  );

  // LOW #5 & Round 4 LOW #3: planProofChunks caps subsequent chunks at 10,240 B AND total buffer at 32,768 B
  const bigPlan = planProofChunks(new Uint8Array(20_480).fill(9), 12_000, 0);
  assert.deepEqual(
    bigPlan.chunks.map((c) => c.data.length),
    [10_192, 10_240, 48],
    "subsequent chunks must be capped at 10,240 B Solana realloc limit",
  );
  assert.throws(
    () => planProofChunks(new Uint8Array(32_769).fill(9), 10_240, 0),
    RangeError,
    "buffered proof > 32,768 B PROOF_ASM_CAP must throw RangeError",
  );

  const resumedCanon = newCard(0x74, tokenTerms);
  // Round 4 LOW #1: invalid card tap/swap operations must reject BEFORE consuming a persisted tap index!
  let badPersists = 0;
  await assert.rejects(
    () =>
      resumedCanon.signTapPersisted({
        recipient: fakeKey(2), relayer: SYSTEM_PROGRAM_ID,
        amount: 0n, fee: 0n, flags: 0, expirySlot: 10_000n, persistNextTap: () => { badPersists++; },
      }),
    RangeError,
  );
  await assert.rejects(
    () =>
      resumedCanon.signTapPersisted({
        recipient: fakeKey(2), relayer: fakeKey(3),
        amount: 100n, fee: 10n, flags: 2, expirySlot: 10_000n, persistNextTap: () => { badPersists++; },
      }),
    RangeError,
  );
  await assert.rejects(
    () =>
      resumedCanon.signSwapPersisted({
        dstAta: fakeKey(2), routerProg: fakeKey(3), boundPayer: SYSTEM_PROGRAM_ID,
        maxIn: 100n, minOut: 0n, flags: 0, expirySlot: 10_000n,
        routerIxHash: new Uint8Array(32).fill(1), routerAccsHash: new Uint8Array(32).fill(2),
        persistNextTap: () => { badPersists++; },
      }),
    RangeError,
  );
  assert.equal(badPersists, 0, "invalid card tap/swap arguments must never invoke persistNextTap");
  assert.equal(resumedCanon.nextTap, 0);
});
