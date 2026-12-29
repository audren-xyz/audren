// Red-team / blue-team regression tests for @audren-xyz/sdk covering every finding from
// Antigravity + Codex GPT-6.3 Astra max functional correctness & security triage.
import test from "node:test";
import assert from "node:assert/strict";
import {
  ASSET_KIND,
  AudrenLedgerState,
  AudrenWallet,
  COMPACT_MEMO_CAP,
  COMPACT_MEMO_ENTRY,
  COMPACT_MEMO_HDR,
  COMPACT_MEMO_PAGE_SIZE,
  CT_PAGE_CAP,
  CT_PAGE_HDR,
  CT_PAGE_SIZE,
  CT_REC_HDR,
  CT_REC_TOTAL,
  DEFAULT_PROGRAM_ID,
  ImtClient,
  ImtShardClient,
  KEM_MODE_XWING,
  LEAF_PAGE_CAP,
  LEAF_PAGE_HDR,
  LEAF_PAGE_SIZE,
  MAGIC,
  MASP_ACT_BP_OFF,
  MASP_POOL_SIZE,
  MASP_ROOTS_OFF,
  MEMO_FLAG,
  POOL_CFG_AUTH_CT_COUNT_OFF,
  POOL_CFG_AUTH_MEMO_COUNT_OFF,
  POOL_CFG_AUTH_VERSION_OFF,
  POOL_CFG_AUTH_VERSION_V1,
  POOL_CONFIG_SIZE,
  PqSpendingCard,
  RedundantForestClient,
  SPEND_FLAGS,
  SPL_TOKEN_PROGRAM_ID,
  STEALTH_XWING_MAIL_LEN,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  WSOL_MINT,
  XWING_CT_LEN,
  assetIdToBytes,
  base58Encode,
  bytesEqual,
  cardPda,
  computeCardConfigHash,
  computeDefiCtx,
  computeLedgerSnapshotId,
  computeSpendCtx,
  computeTicketOpenCtx,
  ctPagePda,
  deriveAssetId,
  deriveCardId,
  deriveCardSeedsFromMaster,
  digestToBytes,
  discoverSpendingCards,
  findNextFreshCardNonce,
  findNextUnusedCardNonce,
  imtShardPda,
  ixFinishResumableSpend,
  ixInitSpendingCard,
  ixSpendMasp,
  ixStartResumableSpend,
  maspPoolPda,
  matchCardAccountToMasterSeed,
  memoPagePda,
  planProofChunks,
  poolConfigPda,
  sealBearerFundingMemo,
  syncLedgerFromGateway,
  utf8,
} from "../dist/index.js";
import { serializeMode3ProveWire, serializeMode3VerifyWire, serializeSpendPublicWire, serializeSpendWitnessWire } from "../dist/prover-entry.js";

const fakeKey = (b) => base58Encode(new Uint8Array(32).fill(b));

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
    recBundle: new Uint8Array(146), routerProg: fakeKey(5), routerIxData: new Uint8Array([1]), routerAccs: [],
  });
  const dWithInactiveFee = computeDefiCtx({
    epoch: 0, suiteId: SUITE_1IN_UNION, flags: 8, targetSeq: 5, swapInAmount: 100n, relayerFee: 0n, minOut: 50n,
    srcVault: fakeKey(1), dstVault: fakeKey(2), escrowSrcAta: fakeKey(3), escrowDstAta: fakeKey(4),
    recBundle: new Uint8Array(146), feeAta: someAddr, routerProg: fakeKey(5), routerIxData: new Uint8Array([1]), routerAccs: [],
  });
  assert.equal(bytesEqual(dBase, dWithInactiveFee), true, "0x05 feeAta with relayerFee=0 must normalize to ZERO32");

  const tBase = computeTicketOpenCtx({
    epoch: 0, suiteId: SUITE_1IN_UNION, flags: 0, nRouter: 1, targetSeq: 5, swapInAmount: 100n, relayerFee: 0n,
    minOut: 50n, expirySlot: 1000n, srcVault: fakeKey(1), dstVault: fakeKey(2), escrowSrcAta: fakeKey(3),
    escrowDstAta: fakeKey(4), recBundle: new Uint8Array(146), routerProg: fakeKey(5),
    routerIxHash: new Uint8Array(32), routerAccsHash: new Uint8Array(32),
  });
  const tWithInactiveFee = computeTicketOpenCtx({
    epoch: 0, suiteId: SUITE_1IN_UNION, flags: 0, nRouter: 1, targetSeq: 5, swapInAmount: 100n, relayerFee: 0n,
    minOut: 50n, expirySlot: 1000n, srcVault: fakeKey(1), dstVault: fakeKey(2), escrowSrcAta: fakeKey(3),
    escrowDstAta: fakeKey(4), recBundle: new Uint8Array(146), feeAta: someAddr, routerProg: fakeKey(5),
    routerIxHash: new Uint8Array(32), routerAccsHash: new Uint8Array(32),
  });
  assert.equal(bytesEqual(tBase, tWithInactiveFee), true, "0x0D feeAta with relayerFee=0 must normalize to ZERO32");
});

test("Alpha #4 & #2b: syncLedgerFromGateway fetches uncovered historical memo/ct pages from RPC and fetchImtShards checks owner", async () => {
  const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x55));
  const asset = deriveAssetId(WSOL_MINT);
  const leaves = [];
  for (let i = 0; i < 8; i++) {
    const nonce = new Uint8Array(12);
    nonce[0] = i + 1;
    leaves.push(sealBearerFundingMemo(alice, 1_000n, asset, nonce).cm);
  }
  const forest = RedundantForestClient.fromLeafCommitments(leaves);
  const poolData = new Uint8Array(MASP_POOL_SIZE);
  poolData.set(utf8(MAGIC.POOL), 0);
  const pdv = new DataView(poolData.buffer);
  poolData[14] = forest.sealedCount;
  pdv.setUint32(16, forest.nextSeq, true);
  poolData.set(forest.digits, 20);
  for (let i = 0; i < 44; i++) pdv.setUint32(MASP_ACT_BP_OFF + i * 4, forest.activeBasePos[i], true);
  for (let i = 0; i < 256; i++) poolData.set(digestToBytes(forest.roots[i]), MASP_ROOTS_OFF + i * 32);

  const leaf0 = new Uint8Array(LEAF_PAGE_SIZE);
  leaf0.set(utf8(MAGIC.LEAF), 0);
  new DataView(leaf0.buffer).setUint16(16, leaves.length, true);
  leaves.forEach((cm, i) => leaf0.set(digestToBytes(cm), LEAF_PAGE_HDR + i * 32));

  // Build genuine historical ctPage 0 (8 mails) while PoolConfig has activeCtPage=1 and authCtCount=0 (mid catch-up!).
  const makeCtPage = (fillByte) => {
    const page = new Uint8Array(CT_PAGE_SIZE);
    page.set(utf8(MAGIC.CTP), 0);
    const dv = new DataView(page.buffer);
    dv.setUint16(16, CT_PAGE_HDR + CT_PAGE_CAP * CT_REC_TOTAL, true);
    dv.setUint16(18, CT_PAGE_CAP, true);
    for (let i = 0; i < CT_PAGE_CAP; i++) {
      const off = CT_PAGE_HDR + i * CT_REC_TOTAL;
      dv.setUint16(off, STEALTH_XWING_MAIL_LEN, true);
      page[off + 3] = KEM_MODE_XWING;
      dv.setUint32(off + 4, i, true);
      const mail = new Uint8Array(STEALTH_XWING_MAIL_LEN).fill(fillByte);
      page.set(mail.subarray(XWING_CT_LEN, XWING_CT_LEN + 3), off + 8);
      page.set(mail, off + CT_REC_HDR);
    }
    return page;
  };
  const realCt0 = makeCtPage(0xaa);
  const forgedCt0 = makeCtPage(0xbb); // Dishonest gateway tampers uncovered historical ctPage 0!

  const cfgData = new Uint8Array(POOL_CONFIG_SIZE);
  cfgData.set(utf8(MAGIC.CFG), 0);
  const cdv = new DataView(cfgData.buffer);
  cdv.setUint32(160, 0, true); // activeMemoPage = 0
  cdv.setUint32(164, 1, true); // activeCtPage = 1
  cfgData[POOL_CFG_AUTH_VERSION_OFF] = POOL_CFG_AUTH_VERSION_V1;
  cdv.setUint32(POOL_CFG_AUTH_MEMO_COUNT_OFF, 0, true);
  cdv.setUint32(POOL_CFG_AUTH_CT_COUNT_OFF, 0, true); // Uncovered historical page 0!

  const b64 = (u) => Buffer.from(u).toString("base64");
  const poolAddr = maspPoolPda(DEFAULT_PROGRAM_ID, 0).address;
  const cfgAddr = poolConfigPda(DEFAULT_PROGRAM_ID, 0).address;
  const ct0Addr = ctPagePda(DEFAULT_PROGRAM_ID, 0, 0).address;
  const rpcAccounts = new Map([
    [poolAddr, { data: poolData, owner: DEFAULT_PROGRAM_ID }],
    [cfgAddr, { data: cfgData, owner: DEFAULT_PROGRAM_ID }],
    [ct0Addr, { data: realCt0, owner: DEFAULT_PROGRAM_ID }],
  ]);
  const requestedKeys = [];
  const rpc = {
    async getAccountInfo(k) { requestedKeys.push(k); return rpcAccounts.get(k) ?? null; },
    async getMultipleAccountsRich(ks) { requestedKeys.push(...ks); return ks.map((k) => rpcAccounts.get(k) ?? null); },
  };
  const dishonestGateway = {
    async ledgerPages() {
      return {
        protocol: "audren-gateway/v1", epoch: 0, programId: DEFAULT_PROGRAM_ID, cluster: "mainnet-beta",
        snapshotNextSeq: 8, nextSeq: 8, nfCount: 0,
        leafPageCount: 1, nfPageCount: 0, memoPageCount: 1, ctPageCount: 2,
        poolBase64: b64(poolData), configBase64: b64(cfgData), checkpointRingBase64: null,
        leafPages: [{ pageId: 0, dataBase64: b64(leaf0) }],
        nfPages: [],
        memoPages: [{ pageId: 0, dataBase64: null }],
        ctPages: [{ pageId: 0, dataBase64: b64(forgedCt0) }, { pageId: 1, dataBase64: null }],
        hasMore: false, nextCursor: { fromLeafPage: 1, fromNfPage: 0, fromMemoPage: 1, fromCtPage: 2 },
      };
    },
  };

  const synced = await syncLedgerFromGateway(dishonestGateway, { rpc });
  assert.ok(requestedKeys.includes(ct0Addr), "uncovered historical ctPage #0 MUST be fetched from trusted RPC");
  assert.equal(synced.mails[0].mail[0], 0xaa, "synced ledger MUST carry RPC-authoritative ctPage #0, not gateway forgery");

  // fetchImtShards MUST ignore/reject foreign-owned ImtShard accounts when getMultipleAccountsRich is available
  const shard0Addr = imtShardPda(DEFAULT_PROGRAM_ID, 0, 0).address;
  const fakeShard = new Uint8Array(1056);
  fakeShard.set(utf8(MAGIC.IMT), 0);
  const foreignRpc = {
    async getAccountInfo() { return { data: fakeShard, owner: SYSTEM_PROGRAM_ID }; },
    async getMultipleAccounts() { return [fakeShard]; },
    async getMultipleAccountsRich() { return [{ data: fakeShard, owner: SYSTEM_PROGRAM_ID }]; },
  };
  await synced.fetchImtShards(foreignRpc, [0], { programId: DEFAULT_PROGRAM_ID });
  assert.equal(synced.imtShards.has(0), false, "foreign-owned ImtShard MUST NOT be accepted");
});

test("Alpha #5: fromGmaVerified treats zero-length active memo/ct pages as absent while rejecting empty historical pages", () => {
  const forest = new RedundantForestClient();
  const poolData = new Uint8Array(MASP_POOL_SIZE);
  poolData.set(utf8(MAGIC.POOL), 0);
  const pdv = new DataView(poolData.buffer);
  poolData[14] = forest.sealedCount;
  pdv.setUint32(16, forest.nextSeq, true);
  poolData.set(forest.digits, 20);
  for (let i = 0; i < 44; i++) pdv.setUint32(MASP_ACT_BP_OFF + i * 4, forest.activeBasePos[i], true);
  for (let i = 0; i < 256; i++) poolData.set(digestToBytes(forest.roots[i]), MASP_ROOTS_OFF + i * 32);

  const cfgData = new Uint8Array(POOL_CONFIG_SIZE);
  cfgData.set(utf8(MAGIC.CFG), 0);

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

test("Alpha #6 & Low #9: PqSpendingCard never regresses nextTap during concurrent advanceMinTap and validates amounts before persisting", async () => {
  const card = PqSpendingCard.fromPersistedState(
    new Uint8Array(32).fill(0x11),
    new Uint8Array(32).fill(0x22),
    new Uint8Array(32).fill(0x33),
    0,
  );
  // Out-of-range amount MUST reject BEFORE persistNextTap runs!
  let persisted = 0;
  await assert.rejects(
    () =>
      card.signTapPersisted({
        cardPda: fakeKey(1),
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
    cardPda: fakeKey(1),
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

test("Alpha #7: Native SOL card derivation, initialization, and discovery canonicalize mint bytes consistently", () => {
  const master = new Uint8Array(32).fill(0x44);
  const wallet = AudrenWallet.fromSeed(master);
  const reclaim = fakeKey(0x99);

  const cardWsol = wallet.deriveSpendingCard({
    cardNonce: 0, assetKind: ASSET_KIND.NATIVE_SOL, mintKey: WSOL_MINT, reclaimDest: reclaim, inactivitySlots: 432_000n,
  });
  const cardZero = wallet.deriveSpendingCard({
    cardNonce: 0, assetKind: ASSET_KIND.NATIVE_SOL, mintKey: new Uint8Array(32), reclaimDest: reclaim, inactivitySlots: 432_000n,
  });
  assert.equal(bytesEqual(cardWsol.cardId, cardZero.cardId), true, "native SOL deriveCardId must ignore WSOL_MINT vs zero mint");

  const init = ixInitSpendingCard({
    payer: reclaim, assetKind: ASSET_KIND.NATIVE_SOL, cardId: cardWsol.cardId,
    wotsRoot: cardWsol.root, recoveryRoot: cardWsol.recoveryRoot, reclaimDest: reclaim, inactivitySlots: 432_000n,
  });
  assert.equal(init.cardAtaAddress, init.cardAddress, "native SOL card funding address is cardAddress itself");

  const cfgHash = computeCardConfigHash({
    assetKind: ASSET_KIND.NATIVE_SOL, mintKey: WSOL_MINT, wotsRoot: cardWsol.root,
    recoveryRoot: cardWsol.recoveryRoot, reclaimDest: reclaim, inactivitySlots: 432_000n,
  });
  const matched = matchCardAccountToMasterSeed(master, {
    cardId: cardWsol.cardId, wotsRoot: cardWsol.root, recoveryRoot: cardWsol.recoveryRoot,
    configHash: cfgHash, assetKind: ASSET_KIND.NATIVE_SOL, mintKey: SYSTEM_PROGRAM_ID,
    reclaimDest: reclaim, inactivitySlots: 432_000n,
  });
  assert.ok(matched !== null && matched.displayCardNonce === 0, "canonical native SOL card must match master seed");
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
  const solAsset = deriveAssetId(SYSTEM_PROGRAM_ID);
  // Low #1: 0x04 rejects suite 3
  assert.throws(
    () =>
      ixSpendMasp({
        payer: fakeKey(1), epoch: 0, suiteId: SUITE_2IN_UNION, liveNextSeq: 1, liveNfCount: 0,
        nf1, imtWit1: new Uint8Array(72), assetKind: ASSET_KIND.NATIVE_SOL, assetId: solAsset, proofInline: new Uint8Array(0),
      }),
    /SUITE_1IN_UNION/,
  );
  // Low #2: 0x14 requires nf2 with non-empty witness for suite 3
  assert.throws(
    () =>
      ixFinishResumableSpend({
        payer: fakeKey(1), epoch: 0, suiteId: SUITE_2IN_UNION, proofState: fakeKey(2), proofBuf: fakeKey(3),
        liveNextSeq: 1, liveNfCount: 0, nf1, imtWit1: new Uint8Array(72),
        assetKind: ASSET_KIND.NATIVE_SOL, assetId: solAsset,
      }),
    /nf2|witness/i,
  );
  // Low #3: useCheckpoint requires explicit non-sentinel targetSeq (0 allowed, undefined/0xffffffff rejected)
  assert.throws(
    () =>
      ixSpendMasp({
        payer: fakeKey(1), epoch: 0, suiteId: SUITE_1IN_UNION, useCheckpoint: true, targetSeq: 0xffff_ffff,
        liveNextSeq: 1, liveNfCount: 0, nf1, imtWit1: new Uint8Array(72), assetKind: ASSET_KIND.NATIVE_SOL,
        assetId: solAsset, proofInline: new Uint8Array(0),
      }),
    /targetSeq|checkpoint/i,
  );
  // targetSeq = 0 with useCheckpoint = true MUST succeed!
  assert.doesNotThrow(() =>
    ixSpendMasp({
      payer: fakeKey(1), epoch: 0, suiteId: SUITE_1IN_UNION, useCheckpoint: true, targetSeq: 0,
      liveNextSeq: 1, liveNfCount: 0, nf1, imtWit1: new Uint8Array(72), assetKind: ASSET_KIND.NATIVE_SOL,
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
  assert.throws(() => shard.insert(new Uint8Array(31).fill(1)), RangeError);
  assert.throws(() => shard.insert(new Uint8Array(32).fill(0)), /interval|sentinel|predecessor|present/i);
  assert.throws(() => shard.insert(new Uint8Array(32).fill(0xff)), /interval|sentinel|upper/i);
});

test("Round 2 & 3 Blue Team: strict consumed-leaf prevention, bounded retries, legacy SOL gMA & nonce allocation, batched fetchImtShards, strict public/private serializers & chunk cap", async () => {
  // HIGH #1: Independent advanceMinTap(1) while persistNextTap(1) is awaiting MUST NOT return consumed leaf 0!
  const raceTapCard = PqSpendingCard.fromPersistedState(
    new Uint8Array(32).fill(0x51),
    new Uint8Array(32).fill(0x52),
    new Uint8Array(32).fill(0x53),
    0,
  );
  let releaseTapPersist;
  const pendingTap = raceTapCard.signTapPersisted({
    cardPda: fakeKey(1),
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
  const raceSwapCard = PqSpendingCard.fromPersistedState(
    new Uint8Array(32).fill(0x54),
    new Uint8Array(32).fill(0x55),
    new Uint8Array(32).fill(0x56),
    0,
  );
  let releaseSwapPersist;
  const pendingSwap = raceSwapCard.signSwapPersisted({
    cardPda: fakeKey(1),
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
  const raceCard = PqSpendingCard.fromPersistedState(
    new Uint8Array(32).fill(0x61),
    new Uint8Array(32).fill(0x62),
    new Uint8Array(32).fill(0x63),
    0,
  );
  await assert.rejects(
    () =>
      raceCard.signTapPersisted({
        cardPda: fakeKey(1),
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

  // Canonical Native SOL card (ZERO32 mint) discovered via gMA mode & nonce finders!
  const master = new Uint8Array(32).fill(0x74);
  const owner = fakeKey(0x88);
  const { cardSeed, recoverySeed, nonce32 } = deriveCardSeedsFromMaster(master, 0);
  const canonicalCardId = deriveCardId({
    cardSeed,
    recoverySeed,
    nonce32,
    assetKind: ASSET_KIND.NATIVE_SOL,
    mintKey: WSOL_MINT,
    reclaimDest: owner,
    inactivitySlots: 432_000n,
  });
  const cardSigner = PqSpendingCard.fromPersistedState(cardSeed, recoverySeed, canonicalCardId, 0);
  const cardCfgHash = computeCardConfigHash({
    assetKind: ASSET_KIND.NATIVE_SOL,
    mintKey: new Uint8Array(32),
    wotsRoot: cardSigner.root,
    recoveryRoot: cardSigner.recoveryRoot,
    reclaimDest: owner,
    inactivitySlots: 432_000n,
  });
  const canonPda = cardPda(DEFAULT_PROGRAM_ID, canonicalCardId, cardCfgHash).address;
  const canonRaw = new Uint8Array(288);
  canonRaw.set(utf8(MAGIC.CARD), 0);
  canonRaw.set(canonicalCardId, 8);
  canonRaw.set(cardSigner.root, 40);
  canonRaw[72] = ASSET_KIND.NATIVE_SOL;
  canonRaw[73] = 9;
  canonRaw.set(cardSigner.recoveryRoot, 144);
  canonRaw.set(new Uint8Array(32).fill(0x88), 176);
  new DataView(canonRaw.buffer).setBigUint64(208, 432_000n, true);
  canonRaw.set(cardCfgHash, 256);

  const gmaDisc = await discoverSpendingCards(
    master,
    {
      async getAccountInfo(addr) {
        return addr === canonPda ? { data: canonRaw, owner: DEFAULT_PROGRAM_ID, lamports: 5_000_000n } : null;
      },
      async getMultipleAccountsRich(addrs) {
        return addrs.map((addr) => (addr === canonPda ? { data: canonRaw, owner: DEFAULT_PROGRAM_ID, lamports: 5_000_000n } : null));
      },
      async getMinimumBalanceForRentExemption() {
        return 2_000_000n;
      },
    },
    {
      mode: "gma",
      ownerPubkey: owner,
      maxNonce: 4,
      inactivitySlotsCandidates: [432_000n],
      assets: [{ mint: WSOL_MINT, symbol: "SOL", decimals: 9, tokenProgram: SPL_TOKEN_PROGRAM_ID, isNativeSol: true }],
    },
  );
  assert.equal(gmaDisc.active.length, 1, "gMA discovery must find canonical Native SOL card");
  assert.equal(gmaDisc.active[0].address, canonPda);
  assert.equal(bytesEqual(gmaDisc.active[0].cardId, canonicalCardId), true);
  assert.equal(gmaDisc.active[0].balance, 3_000_000n);

  // findNextUnusedCardNonce & findNextFreshCardNonce recognize canonical active cards AND tombstones!
  const activeRpc = {
    async getAccountInfo(addr) {
      return addr === canonPda ? { data: canonRaw, owner: DEFAULT_PROGRAM_ID, lamports: 5_000_000n } : null;
    },
  };
  const unusedActive = await findNextUnusedCardNonce(master, activeRpc, {
    assetKind: ASSET_KIND.NATIVE_SOL, mintKey: WSOL_MINT, reclaimDest: owner, inactivitySlots: 432_000n,
  });
  assert.equal(unusedActive.displayCardNonce, 0);
  assert.equal(unusedActive.status, "active");
  assert.equal(unusedActive.address, canonPda);

  const freshPastActive = await findNextFreshCardNonce(master, activeRpc, {
    assetKind: ASSET_KIND.NATIVE_SOL, mintKey: WSOL_MINT, reclaimDest: owner, inactivitySlots: 432_000n,
  });
  assert.equal(freshPastActive.displayCardNonce, 1);
  assert.deepEqual(freshPastActive.activeNonces, [0]);

  const tombstoneRaw = new Uint8Array(16);
  tombstoneRaw.set(utf8(MAGIC.CARD_CLOSED), 0);
  const tombRpc = {
    async getAccountInfo(addr) {
      return addr === canonPda ? { data: tombstoneRaw, owner: DEFAULT_PROGRAM_ID, lamports: 1_000_000n } : null;
    },
  };
  const unusedPastTomb = await findNextUnusedCardNonce(master, tombRpc, {
    assetKind: ASSET_KIND.NATIVE_SOL, mintKey: WSOL_MINT, reclaimDest: owner, inactivitySlots: 432_000n,
  });
  assert.equal(unusedPastTomb.displayCardNonce, 1);
  assert.deepEqual(unusedPastTomb.closedNonces, [0]);
  const freshPastTomb = await findNextFreshCardNonce(master, tombRpc, {
    assetKind: ASSET_KIND.NATIVE_SOL, mintKey: WSOL_MINT, reclaimDest: owner, inactivitySlots: 432_000n,
  });
  assert.equal(freshPastTomb.displayCardNonce, 1);
  assert.deepEqual(freshPastTomb.closedNonces, [0]);

  // MEDIUM #5: fetchImtShards batches 150 shard keys into [100, 50] chunks
  const forest = new RedundantForestClient();
  const poolData = new Uint8Array(MASP_POOL_SIZE);
  poolData.set(utf8(MAGIC.POOL), 0);
  const pdv = new DataView(poolData.buffer);
  for (let i = 0; i < 44; i++) pdv.setUint32(MASP_ACT_BP_OFF + i * 4, forest.activeBasePos[i], true);
  for (let i = 0; i < 256; i++) poolData.set(digestToBytes(forest.roots[i]), MASP_ROOTS_OFF + i * 32);
  const cfgData = new Uint8Array(POOL_CONFIG_SIZE);
  cfgData.set(utf8(MAGIC.CFG), 0);
  const ledger = AudrenLedgerState.fromGmaVerified({
    programId: DEFAULT_PROGRAM_ID, poolData, cfgData, leafPages: [], nfPages: [], memoPages: [null], ctPages: [null],
  });
  const batchSizes = [];
  const shardIds = Array.from({ length: 150 }, (_, i) => i);
  const shardMap = new Map();
  for (const s of shardIds) {
    const raw = new Uint8Array(1056);
    raw.set(utf8(MAGIC.IMT), 0);
    raw[12] = s;
    new DataView(raw.buffer).setUint32(16, 1, true);
    shardMap.set(imtShardPda(DEFAULT_PROGRAM_ID, 0, s).address, { data: raw, owner: DEFAULT_PROGRAM_ID });
  }
  await ledger.fetchImtShards(
    {
      async getAccountInfo() { return null; },
      async getMultipleAccountsRich(keys) {
        if (keys.length > 100) throw new Error(`RPC max batch 100 exceeded: ${keys.length}`);
        batchSizes.push(keys.length);
        return keys.map((k) => shardMap.get(k) ?? null);
      },
    },
    shardIds,
    { programId: DEFAULT_PROGRAM_ID },
  );
  assert.deepEqual(batchSizes, [100, 50], "fetchImtShards must batch in chunks of <= 100 keys");
  assert.equal(ledger.imtShards.size, 150);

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
    "buffered proof > 32,768 B MAX_PROOF_BUF_BYTES must throw RangeError",
  );

  // wallet.deriveSpendingCard({ expectedCardId }) resumes canonical native SOL card and rejects mismatched IDs
  const canonWallet = AudrenWallet.fromSeed(master);
  const resumedCanon = canonWallet.deriveSpendingCard({
    cardNonce: 0, assetKind: ASSET_KIND.NATIVE_SOL, mintKey: new Uint8Array(32), reclaimDest: owner,
    inactivitySlots: 432_000n, expectedCardId: canonicalCardId,
  });
  assert.equal(bytesEqual(resumedCanon.cardId, canonicalCardId), true);
  assert.equal(bytesEqual(resumedCanon.root, cardSigner.root), true);
  assert.throws(
    () =>
      canonWallet.deriveSpendingCard({
        cardNonce: 0, assetKind: ASSET_KIND.NATIVE_SOL, mintKey: new Uint8Array(32), reclaimDest: owner,
        inactivitySlots: 432_000n, expectedCardId: new Uint8Array(32).fill(0xab),
      }),
    /canonical derived Spending Card ID/,
  );

  // Round 4 LOW #1: invalid card tap/swap operations must reject BEFORE consuming a persisted tap index!
  let badPersists = 0;
  const resumedPda = resumedCanon.bindToCard({
    assetKind: ASSET_KIND.NATIVE_SOL, mintKey: new Uint8Array(32), reclaimDest: owner, inactivitySlots: 432_000n,
  });
  await assert.rejects(
    () =>
      resumedCanon.signTapPersisted({
        cardPda: resumedPda, recipient: fakeKey(2), relayer: SYSTEM_PROGRAM_ID,
        amount: 0n, fee: 0n, flags: 0, expirySlot: 10_000n, persistNextTap: () => { badPersists++; },
      }),
    RangeError,
  );
  await assert.rejects(
    () =>
      resumedCanon.signTapPersisted({
        cardPda: resumedPda, recipient: fakeKey(2), relayer: fakeKey(3),
        amount: 100n, fee: 10n, flags: 2, expirySlot: 10_000n, persistNextTap: () => { badPersists++; },
      }),
    RangeError,
  );
  await assert.rejects(
    () =>
      resumedCanon.signSwapPersisted({
        cardPda: resumedPda, dstAta: fakeKey(2), routerProg: fakeKey(3), boundPayer: SYSTEM_PROGRAM_ID,
        maxIn: 100n, minOut: 0n, flags: 0, expirySlot: 10_000n,
        routerIxHash: new Uint8Array(32).fill(1), routerAccsHash: new Uint8Array(32).fill(2),
        persistNextTap: () => { badPersists++; },
      }),
    RangeError,
  );
  assert.equal(badPersists, 0, "invalid card tap/swap arguments must never invoke persistNextTap");
  assert.equal(resumedCanon.nextTap, 0);
});
