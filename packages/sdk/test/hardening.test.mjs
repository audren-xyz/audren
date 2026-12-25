import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { shake256 } from "@noble/hashes/sha3.js";

import {
  ASSET_KIND,
  CARD_ACCOUNT_SIZE,
  CARD_FLAGS,
  CARD_RESHIELD_TAIL_LEN,
  CARD_TOMBSTONE_SIZE,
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
  DEP_DEFI_DST_MEMO_LEN,
  DEP_FLAGS,
  DOM_MAIL_CHAIN,
  DOM_MEMO_CHAIN,
  KEM_MODE_XWING,
  LEAF_PAGE_CAP,
  LEAF_PAGE_HDR,
  LEAF_PAGE_SIZE,
  MAGIC,
  MASP_ACT_BP_OFF,
  MASP_POOL_SIZE,
  MASP_ROOTS_OFF,
  MEMO_FLAG,
  MLKEM768_EK_LEN,
  NF_PAGE_CAP,
  NF_PAGE_HDR,
  NF_PAGE_SIZE,
  POOL_CFG_AUTH_CT_COUNT_OFF,
  POOL_CFG_AUTH_MEMO_COUNT_OFF,
  POOL_CFG_AUTH_VERSION_OFF,
  POOL_CFG_AUTH_VERSION_V1,
  POOL_CFG_CT_HEAD_OFF,
  POOL_CFG_MEMO_HEAD_OFF,
  POOL_CONFIG_SIZE,
  STEALTH_XWING_MAIL_LEN,
  SUITE_1IN_UNION,
  WSOL_MINT,
  XWING_CT_LEN,
  AudrenLedgerState,
  AudrenWallet,
  ImtClient,
  PqSpendingCard,
  RedundantForestClient,
  XWingScanner,
  assertValidProverSeed,
  base58Decode,
  base58Encode,
  cardPda,
  clearSenderBearerScanCache,
  clearVerifiedLedgerPageCache,
  computeCardConfigHash,
  computeCardSwapReshieldDst,
  computeHistoryChainStep,
  computeLedgerSnapshotId,
  createSenderBearerClaimLink,
  ctPagePda,
  deriveAssetId,
  deriveCardId,
  deriveCardSeedsFromMaster,
  deriveDefiEphemeral,
  digestToBytes,
  discoverSpendingCardsGmaAll,
  findNextFreshCardNonce,
  findNextUnusedCardNonce,
  getSenderBearerScanCacheStats,
  getVerifiedLedgerPageCacheStats,
  hashRouterSpec,
  hexToBytes,
  imtShardPda,
  isValidMlKem768PublicKey,
  ixCardSwap,
  ixCatchUpCiphertextPage,
  ixCatchUpCompactMemoPage,
  ixDepositMasp,
  ixRegisterStealthDir,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  vaultAtaPda,
  verifyCardSwapSig,
  leafPagePda,
  maspPoolPda,
  memoPagePda,
  nfPagePda,
  normalizeRouterAccountsForHash,
  parseMaspPool,
  parsePoolConfig,
  poolConfigPda,
  scanSenderBearerLinks,
  sealBearerFundingMemo,
  sendStealthXwingDeterministic,
  sha256Slices,
  syncLedgerFromGateway,
  utf8,
  xwingEncapsulateDeterministic,
} from "../dist/index.js";
import { AudrenWasmProver, serializeMode3ProveWire, serializeSpendWitnessWire } from "../dist/prover-entry.js";
import { AudrenWorkerInitError, AudrenWorkerProverClient } from "../dist/worker-entry.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const wasmBytes = fs.readFileSync(path.join(__dirname, "../wasm/audren_prover.wasm"));

function makeFakeEdPubkey(fillByte) {
  return base58Encode(new Uint8Array(32).fill(fillByte));
}

function buildMockLedgerAccounts({
  programId = DEFAULT_PROGRAM_ID,
  epoch = 0,
  leaves,
  nullifiers = [],
  memos = [],
  mails = [],
  authVersion = POOL_CFG_AUTH_VERSION_V1,
  authMemoCount = memos.length,
  authCtCount = mails.length,
}) {
  const forest = RedundantForestClient.fromLeafCommitments(leaves);
  const poolData = new Uint8Array(MASP_POOL_SIZE);
  poolData.set(utf8(MAGIC.POOL), 0);
  const pdv = new DataView(poolData.buffer);
  pdv.setUint32(8, epoch, true);
  poolData[14] = forest.sealedCount;
  pdv.setUint32(16, forest.nextSeq, true);
  poolData.set(forest.digits, 20);
  pdv.setUint32(32, nullifiers.length, true);
  for (let i = 0; i < forest.activeBasePos.length; i++) {
    pdv.setUint32(MASP_ACT_BP_OFF + i * 4, forest.activeBasePos[i], true);
  }
  for (let i = 0; i < forest.roots.length; i++) {
    poolData.set(digestToBytes(forest.roots[i]), MASP_ROOTS_OFF + i * 32);
  }

  const leafPageCount = leaves.length === 0 ? 0 : Math.ceil(leaves.length / LEAF_PAGE_CAP);
  const nfPageCount = nullifiers.length === 0 ? 0 : Math.ceil(nullifiers.length / NF_PAGE_CAP);
  const leafPages = [];
  for (let p = 0; p < leafPageCount; p++) {
    const page = new Uint8Array(LEAF_PAGE_SIZE);
    page.set(utf8(MAGIC.LEAF), 0);
    const dv = new DataView(page.buffer);
    dv.setUint32(8, epoch, true);
    dv.setUint32(12, p, true);
    const slice = leaves.slice(p * LEAF_PAGE_CAP, (p + 1) * LEAF_PAGE_CAP);
    dv.setUint16(16, slice.length, true);
    for (let i = 0; i < slice.length; i++) {
      page.set(digestToBytes(slice[i]), LEAF_PAGE_HDR + i * 32);
    }
    leafPages.push(page);
  }

  const nfPages = [];
  const imt = new ImtClient();
  for (let p = 0; p < nfPageCount; p++) {
    const page = new Uint8Array(NF_PAGE_SIZE);
    page.set(utf8(MAGIC.NF_PAGE), 0);
    const dv = new DataView(page.buffer);
    dv.setUint32(8, epoch, true);
    dv.setUint32(12, p, true);
    const slice = nullifiers.slice(p * NF_PAGE_CAP, (p + 1) * NF_PAGE_CAP);
    dv.setUint16(16, slice.length, true);
    for (let i = 0; i < slice.length; i++) {
      page.set(slice[i], NF_PAGE_HDR + i * 32);
      imt.insert(slice[i]);
    }
    nfPages.push(page);
  }

  const activeMemoPage = Math.floor(memos.length / COMPACT_MEMO_CAP);
  const memoPages = [];
  let memoHead = new Uint8Array(32);
  const pidBytes = base58Decode(programId);
  for (let p = 0; p <= activeMemoPage; p++) {
    const slice = memos.slice(p * COMPACT_MEMO_CAP, (p + 1) * COMPACT_MEMO_CAP);
    if (p === activeMemoPage && slice.length === 0) {
      memoPages.push(null);
      continue;
    }
    const page = new Uint8Array(COMPACT_MEMO_PAGE_SIZE);
    page.set(utf8(MAGIC.CMP), 0);
    const dv = new DataView(page.buffer);
    dv.setUint32(8, epoch, true);
    dv.setUint32(12, p, true);
    dv.setUint16(16, slice.length, true);
    for (let i = 0; i < slice.length; i++) {
      const off = COMPACT_MEMO_HDR + i * COMPACT_MEMO_ENTRY;
      page[off] = 0;
      dv.setUint32(off + 1, slice[i].globalPos, true);
      page[off + 5] = slice[i].flags;
      page.set(slice[i].viewTag, off + 6);
      page.set(slice[i].payload, off + 9);
      const ord = p * COMPACT_MEMO_CAP + i;
      if (authVersion === POOL_CFG_AUTH_VERSION_V1 && ord < authMemoCount) {
        memoHead = computeHistoryChainStep(
          DOM_MEMO_CHAIN,
          pidBytes,
          epoch,
          ord,
          memoHead,
          page.subarray(off, off + COMPACT_MEMO_ENTRY),
        );
      }
    }
    memoPages.push(page);
  }

  const activeCtPage = Math.floor(mails.length / CT_PAGE_CAP);
  const ctPages = [];
  let ctHead = new Uint8Array(32);
  for (let p = 0; p <= activeCtPage; p++) {
    const slice = mails.slice(p * CT_PAGE_CAP, (p + 1) * CT_PAGE_CAP);
    if (p === activeCtPage && slice.length === 0) {
      ctPages.push(null);
      continue;
    }
    const page = new Uint8Array(CT_PAGE_SIZE);
    page.set(utf8(MAGIC.CTP), 0);
    const dv = new DataView(page.buffer);
    dv.setUint32(8, epoch, true);
    dv.setUint32(12, p, true);
    dv.setUint16(16, CT_PAGE_HDR + slice.length * CT_REC_TOTAL, true);
    dv.setUint16(18, slice.length, true);
    for (let i = 0; i < slice.length; i++) {
      const off = CT_PAGE_HDR + i * CT_REC_TOTAL;
      dv.setUint16(off, STEALTH_XWING_MAIL_LEN, true);
      page[off + 2] = 0;
      page[off + 3] = KEM_MODE_XWING;
      dv.setUint32(off + 4, slice[i].globalPos, true);
      const vt = slice[i].mail.subarray(XWING_CT_LEN, XWING_CT_LEN + 3);
      page.set(vt, off + 8);
      page[off + 11] = 0;
      page.set(slice[i].mail, off + CT_REC_HDR);
      const ord = p * CT_PAGE_CAP + i;
      if (authVersion === POOL_CFG_AUTH_VERSION_V1 && ord < authCtCount) {
        ctHead = computeHistoryChainStep(
          DOM_MAIL_CHAIN,
          pidBytes,
          epoch,
          ord,
          ctHead,
          page.subarray(off, off + CT_REC_TOTAL),
        );
      }
    }
    ctPages.push(page);
  }

  const cfgData = new Uint8Array(POOL_CONFIG_SIZE);
  cfgData.set(utf8(MAGIC.CFG), 0);
  const cdv = new DataView(cfgData.buffer);
  cdv.setUint32(8, epoch, true);
  cdv.setUint32(160, activeMemoPage, true);
  cdv.setUint32(164, activeCtPage, true);
  if (authVersion === POOL_CFG_AUTH_VERSION_V1) {
    cfgData.set(memoHead, POOL_CFG_MEMO_HEAD_OFF);
    cfgData.set(ctHead, POOL_CFG_CT_HEAD_OFF);
    cdv.setUint32(POOL_CFG_AUTH_MEMO_COUNT_OFF, authMemoCount, true);
    cdv.setUint32(POOL_CFG_AUTH_CT_COUNT_OFF, authCtCount, true);
    cfgData[POOL_CFG_AUTH_VERSION_OFF] = POOL_CFG_AUTH_VERSION_V1;
  }

  const accounts = new Map();
  accounts.set(maspPoolPda(programId, epoch).address, { data: poolData, owner: programId });
  accounts.set(poolConfigPda(programId, epoch).address, { data: cfgData, owner: programId });
  leafPages.forEach((d, i) => accounts.set(leafPagePda(programId, epoch, i).address, { data: d, owner: programId }));
  nfPages.forEach((d, i) => accounts.set(nfPagePda(programId, epoch, i).address, { data: d, owner: programId }));
  memoPages.forEach((d, i) => {
    if (d) accounts.set(memoPagePda(programId, epoch, i).address, { data: d, owner: programId });
  });
  ctPages.forEach((d, i) => {
    if (d) accounts.set(ctPagePda(programId, epoch, i).address, { data: d, owner: programId });
  });

  const touchedShards = Array.from(new Set(nullifiers.map((nf) => nf[0])));
  for (const s of touchedShards) {
    const sh = new Uint8Array(1056);
    sh.set(utf8(MAGIC.IMT), 0);
    const sdv = new DataView(sh.buffer);
    sdv.setUint32(8, epoch, true);
    sh[12] = s;
    sdv.setUint32(16, imt.shards[s].nextIdx(), true);
    sh.set(imt.shards[s].root(), 32);
    accounts.set(imtShardPda(programId, epoch, s).address, { data: sh, owner: programId });
  }

  return { poolData, cfgData, leafPages, nfPages, memoPages, ctPages, accounts, memoHead, ctHead };
}

test("Item 5: FIPS 203 §7.2 EncapsulationKeyCheck (all 768 positions), ixRegisterStealthDir, sender reject, & prepared XWingScanner KATs", () => {
  // Valid ML-KEM-768 key: all 768 coefficients == 3328 (0x0D00)
  const boundaryOk = new Uint8Array(MLKEM768_EK_LEN);
  for (let i = 0; i < 1152; i += 3) {
    // a = 3328 (0xD00), b = 3328 (0xD00)
    boundaryOk[i] = 0x00;
    boundaryOk[i + 1] = 0x0d; // low nibble 0xD -> a=0xD00, high nibble 0 -> b low=0
    boundaryOk[i + 2] = 0xd0; // b = 0 | (0xD0 << 4) = 0xD00
  }
  assert.equal(isValidMlKem768PublicKey(boundaryOk), true, "all-3328 coefficients must pass");
  assert.equal(isValidMlKem768PublicKey(boundaryOk.subarray(0, 1183)), false, "wrong length rejected");

  // Every single one of the 768 coefficient positions set to 3329 (0x0D01) MUST be rejected!
  for (let coeff = 0; coeff < 768; coeff++) {
    const bad = boundaryOk.slice();
    const g = (coeff >> 1) * 3;
    if ((coeff & 1) === 0) {
      // a = 3329 (0xD01)
      bad[g] = 0x01;
      bad[g + 1] = (bad[g + 1] & 0xf0) | 0x0d;
    } else {
      // b = 3329 (0xD01)
      bad[g + 1] = (bad[g + 1] & 0x0f) | 0x10;
      bad[g + 2] = 0xd0;
    }
    assert.equal(isValidMlKem768PublicKey(bad), false, `coeff ${coeff} == 3329 must fail`);
  }

  // ixRegisterStealthDir policy enforcement
  const owner = makeFakeEdPubkey(0x11);
  const w = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x22));
  assert.equal(ixRegisterStealthDir({ owner, ownerPk: w.ownerPk, xwingPk: w.xwingPk }).data.length, 1251);
  assert.throws(() => ixRegisterStealthDir({ owner, ownerPk: new Uint32Array(8), xwingPk: w.xwingPk }), /all-zero/);
  assert.throws(() => ixRegisterStealthDir({ owner, ownerPk: w.ownerPk, xwingPk: new Uint8Array(1216) }), /all-zero/);
  const badXwing = w.xwingPk.slice();
  badXwing[0] = 0x01;
  badXwing[1] = (badXwing[1] & 0xf0) | 0x0d;
  assert.throws(() => ixRegisterStealthDir({ owner, ownerPk: w.ownerPk, xwingPk: badXwing }), /FIPS 203/);

  // Sender-side encapsulation rejects invalid grandfathered ML-KEM-768 keys before payment prep
  assert.throws(() => xwingEncapsulateDeterministic(badXwing, new Uint8Array(64).fill(3)));
  assert.throws(() =>
    sendStealthXwingDeterministic(w.ownerPk, badXwing, 1000n, deriveAssetId(WSOL_MINT), new Uint8Array(64).fill(5)),
  );

  // Prepared XWingScanner matches all 3 official IETF X-Wing KATs & rejects malformed/mismatched inputs
  const kats = [
    {
      sk: "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
      eseed:
        "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2" +
        "35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
    },
    {
      sk: "badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea",
      eseed:
        "17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdef" +
        "aee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d",
    },
    {
      sk: "ef58538b8d23f87732ea63b02b4fa0f4873360e2841928cd60dd4cee8cc0d4c9",
      eseed:
        "22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619" +
        "f90b0cdf8a7b9c264029ac185b70b83f2801f2f4b3f70c593ea3aeeb613a7f1b",
    },
  ];
  for (const kat of kats) {
    const exp = shake256(hexToBytes(kat.sk), { dkLen: 96 });
    const kemSeed = exp.subarray(0, 64);
    const xSk = exp.subarray(64, 96);
    const kp = ml_kem768.keygen(kemSeed);
    const pkX = x25519.getPublicKey(xSk);
    const xwingPk = new Uint8Array(1216);
    xwingPk.set(kp.publicKey, 0);
    xwingPk.set(pkX, 1184);
    const scanner = new XWingScanner(w.ownerPk, xwingPk, kemSeed, xSk);
    const sent = sendStealthXwingDeterministic(w.ownerPk, xwingPk, 42_000n, deriveAssetId(WSOL_MINT), hexToBytes(kat.eseed));
    const got1 = scanner.scanMail(sent.mail1166, sent.cm);
    const got2 = scanner.scanMail(sent.mail1166, sent.cm); // second call exercises cached prepared matrix
    assert.ok(got1 && got2);
    assert.equal(got1.note.amount, 42_000n);
    assert.equal(got2.note.amount, 42_000n);
    assert.equal(scanner.scanMail(sent.mail1166.subarray(0, 100)), null, "malformed length returns null");
    const flipped = sent.mail1166.slice();
    flipped[1120] ^= 0xff;
    assert.equal(scanner.scanMail(flipped), null, "tampered viewTag returns null");
    const wrongPk = xwingPk.slice();
    wrongPk[1200] ^= 0x01;
    const wrongScanner = new XWingScanner(w.ownerPk, wrongPk, kemSeed, xSk);
    assert.equal(wrongScanner.scanMail(sent.mail1166), null, "mismatched xwingPk returns null");
  }
});

test("Item 2: Prover buffer hygiene, zero-seed rejection, direct WASM trap recovery, & worker lifecycle", async () => {
  // 1. All-zero seed rejected cleanly
  assert.throws(() => assertValidProverSeed(new Uint8Array(32)), /all-zero/);
  assert.throws(() => assertValidProverSeed(new Uint8Array(16)), RangeError);

  // 2. Direct AudrenWasmProver trap recovery using a real minimal WASM module that executes `unreachable`
  // Module exports: memory(1 page), seed_ptr()->0, witness_ptr()->64, proof_ptr()->512, pub_out_ptr()->1024,
  // prove_spend_wasm(suite, len) -> traps on suite==99, else returns 16
  // Build raw WebAssembly binary for trap test:
  const trapWasm = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    // Type section: ()->i32 (0), (i32,i32)->i32 (1)
    0x01, 0x0b, 0x02,
      0x60, 0x00, 0x01, 0x7f,
      0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
    // Function section: 5 funcs: 0,0,0,0,1
    0x03, 0x06, 0x05, 0x00, 0x00, 0x00, 0x00, 0x01,
    // Memory section: 1 page
    0x05, 0x03, 0x01, 0x00, 0x01,
    // Export section: memory, seed_ptr, witness_ptr, proof_ptr, pub_out_ptr, prove_spend_wasm (80 bytes)
    0x07, 0x50, 0x06,
      0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
      0x08, 0x73, 0x65, 0x65, 0x64, 0x5f, 0x70, 0x74, 0x72, 0x00, 0x00,
      0x0b, 0x77, 0x69, 0x74, 0x6e, 0x65, 0x73, 0x73, 0x5f, 0x70, 0x74, 0x72, 0x00, 0x01,
      0x09, 0x70, 0x72, 0x6f, 0x6f, 0x66, 0x5f, 0x70, 0x74, 0x72, 0x00, 0x02,
      0x0b, 0x70, 0x75, 0x62, 0x5f, 0x6f, 0x75, 0x74, 0x5f, 0x70, 0x74, 0x72, 0x00, 0x03,
      0x10, 0x70, 0x72, 0x6f, 0x76, 0x65, 0x5f, 0x73, 0x70, 0x65, 0x6e, 0x64, 0x5f, 0x77, 0x61, 0x73, 0x6d, 0x00, 0x04,
    // Code section (39 bytes: 1 count + 5 + 6 + 6 + 6 + 15)
    0x0a, 0x27, 0x05,
      0x04, 0x00, 0x41, 0x00, 0x0b,             // seed_ptr -> 0 (5 B)
      0x05, 0x00, 0x41, 0xc0, 0x00, 0x0b,       // witness_ptr -> 64 (6 B)
      0x05, 0x00, 0x41, 0x80, 0x04, 0x0b,       // proof_ptr -> 512 (6 B)
      0x05, 0x00, 0x41, 0x80, 0x08, 0x0b,       // pub_out_ptr -> 1024 (6 B)
      0x0e, 0x00, 0x20, 0x00, 0x41, 0xe3, 0x00, 0x46, 0x04, 0x40, 0x00, 0x0b, 0x41, 0x10, 0x0b, // 15 B: if (suite == 99) unreachable; return 16
  ]);
  const trapProver = await AudrenWasmProver.fromBytes(trapWasm, false);
  const forest = new RedundantForestClient();
  const dummyIn = {
    spendSk: new Uint32Array(8).fill(1),
    nk: new Uint32Array(8).fill(2),
    rho: new Uint32Array(8).fill(3),
    amount: 100n,
    assetId: [1, 2],
    slot: 0,
    height: 0,
    basePos: 0,
    localPath: 0,
    siblings: [],
  };
  const callerSeed = new Uint8Array(32).fill(0x42);
  const spendReq = {
    suiteId: 99,
    forestRoots: forest.roots,
    forestBasePos: new Uint32Array(256),
    domainCtx: new Uint8Array(32).fill(1),
    in1: dummyIn,
    seed: callerSeed,
  };
  assert.throws(() => trapProver.proveSpend(spendReq), WebAssembly.RuntimeError, "trap must propagate original RuntimeError");
  assert.equal(callerSeed[0], 0x42, "caller seed must never be mutated");
  // Next call succeeds on the freshly recreated instance!
  const recovered = trapProver.proveSpend({ ...spendReq, suiteId: SUITE_1IN_UNION });
  assert.equal(recovered.proofBytes.length, 16);
  // Real canonical prover rejects all-zero seed
  const realProver = await AudrenWasmProver.fromBytes(wasmBytes, true);
  assert.throws(() => realProver.proveSpend({ ...spendReq, suiteId: SUITE_1IN_UNION, seed: new Uint8Array(32) }), /all-zero/);
  // Serialization error wipes internal buffer without mutating caller inputs
  assert.throws(() =>
    serializeSpendWitnessWire({ ...spendReq, forestRoots: [] }),
    RangeError,
  );
  assert.throws(() =>
    serializeMode3ProveWire({
      suiteId: SUITE_1IN_UNION,
      programId: DEFAULT_PROGRAM_ID,
      epoch: 0,
      forestRoots: forest.roots,
      forestBasePos: new Uint32Array(256),
      in1: dummyIn,
      minThreshold: 10n,
      expiresAtSlot: 100n,
      verifierId: new Uint8Array(10), // bad length
      scopeId: 1,
      verifierChallenge: new Uint8Array(32),
    }),
    RangeError,
  );

  // 3. AudrenWorkerProverClient lifecycle suite (with controlled mock Worker)
  const origWorker = globalThis.Worker;
  try {
    // (a) Constructor throws -> AudrenWorkerInitError
    globalThis.Worker = class {
      constructor() {
        throw new Error("CSP blocked worker");
      }
    };
    assert.throws(
      () => new AudrenWorkerProverClient("/w.js", "/p.wasm"),
      (e) => e instanceof AudrenWorkerInitError && e.preDispatch === true,
    );

    // (b) Script-load onerror before ready -> AudrenWorkerInitError
    globalThis.Worker = class {
      postMessage(msg) {
        if (msg.type === "init") queueMicrotask(() => this.onerror?.({ message: "404 script load failed" }));
      }
      terminate() {}
    };
    const cErr = new AudrenWorkerProverClient("/w.js", "/p.wasm");
    await assert.rejects(
      cErr.proveSpend({ ...spendReq, suiteId: SUITE_1IN_UNION }),
      (e) => e instanceof AudrenWorkerInitError && /404 script load failed/.test(e.message),
    );
    cErr.terminate();

    // (c) init_error handshake -> AudrenWorkerInitError
    globalThis.Worker = class {
      postMessage(msg) {
        if (msg.type === "init") {
          queueMicrotask(() => this.onmessage?.({ data: { type: "init_error", gen: msg.gen, error: "SHA mismatch" } }));
        }
      }
      terminate() {}
    };
    const cInitErr = new AudrenWorkerProverClient("/w.js", "/p.wasm");
    await assert.rejects(
      cInitErr.proveSpend({ ...spendReq, suiteId: SUITE_1IN_UNION }),
      (e) => e instanceof AudrenWorkerInitError && /SHA mismatch/.test(e.message),
    );
    cInitErr.terminate();

    // (d) Init timeout -> AudrenWorkerInitError
    globalThis.Worker = class {
      postMessage() {}
      terminate() {}
    };
    const cTimeout = new AudrenWorkerProverClient("/w.js", "/p.wasm", { initTimeoutMs: 25 });
    await assert.rejects(
      cTimeout.proveSpend({ ...spendReq, suiteId: SUITE_1IN_UNION }),
      (e) => e instanceof AudrenWorkerInitError && /timed out/i.test(e.message),
    );
    cTimeout.terminate();

    // (e) Sync postMessage throw + abort isolation + retired-worker event isolation + post-dispatch reject (NOT AudrenWorkerInitError)
    let workerInstances = [];
    let failSyncPost = false;
    let proveRejects = false;
    globalThis.Worker = class {
      constructor() {
        this.terminated = false;
        this.dispatched = 0;
        workerInstances.push(this);
      }
      postMessage(msg) {
        if (msg.type === "init") {
          queueMicrotask(() => this.onmessage?.({ data: { type: "ready", gen: msg.gen } }));
          return;
        }
        if (failSyncPost) throw new Error("sync postMessage clone error");
        this.dispatched += 1;
        this.lastMsg = msg;
        if (proveRejects) {
          queueMicrotask(() => this.onmessage?.({ data: { id: msg.id, gen: msg.gen, ok: false, error: "bad witness" } }));
        }
      }
      terminate() {
        this.terminated = true;
      }
    };
    const client = new AudrenWorkerProverClient("/w.js", "/p.wasm");
    // Pre-start abort: never dispatches
    const preAborted = new AbortController();
    preAborted.abort();
    await assert.rejects(
      client.proveSpend({ ...spendReq, suiteId: SUITE_1IN_UNION }, { signal: preAborted.signal }),
      /cancelled before start/i,
    );
    assert.equal(workerInstances[0].dispatched, 0);

    // Sync postMessage failure cleans up abort listener and wipes buffers without touching worker
    failSyncPost = true;
    const syncAc = new AbortController();
    await assert.rejects(
      client.proveSpend({ ...spendReq, suiteId: SUITE_1IN_UNION }, { signal: syncAc.signal }),
      /sync postMessage clone error/,
    );
    syncAc.abort(); // must NOT terminate healthy worker because listener was removed!
    assert.equal(workerInstances[0].terminated, false);
    failSyncPost = false;

    // Post-dispatch proving rejection must NOT be AudrenWorkerInitError (never replayed!)
    proveRejects = true;
    await assert.rejects(
      client.proveSpend({ ...spendReq, suiteId: SUITE_1IN_UNION }),
      (e) => !(e instanceof AudrenWorkerInitError) && /bad witness/.test(e.message),
    );
    proveRejects = false;

    // In-flight abort retires gen 1, does NOT eagerly spawn gen 2, and stale events on gen 1 are ignored
    const inflightAc = new AbortController();
    const p1 = client.proveSpend({ ...spendReq, suiteId: SUITE_1IN_UNION }, { signal: inflightAc.signal });
    await new Promise((r) => setTimeout(r, 10));
    const w1 = workerInstances[0];
    assert.equal(w1.dispatched, 2);
    inflightAc.abort();
    await assert.rejects(p1, /cancelled/i);
    assert.equal(w1.terminated, true);
    assert.equal(workerInstances.length, 1, "replacement worker must be created lazily, not eagerly");

    // Next job spawns gen 2 lazily; stale event fired on retired w1 is ignored!
    const p2 = client.proveSpend({ ...spendReq, suiteId: SUITE_1IN_UNION });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(workerInstances.length, 2);
    const w2 = workerInstances[1];
    // Fire stale error/response on retired w1 — must be ignored!
    w1.onerror?.({ message: "stale error" });
    w1.onmessage?.({ data: { id: w2.lastMsg.id, gen: 1, ok: false, error: "stale reply" } });
    // Now complete w2 cleanly
    w2.onmessage?.({
      data: {
        id: w2.lastMsg.id,
        gen: w2.lastMsg.gen,
        ok: true,
        proofBytes: new Uint8Array(16).fill(7),
        pubOutBytes: new Uint8Array(128).fill(9),
        proveMs: 1.5,
      },
    });
    const r2 = await p2;
    assert.equal(r2.proofBytes.length, 16);
    assert.equal(callerSeed[0], 0x42, "caller seed intact across worker transfer");
    client.terminate();
  } finally {
    globalThis.Worker = origWorker;
  }
});

test("Item 3: findNextFreshCardNonce (wrap, tombstones, active skip, RPC error, exhaustion) & discoverSpendingCardsGmaAll", async () => {
  const masterSeed = new Uint8Array(32).fill(0x73);
  const owner = makeFakeEdPubkey(0x31);
  const customDest = makeFakeEdPubkey(0x99);
  const inactivity = 432_000n;
  const programId = DEFAULT_PROGRAM_ID;

  function makeCardAccount(displayNonce, reclaimDest, tombstone = false) {
    const { cardSeed, recoverySeed, nonce32 } = deriveCardSeedsFromMaster(masterSeed, displayNonce);
    const cardId = deriveCardId({
      cardSeed,
      recoverySeed,
      nonce32,
      assetKind: ASSET_KIND.NATIVE_SOL,
      mintKey: new Uint8Array(32),
      reclaimDest,
      inactivitySlots: inactivity,
    });
    const signer = PqSpendingCard.fromPersistedState(cardSeed, recoverySeed, cardId, 0);
    const cfgHash = computeCardConfigHash({
      assetKind: ASSET_KIND.NATIVE_SOL,
      mintKey: new Uint8Array(32),
      wotsRoot: signer.root,
      recoveryRoot: signer.recoveryRoot,
      reclaimDest,
      inactivitySlots: inactivity,
    });
    const addr = cardPda(programId, cardId, cfgHash).address;
    if (tombstone) {
      const data = new Uint8Array(CARD_TOMBSTONE_SIZE);
      data.set(utf8(MAGIC.CARD_CLOSED), 0);
      return { addr, acc: { data, owner: programId, lamports: 950_000n } };
    }
    const data = new Uint8Array(CARD_ACCOUNT_SIZE);
    data.set(utf8(MAGIC.CARD), 0);
    const dv = new DataView(data.buffer);
    data.set(cardId, 8);
    data.set(signer.root, 40);
    data[72] = ASSET_KIND.NATIVE_SOL;
    data[73] = 9;
    data.set(signer.recoveryRoot, 144);
    data.set(base58Decode(reclaimDest), 176);
    dv.setBigUint64(208, inactivity, true);
    data.set(cfgHash, 256);
    return { addr, acc: { data, owner: programId, lamports: 5_000_000n } };
  }

  // Sparse nonces 0 (active), 15 (tombstone), 16 (active), 254 (tombstone), 255 (active, customDest)
  const store = new Map();
  for (const [n, dest, tomb] of [
    [0, owner, false],
    [15, owner, true],
    [16, owner, false],
    [254, owner, true],
    [255, owner, false],
    [20, customDest, false],
  ]) {
    const { addr, acc } = makeCardAccount(n, dest, tomb);
    store.set(addr, acc);
  }

  const rpc = {
    async getAccountInfo(k) {
      return store.get(k) ?? null;
    },
    async getMultipleAccountsRich(ks) {
      return ks.map((k) => store.get(k) ?? null);
    },
    async getMinimumBalanceForRentExemption() {
      return 2_500_000n;
    },
  };

  // findNextUnusedCardNonce preserves resumption semantics (returns active nonce 0!)
  const resumable = await findNextUnusedCardNonce(masterSeed, rpc, {
    assetKind: ASSET_KIND.NATIVE_SOL,
    mintKey: WSOL_MINT,
    reclaimDest: owner,
    inactivitySlots: inactivity,
  });
  assert.equal(resumable.displayCardNonce, 0);
  assert.equal(resumable.status, "active");

  // findNextFreshCardNonce skips active AND tombstones, wrapping from 254 -> 255 -> 0 -> 1!
  const fresh = await findNextFreshCardNonce(masterSeed, rpc, {
    assetKind: ASSET_KIND.NATIVE_SOL,
    mintKey: WSOL_MINT,
    reclaimDest: owner,
    inactivitySlots: inactivity,
    startDisplayNonce: 254,
  });
  assert.equal(fresh.displayCardNonce, 1);
  assert.equal(fresh.status, "uninitialized");
  assert.deepEqual(fresh.closedNonces, [254]);
  assert.deepEqual(fresh.activeNonces, [255, 0]);

  // RPC failure propagates (never treated as unused!)
  const failingRpc = {
    async getAccountInfo() {
      throw new Error("RPC timeout");
    },
  };
  await assert.rejects(
    findNextFreshCardNonce(masterSeed, failingRpc, {
      assetKind: ASSET_KIND.NATIVE_SOL,
      mintKey: WSOL_MINT,
      reclaimDest: owner,
      inactivitySlots: inactivity,
    }),
    /RPC timeout/,
  );

  // Range exhaustion across all 256 slots reports cleanly
  const fullRpc = {
    async getAccountInfo() {
      const tomb = new Uint8Array(CARD_TOMBSTONE_SIZE);
      tomb.set(utf8(MAGIC.CARD_CLOSED), 0);
      return { data: tomb, owner: programId };
    },
  };
  await assert.rejects(
    findNextFreshCardNonce(masterSeed, fullRpc, {
      assetKind: ASSET_KIND.NATIVE_SOL,
      mintKey: WSOL_MINT,
      reclaimDest: owner,
      inactivitySlots: inactivity,
    }),
    /All 256 card nonces/,
  );

  // discoverSpendingCardsGmaAll spans windows across 0..255 + explicit custom reclaimDestCandidates
  const gmaAll = await discoverSpendingCardsGmaAll(masterSeed, rpc, {
    ownerPubkey: owner,
    assets: [{ mint: WSOL_MINT, isNativeSol: true }],
    inactivitySlotsCandidates: [inactivity],
    reclaimDestCandidates: [customDest],
    startNonce: 0,
    maxNonce: 32,
  });
  assert.equal(gmaAll.searchedDisplayNonces.count, 32);
  assert.deepEqual(
    gmaAll.active.map((c) => c.displayCardNonce).sort((a, b) => a - b),
    [0, 16, 20],
  );
  assert.deepEqual(
    gmaAll.closed.map((c) => c.displayCardNonce),
    [15],
  );
});

test("Item 4: Rolling history auth, session page cache, Claim Link negative cache, & Gateway snapshotId interop", async () => {
  clearVerifiedLedgerPageCache();
  clearSenderBearerScanCache();

  const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x51));
  const bob = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x62));
  const asset = deriveAssetId(WSOL_MINT);

  // Build 135 notes (forces 2 CompactMemoPages: page 0 full [128], page 1 active [7]) + 9 X-Wing mails (page 0 full [8], page 1 active [1])
  const leaves = [];
  const memos = [];
  const mails = [];
  for (let i = 0; i < 135; i++) {
    const nonce = new Uint8Array(12);
    new DataView(nonce.buffer).setUint32(0, i + 1, true);
    const sb = sealBearerFundingMemo(alice, BigInt(1000 + i), asset, nonce);
    leaves.push(sb.cm);
    memos.push({ globalPos: i, flags: MEMO_FLAG.DEPOSIT_SB, viewTag: sb.viewTag, payload: sb.backup55 });
  }
  for (let i = 0; i < 9; i++) {
    const coins = new Uint8Array(64).fill(i + 11);
    const sent = sendStealthXwingDeterministic(bob.ownerPk, bob.xwingPk, BigInt(5000 + i), asset, coins);
    const gp = leaves.length;
    leaves.push(sent.cm);
    mails.push({ globalPos: gp, mail: sent.mail1166 });
  }
  const nf0 = sha256Slices(utf8("test-nf-0"));
  const fixture = buildMockLedgerAccounts({ leaves, nullifiers: [nf0], memos, mails });

  // 1. parsePoolConfig rejects bad authVersion / dirty v0 reservation / non-zero head with count=0
  const badV2 = fixture.cfgData.slice();
  badV2[POOL_CFG_AUTH_VERSION_OFF] = 2;
  assert.throws(() => parsePoolConfig(badV2), /Unsupported PoolConfig authVersion/);
  const dirtyV0 = new Uint8Array(POOL_CONFIG_SIZE);
  dirtyV0.set(utf8(MAGIC.CFG), 0);
  dirtyV0[POOL_CFG_MEMO_HEAD_OFF] = 1;
  assert.throws(() => parsePoolConfig(dirtyV0), /authVersion=0/);
  const badZeroCount = fixture.cfgData.slice();
  new DataView(badZeroCount.buffer).setUint32(POOL_CFG_AUTH_MEMO_COUNT_OFF, 0, true);
  assert.throws(() => parsePoolConfig(badZeroCount), /non-zero memoChainHead/);

  // 2. Tampering any byte in completed memo page 0 or mail page 0 MUST fail rolling chain verification!
  const badMemo0 = fixture.memoPages[0].slice();
  badMemo0[COMPACT_MEMO_HDR + 10] ^= 1;
  assert.throws(
    () =>
      AudrenLedgerState.fromGmaVerified({
        poolData: fixture.poolData,
        cfgData: fixture.cfgData,
        leafPages: fixture.leafPages,
        nfPages: fixture.nfPages,
        memoPages: [badMemo0, fixture.memoPages[1]],
        ctPages: fixture.ctPages,
      }),
    /rolling SHA-256 history mismatch/,
  );
  const badCt0 = fixture.ctPages[0].slice();
  badCt0[CT_PAGE_HDR + 20] ^= 1;
  assert.throws(
    () =>
      AudrenLedgerState.fromGmaVerified({
        poolData: fixture.poolData,
        cfgData: fixture.cfgData,
        leafPages: fixture.leafPages,
        nfPages: fixture.nfPages,
        memoPages: fixture.memoPages,
        ctPages: [badCt0, fixture.ctPages[1]],
      }),
    /rolling SHA-256 history mismatch/,
  );
  // Wrong programId MUST fail rolling chain verification!
  assert.throws(
    () =>
      AudrenLedgerState.fromGmaVerified({
        programId: makeFakeEdPubkey(0xaa),
        poolData: fixture.poolData,
        cfgData: fixture.cfgData,
        leafPages: fixture.leafPages,
        nfPages: fixture.nfPages,
        memoPages: fixture.memoPages,
        ctPages: fixture.ctPages,
      }),
    /rolling SHA-256 history mismatch/,
  );

  // 3. Session completed-page cache: owner-verified RPC reduces fetches & matches cold bit-for-bit!
  let fetchedKeys = [];
  const ownerVerifiedRpc = {
    async getAccountInfo(k) {
      fetchedKeys.push(k);
      return fixture.accounts.get(k) ?? null;
    },
    async getMultipleAccountsRich(ks) {
      fetchedKeys.push(...ks);
      return ks.map((k) => fixture.accounts.get(k) ?? null);
    },
  };
  const cold = await AudrenLedgerState.syncFromRpc(ownerVerifiedRpc, { usePageCache: false });
  const coldFetches = fetchedKeys.length;
  fetchedKeys = [];
  const firstWarm = await AudrenLedgerState.syncFromRpc(ownerVerifiedRpc, { usePageCache: true });
  assert.equal(getVerifiedLedgerPageCacheStats().pages, 2, "memo page 0 + ct page 0 promoted");
  fetchedKeys = [];
  const secondWarm = await AudrenLedgerState.syncFromRpc(ownerVerifiedRpc, { usePageCache: true });
  assert.ok(fetchedKeys.length < coldFetches, `warm fetches (${fetchedKeys.length}) < cold (${coldFetches})`);
  assert.equal(secondWarm.memos.length, cold.memos.length);
  assert.equal(secondWarm.mails.length, cold.mails.length);
  assert.equal(secondWarm.leaves.length, cold.leaves.length);
  assert.equal(firstWarm.leaves.length, cold.leaves.length);

  // Raw getMultipleAccounts (no owner info) MUST NOT promote or read from cache!
  clearVerifiedLedgerPageCache();
  const rawOnlyRpc = {
    async getAccountInfo(k) {
      return fixture.accounts.get(k) ?? null;
    },
    async getMultipleAccounts(ks) {
      return ks.map((k) => fixture.accounts.get(k)?.data ?? null);
    },
  };
  await AudrenLedgerState.syncFromRpc(rawOnlyRpc, { usePageCache: true });
  assert.equal(getVerifiedLedgerPageCacheStats().pages, 0, "raw-only provider must not promote pages");

  // syncFromRpc retries when ONLY PoolConfig changed (catch-up landing mid-read!)
  let cfgReads = 0;
  let memoReads = 0;
  const memo0Addr = memoPagePda(DEFAULT_PROGRAM_ID, 0, 0).address;
  const cfgAddr = poolConfigPda(DEFAULT_PROGRAM_ID, 0).address;
  const partialCfg = buildMockLedgerAccounts({
    leaves,
    nullifiers: [nf0],
    memos,
    mails,
    authMemoCount: 128,
    authCtCount: 8,
  }).cfgData;
  const catchUpRaceRpc = {
    async getAccountInfo(k) {
      return fixture.accounts.get(k) ?? null;
    },
    async getMultipleAccountsRich(ks) {
      return ks.map((k) => {
        if (k === cfgAddr && cfgReads++ === 0) return { data: partialCfg, owner: DEFAULT_PROGRAM_ID };
        if (k === memo0Addr && memoReads++ === 0) return { data: badMemo0, owner: DEFAULT_PROGRAM_ID };
        return fixture.accounts.get(k) ?? null;
      });
    },
  };
  const retried = await AudrenLedgerState.syncFromRpc(catchUpRaceRpc, { usePageCache: false });
  assert.equal(retried.config.authMemoCount, 135);

  // 4. Claim Link negative-only prefilter cache equivalence across varying minNextIndex & partial windows!
  clearSenderBearerScanCache();
  const masterSeed = new Uint8Array(32).fill(0x88);
  const scope = { cluster: "mainnet-beta", epoch: 0 };
  const link0 = createSenderBearerClaimLink(masterSeed, 0n, WSOL_MINT, scope);
  const link150 = createSenderBearerClaimLink(masterSeed, 150n, WSOL_MINT, scope);
  const emptyLedger = AudrenLedgerState.fromGmaVerified(
    buildMockLedgerAccounts({ leaves: [], memos: [], mails: [] }),
  );
  // Step A: scan with minNextIndex = 100 on N = 0
  const sA = scanSenderBearerLinks(masterSeed, emptyLedger, { cluster: "mainnet-beta", minNextIndex: 100n, gapLimit: 10 });
  assert.equal(sA.links.length, 0);
  assert.ok(getSenderBearerScanCacheStats().emptyEntries > 0);
  // Step B: fund link 150 -> scan minNextIndex = 0 -> scan minNextIndex = 100 (MUST find link 150!)
  const sb150 = sealBearerFundingMemo(link150.wallet, 5_000n, asset, new Uint8Array(12).fill(15));
  const ledgerWith150 = AudrenLedgerState.fromGmaVerified(
    buildMockLedgerAccounts({
      leaves: [sb150.cm],
      memos: [{ globalPos: 0, flags: MEMO_FLAG.DEPOSIT_SB, viewTag: sb150.viewTag, payload: sb150.backup55 }],
      mails: [],
    }),
  );
  scanSenderBearerLinks(masterSeed, ledgerWith150, { cluster: "mainnet-beta", minNextIndex: 0n, gapLimit: 10 });
  const warm150 = scanSenderBearerLinks(masterSeed, ledgerWith150, { cluster: "mainnet-beta", minNextIndex: 100n, gapLimit: 60 });
  const cold150 = scanSenderBearerLinks(masterSeed, ledgerWith150, {
    cluster: "mainnet-beta",
    minNextIndex: 100n,
    gapLimit: 60,
    useSessionCache: false,
  });
  assert.equal(warm150.links.length, 1);
  assert.equal(warm150.links[0].linkIndex, 150n);
  assert.equal(cold150.links.length, 1);
  assert.equal(warm150.nextUnusedIndex, cold150.nextUnusedIndex);

  // Partial-window fixture: certify index 0 empty -> fund index 0 -> scan startIndex=1, maxScan=1 -> scan startIndex=0!
  const sb0 = sealBearerFundingMemo(link0.wallet, 9_000n, asset, new Uint8Array(12).fill(1));
  const ledgerWith0 = AudrenLedgerState.fromGmaVerified(
    buildMockLedgerAccounts({
      leaves: [sb150.cm, sb0.cm],
      memos: [
        { globalPos: 0, flags: MEMO_FLAG.DEPOSIT_SB, viewTag: sb150.viewTag, payload: sb150.backup55 },
        { globalPos: 1, flags: MEMO_FLAG.DEPOSIT_SB, viewTag: sb0.viewTag, payload: sb0.backup55 },
      ],
      mails: [],
    }),
  );
  scanSenderBearerLinks(masterSeed, ledgerWith0, { cluster: "mainnet-beta", startIndex: 1n, maxScan: 1 });
  const found0 = scanSenderBearerLinks(masterSeed, ledgerWith0, { cluster: "mainnet-beta", startIndex: 0n, gapLimit: 5 });
  assert.equal(found0.links.length, 1);
  assert.equal(found0.links[0].linkIndex, 0n);

  // 5. Gateway snapshotId interop: 409 SNAPSHOT_CHANGED restarts from page 0 & converges!
  const b64 = (u) => Buffer.from(u).toString("base64");
  const snapId = computeLedgerSnapshotId(
    DEFAULT_PROGRAM_ID,
    cold.pool,
    cold.config,
  );
  let gwCalls = 0;
  const restartingGateway = {
    async ledgerPages(q) {
      gwCalls += 1;
      if (gwCalls === 1) {
        return {
          protocol: "audren-gateway/v1",
          epoch: 0,
          programId: DEFAULT_PROGRAM_ID,
          cluster: "mainnet-beta",
          snapshotNextSeq: cold.pool.nextSeq,
          snapshotId: snapId,
          nextSeq: cold.pool.nextSeq,
          nfCount: cold.pool.nfCount,
          leafPageCount: fixture.leafPages.length,
          nfPageCount: fixture.nfPages.length,
          memoPageCount: fixture.memoPages.length,
          ctPageCount: fixture.ctPages.length,
          poolBase64: b64(fixture.poolData),
          configBase64: b64(fixture.cfgData),
          checkpointRingBase64: null,
          leafPages: [{ pageId: 0, dataBase64: b64(fixture.leafPages[0]) }],
          nfPages: [],
          memoPages: [],
          ctPages: [],
          hasMore: true,
          nextCursor: { fromLeafPage: 1, fromNfPage: 0, fromMemoPage: 0, fromCtPage: 0 },
        };
      }
      if (gwCalls === 2) {
        assert.equal(q.snapshotId, snapId, "client must send pinned snapshotId on page 2");
        const err = new Error("Snapshot changed");
        err.status = 409;
        err.code = "SNAPSHOT_CHANGED";
        throw err;
      }
      assert.equal(q.fromLeafPage, 0, "restart must reset cursor to 0");
      assert.equal(q.snapshotId, undefined, "restart must clear old snapshotId");
      return {
        protocol: "audren-gateway/v1",
        epoch: 0,
        programId: DEFAULT_PROGRAM_ID,
        cluster: "mainnet-beta",
        snapshotNextSeq: cold.pool.nextSeq,
        snapshotId: snapId,
        nextSeq: cold.pool.nextSeq,
        nfCount: cold.pool.nfCount,
        leafPageCount: fixture.leafPages.length,
        nfPageCount: fixture.nfPages.length,
        memoPageCount: fixture.memoPages.length,
        ctPageCount: fixture.ctPages.length,
        poolBase64: b64(fixture.poolData),
        configBase64: b64(fixture.cfgData),
        checkpointRingBase64: null,
        leafPages: fixture.leafPages.map((d, i) => ({ pageId: i, dataBase64: b64(d) })),
        nfPages: fixture.nfPages.map((d, i) => ({ pageId: i, dataBase64: b64(d) })),
        memoPages: fixture.memoPages.map((d, i) => ({ pageId: i, dataBase64: d ? b64(d) : null })),
        ctPages: fixture.ctPages.map((d, i) => ({ pageId: i, dataBase64: d ? b64(d) : null })),
        hasMore: false,
        nextCursor: {
          fromLeafPage: fixture.leafPages.length,
          fromNfPage: fixture.nfPages.length,
          fromMemoPage: fixture.memoPages.length,
          fromCtPage: fixture.ctPages.length,
        },
      };
    },
  };
  const gwSynced = await syncLedgerFromGateway(restartingGateway, { rpc: ownerVerifiedRpc });
  assert.equal(gwCalls, 3);
  assert.equal(gwSynced.memos.length, cold.memos.length);

  // Maintenance catch-up builders wire layout check (`11 B`, mode = 1, 3 accounts)
  const cuMemo = ixCatchUpCompactMemoPage({ payer: makeFakeEdPubkey(1), epoch: 0, pageId: 0 });
  const cuCt = ixCatchUpCiphertextPage({ payer: makeFakeEdPubkey(1), epoch: 0, pageId: 1 });
  assert.equal(cuMemo.data.length, 11);
  assert.equal(cuMemo.data[10], 1);
  assert.equal(cuMemo.keys.length, 3);
  assert.equal(cuMemo.keys[1].isWritable, true);
  assert.equal(cuMemo.keys[2].isWritable, false);
  assert.equal(cuCt.data.length, 11);
  assert.equal(cuCt.data[10], 1);
  assert.equal(cuCt.keys.length, 3);
});

test("Hardening regression: worker lifecycle never leaves promises pending on terminate, proving-abort, or proved-callback throw", async () => {
  const origWorker = globalThis.Worker;
  class MockWorker {
    constructor() {
      this.onmessage = null;
      this.onerror = null;
      this.onmessageerror = null;
      this.terminated = false;
      this.posted = [];
    }
    postMessage(msg) {
      this.posted.push(msg);
      if (msg.type === "init") {
        queueMicrotask(() => {
          if (!this.terminated) this.onmessage?.({ data: { type: "ready", gen: msg.gen } });
        });
      } else if (msg.type === "prove_spend") {
        queueMicrotask(() => {
          if (!this.terminated) {
            this.onmessage?.({
              data: {
                id: msg.id,
                gen: msg.gen,
                ok: true,
                proofBytes: new Uint8Array([1, 2, 3]),
                pubOutBytes: new Uint8Array(128),
                proveMs: 1.5,
              },
            });
          }
        });
      }
    }
    terminate() {
      this.terminated = true;
    }
  }
  const fakeReq = {
    suiteId: SUITE_1IN_UNION,
    domainCtx: new Uint8Array(32),
    forestRoots: Array.from({ length: 256 }, () => new Uint32Array(8)),
    forestBasePos: new Uint32Array(256),
    in1: {
      spendSk: new Uint32Array(8),
      nk: new Uint32Array(8),
      rho: new Uint32Array(8),
      amount: 100n,
      assetId: [1, 2],
      slot: 0,
      height: 0,
      basePos: 0,
      localPath: 0,
      siblings: Array.from({ length: 11 }, () => [new Uint32Array(8), new Uint32Array(8), new Uint32Array(8)]),
    },
    chgOwnerPk: new Uint32Array(8),
    chgRho: new Uint32Array(8),
    chgAmount: 100n,
    hasChg: true,
    bobOwnerPk: new Uint32Array(8),
    bobRho: new Uint32Array(8),
    bobAmount: 0n,
    hasBob: false,
    pubTotal: 0n,
    pubAsset: [0, 0],
    seed: new Uint8Array(32).fill(7),
  };
  globalThis.Worker = MockWorker;
  try {
    // 1. Terminate inside onProgress("proving") after ready worker -> must reject, not hang
    const c1 = new AudrenWorkerProverClient("/wasm/prover-worker.js", "/wasm/audren_prover.wasm");
    await c1.proveSpend(fakeReq); // warm ready worker
    await assert.rejects(
      () => c1.proveSpend(fakeReq, { onProgress: (st) => { if (st === "proving") c1.terminate(); } }),
      /terminated/i,
    );

    // 2. Abort inside onProgress("proving") -> must cancel before dispatch, not resolve
    const c2 = new AudrenWorkerProverClient("/wasm/prover-worker.js", "/wasm/audren_prover.wasm");
    await c2.proveSpend(fakeReq);
    const ac2 = new AbortController();
    const events2 = [];
    await assert.rejects(
      () => c2.proveSpend(fakeReq, {
        signal: ac2.signal,
        onProgress: (st) => { events2.push(st); if (st === "proving") ac2.abort(); },
      }),
      /cancelled/i,
    );
    assert.ok(events2.includes("cancelled"));
    c2.terminate();

    // 3. Throw inside onProgress("proved") -> must reject cleanly, not hang
    const c3 = new AudrenWorkerProverClient("/wasm/prover-worker.js", "/wasm/audren_prover.wasm");
    await assert.rejects(
      () => c3.proveSpend(fakeReq, { onProgress: (st) => { if (st === "proved") throw new Error("ui-callback-boom"); } }),
      /ui-callback-boom/,
    );
    c3.terminate();

    // 4. Abort during init emits "cancelled"
    const c4 = new AudrenWorkerProverClient("/wasm/prover-worker.js", "/wasm/audren_prover.wasm");
    const ac4 = new AbortController();
    const events4 = [];
    const p4 = c4.proveSpend(fakeReq, { signal: ac4.signal, onProgress: (st) => events4.push(st) });
    ac4.abort();
    await assert.rejects(() => p4, /cancelled/i);
    assert.ok(events4.includes("cancelled"));
    c4.terminate();
  } finally {
    globalThis.Worker = origWorker;
  }
});

test("Hardening regression: syncFromRpc maxAttempts=1 evicts bad cached epoch & syncLedgerFromGateway backs off on 409", async () => {
  clearVerifiedLedgerPageCache();
  const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x71));
  const asset = deriveAssetId(WSOL_MINT);
  const leaves = [];
  const memos = [];
  for (let i = 0; i < 130; i++) {
    const nonce = new Uint8Array(12);
    new DataView(nonce.buffer).setUint32(0, i + 1, true);
    const sb = sealBearerFundingMemo(alice, BigInt(1000 + i), asset, nonce);
    leaves.push(sb.cm);
    memos.push({ globalPos: i, flags: MEMO_FLAG.DEPOSIT_SB, viewTag: sb.viewTag, payload: sb.backup55 });
  }
  const fixture = buildMockLedgerAccounts({ leaves, nullifiers: [], memos, mails: [] });
  const makeRpc = (accountsMap) => ({
    async getAccountInfo(k) { return accountsMap.get(k) ?? null; },
    async getMultipleAccountsRich(ks) { return ks.map((k) => accountsMap.get(k) ?? null); },
  });
  const scope = "test-max-attempts-1";
  const goodRpc = makeRpc(fixture.accounts);
  await AudrenLedgerState.syncFromRpc(goodRpc, { epoch: 0, cacheScope: scope, usePageCache: true });
  assert.ok(getVerifiedLedgerPageCacheStats().pages > 0, "cache must populate after verified sync");

  // Tamper PoolConfig memoChainHead so cached page 0 fails verification on a maxAttempts: 1 call
  const badAccounts = new Map(fixture.accounts);
  const cfgKey = poolConfigPda(DEFAULT_PROGRAM_ID, 0).address;
  const badCfg = new Uint8Array(fixture.cfgData);
  badCfg[POOL_CFG_MEMO_HEAD_OFF] ^= 0x01;
  badAccounts.set(cfgKey, { data: badCfg, owner: DEFAULT_PROGRAM_ID, lamports: 2_000_000n });
  const badRpc = makeRpc(badAccounts);
  await assert.rejects(
    () => AudrenLedgerState.syncFromRpc(badRpc, { epoch: 0, cacheScope: scope, usePageCache: true, maxAttempts: 1 }),
  );
  assert.equal(getVerifiedLedgerPageCacheStats().pages, 0, "maxAttempts: 1 must still evict bad cached epoch");

  // 409 SNAPSHOT_CHANGED backoff: verify delay is applied and shift retries are bounded
  const b64 = (u8) => Buffer.from(u8).toString("base64");
  const snapId = computeLedgerSnapshotId(
    DEFAULT_PROGRAM_ID,
    parseMaspPool(fixture.poolData),
    parsePoolConfig(fixture.cfgData),
  );
  let calls = 0;
  const timestamps = [];
  const shiftingGw = {
    async ledgerPages(q) {
      calls++;
      timestamps.push(Date.now());
      if (q.fromLeafPage === 0) {
        return {
          protocol: "audren-gateway/v1",
          epoch: 0,
          programId: DEFAULT_PROGRAM_ID,
          cluster: "mainnet-beta",
          snapshotNextSeq: parseMaspPool(fixture.poolData).nextSeq,
          snapshotId: snapId,
          nextSeq: parseMaspPool(fixture.poolData).nextSeq,
          nfCount: parseMaspPool(fixture.poolData).nfCount,
          leafPageCount: fixture.leafPages.length,
          nfPageCount: fixture.nfPages.length,
          memoPageCount: fixture.memoPages.length,
          ctPageCount: fixture.ctPages.length,
          poolBase64: b64(fixture.poolData),
          configBase64: b64(fixture.cfgData),
          checkpointRingBase64: null,
          leafPages: [{ pageId: 0, dataBase64: b64(fixture.leafPages[0]) }],
          nfPages: [],
          memoPages: [],
          ctPages: [],
          hasMore: true,
          nextCursor: { fromLeafPage: 1, fromNfPage: 0, fromMemoPage: 0, fromCtPage: 0 },
        };
      }
      const err = new Error("Snapshot changed");
      err.status = 409;
      err.code = "SNAPSHOT_CHANGED";
      throw err;
    },
  };
  await assert.rejects(
    () => syncLedgerFromGateway(shiftingGw, { rpc: goodRpc, maxRequests: 6, snapshotRetryDelayMs: 15 }),
    /Snapshot changed|Pagination did not complete/i,
  );
  assert.ok(calls >= 4 && calls <= 6, `expected bounded retries, got ${calls}`);
  assert.ok(timestamps[timestamps.length - 1] - timestamps[0] >= 20, "409 retry must apply backoff delay");
});

test("Audren v1.2.0: ixDepositMasp DEP_FLAGS.HAS_DEFI_DST and ixCardSwap CARD_FLAGS.RE_SHIELD wire + WOTS+ binding", async () => {
  const wallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x73));
  const defi = deriveDefiEphemeral(wallet.spendSk, wallet.defiViewKey, new Uint8Array(12).fill(0x21));
  const payer = makeFakeEdPubkey(0x11);
  const srcMint = makeFakeEdPubkey(0x22);
  const dstMint = makeFakeEdPubkey(0x33);
  const userAta = makeFakeEdPubkey(0x44);
  const cardPdaAddr = makeFakeEdPubkey(0x55);
  const cardAtaAddr = makeFakeEdPubkey(0x66);
  const routerProg = makeFakeEdPubkey(0x77);

  // 1. ixDepositMasp with defiDst (0x04)
  const depIx = ixDepositMasp({
    depositor: payer,
    epoch: 0,
    assetKind: ASSET_KIND.NATIVE_SOL,
    grossAmount: 500_000n,
    ownerPk: defi.ephemPk,
    rho: defi.dstRho,
    leafPageId: 0,
    defiDst: {
      defiNonce: defi.defiNonce,
      viewTag: defi.viewTagDst,
      mask16: defi.maskDst,
      memoPageId: 0,
    },
  });
  assert.equal(depIx.data[0], 0x03);
  assert.equal(depIx.data[1], DEP_FLAGS.HAS_DEFI_DST);
  assert.equal(depIx.data.length, 74 + DEP_DEFI_DST_MEMO_LEN);
  assert.equal(depIx.keys[3].isWritable, true, "PoolConfig must be writable for defiDst");
  assert.equal(depIx.keys.length, 9, "SOL deposit + leafPage + memoPage");

  // Mutually exclusive with sb55 (0x01 | 0x04)
  assert.throws(
    () =>
      ixDepositMasp({
        depositor: payer,
        epoch: 0,
        assetKind: ASSET_KIND.SPL_TOKEN,
        mint: srcMint,
        tokenProg: SPL_TOKEN_PROGRAM_ID,
        userAta,
        grossAmount: 100n,
        ownerPk: defi.ephemPk,
        rho: defi.dstRho,
        leafPageId: 0,
        sb55: { viewTag: new Uint8Array(3), backup55: new Uint8Array(55), memoPageId: 0 },
        defiDst: {
          defiNonce: defi.defiNonce,
          viewTag: defi.viewTagDst,
          mask16: defi.maskDst,
          memoPageId: 0,
        },
      }),
    /cannot combine sb55/i,
  );

  // 2. ixCardSwap with CARD_FLAGS.RE_SHIELD (0x04) + computeCardSwapReshieldDst WOTS+ verification
  const dstAssetId = deriveAssetId(base58Decode(dstMint));
  const dstVaultAta = vaultAtaPda(DEFAULT_PROGRAM_ID, 0, dstAssetId).address;
  const sigDst = computeCardSwapReshieldDst({
    dstAta: dstVaultAta,
    epoch: 0,
    ownerPk: digestToBytes(defi.ephemPk),
    rho: digestToBytes(defi.dstRho),
    defiNonce: defi.defiNonce,
    viewTag: defi.viewTagDst,
    mask16: defi.maskDst,
  });
  assert.equal(sigDst.length, 32);

  const cardSeeds = deriveCardSeedsFromMaster(new Uint8Array(32).fill(0x73), 0);
  const card = PqSpendingCard.fromPersistedState(
    cardSeeds.cardSeed,
    cardSeeds.recoverySeed,
    new Uint8Array(32).fill(0x99),
    0,
  );
  const routerAccs = [
    { pubkey: cardPdaAddr, isSigner: false, isWritable: false },
    { pubkey: cardAtaAddr, isSigner: false, isWritable: true },
    { pubkey: dstVaultAta, isSigner: false, isWritable: true },
  ];
  const routerIx = new Uint8Array([1, 2, 3, 4]);
  const outerWritable = new Set([payer, cardPdaAddr, cardAtaAddr, dstVaultAta]);
  const normalizedRouterAccs = normalizeRouterAccountsForHash(routerAccs, {
    demoteCardPda: cardPdaAddr,
    outerWritablePubkeys: outerWritable,
  });
  const { routerIxHash, routerAccsHash } = hashRouterSpec(routerIx, normalizedRouterAccs);
  const { leafIdx, proof } = await card.signSwapPersisted({
    cardPda: cardPdaAddr,
    dstAta: sigDst,
    routerProg,
    boundPayer: new Uint8Array(32),
    maxIn: 10_000_000n,
    minOut: 9_000_000n,
    flags: CARD_FLAGS.RE_SHIELD,
    expirySlot: 999_999n,
    routerIxHash,
    routerAccsHash,
    persistNextTap: () => {},
  });
  assert.equal(leafIdx, 0);
  const swapIx = ixCardSwap({
    payer,
    cardPda: cardPdaAddr,
    cardAta: cardAtaAddr,
    dstAta: dstVaultAta,
    srcMint,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    dstMint,
    dstTokProg: TOKEN_2022_PROGRAM_ID,
    routerProg,
    routerAccs: normalizedRouterAccs,
    flags: CARD_FLAGS.RE_SHIELD,
    leafIdx,
    maxIn: 10_000_000n,
    minOut: 9_000_000n,
    expirySlot: 999_999n,
    proof,
    routerIxData: routerIx,
    reShield: {
      epoch: 0,
      ownerPk: defi.ephemPk,
      rho: defi.dstRho,
      defiNonce: defi.defiNonce,
      viewTag: defi.viewTagDst,
      mask16: defi.maskDst,
      leafPageId: 0,
      memoPageId: 0,
      // Zero attester (SYSTEM_PROGRAM_ID) from permissionless AssetVault must be normalized out
      depositAttester: SYSTEM_PROGRAM_ID,
    },
  });
  assert.equal(swapIx.data[0], 0x12);
  assert.equal(swapIx.data[1], CARD_FLAGS.RE_SHIELD);
  assert.equal(swapIx.data.length, 926 + routerIx.length + CARD_RESHIELD_TAIL_LEN);
  assert.equal(swapIx.keys.length, 9 + routerAccs.length + 6);
  // Verify the proof directly against the emitted instruction's router accounts and data!
  const emittedRouter = swapIx.keys.slice(9, 9 + routerAccs.length);
  const emittedRouteHashes = hashRouterSpec(
    swapIx.data.subarray(926, 926 + routerIx.length),
    normalizeRouterAccountsForHash(emittedRouter, {
      demoteCardPda: cardPdaAddr,
      outerWritablePubkeys: new Set(swapIx.keys.filter((k) => k.isWritable).map((k) => k.pubkey)),
    }),
  );
  assert.equal(
    verifyCardSwapSig({
      cardId: card.cardId,
      cardPda: cardPdaAddr,
      expectedRoot: card.root,
      leafIdx,
      expirySlot: 999_999n,
      dstAta: sigDst,
      routerProg,
      boundPayer: new Uint8Array(32),
      maxIn: 10_000_000n,
      minOut: 9_000_000n,
      flags: swapIx.data[1],
      routerIxHash: emittedRouteHashes.routerIxHash,
      routerAccsHash: emittedRouteHashes.routerAccsHash,
      proof,
    }),
    true,
  );

  // Fail-closed builder guards:
  // a) flags missing 0x04 when reShield provided
  assert.throws(
    () =>
      ixCardSwap({
        payer, cardPda: cardPdaAddr, cardAta: cardAtaAddr, dstAta: dstVaultAta,
        srcMint, srcTokProg: SPL_TOKEN_PROGRAM_ID, dstMint, dstTokProg: TOKEN_2022_PROGRAM_ID,
        routerProg, routerAccs: normalizedRouterAccs, flags: 0, leafIdx, maxIn: 10_000_000n,
        minOut: 9_000_000n, expirySlot: 999_999n, proof, routerIxData: routerIx,
        reShield: {
          epoch: 0, ownerPk: defi.ephemPk, rho: defi.dstRho, defiNonce: defi.defiNonce,
          viewTag: defi.viewTagDst, mask16: defi.maskDst, leafPageId: 0, memoPageId: 0,
        },
      }),
    /require CARD_FLAGS\.RE_SHIELD/i,
  );
  // b) flags sets 0x04 without reShield
  assert.throws(
    () =>
      ixCardSwap({
        payer, cardPda: cardPdaAddr, cardAta: cardAtaAddr, dstAta: dstVaultAta,
        srcMint, srcTokProg: SPL_TOKEN_PROGRAM_ID, dstMint, dstTokProg: TOKEN_2022_PROGRAM_ID,
        routerProg, routerAccs: normalizedRouterAccs, flags: CARD_FLAGS.RE_SHIELD, leafIdx,
        maxIn: 10_000_000n, minOut: 9_000_000n, expirySlot: 999_999n, proof, routerIxData: routerIx,
      }),
    /without reShield/i,
  );
  // c) noncanonical dstAta with reShield
  assert.throws(
    () =>
      ixCardSwap({
        payer, cardPda: cardPdaAddr, cardAta: cardAtaAddr, dstAta: userAta,
        srcMint, srcTokProg: SPL_TOKEN_PROGRAM_ID, dstMint, dstTokProg: TOKEN_2022_PROGRAM_ID,
        routerProg, routerAccs: normalizedRouterAccs, flags: CARD_FLAGS.RE_SHIELD, leafIdx,
        maxIn: 10_000_000n, minOut: 9_000_000n, expirySlot: 999_999n, proof, routerIxData: routerIx,
        reShield: {
          epoch: 0, ownerPk: defi.ephemPk, rho: defi.dstRho, defiNonce: defi.defiNonce,
          viewTag: defi.viewTagDst, mask16: defi.maskDst, leafPageId: 0, memoPageId: 0,
        },
      }),
    /canonical dstVaultAta/i,
  );
  // d) routerAccs count out of 1..=64 (0, 65, 256)
  for (const badCount of [0, 65, 256]) {
    assert.throws(
      () =>
        ixCardSwap({
          payer, cardPda: cardPdaAddr, cardAta: cardAtaAddr, dstAta: dstVaultAta,
          srcMint, srcTokProg: SPL_TOKEN_PROGRAM_ID, dstMint, dstTokProg: TOKEN_2022_PROGRAM_ID,
          routerProg, routerAccs: Array.from({ length: badCount }, () => normalizedRouterAccs[0]),
          flags: CARD_FLAGS.RE_SHIELD, leafIdx, maxIn: 10_000_000n, minOut: 9_000_000n,
          expirySlot: 999_999n, proof, routerIxData: routerIx,
          reShield: {
            epoch: 0, ownerPk: defi.ephemPk, rho: defi.dstRho, defiNonce: defi.defiNonce,
            viewTag: defi.viewTagDst, mask16: defi.maskDst, leafPageId: 0, memoPageId: 0,
          },
        }),
      /router accounts/i,
    );
  }
  // e) zero depositAttester normalized out in ixDepositMasp
  const depZeroAtt = ixDepositMasp({
    depositor: payer, epoch: 0, assetKind: ASSET_KIND.NATIVE_SOL, grossAmount: 500_000n,
    ownerPk: defi.ephemPk, rho: defi.dstRho, leafPageId: 0,
    defiDst: { defiNonce: defi.defiNonce, viewTag: defi.viewTagDst, mask16: defi.maskDst, memoPageId: 0 },
    depositAttester: SYSTEM_PROGRAM_ID,
  });
  assert.equal(depZeroAtt.keys.length, 9, "zero attester must not append System Program signer");
});
