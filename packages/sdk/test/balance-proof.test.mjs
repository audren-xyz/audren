import test from 'node:test';
import assert from 'node:assert/strict';

import {
  AUDREN_PROGRAM_ID,
  BN_OFF_BUNDLES,
  BUNDLE_KIND_DEPOSIT,
  BUNDLE_MAGIC,
  BUNDLE_PAGE_LEN,
  CP_OFF_ARCHIVED_SLOT,
  CP_OFF_A_GLOBAL,
  CP_OFF_BUMP,
  CP_OFF_MAGIC,
  CP_OFF_POOL_ID,
  CP_OFF_RING_KIND,
  CP_OFF_ROOT_SLOT,
  CP_OFF_SHA256_ROOT,
  CP_OFF_VERSION,
  CP_OFF_VK_ID,
  EPOCH_ENTRY_LEN,
  MAX_BALANCE_PROOF_HEADER_BYTES,
  MAX_BALANCE_PROOF_SUB_PROOFS,
  MEMO_CT_LEN,
  MEMO_INDEX_NONE,
  MEMO_MAGIC,
  MEMO_META_LEN,
  MEMO_PAGE_LEN,
  MM_OFF_CIPHERTEXTS,
  MM_OFF_EPHEMERAL_PKS,
  MM_OFF_METAS,
  MM_OFF_VIEW_TAGS,
  PG_OFF_COUNT,
  PG_OFF_MAGIC,
  PG_OFF_PAGE_SEQ,
  PG_OFF_POOL_ID,
  PG_OFF_VERSION,
  PROTOCOL_VERSION,
  ROOT_CHECKPOINT_LEN,
  ROOT_CHECKPOINT_MAGIC,
  ROOT_HISTORY_LEN,
  ROOT_RING_EPOCH,
  ROOT_RING_SLOT,
  ROOTS_MAGIC,
  RT_OFF_EPOCH_COUNT,
  RT_OFF_EPOCH_CURSOR,
  RT_OFF_EPOCH_INTERVAL,
  RT_OFF_EPOCH_RING,
  RT_OFF_LATEST_SHA256_ROOT,
  RT_OFF_LATEST_SLOT,
  RT_OFF_MAGIC,
  RT_OFF_POOL_ID,
  RT_OFF_SLOT_COUNT,
  RT_OFF_SLOT_CURSOR,
  RT_OFF_SLOT_RING,
  RT_OFF_STABLE_EPOCH_ID,
  RT_OFF_STABLE_SLOT,
  RT_OFF_VERSION,
  RT_OFF_VK_ID,
  SLOT_ENTRY_LEN,
  TREE_MAGIC,
  TREE_STATE_LEN,
  TR_OFF_DIGITS,
  TR_OFF_LIVE_PEAKS,
  TR_OFF_MAGIC,
  TR_OFF_NEXT_BUNDLE,
  TR_OFF_NEXT_MEMO,
  TR_OFF_POOL_ID,
  TR_OFF_STABLE_BUNDLE_INDEX,
  TR_OFF_STABLE_DIGITS,
  TR_OFF_STABLE_PEAKS,
  TR_OFF_VERSION,
  VK_ID_DEFAULT,
  WSOL_MINT,
  CompactWalletStore,
  RedundantForest,
  base58Decode,
  computeAGlobalCompressed,
  computeDepositBundle,
  computeDepositUserPre,
  decodeBalanceProofHeader,
  decodeGlobalRootHistory,
  deriveAssetId,
  deriveBalanceProofRpcAccounts,
  deriveGatewayHoldingsChallenge,
  deriveKeysFromSeed,
  encodeBalanceProofHeader,
  encodeMemoMeta,
  encryptSelfNoteMemo,
  exportFullViewingKey,
  frFromBeBytesStrict,
  frToBeBytes,
  verifyBalanceProofOnChainState,
  verifyPortfolioHoldingsEndToEnd,
  verifyThresholdBalanceProofCrypto,
} from '../dist/index.js';
import { AudrenWasmProver } from '../dist/prover-entry.js';

const WSOL_BYTES = base58Decode(WSOL_MINT);
const ascii = new TextEncoder();

function buildPoolFixture(keys, amounts) {
  const fvk = exportFullViewingKey(keys);
  const wsolAsset = deriveAssetId(WSOL_BYTES);
  const forest = new RedundantForest();

  const bundlePage = new Uint8Array(BUNDLE_PAGE_LEN);
  bundlePage.set(ascii.encode(BUNDLE_MAGIC), PG_OFF_MAGIC);
  bundlePage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  const bdv = new DataView(bundlePage.buffer);
  bdv.setUint16(PG_OFF_COUNT, amounts.length, true);
  bdv.setUint32(PG_OFF_POOL_ID, 0, true);
  bdv.setBigUint64(PG_OFF_PAGE_SEQ, 0n, true);

  const memoPage = new Uint8Array(MEMO_PAGE_LEN);
  memoPage.set(ascii.encode(MEMO_MAGIC), PG_OFF_MAGIC);
  memoPage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  const mdv = new DataView(memoPage.buffer);
  mdv.setUint16(PG_OFF_COUNT, amounts.length, true);
  mdv.setUint32(PG_OFF_POOL_ID, 0, true);
  mdv.setBigUint64(PG_OFF_PAGE_SEQ, 0n, true);

  for (let i = 0; i < amounts.length; i++) {
    const enc = encryptSelfNoteMemo(fvk, amounts[i], WSOL_BYTES);
    const stealth = frFromBeBytesStrict(enc.stealthOwner);
    const blind = frFromBeBytesStrict(enc.blinding);
    const leaf = computeDepositBundle(
      computeDepositUserPre(stealth, blind),
      wsolAsset,
      amounts[i],
      BigInt(i),
    );
    forest.append(leaf);
    bundlePage.set(frToBeBytes(leaf), BN_OFF_BUNDLES + i * 32);

    memoPage.set(enc.memoEntry.subarray(0, 2), MM_OFF_VIEW_TAGS + i * 2);
    memoPage.set(enc.memoEntry.subarray(2, 34), MM_OFF_EPHEMERAL_PKS + i * 32);
    memoPage.set(enc.memoEntry.subarray(34, 34 + MEMO_CT_LEN), MM_OFF_CIPHERTEXTS + i * MEMO_CT_LEN);
    const meta = encodeMemoMeta({
      bundleIndex: i,
      siblingIndex: MEMO_INDEX_NONE,
      kemIndex: MEMO_INDEX_NONE,
      bundleKind: BUNDLE_KIND_DEPOSIT,
      slotInBundle: 0,
      flags: 0,
    });
    memoPage.set(meta, MM_OFF_METAS + i * MEMO_META_LEN);
  }

  const aGlobal = computeAGlobalCompressed(forest.peaks);
  const shaRoot = new Uint8Array(32).fill(0xab);

  const treeRaw = new Uint8Array(TREE_STATE_LEN);
  treeRaw.set(ascii.encode(TREE_MAGIC), TR_OFF_MAGIC);
  treeRaw[TR_OFF_VERSION] = PROTOCOL_VERSION;
  const tdv = new DataView(treeRaw.buffer);
  tdv.setUint32(TR_OFF_POOL_ID, 0, true);
  tdv.setBigUint64(TR_OFF_NEXT_BUNDLE, BigInt(amounts.length), true);
  tdv.setBigUint64(TR_OFF_NEXT_MEMO, BigInt(amounts.length), true);
  tdv.setBigUint64(TR_OFF_STABLE_BUNDLE_INDEX, BigInt(amounts.length), true);
  treeRaw.set(forest.digits, TR_OFF_DIGITS);
  treeRaw.set(forest.digits, TR_OFF_STABLE_DIGITS);
  for (let i = 0; i < forest.peaks.length; i++) {
    const pkBytes = frToBeBytes(forest.peaks[i]);
    treeRaw.set(pkBytes, TR_OFF_LIVE_PEAKS + i * 32);
    treeRaw.set(pkBytes, TR_OFF_STABLE_PEAKS + i * 32);
  }

  const rootsRaw = new Uint8Array(ROOT_HISTORY_LEN);
  rootsRaw.set(ascii.encode(ROOTS_MAGIC), RT_OFF_MAGIC);
  rootsRaw[RT_OFF_VERSION] = PROTOCOL_VERSION;
  rootsRaw[RT_OFF_VK_ID] = VK_ID_DEFAULT;
  const rdv = new DataView(rootsRaw.buffer);
  rdv.setUint32(RT_OFF_POOL_ID, 0, true);
  rdv.setUint16(RT_OFF_SLOT_CURSOR, 0, true);
  rdv.setUint16(RT_OFF_EPOCH_CURSOR, 0, true);
  rdv.setUint16(RT_OFF_SLOT_COUNT, 1, true);
  rdv.setUint16(RT_OFF_EPOCH_COUNT, 1, true);
  rdv.setBigUint64(RT_OFF_LATEST_SLOT, 500n, true);
  rdv.setBigUint64(RT_OFF_STABLE_EPOCH_ID, 10n, true);
  rdv.setBigUint64(RT_OFF_STABLE_SLOT, 480n, true);
  rdv.setBigUint64(RT_OFF_EPOCH_INTERVAL, 32n, true);
  rootsRaw.set(shaRoot, RT_OFF_LATEST_SHA256_ROOT);
  // Slot entry 0: a_global(48) + slot(8)
  rootsRaw.set(aGlobal, RT_OFF_SLOT_RING);
  rdv.setBigUint64(RT_OFF_SLOT_RING + 48, 500n, true);
  // Epoch entry 0: a_global(48) + sha256_root(32) + slot(8) + reserved(8 zero bytes)
  rootsRaw.set(aGlobal, RT_OFF_EPOCH_RING);
  rootsRaw.set(shaRoot, RT_OFF_EPOCH_RING + 48);
  rdv.setBigUint64(RT_OFF_EPOCH_RING + 80, 480n, true);
  rdv.setBigUint64(RT_OFF_EPOCH_RING + 88, 0n, true);

  const roots = decodeGlobalRootHistory(rootsRaw);
  assert.equal(roots.epochRing[0].slot, 480n);
  const store = new CompactWalletStore(0);
  store.ingestBundlePages([{ pageSeq: 0n, data: bundlePage }]);
  store.ingestMemoPages({
    fvk,
    bundlePages: [{ pageSeq: 0n, data: bundlePage }],
    siblingPages: [],
    memoPages: [{ pageSeq: 0n, data: memoPage }],
    kemPages: [],
  });
  store.authenticateNotesWithFvk(fvk, treeRaw, roots);

  return { store, treeRaw, rootsRaw, roots, aGlobal, shaRoot };
}

function buildCheckpointRaw(aGlobal, shaRoot, vkId = VK_ID_DEFAULT, rootSlot = 480n) {
  const cp = new Uint8Array(ROOT_CHECKPOINT_LEN);
  cp.set(ascii.encode(ROOT_CHECKPOINT_MAGIC), CP_OFF_MAGIC);
  cp[CP_OFF_VERSION] = PROTOCOL_VERSION;
  cp[CP_OFF_VK_ID] = vkId;
  cp[CP_OFF_RING_KIND] = ROOT_RING_EPOCH;
  cp[CP_OFF_BUMP] = 255;
  const dv = new DataView(cp.buffer);
  dv.setUint32(CP_OFF_POOL_ID, 0, true);
  dv.setBigUint64(CP_OFF_ROOT_SLOT, rootSlot, true);
  cp.set(aGlobal, CP_OFF_A_GLOBAL);
  cp.set(shaRoot, CP_OFF_SHA256_ROOT);
  dv.setBigUint64(CP_OFF_ARCHIVED_SLOT, rootSlot + 10n, true);
  return cp;
}

test('Mode 3 (audren-balance-proof/v2): WASM 4-note bundle proof, tamper rejection, RootCheckpoint archival & max 8-subproof <= 16,384 B header gate', async () => {
  const keys = deriveKeysFromSeed(new Uint8Array(32).fill(0x5a));
  const { store, treeRaw, rootsRaw, roots, aGlobal, shaRoot } = buildPoolFixture(keys, [
    6_000_000_000n,
    7_000_000_000n,
    8_000_000_000n,
    9_000_000_000n,
  ]);
  assert.equal(store.unspentNotes().length, 4);

  const domain = 'gateway.audren.xyz';
  const challenge = deriveGatewayHoldingsChallenge(domain, WSOL_MINT, 42n);
  const nowUnix = 1_800_000_000;
  const expiresAtUnix = nowUnix + 300;

  const prover = await AudrenWasmProver.init();
  try {
    // 1. Real 4-note (2-subproof) >= 25 SOL threshold proof
    const proof = prover.proveThresholdBalanceFromStore({
      keys,
      store,
      treeRaw,
      rootHistory: roots,
      mint: WSOL_MINT,
      minThreshold: 25_000_000_000n,
      verifierDomain: domain,
      challenge,
      expiresAtUnix,
    });
    assert.equal(proof.schema, 'audren-balance-proof/v2');
    assert.equal(proof.proofs.length, 2);

    const header = encodeBalanceProofHeader(proof);
    assert.ok(header.length < MAX_BALANCE_PROOF_HEADER_BYTES);
    const decoded = decodeBalanceProofHeader(header);

    const expect = {
      programId: AUDREN_PROGRAM_ID,
      poolId: 0,
      expectedVkId: VK_ID_DEFAULT,
      mint: WSOL_MINT,
      minThreshold: 25_000_000_000n,
      verifierDomain: domain,
      challenge,
      nowUnix,
    };
    const summary = verifyThresholdBalanceProofCrypto(decoded, expect);
    assert.equal(summary.provenThreshold, 25_000_000_000n);
    assert.equal(summary.subProofCount, 2);
    assert.equal(summary.uniqueNullifiers.length, 4);

    // 2. On-chain live GlobalRootHistory check (unspent -> passes; spent -> rejects)
    const rpcPlan = deriveBalanceProofRpcAccounts(summary);
    assert.equal(rpcPlan.nullifierPdas.length, 4);
    const liveOk = verifyBalanceProofOnChainState({
      summary,
      rootsRaw,
      checkpointsRaw: rpcPlan.checkpointPdas.map(() => null),
      nullifiersOwnedByProgram: [false, false, false, false],
      verifiedAtSlot: 510n,
      maxRootAgeSlots: 100n,
    });
    assert.equal(liveOk.roots[0].source, 'root_history');

    // Spent nullifier must fail closed
    assert.throws(
      () =>
        verifyBalanceProofOnChainState({
          summary,
          rootsRaw,
          checkpointsRaw: rpcPlan.checkpointPdas.map(() => null),
          nullifiersOwnedByProgram: [false, true, false, false],
          verifiedAtSlot: 510n,
        }),
      /spent/i,
    );

    // 3. Evicted GlobalRootHistory falls back to permanent RootCheckpoint (and rejects retired VK by default)
    const evictedRootsRaw = rootsRaw.slice();
    const otherAGlobal = new Uint8Array(48);
    otherAGlobal[0] = 0xc0; // valid Zcash compressed G1 point-at-infinity (different root)
    evictedRootsRaw.set(otherAGlobal, RT_OFF_SLOT_RING);
    evictedRootsRaw.set(otherAGlobal, RT_OFF_EPOCH_RING);
    const cpRaw = buildCheckpointRaw(aGlobal, shaRoot, VK_ID_DEFAULT, 480n);
    const cpOk = verifyBalanceProofOnChainState({
      summary,
      rootsRaw: evictedRootsRaw,
      checkpointsRaw: rpcPlan.checkpointPdas.map(() => cpRaw),
      nullifiersOwnedByProgram: [false, false, false, false],
      verifiedAtSlot: 510n,
    });
    assert.equal(cpOk.roots[0].source, 'checkpoint');

    // Retired VK rejected when pool rotated to vk_id = 1
    const rotatedRootsRaw = evictedRootsRaw.slice();
    rotatedRootsRaw[RT_OFF_VK_ID] = 1;
    assert.throws(
      () =>
        verifyBalanceProofOnChainState({
          summary,
          rootsRaw: rotatedRootsRaw,
          checkpointsRaw: rpcPlan.checkpointPdas.map(() => cpRaw),
          nullifiersOwnedByProgram: [false, false, false, false],
        }),
      /vk/i,
    );

    // 4. Negative cryptographic tampering checks
    const badProof = structuredClone(decoded);
    badProof.proofs[0].proofHex =
      (badProof.proofs[0].proofHex.startsWith('00') ? 'ff' : '00') +
      badProof.proofs[0].proofHex.slice(2);
    assert.throws(() => verifyThresholdBalanceProofCrypto(badProof, expect), /invalid|format/i);

    const dupNf = structuredClone(decoded);
    dupNf.proofs[1].nullifiersHex[0] = dupNf.proofs[0].nullifiersHex[0];
    assert.throws(() => verifyThresholdBalanceProofCrypto(dupNf, expect), /duplicate/i);

    assert.throws(
      () => verifyThresholdBalanceProofCrypto(decoded, { ...expect, nowUnix: expiresAtUnix + 1 }),
      /expired/i,
    );

    assert.throws(
      () => verifyThresholdBalanceProofCrypto(decoded, { ...expect, verifierDomain: 'evil.example' }),
      /domain|expectation/i,
    );

    // 5. PRD Gate 2 wire-size check: max 8 subproofs header MUST fit <= 16,384 B
    const synthetic8 = structuredClone(decoded);
    while (synthetic8.proofs.length < MAX_BALANCE_PROOF_SUB_PROOFS) {
      synthetic8.proofs.push(structuredClone(decoded.proofs[0]));
    }
    const header8 = encodeBalanceProofHeader(synthetic8);
    assert.ok(
      header8.length <= MAX_BALANCE_PROOF_HEADER_BYTES,
      `8-subproof Mode 3 header ${header8.length} B exceeds ${MAX_BALANCE_PROOF_HEADER_BYTES} B limit`,
    );

    // 6. verifyPortfolioHoldingsEndToEnd rejects duplicate canonical mints (string vs Uint8Array)
    await assert.rejects(
      () =>
        verifyPortfolioHoldingsEndToEnd({
          rpcUrl: 'https://rpc.example.invalid',
          claims: [
            { proof, expect },
            { proof, expect: { ...expect, mint: WSOL_BYTES } },
          ],
        }),
      /duplicate mint/i,
    );

    // 7. Node Buffer seed passed to prover must not be zeroed in-place
    const nodeSeed = Buffer.alloc(32, 0x3c);
    const seedBefore = Uint8Array.from(nodeSeed);
    const proofWithBufSeed = prover.proveThresholdBalanceFromStore({
      keys,
      store,
      treeRaw,
      rootHistory: roots,
      mint: WSOL_MINT,
      minThreshold: 6_000_000_000n,
      verifierDomain: domain,
      challenge,
      expiresAtUnix,
      seed32: nodeSeed,
    });
    assert.equal(proofWithBufSeed.schema, 'audren-balance-proof/v2');
    assert.deepEqual(Uint8Array.from(nodeSeed), seedBefore);
  } finally {
    prover.dispose();
  }
});
