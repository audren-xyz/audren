import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import util from 'node:util';
import { fileURLToPath } from 'node:url';

import {
  AUDREN_PROGRAM_ID,
  AudrenBalanceProofError,
  BN254_FR_MODULUS,
  CompactWalletStore,
  LANE_MAGIC,
  LANE_STATE_LEN,
  LN_OFF_BUMP,
  LN_OFF_CURRENT_ROOT,
  LN_OFF_LANE_ID,
  LN_OFF_NEXT_LEAF,
  LN_OFF_NF_COUNT,
  LN_OFF_POOL_ID,
  LN_OFF_VERSION,
  MAX_BALANCE_PROOF_HEADER_BYTES,
  MAX_LEAVES_PER_LANE,
  MEMO_MAGIC,
  MEMO_NOTES_PER_PAGE,
  MEMO_PAGE_LEN,
  MM_OFF_CIPHERTEXTS,
  MM_OFF_COUNT,
  MM_OFF_EPHEMERAL_PKS,
  MM_OFF_LANE_ID,
  MM_OFF_PAGE_SEQ,
  MM_OFF_POOL_ID,
  MM_OFF_VIEW_TAGS,
  NF_PER_PAGE,
  OPEN_PAGE_KIND_MEMO,
  OPEN_PAGE_KIND_NULLIFIER,
  OPEN_PAGE_KIND_SUBROOT,
  OPEN_PAGE_KIND_SUBTREE,
  OPEN_PAGE_MEMO_LOOKAHEAD_SLOT,
  OPEN_PAGE_NF_LOOKAHEAD_SLOT,
  OPEN_PAGE_SUBROOT_LOOKAHEAD_SLOT,
  OPEN_PAGE_SUBTREE_LOOKAHEAD_SLOT,
  PL_OFF_ACTIVE_LANES,
  PL_OFF_POOL_ID,
  PL_OFF_ROOT_EPOCH_INTERVAL,
  PL_OFF_VERSION,
  POOL_MAGIC,
  POOL_STATE_LEN,
  PROTOCOL_VERSION,
  ROOT_HISTORY_LEN,
  ROOT_RING_EPOCH,
  ROOTS_MAGIC,
  RT_OFF_BUMP,
  RT_OFF_EPOCH_COUNT,
  RT_OFF_EPOCH_CURSOR,
  RT_OFF_EPOCH_INTERVAL,
  RT_OFF_EPOCH_RING,
  RT_OFF_GROUP_ROOTS,
  RT_OFF_LATEST_LANE_COUNTS,
  RT_OFF_LATEST_LANE_ROOTS,
  RT_OFF_LATEST_SLOT,
  RT_OFF_LATEST_SUPER_ROOT,
  RT_OFF_POOL_ID,
  RT_OFF_SLOT_COUNT,
  RT_OFF_SLOT_CURSOR,
  RT_OFF_SLOT_RING,
  RT_OFF_STABLE_EPOCH_ID,
  RT_OFF_STABLE_LANE_COUNTS,
  RT_OFF_STABLE_LANE_ROOTS,
  RT_OFF_STABLE_SLOT,
  RT_OFF_STABLE_SUPER_ROOT,
  RT_OFF_VERSION,
  SB_OFF_COUNT,
  SB_OFF_LANE_ID,
  SB_OFF_LEAVES,
  SB_OFF_PAGE_SEQ,
  SB_OFF_POOL_ID,
  SUBROOTS_PER_PAGE,
  SUBTREE_LEAVES,
  SUBTREE_MAGIC,
  SUBTREE_PAGE_LEN,
  WITNESS_TOTAL_BYTES,
  WSOL_MINT,
  ZERO_HASHES_4ARY,
  base58Encode,
  buildDepositInstruction,
  computeNoteCommitment,
  computeRealNullifier,
  computeSubtree256Root,
  computeSuperRoot4Ary,
  decodeBalanceProofHeader,
  decodeGlobalRootHistory,
  deriveAssetId,
  deriveKeysFromSeed,
  deriveLanePdaSync,
  deriveMemoPdaSync,
  derivePoolPdaSync,
  deriveStealthOwner,
  deriveSubtreePdaSync,
  encodeBalanceProofHeader,
  exportFullViewingKey,
  formatAudrenAddress,
  frToBeBytes,
  getBalanceProofRpcAccounts,
  getPortfolioBalanceProofRpcAccounts,
  planConsolidationPairs,
  planMultiNoteSpend,
  planProactiveOpenPages,
  planThresholdBalanceProof,
  poseidon4,
  prepareDynamicDepositForRecipient,
  prepareDynamicSelfDeposit,
  prepareHoldingsProof,
  sanitizeBalanceProofInputString,
  scanRecentNotesTip,
  selectInputNotes,
  toPubkeyBytes,
  verifyHoldings,
  verifyPortfolioHoldings,
  verifyThresholdBalanceProofCrypto,
  verifyThresholdBalanceProofOnChain,
} from '../dist/index.js';
import {
  AudrenWasmProver,
  provePortfolioHoldings,
} from '../dist/prover-entry.js';
import { createBrowserProverClient } from '../dist/worker-entry.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../../..');
const vectors = JSON.parse(
  fs.readFileSync(path.join(repoRoot, 'spec/test-vectors.json'), 'utf8'),
);

const enc = new TextEncoder();
const U64_MAX = 0xffff_ffff_ffff_ffffn;

function hexToBytes(hex) {
  return Uint8Array.from(hex.match(/../g).map((b) => parseInt(b, 16)));
}
function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function computeLaneRootFromSubroots(subroots) {
  let levelNodes = [...subroots];
  if (levelNodes.length === 0) return ZERO_HASHES_4ARY[18];
  for (let h = 4; h < 18; h++) {
    const z = ZERO_HASHES_4ARY[h];
    const nextLen = Math.ceil(levelNodes.length / 4);
    const next = new Array(nextLen);
    for (let g = 0; g < nextLen; g++) {
      const base = g * 4;
      next[g] = poseidon4(
        base < levelNodes.length ? levelNodes[base] : z,
        base + 1 < levelNodes.length ? levelNodes[base + 1] : z,
        base + 2 < levelNodes.length ? levelNodes[base + 2] : z,
        base + 3 < levelNodes.length ? levelNodes[base + 3] : z,
      );
    }
    levelNodes = next;
  }
  return levelNodes[0];
}

function makePoolRaw(poolId, activeLanes) {
  const b = new Uint8Array(POOL_STATE_LEN);
  b.set(enc.encode(POOL_MAGIC), 0);
  b[PL_OFF_VERSION] = PROTOCOL_VERSION;
  b[PL_OFF_ACTIVE_LANES] = activeLanes;
  new DataView(b.buffer).setUint32(PL_OFF_POOL_ID, poolId, true);
  new DataView(b.buffer).setBigUint64(PL_OFF_ROOT_EPOCH_INTERVAL, 32n, true);
  return b;
}

function makeLaneRaw(poolId, laneId, nextLeaf, currentRoot32) {
  const b = new Uint8Array(LANE_STATE_LEN);
  b.set(enc.encode(LANE_MAGIC), 0);
  b[LN_OFF_VERSION] = PROTOCOL_VERSION;
  b[LN_OFF_LANE_ID] = laneId;
  b[LN_OFF_BUMP] = 254;
  new DataView(b.buffer).setUint32(LN_OFF_POOL_ID, poolId, true);
  new DataView(b.buffer).setBigUint64(LN_OFF_NEXT_LEAF, nextLeaf, true);
  new DataView(b.buffer).setBigUint64(LN_OFF_NF_COUNT, 0n, true);
  b.set(currentRoot32, LN_OFF_CURRENT_ROOT);
  return b;
}

function makeMemoPageRaw(poolId, laneId, pageSeq, count, entries = []) {
  const b = new Uint8Array(MEMO_PAGE_LEN);
  b.set(enc.encode(MEMO_MAGIC), 0);
  b[MM_OFF_LANE_ID] = laneId;
  new DataView(b.buffer).setUint32(MM_OFF_POOL_ID, poolId, true);
  new DataView(b.buffer).setBigUint64(MM_OFF_PAGE_SEQ, pageSeq, true);
  new DataView(b.buffer).setUint16(MM_OFF_COUNT, count, true);
  for (const { slot, head34, ct72 } of entries) {
    b.set(head34.slice(0, 2), MM_OFF_VIEW_TAGS + slot * 2);
    b.set(head34.slice(2, 34), MM_OFF_EPHEMERAL_PKS + slot * 32);
    b.set(ct72, MM_OFF_CIPHERTEXTS + slot * 72);
  }
  return b;
}

function makeSubtreePageRaw(poolId, laneId, pageSeq, count, leafPairs = []) {
  const b = new Uint8Array(SUBTREE_PAGE_LEN);
  b.set(enc.encode(SUBTREE_MAGIC), 0);
  b[SB_OFF_LANE_ID] = laneId;
  new DataView(b.buffer).setUint32(SB_OFF_POOL_ID, poolId, true);
  new DataView(b.buffer).setBigUint64(SB_OFF_PAGE_SEQ, pageSeq, true);
  new DataView(b.buffer).setUint16(SB_OFF_COUNT, count, true);
  for (const [offset, cmFr] of leafPairs) {
    b.set(frToBeBytes(cmFr), SB_OFF_LEAVES + offset * 32);
  }
  return b;
}

function makeDynEntry(keys, mintBytes, amount, randSeedByte) {
  const dyn = prepareDynamicSelfDeposit(
    keys.spendPk,
    keys.nkBytes,
    new Uint8Array(32).fill(randSeedByte),
  );
  const cm = computeNoteCommitment(dyn.stealthOwner, deriveAssetId(mintBytes), amount, dyn.blinding);
  const plain72 = new Uint8Array(72);
  plain72.set(enc.encode('AUD1DYN1'), 0);
  new DataView(plain72.buffer).setBigUint64(8, amount, true);
  plain72.set(mintBytes, 16);
  const ct72 = new Uint8Array(72);
  for (let i = 0; i < 72; i++) ct72[i] = plain72[i] ^ dyn.dynMask72[i];
  return { dyn, cm, head34: dyn.dynMemoHead34, ct72 };
}

function makeMockNote(overrides = {}) {
  const idx = overrides.leafIndex ?? 0n;
  const nf = overrides.nullifier ?? new Uint8Array(32).fill(Number((idx % 200n) + 1n));
  return {
    poolId: 0,
    laneId: 0,
    leafIndex: idx,
    globalLeafIndex: idx,
    mint: toPubkeyBytes(WSOL_MINT),
    amount: 1000n,
    tweak: new Uint8Array(32).fill(7),
    blinding: new Uint8Array(32).fill(9),
    stealthOwner: new Uint8Array(32).fill(11),
    commitment: new Uint8Array(32).fill(13),
    nullifier: nf,
    paymentId: new Uint8Array(16),
    isDynamic: false,
    spent: false,
    frozenIntraSiblings: null,
    frozenIntraPositions: null,
    ...overrides,
  };
}

function buildLiveRootHistoryBytes(poolId, superRoot32, laneRoots16, laneCounts16, slot = 500n) {
  const buf = new Uint8Array(ROOT_HISTORY_LEN);
  const dv = new DataView(buf.buffer);
  buf.set(enc.encode(ROOTS_MAGIC), 0);
  buf[RT_OFF_VERSION] = PROTOCOL_VERSION;
  buf[RT_OFF_BUMP] = 254;
  dv.setUint32(RT_OFF_POOL_ID, poolId, true);
  dv.setUint16(RT_OFF_SLOT_CURSOR, 0, true);
  dv.setUint16(RT_OFF_SLOT_COUNT, 1, true);
  dv.setUint16(RT_OFF_EPOCH_CURSOR, 0, true);
  dv.setUint16(RT_OFF_EPOCH_COUNT, 1, true);
  dv.setBigUint64(RT_OFF_LATEST_SLOT, slot, true);
  dv.setBigUint64(RT_OFF_STABLE_EPOCH_ID, slot / 32n, true);
  dv.setBigUint64(RT_OFF_STABLE_SLOT, slot, true);
  dv.setBigUint64(RT_OFF_EPOCH_INTERVAL, 32n, true);
  for (let g = 0; g < 4; g++) {
    const gr = poseidon4(
      laneRoots16[g * 4],
      laneRoots16[g * 4 + 1],
      laneRoots16[g * 4 + 2],
      laneRoots16[g * 4 + 3],
    );
    buf.set(frToBeBytes(gr), RT_OFF_GROUP_ROOTS + g * 32);
  }
  buf.set(superRoot32, RT_OFF_LATEST_SUPER_ROOT);
  buf.set(superRoot32, RT_OFF_STABLE_SUPER_ROOT);
  for (let l = 0; l < 16; l++) {
    const lr = frToBeBytes(laneRoots16[l]);
    buf.set(lr, RT_OFF_LATEST_LANE_ROOTS + l * 32);
    buf.set(lr, RT_OFF_STABLE_LANE_ROOTS + l * 32);
    dv.setBigUint64(RT_OFF_LATEST_LANE_COUNTS + l * 8, laneCounts16[l] ?? 0n, true);
    dv.setBigUint64(RT_OFF_STABLE_LANE_COUNTS + l * 8, laneCounts16[l] ?? 0n, true);
  }
  buf.set(superRoot32, RT_OFF_SLOT_RING);
  dv.setBigUint64(RT_OFF_SLOT_RING + 32, slot, true);
  buf.set(superRoot32, RT_OFF_EPOCH_RING);
  dv.setBigUint64(RT_OFF_EPOCH_RING + 32, slot, true);
  return buf;
}

// ============================================================================
// 1. scanRecentNotesTip (CRITICAL) & planProactiveOpenPages (HIGH)
// ============================================================================

test('v1.7.1: scanRecentNotesTip validates upfront, verifies LaneTreeState.currentRoot, and prevents cross-subtree corruption', async () => {
  const keys = deriveKeysFromSeed(hexToBytes(vectors.alice.seed_hex));
  const fvk = exportFullViewingKey(keys);
  const mintBytes = toPubkeyBytes(WSOL_MINT);

  // 1a. Mismatched poolId fails BEFORE any RPC call
  let rpcCalls = 0;
  await assert.rejects(
    () =>
      scanRecentNotesTip({
        fetchBatch: async () => {
          rpcCalls += 1;
          return [];
        },
        store: new CompactWalletStore(1),
        fvk,
        poolId: 0,
      }),
    /poolId mismatch/,
  );
  assert.equal(rpcCalls, 0, 'poolId mismatch must fail before any RPC call');

  // 1b. Invalid fvk (zero nk, bad byte length, non-canonical spendPk) fails BEFORE any RPC call
  await assert.rejects(
    () =>
      scanRecentNotesTip({
        fetchBatch: async () => {
          rpcCalls += 1;
          return [];
        },
        store: new CompactWalletStore(0),
        fvk: { ...fvk, nk: new Uint8Array(32) },
        poolId: 0,
      }),
    RangeError,
  );
  await assert.rejects(
    () =>
      scanRecentNotesTip({
        fetchBatch: async () => {
          rpcCalls += 1;
          return [];
        },
        store: new CompactWalletStore(0),
        fvk: { ...fvk, spendPk: new Uint8Array(32).fill(0xff) },
        poolId: 0,
      }),
    RangeError,
  );
  assert.equal(rpcCalls, 0, 'invalid fvk must fail before any RPC call');

  // 1c. Mismatched Phase 0 & Phase 1 RPC batch response lengths throw clearly
  await assert.rejects(
    () =>
      scanRecentNotesTip({
        fetchBatch: async () => [makePoolRaw(0, 1)], // expected 17
        store: new CompactWalletStore(0),
        fvk,
        poolId: 0,
      }),
    /Phase 0 batch response length mismatch/,
  );

  const entry0 = makeDynEntry(keys, mintBytes, 500_000n, 0x33);
  const leaves4 = [0n, entry0.cm, 0n, 0n];
  const subroot0 = computeSubtree256Root(leaves4, 4);
  const validLane0Root = frToBeBytes(computeLaneRootFromSubroots([subroot0]));
  const subPage0 = makeSubtreePageRaw(0, 0, 0n, 4, [[1, entry0.cm]]);
  const memoPage0 = makeMemoPageRaw(0, 0, 0n, 4, [{ slot: 1, head34: entry0.head34, ct72: entry0.ct72 }]);
  const pool1Lane = makePoolRaw(0, 1);
  const lane0State = makeLaneRaw(0, 0, 4n, validLane0Root);

  let phase = 0;
  await assert.rejects(
    () =>
      scanRecentNotesTip({
        fetchBatch: async (addrs) => {
          phase += 1;
          if (phase === 1) {
            return addrs.map((a) =>
              a === derivePoolPdaSync(0).address
                ? pool1Lane
                : a === deriveLanePdaSync(0, 0).address
                  ? lane0State
                  : null,
            );
          }
          return [memoPage0]; // truncated: missing SubtreePage
        },
        store: new CompactWalletStore(0),
        fvk,
        poolId: 0,
      }),
    /Tip batch response length mismatch/,
  );

  // 1d. Forged SubtreePage leaves failing LaneTreeState.currentRoot MUST reject with ZERO store mutation
  const forgedEntry = makeDynEntry(keys, mintBytes, 999_999n, 0x44);
  const forgedSubPage0 = makeSubtreePageRaw(0, 0, 0n, 4, [[1, forgedEntry.cm]]);
  const forgedMemoPage0 = makeMemoPageRaw(0, 0, 0n, 4, [
    { slot: 1, head34: forgedEntry.head34, ct72: forgedEntry.ct72 },
  ]);
  const forgedMap = new Map([
    [derivePoolPdaSync(0).address, pool1Lane],
    [deriveLanePdaSync(0, 0).address, lane0State], // authentic currentRoot for entry0, NOT forgedEntry!
    [deriveMemoPdaSync(0, 0, 0n).address, forgedMemoPage0],
    [deriveSubtreePdaSync(0, 0, 0n).address, forgedSubPage0],
  ]);
  const cleanStore = new CompactWalletStore(0);
  await assert.rejects(
    () =>
      scanRecentNotesTip({
        fetchBatch: async (addrs) => addrs.map((a) => forgedMap.get(a) ?? null),
        store: cleanStore,
        fvk,
        poolId: 0,
      }),
    /SubtreePage leaves failed LaneTreeState\.currentRoot verification/,
  );
  assert.equal(cleanStore.notes.length, 0, 'forged SubtreePage must NEVER record notes');
  assert.equal(cleanStore.lanes[0].nextMemoLeaf, 0n, 'forged SubtreePage must NEVER advance nextMemoLeaf');
  assert.equal(cleanStore.lanes[0].frontierLeaves.length, 0, 'forged SubtreePage must NEVER corrupt frontierLeaves');

  // 1e. Contiguous same-subtree tip succeeds: advances nextMemoLeaf & frontierLeaves, needsFullSync=false
  const validMap = new Map([
    [derivePoolPdaSync(0).address, pool1Lane],
    [deriveLanePdaSync(0, 0).address, lane0State],
    [deriveMemoPdaSync(0, 0, 0n).address, memoPage0],
    [deriveSubtreePdaSync(0, 0, 0n).address, subPage0],
  ]);
  const okRes = await scanRecentNotesTip({
    fetchBatch: async (addrs) => addrs.map((a) => validMap.get(a) ?? null),
    store: cleanStore,
    fvk,
    poolId: 0,
  });
  assert.equal(okRes.discoveredNotes, 1);
  assert.equal(okRes.needsFullSync, false);
  assert.equal(cleanStore.notes.length, 1);
  assert.equal(cleanStore.notes[0].amount, 500_000n);
  assert.equal(cleanStore.lanes[0].nextMemoLeaf, 4n);
  assert.equal(cleanStore.lanes[0].frontierLeaves.length, 4);

  // Idempotent re-scan with no new leaves skips Phase 1 cleanly
  let idempotentBatches = 0;
  const noopRes = await scanRecentNotesTip({
    fetchBatch: async (addrs) => {
      idempotentBatches += 1;
      return addrs.map((a) => validMap.get(a) ?? null);
    },
    store: cleanStore,
    fvk,
    poolId: 0,
  });
  assert.equal(idempotentBatches, 1, 'no-new-leaves tip scan must skip Phase 1');
  assert.equal(noopRes.discoveredNotes, 0);
  assert.equal(noopRes.needsFullSync, false);

  // 1f. Cross-subtree store behind on SubtreeRootPages sets needsFullSync=true and does NOT mutate lane
  const behindStore = new CompactWalletStore(0);
  // Lane has 260 leaves -> tipSubSeq = 1, but behindStore has finalizedSubroots.length = 0
  const sr0 = computeSubtree256Root(new Array(256).fill(0n), 256);
  const sub1Leaves = [0n, entry0.cm, 0n, 0n];
  const sr1 = computeSubtree256Root(sub1Leaves, 4);
  const laneRoot260 = frToBeBytes(computeLaneRootFromSubroots([sr0, sr1]));
  const crossSubMap = new Map([
    [derivePoolPdaSync(0).address, pool1Lane],
    [deriveLanePdaSync(0, 0).address, makeLaneRaw(0, 0, 260n, laneRoot260)],
    [deriveMemoPdaSync(0, 0, 2n).address, makeMemoPageRaw(0, 0, 2n, 68, [{ slot: 65, head34: entry0.head34, ct72: entry0.ct72 }])],
    [deriveSubtreePdaSync(0, 0, 1n).address, makeSubtreePageRaw(0, 0, 1n, 4, [[1, entry0.cm]])],
  ]);
  const behindRes = await scanRecentNotesTip({
    fetchBatch: async (addrs) => addrs.map((a) => crossSubMap.get(a) ?? null),
    store: behindStore,
    fvk,
    poolId: 0,
  });
  assert.equal(behindRes.needsFullSync, true, 'behind cross-subtree lane must flag needsFullSync');
  assert.equal(behindRes.discoveredNotes, 0);
  assert.equal(behindStore.notes.length, 0, 'behind cross-subtree lane must NOT mutate store.notes');
  assert.equal(behindStore.lanes[0].nextMemoLeaf, 0n);
  assert.equal(behindStore.lanes[0].frontierLeaves.length, 0);

  // 1g. Full 256-leaf sealed subtree tip freezes intra-subtree siblings and pushes finalizedSubroots[0]
  const sealStore = new CompactWalletStore(0);
  // Advance store cleanly to leaf 255 (watermark = 192 on memo page 2 boundary)
  const sealEntry = makeDynEntry(keys, mintBytes, 1_234_567n, 0x55);
  const leaves256 = new Array(256).fill(0n);
  leaves256[255] = sealEntry.cm;
  const sealedSubroot = computeSubtree256Root(leaves256, 256);
  const sealedLaneRoot = frToBeBytes(computeLaneRootFromSubroots([sealedSubroot]));
  const sealedSubPage0 = makeSubtreePageRaw(0, 0, 0n, 256, [[255, sealEntry.cm]]);
  // Memo page 2 covers leaves 192..255 (64 entries); slot 63 = leaf 255
  const sealedMemoPage2 = makeMemoPageRaw(0, 0, 2n, 64, [
    { slot: 63, head34: sealEntry.head34, ct72: sealEntry.ct72 },
  ]);
  sealStore.lanes[0].nextMemoLeaf = 192n;
  const sealedMap = new Map([
    [derivePoolPdaSync(0).address, pool1Lane],
    [deriveLanePdaSync(0, 0).address, makeLaneRaw(0, 0, 256n, sealedLaneRoot)],
    [deriveMemoPdaSync(0, 0, 2n).address, sealedMemoPage2],
    [deriveSubtreePdaSync(0, 0, 0n).address, sealedSubPage0],
  ]);
  const sealRes = await scanRecentNotesTip({
    fetchBatch: async (addrs) => addrs.map((a) => sealedMap.get(a) ?? null),
    store: sealStore,
    fvk,
    poolId: 0,
  });
  assert.equal(sealRes.discoveredNotes, 1);
  assert.equal(sealRes.needsFullSync, false);
  assert.equal(sealStore.lanes[0].finalizedSubroots.length, 1);
  assert.equal(sealStore.lanes[0].frontierSubSeq, 1n);
  assert.equal(sealStore.lanes[0].frontierLeaves.length, 0);
  assert.equal(sealStore.lanes[0].prevSealedSubSeq, 0n);
  assert.equal(sealStore.lanes[0].prevSealedLeaves?.length, 256);
  assert.equal(sealStore.lanes[0].nextMemoLeaf, 256n);
  assert.ok(sealStore.notes[0].frozenIntraSiblings, 'sealed 256-leaf tip must freeze frozenIntraSiblings');
});

test('v1.7.1: planProactiveOpenPages clamps to on-chain lookahead minimums, validates inputs, and respects MAX_LEAVES_PER_LANE', () => {
  const payer = base58Encode(new Uint8Array(32).fill(0x22));

  // Verify on-chain constants match expected values
  assert.equal(OPEN_PAGE_SUBTREE_LOOKAHEAD_SLOT, 230n);
  assert.equal(OPEN_PAGE_SUBROOT_LOOKAHEAD_SLOT, 280n);
  assert.equal(OPEN_PAGE_MEMO_LOOKAHEAD_SLOT, 86n);
  assert.equal(OPEN_PAGE_NF_LOOKAHEAD_SLOT, 540n);

  // Critical bug fix: at default lookaheadRatio=0.90, Math.floor(300 * 0.90) = 270 < 280!
  // srPos = 270..279 MUST NOT emit an invalid OPEN_PAGE_KIND_SUBROOT lookahead (would revert 6029 on-chain).
  for (const srPos of [270n, 275n, 279n]) {
    const nextLeaf = srPos * BigInt(SUBTREE_LEAVES) + 1n;
    const plans = planProactiveOpenPages({
      poolId: 0,
      payer,
      lanes: [{ laneId: 0, nextLeaf, nfCount: 0n }],
    });
    assert.equal(
      plans.some((p) => p.pageKind === OPEN_PAGE_KIND_SUBROOT),
      false,
      `srPos=${srPos} must NOT emit lookahead before on-chain threshold 280`,
    );
  }
  // srPos = 280 MUST emit OPEN_PAGE_KIND_SUBROOT lookahead!
  const plansAt280 = planProactiveOpenPages({
    poolId: 0,
    payer,
    lanes: [{ laneId: 0, nextLeaf: 280n * BigInt(SUBTREE_LEAVES) + 1n, nfCount: 0n }],
  });
  assert.equal(
    plansAt280.some((p) => p.pageKind === OPEN_PAGE_KIND_SUBROOT && p.pageSeq === 1n && p.reason === 'lookahead'),
    true,
    'srPos=280 must emit subroot lookahead',
  );

  // Low caller lookaheadRatio (e.g. 0.50) MUST clamp to exact on-chain minimums (230 / 280 / 86 / 540)
  const belowMins = planProactiveOpenPages({
    poolId: 0,
    payer,
    lookaheadRatio: 0.5,
    lanes: [
      { laneId: 0, nextLeaf: 229n, nfCount: 539n }, // subPos=229 (<230), memoPos=37 (<86), nfPos=539 (<540)
      { laneId: 1, nextLeaf: 85n, nfCount: 0n },    // memoPos=85 (<86)
      { laneId: 2, nextLeaf: 279n * BigInt(SUBTREE_LEAVES) + 1n, nfCount: 0n }, // srPos=279 (<280)
    ],
  });
  assert.equal(belowMins.length, 0, 'slots strictly below on-chain minimums must never emit lookahead even at ratio 0.5');

  const atMins = planProactiveOpenPages({
    poolId: 0,
    payer,
    lookaheadRatio: 0.5,
    lanes: [
      { laneId: 0, nextLeaf: 230n, nfCount: 540n }, // subPos=230, nfPos=540
      { laneId: 1, nextLeaf: 86n, nfCount: 0n },    // memoPos=86
      { laneId: 2, nextLeaf: 280n * BigInt(SUBTREE_LEAVES) + 1n, nfCount: 0n }, // srPos=280
    ],
  });
  assert.ok(atMins.some((p) => p.laneId === 0 && p.pageKind === OPEN_PAGE_KIND_SUBTREE && p.reason === 'lookahead'));
  assert.ok(atMins.some((p) => p.laneId === 0 && p.pageKind === OPEN_PAGE_KIND_NULLIFIER && p.reason === 'lookahead'));
  assert.ok(atMins.some((p) => p.laneId === 1 && p.pageKind === OPEN_PAGE_KIND_MEMO && p.reason === 'lookahead'));
  assert.ok(atMins.some((p) => p.laneId === 2 && p.pageKind === OPEN_PAGE_KIND_SUBROOT && p.reason === 'lookahead'));

  // Negative nextLeaf / nfCount rejected
  assert.throws(
    () => planProactiveOpenPages({ poolId: 0, payer, lanes: [{ laneId: 0, nextLeaf: -1n, nfCount: 0n }] }),
    RangeError,
  );
  assert.throws(
    () => planProactiveOpenPages({ poolId: 0, payer, lanes: [{ laneId: 0, nextLeaf: 0n, nfCount: -1n }] }),
    RangeError,
  );
  assert.throws(
    () => planProactiveOpenPages({ poolId: 0, payer, lanes: [{ laneId: 0, nextLeaf: MAX_LEAVES_PER_LANE + 1n, nfCount: 0n }] }),
    RangeError,
  );

  // Saturated lane (nextLeaf === MAX_LEAVES_PER_LANE) MUST NOT plan out-of-range next subtree/memo/subroot pages
  const saturatedPlans = planProactiveOpenPages({
    poolId: 0,
    payer,
    lanes: [{ laneId: 0, nextLeaf: MAX_LEAVES_PER_LANE, nfCount: 0n }],
  });
  assert.equal(
    saturatedPlans.some(
      (p) =>
        p.pageKind === OPEN_PAGE_KIND_SUBTREE ||
        p.pageKind === OPEN_PAGE_KIND_MEMO ||
        p.pageKind === OPEN_PAGE_KIND_SUBROOT,
    ),
    false,
    'saturated lane must never emit out-of-range leaf/memo/subroot page opens',
  );
});

// ============================================================================
// 2. balance-proof.ts & prover.ts: maxRootAgeSlots, portfolio, excludeNullifiers, codec
// ============================================================================

test('v1.7.1: maxRootAgeSlots fail-closed, context.slot validation, getBalanceProofRpcAccounts Fr check, and header/JSON codec', async () => {
  const bp = vectors.balance_proof;
  const rc = vectors.root_checkpoint;
  const rhBytes = hexToBytes(vectors.root_history.raw_hex);
  const rhB64 = Buffer.from(rhBytes).toString('base64');
  const rhLatestSlot = BigInt(vectors.root_history.latest_slot);
  const expected = {
    programId: vectors.program_id,
    poolId: bp.proof.poolId,
    mint: bp.proof.mint,
    minThreshold: BigInt(bp.min_threshold),
    verifierDomain: bp.verifier_domain,
    challenge: hexToBytes(bp.challenge_hex),
    nowUnix: 1_900_000_000n,
  };

  // 2a. Pre-fetched GlobalRootHistory without verifiedAtSlot MUST FAIL when maxRootAgeSlots is set (no silent fallback to rh.latestSlot)
  await assert.rejects(
    () =>
      verifyThresholdBalanceProofOnChain(bp.proof, expected, {
        rootHistoryAccountData: rhBytes,
        nullifierAccountExists: [false, false],
        maxRootAgeSlots: 100n,
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT' && /live verifiedAtSlot/.test(err.message),
  );

  // verifiedAtSlot: 0n MUST fail with INVALID_FORMAT when maxRootAgeSlots is set
  await assert.rejects(
    () =>
      verifyThresholdBalanceProofOnChain(bp.proof, expected, {
        rootHistoryAccountData: rhBytes,
        nullifierAccountExists: [false, false],
        verifiedAtSlot: 0n,
        maxRootAgeSlots: 100n,
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );

  // Un-contextual fetchMultipleAccountsWithOwner / fetchMultipleAccounts MUST fail BEFORE invoking fetcher when maxRootAgeSlots is set without verifiedAtSlot
  let fetcherCalled = 0;
  await assert.rejects(
    () =>
      verifyThresholdBalanceProofOnChain(bp.proof, expected, {
        maxRootAgeSlots: 100n,
        fetchMultipleAccountsWithOwner: async () => {
          fetcherCalled += 1;
          return [];
        },
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  await assert.rejects(
    () =>
      verifyThresholdBalanceProofOnChain(bp.proof, expected, {
        maxRootAgeSlots: 100n,
        fetchMultipleAccounts: async () => {
          fetcherCalled += 1;
          return [];
        },
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  assert.equal(fetcherCalled, 0, 'un-contextual fetchers must fail fast before RPC when maxRootAgeSlots lacks verifiedAtSlot');

  // fetchMultipleAccountsWithContext returning contextSlot: 0n MUST reject when maxRootAgeSlots is set
  await assert.rejects(
    () =>
      verifyThresholdBalanceProofOnChain(bp.proof, expected, {
        maxRootAgeSlots: 100n,
        fetchMultipleAccountsWithContext: async () => ({
          contextSlot: 0n,
          accounts: [{ owner: vectors.program_id, data: rhBytes }, null, null, null],
        }),
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );

  // verifiedAtSlot < provenance.rootSlot MUST fail closed with ROOT_MISMATCH (never silently clamp age to 0n!)
  await assert.rejects(
    () =>
      verifyThresholdBalanceProofOnChain(bp.proof, expected, {
        rootHistoryAccountData: rhBytes,
        nullifierAccountExists: [false, false],
        verifiedAtSlot: rhLatestSlot - 1n,
        maxRootAgeSlots: 1000n,
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'ROOT_MISMATCH' && /precedes proof rootSlot/.test(err.message),
  );
  await assert.rejects(
    () =>
      verifyThresholdBalanceProofOnChain(bp.proof, expected, {
        checkpointAccountData: [hexToBytes(rc.raw_hex)],
        nullifierAccountExists: [false, false],
        verifiedAtSlot: BigInt(rc.root_slot) - 1n,
        maxRootAgeSlots: 1000n,
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'ROOT_MISMATCH',
  );

  // defaultFetchMultipleAccountsChunk: invalid/0/out-of-range context.slot MUST reject with RPC_ERROR
  for (const badSlot of [0, -1, 1.5, '0', '18446744073709551616', 'not-a-slot', null]) {
    await assert.rejects(
      () =>
        verifyThresholdBalanceProofOnChain(bp.proof, expected, {
          rpcUrl: 'https://rpc.example.invalid',
          maxRootAgeSlots: 100n,
          fetchImpl: async () => ({
            ok: true,
            status: 200,
            json: async () => ({
              result: {
                context: { slot: badSlot },
                value: [{ owner: vectors.program_id, data: [rhB64, 'base64'] }, null, null, null],
              },
            }),
          }),
        }),
      (err) => err instanceof AudrenBalanceProofError && err.code === 'RPC_ERROR',
      `bad RPC context.slot=${String(badSlot)} must throw RPC_ERROR`,
    );
  }

  // 2b. getBalanceProofRpcAccounts rejects all-zero and non-canonical (>= BN254_FR_MODULUS) superRootHex
  const zeroSrProof = structuredClone(bp.proof);
  zeroSrProof.proofs[0].superRootHex = '00'.repeat(32);
  assert.throws(
    () => getBalanceProofRpcAccounts(zeroSrProof),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT' && /non-zero/.test(err.message),
  );
  const nonCanonSrProof = structuredClone(bp.proof);
  nonCanonSrProof.proofs[0].superRootHex = BN254_FR_MODULUS.toString(16).padStart(64, '0');
  assert.throws(
    () => getBalanceProofRpcAccounts(nonCanonSrProof),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT' && /canonical/.test(err.message),
  );

  // 2c. Header/JSON codec hardening
  // Oversized raw JSON > MAX_BALANCE_PROOF_HEADER_BYTES (including multi-byte UTF-8)
  const oversizedJson = `{"schema":"audren-balance-proof/v1","pad":"${'é'.repeat(9000)}"}`;
  assert.ok(oversizedJson.length < MAX_BALANCE_PROOF_HEADER_BYTES * 2);
  assert.ok(enc.encode(oversizedJson).byteLength > MAX_BALANCE_PROOF_HEADER_BYTES);
  assert.throws(
    () => sanitizeBalanceProofInputString(oversizedJson),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  assert.throws(
    () => verifyThresholdBalanceProofCrypto(oversizedJson, expected),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );

  // validateDecodedProofShape rejects malformed vkId, minThreshold, expiresAtUnix, and proofs[i] shapes
  const badShapes = [
    { ...bp.proof, vkId: -1 },
    { ...bp.proof, vkId: '0' },
    { ...bp.proof, minThreshold: 1000 },
    { ...bp.proof, minThreshold: 'not-u64' },
    { ...bp.proof, expiresAtUnix: '1900000000' },
    { ...bp.proof, expiresAtUnix: -5 },
    { ...bp.proof, proofs: [{ ...bp.proof.proofs[0], subThreshold: 123 }] },
    { ...bp.proof, proofs: [{ ...bp.proof.proofs[0], rootRingKind: 300 }] },
    { ...bp.proof, proofs: [{ ...bp.proof.proofs[0], rootRingIdx: -1 }] },
    { ...bp.proof, proofs: [{ ...bp.proof.proofs[0], nullifiersHex: ['aa'] }] },
    { ...bp.proof, proofs: [{ ...bp.proof.proofs[0], outCommitmentsHex: ['aa', 'bb'] }] },
    { ...bp.proof, proofs: [{ ...bp.proof.proofs[0], proofHex: 42 }] },
  ];
  for (const bad of badShapes) {
    assert.throws(
      () => encodeBalanceProofHeader(bad),
      (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
    );
  }

  // encodeBalanceProofHeader wraps JSON.stringify errors (circular / BigInt extra fields) in AudrenBalanceProofError('INVALID_FORMAT')
  const circularProof = structuredClone(bp.proof);
  circularProof.selfRef = circularProof;
  assert.throws(
    () => encodeBalanceProofHeader(circularProof),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  const bigintExtraProof = { ...structuredClone(bp.proof), extraBigInt: 123n };
  assert.throws(
    () => encodeBalanceProofHeader(bigintExtraProof),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );

  // decodeBalanceProofHeader rejects invalid proofs[i] shape inside valid base64url JSON
  const badB64 = Buffer.from(JSON.stringify({ ...bp.proof, vkId: 'bad' })).toString('base64url');
  assert.throws(
    () => decodeBalanceProofHeader(badB64),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
});

test('v1.7.1: verifyPortfolioHoldings rolling challenge consistency, duplicate nullifiers, pre-fetched flags, getPortfolioBalanceProofRpcAccounts & excludeNullifiers Iterable', async () => {
  const keys = deriveKeysFromSeed(new Uint8Array(32).fill(0x61));
  const mintSol = toPubkeyBytes(WSOL_MINT);
  const usdcMintB58 = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const mintUsdc = toPubkeyBytes(usdcMintB58);

  // Build 2 real notes (SOL on lane 0 leaf 0, USDC on lane 1 leaf 0) in one CompactWalletStore
  const store = new CompactWalletStore(0);
  const makeRealNote = (laneId, mintBytes, amount, tweakFr, blindingFr) => {
    const owner = deriveStealthOwner(keys.spendPk, tweakFr);
    const cm = computeNoteCommitment(owner, deriveAssetId(mintBytes), amount, blindingFr);
    const nf = computeRealNullifier(keys.nk, cm, BigInt(laneId), 0n);
    return {
      poolId: 0,
      laneId,
      leafIndex: 0n,
      globalLeafIndex: BigInt(laneId) << 36n,
      mint: mintBytes,
      amount,
      tweak: frToBeBytes(tweakFr),
      blinding: frToBeBytes(blindingFr),
      stealthOwner: frToBeBytes(owner),
      commitment: frToBeBytes(cm),
      nullifier: frToBeBytes(nf),
      paymentId: new Uint8Array(16),
      isDynamic: false,
      spent: false,
      frozenIntraSiblings: null,
      frozenIntraPositions: null,
    };
  };
  const solNote = makeRealNote(0, mintSol, 5_000_000_000n, 7n, 101n);
  const usdcNote = makeRealNote(1, mintUsdc, 2_000_000_000n, 9n, 202n);
  store.lanes[0].frontierSubSeq = 0n;
  store.lanes[0].frontierLeaves = [solNote.commitment];
  store.lanes[0].nextMemoLeaf = 1n;
  store.lanes[1].frontierSubSeq = 0n;
  store.lanes[1].frontierLeaves = [usdcNote.commitment];
  store.lanes[1].nextMemoLeaf = 1n;
  store.notes.push(solNote, usdcNote);

  const laneRoots = new Array(16).fill(ZERO_HASHES_4ARY[18]);
  const solCmFr = computeNoteCommitment(
    deriveStealthOwner(keys.spendPk, 7n),
    deriveAssetId(mintSol),
    5_000_000_000n,
    101n,
  );
  const usdcCmFr = computeNoteCommitment(
    deriveStealthOwner(keys.spendPk, 9n),
    deriveAssetId(mintUsdc),
    2_000_000_000n,
    202n,
  );
  laneRoots[0] = computeLaneRootFromSubroots([computeSubtree256Root([solCmFr], 1)]);
  laneRoots[1] = computeLaneRootFromSubroots([computeSubtree256Root([usdcCmFr], 1)]);
  const superRootFr = computeSuperRoot4Ary(laneRoots);
  const superRoot32 = frToBeBytes(superRootFr);
  const laneCounts = new Array(16).fill(0n);
  laneCounts[0] = 1n;
  laneCounts[1] = 1n;
  const rhBuf = buildLiveRootHistoryBytes(0, superRoot32, laneRoots, laneCounts, 500n);
  const decodedRh = decodeGlobalRootHistory(rhBuf);

  // Test excludeNullifiers Iterable (Set<string>, Set<Uint8Array>) & rejection of bare string/Uint8Array
  const solNfHex = bytesToHex(solNote.nullifier);
  assert.equal(
    planThresholdBalanceProof([solNote], 1n, { excludeNullifiers: new Set([solNfHex]) }),
    null,
    'Set<string> must exclude matching nullifier in planThresholdBalanceProof',
  );
  assert.equal(
    planThresholdBalanceProof([solNote], 1n, { excludeNullifiers: new Set([solNote.nullifier]) }),
    null,
    'Set<Uint8Array> must exclude matching nullifier in planThresholdBalanceProof',
  );
  assert.throws(
    () => planThresholdBalanceProof([solNote], 1n, { excludeNullifiers: solNfHex }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  assert.throws(
    () => planThresholdBalanceProof([solNote], 1n, { excludeNullifiers: solNote.nullifier }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );

  await assert.rejects(
    () =>
      prepareHoldingsProof({
        keys,
        store,
        rootHistory: decodedRh,
        mint: WSOL_MINT,
        minThreshold: 1n,
        verifierDomain: 'portfolio.audren.xyz',
        challenge: new Uint8Array(32).fill(0x11),
        excludeNullifiers: solNfHex,
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );

  // provePortfolioHoldings must NOT swallow INVALID_FORMAT from excludeNullifiers inside rpcUrl refresh loop
  const prover = await AudrenWasmProver.init();
  try {
    const origFetch = globalThis.fetch;
    let refreshRpcCalls = 0;
    try {
      globalThis.fetch = async () => {
        refreshRpcCalls += 1;
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            result: {
              context: { slot: 500 },
              value: [{ owner: AUDREN_PROGRAM_ID, data: [Buffer.from(rhBuf).toString('base64'), 'base64'] }],
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      };
      await assert.rejects(
        () =>
          provePortfolioHoldings(prover, {
            keys,
            store,
            rpcUrl: 'https://rpc.example.invalid',
            verifierDomain: 'portfolio.audren.xyz',
            challenge: new Uint8Array(32).fill(0x11),
            claims: [{ mint: WSOL_MINT, minThreshold: 1n }],
            excludeNullifiers: solNfHex,
          }),
        (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
      );
      assert.equal(
        refreshRpcCalls,
        1,
        'provePortfolioHoldings must rethrow INVALID_FORMAT immediately out of the rpcUrl refresh planner without continuing',
      );
    } finally {
      globalThis.fetch = origFetch;
    }

    const chalA = new Uint8Array(32).fill(0xaa);
    const chalB = new Uint8Array(32).fill(0xbb);

    // Prove portfolio with chalB (2nd candidate in rolling window [chalA, chalB])
    const portB = await provePortfolioHoldings(prover, {
      keys,
      store,
      rootHistory: decodedRh,
      verifierDomain: 'portfolio.audren.xyz',
      challenge: chalB,
      expiresAtUnix: 2_000_000_000n,
      claims: [
        { mint: WSOL_MINT, minThreshold: 1_000_000_000n },
        { mint: usdcMintB58, minThreshold: 1_000_000_000n },
      ],
    });
    // Also prove SOL-only with chalA to test mixed-challenge rejection
    const portA = await provePortfolioHoldings(prover, {
      keys,
      store,
      rootHistory: decodedRh,
      verifierDomain: 'portfolio.audren.xyz',
      challenge: chalA,
      expiresAtUnix: 2_000_000_000n,
      claims: [{ mint: WSOL_MINT, minThreshold: 1_000_000_000n }],
    });

    // getPortfolioBalanceProofRpcAccounts export & behavior
    const pRpc = getPortfolioBalanceProofRpcAccounts(portB.proofs);
    assert.equal(pRpc.programId, AUDREN_PROGRAM_ID);
    assert.equal(pRpc.poolId, 0);
    assert.equal(pRpc.checkpointPdas.length, 1, 'shared superRoot checkpoint must be deduplicated');
    assert.equal(pRpc.nullifierPdas.length, 4); // 2 padded nullifiers per asset proof
    assert.equal(pRpc.accounts.length, 1 + 1 + 4);
    assert.equal(pRpc.accounts[0], pRpc.rootsPda);

    // Reject empty array, duplicate mints, mismatched poolId, and duplicate nullifiers across proofs
    assert.throws(
      () => getPortfolioBalanceProofRpcAccounts([]),
      (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
    );
    assert.throws(
      () => getPortfolioBalanceProofRpcAccounts([portB.proofs[0], portB.proofs[0]]),
      (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT' && /duplicate mint/.test(err.message),
    );
    const dupNfProof = structuredClone(portB.proofs[1]);
    dupNfProof.proofs[0].nullifiersHex[0] = portB.proofs[0].proofs[0].nullifiersHex[0];
    assert.throws(
      () => getPortfolioBalanceProofRpcAccounts([portB.proofs[0], dupNfProof]),
      (err) =>
        err instanceof AudrenBalanceProofError &&
        err.code === 'INVALID_PROOF' &&
        err.message === 'duplicate nullifier across portfolio proofs',
    );

    // Rolling challenge array [chalA, chalB]: succeeds when ALL claims match chalB (even in reversed order + untrimmed decoded.mint!)
    const paddedMintProof0 = structuredClone(portB.proofs[0]);
    paddedMintProof0.mint = ` ${paddedMintProof0.mint} `;
    const rollingOk = await verifyPortfolioHoldings(
      [portB.proofs[1], paddedMintProof0],
      {
        verifierDomain: 'portfolio.audren.xyz',
        challenge: [chalA, chalB],
        nowUnix: 1_900_000_000n,
        claims: [
          { mint: WSOL_MINT, minThreshold: 1_000_000_000n },
          { mint: usdcMintB58, minThreshold: 1_000_000_000n },
        ],
      },
      {
        rootHistoryAccountData: rhBuf,
        nullifierAccountExistsByProof: [
          [false, false],
          [false, false],
        ],
        verifiedAtSlot: 505n,
        maxRootAgeSlots: 10n,
      },
    );
    assert.equal(rollingOk.challengeHex, bytesToHex(chalB));
    assert.equal(rollingOk.claims.length, 2);

    // Rolling challenge array [chalA, chalB]: REJECTS when proof 0 uses chalA and proof 1 uses chalB!
    await assert.rejects(
      () =>
        verifyPortfolioHoldings(
          [portA.proofs[0], portB.proofs[1]],
          {
            verifierDomain: 'portfolio.audren.xyz',
            challenge: [chalA, chalB],
            nowUnix: 1_900_000_000n,
            claims: [
              { mint: WSOL_MINT, minThreshold: 1_000_000_000n },
              { mint: usdcMintB58, minThreshold: 1_000_000_000n },
            ],
          },
          {
            rootHistoryAccountData: rhBuf,
            nullifierAccountExistsByProof: [
              [false, false],
              [false, false],
            ],
            verifiedAtSlot: 505n,
            maxRootAgeSlots: 10n,
          },
        ),
      (err) =>
        err instanceof AudrenBalanceProofError &&
        err.code === 'INVALID_PROOF' &&
        /same challenge/.test(err.message),
    );

    // Duplicate nullifier across two distinct valid-crypto asset proofs in verifyPortfolioHoldings:
    // Reuse a valid padded dummy nullifier? Even better, prove USDC with a second note or test
    // via a deterministic RNG that forces identical dummy nf1 across both asset proofs!
    const sharedDummyRng = (len) => new Uint8Array(len).fill(0x2a);
    const sameDummyPort = await provePortfolioHoldings(prover, {
      keys,
      store,
      rootHistory: decodedRh,
      verifierDomain: 'portfolio.audren.xyz',
      challenge: chalB,
      expiresAtUnix: 2_000_000_000n,
      randomBytes: sharedDummyRng,
      claims: [
        { mint: WSOL_MINT, minThreshold: 1_000_000_000n },
        { mint: usdcMintB58, minThreshold: 1_000_000_000n },
      ],
    });
    assert.equal(
      sameDummyPort.proofs[0].proofs[0].nullifiersHex[1],
      sameDummyPort.proofs[1].proofs[0].nullifiersHex[1],
      'deterministic RNG should yield identical padded nf1 across both real Groth16 proofs',
    );
    await assert.rejects(
      () =>
        verifyPortfolioHoldings(
          sameDummyPort.proofs,
          {
            verifierDomain: 'portfolio.audren.xyz',
            challenge: chalB,
            nowUnix: 1_900_000_000n,
            claims: [
              { mint: WSOL_MINT, minThreshold: 1_000_000_000n },
              { mint: usdcMintB58, minThreshold: 1_000_000_000n },
            ],
          },
          {
            rootHistoryAccountData: rhBuf,
            nullifierAccountExistsByProof: [
              [false, false],
              [false, false],
            ],
          },
        ),
      (err) =>
        err instanceof AudrenBalanceProofError &&
        err.code === 'INVALID_PROOF' &&
        err.message === 'duplicate nullifier across portfolio proofs',
    );

    // Pre-fetched nullifierAccountExistsByProof: non-array entry & non-boolean flag MUST reject with INVALID_FORMAT
    await assert.rejects(
      () =>
        verifyPortfolioHoldings(
          portB.proofs,
          {
            verifierDomain: 'portfolio.audren.xyz',
            challenge: chalB,
            nowUnix: 1_900_000_000n,
            claims: [
              { mint: WSOL_MINT, minThreshold: 1_000_000_000n },
              { mint: usdcMintB58, minThreshold: 1_000_000_000n },
            ],
          },
          {
            rootHistoryAccountData: rhBuf,
            nullifierAccountExistsByProof: [null, [false, false]],
          },
        ),
      (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
    );
    await assert.rejects(
      () =>
        verifyPortfolioHoldings(
          portB.proofs,
          {
            verifierDomain: 'portfolio.audren.xyz',
            challenge: chalB,
            nowUnix: 1_900_000_000n,
            claims: [
              { mint: WSOL_MINT, minThreshold: 1_000_000_000n },
              { mint: usdcMintB58, minThreshold: 1_000_000_000n },
            ],
          },
          {
            rootHistoryAccountData: rhBuf,
            nullifierAccountExistsByProof: [
              [false, 'false'],
              [false, false],
            ],
          },
        ),
      (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
    );

    // Portfolio maxRootAgeSlots rejects missing verifiedAtSlot & verifiedAtSlot < rootSlot
    await assert.rejects(
      () =>
        verifyPortfolioHoldings(
          portB.proofs,
          {
            verifierDomain: 'portfolio.audren.xyz',
            challenge: chalB,
            nowUnix: 1_900_000_000n,
            claims: [
              { mint: WSOL_MINT, minThreshold: 1_000_000_000n },
              { mint: usdcMintB58, minThreshold: 1_000_000_000n },
            ],
          },
          {
            rootHistoryAccountData: rhBuf,
            nullifierAccountExistsByProof: [
              [false, false],
              [false, false],
            ],
            maxRootAgeSlots: 10n,
          },
        ),
      (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
    );
    await assert.rejects(
      () =>
        verifyPortfolioHoldings(
          portB.proofs,
          {
            verifierDomain: 'portfolio.audren.xyz',
            challenge: chalB,
            nowUnix: 1_900_000_000n,
            claims: [
              { mint: WSOL_MINT, minThreshold: 1_000_000_000n },
              { mint: usdcMintB58, minThreshold: 1_000_000_000n },
            ],
          },
          {
            rootHistoryAccountData: rhBuf,
            nullifierAccountExistsByProof: [
              [false, false],
              [false, false],
            ],
            verifiedAtSlot: 499n,
            maxRootAgeSlots: 100n,
          },
        ),
      (err) => err instanceof AudrenBalanceProofError && err.code === 'ROOT_MISMATCH',
    );
  } finally {
    prover.dispose();
  }
});

// ============================================================================
// 3. crypto.ts, 4. instructions.ts, 5. store.ts & wallet-planner.ts
// ============================================================================

test('v1.7.1: crypto redaction/spendPk bounds, Deposit zero-blinding check, store util.inspect, and wallet-planner guards', () => {
  const keys = deriveKeysFromSeed(new Uint8Array(32).fill(0x71));
  const recipientAddr = formatAudrenAddress(frToBeBytes(keys.spendPk), keys.viewPk);

  // 3a. blindingBytes & dynamicMemoInput106 are non-enumerable in prepareDynamicSelfDeposit & prepareDynamicDepositForRecipient
  const rand32 = new Uint8Array(32).fill(0x5b);
  const selfDyn = prepareDynamicSelfDeposit(keys.spendPk, keys.nkBytes, rand32);
  assert.equal(selfDyn.blindingBytes.byteLength, 32);
  assert.equal(selfDyn.dynamicMemoInput106.byteLength, 106);
  assert.equal(Object.keys(selfDyn).includes('blindingBytes'), false);
  assert.equal(Object.keys(selfDyn).includes('dynamicMemoInput106'), false);
  assert.equal('blindingBytes' in { ...selfDyn }, false);
  assert.equal('dynamicMemoInput106' in { ...selfDyn }, false);

  const recipDyn = prepareDynamicDepositForRecipient(recipientAddr, rand32);
  assert.equal(recipDyn.blindingBytes.byteLength, 32);
  assert.equal(recipDyn.dynamicMemoInput106.byteLength, 106);
  assert.equal(Object.keys(recipDyn).includes('blindingBytes'), false);
  assert.equal(Object.keys(recipDyn).includes('dynamicMemoInput106'), false);
  assert.equal('blindingBytes' in { ...recipDyn }, false);
  assert.equal('dynamicMemoInput106' in { ...recipDyn }, false);

  // 3b. prepareDynamicSelfDeposit validates bigint spendPk in [0, BN254_FR_MODULUS)
  assert.throws(
    () => prepareDynamicSelfDeposit(-1n, keys.nkBytes, rand32),
    RangeError,
  );
  assert.throws(
    () => prepareDynamicSelfDeposit(BN254_FR_MODULUS, keys.nkBytes, rand32),
    RangeError,
  );
  assert.throws(
    () => prepareDynamicSelfDeposit(BN254_FR_MODULUS + 1n, keys.nkBytes, rand32),
    RangeError,
  );

  // 4. buildDepositInstruction rejects blinding === 0n and all-zero 32-byte blinding
  const depositor = base58Encode(new Uint8Array(32).fill(0x31));
  const commonDeposit = {
    poolId: 0,
    laneId: 0,
    depositor,
    mint: WSOL_MINT,
    amount: 1_000_000n,
    stealthOwner: keys.spendPk,
    memo: selfDyn.dynamicMemoInput106,
    subPageSeq: 0n,
    rootPageSeq: 0n,
    memoPageSeq: 0n,
    nativeSol: true,
  };
  assert.throws(
    () => buildDepositInstruction({ ...commonDeposit, blinding: 0n }),
    (err) => err instanceof RangeError && err.message === 'blinding must be non-zero',
  );
  assert.throws(
    () => buildDepositInstruction({ ...commonDeposit, blinding: new Uint8Array(32) }),
    (err) => err instanceof RangeError && err.message === 'blinding must be non-zero',
  );
  // Valid non-zero blinding succeeds
  const okDep = buildDepositInstruction({ ...commonDeposit, blinding: selfDyn.blinding });
  assert.ok(okDep.data.byteLength > 0);

  // 5a. CompactWalletStore custom util.inspect redacts all note secrets
  const store = new CompactWalletStore(3, 12345n);
  const secretTweak = new Uint8Array(32).fill(0xde);
  const secretBlinding = new Uint8Array(32).fill(0xad);
  const secretNf = new Uint8Array(32).fill(0xab);
  store.notes.push(
    makeMockNote({ poolId: 3, leafIndex: 0n, tweak: secretTweak, blinding: secretBlinding, nullifier: secretNf, spent: false }),
    makeMockNote({ poolId: 3, leafIndex: 1n, tweak: new Uint8Array(32).fill(0xbe), blinding: new Uint8Array(32).fill(0xef), nullifier: new Uint8Array(32).fill(0xcd), spent: true }),
  );
  const inspected = util.inspect(store);
  assert.match(inspected, /CompactWalletStore/);
  assert.match(inspected, /"poolId":3/);
  assert.match(inspected, /"birthdaySlot":"12345"/);
  assert.match(inspected, /"noteCount":2/);
  assert.match(inspected, /"unspentCount":1/);
  assert.equal(inspected.includes('tweak'), false, 'util.inspect must NOT leak tweak');
  assert.equal(inspected.includes('blinding'), false, 'util.inspect must NOT leak blinding');
  assert.equal(inspected.includes('nullifier'), false, 'util.inspect must NOT leak nullifier');
  assert.equal(inspected.includes('222'), false, 'util.inspect must NOT leak raw secret byte 0xde');
  assert.equal(inspected.includes('173'), false, 'util.inspect must NOT leak raw secret byte 0xad');

  // 5b. wallet-planner: excludeNullifiers accepts Set<string>/Set<Uint8Array> and rejects bare string/Uint8Array
  const n1 = makeMockNote({ leafIndex: 0n, amount: 100n, nullifier: new Uint8Array(32).fill(1) });
  const n2 = makeMockNote({ leafIndex: 1n, amount: 200n, nullifier: new Uint8Array(32).fill(2) });
  const n1Hex = bytesToHex(n1.nullifier);
  assert.deepEqual(
    selectInputNotes([n1, n2], 50n, { strategy: 'minimal_footprint', excludeNullifiers: new Set([n1Hex]) }).map((n) => n.leafIndex),
    [1n],
  );
  assert.deepEqual(
    selectInputNotes([n1, n2], 50n, { strategy: 'minimal_footprint', excludeNullifiers: new Set([n1.nullifier]) }).map((n) => n.leafIndex),
    [1n],
  );
  assert.throws(
    () => selectInputNotes([n1, n2], 50n, { excludeNullifiers: n1Hex }),
    RangeError,
  );
  assert.throws(
    () => selectInputNotes([n1, n2], 50n, { excludeNullifiers: n1.nullifier }),
    RangeError,
  );
  assert.throws(
    () => planConsolidationPairs([n1, n2], 4, { excludeNullifiers: n1Hex }),
    RangeError,
  );
  assert.throws(
    () => planMultiNoteSpend([n1, n2], 50n, { excludeNullifiers: n1.nullifier }),
    RangeError,
  );

  // 5c. wallet-planner: single-poolId homogeneity enforced across selectInputNotes, planConsolidationPairs, planMultiNoteSpend
  const pool0Note = makeMockNote({ poolId: 0, leafIndex: 0n, amount: 100n, nullifier: new Uint8Array(32).fill(11) });
  const pool1Note = makeMockNote({ poolId: 1, leafIndex: 1n, amount: 200n, nullifier: new Uint8Array(32).fill(12) });
  assert.throws(() => selectInputNotes([pool0Note, pool1Note], 50n), /same poolId/);
  assert.throws(() => planConsolidationPairs([pool0Note, pool1Note]), /same poolId/);
  assert.throws(() => planMultiNoteSpend([pool0Note, pool1Note], 50n), /same poolId/);

  // 5d. wallet-planner: privacy_consolidate guards opportunistic 2-note pairing against u64 change overflow
  const hugeA = makeMockNote({ leafIndex: 0n, amount: U64_MAX - 50n, nullifier: new Uint8Array(32).fill(21) });
  const hugeB = makeMockNote({ leafIndex: 1n, amount: 1000n, nullifier: new Uint8Array(32).fill(22) });
  // Smallest single note >= 100n is hugeB (1000n); pairing with hugeA (U64_MAX - 50n) would yield change U64_MAX + 850n > U64_MAX!
  const noOverflowPair = selectInputNotes([hugeA, hugeB], 100n, { strategy: 'privacy_consolidate' });
  assert.deepEqual(
    noOverflowPair.map((n) => n.leafIndex),
    [1n],
    'privacy_consolidate must NOT opportunistically pair when primary + partner - required > U64_MAX',
  );
  // With requiredAmount = 0n, primary is hugeA (largest) and pairing hugeB overflows U64_MAX!
  const noOverflowZeroReq = selectInputNotes([hugeA, hugeB], 0n, { strategy: 'privacy_consolidate' });
  assert.deepEqual(
    noOverflowZeroReq.map((n) => n.leafIndex),
    [0n],
    'privacy_consolidate with requiredAmount=0n must NOT pair when primary + partner > U64_MAX',
  );
  // When requiredAmount is large enough that change fits in u64, opportunistic pairing still works
  const safePair = selectInputNotes([hugeA, hugeB], 1000n, { strategy: 'privacy_consolidate' });
  assert.equal(safePair.length, 2, 'privacy_consolidate should still pair when change <= U64_MAX');
});

// ============================================================================
// 6. worker-entry.ts & prover-worker.ts
// ============================================================================

test('v1.7.1: worker-entry checks disposed/aborted before witness encoding & zeroizes on error; prover-worker rejects malformed seed32', async () => {
  // 6a. worker-entry: checks disposed and signal.aborted BEFORE encoding JoinSplitWitness
  let witnessGetterHit = 0;
  const poisonWitness = {
    get poolId() {
      witnessGetterHit += 1;
      throw new Error('should NOT have encoded witness before disposed/abort check');
    },
  };

  const client1 = createBrowserProverClient({
    createWorker: () => ({
      onmessage: null,
      onerror: null,
      onmessageerror: null,
      postMessage() {},
      terminate() {},
    }),
  });
  const abortController = new AbortController();
  abortController.abort();
  await assert.rejects(
    () => client1.prove(poisonWitness, { signal: abortController.signal }),
    /aborted/,
  );
  assert.equal(witnessGetterHit, 0, 'aborted signal must fail BEFORE encoding witness');

  client1.dispose();
  await assert.rejects(
    () => client1.prove(poisonWitness),
    /disposed/,
  );
  assert.equal(witnessGetterHit, 0, 'disposed client must fail BEFORE encoding witness');

  // 6b. worker-entry: zeroizes rawWitness & seedCopy in error path when postMessage throws before transfer
  let capturedWitnessRef = null;
  let capturedSeedRef = null;
  const failingClient = createBrowserProverClient({
    createWorker: () => ({
      onmessage: null,
      onerror: null,
      onmessageerror: null,
      postMessage(msg) {
        capturedWitnessRef = msg.witnessBytes;
        capturedSeedRef = msg.seed32;
        throw new Error('DataCloneError simulated');
      },
      terminate() {},
    }),
  });
  const witnessIn = new Uint8Array(WITNESS_TOTAL_BYTES).fill(0x5c);
  const seedIn = new Uint8Array(32).fill(0x7e);
  await assert.rejects(
    () => failingClient.prove(witnessIn, { seed32: seedIn }),
    /DataCloneError simulated/,
  );
  assert.ok(capturedWitnessRef instanceof Uint8Array);
  assert.ok(capturedSeedRef instanceof Uint8Array);
  assert.ok(capturedWitnessRef.every((b) => b === 0), 'rawWitness copy must be zeroized on postMessage error');
  assert.ok(capturedSeedRef.every((b) => b === 0), 'seedCopy must be zeroized on postMessage error');
  failingClient.dispose();

  // 6c. prover-worker.ts: malformed non-undefined seed32 MUST reject cleanly (never fall back to random bytes!)
  const origAddEventListener = globalThis.addEventListener;
  const origPostMessage = globalThis.postMessage;
  let workerMessageHandler = null;
  const postedMessages = [];
  try {
    globalThis.addEventListener = (type, fn) => {
      if (type === 'message') workerMessageHandler = fn;
    };
    globalThis.postMessage = (msg) => {
      postedMessages.push(msg);
    };
    await import('../dist/prover-worker.js');
    assert.equal(typeof workerMessageHandler, 'function', 'prover-worker must register message listener');

    const badSeeds = [
      new Uint8Array(16).fill(0xaa),
      new ArrayBuffer(16),
      null,
      'not-bytes',
      12345,
      { length: 32 },
    ];
    for (let i = 0; i < badSeeds.length; i++) {
      const badSeed = badSeeds[i];
      const wBytes = new Uint8Array(WITNESS_TOTAL_BYTES).fill(0x33);
      postedMessages.length = 0;
      await workerMessageHandler({
        data: {
          id: i + 1,
          type: 'prove',
          witnessBytes: wBytes,
          seed32: badSeed,
        },
      });
      assert.equal(postedMessages.length, 1);
      assert.equal(postedMessages[0].id, i + 1);
      assert.equal(postedMessages[0].ok, false, `bad seed32 #${i} must reject instead of falling back to random bytes`);
      assert.match(postedMessages[0].error, /seed32 must be a 32-byte/);
      assert.ok(wBytes.every((b) => b === 0), 'witnessBytes must still be scrubbed in finally on bad seed32');
      if (badSeed instanceof Uint8Array) {
        assert.ok(badSeed.every((b) => b === 0), 'invalid Uint8Array seed32 must be scrubbed in finally');
      }
    }
  } finally {
    if (origAddEventListener === undefined) {
      delete globalThis.addEventListener;
    } else {
      globalThis.addEventListener = origAddEventListener;
    }
    if (origPostMessage === undefined) {
      delete globalThis.postMessage;
    } else {
      globalThis.postMessage = origPostMessage;
    }
  }
});
