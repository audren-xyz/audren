import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  AUDREN_PROGRAM_ID,
  AudrenBalanceProofError,
  AudrenGatewayClient,
  AudrenGatewayError,
  BALANCE_PROOF_CHALLENGE_HTTP_HEADER,
  BALANCE_PROOF_HTTP_HEADER,
  BALANCE_PROOF_SCHEMA,
  CompactWalletStore,
  ROOT_RING_EPOCH,
  WSOL_MINT,
  base58Decode,
  buildHistoricalWitness4Ary,
  buildThresholdBalanceWitnesses,
  computeBalanceProofCtxHash,
  computeMerkleRoot4Ary,
  computeNoteCommitment,
  computeRealNullifier,
  computeSubtree256Root,
  computeSuperRoot4Ary,
  createSolanaRpcBatchFetcher,
  decodeAudrenProgramError,
  decodeBalanceProofHeader,
  decodeGlobalRootHistory,
  deriveAssetId,
  deriveGatewayHoldingsChallenge,
  deriveKeysFromSeed,
  deriveStealthOwner,
  encodeBalanceProofHeader,
  frFromBeBytesStrict,
  frToBeBytes,
  getBalanceProofRpcAccounts,
  inspectToken2022SelfPaySafety,
  planThresholdBalanceProof,
  prepareHoldingsProof,
  poseidon4,
  verifyGroth16Proof192,
  verifyHoldings,
  verifyThresholdBalanceProofCrypto,
  verifyThresholdBalanceProofOnChain,
  ZERO_HASHES_4ARY,
} from '../dist/index.js';
import {
  AudrenWasmProver,
  proveAssetOwnership,
  proveHoldings,
  proveThresholdBalance,
} from '../dist/prover-entry.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../../..');
const vectors = JSON.parse(
  fs.readFileSync(path.join(repoRoot, 'spec/test-vectors.json'), 'utf8'),
);

function hexToBytes(hex) {
  return Uint8Array.from(hex.match(/../g).map((b) => parseInt(b, 16)));
}
function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

test('Mode 3 conformance: pure-JS @noble/curves/bn254 verifies spec/test-vectors.json balance_proof & live root_history', async () => {
  const bp = vectors.balance_proof;
  const ctx = computeBalanceProofCtxHash({
    programId: vectors.program_id,
    poolId: 0,
    vkId: 0,
    mint: bp.proof.mint,
    minThreshold: bp.min_threshold,
    subThreshold: bp.min_threshold,
    subIndex: 0,
    subCount: 1,
    verifierDomain: bp.verifier_domain,
    challenge: bp.challenge_hex,
    expiresAtUnix: bp.expires_at_unix,
  });
  assert.equal(bytesToHex(ctx), bp.ctx_hash_hex);

  // Direct 192 B Groth16 verification (zero WASM, zero 3.93 MB PK)
  assert.equal(
    verifyGroth16Proof192(
      hexToBytes(vectors.groth16.proof_192_hex),
      hexToBytes(vectors.groth16.public_input_hash_hex),
    ),
    true,
  );
  // Tampered proof byte MUST fail
  const badProof = hexToBytes(vectors.groth16.proof_192_hex);
  badProof[10] ^= 0x01;
  assert.equal(
    verifyGroth16Proof192(badProof, hexToBytes(vectors.groth16.public_input_hash_hex)),
    false,
  );

  // Offline cryptographic verification
  const expected = {
    programId: vectors.program_id,
    poolId: 0,
    mint: bp.proof.mint,
    minThreshold: BigInt(bp.min_threshold),
    verifierDomain: bp.verifier_domain,
    challenge: bp.challenge_hex,
    nowUnix: 1_900_000_000,
    requireExpiry: true,
  };
  const summary = verifyThresholdBalanceProofCrypto(bp.proof, expected);
  assert.equal(summary.provenThreshold, BigInt(bp.min_threshold));
  assert.equal(summary.subProofCount, 1);
  assert.equal(summary.uniqueNullifiers.length, 2);

  // Header encode/decode parity with Rust & Swift/Kotlin
  assert.equal(encodeBalanceProofHeader(bp.proof), bp.header_b64url);
  assert.deepEqual(decodeBalanceProofHeader(bp.header_b64url), bp.proof);

  // Live on-chain verification against spec GlobalRootHistory raw bytes
  const rpcAccs = getBalanceProofRpcAccounts(bp.proof);
  assert.equal(rpcAccs.rootsPda, vectors.pdas.roots.address);
  assert.equal(rpcAccs.checkpointPdas.length, 1);
  assert.equal(rpcAccs.nullifierPdas.length, 2);
  assert.equal(rpcAccs.allAddresses.length, 4);

  const rhBytes = hexToBytes(vectors.root_history.raw_hex);
  const rhLatestSlot = BigInt(vectors.root_history.latest_slot);
  const live = await verifyThresholdBalanceProofOnChain(bp.proof, expected, {
    rootHistoryAccountData: rhBytes,
    nullifierAccountExists: [false, false],
    verifiedAtSlot: rhLatestSlot,
    maxRootAgeSlots: 0n,
  });
  assert.equal(live.provenThreshold, BigInt(bp.min_threshold));

  // Spent nullifier MUST fail live verification
  await assert.rejects(
    () =>
      verifyThresholdBalanceProofOnChain(bp.proof, expected, {
        rootHistoryAccountData: rhBytes,
        nullifierAccountExists: [true, false],
        verifiedAtSlot: rhLatestSlot,
        maxRootAgeSlots: 0n,
      }),
    /already spent/,
  );

  // 1-lamport SystemProgram dust on an unspent NullifierPDA MUST NOT grief live verification,
  // while a real on-chain 0-byte program-owned NullifierPDA (space = 0, data = "") MUST fail as spent.
  const rhB64 = Buffer.from(rhBytes).toString('base64');
  const dustRpcFetch = async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      result: {
        context: { slot: Number(vectors.root_history.latest_slot) },
        value: [
          { owner: vectors.program_id, data: [rhB64, 'base64'] },
          null, // RootCheckpoint PDA not yet archived
          { owner: '11111111111111111111111111111111', data: ['', 'base64'] },
          null,
        ],
      },
    }),
  });
  const dustLive = await verifyThresholdBalanceProofOnChain(bp.proof, expected, {
    rpcUrl: 'https://rpc.example.invalid',
    fetchImpl: dustRpcFetch,
    maxRootAgeSlots: 0n,
  });
  assert.equal(dustLive.provenThreshold, BigInt(bp.min_threshold));
  assert.equal(dustLive.verifiedAtSlot, BigInt(vectors.root_history.latest_slot));
  assert.equal(dustLive.roots?.[0]?.source, 'live_root_history');

  // Real Solana spent NullifierPDA: owner === AUDREN_PROGRAM_ID and space = 0 (data: ["", "base64"])!
  const spentRpcFetch = async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      result: {
        context: { slot: Number(vectors.root_history.latest_slot) },
        value: [
          { owner: vectors.program_id, data: [rhB64, 'base64'] },
          null,
          { owner: vectors.program_id, data: ['', 'base64'] },
          null,
        ],
      },
    }),
  });
  await assert.rejects(
    () =>
      verifyThresholdBalanceProofOnChain(bp.proof, expected, {
        rpcUrl: 'https://rpc.example.invalid',
        fetchImpl: spentRpcFetch,
        maxRootAgeSlots: 0n,
      }),
    /already spent/,
  );

  // Custom fetchMultipleAccounts returning new Uint8Array(0) for a 0-byte program-owned NullifierPDA
  // MUST also reject as spent.
  await assert.rejects(
    () =>
      verifyThresholdBalanceProofOnChain(bp.proof, expected, {
        fetchMultipleAccounts: async () => [rhBytes, null, new Uint8Array(0), null],
        verifiedAtSlot: rhLatestSlot,
        maxRootAgeSlots: 0n,
      }),
    /already spent/,
  );

  // Custom fetchMultipleAccountsWithOwner centralizes owner filtering inside the SDK:
  // defeats 1-lamport SystemProgram dust AND catches 0-byte program-owned spent NullifierPDAs.
  const ownerFilteredDust = await verifyHoldings(bp.header_b64url, {
    ...expected,
    minThreshold: undefined, // defaults to 1n
    challenge: [`0x${'11'.repeat(32)}`, `0x${bp.challenge_hex}`], // candidate list + 0x prefix
  }, {
    fetchMultipleAccountsWithOwner: async () => [
      { owner: vectors.program_id, data: rhBytes },
      null,
      { owner: '11111111111111111111111111111111', data: new Uint8Array(0) },
      null,
    ],
    verifiedAtSlot: rhLatestSlot,
    maxRootAgeSlots: 0n,
  });
  assert.equal(ownerFilteredDust.provenThreshold, BigInt(bp.min_threshold));

  await assert.rejects(
    () =>
      verifyHoldings(bp.header_b64url, expected, {
        fetchMultipleAccountsWithOwner: async () => [
          { owner: vectors.program_id, data: rhBytes },
          null,
          { owner: vectors.program_id, data: new Uint8Array(0) },
          null,
        ],
        verifiedAtSlot: rhLatestSlot,
        maxRootAgeSlots: 0n,
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'NOTE_SPENT',
  );

  // HTTP 302 redirect on Solana RPC MUST reject with RPC_ERROR (redirect: 'manual')
  await assert.rejects(
    () =>
      verifyHoldings(bp.proof, expected, {
        rpcUrl: 'https://rpc.example.invalid',
        fetchImpl: async () => ({
          ok: false,
          status: 302,
          type: 'basic',
          body: { cancel: async () => {} },
        }),
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'RPC_ERROR',
  );

  // Default wall-clock expiry check is active when nowUnix is omitted (undefined),
  // and disabled only when nowUnix: null is explicitly passed.
  const expiredProof = { ...bp.proof, expiresAtUnix: 100 };
  assert.throws(
    () =>
      verifyThresholdBalanceProofCrypto(expiredProof, {
        ...expected,
        nowUnix: undefined,
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'EXPIRED',
  );

  // String expiresAtUnix in JSON, NaN maxSubProofs, and excessive base64url padding MUST reject
  assert.throws(
    () =>
      verifyThresholdBalanceProofCrypto(
        { ...bp.proof, expiresAtUnix: String(bp.proof.expiresAtUnix) },
        expected,
      ),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  assert.throws(
    () =>
      verifyThresholdBalanceProofCrypto(bp.proof, {
        ...expected,
        maxSubProofs: Number.NaN,
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  assert.throws(
    () => decodeBalanceProofHeader(`${bp.header_b64url}===`),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );

  // Expired, wrong domain, wrong challenge, higher threshold MUST fail with typed codes
  assert.throws(
    () => verifyThresholdBalanceProofCrypto(bp.proof, { ...expected, nowUnix: 2_000_000_001 }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'EXPIRED',
  );
  assert.throws(
    () => verifyThresholdBalanceProofCrypto(bp.proof, { ...expected, verifierDomain: 'evil.example' }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_PROOF',
  );
  assert.throws(
    () => verifyThresholdBalanceProofCrypto(bp.proof, { ...expected, minThreshold: BigInt(bp.min_threshold) + 1n }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_PROOF',
  );
});

test('Mode 3 end-to-end WASM proveAssetOwnership (>= 1) & 4-note >= 20 SOL bundle + pure-JS verify', async () => {
  const prover = await AudrenWasmProver.init({
    wasmBytes: fs.readFileSync(path.join(repoRoot, 'packages/sdk/wasm/audren_circuits.wasm')),
    pkCompressed: fs.readFileSync(path.join(repoRoot, 'packages/sdk/wasm/audren_joinsplit.pk')),
  });
  try {
    const keys = deriveKeysFromSeed(new Uint8Array(32).fill(0x55));
    const mintBytes = base58Decode(WSOL_MINT);
    const assetId = deriveAssetId(mintBytes);

    // Build 4 fragmented 6-SOL notes on lane 0
    const notes = [];
    const cms = [];
    for (let i = 0; i < 4; i++) {
      const tweak = 0x1000n + BigInt(i);
      const blinding = 0x2000n + BigInt(i);
      const stealth = deriveStealthOwner(keys.spendPk, tweak);
      const amount = 6_000_000_000n;
      const cm = computeNoteCommitment(stealth, assetId, amount, blinding);
      const nf = computeRealNullifier(keys.nk, cm, BigInt(i));
      cms.push(cm);
      notes.push({
        poolId: 0,
        laneId: 0,
        leafIndex: BigInt(i),
        globalLeafIndex: BigInt(i),
        mint: mintBytes,
        amount,
        tweak: frToBeBytes(tweak),
        blinding: frToBeBytes(blinding),
        stealthOwner: frToBeBytes(stealth),
        commitment: frToBeBytes(cm),
        nullifier: frToBeBytes(nf),
        paymentId: new Uint8Array(14),
        isDynamic: false,
        spent: false,
        frozenIntraSiblings: null,
        frozenIntraPositions: null,
      });
    }

    const laneRoots = Array.from({ length: 16 }, () => ZERO_HASHES_4ARY[18]);
    const paths = [];
    for (let i = 0; i < 4; i++) {
      paths.push(
        buildHistoricalWitness4Ary({
          laneId: 0,
          targetLeafIdx: BigInt(i),
          laneRoots,
          laneLeafCount: 4n,
          finalizedSubtreeRoots: [],
          targetPageLeaves: cms,
          frontierPageLeaves: cms,
        }),
      );
    }
    const superRoot = computeMerkleRoot4Ary(paths[0], cms[0]);
    const superRootBytes = frToBeBytes(superRoot);
    const challenge = new Uint8Array(32).fill(0xab);

    // 1. Hidden asset ownership (`>= 1` base unit, padded arity hiding)
    const assetProof = await proveAssetOwnership(prover, {
      keys,
      mint: WSOL_MINT,
      verifierDomain: 'audren.xyz',
      challenge,
      expiresAtUnix: 2_000_000_000,
      subInputs: [
        {
          notes: [notes[0]],
          merklePaths: [paths[0]],
          subThreshold: 1n,
          superRoot: superRootBytes,
          rootRingKind: ROOT_RING_EPOCH,
          rootRingIdx: 0,
        },
      ],
    });
    assert.equal(assetProof.schema, BALANCE_PROOF_SCHEMA);
    assert.equal(assetProof.minThreshold, '1');
    assert.notEqual(assetProof.proofs[0].nullifiersHex[1], '00'.repeat(32));
    const assetSummary = verifyThresholdBalanceProofCrypto(assetProof, {
      mint: WSOL_MINT,
      minThreshold: 1n,
      verifierDomain: 'audren.xyz',
      challenge,
      nowUnix: 1_900_000_000,
      requireExpiry: true,
    });
    assert.equal(assetSummary.provenThreshold, 1n);

    // 2. Plan & prove >= 20 SOL across 4 x 6 SOL notes (2-proof bundle)
    const plan = planThresholdBalanceProof(notes, 20_000_000_000n);
    assert.ok(plan);
    assert.equal(plan.chunks.length, 2);
    assert.equal(plan.chunks[0].subThreshold, 12_000_000_000n);
    assert.equal(plan.chunks[1].subThreshold, 8_000_000_000n);

    const bundleProof = await proveThresholdBalance(prover, {
      keys,
      mint: WSOL_MINT,
      minThreshold: 20_000_000_000n,
      verifierDomain: 'gateway.audren.xyz',
      challenge,
      expiresAtUnix: 2_000_000_000,
      subInputs: plan.chunks.map((ch) => ({
        notes: ch.notes,
        merklePaths: ch.notes.map((n) => paths[Number(n.leafIndex)]),
        subThreshold: ch.subThreshold,
        superRoot: superRootBytes,
        rootRingKind: ROOT_RING_EPOCH,
        rootRingIdx: 0,
      })),
    });

    const bundleSummary = verifyThresholdBalanceProofCrypto(bundleProof, {
      programId: AUDREN_PROGRAM_ID,
      poolId: 0,
      mint: WSOL_MINT,
      minThreshold: 15_000_000_000n, // >= 20 SOL satisfies >= 15 SOL verifier
      verifierDomain: 'gateway.audren.xyz',
      challenge,
      nowUnix: 1_900_000_000,
      requireExpiry: true,
    });
    assert.equal(bundleSummary.provenThreshold, 20_000_000_000n);
    assert.equal(bundleSummary.uniqueNullifiers.length, 4);

    // Negative: splice sub-proof #0 alone -> ctx_hash subCount mismatch MUST reject
    assert.throws(
      () =>
        verifyThresholdBalanceProofCrypto(
          { ...bundleProof, minThreshold: '12000000000', proofs: [bundleProof.proofs[0]] },
          {
            mint: WSOL_MINT,
            minThreshold: 12_000_000_000n,
            verifierDomain: 'gateway.audren.xyz',
            challenge,
            nowUnix: 1_900_000_000,
          },
        ),
      /pairing verification failed/,
    );

    // Negative: duplicate nullifier replay -> MUST reject
    assert.throws(
      () =>
        verifyThresholdBalanceProofCrypto(
          { ...bundleProof, proofs: [bundleProof.proofs[0], bundleProof.proofs[0]] },
          {
            mint: WSOL_MINT,
            minThreshold: 20_000_000_000n,
            verifierDomain: 'gateway.audren.xyz',
            challenge,
            nowUnix: 1_900_000_000,
          },
        ),
      /duplicate nullifier/,
    );

    // Negative: mixed mints / mixed pools rejected by planner; duplicate note fails fast in witness builder
    const mixedMint = [...notes];
    mixedMint[1] = { ...notes[1], mint: new Uint8Array(32).fill(0xcd) };
    assert.equal(planThresholdBalanceProof(mixedMint, 1n), null);
    const mixedPool = [...notes];
    mixedPool[1] = { ...notes[1], poolId: 1 };
    assert.equal(planThresholdBalanceProof(mixedPool, 1n), null);
    assert.throws(
      () =>
        buildThresholdBalanceWitnesses({
          keys,
          mint: WSOL_MINT,
          minThreshold: 6_000_000_000n,
          verifierDomain: 'audren.xyz',
          challenge,
          subInputs: [
            {
              notes: [notes[0]],
              merklePaths: [paths[0]],
              subThreshold: 3_000_000_000n,
              superRoot: superRootBytes,
              rootRingKind: ROOT_RING_EPOCH,
              rootRingIdx: 0,
            },
            {
              notes: [notes[0]],
              merklePaths: [paths[0]],
              subThreshold: 3_000_000_000n,
              superRoot: superRootBytes,
              rootRingKind: ROOT_RING_EPOCH,
              rootRingIdx: 0,
            },
          ],
        }),
      (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_PROOF',
    );

    // 3. Effortless 1-call proveHoldings(prover, { keys, store, rootHistory, ... }) + Gateway header
    const store = new CompactWalletStore(0, 0n);
    store.lanes[0].frontierLeaves = notes.map((n) => n.commitment);
    store.lanes[0].nextMemoLeaf = 4n;
    store.notes = notes;
    let lane0Root = computeSubtree256Root(cms, 4);
    for (let lvl = 4; lvl < 18; lvl++) {
      lane0Root = poseidon4(lane0Root, ZERO_HASHES_4ARY[lvl], ZERO_HASHES_4ARY[lvl], ZERO_HASHES_4ARY[lvl]);
    }
    const allLaneRoots = Array.from({ length: 16 }, (_, l) => (l === 0 ? lane0Root : ZERO_HASHES_4ARY[18]));
    const storeSuperRoot = frToBeBytes(computeSuperRoot4Ary(allLaneRoots));
    const rhRaw = hexToBytes(vectors.root_history.raw_hex);
    const decodedTemplate = decodeGlobalRootHistory(rhRaw);
    const laneRootsBytes = allLaneRoots.map((r) => frToBeBytes(r));
    const laneCounts = Array.from({ length: 16 }, (_, l) => (l === 0 ? 4n : 0n));
    const storeRootHistory = {
      ...decodedTemplate,
      slotCursor: 0,
      epochCursor: 0,
      slotCount: 1,
      epochCount: 1,
      latestSlot: 96n,
      stableSlot: 96n,
      stableEpochId: 3n,
      epochInterval: 32n,
      latestSuperRoot: storeSuperRoot,
      stableSuperRoot: storeSuperRoot,
      latestLaneRoots: laneRootsBytes,
      stableLaneRoots: laneRootsBytes,
      latestLaneCounts: laneCounts,
      stableLaneCounts: laneCounts,
      slotRing: [{ superRoot: storeSuperRoot, slot: 96n }],
      epochRing: [{ superRoot: storeSuperRoot, slot: 96n }],
    };

    const gwChallenge = deriveGatewayHoldingsChallenge('gateway.audren.xyz', WSOL_MINT, 42n);
    assert.equal(gwChallenge.byteLength, 32);
    assert.throws(() => deriveGatewayHoldingsChallenge('gateway.audren.xyz', WSOL_MINT, -1n));
    assert.equal(BALANCE_PROOF_CHALLENGE_HTTP_HEADER, 'X-Audren-Holdings-Challenge');

    const progressEvents = [];
    const oneCall = await proveHoldings(prover, {
      keys,
      store,
      rootHistory: storeRootHistory,
      mint: WSOL_MINT,
      minThreshold: 20_000_000_000n,
      verifierDomain: 'gateway.audren.xyz',
      challenge: gwChallenge,
      ttlSec: 900,
      onProgress: (done, total) => progressEvents.push([done, total]),
    });
    assert.deepEqual(progressEvents, [[1, 2], [2, 2]]);
    assert.equal(oneCall.proof.proofs.length, 2);
    const verifiedOneCall = verifyThresholdBalanceProofCrypto(oneCall.header, {
      mint: WSOL_MINT,
      minThreshold: 20_000_000_000n,
      verifierDomain: 'gateway.audren.xyz',
      challenge: gwChallenge,
      requireExpiry: true,
    });
    assert.equal(verifiedOneCall.provenThreshold, 20_000_000_000n);

    // AudrenGatewayClient automatically attaches X-Audren-Holdings-Proof on getFeeQuote & submit
    let seenHeader = null;
    const gwClient = new AudrenGatewayClient('https://gateway.example.invalid', {
      holdingsProof: oneCall.proof,
      fetch: async (_url, init) => {
        seenHeader = new Headers(init?.headers).get(BALANCE_PROOF_HTTP_HEADER);
        return new Response(JSON.stringify({ ok: true, cluster: 'mainnet', op: 'transfer', billingMode: 'sponsored', feeSide: 'shielded_cm2', feeMint: WSOL_MINT, feeTokenProgram: null, feeRecipient: null, feeShieldedAddress: null, feeRecipientExists: false, needsFeeAtaSetup: false, relayerFee: '0', feeBps: 0, estimatedRelayCostLamports: '0', estimatedRelayCostUsd: 0, reason: 'vip' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      },
    });
    await gwClient.getFeeQuote({ op: 'transfer' });
    assert.equal(seenHeader, oneCall.header);

    // Regression A1: fail-closed on malformed RPC entries (missing owner, bad data encoding, null data on owned entry)
    await assert.rejects(
      () =>
        verifyHoldings(
          oneCall.header,
          { mint: WSOL_MINT, minThreshold: 20_000_000_000n, verifierDomain: 'gateway.audren.xyz', challenge: gwChallenge, nowUnix: null },
          {
            rpcUrl: 'https://rpc.example.invalid',
            fetchImpl: async () =>
              new Response(JSON.stringify(null), { status: 200, headers: { 'content-type': 'application/json' } }),
          },
        ),
      (err) => err instanceof AudrenBalanceProofError && err.code === 'RPC_ERROR',
    );
    await assert.rejects(
      () =>
        verifyHoldings(
          oneCall.header,
          { mint: WSOL_MINT, minThreshold: 20_000_000_000n, verifierDomain: 'gateway.audren.xyz', challenge: gwChallenge, nowUnix: null },
          {
            rpcUrl: 'https://rpc.example.invalid',
            fetchImpl: async () =>
              new Response(
                JSON.stringify({
                  jsonrpc: '2.0',
                  id: 1,
                  result: {
                    value: [
                      { data: ['', 'base64'], owner: AUDREN_PROGRAM_ID },
                      { data: ['', 'base64'] }, // missing owner MUST throw RPC_ERROR, never fail open as unspent!
                      null,
                      null,
                      null,
                    ],
                  },
                }),
                { status: 200, headers: { 'content-type': 'application/json' } },
              ),
          },
        ),
      (err) => err instanceof AudrenBalanceProofError && err.code === 'RPC_ERROR',
    );
    await assert.rejects(
      () =>
        verifyHoldings(
          oneCall.header,
          { mint: WSOL_MINT, minThreshold: 20_000_000_000n, verifierDomain: 'gateway.audren.xyz', challenge: gwChallenge, nowUnix: null },
          {
            fetchMultipleAccountsWithOwner: async () => [
              { owner: AUDREN_PROGRAM_ID, data: new Uint8Array(0) },
              { owner: AUDREN_PROGRAM_ID, data: null }, // malformed null data MUST throw RPC_ERROR
              null,
              null,
              null,
            ],
          },
        ),
      (err) => err instanceof AudrenBalanceProofError && err.code === 'RPC_ERROR',
    );
    // Regression A5: missing/invalid poolId rejected with typed INVALID_FORMAT before PDA derivation
    assert.throws(
      () => getBalanceProofRpcAccounts({ ...oneCall.proof, poolId: -1 }),
      (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
    );

    // Ergonomics v1.5.6: pasted `X-Audren-Holdings-Proof:` prefix, quotes & wrapped lines decode safely
    const wrappedPrefixed = `X-Audren-Holdings-Proof: "${oneCall.header.slice(0, 64)}\n  ${oneCall.header.slice(64)}"`;
    const wrappedVerified = verifyThresholdBalanceProofCrypto(wrappedPrefixed, {
      mint: ` ${WSOL_MINT} `,
      minThreshold: '20000000000',
      verifierDomain: 'gateway.audren.xyz',
      challenge: gwChallenge,
      nowUnix: null,
    });
    assert.equal(wrappedVerified.provenThreshold, 20_000_000_000n);

    // Ergonomics v1.5.6: domain mismatch with https:// reports actual vs expected + hostname hint
    assert.throws(
      () =>
        verifyThresholdBalanceProofCrypto(oneCall.header, {
          mint: WSOL_MINT,
          minThreshold: 20_000_000_000n,
          verifierDomain: 'https://gateway.audren.xyz/',
          challenge: gwChallenge,
          nowUnix: null,
        }),
      (err) =>
        err instanceof AudrenBalanceProofError &&
        err.code === 'INVALID_PROOF' &&
        err.message.includes('gateway.audren.xyz') &&
        err.message.includes('without https://'),
    );

    // Safety guard v1.5.6: createSolanaRpcBatchFetcher is rejected if passed to fetchMultipleAccounts
    const unsafeBatch = createSolanaRpcBatchFetcher('https://rpc.example.invalid');
    await assert.rejects(
      () =>
        verifyHoldings(
          oneCall.header,
          {
            mint: WSOL_MINT,
            minThreshold: 20_000_000_000n,
            verifierDomain: 'gateway.audren.xyz',
            challenge: gwChallenge,
            nowUnix: null,
          },
          { fetchMultipleAccounts: unsafeBatch },
        ),
      (err) =>
        err instanceof AudrenBalanceProofError &&
        err.code === 'INVALID_FORMAT' &&
        err.message.includes('createSolanaRpcBatchFetcher'),
    );

    // Ergonomics v1.5.6: AudrenGatewayClient strips header prefix + newlines & wraps network failures in AudrenGatewayError
    let capturedHeader = null;
    const gwNorm = new AudrenGatewayClient('https://gateway.example', {
      holdingsProof: wrappedPrefixed,
      fetch: async (_url, init) => {
        capturedHeader = new Headers(init?.headers).get(BALANCE_PROOF_HTTP_HEADER);
        throw new TypeError('Failed to fetch');
      },
    });
    await assert.rejects(
      () => gwNorm.getFeeQuote({ op: 'transfer' }),
      (err) =>
        err instanceof AudrenGatewayError &&
        err.code === 'NETWORK_ERROR' &&
        err.message.includes('CORS_EXTRA_ALLOW_HEADERS'),
    );
    assert.equal(capturedHeader, oneCall.header);

    // Ergonomics v1.5.7: quoted header wrapper + maxSubProofs NaN guard + attributed decodeAudrenProgramError
    const outerQuotedHeader = `"X-Audren-Holdings-Proof: ${oneCall.header}"`;
    const outerQuotedVerified = verifyThresholdBalanceProofCrypto(outerQuotedHeader, {
      mint: WSOL_MINT,
      minThreshold: 20_000_000_000n,
      verifierDomain: 'gateway.audren.xyz',
      challenge: gwChallenge,
      nowUnix: null,
    });
    assert.equal(outerQuotedVerified.provenThreshold, 20_000_000_000n);

    await assert.rejects(
      () =>
        prepareHoldingsProof({
          store,
          mint: WSOL_MINT,
          minThreshold: 1n,
          verifierDomain: 'gateway.audren.xyz',
          challenge: gwChallenge,
          maxSubProofs: Number.NaN,
        }),
      (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT' && err.message.includes('maxSubProofs'),
    );

    const slip = decodeAudrenProgramError({ InstructionError: [2, { Custom: 6014 }] });
    assert.equal(slip?.code, 6014);
    assert.equal(slip?.name, 'SlippageExceeded');
    assert.match(slip?.hint ?? '', /slippage/i);
    assert.equal(decodeAudrenProgramError('custom program error: 0x177c')?.name, 'NullifierAlreadyUsed');
    assert.equal(decodeAudrenProgramError('Blockhash not found')?.name, 'BlockhashExpired');
    assert.equal(decodeAudrenProgramError('BlockhashNotFound')?.name, 'BlockhashExpired');
    // Attribution guard: Jupiter CPI Anchor Custom(6001) must NOT misdecode as Audren InvalidPda
    assert.equal(
      decodeAudrenProgramError(
        { InstructionError: [0, { Custom: 6001 }] },
        {
          logs: [
            'Program AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3 invoke [1]',
            'Program JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4 invoke [2]',
            'Program JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4 failed: custom program error: 0x1771',
            'Program AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3 failed: custom program error: 0x1771',
          ],
        },
      ),
      null,
    );
    // Attribution guard: direct Audren failure decodes cleanly
    assert.equal(
      decodeAudrenProgramError(
        { InstructionError: [0, { Custom: 6012 }] },
        {
          logs: [
            'Program AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3 invoke [1]',
            'Program AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3 failed: custom program error: 0x177c',
          ],
          requireProgramAttribution: true,
        },
      )?.name,
      'NullifierAlreadyUsed',
    );
    // Generic bare words like HTTP 401 Unauthorized must NOT false-positive as Audren 6000
    assert.equal(decodeAudrenProgramError('HTTP 401 Unauthorized'), null);

    const badMint = new Uint8Array(170);
    badMint[165] = 1; // Mint
    badMint[166] = 12; // PermanentDelegate (u16 le)
    const t22 = inspectToken2022SelfPaySafety(badMint);
    assert.equal(t22.safe, false);
    assert.deepEqual(t22.extensions, ['PermanentDelegate']);
    assert.match(t22.reason ?? '', /PermanentDelegate/);
  } finally {
    prover.dispose();
  }
});
