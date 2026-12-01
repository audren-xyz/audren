import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  AUDREN_PROGRAM_ID,
  BALANCE_PROOF_SCHEMA,
  ROOT_RING_EPOCH,
  WSOL_MINT,
  base58Decode,
  buildHistoricalWitness4Ary,
  computeBalanceProofCtxHash,
  computeMerkleRoot4Ary,
  computeNoteCommitment,
  computeRealNullifier,
  decodeBalanceProofHeader,
  deriveAssetId,
  deriveKeysFromSeed,
  deriveStealthOwner,
  encodeBalanceProofHeader,
  frFromBeBytesStrict,
  frToBeBytes,
  getBalanceProofRpcAccounts,
  planThresholdBalanceProof,
  verifyGroth16Proof192,
  verifyThresholdBalanceProofCrypto,
  verifyThresholdBalanceProofOnChain,
  ZERO_HASHES_4ARY,
} from '../dist/index.js';
import {
  AudrenWasmProver,
  proveAssetOwnership,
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
  assert.equal(rpcAccs.nullifierPdas.length, 2);
  assert.equal(rpcAccs.allAddresses.length, 3);

  const rhBytes = hexToBytes(vectors.root_history.raw_hex);
  const live = await verifyThresholdBalanceProofOnChain(bp.proof, expected, {
    rootHistoryAccountData: rhBytes,
    nullifierAccountExists: [false, false],
    maxRootAgeSlots: 0n,
  });
  assert.equal(live.provenThreshold, BigInt(bp.min_threshold));

  // Spent nullifier MUST fail live verification
  await assert.rejects(
    () =>
      verifyThresholdBalanceProofOnChain(bp.proof, expected, {
        rootHistoryAccountData: rhBytes,
        nullifierAccountExists: [true, false],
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
        value: [
          { owner: vectors.program_id, data: [rhB64, 'base64'] },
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

  // Real Solana spent NullifierPDA: owner === AUDREN_PROGRAM_ID and space = 0 (data: ["", "base64"])!
  const spentRpcFetch = async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      result: {
        value: [
          { owner: vectors.program_id, data: [rhB64, 'base64'] },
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
        fetchMultipleAccounts: async () => [rhBytes, new Uint8Array(0), null],
        maxRootAgeSlots: 0n,
      }),
    /already spent/,
  );

  // Expired, wrong domain, wrong challenge, higher threshold MUST fail
  assert.throws(
    () => verifyThresholdBalanceProofCrypto(bp.proof, { ...expected, nowUnix: 2_000_000_001 }),
    /expired/,
  );
  assert.throws(
    () => verifyThresholdBalanceProofCrypto(bp.proof, { ...expected, verifierDomain: 'evil.example' }),
    /verifierDomain mismatch/,
  );
  assert.throws(
    () => verifyThresholdBalanceProofCrypto(bp.proof, { ...expected, minThreshold: BigInt(bp.min_threshold) + 1n }),
    /below verifier requirement/,
  );
});

test('Mode 3 end-to-end WASM proveAssetOwnership (>= 1) & 4-note >= 20 SOL bundle + pure-JS verify', async () => {
  const prover = await AudrenWasmProver.init({
    wasmBytes: fs.readFileSync(path.join(repoRoot, 'packages/sdk/wasm/audren_circuits.wasm')),
    pkBytes: fs.readFileSync(path.join(repoRoot, 'packages/sdk/wasm/audren_joinsplit.pk')),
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
          },
        ),
      /duplicate nullifier/,
    );
  } finally {
    prover.dispose();
  }
});
