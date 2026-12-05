import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  AUDREN_PROGRAM_ID,
  AudrenBalanceProofError,
  AudrenGatewayClient,
  AudrenSwapRouter,
  CLASSIC_TOKEN_PROGRAM_ID,
  CU_LIMIT_ARCHIVE_ROOT,
  CompactWalletStore,
  DEPOSIT_FLAG_DYNAMIC_MEMO,
  DEPOSIT_FLAG_SEPARATE_RENT_PAYER,
  INSTRUCTION_COUNT,
  LANE_MAGIC,
  LANE_STATE_LEN,
  LN_OFF_BUMP,
  LN_OFF_CURRENT_ROOT,
  LN_OFF_LANE_ID,
  LN_OFF_NEXT_LEAF,
  LN_OFF_NF_COUNT,
  LN_OFF_POOL_ID,
  LN_OFF_VERSION,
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
  PL_OFF_ACTIVE_LANES,
  PL_OFF_POOL_ID,
  PL_OFF_ROOT_EPOCH_INTERVAL,
  PL_OFF_VERSION,
  POOL_MAGIC,
  POOL_STATE_LEN,
  PROTOCOL_VERSION,
  ROOT_CHECKPOINT_LEN,
  ROOT_CHECKPOINT_MAGIC,
  SB_OFF_COUNT,
  SB_OFF_LANE_ID,
  SB_OFF_LEAVES,
  SB_OFF_PAGE_SEQ,
  SB_OFF_POOL_ID,
  SUBROOTS_PER_PAGE,
  SUBTREE_LEAVES,
  SUBTREE_MAGIC,
  SUBTREE_PAGE_LEN,
  TAG_ARCHIVE_ROOT,
  TOKEN_2022_PROGRAM_ID,
  WITNESS_TOTAL_BYTES,
  WSOL_MINT,
  base58Encode,
  buildArchiveRootInstruction,
  buildDepositInstruction,
  buildOpenPageInstruction,
  computeNoteCommitment,
  computeSafeMaxRouterAccounts,
  computeSubtree256Root,
  createBedrockSwapAdapter,
  createJupiterSwapAdapter,
  decodeRootCheckpoint,
  deriveAssetId,
  deriveAssociatedTokenAddressSync,
  deriveEscrowPdaSync,
  deriveKeysFromSeed,
  deriveLanePdaSync,
  deriveMemoPdaSync,
  derivePoolPdaSync,
  deriveRootCheckpointPdaSync,
  deriveSubtreePdaSync,
  exportFullViewingKey,
  formatAudrenAddress,
  frToBeBytes,
  getBalanceProofRpcAccounts,
  planConsolidationPairs,
  planMultiNoteSpend,
  planProactiveOpenPages,
  poseidon4,
  prepareDynamicDepositForRecipient,
  prepareDynamicSelfDeposit,
  recommendedArchiveRootCuLimit,
  scanRecentNotesTip,
  selectInputNotes,
  toPubkeyBytes,
  tryDecodeRootCheckpoint,
  verifyThresholdBalanceProofOnChain,
  ZERO_HASHES_4ARY,
} from '../dist/index.js';
import { createBrowserProverClient } from '../dist/worker-entry.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, '../../../spec/test-vectors.json'), 'utf8'),
);

function hexToBytes(hex) {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(b) {
  return Buffer.from(b).toString('hex');
}

const enc = new TextEncoder();

test('v1.7.0 cross-language spec/test-vectors.json conformance (RootCheckpoint, ArchiveRoot, OpenPage, Separate Rent Payer & Dynamic Memo)', () => {
  const rc = vectors.root_checkpoint;
  assert.equal(INSTRUCTION_COUNT, 11);
  assert.equal(TAG_ARCHIVE_ROOT, 0x0a);
  assert.equal(DEPOSIT_FLAG_SEPARATE_RENT_PAYER, 0x10);
  assert.equal(DEPOSIT_FLAG_DYNAMIC_MEMO, 0x20);
  assert.equal(ROOT_CHECKPOINT_LEN, 64);
  assert.equal(recommendedArchiveRootCuLimit(), CU_LIMIT_ARCHIVE_ROOT);

  const superRoot = hexToBytes(rc.super_root_hex);
  const cpPda = deriveRootCheckpointPdaSync(rc.pool_id, superRoot, vectors.program_id);
  assert.equal(cpPda.address, rc.pda.address);
  assert.equal(cpPda.bump, rc.pda.bump);

  const rawCp = hexToBytes(rc.raw_hex);
  const decoded = decodeRootCheckpoint(rawCp);
  assert.equal(decoded.version, 1);
  assert.equal(decoded.bump, rc.pda.bump);
  assert.equal(decoded.ringKind, rc.ring_kind);
  assert.equal(decoded.poolId, rc.pool_id);
  assert.equal(bytesToHex(decoded.superRoot), rc.super_root_hex);
  assert.equal(decoded.rootSlot, BigInt(rc.root_slot));
  assert.equal(decoded.archivedSlot, BigInt(rc.archived_slot));
  assert.equal(tryDecodeRootCheckpoint(rawCp.slice(0, 10)), null);

  // Corrupted reserved byte or archivedSlot < rootSlot MUST reject
  const badReserved = new Uint8Array(rawCp);
  badReserved[11] = 1;
  assert.throws(() => decodeRootCheckpoint(badReserved), /reserved/);
  const badSlotOrder = new Uint8Array(rawCp);
  new DataView(badSlotOrder.buffer).setBigUint64(56, BigInt(rc.root_slot) - 1n, true);
  assert.throws(() => decodeRootCheckpoint(badSlotOrder), /slot order/);

  const archiveIx = buildArchiveRootInstruction({
    programId: vectors.program_id,
    payer: base58Encode(new Uint8Array(32).fill(0x55)),
    poolId: rc.pool_id,
    ringKind: rc.ring_kind,
    ringIdx: 0,
    expectedSuperRoot: superRoot,
  });
  assert.equal(bytesToHex(archiveIx.data), rc.archive_root_ix_hex);
  assert.equal(archiveIx.accounts.length, 4);
  assert.equal(archiveIx.accounts[0].isSigner, true);
  assert.equal(archiveIx.accounts[0].isWritable, true);
  assert.equal(archiveIx.accounts[1].isWritable, false, 'GlobalRootHistory must be READ-ONLY on ArchiveRoot');
  assert.equal(archiveIx.accounts[2].pubkey, rc.pda.address);
  assert.equal(archiveIx.accounts[2].isWritable, true);

  const openIx = buildOpenPageInstruction({
    programId: vectors.program_id,
    payer: base58Encode(new Uint8Array(32).fill(0x55)),
    poolId: rc.pool_id,
    laneId: 2,
    pageKind: OPEN_PAGE_KIND_MEMO,
    pageSeq: 7n,
    maxPayerDeficit: 500_000n,
  });
  assert.equal(bytesToHex(openIx.data), rc.open_page_ix_hex);

  // Gap 2: prepareDynamicDepositForRecipient matches Rust byte-for-byte
  const dynPrep = prepareDynamicDepositForRecipient(
    rc.dynamic_deposit_recipient_address,
    hexToBytes(rc.dynamic_deposit_eph_secret_hex),
  );
  assert.equal(bytesToHex(dynPrep.stealthOwnerBytes), rc.dynamic_deposit_stealth_owner_hex);
  assert.equal(bytesToHex(dynPrep.blindingBytes), rc.dynamic_deposit_blinding_hex);
  assert.equal(bytesToHex(dynPrep.dynamicMemoInput106), rc.dynamic_deposit_memo_input_106_hex);

  // Gap 1 + Gap 2 combined deposit wire matches Rust byte-for-byte AND marks depositor read-only signer!
  const depositor = base58Encode(new Uint8Array(32).fill(0x33));
  const rentPayer = base58Encode(new Uint8Array(32).fill(0x44));
  const depIx = buildDepositInstruction({
    programId: vectors.program_id,
    depositor,
    poolId: rc.pool_id,
    laneId: 2,
    mint: WSOL_MINT,
    sourceAccount: base58Encode(new Uint8Array(32).fill(0x34)),
    subPageSeq: 0n,
    rootPageSeq: 0n,
    memoPageSeq: 0n,
    amount: 1_000_000n,
    stealthOwner: dynPrep.stealthOwnerBytes,
    blinding: dynPrep.blindingBytes,
    memo: dynPrep.dynamicMemoInput106,
    rentPayer,
    dynamicMemo: true,
  });
  assert.equal(bytesToHex(depIx.data), rc.deposit_sep_dyn_ix_hex);
  assert.equal(depIx.accounts[0].pubkey, depositor);
  assert.equal(depIx.accounts[0].isSigner, true);
  assert.equal(depIx.accounts[0].isWritable, false, '0-lamport PDA depositor MUST be read-only when separate rentPayer is set with !nativeSol');
  assert.equal(depIx.accounts[14].pubkey, rentPayer);
  assert.equal(depIx.accounts[14].isSigner, true);
  assert.equal(depIx.accounts[14].isWritable, true);

  // Invalid combinations MUST fail closed
  assert.throws(
    () =>
      buildDepositInstruction({
        depositor,
        poolId: 0,
        laneId: 0,
        nativeSol: true,
        feeFromAmount: true,
        subPageSeq: 0n,
        rootPageSeq: 0n,
        memoPageSeq: 0n,
        amount: 100_000n,
        stealthOwner: dynPrep.stealthOwnerBytes,
        blinding: dynPrep.blindingBytes,
        memo: dynPrep.dynamicMemoInput106,
        rentPayer,
      }),
    /feeFromAmount cannot be combined with separate rentPayer/,
  );
  const zeroMaskMemo = new Uint8Array(106);
  zeroMaskMemo.set(dynPrep.dynMemoHead34, 0);
  assert.throws(
    () =>
      buildDepositInstruction({
        depositor,
        poolId: 0,
        laneId: 0,
        mint: WSOL_MINT,
        sourceAccount: base58Encode(new Uint8Array(32).fill(0x34)),
        subPageSeq: 0n,
        rootPageSeq: 0n,
        memoPageSeq: 0n,
        amount: 100_000n,
        stealthOwner: dynPrep.stealthOwnerBytes,
        blinding: dynPrep.blindingBytes,
        memo: zeroMaskMemo,
        dynamicMemo: true,
      }),
    /non-zero 72-byte XOR mask/,
  );

  // PQ self-deposit helper
  const keys = deriveKeysFromSeed(hexToBytes(vectors.alice.seed_hex));
  const selfDyn = prepareDynamicSelfDeposit(keys.spendPk, keys.nkBytes, new Uint8Array(32).fill(0x77));
  assert.equal(selfDyn.dynamicMemoInput106.byteLength, 106);
});

test('v1.7.0 Gap 3: Mode 3 holdings verification via permanent RootCheckpoint after GlobalRootHistory eviction + context.slot maxRootAgeSlots + finalized default', async () => {
  const bp = vectors.balance_proof;
  const rc = vectors.root_checkpoint;
  const expected = {
    programId: vectors.program_id,
    poolId: bp.proof.poolId,
    mint: bp.proof.mint,
    minThreshold: BigInt(bp.min_threshold),
    verifierDomain: bp.verifier_domain,
    challenge: hexToBytes(bp.challenge_hex),
    nowUnix: 1_900_000_000n,
    requireExpiry: true,
  };
  const rpcAccs = getBalanceProofRpcAccounts(bp.proof);
  assert.equal(rpcAccs.checkpointPdas[0].address, rc.pda.address);

  // Build an "evicted" GlobalRootHistory (valid header, slot/epoch ring entries replaced with another root) + valid 64 B RootCheckpoint PDA
  const evictedRh = hexToBytes(vectors.root_history.raw_hex);
  const fakeRoot = new Uint8Array(32).fill(0x01);
  // Overwrite slot_ring[0] (offset 1536) and epoch_ring[0] (offset 1536 + 128*40 = 6656)
  evictedRh.set(fakeRoot, 1536);
  evictedRh.set(fakeRoot, 1536 + 128 * 40);
  const cpBytes = hexToBytes(rc.raw_hex);
  const cpB64 = Buffer.from(cpBytes).toString('base64');
  const evictedRhB64 = Buffer.from(evictedRh).toString('base64');

  // Verify default RPC commitment is `'finalized'` and RootCheckpoint verifies evicted root!
  let seenCommitment = null;
  const res = await verifyThresholdBalanceProofOnChain(bp.proof, expected, {
    rpcUrl: 'https://rpc.example.invalid',
    maxRootAgeSlots: 1000n,
    fetchImpl: async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? '{}'));
      seenCommitment = body.params?.[1]?.commitment;
      return {
        ok: true,
        status: 200,
        json: async () => ({
          result: {
            context: { slot: Number(rc.root_slot) + 500 },
            value: [
              { owner: vectors.program_id, data: [evictedRhB64, 'base64'] },
              { owner: vectors.program_id, data: [cpB64, 'base64'] },
              null,
              null,
            ],
          },
        }),
      };
    },
  });
  assert.equal(seenCommitment, 'finalized', 'Default verification commitment MUST be finalized');
  assert.equal(res.verifiedAtSlot, BigInt(rc.root_slot) + 500n);
  assert.equal(res.roots?.length, 1);
  assert.equal(res.roots?.[0]?.source, 'root_checkpoint');
  assert.equal(res.roots?.[0]?.checkpointPda, rc.pda.address);
  assert.equal(res.roots?.[0]?.archivedSlot, BigInt(rc.archived_slot));

  // Stale root against live context.slot MUST fail maxRootAgeSlots
  await assert.rejects(
    () =>
      verifyThresholdBalanceProofOnChain(bp.proof, expected, {
        maxRootAgeSlots: 100n,
        fetchMultipleAccountsWithContext: async () => ({
          contextSlot: BigInt(rc.root_slot) + 500n,
          accounts: [
            { owner: vectors.program_id, data: evictedRh },
            { owner: vectors.program_id, data: cpBytes },
            null,
            null,
          ],
        }),
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'ROOT_MISMATCH',
  );

  // Portfolio pre-fetched checkpoint-only verification (regression test for checkpointAccountData wiring)
  const { verifyPortfolioHoldings } = await import('../dist/index.js');
  const portfolioRes = await verifyPortfolioHoldings(
    [bp.proof],
    {
      programId: vectors.program_id,
      poolId: bp.proof.poolId,
      verifierDomain: bp.verifier_domain,
      challenge: hexToBytes(bp.challenge_hex),
      nowUnix: 1_900_000_000n,
      claims: [{ mint: bp.proof.mint, minThreshold: BigInt(bp.min_threshold) }],
    },
    {
      rootHistoryAccountData: evictedRh,
      checkpointAccountData: [cpBytes],
      nullifierAccountExistsByProof: [[false, false]],
      verifiedAtSlot: BigInt(rc.root_slot) + 10n,
      maxRootAgeSlots: 100n,
    },
  );
  assert.equal(portfolioRes.claims.length, 1);
  assert.equal(portfolioRes.claims[0].roots[0].source, 'root_checkpoint');
  await assert.rejects(
    () =>
      verifyPortfolioHoldings(
        [bp.proof],
        {
          programId: vectors.program_id,
          poolId: bp.proof.poolId,
          verifierDomain: bp.verifier_domain,
          challenge: hexToBytes(bp.challenge_hex),
          nowUnix: 1_900_000_000n,
          claims: [{ mint: bp.proof.mint, minThreshold: BigInt(bp.min_threshold) }],
        },
        {
          rootHistoryAccountData: evictedRh,
          checkpointAccountData: [],
          nullifierAccountExistsByProof: [[false, false]],
        },
      ),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );

  // Security regression: maxRootAgeSlots MUST fail closed (matching Rust) when both
  // verifiedAtSlot and GlobalRootHistory are absent (e.g. checkpoint-only or null GlobalRootHistory)
  await assert.rejects(
    () =>
      verifyThresholdBalanceProofOnChain(bp.proof, expected, {
        checkpointAccountData: [cpBytes],
        nullifierAccountExists: [false, false],
        maxRootAgeSlots: 100n,
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  await assert.rejects(
    () =>
      verifyThresholdBalanceProofOnChain(bp.proof, expected, {
        maxRootAgeSlots: 100n,
        fetchMultipleAccountsWithOwner: async () => [
          null,
          { owner: vectors.program_id, data: cpBytes },
          null,
          null,
        ],
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  await assert.rejects(
    () =>
      verifyPortfolioHoldings(
        [bp.proof],
        {
          programId: vectors.program_id,
          poolId: bp.proof.poolId,
          verifierDomain: bp.verifier_domain,
          challenge: hexToBytes(bp.challenge_hex),
          nowUnix: 1_900_000_000n,
          claims: [{ mint: bp.proof.mint, minThreshold: BigInt(bp.min_threshold) }],
        },
        {
          checkpointAccountData: [cpBytes],
          nullifierAccountExistsByProof: [[false, false]],
          maxRootAgeSlots: 100n,
        },
      ),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );

  // Checkpoint-only WITH verifiedAtSlot succeeds within maxRootAgeSlots and rejects stale roots
  const cpOnlyOk = await verifyThresholdBalanceProofOnChain(bp.proof, expected, {
    checkpointAccountData: [cpBytes],
    nullifierAccountExists: [false, false],
    verifiedAtSlot: BigInt(rc.root_slot) + 50n,
    maxRootAgeSlots: 100n,
  });
  assert.equal(cpOnlyOk.roots?.[0]?.source, 'root_checkpoint');
  await assert.rejects(
    () =>
      verifyThresholdBalanceProofOnChain(bp.proof, expected, {
        checkpointAccountData: [cpBytes],
        nullifierAccountExists: [false, false],
        verifiedAtSlot: BigInt(rc.root_slot) + 150n,
        maxRootAgeSlots: 100n,
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'ROOT_MISMATCH',
  );

  // planThresholdBalanceProof excludeNullifiers parity (Uint8Array, 0x-hex, plain-hex, malformed)
  const { planThresholdBalanceProof } = await import('../dist/index.js');
  const dummyMint = new Uint8Array(32).fill(0x22);
  const nfA = new Uint8Array(32).fill(0xaa);
  const nfB = new Uint8Array(32).fill(0xbb);
  const nfC = new Uint8Array(32).fill(0xcc);
  const mkNote = (leafIndex, amount, nullifier) => ({
    poolId: 0,
    laneId: 0,
    leafIndex: BigInt(leafIndex),
    globalLeafIndex: BigInt(leafIndex),
    mint: dummyMint,
    amount: BigInt(amount),
    tweak: new Uint8Array(32).fill(1),
    blinding: new Uint8Array(32).fill(2),
    stealthOwner: new Uint8Array(32).fill(3),
    commitment: new Uint8Array(32).fill(4),
    nullifier,
    paymentId: new Uint8Array(14),
    isDynamic: false,
    spent: false,
  });
  const notes3 = [mkNote(0, 100, nfA), mkNote(1, 200, nfB), mkNote(2, 50, nfC)];
  const pDefault = planThresholdBalanceProof(notes3, 100n);
  assert.equal(pDefault?.chunks[0].notes[0].leafIndex, 0n);
  const pExclBytes = planThresholdBalanceProof(notes3, 100n, { excludeNullifiers: [nfA] });
  assert.equal(pExclBytes?.chunks[0].notes[0].leafIndex, 1n);
  const pExclHex = planThresholdBalanceProof(notes3, 100n, {
    excludeNullifiers: [`0x${Buffer.from(nfA).toString('hex')}`, Buffer.from(nfB).toString('hex')],
  });
  assert.equal(pExclHex, null, 'Excluding notes A & B leaves only 50 < 100');
  assert.throws(
    () => planThresholdBalanceProof(notes3, 50n, { excludeNullifiers: ['not-a-hex-nullifier'] }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
});

test('v1.7.0 Gap 5 (User Note #3): computeSafeMaxRouterAccounts, nativeProgramAuthoritySupport, overflow direct-route retry, and gateway submit options', async () => {
  // User Note #3: aggregators counting base accounts inside maxAccounts must NOT be squeezed to ~36
  const withBase = computeSafeMaxRouterAccounts({ maxAccountsIncludesBaseAccounts: true });
  const routerExtraOnly = computeSafeMaxRouterAccounts({ maxAccountsIncludesBaseAccounts: false });
  assert.ok(withBase >= 45 && withBase <= 52, `Expected 45..52 for base-inclusive adapter, got ${withBase}`);
  assert.ok(routerExtraOnly < withBase, 'Non-overlapping overhead must give higher budget when base accounts are included');
  assert.equal(withBase - routerExtraOnly, 8, 'Standard SPL->SPL shares 8 base accounts');

  // Capability-driven default excludeDexes + dynamic maxAccounts + overflow direct-route retry
  const seenJupUrls = [];
  const jupAdapter = createJupiterSwapAdapter({
    apiKey: 'jup-test',
    fetchImpl: async (url) => {
      const s = String(url);
      seenJupUrls.push(s);
      if (s.includes('/quote')) {
        const direct = s.includes('onlyDirectRoutes=true');
        return Response.json({
          inputMint: WSOL_MINT,
          outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
          inAmount: '10000000',
          outAmount: direct ? '700000' : '705000',
          otherAmountThreshold: '695000',
          slippageBps: 50,
          routePlan: [{ swapInfo: { label: 'Raydium', inputMint: WSOL_MINT, outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', inAmount: '10000000', outAmount: direct ? '700000' : '705000' }, percent: 100 }],
          _direct: direct,
        });
      }
      // First swap-instructions (non-direct) returns 55 unique accounts -> overflows 46 -> triggers direct retry!
      const escrow = deriveEscrowPdaSync(0, 2).address;
      const inAta = deriveAssociatedTokenAddressSync(escrow, WSOL_MINT, CLASSIC_TOKEN_PROGRAM_ID).address;
      const outAta = deriveAssociatedTokenAddressSync(escrow, 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', CLASSIC_TOKEN_PROGRAM_ID).address;
      const isDirect = seenJupUrls.some((u) => u.includes('onlyDirectRoutes=true'));
      const extraCount = isDirect ? 8 : 50;
      const accounts = [
        { pubkey: escrow, isSigner: true, isWritable: true },
        { pubkey: inAta, isSigner: false, isWritable: true },
        { pubkey: outAta, isSigner: false, isWritable: true },
      ];
      for (let i = 0; i < extraCount; i++) {
        const b = new Uint8Array(32);
        b[0] = 9;
        b[31] = i + 1;
        accounts.push({ pubkey: base58Encode(b), isSigner: false, isWritable: false });
      }
      return Response.json({
        swapInstruction: {
          programId: 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4',
          accounts,
          data: 'AQID',
        },
      });
    },
  });
  const router = new AudrenSwapRouter({ customAdapters: [jupAdapter], defaultProvider: 'jupiter' });
  const planned = await router.planPrivateSwap({
    poolId: 0,
    shardId: 2,
    inputMint: WSOL_MINT,
    outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
    amount: '10000000',
    slippageBps: 50,
    onlyDirectRoutes: false,
  });
  assert.equal(planned.prepared.escrowPda, deriveEscrowPdaSync(0, 2).address);
  assert.ok(seenJupUrls[0].includes(`maxAccounts=${withBase}`), `Expected dynamic maxAccounts=${withBase} in ${seenJupUrls[0]}`);
  assert.ok(seenJupUrls.some((u) => u.includes('onlyDirectRoutes=true')), 'planPrivateSwap must retry once with onlyDirectRoutes=true on account overflow');

  // Bedrock capability: nativeProgramAuthoritySupport=true skips Jupiter venue list by default
  const bedrock = createBedrockSwapAdapter({
    apiUrl: 'https://bedrock.example.com',
    apiKey: 'bk-key',
    fetchImpl: async () =>
      Response.json({
        inputMint: WSOL_MINT,
        outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
        inAmount: '10000000',
        outAmount: '710000',
        otherAmountThreshold: '705000',
        slippageBps: 50,
        routePlan: [{ swapInfo: { label: 'Kipseli', inputMint: WSOL_MINT, outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', inAmount: '10000000', outAmount: '710000' }, percent: 100 }],
      }),
  });
  assert.equal(bedrock.capabilities.nativeProgramAuthoritySupport, true);
  assert.equal(bedrock.capabilities.maxAccountsIncludesBaseAccounts, true);
  const bedrockRouter = new AudrenSwapRouter({ customAdapters: [bedrock], defaultProvider: 'bedrock' });
  const bedrockQuote = await bedrockRouter.quote({
    poolId: 0,
    shardId: 1,
    inputMint: WSOL_MINT,
    outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
    amount: '10000000',
    slippageBps: 50,
  });
  assert.equal(bedrockQuote.winner.outAmount, '710000');

  // Regression test (User Note #3): distinctTokenPrograms=true MUST still compute per-adapter maxAccounts
  // (never clobbering maxAccountsIncludesBaseAccounts=false adapters with base-inclusive numbers!)
  const seenMaxByAdapter = {};
  const mkCapAdapter = (id, includesBase) => ({
    id,
    displayName: id,
    isConfigured: () => true,
    capabilities: {
      supportsSwapInstruction: true,
      nativeProgramAuthoritySupport: true,
      maxAccountsIncludesBaseAccounts: includesBase,
    },
    async quote(req) {
      seenMaxByAdapter[id] = req.maxAccounts;
      return {
        provider: id,
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        inAmount: req.amount,
        outAmount: includesBase ? '700000' : '705000',
        otherAmountThreshold: '695000',
        slippageBps: req.slippageBps,
        routePlan: [],
        rawQuote: {},
      };
    },
    async swapInstructions(req) {
      return {
        provider: id,
        escrowPubkey: req.escrowPubkey,
        swapInstruction: {
          programId: 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4',
          accounts: [
            { pubkey: req.escrowPubkey, isSigner: true, isWritable: true },
            { pubkey: deriveAssociatedTokenAddressSync(req.escrowPubkey, req.inputMint, CLASSIC_TOKEN_PROGRAM_ID).address, isSigner: false, isWritable: true },
            { pubkey: deriveAssociatedTokenAddressSync(req.escrowPubkey, req.outputMint, TOKEN_2022_PROGRAM_ID).address, isSigner: false, isWritable: true },
          ],
          data: 'AQID',
        },
        setupAtas: [],
        preInstructions: [],
      };
    },
  });
  const capRouter = new AudrenSwapRouter({
    customAdapters: [mkCapAdapter('cap-base', true), mkCapAdapter('cap-extra', false)],
    strategy: 'best-out',
  });
  await capRouter.planPrivateSwap({
    poolId: 0,
    shardId: 1,
    inputMint: WSOL_MINT,
    outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
    inputTokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
    outputTokenProgram: TOKEN_2022_PROGRAM_ID,
    amount: '10000000',
    slippageBps: 50,
  });
  assert.equal(
    seenMaxByAdapter['cap-base'],
    computeSafeMaxRouterAccounts({ maxAccountsIncludesBaseAccounts: true, distinctTokenPrograms: true }),
  );
  assert.equal(
    seenMaxByAdapter['cap-extra'],
    computeSafeMaxRouterAccounts({ maxAccountsIncludesBaseAccounts: false, distinctTokenPrograms: true }),
  );
  assert.notEqual(seenMaxByAdapter['cap-base'], seenMaxByAdapter['cap-extra']);

  // Gateway client: maxValidBlockHeight + idempotentReplay + escrowShards
  let sentBody = null;
  const gw = new AudrenGatewayClient('https://gw.example.com', {
    fetch: async (url, init) => {
      if (String(url).includes('/v1/info')) {
        return Response.json({
          protocolVersion: 1,
          cluster: 'mainnet',
          relayerPubkey: base58Encode(new Uint8Array(32).fill(1)),
          escrowShards: [0, 1, 2, 3],
          balanceSol: 10,
          rentSchedule: null,
        });
      }
      sentBody = JSON.parse(String(init?.body ?? '{}'));
      return Response.json({
        ok: true,
        status: 'confirmed',
        signature: '5'.repeat(88),
        cluster: 'mainnet',
        relayerPubkey: base58Encode(new Uint8Array(32).fill(1)),
        idempotentReplay: true,
      });
    },
  });
  const info = await gw.getInfo();
  assert.deepEqual(info.escrowShards, [0, 1, 2, 3]);
  const subRes = await gw.submitRelayedInstruction({
    instructionDataB64: 'AQID',
    accounts: [{ pubkey: WSOL_MINT, isSigner: false, isWritable: false }],
    maxValidBlockHeight: 350_000_000n,
  });
  assert.equal(sentBody.maxValidBlockHeight, 350_000_000);
  assert.equal(subRes.idempotentReplay, true);
  await assert.rejects(
    () =>
      gw.submitRelayedInstruction({
        instructionDataB64: 'AQID',
        accounts: [{ pubkey: WSOL_MINT, isSigner: false, isWritable: false }],
        maxValidBlockHeight: 0,
      }),
    RangeError,
  );
});

test('v1.7.0 Gap 6: excludeNullifiers, 0-amount filter, scanRecentNotesTip, planProactiveOpenPages, and @audren-xyz/sdk/worker', async () => {
  const mintBytes = toPubkeyBytes(WSOL_MINT);
  const mkNote = (idx, amount, nfByte) => ({
    poolId: 0,
    laneId: 0,
    leafIndex: BigInt(idx),
    mint: mintBytes,
    assetId: deriveAssetId(mintBytes),
    amount,
    blinding: BigInt(idx + 1),
    tweak: BigInt(idx + 10),
    commitment: new Uint8Array(32).fill(idx + 1),
    nullifier: new Uint8Array(32).fill(nfByte),
    spent: false,
  });

  // Zero-amount note MUST be skipped, and excludeNullifiers MUST filter out in-flight notes cleanly
  const n0 = mkNote(0, 0n, 0xaa);
  const n1 = mkNote(1, 500n, 0xbb);
  const n2 = mkNote(2, 300n, 0xcc);
  const n3 = mkNote(3, 250n, 0xdd);
  assert.equal(selectInputNotes([n0], 1n), null);
  const selExcl = selectInputNotes([n0, n1, n2, n3], 500n, {
    strategy: 'economy',
    excludeNullifiers: [bytesToHex(n1.nullifier)],
  });
  assert.equal(selExcl?.length, 2);
  assert.ok(selExcl.every((n) => n.leafIndex !== 1n));

  const pairs = planConsolidationPairs([n0, n1, n2, n3], 4, {
    excludeNullifiers: [n1.nullifier],
  });
  assert.equal(pairs.length, 1);
  assert.equal(pairs[0][0].leafIndex, 3n);
  assert.equal(pairs[0][1].leafIndex, 2n);

  const plan = planMultiNoteSpend([n0, n1, n2, n3], 600n, {
    excludeNullifiers: [`0x${bytesToHex(n1.nullifier)}`],
  });
  assert.equal(plan.status, 'insufficient_balance');
  assert.equal(plan.totalAvailable, 550n);

  // Malformed excludeNullifiers MUST fail closed
  assert.throws(
    () => selectInputNotes([n1], 100n, { excludeNullifiers: ['not-hex'] }),
    RangeError,
  );

  // planProactiveOpenPages: detects both rollover (mod === 0 && seq > 0) and >= 90% lookahead
  const lanes = [
    {
      version: 1,
      poolId: 0,
      laneId: 0,
      bump: 254,
      rentBump: 253,
      nextLeaf: BigInt(MEMO_NOTES_PER_PAGE), // memo rollover seq=1, subtree 96/256 (<90%)
      nfCount: BigInt(Math.floor(NF_PER_PAGE * 0.92)), // nf lookahead seq=1
      currentRoot: new Uint8Array(32),
    },
    {
      version: 1,
      poolId: 0,
      laneId: 1,
      bump: 254,
      rentBump: 253,
      nextLeaf: BigInt(Math.floor(SUBTREE_LEAVES * 0.95)), // subtree lookahead seq=1
      nfCount: 0n,
      currentRoot: new Uint8Array(32),
    },
  ];
  const openPlans = planProactiveOpenPages({
    poolId: 0,
    payer: base58Encode(new Uint8Array(32).fill(0x11)),
    lanes,
  });
  assert.ok(openPlans.some((p) => p.laneId === 0 && p.pageKind === OPEN_PAGE_KIND_MEMO && p.pageSeq === 1n && p.reason === 'rollover'));
  assert.ok(openPlans.some((p) => p.laneId === 0 && p.pageKind === OPEN_PAGE_KIND_NULLIFIER && p.pageSeq === 1n && p.reason === 'lookahead'));
  assert.ok(openPlans.some((p) => p.laneId === 1 && p.pageKind === OPEN_PAGE_KIND_SUBTREE && p.pageSeq === 1n && p.reason === 'lookahead'));

  // scanRecentNotesTip: uniform tip fetch across all active lanes + gap-safe watermark
  const keys = deriveKeysFromSeed(hexToBytes(vectors.alice.seed_hex));
  const fvk = exportFullViewingKey(keys);
  const store = new CompactWalletStore(0);
  // Pretend lane 0 has 100 leaves (memo page 1 has leaves 96..99), while store watermark is still 0 (gap!)
  const tipLeafIdx = 97n;
  const dyn = prepareDynamicSelfDeposit(keys.spendPk, keys.nkBytes, new Uint8Array(32).fill(0x5a));
  const amount = 777_000n;
  const cm = computeNoteCommitment(dyn.stealthOwner, deriveAssetId(mintBytes), amount, dyn.blinding);
  const cmBe = frToBeBytes(cm);
  // Stamp AUD1DYN1 || amount || mint || 0^24 XOR dynMask72
  const plain72 = new Uint8Array(72);
  plain72.set(enc.encode('AUD1DYN1'), 0);
  new DataView(plain72.buffer).setBigUint64(8, amount, true);
  plain72.set(mintBytes, 16);
  const ct72 = new Uint8Array(72);
  for (let i = 0; i < 72; i++) ct72[i] = plain72[i] ^ dyn.dynMask72[i];

  const poolRaw = new Uint8Array(POOL_STATE_LEN);
  poolRaw.set(enc.encode(POOL_MAGIC), 0);
  poolRaw[PL_OFF_VERSION] = PROTOCOL_VERSION;
  poolRaw[PL_OFF_ACTIVE_LANES] = 2;
  new DataView(poolRaw.buffer).setUint32(PL_OFF_POOL_ID, 0, true);
  new DataView(poolRaw.buffer).setBigUint64(PL_OFF_ROOT_EPOCH_INTERVAL, 32n, true);

  const computeSingleSubtreeLaneRoot = (leaves, count) => {
    let cur = computeSubtree256Root(leaves, count);
    for (let h = 4; h < 18; h++) {
      const z = ZERO_HASHES_4ARY[h];
      cur = poseidon4(cur, z, z, z);
    }
    return frToBeBytes(cur);
  };

  const mkLaneRaw = (laneId, nextLeaf, currentRoot32) => {
    const b = new Uint8Array(LANE_STATE_LEN);
    b.set(enc.encode(LANE_MAGIC), 0);
    b[LN_OFF_VERSION] = PROTOCOL_VERSION;
    b[LN_OFF_LANE_ID] = laneId;
    b[LN_OFF_BUMP] = 254;
    new DataView(b.buffer).setUint32(LN_OFF_POOL_ID, 0, true);
    new DataView(b.buffer).setBigUint64(LN_OFF_NEXT_LEAF, nextLeaf, true);
    new DataView(b.buffer).setBigUint64(LN_OFF_NF_COUNT, 0n, true);
    b.set(currentRoot32, LN_OFF_CURRENT_ROOT);
    return b;
  };

  const memoPage1 = new Uint8Array(MEMO_PAGE_LEN);
  memoPage1.set(enc.encode(MEMO_MAGIC), 0);
  memoPage1[MM_OFF_LANE_ID] = 0;
  new DataView(memoPage1.buffer).setUint32(MM_OFF_POOL_ID, 0, true);
  new DataView(memoPage1.buffer).setBigUint64(MM_OFF_PAGE_SEQ, 1n, true);
  new DataView(memoPage1.buffer).setUint16(MM_OFF_COUNT, 4, true); // leaves 96..99
  const slotInMemo = Number(tipLeafIdx - BigInt(MEMO_NOTES_PER_PAGE)); // 1
  memoPage1.set(dyn.dynMemoHead34.slice(0, 2), MM_OFF_VIEW_TAGS + slotInMemo * 2);
  memoPage1.set(dyn.dynMemoHead34.slice(2, 34), MM_OFF_EPHEMERAL_PKS + slotInMemo * 32);
  memoPage1.set(ct72, MM_OFF_CIPHERTEXTS + slotInMemo * 72);

  const subPage0 = new Uint8Array(SUBTREE_PAGE_LEN);
  subPage0.set(enc.encode(SUBTREE_MAGIC), 0);
  subPage0[SB_OFF_LANE_ID] = 0;
  new DataView(subPage0.buffer).setUint32(SB_OFF_POOL_ID, 0, true);
  new DataView(subPage0.buffer).setBigUint64(SB_OFF_PAGE_SEQ, 0n, true);
  new DataView(subPage0.buffer).setUint16(SB_OFF_COUNT, 100, true);
  subPage0.set(cmBe, SB_OFF_LEAVES + Number(tipLeafIdx) * 32);
  const lane0Leaves = new Array(100).fill(0n);
  lane0Leaves[Number(tipLeafIdx)] = cm;
  const lane0Root32 = computeSingleSubtreeLaneRoot(lane0Leaves, 100);

  const lane1Memo0 = new Uint8Array(MEMO_PAGE_LEN);
  lane1Memo0.set(enc.encode(MEMO_MAGIC), 0);
  lane1Memo0[MM_OFF_LANE_ID] = 1;
  new DataView(lane1Memo0.buffer).setUint16(MM_OFF_COUNT, 1, true);
  const lane1Sub0 = new Uint8Array(SUBTREE_PAGE_LEN);
  lane1Sub0.set(enc.encode(SUBTREE_MAGIC), 0);
  lane1Sub0[SB_OFF_LANE_ID] = 1;
  new DataView(lane1Sub0.buffer).setUint16(SB_OFF_COUNT, 1, true);
  const lane1Root32 = computeSingleSubtreeLaneRoot([0n], 1);

  const acctMap = new Map([
    [derivePoolPdaSync(0).address, poolRaw],
    [deriveLanePdaSync(0, 0).address, mkLaneRaw(0, 100n, lane0Root32)],
    [deriveLanePdaSync(0, 1).address, mkLaneRaw(1, 1n, lane1Root32)],
    [deriveMemoPdaSync(0, 0, 1n).address, memoPage1],
    [deriveSubtreePdaSync(0, 0, 0n).address, subPage0],
    [deriveMemoPdaSync(0, 1, 0n).address, lane1Memo0],
    [deriveSubtreePdaSync(0, 1, 0n).address, lane1Sub0],
  ]);
  const batchSizes = [];
  const tipRes = await scanRecentNotesTip({
    fetchBatch: async (addrs) => {
      batchSizes.push(addrs.length);
      return addrs.map((a) => acctMap.get(a) ?? null);
    },
    store,
    fvk,
    poolId: 0,
  });
  assert.equal(batchSizes.length, 2, 'scanRecentNotesTip must execute in 2 RPC batches (atomic 17-account Phase 0 + 1 tip page batch)');
  assert.equal(batchSizes[0], 17, 'Phase 0 must atomically fetch PoolState + all 16 LaneTreeStates');
  assert.equal(tipRes.discoveredNotes, 1);
  assert.equal(store.notes.length, 1);
  assert.equal(store.notes[0].amount, amount);
  assert.equal(store.notes[0].leafIndex, tipLeafIdx);
  // CRITICAL: watermark MUST NOT jump from 0 to 100 over unscanned pages 0..95!
  assert.equal(store.lanes[0].nextMemoLeaf, 0n);

  // Untrusted RPC spoofed MemoPage header (wrong poolId) MUST fail closed!
  const spoofedMemo = new Uint8Array(memoPage1);
  new DataView(spoofedMemo.buffer).setUint32(MM_OFF_POOL_ID, 99, true);
  const spoofMap = new Map(acctMap);
  spoofMap.set(deriveMemoPdaSync(0, 0, 1n).address, spoofedMemo);
  await assert.rejects(
    () =>
      scanRecentNotesTip({
        fetchBatch: async (addrs) => addrs.map((a) => spoofMap.get(a) ?? null),
        store: new CompactWalletStore(0),
        fvk,
        poolId: 0,
      }),
    /MemoPage header mismatch/,
  );

  // @audren-xyz/sdk/worker: isolated warm/prove timeouts + abort + dispose
  let terminated = 0;
  let activeMockWorker = null;
  const workerClient = createBrowserProverClient({
    warmTimeoutMs: 25,
    proveTimeoutMs: 200,
    createWorker: () => {
      const mock = {
        onmessage: null,
        onerror: null,
        onmessageerror: null,
        postMessage(msg) {
          if (msg.type === 'warm') {
            // Delay warm beyond 25ms while prove runs in 60ms -> warm times out WITHOUT killing prove!
            return;
          }
          if (msg.type === 'prove') {
            setTimeout(() => {
              mock.onmessage?.({
                data: {
                  id: msg.id,
                  ok: true,
                  elapsedMs: 42,
                  result: {
                    proof192: new Uint8Array(192).fill(1),
                    nf0: new Uint8Array(32).fill(2),
                    nf1: new Uint8Array(32).fill(3),
                    cm0: new Uint8Array(32).fill(4),
                    cm1: new Uint8Array(32).fill(5),
                    cm2: new Uint8Array(32).fill(6),
                    publicInputHash: new Uint8Array(32).fill(7),
                  },
                },
              });
            }, 60);
          }
        },
        terminate() {
          terminated += 1;
        },
      };
      activeMockWorker = mock;
      return mock;
    },
  });

  const warmPromise = workerClient.warm();
  const provePromise = workerClient.prove(new Uint8Array(WITNESS_TOTAL_BYTES));
  await assert.rejects(() => warmPromise, /warm-up timed out while proving is active/);
  assert.equal(terminated, 0, 'Warm timeout MUST NOT terminate an active prove worker');
  const proofOut = await provePromise;
  assert.equal(proofOut.elapsedMs, 42);
  assert.equal(proofOut.result.proof192.byteLength, 192);
  assert.ok(activeMockWorker !== null);
  workerClient.dispose();
  assert.equal(terminated, 1);
  await assert.rejects(() => workerClient.warm(), /disposed/);
});
