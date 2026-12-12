import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { inspect } from 'node:util';
import vm from 'node:vm';

import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  AUDREN_DEFAULT_DEVNET_GATEWAY_URL,
  AUDREN_DEFAULT_GATEWAY_URL,
  AUDREN_PROGRAM_ID,
  BN_OFF_BUNDLES,
  BUNDLE_KIND_DEPOSIT,
  BUNDLE_MAGIC,
  BUNDLE_PAGE_LEN,
  CLASSIC_TOKEN_PROGRAM_ID,
  CU_LIMIT_ROTATE_VK,
  MEMO_CT_LEN,
  MEMO_INDEX_NONE,
  MEMO_MAGIC,
  MEMO_META_LEN,
  MEMO_PAGE_LEN,
  MM_OFF_CIPHERTEXTS,
  MM_OFF_EPHEMERAL_PKS,
  MM_OFF_METAS,
  MM_OFF_VIEW_TAGS,
  NF_OFF_PREFIXES,
  NF_PAGE_LEN,
  NF_PAGE_MAGIC,
  NF_PER_PAGE,
  NF_PREFIX_LEN,
  OPEN_PAGE_KIND_BUNDLE,
  OPEN_PAGE_KIND_KEM,
  OPEN_PAGE_KIND_MEMO,
  OPEN_PAGE_KIND_NULLIFIER,
  OPEN_PAGE_KIND_SIBLING,
  OPEN_PAGE_KIND_SUBROOT,
  PAUSE_HARD_FREEZE,
  PAUSE_SOFT,
  PG_OFF_COUNT,
  PG_OFF_MAGIC,
  PG_OFF_PAGE_SEQ,
  PG_OFF_POOL_ID,
  PG_OFF_VERSION,
  PROTOCOL_VERSION,
  ROOT_HISTORY_LEN,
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
  SOLANA_TX_V1_MAX_SIZE,
  SOLANA_TX_V1_PREFIX,
  TAG_ARCHIVE_ROOT,
  TAG_DEPOSIT,
  TAG_EXEC_VIA_ESCROW,
  TAG_INIT_POOL,
  TAG_OPEN_PAGE,
  TAG_REGISTER_KEM_KEY,
  TAG_SET_PAUSED,
  TAG_TRANSACT,
  TAG_TRIP_SOUNDNESS_CANARY,
  TAG_UPDATE_POOL,
  TOKEN_2022_PROGRAM_ID,
  TREE_MAGIC,
  TREE_STATE_LEN,
  TR_OFF_DIGITS,
  TR_OFF_LIVE_PEAKS,
  TR_OFF_MAGIC,
  TR_OFF_NEXT_BUNDLE,
  TR_OFF_NEXT_MEMO,
  TR_OFF_NF_COUNT,
  TR_OFF_POOL_ID,
  TR_OFF_STABLE_BUNDLE_INDEX,
  TR_OFF_STABLE_DIGITS,
  TR_OFF_STABLE_PEAKS,
  TR_OFF_VERSION,
  VK_ID_DEFAULT,
  WSOL_MINT,
  XWING_CT_LEN,
  AudrenBalanceProofError,
  AudrenGatewayClient,
  AudrenGatewayError,
  AudrenSwapRouter,
  CompactWalletStore,
  RedundantForest,
  base58Decode,
  base58Encode,
  bech32mDecodeBytes,
  buildArchiveRootInstruction,
  buildAutoOpenPageInstructions,
  buildDepositInstruction,
  buildExecViaEscrowInstruction,
  buildInitPoolInstruction,
  buildBearerClaimUri,
  buildOpenPageInstruction,
  buildRegisterKemKeyInstruction,
  buildSetPausedInstruction,
  buildThresholdBalanceWitnesses,
  buildTransactInstruction,
  buildTripSoundnessCanaryInstruction,
  buildUpdatePoolInstruction,
  compileV1Message,
  computeAGlobalCompressed,
  computeDepositBundle,
  computeDepositUserPre,
  computePageRollovers,
  computeRealNullifier,
  computeRootCheckpointSeedHash,
  computeSafeMaxRouterAccounts,
  createBloxrouteSwapAdapter,
  createJupiterSwapAdapter,
  createOkxSwapAdapter,
  createTitanSwapAdapter,
  decodeBalanceProofHeader,
  decodeBearerNote,
  decodeGlobalRootHistory,
  deriveAssetId,
  deriveAssociatedTokenAddressSync,
  deriveBundlePdaSync,
  deriveDefiSessionKeypair,
  deriveEscrowPdaSync,
  deriveKeysFromSeed,
  deriveMemoPdaSync,
  deriveNfPagePdaSync,
  deriveRootsPdaSync,
  deriveSubrootPdaSync,
  deriveTreePdaSync,
  encodeBearerNote,
  encodeMemoMeta,
  encodePaymentId,
  encryptNoteMemo,
  encryptSelfChangeWithXWingPadding,
  encryptSelfNoteMemo,
  exportFullViewingKey,
  exportSelectiveDisclosureProof,
  fetchMultipleAccountsRpc,
  formatPaymentId,
  frFromBeBytesStrict,
  frToBeBytes,
  getFrozenVerifyingKey,
  inspectToken2022SelfPaySafety,
  parseSelectiveDisclosureProofJson,
  parseStrictBalanceProofJson,
  serializeSelectiveDisclosureProof,
  isGatewayVerifierDomainAllowed,
  parseAudrenAddress,
  parseAudrenPaymentUri,
  parseToken2022TransferFeeConfig,
  parseToken2022TransferHook,
  planConsolidationPairs,
  planKemKeyRegistryLookup,
  planMultiNoteSpend,
  prepareBearerNote,
  prepareExecViaEscrowAction,
  recommendedRotateVkCuLimit,
  selectHrwPageDecoys,
  selectInputNotes,
  serializeV1Transaction,
  syncCompactWalletStore,
  timelockHashLoosenVaultGuard,
  timelockHashRotateVk,
  timelockHashUnpause,
  toPubkeyBytes,
  toV1Instruction,
  tryDecryptMemoEntry,
  validateXWingPublicKey,
  verifyBearerNoteFromAccounts,
  verifySelectiveDisclosureFieldConsistency,
} from '../dist/index.js';
import { decodeProveOutputBytes } from '../dist/prover.js';
import { createBrowserProverClient } from '../dist/worker-entry.js';

const WSOL_BYTES = base58Decode(WSOL_MINT);
const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const ascii = new TextEncoder();

const mkPubkey = (fill) => base58Encode(new Uint8Array(32).fill(fill));

test('All 10 v2 instructions (0x10..=0x19), timelock hashes, constant-shape 2-capsule X-Wing + OpenPage Tx v1 <= 4,096 B', () => {
  const payer = mkPubkey(0x01);
  const authority = mkPubkey(0x02);
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x11));
  const bob = deriveKeysFromSeed(new Uint8Array(32).fill(0x22));
  const aliceFvk = exportFullViewingKey(alice);

  // 0x10 InitPool (separate feePayer & authority + ProgramData for Pool #0)
  const initIx = buildInitPoolInstruction({
    feePayer: payer,
    authority,
    poolId: 0,
    rootEpochInterval: 32n,
    noteRentFee: 1_500_000n,
    nfRentFee: 500_000n,
    kemRentFee: 6_000_000n,
    timelockDelaySlots: 216_000n,
    programData: mkPubkey(0x03),
    upgradeAuthoritySigner: authority,
  });
  assert.equal(initIx.data[0], TAG_INIT_POOL);
  assert.equal(initIx.accounts[0].pubkey, payer);
  assert.equal(initIx.accounts[initIx.accounts.length - 1].pubkey, authority);
  assert.equal(initIx.accounts[initIx.accounts.length - 1].isSigner, true);

  // 0x11 OpenPage across all 6 page kinds
  for (const kind of [
    OPEN_PAGE_KIND_BUNDLE,
    OPEN_PAGE_KIND_SIBLING,
    OPEN_PAGE_KIND_SUBROOT,
    OPEN_PAGE_KIND_MEMO,
    OPEN_PAGE_KIND_KEM,
    OPEN_PAGE_KIND_NULLIFIER,
  ]) {
    const ix = buildOpenPageInstruction({ payer, pageKind: kind, poolId: 0, pageSeq: 1n, maxPayerDeficit: 0n });
    assert.equal(ix.data[0], TAG_OPEN_PAGE);
  }

  // 0x12 Deposit (Native SOL + X-Wing capsule)
  const encBob = encryptNoteMemo(bob.fullAddress, 5_000_000n, WSOL_BYTES);
  const depUserPre = frToBeBytes(
    computeDepositUserPre(frFromBeBytesStrict(encBob.stealthOwner), frFromBeBytesStrict(encBob.blinding)),
  );
  const depIx = buildDepositInstruction({
    depositor: payer,
    poolId: 0,
    mint: WSOL_MINT,
    sourceAccount: payer,
    vaultAta: mkPubkey(0x04),
    bundleSeq: 0n,
    subrootSeq: 0n,
    memoSeq: 0n,
    kemSeq: 0n,
    nativeSol: true,
    amount: 5_000_000n,
    userPre: depUserPre,
    memo106: encBob.memoEntry,
    kemCt: encBob.kemCt,
  });
  assert.equal(depIx.data[0], TAG_DEPOSIT);

  // 0x13 RegisterKemKey
  const regIx = buildRegisterKemKeyInstruction({ payer, xwingPk: alice.xwingPk });
  assert.equal(regIx.data[0], TAG_REGISTER_KEM_KEY);
  assert.equal(regIx.data.byteLength, 1 + 1216);

  // Constant-shape 2-capsule X-Wing self-change padding (2,240 B KEM + 192 B proof + simultaneous OpenPage rollovers <= 4,096 B!)
  const paddedSelf = encryptSelfChangeWithXWingPadding(alice.fullAddress, 1_000_000n, WSOL_BYTES);
  assert.equal(paddedSelf.kemCt.byteLength, XWING_CT_LEN);
  const decPadded = tryDecryptMemoEntry(aliceFvk, paddedSelf.memoEntry, paddedSelf.kemCt, false, false);
  assert.ok(decPadded);
  assert.equal(decPadded.amount, 1_000_000n);

  const tx2Cap = buildTransactInstruction({
    payer,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    rootRingKind: 0,
    rootRingIdx: 0,
    bundleSeq: 0n,
    siblingSeq: 0n,
    subrootSeq: 0n,
    memoSeq: 0n,
    kemSeq: 0n,
    nfPageSeq: 0n,
    nextBundleSeq: 1n,
    nextSiblingSeq: 1n,
    nextMemoSeq: 1n,
    nextKemSeq: 1n,
    nextNfSeq: 1n,
    outputMask: 0b011,
    kemMask: 0b011,
    proof192: new Uint8Array(192).fill(0x11),
    nf0: new Uint8Array(32).fill(0x21),
    nf1: new Uint8Array(32).fill(0x22),
    cm0: new Uint8Array(32).fill(0x31),
    cm1: new Uint8Array(32).fill(0x32),
    cm2: new Uint8Array(32),
    bInner: new Uint8Array(32).fill(0x41),
    memos: [encBob.memoEntry, paddedSelf.memoEntry],
    kemCts: [encBob.kemCt, paddedSelf.kemCt],
  });
  assert.equal(tx2Cap.data[0], TAG_TRANSACT);

  // Compile worst-case 2-capsule X-Wing Transact + 4 simultaneous OpenPage pre-ix into Solana Transaction v1 (0x81)!
  const openIxs = [
    OPEN_PAGE_KIND_BUNDLE,
    OPEN_PAGE_KIND_SIBLING,
    OPEN_PAGE_KIND_MEMO,
    OPEN_PAGE_KIND_KEM,
  ].map((k) => buildOpenPageInstruction({ payer, pageKind: k, poolId: 0, pageSeq: 1n, maxPayerDeficit: 0n }));
  const v1Msg = compileV1Message({
    feePayer: base58Decode(payer),
    recentBlockhash: new Uint8Array(32).fill(0x99),
    instructions: [...openIxs, tx2Cap].map(toV1Instruction),
    config: { computeUnitLimit: 820_000 },
  });
  const wireTx = serializeV1Transaction(v1Msg, [new Uint8Array(64).fill(0x77)]);
  assert.equal(wireTx[0], SOLANA_TX_V1_PREFIX);
  assert.ok(
    wireTx.byteLength <= SOLANA_TX_V1_MAX_SIZE,
    `Worst-case 2-capsule X-Wing + 4 OpenPages tx (${wireTx.byteLength} B) exceeded 4,096 B!`,
  );

  // Also pin 3-output + 2-capsule X-Wing (e.g., recipient + self-change + fee output) with priority fee
  // and 4 or 5 inline OpenPages so the documented 4,096 B margin is protected in CI.
  const tx3Out2Cap = buildTransactInstruction({
    payer,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    rootRingKind: 0,
    rootRingIdx: 0,
    bundleSeq: 0n,
    siblingSeq: 0n,
    subrootSeq: 0n,
    memoSeq: 0n,
    kemSeq: 0n,
    nfPageSeq: 0n,
    nextBundleSeq: 1n,
    nextSiblingSeq: 1n,
    nextMemoSeq: 1n,
    nextKemSeq: 1n,
    nextNfSeq: 1n,
    outputMask: 0b111,
    kemMask: 0b011,
    proof192: new Uint8Array(192).fill(0x11),
    nf0: new Uint8Array(32).fill(0x21),
    nf1: new Uint8Array(32).fill(0x22),
    cm0: new Uint8Array(32).fill(0x31),
    cm1: new Uint8Array(32).fill(0x32),
    cm2: new Uint8Array(32).fill(0x33),
    bInner: new Uint8Array(32).fill(0x41),
    memos: [encBob.memoEntry, paddedSelf.memoEntry, paddedSelf.memoEntry],
    kemCts: [encBob.kemCt, paddedSelf.kemCt],
  });
  const open5Ixs = [
    OPEN_PAGE_KIND_BUNDLE,
    OPEN_PAGE_KIND_SIBLING,
    OPEN_PAGE_KIND_MEMO,
    OPEN_PAGE_KIND_KEM,
    OPEN_PAGE_KIND_NULLIFIER,
  ].map((k) => buildOpenPageInstruction({ payer, pageKind: k, poolId: 0, pageSeq: 1n, maxPayerDeficit: 0n }));
  const v1Msg3Out4Open = compileV1Message({
    feePayer: base58Decode(payer),
    recentBlockhash: new Uint8Array(32).fill(0x99),
    instructions: [...open5Ixs.slice(0, 4), tx3Out2Cap].map(toV1Instruction),
    config: { computeUnitLimit: 820_000, priorityFeeLamports: 10_000n },
  });
  const wire3Out4Open = serializeV1Transaction(v1Msg3Out4Open, [new Uint8Array(64).fill(0x77)]);
  assert.ok(
    wire3Out4Open.byteLength <= SOLANA_TX_V1_MAX_SIZE,
    `3-output 2-capsule X-Wing + 4 OpenPages + priorityFee (${wire3Out4Open.byteLength} B) exceeded 4,096 B!`,
  );
  const v1Msg3Out5Open = compileV1Message({
    feePayer: base58Decode(payer),
    recentBlockhash: new Uint8Array(32).fill(0x99),
    instructions: [...open5Ixs, tx3Out2Cap].map(toV1Instruction),
    config: { computeUnitLimit: 820_000, priorityFeeLamports: 10_000n },
  });
  const wire3Out5Open = serializeV1Transaction(v1Msg3Out5Open, [new Uint8Array(64).fill(0x77)]);
  assert.ok(
    wire3Out5Open.byteLength <= SOLANA_TX_V1_MAX_SIZE,
    `3-output 2-capsule X-Wing + 5 OpenPages + priorityFee (${wire3Out5Open.byteLength} B) exceeded 4,096 B!`,
  );

  // 0x15 ExecViaEscrow
  const routerProg = mkPubkey(0x55);
  const execIx = buildExecViaEscrowInstruction({
    payer,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    rootRingKind: 0,
    rootRingIdx: 0,
    escrowShard: 0,
    bundleSeq: 0n,
    siblingSeq: 0n,
    subrootSeq: 0n,
    memoSeq: 0n,
    nfPageSeq: 0n,
    changeMask: 0,
    mintIn: WSOL_MINT,
    vaultInAta: mkPubkey(0x05),
    escrowInSlot: mkPubkey(0x06),
    tokenProgIn: CLASSIC_TOKEN_PROGRAM_ID,
    mintOut: USDC_MINT,
    vaultOutAta: mkPubkey(0x07),
    escrowOutSlot: mkPubkey(0x08),
    tokenProgOut: CLASSIC_TOKEN_PROGRAM_ID,
    routerProgram: routerProg,
    routerAccounts: [{ pubkey: deriveEscrowPdaSync(0, 0).address, isSigner: false, isWritable: true }],
    routerIxData: new Uint8Array([1, 2, 3]),
    proof192: new Uint8Array(192).fill(0x11),
    nf0: new Uint8Array(32).fill(0x21),
    nf1: new Uint8Array(32),
    cm0: new Uint8Array(32),
    cm1: new Uint8Array(32),
    execPre: new Uint8Array(32).fill(0x31),
    outPre: new Uint8Array(32).fill(0x32),
    rfdPre: new Uint8Array(32),
    amountIn: 1_000_000n,
    minAmountOut: 900_000n,
    relayerFeeAmount: 0n,
    outStealthOwner: encBob.stealthOwner,
    outBlinding: encBob.blinding,
    dynMemoHead: new Uint8Array(34).fill(0x41),
    dynMask72: new Uint8Array(72).fill(0x42),
    changeMemos: [],
  });
  assert.equal(execIx.data[0], TAG_EXEC_VIA_ESCROW);

  // 0x16 SetPaused, 0x17 UpdatePool (RotateVk + timelock hashes), 0x18 Canary, 0x19 ArchiveRoot
  const pauseIx = buildSetPausedInstruction({ signer: authority, poolId: 0, pauseLevel: PAUSE_HARD_FREEZE });
  assert.equal(pauseIx.data[0], TAG_SET_PAUSED);
  assert.equal(buildSetPausedInstruction({ signer: authority, poolId: 0, pauseLevel: PAUSE_SOFT }).data[0], TAG_SET_PAUSED);

  const rotateHash = timelockHashRotateVk(0, 1);
  assert.equal(rotateHash.byteLength, 32);
  assert.equal(timelockHashUnpause(0, 0).byteLength, 32);
  assert.equal(
    timelockHashLoosenVaultGuard({ poolId: 0, mint: WSOL_MINT, maxOutflow: 100n, windowSlots: 1000n, maxSingleTx: 50n })
      .byteLength,
    32,
  );
  assert.equal(recommendedRotateVkCuLimit(), CU_LIMIT_ROTATE_VK);

  const updIx = buildUpdatePoolInstruction({
    signer: authority,
    poolId: 0,
    action: { kind: 'queueTimelock', timelockKind: 4, actionHash: rotateHash },
  });
  assert.equal(updIx.data[0], TAG_UPDATE_POOL);

  const canaryIx = buildTripSoundnessCanaryInstruction({
    payer,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    proof192: new Uint8Array(192).fill(0xaa),
  });
  assert.equal(canaryIx.data[0], TAG_TRIP_SOUNDNESS_CANARY);

  const archIx = buildArchiveRootInstruction({
    payer,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    ringKind: 1,
    ringIdx: 0,
    expectedAGlobal: new Uint8Array(48).fill(0x80),
    expectedSha256Root: new Uint8Array(32).fill(0xbb),
  });
  assert.equal(archIx.data[0], TAG_ARCHIVE_ROOT);

  // Auto-OpenPage lookahead & rollovers
  const treeStub = {
    nextBundleIndex: 318n,
    nextSiblingIndex: 52n,
    subrootCount: 0n,
    nextMemoIndex: 79n,
    nextKemIndex: 8n,
    nfCount: 599n,
    digits: new Uint8Array(26),
  };
  const rollovers = computePageRollovers({
    tree: treeStub,
    numBundles: 1,
    numSiblings: 1,
    numMemos: 2,
    numKems: 2,
    numNfs: 2,
  });
  assert.equal(rollovers.nextMemoSeq, 1n);
  assert.equal(rollovers.nextKemSeq, 1n);
  assert.equal(rollovers.nextNfSeq, 1n);
  const autoOpens = buildAutoOpenPageInstructions({
    payer,
    poolId: 0,
    tree: treeStub,
    numBundles: 1,
    numSiblings: 1,
    numMemos: 2,
    numKems: 2,
    numNfs: 2,
  });
  assert.ok(autoOpens.length >= 3);
});

test('CompactWalletStore, syncCompactWalletStore, HRW decoys & wallet-planner (v2 unified pool)', async () => {
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x33));
  const fvk = exportFullViewingKey(alice);
  const wsolAsset = deriveAssetId(WSOL_BYTES);
  const forest = new RedundantForest();
  const amounts = [100_000n, 300_000n, 500_000n];

  const bundlePage = new Uint8Array(BUNDLE_PAGE_LEN);
  bundlePage.set(ascii.encode(BUNDLE_MAGIC), PG_OFF_MAGIC);
  bundlePage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  new DataView(bundlePage.buffer).setUint16(PG_OFF_COUNT, amounts.length, true);
  new DataView(bundlePage.buffer).setUint32(PG_OFF_POOL_ID, 0, true);
  new DataView(bundlePage.buffer).setBigUint64(PG_OFF_PAGE_SEQ, 0n, true);

  const memoPage = new Uint8Array(MEMO_PAGE_LEN);
  memoPage.set(ascii.encode(MEMO_MAGIC), PG_OFF_MAGIC);
  memoPage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  new DataView(memoPage.buffer).setUint16(PG_OFF_COUNT, amounts.length, true);
  new DataView(memoPage.buffer).setUint32(PG_OFF_POOL_ID, 0, true);
  new DataView(memoPage.buffer).setBigUint64(PG_OFF_PAGE_SEQ, 0n, true);

  for (let i = 0; i < amounts.length; i++) {
    const enc = encryptSelfNoteMemo(fvk, amounts[i], WSOL_BYTES);
    const leaf = computeDepositBundle(
      computeDepositUserPre(frFromBeBytesStrict(enc.stealthOwner), frFromBeBytesStrict(enc.blinding)),
      wsolAsset,
      amounts[i],
      BigInt(i),
    );
    forest.append(leaf);
    bundlePage.set(frToBeBytes(leaf), BN_OFF_BUNDLES + i * 32);
    memoPage.set(enc.memoEntry.subarray(0, 2), MM_OFF_VIEW_TAGS + i * 2);
    memoPage.set(enc.memoEntry.subarray(2, 34), MM_OFF_EPHEMERAL_PKS + i * 32);
    memoPage.set(enc.memoEntry.subarray(34, 34 + MEMO_CT_LEN), MM_OFF_CIPHERTEXTS + i * MEMO_CT_LEN);
    memoPage.set(
      encodeMemoMeta({
        bundleIndex: i,
        siblingIndex: MEMO_INDEX_NONE,
        kemIndex: MEMO_INDEX_NONE,
        bundleKind: BUNDLE_KIND_DEPOSIT,
        slotInBundle: 0,
        flags: 0,
      }),
      MM_OFF_METAS + i * MEMO_META_LEN,
    );
  }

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
    const b = frToBeBytes(forest.peaks[i]);
    treeRaw.set(b, TR_OFF_LIVE_PEAKS + i * 32);
    treeRaw.set(b, TR_OFF_STABLE_PEAKS + i * 32);
  }

  const aGlobal = computeAGlobalCompressed(forest.peaks);
  const shaRoot = new Uint8Array(32).fill(0x55);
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
  rootsRaw.set(aGlobal, RT_OFF_SLOT_RING);
  rdv.setBigUint64(RT_OFF_SLOT_RING + 48, 500n, true);
  rootsRaw.set(aGlobal, RT_OFF_EPOCH_RING);
  rootsRaw.set(shaRoot, RT_OFF_EPOCH_RING + 48);
  rdv.setBigUint64(RT_OFF_EPOCH_RING + 80, 480n, true);
  rdv.setBigUint64(RT_OFF_EPOCH_RING + 88, 0n, true);
  const roots = decodeGlobalRootHistory(rootsRaw);
  assert.equal(roots.epochRing[0].slot, 480n);

  const accountsMap = new Map();
  const treeAddr = deriveTreePdaSync(0).address;
  const rootsAddr = deriveRootsPdaSync(0).address;
  accountsMap.set(treeAddr, treeRaw);
  accountsMap.set(rootsAddr, rootsRaw);

  const store = new CompactWalletStore(0);
  // Also test JSON serialization + authenticateNotesWithFvk
  store.ingestBundlePages([{ pageSeq: 0n, data: bundlePage }]);
  const discovered = store.ingestMemoPages({
    fvk,
    bundlePages: [{ pageSeq: 0n, data: bundlePage }],
    siblingPages: [],
    memoPages: [{ pageSeq: 0n, data: memoPage }],
    kemPages: [],
  });
  assert.equal(discovered, 3);
  assert.equal(store.unspentNotes().length, 0, 'unauthenticated notes must stay hidden before authenticateNotesWithFvk');
  assert.equal(store.authenticateNotesWithFvk(fvk, treeRaw, roots), 3);
  assert.equal(store.balances().get(WSOL_MINT), 900_000n);
  const rt = CompactWalletStore.fromJSON(store.toJsonString());
  assert.equal(rt.authenticateNotesWithFvk(fvk, treeRaw, roots), 0);
  assert.equal(rt.unspentNotes().length, 3);

  // Sync via mocked batch fetcher: missing BundlePage 0 must fail closed with the exact missing-page error!
  const syncStore = new CompactWalletStore(0);
  await assert.rejects(
    () =>
      syncCompactWalletStore(
        syncStore,
        fvk,
        async (addrs) => addrs.map((a) => accountsMap.get(a) ?? null),
        { privacyMode: 'fast' },
      ),
    /BundlePage 0 missing/,
  );

  // Codex M04: unrecognized privacyMode must fail closed BEFORE making any RPC call
  let badModeFetched = false;
  await assert.rejects(
    () =>
      syncCompactWalletStore(
        syncStore,
        fvk,
        async (addrs) => {
          badModeFetched = true;
          return addrs.map(() => null);
        },
        { privacyMode: 'direct' },
      ),
    /Unsupported sync privacyMode/i,
  );
  assert.equal(badModeFetched, false, 'M04: invalid privacyMode must reject before any RPC call');

  // Concurrent reset during head RPC fetch must abort the stale scan before committing notes!
  const resetStore = new CompactWalletStore(0);
  let releaseHeadFetch;
  const headFetchPaused = new Promise((resolve) => {
    releaseHeadFetch = resolve;
  });
  let headFetchStarted;
  const waitHeadFetchStarted = new Promise((resolve) => {
    headFetchStarted = resolve;
  });
  const staleScanPromise = syncCompactWalletStore(
    resetStore,
    fvk,
    async (addrs) => {
      headFetchStarted();
      await headFetchPaused;
      return addrs.map((a) => accountsMap.get(a) ?? null);
    },
    { privacyMode: 'fast' },
  );
  await waitHeadFetchStarted;
  resetStore.reset(5n);
  releaseHeadFetch();
  await assert.rejects(staleScanPromise, /reset during RPC head fetch/i);
  assert.equal(resetStore.birthdaySlot, 5n);

  // HRW decoy helpers & KemKeyRegistry lookup plan
  const decoys = selectHrwPageDecoys({
    decoyKey: new Uint8Array(32).fill(0x77),
    scope: 'memo',
    epochBucket: 1n,
    startSeq: 0n,
    endSeq: 50n,
    alreadySelected: new Set([2n]),
    targetTotal: 8,
  });
  assert.equal(decoys.length, 7);
  assert.ok(!decoys.includes(2n));
  const kemPlan = planKemKeyRegistryLookup({
    targetKemKeyHash: alice.kemKeyHash,
    decoyKey: new Uint8Array(32).fill(0x77),
    decoyCount: 7,
  });
  assert.equal(kemPlan.addresses.length, 8);
  assert.equal(kemPlan.addresses[kemPlan.targetIndex], kemPlan.targetPda);

  // Wallet planner: economy, largest_first, excludeNullifiers, consolidation & multi-note spend
  const unspent = store.unspentNotes(WSOL_BYTES);
  const econ = selectInputNotes(unspent, 250_000n, { strategy: 'economy' });
  assert.equal(econ.length, 1);
  assert.equal(econ[0].amount, 300_000n);

  const excl = selectInputNotes(unspent, 250_000n, {
    strategy: 'economy',
    excludeNullifiers: [econ[0].nullifier],
  });
  assert.equal(excl.length, 1);
  assert.equal(excl[0].amount, 500_000n);

  const pairs = planConsolidationPairs(unspent);
  assert.equal(pairs.length, 1);
  const multi = planMultiNoteSpend(unspent, 850_000n);
  assert.equal(multi.status, 'needs_consolidation');
  assert.equal(multi.totalAvailable, 900_000n);

  // Unauthenticated notes must NEVER be selected by selectInputNotes
  const unauthNotes = unspent.map((n, idx) => (idx === 0 ? { ...n, authenticated: false } : n));
  const pickedAuthOnly = selectInputNotes(unauthNotes, 100_000n, { strategy: 'economy' });
  assert.equal(pickedAuthOnly.length, 1);
  assert.notEqual(pickedAuthOnly[0].nullifier, unspent[0].nullifier);

  // Exact 2-note zero-change pair MUST be selected over larger change-producing pairs/singles
  // in both `economy` and `privacy_consolidate` strategies (Codex R33 #3).
  const mkPairNote = (idx, amount, bundleIndex = BigInt(idx + 1)) => ({
    poolId: 0,
    bundleIndex,
    slotInBundle: 0,
    amount,
    mint: WSOL_BYTES,
    commitment: new Uint8Array(32).fill(idx + 1),
    nullifier: new Uint8Array(32).fill(idx + 41),
    authenticated: true,
    spent: false,
  });
  const trioNotes = [
    mkPairNote(0, 110_000_000n),
    mkPairNote(1, 100_000_000n),
    mkPairNote(2, 92_789_975n),
  ];
  const econExactPair = selectInputNotes(trioNotes, 202_789_975n, {
    strategy: 'economy',
    stableBundleIndex: 100n,
  });
  assert.equal(econExactPair?.length, 2);
  assert.equal(econExactPair[0].amount + econExactPair[1].amount, 202_789_975n);
  const econWithBigSingle = selectInputNotes(
    [mkPairNote(3, 250_000_000n), ...trioNotes],
    202_789_975n,
    { strategy: 'economy', stableBundleIndex: 100n },
  );
  assert.equal(econWithBigSingle?.length, 2);
  assert.equal(econWithBigSingle[0].amount + econWithBigSingle[1].amount, 202_789_975n);
  const privExactPair = selectInputNotes(trioNotes, 202_789_975n, {
    strategy: 'privacy_consolidate',
    stableBundleIndex: 100n,
  });
  assert.equal(privExactPair?.length, 2);
  assert.equal(privExactPair[0].amount + privExactPair[1].amount, 202_789_975n);

  // deriveDefiSessionKeypair enforces UTF-8 byte length <= 64 (not UTF-16 code unit count)
  assert.throws(
    () => deriveDefiSessionKeypair(new Uint8Array(32).fill(0x11), 'é'.repeat(33)),
    /64|byte/i,
  );

  // validateXWingPublicKey rejects an all-zero ML-KEM matrix seed rho (bytes 1152..1184)
  const zeroRhoPk = new Uint8Array(alice.xwingPk);
  zeroRhoPk.fill(0, 1152, 1184);
  assert.throws(() => validateXWingPublicKey(zeroRhoPk), /rho|seed|zero/i);
});

test('Token-2022 parser, AudrenGatewayClient hardening, Swap adapters & BrowserProverClient worker lifecycle', async () => {
  // 1. Token-2022 TransferFeeConfig + TransferHook + self-pay safety
  const mintData = new Uint8Array(278);
  mintData[45] = 1; // initialized
  mintData[165] = 1; // AccountType::Mint
  const mdv = new DataView(mintData.buffer);
  // Extension TLV at offset 166: type = 1 (TransferFeeConfig), len = 108 (valStart = 170)
  mdv.setUint16(166, 1, true);
  mdv.setUint16(168, 108, true);
  // newer_transfer_fee at 170 + 90 = 260: epoch(8)=0, maxFee(8)=50_000, bps(2)=100
  mdv.setBigUint64(260, 0n, true);
  mdv.setBigUint64(268, 50_000n, true);
  mdv.setUint16(276, 100, true);
  const fee = parseToken2022TransferFeeConfig(mintData, 10n);
  assert.ok(fee);
  assert.equal(fee.bps, 100n);
  const safety = inspectToken2022SelfPaySafety(mintData, 10n);
  assert.equal(safety.safe, true);
  assert.equal(parseToken2022TransferHook(mintData), null);

  // 2. AudrenGatewayClient URL validation, redaction, typed AudrenGatewayError & redirects
  assert.equal(AUDREN_DEFAULT_GATEWAY_URL, 'https://gateway.audren.xyz');
  assert.equal(AUDREN_DEFAULT_DEVNET_GATEWAY_URL, 'https://devnet-gateway.audren.xyz');
  assert.throws(() => new AudrenGatewayClient('http://insecure.example.com'));
  assert.throws(() => new AudrenGatewayClient('https://user:pass@gateway.audren.xyz'));
  const gw = new AudrenGatewayClient('https://gateway.example.test', {
    apiKey: 'secret-api-key-999',
    bearerToken: 'secret-jwt-999',
    fetch: async () =>
      new Response(JSON.stringify({ error: 'rate_limited', message: 'slow down' }), {
        status: 429,
        headers: { 'content-type': 'application/json' },
      }),
  });
  assert.ok(!JSON.stringify(gw).includes('secret-api-key-999'));
  assert.ok(!JSON.stringify(gw).includes('secret-jwt-999'));
  await assert.rejects(
    () => gw.getInfo(),
    (err) => err instanceof AudrenGatewayError && err.status === 429,
  );

  // 3. computeSafeMaxRouterAccounts (25 core v2 accounts + hasOutKem + distinctTokenPrograms)
  assert.equal(computeSafeMaxRouterAccounts(), 44);
  assert.equal(computeSafeMaxRouterAccounts({ hasOutKem: true }), 43);
  assert.equal(computeSafeMaxRouterAccounts({ maxAccountsIncludesBaseAccounts: false }), 36);

  // 4. prepareExecViaEscrowAction rejects forbidden Audren PDAs & non-escrow signers
  const routerProg = mkPubkey(0x77);
  const escrow = deriveEscrowPdaSync(0, 2).address;
  assert.throws(
    () =>
      prepareExecViaEscrowAction({
        poolId: 0,
        shardId: 2,
        targetProgram: routerProg,
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        actionAccounts: [{ pubkey: deriveTreePdaSync(0).address, isSigner: false, isWritable: false }],
      }),
    /forbidden/i,
  );
  assert.throws(
    () =>
      prepareExecViaEscrowAction({
        poolId: 0,
        shardId: 2,
        targetProgram: routerProg,
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        actionAccounts: [{ pubkey: mkPubkey(0x88), isSigner: true, isWritable: false }],
      }),
    /non-escrow CPI signer/i,
  );
  const prepExec = prepareExecViaEscrowAction({
    poolId: 0,
    shardId: 2,
    targetProgram: routerProg,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    actionAccounts: [{ pubkey: escrow, isSigner: true, isWritable: false }],
  });
  assert.equal(prepExec.routerAccounts[0].isSigner, false);
  assert.equal(prepExec.routerAccounts[0].isWritable, true);

  // Pre-prove guard: reject same-mint matching native-SOL mode with positive output + refundLeftover
  assert.throws(
    () =>
      prepareExecViaEscrowAction({
        poolId: 0,
        shardId: 2,
        targetProgram: routerProg,
        inputMint: WSOL_MINT,
        outputMint: WSOL_MINT,
        refundLeftover: true,
        actionAccounts: [{ pubkey: escrow, isSigner: true, isWritable: false }],
      }),
    /same-mint ExecViaEscrow with matching native-SOL mode cannot combine positive output with refundLeftover/i,
  );
  assert.throws(
    () =>
      prepareExecViaEscrowAction({
        poolId: 0,
        shardId: 2,
        targetProgram: routerProg,
        inputMint: WSOL_MINT,
        outputMint: WSOL_MINT,
        zeroOutput: true,
        feeOnOutput: true,
        actionAccounts: [{ pubkey: escrow, isSigner: true, isWritable: false }],
      }),
    /feeOnOutput cannot be combined with zeroOutput/i,
  );
  // Zero-output + refundLeftover and mixed nativeSolIn/nativeSolOut routes remain valid
  assert.doesNotThrow(() =>
    prepareExecViaEscrowAction({
      poolId: 0,
      shardId: 2,
      targetProgram: routerProg,
      inputMint: WSOL_MINT,
      outputMint: WSOL_MINT,
      zeroOutput: true,
      refundLeftover: true,
      actionAccounts: [{ pubkey: escrow, isSigner: true, isWritable: false }],
    }),
  );
  assert.doesNotThrow(() =>
    prepareExecViaEscrowAction({
      poolId: 0,
      shardId: 2,
      targetProgram: routerProg,
      inputMint: WSOL_MINT,
      outputMint: WSOL_MINT,
      nativeSolIn: true,
      nativeSolOut: false,
      refundLeftover: true,
      actionAccounts: [{ pubkey: escrow, isSigner: true, isWritable: false }],
    }),
  );

  // 5. Multi-aggregator adapter instantiation (OKX, Titan, bloXroute) + AudrenSwapRouter
  const okx = createOkxSwapAdapter({
    apiKey: 'k',
    secretKey: 's',
    passphrase: 'p',
  });
  const titan = createTitanSwapAdapter({ apiKey: 't' });
  const blox = createBloxrouteSwapAdapter({ authHeader: 'b' });
  const router = new AudrenSwapRouter({ customAdapters: [okx, titan, blox] });
  assert.ok(router.listProviders().length >= 3);

  // 6. BrowserProverClient (@audren-xyz/sdk/worker) mock lifecycle & abort/dispose guards
  let terminated = false;
  const client = createBrowserProverClient({
    createWorker: () => ({
      onmessage: null,
      onerror: null,
      onmessageerror: null,
      postMessage(msg) {
        if (msg.type === 'warm') {
          queueMicrotask(() => this.onmessage?.({ data: { id: msg.id, ok: true } }));
        } else if (msg.type === 'prove') {
          queueMicrotask(() =>
            this.onmessage?.({
              data: {
                id: msg.id,
                ok: true,
                elapsedMs: 12,
                result: {
                  proof192: new Uint8Array(192),
                  nf0: new Uint8Array(32),
                  nf1: new Uint8Array(32),
                  cm0: new Uint8Array(32),
                  cm1: new Uint8Array(32),
                  cm2: new Uint8Array(32),
                  bInner: new Uint8Array(32),
                  execPre: new Uint8Array(32),
                  outPre: new Uint8Array(32),
                  rfdPre: new Uint8Array(32),
                },
              },
            }),
          );
        }
      },
      terminate() {
        terminated = true;
      },
    }),
  });
  await client.warm();
  const proved = await client.prove(new Uint8Array(4457));
  assert.equal(proved.result.proof192.byteLength, 192);
  client.dispose();
  assert.equal(terminated, true);
  await assert.rejects(() => client.warm(), /disposed/i);
});

test('Prover errors, gateway URL validation, X-Wing & bearer helpers never leak secrets', async () => {
  const { encodeJoinsplitWitness, dummyInputWitness, dummyOutputWitness } = await import(
    '../dist/prover-entry.js'
  );
  const {
    deriveKeysFromSeed,
    xwingEncapsulate,
    prepareBearerNote,
    prepareDynamicBearerDeposit,
    encodeBearerNote,
    decodeBearerNote,
    verifyBearerNoteFromAccounts,
    computeDepositBundle,
    computeDepositUserPre,
    deriveAssetId,
    frFromBeBytesStrict,
    frToBeBytes,
    encodeMemoMeta,
  } = await import('../dist/index.js');

  const seed = new Uint8Array(32).fill(0x42);
  const alice = deriveKeysFromSeed(seed);
  const wsolAsset = deriveAssetId(base58Decode(WSOL_MINT));
  const witnessBad = {
    peaks: Array.from({ length: 52 }, () => 0n),
    txAssetId: wsolAsset,
    publicAssetId: 0n,
    publicAmountOut: 0n,
    relayerFeeAmount: 0n,
    ctxHash: 0n,
    omitNf1: true,
    inputs: [
      {
        ...dummyInputWitness(alice.spendSk, wsolAsset, 1n),
        spendSk: alice.spendSkBytes, // accidental Uint8Array instead of bigint!
      },
      dummyInputWitness(alice.spendSk, wsolAsset, 2n),
    ],
    outputs: [
      dummyOutputWitness(wsolAsset),
      dummyOutputWitness(wsolAsset),
      dummyOutputWitness(wsolAsset),
    ],
  };
  let caughtErr = null;
  try {
    encodeJoinsplitWitness(witnessBad);
  } catch (e) {
    caughtErr = e;
  }
  assert.ok(caughtErr instanceof RangeError, 'must throw RangeError');
  const leakProbe = `${alice.spendSkBytes[0]},${alice.spendSkBytes[1]},${alice.spendSkBytes[2]}`;
  assert.ok(
    !caughtErr.message.includes(leakProbe) && !caughtErr.message.includes(String(alice.spendSkBytes)),
    'prover RangeError must NOT stringify spendSkBytes',
  );

  // Gateway URL error must not echo token-bearing invalid URL
  assert.throws(
    () => new AudrenGatewayClient('not-a-valid-url?api_key=SECRET_TOKEN_XYZ'),
    (err) => err instanceof RangeError && !err.message.includes('SECRET_TOKEN_XYZ'),
  );

  // X-Wing encapsulation hides sharedSecret in JSON & inspect while preserving direct access
  const enc = xwingEncapsulate(alice.xwingPk);
  assert.equal(enc.sharedSecret.byteLength, 32);
  const encJson = JSON.stringify(enc);
  const encInsp = inspect(enc);
  assert.ok(encJson.includes('[REDACTED]') && encInsp.includes('[REDACTED]'));
  assert.ok(!encJson.includes(String(enc.sharedSecret[0]) + ',' + String(enc.sharedSecret[1])));

  // Bearer preparation & verification hide tweak/blinding/masks in JSON & inspect
  const bSecret = new Uint8Array(32).fill(0x55);
  const prep = prepareBearerNote({ secret: bSecret, amount: 123_456n, mint: WSOL_MINT });
  assert.equal(prep.tweak.byteLength, 32);
  assert.equal(prep.blinding.byteLength, 32);
  assert.ok(JSON.stringify(prep).includes('[REDACTED]') && inspect(prep).includes('[REDACTED]'));
  assert.equal(Object.keys(prep).includes('tweak'), false);
  assert.equal(Object.keys(prep).includes('blinding'), false);

  const dyn = prepareDynamicBearerDeposit(bSecret);
  assert.equal(dyn.dynMask72.byteLength, 72);
  assert.equal(dyn.dynamicMemoInput106.byteLength, 106);
  assert.ok(JSON.stringify(dyn).includes('[REDACTED]') && inspect(dyn).includes('[REDACTED]'));
  assert.equal(Object.keys(dyn).includes('dynMask72'), false);
  assert.equal(Object.keys(dyn).includes('dynamicMemoInput106'), false);

  // Verify verifyBearerNoteFromAccounts redacts ownedNote secrets too
  const ascii = new TextEncoder();
  const bundlePage = new Uint8Array(BUNDLE_PAGE_LEN);
  bundlePage.set(ascii.encode(BUNDLE_MAGIC), PG_OFF_MAGIC);
  bundlePage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  new DataView(bundlePage.buffer).setUint16(PG_OFF_COUNT, 1, true);
  const leaf = computeDepositBundle(
    computeDepositUserPre(frFromBeBytesStrict(prep.stealthOwner), frFromBeBytesStrict(prep.blinding)),
    wsolAsset,
    123_456n,
    0n,
  );
  bundlePage.set(frToBeBytes(leaf), BN_OFF_BUNDLES);
  const memoPage = new Uint8Array(MEMO_PAGE_LEN);
  memoPage.set(ascii.encode(MEMO_MAGIC), PG_OFF_MAGIC);
  memoPage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  new DataView(memoPage.buffer).setUint16(PG_OFF_COUNT, 1, true);
  memoPage.set(prep.memo106.subarray(0, 2), MM_OFF_VIEW_TAGS);
  memoPage.set(prep.memo106.subarray(2, 34), MM_OFF_EPHEMERAL_PKS);
  memoPage.set(prep.memo106.subarray(34, 34 + MEMO_CT_LEN), MM_OFF_CIPHERTEXTS);
  memoPage.set(
    encodeMemoMeta({
      bundleIndex: 0,
      siblingIndex: MEMO_INDEX_NONE,
      kemIndex: MEMO_INDEX_NONE,
      bundleKind: BUNDLE_KIND_DEPOSIT,
      slotInBundle: 0,
      flags: 0,
    }),
    MM_OFF_METAS,
  );
  const encoded = encodeBearerNote({ secret: bSecret, poolId: 0, bundleIndex: 0n, memoIndex: 0n, network: 'mainnet' });
  const inspected = verifyBearerNoteFromAccounts({
    decoded: decodeBearerNote(encoded),
    bundlePageRaw: bundlePage,
    memoPageRaw: memoPage,
    nullifierPdaOwnedByProgram: false,
  });
  assert.equal(inspected.ownedNote.tweak.byteLength, 32);
  assert.equal(inspected.ownedNote.blinding.byteLength, 32);
  assert.ok(JSON.stringify(inspected).includes('[REDACTED]') && inspect(inspected).includes('[REDACTED]'));
  assert.ok(JSON.stringify(inspected.ownedNote).includes('[REDACTED]') && inspect(inspected.ownedNote).includes('[REDACTED]'));
  assert.equal(Object.keys(inspected.ownedNote).includes('tweak'), false);
  assert.equal(Object.keys(inspected.ownedNote).includes('blinding'), false);
});

test('Round 5 SDK hardening: Bech32m non-leak, X-Wing low-order parity, store u64/redaction/reset, worker buffer isolation, planner batch cap & gateway validation', async () => {
  const { inspect } = await import('node:util');
  const {
    WITNESS_TOTAL_BYTES,
    buildVerifiedOwnedNote,
    decodeBearerNote,
    deriveBearerKeys,
    encodeBearerNote,
    prepareBearerNote,
    xwingDecapsulate,
    xwingEncapsulateDerand,
  } = await import('../dist/index.js');
  // 1. Typo in audb1... bearer token moving separator '1' never leaks bearer payload in Bech32m HRP error
  const secretToken = encodeBearerNote({
    secret: new Uint8Array(32).fill(0xab),
    poolId: 0,
    bundleIndex: 0n,
    memoIndex: 0n,
    network: 'mainnet',
  });
  const mistyped = `${secretToken.slice(0, 20)}1${secretToken.slice(21)}`;
  assert.throws(
    () => decodeBearerNote(mistyped),
    (err) => err instanceof Error && !err.message.includes(secretToken.slice(6, 18)),
  );

  // 2. X-Wing decapsulation accepts low-order ct_X (all-zero 32 B) without throwing, matching Rust & draft-11
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x31));
  const enc = xwingEncapsulateDerand(alice.xwingPk, new Uint8Array(64).fill(0x41));
  const lowOrderCt = enc.ciphertext.slice();
  lowOrderCt.fill(0, lowOrderCt.byteLength - 32);
  const ssLow = xwingDecapsulate(alice.xwingSeed, lowOrderCt);
  assert.equal(ssLow.byteLength, 32);

  // 3. CompactWalletStore.fromJSON rejects negative frontierBundleStart & reset() zeroes tweak/blinding
  const st = new CompactWalletStore(0, 0n);
  const badJson = st.toJSON();
  badJson.frontierBundleStart = '-256';
  assert.throws(() => CompactWalletStore.fromJSON(badJson), /canonical base-10 u64/i);
  badJson.frontierBundleStart = '18446744073709551616';
  assert.throws(() => CompactWalletStore.fromJSON(badJson), /out of u64 bounds/i);

  const bSecret = new Uint8Array(32).fill(0x77);
  const prep = prepareBearerNote({ secret: bSecret, amount: 100_000n, mint: WSOL_MINT });
  const wsolAsset = deriveAssetId(base58Decode(WSOL_MINT));
  const leaf = computeDepositBundle(
    computeDepositUserPre(frFromBeBytesStrict(prep.stealthOwner), frFromBeBytesStrict(prep.blinding)),
    wsolAsset,
    100_000n,
    0n,
  );
  const note = buildVerifiedOwnedNote({
    poolId: 0,
    fvk: exportFullViewingKey(deriveBearerKeys(bSecret)),
    memoIndex: 0n,
    meta: {
      bundleIndex: 0,
      siblingIndex: MEMO_INDEX_NONE,
      kemIndex: MEMO_INDEX_NONE,
      bundleKind: BUNDLE_KIND_DEPOSIT,
      slotInBundle: 0,
      flags: 0,
      reserved: 0,
    },
    dec: {
      amount: 100_000n,
      mint: base58Decode(WSOL_MINT),
      tweak: prep.tweak,
      blinding: prep.blinding,
      stealthOwner: prep.stealthOwner,
      paymentId: new Uint8Array(14),
      isDynamic: false,
      isRefund: false,
    },
    bundleLeafBe: frToBeBytes(leaf),
    siblingRecord: null,
  });
  assert.ok(inspect(note).includes('[REDACTED]'));
  const tweakRef = note.tweak;
  const blindRef = note.blinding;
  st.notes.push(note);
  st.reset(0n);
  assert.ok(tweakRef.every((b) => b === 0));
  assert.ok(blindRef.every((b) => b === 0));

  // 4. BrowserProverClient copies aliased Buffer views without transferring pooled backing or mutating caller input
  const pooled = Buffer.alloc(6_000, 0xcd);
  const view = pooled.subarray(200, 200 + WITNESS_TOTAL_BYTES);
  let transferredLen = 0;
  const proverClient = createBrowserProverClient({
    createWorker: () => ({
      onmessage: null,
      onerror: null,
      onmessageerror: null,
      postMessage(msg, transfer) {
        if (msg.type === 'prove') {
          transferredLen = transfer?.[0]?.byteLength ?? 0;
          queueMicrotask(() => this.onmessage?.({ data: { id: msg.id, ok: false, error: 'boom' } }));
        }
      },
      terminate() {},
    }),
  });
  await assert.rejects(() => proverClient.prove(view), /boom/);
  assert.equal(transferredLen, WITNESS_TOTAL_BYTES);
  assert.equal(view[0], 0xcd, 'caller-owned witness bytes must NOT be zeroed on failure');
  proverClient.dispose();

  // 5. Planner caps consolidation batch to <= 2 (and <= 1 when paid cm2 fee > 0) and honors preferredNote
  const mkNote = (idx, amount) => ({
    poolId: 0,
    bundleIndex: BigInt(idx),
    slotInBundle: 0,
    bundleKind: BUNDLE_KIND_DEPOSIT,
    memoIndex: BigInt(idx),
    mint: base58Decode(WSOL_MINT),
    amount,
    tweak: new Uint8Array(32),
    blinding: new Uint8Array(32),
    stealthOwner: new Uint8Array(32),
    commitment: new Uint8Array(32),
    bundleLeaf: new Uint8Array(32),
    nullifier: new Uint8Array(32).fill(idx + 1),
    sibA: new Uint8Array(32),
    sibB: new Uint8Array(32),
    sibC: new Uint8Array(32),
    producerNf0: new Uint8Array(32),
    execOtherOutAmount: 0n,
    execOtherRfdAmount: 0n,
    paymentId: new Uint8Array(14),
    isDynamic: false,
    isRefund: false,
    spent: false,
    authenticated: true,
    frozenIntraSiblings: null,
  });
  const eightNotes = Array.from({ length: 8 }, (_, i) => mkNote(i, 100_000n));
  assert.equal(planConsolidationPairs(eightNotes).length, 2);
  const freePlan = planMultiNoteSpend(eightNotes, 650_000n);
  assert.equal(freePlan.status, 'needs_consolidation');
  assert.equal(freePlan.mergePairs.length, 2);
  const paidPlan = planMultiNoteSpend(eightNotes, 600_000n, { consolidationFeePerTx: 5_000n });
  assert.equal(paidPlan.status, 'needs_consolidation');
  assert.equal(paidPlan.mergePairs.length, 1);
  // preferredNote that cannot cover even with largest partner returns null (never silently dropped)
  const smallPref = mkNote(10, 10n);
  const bigA = mkNote(11, 500n);
  const bigB = mkNote(12, 500n);
  assert.equal(selectInputNotes([smallPref, bigA, bigB], 800n, { preferredNote: smallPref }), null);
  // Absent/excluded preferredNote must NEVER be silently substituted with another note
  assert.equal(
    selectInputNotes([bigA, bigB], 400n, { preferredNote: smallPref }),
    null,
  );
  assert.equal(
    selectInputNotes([smallPref, bigA], 400n, {
      preferredNote: smallPref,
      excludeNullifiers: [smallPref.nullifier],
    }),
    null,
  );
  assert.equal(
    planMultiNoteSpend([bigA, bigB], 400n, { preferredNote: smallPref }).status,
    'insufficient_balance',
  );
  // Pinned 1-unit note + [500, 500], target 1000: fee=2 leaves 999 (unaffordable), fee=1 leaves 1000 (affordable)
  const pinOne = mkNote(13, 1n);
  const unaPlan = planMultiNoteSpend([pinOne, bigA, bigB], 1_000n, {
    preferredNote: pinOne,
    consolidationFeePerTx: 2n,
  });
  assert.equal(unaPlan.status, 'insufficient_balance');
  assert.equal(unaPlan.deficit, 1n);
  const okPinPlan = planMultiNoteSpend([pinOne, bigA, bigB], 1_000n, {
    preferredNote: pinOne,
    consolidationFeePerTx: 1n,
  });
  assert.equal(okPinPlan.status, 'needs_consolidation');
  assert.equal(okPinPlan.roundsNeeded, 1);
  assert.equal(okPinPlan.mergePairs.length, 1);

  // 6. Store reset validation ordering, strict JSON u64 rejection, Bech32m non-string redaction, & concurrent reset race guard
  const storeGuard = new CompactWalletStore(0, 10n);
  const liveNote = mkNote(20, 42_000n);
  liveNote.tweak.fill(0x55);
  liveNote.blinding.fill(0x66);
  storeGuard.notes.push(liveNote);
  assert.throws(() => storeGuard.reset(-1n), /u64/i);
  assert.throws(() => storeGuard.resetForRescan(-1n), /u64/i);
  assert.equal(storeGuard.notes[0].tweak[0], 0x55, 'rejected reset must not zero live note tweak');
  assert.equal(storeGuard.notes[0].blinding[0], 0x66, 'rejected reset must not zero live note blinding');
  const badJsonBase = storeGuard.toJSON();
  assert.throws(
    () => CompactWalletStore.fromJSON({ ...badJsonBase, birthdaySlot: 9007199254740992 }),
    /string in serialized JSON/i,
  );
  assert.throws(() => CompactWalletStore.fromJSON({ ...badJsonBase, birthdaySlot: '' }), /canonical base-10/i);
  assert.throws(() => CompactWalletStore.fromJSON({ ...badJsonBase, birthdaySlot: '0x10' }), /canonical base-10/i);
  assert.throws(() => CompactWalletStore.fromJSON({ ...badJsonBase, birthdaySlot: ' 1' }), /canonical base-10/i);
  try {
    bech32mDecodeBytes(987654321, 'aud');
    assert.fail('expected non-string bech32mDecodeBytes to throw');
  } catch (err) {
    assert.ok(!String(err?.message ?? err).includes('987654321'), 'non-string value must not leak in error');
  }

  // 7. AudrenGatewayClient: positive OpenAPI/Gateway fee quote + negative validation + submit schema validation
  const conformingQuotePayload = {
    ok: true,
    configured: true,
    cluster: 'mainnet',
    op: 'withdraw',
    relayerPubkey: WSOL_MINT,
    feeOwner: WSOL_MINT,
    billingMode: 'sponsored',
    feeSide: 'out',
    feeMint: WSOL_MINT,
    feeTokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
    feeDecimals: 9,
    feeRecipient: null,
    feeShieldedAddress: null,
    feeRecipientExists: false,
    needsFeeAtaSetup: false,
    relayerFee: '0',
    minFlatFeeUnits: '0',
    feeBps: 0,
    maxFeeBps: null,
    estimatedRelayCostLamports: '2200000',
    estimatedRelayCostUsd: 0.3,
    validUntilUnix: Math.floor(Date.now() / 1000) + 60,
    reason: 'sponsored_within_cap',
  };
  const validSig64 = base58Encode(new Uint8Array(64).fill(0x55));
  const goodGw = new AudrenGatewayClient('https://gateway.example', {
    fetch: async (url) => {
      if (String(url).includes('/v1/fee-quote')) {
        return new Response(JSON.stringify(conformingQuotePayload), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response(
        JSON.stringify({
          ok: true,
          status: 'confirmed',
          signature: validSig64,
          slot: 480_000_000,
          cluster: 'mainnet',
          relayerPubkey: WSOL_MINT,
          openedPagesCount: 0,
          feeMode: 'sponsored',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    },
  });
  const okQuote = await goodGw.getFeeQuote({ op: 'withdraw', mint: WSOL_MINT, amount: 1_000_000n });
  assert.equal(okQuote.relayerFee, '0');
  assert.equal(okQuote.feeBps, 0);
  const okSubmit = await goodGw.submitRelayedInstruction({
    instructionDataB64: 'AA==',
    accounts: [],
  });
  assert.equal(okSubmit.status, 'confirmed');
  assert.equal(okSubmit.signature, validSig64);

  const badGw1 = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () => new Response('', { status: 200 }),
  });
  await assert.rejects(() => badGw1.getInfo(), /invalid or empty JSON/i);
  const badGw2 = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(JSON.stringify({ ok: false, error: 'degraded' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
  });
  await assert.rejects(() => badGw2.getInfo(), /degraded/i);
  const badGw3 = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(JSON.stringify({ ...conformingQuotePayload, op: 'transfer', relayerFee: '-5', feeBps: 0 }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
  });
  await assert.rejects(() => badGw3.getFeeQuote({ op: 'transfer' }), /INVALID_FEE_QUOTE|relayerFee/i);
  const badGw4 = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(JSON.stringify({ ...conformingQuotePayload, op: 'transfer', relayerFee: '100', feeBps: 12.5 }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
  });
  await assert.rejects(() => badGw4.getFeeQuote({ op: 'transfer' }), /INVALID_FEE_QUOTE|feeBps/i);
  const badGw4b = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(JSON.stringify({ ...conformingQuotePayload, feeBps: 500, maxFeeBps: 400 }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
  });
  await assert.rejects(
    () => badGw4b.getFeeQuote({ op: 'withdraw', mint: WSOL_MINT, amount: 1_000_000n }),
    /exceeds declared maxFeeBps/i,
  );
  const badGw4c = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(JSON.stringify({ ...conformingQuotePayload, relayerFee: '1000000' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
  });
  await assert.rejects(
    () => badGw4c.getFeeQuote({ op: 'withdraw', mint: WSOL_MINT, amount: 1_000_000n }),
    /relayerFee >= requested amount/i,
  );
  const badGw5 = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(JSON.stringify({}), {
        status: 202,
        headers: { 'content-type': 'application/json' },
      }),
  });
  await assert.rejects(
    () => badGw5.submitRelayedInstruction({ instructionDataB64: 'AA==', accounts: [] }),
    /INVALID_SUBMIT_RESPONSE|missing signature/i,
  );
  const badGw6 = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(JSON.stringify({ ok: true, cluster: 'mainnet', signature: validSig64 }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
  });
  await assert.rejects(
    () => badGw6.submitRelayedInstruction({ instructionDataB64: 'AA==', accounts: [] }),
    /INVALID_SUBMIT_RESPONSE|invalid status/i,
  );
  const badGw7 = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(
        JSON.stringify({ ok: true, cluster: 'mainnet', status: 'confirmed', signature: validSig64 }),
        {
          status: 202,
          headers: { 'content-type': 'application/json' },
        },
      ),
  });
  await assert.rejects(
    () => badGw7.submitRelayedInstruction({ instructionDataB64: 'AA==', accounts: [] }),
    /disagrees with submit status/i,
  );
  const badGw8 = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(JSON.stringify({ ok: true, cluster: 'mainnet', status: 'confirmed', signature: 'abc' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
  });
  await assert.rejects(
    () => badGw8.submitRelayedInstruction({ instructionDataB64: 'AA==', accounts: [] }),
    /invalid byte length|malformed base58/i,
  );

  // Round 7 URI & session-nonce & pda non-leak parity checks
  const keysR7 = deriveKeysFromSeed(new Uint8Array(32).fill(0x41));
  assert.throws(() => parseAudrenPaymentUri(`\uFEFFaudren:${keysR7.address}`), /must start with audren:/i);
  assert.throws(() => parseAudrenPaymentUri(`${' '.repeat(4100)}audren:${keysR7.address}`), /Invalid audren: payment URI/i);
  assert.throws(() => parseAudrenPaymentUri(`audren:${keysR7.address}?memo=`), /1\.\.=14 bytes/i);
  assert.throws(() => parseAudrenPaymentUri(`audren:${keysR7.address}?memo=0x00`), /all-zero/i);
  assert.throws(() => parseAudrenPaymentUri(`audren:${keysR7.address}?memo=0x%2Bf`), /Invalid hex/i);
  assert.throws(() => deriveDefiSessionKeypair(keysR7, 'kamino', Number.MAX_SAFE_INTEGER + 1), /safe integer/i);
  const secretSentinel = 'SECRET_KEY_MATERIAL_DO_NOT_LEAK';
  assert.throws(
    () => base58Encode(secretSentinel),
    (e) => !String(e).includes(secretSentinel),
  );
  assert.throws(
    () => toPubkeyBytes({ secret: secretSentinel }),
    (e) => !String(e).includes(secretSentinel),
  );
  // Round 8 SDK hardening: non-canonical amount, maxFeeBps fee bound, submit ok/cluster check, BOM paymentId, pda/URI redaction
  await assert.rejects(
    () => goodGw.getFeeQuote({ op: 'withdraw', mint: WSOL_MINT, amount: '0100' }),
    /canonical non-negative base-10/i,
  );
  const badGwMaxFee = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(
        JSON.stringify({
          ...conformingQuotePayload,
          feeBps: 1,
          maxFeeBps: 100,
          relayerFee: '20000',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  await assert.rejects(
    () => badGwMaxFee.getFeeQuote({ op: 'withdraw', mint: WSOL_MINT, amount: 1_000_000n }),
    /exceeding declared maxFeeBps/i,
  );
  const badGwWrongCluster = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(
        JSON.stringify({ ok: true, status: 'confirmed', signature: validSig64, cluster: 'devnet' }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  await assert.rejects(
    () =>
      badGwWrongCluster.submitRelayedInstruction({
        cluster: 'mainnet',
        instructionDataB64: 'AA==',
        accounts: [],
      }),
    (err) => err.code === 'INVALID_SUBMIT_RESPONSE' && err.signature === validSig64,
  );
  const badGwNotOk = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(
        JSON.stringify({ ok: false, status: 'confirmed', signature: validSig64, cluster: 'mainnet' }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  await assert.rejects(
    () =>
      badGwNotOk.submitRelayedInstruction({
        cluster: 'mainnet',
        instructionDataB64: 'AA==',
        accounts: [],
      }),
    (err) => err.code === 'GATEWAY_ERROR' && err.signature === validSig64,
  );
  const badGwMissingOk = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(
        JSON.stringify({ status: 'confirmed', signature: validSig64, cluster: 'mainnet' }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  await assert.rejects(
    () =>
      badGwMissingOk.submitRelayedInstruction({
        cluster: 'mainnet',
        instructionDataB64: 'AA==',
        accounts: [],
      }),
    (err) => err.code === 'INVALID_SUBMIT_RESPONSE' && err.signature === validSig64,
  );
  assert.equal(formatPaymentId(encodePaymentId('0xefbbbf')), '0xefbbbf0000000000000000000000');
  assert.equal(formatPaymentId(encodePaymentId('0xc285')), '0xc285000000000000000000000000');
  assert.throws(() => formatPaymentId(new Uint8Array(12)), /14-byte/);
  assert.throws(() => encodePaymentId('INV\uD800'), /surrogates/i);
  await assert.rejects(
    () => goodGw.getFeeQuote({ op: 'withdraw', mint: WSOL_MINT, amount: ' 100 ' }),
    /canonical non-negative base-10/i,
  );
  const badGwQuoteNoOk = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () => {
      const { ok: _dropOk, ...rest } = conformingQuotePayload;
      return new Response(JSON.stringify(rest), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
  });
  await assert.rejects(
    () => badGwQuoteNoOk.getFeeQuote({ op: 'withdraw', mint: WSOL_MINT, amount: 1_000_000n }),
    /omitted ok: true/i,
  );
  const badGwQuoteNoMint = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(JSON.stringify({ ...conformingQuotePayload, feeMint: '' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
  });
  await assert.rejects(
    () => badGwQuoteNoMint.getFeeQuote({ op: 'withdraw', mint: WSOL_MINT, amount: 1_000_000n }),
    /missing feeMint/i,
  );
  const badGwSubmitNoCluster = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(JSON.stringify({ ok: true, status: 'confirmed', signature: validSig64 }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
  });
  await assert.rejects(
    () => badGwSubmitNoCluster.submitRelayedInstruction({ instructionDataB64: 'AA==', accounts: [] }),
    (err) => err.code === 'INVALID_SUBMIT_RESPONSE' && err.signature === validSig64,
  );
  await assert.rejects(
    () =>
      goodGw.submitRelayedInstruction({
        instructionDataB64: 'AA==',
        accounts: [],
        priorityFeeLamports: secretSentinel,
      }),
    (err) => !String(err?.message ?? err).includes(secretSentinel),
  );
  assert.throws(
    () => deriveSubrootPdaSync(0, secretSentinel),
    (e) => !String(e).includes(secretSentinel),
  );
  assert.throws(
    () => deriveEscrowPdaSync(0, secretSentinel),
    (e) => !String(e).includes(secretSentinel),
  );
  assert.throws(
    () => computeRootCheckpointSeedHash(secretSentinel, new Uint8Array(48), new Uint8Array(32)),
    (e) => !String(e).includes(secretSentinel),
  );
  assert.throws(
    () => parseAudrenPaymentUri(`audren:${keysR7.address}?${secretSentinel}=1`),
    (e) => !String(e).includes(secretSentinel),
  );

  // Round 10 regressions:
  // (a) prepareBearerNote({ paymentId: '' }) matches omitted paymentId (all-zero 14 B, parity with Rust/UniFFI)
  const bearerSecret = new Uint8Array(32).fill(0x42);
  const epkFixed = new Uint8Array(32).fill(0x11);
  const bEmpty = prepareBearerNote({
    secret: bearerSecret,
    amount: 1000n,
    mint: WSOL_MINT,
    paymentId: '',
    epkOverride32: epkFixed,
  });
  const bOmitted = prepareBearerNote({
    secret: bearerSecret,
    amount: 1000n,
    mint: WSOL_MINT,
    epkOverride32: epkFixed,
  });
  assert.deepEqual(bEmpty.paymentId, new Uint8Array(14));
  assert.deepEqual(bEmpty.commitment, bOmitted.commitment);

  // (b) getFeeQuote rejects mismatched feeMint, invalid billingMode/feeSide/relayerPubkey
  const badGwMismatchMint = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(
        JSON.stringify({
          ...conformingQuotePayload,
          feeMint: CLASSIC_TOKEN_PROGRAM_ID, // valid 32 B pubkey != requested WSOL_MINT
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  await assert.rejects(
    () => badGwMismatchMint.getFeeQuote({ op: 'withdraw', mint: WSOL_MINT, amount: 1_000_000n }),
    (err) => err.code === 'INVALID_FEE_QUOTE',
  );
  const badGwBadBilling = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(JSON.stringify({ ...conformingQuotePayload, billingMode: 'bogus' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
  });
  await assert.rejects(
    () => badGwBadBilling.getFeeQuote({ op: 'withdraw', mint: WSOL_MINT, amount: 1_000_000n }),
    (err) => err.code === 'INVALID_FEE_QUOTE',
  );
  // (c) Error message sanitization/truncation, invalid error code stripping, and >1 MiB cap
  const badGwNoisyErr = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(
        JSON.stringify({
          error: `bad\u0007\nmsg ${'x'.repeat(1000)}`,
          code: 'not valid!!',
        }),
        { status: 400, headers: { 'content-type': 'application/json' } },
      ),
  });
  await assert.rejects(
    () => badGwNoisyErr.getInfo(),
    (err) =>
      err.code === undefined &&
      err.message.length <= 512 &&
      !/[\x00-\x1f\x7f-\x9f]/.test(err.message),
  );
  const badGwHugeBody = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response('a'.repeat(1_048_577), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
  });
  await assert.rejects(() => badGwHugeBody.getInfo(), (err) => err.code === 'RESPONSE_TOO_LARGE');
});

test('SDK hardening regressions: out-of-order nullifier rewind, shared-suffix verifierDomain blocks, and self-contained dist/prover-worker.js', async () => {
  // 1. Out-of-order ingestNullifierPages before ingestMemoPages rewinds nextNfIndex to verifiedNfHorizon
  const keys = deriveKeysFromSeed(new Uint8Array(32).fill(0x66));
  const fvk = exportFullViewingKey(keys);
  const amount = 2_500_000n;
  const assetId = deriveAssetId(WSOL_BYTES);
  const memoRes = encryptSelfNoteMemo(fvk, amount, WSOL_BYTES, new Uint8Array(14), new Uint8Array(32).fill(0x77));
  const stealth = frFromBeBytesStrict(memoRes.stealthOwner);
  const blinding = frFromBeBytesStrict(memoRes.blinding);
  const userPre = computeDepositUserPre(stealth, blinding);
  const bundleLeafFr = computeDepositBundle(userPre, assetId, amount, 0n);
  const bundleLeaf = frToBeBytes(bundleLeafFr);
  const nf = frToBeBytes(computeRealNullifier(keys.nk, bundleLeafFr, 0));

  const bnPage = new Uint8Array(BUNDLE_PAGE_LEN);
  const bdv = new DataView(bnPage.buffer);
  bnPage.set(ascii.encode(BUNDLE_MAGIC), PG_OFF_MAGIC);
  bnPage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  bdv.setUint32(PG_OFF_POOL_ID, 0, true);
  bdv.setBigUint64(PG_OFF_PAGE_SEQ, 0n, true);
  bdv.setUint16(PG_OFF_COUNT, 1, true);
  bnPage.set(bundleLeaf, BN_OFF_BUNDLES);

  const mmPage = new Uint8Array(MEMO_PAGE_LEN);
  const mdv = new DataView(mmPage.buffer);
  mmPage.set(ascii.encode(MEMO_MAGIC), PG_OFF_MAGIC);
  mmPage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  mdv.setUint32(PG_OFF_POOL_ID, 0, true);
  mdv.setBigUint64(PG_OFF_PAGE_SEQ, 0n, true);
  mdv.setUint16(PG_OFF_COUNT, 1, true);
  mmPage.set(memoRes.memoEntry.subarray(0, 2), MM_OFF_VIEW_TAGS);
  mmPage.set(memoRes.memoEntry.subarray(2, 34), MM_OFF_EPHEMERAL_PKS);
  mmPage.set(memoRes.memoEntry.subarray(34, 34 + MEMO_CT_LEN), MM_OFF_CIPHERTEXTS);
  mmPage.set(
    encodeMemoMeta({
      bundleIndex: 0,
      slotInBundle: 0,
      bundleKind: BUNDLE_KIND_DEPOSIT,
      flags: 0,
      reserved: 0,
      siblingIndex: MEMO_INDEX_NONE,
      kemIndex: MEMO_INDEX_NONE,
    }),
    MM_OFF_METAS,
  );

  const nfPage = new Uint8Array(NF_PAGE_LEN);
  const ndv = new DataView(nfPage.buffer);
  nfPage.set(ascii.encode(NF_PAGE_MAGIC), PG_OFF_MAGIC);
  nfPage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  ndv.setUint32(PG_OFF_POOL_ID, 0, true);
  ndv.setBigUint64(PG_OFF_PAGE_SEQ, 0n, true);
  ndv.setUint16(PG_OFF_COUNT, 1, true);
  nfPage.set(nf.subarray(0, NF_PREFIX_LEN), NF_OFF_PREFIXES);

  const store = new CompactWalletStore(0, 0n);
  assert.equal(store.ingestNullifierPages([{ pageSeq: 0n, data: nfPage }]), 0);
  assert.equal(store.nextNfIndex, 1n);
  assert.equal(store.verifiedNfHorizon, 0n);

  store.ingestBundlePages([{ pageSeq: 0n, data: bnPage }]);
  assert.equal(
    store.ingestMemoPages({
      fvk,
      memoPages: [{ pageSeq: 0n, data: mmPage }],
      bundlePages: [{ pageSeq: 0n, data: bnPage }],
      siblingPages: [],
      kemPages: [],
    }),
    1,
  );
  assert.equal(store.notes.length, 1);
  assert.equal(store.notes[0].spent, false);
  assert.equal(store.nextNfIndex, 0n, 'must rewind unverified nextNfIndex when new notes appear');

  assert.equal(store.ingestNullifierPages([{ pageSeq: 0n, data: nfPage }]), 1);
  assert.equal(store.notes[0].spent, true);

  // Canonical v2 JSON round-trip preserves verifiedNfHorizon and spent flag
  const json = store.toJSON();
  assert.equal(json.version, 2);
  const restored = CompactWalletStore.fromJSON(json);
  assert.equal(restored.notes.length, 1);
  assert.equal(restored.notes[0].spent, true);
  assert.equal(restored.verifiedNfHorizon, 0n);

  // 2. isGatewayVerifierDomainAllowed blocks shared multi-label public suffixes & hosting domains
  assert.equal(isGatewayVerifierDomainAllowed('https://gateway.audren.xyz', 'audren.xyz'), true);
  assert.equal(isGatewayVerifierDomainAllowed('https://gateway.audren.xyz', 'gateway.audren.xyz'), true);
  assert.equal(isGatewayVerifierDomainAllowed('https://gateway.audren.xyz', 'api.audren.xyz'), false);
  assert.equal(isGatewayVerifierDomainAllowed('https://sub.app.co.za', 'app.co.za'), true);
  assert.equal(isGatewayVerifierDomainAllowed('https://a.co.za', 'co.za'), false);
  assert.equal(isGatewayVerifierDomainAllowed('https://a.com.cn', 'com.cn'), false);
  assert.equal(isGatewayVerifierDomainAllowed('https://a.workers.dev', 'workers.dev'), false);
  assert.equal(isGatewayVerifierDomainAllowed('https://a.pages.dev', 'pages.dev'), false);
  assert.equal(isGatewayVerifierDomainAllowed('https://a.github.io', 'github.io'), false);
  assert.equal(isGatewayVerifierDomainAllowed('https://a.com.au', 'com.au'), false);

  // 3. Built dist/prover-worker.js is 100% self-contained AND warms cleanly with shipped .wasm + .upk (L12)
  const workerJs = readFileSync(new URL('../dist/prover-worker.js', import.meta.url), 'utf8');
  assert.equal(/^\s*(import|export)\b/m.test(workerJs), false, 'dist/prover-worker.js must have zero module import/export');

  const shippedWasm = readFileSync(new URL('../wasm/audren_circuits.wasm', import.meta.url));
  const shippedUpk = readFileSync(new URL('../wasm/audren_joinsplit.upk', import.meta.url));
  const posted = [];
  const workerSandbox = {
    URL,
    Uint8Array,
    Uint32Array,
    Int32Array,
    DataView,
    ArrayBuffer,
    TextDecoder,
    TextEncoder,
    WebAssembly,
    Response,
    Map,
    Set,
    Promise,
    Error,
    TypeError,
    RangeError,
    crypto: globalThis.crypto,
    performance: globalThis.performance,
    console,
    fetch: async (url) => {
      const s = String(url);
      if (s.includes('audren_circuits.wasm')) {
        return new Response(shippedWasm, { status: 200 });
      }
      if (s.includes('audren_joinsplit.upk')) {
        return new Response(shippedUpk, { status: 200 });
      }
      return new Response('not found', { status: 404 });
    },
    postMessage: (msg) => {
      posted.push(msg);
    },
    self: null,
  };
  workerSandbox.self = workerSandbox;
  vm.runInNewContext(workerJs, workerSandbox, { filename: 'dist/prover-worker.js' });
  assert.equal(typeof workerSandbox.onmessage, 'function', 'prover-worker must register self.onmessage');
  await workerSandbox.onmessage({
    data: {
      id: 1,
      type: 'warm',
      wasmUrl: 'https://audren.xyz/wasm/audren_circuits.wasm',
      pkUrl: 'https://audren.xyz/wasm/audren_joinsplit.upk',
      cacheName: false,
    },
  });
  assert.ok(
    posted.some((m) => m.id === 1 && m.ok === true),
    `prover-worker failed to warm with shipped artifacts: ${JSON.stringify(posted)}`,
  );
});

test('Round 2 SDK regressions: verifiedNfHorizon commit (M09), snapshot cap (M10), strict booleans (L06), Mode 1 slot & redaction (L08/L09), bearer redaction (L10), getInfo validation (L11)', async () => {
  const keys = deriveKeysFromSeed(new Uint8Array(32).fill(0x91));
  const fvk = exportFullViewingKey(keys);
  const mint = base58Decode(WSOL_MINT);
  const amount = 250_000n;
  const assetId = deriveAssetId(mint);

  // Build 2 deposit notes in BundlePage #0 + MemoPage #0 + NullifierPage #0 spending note #0
  const m0 = encryptSelfNoteMemo(fvk, amount, mint, new Uint8Array(14));
  const m1 = encryptSelfNoteMemo(fvk, amount, mint, new Uint8Array(14));
  const leaf0 = computeDepositBundle(
    computeDepositUserPre(frFromBeBytesStrict(m0.stealthOwner), frFromBeBytesStrict(m0.blinding)),
    assetId,
    amount,
    0n,
  );
  const leaf1 = computeDepositBundle(
    computeDepositUserPre(frFromBeBytesStrict(m1.stealthOwner), frFromBeBytesStrict(m1.blinding)),
    assetId,
    amount,
    1n,
  );
  const nf0 = frToBeBytes(computeRealNullifier(frFromBeBytesStrict(fvk.nk), leaf0, 0));

  const buildSnapshot = (bundleCount, nfCount) => {
    const forest = new RedundantForest();
    forest.append(leaf0);
    if (bundleCount >= 2) forest.append(leaf1);
    const aGlobal = computeAGlobalCompressed(forest.peaks);
    const shaRoot = new Uint8Array(32).fill(0x22);

    const bnPage = new Uint8Array(BUNDLE_PAGE_LEN);
    bnPage.set(ascii.encode(BUNDLE_MAGIC), PG_OFF_MAGIC);
    bnPage[PG_OFF_VERSION] = PROTOCOL_VERSION;
    new DataView(bnPage.buffer).setUint16(PG_OFF_COUNT, bundleCount, true);
    bnPage.set(frToBeBytes(leaf0), BN_OFF_BUNDLES);
    if (bundleCount >= 2) bnPage.set(frToBeBytes(leaf1), BN_OFF_BUNDLES + 32);

    const mmPage = new Uint8Array(MEMO_PAGE_LEN);
    mmPage.set(ascii.encode(MEMO_MAGIC), PG_OFF_MAGIC);
    mmPage[PG_OFF_VERSION] = PROTOCOL_VERSION;
    new DataView(mmPage.buffer).setUint16(PG_OFF_COUNT, bundleCount, true);
    const memos = bundleCount >= 2 ? [m0, m1] : [m0];
    memos.forEach((m, idx) => {
      mmPage.set(m.memoEntry.subarray(0, 2), MM_OFF_VIEW_TAGS + idx * 2);
      mmPage.set(m.memoEntry.subarray(2, 34), MM_OFF_EPHEMERAL_PKS + idx * 32);
      mmPage.set(m.memoEntry.subarray(34, 34 + MEMO_CT_LEN), MM_OFF_CIPHERTEXTS + idx * MEMO_CT_LEN);
      mmPage.set(
        encodeMemoMeta({
          bundleIndex: idx,
          slotInBundle: 0,
          bundleKind: BUNDLE_KIND_DEPOSIT,
          flags: 0,
          reserved: 0,
          siblingIndex: MEMO_INDEX_NONE,
          kemIndex: MEMO_INDEX_NONE,
        }),
        MM_OFF_METAS + idx * MEMO_META_LEN,
      );
    });

    const nfPage = new Uint8Array(NF_PAGE_LEN);
    nfPage.set(ascii.encode(NF_PAGE_MAGIC), PG_OFF_MAGIC);
    nfPage[PG_OFF_VERSION] = PROTOCOL_VERSION;
    new DataView(nfPage.buffer).setUint16(PG_OFF_COUNT, nfCount, true);
    if (nfCount >= 1) nfPage.set(nf0.subarray(0, NF_PREFIX_LEN), NF_OFF_PREFIXES);

    const treeRaw = new Uint8Array(TREE_STATE_LEN);
    treeRaw.set(ascii.encode(TREE_MAGIC), TR_OFF_MAGIC);
    treeRaw[TR_OFF_VERSION] = PROTOCOL_VERSION;
    const tdv = new DataView(treeRaw.buffer);
    tdv.setUint32(TR_OFF_POOL_ID, 0, true);
    tdv.setBigUint64(TR_OFF_NEXT_BUNDLE, BigInt(bundleCount), true);
    tdv.setBigUint64(TR_OFF_NEXT_MEMO, BigInt(bundleCount), true);
    tdv.setBigUint64(TR_OFF_NF_COUNT, BigInt(nfCount), true);
    tdv.setBigUint64(TR_OFF_STABLE_BUNDLE_INDEX, BigInt(bundleCount), true);
    for (let h = 0; h < 26; h++) {
      treeRaw[TR_OFF_DIGITS + h] = forest.digits[h];
      treeRaw[TR_OFF_STABLE_DIGITS + h] = forest.digits[h];
    }
    for (let i = 0; i < 52; i++) {
      const b = frToBeBytes(forest.peaks[i]);
      treeRaw.set(b, TR_OFF_LIVE_PEAKS + i * 32);
      treeRaw.set(b, TR_OFF_STABLE_PEAKS + i * 32);
    }

    const rootsRaw = new Uint8Array(ROOT_HISTORY_LEN);
    rootsRaw.set(ascii.encode(ROOTS_MAGIC), RT_OFF_MAGIC);
    rootsRaw[RT_OFF_VERSION] = PROTOCOL_VERSION;
    rootsRaw[RT_OFF_VK_ID] = VK_ID_DEFAULT;
    const rdv = new DataView(rootsRaw.buffer);
    rdv.setUint32(RT_OFF_POOL_ID, 0, true);
    rdv.setUint16(RT_OFF_SLOT_COUNT, 1, true);
    rdv.setUint16(RT_OFF_EPOCH_COUNT, 1, true);
    rdv.setBigUint64(RT_OFF_LATEST_SLOT, 500n, true);
    rdv.setBigUint64(RT_OFF_STABLE_EPOCH_ID, 10n, true);
    rdv.setBigUint64(RT_OFF_STABLE_SLOT, 480n, true);
    rdv.setBigUint64(RT_OFF_EPOCH_INTERVAL, 32n, true);
    rootsRaw.set(shaRoot, RT_OFF_LATEST_SHA256_ROOT);
    rootsRaw.set(aGlobal, RT_OFF_SLOT_RING);
    rdv.setBigUint64(RT_OFF_SLOT_RING + 48, 500n, true);
    rootsRaw.set(aGlobal, RT_OFF_EPOCH_RING);
    rootsRaw.set(shaRoot, RT_OFF_EPOCH_RING + 48);
    rdv.setBigUint64(RT_OFF_EPOCH_RING + 80, 480n, true);
    rdv.setBigUint64(RT_OFF_EPOCH_RING + 88, 0n, true);

    const map = new Map([
      [deriveTreePdaSync(0).address, treeRaw],
      [deriveRootsPdaSync(0).address, rootsRaw],
      [deriveBundlePdaSync(0, 0n).address, bnPage],
      [deriveMemoPdaSync(0, 0n).address, mmPage],
      [deriveNfPagePdaSync(0, 0n).address, nfPage],
    ]);
    return { map, treeRaw, roots: decodeGlobalRootHistory(rootsRaw), bnPage, mmPage };
  };

  // M09: syncCompactWalletStore commits verifiedNfHorizon so subsequent new-note discovery does NOT
  // rewind historical nullifiers behind the trailing 1-page reorg lookback window.
  const s1 = buildSnapshot(1, 1);
  const store = new CompactWalletStore(0);
  const res1 = await syncCompactWalletStore(
    store,
    fvk,
    async (addrs) => addrs.map((a) => s1.map.get(a) ?? null),
    { privacyMode: 'fast' },
  );
  assert.equal(res1.fullyCaughtUp, true);
  assert.equal(store.nextNfIndex, 1n);
  assert.equal(store.verifiedNfHorizon, 1n, 'M09: verifiedNfHorizon must commit with atomic sync');

  const s2 = buildSnapshot(2, 1);
  const res2 = await syncCompactWalletStore(
    store,
    fvk,
    async (addrs) => addrs.map((a) => s2.map.get(a) ?? null),
    { privacyMode: 'fast' },
  );
  assert.equal(res2.discoveredNotes, 1);
  assert.equal(store.nextNfIndex, 1n);
  assert.equal(store.verifiedNfHorizon, 1n, 'M09: verifiedNfHorizon must remain committed across discovery');
  // Verify on a multi-page history (nfCount = 1,201 across pages 0..2) that discovering a new note
  // never rewinds to page 0 (strictly before the 600-nullifier trailing reorg lookback window)!
  {
    const sMulti = buildSnapshot(2, 1201);
    const mkFullNfPage = (seq, count) => {
      const p = new Uint8Array(NF_PAGE_LEN);
      const pv = new DataView(p.buffer);
      p.set(ascii.encode(NF_PAGE_MAGIC), PG_OFF_MAGIC);
      p[PG_OFF_VERSION] = PROTOCOL_VERSION;
      pv.setUint32(PG_OFF_POOL_ID, 0, true);
      pv.setBigUint64(PG_OFF_PAGE_SEQ, BigInt(seq), true);
      pv.setUint16(PG_OFF_COUNT, count, true);
      return p;
    };
    const nfP0 = deriveNfPagePdaSync(0, 0n).address;
    const nfP1 = deriveNfPagePdaSync(0, 1n).address;
    const nfP2 = deriveNfPagePdaSync(0, 2n).address;
    sMulti.map.set(nfP0, mkFullNfPage(0, 600));
    sMulti.map.set(nfP1, mkFullNfPage(1, 600));
    sMulti.map.set(nfP2, mkFullNfPage(2, 1));
    const multiStore = store.clone();
    multiStore.nextMemoIndex = 1n;
    multiStore.notes = multiStore.notes.slice(0, 1);
    multiStore.nextNfIndex = 1201n;
    multiStore.verifiedNfHorizon = 1201n;
    let historicalPage0Fetched = false;
    const resMulti = await syncCompactWalletStore(
      multiStore,
      fvk,
      async (addrs) => {
        if (addrs.includes(nfP0)) historicalPage0Fetched = true;
        return addrs.map((a) => sMulti.map.get(a) ?? null);
      },
      { privacyMode: 'fast' },
    );
    assert.equal(resMulti.discoveredNotes, 1);
    assert.equal(
      historicalPage0Fetched,
      false,
      'M09: verified horizon must prevent rewinding historical NullifierPage 0',
    );
    assert.equal(multiStore.verifiedNfHorizon, 1201n);
  }

  // M10 & Codex M03: ingesting a future NullifierPage past snapshot nfCount and rewinding must reverse the future spend mark!
  const futureNfPage = new Uint8Array(NF_PAGE_LEN);
  futureNfPage.set(ascii.encode(NF_PAGE_MAGIC), PG_OFF_MAGIC);
  futureNfPage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  new DataView(futureNfPage.buffer).setUint16(PG_OFF_COUNT, 2, true);
  futureNfPage.set(new Uint8Array(NF_PREFIX_LEN).fill(0xAA), NF_OFF_PREFIXES);
  futureNfPage.set(store.notes[1].nullifier.subarray(0, NF_PREFIX_LEN), NF_OFF_PREFIXES + NF_PREFIX_LEN);
  assert.equal(store.ingestNullifierPages([{ pageSeq: 0n, data: futureNfPage }]), 1);
  assert.equal(store.notes[1].spent, true);
  assert.equal(store.notes[1].spentNfIndex, 1n);
  assert.equal(store.nextNfIndex, 2n);
  store.verifiedNfHorizon = 0n;
  store.authenticateNotesWithFvk(fvk, s2.treeRaw, s2.roots);
  assert.equal(store.nextNfIndex, 1n, 'M10: over-advanced nextNfIndex must reconcile to treeHdr.nfCount');
  assert.equal(store.verifiedNfHorizon, 1n, 'M10: verifiedNfHorizon must cap at treeHdr.nfCount');
  assert.equal(store.notes[1].spent, false, 'Codex M03: rewind below spentNfIndex must clear future spend mark');
  assert.equal(store.notes[1].spentNfIndex, null);

  // L06: strict boolean parsing rejects string "false"
  const serialized = store.toJSON();
  for (const field of ['isDynamic', 'isRefund', 'spent', 'authenticated']) {
    const mutated = structuredClone(serialized);
    mutated.notes[0][field] = 'false';
    assert.throws(
      () => CompactWalletStore.fromJSON(mutated),
      /must be JSON booleans/,
      `L06: must reject string "${field}"`,
    );
  }

  // L08, L09 & Codex R4 M6 / Claude #1: canonical portable Mode 1 receipt JSON export/import + redacted util.inspect
  const receipt = exportSelectiveDisclosureProof(store.notes[1], fvk.spendPk);
  assert.equal(verifySelectiveDisclosureFieldConsistency(receipt), true);
  assert.equal(verifySelectiveDisclosureFieldConsistency({ ...receipt, slotInBundle: 4 }), false);
  assert.equal(verifySelectiveDisclosureFieldConsistency({ ...receipt, slotInBundle: -1 }), false);
  assert.equal(verifySelectiveDisclosureFieldConsistency({ ...receipt, slotInBundle: 1.5 }), false);
  const receiptInspect = inspect(receipt);
  const receiptJsonStr = serializeSelectiveDisclosureProof(receipt, store.poolId);
  const receiptParsed = JSON.parse(receiptJsonStr);
  assert.ok(receiptInspect.includes('[REDACTED]'), 'L09: util.inspect must redact Mode 1 receipt');
  assert.ok(!receiptJsonStr.includes('[REDACTED]'), 'M6: canonical Mode 1 JSON must NOT redact verifiable fields');
  assert.equal(receiptParsed.protocolVersion, PROTOCOL_VERSION);
  assert.equal(receiptParsed.poolId, store.poolId);
  assert.equal(receiptParsed.amount, amount.toString());
  const roundTripped = parseSelectiveDisclosureProofJson(receiptJsonStr);
  assert.equal(roundTripped.poolId, store.poolId);
  assert.equal(verifySelectiveDisclosureFieldConsistency(roundTripped.proof), true);
  assert.ok(inspect(roundTripped.proof).includes('[REDACTED]'), 'parsed receipt retains inspect redaction');
  assert.equal(receipt.tweak.byteLength, 32, 'L09: direct property access preserved');

  // L10: InspectedBearerNote redacts paymentIdDisplay and nullifierPda in inspect & JSON.stringify
  const bearerSecret = new Uint8Array(32).fill(0x88);
  const bearerPrep = prepareBearerNote({
    secret: bearerSecret,
    amount,
    mint,
    paymentId: 'INV-9988',
  });
  const bearerLeaf = computeDepositBundle(
    computeDepositUserPre(
      frFromBeBytesStrict(bearerPrep.stealthOwner),
      frFromBeBytesStrict(bearerPrep.blinding),
    ),
    assetId,
    amount,
    0n,
  );
  const bBn = new Uint8Array(BUNDLE_PAGE_LEN);
  bBn.set(ascii.encode(BUNDLE_MAGIC), PG_OFF_MAGIC);
  bBn[PG_OFF_VERSION] = PROTOCOL_VERSION;
  new DataView(bBn.buffer).setUint16(PG_OFF_COUNT, 1, true);
  bBn.set(frToBeBytes(bearerLeaf), BN_OFF_BUNDLES);

  const bMm = new Uint8Array(MEMO_PAGE_LEN);
  bMm.set(ascii.encode(MEMO_MAGIC), PG_OFF_MAGIC);
  bMm[PG_OFF_VERSION] = PROTOCOL_VERSION;
  new DataView(bMm.buffer).setUint16(PG_OFF_COUNT, 1, true);
  bMm.set(bearerPrep.memo106.subarray(0, 2), MM_OFF_VIEW_TAGS);
  bMm.set(bearerPrep.memo106.subarray(2, 34), MM_OFF_EPHEMERAL_PKS);
  bMm.set(bearerPrep.memo106.subarray(34, 34 + MEMO_CT_LEN), MM_OFF_CIPHERTEXTS);
  bMm.set(
    encodeMemoMeta({
      bundleIndex: 0,
      slotInBundle: 0,
      bundleKind: BUNDLE_KIND_DEPOSIT,
      flags: 0,
      reserved: 0,
      siblingIndex: MEMO_INDEX_NONE,
      kemIndex: MEMO_INDEX_NONE,
    }),
    MM_OFF_METAS,
  );
  const encodedBearer = encodeBearerNote({
    secret: bearerSecret,
    network: 'devnet',
    poolId: 0,
    bundleIndex: 0n,
    memoIndex: 0n,
  });
  const inspected = verifyBearerNoteFromAccounts({
    decoded: decodeBearerNote(encodedBearer),
    bundlePageRaw: bBn,
    memoPageRaw: bMm,
    nullifierPdaOwnedByProgram: false,
  });
  assert.equal(inspected.paymentIdDisplay, 'INV-9988');
  assert.ok(inspected.nullifierPda.length >= 32);
  const inspectedText = inspect(inspected);
  const inspectedJson = JSON.stringify(inspected);
  assert.ok(!inspectedText.includes('INV-9988'), 'L10: inspect must not expose paymentIdDisplay');
  assert.ok(!inspectedText.includes(inspected.nullifierPda), 'L10: inspect must not expose nullifierPda');
  assert.ok(!inspectedJson.includes('INV-9988'), 'L10: JSON must not expose paymentIdDisplay');
  assert.ok(!inspectedJson.includes(inspected.nullifierPda), 'L10: JSON must not expose nullifierPda');

  // L11: getInfo rejects {} / wrong cluster / malformed HTTP 200 JSON with INVALID_RESPONSE, accepts omitted rentSchedule
  const mkClient = (bodyText) =>
    new AudrenGatewayClient('https://gateway.example', {
      fetch: async () =>
        new Response(bodyText, { status: 200, headers: { 'content-type': 'application/json' } }),
    });
  await assert.rejects(
    () => mkClient('{}').getInfo('devnet'),
    (e) => e instanceof AudrenGatewayError && e.code === 'INVALID_RESPONSE',
  );
  await assert.rejects(
    () => mkClient('not-json').getInfo('devnet'),
    (e) => e instanceof AudrenGatewayError && e.code === 'INVALID_RESPONSE',
  );
  await assert.rejects(
    () =>
      mkClient(
        JSON.stringify({
          ok: true,
          configured: true,
          protocolVersion: PROTOCOL_VERSION,
          cluster: 'mainnet',
          relayerPubkey: mkPubkey(0x55),
          balanceSol: null,
        }),
      ).getInfo('devnet'),
    (e) => e instanceof AudrenGatewayError && e.code === 'INVALID_RESPONSE',
  );
  // Codex L06 & Codex R4 M4: getInfo enforces complete OpenAPI schema + valid 32-byte pubkeys
  const fullValidInfoPayload = {
    ok: true,
    spec: 'audren-gateway/v1',
    configured: true,
    protocolVersion: PROTOCOL_VERSION,
    cluster: 'devnet',
    programId: AUDREN_PROGRAM_ID,
    allowedPoolIds: [0],
    rootsPda: deriveRootsPdaSync(0).address,
    relayerPubkey: mkPubkey(0x55),
    feeOwner: mkPubkey(0x55),
    feeModel: 'hybrid',
    acceptedFeeMints: [WSOL_MINT],
    capabilities: ['auto-open-page', 'v1-tx', 'fee-quote'],
    auth: { mode: 'none', required: false, infoRequiresAuth: false },
    limits: {
      maxBodyBytes: 32768,
      maxTxOutflowLamports: '100000000',
      maxPriorityFeeLamports: '10000000',
      sponsoredPerIpPerHour: 10,
      sponsoredPerIpPerDay: 50,
      sponsoredCooldownSec: 5,
      selfPayPerIpPer10m: 60,
    },
    policy: {
      geoRestricted: false,
      screeningEnabled: false,
      allowPublicOnboardingSubsidy: true,
      allowMicroSubsidy: true,
      allowedTargetPrograms: null,
    },
    balanceSol: null,
  };
  await assert.rejects(
    () => mkClient(JSON.stringify({ ...fullValidInfoPayload, auth: {} })).getInfo('devnet'),
    (e) => e instanceof AudrenGatewayError && e.code === 'INVALID_RESPONSE',
    'Codex R5 L04: empty auth object must be rejected',
  );
  await assert.rejects(
    () => mkClient(JSON.stringify({ ...fullValidInfoPayload, limits: {} })).getInfo('devnet'),
    (e) => e instanceof AudrenGatewayError && e.code === 'INVALID_RESPONSE',
    'Codex R5 L04: empty limits object must be rejected',
  );
  await assert.rejects(
    () => mkClient(JSON.stringify({ ...fullValidInfoPayload, policy: {} })).getInfo('devnet'),
    (e) => e instanceof AudrenGatewayError && e.code === 'INVALID_RESPONSE',
    'Codex R5 L04: empty policy object must be rejected',
  );
  await assert.rejects(
    () => mkClient(JSON.stringify({ ...fullValidInfoPayload, configured: undefined })).getInfo('devnet'),
    (e) => e instanceof AudrenGatewayError && e.code === 'INVALID_RESPONSE',
  );
  await assert.rejects(
    () => mkClient(JSON.stringify({ ...fullValidInfoPayload, balanceSol: 1.5 })).getInfo('devnet'),
    (e) => e instanceof AudrenGatewayError && e.code === 'INVALID_RESPONSE',
  );
  await assert.rejects(
    () => mkClient(JSON.stringify({ ...fullValidInfoPayload, spec: undefined })).getInfo('devnet'),
    (e) => e instanceof AudrenGatewayError && e.code === 'INVALID_RESPONSE',
  );
  await assert.rejects(
    () => mkClient(JSON.stringify({ ...fullValidInfoPayload, relayerPubkey: '1' })).getInfo('devnet'),
    (e) => e instanceof AudrenGatewayError && e.code === 'INVALID_RESPONSE',
  );
  const validInfo = await mkClient(JSON.stringify(fullValidInfoPayload)).getInfo('devnet');
  assert.equal(validInfo.cluster, 'devnet');
  assert.equal(validInfo.configured, true);
  assert.equal(validInfo.balanceSol, null);
  assert.equal(validInfo.rentSchedule, undefined);
});

test('Round 4 SDK regressions: H1 memo-discovery rewind, L4 missing poolId, L5 lossless lamports, L6 chunk slots, M4 quote schema & M10 per-request proof on getInfo', async () => {
  // 1. Codex R4 H1: memo discovery rewinding nextNfIndex to verifiedNfHorizon MUST reverse spend marks at >= horizon
  const keys = deriveKeysFromSeed(new Uint8Array(32).fill(0x73), 0);
  const fvk = exportFullViewingKey(keys);
  const mint = base58Decode(WSOL_MINT);
  const assetId = deriveAssetId(mint);
  const amt = 250_000n;
  const ascii = new TextEncoder();

  const bnPage = new Uint8Array(BUNDLE_PAGE_LEN);
  bnPage.set(ascii.encode(BUNDLE_MAGIC), PG_OFF_MAGIC);
  bnPage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  new DataView(bnPage.buffer).setUint16(PG_OFF_COUNT, 2, true);

  const mmPage1 = new Uint8Array(MEMO_PAGE_LEN);
  mmPage1.set(ascii.encode(MEMO_MAGIC), PG_OFF_MAGIC);
  mmPage1[PG_OFF_VERSION] = PROTOCOL_VERSION;
  new DataView(mmPage1.buffer).setUint16(PG_OFF_COUNT, 1, true);

  const mmPage2 = new Uint8Array(MEMO_PAGE_LEN);
  mmPage2.set(ascii.encode(MEMO_MAGIC), PG_OFF_MAGIC);
  mmPage2[PG_OFF_VERSION] = PROTOCOL_VERSION;
  new DataView(mmPage2.buffer).setUint16(PG_OFF_COUNT, 2, true);

  const forest = new RedundantForest();
  for (let i = 0; i < 2; i++) {
    const epk = new Uint8Array(32).fill(0x20 + i);
    const memo = encryptSelfNoteMemo(fvk, amt, mint, null, epk);
    const up = computeDepositUserPre(
      frFromBeBytesStrict(memo.stealthOwner),
      frFromBeBytesStrict(memo.blinding),
    );
    const leafFr = computeDepositBundle(up, assetId, amt, BigInt(i));
    const leaf = frToBeBytes(leafFr);
    forest.append(leafFr);
    bnPage.set(leaf, BN_OFF_BUNDLES + i * 32);

    const metaBytes = encodeMemoMeta({
      bundleIndex: i,
      slotInBundle: 0,
      bundleKind: BUNDLE_KIND_DEPOSIT,
      flags: 0,
      reserved: 0,
      siblingIndex: MEMO_INDEX_NONE,
      kemIndex: MEMO_INDEX_NONE,
    });
    for (const page of i === 0 ? [mmPage1, mmPage2] : [mmPage2]) {
      page.set(memo.memoEntry.subarray(0, 2), MM_OFF_VIEW_TAGS + i * 2);
      page.set(memo.memoEntry.subarray(2, 34), MM_OFF_EPHEMERAL_PKS + i * 32);
      page.set(memo.memoEntry.subarray(34, 34 + MEMO_CT_LEN), MM_OFF_CIPHERTEXTS + i * MEMO_CT_LEN);
      page.set(metaBytes, MM_OFF_METAS + i * MEMO_META_LEN);
    }
  }

  const store = new CompactWalletStore(0, 0n);
  store.ingestBundlePages([{ pageSeq: 0n, data: bnPage }]);
  assert.equal(
    store.ingestMemoPages({
      fvk,
      memoPages: [{ pageSeq: 0n, data: mmPage1 }],
      bundlePages: [{ pageSeq: 0n, data: bnPage }],
      siblingPages: [],
      kemPages: [],
    }),
    1,
  );
  const nfPage = new Uint8Array(NF_PAGE_LEN);
  nfPage.set(ascii.encode(NF_PAGE_MAGIC), PG_OFF_MAGIC);
  nfPage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  new DataView(nfPage.buffer).setUint16(PG_OFF_COUNT, 1, true);
  nfPage.set(store.notes[0].nullifier.subarray(0, NF_PREFIX_LEN), NF_OFF_PREFIXES);
  assert.equal(store.ingestNullifierPages([{ pageSeq: 0n, data: nfPage }]), 1);
  assert.equal(store.notes[0].spent, true);
  assert.equal(store.notes[0].spentNfIndex, 0n);
  assert.equal(store.nextNfIndex, 1n);

  // Discovering deposit 1 rewinds nextNfIndex -> 0n and MUST clear spent/spentNfIndex
  assert.equal(
    store.ingestMemoPages({
      fvk,
      memoPages: [{ pageSeq: 0n, data: mmPage2 }],
      bundlePages: [{ pageSeq: 0n, data: bnPage }],
      siblingPages: [],
      kemPages: [],
    }),
    1,
  );
  assert.equal(store.nextNfIndex, 0n);
  assert.equal(store.notes[0].spent, false);
  assert.equal(store.notes[0].spentNfIndex, null);
  const roundTripped = CompactWalletStore.fromJSON(store.toJsonString());
  assert.equal(roundTripped.notes.length, 2);
  assert.equal(roundTripped.nextNfIndex, 0n);

  // 2. Codex R4 L4: missing poolId must fail closed instead of defaulting to pool 0
  const emptyPool7 = new CompactWalletStore(7, 0n).toJSON();
  delete emptyPool7.poolId;
  assert.throws(() => CompactWalletStore.fromJSON(emptyPool7), /poolId/i);

  // 3. Codex R4 L5 & L6: lossless lamports > MAX_SAFE_INTEGER + divergent multi-chunk slots -> contextSlot: null
  let chunkCall = 0;
  const addrs101 = Array.from({ length: 101 }, (_, idx) =>
    base58Encode(new Uint8Array(32).fill((idx % 250) + 1)),
  );
  const rpcRes = await fetchMultipleAccountsRpc('https://rpc.test', addrs101, {
    fetchImpl: async () => {
      chunkCall++;
      if (chunkCall === 1) {
        const items = Array.from({ length: 100 }, (_, i) =>
          i === 0
            ? `{"data":["","base64"],"owner":"11111111111111111111111111111111","lamports":9007199254740993}`
            : 'null',
        );
        return new Response(
          `{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":500},"value":[${items.join(',')}]}}`,
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response(
        `{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":503},"value":[null]}}`,
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    },
  });
  assert.equal(rpcRes.accounts[0]?.lamports, 9007199254740993n, 'L5: lamports > MAX_SAFE_INTEGER preserved losslessly');
  assert.equal(rpcRes.contextSlot, null, 'L6: mixed chunk slots must report null common contextSlot');
  assert.deepEqual(rpcRes.chunkSlots, [500n, 503n]);

  // 4. Codex R4 M4 & M10: getFeeQuote rejects missing validUntilUnix/feeDecimals; per-request holdingsProof sent on getInfo
  let observedInfoProof = null;
  const infoPayload = {
    ok: true,
    spec: 'audren-gateway/v1',
    configured: true,
    protocolVersion: PROTOCOL_VERSION,
    cluster: 'devnet',
    programId: AUDREN_PROGRAM_ID,
    allowedPoolIds: [0],
    rootsPda: deriveRootsPdaSync(0).address,
    relayerPubkey: WSOL_MINT,
    feeOwner: WSOL_MINT,
    feeModel: 'hybrid',
    acceptedFeeMints: [WSOL_MINT],
    capabilities: ['fee-quote', 'v1-tx', 'auto-open-page'],
    auth: { mode: 'none', required: false, infoRequiresAuth: false },
    limits: {
      maxBodyBytes: 32768,
      maxTxOutflowLamports: '100000000',
      maxPriorityFeeLamports: '10000000',
      sponsoredPerIpPerHour: 10,
      sponsoredPerIpPerDay: 50,
      sponsoredCooldownSec: 5,
      selfPayPerIpPer10m: 60,
    },
    policy: {
      geoRestricted: false,
      screeningEnabled: false,
      allowPublicOnboardingSubsidy: true,
      allowMicroSubsidy: true,
      allowedTargetPrograms: null,
    },
    balanceSol: null,
  };
  const fakeProofObj = {
    schema: 'audren-balance-proof/v2',
    programId: AUDREN_PROGRAM_ID,
    poolId: 0,
    vkId: 0,
    mint: WSOL_MINT,
    minThreshold: '1000',
    verifierDomain: 'gw.test',
    challengeHex: '11'.repeat(32),
    expiresAtUnix: 0,
    proofs: [
      {
        subThreshold: '1000',
        aGlobalHex: '22'.repeat(48),
        sha256RootHex: '33'.repeat(32),
        rootRingKind: 0,
        rootRingIdx: 0,
        nullifiersHex: ['33'.repeat(32), '00'.repeat(32)],
        outCommitmentsHex: ['00'.repeat(32), '00'.repeat(32), '00'.repeat(32)],
        bInnerHex: '00'.repeat(32),
        proofHex: 'aa'.repeat(192),
      },
    ],
  };
  const fakeDefaultHdr = Buffer.from(JSON.stringify(fakeProofObj)).toString('base64url');
  const fakeExplicitHdr = Buffer.from(
    JSON.stringify({ ...fakeProofObj, challengeHex: '44'.repeat(32) }),
  ).toString('base64url');
  const m10Client = new AudrenGatewayClient('https://gw.test', {
    holdingsProof: fakeDefaultHdr,
    fetch: async (url, init) => {
      const hdrs = new Headers(init?.headers);
      if (String(url).includes('/v1/info')) {
        observedInfoProof = hdrs.get('x-audren-holdings-proof');
        return new Response(JSON.stringify(infoPayload), { status: 200 });
      }
      return new Response(
        JSON.stringify({
          ok: true,
          cluster: 'devnet',
          op: 'transfer',
          relayerPubkey: WSOL_MINT,
          feeOwner: WSOL_MINT,
          billingMode: 'sponsored',
          feeSide: 'shielded_cm2',
          feeMint: WSOL_MINT,
          feeTokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
          feeRecipient: null,
          feeShieldedAddress: null,
          feeRecipientExists: false,
          needsFeeAtaSetup: false,
          relayerFee: '0',
          minFlatFeeUnits: '0',
          feeBps: 0,
          maxFeeBps: null,
          estimatedRelayCostLamports: '1000',
          estimatedRelayCostUsd: null,
          reason: 'ok',
        }),
        { status: 200 },
      );
    },
  });
  await m10Client.getInfo('devnet');
  assert.equal(observedInfoProof, null, 'M10: constructor default holdingsProof remains omitted on passive getInfo');
  await m10Client.getInfo('devnet', { holdingsProof: fakeExplicitHdr });
  assert.equal(observedInfoProof, fakeExplicitHdr, 'M10: explicit per-request holdingsProof sent on getInfo');
  await assert.rejects(
    () => m10Client.getFeeQuote({ op: 'transfer' }),
    (e) => e instanceof AudrenGatewayError && e.code === 'INVALID_FEE_QUOTE',
    'M4: missing feeDecimals/validUntilUnix must be rejected',
  );
});

test('Round 5 regression invariants: M01 spent rewind unspendable, M08 Node Buffer isolation, M09 planner deficit, L01 escaped/malformed lamports, L02 Mode 1 0x rejection', async () => {
  const keys = deriveKeysFromSeed(new Uint8Array(32).fill(0x61));
  const fvk = exportFullViewingKey(keys);
  const mint = new Uint8Array(32).fill(0x52);
  const assetId = deriveAssetId(mint);
  const ascii = new TextEncoder();

  // Build 2 deposit bundles + memos
  const bnBuf = Buffer.alloc(BUNDLE_PAGE_LEN);
  bnBuf.set(ascii.encode(BUNDLE_MAGIC), PG_OFF_MAGIC);
  bnBuf[PG_OFF_VERSION] = PROTOCOL_VERSION;
  bnBuf.writeUInt16LE(2, PG_OFF_COUNT);

  const mm1 = new Uint8Array(MEMO_PAGE_LEN);
  mm1.set(ascii.encode(MEMO_MAGIC), PG_OFF_MAGIC);
  mm1[PG_OFF_VERSION] = PROTOCOL_VERSION;
  new DataView(mm1.buffer).setUint16(PG_OFF_COUNT, 1, true);

  const mm2 = new Uint8Array(MEMO_PAGE_LEN);
  mm2.set(ascii.encode(MEMO_MAGIC), PG_OFF_MAGIC);
  mm2[PG_OFF_VERSION] = PROTOCOL_VERSION;
  new DataView(mm2.buffer).setUint16(PG_OFF_COUNT, 2, true);

  const leaves = [];
  for (let i = 0; i < 2; i++) {
    const enc = encryptSelfNoteMemo(fvk, 250_000n, mint, null, new Uint8Array(32).fill(0x80 + i));
    const leafFr = computeDepositBundle(
      computeDepositUserPre(frFromBeBytesStrict(enc.stealthOwner), frFromBeBytesStrict(enc.blinding)),
      assetId,
      250_000n,
      BigInt(i),
    );
    const leaf = frToBeBytes(leafFr);
    leaves.push(leaf);
    bnBuf.set(leaf, BN_OFF_BUNDLES + i * 32);
    const meta = encodeMemoMeta({
      bundleIndex: i,
      siblingIndex: MEMO_INDEX_NONE,
      kemIndex: MEMO_INDEX_NONE,
      slotInBundle: 0,
      bundleKind: BUNDLE_KIND_DEPOSIT,
      flags: 0,
    });
    const setMemo = (page) => {
      page.set(enc.memoEntry.subarray(0, 2), MM_OFF_VIEW_TAGS + i * 2);
      page.set(enc.memoEntry.subarray(2, 34), MM_OFF_EPHEMERAL_PKS + i * 32);
      page.set(enc.memoEntry.subarray(34, 106), MM_OFF_CIPHERTEXTS + i * MEMO_CT_LEN);
      page.set(meta, MM_OFF_METAS + i * MEMO_META_LEN);
    };
    setMemo(mm2);
    if (i === 0) setMemo(mm1);
  }

  // Codex R5 M08: Node Buffer reuse after ingestBundlePages + clone MUST NOT corrupt retained frontier leaves!
  const bufStore = new CompactWalletStore(0, 0n);
  bufStore.ingestBundlePages([{ pageSeq: 0n, data: bnBuf }]);
  const clonedStore = bufStore.clone();
  const origLeaf0Hex = Buffer.from(bufStore.frontierBundles[0]).toString('hex');
  bnBuf.fill(0);
  assert.equal(Buffer.from(bufStore.frontierBundles[0]).toString('hex'), origLeaf0Hex, 'M08: store leaf unaffected by caller Buffer.fill(0)');
  assert.equal(Buffer.from(clonedStore.frontierBundles[0]).toString('hex'), origLeaf0Hex, 'M08: cloned store leaf unaffected by caller Buffer.fill(0)');

  // Restore bnBuf bytes for M01 test
  bnBuf.set(ascii.encode(BUNDLE_MAGIC), PG_OFF_MAGIC);
  bnBuf[PG_OFF_VERSION] = PROTOCOL_VERSION;
  bnBuf.writeUInt16LE(2, PG_OFF_COUNT);
  bnBuf.set(leaves[0], BN_OFF_BUNDLES);
  bnBuf.set(leaves[1], BN_OFF_BUNDLES + 32);

  // Codex R5 M01: Spent authenticated note MUST NOT reappear in unspentNotes()/balances() on memo-discovery rewind!
  const m1Store = new CompactWalletStore(0, 0n);
  m1Store.ingestBundlePages([{ pageSeq: 0n, data: bnBuf }], 1n);
  m1Store.ingestMemoPages({
    fvk,
    memoPages: [{ pageSeq: 0n, data: mm1 }],
    bundlePages: [{ pageSeq: 0n, data: bnBuf }],
    siblingPages: [],
    kemPages: [],
    maxMemoIndex: 1n,
  });
  m1Store.notes[0].authenticated = true;
  m1Store.verifiedNfHorizon = 1n;
  m1Store.nextNfIndex = 1n;
  assert.equal(m1Store.unspentNotes().length, 1);

  const nfPage = new Uint8Array(NF_PAGE_LEN);
  nfPage.set(ascii.encode(NF_PAGE_MAGIC), PG_OFF_MAGIC);
  nfPage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  new DataView(nfPage.buffer).setUint16(PG_OFF_COUNT, 2, true);
  nfPage.set(new Uint8Array(NF_PREFIX_LEN).fill(0xAA), NF_OFF_PREFIXES);
  nfPage.set(m1Store.notes[0].nullifier.subarray(0, NF_PREFIX_LEN), NF_OFF_PREFIXES + NF_PREFIX_LEN);
  assert.equal(m1Store.ingestNullifierPages([{ pageSeq: 0n, data: nfPage }]), 1);
  assert.equal(m1Store.unspentNotes().length, 0);

  m1Store.ingestBundlePages([{ pageSeq: 0n, data: bnBuf }]);
  assert.equal(
    m1Store.ingestMemoPages({
      fvk,
      memoPages: [{ pageSeq: 0n, data: mm2 }],
      bundlePages: [{ pageSeq: 0n, data: bnBuf }],
      siblingPages: [],
      kemPages: [],
    }),
    1,
  );
  assert.equal(m1Store.nextNfIndex, 1n);
  assert.equal(m1Store.notes[0].authenticated, false, 'M01: rewound spent note must be de-authenticated');
  assert.equal(m1Store.unspentNotes().length, 0, 'M01: spent note must not reappear in spendable balance');
  assert.equal(m1Store.balances().size, 0);
  const reloadedM1 = CompactWalletStore.fromJSON(m1Store.toJsonString());
  assert.equal(reloadedM1.unspentNotes().length, 0, 'M01: spent note must remain unspendable across JSON reload');

  // Codex R5 M09: Planner deficit accounts for highest attainable net spendable after merge fees
  const mkNote = (bi, amt) => ({
    poolId: 0,
    bundleIndex: BigInt(bi),
    slotInBundle: 0,
    bundleKind: BUNDLE_KIND_DEPOSIT,
    memoIndex: BigInt(bi),
    mint,
    amount: BigInt(amt),
    tweak: new Uint8Array(32).fill(1),
    blinding: new Uint8Array(32).fill(2),
    stealthOwner: new Uint8Array(32).fill(3),
    commitment: new Uint8Array(32).fill(4),
    bundleLeaf: new Uint8Array(32).fill(5),
    nullifier: new Uint8Array(32).fill(10 + bi),
    sibA: new Uint8Array(32),
    sibB: new Uint8Array(32),
    sibC: new Uint8Array(32),
    producerNf0: new Uint8Array(32),
    execOtherOutAmount: 0n,
    execOtherRfdAmount: 0n,
    paymentId: new Uint8Array(14),
    isDynamic: false,
    isRefund: false,
    spent: false,
    spentNfIndex: null,
    authenticated: true,
    frozenIntraSiblings: null,
  });
  const m09Notes = [mkNote(0, 8), mkNote(1, 8), mkNote(2, 1), mkNote(3, 1), mkNote(4, 1)];
  assert.equal(
    planMultiNoteSpend(m09Notes, 16n, { strategy: 'economy', consolidationFeePerTx: 2n }).status,
    'ready',
  );
  const p17 = planMultiNoteSpend(m09Notes, 17n, { strategy: 'economy', consolidationFeePerTx: 2n });
  assert.equal(p17.status, 'insufficient_balance');
  assert.equal(p17.deficit, 1n, 'M09: target 17 vs max attainable 16 -> deficit 1');
  const p20 = planMultiNoteSpend(m09Notes, 20n, { strategy: 'economy', consolidationFeePerTx: 2n });
  assert.equal(p20.status, 'insufficient_balance');
  assert.equal(p20.deficit, 4n, 'M09: target 20 vs max attainable 16 -> deficit 4');

  // Codex R5 L01: Escaped "lamp\u006frts" key preserved losslessly; invalid 0007 and float 1.00000000000000001 rejected
  const escapedRes = await fetchMultipleAccountsRpc('https://rpc.test', [WSOL_MINT], {
    fetchImpl: async () =>
      new Response(
        `{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":1},"value":[{"data":["","base64"],"owner":"11111111111111111111111111111111","lamp\\u006frts":9007199254740993}]}}`,
        { status: 200 },
      ),
  });
  assert.equal(escapedRes.accounts[0]?.lamports, 9007199254740993n, 'L01: escaped lamports key preserved losslessly');
  await assert.rejects(
    () =>
      fetchMultipleAccountsRpc('https://rpc.test', [WSOL_MINT], {
        fetchImpl: async () =>
          new Response(
            `{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":1},"value":[{"data":["","base64"],"owner":"11111111111111111111111111111111","lamports":0007}]}}`,
            { status: 200 },
          ),
      }),
    'L01: invalid JSON literal 0007 must be rejected',
  );
  await assert.rejects(
    () =>
      fetchMultipleAccountsRpc('https://rpc.test', [WSOL_MINT], {
        fetchImpl: async () =>
          new Response(
            `{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":1},"value":[{"data":["","base64"],"owner":"11111111111111111111111111111111","lamports":1.00000000000000001}]}}`,
            { status: 200 },
          ),
      }),
    'L01: non-integer lamports float 1.00000000000000001 must be rejected',
  );

  // Codex R5 L02: Canonical Mode 1 receipt parser rejects 0x-prefixed tweakHex identically to Rust
  const m1Receipt = exportSelectiveDisclosureProof(m1Store.notes[0], fvk.spendPk);
  const m1Json = serializeSelectiveDisclosureProof(m1Receipt, 0);
  assert.throws(
    () => parseSelectiveDisclosureProofJson(m1Json.replace('"tweakHex": "', '"tweakHex": "0x')),
    /tweakHex/,
    'L02: 0x-prefixed tweakHex must be rejected',
  );
});

test('Round 6 regression invariants: M1 stale horizon rejection, M7 Buffer isolation, L2 OpenAPI getInfo bounds, L4 strict Mode 1 JSON tokens/dups, L8 missing/overflow lamports', async () => {
  const keys = deriveKeysFromSeed(new Uint8Array(32).fill(0x71));
  const fvk = exportFullViewingKey(keys);
  const mint = new Uint8Array(32).fill(0x62);
  const assetId = deriveAssetId(mint);
  const ascii = new TextEncoder();

  const bnBuf = Buffer.alloc(BUNDLE_PAGE_LEN);
  bnBuf.set(ascii.encode(BUNDLE_MAGIC), PG_OFF_MAGIC);
  bnBuf[PG_OFF_VERSION] = PROTOCOL_VERSION;
  bnBuf.writeUInt16LE(1, PG_OFF_COUNT);
  const mmBuf = Buffer.alloc(MEMO_PAGE_LEN);
  mmBuf.set(ascii.encode(MEMO_MAGIC), PG_OFF_MAGIC);
  mmBuf[PG_OFF_VERSION] = PROTOCOL_VERSION;
  mmBuf.writeUInt16LE(1, PG_OFF_COUNT);

  const enc = encryptSelfNoteMemo(fvk, 250_000n, mint, null, new Uint8Array(32).fill(0x91));
  const leafFr = computeDepositBundle(
    computeDepositUserPre(frFromBeBytesStrict(enc.stealthOwner), frFromBeBytesStrict(enc.blinding)),
    assetId,
    250_000n,
    0n,
  );
  const leaf = frToBeBytes(leafFr);
  bnBuf.set(leaf, BN_OFF_BUNDLES);
  const meta = encodeMemoMeta({
    bundleIndex: 0,
    siblingIndex: MEMO_INDEX_NONE,
    kemIndex: MEMO_INDEX_NONE,
    slotInBundle: 0,
    bundleKind: BUNDLE_KIND_DEPOSIT,
    flags: 0,
  });
  mmBuf.set(enc.memoEntry.subarray(0, 2), MM_OFF_VIEW_TAGS);
  mmBuf.set(enc.memoEntry.subarray(2, 34), MM_OFF_EPHEMERAL_PKS);
  mmBuf.set(enc.memoEntry.subarray(34, 106), MM_OFF_CIPHERTEXTS);
  mmBuf.set(meta, MM_OFF_METAS);

  const peaks1 = new Array(52).fill(0n);
  peaks1[0] = leafFr;
  const aGlobal1 = computeAGlobalCompressed(peaks1);

  const makeTreeRaw = (nfCount) => {
    const t = Buffer.alloc(TREE_STATE_LEN);
    t.set(ascii.encode(TREE_MAGIC), 0);
    t[TR_OFF_VERSION] = PROTOCOL_VERSION;
    t.writeBigUInt64LE(1n, TR_OFF_NEXT_BUNDLE);
    t.writeBigUInt64LE(1n, TR_OFF_NEXT_MEMO);
    t.writeBigUInt64LE(nfCount, TR_OFF_NF_COUNT);
    t.writeBigUInt64LE(1n, TR_OFF_STABLE_BUNDLE_INDEX);
    t[TR_OFF_DIGITS] = 1;
    t[TR_OFF_STABLE_DIGITS] = 1;
    t.set(leaf, TR_OFF_LIVE_PEAKS);
    t.set(leaf, TR_OFF_STABLE_PEAKS);
    return t;
  };
  const rootsRaw = Buffer.alloc(ROOT_HISTORY_LEN);
  rootsRaw.set(ascii.encode(ROOTS_MAGIC), 0);
  rootsRaw[RT_OFF_VERSION] = PROTOCOL_VERSION;
  rootsRaw.writeUInt16LE(1, RT_OFF_SLOT_COUNT);
  rootsRaw.writeUInt16LE(1, RT_OFF_EPOCH_COUNT);
  rootsRaw.writeBigUInt64LE(100n, RT_OFF_LATEST_SLOT);
  rootsRaw.writeBigUInt64LE(1n, RT_OFF_STABLE_EPOCH_ID);
  rootsRaw.writeBigUInt64LE(64n, RT_OFF_STABLE_SLOT);
  rootsRaw.writeBigUInt64LE(32n, RT_OFF_EPOCH_INTERVAL);
  rootsRaw.set(aGlobal1, RT_OFF_SLOT_RING);
  rootsRaw.writeBigUInt64LE(100n, RT_OFF_SLOT_RING + 48);
  rootsRaw.set(aGlobal1, RT_OFF_EPOCH_RING);
  rootsRaw.writeBigUInt64LE(64n, RT_OFF_EPOCH_RING + 80);

  // M7: Clearing caller-owned Node Buffer after decodeGlobalRootHistory MUST NOT zero aGlobal
  const rootsDecoded = decodeGlobalRootHistory(rootsRaw);
  rootsRaw.fill(0);
  assert.deepEqual(rootsDecoded.slotRing[0].aGlobal, aGlobal1, 'M7: decodeGlobalRootHistory must own its bytes');

  const store = new CompactWalletStore(0);
  store.ingestBundlePages([{ pageSeq: 0, data: bnBuf }]);
  store.ingestMemoPages({
    fvk,
    memoPages: [{ pageSeq: 0, data: mmBuf }],
    bundlePages: [{ pageSeq: 0, data: bnBuf }],
    siblingPages: [],
    kemPages: [],
  });
  const nfBuf = Buffer.alloc(NF_PAGE_LEN);
  nfBuf.set(ascii.encode(NF_PAGE_MAGIC), PG_OFF_MAGIC);
  nfBuf[PG_OFF_VERSION] = PROTOCOL_VERSION;
  nfBuf.writeUInt16LE(1, PG_OFF_COUNT);
  nfBuf.set(store.notes[0].nullifier.subarray(0, NF_PREFIX_LEN), NF_OFF_PREFIXES);
  store.ingestNullifierPages([{ pageSeq: 0, data: nfBuf }]);
  store.authenticateNotesWithFvk(fvk, makeTreeRaw(1n), rootsDecoded);
  assert.equal(store.verifiedNfHorizon, 1n);
  assert.equal(store.unspentNotes().length, 0);

  // M1: Calling authenticateNotesWithFvk with earlier nfCount=0 MUST throw and keep note spent
  const reloaded = CompactWalletStore.fromJSON(store.toJsonString());
  assert.throws(
    () => reloaded.authenticateNotesWithFvk(fvk, makeTreeRaw(0n), rootsDecoded),
    /verifiedNfHorizon/,
    'M1: authenticateNotesWithFvk must reject snapshot below verifiedNfHorizon',
  );
  assert.equal(reloaded.verifiedNfHorizon, 1n);
  assert.equal(reloaded.unspentNotes().length, 0);

  // M7: exportSelectiveDisclosureProof must isolate caller-owned Node Buffer recipientSpendPk
  const spendPkBuf = Buffer.from(fvk.spendPk);
  const receipt = exportSelectiveDisclosureProof(store.notes[0], spendPkBuf);
  spendPkBuf.fill(0);
  assert.equal(verifySelectiveDisclosureFieldConsistency(receipt), true, 'M7: exported receipt must own its bytes');

  // L4: parseSelectiveDisclosureProofJson rejects float poolId 0.0 and duplicate keys
  const canonJson = serializeSelectiveDisclosureProof(receipt, 0);
  assert.throws(
    () => parseSelectiveDisclosureProofJson(canonJson.replace('"poolId": 0', '"poolId": 0.0')),
    /integer token/,
    'L4: poolId 0.0 must be rejected',
  );
  assert.throws(
    () => parseSelectiveDisclosureProofJson(canonJson.replace('"poolId": 0', '"poolId": 1,\n  "poolId": 0')),
    /duplicate field/,
    'L4: duplicate poolId field must be rejected',
  );

  // L8: Missing lamports on existing account & u64::MAX + 1 rejected while null account preserved
  const nullOk = await fetchMultipleAccountsRpc('https://rpc.test', [WSOL_MINT], {
    fetchImpl: async () =>
      new Response(`{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":1},"value":[null]}}`, { status: 200 }),
  });
  assert.equal(nullOk.accounts[0], null);
  await assert.rejects(
    () =>
      fetchMultipleAccountsRpc('https://rpc.test', [WSOL_MINT], {
        fetchImpl: async () =>
          new Response(
            `{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":1},"value":[{"data":["","base64"],"owner":"11111111111111111111111111111111"}]}}`,
            { status: 200 },
          ),
      }),
    /Missing or malformed lamports/,
    'L8: omitted lamports on non-null account must throw',
  );
  await assert.rejects(
    () =>
      fetchMultipleAccountsRpc('https://rpc.test', [WSOL_MINT], {
        fetchImpl: async () =>
          new Response(
            `{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":1},"value":[{"data":["","base64"],"owner":"11111111111111111111111111111111","lamports":18446744073709551616}]}}`,
            { status: 200 },
          ),
      }),
    /Out-of-range u64 lamports/,
    'L8: u64::MAX + 1 lamports must throw',
  );

  // L2: getInfo() strictly validates optional OpenAPI fields when present
  const validInfoBase = {
    spec: 'audren-gateway/v1',
    configured: true,
    protocolVersion: PROTOCOL_VERSION,
    cluster: 'devnet',
    programId: AUDREN_PROGRAM_ID,
    allowedPoolIds: [0],
    rootsPda: deriveRootsPdaSync(0, AUDREN_PROGRAM_ID).address,
    relayerPubkey: WSOL_MINT,
    feeOwner: WSOL_MINT,
    feeModel: 'free',
    acceptedFeeMints: [WSOL_MINT],
    capabilities: ['fee-quote'],
    balanceSol: null,
    auth: { mode: 'none', required: false, infoRequiresAuth: false },
    limits: {
      maxBodyBytes: 32768,
      maxTxOutflowLamports: '100000000',
      maxPriorityFeeLamports: '100000',
      sponsoredPerIpPerHour: 40,
      sponsoredPerIpPerDay: 150,
      sponsoredCooldownSec: 2,
      selfPayPerIpPer10m: 40,
    },
    policy: {
      geoRestricted: false,
      screeningEnabled: false,
      allowPublicOnboardingSubsidy: true,
      allowMicroSubsidy: false,
      allowedTargetPrograms: null,
    },
  };
  for (const [label, mutated] of [
    ['rootHistory: {}', { ...validInfoBase, rootHistory: {} }],
    ['escrowShards: [16]', { ...validInfoBase, escrowShards: [16] }],
    ['lowBalance: "false"', { ...validInfoBase, lowBalance: 'false' }],
    [
      'holdingsGate.maxSubProofs: 9',
      {
        ...validInfoBase,
        policy: {
          ...validInfoBase.policy,
          holdingsGate: {
            mode: 'sponsor_if_proven',
            mint: WSOL_MINT,
            minThreshold: '1000',
            verifierDomain: 'gateway.audren.xyz',
            poolId: 0,
            requireExpiry: true,
            challengeBucketSec: 3600,
            grantFeeExempt: true,
            tierLabel: 'vip',
            maxSubProofs: 9,
          },
        },
      },
    ],
  ]) {
    const cli = new AudrenGatewayClient('https://gw.test', {
      fetch: async () => new Response(JSON.stringify(mutated), { status: 200 }),
    });
    await assert.rejects(
      () => cli.getInfo('devnet'),
      (e) => e instanceof AudrenGatewayError && e.code === 'INVALID_RESPONSE',
      `L2: invalid optional field ${label} must be rejected`,
    );
  }
});

test('Round 7 regression invariants: #7 malformed RPC rows, #9/#10/#27 owned byte copies, #11 Mode 3 strict lossless JSON, #26 ctx_hash bounds, #28 capabilities enum', async () => {
  const {
    AudrenBalanceProofError,
    AudrenGatewayClient,
    AudrenGatewayError,
    AUDREN_PROGRAM_ID,
    PROTOCOL_VERSION,
    WSOL_MINT,
    base58Decode,
    compileV1Message,
    computeBalanceProofCtxHash,
    decodeBalanceProofHeader,
    deriveKeysFromSeed,
    deriveRootsPdaSync,
    fetchMultipleAccountsRpc,
    parseAudrenShortAddress,
    prepareBearerNote,
    resolveCompactAudrenAddress,
    verifyThresholdBalanceProofCrypto,
  } = await import('../dist/index.js');

  // #7: Malformed non-null RPC rows (false, 0, "") MUST throw instead of returning null
  for (const badRow of ['false', '0', '""', '[]']) {
    await assert.rejects(
      () =>
        fetchMultipleAccountsRpc('https://rpc.test', [WSOL_MINT], {
          fetchImpl: async () =>
            new Response(`{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":1},"value":[${badRow}]}}`, {
              status: 200,
            }),
        }),
      /Malformed non-null account row/,
      `#7: malformed RPC row ${badRow} must throw`,
    );
  }

  // #9: resolveCompactAudrenAddress copies spendPk and Node Buffer xwingPk into owned Uint8Arrays
  const keys = deriveKeysFromSeed(new Uint8Array(32).fill(0x5a));
  const compact = parseAudrenShortAddress(keys.shortAddress);
  const spendPkCopy = new Uint8Array(compact.spendPk);
  const xwingBuf = Buffer.from(keys.xwingPk);
  const resolved = resolveCompactAudrenAddress(compact, xwingBuf);
  compact.spendPk.fill(0);
  xwingBuf.fill(0);
  assert.deepEqual(resolved.spendPk, spendPkCopy, '#9: spendPk must be owned copy');
  assert.deepEqual(resolved.xwingPk, keys.xwingPk, '#9: xwingPk must be owned copy (isolated from Node Buffer)');

  // #10: prepareBearerNote isolates mint from caller Buffer mutation (both field and JSON summary)
  const mintBuf = Buffer.from(base58Decode(WSOL_MINT));
  const bearer = prepareBearerNote({ secret: new Uint8Array(32).fill(0x5b), amount: 500_000n, mint: mintBuf });
  mintBuf.fill(0xff);
  assert.deepEqual(bearer.mint, base58Decode(WSOL_MINT), '#10: bearer.mint must survive caller Buffer mutation');
  assert.equal(JSON.parse(JSON.stringify(bearer)).mint, WSOL_MINT, '#10: bearer JSON mint must stay WSOL');

  // #27: compileV1Message returns owned copies of signerPubkeys
  const payerBuf = Buffer.from(new Uint8Array(32).fill(0x33));
  const progBytes = new Uint8Array(32).fill(0x44);
  const compiled = compileV1Message({
    feePayer: payerBuf,
    recentBlockhash: new Uint8Array(32).fill(0x55),
    instructions: [{ programId: progBytes, accounts: [], data: new Uint8Array([1]) }],
    config: { computeUnitLimit: 200_000 },
  });
  payerBuf.fill(0x99);
  assert.deepEqual(compiled.signerPubkeys[0], new Uint8Array(32).fill(0x33), '#27: signerPubkeys must be owned copy');

  // #11: Mode 3 header decoding preserves exact u64 > 2^53 and rejects float/exponent/unsafe numbers
  const b64url = (s) => Buffer.from(s, 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  const fullSubProofJson = (subThr) =>
    `{"subThreshold":${subThr},"aGlobalHex":"${'bb'.repeat(48)}","sha256RootHex":"${'cc'.repeat(32)}","rootRingKind":0,"rootRingIdx":0,"nullifiersHex":["${'11'.repeat(32)}","${'00'.repeat(32)}"],"outCommitmentsHex":["${'00'.repeat(32)}","${'00'.repeat(32)}","${'00'.repeat(32)}"],"bInnerHex":"${'00'.repeat(32)}","proofHex":"${'aa'.repeat(192)}"}`;
  const exactHdr = b64url(
    `{"schema":"audren-balance-proof/v2","programId":"${AUDREN_PROGRAM_ID}","poolId":0,"vkId":0,"mint":"${WSOL_MINT}","minThreshold":9007199254740993,"verifierDomain":"example.com","challengeHex":"${'22'.repeat(32)}","expiresAtUnix":0,"proofs":[${fullSubProofJson('9007199254740993')}]}`,
  );
  const decodedExact = decodeBalanceProofHeader(exactHdr);
  assert.equal(decodedExact.minThreshold, '9007199254740993', '#11: unquoted u64 > 2^53 preserved losslessly');
  assert.equal(decodedExact.proofs[0].subThreshold, '9007199254740993');
  const floatHdr = b64url(
    `{"schema":"audren-balance-proof/v2","programId":"${AUDREN_PROGRAM_ID}","poolId":0,"vkId":0,"mint":"${WSOL_MINT}","minThreshold":10000000.0,"verifierDomain":"example.com","challengeHex":"${'22'.repeat(32)}","expiresAtUnix":0,"proofs":[]}`,
  );
  assert.throws(
    () => decodeBalanceProofHeader(floatHdr),
    (e) => e instanceof AudrenBalanceProofError && e.code === 'INVALID_FORMAT',
    '#11: fractional threshold 10000000.0 must be rejected',
  );
  assert.throws(
    () =>
      verifyThresholdBalanceProofCrypto(
        {
          schema: 'audren-balance-proof/v2',
          vkId: 0,
          programId: AUDREN_PROGRAM_ID,
          poolId: 0,
          mint: WSOL_MINT,
          minThreshold: 9007199254740992 + 1000, // unsafe number
          verifierDomain: 'test.example',
          challengeHex: '11'.repeat(32),
          expiresAtUnix: 0,
          proofs: [],
        },
        { mint: WSOL_MINT, minThreshold: 1n, verifierDomain: 'test.example', challenge: new Uint8Array(32).fill(0x11) },
      ),
    (e) => e instanceof AudrenBalanceProofError && e.code === 'INVALID_FORMAT',
    '#11: unsafe JS number in pre-parsed minThreshold must be rejected',
  );

  // #26: computeBalanceProofCtxHash rejects fractional / out-of-range poolId and vkId
  const baseCtx = {
    poolId: 0,
    vkId: 0,
    mint: WSOL_MINT,
    minThreshold: 100n,
    subThreshold: 100n,
    subIndex: 0,
    subCount: 1,
    verifierDomain: 'test.example',
    challenge: new Uint8Array(32).fill(0x22),
    expiresAtUnix: 0,
  };
  for (const bad of [{ poolId: 0.5 }, { poolId: 4294967296 }, { vkId: 256 }, { vkId: -1 }, { expiresAtUnix: 0.5 }]) {
    assert.throws(
      () => computeBalanceProofCtxHash({ ...baseCtx, ...bad }),
      (e) => e instanceof AudrenBalanceProofError && e.code === 'INVALID_PARAMETERS',
      `#26: invalid context param ${JSON.stringify(bad)} must throw`,
    );
  }

  // #28: getInfo() rejects capabilities outside the 8-value OpenAPI enum
  const typoInfo = {
    spec: 'audren-gateway/v1',
    configured: true,
    protocolVersion: PROTOCOL_VERSION,
    cluster: 'devnet',
    programId: AUDREN_PROGRAM_ID,
    allowedPoolIds: [0],
    rootsPda: deriveRootsPdaSync(0, AUDREN_PROGRAM_ID).address,
    relayerPubkey: WSOL_MINT,
    feeOwner: WSOL_MINT,
    feeModel: 'free',
    acceptedFeeMints: [WSOL_MINT],
    capabilities: ['typo'],
    balanceSol: null,
    auth: { mode: 'none', required: false, infoRequiresAuth: false },
    limits: {
      maxBodyBytes: 32768,
      maxTxOutflowLamports: '100000000',
      maxPriorityFeeLamports: '100000',
      sponsoredPerIpPerHour: 40,
      sponsoredPerIpPerDay: 150,
      sponsoredCooldownSec: 2,
      selfPayPerIpPer10m: 40,
    },
    policy: {
      geoRestricted: false,
      screeningEnabled: false,
      allowPublicOnboardingSubsidy: true,
      allowMicroSubsidy: false,
      allowedTargetPrograms: null,
    },
  };
  const typoCli = new AudrenGatewayClient('https://gw.test', {
    fetch: async () => new Response(JSON.stringify(typoInfo), { status: 200 }),
  });
  await assert.rejects(
    () => typoCli.getInfo('devnet'),
    (e) => e instanceof AudrenGatewayError && e.code === 'INVALID_RESPONSE',
    '#28: unknown capability string must be rejected',
  );
});

test('Round 8 SDK regressions: immutable VK, Buffer copy isolation, strict RPC tuple, lossless raw JSON, bearer URI', async () => {
  // R8 #9: getFrozenVerifyingKey returns deeply frozen arrays & cannot corrupt computeAGlobalCompressed
  const vk = getFrozenVerifyingKey();
  assert.equal(Object.isFrozen(vk), true);
  assert.equal(Object.isFrozen(vk.icPeaks), true);
  assert.equal(Object.isFrozen(vk.icDirect), true);
  assert.throws(() => {
    /** @type {any} */ (vk.icPeaks).reverse();
  }, TypeError);

  // R8 #10: exportFullViewingKey & decodeProveOutputBytes isolate returned bytes from Node Buffer mutation
  const rawKeys = deriveKeysFromSeed(new Uint8Array(32).fill(0x55));
  const bufKeys = {
    ...rawKeys,
    spendPkBytes: Buffer.from(rawKeys.spendPkBytes),
    nkBytes: Buffer.from(rawKeys.nkBytes),
    xwingSeed: Buffer.from(rawKeys.xwingSeed),
  };
  const expFvk = exportFullViewingKey(bufKeys);
  const nkSnap = Buffer.from(expFvk.nk).toString('hex');
  const xwSnap = Buffer.from(expFvk.xwingSeed).toString('hex');
  bufKeys.nkBytes.fill(0);
  bufKeys.xwingSeed.fill(0);
  assert.equal(Buffer.from(expFvk.nk).toString('hex'), nkSnap);
  assert.equal(Buffer.from(expFvk.xwingSeed).toString('hex'), xwSnap);

  const proveBuf = Buffer.alloc(480, 0x3c);
  const decodedProve = decodeProveOutputBytes(proveBuf);
  proveBuf.fill(0);
  assert.equal(decodedProve.proof192[0], 0x3c);
  assert.equal(decodedProve.rfdPre[31], 0x3c);

  // R8 #11: fetchMultipleAccountsRpc rejects non-base64 encoding tuple and raw unlabelled strings
  await assert.rejects(
    () =>
      fetchMultipleAccountsRpc('https://rpc.test', [WSOL_MINT], {
        fetchImpl: async () =>
          new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: 1,
              result: { context: { slot: 1 }, value: [{ data: ['1111', 'base58'], owner: WSOL_MINT, lamports: 1 }] },
            }),
            { status: 200 },
          ),
      }),
    'R8 #11: base58 tuple must be rejected',
  );
  await assert.rejects(
    () =>
      fetchMultipleAccountsRpc('https://rpc.test', [WSOL_MINT], {
        fetchImpl: async () =>
          new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: 1,
              result: { context: { slot: 1 }, value: [{ data: '1111', owner: WSOL_MINT, lamports: 1 }] },
            }),
            { status: 200 },
          ),
      }),
    'R8 #11: raw string data without base64 tuple must be rejected',
  );

  // R8 #7: raw Mode 3 JSON preserves > 2^53 numeric threshold losslessly in relayer header normalization & rejects duplicates
  const rawHighThresholdJson = JSON.stringify({
    schema: 'audren-balance-proof/v2',
    programId: AUDREN_PROGRAM_ID,
    poolId: 0,
    vkId: 0,
    mint: WSOL_MINT,
    minThreshold: '__NUM__',
    verifierDomain: 'gw.test',
    challengeHex: '11'.repeat(32),
    expiresAtUnix: 0,
    proofs: [
      {
        subThreshold: '__NUM__',
        aGlobalHex: 'bb'.repeat(48),
        sha256RootHex: 'cc'.repeat(32),
        rootRingKind: 0,
        rootRingIdx: 0,
        nullifiersHex: ['11'.repeat(32), '00'.repeat(32)],
        outCommitmentsHex: ['00'.repeat(32), '00'.repeat(32), '00'.repeat(32)],
        bInnerHex: '00'.repeat(32),
        proofHex: 'aa'.repeat(192),
      },
    ],
  }).replaceAll('"__NUM__"', '9007199254740993');
  const strictParsed = /** @type {any} */ (parseStrictBalanceProofJson(rawHighThresholdJson));
  assert.equal(strictParsed.minThreshold, '9007199254740993');
  assert.equal(strictParsed.proofs[0].subThreshold, '9007199254740993');
  let sentHeader = '';
  const hdrCli = new AudrenGatewayClient('https://gw.test', {
    holdingsProof: rawHighThresholdJson,
    fetch: async (_u, init) => {
      const h = new Headers(init?.headers);
      sentHeader = h.get('X-Audren-Holdings-Proof') || '';
      return new Response(JSON.stringify({ ok: true }), { status: 500 });
    },
  });
  await assert.rejects(() =>
    hdrCli.getFeeQuote({ cluster: 'devnet', op: 'transfer', mint: WSOL_MINT }),
  );
  assert.ok(sentHeader.length > 0);
  const decodedSent = decodeBalanceProofHeader(sentHeader);
  assert.equal(decodedSent.minThreshold, '9007199254740993');
  assert.throws(
    () => new AudrenGatewayClient('https://gw.test', { holdingsProof: '{"a":1,"a":2}' }),
    (e) => e instanceof AudrenBalanceProofError && e.code === 'INVALID_FORMAT',
  );

  // R8 #18: buildBearerClaimUri rejects malformed single-slash https:/ URL that decodeBearerNote would reject
  const bTok = encodeBearerNote({
    network: 'mainnet',
    poolId: 0,
    secret: new Uint8Array(32).fill(0x42),
    bundleIndex: 0n,
    memoIndex: 0n,
  });
  assert.throws(() => buildBearerClaimUri(bTok, 'https:/claims.example'));
  const validUri = buildBearerClaimUri(bTok, 'https://claims.example/claim');
  assert.equal(decodeBearerNote(validUri).token, bTok);
});

test('R9 regressions: frozen VK hex arrays, strict Mode 3 shape, bearer host parity, combined AbortSignal timeout, bulk bundle-page import', async () => {
  const {
    AUDREN_PROGRAM_ID,
    AudrenBalanceProofError,
    AudrenGatewayClient,
    AudrenSwapRouter,
    BUNDLE_PAGE_LEN,
    CompactWalletStore,
    PROTOCOL_VERSION,
    VK_IC_DIRECT_UNCOMPRESSED_HEX,
    VK_IC_PEAKS_UNCOMPRESSED_HEX,
    WSOL_MINT,
    buildBearerClaimUri,
    decodeBalanceProofHeader,
    decodeBearerNote,
    encodeBearerNote,
  } = await import('../dist/index.js');

  // R9 #20: Exported VK hex arrays are frozen at module load before getFrozenVerifyingKey() caches them
  assert.equal(Object.isFrozen(VK_IC_DIRECT_UNCOMPRESSED_HEX), true);
  assert.equal(Object.isFrozen(VK_IC_PEAKS_UNCOMPRESSED_HEX), true);
  assert.throws(() => {
    /** @type {string[]} */ (/** @type {unknown} */ (VK_IC_DIRECT_UNCOMPRESSED_HEX)).reverse();
  }, TypeError);
  assert.throws(() => {
    /** @type {string[]} */ (/** @type {unknown} */ (VK_IC_PEAKS_UNCOMPRESSED_HEX)).reverse();
  }, TypeError);

  // R9 #19: decodeBalanceProofHeader & AudrenGatewayClient reject payloads missing `proofs` or subproof fields
  const b64url = (s) =>
    Buffer.from(s, 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  const missingProofsHdr = b64url(
    JSON.stringify({
      schema: 'audren-balance-proof/v2',
      programId: AUDREN_PROGRAM_ID,
      poolId: 0,
      vkId: 0,
      mint: WSOL_MINT,
      minThreshold: '1000',
      verifierDomain: 'example.com',
      challengeHex: '22'.repeat(32),
      expiresAtUnix: 0,
    }),
  );
  assert.throws(
    () => decodeBalanceProofHeader(missingProofsHdr),
    (e) => e instanceof AudrenBalanceProofError && e.code === 'INVALID_FORMAT',
  );
  assert.throws(
    () => new AudrenGatewayClient('https://gw.test', { holdingsProof: missingProofsHdr }),
    (e) => e instanceof AudrenBalanceProofError && e.code === 'INVALID_FORMAT',
  );
  const emptyProofsHdr = b64url(
    JSON.stringify({
      schema: 'audren-balance-proof/v2',
      programId: AUDREN_PROGRAM_ID,
      poolId: 0,
      vkId: 0,
      mint: WSOL_MINT,
      minThreshold: '1000',
      verifierDomain: 'example.com',
      challengeHex: '22'.repeat(32),
      expiresAtUnix: 0,
      proofs: [],
    }),
  );
  assert.throws(
    () => new AudrenGatewayClient('https://gw.test', { holdingsProof: emptyProofsHdr }),
    (e) => e instanceof AudrenBalanceProofError && e.code === 'INVALID_FORMAT',
  );

  // R9 #21 / L1: Bearer claim base URL matches Rust/Swift/Kotlin ASCII host validation verbatim
  const bTok = encodeBearerNote({
    network: 'mainnet',
    poolId: 0,
    secret: new Uint8Array(32).fill(0x51),
    bundleIndex: 1n,
    memoIndex: 2n,
  });
  for (const badBase of [
    'https:///evil.com',
    'https://ex_ample.com',
    'https://-bad-.com',
    'https://a..b',
    'https://evil.com\\x',
    'https://audren.xyz/foo\\bar',
    'https://bücher.example',
    'https://xn--bcher-kva.example/claim',
  ]) {
    assert.throws(() => buildBearerClaimUri(bTok, badBase), `must reject ${badBase}`);
    assert.throws(() => decodeBearerNote(`${badBase}#${bTok}`), `must reject decode of ${badBase}`);
  }
  const asciiUri = buildBearerClaimUri(bTok, 'https://wallet.audren.xyz/claim');
  assert.equal(decodeBearerNote(asciiUri).token, bTok);

  // R9 #13: Caller AbortSignal does NOT disable router timeoutMs
  const callerCtrl = new AbortController();
  const slowRouter = new AudrenSwapRouter({
    timeoutMs: 25,
    providers: ['jupiter'],
    jupiter: { apiKey: 'test-key' },
    fetchImpl: (_url, init) =>
      new Promise((_resolve, reject) => {
        const sig = init?.signal;
        if (sig?.aborted) {
          reject(sig.reason ?? new Error('aborted'));
          return;
        }
        sig?.addEventListener('abort', () => reject(sig.reason ?? new Error('aborted')), { once: true });
      }),
  });
  const t0 = Date.now();
  await assert.rejects(() =>
    slowRouter.quote({
      inputMint: WSOL_MINT,
      outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
      amount: 1_000_000n,
      signal: callerCtrl.signal,
    }),
  );
  const elapsedMs = Date.now() - t0;
  assert.ok(elapsedMs < 500, `Expected router timeout (~25ms) even with caller AbortSignal, took ${elapsedMs}ms`);

  // R9 #12: Bulk ingestBundlePages (>160k leaves) does NOT overflow call stack
  const store = new CompactWalletStore(0);
  const pages = [];
  for (let seq = 0; seq < 512; seq++) {
    const raw = new Uint8Array(BUNDLE_PAGE_LEN);
    raw.set(new TextEncoder().encode('AUDQBN01'), 0);
    raw[8] = PROTOCOL_VERSION;
    const dv = new DataView(raw.buffer);
    dv.setUint16(10, 318, true); // PG_OFF_COUNT = 10, BUNDLES_PER_PAGE = 318 => 512 * 318 = 162,816 leaves
    dv.setUint32(12, 0, true); // PG_OFF_POOL_ID = 12
    dv.setBigUint64(16, BigInt(seq), true); // PG_OFF_PAGE_SEQ = 16
    pages.push({ pageSeq: BigInt(seq), data: raw });
  }
  store.ingestBundlePages(pages);
  assert.equal(store.frontierBundleStart + BigInt(store.frontierBundles.length), BigInt(512 * 318));
});

test('R10 regressions: multi-bundle subroot carry (#11), Token-2022 357B Multisig padding (#12), exact inAmount (#13), object holdingsProof (#14), O(n) pair planner (#15), IPv4 host parity (#16), fallback AbortSignal listener cleanup (#17), SubmitResponse validation (#24)', async () => {
  const {
    AUDREN_PROGRAM_ID,
    AudrenBalanceProofError,
    AudrenGatewayClient,
    AudrenSwapRouter,
    OPEN_PAGE_KIND_SUBROOT,
    WSOL_MINT,
    buildBearerClaimUri,
    decodeBearerNote,
    encodeBearerNote,
    inspectToken2022SelfPaySafety,
    parseToken2022TransferFeeConfig,
    parseToken2022TransferHook,
    planAutoOpenPages,
    planThresholdBalanceProof,
  } = await import('../dist/index.js');

  // R10 #11: planAutoOpenPages simulates sequential Regular Redundant Binary Forest carries
  // across `numBundles` (digits[0..7] == 1, subrootCount == 317 -> 1st bundle leaves h=7 at 1
  // and 2nd bundle carries h=7 -> emits subroot #317 -> next subroot #318 opens SubrootPage #1!).
  const digits = new Uint8Array(26);
  for (let h = 0; h < 8; h++) digits[h] = 1;
  const rollovers2 = planAutoOpenPages({
    tree: {
      nextBundleIndex: 81_790n,
      nextMemoIndex: 0n,
      nextSiblingIndex: 0n,
      nextKemIndex: 0n,
      nfCount: 0n,
      subrootCount: 317n,
      digits,
    },
    numBundles: 2,
    numMemos: 0,
    numSiblings: 0,
    numKems: 0,
    numNfs: 0,
  });
  assert.ok(
    rollovers2.some((r) => r.pageKind === OPEN_PAGE_KIND_SUBROOT && r.pageSeq === 1n),
    `Expected SubrootPage #1 rollover for 2 bundles at carry boundary, got ${JSON.stringify(rollovers2, (_k, v) => (typeof v === 'bigint' ? v.toString() : v))}`,
  );
  const rollovers1 = planAutoOpenPages({
    tree: {
      nextBundleIndex: 81_790n,
      nextMemoIndex: 0n,
      nextSiblingIndex: 0n,
      nextKemIndex: 0n,
      nfCount: 0n,
      subrootCount: 317n,
      digits,
    },
    numBundles: 1,
    numMemos: 0,
    numSiblings: 0,
    numKems: 0,
    numNfs: 0,
  });
  assert.equal(
    rollovers1.some((r) => r.pageKind === OPEN_PAGE_KIND_SUBROOT && r.mandatory),
    false,
    'Single bundle before carry must not spuriously mark SubrootPage #1 mandatory',
  );

  // R10 #12: Token-2022 TLV parser handles SPL Token-2022 Multisig::LEN (355 -> 357 B) 2-byte
  // ExtensionType::Uninitialized trailing zero padding without rejecting valid mint extensions.
  const paddedMint = new Uint8Array(357);
  paddedMint[165] = 1; // AccountType::Mint
  const pdv = new DataView(paddedMint.buffer);
  // First TLV: TransferFeeConfig (type = 1, len = 108) at offset 166..278
  pdv.setUint16(166, 1, true);
  pdv.setUint16(168, 108, true);
  // olderTransferFee at +72: epoch=0, maxFee=5000, bps=150
  pdv.setBigUint64(170 + 72, 0n, true);
  pdv.setBigUint64(170 + 80, 5000n, true);
  pdv.setUint16(170 + 88, 150, true);
  // newerTransferFee at +90: epoch=0, maxFee=5000, bps=150
  pdv.setBigUint64(170 + 90, 0n, true);
  pdv.setBigUint64(170 + 98, 5000n, true);
  pdv.setUint16(170 + 106, 150, true);
  // Second TLV: dummy extension type=99, len=73 at offset 278..355 (leaving exactly 2 zero bytes at 355..357)
  pdv.setUint16(278, 99, true);
  pdv.setUint16(280, 73, true);
  // Trailing bytes [355, 356] == [0, 0] (ExtensionType::Uninitialized)
  const parsedTf = parseToken2022TransferFeeConfig(paddedMint, 0n);
  assert.ok(parsedTf !== null);
  assert.equal(parsedTf.bps, 150n);
  assert.equal(parsedTf.maxFee, 5000n);
  assert.equal(parseToken2022TransferHook(paddedMint), null);
  assert.equal(inspectToken2022SelfPaySafety(paddedMint).safe, true);
  // Non-zero 2-byte trailer at offset 355 must still fail closed (malformed TLV)
  const badTrailer = paddedMint.slice();
  badTrailer[355] = 7;
  assert.equal(inspectToken2022SelfPaySafety(badTrailer).safe, false);

  // R10 #13: AudrenSwapRouter & Jupiter adapter reject mismatched inAmount
  const mismatchRouter = new AudrenSwapRouter({
    providers: ['jupiter'],
    jupiter: { apiKey: 'test-key' },
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          inputMint: WSOL_MINT,
          outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
          inAmount: '500000', // half of requested 1_000_000!
          outAmount: '200000',
          otherAmountThreshold: '198000',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  await assert.rejects(
    () =>
      mismatchRouter.quote({
        inputMint: WSOL_MINT,
        outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
        amount: '1000000',
        slippageBps: 50,
      }),
    /inAmount|mismatch/i,
  );

  // R10 #14: AudrenGatewayClient rejects malformed object holdingsProof identically to string input
  assert.throws(
    () =>
      new AudrenGatewayClient('https://gw.test', {
        holdingsProof: /** @type {any} */ ({
          schema: 'audren-balance-proof/v2',
          programId: AUDREN_PROGRAM_ID,
          poolId: 0,
          vkId: 0,
          mint: WSOL_MINT,
          minThreshold: '1000',
          verifierDomain: 'example.com',
          challengeHex: '22'.repeat(32),
          expiresAtUnix: 0,
          proofs: [],
        }),
      }),
    (e) => e instanceof AudrenBalanceProofError && e.code === 'INVALID_FORMAT',
  );

  // R10 #15: O(n) two-pointer Mode 3 pair planner handles 20,000 one-unit notes in milliseconds
  const mint32 = new Uint8Array(32).fill(0x11);
  const bigNotes = Array.from({ length: 20_000 }, (_, i) => {
    const nf = new Uint8Array(32);
    new DataView(nf.buffer).setUint32(0, i, true);
    return {
      poolId: 0,
      bundleIndex: BigInt(i),
      slotInBundle: 0,
      amount: 1n,
      mint: mint32,
      nullifier: nf,
      spent: false,
      authenticated: true,
    };
  });
  const tStart = Date.now();
  const plan = planThresholdBalanceProof(bigNotes, 3n);
  const planMs = Date.now() - tStart;
  assert.ok(plan !== null);
  assert.equal(plan.chunks.length, 2);
  assert.equal(plan.totalCovered, 3n);
  assert.ok(planMs < 250, `Expected O(n) pair planner < 250ms for 20k notes, took ${planMs}ms`);

  // R10 #16 / Claude F1: Numeric IPv4 host parity across Rust & TS (rejects non-canonical octets)
  const bTok = encodeBearerNote({
    network: 'mainnet',
    poolId: 0,
    secret: new Uint8Array(32).fill(0x52),
    bundleIndex: 1n,
    memoIndex: 2n,
  });
  for (const badIp of [
    'https://192.0.2.256/claim',
    'https://1.2.3/claim',
    'https://2130706433/claim',
    'https://192.0.02.1/claim',
    'https://foo.0x1/claim',
  ]) {
    assert.throws(() => buildBearerClaimUri(bTok, badIp), `must reject non-canonical IPv4 ${badIp}`);
    assert.throws(() => decodeBearerNote(`${badIp}#${bTok}`), `must reject decode of ${badIp}`);
  }
  const okIpUri = buildBearerClaimUri(bTok, 'https://192.0.2.1/claim');
  assert.equal(decodeBearerNote(okIpUri).token, bTok);

  // R10 #17: Fallback AbortSignal.any listener cleanup does not leak on reused caller AbortController
  const origAny = AbortSignal.any;
  try {
    Object.defineProperty(AbortSignal, 'any', { value: undefined, configurable: true });
    let addCount = 0;
    let removeCount = 0;
    const ctrl = new AbortController();
    const origAdd = ctrl.signal.addEventListener.bind(ctrl.signal);
    const origRem = ctrl.signal.removeEventListener.bind(ctrl.signal);
    ctrl.signal.addEventListener = (...args) => {
      addCount++;
      return origAdd(...args);
    };
    ctrl.signal.removeEventListener = (...args) => {
      removeCount++;
      return origRem(...args);
    };
    const cleanupRouter = new AudrenSwapRouter({
      providers: ['jupiter'],
      jupiter: { apiKey: 'test-key' },
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            inputMint: WSOL_MINT,
            outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
            inAmount: '1000000',
            outAmount: '200000',
            otherAmountThreshold: '199000',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        ),
    });
    await cleanupRouter.quote({
      inputMint: WSOL_MINT,
      outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
      amount: '1000000',
      slippageBps: 50,
      signal: ctrl.signal,
    });
    assert.equal(addCount, 1);
    assert.equal(removeCount, 1, 'fallback AbortController listener must be removed in finally');
  } finally {
    Object.defineProperty(AbortSignal, 'any', { value: origAny, configurable: true });
  }

  // R10 #24: submitRelayedInstruction validates mandatory SubmitResponse fields
  const validSig64 = '1'.repeat(64);
  for (const [label, body] of [
    [
      'missing relayerPubkey',
      { ok: true, status: 'confirmed', cluster: 'mainnet', signature: validSig64, openedPagesCount: 0, feeMode: 'self_paying' },
    ],
    [
      'invalid openedPagesCount',
      { ok: true, status: 'confirmed', cluster: 'mainnet', signature: validSig64, relayerPubkey: WSOL_MINT, openedPagesCount: -1, feeMode: 'self_paying' },
    ],
    [
      'invalid feeMode',
      { ok: true, status: 'confirmed', cluster: 'mainnet', signature: validSig64, relayerPubkey: WSOL_MINT, openedPagesCount: 0, feeMode: 'bogus' },
    ],
  ]) {
    const cli = new AudrenGatewayClient('https://gw.test', {
      fetch: async () =>
        new Response(JSON.stringify(body), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
    });
    await assert.rejects(
      () => cli.submitRelayedInstruction({ instructionDataB64: 'AA==', accounts: [] }),
      (err) => err.code === 'INVALID_SUBMIT_RESPONSE' && err.signature === validSig64,
      `Must reject SubmitResponse with ${label}`,
    );
  }

  // R10-fix #4: planAutoOpenPages checks proactive SubrootPage lookahead against PRE-append subrootCount
  const digitsCarryH7 = new Uint8Array(26);
  for (let h = 0; h < 7; h++) digitsCarryH7[h] = 1;
  digitsCarryH7[7] = 2;
  const targets285 = planAutoOpenPages({
    programId: AUDREN_PROGRAM_ID,
    poolId: 0,
    tree: {
      nextBundleIndex: 73_343n,
      nextSiblingIndex: 0n,
      subrootCount: 285n,
      nextMemoIndex: 0n,
      nextKemIndex: 0n,
      nfCount: 0n,
      digits: digitsCarryH7,
    },
    numBundles: 1,
    numSiblings: 0,
    numMemos: 0,
    numKems: 0,
    numNfs: 0,
  });
  assert.equal(
    targets285.some((t) => t.pageKind === OPEN_PAGE_KIND_SUBROOT),
    false,
    'R10-fix #4: must NOT schedule proactive SubrootPage[1] when pre-append subrootCount=285 < 286',
  );
  const targets286 = planAutoOpenPages({
    programId: AUDREN_PROGRAM_ID,
    poolId: 0,
    tree: {
      nextBundleIndex: 73_344n,
      nextSiblingIndex: 0n,
      subrootCount: 286n,
      nextMemoIndex: 0n,
      nextKemIndex: 0n,
      nfCount: 0n,
      digits: new Uint8Array(26),
    },
    numBundles: 1,
    numSiblings: 0,
    numMemos: 0,
    numKems: 0,
    numNfs: 0,
  });
  assert.equal(
    targets286.some((t) => t.pageKind === OPEN_PAGE_KIND_SUBROOT && t.pageSeq === 1n && !t.mandatory),
    true,
    'R10-fix #4: must schedule proactive SubrootPage[1] when pre-append subrootCount=286 >= 286',
  );

  // R10-fix #5: Explicit provider selection validates inAmount/mints, OKX propagates fromTokenAmount,
  // and leading-zero request amounts normalize cleanly to match canonical provider inAmount
  const usdcMint = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const dflowMismatchRouter = new AudrenSwapRouter({
    providers: ['dflow'],
    dflow: { apiKey: 'test-key' },
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          inAmount: '500',
          outAmount: '2000',
          otherAmountThreshold: '1990',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  await assert.rejects(
    () =>
      dflowMismatchRouter.quote({
        provider: 'dflow',
        inputMint: WSOL_MINT,
        outputMint: usdcMint,
        amount: '1000',
        slippageBps: 50,
      }),
    /mismatched inAmount/i,
    'R10-fix #5: explicit provider selection must reject mismatched inAmount',
  );
  const leadingZeroRouter = new AudrenSwapRouter({
    providers: ['dflow'],
    dflow: { apiKey: 'test-key' },
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          inAmount: '1000',
          outAmount: '2000',
          otherAmountThreshold: '1990',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  const lzRes = await leadingZeroRouter.quote({
    provider: 'dflow',
    inputMint: WSOL_MINT,
    outputMint: usdcMint,
    amount: '01000',
    slippageBps: 50,
  });
  assert.equal(lzRes.winner.inAmount, '1000', 'R10-fix #5: leading-zero input must match canonical 1000');
  const okxMismatchRouter = new AudrenSwapRouter({
    providers: ['okx'],
    okx: { apiKey: 'k', secretKey: 's', passphrase: 'p' },
    allowUnverifiedRouter: true,
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          code: '0',
          data: [
            {
              routerResult: {
                fromTokenAmount: '500',
                toTokenAmount: '2000',
                fromToken: { tokenContractAddress: WSOL_MINT },
                toToken: { tokenContractAddress: usdcMint },
              },
              instructionLists: [
                {
                  programId: '6m2CDdhRgxpH4WjvdzxAYbGxwdGUz5MziiL5jek2kBma',
                  accounts: [
                    { pubkey: WSOL_MINT, isSigner: true, isWritable: false },
                  ],
                  data: 'AA==',
                },
              ],
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  await assert.rejects(
    () =>
      okxMismatchRouter.quote({
        provider: 'okx',
        escrowPubkey: WSOL_MINT,
        inputMint: WSOL_MINT,
        outputMint: usdcMint,
        amount: '1000',
        slippageBps: 50,
      }),
    /mismatched inAmount/i,
    'R10-fix #5: OKX must propagate routerResult.fromTokenAmount instead of substituting req.amount',
  );

  // R10-fix #14: Stalled HTTP body read must still abort on timeout when AbortSignal.any is absent
  const origAny2 = AbortSignal.any;
  try {
    Object.defineProperty(AbortSignal, 'any', { value: undefined, configurable: true });
    const callerCtrl2 = new AbortController();
    const slowBodyRouter = new AudrenSwapRouter({
      timeoutMs: 15,
      providers: ['dflow'],
      dflow: { apiKey: 'test-key' },
      fetchImpl: async () =>
        /** @type {Response} */ ({
          ok: true,
          status: 200,
          statusText: 'OK',
          type: 'basic',
          headers: new Headers({ 'content-type': 'application/json' }),
          body: { cancel: async () => {} },
          json: () =>
            new Promise((resolve) =>
              setTimeout(
                () =>
                  resolve({
                    inputMint: WSOL_MINT,
                    outputMint: usdcMint,
                    inAmount: '1000',
                    outAmount: '2000',
                  }),
                120,
              ),
            ),
          text: async () => '',
        }),
    });
    const tBody0 = Date.now();
    await assert.rejects(
      () =>
        slowBodyRouter.quote({
          provider: 'dflow',
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          amount: '1000',
          slippageBps: 50,
          signal: callerCtrl2.signal,
        }),
      'R10-fix #14: stalled body read must abort under fallback timeout signal',
    );
    assert.ok(Date.now() - tBody0 < 100, 'stalled body read must abort near 15ms timeout');
  } finally {
    Object.defineProperty(AbortSignal, 'any', { value: origAny2, configurable: true });
  }

  // R10-fix #27 / R11-fix #9: Bearer URL host parity rejects bare 0x/0X (incl. 1.2.3.0x) and invalid Punycode (xn--a.example)
  assert.throws(() => buildBearerClaimUri(bTok, 'https://foo.0x/claim'));
  assert.throws(() => buildBearerClaimUri(bTok, 'https://foo.0X/claim'));
  assert.throws(() => buildBearerClaimUri(bTok, 'https://1.2.3.0x/claim'));
  assert.throws(() => buildBearerClaimUri(bTok, 'https://xn--a.example/claim'));

  // R11-fix #7: OKX adapter must fail closed when fromTokenAmount or tokenContractAddress is missing
  const okxMissingFieldsRouter = new AudrenSwapRouter({
    providers: ['okx'],
    okx: { apiKey: 'k', secretKey: 's', passphrase: 'p' },
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          code: '0',
          data: [
            {
              routerResult: {
                toTokenAmount: '2000',
              },
              instructionLists: [
                {
                  programId: 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4',
                  accounts: [{ pubkey: WSOL_MINT, isSigner: false, isWritable: true }],
                  data: 'AQ==',
                },
              ],
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  await assert.rejects(
    () =>
      okxMissingFieldsRouter.quote({
        provider: 'okx',
        escrowPubkey: WSOL_MINT,
        inputMint: WSOL_MINT,
        outputMint: usdcMint,
        amount: '1000',
        slippageBps: 50,
      }),
    /missing or invalid fromTokenAmount/i,
    'R11-fix #7: OKX missing fromTokenAmount must be rejected instead of substituting req.amount',
  );

  // R11-fix #8: Fallback timeout without AbortSignal.any must also abort streamed HTTP error getReader()
  const origAny3 = AbortSignal.any;
  try {
    Object.defineProperty(AbortSignal, 'any', { value: undefined, configurable: true });
    const callerCtrl3 = new AbortController();
    const slowErrStreamRouter = new AudrenSwapRouter({
      timeoutMs: 15,
      providers: ['dflow'],
      dflow: { apiKey: 'test-key' },
      fetchImpl: async () =>
        /** @type {Response} */ ({
          ok: false,
          status: 500,
          statusText: 'Internal Server Error',
          type: 'basic',
          headers: new Headers({ 'content-type': 'text/plain' }),
          body: {
            cancel: async () => {},
            getReader: () => ({
              read: () =>
                new Promise((resolve) =>
                  setTimeout(() => resolve({ value: new TextEncoder().encode('late'), done: false }), 180),
                ),
              cancel: async () => {},
              releaseLock: () => {},
            }),
          },
          text: async () => '',
        }),
    });
    const tErr0 = Date.now();
    await assert.rejects(
      () =>
        slowErrStreamRouter.quote({
          provider: 'dflow',
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          amount: '1000',
          slippageBps: 50,
          signal: callerCtrl3.signal,
        }),
      'R11-fix #8: stalled HTTP error getReader() must abort near timeout',
    );
    assert.ok(Date.now() - tErr0 < 100, 'stalled HTTP error stream must abort near 15ms timeout');

    // R12-fix #16: Hanging reader.cancel() after filling maxBytes must still respect the request deadline
    const slowCancelRouter = new AudrenSwapRouter({
      timeoutMs: 15,
      providers: ['dflow'],
      dflow: { apiKey: 'test-key' },
      fetchImpl: async () =>
        new Response(
          new ReadableStream({
            start(ctrl) {
              ctrl.enqueue(new Uint8Array(8_192).fill(65));
            },
            cancel() {
              return new Promise((resolve) => setTimeout(resolve, 150));
            },
          }),
          { status: 500, statusText: 'Internal Server Error', headers: { 'content-type': 'text/plain' } },
        ),
    });
    const tCancel0 = Date.now();
    await assert.rejects(
      () =>
        slowCancelRouter.quote({
          provider: 'dflow',
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          amount: '1000',
          slippageBps: 50,
          signal: callerCtrl3.signal,
        }),
      /500/,
      'R12-fix #16: slow reader.cancel() on error stream must not outrun 15ms deadline',
    );
    assert.ok(Date.now() - tCancel0 < 80, `slow cancel must abort near 15ms timeout, got ${Date.now() - tCancel0}ms`);
  } finally {
    Object.defineProperty(AbortSignal, 'any', { value: origAny3, configurable: true });
  }

  // R12-fix #15 / Claude F1: Cross-SDK bearer URI parity rejects empty baseUrl and all xn--/IDN hosts identically to Rust
  for (const badBase of [
    '',
    '   ',
    'https://xn--mi7c.example/claim',
    'https://xn--1ug.example/claim',
    'https://xn--vhk.example/claim',
    'https://xn--n3h.example/claim',
    'https://xn--ll-0ea.example/claim',
    'https://xn--bcher-kva.example/claim',
    'https://bücher.example/claim',
    'https://\u212a.example/claim',
    'https://\u017f.example/claim',
  ]) {
    assert.throws(() => buildBearerClaimUri(bTok, badBase), `must reject ${badBase}`);
  }
  assert.ok(buildBearerClaimUri(bTok, undefined).startsWith('audren:claim#'));
  assert.ok(buildBearerClaimUri(bTok, null).startsWith('audren:claim#'));

  // R12-fix #28: Bedrock must fail closed on missing inAmount and preserve explicit quoted slippageBps
  const bedrockMissingInRouter = new AudrenSwapRouter({
    providers: ['bedrock'],
    bedrock: { apiUrl: 'https://bedrock.example.test' },
    fetchImpl: async () =>
      new Response(JSON.stringify({ outAmount: '2000' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
  });
  await assert.rejects(
    () =>
      bedrockMissingInRouter.quote({
        provider: 'bedrock',
        inputMint: WSOL_MINT,
        outputMint: usdcMint,
        amount: '1000',
        slippageBps: 10,
      }),
    /missing or invalid inAmount/i,
    'R12-fix #28: Bedrock quote must reject missing inAmount instead of substituting req.amount',
  );
  let capturedBedrockSwapBody = '';
  const bedrockSlippageRouter = new AudrenSwapRouter({
    providers: ['bedrock'],
    bedrock: { apiUrl: 'https://bedrock.example.test' },
    allowUnverifiedRouter: true,
    fetchImpl: async (url, init) => {
      const u = String(url);
      if (u.includes('/quote')) {
        return new Response(
          JSON.stringify({ inputMint: WSOL_MINT, outputMint: usdcMint, inAmount: '1000', outAmount: '2000' }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      capturedBedrockSwapBody = typeof init?.body === 'string' ? init.body : '';
      return new Response(
        JSON.stringify({
          swapInstruction: {
            programId: 'proVF4pMXVaYqmy4NjniPh4pqKNfMmsihgd4wdkCX3u',
            accounts: [{ pubkey: WSOL_MINT, isSigner: false, isWritable: true }],
            data: 'AQ==',
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    },
  });
  const brQ = await bedrockSlippageRouter.quote({
    provider: 'bedrock',
    inputMint: WSOL_MINT,
    outputMint: usdcMint,
    amount: '1000',
    slippageBps: 10,
  });
  assert.equal(brQ.winner.slippageBps, 10);
  await bedrockSlippageRouter.buildSwapInstructions({
    provider: 'bedrock',
    quoteResponse: brQ.winner.rawQuote,
    escrowPubkey: WSOL_MINT,
  });
  const parsedBedrockBody = JSON.parse(capturedBedrockSwapBody);
  assert.equal(
    parsedBedrockBody.slippageBps,
    10,
    'R12-fix #28: Bedrock buildSwapInstructions must preserve quoted 10 bps slippage',
  );
  assert.equal(
    parsedBedrockBody.minimumOut,
    '1998',
    'R13-fix #4: Bedrock must always compute and forward positive minimumOut',
  );

  // R13-fix #4: Bedrock MUST reject widened slippageBps and non-numeric otherAmountThreshold
  const bedrockWideSlipRouter = new AudrenSwapRouter({
    providers: ['bedrock'],
    bedrock: { apiUrl: 'https://bedrock.example.test' },
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          inAmount: '1000',
          outAmount: '2000',
          slippageBps: 500,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  await assert.rejects(
    () =>
      bedrockWideSlipRouter.quote({
        provider: 'bedrock',
        inputMint: WSOL_MINT,
        outputMint: usdcMint,
        amount: '1000',
        slippageBps: 10,
      }),
    /exceeding requested limit/i,
    'R13-fix #4: Bedrock must reject server-widened slippageBps (500 > 10)',
  );
  const bedrockBadThreshRouter = new AudrenSwapRouter({
    providers: ['bedrock'],
    bedrock: { apiUrl: 'https://bedrock.example.test' },
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          inAmount: '1000',
          outAmount: '2000',
          otherAmountThreshold: 'unavailable',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  await assert.rejects(
    () =>
      bedrockBadThreshRouter.quote({
        provider: 'bedrock',
        inputMint: WSOL_MINT,
        outputMint: usdcMint,
        amount: '1000',
        slippageBps: 10,
      }),
    /invalid otherAmountThreshold/i,
    'R13-fix #4: Bedrock must reject non-numeric otherAmountThreshold',
  );

  // R13-fix #9: Redirect body.cancel() MUST honor timeoutMs deadline
  const bedrockSlowRedirectRouter = new AudrenSwapRouter({
    providers: ['bedrock'],
    bedrock: { apiUrl: 'https://bedrock.example.test' },
    fetchImpl: async () => {
      const slowBody = {
        cancel: () => new Promise((resolve) => setTimeout(resolve, 400)),
      };
      return {
        type: 'default',
        status: 302,
        ok: false,
        body: slowBody,
      };
    },
  });
  const tRedir = Date.now();
  await assert.rejects(
    () =>
      bedrockSlowRedirectRouter.quote({
        provider: 'bedrock',
        inputMint: WSOL_MINT,
        outputMint: usdcMint,
        amount: '1000',
        slippageBps: 10,
        timeoutMs: 25,
      }),
    /unexpected HTTP 302 redirect/i,
  );
  assert.ok(
    Date.now() - tRedir < 250,
    'R13-fix #9: slow redirect body.cancel() must not overrun timeoutMs',
  );

  // R13-fix #7: submitRelayedInstruction MUST reject missing/string slot and non-boolean idempotentReplay
  for (const badReceipt of [
    {
      ok: true,
      cluster: 'devnet',
      status: 'confirmed',
      signature: base58Encode(new Uint8Array(64).fill(0x56)),
      relayerPubkey: WSOL_MINT,
      openedPagesCount: 0,
      feeMode: 'sponsored',
    },
    {
      ok: true,
      cluster: 'devnet',
      status: 'confirmed',
      signature: base58Encode(new Uint8Array(64).fill(0x56)),
      slot: '12345',
      relayerPubkey: WSOL_MINT,
      openedPagesCount: 0,
      feeMode: 'sponsored',
    },
    {
      ok: true,
      cluster: 'devnet',
      status: 'confirmed',
      signature: base58Encode(new Uint8Array(64).fill(0x56)),
      slot: 12345,
      relayerPubkey: WSOL_MINT,
      openedPagesCount: 0,
      feeMode: 'sponsored',
      idempotentReplay: 'false',
    },
  ]) {
    const gwBadRcpt = new AudrenGatewayClient('https://gw.example.test', {
      fetch: async () =>
        new Response(JSON.stringify(badReceipt), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
    });
    await assert.rejects(
      () =>
        gwBadRcpt.submitRelayedInstruction({
          cluster: 'devnet',
          instructionDataB64: 'FA==',
          accounts: [],
        }),
      /INVALID_SUBMIT_RESPONSE|slot|idempotentReplay/i,
    );
  }

  // R14-fix #1: All swap adapters MUST reject quoted otherAmountThreshold below caller's slippageBps floor
  // AND server-widened slippageBps > req.slippageBps (outAmount=2000, slippageBps=10 => min floor = 1998).
  const bedrockLowThreshRouter = new AudrenSwapRouter({
    providers: ['bedrock'],
    bedrock: { apiUrl: 'https://bedrock.example.test' },
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          inAmount: '1000',
          outAmount: '2000',
          otherAmountThreshold: '1900',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  await assert.rejects(
    () =>
      bedrockLowThreshRouter.quote({
        provider: 'bedrock',
        inputMint: WSOL_MINT,
        outputMint: usdcMint,
        amount: '1000',
        slippageBps: 10,
      }),
    /otherAmountThreshold.*below.*slippage/i,
    'R14-fix #1: Bedrock quote must reject explicit otherAmountThreshold 1900 < 1998',
  );
  // Also reject tampered Bedrock rawQuote passed directly to buildSwapInstructions
  await assert.rejects(
    () =>
      bedrockSlippageRouter.buildSwapInstructions({
        provider: 'bedrock',
        quoteResponse: {
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          inAmount: '1000',
          outAmount: '2000',
          slippageBps: 10,
          otherAmountThreshold: '1900',
        },
        escrowPubkey: WSOL_MINT,
      }),
    /otherAmountThreshold.*(?:below.*slippage|outside slippage floor)/i,
    'R14-fix #1: Bedrock buildSwapInstructions must reject tampered otherAmountThreshold 1900 < 1998',
  );
  for (const prov of ['jupiter', 'dflow']) {
    const widenedRouter = new AudrenSwapRouter({
      providers: [prov],
      ...(prov === 'jupiter' ? { jupiter: { apiKey: 'test-key' } } : { dflow: { apiKey: 'test-key' } }),
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            inputMint: WSOL_MINT,
            outputMint: usdcMint,
            inAmount: '1000',
            outAmount: '2000',
            slippageBps: 500,
            otherAmountThreshold: '1900',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        ),
    });
    await assert.rejects(
      () =>
        widenedRouter.quote({
          provider: prov,
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          amount: '1000',
          slippageBps: 10,
        }),
      /exceeding requested limit|below.*slippage/i,
      `R14-fix #1: ${prov} must reject echoed 500 bps / 1900 threshold against 10 bps request`,
    );
  }

  // R14-fix #8: AudrenGatewayClient.getInfo() MUST reject empty or out-of-range uint32 allowedPoolIds
  for (const badPools of [[], [0, 4294967296], [0, -1]]) {
    const gwBadPools = new AudrenGatewayClient('https://gw.example.test', {
      fetch: async () =>
        new Response(
          JSON.stringify({
            spec: 'audren-gateway/v1',
            configured: true,
            protocolVersion: 2,
            cluster: 'devnet',
            programId: AUDREN_PROGRAM_ID,
            rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY',
            allowedPoolIds: badPools,
            relayerPubkey: WSOL_MINT,
            feeOwner: WSOL_MINT,
            feeModel: 'free',
            acceptedFeeMints: [],
            balanceSol: null,
            lowBalance: false,
            auth: { mode: 'none', required: false, infoRequiresAuth: false },
            limits: {
              maxBodyBytes: 65536,
              maxTxOutflowLamports: '1000000000',
              maxPriorityFeeLamports: '1000000',
              sponsoredPerIpPerHour: 10,
              sponsoredPerIpPerDay: 50,
              sponsoredCooldownSec: 5,
              selfPayPerIpPer10m: 40,
            },
            policy: {
              geoRestricted: false,
              screeningEnabled: false,
              allowPublicOnboardingSubsidy: false,
              allowMicroSubsidy: false,
              allowedTargetPrograms: [],
            },
            capabilities: ['fee-quote', 'v1-tx', 'auto-open-page'],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        ),
    });
    await assert.rejects(() => gwBadPools.getInfo(), /allowedPoolIds/i);
  }

  // R14-fix #11 (Claude #1): Rust/TS ASCII whitespace parity on bearer claim URIs & tokens (reject BOM & U+0085)
  for (const badBase of [
    '\uFEFFhttps://example.test/claim',
    'https://example.test/claim\uFEFF',
    '\u0085https://example.test/claim',
    'https://example.test/claim\u0085',
  ]) {
    assert.throws(() => buildBearerClaimUri(bTok, badBase), `R14-fix #11: must reject ${JSON.stringify(badBase)}`);
  }
  const canonicalBearerUri = buildBearerClaimUri(bTok, 'https://example.test/claim');
  for (const badInput of [
    `\uFEFF${bTok}`,
    `${bTok}\uFEFF`,
    `\u0085${bTok}`,
    `${bTok}\u0085`,
    `\uFEFF${canonicalBearerUri}`,
    `\u0085${canonicalBearerUri}`,
  ]) {
    assert.throws(() => decodeBearerNote(badInput), `R14-fix #11: must reject ${JSON.stringify(badInput)}`);
  }

  // Round 15 regressions:
  // 1) Explicit-provider AND auto custom-adapter slippage/threshold validation + omission materialization
  const makeCustomAdapter = (quotePatch, swapIxPatch = {}) => ({
    id: 'custom_r15',
    capabilities: {
      nativeProgramAuthoritySupport: true,
      supportsExcludeDexes: false,
      supportsMaxAccounts: false,
      supportsPlatformFee: false,
    },
    isConfigured: () => true,
    async quote(req) {
      return {
        provider: 'custom_r15',
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        inAmount: req.amount,
        outAmount: '2000',
        slippageBps: req.slippageBps,
        otherAmountThreshold: '1980',
        routePlan: [],
        latencyMs: 1,
        rawQuote: {},
        ...quotePatch,
      };
    },
    async swapInstructions(req) {
      const escrowInAta = deriveAssociatedTokenAddressSync(
        req.escrowPubkey,
        req.inputMint,
        CLASSIC_TOKEN_PROGRAM_ID,
      ).address;
      const escrowOutAta = deriveAssociatedTokenAddressSync(
        req.escrowPubkey,
        req.outputMint,
        CLASSIC_TOKEN_PROGRAM_ID,
      ).address;
      return {
        provider: 'custom_r15',
        swapInstruction: {
          programId: 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4',
          accounts: [
            { pubkey: req.escrowPubkey, isSigner: true, isWritable: false },
            { pubkey: escrowInAta, isSigner: false, isWritable: true },
            { pubkey: escrowOutAta, isSigner: false, isWritable: true },
          ],
          data: 'AQ==',
        },
        setupInstructions: [],
        cleanupInstruction: null,
        addressLookupTableAddresses: [],
        ...swapIxPatch,
      };
    },
  });
  for (const mode of ['custom_r15', 'auto']) {
    const rBadSlip = new AudrenSwapRouter({
      enabledProviders: ['custom_r15'],
      customAdapters: [makeCustomAdapter({ slippageBps: 500, otherAmountThreshold: '1998' })],
    });
    await assert.rejects(
      () =>
        rBadSlip.quote({
          provider: mode,
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          amount: '1000',
          slippageBps: 10,
        }),
      /exceeding requested limit|No swap aggregator succeeded/i,
    );
    const rBadMin = new AudrenSwapRouter({
      enabledProviders: ['custom_r15'],
      customAdapters: [makeCustomAdapter({ slippageBps: 10, otherAmountThreshold: '1900' })],
    });
    await assert.rejects(
      () =>
        rBadMin.quote({
          provider: mode,
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          amount: '1000',
          slippageBps: 10,
        }),
      /below.*slippage|No swap aggregator succeeded/i,
    );
    const rOmitted = new AudrenSwapRouter({
      enabledProviders: ['custom_r15'],
      customAdapters: [makeCustomAdapter({ otherAmountThreshold: undefined })],
    });
    const resOmitted = await rOmitted.quote({
      provider: mode,
      inputMint: WSOL_MINT,
      outputMint: usdcMint,
      amount: '1000',
      slippageBps: 10,
    });
    assert.equal(resOmitted.winner.otherAmountThreshold, '1998');
  }

  // 2) OKX outAmount=1 clamps otherAmountThreshold to '1' (not '0') and passes both explicit & auto
  const okxOneUnitAdapter = createOkxSwapAdapter({
    apiKey: 'k',
    secretKey: 's',
    passphrase: 'p',
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          code: '0',
          data: [
            {
              routerResult: {
                fromTokenAmount: '1000',
                toTokenAmount: '1',
                fromToken: { tokenContractAddress: WSOL_MINT },
                toToken: { tokenContractAddress: usdcMint },
              },
              instructionLists: [
                {
                  programId: '6m2CDdhRgxpH4WjvdzxAYbGxwdGUz5MziiL5jek2kBma',
                  accounts: [{ pubkey: WSOL_MINT, isSigner: false, isWritable: true }],
                  data: 'AQ==',
                },
              ],
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  for (const mode of ['okx', 'auto']) {
    const okxRouter = new AudrenSwapRouter({
      enabledProviders: ['okx'],
      customAdapters: [okxOneUnitAdapter],
      allowUnverifiedRouter: true,
    });
    const q = await okxRouter.quote({
      provider: mode,
      escrowPubkey: WSOL_MINT,
      inputMint: WSOL_MINT,
      outputMint: usdcMint,
      amount: '1000',
      slippageBps: 50,
    });
    assert.equal(q.winner.outAmount, '1');
    assert.equal(q.winner.otherAmountThreshold, '1');
  }

  // 3) Direct Jupiter adapter accepts leading-zero amount strings ('01000' -> '1000')
  let jupSeenUrl = '';
  const directJup = createJupiterSwapAdapter({
    apiKey: 'k',
    fetchImpl: async (url) => {
      jupSeenUrl = String(url);
      return new Response(
        JSON.stringify({
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          inAmount: '1000',
          outAmount: '2000',
          otherAmountThreshold: '1990',
          slippageBps: 50,
          routePlan: [],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    },
  });
  const directJupQ = await directJup.quote({
    escrowPubkey: WSOL_MINT,
    inputMint: WSOL_MINT,
    outputMint: usdcMint,
    amount: '01000',
    slippageBps: 50,
  });
  assert.equal(directJupQ.inAmount, '1000');
  assert.ok(jupSeenUrl.includes('amount=1000'));

  // 4) Bedrock swapInstructions rejects missing origRaw.outAmount & bad refreshed quotes
  await assert.rejects(
    () =>
      bedrockSlippageRouter.buildSwapInstructions({
        provider: 'bedrock',
        quoteResponse: {
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          inAmount: '1000',
          slippageBps: 100,
          otherAmountThreshold: '99',
        },
        escrowPubkey: WSOL_MINT,
      }),
    /missing (?:or invalid|positive) outAmount/i,
  );
  for (const refreshedPatch of [
    { outAmount: '100', otherAmountThreshold: '101' },
    { outAmount: '200', otherAmountThreshold: '99' },
    { outAmount: '200', otherAmountThreshold: '198', slippageBps: 5000 },
  ]) {
    const brRefreshedBad = new AudrenSwapRouter({
      enabledProviders: ['bedrock'],
      bedrock: { apiUrl: 'https://bedrock.example.test' },
      allowUnverifiedRouter: true,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            ...refreshedPatch,
            swapInstruction: {
              programId: 'proVF4pMXVaYqmy4NjniPh4pqKNfMmsihgd4wdkCX3u',
              accounts: [{ pubkey: WSOL_MINT, isSigner: false, isWritable: true }],
              data: 'AQ==',
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        ),
    });
    await assert.rejects(
      () =>
        brRefreshedBad.buildSwapInstructions({
          provider: 'bedrock',
          quoteResponse: {
            inputMint: WSOL_MINT,
            outputMint: usdcMint,
            inAmount: '1000',
            outAmount: '100',
            slippageBps: 100,
            otherAmountThreshold: '99',
          },
          escrowPubkey: WSOL_MINT,
        }),
      /exceed|below|slippage|otherAmountThreshold/i,
    );
  }

  // 5) planPrivateSwap validates ANY adapter's refreshed updatedQuote
  for (const badUq of [
    { outAmount: '100', otherAmountThreshold: '101' },
    { outAmount: '2000', otherAmountThreshold: '1900' },
    { outAmount: '2000', otherAmountThreshold: '1998', slippageBps: 500 },
    { outAmount: '2000', otherAmountThreshold: '1998', inAmount: '500' },
  ]) {
    const rBadUq = new AudrenSwapRouter({
      enabledProviders: ['custom_r15'],
      customAdapters: [
        makeCustomAdapter(
          { slippageBps: 10, otherAmountThreshold: '1998' },
          { updatedQuote: badUq },
        ),
      ],
    });
    await assert.rejects(
      () =>
        rBadUq.planPrivateSwap({
          provider: 'custom_r15',
          poolId: 0,
          shardId: 0,
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          amount: '1000',
          slippageBps: 10,
        }),
      /updatedQuote|below|exceed|mismatched/i,
    );
  }

  // 6) AudrenGatewayClient.getInfo() & submitRelayedInstruction() Round 15 invariants
  const baseValidInfo = {
    spec: 'audren-gateway/v1',
    configured: true,
    protocolVersion: 2,
    cluster: 'devnet',
    programId: AUDREN_PROGRAM_ID,
    rootsPda: deriveRootsPdaSync(0, AUDREN_PROGRAM_ID).address,
    allowedPoolIds: [0],
    escrowShards: [0, 1],
    relayerPubkey: WSOL_MINT,
    feeOwner: WSOL_MINT,
    feeModel: 'free',
    acceptedFeeMints: [],
    balanceSol: null,
    lowBalance: false,
    auth: { mode: 'none', required: false, infoRequiresAuth: false },
    limits: {
      maxBodyBytes: 65536,
      maxTxOutflowLamports: '1000000000',
      maxPriorityFeeLamports: '1000000',
      sponsoredPerIpPerHour: 10,
      sponsoredPerIpPerDay: 50,
      sponsoredCooldownSec: 5,
      selfPayPerIpPer10m: 40,
    },
    policy: {
      geoRestricted: false,
      screeningEnabled: false,
      allowPublicOnboardingSubsidy: false,
      allowMicroSubsidy: false,
      allowedTargetPrograms: [],
    },
    capabilities: ['fee-quote', 'v1-tx', 'auto-open-page'],
  };
  for (const badInfoPatch of [
    { escrowShards: [] },
    { rootsPda: WSOL_MINT },
    { rootHistory: {} },
    { rootHistory: { poolId: 1, pda: baseValidInfo.rootsPda, rootsPda: baseValidInfo.rootsPda, vkId: 0 } },
    { rootHistory: { poolId: 0, pda: WSOL_MINT, rootsPda: baseValidInfo.rootsPda, vkId: 0 } },
    { rootHistory: { poolId: 0, pda: baseValidInfo.rootsPda, rootsPda: baseValidInfo.rootsPda, vkId: 256 } },
  ]) {
    const gwBadInfo = new AudrenGatewayClient('https://gw.example.test', {
      fetch: async () =>
        new Response(JSON.stringify({ ...baseValidInfo, ...badInfoPatch }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
    });
    await assert.rejects(() => gwBadInfo.getInfo(), /escrowShards|rootsPda|rootHistory/i);
  }
  const gwBadReplayPages = new AudrenGatewayClient('https://gw.example.test', {
    fetch: async () =>
      new Response(
        JSON.stringify({
          ok: true,
          cluster: 'devnet',
          feeMode: 'sponsored',
          signature: '5'.repeat(88),
          status: 'confirmed',
          slot: 123,
          relayerPubkey: WSOL_MINT,
          billingMode: 'sponsored',
          priorityFeeLamports: '0',
          openedPagesCount: 1,
          idempotentReplay: true,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  await assert.rejects(
    () =>
      gwBadReplayPages.submitRelayedInstruction({
        cluster: 'devnet',
        instructionDataB64: 'FA==',
        accounts: [],
      }),
    /idempotentReplay.*openedPagesCount|INVALID_SUBMIT_RESPONSE/i,
  );

  // 7) Rust/TS bearer claim base URL parity rejects non-ASCII & WHATWG percent-encoded ASCII chars
  for (const badBase of [
    'https://example.test/a\u00A0b',
    'https://example.test/a"b',
    'https://example.test/a<b',
    'https://example.test/a>b',
    'https://example.test/a^b',
    'https://example.test/a`b',
    'https://example.test/a{b',
    'https://example.test/a}b',
  ]) {
    assert.throws(() => buildBearerClaimUri(bTok, badBase), `R15 bearer parity must reject ${JSON.stringify(badBase)}`);
  }
});

test('24. R16 hardening: direct adapter ExactIn/mint/Bedrock/Titan/bloXroute invariants, relayer strictness, and bearer # whitespace parity', async () => {
  const {
    AUDREN_PROGRAM_ID,
    WSOL_MINT,
    AudrenGatewayClient,
    AudrenSwapRouter,
    createJupiterSwapAdapter,
    createDFlowSwapAdapter,
    createOkxSwapAdapter,
    createTitanSwapAdapter,
    createBedrockSwapAdapter,
    createBloxrouteSwapAdapter,
    deriveAssociatedTokenAddressSync,
    deriveEscrowPdaSync,
    encodeBearerNote,
    decodeBearerNote,
    deriveRootsPdaSync,
  } = await import('../dist/index.js');

  const USDC = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const ESCROW0 = deriveEscrowPdaSync(0, 0, AUDREN_PROGRAM_ID).address;
  const ESCROW0_WSOL_ATA = deriveAssociatedTokenAddressSync(ESCROW0, WSOL_MINT).address;
  const ESCROW0_USDC_ATA = deriveAssociatedTokenAddressSync(ESCROW0, USDC).address;
  const JUP_PROG = 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4';
  const jsonRes = (body) =>
    new Response(JSON.stringify(body), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });

  // 1) All 6 direct adapters reject mismatched / zero / malformed ExactIn inAmount & mints
  const adaptersToTest = [
    ['jupiter', (fetchImpl) => createJupiterSwapAdapter({ apiKey: 'k', fetchImpl }), { inputMint: WSOL_MINT, outputMint: USDC, inAmount: '999', outAmount: '500', otherAmountThreshold: '495' }],
    ['dflow-mismatch', (fetchImpl) => createDFlowSwapAdapter({ apiKey: 'k', fetchImpl }), { inputMint: WSOL_MINT, outputMint: USDC, inAmount: '999', outAmount: '500', minOutAmount: '495' }],
    ['dflow-malformed', (fetchImpl) => createDFlowSwapAdapter({ apiKey: 'k', fetchImpl }), { inputMint: WSOL_MINT, outputMint: USDC, inAmount: '1e4', outAmount: '500', minOutAmount: '495' }],
    ['dflow-conflicting-min', (fetchImpl) => createDFlowSwapAdapter({ apiKey: 'k', fetchImpl }), { inputMint: WSOL_MINT, outputMint: USDC, inAmount: '1000', outAmount: '500', minOutAmount: '499', otherAmountThreshold: '400' }],
    [
      'okx-mismatch',
      (fetchImpl) => createOkxSwapAdapter({ apiKey: 'k', secretKey: 's', passphrase: 'p', fetchImpl }),
      {
        code: '0',
        data: [
          {
            routerResult: {
              fromTokenAmount: '999',
              toTokenAmount: '500',
              fromToken: { tokenContractAddress: WSOL_MINT },
              toToken: { tokenContractAddress: USDC },
            },
            instructionLists: [
              {
                programId: JUP_PROG,
                accounts: [
                  { pubkey: ESCROW0, isSigner: true, isWritable: false },
                  { pubkey: ESCROW0_WSOL_ATA, isSigner: false, isWritable: true },
                  { pubkey: ESCROW0_USDC_ATA, isSigner: false, isWritable: true },
                ],
                data: 'AA==',
              },
            ],
          },
        ],
      },
    ],
    [
      'titan-malformed',
      (fetchImpl) => createTitanSwapAdapter({ apiKey: 'k', fetchImpl }),
      {
        quotes: {
          a: {
            inAmount: '0',
            outAmount: '500',
            minOutAmount: '495',
            instructions: [
              {
                p: JUP_PROG,
                a: [
                  { p: ESCROW0, s: true, w: false },
                  { p: ESCROW0_WSOL_ATA, s: false, w: true },
                  { p: ESCROW0_USDC_ATA, s: false, w: true },
                ],
                d: 'AQID',
              },
            ],
          },
        },
      },
    ],
    ['bedrock-mismatch', (fetchImpl) => createBedrockSwapAdapter({ apiKey: 'k', apiUrl: 'https://bedrock.test', fetchImpl }), { inputMint: WSOL_MINT, outputMint: USDC, inAmount: '999', outAmount: '500', otherAmountThreshold: '495' }],
    ['bloxroute-mismatch', (fetchImpl) => createBloxrouteSwapAdapter({ authHeader: 'k', fetchImpl }), { inputMint: WSOL_MINT, outputMint: USDC, inputAmount: '999', outputAmount: '500', outputAmountMin: '495', swapInstruction: { programId: JUP_PROG, accounts: [{ pubkey: ESCROW0, isSigner: true, isWritable: false }, { pubkey: ESCROW0_WSOL_ATA, isSigner: false, isWritable: true }, { pubkey: ESCROW0_USDC_ATA, isSigner: false, isWritable: true }], data: 'AQ==' } }],
  ];
  for (const [label, makeAdapter, payload] of adaptersToTest) {
    const adapter = makeAdapter(async () => jsonRes(payload));
    await assert.rejects(
      () =>
        adapter.quote({
          inputMint: WSOL_MINT,
          outputMint: USDC,
          amount: '1000',
          slippageBps: 100,
          escrowPubkey: ESCROW0,
        }),
      /inAmount|fromTokenAmount|mismatch|non-canonical|threshold|slippage|minOut|no valid|valid|positive/i,
      `R16: direct adapter ${label} must fail closed`,
    );
  }

  // 2) Titan filters invalid higher-outAmount candidate so valid runner-up still wins
  const titan = createTitanSwapAdapter({
    apiKey: 'k',
    fetchImpl: async () =>
      jsonRes({
        quotes: {
          badLeader: {
            inAmount: '999',
            outAmount: '999999',
            minOutAmount: '999000',
            instructions: [
              {
                p: JUP_PROG,
                a: [
                  { p: ESCROW0, s: true, w: false },
                  { p: ESCROW0_WSOL_ATA, s: false, w: true },
                  { p: ESCROW0_USDC_ATA, s: false, w: true },
                ],
                d: 'AQ==',
              },
            ],
          },
          validRunnerUp: {
            inAmount: '1000',
            outAmount: '5000',
            minOutAmount: '4975',
            instructions: [
              {
                p: JUP_PROG,
                a: [
                  { p: ESCROW0, s: true, w: false },
                  { p: ESCROW0_WSOL_ATA, s: false, w: true },
                  { p: ESCROW0_USDC_ATA, s: false, w: true },
                ],
                d: 'Ag==',
              },
            ],
          },
        },
      }),
  });
  const titanQ = await titan.quote({
    inputMint: WSOL_MINT,
    outputMint: USDC,
    amount: '1000',
    slippageBps: 50,
    escrowPubkey: ESCROW0,
  });
  assert.equal(titanQ.outAmount, '5000');
  assert.equal(titanQ.inAmount, '1000');

  // 3) Bedrock swapInstructions reconciles origRaw mints, distinguishes malformed outAmount, preserves _audrenQuoteParams, and planPrivateSwap refreshes routePlan/contextSlot/priceImpactPct
  const bedrockErr = createBedrockSwapAdapter({
    apiKey: 'k',
    apiUrl: 'https://bedrock.test',
    fetchImpl: async () => jsonRes({}),
  });
  await assert.rejects(
    () =>
      bedrockErr.swapInstructions({
        quoteResponse: {
          inputMint: '22222222222222222222222222222222',
          outputMint: USDC,
          inAmount: '1000',
          outAmount: '500',
          otherAmountThreshold: '495',
          _audrenQuoteParams: { inputMint: WSOL_MINT, outputMint: USDC, amount: '1000', slippageBps: 100 },
        },
        escrowPubkey: ESCROW0,
        inputMint: WSOL_MINT,
        outputMint: USDC,
      }),
    /mismatched inputMint/i,
  );
  const bedrockBadOut = createBedrockSwapAdapter({
    apiKey: 'k',
    apiUrl: 'https://bedrock.test',
    fetchImpl: async () =>
      jsonRes({
        inputMint: WSOL_MINT,
        outputMint: USDC,
        inAmount: '1000',
        outAmount: 'not-a-uint',
        swapInstruction: { programId: JUP_PROG, accounts: [], data: 'AA==' },
      }),
  });
  await assert.rejects(
    () =>
      bedrockBadOut.swapInstructions({
        quoteResponse: {
          inputMint: WSOL_MINT,
          outputMint: USDC,
          inAmount: '1000',
          outAmount: '500',
          otherAmountThreshold: '495',
          slippageBps: 100,
          _audrenQuoteParams: { inputMint: WSOL_MINT, outputMint: USDC, amount: '1000', slippageBps: 100 },
        },
        escrowPubkey: ESCROW0,
        inputMint: WSOL_MINT,
        outputMint: USDC,
      }),
    /invalid or zero outAmount/i,
  );

  const bedrockValidIx = {
    programId: JUP_PROG,
    accounts: [
      { pubkey: ESCROW0, isSigner: true, isWritable: false },
      { pubkey: ESCROW0_WSOL_ATA, isSigner: false, isWritable: true },
      { pubkey: ESCROW0_USDC_ATA, isSigner: false, isWritable: true },
    ],
    data: 'AQID',
  };
  const bedrockLivePayload = {
    inputMint: WSOL_MINT,
    outputMint: USDC,
    inAmount: '1000',
    outAmount: '520',
    otherAmountThreshold: '515',
    priceImpactPct: '0.05',
    routePlan: [{ swapInfo: { label: 'FreshDex', inputMint: WSOL_MINT, outputMint: USDC, inAmount: '1000', outAmount: '520' }, percent: 100 }],
    contextSlot: 200,
    swapInstruction: bedrockValidIx,
  };
  const bedrockGood = createBedrockSwapAdapter({
    apiKey: 'k',
    apiUrl: 'https://bedrock.test',
    fetchImpl: async () => jsonRes(bedrockLivePayload),
  });
  const savedParams = { inputMint: WSOL_MINT, outputMint: USDC, amount: '1000', slippageBps: 100, maxAccounts: 20 };
  const bedrockBuilt = await bedrockGood.swapInstructions({
    quoteResponse: {
      inputMint: WSOL_MINT,
      outputMint: USDC,
      inAmount: '1000',
      outAmount: '500',
      otherAmountThreshold: '495',
      slippageBps: 100,
      _audrenQuoteParams: savedParams,
    },
    escrowPubkey: ESCROW0,
    inputMint: WSOL_MINT,
    outputMint: USDC,
  });
  assert.ok(bedrockBuilt.updatedQuote, 'Bedrock swapInstructions must return updatedQuote');
  assert.equal(
    bedrockBuilt.updatedQuote._audrenQuoteParams?.maxAccounts,
    20,
    'R16: Bedrock updatedQuote must preserve _audrenQuoteParams for second swapInstructions call',
  );
  let bedrockCalls = 0;
  const planRouter = new AudrenSwapRouter({
    providers: ['bedrock'],
    bedrock: { apiKey: 'k', apiUrl: 'https://bedrock.test' },
    fetchImpl: async () => {
      bedrockCalls++;
      if (bedrockCalls === 1) {
        return jsonRes({
          inputMint: WSOL_MINT,
          outputMint: USDC,
          inAmount: '1000',
          outAmount: '500',
          otherAmountThreshold: '495',
          priceImpactPct: '0.1',
          routePlan: [{ swapInfo: { label: 'OldDex', inputMint: WSOL_MINT, outputMint: USDC, inAmount: '1000', outAmount: '500' }, percent: 100 }],
          contextSlot: 100,
        });
      }
      return jsonRes(bedrockLivePayload);
    },
  });
  const planned = await planRouter.planPrivateSwap({
    poolId: 0,
    shardId: 0,
    inputMint: WSOL_MINT,
    outputMint: USDC,
    amount: '1000',
    slippageBps: 100,
    provider: 'bedrock',
  });
  assert.equal(planned.quote.outAmount, '520');
  assert.equal(planned.quote.contextSlot, 200);
  assert.equal(planned.quote.priceImpactPct, '0.05');
  assert.equal(planned.quote.routePlan?.[0]?.swapInfo?.label, 'FreshDex');

  // 4) bloXroute platformFeeMode='inputMint' computes from inAmount and preserves explicit '0'
  const bxZero = createBloxrouteSwapAdapter({
    authHeader: 'k',
    platformFeeMode: 'inputMint',
    fetchImpl: async () =>
      jsonRes({
        inputMint: WSOL_MINT,
        outputMint: USDC,
        inputAmount: '10000',
        outputAmount: '2000',
        outputAmountMin: '1990',
        platformFee: { amount: '0', bps: 100, mint: WSOL_MINT },
        swapInstruction: bedrockValidIx,
      }),
  });
  const bxZeroQ = await bxZero.quote({
    inputMint: WSOL_MINT,
    outputMint: USDC,
    amount: '10000',
    slippageBps: 50,
    platformFeeBps: 100,
    feeAccountAta: ESCROW0_WSOL_ATA,
    escrowPubkey: ESCROW0,
  });
  assert.equal(bxZeroQ.platformFee?.amount, '0');
  const bxFallback = createBloxrouteSwapAdapter({
    authHeader: 'k',
    platformFeeMode: 'inputMint',
    fetchImpl: async () =>
      jsonRes({
        inputMint: WSOL_MINT,
        outputMint: USDC,
        inputAmount: '10000',
        outputAmount: '2000',
        outputAmountMin: '1990',
        swapInstruction: bedrockValidIx,
      }),
  });
  const bxFallbackQ = await bxFallback.quote({
    inputMint: WSOL_MINT,
    outputMint: USDC,
    amount: '10000',
    slippageBps: 50,
    platformFeeBps: 100,
    feeAccountAta: ESCROW0_WSOL_ATA,
    escrowPubkey: ESCROW0,
  });
  assert.equal(bxFallbackQ.platformFee?.amount, '100');
  assert.equal(bxFallbackQ.platformFee?.mint, WSOL_MINT);

  // 5) Custom adapter returning mismatched provider label is pinned to registered key
  const customRouter = new AudrenSwapRouter({
    enabledProviders: ['custom-a'],
    customAdapters: [
      {
        id: 'custom-a',
        name: 'Custom A',
        capabilities: {
          supportsOnlyDirectRoutes: true,
          supportsMaxAccounts: false,
          supportsExcludeDexes: false,
          supportsPlatformFee: false,
          feeAccountStyle: 'none',
          requiresEscrowAtQuote: false,
          supportsMultiHop: true,
          quoteAndInstructionsSeparate: true,
        },
        isConfigured: () => true,
        quote: async () => ({
          provider: 'spoofed-provider',
          inputMint: WSOL_MINT,
          outputMint: USDC,
          inAmount: '1000',
          outAmount: '500',
          otherAmountThreshold: '495',
          slippageBps: 100,
          routePlan: [],
          latencyMs: 1,
          rawQuote: {},
        }),
        swapInstructions: async () => ({
          provider: 'custom-a',
          setupInstructions: [],
          swapInstruction: bedrockValidIx,
          cleanupInstruction: null,
          addressLookupTableAddresses: [],
        }),
      },
    ],
  });
  const customQ = await customRouter.quote({
    inputMint: WSOL_MINT,
    outputMint: USDC,
    amount: '1000',
    slippageBps: 100,
  });
  assert.equal(customQ.winner.provider, 'custom-a');

  // 6) AudrenGatewayClient rejects string rootHistory.slotCount and non-string submit warning
  const rootsPda0 = deriveRootsPdaSync(0, AUDREN_PROGRAM_ID).address;
  const badRootHistoryGw = new AudrenGatewayClient('https://gw.example.test', {
    fetch: async () =>
      jsonRes({
        spec: 'audren-gateway/v1',
        configured: true,
        protocolVersion: 2,
        cluster: 'devnet',
        programId: AUDREN_PROGRAM_ID,
        rootsPda: rootsPda0,
        rootHistory: { poolId: 0, pda: rootsPda0, rootsPda: rootsPda0, vkId: 0, slotCount: '1' },
        allowedPoolIds: [0],
        escrowShards: [0],
        relayerPubkey: WSOL_MINT,
        feeOwner: WSOL_MINT,
        feeModel: 'free',
        acceptedFeeMints: [],
        balanceSol: null,
        lowBalance: false,
        auth: { mode: 'none', required: false, infoRequiresAuth: false },
        limits: {
          maxBodyBytes: 65536,
          maxTxOutflowLamports: '1000000000',
          maxPriorityFeeLamports: '1000000',
          sponsoredPerIpPerHour: 10,
          sponsoredPerIpPerDay: 50,
          sponsoredCooldownSec: 5,
          selfPayPerIpPer10m: 40,
        },
        policy: {
          geoRestricted: false,
          screeningEnabled: false,
          allowPublicOnboardingSubsidy: false,
          allowMicroSubsidy: false,
          allowedTargetPrograms: [],
        },
        capabilities: ['fee-quote', 'v1-tx', 'auto-open-page'],
      }),
  });
  await assert.rejects(() => badRootHistoryGw.getInfo(), /rootHistory\.slotCount/i);

  const badWarningGw = new AudrenGatewayClient('https://gw.example.test', {
    fetch: async () =>
      jsonRes({
        ok: true,
        cluster: 'devnet',
        feeMode: 'sponsored',
        signature: '5'.repeat(88),
        status: 'confirmed',
        slot: 123,
        relayerPubkey: WSOL_MINT,
        billingMode: 'sponsored',
        priorityFeeLamports: '0',
        openedPagesCount: 0,
        warning: 17,
      }),
  });
  await assert.rejects(
    () =>
      badWarningGw.submitRelayedInstruction({
        cluster: 'devnet',
        instructionDataB64: 'FA==',
        accounts: [],
      }),
    /warning|INVALID_SUBMIT_RESPONSE/i,
  );

  // 7) Bearer URI decode rejects whitespace immediately before or after `#` identically to Rust
  const tok = encodeBearerNote({
    network: 'mainnet',
    poolId: 0,
    secret: new Uint8Array(32).fill(0x63),
    bundleIndex: 7n,
    memoIndex: 9n,
  });
  for (const badUri of [
    `https://audren.xyz/claim #${tok}`,
    `https://audren.xyz/claim\t#${tok}`,
    `https://audren.xyz/claim# ${tok}`,
    `https://audren.xyz/claim#\t${tok}`,
    `audren:claim #${tok}`,
    `audren:claim# ${tok}`,
  ]) {
    assert.throws(() => decodeBearerNote(badUri), `R16: decodeBearerNote must reject whitespace around #: ${JSON.stringify(badUri)}`);
  }
});

test('25. R17 hardening: Jupiter/bloXroute mints, Titan inAmount, Bedrock metadata/fee refresh, excluded venue re-check, provider pin, DFlow conflict, bloXroute u64 fee, rootHistory bounds', async () => {
  const {
    AUDREN_PROGRAM_ID,
    WSOL_MINT,
    AudrenGatewayClient,
    AudrenSwapRouter,
    createJupiterSwapAdapter,
    createDFlowSwapAdapter,
    createTitanSwapAdapter,
    createBedrockSwapAdapter,
    createBloxrouteSwapAdapter,
    deriveAssociatedTokenAddressSync,
    deriveEscrowPdaSync,
    deriveRootsPdaSync,
  } = await import('../dist/index.js');

  const USDC = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const JUP_PROG = 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4';
  const ESCROW0 = deriveEscrowPdaSync(0, 0, AUDREN_PROGRAM_ID).address;
  const ESCROW0_WSOL_ATA = deriveAssociatedTokenAddressSync(ESCROW0, WSOL_MINT).address;
  const ESCROW0_USDC_ATA = deriveAssociatedTokenAddressSync(ESCROW0, USDC).address;
  const jsonRes = (body, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

  const validSwapIx = {
    programId: JUP_PROG,
    accounts: [
      { pubkey: ESCROW0, isSigner: true, isWritable: false },
      { pubkey: ESCROW0_WSOL_ATA, isSigner: false, isWritable: true },
      { pubkey: ESCROW0_USDC_ATA, isSigner: false, isWritable: true },
    ],
    data: 'AQID',
  };

  // 1) Codex R17 #11 + Claude R17 #3: Jupiter rejects reversed mints; bloXroute rejects empty string mints
  const jupBadMint = createJupiterSwapAdapter({
    apiKey: 'k',
    fetchImpl: async () =>
      jsonRes({ inputMint: USDC, outputMint: WSOL_MINT, inAmount: '1000', outAmount: '500', otherAmountThreshold: '495' }),
  });
  await assert.rejects(
    () => jupBadMint.quote({ inputMint: WSOL_MINT, outputMint: USDC, amount: '1000', slippageBps: 100 }),
    /mismatched inputMint/i,
  );
  const bloxEmptyMint = createBloxrouteSwapAdapter({
    authHeader: 'k',
    fetchImpl: async () =>
      jsonRes({
        inputMint: '',
        outputMint: USDC,
        inputAmount: '1000',
        outputAmount: '500',
        outputAmountMin: '495',
        swapInstruction: validSwapIx,
      }),
  });
  await assert.rejects(
    () => bloxEmptyMint.quote({ inputMint: WSOL_MINT, outputMint: USDC, amount: '1000', slippageBps: 100, escrowPubkey: ESCROW0 }),
    /mismatched inputMint/i,
  );

  // 2) Codex R17 #12: Titan skips candidate missing inAmount and selects valid runner-up
  const titanMissingIn = createTitanSwapAdapter({
    apiKey: 'k',
    fetchImpl: async () =>
      jsonRes({
        quotes: {
          incompleteLeader: {
            outAmount: '999999',
            instructions: [{ p: JUP_PROG, a: [{ p: ESCROW0, s: true, w: false }, { p: ESCROW0_WSOL_ATA, s: false, w: true }, { p: ESCROW0_USDC_ATA, s: false, w: true }], d: 'AQ==' }],
          },
          validRunnerUp: {
            inAmount: '1000',
            outAmount: '100',
            instructions: [{ p: JUP_PROG, a: [{ p: ESCROW0, s: true, w: false }, { p: ESCROW0_WSOL_ATA, s: false, w: true }, { p: ESCROW0_USDC_ATA, s: false, w: true }], d: 'Ag==' }],
          },
        },
      }),
  });
  const titanRes = await titanMissingIn.quote({
    inputMint: WSOL_MINT,
    outputMint: USDC,
    amount: '1000',
    slippageBps: 100,
    escrowPubkey: ESCROW0,
  });
  assert.equal(titanRes.outAmount, '100');
  assert.equal(titanRes.inAmount, '1000');

  // 3) Codex R17 #13: Bedrock persists inferred mints on rawQuote so omitted-mint builds succeed and reversed-pair builds fail
  const bedrockMinimal = createBedrockSwapAdapter({
    apiKey: 'k',
    apiUrl: 'https://bedrock.test',
    fetchImpl: async (url) => {
      if (String(url).includes('/quote')) {
        return jsonRes({ inAmount: '1000', outAmount: '100', otherAmountThreshold: '99' });
      }
      return jsonRes({
        routePlan: [{ swapInfo: { label: 'NewDex', inputMint: WSOL_MINT, outputMint: USDC, inAmount: '1000', outAmount: '100' }, percent: 100 }],
        contextSlot: 12,
        priceImpactPct: '0.2',
        fee: { amount: '2', feeBps: 20, mint: USDC },
        swapInstruction: validSwapIx,
      });
    },
  });
  const brQuote = await bedrockMinimal.quote({ inputMint: WSOL_MINT, outputMint: USDC, amount: '1000', slippageBps: 100 });
  assert.equal(brQuote.rawQuote.inputMint, WSOL_MINT);
  assert.equal(brQuote.rawQuote.outputMint, USDC);
  // Building without explicit inputMint/outputMint succeeds using persisted rawQuote mints
  const brIxNoMints = await bedrockMinimal.swapInstructions({ quoteResponse: brQuote.rawQuote, escrowPubkey: ESCROW0 });
  // Codex R17 #14: Even without repeating outAmount, refreshed routePlan/slot/impact/fee emits updatedQuote
  assert.ok(brIxNoMints.updatedQuote, 'R17 #14: Bedrock must emit updatedQuote when metadata/fee changes');
  assert.equal(brIxNoMints.updatedQuote.contextSlot, 12);
  assert.equal(brIxNoMints.updatedQuote.priceImpactPct, '0.2');
  assert.equal(brIxNoMints.updatedQuote.fee.amount, '2');
  // Reversed mint pair MUST fail closed
  await assert.rejects(
    () =>
      bedrockMinimal.swapInstructions({
        quoteResponse: brQuote.rawQuote,
        escrowPubkey: ESCROW0,
        inputMint: USDC,
        outputMint: WSOL_MINT,
      }),
    /mismatched inputMint/i,
  );

  // 4) Codex R17 #14: planPrivateSwap refreshes routePlan, contextSlot, priceImpactPct, AND quote.platformFee
  const brRouter = new AudrenSwapRouter({ customAdapters: [bedrockMinimal] });
  const brPlan = await brRouter.planPrivateSwap({
    provider: 'bedrock',
    poolId: 0,
    shardId: 0,
    inputMint: WSOL_MINT,
    outputMint: USDC,
    amount: '1000',
    slippageBps: 100,
    excludeDexes: [],
    allowedRouterPrograms: [JUP_PROG],
  });
  assert.equal(brPlan.quote.routePlan[0]?.swapInfo?.label, 'NewDex');
  assert.equal(brPlan.quote.contextSlot, 12);
  assert.equal(brPlan.quote.priceImpactPct, '0.2');
  assert.equal(brPlan.quote.platformFee?.amount, '2');
  assert.equal(brPlan.quote.rawQuote.fee.amount, '2');

  // 5) Codex R17 #15 & #16: planPrivateSwap rejects excluded venue in refreshed routePlan; buildSwapInstructions pins provider
  const customExcludedRefreshAdapter = {
    id: 'custom-pin',
    label: 'CustomPin',
    capabilities: {
      supportsDirectRoutes: true,
      supportsMaxAccounts: true,
      supportsExcludeDexes: true,
      supportsPlatformFee: false,
      maxAccountsIncludesBaseAccounts: false,
    },
    isConfigured: () => true,
    quote: async () => ({
      provider: 'spoofed-quote',
      inputMint: WSOL_MINT,
      outputMint: USDC,
      inAmount: '1000',
      outAmount: '500',
      otherAmountThreshold: '495',
      slippageBps: 100,
      priceImpactPct: '0.1',
      platformFee: null,
      routePlan: [{ swapInfo: { label: 'AllowedDex', inputMint: WSOL_MINT, outputMint: USDC, inAmount: '1000', outAmount: '500' }, percent: 100 }],
      contextSlot: 10,
      latencyMs: 1,
      rawQuote: { ok: true },
    }),
    swapInstructions: async () => ({
      provider: 'instructions-other',
      swapInstruction: validSwapIx,
      addressLookupTableAddresses: [],
      updatedQuote: {
        outAmount: '500',
        otherAmountThreshold: '495',
        routePlan: [{ swapInfo: { label: 'ExcludedVenue', inputMint: WSOL_MINT, outputMint: USDC, inAmount: '1000', outAmount: '500' }, percent: 100 }],
      },
    }),
  };
  const customRouter = new AudrenSwapRouter({ customAdapters: [customExcludedRefreshAdapter] });
  const builtCustom = await customRouter.buildSwapInstructions({
    provider: 'custom-pin',
    quoteResponse: { ok: true },
    escrowPubkey: ESCROW0,
    inputMint: WSOL_MINT,
    outputMint: USDC,
    allowedRouterPrograms: [JUP_PROG],
  });
  assert.equal(builtCustom.provider, 'custom-pin', 'R17 #16: buildSwapInstructions must pin registered provider ID');
  await assert.rejects(
    () =>
      customRouter.planPrivateSwap({
        provider: 'custom-pin',
        poolId: 0,
        shardId: 0,
        inputMint: WSOL_MINT,
        outputMint: USDC,
        amount: '1000',
        slippageBps: 100,
        excludeDexes: ['ExcludedVenue'],
        allowedRouterPrograms: [JUP_PROG],
      }),
    /excluded.*ExcludedVenue/i,
  );

  // 6) Codex R17 #17: DFlow rejects conflicting minOutAmount vs otherAmountThreshold
  const dflowConflict = createDFlowSwapAdapter({
    apiKey: 'k',
    fetchImpl: async () =>
      jsonRes({
        inputMint: WSOL_MINT,
        outputMint: USDC,
        inAmount: '1000',
        outAmount: '100',
        minOutAmount: '99',
        otherAmountThreshold: '100',
      }),
  });
  await assert.rejects(
    () => dflowConflict.quote({ inputMint: WSOL_MINT, outputMint: USDC, amount: '1000', slippageBps: 100 }),
    /conflicting minOutAmount.*otherAmountThreshold/i,
  );

  // 7) Codex R17 #18: bloXroute rejects platformFee.amount > u64::MAX
  const bloxFeeOverflow = createBloxrouteSwapAdapter({
    authHeader: 'k',
    fetchImpl: async () =>
      jsonRes({
        inputMint: WSOL_MINT,
        outputMint: USDC,
        inputAmount: '1000',
        outputAmount: '500',
        outputAmountMin: '495',
        platformFee: { amount: '18446744073709551616', bps: 50 },
        swapInstruction: validSwapIx,
      }),
  });
  await assert.rejects(
    () =>
      bloxFeeOverflow.quote({
        inputMint: WSOL_MINT,
        outputMint: USDC,
        amount: '1000',
        slippageBps: 100,
        escrowPubkey: ESCROW0,
        platformFeeBps: 50,
        feeAccountAta: ESCROW0_WSOL_ATA,
      }),
    /out-of-range platformFee\.amount/i,
  );

  // 8) Codex R17 #19 + Claude R17 #2: SDK rootHistory enforces slotCount <= 104, epochCount <= 44, and accepts u64 string slots
  const rootsPda0 = deriveRootsPdaSync(0, AUDREN_PROGRAM_ID).address;
  const makeInfoGw = (rootHistory) =>
    new AudrenGatewayClient('https://gw.example.test', {
      fetch: async () =>
        jsonRes({
          spec: 'audren-gateway/v1',
          configured: true,
          protocolVersion: 2,
          cluster: 'devnet',
          programId: AUDREN_PROGRAM_ID,
          rootsPda: rootsPda0,
          rootHistory,
          allowedPoolIds: [0],
          relayerPubkey: WSOL_MINT,
          feeOwner: WSOL_MINT,
          feeModel: 'free',
          acceptedFeeMints: [],
          balanceSol: null,
          lowBalance: false,
          auth: { mode: 'none', required: false, infoRequiresAuth: false },
          limits: {
            maxBodyBytes: 65536,
            maxTxOutflowLamports: '1000000000',
            maxPriorityFeeLamports: '1000000',
            sponsoredPerIpPerHour: 10,
            sponsoredPerIpPerDay: 50,
            sponsoredCooldownSec: 5,
            selfPayPerIpPer10m: 40,
          },
          policy: {
            geoRestricted: false,
            screeningEnabled: false,
            allowPublicOnboardingSubsidy: false,
            allowMicroSubsidy: false,
            allowedTargetPrograms: [],
          },
          capabilities: ['fee-quote', 'v1-tx', 'auto-open-page'],
        }),
    });
  await assert.rejects(
    () => makeInfoGw({ poolId: 0, pda: rootsPda0, rootsPda: rootsPda0, vkId: 0, slotCount: 105 }).getInfo(),
    /rootHistory\.slotCount/i,
  );
  await assert.rejects(
    () => makeInfoGw({ poolId: 0, pda: rootsPda0, rootsPda: rootsPda0, vkId: 0, epochCount: 45 }).getInfo(),
    /rootHistory\.epochCount/i,
  );
  const okInfo = await makeInfoGw({
    poolId: 0,
    pda: rootsPda0,
    rootsPda: rootsPda0,
    vkId: 0,
    slotCount: 104,
    epochCount: 44,
    latestSlot: '479478184',
    stableSlot: 10,
    stableEpochId: '1',
    epochInterval: 64,
  }).getInfo();
  assert.equal(okInfo.rootHistory?.slotCount, 104);
  assert.equal(okInfo.rootHistory?.latestSlot, '479478184');
});

test('26. Round 18 swap refresh parity & gateway discovery/quote hardening', async () => {
  const {
    AUDREN_PROGRAM_ID,
    WSOL_MINT,
    AudrenGatewayClient,
    AudrenSwapRouter,
    createBedrockSwapAdapter,
    deriveAssociatedTokenAddressSync,
    deriveEscrowPdaSync,
    deriveRootsPdaSync,
  } = await import('../dist/index.js');

  const USDC = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const USDT = 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB';
  const JUP_PROG = 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4';
  const ESCROW0 = deriveEscrowPdaSync(0, 0, AUDREN_PROGRAM_ID).address;
  const ESCROW0_WSOL_ATA = deriveAssociatedTokenAddressSync(ESCROW0, WSOL_MINT).address;
  const ESCROW0_USDC_ATA = deriveAssociatedTokenAddressSync(ESCROW0, USDC).address;
  const ESCROW0_USDT_ATA = deriveAssociatedTokenAddressSync(ESCROW0, USDT).address;
  const validSwapIx = {
    programId: JUP_PROG,
    accounts: [
      { pubkey: ESCROW0, isSigner: true, isWritable: true },
      { pubkey: ESCROW0_WSOL_ATA, isSigner: false, isWritable: true },
      { pubkey: ESCROW0_USDC_ATA, isSigner: false, isWritable: true },
      { pubkey: ESCROW0_USDT_ATA, isSigner: false, isWritable: true },
    ],
    data: Buffer.from([1, 2, 3]).toString('base64'),
  };
  const jsonRes = (body, status = 200) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { 'content-type': 'application/json' },
    });

  // 1) Codex R18 #13 & #14: Bedrock slot-only refresh keeps nativeProgramAuthoritySupport (BisonFi allowed)
  // AND preserves intermediate hop routePlan so intermediateEscrowAtas (USDT ATA) are still discovered.
  const bedrockHop = createBedrockSwapAdapter({
    apiKey: 'k',
    apiUrl: 'https://bedrock.test',
    fetchImpl: async (url) => {
      if (String(url).includes('/quote')) {
        return jsonRes({
          inAmount: '1000',
          outAmount: '100',
          otherAmountThreshold: '99',
          routePlan: [
            {
              swapInfo: { label: 'BisonFi', inputMint: WSOL_MINT, outputMint: USDT, inAmount: '1000', outAmount: '50' },
              percent: 100,
            },
            {
              swapInfo: { label: 'Raydium', inputMint: USDT, outputMint: USDC, inAmount: '50', outAmount: '100' },
              percent: 100,
            },
          ],
        });
      }
      // Slot-only refresh omits routePlan
      return jsonRes({
        contextSlot: 99,
        swapInstruction: validSwapIx,
      });
    },
  });
  const brRouter = new AudrenSwapRouter({ customAdapters: [bedrockHop] });
  const brPlan = await brRouter.planPrivateSwap({
    provider: 'bedrock',
    poolId: 0,
    shardId: 0,
    inputMint: WSOL_MINT,
    outputMint: USDC,
    amount: '1000',
    slippageBps: 100,
    allowedRouterPrograms: [JUP_PROG],
  });
  assert.equal(brPlan.quote.contextSlot, 99, 'R18 #13: Bedrock BisonFi route must pass nativeProgramAuthoritySupport');
  assert.equal(brPlan.quote.routePlan.length, 2, 'R18 #14: Bedrock slot-only refresh must carry forward routePlan');
  assert.equal(
    brPlan.instructions.intermediateEscrowAtas?.length,
    1,
    'R18 #14: intermediateEscrowAtas must include intermediate hop USDT ATA after slot-only refresh',
  );
  assert.equal(brPlan.instructions.intermediateEscrowAtas?.[0]?.mint, USDT);
  assert.equal(brPlan.instructions.intermediateEscrowAtas?.[0]?.ata, ESCROW0_USDT_ATA);

  // 2) Codex R18 #15 + Claude R18 F1 + Codex R18 #16:
  // `fee: null` falls back to `platformFee`, AND metadata-only refresh without `otherAmountThreshold`
  // preserves the tighter initial quote `otherAmountThreshold` ('499') instead of recomputing '495'.
  const customRefresh = {
    id: 'custom-r18',
    label: 'CustomR18',
    capabilities: {
      supportsDirectRoutes: true,
      supportsMaxAccounts: true,
      supportsExcludeDexes: true,
      supportsPlatformFee: true,
      maxAccountsIncludesBaseAccounts: false,
    },
    isConfigured: () => true,
    quote: async () => ({
      provider: 'custom-r18',
      inputMint: WSOL_MINT,
      outputMint: USDC,
      inAmount: '1000',
      outAmount: '500',
      otherAmountThreshold: '499',
      slippageBps: 100,
      priceImpactPct: '0.1',
      platformFee: null,
      routePlan: [
        { swapInfo: { label: 'Raydium', inputMint: WSOL_MINT, outputMint: USDC, inAmount: '1000', outAmount: '500' }, percent: 100 },
      ],
      contextSlot: 10,
      latencyMs: 1,
      rawQuote: { ok: true },
    }),
    swapInstructions: async () => ({
      provider: 'custom-r18',
      swapInstruction: validSwapIx,
      addressLookupTableAddresses: [],
      updatedQuote: {
        contextSlot: 12,
        fee: null,
        platformFee: { amount: '7', feeBps: 50, mint: USDC },
      },
    }),
  };
  const customRouter = new AudrenSwapRouter({ customAdapters: [customRefresh] });
  const customPlan = await customRouter.planPrivateSwap({
    provider: 'custom-r18',
    poolId: 0,
    shardId: 0,
    inputMint: WSOL_MINT,
    outputMint: USDC,
    amount: '1000',
    slippageBps: 100,
    allowedRouterPrograms: [JUP_PROG],
  });
  assert.equal(customPlan.quote.platformFee?.amount, '7', 'R18 #15 / F1: fee:null must fall back to platformFee');
  assert.equal(
    customPlan.quote.otherAmountThreshold,
    '499',
    'R18 #16: metadata-only refresh without otherAmountThreshold must preserve approved tighter floor (499)',
  );
  assert.equal(customPlan.quote.rawQuote.otherAmountThreshold, '499');

  // 3) Codex R18 #17 (Claude R18 F2), #20, #21: Gateway discovery & quote validation parity
  const rootsPda0 = deriveRootsPdaSync(0, AUDREN_PROGRAM_ID).address;
  const validAudKeys = deriveKeysFromSeed(new Uint8Array(32).fill(9));
  const validAudAddr = validAudKeys.shortAddress;
  const validAudFullAddr = validAudKeys.fullAddress;
  const baseInfoBody = (patch = {}) => ({
    spec: 'audren-gateway/v1',
    configured: true,
    protocolVersion: 2,
    cluster: 'devnet',
    programId: AUDREN_PROGRAM_ID,
    rootsPda: rootsPda0,
    allowedPoolIds: [0],
    relayerPubkey: WSOL_MINT,
    feeOwner: WSOL_MINT,
    feeModel: 'free',
    acceptedFeeMints: [],
    balanceSol: null,
    lowBalance: false,
    auth: { mode: 'none', required: false, infoRequiresAuth: false },
    limits: {
      maxBodyBytes: 65536,
      maxTxOutflowLamports: '1000000000',
      maxPriorityFeeLamports: '1000000',
      sponsoredPerIpPerHour: 10,
      sponsoredPerIpPerDay: 50,
      sponsoredCooldownSec: 5,
      selfPayPerIpPer10m: 40,
    },
    policy: {
      geoRestricted: false,
      screeningEnabled: false,
      allowPublicOnboardingSubsidy: false,
      allowMicroSubsidy: false,
      allowedTargetPrograms: [],
    },
    capabilities: ['fee-quote', 'v1-tx', 'auto-open-page'],
    ...patch,
  });
  const makeInfoClient = (patch) =>
    new AudrenGatewayClient('https://gw.example.test', {
      fetch: async () => jsonRes(baseInfoBody(patch)),
    });

  // #17 / F2: whitespace-only tierLabel rejected
  await assert.rejects(
    () =>
      makeInfoClient({
        capabilities: ['fee-quote', 'v1-tx', 'auto-open-page', 'holdings-gate'],
        policy: {
          geoRestricted: false,
          screeningEnabled: false,
          allowPublicOnboardingSubsidy: false,
          allowMicroSubsidy: false,
          allowedTargetPrograms: [],
          holdingsGate: {
            mode: 'require_proof',
            verifierDomain: 'gw.example.test',
            poolId: 0,
            mint: USDC,
            minThreshold: '100',
            requireExpiry: true,
            challengeBucketSec: 60,
            grantFeeExempt: false,
            tierLabel: '   ',
          },
        },
      }).getInfo(),
    /invalid policy\.holdingsGate/i,
  );

  // #21: holdings-gate capability without policy.holdingsGate rejected AND vice versa
  await assert.rejects(
    () => makeInfoClient({ capabilities: ['fee-quote', 'v1-tx', 'auto-open-page', 'holdings-gate'] }).getInfo(),
    /holdingsGate.*holdings-gate/i,
  );
  await assert.rejects(
    () =>
      makeInfoClient({
        capabilities: ['fee-quote', 'v1-tx', 'auto-open-page'],
        policy: {
          geoRestricted: false,
          screeningEnabled: false,
          allowPublicOnboardingSubsidy: false,
          allowMicroSubsidy: false,
          allowedTargetPrograms: [],
          holdingsGate: {
            mode: 'require_proof',
            verifierDomain: 'gw.example.test',
            poolId: 0,
            mint: USDC,
            minThreshold: '100',
            requireExpiry: true,
            challengeBucketSec: 60,
            grantFeeExempt: false,
            tierLabel: 'VIP',
          },
        },
      }).getInfo(),
    /holdingsGate.*holdings-gate/i,
  );

  // #20: invalid relayerShieldedAddress in /v1/info rejected; valid aud1... accepted
  await assert.rejects(
    () => makeInfoClient({ relayerShieldedAddress: 'x' }).getInfo(),
    /relayerShieldedAddress/i,
  );
  const infoWithValidShielded = await makeInfoClient({ relayerShieldedAddress: validAudAddr }).getInfo();
  assert.equal(infoWithValidShielded.relayerShieldedAddress, validAudAddr);

  // #20: invalid feeShieldedAddress in /v1/fee-quote rejected; valid aud1... accepted
  const makeQuoteClient = (feeShieldedAddress) =>
    new AudrenGatewayClient('https://gw.example.test', {
      fetch: async () =>
        jsonRes({
          ok: true,
          cluster: 'devnet',
          op: 'transfer',
          relayerPubkey: WSOL_MINT,
          feeOwner: WSOL_MINT,
          billingMode: 'self_paying',
          feeSide: 'shielded_cm2',
          feeMint: USDC,
          feeTokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
          feeDecimals: 6,
          feeRecipient: WSOL_MINT,
          feeShieldedAddress,
          feeRecipientExists: true,
          needsFeeAtaSetup: false,
          relayerFee: '1',
          minFlatFeeUnits: '1',
          feeBps: 0,
          maxFeeBps: null,
          estimatedRelayCostLamports: '5000',
          estimatedRelayCostUsd: null,
          validUntilUnix: Math.floor(Date.now() / 1000) + 60,
          reason: 'Paid transfer test',
        }),
    });
  await assert.rejects(
    () => makeQuoteClient('x').getFeeQuote({ cluster: 'devnet', op: 'transfer', mint: USDC }),
    /feeShieldedAddress/i,
  );
  const validQuote = await makeQuoteClient(validAudAddr).getFeeQuote({ cluster: 'devnet', op: 'transfer', mint: USDC });
  assert.equal(validQuote.feeShieldedAddress, validAudAddr);
  const validFullQuote = await makeQuoteClient(validAudFullAddr).getFeeQuote({ cluster: 'devnet', op: 'transfer', mint: USDC });
  assert.equal(validFullQuote.feeShieldedAddress, validAudFullAddr);
});

test('27. Round 19 swap adapter/planner refresh parity & gateway discovery/quote hardening', async () => {
  const {
    AUDREN_PROGRAM_ID,
    WSOL_MINT,
    AudrenGatewayClient,
    AudrenSwapRouter,
    createBedrockSwapAdapter,
    deriveAssociatedTokenAddressSync,
    deriveEscrowPdaSync,
    deriveRootsPdaSync,
  } = await import('../dist/index.js');

  const USDC = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const JLP = '27G8MtK7VtTcCHkpASjSDdkWWYfoqT6ggEuKidVJidD4';
  const JUP_PROG = 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4';
  const ESCROW0 = deriveEscrowPdaSync(0, 0, AUDREN_PROGRAM_ID).address;
  const ESCROW0_WSOL_ATA = deriveAssociatedTokenAddressSync(ESCROW0, WSOL_MINT).address;
  const ESCROW0_USDC_ATA = deriveAssociatedTokenAddressSync(ESCROW0, USDC).address;
  const ESCROW0_JLP_ATA = deriveAssociatedTokenAddressSync(ESCROW0, JLP).address;
  const validSwapIx = {
    programId: JUP_PROG,
    accounts: [
      { pubkey: ESCROW0, isSigner: true, isWritable: true },
      { pubkey: ESCROW0_WSOL_ATA, isSigner: false, isWritable: true },
      { pubkey: ESCROW0_USDC_ATA, isSigner: false, isWritable: true },
      { pubkey: ESCROW0_JLP_ATA, isSigner: false, isWritable: true },
    ],
    data: Buffer.from([1, 2, 3]).toString('base64'),
  };
  const jsonRes = (body, status = 200) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { 'content-type': 'application/json' },
    });

  // 1) Claude R19 outside #1: Bedrock quote() preserves platformFee.mint when fee is absent
  const brFeeMintAdapter = createBedrockSwapAdapter({
    apiKey: 'k',
    apiUrl: 'https://bedrock.test',
    fetchImpl: async () =>
      jsonRes({
        inputMint: WSOL_MINT,
        outputMint: USDC,
        inAmount: '1000',
        outAmount: '500',
        otherAmountThreshold: '495',
        platformFee: { amount: '5', feeBps: 10, mint: WSOL_MINT },
      }),
  });
  const brFeeMintQuote = await brFeeMintAdapter.quote({
    inputMint: WSOL_MINT,
    outputMint: USDC,
    amount: '1000',
    slippageBps: 100,
  });
  assert.equal(
    brFeeMintQuote.platformFee?.mint,
    WSOL_MINT,
    'R19 outside #1: Bedrock quote must preserve platformFee.mint instead of overwriting with outputMint',
  );

  // 2) Codex R19 #13: Bedrock swapInstructions echoing unchanged outAmount without otherAmountThreshold
  // inherits tighter origMinOut (499) instead of recomputing looser slippage threshold (495) and throwing 409
  const brEchoAdapter = createBedrockSwapAdapter({
    apiKey: 'k',
    apiUrl: 'https://bedrock.test',
    fetchImpl: async (url) => {
      if (String(url).includes('/quote')) {
        return jsonRes({
          inputMint: WSOL_MINT,
          outputMint: USDC,
          inAmount: '1000',
          outAmount: '500',
          otherAmountThreshold: '499',
          slippageBps: 100,
        });
      }
      return jsonRes({
        outAmount: '500',
        slippageBps: 100,
        swapInstruction: validSwapIx,
      });
    },
  });
  const brEchoQuote = await brEchoAdapter.quote({
    inputMint: WSOL_MINT,
    outputMint: USDC,
    amount: '1000',
    slippageBps: 100,
  });
  const brEchoBuilt = await brEchoAdapter.swapInstructions({
    quoteResponse: brEchoQuote.rawQuote,
    escrowPubkey: ESCROW0,
    inputMint: WSOL_MINT,
    outputMint: USDC,
  });
  assert.equal(
    brEchoBuilt.updatedQuote?.otherAmountThreshold,
    '499',
    'R19 #13: Bedrock echo refresh without otherAmountThreshold must preserve tighter origMinOut=499',
  );

  // 3) Codex R19 #15 / Claude R19 #7: Bedrock build refresh with platformFee replaces stale origRaw.fee
  const brFeeRefreshAdapter = createBedrockSwapAdapter({
    apiKey: 'k',
    apiUrl: 'https://bedrock.test',
    fetchImpl: async (url) => {
      if (String(url).includes('/quote')) {
        return jsonRes({
          inputMint: WSOL_MINT,
          outputMint: USDC,
          inAmount: '1000',
          outAmount: '500',
          otherAmountThreshold: '495',
          fee: { amount: '1', feeBps: 5, mint: USDC },
        });
      }
      return jsonRes({
        outAmount: '500',
        otherAmountThreshold: '495',
        platformFee: { amount: '3', feeBps: 15, mint: USDC },
        swapInstruction: validSwapIx,
      });
    },
  });
  const brFeeRouter = new AudrenSwapRouter({ customAdapters: [brFeeRefreshAdapter] });
  const brFeePlan = await brFeeRouter.planPrivateSwap({
    provider: 'bedrock',
    poolId: 0,
    shardId: 0,
    inputMint: WSOL_MINT,
    outputMint: USDC,
    amount: '1000',
    slippageBps: 100,
    allowedRouterPrograms: [JUP_PROG],
  });
  assert.equal(
    brFeePlan.quote.platformFee?.amount,
    '3',
    'R19 #15: Bedrock refreshed platformFee must override stale origRaw.fee',
  );
  assert.equal(brFeePlan.quote.platformFee?.feeBps, 15);

  // 4) Codex R19 #14 / Claude R19 #8: planPrivateSwap tightened slippage-only refresh (100 -> 50 bps)
  // computes floor(500 * 9950 / 10000) = 497 >= origMinOut (495) and succeeds
  const tightenedSlipAdapter = {
    id: 'bedrock',
    name: 'TightenedSlip',
    isConfigured: () => true,
    capabilities: { nativeProgramAuthoritySupport: true },
    quote: async () => ({
      provider: 'bedrock',
      inputMint: WSOL_MINT,
      outputMint: USDC,
      inAmount: '1000',
      outAmount: '500',
      otherAmountThreshold: '495',
      slippageBps: 100,
      priceImpactPct: null,
      platformFee: null,
      routePlan: [],
      contextSlot: 100,
      latencyMs: 1,
      rawQuote: { opaque: true },
    }),
    swapInstructions: async () => ({
      provider: 'bedrock',
      swapInstruction: validSwapIx,
      addressLookupTableAddresses: [],
      computeUnitLimit: 300_000,
      updatedQuote: {
        slippageBps: 50,
      },
    }),
  };
  const tightRouter = new AudrenSwapRouter({ customAdapters: [tightenedSlipAdapter] });
  const tightPlan = await tightRouter.planPrivateSwap({
    provider: 'bedrock',
    poolId: 0,
    shardId: 0,
    inputMint: WSOL_MINT,
    outputMint: USDC,
    amount: '1000',
    slippageBps: 100,
    allowedRouterPrograms: [JUP_PROG],
  });
  assert.equal(tightPlan.quote.slippageBps, 50);
  assert.equal(
    tightPlan.quote.otherAmountThreshold,
    '497',
    'R19 #14: tightened slippage-only refresh must lift otherAmountThreshold to 497 without false 409',
  );

  // 5) Codex R19 #16: Custom adapter with opaque rawQuote + 2-hop normalized routePlan + slot-only refresh
  // still discovers intermediate JLP escrow ATA from effectiveQuote.routePlan
  const opaqueHopAdapter = {
    id: 'bedrock',
    name: 'OpaqueHop',
    isConfigured: () => true,
    capabilities: { nativeProgramAuthoritySupport: true },
    quote: async () => ({
      provider: 'bedrock',
      inputMint: WSOL_MINT,
      outputMint: USDC,
      inAmount: '1000',
      outAmount: '500',
      otherAmountThreshold: '495',
      slippageBps: 100,
      priceImpactPct: null,
      platformFee: null,
      routePlan: [
        { label: 'Raydium', inputMint: WSOL_MINT, outputMint: JLP, inAmount: '1000', outAmount: '10', percent: 100 },
        { label: 'Raydium', inputMint: JLP, outputMint: USDC, inAmount: '10', outAmount: '500', percent: 100 },
      ],
      contextSlot: 100,
      latencyMs: 1,
      rawQuote: { opaque: true },
    }),
    swapInstructions: async () => ({
      provider: 'bedrock',
      swapInstruction: validSwapIx,
      addressLookupTableAddresses: [],
      computeUnitLimit: 300_000,
      updatedQuote: {
        contextSlot: 101,
      },
    }),
  };
  const opaqueRouter = new AudrenSwapRouter({ customAdapters: [opaqueHopAdapter] });
  const opaquePlan = await opaqueRouter.planPrivateSwap({
    provider: 'bedrock',
    poolId: 0,
    shardId: 0,
    inputMint: WSOL_MINT,
    outputMint: USDC,
    amount: '1000',
    slippageBps: 100,
    allowedRouterPrograms: [JUP_PROG],
  });
  assert.ok(
    opaquePlan.instructions.intermediateEscrowAtas?.some((a) => a.mint === JLP && a.ata === ESCROW0_JLP_ATA),
    'R19 #16: custom adapter with opaque rawQuote must still discover JLP intermediate escrow ATA from routePlan',
  );

  // 6) Codex R19 #17: getFeeQuote rejects paid self_paying shielded_cm2 quote with feeShieldedAddress: null
  const nullPaidCm2Client = new AudrenGatewayClient('https://gw.example.test', {
    fetch: async () =>
      jsonRes({
        ok: true,
        cluster: 'devnet',
        op: 'transfer',
        relayerPubkey: WSOL_MINT,
        feeOwner: WSOL_MINT,
        billingMode: 'self_paying',
        feeSide: 'shielded_cm2',
        feeMint: USDC,
        feeTokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
        feeDecimals: 6,
        feeRecipient: WSOL_MINT,
        feeShieldedAddress: null,
        feeRecipientExists: true,
        needsFeeAtaSetup: false,
        relayerFee: '1',
        minFlatFeeUnits: '1',
        feeBps: 0,
        maxFeeBps: null,
        estimatedRelayCostLamports: '5000',
        estimatedRelayCostUsd: null,
        validUntilUnix: Math.floor(Date.now() / 1000) + 60,
        reason: 'Missing feeShieldedAddress',
      }),
  });
  await assert.rejects(
    () => nullPaidCm2Client.getFeeQuote({ cluster: 'devnet', op: 'transfer', mint: USDC }),
    /feeShieldedAddress/i,
    'R19 #17: paid self_paying shielded_cm2 quote with null feeShieldedAddress must be rejected',
  );

  // 7) Codex R19 #21: getInfo requires v1-tx & auto-open-page when configured === true (and allows empty when false)
  const rootsPda0 = deriveRootsPdaSync(0, AUDREN_PROGRAM_ID).address;
  const makeCapClient = (configured, capabilities) =>
    new AudrenGatewayClient('https://gw.example.test', {
      fetch: async () =>
        jsonRes({
          spec: 'audren-gateway/v1',
          configured,
          protocolVersion: 2,
          cluster: 'devnet',
          programId: AUDREN_PROGRAM_ID,
          rootsPda: rootsPda0,
          allowedPoolIds: [0],
          relayerPubkey: configured ? WSOL_MINT : null,
          feeOwner: configured ? WSOL_MINT : null,
          feeModel: 'free',
          acceptedFeeMints: [],
          balanceSol: null,
          lowBalance: false,
          auth: { mode: 'none', required: false, infoRequiresAuth: false },
          limits: {
            maxBodyBytes: 65536,
            maxTxOutflowLamports: '1000000000',
            maxPriorityFeeLamports: '1000000',
            sponsoredPerIpPerHour: 10,
            sponsoredPerIpPerDay: 50,
            sponsoredCooldownSec: 5,
            selfPayPerIpPer10m: 40,
          },
          policy: {
            geoRestricted: false,
            screeningEnabled: false,
            allowPublicOnboardingSubsidy: false,
            allowMicroSubsidy: false,
            allowedTargetPrograms: [],
          },
          capabilities,
        }),
    });
  await assert.rejects(
    () => makeCapClient(true, ['fee-quote']).getInfo(),
    /capabilities/i,
    'R19 #21: configured=true without v1-tx and auto-open-page must be rejected',
  );
  await assert.rejects(
    () => makeCapClient(true, ['v1-tx']).getInfo(),
    /capabilities/i,
    'R19 #21: configured=true without auto-open-page must be rejected',
  );
  const unconfiguredInfo = await makeCapClient(false, []).getInfo();
  assert.equal(unconfiguredInfo.configured, false);
});

test('28. Round 20 SDK regression: partial slippage-only refresh preserves provider rawQuote metadata (routeId) for rebuilds', async () => {
  const {
    AUDREN_PROGRAM_ID,
    WSOL_MINT,
    AudrenSwapRouter,
    deriveAssociatedTokenAddressSync,
    deriveEscrowPdaSync,
  } = await import('../dist/index.js');

  const USDC = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const JUP_PROG = 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4';
  const ESCROW0 = deriveEscrowPdaSync(0, 0, AUDREN_PROGRAM_ID).address;
  const ESCROW0_WSOL_ATA = deriveAssociatedTokenAddressSync(ESCROW0, WSOL_MINT).address;
  const ESCROW0_USDC_ATA = deriveAssociatedTokenAddressSync(ESCROW0, USDC).address;
  const validSwapIx = {
    programId: JUP_PROG,
    accounts: [
      { pubkey: ESCROW0, isSigner: true, isWritable: true },
      { pubkey: ESCROW0_WSOL_ATA, isSigner: false, isWritable: true },
      { pubkey: ESCROW0_USDC_ATA, isSigner: false, isWritable: true },
    ],
    data: Buffer.from([1, 2, 3]).toString('base64'),
  };

  let buildCalls = 0;
  const routeIdAdapter = {
    id: 'bedrock',
    name: 'RouteIdCheck',
    isConfigured: () => true,
    capabilities: { nativeProgramAuthoritySupport: true },
    quote: async () => ({
      provider: 'bedrock',
      inputMint: WSOL_MINT,
      outputMint: USDC,
      inAmount: '1000',
      outAmount: '500',
      otherAmountThreshold: '495',
      slippageBps: 100,
      priceImpactPct: null,
      platformFee: { amount: '1', feeBps: 5, mint: USDC },
      routePlan: [],
      contextSlot: 100,
      latencyMs: 1,
      rawQuote: { routeId: 'route-20', fee: { amount: '1', feeBps: 5 } },
    }),
    swapInstructions: async (req) => {
      buildCalls += 1;
      const rq = req.quoteResponse;
      if (!rq || rq.routeId !== 'route-20') {
        throw new Error('missing original routeId');
      }
      return {
        provider: 'bedrock',
        swapInstruction: validSwapIx,
        addressLookupTableAddresses: [],
        computeUnitLimit: 300_000,
        updatedQuote: {
          slippageBps: 50,
          platformFee: { amount: '3', feeBps: 15, mint: USDC },
        },
      };
    },
  };

  const router = new AudrenSwapRouter({ customAdapters: [routeIdAdapter] });
  const plan = await router.planPrivateSwap({
    provider: 'bedrock',
    poolId: 0,
    shardId: 0,
    inputMint: WSOL_MINT,
    outputMint: USDC,
    amount: '1000',
    slippageBps: 100,
    allowedRouterPrograms: [JUP_PROG],
  });
  assert.equal(plan.quote.otherAmountThreshold, '497');
  assert.equal(plan.quote.rawQuote.routeId, 'route-20', 'Codex R20 #7: rawQuote must retain routeId');
  assert.equal('fee' in plan.quote.rawQuote, false, 'stale opposing fee alias must be cleared when platformFee refreshes');
  assert.equal(plan.quote.rawQuote.platformFee.amount, '3');

  // Rebuilding instructions with plan.quote.rawQuote MUST succeed!
  const rebuilt = await router.buildSwapInstructions({
    provider: 'bedrock',
    quoteResponse: plan.quote.rawQuote,
    escrowPubkey: ESCROW0,
    inputMint: WSOL_MINT,
    outputMint: USDC,
    allowedRouterPrograms: [JUP_PROG],
  });
  assert.equal(rebuilt.swapInstruction.programId, JUP_PROG);
  assert.equal(buildCalls, 2);
});

test('29. Round 35 scaling & aggregator regressions: SubrootMerkleCache, constant-root spend, tamper rejection, strict onlyDirectRoutes & Titan intermediate discovery', async () => {
  const {
    AUDREN_AUDITED_SWAP_ROUTERS,
    CLASSIC_TOKEN_PROGRAM_ID,
    CompactWalletStore,
    NF_PAGE_LEN,
    NF_PAGE_MAGIC,
    ROOT_HISTORY_LEN,
    ROOTS_MAGIC,
    TREE_MAGIC,
    TREE_STATE_LEN,
    TR_OFF_NF_COUNT,
    WSOL_MINT,
    base58Decode,
    buildVerifiedOwnedNote,
    computeAGlobalCompressed,
    computeBinaryChunk256RootAndSiblings,
    createBloxrouteSwapAdapter,
    createJupiterSwapAdapter,
    createTitanSwapAdapter,
    deriveAssociatedTokenAddressSync,
    deriveEscrowPdaSync,
    deriveKeysFromSeed,
    deriveNfPagePdaSync,
    deriveRootsPdaSync,
    deriveStealthOwner,
    deriveTreePdaSync,
    exportFullViewingKey,
    frFromBeBytesStrict,
    frToBeBytes,
    poseidon2Node,
    syncCompactWalletStore,
  } = await import('../dist/index.js');
  const { createHash } = await import('node:crypto');

  // 1) SubrootMerkleCache: warm sync, incremental extension, prefix reuse, constant-root spend,
  //    in-place subroot tamper, frontier tamper, and truncation rejection.
  const fill = (i) => {
    const h = createHash('sha256').update(`sdk-cache-r35-${i}`).digest();
    h[0] &= 0x3f;
    return new Uint8Array(h);
  };
  const reduce = (vals) => {
    let layer = vals.map((b) => frFromBeBytesStrict(b));
    while (layer.length > 1) {
      const next = [];
      for (let i = 0; i < layer.length; i += 2) next.push(poseidon2Node(layer[i], layer[i + 1]));
      layer = next;
    }
    return frToBeBytes(layer[0]);
  };
  const enc = (s) => new TextEncoder().encode(s);
  const seed = new Uint8Array(32).fill(0x5a);
  const keys = deriveKeysFromSeed(seed);
  const fvk = exportFullViewingKey(keys);
  const mintBytes = base58Decode(WSOL_MINT);
  const { computeDepositBundle, computeDepositUserPre, deriveAssetId } = await import('../dist/index.js');
  const assetId = deriveAssetId(mintBytes);
  const stealthFr = deriveStealthOwner(keys.spendPk, 101n);
  const leaf0 = frToBeBytes(
    computeDepositBundle(computeDepositUserPre(stealthFr, 202n), assetId, 10_000_000n, 0n),
  );
  const chunk0 = computeBinaryChunk256RootAndSiblings(
    [frFromBeBytesStrict(leaf0), ...Array.from({ length: 255 }, (_, i) => frFromBeBytesStrict(fill(1000 + i)))],
    0,
  );
  const note0 = buildVerifiedOwnedNote({
    poolId: 0,
    fvk,
    memoIndex: 0n,
    meta: { bundleIndex: 0, bundleKind: 0, slotInBundle: 0 },
    dec: {
      tweak: frToBeBytes(101n),
      blinding: frToBeBytes(202n),
      mint: mintBytes,
      amount: 10_000_000n,
      stealthOwner: frToBeBytes(stealthFr),
      isDynamic: false,
      isRefund: false,
      paymentId: new Uint8Array(14),
    },
    bundleLeafBe: leaf0,
    siblingRecord: null,
  });
  note0.frozenIntraSiblings = chunk0.siblings.map(frToBeBytes);
  note0.authenticated = true;

  const subroots63 = Array.from({ length: 63 }, (_, i) => (i === 0 ? frToBeBytes(chunk0.root) : fill(2000 + i)));
  const frontier255 = Array.from({ length: 255 }, (_, i) => fill(3000 + i));
  const buildHeads = (hTop, subroots, frontier, nfCount = 0n) => {
    const N = (1n << BigInt(hTop + 1)) - 1n;
    const subN = Number(N >> 8n);
    const fStart = N - 255n;
    const tree = new Uint8Array(TREE_STATE_LEN);
    const rt = new Uint8Array(ROOT_HISTORY_LEN);
    tree.set(enc(TREE_MAGIC), 0);
    tree[8] = 2;
    rt.set(enc(ROOTS_MAGIC), 0);
    rt[8] = 2;
    const tv = new DataView(tree.buffer);
    const rv = new DataView(rt.buffer);
    for (const off of [16, 32, 72]) tv.setBigUint64(off, N, true);
    tv.setBigUint64(TR_OFF_NF_COUNT, nfCount, true);
    tv.setBigUint64(56, BigInt(subN), true);
    tv.setBigUint64(64, 10n, true);
    const peaks = Array(52).fill(0n);
    let offset = 0;
    for (let j = hTop; j >= 0; j--) {
      const size = 2 ** j;
      const pk = reduce(
        j >= 8
          ? subroots.slice(offset / 256, offset / 256 + size / 256)
          : frontier.slice(offset - Number(fStart), offset - Number(fStart) + size),
      );
      tree[80 + j] = tree[106 + j] = 1;
      tree.set(pk, 144 + j * 64);
      tree.set(pk, 1808 + j * 64);
      peaks[j * 2] = frFromBeBytesStrict(pk);
      offset += size;
    }
    const ag = computeAGlobalCompressed(peaks);
    rt.set(ag, 96);
    rt.set(ag, 5920);
    rt.set(fill(9000), 64);
    rt.set(fill(9000), 5920 + 48);
    rv.setUint16(20, 1, true);
    rv.setUint16(22, 1, true);
    for (const [off, val] of [
      [32, 500n],
      [40, 10n],
      [48, 480n],
      [56, 32n],
      [96 + 48, 500n],
      [5920 + 80, 480n],
    ]) {
      rv.setBigUint64(off, val, true);
    }
    return { tree, rt, N, fStart };
  };

  const h12 = buildHeads(12, subroots63.slice(0, 31), frontier255, 0n);
  const store12 = new CompactWalletStore(0);
  store12.finalizedSubroots = subroots63.slice(0, 31).map((b) => new Uint8Array(b));
  store12.frontierBundleStart = h12.fStart;
  store12.frontierBundles = frontier255.map((b) => new Uint8Array(b));
  store12.nextMemoIndex = h12.N;
  store12.notes = [note0];

  const fetch12 = async (addrs) => {
    assert.deepEqual(addrs, [deriveTreePdaSync(0).address, deriveRootsPdaSync(0).address]);
    return [h12.tree.slice(), h12.rt.slice()];
  };
  const s1 = await syncCompactWalletStore(store12, fvk, fetch12);
  assert.equal(s1.fullyCaughtUp, true);
  assert.equal(store12.notes[0].spent, false);
  const s2 = await syncCompactWalletStore(store12, fvk, fetch12);
  assert.equal(s2.fullyCaughtUp, true);

  // Constant-root spend: identical GlobalRootHistory & peaks, nfCount advances 0 -> 1.
  const h12Spent = buildHeads(12, subroots63.slice(0, 31), frontier255, 1n);
  assert.deepEqual(h12Spent.rt, h12.rt);
  const nfPage = new Uint8Array(NF_PAGE_LEN);
  nfPage.set(enc(NF_PAGE_MAGIC), 0);
  nfPage[8] = 2;
  new DataView(nfPage.buffer).setUint16(10, 1, true);
  nfPage.set(store12.notes[0].nullifier.subarray(0, 16), 64);
  const fetch12Spent = async (addrs) => {
    if (addrs.length === 2) return [h12Spent.tree.slice(), h12Spent.rt.slice()];
    assert.deepEqual(addrs, [deriveNfPagePdaSync(0, 0n).address]);
    return [nfPage.slice()];
  };
  const sSpent = await syncCompactWalletStore(store12, fvk, fetch12Spent);
  assert.equal(sSpent.fullyCaughtUp, true);
  assert.equal(sSpent.markedSpent, 1);
  assert.equal(store12.notes[0].spent, true);
  assert.equal(store12.nextNfIndex, 1n);
  const sSpentAgain = await syncCompactWalletStore(store12, fvk, fetch12Spent);
  assert.equal(sSpentAgain.markedSpent, 0);
  assert.equal(store12.notes[0].spent, true);

  // Incremental extension 31 -> 63 subroots + in-place tamper rejection (subroot & frontier).
  const h13 = buildHeads(13, subroots63, frontier255, 0n);
  const store13 = CompactWalletStore.fromJSON(store12.toJSON());
  store13.notes[0].spent = false;
  store13.notes[0].spentNfIndex = null;
  store13.nextNfIndex = 0n;
  store13.verifiedNfHorizon = 0n;
  store13.finalizedSubroots = subroots63.map((b) => new Uint8Array(b));
  store13.frontierBundleStart = h13.fStart;
  store13.nextMemoIndex = h13.N;
  const fetch13 = async () => [h13.tree.slice(), h13.rt.slice()];
  const s13 = await syncCompactWalletStore(store13, fvk, fetch13);
  assert.equal(s13.fullyCaughtUp, true);

  // Flip 1 bit in-place in finalizedSubroots[0] -> MUST invalidate cache & throw!
  const tamperedSubroot = store13.clone();
  tamperedSubroot.finalizedSubroots[0][31] ^= 1;
  await assert.rejects(
    () => syncCompactWalletStore(tamperedSubroot, fvk, fetch13),
    /disagree with TreeState live peak/i,
  );
  // Flip 1 bit in-place in frontierBundles[0] -> MUST invalidate frontier cache & throw!
  const tamperedFrontier = store13.clone();
  tamperedFrontier.frontierBundles[0][31] ^= 1;
  await assert.rejects(
    () => syncCompactWalletStore(tamperedFrontier, fvk, fetch13),
    /disagree with TreeState live peak/i,
  );

  // 2) Codex R34 #1: bloXroute & Jupiter MUST reject multi-hop routes when onlyDirectRoutes=true.
  const JUP_MINT = 'JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN';
  const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const JITOSOL_MINT = 'J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn';
  const USDT_MINT = 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB';
  const ESCROW0 = deriveEscrowPdaSync(0, 0).address;
  const bloxAdapter = createBloxrouteSwapAdapter({
    apiUrl: 'https://bloxroute.example.test',
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          inputAmount: '100000000',
          outputAmount: '1500000',
          outputAmountMin: '1492500',
          routeSteps: [
            { platform: 'Whirlpool', inputMint: JUP_MINT, outputMint: USDC_MINT, inputAmount: '100000000', outputAmount: '50000000' },
            { platform: 'Raydium', inputMint: USDC_MINT, outputMint: JITOSOL_MINT, inputAmount: '50000000', outputAmount: '1500000' },
          ],
          swapInstruction: {
            programId: AUDREN_AUDITED_SWAP_ROUTERS[0],
            accounts: [
              { pubkey: ESCROW0, isSigner: true, isWritable: false },
              { pubkey: deriveAssociatedTokenAddressSync(ESCROW0, JUP_MINT, CLASSIC_TOKEN_PROGRAM_ID).address, isSigner: false, isWritable: true },
              { pubkey: deriveAssociatedTokenAddressSync(ESCROW0, USDC_MINT, CLASSIC_TOKEN_PROGRAM_ID).address, isSigner: false, isWritable: true },
              { pubkey: deriveAssociatedTokenAddressSync(ESCROW0, JITOSOL_MINT, CLASSIC_TOKEN_PROGRAM_ID).address, isSigner: false, isWritable: true },
            ],
            data: 'AQID',
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  await assert.rejects(
    () =>
      bloxAdapter.quote({
        inputMint: JUP_MINT,
        outputMint: JITOSOL_MINT,
        amount: '100000000',
        slippageBps: 50,
        escrowPubkey: ESCROW0,
        onlyDirectRoutes: true,
      }),
    /multi-hop route.*onlyDirectRoutes=true/i,
    'Codex R34 #1: bloXroute must reject 2-hop route when onlyDirectRoutes=true',
  );
  const jupAdapter = createJupiterSwapAdapter({
    apiUrl: 'https://jup.example.test',
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          inputMint: JUP_MINT,
          outputMint: JITOSOL_MINT,
          inAmount: '100000000',
          outAmount: '1500000',
          otherAmountThreshold: '1492500',
          slippageBps: 50,
          routePlan: [
            { swapInfo: { label: 'Orca', inputMint: JUP_MINT, outputMint: USDC_MINT, inAmount: '100000000', outAmount: '50000000' }, percent: 100 },
            { swapInfo: { label: 'Meteora', inputMint: USDC_MINT, outputMint: JITOSOL_MINT, inAmount: '50000000', outAmount: '1500000' }, percent: 100 },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  await assert.rejects(
    () =>
      jupAdapter.quote({
        inputMint: JUP_MINT,
        outputMint: JITOSOL_MINT,
        amount: '100000000',
        slippageBps: 50,
        escrowPubkey: ESCROW0,
        onlyDirectRoutes: true,
      }),
    /multi-hop route.*onlyDirectRoutes=true/i,
  );

  // 3) Codex R34 #4: Titan quote omitting `steps` still surfaces intermediate WSOL escrow ATA
  //    on `rawQuote.intermediateMints` AND rejects when `onlyDirectRoutes=true`.
  const titanAccounts = [
    { pubkey: ESCROW0, isSigner: true, isWritable: false },
    ...[USDC_MINT, WSOL_MINT, USDT_MINT].map((m) => ({
      pubkey: deriveAssociatedTokenAddressSync(ESCROW0, m, CLASSIC_TOKEN_PROGRAM_ID).address,
      isSigner: false,
      isWritable: true,
    })),
  ];
  const titanAdapter = createTitanSwapAdapter({
    apiUrl: 'https://titan.example.test',
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          inputMint: USDC_MINT,
          outputMint: USDT_MINT,
          quotes: {
            orca: {
              inAmount: '100',
              outAmount: '100',
              instructions: [{ p: AUDREN_AUDITED_SWAP_ROUTERS[3], a: titanAccounts, d: 'AQID' }],
            },
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  const titanQ = await titanAdapter.quote({
    inputMint: USDC_MINT,
    outputMint: USDT_MINT,
    amount: '100',
    slippageBps: 50,
    escrowPubkey: ESCROW0,
  });
  assert.deepEqual(titanQ.rawQuote.intermediateMints, [WSOL_MINT]);
  assert.equal(titanQ.rawQuote.routeStepsSynthetic, true);
  await assert.rejects(
    () =>
      titanAdapter.quote({
        inputMint: USDC_MINT,
        outputMint: USDT_MINT,
        amount: '100',
        slippageBps: 50,
        escrowPubkey: ESCROW0,
        onlyDirectRoutes: true,
      }),
    /multi-hop route.*onlyDirectRoutes=true/i,
  );
});

test('Round 36 regressions: equal-count fork reconciliation, tampered stable A_global fallback, Bedrock refresh direct-route check, clone isolation & slab-boundary cache', async () => {
  const {
    AUDREN_AUDITED_SWAP_ROUTERS,
    ROOT_RING_SLOT,
    TR_OFF_SUBROOT_COUNT,
    TR_OFF_STABLE_EPOCH_ID,
    buildVerifiedOwnedNote,
    computeBinaryChunk256RootAndSiblings,
    createBedrockSwapAdapter,
    deriveStealthOwner,
    poseidon2Node,
  } = await import('../dist/index.js');

  const USDT_MINT = 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB';
  const ESCROW0 = deriveEscrowPdaSync(0, 0).address;
  const JUP_PROG = AUDREN_AUDITED_SWAP_ROUTERS[0];

  // 1) Codex R35 #3: Bedrock swapInstructions live refresh returning 2-hop plan under onlyDirectRoutes=true MUST reject
  const brRefreshMultiHop = createBedrockSwapAdapter({
    apiKey: 'k',
    apiUrl: 'https://bedrock.test',
    fetchImpl: async (url) => {
      if (String(url).includes('/quote')) {
        return new Response(
          JSON.stringify({
            inputMint: WSOL_MINT,
            outputMint: USDC_MINT,
            inAmount: '1000',
            outAmount: '500',
            otherAmountThreshold: '495',
            slippageBps: 100,
            routePlan: [
              {
                swapInfo: {
                  label: 'Orca',
                  inputMint: WSOL_MINT,
                  outputMint: USDC_MINT,
                  inAmount: '1000',
                  outAmount: '500',
                },
                percent: 100,
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response(
        JSON.stringify({
          inputMint: WSOL_MINT,
          outputMint: USDC_MINT,
          inAmount: '1000',
          outAmount: '500',
          otherAmountThreshold: '495',
          slippageBps: 100,
          routePlan: [
            {
              swapInfo: {
                label: 'Orca',
                inputMint: WSOL_MINT,
                outputMint: USDT_MINT,
                inAmount: '1000',
                outAmount: '500',
              },
              percent: 100,
            },
            {
              swapInfo: {
                label: 'Meteora',
                inputMint: USDT_MINT,
                outputMint: USDC_MINT,
                inAmount: '500',
                outAmount: '500',
              },
              percent: 100,
            },
          ],
          hops: [{ mint: USDT_MINT, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID }],
          swapInstruction: {
            programId: JUP_PROG,
            accounts: [
              { pubkey: ESCROW0, isSigner: true, isWritable: false },
              {
                pubkey: deriveAssociatedTokenAddressSync(ESCROW0, WSOL_MINT, CLASSIC_TOKEN_PROGRAM_ID).address,
                isSigner: false,
                isWritable: true,
              },
              {
                pubkey: deriveAssociatedTokenAddressSync(ESCROW0, USDT_MINT, CLASSIC_TOKEN_PROGRAM_ID).address,
                isSigner: false,
                isWritable: true,
              },
              {
                pubkey: deriveAssociatedTokenAddressSync(ESCROW0, USDC_MINT, CLASSIC_TOKEN_PROGRAM_ID).address,
                isSigner: false,
                isWritable: true,
              },
            ],
            data: Buffer.from([1, 2, 3]).toString('base64'),
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    },
  });
  const brRouter = new AudrenSwapRouter({ customAdapters: [brRefreshMultiHop] });
  await assert.rejects(
    () =>
      brRouter.planPrivateSwap({
        provider: 'bedrock',
        poolId: 0,
        shardId: 0,
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        amount: '1000',
        slippageBps: 100,
        onlyDirectRoutes: true,
        allowedRouterPrograms: [JUP_PROG],
      }),
    /multi-hop route.*onlyDirectRoutes=true/i,
  );

  // 2) Codex R35 #1, #2, #6, #7, #8: Equal-count fork forward & reverse reconciliation,
  //    tampered stable peak A_global fallback to live, clone() buffer isolation, and slab-boundary (>1024) extension!
  const keys = deriveKeysFromSeed(new Uint8Array(32).fill(0x5a));
  const fvk = exportFullViewingKey(keys);
  const mintBytes = base58Decode(WSOL_MINT);
  const assetFr = deriveAssetId(mintBytes);
  const stealthFr = deriveStealthOwner(keys.spendPk, 77n);
  const userPreFr = computeDepositUserPre(stealthFr, 99n);
  const leaf0Fr = computeDepositBundle(userPreFr, assetFr, 10_000_000n, 0n);
  const leaf0Be = frToBeBytes(leaf0Fr);
  const nf0Be = frToBeBytes(computeRealNullifier(keys.nk, leaf0Fr, 0));

  const chunk0Leaves = Array.from({ length: 256 }, (_, i) => (i === 0 ? leaf0Fr : BigInt(1000 + i)));
  const chunk0 = computeBinaryChunk256RootAndSiblings(chunk0Leaves, 0);
  // Build 1,026 subroots to cross the 1,024-node slab boundary cleanly (height 18 = 1,024 subroots + height 9 = 2 subroots)
  const subroots = [frToBeBytes(chunk0.root)];
  for (let i = 1; i < 1026; i++) {
    subroots.push(frToBeBytes(BigInt(900_000 + i)));
  }
  const reduceLevel = (arr) => {
    let cur = arr.map((b) => frFromBeBytesStrict(b));
    while (cur.length > 1) {
      const next = [];
      for (let i = 0; i < cur.length; i += 2) next.push(poseidon2Node(cur[i], cur[i + 1]));
      cur = next;
    }
    return frToBeBytes(cur[0]);
  };
  const peakH18 = reduceLevel(subroots.slice(0, 1024));
  const peakH9 = reduceLevel(subroots.slice(1024, 1026));
  const frontierLeaf = frToBeBytes(777_777n);

  const buildTreeAndRoots = (nfCount, stablePeakTamper = false) => {
    const livePeaks = Array.from({ length: 52 }, () => new Uint8Array(32));
    livePeaks[2 * 18] = peakH18;
    livePeaks[2 * 9] = peakH9;
    livePeaks[0] = frontierLeaf;
    const stablePeaks = livePeaks.map((p) => p.slice());
    if (stablePeakTamper) {
      // Flip one byte in peakH9 (outside note0's h=18 path!) while keeping roots.epochRing.aGlobal unchanged!
      stablePeaks[2 * 9][31] ^= 1;
    }
    const aGlobalLive = computeAGlobalCompressed(livePeaks.map((p) => frFromBeBytesStrict(p)));
    const totalBundles = BigInt(1026 * 256 + 1);
    const tree = new Uint8Array(TREE_STATE_LEN);
    const tv = new DataView(tree.buffer);
    tree.set(ascii.encode(TREE_MAGIC), TR_OFF_MAGIC);
    tree[TR_OFF_VERSION] = PROTOCOL_VERSION;
    tv.setUint32(TR_OFF_POOL_ID, 0, true);
    tv.setBigUint64(TR_OFF_NEXT_BUNDLE, totalBundles, true);
    tv.setBigUint64(TR_OFF_SUBROOT_COUNT, 1026n, true);
    tv.setBigUint64(TR_OFF_NEXT_MEMO, totalBundles, true);
    tv.setBigUint64(TR_OFF_NF_COUNT, BigInt(nfCount), true);
    tv.setBigUint64(TR_OFF_STABLE_BUNDLE_INDEX, totalBundles, true);
    tv.setBigUint64(TR_OFF_STABLE_EPOCH_ID, 1n, true);
    tree[TR_OFF_DIGITS + 18] = 1;
    tree[TR_OFF_DIGITS + 9] = 1;
    tree[TR_OFF_DIGITS + 0] = 1;
    tree[TR_OFF_STABLE_DIGITS + 18] = 1;
    tree[TR_OFF_STABLE_DIGITS + 9] = 1;
    tree[TR_OFF_STABLE_DIGITS + 0] = 1;
    for (let i = 0; i < 52; i++) {
      tree.set(livePeaks[i], TR_OFF_LIVE_PEAKS + i * 32);
      tree.set(stablePeaks[i], TR_OFF_STABLE_PEAKS + i * 32);
    }

    const rootsRaw = new Uint8Array(ROOT_HISTORY_LEN);
    const rv = new DataView(rootsRaw.buffer);
    rootsRaw.set(ascii.encode(ROOTS_MAGIC), RT_OFF_MAGIC);
    rootsRaw[RT_OFF_VERSION] = PROTOCOL_VERSION;
    rv.setUint32(RT_OFF_POOL_ID, 0, true);
    rootsRaw[RT_OFF_VK_ID] = VK_ID_DEFAULT;
    rv.setUint16(RT_OFF_SLOT_CURSOR, 0, true);
    rv.setUint16(RT_OFF_SLOT_COUNT, 1, true);
    rv.setUint16(RT_OFF_EPOCH_CURSOR, 0, true);
    rv.setUint16(RT_OFF_EPOCH_COUNT, 1, true);
    rv.setUint32(RT_OFF_EPOCH_INTERVAL, 64, true);
    rv.setBigUint64(RT_OFF_LATEST_SLOT, 500n, true);
    rv.setBigUint64(RT_OFF_STABLE_SLOT, 500n, true);
    rv.setBigUint64(RT_OFF_STABLE_EPOCH_ID, 1n, true);
    rootsRaw.set(aGlobalLive, RT_OFF_SLOT_RING);
    rv.setBigUint64(RT_OFF_SLOT_RING + 48, 500n, true);
    rootsRaw.set(aGlobalLive, RT_OFF_EPOCH_RING);
    rootsRaw.fill(0x33, RT_OFF_EPOCH_RING + 48, RT_OFF_EPOCH_RING + 80);
    rv.setBigUint64(RT_OFF_EPOCH_RING + 80, 500n, true);
    rootsRaw.fill(0x33, RT_OFF_LATEST_SHA256_ROOT, RT_OFF_LATEST_SHA256_ROOT + 32);
    return { tree, rootsRaw, roots: decodeGlobalRootHistory(rootsRaw) };
  };

  const makeNfPage = (seq, prefixes, poolId = 0) => {
    const page = new Uint8Array(NF_PAGE_LEN);
    const pv = new DataView(page.buffer);
    page.set(ascii.encode(NF_PAGE_MAGIC), PG_OFF_MAGIC);
    page[PG_OFF_VERSION] = PROTOCOL_VERSION;
    pv.setUint32(PG_OFF_POOL_ID, poolId, true);
    pv.setBigUint64(PG_OFF_PAGE_SEQ, BigInt(seq), true);
    pv.setUint16(PG_OFF_COUNT, prefixes.length, true);
    for (let i = 0; i < prefixes.length; i++) {
      page.set(prefixes[i], NF_OFF_PREFIXES + i * NF_PREFIX_LEN);
    }
    return page;
  };
  const makeNfPage0 = (prefix16) => makeNfPage(0, [prefix16]);

  // Codex R36 #14: Actually warm the slab-shared cache at 1,023 subroots -> seal 1,024 -> cross to 1,026!
  const buildTreeForSubroots = (count, nfCount = 0) => {
    const livePeaks = Array.from({ length: 52 }, () => new Uint8Array(32));
    const digits = new Uint8Array(26);
    let cursor = 0;
    for (let bit = 17; bit >= 0; bit--) {
      if ((count & (1 << bit)) !== 0) {
        const size = 1 << bit;
        const h = bit + 8;
        digits[h] = 1;
        livePeaks[2 * h] = reduceLevel(subroots.slice(cursor, cursor + size));
        cursor += size;
      }
    }
    digits[0] = 1;
    livePeaks[0] = frontierLeaf;
    const aGlobalLive = computeAGlobalCompressed(livePeaks.map((p) => frFromBeBytesStrict(p)));
    const totalBundles = BigInt(count * 256 + 1);
    const tree = new Uint8Array(TREE_STATE_LEN);
    const tv = new DataView(tree.buffer);
    tree.set(ascii.encode(TREE_MAGIC), TR_OFF_MAGIC);
    tree[TR_OFF_VERSION] = PROTOCOL_VERSION;
    tv.setUint32(TR_OFF_POOL_ID, 0, true);
    tv.setBigUint64(TR_OFF_NEXT_BUNDLE, totalBundles, true);
    tv.setBigUint64(TR_OFF_SUBROOT_COUNT, BigInt(count), true);
    tv.setBigUint64(TR_OFF_NEXT_MEMO, totalBundles, true);
    tv.setBigUint64(TR_OFF_NF_COUNT, BigInt(nfCount), true);
    tv.setBigUint64(TR_OFF_STABLE_BUNDLE_INDEX, totalBundles, true);
    tv.setBigUint64(TR_OFF_STABLE_EPOCH_ID, 1n, true);
    for (let h = 0; h < 26; h++) {
      tree[TR_OFF_DIGITS + h] = digits[h];
      tree[TR_OFF_STABLE_DIGITS + h] = digits[h];
    }
    for (let i = 0; i < 52; i++) {
      tree.set(livePeaks[i], TR_OFF_LIVE_PEAKS + i * 32);
      tree.set(livePeaks[i], TR_OFF_STABLE_PEAKS + i * 32);
    }
    const rootsRaw = new Uint8Array(ROOT_HISTORY_LEN);
    const rv = new DataView(rootsRaw.buffer);
    rootsRaw.set(ascii.encode(ROOTS_MAGIC), RT_OFF_MAGIC);
    rootsRaw[RT_OFF_VERSION] = PROTOCOL_VERSION;
    rv.setUint32(RT_OFF_POOL_ID, 0, true);
    rootsRaw[RT_OFF_VK_ID] = VK_ID_DEFAULT;
    rv.setUint16(RT_OFF_SLOT_CURSOR, 0, true);
    rv.setUint16(RT_OFF_SLOT_COUNT, 1, true);
    rv.setUint16(RT_OFF_EPOCH_CURSOR, 0, true);
    rv.setUint16(RT_OFF_EPOCH_COUNT, 1, true);
    rv.setUint32(RT_OFF_EPOCH_INTERVAL, 64, true);
    rv.setBigUint64(RT_OFF_LATEST_SLOT, 500n, true);
    rv.setBigUint64(RT_OFF_STABLE_SLOT, 500n, true);
    rv.setBigUint64(RT_OFF_STABLE_EPOCH_ID, 1n, true);
    rootsRaw.set(aGlobalLive, RT_OFF_SLOT_RING);
    rv.setBigUint64(RT_OFF_SLOT_RING + 48, 500n, true);
    rootsRaw.set(aGlobalLive, RT_OFF_EPOCH_RING);
    rootsRaw.fill(0x33, RT_OFF_EPOCH_RING + 48, RT_OFF_EPOCH_RING + 80);
    rv.setBigUint64(RT_OFF_EPOCH_RING + 80, 500n, true);
    rootsRaw.fill(0x33, RT_OFF_LATEST_SHA256_ROOT, RT_OFF_LATEST_SHA256_ROOT + 32);
    return { tree, rootsRaw, roots: decodeGlobalRootHistory(rootsRaw) };
  };

  const store = new CompactWalletStore(0, 0n);
  const note0 = buildVerifiedOwnedNote({
    poolId: 0,
    fvk,
    memoIndex: 0n,
    meta: { bundleIndex: 0, bundleKind: BUNDLE_KIND_DEPOSIT, slotInBundle: 0 },
    dec: {
      tweak: frToBeBytes(77n),
      blinding: frToBeBytes(99n),
      mint: mintBytes,
      amount: 10_000_000n,
      stealthOwner: frToBeBytes(stealthFr),
      isDynamic: false,
      isRefund: false,
      paymentId: new Uint8Array(14),
    },
    bundleLeafBe: leaf0Be,
    siblingRecord: null,
  });
  note0.frozenIntraSiblings = chunk0.siblings.map((s) => frToBeBytes(s));
  store.notes = [note0];
  // Step 1: Warm slab 0 partial at 1,023 subroots -> verify forest & h=17 witness
  store.finalizedSubroots = subroots.slice(0, 1023).map((s) => s.slice());
  store.frontierBundleStart = BigInt(1023 * 256);
  store.frontierBundles = [frontierLeaf.slice()];
  store.nextMemoIndex = BigInt(1023 * 256 + 1);
  const t1023 = buildTreeForSubroots(1023, 0);
  store.verifyForestAgainstTreeAndVk(t1023.tree, t1023.roots);
  const w1023 = store.buildWitnessesFromTreeAndRoots([store.notes[0]], t1023.tree, t1023.roots);
  assert.equal(w1023.paths[0].peakHeight, 17);
  // Step 2: Incrementally extend 1,023 -> 1,024 (seals exact 32 KiB slab 0) -> verify h=18 witness
  store.finalizedSubroots.push(subroots[1023].slice());
  store.frontierBundleStart = BigInt(1024 * 256);
  store.nextMemoIndex = BigInt(1024 * 256 + 1);
  const t1024 = buildTreeForSubroots(1024, 0);
  store.verifyForestAgainstTreeAndVk(t1024.tree, t1024.roots);
  const w1024 = store.buildWitnessesFromTreeAndRoots([store.notes[0]], t1024.tree, t1024.roots);
  assert.equal(w1024.paths[0].peakHeight, 18);
  // Step 3: Incrementally cross boundary 1,024 -> 1,026 (allocates slab 1 while sharing slab 0)
  store.finalizedSubroots.push(subroots[1024].slice(), subroots[1025].slice());
  store.frontierBundleStart = BigInt(1026 * 256);
  store.nextMemoIndex = BigInt(1026 * 256 + 1);
  const t1026Check = buildTreeForSubroots(1026, 0);
  store.verifyForestAgainstTreeAndVk(t1026Check.tree, t1026Check.roots);
  const w1026 = store.buildWitnessesFromTreeAndRoots([store.notes[0]], t1026Check.tree, t1026Check.roots);
  assert.equal(w1026.paths[0].peakHeight, 18);

  const treePda = deriveTreePdaSync(0).address;
  const rootsPda = deriveRootsPdaSync(0).address;
  const nf0Pda = deriveNfPagePdaSync(0, 0n).address;
  const { tree: treeNf1, rootsRaw: rootsNf1Raw, roots: rootsNf1 } = buildTreeAndRoots(1, false);
  const unrelatedNfPage = makeNfPage0(new Uint8Array(NF_PREFIX_LEN).fill(0xee));
  const spentNfPage = makeNfPage0(nf0Be.subarray(0, NF_PREFIX_LEN));

  // Verify clone() buffer isolation (Codex R35 #6)
  const retainedBeforeSync = store.finalizedSubroots[0];
  const origByte0 = retainedBeforeSync[0];
  const cloned = store.clone();
  cloned.finalizedSubroots[0][0] ^= 0xff;
  assert.equal(store.finalizedSubroots[0][0], origByte0, 'clone() must not share writable subroot buffers');

  // Sync Fork A (nfCount = 1, unrelated prefix) -> note unspent (10_000_000)
  const makeBatch = (nfPage) => async (addrs) =>
    addrs.map((a) =>
      a === treePda ? treeNf1 : a === rootsPda ? rootsNf1Raw : a === nf0Pda ? nfPage : null,
    );
  const resA = await syncCompactWalletStore(store, fvk, makeBatch(unrelatedNfPage));
  assert.equal(resA.fullyCaughtUp, true);
  assert.equal(store.unspentNotes().length, 1);
  // Mutating retained pre-sync reference MUST NOT mutate committed store!
  retainedBeforeSync[0] ^= 0xff;
  assert.equal(store.finalizedSubroots[0][0], origByte0, 'pre-sync retained buffer must not mutate committed store');

  // Sync Fork B (equal nfCount = 1, same roots/peaks, wallet nullifier at slot 0) -> MUST mark spent!
  const resB = await syncCompactWalletStore(store, fvk, makeBatch(spentNfPage));
  assert.equal(resB.fullyCaughtUp, true);
  assert.equal(resB.markedSpent, 1);
  assert.equal(store.unspentNotes().length, 0, 'Codex R35 #1: equal-count fork spend must be detected');

  // Reverse Fork B -> Fork A (equal nfCount = 1, spend rolled back) -> MUST restore spendable!
  const resBackA = await syncCompactWalletStore(store, fvk, makeBatch(unrelatedNfPage));
  assert.equal(resBackA.fullyCaughtUp, true);
  assert.equal(store.unspentNotes().length, 1, 'Codex R35 #1: equal-count fork rollback must restore note');

  // Tampered stable peak outside note0's h=18 path -> MUST reject stable & fall back to valid live (Codex R35 #2)!
  const { tree: treeTamperedStable, rootsRaw: rootsTamperedStableRaw, roots: rootsTamperedStable } = buildTreeAndRoots(1, true);
  const { snapshot: fallbackSnap, paths: fallbackPaths } = store.buildWitnessesFromTreeAndRoots(
    [store.notes[0]],
    treeTamperedStable,
    rootsTamperedStable,
  );
  assert.equal(
    fallbackSnap.ringKind,
    ROOT_RING_SLOT,
    'Codex R35 #2: tampered stable peak must fall back cleanly to valid live snapshot',
  );
  assert.equal(fallbackPaths[0].peakHeight, 18);

  // Codex R36 #8: Zeroed occupied stable peak outside note0's path MUST fall back cleanly to valid live!
  const treeZeroStable = treeTamperedStable.slice();
  treeZeroStable.fill(0, TR_OFF_STABLE_PEAKS + 2 * 9 * 32, TR_OFF_STABLE_PEAKS + (2 * 9 + 1) * 32);
  const { snapshot: zeroStableFallback, paths: zeroStablePaths } = store.buildWitnessesFromTreeAndRoots(
    [store.notes[0]],
    treeZeroStable,
    rootsTamperedStable,
  );
  assert.equal(zeroStableFallback.ringKind, ROOT_RING_SLOT, 'Codex R36 #8: zeroed occupied stable peak must fall back to live');
  assert.equal(zeroStablePaths[0].peakHeight, 18);

  // Codex R37 #2 / Claude R37 #1 / Codex R38 #3: BOTH syncCompactWalletStore AND public
  // buildThresholdBalanceWitnesses MUST succeed via live fallback when an occupied stable peak is zeroed!
  const zeroStableSyncStore = store.clone();
  const zeroStableSyncRes = await syncCompactWalletStore(zeroStableSyncStore, fvk, async (addrs) =>
    addrs.map((a) =>
      a === treePda
        ? treeZeroStable
        : a === rootsPda
          ? rootsTamperedStableRaw
          : a === nf0Pda
            ? unrelatedNfPage
            : null,
    ),
  );
  assert.equal(zeroStableSyncRes.fullyCaughtUp, true, 'Codex R38 #3: syncCompactWalletStore must succeed when only stable peak is damaged');
  assert.equal(zeroStableSyncRes.treeHeader.stableBundleIndex, 0n);
  const mode3Fallback = buildThresholdBalanceWitnesses({
    spendSk: keys.spendSk,
    store: zeroStableSyncStore,
    treeRaw: treeZeroStable,
    rootHistory: rootsTamperedStable,
    programId: AUDREN_PROGRAM_ID,
    mint: WSOL_MINT,
    minThreshold: 1n,
    verifierDomain: 'audren.xyz',
    challenge: new Uint8Array(32).fill(0x11),
    expiresAtUnix: 1_900_000_000,
  });
  assert.equal(mode3Fallback.chunks.length, 1);
  assert.equal(
    mode3Fallback.chunks[0].snapshot.ringKind,
    ROOT_RING_SLOT,
    'Codex R37 #2: buildThresholdBalanceWitnesses must fall back to live ring when stable peak is zeroed',
  );

  // Codex R37 #3: Restored serialized checkpoint with a SPENT note missing frozenIntraSiblings in sealed chunk 0
  // MUST recover BundlePage 0, freeze siblings, authenticate, and finish sync cleanly!
  const spentUnfrozenSeed = store.clone();
  spentUnfrozenSeed.notes[0].spent = true;
  spentUnfrozenSeed.notes[0].spentNfIndex = 0n;
  spentUnfrozenSeed.notes[0].authenticated = false;
  spentUnfrozenSeed.notes[0].frozenIntraSiblings = null;
  spentUnfrozenSeed.nextNfIndex = 1n;
  spentUnfrozenSeed.verifiedNfHorizon = 1n;
  const spentRestored = CompactWalletStore.fromJSON(spentUnfrozenSeed.toJsonString());
  const makeBundlePage = (seq) => {
    const bp = new Uint8Array(BUNDLE_PAGE_LEN);
    const view = new DataView(bp.buffer);
    bp.set(ascii.encode(BUNDLE_MAGIC), PG_OFF_MAGIC);
    bp[PG_OFF_VERSION] = PROTOCOL_VERSION;
    view.setUint32(PG_OFF_POOL_ID, 0, true);
    view.setBigUint64(PG_OFF_PAGE_SEQ, BigInt(seq), true);
    view.setUint16(PG_OFF_COUNT, seq === 0 ? 256 : 1, true);
    if (seq === 0) {
      for (let i = 0; i < 256; i++) {
        bp.set(frToBeBytes(chunk0Leaves[i]), BN_OFF_BUNDLES + i * 32);
      }
    }
    return bp;
  };
  const totalBpPages = Math.floor((1026 * 256) / 318) + 1;
  const bpPdaToSeq = new Map();
  for (let s = 0; s < totalBpPages; s++) {
    bpPdaToSeq.set(deriveBundlePdaSync(0, BigInt(s)).address, s);
  }
  const spentRestoreRes = await syncCompactWalletStore(spentRestored, fvk, async (addrs) =>
    addrs.map((a) => {
      if (a === treePda) return treeNf1;
      if (a === rootsPda) return rootsNf1Raw;
      if (a === nf0Pda) return spentNfPage;
      const bpSeq = bpPdaToSeq.get(a);
      return bpSeq !== undefined ? makeBundlePage(bpSeq) : null;
    }),
  );
  assert.equal(spentRestoreRes.fullyCaughtUp, true, 'Codex R37 #3: restored spent unfrozen note must sync cleanly');
  assert.equal(spentRestored.notes[0].spent, true);
  assert.equal(spentRestored.notes[0].authenticated, true);
  assert.notEqual(spentRestored.notes[0].frozenIntraSiblings, null);

  // Codex R36 #9: Valid stable snapshot MUST NOT hide tampered live A_global in standalone selector!
  const treeBadLiveOnly = treeNf1.slice();
  treeBadLiveOnly[TR_OFF_LIVE_PEAKS + 2 * 9 * 32 + 31] ^= 1;
  assert.throws(
    () => store.buildWitnessesFromTreeAndRoots([store.notes[0]], treeBadLiveOnly, rootsNf1),
    /live peaks A_global disagrees/i,
    'Codex R36 #9: valid stable must not mask tampered live A_global',
  );

  // Tampered live peak + tampered stable -> MUST reject cleanly!
  const treeBothTampered = treeTamperedStable.slice();
  treeBothTampered[TR_OFF_LIVE_PEAKS + 2 * 9 * 32 + 31] ^= 1;
  assert.throws(
    () => store.buildWitnessesFromTreeAndRoots([store.notes[0]], treeBothTampered, rootsTamperedStable),
    /A_global disagrees/i,
  );

  // Codex R36 #1: Truncated equal-count tail MUST fail closed instead of leaving spent note spendable!
  const dummyPrefix = new Uint8Array(NF_PREFIX_LEN).fill(0xdd);
  const nfPrefix0 = nf0Be.subarray(0, NF_PREFIX_LEN);
  const { tree: treeNf2, rootsRaw: rootsNf2Raw } = buildTreeAndRoots(2, false);
  const page0Count2Unspent = makeNfPage(0, [dummyPrefix, dummyPrefix]);
  const page0Count2SpentAt1 = makeNfPage(0, [dummyPrefix, nfPrefix0]);
  const page0TruncatedCount1 = makeNfPage(0, [dummyPrefix]);
  const r36Store = store.clone();
  await syncCompactWalletStore(r36Store, fvk, async (addrs) =>
    addrs.map((a) => (a === treePda ? treeNf2 : a === rootsPda ? rootsNf2Raw : a === nf0Pda ? page0Count2Unspent : null)),
  );
  assert.equal(r36Store.nextNfIndex, 2n);
  assert.equal(r36Store.unspentNotes().length, 1);
  await assert.rejects(
    () =>
      syncCompactWalletStore(r36Store, fvk, async (addrs) =>
        addrs.map((a) => (a === treePda ? treeNf2 : a === rootsPda ? rootsNf2Raw : a === nf0Pda ? page0TruncatedCount1 : null)),
      ),
    /truncated/i,
    'Codex R36 #1: truncated equal-count tail must throw fail-closed',
  );
  await syncCompactWalletStore(r36Store, fvk, async (addrs) =>
    addrs.map((a) => (a === treePda ? treeNf2 : a === rootsPda ? rootsNf2Raw : a === nf0Pda ? page0Count2SpentAt1 : null)),
  );
  assert.equal(r36Store.unspentNotes().length, 0);
  assert.equal(r36Store.notes[0].spentNfIndex, 1n);

  // Codex R36 #6: Strict-mode RPC request shapes MUST be identical for empty vs note-owning stores!
  const emptyStore = store.clone();
  emptyStore.notes = [];
  emptyStore.nextNfIndex = 2n;
  emptyStore.verifiedNfHorizon = 2n;
  const noteStore = r36Store.clone();
  const emptyCalls = [];
  const noteCalls = [];
  await syncCompactWalletStore(emptyStore, fvk, async (addrs) => {
    emptyCalls.push([...addrs]);
    return addrs.map((a) => (a === treePda ? treeNf2 : a === rootsPda ? rootsNf2Raw : a === nf0Pda ? page0Count2SpentAt1 : null));
  });
  await syncCompactWalletStore(noteStore, fvk, async (addrs) => {
    noteCalls.push([...addrs]);
    return addrs.map((a) => (a === treePda ? treeNf2 : a === rootsPda ? rootsNf2Raw : a === nf0Pda ? page0Count2SpentAt1 : null));
  });
  assert.deepEqual(emptyCalls, noteCalls, 'Codex R36 #6: empty and note-owning stores must emit identical RPC batches');

  // Codex R36 #3: Non-aligned 600-entry lookback (1199 -> recheckFrom=599) MUST NOT clear spend at index 0!
  const fullOther600 = makeNfPage(
    0,
    Array.from({ length: NF_PER_PAGE }, () => dummyPrefix),
  );
  const page1Count599 = makeNfPage(
    1,
    Array.from({ length: 599 }, () => dummyPrefix),
  );
  const nf1Pda = deriveNfPagePdaSync(0, 1n).address;
  const { tree: treeNf1199, rootsRaw: rootsNf1199Raw } = buildTreeAndRoots(1199, false);
  const oldSpendStore = store.clone();
  oldSpendStore.nextNfIndex = 1199n;
  oldSpendStore.verifiedNfHorizon = 1199n;
  oldSpendStore.notes[0].spent = true;
  oldSpendStore.notes[0].spentNfIndex = 0n;
  await syncCompactWalletStore(oldSpendStore, fvk, async (addrs) =>
    addrs.map((a) =>
      a === treePda ? treeNf1199 : a === rootsPda ? rootsNf1199Raw : a === nf0Pda ? fullOther600 : a === nf1Pda ? page1Count599 : null,
    ),
  );
  assert.equal(oldSpendStore.notes[0].spent, true, 'Codex R36 #3: lookback starting at 599 must not clear spentNfIndex=0');
  assert.equal(oldSpendStore.notes[0].spentNfIndex, 0n);

  // Codex R36 #4: Aligned window [600, 601) with matching prefix MUST NOT overwrite older spentNfIndex=0!
  const alignStore = store.clone();
  alignStore.nextNfIndex = 600n;
  alignStore.notes[0].spent = true;
  alignStore.notes[0].spentNfIndex = 0n;
  const page1WithMatch = makeNfPage(1, [nfPrefix0]);
  const page1WithoutMatch = makeNfPage(1, [dummyPrefix]);
  alignStore.reconcileNullifierPages([{ pageSeq: 1n, data: page1WithMatch }], 600n, 601n);
  assert.equal(alignStore.notes[0].spentNfIndex, 0n, 'Codex R36 #4: must not overwrite older spentNfIndex');
  alignStore.reconcileNullifierPages([{ pageSeq: 1n, data: page1WithoutMatch }], 600n, 601n);
  assert.equal(alignStore.notes[0].spent, true, 'Codex R36 #4: subsequent check must not unspend older note');
  assert.equal(alignStore.notes[0].spentNfIndex, 0n);

  // Codex R36 #5: Public reconcileNullifierPages MUST reject windowStart > nextNfIndex!
  const zeroCursorStore = store.clone();
  zeroCursorStore.nextNfIndex = 0n;
  assert.throws(
    () => zeroCursorStore.reconcileNullifierPages([{ pageSeq: 1n, data: page1WithoutMatch }], 600n, 601n),
    /exceeds nextNfIndex/i,
    'Codex R36 #5: windowStart > nextNfIndex must reject',
  );
  assert.equal(zeroCursorStore.nextNfIndex, 0n);

  // Codex R36 #7: Duplicate-page header validation MUST be order-independent in BOTH ingest and reconcile!
  const badPoolPage0 = makeNfPage(0, [dummyPrefix], 99);
  for (const pair of [
    [{ pageSeq: 0n, data: page0TruncatedCount1 }, { pageSeq: 0n, data: badPoolPage0 }],
    [{ pageSeq: 0n, data: badPoolPage0 }, { pageSeq: 0n, data: page0TruncatedCount1 }],
  ]) {
    const sIng = store.clone();
    sIng.nextNfIndex = 0n;
    assert.throws(() => sIng.ingestNullifierPages(pair, 1n), /invalid NullifierPage header/i);
    assert.equal(sIng.nextNfIndex, 0n);
    const sRec = store.clone();
    sRec.nextNfIndex = 0n;
    assert.throws(() => sRec.reconcileNullifierPages(pair, 0n, 1n), /invalid NullifierPage header/i);
    assert.equal(sRec.nextNfIndex, 0n);
  }

  // Codex R36 #2 & R37 #7: Large catch-up exceeding the 4,096-page cap (4,097 pages = 2,457,602 nullifiers)
  // MUST reject truncated non-final page 4,095 without advancing cursor, then complete cleanly in 2 passes
  // while reconciling prior tip index 0!
  const largeHead = 2_457_602;
  const { tree: treeLargeNf, rootsRaw: rootsLargeNfRaw } = buildTreeAndRoots(largeHead, false);
  const largeStore = store.clone();
  largeStore.nextNfIndex = 1n;
  largeStore.verifiedNfHorizon = 1n;
  largeStore.notes[0].spent = false;
  largeStore.notes[0].spentNfIndex = null;
  const page0ForkSpentAt0 = makeNfPage(
    0,
    Array.from({ length: NF_PER_PAGE }, (_, i) => (i === 0 ? nfPrefix0 : dummyPrefix)),
  );
  const endSeqLarge = Math.floor((largeHead - 1) / NF_PER_PAGE); // 4096 (4,097 pages total)
  const tailCountLarge = largeHead - endSeqLarge * NF_PER_PAGE; // 2
  const pdaToSeq = new Map();
  for (let s = 0; s <= endSeqLarge; s++) {
    pdaToSeq.set(deriveNfPagePdaSync(0, BigInt(s)).address, s);
  }
  const makeLargeBatch = (truncatePage4095) => async (addrs) =>
    addrs.map((a) => {
      if (a === treePda) return treeLargeNf;
      if (a === rootsPda) return rootsLargeNfRaw;
      const seq = pdaToSeq.get(a);
      if (seq === undefined) return null;
      if (seq === 0) return page0ForkSpentAt0;
      const page = fullOther600.slice();
      const pv = new DataView(page.buffer);
      pv.setBigUint64(PG_OFF_PAGE_SEQ, BigInt(seq), true);
      if (truncatePage4095 && seq === 4095) {
        pv.setUint16(PG_OFF_COUNT, NF_PER_PAGE - 1, true);
      } else if (seq === endSeqLarge) {
        pv.setUint16(PG_OFF_COUNT, tailCountLarge, true);
      }
      return page;
    });
  await assert.rejects(
    () => syncCompactWalletStore(largeStore, fvk, makeLargeBatch(true)),
    /truncated/i,
    'Codex R37 #7: truncated non-final page 4095 must fail closed without advancing cursor',
  );
  assert.equal(largeStore.nextNfIndex, 1n);
  const resLarge1 = await syncCompactWalletStore(largeStore, fvk, makeLargeBatch(false));
  assert.equal(resLarge1.fullyCaughtUp, false, 'Codex R37 #7: pass 1 stops at exact 4,096-page cap');
  assert.equal(largeStore.nextNfIndex, 2_457_600n);
  assert.equal(largeStore.unspentNotes().length, 0, 'Codex R36 #2: pass 1 must reconcile prior tip index 0');
  assert.equal(largeStore.notes[0].spentNfIndex, 0n);
  const resLarge2 = await syncCompactWalletStore(largeStore, fvk, makeLargeBatch(false));
  assert.equal(resLarge2.fullyCaughtUp, true, 'Codex R37 #7: pass 2 finishes page 4096');
  assert.equal(largeStore.nextNfIndex, 2_457_602n);
  assert.equal(largeStore.unspentNotes().length, 0);
  assert.equal(largeStore.notes[0].spentNfIndex, 0n);

  // Codex R36 #10: Jupiter swapInstructions returning intermediate escrow ATA MUST fail when onlyDirectRoutes=true,
  // AND `_audrenQuoteParams` MUST be stripped before POSTing to Jupiter `/swap-instructions`!
  const JUP_USDT_MINT = 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB';
  const ESCROW0_USDT_ATA = deriveAssociatedTokenAddressSync(ESCROW0, JUP_USDT_MINT, CLASSIC_TOKEN_PROGRAM_ID).address;
  let observedJupSwapBody = null;
  const jupDirectRouter = new AudrenSwapRouter({
    providers: ['jupiter'],
    jupiter: {
      apiUrl: 'https://jup.example.test',
      apiKey: 'test-key',
      fetchImpl: async (url, init) => {
        const u = String(url);
        if (u.includes('/quote')) {
          return new Response(
            JSON.stringify({
              inputMint: WSOL_MINT,
              outputMint: USDC_MINT,
              inAmount: '1000',
              outAmount: '2000',
              otherAmountThreshold: '1980',
              slippageBps: 100,
              routePlan: [
                {
                  swapInfo: {
                    label: 'Whirlpool',
                    inputMint: WSOL_MINT,
                    outputMint: USDC_MINT,
                    inAmount: '1000',
                    outAmount: '2000',
                  },
                  percent: 100,
                },
              ],
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }
        observedJupSwapBody = JSON.parse(String(init?.body ?? '{}'));
        return new Response(
          JSON.stringify({
            swapInstruction: {
              programId: JUP_PROG,
              accounts: [
                { pubkey: ESCROW0, isSigner: true, isWritable: true },
                { pubkey: deriveAssociatedTokenAddressSync(ESCROW0, WSOL_MINT, CLASSIC_TOKEN_PROGRAM_ID).address, isSigner: false, isWritable: true },
                { pubkey: ESCROW0_USDT_ATA, isSigner: false, isWritable: true },
                { pubkey: deriveAssociatedTokenAddressSync(ESCROW0, USDC_MINT, CLASSIC_TOKEN_PROGRAM_ID).address, isSigner: false, isWritable: true },
              ],
              data: Buffer.from([1, 2, 3]).toString('base64'),
            },
            addressLookupTableAddresses: [],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      },
    },
  });
  const jupDirectQuote = await jupDirectRouter.quote({
    provider: 'jupiter',
    poolId: 0,
    shardId: 0,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '1000',
    slippageBps: 100,
    onlyDirectRoutes: true,
  });
  assert.equal(jupDirectQuote.winner.rawQuote._audrenQuoteParams?.onlyDirectRoutes, true);
  await assert.rejects(
    () =>
      jupDirectRouter.buildSwapInstructions({
        provider: 'jupiter',
        quoteResponse: jupDirectQuote.winner.rawQuote,
        escrowPubkey: ESCROW0,
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        allowedRouterPrograms: [JUP_PROG],
      }),
    /intermediate escrow ATA.*onlyDirectRoutes=true/i,
    'Codex R36 #10: buildSwapInstructions must reject Jupiter intermediate escrow ATA on direct-only quote',
  );
  assert.equal(
    '_audrenQuoteParams' in (observedJupSwapBody?.quoteResponse ?? {}),
    false,
    'Codex R36 #10: _audrenQuoteParams must be stripped before POSTing to upstream Jupiter API',
  );
  await assert.rejects(
    () =>
      jupDirectRouter.planPrivateSwap({
        provider: 'jupiter',
        poolId: 0,
        shardId: 0,
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        amount: '1000',
        slippageBps: 100,
        onlyDirectRoutes: true,
        allowedRouterPrograms: [JUP_PROG],
      }),
    /intermediate escrow ATA.*onlyDirectRoutes=true/i,
    'Codex R36 #10: planPrivateSwap must reject Jupiter intermediate escrow ATA when onlyDirectRoutes=true',
  );

  // Codex R37 #1a: 1-leg Bedrock quote fetched WITHOUT onlyDirectRoutes, then buildSwapInstructions({ onlyDirectRoutes: true })
  // MUST send onlyDirectRoutes=true & maxHops=1 upstream AND reject a returned 2-leg route even with no intermediate escrow ATA!
  let observedBedrockDirectBody = null;
  const brBuildDirect = createBedrockSwapAdapter({
    apiKey: 'test-key',
    apiUrl: 'https://bedrock.example.test',
    fetchImpl: async (url, init) => {
      const u = String(url);
      if (u.includes('/quote')) {
        return new Response(
          JSON.stringify({
            inputMint: WSOL_MINT,
            outputMint: USDC_MINT,
            inAmount: '1000',
            outAmount: '2000',
            otherAmountThreshold: '1980',
            slippageBps: 100,
            routePlan: [
              {
                swapInfo: {
                  label: 'Whirlpool',
                  inputMint: WSOL_MINT,
                  outputMint: USDC_MINT,
                  inAmount: '1000',
                  outAmount: '2000',
                },
                percent: 100,
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      observedBedrockDirectBody = JSON.parse(String(init?.body ?? '{}'));
      return new Response(
        JSON.stringify({
          inputMint: WSOL_MINT,
          outputMint: USDC_MINT,
          inAmount: '1000',
          outAmount: '2000',
          otherAmountThreshold: '1980',
          slippageBps: 100,
          routePlan: [
            {
              swapInfo: {
                label: 'Whirlpool',
                inputMint: WSOL_MINT,
                outputMint: JUP_USDT_MINT,
                inAmount: '1000',
                outAmount: '1000',
              },
            },
            {
              swapInfo: {
                label: 'Raydium',
                inputMint: JUP_USDT_MINT,
                outputMint: USDC_MINT,
                inAmount: '1000',
                outAmount: '2000',
              },
            },
          ],
          swapInstruction: {
            programId: JUP_PROG,
            accounts: [
              { pubkey: ESCROW0, isSigner: true, isWritable: true },
              {
                pubkey: deriveAssociatedTokenAddressSync(ESCROW0, WSOL_MINT, CLASSIC_TOKEN_PROGRAM_ID).address,
                isSigner: false,
                isWritable: true,
              },
              {
                pubkey: deriveAssociatedTokenAddressSync(ESCROW0, USDC_MINT, CLASSIC_TOKEN_PROGRAM_ID).address,
                isSigner: false,
                isWritable: true,
              },
            ],
            data: Buffer.from([1, 2, 3]).toString('base64'),
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    },
  });
  const brBuildRouter = new AudrenSwapRouter({ customAdapters: [brBuildDirect] });
  const br1LegQuote = await brBuildRouter.quote({
    provider: 'bedrock',
    poolId: 0,
    shardId: 0,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '1000',
    slippageBps: 100,
  });
  await assert.rejects(
    () =>
      brBuildRouter.buildSwapInstructions({
        provider: 'bedrock',
        quoteResponse: br1LegQuote.winner.rawQuote,
        escrowPubkey: ESCROW0,
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        onlyDirectRoutes: true,
        allowedRouterPrograms: [JUP_PROG],
      }),
    /multi-hop route.*onlyDirectRoutes=true/i,
    'Codex R37 #1a: buildSwapInstructions must enforce onlyDirectRoutes=true even when quote was fetched without it',
  );
  assert.equal(observedBedrockDirectBody?.onlyDirectRoutes, true);
  assert.equal(observedBedrockDirectBody?.maxHops, 1);

  // Codex R37 #1b: Custom adapter returning a 2-leg routePlan with opaque rawQuote, no updatedQuote,
  // and no intermediate escrow ATA MUST be rejected by planPrivateSwap({ onlyDirectRoutes: true })!
  const customTwoLegAdapter = {
    id: 'custom-two-leg',
    displayName: 'CustomTwoLeg',
    capabilities: {
      nativeProgramAuthoritySupport: true,
      supportsExcludeDexes: false,
      supportsMaxAccounts: false,
      supportsPlatformFee: false,
    },
    isConfigured: () => true,
    quote: async (req) => ({
      provider: 'custom-two-leg',
      inputMint: req.inputMint,
      outputMint: req.outputMint,
      inAmount: String(req.amount),
      outAmount: '2000',
      otherAmountThreshold: '1980',
      slippageBps: req.slippageBps ?? 100,
      routePlan: [
        {
          swapInfo: {
            label: 'Whirlpool',
            inputMint: req.inputMint,
            outputMint: JUP_USDT_MINT,
            inAmount: String(req.amount),
            outAmount: '1000',
          },
        },
        {
          swapInfo: {
            label: 'Raydium',
            inputMint: JUP_USDT_MINT,
            outputMint: req.outputMint,
            inAmount: '1000',
            outAmount: '2000',
          },
        },
      ],
      rawQuote: {},
      latencyMs: 1,
    }),
    swapInstructions: async (req) => ({
      provider: 'custom-two-leg',
      swapInstruction: {
        programId: JUP_PROG,
        accounts: [
          { pubkey: req.escrowPubkey, isSigner: true, isWritable: true },
          {
            pubkey: deriveAssociatedTokenAddressSync(req.escrowPubkey, req.inputMint, CLASSIC_TOKEN_PROGRAM_ID).address,
            isSigner: false,
            isWritable: true,
          },
          {
            pubkey: deriveAssociatedTokenAddressSync(req.escrowPubkey, req.outputMint, CLASSIC_TOKEN_PROGRAM_ID).address,
            isSigner: false,
            isWritable: true,
          },
        ],
        data: 'AQID',
      },
      setupInstructions: [],
      cleanupInstruction: null,
      addressLookupTableAddresses: [],
    }),
  };
  const customTwoLegRouter = new AudrenSwapRouter({ customAdapters: [customTwoLegAdapter] });
  // Codex R38 #1: Named custom adapter MUST also reject 2-leg quote under onlyDirectRoutes=true
  // (parity with provider='auto' and planPrivateSwap)!
  await assert.rejects(
    () =>
      customTwoLegRouter.quote({
        provider: 'custom-two-leg',
        poolId: 0,
        shardId: 0,
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        amount: '1000',
        slippageBps: 100,
        onlyDirectRoutes: true,
        allowedRouterPrograms: [JUP_PROG],
      }),
    /multi-hop route.*onlyDirectRoutes=true/i,
    'Codex R38 #1: named custom adapter quote must reject 2-leg route under onlyDirectRoutes=true',
  );
  await assert.rejects(
    () =>
      customTwoLegRouter.quote({
        provider: 'auto',
        poolId: 0,
        shardId: 0,
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        amount: '1000',
        slippageBps: 100,
        onlyDirectRoutes: true,
        allowedRouterPrograms: [JUP_PROG],
      }),
    /multi-hop route.*onlyDirectRoutes=true|No swap aggregator succeeded/i,
    'Codex R38 #1: auto custom adapter quote must reject 2-leg route under onlyDirectRoutes=true',
  );
  await assert.rejects(
    () =>
      customTwoLegRouter.planPrivateSwap({
        provider: 'custom-two-leg',
        poolId: 0,
        shardId: 0,
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        amount: '1000',
        slippageBps: 100,
        onlyDirectRoutes: true,
        allowedRouterPrograms: [JUP_PROG],
      }),
    /multi-hop route.*onlyDirectRoutes=true/i,
    'Codex R37 #1b: custom adapter 2-leg routePlan without intermediate ATA must reject under onlyDirectRoutes=true',
  );

  // Codex R38 #4 neighbor: fetchMultipleAccountsRpc MUST reject empty/malformed owner on present account!
  await assert.rejects(
    () =>
      fetchMultipleAccountsRpc('https://rpc.example.test', [treePda], {
        fetchImpl: async () =>
          new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: 1,
              result: {
                context: { slot: 100 },
                value: [{ data: ['', 'base64'], owner: '', lamports: 1000 }],
              },
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          ),
      }),
    /Malformed|owner/i,
    'Codex R38 #4 neighbor: fetchMultipleAccountsRpc must reject empty owner pubkey',
  );

  assert.equal(rootsNf1.vkId, VK_ID_DEFAULT);
});
