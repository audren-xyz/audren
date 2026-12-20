import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ASSET_KIND,
  AUDREN_ERROR,
  DEFAULT_PROGRAM_ID,
  IX_TAG,
  MEMO_FLAG,
  SOLANA_TX_SIZE_12KB,
  SOLANA_TX_SIZE_SIMD_0742,
  SOLANA_TX_V1_MAX_SIZE,
  SPL_TOKEN_PROGRAM_ID,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  TOKEN_2022_PROGRAM_ID,
  TYPED_SIGNER_SCHEME,
  USDC_MINT,
  WSOL_MINT,
  AudrenGatewayClient,
  AudrenWallet,
  ImtClient,
  PermissionProofVerifier,
  RedundantForestClient,
  WalletPermissionController,
  buildAndSignV1Transaction,
  buildAndSignV2Transaction,
  computeForestSnapshotHash,
  computeGrossForToken2022Net,
  computeProofUploadPlan,
  computeToken2022TransferFee,
  createBearerClaimLink,
  createMlDsa44Signer,
  createPaymentReceipt,
  decryptVaultBackup,
  deriveAssetId,
  describeAudrenError,
  digestToBytes,
  encryptVaultBackup,
  formatTokenAmount,
  generateEd25519Signer,
  hashNullifier,
  inspectBearerClaimLink,
  ixAdminControl,
  ixCardPay,
  ixCardReclaim,
  ixCardSwap,
  ixCloseProofBuf,
  ixCloseProofState,
  ixDepositMasp,
  ixFinishResumableSpend,
  ixInitCiphertextPage,
  ixInitCompactMemoPage,
  ixInitLeafPage,
  ixInitMaspEpoch,
  ixInitSpendingCard,
  ixPinCheckpoint,
  ixRegisterAssetVault,
  ixRegisterStealthDir,
  ixSpendMasp,
  ixStartResumableSpend,
  ixWriteProofChunk,
  parseTokenAmount,
  planProofChunks,
  sealSelfBackupDeterministic,
  selectSpendableNotes,
  sha256Slices,
  utf8,
  verifyMode3ThresholdProof,
  verifyPaymentReceipt,
  verifyV2Transaction,
} from "../dist/index.js";
import { AudrenWasmProver } from "../dist/prover-entry.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const wasmBytes = fs.readFileSync(path.join(__dirname, "../wasm/audren_prover.wasm"));

test("Mode 1 PaymentReceipt + Mode 3 Proof Permissions (all 10 modes + post-spend IMT rejection) with LIVE WASM", async () => {
  const prover = await AudrenWasmProver.fromBytes(new Uint8Array(wasmBytes), true);
  const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x42));
  const usdcAsset = deriveAssetId(USDC_MINT);
  const forest = new RedundantForestClient();
  const imt = new ImtClient();
  for (let i = 0; i < 16; i++) imt.insert(sha256Slices(utf8("spent|"), new Uint8Array([i])));

  const n1 = sealSelfBackupDeterministic(alice.selfBackupKey, alice.ownerPk, 68_000_000_000n, usdcAsset, new Uint8Array(12).fill(1), "INV-001");
  const n2 = sealSelfBackupDeterministic(alice.selfBackupKey, alice.ownerPk, 47_000_000_000n, usdcAsset, new Uint8Array(12).fill(2), "INV-002");
  const gp1 = forest.append(n1.cm);
  const gp2 = forest.append(n2.cm);
  const nf1 = digestToBytes(hashNullifier(alice.nk, n1.rho, gp1));
  const nf2 = digestToBytes(hashNullifier(alice.nk, n2.rho, gp2));

  // Mode 1 PaymentReceipt survives spending!
  const receipt = createPaymentReceipt({
    globalPos: gp1,
    mint: USDC_MINT,
    amount: 68_000_000_000n,
    ownerPk: alice.ownerPk,
    rho: n1.rho,
  });
  assert.equal(verifyPaymentReceipt(receipt, { onChainLeafCm: digestToBytes(n1.cm) }).ok, true);
  assert.equal(verifyPaymentReceipt({ ...receipt, amountAtomic: "68000000001" }, { onChainLeafCm: digestToBytes(n1.cm) }).ok, false);

  const mkSnap = (slot) => {
    const roots = forest.forestRoots();
    const bp = forest.forestBasePos();
    const shards = Array.from(new Set([nf1[0], nf2[0]])).map((s) => ({
      shardId: s,
      nextIdx: imt.shards[s].nextIdx(),
      root: imt.shards[s].root(),
    }));
    return {
      roots,
      bp,
      snap: { slot, epoch: 0, forestSeq: forest.nextSeq, forestHash: computeForestSnapshotHash(roots, bp), imtShards: shards },
    };
  };

  const T = 1_765_800_000;
  const DAY = 86_400;
  const walletCtl = new WalletPermissionController();
  const verifier = new PermissionProofVerifier();
  const s0 = mkSnap(481_823_100n);

  // 2-in sum ($68k + $47k = $115k >= $100k threshold) with one-time + expiring + recipient + purpose!
  const gOnce = walletCtl.approveGrant({
    recipient: "goldman.example",
    purpose: "Trading eligibility",
    mint: USDC_MINT,
    minAmount: 100_000_000_000n,
    validFromSec: T,
    validUntilSec: T + DAY,
    maxUses: 1,
    proofTtlSec: 300,
    singleUse: true,
  });
  verifier.registerGrant(gOnce);
  const req1 = verifier.issueRequest({ grantId: gOnce.grantId, nowSec: T, snapshot: s0.snap });
  const ans1 = walletCtl.answerRequest({
    grantId: gOnce.grantId,
    request: req1,
    nowSec: T,
    prover,
    forestRoots: s0.roots,
    forestBasePos: s0.bp,
    imt,
    in1: forest.witnessFor(alice.spendSk, alice.nk, n1.rho, 68_000_000_000n, usdcAsset, gp1),
    in2: forest.witnessFor(alice.spendSk, alice.nk, n2.rho, 47_000_000_000n, usdcAsset, gp2),
    expiresAtSlot: s0.snap.slot + 10_000n,
    currentSnapshot: s0.snap,
  });
  assert.equal(ans1.ok, true);

  assert.equal(
    verifier.verifyPresentation({ presentation: ans1.presentation, prover, forestRoots: s0.roots, forestBasePos: s0.bp, expectedRecipient: "other.example", expectedPurpose: "Trading eligibility", nowSec: T + 5, trustedSnapshot: s0.snap }).code,
    "recipient_mismatch",
  );
  assert.equal(
    verifier.verifyPresentation({ presentation: ans1.presentation, prover, forestRoots: s0.roots, forestBasePos: s0.bp, expectedRecipient: "goldman.example", expectedPurpose: "Loan", nowSec: T + 5, trustedSnapshot: s0.snap }).code,
    "purpose_mismatch",
  );
  assert.equal(
    verifier.verifyPresentation({ presentation: ans1.presentation, prover, forestRoots: s0.roots, forestBasePos: s0.bp, expectedRecipient: "goldman.example", expectedPurpose: "Trading eligibility", nowSec: T + 300, trustedSnapshot: s0.snap }).code,
    "proof_expired",
  );
  assert.equal(
    verifier.verifyPresentation({ presentation: ans1.presentation, prover, forestRoots: s0.roots, forestBasePos: s0.bp, expectedRecipient: "goldman.example", expectedPurpose: "Trading eligibility", nowSec: T + 5, trustedSnapshot: s0.snap }).ok,
    true,
  );
  // Single-use replay rejected!
  assert.equal(
    verifier.verifyPresentation({ presentation: ans1.presentation, prover, forestRoots: s0.roots, forestBasePos: s0.bp, expectedRecipient: "goldman.example", expectedPurpose: "Trading eligibility", nowSec: T + 6, trustedSnapshot: s0.snap }).code,
    "already_used",
  );

  // Post-spend replay against updated IMT shard MUST FAIL!
  imt.insert(nf1);
  const sSpent = mkSnap(481_823_200n);
  assert.equal(
    verifyMode3ThresholdProof({
      prover,
      proof: ans1.presentation.proof,
      forestRoots: sSpent.roots,
      forestBasePos: sSpent.bp,
      snapshot: sSpent.snap,
      currentSlot: sSpent.snap.slot,
    }).ok,
    false,
  );

  // Revocation blocks immediately
  const gOng = walletCtl.approveGrant({
    recipient: "prime.example",
    purpose: "Ongoing solvency",
    mint: USDC_MINT,
    minAmount: 40_000_000_000n,
    validFromSec: T,
    validUntilSec: null,
    cadenceSec: DAY,
    maxUses: null,
    proofTtlSec: 60,
  });
  walletCtl.revokeGrant(gOng.grantId, T + 10);
  verifier.registerGrant(gOng);
  const qRev = verifier.issueRequest({ grantId: gOng.grantId, nowSec: T + 11, snapshot: sSpent.snap });
  const aRev = walletCtl.answerRequest({
    grantId: gOng.grantId,
    request: qRev,
    nowSec: T + 11,
    prover,
    forestRoots: sSpent.roots,
    forestBasePos: sSpent.bp,
    imt,
    in1: forest.witnessFor(alice.spendSk, alice.nk, n2.rho, 47_000_000_000n, usdcAsset, gp2),
    expiresAtSlot: sSpent.snap.slot + 1000n,
    currentSnapshot: sSpent.snap,
  });
  assert.equal(aRev.ok, false);
  assert.equal(aRev.code, "revoked");
});

test("Note selection, SIMD-0759 ML-DSA-44 TxV2, adaptive 4/8/12 kB chunking, Token-2022 math, Vault Backup & all 22 Ix builders", async () => {
  const asset = deriveAssetId(USDC_MINT);
  const mk = (pos, amount) => ({ globalPos: pos, amount, assetId: asset, rho: new Uint32Array(8), cm: new Uint32Array(8), source: "self_backup" });
  const notes = [mk(0, 100n), mk(1, 250n), mk(2, 400n)];
  const exact2 = selectSpendableNotes(notes, asset, 350n);
  assert.equal(exact2.ok, true);
  assert.equal(exact2.exactMatch, true);
  assert.equal(exact2.selected.length, 2);

  const surplus1 = selectSpendableNotes(notes, asset, 200n);
  assert.equal(surplus1.ok, true);
  assert.equal(surplus1.selected.length, 1);
  assert.equal(surplus1.change, 50n);

  const needMerge = selectSpendableNotes(notes, asset, 700n);
  assert.equal(needMerge.ok, false);
  assert.equal(needMerge.needsConsolidation, true);

  // Token-2022 exact ceiling fee + decimal formatting
  assert.equal(parseTokenAmount("12.345678", 6), 12_345_678n);
  assert.equal(formatTokenAmount(12_345_678n, 6), "12.345678");
  const gross = computeGrossForToken2022Net(1_000_000n, 250, 5_000_000n);
  assert.ok(gross - computeToken2022TransferFee(gross, 250, 5_000_000n) >= 1_000_000n);

  // Adaptive proof chunking across 4 kB -> 8 kB -> 12 kB
  const plan4k = computeProofUploadPlan({ totalBytes: 11_381, kind: "spend", maxTxSize: SOLANA_TX_V1_MAX_SIZE });
  const plan8k = computeProofUploadPlan({ totalBytes: 11_381, kind: "spend", maxTxSize: SOLANA_TX_SIZE_SIMD_0742 });
  const plan12k = computeProofUploadPlan({ totalBytes: 11_381, kind: "spend", maxTxSize: SOLANA_TX_SIZE_12KB });
  assert.equal(plan4k.estimatedTotalTxs, 4);
  assert.equal(plan8k.estimatedTotalTxs, 2);
  assert.equal(plan12k.estimatedTotalTxs, 1);
  const inline12k = planProofChunks(new Uint8Array(11_381), plan12k.chunkMax, plan12k.tailMax);
  assert.equal(inline12k.chunks.length, 0);
  assert.equal(inline12k.inlineTail.length, 11_381);

  // SIMD-0759 TxV2 (`0x82`) with FIPS 204 ML-DSA-44 (`3,734 B`) signer!
  const pqSigner = createMlDsa44Signer(new Uint8Array(32).fill(0x5a));
  const edSigner = generateEd25519Signer().signer;
  const dummyBh = edSigner.publicKey;
  const initLeaf = ixInitLeafPage({ payer: pqSigner.publicKey, epoch: 0, pageId: 0 });
  const txV2 = buildAndSignV2Transaction({
    feePayer: pqSigner,
    recentBlockhash: dummyBh,
    instructions: [initLeaf],
    config: { computeUnitLimit: 30_000 },
    maxWireSize: SOLANA_TX_SIZE_12KB,
  });
  const verV2 = verifyV2Transaction(txV2.wireBytes);
  assert.equal(verV2.ok, true);
  assert.equal(verV2.parsed.typedSignatures[0].scheme, TYPED_SIGNER_SCHEME.ML_DSA_44);

  // V1 Ed25519 transaction + Instruction tag checks
  const txV1 = buildAndSignV1Transaction({
    feePayer: edSigner,
    recentBlockhash: dummyBh,
    instructions: [
      ixInitMaspEpoch({ authorityPayer: edSigner.publicKey, epoch: 0, timelockDelaySlots: 100n, minCkptIntervalSlots: 60n, guardian: edSigner.publicKey }),
      ixRegisterAssetVault({ payerOrAuth: edSigner.publicKey, epoch: 0, assetKind: ASSET_KIND.NATIVE_SOL }),
      ixInitCompactMemoPage({ payer: edSigner.publicKey, epoch: 0, pageId: 0 }),
      ixInitCiphertextPage({ payer: edSigner.publicKey, epoch: 0, pageId: 0 }),
      ixWriteProofChunk({ authority: edSigner.publicKey, nonce: 1n, offset: 0, totalLen: 64, chunk: new Uint8Array(64) }),
      ixCloseProofBuf({ authority: edSigner.publicKey, nonce: 1n }),
      ixAdminControl({ signer: edSigner.publicKey, epoch: 0, action: 0, extraData: new Uint8Array([1]) }),
      ixPinCheckpoint({ epoch: 0 }),
    ],
    config: { computeUnitLimit: 200_000 },
  });
  assert.ok(txV1.wireBytes.length > 0);
  assert.equal(ixRegisterStealthDir({ owner: edSigner.publicKey, ownerPk: new Uint32Array(8), xwingPk: new Uint8Array(1216) }).data[0], IX_TAG.RegisterStealthDir);
  assert.equal(ixDepositMasp({ depositor: edSigner.publicKey, epoch: 0, assetKind: ASSET_KIND.NATIVE_SOL, grossAmount: 1000n, ownerPk: new Uint32Array(8), rho: new Uint32Array(8), leafPageId: 0 }).data[0], IX_TAG.DepositMasp);
  assert.equal(ixSpendMasp({ payer: edSigner.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, liveNextSeq: 0, liveNfCount: 0, nf1: new Uint8Array(32), imtWit1: new Uint8Array(72), assetKind: ASSET_KIND.NATIVE_SOL, assetId: [1, 2], proofInline: new Uint8Array(10) }).data[0], IX_TAG.SpendMasp);
  const startRes = ixStartResumableSpend({ payer: edSigner.publicKey, epoch: 0, suiteId: SUITE_2IN_UNION, pstateNonce: 1n, nf1: new Uint8Array(32), nf2: new Uint8Array(32).fill(2), assetId: [1, 2], proofBuf: edSigner.publicKey });
  assert.equal(startRes.instruction.data[0], IX_TAG.StartResumableSpend);
  assert.equal(ixFinishResumableSpend({ payer: edSigner.publicKey, epoch: 0, suiteId: SUITE_2IN_UNION, proofState: startRes.proofStateAddress, proofBuf: edSigner.publicKey, liveNextSeq: 0, liveNfCount: 0, nf1: new Uint8Array(32), imtWit1: new Uint8Array(72), nf2: { nf: new Uint8Array(32).fill(2), imtWit: new Uint8Array(72) }, assetKind: ASSET_KIND.NATIVE_SOL, assetId: [1, 2] }).data[0], IX_TAG.FinishResumableSpend);
  assert.equal(ixCloseProofState({ payer: edSigner.publicKey, proofState: startRes.proofStateAddress }).data[0], IX_TAG.CloseProofState);
  assert.equal(ixPinCheckpoint({ epoch: 0 }).data[0], IX_TAG.PinCheckpoint);
  assert.equal(ixInitSpendingCard({ payer: edSigner.publicKey, assetKind: ASSET_KIND.NATIVE_SOL, cardId: new Uint8Array(32), wotsRoot: new Uint8Array(32), recoveryRoot: new Uint8Array(32), reclaimDest: edSigner.publicKey, inactivitySlots: 200n }).instruction.data[0], IX_TAG.InitSpendingCard);
  assert.equal(ixCardPay({ payer: edSigner.publicKey, cardPda: edSigner.publicKey, assetKind: ASSET_KIND.NATIVE_SOL, recipient: edSigner.publicKey, flags: 0, leafIdx: 0, amount: 100n, fee: 0n, expirySlot: 1000n, proof: new Uint8Array(896) }).data[0], IX_TAG.CardPay);
  assert.equal(ixCardReclaim({ payer: edSigner.publicKey, cardPda: edSigner.publicKey, assetKind: ASSET_KIND.NATIVE_SOL, reclaimDest: edSigner.publicKey, coldSig: new Uint8Array(576) }).data[0], IX_TAG.CardReclaim);
  assert.equal(ixCardSwap({ payer: edSigner.publicKey, cardPda: edSigner.publicKey, cardAta: edSigner.publicKey, dstAta: edSigner.publicKey, srcMint: WSOL_MINT, srcTokProg: SPL_TOKEN_PROGRAM_ID, dstMint: USDC_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID, routerProg: DEFAULT_PROGRAM_ID, routerAccs: [], flags: 0, leafIdx: 0, maxIn: 100n, minOut: 90n, expirySlot: 1000n, proof: new Uint8Array(896), routerIxData: new Uint8Array([1]) }).data[0], IX_TAG.CardSwap);

  // Encrypted Vault Backup roundtrip + Error translation
  const enc = await encryptVaultBackup(
    { seedHex: "11".repeat(32), contacts: [], cardNextTap: { card0: 3 }, pendingOps: [], history: [] },
    "strong-test-passphrase-2026",
    100_000,
  );
  const dec = await decryptVaultBackup(JSON.stringify(enc), "strong-test-passphrase-2026");
  assert.equal(dec.cardNextTap.card0, 3);
  assert.match(describeAudrenError(AUDREN_ERROR.DoubleSpend), /already spent/i);
  assert.match(describeAudrenError("Custom(7140)"), /SUITE_1IN_UNION/i);
  assert.match(describeAudrenError(AUDREN_ERROR.VaultTvlCapExceeded), /TVL/i);
  assert.match(describeAudrenError(AUDREN_ERROR.ProofStateMismatch), /ProofState/i);

  // Regression H6: Token-2022 CardReclaim defaults mint to writable so TransferFeeConfig harvests cleanly
  const t22Reclaim = ixCardReclaim({
    payer: edSigner.publicKey,
    cardPda: edSigner.publicKey,
    assetKind: ASSET_KIND.TOKEN_2022,
    cardAta: edSigner.publicKey,
    mint: USDC_MINT,
    tokenProg: TOKEN_2022_PROGRAM_ID,
    reclaimDest: edSigner.publicKey,
    coldSig: new Uint8Array(576),
  });
  assert.equal(t22Reclaim.keys[3].isWritable, true, "Token-2022 CardReclaim mint must default to writable");

  // Regression H7: AudrenGatewayClient.witness sends nf0Hex/nf1Hex and parses witness0Base64/witness1Base64
  let capturedWitnessReq = null;
  const gwClient = new AudrenGatewayClient("https://gw.example", {
    fetch: async (_url, init) => {
      capturedWitnessReq = JSON.parse(String(init?.body ?? "{}"));
      return new Response(
        JSON.stringify({
          epoch: 0,
          nextSeq: 1,
          nfCount: 0,
          forestRootHex: "00".repeat(32),
          cmRootHex: "00".repeat(32),
          nfRootHex: "00".repeat(32),
          witness0Base64: "AAAA",
          witness1Base64: "BBBB",
        }),
        { status: 200 },
      );
    },
  });
  const wRes = await gwClient.witness("aa".repeat(32), "bb".repeat(32));
  assert.equal(capturedWitnessReq.nf0Hex, "aa".repeat(32));
  assert.equal(capturedWitnessReq.nf1Hex, "bb".repeat(32));
  assert.equal(wRes.witness0Base64, "AAAA");
  assert.equal(wRes.witness1Base64, "BBBB");

  // Regression: concurrent signTapPersisted calls strictly serialize and never reuse a WOTS+ one-time leaf
  const raceWallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x33));
  const raceCard = raceWallet.deriveSpendingCard({
    cardNonce: 0,
    assetKind: ASSET_KIND.NATIVE_SOL,
    mintKey: new Uint8Array(32),
    reclaimDest: edSigner.publicKey,
    inactivitySlots: 1000n,
  });
  const [tapA, tapB] = await Promise.all([
    raceCard.signTapPersisted({
      cardPda: edSigner.publicKey,
      recipient: edSigner.publicKey,
      relayer: edSigner.publicKey,
      amount: 10n,
      fee: 0n,
      flags: 2,
      expirySlot: 500n,
      persistNextTap: async () => { await new Promise((r) => setTimeout(r, 15)); },
    }),
    raceCard.signTapPersisted({
      cardPda: edSigner.publicKey,
      recipient: edSigner.publicKey,
      relayer: edSigner.publicKey,
      amount: 20n,
      fee: 0n,
      flags: 2,
      expirySlot: 500n,
      persistNextTap: async () => { await new Promise((r) => setTimeout(r, 5)); },
    }),
  ]);
  assert.equal(tapA.leafIdx, 0);
  assert.equal(tapB.leafIdx, 1);
});

test("Bearer claim links & self-splits funded via 0x04/0x14 bobCh55 (MEMO_FLAG.CONTACT_CH) recover cleanly via inspectBearerClaimLink, recoverFromLedger & FVK", async () => {
  const { scanLedgerWithFvk, sealBearerFundingMemo, sealSelfBackupRandom } = await import("../dist/index.js");
  const usdcAssetId = deriveAssetId(USDC_MINT);

  // 1. Bearer claim link funded via SpendMasp bobCh55 (on-chain flag = MEMO_FLAG.CONTACT_CH = 4)
  const created = createBearerClaimLink(USDC_MINT);
  const bm = sealBearerFundingMemo(created.wallet, 250_000n, usdcAssetId, undefined, "CLAIM-01");

  // 2. Self-split funded via SpendMasp bobCh55 (on-chain flag = MEMO_FLAG.CONTACT_CH = 4)
  const owner = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x55));
  const selfSplit = sealSelfBackupRandom(owner.selfBackupKey, owner.ownerPk, 750_000n, usdcAssetId, "SPLIT-01");

  const mockLedger = {
    leaves: [bm.cm, selfSplit.cm],
    mails: [],
    memos: [
      { globalPos: 0, flags: MEMO_FLAG.CONTACT_CH, viewTag: bm.viewTag, payload: bm.backup55 },
      { globalPos: 1, flags: MEMO_FLAG.CONTACT_CH, viewTag: selfSplit.viewTag, payload: selfSplit.backup55 },
    ],
    imt: new ImtClient(),
  };

  const insp = inspectBearerClaimLink(`https://audren.xyz/demo/#claim=${created.link}`, mockLedger);
  assert.equal(insp.status, "claimable");
  assert.equal(insp.unspentNotes.length, 1);
  assert.equal(insp.unspentNotes[0].amount, 250_000n);
  assert.equal(insp.unspentNotes[0].globalPos, 0);

  const ownerRec = owner.recoverFromLedger(mockLedger);
  assert.equal(ownerRec.unspent.length, 1);
  assert.equal(ownerRec.unspent[0].amount, 750_000n);
  assert.equal(ownerRec.unspent[0].globalPos, 1);

  const fvkRec = scanLedgerWithFvk(owner.exportFvk(), mockLedger);
  assert.equal(fvkRec.unspent.length, 1);
  assert.equal(fvkRec.unspent[0].amount, 750_000n);
});

test("Regressions H7/M4/M5: discoverPoolMints 288 B layout + RPC error propagation, strict comma rejection, and maxInputs: 1 swap note selection", async () => {
  const { ASSET_VAULT_SIZE, MAGIC, SolanaRpcClient, parseAssetVault, pubkeyBytes, base58Encode } = await import("../dist/index.js");

  // M4: parseTokenAmount rejects European decimal commas instead of multiplying by 100
  assert.throws(() => parseTokenAmount("0,01", 6), /commas are not allowed/i);
  assert.throws(() => parseTokenAmount("1,000.50", 6), /commas are not allowed/i);
  assert.equal(parseTokenAmount("0.01", 6), 10_000n);

  // M5: selectSpendableNotes({ maxInputs: 1 }) picks smallest adequate single note without forcing consolidation
  const asset = deriveAssetId(USDC_MINT);
  const mk = (pos, amount) => ({ globalPos: pos, amount, assetId: asset, rho: new Uint32Array(8), cm: new Uint32Array(8), source: "self_backup" });
  const swapNotes = [mk(0, 3n), mk(1, 4n), mk(2, 10n)];
  const twoInDefault = selectSpendableNotes(swapNotes, asset, 7n);
  assert.equal(twoInDefault.ok, true);
  assert.equal(twoInDefault.selected.length, 2);
  const oneInSwap = selectSpendableNotes(swapNotes, asset, 7n, { maxInputs: 1 });
  assert.equal(oneInSwap.ok, true);
  assert.equal(oneInSwap.selected.length, 1);
  assert.equal(oneInSwap.selected[0].amount, 10n);
  assert.equal(oneInSwap.change, 3n);

  // H7: discoverPoolMints filters ASSET_VAULT_SIZE (288 B), matches parseAssetVault() on canonical AUDRVLT1, and propagates RPC errors
  assert.equal(ASSET_VAULT_SIZE, 288);
  const vaultBytes = new Uint8Array(ASSET_VAULT_SIZE);
  vaultBytes.set(utf8(MAGIC.VAULT), 0);
  const dv = new DataView(vaultBytes.buffer);
  dv.setUint32(8, 0, true); // epoch 0
  dv.setUint32(12, asset[0], true);
  dv.setUint32(16, asset[1], true);
  vaultBytes[20] = ASSET_KIND.SPL_TOKEN;
  vaultBytes[21] = 6;
  vaultBytes.set(pubkeyBytes(USDC_MINT), 32);
  vaultBytes.set(pubkeyBytes(SPL_TOKEN_PROGRAM_ID), 64);
  vaultBytes.set(pubkeyBytes(DEFAULT_PROGRAM_ID), 96);
  dv.setBigUint64(128, 1_000_000n, true);
  const parsedVault = parseAssetVault(vaultBytes);
  assert.equal(parsedVault.mintKey, USDC_MINT);

  let seenDataSize = null;
  const okRpc = new SolanaRpcClient("https://rpc.example", async (_url, init) => {
    const body = JSON.parse(String(init?.body ?? "{}"));
    assert.equal(body.method, "getProgramAccounts");
    seenDataSize = body.params[1]?.filters?.[0]?.dataSize;
    return new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        id: body.id,
        result: [{ pubkey: base58Encode(new Uint8Array(32).fill(7)), account: { owner: DEFAULT_PROGRAM_ID, data: [Buffer.from(vaultBytes).toString("base64"), "base64"] } }],
      }),
      { status: 200 },
    );
  });
  const found = await okRpc.discoverPoolMints(DEFAULT_PROGRAM_ID, [], 0);
  assert.equal(seenDataSize, 288);
  assert.equal(found.poolAccounts.length, 1);
  assert.equal(found.poolAccounts[0].mint, USDC_MINT);
  assert.equal(found.poolAccounts[0].tokenProgram, SPL_TOKEN_PROGRAM_ID);
  assert.ok(found.mints.includes(USDC_MINT));
  assert.ok(found.classicSplMints.includes(USDC_MINT));

  const errRpc = new SolanaRpcClient("https://rpc.example", async () => new Response("upstream down", { status: 503 }));
  await assert.rejects(() => errRpc.discoverPoolMints(DEFAULT_PROGRAM_ID, [], 0), /503/);
});

test("Regressions Pass-2 (H15 + M2): DeFi ix builders reject SUITE_2IN_UNION and waitForOperation retains last non-null status across 404s", async () => {
  const { AudrenGatewayClient, ixExecViaEscrowMasp, ixOpenDefiEscrow, SUITE_2IN_UNION } = await import("../dist/index.js");
  const dummyPk = DEFAULT_PROGRAM_ID;
  const dummyAsset = deriveAssetId(USDC_MINT);
  const z32 = new Uint8Array(32);

  // H15: Both frozen DeFi entry points require SUITE_1IN_UNION
  assert.throws(
    () =>
      ixOpenDefiEscrow({
        payer: dummyPk, epoch: 0, suiteId: SUITE_2IN_UNION, targetSeq: 0, liveNextSeq: 0, liveNfCount: 0,
        nf1: z32, imtWit1: new Uint8Array(72), swapInAmount: 100n, relayerFee: 0n, minOut: 50n,
        expirySlot: 100n, refundLeftover: true, nRouter: 1, srcAssetId: dummyAsset, srcMint: USDC_MINT,
        srcTokProg: SPL_TOKEN_PROGRAM_ID, escrowSrcAta: dummyPk, escrowDstAta: dummyPk, dstAssetId: dummyAsset,
        routerProg: dummyPk, routerIxHash: z32, routerAccsHash: z32, recBundle: new Uint8Array(146),
        proofInline: new Uint8Array(0),
      }),
    /SUITE_1IN_UNION/,
  );
  assert.throws(
    () =>
      ixExecViaEscrowMasp({
        payer: dummyPk, epoch: 0, suiteId: SUITE_2IN_UNION, targetSeq: 0, liveNextSeq: 0, liveNfCount: 0,
        nf1: z32, imtWit1: new Uint8Array(72), swapInAmount: 100n, relayerFee: 0n, minOut: 50n,
        refundLeftover: true, srcAssetId: dummyAsset, srcMint: USDC_MINT, srcTokProg: SPL_TOKEN_PROGRAM_ID,
        escrowSrcAta: dummyPk, escrowDstAta: dummyPk, dstAssetId: dummyAsset, dstMint: WSOL_MINT,
        dstTokProg: SPL_TOKEN_PROGRAM_ID, routerProg: dummyPk, routerAccs: [], routerIxData: new Uint8Array(0),
        recBundle: new Uint8Array(146), memoPage1: 0, proofInline: new Uint8Array(0),
      }),
    /SUITE_1IN_UNION/,
  );

  // M2: waitForOperation preserves last non-null observation if subsequent polls hit 404 on a cold isolate
  let calls = 0;
  const gw = new AudrenGatewayClient("https://gw.example", {
    fetch: async () => {
      calls++;
      if (calls === 1) {
        return new Response(
          JSON.stringify({ ok: true, operationId: "op1", kind: "spend", status: "submitted", signatures: ["sig1"], createdAtMs: 1, updatedAtMs: 1 }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ error: "NOT_FOUND", message: "missing" }), { status: 404 });
    },
  });
  const obs = await gw.waitForOperation("op1", { timeoutMs: 50, pollMs: 15 });
  assert.ok(obs && obs.status === "submitted" && obs.signatures[0] === "sig1", "Must retain submitted observation across 404s");
});

test("validUntilSlot domain_ctx + wire encoding, Token-2022 Group allowlist (20..23), cluster-scoped seed-recoverable Bearer links, and Multi-TX SelectiveDisclosureBundle", async () => {
  const {
    SPEND_EXT_FLAGS,
    EXEC_EXT_FLAGS,
    SPEND_FLAGS,
    computeSpendCtx,
    computeDefiCtx,
    ixExecViaEscrowMasp,
    deriveSenderBearerSeed,
    createSenderBearerClaimLink,
    scanSenderBearerLinks,
    sealBearerFundingMemo,
    createSelectiveDisclosureBundle,
    verifySelectiveDisclosureBundle,
    parseMintAccountData,
    bytesEqual,
    bytesToHex,
    SYSTEM_PROGRAM_ID,
  } = await import("../dist/index.js");

  // 1. validUntilSlot domain_ctx + wire layout on 0x04, 0x05, and 0x13
  const ctxNoVus = computeSpendCtx({
    epoch: 0, suiteId: SUITE_1IN_UNION, flags: SPEND_FLAGS.HAS_CHG,
    targetSeq: 0xffffffff, pubAmount: 1_000n, relayerFee: 0n,
  });
  const ctxVus = computeSpendCtx({
    epoch: 0, suiteId: SUITE_1IN_UNION, flags: SPEND_FLAGS.HAS_CHG,
    targetSeq: 0xffffffff, pubAmount: 1_000n, relayerFee: 0n, validUntilSlot: 123_456n,
  });
  assert.equal(bytesEqual(ctxNoVus, ctxVus), false);

  const nf1 = new Uint8Array(32).fill(0x21);
  const solAsset = deriveAssetId(SYSTEM_PROGRAM_ID);
  const ix04 = ixSpendMasp({
    payer: DEFAULT_PROGRAM_ID, epoch: 0, suiteId: SUITE_1IN_UNION, liveNextSeq: 1, liveNfCount: 0,
    nf1, imtWit1: new Uint8Array(72), pubAmount: 1_000n, assetKind: ASSET_KIND.NATIVE_SOL,
    assetId: solAsset, recipient: DEFAULT_PROGRAM_ID, proofInline: new Uint8Array(16),
    validUntilSlot: 987_654n,
  });
  assert.equal((ix04.data[3] & SPEND_EXT_FLAGS.HAS_VALID_UNTIL) !== 0, true);
  assert.equal(new DataView(ix04.data.buffer, ix04.data.byteOffset, ix04.data.byteLength).getBigUint64(40, true), 987_654n);

  const { instruction: ix13 } = ixStartResumableSpend({
    payer: DEFAULT_PROGRAM_ID, epoch: 0, suiteId: SUITE_2IN_UNION, pstateNonce: 1n, ttlSlots: 600n,
    nf1, nf2: new Uint8Array(32).fill(0x22), pubAmount: 1_000n, assetId: solAsset,
    recipient: DEFAULT_PROGRAM_ID, proofBuf: DEFAULT_PROGRAM_ID, validUntilSlot: 555_000n,
  });
  assert.equal((ix13.data[3] & SPEND_EXT_FLAGS.HAS_VALID_UNTIL) !== 0, true);
  assert.equal(new DataView(ix13.data.buffer, ix13.data.byteOffset, ix13.data.byteLength).getBigUint64(53, true), 555_000n);

  const ix05 = ixExecViaEscrowMasp({
    payer: DEFAULT_PROGRAM_ID, epoch: 0, suiteId: SUITE_1IN_UNION, targetSeq: 0xffffffff, liveNextSeq: 1, liveNfCount: 0,
    nf1, imtWit1: new Uint8Array(72), swapInAmount: 100n, relayerFee: 0n, minOut: 50n,
    refundLeftover: true, srcAssetId: solAsset, srcMint: USDC_MINT, srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: DEFAULT_PROGRAM_ID, escrowDstAta: DEFAULT_PROGRAM_ID, dstAssetId: solAsset,
    dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID, routerProg: DEFAULT_PROGRAM_ID,
    routerAccs: [], routerIxData: new Uint8Array(4), recBundle: new Uint8Array(146), memoPage1: 0,
    proofInline: new Uint8Array(16), validUntilSlot: 777_888n,
  });
  assert.equal((ix05.data[3] & EXEC_EXT_FLAGS.HAS_VALID_UNTIL) !== 0, true);
  assert.equal(new DataView(ix05.data.buffer, ix05.data.byteOffset, ix05.data.byteLength).getBigUint64(ix05.data.length - 8, true), 777_888n);
  const dc0 = computeDefiCtx({
    epoch: 0, suiteId: SUITE_1IN_UNION, flags: 8, targetSeq: 0xffffffff, swapInAmount: 100n, relayerFee: 0n, minOut: 50n,
    srcVault: DEFAULT_PROGRAM_ID, dstVault: DEFAULT_PROGRAM_ID, escrowSrcAta: DEFAULT_PROGRAM_ID, escrowDstAta: DEFAULT_PROGRAM_ID,
    recBundle: new Uint8Array(146), routerProg: DEFAULT_PROGRAM_ID, routerIxData: new Uint8Array([1]), routerAccs: [],
  });
  const dc1 = computeDefiCtx({
    epoch: 0, suiteId: SUITE_1IN_UNION, flags: 8, targetSeq: 0xffffffff, swapInAmount: 100n, relayerFee: 0n, minOut: 50n,
    srcVault: DEFAULT_PROGRAM_ID, dstVault: DEFAULT_PROGRAM_ID, escrowSrcAta: DEFAULT_PROGRAM_ID, escrowDstAta: DEFAULT_PROGRAM_ID,
    recBundle: new Uint8Array(146), routerProg: DEFAULT_PROGRAM_ID, routerIxData: new Uint8Array([1]), routerAccs: [],
    validUntilSlot: 777_888n,
  });
  assert.equal(bytesEqual(dc0, dc1), false);

  // 2. Expanded safe Token-2022 allowlist: extensions 20..23 PASS; extension 26 (Pausable) REJECTED!
  const makeT22MintData = (exts) => {
    const extLen = exts.reduce((s, [, len]) => s + 4 + len, 0);
    const buf = new Uint8Array(166 + extLen);
    buf[44] = 6; // decimals
    buf[45] = 1; // initialized
    buf[165] = 1; // AccountType::Mint
    const dv = new DataView(buf.buffer);
    let off = 166;
    for (const [extType, len] of exts) {
      dv.setUint16(off, extType, true);
      dv.setUint16(off + 2, len, true);
      off += 4 + len;
    }
    return buf;
  };
  const groupInfo = parseMintAccountData(
    "GroupMint1111111111111111111111111111111111",
    TOKEN_2022_PROGRAM_ID,
    makeT22MintData([[20, 64], [21, 80], [22, 64], [23, 72]]),
  );
  assert.equal(groupInfo.unsupportedReason, undefined, `Group extensions 20..23 must be allowed: ${groupInfo.unsupportedReason}`);
  const pausableInfo = parseMintAccountData(
    "PauseMint1111111111111111111111111111111111",
    TOKEN_2022_PROGRAM_ID,
    makeT22MintData([[26, 33]]),
  );
  assert.ok(pausableInfo.unsupportedReason && pausableInfo.unsupportedReason.includes("26"));

  // 3. Deterministic cluster/epoch-scoped seed-recoverable Sender Bearer Claim Links
  const masterSeed = new Uint8Array(32).fill(0x61);
  const mainScope = { cluster: "mainnet-beta", epoch: 0 };
  assert.equal(bytesEqual(deriveSenderBearerSeed(masterSeed, 0, mainScope), deriveSenderBearerSeed(masterSeed, 0n, mainScope)), true);
  assert.equal(bytesEqual(deriveSenderBearerSeed(masterSeed, 0, mainScope), deriveSenderBearerSeed(masterSeed, 1, mainScope)), false);
  assert.equal(
    bytesEqual(deriveSenderBearerSeed(masterSeed, 0, mainScope), deriveSenderBearerSeed(masterSeed, 0, { cluster: "devnet", epoch: 0 })),
    false,
    "Devnet and Mainnet bearer seeds MUST never collide",
  );
  assert.equal(
    bytesEqual(deriveSenderBearerSeed(masterSeed, 0, mainScope), deriveSenderBearerSeed(masterSeed, 0, { cluster: "mainnet-beta", epoch: 1 })),
    false,
    "Epoch 0 and Epoch 1 bearer seeds MUST never collide",
  );
  assert.throws(() => deriveSenderBearerSeed(masterSeed, 0, { cluster: "   " }), RangeError);

  const l0 = createSenderBearerClaimLink(masterSeed, 0, SYSTEM_PROGRAM_ID, mainScope);
  const l1 = createSenderBearerClaimLink(masterSeed, 1, USDC_MINT, mainScope);
  const m0 = sealBearerFundingMemo(l0.wallet, 200_000_000n, solAsset, new Uint8Array(12).fill(1));
  const m1 = sealBearerFundingMemo(l1.wallet, 50_000_000n, deriveAssetId(USDC_MINT), new Uint8Array(12).fill(2));
  const ledger = {
    epoch: 0,
    leaves: [m0.cm, m1.cm],
    memos: [
      { globalPos: 0, flags: MEMO_FLAG.DEPOSIT_SB, viewTag: m0.viewTag, payload: m0.backup55 },
      { globalPos: 1, flags: MEMO_FLAG.CONTACT_CH, viewTag: m1.viewTag, payload: m1.backup55 },
    ],
    mails: [],
  };
  const nf0Hex = bytesToHex(digestToBytes(hashNullifier(l0.wallet.nk, m0.rho, 0)));
  const scanned = scanSenderBearerLinks(masterSeed, ledger, { cluster: "mainnet-beta", spentNullifiers: new Set([nf0Hex]), gapLimit: 5 });
  assert.equal(scanned.links.length, 2);
  assert.equal(scanned.nextUnusedIndex, 2n);
  assert.equal(scanned.truncated, false);
  assert.equal(scanned.links[0].status, "claimed");
  assert.equal(scanned.links[1].status, "claimable");
  assert.equal(scanned.links[1].unspentNotes[0].amount, 50_000_000n);
  assert.equal(scanned.links[1].link, l1.link);

  // Truncated pagination signal when maxScan hits before gapLimit
  const paged = scanSenderBearerLinks(masterSeed, ledger, { cluster: "mainnet-beta", maxScan: 2, gapLimit: 5 });
  assert.equal(paged.truncated, true);
  assert.equal(paged.nextUnusedIndex, 2n);

  // 4. Multi-TX SelectiveDisclosureBundle (`audren-disclosure-bundle/v1`)
  const r0 = createPaymentReceipt({ globalPos: 0, mint: SYSTEM_PROGRAM_ID, amount: 200_000_000n, ownerPk: l0.wallet.ownerPk, rho: m0.rho });
  const r1 = createPaymentReceipt({ globalPos: 1, mint: USDC_MINT, amount: 50_000_000n, ownerPk: l1.wallet.ownerPk, rho: m1.rho });
  const bundle = createSelectiveDisclosureBundle({ label: "Q4 Audit", receipts: [r0, r1] });
  const vOk = verifySelectiveDisclosureBundle(bundle, { ledger });
  assert.equal(vOk.ok, true);
  assert.equal(vOk.verifiedCount, 2);
  assert.equal(vOk.totalsByMint[SYSTEM_PROGRAM_ID], 200_000_000n);
  assert.equal(vOk.totalsByMint[USDC_MINT], 50_000_000n);

  // Duplicate rejection + cross-epoch same-commitment offline inflation rejection
  const vDup = verifySelectiveDisclosureBundle(createSelectiveDisclosureBundle({ label: "Dup", receipts: [r0, r0] }), { ledger });
  assert.equal(vDup.ok, false);
  assert.equal(vDup.failedIndex, 1);
  const vCrossEpochClone = verifySelectiveDisclosureBundle(
    createSelectiveDisclosureBundle({ label: "Clone", receipts: [r0, { ...r0, epoch: 1 }] }),
  );
  assert.equal(vCrossEpochClone.ok, false);
  assert.equal(vCrossEpochClone.failedIndex, 1);

  // Malformed / out-of-u64-range untrusted receipts MUST return { ok: false } without throwing
  const vOverflow = verifySelectiveDisclosureBundle(
    createSelectiveDisclosureBundle({ label: "U64Overflow", receipts: [{ ...r0, amountAtomic: "18446744073709551616" }] }),
  );
  assert.equal(vOverflow.ok, false);
  assert.equal(vOverflow.failedIndex, 0);
  const vBadHex = verifySelectiveDisclosureBundle(
    createSelectiveDisclosureBundle({ label: "BadHex", receipts: [{ ...r0, ownerPkHex: "not-hex!" }] }),
  );
  assert.equal(vBadHex.ok, false);
  assert.equal(vBadHex.failedIndex, 0);

  // Mixed-cluster spoofing rejection
  const rDev = { ...r1, cluster: "devnet" };
  const vMix = verifySelectiveDisclosureBundle(createSelectiveDisclosureBundle({ label: "Mix", receipts: [r0, rDev] }), { ledger });
  assert.equal(vMix.ok, false);
  assert.equal(vMix.failedIndex, 1);

  // Tampered amount rejection
  const vBad = verifySelectiveDisclosureBundle(createSelectiveDisclosureBundle({ label: "Bad", receipts: [{ ...r1, amountAtomic: "50000001" }] }), { ledger });
  assert.equal(vBad.ok, false);
  assert.equal(vBad.failedIndex, 0);

  // 7136 error guidance covers both validUntilSlot and Heavy-DeFi Ticket expiry
  const { describeAudrenError } = await import("../dist/index.js");
  assert.match(describeAudrenError(7136), /validUntilSlot/i);
});

test("Unified portfolio recovery: 4-hash Card discovery, fast cold reclaim, Open DeFi Escrows, Outgoing Contact Channels, and verified Gateway ledger pages", async () => {
  const {
    ACTIVE_SLOTS,
    ASSET_KIND,
    ASSET_VAULT_SIZE,
    AudrenWallet,
    CARD_ACCOUNT_SIZE,
    CARD_TOMBSTONE_SIZE,
    CH_DIR_INIT_TO_RESP,
    COMPACT_MEMO_ENTRY,
    COMPACT_MEMO_HDR,
    COMPACT_MEMO_PAGE_SIZE,
    CT_PAGE_HDR,
    CT_PAGE_SIZE,
    CT_REC_HDR,
    DEFAULT_PROGRAM_ID,
    DEFI_TICKET_SIZE,
    FOREST_SUBTREES,
    KEM_MODE_XWING,
    LEAF_PAGE_HDR,
    LEAF_PAGE_SIZE,
    MAGIC,
    MASP_ACT_BP_OFF,
    MASP_POOL_SIZE,
    MASP_ROOTS_OFF,
    MEMO_FLAG,
    NF_PAGE_HDR,
    NF_PAGE_SIZE,
    POOL_CONFIG_SIZE,
    RedundantForestClient,
    SPL_TOKEN_PROGRAM_ID,
    STEALTH_DIR_HDR,
    STEALTH_DIR_SIZE,
    STEALTH_XWING_MAIL_LEN,
    USDC_MINT,
    WSOL_MINT,
    assetVaultPda,
    associatedTokenAddress,
    AudrenSwapRouter,
    bytesEqual,
    bytesToBase64,
    cardAtaPda,
    cardPda,
    clusterCardNonceOffset,
    computeCardConfigHash,
    createPaymentReceipt,
    createSelectiveDisclosureBundle,
    createSenderBearerClaimLink,
    decodeTxViewKey,
    defiTicketPda,
    deriveAssetId,
    deriveCardRecoveryRoot,
    digestToBytes,
    discoverOpenDefiEscrows,
    discoverSpendingCards,
    encodeTxViewKey,
    extractTxViewKeyFromUrl,
    findNextUnusedCardNonce,
    hashNullifier,
    inspectReadOnlyViewingKeyOnChain,
    leafPagePda,
    maspPoolPda,
    matchCardAccountToMasterSeed,
    memoPagePda,
    nfPagePda,
    normalizeInvRef,
    ctPagePda,
    poolConfigPda,
    pubkeyBytes,
    recoverOutgoingContactChannel,
    recoverWalletPortfolio,
    sealBearerFundingMemo,
    sealSelfBackupRandom,
    sendStealthXwingSeedRecoverable,
    signCardColdReclaim,
    stealthDirPda,
    syncLedgerFromGateway,
    SYSTEM_PROGRAM_ID,
    verifyAudrenDisclosure,
    verifyCardReclaimSig,
    verifyPaymentReceiptOnChain,
    verifySelectiveDisclosureBundleOnChain,
  } = await import("../dist/index.js");

  const utf8 = (s) => new TextEncoder().encode(s);
  const seed = new Uint8Array(32).fill(0x91);
  const alice = AudrenWallet.fromSeed(seed);
  const bob = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x92));
  const { base58Encode } = await import("../dist/index.js");
  const ownerPubkey = base58Encode(new Uint8Array(32).map((_, i) => (i * 17 + 0x53) & 0xff));
  const customColdReclaim = "11111111111111111111111111111111";
  const jupMint = "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN";
  const solAsset = deriveAssetId(new Uint8Array(32));
  const jupAsset = deriveAssetId(jupMint);
  const usdcAsset = deriveAssetId(USDC_MINT);

  // 1. Fast deriveCardRecoveryRoot + signCardColdReclaim byte-for-byte parity with full PqSpendingCard
  const cardFull = alice.deriveSpendingCard({
    cardNonce: 2,
    assetKind: ASSET_KIND.SPL_TOKEN,
    mintKey: jupMint,
    reclaimDest: customColdReclaim,
    inactivitySlots: 864_000n,
  });
  const cfgHash = computeCardConfigHash({
    assetKind: ASSET_KIND.SPL_TOKEN,
    mintKey: jupMint,
    wotsRoot: cardFull.root,
    recoveryRoot: cardFull.recoveryRoot,
    reclaimDest: customColdReclaim,
    inactivitySlots: 864_000n,
  });
  const cardAddr = cardPda(DEFAULT_PROGRAM_ID, cardFull.cardId, cfgHash).address;
  const cardAta = cardAtaPda(DEFAULT_PROGRAM_ID, cardAddr).address;
  assert.deepEqual(deriveCardRecoveryRoot(cardFull.recoverySeed, cardFull.cardId), cardFull.recoveryRoot);
  const fastSig = signCardColdReclaim(cardFull.recoverySeed, cardFull.cardId, cardAddr, customColdReclaim);
  assert.deepEqual(fastSig, cardFull.signReclaim(cardAddr, customColdReclaim));
  assert.equal(
    verifyCardReclaimSig({
      cardId: cardFull.cardId,
      cardPda: cardAddr,
      expectedRecoveryRoot: cardFull.recoveryRoot,
      reclaimDest: customColdReclaim,
      sig: fastSig,
    }),
    true,
  );

  // Build raw 288 B on-chain CardAccount (AUDRCRD1) with custom cold reclaimDest & custom inactivitySlots
  const rawCard = new Uint8Array(CARD_ACCOUNT_SIZE);
  const cdv = new DataView(rawCard.buffer);
  rawCard.set(utf8(MAGIC.CARD), 0);
  rawCard.set(cardFull.cardId, 8);
  rawCard.set(cardFull.root, 40);
  rawCard[72] = ASSET_KIND.SPL_TOKEN;
  rawCard[73] = 6;
  cdv.setUint16(76, 7, true); // 7 taps used -> 1,017 remaining
  rawCard.set(pubkeyBytes(jupMint), 80);
  rawCard.set(pubkeyBytes(SPL_TOKEN_PROGRAM_ID), 112);
  rawCard.set(cardFull.recoveryRoot, 144);
  rawCard.set(pubkeyBytes(customColdReclaim), 176);
  cdv.setBigUint64(208, 864_000n, true);
  cdv.setBigUint64(216, 999_000n, true);
  rawCard.set(pubkeyBytes(cardAta), 224);
  rawCard.set(cfgHash, 256);

  // Build closed AUDRCDCL tombstone for SOL Card #0 under ownerPubkey (432,000 slots)
  const solCard0 = alice.deriveSpendingCard({
    cardNonce: 0,
    assetKind: ASSET_KIND.NATIVE_SOL,
    mintKey: new Uint8Array(32),
    reclaimDest: ownerPubkey,
    inactivitySlots: 432_000n,
  });
  const solCfg0 = computeCardConfigHash({
    assetKind: ASSET_KIND.NATIVE_SOL,
    mintKey: new Uint8Array(32),
    wotsRoot: solCard0.root,
    recoveryRoot: solCard0.recoveryRoot,
    reclaimDest: ownerPubkey,
    inactivitySlots: 432_000n,
  });
  const solCard0Addr = cardPda(DEFAULT_PROGRAM_ID, solCard0.cardId, solCfg0).address;
  const rawTombstone = new Uint8Array(CARD_TOMBSTONE_SIZE);
  rawTombstone.set(utf8(MAGIC.CARD_CLOSED), 0);

  // MatchCardAccountToMasterSeed verifies exact nonce & rejects wrong seed / tampered recoveryRoot
  assert.equal(clusterCardNonceOffset("mainnet-beta"), 0);
  assert.equal(clusterCardNonceOffset("devnet"), 1_000_000);
  const matched = matchCardAccountToMasterSeed(seed, {
    cardId: cardFull.cardId,
    recoveryRoot: cardFull.recoveryRoot,
    assetKind: ASSET_KIND.SPL_TOKEN,
    mintKey: jupMint,
    reclaimDest: customColdReclaim,
    inactivitySlots: 864_000n,
  });
  assert.ok(matched);
  assert.equal(matched.displayCardNonce, 2);
  assert.equal(matched.effectiveCardNonce, 2);
  assert.equal(
    matchCardAccountToMasterSeed(new Uint8Array(32).fill(0x11), {
      cardId: cardFull.cardId,
      recoveryRoot: cardFull.recoveryRoot,
      assetKind: ASSET_KIND.SPL_TOKEN,
      mintKey: jupMint,
      reclaimDest: customColdReclaim,
      inactivitySlots: 864_000n,
    }),
    null,
  );
  const badRecRoot = cardFull.recoveryRoot.slice();
  badRecRoot[0] ^= 0xff;
  assert.equal(
    matchCardAccountToMasterSeed(seed, {
      cardId: cardFull.cardId,
      recoveryRoot: badRecRoot,
      assetKind: ASSET_KIND.SPL_TOKEN,
      mintKey: jupMint,
      reclaimDest: customColdReclaim,
      inactivitySlots: 864_000n,
    }),
    null,
  );

  // 2. Build a synthetic full on-chain Epoch 0 ledger with:
  //    - pos 0: Alice SOL deposit (unspent, 0.25 SOL)
  //    - pos 1: Alice JUP deposit (SPENT -> has an open expired DefiTicket!)
  //    - pos 2: Alice outbound Claim Link #0 (unclaimed, 2.5 JUP)
  //    - pos 3: Alice -> Bob seed-recoverable first-contact X-Wing mail (channelIndex = 0)
  //    - pos 4: Alice -> Bob rotated 55 B repeat Contact Channel payment (rotEpoch = 0)
  //    - pos 5: Alice -> Bob rotated 55 B repeat Contact Channel payment (rotEpoch = 1)
  const note0 = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 250_000_000n, solAsset);
  const note1 = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 5_000_000n, jupAsset);
  const link0 = createSenderBearerClaimLink(seed, 0, jupMint, { cluster: "mainnet-beta", epoch: 0 });
  const linkMemo0 = sealBearerFundingMemo(link0.wallet, 2_500_000n, jupAsset);
  const firstMail = sendStealthXwingSeedRecoverable(seed, bob.ownerPk, bob.xwingPk, 1_000_000n, usdcAsset, { mails: [] }, {
    cluster: "mainnet-beta",
    invRef: "INV-1",
  });
  assert.equal(firstMail.channelIndex, 0);
  // Cross-cluster isolation: devnet MUST derive completely different coins & X-Wing ciphertext!
  const devnetMail = sendStealthXwingSeedRecoverable(seed, bob.ownerPk, bob.xwingPk, 1_000_000n, usdcAsset, { mails: [] }, {
    cluster: "devnet",
    invRef: "INV-1",
  });
  assert.equal(bytesEqual(firstMail.mail1166.subarray(0, 1120), devnetMail.mail1166.subarray(0, 1120)), false);
  const chOut = firstMail.channel.clone();
  const rep0 = chOut.sealPaymentRandom(CH_DIR_INIT_TO_RESP, 2_000_000n, usdcAsset, "INV-2");
  chOut.rotate();
  const rep1 = chOut.sealPaymentRandom(CH_DIR_INIT_TO_RESP, 3_000_000n, usdcAsset, "INV-3");

  // Intentionally order rep1 (rotEpoch=1) BEFORE rep0 (rotEpoch=0) on-chain to test out-of-order recovery!
  const leaves = [note0.cm, note1.cm, linkMemo0.cm, firstMail.cm, rep1.cm, rep0.cm];
  const forest = new RedundantForestClient();
  const lp = new Uint8Array(LEAF_PAGE_SIZE);
  lp.set(utf8(MAGIC.LEAF), 0);
  new DataView(lp.buffer).setUint16(16, leaves.length, true);
  for (let i = 0; i < leaves.length; i++) {
    forest.append(leaves[i]);
    lp.set(digestToBytes(leaves[i]), LEAF_PAGE_HDR + i * 32);
  }

  // Spend note1 (pos=1) -> record its nullifier in NullifierPage #0
  const nf1 = digestToBytes(hashNullifier(alice.nk, note1.rho, 1));
  const nfp = new Uint8Array(NF_PAGE_SIZE);
  nfp.set(utf8(MAGIC.NF_PAGE), 0);
  new DataView(nfp.buffer).setUint16(16, 1, true);
  nfp.set(nf1, NF_PAGE_HDR);

  const mp = new Uint8Array(COMPACT_MEMO_PAGE_SIZE);
  mp.set(utf8(MAGIC.CMP), 0);
  const mdv = new DataView(mp.buffer);
  const memoRows = [
    { pos: 0, flags: MEMO_FLAG.DEPOSIT_SB, vt: note0.viewTag, payload: note0.backup55 },
    { pos: 1, flags: MEMO_FLAG.DEPOSIT_SB, vt: note1.viewTag, payload: note1.backup55 },
    { pos: 2, flags: MEMO_FLAG.CONTACT_CH, vt: linkMemo0.viewTag, payload: linkMemo0.backup55 },
    { pos: 4, flags: MEMO_FLAG.CONTACT_CH, vt: rep1.viewTag, payload: rep1.memo55 },
    { pos: 5, flags: MEMO_FLAG.CONTACT_CH, vt: rep0.viewTag, payload: rep0.memo55 },
  ];
  mdv.setUint16(16, memoRows.length, true);
  for (let i = 0; i < memoRows.length; i++) {
    const off = COMPACT_MEMO_HDR + i * COMPACT_MEMO_ENTRY;
    mp[off] = 1;
    mdv.setUint32(off + 1, memoRows[i].pos, true);
    mp[off + 5] = memoRows[i].flags;
    mp.set(memoRows[i].vt, off + 6);
    mp.set(memoRows[i].payload, off + 9);
  }

  const ctp = new Uint8Array(CT_PAGE_SIZE);
  ctp.set(utf8(MAGIC.CTP), 0);
  const ctdv = new DataView(ctp.buffer);
  const ctOff = CT_PAGE_HDR;
  ctdv.setUint16(ctOff, STEALTH_XWING_MAIL_LEN, true);
  ctp[ctOff + 3] = KEM_MODE_XWING;
  ctdv.setUint32(ctOff + 4, 3, true); // globalPos = 3
  ctp.set(firstMail.mail1166.subarray(1120, 1123), ctOff + 8);
  ctp.set(firstMail.mail1166, ctOff + CT_REC_HDR);
  ctdv.setUint16(16, ctOff + CT_REC_HDR + STEALTH_XWING_MAIL_LEN, true);
  ctdv.setUint16(18, 1, true);

  const poolRaw = new Uint8Array(MASP_POOL_SIZE);
  poolRaw.set(utf8(MAGIC.POOL), 0);
  const pdv = new DataView(poolRaw.buffer);
  poolRaw[14] = forest.sealedCount;
  pdv.setUint32(16, forest.nextSeq, true);
  pdv.setUint32(32, 1, true); // nfCount = 1
  poolRaw.set(forest.digits, 20);
  for (let i = 0; i < ACTIVE_SLOTS; i++) pdv.setUint32(MASP_ACT_BP_OFF + i * 4, forest.activeBasePos[i], true);
  for (let i = 0; i < FOREST_SUBTREES; i++) poolRaw.set(digestToBytes(forest.roots[i]), MASP_ROOTS_OFF + i * 32);

  const cfgRaw = new Uint8Array(POOL_CONFIG_SIZE);
  cfgRaw.set(utf8(MAGIC.CFG), 0);

  // Build open expired DefiTicket (AUDRTKT1) for spent nf1 (JUP -> USDC, expirySlot=500, liveSlot=501)
  const srcVaultAddr = assetVaultPda(DEFAULT_PROGRAM_ID, 0, jupAsset).address;
  const dstVaultAddr = assetVaultPda(DEFAULT_PROGRAM_ID, 0, usdcAsset).address;
  const ticketAddr = defiTicketPda(DEFAULT_PROGRAM_ID, 0, nf1).address;
  const rawTicket = new Uint8Array(DEFI_TICKET_SIZE);
  const tdv = new DataView(rawTicket.buffer);
  rawTicket.set(utf8(MAGIC.TKT), 0);
  rawTicket[14] = 1; // refundLeftover
  tdv.setBigUint64(16, 5_000_000n, true);
  tdv.setBigUint64(24, 2_000_000n, true);
  tdv.setBigUint64(32, 500n, true); // expirySlot = 500
  rawTicket.set(nf1, 56);
  rawTicket.set(pubkeyBytes(srcVaultAddr), 88);
  rawTicket.set(pubkeyBytes(dstVaultAddr), 120);
  tdv.setBigUint64(394, 5_000_000n, true);

  const makeVaultRaw = (aid, kind, decimals, mintStr) => {
    const b = new Uint8Array(ASSET_VAULT_SIZE);
    const dv = new DataView(b.buffer);
    b.set(utf8(MAGIC.VAULT), 0);
    dv.setUint32(12, aid[0], true);
    dv.setUint32(16, aid[1], true);
    b[20] = kind;
    b[21] = decimals;
    b.set(pubkeyBytes(mintStr), 32);
    b.set(pubkeyBytes(SPL_TOKEN_PROGRAM_ID), 64);
    return b;
  };
  const rawSrcVault = makeVaultRaw(jupAsset, ASSET_KIND.SPL_TOKEN, 6, jupMint);
  const rawDstVault = makeVaultRaw(usdcAsset, ASSET_KIND.SPL_TOKEN, 6, USDC_MINT);

  // Build registered StealthDir (AUDRDIR1) for ownerPubkey
  const dirAddr = stealthDirPda(DEFAULT_PROGRAM_ID, ownerPubkey).address;
  const rawDir = new Uint8Array(STEALTH_DIR_SIZE);
  rawDir.set(utf8(MAGIC.DIR), 0);
  rawDir.set(pubkeyBytes(ownerPubkey), 8);
  rawDir.set(digestToBytes(alice.ownerPk), 40);
  rawDir[72] = KEM_MODE_XWING;
  rawDir.set(alice.xwingPk, STEALTH_DIR_HDR);

  // Card ATA holding 1.25 JUP
  const rawCardAta = new Uint8Array(165);
  new DataView(rawCardAta.buffer).setBigUint64(64, 1_250_000n, true);

  const accounts = new Map([
    [maspPoolPda(DEFAULT_PROGRAM_ID, 0).address, { data: poolRaw, owner: DEFAULT_PROGRAM_ID, lamports: 5_000_000n }],
    [poolConfigPda(DEFAULT_PROGRAM_ID, 0).address, { data: cfgRaw, owner: DEFAULT_PROGRAM_ID, lamports: 5_000_000n }],
    [leafPagePda(DEFAULT_PROGRAM_ID, 0, 0).address, { data: lp, owner: DEFAULT_PROGRAM_ID, lamports: 5_000_000n }],
    [nfPagePda(DEFAULT_PROGRAM_ID, 0, 0).address, { data: nfp, owner: DEFAULT_PROGRAM_ID, lamports: 5_000_000n }],
    [memoPagePda(DEFAULT_PROGRAM_ID, 0, 0).address, { data: mp, owner: DEFAULT_PROGRAM_ID, lamports: 5_000_000n }],
    [ctPagePda(DEFAULT_PROGRAM_ID, 0, 0).address, { data: ctp, owner: DEFAULT_PROGRAM_ID, lamports: 5_000_000n }],
    [cardAddr, { data: rawCard, owner: DEFAULT_PROGRAM_ID, lamports: 2_895_360n }],
    [cardAta, { data: rawCardAta, owner: SPL_TOKEN_PROGRAM_ID, lamports: 2_039_280n }],
    [solCard0Addr, { data: rawTombstone, owner: DEFAULT_PROGRAM_ID, lamports: 1_000_000n }],
    [ticketAddr, { data: rawTicket, owner: DEFAULT_PROGRAM_ID, lamports: 4_000_000n }],
    [srcVaultAddr, { data: rawSrcVault, owner: DEFAULT_PROGRAM_ID, lamports: 3_000_000n }],
    [dstVaultAddr, { data: rawDstVault, owner: DEFAULT_PROGRAM_ID, lamports: 3_000_000n }],
    [dirAddr, { data: rawDir, owner: DEFAULT_PROGRAM_ID, lamports: 10_000_000n }],
  ]);

  let mockSlot = 501;
  const gmaQueriedAddresses = [];
  const mockRpc = {
    async getSlot() {
      return mockSlot;
    },
    async getMinimumBalanceForRentExemption() {
      return 2_895_360n;
    },
    async getAccountInfo(pk) {
      return accounts.get(pk) ?? null;
    },
    async getMultipleAccounts(pks) {
      gmaQueriedAddresses.push(...pks);
      return pks.map((pk) => accounts.get(pk)?.data ?? null);
    },
    async getMultipleAccountsRich(pks) {
      gmaQueriedAddresses.push(...pks);
      return pks.map((pk) => accounts.get(pk) ?? null);
    },
    async getProgramAccounts(_programId, opts) {
      const sizeFilter = opts?.filters?.find((f) => typeof f?.dataSize === "number")?.dataSize;
      if (sizeFilter === DEFI_TICKET_SIZE) {
        return [{ pubkey: ticketAddr, lamports: 4_000_000n, owner: DEFAULT_PROGRAM_ID, executable: false, data: rawTicket }];
      }
      if (sizeFilter === CARD_ACCOUNT_SIZE) {
        return [{ pubkey: cardAddr, lamports: 2_895_360n, owner: DEFAULT_PROGRAM_ID, executable: false, data: rawCard }];
      }
      return [];
    },
  };

  // 3. One-call recoverWalletPortfolio + strict trustless syncLedgerFromGateway checks!
  const mockGateway = {
    async ledgerPages() {
      return {
        protocol: "audren-gateway/v1",
        epoch: 0,
        programId: DEFAULT_PROGRAM_ID,
        cluster: "mainnet-beta",
        snapshotNextSeq: 6,
        nextSeq: 6,
        nfCount: 1,
        leafPageCount: 1,
        nfPageCount: 1,
        memoPageCount: 1,
        ctPageCount: 1,
        poolBase64: bytesToBase64(poolRaw),
        configBase64: bytesToBase64(cfgRaw),
        checkpointRingBase64: null,
        leafPages: [{ pageId: 0, dataBase64: bytesToBase64(lp) }],
        nfPages: [{ pageId: 0, dataBase64: bytesToBase64(nfp) }],
        memoPages: [{ pageId: 0, dataBase64: bytesToBase64(mp) }],
        ctPages: [{ pageId: 0, dataBase64: bytesToBase64(ctp) }],
        hasMore: false,
        nextCursor: { fromLeafPage: 1, fromNfPage: 1, fromMemoPage: 1, fromCtPage: 1 },
      };
    },
  };

  const gwLedger = await syncLedgerFromGateway(mockGateway, { rpc: mockRpc, verifyTouchedShards: false });
  assert.equal(gwLedger.leaves.length, 6);

  // Tampered Gateway leaf page MUST be rejected locally by syncLedgerFromGateway!
  const badLp = lp.slice();
  badLp[LEAF_PAGE_HDR] ^= 1;
  await assert.rejects(
    syncLedgerFromGateway({
      async ledgerPages() {
        const ok = await mockGateway.ledgerPages();
        return { ...ok, leafPages: [{ pageId: 0, dataBase64: bytesToBase64(badLp) }] };
      },
    }),
    /mismatch|Non-canonical/i,
  );

  // Stale / forged behind-chain Gateway snapshot (nextSeq < onchain) MUST be rejected when rpc is provided!
  const forgedForest = new RedundantForestClient();
  forgedForest.append(note0.cm);
  const forgedLp = new Uint8Array(LEAF_PAGE_SIZE);
  forgedLp.set(utf8(MAGIC.LEAF), 0);
  new DataView(forgedLp.buffer).setUint16(16, 1, true);
  forgedLp.set(digestToBytes(note0.cm), LEAF_PAGE_HDR);
  const forgedPool = new Uint8Array(MASP_POOL_SIZE);
  forgedPool.set(utf8(MAGIC.POOL), 0);
  const fpdv = new DataView(forgedPool.buffer);
  forgedPool[14] = forgedForest.sealedCount;
  fpdv.setUint32(16, forgedForest.nextSeq, true);
  forgedPool.set(forgedForest.digits, 20);
  for (let i = 0; i < ACTIVE_SLOTS; i++) fpdv.setUint32(MASP_ACT_BP_OFF + i * 4, forgedForest.activeBasePos[i], true);
  for (let i = 0; i < FOREST_SUBTREES; i++) forgedPool.set(digestToBytes(forgedForest.roots[i]), MASP_ROOTS_OFF + i * 32);
  await assert.rejects(
    syncLedgerFromGateway(
      {
        async ledgerPages() {
          const ok = await mockGateway.ledgerPages();
          return {
            ...ok,
            snapshotNextSeq: 1,
            nextSeq: 1,
            nfCount: 0,
            nfPageCount: 0,
            poolBase64: bytesToBase64(forgedPool),
            leafPages: [{ pageId: 0, dataBase64: bytesToBase64(forgedLp) }],
            nfPages: [],
          };
        },
      },
      { rpc: mockRpc, verifyTouchedShards: false },
    ),
    /does not match live Solana RPC/i,
  );

  // Dropped CompactMemoPage / CiphertextPage MUST fail closed!
  await assert.rejects(
    syncLedgerFromGateway(
      {
        async ledgerPages() {
          const ok = await mockGateway.ledgerPages();
          return { ...ok, memoPageCount: 0, memoPages: [] };
        },
      },
      { rpc: mockRpc, verifyTouchedShards: false },
    ),
    /memoPageCount/i,
  );

  // Mid-pagination snapshotNextSeq shift MUST fail closed!
  let pageCall = 0;
  await assert.rejects(
    syncLedgerFromGateway(
      {
        async ledgerPages() {
          pageCall += 1;
          const ok = await mockGateway.ledgerPages();
          if (pageCall === 1) {
            return { ...ok, hasMore: true, nextCursor: { fromLeafPage: 1, fromNfPage: 0, fromMemoPage: 0, fromCtPage: 0 } };
          }
          return { ...ok, snapshotNextSeq: 7, nextSeq: 7, hasMore: false };
        },
      },
      { rpc: mockRpc, verifyTouchedShards: false },
    ),
    /snapshot shifted/i,
  );

  gmaQueriedAddresses.length = 0;
  const portfolio = await recoverWalletPortfolio(alice, mockRpc, {
    cluster: "mainnet-beta",
    ledger: gwLedger,
    ownerPubkey,
  });
  assert.equal(portfolio.ledgerSource, "provided");
  assert.equal(portfolio.vault.unspent.length, 1);
  assert.equal(portfolio.vault.balancesByAsset[0].isNativeSol, true);
  assert.equal(portfolio.vault.balancesByAsset[0].totalAtomic, 250_000_000n);
  assert.equal(portfolio.cards.method, "gpa");
  assert.deepEqual(portfolio.cards.searchedDisplayNonces, { start: 0, count: 64 });
  assert.equal(portfolio.cards.active.length, 1);
  assert.equal(portfolio.cards.active[0].mint, jupMint);
  assert.equal(portfolio.cards.active[0].balance, 1_250_000n);
  assert.equal(portfolio.cards.active[0].remainingTaps, 1017);
  assert.equal(portfolio.cards.active[0].displayCardNonce, 2);
  assert.deepEqual(portfolio.cards.active[0].signColdReclaim(), fastSig);
  assert.equal(portfolio.claimLinks.claimable.length, 1);
  assert.equal(portfolio.claimLinks.claimable[0].link, link0.link);
  assert.equal(portfolio.claimLinks.nextUnusedIndex, 1n);
  assert.equal(portfolio.openDefiEscrows.length, 1);
  assert.equal(portfolio.openDefiEscrows[0].srcMint, jupMint);
  assert.equal(portfolio.openDefiEscrows[0].dstMint, USDC_MINT);
  assert.equal(portfolio.openDefiEscrows[0].isExpired, true);
  assert.equal(portfolio.openDefiEscrows[0].canTimeoutRefund, true);
  // Privacy guarantee: default DeFi escrow discovery uses AUDRTKT1 gPA and NEVER sends ticketAddr(nf1) to getMultipleAccounts!
  assert.equal(gmaQueriedAddresses.includes(ticketAddr), false);
  assert.equal(portfolio.stealthDir?.status, "matched");
  assert.equal(portfolio.stealthDir?.registered, true);
  assert.ok(portfolio.stealthDir?.compactAddress?.startsWith("aud1"));

  // Mismatched StealthDir (ownerPubkey registered to Alice, queried by Bob) MUST report status="mismatched" & no compactAddress!
  const bobPortfolio = await recoverWalletPortfolio(bob, mockRpc, {
    cluster: "mainnet-beta",
    ledger: gwLedger,
    ownerPubkey,
    includeCards: false,
    includeClaimLinks: false,
    includeOpenDefiEscrows: false,
  });
  assert.equal(bobPortfolio.stealthDir?.status, "mismatched");
  assert.equal(bobPortfolio.stealthDir?.registered, false);
  assert.equal(bobPortfolio.stealthDir?.compactAddress, undefined);

  // Boundary check: slot === expirySlot (500) is NOT yet expired on-chain (requires now_slot > expiry_slot)!
  mockSlot = 500;
  const escrowsAtBoundary = await discoverOpenDefiEscrows([nf1], mockRpc, { epoch: 0 });
  assert.equal(escrowsAtBoundary[0].isExpired, false);
  assert.equal(escrowsAtBoundary[0].canTimeoutRefund, false);

  // 4. Tombstone-aware findNextUnusedCardNonce skips closed SOL Card #0 -> returns Card #1
  const nextSolCard = await findNextUnusedCardNonce(seed, mockRpc, {
    assetKind: ASSET_KIND.NATIVE_SOL,
    mintKey: new Uint8Array(32),
    reclaimDest: ownerPubkey,
    inactivitySlots: 432_000n,
    cluster: "mainnet-beta",
  });
  assert.equal(nextSolCard.displayCardNonce, 1);
  assert.equal(nextSolCard.status, "uninitialized");
  assert.deepEqual(nextSolCard.closedNonces, [0]);

  // 5. gMA fallback when getProgramAccounts is disabled on an RPC — and strict Native SOL vs SPL WSOL separation!
  const gmaOnlyRpc = {
    ...mockRpc,
    async getProgramAccounts() {
      throw new Error("getProgramAccounts disabled");
    },
  };
  const gmaCards = await discoverSpendingCards(seed, gmaOnlyRpc, {
    cluster: "mainnet-beta",
    ownerPubkey,
    assets: [{ mint: WSOL_MINT, isNativeSol: true }],
    inactivitySlotsCandidates: [432_000n],
    gmaGapLimit: 1,
  });
  assert.equal(gmaCards.method, "gma");
  assert.equal(gmaCards.closed.length, 1);
  assert.equal(gmaCards.closed[0].displayCardNonce, 0);
  assert.ok(gmaCards.warnings.length >= 1);

  // Explicitly passing isNativeSol: false for WSOL_MINT MUST NOT misclassify as Native SOL (must NOT match solCard0Addr!)
  const wsolOnlyCards = await discoverSpendingCards(seed, gmaOnlyRpc, {
    cluster: "mainnet-beta",
    ownerPubkey,
    assets: [{ mint: WSOL_MINT, isNativeSol: false }],
    inactivitySlotsCandidates: [432_000n],
    gmaGapLimit: 1,
  });
  assert.equal(wsolOnlyCards.method, "gma");
  assert.equal(wsolOnlyCards.closed.length, 0);
  assert.equal(wsolOnlyCards.active.length, 0);

  // 6. Seed-recoverable Outgoing Contact Channel recovery (including firstContactNote + out-of-order lower-epoch memos + reservedIndices guard!)
  const recoveredCh = recoverOutgoingContactChannel(seed, bob.ownerPk, bob.xwingPk, gwLedger, { cluster: "mainnet-beta" });
  assert.ok(recoveredCh);
  assert.equal(recoveredCh.channelIndex, 0);
  assert.equal(recoveredCh.firstContactGlobalPos, 3);
  assert.ok(recoveredCh.firstContactNote, "firstContactNote MUST be decrypted from sender seed for outgoing receipt generation!");
  assert.equal(recoveredCh.firstContactNote.amount, 1_000_000n);
  assert.equal(recoveredCh.repeatPayments.length, 2); // Both rotEpoch=1 and out-of-order rotEpoch=0 recovered!
  assert.equal(recoveredCh.nextRotEpoch, 2); // Fast-forwarded past epochs 0 & 1!
  assert.equal(recoveredCh.channel.rotEpoch, 2);

  // 6b. Scoped Single-TX View Key (`audtx1…`), 1-RPC On-Chain Auditor Verification, Bundle Verification, & One-Front-Door `verifyAudrenDisclosure`!
  const outRcpt = createPaymentReceipt({
    cluster: "mainnet-beta",
    programId: DEFAULT_PROGRAM_ID,
    epoch: 0,
    globalPos: recoveredCh.firstContactGlobalPos,
    mint: USDC_MINT,
    amount: recoveredCh.firstContactNote.amount,
    ownerPk: bob.ownerPk,
    rho: recoveredCh.firstContactNote.rho,
    invRef: recoveredCh.firstContactNote.invRef,
  });
  const txViewKey = encodeTxViewKey(outRcpt);
  assert.ok(txViewKey.startsWith("audtx1"));
  const decodedRcpt = decodeTxViewKey(txViewKey);
  assert.ok(decodedRcpt);
  assert.equal(decodedRcpt.commitmentHex, outRcpt.commitmentHex);
  assert.equal(decodedRcpt.amountAtomic, "1000000");
  assert.equal(decodedRcpt.mint, USDC_MINT);
  assert.equal(decodedRcpt.invRefHex, outRcpt.invRefHex);
  const shareUrl = `https://audren.xyz/demo/?mode=permissions#verify=${txViewKey}`;
  assert.equal(extractTxViewKeyFromUrl(shareUrl), txViewKey);

  // 1-RPC on-chain verification against LeafPage PDA (with recipient match & mismatch checks!)
  const vSingle = await verifyPaymentReceiptOnChain(shareUrl, mockRpc, {
    expectedCluster: "mainnet-beta",
    expectedRecipientAddress: bob.fullAddress(),
  });
  assert.equal(vSingle.ok, true);
  assert.equal(vSingle.recipientMatches, true);
  assert.equal(vSingle.invRefUtf8, "INV-1");
  assert.equal(vSingle.symbol, "USDC");
  assert.equal(vSingle.formattedAmount, "1");
  assert.equal(vSingle.survivedSpend, true);

  // Wrong recipient address MUST fail closed!
  const vWrongRecip = await verifyPaymentReceiptOnChain(txViewKey, mockRpc, {
    expectedCluster: "mainnet-beta",
    expectedRecipientAddress: alice.fullAddress(),
  });
  assert.equal(vWrongRecip.ok, false);
  assert.equal(vWrongRecip.recipientMatches, false);

  // Multi-TX Selective Disclosure Bundle verified directly against on-chain LeafPage(s)
  const solRcpt = createPaymentReceipt({
    cluster: "mainnet-beta",
    programId: DEFAULT_PROGRAM_ID,
    epoch: 0,
    globalPos: 0,
    mint: SYSTEM_PROGRAM_ID,
    amount: 250_000_000n,
    ownerPk: alice.ownerPk,
    rho: note0.rho,
    invRef: normalizeInvRef("SELF-DEP"),
  });
  const auditBundle = createSelectiveDisclosureBundle({ label: "Q4 Audit", receipts: [solRcpt, outRcpt] });
  const vBundle = await verifySelectiveDisclosureBundleOnChain(auditBundle, mockRpc, { expectedCluster: "mainnet-beta" });
  assert.equal(vBundle.ok, true);
  assert.equal(vBundle.verifiedCount, 2);
  assert.equal(vBundle.totalsByMint[SYSTEM_PROGRAM_ID], 250_000_000n);
  assert.equal(vBundle.totalsByMint[USDC_MINT], 1_000_000n);

  // One-Front-Door `verifyAudrenDisclosure` auto-detects audtx1…, Bundle JSON, audivk1…, and audfvk1…!
  const door1 = await verifyAudrenDisclosure(shareUrl, mockRpc, { expectedCluster: "mainnet-beta" });
  assert.equal(door1.kind, "single_tx");
  assert.equal(door1.ok, true);

  const door2 = await verifyAudrenDisclosure(JSON.stringify(auditBundle), mockRpc, { expectedCluster: "mainnet-beta" });
  assert.equal(door2.kind, "bundle");
  assert.equal(door2.ok, true);

  const doorFvk = await verifyAudrenDisclosure(alice.exportFvk().toBech32(), mockRpc, { cluster: "mainnet-beta", ledger: gwLedger });
  assert.equal(doorFvk.kind, "viewing_key");
  assert.equal(doorFvk.ok, true);
  assert.equal(doorFvk.scope, "full_watch_only");
  assert.equal(doorFvk.canSpend, false);
  assert.equal(doorFvk.unspentNotes.length, 1);

  const doorIvk = await inspectReadOnlyViewingKeyOnChain(bob.exportIvk().toBech32(), mockRpc, { cluster: "mainnet-beta", ledger: gwLedger });
  assert.equal(doorIvk.ok, true);
  assert.equal(doorIvk.scope, "incoming_only");
  assert.equal(doorIvk.spentStatusAvailable, false);
  assert.equal(doorIvk.unspentNotes.length, 0);
  assert.equal(doorIvk.canSpend, false);
  assert.equal(doorIvk.notes.length, 3); // 1 X-Wing first contact + 2 repeat Contact Channel payments!
  // Different cluster MUST NOT match mainnet channel!
  assert.equal(recoverOutgoingContactChannel(seed, bob.ownerPk, bob.xwingPk, gwLedger, { cluster: "devnet" }), null);
  // Pinned channelIndex 0 MUST fail closed because it's already on-chain!
  assert.throws(
    () =>
      sendStealthXwingSeedRecoverable(seed, bob.ownerPk, bob.xwingPk, 999n, usdcAsset, gwLedger, {
        cluster: "mainnet-beta",
        channelIndex: 0,
      }),
    /already exists on-chain/i,
  );
  // Reserved in-flight channelIndex 1 MUST fail closed when pinned, and skip cleanly to 2 when auto-selected!
  assert.throws(
    () =>
      sendStealthXwingSeedRecoverable(seed, bob.ownerPk, bob.xwingPk, 999n, usdcAsset, gwLedger, {
        cluster: "mainnet-beta",
        channelIndex: 1,
        reservedIndices: new Set([1]),
      }),
    /already reserved locally/i,
  );
  const nextChMail = sendStealthXwingSeedRecoverable(seed, bob.ownerPk, bob.xwingPk, 999n, usdcAsset, gwLedger, {
    cluster: "mainnet-beta",
    reservedIndices: new Set([1]),
  });
  assert.equal(nextChMail.channelIndex, 2);
  // 7. AudrenSwapRouter.fetchJupiterSwapRoute safe useSharedAccounts default (false unless both token programs are classic SPL!)
  const seenSharedFlags = [];
  const mockSwapFetch = async (url, init) => {
    if (String(url).includes("/quote?")) {
      return { ok: true, status: 200, async json() { return { outAmount: "1000", otherAmountThreshold: "995" }; } };
    }
    const body = JSON.parse(init.body);
    seenSharedFlags.push(body.useSharedAccounts);
    return {
      ok: true,
      status: 200,
      async json() {
        return {
          swapInstruction: {
            programId: "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4",
            accounts: [{ pubkey: ownerPubkey, isSigner: true, isWritable: false }],
            data: bytesToBase64(new Uint8Array([1])),
          },
        };
      },
    };
  };
  const router = new AudrenSwapRouter();
  await router.fetchJupiterSwapRoute({
    inputMint: USDC_MINT, outputMint: jupMint, amount: 1000n, slippageBps: 50,
    userAuthority: ownerPubkey, fetch: mockSwapFetch,
  });
  await router.fetchJupiterSwapRoute({
    inputMint: USDC_MINT, outputMint: jupMint, amount: 1000n, slippageBps: 50,
    inputTokenProgram: SPL_TOKEN_PROGRAM_ID, outputTokenProgram: SPL_TOKEN_PROGRAM_ID,
    userAuthority: ownerPubkey, fetch: mockSwapFetch,
  });
  await router.fetchJupiterSwapRoute({
    inputMint: USDC_MINT, outputMint: jupMint, amount: 1000n, slippageBps: 50,
    inputTokenProgram: SPL_TOKEN_PROGRAM_ID, outputTokenProgram: "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
    userAuthority: ownerPubkey, fetch: mockSwapFetch,
  });
  assert.deepEqual(seenSharedFlags, [false, true, false]);

  // Verify associatedTokenAddress is unused-warning-free & exact
  assert.ok(associatedTokenAddress(ownerPubkey, jupMint, SPL_TOKEN_PROGRAM_ID).address.length >= 32);
});

test("Security & parity regressions: C1 custom-program forgery, H1 fake Token-2022 USDC spoof, H2 missing decimals/12-dec/WSOL, mixed-case/canonical audtx1, and 68+ rotation ContactChannel recovery", async () => {
  const {
    CH_DIR_INIT_TO_RESP,
    LEAF_PAGE_HDR,
    LEAF_PAGE_SIZE,
    MAGIC,
    SYSTEM_PROGRAM_ID,
    base58Encode,
    createSelectiveDisclosureBundle,
    decodeBech32m,
    decodeTxViewKey,
    encodeBech32m,
    encodeTxViewKey,
    leafPagePda,
    scanLedgerWithFvk,
    scanLedgerWithIvk,
    sendStealthXwingDeterministic,
    verifyAudrenDisclosure,
    verifyPaymentReceiptOnChain,
    verifySelectiveDisclosureBundleOnChain,
  } = await import("../dist/index.js");

  const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x31));
  const bob = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x32));

  // 1. C1 CRITICAL: Attacker sets HAS_CUSTOM_PID to attacker program + fake LeafPage -> MUST fail closed by default!
  const attackerPid = base58Encode(new Uint8Array(32).fill(0xee));
  const forgedNote = sealSelfBackupDeterministic(
    bob.selfBackupKey,
    bob.ownerPk,
    1_000_000_000_000n,
    deriveAssetId(USDC_MINT),
    new Uint8Array(12).fill(0x77),
    "INV-777",
  );
  const forgedReceipt = createPaymentReceipt({
    cluster: "mainnet-beta",
    programId: attackerPid,
    epoch: 0,
    globalPos: 0,
    ownerPk: bob.ownerPk,
    rho: forgedNote.rho,
    amount: 1_000_000_000_000n,
    mint: USDC_MINT,
    invRef: "INV-777",
  });
  const forgedKey = encodeTxViewKey(forgedReceipt);
  const fakePage = new Uint8Array(LEAF_PAGE_SIZE);
  fakePage.set(utf8(MAGIC.LEAF), 0);
  new DataView(fakePage.buffer).setUint16(16, 1, true);
  fakePage.set(digestToBytes(forgedNote.cm), LEAF_PAGE_HDR);
  const fakePageAddr = leafPagePda(attackerPid, 0, 0).address;
  const attackerRpc = {
    async getAccountInfo(addr) {
      if (addr === fakePageAddr) return { data: fakePage, owner: attackerPid, lamports: 1n };
      return null;
    },
    async getMultipleAccountsRich(addrs) {
      return addrs.map((a) => (a === fakePageAddr ? { data: fakePage, owner: attackerPid, lamports: 1n } : null));
    },
  };
  const c1Single = await verifyAudrenDisclosure(forgedKey, attackerRpc, {
    expectedRecipientAddress: bob.fullAddress(),
  });
  assert.equal(c1Single.ok, false, "Forged custom programId MUST be rejected by default");
  assert.match(c1Single.reason ?? "", /Program ID mismatch/i);

  const c1Bundle = await verifySelectiveDisclosureBundleOnChain(
    createSelectiveDisclosureBundle({ label: "Forged Bundle", receipts: [forgedReceipt] }),
    attackerRpc,
  );
  assert.equal(c1Bundle.ok, false, "Forged custom programId bundle MUST be rejected by default");

  // Explicit caller opt-in to attackerPid succeeds
  const c1OptIn = await verifyPaymentReceiptOnChain(forgedKey, attackerRpc, {
    expectedProgramId: attackerPid,
    expectedRecipientAddress: bob.fullAddress(),
  });
  assert.equal(c1OptIn.ok, true);
  assert.equal(c1OptIn.recipientChecked, true);
  assert.equal(c1OptIn.recipientMatches, true);

  // 2. H1 + H2 + M2: Unverified mints, missing RPC mint decimals (NEVER guess 6!), 12-decimal full precision, Native SOL vs WSOL
  const customMint = base58Encode(new Uint8Array(32).fill(0x9a));
  const dec12Mint = base58Encode(new Uint8Array(32).fill(0x9b));
  const nMissingMeta = sealSelfBackupDeterministic(alice.selfBackupKey, alice.ownerPk, 1_000_000_000n, deriveAssetId(customMint), new Uint8Array(12).fill(1));
  const nDec12 = sealSelfBackupDeterministic(alice.selfBackupKey, alice.ownerPk, 1n, deriveAssetId(dec12Mint), new Uint8Array(12).fill(2));
  const nSol = sealSelfBackupDeterministic(alice.selfBackupKey, alice.ownerPk, 1_000_000_000n, deriveAssetId(SYSTEM_PROGRAM_ID), new Uint8Array(12).fill(3));
  const nWsol = sealSelfBackupDeterministic(alice.selfBackupKey, alice.ownerPk, 1_000_000_000n, deriveAssetId(WSOL_MINT), new Uint8Array(12).fill(4));

  const realPage = new Uint8Array(LEAF_PAGE_SIZE);
  realPage.set(utf8(MAGIC.LEAF), 0);
  new DataView(realPage.buffer).setUint16(16, 4, true);
  realPage.set(digestToBytes(nMissingMeta.cm), LEAF_PAGE_HDR);
  realPage.set(digestToBytes(nDec12.cm), LEAF_PAGE_HDR + 32);
  realPage.set(digestToBytes(nSol.cm), LEAF_PAGE_HDR + 64);
  realPage.set(digestToBytes(nWsol.cm), LEAF_PAGE_HDR + 96);
  const realPageAddr = leafPagePda(DEFAULT_PROGRAM_ID, 0, 0).address;

  const dec12MintAcc = new Uint8Array(82);
  dec12MintAcc[44] = 12;
  dec12MintAcc[45] = 1; // is_initialized

  const metaRpc = {
    async getAccountInfo(addr) {
      if (addr === realPageAddr) return { data: realPage, owner: DEFAULT_PROGRAM_ID, lamports: 1n };
      if (addr === dec12Mint) return { data: dec12MintAcc, owner: SPL_TOKEN_PROGRAM_ID, lamports: 1n };
      if (addr === customMint) throw new Error("RPC timeout");
      return null;
    },
    async getMultipleAccountsRich(addrs) {
      return addrs.map((a) => (a === realPageAddr ? { data: realPage, owner: DEFAULT_PROGRAM_ID, lamports: 1n } : null));
    },
  };

  const rMissing = createPaymentReceipt({ cluster: "mainnet-beta", epoch: 0, globalPos: 0, ownerPk: alice.ownerPk, rho: nMissingMeta.rho, amount: 1_000_000_000n, mint: customMint });
  const vMissing = await verifyPaymentReceiptOnChain(encodeTxViewKey(rMissing), metaRpc);
  assert.equal(vMissing.ok, true);
  assert.equal(vMissing.recipientChecked, false);
  assert.equal(vMissing.verifiedToken, false);
  assert.equal(vMissing.metadataAvailable, false);
  assert.equal(vMissing.decimals, undefined);
  assert.equal(vMissing.formattedAmount, "1000000000 atomic units");
  assert.ok(vMissing.metadataWarning);

  const rDec12 = createPaymentReceipt({ cluster: "mainnet-beta", epoch: 0, globalPos: 1, ownerPk: alice.ownerPk, rho: nDec12.rho, amount: 1n, mint: dec12Mint });
  const vDec12 = await verifyPaymentReceiptOnChain(encodeTxViewKey(rDec12), metaRpc);
  assert.equal(vDec12.ok, true);
  assert.equal(vDec12.verifiedToken, false);
  assert.equal(vDec12.decimals, 12);
  assert.equal(vDec12.formattedAmount, "0.000000000001");

  const rSol = createPaymentReceipt({ cluster: "mainnet-beta", epoch: 0, globalPos: 2, ownerPk: alice.ownerPk, rho: nSol.rho, amount: 1_000_000_000n, mint: SYSTEM_PROGRAM_ID });
  const rWsol = createPaymentReceipt({ cluster: "mainnet-beta", epoch: 0, globalPos: 3, ownerPk: alice.ownerPk, rho: nWsol.rho, amount: 1_000_000_000n, mint: WSOL_MINT });
  const vMixed = await verifySelectiveDisclosureBundleOnChain(
    createSelectiveDisclosureBundle({ label: "SOL + WSOL", receipts: [rSol, rWsol] }),
    metaRpc,
  );
  assert.equal(vMixed.ok, true);
  const solTotal = vMixed.totalsSummary.find((t) => t.mint === SYSTEM_PROGRAM_ID);
  const wsolTotal = vMixed.totalsSummary.find((t) => t.mint === WSOL_MINT);
  assert.equal(solTotal?.symbol, "SOL");
  assert.equal(solTotal?.isNativeSol, true);
  assert.equal(wsolTotal?.symbol, "WSOL");
  assert.equal(wsolTotal?.isWrappedSol, true);

  // 3. Mixed-case Bech32m & non-canonical HAS_INV_REF (all-zero) MUST fail closed!
  const goodKey = encodeTxViewKey(rSol);
  const mixedCase = goodKey.slice(0, 6).toUpperCase() + goodKey.slice(6);
  assert.equal(decodeTxViewKey(mixedCase), null, "Mixed-case Bech32m MUST be rejected for Rust parity");
  const rawSol = decodeBech32m(goodKey);
  assert.ok(rawSol);
  const badZeroInv = new Uint8Array(rawSol.payload.length + 11);
  badZeroInv.set(rawSol.payload, 0);
  badZeroInv[1] |= 0x04; // HAS_INV_REF with 11 zero bytes
  assert.equal(decodeTxViewKey(encodeBech32m("audtx", badZeroInv)), null, "Non-canonical zero HAS_INV_REF MUST fail");

  // 4. Codex H1 + Claude M3: ContactChannel recovery across 68 sequential rotations (> 64!) AND out-of-order (1 before 0)!
  const solAsset = deriveAssetId(SYSTEM_PROGRAM_ID);
  const firstContact = sendStealthXwingDeterministic(bob.ownerPk, bob.xwingPk, 1_000n, solAsset, new Uint8Array(64).fill(0x5a));
  const leaves = [firstContact.cm];
  const mails = [{ globalPos: 0, kemMode: 1, viewTag: firstContact.mail1166.slice(1120, 1123), mail: firstContact.mail1166 }];
  const memos = [];
  const ch = firstContact.channel.clone();
  const payments = [];
  for (let rot = 0; rot < 68; rot++) {
    const p = ch.sealPaymentRandom(CH_DIR_INIT_TO_RESP, BigInt(100 + rot), solAsset);
    payments.push({ rot, p });
    ch.rotate();
  }
  const ordered = [payments[1], payments[0], ...payments.slice(2)];
  for (const item of ordered) {
    const pos = leaves.length;
    leaves.push(item.p.cm);
    memos.push({ globalPos: pos, flags: MEMO_FLAG.CONTACT_CH, viewTag: item.p.viewTag, payload: item.p.memo55 });
  }
  const bigLedger = { epoch: 0, leaves, memos, mails, imt: new ImtClient(), spentNullifiers: [] };
  const bobFull = bob.recoverFromLedger(bigLedger);
  const bobFvk = scanLedgerWithFvk(bob.exportFvk(), bigLedger);
  const bobIvk = scanLedgerWithIvk(bob.exportIvk(), bigLedger);
  assert.equal(bobFull.notes.length, 69, "Wallet must recover 1 X-Wing + all 68 rotated ContactChannel payments");
  assert.equal(bobFvk.notes.length, 69, "FVK must recover 1 X-Wing + all 68 rotated ContactChannel payments");
  assert.equal(bobIvk.notes.length, 69, "IVK must recover 1 X-Wing + all 68 rotated ContactChannel payments");
  assert.equal(bobFull.incomingChannels[0].rotEpoch, 67);
});

test("Red/Blue Audit Regressions (SDK 1.20.0): required liveNfCount, epoch-checked Gateway sync, bundle recipient binding, and AudrenWasmProver.fromModule", async () => {
  const { readFileSync } = await import("node:fs");
  const { fileURLToPath } = await import("node:url");
  const {
    AudrenWasmProver,
  } = await import("../dist/prover-entry.js");
  const {
    AudrenWallet,
    createPaymentReceipt,
    createSelectiveDisclosureBundle,
    DEFAULT_PROGRAM_ID,
    deriveAssetId,
    digestToBytes,
    ixExecViaEscrowMasp,
    ixFinishResumableSpend,
    ixOpenDefiEscrow,
    ixSpendMasp,
    LEAF_PAGE_HDR,
    LEAF_PAGE_SIZE,
    leafPagePda,
    MAGIC,
    SUITE_1IN_UNION,
    SUITE_2IN_UNION,
    syncLedgerFromGateway,
    SYSTEM_PROGRAM_ID,
    verifyAudrenDisclosure,
    verifySelectiveDisclosureBundleOnChain,
    WSOL_MINT,
    SPL_TOKEN_PROGRAM_ID,
  } = await import("../dist/index.js");

  const z32 = new Uint8Array(32);
  const solAsset = deriveAssetId(SYSTEM_PROGRAM_ID);

  // 1. Codex H6: missing or negative liveNfCount MUST throw RangeError (never silently default to NullifierPage #0!)
  assert.throws(
    () =>
      ixSpendMasp({
        payer: DEFAULT_PROGRAM_ID,
        epoch: 0,
        suiteId: SUITE_1IN_UNION,
        liveNextSeq: 1,
        liveNfCount: undefined,
        nf1: z32,
        imtWit1: new Uint8Array(72),
        assetKind: ASSET_KIND.NATIVE_SOL,
        assetId: solAsset,
        proofInline: new Uint8Array(4),
      }),
    /liveNfCount/,
  );
  assert.throws(
    () =>
      ixExecViaEscrowMasp({
        payer: DEFAULT_PROGRAM_ID,
        epoch: 0,
        suiteId: SUITE_1IN_UNION,
        targetSeq: 0,
        liveNextSeq: 1,
        liveNfCount: -1,
        nf1: z32,
        imtWit1: new Uint8Array(72),
        swapInAmount: 10n,
        relayerFee: 0n,
        minOut: 5n,
        refundLeftover: true,
        srcAssetId: solAsset,
        srcMint: WSOL_MINT,
        srcTokProg: SPL_TOKEN_PROGRAM_ID,
        escrowSrcAta: DEFAULT_PROGRAM_ID,
        escrowDstAta: DEFAULT_PROGRAM_ID,
        dstAssetId: solAsset,
        dstMint: USDC_MINT,
        dstTokProg: SPL_TOKEN_PROGRAM_ID,
        routerProg: DEFAULT_PROGRAM_ID,
        routerAccs: [],
        routerIxData: new Uint8Array(1),
        recBundle: new Uint8Array(146),
        memoPage1: 0,
        proofInline: new Uint8Array(4),
      }),
    /liveNfCount/,
  );
  assert.throws(
    () =>
      ixOpenDefiEscrow({
        payer: DEFAULT_PROGRAM_ID,
        epoch: 0,
        suiteId: SUITE_1IN_UNION,
        targetSeq: 0,
        liveNextSeq: 1,
        liveNfCount: NaN,
        nf1: z32,
        imtWit1: new Uint8Array(72),
        swapInAmount: 10n,
        relayerFee: 0n,
        minOut: 5n,
        expirySlot: 100n,
        refundLeftover: true,
        nRouter: 1,
        srcAssetId: solAsset,
        srcMint: WSOL_MINT,
        srcTokProg: SPL_TOKEN_PROGRAM_ID,
        escrowSrcAta: DEFAULT_PROGRAM_ID,
        escrowDstAta: DEFAULT_PROGRAM_ID,
        dstAssetId: solAsset,
        routerProg: DEFAULT_PROGRAM_ID,
        routerIxHash: z32,
        routerAccsHash: z32,
        recBundle: new Uint8Array(146),
        proofInline: new Uint8Array(4),
      }),
    /liveNfCount/,
  );
  assert.throws(
    () =>
      ixFinishResumableSpend({
        payer: DEFAULT_PROGRAM_ID,
        epoch: 0,
        suiteId: SUITE_2IN_UNION,
        proofState: DEFAULT_PROGRAM_ID,
        proofBuf: DEFAULT_PROGRAM_ID,
        liveNextSeq: 1,
        liveNfCount: undefined,
        nf1: z32,
        imtWit1: new Uint8Array(72),
        nf2: { nf: new Uint8Array(32).fill(2), imtWit: new Uint8Array(72) },
        assetKind: ASSET_KIND.NATIVE_SOL,
        assetId: solAsset,
      }),
    /liveNfCount/,
  );

  // 2. Codex H2: syncLedgerFromGateway MUST reject when gateway serves epoch 0 but caller asked for epoch 1
  const fakeGwEpoch0 = {
    async ledgerPages() {
      return {
        protocol: "audren-gateway/v1",
        epoch: 0,
        programId: DEFAULT_PROGRAM_ID,
        cluster: "mainnet-beta",
        snapshotNextSeq: 0,
        nextSeq: 0,
        nfCount: 0,
        leafPageCount: 0,
        nfPageCount: 0,
        memoPageCount: 1,
        ctPageCount: 1,
        poolBase64: "",
        configBase64: "",
        checkpointRingBase64: null,
        leafPages: [],
        nfPages: [],
        memoPages: [],
        ctPages: [],
        hasMore: false,
        nextCursor: { fromLeafPage: 0, fromNfPage: 0, fromMemoPage: 1, fromCtPage: 1 },
      };
    },
  };
  await assert.rejects(
    () => syncLedgerFromGateway(fakeGwEpoch0, { programId: DEFAULT_PROGRAM_ID, epoch: 1 }),
    /epoch mismatch/i,
  );

  // 3. Codex M3: verifySelectiveDisclosureBundleOnChain & verifyAudrenDisclosure enforce expectedRecipientAddress
  const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x71));
  const bob = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x72));
  const rho0 = new Uint32Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const r0 = createPaymentReceipt({
    cluster: "mainnet-beta",
    programId: DEFAULT_PROGRAM_ID,
    epoch: 0,
    globalPos: 0,
    mint: SYSTEM_PROGRAM_ID,
    amount: 500_000_000n,
    ownerPk: alice.ownerPk,
    rho: rho0,
  });
  const leafPage0 = new Uint8Array(LEAF_PAGE_SIZE);
  leafPage0.set(new TextEncoder().encode(MAGIC.LEAF), 0);
  new DataView(leafPage0.buffer).setUint32(8, 0, true);
  new DataView(leafPage0.buffer).setUint32(12, 0, true);
  new DataView(leafPage0.buffer).setUint16(16, 1, true);
  const cm0Bytes = Uint8Array.from(r0.commitmentHex.match(/../g).map((h) => parseInt(h, 16)));
  leafPage0.set(cm0Bytes, LEAF_PAGE_HDR);
  const lpAddr = leafPagePda(DEFAULT_PROGRAM_ID, 0, 0).address;
  const mockRpc = {
    async getAccountInfo(addr) {
      if (addr === lpAddr) return { data: leafPage0, owner: DEFAULT_PROGRAM_ID, lamports: 1n };
      return null;
    },
  };
  const bundle = createSelectiveDisclosureBundle({ label: "Recipient check", receipts: [r0] });
  const okRecip = await verifySelectiveDisclosureBundleOnChain(bundle, mockRpc, {
    expectedRecipientAddress: alice.fullAddress(),
  });
  assert.equal(okRecip.ok, true);
  assert.equal(okRecip.recipientChecked, true);
  assert.equal(okRecip.recipientMatches, true);

  const badRecip = await verifyAudrenDisclosure(bundle, mockRpc, {
    expectedRecipientAddress: bob.fullAddress(),
  });
  assert.equal(badRecip.ok, false);
  assert.equal(badRecip.kind, "bundle");
  assert.equal(badRecip.recipientChecked, true);
  assert.equal(badRecip.recipientMatches, false);

  // 4. AudrenWasmProver.fromModule instantiates precompiled WebAssembly.Module cleanly
  const wasmPath = fileURLToPath(new URL("../wasm/audren_prover.wasm", import.meta.url));
  const wasmMod = await WebAssembly.compile(readFileSync(wasmPath));
  const prover = await AudrenWasmProver.fromModule(wasmMod);
  assert.equal(prover.runSandboxWalletOp(1), true);
  prover.clearSecrets();
});

test("Pass 1 Convergence Regressions (SDK 1.20.1): gMA card discovery across nonce gaps & computeProofUploadPlan <= 10,192 B cap", async () => {
  const {
    ASSET_KIND,
    CARD_ACCOUNT_SIZE,
    MAGIC,
    SOLANA_TX_SIZE_12KB,
    base58Encode,
    cardPda,
    computeCardConfigHash,
    computeProofUploadPlan,
    discoverSpendingCards,
    pubkeyBytes,
  } = await import("../dist/index.js");

  // 1. Codex H5: Active SOL Card at nonce 2 (with nonces 0 & 1 empty) MUST be discovered in default gMA fallback window!
  const seed = new Uint8Array(32).fill(0x55);
  const wallet = AudrenWallet.fromSeed(seed);
  const ownerPk = base58Encode(new Uint8Array(32).fill(0x2b));
  const card2 = wallet.deriveSpendingCard({
    cardNonce: 2,
    assetKind: ASSET_KIND.NATIVE_SOL,
    mintKey: new Uint8Array(32),
    reclaimDest: ownerPk,
    inactivitySlots: 432_000n,
  });
  const cfg2 = computeCardConfigHash({
    assetKind: ASSET_KIND.NATIVE_SOL,
    mintKey: new Uint8Array(32),
    wotsRoot: card2.root,
    recoveryRoot: card2.recoveryRoot,
    reclaimDest: ownerPk,
    inactivitySlots: 432_000n,
  });
  const addr2 = cardPda(DEFAULT_PROGRAM_ID, card2.cardId, cfg2).address;
  const rawCard2 = new Uint8Array(CARD_ACCOUNT_SIZE);
  const dv = new DataView(rawCard2.buffer);
  rawCard2.set(new TextEncoder().encode(MAGIC.CARD), 0);
  rawCard2.set(card2.cardId, 8);
  rawCard2.set(card2.root, 40);
  rawCard2[72] = ASSET_KIND.NATIVE_SOL;
  rawCard2[73] = 9;
  rawCard2.set(card2.recoveryRoot, 144);
  rawCard2.set(pubkeyBytes(ownerPk), 176);
  dv.setBigUint64(208, 432_000n, true);
  rawCard2.set(cfg2, 256);

  const gmaOnlyRpc = {
    async getAccountInfo(pk) {
      if (pk === addr2) return { data: rawCard2, owner: DEFAULT_PROGRAM_ID, lamports: 12_895_360n };
      return null;
    },
    async getMinimumBalanceForRentExemption() {
      return 2_895_360n;
    },
  };
  const foundDefault = await discoverSpendingCards(seed, gmaOnlyRpc, {
    ownerPubkey: ownerPk,
    assets: [{ mint: WSOL_MINT, isNativeSol: true }],
    inactivitySlotsCandidates: [432_000n],
    maxNonce: 4,
  });
  assert.equal(foundDefault.method, "gma");
  assert.equal(foundDefault.active.length, 1, "Card at nonce 2 must NOT be skipped in default gMA window");
  assert.equal(foundDefault.active[0].displayCardNonce, 2);
  assert.equal(foundDefault.searchedDisplayNonces.count, 4);

  // Explicit gmaGapLimit=2 stops early AND reports exact searched count=2 (never advertising 4/16!) + warning
  const foundEarly = await discoverSpendingCards(seed, gmaOnlyRpc, {
    ownerPubkey: ownerPk,
    assets: [{ mint: WSOL_MINT, isNativeSol: true }],
    inactivitySlotsCandidates: [432_000n],
    maxNonce: 4,
    gmaGapLimit: 2,
  });
  assert.equal(foundEarly.active.length, 0);
  assert.equal(foundEarly.searchedDisplayNonces.count, 2, "Early stop must report actual searched count");
  assert.ok(foundEarly.warnings.some((w) => w.includes("stopped early")));

  // 2. Codex M16: computeProofUploadPlan caps chunk0Max and chunkMax at <= 10,192 B (program 10,240 B limit - 48 B header)
  const plan12k = computeProofUploadPlan({
    totalBytes: 22_000,
    kind: "spend",
    maxTxSize: SOLANA_TX_SIZE_12KB,
  });
  assert.equal(plan12k.chunk0Max, 10_192);
  assert.equal(plan12k.chunkMax, 10_192);

  // 3. Pass 2 M2: computeProofUploadPlan advertised max chunks MUST compile strictly <= maxTxSize with priorityFeeLamports!
  const {
    buildAndSignV1Transaction,
    buildAndSignV2Transaction,
    createEd25519Signer,
    createMlDsa44Signer,
    ixWriteProofChunk,
    AudrenGatewayClient,
    TYPED_SIGNER_SCHEME,
  } = await import("../dist/index.js");
  const ed = createEd25519Signer(new Uint8Array(32).fill(0x51));
  const pq = createMlDsa44Signer(new Uint8Array(32).fill(0x52));
  const bh = "11111111111111111111111111111111";
  for (const maxSz of [SOLANA_TX_V1_MAX_SIZE, SOLANA_TX_SIZE_SIMD_0742, SOLANA_TX_SIZE_12KB]) {
    const pV1 = computeProofUploadPlan({ totalBytes: 18_293, kind: "spend", maxTxSize: maxSz });
    const txV1 = buildAndSignV1Transaction({
      feePayer: ed,
      recentBlockhash: bh,
      instructions: [
        ixWriteProofChunk({
          authority: ed.publicKey,
          nonce: 1n,
          offset: 0,
          totalLen: 18_293,
          chunk: new Uint8Array(pV1.chunkMax),
        }),
      ],
      config: { computeUnitLimit: 100_000, priorityFeeLamports: 1_000n },
      maxWireSize: maxSz,
    });
    assert.ok(txV1.wireBytes.length <= maxSz, `V1 ${maxSz}B compiled ${txV1.wireBytes.length}B`);
  }
  const pV2Pq = computeProofUploadPlan({
    totalBytes: 18_293,
    kind: "spend",
    maxTxSize: SOLANA_TX_SIZE_12KB,
    txVersion: 2,
    signerScheme: TYPED_SIGNER_SCHEME.ML_DSA_44,
  });
  const txV2Pq = buildAndSignV2Transaction({
    feePayer: pq,
    recentBlockhash: bh,
    instructions: [
      ixWriteProofChunk({
        authority: pq.publicKey,
        nonce: 1n,
        offset: 0,
        totalLen: 18_293,
        chunk: new Uint8Array(pV2Pq.chunkMax),
      }),
    ],
    config: { computeUnitLimit: 100_000, priorityFeeLamports: 1_000n },
    maxWireSize: SOLANA_TX_SIZE_12KB,
  });
  assert.ok(txV2Pq.wireBytes.length <= SOLANA_TX_SIZE_12KB, `V2 PQ compiled ${txV2Pq.wireBytes.length}B`);

  // 4. Pass 2/3 L1: relayCard rejects instructionBase64 without non-empty accounts[] AND simultaneous serializedTxBase64 + instructionBase64
  const gw = new AudrenGatewayClient("https://example.invalid");
  assert.throws(() => gw.relayCard({ instructionBase64: "Dw==", accounts: [] }), RangeError);
  assert.throws(
    () => gw.relayCard({ instructionBase64: "Dw==", serializedTxBase64: "AAAA", accounts: [] }),
    RangeError,
  );
});
