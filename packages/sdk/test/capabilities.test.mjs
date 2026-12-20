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
  assert.equal(ixSpendMasp({ payer: edSigner.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, liveNextSeq: 0, nf1: new Uint8Array(32), imtWit1: new Uint8Array(72), assetKind: ASSET_KIND.NATIVE_SOL, assetId: [1, 2], proofInline: new Uint8Array(10) }).data[0], IX_TAG.SpendMasp);
  const startRes = ixStartResumableSpend({ payer: edSigner.publicKey, epoch: 0, suiteId: SUITE_2IN_UNION, pstateNonce: 1n, nf1: new Uint8Array(32), nf2: new Uint8Array(32).fill(2), assetId: [1, 2], proofBuf: edSigner.publicKey });
  assert.equal(startRes.instruction.data[0], IX_TAG.StartResumableSpend);
  assert.equal(ixFinishResumableSpend({ payer: edSigner.publicKey, epoch: 0, suiteId: SUITE_2IN_UNION, proofState: startRes.proofStateAddress, proofBuf: edSigner.publicKey, liveNextSeq: 0, nf1: new Uint8Array(32), imtWit1: new Uint8Array(72), nf2: { nf: new Uint8Array(32).fill(2), imtWit: new Uint8Array(72) }, assetKind: ASSET_KIND.NATIVE_SOL, assetId: [1, 2] }).data[0], IX_TAG.FinishResumableSpend);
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
        payer: dummyPk, epoch: 0, suiteId: SUITE_2IN_UNION, targetSeq: 0, liveNextSeq: 0,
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
        payer: dummyPk, epoch: 0, suiteId: SUITE_2IN_UNION, targetSeq: 0, liveNextSeq: 0,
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
    payer: DEFAULT_PROGRAM_ID, epoch: 0, suiteId: SUITE_1IN_UNION, liveNextSeq: 1,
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
    payer: DEFAULT_PROGRAM_ID, epoch: 0, suiteId: SUITE_1IN_UNION, targetSeq: 0xffffffff, liveNextSeq: 1,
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
