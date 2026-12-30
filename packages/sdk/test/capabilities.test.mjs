import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519.js";

import {
  ASSET_KIND,
  AUDREN_ERROR,
  AudrenGatewayClient,
  AudrenLedgerState,
  AudrenWallet,
  CH_DIR_INIT_TO_RESP,
  COMPACT_MEMO_HDR,
  CT_PAGE_HDR,
  DEFAULT_PROGRAM_ID,
  IX_TAG,
  IMT_RING,
  ImtClient,
  LEAF_PAGE_HDR,
  LEAF_PAGE_SIZE,
  MAGIC,
  MAX_OPEN_REQUESTS_PER_GRANT,
  MEMO_FLAG,
  NATIVE_SOL_ASSET,
  NF_PAGE_HDR,
  PermissionGrantRejectedError,
  PermissionProofVerifier,
  RedundantForestClient,
  SOLANA_TX_SIZE_12KB,
  SOLANA_TX_SIZE_SIMD_0742,
  SOLANA_TX_V1_MAX_SIZE,
  SPL_TOKEN_PROGRAM_ID,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  SolanaRpcClient,
  StaleLedgerSnapshotError,
  TOKEN_2022_PROGRAM_ID,
  TYPED_SIGNER_SCHEME,
  U64_MAX,
  USDC_MINT,
  WSOL_MINT,
  WalletPermissionController,
  assetVaultPda,
  base58Encode,
  base64ToBytes,
  buildAndSignV1Transaction,
  buildAndSignV2Transaction,
  buildSystemTransferIx,
  bytesToBase64,
  cardAtaPda,
  cardPda,
  clusterId,
  computeForestSnapshotHash,
  computeGrossForToken2022Net,
  computeProofUploadPlan,
  computeToken2022TransferFee,
  createBearerClaimLink,
  createMlDsa44Signer,
  createPaymentReceipt,
  createSelectiveDisclosureBundle,
  createSenderBearerClaimLink,
  decodeTxViewKey,
  decryptVaultBackup,
  deriveAssetId,
  deriveDefiEphemeralRandom,
  deriveNativeSolAssetId,
  describeAudrenError,
  digestToBytes,
  directoryText,
  discoverOpenDefiEscrows,
  discoverSpendingCards,
  encodeTxViewKey,
  encryptVaultBackup,
  extractTxViewKeyFromUrl,
  findLeafCommitmentsOnChain,
  findNullifiersOnChain,
  formatTokenAmount,
  generateEd25519Signer,
  generateMlDsa44Signer,
  hashNullifier,
  hexToBytes,
  inspectBearerClaimLink,
  inspectReadOnlyViewingKeyOnChain,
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
  ixSpendMasp,
  ixStartResumableSpend,
  ixWriteProofChunk,
  leafPagePda,
  maspPoolPda,
  nfPagePda,
  normalizeInvRef,
  parseTokenAmount,
  parseV2Transaction,
  planProofChunks,
  poolConfigPda,
  proveFvk,
  pubkeyBytes,
  recoverOutgoingContactChannel,
  recoverWalletPortfolio,
  sealBearerFundingMemo,
  sealSelfBackupDeterministic,
  sealSelfBackupRandom,
  selectSpendableNotes,
  sendFirstContact,
  sha256Slices,
  stealthDirPda,
  syncLedgerFromGateway,
  u64le,
  utf8,
  verifyAudrenDisclosure,
  verifyMode3ThresholdProof,
  verifyPaymentReceipt,
  verifyPaymentReceiptOnChain,
  verifySelectiveDisclosureBundleOnChain,
  verifyV2Transaction,
} from "../dist/index.js";
import { AudrenWasmProver } from "../dist/prover-entry.js";
import { buildMockLedgerAccounts, mockAssetVault, mockAssetVaults, mockCardAccount, mockDefiTicket, mockPoolConfig, mockStealthDir, mockTokenAccount } from "./mock-ledger.mjs";

const USDC = { mint: USDC_MINT, decimals: 6 };
const WSOL = { mint: WSOL_MINT, decimals: 9 };

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const wasmBytes = fs.readFileSync(path.join(__dirname, "../wasm/audren_prover.wasm"));

test("Mode 1 PaymentReceipt + Mode 3 Proof Permissions (all 10 modes + post-spend IMT rejection) with LIVE WASM", async () => {
  const prover = await AudrenWasmProver.fromBytes(new Uint8Array(wasmBytes), true);
  const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x42));
  const usdcAsset = deriveAssetId(USDC_MINT, 6);
  const forest = new RedundantForestClient();
  const imt = new ImtClient();
  for (let i = 0; i < 16; i++) imt.claim(sha256Slices(utf8("spent|"), new Uint8Array([i])));

  const n1 = sealSelfBackupDeterministic(alice.selfBackupKey, alice.ownerPk, 68_000_000_000n, usdcAsset, new Uint8Array(12).fill(1), "INV-001");
  const n2 = sealSelfBackupDeterministic(alice.selfBackupKey, alice.ownerPk, 47_000_000_000n, usdcAsset, new Uint8Array(12).fill(2), "INV-002");
  const gp1 = forest.append(n1.cm);
  const gp2 = forest.append(n2.cm);
  const nf1 = digestToBytes(hashNullifier(alice.nk, n1.rho, gp1));
  const nf2 = digestToBytes(hashNullifier(alice.nk, n2.rho, gp2));

  // Mode 1 PaymentReceipt survives spending!
  const receipt = createPaymentReceipt({
    globalPos: gp1,
    asset: USDC,
    amount: 68_000_000_000n,
    ownerPk: alice.ownerPk,
    rho: n1.rho,
  });
  const assetVaults = mockAssetVaults(USDC_MINT, WSOL_MINT);
  assert.equal(verifyPaymentReceipt(receipt, { onChainLeafCm: digestToBytes(n1.cm), assetVaults }).ok, true);
  // No on-chain anchor: a self-consistent receipt proves nothing.
  assert.match(verifyPaymentReceipt(receipt, {}).reason, /No on-chain anchor/);
  // Extra fields a reader could mistake for verified content are refused.
  assert.match(verifyPaymentReceipt({ ...receipt, paidTo: "ACME" }, { onChainLeafCm: digestToBytes(n1.cm), assetVaults }).reason, /unknown field/);
  assert.equal(verifyPaymentReceipt({ ...receipt, amountAtomic: "0x10" }, { onChainLeafCm: digestToBytes(n1.cm), assetVaults }).ok, false);
  assert.equal(verifyPaymentReceipt({ ...receipt, mint: "1".repeat(100_000) }, { onChainLeafCm: digestToBytes(n1.cm), assetVaults }).ok, false);
  assert.equal(verifyPaymentReceipt({ ...receipt, amountAtomic: "68000000001" }, { onChainLeafCm: digestToBytes(n1.cm), assetVaults }).ok, false);

  const mkSnap = (slot) => {
    const roots = forest.forestRoots();
    const bp = forest.forestBasePos();
    return {
      roots,
      bp,
      snap: { slot, epoch: 0, forestSeq: forest.nextSeq, forestHash: computeForestSnapshotHash(roots, bp), imtShards: imt.snapshotFor([nf1, nf2]) },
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
    ...USDC,
    minAmount: 100_000_000_000n,
    validFromSec: T,
    validUntilSec: T + DAY,
    maxUses: 1,
    proofTtlSec: 300,
    singleUse: true,
  });
  const goldmanTerms = { ...USDC, minAmount: 100_000_000_000n, recipient: "goldman.example", purpose: "Trading eligibility" };
  // A grant is registered only when it matches the relying party's own terms.
  const rejectCode = (grant, expected) => {
    try {
      new PermissionProofVerifier().registerGrant(grant, expected);
      return "accepted";
    } catch (err) {
      assert.ok(err instanceof PermissionGrantRejectedError);
      return err.code;
    }
  };
  assert.equal(rejectCode(gOnce, undefined), "terms_mismatch");
  assert.equal(rejectCode({ ...gOnce, programId: SPL_TOKEN_PROGRAM_ID }, goldmanTerms), "program_mismatch");
  assert.equal(rejectCode(gOnce, { ...goldmanTerms, cluster: "devnet" }), "cluster_mismatch");
  assert.equal(rejectCode({ ...gOnce, poolPda: SPL_TOKEN_PROGRAM_ID }, goldmanTerms), "pool_mismatch");
  assert.equal(rejectCode(gOnce, { ...goldmanTerms, ...WSOL }), "mint_mismatch");
  assert.equal(rejectCode(gOnce, { ...goldmanTerms, decimals: 9 }), "mint_mismatch");
  assert.equal(rejectCode(gOnce, { ...goldmanTerms, attempt: 1 }), "mint_mismatch");
  assert.equal(rejectCode({ ...gOnce, minAmount: 1n }, goldmanTerms), "min_amount_mismatch");
  assert.equal(rejectCode(gOnce, { ...goldmanTerms, recipient: "other.example" }), "recipient_mismatch");
  assert.equal(rejectCode(gOnce, { ...goldmanTerms, purpose: "Loan" }), "purpose_mismatch");
  // The prover does not get to choose how fresh, how reusable or how long-lived its proofs are.
  const oldSnap = { slot: 5n, epoch: 0, forestSeq: 1, forestHash: new Uint8Array(32).fill(1), imtShards: [] };
  const histGrant = { ...gOnce, snapshotKind: "historical", historicalSnapshot: oldSnap };
  assert.equal(rejectCode(histGrant, goldmanTerms), "historical_snapshot_untrusted");
  assert.equal(rejectCode(histGrant, { ...goldmanTerms, snapshotKind: "historical" }), "historical_snapshot_untrusted");
  assert.equal(rejectCode(histGrant, { ...goldmanTerms, snapshotKind: "historical", historicalSnapshot: { ...oldSnap, slot: 6n } }), "historical_snapshot_untrusted");
  assert.equal(rejectCode(histGrant, { ...goldmanTerms, snapshotKind: "historical", historicalSnapshot: { ...oldSnap, forestHash: new Uint8Array(32).fill(2) } }), "historical_snapshot_untrusted");
  assert.equal(rejectCode(histGrant, { ...goldmanTerms, snapshotKind: "historical", historicalSnapshot: { ...oldSnap } }), "accepted");
  assert.equal(rejectCode(gOnce, { ...goldmanTerms, snapshotKind: "historical", historicalSnapshot: oldSnap }), "historical_snapshot_untrusted");
  assert.equal(rejectCode({ ...gOnce, historicalSnapshot: oldSnap }, goldmanTerms), "historical_snapshot_untrusted");
  assert.equal(rejectCode({ ...gOnce, singleUse: false }, goldmanTerms), "terms_mismatch");
  assert.equal(rejectCode({ ...gOnce, singleUse: false }, { ...goldmanTerms, singleUse: false }), "accepted");
  assert.equal(rejectCode({ ...gOnce, proofTtlSec: 3601 }, goldmanTerms), "terms_mismatch");
  assert.equal(rejectCode({ ...gOnce, proofTtlSec: 3600 }, goldmanTerms), "accepted");
  assert.equal(rejectCode({ ...gOnce, proofTtlSec: 301 }, { ...goldmanTerms, maxProofTtlSec: 300 }), "terms_mismatch");
  assert.equal(rejectCode({ ...gOnce, proofTtlSec: 1e12 }, { ...goldmanTerms, maxProofTtlSec: Infinity }), "accepted");
  for (const bad of [NaN, 0, -5, "300"]) assert.equal(rejectCode(gOnce, { ...goldmanTerms, maxProofTtlSec: bad }), "terms_mismatch", String(bad));
  // A grant is copied before it is checked: an object that answers differently on a second read gains nothing.
  let reads = 0;
  const shifty = { ...gOnce };
  Object.defineProperty(shifty, "minAmount", { enumerable: true, get: () => (reads++ === 0 ? 100_000_000_000n : 1n) });
  assert.equal(rejectCode(shifty, goldmanTerms), "accepted");
  assert.equal(reads, 1);
  // Snapshots are compared field by field: shard ids and counters are not reduced before comparing.
  const shardSnap = { ...oldSnap, imtShards: [{ shardId: 1, nextIdx: 2, root: new Uint8Array(32).fill(9), pending: [new Uint8Array(32).fill(1)] }] };
  const histShard = { ...gOnce, snapshotKind: "historical", historicalSnapshot: shardSnap };
  assert.equal(rejectCode(histShard, { ...goldmanTerms, snapshotKind: "historical", historicalSnapshot: shardSnap }), "accepted");
  for (const other of [{ shardId: 257 }, { nextIdx: 2 + 2 ** 32 }, { pending: [] }, { pending: [new Uint8Array(32).fill(2)] }]) {
    const lookalike = { ...oldSnap, imtShards: [{ ...shardSnap.imtShards[0], ...other }] };
    assert.equal(rejectCode(histShard, { ...goldmanTerms, snapshotKind: "historical", historicalSnapshot: lookalike }), "historical_snapshot_untrusted", JSON.stringify(other));
  }
  // A grant id is registered once: a second registration cannot replace (or un-revoke) the first.
  const once = new PermissionProofVerifier();
  once.registerGrant(gOnce, goldmanTerms);
  assert.throws(() => once.registerGrant({ ...gOnce, purpose: "Trading eligibility" }, goldmanTerms), (e) => e instanceof PermissionGrantRejectedError && /already registered/.test(e.message));
  // Open requests are bounded per grant: one customer asking for many does not block another.
  const busy = new PermissionProofVerifier();
  const gOther = { ...gOnce, grantId: new Uint8Array(32).fill(0x77) };
  busy.registerGrant(gOnce, goldmanTerms);
  busy.registerGrant(gOther, goldmanTerms);
  const ask = (grantId, nowSec) => busy.issueRequest({ grantId, nowSec, snapshot: s0.snap });
  const firstAsked = ask(gOnce.grantId, T);
  for (let i = 1; i < MAX_OPEN_REQUESTS_PER_GRANT; i++) ask(gOnce.grantId, T);
  assert.throws(() => ask(gOnce.grantId, T), /open requests/);
  assert.doesNotThrow(() => ask(gOther.grantId, T));
  assert.doesNotThrow(() => ask(gOnce.grantId, firstAsked.expiresAtSec), "expired requests make room");
  // Amounts are bigint u64 values; a number or string never compares its way past the threshold.
  assert.equal(rejectCode(gOnce, { ...goldmanTerms, minAmount: 100_000_000_000 }), "min_amount_mismatch");
  assert.equal(rejectCode({ ...gOnce, minAmount: "999999999999999" }, goldmanTerms), "min_amount_mismatch");
  assert.equal(rejectCode({ ...gOnce, minAmount: 1n << 64n }, goldmanTerms), "min_amount_mismatch");
  verifier.registerGrant(gOnce, goldmanTerms);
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
    expiresAtSlot: s0.snap.slot + 900n,
    currentSnapshot: s0.snap,
  });
  assert.equal(ans1.ok, true);

  assert.equal(
    verifier.verifyPresentation({ presentation: ans1.presentation, prover, forestRoots: s0.roots, forestBasePos: s0.bp, expectedRecipient: "other.example", expectedPurpose: "Trading eligibility", nowSec: T + 5, trustedSnapshot: s0.snap, assetVaults, latestSlot: s0.snap.slot }).code,
    "recipient_mismatch",
  );
  assert.equal(
    verifier.verifyPresentation({ presentation: ans1.presentation, prover, forestRoots: s0.roots, forestBasePos: s0.bp, expectedRecipient: "goldman.example", expectedPurpose: "Loan", nowSec: T + 5, trustedSnapshot: s0.snap, assetVaults, latestSlot: s0.snap.slot }).code,
    "purpose_mismatch",
  );
  assert.equal(
    verifier.verifyPresentation({ presentation: ans1.presentation, prover, forestRoots: s0.roots, forestBasePos: s0.bp, expectedRecipient: "goldman.example", expectedPurpose: "Trading eligibility", nowSec: T + 300, trustedSnapshot: s0.snap, assetVaults, latestSlot: s0.snap.slot }).code,
    "proof_expired",
  );
  // A verifier that never issued this request refuses it, even with the grant registered.
  const strangerVerifier = new PermissionProofVerifier();
  strangerVerifier.registerGrant(gOnce, goldmanTerms);
  assert.equal(
    strangerVerifier.verifyPresentation({ presentation: ans1.presentation, prover, forestRoots: s0.roots, forestBasePos: s0.bp, expectedRecipient: "goldman.example", expectedPurpose: "Trading eligibility", nowSec: T + 5, trustedSnapshot: s0.snap, assetVaults, latestSlot: s0.snap.slot }).code,
    "unissued_request",
  );
  // A request with the same nonce but different times is not the request that was issued.
  assert.equal(
    verifier.verifyPresentation({ presentation: { ...ans1.presentation, request: { ...req1, issuedAtSec: req1.issuedAtSec - 1 } }, prover, forestRoots: s0.roots, forestBasePos: s0.bp, expectedRecipient: "goldman.example", expectedPurpose: "Trading eligibility", nowSec: T + 5, trustedSnapshot: s0.snap, assetVaults, latestSlot: s0.snap.slot }).code,
    "unissued_request",
  );
  // A proof whose slot expiry outlives the grant's proof lifetime (300 s at 5 slots per second = 1,500 slots) is refused.
  const reqLong = verifier.issueRequest({ grantId: gOnce.grantId, nowSec: T + 1, snapshot: s0.snap });
  const ansLong = new WalletPermissionController();
  const gLong = ansLong.approveGrant({ ...gOnce, grantId: gOnce.grantId });
  const overlong = ansLong.answerRequest({
    grantId: gLong.grantId,
    request: reqLong,
    nowSec: T + 1,
    prover,
    forestRoots: s0.roots,
    forestBasePos: s0.bp,
    imt,
    in1: forest.witnessFor(alice.spendSk, alice.nk, n1.rho, 68_000_000_000n, usdcAsset, gp1),
    in2: forest.witnessFor(alice.spendSk, alice.nk, n2.rho, 47_000_000_000n, usdcAsset, gp2),
    expiresAtSlot: s0.snap.slot + 1501n,
    currentSnapshot: s0.snap,
  });
  assert.equal(overlong.ok, true);
  const overlongVerdict = verifier.verifyPresentation({ presentation: overlong.presentation, prover, forestRoots: s0.roots, forestBasePos: s0.bp, expectedRecipient: "goldman.example", expectedPurpose: "Trading eligibility", nowSec: T + 5, trustedSnapshot: s0.snap, assetVaults, latestSlot: s0.snap.slot });
  assert.equal(overlongVerdict.code, "terms_mismatch");
  assert.match(overlongVerdict.reason, /proof lifetime/);
  // The chain slot the verifier read is past the proof's expiry slot: rejected, whatever slot the request names.
  // The verifier must bring its own clock: without a real time the grant and request windows cannot be judged.
  for (const badNow of [NaN, undefined, -1]) {
    assert.equal(
      verifier.verifyPresentation({ presentation: ans1.presentation, prover, forestRoots: s0.roots, forestBasePos: s0.bp, expectedRecipient: "goldman.example", expectedPurpose: "Trading eligibility", nowSec: badNow, trustedSnapshot: s0.snap, assetVaults, latestSlot: s0.snap.slot }).code,
      "terms_mismatch",
    );
  }
  // The verifier must bring the current slot itself; without it nothing can be said about proof expiry.
  assert.equal(
    verifier.verifyPresentation({ presentation: ans1.presentation, prover, forestRoots: s0.roots, forestBasePos: s0.bp, expectedRecipient: "goldman.example", expectedPurpose: "Trading eligibility", nowSec: T + 5, trustedSnapshot: s0.snap, assetVaults, latestSlot: undefined }).code,
    "terms_mismatch",
  );
  const expiredBySlot = verifier.verifyPresentation({ presentation: ans1.presentation, prover, forestRoots: s0.roots, forestBasePos: s0.bp, expectedRecipient: "goldman.example", expectedPurpose: "Trading eligibility", nowSec: T + 5, trustedSnapshot: s0.snap, assetVaults, latestSlot: s0.snap.slot + 901n });
  assert.equal(expiredBySlot.code, "crypto_failed");
  assert.match(expiredBySlot.reason, /expired/);
  const okVerdict = verifier.verifyPresentation({ presentation: ans1.presentation, prover, forestRoots: s0.roots, forestBasePos: s0.bp, expectedRecipient: "goldman.example", expectedPurpose: "Trading eligibility", nowSec: T + 5, trustedSnapshot: s0.snap, assetVaults, latestSlot: s0.snap.slot });
  assert.equal(okVerdict.ok, true);
  assert.deepEqual(
    { mint: okVerdict.verified.mint, minAmount: okVerdict.verified.minAmount, programId: okVerdict.verified.programId, recipient: okVerdict.verified.recipient },
    { mint: USDC_MINT, minAmount: 100_000_000_000n, programId: DEFAULT_PROGRAM_ID, recipient: "goldman.example" },
  );
  // Single-use replay rejected!
  assert.equal(
    verifier.verifyPresentation({ presentation: ans1.presentation, prover, forestRoots: s0.roots, forestBasePos: s0.bp, expectedRecipient: "goldman.example", expectedPurpose: "Trading eligibility", nowSec: T + 6, trustedSnapshot: s0.snap, assetVaults, latestSlot: s0.snap.slot }).code,
    "already_used",
  );

  // Post-spend replay against updated IMT shard MUST FAIL!
  imt.claim(nf1);
  const sSpent = mkSnap(481_823_200n);
  const mode3Terms = {
    programId: DEFAULT_PROGRAM_ID,
    asset: USDC,
    minThreshold: 100_000_000_000n,
    verifierId: ans1.presentation.proof.verifierId,
    challenge: ans1.presentation.proof.challenge,
  };
  const mode3 = (snap, expected) =>
    verifyMode3ThresholdProof({
      prover,
      proof: ans1.presentation.proof,
      forestRoots: snap.roots,
      forestBasePos: snap.bp,
      snapshot: snap.snap,
      currentSlot: snap.snap.slot,
      assetVaults,
      expected,
    });
  // The raw verifier checks the proof against the VERIFIER's terms, never the proof's own.
  assert.equal(mode3(s0, mode3Terms).ok, true);
  assert.match(mode3(s0, { ...mode3Terms, programId: SPL_TOKEN_PROGRAM_ID }).reason, /different program/);
  assert.match(mode3(s0, { ...mode3Terms, asset: WSOL }).reason, /different asset/);
  assert.match(mode3(s0, { ...mode3Terms, minThreshold: 100_000_000_001n }).reason, /below the required minimum/);
  assert.match(mode3(s0, { ...mode3Terms, verifierId: new Uint8Array(32).fill(7) }).reason, /different verifier/);
  assert.match(mode3(s0, { ...mode3Terms, challenge: new Uint8Array(32).fill(9) }).reason, /challenge/);
  assert.equal(mode3(s0, undefined).ok, false);
  const spentCheck = mode3(sSpent, mode3Terms);
  assert.equal(spentCheck.ok, false);
  assert.match(spentCheck.reason, /nullifier is spent/);

  // Revocation blocks immediately
  const gOng = walletCtl.approveGrant({
    recipient: "prime.example",
    purpose: "Ongoing solvency",
    ...USDC,
    minAmount: 40_000_000_000n,
    validFromSec: T,
    validUntilSec: null,
    cadenceSec: DAY,
    maxUses: null,
    proofTtlSec: 60,
  });
  walletCtl.revokeGrant(gOng.grantId, T + 10);
  verifier.registerGrant(gOng, { ...USDC, minAmount: 40_000_000_000n, recipient: "prime.example" });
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

test("Note selection, SIMD-0759 ML-DSA-44 TxV2, adaptive 4/8/12 kB chunking, Token-2022 math, Vault Backup & the instruction builders", async () => {
  const asset = deriveAssetId(USDC_MINT, 6);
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
      ixInitMaspEpoch({ authorityPayer: edSigner.publicKey, epoch: 0, timelockDelaySlots: 100n, minCkptIntervalSlots: 60n, guardian: edSigner.publicKey, cluster: "devnet" }),
      ixRegisterAssetVault({ payerOrAuth: edSigner.publicKey, epoch: 0, asset: NATIVE_SOL_ASSET }),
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
  assert.equal(ixDepositMasp({ depositor: edSigner.publicKey, epoch: 0, asset: NATIVE_SOL_ASSET, grossAmount: 1000n, ownerPk: new Uint32Array(8), rho: new Uint32Array(8), leafPageId: 0 }).data[0], IX_TAG.DepositMasp);
  assert.equal(ixSpendMasp({ payer: edSigner.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, liveNextSeq: 0, liveNfCount: 0, nf1: new Uint8Array(32), imtWit1: new Uint8Array(76), assetKind: ASSET_KIND.NATIVE_SOL, assetId: [1, 2], proofInline: new Uint8Array(10) }).data[0], IX_TAG.SpendMasp);
  const startRes = ixStartResumableSpend({ payer: edSigner.publicKey, epoch: 0, suiteId: SUITE_2IN_UNION, pstateNonce: 1n, nf1: new Uint8Array(32), nf2: new Uint8Array(32).fill(2), assetId: [1, 2], proofBuf: edSigner.publicKey });
  assert.equal(startRes.instruction.data[0], IX_TAG.StartResumableSpend);
  assert.equal(ixFinishResumableSpend({ payer: edSigner.publicKey, epoch: 0, suiteId: SUITE_2IN_UNION, proofState: startRes.proofStateAddress, proofBuf: edSigner.publicKey, liveNextSeq: 0, liveNfCount: 0, nf1: new Uint8Array(32), imtWit1: new Uint8Array(76), nf2: { nf: new Uint8Array(32).fill(2), imtWit: new Uint8Array(76) }, assetKind: ASSET_KIND.NATIVE_SOL, assetId: [1, 2] }).data[0], IX_TAG.FinishResumableSpend);
  assert.equal(ixCloseProofState({ payer: edSigner.publicKey, proofState: startRes.proofStateAddress }).data[0], IX_TAG.CloseProofState);
  assert.equal(ixPinCheckpoint({ epoch: 0 }).data[0], IX_TAG.PinCheckpoint);
  assert.equal(ixCardPay({ payer: edSigner.publicKey, cardPda: edSigner.publicKey, assetKind: ASSET_KIND.NATIVE_SOL, recipient: edSigner.publicKey, flags: 0, leafIdx: 0, amount: 100n, fee: 0n, expirySlot: 1000n, proof: new Uint8Array(896) }).data[0], IX_TAG.CardPay);
  assert.equal(ixCardReclaim({ payer: edSigner.publicKey, cardPda: edSigner.publicKey, assetKind: ASSET_KIND.NATIVE_SOL, reclaimDest: edSigner.publicKey, coldSig: new Uint8Array(576) }).data[0], IX_TAG.CardReclaim);
  assert.equal(ixCardSwap({ payer: edSigner.publicKey, cardPda: edSigner.publicKey, cardAta: edSigner.publicKey, dstAta: USDC_MINT, srcMint: WSOL_MINT, srcTokProg: SPL_TOKEN_PROGRAM_ID, dstMint: USDC_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID, routerProg: WSOL_MINT, routerAccs: [{ pubkey: edSigner.publicKey, isSigner: false, isWritable: false }], flags: 0, leafIdx: 0, maxIn: 100n, minOut: 90n, expirySlot: 1000n, proof: new Uint8Array(896), routerIxData: new Uint8Array([1]) }).data[0], IX_TAG.CardSwap);

  // Encrypted Vault Backup roundtrip + Error translation
  const enc = await encryptVaultBackup(
    { seedHex: "11".repeat(32), contacts: [], cardNextTap: { card0: 3 }, pendingOps: [], history: [] },
    "strong-test-passphrase-2026",
    100_000,
  );
  const dec = await decryptVaultBackup(JSON.stringify(enc), "strong-test-passphrase-2026");
  assert.equal(dec.cardNextTap.card0, 3);
  const byDefault = await encryptVaultBackup({ seedHex: "11".repeat(32), contacts: [], cardNextTap: {}, pendingOps: [], history: [] }, "strong-test-passphrase-2026");
  assert.equal(byDefault.iterations, 600_000, "a backup file is made with the full work factor unless the caller chooses another");
  assert.equal((await decryptVaultBackup(byDefault, "strong-test-passphrase-2026")).seedHex, "11".repeat(32));
  assert.match(describeAudrenError(AUDREN_ERROR.DoubleSpend), /already spent/i);
  assert.match(describeAudrenError("Custom(7140)"), /SUITE_1IN_UNION/i);
  assert.match(describeAudrenError(AUDREN_ERROR.VaultTvlCapExceeded), /TVL/i);
  assert.match(describeAudrenError(AUDREN_ERROR.ProofStateMismatch), /ProofState/i);

  // Token-2022 CardReclaim defaults mint to writable so TransferFeeConfig harvests cleanly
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

  // AudrenGatewayClient.witness sends nf0Hex/nf1Hex and parses witness0Base64/witness1Base64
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

  // Concurrent signTapPersisted calls strictly serialize and never reuse a WOTS+ one-time leaf
  const raceWallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x33));
  const raceCard = raceWallet.deriveSpendingCard({
    cluster: "devnet", assetKind: ASSET_KIND.NATIVE_SOL, mintKey: new Uint8Array(32), reclaimDest: edSigner.publicKey, inactivitySlots: 1000n,
  });
  assert.equal(ixInitSpendingCard({ payer: edSigner.publicKey, card: raceCard }).instruction.data[0], IX_TAG.InitSpendingCard);
  const [tapA, tapB] = await Promise.all([
    raceCard.signTapPersisted({
      recipient: edSigner.publicKey,
      relayer: edSigner.publicKey,
      amount: 10n,
      fee: 0n,
      flags: 2,
      expirySlot: 500n,
      persistNextTap: async () => { await new Promise((r) => setTimeout(r, 15)); },
    }),
    raceCard.signTapPersisted({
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
  const usdcAssetId = deriveAssetId(USDC_MINT, 6);

  // 1. Bearer claim link funded via SpendMasp bobCh55 (on-chain flag = MEMO_FLAG.CONTACT_CH = 4)
  const created = createBearerClaimLink(USDC);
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

test("discoverPoolMints 288 B layout + RPC error propagation, strict comma rejection, and maxInputs: 1 swap note selection", async () => {
  const { ASSET_VAULT_SIZE, SolanaRpcClient, USDT_MINT_MAINNET, assetVaultPda, parseAssetVault, base58Encode } = await import("../dist/index.js");

  // parseTokenAmount rejects commas: a European decimal comma ("0,01") is refused, never read as a thousands separator
  assert.throws(() => parseTokenAmount("0,01", 6), /commas are not allowed/i);
  assert.throws(() => parseTokenAmount("1,000.50", 6), /commas are not allowed/i);
  assert.equal(parseTokenAmount("0.01", 6), 10_000n);

  // selectSpendableNotes({ maxInputs: 1 }) picks smallest adequate single note without forcing consolidation
  const asset = deriveAssetId(USDC_MINT, 6);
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

  // discoverPoolMints asks for accounts of the size of a vault and lists only vaults that hold what their address says.
  assert.equal(ASSET_VAULT_SIZE, 288);
  const [vaultAddress, { data: vaultBytes }] = mockAssetVault(USDC_MINT);
  assert.equal(vaultAddress, assetVaultPda(DEFAULT_PROGRAM_ID, 0, asset).address);
  assert.deepEqual([parseAssetVault(vaultBytes).mintKey, parseAssetVault(vaultBytes).decimals], [USDC_MINT, 6]);
  const [, { data: elsewhere }] = mockAssetVault(USDT_MINT_MAINNET);
  const [wsolVaultAddress, { data: wsolVault }] = mockAssetVault(WSOL_MINT);
  const [usdtVaultAddress, { data: fake }] = mockAssetVault(USDT_MINT_MAINNET, { heldMint: USDC_MINT });

  let seenDataSize = null;
  const okRpc = new SolanaRpcClient("https://rpc.example", async (_url, init) => {
    const body = JSON.parse(String(init?.body ?? "{}"));
    assert.equal(body.method, "getProgramAccounts");
    seenDataSize = body.params[1]?.filters?.[0]?.dataSize;
    return new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        id: body.id,
        result: [
          { pubkey: vaultAddress, account: { lamports: 1, owner: DEFAULT_PROGRAM_ID, data: [Buffer.from(vaultBytes).toString("base64"), "base64"] } },
          // A real vault at another address, a vault of another program, and one that holds another mint than its id says: all ignored.
          { pubkey: base58Encode(new Uint8Array(32).fill(7)), account: { lamports: 1, owner: DEFAULT_PROGRAM_ID, data: [Buffer.from(elsewhere).toString("base64"), "base64"] } },
          { pubkey: wsolVaultAddress, account: { lamports: 1, owner: SPL_TOKEN_PROGRAM_ID, data: [Buffer.from(wsolVault).toString("base64"), "base64"] } },
          { pubkey: usdtVaultAddress, account: { lamports: 1, owner: DEFAULT_PROGRAM_ID, data: [Buffer.from(fake).toString("base64"), "base64"] } },
        ],
      }),
      { status: 200 },
    );
  });
  const found = await okRpc.discoverPoolMints(DEFAULT_PROGRAM_ID, [], 0);
  assert.equal(seenDataSize, 288);
  assert.equal(found.poolAccounts.length, 1);
  assert.ok(!found.mints.includes(USDT_MINT_MAINNET));
  assert.deepEqual([found.poolAccounts[0].mint, found.poolAccounts[0].decimals, found.poolAccounts[0].attempt], [USDC_MINT, 6, 0]);
  assert.equal(found.poolAccounts[0].tokenProgram, SPL_TOKEN_PROGRAM_ID);
  assert.ok(found.mints.includes(USDC_MINT));
  assert.ok(found.classicSplMints.includes(USDC_MINT));

  const errRpc = new SolanaRpcClient("https://rpc.example", async () => new Response("upstream down", { status: 503 }));
  await assert.rejects(() => errRpc.discoverPoolMints(DEFAULT_PROGRAM_ID, [], 0), /503/);
});

test("Untrusted remotes are bounded: RPC and gateway bodies, deadlines, base64 and base58 input, and prover buffers", async () => {
  const { HttpBoundsError, SolanaRpcClient, base58Decode, base64ToBytes, buildFullBasePos, isTxSignature, parseU64Decimal, pubkeyBytes } = await import("../dist/index.js");

  // A body larger than the ceiling is refused, whether or not the server declares its length.
  const big = JSON.stringify({ jsonrpc: "2.0", id: 1, result: "x".repeat(400_000) });
  const declared = new SolanaRpcClient("https://rpc.example", async () => new Response(big, { status: 200, headers: { "content-length": String(big.length) } }));
  await assert.rejects(() => declared.getSlot(), (e) => e instanceof HttpBoundsError && e.reason === "too_large");
  const streamed = new SolanaRpcClient("https://rpc.example", async () => {
    const chunk = new TextEncoder().encode("x".repeat(64 * 1024));
    let sent = 0;
    return new Response(
      new ReadableStream({
        pull(ctl) {
          if (sent++ > 1_000) ctl.close();
          else ctl.enqueue(chunk);
        },
      }),
      { status: 200 },
    );
  });
  await assert.rejects(() => streamed.getSlot(), (e) => e instanceof HttpBoundsError && e.reason === "too_large");
  // Account-carrying calls get the larger, caller-configurable ceiling.
  const tight = new SolanaRpcClient("https://rpc.example", { fetch: async () => new Response(big, { status: 200 }), maxAccountResponseBytes: 1024 });
  await assert.rejects(() => tight.getAccountInfo(DEFAULT_PROGRAM_ID), (e) => e instanceof HttpBoundsError && e.reason === "too_large");

  // A server that never finishes its body hits the deadline instead of hanging the caller.
  const hanging = (signalSeen) => async (_url, init) => {
    signalSeen.signal = init.signal;
    return new Response(
      new ReadableStream({
        start(ctl) {
          init.signal.addEventListener("abort", () => ctl.error(new Error("aborted")));
        },
      }),
      { status: 200 },
    );
  };
  const seen = {};
  const slowRpc = new SolanaRpcClient("https://rpc.example", { fetch: hanging(seen), timeoutMs: 50 });
  await assert.rejects(() => slowRpc.getSlot(), (e) => e instanceof HttpBoundsError && e.reason === "timeout");
  assert.equal(seen.signal.aborted, true);
  const slowGw = new AudrenGatewayClient("https://gw.example", { fetch: hanging({}), timeoutMs: 50 });
  await assert.rejects(() => slowGw.info(), (e) => e instanceof HttpBoundsError && e.reason === "timeout");

  // RPC error text is sanitised and truncated; a non-object envelope is an error, not a crash.
  const noisy = new SolanaRpcClient("https://rpc.example", async () => new Response(JSON.stringify({ error: { code: -32000, message: `bad\u202E${"y".repeat(5_000)}` } }), { status: 200 }));
  await assert.rejects(() => noisy.getSlot(), (e) => e.message.length < 420 && !e.message.includes("\u202E"));
  const nullEnvelope = new SolanaRpcClient("https://rpc.example", async () => new Response("null", { status: 200 }));
  await assert.rejects(() => nullEnvelope.getSlot(), /malformed JSON-RPC envelope/);

  // Decoders reject oversized input before doing any work.
  assert.throws(() => base64ToBytes("A".repeat(1_000), 16), /exceeds 16 decoded bytes/);
  assert.throws(() => base64ToBytes(42), TypeError);
  assert.equal(base64ToBytes("AQID").length, 3);
  assert.throws(() => base58Decode("1".repeat(500_000)), /exceeds 128 characters/);
  assert.throws(() => pubkeyBytes("1".repeat(45)), /exceeds 44 characters/);
  assert.equal(isTxSignature("1".repeat(64)), true);
  assert.equal(isTxSignature("https://evil.example/x"), false);
  assert.equal(parseU64Decimal("18446744073709551615"), 18446744073709551615n);
  for (const bad of ["18446744073709551616", "-1", "1e3", "0x10", "01", " 1", "", 5, null]) assert.equal(parseU64Decimal(bad), null);

  // The prover's fixed WASM buffers are never written past their size.
  const prover = await AudrenWasmProver.fromBytes(new Uint8Array(wasmBytes), true);
  const emptyForest = new RedundantForestClient();
  const verifyReq = {
    suiteId: SUITE_1IN_UNION,
    forestRoots: emptyForest.roots,
    forestBasePos: buildFullBasePos(emptyForest.activeBasePos, emptyForest.sealedCount),
    domainCtx: new Uint8Array(32),
    nf1: new Uint8Array(32),
    hasChg: false,
    hasBob: false,
    pubTotal: 0n,
    pubAsset: deriveAssetId(USDC_MINT, 6),
  };
  // Proof: the bytes right after the 32 KiB proof buffer are unchanged by an oversized attempt.
  const proofEnd = prover.ex.proof_ptr() + 32 * 1024;
  const guardBefore = new Uint8Array(prover.ex.memory.buffer).slice(proofEnd, proofEnd + 4096);
  assert.equal(prover.verifySpend({ ...verifyReq, proofBytes: new Uint8Array(65_535).fill(0xa5) }), false);
  assert.deepEqual(new Uint8Array(prover.ex.memory.buffer).slice(proofEnd, proofEnd + 4096), guardBefore);
  assert.equal(prover.verifySpend({ ...verifyReq, proofBytes: new Uint8Array(32 * 1024 + 1).fill(0xa5) }), false);
  assert.deepEqual(new Uint8Array(prover.ex.memory.buffer).slice(proofEnd, proofEnd + 4096), guardBefore);
  assert.throws(() => prover.put(new Uint8Array(33), prover.ex.seed_ptr(), 32, "prover seed"), RangeError);
  assert.equal(prover.verifySpend({ ...verifyReq, proofBytes: new Uint8Array(0) }), false);
  // The instance still works after the oversized attempts.
  assert.equal(prover.verifySpend({ ...verifyReq, proofBytes: new Uint8Array(1_024) }), false);
});

test("DeFi ix builders reject SUITE_2IN_UNION and waitForOperation retains last non-null status across 404s", async () => {
  const { AudrenGatewayClient, ixExecViaEscrowMasp, ixOpenDefiEscrow, SUITE_2IN_UNION } = await import("../dist/index.js");
  const dummyPk = DEFAULT_PROGRAM_ID;
  const dummyAsset = deriveAssetId(USDC_MINT, 6);
  const z32 = new Uint8Array(32);

  // Both frozen DeFi entry points require SUITE_1IN_UNION
  assert.throws(
    () =>
      ixOpenDefiEscrow({
        payer: dummyPk, epoch: 0, suiteId: SUITE_2IN_UNION, targetSeq: 0, liveNextSeq: 0, liveNfCount: 0,
        nf1: z32, imtWit1: new Uint8Array(76), swapInAmount: 100n, relayerFee: 0n, minOut: 50n,
        expirySlot: 100n, refundLeftover: true, nRouter: 1, srcAssetId: dummyAsset, srcMint: USDC_MINT,
        srcTokProg: SPL_TOKEN_PROGRAM_ID, escrowSrcAta: dummyPk, escrowDstAta: dummyPk, dstAssetId: dummyAsset,
        routerProg: dummyPk, routerIxHash: z32, routerAccsHash: z32, recBundle: new Uint8Array(146), escrowSalt: z32, cancelHash: new Uint8Array(32).fill(1),
        proofInline: new Uint8Array(0),
      }),
    /SUITE_1IN_UNION/,
  );
  assert.throws(
    () =>
      ixExecViaEscrowMasp({
        payer: dummyPk, epoch: 0, suiteId: SUITE_2IN_UNION, targetSeq: 0, liveNextSeq: 0, liveNfCount: 0,
        nf1: z32, imtWit1: new Uint8Array(76), swapInAmount: 100n, relayerFee: 0n, minOut: 50n,
        refundLeftover: true, srcAssetId: dummyAsset, srcMint: USDC_MINT, srcTokProg: SPL_TOKEN_PROGRAM_ID,
        escrowSrcAta: dummyPk, escrowDstAta: dummyPk, dstAssetId: dummyAsset, dstMint: WSOL_MINT,
        dstTokProg: SPL_TOKEN_PROGRAM_ID, routerProg: dummyPk, routerAccs: [{ pubkey: DEFAULT_PROGRAM_ID, isSigner: false, isWritable: false }], routerIxData: new Uint8Array(0),
        recBundle: new Uint8Array(146), escrowSalt: z32, memoPage1: 0, proofInline: new Uint8Array(0),
      }),
    /SUITE_1IN_UNION/,
  );

  // waitForOperation preserves last non-null observation if subsequent polls hit 404 on a cold isolate
  let calls = 0;
  const gw = new AudrenGatewayClient("https://gw.example", {
    fetch: async () => {
      calls++;
      if (calls === 1) {
        return new Response(
          JSON.stringify({ ok: true, operationId: "op1", kind: "spend", status: "submitted", signatures: [SIG_A], createdAtMs: 1, updatedAtMs: 1 }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ error: "NOT_FOUND", message: "missing" }), { status: 404 });
    },
  });
  const obs = await gw.waitForOperation("op1", { timeoutMs: 50, pollMs: 15 });
  assert.ok(obs && obs.status === "submitted" && obs.signatures[0] === SIG_A, "Must retain submitted observation across 404s");
});

const SIG_A = "1".repeat(64);
const SIG_B = "2".repeat(88);

test("A gateway is untrusted: responses are validated, fees are capped, and settlement comes from chain evidence only", async () => {
  const {
    AudrenGatewayClient,
    GatewayClientError,
    GatewayFeeError,
    SYSTEM_PROGRAM_ID,
    evaluateGatewayFee,
    reconcilePendingOperations,
  } = await import("../dist/index.js");
  const gwWith = (handler) => new AudrenGatewayClient("https://gw.example", { fetch: async (url, init) => handler(String(url), init) });
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status });

  // Base URL: https anywhere, http only on loopback, no other schemes, no credentials.
  for (const bad of ["http://gw.example", "javascript:alert(1)", "file:///etc/passwd", "data:text/plain,x", "https://user:pw@gw.example", "not a url"]) {
    assert.throws(() => new AudrenGatewayClient(bad), /Gateway base URL/);
  }
  assert.equal(new AudrenGatewayClient("http://localhost:8787/").baseUrl, "http://localhost:8787");
  assert.equal(new AudrenGatewayClient("https://gw.example/base//").baseUrl, "https://gw.example/base");

  // Redirects are refused: the request is never re-sent to a host the user did not choose.
  await assert.rejects(
    () => gwWith(() => new Response(null, { status: 307, headers: { location: "http://127.0.0.1:9/steal" } })).quote({ operation: "spend", mint: USDC_MINT }),
    (e) => e.name === "HttpBoundsError" && e.reason === "redirect",
  );
  let gwRedirectMode = null;
  await gwWith((_u, init) => {
    gwRedirectMode = init.redirect;
    return json({ ok: true });
  }).health();
  assert.equal(gwRedirectMode, "manual");

  // A relay answer whose "signature" is not a signature is refused on every branch.
  for (const evil of ["https://evil.example/tx", "<img src=x onerror=1>", "x".repeat(5_000), 42]) {
    await assert.rejects(
      () => gwWith(() => json({ ok: true, status: "confirmed", signatures: [evil] })).relayVault({ kind: "spend", settlementIxBase64: "", settlementAccounts: [], proofBase64: "" }),
      (e) => e instanceof GatewayClientError && e.code === "GATEWAY_MALFORMED_RESPONSE",
    );
  }
  await assert.rejects(
    () => gwWith(() => json({ ok: true, status: "confirmed", signatures: ["x".repeat(500_000)] })).relayCard({ serializedTxBase64: "AA==" }),
    /exceeds 262144 bytes/,
  );
  await assert.rejects(
    () => gwWith(() => json({ ok: true, status: "confirmed", signatures: [SIG_A], finalSignature: "nope" })).relayCard({ serializedTxBase64: "AA==" }),
    /finalSignature/,
  );
  await assert.rejects(() => gwWith(() => json({ ok: true, status: "settled", signatures: [] })).relayCard({ serializedTxBase64: "AA==" }), /relay status/);
  const relayed = await gwWith(() => json({ ok: true, status: "submitted", signatures: [SIG_A, SIG_B], finalSignature: SIG_B, operationId: "op_1", slot: 7, junk: "<b>" })).relayCard({ serializedTxBase64: "AA==" });
  assert.deepEqual(relayed, { ok: true, status: "submitted", signatures: [SIG_A, SIG_B], operationId: "op_1", finalSignature: SIG_B, slot: 7 });
  // An operation report for a different id, or with free-form error text, is normalised.
  await assert.rejects(() => gwWith(() => json({ ok: true, operationId: "other", kind: "spend", status: "failed", signatures: [] })).getOperation("op_1"), /operationId/);
  const opReport = await gwWith(() => json({ ok: true, operationId: "op_1", kind: "spend", status: "failed", signatures: [], error: `Custom(7118)\u202E${"z".repeat(2_000)}`, createdAtMs: 1, updatedAtMs: 2 })).getOperation("op_1");
  assert.ok(opReport.error.length <= 301 && !opReport.error.includes("\u202E"));

  // Error bodies: code must be UPPER_SNAKE, message is sanitised and bounded, details are flat primitives only.
  const err = await gwWith(() => json({ error: "<script>", message: `m\u0000${"q".repeat(2_000)}`, details: { ok: 1, nested: { a: 1 }, long: "L".repeat(900) } }, 422))
    .info()
    .catch((e) => e);
  assert.ok(err instanceof GatewayClientError);
  assert.equal(err.code, "HTTP_422");
  assert.ok(err.message.length <= 301);
  assert.deepEqual(Object.keys(err.details), ["ok", "long"]);
  assert.ok(err.details.long.length <= 201);
  const plain = await gwWith(() => new Response("p".repeat(100_000), { status: 500 })).health().catch((e) => e);
  assert.ok(plain.message.length < 300);
  // What the gateway itself said is kept apart from this client's own description of the failure.
  assert.equal(err.gatewayMessage, err.message);
  assert.equal((await gwWith(() => json({ error: "NOPE" }, 500)).health().catch((e) => e)).gatewayMessage, null);
  assert.equal((await gwWith(() => new Response("", { status: 503 })).health().catch((e) => e)).gatewayMessage, null);
  assert.equal((await gwWith(() => new Response("try later", { status: 503 })).health().catch((e) => e)).gatewayMessage, "try later");
  assert.equal((await gwWith(() => json({ nonsense: true })).info().catch((e) => e)).gatewayMessage, null);

  // /v1/info must describe an Audren gateway with real addresses.
  const goodInfo = { protocol: "audren-gateway/v1", protocolVersion: 2, cluster: "devnet", programId: DEFAULT_PROGRAM_ID, epoch: 0, maspPoolPda: DEFAULT_PROGRAM_ID, poolConfigPda: DEFAULT_PROGRAM_ID, feePayer: DEFAULT_PROGRAM_ID, supportedMints: [USDC_MINT], nextSeq: 0, zeroIndexerGma: true };
  assert.equal((await gwWith(() => json(goodInfo)).info()).cluster, "devnet");
  for (const patch of [{ protocol: "other-gateway/v1" }, { cluster: "testnet" }, { programId: "x" }, { feePayer: 5 }, { epoch: -1 }, { supportedMints: ["nope"] }]) {
    await assert.rejects(() => gwWith(() => json({ ...goodInfo, ...patch })).info(), /malformed response/);
  }

  // Quotes: every numeric field must be a u64 decimal string and every address a real address.
  const q = { quoteId: "q1_abc", expiresAtMs: Date.now() + 60_000, baseFeeLamports: "5000", amortizedPageRentLamports: "100", totalFeeAtomic: "5250", feeMint: SYSTEM_PROGRAM_ID, feeAta: DEFAULT_PROGRAM_ID };
  const quoteWith = (patch, req = { operation: "spend", mint: WSOL_MINT, isNativeSol: true }, opts) => gwWith(() => json({ ...q, ...patch })).quote(req, opts);
  assert.equal((await quoteWith({})).totalFeeAtomic, "5250");
  for (const patch of [{ totalFeeAtomic: "-5" }, { totalFeeAtomic: "1e9" }, { totalFeeAtomic: "18446744073709551616" }, { totalFeeAtomic: 5250 }, { baseFeeLamports: "0x10" }, { feeAta: "nope" }, { feeMint: "nope" }, { quoteId: "q 1" }, { mintDecimals: 99 }]) {
    await assert.rejects(() => quoteWith(patch), /malformed response/, JSON.stringify(patch));
  }

  // Fee ceiling: SOL and stablecoin fees are capped absolutely; any other mint is capped against the amount moved.
  await assert.rejects(() => quoteWith({ totalFeeAtomic: "50000001" }), (e) => e instanceof GatewayFeeError && e.verdict.code === "above_lamport_ceiling" && e.quote.totalFeeAtomic === "50000001");
  assert.equal((await quoteWith({ totalFeeAtomic: "50000000" })).totalFeeAtomic, "50000000");
  assert.equal((await quoteWith({ totalFeeAtomic: "50000001" }, undefined, { enforceFeePolicy: false })).totalFeeAtomic, "50000001");
  assert.equal((await quoteWith({ totalFeeAtomic: "50000001" }, undefined, { feePolicy: { maxLamports: 60_000_000n } })).totalFeeAtomic, "50000001");
  await assert.rejects(() => quoteWith({ totalFeeAtomic: "10000001", feeMint: USDC_MINT }, { operation: "spend", mint: USDC_MINT }), (e) => e.verdict?.code === "above_stablecoin_ceiling");
  await assert.rejects(() => quoteWith({ feeMint: USDC_MINT }, { operation: "spend", mint: WSOL_MINT, isNativeSol: true }), (e) => e.verdict?.code === "fee_mint_mismatch");
  const JUP = "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN";
  await assert.rejects(() => quoteWith({ totalFeeAtomic: "101", feeMint: JUP }, { operation: "spend", mint: JUP, amount: "1000" }), (e) => e.verdict?.code === "above_share_ceiling" && e.verdict.ceilingAtomic === 100n);
  assert.equal((await quoteWith({ totalFeeAtomic: "100", feeMint: JUP }, { operation: "spend", mint: JUP, amount: "1000" })).totalFeeAtomic, "100");
  // Without an amount the SDK cannot judge a fee in an unpriced mint, so quote() refuses it. The amount
  // is given locally (`amountAtomic`) and never travels to the gateway; opting out is explicit.
  await assert.rejects(() => quoteWith({ totalFeeAtomic: "999999", feeMint: JUP }, { operation: "spend", mint: JUP }), (e) => e instanceof GatewayFeeError && e.verdict.code === "share_unknown");
  let sentBody = "";
  const spyGw = gwWith((_url, init) => {
    sentBody = String(init.body);
    return json({ ...q, totalFeeAtomic: "999999", feeMint: JUP });
  });
  assert.equal((await spyGw.quote({ operation: "spend", mint: JUP }, { amountAtomic: 10_000_000n })).totalFeeAtomic, "999999");
  assert.equal(sentBody.includes("amount"), false);
  await assert.rejects(() => spyGw.quote({ operation: "spend", mint: JUP }, { amountAtomic: 9_999_989n }), (e) => e.verdict?.code === "above_share_ceiling");
  const unjudged = await quoteWith({ totalFeeAtomic: "999999", feeMint: JUP }, { operation: "spend", mint: JUP }, { enforceFeePolicy: false });
  assert.deepEqual(
    { ok: evaluateGatewayFee({ quote: unjudged, mint: JUP }).ok, code: evaluateGatewayFee({ quote: unjudged, mint: JUP }).code },
    { ok: false, code: "share_unknown" },
  );
  assert.equal(evaluateGatewayFee({ quote: { totalFeeAtomic: "0", feeMint: JUP }, mint: JUP }).ok, true);
  assert.equal(evaluateGatewayFee({ quote: { totalFeeAtomic: "x", feeMint: JUP }, mint: JUP }).code, "malformed_fee");

  // Settlement: a gateway's report never confirms or fails an operation.
  const base = { cluster: "devnet", kind: "spend", label: "send", mint: USDC_MINT, amountAtomic: "5", gatewayUrl: "https://gw.example", status: "submitted", signatures: [], createdAtMs: 1, updatedAtMs: 1 };
  const nfHex = "ab".repeat(32);
  const liar = (status) => ({ getOperation: async (id) => ({ ok: true, operationId: id, kind: "spend", status, signatures: [SIG_A], finalSignature: SIG_A, error: status === "failed" ? "nothing was sent" : undefined, createdAtMs: 1, updatedAtMs: 2 }) });
  const run = async (op, spent = new Set(), evidence = {}) => (await reconcilePendingOperations([op], spent, evidence))[0];
  const saidConfirmed = await run({ ...base, operationId: "a", nullifier1Hex: nfHex }, new Set(), { gatewayClient: liar("confirmed") });
  assert.deepEqual([saidConfirmed.status, saidConfirmed.gatewayReportedStatus, saidConfirmed.settledBy], ["submitted", "confirmed", undefined]);
  const saidFailed = await run({ ...base, operationId: "b", nullifier1Hex: nfHex, validUntilSlot: 500 }, new Set(), { gatewayClient: liar("failed"), asOfSlot: 400 });
  assert.deepEqual([saidFailed.status, saidFailed.gatewayReportedStatus, saidFailed.gatewayReportedError], ["submitted", "failed", "nothing was sent"]);
  // A relayed record that claims "confirmed" without chain evidence is put back to "submitted".
  assert.equal((await run({ ...base, operationId: "e", nullifier1Hex: nfHex, status: "confirmed" })).status, "submitted");

  // Chain evidence decides, and what it decides is final.
  const landed = await run({ ...base, operationId: "c", nullifier1Hex: nfHex }, new Set([nfHex]), { gatewayClient: liar("failed") });
  assert.deepEqual([landed.status, landed.settledBy], ["confirmed", "chain"]);
  // A later call with an empty, lagging or partial view (even past the expiry slot) cannot undo it.
  for (const later of [{ asOfSlot: 501 }, { asOfSlot: 501, hasLeafCommitment: () => false }, { gatewayClient: liar("failed") }, {}]) {
    assert.deepEqual(await run({ ...landed, validUntilSlot: 500 }, new Set(), later), { ...landed, validUntilSlot: 500 });
  }
  // "Too late to land" needs the slot the spent set describes: a clock alone concludes nothing.
  const pending = { ...base, operationId: "d", nullifier1Hex: nfHex, validUntilSlot: 500 };
  assert.equal((await run(pending, new Set(), {})).status, "submitted");
  assert.equal((await run(pending, new Set(), { asOfSlot: 500 })).status, "submitted");
  const expired = await run(pending, new Set(), { asOfSlot: 501 });
  assert.deepEqual([expired.status, expired.settledBy], ["failed", "chain"]);
  assert.deepEqual(await run(expired, new Set([nfHex]), { asOfSlot: 900 }), expired);
  // A stored nullifier that is not one is missing from every spent set, which says nothing about the payment.
  const landedSig = { rpc: { getSignatureOutcomes: async () => [{ outcome: "landed", slot: 7 }] } };
  const damaged = { ...pending, nullifier1Hex: "abc" };
  for (const spent of [new Set(), new ImtClient()]) assert.equal((await run(damaged, spent, { asOfSlot: 501 })).status, "submitted");
  assert.equal((await run({ ...damaged, gatewayUrl: undefined, finalSignature: SIG_A }, new Set(), { asOfSlot: 501, ...landedSig })).status, "confirmed");
  for (const bad of [NaN, -1, 1.5, "501"]) assert.equal((await run(pending, new Set(), { asOfSlot: bad })).status, "submitted");

  // A spent nullifier only says SOME spend of that note landed. When the record knows its own output
  // notes, they must be on chain. That they are missing means "spent by something else" only when the
  // leaf view cannot be older than the spend: one ledger, or reads newer than the last slot it could land in.
  const mineCm = "cd".repeat(32);
  const withOutputs = { ...base, operationId: "s", nullifier1Hex: nfHex, outputCommitmentsHex: ["0x" + mineCm.toUpperCase()] };
  assert.equal((await run(withOutputs, new Set([nfHex]), { hasLeafCommitment: (cm) => cm === mineCm })).status, "confirmed");
  assert.equal((await run(withOutputs, new Set([nfHex]), { hasLeafCommitment: () => false, gatewayClient: liar("confirmed") })).status, "submitted");
  // No leaf lookup at all: the spend cannot be attributed yet.
  assert.equal((await run(withOutputs, new Set([nfHex]), { asOfSlot: 900 })).status, "submitted");
  // The payment landed at slot 105; the leaves were read at 100 and the nullifiers at 110.
  const between = await run({ ...withOutputs, validUntilSlot: 500 }, new Set([nfHex]), { hasLeafCommitment: () => false, asOfSlot: 100 });
  assert.deepEqual([between.status, between.settledBy], ["submitted", undefined]);
  assert.equal((await run(between, new Set([nfHex]), { hasLeafCommitment: (cm) => cm === mineCm, asOfSlot: 110 })).status, "confirmed");
  for (const conclusive of [{ oneLedger: true }, { asOfSlot: 501 }]) {
    const superseded = await run({ ...withOutputs, validUntilSlot: 500 }, new Set([nfHex]), { hasLeafCommitment: () => false, gatewayClient: liar("confirmed"), ...conclusive });
    assert.deepEqual([superseded.status, superseded.settledBy, /different transaction/.test(superseded.errorMessage)], ["failed", "chain", true]);
  }
  assert.equal((await run({ ...withOutputs, nullifier1Hex: "0x" + nfHex.toUpperCase() }, new Set([nfHex]), { hasLeafCommitment: (cm) => cm === mineCm })).status, "confirmed");

  // An operation that never left the wallet is not settled by someone else's spend of its note.
  for (const status of ["preparing", "proving"]) {
    assert.equal((await run({ ...base, operationId: "p", nullifier1Hex: nfHex, status }, new Set([nfHex]), { asOfSlot: 10 })).status, status);
  }
  // A record that failed before hand-off stays failed whatever later happens to the same note.
  const stillFailed = await run({ ...base, operationId: "t", nullifier1Hex: nfHex, status: "failed", errorMessage: "proof rejected locally" }, new Set([nfHex]), { gatewayClient: liar("confirmed") });
  assert.deepEqual([stillFailed.status, stillFailed.errorMessage], ["failed", "proof rejected locally"]);

  // A gateway is only asked about operations that were sent to it.
  let asked = 0;
  const otherGateway = { baseUrl: "https://other.example", getOperation: async () => { asked++; return null; } };
  await run({ ...base, operationId: "u", nullifier1Hex: nfHex }, new Set(), { gatewayClient: otherGateway });
  assert.equal(asked, 0);
  await run({ ...base, operationId: "u", nullifier1Hex: nfHex }, new Set(), { gatewayClient: { ...otherGateway, baseUrl: "https://gw.example" } });
  assert.equal(asked, 1);

  // Card taps: only the counter sitting exactly one past the signed tap shows THIS tap landed. The
  // program accepts a later index, so a counter further on means the tap can no longer land and
  // nothing on chain says whether it did.
  const cardOp = { ...base, operationId: "f", kind: "card_pay", cardPda: DEFAULT_PROGRAM_ID, cardTapIndex: 3 };
  const tapAt = (nextTap, extra = {}, ev = {}) => run({ ...cardOp, ...extra }, new Set(), { cardNextTaps: new Map([[DEFAULT_PROGRAM_ID, nextTap]]), gatewayClient: liar("confirmed"), asOfSlot: 900, ...ev });
  const tapLanded = await tapAt(4);
  assert.deepEqual([tapLanded.status, tapLanded.settledBy], ["confirmed", "chain"]);
  // The next tap landing later (counter 5) does not un-settle it.
  assert.deepEqual(await run(tapLanded, new Set(), { cardNextTaps: new Map([[DEFAULT_PROGRAM_ID, 5]]), gatewayClient: liar("failed"), asOfSlot: 950 }), tapLanded);
  assert.equal((await tapAt(3)).status, "submitted");
  assert.equal((await tapAt(3, { validUntilSlot: 800 })).status, "failed");
  assert.equal((await tapAt(3, { validUntilSlot: 800 }, { asOfSlot: undefined })).status, "submitted");
  const skipped = await tapAt(9, { validUntilSlot: 800 });
  assert.deepEqual([skipped.status, skipped.settledBy], ["outcome_unknown", "chain"]);
  assert.match(skipped.errorMessage, /transaction history before you pay again/);
  // A closed card takes no more taps and no longer says which ones landed.
  const closed = await tapAt("closed", { validUntilSlot: 800 });
  assert.deepEqual([closed.status, closed.settledBy, /closed.*transaction history before you pay again/.test(closed.errorMessage)], ["outcome_unknown", "chain", true]);
  // A card that could not be read is left out of the evidence: nothing is concluded.
  assert.equal((await run(cardOp, new Set(), { gatewayClient: liar("confirmed"), asOfSlot: 900 })).status, "submitted");

  // The wallet's own broadcast (no gateway): only its FINAL signature is evidence; a landed upload chunk is not.
  const ownTx = { ...base, operationId: "g", kind: "deposit", gatewayUrl: undefined, signatures: [SIG_A], finalSignature: SIG_A };
  const rpcSays = (outcome) => ({ getSignatureOutcomes: async (sigs) => sigs.map(() => ({ outcome, slot: 9 })) });
  assert.equal((await run(ownTx, new Set(), { rpc: rpcSays("landed") })).status, "confirmed");
  assert.equal((await run(ownTx, new Set(), { rpc: rpcSays("failed") })).status, "failed");
  assert.equal((await run({ ...ownTx, gatewayUrl: "https://gw.example" }, new Set(), { rpc: rpcSays("landed") })).status, "submitted");
  const uploading = { ...ownTx, operationId: "up", kind: "spend", status: "uploading", nullifier1Hex: nfHex, signatures: [SIG_A, SIG_A], finalSignature: undefined };
  assert.equal((await run(uploading, new Set(), { rpc: rpcSays("landed") })).status, "uploading");
  // A self-paid spend whose transaction failed can still land from another transaction until its proof expires.
  const ownSpend = { ...ownTx, operationId: "h", kind: "spend", nullifier1Hex: nfHex, validUntilSlot: 500 };
  assert.equal((await run(ownSpend, new Set(), { rpc: rpcSays("failed"), asOfSlot: 400 })).status, "submitted");
  assert.equal((await run(ownSpend, new Set(), { rpc: rpcSays("failed"), asOfSlot: 501 })).status, "failed");
  assert.equal((await run(ownSpend, new Set(), { rpc: rpcSays("landed"), asOfSlot: 400 })).status, "confirmed");
  // A record the wallet broadcast and confirmed itself is not second-guessed when no evidence is at hand.
  assert.equal((await run({ ...ownTx, status: "confirmed" }, new Set())).status, "confirmed");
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
    targetSeq: 0xffffffff, pubAmount: 0n, relayerFee: 0n,
  });
  const ctxVus = computeSpendCtx({
    epoch: 0, suiteId: SUITE_1IN_UNION, flags: SPEND_FLAGS.HAS_CHG,
    targetSeq: 0xffffffff, pubAmount: 0n, relayerFee: 0n, validUntilSlot: 123_456n,
  });
  assert.equal(bytesEqual(ctxNoVus, ctxVus), false);

  const nf1 = new Uint8Array(32).fill(0x21);
  const solAsset = deriveNativeSolAssetId();
  const ix04 = ixSpendMasp({
    payer: DEFAULT_PROGRAM_ID, epoch: 0, suiteId: SUITE_1IN_UNION, liveNextSeq: 1, liveNfCount: 0,
    nf1, imtWit1: new Uint8Array(76), pubAmount: 1_000n, assetKind: ASSET_KIND.NATIVE_SOL,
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
    nf1, imtWit1: new Uint8Array(76), swapInAmount: 100n, relayerFee: 0n, minOut: 50n,
    refundLeftover: true, srcAssetId: solAsset, srcMint: USDC_MINT, srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: DEFAULT_PROGRAM_ID, escrowDstAta: DEFAULT_PROGRAM_ID, dstAssetId: solAsset,
    dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID, routerProg: DEFAULT_PROGRAM_ID,
    routerAccs: [{ pubkey: DEFAULT_PROGRAM_ID, isSigner: false, isWritable: false }], routerIxData: new Uint8Array(4), recBundle: new Uint8Array(146), escrowSalt: nf1, memoPage1: 0,
    proofInline: new Uint8Array(16), validUntilSlot: 777_888n,
  });
  assert.equal((ix05.data[3] & EXEC_EXT_FLAGS.HAS_VALID_UNTIL) !== 0, true);
  assert.equal(new DataView(ix05.data.buffer, ix05.data.byteOffset, ix05.data.byteLength).getBigUint64(ix05.data.length - 8, true), 777_888n);
  const dc0 = computeDefiCtx({
    epoch: 0, suiteId: SUITE_1IN_UNION, flags: 8, targetSeq: 0xffffffff, swapInAmount: 100n, relayerFee: 0n, minOut: 50n,
    srcVault: DEFAULT_PROGRAM_ID, dstVault: DEFAULT_PROGRAM_ID, escrowSrcAta: DEFAULT_PROGRAM_ID, escrowDstAta: DEFAULT_PROGRAM_ID,
    recBundle: new Uint8Array(146), routerProg: DEFAULT_PROGRAM_ID, routerIxData: new Uint8Array([1]), routerAccs: [{ pubkey: DEFAULT_PROGRAM_ID, isSigner: false, isWritable: false }], escrowSalt: nf1,
  });
  const dc1 = computeDefiCtx({
    epoch: 0, suiteId: SUITE_1IN_UNION, flags: 8, targetSeq: 0xffffffff, swapInAmount: 100n, relayerFee: 0n, minOut: 50n,
    srcVault: DEFAULT_PROGRAM_ID, dstVault: DEFAULT_PROGRAM_ID, escrowSrcAta: DEFAULT_PROGRAM_ID, escrowDstAta: DEFAULT_PROGRAM_ID,
    recBundle: new Uint8Array(146), routerProg: DEFAULT_PROGRAM_ID, routerIxData: new Uint8Array([1]), routerAccs: [{ pubkey: DEFAULT_PROGRAM_ID, isSigner: false, isWritable: false }], escrowSalt: nf1,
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

  const l0 = createSenderBearerClaimLink(masterSeed, 0, NATIVE_SOL_ASSET, mainScope);
  const l1 = createSenderBearerClaimLink(masterSeed, 1, USDC, mainScope);
  const m0 = sealBearerFundingMemo(l0.wallet, 200_000_000n, solAsset, new Uint8Array(12).fill(1));
  const m1 = sealBearerFundingMemo(l1.wallet, 50_000_000n, deriveAssetId(USDC_MINT, 6), new Uint8Array(12).fill(2));
  const config = { clusterId: clusterId("mainnet-beta") };
  const ledger = {
    config,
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
  assert.equal(scanned.links[0].status, "claimed");
  assert.equal(scanned.links[1].status, "claimable");
  assert.equal(scanned.links[1].unspentNotes[0].amount, 50_000_000n);
  assert.equal(scanned.links[1].link, l1.link);

  // Links that were created but never funded leave a run of unused indices; a funded one behind it is still found.
  const lone = createSenderBearerClaimLink(masterSeed, 60, NATIVE_SOL_ASSET, mainScope);
  const loneMemo = sealBearerFundingMemo(lone.wallet, 7n, solAsset, new Uint8Array(12).fill(3));
  const sparse = { config, epoch: 0, leaves: [loneMemo.cm], memos: [{ globalPos: 0, flags: MEMO_FLAG.DEPOSIT_SB, viewTag: loneMemo.viewTag, payload: loneMemo.backup55 }], mails: [] };
  assert.deepEqual(scanSenderBearerLinks(masterSeed, sparse, { cluster: "mainnet-beta" }).links.map((l) => l.linkIndex), [60n]);
  assert.equal(scanSenderBearerLinks(masterSeed, sparse, { cluster: "mainnet-beta", gapLimit: 5 }).links.length, 0);
  assert.equal(scanSenderBearerLinks(masterSeed, sparse, { cluster: "mainnet-beta", gapLimit: 5, minNextIndex: 58 }).links.length, 1, "indices known to be handed out are no gap");

  // The scan ends only behind the last link, however many there are: cut short, it could name an index that is in use.
  const far = createSenderBearerClaimLink(masterSeed, 5_000, NATIVE_SOL_ASSET, mainScope);
  const farMemo = sealBearerFundingMemo(far.wallet, 7n, solAsset, new Uint8Array(12).fill(4));
  const long = { config, epoch: 0, leaves: [farMemo.cm], memos: [{ globalPos: 0, flags: MEMO_FLAG.DEPOSIT_SB, viewTag: farMemo.viewTag, payload: farMemo.backup55 }], mails: [] };
  const all = scanSenderBearerLinks(masterSeed, long, { cluster: "mainnet-beta", minNextIndex: 4_990 });
  assert.deepEqual([all.links.map((l) => l.linkIndex), all.nextUnusedIndex], [[5_000n], 5_001n]);
  assert.equal(scanSenderBearerLinks(masterSeed, long, { cluster: "mainnet-beta", startIndex: 4_990 }).nextUnusedIndex, 5_001n, "the next index alone needs no scan from 0");
  for (const gapLimit of [0, NaN, Infinity]) assert.throws(() => scanSenderBearerLinks(masterSeed, long, { cluster: "mainnet-beta", gapLimit }), /gapLimit/);

  // 4. Multi-TX SelectiveDisclosureBundle (`audren-disclosure-bundle/v1`)
  const r0 = createPaymentReceipt({ globalPos: 0, asset: NATIVE_SOL_ASSET, amount: 200_000_000n, ownerPk: l0.wallet.ownerPk, rho: m0.rho });
  const r1 = createPaymentReceipt({ globalPos: 1, asset: USDC, amount: 50_000_000n, ownerPk: l1.wallet.ownerPk, rho: m1.rho });
  const bundle = createSelectiveDisclosureBundle({ label: "Q4 Audit", receipts: [r0, r1] });
  const assetVaults = mockAssetVaults(SYSTEM_PROGRAM_ID, USDC_MINT);
  const vOk = verifySelectiveDisclosureBundle(bundle, { ledger, assetVaults });
  assert.equal(vOk.ok, true);
  assert.equal(vOk.verifiedCount, 2);
  assert.equal(vOk.totalsByMint[SYSTEM_PROGRAM_ID], 200_000_000n);
  assert.equal(vOk.totalsByMint[USDC_MINT], 50_000_000n);

  // Duplicate rejection + cross-epoch same-commitment offline inflation rejection
  const vDup = verifySelectiveDisclosureBundle(createSelectiveDisclosureBundle({ label: "Dup", receipts: [r0, r0] }), { ledger, assetVaults });
  assert.equal(vDup.ok, false);
  assert.equal(vDup.failedIndex, 1);
  const vCrossEpochClone = verifySelectiveDisclosureBundle(
    createSelectiveDisclosureBundle({ label: "Clone", receipts: [r0, { ...r0, epoch: 1 }] }),
    { ledger, assetVaults },
  );
  // Without a verified ledger there is no on-chain anchor, so nothing is reported as verified.
  const vNoAnchor = verifySelectiveDisclosureBundle(bundle, {});
  assert.deepEqual([vNoAnchor.ok, vNoAnchor.verifiedCount], [false, 0]);
  assert.match(vNoAnchor.reason, /No verified ledger/);
  assert.match(verifySelectiveDisclosureBundle({ ...bundle, note: "settled in full" }, { ledger, assetVaults }).reason, /unknown field/);
  assert.equal(vCrossEpochClone.ok, false);
  assert.equal(vCrossEpochClone.failedIndex, 1);

  // Malformed / out-of-u64-range untrusted receipts MUST return { ok: false } without throwing
  const vOverflow = verifySelectiveDisclosureBundle(
    createSelectiveDisclosureBundle({ label: "U64Overflow", receipts: [{ ...r0, amountAtomic: "18446744073709551616" }] }),
    { ledger, assetVaults },
  );
  assert.equal(vOverflow.ok, false);
  assert.equal(vOverflow.failedIndex, 0);
  const vBadHex = verifySelectiveDisclosureBundle(
    createSelectiveDisclosureBundle({ label: "BadHex", receipts: [{ ...r0, ownerPkHex: "not-hex!" }] }),
    { ledger, assetVaults },
  );
  assert.equal(vBadHex.ok, false);
  assert.equal(vBadHex.failedIndex, 0);

  // Mixed-cluster spoofing rejection
  const rDev = { ...r1, cluster: "devnet" };
  const vMix = verifySelectiveDisclosureBundle(createSelectiveDisclosureBundle({ label: "Mix", receipts: [r0, rDev] }), { ledger, assetVaults });
  assert.equal(vMix.ok, false);
  assert.equal(vMix.failedIndex, 1);

  // Tampered amount rejection
  const vBad = verifySelectiveDisclosureBundle(createSelectiveDisclosureBundle({ label: "Bad", receipts: [{ ...r1, amountAtomic: "50000001" }] }), { ledger, assetVaults });
  assert.equal(vBad.ok, false);
  assert.equal(vBad.failedIndex, 0);
});

/**
 * The pool of one busy wallet, and an RPC and a gateway that serve it honestly. In the order of the leaves:
 * 0 a deposit of SOL, 1 a deposit of JUP that was then swapped (its ticket is still open), 2 an unclaimed claim link of JUP,
 * 3 a first payment to Bob, 4 and 5 two more on its channel (the later one landed first), 6 the change of the first payment.
 */
function busyWallet() {
  const seed = new Uint8Array(32).fill(0x91);
  const alice = AudrenWallet.fromSeed(seed);
  const bob = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x92));
  const solanaSecret = new Uint8Array(32).fill(0x53);
  const solanaWallet = base58Encode(ed25519.getPublicKey(solanaSecret));
  const JUP = { mint: "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN", decimals: 6 };
  const [solId, jupId, usdcId] = [NATIVE_SOL_ASSET, JUP, USDC].map((a) => deriveAssetId(a.mint, a.decimals));

  const sol = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 250_000_000n, solId);
  const swapped = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 5_000_000n, jupId);
  const link = createSenderBearerClaimLink(seed, 0, JUP, { cluster: "mainnet-beta", epoch: 0 });
  const linkNote = sealBearerFundingMemo(link.wallet, 2_500_000n, jupId);
  const first = sendFirstContact({ senderSeed: seed, recipient: bob, amount: 1_000_000n, assetId: usdcId, cluster: "mainnet-beta", invRef: "INV-1" });
  const change = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 9_000_000n, usdcId, first.salt);
  const channel = first.channel.clone();
  const second = channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, 2_000_000n, usdcId, "INV-2");
  channel.rotate();
  const third = channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, 3_000_000n, usdcId, "INV-3");

  const backup = (globalPos, n, flags = MEMO_FLAG.DEPOSIT_SB) => ({ globalPos, flags, viewTag: n.viewTag, payload: n.backup55 });
  const onChannel = (globalPos, n) => ({ globalPos, flags: MEMO_FLAG.CONTACT_CH, viewTag: n.viewTag, payload: n.memo55 });
  const nullifier = digestToBytes(hashNullifier(alice.nk, swapped.rho, 1));
  const pool = buildMockLedgerAccounts({
    leaves: [sol, swapped, linkNote, first, third, second, change].map((n) => n.cm),
    nullifiers: [nullifier],
    memos: [backup(0, sol), backup(1, swapped), backup(2, linkNote, MEMO_FLAG.CONTACT_CH), onChannel(4, third), onChannel(5, second), backup(6, change, MEMO_FLAG.SPEND_CHG_SB)],
    mails: [{ globalPos: 3, mail: first.mail1166 }],
  });

  const swapKeys = deriveDefiEphemeralRandom(alice.spendSk, alice.defiViewKey);
  const vault = (id) => assetVaultPda(DEFAULT_PROGRAM_ID, 0, id).address;
  const ticket = mockDefiTicket({ nf: nullifier, srcVault: vault(jupId), dstVault: vault(usdcId), keys: swapKeys, amount: 5_000_000n, minOut: 2_000_000n, expirySlot: 500n });
  const card = alice.deriveSpendingCard({ cluster: "mainnet-beta", assetKind: ASSET_KIND.SPL_TOKEN, mintKey: JUP.mint, reclaimDest: solanaWallet, inactivitySlots: 864_000n });
  const cardAccount = mockCardAccount(card, { nextTap: 7 });
  const dirKeys = { owner: solanaWallet, ownerPk: alice.ownerPk, xwingPk: alice.xwingPk, cluster: "mainnet-beta" };

  const accounts = new Map([
    ...pool.accounts,
    ...[NATIVE_SOL_ASSET, JUP, USDC].map((a) => mockAssetVault(a.mint)),
    [cardAccount.pubkey, cardAccount],
    [cardAtaPda(DEFAULT_PROGRAM_ID, card.address).address, mockTokenAccount({ mint: JUP.mint, owner: card.address, amount: 1_250_000n })],
    [ticket.pubkey, ticket],
    mockStealthDir({ ...dirKeys, signature: ed25519.sign(utf8(directoryText(dirKeys)), solanaSecret) }),
  ]);
  const asked = [];
  const chain = { slot: 501 };
  const read = (k) => (asked.push(k), accounts.get(k) ?? null);
  const rpc = {
    getSlot: async () => chain.slot,
    getMinimumBalanceForRentExemption: async () => 3_006_720n,
    getAccountInfo: async (k) => read(k),
    getMultipleAccountsRich: async (ks) => ks.map(read),
    async getProgramAccounts(_programId, opts) {
      const size = opts.filters.find((f) => f.dataSize)?.dataSize;
      return [cardAccount, ticket].filter((a) => a.data.length === size);
    },
  };
  const pages = (list) => list.map((data, pageId) => ({ pageId, dataBase64: data && bytesToBase64(data) }));
  const answer = {
    protocol: "audren-gateway/v1", epoch: 0, programId: DEFAULT_PROGRAM_ID, cluster: "mainnet-beta", snapshotNextSeq: 7, nextSeq: 7, nfCount: 1,
    leafPageCount: 1, nfPageCount: 1, memoPageCount: 1, ctPageCount: 1, poolBase64: bytesToBase64(pool.poolData), configBase64: bytesToBase64(pool.cfgData),
    checkpointRingBase64: null, leafPages: pages(pool.leafPages), nfPages: pages(pool.nfPages), memoPages: pages(pool.memoPages), ctPages: pages(pool.ctPages),
    hasMore: false, nextCursor: { fromLeafPage: 1, fromNfPage: 1, fromMemoPage: 1, fromCtPage: 1 },
  };
  /** A gateway that answers like the honest one, except for `change`. */
  const gateway = (change = {}) => ({ ledgerPages: async () => ({ ...answer, ...change }) });
  return { seed, alice, bob, solanaWallet, JUP, usdcId, sol, link, first, nullifier, pool, accounts, rpc, asked, chain, gateway, card, ticket, swapKeys };
}

test("One call recovers everything a wallet owns: notes, card, claim link, open swap, channel and directory entry", async () => {
  const { alice, bob, seed, solanaWallet, JUP, link, first, nullifier, rpc, asked, chain, gateway, card, ticket, swapKeys } = busyWallet();
  const ledger = await syncLedgerFromGateway(gateway(), { rpc });
  asked.length = 0;
  const found = await recoverWalletPortfolio(alice, rpc, { cluster: "mainnet-beta", ledger, ownerPubkey: solanaWallet });
  assert.deepEqual(found.warnings, []);
  assert.equal(found.ledgerSource, "provided");
  assert.deepEqual(found.vault.balancesByAsset.map((b) => [b.mint, b.isNativeSol, b.totalAtomic]), [
    [WSOL_MINT, true, 250_000_000n],
    [USDC_MINT, false, 9_000_000n],
  ]);

  const [active] = found.cards.active;
  assert.deepEqual([found.cards.active.length, active.address, active.mint, active.balance, active.remainingTaps, active.cardNumber], [1, card.address, JUP.mint, 1_250_000n, 1017, card.cardNumber]);
  assert.deepEqual(active.signColdReclaim(), card.signReclaim());

  assert.deepEqual(found.claimLinks.claimable.map((l) => l.link), [link.link]);
  assert.equal(found.claimLinks.nextUnusedIndex, 1n);

  const [swap] = found.openDefiEscrows;
  assert.deepEqual([found.openDefiEscrows.length, swap.srcMint, swap.dstMint, swap.isExpired], [1, JUP.mint, USDC_MINT, true]);
  assert.deepEqual(alice.ticketCancelKey(swap.ticket), swapKeys.cancelKey, "the seed holds the key that ends the swap");
  assert.equal(bob.ticketCancelKey(swap.ticket), null);
  assert.equal(asked.includes(ticket.pubkey), false, "the RPC is not told which ticket is the wallet's");
  chain.slot = 500;
  assert.equal((await discoverOpenDefiEscrows([nullifier], rpc, { epoch: 0 }))[0].isExpired, false, "a swap is open up to and including its last slot");

  assert.equal(found.stealthDir.status, "matched");
  assert.equal(found.stealthDir.compactAddress, alice.compactAddress(solanaWallet));
  const other = await recoverWalletPortfolio(bob, rpc, { cluster: "mainnet-beta", ledger, ownerPubkey: solanaWallet, includeCards: false, includeClaimLinks: false, includeOpenDefiEscrows: false });
  assert.deepEqual([other.stealthDir.status, other.stealthDir.compactAddress], ["mismatched", undefined]);

  const salts = found.vault.notes.map((n) => n.invRef);
  const channel = recoverOutgoingContactChannel(seed, bob.ownerPk, bob.xwingPk, ledger, { salts, cluster: "mainnet-beta" });
  assert.deepEqual(channel.salt, first.salt);
  assert.deepEqual([channel.firstContactGlobalPos, channel.firstContactNote.amount], [3, 1_000_000n]);
  assert.deepEqual([channel.repeatPayments.length, channel.nextRotEpoch, channel.channel.rotEpoch], [2, 2, 2], "both, although the later one landed first");
  assert.equal(recoverOutgoingContactChannel(seed, bob.ownerPk, bob.xwingPk, ledger, { salts, cluster: "devnet" }), null);
});

test("A gateway's ledger is checked against Solana, its own pages and what the wallet saw before", async () => {
  const { sol, pool, rpc, gateway } = busyWallet();
  assert.equal((await syncLedgerFromGateway(gateway(), { rpc })).leaves.length, 7);

  const badLeaves = pool.leafPages[0].slice();
  badLeaves[LEAF_PAGE_HDR] ^= 1;
  await assert.rejects(syncLedgerFromGateway(gateway({ leafPages: [{ pageId: 0, dataBase64: bytesToBase64(badLeaves) }] })), /mismatch|Non-canonical/i);

  // An older pool that is consistent in itself is still not the one on Solana.
  const old = buildMockLedgerAccounts({ leaves: [sol.cm] });
  await assert.rejects(
    syncLedgerFromGateway(
      gateway({ snapshotNextSeq: 1, nextSeq: 1, nfCount: 0, nfPageCount: 0, nfPages: [], poolBase64: bytesToBase64(old.poolData), leafPages: [{ pageId: 0, dataBase64: bytesToBase64(old.leafPages[0]) }] }),
      { rpc },
    ),
    /does not match live Solana RPC/i,
  );
  await assert.rejects(syncLedgerFromGateway(gateway({ memoPageCount: 0, memoPages: [] }), { rpc }), /memoPageCount/i, "a memo page left out");
  let calls = 0;
  const shifting = {
    async ledgerPages() {
      const ok = await gateway().ledgerPages();
      if (++calls === 1) return { ...ok, hasMore: true, nextCursor: { fromLeafPage: 1, fromNfPage: 0, fromMemoPage: 0, fromCtPage: 0 } };
      return { ...ok, snapshotNextSeq: 8, nextSeq: 8 };
    },
  };
  await assert.rejects(syncLedgerFromGateway(shifting, { rpc }), /snapshot shifted/i);
  await assert.rejects(syncLedgerFromGateway(gateway({ programId: SPL_TOKEN_PROGRAM_ID }), { rpc }), /different program/);
  await assert.rejects(syncLedgerFromGateway(gateway({ epoch: 3 }), { rpc }), /epoch mismatch/i);
});

test("A ledger is refused when it is behind what the wallet saw, of another epoch, or torn between two reads", async () => {
  const { pool, accounts, rpc, gateway } = busyWallet();
  const seen = (await AudrenLedgerState.syncFromRpc(rpc)).floors();
  assert.deepEqual(seen, { epoch: 0, minNextSeq: 7, minNfCount: 1, minActiveMemoPage: 0, minActiveCtPage: 0 });
  for (const [change, counter] of [[{ minNextSeq: 8 }, "nextSeq"], [{ minNfCount: 2 }, "nfCount"], [{ minActiveMemoPage: 1 }, "activeMemoPage"], [{ minActiveCtPage: 3 }, "activeCtPage"]]) {
    const floors = { ...seen, ...change };
    const stale = (e) => e instanceof StaleLedgerSnapshotError && e.counter === counter && e.floor === Object.values(change)[0];
    await assert.rejects(AudrenLedgerState.syncFromRpc(rpc, { floors }), stale, counter);
    await assert.rejects(syncLedgerFromGateway(gateway(), { rpc, floors }), stale, counter);
  }
  assert.equal((await syncLedgerFromGateway(gateway(), { rpc, floors: seen })).leaves.length, 7);
  // What was seen of another epoch says nothing about this one.
  assert.equal((await AudrenLedgerState.syncFromRpc(rpc, { floors: { epoch: 1, minNextSeq: 1_000_000, minNfCount: 1_000_000, minActiveMemoPage: 9, minActiveCtPage: 9 } })).leaves.length, 7);
  await assert.rejects(AudrenLedgerState.syncFromRpc(rpc, { floors: { ...seen, minNextSeq: -1 } }), RangeError);
  await assert.rejects(AudrenLedgerState.syncFromRpc(rpc, { maxPages: 1 }), /above this sync's budget/, "the budget is fixed before any page is read");

  // The accounts at the addresses of an epoch must say they belong to it.
  const [poolAddr, cfgAddr] = [maspPoolPda, poolConfigPda].map((pda) => pda(DEFAULT_PROGRAM_ID, 0).address);
  const moved = new Map([[maspPoolPda(DEFAULT_PROGRAM_ID, 1).address, accounts.get(poolAddr)], [poolConfigPda(DEFAULT_PROGRAM_ID, 1).address, accounts.get(cfgAddr)]]);
  const wrongEpoch = { getAccountInfo: async (k) => moved.get(k) ?? null, getMultipleAccountsRich: async (ks) => ks.map((k) => moved.get(k) ?? null) };
  await assert.rejects(AudrenLedgerState.syncFromRpc(wrongEpoch, { epoch: 1 }), /report a different epoch/);

  // A ledger is read in several calls. When a deposit lands between them the pieces disagree: the sync reads again, but
  // only when the pool really moved.
  const leafAddr = leafPagePda(DEFAULT_PROGRAM_ID, 0, 0).address;
  const torn = (poolMoves) => {
    let leafReads = 0;
    let poolReads = 0;
    const read = (k) => {
      const account = accounts.get(k) ?? null;
      const change = (at, by) => {
        const data = account.data.slice();
        data[at] += by;
        return { ...account, data };
      };
      if (k === leafAddr && leafReads++ === 0) return change(16, -1);
      if (k === poolAddr && poolReads++ === 1 && poolMoves) return change(account.data.length - 1, 1);
      return account;
    };
    return { ...rpc, getAccountInfo: async (k) => read(k), getMultipleAccountsRich: async (ks) => ks.map(read) };
  };
  assert.equal((await AudrenLedgerState.syncFromRpc(torn(true))).leaves.length, 7);
  await assert.rejects(AudrenLedgerState.syncFromRpc(torn(false)), /Leaf count/);
  await assert.rejects(AudrenLedgerState.syncFromRpc(torn(true), { maxAttempts: 1 }), /Leaf count/);

  // Memo and mail pages must be the ones the PoolConfig counts.
  const parts = { poolData: pool.poolData, cfgData: pool.cfgData, leafPages: pool.leafPages, nfPages: pool.nfPages, memoPages: pool.memoPages, ctPages: pool.ctPages };
  assert.equal(AudrenLedgerState.fromGmaVerified(parts).leaves.length, 7);
  const edited = (data, edit) => {
    const copy = data.slice();
    edit(new DataView(copy.buffer), copy);
    return copy;
  };
  const refuse = (change, reason) => assert.throws(() => AudrenLedgerState.fromGmaVerified({ ...parts, ...change }), reason);
  refuse({ memoPages: [edited(pool.memoPages[0], (dv) => dv.setUint32(COMPACT_MEMO_HDR + 1, 7, true))] }, /points past MaspPool.nextSeq|history mismatch/);
  refuse({ memoPages: [edited(pool.memoPages[0], (dv) => dv.setUint16(16, 5, true))] }, /memos|CompactMemoPage/);
  refuse({ ctPages: [edited(pool.ctPages[0], (_, d) => (d[CT_PAGE_HDR + 100] ^= 1))] }, /history mismatch/);
  refuse({ memoPages: [null] }, /memos|CompactMemoPage/);
  refuse({ cfgData: edited(pool.cfgData, (dv) => dv.setUint32(160, 1, true)), memoPages: [pool.memoPages[0], null] }, /PoolConfig|CompactMemoPage/);
});

test("Settlement evidence: a tail read says which nullifiers and notes landed since a reference point, and as of which slot", async () => {
  const { pool, accounts, rpc, nullifier } = busyWallet();
  const absent = new Uint8Array(32).fill(0xee);
  assert.deepEqual(await findNullifiersOnChain(rpc, [nullifier, absent], { sinceNfCount: 0 }), { spent: [true, false], nfCount: 1, asOfSlot: undefined });
  // Nothing was appended since nfCount = 1, so a nullifier written before that point is not reported as newly landed.
  assert.deepEqual(await findNullifiersOnChain(rpc, [nullifier], { sinceNfCount: 1 }), { spent: [false], nfCount: 1, asOfSlot: undefined });
  await assert.rejects(findNullifiersOnChain(rpc, [new Uint8Array(31)], { sinceNfCount: 0 }), RangeError);
  // The same tail read for note commitments tells this spend from any other spend of the same note.
  const leaf = (i) => pool.leafPages[0].slice(LEAF_PAGE_HDR + i * 32, LEAF_PAGE_HDR + (i + 1) * 32);
  assert.deepEqual(await findLeafCommitmentsOnChain(rpc, [leaf(5), leaf(0), absent], { sinceNextSeq: 0 }), { found: [true, true, false], nextSeq: 7, asOfSlot: undefined });
  assert.deepEqual((await findLeafCommitmentsOnChain(rpc, [leaf(5), leaf(0)], { sinceNextSeq: 3 })).found, [true, false], "leaf 0 was there before");
  assert.deepEqual((await findLeafCommitmentsOnChain(rpc, [leaf(5)], { sinceNextSeq: 7 })).found, [false]);
  await assert.rejects(findLeafCommitmentsOnChain(rpc, [absent], { sinceNextSeq: 8 }), /older than the reference point/);
  await assert.rejects(findLeafCommitmentsOnChain(rpc, [new Uint8Array(31)], { sinceNextSeq: 0 }), RangeError);

  // The answer carries the slot it describes: the LOWEST context slot of the reads, which is what an
  // expiry decision must be compared against. A node behind `minContextSlot` is refused.
  const nfPage = nfPagePda(DEFAULT_PROGRAM_ID, 0, 0).address;
  const leafPage = leafPagePda(DEFAULT_PROGRAM_ID, 0, 0).address;
  const withContext = (slotFor, page, edit) => ({
    ...rpc,
    async getMultipleAccountsWithContext(keys, _c, o) {
      const slot = slotFor(keys);
      if (o?.minContextSlot !== undefined && slot < o.minContextSlot) throw new Error("Minimum context slot has not been reached");
      const accountsRead = keys.map((k) => {
        const account = accounts.get(k) ?? null;
        if (k !== page) return account;
        const data = account.data.slice();
        edit(data, new DataView(data.buffer));
        return { ...account, data };
      });
      return { slot, accounts: accountsRead };
    },
  });
  const pageBehind = withContext((keys) => (keys[0] === nfPage ? 700 : 900));
  assert.deepEqual(await findNullifiersOnChain(pageBehind, [nullifier, absent], { sinceNfCount: 0 }), { spent: [true, false], nfCount: 1, asOfSlot: 700 });
  await assert.rejects(findNullifiersOnChain(pageBehind, [absent], { sinceNfCount: 0, minContextSlot: 800 }), /Minimum context slot/);
  await assert.rejects(findNullifiersOnChain(rpc, [absent], { sinceNfCount: 0, minContextSlot: 800 }), /getMultipleAccountsWithContext/);
  await assert.rejects(findNullifiersOnChain(rpc, [absent], { sinceNfCount: 2 }), /older than the reference point/);
  // A page read after the pool may already hold more entries (spends landed in between): they are scanned too.
  const later = new Uint8Array(32).fill(0x5a);
  const pageAhead = withContext(() => 900, nfPage, (d, dv) => { d.set(later, NF_PAGE_HDR + 32); dv.setUint16(16, 2, true); });
  assert.deepEqual((await findNullifiersOnChain(pageAhead, [later], { sinceNfCount: 0 })).spent, [true]);
  // A page holding FEWER entries than the pool reported is an older view and is refused.
  await assert.rejects(findNullifiersOnChain(withContext(() => 900, nfPage, (_, dv) => dv.setUint16(16, 0, true)), [absent], { sinceNfCount: 0 }), /older than MaspPool.nfCount/);
  await assert.rejects(findLeafCommitmentsOnChain(withContext(() => 900, leafPage, (_, dv) => dv.setUint16(16, 6, true)), [absent], { sinceNextSeq: 0 }), /older than MaspPool.nextSeq/);
  assert.equal((await findLeafCommitmentsOnChain(withContext(() => 812), [leaf(5)], { sinceNextSeq: 0, minContextSlot: 800 })).asOfSlot, 812);
});

test("One front door verifies whatever was shared: a transaction key, a link, a bundle, or a viewing key", async () => {
  const { alice, bob, seed, sol, usdcId, rpc, gateway } = busyWallet();
  const ledger = await syncLedgerFromGateway(gateway(), { rpc });
  const salts = alice.recoverFromLedger(ledger).notes.map((n) => n.invRef);
  const { firstContactNote: note, firstContactGlobalPos: globalPos } = recoverOutgoingContactChannel(seed, bob.ownerPk, bob.xwingPk, ledger, { salts, cluster: "mainnet-beta" });
  const payment = createPaymentReceipt({ cluster: "mainnet-beta", epoch: 0, globalPos, asset: USDC, amount: note.amount, ownerPk: bob.ownerPk, rho: note.rho, invRef: note.invRef });
  const txViewKey = encodeTxViewKey(payment);
  const decoded = decodeTxViewKey(txViewKey);
  assert.deepEqual([decoded.commitmentHex, decoded.amountAtomic, decoded.mint, decoded.decimals, decoded.invRefHex], [payment.commitmentHex, "1000000", USDC_MINT, 6, payment.invRefHex]);
  const shareUrl = `https://audren.xyz/demo/?mode=permissions#verify=${txViewKey}`;
  assert.equal(extractTxViewKeyFromUrl(shareUrl), txViewKey);

  const paid = await verifyPaymentReceiptOnChain(shareUrl, rpc, { expectedCluster: "mainnet-beta", expectedRecipientAddress: bob.fullAddress() });
  assert.deepEqual([paid.ok, paid.recipientMatches, paid.invRefUtf8, paid.symbol, paid.formattedAmount, paid.survivedSpend], [true, true, "INV-1", "USDC", "1", true]);
  const elsewhere = await verifyPaymentReceiptOnChain(txViewKey, rpc, { expectedCluster: "mainnet-beta", expectedRecipientAddress: alice.fullAddress() });
  assert.deepEqual([elsewhere.ok, elsewhere.recipientMatches], [false, false]);

  const deposit = createPaymentReceipt({ cluster: "mainnet-beta", epoch: 0, globalPos: 0, asset: NATIVE_SOL_ASSET, amount: 250_000_000n, ownerPk: alice.ownerPk, rho: sol.rho, invRef: normalizeInvRef("SELF-DEP") });
  const bundle = createSelectiveDisclosureBundle({ label: "Q4 Audit", receipts: [deposit, payment] });
  const checked = await verifySelectiveDisclosureBundleOnChain(bundle, rpc, { expectedCluster: "mainnet-beta" });
  assert.deepEqual([checked.ok, checked.verifiedCount, checked.totalsByMint[SYSTEM_PROGRAM_ID], checked.totalsByMint[USDC_MINT]], [true, 2, 250_000_000n, 1_000_000n]);

  const prover = await AudrenWasmProver.fromBytes(new Uint8Array(wasmBytes), true);
  const open = (presented, opts) => verifyAudrenDisclosure(presented, rpc, { ledger, cluster: "mainnet-beta", expectedCluster: "mainnet-beta", prover, ...opts });
  assert.deepEqual([(await open(shareUrl)).kind, (await open(shareUrl)).ok], ["single_tx", true]);
  assert.deepEqual([(await open(JSON.stringify(bundle))).kind, (await open(JSON.stringify(bundle))).ok], ["bundle", true]);
  const full = await open(await proveFvk(prover, alice.identity));
  assert.deepEqual([full.kind, full.ok, full.scope, full.canSpend, full.unspentNotes.length], ["viewing_key", true, "full_watch_only", false, 2]);

  const incoming = await inspectReadOnlyViewingKeyOnChain(bob.ivkBech32(), rpc, { cluster: "mainnet-beta", ledger });
  assert.deepEqual(
    [incoming.ok, incoming.scope, incoming.spentStatusAvailable, incoming.canSpend, incoming.notes.length, incoming.unspentNotes.length],
    [true, "incoming_only", false, false, 3, 0],
  );
  assert.equal(incoming.notes.every((n) => n.assetId[0] === usdcId[0]), true);
});

test("Disclosure verification and recovery: custom-program forgery, fake Token-2022 USDC spoof, decimals of the payment itself, WSOL, mixed-case/canonical audtx1, and 68+ rotation ContactChannel recovery", async () => {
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

  // 1. Attacker sets HAS_CUSTOM_PID to attacker program + fake LeafPage -> MUST fail closed by default!
  const attackerPid = base58Encode(new Uint8Array(32).fill(0xee));
  const forgedNote = sealSelfBackupDeterministic(
    bob.selfBackupKey,
    bob.ownerPk,
    1_000_000_000_000n,
    deriveAssetId(USDC_MINT, 6),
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
    asset: USDC,
    invRef: "INV-777",
  });
  const forgedKey = encodeTxViewKey(forgedReceipt);
  const fakePage = new Uint8Array(LEAF_PAGE_SIZE);
  fakePage.set(utf8(MAGIC.LEAF), 0);
  new DataView(fakePage.buffer).setUint16(16, 1, true);
  fakePage.set(digestToBytes(forgedNote.cm), LEAF_PAGE_HDR);
  const fakePageAddr = leafPagePda(attackerPid, 0, 0).address;
  const attackerAccounts = new Map([
    [fakePageAddr, { data: fakePage, owner: attackerPid, lamports: 1n }],
    mockAssetVault(USDC_MINT, { programId: attackerPid }),
    mockPoolConfig({ programId: attackerPid }),
  ]);
  const attackerRpc = {
    getAccountInfo: async (addr) => attackerAccounts.get(addr) ?? null,
    getMultipleAccountsRich: async (addrs) => addrs.map((a) => attackerAccounts.get(a) ?? null),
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

  // 2. The amount is read with the decimals the payment itself is bound to; the mint's own account is not asked. Native SOL and wrapped SOL differ.
  const customMint = base58Encode(new Uint8Array(32).fill(0x9a));
  const dec12Mint = base58Encode(new Uint8Array(32).fill(0x9b));
  const paid = [[{ mint: customMint, decimals: 6 }, 1_000_000_000n], [{ mint: dec12Mint, decimals: 12 }, 1n], [NATIVE_SOL_ASSET, 1_000_000_000n], [WSOL, 1_000_000_000n]].map(([asset, amount], i) => ({
    asset, amount, note: sealSelfBackupDeterministic(alice.selfBackupKey, alice.ownerPk, amount, deriveAssetId(asset.mint, asset.decimals), new Uint8Array(12).fill(i + 1)),
  }));
  const receipts = paid.map(({ asset, amount, note }, globalPos) => createPaymentReceipt({ cluster: "mainnet-beta", epoch: 0, globalPos, ownerPk: alice.ownerPk, rho: note.rho, amount, asset }));
  const realPage = new Uint8Array(LEAF_PAGE_SIZE);
  realPage.set(utf8(MAGIC.LEAF), 0);
  new DataView(realPage.buffer).setUint16(16, paid.length, true);
  paid.forEach(({ note }, i) => realPage.set(digestToBytes(note.cm), LEAF_PAGE_HDR + i * 32));
  const realAccounts = new Map([
    [leafPagePda(DEFAULT_PROGRAM_ID, 0, 0).address, { data: realPage, owner: DEFAULT_PROGRAM_ID, lamports: 1n }],
    mockPoolConfig(),
    ...paid.map(({ asset }) => mockAssetVault(asset.mint, { decimals: asset.decimals })),
  ]);
  const realRpc = {
    async getAccountInfo(addr) {
      if (addr === dec12Mint || addr === customMint) throw new Error("the mint account must not be asked");
      return realAccounts.get(addr) ?? null;
    },
    getMultipleAccountsRich: async (addrs) => addrs.map((a) => realAccounts.get(a) ?? null),
  };
  const shown = [];
  for (const receipt of receipts.slice(0, 2)) {
    const v = await verifyPaymentReceiptOnChain(encodeTxViewKey(receipt), realRpc);
    shown.push([v.ok, v.recipientChecked, v.verifiedToken, v.decimals, v.formattedAmount]);
  }
  assert.deepEqual(shown, [[true, false, false, 6, "1000"], [true, false, false, 12, "0.000000000001"]]);
  const rSol = receipts[2];
  const vMixed = await verifySelectiveDisclosureBundleOnChain(createSelectiveDisclosureBundle({ label: "SOL + WSOL", receipts: receipts.slice(2) }), realRpc);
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

  // 4. ContactChannel recovery across 68 sequential rotations (> 64!) AND out-of-order (1 before 0)!
  const solAsset = deriveNativeSolAssetId();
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

test("Required liveNfCount, epoch-checked Gateway sync, bundle recipient binding, and AudrenWasmProver.fromModule", async () => {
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
  const solAsset = deriveNativeSolAssetId();

  // 1. Missing or negative liveNfCount MUST throw RangeError (never silently default to NullifierPage #0!)
  assert.throws(
    () =>
      ixSpendMasp({
        payer: DEFAULT_PROGRAM_ID,
        epoch: 0,
        suiteId: SUITE_1IN_UNION,
        liveNextSeq: 1,
        liveNfCount: undefined,
        nf1: z32,
        imtWit1: new Uint8Array(76),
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
        imtWit1: new Uint8Array(76),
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
        routerAccs: [{ pubkey: DEFAULT_PROGRAM_ID, isSigner: false, isWritable: false }],
        routerIxData: new Uint8Array(1),
        recBundle: new Uint8Array(146),
        escrowSalt: z32,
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
        imtWit1: new Uint8Array(76),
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
        escrowSalt: z32,
        cancelHash: z32.slice().fill(1),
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
        imtWit1: new Uint8Array(76),
        nf2: { nf: new Uint8Array(32).fill(2), imtWit: new Uint8Array(76) },
        assetKind: ASSET_KIND.NATIVE_SOL,
        assetId: solAsset,
      }),
    /liveNfCount/,
  );

  // 2. syncLedgerFromGateway MUST reject when gateway serves epoch 0 but caller asked for epoch 1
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

  // 3. verifySelectiveDisclosureBundleOnChain & verifyAudrenDisclosure enforce expectedRecipientAddress
  const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x71));
  const bob = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x72));
  const rho0 = new Uint32Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const r0 = createPaymentReceipt({
    cluster: "mainnet-beta",
    programId: DEFAULT_PROGRAM_ID,
    epoch: 0,
    globalPos: 0,
    asset: NATIVE_SOL_ASSET,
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
  const mockAccounts = new Map([[lpAddr, { data: leafPage0, owner: DEFAULT_PROGRAM_ID, lamports: 1n }], mockAssetVault(SYSTEM_PROGRAM_ID), mockPoolConfig()]);
  const mockRpc = { getAccountInfo: async (addr) => mockAccounts.get(addr) ?? null };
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

test("computeProofUploadPlan never plans a chunk the program or the transaction cannot hold, and relayCard wants one form of the instruction", async () => {
  // 1. computeProofUploadPlan caps chunkMax at <= 10,192 B (program 10,240 B limit - 48 B header)
  const plan12k = computeProofUploadPlan({
    totalBytes: 22_000,
    kind: "spend",
    maxTxSize: SOLANA_TX_SIZE_12KB,
  });
  assert.equal(plan12k.chunkMax, 10_192);

  // 2. computeProofUploadPlan advertised max chunks MUST compile strictly <= maxTxSize with priorityFeeLamports!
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
      config: { computeUnitLimit: 100_000, priorityFeeLamports: 1_000n, heapSize: 262_144 },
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

  // 3. relayCard rejects instructionBase64 without non-empty accounts[] AND simultaneous serializedTxBase64 + instructionBase64
  const gw = new AudrenGatewayClient("https://example.invalid");
  await assert.rejects(() => gw.relayCard({ instructionBase64: "Dw==", accounts: [] }), RangeError);
  await assert.rejects(
    () => gw.relayCard({ instructionBase64: "Dw==", serializedTxBase64: "AAAA", accounts: [] }),
    RangeError,
  );
});

test("Annotations and acknowledgements from outside are not trusted: receipt fields, quote expiry, broadcast signature, signature status level", async () => {
  const { AudrenWallet, AudrenGatewayClient, SolanaRpcClient, createPaymentReceipt, createSelectiveDisclosureBundle, verifyPaymentReceipt, verifyPaymentReceiptOnChain, verifySelectiveDisclosureBundleOnChain, base58Encode, SYSTEM_PROGRAM_ID, WSOL_MINT } = await import("../dist/index.js");

  // Receipt annotations are typed before anything reads them.
  const wallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(3));
  const receipt = createPaymentReceipt({ cluster: "devnet", epoch: 0, globalPos: 0, ownerPk: wallet.ownerPk, rho: wallet.ownerPk, amount: 5n, asset: NATIVE_SOL_ASSET });
  const anchored = (r) => verifyPaymentReceipt(r, { onChainLeafCm: Uint8Array.from(Buffer.from(receipt.commitmentHex, "hex")), assetVaults: mockAssetVaults(SYSTEM_PROGRAM_ID) });
  assert.equal(anchored(receipt).ok, true);
  for (const patch of [{ txSignature: 12345 }, { txSignature: "https://evil.example" }, { invRefHex: 7 }, { invRefHex: "zz" }, { createdAtMs: "now" }, { globalPos: -1 }, { globalPos: 1.5 }, { globalPos: 2 ** 32 }, { epoch: "0" }, { epoch: 2 ** 32 }]) {
    assert.deepEqual([anchored({ ...receipt, ...patch }).ok, anchored({ ...receipt, ...patch }).reason], [false, "Malformed receipt fields"], JSON.stringify(patch));
  }
  assert.equal(anchored({ ...receipt, txSignature: base58Encode(new Uint8Array(64).fill(9)) }).ok, true);
  // A position or epoch the program has no account for is an answer, not an exception, and nothing is fetched for it.
  const noRpc = new Proxy({}, { get: (_t, name) => () => { throw new Error(`unexpected ${String(name)}`); } });
  for (const patch of [{ epoch: 2 ** 32 }, { globalPos: 2 ** 41 }]) {
    const outside = { ...receipt, ...patch };
    assert.deepEqual([(await verifyPaymentReceiptOnChain(outside, noRpc)).reason], ["Malformed receipt fields"]);
    const bundle = createSelectiveDisclosureBundle({ label: "x", receipts: [receipt] });
    assert.equal((await verifySelectiveDisclosureBundleOnChain({ ...bundle, receipts: [outside] }, noRpc)).ok, false);
  }

  // A quote that is already past its own expiry is refused.
  const q = { quoteId: "q1_abc", baseFeeLamports: "5000", amortizedPageRentLamports: "100", totalFeeAtomic: "5250", feeMint: SYSTEM_PROGRAM_ID, feeAta: DEFAULT_PROGRAM_ID };
  const gw = (expiresAtMs) => new AudrenGatewayClient("https://gw.example", { fetch: async () => new Response(JSON.stringify({ ...q, expiresAtMs }), { status: 200 }) });
  await assert.rejects(() => gw(Date.now() - 1).quote({ operation: "spend", mint: WSOL_MINT, isNativeSol: true }), /expired or about to expire/);
  await assert.rejects(() => gw(Date.now() + 1_000).quote({ operation: "spend", mint: WSOL_MINT, isNativeSol: true }), /expired or about to expire/);
  await assert.rejects(() => gw(Date.now() + 3 * 24 * 3600 * 1000).quote({ operation: "spend", mint: WSOL_MINT, isNativeSol: true }), /implausibly far/);
  for (const flag of ["no", 1, null]) {
    await assert.rejects(() => new AudrenGatewayClient("https://gw.example", { fetch: async () => new Response(JSON.stringify({ ...q, expiresAtMs: Date.now() + 60_000, feeAtaExists: flag }), { status: 200 }) }).quote({ operation: "spend", mint: WSOL_MINT, isNativeSol: true }), /feeAtaExists/);
  }
  assert.equal((await gw(Date.now() + 60_000).quote({ operation: "spend", mint: WSOL_MINT, isNativeSol: true })).quoteId, "q1_abc");

  // The signature of a broadcast is the one computed locally; the RPC's reply cannot redirect tracking to another transaction.
  const mine = base58Encode(new Uint8Array(64).fill(1));
  const theirs = base58Encode(new Uint8Array(64).fill(2));
  const rpcReplying = (result) => new SolanaRpcClient("https://rpc.example", async (_u, init) => new Response(JSON.stringify({ jsonrpc: "2.0", id: JSON.parse(init.body).id, result }), { status: 200 }));
  const wire = new Uint8Array(1 + 64 + 40);
  wire[0] = 1;
  wire.set(new Uint8Array(64).fill(1), 1);
  assert.equal(await rpcReplying(theirs).sendRawTransaction(wire, { expectedSignature: mine }), mine);
  assert.equal(await rpcReplying(theirs).sendRawTransaction(wire), theirs);
  await assert.rejects(() => rpcReplying("not a signature").sendRawTransaction(wire, { expectedSignature: mine }), /did not return a transaction signature/);
  await assert.rejects(() => rpcReplying(theirs).sendRawTransaction(wire, { expectedSignature: "nope" }), RangeError);
  // The expected signature must be one the transaction itself carries.
  await assert.rejects(() => rpcReplying(theirs).sendRawTransaction(wire, { expectedSignature: theirs }), /not a signature of this transaction/);
  // getEpochInfo is used for slot and block height together: a malformed field is refused.
  const epochInfo = { epoch: 1, slotIndex: 2, slotsInEpoch: 3, absoluteSlot: 4, blockHeight: 5 };
  assert.equal((await rpcReplying(epochInfo).getEpochInfo()).blockHeight, 5);
  for (const patch of [{ blockHeight: undefined }, { blockHeight: -1 }, { absoluteSlot: "4" }, { epoch: 1.5 }]) {
    await assert.rejects(() => rpcReplying({ ...epochInfo, ...patch }).getEpochInfo(), /malformed/);
  }
  // HTTP errors are typed: a proxy's "answer too large" means the same as the client's own ceiling,
  // and "too many requests" carries the wait the endpoint named.
  const httpErr = (status, body, headers) => new SolanaRpcClient("https://rpc.example", async () => new Response(body, { status, headers }));
  await assert.rejects(() => httpErr(413, '{"error":"RESPONSE_TOO_LARGE","maxBytes":8}').getSlot(), (e) => e.name === "HttpBoundsError" && e.reason === "too_large");
  // A bare 413 is also what a proxy answers to an oversized REQUEST: it is not read as "answer too large".
  await assert.rejects(() => httpErr(413, '{"error":"RPC payload too large"}').getSlot(), (e) => e.name === "SolanaRpcHttpError" && e.status === 413);
  // "Too many requests" is waited out and asked again, a bounded number of times, then reported with the named wait.
  let limitedCalls = 0;
  const limitedTwice = new SolanaRpcClient("https://rpc.example", async (_u, init) => {
    if (limitedCalls++ < 2) return new Response("slow down", { status: 429, headers: { "retry-after": "0" } });
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: JSON.parse(init.body).id, result: 42 }), { status: 200 });
  });
  assert.equal(await limitedTwice.getSlot(), 42);
  assert.equal(limitedCalls, 3);
  let alwaysLimited = 0;
  await assert.rejects(
    () => new SolanaRpcClient("https://rpc.example", async () => (alwaysLimited++, new Response("slow down", { status: 429, headers: { "retry-after": "0" } }))).getSlot(),
    (e) => e.name === "SolanaRpcHttpError" && e.status === 429 && e.retryAfterMs === 0,
  );
  assert.equal(alwaysLimited, 4);
  // A transaction is preflighted by a node that knows its blockhash and what was confirmed before it; one that is
  // behind is waited for, and one sent without a preflight asks for none.
  const asked = [];
  let behind = 2;
  let late = 105;
  const cluster = new SolanaRpcClient("https://rpc.example", async (_u, init) => {
    const { method, params } = JSON.parse(init.body);
    if (method === "sendTransaction") asked.push(params[1].minContextSlot);
    if (method === "sendTransaction" && behind-- > 0) return Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32016, message: "Minimum context slot has not been reached" } });
    if (method === "getLatestBlockhash") return Response.json({ jsonrpc: "2.0", id: 1, result: { context: { slot: 100 }, value: { blockhash: SYSTEM_PROGRAM_ID, lastValidBlockHeight: 9 } } });
    if (method === "getSignatureStatuses") return Response.json({ jsonrpc: "2.0", id: 1, result: { value: [{ slot: late, err: null, confirmationStatus: "confirmed" }] } });
    return Response.json({ jsonrpc: "2.0", id: 1, result: mine });
  });
  const send = async (opts) => { await cluster.getLatestBlockhash(); return cluster.sendRawTransaction(new Uint8Array(200), opts); };
  assert.equal(await send(), mine);
  await cluster.confirmTransaction(mine);
  await send();
  await send({ skipPreflight: true });
  assert.deepEqual(asked, [100, 100, 100, 105, undefined]);
  // One learned to have landed only after its wait was over counts as well.
  late = 109;
  assert.deepEqual(await cluster.getSignatureOutcomes([mine]), [{ outcome: "landed", slot: 109 }]);
  await send();
  assert.equal(asked.at(-1), 109);
  // Signature statuses are asked for in batches of 64.
  const batchSizes = [];
  const manySigs = new SolanaRpcClient("https://rpc.example", async (_u, init) => {
    const body = JSON.parse(init.body);
    batchSizes.push(body.params[0].length);
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { context: { slot: 1 }, value: body.params[0].map(() => ({ slot: 5, err: null, confirmationStatus: "finalized" })) } }), { status: 200 });
  });
  assert.equal((await manySigs.getSignatureOutcomes(Array.from({ length: 150 }, () => mine))).filter((o) => o.outcome === "landed").length, 150);
  assert.deepEqual(batchSizes, [64, 64, 22]);
  await assert.rejects(() => httpErr(503, "down").getSlot(), (e) => e.name === "SolanaRpcHttpError" && e.status === 503 && e.retryAfterMs === undefined);
  // A redirect seen by a browser fetch in manual mode arrives as an opaque response with status 0.
  const opaque = async () => ({ status: 0, type: "opaqueredirect", ok: false, headers: new Headers(), body: null, arrayBuffer: async () => new ArrayBuffer(0) });
  await assert.rejects(() => new SolanaRpcClient("https://rpc.example", opaque).getSlot(), (e) => e.name === "HttpBoundsError" && e.reason === "redirect");

  // A failure seen only at the "processed" level can still be rolled back, so it settles nothing.
  const statuses = rpcReplying({ context: { slot: 9 }, value: [{ slot: 5, err: { InstructionError: [0, "Custom"] }, confirmationStatus: "processed" }, { slot: 5, err: { InstructionError: [0, "Custom"] }, confirmationStatus: "confirmed" }, { slot: 6, err: null, confirmationStatus: "finalized" }, { slot: 6, err: null, confirmationStatus: "processed" }, null] });
  assert.deepEqual((await statuses.getSignatureOutcomes([mine, mine, mine, mine, mine])).map((o) => o.outcome), ["unknown", "failed", "landed", "unknown", "unknown"]);
  // Neither does an answer that leaves out how the transaction ended.
  const noOutcome = rpcReplying({ context: { slot: 9 }, value: [{ slot: 7, confirmationStatus: "confirmed" }] });
  assert.deepEqual(await noOutcome.getSignatureOutcomes([mine]), [{ outcome: "unknown" }]);

  // Account reads report the slot they describe, and refuse an answer older than the slot asked for.
  const acct = { lamports: 1, owner: SYSTEM_PROGRAM_ID, executable: false, data: ["", "base64"] };
  const reads = (slot) => rpcReplying({ context: { slot }, value: [acct] });
  assert.equal((await reads(77).getMultipleAccountsWithContext([SYSTEM_PROGRAM_ID])).slot, 77);
  await assert.rejects(() => reads(77).getMultipleAccountsWithContext([SYSTEM_PROGRAM_ID], "confirmed", { minContextSlot: 78 }), /before the requested minContextSlot/);
  await assert.rejects(() => rpcReplying({ value: [acct] }).getMultipleAccountsWithContext([SYSTEM_PROGRAM_ID]), /no context slot/);
});

test("A pool-wide discovery scan that outgrows the response ceiling is repeated in fixed ranges", async () => {
  const { scanProgramAccountsInRanges, HttpBoundsError, base58Decode } = await import("../dist/index.js");
  // 600 accounts keyed by a 2-byte id; the "RPC" refuses any answer of more than 100 rows.
  const all = Array.from({ length: 600 }, (_, i) => ({ pubkey: `acct-${i}`, id: [i % 3 === 0 ? 7 : i % 256, (i * 31) % 256] }));
  const requests = [];
  const scan = async (range) => {
    const prefix = range ? Array.from(base58Decode(range.memcmp.bytes)) : [];
    requests.push(range ? { offset: range.memcmp.offset, prefix } : null);
    const rows = all.filter((a) => prefix.every((b, k) => a.id[k] === b));
    if (rows.length > 100) throw new HttpBoundsError("too_large", "answer above the ceiling");
    return rows;
  };
  const found = await scanProgramAccountsInRanges(scan, { prefixOffset: 8, key: (a) => a.pubkey, delayMs: 0 });
  assert.equal(found.length, 600);
  assert.deepEqual(new Set(found.map((a) => a.pubkey)).size, 600);
  // The whole scan is tried first; then every one-byte range in order, whatever the wallet holds;
  // only the one range that is still too large (prefix 7 holds 200+ rows) is split a byte deeper.
  assert.equal(requests[0], null);
  const oneByte = requests.filter((r) => r && r.prefix.length === 1).map((r) => r.prefix[0]);
  assert.deepEqual(oneByte, Array.from({ length: 256 }, (_, b) => b));
  const twoByte = requests.filter((r) => r && r.prefix.length === 2);
  assert.equal(twoByte.length, 256);
  assert.ok(twoByte.every((r) => r.prefix[0] === 7 && r.offset === 8));
  // A scan that fits is one request; any other failure is not retried in ranges.
  const calls = [];
  assert.equal((await scanProgramAccountsInRanges(async (r) => (calls.push(r), [{ pubkey: "a" }]), { prefixOffset: 8, key: (a) => a.pubkey })).length, 1);
  assert.equal(calls.length, 1);
  let attempts = 0;
  await assert.rejects(scanProgramAccountsInRanges(async () => { attempts++; throw new Error("rpc down"); }, { prefixOffset: 8, key: (a) => a.pubkey }), /rpc down/);
  assert.equal(attempts, 1);
  // A deadline on the whole-scan attempt also leads to ranges; "too many requests" on a range is retried after the named wait.
  const { SolanaRpcHttpError } = await import("../dist/index.js");
  let limited = 0;
  const slowThenLimited = async (range) => {
    if (!range) throw new HttpBoundsError("timeout", "too slow");
    const b = base58Decode(range.memcmp.bytes)[0];
    if (b === 3 && limited++ < 2) throw new SolanaRpcHttpError(429, "slow down", 1);
    return b === 3 ? [{ pubkey: "three" }] : [];
  };
  assert.deepEqual(await scanProgramAccountsInRanges(slowThenLimited, { prefixOffset: 56, key: (a) => a.pubkey, delayMs: 0 }), [{ pubkey: "three" }]);
  assert.equal(limited, 3);
  // An RPC that is slow once answers the repeated request: no ranges now, and none the next time either.
  const slowOnce = {};
  const asked = [];
  const answers = (timeouts) => async (range) => {
    asked.push(range ?? null);
    if (timeouts-- > 0) throw new HttpBoundsError("timeout", "too slow");
    return [{ pubkey: "all" }];
  };
  for (const timeouts of [1, 0]) {
    await scanProgramAccountsInRanges(answers(timeouts), { prefixOffset: 32, key: (a) => a.pubkey, delayMs: 0, memo: slowOnce });
  }
  assert.deepEqual(asked, [null, null, null]);
  // The same inside a range walk: one slow range is asked again instead of being split into 256.
  let slowRange = 0;
  let rangeRequests = 0;
  await scanProgramAccountsInRanges(
    async (range) => {
      if (!range) throw new HttpBoundsError("too_large", "x");
      rangeRequests++;
      if (base58Decode(range.memcmp.bytes)[0] === 9 && slowRange++ === 0) throw new HttpBoundsError("timeout", "too slow");
      return [];
    },
    { prefixOffset: 32, key: (a) => a.pubkey, delayMs: 0 },
  );
  assert.equal(rangeRequests, 257);
  // Once a scan is known not to fit, the same client goes straight to ranges.
  const memo = {};
  let whole = 0;
  const neverFits = async (range) => {
    if (!range) { whole++; throw new HttpBoundsError("too_large", "x"); }
    return [];
  };
  await scanProgramAccountsInRanges(neverFits, { prefixOffset: 32, key: (a) => a.pubkey, delayMs: 0, memo });
  await scanProgramAccountsInRanges(neverFits, { prefixOffset: 32, key: (a) => a.pubkey, delayMs: 0, memo });
  assert.equal(whole, 1);
  // A range that cannot be narrowed below the ceiling within four bytes is an error, not a silent gap.
  let depth = 0;
  await assert.rejects(
    scanProgramAccountsInRanges(async (r) => { depth = Math.max(depth, r ? base58Decode(r.memcmp.bytes).length : 0); throw new HttpBoundsError("too_large", "x"); }, { prefixOffset: 8, key: (a) => a.pubkey, delayMs: 0 }),
    HttpBoundsError,
  );
  assert.equal(depth, 4);
});

test("Waiting for a confirmation survives failed status requests and ends at its own deadline", async () => {
  const { SolanaRpcClient, HttpBoundsError } = await import("../dist/index.js");
  const answer = (status, body, headers) => new Response(body, { status, headers });
  const landed = JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: [{ slot: 9, err: null, confirmationStatus: "confirmed" }] } });
  const replies = [() => answer(502, "bad gateway"), () => answer(504, "upstream timed out"), () => { throw new TypeError("network"); }, () => answer(200, landed)];
  const flaky = new SolanaRpcClient("https://rpc.example", { fetch: async () => replies.shift()() });
  assert.deepEqual(await flaky.confirmTransaction("sig", { pollMs: 1 }), { slot: 9, confirmationStatus: "confirmed" });

  // A failure in a block that was then dropped, and an answer without an outcome, are no result yet.
  const seen = [{ slot: 7, err: { InstructionError: [0, "Custom"] }, confirmationStatus: "processed" }, { slot: 8, confirmationStatus: "confirmed" }, { slot: 9, err: null, confirmationStatus: "confirmed" }];
  const forked = new SolanaRpcClient("https://rpc.example", { fetch: async () => answer(200, JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: [seen.shift()] } })) });
  assert.equal((await forked.confirmTransaction("sig", { pollMs: 1 })).slot, 9);

  // The endpoint asks for a 15 s pause; the caller only has a fifth of a second.
  const limited = new SolanaRpcClient("https://rpc.example", { fetch: async () => answer(429, "slow down", { "retry-after": "15" }) });
  const from = Date.now();
  await assert.rejects(limited.confirmTransaction("sig", { timeoutMs: 200, pollMs: 20 }), /timed out after 200 ms; the last status request failed: .*429/);
  assert.ok(Date.now() - from < 2_000);

  const failed = new SolanaRpcClient("https://rpc.example", {
    fetch: async () => answer(200, JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: [{ slot: 9, err: { InstructionError: [0, { Custom: 6001 }] }, confirmationStatus: "confirmed" }] } })),
  });
  await assert.rejects(failed.confirmTransaction("sig"), /failed on-chain: .*6001/);

  // A timeout reported by a proxy is a timeout, not an HTTP failure.
  for (const status of [504, 524]) {
    const proxy = new SolanaRpcClient("https://rpc.example", { fetch: async () => answer(status, "x") });
    await assert.rejects(proxy.getSlot(), (e) => e instanceof HttpBoundsError && e.reason === "timeout");
  }
});

test("A quote is good for as long as the gateway said, whatever this device's clock shows", async (t) => {
  const { AudrenGatewayClient, WSOL_MINT, DEFAULT_PROGRAM_ID } = await import("../dist/index.js");
  const gatewayNow = 1_800_000_000_000;
  const quoteWith = async (extra) => {
    const body = { quoteId: "q1", expiresAtMs: gatewayNow + 60_000, baseFeeLamports: "5000", totalFeeAtomic: "10000", feeMint: WSOL_MINT, feeAta: DEFAULT_PROGRAM_ID, ...extra };
    const gw = new AudrenGatewayClient("https://gw.example", { fetch: async () => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } }) });
    return gw.quote({ operation: "spend", mint: WSOL_MINT, isNativeSol: true });
  };
  t.mock.timers.enable({ apis: ["Date"] });
  for (const skewMs of [-3_600_000, 0, 300_000, 3 * 86_400_000]) {
    t.mock.timers.setTime(gatewayNow + skewMs);
    const quote = await quoteWith({ issuedAtMs: gatewayNow });
    assert.equal(quote.expiresAtMs, gatewayNow + skewMs + 60_000);
  }
  // A quote that says nothing about its issue time can only be read against this clock.
  await assert.rejects(quoteWith({}), /this device's clock is ahead/);
  await assert.rejects(quoteWith({ issuedAtMs: gatewayNow + 58_000 }), /expired or about to expire$/);
  await assert.rejects(quoteWith({ issuedAtMs: "now" }), /issuedAtMs/);
});

test("ImtClient.countNewShards counts each shard nobody has spent into once", () => {
  const imt = new ImtClient();
  const nf = (shard, tail) => { const b = new Uint8Array(32).fill(tail); b[0] = shard; return b; };
  assert.equal(imt.isShardOpen(7), false);
  imt.claim(nf(7, 1));
  assert.equal(imt.isShardOpen(7), true);
  assert.equal(imt.countNewShards([nf(7, 2)]), 0);
  assert.equal(imt.countNewShards([nf(7, 2), nf(9, 2)]), 1);
  assert.equal(imt.countNewShards([nf(9, 1), nf(9, 2)]), 1, "two notes of one shard open it once");
  assert.equal(imt.countNewShards([nf(0, 1), nf(255, 2)]), 2);
  assert.equal(imt.countNewShards([nf(7 + 64, 2)]), 0, "the shard is the first byte modulo 64");
  assert.equal(imt.countNewShards([]), 0);
});

test("hexToBytes and u64le reject input they would otherwise turn into other bytes", () => {
  assert.deepEqual(hexToBytes("00fFa1"), new Uint8Array([0, 255, 161]));
  for (const bad of ["zz", "0x", "1 ", "-1", "abc"]) assert.throws(() => hexToBytes(bad), /hex/i, JSON.stringify(bad));
  assert.deepEqual(u64le(2n ** 64n - 1n), new Uint8Array(8).fill(255));
  for (const bad of [-1n, 2n ** 64n]) assert.throws(() => u64le(bad), RangeError);
});

test("describeAudrenError gives advice that fits every case in which the program returns the code", () => {
  // 7136: too late (proof, card, ticket), a refund that is too early, and an opening with an expiry in the past or too far ahead.
  for (const part of [/used after its last slot/, /swap has not expired yet: pass its cancelKey/, /expirySlot has passed or is more than a day ahead/]) {
    assert.match(describeAudrenError(AUDREN_ERROR.TicketExpired), part);
  }
  // 7141: the number of core's IMT_RING, less what already waited.
  assert.equal(IMT_RING, 32);
  assert.match(describeAudrenError(AUDREN_ERROR.BadImtWitness), /allows 31, less those that already waited/);
});

test("describeAudrenError finds the program's code in every form Solana reports it", () => {
  const spent = describeAudrenError(AUDREN_ERROR.DoubleSpend);
  for (const text of [
    "custom program error: 0x1bc5",
    "Custom(7109)",
    'Transaction 5x failed on-chain: {"InstructionError":[2,{"Custom":7109}]}',
    "0x13 StartResumableSpend failed: custom program error: 0x1bc5",
  ]) {
    assert.equal(describeAudrenError(text), spent, text);
  }
  for (const text of ["custom program error: 0x1", "0x04 SpendMasp was not sent", "error 5000", "error 71090"]) {
    assert.equal(describeAudrenError(text), text);
  }
});

test("computeGrossForToken2022Net ends for a mint that takes the whole transfer", () => {
  assert.equal(computeGrossForToken2022Net(5n, 10_000, 7n), 12n);
  assert.equal(computeToken2022TransferFee(12n, 10_000, 7n), 7n);
  assert.throws(() => computeGrossForToken2022Net(5n, 10_000), /No transfer of this mint delivers 5/);
  assert.throws(() => computeGrossForToken2022Net(1n, 10_000, U64_MAX), /No transfer/, "a token account holds a u64");
  assert.equal(computeGrossForToken2022Net(U64_MAX, 0), U64_MAX);
});

test("encryptVaultBackup never writes a backup that decryptVaultBackup refuses", async () => {
  const payload = (over) => ({ seedHex: "11".repeat(32), contacts: [], cardNextTap: {}, pendingOps: [], history: [], ...over });
  await assert.rejects(encryptVaultBackup(payload(), "strong-test-passphrase-2026", 2_000_001), /2,000,000/);
  await assert.rejects(
    encryptVaultBackup(payload({ history: ["x".repeat(2 * 1024 * 1024)] }), "strong-test-passphrase-2026", 100_000),
    /more than the 2097152 B a restore accepts/,
  );
});

test("A backup that lacks something is neither written nor restored as if there were nothing", async () => {
  const passphrase = "strong-test-passphrase-2026";
  const complete = { seedHex: "11".repeat(32), contacts: [], cardNextTap: { [USDC_MINT]: 7 }, pendingOps: [], history: [] };
  const envelope = await encryptVaultBackup(complete, passphrase, 100_000);
  assert.deepEqual((await decryptVaultBackup(envelope, passphrase)).cardNextTap, { [USDC_MINT]: 7 });

  /** A file with this content, encrypted by something other than `encryptVaultBackup`. */
  const seal = async (content) => {
    const [salt, iv] = [envelope.saltBase64, envelope.ivBase64].map((text) => base64ToBytes(text));
    const secret = await crypto.subtle.importKey("raw", new TextEncoder().encode(passphrase), "PBKDF2", false, ["deriveKey"]);
    const key = await crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 100_000 }, secret, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
    const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: new TextEncoder().encode(envelope.format) }, key, new TextEncoder().encode(JSON.stringify(content)));
    return { ...envelope, ciphertextBase64: bytesToBase64(new Uint8Array(sealed)) };
  };
  const stored = { version: envelope.format, createdAtMs: 5, ...complete };
  assert.equal((await decryptVaultBackup(await seal(stored), passphrase)).createdAtMs, 5);
  for (const [part, damaged] of [["contacts", undefined], ["cardNextTap", undefined], ["cardNextTap", { [USDC_MINT]: "7" }], ["cardNextTap", [7]], ["pendingOps", {}], ["history", null], ["seedHex", "11"]]) {
    await assert.rejects(encryptVaultBackup({ ...complete, [part]: damaged }, passphrase, 100_000), new RegExp(`would lack ${part}.*Nothing was written`));
    await assert.rejects(decryptVaultBackup(await seal({ ...stored, [part]: damaged }), passphrase), new RegExp(`it lacks ${part}.*recover from the seed`));
  }
});

test("A V2 transaction paid by an ML-DSA-44 signer is tracked by the 2,420-byte signature it carries, whatever the RPC answers", async () => {
  const { signer } = generateMlDsa44Signer();
  const other = base58Encode(new Uint8Array(2_420).fill(7));
  const asked = [];
  let carried;
  const rpc = new SolanaRpcClient("https://rpc.example", {
    fetch: async (_url, init) => {
      const { method, params } = JSON.parse(init.body);
      let result;
      if (method === "getLatestBlockhash") result = { value: { blockhash: DEFAULT_PROGRAM_ID, lastValidBlockHeight: 1 } };
      else if (method === "sendTransaction") {
        carried = base58Encode(parseV2Transaction(base64ToBytes(params[0])).typedSignatures[0].rawSignature);
        result = other;
      } else {
        asked.push(params[0][0]);
        result = { value: [{ slot: 5, err: null, confirmationStatus: "confirmed" }] };
      }
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }));
    },
  });
  const sent = await rpc.sendAndConfirmV2({
    feePayer: signer,
    instructions: [buildSystemTransferIx({ from: signer.publicKey, to: DEFAULT_PROGRAM_ID, lamports: 1n })],
    config: { computeUnitLimit: 1_000 },
  });
  assert.equal(sent.slot, 5);
  assert.equal(sent.signature, carried);
  assert.deepEqual(asked, [sent.signature]);
  assert.deepEqual(await rpc.getSignatureOutcomes([sent.signature]), [{ outcome: "landed", slot: 5 }]);
});

test("Disclosure checks apply the minimum to every receipt of a bundle and name an RPC failure as one", async () => {
  const wallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(7));
  const receipt = createPaymentReceipt({ globalPos: 0, asset: WSOL, amount: 5n, ownerPk: wallet.ownerPk, rho: [1, 2, 3, 4, 5, 6, 7, 8] });
  const second = createPaymentReceipt({ globalPos: 1, asset: WSOL, amount: 4n, ownerPk: wallet.ownerPk, rho: [8, 7, 6, 5, 4, 3, 2, 1] });
  const page = new Uint8Array(LEAF_PAGE_SIZE);
  page.set(utf8(MAGIC.LEAF));
  new DataView(page.buffer).setUint16(16, 2, true);
  page.set(hexToBytes(receipt.commitmentHex), LEAF_PAGE_HDR);
  page.set(hexToBytes(second.commitmentHex), LEAF_PAGE_HDR + 32);
  const leafPage = leafPagePda(DEFAULT_PROGRAM_ID, 0, 0).address;
  const directory = stealthDirPda(DEFAULT_PROGRAM_ID, USDC_MINT).address;
  const accounts = new Map([[leafPage, { data: page, owner: DEFAULT_PROGRAM_ID }], mockAssetVault(WSOL_MINT), mockPoolConfig()]);
  const rpc = {
    async getAccountInfo(key) {
      if (key === directory) throw new Error("503 from the node");
      return accounts.get(key) ?? null;
    },
  };
  const bundle = createSelectiveDisclosureBundle({ label: "invoices", receipts: [receipt] });
  assert.equal((await verifyAudrenDisclosure(bundle, rpc, { expectedMinAmount: 5n })).ok, true);
  const short = await verifyAudrenDisclosure(bundle, rpc, { expectedMinAmount: 6n });
  assert.equal(short.ok, false);
  assert.match(short.reason, /below minimum/);
  const both = createSelectiveDisclosureBundle({ label: "invoices", receipts: [receipt, second] });
  assert.equal((await verifyAudrenDisclosure(both, rpc, { expectedMinAmount: 4n })).ok, true);
  assert.match((await verifyAudrenDisclosure(both, rpc, { expectedMinAmount: 5n })).reason, /below minimum/, "the second receipt pays 4");

  const unread = await verifyPaymentReceiptOnChain(receipt, rpc, { expectedRecipientAddress: USDC_MINT });
  assert.equal(unread.ok, false);
  assert.match(unread.recipientCheckError, /Could not look up the expected recipient: 503 from the node/);
  const nonsense = await verifyPaymentReceiptOnChain(receipt, rpc, { expectedRecipientAddress: "not an address" });
  assert.match(nonsense.recipientCheckError, /^This is not a Solana address or an Audren address/);
});

test("Card discovery lists a card only at the address its own fields derive", async () => {
  const seed = new Uint8Array(32).fill(0x37);
  const card = AudrenWallet.fromSeed(seed).deriveSpendingCard({
    cluster: "mainnet-beta", assetKind: ASSET_KIND.NATIVE_SOL, mintKey: SYSTEM_PROGRAM_ID, reclaimDest: USDC_MINT, inactivitySlots: 432_000n,
  });
  const own = mockCardAccount(card);
  const discover = async (account) =>
    (await discoverSpendingCards(seed, { getAccountInfo: async () => null, getProgramAccounts: async () => [account], getMinimumBalanceForRentExemption: async () => 2_895_360n })).active;
  const [found] = await discover(own);
  assert.deepEqual([found.address, found.cardNumber], [card.address, card.cardNumber]);
  assert.deepEqual(found.openSigner().root, card.root);
  assert.deepEqual(await discover({ ...own, pubkey: WSOL_MINT }), [], "an RPC cannot put another address in the card's place");
});

test("Card discovery says so when it could not read the rent", async () => {
  const res = await discoverSpendingCards(
    new Uint8Array(32).fill(0x37),
    {
      getAccountInfo: async () => null,
      getProgramAccounts: async () => [],
      getMinimumBalanceForRentExemption: async () => {
        throw new Error("503 from the node");
      },
    },
  );
  assert.match(res.warnings.join(), /rent could not be read \(503 from the node\)/);
});
