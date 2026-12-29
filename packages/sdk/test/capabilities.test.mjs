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
  LEAF_PAGE_HDR,
  LEAF_PAGE_SIZE,
  CARD_ACCOUNT_SIZE,
  MAGIC,
  SolanaRpcClient,
  ImtClient,
  U64_MAX,
  matchCardAccountToMasterSeed,
  precomputeCardNonceSeeds,
  PermissionGrantRejectedError,
  MAX_OPEN_REQUESTS_PER_GRANT,
  PermissionProofVerifier,
  RedundantForestClient,
  WalletPermissionController,
  buildAndSignV1Transaction,
  base58Encode,
  base64ToBytes,
  buildAndSignV2Transaction,
  buildSystemTransferIx,
  cardPda,
  computeCardConfigHash,
  computeForestSnapshotHash,
  computeGrossForToken2022Net,
  computeProofUploadPlan,
  computeToken2022TransferFee,
  createBearerClaimLink,
  createMlDsa44Signer,
  createPaymentReceipt,
  createSelectiveDisclosureBundle,
  decryptVaultBackup,
  deriveAssetId,
  describeAudrenError,
  digestToBytes,
  discoverSpendingCards,
  encryptVaultBackup,
  findNextUnusedCardNonce,
  formatTokenAmount,
  generateEd25519Signer,
  generateMlDsa44Signer,
  hashNullifier,
  hexToBytes,
  inspectBearerClaimLink,
  leafPagePda,
  parseV2Transaction,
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
  pubkeyBytes,
  planProofChunks,
  sealSelfBackupDeterministic,
  selectSpendableNotes,
  sha256Slices,
  stealthDirPda,
  u64le,
  utf8,
  verifyMode3ThresholdProof,
  verifyAudrenDisclosure,
  verifyPaymentReceipt,
  verifyPaymentReceiptOnChain,
  verifyV2Transaction,
} from "../dist/index.js";
import { AudrenWasmProver } from "../dist/prover-entry.js";
import { mockAssetVault, mockAssetVaults } from "./mock-ledger.mjs";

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
  const goldmanTerms = { mint: USDC_MINT, minAmount: 100_000_000_000n, recipient: "goldman.example", purpose: "Trading eligibility" };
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
  assert.equal(rejectCode(gOnce, { ...goldmanTerms, mint: WSOL_MINT }), "mint_mismatch");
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
  const shardSnap = { ...oldSnap, imtShards: [{ shardId: 1, nextIdx: 2, root: new Uint8Array(32).fill(9) }] };
  const histShard = { ...gOnce, snapshotKind: "historical", historicalSnapshot: shardSnap };
  assert.equal(rejectCode(histShard, { ...goldmanTerms, snapshotKind: "historical", historicalSnapshot: shardSnap }), "accepted");
  for (const other of [{ shardId: 257, nextIdx: 2 }, { shardId: 1, nextIdx: 2 + 2 ** 32 }]) {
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
  imt.insert(nf1);
  const sSpent = mkSnap(481_823_200n);
  const mode3Terms = {
    programId: DEFAULT_PROGRAM_ID,
    mint: USDC_MINT,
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
  assert.match(mode3(s0, { ...mode3Terms, mint: WSOL_MINT }).reason, /different asset/);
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
    mint: USDC_MINT,
    minAmount: 40_000_000_000n,
    validFromSec: T,
    validUntilSec: null,
    cadenceSec: DAY,
    maxUses: null,
    proofTtlSec: 60,
  });
  walletCtl.revokeGrant(gOng.grantId, T + 10);
  verifier.registerGrant(gOng, { mint: USDC_MINT, minAmount: 40_000_000_000n, recipient: "prime.example" });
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
  const validStealthWallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x5a));
  assert.equal(
    ixRegisterStealthDir({
      owner: edSigner.publicKey,
      ownerPk: validStealthWallet.ownerPk,
      xwingPk: validStealthWallet.xwingPk,
    }).data[0],
    IX_TAG.RegisterStealthDir,
  );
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
  assert.equal(ixCardSwap({ payer: edSigner.publicKey, cardPda: edSigner.publicKey, cardAta: edSigner.publicKey, dstAta: edSigner.publicKey, srcMint: WSOL_MINT, srcTokProg: SPL_TOKEN_PROGRAM_ID, dstMint: USDC_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID, routerProg: DEFAULT_PROGRAM_ID, routerAccs: [{ pubkey: edSigner.publicKey, isSigner: false, isWritable: false }], flags: 0, leafIdx: 0, maxIn: 100n, minOut: 90n, expirySlot: 1000n, proof: new Uint8Array(896), routerIxData: new Uint8Array([1]) }).data[0], IX_TAG.CardSwap);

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
  const raceTerms = { assetKind: ASSET_KIND.NATIVE_SOL, mintKey: new Uint8Array(32), reclaimDest: edSigner.publicKey, inactivitySlots: 1000n };
  const raceCard = raceWallet.deriveSpendingCard({ cardNonce: 0, ...raceTerms });
  const raceCardPda = raceCard.bindToCard(raceTerms);
  const [tapA, tapB] = await Promise.all([
    raceCard.signTapPersisted({
      cardPda: raceCardPda,
      recipient: edSigner.publicKey,
      relayer: edSigner.publicKey,
      amount: 10n,
      fee: 0n,
      flags: 2,
      expirySlot: 500n,
      persistNextTap: async () => { await new Promise((r) => setTimeout(r, 15)); },
    }),
    raceCard.signTapPersisted({
      cardPda: raceCardPda,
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

test("discoverPoolMints 288 B layout + RPC error propagation, strict comma rejection, and maxInputs: 1 swap note selection", async () => {
  const { ASSET_VAULT_SIZE, MAGIC, SolanaRpcClient, USDT_MINT_MAINNET, assetVaultPda, parseAssetVault, pubkeyBytes, base58Encode } = await import("../dist/index.js");

  // parseTokenAmount rejects commas: a European decimal comma ("0,01") is refused, never read as a thousands separator
  assert.throws(() => parseTokenAmount("0,01", 6), /commas are not allowed/i);
  assert.throws(() => parseTokenAmount("1,000.50", 6), /commas are not allowed/i);
  assert.equal(parseTokenAmount("0.01", 6), 10_000n);

  // selectSpendableNotes({ maxInputs: 1 }) picks smallest adequate single note without forcing consolidation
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

  // discoverPoolMints filters ASSET_VAULT_SIZE (288 B), matches parseAssetVault() on canonical AUDRVLT1, and propagates RPC errors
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

  const forgedVault = vaultBytes.slice();
  forgedVault.set(pubkeyBytes(USDT_MINT_MAINNET), 32);
  const wrongOwnerVault = vaultBytes.slice();
  wrongOwnerVault.set(pubkeyBytes(WSOL_MINT), 32);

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
          { pubkey: assetVaultPda(DEFAULT_PROGRAM_ID, 0, asset).address, account: { owner: DEFAULT_PROGRAM_ID, data: [Buffer.from(vaultBytes).toString("base64"), "base64"] } },
          // Same bytes at an address that is not this mint's vault PDA, and at the PDA but owned by another program: both ignored.
          { pubkey: base58Encode(new Uint8Array(32).fill(7)), account: { owner: DEFAULT_PROGRAM_ID, data: [Buffer.from(forgedVault).toString("base64"), "base64"] } },
          { pubkey: assetVaultPda(DEFAULT_PROGRAM_ID, 0, deriveAssetId(WSOL_MINT)).address, account: { owner: SPL_TOKEN_PROGRAM_ID, data: [Buffer.from(wrongOwnerVault).toString("base64"), "base64"] } },
        ],
      }),
      { status: 200 },
    );
  });
  const found = await okRpc.discoverPoolMints(DEFAULT_PROGRAM_ID, [], 0);
  assert.equal(seenDataSize, 288);
  assert.equal(found.poolAccounts.length, 1);
  assert.ok(!found.mints.includes(USDT_MINT_MAINNET));
  assert.equal(found.poolAccounts[0].mint, USDC_MINT);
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
    pubAsset: deriveAssetId(USDC_MINT),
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
  const dummyAsset = deriveAssetId(USDC_MINT);
  const z32 = new Uint8Array(32);

  // Both frozen DeFi entry points require SUITE_1IN_UNION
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
  const goodInfo = { protocol: "audren-gateway/v1", protocolVersion: 1, cluster: "devnet", programId: DEFAULT_PROGRAM_ID, epoch: 0, maspPoolPda: DEFAULT_PROGRAM_ID, poolConfigPda: DEFAULT_PROGRAM_ID, feePayer: DEFAULT_PROGRAM_ID, supportedMints: [USDC_MINT], nextSeq: 0, zeroIndexerGma: true };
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
  // A closed card takes no more taps and no longer says which ones landed.
  const closed = await tapAt("closed", { validUntilSlot: 800 });
  assert.deepEqual([closed.status, closed.settledBy, /closed/.test(closed.errorMessage)], ["outcome_unknown", "chain", true]);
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

  // Links that were created but never funded leave a run of unused indices; a funded one behind it is still found.
  const lone = createSenderBearerClaimLink(masterSeed, 60, SYSTEM_PROGRAM_ID, mainScope);
  const loneMemo = sealBearerFundingMemo(lone.wallet, 7n, solAsset, new Uint8Array(12).fill(3));
  const sparse = { epoch: 0, leaves: [loneMemo.cm], memos: [{ globalPos: 0, flags: MEMO_FLAG.DEPOSIT_SB, viewTag: loneMemo.viewTag, payload: loneMemo.backup55 }], mails: [] };
  assert.deepEqual(scanSenderBearerLinks(masterSeed, sparse, { cluster: "mainnet-beta" }).links.map((l) => l.linkIndex), [60n]);
  assert.equal(scanSenderBearerLinks(masterSeed, sparse, { cluster: "mainnet-beta", gapLimit: 5 }).links.length, 0);
  assert.equal(scanSenderBearerLinks(masterSeed, sparse, { cluster: "mainnet-beta", gapLimit: 5, minNextIndex: 58 }).links.length, 1, "indices known to be handed out are no gap");

  // Truncated pagination signal when maxScan hits before gapLimit
  const paged = scanSenderBearerLinks(masterSeed, ledger, { cluster: "mainnet-beta", maxScan: 2, gapLimit: 5 });
  assert.equal(paged.truncated, true);
  assert.equal(paged.nextUnusedIndex, 2n);

  // 4. Multi-TX SelectiveDisclosureBundle (`audren-disclosure-bundle/v1`)
  const r0 = createPaymentReceipt({ globalPos: 0, mint: SYSTEM_PROGRAM_ID, amount: 200_000_000n, ownerPk: l0.wallet.ownerPk, rho: m0.rho });
  const r1 = createPaymentReceipt({ globalPos: 1, mint: USDC_MINT, amount: 50_000_000n, ownerPk: l1.wallet.ownerPk, rho: m1.rho });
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

  // 7136 error guidance covers both validUntilSlot and Heavy-DeFi Ticket expiry
  const { describeAudrenError } = await import("../dist/index.js");
  assert.match(describeAudrenError(7136), /validUntilSlot/i);
});

test("Unified portfolio recovery: 4-hash Card discovery, fast cold reclaim, Open DeFi Escrows, Outgoing Contact Channels, and verified Gateway ledger pages", async () => {
  const {
    ACTIVE_SLOTS,
    ASSET_KIND,
    ASSET_VAULT_SIZE,
    AudrenLedgerState,
    AudrenWallet,
    findNullifiersOnChain,
    findLeafCommitmentsOnChain,
    StaleLedgerSnapshotError,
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
    CONTACT_CHANNEL_INDICES,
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
  const onChain = {
    cardId: cardFull.cardId,
    wotsRoot: cardFull.root,
    recoveryRoot: cardFull.recoveryRoot,
    configHash: cfgHash,
    assetKind: ASSET_KIND.SPL_TOKEN,
    mintKey: jupMint,
    reclaimDest: customColdReclaim,
    inactivitySlots: 864_000n,
  };
  const matched = matchCardAccountToMasterSeed(seed, onChain);
  assert.ok(matched);
  assert.equal(matched.displayCardNonce, 2);
  assert.equal(matched.effectiveCardNonce, 2);
  assert.equal(matchCardAccountToMasterSeed(new Uint8Array(32).fill(0x11), onChain), null);
  for (const field of ["recoveryRoot", "configHash", "wotsRoot"]) {
    const tampered = onChain[field].slice();
    tampered[0] ^= 0xff;
    assert.equal(matchCardAccountToMasterSeed(seed, { ...onChain, [field]: tampered }), null, `tampered ${field}`);
  }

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
    mp[off] = 0;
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
  const rawSolVault = makeVaultRaw(deriveAssetId(SYSTEM_PROGRAM_ID), ASSET_KIND.NATIVE_SOL, 9, SYSTEM_PROGRAM_ID);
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
    [assetVaultPda(DEFAULT_PROGRAM_ID, 0, deriveAssetId(SYSTEM_PROGRAM_ID)).address, { data: rawSolVault, owner: DEFAULT_PROGRAM_ID, lamports: 5_000_000n }],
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

  // A gateway cannot choose the program or epoch the wallet verifies against.
  await assert.rejects(
    syncLedgerFromGateway(
      { async ledgerPages() { return { ...(await mockGateway.ledgerPages()), programId: SPL_TOKEN_PROGRAM_ID }; } },
      { rpc: mockRpc, verifyTouchedShards: false },
    ),
    /different program/,
  );
  await assert.rejects(
    syncLedgerFromGateway(
      { async ledgerPages() { return { ...(await mockGateway.ledgerPages()), epoch: 3 }; } },
      { rpc: mockRpc, verifyTouchedShards: false },
    ),
    /epoch mismatch/i,
  );
  // A snapshot behind what this wallet already saw is refused as stale, from either source.
  const seenFloors = (await AudrenLedgerState.syncFromRpc(mockRpc, { verifyTouchedShards: false })).floors();
  assert.deepEqual(seenFloors, { epoch: 0, minNextSeq: 6, minNfCount: 1, minActiveMemoPage: 0, minActiveCtPage: 0 });
  const behind = (patch) => ({ ...seenFloors, ...patch });
  await assert.rejects(syncLedgerFromGateway(mockGateway, { rpc: mockRpc, verifyTouchedShards: false, floors: behind({ minNextSeq: 7 }) }), /Stale ledger snapshot/);
  await assert.rejects(
    AudrenLedgerState.syncFromRpc(mockRpc, { verifyTouchedShards: false, floors: behind({ minNextSeq: 7 }) }),
    (e) => e instanceof StaleLedgerSnapshotError && e.counter === "nextSeq" && e.seen === 6 && e.floor === 7,
  );
  await assert.rejects(
    syncLedgerFromGateway(mockGateway, { rpc: mockRpc, verifyTouchedShards: false, floors: behind({ minNfCount: 2 }) }),
    (e) => e instanceof StaleLedgerSnapshotError && e.counter === "nfCount",
  );
  // An older PoolConfig would hide every later memo or mail page: its page pointers have floors too.
  await assert.rejects(AudrenLedgerState.syncFromRpc(mockRpc, { verifyTouchedShards: false, floors: behind({ minActiveMemoPage: 1 }) }), (e) => e instanceof StaleLedgerSnapshotError && e.counter === "activeMemoPage");
  await assert.rejects(AudrenLedgerState.syncFromRpc(mockRpc, { verifyTouchedShards: false, floors: behind({ minActiveCtPage: 3 }) }), (e) => e instanceof StaleLedgerSnapshotError && e.counter === "activeCtPage");
  assert.equal((await syncLedgerFromGateway(mockGateway, { rpc: mockRpc, verifyTouchedShards: false, floors: seenFloors })).leaves.length, 6);
  // Floors recorded for another epoch say nothing about this one: a new epoch starts from zero.
  assert.equal((await AudrenLedgerState.syncFromRpc(mockRpc, { verifyTouchedShards: false, floors: { epoch: 1, minNextSeq: 1_000_000, minNfCount: 1_000_000, minActiveMemoPage: 9, minActiveCtPage: 9 } })).leaves.length, 6);
  await assert.rejects(AudrenLedgerState.syncFromRpc(mockRpc, { verifyTouchedShards: false, floors: behind({ minNextSeq: -1 }) }), RangeError);
  // The accounts at the requested epoch's addresses must say they belong to that epoch.
  const epochOneAddrs = new Map([
    [maspPoolPda(DEFAULT_PROGRAM_ID, 1).address, accounts.get(maspPoolPda(DEFAULT_PROGRAM_ID, 0).address)],
    [poolConfigPda(DEFAULT_PROGRAM_ID, 1).address, accounts.get(poolConfigPda(DEFAULT_PROGRAM_ID, 0).address)],
  ]);
  const wrongEpochRpc = { getAccountInfo: async (k) => epochOneAddrs.get(k) ?? null, getMultipleAccountsRich: async (ks) => ks.map((k) => epochOneAddrs.get(k) ?? null) };
  await assert.rejects(AudrenLedgerState.syncFromRpc(wrongEpochRpc, { epoch: 1, verifyTouchedShards: false }), /report a different epoch/);
  // A ledger is read in several calls. When a deposit lands between them the pieces disagree; the sync
  // reads again instead of failing, but only when the pool really moved.
  const leafPageAddr = leafPagePda(DEFAULT_PROGRAM_ID, 0, 0).address;
  const poolAddr = maspPoolPda(DEFAULT_PROGRAM_ID, 0).address;
  const tornOnce = (poolMoves) => {
    let leafReads = 0;
    let poolReads = 0;
    const torn = (k, a) => {
      if (k === leafPageAddr && leafReads++ === 0) {
        const d = a.data.slice();
        new DataView(d.buffer).setUint16(16, new DataView(d.buffer).getUint16(16, true) - 1, true);
        return { ...a, data: d };
      }
      if (k === poolAddr && poolReads++ === 1 && poolMoves) {
        const d = a.data.slice();
        d[d.length - 1] ^= 1;
        return { ...a, data: d };
      }
      return a;
    };
    return {
      ...mockRpc,
      getAccountInfo: async (k) => torn(k, accounts.get(k) ?? null),
      getMultipleAccounts: async (ks) => ks.map((k) => torn(k, accounts.get(k) ?? null)?.data ?? null),
      getMultipleAccountsRich: async (ks) => ks.map((k) => torn(k, accounts.get(k) ?? null)),
    };
  };
  assert.equal((await AudrenLedgerState.syncFromRpc(tornOnce(true), { verifyTouchedShards: false })).leaves.length, 6);
  await assert.rejects(AudrenLedgerState.syncFromRpc(tornOnce(false), { verifyTouchedShards: false }), /Leaf count/);
  await assert.rejects(AudrenLedgerState.syncFromRpc(tornOnce(true), { verifyTouchedShards: false, maxAttempts: 1 }), /Leaf count/);
  // The page budget is fixed before any page is derived or fetched.
  await assert.rejects(AudrenLedgerState.syncFromRpc(mockRpc, { verifyTouchedShards: false, maxPages: 1 }), /above this sync's budget/);

  // Memo pages: an entry pointing past the pool, or a non-full page below the active one, is an inconsistent snapshot.
  const gmaParts = { poolData: poolRaw, cfgData: cfgRaw, leafPages: [lp], nfPages: [nfp], memoPages: [mp], ctPages: [ctp] };
  assert.equal(AudrenLedgerState.fromGmaVerified(gmaParts).leaves.length, 6);
  const mpPastEnd = mp.slice();
  new DataView(mpPastEnd.buffer).setUint32(COMPACT_MEMO_HDR + 1, 6, true);
  assert.throws(() => AudrenLedgerState.fromGmaVerified({ ...gmaParts, memoPages: [mpPastEnd] }), /points past MaspPool.nextSeq/);
  const cfgNextMemoPage = cfgRaw.slice();
  new DataView(cfgNextMemoPage.buffer).setUint32(160, 1, true);
  assert.throws(
    () => AudrenLedgerState.fromGmaVerified({ ...gmaParts, cfgData: cfgNextMemoPage, memoPages: [mp, null] }),
    /Non-full interior CompactMemoPage #0/,
  );
  // A full active page means the PoolConfig is older than the page: later pages would be silently missing.
  const mpFull = mp.slice();
  new DataView(mpFull.buffer).setUint16(16, 128, true);
  for (let k = 0; k < 128; k++) new DataView(mpFull.buffer).setUint32(COMPACT_MEMO_HDR + k * ((mpFull.length - COMPACT_MEMO_HDR) / 128) + 1, 0, true);
  assert.throws(() => AudrenLedgerState.fromGmaVerified({ ...gmaParts, memoPages: [mpFull] }), /Active CompactMemoPage #0 is full/);
  const cfgNextCtPage = cfgRaw.slice();
  new DataView(cfgNextCtPage.buffer).setUint32(164, 1, true);
  assert.throws(
    () => AudrenLedgerState.fromGmaVerified({ ...gmaParts, cfgData: cfgNextCtPage, ctPages: [ctp, null] }),
    /Non-full interior CiphertextPage #0/,
  );

  // Settlement evidence: a tail read of NullifierPages says whether a nullifier landed since a reference count.
  const onChainNf = nfp.slice(NF_PAGE_HDR, NF_PAGE_HDR + 32);
  const absentNf = new Uint8Array(32).fill(0xee);
  assert.deepEqual(await findNullifiersOnChain(mockRpc, [onChainNf, absentNf], { sinceNfCount: 0 }), { spent: [true, false], nfCount: 1, asOfSlot: undefined });
  // Nothing was appended since nfCount = 1, so a nullifier written before that point is not reported as newly landed.
  assert.deepEqual(await findNullifiersOnChain(mockRpc, [onChainNf], { sinceNfCount: 1 }), { spent: [false], nfCount: 1, asOfSlot: undefined });
  await assert.rejects(findNullifiersOnChain(mockRpc, [new Uint8Array(31)], { sinceNfCount: 0 }), RangeError);
  // The same tail read for note commitments tells this spend from any other spend of the same note.
  const leafBytes = (i) => lp.slice(LEAF_PAGE_HDR + i * 32, LEAF_PAGE_HDR + (i + 1) * 32);
  const absentCm = new Uint8Array(32).fill(0x77);
  assert.deepEqual(await findLeafCommitmentsOnChain(mockRpc, [leafBytes(5), leafBytes(0), absentCm], { sinceNextSeq: 0 }), { found: [true, true, false], nextSeq: 6, asOfSlot: undefined });
  // Only leaves appended since the reference point count: leaf 0 existed before nextSeq = 3.
  assert.deepEqual((await findLeafCommitmentsOnChain(mockRpc, [leafBytes(5), leafBytes(0)], { sinceNextSeq: 3 })).found, [true, false]);
  assert.deepEqual((await findLeafCommitmentsOnChain(mockRpc, [leafBytes(5)], { sinceNextSeq: 6 })).found, [false]);
  await assert.rejects(findLeafCommitmentsOnChain(mockRpc, [absentCm], { sinceNextSeq: 7 }), /older than the reference point/);
  await assert.rejects(findLeafCommitmentsOnChain(mockRpc, [new Uint8Array(31)], { sinceNextSeq: 0 }), RangeError);
  // The answer carries the slot it describes: the LOWEST context slot of the reads, which is what an
  // expiry decision must be compared against. A node behind `minContextSlot` is refused.
  const nfPageAddr = nfPagePda(DEFAULT_PROGRAM_ID, 0, 0).address;
  const ctxRpc = (slotFor, patch = (_k, a) => a) => ({
    ...mockRpc,
    async getMultipleAccountsWithContext(keys, _c, o) {
      const slot = slotFor(keys);
      if (o?.minContextSlot !== undefined && slot < o.minContextSlot) throw new Error("Minimum context slot has not been reached");
      return { slot, accounts: keys.map((k) => patch(k, accounts.get(k) ?? null)) };
    },
  });
  const pageBehind = ctxRpc((keys) => (keys[0] === nfPageAddr ? 700 : 900));
  assert.deepEqual(await findNullifiersOnChain(pageBehind, [onChainNf, absentNf], { sinceNfCount: 0 }), { spent: [true, false], nfCount: 1, asOfSlot: 700 });
  await assert.rejects(findNullifiersOnChain(pageBehind, [absentNf], { sinceNfCount: 0, minContextSlot: 800 }), /Minimum context slot/);
  await assert.rejects(findNullifiersOnChain(mockRpc, [absentNf], { sinceNfCount: 0, minContextSlot: 800 }), /getMultipleAccountsWithContext/);
  // An RPC that answers from before the reference point cannot say whether the spend landed.
  await assert.rejects(findNullifiersOnChain(mockRpc, [absentNf], { sinceNfCount: 2 }), /older than the reference point/);
  // A page read after the pool may already hold more entries (spends landed in between): they are scanned too.
  const laterNf = new Uint8Array(32).fill(0x5a);
  const pageAhead = ctxRpc(
    () => 900,
    (k, a) => {
      if (k !== nfPageAddr) return a;
      const d = a.data.slice();
      d.set(laterNf, NF_PAGE_HDR + 32);
      new DataView(d.buffer).setUint16(16, 2, true);
      return { ...a, data: d };
    },
  );
  assert.deepEqual((await findNullifiersOnChain(pageAhead, [laterNf], { sinceNfCount: 0 })).spent, [true]);
  // A page holding FEWER entries than the pool reported is an older view and is refused.
  const pageStale = ctxRpc(
    () => 900,
    (k, a) => {
      if (k !== nfPageAddr) return a;
      const d = a.data.slice();
      new DataView(d.buffer).setUint16(16, 0, true);
      return { ...a, data: d };
    },
  );
  await assert.rejects(findNullifiersOnChain(pageStale, [absentNf], { sinceNfCount: 0 }), /older than MaspPool.nfCount/);
  const leafStale = ctxRpc(
    () => 900,
    (k, a) => {
      if (k !== leafPagePda(DEFAULT_PROGRAM_ID, 0, 0).address) return a;
      const d = a.data.slice();
      new DataView(d.buffer).setUint16(16, 5, true);
      return { ...a, data: d };
    },
  );
  await assert.rejects(findLeafCommitmentsOnChain(leafStale, [absentCm], { sinceNextSeq: 0 }), /older than MaspPool.nextSeq/);
  assert.equal((await findLeafCommitmentsOnChain(ctxRpc(() => 812), [leafBytes(5)], { sinceNextSeq: 0, minContextSlot: 800 })).asOfSlot, 812);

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
  assert.deepEqual(portfolio.cards.searchedDisplayNonces, { start: 0, count: 256 });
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

  // 5. An RPC that fails getProgramAccounts cannot make the wallet reveal its card addresses: by default
  //    discovery is skipped, and not one card address is requested.
  const lookedUp = [];
  const gmaOnlyRpc = {
    ...mockRpc,
    async getProgramAccounts() {
      throw new Error("getProgramAccounts disabled");
    },
    async getAccountInfo(pk, c) {
      lookedUp.push(pk);
      return mockRpc.getAccountInfo(pk, c);
    },
    async getMultipleAccounts(pks, c) {
      lookedUp.push(...pks);
      return mockRpc.getMultipleAccounts ? mockRpc.getMultipleAccounts(pks, c) : Promise.all(pks.map(async (k) => (await mockRpc.getAccountInfo(k, c))?.data ?? null));
    },
    async getMultipleAccountsRich(pks, c) {
      lookedUp.push(...pks);
      return mockRpc.getMultipleAccountsRich ? mockRpc.getMultipleAccountsRich(pks, c) : Promise.all(pks.map((k) => mockRpc.getAccountInfo(k, c)));
    },
  };
  const forcedFallback = await discoverSpendingCards(seed, gmaOnlyRpc, {
    cluster: "mainnet-beta",
    ownerPubkey,
    assets: [{ mint: WSOL_MINT, isNativeSol: true }],
    inactivitySlotsCandidates: [432_000n],
  });
  assert.equal(forcedFallback.method, "skipped");
  assert.deepEqual(lookedUp, []);
  assert.match(forcedFallback.warnings.join(" "), /mode: "gma"/);

  // Explicit opt-in to per-address lookup — and strict Native SOL vs SPL WSOL separation!
  const gmaCards = await discoverSpendingCards(seed, gmaOnlyRpc, {
    cluster: "mainnet-beta",
    mode: "gma",
    ownerPubkey,
    assets: [{ mint: WSOL_MINT, isNativeSol: true }],
    inactivitySlotsCandidates: [432_000n],
    gmaGapLimit: 1,
  });
  assert.ok(lookedUp.length > 0);
  assert.equal(gmaCards.method, "gma");
  assert.equal(gmaCards.closed.length, 1);
  assert.equal(gmaCards.closed[0].displayCardNonce, 0);
  assert.ok(gmaCards.warnings.length >= 1);

  // Explicitly passing isNativeSol: false for WSOL_MINT MUST NOT misclassify as Native SOL (must NOT match solCard0Addr!)
  const wsolOnlyCards = await discoverSpendingCards(seed, gmaOnlyRpc, {
    cluster: "mainnet-beta",
    mode: "gma",
    ownerPubkey,
    assets: [{ mint: WSOL_MINT, isNativeSol: false }],
    inactivitySlotsCandidates: [432_000n],
    gmaGapLimit: 1,
  });
  assert.equal(wsolOnlyCards.method, "gma");
  assert.equal(wsolOnlyCards.closed.length, 0);
  assert.equal(wsolOnlyCards.active.length, 0);

  // 6. Seed-recoverable Outgoing Contact Channel recovery (including firstContactNote + out-of-order lower-epoch memos + minChannelIndes guard!)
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

  // The search covers every index a sender may use, so a channel after a gap, up to the last index, is found.
  const lastIndex = CONTACT_CHANNEL_INDICES - 1;
  const far = sendStealthXwingSeedRecoverable(seed, bob.ownerPk, bob.xwingPk, 7n, usdcAsset, gwLedger, {
    cluster: "mainnet-beta",
    channelIndex: lastIndex,
  });
  const farLedger = {
    epoch: gwLedger.epoch,
    leaves: [...gwLedger.leaves, far.cm],
    mails: [...gwLedger.mails, { globalPos: gwLedger.leaves.length, mail: far.mail1166 }],
    memos: gwLedger.memos,
  };
  const farChannel = recoverOutgoingContactChannel(seed, bob.ownerPk, bob.xwingPk, farLedger, { cluster: "mainnet-beta" });
  assert.equal(farChannel?.channelIndex, lastIndex);
  assert.equal(farChannel?.firstContactNote?.amount, 7n);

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
    /is below 1, the first index that is neither on-chain/,
  );
  // An index the sender already handed out (floor 2 = indices 0 and 1 used) fails closed when pinned, and is skipped when auto-selected.
  assert.throws(
    () =>
      sendStealthXwingSeedRecoverable(seed, bob.ownerPk, bob.xwingPk, 999n, usdcAsset, gwLedger, {
        cluster: "mainnet-beta",
        channelIndex: 1,
        minChannelIndex: 2,
      }),
    /channelIndex 1 is below 2,/,
  );
  const nextChMail = sendStealthXwingSeedRecoverable(seed, bob.ownerPk, bob.xwingPk, 999n, usdcAsset, gwLedger, {
    cluster: "mainnet-beta",
    minChannelIndex: 2,
  });
  assert.equal(nextChMail.channelIndex, 2);
  const pinned5 = sendStealthXwingSeedRecoverable(seed, bob.ownerPk, bob.xwingPk, 999n, usdcAsset, gwLedger, { cluster: "mainnet-beta", channelIndex: 5, minChannelIndex: 2 });
  assert.equal(pinned5.channelIndex, 5);
  // With indices 0 and 5 on chain the next one is 6: neither the automatic nor the pinned path fills the gap 1..4.
  const gapLedger = { ...gwLedger, mails: [...gwLedger.mails, { mail: pinned5.mail1166 }] };
  assert.equal(sendStealthXwingSeedRecoverable(seed, bob.ownerPk, bob.xwingPk, 999n, usdcAsset, gapLedger, { cluster: "mainnet-beta" }).channelIndex, 6);
  assert.throws(
    () => sendStealthXwingSeedRecoverable(seed, bob.ownerPk, bob.xwingPk, 999n, usdcAsset, gapLedger, { cluster: "mainnet-beta", channelIndex: 3 }),
    /below 6/,
  );
  // 7. AudrenSwapRouter.fetchJupiterSwapRoute safe useSharedAccounts default (false unless both token programs are classic SPL!)
  const seenSharedFlags = [];
  const mockSwapFetch = async (url, init) => {
    if (String(url).includes("/quote?")) {
      return new Response(JSON.stringify({ outAmount: "1000", otherAmountThreshold: "995" }), { status: 200 });
    }
    const body = JSON.parse(init.body);
    seenSharedFlags.push(body.useSharedAccounts);
    return new Response(
      JSON.stringify({
        swapInstruction: {
          programId: "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4",
          accounts: [{ pubkey: ownerPubkey, isSigner: true, isWritable: false }],
          data: bytesToBase64(new Uint8Array([1])),
        },
      }),
      { status: 200 },
    );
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

test("Disclosure verification and recovery: custom-program forgery, fake Token-2022 USDC spoof, missing decimals/12-dec/WSOL, mixed-case/canonical audtx1, and 68+ rotation ContactChannel recovery", async () => {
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
  const attackerAccounts = new Map([
    [fakePageAddr, { data: fakePage, owner: attackerPid, lamports: 1n }],
    mockAssetVault(USDC_MINT, { programId: attackerPid }),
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

  // 2. Unverified mints, missing RPC mint decimals (NEVER guess 6!), 12-decimal full precision, Native SOL vs WSOL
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

  const realAccounts = new Map([
    [realPageAddr, { data: realPage, owner: DEFAULT_PROGRAM_ID, lamports: 1n }],
    ...[customMint, dec12Mint, SYSTEM_PROGRAM_ID, WSOL_MINT].map((mint) => mockAssetVault(mint)),
  ]);
  const metaRpc = {
    async getAccountInfo(addr) {
      if (addr === dec12Mint) return { data: dec12MintAcc, owner: SPL_TOKEN_PROGRAM_ID, lamports: 1n };
      if (addr === customMint) throw new Error("RPC timeout");
      return realAccounts.get(addr) ?? null;
    },
    getMultipleAccountsRich: async (addrs) => addrs.map((a) => realAccounts.get(a) ?? null),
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

  // 4. ContactChannel recovery across 68 sequential rotations (> 64!) AND out-of-order (1 before 0)!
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
  const mockAccounts = new Map([[lpAddr, { data: leafPage0, owner: DEFAULT_PROGRAM_ID, lamports: 1n }], mockAssetVault(SYSTEM_PROGRAM_ID)]);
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

test("gMA card discovery across nonce gaps & computeProofUploadPlan <= 10,192 B cap", async () => {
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

  // 1. Active SOL Card at nonce 2 (with nonces 0 & 1 empty) MUST be discovered in default gMA fallback window!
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
    mode: "gma",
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
    mode: "gma",
    ownerPubkey: ownerPk,
    assets: [{ mint: WSOL_MINT, isNativeSol: true }],
    inactivitySlotsCandidates: [432_000n],
    maxNonce: 4,
    gmaGapLimit: 2,
  });
  assert.equal(foundEarly.active.length, 0);
  assert.equal(foundEarly.searchedDisplayNonces.count, 2, "Early stop must report actual searched count");
  assert.ok(foundEarly.warnings.some((w) => w.includes("stopped early")));

  // 2. computeProofUploadPlan caps chunkMax at <= 10,192 B (program 10,240 B limit - 48 B header)
  const plan12k = computeProofUploadPlan({
    totalBytes: 22_000,
    kind: "spend",
    maxTxSize: SOLANA_TX_SIZE_12KB,
  });
  assert.equal(plan12k.chunkMax, 10_192);

  // 3. computeProofUploadPlan advertised max chunks MUST compile strictly <= maxTxSize with priorityFeeLamports!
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

  // 4. relayCard rejects instructionBase64 without non-empty accounts[] AND simultaneous serializedTxBase64 + instructionBase64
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
  const receipt = createPaymentReceipt({ cluster: "devnet", epoch: 0, globalPos: 0, ownerPk: wallet.ownerPk, rho: wallet.ownerPk, amount: 5n, mint: SYSTEM_PROGRAM_ID });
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
  imt.insert(nf(7, 1));
  assert.equal(imt.isShardOpen(7), true);
  assert.equal(imt.countNewShards([nf(7, 2)]), 0);
  assert.equal(imt.countNewShards([nf(7, 2), nf(9, 2)]), 1);
  assert.equal(imt.countNewShards([nf(9, 1), nf(9, 2)]), 1, "two notes of one shard open it once");
  assert.equal(imt.countNewShards([nf(0, 1), nf(255, 2)]), 2);
  assert.equal(imt.countNewShards([]), 0);
});

test("hexToBytes and u64le reject input they would otherwise turn into other bytes", () => {
  assert.deepEqual(hexToBytes("00fFa1"), new Uint8Array([0, 255, 161]));
  for (const bad of ["zz", "0x", "1 ", "-1", "abc"]) assert.throws(() => hexToBytes(bad), /hex/i, JSON.stringify(bad));
  assert.deepEqual(u64le(2n ** 64n - 1n), new Uint8Array(8).fill(255));
  for (const bad of [-1n, 2n ** 64n]) assert.throws(() => u64le(bad), RangeError);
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
  const receipt = createPaymentReceipt({ globalPos: 0, mint: WSOL_MINT, amount: 5n, ownerPk: wallet.ownerPk, rho: [1, 2, 3, 4, 5, 6, 7, 8] });
  const second = createPaymentReceipt({ globalPos: 1, mint: WSOL_MINT, amount: 4n, ownerPk: wallet.ownerPk, rho: [8, 7, 6, 5, 4, 3, 2, 1] });
  const page = new Uint8Array(LEAF_PAGE_SIZE);
  page.set(utf8(MAGIC.LEAF));
  new DataView(page.buffer).setUint16(16, 2, true);
  page.set(hexToBytes(receipt.commitmentHex), LEAF_PAGE_HDR);
  page.set(hexToBytes(second.commitmentHex), LEAF_PAGE_HDR + 32);
  const leafPage = leafPagePda(DEFAULT_PROGRAM_ID, 0, 0).address;
  const directory = stealthDirPda(DEFAULT_PROGRAM_ID, USDC_MINT).address;
  const accounts = new Map([[leafPage, { data: page, owner: DEFAULT_PROGRAM_ID }], mockAssetVault(WSOL_MINT)]);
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
  assert.match(unread.recipientCheckError, /Could not read .*503 from the node/);
  const nonsense = await verifyPaymentReceiptOnChain(receipt, rpc, { expectedRecipientAddress: "not an address" });
  assert.match(nonsense.recipientCheckError, /^Expected recipient must be/);
});

test("findNextUnusedCardNonce does not offer a card address whose account it cannot read", async () => {
  const rpc = { getAccountInfo: async () => ({ data: new Uint8Array(3), owner: DEFAULT_PROGRAM_ID }) };
  await assert.rejects(
    findNextUnusedCardNonce(new Uint8Array(32).fill(7), rpc, {
      assetKind: ASSET_KIND.NATIVE_SOL,
      mintKey: new Uint8Array(32),
      reclaimDest: DEFAULT_PROGRAM_ID,
      inactivitySlots: 432_000n,
    }),
  );
});

test("Card discovery lists a card only at the address its parameters derive, and opens only this wallet's signing key", async () => {
  const seed = new Uint8Array(32).fill(0x37);
  const params = { assetKind: ASSET_KIND.NATIVE_SOL, mintKey: new Uint8Array(32), reclaimDest: USDC_MINT, inactivitySlots: 432_000n };
  const card = AudrenWallet.fromSeed(seed).deriveSpendingCard({ cardNonce: 0, ...params });
  const account = (wotsRoot, change = {}) => {
    const configHash = computeCardConfigHash({ ...params, wotsRoot, recoveryRoot: card.recoveryRoot });
    const data = new Uint8Array(CARD_ACCOUNT_SIZE);
    data.set(utf8(MAGIC.CARD), 0);
    data.set(card.cardId, 8);
    data.set(wotsRoot, 40);
    data[72] = params.assetKind;
    data[73] = 9;
    data.set(card.recoveryRoot, 144);
    data.set(pubkeyBytes(params.reclaimDest), 176);
    data.set(u64le(params.inactivitySlots), 208);
    data.set(configHash, 256);
    return { pubkey: cardPda(DEFAULT_PROGRAM_ID, card.cardId, configHash).address, lamports: 10_000_000n, owner: DEFAULT_PROGRAM_ID, data, ...change };
  };
  const discover = async (...accounts) =>
    (
      await discoverSpendingCards(
        seed,
        { getAccountInfo: async () => null, getProgramAccounts: async () => accounts, getMinimumBalanceForRentExemption: async () => 2_895_360n },
        { maxNonce: 2 },
      )
    ).active;

  const own = account(card.root);
  const [found] = await discover(own);
  assert.equal(found.address, own.pubkey);
  assert.deepEqual(found.openSigner().root, card.root);
  assert.deepEqual(await discover({ ...own, pubkey: WSOL_MINT }), [], "an RPC cannot put another address in the card's place");

  // A list of card seeds computed for another wallet matches nothing of that wallet's for this one.
  const stranger = new Uint8Array(32).fill(0x38);
  const theirs = precomputeCardNonceSeeds(seed, { maxNonce: 2 });
  assert.equal(matchCardAccountToMasterSeed(seed, found.cardAccount, { precomputedSeeds: theirs }).effectiveCardNonce, 0);
  assert.equal(matchCardAccountToMasterSeed(stranger, found.cardAccount, { precomputedSeeds: theirs }), null);

  // cardId and recoveryRoot are public, so someone else can create a card with them and a signing key of their own.
  const [lookAlike] = await discover(account(new Uint8Array(32).fill(9)));
  assert.throws(() => lookAlike.openSigner(), /not this wallet's/);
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
    { maxNonce: 1 },
  );
  assert.match(res.warnings.join(), /rent could not be read \(503 from the node\)/);
});
