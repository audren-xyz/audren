import assert from "node:assert/strict";
import test from "node:test";
import {
  ASSET_KIND,
  CARD_FLAGS,
  DEFAULT_PROGRAM_ID,
  PAUSE_STATE,
  SOLANA_TX_V1_MAX_SIZE,
  SPL_TOKEN_PROGRAM_ID,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  USDC_MINT,
  WSOL_MINT,
  compileV1Message,
  createBearerClaimLink,
  deriveAssetId,
  deriveNativeSolAssetId,
  generateEd25519Signer,
  ixCardPay,
  ixCardReclaim,
  ixFinishResumableSpend,
  ixOpenDefiEscrow,
  ixSpendMasp,
  ixStartResumableSpend,
  ixWriteProofChunk,
  planProofChunks,
  proofBufPda,
  serializeV1Transaction,
  zeroDigest,
} from "@audren-xyz/sdk";
import {
  computeDirectSelfPayFundingLamports,
  computeMaxSpendableWithFee,
  lamportsPerByteFromRent1024,
  planScopedBackupContactsRestore,
  resolveSpendFeeQuote,
  resolveWithdrawalPlan,
  verifySendFeeConfirmation,
} from "../dist/test-lib/withdrawal-plan.js";
import { DIRECT_BURNER_QUIET_MS, canAutoClearOnSync } from "../dist/test-lib/direct-recovery.js";

test("Direct Self-Pay proof chunking (3,600 B / 0 inline) stays strictly <= 4,096 B V1 across all proof suites", () => {
  const { signer: burner } = generateEd25519Signer();
  const recentBlockhash = "11111111111111111111111111111111";
  for (const proofLen of [15_039, 15_103, 18_293]) {
    const proof = new Uint8Array(proofLen).fill(0xab);
    const plan = planProofChunks(proof, 3_600, 0);
    assert.equal(plan.inlineTail.length, 0);
    const bufTotalLen = proof.length - plan.inlineTail.length;
    assert.equal(bufTotalLen, proofLen);
    let totalUploaded = 0;
    for (const ch of plan.chunks) {
      totalUploaded += ch.data.length;
      const ix = ixWriteProofChunk({
        programId: DEFAULT_PROGRAM_ID,
        authority: burner.publicKey,
        nonce: 123456n,
        offset: ch.offset,
        totalLen: bufTotalLen,
        chunk: ch.data,
      });
      const compiled = compileV1Message({
        feePayer: burner.publicKey,
        recentBlockhash,
        instructions: [ix],
        config: { computeUnitLimit: 100_000, priorityFeeLamports: 1_000n },
      });
      const wire = serializeV1Transaction(compiled, [new Uint8Array(64)]);
      assert.ok(
        wire.length <= SOLANA_TX_V1_MAX_SIZE,
        `Chunk wire ${wire.length} B exceeded ${SOLANA_TX_V1_MAX_SIZE} B for proofLen=${proofLen}`,
      );
    }
    assert.equal(totalUploaded, proofLen);
  }
});

test("1-in Spend/OpenDefiEscrow & 2-in Resumable Spend build cleanly, V1 SPL CardPay fits <= 4,096 B, T22 CardReclaim sets writable mint, Bearer links take 32-byte mint", () => {
  const { signer: payer } = generateEd25519Signer();
  const { signer: other } = generateEd25519Signer();
  const buf = proofBufPda(DEFAULT_PROGRAM_ID, payer.publicKey, 1n).address;
  const nf1 = new Uint8Array(32).fill(1);
  const nf2 = new Uint8Array(32).fill(2);
  const imtWit = new Uint8Array(72); // actD = 0 valid header

  // H4: 1-in zero-conjecture SpendMasp builds cleanly
  const spend1 = ixSpendMasp({
    programId: DEFAULT_PROGRAM_ID,
    payer: payer.publicKey,
    epoch: 0,
    suiteId: SUITE_1IN_UNION,
    targetSeq: 10,
    liveNextSeq: 10,
    liveNfCount: 5,
    nf1,
    imtWit1: imtWit,
    pubAmount: 100_000n,
    relayerFee: 0n,
    assetKind: ASSET_KIND.SPL_TOKEN,
    assetId: deriveAssetId(USDC_MINT),
    mint: USDC_MINT,
    tokenProg: SPL_TOKEN_PROGRAM_ID,
    recipient: other.publicKey,
    proofBuf: { address: buf, autoClose: true },
    proofInline: new Uint8Array(0),
  });
  assert.ok(spend1.data.length > 0 && spend1.keys.length >= 10);

  // H4b: 2-in zero-conjecture Resumable Spend (`0x13` -> `0x14`) builds cleanly
  const start2 = ixStartResumableSpend({
    programId: DEFAULT_PROGRAM_ID,
    payer: payer.publicKey,
    epoch: 0,
    suiteId: SUITE_2IN_UNION,
    pstateNonce: 1n,
    targetSeq: 10,
    nf1,
    nf2,
    pubAmount: 100_000n,
    relayerFee: 0n,
    assetId: deriveAssetId(USDC_MINT),
    recipient: other.publicKey,
    proofBuf: buf,
  });
  const fin2 = ixFinishResumableSpend({
    programId: DEFAULT_PROGRAM_ID,
    payer: payer.publicKey,
    epoch: 0,
    suiteId: SUITE_2IN_UNION,
    proofState: start2.proofStateAddress,
    proofBuf: buf,
    autoCloseProof: true,
    liveNextSeq: 10,
    liveNfCount: 5,
    nf1,
    imtWit1: imtWit,
    nf2: { nf: nf2, imtWit },
    pubAmount: 100_000n,
    relayerFee: 0n,
    assetKind: ASSET_KIND.SPL_TOKEN,
    assetId: deriveAssetId(USDC_MINT),
    mint: USDC_MINT,
    tokenProg: SPL_TOKEN_PROGRAM_ID,
    recipient: other.publicKey,
  });
  assert.ok(start2.instruction.data.length > 0 && fin2.data.length > 0 && fin2.keys.length >= 12);

  // H4c: 1-in zero-conjecture OpenDefiEscrow builds cleanly
  const open1 = ixOpenDefiEscrow({
    programId: DEFAULT_PROGRAM_ID,
    payer: payer.publicKey,
    epoch: 0,
    suiteId: SUITE_1IN_UNION,
    targetSeq: 10,
    liveNextSeq: 10,
    liveNfCount: 5,
    nf1,
    imtWit1: imtWit,
    swapInAmount: 100_000n,
    relayerFee: 0n,
    minOut: 50_000n,
    expirySlot: 500_000_000n,
    refundLeftover: true,
    nRouter: 4,
    srcAssetId: deriveAssetId(USDC_MINT),
    srcMint: USDC_MINT,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: other.publicKey,
    escrowDstAta: other.publicKey,
    dstAssetId: deriveAssetId(WSOL_MINT),
    routerProg: other.publicKey,
    routerIxHash: new Uint8Array(32).fill(3),
    routerAccsHash: new Uint8Array(32).fill(4),
    recBundle: new Uint8Array(146).fill(5),
    proofBuf: { address: buf, autoClose: true },
    proofInline: new Uint8Array(0),
  });
  assert.ok(open1.data.length > 0 && open1.keys.length >= 12);
  void zeroDigest;

  // H5: Direct SPL CardPay compiled as Tx v1 (0x81) fits well below 4,096 B
  const payIx = ixCardPay({
    programId: DEFAULT_PROGRAM_ID,
    payer: payer.publicKey,
    cardPda: other.publicKey,
    assetKind: ASSET_KIND.SPL_TOKEN,
    cardAta: other.publicKey,
    mint: USDC_MINT,
    tokenProg: SPL_TOKEN_PROGRAM_ID,
    recipient: other.publicKey,
    flags: CARD_FLAGS.BIND_PAYER,
    leafIdx: 0,
    amount: 5_000_000n,
    fee: 0n,
    expirySlot: 500_000_000n,
    proof: new Uint8Array(896),
  });
  const payV1 = compileV1Message({
    feePayer: payer.publicKey,
    recentBlockhash: "11111111111111111111111111111111",
    instructions: [payIx],
    config: { computeUnitLimit: 140_000, priorityFeeLamports: 1_000n },
  });
  const payWire = serializeV1Transaction(payV1, [new Uint8Array(64)]);
  assert.ok(payWire.length <= SOLANA_TX_V1_MAX_SIZE, `CardPay V1 ${payWire.length} B > 4,096 B`);

  // H6: Token-2022 CardReclaim defaults mint to writable (required for withheld transfer fees)
  const reclaimT22 = ixCardReclaim({
    programId: DEFAULT_PROGRAM_ID,
    payer: payer.publicKey,
    cardPda: other.publicKey,
    assetKind: ASSET_KIND.TOKEN_2022,
    cardAta: other.publicKey,
    mint: USDC_MINT,
    tokenProg: TOKEN_2022_PROGRAM_ID,
    reclaimDest: other.publicKey,
    coldSig: new Uint8Array(576),
  });
  const mintMeta = reclaimT22.keys.find((k) => k.pubkey === USDC_MINT);
  assert.ok(mintMeta && mintMeta.isWritable, "Token-2022 CardReclaim mint must default to writable");

  // Bearer claim link accepts both Native SOL pseudo-mint and SPL mint cleanly
  const bSol = createBearerClaimLink("11111111111111111111111111111111");
  const bUsdc = createBearerClaimLink(USDC_MINT);
  assert.ok(bSol.link.startsWith("audb1") && bUsdc.link.startsWith("audb1"));
});

test("2-note withdrawal requests SUITE_2IN_UNION quote (incl. 1->2 fee bump), and RPC error never auto-clears Direct Self-Pay burner", async () => {
  const solAsset = deriveNativeSolAssetId();
  const makeNote = (pos, amount) => ({
    globalPos: pos,
    amount,
    assetId: solAsset,
    rho: zeroDigest(),
    cm: zeroDigest(),
    nullifierBytes: new Uint8Array(32).fill(pos + 1),
    source: "self_backup",
  });

  // Case 1: 2-note full exit directly quotes SUITE_2IN_UNION (3)
  const quotedSuites1 = [];
  const plan2 = await resolveWithdrawalPlan({
    mint: SYSTEM_PROGRAM_ID,
    targetAmt: 1_500_000n,
    notes: [makeNote(0, 1_000_000n), makeNote(1, 500_000n)],
    poolPauseState: PAUSE_STATE.LIVE,
    isDirect: false,
    fetchQuote: async (op, suiteId) => {
      quotedSuites1.push({ op, suiteId });
      return {
        operation: op,
        feeAmt: suiteId === SUITE_2IN_UNION ? 221_197n : 120_048n,
        feeDest: SYSTEM_PROGRAM_ID,
        quoteId: `q_${op}_${suiteId}`,
        ataRentLam: 0n,
      };
    },
  });
  assert.equal(plan2.route, "full_exit");
  assert.equal(plan2.plan.selection.selected.length, 2);
  assert.equal(plan2.feeAmt, 221_197n, "2-note full exit MUST receive SUITE_2IN_UNION fee");
  assert.ok(quotedSuites1.some((q) => q.suiteId === SUITE_2IN_UNION));

  // Case 2: 1-note target bumped to 2 notes by relay fee MUST automatically re-quote with SUITE_2IN_UNION (3)!
  const quotedSuites2 = [];
  const planBump = await resolveWithdrawalPlan({
    mint: SYSTEM_PROGRAM_ID,
    targetAmt: 950_000n, // fits in 1_000_000n alone, but 950_000 + 120_048 > 1_000_000 -> bumps to 2 notes!
    notes: [makeNote(0, 1_000_000n), makeNote(1, 800_000n)],
    poolPauseState: PAUSE_STATE.LIVE,
    isDirect: false,
    fetchQuote: async (op, suiteId) => {
      quotedSuites2.push({ op, suiteId });
      return {
        operation: op,
        feeAmt: suiteId === SUITE_2IN_UNION ? 221_197n : 120_048n,
        feeDest: SYSTEM_PROGRAM_ID,
        quoteId: `q_${op}_${suiteId}`,
        ataRentLam: 0n,
      };
    },
  });
  assert.equal(planBump.route, "partial_spend_payout");
  assert.equal(planBump.plan.selection.selected.length, 2);
  assert.equal(planBump.feeAmt, 221_197n, "Fee-bumped 2-note withdrawal MUST re-quote with SUITE_2IN_UNION");
  assert.equal(planBump.quote?.quoteId, `q_spend_${SUITE_2IN_UNION}`);
  assert.ok(quotedSuites2.some((q) => q.suiteId === SUITE_2IN_UNION));

  // RPC failure (bufferOpen: null) MUST NOT auto-clear persisted burner record
  assert.equal(
    canAutoClearOnSync({ fundingConfirmed: true, createdAtMs: 1 }, { lamports: 0n, bufferOpen: null, proofStateOpen: false, ticketOpen: false }, { flowRunning: false, nowMs: 1_000_000 }),
    false,
    "RPC error reading bufferOpen must never auto-clear burner record",
  );
  assert.equal(
    canAutoClearOnSync({ fundingConfirmed: true, createdAtMs: 1 }, { lamports: 0n, bufferOpen: false, proofStateOpen: null, ticketOpen: false }, { flowRunning: false, nowMs: 1_000_000 }),
    false,
    "RPC error reading proofStateOpen must never auto-clear burner record",
  );
});

test("A temporary signer's record is left alone while its payment is running and shortly after its last step", () => {
  const funded = { fundingConfirmed: true, createdAtMs: 1_000, fundingSubmittedAtMs: 5_000 };
  // What a node that lags behind reports for a signer that was funded a moment ago.
  const emptyOnChain = { lamports: 0n, bufferOpen: false, proofStateOpen: false, ticketOpen: false };
  assert.equal(canAutoClearOnSync(funded, emptyOnChain, { flowRunning: true, nowMs: 10_000_000 }), false);
  assert.equal(canAutoClearOnSync(funded, emptyOnChain, { flowRunning: false, nowMs: 5_000 + DIRECT_BURNER_QUIET_MS - 1 }), false);
  assert.equal(canAutoClearOnSync(funded, emptyOnChain, { flowRunning: false, nowMs: 5_000 + DIRECT_BURNER_QUIET_MS }), true);
  // A record without a usable timestamp is never cleared in the background.
  assert.equal(canAutoClearOnSync({ fundingConfirmed: true, createdAtMs: Number.NaN }, emptyOnChain, { flowRunning: false, nowMs: 10_000_000 }), false);
});

test("Send/Card fee preview parity: 1->2 fee bump resolves SUITE_2IN_UNION identically for preview & submit (no reconfirm loop)", async () => {
  const solAsset = deriveNativeSolAssetId();
  const makeNote = (pos, amount) => ({
    globalPos: pos,
    amount,
    assetId: solAsset,
    rho: zeroDigest(),
    cm: zeroDigest(),
    nullifierBytes: new Uint8Array(32).fill(pos + 11),
    source: "self_backup",
  });
  const twoNotes = [makeNote(0, 3_000_000n), makeNote(1, 3_000_000n)];
  const mockQuote = (calls) => async (suiteId) => {
    calls.push(suiteId);
    return {
      totalFeeAtomic: suiteId === SUITE_2IN_UNION ? "3863150" : "3762001",
      expiresAtMs: Date.now() + 60_000,
    };
  };

  // Case 1: 0.0012 SOL fits in 1 note (0.003), but 0.0012 + 0.003762 > 0.003 -> bumps to SUITE_2IN_UNION
  const previewCalls = [];
  const previewRes = await resolveSpendFeeQuote({
    notes: twoNotes,
    assetId: solAsset,
    targetAmount: 1_200_000n,
    fetchQuote: mockQuote(previewCalls),
  });
  assert.deepEqual(previewCalls, [SUITE_1IN_UNION, SUITE_2IN_UNION]);
  assert.equal(previewRes.suiteId, SUITE_2IN_UNION);
  assert.equal(previewRes.quote.totalFeeAtomic, "3863150");

  // Submission resolves identically -> verifySendFeeConfirmation MUST immediately proceed on 1st click!
  const submitCalls = [];
  const submitRes = await resolveSpendFeeQuote({
    notes: twoNotes,
    assetId: solAsset,
    targetAmount: 1_200_000n,
    fetchQuote: mockQuote(submitCalls),
  });
  const check = verifySendFeeConfirmation({
    preview: {
      mint: SYSTEM_PROGRAM_ID,
      kemCount: 1,
      suiteId: previewRes.suiteId,
      gatewayUrl: "https://gateway.audren.xyz",
      feeLam: BigInt(previewRes.quote.totalFeeAtomic),
      expiresAtMs: previewRes.quote.expiresAtMs,
    },
    fresh: {
      mint: SYSTEM_PROGRAM_ID,
      kemCount: 1,
      suiteId: submitRes.suiteId,
      gatewayUrl: "https://gateway.audren.xyz",
      feeLam: BigInt(submitRes.quote.totalFeeAtomic),
      expiresAtMs: submitRes.quote.expiresAtMs,
    },
  });
  assert.equal(check.status, "proceed");

  // Case 2: Empty input (0n) when relay fee alone exceeds single note -> also resolves SUITE_2IN_UNION for Max spendable!
  const emptyCalls = [];
  const emptyRes = await resolveSpendFeeQuote({
    notes: twoNotes,
    assetId: solAsset,
    targetAmount: 0n,
    fetchQuote: mockQuote(emptyCalls),
  });
  assert.equal(emptyRes.suiteId, SUITE_2IN_UNION);
  assert.equal(emptyRes.quote.totalFeeAtomic, "3863150");

  // Case 3: Single large note covers target + fee -> single SUITE_1IN_UNION quote with zero redundant call!
  const singleCalls = [];
  const singleRes = await resolveSpendFeeQuote({
    notes: [makeNote(0, 10_000_000n)],
    assetId: solAsset,
    targetAmount: 1_200_000n,
    fetchQuote: mockQuote(singleCalls),
  });
  assert.deepEqual(singleCalls, [SUITE_1IN_UNION]);
  assert.equal(singleRes.suiteId, SUITE_1IN_UNION);
});

test("Dynamic Direct Self-Pay rollover funding, 2-in Max spendable, and cluster-scoped backup contacts", async () => {
  // M4: Simultaneous LeafPage (8,256 B) + CompactMemoPage (8,256 B) + ProofBuf (48 + 15,103 B) at 2,575 lam/B
  const lpb = lamportsPerByteFromRent1024((128n + 1_024n) * 2_575n);
  assert.equal(lpb, 2_575n);
  const peakRolloverLamports = computeDirectSelfPayFundingLamports({
    accountDataSizes: [8_256, 8_256, 48 + 15_103],
    txCount: 8,
    rentLamportsPerByte: lpb,
    minBaselineLamports: 70_000_000n,
  });
  // Peak rent alone is 32,047 * 2,575 = 82,521,025 lamports; dynamic funding MUST exceed both rent and old 70M cap!
  assert.ok(peakRolloverLamports > 82_521_025n, `Expected > 82,521,025 lamports, got ${peakRolloverLamports}`);
  assert.equal(lamportsPerByteFromRent1024(null), 6_960n, "RPC rent read fallback must use conservative 6,960 lam/B");

  // M5: Two 50M-lamport notes with 1-in preview fee (651,338) vs 2-in fee (752,486) MUST resolve exact 99,247,514 max
  const solAsset = deriveNativeSolAssetId();
  const maxRes = await computeMaxSpendableWithFee({
    notes: [
      { assetId: solAsset, amount: 50_000_000n },
      { assetId: solAsset, amount: 50_000_000n },
    ],
    assetId: solAsset,
    currentPreviewFee: 651_338n,
    currentPreviewSuiteId: SUITE_1IN_UNION,
    fetchSuite2Quote: async () => ({ totalFeeAtomic: "752486" }),
  });
  assert.equal(maxRes.suiteId, SUITE_2IN_UNION);
  assert.equal(maxRes.feeLam, 752_486n);
  assert.equal(maxRes.maxAmount, 99_247_514n);

  // M5 edge case: dust second note (50,000 lam) smaller than extra 2-in fee delta (101,148 lam) keeps 1-in max!
  const dustRes = await computeMaxSpendableWithFee({
    notes: [
      { assetId: solAsset, amount: 50_000_000n },
      { assetId: solAsset, amount: 50_000n },
    ],
    assetId: solAsset,
    currentPreviewFee: 651_338n,
    currentPreviewSuiteId: SUITE_1IN_UNION,
    fetchSuite2Quote: async () => ({ totalFeeAtomic: "752486" }),
  });
  assert.equal(dustRes.suiteId, SUITE_1IN_UNION);
  assert.equal(dustRes.maxAmount, 49_348_662n);

  // Backup contacts are restored per network; contacts without a network are not assigned to one.
  const scoped = planScopedBackupContactsRestore({
    permissionsState: {
      contactsByCluster: {
        "mainnet-beta": [{ peer: "mainnet-peer" }],
        devnet: [{ peer: "devnet-only" }],
      },
    },
  });
  assert.deepEqual(scoped.byCluster["mainnet-beta"], [{ peer: "mainnet-peer" }]);
  assert.deepEqual(scoped.byCluster.devnet, [{ peer: "devnet-only" }]);

  const withoutNetwork = planScopedBackupContactsRestore({ permissionsState: { contactsCluster: "devnet" } });
  assert.deepEqual(withoutNetwork.byCluster, {});
  assert.deepEqual(planScopedBackupContactsRestore({ permissionsState: undefined }).byCluster, {});
});

test("NullifierPage/ImtShard rollover funding, DeFi canonical sizes, and stale 2-in preview Max spendable", async () => {
  const lpb = lamportsPerByteFromRent1024((128n + 1_024n) * 2_575n);
  // H1: Missing CompactMemoPage (8,256 B) + missing NullifierPage (8,256 B) + ProofBuf (48 + 15,103 B)
  const nfRolloverFunding = computeDirectSelfPayFundingLamports({
    accountDataSizes: [8_256, 8_256, 48 + 15_103],
    txCount: 8,
    rentLamportsPerByte: lpb,
    minBaselineLamports: 70_000_000n,
  });
  assert.ok(nfRolloverFunding > 82_521_025n, `Expected > 82,521,025 lamports, got ${nfRolloverFunding}`);

  // L2: Canonical DeFi Direct Self-Pay sizes (escrowSrcAta 165, escrowDstAta 165, DefiTicket 480, AssetVault 288, vaultAta 165)
  const defiOld = computeDirectSelfPayFundingLamports({
    accountDataSizes: [165, 165, 528, 160],
    txCount: 9,
    rentLamportsPerByte: lpb,
  });
  const defiCanonical = computeDirectSelfPayFundingLamports({
    accountDataSizes: [165, 165, 480, 288, 165],
    txCount: 9,
    rentLamportsPerByte: lpb,
  });
  assert.equal(defiCanonical - defiOld, 960_475n, "Canonical AssetVault (288 B) + vaultAta (165 B) delta matches exact 960,475 lamports");

  // M6: Single 50M note or 50M+50K notes when previous preview was SUITE_2IN_UNION (752,486) MUST resolve exact 1-in max (49,348,662)!
  const solAsset = deriveNativeSolAssetId();
  const singleWithStale2In = await computeMaxSpendableWithFee({
    notes: [{ assetId: solAsset, amount: 50_000_000n }],
    assetId: solAsset,
    currentPreviewFee: 752_486n,
    currentPreviewSuiteId: SUITE_2IN_UNION,
    fetchSuite1Quote: async () => ({ totalFeeAtomic: "651338" }),
    fetchSuite2Quote: async () => ({ totalFeeAtomic: "752486" }),
  });
  assert.equal(singleWithStale2In.suiteId, SUITE_1IN_UNION);
  assert.equal(singleWithStale2In.maxAmount, 49_348_662n);

  const dustWithStale2In = await computeMaxSpendableWithFee({
    notes: [
      { assetId: solAsset, amount: 50_000_000n },
      { assetId: solAsset, amount: 50_000n },
    ],
    assetId: solAsset,
    currentPreviewFee: 752_486n,
    currentPreviewSuiteId: SUITE_2IN_UNION,
    fetchSuite1Quote: async () => ({ totalFeeAtomic: "651338" }),
    fetchSuite2Quote: async () => ({ totalFeeAtomic: "752486" }),
  });
  assert.equal(dustWithStale2In.suiteId, SUITE_1IN_UNION);
  assert.equal(dustWithStale2In.maxAmount, 49_348_662n);
});
