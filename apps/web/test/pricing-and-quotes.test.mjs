import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { PAUSE_STATE, USDC_MINT, WSOL_MINT, deriveAssetIdKb, zeroDigestAt } from "@audren-xyz/sdk";
import {
  computeFreshnessDeadlineMs,
  computePaymentExampleArithmetic,
  fetchLiveGatewayPricing,
  formatUsdcFee,
  isLivePricingFresh,
  resetLivePricingCacheForTests,
} from "../dist/test-lib/live-pricing.js";
import {
  buildSendIntentKey,
  isSendQuoteReusable,
  resolveWithdrawalPlan,
  verifySendFeeConfirmation,
  verifyWithdrawalExecutionPlan,
} from "../dist/test-lib/withdrawal-plan.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function makeMockQuote(op, overrides = {}) {
  const defaults = {
    card_pay: { totalFeeAtomic: "343", quotedLamportsTotal: "6300" },
    exit: { totalFeeAtomic: "13456", quotedLamportsTotal: "247425" },
    transact_0: { totalFeeAtomic: "27532", quotedLamportsTotal: "506257" },
    transact_1: { totalFeeAtomic: "196918", quotedLamportsTotal: "3620977" },
    swap: { totalFeeAtomic: "27532", quotedLamportsTotal: "506257" },
  };
  const d = defaults[op];
  return {
    quoteId: `q-${op}`,
    operation: op.startsWith("transact") ? "transact" : op,
    feeMint: USDC_MINT,
    mintDecimals: 6,
    feeDenomination: "micro-usdc",
    totalFeeAtomic: d.totalFeeAtomic,
    baseFeeLamports: d.quotedLamportsTotal,
    amortizedLedgerRentLamports: "0",
    amortizedKemRentLamports: "0",
    ataCreationRentLamports: "0",
    quotedLamportsTotal: d.quotedLamportsTotal,
    pricingMode: "cost-recovery",
    pricingSource: "stablecoin",
    expiresAtMs: 2_000_000_060_000,
    ...overrides,
  };
}

function makeNote(mint, amount, leafIdx) {
  return {
    leafIdx,
    assetId: deriveAssetIdKb(mint),
    amount,
    eph: new Uint8Array(32).fill((leafIdx + 1) & 0xff),
    blind4: zeroDigestAt(0),
    cm: zeroDigestAt(0),
    nf: zeroDigestAt(0),
    txIndex: leafIdx,
  };
}

test("Live Gateway pricing: fetches live quotes, computes exact 800->420 arithmetic, handles expiry & unavailable without static USD fallback", async () => {
  resetLivePricingCacheForTests();
  const t0 = 2_000_000_000_000;

  // 1. Live quotes succeed
  const liveSnap = await fetchLiveGatewayPricing({
    nowMs: t0,
    gatewayUrl: "https://gateway.audren.xyz",
    fetchImpl: async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}"));
      const key =
        body.operation === "transact" ? (body.kemCount > 0 ? "transact_1" : "transact_0") : body.operation;
      return new Response(JSON.stringify(makeMockQuote(key, { expiresAtMs: t0 + 60_000 })), { status: 200 });
    },
  });
  assert.equal(liveSnap.status, "live");
  assert.equal(isLivePricingFresh(liveSnap, t0 + 10_000), true);
  assert.equal(formatUsdcFee(liveSnap.cardPayUsdc), "$0.0003 USDC");
  assert.equal(formatUsdcFee(liveSnap.repeatSendUsdc), "$0.028 USDC");
  assert.equal(formatUsdcFee(liveSnap.firstContactSendUsdc), "$0.20 USDC");
  assert.ok(liveSnap.impliedSolUsd && liveSnap.impliedSolUsd > 50 && liveSnap.impliedSolUsd < 60);

  // 2. Exact integer arithmetic for 800 -> 420 example (zero rounding drift!)
  const arithLive = computePaymentExampleArithmetic({
    startUsdc: 800,
    recipientUsdc: 420,
    quote: liveSnap.repeatSendUsdc,
  });
  assert.equal(arithLive.isSponsored, false);
  assert.equal(arithLive.feeAtomic, 27_532n);
  assert.equal(arithLive.remainingAtomic, 379_972_468n);
  assert.equal(420_000_000n + arithLive.feeAtomic + arithLive.remainingAtomic, 800_000_000n);
  assert.equal(arithLive.feeUsdcLabel, "0.027532 USDC");
  assert.equal(arithLive.remainingUsdcLabel, "379.972468 USDC");

  // 3. Expiry detection fails closed within freshness margin or after cache TTL
  assert.equal(isLivePricingFresh(liveSnap, t0 + 56_000), false);
  assert.equal(isLivePricingFresh(liveSnap, t0 + 61_000), false);

  // 4. Unavailable Gateway never falls back to static USD numbers
  const downSnap = await fetchLiveGatewayPricing({
    nowMs: t0,
    gatewayUrl: "https://gateway.audren.xyz",
    fetchImpl: async () => new Response("Service Unavailable", { status: 503 }),
  });
  assert.equal(downSnap.status, "unavailable");
  assert.equal(downSnap.cardPayUsdc, null);
  assert.equal(downSnap.repeatSendUsdc, null);
  assert.equal(formatUsdcFee(downSnap.cardPayUsdc), "live quote unavailable");
  assert.equal(isLivePricingFresh(downSnap, t0), false);

  // When quote is unavailable, payment walkthrough explicitly labels Sponsored (0 fee) and exact 380 USDC
  const arithFallback = computePaymentExampleArithmetic({
    startUsdc: 800,
    recipientUsdc: 420,
    quote: downSnap.repeatSendUsdc,
  });
  assert.equal(arithFallback.isSponsored, true);
  assert.equal(arithFallback.feeAtomic, 0n);
  assert.equal(arithFallback.remainingAtomic, 380_000_000n);
  assert.equal(arithFallback.remainingUsdcLabel, "380 USDC");
  assert.match(arithFallback.summaryLine, /sponsored example/i);

  // 5. Sponsored (subsidized 0-fee) Gateway quote
  const sponsoredSnap = await fetchLiveGatewayPricing({
    nowMs: t0,
    gatewayUrl: "https://sponsored.example",
    fetchImpl: async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}"));
      const key =
        body.operation === "transact" ? (body.kemCount > 0 ? "transact_1" : "transact_0") : body.operation;
      return new Response(
        JSON.stringify(makeMockQuote(key, { totalFeeAtomic: "0", pricingMode: "subsidized", expiresAtMs: t0 + 60_000 })),
        { status: 200 },
      );
    },
  });
  assert.equal(sponsoredSnap.status, "live");
  assert.equal(sponsoredSnap.pricingMode, "subsidized");
  assert.equal(formatUsdcFee(sponsoredSnap.repeatSendUsdc), "$0.00 USDC (sponsored)");

  // 6. Malicious/misconfigured subsidized quote with non-zero fee MUST NEVER render as "$0.00 (sponsored)"
  const lyingSubSnap = await fetchLiveGatewayPricing({
    nowMs: t0,
    gatewayUrl: "https://lying-sub.example",
    fetchImpl: async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}"));
      const key =
        body.operation === "transact" ? (body.kemCount > 0 ? "transact_1" : "transact_0") : body.operation;
      return new Response(
        JSON.stringify(makeMockQuote(key, { totalFeeAtomic: "27532", pricingMode: "subsidized", expiresAtMs: t0 + 120_000 })),
        { status: 200 },
      );
    },
  });
  assert.equal(lyingSubSnap.pricingMode, "cost-recovery");
  assert.equal(formatUsdcFee(lyingSubSnap.repeatSendUsdc), "$0.028 USDC");
  // Freshness deadline MUST cap a 120s quote at fetchedAtMs + 55_000!
  assert.equal(computeFreshnessDeadlineMs(lyingSubSnap), t0 + 55_000);

  // 7. Concurrent fetches to two distinct Gateways never cross-contaminate results
  const [gwA, gwB] = await Promise.all([
    fetchLiveGatewayPricing({
      nowMs: t0,
      gatewayUrl: "https://gw-a.example",
      fetchImpl: async () => new Response(JSON.stringify(makeMockQuote("transact_0", { totalFeeAtomic: "11000", expiresAtMs: t0 + 60_000 })), { status: 200 }),
    }),
    fetchLiveGatewayPricing({
      nowMs: t0,
      gatewayUrl: "https://gw-b.example",
      fetchImpl: async () => new Response(JSON.stringify(makeMockQuote("transact_0", { totalFeeAtomic: "99000", expiresAtMs: t0 + 60_000 })), { status: 200 }),
    }),
  ]);
  assert.equal(gwA.repeatSendUsdc?.totalFeeAtomic, "11000");
  assert.equal(gwB.repeatSendUsdc?.totalFeeAtomic, "99000");
});

test("Wallet Quote Consistency: covers all 8 scenarios (first-contact, repeat, recipient change, token change, gateway change, expiry, sponsored 0-fee, insufficient balance)", async () => {
  const t0 = 2_000_000_000_000;
  const baseIntent = {
    mode: "wallet",
    walletTab: "send",
    cluster: "mainnet-beta",
    seedHex: "11".repeat(32),
    mint: USDC_MINT,
    amountInput: "50",
    recipientInput: "aud1recipientA",
    submissionMode: "gateway",
    gatewayUrl: "https://gateway.audren.xyz",
  };
  const firstIntentKey = buildSendIntentKey(baseIntent);

  // (1) First contact (kemCount = 1) quote is valid while fresh
  const firstPreview = {
    mint: USDC_MINT,
    kemCount: 1,
    gatewayUrl: "https://gateway.audren.xyz",
    feeLam: 196_918n,
    feeAta: "FeeAta1111111111111111111111111111111111111",
    quoteId: "q-first",
    pricingMode: "cost-recovery",
    quotedAtMs: t0,
    expiresAtMs: t0 + 60_000,
  };
  assert.equal(
    isSendQuoteReusable({ preview: firstPreview, mint: USDC_MINT, kemCount: 1, gatewayUrl: baseIntent.gatewayUrl, nowMs: t0 + 10_000 }),
    true,
  );

  // (2) Repeat contact (kemCount = 0) refuses to reuse first-contact quote and accepts repeat quote
  assert.equal(
    isSendQuoteReusable({ preview: firstPreview, mint: USDC_MINT, kemCount: 0, gatewayUrl: baseIntent.gatewayUrl, nowMs: t0 + 10_000 }),
    false,
  );
  const repeatPreview = {
    ...firstPreview,
    kemCount: 0,
    feeLam: 27_532n,
    quoteId: "q-repeat",
  };
  assert.equal(
    isSendQuoteReusable({ preview: repeatPreview, mint: USDC_MINT, kemCount: 0, gatewayUrl: baseIntent.gatewayUrl, nowMs: t0 + 10_000 }),
    true,
  );

  // (3) Changed recipient invalidates intent key & fee drift forces explicit reconfirmation
  const recipBKey = buildSendIntentKey({ ...baseIntent, recipientInput: "aud1recipientB" });
  assert.notEqual(recipBKey, firstIntentKey);
  const driftCheck = verifySendFeeConfirmation({
    preview: repeatPreview,
    fresh: firstPreview,
    format: { decimals: 6, symbol: "USDC" },
  });
  assert.equal(driftCheck.status, "reconfirm");
  assert.match(driftCheck.reason, /confirm|loaded|changed/i);

  // (4) Changed token invalidates quote & intent key
  assert.notEqual(buildSendIntentKey({ ...baseIntent, mint: WSOL_MINT }), firstIntentKey);
  assert.equal(
    isSendQuoteReusable({ preview: firstPreview, mint: WSOL_MINT, kemCount: 1, gatewayUrl: baseIntent.gatewayUrl, nowMs: t0 + 10_000 }),
    false,
  );

  // (5) Changed Gateway invalidates quote & intent key
  assert.notEqual(buildSendIntentKey({ ...baseIntent, gatewayUrl: "https://alt-gateway.example" }), firstIntentKey);
  assert.equal(
    isSendQuoteReusable({ preview: firstPreview, mint: USDC_MINT, kemCount: 1, gatewayUrl: "https://alt-gateway.example", nowMs: t0 + 10_000 }),
    false,
  );

  // (6) Expired quote rejected cleanly (both inside safety margin and past TTL)
  // AND expired preview MUST force reconfirmation even if refreshed quote has the exact same fee!
  assert.equal(
    isSendQuoteReusable({ preview: firstPreview, mint: USDC_MINT, kemCount: 1, gatewayUrl: baseIntent.gatewayUrl, nowMs: t0 + 56_000 }),
    false,
  );
  assert.equal(
    isSendQuoteReusable({ preview: firstPreview, mint: USDC_MINT, kemCount: 1, gatewayUrl: baseIntent.gatewayUrl, nowMs: t0 + 65_000 }),
    false,
  );
  const expiredSameFeeCheck = verifySendFeeConfirmation({
    preview: firstPreview,
    fresh: { ...firstPreview, quoteId: "q-first-refreshed", expiresAtMs: t0 + 125_000 },
    format: { decimals: 6, symbol: "USDC" },
    nowMs: t0 + 65_000,
  });
  assert.equal(expiredSameFeeCheck.status, "reconfirm");
  assert.match(expiredSameFeeCheck.reason, /expired/i);

  const exitNotes = [makeNote(USDC_MINT, 50_000_000n, 0)];
  const mkExitPlan = (expMs, qid) =>
    resolveWithdrawalPlan({
      mint: USDC_MINT,
      targetAmt: 50_000_000n,
      notes: exitNotes,
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: false,
      hasTransferFee: false,
      transferFeeBps: 0,
      transferFeeMax: 0n,
      fetchQuote: async (op) => ({
        operation: op,
        feeAmt: 13_456n,
        feeAta: "FeeAta1111111111111111111111111111111111111",
        quoteId: qid,
        ataRentLam: 0n,
        expiresAtMs: expMs,
      }),
    });
  const expiredExitPrev = await mkExitPlan(t0 + 60_000, "q-exit-1");
  const refreshedExitSamePrice = await mkExitPlan(t0 + 125_000, "q-exit-2");
  const expiredExitCheck = verifyWithdrawalExecutionPlan({
    previewPlan: expiredExitPrev,
    freshPlan: refreshedExitSamePrice,
    isDirect: false,
    format: { decimals: 6, symbol: "USDC" },
    nowMs: t0 + 65_000,
  });
  assert.equal(expiredExitCheck.status, "reconfirm");
  assert.match(expiredExitCheck.reason, /expired/i);

  // (7) Sponsored (0-fee) Gateway payment works without feeAta, and silent drift 0 -> >0 forces re-confirm
  const sponsoredPreview = {
    mint: USDC_MINT,
    kemCount: 0,
    gatewayUrl: baseIntent.gatewayUrl,
    feeLam: 0n,
    feeAta: "",
    quoteId: "q-sponsored",
    pricingMode: "subsidized",
    quotedAtMs: t0,
    expiresAtMs: t0 + 60_000,
  };
  assert.equal(
    isSendQuoteReusable({ preview: sponsoredPreview, mint: USDC_MINT, kemCount: 0, gatewayUrl: baseIntent.gatewayUrl, nowMs: t0 + 10_000 }),
    true,
  );
  assert.equal(
    verifySendFeeConfirmation({
      preview: sponsoredPreview,
      fresh: { ...sponsoredPreview, quoteId: "q-sponsored-2" },
      format: { decimals: 6, symbol: "USDC" },
    }).status,
    "proceed",
  );
  assert.equal(
    verifySendFeeConfirmation({
      preview: sponsoredPreview,
      fresh: repeatPreview,
      format: { decimals: 6, symbol: "USDC" },
    }).status,
    "reconfirm",
  );

  // (8) Insufficient balance:
  // (8a) Requesting more than spendable balance resolves cleanly to insufficient_balance
  const smallNotes = [makeNote(USDC_MINT, 10_000_000n, 0)];
  const overPlan = await resolveWithdrawalPlan({
    mint: USDC_MINT,
    targetAmt: 10_000_001n,
    notes: smallNotes,
    poolPauseState: PAUSE_STATE.OPEN,
    isDirect: false,
    hasTransferFee: false,
    transferFeeBps: 0,
    transferFeeMax: 0n,
    fetchQuote: async (op) => ({
      operation: op,
      feeAmt: 27_532n,
      feeAta: "FeeAta1111111111111111111111111111111111111",
      quoteId: `q-${op}`,
      ataRentLam: 0n,
    }),
  });
  assert.equal(overPlan.route, "insufficient_balance");

  // (8b) Note smaller than relay fee also resolves to insufficient_balance (0 net payout blocked)
  const dustNotes = [makeNote(USDC_MINT, 10_000n, 0)];
  const dustPlan = await resolveWithdrawalPlan({
    mint: USDC_MINT,
    targetAmt: 10_000n,
    notes: dustNotes,
    poolPauseState: PAUSE_STATE.OPEN,
    isDirect: false,
    hasTransferFee: false,
    transferFeeBps: 0,
    transferFeeMax: 0n,
    fetchQuote: async (op) => ({
      operation: op,
      feeAmt: 27_532n,
      feeAta: "FeeAta1111111111111111111111111111111111111",
      quoteId: `q-${op}`,
      ataRentLam: 0n,
    }),
  });
  assert.equal(dustPlan.route, "insufficient_balance");
});

test("Local Spending Card demo strictly isolates ephemeral demo state from production Card #0 persistence", () => {
  const demoSrc = fs.readFileSync(path.resolve(__dirname, "../components/DemoExperience.tsx"), "utf8");
  // Must have dedicated ephemeral demo seed & state
  assert.match(demoSrc, /const demoCardSeedRef = useRef/);
  assert.match(demoSrc, /function runLocalCardDemoTap/);
  // Extract runLocalCardDemoTap body and verify it NEVER mutates real card state, localStorage, or floors
  const start = demoSrc.indexOf("function runLocalCardDemoTap");
  assert.ok(start >= 0, "runLocalCardDemoTap must exist");
  const end = demoSrc.indexOf("function runContactChannelDemo", start);
  assert.ok(end > start, "runContactChannelDemo must follow runLocalCardDemoTap");
  const body = demoSrc.slice(start, end);
  assert.equal(
    /cardNextIndexMap|setCardNextIndexMap|saveCardsForEpoch|advanceCardFloor|reserveCardTapIndex|localStorage|wallet\.deriveSpendingCard/.test(body),
    false,
    "runLocalCardDemoTap must NEVER read/write real wallet card keys, localStorage, or production card floors!",
  );
});
