import { loadLib } from "./helpers/load-lib.mjs";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { PAUSE_STATE, USDC_MINT, WSOL_MINT, deriveAssetId, zeroDigest } from "@audren-xyz/sdk";
const {
  buildSendIntentKey,
  isSendQuoteReusable,
  resolveWithdrawalPlan,
  verifySendFeeConfirmation,
  verifyWithdrawalExecutionPlan,
} = await loadLib("withdrawal-plan");

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function makeNote(mint, amount, globalPos) {
  return {
    globalPos,
    assetId: deriveAssetId(mint),
    amount,
    rho: zeroDigest(),
    cm: zeroDigest(),
    source: "self_backup",
  };
}

test("Marketing pages never fetch live Gateway quotes or render expiring quote bars", () => {
  const marketingFiles = [
    "../components/LandingExperience.tsx",
    "../components/HowItWorksExperience.tsx",
    "../components/CompareExperience.tsx",
    "../components/FaqExperience.tsx",
    "../components/motion/PoolScene.tsx",
  ];
  for (const rel of marketingFiles) {
    const src = fs.readFileSync(path.resolve(__dirname, rel), "utf8");
    assert.equal(
      /LivePricingBar|useLiveGatewayPricing|live-pricing|\/v1\/quote/.test(src),
      false,
      `${rel} must not fetch live marketing quotes`,
    );
  }
  assert.equal(fs.existsSync(path.resolve(__dirname, "../components/LivePricingBar.tsx")), false);
  assert.equal(fs.existsSync(path.resolve(__dirname, "../lib/live-pricing.ts")), false);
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
      poolPauseState: PAUSE_STATE.LIVE,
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
