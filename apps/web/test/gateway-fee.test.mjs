import assert from "node:assert/strict";
import test from "node:test";
import { SYSTEM_PROGRAM_ID, USDC_MINT, WSOL_MINT } from "@audren-xyz/sdk";
import { loadLib } from "./helpers/load-lib.mjs";

const {
  FeeApprovalSlot,
  GatewayFeeBlockedError,
  assertGatewayFeeAllowed,
  canApproveFee,
  WalletGateway,
  describeRejectedFee,
  gatewayAmount,
  gatewayRelay,
  isFeeApproved,
  judgeGatewayFee,
  previewFeeWarning,
} = await loadLib("gateway-fee");

const SOL = { mint: SYSTEM_PROGRAM_ID, isNativeSol: true, decimals: 9, symbol: "SOL" };
const USDC = { mint: USDC_MINT, isNativeSol: false, decimals: 6, symbol: "USDC" };
const OTHER = { mint: "So11111111111111111111111111111111111111113", isNativeSol: false, decimals: 6, symbol: "ABC" };
const GW = "https://gw.example";

/** A gateway that answers every quote request with the given fee. */
function quotingGateway(totalFeeAtomic, feeMint = SYSTEM_PROGRAM_ID) {
  const requests = [];
  const gateway = new WalletGateway(GW, {
    fetch: async (url, init) => {
      requests.push({ path: new URL(String(url)).pathname, body: init.body ? JSON.parse(init.body) : null });
      const quote = { quoteId: "quote-1", expiresAtMs: Date.now() + 60_000, totalFeeAtomic, baseFeeLamports: "5000", feeMint, feeDest: SYSTEM_PROGRAM_ID };
      return new Response(JSON.stringify(quote), { status: 200, headers: { "content-type": "application/json" } });
    },
  });
  return { gateway, requests };
}

test("A quote with a fee far above policy is still returned, so the wallet can show it with its own verdict", async () => {
  const { gateway, requests } = quotingGateway("2000000000");
  const quote = await gateway.quote({ operation: "spend", mint: SYSTEM_PROGRAM_ID, isNativeSol: true });
  assert.equal(quote.totalFeeAtomic, "2000000000");
  assert.equal(judgeGatewayFee({ feeAtomic: gatewayAmount(quote.totalFeeAtomic), feeMint: quote.feeMint, asset: SOL }).code, "above_lamport_ceiling");
  assert.deepEqual(requests.map((r) => r.path), ["/v1/quote"]);
  assert.equal("amount" in requests[0].body, false, "the amount is not part of a quote request");

  // Everything else about a quote is still checked before the wallet sees it.
  const malformed = quotingGateway("-5");
  await assert.rejects(malformed.gateway.quote({ operation: "spend", mint: SYSTEM_PROGRAM_ID }), /malformed/);
});

test("The wallet's gateway handle cannot relay; proofs and taps leave only through the settlement module", () => {
  const { gateway } = quotingGateway("1");
  assert.equal(gateway.baseUrl, GW);
  for (const method of ["relayVault", "relayCard", "witness"]) assert.equal(method in gateway, false, method);
  assert.deepEqual(Object.keys(gateway), [], "the client behind it is not reachable as a property");
  assert.equal(typeof gatewayRelay(gateway).relayVault, "function");
  assert.throws(() => gatewayRelay({ baseUrl: GW, quote: async () => ({}) }), TypeError, "an object that only looks like a gateway is refused");
  assert.throws(() => new WalletGateway("http://gateway.example"), /https/);
});

test("Gateway amounts must be unsigned 64-bit decimal strings", () => {
  assert.equal(gatewayAmount("0"), 0n);
  assert.equal(gatewayAmount("18446744073709551615"), 18446744073709551615n);
  for (const bad of ["-1", "18446744073709551616", "1e3", "0x10", " 5", "", 5, null, undefined, "1.5"]) {
    assert.throws(() => gatewayAmount(bad), /not a valid amount/, `must reject ${String(bad)}`);
  }
});

test("Fee policy: absolute ceilings for SOL and USD stablecoins, a share of the amount for other tokens", () => {
  assert.equal(judgeGatewayFee({ feeAtomic: 50_000_000n, asset: SOL }).ok, true);
  const sol = judgeGatewayFee({ feeAtomic: 50_000_001n, asset: SOL, amountAtomic: 10n ** 12n });
  assert.equal(sol.ok, false);
  assert.equal(sol.code, "above_lamport_ceiling");
  assert.equal(sol.ceilingAtomic, 50_000_000n);

  assert.equal(judgeGatewayFee({ feeAtomic: 5_000_000n, asset: { mint: WSOL_MINT, isNativeSol: false } }).ok, true);
  assert.equal(judgeGatewayFee({ feeAtomic: 10_000_000n, asset: USDC }).ok, true);
  assert.equal(judgeGatewayFee({ feeAtomic: 10_000_001n, asset: USDC }).code, "above_stablecoin_ceiling");

  assert.equal(judgeGatewayFee({ feeAtomic: 100n, asset: OTHER, amountAtomic: 1_000n }).ok, true);
  assert.equal(judgeGatewayFee({ feeAtomic: 101n, asset: OTHER, amountAtomic: 1_000n }).code, "above_share_ceiling");
  assert.equal(judgeGatewayFee({ feeAtomic: 1n, asset: OTHER }).code, "share_unknown");
  assert.equal(judgeGatewayFee({ feeAtomic: 0n, asset: OTHER }).ok, true);

  assert.equal(judgeGatewayFee({ feeAtomic: 1n, feeMint: USDC_MINT, asset: SOL }).code, "fee_mint_mismatch");
  assert.equal(judgeGatewayFee({ feeAtomic: -1n, asset: SOL }).code, "malformed_fee");
});

test("Preview warning stays silent for an unpriced token until an amount is known", () => {
  assert.equal(previewFeeWarning({ feeAtomic: 500n, asset: OTHER }), null);
  assert.equal(previewFeeWarning({ feeAtomic: 500n, asset: OTHER, amountAtomic: 1_000n }).code, "above_share_ceiling");
  assert.equal(previewFeeWarning({ feeAtomic: 5_000n, asset: SOL, amountAtomic: 1n }), null);
  assert.equal(previewFeeWarning({ feeAtomic: 10n ** 9n, asset: SOL }).code, "above_lamport_ceiling");
});

test("Relay gate refuses a fee above policy unless exactly that ask was approved", () => {
  const ask = { feeAtomic: 2_000_000_000n, asset: SOL, amountAtomic: 5_000_000_000n, gatewayUrl: GW, cluster: "mainnet-beta" };
  let blocked;
  assert.throws(() => assertGatewayFeeAllowed({ ...ask, approval: null }), (e) => {
    blocked = e;
    assert.ok(e instanceof GatewayFeeBlockedError);
    assert.equal(e.verdict.code, "above_lamport_ceiling");
    assert.match(e.message, /This gateway asks 2 SOL, more than the wallet accepts for a relay without asking you\. The limit is 0\.05 SOL\./);
    return true;
  });
  assert.doesNotThrow(() => assertGatewayFeeAllowed({ ...ask, feeAtomic: 5_000n, approval: null }));

  const approval = blocked.approval();
  assert.deepEqual(approval, { gatewayUrl: GW, cluster: "mainnet-beta", mint: SYSTEM_PROGRAM_ID, amountAtomic: 5_000_000_000n, feeAtomic: 2_000_000_000n });
  assert.doesNotThrow(() => assertGatewayFeeAllowed({ ...ask, approval }));
  for (const other of [
    { feeAtomic: 2_000_000_001n },
    { feeAtomic: 1_999_999_999n },
    { amountAtomic: 5_000_000_001n },
    { amountAtomic: 1n },
    { gatewayUrl: "https://other.example" },
    { cluster: "devnet" },
    { asset: USDC },
  ]) {
    assert.throws(() => assertGatewayFeeAllowed({ ...ask, ...other, approval }), GatewayFeeBlockedError, JSON.stringify(Object.keys(other)));
  }
});

test("A fee approval is used for one action and is gone afterwards, whether the action succeeds or fails", async () => {
  const slot = new FeeApprovalSlot();
  const approval = { gatewayUrl: GW, cluster: "mainnet-beta", mint: SYSTEM_PROGRAM_ID, amountAtomic: 5n, feeAtomic: 10n ** 9n };
  const ask = { feeAtomic: 10n ** 9n, asset: SOL, amountAtomic: 5n, gatewayUrl: GW, cluster: "mainnet-beta" };
  assert.equal(slot.current, null);

  const seen = await slot.runApproved(approval, async () => {
    assert.doesNotThrow(() => assertGatewayFeeAllowed({ ...ask, approval: slot.current }));
    return "done";
  });
  assert.equal(seen, "done");
  assert.equal(slot.current, null);
  assert.throws(() => assertGatewayFeeAllowed({ ...ask, approval: slot.current }), GatewayFeeBlockedError, "the next action asks again");

  await assert.rejects(slot.runApproved(approval, async () => { throw new Error("relay failed"); }), /relay failed/);
  assert.equal(slot.current, null, "a failed action also uses up the approval");
});

test("A malformed fee or a fee in another token can never be approved", () => {
  const approval = { gatewayUrl: GW, cluster: "mainnet-beta", mint: SYSTEM_PROGRAM_ID, amountAtomic: 10n ** 9n, feeAtomic: 1n };
  const base = { asset: SOL, amountAtomic: 10n ** 9n, gatewayUrl: GW, cluster: "mainnet-beta", approval };
  let mismatch;
  assert.throws(() => assertGatewayFeeAllowed({ ...base, feeAtomic: 1n, feeMint: USDC_MINT }), (e) => ((mismatch = e), e instanceof GatewayFeeBlockedError));
  assert.equal(mismatch.approval(), null);
  assert.throws(() => assertGatewayFeeAllowed({ ...base, feeAtomic: -5n }), GatewayFeeBlockedError);
  assert.equal(canApproveFee(judgeGatewayFee({ feeAtomic: 1n, feeMint: USDC_MINT, asset: SOL })), false);
  assert.equal(canApproveFee(judgeGatewayFee({ feeAtomic: 10n ** 10n, asset: SOL })), true);
  assert.equal(isFeeApproved(null, approval), false);
});

test("Rejected-fee wording names the fee, the reason and the normal ceiling", () => {
  const share = describeRejectedFee(judgeGatewayFee({ feeAtomic: 500_000n, asset: OTHER, amountAtomic: 1_000_000n }), OTHER);
  assert.equal(share.sentence, "This gateway asks 0.5 ABC, more than 10% of the amount you are moving. The limit is 0.1 ABC. A payment that has to open several new ledger pages can cost more; one made a little later may not have to.");
  const mint = describeRejectedFee(judgeGatewayFee({ feeAtomic: 1n, feeMint: USDC_MINT, asset: SOL }), SOL);
  assert.equal(mint.normal, null);
  assert.match(mint.sentence, /different token/);
});

test("One parser decides what a gateway amount is, for quotes and for fee planning alike", async () => {
  const plan = await loadLib("withdrawal-plan");
  assert.equal(plan.gatewayAmount("5000"), gatewayAmount("5000"));
  for (const bad of ["-1", "1.5", "0x10", "", "18446744073709551616", -3, 1.5, 7, 7n, null]) {
    assert.throws(() => plan.gatewayAmount(bad), RangeError, `must reject ${String(bad)}`);
    assert.throws(() => gatewayAmount(bad), RangeError);
  }
  await assert.rejects(
    plan.resolveSpendFeeQuote({ notes: [], assetId: [0, 0], targetAmount: 1n, fetchQuote: async () => ({ totalFeeAtomic: "-100" }) }),
    RangeError,
  );
});
