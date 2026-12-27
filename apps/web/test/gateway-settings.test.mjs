import assert from "node:assert/strict";
import test from "node:test";
import { WSOL_MINT } from "@audren-xyz/sdk";
import { loadLib } from "./helpers/load-lib.mjs";

const { gatewaySettings } = await loadLib("gateway-settings");
const base = {
  cluster: "mainnet-beta", pricingMode: "cost-recovery", priceOracle: "jupiter",
  feeOwner: "", dailyCapSol: "0.25", marginPct: "5", staticSolUsd: "",
};

test("Gateway configuration preserves explicit limits including a zero daily budget and a one-lamport cap", () => {
  for (const cap of ["0", "0.000000001", "0.25", "1000"]) {
    const output = gatewaySettings({ ...base, dailyCapSol: cap, marginPct: "0.29", feeOwner: WSOL_MINT });
    assert.deepEqual(output.errors, {});
    assert.deepEqual(output.vars, { FEE_OWNER: WSOL_MINT, MAX_DAILY_SPONSORED_SOL: cap, MARGIN_BPS: "29" });
  }
  assert.equal(gatewaySettings({ ...base, marginPct: "0" }).vars.MARGIN_BPS, "0");
});

test("Invalid builder entries never silently turn into deployment defaults or a clamped margin", () => {
  for (const dailyCapSol of ["", " ", "-1", "1e3", "1001", "0.0000000001", "NaN", "0,5"]) {
    const result = gatewaySettings({ ...base, dailyCapSol });
    assert.equal(result.firstInvalid, "dailyCapSol");
    assert.equal(result.vars, null);
  }
  for (const marginPct of ["", "0.001", "-0.5", "55", "5e-1"]) {
    assert.equal(gatewaySettings({ ...base, marginPct }).firstInvalid, "marginPct");
  }
  const combined = gatewaySettings({ ...base, marginPct: "55", feeOwner: "incomplete", dailyCapSol: "-99" });
  assert.equal(combined.vars, null);
  assert.deepEqual(Object.keys(combined.errors), ["feeOwner", "marginPct", "dailyCapSol"]);
});

test("Static pricing needs a positive Mainnet price, Devnet permits its documented default and hidden settings stay inactive", () => {
  const fixed = { ...base, priceOracle: "static" };
  assert.equal(gatewaySettings(fixed).firstInvalid, "staticSolUsd");
  assert.equal(gatewaySettings({ ...fixed, staticSolUsd: "25.20" }).vars.SOL_PRICE_USD, "25.2");
  assert.equal(gatewaySettings({ ...fixed, cluster: "devnet" }).vars.SOL_PRICE_USD, undefined);
  assert.equal(gatewaySettings({ ...fixed, cluster: "devnet", staticSolUsd: "-1" }).vars, null);
  assert.deepEqual(gatewaySettings({ ...fixed, pricingMode: "subsidized", marginPct: "99" }).vars, { MAX_DAILY_SPONSORED_SOL: "0.25" });
});
