import assert from "node:assert/strict";
import test from "node:test";
import { WSOL_MINT } from "@audren-xyz/sdk";
import { loadLib } from "./helpers/load-lib.mjs";

const { gatewaySettings } = await loadLib("gateway-settings");
const base = {
  cluster: "mainnet-beta", pricingMode: "cost-recovery", priceOracle: "jupiter",
  feeOwner: "", dailyCapSol: "0.25", marginPct: "5", staticSolUsd: "", corsOrigins: "*",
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

test("Allowed origins come out as browsers send them, and an entry that could never match is refused", () => {
  const cors = (corsOrigins) => gatewaySettings({ ...base, corsOrigins });
  assert.equal(cors("*").vars.CORS_ORIGINS, undefined);
  assert.equal(cors("https://a.example, *").vars.CORS_ORIGINS, undefined);
  assert.equal(cors(" https://App.Example.com/ ,http://localhost:3000,https://app.example.com:443").vars.CORS_ORIGINS, "https://app.example.com,http://localhost:3000");
  assert.equal(cors("chrome-extension://abcdefghijklmnop").vars.CORS_ORIGINS, "chrome-extension://abcdefghijklmnop");
  for (const bad of ["", " , ", "app.example.com", "https://a.example, nonsense", "https://a.example/app", "https://a.example?x=1", "https://u@a.example", "https://", "https://*.example.com", "x-app://*"]) {
    assert.equal(cors(bad).firstInvalid, "corsOrigins", bad);
    assert.equal(cors(bad).vars, null);
  }
});

test("Static pricing needs a positive Mainnet price, Devnet permits its documented default and hidden settings stay inactive", () => {
  const fixed = { ...base, priceOracle: "static" };
  assert.equal(gatewaySettings(fixed).firstInvalid, "staticSolUsd");
  assert.equal(gatewaySettings({ ...fixed, staticSolUsd: "25.20" }).vars.SOL_PRICE_USD, "25.2");
  assert.equal(gatewaySettings({ ...fixed, cluster: "devnet" }).vars.SOL_PRICE_USD, undefined);
  assert.equal(gatewaySettings({ ...fixed, cluster: "devnet", staticSolUsd: "-1" }).vars, null);
  assert.deepEqual(gatewaySettings({ ...fixed, pricingMode: "subsidized", marginPct: "99" }).vars, { MAX_DAILY_SPONSORED_SOL: "0.25" });
});

test("The generated Worker config leaves no address outside the operator's own domain", async () => {
  const { gatewayWranglerConfig } = await loadLib("gateway-settings");
  const { readFileSync } = await import("node:fs");
  const own = readFileSync(new URL("../wrangler.jsonc", import.meta.url), "utf8").replace(/^\s*\/\/.*$/gm, "");
  for (const text of [gatewayWranglerConfig("mainnet-beta", { CLUSTER: "mainnet-beta" }), gatewayWranglerConfig("devnet", {}), own]) {
    const config = JSON.parse(text);
    // Pinned to true, workers.dev would stay on next to a route and bypass a rate-limiting rule on that route's zone.
    assert.equal("workers_dev" in config, false);
    assert.equal(config.preview_urls, false);
  }
  assert.deepEqual(JSON.parse(gatewayWranglerConfig("devnet", { A: "1" })).vars, { A: "1" });
});
