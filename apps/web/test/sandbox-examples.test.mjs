import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { SUITE_1IN_UNION, SUITE_2IN_UNION } from "@audren-xyz/sdk";
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";
import { loadLib } from "./helpers/load-lib.mjs";

const { SAMPLES } = await loadLib("sandbox-examples");

test("Only the linked balance examples use sample funds before opening a vault", async () => {
  const { BALANCE_EXAMPLES, balanceHref, balancePreviewFor } = await loadLib("balance-example");
  const from = (path) => {
    const params = new URL(path, "https://audren.xyz").searchParams;
    return balancePreviewFor(...["mode", "view", "sample", "preview"].map((key) => params.get(key)));
  };
  for (const [id, example] of Object.entries(BALANCE_EXAMPLES)) {
    const url = balanceHref(id, true);
    assert.equal(from(url), id);
    assert.equal(from(balanceHref(id)), null);
    assert.equal(from(url.replace("permissions", "wallet")), null);
    assert.equal(from(url.replace("balance", "verify")), null);
    assert.equal(from(url.replace(id, "unknown")), null);
    assert.equal(Number(example.balance.replaceAll(",", "").split(" ")[0]), Number(example.threshold) * 1.5);
  }
});

test("The public sandbox verifies each displayed example with the shipped browser prover", async () => {
  const wasm = await readFile(new URL("../public/wasm/audren_prover.wasm", import.meta.url));
  const prover = await AudrenWasmProver.fromBytes(wasm);
  // Fixed fixtures from wasm_prove_suite. The first is also the landing page example.
  assert.deepEqual(SAMPLES.map(({ suite, hasBob, start, amount, change }) => [suite, hasBob, start, amount, change]), [
    [SUITE_1IN_UNION, true, "50", "30", "20"],
    [SUITE_2IN_UNION, true, "50 + 18.50", "30", "38.50"],
    [SUITE_1IN_UNION, false, "50", "4.76", "45.24"],
  ]);
  for (const { suite, hasBob, name } of SAMPLES) {
    const result = prover.runSandboxSuite(suite, hasBob);
    assert.equal(result.verified, true, name);
    assert.ok(result.proofLen > 0, name);
  }
});

test("Sample payment, receipt and setup links agree on who pays the fee", async () => {
  const { exampleRoute, paymentGuideHref, sampleHref } = await loadLib("payment-example");
  for (const [id, payer] of [["token", "Gateway"], ["direct", "Alice"], ["sponsored", "Gateway"]]) {
    const href = new URL(sampleHref(exampleRoute(id)), "https://audren.xyz/");
    assert.equal(href.pathname, "/demo/");
    assert.equal(href.searchParams.get("mode"), "sandbox");
    const selected = exampleRoute(href.searchParams.get("sampleFee"));
    assert.equal(selected.id, id);
    assert.equal(selected.payer, payer);
    assert.equal(selected.feesHref, { token: "/faq/#costs", direct: "/faq/#direct-fees", sponsored: "/faq/#sponsored" }[id]);
    const receipt = new URL(sampleHref(selected, "receipt"), href);
    assert.equal(receipt.pathname, "/demo/");
    assert.equal(receipt.searchParams.get("mode"), "permissions");
    assert.equal(receipt.searchParams.get("view"), "verify");
    assert.equal(receipt.hash, "#sample-receipt");
    const fromReceipt = exampleRoute(receipt.searchParams.get("sampleFee"));
    assert.equal(sampleHref(fromReceipt), sampleHref(selected));
    for (const section of ["getting-started", "security"]) {
      const guide = new URL(paymentGuideHref(fromReceipt, section), receipt);
      assert.equal(guide.pathname, "/");
      assert.equal(guide.hash, "#" + section);
      assert.equal(exampleRoute(guide.searchParams.get("fee")).id, id);
    }
  }
  assert.equal(exampleRoute("unknown").id, "token");
});

test("Gateway fees, totals and change match the quoted micro-USDC for the first sample", async () => {
  const { GATEWAY_EXAMPLE: quote } = await loadLib("payment-example");
  const amount = Number(SAMPLES[0].amount);
  // gateway.audren.xyz, Mainnet, 2026-12-22 12:24 UTC, one input with change.
  for (const [microUSDC, fee, total, change] of [
    [215690, quote.firstFee, quote.firstTotal, quote.firstChange],
    [37344, quote.repeatFee, quote.repeatTotal, quote.repeatChange],
  ]) {
    assert.equal(fee, (microUSDC / 1_000_000).toFixed(2));
    assert.equal(total, (amount + microUSDC / 1_000_000).toFixed(2));
    assert.equal(change, (Number(SAMPLES[0].start) - amount - microUSDC / 1_000_000).toFixed(2));
  }
});

test("Sandbox links can select only a built-in sample and default to the private payment", async () => {
  const { sampleIndexFor } = await loadLib("sandbox-examples");
  assert.equal(sampleIndexFor("two-notes"), 1);
  assert.equal(sampleIndexFor("withdrawal"), 2);
  for (const id of [null, "payment", "unknown", "receipt", "vip-sol"]) {
    assert.equal(sampleIndexFor(id), 0);
  }
});

test("Balance previews verify both named examples and return only their check outcomes", async () => {
  const { checkBalanceExample } = await loadLib("permission-checks");
  const wasm = await readFile(new URL("../public/wasm/audren_prover.wasm", import.meta.url));
  const prover = await AudrenWasmProver.fromBytes(wasm);
  for (const [id, cluster] of [["vip-sol", "mainnet-beta"], ["otc-usdc", "devnet"]]) {
    const report = checkBalanceExample({ id, cluster }, prover);
    assert.deepEqual(Object.keys(report).sort(), ["checks", "verifiedOk"]);
    assert.equal(report.verifiedOk, true);
    assert.equal(report.checks.length, 6);
    for (const row of report.checks) {
      assert.deepEqual(Object.keys(row).sort(), ["label", "passed"]);
      assert.equal(row.passed, true, row.label);
    }
  }
  assert.throws(() => checkBalanceExample({ id: "unknown", cluster: "mainnet-beta" }, prover));
});

test("Devnet stays selected in the wallet, receipt and sandbox links without changing their actions", async () => {
  const { appHref, sampleHref, exampleRoute } = await loadLib("payment-example");
  const { balanceHref } = await loadLib("balance-example");
  for (const path of [balanceHref("vip-sol", true), balanceHref("otc-usdc"), "/demo/", "/demo/?tab=links#actions", "/demo/?mode=permissions", sampleHref(), sampleHref(exampleRoute("direct"), "receipt")]) {
    assert.equal(appHref(path, "mainnet-beta"), path);
    assert.equal(appHref(path, null), path);
    const devnet = appHref(path, "devnet");
    const linked = new URL(devnet, "https://audren.xyz");
    assert.equal(linked.searchParams.get("cluster"), "devnet");
    assert.equal(appHref(devnet, "devnet"), devnet);
    linked.searchParams.delete("cluster");
    assert.equal(linked.pathname + linked.search + linked.hash, path);
  }
});

test("The offline proof starts with a valid amount at every supported precision", async () => {
  const { sampleMinimumInput, U64_MAX } = await loadLib("permission-checks");
  const { checkAmount } = await loadLib("wallet-input");
  for (let decimals = 0; decimals <= 18; decimals++) {
    const input = sampleMinimumInput(decimals);
    assert.equal(input, decimals === 18 ? "1" : "100");
    const checked = checkAmount(input, decimals);
    assert.equal(checked.error, null);
    assert.ok(checked.amount > 0n && checked.amount <= U64_MAX);
  }
});

test("Proof minimum suggestions share less when a smaller positive amount exists", async () => {
  const { suggestedProofMinimum, formatThresholdDisplay, U64_MAX } = await loadLib("permission-checks");
  for (const [balance, expected] of [
    [0n, 0n], [1n, 1n], [2n, 1n], [9n, 4n], [29n, 10n], [5_613_000n, 2_000_000n],
    [U64_MAX, 9_000_000_000_000_000_000n],
  ]) {
    const minimum = suggestedProofMinimum(balance);
    assert.equal(minimum, expected);
    if (balance > 1n) assert.ok(minimum > 0n && minimum < balance);
  }
  assert.equal(formatThresholdDisplay(1n, 9, "SOL"), "1 lamport");
  assert.equal(formatThresholdDisplay(5_613_000n, 6, "USDC"), "5.613 USDC");
  assert.equal(formatThresholdDisplay(U64_MAX, 9, "SOL"), "18446744073.709551615 SOL");
});

test("Custom sample permissions expose a display report and only the current grant can be revoked", async () => {
  const { createPermissionSample } = await loadLib("permission-checks");
  const { WSOL_MINT } = await import("@audren-xyz/sdk");
  const wasm = await readFile(new URL("../public/wasm/audren_prover.wasm", import.meta.url));
  const prover = await AudrenWasmProver.fromBytes(wasm);
  const sample = createPermissionSample();
  const options = {
    targetAsset: { isNativeSol: true, mint: WSOL_MINT, symbol: "SOL", decimals: 9 },
    cluster: "devnet", minAmount: 20_000_000_000n, rec: "Example recipient", purp: "Membership",
    nowSec: 1_800_000_000, durationPreset: "7d", effectiveCadencePreset: "daily",
    ttlPreset: "5m", snapshotKind: "live",
  };
  const run = (id) => structuredClone(sample({ kind: "prove", id, options }, prover));
  const first = run(1);
  assert.equal(first.verifiedOk, true);
  assert.equal(first.sourceLabel, "synthetic_fixture");
  assert.equal(first.grant.minAmount, options.minAmount);
  assert.deepEqual(Object.keys(first.grant).sort(), ["minAmount", "mint", "purpose", "recipient"]);
  for (const key of ["in1", "in2", "imt", "presentation", "controller", "verifier", "forestRoots"]) {
    assert.equal(key in first, false, key);
  }
  options.minAmount = 10_000_000_000n;
  const second = run(2);
  assert.equal(second.grant.minAmount, options.minAmount);
  assert.throws(() => sample({ kind: "revoke", id: 1 }, prover), /Run the sample again/);
  const revoked = sample({ kind: "revoke", id: 2 }, prover);
  assert.equal(revoked.revoked, true);
  assert.match(revoked.revokeCheckDetail, /rejected.*revoked/);
  assert.throws(() => sample({ kind: "revoke", id: 2 }, prover), /Run the sample again/);
});

test("The local live worker accepts cloned snapshot data and releases its grant when cleared", async () => {
  const { createLivePermission, sampleSource } = await loadLib("permission-checks");
  const { WSOL_MINT, deriveAssetId } = await import("@audren-xyz/sdk");
  const prover = await AudrenWasmProver.fromBytes(await readFile(new URL("../public/wasm/audren_prover.wasm", import.meta.url)));
  const session = createLivePermission();
  const targetAsset = { isNativeSol: true, mint: WSOL_MINT, symbol: "SOL", decimals: 9 };
  const options = {
    targetAsset, cluster: "devnet", minAmount: 10_000_000n, rec: "Recipient", purp: "Membership",
    nowSec: 1_800_000_000, durationPreset: "7d", effectiveCadencePreset: "daily",
    ttlPreset: "5m", snapshotKind: "live",
  };
  // Exercise the real worker boundary with synthetic notes only.
  const { imt, sourceLabel, ...snapshot } = sampleSource(targetAsset, options.minAmount, deriveAssetId(new Uint8Array(32)));
  assert.equal(sourceLabel, "synthetic_fixture");
  const request = structuredClone({ kind: "prove", id: 42, options, source: { ...snapshot, spentNullifiers: [] } });
  const report = structuredClone(session.evaluate(request, prover));
  assert.equal(report.requestId, 42);
  assert.equal(report.verifiedOk, true);
  assert.ok(report.checks.every((check) => check.passed));
  assert.equal(report.sourceLabel, "live_vault");
  for (const key of ["in1", "in2", "imt", "presentation", "controller", "verifier", "forestRoots", "spentNullifiers"]) {
    assert.equal(key in report, false, key);
  }
  assert.throws(() => session.evaluate({ kind: "revoke", id: 43 }, prover), /again/);
  session.clear();
  assert.throws(() => session.evaluate({ kind: "revoke", id: 42 }, prover), /again/);
});

test("The dual-asset demo returns only a local SOL and USDC summary", async () => {
  const { createPermissionSample } = await loadLib("permission-checks");
  const prover = await AudrenWasmProver.fromBytes(await readFile(new URL("../public/wasm/audren_prover.wasm", import.meta.url)));
  const result = createPermissionSample()({ kind: "portfolio", cluster: "devnet", recipient: "", purpose: "" }, prover);
  assert.deepEqual(Object.keys(result).sort(), ["detail", "ok"]);
  assert.equal(result.ok, true, result.detail);
  assert.match(result.detail, /20 SOL.*10,000 USDC/);
});
