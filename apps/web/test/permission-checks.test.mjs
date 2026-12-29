import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { MAX_PERMISSION_PURPOSE_BYTES, SYSTEM_PROGRAM_ID, USDC_MINT, WSOL_MINT, deriveAssetId } from "@audren-xyz/sdk";
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { SAMPLE_PRESETS, createLivePermission, createPermissionSample, fitPurpose, sampleSource } = await loadLib("permission-checks");
const { sampleAssetVaults, vaultMint } = await loadLib("asset-discovery");
const { BALANCE_EXAMPLES } = await loadLib("balance-example");
const prover = await AudrenWasmProver.fromBytes(await readFile(new URL("../public/wasm/audren_prover.wasm", import.meta.url)));

const usdc = { mint: USDC_MINT, symbol: "USDC", decimals: 6, isNativeSol: false };
const minAmount = 1_000_000n;
const options = {
  cluster: "mainnet-beta", targetAsset: usdc, minAmount, rec: "Desk", purp: "Eligibility", nowSec: 1_800_000_000,
  durationPreset: "once", effectiveCadencePreset: "once", ttlPreset: "5m", snapshotKind: "live",
};
/** A live proof as the wallet asks for it: the ledger's own forest and spent notes, and the vaults read from Solana. */
function proveLive(extra = {}, vaults = sampleAssetVaults([USDC_MINT])) {
  const { imt: _imt, sourceLabel: _label, ...source } = sampleSource(usdc, minAmount, deriveAssetId(USDC_MINT));
  return createLivePermission().evaluate({ kind: "prove", id: 1, options: { ...options, ...extra }, source: { ...source, spentNullifiers: [], assetVaults: vaults } }, prover);
}
const byLabel = (report, label) => report.checks.find((c) => c.label === label);

test("A live balance proof counts only against the pool's own vault of that token", () => {
  const good = proveLive();
  assert.equal(good.verifiedOk, true);
  assert.deepEqual(good.checks.filter((c) => !c.passed), []);
  assert.equal(good.grant.mint, USDC_MINT);

  // The proof names the token by a short id. Without the vault, or with one of another mint, nothing says which token it is.
  for (const vaults of [[], sampleAssetVaults([WSOL_MINT]), [{ ...sampleAssetVaults([USDC_MINT])[0], mintKey: WSOL_MINT }]]) {
    assert.equal(proveLive({}, vaults).verifiedOk, false);
  }
});

test("SOL and wrapped SOL are named by different vaults", () => {
  assert.equal(vaultMint({ mint: WSOL_MINT, isNativeSol: true }), SYSTEM_PROGRAM_ID);
  assert.equal(vaultMint({ mint: WSOL_MINT, isNativeSol: false }), WSOL_MINT);
  const [sol, wsol] = sampleAssetVaults([SYSTEM_PROGRAM_ID, WSOL_MINT]);
  assert.notDeepEqual(sol.assetId, wsol.assetId);
  assert.notEqual(sol.assetKind, wsol.assetKind);
});

test("A proof about an old state of the pool is refused, and the check says why and what to do", () => {
  const LABEL = "Proof about an old state of the pool rejected";
  for (const report of [proveLive(), createPermissionSample()({ kind: "prove", id: 1, options }, prover)]) {
    const check = byLabel(report, LABEL);
    assert.equal(check.passed, true);
    assert.match(check.detail, /older state of the pool.*may have been spent since.*new proof/);
    assert.doesNotMatch(check.detail, /snapshot_too_old|slots?\b/);
  }
  // A proof about one agreed past moment is meant to be old.
  const past = proveLive({ snapshotKind: "historical" });
  assert.equal(past.verifiedOk, true);
  assert.equal(byLabel(past, LABEL), undefined);
});

test("A purpose is cut where the SDK's limit is, between two characters, and a full one still proves", () => {
  const bytes = (s) => new TextEncoder().encode(s).length;
  const max = MAX_PERMISSION_PURPOSE_BYTES;
  assert.equal(fitPurpose("Trading eligibility"), "Trading eligibility");
  assert.equal(fitPurpose("a".repeat(max)).length, max);
  assert.equal(fitPurpose("a".repeat(max + 1)).length, max);
  // Two, three and four bytes per character; none is split.
  for (const [char, size] of [["é", 2], ["€", 3], ["🙂", 4]]) {
    const cut = fitPurpose("a" + char.repeat(max));
    assert.equal(cut, "a" + char.repeat(Math.floor((max - 1) / size)), char);
  }
  assert.ok(bytes(`${fitPurpose("x".repeat(5_000), " (USDC leg)")} (USDC leg)`) === max);

  const full = fitPurpose("p".repeat(2_000));
  assert.equal(proveLive({ purp: full }).verifiedOk, true);
  assert.throws(() => proveLive({ purp: `${full}p` }), /at most 1024 bytes/);
  const both = createPermissionSample()({ kind: "portfolio", cluster: "mainnet-beta", recipient: "Desk", purpose: full }, prover);
  assert.equal(both.ok, true, both.detail);

  const form = readSource("components/demo/DemoPermissionsView.tsx");
  assert.match(form, /name="permissionPurpose"[\s\S]{0,250}fitPurpose\(e\.target\.value\)/);
});

test("The example on the page is made for the audience the page names", () => {
  for (const [id, example] of Object.entries(BALANCE_EXAMPLES)) assert.equal(SAMPLE_PRESETS[id].recipient, example.audience, id);
});
