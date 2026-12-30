import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { IMT_RING, ImtClient, ImtShardClient, MAX_PERMISSION_PURPOSE_BYTES, SYSTEM_PROGRAM_ID, USDC_MINT, WSOL_MINT, digestToBytes, hashNullifier, imtShardOf } from "@audren-xyz/sdk";
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { SAMPLE_PRESETS, createLivePermission, createPermissionSample, fitPurpose, sampleSource, spentShards } = await loadLib("permission-checks");
const { assetIdOf, assetRef, sampleAssetVaults } = await loadLib("asset-discovery");
const { BALANCE_EXAMPLES } = await loadLib("balance-example");
const prover = await AudrenWasmProver.fromBytes(await readFile(new URL("../public/wasm/audren_prover.wasm", import.meta.url)));

const usdc = { mint: USDC_MINT, symbol: "USDC", decimals: 6, isNativeSol: false };
const minAmount = 1_000_000n;
const options = {
  cluster: "mainnet-beta", targetAsset: usdc, minAmount, rec: "Desk", purp: "Eligibility", nowSec: 1_800_000_000,
  durationPreset: "once", effectiveCadencePreset: "once", ttlPreset: "5m", snapshotKind: "live",
};
const usdcVaults = sampleAssetVaults([assetRef(usdc)]);
/** A live proof as the wallet asks for it: the ledger's own forest and spent notes, and the vaults read from Solana. */
function proveLive(extra = {}, assetVaults = usdcVaults, spentWith = () => new ImtClient()) {
  const { imt: _imt, sourceLabel: _label, ...source } = sampleSource(usdc, minAmount);
  const { nk, rho, basePos, localPath } = source.in1;
  const imt = spentWith(digestToBytes(hashNullifier(nk, rho, basePos + localPath)));
  const spent = spentShards(imt, [source.in1]);
  return createLivePermission().evaluate({ kind: "prove", id: 1, options: { ...options, ...extra }, source: { ...source, spent, assetVaults } }, prover);
}
/** A pool whose shard of `nf` holds these nullifiers, the first `folded` of them in its tree and the rest pending. */
function poolWith(nf, claims, folded) {
  const imt = new ImtClient();
  imt.shards[imtShardOf(nf)] = ImtShardClient.fromNullifiers(claims, folded);
  return imt;
}
/** Nullifiers of other people's notes in the shard of `nf`. */
function neighbours(nf, count) {
  const out = [];
  for (let i = 0; out.length < count; i++) {
    const other = nf.slice();
    new DataView(other.buffer).setUint32(8, i, true);
    if (imtShardOf(other) === imtShardOf(nf)) out.push(other);
  }
  return out;
}
const byLabel = (report, label) => report.checks.find((c) => c.label === label);

test("A live balance proof counts only against the pool's own vault of that token", () => {
  const good = proveLive();
  assert.equal(good.verifiedOk, true);
  assert.deepEqual(good.checks.filter((c) => !c.passed), []);
  assert.equal(good.grant.mint, USDC_MINT);

  // The proof names the token by a short id. Without the vault, or with one of another mint, nothing says which token it is.
  const wsol = assetRef({ mint: WSOL_MINT, decimals: 9, isNativeSol: false });
  for (const vaults of [[], sampleAssetVaults([wsol]), [{ ...usdcVaults[0], mintKey: WSOL_MINT }], [{ ...usdcVaults[0], decimals: 9 }]]) {
    assert.equal(proveLive({}, vaults).verifiedOk, false);
  }
});

test("A note that is spent backs no balance proof, also while its spend waits to be folded", () => {
  // The control: the shard is in use, other spends wait in it, and the note itself is unspent.
  for (const [waiting, folded] of [[3, 1], [IMT_RING, 0]]) {
    const report = proveLive({}, usdcVaults, (nf) => poolWith(nf, neighbours(nf, waiting), folded));
    assert.deepEqual(report.checks.filter((c) => !c.passed), [], `${waiting} spends, ${folded} folded`);
    assert.ok(byLabel(report, "Post-spend replay rejected").passed);
  }
  const spentIn = (folded) => (nf) => poolWith(nf, [...neighbours(nf, 1), nf], folded);
  assert.throws(() => proveLive({}, usdcVaults, spentIn(1)), /already present/, "pending");
  assert.throws(() => proveLive({}, usdcVaults, spentIn(2)), /already present/, "in the tree");
});

test("The shards handed to the proof are the pool's own, with what waits in them", () => {
  const { in1 } = sampleSource(usdc, minAmount);
  const nf = digestToBytes(hashNullifier(in1.nk, in1.rho, in1.basePos + in1.localPath));
  const claims = neighbours(nf, 5);
  const pool = poolWith(nf, claims, 2);
  assert.deepEqual(spentShards(pool, [in1, in1]), [{ shardId: imtShardOf(nf), claims, folded: 2 }]);
  // A verifier compares the snapshot with the account on Solana, which counts the pending ones apart.
  const [shard] = pool.snapshotFor([nf]);
  assert.deepEqual([shard.nextIdx, shard.pending], [3, claims.slice(2)]);
  assert.match(readSource("components/demo/DemoPermissionsView.tsx"), /spent: spentShards\(freshLedger\.imt, inputs\)/);
});

test("SOL and wrapped SOL are different assets, and the decimals are part of a token", () => {
  const listed = { mint: WSOL_MINT, decimals: 9 };
  assert.equal(assetRef({ ...listed, isNativeSol: true }).mint, SYSTEM_PROGRAM_ID);
  assert.equal(assetRef({ ...listed, isNativeSol: false }).mint, WSOL_MINT);
  const [sol, wsol] = sampleAssetVaults([assetRef({ ...listed, isNativeSol: true }), assetRef({ ...listed, isNativeSol: false })]);
  assert.notDeepEqual(sol.assetId, wsol.assetId);
  assert.notEqual(sol.assetKind, wsol.assetKind);
  assert.notDeepEqual(assetIdOf(usdc), assetIdOf({ ...usdc, decimals: 9 }));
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
