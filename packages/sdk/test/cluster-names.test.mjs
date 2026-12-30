// A cluster has one name in everything that is derived from it. With two spellings a wallet would have two sets of claim
// links and first contacts, and find only those of the spelling it asks with.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import * as sdk from "../dist/index.js";
import { buildMockLedgerAccounts, mockAsset, mockAssetVault } from "./mock-ledger.mjs";

const fill = (byte, length = 32) => new Uint8Array(length).fill(byte);
const SPELLINGS = {
  "mainnet-beta": ["mainnet-beta", "mainnet", "Mainnet-Beta", " MAINNET ", sdk.CLUSTER_ID_MAINNET, `${sdk.CLUSTER_ID_MAINNET}\n`],
  devnet: ["devnet", " Devnet", sdk.CLUSTER_ID_DEVNET],
  localnet: ["localnet", "LocalNet "],
};
const same = (values, label) => values.forEach((value) => assert.deepEqual(value, values[0], label));
const seed = fill(0x31);
const wallet = sdk.AudrenWallet.fromSeed(seed);
const { NATIVE_SOL_ASSET } = sdk;

test("every way to write a cluster gives its one name, and other names stay as they are", () => {
  for (const [name, spellings] of Object.entries(SPELLINGS)) for (const text of spellings) assert.equal(sdk.canonicalClusterName(text), name, text);
  const own = sdk.base58Encode(fill(7));
  for (const other of ["my-Validator", own, sdk.CLUSTER_ID_DEVNET.toLowerCase()]) assert.equal(sdk.canonicalClusterName(` ${other} `), other);
  for (const nothing of ["", "  ", undefined, null, 5]) assert.throws(() => sdk.canonicalClusterName(nothing), /mainnet-beta/, String(nothing));
});

const { cluster_aliases: aliases } = JSON.parse(readFileSync(new URL("../../../spec/test-vectors.json", import.meta.url), "utf8"));
test("vectors: cluster names", { skip: aliases ? false : "spec/test-vectors.json has no cluster_aliases yet" }, () => {
  assert.ok(aliases.length > 0);
  for (const { input, canonical } of aliases) assert.equal(sdk.canonicalClusterName(input), canonical, JSON.stringify(input));
});

test("claim links, first contacts, ids and token names do not depend on how the cluster is written", () => {
  const bob = sdk.AudrenWallet.fromSeed(fill(0x32));
  for (const [name, spellings] of Object.entries(SPELLINGS)) {
    same(spellings.map((cluster) => sdk.deriveSenderBearerSeed(seed, 3, { cluster })), `claim link on ${name}`);
    same(spellings.map((cluster) => sdk.deriveFirstContactCoins(seed, sdk.digestToBytes(bob.ownerPk), bob.xwingPk, fill(1, 11), { cluster })), `first contact on ${name}`);
    same(spellings.map((cluster) => sdk.getWellKnownTokens(cluster)), `tokens on ${name}`);
    if (name !== "localnet") same(spellings.map((cluster) => sdk.clusterId(cluster)), `id of ${name}`);
  }
  assert.equal(sdk.lookupWellKnownToken(sdk.USDC_MINT, "mainnet")?.symbol, "USDC");
});

test("a wallet recovered as mainnet finds the links it made as mainnet-beta", async () => {
  const link = sdk.createSenderBearerClaimLink(seed, 0, NATIVE_SOL_ASSET, { cluster: "mainnet-beta" });
  const memo = sdk.sealBearerFundingMemo(link.wallet, 5n, sdk.deriveAssetId(NATIVE_SOL_ASSET.mint, NATIVE_SOL_ASSET.decimals), fill(1, 12));
  const ledger = sdk.AudrenLedgerState.fromGmaVerified(
    buildMockLedgerAccounts({ leaves: [memo.cm], memos: [{ globalPos: 0, flags: sdk.MEMO_FLAG.DEPOSIT_SB, viewTag: memo.viewTag, payload: memo.backup55 }], mails: [] }),
  );
  const rpc = { getAccountInfo: async () => null, getMultipleAccountsRich: async (keys) => keys.map(() => null), getProgramAccounts: async () => [], getSlot: async () => 1 };
  const found = await sdk.recoverWalletPortfolio(wallet, rpc, { cluster: "mainnet", ledger });
  assert.equal(found.cluster, "mainnet-beta");
  assert.deepEqual(found.claimLinks.claimable.map((l) => l.link), [link.link]);
  assert.equal(found.claimLinks.nextUnusedIndex, 1n);
  const notSearched = await sdk.recoverWalletPortfolio(wallet, rpc, { cluster: "mainnet", ledger, includeClaimLinks: false });
  assert.equal(notSearched.claimLinks.nextUnusedIndex, undefined, "nobody looked, so no index is known to be free");
  sdk.clearSenderBearerScanCache();
  for (const cluster of ["mainnet", "mainnet-beta"]) sdk.scanSenderBearerLinks(seed, ledger, { cluster });
  assert.equal(sdk.getSenderBearerScanCacheStats().scopes, 1, "one cache entry per cluster");
});

test("receipts and disclosure bundles are compared by the cluster, not by its spelling", () => {
  const receipt = (cluster, globalPos = 0) =>
    sdk.createPaymentReceipt({ cluster, globalPos, asset: NATIVE_SOL_ASSET, amount: 5n + BigInt(globalPos), ownerPk: wallet.ownerPk, rho: sdk.digestFromSeed("t", fill(globalPos)), nowMs: 1 });
  same(SPELLINGS["mainnet-beta"].map((cluster) => receipt(cluster)), "receipt");
  assert.equal(receipt("mainnet").cluster, "mainnet-beta");
  same(["devnet", " Devnet", sdk.CLUSTER_ID_DEVNET].map((cluster) => sdk.encodeTxViewKey({ ...receipt("devnet"), cluster })), "audtx1");

  const page = (r) => ({ leafCommitmentHex: r.commitmentHex });
  const check = (written, expectedCluster) => {
    const r = { ...receipt("mainnet-beta"), cluster: written };
    return sdk.verifyPaymentReceipt(r, { expectedCluster, ...page(r) }).reason ?? "";
  };
  assert.doesNotMatch(check("mainnet", "mainnet-beta"), /Cluster/);
  assert.doesNotMatch(check("mainnet-beta", "Mainnet"), /Cluster/);
  assert.match(check("mainnet", "devnet"), /Cluster/);
  assert.match(check(" ", "mainnet-beta"), /Malformed/);
});

test("a cluster is named only for the pool that was made for it", async () => {
  const note = sdk.sealSelfBackupDeterministic(wallet.selfBackupKey, wallet.ownerPk, 5n, sdk.deriveNativeSolAssetId(), fill(1, 12));
  /** An honest RPC of a pool that was made for `cluster`. */
  const serve = (cluster) => {
    const { accounts } = buildMockLedgerAccounts({
      leaves: [note.cm],
      memos: [{ globalPos: 0, flags: sdk.MEMO_FLAG.DEPOSIT_SB, viewTag: note.viewTag, payload: note.backup55 }],
      clusterId: sdk.clusterId(cluster),
    });
    const time = new Uint8Array(40);
    new DataView(time.buffer).setBigInt64(32, 1_700_000_000n, true);
    accounts.set(sdk.SYSVAR_CLOCK_ID, { data: time, owner: sdk.SYSVAR_OWNER_ID });
    accounts.set(...mockAssetVault(sdk.SYSTEM_PROGRAM_ID));
    return { getAccountInfo: async (k) => accounts.get(k) ?? null, getMultipleAccountsRich: async (keys) => keys.map((k) => accounts.get(k) ?? null) };
  };
  const [mainnet, devnet] = [serve("mainnet-beta"), serve("devnet")];
  const wrongNetwork = /another Solana network than (mainnet-beta|devnet)/;
  const key = wallet.ivkBech32();
  const receipt = (cluster) => sdk.createPaymentReceipt({ cluster, globalPos: 0, asset: NATIVE_SOL_ASSET, amount: 5n, ownerPk: wallet.ownerPk, rho: note.rho });

  const onDevnet = await sdk.inspectReadOnlyViewingKeyOnChain(key, devnet, { cluster: "devnet" });
  assert.deepEqual([onDevnet.ok, onDevnet.cluster], [true, "devnet"]);
  const byExpectation = await sdk.verifyAudrenDisclosure(key, devnet, { expectedCluster: "devnet" });
  assert.deepEqual([byExpectation.ok, byExpectation.cluster], [true, "devnet"]);
  for (const [what, result] of Object.entries({
    "a viewing key, default options": sdk.inspectReadOnlyViewingKeyOnChain(key, devnet),
    "a viewing key, expected on mainnet": sdk.verifyAudrenDisclosure(key, devnet, { expectedCluster: "mainnet-beta" }),
    "a receipt": sdk.verifyAudrenDisclosure(receipt("mainnet-beta"), devnet),
    "a bundle": sdk.verifyAudrenDisclosure(sdk.createSelectiveDisclosureBundle({ label: "x", receipts: [receipt("mainnet-beta")] }), devnet),
    "a receipt of devnet on mainnet": sdk.verifyAudrenDisclosure(receipt("devnet"), mainnet),
  })) {
    const { ok, reason } = await result;
    assert.equal(ok, false, what);
    assert.match(reason, wrongNetwork, what);
  }
  assert.equal((await sdk.verifyAudrenDisclosure(receipt("devnet"), devnet)).ok, true);
  const torn = await sdk.verifyAudrenDisclosure(key, devnet, { cluster: "devnet", expectedCluster: "mainnet-beta" });
  assert.deepEqual([torn.ok, /name two networks/.test(torn.reason)], [false, true]);
  assert.equal((await sdk.verifyAudrenDisclosure(key, devnet, { cluster: "devnet", expectedCluster: " Devnet" })).ok, true);

  assert.equal((await sdk.fetchFinalizedPoolSnapshot(devnet, { cluster: "devnet" })).cluster, "devnet");
  await assert.rejects(sdk.fetchFinalizedPoolSnapshot(devnet), wrongNetwork);
  await assert.rejects(sdk.fetchFinalizedPoolSnapshot(mainnet, { cluster: "devnet" }), wrongNetwork);
  const ledger = await sdk.AudrenLedgerState.syncFromRpc(devnet);
  assert.throws(() => sdk.scanSenderBearerLinks(seed, ledger, { cluster: "mainnet-beta" }), wrongNetwork, "no index is free on a network nobody looked at");
});

test("a snapshot taken without the clock of the chain is refused when the clock is required", async () => {
  const { accounts } = buildMockLedgerAccounts({ leaves: [] });
  const rpc = { getMultipleAccountsRich: async (keys) => keys.map((k) => accounts.get(k) ?? null) };
  const without = await sdk.fetchFinalizedPoolSnapshot(rpc);
  assert.deepEqual([without.slot, without.unixTimestamp], [undefined, undefined]);
  await assert.rejects(sdk.fetchFinalizedPoolSnapshot(rpc, { requireOnChainClock: true }), /Clock|C1ock/);
  // Bytes at that address that the clock's owner did not write are no clock.
  const time = new Uint8Array(40);
  new DataView(time.buffer).setBigInt64(32, 1_700_000_000n, true);
  accounts.set(sdk.SYSVAR_CLOCK_ID, { data: time, owner: sdk.SYSTEM_PROGRAM_ID });
  await assert.rejects(sdk.fetchFinalizedPoolSnapshot(rpc, { requireOnChainClock: true }), /Clock|C1ock/);
  accounts.set(sdk.SYSVAR_CLOCK_ID, { data: time, owner: sdk.SYSVAR_OWNER_ID });
  assert.equal((await sdk.fetchFinalizedPoolSnapshot(rpc, { requireOnChainClock: true })).unixTimestamp, 1_700_000_000);
});

test("a permission grant is the same grant however either side writes the cluster", () => {
  const terms = { ...NATIVE_SOL_ASSET, minAmount: 5n, recipient: "shop.example", purpose: "Entry" };
  const approve = (cluster) => new sdk.WalletPermissionController().approveGrant({ ...terms, cluster, validFromSec: 1, validUntilSec: 100, proofTtlSec: 60, singleUse: true, grantId: fill(9) });
  assert.equal(approve(" Mainnet").cluster, "mainnet-beta");
  for (const [written, expected] of [["mainnet", "mainnet-beta"], ["mainnet-beta", "mainnet"], [sdk.CLUSTER_ID_MAINNET, "mainnet"]]) {
    new sdk.PermissionProofVerifier().registerGrant({ ...approve("mainnet"), cluster: written }, { ...terms, cluster: expected });
  }
  for (const wrong of ["devnet", "", 5]) {
    assert.throws(
      () => new sdk.PermissionProofVerifier().registerGrant({ ...approve("mainnet"), cluster: wrong }, terms),
      (err) => err instanceof sdk.PermissionGrantRejectedError && err.code === "cluster_mismatch",
      String(wrong),
    );
  }
  const request = {
    grantId: fill(9), requestNonce: fill(2), periodIndex: 0n, issuedAtSec: 1, notBeforeSec: 1, expiresAtSec: 9,
    snapshot: { slot: 1n, epoch: 0, forestSeq: 1, forestHash: fill(3), imtShards: [] },
  };
  same(SPELLINGS["mainnet-beta"].map((cluster) => sdk.computePermissionChallenge({ ...approve("mainnet"), cluster }, request)), "challenge");
});
