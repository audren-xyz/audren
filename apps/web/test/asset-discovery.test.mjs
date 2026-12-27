import assert from "node:assert/strict";
import test from "node:test";
import {
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  USDC_MINT,
  base58Encode,
  deriveMetaplexMetadataPda,
  shortMintLabel,
} from "@audren-xyz/sdk";
import { loadLib } from "./helpers/load-lib.mjs";

const { discoverDynamicAssets, tokenLabel } = await loadLib("asset-discovery");

const PID = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";
const FAKE_USDC = base58Encode(new Uint8Array(32).fill(21));
const HONEST = base58Encode(new Uint8Array(32).fill(22));

function splMint(decimals) {
  const d = new Uint8Array(82);
  d[44] = decimals;
  d[45] = 1;
  return d;
}

test("A single-mint fee retry resolves the active rate without refreshing cached balances", async () => {
  const { readIssuerFee } = await loadLib("asset-discovery");
  const token = { mint: HONEST, decimals: 9, detailsUnavailable: true, balanceUnavailable: true };
  const data = new Uint8Array(278);
  data.set(splMint(9));
  data[165] = 1;
  const view = new DataView(data.buffer);
  view.setUint16(166, 1, true);
  view.setUint16(168, 108, true);
  view.setBigUint64(250, 12n, true);
  view.setUint16(258, 100, true);
  view.setBigUint64(260, 40n, true);
  view.setBigUint64(268, 42n, true);
  view.setUint16(276, 200, true);
  const rpc = {
    getAccountInfo: async () => ({ owner: TOKEN_2022_PROGRAM_ID, data }),
    getEpochInfo: async () => ({ epoch: 39 }),
  };
  assert.deepEqual(await readIssuerFee(rpc, token), {
    hasTransferFee: true, transferFeeBps: 100, transferFeeMax: 12n, transferFeeEpochUnknown: false,
  });
  rpc.getEpochInfo = async () => ({ epoch: 40 });
  const next = await readIssuerFee(rpc, token);
  assert.equal(next.transferFeeBps, 200);
  assert.equal(next.transferFeeMax, 42n);
  assert.equal({ ...token, ...next }.balanceUnavailable, true);
  await assert.rejects(readIssuerFee(rpc, { ...token, decimals: 8 }), /transfer settings/);
  await assert.rejects(readIssuerFee({ ...rpc, getAccountInfo: async () => null }, token), /issuer fee/);
  rpc.getEpochInfo = async () => { throw new Error("Offline"); };
  await assert.rejects(readIssuerFee(rpc, token), /issuer fee/);
});

function metaplex(name, symbol) {
  const enc = new TextEncoder();
  const n = enc.encode(name);
  const s = enc.encode(symbol);
  const d = new Uint8Array(65 + 4 + n.length + 4 + s.length);
  d[0] = 4;
  const dv = new DataView(d.buffer);
  dv.setUint32(65, n.length, true);
  d.set(n, 69);
  dv.setUint32(69 + n.length, s.length, true);
  d.set(s, 73 + n.length);
  return d;
}

function fakeRpc() {
  const accounts = new Map([
    [FAKE_USDC, { owner: SPL_TOKEN_PROGRAM_ID, data: splMint(6) }],
    [deriveMetaplexMetadataPda(FAKE_USDC), { owner: "meta", data: metaplex("USD Coin", "USDC") }],
    [HONEST, { owner: SPL_TOKEN_PROGRAM_ID, data: splMint(9) }],
    [deriveMetaplexMetadataPda(HONEST), { owner: "meta", data: metaplex("Foo Token", "FOO") }],
    [USDC_MINT, { owner: SPL_TOKEN_PROGRAM_ID, data: splMint(6) }],
  ]);
  const log = [];
  return {
    log,
    async getBalance() {
      log.push(["getBalance"]);
      return 0n;
    },
    async call(method, params) {
      log.push([method, params[0]]);
      return { value: [] };
    },
    async getEpochInfo() {
      return { epoch: 700 };
    },
    async discoverPoolMints(programId, extra, epoch) {
      log.push(["discoverPoolMints", programId, extra, epoch]);
      return {
        mints: [],
        classicSplMints: [],
        poolAccounts: [
          { mint: FAKE_USDC, tokenProgram: SPL_TOKEN_PROGRAM_ID, vaultAta: "x" },
          { mint: HONEST, tokenProgram: SPL_TOKEN_PROGRAM_ID, vaultAta: "y" },
        ],
      };
    },
    async getMultipleAccountsRich(keys) {
      log.push(["getMultipleAccountsRich", keys.slice()]);
      return keys.map((k) => {
        const a = accounts.get(k);
        return a ? { lamports: 1n, executable: false, owner: a.owner, data: a.data } : null;
      });
    },
  };
}

test("A mint that names itself USDC is shown by its address, never as USDC", async () => {
  const assets = await discoverDynamicAssets({ rpc: fakeRpc(), cluster: "mainnet-beta", walletAddress: null, programId: PID });
  const fake = assets.find((a) => a.mint === FAKE_USDC);
  assert.equal(fake.symbol, shortMintLabel(FAKE_USDC));
  assert.equal(fake.verified, false);
  assert.equal(fake.registeredTokenVault, true);
  assert.equal(/usd/i.test(fake.name), false);
  assert.equal(tokenLabel(fake), `${shortMintLabel(FAKE_USDC)} (unverified)`);

  const real = assets.find((a) => a.mint === USDC_MINT);
  assert.equal(real.symbol, "USDC");
  assert.equal(real.verified, true);
  assert.equal(real.registeredTokenVault, false, "registry membership does not imply the pool has opened a vault");
  assert.equal(tokenLabel(real), "USDC");
  assert.equal(assets.filter((a) => a.symbol === "USDC").length, 1);

  const honest = assets.find((a) => a.mint === HONEST);
  assert.equal(honest.symbol, "FOO");
  assert.equal(honest.verified, false);
  assert.equal(tokenLabel(honest), "FOO (unverified)");
  assert.equal(tokenLabel(assets.find((a) => a.isNativeSol)), "SOL");
});

test("Asset lookups read every pool mint and depend only on public inputs", async () => {
  const rpc = fakeRpc();
  await discoverDynamicAssets({ rpc, cluster: "mainnet-beta", walletAddress: null, programId: PID });
  const pool = rpc.log.filter((c) => c[0] === "discoverPoolMints");
  assert.equal(pool.length, 1, "every registered asset vault is listed in one query");
  assert.deepEqual(pool[0].slice(1), [PID, [], 0]);
  const reads = rpc.log.filter((c) => c[0] === "getMultipleAccountsRich");
  assert.equal(reads.length, 2, "one mint batch and one metadata batch");
  assert.ok(reads[0][1].includes(FAKE_USDC) && reads[0][1].includes(HONEST), "metadata is read for every pool mint");


  const second = fakeRpc();
  await discoverDynamicAssets({ rpc: second, cluster: "mainnet-beta", walletAddress: null, programId: PID, extraMints: [] });
  assert.deepEqual(second.log, rpc.log, "the same requests are made on every run for the same public inputs");
});

test("Pool discovery failing leaves wallet and registry assets intact", async () => {
  const rpc = fakeRpc();
  rpc.discoverPoolMints = async () => {
    throw new Error("403");
  };
  const assets = await discoverDynamicAssets({ rpc, cluster: "mainnet-beta", walletAddress: null, programId: PID });
  assert.ok(assets.some((a) => a.mint === USDC_MINT));
  assert.equal(assets.find((a) => a.mint === USDC_MINT).registeredTokenVault, undefined, "a failed listing is not evidence of a missing vault");
  assert.equal(assets.some((a) => a.mint === FAKE_USDC), false);
});

test("Public balances apply only to the connected wallet that requested the snapshot", async () => {
  const { assetsForWallet } = await loadLib("asset-discovery");
  const snapshot = { owner: "first", assets: [{ symbol: "SOL", publicBalance: 202n, canonicalPublicBalance: 101n }] };
  assert.equal(assetsForWallet(snapshot, "first"), snapshot.assets);
  const [pending] = assetsForWallet(snapshot, "next");
  assert.deepEqual([pending.publicBalance, pending.canonicalPublicBalance, pending.balanceUnavailable], [0n, 0n, true]);
  assert.equal(assetsForWallet({ ...snapshot, owner: null }, "first")[0].balanceUnavailable, true);
  assert.equal(assetsForWallet(snapshot, null)[0].canonicalPublicBalance, 0n);
  assert.equal(snapshot.assets[0].publicBalance, 202n);
});

test("A partial refresh cannot substitute native SOL for a pending token or Card", async () => {
  const { selectedAsset, NATIVE_SOL_ASSET_KEY } = await loadLib("asset-discovery");
  const sol = { assetKey: NATIVE_SOL_ASSET_KEY, shieldedBalance: 500n };
  const usdc = { assetKey: USDC_MINT, shieldedBalance: 20n };
  const token = { assetKey: HONEST, shieldedBalance: 0n };
  assert.equal(selectedAsset([], HONEST), null);
  assert.equal(selectedAsset([sol, usdc], HONEST), null);
  assert.equal(selectedAsset([sol, usdc], USDC_MINT), usdc);
  assert.equal(selectedAsset([sol, usdc, token], HONEST), token);
  assert.equal(selectedAsset([sol, usdc, token], NATIVE_SOL_ASSET_KEY), sol);
});

test("A typed minimum keeps its currency as proof options load, reorder or disappear", async () => {
  const { proofAssetChoice, NATIVE_SOL_ASSET_KEY } = await loadLib("asset-discovery");
  const sol = { assetKey: NATIVE_SOL_ASSET_KEY };
  const usdc = { assetKey: USDC_MINT };
  const custom = { assetKey: HONEST };
  const draft = proofAssetChoice([sol, usdc], null, null);
  assert.equal(draft.asset, sol);
  assert.equal(proofAssetChoice([usdc, sol], null, null).asset, usdc);
  assert.equal(proofAssetChoice([usdc, sol], draft.key, null).asset, sol);
  assert.deepEqual(proofAssetChoice([usdc, sol], HONEST, USDC_MINT), { key: HONEST, asset: null });
  assert.equal(proofAssetChoice([usdc, sol, custom], HONEST, USDC_MINT).asset, custom);
  assert.deepEqual(proofAssetChoice([], null, USDC_MINT), { key: USDC_MINT, asset: null });
  assert.deepEqual(proofAssetChoice([], null, null), { key: NATIVE_SOL_ASSET_KEY, asset: null });
});

test("Mint additions survive replacement refreshes and report only the list that checked each mint", async () => {
  const { MintAdditions } = await loadLib("asset-discovery");
  const additions = new MintAdditions();
  const pending = additions.waitFor(HONEST);
  const second = additions.waitFor(USDC_MINT);
  additions.accept([], []);
  additions.accept([USDC_MINT], []);
  assert.equal(await second, "missing");
  additions.accept([USDC_MINT, HONEST], [{ assetKey: HONEST }]);
  assert.equal(await pending, "added");
  const generation = additions.generation;
  const obsolete = additions.waitFor(HONEST);
  additions.reset();
  assert.notEqual(additions.generation, generation);
  assert.equal(await obsolete, "cancelled");
  const latest = additions.waitFor(HONEST);
  additions.accept([HONEST], [{ assetKey: "native:SOL" }]);
  assert.equal(await latest, "missing");
});

test("A failed mint read keeps the receipt currency without carrying public funds or approving Add", async () => {
  const { MintAdditions } = await loadLib("asset-discovery");
  const query = { cluster: "mainnet-beta", walletAddress: null, programId: PID };
  const fresh = await discoverDynamicAssets({ ...query, rpc: fakeRpc() });
  const asset = fresh.find((a) => a.mint === HONEST);
  const previous = {
    cluster: query.cluster, owner: null,
    assets: [{ ...asset, publicBalance: 500n, canonicalPublicBalance: 250n, hasTransferFee: true }],
  };
  const failed = fakeRpc();
  failed.getMultipleAccountsRich = async () => { throw new Error("offline"); };
  const incomplete = await discoverDynamicAssets({ ...query, rpc: failed, previous, extraMints: [HONEST] });
  const retained = incomplete.find((a) => a.mint === HONEST);
  assert.equal(retained.symbol, "FOO");
  assert.equal(retained.decimals, asset.decimals);
  assert.equal(retained.detailsUnavailable, true);
  assert.equal(retained.balanceUnavailable, false, "without a public wallet there was no balance lookup to fail");
  assert.equal(retained.publicBalance, 0n);
  assert.equal(retained.canonicalPublicBalance, 0n);
  assert.equal(retained.isCardSupported, false);
  assert.equal(retained.transferFeeEpochUnknown, true);
  assert.equal(previous.assets[0].publicBalance, 500n);

  const additions = new MintAdditions();
  const pending = additions.waitFor(HONEST);
  additions.accept([HONEST], incomplete);
  assert.equal(await pending, "missing");
  const retry = await discoverDynamicAssets({ ...query, rpc: fakeRpc(), previous: { ...previous, assets: incomplete } });
  assert.deepEqual(retry, fresh);
});

test("A failed pool list uses local labels only, and a confirmed absent mint stays absent", async () => {
  const query = { cluster: "mainnet-beta", walletAddress: null, programId: PID };
  const fresh = await discoverDynamicAssets({ ...query, rpc: fakeRpc() });
  const previous = { cluster: query.cluster, owner: null, assets: fresh };
  const unavailable = fakeRpc();
  unavailable.discoverPoolMints = async () => { throw new Error("offline"); };
  const assets = await discoverDynamicAssets({ ...query, rpc: unavailable, previous });
  const local = assets.find((a) => a.mint === HONEST);
  assert.equal(local.detailsUnavailable, true);
  assert.equal(local.registeredTokenVault, undefined);
  assert.equal(local.balanceUnavailable, false);
  assert.equal(local.canonicalPublicBalance, 0n);
  const requests = unavailable.log.filter(([call]) => call === "getMultipleAccountsRich");
  assert.equal(requests.length, 2);
  assert.ok(requests.every(([, keys]) => !keys.includes(HONEST) && !keys.includes(deriveMetaplexMetadataPda(HONEST))));

  unavailable.getMultipleAccountsRich = async (keys) => keys.map(() => null);
  const missing = await discoverDynamicAssets({ ...query, rpc: unavailable, previous, extraMints: [HONEST] });
  assert.equal(missing.some((a) => a.mint === HONEST), false);
  const gone = fakeRpc();
  gone.discoverPoolMints = async () => ({ poolAccounts: [] });
  const complete = await discoverDynamicAssets({ ...query, rpc: gone, previous });
  assert.equal(complete.some((a) => a.mint === HONEST), false);
});

test("A wallet connecting during repeated pool outages keeps public token labels without re-querying them", async () => {
  const query = { cluster: "mainnet-beta", walletAddress: null, programId: PID };
  const fresh = await discoverDynamicAssets({ ...query, rpc: fakeRpc() });
  const rpc = fakeRpc();
  rpc.discoverPoolMints = async () => { throw new Error("offline"); };
  const initial = { cluster: query.cluster, owner: null, assets: fresh };
  // A token may also have been re-read via a public account or via Add.
  for (const extraMints of [[], [HONEST]]) {
    const first = await discoverDynamicAssets({ ...query, rpc, previous: initial, extraMints });
    rpc.log.length = 0;
    const previous = { ...initial, assets: first };
    const connected = await discoverDynamicAssets({ ...query, rpc, previous, walletAddress: FAKE_USDC });
    const token = connected.find((a) => a.mint === HONEST);
    assert.equal(token?.symbol, "FOO");
    assert.equal(token.registeredTokenVault, undefined);
    assert.equal(token.detailsUnavailable, true);
    assert.equal(token.balanceUnavailable, true);
    assert.equal(token.publicBalance, 0n);
    assert.equal(token.canonicalPublicBalance, 0n);
    const reads = rpc.log.filter(([call]) => call === "getMultipleAccountsRich");
    assert.equal(reads.length, 2);
    assert.ok(reads.every(([, keys]) => !keys.includes(HONEST) && !keys.includes(deriveMetaplexMetadataPda(HONEST))));
    const recovered = await discoverDynamicAssets({
      ...query, rpc: fakeRpc(), previous: { ...initial, owner: FAKE_USDC, assets: connected }, walletAddress: FAKE_USDC,
    });
    const current = recovered.find((a) => a.mint === HONEST);
    assert.equal(current.registeredTokenVault, true);
    assert.ok(!current.detailsUnavailable && !current.balanceUnavailable);
  }
});

test("A failed token account list never imports a different network or wallet's token list", async () => {
  const query = { cluster: "mainnet-beta", walletAddress: HONEST, programId: PID };
  const assets = await discoverDynamicAssets({ ...query, rpc: fakeRpc() });
  const hidden = { ...assets.find((a) => a.mint === HONEST), registeredTokenVault: false };
  const previous = { cluster: query.cluster, owner: query.walletAddress, assets: [hidden] };
  const rpc = fakeRpc();
  rpc.discoverPoolMints = async () => ({ poolAccounts: [] });
  rpc.call = async () => { throw new Error("offline"); };
  const listed = async (snapshot) => (await discoverDynamicAssets({ ...query, rpc, previous: snapshot }))
    .find((a) => a.mint === HONEST);
  assert.equal((await listed(previous)).detailsUnavailable, true);
  assert.equal(await listed({ ...previous, cluster: "devnet" }), undefined);
  assert.equal(await listed({ ...previous, owner: FAKE_USDC }), undefined);
  rpc.discoverPoolMints = async () => { throw new Error("offline"); };
  const interrupted = await listed(previous);
  assert.equal(interrupted.registeredTokenVault, undefined);
  assert.equal(await listed({ ...previous, owner: FAKE_USDC, assets: [interrupted] }), undefined);
});
