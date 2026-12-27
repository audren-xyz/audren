import assert from "node:assert/strict";
import test from "node:test";
import {
  SPL_TOKEN_PROGRAM_ID,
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
