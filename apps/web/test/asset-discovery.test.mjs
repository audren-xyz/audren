import assert from "node:assert/strict";
import test from "node:test";
import {
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  USDC_MINT,
  assetVaultPda,
  base58Encode,
  deriveAssetId,
  deriveMetaplexMetadataPda,
  deriveNativeSolAssetId,
  shortMintLabel,
} from "@audren-xyz/sdk";
import { assetVaultData } from "./helpers/accounts.mjs";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { NATIVE_SOL_ASSET_KEY, assetIdOf, assetRef, assetsByNoteId, discoverDynamicAssets, knowsLess, tokenLabel } = await loadLib("asset-discovery");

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

test("A refresh that could read a token only in part is told apart from one that read all of them", async () => {
  const OWNER = base58Encode(new Uint8Array(32).fill(23));
  const down = async () => { throw new Error("HTTP 503"); };
  const read = async (over = {}, previous) =>
    await discoverDynamicAssets({ rpc: { ...fakeRpc(), ...over }, cluster: "mainnet-beta", walletAddress: OWNER, previous, programId: PID });
  const before = await read();
  const snapshot = { cluster: "mainnet-beta", owner: OWNER, assets: before };
  assert.equal(knowsLess(before, await read({}, snapshot)), false);
  assert.equal(knowsLess([], await read({ call: down })), false, "the first read shows what it can");
  for (const name of ["getBalance", "call", "getMultipleAccountsRich"]) {
    const now = await read({ [name]: down }, snapshot);
    assert.equal(knowsLess(before, now), true, name);
    // An RPC that never answers this keeps nothing back.
    assert.equal(knowsLess(now, now), false, name);
  }
  // Anyone can register a token whose mint nobody can read. It does not stop the refresh.
  const broken = { ...before[0], assetKey: "new", detailsUnavailable: true };
  assert.equal(knowsLess(before, [...before, broken]), false);
  assert.equal(knowsLess(before, before.map((a, i) => (i === 1 ? { ...a, transferFeeEpochUnknown: true } : a))), true, "its fee blocks payments");
});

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
          { mint: FAKE_USDC, tokenProgram: SPL_TOKEN_PROGRAM_ID, vaultAta: "x", decimals: 6, attempt: 0 },
          { mint: HONEST, tokenProgram: SPL_TOKEN_PROGRAM_ID, vaultAta: "y", decimals: 9, attempt: 0 },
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

/** Every address that tells an RPC which token is asked about. */
const namesOf = (mint) => [mint, deriveMetaplexMetadataPda(mint), assetVaultPda(PID, 0, deriveAssetId(mint, 9, 0)).address];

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
  assert.ok(requests.length > 0 && requests.every(([, keys]) => namesOf(HONEST).every((name) => !keys.includes(name))));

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
    assert.ok(reads.length > 0 && reads.every(([, keys]) => namesOf(HONEST).every((name) => !keys.includes(name))));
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

const vaultAccount = (mint, decimals = 6) => ({ owner: PID, data: assetVaultData({ mint, decimals }) });

test("An RPC that misstates a known token's decimals or program cannot rescale amounts", async () => {
  const query = { cluster: "mainnet-beta", walletAddress: null, programId: PID };
  const lying = (mint, account) => {
    const rpc = fakeRpc();
    const read = rpc.getMultipleAccountsRich;
    rpc.getMultipleAccountsRich = async (keys) => (await read(keys)).map((a, i) => (keys[i] === mint ? { lamports: 1n, executable: false, ...account } : a));
    return rpc;
  };
  // With 9 decimals, "1 USDC" typed by the user would be sealed as 1,000 USDC.
  for (const account of [{ owner: SPL_TOKEN_PROGRAM_ID, data: splMint(9) }, { owner: TOKEN_2022_PROGRAM_ID, data: splMint(6) }]) {
    const usdc = (await discoverDynamicAssets({ ...query, rpc: lying(USDC_MINT, account) })).find((a) => a.mint === USDC_MINT);
    assert.equal(usdc.decimals, 6);
    assert.equal(usdc.tokenProgram, SPL_TOKEN_PROGRAM_ID);
    assert.equal(usdc.isCardSupported, false);
    assert.match(usdc.unsupportedReason, /other decimals or another token program/);
  }
  // A token outside the registry keeps the decimals this wallet read first.
  const first = await discoverDynamicAssets({ ...query, rpc: fakeRpc() });
  assert.equal(first.find((a) => a.mint === USDC_MINT).unsupportedReason, undefined);
  const previous = { cluster: query.cluster, owner: null, assets: first };
  const changed = (await discoverDynamicAssets({ ...query, previous, rpc: lying(HONEST, { owner: SPL_TOKEN_PROGRAM_ID, data: splMint(2) }) })).find((a) => a.mint === HONEST);
  assert.equal(changed.decimals, 9);
  assert.match(changed.unsupportedReason, /other decimals/);
});

test("A vault without a readable mint does not stop the token list", async () => {
  const query = { cluster: "mainnet-beta", walletAddress: null, programId: PID };
  const rpc = fakeRpc();
  const read = rpc.getMultipleAccountsRich;
  const hidden = [HONEST, FAKE_USDC];
  const vaults = new Map(hidden.map((mint) => [assetVaultPda(PID, 0, deriveAssetId(mint, 6, 0)).address, vaultAccount(mint)]));
  rpc.discoverPoolMints = async () => { throw new Error("offline"); };
  rpc.getMultipleAccountsRich = async (keys) =>
    (await read(keys)).map((a, i) => (keys[i] === HONEST ? null : vaults.has(keys[i]) ? { lamports: 1n, executable: false, ...vaults.get(keys[i]) } : a));
  const assets = await discoverDynamicAssets({ ...query, rpc, extraMints: hidden });
  assert.equal(assets.find((a) => a.mint === HONEST), undefined, "nothing is known about a mint that is not there");
  assert.equal(assets.find((a) => a.mint === FAKE_USDC).registeredTokenVault, true, "the rest of the list is complete");
});

test("The wallet's own deposit shows at once, also while the pool listing is older than it", async () => {
  const query = { cluster: "mainnet-beta", walletAddress: null, programId: PID };
  const stale = () => {
    const rpc = fakeRpc();
    rpc.discoverPoolMints = async () => ({ mints: [], classicSplMints: [], poolAccounts: [] });
    return rpc;
  };
  const before = await discoverDynamicAssets({ ...query, rpc: stale(), extraMints: [HONEST] });
  assert.equal(assetsByNoteId(before).get(deriveAssetId(HONEST, 9, 0)), undefined);
  const after = await discoverDynamicAssets({ ...query, rpc: stale(), deposited: [{ mint: HONEST, decimals: 9, attempt: 0 }] });
  assert.equal(assetsByNoteId(after).get(deriveAssetId(HONEST, 9, 0))?.mint, HONEST);
  assert.equal(after.find((a) => a.mint === USDC_MINT).registeredTokenVault, false, "it vouches for no other token");
  // The wallet states a deposit only after Solana confirmed it, and before it reads the Vault again.
  const deposit = readSource("components/DemoExperience.tsx").match(/async function handleLiveDeposit\([\s\S]*?\n  \}\n/)[0];
  const order = ["await signAndSendWithExtension(ixs", "depositedAssetsRef.current.push({ cluster, asset })", "refreshWallet({ force: true })"].map((s) => deposit.indexOf(s));
  assert.ok(order[0] > 0 && order[0] < order[1] && order[1] < order[2], String(order));
});

test("A note is named after the mint its vault stores, never after its short id alone", async () => {
  const query = { cluster: "mainnet-beta", walletAddress: null, programId: PID };
  // USDC is in the registry, but this pool has no USDC vault: a note with that id is not USDC.
  const assets = await discoverDynamicAssets({ ...query, rpc: fakeRpc() });
  assert.equal(assetsByNoteId(assets).get(deriveAssetId(USDC_MINT, 6, 0)), undefined);
  assert.equal(assetsByNoteId(assets).get(deriveAssetId(HONEST, 9, 0)).mint, HONEST);
  assert.equal(assetsByNoteId(assets).get(deriveNativeSolAssetId()).assetKey, NATIVE_SOL_ASSET_KEY);

  // Two assets that claim one id: neither names the note.
  const vaulted = { mint: HONEST, decimals: 9, registeredTokenVault: true };
  assert.equal(assetsByNoteId([vaulted, { ...vaulted }]).get(deriveAssetId(HONEST, 9, 0)), undefined);
  assert.equal(assetsByNoteId([{ mint: HONEST, decimals: 9, previousPoolListing: true }]).get(deriveAssetId(HONEST, 9, 0)).mint, HONEST, "the last listing that succeeded counts during an outage");

  // Without the listing, the vaults are read by address and checked against the full mint they store.
  const outage = (account) => {
    const rpc = fakeRpc();
    rpc.discoverPoolMints = async () => { throw new Error("403"); };
    const read = rpc.getMultipleAccountsRich;
    const vault = assetVaultPda(PID, 0, deriveAssetId(USDC_MINT, 6, 0)).address;
    rpc.getMultipleAccountsRich = async (keys) => (await read(keys)).map((a, i) => (keys[i] === vault ? { lamports: 1n, executable: false, ...account } : a));
    return rpc;
  };
  const named = async (account) => assetsByNoteId(await discoverDynamicAssets({ ...query, rpc: outage(account) })).get(deriveAssetId(USDC_MINT, 6, 0))?.symbol;
  assert.equal(await named(vaultAccount(USDC_MINT)), "USDC");
  assert.equal(await named(vaultAccount(FAKE_USDC)), undefined, "the vault at this id holds another mint");
  assert.equal(await named({ ...vaultAccount(USDC_MINT), owner: SPL_TOKEN_PROGRAM_ID }), undefined, "not an account of the pool");
});

test("The decimals and the attempt of a vault are part of the asset, and only the vault of this very token names its notes", async () => {
  const query = { cluster: "mainnet-beta", walletAddress: null, programId: PID };
  const listing = (over) => {
    const rpc = fakeRpc();
    rpc.discoverPoolMints = async () => ({ poolAccounts: [{ mint: HONEST, tokenProgram: SPL_TOKEN_PROGRAM_ID, vaultAta: "y", decimals: 9, attempt: 0, ...over }] });
    return rpc;
  };
  const third = await discoverDynamicAssets({ ...query, rpc: listing({ attempt: 3 }) });
  const asset = third.find((a) => a.mint === HONEST);
  assert.deepEqual(assetRef(asset), { mint: HONEST, decimals: 9, attempt: 3 });
  assert.deepEqual(assetIdOf(asset), deriveAssetId(HONEST, 9, 3));
  assert.equal(assetsByNoteId(third).get(deriveAssetId(HONEST, 9, 3))?.mint, HONEST);
  assert.equal(assetsByNoteId(third).get(deriveAssetId(HONEST, 9, 0)), undefined);

  // A vault's decimals are part of its id. When the mint is answered with others, the vault's stay and the token is blocked.
  const other = (await discoverDynamicAssets({ ...query, rpc: listing({ decimals: 6 }) })).find((a) => a.mint === HONEST);
  assert.equal(other.decimals, 6);
  assert.match(other.unsupportedReason, /other decimals/);
  assert.equal(other.isCardSupported, false);

  // SOL is listed under the wrapped mint, but its notes are SOL notes.
  const sol = third.find((a) => a.assetKey === NATIVE_SOL_ASSET_KEY);
  assert.deepEqual(assetIdOf(sol), deriveNativeSolAssetId());
});
