import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import {
  AudrenWallet,
  DEFAULT_PROGRAM_ID,
  FullViewingKey,
  MAX_ASSET_ID_ATTEMPT,
  NATIVE_SOL_ASSET,
  SYSTEM_PROGRAM_ID,
  USDC_MINT,
  ViewingKeyError,
  assetMintProblem,
  assetVaultPda,
  base58Encode,
  decodeFvk,
  deriveAssetId,
  deriveNativeSolAssetId,
  digestToBytes,
  encodeBech32m,
  encodeFvk,
  findAsset,
  inspectReadOnlyViewingKeyOnChain,
  parseAssetVault,
  proveFvk,
  readAssetVaults,
  verifyFvk,
} from "../dist/index.js";
import { AudrenWasmProver } from "../dist/prover-entry.js";
import { buildMockLedgerAccounts, mockAssetVault } from "./mock-ledger.mjs";

const prover = await AudrenWasmProver.fromBytes(new Uint8Array(fs.readFileSync(new URL("../wasm/audren_prover.wasm", import.meta.url))), true);
const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x21));
const mallory = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x22));
const text = await proveFvk(prover, alice.identity);
const invalid = (e) => e instanceof ViewingKeyError && e.code === "PROOF_INVALID" && /nothing it shows can be trusted/.test(e.message);

test("a full viewing key proves that its nullifier key belongs to its vault", async () => {
  assert.match(text, /^audfvk1/);
  assert.ok(text.length < 256 * 1024, `${text.length} characters`);
  assert.deepEqual(verifyFvk(prover, `\n${text} `).toBytes(), alice.fvk.toBytes());
  assert.equal(await proveFvk(prover, alice.identity), text, "the same vault gives the same text again");
});

test("a forged nk, a proof of another key, and a changed proof are rejected", async () => {
  const { fvkBytes, proof } = decodeFvk(text);
  const forge = (nk) => new FullViewingKey(alice.ownerPk, nk, alice.selfBackupKey, alice.ivk).toBytes();
  // With another nk every spent note would look unspent. That is what the holder would gain from this.
  assert.throws(() => verifyFvk(prover, encodeFvk(forge(mallory.nk), proof)), invalid);
  // The proof covers the whole key: no part of it can be exchanged.
  const otherBackupKey = new FullViewingKey(alice.ownerPk, alice.nk, mallory.selfBackupKey, alice.ivk).toBytes();
  assert.throws(() => verifyFvk(prover, encodeFvk(otherBackupKey, proof)), invalid);
  assert.throws(() => verifyFvk(prover, encodeFvk(mallory.fvk.toBytes(), proof)), invalid);
  for (const at of [0, 40, proof.proofBytes.length >> 1, proof.proofBytes.length - 1]) {
    const proofBytes = proof.proofBytes.slice();
    proofBytes[at] ^= 1;
    assert.throws(() => verifyFvk(prover, encodeFvk(fvkBytes, { ...proof, proofBytes })), invalid, `byte ${at}`);
  }
  const remCm = digestToBytes(mallory.ownerPk);
  assert.throws(() => verifyFvk(prover, encodeFvk(fvkBytes, { ...proof, remCm })), invalid);
  // A wallet whose keys do not belong together cannot make such a key either.
  const mixed = { ...alice.identity, fvk: new FullViewingKey(alice.ownerPk, mallory.nk, alice.selfBackupKey, alice.ivk) };
  await assert.rejects(proveFvk(prover, mixed), /do not belong together/);
});

test("anything that is not a whole audfvk1 key is refused before a proof is looked at", () => {
  const noProver = { verifyMode3: () => assert.fail("nothing to verify") };
  const v1 = encodeBech32m("audfvk", new Uint8Array(193).fill(1));
  for (const bad of ["", text.slice(0, -1), `${text.slice(0, 300)}q${text.slice(301)}`, alice.ivkBech32(), alice.fullAddress(), v1]) {
    assert.throws(() => verifyFvk(noProver, bad), (e) => e instanceof ViewingKeyError && e.code === "NOT_A_VIEWING_KEY", bad.slice(0, 20));
  }
});

test("a presented audfvk1 key is checked before anything is read with it", async () => {
  const { accounts } = buildMockLedgerAccounts({ leaves: [] });
  const calls = [];
  const rpc = {
    getAccountInfo: async (k) => (calls.push(k), accounts.get(k) ?? null),
    getMultipleAccountsRich: async (ks) => (calls.push(...ks), ks.map((k) => accounts.get(k) ?? null)),
    getSlot: async () => 1,
  };
  const { proof } = decodeFvk(text);
  const forged = encodeFvk(new FullViewingKey(alice.ownerPk, mallory.nk, alice.selfBackupKey, alice.ivk).toBytes(), proof);
  const refused = await inspectReadOnlyViewingKeyOnChain(forged, rpc, { prover }).then((r) => r.reason ?? r.error ?? JSON.stringify(r), (e) => e.message);
  assert.match(refused, /does not belong to the vault|nothing it shows can be trusted/);
  const without = await inspectReadOnlyViewingKeyOnChain(text, rpc, {}).then((r) => r.reason ?? r.error ?? JSON.stringify(r), (e) => e.message);
  assert.match(without, /prover/);
  assert.deepEqual(calls, []);
});

// ---------------------------------------------------------------------------------------------------------------------------

const token = USDC_MINT;
const other = base58Encode(new Uint8Array(32).fill(0x66));
const rpcOf = (...vaults) => {
  const accounts = new Map(vaults);
  return { getAccountInfo: async (k) => accounts.get(k) ?? null, getMultipleAccountsRich: async (ks) => ks.map((k) => accounts.get(k) ?? null) };
};
/** The vault at the address of `asset`, holding another mint: what the program writes when two mints share an id. */
const vaultHeldBy = (heldMint, asset) => mockAssetVault(asset.mint, { ...asset, heldMint });

test("an asset id is made of mint, decimals and attempt, and none of them is guessed", () => {
  const ids = [[token, 6], [token, 9], [token, 6, 1], [token, 6, 3], [other, 6]].map((a) => deriveAssetId(...a).join());
  assert.equal(new Set(ids).size, ids.length);
  assert.deepEqual(deriveAssetId(token, 6), deriveAssetId(token, 6, 0));
  assert.deepEqual(deriveNativeSolAssetId(), deriveAssetId(SYSTEM_PROGRAM_ID, 9));
  assert.throws(() => deriveAssetId(token), /decimals/);
  assert.throws(() => deriveAssetId(token, 256), RangeError);
  assert.throws(() => deriveAssetId(token, 6, MAX_ASSET_ID_ATTEMPT + 1), RangeError);
});

test("wrong decimals from an RPC name no token: neither the vault nor the note matches", async () => {
  const [address, account] = mockAssetVault(token, { decimals: 6 });
  const lying = { ...account, data: account.data.slice() };
  lying.data[21] = 0; // shown with 0 decimals, 5 USDC would be 5,000,000
  assert.throws(() => parseAssetVault(lying.data), /not the asset it claims to hold/);
  const rpc = rpcOf([address, lying]);
  assert.deepEqual(await readAssetVaults(rpc, { assets: [{ mint: token, decimals: 6 }] }), []);
  await assert.rejects(findAsset(rpc, { mint: token, decimals: 6 }), /not the asset it claims to hold/);
  // A whole made-up vault with those decimals has another id, so it does not answer for the note's id either.
  const madeUp = parseAssetVault(mockAssetVault(token, { decimals: 0 })[1].data);
  assert.match(assetMintProblem([madeUp], 0, { mint: token, decimals: 6 }), /not confirmed/);
  assert.equal(assetMintProblem([parseAssetVault(account.data)], 0, { mint: token, decimals: 6 }), null);
  assert.match(assetMintProblem([parseAssetVault(account.data)], 0, { mint: token, decimals: 0 }), /not confirmed/);
  assert.match(assetMintProblem([parseAssetVault(account.data)], 1, { mint: token, decimals: 6 }), /epoch 1/);
  assert.match(assetMintProblem(undefined, 0, { mint: token, decimals: 6 }), /readAssetVaults/);
});

test("findAsset returns the token's own vault, or the first free attempt", async () => {
  const asset = { mint: token, decimals: 6 };
  const free = await findAsset(rpcOf(), asset);
  assert.deepEqual(free, { asset: { ...asset, attempt: 0 }, assetId: deriveAssetId(token, 6), vault: null });
  // Lamports that somebody sent to the address of a vault do not make it a vault, and must not keep the token out.
  const dust = [mockAssetVault(token)[0], { data: new Uint8Array(0), owner: SYSTEM_PROGRAM_ID, lamports: 1n }];
  assert.deepEqual(await findAsset(rpcOf(dust), asset), free);
  const own = await findAsset(rpcOf(mockAssetVault(token)), asset);
  assert.equal(own.vault.mintKey, token);
  const sol = await findAsset(rpcOf(mockAssetVault(SYSTEM_PROGRAM_ID)), NATIVE_SOL_ASSET);
  assert.deepEqual([sol.asset.attempt, sol.vault.assetKind], [0, 0]);

  // Attempt 1. Nobody can produce two mints with one id here, so the id check is what these fakes fail on: a vault whose
  // own fields do not hash to its id is refused, and never skipped as "somebody else's".
  await assert.rejects(findAsset(rpcOf(vaultHeldBy(other, { ...asset, attempt: 0 })), asset), /not the asset it claims to hold/);
  const wrongEpoch = mockAssetVault(token, { epoch: 1 });
  await assert.rejects(findAsset(rpcOf([mockAssetVault(token)[0], wrongEpoch[1]]), asset), /another asset/);
  await assert.rejects(findAsset(rpcOf([mockAssetVault(token)[0], { ...mockAssetVault(token)[1], owner: other }]), asset), /not an Audren account/);
});

test("a token registered under attempt 1 is found, labelled and never confused with attempt 0", async () => {
  const vault1 = mockAssetVault(token, { attempt: 1 });
  assert.equal(vault1[0], assetVaultPda(DEFAULT_PROGRAM_ID, 0, deriveAssetId(token, 6, 1)).address);
  const parsed = parseAssetVault(vault1[1].data);
  assert.deepEqual([parsed.attempt, parsed.assetId], [1, deriveAssetId(token, 6, 1)]);
  // Without an attempt every one is read; with one only that.
  const rpc = rpcOf(vault1);
  assert.deepEqual((await readAssetVaults(rpc, { assets: [{ mint: token, decimals: 6 }] })).map((v) => v.attempt), [1]);
  assert.deepEqual(await readAssetVaults(rpc, { assets: [{ mint: token, decimals: 6, attempt: 0 }] }), []);
  assert.equal(assetMintProblem([parsed], 0, { mint: token, decimals: 6, attempt: 1 }), null);
  assert.match(assetMintProblem([parsed], 0, { mint: token, decimals: 6 }), /not confirmed/, "an id of attempt 0 is another id");
  const relabelled = vault1[1].data.slice();
  relabelled[27] = 0;
  assert.throws(() => parseAssetVault(relabelled), /not the asset it claims to hold/);
});
