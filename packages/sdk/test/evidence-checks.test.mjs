// What an outsider hands over (a receipt, a viewing key, a proof, an RPC answer) proves only what was compared with
// something the outsider does not control. These tests present evidence that is genuine in part and misleading in the rest.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { ed25519 } from "@noble/curves/ed25519.js";

import * as sdk from "../dist/index.js";
import { AudrenWasmProver, serializeMode3VerifyWire, serializeSpendPublicWire } from "../dist/prover-entry.js";
import { buildMockLedgerAccounts, mockAsset, mockAssetVault, mockAssetVaults } from "./mock-ledger.mjs";

const {
  AudrenWallet, DEFAULT_MAX_SNAPSHOT_AGE_SLOTS, DEFAULT_PROGRAM_ID, DEFI_TICKET_SIZE, IMT_SHARDS, IncomingViewingKey, ImtClient, KEM_MODE_XWING, MAGIC, MEMO_FLAG,
  MAX_PERMISSION_PURPOSE_BYTES, PermissionProofVerifier, RedundantForestClient, SPL_TOKEN_PROGRAM_ID, STEALTH_DIR_HDR, STEALTH_DIR_SIZE, SUITE_1IN_UNION, SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID, TOKEN_2022_PROGRAM_ID, USDC_MINT, USDT_MINT_MAINNET, WSOL_MINT, WalletPermissionController, base58Encode, bytesToHex,
  computeForestSnapshotHash, createPaymentReceipt, createSelectiveDisclosureBundle, defiTicketPda, deriveAssetId, digestToBytes,
  discoverOpenDefiEscrows, fetchFinalizedPoolSnapshot, hashNullifier, imtShardOf, imtShardPda, maspPoolPda, proveFvk, pubkeyBytes, recoverWalletPortfolio, sealSelfBackupDeterministic, stealthDirPda, utf8,
  verifyAudrenDisclosure, verifyMode3ThresholdProof, verifyPaymentReceipt, verifyPaymentReceiptOnChain, verifySelectiveDisclosureBundle,
  verifySelectiveDisclosureBundleOnChain,
} = sdk;

const prover = await AudrenWasmProver.fromModule(await WebAssembly.compile(fs.readFileSync(new URL("../wasm/audren_prover.wasm", import.meta.url))));
const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x41));
const mallory = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x4d));
const solanaSecret = new Uint8Array(32).fill(0x42);
const solanaOwner = base58Encode(ed25519.getPublicKey(solanaSecret));
/** The registry's token as an asset, with the id its notes carry. */
const idOf = (mint) => deriveAssetId(mint, mockAsset(mint).decimals);
const worthlessMint = base58Encode(new Uint8Array(32).fill(0x66));

/** Notes `alice` holds at positions 0, 1, …, each `[mint, amount]`, on a small honest chain. */
function chainWith(notes, { spent = [], vaults = notes.map(([mint]) => mockAssetVault(mint)), extra = [] } = {}) {
  const sealed = notes.map(([mint, amount], i) => sealSelfBackupDeterministic(alice.selfBackupKey, alice.ownerPk, amount, idOf(mint), new Uint8Array(12).fill(i + 1)));
  const nullifiers = sealed.map((s, i) => digestToBytes(hashNullifier(alice.nk, s.rho, i)));
  const { accounts } = buildMockLedgerAccounts({
    leaves: sealed.map((s) => s.cm),
    nullifiers: spent.map((i) => nullifiers[i]),
    memos: sealed.map((s, i) => ({ globalPos: i, flags: MEMO_FLAG.DEPOSIT_SB, viewTag: s.viewTag, payload: s.backup55 })),
  });
  for (const [address, account] of [...vaults, ...extra]) accounts.set(address, account);
  const calls = [];
  const rpc = {
    calls,
    getAccountInfo: async (k) => (calls.push([k]), accounts.get(k) ?? null),
    getMultipleAccountsRich: async (ks) => (calls.push([...ks]), ks.map((k) => accounts.get(k) ?? null)),
    getProgramAccounts: async () => (calls.push(["gpa"]), []),
    getSlot: async () => 100,
  };
  const receipts = notes.map(([mint, amount], i) => createPaymentReceipt({ globalPos: i, asset: mockAsset(mint), amount, ownerPk: alice.ownerPk, rho: sealed[i].rho }));
  return { rpc, sealed, nullifiers, receipts, accounts };
}

/** The directory entry of `solanaOwner` for these keys, signed by that wallet. */
function directoryEntry(ownerPk, xwingPk) {
  const data = new Uint8Array(STEALTH_DIR_SIZE);
  data.set(utf8(MAGIC.DIR), 0);
  data.set(pubkeyBytes(solanaOwner), 8);
  data.set(digestToBytes(ownerPk), 40);
  data[72] = KEM_MODE_XWING;
  data.set(ed25519.sign(utf8(sdk.directoryText({ owner: solanaOwner, ownerPk, xwingPk, cluster: "mainnet-beta" })), solanaSecret), sdk.STEALTH_DIR_SIG_OFF);
  data.set(xwingPk, STEALTH_DIR_HDR);
  return [stealthDirPda(DEFAULT_PROGRAM_ID, solanaOwner).address, { data, owner: DEFAULT_PROGRAM_ID, lamports: 1n }];
}

const aliceFvk = await proveFvk(prover, alice.identity);
const malloryFvk = await proveFvk(prover, mallory.identity);
const USDT = USDT_MINT_MAINNET;
/**
 * What an RPC would have to answer to pass USDT notes off as another token, or the other way round: a vault at the address of
 * the notes' id that holds another mint. Its fields do not hash to that id, so it is no vault at all.
 */
const counterfeitVault = () => mockAssetVault(USDT, { heldMint: worthlessMint });

test("a payment is not verified as USDT when the vault of its asset id does not hold USDT", async () => {
  const { rpc, receipts, sealed } = chainWith([[USDT, 5_000_000n]], { vaults: [counterfeitVault()] });
  const bundle = createSelectiveDisclosureBundle({ label: "invoice", receipts });
  for (const res of [
    await verifyPaymentReceiptOnChain(receipts[0], rpc, { expectedMint: USDT }),
    await verifySelectiveDisclosureBundleOnChain(bundle, rpc, { expectedMint: USDT }),
    await verifyAudrenDisclosure(receipts[0], rpc),
    await verifyAudrenDisclosure(JSON.stringify(bundle), rpc),
  ]) {
    assert.equal(res.ok, false);
    assert.match(res.reason, new RegExp(`${USDT} .*not confirmed: no AssetVault`));
    assert.notEqual(res.verifiedToken, true);
  }

  // No vault at all: no note can hold the token, so nothing is confirmed either.
  const bare = chainWith([[USDT, 5_000_000n]], { vaults: [] });
  assert.match((await verifyPaymentReceiptOnChain(bare.receipts[0], bare.rpc)).reason, /no AssetVault/);

  // Without an RPC the caller has to bring the vault, and it is compared the same way.
  const anchor = { onChainLeafCm: digestToBytes(sealed[0].cm) };
  const ledger = { epoch: 0, leaves: [sealed[0].cm] };
  assert.match(verifyPaymentReceipt(receipts[0], anchor).reason ?? "", /readAssetVaults/);
  assert.match(verifySelectiveDisclosureBundle(bundle, { ledger }).reason ?? "", /readAssetVaults/);
  assert.throws(() => sdk.parseAssetVault(counterfeitVault()[1].data), /not the asset it claims to hold/);
  const counterfeit = mockAssetVaults(USDT).map((v) => ({ ...v, mintKey: worthlessMint }));
  assert.equal(verifyPaymentReceipt(receipts[0], { ...anchor, assetVaults: counterfeit }).ok, false);
  // The decimals are part of the commitment: a receipt that claims others describes another note.
  const inflated = verifyPaymentReceipt({ ...receipts[0], decimals: 0 }, { ...anchor, assetVaults: mockAssetVaults(USDT) });
  assert.equal(inflated.ok, false);
  assert.equal(verifyPaymentReceipt(receipts[0], { ...anchor, assetVaults: mockAssetVaults(USDT) }).ok, true);
  assert.equal(verifySelectiveDisclosureBundle(bundle, { ledger, assetVaults: mockAssetVaults(USDT) }).ok, true);
  assert.equal(verifyPaymentReceipt(receipts[0], { ...anchor, assetVaults: mockAssetVaults(USDT).map((v) => ({ ...v, epoch: 1 })) }).ok, false, "the vault of another epoch");

  const honest = chainWith([[USDT, 5_000_000n], [SYSTEM_PROGRAM_ID, 7n]]);
  const res = await verifyPaymentReceiptOnChain(honest.receipts[0], honest.rpc, { expectedMint: USDT });
  assert.deepEqual([res.ok, res.symbol, res.verifiedToken, res.formattedAmount], [true, "USDT", true, "5"]);
  assert.equal((await verifyPaymentReceiptOnChain(honest.receipts[1], honest.rpc)).symbol, "SOL");
});

test("portfolio: a balance is named after the mint in its vault, and reading the vaults does not depend on the holdings", async () => {
  const fake = chainWith([[USDT, 5_000_000n], [USDC_MINT, 3n]], { vaults: [counterfeitVault(), mockAssetVault(USDC_MINT)] });
  const { vault, warnings } = await recoverWalletPortfolio(alice, fake.rpc);
  const byId = new Map(vault.balancesByAsset.map((b) => [b.assetIdHex, b]));
  const usdt = byId.get(fake.receipts[0].assetIdHex);
  assert.deepEqual([usdt.mint, usdt.symbol, usdt.decimals, usdt.totalAtomic], [undefined, undefined, undefined, 5_000_000n]);
  assert.deepEqual([byId.get(fake.receipts[1].assetIdHex).mint, byId.get(fake.receipts[1].assetIdHex).symbol], [USDC_MINT, "USDC"]);
  assert.ok(!warnings.join("\n").includes(worthlessMint), "the made-up mint is not repeated to the user");

  // A viewing key's balances go through the same check.
  const viewed = await verifyAudrenDisclosure(aliceFvk, fake.rpc, { prover });
  assert.equal(viewed.balancesByAsset.find((b) => b.assetIdHex === usdt.assetIdHex).symbol, undefined);

  const vaultReads = ({ rpc }) => rpc.calls.filter((keys) => keys.includes(mockAssetVault(USDC_MINT)[0]));
  const other = chainWith([[SYSTEM_PROGRAM_ID, 1n]]);
  const poor = await recoverWalletPortfolio(mallory, other.rpc);
  assert.deepEqual(poor.vault.balancesByAsset, []);
  assert.deepEqual(vaultReads(other)[0], vaultReads(fake)[0], "the same vaults, whatever the wallet holds");
  assert.equal(vaultReads(other).length, 1);

  // An RPC that fails that read costs the names, never the balance.
  const flaky = chainWith([[SYSTEM_PROGRAM_ID, 9n]]);
  const inner = flaky.rpc.getMultipleAccountsRich;
  flaky.rpc.getMultipleAccountsRich = async (ks) => {
    if (ks.includes(mockAssetVault(USDC_MINT)[0])) throw new Error("503\u202e from the node");
    return inner(ks);
  };
  const unnamed = await recoverWalletPortfolio(alice, flaky.rpc);
  assert.deepEqual(unnamed.vault.balancesByAsset.map((b) => [b.totalAtomic, b.symbol]), [[9n, undefined]]);
  assert.ok(unnamed.warnings.some((w) => /could not be confirmed \(503  from the node\).*funds are safe/.test(w)), unnamed.warnings.join("\n"));
});

test("an amount is scaled with the decimals in the note's own asset id, whatever the RPC says about the mint", async () => {
  const mintAccount = (decimals, owner = SPL_TOKEN_PROGRAM_ID) => {
    const data = new Uint8Array(82);
    data[44] = decimals;
    data[45] = 1;
    return [USDC_MINT, { data, owner, lamports: 1n }];
  };
  const check = async (extra) => {
    const { rpc, receipts } = chainWith([[USDC_MINT, 5_000_000_000n]], { extra });
    const res = await verifyPaymentReceiptOnChain(receipts[0], rpc);
    return [res.ok, res.formattedAmount, res.verifiedToken];
  };
  for (const extra of [[], [mintAccount(6)], [mintAccount(9)], [mintAccount(6, TOKEN_2022_PROGRAM_ID)]]) {
    assert.deepEqual(await check(extra), [true, "5000", true]);
  }
});

test("a viewing key is compared with the expected recipient, and never stands in for an expected payment", async () => {
  const { rpc } = chainWith([[USDC_MINT, 5n]], { extra: [directoryEntry(alice.ownerPk, alice.xwingPk)] });
  const door = (key, opts) => verifyAudrenDisclosure(key, rpc, { prover, ...opts });
  for (const key of [mallory.ivkBech32(), malloryFvk]) {
    for (const expectedRecipientAddress of [alice.fullAddress(), alice.compactAddress(solanaOwner), solanaOwner, bytesToHex(digestToBytes(alice.ownerPk))]) {
      const res = await door(key, { expectedRecipientAddress });
      assert.deepEqual([res.kind, res.ok, res.recipientChecked, res.recipientMatches], ["viewing_key", false, true, false]);
      assert.match(res.reason, /another vault/);
      assert.deepEqual([res.notes, res.balancesByAsset], [[], []]);
    }
  }
  // Alice's public owner key next to the presenter's own encryption key.
  const m = mallory.exportIvk();
  const grafted = new IncomingViewingKey(alice.ownerPk, m.kem768Seed, m.x25519Sk);
  for (const expectedRecipientAddress of [alice.fullAddress(), alice.compactAddress(solanaOwner), solanaOwner]) {
    const res = await door(grafted.toBech32(), { expectedRecipientAddress });
    assert.equal(res.ok, false);
    assert.match(res.reason, /another encryption key/);
  }
  for (const expectedRecipientAddress of [alice.fullAddress(), alice.compactAddress(solanaOwner), solanaOwner, bytesToHex(digestToBytes(alice.ownerPk))]) {
    const res = await door(alice.ivkBech32(), { expectedRecipientAddress });
    assert.deepEqual([res.ok, res.recipientChecked, res.recipientMatches], [true, true, true]);
  }
  const unchecked = await door(alice.ivkBech32());
  assert.deepEqual([unchecked.ok, unchecked.recipientChecked, unchecked.recipientMatches], [true, false, undefined]);

  for (const expected of [{ expectedMint: USDC_MINT }, { expectedMinAmount: 1n }, { expectedMint: USDC_MINT, expectedRecipientAddress: alice.fullAddress() }]) {
    const res = await door(alice.ivkBech32(), expected);
    assert.equal(res.ok, false);
    assert.match(res.reason, /does not prove that the expected token or amount was paid/);
  }
});

test("a full viewing key shows what is spent, and only after its proof was checked", async () => {
  const { rpc } = chainWith([[USDC_MINT, 5n], [USDC_MINT, 6n]], { spent: [0] });
  const shown = await verifyAudrenDisclosure(aliceFvk, rpc, { prover });
  assert.deepEqual([shown.ok, shown.notes.length, shown.unspentNotes.map((n) => n.amount)], [true, 2, [6n]]);
  assert.equal(shown.spentStatusAvailable, true);
  const incoming = await verifyAudrenDisclosure(alice.ivkBech32(), rpc);
  assert.deepEqual([incoming.ok, incoming.spentStatusAvailable], [true, false]);
  // Without a prover, and with a key whose nk is another vault's, nothing is shown.
  const without = await verifyAudrenDisclosure(aliceFvk, rpc);
  assert.deepEqual([without.ok, without.notes], [false, []]);
  assert.match(without.reason, /prover/);
  const { proof } = sdk.decodeFvk(aliceFvk);
  const forged = sdk.encodeFvk(new sdk.FullViewingKey(alice.ownerPk, mallory.nk, alice.selfBackupKey, alice.ivk).toBytes(), proof);
  const refused = await verifyAudrenDisclosure(forged, rpc, { prover });
  assert.deepEqual([refused.ok, refused.notes, refused.balancesByAsset], [false, [], []]);
  assert.match(refused.reason, /does not belong to the vault/);
});

test("DeFi ticket discovery sends the RPC the same requests whether or not a ticket is this wallet's", async () => {
  const nf = new Uint8Array(32).fill(3);
  const vaults = [mockAssetVault(USDC_MINT), mockAssetVault(WSOL_MINT)];
  const data = new Uint8Array(DEFI_TICKET_SIZE);
  data.set(utf8(MAGIC.TKT), 0);
  data.set(nf, 56);
  data.set(pubkeyBytes(vaults[0][0]), 88);
  data.set(pubkeyBytes(vaults[1][0]), 120);
  const ticket = { pubkey: defiTicketPda(DEFAULT_PROGRAM_ID, 0, nf).address, lamports: 1n, owner: DEFAULT_PROGRAM_ID, executable: false, data };
  const byKey = new Map(vaults);
  const run = async (nullifiers) => {
    const calls = [];
    const rpc = {
      getProgramAccounts: async (_p, opts) => (calls.push(["getProgramAccounts", JSON.stringify(opts)]), [ticket]),
      getSlot: async () => (calls.push(["getSlot"]), 10),
      getAccountInfo: async () => null,
      getMultipleAccountsRich: async (ks) => (calls.push(["getMultipleAccounts", ...ks]), ks.map((k) => byKey.get(k) ?? null)),
    };
    return { found: await discoverOpenDefiEscrows(nullifiers, rpc), calls };
  };
  const own = await run([nf]);
  const stranger = await run([new Uint8Array(32).fill(4)]);
  const empty = await run([]);
  assert.deepEqual([own.found.length, stranger.found.length, empty.found.length], [1, 0, 0]);
  assert.equal(own.found[0].srcMint, USDC_MINT);
  const wrong = { ...vaults[0][1], data: vaults[0][1].data.slice() };
  wrong.data[21] = 0;
  byKey.set(vaults[0][0], wrong);
  const shown = (await run([nf])).found[0];
  assert.deepEqual([shown.srcMint, shown.srcDecimals], [undefined, undefined], "a vault with other decimals is no vault");
  byKey.set(...vaults[0]);
  assert.ok(own.calls.some(([name]) => name === "getMultipleAccounts"));
  assert.deepEqual(stranger.calls, own.calls);
  assert.deepEqual(empty.calls, own.calls);
});

/** A holdings proof over one small unspent note and one large spent note, and everything a verifier would check it with. */
function spentHoldings({ pending = false } = {}) {
  const assetId = idOf(USDC_MINT);
  const { sealed, nullifiers } = chainWith([[USDC_MINT, 1n], [USDC_MINT, 100n]]);
  const forest = new RedundantForestClient();
  for (const s of sealed) forest.append(s.cm);
  const imt = new ImtClient();
  const spentShard = imtShardOf(nullifiers[1]);
  imt.shards[spentShard] = sdk.ImtShardClient.fromNullifiers([nullifiers[1]], pending ? 0 : 1);
  const roots = forest.forestRoots();
  const bp = forest.forestBasePos();
  const terms = { programId: DEFAULT_PROGRAM_ID, asset: mockAsset(USDC_MINT), minThreshold: 100n, verifierId: new Uint8Array(32).fill(1), challenge: new Uint8Array(32).fill(2) };
  const snapshot = {
    slot: 5n, epoch: 0, forestSeq: 2, forestHash: computeForestSnapshotHash(roots, bp),
    imtShards: imt.snapshotFor(nullifiers),
  };
  const input = (i, amount) => forest.witnessFor(alice.spendSk, alice.nk, sealed[i].rho, amount, assetId, i);
  const prove = (suiteId, in1, in2) =>
    prover.proveMode3({ suiteId, programId: DEFAULT_PROGRAM_ID, epoch: 0, forestRoots: roots, forestBasePos: bp, in1, in2, minThreshold: 100n, expiresAtSlot: 50n, verifierId: terms.verifierId, scopeId: 1, verifierChallenge: terms.challenge });
  const present = (suiteId, proved, fields) => ({
    suiteId, programId: DEFAULT_PROGRAM_ID, epoch: 0, expiresAtSlot: 50n, verifierId: terms.verifierId, scopeId: 1, proofBytes: proved.proofBytes,
    nf1: proved.nf1, cmSurplus: proved.remCm, threshold: 100n, assetId, challenge: terms.challenge, ...fields,
  });
  const nonMembership = (nf) => ({ shardId: imtShardOf(nf), nextIdx: imt.shardFor(nf).nextIdx(), witnessBytes: imt.buildWitness(nf) });
  const verify = (proof, assetVaults = mockAssetVaults(USDC_MINT)) =>
    verifyMode3ThresholdProof({ prover, proof, forestRoots: roots, forestBasePos: bp, snapshot, currentSlot: 6n, assetVaults, expected: terms });
  return { input, prove, present, nonMembership, verify, nullifiers, snapshot };
}

test("threshold proof: a spent note cannot hide behind fields of another type or length", () => {
  const { input, prove, present, nonMembership, verify, nullifiers } = spentHoldings();
  const [dustNf, spentNf] = nullifiers;

  // Two inputs, but the second nullifier travels inside a 64-byte surplus commitment while `nf2` is "" (or []).
  const two = prove(SUITE_2IN_UNION, input(0, 1n), input(1, 100n));
  const joined = new Uint8Array([...two.nf2, ...two.remCm]);
  assert.deepEqual([two.nf1, two.nf2], [dustNf, spentNf]);
  for (const nf2 of ["", []]) {
    const res = verify(present(SUITE_2IN_UNION, two, { nf2, cmSurplus: joined, imtProof1: nonMembership(dustNf) }));
    assert.deepEqual([res.ok, /Malformed proof/.test(res.reason)], [false, true], JSON.stringify(nf2));
  }

  // One input whose nullifier has an element above 255: the same bytes for the proof system, another number for the spent check.
  const one = prove(SUITE_1IN_UNION, input(1, 100n));
  const wide = Uint16Array.from(spentNf);
  wide[1] += 256;
  const above = spentNf.slice().fill(255, 1);
  for (const nf1 of [wide, Array.from(wide)]) {
    const res = verify(present(SUITE_1IN_UNION, one, { nf1, imtProof1: nonMembership(above) }));
    assert.deepEqual([res.ok, /Malformed proof/.test(res.reason)], [false, true]);
  }

  // The second note has to be there exactly when the proof system uses one.
  assert.match(verify(present(SUITE_2IN_UNION, two, { imtProof1: nonMembership(dustNf) })).reason, /Malformed proof/);
  assert.match(verify(present(SUITE_1IN_UNION, one, { nf2: dustNf, imtProof1: nonMembership(above), imtProof2: nonMembership(dustNf) })).reason, /Malformed proof/);
  for (const broken of [null, undefined, "proof", {}]) assert.equal(verify(broken).ok, false);
  // The honest shape of the same proof gets as far as the spent check, and fails there.
  assert.match(verify(present(SUITE_1IN_UNION, one, { nf1: spentNf, imtProof1: nonMembership(above) })).reason, /is spent/);
});

test("threshold proof: a note whose spend is still pending is spent", () => {
  const { input, prove, present, verify, nullifiers, snapshot } = spentHoldings({ pending: true });
  const [, spentNf] = nullifiers;
  const one = prove(SUITE_1IN_UNION, input(1, 100n));
  // The tree itself does not have it yet, so a witness against the tree's root can be made and is correct.
  const treeOnly = new ImtClient();
  const imtProof1 = { shardId: imtShardOf(spentNf), nextIdx: 1, witnessBytes: treeOnly.buildWitness(spentNf) };
  const shard = snapshot.imtShards.find((s) => s.shardId === imtProof1.shardId);
  assert.deepEqual([bytesToHex(shard.root), shard.pending.map(bytesToHex)], [bytesToHex(treeOnly.shardFor(spentNf).root()), [bytesToHex(spentNf)]]);
  assert.match(verify(present(SUITE_1IN_UNION, one, { imtProof1 })).reason, /is spent/);
  // The same proof with a snapshot that hides the pending list would pass: that is why the list is part of what is signed.
  shard.pending = [];
  assert.equal(verify(present(SUITE_1IN_UNION, one, { imtProof1 })).ok, true);
});

test("prover wire formats refuse fields that would shift their neighbours", () => {
  const b32 = new Uint8Array(32);
  const forest = new RedundantForestClient();
  const snapshot = { forestRoots: forest.forestRoots(), forestBasePos: forest.forestBasePos() };
  const mode3 = { programId: DEFAULT_PROGRAM_ID, epoch: 0, ...snapshot, nf1: b32, nf2: b32, remCm: b32, minThreshold: 1n, assetId: [1, 2], expiresAtSlot: 1n, currentSlot: 1n, verifierId: b32, scopeId: 1, verifierChallenge: b32 };
  const spend = { ...snapshot, domainCtx: new Uint8Array(3), nf1: b32, nf2: b32, cmChg: b32, hasChg: true, cmBob: b32, hasBob: true, pubTotal: 1n, pubAsset: [1, 2] };
  const wrong = ["", [], new Uint8Array(31), new Uint8Array(64), new Uint16Array(32), Array(32).fill(0)];
  for (const [serialize, req, fields] of [
    [serializeMode3VerifyWire, mode3, ["nf1", "nf2", "remCm", "verifierId", "verifierChallenge"]],
    [serializeSpendPublicWire, spend, ["nf1", "nf2", "cmChg", "cmBob"]],
  ]) {
    assert.doesNotThrow(() => serialize(req));
    for (const field of fields) {
      for (const value of wrong) assert.throws(() => serialize({ ...req, [field]: value }), new RegExp(`${field} must be`), field);
    }
  }
  assert.throws(() => serializeSpendPublicWire({ ...spend, domainCtx: new Uint16Array(3) }), /domainCtx/);
});

/** A wallet, its grant and a valid answer to one request, and a way to make a relying party's verifier objects. */
function permission({ cadenceSec = 0, maxUses = null, singleUse = true } = {}) {
  const assetId = idOf(USDC_MINT);
  const { sealed, nullifiers } = chainWith([[USDC_MINT, 100n]]);
  const forest = new RedundantForestClient();
  forest.append(sealed[0].cm);
  const imt = new ImtClient();
  const forestRoots = forest.forestRoots();
  const forestBasePos = forest.forestBasePos();
  const snapshot = { slot: 5n, epoch: 0, forestSeq: 1, forestHash: computeForestSnapshotHash(forestRoots, forestBasePos), imtShards: imt.snapshotFor(nullifiers) };
  const wallet = new WalletPermissionController();
  const T = 1_800_000_000;
  const grant = wallet.approveGrant({ recipient: "shop.example", purpose: "reward", ...mockAsset(USDC_MINT), minAmount: 100n, validFromSec: T, cadenceSec, maxUses, proofTtlSec: 300, singleUse });
  const instance = () => {
    const verifier = new PermissionProofVerifier();
    verifier.registerGrant(grant, { recipient: "shop.example", ...mockAsset(USDC_MINT), minAmount: 100n, singleUse });
    return verifier;
  };
  const answer = (request, nowSec, extra) => {
    const holder = new WalletPermissionController();
    holder.approveGrant({ ...grant, grantId: grant.grantId });
    const res = holder.answerRequest({ grantId: grant.grantId, request, nowSec, prover, forestRoots, forestBasePos, imt, in1: forest.witnessFor(alice.spendSk, alice.nk, sealed[0].rho, 100n, assetId, 0), expiresAtSlot: 50n, ...extra });
    assert.equal(res.ok, true, res.reason);
    return res.presentation;
  };
  const check = (verifier, presentation, nowSec, extra) =>
    verifier.verifyPresentation({ presentation, prover, forestRoots, forestBasePos, expectedRecipient: "shop.example", nowSec, trustedSnapshot: snapshot, latestSlot: 6n, assetVaults: mockAssetVaults(USDC_MINT), ...extra });
  return { T, grant, snapshot, instance, answer, check };
}

test("permission: a proof is refused unless the vault of its asset id holds the grant's token", () => {
  const { T, grant, snapshot, instance, answer, check } = permission();
  const verifier = instance();
  const request = verifier.issueRequest({ grantId: grant.grantId, nowSec: T, snapshot });
  const presentation = answer(request, T);
  const counterfeit = mockAssetVaults(USDC_MINT).map((v) => ({ ...v, mintKey: worthlessMint }));
  for (const assetVaults of [counterfeit, [], undefined]) {
    assert.deepEqual([check(verifier, presentation, T, { assetVaults }).ok, check(verifier, presentation, T, { assetVaults }).code], [false, "mint_mismatch"]);
  }
  const odd = { ...presentation, request: { ...request, requestNonce: Uint16Array.from(request.requestNonce) } };
  assert.match(check(verifier, odd, T).reason, /Malformed presentation/);
  assert.equal(check(verifier, presentation, T).ok, true, "the refusals used nothing up");
});

test("permission: with the use keys in a shared table, a proof is accepted once across instances and restarts", () => {
  /** The relying party's database: one transaction, one unique column. */
  const table = new Set();
  const redeem = (verdict) => {
    if (!verdict.ok || verdict.useKeys.some((k) => table.has(k))) return false;
    for (const k of verdict.useKeys) table.add(k);
    return true;
  };

  const single = permission();
  const [a, b] = [single.instance(), single.instance()];
  const request = a.issueRequest({ grantId: single.grant.grantId, nowSec: single.T, snapshot: single.snapshot });
  b.registerIssuedRequest(request);
  const presentation = single.answer(request, single.T);
  const verdicts = [single.check(a, presentation, single.T), single.check(b, presentation, single.T)];
  assert.deepEqual(verdicts[0].useKeys, [`nonce:${bytesToHex(request.requestNonce)}`]);
  assert.deepEqual(verdicts.map(redeem), [true, false]);
  const restarted = single.instance();
  restarted.registerIssuedRequest(request);
  restarted.registerUsed(table);
  assert.equal(single.check(restarted, presentation, single.T).code, "already_used");

  // Once per period, at most twice in all: a restart forgets neither.
  table.clear();
  const limited = permission({ cadenceSec: 1000, maxUses: 2 });
  const { T, grant, snapshot } = limited;
  const visit = (nowSec) => {
    const verifier = limited.instance();
    verifier.registerUsed(table);
    const verdict = limited.check(verifier, limited.answer(verifier.issueRequest({ grantId: grant.grantId, nowSec, snapshot }), nowSec), nowSec);
    return redeem(verdict) ? "accepted" : verdict.code;
  };
  assert.deepEqual([visit(T), visit(T + 10), visit(T + 1000), visit(T + 2000)], ["accepted", "period_already_used", "accepted", "limit_reached"]);
  const id = bytesToHex(grant.grantId);
  assert.deepEqual([...table].filter((k) => !k.startsWith("nonce:")), [`period:${id}:0`, `use:${id}:1`, `period:${id}:1`, `use:${id}:2`]);

  const strict = limited.instance();
  assert.throws(() => strict.registerUsed([`use:${id}:1`, "use:nonsense"]), /item 1.*nothing was registered/);
});

test("permission: an RPC whose nodes are a block apart does not make a spent note and its change count twice", async () => {
  // Alice owned 60, spent it, and holds the 60 of change. She proves "at least 120" from both notes.
  const assetId = idOf(USDC_MINT);
  const { sealed, nullifiers } = chainWith([[USDC_MINT, 60n], [USDC_MINT, 60n]]);
  const shardIds = nullifiers.map(imtShardOf);
  assert.notEqual(shardIds[0], shardIds[1]);
  const earlier = shardIds.map((s) => new Uint8Array(32).fill(1).with(0, s).with(31, 0));
  const clock = new Uint8Array(40);
  new DataView(clock.buffer).setBigUint64(0, 1000n, true);
  new DataView(clock.buffer).setBigInt64(32, 1_800_000_000n, true);
  const stateOf = (notes, spent) => {
    const { accounts } = buildMockLedgerAccounts({ leaves: sealed.slice(0, notes).map((s) => s.cm), nullifiers: spent });
    accounts.set("SysvarC1ock11111111111111111111111111111111", { data: clock, owner: "Sysvar1111111111111111111111111111111111111" });
    accounts.set(...mockAssetVault(USDC_MINT));
    return accounts;
  };
  const before = stateOf(1, earlier);
  const after = stateOf(2, [...earlier, nullifiers[0]]);
  const shardKeys = new Set(Array.from({ length: IMT_SHARDS }, (_, s) => imtShardPda(DEFAULT_PROGRAM_ID, 0, s).address));
  /** Each call is answered from one whole state: single shard reads by a node a block behind, batches by `nodes` in turn. */
  const rpcWith = (...nodes) => {
    let calls = 0;
    return {
      calls: () => calls,
      getAccountInfo: async (k) => (shardKeys.has(k) ? before : after).get(k) ?? null,
      getMultipleAccountsRich: async (ks) => {
        const node = nodes[Math.min(calls++, nodes.length - 1)];
        return ks.map((k) => node.get(k) ?? null);
      },
    };
  };

  const forest = new RedundantForestClient();
  for (const s of sealed) forest.append(s.cm);
  const staleImt = new ImtClient();
  for (const nf of earlier) staleImt.claim(nf);
  const T = 1_800_000_000;
  const terms = { recipient: "desk.example", ...mockAsset(USDC_MINT), minAmount: 120n };
  const holder = new WalletPermissionController();
  const grant = holder.approveGrant({ ...terms, purpose: "margin", validFromSec: T, proofTtlSec: 300 });
  const verifier = new PermissionProofVerifier();
  verifier.registerGrant(grant, terms);
  const rpc = rpcWith(after);
  const snap = await fetchFinalizedPoolSnapshot(rpc, { shardIds });
  const request = verifier.issueRequest({ grantId: grant.grantId, nowSec: T, snapshot: { slot: snap.slot, epoch: 0, forestSeq: snap.forestSeq, forestHash: snap.forestHash, imtShards: snap.imtShards } });
  const [in1, in2] = sealed.map((s, i) => forest.witnessFor(alice.spendSk, alice.nk, s.rho, 60n, assetId, i));
  const answered = holder.answerRequest({ grantId: grant.grantId, request, nowSec: T, prover, forestRoots: snap.forestRoots, forestBasePos: snap.forestBasePos, imt: staleImt, in1, in2, expiresAtSlot: 1050n });
  const verdict = await verifier.verifyPresentationAgainstRpc({ rpc, presentation: answered.presentation, prover, expectedRecipient: "desk.example" });
  assert.equal(verdict.ok, false, "60 is not 120");
  assert.match(verdict.reason, /is spent/);

  // All shards and vaults of a larger question take several calls. Calls answered from different states are noticed and made again.
  const someTokens = Array.from({ length: 10 }, (_, i) => ({ mint: base58Encode(new Uint8Array(32).fill(100 + i)), decimals: 6 }));
  const every = { shardIds: Array.from({ length: IMT_SHARDS }, (_, s) => s), assets: someTokens };
  const rootOf = (s, read) => bytesToHex(read.imtShards.find((x) => x.shardId === s).root);
  const settled = await fetchFinalizedPoolSnapshot(rpcWith(before), every);
  for (const mixed of [[after, before, after, after], [before, after, after, after]]) {
    const node = rpcWith(...mixed);
    const read = await fetchFinalizedPoolSnapshot(node, every);
    assert.equal(node.calls(), 4);
    assert.deepEqual([read.forestSeq, read.imtShards.length], [2, IMT_SHARDS]);
    const untouched = read.imtShards.filter((s) => !shardIds.includes(s.shardId));
    assert.deepEqual(untouched, new ImtClient().snapshotFor(untouched.map((s) => new Uint8Array(32).fill(s.shardId))), "nobody spent there yet");
    assert.notEqual(rootOf(shardIds[0], read), rootOf(shardIds[0], settled), "the shard shows the spend that made the change");
  }
  const restless = rpcWith(...Array.from({ length: 40 }, (_, i) => (i % 2 ? before : after)));
  await assert.rejects(fetchFinalizedPoolSnapshot(restless, every), /changed during every attempt.*not affected.*Try again/);
  // A client that can only read accounts one by one cannot give such an answer at all.
  await assert.rejects(fetchFinalizedPoolSnapshot({ getAccountInfo: rpc.getAccountInfo }, { shardIds }), /getMultipleAccountsRich.*SolanaRpcClient/);
  // Accounts that are not the ones asked for are refused.
  const swapped = new Map(after).set(imtShardPda(DEFAULT_PROGRAM_ID, 0, shardIds[0]).address, after.get(imtShardPda(DEFAULT_PROGRAM_ID, 0, shardIds[1]).address));
  await assert.rejects(fetchFinalizedPoolSnapshot(rpcWith(swapped), { shardIds }), /epoch\/id mismatch/);
  assert.equal(snap.poolPda, maspPoolPda(DEFAULT_PROGRAM_ID, 0).address);
});

test("permission: a proof about an old snapshot is refused unless the verifier accepts its age", () => {
  const { T, grant, snapshot, instance, answer, check } = permission();
  const verdictAt = (age, extra) => {
    const verifier = instance();
    const request = verifier.issueRequest({ grantId: grant.grantId, nowSec: T, snapshot });
    const latestSlot = snapshot.slot + age;
    return check(verifier, answer(request, T, { expiresAtSlot: latestSlot }), T + 200, { latestSlot, ...extra });
  };
  assert.equal(DEFAULT_MAX_SNAPSHOT_AGE_SLOTS, 3_000n);
  const fresh = verdictAt(3_000n);
  assert.deepEqual([fresh.ok, fresh.verified?.snapshotSlot], [true, snapshot.slot]);
  for (const age of [3_001n, 8_750n]) {
    const old = verdictAt(age);
    assert.deepEqual([old.ok, old.code], [false, "snapshot_too_old"]);
    assert.match(old.reason, /may have been spent since.*new request/);
  }
  assert.equal(verdictAt(8_750n, { maxSnapshotAgeSlots: 10_000n }).ok, true);
  assert.equal(verdictAt(11n, { maxSnapshotAgeSlots: 10n }).code, "snapshot_too_old");
  assert.equal(verdictAt(11n, { maxSnapshotAgeSlots: NaN }).ok, false, "an unusable limit is no limit");
});

test("permission: the verdict names the proof's scope, and an expected scope is enforced", () => {
  const { T, grant, snapshot, instance, answer, check } = permission();
  const verdict = (scopeId, extra) => {
    const verifier = instance();
    return check(verifier, answer(verifier.issueRequest({ grantId: grant.grantId, nowSec: T, snapshot }), T, { scopeId }), T, extra);
  };
  assert.equal(verdict(undefined).verified.scopeId, 1);
  assert.equal(verdict(999).verified.scopeId, 999);
  assert.equal(verdict(999, { expectedScopeId: 999 }).ok, true);
  const other = verdict(999, { expectedScopeId: 1 });
  assert.deepEqual([other.ok, other.code, /another scope/.test(other.reason)], [false, "terms_mismatch", true]);
});

test("permission: ended and removed grants are forgotten, their uses are not, and a grant has a bounded size", () => {
  const { T, grant, snapshot, instance, answer, check } = permission({ maxUses: 1 });
  const terms = { recipient: "shop.example", ...mockAsset(USDC_MINT), minAmount: 100n };
  const id = (i) => new Uint8Array(32).fill(i);
  const known = (verifier, grantId) => verifier.revokeGrant(grantId, T);

  const verifier = new PermissionProofVerifier();
  for (const i of [1, 2]) verifier.registerGrant({ ...grant, grantId: id(i), validUntilSec: T + i * 100 }, terms);
  verifier.registerGrant({ ...grant, grantId: id(3) }, terms);
  verifier.issueRequest({ grantId: id(2), nowSec: T + 100, snapshot });
  verifier.registerGrant({ ...grant, grantId: id(4) }, terms);
  assert.deepEqual([1, 2, 3, 4].map((i) => known(verifier, id(i))), [false, true, true, true], "only the one that had ended");
  assert.deepEqual([verifier.removeGrant(id(3)), verifier.removeGrant(id(3)), known(verifier, id(3))], [true, false, false]);

  const shop = instance();
  const presentation = answer(shop.issueRequest({ grantId: grant.grantId, nowSec: T, snapshot }), T);
  assert.equal(check(shop, presentation, T).ok, true);
  shop.removeGrant(grant.grantId);
  assert.equal(check(shop, presentation, T).code, "unknown_grant");
  shop.registerGrant(grant, terms);
  const again = answer(shop.issueRequest({ grantId: grant.grantId, nowSec: T, snapshot }), T);
  assert.equal(check(shop, again, T).code, "limit_reached", "registering it again does not bring its one use back");

  const refused = (over, code) => assert.throws(() => new PermissionProofVerifier().registerGrant({ ...grant, ...over }, terms), (e) => e.code === code, JSON.stringify(Object.keys(over)));
  assert.doesNotThrow(() => new PermissionProofVerifier().registerGrant({ ...grant, purpose: "x".repeat(MAX_PERMISSION_PURPOSE_BYTES) }, terms));
  refused({ purpose: "x".repeat(5_000_000) }, "purpose_mismatch");
  refused({ purpose: "€".repeat(MAX_PERMISSION_PURPOSE_BYTES / 2) }, "purpose_mismatch");
  refused({ purpose: { text: "reward" } }, "purpose_mismatch");
  refused({ validUntilSec: "never" }, "terms_mismatch");
  assert.throws(() => new WalletPermissionController().approveGrant({ ...terms, purpose: "x".repeat(2_000), validFromSec: T, proofTtlSec: 60 }), /at most 1024 bytes/);
});
