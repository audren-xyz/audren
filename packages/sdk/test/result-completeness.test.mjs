// A result that is missing something has to say so, and must not be missing it only because of how it was asked for.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import * as sdk from "../dist/index.js";
import { buildMockLedgerAccounts, mockAssetVault } from "./mock-ledger.mjs";

const PID = sdk.DEFAULT_PROGRAM_ID;
const SOL = sdk.SYSTEM_PROGRAM_ID;
const fill = (n, len = 32) => new Uint8Array(len).fill(n);
const key = (n) => sdk.base58Encode(fill(n));
const emptyLedger = () => ({ epoch: 0, leaves: [], mails: [], memos: [], imt: new sdk.ImtClient() });

/** An open native Card #0 of `seed` on mainnet, holding 7,104,640 lamports above its rent. */
function nativeCard(seed) {
  const terms = { assetKind: sdk.ASSET_KIND.NATIVE_SOL, mintKey: fill(0), reclaimDest: key(11), inactivitySlots: 432_000n };
  const card = sdk.AudrenWallet.fromSeed(seed).deriveSpendingCard({ cardNonce: 0, ...terms });
  const config = sdk.computeCardConfigHash({ ...terms, wotsRoot: card.root, recoveryRoot: card.recoveryRoot });
  const data = new Uint8Array(sdk.CARD_ACCOUNT_SIZE);
  for (const [offset, bytes] of [
    [0, sdk.utf8(sdk.MAGIC.CARD)],
    [8, card.cardId],
    [40, card.root],
    [73, [9]],
    [144, card.recoveryRoot],
    [176, sdk.pubkeyBytes(terms.reclaimDest)],
    [208, sdk.u64le(terms.inactivitySlots)],
    [256, config],
  ]) {
    data.set(bytes, offset);
  }
  return { address: sdk.cardPda(PID, card.cardId, config).address, data, owner: PID, lamports: 10_000_000n, terms };
}

test("a card balance is right, or said to be unknown, when a batch reader leaves out lamports", async () => {
  const seed = fill(4);
  const card = nativeCard(seed);
  const { address, lamports, terms, ...account } = card;
  const find = (reader) =>
    sdk.discoverSpendingCards(
      seed,
      { getMinimumBalanceForRentExemption: async () => 2_895_360n, ...reader },
      {
        cluster: "mainnet-beta",
        mode: "gma",
        ownerPubkey: terms.reclaimDest,
        assets: [{ mint: sdk.WSOL_MINT, isNativeSol: true }],
        maxNonce: 1,
        inactivitySlotsCandidates: [terms.inactivitySlots],
      },
    );
  const batch = async (keys) => keys.map((k) => (k === address ? account : null));
  const single = (acc) => async (k) => (k === address ? acc : null);

  const read = await find({ getAccountInfo: single({ ...account, lamports }), getMultipleAccountsRich: batch });
  assert.deepEqual([read.active[0].balance, read.warnings], [7_104_640n, []]);
  const unknown = await find({ getAccountInfo: single(account), getMultipleAccountsRich: batch });
  assert.equal(unknown.active.length, 1);
  assert.match(unknown.warnings.join("\n"), /balance of Card #0 could not be read/);
});

test("naming further tokens does not hide a card", async () => {
  const seed = fill(4);
  const { address, terms, ...account } = nativeCard(seed);
  const getAccountInfo = async (k) => (k === address ? account : null);
  const rpc = {
    getAccountInfo,
    getMultipleAccountsRich: (keys) => Promise.all(keys.map(getAccountInfo)),
    getMinimumBalanceForRentExemption: async () => 2_895_360n,
  };
  const found = await sdk.recoverWalletPortfolio(seed, rpc, {
    ledger: emptyLedger(),
    includeClaimLinks: false,
    includeOpenDefiEscrows: false,
    maxCardNonce: 1,
    cardMode: "gma",
    ownerPubkey: terms.reclaimDest,
    knownAssets: [{ mint: sdk.USDC_MINT }, { mint: key(23) }, { mint: key(23) }],
  });
  assert.deepEqual(found.cards.active.map((c) => c.balance), [7_104_640n]);
});

test("the last card number of a cluster is searched without an error about the next one", async () => {
  const seed = fill(4);
  const last = 999_999;
  const window = sdk.precomputeCardNonceSeeds(seed, { nonceOffsets: [last], maxNonce: 4_096, cluster: "mainnet-beta" });
  assert.deepEqual(window.map((c) => c.effectiveCardNonce), [last]);
  assert.throws(() => sdk.precomputeCardNonceSeeds(seed, { nonceOffsets: [last + 1], cluster: "mainnet-beta" }), /does not belong to mainnet-beta/);
  const rpc = { getAccountInfo: async () => null, getMultipleAccountsRich: async (keys) => keys.map(() => null), getMinimumBalanceForRentExemption: async () => 1n };
  const search = (startNonce) =>
    sdk.discoverSpendingCards(seed, rpc, {
      cluster: "mainnet-beta", mode: "gma", ownerPubkey: key(11), startNonce, maxNonce: 16,
      assets: [{ mint: sdk.WSOL_MINT, isNativeSol: true }], inactivitySlotsCandidates: [432_000n],
    });
  assert.deepEqual((await search(last - 1)).searchedDisplayNonces, { start: last - 1, count: 2 });
  await assert.rejects(search(last + 1), /does not belong to mainnet-beta/);
});

/** Alice pays the shop once by mail, and `pay` adds repeat payments, rotating after each. */
function channelLedger() {
  const seed = fill(7);
  const shop = sdk.AudrenWallet.fromSeed(fill(9));
  const asset = sdk.deriveAssetId(SOL);
  const scope = { cluster: "mainnet-beta" };
  const ledger = { ...emptyLedger(), leaves: [], mails: [] };
  let first;
  const open = (amount) => {
    first = sdk.sendStealthXwingSeedRecoverable(seed, shop.ownerPk, shop.xwingPk, amount, asset, ledger, scope);
    ledger.mails.push({ globalPos: ledger.leaves.push(first.cm) - 1, mail: first.mail1166 });
  };
  open(100n);
  const pay = (amount) => {
    const p = first.channel.sealPaymentRandom(sdk.CH_DIR_INIT_TO_RESP, amount, asset);
    const globalPos = ledger.leaves.push(p.cm) - 1;
    ledger.memos.push({ globalPos, flags: sdk.MEMO_FLAG.CONTACT_CH, viewTag: p.viewTag, payload: p.memo55 });
    first.channel.rotate();
  };
  const recover = (opts) =>
    sdk.recoverOutgoingContactChannel(seed, shop.ownerPk, shop.xwingPk, ledger, { ...scope, ...opts });
  return { shop, ledger, open, pay, recover, channel: first.channel };
}

test("the sender finds every repeat payment the recipient finds, however often the channel was rotated", () => {
  const { shop, ledger, pay, recover, channel } = channelLedger();
  for (let i = 0; i < 300; i++) pay(1n);
  assert.equal(shop.recoverFromLedger(ledger).notes.length, 301);
  const found = recover();
  assert.deepEqual([found.repeatPayments.length, found.nextRotEpoch, found.complete], [300, 300, true]);

  // A gap longer than the window ends the search, as it does for the recipient, and the caller can widen it.
  for (let i = 0; i < 40; i++) channel.rotate();
  pay(2n);
  assert.equal(recover({ maxRotations: 39 }).repeatPayments.length, 300);
  assert.equal(recover({ maxRotations: 41 }).repeatPayments.length, 301);
});

test("a sender's search that runs out of checks says so, and the channel stays usable", () => {
  const { pay, recover } = channelLedger();
  for (let i = 0; i < 10; i++) pay(1n);
  const cut = recover({ maxChannelChecks: 20 });
  assert.deepEqual([cut.complete, cut.repeatPayments.length, cut.nextRotEpoch], [false, 2, 2]);
  const { channel, ...all } = recover({ maxChannelChecks: Infinity });
  assert.deepEqual([all.complete, all.repeatPayments.length, channel.rotEpoch], [true, 10, 10]);
});

test("the sender finds what they paid on every channel they opened to the recipient, not only on the newest", () => {
  const { ledger, pay, recover, open } = channelLedger();
  pay(101n);
  pay(102n);
  for (const amount of [200n, 300n]) {
    open(amount);
    pay(amount + 1n);
    pay(amount + 2n);
  }
  const listed = ({ earlierChannels, ...newest }) =>
    [newest, ...earlierChannels].map((c) => [c.channelIndex, c.firstContactNote.amount, c.repeatPayments.map((p) => p.note.amount), c.complete]);
  const all = recover({ maxRotations: 8 });
  assert.deepEqual(listed(all), [[2, 300n, [301n, 302n], true], [1, 200n, [201n, 202n], true], [0, 100n, [101n, 102n], true]]);
  assert.equal(all.nextRotEpoch, 2);
  for (const c of [all, ...all.earlierChannels]) {
    for (const p of [{ globalPos: c.firstContactGlobalPos, note: c.firstContactNote }, ...c.repeatPayments]) assert.deepEqual(ledger.leaves[p.globalPos], p.note.cm);
  }

  // One budget covers all of them, the channel to pay on first. A cut anywhere shows at the top.
  const newest = 6 + 5 + 8 * 4; // two payments found, then eight empty rotations of the four memos left
  assert.deepEqual(listed(recover({ maxRotations: 8, maxChannelChecks: newest })), [[2, 300n, [301n, 302n], false], [1, 200n, [], false], [0, 100n, [], false]]);
  assert.equal(recover({ maxRotations: 8, maxChannelChecks: 3 * newest }).complete, true);
  assert.equal(recover({ maxRotations: 8, maxChannelChecks: 3 * newest - 1 }).complete, false);

  const forPaying = recover({ maxRotations: 8, maxChannelChecks: newest, newestOnly: true });
  assert.deepEqual(listed(forPaying), [[2, 300n, [301n, 302n], true]]);
  assert.deepEqual(forPaying.channel.exportChannelKey(), all.channel.exportChannelKey());
});

test("a sender sees the payments a recipient no longer looks for, and that the channel is used up", () => {
  const { shop, ledger, pay, recover, channel } = channelLedger();
  while (channel.rotEpoch < sdk.MAX_CHANNEL_ROTATIONS) channel.rotate();
  pay(5n);
  pay(6n);
  const { repeatPayments, nextRotEpoch, recipientCanFollow } = recover({ maxRotations: 1_024 });
  assert.deepEqual([repeatPayments.map((p) => p.rotEpoch), nextRotEpoch, recipientCanFollow], [[1_024, 1_025], 1_026, false]);
  assert.ok(nextRotEpoch > sdk.MAX_CHANNEL_ROTATIONS);
  const seen = (opts) => shop.recoverFromLedger(ledger, opts).notes.map((n) => n.amount);
  assert.deepEqual([seen({ maxChannelRotations: 1_024 }), seen({ maxChannelRotations: 1_025 })], [[100n, 5n], [100n, 5n, 6n]]);
});

test("recovery says whether the recipient's default scan reaches the next payment on a channel", () => {
  for (const [rotations, expected] of [[[], true], [[0, 1], true], [[64], true], [[65], false], [[64, 128], true], [[64, 129], false], [[64, 129, 130], false]]) {
    const { shop, ledger, pay, recover, channel } = channelLedger();
    for (const rotation of rotations) {
      while (channel.rotEpoch < rotation) channel.rotate();
      pay(5n);
    }
    const found = recover();
    assert.deepEqual([found.recipientCanFollow, found.nextRotEpoch], [expected, rotations.length ? rotations.at(-1) + 1 : 0], `${rotations}`);
    while (channel.rotEpoch < found.nextRotEpoch) channel.rotate();
    pay(77n);
    assert.equal(shop.recoverFromLedger(ledger).notes.some((n) => n.amount === 77n), expected, `${rotations}: what the recipient sees`);
  }
});

test("a partial scan of a pasted viewing key names the only way to finish it", async () => {
  const { shop, ledger, pay } = channelLedger();
  pay(20n);
  pay(30n);
  const [vaultKey, vault] = mockAssetVault(SOL);
  const rpc = { getMultipleAccountsRich: async (keys) => keys.map((k) => (k === vaultKey ? vault : null)) };
  const text = shop.exportIvk().toBech32();
  const partial = await sdk.verifyAudrenDisclosure(text, rpc, { ledger, maxChannelChecks: 2, maxChannelRotations: 1 });
  const warning = partial.warnings.find((w) => w.startsWith("Not every repeat payment"));
  assert.match(warning, /maxChannelChecks: Infinity/);
  assert.doesNotMatch(warning, /same wallet object/, "each call decodes the text anew, so calling again repeats the same part");
  const whole = await sdk.verifyAudrenDisclosure(text, rpc, { ledger, maxChannelChecks: Infinity, maxChannelRotations: 1 });
  assert.deepEqual([whole.balancesByAsset[0].totalAtomic, whole.warnings], [150n, []]);

  const portfolio = (from) =>
    sdk.recoverWalletPortfolio(from, rpc, {
      ledger, maxChannelChecks: 2, includeCards: false, includeClaimLinks: false, includeOpenDefiEscrows: false,
    });
  assert.doesNotMatch((await portfolio(shop.masterSeed)).warnings.join("\n"), /same wallet object/);
  assert.match((await portfolio(shop)).warnings.join("\n"), /same wallet object/);
});

test("a viewing key in capitals, as a QR code carries it, is read like any other", async () => {
  const wallet = sdk.AudrenWallet.fromSeed(fill(7));
  const rpc = { getAccountInfo: async () => null, getMultipleAccountsRich: async (keys) => keys.map(() => null) };
  for (const viewKey of [wallet.exportIvk(), wallet.exportFvk()]) {
    const read = await sdk.verifyAudrenDisclosure(viewKey.toBech32().toUpperCase(), rpc, { ledger: emptyLedger() });
    assert.deepEqual([read.kind, read.ok], ["viewing_key", true]);
  }
});

test("reading many token vaults one by one keeps few requests open", async () => {
  let open = 0;
  let most = 0;
  const getAccountInfo = async () => {
    most = Math.max(most, ++open);
    await new Promise((done) => setImmediate(done));
    open -= 1;
    return null;
  };
  const mints = Array.from({ length: 150 }, (_, i) => sdk.base58Encode(Uint8Array.from({ length: 32 }, (_, j) => (j < 2 ? i + 1 : j))));
  assert.deepEqual(await sdk.readAssetVaults({ getAccountInfo }, { mints }), []);
  assert.ok(most <= 20, `${most} requests at once`);
});

test("a proof is accepted over RPC when its request was issued with more shards than it uses", async () => {
  const prover = await sdk.AudrenWasmProver.fromModule(
    await WebAssembly.compile(readFileSync(new URL("../wasm/audren_prover.wasm", import.meta.url))),
  );
  const wallet = sdk.AudrenWallet.fromSeed(fill(65));
  const now = 1_800_000_000;
  const asset = sdk.deriveAssetId(sdk.USDC_MINT);
  const notes = Array.from({ length: 128 }, (_, i) =>
    sdk.sealSelfBackupDeterministic(wallet.selfBackupKey, wallet.ownerPk, 100n, asset, fill(i + 1, 12)),
  );
  const leaves = notes.map((n) => n.cm);
  const memos = notes.map((n, globalPos) => ({ globalPos, flags: sdk.MEMO_FLAG.DEPOSIT_SB, viewTag: n.viewTag, payload: n.backup55 }));
  const own = wallet.recoverFromLedger({ ...emptyLedger(), leaves, memos }).notes;
  const spent = own.slice(0, 64).map((n) => n.nullifierBytes);
  const populated = new Set(spent.map((nf) => nf[0]));
  const unspent = own.slice(64).find((n) => populated.has(n.nullifierBytes[0]));
  const shard = unspent.nullifierBytes[0];
  const { accounts } = buildMockLedgerAccounts({ leaves, memos, nullifiers: spent });
  const clock = new Uint8Array(40);
  new DataView(clock.buffer).setBigUint64(0, 1_000n, true);
  new DataView(clock.buffer).setBigInt64(32, BigInt(now), true);
  accounts.set("SysvarC1ock11111111111111111111111111111111", { data: clock, owner: "Sysvar1111111111111111111111111111111111111" });
  accounts.set(...mockAssetVault(sdk.USDC_MINT));
  const rpc = { getMultipleAccountsRich: async (keys) => keys.map((k) => accounts.get(k) ?? null) };
  const forest = sdk.RedundantForestClient.fromLeafCommitments(leaves);
  const terms = { recipient: "shop.example", mint: sdk.USDC_MINT, minAmount: 100n };
  const holder = new sdk.WalletPermissionController();
  const grant = holder.approveGrant({ ...terms, purpose: "membership", validFromSec: now, proofTtlSec: 300 });

  const answer = async (shardIds, change = (p) => p) => {
    const snap = await sdk.fetchFinalizedPoolSnapshot(rpc, { shardIds, mints: [sdk.USDC_MINT] });
    const { forestRoots, forestBasePos, assetVaults: _vaults, ...snapshot } = snap;
    const verifier = new sdk.PermissionProofVerifier();
    verifier.registerGrant(grant, terms);
    const request = verifier.issueRequest({ grantId: grant.grantId, nowSec: now, snapshot });
    const { presentation } = holder.answerRequest({
      grantId: grant.grantId, request, nowSec: now, prover, forestRoots, forestBasePos,
      imt: sdk.ImtClient.fromNullifiers(spent),
      in1: forest.witnessFor(wallet.spendSk, wallet.nk, unspent.rho, 100n, asset, unspent.globalPos),
      expiresAtSlot: 1_050n,
    });
    const verdict = await verifier.verifyPresentationAgainstRpc({
      rpc, presentation: change(presentation), prover, expectedRecipient: terms.recipient, nowSec: now,
    });
    return verdict.code ?? verdict.ok;
  };
  const other = [...populated].find((id) => id !== shard);
  assert.equal(await answer([shard]), true);
  assert.equal(await answer([shard, other]), true);
  // The request comes back from the holder. A shard added to it or left out is another request than the one issued.
  const withShards = (edit) => (p) => ({ ...p, request: { ...p.request, snapshot: { ...p.request.snapshot, imtShards: edit(p.request.snapshot.imtShards) } } });
  assert.notEqual(await answer([shard, other], withShards((s) => s.slice(0, 1))), true);
  assert.notEqual(await answer([shard], withShards((s) => [...s, { ...s[0], shardId: 1e9 }])), true);
});

test("issuing a request looks only at the open requests of its own grant", () => {
  const now = 1_800_000_000;
  const holder = new sdk.WalletPermissionController();
  const verifier = new sdk.PermissionProofVerifier();
  const terms = { recipient: "shop.example", mint: SOL, minAmount: 1n };
  const snapshot = { slot: 1n, epoch: 0, forestSeq: 0, forestHash: fill(0), imtShards: [] };
  const grants = Array.from({ length: 3 }, () => holder.approveGrant({ ...terms, purpose: "p", validFromSec: now, proofTtlSec: 60 }));
  for (const grant of grants) verifier.registerGrant(grant, terms);
  const issue = (i, nowSec) => verifier.issueRequest({ grantId: grants[i].grantId, nowSec, snapshot });
  for (let n = 0; n < sdk.MAX_OPEN_REQUESTS_PER_GRANT; n++) issue(0, now);
  assert.throws(() => issue(0, now), /open requests/);
  issue(1, now);
  issue(0, now + 60);
  assert.equal(verifier.removeGrant(grants[0].grantId), true);
  assert.equal(verifier.removeGrant(grants[0].grantId), false);
  assert.throws(() => issue(0, now + 60), /Unregistered/);
  issue(1, now + 60);
});
