// A result that is missing something has to say so, and must not be missing it only because of how it was asked for.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import * as sdk from "../dist/index.js";
import { buildMockLedgerAccounts, mockAsset, mockAssetVault, mockStealthDir, mockTokenAccount } from "./mock-ledger.mjs";

const PID = sdk.DEFAULT_PROGRAM_ID;
const SOL = sdk.SYSTEM_PROGRAM_ID;
const wasmProver = async () =>
  sdk.AudrenWasmProver.fromModule(await WebAssembly.compile(readFileSync(new URL("../wasm/audren_prover.wasm", import.meta.url))));
const fill = (n, len = 32) => new Uint8Array(len).fill(n);
const key = (n) => sdk.base58Encode(fill(n));
const emptyLedger = () => ({ epoch: 0, leaves: [], mails: [], memos: [], imt: new sdk.ImtClient(), config: { clusterId: sdk.clusterId("mainnet-beta") } });

/** An open Card of `seed` on mainnet, holding 6,993,280 lamports above its rent, or tokens of `mint`. */
function openCard(seed, mint) {
  const terms = {
    cluster: "mainnet-beta", assetKind: mint ? sdk.ASSET_KIND.SPL_TOKEN : sdk.ASSET_KIND.NATIVE_SOL, mintKey: mint ?? SOL, reclaimDest: key(11), inactivitySlots: 432_000n,
  };
  const card = sdk.AudrenWallet.fromSeed(seed).deriveSpendingCard(terms);
  const data = new Uint8Array(sdk.CARD_ACCOUNT_SIZE);
  const ata = sdk.cardAtaPda(PID, card.address).address;
  for (const [offset, bytes] of [
    [0, sdk.utf8(sdk.MAGIC.CARD)],
    [8, card.cardId],
    [40, card.root],
    [72, [terms.assetKind, mint ? 6 : 9]],
    [80, mint ? sdk.pubkeyBytes(mint) : fill(0)],
    [112, mint ? sdk.pubkeyBytes(sdk.SPL_TOKEN_PROGRAM_ID) : fill(0)],
    [144, card.recoveryRoot],
    [176, sdk.pubkeyBytes(terms.reclaimDest)],
    [208, sdk.u64le(terms.inactivitySlots)],
    [224, mint ? sdk.pubkeyBytes(ata) : fill(0)],
    [256, card.configHash],
    [288, card.hint],
  ]) {
    data.set(bytes, offset);
  }
  return { pubkey: card.address, ata, data, owner: PID, lamports: 10_000_000n };
}
const RENT = 3_006_720n;

test("a card scan that could not be made says so, and does not look like a wallet without cards", async () => {
  const seed = fill(4);
  const card = openCard(seed);
  const reader = { getAccountInfo: async () => null, getMultipleAccountsRich: async (keys) => keys.map(() => null), getMinimumBalanceForRentExemption: async () => RENT };
  const found = await sdk.discoverSpendingCards(seed, { ...reader, getProgramAccounts: async () => [card] });
  assert.deepEqual([found.searched, found.active[0].balance, found.warnings], [true, 10_000_000n - RENT, []]);

  const none = await sdk.discoverSpendingCards(seed, reader);
  assert.deepEqual([none.searched, none.active], [false, []]);
  assert.match(none.warnings.join("\n"), /not looked up.*no getProgramAccounts.*funds on them are safe/);
  const refused = await sdk.discoverSpendingCards(seed, { ...reader, getProgramAccounts: async () => { throw new Error("410 disabled"); } });
  assert.deepEqual([refused.searched, refused.active], [false, []]);
  assert.match(refused.warnings.join("\n"), /could not be looked up \(410 disabled\).*funds on them are safe.*allows getProgramAccounts/);
  const noRent = await sdk.discoverSpendingCards(seed, { ...reader, getProgramAccounts: async () => [card], getMinimumBalanceForRentExemption: async () => { throw new Error("503"); } });
  assert.equal(noRent.active.length, 1);
  assert.match(noRent.warnings.join("\n"), /rent could not be read/);
});

test("a token card is found with its balance, and a portfolio lists every card whatever tokens it is told about", async () => {
  const seed = fill(4);
  const cards = [openCard(seed), openCard(seed, key(77))];
  const accounts = new Map([...cards.map((c) => [c.pubkey, c]), [cards[1].ata, mockTokenAccount({ mint: key(77), owner: cards[1].pubkey, amount: 2_500_000n })]]);
  const rpc = {
    getAccountInfo: async (k) => accounts.get(k) ?? null,
    getMultipleAccountsRich: async (keys) => keys.map((k) => accounts.get(k) ?? null),
    getProgramAccounts: async () => cards,
    getMinimumBalanceForRentExemption: async () => RENT,
  };
  const found = await sdk.recoverWalletPortfolio(seed, rpc, {
    ledger: emptyLedger(),
    includeClaimLinks: false,
    includeOpenDefiEscrows: false,
    knownAssets: [mockAsset(sdk.USDC_MINT), { mint: key(23), decimals: 6 }, { mint: key(23), decimals: 6 }],
  });
  assert.deepEqual(found.cards.active.map((c) => [c.address, c.mint, c.balance]), [
    [cards[0].pubkey, sdk.WSOL_MINT, 10_000_000n - RENT],
    [cards[1].pubkey, key(77), 2_500_000n],
  ]);
});

test("a token card whose account was not read has no balance, not a balance of zero", async () => {
  const seed = fill(4);
  const [mint, other] = [key(77), key(78)];
  const card = openCard(seed, mint);
  const good = { mint, owner: card.pubkey, amount: 5_000_000n };
  const find = (tokenAccount) =>
    sdk.discoverSpendingCards(seed, {
      getAccountInfo: async () => null,
      getMultipleAccountsRich: async (keys) => keys.map((k) => (k === card.ata ? tokenAccount : null)),
      getProgramAccounts: async () => [card],
      getMinimumBalanceForRentExemption: async () => RENT,
    });
  assert.equal((await find(mockTokenAccount(good))).active[0].balance, 5_000_000n);
  assert.equal((await find(mockTokenAccount({ ...good, amount: 0n }))).active[0].balance, 0n);
  for (const [what, account] of Object.entries({
    missing: null,
    "10 bytes long": { ...mockTokenAccount(good), data: new Uint8Array(10) },
    "of another program": { ...mockTokenAccount(good), owner: SOL },
    "of another token": mockTokenAccount({ ...good, mint: other }),
    "of somebody else": mockTokenAccount({ ...good, owner: other }),
  })) {
    const found = await find(account);
    assert.deepEqual([found.searched, found.active.length, found.active[0].balance], [true, 1, undefined], what);
    assert.match(found.warnings.join("\n"), new RegExp(`balance of Card ${card.pubkey} could not be read.*funds on it are safe`), what);
  }
});

/** A JSON-RPC server that gives `results[method]`, or `null` for a method it is not told about. */
const rpcAnswering = (results) =>
  new sdk.SolanaRpcClient("https://rpc.example", async (_url, init) => Response.json({ jsonrpc: "2.0", id: 1, result: results[JSON.parse(init.body).method] ?? null }));

test("an RPC answer without a result is an error for every read, never zero and never none", async () => {
  const wire = (owner, data) => ({ lamports: 1, owner, executable: false, data: [Buffer.from(data).toString("base64"), "base64"] });
  const reads = {
    getSlot: (rpc) => rpc.getSlot(),
    getBlockHeight: (rpc) => rpc.getBlockHeight(),
    getBalance: (rpc) => rpc.getBalance(key(1)),
    getMinimumBalanceForRentExemption: (rpc) => rpc.getMinimumBalanceForRentExemption(165),
    getAccountInfo: (rpc) => rpc.getAccountInfo(key(1)),
    getProgramAccounts: (rpc) => rpc.getProgramAccounts(PID),
    getTokenAccountsByOwner: (rpc) => rpc.getTokenAccountsByOwner(key(1)),
  };
  for (const [method, read] of Object.entries(reads)) {
    for (const answer of [null, {}, { value: undefined }, { value: "?" }, "?", -1, [{ pubkey: key(1) }]]) {
      await assert.rejects(read(rpcAnswering({ [method]: answer })), new RegExp(`Solana RPC ${method} returned a malformed result`), `${method}: ${JSON.stringify(answer)}`);
    }
  }
  await assert.rejects(rpcAnswering({ getMultipleAccounts: { context: { slot: 1 }, value: [{}] } }).getMultipleAccountsRich([key(1)]), /malformed result/);
  // The RPC's own words for "there is none" stay what they are.
  assert.deepEqual(await rpcAnswering({ getProgramAccounts: [] }).getProgramAccounts(PID), []);
  assert.deepEqual(await rpcAnswering({ getTokenAccountsByOwner: { value: [] } }).getTokenAccountsByOwner(key(1)), []);
  assert.equal(await rpcAnswering({ getAccountInfo: { value: null } }).getAccountInfo(key(1)), null);
  // A list for one owner that holds an account of another is not that owner's list.
  const mine = mockTokenAccount({ mint: key(5), owner: key(1), amount: 3n });
  const listed = rpcAnswering({ getTokenAccountsByOwner: { value: [{ pubkey: key(2), account: wire(mine.owner, mine.data) }] } });
  assert.equal((await listed.getTokenAccountsByOwner(key(1)))[0].amount, 3n);
  await assert.rejects(listed.getTokenAccountsByOwner(key(9)), /not a token account of this owner/);

  // What is built on these reads says that it does not know.
  const seed = fill(4);
  const silent = rpcAnswering({});
  const cards = await sdk.discoverSpendingCards(seed, silent);
  assert.deepEqual([cards.searched, cards.active], [false, []]);
  await assert.rejects(sdk.discoverOpenDefiEscrows([fill(1)], silent), /malformed result/);
  await assert.rejects(silent.discoverPoolMints(), /malformed result/);
  const found = await sdk.recoverWalletPortfolio(seed, silent, { ledger: emptyLedger() });
  assert.equal(found.openDefiEscrows, undefined);
  assert.match(found.warnings.join("\n"), /Open swaps could not be looked up.*funds in them are safe/);
  const wallet = await silent.discoverWalletAssets(key(1));
  assert.deepEqual([wallet.partialTokens, wallet.solUnavailable, wallet.tokens], [true, true, []]);
});

test("a wallet's token list says when a part of it could not be read", async () => {
  const [mint, owner] = [key(5), key(1)];
  const token = mockTokenAccount({ mint, owner, amount: 3n });
  const wire = ({ owner: program, data }) => ({ lamports: 1, owner: program, executable: false, data: [Buffer.from(data).toString("base64"), "base64"] });
  const discover = (failing) =>
    new sdk.SolanaRpcClient("https://rpc.example", async (_url, init) => {
      const { method, params } = JSON.parse(init.body);
      if (method === "getTokenAccountsByOwner" && params[1].programId === failing) return new Response("busy", { status: 503 });
      const listed = params[1]?.programId === sdk.SPL_TOKEN_PROGRAM_ID ? [{ pubkey: key(2), account: wire(token) }] : [];
      const value = method === "getMultipleAccounts" ? params[0].map(() => null) : method === "getBalance" ? 7 : listed;
      const result = method === "getEpochInfo" ? { epoch: 1, slotIndex: 1, slotsInEpoch: 9, absoluteSlot: 1, blockHeight: 1 } : { context: { slot: 1 }, value };
      return Response.json({ jsonrpc: "2.0", id: 1, result });
    }).discoverWalletAssets(owner);
  const all = await discover();
  assert.deepEqual([all.partialTokens, all.solUnavailable, all.solLamports, all.tokens.map((t) => t.amount)], [false, false, 7n, [3n]]);
  const withoutToken2022 = await discover(sdk.TOKEN_2022_PROGRAM_ID);
  assert.deepEqual([withoutToken2022.partialTokens, withoutToken2022.tokens.map((t) => t.amount)], [true, [3n]]);
  const withoutSpl = await discover(sdk.SPL_TOKEN_PROGRAM_ID);
  assert.deepEqual([withoutSpl.partialTokens, withoutSpl.tokens], [true, []]);
});

test("a directory entry is called not genuine only when it was read", async () => {
  const seed = fill(4);
  const wallet = sdk.AudrenWallet.fromSeed(seed);
  const owner = key(31);
  const [address, entry] = mockStealthDir({ owner, ownerPk: wallet.ownerPk, xwingPk: wallet.xwingPk, signature: fill(1, 64) });
  const inspect = async (answers) => {
    const rpc = {
      getAccountInfo: async (k) => (k === address ? answers.shift()() : null),
      getMultipleAccountsRich: async (keys) => keys.map(() => null),
    };
    const { stealthDir, warnings } = await sdk.recoverWalletPortfolio(seed, rpc, { ledger: emptyLedger(), ownerPubkey: owner, includeCards: false, includeOpenDefiEscrows: false });
    return [stealthDir.status, warnings.join("\n")];
  };
  const read = () => entry;
  const fails = () => { throw new Error("HTTP 503"); };
  assert.equal((await inspect([read, read]))[0], "wrong_signature");
  for (const answers of [[read, fails], [fails]]) {
    const [status, warnings] = await inspect(answers);
    assert.equal(status, "unavailable");
    assert.match(warnings, /could not be read \(HTTP 503\).*state is not known/);
  }
});

/** Alice pays the shop once by mail, and `pay` adds repeat payments, rotating after each. */
function channelLedger() {
  const seed = fill(7);
  const shop = sdk.AudrenWallet.fromSeed(fill(9));
  const asset = sdk.deriveNativeSolAssetId();
  const scope = { cluster: "mainnet-beta" };
  const ledger = emptyLedger();
  const salts = [];
  let first;
  const open = (amount) => {
    first = sdk.sendFirstContact({ senderSeed: seed, recipient: shop, amount, assetId: asset, ...scope });
    salts.push(first.salt);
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
    sdk.recoverOutgoingContactChannel(seed, shop.ownerPk, shop.xwingPk, ledger, { ...scope, salts, ...opts });
  return { shop, ledger, open, pay, recover, channel: first.channel, salts };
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
  const { ledger, pay, recover, open, salts } = channelLedger();
  pay(101n);
  pay(102n);
  for (const amount of [200n, 300n]) {
    open(amount);
    pay(amount + 1n);
    pay(amount + 2n);
  }
  const listed = ({ earlierChannels, ...newest }) =>
    [newest, ...earlierChannels].map((c) => [salts.findIndex((s) => sdk.bytesToHex(s) === sdk.bytesToHex(c.salt)), c.firstContactNote.amount, c.repeatPayments.map((p) => p.note.amount), c.complete]);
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
  const prover = await wasmProver();
  const rpc = { getAccountInfo: async () => null, getMultipleAccountsRich: async (keys) => keys.map(() => null) };
  for (const viewKey of [wallet.ivkBech32(), await sdk.proveFvk(prover, wallet.identity)]) {
    const read = await sdk.verifyAudrenDisclosure(viewKey.toUpperCase(), rpc, { ledger: emptyLedger(), prover });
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
  assert.deepEqual(await sdk.readAssetVaults({ getAccountInfo }, { assets: mints.map((mint) => ({ mint, decimals: 6 })) }), []);
  assert.ok(most <= 20, `${most} requests at once`);
});

test("a proof is accepted over RPC when its request was issued with more shards than it uses", async () => {
  const prover = await wasmProver();
  const wallet = sdk.AudrenWallet.fromSeed(fill(65));
  const now = 1_800_000_000;
  const asset = sdk.deriveAssetId(sdk.USDC_MINT, 6);
  const notes = Array.from({ length: 128 }, (_, i) =>
    sdk.sealSelfBackupDeterministic(wallet.selfBackupKey, wallet.ownerPk, 100n, asset, fill(i + 1, 12)),
  );
  const leaves = notes.map((n) => n.cm);
  const memos = notes.map((n, globalPos) => ({ globalPos, flags: sdk.MEMO_FLAG.DEPOSIT_SB, viewTag: n.viewTag, payload: n.backup55 }));
  const own = wallet.recoverFromLedger({ ...emptyLedger(), leaves, memos }).notes;
  const spent = own.slice(0, 64).map((n) => n.nullifierBytes);
  const populated = new Set(spent.map(sdk.imtShardOf));
  const unspent = own.slice(64).find((n) => populated.has(sdk.imtShardOf(n.nullifierBytes)));
  const shard = sdk.imtShardOf(unspent.nullifierBytes);
  const { accounts } = buildMockLedgerAccounts({ leaves, memos, nullifiers: spent });
  const clock = new Uint8Array(40);
  new DataView(clock.buffer).setBigUint64(0, 1_000n, true);
  new DataView(clock.buffer).setBigInt64(32, BigInt(now), true);
  accounts.set("SysvarC1ock11111111111111111111111111111111", { data: clock, owner: "Sysvar1111111111111111111111111111111111111" });
  accounts.set(...mockAssetVault(sdk.USDC_MINT));
  const rpc = { getMultipleAccountsRich: async (keys) => keys.map((k) => accounts.get(k) ?? null) };
  const forest = sdk.RedundantForestClient.fromLeafCommitments(leaves);
  const terms = { recipient: "shop.example", ...mockAsset(sdk.USDC_MINT), minAmount: 100n };
  const holder = new sdk.WalletPermissionController();
  const grant = holder.approveGrant({ ...terms, purpose: "membership", validFromSec: now, proofTtlSec: 300 });

  const answer = async (shardIds, change = (p) => p) => {
    const snap = await sdk.fetchFinalizedPoolSnapshot(rpc, { shardIds, assets: [mockAsset(sdk.USDC_MINT)] });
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
  const terms = { recipient: "shop.example", ...sdk.NATIVE_SOL_ASSET, minAmount: 1n };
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
