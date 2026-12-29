import assert from "node:assert/strict";
import test from "node:test";
import {
  AudrenWallet,
  CH_DIR_INIT_TO_RESP,
  MAGIC,
  STEALTH_DIR_SIZE,
  bytesToHex,
  createPaymentReceipt,
  FullViewingKey,
  IncomingViewingKey,
  digestFromBytes,
  digestToBytes,
  generateEd25519Signer,
  inspectReadOnlyViewingKeyOnChain,
  pubkeyBytes,
  recoverOutgoingContactChannel,
  sendStealthXwingRandom,
  sendStealthXwingSeedRecoverable,
  verifyAudrenDisclosure,
} from "@audren-xyz/sdk";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { checkDisclosureParty, claimedText, viewingKeyCautions } = await loadLib("disclosure-check");
const { keepOutgoingRecords, MAX_OUTGOING_RECEIPTS, mergeOutgoingRecord, outgoingFromScan, recipientCouldHaveMade, unfinishedScanNote } = await loadLib("outgoing-records");
const PID = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";
const SOLANA = generateEd25519Signer().signer.publicKey;
const [company, other] = [11, 12].map((b) => AudrenWallet.fromSeed(new Uint8Array(32).fill(b)));
const pk = (w) => bytesToHex(digestToBytes(w.ownerPk));
const noRpc = { getAccountInfo: async () => assert.fail("nothing has to be looked up") };
const directory = (w) => ({
  getAccountInfo: async () => {
    const data = new Uint8Array(STEALTH_DIR_SIZE);
    data.set(new TextEncoder().encode(MAGIC.DIR));
    data.set(pubkeyBytes(SOLANA), 8);
    data.set(digestToBytes(w.ownerPk), 40);
    data.set(w.xwingPk, STEALTH_DIR_SIZE - w.xwingPk.length);
    return { owner: PID, data };
  },
});
const viewingKey = (w, kind = "ivk") => ({ verification: { kind: "viewing_key", ok: true, keyKind: kind }, text: kind === "ivk" ? w.ivkBech32() : w.fvkBech32() });
const check = ({ verification, text }, expected, rpc = noRpc) => checkDisclosureParty(verification, { text, expected, rpc, programId: PID });
const receipt = (w, globalPos = 0) => createPaymentReceipt({ globalPos, mint: "11111111111111111111111111111111", amount: 5n, ownerPk: w.ownerPk, rho: w.ownerPk });

test("A viewing key of another vault is never confirmed for the recipient the user named", async () => {
  for (const kind of ["ivk", "fvk"]) {
    const foreign = await check(viewingKey(other, kind), company.fullAddress());
    assert.equal(foreign.check, "differs");
    assert.match(foreign.reason, /belongs to another vault/);
    assert.ok(foreign.reason.includes(pk(other).slice(0, 8)) && foreign.reason.includes(pk(company).slice(0, 8)), "both keys are named");
    assert.deepEqual(await check(viewingKey(company, kind), company.fullAddress()), { ownerPkHexes: [pk(company)], check: "matches" });
    assert.deepEqual(await check(viewingKey(other, kind), ""), { ownerPkHexes: [pk(other)], check: "not_asked" }, "says whose key it is, confirms nothing");
  }
  // A key that claims the company's owner key but reads mail sealed to somebody else.
  const forged = new IncomingViewingKey(company.ownerPk, other.ivk.kem768Seed, other.ivk.x25519Sk);
  assert.equal((await check({ ...viewingKey(company), text: forged.toBech32() }, company.fullAddress())).check, "differs");
  assert.equal(FullViewingKey.fromBech32(company.fvkBech32()).ownerPk.length, company.ownerPk.length);
});

test("Short and Solana addresses are looked up for a viewing key, and an address that cannot be checked confirms nothing", async () => {
  const short = company.compactAddress(pubkeyBytes(SOLANA));
  for (const address of [short, SOLANA]) {
    assert.equal((await check(viewingKey(company), address, directory(company))).check, "matches");
    assert.notEqual((await check(viewingKey(other), address, directory(company))).check, "matches");
    assert.equal((await check(viewingKey(company), address, { getAccountInfo: async () => null })).check, "unresolved");
    assert.equal((await check(viewingKey(company), address, { getAccountInfo: async () => { throw new Error("https://rpc.example/secret"); } })).check, "unresolved");
  }
  const down = await check(viewingKey(company), SOLANA, { getAccountInfo: async () => { throw new Error("https://rpc.example/secret"); } });
  assert.equal(/secret/.test(down.reason), false);
  for (const nonsense of ["bob", pk(company)]) assert.equal((await check(viewingKey(company), nonsense)).check, "unresolved");
});

test("Receipts and bundles are confirmed only when every payment went to the named recipient", async () => {
  const single = (w) => ({ verification: { kind: "single_tx", ok: true, receipt: receipt(w) }, text: "" });
  const bundle = (...ws) => ({ verification: { kind: "bundle", ok: true, items: ws.map((w, i) => ({ receipt: receipt(w, i) })) }, text: "" });
  const short = company.compactAddress(pubkeyBytes(SOLANA));
  for (const address of [company.fullAddress(), short, pk(company)]) {
    assert.equal((await check(single(company), address)).check, "matches");
    assert.equal((await check(single(other), address)).check, "differs");
    assert.equal((await check(bundle(company, company), address)).check, "matches");
    assert.equal((await check(bundle(company, other), address)).check, "differs");
    assert.equal((await check(bundle(), address)).check, "differs");
  }
  assert.deepEqual((await check(bundle(company, other), "")).ownerPkHexes, [pk(company), pk(other)]);
  assert.deepEqual(await check({ verification: await verifyAudrenDisclosure("nonsense", noRpc), text: "nonsense" }, ""), { ownerPkHexes: [], check: "not_asked" });
});

test("A disclosure that failed on its own keeps its own reason", async () => {
  const unreadable = { verification: { kind: "viewing_key", ok: false, reason: "Invalid viewing key" }, text: "audivk1broken" };
  assert.deepEqual(await check(unreadable, company.fullAddress()), { ownerPkHexes: [], check: "not_asked" });
  const refused = { ...viewingKey(other), verification: { kind: "viewing_key", ok: false, recipientMatches: false } };
  const answer = await check(refused, company.fullAddress());
  assert.equal(answer.check, "differs");
  assert.ok(answer.reason.includes(pk(other).slice(0, 8)), "a key of somebody else is still named");
});

test("A viewing key's claims are told apart from what Solana confirms, in words for a reader", async () => {
  const mail = sendStealthXwingRandom(company.ownerPk, company.xwingPk, 5n, [1, 2], new Uint8Array(11));
  const leaves = [mail.cm];
  const memos = [];
  for (let i = 0; i < 50; i++) {
    leaves.push(digestFromBytes(new Uint8Array(32)));
    memos.push({ globalPos: i + 1, flags: 4, viewTag: new Uint8Array(3).fill(i), payload: new Uint8Array(55) });
  }
  const ledger = { epoch: 0, leaves, memos, mails: [{ globalPos: 0, mail: mail.mail1166 }], imt: { contains: () => false, has: () => false } };
  const rpc = { getMultipleAccounts: async (keys) => keys.map(() => null), getAccountInfo: async () => null };
  const read = (key) => inspectReadOnlyViewingKeyOnChain(key, rpc, { ledger, maxChannelChecks: 1 });
  const full = viewingKeyCautions(await read(company.fvkBech32()));
  assert.match(full[0], /only what the maker of this key says/);
  assert.equal(full.filter((c) => /payments arrived|received notes are confirmed/.test(c)).length, 1, "said once");
  assert.ok(full.some((c) => /Do not treat the list as complete/.test(c)));
  const incoming = viewingKeyCautions(await read(company.ivkBech32()));
  assert.equal(incoming.some((c) => /unspent/.test(c)), false, "an incoming key claims no spent status");
  for (const caution of [...full, ...incoming]) assert.doesNotMatch(caution, /maxChannelChecks|wallet object|nk/, "no terms of the SDK's calls");
  assert.deepEqual(viewingKeyCautions({ warnings: ["Token names could not be confirmed."] }), ["Token names could not be confirmed."]);
});

test("Labels and references cannot hide or reorder the text around them", () => {
  assert.equal(claimedText("Q4 \u202egnp.exe\u0007\u200b"), "Q4 gnp.exe");
  const ref = new Uint8Array(11);
  ref.set(new TextEncoder().encode("A\u202eB"));
  assert.equal(claimedText(ref), "AB");
});

test("A payment that the recipient could have made is not called sent", () => {
  const seed = company.masterSeed;
  const first = sendStealthXwingSeedRecoverable(seed, other.ownerPk, other.xwingPk, 9n, [1, 2], { epoch: 0, mails: [] }, {
    cluster: "devnet", programId: PID, epoch: 0,
  });
  // The recipient opens the channel's first message, so they hold its key and pay themselves on it.
  const theirs = other.ivk.buildXwingScanner().scanMail(first.mail1166, first.cm).channel;
  const fake = theirs.sealPaymentRandom(CH_DIR_INIT_TO_RESP, 1_000_000n, [1, 2]);
  const ledger = {
    epoch: 0,
    leaves: [first.cm, fake.cm],
    mails: [{ globalPos: 0, mail: first.mail1166 }],
    memos: [{ globalPos: 1, flags: 4, viewTag: fake.viewTag, payload: fake.memo55 }],
  };
  const found = recoverOutgoingContactChannel(seed, other.ownerPk, other.xwingPk, ledger, { cluster: "devnet", programId: PID, epoch: 0 });
  assert.deepEqual(found.repeatPayments.map((r) => r.note.amount), [1_000_000n], "the sender's seed finds the recipient's own payment");

  assert.deepEqual(found.repeatPayments.map((r) => r.createdBy), ["either_side"]);
  assert.deepEqual(
    outgoingFromScan(found).map(({ globalPos, note, sharedChannel }) => [globalPos, note.amount, sharedChannel]),
    [[0, found.firstContactNote.amount, false], [1, 1_000_000n, true]],
    "only the first contact is surely the user's own payment",
  );

  // A later first contact opens a second channel. What was paid on the first one stays in the list.
  const second = sendStealthXwingSeedRecoverable(seed, other.ownerPk, other.xwingPk, 20n, [1, 2], ledger, { cluster: "devnet", programId: PID, epoch: 0 });
  const repeat = second.channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, 21n, [1, 2]);
  const longer = {
    ...ledger,
    leaves: [...ledger.leaves, second.cm, repeat.cm],
    mails: [...ledger.mails, { globalPos: 2, mail: second.mail1166 }],
    memos: [...ledger.memos, { globalPos: 3, flags: 4, viewTag: repeat.viewTag, payload: repeat.memo55 }],
  };
  assert.deepEqual(
    outgoingFromScan(recoverOutgoingContactChannel(seed, other.ownerPk, other.xwingPk, longer, { cluster: "devnet", programId: PID, epoch: 0 }))
      .map(({ globalPos, note, sharedChannel }) => [globalPos, note.amount, sharedChannel]),
    [[0, 9n, false], [1, 1_000_000n, true], [2, 20n, false], [3, 21n, true]],
  );

  const record = (id, extra = {}, tx) => ({ id, createdAtMs: 1, receipt: { ...receipt(other), txSignature: tx }, ...extra });
  assert.equal(recipientCouldHaveMade(record("out-seed:0:1:aa", { sharedChannel: true })), true);
  assert.equal(recipientCouldHaveMade(record("out-seed:0:1:aa")), true, "records stored before this mark are not trusted either");
  assert.equal(recipientCouldHaveMade(record("out-seed:0:0:aa", { sharedChannel: false })), false, "only the sender can make a first contact");
  assert.equal(recipientCouldHaveMade(record("sent:0:1:aa")), false);
  const merged = mergeOutgoingRecord(record("sent:0:1:aa", {}, "sig"), record("out-seed:0:1:aa", { sharedChannel: true, createdAtMs: 5 }));
  assert.equal(recipientCouldHaveMade(merged), false, "a scan does not make the user's own payment doubtful");
  assert.equal(merged.receipt.txSignature, "sig");
  assert.equal(merged.createdAtMs, 1);
});

test("A long history found by the seed does not push out what this browser recorded when it paid", () => {
  const rec = (id, globalPos, createdAtMs, more = {}) => ({
    id, walletOwnerPkHex: "me", createdAtMs,
    receipt: { epoch: 0, globalPos, commitmentHex: `c${globalPos}`, ...more },
  });
  // The payment made here is the oldest one. Every record the scan finds is dated later.
  const own = rec("sent:1", 3, 1_000, { txSignature: "SIG" });
  const found = Array.from({ length: MAX_OUTGOING_RECEIPTS + 20 }, (_, i) => rec(`out-seed:${i}`, 10 + i, 5_000));
  const { kept, leftOut } = keepOutgoingRecords([own, ...found]);
  assert.deepEqual([kept.length, leftOut], [MAX_OUTGOING_RECEIPTS, 21]);
  assert.equal(kept.at(-1).receipt.txSignature, "SIG", "shown as the oldest, but kept");
  const positions = kept.slice(0, -1).map((r) => r.receipt.globalPos);
  assert.deepEqual([positions[0], positions.at(-1)], [10 + MAX_OUTGOING_RECEIPTS + 19, 31], "the oldest of the found ones went");

  // Finding it again adds no second record and loses nothing, in whatever order the two come.
  for (const list of [[own, rec("out-seed:x", 3, 9_000)], [rec("out-seed:x", 3, 9_000), own]]) {
    const again = keepOutgoingRecords(list);
    assert.deepEqual([again.kept.length, again.leftOut, again.kept[0].id, again.kept[0].receipt.txSignature, again.kept[0].createdAtMs], [1, 0, "sent:1", "SIG", 1_000]);
  }
  assert.equal(keepOutgoingRecords([own, { ...own, walletOwnerPkHex: "another wallet" }]).kept.length, 2);
  assert.deepEqual(keepOutgoingRecords([]), { kept: [], leftOut: 0 });
  assert.match(readSource("components/demo/DemoDisclosureViews.tsx"), /persistRes\.leftOut > 0[\s\S]{0,250}not in the list/);
});

test("No page says that a receipt hides the vault's other payments, because it names the vault", async () => {
  const { RECEIPT_LINK_NOTE } = await loadLib("receipt-scope");
  const { FAQ_ENTRIES } = await loadLib("faq-data");
  assert.match(RECEIPT_LINK_NOTE, /public deposits and other receipts/);
  // Token-2022 deposits go to a one-time key (test/shield-note.test.mjs), so the general statement is not true of them.
  assert.match(RECEIPT_LINK_NOTE, /Token-2022 deposit is different: its receipt names a one-time key/);
  assert.match(readSource("public/llms-full.txt"), /receipt of such a deposit names no vault/);
  assert.match(readSource("public/llms-full.txt"), /swap outputs, refunds and the web wallet's Token-2022 deposits appear as unauthenticated hints/);
  assert.match(readSource("components/DemoExperience.tsx"), /activeAsset\.isToken2022 \? "a one-time receiving key that does not name your Vault"/);
  assert.ok(FAQ_ENTRIES.some((entry) => entry.a.includes(RECEIPT_LINK_NOTE)));
  const pages = ["components/demo/DemoDisclosureViews.tsx", "components/demo/DemoPermissionsView.tsx", "components/LandingExperience.tsx", "components/DemoPrivacyLens.tsx", "lib/faq-data.ts", "public/llms-full.txt", "public/llms.txt"];
  for (const page of pages) {
    assert.doesNotMatch(
      readSource(page),
      /other (?:payments|notes|nine transfers)[^.]{0,40}\b(?:private|sealed)|never revealing your other|ONLY those payments|ONE payment only|only this payment|nothing about any other transaction|rest of (?:the|your) vault\b/i,
      page,
    );
  }
  assert.equal(readSource("components/demo/DemoDisclosureViews.tsx").match(/\{RECEIPT_LINK_NOTE\}/g)?.length, 3);
});

test("A search for sent payments that stopped early says that its list may be incomplete", async () => {
  const { AudrenWallet, CH_DIR_INIT_TO_RESP, MEMO_FLAG, recoverOutgoingContactChannel, sendStealthXwingSeedRecoverable, deriveNativeSolAssetId } = await import("@audren-xyz/sdk");
  const [sender, recipient] = [1, 2].map((b) => AudrenWallet.fromSeed(new Uint8Array(32).fill(b)));
  const SOL = deriveNativeSolAssetId();
  const ledger = { epoch: 0, leaves: [], mails: [], memos: [] };
  const scope = { cluster: "devnet", epoch: 0 };
  const first = sendStealthXwingSeedRecoverable(sender.masterSeed, recipient.ownerPk, recipient.xwingPk, 5n, SOL, ledger, scope);
  ledger.mails.push({ globalPos: 0, mail: first.mail1166 });
  ledger.leaves.push(first.cm);
  const repeat = first.channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, 7n, SOL);
  ledger.memos.push({ globalPos: 1, flags: MEMO_FLAG.CONTACT_CH, viewTag: repeat.viewTag, payload: repeat.memo55 });
  ledger.leaves.push(repeat.cm);
  const scan = (maxChannelChecks) => recoverOutgoingContactChannel(sender.masterSeed, recipient.ownerPk, recipient.xwingPk, ledger, { ...scope, maxChannelChecks });
  assert.deepEqual([scan(100).complete, scan(100).repeatPayments.length], [true, 1]);
  assert.deepEqual([scan(0).complete, scan(0).repeatPayments.length], [false, 0], "a payment is missing and the SDK says so");

  assert.equal(unfinishedScanNote(0), "");
  assert.match(unfinishedScanNote(1), /may be incomplete.*one contact.*not affected/);
  assert.match(unfinishedScanNote(3), /3 contacts/);
  const view = readSource("components/demo/DemoDisclosureViews.tsx");
  assert.match(view, /if \(!rec\.complete\) cutShort \+= 1;/);
  assert.equal(view.match(/\$\{unfinishedScanNote\(cutShort\)\}/g)?.length, 3, "with results, with unknown tokens and without results");
});
