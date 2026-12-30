import assert from "node:assert/strict";
import test from "node:test";
import { AudrenWallet, CH_DIR_INIT_TO_RESP, ContactChannelBook, ImtClient, MAX_CHANNEL_ROTATIONS, MEMO_FLAG, bytesToHex, deriveNativeSolAssetId, digestToBytes, encodeCompactAddress, encodeFullAddress, generateEd25519Signer, pubkeyBytes, sealSelfBackupRandom, sendFirstContact } from "@audren-xyz/sdk";
import { loadLib, memoryStorage, readSource } from "./helpers/load-lib.mjs";

const { addContactSalts, contactSalts, firstContactMails, loadContactSalts, loadContacts, restoreContacts, addContact, usableChannel } = await loadLib("contact-channels");
const [sender, recipient] = [1, 2].map((b) => AudrenWallet.fromSeed(new Uint8Array(32).fill(b)));
const scope = { cluster: "devnet", programId: "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt", epoch: 0 };
const SOL = deriveNativeSolAssetId();
const pool = () => ({ epoch: 0, leaves: [], mails: [], memos: [], salts: [] });
const firstContact = (ledger) => {
  const sent = sendFirstContact({ senderSeed: sender.masterSeed, recipient, amount: 5n, assetId: SOL, ...scope });
  return {
    ...sent,
    land() {
      ledger.mails.push({ globalPos: ledger.leaves.length, mail: sent.mail1166 });
      ledger.leaves.push(sent.cm);
      ledger.salts.push(sent.salt);
    },
  };
};
const pay = (ledger, channel) => {
  const sent = channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, 7n, SOL);
  ledger.memos.push({ globalPos: ledger.leaves.length, flags: MEMO_FLAG.CONTACT_CH, viewTag: sent.viewTag, payload: sent.memo55 });
  ledger.leaves.push(sent.cm);
};
const use = (book, ledger, salts = ledger.salts) => usableChannel({ book, wallet: sender, recipientOwnerPk: recipient.ownerPk, recipientXwingPk: recipient.xwingPk, ledger, scope, salts });
const key = (channel) => [channel.rotEpoch, Buffer.from(channel.exportChannelKey()).toString("hex")];

test("A saved contact is paid on its channel only while the pool holds the message that gave them its key", () => {
  const ledger = pool();
  const book = new ContactChannelBook();
  const first = firstContact(ledger);
  book.saveChannel(first.channel);
  assert.equal(use(book, ledger), null, "the first message is not in this pool");
  first.land();
  assert.deepEqual(key(use(book, ledger)), key(first.channel));
  pay(ledger, use(book, ledger));
  assert.deepEqual(key(use(book, ledger)), key(first.channel), "a payment does not rotate a saved channel");
  assert.deepEqual(use(new ContactChannelBook(), ledger).rotEpoch, 1, "without a saved one it is recovered, past the epochs in use");

  // A pool that was created again starts without any channel, and the next first contact makes a new one.
  const again = pool();
  assert.equal(use(book, again), null);
  const second = firstContact(again);
  second.land();
  assert.deepEqual(key(use(book, again)), key(second.channel), "the saved key is not the one the recipient has");
});

test("A saved channel is used only as far along as the payments in the pool have taken it", () => {
  const ledger = pool();
  const first = firstContact(ledger);
  first.land();
  const rotated = first.channel.clone();
  for (let i = 0; i < 5; i++) rotated.rotate();
  const book = new ContactChannelBook();
  book.saveChannel(rotated);
  assert.deepEqual(key(use(book, ledger)), key(first.channel), "no payment has arrived that far along");
  pay(ledger, rotated);
  assert.deepEqual(key(use(book, ledger)), key(rotated));
  for (const change of [{ chKeyHex: "ab".repeat(32) }, { rotEpoch: 3 }, { rotEpoch: 4_000_000_000 }]) {
    const [entry] = book.toJSON();
    const used = use(ContactChannelBook.fromJSON([{ ...entry, ...change }]), ledger);
    assert.equal(used.rotEpoch, 6, JSON.stringify(change));
    const next = rotated.clone();
    next.rotate();
    assert.deepEqual(key(used), key(next), JSON.stringify(change));
  }
});

test("A first message the recipient cannot open gives them no channel", () => {
  const ledger = pool();
  const first = firstContact(ledger);
  first.land();
  ledger.mails[0].mail = ledger.mails[0].mail.slice();
  ledger.mails[0].mail[ledger.mails[0].mail.length - 1] ^= 1;
  const book = new ContactChannelBook();
  book.saveChannel(first.channel);
  assert.equal(use(book, ledger), null);
});

test("The seed finds a channel again through the salt in the change note of its first payment, and only then", () => {
  const ledger = pool();
  const sent = firstContact(ledger);
  sent.land();
  const change = sealSelfBackupRandom(sender.selfBackupKey, sender.ownerPk, 9n, SOL, sent.salt);
  ledger.memos.push({ globalPos: ledger.leaves.length, flags: MEMO_FLAG.SELF_BACKUP ?? 0, viewTag: change.viewTag, payload: change.backup55 });
  ledger.leaves.push(change.cm);
  const { notes } = AudrenWallet.fromSeed(sender.masterSeed).recoverFromLedger({ ...ledger, imt: new ImtClient() });
  assert.equal(notes.length, 1, "the change note, from the seed alone");
  assert.deepEqual(key(use(new ContactChannelBook(), ledger, contactSalts(notes, []))), key(sent.channel));
  assert.equal(use(new ContactChannelBook(), ledger, contactSalts([], [])), null, "without the salt there is nothing to find it by");
  assert.equal(use(new ContactChannelBook(), ledger, contactSalts([{ ...notes[0], source: "contact_channel" }], [])), null, "a reference somebody else wrote is no salt");
});

test("The salt of a payment without change stays in this browser and in its backup, per network and wallet", () => {
  const ledger = pool();
  const sent = firstContact(ledger);
  sent.land();
  const salt = bytesToHex(sent.salt);
  const mine = { cluster: "devnet", walletId: "aa" };
  const store = memoryStorage();
  assert.equal(addContactSalts(store, mine, [salt, salt, "zz", null, 7]), true);
  assert.deepEqual(loadContactSalts(store, mine), [salt]);
  assert.deepEqual(loadContactSalts(store, { ...mine, cluster: "mainnet-beta" }), []);
  assert.deepEqual(loadContactSalts(store, { ...mine, walletId: "bb" }), []);

  const restored = memoryStorage();
  assert.equal(addContactSalts(restored, mine, JSON.parse(JSON.stringify(loadContactSalts(store, mine)))), true);
  assert.equal(addContactSalts(restored, mine, undefined), true, "a backup without salts");
  assert.deepEqual(key(use(new ContactChannelBook(), ledger, contactSalts([], loadContactSalts(restored, mine)))), key(sent.channel));

  assert.equal(addContactSalts({ getItem: () => null, setItem() { throw new Error("full"); } }, mine, [salt]), false);
  assert.equal(addContactSalts({ getItem: () => null, setItem() {} }, mine, [salt]), false, "a store that keeps nothing is found out by reading back");
});

test("A channel past the rotations a recipient looks at is left for a new first contact", () => {
  const ledger = pool();
  const first = firstContact(ledger);
  first.land();
  const channel = first.channel.clone();
  const landAt = (rotation) => {
    while (channel.rotEpoch < rotation) channel.rotate();
    pay(ledger, channel);
  };
  for (let at = 60; at < MAX_CHANNEL_ROTATIONS; at += 60) landAt(at);
  landAt(MAX_CHANNEL_ROTATIONS - 1);
  assert.equal(use(new ContactChannelBook(), ledger).rotEpoch, MAX_CHANNEL_ROTATIONS, "the last rotation a recipient looks at");
  landAt(MAX_CHANNEL_ROTATIONS);
  assert.equal(use(new ContactChannelBook(), ledger), null, "a payment on the next one would be found by nobody");
  const past = channel.clone();
  past.rotate();
  const book = new ContactChannelBook();
  book.saveChannel(past);
  assert.equal(use(book, ledger), null, "also when it was saved");

  const second = firstContact(ledger);
  second.land();
  assert.deepEqual(key(use(book, ledger)), key(second.channel), "and the new channel is used from then on");
});

test("A channel with a gap the recipient does not search across is left for a new first contact", () => {
  for (const [first, second, reachable] of [[64, 128, true], [65, 66, false], [64, 129, false]]) {
    const ledger = pool();
    const opened = firstContact(ledger);
    opened.land();
    const channel = opened.channel.clone();
    let paid = 1;
    for (const rotation of [first, second]) {
      while (channel.rotEpoch < rotation) channel.rotate();
      pay(ledger, channel);
      paid++;
    }
    const seen = () => recipient.recoverFromLedger({ ...ledger, imt: new ImtClient() }).notes.length;
    assert.equal(seen() === paid, reachable, `${first}, ${second}: what the recipient finds with the defaults`);
    const next = use(new ContactChannelBook(), ledger);
    assert.equal(next?.rotEpoch ?? null, reachable ? second + 1 : null);
    if (next) {
      pay(ledger, next);
      assert.equal(seen(), paid + 1);
    }
  }
});

test("The fee preview counts what the payment will do, also for an address that has to be looked up", () => {
  const ledger = pool();
  const solana = generateEd25519Signer().signer.publicKey;
  const short = encodeCompactAddress(digestToBytes(recipient.ownerPk), pubkeyBytes(solana));
  const full = encodeFullAddress(digestToBytes(recipient.ownerPk), recipient.xwingPk);
  const keys = { ownerPk: recipient.ownerPk, xwingPk: recipient.xwingPk };
  const book = new ContactChannelBook();
  const count = (address, resolved = null, over = {}) =>
    firstContactMails({ recipient: address, resolved: resolved && { recipient: resolved, ...keys }, book, wallet: sender, ledger, scope, salts: () => ledger.salts, ...over });

  const first = firstContact(ledger);
  assert.equal(count(full), 1);
  assert.equal(count(solana, solana), 1);
  first.land();
  assert.equal(count(full), 0);
  for (const address of [solana, short]) {
    assert.equal(count(address), 1, "before the lookup nothing is known about a channel");
    // The payment looked the recipient up and asked for a new look at the fee. The preview now agrees with it, so
    // the next click goes through instead of asking again and again.
    assert.equal(count(address, address), 0);
    assert.equal(count(address, "somebody else"), 1);
  }
  // A saved contact whose channel this pool does not hold is a first contact again.
  book.saveChannel(first.channel, { address: short });
  assert.equal(count(short), 0);
  assert.equal(count(short, short, { ledger: pool() }), 1);
  assert.equal(count(short, short, { wallet: null }), 0, "without a wallet the saved contact decides");

  const src = readSource("components/DemoExperience.tsx");
  assert.match(src, /setResolvedRecipient\(\{ recipient: rawRecip, ownerPk: keys\.ownerPk, xwingPk: keys\.xwingPk \}\);/);
  assert.match(src, /recipient, resolved: resolvedRecipient, book: contactBook/);
});

test("A contact is added to the ones that are there, and a backup never sets one back", () => {
  const store = memoryStorage();
  const contactOf = (byte, over = {}) => ({ peerOwnerPkHex: byte.repeat(32), chKeyHex: "cc".repeat(32), rotEpoch: 0, createdAtMs: 1, lastUsedAtMs: 1, ...over });
  assert.ok(addContact(store, "devnet", contactOf("aa", { label: "Alice" })));
  assert.ok(addContact(store, "devnet", contactOf("bb")));
  assert.ok(addContact(store, "devnet", contactOf("aa", { rotEpoch: 4, createdAtMs: 9 })));
  const saved = () => loadContacts(store, "devnet").toJSON().map((c) => [c.peerOwnerPkHex.slice(0, 2), c.rotEpoch, c.label]).sort();
  assert.deepEqual(saved(), [["aa", 4, "Alice"], ["bb", 0, undefined]], "the name the user gave stays");
  assert.ok(restoreContacts(store, "devnet", [contactOf("aa", { rotEpoch: 1 }), contactOf("dd", { rotEpoch: 2 }), { peerOwnerPkHex: "x" }, null]));
  assert.deepEqual(saved(), [["aa", 4, "Alice"], ["bb", 0, undefined], ["dd", 2, undefined]]);
  assert.deepEqual(loadContacts(store, "mainnet-beta").toJSON(), []);
});

test("The salt of a first contact is kept by its change note, or stored with the payment", () => {
  const wallet = readSource("components/DemoExperience.tsx");
  assert.match(wallet, /sealSelfBackupRandom\(wallet\.selfBackupKey, wallet\.ownerPk, chgAmt, activeAsset\.assetId, contactSalt\)/);
  assert.match(wallet, /kind: "contact", contact, \.\.\.\(contactSalt && !hasChg \? \{ saltHex: bytesToHex\(contactSalt\) \} : \{\}\)/);
});
