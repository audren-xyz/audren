import assert from "node:assert/strict";
import test from "node:test";
import { AudrenWallet, CH_DIR_INIT_TO_RESP, ContactChannelBook, ImtClient, MAX_CHANNEL_ROTATIONS, MEMO_FLAG, deriveNativeSolAssetId, encodeCompactAddress, encodeFullAddress, digestToBytes, generateEd25519Signer, pubkeyBytes, sendStealthXwingRandom, sendStealthXwingSeedRecoverable } from "@audren-xyz/sdk";
import { loadLib, memoryStorage, readSource } from "./helpers/load-lib.mjs";

const { addFreshContacts, contactNotSavedNote, firstContactMails, freshContactOf, loadFreshContacts, usableChannel } = await loadLib("contact-channels");
const [sender, recipient] = [1, 2].map((b) => AudrenWallet.fromSeed(new Uint8Array(32).fill(b)));
const scope = { cluster: "devnet", programId: "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt", epoch: 0 };
const SOL = deriveNativeSolAssetId();
const pool = () => ({ epoch: 0, leaves: [], mails: [], memos: [] });
const firstContact = (ledger, minChannelIndex = 0) => {
  const sent = sendStealthXwingSeedRecoverable(sender.masterSeed, recipient.ownerPk, recipient.xwingPk, 5n, SOL, ledger, { ...scope, minChannelIndex });
  return { ...sent, land() { ledger.mails.push({ globalPos: ledger.leaves.length, mail: sent.mail1166 }); ledger.leaves.push(sent.cm); } };
};
const pay = (ledger, channel) => {
  const sent = channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, 7n, SOL);
  ledger.memos.push({ globalPos: ledger.leaves.length, flags: MEMO_FLAG.CONTACT_CH, viewTag: sent.viewTag, payload: sent.memo55 });
  ledger.leaves.push(sent.cm);
};
const use = (book, ledger) => usableChannel({ book, wallet: sender, recipientOwnerPk: recipient.ownerPk, recipientXwingPk: recipient.xwingPk, ledger, scope });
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
  const second = firstContact(again, 1);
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

test("A first contact sealed with fresh randomness is used again once its note is on chain, also after a restore", () => {
  const sent = sendStealthXwingRandom(recipient.ownerPk, recipient.xwingPk, 5n, SOL);
  const record = freshContactOf(sent, recipient.xwingPk);
  const mine = { cluster: "devnet", walletId: "aa" };
  const store = memoryStorage();
  assert.equal(addFreshContacts(store, mine, [record, record, { ...record, cm: "zz" }, null]), true);
  assert.deepEqual(loadFreshContacts(store, mine), [record]);
  assert.deepEqual(loadFreshContacts(store, { ...mine, cluster: "mainnet-beta" }), [], "a channel belongs to one network");

  // What a backup carries is the same list, merged into whatever the browser already has.
  const restored = memoryStorage();
  assert.equal(addFreshContacts(restored, mine, JSON.parse(JSON.stringify(loadFreshContacts(store, mine)))), true);
  assert.equal(addFreshContacts(restored, mine, undefined), true, "an older backup has no such list");

  const ledger = pool();
  const use = (xwingPk = recipient.xwingPk) =>
    usableChannel({ book: new ContactChannelBook(), wallet: sender, recipientOwnerPk: recipient.ownerPk, recipientXwingPk: xwingPk, ledger, scope, freshContacts: loadFreshContacts(restored, mine) });
  assert.equal(use(), null, "the first message is not in this pool");
  ledger.mails.push({ globalPos: 0, mail: sent.mail1166 });
  ledger.leaves.push(sent.cm);
  assert.deepEqual(key(use()), key(sent.channel));
  assert.equal(use(sender.xwingPk), null, "the recipient changed their encryption key");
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

  const second = firstContact(ledger, 1);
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
    firstContactMails({ recipient: address, resolved: resolved && { recipient: resolved, ...keys }, book, wallet: sender, ledger, scope, freshContacts: () => [], ...over });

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
  book.saveChannel(first.channel);
  assert.equal(count(short), 0);
  assert.equal(count(short, short, { ledger: pool() }), 1);
  assert.equal(count(short, short, { wallet: null }), 0, "without a wallet the saved contact decides");

  const src = readSource("components/DemoExperience.tsx");
  assert.match(src, /setResolvedRecipient\(\{ recipient: rawRecip, \.\.\.entry\.keys \}\);/);
  assert.match(src, /recipient, resolved: resolvedRecipient, book: contactBook/);
});

test("An unsaved contact is said to come back from the seed only when it does", () => {
  const lost = contactNotSavedNote({ contactSaved: false, channelKept: false });
  assert.match(lost, /your seed cannot restore it\. The payment is complete and your funds are safe\. After a reload the next payment to them is a first contact again/);
  assert.equal(contactNotSavedNote({ contactSaved: true, channelKept: false }), lost, "the list of contacts does not bring the channel back");
  assert.match(contactNotSavedNote({ contactSaved: false, channelKept: true }), /payment is complete, and the wallet finds the encrypted channel again/);
  assert.equal(contactNotSavedNote({ contactSaved: true, channelKept: true }), "");
  const wallet = readSource("components/DemoExperience.tsx");
  assert.doesNotMatch(wallet, /recovers from seed/);
  // A first contact with fresh randomness depends on the record, and the wallet looks at whether it was stored.
  assert.match(wallet, /channelFromSeed = false;\s*channelRecorded = addFreshContacts\(/);
});
