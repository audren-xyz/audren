import assert from "node:assert/strict";
import test from "node:test";
import { AudrenWallet, CH_DIR_INIT_TO_RESP, ContactChannelBook, MEMO_FLAG, deriveNativeSolAssetId, sendStealthXwingSeedRecoverable } from "@audren-xyz/sdk";
import { loadLib } from "./helpers/load-lib.mjs";

const { usableChannel } = await loadLib("contact-channels");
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
