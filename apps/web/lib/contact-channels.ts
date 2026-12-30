import {
  ContactChannelBook,
  INV_REF_LEN,
  bytesToHex,
  decodeFullAddress,
  digestFromBytes,
  digestToBytes,
  hexToBytes,
  recoverOutgoingContactChannel,
  type AudrenLedgerState,
  type AudrenWallet,
  type ContactChannel,
  type DigestKb,
  type RecoveredNote,
  type SavedContactChannel,
} from "@audren-xyz/sdk";
import { readStoredList, writeStoredList, type ListStore } from "./stored-list";

/**
 * A first contact is sealed with a random salt, and the wallet needs that salt to find the channel again. It is kept in
 * the change note of the payment, where the seed finds it. A payment without change has no such note, so this browser
 * keeps its salt, and a backup file carries it.
 */
interface ContactScope {
  cluster: string;
  /** The sending wallet's owner key, hex. */
  walletId: string;
}

const CONTACT_SALTS_KEY = "audren_contact_salts_v2:";
const MAX_CONTACT_SALTS = 1_000;
const SALT_HEX = new RegExp(`^[0-9a-f]{${2 * INV_REF_LEN}}$`);

export const contactSaltsKey = (scope: ContactScope): string => `${CONTACT_SALTS_KEY}${scope.cluster}:${scope.walletId}`;
export const isContactSalt = (value: unknown): value is string => typeof value === "string" && SALT_HEX.test(value);

/** The salts this browser keeps for a wallet on one network, hex. */
export const loadContactSalts = (store: ListStore, scope: ContactScope): string[] =>
  readStoredList(store, contactSaltsKey(scope), isContactSalt).items;

/** Adds salts to the ones already there. Returns whether all of them are stored. */
export function addContactSalts(store: ListStore, scope: ContactScope, incoming: unknown): boolean {
  const valid = Array.isArray(incoming) ? incoming.filter(isContactSalt) : [];
  if (valid.length === 0) return true;
  const all = [...new Set([...loadContactSalts(store, scope), ...valid])].slice(-MAX_CONTACT_SALTS);
  return writeStoredList(store, contactSaltsKey(scope), isContactSalt, all);
}

export const contactsKey = (cluster: string): string => `audren_contacts:${cluster}`;
const KEY_HEX = /^[0-9a-f]{64}$/i;

export function isSavedContact(value: unknown): value is SavedContactChannel {
  const c = value as SavedContactChannel | null;
  return Boolean(c && typeof c === "object" && KEY_HEX.test(c.peerOwnerPkHex) && KEY_HEX.test(c.chKeyHex) && Number.isSafeInteger(c.rotEpoch));
}

/** The contacts this browser keeps for one network. `store` holds the records of one wallet. */
export const loadContacts = (store: ListStore, cluster: string): ContactChannelBook =>
  new ContactChannelBook(readStoredList(store, contactsKey(cluster), isSavedContact).items);

export const saveContacts = (store: ListStore, cluster: string, book: ContactChannelBook): boolean =>
  writeStoredList(store, contactsKey(cluster), isSavedContact, book.toJSON());

/** Adds a contact to the ones already there, or replaces its channel. Returns whether it is stored. */
export function addContact(store: ListStore, cluster: string, contact: SavedContactChannel): boolean {
  const others = loadContacts(store, cluster).toJSON();
  const known = others.find((c) => c.peerOwnerPkHex === contact.peerOwnerPkHex);
  const next = { ...known, ...contact, label: contact.label ?? known?.label, createdAtMs: known?.createdAtMs ?? contact.createdAtMs };
  return saveContacts(store, cluster, new ContactChannelBook([...others.filter((c) => c !== known), next]));
}

/** Adds the contacts of a backup. One this browser already has stays as it is: it may be further along. */
export function restoreContacts(store: ListStore, cluster: string, backup: readonly unknown[]): boolean {
  const known = loadContacts(store, cluster).toJSON();
  const added = backup.filter(isSavedContact).filter((b) => !known.some((c) => c.peerOwnerPkHex === b.peerOwnerPkHex));
  return added.length === 0 || saveContacts(store, cluster, new ContactChannelBook([...known, ...added]));
}

/** Every salt this wallet may have opened a channel with: those in its own change notes, and those kept by this browser. */
export function contactSalts(notes: readonly Pick<RecoveredNote, "source" | "invRef">[], kept: readonly string[]): Uint8Array[] {
  return [...notes.filter((n) => n.source === "self_backup").map((n) => n.invRef), ...kept.map((s) => hexToBytes(s))];
}

/**
 * The channel a payment to this recipient can use, or `null` when it has to be a first contact. The
 * recipient learns a channel's key from the first message sent on it, and looks for payments only a
 * limited number of rotations past the last one that arrived. So a channel is used only when this pool
 * holds its first message, and a saved one only when it is no further along than the pool shows:
 * a payment on any other could be read by nobody. A channel the recipient can no longer follow (see the SDK's
 * `recipientCanFollow`) is left as well, and the payment opens a new one.
 */
export function usableChannel(p: {
  book: ContactChannelBook;
  wallet: AudrenWallet;
  recipientOwnerPk: DigestKb;
  recipientXwingPk: Uint8Array;
  ledger: AudrenLedgerState;
  scope: { cluster: string; programId: string; epoch: number };
  /** `contactSalts` of the paying wallet. */
  salts: readonly Uint8Array[];
}): ContactChannel | null {
  const recipientId = bytesToHex(digestToBytes(p.recipientOwnerPk));
  const found = recoverOutgoingContactChannel(p.wallet.masterSeed, p.recipientOwnerPk, p.recipientXwingPk, p.ledger, {
    ...p.scope,
    salts: p.salts,
    newestOnly: true,
  });
  return found?.recipientCanFollow ? furthestUsable(found, p.book.getChannel(recipientId)) : null;
}

/** The saved channel when it is the one the pool shows and no further along, else the one recovered from the pool. */
function furthestUsable(found: { channel: ContactChannel; baseChannel: ContactChannel }, saved: ContactChannel | null | undefined): ContactChannel {
  if (!saved || saved.rotEpoch > found.channel.rotEpoch) return found.channel;
  const base = found.baseChannel.clone();
  while (base.rotEpoch < saved.rotEpoch) base.rotate();
  return bytesToHex(base.exportChannelKey()) === bytesToHex(saved.exportChannelKey()) ? saved : found.channel;
}

/** The keys a lookup of this recipient returned, once the payment to them was allowed. */
export interface ResolvedRecipient {
  /** What the user typed. */
  recipient: string;
  ownerPk: DigestKb;
  xwingPk: Uint8Array;
}

/**
 * How many first-contact mails a payment to this recipient carries: none on an encrypted channel, else one. A fee
 * preview needs this before the payment is made. Looking for the channel needs the recipient's keys. A full address
 * holds them. For a short or Solana address they come from a lookup that names the recipient to the RPC provider, so
 * it happens once, when the payment is submitted. From then on `resolved` holds them, and the preview counts exactly
 * what the payment does. Until then a saved contact is taken to have a channel.
 */
export function firstContactMails(p: {
  recipient: string;
  resolved: ResolvedRecipient | null;
  book: ContactChannelBook;
  wallet: AudrenWallet | null;
  ledger: AudrenLedgerState | null;
  scope: { cluster: string; programId: string; epoch: number };
  salts: () => readonly Uint8Array[];
}): 0 | 1 {
  const full = decodeFullAddress(p.recipient);
  const typedPk = full ? digestFromBytes(full.spendPk) : null;
  const keys = full && typedPk ? { ownerPk: typedPk, xwingPk: full.xwingPk } : p.resolved?.recipient === p.recipient ? p.resolved : null;
  if (keys && p.wallet && p.ledger) {
    const { book, wallet, ledger, scope } = p;
    return usableChannel({ book, wallet, recipientOwnerPk: keys.ownerPk, recipientXwingPk: keys.xwingPk, ledger, scope, salts: p.salts() }) ? 0 : 1;
  }
  if (full && p.book.getChannel(bytesToHex(full.spendPk))) return 0;
  return p.book.list().some((ch) => ch.address === p.recipient) ? 0 : 1;
}
