import {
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
  type ContactChannelBook,
  type DigestKb,
  type RecoveredNote,
} from "@audren-xyz/sdk";

/**
 * A first contact is sealed with a random salt, and the wallet needs that salt to find the channel again. It is kept in
 * the change note of the payment, where the seed finds it. A payment without change has no such note, so this browser
 * keeps its salt, and a backup file carries it.
 */
interface RecordStore {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

interface ContactScope {
  cluster: string;
  /** The sending wallet's owner key, hex. */
  walletId: string;
}

const CONTACT_SALTS_KEY = "audren_contact_salts_v2:";
const MAX_CONTACT_SALTS = 1_000;
const SALT_HEX = new RegExp(`^[0-9a-f]{${2 * INV_REF_LEN}}$`);

const recordKey = (scope: ContactScope) => `${CONTACT_SALTS_KEY}${scope.cluster}:${scope.walletId}`;

/** The salts this browser keeps for a wallet on one network, hex; entries that are not salts are left out. */
export function loadContactSalts(store: RecordStore, scope: ContactScope): string[] {
  try {
    const raw: unknown = JSON.parse(store.getItem(recordKey(scope)) ?? "[]");
    return Array.isArray(raw) ? raw.filter((s): s is string => typeof s === "string" && SALT_HEX.test(s)) : [];
  } catch {
    return [];
  }
}

/** Adds salts to the ones already there. Returns whether all of them are stored. */
export function addContactSalts(store: RecordStore, scope: ContactScope, incoming: unknown): boolean {
  const valid = Array.isArray(incoming) ? incoming.filter((s): s is string => typeof s === "string" && SALT_HEX.test(s)) : [];
  if (valid.length === 0) return true;
  const serialized = JSON.stringify([...new Set([...loadContactSalts(store, scope), ...valid])].slice(-MAX_CONTACT_SALTS));
  try {
    store.setItem(recordKey(scope), serialized);
    return store.getItem(recordKey(scope)) === serialized;
  } catch {
    return false;
  }
}

/** Every salt this wallet may have opened a channel with: those in its own change notes, and those kept by this browser. */
export function contactSalts(notes: readonly Pick<RecoveredNote, "source" | "invRef">[], kept: readonly string[]): Uint8Array[] {
  return [...notes.filter((n) => n.source === "self_backup").map((n) => n.invRef), ...kept.map((s) => hexToBytes(s))];
}

/**
 * What to add to a confirmed payment when this browser did not store its contact. `channelKept` says whether the
 * encrypted channel can be found again after a reload: from the change note, or from the salt this browser stored. The
 * payment itself does not depend on it.
 */
export function contactNotSavedNote(p: { contactSaved: boolean; channelKept: boolean }): string {
  if (!p.channelKept) {
    return " This browser could not store the encrypted channel to this recipient, and your seed cannot restore it. The payment is complete and your funds are safe. After a reload the next payment to them is a first contact again, which can cost a higher fee.";
  }
  return p.contactSaved ? "" : " This browser could not store this contact. The payment is complete, and the wallet finds the encrypted channel again.";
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
