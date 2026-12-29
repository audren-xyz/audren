import {
  ContactChannel,
  bytesToHex,
  decodeCompactAddress,
  decodeFullAddress,
  digestEqual,
  digestFromBytes,
  digestToBytes,
  hexToBytes,
  recoverOutgoingContactChannel,
  sha256Slices,
  type AudrenLedgerState,
  type AudrenWallet,
  type ContactChannelBook,
  type DigestKb,
} from "@audren-xyz/sdk";

/**
 * A first contact sealed with fresh randomness (see `channel-floor.ts`). The seed cannot find it again, so
 * the wallet keeps what it needs to use the channel once the payment is on chain: the note that opened it
 * and the channel key.
 */
export interface FreshFirstContact {
  /** The recipient's owner key, hex. */
  recipientId: string;
  /** Hash of the encryption key the first message was sealed to. */
  xwingHash: string;
  /** Commitment of the note that carried the first message. */
  cm: string;
  chKeyHex: string;
}

interface RecordStore {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

interface ContactScope {
  cluster: string;
  /** The sending wallet's owner key, hex. */
  walletId: string;
}

const FRESH_CONTACTS_KEY = "audren_fresh_first_contacts_v1:";
const MAX_FRESH_CONTACTS = 1_000;
const HEX32 = /^[0-9a-f]{64}$/;

const recordKey = (scope: ContactScope) => `${FRESH_CONTACTS_KEY}${scope.cluster}:${scope.walletId}`;

export function xwingKeyHash(xwingPk: Uint8Array): string {
  return bytesToHex(sha256Slices(new TextEncoder().encode("AUDR-WEB-XWING-KEY|"), xwingPk));
}

function isFreshContact(v: unknown): v is FreshFirstContact {
  if (!v || typeof v !== "object") return false;
  const c = v as Record<string, unknown>;
  return [c.recipientId, c.xwingHash, c.cm, c.chKeyHex].every((x) => typeof x === "string" && HEX32.test(x));
}

/** The wallet's recorded first contacts on one network; entries that are not readable are left out. */
export function loadFreshContacts(store: RecordStore, scope: ContactScope): FreshFirstContact[] {
  try {
    const raw: unknown = JSON.parse(store.getItem(recordKey(scope)) ?? "[]");
    return Array.isArray(raw) ? raw.filter(isFreshContact) : [];
  } catch {
    return [];
  }
}

/** Adds first contacts to the wallet's record, keeping the ones already there. Returns whether they are stored. */
export function addFreshContacts(store: RecordStore, scope: ContactScope, incoming: unknown): boolean {
  const valid = Array.isArray(incoming) ? incoming.filter(isFreshContact) : [];
  if (valid.length === 0) return true;
  const known = loadFreshContacts(store, scope);
  const seen = new Set(known.map((c) => c.cm));
  const next = [...known, ...valid.filter((c) => !seen.has(c.cm) && seen.add(c.cm))]
    .slice(-MAX_FRESH_CONTACTS)
    .map(({ recipientId, xwingHash, cm, chKeyHex }) => ({ recipientId, xwingHash, cm, chKeyHex }));
  const serialized = JSON.stringify(next);
  try {
    store.setItem(recordKey(scope), serialized);
    return store.getItem(recordKey(scope)) === serialized;
  } catch {
    return false;
  }
}

/**
 * What to add to a confirmed payment when this browser did not store its contact. `channelKept` says whether the
 * encrypted channel can be found again after a reload: from the seed, or from the stored record of a first contact
 * that was sealed with fresh randomness. The payment itself does not depend on it.
 */
export function contactNotSavedNote(p: { contactSaved: boolean; channelKept: boolean }): string {
  if (!p.channelKept) {
    return " This browser could not store the encrypted channel to this recipient, and your seed cannot restore it. The payment is complete and your funds are safe. After a reload the next payment to them is a first contact again, which can cost a higher fee.";
  }
  return p.contactSaved ? "" : " This browser could not store this contact. The payment is complete, and the wallet finds the encrypted channel again.";
}

/** The record of a first contact that was just sealed with fresh randomness. */
export function freshContactOf(sealed: { cm: DigestKb; channel: ContactChannel }, xwingPk: Uint8Array): FreshFirstContact {
  return {
    recipientId: bytesToHex(digestToBytes(sealed.channel.peerOwnerPk)),
    xwingHash: xwingKeyHash(xwingPk),
    cm: bytesToHex(digestToBytes(sealed.cm)),
    chKeyHex: bytesToHex(sealed.channel.exportChannelKey()),
  };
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
  /** First contacts sealed with fresh randomness, which the seed cannot recover. */
  freshContacts?: readonly FreshFirstContact[];
}): ContactChannel | null {
  const recipientId = bytesToHex(digestToBytes(p.recipientOwnerPk));
  const found = recoverOutgoingContactChannel(p.wallet.masterSeed, p.recipientOwnerPk, p.recipientXwingPk, p.ledger, { ...p.scope, newestOnly: true });
  return found?.recipientCanFollow ? furthestUsable(found, p.book.getChannel(recipientId)) : freshChannel(p, recipientId);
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
  freshContacts: () => readonly FreshFirstContact[];
}): 0 | 1 {
  const full = decodeFullAddress(p.recipient);
  const typedPk = full ? digestFromBytes(full.spendPk) : null;
  const keys = full && typedPk ? { ownerPk: typedPk, xwingPk: full.xwingPk } : p.resolved?.recipient === p.recipient ? p.resolved : null;
  if (keys && p.wallet && p.ledger) {
    const { book, wallet, ledger, scope } = p;
    return usableChannel({ book, wallet, recipientOwnerPk: keys.ownerPk, recipientXwingPk: keys.xwingPk, ledger, scope, freshContacts: p.freshContacts() }) ? 0 : 1;
  }
  const spendPk = full?.spendPk ?? decodeCompactAddress(p.recipient)?.spendPk;
  if (spendPk && p.book.getChannel(bytesToHex(spendPk))) return 0;
  return p.book.list().some((ch) => ch.address === p.recipient) ? 0 : 1;
}

function freshChannel(
  p: { recipientOwnerPk: DigestKb; recipientXwingPk: Uint8Array; ledger: AudrenLedgerState; freshContacts?: readonly FreshFirstContact[] },
  recipientId: string,
): ContactChannel | null {
  const xwingHash = xwingKeyHash(p.recipientXwingPk);
  const mine = (p.freshContacts ?? []).filter((c) => c.recipientId === recipientId && c.xwingHash === xwingHash);
  for (const c of mine.reverse()) {
    const cm = digestFromBytes(hexToBytes(c.cm));
    // A note's commitment is on chain only when the transaction that carried its first message landed.
    if (cm && p.ledger.leaves.some((leaf) => digestEqual(leaf, cm))) return new ContactChannel(p.recipientOwnerPk, hexToBytes(c.chKeyHex));
  }
  return null;
}
