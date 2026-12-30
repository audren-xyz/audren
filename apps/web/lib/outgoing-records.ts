import type { DecryptedNote, PaymentReceiptEnvelope, RecoveredOutgoingContactChannel } from "@audren-xyz/sdk";
import { readStoredList, writeStoredList, type ListStore } from "./stored-list";

/** The parts of a saved outgoing payment that say where the record comes from. */
export interface OutgoingRecordOrigin {
  /** `sent:…` when this browser made the payment, `out-seed:…` when the seed found it on Solana. */
  id: string;
  receipt: PaymentReceiptEnvelope;
  recipientLabel?: string;
  createdAtMs: number;
  /** For a payment the wallet sent: what its confirmation rests on (`SpendConfirmation` in `lib/settlement.ts`). */
  confirmedBy?: "own_outputs" | "own_transaction" | "spent_note_only";
  /** Found by the seed among the repeat payments of a contact channel. Both sides hold the key of such a channel. */
  sharedChannel?: boolean;
}

/**
 * Whether the recipient could have made this payment instead of the user. After a first payment both sides know the
 * channel key, so a recipient can pay themselves in a way that a scan of the sender's seed cannot tell from a payment
 * the sender made. Only a payment this browser sent itself, or a first contact, is surely the user's.
 */
export function recipientCouldHaveMade(rec: OutgoingRecordOrigin): boolean {
  if (rec.id.startsWith("sent:") || rec.receipt.txSignature || rec.confirmedBy) return false;
  return rec.sharedChannel ?? true;
}

/**
 * The payments a scan of the user's seed found for one contact, in the order they landed, each with whether the
 * recipient could have made it. A contact can have several channels: a long one is replaced by a new first contact.
 */
export function outgoingFromScan(found: RecoveredOutgoingContactChannel): Array<{ globalPos: number; note: DecryptedNote; sharedChannel: boolean }> {
  return [found, ...found.earlierChannels]
    .flatMap((ch) => [
      { globalPos: ch.firstContactGlobalPos, note: ch.firstContactNote, sharedChannel: false },
      // The SDK says so in `createdBy`, which has no other value than "either_side".
      ...ch.repeatPayments.map(({ globalPos, note }) => ({ globalPos, note, sharedChannel: true })),
    ])
    .sort((a, b) => a.globalPos - b.globalPos);
}

/** What to add to the list of sent payments when the search stopped early for some contacts, else nothing. */
export function unfinishedScanNote(contactsCutShort: number): string {
  if (contactsCutShort === 0) return "";
  return ` This list may be incomplete: the search stopped early for ${contactsCutShort === 1 ? "one contact" : `${contactsCutShort} contacts`}, so newer payments to them can be missing here. The payments themselves are not affected.`;
}

/** Joins two records of one payment. A scan of the seed never replaces what the browser knew when it paid. */
export function mergeOutgoingRecord<T extends OutgoingRecordOrigin>(prev: T, next: T): T {
  return {
    ...prev,
    ...next,
    id: prev.id.startsWith("sent:") ? prev.id : next.id,
    recipientLabel: prev.recipientLabel ?? next.recipientLabel,
    createdAtMs: Math.min(prev.createdAtMs || next.createdAtMs, next.createdAtMs || prev.createdAtMs),
    receipt: {
      ...prev.receipt,
      ...next.receipt,
      txSignature: prev.receipt.txSignature ?? next.receipt.txSignature,
      invRefHex: prev.receipt.invRefHex ?? next.receipt.invRefHex,
    },
  };
}

/** Most payment records one browser keeps per network. */
export const MAX_OUTGOING_RECEIPTS = 200;

/**
 * One record per payment, newest first, and how many did not fit. The ones that go are those a scan of the seed finds
 * again, oldest first. What this browser recorded when it paid, such as the transaction, exists nowhere else.
 */
export function keepOutgoingRecords<T extends OutgoingRecordOrigin & { walletOwnerPkHex: string }>(records: readonly T[]): { kept: T[]; leftOut: number } {
  const byPayment = new Map<string, T>();
  for (const r of records) {
    const key = `${r.walletOwnerPkHex}:${r.receipt.epoch}:${r.receipt.globalPos}:${r.receipt.commitmentHex}`;
    const prev = byPayment.get(key);
    byPayment.set(key, prev ? mergeOutgoingRecord(prev, r) : r);
  }
  const own = (r: T) => Number(r.id.startsWith("sent:"));
  const kept = Array.from(byPayment.values())
    .sort((a, b) => own(b) - own(a) || b.receipt.epoch - a.receipt.epoch || b.receipt.globalPos - a.receipt.globalPos)
    .slice(0, MAX_OUTGOING_RECEIPTS)
    .sort((a, b) => b.createdAtMs - a.createdAtMs || b.receipt.globalPos - a.receipt.globalPos);
  return { kept, leftOut: byPayment.size - kept.length };
}

export interface SavedOutgoingReceiptRecord extends OutgoingRecordOrigin {
  walletOwnerPkHex: string;
  cluster: "mainnet-beta" | "devnet";
  symbol: string;
  decimals: number;
  direction: "sent" | "deposit";
}

export const outgoingReceiptsKey = (cluster: string): string => `audren_outgoing_receipts:${cluster}`;

export function isOutgoingReceipt(value: unknown): value is SavedOutgoingReceiptRecord {
  const r = value as SavedOutgoingReceiptRecord | null;
  return Boolean(r && typeof r === "object" && typeof r.id === "string" && typeof r.walletOwnerPkHex === "string" && typeof r.receipt?.commitmentHex === "string");
}

export function loadOutgoingReceipts(store: ListStore, cluster: string, walletOwnerPkHex?: string): SavedOutgoingReceiptRecord[] {
  const { items } = readStoredList(store, outgoingReceiptsKey(cluster), isOutgoingReceipt);
  return walletOwnerPkHex ? items.filter((r) => r.walletOwnerPkHex === walletOwnerPkHex) : items;
}

/** Stores the records of sent payments, as many as `keepOutgoingRecords` keeps. */
export function saveOutgoingReceipts(
  store: ListStore,
  cluster: string,
  records: readonly SavedOutgoingReceiptRecord[],
): { persisted: boolean; saved: SavedOutgoingReceiptRecord[]; leftOut: number } {
  const { kept, leftOut } = keepOutgoingRecords(records);
  return { persisted: writeStoredList(store, outgoingReceiptsKey(cluster), isOutgoingReceipt, kept), saved: kept, leftOut };
}
