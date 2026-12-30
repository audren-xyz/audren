import type { AssetIdKb, RecoveredNote } from "@audren-xyz/sdk";
import type { ListStore } from "./stored-list";

/** Id of the notice about payments that arrived. */
export const RECEIVED_NOTICE_ID = "received";

/** Where in the pool the user has read about everything that arrived before. One number per wallet and network. */
export const receivedKey = (cluster: string): string => `audren_received_read:${cluster}`;

export function loadReceivedRead(store: ListStore, cluster: string): number | null {
  const raw = store.getItem(receivedKey(cluster));
  return raw !== null && /^\d{1,15}$/.test(raw) ? Number(raw) : null;
}

/** Notes that the user has read about everything before `nextSeq`. Never goes back: another tab may be further. False when this browser cannot store it. */
export function markReceivedRead(store: ListStore, cluster: string, nextSeq: number): boolean {
  if ((loadReceivedRead(store, cluster) ?? -1) >= nextSeq) return true;
  try {
    store.setItem(receivedKey(cluster), String(nextSeq));
    return true;
  } catch {
    return false;
  }
}

/** Forgets that position. It says nothing about a pool that was created again with a shorter history. */
export const forgetReceivedRead = (store: ListStore, cluster: string): void => store.removeItem(receivedKey(cluster));

/** What arrived at an address of this wallet since `read`. Change, claimed links and swaps come back from other sources. */
export const receivedSince = <T extends Pick<RecoveredNote, "globalPos" | "source" | "amount">>(notes: readonly T[], read: number | null): T[] =>
  read === null ? [] : notes.filter((n) => n.globalPos >= read && n.amount > 0n && (n.source === "xwing" || n.source === "contact_channel"));

/**
 * What the user has not read about in a complete read of the Vault up to `nextSeq`. Without anything, all of it counts as
 * read, and so does what was there before this browser first looked. Returns the position the news starts at.
 */
export function reviewReceived(store: ListStore, cluster: string, notes: Parameters<typeof receivedSince>[0], nextSeq: number): number | null {
  if (receivedSince(notes, loadReceivedRead(store, cluster)).length === 0) markReceivedRead(store, cluster, nextSeq);
  return loadReceivedRead(store, cluster);
}

/** `amountOf` is null for a token the wallet could not read. */
export function receivedText(notes: readonly Pick<RecoveredNote, "assetId" | "amount">[], amountOf: (assetId: AssetIdKb, amount: bigint) => string | null): string {
  const sums = new Map<string, { assetId: AssetIdKb; amount: bigint }>();
  for (const { assetId, amount } of notes) {
    const key = assetId.join(":");
    sums.set(key, { assetId, amount: (sums.get(key)?.amount ?? 0n) + amount });
  }
  const parts = [...sums.values()].map((s) => amountOf(s.assetId, s.amount) ?? "a token that could not be confirmed");
  return `You received ${notes.length === 1 ? "" : `${notes.length} payments: `}${parts.join(", ")}.`;
}
