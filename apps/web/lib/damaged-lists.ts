import { contactSaltsKey, contactsKey, isContactSalt, isSavedContact } from "./contact-channels";
import { isKnownCardEntry, knownCardsKey } from "./closed-cards";
import { isOutgoingReceipt, outgoingReceiptsKey } from "./outgoing-records";
import { NOTICE_NOT_STORED, RecordNotStoredError, damagedListId, recordLists, recordScope } from "./settlement";
import { hasUnseenDamage, markDamageSeen, type ListStore } from "./stored-list";
import { PENDING_DEFI_TICKETS_KEY, SAVED_BEARER_LINKS_KEY, isPendingDefiTicket, isSavedBearerLink } from "./withdrawal-plan";

interface WalletStores {
  cluster: string;
  walletId: string;
  /** Where unresolved payments and contact salts are kept, for all wallets. */
  shared: ListStore;
  /** The records of this wallet. */
  own: ListStore;
}

/** Every list a wallet keeps in the browser, and what to tell its owner when it is damaged. */
function walletLists({ cluster, walletId, shared, own }: WalletStores) {
  return [
    ...recordLists(recordScope(cluster, walletId)).map((list) => ({
      ...list,
      store: shared,
      text: "The record of your latest payments in this browser is damaged. If you sent one in the last 15 minutes, it can still go through: wait that long, then check your balance and the recipient before you pay again.",
    })),
    {
      key: SAVED_BEARER_LINKS_KEY,
      accept: isSavedBearerLink,
      store: own,
      text: "The list of your claim links in this browser is damaged, so some can be missing. Their funds are safe: the wallet finds the links of this seed again on Solana.",
    },
    {
      key: PENDING_DEFI_TICKETS_KEY,
      accept: isPendingDefiTicket,
      store: own,
      text: "The list of your open swaps in this browser is damaged. Their funds are safe: the wallet finds open swaps again on Solana.",
    },
    ...[
      { key: contactsKey(cluster), accept: isSavedContact, store: own },
      { key: contactSaltsKey({ cluster, walletId }), accept: isContactSalt, store: shared },
    ].map((list) => ({
      ...list,
      text: "The list of your contacts in this browser is damaged, so some can be missing. Your funds and past payments are not affected. The next payment to a missing contact can cost a higher fee.",
    })),
    {
      key: outgoingReceiptsKey(cluster),
      accept: isOutgoingReceipt,
      store: own,
      text: "The list of your sent payments in this browser is damaged, so some can be missing. The payments themselves are not affected. Permissions can find them again from your seed.",
    },
    {
      key: knownCardsKey(cluster),
      accept: isKnownCardEntry,
      store: own,
      text: "The list of your closed Cards in this browser is damaged, so some can be missing. Open Cards are not affected. To look for SOL on a missing closed Card, restore your latest backup file.",
    },
  ];
}

/** What to tell the user about damaged lists. The browser keeps a copy of each before anything replaces it. */
export function damagedListNotices(stores: WalletStores): Array<{ id: string; text: string }> {
  const seen = new Set<string>();
  return walletLists(stores)
    .filter((l) => hasUnseenDamage(l.store, l.key, l.accept) && !seen.has(l.text) && seen.add(l.text))
    .map((l) => ({ id: damagedListId(l.key), text: `${l.text} The browser keeps a copy of the damaged list.` }));
}

/** The user has read the notice `id`. Lists that share its text are done with it. Throws when this browser cannot store that. */
export function dismissDamagedList(stores: WalletStores, id: string): void {
  const lists = walletLists(stores);
  const text = lists.find((l) => damagedListId(l.key) === id)?.text;
  for (const l of lists) {
    if (l.text !== text || !hasUnseenDamage(l.store, l.key, l.accept)) continue;
    if (!markDamageSeen(l.store, l.key, l.accept)) throw new RecordNotStoredError(NOTICE_NOT_STORED);
  }
}
