import { ASSET_KIND, CARD_TOMBSTONE_SIZE, base58Encode, pubkeyBytes, type SolanaRpcClient } from "@audren-xyz/sdk";
import type { CardIdentity } from "./card-keys";
import { isValidBase58Pubkey } from "./gateway-settings";
import { readStoredList, writeStoredList, type ListStore } from "./stored-list";

/**
 * The seed finds an open Card through the hint in its account. A closed one keeps no hint, and SOL that reaches it later
 * can only be brought back by who still knows its number and terms. So the wallet writes down every Card it had.
 */
export interface KnownCard extends CardIdentity {
  address: string;
}

export interface ClosedCardSol {
  card: KnownCard;
  lamports: bigint;
}

interface CardScope {
  cluster: "mainnet-beta" | "devnet";
  programId: string;
}

/** Returning less than this costs about as much in network fees as it brings back. */
const MIN_RETURN_LAMPORTS = 10_000n;

export const knownCardsKey = (cluster: string): string => `known_cards:${cluster}`;
const isUint = (value: unknown): value is string => typeof value === "string" && /^\d{1,20}$/.test(value);
const isAddress = (value: unknown): value is string => typeof value === "string" && isValidBase58Pubkey(value);

/** The Cards in a stored or restored list; entries that are not Cards are left out. */
function readCards(raw: unknown, scope: CardScope): KnownCard[] {
  if (!Array.isArray(raw)) return [];
  return raw.flatMap((entry) => {
    const { number, address, assetKind, mint, reclaimDest, inactivitySlots } = (entry ?? {}) as Record<string, unknown>;
    if (!isUint(number) || !isUint(inactivitySlots) || !isAddress(address) || !isAddress(mint) || !isAddress(reclaimDest)) return [];
    const kind = Object.values(ASSET_KIND).find((k) => k === assetKind);
    if (kind === undefined) return [];
    return [{
      cardNumber: BigInt(number),
      terms: { ...scope, assetKind: kind, mintKey: mint, reclaimDest, inactivitySlots: BigInt(inactivitySlots) },
      address,
    }];
  });
}

/** The list as it is stored and as a backup carries it. */
export function exportKnownCards(cards: readonly KnownCard[]): Record<string, unknown>[] {
  return cards.map(({ cardNumber, terms, address }) => ({
    number: cardNumber.toString(),
    address,
    assetKind: terms.assetKind,
    mint: base58Encode(pubkeyBytes(terms.mintKey)),
    reclaimDest: base58Encode(pubkeyBytes(terms.reclaimDest)),
    inactivitySlots: terms.inactivitySlots.toString(),
  }));
}

/** Whether a stored entry is a Card. The terms it is read with do not matter for that. */
export const isKnownCardEntry = (value: unknown): value is Record<string, unknown> =>
  readCards([value], { cluster: "mainnet-beta", programId: "" }).length === 1;

export const loadKnownCards = (store: ListStore | null, scope: CardScope): KnownCard[] =>
  store ? readCards(readStoredList(store, knownCardsKey(scope.cluster), isKnownCardEntry).items, scope) : [];

/** Adds Cards to the list. `stored` is false when this browser did not keep them. */
export function rememberCards(store: ListStore | null, scope: CardScope, cards: readonly KnownCard[]): { cards: KnownCard[]; stored: boolean } {
  const known = loadKnownCards(store, scope);
  const added = cards.filter((c) => !known.some((k) => k.address === c.address));
  if (added.length === 0) return { cards: known, stored: true };
  const all = [...known, ...added];
  return { cards: all, stored: store !== null && writeStoredList(store, knownCardsKey(scope.cluster), isKnownCardEntry, exportKnownCards(all)) };
}

/** Adds the Cards of a backup to the list. Returns whether this browser kept them. */
export const restoreKnownCards = (store: ListStore | null, scope: CardScope, raw: unknown): boolean =>
  rememberCards(store, scope, readCards(raw, scope)).stored;

/** Which of these Cards are closed and hold SOL that can be brought back. */
export async function solOnClosedCards(
  rpc: Pick<SolanaRpcClient, "getMultipleAccountsRich" | "getMinimumBalanceForRentExemption">,
  programId: string,
  cards: readonly KnownCard[],
): Promise<ClosedCardSol[]> {
  if (cards.length === 0) return [];
  const [accounts, kept] = await Promise.all([
    rpc.getMultipleAccountsRich(cards.map((c) => c.address)),
    rpc.getMinimumBalanceForRentExemption(CARD_TOMBSTONE_SIZE),
  ]);
  return cards.flatMap((card, i) => {
    const account = accounts[i];
    if (!account || account.owner !== programId || account.data.length !== CARD_TOMBSTONE_SIZE) return [];
    const lamports = account.lamports - kept;
    return lamports >= MIN_RETURN_LAMPORTS ? [{ card, lamports }] : [];
  });
}
