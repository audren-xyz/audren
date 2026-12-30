import {
  ASSET_KIND,
  PqSpendingCard,
  base58Encode,
  bytesEqual,
  cardAtaPda,
  clusterId,
  pubkeyBytes,
  type CardTerms,
  type ParsedCardAccount,
} from "@audren-xyz/sdk";

/** Which Card of a wallet: its random number and what it was opened with. Its keys and its address follow from these. */
export interface CardIdentity {
  cardNumber: bigint;
  terms: CardTerms;
}

/** What `ixInitSpendingCard` takes, and where the Card is. */
export interface DerivedCardMeta {
  terms: CardTerms;
  cardId: Uint8Array;
  root: Uint8Array;
  recoveryRoot: Uint8Array;
  hint: Uint8Array;
  configHash: Uint8Array;
  /** The Card's address, and the account that holds its tokens. */
  cPda: string;
  cAta: string;
  deriveMs: number;
}

/**
 * Derives a Card's public keys and address from the seed. It builds 1,024 one-time keys, so the page runs it in
 * `card-tree.worker.ts` and falls back to calling it directly.
 */
export function deriveCardMeta(p: CardIdentity & { masterSeed: Uint8Array }): DerivedCardMeta {
  const t0 = performance.now();
  const card = PqSpendingCard.fromSeed(p);
  return {
    terms: card.terms,
    cardId: card.cardId,
    root: card.root,
    recoveryRoot: card.recoveryRoot,
    hint: card.hint,
    configHash: card.configHash,
    cPda: card.address,
    cAta: cardAtaPda(card.terms.programId!, card.address).address,
    deriveMs: performance.now() - t0,
  };
}

/**
 * Whether the account at a Card's address is the Card the seed gives. Anyone can open an account that carries a public
 * Card id with keys of their own, and an RPC may answer anything.
 */
export function describesCard(onChain: ParsedCardAccount, own: DerivedCardMeta): boolean {
  return (
    bytesEqual(onChain.cardId, own.cardId) &&
    bytesEqual(onChain.wotsRoot, own.root) &&
    bytesEqual(onChain.recoveryRoot, own.recoveryRoot) &&
    bytesEqual(onChain.configHash, own.configHash)
  );
}

/** One text per Card, for lookups and for comparing two of them. */
export function cardIdentityKey({ cardNumber, terms }: CardIdentity): string {
  return [
    cardNumber,
    terms.programId,
    base58Encode(clusterId(terms.cluster)),
    terms.assetKind,
    // The program stores no mint for a SOL Card.
    terms.assetKind === ASSET_KIND.NATIVE_SOL ? "" : base58Encode(pubkeyBytes(terms.mintKey)),
    base58Encode(pubkeyBytes(terms.reclaimDest)),
    terms.inactivitySlots,
  ].join("|");
}

/** What a person calls a Card: the last four digits of its number, which a wallet restored from the seed shows as well. */
export function cardName(cardNumber: bigint): string {
  return `Card ${(cardNumber % 10_000n).toString().padStart(4, "0")}`;
}

/**
 * The Card on the page: the one the person chose, else the first of their Cards that can pay, else the first of them.
 * Null means a new Card. `choice` stays valid while the listing does not show the Card yet, right after it was opened.
 */
export function shownCard<T extends CardIdentity>(p: {
  choice: CardIdentity | "new" | null;
  cards: readonly T[];
  canPay: (card: T) => boolean;
}): CardIdentity | null {
  if (p.choice === "new") return null;
  return p.choice ?? p.cards.find(p.canPay) ?? p.cards[0] ?? null;
}
