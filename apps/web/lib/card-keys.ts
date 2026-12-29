import {
  PqSpendingCard,
  cardAtaPda,
  computeCardConfigHash,
  deriveCardId,
  deriveCardSeedsFromMaster,
  matchesDerivedCardId,
} from "@audren-xyz/sdk";

export interface CardTerms {
  programId: string;
  assetKind: number;
  mintKey: Uint8Array;
  reclaimDest: string;
  inactivitySlots: bigint;
}

export interface DerivedCardMeta {
  cardId: Uint8Array;
  wotsRoot: Uint8Array;
  recoveryRoot: Uint8Array;
  configHash: Uint8Array;
  cPda: string;
  cAta: string;
  deriveMs: number;
}

/**
 * Derives a Card's public keys and address from the seed. It builds 1,024 one-time keys, so the page runs it in
 * `card-tree.worker.ts` and falls back to calling it directly.
 */
export function deriveCardMeta(
  p: CardTerms & { masterSeed32: Uint8Array; effectiveCardNonce: number; expectedCardId?: Uint8Array },
): DerivedCardMeta {
  const t0 = performance.now();
  const { cardSeed, recoverySeed, nonce32 } = deriveCardSeedsFromMaster(p.masterSeed32, p.effectiveCardNonce);
  try {
    const terms = { cardSeed, recoverySeed, nonce32, ...p };
    const cardId = p.expectedCardId ? matchesDerivedCardId({ ...terms, expectedCardId: p.expectedCardId }) : deriveCardId(terms);
    if (!cardId) throw new Error("On-chain cardId does not match this wallet's derived Spending Card.");
    const signer = PqSpendingCard.fromPersistedState(cardSeed, recoverySeed, cardId, 0);
    const cPda = signer.bindToCard(p);
    return {
      cardId,
      wotsRoot: signer.root.slice(),
      recoveryRoot: signer.recoveryRoot.slice(),
      configHash: computeCardConfigHash({ ...p, wotsRoot: signer.root, recoveryRoot: signer.recoveryRoot }),
      cPda,
      cAta: cardAtaPda(p.programId, cPda).address,
      deriveMs: performance.now() - t0,
    };
  } finally {
    cardSeed.fill(0);
    recoverySeed.fill(0);
  }
}
