/**
 * Dedicated Web Worker for off-thread 1,024-leaf tweaked-SHA-256 WOTS+ Spending Card
 * derivation (`PqSpendingCard.fromPersistedState`) so fresh-card creation, nonce-candidate
 * scanning, and uncached ownership binding checks never block the UI thread.
 */

import {
  PqSpendingCard,
  cardAtaPda,
  cardPda,
  computeCardConfigHash,
  deriveCardId,
  deriveCardSeedsFromMaster,
  matchesDerivedCardId,
} from "@audren-xyz/sdk";

interface CardTreeRequest {
  id: number;
  masterSeed32: Uint8Array;
  effectiveCardNonce: number;
  assetKind: number;
  mintKey: Uint8Array;
  reclaimDest: string;
  inactivitySlots: string; // bigint decimal string for structured clone safety
  programId: string;
  expectedCardId?: Uint8Array;
}

self.onmessage = (ev: MessageEvent<CardTreeRequest>) => {
  const msg = ev.data;
  if (!msg || typeof msg.id !== "number") return;
  const seed = msg.masterSeed32 instanceof Uint8Array ? msg.masterSeed32 : new Uint8Array(msg.masterSeed32);
  try {
    const t0 = performance.now();
    const inactivitySlots = BigInt(msg.inactivitySlots);
    const { cardSeed, recoverySeed, nonce32 } = deriveCardSeedsFromMaster(seed, msg.effectiveCardNonce);
    const expectedCardId =
      msg.expectedCardId instanceof Uint8Array
        ? msg.expectedCardId
        : msg.expectedCardId
          ? new Uint8Array(msg.expectedCardId)
          : undefined;
    const cardId =
      expectedCardId !== undefined
        ? matchesDerivedCardId({
            cardSeed,
            recoverySeed,
            nonce32,
            assetKind: msg.assetKind,
            mintKey: msg.mintKey,
            reclaimDest: msg.reclaimDest,
            inactivitySlots,
            expectedCardId,
          })
        : deriveCardId({
            cardSeed,
            recoverySeed,
            nonce32,
            assetKind: msg.assetKind,
            mintKey: msg.mintKey,
            reclaimDest: msg.reclaimDest,
            inactivitySlots,
          });
    if (!cardId) {
      throw new Error("On-chain cardId does not match this wallet's derived Spending Card.");
    }
    const signer = PqSpendingCard.fromPersistedState(cardSeed, recoverySeed, cardId, 0);
    const configHash = computeCardConfigHash({
      assetKind: msg.assetKind,
      mintKey: msg.mintKey,
      wotsRoot: signer.root,
      recoveryRoot: signer.recoveryRoot,
      reclaimDest: msg.reclaimDest,
      inactivitySlots,
    });
    const cPda = cardPda(msg.programId, cardId, configHash).address;
    const cAta = cardAtaPda(msg.programId, cPda).address;
    const deriveMs = performance.now() - t0;
    cardSeed.fill(0);
    recoverySeed.fill(0);
    (self as unknown as Worker).postMessage({
      id: msg.id,
      ok: true,
      cardId,
      wotsRoot: signer.root.slice(),
      recoveryRoot: signer.recoveryRoot.slice(),
      configHash,
      cPda,
      cAta,
      deriveMs,
    });
  } catch (err) {
    (self as unknown as Worker).postMessage({
      id: msg.id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  } finally {
    if (seed.byteLength > 0) seed.fill(0);
  }
};
