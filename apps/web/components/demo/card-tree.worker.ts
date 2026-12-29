/**
 * Derives a Spending Card's 1,024 one-time keys off the main thread, so that creating a Card, looking for a free
 * number and the first ownership check never block the page.
 */

import { deriveCardMeta } from "@/lib/card-keys";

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
    const meta = deriveCardMeta({ ...msg, masterSeed32: seed, inactivitySlots: BigInt(msg.inactivitySlots) });
    (self as unknown as Worker).postMessage({ id: msg.id, ok: true, ...meta });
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
