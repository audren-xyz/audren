/** Derives a Spending Card's 1,024 one-time keys off the main thread, so that opening or checking a Card never blocks the page. */

import { deriveCardMeta, type CardIdentity } from "@/lib/card-keys";

type CardTreeRequest = CardIdentity & { id: number; masterSeed: Uint8Array };

self.onmessage = (ev: MessageEvent<CardTreeRequest>) => {
  const { id, masterSeed, cardNumber, terms } = ev.data;
  const reply = (message: unknown) => (self as unknown as Worker).postMessage(message);
  try {
    reply({ id, ok: true, meta: deriveCardMeta({ masterSeed, cardNumber, terms }) });
  } catch (err) {
    reply({ id, ok: false, error: err instanceof Error ? err.message : String(err) });
  } finally {
    masterSeed.fill(0);
  }
};
