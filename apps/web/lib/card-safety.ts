import { CARD_ACCOUNT_SIZE, parseCardState, type ParsedCardAccount } from "@audren-xyz/sdk";

/**
 * Slots between the first check of a Card load and the moment its proof gets its expiry: ledger sync, fee quote
 * and the wallet's own work.
 */
export const CARD_LOAD_PREPARATION_SLOTS = 300n;

/**
 * The Card a private load goes to, or why it must not go there. `landsBySlot` is the last slot at which the load can
 * still land.
 *
 * Once a Card's inactivity timeout has passed, anyone may close it; only a payment moves the timeout, a load does
 * not. SOL that arrives at a closed Card can only go to the Card's public return account, not back into the Vault. A
 * token load to a closed Card fails and the note stays in the Vault, so the timeout matters for SOL only.
 */
export function cardForLoad(
  info: { owner: string; data: Uint8Array } | null,
  p: { programId: string; isNativeSol: boolean; landsBySlot: bigint },
): { card: ParsedCardAccount; refusal?: undefined } | { card: null; refusal: string } {
  const closed = "This Card is closed on Solana and cannot pay anymore. Your Vault balance is unchanged. Open a fresh Card and load that one.";
  if (!info || info.owner !== p.programId || info.data.length !== CARD_ACCOUNT_SIZE) return { card: null, refusal: closed };
  const card = parseCardState(info.data);
  if (card.tombstone) return { card: null, refusal: closed };
  if (!p.isNativeSol || card.inactivitySlots === 0n || card.reclaimAfterSlot > p.landsBySlot) return { card };
  return {
    card: null,
    refusal:
      "This Card has had no payment for so long that anyone may close it before this load arrives, and a closed Card cannot pay. Your Vault balance is unchanged. Reclaim the Card and open a fresh one, or make a payment from it first, then load it.",
  };
}
