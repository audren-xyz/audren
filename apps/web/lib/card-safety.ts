import { CARD_ACCOUNT_SIZE, CARD_TOMBSTONE_SIZE, base58Encode, parseCardState, type ParsedCardAccount } from "@audren-xyz/sdk";

/**
 * Slots between the first check of a Card load and the moment its proof gets its expiry: ledger sync, fee quote
 * and the wallet's own work.
 */
export const CARD_LOAD_PREPARATION_SLOTS = 300n;

type CardRead = { card: ParsedCardAccount; refusal?: undefined } | { card: null; refusal: string };

/** An open Card from its account, or why it cannot be used. A closed Card leaves a small account behind for good, so an answer without an account never means "closed". */
export function readOpenCard(info: { owner: string; data: Uint8Array } | null, programId: string): CardRead {
  if (info?.owner !== programId || (info.data.length !== CARD_ACCOUNT_SIZE && info.data.length !== CARD_TOMBSTONE_SIZE)) {
    return { card: null, refusal: "This Card could not be read from Solana. The funds on it are safe. Try again in a moment, or use another RPC." };
  }
  const card = parseCardState(info.data);
  return card.tombstone ? { card: null, refusal: "This Card is closed on Solana and cannot pay any more. Open a new Card and use that one." } : { card };
}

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
): CardRead {
  const { card, refusal } = readOpenCard(info, p.programId);
  if (!card) return { card, refusal: `${refusal} Your Vault balance is unchanged.` };
  if (!p.isNativeSol || card.inactivitySlots === 0n || card.reclaimAfterSlot > p.landsBySlot) return { card };
  return {
    card: null,
    refusal:
      "This Card has had no payment for so long that anyone may close it before this load arrives, and a closed Card cannot pay. Your Vault balance is unchanged. Reclaim the Card and open a fresh one, or make a payment from it first, then load it.",
  };
}

interface TokenAccountRead {
  owner: string;
  data: Uint8Array;
}

/** What a token Card holds, from its token account. An answer without that account is an error, never zero. */
export function tokenCardBalance(account: TokenAccountRead | null, card: { address: string; mint: string; tokenProgram: string }): bigint {
  const { data } = account ?? { data: new Uint8Array() };
  const belongs =
    account?.owner === card.tokenProgram &&
    data.length >= 72 &&
    base58Encode(data.subarray(0, 32)) === card.mint &&
    base58Encode(data.subarray(32, 64)) === card.address;
  if (!belongs) throw new Error("The balance of this Card could not be read from Solana, so it is not known. The funds on it are safe. Try again in a moment, or use another RPC.");
  return new DataView(data.buffer, data.byteOffset, data.byteLength).getBigUint64(64, true);
}
