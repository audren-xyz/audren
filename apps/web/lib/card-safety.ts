import { CARD_ACCOUNT_SIZE, CARD_NUMBERS, clusterCardNonceOffset, parseCardState, type ParsedCardAccount } from "@audren-xyz/sdk";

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
 * not. SOL that arrives at a closed Card cannot be moved by anyone. A token load to a closed Card fails and the
 * note stays in the Vault, so the timeout matters for SOL only.
 */
export function cardForLoad(
  info: { owner: string; data: Uint8Array } | null,
  p: { programId: string; isNativeSol: boolean; landsBySlot: bigint },
): { card: ParsedCardAccount; refusal?: undefined } | { card: null; refusal: string } {
  const closed = "This Card is closed on Solana, and funds sent to it would be lost. Your Vault balance is unchanged. Open a fresh Card and load that one.";
  if (!info || info.owner !== p.programId || info.data.length !== CARD_ACCOUNT_SIZE) return { card: null, refusal: closed };
  const card = parseCardState(info.data);
  if (card.tombstone) return { card: null, refusal: closed };
  if (!p.isNativeSol || card.inactivitySlots === 0n || card.reclaimAfterSlot > p.landsBySlot) return { card };
  return {
    card: null,
    refusal:
      "This Card has had no payment for so long that anyone may close it before this load arrives, and SOL that reaches a closed Card is lost. Your Vault balance is unchanged. Reclaim the Card and open a fresh one, or make a payment from it first, then load it.",
  };
}

/**
 * Whether a Card number is one this wallet uses on this network. Devnet Cards have their own range, so that a
 * signature given on devnet does not fit a Card in use on mainnet. That holds only as long as the wallet signs for
 * no other Card there: a Card's address does not name its network, and anyone can recreate a mainnet Card on
 * devnet, where its reclaim signature would be good for the original.
 */
export function isCardOfNetwork(cluster: "mainnet-beta" | "devnet", effectiveCardNonce: number): boolean {
  const first = clusterCardNonceOffset(cluster);
  return Number.isInteger(effectiveCardNonce) && effectiveCardNonce >= first && effectiveCardNonce < first + CARD_NUMBERS;
}

const CARD_START_KEY = "audren_card_start_v1";

/**
 * A random Card number to start the search for a free one at.
 *
 * A Card signs each payment with a one-time key, so two browsers that hold the same seed must never pay from the same
 * Card. Solana refuses a second Card at one address, but a dishonest RPC can hide the first one and report the
 * second as created. Taking the lowest free number would then give both browsers the same Card. A random one makes
 * that a 1 in 256 chance for two browsers, not an impossibility: only a separate seed for each device rules it out.
 * The number stays in the range a scan from the seed covers, so every Card is found again.
 */
export function randomCardNumber(): number {
  return crypto.getRandomValues(new Uint8Array(1))[0] % CARD_NUMBERS;
}

/** The Card number this browser starts at. It belongs to the browser: backups leave it out. */
export function browserCardStart(storage: Pick<Storage, "getItem" | "setItem"> | null): number {
  try {
    const saved = storage?.getItem(CARD_START_KEY) ?? "";
    if (/^\d{1,3}$/.test(saved) && Number(saved) < CARD_NUMBERS) return Number(saved);
  } catch {
    // An unreadable number is replaced.
  }
  const start = randomCardNumber();
  try {
    storage?.setItem(CARD_START_KEY, String(start));
  } catch {
    // The next visit draws another number.
  }
  return start;
}

/** The Card number on display: the one the user chose, else a Card this browser can pay from, else its own start. */
export function shownCardNumber(p: { chosen?: number; payable: readonly number[]; start: number }): number {
  return p.chosen ?? p.payable[0] ?? p.start;
}
