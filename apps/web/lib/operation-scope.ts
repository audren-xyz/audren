/**
 * Most of what the wallet shows belongs to one network, one seed, one connected Solana account and often one Card or
 * one claim link. Answers arrive late, and by then the person may have moved to another one. So each such value is
 * kept together with the scope it belongs to: it is shown only under that scope, and an answer that arrives for
 * another scope is dropped instead of being shown, or acted on, under the wrong name.
 */
export interface Held<T> {
  scope: string;
  value: T;
}

/** One key for everything a value belongs to. */
export function scopeOf(...parts: readonly (string | number | null | undefined)[]): string {
  return JSON.stringify(parts.map((part) => part ?? null));
}

/** What is held for `scope`, or `empty` when what is held belongs to something else. */
export function heldFor<T>(held: Held<T>, scope: string, empty: T): T {
  return held.scope === scope ? held.value : empty;
}

/** Applies an answer to a question asked under `scope`. It changes nothing once another scope is held. */
export function answerFor<T>(held: Held<T>, scope: string, next: T | ((previous: T) => T)): Held<T> {
  if (held.scope !== scope) return held;
  return { scope, value: typeof next === "function" ? (next as (previous: T) => T)(held.value) : next };
}

/** The Card as it stood on the screen where the person agreed to what happens to it. */
export interface ReviewedCard {
  address: string;
  /** Hash of the Card's whole configuration, hex. */
  configHash: string;
  /** Where its funds go when it is closed. */
  reclaimDest: string;
  /** The connected account that signs, and that gets the rent of a token Card back. */
  account: string;
}

/** Whether the Card about to be used is exactly the one that was on screen. */
export function isReviewedCard(reviewed: ReviewedCard | null, now: ReviewedCard): boolean {
  return (
    reviewed !== null &&
    reviewed.address === now.address &&
    reviewed.configHash === now.configHash &&
    reviewed.reclaimDest === now.reclaimDest &&
    reviewed.account === now.account
  );
}

interface NoteOnScreen {
  globalPos: number;
  amount: bigint;
  assetId: readonly [number, number];
}

/** Whether a Claim Link is about to be claimed for exactly the note that was on screen. */
export function isReviewedNote(shown: NoteOnScreen | undefined, now: NoteOnScreen): boolean {
  return (
    shown !== undefined &&
    shown.globalPos === now.globalPos &&
    shown.amount === now.amount &&
    shown.assetId[0] === now.assetId[0] &&
    shown.assetId[1] === now.assetId[1]
  );
}

export const CARD_CHANGED =
  "The Card or the connected Solana account changed after you looked at it. Nothing was signed, and your funds have not moved. Check the Card now shown and confirm again.";

/**
 * Why the wallet extension must not be asked to sign, or `null`. `started` is the account the action was prepared
 * for, `live` the one the extension is on now, `null` when it does not say.
 */
export function accountSwitchRefusal(started: string, live: string | null): string | null {
  if (live === null || live === started) return null;
  return "Your Solana wallet switched to another account while this was being prepared. Nothing was signed for the new account. Check the account shown here and try again.";
}
