export interface SeedState {
  /** The seed is in this browser's protected storage. */
  persisted: boolean;
  /** The user confirmed that they saved this seed or a backup of it. */
  backedUp: boolean;
}

/**
 * Why funds must not be directed to this Vault yet, or null. A seed that this browser cannot store is gone when the
 * tab closes, and so is everything sent to it, unless the user has saved it. Every action that brings funds to this
 * Vault, or invites others to send some, asks here first.
 */
export function unsavedSeedRefusal(seed: SeedState, before: string): string | null {
  if (seed.persisted || seed.backedUp) return null;
  return `This browser cannot keep your recovery seed in protected storage. Copy the seed or export a backup, then confirm before ${before}.`;
}

/**
 * Why this Vault's addresses, check code and viewing keys are not handed out yet, or `null`. Each of them leads
 * others to pay this Vault, or to rely on it.
 */
export function handOutRefusal(seed: SeedState): string | null {
  if (seed.persisted || seed.backedUp) return null;
  return "Back up your recovery seed first. It exists only in this tab, so money sent to this Vault would be lost when the tab closes. In the Wallet view, copy the seed or export a backup, then confirm that you saved it.";
}

/** What to tell the user after a restore. `stored` is true only when the seed was read back from storage. */
export function restoredSeedMessage(stored: boolean, from: "seed" | "backup"): { title: string; reload: string } {
  if (stored) return { title: from === "seed" ? "Recovery seed restored" : "Vault restored from encrypted backup", reload: "" };
  return {
    title: "Your Vault is open in this tab only",
    reload:
      "This browser did not store the seed. After a reload, this page opens the Vault it had stored before, or a new empty one. Your funds stay on Solana, and this seed brings them back, so keep it safe.",
  };
}
