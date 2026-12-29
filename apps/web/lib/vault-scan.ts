import { bytesToHex, type AudrenLedgerState, type AudrenWallet, type ContactChannelScanStatus } from "@audren-xyz/sdk";

/**
 * Most repeat-payment checks one step of a scan runs: about a tenth of a second on a laptop. Anyone who knows an
 * address can add work to every scan of it, so the page never does all of it at once.
 */
export const SCAN_STEP_CHECKS = 1 << 18;

/** Above this many checks left the page says that it is still looking: the scan takes more than a second or two. */
const LONG_SCAN_CHECKS = 1 << 22;

export type VaultNotes = ReturnType<AudrenWallet["recoverFromLedger"]>;

/**
 * Reads this Vault's notes from the ledger, in one step. When `channelScan.complete` is false, call it again with the
 * same wallet object: the scan goes on where it stopped, and the notes found so far stay in the result.
 */
export function readVaultNotes(wallet: AudrenWallet, ledger: AudrenLedgerState): VaultNotes {
  return wallet.recoverFromLedger(ledger, { maxChannelChecks: SCAN_STEP_CHECKS });
}

/** The notes this Vault has spent. An open swap of this Vault is found by one of them. */
export function spentVaultNotes(notes: VaultNotes["notes"], ledger: AudrenLedgerState): VaultNotes["notes"] {
  return notes.filter((n) => n.nullifierBytes && ledger.imt.contains(n.nullifierBytes));
}

const swapKey = (n: VaultNotes["notes"][number]) => bytesToHex(n.nullifierBytes ?? new Uint8Array());

/** Records in `lookedUp` that the open swaps of these spent notes were looked up. */
export function markLookedUp(lookedUp: Set<string>, spent: VaultNotes["notes"]): void {
  for (const n of spent) lookedUp.add(swapKey(n));
}

/**
 * One more step of a scan that was not complete. A later step can find a spent note whose swap never finished, and
 * whose funds wait for a refund. `lookForSwaps` is true once, when the scan is complete and found such notes that
 * are not in `lookedUp` yet.
 */
export function continueVaultScan(wallet: AudrenWallet, ledger: AudrenLedgerState, lookedUp: Set<string>): { read: VaultNotes; lookForSwaps: boolean } {
  const read = readVaultNotes(wallet, ledger);
  if (!read.channelScan.complete) return { read, lookForSwaps: false };
  const fresh = spentVaultNotes(read.notes, ledger).filter((n) => !lookedUp.has(swapKey(n)));
  markLookedUp(lookedUp, fresh);
  return { read, lookForSwaps: fresh.length > 0 };
}

/** What the user should know about payments the scan has not covered. */
export function vaultScanNotices(scan: ContactChannelScanStatus | null): string[] {
  if (!scan) return [];
  const notices: string[] = [];
  if (!scan.complete && scan.remainingChecks > LONG_SCAN_CHECKS) {
    notices.push(
      "Still looking for payments from people who paid you before. Some may be missing from your balance until this finishes. They are safe, and you can keep using your Vault.",
    );
  }
  if (scan.channelsAtRotationLimit > 0) {
    notices.push(
      `${scan.channelsAtRotationLimit === 1 ? "One sender has" : `${scan.channelsAtRotationLimit} senders have`} changed payment keys so often that this page stops looking for their newer payments. If one is missing, it is safe: the Audren SDK finds it with a higher maxChannelRotations.`,
    );
  }
  return notices;
}

/** How often a list of open swaps that could not be read is asked for again, and how long after the first failure. */
export const SWAP_LOOKUP_RETRIES = 3;
export const SWAP_LOOKUP_RETRY_MS = 15_000;

/** What the user should know while the list of open swaps could not be read. */
export function swapLookupNotices(failures: number): string[] {
  if (failures === 0) return [];
  return [
    `Could not check whether a swap of yours is still unfinished. If one is, its funds are safe in its escrow and appear here once the check works. ${
      failures > SWAP_LOOKUP_RETRIES ? "Refresh to check again." : "The page checks again shortly."
    }`,
  ];
}

/** Ends a "not enough balance" text while the scan could still find more. */
export function unfinishedScanHint(notes: Pick<VaultNotes, "channelScan">): string {
  return notes.channelScan.complete ? "" : " Your Vault is still looking for payments you received, so wait a little and try again.";
}
