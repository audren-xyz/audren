import type { AudrenLedgerState, ContactChannelScanStatus, RecoveredNote } from "@audren-xyz/sdk";
import { formatWithdrawalNotesKey } from "./withdrawal-plan";

export type VaultRead = {
  cluster: string;
  walletId: string;
  ledger: AudrenLedgerState;
  allVaultNotes: RecoveredNote[];
  recoveredNotes: RecoveredNote[];
  /** What the scan for repeat payments covered; null for a read of the pool alone. */
  scan: ContactChannelScanStatus | null;
  lastSyncedAt: number;
};

const pending = {
  ledger: null,
  allVaultNotes: [] as RecoveredNote[],
  recoveredNotes: [] as RecoveredNote[],
  scan: null,
  lastSyncedAt: null,
};

/** A pool read made while locked says nothing about the newly opened Vault. */
export function currentVaultRead(read: VaultRead | null, cluster: string, walletId: string) {
  return read?.cluster === cluster && read.walletId === walletId ? read : pending;
}

/** Publish the note lists with the exact ledger they came from. Keep the
 * spendable set stable across unchanged refreshes so quotes survive. */
export function nextVaultRead(previous: VaultRead | null, next: VaultRead): VaultRead {
  if (previous?.cluster === next.cluster && previous.walletId === next.walletId &&
      previous.ledger.epoch === next.ledger.epoch &&
      formatWithdrawalNotesKey(previous.recoveredNotes) === formatWithdrawalNotesKey(next.recoveredNotes)) {
    return { ...next, recoveredNotes: previous.recoveredNotes };
  }
  return next;
}
