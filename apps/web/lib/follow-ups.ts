import { digestEqual, digestFromBytes, hexToBytes, type AudrenLedgerState, type SavedContactChannel } from "@audren-xyz/sdk";
import { addContact, addContactSalts } from "./contact-channels";
import { loadOutgoingReceipts, saveOutgoingReceipts, type SavedOutgoingReceiptRecord } from "./outgoing-records";
import { PROOF_LIFE_MS, loadInDoubtSpends, loadOutcomes, markFollowUpDone, type FollowUpTask, type PaymentOutcome, type SettlementDeps } from "./settlement";
import type { ListStore } from "./stored-list";
import {
  claimLinkIsFunded,
  markSwapOpenedLocked,
  mutateBearerLinksLocked,
  removePendingDefiTicketLocked,
  type PendingDefiTicketRecord,
  type SavedBearerLinkRecord,
} from "./withdrawal-plan";

/**
 * What has to be done once it is known how a payment ended. It is stored with the payment before that leaves the
 * browser, and any tab can do it, so nothing depends on the page that sent the payment still being there.
 */
export type FollowUp =
  /** The recipient is a contact from now on. `saltHex`: the salt of a first contact that no change note keeps. */
  | { kind: "contact"; contact: SavedContactChannel; saltHex?: string }
  /** The receipt; its position in the pool is known only once the payment is there. */
  | { kind: "receipt"; record: SavedOutgoingReceiptRecord }
  | { kind: "claim_link"; link: SavedBearerLinkRecord }
  /** The record of a swap whose escrow this payment opens. */
  | ({ kind: "swap" } & Pick<PendingDefiTicketRecord, "cluster" | "ticketAddress" | "defiNonceHex">);

export interface FollowUpContext {
  cluster: "mainnet-beta" | "devnet";
  walletId: string;
  /** The records of this wallet. */
  records: ListStore;
  /** A ledger read after the payment landed, when there is one. */
  ledger: Pick<AudrenLedgerState, "leaves" | "epoch"> | null;
}

/** Does one follow-up. False when it has to be tried again later. Doing one twice changes nothing. */
async function carryOut(deps: Pick<SettlementDeps, "storage">, ctx: FollowUpContext, { followUp: f, landed }: FollowUpTask, outcome: PaymentOutcome): Promise<boolean> {
  switch (f.kind) {
    case "contact":
      return (
        landed !== true ||
        (addContactSalts(deps.storage, ctx, f.saltHex ? [f.saltHex] : []) && addContact(ctx.records, ctx.cluster, f.contact))
      );
    case "receipt": {
      if (landed !== true) return true;
      const commitment = digestFromBytes(hexToBytes(f.record.receipt.commitmentHex));
      const globalPos = commitment && ctx.ledger ? ctx.ledger.leaves.findIndex((leaf) => digestEqual(leaf, commitment)) : -1;
      if (!ctx.ledger || globalPos < 0) return false;
      const { confirmedBy, txSignature } = outcome.confirmation ?? {};
      const receipt = { ...f.record.receipt, epoch: ctx.ledger.epoch, globalPos, ...(txSignature ? { txSignature } : {}) };
      const record = { ...f.record, id: `sent:${receipt.epoch}:${globalPos}:${receipt.commitmentHex}`, receipt, ...(confirmedBy ? { confirmedBy } : {}) };
      return saveOutgoingReceipts(ctx.records, ctx.cluster, [...loadOutgoingReceipts(ctx.records, ctx.cluster), record]).persisted;
    }
    case "claim_link":
      await mutateBearerLinksLocked(ctx.records, (links) => {
        const known = links.find((l) => l.link === f.link.link);
        // Only a link whose funding is still open changes: a scan of the pool may already know more.
        if (known && claimLinkIsFunded(known)) return links;
        const others = links.filter((l) => l !== known);
        return landed === false ? others : [{ ...f.link, status: landed ? "outstanding" : "unknown" }, ...others];
      });
      return true;
    case "swap":
      if (landed === false) await removePendingDefiTicketLocked(ctx.records, f);
      else if (landed) await markSwapOpenedLocked(ctx.records, f);
      return true;
  }
}

/** Does what is still to be done for the payments that ended. What cannot be done now stays for the next time. */
export async function runFollowUps(deps: SettlementDeps, ctx: FollowUpContext): Promise<void> {
  for (const outcome of loadOutcomes(deps.storage, deps.scope)) {
    for (const task of outcome.todo) {
      const done = await carryOut(deps, ctx, task, outcome).catch(() => false);
      if (done) await markFollowUpDone(deps, outcome.id, task);
    }
  }
}

/**
 * Links that were reserved for a payment that never left the browser, for example because the page was closed while it
 * made the proof. A payment that did leave names its link in its record or outcome.
 */
export function forgottenClaimLinks(
  { storage, scope }: Pick<SettlementDeps, "storage" | "scope">,
  links: readonly SavedBearerLinkRecord[],
  { cluster, nowMs }: { cluster: string; nowMs: number },
): Set<string> {
  const named = [
    ...loadInDoubtSpends(storage, scope).flatMap((e) => e.attempts.flatMap((a) => a.followUps ?? [])),
    ...loadOutcomes(storage, scope).flatMap((o) => o.todo.map((t) => t.followUp)),
  ].flatMap((f) => (f.kind === "claim_link" ? [f.link.link] : []));
  const forgotten = links.filter((l) => l.cluster === cluster && l.status === "pending" && nowMs - l.createdAtMs > PROOF_LIFE_MS && !named.includes(l.link));
  return new Set(forgotten.map((l) => l.link));
}
