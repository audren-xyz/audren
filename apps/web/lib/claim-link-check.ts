import { inspectBearerClaimLink, type AudrenLedgerState, type BearerClaimLinkInspection } from "@audren-xyz/sdk";

/**
 * What a claim link holds. "claimed": its funds arrived and were taken again. "unfunded": this ledger shows no payment
 * to it at all, which a link has in common that was made a moment ago, or for the other network.
 */
export type ClaimLinkState = "claimable" | "claimed" | "unfunded";

/** Reads a claim link from a ledger. Throws for a text that is no claim link. */
export function readClaimLink(link: string, ledger: AudrenLedgerState): { state: ClaimLinkState; inspection: BearerClaimLinkInspection } {
  const inspection = inspectBearerClaimLink(link, ledger);
  if (inspection.unspentNotes.length > 0) return { state: "claimable", inspection };
  return { state: inspection.wallet.recoverFromLedger(ledger).notes.length > 0 ? "claimed" : "unfunded", inspection };
}

/** How long to wait before a link that is not funded yet, or could not be read, is looked at again. */
export const CLAIM_LINK_LOOK_MS = 15_000;

export type ClaimLinkLook = { state: ClaimLinkState; inspection: BearerClaimLinkInspection } | { state: "unread"; reason: string };

/**
 * What a ledger the wallet read for itself adds to `shown`. That a link is claimable or was claimed shows in any ledger;
 * that no funds are on it is said only from one read for the link.
 */
export function lookInLedger(shown: ClaimLinkLook | null, link: string, ledger: AudrenLedgerState): ClaimLinkLook | null {
  if (shown?.state === "claimed") return shown;
  const found = readClaimLink(link, ledger);
  return found.state === "unfunded" ? shown : found;
}

/** Reads a claim link from Solana now, and again until it is claimable or known to be claimed. */
export function watchClaimLink(p: {
  link: string;
  readLedger: () => Promise<AudrenLedgerState>;
  describeFailure: (error: unknown) => string;
  onLook: (look: ClaimLinkLook) => void;
  timers?: { set(fn: () => void, ms: number): unknown; clear(handle: unknown): void };
}): () => void {
  const timers = p.timers ?? { set: (fn, ms) => setTimeout(fn, ms), clear: (h) => clearTimeout(h as ReturnType<typeof setTimeout>) };
  let stopped = false;
  let handle: unknown = null;
  const look = async () => {
    const found: ClaimLinkLook = await p.readLedger().then(
      (ledger) => readClaimLink(p.link, ledger),
      (error: unknown) => ({ state: "unread" as const, reason: p.describeFailure(error) }),
    );
    if (stopped) return;
    p.onLook(found);
    if (found.state === "unfunded" || found.state === "unread") handle = timers.set(() => void look(), CLAIM_LINK_LOOK_MS);
  };
  void look();
  return () => {
    stopped = true;
    if (handle !== null) timers.clear(handle);
  };
}

/** What to say about a link that cannot be claimed now, for the network the wallet is on. */
export function claimLinkText(look: ClaimLinkLook | null, link: string, network: "Mainnet" | "Devnet"): string {
  if (!look) return "Checking this link on Solana…";
  if (look.state === "claimed") return "This link was already claimed. Its funds went to the Vault that claimed it.";
  if (look.state === "unread") return `This link could not be checked. ${look.reason} The wallet tries again every 15 seconds.`;
  const other = link.includes("cluster=devnet") ? "Devnet" : /^https?:/i.test(link.trim()) ? "Mainnet" : null;
  if (other && other !== network) return `This link was made for ${other}, and you are on ${network}. Switch the network above to claim it.`;
  return `No funds have arrived on this link on ${network} yet. The wallet looks again every 15 seconds. If it stays like this, ask the sender whether the payment went through.`;
}
