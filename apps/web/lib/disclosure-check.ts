import {
  decodeInvRefUtf8,
  stripUnsafeText,
  type AudrenDisclosureVerification,
  type ReadOnlyViewingKeyInspection,
} from "@audren-xyz/sdk";

/**
 * Whose vault a disclosure is about, held against the recipient the user named.
 *
 * Whoever sends a disclosure also chooses its kind. A viewing key that can be read shows the payments of the vault it was
 * made for, which may be any vault. So a disclosure counts as verified for the user only when the SDK compared every owner
 * key in it with the recipient's. When nobody was named, the result says so.
 */
export interface DisclosureParty {
  /** Owner keys the disclosure is about, hex, each once. */
  ownerPkHexes: string[];
  check: "not_checked" | "matches" | "refused";
  /** For `refused`: what is wrong and what to do. */
  reason?: string;
}

function ownersOf(verification: AudrenDisclosureVerification): string[] {
  switch (verification.kind) {
    case "single_tx": return verification.receipt ? [verification.receipt.ownerPkHex] : [];
    case "bundle": return verification.items.map((item) => item.receipt.ownerPkHex);
    case "viewing_key": return verification.ownerPkHex ? [verification.ownerPkHex] : [];
    default: return [];
  }
}

/** The SDK writes for developers. These are its messages that name its own fields or pass on what an RPC said. */
const PLAIN_REFUSALS: ReadonlyArray<[RegExp, string]> = [
  [
    /^Receipt (?:ownerPk|#\d+ recipient) does not match/,
    "A payment in this disclosure did not go to the recipient you entered. Ask for a receipt of a payment to that address. Swap outputs and Token-2022 deposits use a one-time key and match no address.",
  ],
  [
    /^This viewing key belongs to another vault/,
    "This viewing key belongs to another vault than the recipient you entered. Ask the recipient for the viewing key of their own vault.",
  ],
  [
    /^Could not look up the expected recipient/,
    "The recipient could not be looked up on Solana. Try again, or enter their audpq1… address.",
  ],
];

const PLAIN_WARNINGS: ReadonlyArray<[RegExp, string]> = [
  [
    /^Not every repeat payment was looked for/,
    "This Vault receives so many repeat payments that this check stopped early, so some payments may be missing below. Do not treat the list as complete. The Audren SDK can read all of them.",
  ],
  [
    /used very many address rotations/,
    "Some senders changed payment keys so often that this check stops looking for their newer payments, so some may be missing below. The Audren SDK can look further.",
  ],
];

const inPlainWords = (text: string, plain: ReadonlyArray<[RegExp, string]>) => plain.find(([pattern]) => pattern.test(text))?.[1] ?? text;

/** `expected` is what the user entered, the same text that was passed to `verifyAudrenDisclosure`. */
export function disclosureParty(verification: AudrenDisclosureVerification, expected: string): DisclosureParty {
  const ownerPkHexes = [...new Set(ownersOf(verification).map((hex) => hex.toLowerCase()))];
  // A disclosure that failed before its recipient was compared fails for its own reason.
  if (verification.kind === "unknown" || verification.recipientMatches === undefined) return { ownerPkHexes, check: "not_checked" };
  if (!verification.recipientMatches) {
    return { ownerPkHexes, check: "refused", reason: inPlainWords(verification.recipientCheckError ?? "The recipient could not be checked.", PLAIN_REFUSALS) };
  }
  // Anyone can put a known owner key next to an encryption key of their own.
  if (verification.kind === "viewing_key" && /^[0-9a-f]{64}$/i.test(expected.trim())) {
    return { ownerPkHexes, check: "refused", reason: "An owner key alone cannot confirm a viewing key. Enter the recipient's audpq1… address." };
  }
  return { ownerPkHexes, check: "matches" };
}

/** What a reader of a viewing key must know before relying on what it shows. */
export function viewingKeyCautions(result: Pick<ReadOnlyViewingKeyInspection, "warnings">): string[] {
  return result.warnings.map((warning) => inPlainWords(warning, PLAIN_WARNINGS));
}

/** Text that whoever made a payment or a disclosure put into it, without control and text-direction characters. */
export function claimedText(value: string | Uint8Array): string {
  return stripUnsafeText(typeof value === "string" ? value : decodeInvRefUtf8(value)).trim();
}
