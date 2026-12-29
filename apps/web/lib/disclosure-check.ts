import {
  FullViewingKey,
  IncomingViewingKey,
  bytesEqual,
  bytesToHex,
  decodeCompactAddress,
  decodeFullAddress,
  decodeInvRefUtf8,
  digestToBytes,
  pubkeyBytes,
  base58Encode,
  stripUnsafeText,
  type AudrenDisclosureVerification,
  type ReadOnlyViewingKeyInspection,
  type SolanaRpcClient,
} from "@audren-xyz/sdk";
import { readDirectoryEntry } from "./payee";

/**
 * Whose vault a disclosure is about, held against the recipient the user named.
 *
 * Whoever sends a disclosure also chooses its kind. A viewing key always decodes and always "works": it shows the
 * payments of the vault it was made for, which may be any vault. So a disclosure counts as verified for the user
 * only when every owner key in it is the expected one. When nobody was named, the result says so.
 */
export interface DisclosureParty {
  /** Owner keys the disclosure is about, hex, each once. */
  ownerPkHexes: string[];
  check: "not_asked" | "matches" | "differs" | "unresolved";
  /** For `differs` and `unresolved`: what is wrong and what to do. */
  reason?: string;
}

interface Party {
  ownerPkHex: string;
  /** The encryption key incoming payments are sealed to; a receipt does not carry it. */
  xwingPk?: Uint8Array;
}

function isSolanaAddress(value: string): boolean {
  try {
    return pubkeyBytes(value).length === 32;
  } catch {
    return false;
  }
}

const short = (hex: string) => `${hex.slice(0, 8)}…${hex.slice(-8)}`;

function partiesOf(verification: AudrenDisclosureVerification, text: string): Party[] {
  if (verification.kind === "single_tx") {
    return verification.receipt ? [{ ownerPkHex: verification.receipt.ownerPkHex.toLowerCase() }] : [];
  }
  if (verification.kind === "bundle") return verification.items.map((i) => ({ ownerPkHex: i.receipt.ownerPkHex.toLowerCase() }));
  if (verification.kind !== "viewing_key") return [];
  const key = /^audfvk1/i.test(text) ? FullViewingKey.fromBech32(text) : IncomingViewingKey.fromBech32(text);
  return [{ ownerPkHex: bytesToHex(digestToBytes(key.ownerPk)), xwingPk: key.xwingPk }];
}

/** The keys behind the address the user entered. A viewing key needs both, so its short address is looked up. */
async function expectedParty(
  address: string,
  needsBothKeys: boolean,
  rpc: Pick<SolanaRpcClient, "getAccountInfo">,
  programId: string,
): Promise<Party | string> {
  const full = decodeFullAddress(address);
  if (full) return { ownerPkHex: bytesToHex(full.spendPk), xwingPk: full.xwingPk };
  const isHex = /^[0-9a-f]{64}$/i.test(address);
  if (isHex && !needsBothKeys) return { ownerPkHex: address.toLowerCase() };
  if (isHex) return "An owner key alone cannot confirm a viewing key. Enter the recipient's audpq1… address.";
  const compact = decodeCompactAddress(address);
  if (compact && !needsBothKeys) return { ownerPkHex: bytesToHex(compact.spendPk) };
  if (!compact && !isSolanaAddress(address)) return "Enter the recipient's audpq1… or aud1… address, or their registered Solana address.";
  try {
    const entry = await readDirectoryEntry(rpc, {
      programId,
      owner: compact ? base58Encode(compact.kemId) : address,
      spendPk: compact?.spendPk,
    });
    if (entry.status === "found") return { ownerPkHex: bytesToHex(digestToBytes(entry.keys.ownerPk)), xwingPk: entry.keys.xwingPk };
  } catch {
    return "The recipient's directory entry could not be read from Solana. Try again, or enter their audpq1… address.";
  }
  return "Solana shows no current directory entry for this address. Enter the recipient's audpq1… address.";
}

export async function checkDisclosureParty(
  verification: AudrenDisclosureVerification,
  p: { text: string; expected: string; rpc: Pick<SolanaRpcClient, "getAccountInfo">; programId: string },
): Promise<DisclosureParty> {
  // A key that could not be read names nobody. One the SDK refused as somebody else's does.
  const unreadableKey = verification.kind === "viewing_key" && !verification.ok && verification.recipientMatches !== false;
  const parties = unreadableKey ? [] : partiesOf(verification, p.text.trim());
  const ownerPkHexes = [...new Set(parties.map((party) => party.ownerPkHex))];
  const address = p.expected.trim();
  // A disclosure that failed before it named anyone fails for its own reason, not because of the recipient.
  if (!address || (!verification.ok && parties.length === 0)) return { ownerPkHexes, check: "not_asked" };
  const isKey = verification.kind === "viewing_key";
  const expected = await expectedParty(address, isKey, p.rpc, p.programId);
  if (typeof expected === "string") return { ownerPkHexes, check: "unresolved", reason: `The recipient could not be checked. ${expected}` };
  const other = parties.find((party) => party.ownerPkHex !== expected.ownerPkHex);
  if (other || parties.length === 0) {
    const keys = other ? ` (owner key ${short(other.ownerPkHex)}, expected ${short(expected.ownerPkHex)})` : "";
    return {
      ownerPkHexes,
      check: "differs",
      reason: isKey
        ? `This viewing key belongs to another vault than the recipient you entered${keys}. Ask the recipient for the viewing key of their own vault.`
        : `A payment in this disclosure did not go to the recipient you entered${keys}. Ask for a receipt of a payment to that address. Swap outputs and Token-2022 deposits use a one-time key and match no address.`,
    };
  }
  if (isKey && !parties.every((party) => party.xwingPk && expected.xwingPk && bytesEqual(party.xwingPk, expected.xwingPk))) {
    return {
      ownerPkHexes,
      check: "differs",
      reason: "This viewing key names the recipient's owner key but reads another encryption key, so it cannot show what the recipient received. Ask the recipient for a new viewing key.",
    };
  }
  return { ownerPkHexes, check: "matches" };
}

/** The SDK writes its warnings for developers. These two name the options of its own calls. */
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

/** What a reader of a viewing key must know before relying on what it shows. */
export function viewingKeyCautions(result: Pick<ReadOnlyViewingKeyInspection, "spentStatusTrust" | "warnings">): string[] {
  const claimed = result.spentStatusTrust === "holder_claimed";
  const rest = result.warnings.filter((w) => !(claimed && /^The received notes are confirmed on Solana/.test(w)));
  return [
    ...(claimed
      ? [
          "Solana confirms that these payments arrived. Which of them are still unspent is only what the maker of this key says: a changed key shows spent payments as unspent. If the balance matters, ask for a balance proof.",
        ]
      : []),
    ...rest.map((w) => PLAIN_WARNINGS.find(([pattern]) => pattern.test(w))?.[1] ?? w),
  ];
}

/** Text that whoever made a payment or a disclosure put into it, without control and text-direction characters. */
export function claimedText(value: string | Uint8Array): string {
  return stripUnsafeText(typeof value === "string" ? value : decodeInvRefUtf8(value)).trim();
}
