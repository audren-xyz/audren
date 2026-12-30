/**
 * Receiving directory: from a Solana address or an Audren address to the two keys a payment is made to.
 *
 * The directory is on chain, but an RPC may answer anything. So keys are used only after a check the RPC cannot fake: the
 * signature of the Solana wallet for a Solana address, the key id inside an `aud1…` address, or no lookup at all for `audpq1…`,
 * which holds both keys.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { decodeCompactAddress, decodeFullAddress } from "./address.js";
import { DEFAULT_PROGRAM_ID, HRP_FVK, HRP_IVK } from "./constants.js";
import { isNotCreated } from "./internal.js";
import {
  base58Encode,
  bytesEqual,
  bytesToHex,
  clusterId,
  deriveKeyId,
  isByteArray,
  isPubkeyString,
  pubkeyBytes,
  stealthDirPda,
  utf8,
  type ClusterRef,
} from "./pda.js";
import { digestFromBytes, type DigestKb } from "./poseidon2.js";
import { parseStealthDir, type GmaRpcAccountReader, type ParsedStealthDir } from "./trees.js";

/** Whose receiving keys an entry holds, and where. */
export interface DirectoryKeys {
  /** The Solana address the keys are registered for. */
  owner: string;
  ownerPk: DigestKb;
  xwingPk: Uint8Array;
  cluster: ClusterRef;
  /** Defaults to `DEFAULT_PROGRAM_ID`. */
  programId?: string;
}

/**
 * The text a Solana wallet signs to register its receiving keys. Sign its UTF-8 bytes with the wallet's "sign message", and
 * pass the 64-byte signature to `ixRegisterStealthDir`.
 */
export function directoryText(keys: DirectoryKeys): string {
  return [
    "Audren receiving keys",
    `Solana address: ${base58Encode(pubkeyBytes(keys.owner))}`,
    `Program: ${base58Encode(pubkeyBytes(keys.programId ?? DEFAULT_PROGRAM_ID))}`,
    `Network: ${base58Encode(clusterId(keys.cluster))}`,
    `Key ID: ${bytesToHex(deriveKeyId(keys.ownerPk, keys.xwingPk))}`,
  ].join("\n");
}

/** Whether `signature` is the one of the Solana wallet `keys.owner` over exactly these keys. */
export function verifyDirectoryEntry(keys: DirectoryKeys & { signature: Uint8Array }): boolean {
  if (!isByteArray(keys.signature, 64)) return false;
  const text = utf8(directoryText(keys));
  try {
    return ed25519.verify(keys.signature, text, pubkeyBytes(keys.owner), { zip215: false });
  } catch {
    return false;
  }
}

export type ReceivingKeysErrorCode =
  /** The text is neither a Solana address nor an Audren address. */
  | "NOT_AN_ADDRESS"
  /** The Solana address has no receiving keys. */
  | "NOT_REGISTERED"
  /** The owner switched the entry off for good. */
  | "REVOKED"
  /** The RPC answered with keys that are not the recipient's. */
  | "KEYS_NOT_GENUINE";

/** Why somebody cannot be paid privately. Never pay to keys from an entry that was refused. */
export class ReceivingKeysError extends Error {
  readonly code: ReceivingKeysErrorCode;

  constructor(code: ReceivingKeysErrorCode, message: string) {
    super(message);
    this.name = "ReceivingKeysError";
    this.code = code;
  }
}

/** Verified keys of a recipient: what `sendFirstContact` takes as `recipient`. */
export interface ReceivingKeys {
  ownerPk: DigestKb;
  xwingPk: Uint8Array;
  keyId: Uint8Array;
  /** The Solana address whose directory entry was read. Not set for an `audpq1…` address, which needs none. */
  solanaOwner?: string;
}

/**
 * The receiving keys behind a Solana address, an `aud1…` or an `audpq1…` address, verified. Throws a `ReceivingKeysError` that
 * says why when there are none; an error of the RPC itself is passed on.
 */
export async function lookupReceivingKeys(
  recipient: string,
  rpc: Pick<GmaRpcAccountReader, "getAccountInfo">,
  opts: { cluster: ClusterRef; programId?: string; commitment?: string },
): Promise<ReceivingKeys> {
  const text = recipient.trim();
  const full = decodeFullAddress(text);
  if (full) {
    const ownerPk = digestFromBytes(full.spendPk);
    if (!ownerPk) throw new ReceivingKeysError("NOT_AN_ADDRESS", "This Audren address holds an invalid key. Ask the recipient for a new one.");
    return { ownerPk, xwingPk: full.xwingPk, keyId: deriveKeyId(ownerPk, full.xwingPk) };
  }
  const compact = decodeCompactAddress(text);
  if (!compact && !isPubkeyString(text)) throw new ReceivingKeysError("NOT_AN_ADDRESS", notAnAddress(text));

  const owner = compact?.solanaOwner ?? text;
  const programId = opts.programId ?? DEFAULT_PROGRAM_ID;
  const account = await rpc.getAccountInfo(stealthDirPda(programId, owner).address, opts.commitment ?? "confirmed");
  if (isNotCreated(account)) {
    throw new ReceivingKeysError(
      "NOT_REGISTERED",
      `${owner} has not switched on private payments. Ask the recipient to register in Audren, or for their long address (audpq1…).`,
    );
  }
  let entry: ParsedStealthDir | null = null;
  if (account.owner === programId) {
    try {
      entry = parseStealthDir(account.data);
    } catch {
      // Refused below: the program never writes an entry that cannot be read.
    }
  }
  if (!entry || entry.owner !== owner) {
    throw new ReceivingKeysError("KEYS_NOT_GENUINE", `The RPC returned an invalid directory entry for ${owner}. Do not pay; try another RPC.`);
  }
  if (entry.revoked) {
    throw new ReceivingKeysError(
      "REVOKED",
      `${owner} switched private payments off for good. Ask the recipient for an address of another wallet.`,
    );
  }
  const { ownerPk, xwingPk, signature } = entry;
  const keyId = deriveKeyId(ownerPk, xwingPk);
  if (compact && !bytesEqual(keyId, compact.keyId)) {
    throw new ReceivingKeysError(
      "KEYS_NOT_GENUINE",
      `The directory has other keys for ${owner} than this address names. Do not pay; ask the recipient for their current address.`,
    );
  }
  if (!compact && !verifyDirectoryEntry({ owner, ownerPk, xwingPk, programId, cluster: opts.cluster, signature })) {
    throw new ReceivingKeysError(
      "KEYS_NOT_GENUINE",
      `The receiving keys listed for ${owner} are not signed by that wallet. Do not pay; ask the recipient for their Audren address (aud1… or audpq1…).`,
    );
  }
  return { ownerPk, xwingPk, keyId, solanaOwner: owner };
}

function notAnAddress(text: string): string {
  const lower = text.toLowerCase();
  if (lower.startsWith(`${HRP_FVK}1`) || lower.startsWith(`${HRP_IVK}1`)) {
    return "This is a viewing key, not an address. Ask the recipient for their address (aud1… or audpq1…).";
  }
  return "This is not a Solana address or an Audren address (aud1… or audpq1…). Check that no character is missing or wrong.";
}
