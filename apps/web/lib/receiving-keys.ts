import {
  SYSTEM_PROGRAM_ID,
  bytesEqual,
  deriveKeyId,
  directoryText,
  parseStealthDir,
  stealthDirPda,
  verifyDirectoryEntry,
  type DirectoryKeys,
  type ParsedStealthDir,
  type SolanaRpcClient,
} from "@audren-xyz/sdk";

/** What the public directory says about the user's own Solana address. */
export type DirectoryState =
  /** Not read yet, or the RPC gave no usable answer. */
  | "unknown"
  | "none"
  /** This Vault's keys, signed by the Solana wallet: anyone can pay the Solana address. */
  | "registered"
  /** This Vault's keys with a signature that is not valid. Registering again replaces the signature. */
  | "bad_signature"
  /** The keys of another Vault. An entry never changes its keys. */
  | "other_keys"
  /** Switched off, for good. */
  | "off";

/** Whether the short `aud1…` address of this Vault can be paid. It names the keys itself, so the signature does not matter. */
export const shortAddressWorks = (state: DirectoryState): boolean => state === "registered" || state === "bad_signature";

/** Reads the entry of `owner` and compares it with this Vault's keys. Senders use the SDK's `lookupReceivingKeys` instead. */
export async function readDirectoryState(
  rpc: Pick<SolanaRpcClient, "getAccountInfo">,
  p: { owner: string; keyId: Uint8Array; programId: string; cluster: string },
): Promise<DirectoryState> {
  const info = await rpc.getAccountInfo(stealthDirPda(p.programId, p.owner).address, "confirmed").catch(() => undefined);
  if (info === undefined) return "unknown";
  // Anyone can send SOL to the address of an entry that does not exist yet.
  if (info === null || (info.owner === SYSTEM_PROGRAM_ID && info.data.length === 0)) return "none";
  let entry: ParsedStealthDir;
  try {
    if (info.owner !== p.programId) return "unknown";
    entry = parseStealthDir(info.data);
  } catch {
    return "unknown";
  }
  if (entry.owner !== p.owner) return "unknown";
  if (entry.revoked) return "off";
  if (!bytesEqual(deriveKeyId(entry.ownerPk, entry.xwingPk), p.keyId)) return "other_keys";
  return verifyDirectoryEntry({ ...entry, programId: p.programId, cluster: p.cluster }) ? "registered" : "bad_signature";
}

/** What the browser wallet offers to sign a text. Some wallets answer with the signature itself. */
export type SignMessage = (message: Uint8Array, display?: "utf8") => Promise<Uint8Array | { signature: Uint8Array }>;

/**
 * Asks the Solana wallet to sign the registration of these keys and returns the signature once it is verified. The program
 * stores any signature, and senders refuse an entry with a wrong one, so a wrong one must never be sent.
 */
export async function signDirectoryEntry(signMessage: SignMessage, keys: DirectoryKeys): Promise<Uint8Array> {
  const answer = await signMessage(new TextEncoder().encode(directoryText(keys)), "utf8");
  const signature = Uint8Array.from(answer instanceof Uint8Array ? answer : answer.signature);
  if (!verifyDirectoryEntry({ ...keys, signature })) {
    throw new Error(
      "Nothing was sent. The signature your wallet returned does not fit this account and text. Some hardware wallets sign a different text. Check that the right account is connected and try again, or give senders your long audpq1… address, which needs no registration.",
    );
  }
  return signature;
}
