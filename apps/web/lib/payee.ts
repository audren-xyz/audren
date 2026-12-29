import {
  IX_TAG,
  KEM_MODE_XWING,
  STEALTH_DIR_SIZE,
  XWING_PK_LEN,
  base64ToBytes,
  bytesEqual,
  bytesToHex,
  digestFromBytes,
  digestToBytes,
  parseStealthDir,
  parseV2Transaction,
  pubkeyBytes,
  sha256Slices,
  stealthDirPda,
  verifyTypedSignature,
  type DigestKb,
  type SolanaRpcClient,
} from "@audren-xyz/sdk";

/**
 * Who a payment to a Solana address or a short `aud1…` address really goes to.
 *
 * Neither address carries the keys a payment is sealed to; they are looked up in the recipient's directory entry,
 * and the answer comes from one RPC provider. Whoever answers could name keys of their own and receive the money.
 * So the wallet does not take the provider's word for it:
 *
 * - The entry must repeat the Solana address it was asked for, and a short address must carry the same owner key.
 * - The program writes an entry only in a transaction signed by that Solana wallet. The wallet fetches that
 *   transaction and checks the signature itself, which a provider cannot forge.
 * - The keys a user paid once are remembered. Another answer for the same recipient later stops the payment.
 *
 * What cannot be checked is shown to the user before anything is signed or sent. A full `audpq1…` address
 * carries both keys, so none of this applies to it.
 */
export interface PayeeKeys {
  ownerPk: DigestKb;
  xwingPk: Uint8Array;
}

/** 32-byte hash over both receiving keys, hex. Two recipients share it only if both keys are the same. */
export function payeeFingerprint(keys: PayeeKeys): string {
  return bytesToHex(sha256Slices(new TextEncoder().encode("AUDR-WEB-PAYEE|"), digestToBytes(keys.ownerPk), keys.xwingPk));
}

/** The first 80 bits of the fingerprint in groups of four, short enough to read out over the phone. */
export function payeeCheckCode(fingerprint: string): string {
  return fingerprint.slice(0, 20).match(/.{4}/g)!.join(" ");
}

/** Whether the directory entry of this wallet's Solana address lets senders reach this Vault. */
export function directoryStatus(entry: PayeeKeys, wallet: PayeeKeys): "matched" | "other_vault" | "other_encryption_key" {
  if (bytesToHex(digestToBytes(entry.ownerPk)) !== bytesToHex(digestToBytes(wallet.ownerPk))) return "other_vault";
  return bytesEqual(entry.xwingPk, wallet.xwingPk) ? "matched" : "other_encryption_key";
}

type PayeeRpc = Pick<SolanaRpcClient, "getAccountInfo" | "call">;

export type DirectoryLookup =
  | { status: "unregistered" }
  /** The short address names an owner key the directory entry no longer has. */
  | { status: "short_address_replaced" }
  | { status: "found"; keys: PayeeKeys };

/** Reads the directory entry of `owner`, a Solana address. Throws when the answer is not that address's entry. */
export async function readDirectoryEntry(
  rpc: Pick<PayeeRpc, "getAccountInfo">,
  p: { programId: string; owner: string; /** The owner key a short address carries. */ spendPk?: Uint8Array },
): Promise<DirectoryLookup> {
  const info = await rpc.getAccountInfo(stealthDirPda(p.programId, p.owner).address, "confirmed");
  if (!info || info.owner !== p.programId || info.data.length !== STEALTH_DIR_SIZE) return { status: "unregistered" };
  const entry = parseStealthDir(info.data);
  if (entry.owner !== p.owner) {
    throw new Error("Nothing was sent. The Solana RPC answered with the directory entry of another wallet. Try again, or ask the recipient for their full audpq1… address.");
  }
  if (p.spendPk && !bytesEqual(digestToBytes(entry.ownerPk), p.spendPk)) return { status: "short_address_replaced" };
  return { status: "found", keys: { ownerPk: entry.ownerPk, xwingPk: entry.xwingPk } };
}

interface SignedMessage {
  message: Uint8Array;
  /** One typed signature (scheme byte, then signature) per signer, in account order. */
  signatures: Uint8Array[];
}

/** Splits a v1 or v2 transaction into its message and signatures; `null` for any other format. */
function splitTransaction(wire: Uint8Array): SignedMessage | null {
  if (wire[0] === 0x82) {
    const parsed = parseV2Transaction(wire);
    return { message: parsed.messageBytes, signatures: parsed.typedSignatures.map((s) => s.bytes) };
  }
  if (wire[0] !== 0x81 || wire.length < 42) return null;
  const count = wire[1];
  const message = wire.subarray(0, wire.length - 64 * count);
  if (count === 0 || message.length < 42) return null;
  const signatures = Array.from({ length: count }, (_, i) => {
    const typed = new Uint8Array(65);
    typed.set(wire.subarray(message.length + 64 * i, message.length + 64 * (i + 1)), 1);
    return typed;
  });
  return { message, signatures };
}

/**
 * The receiving keys that the wallet `owner` registered in this transaction, or `null` when it holds no such
 * registration or the wallet's signature over it does not verify. An entry is 1,251 bytes of instruction data,
 * which only the v1 and v2 transaction formats can carry.
 */
export function signedRegistration(wire: Uint8Array, p: { programId: string; owner: string }): PayeeKeys | null {
  try {
    const tx = splitTransaction(wire);
    if (!tx) return null;
    const { message: m, signatures } = tx;
    const view = new DataView(m.buffer, m.byteOffset, m.byteLength);
    const [signers, ixCount, accountCount] = [m[1], m[40], m[41]];
    if (signers > accountCount) return null;
    const account = (i: number) => m.subarray(42 + 32 * i, 74 + 32 * i);
    const mask = view.getUint32(4, true);
    let at = 42 + 32 * accountCount;
    // Config values: priority fee (u64), compute unit limit, loaded data size and heap size (u32 each).
    if ((mask & 0b11) !== 0) at += 8;
    for (const bit of [0b100, 0b1000, 0b10000]) if ((mask & bit) !== 0) at += 4;
    let body = at + 4 * ixCount;
    const owner = pubkeyBytes(p.owner);
    const directory = pubkeyBytes(stealthDirPda(p.programId, p.owner).address);
    let found: PayeeKeys | null = null;
    for (let i = 0; i < ixCount; i++, at += 4) {
      const [program, keyCount, dataLength] = [m[at], m[at + 1], view.getUint16(at + 2, true)];
      const keys = m.subarray(body, body + keyCount);
      const data = m.subarray(body + keyCount, body + keyCount + dataLength);
      body += keyCount + dataLength;
      if (
        body > m.length || dataLength !== 35 + XWING_PK_LEN || data[0] !== IX_TAG.RegisterStealthDir || data[1] !== KEM_MODE_XWING ||
        keyCount < 3 || program >= accountCount || !bytesEqual(account(program), pubkeyBytes(p.programId)) ||
        keys[0] >= signers || !bytesEqual(account(keys[0]), owner) ||
        keys[1] >= accountCount || !bytesEqual(account(keys[1]), directory) ||
        !verifyTypedSignature(owner, m, signatures[keys[0]]).ok
      ) {
        continue;
      }
      const ownerPk = digestFromBytes(data.subarray(3, 35));
      // The last registration in a transaction is the one that stays.
      if (ownerPk) found = { ownerPk, xwingPk: data.slice(35) };
    }
    return body === m.length ? found : null;
  } catch {
    return null;
  }
}

/** How far back the registration is looked for: transactions that name the entry, newest first. */
const HISTORY_LIMIT = 25;
const MAX_TRANSACTIONS_READ = 8;

/**
 * Whether the Solana wallet `owner` signed a registration of exactly these keys. `false` also when the provider
 * keeps no history that far back or does not answer: it means "not shown", not "forged".
 */
export async function ownerSignedKeys(
  rpc: Pick<PayeeRpc, "call">,
  p: { programId: string; owner: string; keys: PayeeKeys },
): Promise<boolean> {
  const wanted = payeeFingerprint(p.keys);
  try {
    const history = await rpc.call<Array<{ signature?: unknown; err?: unknown }> | null>("getSignaturesForAddress", [
      stealthDirPda(p.programId, p.owner).address,
      { limit: HISTORY_LIMIT, commitment: "confirmed" },
    ]);
    const candidates = (Array.isArray(history) ? history : [])
      .flatMap((h) => (typeof h?.signature === "string" && h.err == null ? [h.signature] : []))
      .slice(0, MAX_TRANSACTIONS_READ);
    for (const signature of candidates) {
      const tx = await rpc
        .call<{ transaction?: unknown } | null>("getTransaction", [
          signature,
          { encoding: "base64", commitment: "confirmed", maxSupportedTransactionVersion: 2 },
        ])
        .catch(() => null);
      const encoded = Array.isArray(tx?.transaction) ? tx.transaction[0] : null;
      if (typeof encoded !== "string") continue;
      const registered = signedRegistration(base64ToBytes(encoded, 16_384), p);
      if (registered && payeeFingerprint(registered) === wanted) return true;
    }
  } catch {
    // Not shown.
  }
  return false;
}

// =============================================================================
// Recipients paid before
// =============================================================================

interface PinStore {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

interface PinScope {
  cluster: string;
  /** The paying wallet's owner key, hex. */
  walletId: string;
}

const PINS_KEY = "audren_payee_pins_v1:";
const MAX_PINS = 2_000;

function loadPins(store: PinStore, scope: PinScope): Array<[string, string]> {
  try {
    const raw: unknown = JSON.parse(store.getItem(`${PINS_KEY}${scope.cluster}:${scope.walletId}`) ?? "[]");
    if (!Array.isArray(raw)) return [];
    return raw.filter((e): e is [string, string] => Array.isArray(e) && typeof e[0] === "string" && /^[0-9a-f]{64}$/.test(String(e[1])));
  } catch {
    return [];
  }
}

/** Fingerprint of the keys this wallet last agreed to pay for the Solana address `owner`, or `null`. */
export function pinnedPayee(store: PinStore, scope: PinScope, owner: string): string | null {
  return loadPins(store, scope).find(([address]) => address === owner)?.[1] ?? null;
}

/** Remembers the keys for the next payment. When storage refuses, the next payment asks again, which is safe. */
export function pinPayee(store: PinStore, scope: PinScope, owner: string, fingerprint: string): void {
  const pins = [...loadPins(store, scope).filter(([address]) => address !== owner), [owner, fingerprint]].slice(-MAX_PINS);
  try {
    store.setItem(`${PINS_KEY}${scope.cluster}:${scope.walletId}`, JSON.stringify(pins));
  } catch {
    // Asked again next time.
  }
}

/** Why the user has to look at the recipient before the payment is made. */
export type PayeeConcern =
  /** First payment to this Solana address; its owner signed the keys. */
  | "first"
  /** The provider could not show that the Solana wallet registered these keys. */
  | "unproven"
  /** These are not the keys this wallet paid before. */
  | "changed"
  /** These are not the keys the user just reviewed and confirmed. */
  | "replaced";

/**
 * The keys this payment may go to without another look: the ones the user just confirmed, and only when nothing
 * was confirmed, the ones paid before. A lookup that falls back to an older pin is not what was confirmed.
 */
export function agreedPayee(p: { confirmed?: string; pinned: string | null }): string | null {
  return p.confirmed ?? p.pinned;
}

export function payeeConcern(p: {
  fingerprint: string;
  /** Fingerprint of the keys the user reviewed for this payment, when they were asked. */
  confirmed?: string;
  /** Fingerprint of the keys paid before, or `null`. */
  pinned: string | null;
  /** The owner key of a saved contact with this address, hex. It stands in for a pin from before pins existed. */
  contactOwnerPkHex?: string;
  ownerPkHex: string;
  /** Whether the user typed a short address, which carries the owner key itself. */
  shortAddress: boolean;
  signed: boolean;
}): PayeeConcern | null {
  if (agreedPayee(p) === p.fingerprint) return null;
  if (p.confirmed !== undefined) return "replaced";
  if (p.pinned !== null || (p.contactOwnerPkHex !== undefined && p.contactOwnerPkHex !== p.ownerPkHex)) return "changed";
  if (!p.signed) return "unproven";
  return p.shortAddress ? null : "first";
}
