/**
 * Encrypted Vault Backup (`audren-vault-backup/v2`), Durable Pending Operation Journal,
 * Monotonic WOTS+ Card Tap Tracker, and Restart Reconciliation.
 *
 * Uses standard Web Crypto (`PBKDF2-SHA256` 600,000 iterations + `AES-256-GCM`) with zero
 * external dependencies — runs identically in browsers and Node 22+.
 */

import { CARD_MAX_TAPS } from "./constants.js";
import type { AudrenGatewayClient } from "./gateway-client.js";
import { judgeSpend } from "./internal.js";
import { bytesToHex, hexToBytes } from "./pda.js";
import type { SavedContactChannel } from "./planner.js";
import { base64ToBytes, bytesToBase64 } from "./solana-tx.js";
import { parseCardState, type ImtClient, type SpendOutcome } from "./trees.js";

export const VAULT_BACKUP_VERSION = "audren-vault-backup/v2" as const;
export const MAX_VAULT_BACKUP_BYTES = 2 * 1024 * 1024;
/** Default work factor of a backup file: whoever obtains the file can guess passphrases offline. */
export const VAULT_BACKUP_KDF_ITERATIONS = 600_000;
/** Work factors a backup may be made with and restored from; the upper bound keeps a hostile file from freezing the device. */
const MIN_KDF_ITERATIONS = 100_000;
const MAX_KDF_ITERATIONS = 2_000_000;

export type PendingOpKind =
  | "deposit"
  | "spend"
  | "card_fund"
  | "card_pay"
  | "card_swap"
  | "card_reclaim"
  | "swap"
  | "heavy_defi"
  | "exit";

export type PendingOpStatus =
  | "preparing"
  | "proving"
  | "uploading"
  | "submitted"
  | "confirmed"
  | "failed"
  /** Can no longer land, and chain state cannot tell whether it did (e.g. a later card tap moved the counter past it). */
  | "outcome_unknown"
  | "cancelled_local";

/**
 * One journaled operation. `status` reaches `"confirmed"` or `"failed"` ONLY on evidence read from
 * Solana (see `reconcilePendingOperations`); what a gateway reports lives in `gatewayReported*` and is
 * never treated as settlement.
 */
export interface PendingOperationRecord {
  operationId: string;
  /** As `canonicalClusterName` gives it, so that records can be compared. */
  cluster: string;
  kind: PendingOpKind;
  label: string;
  mint: string;
  amountAtomic: string;
  destination?: string;
  /** Set when the operation was handed to a gateway; absent for transactions the wallet broadcast itself. */
  gatewayUrl?: string;
  nullifier1Hex?: string;
  nullifier2Hex?: string;
  cardPda?: string;
  cardTapIndex?: number;
  /** Last slot at which the proof or card tap can still land (`validUntilSlot` / `expirySlot`). */
  validUntilSlot?: number;
  /**
   * Commitments (lowercase hex) of the notes THIS operation creates (change and recipient). They tell
   * this operation apart from any other spend of the same input note.
   */
  outputCommitmentsHex?: string[];
  status: PendingOpStatus;
  /** `"chain"` once `reconcilePendingOperations` settled this record from Solana evidence; such a record never changes again. */
  settledBy?: "chain";
  signatures: string[];
  finalSignature?: string;
  slot?: number;
  errorMessage?: string;
  /** The gateway's own latest report — unverified, shown as such. */
  gatewayReportedStatus?: "in_progress" | "submitted" | "confirmed" | "failed";
  gatewayReportedError?: string;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface SettledPaymentHistoryItem {
  id: string;
  /** As `canonicalClusterName` gives it, so that records can be compared. */
  cluster: string;
  kind: PendingOpKind;
  label: string;
  mint: string;
  amountAtomic: string;
  destination?: string;
  finalSignature: string;
  status?: "confirmed" | "submitted";
  slot?: number;
  timestampMs: number;
  receiptJson?: string;
}

export interface VaultBackupPayload {
  version: typeof VAULT_BACKUP_VERSION;
  createdAtMs: number;
  seedHex: string;
  contacts: SavedContactChannel[];
  /** Map from Card PDA to next unused WOTS+ tap index (`0..1024`). */
  cardNextTap: Record<string, number>;
  pendingOps: PendingOperationRecord[];
  history: SettledPaymentHistoryItem[];
  permissionsState?: unknown;
}

export interface EncryptedVaultBackupEnvelope {
  format: typeof VAULT_BACKUP_VERSION;
  kdf: "PBKDF2-SHA256";
  iterations: number;
  cipher: "AES-256-GCM";
  saltBase64: string;
  ivBase64: string;
  ciphertextBase64: string;
}

function toBufferSource(u8: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(u8.byteLength));
  copy.set(u8);
  return copy;
}

async function deriveAesKey(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  if (!passphrase || passphrase.length < 8) {
    throw new Error("Backup passphrase must be at least 8 characters.");
  }
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error("Web Crypto SubtleCrypto is unavailable in this environment.");
  const keyMat = await subtle.importKey("raw", new TextEncoder().encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "PBKDF2", salt: toBufferSource(salt), iterations, hash: "SHA-256" },
    keyMat,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export function createOperationId(prefix = "op"): string {
  const rnd = new Uint8Array(12);
  globalThis.crypto.getRandomValues(rnd);
  return `${prefix}_${Date.now().toString(36)}_${bytesToHex(rnd)}`;
}

function isAcceptedIterations(n: number): boolean {
  return Number.isInteger(n) && n >= MIN_KDF_ITERATIONS && n <= MAX_KDF_ITERATIONS;
}

/**
 * The part a backup lacks, if any. Such a backup is neither written nor restored: a list that was lost would come back as an
 * empty one, and a Card without its counter would sign with a key it has used before.
 */
function missingBackupPart(p: Partial<Record<keyof VaultBackupPayload, unknown>>): string | undefined {
  if (typeof p.seedHex !== "string" || !/^[0-9a-f]{64}$/i.test(p.seedHex)) return "seedHex (64 hexadecimal characters)";
  if (typeof p.createdAtMs !== "number" || !Number.isFinite(p.createdAtMs)) return "createdAtMs";
  const taps = p.cardNextTap;
  if (!taps || typeof taps !== "object" || Array.isArray(taps) || !Object.values(taps).every((n) => Number.isInteger(n) && n >= 0 && n <= CARD_MAX_TAPS)) {
    return `cardNextTap (a whole number from 0 to ${CARD_MAX_TAPS} for every Card)`;
  }
  return (["contacts", "pendingOps", "history"] as const).find((name) => !Array.isArray(p[name]));
}

export async function encryptVaultBackup(
  payload: Omit<VaultBackupPayload, "version" | "createdAtMs"> & { createdAtMs?: number },
  passphrase: string,
  iterations = VAULT_BACKUP_KDF_ITERATIONS,
): Promise<EncryptedVaultBackupEnvelope> {
  if (!isAcceptedIterations(iterations)) {
    throw new RangeError("PBKDF2 iterations must be an integer in 100,000..=2,000,000");
  }
  const full: VaultBackupPayload = {
    version: VAULT_BACKUP_VERSION,
    createdAtMs: payload.createdAtMs ?? Date.now(),
    seedHex: String(payload.seedHex).toLowerCase(),
    contacts: payload.contacts,
    cardNextTap: payload.cardNextTap,
    pendingOps: payload.pendingOps,
    history: payload.history,
    permissionsState: payload.permissionsState,
  };
  const missing = missingBackupPart(full);
  if (missing) throw new Error(`This backup would lack ${missing}. Nothing was written. Pass an empty list for what you do not have.`);
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(passphrase, salt, iterations);
  const plain = new TextEncoder().encode(JSON.stringify(full));
  const ctBuf = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: toBufferSource(iv), additionalData: new TextEncoder().encode(VAULT_BACKUP_VERSION) },
    key,
    toBufferSource(plain),
  );
  const envelope: EncryptedVaultBackupEnvelope = {
    format: VAULT_BACKUP_VERSION,
    kdf: "PBKDF2-SHA256",
    iterations,
    cipher: "AES-256-GCM",
    saltBase64: bytesToBase64(salt),
    ivBase64: bytesToBase64(iv),
    ciphertextBase64: bytesToBase64(new Uint8Array(ctBuf)),
  };
  const fileBytes = JSON.stringify(envelope, null, 2).length;
  if (fileBytes > MAX_VAULT_BACKUP_BYTES) {
    throw new RangeError(`Backup would be ${fileBytes} B, more than the ${MAX_VAULT_BACKUP_BYTES} B a restore accepts.`);
  }
  return envelope;
}

export async function decryptVaultBackup(
  envelopeOrJson: EncryptedVaultBackupEnvelope | string,
  passphrase: string,
): Promise<VaultBackupPayload> {
  let env: EncryptedVaultBackupEnvelope;
  if (typeof envelopeOrJson === "string") {
    const utf8Bytes = new TextEncoder().encode(envelopeOrJson).byteLength;
    if (utf8Bytes > MAX_VAULT_BACKUP_BYTES) {
      throw new Error(`Backup (${utf8Bytes} B) exceeds maximum allowed size (${MAX_VAULT_BACKUP_BYTES} B).`);
    }
    env = JSON.parse(envelopeOrJson) as EncryptedVaultBackupEnvelope;
  } else {
    env = envelopeOrJson;
    const fields = [env?.saltBase64, env?.ivBase64, env?.ciphertextBase64];
    if (fields.some((f) => typeof f !== "string") || fields.reduce((n, f) => n + (f as string).length, 0) > MAX_VAULT_BACKUP_BYTES) {
      throw new Error(`Backup exceeds maximum allowed size (${MAX_VAULT_BACKUP_BYTES} B).`);
    }
  }
  if (
    !env ||
    env.format !== VAULT_BACKUP_VERSION ||
    env.kdf !== "PBKDF2-SHA256" ||
    env.cipher !== "AES-256-GCM" ||
    !isAcceptedIterations(env.iterations)
  ) {
    throw new Error("Unsupported or malformed Audren vault backup envelope.");
  }
  const salt = base64ToBytes(env.saltBase64);
  const iv = base64ToBytes(env.ivBase64);
  const ct = base64ToBytes(env.ciphertextBase64);
  if (salt.length !== 16 || iv.length !== 12 || ct.length < 16) {
    throw new Error("Corrupted backup salt, IV, or ciphertext.");
  }
  const key = await deriveAesKey(passphrase, salt, env.iterations);
  let plainBuf: ArrayBuffer;
  try {
    plainBuf = await globalThis.crypto.subtle.decrypt(
      { name: "AES-GCM", iv: toBufferSource(iv), additionalData: new TextEncoder().encode(VAULT_BACKUP_VERSION) },
      key,
      toBufferSource(ct),
    );
  } catch {
    throw new Error("Failed to decrypt backup: wrong passphrase or corrupted file.");
  }
  const parsed = JSON.parse(new TextDecoder().decode(new Uint8Array(plainBuf))) as VaultBackupPayload | null;
  const missing = parsed?.version === VAULT_BACKUP_VERSION ? missingBackupPart(parsed) : "its version";
  if (!parsed || missing) throw new Error(`The passphrase is right, but this backup is not complete: it lacks ${missing}. Use another backup, or recover from the seed.`);
  const { createdAtMs, seedHex, contacts, cardNextTap, pendingOps, history, permissionsState } = parsed;
  return { version: VAULT_BACKUP_VERSION, createdAtMs, seedHex: seedHex.toLowerCase(), contacts, cardNextTap, pendingOps, history, permissionsState };
}

export interface ReconcileEvidence {
  /** Asked for its own report of each operation; the answer is recorded, never trusted as settlement. */
  gatewayClient?: Pick<AudrenGatewayClient, "getOperation">;
  /** Solana RPC used to read the outcome of the final signature of transactions the wallet broadcast itself. */
  rpc?: { getSignatureOutcomes(signatures: readonly string[]): Promise<Array<{ outcome: "landed" | "failed" | "unknown"; slot?: number }>> };
  /**
   * What Solana shows per Spending Card address: the `next_tap` of a live card account, or `"closed"` for
   * the tombstone a closed card leaves (`parseCardState(...).tombstone`), which can take no more taps and
   * no longer says which ones landed. Leave out a card that could not be read.
   */
  cardNextTaps?: ReadonlyMap<string, number | "closed">;
  /** True when a note commitment (hex) is a leaf of the ledger the caller synced and verified. */
  hasLeafCommitment?: (commitmentHex: string) => boolean;
  /**
   * A Solana slot that every piece of chain evidence in this call is at least as recent as: the lowest of
   * the slots the spent set, the card counters and the leaf lookup were read at (`findNullifiersOnChain`
   * and `findLeafCommitmentsOnChain` return theirs as `asOfSlot`). An operation whose effect is missing
   * from evidence newer than its `validUntilSlot` can never land. Without it nothing is concluded from
   * an effect that is missing, and the record stays pending.
   */
  asOfSlot?: number;
  /**
   * True only when `spentNullifiers` and `hasLeafCommitment` come from ONE verified ledger (the result of
   * a single `syncLedger`). A spent note whose outputs are missing from the same ledger was spent by
   * something else, and that is known at once. Two separate reads cannot show it: the spend may have
   * landed between them.
   */
  oneLedger?: boolean;
  nowMs?: number;
}

function normHex(hex: string): string {
  const h = hex.trim().toLowerCase();
  return h.startsWith("0x") ? h.slice(2) : h;
}

/**
 * Brings journaled operations up to date from chain evidence.
 *
 * An operation that was handed off (`"uploading"`, `"submitted"`, or a `"confirmed"` nobody verified)
 * becomes `"confirmed"` only when Solana shows ITS effect:
 *   - its nullifiers are in the spent set AND, when the record lists `outputCommitmentsHex`, its
 *     own output notes are on chain. A spent nullifier alone says only that SOME spend of that note
 *     landed, so such a record stays pending until `hasLeafCommitment` is supplied. A record without
 *     output commitments is attributed the spend of its note, unless another record used the same note:
 *     record them whenever the operation creates notes. `findSpendOutcome` judges one payment by the same rule;
 *   - its Spending Card's on-chain `next_tap` is exactly one past the tap it signed. A higher counter says only that a
 *     later tap landed: this one may have paid before it, or been skipped. The card's transaction history tells which;
 *   - (wallet-broadcast only) its `finalSignature` landed.
 * It becomes `"failed"` only when its effect is absent AND can no longer happen: `validUntilSlot` had
 * passed as of `asOfSlot`, one ledger (`oneLedger`) shows the input note spent without this operation's
 * outputs, or (wallet-broadcast, nothing else to watch) its final signature failed. A tap whose card
 * counter has moved more than one past it, or whose card has been closed, becomes `"outcome_unknown"`.
 *
 * Every state reached from chain evidence is marked `settledBy: "chain"` and never changes again: a
 * later call with an older or partial view cannot undo it. A gateway's report — including
 * `"confirmed"` and `"failed"` — is stored in `gatewayReportedStatus` and moves `status` no further
 * than `"submitted"`; a gateway-relayed record that claims `"confirmed"` without chain evidence is put
 * back to `"submitted"`.
 */
export async function reconcilePendingOperations(
  ops: readonly PendingOperationRecord[],
  spentNullifiers: ReadonlySet<string> | ImtClient,
  evidence: ReconcileEvidence = {},
): Promise<PendingOperationRecord[]> {
  const nowMs = evidence.nowMs ?? Date.now();
  const asOfSlot =
    typeof evidence.asOfSlot === "number" && Number.isSafeInteger(evidence.asOfSlot) && evidence.asOfSlot >= 0 ? evidence.asOfSlot : undefined;
  const isSpent = (nf: string): boolean => ("has" in spentNullifiers ? spentNullifiers.has(nf) : spentNullifiers.contains(hexToBytes(nf)));
  const tooLate = (op: PendingOperationRecord): boolean =>
    op.validUntilSlot !== undefined && asOfSlot !== undefined && asOfSlot > op.validUntilSlot;
  const settle = (op: PendingOperationRecord, status: "confirmed" | "failed" | "outcome_unknown", errorMessage?: string, slot?: number): PendingOperationRecord => ({
    ...op,
    status,
    settledBy: "chain",
    errorMessage,
    ...(slot !== undefined ? { slot } : {}),
    updatedAtMs: nowMs,
  });

  const nullifiersOf = (op: PendingOperationRecord): string[] =>
    [op.nullifier1Hex, op.nullifier2Hex].flatMap((nf) => (nf ? [normHex(nf)] : []));
  /** `undefined` when the record names no note, or something that is not a nullifier: its absence from the spent set says nothing. */
  const judge = (op: PendingOperationRecord): SpendOutcome | undefined => {
    if (op.settledBy === "chain" && op.status !== "outcome_unknown") return op.status === "confirmed" ? "landed" : "failed";
    const nullifiers = nullifiersOf(op);
    if (!op.nullifier1Hex || !nullifiers.every((nf) => /^[0-9a-f]{64}$/.test(nf))) return undefined;
    const wanted = (op.outputCommitmentsHex ?? []).map(normHex);
    const outputs = wanted.length === 0 ? [] : evidence.hasLeafCommitment && wanted.map(evidence.hasLeafCommitment);
    return judgeSpend({ spent: nullifiers.map(isSpent), outputs, sameView: evidence.oneLedger === true, tooLate: tooLate(op) });
  };
  const wasHandedOff = (op: PendingOperationRecord): boolean =>
    op.settledBy === "chain" || op.status === "uploading" || op.status === "submitted" || op.status === "confirmed";

  const out: PendingOperationRecord[] = [];
  for (const op of ops) {
    // Settled from chain evidence, withdrawn locally, failed before hand-off, or never handed off: nothing to learn.
    if (op.settledBy === "chain" || !wasHandedOff(op)) {
      out.push(op);
      continue;
    }

    // 1. The operation's own effect on chain.
    if (op.nullifier1Hex) {
      let outcome = judge(op);
      if (outcome === "spent") {
        // Its note is gone, and it created none to recognize it by. Then it was this one, unless another record took the note.
        const own = nullifiersOf(op);
        const rivals = ops.filter((other) => other !== op && wasHandedOff(other) && nullifiersOf(other).some((nf) => own.includes(nf))).map(judge);
        if (rivals.includes("landed")) outcome = "failed";
        else if (rivals.every((rival) => rival === "failed")) outcome = "landed";
        else if (!rivals.includes("open") && (op.gatewayUrl || !op.finalSignature)) {
          out.push(settle(op, "outcome_unknown", "Its note was spent, but more than one operation used that note and none of them left a note to tell which one landed. Look at the account it pays before you pay again."));
          continue;
        }
      }
      if (outcome === "landed") {
        out.push(settle(op, "confirmed"));
        continue;
      }
      if (outcome === "failed") {
        const taken = nullifiersOf(op).some(isSpent);
        out.push(
          settle(op, "failed", taken ? "The input note was spent by a different transaction; this one did not land." : "Expired before it landed on Solana; nothing was spent."),
        );
        continue;
      }
    } else if (op.cardPda && op.cardTapIndex !== undefined && evidence.cardNextTaps?.has(op.cardPda)) {
      const nextTap = evidence.cardNextTaps.get(op.cardPda) as number | "closed";
      if (nextTap === "closed") {
        out.push(settle(op, "outcome_unknown", "The card was closed, so this tap can no longer land, and a closed card does not say which taps did. Look for it in the card's transaction history before you pay again."));
        continue;
      }
      if (nextTap === op.cardTapIndex + 1) {
        out.push(settle(op, "confirmed"));
        continue;
      }
      if (nextTap > op.cardTapIndex + 1) {
        out.push(settle(op, "outcome_unknown", "The card's counter is past this tap, so it can no longer land, but the counter does not say whether it did. Look for it in the card's transaction history before you pay again."));
        continue;
      }
      if (tooLate(op)) {
        out.push(settle(op, "failed", "Expired before it landed on Solana; the card was not charged."));
        continue;
      }
    }

    // 2. Wallet-broadcast transactions: the final signature is the wallet's own, so its outcome is evidence.
    //    A failed signature settles only an operation with no nullifier or tap to watch: a proof that
    //    appeared in a failed transaction is public and can still land in another one until it expires.
    if (!op.gatewayUrl && op.finalSignature && evidence.rpc) {
      try {
        const [res] = await evidence.rpc.getSignatureOutcomes([op.finalSignature]);
        if (res?.outcome === "landed") {
          out.push(settle(op, "confirmed", undefined, res.slot ?? op.slot));
          continue;
        }
        if (res?.outcome === "failed" && !op.nullifier1Hex && op.cardTapIndex === undefined) {
          out.push(settle(op, "failed", "Transaction failed on Solana.", res.slot ?? op.slot));
          continue;
        }
      } catch {
        // RPC unreachable: the record keeps its current state.
      }
    }

    // 3. No settling evidence. Only a gateway's word could have confirmed a relayed record without it,
    //    so that one goes back to "submitted"; a record the wallet broadcast itself keeps its state.
    let next: PendingOperationRecord =
      op.status === "confirmed" && op.gatewayUrl ? { ...op, status: "submitted", updatedAtMs: nowMs } : op;
    const sameGateway =
      !evidence.gatewayClient ||
      !("baseUrl" in evidence.gatewayClient) ||
      (evidence.gatewayClient as { baseUrl?: string }).baseUrl === op.gatewayUrl?.replace(/\/+$/, "");
    if (evidence.gatewayClient && sameGateway && op.gatewayUrl && op.operationId) {
      try {
        const remote = await evidence.gatewayClient.getOperation(op.operationId);
        if (remote) {
          next = {
            ...next,
            status: remote.status === "in_progress" ? (next.status === "submitted" ? "submitted" : "uploading") : "submitted",
            gatewayReportedStatus: remote.status,
            gatewayReportedError: remote.error,
            signatures: remote.signatures.length > 0 ? remote.signatures : next.signatures,
            finalSignature: remote.finalSignature ?? next.finalSignature,
            updatedAtMs: nowMs,
          };
        }
      } catch {
        // Gateway unreachable: chain evidence remains the only authority.
      }
    }
    out.push(next);
  }
  return out;
}

/** The next unused tap (`0..1024`) a Card account states; `1024`, none left, for a closed Card. */
export function parseCardAccountNextTap(cardAccountData: Uint8Array): number {
  const parsed = parseCardState(cardAccountData);
  return parsed.tombstone ? CARD_MAX_TAPS : parsed.nextTap;
}

/**
 * The next tap (`0..1023`) that neither the Card's account nor this device's own record has used. Two payments signed with one
 * tap let anyone forge a third, so an account that was not read is refused, not taken for an unused Card.
 */
export function selectNextSafeCardTap(
  cardStateOrNextTap: Uint8Array | number | null | undefined,
  localMinNext = 0,
): number {
  if (cardStateOrNextTap === null || cardStateOrNextTap === undefined) {
    throw new Error("The Card's account was not found, so its used taps are not known. Nothing was signed. Check the address and the RPC, then try again.");
  }
  const onChainNext = typeof cardStateOrNextTap === "number" ? cardStateOrNextTap : parseCardAccountNextTap(cardStateOrNextTap);
  for (const [name, tap] of [["on-chain nextTap", onChainNext], ["localMinNext", localMinNext]] as const) {
    if (!Number.isInteger(tap) || tap < 0 || tap > CARD_MAX_TAPS) {
      throw new RangeError(`Invalid ${name}: ${tap} is not a whole number from 0 to ${CARD_MAX_TAPS}. Nothing was signed.`);
    }
  }
  const nextTap = Math.max(onChainNext, localMinNext);
  if (nextTap >= CARD_MAX_TAPS) {
    throw new Error("Spending Card exhausted or permanently closed (nextTap >= 1,024); reclaim or open a fresh Card.");
  }
  return nextTap;
}
