/**
 * Encrypted Vault Backup (`audren-vault-backup/v1`), Durable Pending Operation Journal,
 * Card One-Time Index Tracker, and Restart Reconciliation.
 *
 * Uses standard Web Crypto (`PBKDF2-SHA256` 210,000 iterations + `AES-256-GCM`) with zero
 * external dependencies — runs identically in browsers and Node 22+.
 *
 * Security boundary:
 * - Your 32-byte recovery seed ALWAYS recovers on-chain Vault + Card funds independently.
 * - This encrypted backup additionally preserves off-chain operational state that cannot be
 *   derived from the chain alone: saved Contact Channels (~86% repeat-fee savings), Card LMS
 *   spend counters (prevents accidental one-time index reuse across restarts), pending multi-tx
 *   operations, settled payment history, and active Proof Permission grants/nonces.
 */

import type { AudrenGatewayClient } from "./gateway-client.js";
import type { SavedContactChannel } from "./planner.js";
import type { GmaLedgerState } from "./trees.js";

export const VAULT_BACKUP_VERSION = "audren-vault-backup/v1" as const;
export const MAX_VAULT_BACKUP_BYTES = 2 * 1024 * 1024; // 2 MiB hard parse limit

export type PendingOpKind =
  | "deposit"
  | "transact"
  | "one_way_payout"
  | "card_fund"
  | "card_pay"
  | "card_sweep"
  | "swap"
  | "exit";

export type PendingOpStatus =
  | "preparing"
  | "proving"
  | "uploading"
  | "submitted"
  | "confirmed"
  | "failed"
  | "cancelled_local";

export interface PendingOperationRecord {
  operationId: string;
  cluster: string;
  kind: PendingOpKind;
  label: string;
  mint: string;
  amountAtomic: string;
  destination?: string;
  gatewayUrl?: string;
  /** Proven nullifiers (64-hex each) — if observed in `gma.spentNfs`, settlement is definitively confirmed on-chain! */
  nullifier0Hex?: string;
  nullifier1Hex?: string;
  /** For Spending Card operations, the one-time LMS index reserved so restarts never reuse it. */
  cardPda?: string;
  cardLmsIndex?: number;
  status: PendingOpStatus;
  signatures: string[];
  finalSignature?: string;
  slot?: number;
  errorMessage?: string;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface SettledPaymentHistoryItem {
  id: string;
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
  /** Optional portable Mode 1 receipt JSON string that survives spending. */
  receiptJson?: string;
}

export interface VaultBackupPayload {
  version: typeof VAULT_BACKUP_VERSION;
  createdAtMs: number;
  seedHex: string;
  contacts: SavedContactChannel[];
  /** Map from Card PDA (or card nonce string) to next unused RFC 8554 LMS_H10 index (0..1024). */
  cardNextIndex: Record<string, number>;
  pendingOps: PendingOperationRecord[];
  history: SettledPaymentHistoryItem[];
  /** Optional serialized `WalletPermissionController` / `PermissionProofVerifier` state. */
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

function toB64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function fromB64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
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

/** Generate a stable URL-safe operation ID suitable for Gateway idempotency and local restart reconciliation. */
export function createOperationId(prefix = "op"): string {
  const rnd = new Uint8Array(12);
  globalThis.crypto.getRandomValues(rnd);
  let hex = "";
  for (let i = 0; i < rnd.length; i++) hex += rnd[i].toString(16).padStart(2, "0");
  return `${prefix}_${Date.now().toString(36)}_${hex}`;
}

/** Encrypt full vault seed + operational metadata into a portable password-protected JSON envelope. */
export async function encryptVaultBackup(
  payload: Omit<VaultBackupPayload, "version" | "createdAtMs"> & { createdAtMs?: number },
  passphrase: string,
  iterations = 210_000,
): Promise<EncryptedVaultBackupEnvelope> {
  if (!/^[0-9a-f]{64}$/i.test(payload.seedHex)) {
    throw new Error("seedHex must be exactly 64 hexadecimal characters (32 bytes).");
  }
  if (!Number.isInteger(iterations) || iterations < 100_000) {
    throw new RangeError("PBKDF2 iterations must be >= 100,000");
  }
  const full: VaultBackupPayload = {
    version: VAULT_BACKUP_VERSION,
    createdAtMs: payload.createdAtMs ?? Date.now(),
    seedHex: payload.seedHex.toLowerCase(),
    contacts: payload.contacts,
    cardNextIndex: payload.cardNextIndex,
    pendingOps: payload.pendingOps,
    history: payload.history,
    permissionsState: payload.permissionsState,
  };
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(salt);
  globalThis.crypto.getRandomValues(iv);
  const key = await deriveAesKey(passphrase, salt, iterations);
  const plain = new TextEncoder().encode(JSON.stringify(full));
  const ctBuf = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: toBufferSource(iv), additionalData: new TextEncoder().encode(VAULT_BACKUP_VERSION) },
    key,
    toBufferSource(plain),
  );
  return {
    format: VAULT_BACKUP_VERSION,
    kdf: "PBKDF2-SHA256",
    iterations,
    cipher: "AES-256-GCM",
    saltBase64: toB64(salt),
    ivBase64: toB64(iv),
    ciphertextBase64: toB64(new Uint8Array(ctBuf)),
  };
}

/** Decrypt and strictly validate an `audren-vault-backup/v1` envelope (rejecting wrong passphrase or tampering). */
export async function decryptVaultBackup(
  envelopeOrJson: EncryptedVaultBackupEnvelope | string,
  passphrase: string,
): Promise<VaultBackupPayload> {
  let env: EncryptedVaultBackupEnvelope;
  if (typeof envelopeOrJson === "string") {
    const utf8Bytes = new TextEncoder().encode(envelopeOrJson).byteLength;
    if (utf8Bytes > MAX_VAULT_BACKUP_BYTES) {
      throw new Error(`Backup (${utf8Bytes} UTF-8 bytes) exceeds maximum allowed size (${MAX_VAULT_BACKUP_BYTES} bytes).`);
    }
    env = JSON.parse(envelopeOrJson) as EncryptedVaultBackupEnvelope;
  } else {
    env = envelopeOrJson;
  }
  if (
    !env ||
    env.format !== VAULT_BACKUP_VERSION ||
    env.kdf !== "PBKDF2-SHA256" ||
    env.cipher !== "AES-256-GCM" ||
    !Number.isInteger(env.iterations) ||
    env.iterations < 100_000 ||
    env.iterations > 2_000_000
  ) {
    throw new Error("Unsupported or malformed Audren vault backup envelope.");
  }
  const salt = fromB64(env.saltBase64);
  const iv = fromB64(env.ivBase64);
  const ct = fromB64(env.ciphertextBase64);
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
  const parsed = JSON.parse(new TextDecoder().decode(new Uint8Array(plainBuf))) as VaultBackupPayload;
  if (!parsed || parsed.version !== VAULT_BACKUP_VERSION || !/^[0-9a-f]{64}$/i.test(parsed.seedHex)) {
    throw new Error("Decrypted backup payload failed structural validation.");
  }
  return {
    version: VAULT_BACKUP_VERSION,
    createdAtMs: Number(parsed.createdAtMs) || Date.now(),
    seedHex: parsed.seedHex.toLowerCase(),
    contacts: Array.isArray(parsed.contacts) ? parsed.contacts : [],
    cardNextIndex: parsed.cardNextIndex && typeof parsed.cardNextIndex === "object" ? parsed.cardNextIndex : {},
    pendingOps: Array.isArray(parsed.pendingOps) ? parsed.pendingOps : [],
    history: Array.isArray(parsed.history) ? parsed.history : [],
    permissionsState: parsed.permissionsState,
  };
}

/**
 * Reconcile interrupted/in-flight operations after a browser refresh, crash, or network drop:
 * 1. If a Vault operation's `nullifier0Hex` is present in verified on-chain `gma.spentNfs`, it is
 *    definitively **confirmed on-chain** (never safe to re-submit!).
 * 2. Otherwise, if a `gatewayClient` is supplied and the operation has a Gateway `operationId`,
 *    query `GET /v1/operations/:operationId` to recover signatures/slot/final status cleanly.
 */
export async function reconcilePendingOperations(
  ops: readonly PendingOperationRecord[],
  gma: GmaLedgerState,
  gatewayClient?: Pick<AudrenGatewayClient, "getOperation">,
  nowMs = Date.now(),
): Promise<PendingOperationRecord[]> {
  const out: PendingOperationRecord[] = [];
  for (const op of ops) {
    if (op.status === "confirmed" || op.status === "cancelled_local") {
      out.push(op);
      continue;
    }
    const nf0 = op.nullifier0Hex?.toLowerCase();
    if (nf0 && gma.spentNfs.has(nf0)) {
      out.push({
        ...op,
        status: "confirmed",
        errorMessage: undefined,
        updatedAtMs: nowMs,
      });
      continue;
    }
    if (gatewayClient && op.operationId) {
      try {
        const remote = await gatewayClient.getOperation(op.operationId);
        if (remote) {
          out.push({
            ...op,
            status:
              remote.status === "confirmed"
                ? "confirmed"
                : remote.status === "failed"
                  ? "failed"
                  : remote.status === "in_progress"
                    ? "uploading"
                    : "submitted",
            signatures: remote.signatures.length > 0 ? remote.signatures : op.signatures,
            finalSignature: remote.finalSignature ?? op.finalSignature,
            slot: remote.slot ?? op.slot,
            errorMessage: remote.error ?? op.errorMessage,
            updatedAtMs: nowMs,
          });
          continue;
        }
      } catch {
        // Keep local pending status if gateway is temporarily unreachable; on-chain gMA remains truth.
      }
    }
    out.push(op);
  }
  return out;
}

/**
 * Parse the authoritative on-chain monotonic `next_q` counter (`0..1024`) from a 128-byte
 * `CardState` (`AUDRCARD`) account (`program/src/card.rs`: `next_q: u32` LE at bytes `56..60`).
 * Returns `1024` when the Card has been permanently tombstoned.
 */
export function parseCardStateNextQ(cardAccountData: Uint8Array): number {
  if (cardAccountData.length < 60) {
    throw new RangeError(`CardState account too short: got ${cardAccountData.length} B, expected 128 B`);
  }
  const magic = new TextDecoder().decode(cardAccountData.subarray(0, 8));
  if (magic !== "AUDRCARD") {
    throw new RangeError(`Invalid CardState magic "${magic}" (expected "AUDRCARD")`);
  }
  const dv = new DataView(cardAccountData.buffer, cardAccountData.byteOffset, cardAccountData.byteLength);
  return dv.getUint32(56, true);
}

/**
 * Safely compute the next unused RFC 8554 `LMS_H10` Spending Card index (`0..1023`) from BOTH:
 * - the authoritative on-chain `CardState` (`AUDRCARD`) monotonic `next_q` counter (at bytes `56..60`), OR a numeric `next_q`, AND
 * - any locally reserved index floor from pending/unconfirmed operations (prevents double-signing on restart!).
 */
export function selectNextSafeCardIndex(
  cardStateOrNextQ: Uint8Array | number | null,
  localMinNext = 0,
): number {
  const localFloor = Math.max(0, Math.trunc(localMinNext));
  let onChainNextQ = 0;
  if (typeof cardStateOrNextQ === "number") {
    if (!Number.isInteger(cardStateOrNextQ) || cardStateOrNextQ < 0) {
      throw new RangeError(`Invalid on-chain next_q: ${cardStateOrNextQ}`);
    }
    onChainNextQ = cardStateOrNextQ;
  } else if (cardStateOrNextQ instanceof Uint8Array) {
    onChainNextQ = parseCardStateNextQ(cardStateOrNextQ);
  }
  const nextQ = Math.max(onChainNextQ, localFloor);
  if (nextQ >= 1024) {
    throw new Error("Spending Card exhausted or tombstoned (next_q >= 1,024); sweep and open a fresh Card nonce.");
  }
  return nextQ;
}
