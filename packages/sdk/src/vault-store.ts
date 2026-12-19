/**
 * Encrypted Vault Backup (`audren-vault-backup/v1`), Durable Pending Operation Journal,
 * Monotonic WOTS+ Card Tap Tracker, and Restart Reconciliation.
 *
 * Uses standard Web Crypto (`PBKDF2-SHA256` 210,000 iterations + `AES-256-GCM`) with zero
 * external dependencies — runs identically in browsers and Node 22+.
 */

import { CARD_MAX_TAPS } from "./constants.js";
import type { AudrenGatewayClient } from "./gateway-client.js";
import { hexToBytes } from "./pda.js";
import type { SavedContactChannel } from "./planner.js";
import { parseCardState, type ImtClient } from "./trees.js";

export const VAULT_BACKUP_VERSION = "audren-vault-backup/v1" as const;
export const MAX_VAULT_BACKUP_BYTES = 2 * 1024 * 1024;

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
  nullifier1Hex?: string;
  nullifier2Hex?: string;
  cardPda?: string;
  cardTapIndex?: number;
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

export function createOperationId(prefix = "op"): string {
  const rnd = new Uint8Array(12);
  globalThis.crypto.getRandomValues(rnd);
  let hex = "";
  for (let i = 0; i < rnd.length; i++) hex += rnd[i].toString(16).padStart(2, "0");
  return `${prefix}_${Date.now().toString(36)}_${hex}`;
}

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
    cardNextTap: payload.cardNextTap,
    pendingOps: payload.pendingOps,
    history: payload.history,
    permissionsState: payload.permissionsState,
  };
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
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
    cardNextTap: parsed.cardNextTap && typeof parsed.cardNextTap === "object" ? parsed.cardNextTap : {},
    pendingOps: Array.isArray(parsed.pendingOps) ? parsed.pendingOps : [],
    history: Array.isArray(parsed.history) ? parsed.history : [],
    permissionsState: parsed.permissionsState,
  };
}

export async function reconcilePendingOperations(
  ops: readonly PendingOperationRecord[],
  spentNullifiers: ReadonlySet<string> | ImtClient,
  gatewayClient?: Pick<AudrenGatewayClient, "getOperation">,
  nowMs = Date.now(),
): Promise<PendingOperationRecord[]> {
  const isSpent = (hex: string): boolean => {
    if (spentNullifiers instanceof Set || typeof (spentNullifiers as ReadonlySet<string>).has === "function") {
      return (spentNullifiers as ReadonlySet<string>).has(hex.toLowerCase());
    }
    return (spentNullifiers as ImtClient).contains(hexToBytes(hex));
  };

  const out: PendingOperationRecord[] = [];
  for (const op of ops) {
    if (op.status === "confirmed" || op.status === "cancelled_local") {
      out.push(op);
      continue;
    }
    if (op.nullifier1Hex && isSpent(op.nullifier1Hex)) {
      out.push({ ...op, status: "confirmed", errorMessage: undefined, updatedAtMs: nowMs });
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
        // On-chain IMT state remains authoritative when gateway is unreachable.
      }
    }
    out.push(op);
  }
  return out;
}

/** Parse authoritative monotonic `next_tap` (`0..1024`) from `CardAccount` (`AUDRCRD1`) or `1024` for `AUDRCDCL` tombstone. */
export function parseCardAccountNextTap(cardAccountData: Uint8Array): number {
  const parsed = parseCardState(cardAccountData);
  return parsed.tombstone ? CARD_MAX_TAPS : parsed.nextTap;
}

/** Safely compute the next monotonic WOTS+ tap index (`0..1023`), NEVER rewinding below `localMinNext`. */
export function selectNextSafeCardTap(
  cardStateOrNextTap: Uint8Array | number | null,
  localMinNext = 0,
): number {
  const localFloor = Math.max(0, Math.trunc(localMinNext));
  let onChainNext = 0;
  if (typeof cardStateOrNextTap === "number") {
    if (!Number.isInteger(cardStateOrNextTap) || cardStateOrNextTap < 0) {
      throw new RangeError(`Invalid on-chain nextTap: ${cardStateOrNextTap}`);
    }
    onChainNext = cardStateOrNextTap;
  } else if (cardStateOrNextTap instanceof Uint8Array) {
    onChainNext = parseCardAccountNextTap(cardStateOrNextTap);
  }
  const nextTap = Math.max(onChainNext, localFloor);
  if (nextTap >= CARD_MAX_TAPS) {
    throw new Error("Spending Card exhausted or permanently closed (nextTap >= 1,024); reclaim or open a fresh Card.");
  }
  return nextTap;
}
