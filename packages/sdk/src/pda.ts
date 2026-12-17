/**
 * Pure-TS Base58, SHA-256 helpers, Solana PDA derivation, and Audren PDA seeds.
 */

import { sha256 } from "@noble/hashes/sha2.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  DOM,
  NUM_ESCROW_SHARDS,
  SEEDS,
  SPL_TOKEN_PROGRAM_ID,
} from "./constants.js";
import { kbNew, type DigestKb } from "./poseidon2.js";

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_MAP = new Int8Array(128).fill(-1);
for (let i = 0; i < B58_ALPHABET.length; i++) B58_MAP[B58_ALPHABET.charCodeAt(i)] = i;

const TE = new TextEncoder();
const PDA_MARKER = TE.encode("ProgramDerivedAddress");

export function utf8(s: string): Uint8Array {
  return TE.encode(s);
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function sha256Slices(...parts: Uint8Array[]): Uint8Array {
  return sha256(concatBytes(...parts));
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, "0");
  return s;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error("Odd hex string length");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function base58Encode(bytes: Uint8Array): string {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  let num = 0n;
  for (let i = zeros; i < bytes.length; i++) num = (num << 8n) | BigInt(bytes[i]);
  const chars: string[] = [];
  while (num > 0n) {
    const rem = Number(num % 58n);
    num /= 58n;
    chars.push(B58_ALPHABET[rem]);
  }
  return "1".repeat(zeros) + chars.reverse().join("");
}

export function base58Decode(str: string): Uint8Array {
  let zeros = 0;
  while (zeros < str.length && str[zeros] === "1") zeros++;
  let num = 0n;
  for (let i = zeros; i < str.length; i++) {
    const code = str.charCodeAt(i);
    const v = code < 128 ? B58_MAP[code] : -1;
    if (v < 0) throw new Error(`Invalid base58 character '${str[i]}'`);
    num = num * 58n + BigInt(v);
  }
  const bytes: number[] = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  const out = new Uint8Array(zeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) out[zeros + i] = bytes[bytes.length - 1 - i];
  return out;
}

export function pubkeyBytes(pk: string | Uint8Array): Uint8Array {
  const b = typeof pk === "string" ? base58Decode(pk) : pk;
  if (b.length !== 32) throw new Error(`Expected 32-byte Solana pubkey, got ${b.length}`);
  return b;
}

export function isOnEd25519Curve(bytes: Uint8Array): boolean {
  try {
    ed25519.Point.fromBytes(bytes);
    return true;
  } catch {
    return false;
  }
}

export function createProgramAddress(seeds: Uint8Array[], programId: string | Uint8Array): Uint8Array | null {
  const pid = pubkeyBytes(programId);
  const candidate = sha256Slices(...seeds, pid, PDA_MARKER);
  return isOnEd25519Curve(candidate) ? null : candidate;
}

export interface PdaResult {
  address: string;
  bytes: Uint8Array;
  bump: number;
}

export function findProgramAddress(seeds: Uint8Array[], programId: string | Uint8Array): PdaResult {
  const pid = pubkeyBytes(programId);
  for (let bump = 255; bump >= 0; bump--) {
    const candidate = sha256Slices(...seeds, new Uint8Array([bump]), pid, PDA_MARKER);
    if (!isOnEd25519Curve(candidate)) {
      return { address: base58Encode(candidate), bytes: candidate, bump };
    }
  }
  throw new Error("Unable to find valid PDA bump");
}

function u32le(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, true);
  return b;
}

function u64le(v: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, v, true);
  return b;
}

export function deriveAssetIdKb(mint: string | Uint8Array): DigestKb {
  const d = sha256Slices(utf8(DOM.ASSET_ID), pubkeyBytes(mint));
  const out = new Uint32Array(8);
  const dv = new DataView(d.buffer);
  for (let i = 0; i < 8; i++) out[i] = kbNew(dv.getUint32(i * 4, true));
  return out;
}

export function kemIdFromPk(xwingPk: Uint8Array): Uint8Array {
  return sha256Slices(utf8(DOM.KEM_ID), xwingPk);
}

export const poolPda = (pid: string | Uint8Array): PdaResult =>
  findProgramAddress([utf8(SEEDS.POOL)], pid);

export const vaultAuthPda = (pid: string | Uint8Array): PdaResult =>
  findProgramAddress([utf8(SEEDS.VAULT)], pid);

export const solSinkPda = (pid: string | Uint8Array): PdaResult =>
  findProgramAddress([utf8(SEEDS.SOL_SINK)], pid);

export const escrowPda = (pid: string | Uint8Array, shard: number): PdaResult => {
  if (shard < 0 || shard >= NUM_ESCROW_SHARDS) throw new Error(`Invalid shard ${shard}`);
  return findProgramAddress([utf8(SEEDS.ESCROW), new Uint8Array([shard])], pid);
};

export const ledgerPagePda = (pid: string | Uint8Array, seq: number): PdaResult =>
  findProgramAddress([utf8(SEEDS.LEDGER), u32le(seq)], pid);

export const kemPagePda = (pid: string | Uint8Array, seq: number): PdaResult =>
  findProgramAddress([utf8(SEEDS.KEM), u32le(seq)], pid);

export const vaultGuardPda = (pid: string | Uint8Array, mint: string | Uint8Array): PdaResult =>
  findProgramAddress([utf8(SEEDS.GUARD), pubkeyBytes(mint)], pid);

export const kemKeyRegistryPda = (pid: string | Uint8Array, xwingPk: Uint8Array): PdaResult =>
  findProgramAddress([utf8(SEEDS.KEM_KEY), kemIdFromPk(xwingPk)], pid);

export const ticketPda = (pid: string | Uint8Array, owner: string | Uint8Array, nonce: bigint): PdaResult =>
  findProgramAddress([utf8(SEEDS.TICKET), pubkeyBytes(owner), u64le(nonce)], pid);

export const unwrapPda = (pid: string | Uint8Array, nf0: Uint8Array): PdaResult =>
  findProgramAddress([utf8(SEEDS.UNWRAP), nf0], pid);

export const cardPda = (
  pid: string | Uint8Array,
  lmsRoot: Uint8Array,
  lmsI: Uint8Array,
  recHash: Uint8Array,
): PdaResult => findProgramAddress([utf8(SEEDS.CARD), lmsRoot, lmsI, recHash], pid);

export const drainAuthPda = (pid: string | Uint8Array): PdaResult =>
  findProgramAddress([utf8(SEEDS.DRAIN)], pid);

export const associatedTokenAddress = (
  owner: string | Uint8Array,
  mint: string | Uint8Array,
  tokenProgramId: string | Uint8Array = SPL_TOKEN_PROGRAM_ID,
): PdaResult =>
  findProgramAddress(
    [pubkeyBytes(owner), pubkeyBytes(tokenProgramId), pubkeyBytes(mint)],
    ASSOCIATED_TOKEN_PROGRAM_ID,
  );
