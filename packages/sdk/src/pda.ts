/**
 * Pure-TS Base58, SHA-256 helpers, canonical Solana PDA derivation, and all 19 Audren PDAs.
 * Matches `crates/audren-client/src/pda.rs` and `program/src/lib.rs` byte-for-byte.
 */

import { sha256 } from "@noble/hashes/sha2.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  BPF_LOADER_UPGRADEABLE_ID,
  CLUSTER_ID_DEVNET,
  CLUSTER_ID_MAINNET,
  IMT_SHARDS,
  KB_P,
  MAX_ASSET_ID_ATTEMPT,
  SEEDS,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  XWING_PK_LEN,
} from "./constants.js";
import { digestToBytes, type AssetIdKb, type DigestKb } from "./poseidon2.js";

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_MAP = new Int8Array(128).fill(-1);
for (let i = 0; i < B58_ALPHABET.length; i++) B58_MAP[B58_ALPHABET.charCodeAt(i)] = i;

const TE = new TextEncoder();
const PDA_MARKER = TE.encode("ProgramDerivedAddress");

export function utf8(s: string): Uint8Array {
  return TE.encode(s);
}

// The encoders below throw on a value that does not fit, where `DataView` would wrap it silently.

export function u16le(v: number): Uint8Array {
  if (!Number.isInteger(v) || v < 0 || v > 0xffff) throw new RangeError(`u16 out of range: ${v}`);
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, v, true);
  return b;
}

export function u32le(v: number): Uint8Array {
  if (!Number.isInteger(v) || v < 0 || v > 0xffff_ffff) throw new RangeError(`u32 out of range: ${v}`);
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v, true);
  return b;
}

export const U64_MAX = (1n << 64n) - 1n;

export function u64le(v: bigint): Uint8Array {
  if (v < 0n || v > U64_MAX) throw new RangeError(`u64 out of range: ${v}`);
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, v, true);
  return b;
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

/** Reads the internal type of a typed array, which unlike `constructor` cannot be set and is the same across realms. */
const typedArrayTag = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), Symbol.toStringTag)!.get!;

/**
 * True when `value` really is a `Uint8Array` of exactly `length` bytes. Proofs and receipts often arrive as parsed
 * JSON, where an array, a hex string or a plain object can carry any `length` and still index like bytes.
 */
export function isByteArray(value: unknown, length: number): value is Uint8Array {
  return typedArrayTag.call(value) === "Uint8Array" && (value as Uint8Array).length === length;
}

export function bytesCompare(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

export function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, "0");
  return s;
}

/** Decodes hex text without a `0x` prefix. Throws on an odd length or on any character that is not a hex digit. */
export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error("Odd hex string length");
  if (/[^0-9a-f]/i.test(hex)) throw new Error("Invalid hex character");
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

/** Longest base58 text the SDK ever decodes: a 64-byte signature or secret key is at most 88 characters. */
export const BASE58_MAX_CHARS = 128;

/**
 * Decodes base58 from an untrusted source. Input longer than `maxChars` is rejected before any
 * big-integer work, because decoding cost grows quadratically with length.
 */
export function base58Decode(str: string, maxChars: number = BASE58_MAX_CHARS): Uint8Array {
  if (typeof str !== "string") throw new TypeError("base58 input must be a string");
  if (str.length > maxChars) throw new RangeError(`base58 input exceeds ${maxChars} characters`);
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
  const b = typeof pk === "string" ? base58Decode(pk, 44) : pk;
  if (b.length !== 32) throw new Error(`Expected 32-byte Solana pubkey, got ${b.length}`);
  return b;
}

/** True when `value` is base58 text that decodes to exactly 32 bytes (a Solana address). */
export function isPubkeyString(value: unknown): value is string {
  if (typeof value !== "string" || value.length < 32 || value.length > 44) return false;
  try {
    return base58Decode(value, 44).length === 32;
  } catch {
    return false;
  }
}

/** True when `value` is base58 text that decodes to exactly 64 bytes: an Ed25519 transaction signature. */
export function isTxSignature(value: unknown): value is string {
  if (typeof value !== "string" || value.length < 64 || value.length > 88) return false;
  try {
    return base58Decode(value, 88).length === 64;
  } catch {
    return false;
  }
}

/** Base58 length of a 2,420-byte ML-DSA-44 signature: at most `ceil(2420 * log(256) / log(58))` characters. */
const ML_DSA_44_SIG_B58_MAX_CHARS = 3_305;

/**
 * True when `value` is a signature an RPC node or a gateway may report for a transaction: 64 bytes
 * (Ed25519 fee payer) or 2,420 bytes (ML-DSA-44 fee payer of a V2 transaction), in base58.
 */
export function isFeePayerSignature(value: unknown): value is string {
  if (isTxSignature(value)) return true;
  if (typeof value !== "string" || value.length < 2_420 || value.length > ML_DSA_44_SIG_B58_MAX_CHARS) return false;
  try {
    return base58Decode(value, ML_DSA_44_SIG_B58_MAX_CHARS).length === 2_420;
  } catch {
    return false;
  }
}

const U64_DECIMAL = /^(0|[1-9]\d{0,19})$/;

/**
 * Parses an untrusted canonical decimal string as a u64. Anything else (signs, exponents, hex,
 * leading zeros, more than 20 digits, values above u64::MAX) returns `null` without big-integer work.
 */
export function parseU64Decimal(value: unknown): bigint | null {
  if (typeof value !== "string" || !U64_DECIMAL.test(value)) return null;
  const n = BigInt(value);
  return n <= U64_MAX ? n : null;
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

/** Derive a canonical 8-limb KoalaBear `DigestKb` from SHA-256 rejection sampling (`< KB_P`). */
export function digestFromSeed(tag: string | Uint8Array, seed: Uint8Array): DigestKb {
  const tagBytes = typeof tag === "string" ? utf8(tag) : tag;
  const out = new Uint32Array(8);
  let ctr = 0;
  let filled = 0;
  while (filled < 8) {
    const d = sha256Slices(tagBytes, seed, u32le(ctr));
    ctr++;
    const dv = new DataView(d.buffer, d.byteOffset, 32);
    for (let i = 0; i < 8 && filled < 8; i++) {
      const raw = dv.getUint32(i * 4, true) & 0x7fff_ffff;
      if (raw < KB_P) {
        out[filled++] = raw;
      }
    }
  }
  return out;
}

/** A token as Audren names it. `attempt` is 0 unless a colliding mint already took the vault of attempt 0 (`findAsset`). */
export interface AssetRef {
  /** Base58 mint, or `SYSTEM_PROGRAM_ID` for native SOL. */
  mint: string;
  decimals: number;
  attempt?: number;
}

/**
 * The asset a note is in: a 62-bit hash of the token's mint, its decimals and `attempt`.
 *
 * `decimals` has no default. It is part of the id, so a wrong value (from an RPC, for example) gives the id of another
 * asset, which no vault and no note has, instead of a wrong amount. Native SOL is the zero mint with 9 decimals and attempt 0.
 */
export function deriveAssetId(mint: string | Uint8Array, decimals: number, attempt = 0): AssetIdKb {
  const mintBytes = pubkeyBytes(mint);
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 255) {
    throw new RangeError("deriveAssetId needs the token's decimals (0..=255), as its mint account states them");
  }
  if (!Number.isInteger(attempt) || attempt < 0 || attempt > MAX_ASSET_ID_ATTEMPT) {
    throw new RangeError(`Asset id attempt must be 0..=${MAX_ASSET_ID_ATTEMPT}`);
  }
  if (mintBytes.every((b) => b === 0) && (decimals !== 9 || attempt !== 0)) {
    throw new RangeError("Native SOL has 9 decimals and attempt 0");
  }
  const d = digestFromSeed("AUDR-ASSET-ID2|", concatBytes(mintBytes, new Uint8Array([decimals, attempt])));
  return [d[0], d[1]];
}

/** Native SOL. Wrapped SOL is another asset: `{ mint: WSOL_MINT, decimals: 9 }`. */
export const NATIVE_SOL_ASSET: Readonly<Required<AssetRef>> = Object.freeze({ mint: SYSTEM_PROGRAM_ID, decimals: 9, attempt: 0 });

export function deriveNativeSolAssetId(): AssetIdKb {
  return deriveAssetId(NATIVE_SOL_ASSET.mint, NATIVE_SOL_ASSET.decimals);
}

/**
 * Names both receiving keys of a wallet at once: `sha256("AUDR-KEY-ID|", owner_pk, xwing_pk)`. A short address and the
 * wallet's signature in the receiving directory commit to it.
 */
export function deriveKeyId(ownerPk: DigestKb | Uint8Array, xwingPk: Uint8Array): Uint8Array {
  const owner = isByteArray(ownerPk, 32) ? ownerPk : digestToBytes(ownerPk as DigestKb);
  if (!isByteArray(xwingPk, XWING_PK_LEN)) throw new RangeError(`xwingPk must be ${XWING_PK_LEN} bytes`);
  return sha256Slices(utf8("AUDR-KEY-ID|"), owner, xwingPk);
}

const CLUSTER_NAMES: ReadonlyMap<string, string> = new Map([
  ["mainnet-beta", "mainnet-beta"],
  ["mainnet", "mainnet-beta"],
  ["devnet", "devnet"],
  ["localnet", "localnet"],
]);

/**
 * The one name of a cluster, for everything that is derived from a name or compared with one: `"mainnet-beta"` for
 * `"mainnet"`, `" Mainnet-Beta"` or mainnet's genesis hash, and the same for devnet. Every other text is only trimmed, so
 * always write the name of a cluster of your own in the same way. The SDK calls this itself wherever it takes a name.
 */
export function canonicalClusterName(cluster: string): string {
  // `trim` of Rust, which removes other characters than the one of JavaScript: both clients must derive the same keys.
  const text = typeof cluster === "string" ? cluster.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "") : "";
  if (text === "") throw new RangeError('Name the cluster: "mainnet-beta", "devnet" or "localnet".');
  if (text === CLUSTER_ID_MAINNET) return "mainnet-beta";
  if (text === CLUSTER_ID_DEVNET) return "devnet";
  return CLUSTER_NAMES.get(text.toLowerCase()) ?? text;
}

/** A cluster by name (`"mainnet-beta"`, `"devnet"`), or by its genesis hash as 32 bytes or as `getGenesisHash` returns it. */
export type ClusterRef = string | Uint8Array;

/**
 * The 32-byte id of a cluster, its genesis hash. A local validator makes a new genesis on every start, so its id has no
 * name here: pass what `getGenesisHash` returns.
 */
export function clusterId(cluster: ClusterRef): Uint8Array {
  let id: ClusterRef = cluster;
  if (typeof cluster === "string") {
    const name = canonicalClusterName(cluster);
    const hash = name === "mainnet-beta" ? CLUSTER_ID_MAINNET : name === "devnet" ? CLUSTER_ID_DEVNET : name;
    if (isPubkeyString(hash)) id = base58Decode(hash);
  }
  if (!isByteArray(id, 32) || id.every((b) => b === 0)) {
    throw new RangeError(
      'Name the cluster as "mainnet-beta" or "devnet", or pass its genesis hash (32 bytes, or the text getGenesisHash returns). ' +
        "A local validator has only the genesis hash.",
    );
  }
  return new Uint8Array(id);
}

/** The nullifier shard a nullifier belongs to. */
export function imtShardOf(nullifier: Uint8Array): number {
  if (!isByteArray(nullifier, 32)) throw new RangeError("A nullifier is 32 bytes");
  return nullifier[0] & (IMT_SHARDS - 1);
}

// =============================================================================
// All 19 Canonical Audren PDAs + ProgramData + ATA
// =============================================================================

export const poolConfigPda = (pid: string | Uint8Array, epoch = 0): PdaResult =>
  findProgramAddress([utf8(SEEDS.CFG), u32le(epoch)], pid);

export const maspPoolPda = (pid: string | Uint8Array, epoch = 0): PdaResult =>
  findProgramAddress([utf8(SEEDS.POOL), u32le(epoch)], pid);

export const rootHistPda = (pid: string | Uint8Array, epoch = 0): PdaResult =>
  findProgramAddress([utf8(SEEDS.HIST), u32le(epoch)], pid);

export const checkpointRingPda = (pid: string | Uint8Array, epoch = 0): PdaResult =>
  findProgramAddress([utf8(SEEDS.CKPT), u32le(epoch)], pid);

export const imtShardPda = (pid: string | Uint8Array, epoch: number, shard: number): PdaResult => {
  if (!Number.isInteger(shard) || shard < 0 || shard >= IMT_SHARDS) throw new RangeError(`Invalid IMT shard ${shard}`);
  return findProgramAddress([utf8(SEEDS.IMT), u32le(epoch), new Uint8Array([shard])], pid);
};

export const assetVaultPda = (pid: string | Uint8Array, epoch: number, assetId: AssetIdKb): PdaResult =>
  findProgramAddress([utf8(SEEDS.VAULT), u32le(epoch), u32le(assetId[0]), u32le(assetId[1])], pid);

export const vaultAuthPda = (pid: string | Uint8Array, epoch: number, assetId: AssetIdKb): PdaResult =>
  findProgramAddress([utf8(SEEDS.VAULT_AUTH), u32le(epoch), u32le(assetId[0]), u32le(assetId[1])], pid);

export const vaultAtaPda = (pid: string | Uint8Array, epoch: number, assetId: AssetIdKb): PdaResult =>
  findProgramAddress([utf8(SEEDS.VAULT_ATA), u32le(epoch), u32le(assetId[0]), u32le(assetId[1])], pid);

export const leafPagePda = (pid: string | Uint8Array, epoch: number, pageId: number): PdaResult =>
  findProgramAddress([utf8(SEEDS.LEAF_PAGE), u32le(epoch), u32le(pageId)], pid);

export const nfPagePda = (pid: string | Uint8Array, epoch: number, pageId: number): PdaResult =>
  findProgramAddress([utf8(SEEDS.NF_PAGE), u32le(epoch), u32le(pageId)], pid);

export const memoPagePda = (pid: string | Uint8Array, epoch: number, pageId: number): PdaResult =>
  findProgramAddress([utf8(SEEDS.MEMO_PAGE), u32le(epoch), u32le(pageId)], pid);

export const ctPagePda = (pid: string | Uint8Array, epoch: number, pageId: number): PdaResult =>
  findProgramAddress([utf8(SEEDS.CT_PAGE), u32le(epoch), u32le(pageId)], pid);

export const stealthDirPda = (pid: string | Uint8Array, owner: string | Uint8Array): PdaResult =>
  findProgramAddress([utf8(SEEDS.STEALTH_DIR), pubkeyBytes(owner)], pid);

export const proofBufPda = (pid: string | Uint8Array, authority: string | Uint8Array, nonce: bigint): PdaResult =>
  findProgramAddress([utf8(SEEDS.PROOF_BUF), pubkeyBytes(authority), u64le(nonce)], pid);

export const proofStatePda = (pid: string | Uint8Array, payer: string | Uint8Array, nonce: bigint): PdaResult =>
  findProgramAddress([utf8(SEEDS.PROOF_STATE), pubkeyBytes(payer), u64le(nonce)], pid);

/** The address a private swap trades from. `escrowSalt` keeps an address that was only quoted from being linked to the note later. */
export const escrowAuthPda = (
  pid: string | Uint8Array,
  epoch: number,
  nf1: Uint8Array,
  escrowSalt: Uint8Array,
): PdaResult => {
  if (nf1.length !== 32 || escrowSalt?.length !== 32) throw new RangeError("nf1 and escrowSalt must be 32 bytes each");
  return findProgramAddress([utf8(SEEDS.ESCROW_AUTH), u32le(epoch), nf1, escrowSalt], pid);
};

export const defiTicketPda = (pid: string | Uint8Array, epoch: number, nf1: Uint8Array): PdaResult => {
  if (nf1.length !== 32) throw new RangeError("nf1 must be 32 bytes");
  return findProgramAddress([utf8(SEEDS.DEFI_TICKET), u32le(epoch), nf1], pid);
};

export const cardPda = (pid: string | Uint8Array, cardId: Uint8Array, configHash: Uint8Array): PdaResult => {
  if (cardId.length !== 32 || configHash.length !== 32) throw new RangeError("cardId and configHash must be 32 bytes");
  return findProgramAddress([utf8(SEEDS.CARD), cardId, configHash], pid);
};

export const cardAtaPda = (pid: string | Uint8Array, cardAddress: string | Uint8Array): PdaResult =>
  findProgramAddress([utf8(SEEDS.CARD_ATA), pubkeyBytes(cardAddress)], pid);

export const programDataPda = (pid: string | Uint8Array): PdaResult =>
  findProgramAddress([pubkeyBytes(pid)], BPF_LOADER_UPGRADEABLE_ID);

export const associatedTokenAddress = (
  owner: string | Uint8Array,
  mint: string | Uint8Array,
  tokenProgramId: string | Uint8Array = SPL_TOKEN_PROGRAM_ID,
): PdaResult =>
  findProgramAddress(
    [pubkeyBytes(owner), pubkeyBytes(tokenProgramId), pubkeyBytes(mint)],
    ASSOCIATED_TOKEN_PROGRAM_ID,
  );
