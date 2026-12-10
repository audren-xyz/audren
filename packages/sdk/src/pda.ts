/**
 * Solana Base58 codec, BIP-350 Bech32m dual v2 stealth address codecs (`aud1...` compact +
 * `audpq1...` zero-RPC full address), and all 18 canonical Audren v2 PDA derivations
 * (`audren_pq1_*`) matching `crates/client/src/pda.rs` byte-for-byte.
 */

import { sha256 } from '@noble/hashes/sha2.js';
import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  AUDREN_PROGRAM_ID,
  BLS12_381_G1_COMPRESSED_LEN,
  BUNDLE_SEED,
  CHECKPOINT_SEED_DOMAIN,
  CLASSIC_TOKEN_PROGRAM_ID,
  ESCROW_SEED,
  GUARDIAN_SEED,
  KEM_KEY_SEED,
  KEM_SEED,
  MEMO_SEED,
  NF_PAGE_SEED,
  NULLIFIER_SEED,
  NUM_ESCROW_SHARDS,
  POOL_SEED,
  RENT_VAULT_SEED,
  ROOTS_SEED,
  ROOT_CHECKPOINT_SEED,
  SIBLING_SEED,
  SUBROOT_SEED,
  TREE_SEED,
  UNWRAP_SEED,
  VAULT_AUTH_SEED,
  VAULT_GUARD_SEED,
  XWING_PK_LEN,
} from './constants.js';
import { isCanonicalFr } from './poseidon.js';
import { computeKemKeyHash, validateXWingPublicKey } from './xwing.js';

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_MAP[BASE58_ALPHABET.charCodeAt(i)] = i;
}

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_CHARSET_MAP = new Int8Array(128).fill(-1);
for (let i = 0; i < BECH32_CHARSET.length; i++) {
  BECH32_CHARSET_MAP[BECH32_CHARSET.charCodeAt(i)] = i;
}
const BECH32M_CONST = 0x2bc830a3;
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3] as const;

export const AUDREN_SHORT_ADDR_HRP = 'aud';
export const AUDREN_FULL_ADDR_HRP = 'audpq';
export const ADDR_VERSION_V2 = 0x02;
const MAX_SHORT_BECH32M_LEN = 128;
const MAX_FULL_BECH32M_LEN = 2_048;

const utf8Encoder = new TextEncoder();
const PDA_MARKER = utf8Encoder.encode('ProgramDerivedAddress');
const CHECKPOINT_SEED_DOMAIN_BYTES = utf8Encoder.encode(CHECKPOINT_SEED_DOMAIN);

const ED25519_P = (1n << 255n) - 19n;
const ED25519_D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;
const ED25519_SQRT_M1 =
  19681161376707505956807079304988542015446066515923890162744021073123829784752n;
const ED25519_EXP = (ED25519_P - 5n) >> 3n;

export interface DerivedPda {
  address: string;
  addressBytes: Uint8Array;
  bump: number;
}

export interface ParsedShortAudrenAddress {
  kind: 'compact';
  encoded: string;
  spendPk: Uint8Array; // 32 B canonical BLS12-381 Fr BE
  kemKeyHash: Uint8Array; // 32 B SHA-256(xwingPk)
}

export interface ParsedFullAudrenAddress {
  kind: 'full';
  encoded: string;
  spendPk: Uint8Array; // 32 B canonical BLS12-381 Fr BE
  xwingPk: Uint8Array; // 1,216 B X-Wing public key
  kemKeyHash: Uint8Array; // 32 B SHA-256(xwingPk)
}

export type ParsedAudrenAddress = ParsedShortAudrenAddress | ParsedFullAudrenAddress;

function isAllZero32(bytes: Uint8Array): boolean {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== 32) return true;
  let acc = 0;
  for (let i = 0; i < 32; i++) acc |= bytes[i]!;
  return acc === 0;
}

export function base58Encode(bytes: Uint8Array): string {
  if (!(bytes instanceof Uint8Array)) {
    throw new RangeError(`base58Encode input must be a Uint8Array, got ${typeof bytes}`);
  }
  if (bytes.byteLength === 0) return '';
  let zeros = 0;
  while (zeros < bytes.byteLength && bytes[zeros] === 0) zeros++;
  if (zeros === bytes.byteLength) return '1'.repeat(zeros);
  const digits: number[] = [0];
  for (let i = zeros; i < bytes.byteLength; i++) {
    let carry = bytes[i]!;
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j]! << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let out = '1'.repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i--) {
    out += BASE58_ALPHABET[digits[i]!]!;
  }
  return out;
}

const BASE58_DEFAULT_MAX_LEN = 256;

export function base58Decode(input: string, maxLen = BASE58_DEFAULT_MAX_LEN): Uint8Array {
  if (typeof input !== 'string') {
    throw new Error(`Base58 input must be a string, got ${typeof input}`);
  }
  if (!Number.isInteger(maxLen) || maxLen < 0) {
    throw new RangeError(`Base58 maxLen must be a non-negative integer, got ${String(maxLen)}`);
  }
  if (input.length === 0) return new Uint8Array(0);
  if (input.length > maxLen) {
    throw new RangeError(`Base58 input length ${input.length} exceeds limit ${maxLen}`);
  }
  let zeros = 0;
  while (zeros < input.length && input[zeros] === '1') zeros++;
  const bytes: number[] = [0];
  for (let i = zeros; i < input.length; i++) {
    const code = input.charCodeAt(i);
    const val = code < 128 ? BASE58_MAP[code]! : -1;
    if (val < 0) throw new Error(`Invalid base58 character at index ${i}`);
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j]! * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  const trimmedLen = bytes.length === 1 && bytes[0] === 0 ? 0 : bytes.length;
  const out = new Uint8Array(zeros + trimmedLen);
  for (let i = 0; i < trimmedLen; i++) {
    out[zeros + i] = bytes[trimmedLen - 1 - i]!;
  }
  return out;
}

export function toPubkeyBytes(pubkey: string | Uint8Array): Uint8Array {
  if (typeof pubkey === 'string') {
    if (pubkey.length > 44) {
      throw new RangeError(`Solana public key base58 length ${pubkey.length} exceeds 44`);
    }
    const bytes = base58Decode(pubkey, 44);
    if (bytes.byteLength !== 32) {
      throw new RangeError(`Solana public key must be 32 bytes, got ${bytes.byteLength}`);
    }
    return bytes;
  }
  if (!(pubkey instanceof Uint8Array) || pubkey.byteLength !== 32) {
    throw new RangeError(
      `Solana public key must be a base58 string or 32-byte Uint8Array, got ${pubkey instanceof Uint8Array ? `${pubkey.byteLength} bytes` : typeof pubkey}`,
    );
  }
  return pubkey;
}

// =============================================================================
// Canonical BIP-350 Bech32m Codec (`aud1...` & `audpq1...`)
// =============================================================================

function bech32Polymod(values: readonly number[]): number {
  let chk = 1;
  for (let i = 0; i < values.length; i++) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ values[i]!;
    for (let b = 0; b < 5; b++) {
      if ((top >>> b) & 1) chk ^= BECH32_GEN[b]!;
    }
  }
  return chk >>> 0;
}

function bech32HrpExpand(hrp: string): number[] {
  const ret: number[] = [];
  for (let i = 0; i < hrp.length; i++) {
    ret.push(hrp.charCodeAt(i) >>> 5);
  }
  ret.push(0);
  for (let i = 0; i < hrp.length; i++) {
    ret.push(hrp.charCodeAt(i) & 31);
  }
  return ret;
}

function bech32mCreateChecksum(hrp: string, data5: readonly number[]): number[] {
  const values = [...bech32HrpExpand(hrp), ...data5, 0, 0, 0, 0, 0, 0];
  const pmod = (bech32Polymod(values) ^ BECH32M_CONST) >>> 0;
  const out: number[] = [];
  for (let i = 0; i < 6; i++) {
    out.push((pmod >>> (5 * (5 - i))) & 31);
  }
  return out;
}

function convertBits(
  data: readonly number[] | Uint8Array,
  fromBits: number,
  toBits: number,
  pad: boolean,
): number[] {
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  const maxv = (1 << toBits) - 1;
  const maxAcc = (1 << (fromBits + toBits - 1)) - 1;
  for (let i = 0; i < data.length; i++) {
    const value = data[i]!;
    if (value < 0 || value >>> fromBits !== 0) {
      throw new Error(`Invalid Bech32m bit group value: ${value}`);
    }
    acc = ((acc << fromBits) | value) & maxAcc;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      out.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) {
      out.push((acc << (toBits - bits)) & maxv);
    }
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    throw new Error('Invalid Bech32m padding bits');
  }
  return out;
}

export function bech32mEncodeBytes(
  hrp: string,
  raw: Uint8Array,
  maxLen: number = MAX_FULL_BECH32M_LEN,
): string {
  if (typeof hrp !== 'string' || hrp.length === 0) {
    throw new RangeError('Bech32m HRP must be a non-empty lowercase ASCII string');
  }
  for (let i = 0; i < hrp.length; i++) {
    const c = hrp.charCodeAt(i);
    if (c < 97 || c > 122) {
      throw new RangeError('Bech32m HRP must be lowercase ASCII a-z');
    }
  }
  if (!(raw instanceof Uint8Array)) {
    throw new RangeError('Bech32m payload must be a Uint8Array');
  }
  const data5 = convertBits(raw, 8, 5, true);
  const checksum = bech32mCreateChecksum(hrp, data5);
  let out = `${hrp}1`;
  for (const v of data5) out += BECH32_CHARSET[v]!;
  for (const v of checksum) out += BECH32_CHARSET[v]!;
  if (out.length > maxLen) {
    throw new RangeError(`Bech32m output length ${out.length} exceeds limit ${maxLen}`);
  }
  return out;
}

export function bech32mDecodeBytes(
  encoded: string,
  expectedHrp: string,
  maxLen: number = MAX_FULL_BECH32M_LEN,
): { encoded: string; bytes: Uint8Array } {
  if (typeof encoded !== 'string' || encoded.length < 8 || encoded.length > maxLen) {
    throw new Error(
      `Invalid Bech32m input (${typeof encoded === 'string' ? `length ${encoded.length}` : typeof encoded})`,
    );
  }
  let hasLower = false;
  let hasUpper = false;
  for (let i = 0; i < encoded.length; i++) {
    const code = encoded.charCodeAt(i);
    if (code < 33 || code > 126) {
      throw new Error(`Invalid character in Bech32m string at index ${i}`);
    }
    if (code >= 97 && code <= 122) hasLower = true;
    if (code >= 65 && code <= 90) hasUpper = true;
  }
  if (hasLower && hasUpper) {
    throw new Error('Mixed case is forbidden in Bech32m string');
  }
  const lower = encoded.toLowerCase();
  const sep = lower.lastIndexOf('1');
  if (sep < 1 || sep + 7 > lower.length) {
    throw new Error('Invalid Bech32m separator position');
  }
  const hrp = lower.slice(0, sep);
  if (hrp !== expectedHrp) {
    throw new Error(`Invalid Bech32m HRP (expected "${expectedHrp}")`);
  }
  const dataPart = lower.slice(sep + 1);
  const dataValues: number[] = [];
  for (let i = 0; i < dataPart.length; i++) {
    const code = dataPart.charCodeAt(i);
    const val = code < 128 ? BECH32_CHARSET_MAP[code]! : -1;
    if (val < 0) {
      throw new Error('Invalid Bech32m character');
    }
    dataValues.push(val);
  }
  if (bech32Polymod([...bech32HrpExpand(hrp), ...dataValues]) !== BECH32M_CONST) {
    throw new Error('Invalid Bech32m checksum');
  }
  const payload5 = dataValues.slice(0, dataValues.length - 6);
  const bytes = new Uint8Array(convertBits(payload5, 5, 8, false));
  return { encoded: lower, bytes };
}

/** Encode compact v2 `aud1...` address (`0x02 || spendPk[32] || kemKeyHash[32]`, 114 chars). */
export function formatAudrenAddress(spendPk: Uint8Array, kemKeyHash: Uint8Array): string {
  if (
    !(spendPk instanceof Uint8Array) ||
    spendPk.byteLength !== 32 ||
    !(kemKeyHash instanceof Uint8Array) ||
    kemKeyHash.byteLength !== 32
  ) {
    throw new RangeError('spendPk and kemKeyHash must each be a 32-byte Uint8Array');
  }
  if (isAllZero32(spendPk) || !isCanonicalFr(spendPk)) {
    throw new Error('spendPk must be a non-zero canonical BLS12-381 Fr scalar (< r)');
  }
  if (isAllZero32(kemKeyHash)) {
    throw new Error('kemKeyHash must be non-zero');
  }
  const raw = new Uint8Array(65);
  raw[0] = ADDR_VERSION_V2;
  raw.set(spendPk, 1);
  raw.set(kemKeyHash, 33);
  return bech32mEncodeBytes(AUDREN_SHORT_ADDR_HRP, raw, MAX_SHORT_BECH32M_LEN);
}

/** Encode self-contained zero-RPC v2 `audpq1...` address (`0x02 || spendPk[32] || xwingPk[1,216]`). */
export function formatAudrenFullAddress(spendPk: Uint8Array, xwingPk: Uint8Array): string {
  if (!(spendPk instanceof Uint8Array) || spendPk.byteLength !== 32) {
    throw new RangeError('spendPk must be a 32-byte Uint8Array');
  }
  if (isAllZero32(spendPk) || !isCanonicalFr(spendPk)) {
    throw new Error('spendPk must be a non-zero canonical BLS12-381 Fr scalar (< r)');
  }
  validateXWingPublicKey(xwingPk);
  const raw = new Uint8Array(1 + 32 + XWING_PK_LEN);
  raw[0] = ADDR_VERSION_V2;
  raw.set(spendPk, 1);
  raw.set(xwingPk, 33);
  return bech32mEncodeBytes(AUDREN_FULL_ADDR_HRP, raw, MAX_FULL_BECH32M_LEN);
}

export function parseAudrenShortAddress(encoded: string): ParsedShortAudrenAddress {
  const { encoded: lower, bytes: raw } = bech32mDecodeBytes(
    encoded,
    AUDREN_SHORT_ADDR_HRP,
    MAX_SHORT_BECH32M_LEN,
  );
  if (raw.byteLength !== 65 || raw[0] !== ADDR_VERSION_V2) {
    throw new Error(`Invalid Audren aud1 payload length or version (len=${raw.byteLength}, v=${raw[0]})`);
  }
  const spendPk = raw.slice(1, 33);
  const kemKeyHash = raw.slice(33, 65);
  if (isAllZero32(spendPk) || !isCanonicalFr(spendPk)) {
    throw new Error('Audren address spendPk is not a non-zero canonical BLS12-381 Fr scalar');
  }
  if (isAllZero32(kemKeyHash)) {
    throw new Error('Audren address kemKeyHash must be non-zero');
  }
  return { kind: 'compact', encoded: lower, spendPk, kemKeyHash };
}

export function parseAudrenFullAddress(encoded: string): ParsedFullAudrenAddress {
  const { encoded: lower, bytes: raw } = bech32mDecodeBytes(
    encoded,
    AUDREN_FULL_ADDR_HRP,
    MAX_FULL_BECH32M_LEN,
  );
  if (raw.byteLength !== 1 + 32 + XWING_PK_LEN || raw[0] !== ADDR_VERSION_V2) {
    throw new Error(
      `Invalid Audren audpq1 payload length or version (len=${raw.byteLength}, v=${raw[0]})`,
    );
  }
  const spendPk = raw.slice(1, 33);
  const xwingPk = raw.slice(33, 33 + XWING_PK_LEN);
  if (isAllZero32(spendPk) || !isCanonicalFr(spendPk)) {
    throw new Error('Audren full address spendPk is not a non-zero canonical BLS12-381 Fr scalar');
  }
  validateXWingPublicKey(xwingPk);
  const kemKeyHash = computeKemKeyHash(xwingPk);
  return { kind: 'full', encoded: lower, spendPk, xwingPk, kemKeyHash };
}

/** Parse either compact `aud1...` or zero-RPC full `audpq1...` v2 Bech32m address strictly. */
export function parseAudrenAddress(encoded: string): ParsedAudrenAddress {
  if (typeof encoded !== 'string') {
    throw new Error('Audren address must be a string');
  }
  const lower = encoded.toLowerCase();
  if (lower.startsWith('audpq1')) {
    return parseAudrenFullAddress(encoded);
  }
  if (lower.startsWith('aud1')) {
    return parseAudrenShortAddress(encoded);
  }
  throw new Error('Audren address must start with aud1 or audpq1');
}

export function isValidAudrenAddress(encoded: string): boolean {
  try {
    parseAudrenAddress(encoded);
    return true;
  } catch {
    return false;
  }
}

/** Resolve a compact `aud1...` address + fetched `xwingPk` into a verified `ParsedFullAudrenAddress`. */
export function resolveCompactAudrenAddress(
  compact: ParsedShortAudrenAddress | string,
  xwingPk: Uint8Array,
): ParsedFullAudrenAddress {
  const parsed = typeof compact === 'string' ? parseAudrenShortAddress(compact) : compact;
  validateXWingPublicKey(xwingPk);
  const hash = computeKemKeyHash(xwingPk);
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= hash[i]! ^ parsed.kemKeyHash[i]!;
  if (diff !== 0) {
    throw new Error('Fetched xwingPk SHA-256 does not match compact address kemKeyHash');
  }
  const spendPk = new Uint8Array(parsed.spendPk);
  const ownedXwingPk = new Uint8Array(xwingPk);
  const encoded = formatAudrenFullAddress(spendPk, ownedXwingPk);
  return {
    kind: 'full',
    encoded,
    spendPk,
    xwingPk: ownedXwingPk,
    kemKeyHash: new Uint8Array(hash),
  };
}

// =============================================================================
// Solana Ed25519 Off-Curve Check & All 18 Canonical `audren_pq1_*` PDAs
// =============================================================================

function modP(n: bigint): bigint {
  const r = n % ED25519_P;
  return r >= 0n ? r : r + ED25519_P;
}

function modPowP(base: bigint, exp: bigint): bigint {
  let result = 1n;
  let b = modP(base);
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) result = (result * b) % ED25519_P;
    b = (b * b) % ED25519_P;
    e >>= 1n;
  }
  return result;
}

export function isOnEd25519Curve(bytes: Uint8Array): boolean {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== 32) return false;
  let y = 0n;
  for (let i = 31; i >= 0; i--) {
    const b = i === 31 ? bytes[i]! & 0x7f : bytes[i]!;
    y = (y << 8n) | BigInt(b);
  }
  const yMod = modP(y);
  const y2 = (yMod * yMod) % ED25519_P;
  const u = modP(y2 - 1n);
  const v = modP(ED25519_D * y2 + 1n);
  if (v === 0n) return u === 0n;

  const v2 = (v * v) % ED25519_P;
  const v3 = (v2 * v) % ED25519_P;
  const v7 = (((v3 * v3) % ED25519_P) * v) % ED25519_P;
  const uv7 = (u * v7) % ED25519_P;
  let x = (((u * v3) % ED25519_P) * modPowP(uv7, ED25519_EXP)) % ED25519_P;

  const vx2 = (v * ((x * x) % ED25519_P)) % ED25519_P;
  if (vx2 === u) return true;
  if (vx2 === modP(-u)) {
    x = (x * ED25519_SQRT_M1) % ED25519_P;
    return (v * ((x * x) % ED25519_P)) % ED25519_P === u;
  }
  return false;
}

const U32_MAX = 0xffff_ffff;
const U64_MAX = 0xffff_ffff_ffff_ffffn;

function u32le(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > U32_MAX) {
    throw new RangeError(`u32 value out of range (0..=${U32_MAX}), got ${typeof n}`);
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, true);
  return out;
}

function u64le(n: bigint): Uint8Array {
  if (typeof n !== 'bigint' || n < 0n || n > U64_MAX) {
    throw new RangeError(`u64 value out of range (0..=2^64-1), got ${typeof n}`);
  }
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, n, true);
  return out;
}

const MAX_SEED_LEN = 32;

function sha256ConcatSync(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) {
    if (!(p instanceof Uint8Array)) {
      throw new RangeError(`Expected Uint8Array seed part, got ${typeof p}`);
    }
    total += p.byteLength;
  }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    buf.set(p, off);
    off += p.byteLength;
  }
  return sha256(buf);
}

/** Synchronous Solana `Pubkey::find_program_address`. */
export function findProgramAddressSync(
  seeds: readonly Uint8Array[],
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  if (!Array.isArray(seeds) || seeds.length >= 16) {
    throw new RangeError(`Solana PDA supports 0..15 caller seeds, got ${Array.isArray(seeds) ? seeds.length : typeof seeds}`);
  }
  for (let i = 0; i < seeds.length; i++) {
    const s = seeds[i];
    if (!(s instanceof Uint8Array) || s.byteLength > MAX_SEED_LEN) {
      throw new RangeError(`PDA seed[${i}] must be Uint8Array(<=32 B)`);
    }
  }
  const programBytes = toPubkeyBytes(programId);
  const bumpBuf = new Uint8Array(1);
  for (let bump = 255; bump >= 0; bump--) {
    bumpBuf[0] = bump;
    const candidate = sha256ConcatSync([...seeds, bumpBuf, programBytes, PDA_MARKER]);
    if (!isOnEd25519Curve(candidate)) {
      return {
        address: base58Encode(candidate),
        addressBytes: candidate,
        bump,
      };
    }
  }
  throw new Error('Unable to find a viable program address bump seed');
}

function seedBytes(s: string): Uint8Array {
  return utf8Encoder.encode(s);
}

export function derivePoolPdaSync(
  poolId: number,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  return findProgramAddressSync([seedBytes(POOL_SEED), u32le(poolId)], programId);
}

export function deriveVaultAuthPdaSync(
  poolId: number,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  return findProgramAddressSync([seedBytes(VAULT_AUTH_SEED), u32le(poolId)], programId);
}

export function deriveTreePdaSync(
  poolId: number,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  return findProgramAddressSync([seedBytes(TREE_SEED), u32le(poolId)], programId);
}

export function deriveRentVaultPdaSync(
  poolId: number,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  return findProgramAddressSync([seedBytes(RENT_VAULT_SEED), u32le(poolId)], programId);
}

export function deriveRootsPdaSync(
  poolId: number,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  return findProgramAddressSync([seedBytes(ROOTS_SEED), u32le(poolId)], programId);
}

export function deriveBundlePdaSync(
  poolId: number,
  pageSeq: bigint,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  return findProgramAddressSync([seedBytes(BUNDLE_SEED), u32le(poolId), u64le(pageSeq)], programId);
}

export function deriveSiblingPdaSync(
  poolId: number,
  pageSeq: bigint,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  return findProgramAddressSync([seedBytes(SIBLING_SEED), u32le(poolId), u64le(pageSeq)], programId);
}

export function deriveSubrootPdaSync(
  poolId: number,
  pageSeq: bigint,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  return findProgramAddressSync([seedBytes(SUBROOT_SEED), u32le(poolId), u64le(pageSeq)], programId);
}

export function deriveMemoPdaSync(
  poolId: number,
  pageSeq: bigint,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  return findProgramAddressSync([seedBytes(MEMO_SEED), u32le(poolId), u64le(pageSeq)], programId);
}

export function deriveKemPdaSync(
  poolId: number,
  pageSeq: bigint,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  return findProgramAddressSync([seedBytes(KEM_SEED), u32le(poolId), u64le(pageSeq)], programId);
}

export function deriveKemKeyRegistryPdaSync(
  kemKeyHash32: Uint8Array,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  if (!(kemKeyHash32 instanceof Uint8Array) || kemKeyHash32.byteLength !== 32) {
    throw new RangeError('kemKeyHash must be a 32-byte Uint8Array');
  }
  return findProgramAddressSync([seedBytes(KEM_KEY_SEED), kemKeyHash32], programId);
}

export function deriveNfPagePdaSync(
  poolId: number,
  pageSeq: bigint,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  return findProgramAddressSync([seedBytes(NF_PAGE_SEED), u32le(poolId), u64le(pageSeq)], programId);
}

export function deriveNullifierPdaSync(
  poolId: number,
  nullifier32: Uint8Array,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  if (!(nullifier32 instanceof Uint8Array) || nullifier32.byteLength !== 32) {
    throw new RangeError('nullifier must be a 32-byte Uint8Array');
  }
  return findProgramAddressSync([seedBytes(NULLIFIER_SEED), u32le(poolId), nullifier32], programId);
}

export function deriveEscrowPdaSync(
  poolId: number,
  shardId: number,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  if (!Number.isInteger(shardId) || shardId < 0 || shardId >= NUM_ESCROW_SHARDS) {
    throw new RangeError(`shardId must be in 0..${NUM_ESCROW_SHARDS - 1}, got ${typeof shardId}`);
  }
  return findProgramAddressSync(
    [seedBytes(ESCROW_SEED), u32le(poolId), new Uint8Array([shardId])],
    programId,
  );
}

export function deriveUnwrapPdaSync(
  poolId: number,
  nf0: Uint8Array,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  if (!(nf0 instanceof Uint8Array) || nf0.byteLength !== 32) {
    throw new RangeError('nf0 must be a 32-byte Uint8Array');
  }
  return findProgramAddressSync([seedBytes(UNWRAP_SEED), u32le(poolId), nf0], programId);
}

export function deriveGuardianPdaSync(
  poolId: number,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  return findProgramAddressSync([seedBytes(GUARDIAN_SEED), u32le(poolId)], programId);
}

export function deriveVaultGuardPdaSync(
  poolId: number,
  mint: string | Uint8Array,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  return findProgramAddressSync(
    [seedBytes(VAULT_GUARD_SEED), u32le(poolId), toPubkeyBytes(mint)],
    programId,
  );
}

/** Compute `SHA-256("audren/pq1/cp" || vkId || aGlobal48 || sha256Root32)`. */
export function computeRootCheckpointSeedHash(
  vkId: number,
  aGlobal48: Uint8Array,
  sha256Root32: Uint8Array,
): Uint8Array {
  if (!Number.isInteger(vkId) || vkId < 0 || vkId > 255) {
    throw new RangeError(`vkId must be u8, got ${typeof vkId}`);
  }
  if (!(aGlobal48 instanceof Uint8Array) || aGlobal48.byteLength !== BLS12_381_G1_COMPRESSED_LEN) {
    throw new RangeError(`aGlobal48 must be ${BLS12_381_G1_COMPRESSED_LEN} bytes`);
  }
  if (!(sha256Root32 instanceof Uint8Array) || sha256Root32.byteLength !== 32) {
    throw new RangeError('sha256Root32 must be 32 bytes');
  }
  return sha256ConcatSync([
    CHECKPOINT_SEED_DOMAIN_BYTES,
    new Uint8Array([vkId]),
    aGlobal48,
    sha256Root32,
  ]);
}

export function deriveRootCheckpointPdaSync(
  poolId: number,
  vkId: number,
  aGlobal48: Uint8Array,
  sha256Root32: Uint8Array,
  programId: string | Uint8Array = AUDREN_PROGRAM_ID,
): DerivedPda {
  const seedHash = computeRootCheckpointSeedHash(vkId, aGlobal48, sha256Root32);
  return findProgramAddressSync(
    [seedBytes(ROOT_CHECKPOINT_SEED), u32le(poolId), seedHash],
    programId,
  );
}

export function deriveAssociatedTokenAddressSync(
  owner: string | Uint8Array,
  mint: string | Uint8Array,
  tokenProgramId: string | Uint8Array = CLASSIC_TOKEN_PROGRAM_ID,
): DerivedPda {
  return findProgramAddressSync(
    [toPubkeyBytes(owner), toPubkeyBytes(tokenProgramId), toPubkeyBytes(mint)],
    ASSOCIATED_TOKEN_PROGRAM_ID,
  );
}
