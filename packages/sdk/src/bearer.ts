/**
 * Audren Portable Bearer Note Capability (`audren-bearer/v1`, Bech32m `audb1...`).
 *
 * Protocol-neutral, zero-on-chain-change shielded bearer primitive built on frozen Audren `v1.7.0`:
 * - **100% hash-based / post-quantum symmetric confidentiality:** `secret` (32 B / 256-bit
 *   entropy -> 128-bit Grover security) derives domain-separated ephemeral keys via HKDF-SHA256
 *   and encrypts the on-chain `106 B` `MemoPage` entry strictly with `nk`-keyed symmetric
 *   ChaCha20-Poly1305 (`encryptSelfNoteMemo` or `prepareDynamicSelfNoteMemo` for Token-2022
 *   transfer-fee deposits) — zero X25519 ECDH HNDL exposure.
 * - **Compact BIP-350 Bech32m (`audb1...`):** `version(1=0x01) || flags(1) || pool_id(uvarint) ||
 *   lane_id(1) || leaf_index(uvarint) || secret(32)` -> `37..=46 B` raw (`71..=85` chars, always
 *   within BIP-350's 90-char strong 4-error BCH detection bound; distinct `audb` HRP prevents
 *   accidental cross-pasting with `aud1...` addresses).
 * - **Strict `#fragment`-only URI transport:** Rejects bearer secrets in `?query` or `/path`
 *   segments to eliminate HTTP log, `Referer`, and messaging unfurl-bot theft.
 * - **Deterministic HRW decoy-padded inspection:** Plans lexicographically sorted batches for
 *   `[SubtreePage, MemoPage, ...decoys]` and `[NullifierPDA, ...decoy_nf_pdas]` keyed on
 *   `deriveDecoyKey(nk)` to resist single-account RPC lookups and cross-inspection set-intersection
 *   leaks (note: for nonzero historical `seq > 0` pages, historical decoys draw from `seq < targetSeq`
 *   in the same lane while cross-lane decoys pad page 0, so full lane-sync privacy still requires
 *   syncing the full pool via `syncCompactStoreWithRpc`).
 * - **Exact `NullifierPDA` spent semantics:** On Audren `v1.7.0`, spent `NullifierPDA` sentinels
 *   are `0 B` accounts owned by `AUDREN_PROGRAM_ID`. `inspectBearerNote` filters strictly by
 *   `owner === programId` (mapping 1-lamport SystemProgram dust to `'unclaimed'` and `0 B`
 *   program-owned accounts to `'spent'`), and rejects `createSolanaRpcBatchFetcher` fail-closed.
 * - **Privacy boundaries (honest threat model):** Because the sender knows `secret` (and thus
 *   `NullifierPDA`), claiming directly to a public Solana address (`Transact(PUBLIC)`) reveals
 *   the public destination and amount to the sender and any party who saw `secret` or
 *   `NullifierPDA`. Claiming into a shielded `aud1...` vault (`Transact(PRIVATE)`) preserves
 *   forward privacy.
 */

import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import type {
  JoinSplitInputWitness,
  JoinSplitOutputWitness,
  JoinSplitWitness,
  OwnedRpcAccountEntry,
} from './balance-proof.js';
import {
  AUDREN_PROGRAM_ID,
  BN254_FR_MODULUS,
  DEFAULT_INITIAL_LANES,
  DYN_MEMO_HEAD_LEN,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_NOTES_PER_PAGE,
  MEMO_PAYMENT_ID_LEN,
  NUM_LANES,
  SUBTREE_LEAVES,
} from './constants.js';
import {
  deriveDecoyKey,
  encodePaymentId,
  encryptSelfNoteMemo,
  formatPaymentId,
  isZeroPaymentId,
  prepareDynamicSelfNoteMemo,
  tryDecryptAndVerifySelfMemoEntry,
} from './crypto.js';
import { deriveKeysFromSeed, type AudrenKeys } from './keys.js';
import { decodeMemoPage, decodeSubtreePage, MAX_LEAVES_PER_LANE } from './layout.js';
import {
  base58Encode,
  bech32mDecodeBytes,
  bech32mEncodeBytes,
  deriveMemoPdaSync,
  deriveNullifierPdaSync,
  deriveSubtreePdaSync,
  toPubkeyBytes,
} from './pda.js';
import {
  bytesToBigIntBe,
  computeNoteCommitment,
  computeRealNullifier,
  deriveAssetId,
  deriveStealthOwner,
  frFromBeBytesStrict,
  frToBeBytes,
  isCanonicalFr,
  maskToFrBe,
} from './poseidon.js';
import type { RelayFeeQuoteResponse } from './relayer.js';
import { AUDREN_UNOWNED_BATCH_FETCHER } from './scanner.js';
import { emptyMerklePath4Ary, type MerklePath4Ary, type OwnedNote } from './store.js';

export const BEARER_SCHEMA = 'audren-bearer/v1' as const;
export const BEARER_VERSION_V1 = 0x01 as const;
export const BEARER_HRP = 'audb' as const;
export const BEARER_MAX_BECH32M_LEN = 90 as const;

export const BEARER_NETWORK_MAINNET = 0 as const;
export const BEARER_NETWORK_DEVNET = 1 as const;
export const BEARER_NETWORK_CUSTOM = 2 as const;

export const HKDF_SALT_BEARER_BRANCH = 'audren/v1/bearer_branch' as const;
export const HKDF_SALT_BEARER_NOTE = 'audren/v1/bearer_note' as const;
export const HKDF_INFO_BEARER_EPHEMERAL_SEED = 'audren/v1/ephemeral_seed' as const;
export const KDF_DOMAIN_BEARER_PAGE_DECOY = 'audren/v1/bearer_page_decoy' as const;
export const KDF_DOMAIN_BEARER_NF_DECOY = 'audren/v1/bearer_nf_decoy' as const;

export const DEFAULT_BEARER_INSPECT_DECOY_NULLIFIERS = 15 as const;
export const MAX_BEARER_INSPECT_DECOY_NULLIFIERS = 63 as const;

const MAX_BEARER_PAGE_DECOY_WINDOW = 1_024n;
const BEARER_HISTORICAL_PAGE_DECOYS = 3;
const U32_MAX = 0xffff_ffff;
const U64_MAX = 0xffff_ffff_ffff_ffffn;
const DEFAULT_RPC_TIMEOUT_MS = 15_000;
const MAX_SET_TIMEOUT_MS = 2_147_483_647;
const MAX_RPC_MULTIPLE_ACCOUNTS = 100;

const UTF8_ENCODER = new TextEncoder();
const HKDF_SALT_BEARER_BRANCH_BYTES = UTF8_ENCODER.encode(HKDF_SALT_BEARER_BRANCH);
const HKDF_SALT_BEARER_NOTE_BYTES = UTF8_ENCODER.encode(HKDF_SALT_BEARER_NOTE);
const HKDF_INFO_BEARER_EPHEMERAL_SEED_BYTES = UTF8_ENCODER.encode(HKDF_INFO_BEARER_EPHEMERAL_SEED);
const KDF_DOMAIN_BEARER_PAGE_DECOY_BYTES = UTF8_ENCODER.encode(KDF_DOMAIN_BEARER_PAGE_DECOY);
const KDF_DOMAIN_BEARER_NF_DECOY_BYTES = UTF8_ENCODER.encode(KDF_DOMAIN_BEARER_NF_DECOY);
const BEARER_INSPECT_CUSTOM = Symbol.for('nodejs.util.inspect.custom');

export type BearerNetwork = 'mainnet' | 'devnet' | 'custom';
export type BearerNoteStatus = 'unclaimed' | 'spent';
export type BearerPrivacyMode = 'strict' | 'fast';

export type BearerErrorCode =
  | 'INVALID_TOKEN'
  | 'NOTE_NOT_FOUND'
  | 'COMMITMENT_MISMATCH'
  | 'RPC_ERROR'
  | 'UNCLAIMABLE_DUST';

export class AudrenBearerError extends Error {
  readonly code: BearerErrorCode;

  constructor(code: BearerErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'AudrenBearerError';
    this.code = code;
  }
}

export interface EncodeBearerNoteParams {
  network: BearerNetwork;
  poolId: number;
  laneId: number;
  leafIndex: bigint | number;
  secret: Uint8Array;
}

export interface DecodedBearerNote {
  /** Canonical lowercase `audb1...` capability string. */
  token: string;
  version: number;
  network: BearerNetwork;
  poolId: number;
  laneId: number;
  leafIndex: bigint;
  secret: Uint8Array;
}

export interface PrepareBearerNoteParams {
  secret: Uint8Array;
  /** Optional 32-byte randomness (defaults to CSPRNG `crypto.getRandomValues`). */
  rand32?: Uint8Array;
  amount: bigint | number | string;
  mint: string | Uint8Array;
  /** Optional encrypted payment memo (`<= 14` UTF-8 bytes, `0x...` hex, or 14-byte `Uint8Array`). */
  paymentId?: string | Uint8Array;
}

export interface PreparedBearerNote {
  stealthOwner: bigint;
  stealthOwnerBytes: Uint8Array;
  tweak: bigint;
  tweakBytes: Uint8Array;
  blinding: bigint;
  blindingBytes: Uint8Array;
  commitment: bigint;
  commitmentBytes: Uint8Array;
  memo106: Uint8Array;
  amount: bigint;
  mint: Uint8Array;
  mintB58: string;
  paymentId: Uint8Array;
}

export interface PrepareDynamicBearerDepositParams {
  secret: Uint8Array;
  /** Optional 32-byte randomness (defaults to CSPRNG `crypto.getRandomValues`). */
  rand32?: Uint8Array;
}

export interface PreparedDynamicBearerDeposit {
  stealthOwner: bigint;
  stealthOwnerBytes: Uint8Array;
  tweak: bigint;
  tweakBytes: Uint8Array;
  blinding: bigint;
  blindingBytes: Uint8Array;
  dynMemoHead34: Uint8Array;
  dynMask72: Uint8Array;
  dynamicMemoInput106: Uint8Array;
}

export interface BearerInspectPagePlan {
  subtreePageSeq: bigint;
  memoPageSeq: bigint;
  targetSubtreePda: string;
  targetMemoPda: string;
  /** Lexicographically sorted Base58 addresses for a single `getMultipleAccounts` batch. */
  addresses: string[];
  targetSubtreeIndex: number;
  targetMemoIndex: number;
}

export interface BearerInspectNullifierPlan {
  targetNullifierPda: string;
  /** Lexicographically sorted Base58 addresses for a single `getMultipleAccounts` batch. */
  addresses: string[];
  targetNullifierIndex: number;
}

export interface InspectedBearerNote {
  status: BearerNoteStatus;
  network: BearerNetwork;
  poolId: number;
  laneId: number;
  leafIndex: bigint;
  globalLeafIndex: bigint;
  mint: Uint8Array;
  mintB58: string;
  amount: bigint;
  paymentId: Uint8Array;
  paymentIdDisplay: string | null;
  isDynamic: boolean;
  stealthOwner: Uint8Array;
  commitment: Uint8Array;
  nullifier: Uint8Array;
  nullifierPda: string;
  tweak: bigint;
  tweakBytes: Uint8Array;
  blinding: bigint;
  blindingBytes: Uint8Array;
}

export interface RecoveredBearerLocator {
  laneId: number;
  leafIndex: bigint;
  mint: Uint8Array;
  mintB58: string;
  amount: bigint;
  commitment: Uint8Array;
  nullifier: Uint8Array;
  paymentId: Uint8Array;
  isDynamic: boolean;
}

export interface InspectBearerNoteOptions {
  /** Ordinary Solana JSON-RPC URL (`getMultipleAccounts` called with strict `owner === programId` filtering). */
  rpcUrl?: string;
  /** Custom `getMultipleAccounts` fetcher returning `{ contextSlot, accounts }` with `owner` metadata. */
  fetchMultipleAccountsWithContext?: (
    addresses: readonly string[],
    commitment: 'confirmed' | 'finalized',
  ) => Promise<{ contextSlot: bigint | number; accounts: Array<OwnedRpcAccountEntry | null> }>;
  /** Recommended custom `getMultipleAccounts` fetcher returning `{ owner, data } | null` per address. */
  fetchMultipleAccountsWithOwner?: (
    addresses: readonly string[],
    commitment: 'confirmed' | 'finalized',
  ) => Promise<Array<OwnedRpcAccountEntry | null>>;
  /**
   * Low-level pre-filtered `getMultipleAccounts` fetcher. Prefer `rpcUrl` or
   * `fetchMultipleAccountsWithOwner`; DO NOT pass `createSolanaRpcBatchFetcher` (rejected
   * fail-closed because it drops account owners and treats `0 B` spent `NullifierPDA`s as `null`).
   */
  fetchMultipleAccounts?: (
    addresses: readonly string[],
    commitment: 'confirmed' | 'finalized',
  ) => Promise<Array<Uint8Array | null>>;
  /** Override Audren program ID (defaults to canonical `AUDREN_PROGRAM_ID`). */
  programId?: string | Uint8Array;
  /** RPC privacy mode: `'strict'` (default, deterministic HRW decoy padding) or `'fast'` (pinpoint). */
  privacyMode?: BearerPrivacyMode;
  /** Active lane count hint (`4..=16`, defaults to `4`) for Call 1 decoy padding. */
  activeLanesHint?: number;
  /** Number of deterministic decoy `NullifierPDA`s in `'strict'` mode (`0..=63`, defaults to `15`). */
  decoyNullifierCount?: number;
  /** Solana RPC commitment (defaults to `'confirmed'`). */
  commitment?: 'confirmed' | 'finalized';
  /** Optional custom `fetch` implementation when using `rpcUrl`. */
  fetchImpl?: typeof fetch;
  /** Per-request timeout in ms when using `rpcUrl` (defaults to `15_000`). */
  timeoutMs?: number;
  /** Optional caller `AbortSignal` when using `rpcUrl`. */
  signal?: AbortSignal;
}

export interface CheckBearerClaimabilityParams {
  inspected: Pick<InspectedBearerNote, 'status' | 'amount' | 'mintB58'>;
  /** Raw fee amount in atomic units (takes effect when `feeQuote` is omitted; defaults to `0n`). */
  relayerFee?: bigint | number | string;
  /** Optional fee quote returned by `AudrenGatewayClient.getFeeQuote()`. */
  feeQuote?: Pick<RelayFeeQuoteResponse, 'relayerFee' | 'feeMint' | 'feeSide' | 'billingMode'>;
  /** Optional explicit fee mint when passing `relayerFee` directly (defaults to `inspected.mintB58`). */
  feeMint?: string | Uint8Array;
}

export interface BearerClaimabilityResult {
  claimable: boolean;
  status: BearerNoteStatus;
  amount: bigint;
  relayerFee: bigint;
  netAmount: bigint;
  shortfall: bigint;
  feeMintMatches: boolean;
  reason?: string;
}

export interface BuildBearerClaimWitnessParams {
  secret: Uint8Array;
  inspected: InspectedBearerNote;
  merklePath: MerklePath4Ary;
  superRoot: Uint8Array | bigint;
  /** Context hash binding the `Transact` (`Tag 5`) or `ExecViaEscrow` (`Tag 6`) instruction. */
  ctxHash: Uint8Array | bigint;
  /** Public outflow amount (0n for private shielded claims; >0n for public unshield or `ExecViaEscrow`). */
  amountOut?: bigint | number | string;
  /** Input-side relayer fee (0n for sponsored claims, `cm2` shielded fees, or `EXEC_FLAG_FEE_ON_OUTPUT`). */
  relayerFee?: bigint | number | string;
  /** Public asset ID (defaults to `0n` when `amountOut == 0n && relayerFee == 0n`, or `deriveAssetId(inspected.mint)` when public). */
  publicAssetId?: bigint;
  /** Optional output note 0 (e.g. shielded recipient note or sender reclaim note). */
  out0?: JoinSplitOutputWitness;
  /** Optional output note 1. */
  out1?: JoinSplitOutputWitness;
  /** Optional output note 2 (e.g. shielded Mode 1 `cm2` relayer fee note). */
  out2?: JoinSplitOutputWitness;
  /** Economy 1-input spend mode (defaults to `true` — saves 0.00089088 SOL `nf1` rent). */
  omitNf1?: boolean;
  /** Optional deterministic RNG hook for dummy blindings (defaults to `crypto.getRandomValues`). */
  randomBytes?: (len: number) => Uint8Array;
}

export interface BuiltBearerClaimWitness {
  witness: JoinSplitWitness;
  assetId: bigint;
  nullifier: Uint8Array;
  nullifierPda: string;
}

function attachBearerRedaction<T extends object>(
  obj: T,
  secretKeys: ReadonlyArray<keyof T>,
  summary: () => Record<string, unknown>,
  label: string,
): T {
  for (const key of secretKeys) {
    const value = obj[key];
    Object.defineProperty(obj, key, {
      value,
      enumerable: false,
      writable: true,
      configurable: true,
    });
  }
  Object.defineProperty(obj, 'toJSON', {
    value: () => summary(),
    enumerable: false,
    configurable: true,
  });
  Object.defineProperty(obj, BEARER_INSPECT_CUSTOM, {
    value: () => `${label} ${JSON.stringify(summary())}`,
    enumerable: false,
    configurable: true,
  });
  return obj;
}

function isAllZero32(bytes: Uint8Array): boolean {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== 32) return true;
  let acc = 0;
  for (let i = 0; i < 32; i++) acc |= bytes[i]!;
  return acc === 0;
}

function bytesEqual32(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== 32 || b.byteLength !== 32) return false;
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

function compareBytesBe(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.byteLength, b.byteLength);
  for (let i = 0; i < len; i++) {
    const av = a[i]!;
    const bv = b[i]!;
    if (av !== bv) return av < bv ? -1 : 1;
  }
  return a.byteLength - b.byteLength;
}

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function u32Le(n: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, true);
  return out;
}

function u64Le(n: bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, n, true);
  return out;
}

function parseU64(v: bigint | number | string, label: string): bigint {
  let out: bigint;
  if (typeof v === 'bigint') {
    out = v;
  } else if (typeof v === 'number') {
    if (!Number.isSafeInteger(v) || v < 0) {
      throw new AudrenBearerError(
        'INVALID_TOKEN',
        `${label} must be a non-negative safe integer, got ${String(v)}`,
      );
    }
    out = BigInt(v);
  } else if (typeof v === 'string' && /^\d+$/.test(v)) {
    out = BigInt(v);
  } else {
    throw new AudrenBearerError('INVALID_TOKEN', `${label} must be a valid u64 integer`);
  }
  if (out < 0n || out > U64_MAX) {
    throw new AudrenBearerError('INVALID_TOKEN', `${label} out of u64 range`);
  }
  return out;
}

function networkToByte(network: BearerNetwork): number {
  if (network === 'mainnet') return BEARER_NETWORK_MAINNET;
  if (network === 'devnet') return BEARER_NETWORK_DEVNET;
  if (network === 'custom') return BEARER_NETWORK_CUSTOM;
  throw new AudrenBearerError('INVALID_TOKEN', `unsupported bearer network: ${String(network)}`);
}

function byteToNetwork(b: number): BearerNetwork {
  if (b === BEARER_NETWORK_MAINNET) return 'mainnet';
  if (b === BEARER_NETWORK_DEVNET) return 'devnet';
  if (b === BEARER_NETWORK_CUSTOM) return 'custom';
  throw new AudrenBearerError('INVALID_TOKEN', `unsupported audb1 bearer network flag: ${b}`);
}

function zeroizeKeys(keys: AudrenKeys): void {
  keys.spendSkBytes.fill(0);
  keys.nkBytes.fill(0);
  keys.viewSk.fill(0);
}

function random32(randomBytes?: (len: number) => Uint8Array): Uint8Array {
  if (randomBytes) {
    const out = randomBytes(32);
    if (!(out instanceof Uint8Array) || out.byteLength !== 32) {
      throw new RangeError('randomBytes(32) must return a 32-byte Uint8Array');
    }
    return out;
  }
  const out = new Uint8Array(32);
  globalThis.crypto.getRandomValues(out);
  return out;
}

function randomFr(randomBytes?: (len: number) => Uint8Array): bigint {
  const buf = random32(randomBytes);
  try {
    return bytesToBigIntBe(maskToFrBe(buf));
  } finally {
    buf.fill(0);
  }
}

const B64_TABLE = new Int8Array(128).fill(-1);
{
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  for (let i = 0; i < alpha.length; i++) {
    B64_TABLE[alpha.charCodeAt(i)] = i;
  }
}

function decodeBase64Strict(b64: string): Uint8Array {
  if (typeof b64 !== 'string') {
    throw new AudrenBearerError('RPC_ERROR', 'base64 account data must be a string');
  }
  if (b64.length === 0) return new Uint8Array(0);
  if (b64.length % 4 !== 0) {
    throw new AudrenBearerError('RPC_ERROR', 'invalid base64 account data length');
  }
  let pad = 0;
  if (b64.endsWith('==')) pad = 2;
  else if (b64.endsWith('=')) pad = 1;
  const outLen = (b64.length / 4) * 3 - pad;
  const out = new Uint8Array(outLen);
  let outPos = 0;
  for (let i = 0; i < b64.length; i += 4) {
    const isLast = i + 4 === b64.length;
    const c0 = b64.charCodeAt(i);
    const c1 = b64.charCodeAt(i + 1);
    const c2 = b64.charCodeAt(i + 2);
    const c3 = b64.charCodeAt(i + 3);
    const v0 = c0 < 128 ? B64_TABLE[c0]! : -1;
    const v1 = c1 < 128 ? B64_TABLE[c1]! : -1;
    const v2 = isLast && pad === 2 && c2 === 61 ? 0 : c2 < 128 ? B64_TABLE[c2]! : -1;
    const v3 = isLast && pad >= 1 && c3 === 61 ? 0 : c3 < 128 ? B64_TABLE[c3]! : -1;
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      throw new AudrenBearerError('RPC_ERROR', 'invalid base64 character in RPC account data');
    }
    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[outPos++] = (triple >>> 16) & 0xff;
    if (outPos < outLen) out[outPos++] = (triple >>> 8) & 0xff;
    if (outPos < outLen) out[outPos++] = triple & 0xff;
  }
  return out;
}

// =============================================================================
// Key Derivation & Note Preparation (100% Post-Quantum Symmetric Memos)
// =============================================================================

/**
 * Deterministically derive a 32-byte bearer secret for sender recovery from a wallet's 32-byte
 * master seed via `HKDF-SHA256(ikm = masterSeed32, salt = "audren/v1/bearer_branch", info = u32le(bearerIndex))`.
 *
 * One-way HKDF guarantees sharing the derived `secret` reveals zero information about
 * `masterSeed32` or any other bearer index.
 */
export function deriveBearerSeed(masterSeed32: Uint8Array, bearerIndex: number): Uint8Array {
  if (!(masterSeed32 instanceof Uint8Array) || masterSeed32.byteLength !== 32 || isAllZero32(masterSeed32)) {
    throw new AudrenBearerError('INVALID_TOKEN', 'masterSeed32 must be a non-zero 32-byte Uint8Array');
  }
  if (!Number.isInteger(bearerIndex) || bearerIndex < 0 || bearerIndex > U32_MAX) {
    throw new AudrenBearerError(
      'INVALID_TOKEN',
      `bearerIndex must be a u32 integer in 0..=${U32_MAX}, got ${String(bearerIndex)}`,
    );
  }
  const out = hkdf(sha256, masterSeed32, HKDF_SALT_BEARER_BRANCH_BYTES, u32Le(bearerIndex), 32);
  if (isAllZero32(out)) {
    throw new AudrenBearerError('INVALID_TOKEN', 'derived bearer seed is zero');
  }
  return out;
}

/**
 * Derive domain-separated ephemeral `AudrenKeys` from a 32-byte bearer `secret`:
 * `ephemeral_seed = HKDF-SHA256(ikm = secret, salt = "audren/v1/bearer_note", info = "audren/v1/ephemeral_seed")`,
 * then `deriveKeysFromSeed(ephemeral_seed)`.
 */
export function deriveBearerKeys(secret: Uint8Array): AudrenKeys {
  if (!(secret instanceof Uint8Array) || secret.byteLength !== 32 || isAllZero32(secret)) {
    throw new AudrenBearerError('INVALID_TOKEN', 'bearer secret must be a non-zero 32-byte Uint8Array');
  }
  const ephSeed = hkdf(
    sha256,
    secret,
    HKDF_SALT_BEARER_NOTE_BYTES,
    HKDF_INFO_BEARER_EPHEMERAL_SEED_BYTES,
    32,
  );
  try {
    return deriveKeysFromSeed(ephSeed);
  } finally {
    ephSeed.fill(0);
  }
}

/**
 * Prepare a static post-quantum symmetric bearer note (`nk`-keyed ChaCha20-Poly1305 `106 B` memo)
 * ready for `Deposit` (`Tag 3`) or `Transact` (`Tag 5`, `cm0`).
 */
export function prepareBearerNote(params: PrepareBearerNoteParams): PreparedBearerNote {
  if (!params || typeof params !== 'object') {
    throw new AudrenBearerError('INVALID_TOKEN', 'prepareBearerNote params must be an object');
  }
  const amount = parseU64(params.amount, 'amount');
  if (amount === 0n) {
    throw new AudrenBearerError('INVALID_TOKEN', 'bearer note amount must be > 0');
  }
  const mint = toPubkeyBytes(params.mint);
  const rand32 = params.rand32 ? new Uint8Array(params.rand32) : random32();
  if (rand32.byteLength !== 32) {
    throw new AudrenBearerError('INVALID_TOKEN', 'rand32 must be a 32-byte Uint8Array');
  }
  let paymentId14: Uint8Array;
  if (params.paymentId === undefined) {
    paymentId14 = new Uint8Array(MEMO_PAYMENT_ID_LEN);
  } else if (typeof params.paymentId === 'string') {
    paymentId14 = encodePaymentId(params.paymentId);
  } else if (
    params.paymentId instanceof Uint8Array &&
    params.paymentId.byteLength === MEMO_PAYMENT_ID_LEN
  ) {
    paymentId14 = new Uint8Array(params.paymentId);
  } else {
    throw new AudrenBearerError(
      'INVALID_TOKEN',
      `paymentId must be a string or ${MEMO_PAYMENT_ID_LEN}-byte Uint8Array`,
    );
  }

  const keys = deriveBearerKeys(params.secret);
  try {
    const { tweak, blinding, memo } = encryptSelfNoteMemo(
      keys.nkBytes,
      rand32,
      amount,
      mint,
      paymentId14,
    );
    const stealthOwner = deriveStealthOwner(keys.spendPk, tweak);
    const assetId = deriveAssetId(mint);
    const commitment = computeNoteCommitment(stealthOwner, assetId, amount, blinding);
    const mintB58 = base58Encode(mint);
    return attachBearerRedaction(
      {
        stealthOwner,
        stealthOwnerBytes: frToBeBytes(stealthOwner),
        tweak,
        tweakBytes: frToBeBytes(tweak),
        blinding,
        blindingBytes: frToBeBytes(blinding),
        commitment,
        commitmentBytes: frToBeBytes(commitment),
        memo106: memo,
        amount,
        mint: new Uint8Array(mint),
        mintB58,
        paymentId: paymentId14,
      },
      ['tweak', 'tweakBytes', 'blinding', 'blindingBytes'],
      () => ({
        stealthOwner: base58Encode(frToBeBytes(stealthOwner)),
        commitment: base58Encode(frToBeBytes(commitment)),
        amount: amount.toString(),
        mintB58,
        tweak: '<REDACTED>',
        blinding: '<REDACTED>',
      }),
      'PreparedBearerNote',
    );
  } finally {
    zeroizeKeys(keys);
    if (!params.rand32) rand32.fill(0);
  }
}

/**
 * Prepare a dynamic post-quantum symmetric bearer deposit (`AUD1DYN1` XOR-masked `106 B` memo)
 * for `Deposit` (`Tag 3`) with `DEPOSIT_FLAG_DYNAMIC_MEMO` (`0x20`, safe for Token-2022
 * `TransferFeeConfig` mints where net deposited amount is computed on-chain).
 */
export function prepareDynamicBearerDeposit(
  params: PrepareDynamicBearerDepositParams,
): PreparedDynamicBearerDeposit {
  if (!params || typeof params !== 'object') {
    throw new AudrenBearerError('INVALID_TOKEN', 'prepareDynamicBearerDeposit params must be an object');
  }
  const rand32 = params.rand32 ? new Uint8Array(params.rand32) : random32();
  if (rand32.byteLength !== 32) {
    throw new AudrenBearerError('INVALID_TOKEN', 'rand32 must be a 32-byte Uint8Array');
  }
  const keys = deriveBearerKeys(params.secret);
  try {
    const { tweak, blinding, dynHead34, dynMask72 } = prepareDynamicSelfNoteMemo(
      keys.nkBytes,
      rand32,
    );
    const stealthOwner = deriveStealthOwner(keys.spendPk, tweak);
    const dynamicMemoInput106 = new Uint8Array(MEMO_ENTRY_WIRE_LEN);
    dynamicMemoInput106.set(dynHead34, 0);
    dynamicMemoInput106.set(dynMask72, DYN_MEMO_HEAD_LEN);
    return attachBearerRedaction(
      {
        stealthOwner,
        stealthOwnerBytes: frToBeBytes(stealthOwner),
        tweak,
        tweakBytes: frToBeBytes(tweak),
        blinding,
        blindingBytes: frToBeBytes(blinding),
        dynMemoHead34: dynHead34,
        dynMask72,
        dynamicMemoInput106,
      },
      ['tweak', 'tweakBytes', 'blinding', 'blindingBytes', 'dynMask72', 'dynamicMemoInput106'],
      () => ({
        stealthOwner: base58Encode(frToBeBytes(stealthOwner)),
        dynMemoHead34Bytes: dynHead34.byteLength,
        tweak: '<REDACTED>',
        blinding: '<REDACTED>',
        dynMask72: '<REDACTED>',
        dynamicMemoInput106: '<REDACTED>',
      }),
      'PreparedDynamicBearerDeposit',
    );
  } finally {
    zeroizeKeys(keys);
    if (!params.rand32) rand32.fill(0);
  }
}

// =============================================================================
// Canonical `audb1...` Bech32m Codec & Strict `#fragment`-only URI Codec
// =============================================================================

function encodeUvarint(val: bigint, out: number[]): void {
  let v = val;
  for (;;) {
    let byte = Number(v & 0x7fn);
    v >>= 7n;
    if (v !== 0n) {
      byte |= 0x80;
      out.push(byte);
    } else {
      out.push(byte);
      break;
    }
  }
}

function decodeUvarint(
  buf: Uint8Array,
  state: { off: number },
  maxVal: bigint,
): bigint {
  let val = 0n;
  let shift = 0n;
  const start = state.off;
  for (;;) {
    if (state.off >= buf.byteLength) {
      throw new AudrenBearerError('INVALID_TOKEN', 'truncated uvarint in audb1 bearer payload');
    }
    const b = buf[state.off++]!;
    // Reject non-minimal overlong LEB128 (final byte of a multi-byte varint must be != 0).
    if (state.off - start > 1 && b === 0) {
      throw new AudrenBearerError(
        'INVALID_TOKEN',
        'non-canonical overlong uvarint in audb1 bearer payload',
      );
    }
    if (shift >= 64n) {
      throw new AudrenBearerError('INVALID_TOKEN', 'uvarint overflow in audb1 bearer payload');
    }
    const low = BigInt(b & 0x7f);
    if (shift === 63n && low > 1n) {
      throw new AudrenBearerError('INVALID_TOKEN', 'uvarint overflow in audb1 bearer payload');
    }
    val |= low << shift;
    if (val > maxVal) {
      throw new AudrenBearerError('INVALID_TOKEN', 'uvarint exceeds bounds in audb1 bearer payload');
    }
    if ((b & 0x80) === 0) {
      return val;
    }
    shift += 7n;
  }
}

/**
 * Encode a canonical BIP-350 Bech32m `audb1...` portable bearer note capability.
 *
 * Binary layout: `version(1=0x01) || flags(1) || pool_id(uvarint) || lane_id(1) ||
 * leaf_index(uvarint) || secret(32)` -> `71..=85` lowercase Bech32m characters.
 */
export function encodeBearerNote(params: EncodeBearerNoteParams): string {
  if (!params || typeof params !== 'object') {
    throw new AudrenBearerError('INVALID_TOKEN', 'encodeBearerNote params must be an object');
  }
  const networkByte = networkToByte(params.network);
  if (!Number.isInteger(params.poolId) || params.poolId < 0 || params.poolId > U32_MAX) {
    throw new AudrenBearerError('INVALID_TOKEN', `poolId must be u32, got ${String(params.poolId)}`);
  }
  if (!Number.isInteger(params.laneId) || params.laneId < 0 || params.laneId >= NUM_LANES) {
    throw new AudrenBearerError(
      'INVALID_TOKEN',
      `bearer laneId must be in 0..${NUM_LANES - 1}, got ${String(params.laneId)}`,
    );
  }
  const leafIndex = parseU64(params.leafIndex, 'leafIndex');
  if (leafIndex >= MAX_LEAVES_PER_LANE) {
    throw new AudrenBearerError('INVALID_TOKEN', 'bearer leafIndex exceeds MAX_LEAVES_PER_LANE');
  }
  if (!(params.secret instanceof Uint8Array) || params.secret.byteLength !== 32 || isAllZero32(params.secret)) {
    throw new AudrenBearerError('INVALID_TOKEN', 'bearer secret must be a non-zero 32-byte Uint8Array');
  }
  const bytes: number[] = [BEARER_VERSION_V1, networkByte];
  encodeUvarint(BigInt(params.poolId), bytes);
  bytes.push(params.laneId);
  encodeUvarint(leafIndex, bytes);
  const raw = new Uint8Array(bytes.length + 32);
  try {
    raw.set(bytes, 0);
    raw.set(params.secret, bytes.length);
    return bech32mEncodeBytes(BEARER_HRP, raw, BEARER_MAX_BECH32M_LEN);
  } finally {
    raw.fill(0);
  }
}

function decodeRawAudb1(rawToken: string): DecodedBearerNote {
  if (typeof rawToken !== 'string' || rawToken.length < 12 || rawToken.length > BEARER_MAX_BECH32M_LEN) {
    throw new AudrenBearerError('INVALID_TOKEN', 'invalid audb1 bech32m bearer length');
  }
  let lower: string;
  let raw: Uint8Array;
  try {
    const dec = bech32mDecodeBytes(rawToken, BEARER_HRP, BEARER_MAX_BECH32M_LEN);
    lower = dec.encoded;
    raw = dec.bytes;
  } catch (err) {
    throw new AudrenBearerError(
      'INVALID_TOKEN',
      err instanceof Error ? err.message : 'invalid audb1 bech32m bearer token',
      { cause: err },
    );
  }
  try {
    if (raw.byteLength < 37) {
      throw new AudrenBearerError('INVALID_TOKEN', 'truncated audb1 bearer payload');
    }
    const version = raw[0]!;
    if (version !== BEARER_VERSION_V1) {
      throw new AudrenBearerError('INVALID_TOKEN', `unsupported audb1 bearer version: ${version}`);
    }
    const flags = raw[1]!;
    if ((flags & ~0b11) !== 0) {
      throw new AudrenBearerError('INVALID_TOKEN', 'reserved audb1 bearer flags must be zero');
    }
    const network = byteToNetwork(flags & 0b11);
    const state = { off: 2 };
    const poolId = Number(decodeUvarint(raw, state, BigInt(U32_MAX)));
    if (state.off >= raw.byteLength) {
      throw new AudrenBearerError('INVALID_TOKEN', 'truncated lane_id in audb1 bearer payload');
    }
    const laneId = raw[state.off++]!;
    if (laneId >= NUM_LANES) {
      throw new AudrenBearerError('INVALID_TOKEN', `bearer laneId must be in 0..${NUM_LANES - 1}`);
    }
    const leafIndex = decodeUvarint(raw, state, MAX_LEAVES_PER_LANE - 1n);
    if (raw.byteLength - state.off !== 32) {
      throw new AudrenBearerError(
        'INVALID_TOKEN',
        'invalid audb1 bearer payload trailing length (expected 32-byte secret)',
      );
    }
    const secret = raw.slice(state.off, state.off + 32);
    if (isAllZero32(secret)) {
      throw new AudrenBearerError('INVALID_TOKEN', 'bearer secret must be non-zero');
    }
    return attachBearerRedaction(
      {
        token: lower,
        version,
        network,
        poolId,
        laneId,
        leafIndex,
        secret,
      },
      ['token', 'secret'],
      () => ({
        token: '<REDACTED>',
        version,
        network,
        poolId,
        laneId,
        leafIndex: leafIndex.toString(),
        secret: '<REDACTED>',
      }),
      'DecodedBearerNote',
    );
  } finally {
    raw.fill(0);
  }
}

function isLoopbackHttpOrigin(urlWithoutHash: string): boolean {
  if (urlWithoutHash.length < 7 || urlWithoutHash.slice(0, 7).toLowerCase() !== 'http://') {
    return false;
  }
  const rest = urlWithoutHash.slice(7);
  const slashIdx = rest.indexOf('/');
  const authority = slashIdx >= 0 ? rest.slice(0, slashIdx) : rest;
  if (authority.includes('@')) return false;
  let host: string;
  if (authority.startsWith('[')) {
    const closeIdx = authority.indexOf(']');
    host = closeIdx >= 0 ? authority.slice(1, closeIdx) : '';
  } else {
    const colonIdx = authority.indexOf(':');
    host = colonIdx >= 0 ? authority.slice(0, colonIdx) : authority;
  }
  const lowerHost = host.toLowerCase();
  return lowerHost === 'localhost' || lowerHost === '127.0.0.1' || lowerHost === '::1';
}

function containsAudb1RawOrPercentDecoded(s: string): boolean {
  if (s.toLowerCase().includes('audb1')) return true;
  const decoded = s.replace(/%([0-9a-fA-F]{2})/g, (_, hex: string) =>
    String.fromCharCode(parseInt(hex, 16)),
  );
  return decoded.toLowerCase().includes('audb1');
}

function validateHttpsOrLoopbackBaseUrl(baseUrl: string): string {
  if (typeof baseUrl !== 'string') {
    throw new AudrenBearerError('INVALID_TOKEN', 'bearer claim baseUrl must be a string');
  }
  const trimmed = baseUrl.trim();
  if (trimmed.length === 0 || trimmed.includes('?') || trimmed.includes('#')) {
    throw new AudrenBearerError(
      'INVALID_TOKEN',
      'bearer claim base URL must not be empty or contain query/fragment',
    );
  }
  for (let i = 0; i < trimmed.length; i++) {
    const c = trimmed.charCodeAt(i);
    if (c <= 0x20 || c === 0x7f) {
      throw new AudrenBearerError(
        'INVALID_TOKEN',
        'bearer claim base URL must not contain whitespace or control characters',
      );
    }
  }
  const isHttps = trimmed.length > 8 && trimmed.slice(0, 8).toLowerCase() === 'https://';
  const isLoopback = isLoopbackHttpOrigin(trimmed);
  if (!isHttps && !isLoopback) {
    throw new AudrenBearerError(
      'INVALID_TOKEN',
      'bearer claim base URL must use https:// (or http://localhost for local dev)',
    );
  }
  const schemeLen = isHttps ? 8 : 7;
  const rest = trimmed.slice(schemeLen);
  const slashIdx = rest.indexOf('/');
  const authority = slashIdx >= 0 ? rest.slice(0, slashIdx) : rest;
  if (authority.length === 0 || authority.includes('@')) {
    throw new AudrenBearerError(
      'INVALID_TOKEN',
      'bearer claim base URL must have a valid host without embedded credentials',
    );
  }
  if (containsAudb1RawOrPercentDecoded(trimmed)) {
    throw new AudrenBearerError(
      'INVALID_TOKEN',
      'bearer claim base URL must not contain audb1 outside the #fragment',
    );
  }
  return trimmed;
}

/**
 * Build a canonical `#fragment`-only bearer claim URI from an `audb1...` capability:
 * - `baseUrl === undefined` -> `audren:claim#<canonical_audb1...>`
 * - `baseUrl === "https://<host>/<path>"` -> `https://<host>/<path>#<canonical_audb1...>`
 */
export function buildBearerClaimUri(token: string, baseUrl?: string): string {
  if (typeof token !== 'string') {
    throw new AudrenBearerError('INVALID_TOKEN', 'bearer token must be a string');
  }
  const decoded = decodeRawAudb1(token.trim());
  try {
    if (baseUrl === undefined) {
      return `audren:claim#${decoded.token}`;
    }
    const cleanBase = validateHttpsOrLoopbackBaseUrl(baseUrl);
    return `${cleanBase}#${decoded.token}`;
  } finally {
    decoded.secret.fill(0);
  }
}

/**
 * Strictly decode a bare `audb1...` bearer token OR a `#fragment`-only claim URI
 * (`audren:claim#audb1...` or `https://<host>/<path>#audb1...`).
 *
 * **Fail-closed security guard:** Unconditionally rejects bearer secrets placed in `?query`
 * strings or `/path` segments (preventing HTTP log, `Referer`, and unfurl-bot leakage).
 */
export function decodeBearerNote(input: string): DecodedBearerNote {
  if (typeof input !== 'string') {
    throw new AudrenBearerError('INVALID_TOKEN', 'bearer note input must be a string');
  }
  const trimmed = input.trim();
  if (trimmed.length === 0) {
    throw new AudrenBearerError('INVALID_TOKEN', 'bearer note input must not be empty');
  }
  const lowerPrefix7 = trimmed.slice(0, 7).toLowerCase();
  const lowerPrefix8 = trimmed.slice(0, 8).toLowerCase();

  if (lowerPrefix7 === 'audren:') {
    const hashIdx = trimmed.indexOf('#');
    if (hashIdx < 0) {
      throw new AudrenBearerError(
        'INVALID_TOKEN',
        'audren:claim URI must place audb1 bearer token strictly in #fragment',
      );
    }
    const beforeHash = trimmed.slice(0, hashIdx);
    const frag = trimmed.slice(hashIdx + 1);
    if (beforeHash.includes('?')) {
      throw new AudrenBearerError(
        'INVALID_TOKEN',
        'audren:claim URI must not contain query parameters',
      );
    }
    const action = beforeHash.slice(7).trim();
    if (action.toLowerCase() !== 'claim') {
      throw new AudrenBearerError(
        'INVALID_TOKEN',
        'bearer URI scheme must be audren:claim#<audb1...>',
      );
    }
    return decodeRawAudb1(frag.trim());
  }

  if (lowerPrefix8 === 'https://' || lowerPrefix7 === 'http://') {
    const hashIdx = trimmed.indexOf('#');
    if (hashIdx < 0) {
      throw new AudrenBearerError(
        'INVALID_TOKEN',
        'web bearer claim URL must place audb1 token strictly in #fragment (never query/path)',
      );
    }
    const beforeHash = trimmed.slice(0, hashIdx);
    const frag = trimmed.slice(hashIdx + 1);
    if (
      beforeHash.slice(0, 8).toLowerCase() !== 'https://' &&
      !isLoopbackHttpOrigin(beforeHash)
    ) {
      throw new AudrenBearerError(
        'INVALID_TOKEN',
        'web bearer claim URL must use https:// (or http://localhost for local dev)',
      );
    }
    if (containsAudb1RawOrPercentDecoded(beforeHash)) {
      throw new AudrenBearerError(
        'INVALID_TOKEN',
        'bearer token must never appear in URL path or query string',
      );
    }
    return decodeRawAudb1(frag.trim());
  }

  return decodeRawAudb1(trimmed);
}

/** Returns `true` iff `input` is a valid `audb1...` capability or `#fragment`-only claim URI. */
export function isValidBearerNote(input: string): boolean {
  try {
    const dec = decodeBearerNote(input);
    dec.secret.fill(0);
    return true;
  } catch {
    return false;
  }
}

// =============================================================================
// Deterministic HRW Decoy-Padded Inspection Planning & Offline Verification
// =============================================================================

function hrwPageScore(
  decoyKey: Uint8Array,
  poolId: number,
  kind: number,
  laneId: number,
  seq: bigint,
): Uint8Array {
  const buf = new Uint8Array(KDF_DOMAIN_BEARER_PAGE_DECOY_BYTES.byteLength + 32 + 4 + 2 + 8);
  let off = 0;
  try {
    buf.set(KDF_DOMAIN_BEARER_PAGE_DECOY_BYTES, off);
    off += KDF_DOMAIN_BEARER_PAGE_DECOY_BYTES.byteLength;
    buf.set(decoyKey, off);
    off += 32;
    buf.set(u32Le(poolId), off);
    off += 4;
    buf[off++] = kind;
    buf[off++] = laneId;
    buf.set(u64Le(seq), off);
    return sha256(buf);
  } finally {
    buf.fill(0);
  }
}

function selectHistoricalPageDecoys(
  decoyKey: Uint8Array,
  poolId: number,
  kind: number,
  laneId: number,
  targetSeq: bigint,
  count: number,
): bigint[] {
  if (targetSeq === 0n || count <= 0) return [];
  const startSeq =
    targetSeq > MAX_BEARER_PAGE_DECOY_WINDOW ? targetSeq - MAX_BEARER_PAGE_DECOY_WINDOW : 0n;
  const scored: Array<{ score: Uint8Array; seq: bigint }> = [];
  for (let seq = startSeq; seq < targetSeq; seq++) {
    scored.push({ score: hrwPageScore(decoyKey, poolId, kind, laneId, seq), seq });
  }
  scored.sort((a, b) => {
    const cmp = compareBytesBe(b.score, a.score);
    if (cmp !== 0) return cmp;
    return a.seq < b.seq ? -1 : a.seq > b.seq ? 1 : 0;
  });
  return scored.slice(0, count).map((x) => x.seq);
}

/**
 * Plan Call 1 (`SubtreePage` + `MemoPage`) addresses for inspecting a decoded bearer note.
 *
 * In `privacyMode: 'strict'` (default), pads the batch with deterministic `decoyKey`-keyed
 * guaranteed-live lane `0..activeLanes` pages + top-3 historical HRW pages (`seq < targetSeq`),
 * sorted lexicographically for a single `getMultipleAccounts` batch.
 */
export function planBearerInspectPages(
  decoded: DecodedBearerNote,
  options?: {
    programId?: string | Uint8Array;
    privacyMode?: BearerPrivacyMode;
    activeLanesHint?: number;
  },
): BearerInspectPagePlan {
  const programId = options?.programId ?? AUDREN_PROGRAM_ID;
  const strictPrivacy = (options?.privacyMode ?? 'strict') !== 'fast';
  const subtreePageSeq = decoded.leafIndex / BigInt(SUBTREE_LEAVES);
  const memoPageSeq = decoded.leafIndex / BigInt(MEMO_NOTES_PER_PAGE);

  const targetSubtreePda = deriveSubtreePdaSync(
    decoded.poolId,
    decoded.laneId,
    subtreePageSeq,
    programId,
  ).address;
  const targetMemoPda = deriveMemoPdaSync(
    decoded.poolId,
    decoded.laneId,
    memoPageSeq,
    programId,
  ).address;

  const set = new Set<string>([targetSubtreePda, targetMemoPda]);

  if (strictPrivacy) {
    const keys = deriveBearerKeys(decoded.secret);
    let decoyKey: Uint8Array | null = null;
    try {
      decoyKey = deriveDecoyKey(keys.nkBytes);
      const rawHint = options?.activeLanesHint ?? DEFAULT_INITIAL_LANES;
      const hint = Math.min(NUM_LANES, Math.max(DEFAULT_INITIAL_LANES, Math.trunc(rawHint)));
      const lanesBound = Math.min(NUM_LANES, Math.max(hint, decoded.laneId + 1));

      for (let lane = 0; lane < lanesBound; lane++) {
        set.add(deriveSubtreePdaSync(decoded.poolId, lane, 0n, programId).address);
        set.add(deriveMemoPdaSync(decoded.poolId, lane, 0n, programId).address);
      }
      for (const seq of selectHistoricalPageDecoys(
        decoyKey,
        decoded.poolId,
        0,
        decoded.laneId,
        subtreePageSeq,
        BEARER_HISTORICAL_PAGE_DECOYS,
      )) {
        set.add(deriveSubtreePdaSync(decoded.poolId, decoded.laneId, seq, programId).address);
      }
      for (const seq of selectHistoricalPageDecoys(
        decoyKey,
        decoded.poolId,
        1,
        decoded.laneId,
        memoPageSeq,
        BEARER_HISTORICAL_PAGE_DECOYS,
      )) {
        set.add(deriveMemoPdaSync(decoded.poolId, decoded.laneId, seq, programId).address);
      }
    } finally {
      decoyKey?.fill(0);
      zeroizeKeys(keys);
    }
  }

  const addresses = Array.from(set).sort(compareAscii);
  return {
    subtreePageSeq,
    memoPageSeq,
    targetSubtreePda,
    targetMemoPda,
    addresses,
    targetSubtreeIndex: addresses.indexOf(targetSubtreePda),
    targetMemoIndex: addresses.indexOf(targetMemoPda),
  };
}

/**
 * Plan Call 2 (`NullifierPDA`) addresses for checking whether a verified bearer note is spent.
 *
 * In `privacyMode: 'strict'` (default), pads `[targetNullifierPda]` with `decoyCount` (default 15,
 * max 63) deterministic canonical-Fr `NullifierPDA`s derived from `deriveDecoyKey(nk)`, sorted
 * lexicographically for a single `getMultipleAccounts` call.
 */
export function planBearerInspectNullifiers(
  decoded: DecodedBearerNote,
  nullifier: Uint8Array,
  options?: {
    programId?: string | Uint8Array;
    privacyMode?: BearerPrivacyMode;
    decoyCount?: number;
  },
): BearerInspectNullifierPlan {
  if (
    !(nullifier instanceof Uint8Array) ||
    nullifier.byteLength !== 32 ||
    isAllZero32(nullifier) ||
    !isCanonicalFr(nullifier)
  ) {
    throw new AudrenBearerError('INVALID_TOKEN', 'nullifier must be a non-zero canonical BN254 Fr scalar');
  }
  const programId = options?.programId ?? AUDREN_PROGRAM_ID;
  const strictPrivacy = (options?.privacyMode ?? 'strict') !== 'fast';
  const targetNullifierPda = deriveNullifierPdaSync(decoded.poolId, nullifier, programId).address;
  const set = new Set<string>([targetNullifierPda]);

  if (strictPrivacy) {
    const wantDecoys = options?.decoyCount ?? DEFAULT_BEARER_INSPECT_DECOY_NULLIFIERS;
    if (
      !Number.isInteger(wantDecoys) ||
      wantDecoys < 0 ||
      wantDecoys > MAX_BEARER_INSPECT_DECOY_NULLIFIERS
    ) {
      throw new AudrenBearerError(
        'INVALID_TOKEN',
        `decoyCount must be an integer in 0..=${MAX_BEARER_INSPECT_DECOY_NULLIFIERS}`,
      );
    }
    const keys = deriveBearerKeys(decoded.secret);
    let decoyKey: Uint8Array | null = null;
    const preimage = new Uint8Array(KDF_DOMAIN_BEARER_NF_DECOY_BYTES.byteLength + 32 + 4 + 4);
    try {
      decoyKey = deriveDecoyKey(keys.nkBytes);
      let off = 0;
      preimage.set(KDF_DOMAIN_BEARER_NF_DECOY_BYTES, off);
      off += KDF_DOMAIN_BEARER_NF_DECOY_BYTES.byteLength;
      preimage.set(decoyKey, off);
      off += 32;
      preimage.set(u32Le(decoded.poolId), off);
      const counterOff = off + 4;
      const dv = new DataView(preimage.buffer);

      let counter = 0;
      while (set.size < 1 + wantDecoys) {
        if (counter > U32_MAX) {
          throw new AudrenBearerError('INVALID_TOKEN', 'bearer decoy counter overflow');
        }
        dv.setUint32(counterOff, counter, true);
        counter += 1;
        const candNf = maskToFrBe(sha256(preimage));
        if (isAllZero32(candNf) || bytesEqual32(candNf, nullifier)) {
          continue;
        }
        set.add(deriveNullifierPdaSync(decoded.poolId, candNf, programId).address);
      }
    } finally {
      preimage.fill(0);
      decoyKey?.fill(0);
      zeroizeKeys(keys);
    }
  }

  const addresses = Array.from(set).sort(compareAscii);
  return {
    targetNullifierPda,
    addresses,
    targetNullifierIndex: addresses.indexOf(targetNullifierPda),
  };
}

/**
 * Cryptographically verify and decrypt a bearer note from its raw on-chain `SubtreePage`,
 * `MemoPage`, and owner-verified `NullifierPDA` existence flag.
 *
 * - Enforces strict `AUD1SB01` / `AUD1MM01` magic, `poolId`, `laneId`, `pageSeq`, and `count`.
 * - Uses **post-quantum symmetric `nk`-only decryption** (`tryDecryptAndVerifySelfMemoEntry`,
 *   strictly skipping X25519 ECDH) and verifies `cm == SubtreePage[slot]` before trusting any field.
 * - `nullifierAccountExists` MUST reflect `account !== null && account.owner === programId`
 *   (spent Audren `NullifierPDA`s have `space = 0`; SystemProgram 1-lamport dust MUST be `false`).
 */
export function verifyBearerNoteFromAccounts(params: {
  decoded: DecodedBearerNote;
  subtreePageData: Uint8Array;
  memoPageData: Uint8Array;
  nullifierAccountExists: boolean;
  programId?: string | Uint8Array;
}): InspectedBearerNote {
  const { decoded, subtreePageData, memoPageData, nullifierAccountExists } = params;
  const programId = params.programId ?? AUDREN_PROGRAM_ID;

  let sub;
  let memo;
  try {
    sub = decodeSubtreePage(subtreePageData);
    memo = decodeMemoPage(memoPageData);
  } catch (err) {
    throw new AudrenBearerError(
      'NOTE_NOT_FOUND',
      err instanceof Error ? err.message : 'invalid SubtreePage or MemoPage account data',
      { cause: err },
    );
  }

  const expectedSubSeq = decoded.leafIndex / BigInt(SUBTREE_LEAVES);
  const expectedMemoSeq = decoded.leafIndex / BigInt(MEMO_NOTES_PER_PAGE);
  const subSlot = Number(decoded.leafIndex % BigInt(SUBTREE_LEAVES));
  const memoSlot = Number(decoded.leafIndex % BigInt(MEMO_NOTES_PER_PAGE));

  if (sub.poolId !== decoded.poolId || sub.laneId !== decoded.laneId || sub.pageSeq !== expectedSubSeq) {
    throw new AudrenBearerError('NOTE_NOT_FOUND', 'SubtreePage poolId, laneId, or pageSeq mismatch');
  }
  if (subSlot >= sub.count) {
    throw new AudrenBearerError('NOTE_NOT_FOUND', 'bearer leafIndex not yet present in SubtreePage');
  }
  if (
    memo.poolId !== decoded.poolId ||
    memo.laneId !== decoded.laneId ||
    memo.pageSeq !== expectedMemoSeq
  ) {
    throw new AudrenBearerError('NOTE_NOT_FOUND', 'MemoPage poolId, laneId, or pageSeq mismatch');
  }
  if (memoSlot >= memo.count) {
    throw new AudrenBearerError('NOTE_NOT_FOUND', 'bearer leafIndex not yet present in MemoPage');
  }

  const onchainCm = sub.leaves[subSlot]!;
  const entry = memo.entries[memoSlot]!;

  const keys = deriveBearerKeys(decoded.secret);
  try {
    const dec = tryDecryptAndVerifySelfMemoEntry(
      keys.spendPkBytes,
      keys.nkBytes,
      entry.viewTag,
      entry.ephemeralPk,
      entry.ciphertext,
      onchainCm,
    );
    if (!dec) {
      throw new AudrenBearerError(
        'COMMITMENT_MISMATCH',
        'bearer PQ self-memo decryption or on-chain commitment verification failed',
      );
    }

    const globalLeafIndex = (BigInt(decoded.laneId) << 36n) | decoded.leafIndex;
    const stealth = deriveStealthOwner(keys.spendPk, dec.tweak);
    const cmFr = computeNoteCommitment(stealth, deriveAssetId(dec.mint), dec.amount, dec.blinding);
    const nfFr = computeRealNullifier(keys.nk, cmFr, globalLeafIndex);
    const nullifier = frToBeBytes(nfFr);
    const nullifierPda = deriveNullifierPdaSync(decoded.poolId, nullifier, programId).address;
    const mintB58 = base58Encode(dec.mint);
    const paymentIdDisplay = isZeroPaymentId(dec.paymentId)
      ? null
      : formatPaymentId(dec.paymentId);
    const status: BearerNoteStatus = nullifierAccountExists ? 'spent' : 'unclaimed';

    return attachBearerRedaction(
      {
        status,
        network: decoded.network,
        poolId: decoded.poolId,
        laneId: decoded.laneId,
        leafIndex: decoded.leafIndex,
        globalLeafIndex,
        mint: new Uint8Array(dec.mint),
        mintB58,
        amount: dec.amount,
        paymentId: new Uint8Array(dec.paymentId),
        paymentIdDisplay,
        isDynamic: dec.isDynamic,
        stealthOwner: frToBeBytes(stealth),
        commitment: new Uint8Array(onchainCm),
        nullifier,
        nullifierPda,
        tweak: dec.tweak,
        tweakBytes: frToBeBytes(dec.tweak),
        blinding: dec.blinding,
        blindingBytes: frToBeBytes(dec.blinding),
      },
      ['tweak', 'tweakBytes', 'blinding', 'blindingBytes'],
      () => ({
        status,
        network: decoded.network,
        poolId: decoded.poolId,
        laneId: decoded.laneId,
        leafIndex: decoded.leafIndex.toString(),
        mintB58,
        amount: dec.amount.toString(),
        paymentIdDisplay,
        isDynamic: dec.isDynamic,
        nullifierPda,
        tweak: '<REDACTED>',
        blinding: '<REDACTED>',
      }),
      'InspectedBearerNote',
    );
  } finally {
    zeroizeKeys(keys);
  }
}

/**
 * Convert a cryptographically verified `InspectedBearerNote` into a standard `OwnedNote` ready
 * for `reconstructWitness` / `reconstructWitnessesForNotes` / `proveJoinSplit`.
 */
export function bearerNoteToOwnedNote(inspected: InspectedBearerNote): OwnedNote {
  return {
    poolId: inspected.poolId,
    laneId: inspected.laneId,
    leafIndex: inspected.leafIndex,
    globalLeafIndex: inspected.globalLeafIndex,
    mint: new Uint8Array(inspected.mint),
    amount: inspected.amount,
    tweak: new Uint8Array(inspected.tweakBytes),
    blinding: new Uint8Array(inspected.blindingBytes),
    stealthOwner: new Uint8Array(inspected.stealthOwner),
    commitment: new Uint8Array(inspected.commitment),
    nullifier: new Uint8Array(inspected.nullifier),
    paymentId: new Uint8Array(inspected.paymentId),
    isDynamic: inspected.isDynamic,
    spent: inspected.status === 'spent',
    frozenIntraSiblings: null,
    frozenIntraPositions: null,
  };
}

/**
 * Deterministic sender recovery helper: scan a matching `(SubtreePage, MemoPage)` pair for a note
 * belonging to `secret` (e.g. after re-deriving `secret = deriveBearerSeed(masterSeed, idx)`
 * when local `(laneId, leafIndex)` state was lost).
 */
export function scanPagesForBearerSecret(params: {
  secret: Uint8Array;
  poolId: number;
  laneId: number;
  subtreePageData: Uint8Array;
  memoPageData: Uint8Array;
}): RecoveredBearerLocator | null {
  const { secret, poolId, laneId, subtreePageData, memoPageData } = params;
  if (!Number.isInteger(laneId) || laneId < 0 || laneId >= NUM_LANES) {
    throw new AudrenBearerError('INVALID_TOKEN', `laneId must be in 0..${NUM_LANES - 1}`);
  }
  let sub;
  let memo;
  try {
    sub = decodeSubtreePage(subtreePageData);
    memo = decodeMemoPage(memoPageData);
  } catch (err) {
    throw new AudrenBearerError(
      'NOTE_NOT_FOUND',
      err instanceof Error ? err.message : 'invalid SubtreePage or MemoPage account data',
      { cause: err },
    );
  }
  if (
    sub.poolId !== poolId ||
    sub.laneId !== laneId ||
    memo.poolId !== poolId ||
    memo.laneId !== laneId
  ) {
    throw new AudrenBearerError('NOTE_NOT_FOUND', 'SubtreePage or MemoPage poolId/laneId mismatch');
  }

  const subStart = sub.pageSeq * BigInt(SUBTREE_LEAVES);
  const subEnd = subStart + BigInt(sub.count);
  const memoStart = memo.pageSeq * BigInt(MEMO_NOTES_PER_PAGE);
  const memoEnd = memoStart + BigInt(memo.count);

  const overlapStart = subStart > memoStart ? subStart : memoStart;
  const overlapEnd = subEnd < memoEnd ? subEnd : memoEnd;
  if (overlapStart >= overlapEnd) return null;

  const keys = deriveBearerKeys(secret);
  try {
    for (let leafIndex = overlapStart; leafIndex < overlapEnd; leafIndex++) {
      const subSlot = Number(leafIndex - subStart);
      const memoSlot = Number(leafIndex - memoStart);
      const onchainCm = sub.leaves[subSlot]!;
      const entry = memo.entries[memoSlot]!;
      const dec = tryDecryptAndVerifySelfMemoEntry(
        keys.spendPkBytes,
        keys.nkBytes,
        entry.viewTag,
        entry.ephemeralPk,
        entry.ciphertext,
        onchainCm,
      );
      if (dec) {
        const globalLeafIndex = (BigInt(laneId) << 36n) | leafIndex;
        const stealth = deriveStealthOwner(keys.spendPk, dec.tweak);
        const cmFr = computeNoteCommitment(stealth, deriveAssetId(dec.mint), dec.amount, dec.blinding);
        const nfFr = computeRealNullifier(keys.nk, cmFr, globalLeafIndex);
        return {
          laneId,
          leafIndex,
          mint: new Uint8Array(dec.mint),
          mintB58: base58Encode(dec.mint),
          amount: dec.amount,
          commitment: new Uint8Array(onchainCm),
          nullifier: frToBeBytes(nfFr),
          paymentId: new Uint8Array(dec.paymentId),
          isDynamic: dec.isDynamic,
        };
      }
    }
    return null;
  } finally {
    zeroizeKeys(keys);
  }
}

// =============================================================================
// High-Level Live Owner-Aware RPC Inspection, Claimability & Economy Witness
// =============================================================================

function extractProgramOwnedAccountData(
  owned: unknown,
  expectedLength: number,
  expectedOwnerB58: string,
): Array<Uint8Array | null> {
  if (!Array.isArray(owned) || owned.length !== expectedLength) {
    throw new AudrenBearerError(
      'RPC_ERROR',
      'fetchMultipleAccountsWithOwner returned unexpected result length',
    );
  }
  return owned.map((acc) => {
    if (acc === null || acc === undefined) return null;
    if (
      typeof acc !== 'object' ||
      typeof (acc as { owner?: unknown }).owner !== 'string' ||
      (acc as { owner: string }).owner.length === 0 ||
      !((acc as { data?: unknown }).data instanceof Uint8Array)
    ) {
      throw new AudrenBearerError(
        'RPC_ERROR',
        'fetchMultipleAccountsWithOwner returned malformed account entry',
      );
    }
    const entry = acc as OwnedRpcAccountEntry;
    // Strict owner filter:
    // - Spent NullifierPDA (`owner === programId`, `data.length === 0`) -> `new Uint8Array(0)` (non-null = spent)
    // - 1-lamport SystemProgram dust (`owner === SystemProgram`) -> `null` (unclaimed)
    if (entry.owner !== expectedOwnerB58) return null;
    return entry.data;
  });
}

async function fetchProgramOwnedAccountsChunk(
  rpcUrl: string,
  addresses: readonly string[],
  expectedOwnerB58: string,
  commitment: 'confirmed' | 'finalized',
  fn: typeof fetch,
  signal: AbortSignal,
): Promise<Array<Uint8Array | null>> {
  let resp: Response;
  let json: {
    error?: { message?: string };
    result?: { value?: Array<{ owner?: string; data?: [string, string] } | null> };
  };
  try {
    resp = await fn(rpcUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      redirect: 'manual',
      signal,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'getMultipleAccounts',
        params: [addresses, { encoding: 'base64', commitment }],
      }),
    });
    if (resp.type === 'opaqueredirect' || (resp.status >= 300 && resp.status < 400)) {
      await resp.body?.cancel?.().catch(() => {});
      throw new AudrenBearerError(
        'RPC_ERROR',
        `Solana RPC getMultipleAccounts returned unexpected HTTP ${resp.status || 302} redirect`,
      );
    }
    if (!resp.ok) {
      await resp.body?.cancel?.().catch(() => {});
      throw new AudrenBearerError(
        'RPC_ERROR',
        `Solana RPC getMultipleAccounts failed with HTTP ${resp.status}`,
      );
    }
    json = (await resp.json()) as typeof json;
  } catch (err) {
    if (err instanceof AudrenBearerError) throw err;
    throw new AudrenBearerError(
      'RPC_ERROR',
      err instanceof Error ? err.message : 'Solana RPC request failed',
      { cause: err },
    );
  }
  if (!json || typeof json !== 'object' || Array.isArray(json)) {
    throw new AudrenBearerError(
      'RPC_ERROR',
      'Solana RPC getMultipleAccounts returned malformed JSON envelope',
    );
  }
  if (json.error) {
    throw new AudrenBearerError(
      'RPC_ERROR',
      `Solana RPC error: ${json.error.message ?? JSON.stringify(json.error)}`,
    );
  }
  const values = json.result?.value;
  if (!Array.isArray(values) || values.length !== addresses.length) {
    throw new AudrenBearerError(
      'RPC_ERROR',
      'Solana RPC getMultipleAccounts returned unexpected account count',
    );
  }
  return values.map((acc) => {
    if (acc === null || acc === undefined) return null;
    if (
      typeof acc !== 'object' ||
      typeof acc.owner !== 'string' ||
      acc.owner.length === 0 ||
      !Array.isArray(acc.data) ||
      typeof acc.data[0] !== 'string' ||
      acc.data[1] !== 'base64'
    ) {
      throw new AudrenBearerError(
        'RPC_ERROR',
        'Solana RPC getMultipleAccounts returned malformed account entry',
      );
    }
    if (acc.owner !== expectedOwnerB58) return null;
    return decodeBase64Strict(acc.data[0]);
  });
}

async function fetchOwnerFilteredBatch(
  addresses: readonly string[],
  expectedOwnerB58: string,
  commitment: 'confirmed' | 'finalized',
  options: InspectBearerNoteOptions,
): Promise<Array<Uint8Array | null>> {
  if (options.fetchMultipleAccountsWithContext) {
    try {
      const res = await options.fetchMultipleAccountsWithContext(addresses, commitment);
      if (!res || typeof res !== 'object') {
        throw new AudrenBearerError(
          'RPC_ERROR',
          'fetchMultipleAccountsWithContext returned malformed response',
        );
      }
      return extractProgramOwnedAccountData(res.accounts, addresses.length, expectedOwnerB58);
    } catch (err) {
      if (err instanceof AudrenBearerError) throw err;
      throw new AudrenBearerError(
        'RPC_ERROR',
        err instanceof Error ? err.message : 'fetchMultipleAccountsWithContext failed',
        { cause: err },
      );
    }
  }
  if (options.fetchMultipleAccountsWithOwner) {
    try {
      const owned = await options.fetchMultipleAccountsWithOwner(addresses, commitment);
      return extractProgramOwnedAccountData(owned, addresses.length, expectedOwnerB58);
    } catch (err) {
      if (err instanceof AudrenBearerError) throw err;
      throw new AudrenBearerError(
        'RPC_ERROR',
        err instanceof Error ? err.message : 'fetchMultipleAccountsWithOwner failed',
        { cause: err },
      );
    }
  }
  if (options.fetchMultipleAccounts) {
    if (
      (options.fetchMultipleAccounts as unknown as Record<symbol, unknown>)[
        AUDREN_UNOWNED_BATCH_FETCHER
      ] === true
    ) {
      throw new AudrenBearerError(
        'RPC_ERROR',
        'Do not pass createSolanaRpcBatchFetcher to inspectBearerNote — it drops account owners and treats 0-byte spent NullifierPDAs as null. Pass { rpcUrl }, { fetchMultipleAccountsWithContext }, or { fetchMultipleAccountsWithOwner } instead.',
      );
    }
    try {
      const raw = await options.fetchMultipleAccounts(addresses, commitment);
      if (!Array.isArray(raw) || raw.length !== addresses.length) {
        throw new AudrenBearerError(
          'RPC_ERROR',
          'fetchMultipleAccounts returned mismatched length',
        );
      }
      return raw;
    } catch (err) {
      if (err instanceof AudrenBearerError) throw err;
      throw new AudrenBearerError(
        'RPC_ERROR',
        err instanceof Error ? err.message : 'fetchMultipleAccounts failed',
        { cause: err },
      );
    }
  }
  if (options.rpcUrl) {
    const fn = options.fetchImpl ?? globalThis.fetch;
    if (typeof fn !== 'function') {
      throw new AudrenBearerError('RPC_ERROR', 'fetch is not available in this runtime');
    }
    const timeoutMs = options.timeoutMs ?? DEFAULT_RPC_TIMEOUT_MS;
    if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs < 0) {
      throw new AudrenBearerError('RPC_ERROR', `timeoutMs must be a non-negative finite number`);
    }
    const effectiveTimeoutMs = Math.min(MAX_SET_TIMEOUT_MS, Math.trunc(timeoutMs));
    const controller = new AbortController();
    const timer =
      effectiveTimeoutMs > 0
        ? setTimeout(
            () => controller.abort(new Error(`Solana RPC timed out after ${effectiveTimeoutMs} ms`)),
            effectiveTimeoutMs,
          )
        : null;
    const onCallerAbort = () => controller.abort(options.signal?.reason);
    if (options.signal) {
      if (options.signal.aborted) {
        if (timer !== null) clearTimeout(timer);
        controller.abort(options.signal.reason);
      } else {
        options.signal.addEventListener('abort', onCallerAbort, { once: true });
      }
    }
    try {
      const out: Array<Uint8Array | null> = [];
      for (let i = 0; i < addresses.length; i += MAX_RPC_MULTIPLE_ACCOUNTS) {
        const chunk = await fetchProgramOwnedAccountsChunk(
          options.rpcUrl,
          addresses.slice(i, i + MAX_RPC_MULTIPLE_ACCOUNTS),
          expectedOwnerB58,
          commitment,
          fn,
          controller.signal,
        );
        out.push(...chunk);
      }
      return out;
    } finally {
      if (timer !== null) clearTimeout(timer);
      options.signal?.removeEventListener('abort', onCallerAbort);
    }
  }
  throw new AudrenBearerError(
    'RPC_ERROR',
    'inspectBearerNote requires rpcUrl, fetchMultipleAccountsWithContext, fetchMultipleAccountsWithOwner, or owner-filtered fetchMultipleAccounts',
  );
}

/**
 * 1-call local zero-knowledge inspection of a portable bearer note capability (`audb1...` or
 * `#fragment`-only claim URI):
 *
 * 1. Strictly decodes `tokenOrUri` (`#fragment`-only, rejecting query/path leakage).
 * 2. **Call 1 (`getMultipleAccounts`):** Fetches `[SubtreePage, MemoPage]` (padded with
 *    deterministic `decoyKey` pages in default `'strict'` privacy mode).
 * 3. Locally decrypts the `106 B` memo using **PQ symmetric `nk`-only decryption** and
 *    verifies `cm == SubtreePage[slot]` before trusting any field.
 * 4. **Call 2 (`getMultipleAccounts`):** Fetches `[NullifierPDA]` (padded with 15 deterministic
 *    decoy `NullifierPDA`s in default `'strict'` privacy mode) with strict `owner === programId`
 *    filtering (`0 B` program-owned account -> `'spent'`, `SystemProgram` dust -> `'unclaimed'`).
 */
export async function inspectBearerNote(
  tokenOrUri: string,
  options: InspectBearerNoteOptions,
): Promise<InspectedBearerNote> {
  if (!options || typeof options !== 'object') {
    throw new AudrenBearerError('RPC_ERROR', 'inspectBearerNote options must be an object');
  }
  const decoded = decodeBearerNote(tokenOrUri);
  const programIdBytes = toPubkeyBytes(options.programId ?? AUDREN_PROGRAM_ID);
  const programIdB58 = base58Encode(programIdBytes);
  const commitment = options.commitment ?? 'confirmed';
  const privacyMode = options.privacyMode ?? 'strict';

  try {
    // Call 1: decoy-padded [SubtreePage, MemoPage]
    const pagePlan = planBearerInspectPages(decoded, {
      programId: programIdBytes,
      privacyMode,
      activeLanesHint: options.activeLanesHint,
    });
    const pageAccounts = await fetchOwnerFilteredBatch(
      pagePlan.addresses,
      programIdB58,
      commitment,
      options,
    );
    const subtreeData = pageAccounts[pagePlan.targetSubtreeIndex] ?? null;
    const memoData = pageAccounts[pagePlan.targetMemoIndex] ?? null;
    if (!subtreeData || !memoData) {
      throw new AudrenBearerError(
        'NOTE_NOT_FOUND',
        'bearer note SubtreePage or MemoPage not found on-chain for specified pool/lane/leaf',
      );
    }

    // Local PQ verification before Call 2 (fail-fast before querying NullifierPDA)
    const verifiedUnspent = verifyBearerNoteFromAccounts({
      decoded,
      subtreePageData: subtreeData,
      memoPageData: memoData,
      nullifierAccountExists: false,
      programId: programIdBytes,
    });

    // Call 2: decoy-padded [NullifierPDA] with owner === programId spent predicate
    const nfPlan = planBearerInspectNullifiers(decoded, verifiedUnspent.nullifier, {
      programId: programIdBytes,
      privacyMode,
      decoyCount: options.decoyNullifierCount,
    });
    const nfAccounts = await fetchOwnerFilteredBatch(
      nfPlan.addresses,
      programIdB58,
      commitment,
      options,
    );
    const nullifierExists = nfAccounts[nfPlan.targetNullifierIndex] !== null;

    if (!nullifierExists) {
      return verifiedUnspent;
    }
    return verifyBearerNoteFromAccounts({
      decoded,
      subtreePageData: subtreeData,
      memoPageData: memoData,
      nullifierAccountExists: true,
      programId: programIdBytes,
    });
  } finally {
    decoded.secret.fill(0);
  }
}

/**
 * Dust & fee pre-flight helper for wallets/claim UIs: checks whether an inspected bearer note is
 * unclaimed and strictly covers a gateway's quoted `relayerFee` (leaving `netAmount > 0`).
 *
 * When a gateway quotes a different `feeMint` (e.g. claiming an arbitrary long-tail SPL token via
 * `ExecViaEscrow` + `EXEC_FLAG_FEE_ON_OUTPUT` into SOL/USDC), sets `feeMintMatches: false` so the
 * UI knows to run the swap-claim quote rather than subtracting disparate mints directly.
 */
export function checkBearerClaimability(
  params: CheckBearerClaimabilityParams,
): BearerClaimabilityResult {
  const { inspected } = params;
  const amount = inspected.amount;
  const rawFee = params.feeQuote !== undefined ? params.feeQuote.relayerFee : params.relayerFee ?? 0n;
  const relayerFee = parseU64(rawFee, 'relayerFee');
  const feeMintB58 =
    params.feeQuote !== undefined
      ? params.feeQuote.feeMint
      : params.feeMint !== undefined
        ? base58Encode(toPubkeyBytes(params.feeMint))
        : inspected.mintB58;
  const feeMintMatches = feeMintB58 === inspected.mintB58;

  if (inspected.status === 'spent') {
    return {
      claimable: false,
      status: 'spent',
      amount,
      relayerFee,
      netAmount: 0n,
      shortfall: 0n,
      feeMintMatches,
      reason: 'bearer note is already spent (claimed or reclaimed)',
    };
  }
  if (relayerFee > 0n && !feeMintMatches) {
    return {
      claimable: false,
      status: 'unclaimed',
      amount,
      relayerFee,
      netAmount: 0n,
      shortfall: 0n,
      feeMintMatches: false,
      reason:
        'relayer fee mint differs from bearer note mint — use ExecViaEscrow with EXEC_FLAG_FEE_ON_OUTPUT or a self-signed claim',
    };
  }
  if (amount <= relayerFee) {
    const shortfall = relayerFee + 1n - amount;
    return {
      claimable: false,
      status: 'unclaimed',
      amount,
      relayerFee,
      netAmount: 0n,
      shortfall,
      feeMintMatches: true,
      reason: `bearer note amount (${amount}) does not exceed relayer fee (${relayerFee}); short by ${shortfall} atomic units`,
    };
  }
  return {
    claimable: true,
    status: 'unclaimed',
    amount,
    relayerFee,
    netAmount: amount - relayerFee,
    shortfall: 0n,
    feeMintMatches,
  };
}

/**
 * Build a ready-to-prove 1-input economy (`omitNf1: true` by default) `JoinSplitWitness` for
 * claiming or reclaiming a verified bearer note via:
 * - Shielded claim into an `aud1...` vault (`amountOut = 0n`, `out0` = recipient note, optional `out2` = `cm2` fee)
 * - Public Solana unshield (`amountOut = inspected.amount - relayerFee`, all outputs dummy `0n`, optional `WITHDRAW_FLAG_UNWRAP_WSOL`)
 * - Arbitrary-mint `ExecViaEscrow` zero-SOL claim (`amountOut = inspected.amount`, `relayerFee = 0n` on input + `EXEC_FLAG_FEE_ON_OUTPUT`)
 *
 * Feed the returned `witness` directly into `AudrenWasmProver.proveJoinsplit(witness)`.
 */
export function buildBearerClaimWitness(
  params: BuildBearerClaimWitnessParams,
): BuiltBearerClaimWitness {
  const { secret, inspected, merklePath } = params;
  if (inspected.status === 'spent') {
    throw new AudrenBearerError('INVALID_TOKEN', 'cannot build claim witness for an already-spent bearer note');
  }
  const amountOut = parseU64(params.amountOut ?? 0n, 'amountOut');
  const relayerFee = parseU64(params.relayerFee ?? 0n, 'relayerFee');
  const omitNf1 = params.omitNf1 ?? true;

  const assetId = deriveAssetId(inspected.mint);
  const dummyOut = (): JoinSplitOutputWitness => ({
    stealthOwner: 0n,
    assetId,
    amount: 0n,
    blinding: randomFr(params.randomBytes),
  });
  const out0 = params.out0 ?? dummyOut();
  const out1 = params.out1 ?? dummyOut();
  const out2 = params.out2 ?? dummyOut();

  const totalOut = out0.amount + out1.amount + out2.amount + amountOut + relayerFee;
  if (totalOut !== inspected.amount) {
    throw new AudrenBearerError(
      'INVALID_TOKEN',
      `bearer claim value conservation mismatch: inputs (${inspected.amount}) !== outputs+amountOut+relayerFee (${totalOut})`,
    );
  }

  const publicAssetId =
    params.publicAssetId ?? (amountOut > 0n || relayerFee > 0n ? assetId : 0n);

  const superRootFr =
    typeof params.superRoot === 'bigint' ? params.superRoot : frFromBeBytesStrict(params.superRoot);
  const ctxHashFr =
    typeof params.ctxHash === 'bigint' ? params.ctxHash : frFromBeBytesStrict(params.ctxHash);
  if (superRootFr < 0n || superRootFr >= BN254_FR_MODULUS) {
    throw new AudrenBearerError('INVALID_TOKEN', 'superRoot must be a canonical BN254 Fr scalar');
  }
  if (ctxHashFr < 0n || ctxHashFr >= BN254_FR_MODULUS) {
    throw new AudrenBearerError('INVALID_TOKEN', 'ctxHash must be a canonical BN254 Fr scalar');
  }

  const keys = deriveBearerKeys(secret);
  try {
    const input0: JoinSplitInputWitness = {
      spendSk: keys.spendSk,
      tweak: inspected.tweak,
      assetId,
      amount: inspected.amount,
      blinding: inspected.blinding,
      isDummy: false,
      merklePath,
    };
    const input1: JoinSplitInputWitness = {
      spendSk: keys.spendSk,
      tweak: 0n,
      assetId,
      amount: 0n,
      blinding: randomFr(params.randomBytes),
      isDummy: true,
      merklePath: emptyMerklePath4Ary(),
    };
    const witness: JoinSplitWitness = {
      superRoot: superRootFr,
      txAssetId: assetId,
      publicAssetId,
      publicAmountOut: amountOut,
      relayerFeeAmount: relayerFee,
      ctxHash: ctxHashFr,
      omitNf1,
      inputs: [input0, input1],
      outputs: [out0, out1, out2],
    };
    return {
      witness,
      assetId,
      nullifier: new Uint8Array(inspected.nullifier),
      nullifierPda: inspected.nullifierPda,
    };
  } finally {
    zeroizeKeys(keys);
  }
}
