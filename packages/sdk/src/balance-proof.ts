/**
 * Mode 3: Live Zero-Knowledge Proof of Holdings & Threshold Proofs (`audren-balance-proof/v2`).
 *
 * Reuses the frozen BLS12-381 `JoinSplitRedundantForestCircuit` (`vk_id = 0`, `192 B` compressed
 * proof) completely off-chain — ZERO on-chain changes, ZERO second proving key — verifying
 * directly against on-chain `A_global` (`48 B` compressed BLS12-381 G1) in `GlobalRootHistory`
 * (`AUDQRT01`) or permanent `RootCheckpoint` (`AUDQCP01`), with max 8 sub-proofs fitting cleanly
 * inside `MAX_BALANCE_PROOF_HEADER_BYTES = 16,384 B`.
 */

import { bls12_381 } from '@noble/curves/bls12-381.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  AUDREN_PROGRAM_ID,
  BLS12_381_G1_COMPRESSED_LEN,
  DIRECT_SCALAR_INPUTS,
  EPOCH_RING_LEN,
  FOREST_PATH_STEPS,
  GROTH16_PROOF_LEN,
  ROOT_RING_EPOCH,
  ROOT_RING_SLOT,
  SLOT_RING_LEN,
  VK_ID_DEFAULT,
} from './constants.js';
import { validateRootRing } from './instructions.js';
import {
  decodeGlobalRootHistory,
  decodeRootCheckpoint,
  decodeTreeStateWithOptionalStable,
  type GlobalRootHistory,
  type RootCheckpoint,
} from './layout.js';
import {
  base58Encode,
  deriveNullifierPdaSync,
  deriveRootCheckpointPdaSync,
  deriveRootsPdaSync,
  toPubkeyBytes,
} from './pda.js';
import {
  computeTransactBundle,
  deriveAssetId,
  frFromBeBytesStrict,
  maskToFrBe,
  packPublicAmountsMode,
  type ForestMerklePath,
} from './poseidon.js';
import { fetchMultipleAccountsRpc, validateGlobalRootHistory } from './scanner.js';
import type { CompactWalletStore, OwnedNote, RootSnapshotChoice } from './store.js';
import { getFrozenVerifyingKey, type FrozenBls12VerifyingKey } from './vk-constants.js';

export const BALANCE_PROOF_SCHEMA = 'audren-balance-proof/v2';
export const BALANCE_PROOF_HTTP_HEADER = 'X-Audren-Holdings-Proof';
export const BALANCE_PROOF_CTX_DOMAIN = 'audren/pq1/balance_proof';
export const GATEWAY_HOLDINGS_CHALLENGE_DOMAIN = 'audren/pq1/gateway_holdings_challenge';
export const MAX_BALANCE_PROOF_SUB_PROOFS = 8;
export const MAX_VERIFIER_DOMAIN_BYTES = 128;
export const MAX_BALANCE_PROOF_HEADER_BYTES = 16_384;

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });
const U64_MAX = 0xffff_ffff_ffff_ffffn;

export type BalanceProofErrorCode =
  | 'INVALID_FORMAT'
  | 'INVALID_PARAMETERS'
  | 'EXPIRED'
  | 'DUPLICATE_NULLIFIER'
  | 'INSUFFICIENT_THRESHOLD'
  | 'INVALID_PROOF'
  | 'VK_MISMATCH'
  | 'ROOT_NOT_FOUND'
  | 'NOTE_SPENT'
  | 'RPC_ERROR';

export class AudrenBalanceProofError extends Error {
  readonly code: BalanceProofErrorCode;
  constructor(code: BalanceProofErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'AudrenBalanceProofError';
    this.code = code;
  }
}

export interface ExecOutputParams {
  outAssetId: bigint;
  outStealthOwner: bigint;
  outBlinding: bigint;
  rfdBlinding: bigint;
}

export interface JoinSplitInputWitness {
  spendSk: bigint;
  tweak: bigint;
  assetId: bigint;
  amount: bigint;
  blinding: bigint;
  isDummy: boolean;
  bundleKind: number;
  slotInBundle: number;
  bundleIndex: bigint;
  sibA: bigint;
  sibB: bigint;
  sibC: bigint;
  producerNf0: bigint;
  execOtherOutAmount: bigint;
  execOtherRfdAmount: bigint;
  merklePath: ForestMerklePath;
}

export interface JoinSplitOutputWitness {
  isActive: boolean;
  stealthOwner: bigint;
  assetId: bigint;
  amount: bigint;
  blinding: bigint;
}

export interface JoinSplitWitness {
  peaks: readonly bigint[]; // length TOTAL_PEAKS = 52
  txAssetId: bigint;
  publicAssetId: bigint;
  publicAmountOut: bigint;
  relayerFeeAmount: bigint;
  ctxHash: bigint;
  omitNf1: boolean;
  execParams?: ExecOutputParams | null;
  inputs: [JoinSplitInputWitness, JoinSplitInputWitness];
  outputs: [JoinSplitOutputWitness, JoinSplitOutputWitness, JoinSplitOutputWitness];
}

export interface ThresholdBalanceSubProof {
  subThreshold: string;
  aGlobalHex: string;
  sha256RootHex: string;
  rootRingKind: number;
  rootRingIdx: number;
  nullifiersHex: [string, string];
  outCommitmentsHex: [string, string, string];
  bInnerHex: string;
  proofHex: string;
}

export interface ThresholdBalanceProof {
  schema: typeof BALANCE_PROOF_SCHEMA | string;
  programId: string;
  poolId: number;
  vkId: number;
  mint: string;
  minThreshold: string;
  verifierDomain: string;
  challengeHex: string;
  expiresAtUnix: number;
  proofs: ThresholdBalanceSubProof[];
}

export interface BalanceProofVerifyExpectation {
  programId?: string | Uint8Array;
  poolId?: number;
  expectedVkId?: number;
  mint: string | Uint8Array;
  minThreshold: bigint;
  verifierDomain: string;
  challenge: Uint8Array | string;
  nowUnix?: number;
  checkExpiry?: boolean;
  requireExpiry?: boolean;
  allowRetiredVkCheckpoints?: boolean;
  maxSubProofs?: number;
}

export interface VerifiedBalanceProofSummary {
  programId: string;
  programIdBytes: Uint8Array;
  poolId: number;
  vkId: number;
  mint: string;
  mintBytes: Uint8Array;
  provenThreshold: bigint;
  sumSubThresholds: bigint;
  subProofCount: number;
  uniqueNullifiers: Uint8Array[];
  roots: Array<{
    ringKind: number;
    ringIdx: number;
    aGlobal: Uint8Array;
    sha256Root: Uint8Array;
  }>;
  expiresAtUnix: number;
}

export interface BalanceProofRpcAccounts {
  rootsPda: string;
  checkpointPdas: Array<{ aGlobal: Uint8Array; sha256Root: Uint8Array; pda: string }>;
  nullifierPdas: Array<{ nullifier: Uint8Array; pda: string }>;
}

export type RootVerificationSource = 'root_history' | 'checkpoint';

export interface VerifiedRootProvenance {
  aGlobal: Uint8Array;
  rootSlot: bigint;
  source: RootVerificationSource;
  archivedSlot: bigint | null;
  sha256RootVerified: boolean;
}

export interface OnChainBalanceProofResult {
  summary: VerifiedBalanceProofSummary;
  verifiedAtSlot: bigint | null;
  roots: VerifiedRootProvenance[];
}

export interface ThresholdProofPlanChunk {
  notes: OwnedNote[];
  subThreshold: bigint;
}

export interface ThresholdProofPlan {
  minThreshold: bigint;
  totalCovered: bigint;
  chunks: ThresholdProofPlanChunk[];
}

export interface BuildBalanceProofWitnessesParams {
  spendSk: bigint;
  store: CompactWalletStore;
  treeRaw: Uint8Array;
  rootHistory: GlobalRootHistory;
  programId?: string | Uint8Array;
  mint: string | Uint8Array;
  minThreshold: bigint;
  verifierDomain: string;
  challenge: Uint8Array;
  expiresAtUnix?: number;
  maxSubProofs?: number;
  excludeNullifiers?: readonly Uint8Array[];
}

export interface BuiltBalanceProofWitnessChunk {
  subThreshold: bigint;
  snapshot: RootSnapshotChoice;
  witness: JoinSplitWitness;
}

export interface BuiltBalanceProofWitnesses {
  programId: string;
  poolId: number;
  vkId: number;
  mint: string;
  minThreshold: bigint;
  verifierDomain: string;
  challengeHex: string;
  expiresAtUnix: number;
  chunks: BuiltBalanceProofWitnessChunk[];
}

export interface PortfolioHoldingsClaim {
  proof: ThresholdBalanceProof;
  expect: BalanceProofVerifyExpectation;
  vk?: FrozenBls12VerifyingKey;
}

function bytesToHex(b: Uint8Array): string {
  let out = '';
  for (let i = 0; i < b.byteLength; i++) out += b[i]!.toString(16).padStart(2, '0');
  return out;
}

function hexToBytesExact(hex: string, expectedLen: number, label: string): Uint8Array {
  if (typeof hex !== 'string' || hex.length !== expectedLen * 2 || !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      `Invalid ${label}: expected ${expectedLen * 2} hex chars`,
    );
  }
  const out = new Uint8Array(expectedLen);
  for (let i = 0; i < expectedLen; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

function isAllZero32(b: Uint8Array): boolean {
  if (b.byteLength !== 32) return false;
  let acc = 0;
  for (let i = 0; i < 32; i++) acc |= b[i]!;
  return acc === 0;
}

function u16le(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff) {
    throw new AudrenBalanceProofError('INVALID_PARAMETERS', `u16 out of range: ${String(n)}`);
  }
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n, true);
  return b;
}

function u32le(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff_ffff) {
    throw new AudrenBalanceProofError('INVALID_PARAMETERS', `u32 out of range: ${String(n)}`);
  }
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
}

function u64le(n: bigint): Uint8Array {
  if (n < 0n || n > U64_MAX) {
    throw new AudrenBalanceProofError('INVALID_PARAMETERS', `u64 out of range: ${String(n)}`);
  }
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, true);
  return b;
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.byteLength;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

function sampleNonZeroFr(): bigint {
  const buf = new Uint8Array(32);
  for (;;) {
    globalThis.crypto.getRandomValues(buf);
    const masked = maskToFrBe(buf);
    const f = frFromBeBytesStrict(masked);
    if (f !== 0n) return f;
  }
}

export function emptyForestMerklePath(): ForestMerklePath {
  return {
    peakHeight: 0,
    peakSlot: 0,
    dirs: new Array<boolean>(FOREST_PATH_STEPS).fill(false),
    siblings: new Array<bigint>(FOREST_PATH_STEPS).fill(0n),
  };
}

export function sanitizeBalanceProofInputString(raw: string): string {
  if (typeof raw !== 'string') return '';
  return raw.trim();
}

export function validateVerifierDomain(domain: string): void {
  if (
    typeof domain !== 'string' ||
    domain.length === 0 ||
    domain.length > MAX_VERIFIER_DOMAIN_BYTES
  ) {
    throw new AudrenBalanceProofError(
      'INVALID_PARAMETERS',
      `verifierDomain must be 1..=${MAX_VERIFIER_DOMAIN_BYTES} ASCII bytes`,
    );
  }
  for (let i = 0; i < domain.length; i++) {
    const c = domain.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) {
      throw new AudrenBalanceProofError(
        'INVALID_PARAMETERS',
        'verifierDomain must contain only printable non-whitespace ASCII',
      );
    }
  }
}

/** Deterministic Gateway holdings challenge matching `derive_gateway_holdings_challenge` bit-for-bit. */
export function deriveGatewayHoldingsChallenge(
  verifierDomain: string,
  mint: string | Uint8Array,
  bucketIndex: bigint | number,
): Uint8Array {
  validateVerifierDomain(verifierDomain);
  const mintB58 = base58Encode(toPubkeyBytes(mint));
  const bucket = typeof bucketIndex === 'bigint' ? bucketIndex : BigInt(bucketIndex);
  return sha256(
    concatBytes(
      utf8Encoder.encode(GATEWAY_HOLDINGS_CHALLENGE_DOMAIN),
      new Uint8Array([0]),
      utf8Encoder.encode(verifierDomain),
      new Uint8Array([0]),
      utf8Encoder.encode(mintB58),
      u64le(bucket),
    ),
  );
}

/** Deterministic, prefix-free, Solana-unspendable Mode 3 `ctx_hash` (`32 B` BE BLS12-381 Fr). */
export function computeBalanceProofCtxHash(params: {
  programId?: string | Uint8Array;
  poolId: number;
  vkId?: number;
  mint: string | Uint8Array;
  minThreshold: bigint;
  subThreshold: bigint;
  subIndex: number;
  subCount: number;
  verifierDomain: string;
  challenge: Uint8Array;
  expiresAtUnix: number | bigint;
}): Uint8Array {
  const vkId = params.vkId ?? VK_ID_DEFAULT;
  if (!Number.isInteger(params.poolId) || params.poolId < 0 || params.poolId > 0xffff_ffff) {
    throw new AudrenBalanceProofError('INVALID_PARAMETERS', 'poolId must be a u32 integer');
  }
  if (!Number.isInteger(vkId) || vkId < 0 || vkId > 0xff) {
    throw new AudrenBalanceProofError('INVALID_PARAMETERS', 'vkId must be a u8 integer');
  }
  if (params.minThreshold <= 0n || params.subThreshold <= 0n) {
    throw new AudrenBalanceProofError(
      'INVALID_PARAMETERS',
      'minThreshold and subThreshold must be >= 1',
    );
  }
  if (
    !Number.isInteger(params.subCount) ||
    params.subCount <= 0 ||
    params.subCount > MAX_BALANCE_PROOF_SUB_PROOFS ||
    !Number.isInteger(params.subIndex) ||
    params.subIndex < 0 ||
    params.subIndex >= params.subCount
  ) {
    throw new AudrenBalanceProofError('INVALID_PARAMETERS', 'invalid subIndex / subCount');
  }
  if (!(params.challenge instanceof Uint8Array) || params.challenge.byteLength !== 32) {
    throw new AudrenBalanceProofError('INVALID_PARAMETERS', 'challenge must be 32 bytes');
  }
  validateVerifierDomain(params.verifierDomain);
  const domainBytes = utf8Encoder.encode(params.verifierDomain);
  let expBig: bigint;
  if (typeof params.expiresAtUnix === 'bigint') {
    expBig = params.expiresAtUnix;
  } else if (
    typeof params.expiresAtUnix === 'number' &&
    Number.isSafeInteger(params.expiresAtUnix) &&
    params.expiresAtUnix >= 0
  ) {
    expBig = BigInt(params.expiresAtUnix);
  } else {
    throw new AudrenBalanceProofError(
      'INVALID_PARAMETERS',
      'expiresAtUnix must be a non-negative integer u64',
    );
  }

  const digest = sha256(
    concatBytes(
      utf8Encoder.encode(BALANCE_PROOF_CTX_DOMAIN),
      toPubkeyBytes(params.programId ?? AUDREN_PROGRAM_ID),
      u32le(params.poolId),
      new Uint8Array([vkId]),
      toPubkeyBytes(params.mint),
      u64le(params.minThreshold),
      u64le(params.subThreshold),
      u16le(params.subIndex),
      u16le(params.subCount),
      u16le(domainBytes.byteLength),
      domainBytes,
      params.challenge,
      u64le(expBig),
    ),
  );
  return maskToFrBe(digest);
}

// =============================================================================
// Compact Base64URL HTTP Header Codec (`<= 16,384 B`)
// =============================================================================

function bytesToBase64Url(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.byteLength; i++) s += String.fromCharCode(bytes[i]!);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlToBytes(str: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'Invalid base64url header encoding');
  }
  const pad = (4 - (str.length % 4)) % 4;
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(pad);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function isCanonicalU64String(v: unknown): v is string {
  return typeof v === 'string' && /^(?:0|[1-9]\d{0,19})$/.test(v) && BigInt(v) <= U64_MAX;
}

function validateThresholdBalanceProofShape(parsed: unknown): ThresholdBalanceProof {
  if (!isPlainObject(parsed)) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'Balance proof payload must be an object');
  }
  const {
    schema,
    programId,
    poolId,
    vkId,
    mint,
    minThreshold,
    verifierDomain,
    challengeHex,
    expiresAtUnix,
    proofs,
  } = parsed;
  if (
    typeof schema !== 'string' ||
    typeof programId !== 'string' ||
    typeof poolId !== 'number' ||
    !Number.isInteger(poolId) ||
    poolId < 0 ||
    poolId > 0xffff_ffff ||
    typeof vkId !== 'number' ||
    !Number.isInteger(vkId) ||
    vkId < 0 ||
    vkId > 255 ||
    typeof mint !== 'string' ||
    !isCanonicalU64String(minThreshold) ||
    typeof verifierDomain !== 'string' ||
    typeof challengeHex !== 'string' ||
    typeof expiresAtUnix !== 'number' ||
    !Number.isSafeInteger(expiresAtUnix) ||
    expiresAtUnix < 0 ||
    !Array.isArray(proofs)
  ) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      'Balance proof payload is missing required fields or has invalid field types',
    );
  }
  for (let i = 0; i < proofs.length; i++) {
    const sp = proofs[i];
    if (
      !isPlainObject(sp) ||
      !isCanonicalU64String(sp.subThreshold) ||
      typeof sp.aGlobalHex !== 'string' ||
      typeof sp.sha256RootHex !== 'string' ||
      typeof sp.rootRingKind !== 'number' ||
      !Number.isInteger(sp.rootRingKind) ||
      sp.rootRingKind < 0 ||
      sp.rootRingKind > 255 ||
      typeof sp.rootRingIdx !== 'number' ||
      !Number.isInteger(sp.rootRingIdx) ||
      sp.rootRingIdx < 0 ||
      sp.rootRingIdx > 255 ||
      !Array.isArray(sp.nullifiersHex) ||
      sp.nullifiersHex.length !== 2 ||
      typeof sp.nullifiersHex[0] !== 'string' ||
      typeof sp.nullifiersHex[1] !== 'string' ||
      !Array.isArray(sp.outCommitmentsHex) ||
      sp.outCommitmentsHex.length !== 3 ||
      typeof sp.outCommitmentsHex[0] !== 'string' ||
      typeof sp.outCommitmentsHex[1] !== 'string' ||
      typeof sp.outCommitmentsHex[2] !== 'string' ||
      typeof sp.bInnerHex !== 'string' ||
      typeof sp.proofHex !== 'string'
    ) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        `Balance proof proofs[${i}] is missing required fields or has invalid field types`,
      );
    }
  }
  return parsed as unknown as ThresholdBalanceProof;
}

export function encodeBalanceProofHeader(proof: ThresholdBalanceProof): string {
  const validated = validateThresholdBalanceProofShape(proof);
  const jsonBytes = utf8Encoder.encode(JSON.stringify(validated));
  const encoded = bytesToBase64Url(jsonBytes);
  if (encoded.length > MAX_BALANCE_PROOF_HEADER_BYTES) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      `Encoded balance proof header (${encoded.length} B) exceeds ${MAX_BALANCE_PROOF_HEADER_BYTES} B limit`,
    );
  }
  return encoded;
}

const STRICT_UINT_JSON_KEYS = new Set([
  'poolId',
  'vkId',
  'expiresAtUnix',
  'rootRingKind',
  'rootRingIdx',
]);
const LOSSLESS_U64_STR_OR_UINT_KEYS = new Set(['minThreshold', 'subThreshold']);

/**
 * RFC 8259 strict JSON pre-parser for Mode 3 headers matching Rust `serde_json`:
 * - Rejects duplicate keys in any object (including Unicode escapes).
 * - Rejects fractional/exponent/negative JSON numbers on all integer fields (e.g. `10000000.0`, `1e7`).
 * - Quotes exact unsigned integer JSON tokens on `minThreshold` / `subThreshold` before `JSON.parse`
 *   so unquoted u64 values above `Number.MAX_SAFE_INTEGER` (`9007199254740993`) never lose precision.
 */
export function parseStrictBalanceProofJson(text: string): unknown {
  let i = 0;
  const n = text.length;
  const out: string[] = [];
  const skipWs = (): void => {
    while (i < n && (text[i] === ' ' || text[i] === '\t' || text[i] === '\r' || text[i] === '\n')) {
      i++;
    }
  };
  const readStringToken = (): { raw: string; decoded: string } => {
    const start = i;
    if (text[i] !== '"') throw new AudrenBalanceProofError('INVALID_FORMAT', 'Expected JSON string');
    i++;
    while (i < n) {
      const ch = text[i]!;
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === '"') {
        i++;
        const raw = text.slice(start, i);
        const decoded = JSON.parse(raw) as string;
        return { raw, decoded };
      }
      if (ch.charCodeAt(0) < 0x20) {
        throw new AudrenBalanceProofError('INVALID_FORMAT', 'Control char in JSON string');
      }
      i++;
    }
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'Unterminated JSON string');
  };
  const readNumberToken = (): string => {
    const start = i;
    if (text[i] === '-') i++;
    if (text[i] === '0') {
      i++;
    } else if (i < n && text[i]! >= '1' && text[i]! <= '9') {
      while (i < n && text[i]! >= '0' && text[i]! <= '9') i++;
    } else {
      throw new AudrenBalanceProofError('INVALID_FORMAT', 'Malformed JSON number');
    }
    if (text[i] === '.') {
      i++;
      if (i >= n || text[i]! < '0' || text[i]! > '9') {
        throw new AudrenBalanceProofError('INVALID_FORMAT', 'Malformed JSON fraction');
      }
      while (i < n && text[i]! >= '0' && text[i]! <= '9') i++;
    }
    if (text[i] === 'e' || text[i] === 'E') {
      i++;
      if (text[i] === '+' || text[i] === '-') i++;
      if (i >= n || text[i]! < '0' || text[i]! > '9') {
        throw new AudrenBalanceProofError('INVALID_FORMAT', 'Malformed JSON exponent');
      }
      while (i < n && text[i]! >= '0' && text[i]! <= '9') i++;
    }
    return text.slice(start, i);
  };
  const walkValue = (keyName: string | null, depth: number): void => {
    if (depth > 16) throw new AudrenBalanceProofError('INVALID_FORMAT', 'JSON nesting too deep');
    skipWs();
    if (i >= n) throw new AudrenBalanceProofError('INVALID_FORMAT', 'Unexpected end of JSON');
    const ch = text[i]!;
    if (ch === '{') {
      i++;
      out.push('{');
      skipWs();
      const seen = new Set<string>();
      let first = true;
      while (i < n && text[i] !== '}') {
        if (!first) {
          if (text[i] !== ',') throw new AudrenBalanceProofError('INVALID_FORMAT', 'Expected comma');
          i++;
          out.push(',');
          skipWs();
        }
        first = false;
        const { raw, decoded } = readStringToken();
        if (seen.has(decoded)) {
          throw new AudrenBalanceProofError('INVALID_FORMAT', `Duplicate JSON key: ${decoded}`);
        }
        seen.add(decoded);
        out.push(raw);
        skipWs();
        if (text[i] !== ':') throw new AudrenBalanceProofError('INVALID_FORMAT', 'Expected colon');
        i++;
        out.push(':');
        walkValue(decoded, depth + 1);
        skipWs();
      }
      if (text[i] !== '}') throw new AudrenBalanceProofError('INVALID_FORMAT', 'Expected }');
      i++;
      out.push('}');
      return;
    }
    if (ch === '[') {
      i++;
      out.push('[');
      skipWs();
      let first = true;
      while (i < n && text[i] !== ']') {
        if (!first) {
          if (text[i] !== ',') throw new AudrenBalanceProofError('INVALID_FORMAT', 'Expected comma');
          i++;
          out.push(',');
          skipWs();
        }
        first = false;
        walkValue(null, depth + 1);
        skipWs();
      }
      if (text[i] !== ']') throw new AudrenBalanceProofError('INVALID_FORMAT', 'Expected ]');
      i++;
      out.push(']');
      return;
    }
    if (ch === '"') {
      const { raw } = readStringToken();
      out.push(raw);
      return;
    }
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      const numTok = readNumberToken();
      if (keyName !== null && LOSSLESS_U64_STR_OR_UINT_KEYS.has(keyName)) {
        if (!/^(?:0|[1-9][0-9]*)$/.test(numTok) || BigInt(numTok) > U64_MAX) {
          throw new AudrenBalanceProofError(
            'INVALID_FORMAT',
            `${keyName} must be an exact unsigned u64 integer`,
          );
        }
        out.push(`"${numTok}"`);
        return;
      }
      if (keyName !== null && STRICT_UINT_JSON_KEYS.has(keyName)) {
        if (!/^(?:0|[1-9][0-9]*)$/.test(numTok)) {
          throw new AudrenBalanceProofError(
            'INVALID_FORMAT',
            `${keyName} must be a canonical unsigned integer`,
          );
        }
        const v = BigInt(numTok);
        if (v > BigInt(Number.MAX_SAFE_INTEGER)) {
          throw new AudrenBalanceProofError('INVALID_FORMAT', `${keyName} exceeds safe integer range`);
        }
      }
      out.push(numTok);
      return;
    }
    if (text.startsWith('true', i)) {
      i += 4;
      out.push('true');
      return;
    }
    if (text.startsWith('false', i)) {
      i += 5;
      out.push('false');
      return;
    }
    if (text.startsWith('null', i)) {
      i += 4;
      out.push('null');
      return;
    }
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'Unexpected JSON token');
  };
  walkValue(null, 0);
  skipWs();
  if (i !== n) throw new AudrenBalanceProofError('INVALID_FORMAT', 'Trailing data in JSON');
  return JSON.parse(out.join('')) as unknown;
}

export function decodeBalanceProofHeader(header: string): ThresholdBalanceProof {
  const cleaned = sanitizeBalanceProofInputString(header);
  if (!cleaned || cleaned.length > MAX_BALANCE_PROOF_HEADER_BYTES) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      `Balance proof header length must be 1..=${MAX_BALANCE_PROOF_HEADER_BYTES} bytes`,
    );
  }
  let parsed: unknown;
  try {
    const raw = base64UrlToBytes(cleaned);
    parsed = parseStrictBalanceProofJson(utf8Decoder.decode(raw));
  } catch (err) {
    if (err instanceof AudrenBalanceProofError) throw err;
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'Malformed balance proof header payload', {
      cause: err,
    });
  }
  return validateThresholdBalanceProofShape(parsed);
}

// =============================================================================
// BLS12-381 Groth16 Off-Chain Verification (`192 B` Zcash Compressed Proof)
// =============================================================================

/**
 * Verify a `192 B` Zcash-compressed BLS12-381 Groth16 proof directly against `aGlobal48`
 * (`48 B` compressed G1) and the 17 direct scalar public inputs using `@noble/curves/bls12-381.js`.
 */
export function verifyGroth16Proof192(
  proof192: Uint8Array,
  aGlobal48: Uint8Array,
  directScalars: readonly bigint[],
  vk: FrozenBls12VerifyingKey = getFrozenVerifyingKey(),
): boolean {
  if (
    proof192.byteLength !== GROTH16_PROOF_LEN ||
    aGlobal48.byteLength !== BLS12_381_G1_COMPRESSED_LEN ||
    directScalars.length !== DIRECT_SCALAR_INPUTS
  ) {
    return false;
  }
  // Enforce Zcash compression bit on all compressed inputs
  if (
    (proof192[0]! & 0x80) === 0 ||
    (proof192[48]! & 0x80) === 0 ||
    (proof192[144]! & 0x80) === 0 ||
    (aGlobal48[0]! & 0x80) === 0
  ) {
    return false;
  }
  try {
    const G1 = bls12_381.G1.Point;
    const G2 = bls12_381.G2.Point;

    const negA = G1.fromBytes(proof192.subarray(0, 48));
    if (negA.is0()) return false;
    negA.assertValidity();

    const B = G2.fromBytes(proof192.subarray(48, 144));
    if (B.is0()) return false;
    B.assertValidity();

    const C = G1.fromBytes(proof192.subarray(144, 192));
    if (C.is0()) return false;
    C.assertValidity();

    const aGlobalPt = G1.fromBytes(aGlobal48);
    if (!aGlobalPt.is0()) aGlobalPt.assertValidity();

    let vkX = vk.ic0.add(aGlobalPt);
    for (let r = 0; r < DIRECT_SCALAR_INPUTS; r++) {
      const s = directScalars[r]!;
      if (s !== 0n) {
        vkX = vkX.add(vk.icDirect[r]!.multiply(s));
      }
    }

    // Pairing check matching `program/src/verifier.rs`:
    //   e(-A, B) * e(alpha, beta) * e(vkX, gamma) * e(C, delta) == 1_GT
    const pairs: Array<{ g1: typeof negA; g2: typeof B }> = [
      { g1: negA, g2: B },
      { g1: vk.alphaG1, g2: vk.betaG2 },
      { g1: C, g2: vk.deltaG2 },
    ];
    if (!vkX.is0()) {
      pairs.push({ g1: vkX, g2: vk.gammaG2 });
    }
    const prod = bls12_381.pairingBatch(pairs);
    return bls12_381.fields.Fp12.eql(prod, bls12_381.fields.Fp12.ONE);
  } catch {
    return false;
  }
}

// =============================================================================
// Mode 3 Planner & Witness Builder
// =============================================================================

export function planThresholdBalanceProof(
  sameMintNotes: readonly OwnedNote[],
  minThreshold: bigint,
  options?: {
    maxSubProofs?: number;
    stableBundleIndex?: bigint | null;
    excludeNullifiers?: readonly Uint8Array[];
  },
): ThresholdProofPlan | null {
  const maxSub = options?.maxSubProofs ?? MAX_BALANCE_PROOF_SUB_PROOFS;
  if (minThreshold <= 0n || maxSub <= 0 || maxSub > MAX_BALANCE_PROOF_SUB_PROOFS) return null;
  const excluded = new Set((options?.excludeNullifiers ?? []).map(bytesToHex));
  const seen = new Set<string>();
  const normalized: OwnedNote[] = [];
  let expectedMint: Uint8Array | null = null;
  let expectedPool: number | null = null;

  for (const n of sameMintNotes) {
    if (n.spent || !n.authenticated || n.amount <= 0n || excluded.has(bytesToHex(n.nullifier))) {
      continue;
    }
    if (expectedMint === null) expectedMint = n.mint;
    else if (!bytesEqual(expectedMint, n.mint)) return null;
    if (expectedPool === null) expectedPool = n.poolId;
    else if (expectedPool !== n.poolId) return null;
    const key = `${n.poolId}:${n.bundleIndex}:${n.slotInBundle}`;
    if (!seen.has(key)) {
      seen.add(key);
      normalized.push(n);
    }
  }
  if (normalized.length === 0) return null;

  const settled = normalized.filter(
    (n) => options?.stableBundleIndex == null || n.bundleIndex < options.stableBundleIndex,
  );

  for (const pool of [settled, normalized]) {
    if (pool.length === 0) continue;
    const asc = [...pool].sort((a, b) => {
      if (a.amount !== b.amount) return a.amount < b.amount ? -1 : 1;
      if (a.bundleIndex !== b.bundleIndex) return a.bundleIndex < b.bundleIndex ? -1 : 1;
      return a.slotInBundle - b.slotInBundle;
    });
    const bestSingle = asc.find((n) => n.amount >= minThreshold);
    if (bestSingle) {
      return {
        minThreshold,
        totalCovered: bestSingle.amount,
        chunks: [{ notes: [bestSingle], subThreshold: minThreshold }],
      };
    }
    let bestPair: { excess: bigint; i: number; j: number } | null = null;
    // Codex R10 #15: Exact O(n) two-pointer scan on ascending-sorted notes finds the minimum-overshoot
    // 2-note pair (with identical lexicographic (i, j) tie-breaking) without O(n^2) UI stalls.
    let lo = 0;
    let hi = asc.length - 1;
    while (lo < hi) {
      const sum = asc[lo]!.amount + asc[hi]!.amount;
      if (sum >= minThreshold) {
        const excess = sum - minThreshold;
        if (
          !bestPair ||
          excess < bestPair.excess ||
          (excess === bestPair.excess && (lo < bestPair.i || (lo === bestPair.i && hi < bestPair.j)))
        ) {
          bestPair = { excess, i: lo, j: hi };
        }
        hi--;
      } else {
        lo++;
      }
    }
    if (bestPair) {
      const n0 = asc[bestPair.i]!;
      const n1 = asc[bestPair.j]!;
      return {
        minThreshold,
        totalCovered: n0.amount + n1.amount,
        chunks: [{ notes: [n0, n1], subThreshold: minThreshold }],
      };
    }
    const desc = [...pool].sort((a, b) => {
      if (a.amount !== b.amount) return a.amount > b.amount ? -1 : 1;
      return a.bundleIndex < b.bundleIndex ? -1 : a.bundleIndex > b.bundleIndex ? 1 : 0;
    });
    const chosen: OwnedNote[] = [];
    let running = 0n;
    for (const n of desc.slice(0, maxSub * 2)) {
      running += n.amount;
      chosen.push(n);
      if (running >= minThreshold) break;
    }
    if (running >= minThreshold) {
      const chunks: ThresholdProofPlanChunk[] = [];
      let remaining = minThreshold;
      for (let idx = 0; idx < chosen.length && remaining > 0n; idx += 2) {
        const slice = chosen.slice(idx, Math.min(idx + 2, chosen.length));
        const sum = slice.reduce((acc, n) => acc + n.amount, 0n);
        const take = remaining < sum ? remaining : sum;
        chunks.push({ notes: slice, subThreshold: take });
        remaining -= take;
      }
      if (remaining === 0n && chunks.length <= maxSub) {
        return { minThreshold, totalCovered: running, chunks };
      }
    }
  }
  return null;
}

export function buildThresholdBalanceWitnesses(
  params: BuildBalanceProofWitnessesParams,
): BuiltBalanceProofWitnesses {
  const programIdBytes = toPubkeyBytes(params.programId ?? AUDREN_PROGRAM_ID);
  const programId = base58Encode(programIdBytes);
  const mintBytes = toPubkeyBytes(params.mint);
  const mint = base58Encode(mintBytes);
  const expiresAtUnix = params.expiresAtUnix ?? 0;
  const maxSub = params.maxSubProofs ?? MAX_BALANCE_PROOF_SUB_PROOFS;

  const treeHdr = decodeTreeStateWithOptionalStable(params.treeRaw);
  const notesForMint = params.store.unspentNotes(mintBytes);
  const plan = planThresholdBalanceProof(notesForMint, params.minThreshold, {
    maxSubProofs: maxSub,
    stableBundleIndex: treeHdr.stable?.stableBundleIndex ?? 0n,
    excludeNullifiers: params.excludeNullifiers,
  });
  if (!plan) {
    throw new AudrenBalanceProofError(
      'INSUFFICIENT_THRESHOLD',
      'Insufficient authenticated shielded balance to satisfy minThreshold',
    );
  }

  const txAssetId = deriveAssetId(mintBytes);
  const subCount = plan.chunks.length;
  const chunks: BuiltBalanceProofWitnessChunk[] = [];

  for (let idx = 0; idx < subCount; idx++) {
    const chunk = plan.chunks[idx]!;
    const { snapshot, paths } = params.store.buildWitnessesFromTreeAndRoots(
      chunk.notes,
      params.treeRaw,
      params.rootHistory,
    );
    const peaksFr = snapshot.peaks.map((b) => frFromBeBytesStrict(b));

    const toInput = (n: OwnedNote, path: ForestMerklePath): JoinSplitInputWitness => ({
      spendSk: params.spendSk,
      tweak: frFromBeBytesStrict(n.tweak),
      assetId: txAssetId,
      amount: n.amount,
      blinding: frFromBeBytesStrict(n.blinding),
      isDummy: false,
      bundleKind: n.bundleKind,
      slotInBundle: n.slotInBundle,
      bundleIndex: n.bundleIndex,
      sibA: frFromBeBytesStrict(n.sibA),
      sibB: frFromBeBytesStrict(n.sibB),
      sibC: frFromBeBytesStrict(n.sibC),
      producerNf0: frFromBeBytesStrict(n.producerNf0),
      execOtherOutAmount: n.execOtherOutAmount,
      execOtherRfdAmount: n.execOtherRfdAmount,
      merklePath: path,
    });

    const in0 = toInput(chunk.notes[0]!, paths[0]!);
    const in1: JoinSplitInputWitness =
      chunk.notes.length === 2
        ? toInput(chunk.notes[1]!, paths[1]!)
        : {
            spendSk: params.spendSk,
            tweak: 0n,
            assetId: txAssetId,
            amount: 0n,
            blinding: sampleNonZeroFr(),
            isDummy: true,
            bundleKind: 0,
            slotInBundle: 0,
            bundleIndex: 0n,
            sibA: 0n,
            sibB: 0n,
            sibC: 0n,
            producerNf0: 0n,
            execOtherOutAmount: 0n,
            execOtherRfdAmount: 0n,
            merklePath: emptyForestMerklePath(),
          };

    const chunkSum = chunk.notes.reduce((a, n) => a + n.amount, 0n);
    if (chunkSum > U64_MAX) {
      throw new AudrenBalanceProofError('INVALID_PARAMETERS', 'chunk note amounts overflow u64');
    }
    const excess = chunkSum - chunk.subThreshold;
    const out0: JoinSplitOutputWitness =
      excess > 0n
        ? {
            isActive: true,
            stealthOwner: sampleNonZeroFr(),
            assetId: txAssetId,
            amount: excess,
            blinding: sampleNonZeroFr(),
          }
        : { isActive: false, stealthOwner: 0n, assetId: txAssetId, amount: 0n, blinding: 0n };
    const inactiveOut: JoinSplitOutputWitness = {
      isActive: false,
      stealthOwner: 0n,
      assetId: txAssetId,
      amount: 0n,
      blinding: 0n,
    };

    const ctxBe = computeBalanceProofCtxHash({
      programId: programIdBytes,
      poolId: params.store.poolId,
      vkId: params.rootHistory.vkId,
      mint: mintBytes,
      minThreshold: params.minThreshold,
      subThreshold: chunk.subThreshold,
      subIndex: idx,
      subCount,
      verifierDomain: params.verifierDomain,
      challenge: params.challenge,
      expiresAtUnix,
    });

    chunks.push({
      subThreshold: chunk.subThreshold,
      snapshot,
      witness: {
        peaks: peaksFr,
        txAssetId,
        publicAssetId: txAssetId,
        publicAmountOut: chunk.subThreshold,
        relayerFeeAmount: 0n,
        ctxHash: frFromBeBytesStrict(ctxBe),
        omitNf1: false,
        execParams: null,
        inputs: [in0, in1],
        outputs: [out0, inactiveOut, inactiveOut],
      },
    });
  }

  return {
    programId,
    poolId: params.store.poolId,
    vkId: params.rootHistory.vkId,
    mint,
    minThreshold: params.minThreshold,
    verifierDomain: params.verifierDomain,
    challengeHex: bytesToHex(params.challenge),
    expiresAtUnix,
    chunks,
  };
}

export function assembleThresholdBalanceProof(
  built: BuiltBalanceProofWitnesses,
  provedChunks: ReadonlyArray<{
    proof192: Uint8Array;
    nf0: Uint8Array;
    nf1: Uint8Array;
    cm0: Uint8Array;
    cm1: Uint8Array;
    cm2: Uint8Array;
    bInner: Uint8Array;
  }>,
): ThresholdBalanceProof {
  if (provedChunks.length !== built.chunks.length) {
    throw new AudrenBalanceProofError('INVALID_PARAMETERS', 'provedChunks length mismatch');
  }
  return {
    schema: BALANCE_PROOF_SCHEMA,
    programId: built.programId,
    poolId: built.poolId,
    vkId: built.vkId,
    mint: built.mint,
    minThreshold: built.minThreshold.toString(),
    verifierDomain: built.verifierDomain,
    challengeHex: built.challengeHex,
    expiresAtUnix: built.expiresAtUnix,
    proofs: built.chunks.map((c, i) => {
      const p = provedChunks[i]!;
      return {
        subThreshold: c.subThreshold.toString(),
        aGlobalHex: bytesToHex(c.snapshot.aGlobal),
        sha256RootHex: bytesToHex(c.snapshot.sha256Root),
        rootRingKind: c.snapshot.ringKind,
        rootRingIdx: c.snapshot.ringIdx,
        nullifiersHex: [bytesToHex(p.nf0), bytesToHex(p.nf1)],
        outCommitmentsHex: [bytesToHex(p.cm0), bytesToHex(p.cm1), bytesToHex(p.cm2)],
        bInnerHex: bytesToHex(p.bInner),
        proofHex: bytesToHex(p.proof192),
      };
    }),
  };
}

// =============================================================================
// Step 1 (Crypto) + Step 2 (On-Chain State) Verifiers
// =============================================================================

function parseStrictPositiveU64Decimal(raw: string | number, label: string): bigint {
  let s: string;
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw < 1) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        `${label} must be a positive safe integer or canonical decimal u64 string`,
      );
    }
    s = String(raw);
  } else {
    s = raw;
  }
  if (typeof s !== 'string' || !/^[1-9][0-9]*$/.test(s)) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', `${label} must be a positive decimal u64`);
  }
  const v = BigInt(s);
  if (v > U64_MAX) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', `${label} exceeds u64`);
  }
  return v;
}

/**
 * Step 1 of 2 (crypto-only): verify a Mode 3 `ThresholdBalanceProof` (`audren-balance-proof/v2`)
 * offline against the frozen BLS12-381 verifying key (`vk_id = 0`), enforcing distinct nullifiers,
 * threshold sum, live wall-clock expiry, `b_inner` consistency, and BLS12-381 Groth16 pairings.
 *
 * SECURITY: Always complete Step 2 via `verifyBalanceProofOnChainState` (or call
 * `verifyThresholdBalanceProofEndToEnd`) before accepting any holdings claim.
 */
export function verifyThresholdBalanceProofCrypto(
  proof: ThresholdBalanceProof,
  expect: BalanceProofVerifyExpectation,
  vk?: FrozenBls12VerifyingKey,
): VerifiedBalanceProofSummary {
  if (!proof || typeof proof !== 'object' || proof.schema !== BALANCE_PROOF_SCHEMA) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'unsupported balance proof schema');
  }
  const expectedVkId = expect.expectedVkId ?? VK_ID_DEFAULT;
  if (proof.vkId !== expectedVkId) {
    throw new AudrenBalanceProofError('VK_MISMATCH', 'balance proof vkId mismatch');
  }
  let resolvedVk: FrozenBls12VerifyingKey;
  if (vk !== undefined) {
    resolvedVk = vk;
  } else if (expectedVkId === VK_ID_DEFAULT) {
    resolvedVk = getFrozenVerifyingKey();
  } else {
    throw new AudrenBalanceProofError(
      'VK_MISMATCH',
      `expectedVkId ${expectedVkId} requires an explicit verifying key (frozen vk_id=${VK_ID_DEFAULT} cannot verify rotated proofs)`,
    );
  }
  const expectedProgramBytes = toPubkeyBytes(expect.programId ?? AUDREN_PROGRAM_ID);
  const expectedPoolId = expect.poolId ?? 0;
  const expectedMintBytes = toPubkeyBytes(expect.mint);
  const expectedChallenge =
    typeof expect.challenge === 'string'
      ? hexToBytesExact(expect.challenge, 32, 'expect.challenge')
      : expect.challenge;
  if (!(expectedChallenge instanceof Uint8Array) || expectedChallenge.byteLength !== 32) {
    throw new AudrenBalanceProofError('INVALID_PARAMETERS', 'expect.challenge must be 32 bytes');
  }

  let proofProgramBytes: Uint8Array;
  let proofMintBytes: Uint8Array;
  try {
    proofProgramBytes = toPubkeyBytes(proof.programId);
    proofMintBytes = toPubkeyBytes(proof.mint);
  } catch (err) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'invalid programId or mint in proof', {
      cause: err,
    });
  }
  const proofChallenge = hexToBytesExact(proof.challengeHex, 32, 'challengeHex');
  const proofMinThreshold = parseStrictPositiveU64Decimal(proof.minThreshold, 'minThreshold');

  if (
    !bytesEqual(proofProgramBytes, expectedProgramBytes) ||
    proof.poolId !== expectedPoolId ||
    !bytesEqual(proofMintBytes, expectedMintBytes) ||
    proofMinThreshold < expect.minThreshold ||
    proof.verifierDomain !== expect.verifierDomain ||
    !bytesEqual(proofChallenge, expectedChallenge)
  ) {
    throw new AudrenBalanceProofError(
      'INVALID_PARAMETERS',
      'balance proof parameters do not match expectation',
    );
  }
  if (!Number.isInteger(proof.expiresAtUnix) || proof.expiresAtUnix < 0) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'invalid expiresAtUnix');
  }
  if (expect.requireExpiry && proof.expiresAtUnix === 0) {
    throw new AudrenBalanceProofError('INVALID_PARAMETERS', 'balance proof expiry required');
  }
  if (expect.checkExpiry !== false && proof.expiresAtUnix !== 0) {
    const nowUnix = expect.nowUnix ?? Math.floor(Date.now() / 1_000);
    if (nowUnix > proof.expiresAtUnix) {
      throw new AudrenBalanceProofError('EXPIRED', 'balance proof expired');
    }
  }

  const maxSub = Math.max(
    1,
    Math.min(MAX_BALANCE_PROOF_SUB_PROOFS, expect.maxSubProofs ?? MAX_BALANCE_PROOF_SUB_PROOFS),
  );
  if (!Array.isArray(proof.proofs) || proof.proofs.length === 0 || proof.proofs.length > maxSub) {
    throw new AudrenBalanceProofError('INVALID_PARAMETERS', 'invalid sub-proof count');
  }

  const assetId = deriveAssetId(proofMintBytes);
  const subCount = proof.proofs.length;
  let sumSub = 0n;
  const seenNfs = new Set<string>();
  const uniqueNullifiers: Uint8Array[] = [];
  const roots: VerifiedBalanceProofSummary['roots'] = [];

  for (let idx = 0; idx < subCount; idx++) {
    const sp = proof.proofs[idx]!;
    const subThreshold = parseStrictPositiveU64Decimal(sp.subThreshold, `proofs[${idx}].subThreshold`);
    try {
      validateRootRing(sp.rootRingKind, sp.rootRingIdx);
    } catch (err) {
      throw new AudrenBalanceProofError('INVALID_PARAMETERS', 'invalid root ring selector', {
        cause: err,
      });
    }
    const aGlobal = hexToBytesExact(sp.aGlobalHex, BLS12_381_G1_COMPRESSED_LEN, 'aGlobalHex');
    const sha256Root = hexToBytesExact(sp.sha256RootHex, 32, 'sha256RootHex');
    if (!Array.isArray(sp.nullifiersHex) || sp.nullifiersHex.length !== 2) {
      throw new AudrenBalanceProofError('INVALID_FORMAT', 'nullifiersHex must have length 2');
    }
    const nf0B = hexToBytesExact(sp.nullifiersHex[0]!, 32, 'nf0');
    const nf1B = hexToBytesExact(sp.nullifiersHex[1]!, 32, 'nf1');
    if (isAllZero32(nf0B)) {
      throw new AudrenBalanceProofError('INVALID_PARAMETERS', 'nf0 must be non-zero');
    }
    const nf0Hex = bytesToHex(nf0B);
    if (seenNfs.has(nf0Hex)) {
      throw new AudrenBalanceProofError('DUPLICATE_NULLIFIER', 'duplicate nullifier across bundle');
    }
    seenNfs.add(nf0Hex);
    uniqueNullifiers.push(nf0B);
    if (!isAllZero32(nf1B)) {
      const nf1Hex = bytesToHex(nf1B);
      if (seenNfs.has(nf1Hex)) {
        throw new AudrenBalanceProofError(
          'DUPLICATE_NULLIFIER',
          'duplicate nullifier across bundle',
        );
      }
      seenNfs.add(nf1Hex);
      uniqueNullifiers.push(nf1B);
    }

    if (!Array.isArray(sp.outCommitmentsHex) || sp.outCommitmentsHex.length !== 3) {
      throw new AudrenBalanceProofError('INVALID_FORMAT', 'outCommitmentsHex must have length 3');
    }
    const cm0B = hexToBytesExact(sp.outCommitmentsHex[0]!, 32, 'cm0');
    const cm1B = hexToBytesExact(sp.outCommitmentsHex[1]!, 32, 'cm1');
    const cm2B = hexToBytesExact(sp.outCommitmentsHex[2]!, 32, 'cm2');
    const bInnerB = hexToBytesExact(sp.bInnerHex, 32, 'bInner');
    const proof192 = hexToBytesExact(sp.proofHex, GROTH16_PROOF_LEN, 'proofHex');

    let nf0: bigint, nf1: bigint, cm0: bigint, cm1: bigint, cm2: bigint, bInner: bigint;
    try {
      nf0 = frFromBeBytesStrict(nf0B);
      nf1 = frFromBeBytesStrict(nf1B);
      cm0 = frFromBeBytesStrict(cm0B);
      cm1 = frFromBeBytesStrict(cm1B);
      cm2 = frFromBeBytesStrict(cm2B);
      bInner = frFromBeBytesStrict(bInnerB);
    } catch (err) {
      throw new AudrenBalanceProofError('INVALID_FORMAT', 'non-canonical BLS12-381 Fr scalar', {
        cause: err,
      });
    }

    const anyOut = !isAllZero32(cm0B) || !isAllZero32(cm1B) || !isAllZero32(cm2B);
    const expBInner = anyOut ? computeTransactBundle(cm0, cm1, cm2, nf0) : 0n;
    if (bInner !== expBInner) {
      throw new AudrenBalanceProofError('INVALID_PROOF', 'bInner commitment mismatch');
    }

    const ctxBe = computeBalanceProofCtxHash({
      programId: proofProgramBytes,
      poolId: proof.poolId,
      vkId: proof.vkId,
      mint: proofMintBytes,
      minThreshold: proofMinThreshold,
      subThreshold,
      subIndex: idx,
      subCount,
      verifierDomain: proof.verifierDomain,
      challenge: proofChallenge,
      expiresAtUnix: proof.expiresAtUnix,
    });
    const ctxFr = frFromBeBytesStrict(ctxBe);

    // Exact 17 direct scalar order matching `JoinSplitDirectScalars::to_array()`
    const directScalars: bigint[] = [
      nf0,
      nf1,
      cm0,
      cm1,
      cm2,
      bInner,
      0n, // exec_pre
      0n, // out_pre
      0n, // rfd_pre
      assetId, // public_asset_id
      0n, // out_asset_id
      0n, // out_stealth_owner
      0n, // out_blinding
      0n, // rfd_blinding
      packPublicAmountsMode(subThreshold, 0n, false),
      ctxFr,
      0n, // canary_flag
    ];

    if (!verifyGroth16Proof192(proof192, aGlobal, directScalars, resolvedVk)) {
      throw new AudrenBalanceProofError('INVALID_PROOF', 'BLS12-381 Groth16 balance proof invalid');
    }

    sumSub += subThreshold;
    roots.push({
      ringKind: sp.rootRingKind,
      ringIdx: sp.rootRingIdx,
      aGlobal,
      sha256Root,
    });
  }

  if (sumSub < proofMinThreshold) {
    throw new AudrenBalanceProofError(
      'INSUFFICIENT_THRESHOLD',
      'sum of subThresholds is below minThreshold',
    );
  }

  return {
    programId: base58Encode(proofProgramBytes),
    programIdBytes: proofProgramBytes,
    poolId: proof.poolId,
    vkId: proof.vkId,
    mint: base58Encode(proofMintBytes),
    mintBytes: proofMintBytes,
    provenThreshold: proofMinThreshold,
    sumSubThresholds: sumSub,
    subProofCount: subCount,
    uniqueNullifiers,
    roots,
    expiresAtUnix: proof.expiresAtUnix,
  };
}

export function deriveBalanceProofRpcAccounts(
  summary: VerifiedBalanceProofSummary,
): BalanceProofRpcAccounts {
  const rootsPda = deriveRootsPdaSync(summary.poolId, summary.programId).address;
  const seenRoots = new Set<string>();
  const checkpointPdas: BalanceProofRpcAccounts['checkpointPdas'] = [];
  for (const r of summary.roots) {
    const k = `${bytesToHex(r.aGlobal)}:${bytesToHex(r.sha256Root)}`;
    if (!seenRoots.has(k)) {
      seenRoots.add(k);
      checkpointPdas.push({
        aGlobal: r.aGlobal,
        sha256Root: r.sha256Root,
        pda: deriveRootCheckpointPdaSync(
          summary.poolId,
          summary.vkId,
          r.aGlobal,
          r.sha256Root,
          summary.programId,
        ).address,
      });
    }
  }
  const nullifierPdas = summary.uniqueNullifiers.map((nf) => ({
    nullifier: nf,
    pda: deriveNullifierPdaSync(summary.poolId, nf, summary.programId).address,
  }));
  return { rootsPda, checkpointPdas, nullifierPdas };
}

/**
 * Step 2 of 2: verify `VerifiedBalanceProofSummary` against live on-chain `GlobalRootHistory`,
 * optional permanent `RootCheckpoint` accounts, and `NullifierPDA` unspentness.
 */
export function verifyBalanceProofOnChainState(params: {
  summary: VerifiedBalanceProofSummary;
  rootsRaw: Uint8Array;
  checkpointsRaw: ReadonlyArray<Uint8Array | null>;
  nullifiersOwnedByProgram: readonly boolean[];
  verifiedAtSlot?: bigint | null;
  allowRetiredVkCheckpoints?: boolean;
}): OnChainBalanceProofResult {
  const { summary } = params;
  if (params.nullifiersOwnedByProgram.length !== summary.uniqueNullifiers.length) {
    throw new AudrenBalanceProofError('INVALID_PARAMETERS', 'nullifier status slice length mismatch');
  }
  if (params.nullifiersOwnedByProgram.some(Boolean)) {
    throw new AudrenBalanceProofError(
      'NOTE_SPENT',
      'one or more proven notes have already been spent on-chain',
    );
  }
  const history = decodeGlobalRootHistory(params.rootsRaw);
  validateGlobalRootHistory(history, summary.poolId);

  const activeVkMatches = history.vkId === summary.vkId;
  const allowRetired = Boolean(params.allowRetiredVkCheckpoints);
  if (!activeVkMatches && !allowRetired) {
    throw new AudrenBalanceProofError(
      'VK_MISMATCH',
      'balance proof vkId has been retired on-chain by GlobalRootHistory',
    );
  }

  const cpMap = new Map<string, RootCheckpoint>();
  for (const raw of params.checkpointsRaw) {
    if (!raw) continue;
    try {
      const cp = decodeRootCheckpoint(raw);
      const vkAllowed = cp.vkId === summary.vkId && (activeVkMatches || allowRetired);
      if (cp.poolId === summary.poolId && vkAllowed) {
        cpMap.set(`${bytesToHex(cp.aGlobal)}:${bytesToHex(cp.sha256Root)}`, cp);
      }
    } catch {
      // ignore invalid checkpoint account
    }
  }

  const checkSlotEntry = (
    idx: number,
    aGlobal: Uint8Array,
    sha256Root: Uint8Array,
  ): VerifiedRootProvenance | null => {
    const e = history.slotRing[idx];
    if (!e || !bytesEqual(e.aGlobal, aGlobal)) return null;
    const isTip = idx === history.slotCursor;
    if (isTip && !bytesEqual(history.latestSha256Root, sha256Root)) return null;
    return {
      aGlobal,
      rootSlot: e.slot,
      source: 'root_history',
      archivedSlot: null,
      sha256RootVerified: isTip,
    };
  };

  const checkEpochEntry = (
    idx: number,
    aGlobal: Uint8Array,
    sha256Root: Uint8Array,
  ): VerifiedRootProvenance | null => {
    const e = history.epochRing[idx];
    if (!e || !bytesEqual(e.aGlobal, aGlobal) || !bytesEqual(e.sha256Root, sha256Root)) return null;
    return {
      aGlobal,
      rootSlot: e.slot,
      source: 'root_history',
      archivedSlot: null,
      sha256RootVerified: true,
    };
  };

  const provenRoots: VerifiedRootProvenance[] = [];
  for (const r of summary.roots) {
    let matchedFull: VerifiedRootProvenance | null = null;
    let matchedSlotOnly: VerifiedRootProvenance | null = null;
    const record = (cand: VerifiedRootProvenance | null) => {
      if (!cand) return;
      if (cand.sha256RootVerified) {
        if (!matchedFull) matchedFull = cand;
      } else if (!matchedSlotOnly) {
        matchedSlotOnly = cand;
      }
    };

    if (activeVkMatches) {
      if (r.ringKind === ROOT_RING_EPOCH && r.ringIdx < history.epochCount) {
        record(checkEpochEntry(r.ringIdx, r.aGlobal, r.sha256Root));
      } else if (r.ringKind === ROOT_RING_SLOT && r.ringIdx < history.slotCount) {
        record(checkSlotEntry(r.ringIdx, r.aGlobal, r.sha256Root));
      }
      if (!matchedFull) {
        for (let i = 0; i < Math.min(history.epochCount, EPOCH_RING_LEN); i++) {
          const m = checkEpochEntry(i, r.aGlobal, r.sha256Root);
          if (m) {
            record(m);
            break;
          }
        }
      }
      if (!matchedFull) {
        record(checkSlotEntry(history.slotCursor, r.aGlobal, r.sha256Root));
      }
      if (!matchedFull && !matchedSlotOnly) {
        for (let i = 0; i < Math.min(history.slotCount, SLOT_RING_LEN); i++) {
          const m = checkSlotEntry(i, r.aGlobal, r.sha256Root);
          if (m) {
            record(m);
            if (matchedFull) break;
          }
        }
      }
    }
    if (!matchedFull) {
      const cp = cpMap.get(`${bytesToHex(r.aGlobal)}:${bytesToHex(r.sha256Root)}`);
      if (cp) {
        record({
          aGlobal: r.aGlobal,
          rootSlot: cp.rootSlot,
          source: 'checkpoint',
          archivedSlot: cp.archivedSlot,
          sha256RootVerified: true,
        });
      }
    }
    const prov = matchedFull ?? matchedSlotOnly;
    if (!prov) {
      throw new AudrenBalanceProofError(
        'ROOT_NOT_FOUND',
        'proven A_global not found in GlobalRootHistory or RootCheckpoint',
      );
    }
    provenRoots.push(prov);
  }

  return {
    summary,
    verifiedAtSlot: params.verifiedAtSlot ?? null,
    roots: provenRoots,
  };
}

/** Single-call Mode 3 verifier: Groth16 BLS12-381 crypto + live Solana RPC root/checkpoint/nullifier check. */
export async function verifyThresholdBalanceProofEndToEnd(params: {
  rpcUrl: string;
  proof: ThresholdBalanceProof;
  expect: BalanceProofVerifyExpectation;
  commitment?: 'processed' | 'confirmed' | 'finalized';
  fetchImpl?: typeof fetch;
  vk?: FrozenBls12VerifyingKey;
}): Promise<OnChainBalanceProofResult> {
  const summary = verifyThresholdBalanceProofCrypto(params.proof, params.expect, params.vk);
  const rpcAccounts = deriveBalanceProofRpcAccounts(summary);
  const addrs = [
    rpcAccounts.rootsPda,
    ...rpcAccounts.checkpointPdas.map((c) => c.pda),
    ...rpcAccounts.nullifierPdas.map((n) => n.pda),
  ];
  const { contextSlot, accounts } = await fetchMultipleAccountsRpc(params.rpcUrl, addrs, {
    commitment: params.commitment ?? 'confirmed',
    fetchImpl: params.fetchImpl,
  });
  const rootsAcc = accounts[0];
  if (!rootsAcc || rootsAcc.owner !== summary.programId) {
    throw new AudrenBalanceProofError('RPC_ERROR', 'GlobalRootHistory account missing on-chain');
  }
  const cpCount = rpcAccounts.checkpointPdas.length;
  const checkpointsRaw = accounts
    .slice(1, 1 + cpCount)
    .map((a) => (a && a.owner === summary.programId ? a.data : null));
  const nullifiersOwnedByProgram = accounts
    .slice(1 + cpCount)
    .map((a) => a !== null && a.owner === summary.programId);

  return verifyBalanceProofOnChainState({
    summary,
    rootsRaw: rootsAcc.data,
    checkpointsRaw,
    nullifiersOwnedByProgram,
    verifiedAtSlot: contextSlot,
    allowRetiredVkCheckpoints: params.expect.allowRetiredVkCheckpoints,
  });
}

/** Verify multiple distinct-mint Mode 3 holdings proofs concurrently. */
export async function verifyPortfolioHoldingsEndToEnd(params: {
  rpcUrl: string;
  claims: readonly PortfolioHoldingsClaim[];
  commitment?: 'processed' | 'confirmed' | 'finalized';
  fetchImpl?: typeof fetch;
}): Promise<OnChainBalanceProofResult[]> {
  if (params.claims.length === 0) {
    throw new AudrenBalanceProofError('INVALID_PARAMETERS', 'claims must not be empty');
  }
  const seenMints = new Set<string>();
  for (const c of params.claims) {
    const canonicalMint = base58Encode(toPubkeyBytes(c.expect.mint));
    if (seenMints.has(canonicalMint)) {
      throw new AudrenBalanceProofError(
        'INVALID_PARAMETERS',
        `duplicate mint in portfolio holdings claims: ${canonicalMint}`,
      );
    }
    seenMints.add(canonicalMint);
  }
  return Promise.all(
    params.claims.map((c) =>
      verifyThresholdBalanceProofEndToEnd({
        rpcUrl: params.rpcUrl,
        proof: c.proof,
        expect: c.expect,
        commitment: params.commitment,
        fetchImpl: params.fetchImpl,
        vk: c.vk,
      }),
    ),
  );
}
