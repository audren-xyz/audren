/**
 * Mode 3: Live Zero-Knowledge Proof of Holdings & Threshold Proofs (`audren-balance-proof/v1`).
 *
 * Reuses the frozen `JoinSplit4AryCircuit` (`vk_id = 0`, `17,861` R1CS, `192 B` compressed BN254
 * Groth16 proof) completely off-chain — requiring ZERO on-chain program changes, ZERO new trusted
 * setup ceremony, and ZERO second proving key — to prove:
 *
 * - **Hidden Asset Ownership (`minThreshold = 1n`):** *"I currently hold a non-zero shielded
 *   balance of `mint` in Pool #`poolId`, without revealing how much."*
 * - **Threshold Holdings (`minThreshold = X`):** *"I currently hold at least `X` base units of
 *   `mint` (e.g. `>= 20 SOL` or `>= 300 USDC`), without revealing my exact balance, deposit
 *   history, `aud1...` address, or other assets."*
 * - **Multi-Note Bundles (`1..=8` sub-proofs = up to 16 notes):** Fragmented notes satisfy a
 *   threshold without on-chain consolidation; the verifier enforces pairwise distinct non-zero
 *   nullifiers across the entire bundle and checks live Solana `NullifierPDA` non-existence.
 *
 * Verification uses pure-JS `@noble/curves/bn254` against the embedded `576 B` `vk_id = 0`
 * verifying key (zero WASM, zero 3.93 MB proving key required; tree-shaken under
 * `"sideEffects": false`).
 */

import { bn254 } from '@noble/curves/bn254.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  AUDREN_PROGRAM_ID,
  BN254_FR_MODULUS,
  EPOCH_RING_LEN,
  GROTH16_PROOF_LEN,
  ROOT_RING_EPOCH,
  ROOT_RING_SLOT,
  SLOT_RING_LEN,
  VK_ID_DEFAULT,
} from './constants.js';
import { deriveSelfMemoKey } from './crypto.js';
import { type AudrenKeys } from './keys.js';
import {
  decodeGlobalRootHistory,
  decodeRootCheckpoint,
  type DecodedGlobalRootHistory,
} from './layout.js';
import {
  base58Encode,
  deriveNullifierPdaSync,
  deriveRootCheckpointPdaSync,
  deriveRootsPdaSync,
  toPubkeyBytes,
} from './pda.js';
import {
  bytesToBigIntBe,
  computePublicInputHash,
  deriveAssetId,
  deriveNullifierKey,
  deriveSpendPk,
  frFromBeBytesStrict,
  frToBeBytes,
  maskToFrBe,
} from './poseidon.js';
import {
  AUDREN_UNOWNED_BATCH_FETCHER,
  createSolanaRpcBatchFetcher,
  fetchGlobalRootHistory,
  reconstructWitnessesForNotes,
  type AccountBatchFetcher,
} from './scanner.js';
import {
  emptyMerklePath4Ary,
  type CompactWalletStore,
  type MerklePath4Ary,
  type OwnedNote,
} from './store.js';

export const BALANCE_PROOF_SCHEMA = 'audren-balance-proof/v1' as const;
export const BALANCE_PROOF_CTX_DOMAIN = 'audren/v1/balance_proof' as const;
export const GATEWAY_HOLDINGS_CHALLENGE_DOMAIN = 'audren/v1/gateway_holdings_challenge' as const;
export const MAX_BALANCE_PROOF_SUB_PROOFS = 8 as const;
export const MAX_VERIFIER_DOMAIN_BYTES = 128 as const;
export const MAX_BALANCE_PROOF_HEADER_BYTES = 16_384 as const;
export const BALANCE_PROOF_HTTP_HEADER = 'X-Audren-Holdings-Proof' as const;
export const BALANCE_PROOF_CHALLENGE_HTTP_HEADER = 'X-Audren-Holdings-Challenge' as const;

export type BalanceProofErrorCode =
  | 'INVALID_FORMAT'
  | 'INVALID_PROOF'
  | 'EXPIRED'
  | 'ROOT_MISMATCH'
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

const U64_MAX = 0xffff_ffff_ffff_ffffn;
const U32_MAX = 0xffff_ffff;
const U16_MAX = 0xffff;
const DEFAULT_RPC_TIMEOUT_MS = 15_000;
const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });
const BALANCE_PROOF_CTX_DOMAIN_BYTES = UTF8_ENCODER.encode(BALANCE_PROOF_CTX_DOMAIN);
const GATEWAY_HOLDINGS_CHALLENGE_DOMAIN_BYTES = UTF8_ENCODER.encode(
  GATEWAY_HOLDINGS_CHALLENGE_DOMAIN,
);

// Canonical `vk_id = 0` VerifyingKey constants (`576 B`, verbatim from `program/src/vk_generated.rs`).
// Kept module-private so external mutation can never corrupt the cached verifying key.
const VK_JOINSPLIT_DEFAULT_IC_0 = new Uint8Array([
  4, 72, 223, 254, 35, 47, 89, 140, 173, 62, 248, 8, 235, 126, 82, 174, 127, 226, 128, 17, 87,
  39, 251, 142, 34, 215, 170, 102, 211, 245, 228, 177, 42, 61, 112, 160, 121, 130, 9, 214, 91,
  171, 35, 170, 189, 13, 150, 143, 193, 233, 127, 198, 62, 168, 177, 180, 167, 184, 222, 74,
  175, 226, 19, 75,
]);

const VK_JOINSPLIT_DEFAULT_IC_1 = new Uint8Array([
  1, 121, 179, 220, 240, 77, 13, 4, 136, 177, 33, 96, 126, 154, 233, 80, 174, 214, 38, 209, 7,
  56, 74, 44, 138, 34, 219, 229, 127, 226, 34, 199, 32, 222, 83, 74, 131, 77, 186, 74, 249, 198,
  115, 30, 50, 136, 219, 151, 36, 63, 32, 149, 245, 104, 212, 26, 64, 48, 40, 135, 4, 0, 6, 243,
]);

const VK_JOINSPLIT_DEFAULT_ALPHA_G1 = new Uint8Array([
  45, 77, 154, 167, 227, 2, 217, 223, 65, 116, 157, 85, 7, 148, 157, 5, 219, 234, 51, 251, 177,
  108, 100, 59, 34, 245, 153, 162, 190, 109, 242, 226, 20, 190, 221, 80, 60, 55, 206, 176, 97,
  216, 236, 96, 32, 159, 227, 69, 206, 137, 131, 10, 25, 35, 3, 1, 240, 118, 202, 255, 0, 77,
  25, 38,
]);

const VK_JOINSPLIT_DEFAULT_BETA_G2 = new Uint8Array([
  9, 103, 3, 47, 203, 247, 118, 209, 175, 201, 133, 248, 136, 119, 241, 130, 211, 132, 128, 166,
  83, 242, 222, 202, 169, 121, 76, 188, 59, 243, 6, 12, 14, 24, 120, 71, 173, 76, 121, 131, 116,
  208, 214, 115, 43, 245, 1, 132, 125, 214, 139, 192, 224, 113, 36, 30, 2, 19, 188, 127, 193,
  61, 183, 171, 48, 76, 251, 209, 224, 138, 112, 74, 153, 245, 232, 71, 217, 63, 140, 60, 170,
  253, 222, 196, 107, 122, 13, 55, 157, 166, 154, 77, 17, 35, 70, 167, 23, 57, 193, 177, 164,
  87, 168, 199, 49, 49, 35, 210, 77, 47, 145, 146, 248, 150, 183, 198, 62, 234, 5, 169, 213,
  127, 6, 84, 122, 208, 206, 200,
]);

const VK_JOINSPLIT_DEFAULT_GAMMA_G2 = new Uint8Array([
  25, 142, 147, 147, 146, 13, 72, 58, 114, 96, 191, 183, 49, 251, 93, 37, 241, 170, 73, 51, 53,
  169, 231, 18, 151, 228, 133, 183, 174, 243, 18, 194, 24, 0, 222, 239, 18, 31, 30, 118, 66,
  106, 0, 102, 94, 92, 68, 121, 103, 67, 34, 212, 247, 94, 218, 221, 70, 222, 189, 92, 217, 146,
  246, 237, 9, 6, 137, 208, 88, 95, 240, 117, 236, 158, 153, 173, 105, 12, 51, 149, 188, 75, 49,
  51, 112, 179, 142, 243, 85, 172, 218, 220, 209, 34, 151, 91, 18, 200, 94, 165, 219, 140, 109,
  235, 74, 171, 113, 128, 141, 203, 64, 143, 227, 209, 231, 105, 12, 67, 211, 123, 76, 230, 204,
  1, 102, 250, 125, 170,
]);

const VK_JOINSPLIT_DEFAULT_DELTA_G2 = new Uint8Array([
  40, 10, 127, 15, 58, 6, 84, 101, 18, 14, 238, 0, 160, 113, 27, 138, 224, 193, 114, 17, 33,
  167, 10, 53, 107, 255, 117, 156, 177, 190, 227, 78, 7, 116, 127, 183, 131, 192, 35, 97, 48,
  34, 226, 27, 90, 213, 26, 204, 34, 5, 116, 208, 140, 156, 194, 154, 208, 43, 174, 120, 203,
  229, 251, 204, 44, 24, 210, 24, 208, 134, 51, 192, 144, 3, 56, 15, 164, 191, 110, 204, 206,
  227, 238, 137, 24, 70, 103, 244, 244, 131, 97, 93, 30, 190, 144, 253, 6, 107, 73, 5, 195, 14,
  182, 114, 19, 16, 227, 5, 49, 207, 142, 13, 139, 185, 9, 109, 98, 41, 66, 77, 143, 53, 177,
  140, 248, 124, 165, 65,
]);

type Bn254G1Point = ReturnType<typeof bn254.G1.Point.fromAffine>;
type Bn254G2Point = ReturnType<typeof bn254.G2.Point.fromAffine>;

interface CachedVkDefault {
  ic0: Bn254G1Point;
  ic1: Bn254G1Point;
  alpha: Bn254G1Point;
  beta: Bn254G2Point;
  gamma: Bn254G2Point;
  delta: Bn254G2Point;
}

let cachedVkDefault: CachedVkDefault | null = null;

function decodeG1UncompressedBeStrict(be64: Uint8Array): Bn254G1Point {
  const p = bn254.fields.Fp.ORDER;
  const x = bytesToBigIntBe(be64.subarray(0, 32));
  const y = bytesToBigIntBe(be64.subarray(32, 64));
  if (x >= p || y >= p) throw new RangeError('non-canonical BN254 Fq coordinate');
  const pt = bn254.G1.Point.fromAffine({ x, y });
  if (pt.is0()) throw new RangeError('G1 point cannot be infinity');
  pt.assertValidity();
  return pt;
}

function decodeG1CompressedBeStrict(be32: Uint8Array): Bn254G1Point {
  if (be32.byteLength !== 32) throw new RangeError('compressed G1 point must be 32 bytes');
  if ((be32[0]! & 0x40) !== 0) throw new RangeError('G1 point cannot be infinity');
  const yIsPositive = (be32[0]! & 0x80) !== 0;
  const xBuf = new Uint8Array(be32);
  xBuf[0] = xBuf[0]! & 0x3f;
  const Fp = bn254.fields.Fp;
  const p = Fp.ORDER;
  const halfP = (p - 1n) >> 1n;
  const x = bytesToBigIntBe(xBuf);
  if (x >= p) throw new RangeError('non-canonical BN254 Fq coordinate');
  const rhs = Fp.add(Fp.pow(x, 3n), 3n);
  let y: bigint;
  try {
    y = Fp.sqrt(rhs);
  } catch {
    throw new RangeError('compressed G1 point is not on curve');
  }
  if (Fp.sqr(y) !== rhs) throw new RangeError('compressed G1 point is not on curve');
  // Arkworks YIsPositive flag: y > -y, i.e., y > (p - 1) / 2
  if ((y > halfP) !== yIsPositive) {
    y = Fp.neg(y);
  }
  const pt = bn254.G1.Point.fromAffine({ x, y });
  if (pt.is0()) throw new RangeError('G1 point cannot be infinity');
  pt.assertValidity();
  return pt;
}

function decodeG2UncompressedBeStrict(be128: Uint8Array): Bn254G2Point {
  if (be128.byteLength !== 128) throw new RangeError('uncompressed G2 point must be 128 bytes');
  const p = bn254.fields.Fp.ORDER;
  const xc1 = bytesToBigIntBe(be128.subarray(0, 32));
  const xc0 = bytesToBigIntBe(be128.subarray(32, 64));
  const yc1 = bytesToBigIntBe(be128.subarray(64, 96));
  const yc0 = bytesToBigIntBe(be128.subarray(96, 128));
  if (xc0 >= p || xc1 >= p || yc0 >= p || yc1 >= p) {
    throw new RangeError('non-canonical BN254 Fq2 coordinate');
  }
  const pt = bn254.G2.Point.fromAffine({
    x: { c0: xc0, c1: xc1 },
    y: { c0: yc0, c1: yc1 },
  });
  if (pt.is0()) throw new RangeError('G2 point cannot be infinity');
  // Enforces curve membership AND prime-order subgroup check (`isTorsionFree()`).
  pt.assertValidity();
  return pt;
}

function getVkDefault(): CachedVkDefault {
  if (!cachedVkDefault) {
    cachedVkDefault = {
      ic0: decodeG1UncompressedBeStrict(VK_JOINSPLIT_DEFAULT_IC_0),
      ic1: decodeG1UncompressedBeStrict(VK_JOINSPLIT_DEFAULT_IC_1),
      alpha: decodeG1UncompressedBeStrict(VK_JOINSPLIT_DEFAULT_ALPHA_G1),
      beta: decodeG2UncompressedBeStrict(VK_JOINSPLIT_DEFAULT_BETA_G2),
      gamma: decodeG2UncompressedBeStrict(VK_JOINSPLIT_DEFAULT_GAMMA_G2),
      delta: decodeG2UncompressedBeStrict(VK_JOINSPLIT_DEFAULT_DELTA_G2),
    };
  }
  return cachedVkDefault;
}

/**
 * Verify a `192 B` compressed Audren BN254 Groth16 proof (`(-A)_compressed_be || B_be || C_compressed_be`)
 * against canonical `vk_id = 0` (`576 B` VK) and a canonical 32-byte BE `publicInputHash`.
 *
 * Pure JS via `@noble/curves/bn254` (zero WASM, zero 3.93 MB proving key). Strictly enforces
 * canonical `Fq`/`Fr` bounds, non-infinity, G1/G2 curve checks, and G2 prime-order subgroup checks.
 */
export function verifyGroth16Proof192(
  proof192: Uint8Array,
  publicInputHashBe32: Uint8Array,
): boolean {
  if (!(proof192 instanceof Uint8Array) || proof192.byteLength !== GROTH16_PROOF_LEN) {
    return false;
  }
  if (!(publicInputHashBe32 instanceof Uint8Array) || publicInputHashBe32.byteLength !== 32) {
    return false;
  }
  try {
    const pubHash = frFromBeBytesStrict(publicInputHashBe32);
    const vk = getVkDefault();
    const negA = decodeG1CompressedBeStrict(proof192.subarray(0, 32));
    const B = decodeG2UncompressedBeStrict(proof192.subarray(32, 160));
    const C = decodeG1CompressedBeStrict(proof192.subarray(160, 192));
    const vkX = pubHash === 0n ? vk.ic0 : vk.ic0.add(vk.ic1.multiply(pubHash));
    const prod = bn254.pairingBatch([
      { g1: negA, g2: B },
      { g1: vk.alpha, g2: vk.beta },
      { g1: vkX, g2: vk.gamma },
      { g1: C, g2: vk.delta },
    ]);
    return bn254.fields.Fp12.eql(prod, bn254.fields.Fp12.ONE);
  } catch {
    return false;
  }
}

function toHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

function parseHexExact(hex: string, expectedBytes: number, label: string): Uint8Array {
  if (typeof hex !== 'string' || hex.length !== expectedBytes * 2 || !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', `${label} must be ${expectedBytes * 2} hex chars`);
  }
  const out = new Uint8Array(expectedBytes);
  for (let i = 0; i < expectedBytes; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function parseChallengeInput(v: Uint8Array | string, label: string): Uint8Array {
  if (typeof v === 'string') {
    const clean = v.trim().replace(/^0x/i, '');
    return parseHexExact(clean, 32, label);
  }
  if (!(v instanceof Uint8Array) || v.byteLength !== 32) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', `${label} must be 32 bytes or 64-char hex`);
  }
  return v;
}

function parsePubkeyStrict(v: Uint8Array | string, label: string): Uint8Array {
  const normalized = typeof v === 'string' ? v.trim() : v;
  try {
    return toPubkeyBytes(normalized);
  } catch (err) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      `${label} must be a 32-byte Uint8Array or valid Solana base58 pubkey`,
      { cause: err },
    );
  }
}

function parseU64(v: bigint | number | string, label: string): bigint {
  let n: bigint;
  if (typeof v === 'bigint') {
    n = v;
  } else if (typeof v === 'number') {
    if (!Number.isSafeInteger(v) || v < 0) {
      throw new AudrenBalanceProofError('INVALID_FORMAT', `${label} must be a non-negative safe integer`);
    }
    n = BigInt(v);
  } else if (typeof v === 'string' && /^\d+$/.test(v.trim())) {
    n = BigInt(v.trim());
  } else {
    throw new AudrenBalanceProofError('INVALID_FORMAT', `${label} must be a non-negative u64`);
  }
  if (n < 0n || n > U64_MAX) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', `${label} out of u64 range`);
  }
  return n;
}

function parseProofExpiresAtUnix(v: unknown): bigint {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      'proof.expiresAtUnix must be a non-negative safe integer number',
    );
  }
  return BigInt(v);
}

function u16Le(v: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, v, true);
  return b;
}

function u32Le(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v, true);
  return b;
}

function u64Le(v: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, v, true);
  return b;
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.byteLength;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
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
  let acc = 0;
  for (let i = 0; i < b.byteLength; i++) acc |= b[i]!;
  return acc === 0;
}

function randomFr(randomBytes?: (len: number) => Uint8Array): bigint {
  if (randomBytes) {
    return bytesToBigIntBe(maskToFrBe(randomBytes(32)));
  }
  const buf = new Uint8Array(32);
  globalThis.crypto.getRandomValues(buf);
  return bytesToBigIntBe(maskToFrBe(buf));
}

/** Generate a fresh 32-byte verifier challenge nonce using OS/Web CSPRNG. */
export function generateBalanceProofChallenge(): Uint8Array {
  const buf = new Uint8Array(32);
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

/** Validate `verifierDomain` (1..=128 bytes, printable non-whitespace ASCII `0x21..=0x7e`). */
export function validateVerifierDomain(domain: string): void {
  if (typeof domain !== 'string') {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'verifierDomain must be a string');
  }
  const bytes = UTF8_ENCODER.encode(domain);
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_VERIFIER_DOMAIN_BYTES) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      `verifierDomain must be 1..=${MAX_VERIFIER_DOMAIN_BYTES} ASCII bytes`,
    );
  }
  for (let i = 0; i < bytes.byteLength; i++) {
    const c = bytes[i]!;
    if (c < 0x21 || c > 0x7e) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        'verifierDomain must contain only printable non-whitespace ASCII',
      );
    }
  }
}

/**
 * Derive a deterministic stateless 32-byte Mode 3 challenge for a Gateway
 * `(verifierDomain, mint, bucketIndex)` with zero server-side nonce state.
 *
 * Preimage: `SHA-256("audren/v1/gateway_holdings_challenge" || 0x00 || verifierDomain || 0x00 || base58(mint) || u64_le(bucketIndex))`.
 * Byte-for-byte identical to Rust `derive_gateway_holdings_challenge` and Swift/Kotlin UniFFI.
 */
export function deriveGatewayHoldingsChallenge(
  verifierDomain: string,
  mint: Uint8Array | string,
  bucketIndex: bigint | number,
): Uint8Array {
  validateVerifierDomain(verifierDomain);
  const mintB58 = base58Encode(parsePubkeyStrict(mint, 'mint'));
  const bucket = parseU64(bucketIndex, 'bucketIndex');
  const domainBytes = UTF8_ENCODER.encode(verifierDomain);
  const mintBytes = UTF8_ENCODER.encode(mintB58);
  const preimage = concatBytes([
    GATEWAY_HOLDINGS_CHALLENGE_DOMAIN_BYTES,
    new Uint8Array([0]),
    domainBytes,
    new Uint8Array([0]),
    mintBytes,
    u64Le(bucket),
  ]);
  return sha256(preimage);
}

export interface BalanceProofCtxHashParams {
  programId?: Uint8Array | string;
  poolId?: number;
  vkId?: number;
  mint: Uint8Array | string;
  minThreshold: bigint | number | string;
  subThreshold: bigint | number | string;
  subIndex: number;
  subCount: number;
  verifierDomain: string;
  challenge: Uint8Array | string;
  expiresAtUnix?: bigint | number | string;
}

/**
 * Compute the deterministic, prefix-free, Solana-unspendable Mode 3 `ctx_hash` scalar (32 B BE).
 * Byte-for-byte identical to Rust `compute_balance_proof_ctx_hash` and Swift/Kotlin UniFFI.
 */
export function computeBalanceProofCtxHash(params: BalanceProofCtxHashParams): Uint8Array {
  const programId = parsePubkeyStrict(params.programId ?? AUDREN_PROGRAM_ID, 'programId');
  const poolId = params.poolId ?? 0;
  if (!Number.isInteger(poolId) || poolId < 0 || poolId > U32_MAX) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'poolId must be u32');
  }
  const vkId = params.vkId ?? VK_ID_DEFAULT;
  if (vkId !== VK_ID_DEFAULT) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'balance proof vkId must be 0');
  }
  const mint = parsePubkeyStrict(params.mint, 'mint');
  const minThreshold = parseU64(params.minThreshold, 'minThreshold');
  const subThreshold = parseU64(params.subThreshold, 'subThreshold');
  if (minThreshold === 0n || subThreshold === 0n) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'minThreshold and subThreshold must be >= 1');
  }
  if (
    !Number.isInteger(params.subCount) ||
    params.subCount < 1 ||
    params.subCount > MAX_BALANCE_PROOF_SUB_PROOFS
  ) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', `subCount must be in 1..=${MAX_BALANCE_PROOF_SUB_PROOFS}`);
  }
  if (!Number.isInteger(params.subIndex) || params.subIndex < 0 || params.subIndex >= params.subCount) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'subIndex must be in 0..subCount');
  }
  validateVerifierDomain(params.verifierDomain);
  const domainBytes = UTF8_ENCODER.encode(params.verifierDomain);
  const challenge = parseChallengeInput(params.challenge, 'challenge');
  const expiresAtUnix = parseU64(params.expiresAtUnix ?? 0n, 'expiresAtUnix');

  const preimage = concatBytes([
    BALANCE_PROOF_CTX_DOMAIN_BYTES,
    programId,
    u32Le(poolId),
    new Uint8Array([vkId]),
    mint,
    u64Le(minThreshold),
    u64Le(subThreshold),
    u16Le(params.subIndex),
    u16Le(params.subCount),
    u16Le(domainBytes.byteLength),
    domainBytes,
    challenge,
    u64Le(expiresAtUnix),
  ]);
  return maskToFrBe(sha256(preimage));
}

export interface ThresholdBalanceSubProof {
  subThreshold: string;
  superRootHex: string;
  rootRingKind: number;
  rootRingIdx: number;
  nullifiersHex: [string, string];
  outCommitmentsHex: [string, string, string];
  proofHex: string;
}

export interface ThresholdBalanceProof {
  schema: typeof BALANCE_PROOF_SCHEMA;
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
  programId?: Uint8Array | string;
  poolId?: number;
  mint: Uint8Array | string;
  /** Minimum holdings threshold in atomic base units (defaults to `1n` = hidden asset ownership). */
  minThreshold?: bigint | number | string;
  verifierDomain: string;
  /** Single expected 32-byte challenge (or hex) OR an array of acceptable candidate challenges (e.g. rolling time buckets). */
  challenge: Uint8Array | string | readonly (Uint8Array | string)[];
  /**
   * Current Unix timestamp in seconds for wall-clock expiry validation.
   * Defaults to `Math.floor(Date.now() / 1000)` when omitted (`undefined`); pass `null` to
   * explicitly disable wall-clock expiry checks (e.g. deterministic offline test vectors).
   */
  nowUnix?: bigint | number | null;
  /** When `true`, proofs with `expiresAtUnix === 0` are rejected. */
  requireExpiry?: boolean;
  /** Maximum sub-proofs allowed (defaults to `8`, must be finite `>= 1`). */
  maxSubProofs?: number;
}

export type RootVerificationSource = 'live_root_history' | 'root_checkpoint';

export interface VerifiedRootProvenance {
  superRootHex: string;
  rootSlot: bigint;
  source: RootVerificationSource;
  checkpointPda?: string;
  archivedSlot?: bigint;
}

export interface VerifiedBalanceProofSummary {
  programId: string;
  poolId: number;
  mint: string;
  provenThreshold: bigint;
  sumSubThresholds: bigint;
  subProofCount: number;
  uniqueNullifiers: Uint8Array[];
  superRoots: Array<{ rootRingKind: number; rootRingIdx: number; superRoot: Uint8Array }>;
  expiresAtUnix: bigint;
  /** RPC `context.slot` (or caller-supplied slot) at which live verification ran (present on on-chain checks). */
  verifiedAtSlot?: bigint;
  /** Per-sub-proof root provenance (`live_root_history` or permanent `root_checkpoint`). */
  roots?: VerifiedRootProvenance[];
}

export interface BalanceProofRpcAccounts {
  rootsPda: string;
  /** Deduplicated permanent `RootCheckpoint` (`AUD1CP01`) PDAs for every unique `superRoot` in the proof. */
  checkpointPdas: Array<{ superRoot: Uint8Array; superRootHex: string; address: string }>;
  nullifierPdas: Array<{ nullifier: Uint8Array; address: string }>;
  /** Ordered `[rootsPda, ...checkpointPdas.map(c => c.address), ...nullifierPdas.map(n => n.address)]` for 1-batch `getMultipleAccounts`. */
  allAddresses: string[];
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

export interface PlanThresholdBalanceOptions {
  maxSubProofs?: number;
  stableLaneCounts?: readonly bigint[];
  /** Optional iterable (e.g. Array or Set) of 32-byte nullifiers (Uint8Array or 64-char hex) to exclude from selection (e.g. in-flight or already-claimed notes). */
  excludeNullifiers?: Iterable<string | Uint8Array> | null;
}

function normalizeBalanceProofExcludeNullifiers(
  exclude?: Iterable<string | Uint8Array> | null,
): Set<string> | null {
  if (exclude === null || exclude === undefined) return null;
  if (
    typeof exclude === 'string' ||
    exclude instanceof Uint8Array ||
    ArrayBuffer.isView(exclude) ||
    typeof (exclude as Iterable<unknown>)[Symbol.iterator] !== 'function'
  ) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      'excludeNullifiers must be an iterable (e.g. Array or Set) of 32-byte Uint8Array or 64-char hex strings',
    );
  }
  const set = new Set<string>();
  let i = 0;
  for (const raw of exclude) {
    if (raw instanceof Uint8Array) {
      if (raw.byteLength !== 32) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          `excludeNullifiers[${i}] must be a 32-byte Uint8Array, got ${raw.byteLength} bytes`,
        );
      }
      set.add(toHex(raw));
    } else if (typeof raw === 'string') {
      const trimmed = raw.trim();
      const body =
        trimmed.startsWith('0x') || trimmed.startsWith('0X') ? trimmed.slice(2) : trimmed;
      if (!/^[0-9a-fA-F]{64}$/.test(body)) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          `excludeNullifiers[${i}] must be a 64-character hex nullifier`,
        );
      }
      set.add(body.toLowerCase());
    } else {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        `excludeNullifiers[${i}] must be a 32-byte Uint8Array or 64-char hex string`,
      );
    }
    i += 1;
  }
  return set.size === 0 ? null : set;
}

/**
 * Deterministically plan `1..=maxSubProofs` disjoint chunks of unspent same-mint `OwnedNote`s
 * covering `minThreshold` without requiring on-chain consolidation.
 *
 * Prefers epoch-settled notes (longest `GlobalRootHistory` validity window), skips any note
 * whose nullifier appears in `options.excludeNullifiers`, then picks:
 * 1. Smallest single note `>= minThreshold`,
 * 2. Minimal-excess pair summing `>= minThreshold`, or
 * 3. Minimal disjoint bundle of pairs (largest notes first, up to `2 * maxSubProofs` notes).
 */
export function planThresholdBalanceProof(
  sameMintNotes: readonly OwnedNote[],
  minThresholdInput: bigint | number | string,
  options: PlanThresholdBalanceOptions = {},
): ThresholdProofPlan | null {
  const minThreshold = parseU64(minThresholdInput, 'minThreshold');
  const maxSubProofs = options.maxSubProofs ?? MAX_BALANCE_PROOF_SUB_PROOFS;
  const excludedNullifiers = normalizeBalanceProofExcludeNullifiers(options.excludeNullifiers);
  if (
    minThreshold === 0n ||
    !Number.isInteger(maxSubProofs) ||
    maxSubProofs < 1 ||
    maxSubProofs > MAX_BALANCE_PROOF_SUB_PROOFS
  ) {
    return null;
  }

  const seen = new Set<string>();
  const normalized: OwnedNote[] = [];
  let expectedMint: Uint8Array | null = null;
  let expectedPoolId: number | null = null;
  for (const n of sameMintNotes) {
    if (n.spent || n.amount <= 0n) continue;
    if (excludedNullifiers !== null && excludedNullifiers.has(toHex(n.nullifier))) continue;
    if (!expectedMint) expectedMint = n.mint;
    else if (!bytesEqual(n.mint, expectedMint)) return null;
    if (expectedPoolId === null) expectedPoolId = n.poolId;
    else if (n.poolId !== expectedPoolId) return null;
    const key = `${n.poolId}:${n.laneId}:${n.leafIndex.toString()}`;
    if (!seen.has(key)) {
      seen.add(key);
      normalized.push(n);
    }
  }
  if (normalized.length === 0) return null;

  const indexed = normalized.map((note, index) => {
    const settled = options.stableLaneCounts
      ? note.leafIndex < (options.stableLaneCounts[note.laneId] ?? 0n)
      : true;
    return { index, note, amount: note.amount, settled };
  });
  const settledOnly = indexed.filter((x) => x.settled);

  for (const pool of [settledOnly, indexed]) {
    if (pool.length === 0) continue;

    // 1. Smallest single note >= minThreshold
    const asc = [...pool].sort((a, b) =>
      a.amount < b.amount ? -1 : a.amount > b.amount ? 1 : a.index - b.index,
    );
    const bestSingle = asc.find((x) => x.amount >= minThreshold);
    if (bestSingle) {
      return {
        minThreshold,
        totalCovered: bestSingle.amount,
        chunks: [{ notes: [bestSingle.note], subThreshold: minThreshold }],
      };
    }

    // 2. Single pair with minimal excess >= minThreshold
    let bestPair: { excess: bigint; a: (typeof asc)[number]; b: (typeof asc)[number] } | null = null;
    for (let i = 0; i < asc.length; i++) {
      for (let j = i + 1; j < asc.length; j++) {
        const sum = asc[i]!.amount + asc[j]!.amount;
        if (sum >= minThreshold) {
          const excess = sum - minThreshold;
          if (
            !bestPair ||
            excess < bestPair.excess ||
            (excess === bestPair.excess &&
              (asc[i]!.index < bestPair.a.index ||
                (asc[i]!.index === bestPair.a.index && asc[j]!.index < bestPair.b.index)))
          ) {
            bestPair = { excess, a: asc[i]!, b: asc[j]! };
          }
        }
      }
    }
    if (bestPair) {
      return {
        minThreshold,
        totalCovered: bestPair.a.amount + bestPair.b.amount,
        chunks: [{ notes: [bestPair.a.note, bestPair.b.note], subThreshold: minThreshold }],
      };
    }

    // 3. Minimal disjoint bundle of pairs (largest notes first, up to 2 * maxSubProofs)
    const desc = [...pool].sort((a, b) =>
      b.amount < a.amount ? -1 : b.amount > a.amount ? 1 : a.index - b.index,
    );
    const chosen: (typeof desc)[number][] = [];
    let running = 0n;
    for (const item of desc.slice(0, maxSubProofs * 2)) {
      chosen.push(item);
      running += item.amount;
      if (running >= minThreshold) break;
    }
    if (running >= minThreshold) {
      const chunks: ThresholdProofPlanChunk[] = [];
      let remaining = minThreshold;
      for (let idx = 0; idx < chosen.length && remaining > 0n; idx += 2) {
        const slice = chosen.slice(idx, idx + 2);
        const chunkSum = slice.reduce((acc, x) => acc + x.amount, 0n);
        const take = remaining < chunkSum ? remaining : chunkSum;
        chunks.push({
          notes: slice.map((x) => x.note),
          subThreshold: take,
        });
        remaining -= take;
      }
      if (
        remaining === 0n &&
        chunks.length >= 1 &&
        chunks.length <= maxSubProofs &&
        chunks.every((c) => c.subThreshold >= 1n)
      ) {
        return {
          minThreshold,
          totalCovered: running,
          chunks,
        };
      }
    }
  }
  return null;
}

export interface ThresholdSubProofWitnessInput {
  notes: readonly OwnedNote[];
  merklePaths: readonly MerklePath4Ary[];
  subThreshold: bigint | number | string;
  superRoot: Uint8Array | bigint;
  rootRingKind: number;
  rootRingIdx: number;
}

export interface BuildBalanceProofWitnessesParams {
  keys: Pick<AudrenKeys, 'spendSk'> &
    Partial<Pick<AudrenKeys, 'nk' | 'nkBytes' | 'spendPk' | 'spendPkBytes'>>;
  programId?: Uint8Array | string;
  poolId?: number;
  mint: Uint8Array | string;
  minThreshold: bigint | number | string;
  verifierDomain: string;
  challenge: Uint8Array | string;
  expiresAtUnix?: bigint | number | string;
  /** Defaults to `false` (padded 2-nullifier mode hiding 1-note vs 2-note arity). */
  omitNf1?: boolean;
  subInputs: readonly ThresholdSubProofWitnessInput[];
  /** Optional deterministic RNG hook for testing. */
  randomBytes?: (len: number) => Uint8Array;
}

export interface JoinSplitInputWitness {
  spendSk: bigint;
  tweak: bigint;
  assetId: bigint;
  amount: bigint;
  blinding: bigint;
  isDummy: boolean;
  merklePath: MerklePath4Ary;
}

export interface JoinSplitOutputWitness {
  stealthOwner: bigint;
  assetId: bigint;
  amount: bigint;
  blinding: bigint;
}

export interface JoinSplitWitness {
  superRoot: bigint;
  txAssetId: bigint;
  publicAssetId: bigint;
  publicAmountOut: bigint;
  relayerFeeAmount: bigint;
  ctxHash: bigint;
  omitNf1: boolean;
  inputs: [JoinSplitInputWitness, JoinSplitInputWitness];
  outputs: [JoinSplitOutputWitness, JoinSplitOutputWitness, JoinSplitOutputWitness];
}

export interface PreparedThresholdSubWitness {
  subIndex: number;
  subThreshold: bigint;
  superRootHex: string;
  rootRingKind: number;
  rootRingIdx: number;
  ctxHashHex: string;
  witness: JoinSplitWitness;
}

export interface PreparedThresholdBalanceBundle {
  programId: string;
  poolId: number;
  vkId: number;
  mint: string;
  minThreshold: bigint;
  verifierDomain: string;
  challengeHex: string;
  expiresAtUnix: number;
  subWitnesses: PreparedThresholdSubWitness[];
}

function validateRingBounds(ringKind: number, ringIdx: number): void {
  if (!Number.isInteger(ringIdx) || ringIdx < 0 || ringIdx > U16_MAX) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'rootRingIdx must be u16');
  }
  if (ringKind === ROOT_RING_SLOT && ringIdx < SLOT_RING_LEN) return;
  if (ringKind === ROOT_RING_EPOCH && ringIdx < EPOCH_RING_LEN) return;
  throw new AudrenBalanceProofError(
    'INVALID_FORMAT',
    `invalid rootRingKind=${ringKind} / rootRingIdx=${ringIdx}`,
  );
}

function parseFrStrictFormat(bytes: Uint8Array, label: string): bigint {
  try {
    return frFromBeBytesStrict(bytes);
  } catch (err) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', `${label} is not a canonical BN254 Fr scalar`, {
      cause: err,
    });
  }
}

function validateBalanceProofKeys(
  keys: Pick<AudrenKeys, 'spendSk'> &
    Partial<Pick<AudrenKeys, 'nk' | 'nkBytes' | 'spendPk' | 'spendPkBytes'>>,
): void {
  if (!keys || typeof keys !== 'object') {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'keys must be a valid AudrenKeys object');
  }
  if (typeof keys.spendSk !== 'bigint' || keys.spendSk < 0n || keys.spendSk >= BN254_FR_MODULUS) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      'keys.spendSk must be a canonical BN254 Fr scalar (0 <= spendSk < BN254_FR_MODULUS)',
    );
  }
  const expectedNk = deriveNullifierKey(keys.spendSk);
  const nkBytes = frToBeBytes(expectedNk);
  const expectedSpendPk = deriveSpendPk(keys.spendSk);
  const expectedSpendPkBytes = frToBeBytes(expectedSpendPk);
  let selfMemoKey: Uint8Array | null = null;
  let providedSmk: Uint8Array | null = null;
  try {
    selfMemoKey = deriveSelfMemoKey(nkBytes);
    if (keys.nk !== undefined) {
      if (typeof keys.nk !== 'bigint' || keys.nk <= 0n || keys.nk >= BN254_FR_MODULUS) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          'keys.nk must be a valid non-zero BN254 Fr bigint scalar',
        );
      }
      if (keys.nk !== expectedNk) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          'keys.nk does not match deriveNullifierKey(keys.spendSk)',
        );
      }
    }
    if (keys.nkBytes !== undefined) {
      providedSmk = deriveSelfMemoKey(keys.nkBytes);
      let diff = 0;
      for (let i = 0; i < 32; i++) {
        diff |= nkBytes[i]! ^ keys.nkBytes[i]!;
      }
      if (diff !== 0) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          'keys.nkBytes does not match deriveNullifierKey(keys.spendSk)',
        );
      }
    }
    if (keys.spendPk !== undefined) {
      if (
        typeof keys.spendPk !== 'bigint' ||
        keys.spendPk < 0n ||
        keys.spendPk >= BN254_FR_MODULUS
      ) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          'keys.spendPk must be a canonical BN254 Fr bigint scalar',
        );
      }
      if (keys.spendPk !== expectedSpendPk) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          'keys.spendPk does not match deriveSpendPk(keys.spendSk)',
        );
      }
    }
    if (keys.spendPkBytes !== undefined) {
      if (!(keys.spendPkBytes instanceof Uint8Array) || keys.spendPkBytes.byteLength !== 32) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          'keys.spendPkBytes must be a 32-byte Uint8Array',
        );
      }
      let diff = 0;
      for (let i = 0; i < 32; i++) {
        diff |= expectedSpendPkBytes[i]! ^ keys.spendPkBytes[i]!;
      }
      if (diff !== 0) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          'keys.spendPkBytes does not match deriveSpendPk(keys.spendSk)',
        );
      }
    }
  } catch (err) {
    if (err instanceof AudrenBalanceProofError) throw err;
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      keys.nkBytes !== undefined && selfMemoKey !== null
        ? 'keys.nkBytes must be a valid non-zero 32-byte BN254 Fr scalar'
        : 'keys.spendSk produces an invalid nullifier key',
      { cause: err },
    );
  } finally {
    nkBytes.fill(0);
    expectedSpendPkBytes.fill(0);
    selfMemoKey?.fill(0);
    providedSmk?.fill(0);
  }
}

/**
 * Prepare zero-WASM `JoinSplitWitness` payloads for every sub-proof in a Mode 3 holdings proof
 * bundle. Feed each `sub.witness` into `AudrenWasmProver.proveJoinsplit` or a Web Worker prover,
 * then pass the resulting proofs to `assembleThresholdBalanceProof`.
 */
export function buildThresholdBalanceWitnesses(
  params: BuildBalanceProofWitnessesParams,
): PreparedThresholdBalanceBundle {
  validateBalanceProofKeys(params.keys);
  const programIdBytes = parsePubkeyStrict(params.programId ?? AUDREN_PROGRAM_ID, 'programId');
  const poolId = params.poolId ?? 0;
  if (!Number.isInteger(poolId) || poolId < 0 || poolId > U32_MAX) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'poolId must be u32');
  }
  const mintBytes = parsePubkeyStrict(params.mint, 'mint');
  const minThreshold = parseU64(params.minThreshold, 'minThreshold');
  if (minThreshold === 0n) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      'minThreshold must be >= 1 (use 1n to prove hidden asset ownership)',
    );
  }
  validateVerifierDomain(params.verifierDomain);
  const challengeBytes = parseChallengeInput(params.challenge, 'challenge');
  const expiresAtUnixBig = parseU64(params.expiresAtUnix ?? 0n, 'expiresAtUnix');
  if (expiresAtUnixBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'expiresAtUnix must fit in safe integer');
  }
  const expiresAtUnix = Number(expiresAtUnixBig);
  const omitNf1 = params.omitNf1 ?? false;

  if (
    !Array.isArray(params.subInputs) ||
    params.subInputs.length === 0 ||
    params.subInputs.length > MAX_BALANCE_PROOF_SUB_PROOFS
  ) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      `subInputs length must be in 1..=${MAX_BALANCE_PROOF_SUB_PROOFS}`,
    );
  }

  // Fail fast on duplicate note coordinates before building witnesses or running Groth16 proving.
  const seenNoteCoords = new Set<string>();
  for (const sub of params.subInputs) {
    if (
      !sub ||
      !Array.isArray(sub.notes) ||
      !Array.isArray(sub.merklePaths) ||
      sub.notes.length < 1 ||
      sub.notes.length > 2 ||
      sub.notes.length !== sub.merklePaths.length
    ) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        'each sub-proof requires 1 or 2 notes with matching merklePaths',
      );
    }
    for (const n of sub.notes) {
      const coord = `${n.laneId}:${n.leafIndex.toString()}`;
      if (seenNoteCoords.has(coord)) {
        throw new AudrenBalanceProofError('INVALID_PROOF', 'duplicate note across subInputs');
      }
      seenNoteCoords.add(coord);
    }
  }

  const assetId = deriveAssetId(mintBytes);
  const subCount = params.subInputs.length;
  let sumSubThresholds = 0n;
  const subWitnesses: PreparedThresholdSubWitness[] = [];

  for (let idx = 0; idx < subCount; idx++) {
    const sub = params.subInputs[idx]!;
    const subThreshold = parseU64(sub.subThreshold, `subInputs[${idx}].subThreshold`);
    if (subThreshold === 0n) {
      throw new AudrenBalanceProofError('INVALID_FORMAT', 'subThreshold must be >= 1');
    }
    validateRingBounds(sub.rootRingKind, sub.rootRingIdx);

    const superRootBytes =
      typeof sub.superRoot === 'bigint' ? frToBeBytes(sub.superRoot) : sub.superRoot;
    const superRootFr = parseFrStrictFormat(superRootBytes, 'superRoot');

    let totalIn = 0n;
    for (const n of sub.notes) {
      if (n.spent) {
        throw new AudrenBalanceProofError('NOTE_SPENT', 'sub-proof input note is already marked spent');
      }
      if (n.amount <= 0n) {
        throw new AudrenBalanceProofError('INVALID_FORMAT', 'sub-proof input note amount must be > 0');
      }
      if (!bytesEqual(n.mint, mintBytes)) {
        throw new AudrenBalanceProofError('INVALID_FORMAT', 'sub-proof note mint mismatch');
      }
      if (n.poolId !== poolId) {
        throw new AudrenBalanceProofError('INVALID_FORMAT', 'sub-proof note poolId mismatch');
      }
      totalIn += n.amount;
    }
    if (totalIn < subThreshold) {
      throw new AudrenBalanceProofError('INVALID_PROOF', 'sub-proof notes do not cover subThreshold');
    }
    const change = totalIn - subThreshold;
    if (change > U64_MAX) {
      throw new AudrenBalanceProofError('INVALID_FORMAT', 'sub-proof change exceeds u64::MAX');
    }

    const ctxHashBytes = computeBalanceProofCtxHash({
      programId: programIdBytes,
      poolId,
      vkId: VK_ID_DEFAULT,
      mint: mintBytes,
      minThreshold,
      subThreshold,
      subIndex: idx,
      subCount,
      verifierDomain: params.verifierDomain,
      challenge: challengeBytes,
      expiresAtUnix: expiresAtUnixBig,
    });
    const ctxHashFr = parseFrStrictFormat(ctxHashBytes, 'ctxHash');

    const makeReal = (n: OwnedNote, path: MerklePath4Ary): JoinSplitInputWitness => ({
      spendSk: params.keys.spendSk,
      tweak: parseFrStrictFormat(n.tweak, 'note.tweak'),
      assetId,
      amount: n.amount,
      blinding: parseFrStrictFormat(n.blinding, 'note.blinding'),
      isDummy: false,
      merklePath: path,
    });

    const in0 = makeReal(sub.notes[0]!, sub.merklePaths[0]!);
    const isSingle = sub.notes.length === 1;
    const in1: JoinSplitInputWitness = isSingle
      ? {
          spendSk: params.keys.spendSk,
          tweak: 0n,
          assetId,
          amount: 0n,
          blinding: randomFr(params.randomBytes),
          isDummy: true,
          merklePath: emptyMerklePath4Ary(),
        }
      : makeReal(sub.notes[1]!, sub.merklePaths[1]!);

    const witness: JoinSplitWitness = {
      superRoot: superRootFr,
      txAssetId: assetId,
      publicAssetId: assetId,
      publicAmountOut: subThreshold,
      relayerFeeAmount: 0n,
      ctxHash: ctxHashFr,
      omitNf1: isSingle ? omitNf1 : false,
      inputs: [in0, in1],
      outputs: [
        {
          stealthOwner: randomFr(params.randomBytes),
          assetId,
          amount: change,
          blinding: randomFr(params.randomBytes),
        },
        {
          stealthOwner: randomFr(params.randomBytes),
          assetId,
          amount: 0n,
          blinding: randomFr(params.randomBytes),
        },
        {
          stealthOwner: randomFr(params.randomBytes),
          assetId,
          amount: 0n,
          blinding: randomFr(params.randomBytes),
        },
      ],
    };

    sumSubThresholds += subThreshold;
    subWitnesses.push({
      subIndex: idx,
      subThreshold,
      superRootHex: toHex(superRootBytes),
      rootRingKind: sub.rootRingKind,
      rootRingIdx: sub.rootRingIdx,
      ctxHashHex: toHex(ctxHashBytes),
      witness,
    });
  }

  if (sumSubThresholds < minThreshold) {
    throw new AudrenBalanceProofError('INVALID_PROOF', 'sum of subThresholds is less than minThreshold');
  }

  return {
    programId: base58Encode(programIdBytes),
    poolId,
    vkId: VK_ID_DEFAULT,
    mint: base58Encode(mintBytes),
    minThreshold,
    verifierDomain: params.verifierDomain,
    challengeHex: toHex(challengeBytes),
    expiresAtUnix,
    subWitnesses,
  };
}

export interface PrepareHoldingsProofParams {
  keys: Pick<AudrenKeys, 'spendSk'> &
    Partial<Pick<AudrenKeys, 'nk' | 'nkBytes' | 'spendPk' | 'spendPkBytes'>>;
  /** Synced `CompactWalletStore` (used for offline zero-RPC witness construction first, and note source if `notes` omitted). */
  store?: CompactWalletStore;
  /** Optional explicit note list (defaults to unspent matching notes from `store.notes`). */
  notes?: readonly OwnedNote[];
  /** Shielded asset mint (Base58 or 32-byte pubkey). */
  mint: Uint8Array | string;
  /** Minimum holdings threshold in atomic base units (defaults to `1n` = hidden asset ownership). */
  minThreshold?: bigint | number | string;
  /** Exact verifier domain bound into `ctx_hash` (e.g. `"gateway.myapp.com"`). */
  verifierDomain: string;
  /** Verifier challenge nonce (32 bytes or 64-char hex, optional `0x` prefix). */
  challenge: Uint8Array | string;
  /** Relative proof lifetime in seconds from now (default `900` = 15 min when `expiresAtUnix` is omitted). */
  ttlSec?: number;
  /** Explicit Unix expiry timestamp in seconds (overrides `ttlSec`; pass `0` for non-expiring). */
  expiresAtUnix?: bigint | number | string;
  programId?: Uint8Array | string;
  poolId?: number;
  /** Optional pre-fetched `DecodedGlobalRootHistory`. */
  rootHistory?: DecodedGlobalRootHistory;
  /** Optional Solana RPC URL (used if `rootHistory` is omitted or offline witness reconstruction falls back to RPC). */
  rpcUrl?: string;
  /** Optional custom `AccountBatchFetcher` (used if `rootHistory` is omitted or offline witness falls back to RPC). */
  fetchBatch?: AccountBatchFetcher;
  /** Defaults to `false` (padded 2-nullifier mode hiding 1-note vs 2-note arity). */
  omitNf1?: boolean;
  maxSubProofs?: number;
  /** Optional iterable (e.g. Array or Set) of 32-byte nullifiers (Uint8Array or 64-char hex) to exclude from planning. */
  excludeNullifiers?: Iterable<string | Uint8Array> | null;
  /** Optional deterministic RNG hook for testing. */
  randomBytes?: (len: number) => Uint8Array;
}

/**
 * One-call zero-WASM Mode 3 planner + Merkle witness builder.
 *
 * 1. Resolves `GlobalRootHistory` (pre-fetched or fetched `finalized`-first with `confirmed` fallback).
 * 2. Plans optimal epoch-settled disjoint note chunks via `planThresholdBalanceProof`.
 * 3. Reconstructs 4-ary Depth-20 Merkle witnesses (offline via `store.buildWitnessesForNotes` first,
 *    with automatic fallback to `reconstructWitnessesForNotes` when `fetchBatch` or `rpcUrl` is supplied).
 * 4. Returns a `PreparedThresholdBalanceBundle` ready for a Browser Web Worker prover or `proveHoldings`.
 */
export async function prepareHoldingsProof(
  params: PrepareHoldingsProofParams,
): Promise<PreparedThresholdBalanceBundle> {
  const poolId = params.poolId ?? params.store?.poolId ?? 0;
  if (!Number.isInteger(poolId) || poolId < 0 || poolId > U32_MAX) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'poolId must be u32');
  }
  const programIdBytes = parsePubkeyStrict(params.programId ?? AUDREN_PROGRAM_ID, 'programId');
  const programIdB58 = base58Encode(programIdBytes);
  const mintBytes = parsePubkeyStrict(params.mint, 'mint');
  const minThreshold = parseU64(params.minThreshold ?? 1n, 'minThreshold');
  if (minThreshold === 0n) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      'minThreshold must be >= 1 (use 1n to prove hidden asset ownership)',
    );
  }
  validateVerifierDomain(params.verifierDomain);
  parseChallengeInput(params.challenge, 'challenge');
  if (
    params.maxSubProofs !== undefined &&
    (!Number.isInteger(params.maxSubProofs) ||
      params.maxSubProofs < 1 ||
      params.maxSubProofs > MAX_BALANCE_PROOF_SUB_PROOFS)
  ) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      `maxSubProofs must be an integer in 1..=${MAX_BALANCE_PROOF_SUB_PROOFS}`,
    );
  }
  validateBalanceProofKeys(params.keys);

  const sourceNotes = params.notes ?? params.store?.notes;
  if (!sourceNotes) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      'prepareHoldingsProof requires `store` or `notes`',
    );
  }
  const excludedNullifiers = normalizeBalanceProofExcludeNullifiers(params.excludeNullifiers);
  const sameMintNotes = sourceNotes.filter(
    (n) =>
      !n.spent &&
      n.amount > 0n &&
      n.poolId === poolId &&
      bytesEqual(n.mint, mintBytes) &&
      (excludedNullifiers === null || !excludedNullifiers.has(toHex(n.nullifier))),
  );
  if (sameMintNotes.length === 0) {
    throw new AudrenBalanceProofError(
      'INVALID_PROOF',
      'No unspent notes found for the requested mint and pool',
    );
  }

  if (params.expiresAtUnix === undefined && params.ttlSec !== undefined) {
    if (
      typeof params.ttlSec !== 'number' ||
      !Number.isFinite(params.ttlSec) ||
      !Number.isInteger(params.ttlSec) ||
      params.ttlSec < 1
    ) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        `ttlSec must be a positive integer >= 1 (pass expiresAtUnix: 0n for non-expiring proofs), got ${String(params.ttlSec)}`,
      );
    }
  }

  let rootHistory = params.rootHistory;
  const effectiveFetchBatch =
    params.fetchBatch ??
    (params.rpcUrl ? createSolanaRpcBatchFetcher(params.rpcUrl, 'confirmed') : undefined);
  if (!rootHistory) {
    if (!params.rpcUrl && !params.fetchBatch) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        'prepareHoldingsProof requires `rootHistory`, `rpcUrl`, or `fetchBatch`',
      );
    }
    try {
      const fetched = await fetchGlobalRootHistory({
        poolId,
        programId: programIdB58,
        rpcUrl: params.rpcUrl,
        ...(params.fetchBatch && !params.rpcUrl ? { fetchConfirmed: params.fetchBatch } : {}),
      });
      rootHistory = fetched.history;
    } catch (err) {
      if (err instanceof AudrenBalanceProofError) throw err;
      throw new AudrenBalanceProofError(
        'RPC_ERROR',
        `Failed to fetch GlobalRootHistory: ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    }
  }

  let plan = planThresholdBalanceProof(sameMintNotes, minThreshold, {
    maxSubProofs: params.maxSubProofs,
    stableLaneCounts: rootHistory.stableLaneCounts,
  });
  if (!plan) {
    const cap = params.maxSubProofs ?? MAX_BALANCE_PROOF_SUB_PROOFS;
    const maxNotes = cap * 2;
    const seenKeys = new Set<string>();
    const deduped = sameMintNotes.filter((n) => {
      const k = `${n.poolId}:${n.laneId}:${n.leafIndex.toString()}`;
      if (seenKeys.has(k)) return false;
      seenKeys.add(k);
      return true;
    });
    const sorted = [...deduped].sort((a, b) =>
      b.amount > a.amount ? 1 : b.amount < a.amount ? -1 : 0,
    );
    const totalAvailable = sorted.reduce((acc, n) => acc + n.amount, 0n);
    const topCapAvailable = sorted.slice(0, maxNotes).reduce((acc, n) => acc + n.amount, 0n);
    if (totalAvailable >= minThreshold && topCapAvailable < minThreshold) {
      throw new AudrenBalanceProofError(
        'INVALID_PROOF',
        `Your balance (${totalAvailable.toString()} base units) meets the threshold (${minThreshold.toString()}), but is split across more than ${maxNotes} notes (top ${maxNotes} notes total ${topCapAvailable.toString()}). Consolidate notes first via planConsolidationPairs or batch merge.`,
      );
    }
    throw new AudrenBalanceProofError(
      'INVALID_PROOF',
      `Insufficient unspent notes to satisfy minThreshold (available ${totalAvailable.toString()} < required ${minThreshold.toString()} base units)`,
    );
  }

  let flatNotes = plan.chunks.flatMap((ch) => ch.notes);
  // If any planned note is newer than the finalized GlobalRootHistory snapshot, re-fetch
  // GlobalRootHistory with `requiredNotes` so `fetchGlobalRootHistory` falls back to `confirmed`
  // for 0-slot immediate proving of freshly confirmed deposits.
  if (
    !params.rootHistory &&
    params.rpcUrl &&
    flatNotes.some((n) => n.leafIndex >= (rootHistory!.latestLaneCounts[n.laneId] ?? 0n))
  ) {
    try {
      const refreshed = await fetchGlobalRootHistory({
        poolId,
        programId: programIdB58,
        rpcUrl: params.rpcUrl,
        requiredNotes: flatNotes,
      });
      rootHistory = refreshed.history;
    } catch (err) {
      if (err instanceof AudrenBalanceProofError) throw err;
      throw new AudrenBalanceProofError(
        'RPC_ERROR',
        `Failed to refresh GlobalRootHistory: ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    }
    const replanned = planThresholdBalanceProof(sameMintNotes, minThreshold, {
      maxSubProofs: params.maxSubProofs,
      stableLaneCounts: rootHistory.stableLaneCounts,
    });
    if (replanned) {
      plan = replanned;
      flatNotes = plan.chunks.flatMap((ch) => ch.notes);
    }
  }
  let witnessResult: {
    superRoot: bigint;
    paths: MerklePath4Ary[];
    rootRingKind: number;
    rootRingIdx: number;
  } | null = null;

  if (params.store) {
    try {
      witnessResult = params.store.buildWitnessesForNotes(flatNotes, rootHistory);
    } catch (offlineErr) {
      if (!effectiveFetchBatch) {
        throw offlineErr;
      }
    }
  }
  if (!witnessResult) {
    if (!effectiveFetchBatch) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        'Unable to build witnesses offline; provide `store` or `rpcUrl`/`fetchBatch`',
      );
    }
    const nkBytes = frToBeBytes(deriveNullifierKey(params.keys.spendSk));
    try {
      witnessResult = await reconstructWitnessesForNotes({
        fetchBatch: effectiveFetchBatch,
        poolId,
        notes: flatNotes,
        rootHistory,
        programId: programIdB58,
        privacyMode: 'strict',
        nk: nkBytes,
      });
    } catch (err) {
      if (err instanceof AudrenBalanceProofError) throw err;
      throw new AudrenBalanceProofError(
        'RPC_ERROR',
        `Failed to reconstruct Merkle witnesses via RPC: ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    } finally {
      nkBytes.fill(0);
    }
  }

  let pathOffset = 0;
  const subInputs: ThresholdSubProofWitnessInput[] = plan.chunks.map((chunk) => {
    const chunkPaths = witnessResult!.paths.slice(pathOffset, pathOffset + chunk.notes.length);
    pathOffset += chunk.notes.length;
    return {
      notes: chunk.notes,
      merklePaths: chunkPaths,
      subThreshold: chunk.subThreshold,
      superRoot: witnessResult!.superRoot,
      rootRingKind: witnessResult!.rootRingKind,
      rootRingIdx: witnessResult!.rootRingIdx,
    };
  });

  const expiresAtUnix =
    params.expiresAtUnix !== undefined
      ? params.expiresAtUnix
      : Math.floor(Date.now() / 1000) + (params.ttlSec ?? 900);

  return buildThresholdBalanceWitnesses({
    keys: params.keys,
    programId: programIdBytes,
    poolId,
    mint: mintBytes,
    minThreshold,
    verifierDomain: params.verifierDomain,
    challenge: params.challenge,
    expiresAtUnix,
    omitNf1: params.omitNf1,
    subInputs,
    randomBytes: params.randomBytes,
  });
}

export interface SubProofProverOutput {
  proof192: Uint8Array;
  nf0: Uint8Array;
  nf1: Uint8Array;
  cm0: Uint8Array;
  cm1: Uint8Array;
  cm2: Uint8Array;
}

/**
 * Assemble and self-verify a portable `ThresholdBalanceProof` (`audren-balance-proof/v1`) from
 * a `PreparedThresholdBalanceBundle` and its proved `SubProofProverOutput[]`.
 */
export function assembleThresholdBalanceProof(
  prepared: PreparedThresholdBalanceBundle,
  provedOutputs: readonly SubProofProverOutput[],
): ThresholdBalanceProof {
  if (!Array.isArray(provedOutputs) || provedOutputs.length !== prepared.subWitnesses.length) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      'provedOutputs length must match prepared.subWitnesses length',
    );
  }
  const proofs: ThresholdBalanceSubProof[] = prepared.subWitnesses.map((sw, i) => {
    const out = provedOutputs[i]!;
    return {
      subThreshold: sw.subThreshold.toString(),
      superRootHex: sw.superRootHex,
      rootRingKind: sw.rootRingKind,
      rootRingIdx: sw.rootRingIdx,
      nullifiersHex: [toHex(out.nf0), toHex(out.nf1)],
      outCommitmentsHex: [toHex(out.cm0), toHex(out.cm1), toHex(out.cm2)],
      proofHex: toHex(out.proof192),
    };
  });
  const proof: ThresholdBalanceProof = {
    schema: BALANCE_PROOF_SCHEMA,
    programId: prepared.programId,
    poolId: prepared.poolId,
    vkId: prepared.vkId,
    mint: prepared.mint,
    minThreshold: prepared.minThreshold.toString(),
    verifierDomain: prepared.verifierDomain,
    challengeHex: prepared.challengeHex,
    expiresAtUnix: prepared.expiresAtUnix,
    proofs,
  };

  // Defense-in-depth self-verification before returning.
  verifyThresholdBalanceProofCrypto(proof, {
    programId: prepared.programId,
    poolId: prepared.poolId,
    mint: prepared.mint,
    minThreshold: prepared.minThreshold,
    verifierDomain: prepared.verifierDomain,
    challenge: prepared.challengeHex,
    nowUnix: null,
    requireExpiry: false,
  });
  return proof;
}

/**
 * Clean pasted `X-Audren-Holdings-Proof` user/CLI inputs without weakening any wire check:
 * strips optional matching outer quotes (`"..."` / `'...'`), optional leading
 * `X-Audren-Holdings-Proof:` and/or `Bearer ` prefixes (in either order), and internal
 * line-wraps/whitespace on compact base64url header tokens (enforcing a `2 * MAX_BALANCE_PROOF_HEADER_BYTES`
 * pre-strip cap and keeping `decodeBalanceProofHeader`'s strict `MAX_BALANCE_PROOF_HEADER_BYTES` check).
 */
export function sanitizeBalanceProofInputString(input: string): string {
  if (typeof input !== 'string') {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'balance proof input must be a string');
  }
  const trimmed = input.trim();
  if (!trimmed) return '';
  if (trimmed.length > MAX_BALANCE_PROOF_HEADER_BYTES * 2) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      `balance proof input exceeds maximum allowed size (${MAX_BALANCE_PROOF_HEADER_BYTES} B header)`,
    );
  }
  const stripOuterQuotes = (s: string): string =>
    (s.startsWith('"') && s.endsWith('"') && s.length >= 2) ||
    (s.startsWith("'") && s.endsWith("'") && s.length >= 2)
      ? s.slice(1, -1).trim()
      : s;
  let cleaned = stripOuterQuotes(trimmed);
  for (let i = 0; i < 4; i++) {
    const prev = cleaned;
    cleaned = cleaned.replace(/^x-audren-holdings-proof\s*:\s*/i, '').trim();
    cleaned = stripOuterQuotes(cleaned);
    cleaned = cleaned.replace(/^bearer\s+/i, '').trim();
    cleaned = stripOuterQuotes(cleaned);
    if (cleaned === prev) break;
  }
  if (cleaned.startsWith('{')) {
    if (UTF8_ENCODER.encode(cleaned).byteLength > MAX_BALANCE_PROOF_HEADER_BYTES) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        `balance proof JSON exceeds maximum allowed size (${MAX_BALANCE_PROOF_HEADER_BYTES} B)`,
      );
    }
    return cleaned;
  }
  return cleaned.replace(/\s+/g, '');
}

function resolveBalanceProofInput(
  input: ThresholdBalanceProof | string,
): ThresholdBalanceProof {
  if (typeof input === 'string') {
    const cleaned = sanitizeBalanceProofInputString(input);
    if (!cleaned) {
      throw new AudrenBalanceProofError('INVALID_FORMAT', 'balance proof string is empty');
    }
    if (cleaned.startsWith('{')) {
      if (UTF8_ENCODER.encode(cleaned).byteLength > MAX_BALANCE_PROOF_HEADER_BYTES) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          `balance proof JSON exceeds maximum allowed size (${MAX_BALANCE_PROOF_HEADER_BYTES} B)`,
        );
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(cleaned);
      } catch (err) {
        throw new AudrenBalanceProofError('INVALID_FORMAT', 'invalid balance proof JSON payload', {
          cause: err,
        });
      }
      return validateDecodedProofShape(parsed);
    }
    return decodeBalanceProofHeader(cleaned);
  }
  return validateDecodedProofShape(input);
}

function validateDecodedProofShape(parsed: unknown): ThresholdBalanceProof {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'balance proof must be an object');
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.schema !== BALANCE_PROOF_SCHEMA) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      `unsupported balance proof schema: ${String(obj.schema)}`,
    );
  }
  if (
    typeof obj.programId !== 'string' ||
    typeof obj.poolId !== 'number' ||
    !Number.isInteger(obj.poolId) ||
    obj.poolId < 0 ||
    obj.poolId > U32_MAX ||
    typeof obj.vkId !== 'number' ||
    !Number.isInteger(obj.vkId) ||
    obj.vkId < 0 ||
    obj.vkId > U32_MAX ||
    typeof obj.mint !== 'string' ||
    typeof obj.minThreshold !== 'string' ||
    typeof obj.verifierDomain !== 'string' ||
    typeof obj.challengeHex !== 'string' ||
    !Array.isArray(obj.proofs)
  ) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      'balance proof JSON missing or invalid required fields',
    );
  }
  parseU64(obj.minThreshold, 'proof.minThreshold');
  parseProofExpiresAtUnix(obj.expiresAtUnix);
  if (obj.proofs.length > MAX_BALANCE_PROOF_SUB_PROOFS) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      `balance proof sub-proof count exceeds maximum (${MAX_BALANCE_PROOF_SUB_PROOFS})`,
    );
  }
  for (let i = 0; i < obj.proofs.length; i++) {
    const rawSub = obj.proofs[i];
    if (!rawSub || typeof rawSub !== 'object' || Array.isArray(rawSub)) {
      throw new AudrenBalanceProofError('INVALID_FORMAT', `proofs[${i}] must be an object`);
    }
    const sub = rawSub as Record<string, unknown>;
    if (
      typeof sub.subThreshold !== 'string' ||
      typeof sub.superRootHex !== 'string' ||
      typeof sub.rootRingKind !== 'number' ||
      !Number.isInteger(sub.rootRingKind) ||
      sub.rootRingKind < 0 ||
      sub.rootRingKind > 0xff ||
      typeof sub.rootRingIdx !== 'number' ||
      !Number.isInteger(sub.rootRingIdx) ||
      sub.rootRingIdx < 0 ||
      sub.rootRingIdx > 0xffff ||
      !Array.isArray(sub.nullifiersHex) ||
      sub.nullifiersHex.length !== 2 ||
      typeof sub.nullifiersHex[0] !== 'string' ||
      typeof sub.nullifiersHex[1] !== 'string' ||
      !Array.isArray(sub.outCommitmentsHex) ||
      sub.outCommitmentsHex.length !== 3 ||
      typeof sub.outCommitmentsHex[0] !== 'string' ||
      typeof sub.outCommitmentsHex[1] !== 'string' ||
      typeof sub.outCommitmentsHex[2] !== 'string' ||
      typeof sub.proofHex !== 'string'
    ) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        `proofs[${i}] missing or invalid required fields`,
      );
    }
    parseU64(sub.subThreshold, `proofs[${i}].subThreshold`);
  }
  return parsed as ThresholdBalanceProof;
}

/**
 * Pure offline cryptographic verification of a Mode 3 `ThresholdBalanceProof`.
 *
 * Accepts a `ThresholdBalanceProof` object, canonical JSON string, or compact `X-Audren-Holdings-Proof`
 * header string. Verifies schema, bindings, expiry (enabled by default using current Unix clock;
 * pass `nowUnix: null` to disable), threshold sum, pairwise-distinct non-zero nullifiers,
 * canonical `Fr`/`Fq` bounds, G1/G2 curve + G2 prime-order subgroup checks, and every `192 B`
 * Groth16 pairing equation against `vk_id = 0` (`576 B` VK — zero WASM, zero 3.93 MB PK).
 *
 * **Important:** Always pair with `verifyThresholdBalanceProofOnChain` (`verifyHoldings`) to
 * confirm `GlobalRootHistory` membership and live `NullifierPDA` non-existence.
 */
export function verifyThresholdBalanceProofCrypto(
  proofOrEncoded: ThresholdBalanceProof | string,
  expected: BalanceProofVerifyExpectation,
): VerifiedBalanceProofSummary {
  const proof = resolveBalanceProofInput(proofOrEncoded);
  if (proof.vkId !== VK_ID_DEFAULT) {
    throw new AudrenBalanceProofError('INVALID_PROOF', `unsupported vkId: ${String(proof.vkId)}`);
  }
  const expectedProgramBytes = parsePubkeyStrict(
    expected.programId ?? AUDREN_PROGRAM_ID,
    'expected.programId',
  );
  const proofProgramBytes = parsePubkeyStrict(proof.programId, 'proof.programId');
  if (!bytesEqual(proofProgramBytes, expectedProgramBytes)) {
    throw new AudrenBalanceProofError(
      'INVALID_PROOF',
      `balance proof programId mismatch (proof has "${proof.programId}", verifier expected "${base58Encode(expectedProgramBytes)}")`,
    );
  }
  const expectedPoolId = expected.poolId ?? 0;
  if (proof.poolId !== expectedPoolId) {
    throw new AudrenBalanceProofError(
      'INVALID_PROOF',
      `balance proof poolId mismatch (proof is for Pool #${proof.poolId}, verifier expected Pool #${expectedPoolId})`,
    );
  }
  const expectedMintBytes = parsePubkeyStrict(expected.mint, 'expected.mint');
  const proofMintBytes = parsePubkeyStrict(proof.mint, 'proof.mint');
  if (!bytesEqual(proofMintBytes, expectedMintBytes)) {
    throw new AudrenBalanceProofError(
      'INVALID_PROOF',
      `balance proof mint mismatch (proof is for mint "${proof.mint}", verifier expected "${base58Encode(expectedMintBytes)}")`,
    );
  }
  validateVerifierDomain(proof.verifierDomain);
  if (typeof expected.verifierDomain !== 'string') {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'expected.verifierDomain must be a string');
  }
  if (proof.verifierDomain !== expected.verifierDomain) {
    const looksLikeUrlOrCase =
      /:\/\/|\/|\s/.test(proof.verifierDomain) ||
      /:\/\/|\/|\s/.test(expected.verifierDomain) ||
      proof.verifierDomain.toLowerCase() === expected.verifierDomain.trim().toLowerCase();
    const hint = looksLikeUrlOrCase
      ? ' — use a bare lowercase hostname without https:// or trailing slash (e.g. "audren.xyz")'
      : '';
    throw new AudrenBalanceProofError(
      'INVALID_PROOF',
      `balance proof verifierDomain mismatch (proof bound to "${proof.verifierDomain}", verifier expected "${expected.verifierDomain}"${hint})`,
    );
  }

  const expectedChallengesRaw = Array.isArray(expected.challenge)
    ? expected.challenge
    : [expected.challenge];
  if (expectedChallengesRaw.length === 0) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      'expected.challenge must contain at least one challenge',
    );
  }
  const expectedChallenges = expectedChallengesRaw.map((c, idx) =>
    parseChallengeInput(c, `expected.challenge[${idx}]`),
  );
  // Wire challengeHex is strictly 64 hex chars (no 0x prefix), matching Rust serde/hex parity.
  const proofChallenge = parseHexExact(proof.challengeHex, 32, 'proof.challengeHex');
  if (!expectedChallenges.some((c) => bytesEqual(proofChallenge, c))) {
    throw new AudrenBalanceProofError(
      'INVALID_PROOF',
      'balance proof challenge mismatch (proof was bound to a different verifier challenge nonce)',
    );
  }

  const expiresAtUnix = parseProofExpiresAtUnix(proof.expiresAtUnix);
  if (expected.requireExpiry && expiresAtUnix === 0n) {
    throw new AudrenBalanceProofError(
      'EXPIRED',
      'Proof has no expiry set (expiresAtUnix = 0), but this verifier requires an expiring proof',
    );
  }
  if (expected.nowUnix !== null) {
    const nowUnix =
      expected.nowUnix === undefined
        ? BigInt(Math.floor(Date.now() / 1000))
        : parseU64(expected.nowUnix, 'expected.nowUnix');
    if (expiresAtUnix !== 0n && nowUnix > expiresAtUnix) {
      const agoSec = nowUnix - expiresAtUnix;
      throw new AudrenBalanceProofError(
        'EXPIRED',
        `balance proof has expired (${agoSec.toString()}s ago at Unix ${expiresAtUnix.toString()}; generate a fresh proof)`,
      );
    }
  }

  const expectedMinThreshold = parseU64(expected.minThreshold ?? 1n, 'expected.minThreshold');
  if (expectedMinThreshold === 0n) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'expected.minThreshold must be >= 1');
  }
  const proofMinThreshold = parseU64(proof.minThreshold, 'proof.minThreshold');
  if (proofMinThreshold < expectedMinThreshold) {
    throw new AudrenBalanceProofError(
      'INVALID_PROOF',
      `balance proof minThreshold is below verifier requirement (proof proves >= ${proofMinThreshold.toString()}, verifier requires >= ${expectedMinThreshold.toString()} base units)`,
    );
  }

  if (
    expected.maxSubProofs !== undefined &&
    (!Number.isFinite(expected.maxSubProofs) || expected.maxSubProofs < 1)
  ) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      'expected.maxSubProofs must be a finite number >= 1',
    );
  }
  const rawMax = expected.maxSubProofs ?? MAX_BALANCE_PROOF_SUB_PROOFS;
  const cap = Math.max(1, Math.min(MAX_BALANCE_PROOF_SUB_PROOFS, Math.floor(rawMax)));
  if (!Array.isArray(proof.proofs) || proof.proofs.length === 0 || proof.proofs.length > cap) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      `balance proof sub-proof count must be in 1..=${cap}`,
    );
  }

  const subCount = proof.proofs.length;
  const publicAssetId = deriveAssetId(proofMintBytes);
  const seenNullifiers = new Set<string>();
  const uniqueNullifiers: Uint8Array[] = [];
  const superRoots: Array<{ rootRingKind: number; rootRingIdx: number; superRoot: Uint8Array }> = [];
  let sumSubThresholds = 0n;

  for (let idx = 0; idx < subCount; idx++) {
    const sub = proof.proofs[idx];
    if (!sub || typeof sub !== 'object') {
      throw new AudrenBalanceProofError('INVALID_FORMAT', `proofs[${idx}] must be an object`);
    }
    const subThreshold = parseU64(sub.subThreshold, `proofs[${idx}].subThreshold`);
    if (subThreshold === 0n) {
      throw new AudrenBalanceProofError('INVALID_PROOF', `proofs[${idx}].subThreshold must be >= 1`);
    }
    try {
      validateRingBounds(sub.rootRingKind, sub.rootRingIdx);
    } catch (err) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        err instanceof Error ? err.message : 'invalid root ring bounds',
        { cause: err },
      );
    }

    const superRootBytes = parseHexExact(sub.superRootHex, 32, `proofs[${idx}].superRootHex`);
    let superRoot: bigint;
    try {
      superRoot = frFromBeBytesStrict(superRootBytes);
    } catch (err) {
      throw new AudrenBalanceProofError('INVALID_FORMAT', 'non-canonical superRoot scalar', {
        cause: err,
      });
    }

    if (!Array.isArray(sub.nullifiersHex) || sub.nullifiersHex.length !== 2) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        `proofs[${idx}].nullifiersHex must have 2 entries`,
      );
    }
    const nf0Bytes = parseHexExact(sub.nullifiersHex[0], 32, `proofs[${idx}].nullifiersHex[0]`);
    if (isAllZero32(nf0Bytes)) {
      throw new AudrenBalanceProofError(
        'INVALID_PROOF',
        `proofs[${idx}].nullifiersHex[0] must be non-zero`,
      );
    }
    let nf0: bigint;
    try {
      nf0 = frFromBeBytesStrict(nf0Bytes);
    } catch (err) {
      throw new AudrenBalanceProofError('INVALID_FORMAT', 'non-canonical nf0 scalar', {
        cause: err,
      });
    }
    const nf0Key = toHex(nf0Bytes);
    if (seenNullifiers.has(nf0Key)) {
      throw new AudrenBalanceProofError('INVALID_PROOF', 'duplicate nullifier across balance proof');
    }
    seenNullifiers.add(nf0Key);
    uniqueNullifiers.push(nf0Bytes);

    const nf1Bytes = parseHexExact(sub.nullifiersHex[1], 32, `proofs[${idx}].nullifiersHex[1]`);
    let nf1 = 0n;
    if (!isAllZero32(nf1Bytes)) {
      try {
        nf1 = frFromBeBytesStrict(nf1Bytes);
      } catch (err) {
        throw new AudrenBalanceProofError('INVALID_FORMAT', 'non-canonical nf1 scalar', {
          cause: err,
        });
      }
      const nf1Key = toHex(nf1Bytes);
      if (seenNullifiers.has(nf1Key)) {
        throw new AudrenBalanceProofError(
          'INVALID_PROOF',
          'duplicate nullifier across balance proof',
        );
      }
      seenNullifiers.add(nf1Key);
      uniqueNullifiers.push(nf1Bytes);
    }

    if (!Array.isArray(sub.outCommitmentsHex) || sub.outCommitmentsHex.length !== 3) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        `proofs[${idx}].outCommitmentsHex must have 3 entries`,
      );
    }
    let cm0: bigint;
    let cm1: bigint;
    let cm2: bigint;
    try {
      cm0 = frFromBeBytesStrict(
        parseHexExact(sub.outCommitmentsHex[0], 32, `proofs[${idx}].outCommitmentsHex[0]`),
      );
      cm1 = frFromBeBytesStrict(
        parseHexExact(sub.outCommitmentsHex[1], 32, `proofs[${idx}].outCommitmentsHex[1]`),
      );
      cm2 = frFromBeBytesStrict(
        parseHexExact(sub.outCommitmentsHex[2], 32, `proofs[${idx}].outCommitmentsHex[2]`),
      );
    } catch (err) {
      if (err instanceof AudrenBalanceProofError) throw err;
      throw new AudrenBalanceProofError('INVALID_FORMAT', 'non-canonical commitment scalar', {
        cause: err,
      });
    }

    const ctxHashBytes = computeBalanceProofCtxHash({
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
      expiresAtUnix,
    });
    const ctxHash = frFromBeBytesStrict(ctxHashBytes);
    const pubHashBe32 = frToBeBytes(
      computePublicInputHash({
        superRoot,
        nf0,
        nf1,
        cm0,
        cm1,
        cm2,
        publicAssetId,
        publicAmountOut: subThreshold,
        relayerFeeAmount: 0n,
        ctxHash,
      }),
    );
    const proof192 = parseHexExact(sub.proofHex, GROTH16_PROOF_LEN, `proofs[${idx}].proofHex`);
    if (!verifyGroth16Proof192(proof192, pubHashBe32)) {
      throw new AudrenBalanceProofError(
        'INVALID_PROOF',
        `proofs[${idx}] Groth16 pairing verification failed`,
      );
    }

    sumSubThresholds += subThreshold;
    superRoots.push({
      rootRingKind: sub.rootRingKind,
      rootRingIdx: sub.rootRingIdx,
      superRoot: superRootBytes,
    });
  }

  if (sumSubThresholds < proofMinThreshold || sumSubThresholds < expectedMinThreshold) {
    throw new AudrenBalanceProofError(
      'INVALID_PROOF',
      'sum of subThresholds does not satisfy minThreshold',
    );
  }

  return {
    programId: base58Encode(proofProgramBytes),
    poolId: proof.poolId,
    mint: base58Encode(proofMintBytes),
    provenThreshold: proofMinThreshold,
    sumSubThresholds,
    subProofCount: subCount,
    uniqueNullifiers,
    superRoots,
    expiresAtUnix,
  };
}

/**
 * Derive the exact `[GlobalRootHistory, ...unique NullifierPDAs]` required to verify a Mode 3
 * `ThresholdBalanceProof` live against Solana in a single `getMultipleAccounts` RPC call.
 * Accepts a `ThresholdBalanceProof` object, canonical JSON string, or compact header string.
 */
export function getBalanceProofRpcAccounts(
  proofOrEncoded: ThresholdBalanceProof | string,
): BalanceProofRpcAccounts {
  const proof = resolveBalanceProofInput(proofOrEncoded);
  if (
    !Array.isArray(proof.proofs) ||
    proof.proofs.length === 0 ||
    proof.proofs.length > MAX_BALANCE_PROOF_SUB_PROOFS
  ) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'invalid sub-proof count');
  }
  const programIdBytes = parsePubkeyStrict(proof.programId, 'proof.programId');
  const programIdB58 = base58Encode(programIdBytes);
  const rootsPda = deriveRootsPdaSync(proof.poolId, programIdB58).address;

  const seen = new Set<string>();
  const seenRoots = new Set<string>();
  const checkpointPdas: Array<{ superRoot: Uint8Array; superRootHex: string; address: string }> = [];
  const nullifierPdas: Array<{ nullifier: Uint8Array; address: string }> = [];
  for (let i = 0; i < proof.proofs.length; i++) {
    const sub = proof.proofs[i]!;
    if (!sub || !Array.isArray(sub.nullifiersHex) || sub.nullifiersHex.length !== 2) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        `proofs[${i}].nullifiersHex must have 2 entries`,
      );
    }
    const superRootBytes = parseHexExact(sub.superRootHex, 32, `proofs[${i}].superRootHex`);
    if (isAllZero32(superRootBytes)) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        `proofs[${i}].superRootHex must be non-zero`,
      );
    }
    try {
      frFromBeBytesStrict(superRootBytes);
    } catch (err) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        `proofs[${i}].superRootHex is not a canonical BN254 Fr scalar`,
        { cause: err },
      );
    }
    const superRootHex = toHex(superRootBytes);
    if (!seenRoots.has(superRootHex)) {
      seenRoots.add(superRootHex);
      const address = deriveRootCheckpointPdaSync(proof.poolId, superRootBytes, programIdB58).address;
      checkpointPdas.push({ superRoot: superRootBytes, superRootHex, address });
    }
    for (let slot = 0; slot < 2; slot++) {
      const nf = parseHexExact(sub.nullifiersHex[slot]!, 32, `proofs[${i}].nullifiersHex[${slot}]`);
      if (isAllZero32(nf)) {
        if (slot === 0) {
          throw new AudrenBalanceProofError(
            'INVALID_PROOF',
            `proofs[${i}].nullifiersHex[0] must be non-zero`,
          );
        }
        continue;
      }
      try {
        frFromBeBytesStrict(nf);
      } catch (err) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          `proofs[${i}].nullifiersHex[${slot}] is not a canonical BN254 Fr scalar`,
          { cause: err },
        );
      }
      const key = toHex(nf);
      if (seen.has(key)) {
        throw new AudrenBalanceProofError(
          'INVALID_PROOF',
          'duplicate nullifier across balance proof',
        );
      }
      seen.add(key);
      const address = deriveNullifierPdaSync(proof.poolId, nf, programIdB58).address;
      nullifierPdas.push({ nullifier: nf, address });
    }
  }
  return {
    rootsPda,
    checkpointPdas,
    nullifierPdas,
    allAddresses: [
      rootsPda,
      ...checkpointPdas.map((c) => c.address),
      ...nullifierPdas.map((n) => n.address),
    ],
  };
}

export interface PortfolioBalanceProofRpcAccounts {
  /** Canonical Base58 Audren program ID shared by all proofs in the portfolio. */
  programId: string;
  /** Shared Audren pool ID (`u32`). */
  poolId: number;
  /** Canonical `GlobalRootHistory` PDA (`["audren_roots", pool_id_le4]`). */
  rootsPda: string;
  /** Deduplicated `RootCheckpoint` PDAs in encounter order across all portfolio proofs. */
  checkpointPdas: Array<{ superRoot: Uint8Array; superRootHex: string; address: string }>;
  /** Pairwise-distinct `NullifierPDA`s in encounter order across all portfolio proofs. */
  nullifierPdas: Array<{ nullifier: Uint8Array; address: string }>;
  /** Ordered `[rootsPda, ...checkpointPdas, ...nullifierPdas]` ready for a single `getMultipleAccounts` RPC call. */
  accounts: string[];
}

/**
 * Derive the deduplicated `[GlobalRootHistory, ...unique RootCheckpoints, ...NullifierPDAs]`
 * across an entire multi-asset Mode 3 portfolio for single-batch `getMultipleAccounts` verification
 * (matching Rust `portfolio_balance_proof_rpc_accounts`).
 *
 * Rejects empty arrays, mismatched `programId`/`poolId`, duplicate canonical mints, and duplicate
 * non-zero nullifiers across `proofs`.
 */
export function getPortfolioBalanceProofRpcAccounts(
  proofs: readonly (ThresholdBalanceProof | string)[],
): PortfolioBalanceProofRpcAccounts {
  if (!Array.isArray(proofs) || proofs.length === 0) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      'portfolio proofs must be a non-empty array',
    );
  }
  const decodedProofs = proofs.map((raw) => resolveBalanceProofInput(raw));
  const first = decodedProofs[0]!;
  const programId = base58Encode(parsePubkeyStrict(first.programId, 'proof.programId'));
  const poolId = first.poolId;

  const seenMints = new Set<string>();
  const seenRoots = new Set<string>();
  const checkpointPdas: Array<{ superRoot: Uint8Array; superRootHex: string; address: string }> = [];
  const seenNullifiers = new Set<string>();
  const nullifierPdas: Array<{ nullifier: Uint8Array; address: string }> = [];
  let rootsPda = '';

  for (let i = 0; i < decodedProofs.length; i++) {
    const proof = decodedProofs[i]!;
    const mintB58 = base58Encode(parsePubkeyStrict(proof.mint, 'proof.mint'));
    if (seenMints.has(mintB58)) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        `duplicate mint across portfolio proofs: ${mintB58}`,
      );
    }
    seenMints.add(mintB58);

    const proofProgramId = base58Encode(parsePubkeyStrict(proof.programId, 'proof.programId'));
    if (proofProgramId !== programId || proof.poolId !== poolId) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        'all portfolio proofs must target the same programId and poolId',
      );
    }

    const accs = getBalanceProofRpcAccounts(proof);
    if (i === 0) {
      rootsPda = accs.rootsPda;
    }
    for (const cp of accs.checkpointPdas) {
      if (!seenRoots.has(cp.superRootHex)) {
        seenRoots.add(cp.superRootHex);
        checkpointPdas.push(cp);
      }
    }
    for (const nf of accs.nullifierPdas) {
      const nfHex = toHex(nf.nullifier);
      if (seenNullifiers.has(nfHex)) {
        throw new AudrenBalanceProofError(
          'INVALID_PROOF',
          'duplicate nullifier across portfolio proofs',
        );
      }
      seenNullifiers.add(nfHex);
      nullifierPdas.push(nf);
    }
  }

  return {
    programId,
    poolId,
    rootsPda,
    checkpointPdas,
    nullifierPdas,
    accounts: [
      rootsPda,
      ...checkpointPdas.map((c) => c.address),
      ...nullifierPdas.map((n) => n.address),
    ],
  };
}

export interface OwnedRpcAccountEntry {
  owner: string;
  data: Uint8Array;
}

export interface VerifyBalanceProofOnChainOptions {
  /** Ordinary Solana JSON-RPC URL (`getMultipleAccounts` called in 1 batch with strict owner filtering & `context.slot` extraction). */
  rpcUrl?: string;
  /**
   * Recommended custom `getMultipleAccounts` fetcher returning `{ contextSlot, accounts }` with
   * strict `owner` metadata so `maxRootAgeSlots` uses live Solana chain head (`context.slot`).
   */
  fetchMultipleAccountsWithContext?: (
    addresses: readonly string[],
    commitment: 'confirmed' | 'finalized',
  ) => Promise<{ contextSlot: bigint | number; accounts: Array<OwnedRpcAccountEntry | null> }>;
  /**
   * Custom `getMultipleAccounts` fetcher returning `{ owner, data } | null` per address.
   * Centralizes strict `acc.owner === summary.programId` filtering inside the SDK (preventing
   * 0-byte spent `NullifierPDA` drops and 1-lamport SystemProgram dust griefing).
   */
  fetchMultipleAccountsWithOwner?: (
    addresses: readonly string[],
    commitment: 'confirmed' | 'finalized',
  ) => Promise<Array<OwnedRpcAccountEntry | null>>;
  /**
   * Low-level pre-filtered `getMultipleAccounts` fetcher. Prefer `rpcUrl`,
   * `fetchMultipleAccountsWithContext`, or `fetchMultipleAccountsWithOwner` instead; DO NOT pass
   * `createSolanaRpcBatchFetcher` here (it drops `owner` and maps 0-byte `NullifierPDA`s to `null`).
   *
   * Callers using this hook MUST filter by `acc.owner === expectedProgramId` and return
   * `new Uint8Array(0)` (non-null) for 0-byte program-owned spent `NullifierPDA`s.
   */
  fetchMultipleAccounts?: (
    addresses: readonly string[],
    commitment: 'confirmed' | 'finalized',
  ) => Promise<Array<Uint8Array | null>>;
  /** Optional pre-fetched `GlobalRootHistory` account bytes (skips RPC when paired with `nullifierAccountExists`). */
  rootHistoryAccountData?: Uint8Array | null;
  /** Optional pre-fetched `RootCheckpoint` (`AUD1CP01`) account bytes aligned 1:1 with `getBalanceProofRpcAccounts(proof).checkpointPdas`. */
  checkpointAccountData?: readonly (Uint8Array | null)[];
  /** Optional pre-fetched `NullifierPDA` existence flags matching `getBalanceProofRpcAccounts(proof).nullifierPdas`. */
  nullifierAccountExists?: readonly boolean[];
  /** Optional chain head slot used when evaluating `maxRootAgeSlots` with pre-fetched account data. */
  verifiedAtSlot?: bigint | number;
  /** Commitment level when fetching via RPC (default `'finalized'` to reject transient fork roots). */
  commitment?: 'confirmed' | 'finalized';
  /**
   * Optional maximum root slot age (`(verifiedAtSlot ?? GlobalRootHistory.latestSlot) - rootSlot <= maxRootAgeSlots`).
   * When fetched via `rpcUrl` or `fetchMultipleAccountsWithContext`, `verifiedAtSlot` is the live
   * Solana RPC `context.slot` so stale roots are bounded against wall-clock chain progress even on
   * idle pools (combine with `requireExpiry: true` + `expiresAtUnix` for wall-clock expiry).
   */
  maxRootAgeSlots?: bigint | number;
  /** Optional custom `fetch` implementation for RPC requests. */
  fetchImpl?: typeof fetch;
  /** Per-request timeout in ms when using `rpcUrl` (default `15_000`; clamped to 32-bit signed max). */
  timeoutMs?: number;
  /** Optional caller `AbortSignal` when using `rpcUrl`. */
  signal?: AbortSignal;
}

const MAX_SET_TIMEOUT_MS = 2_147_483_647;
const MAX_RPC_MULTIPLE_ACCOUNTS = 100;

function decodeBase64Std(b64: string): Uint8Array {
  const normalized = b64.replace(/\+/g, '-').replace(/\//g, '_');
  return base64urlDecodeNoPad(normalized);
}

function extractProgramOwnedAccountData(
  owned: unknown,
  expectedLength: number,
  expectedOwnerB58: string,
): Array<Uint8Array | null> {
  if (!Array.isArray(owned)) {
    throw new AudrenBalanceProofError(
      'RPC_ERROR',
      'fetchMultipleAccountsWithOwner returned non-array result',
    );
  }
  if (owned.length !== expectedLength) {
    throw new AudrenBalanceProofError(
      'RPC_ERROR',
      'fetchMultipleAccountsWithOwner returned unexpected account count',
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
      throw new AudrenBalanceProofError(
        'RPC_ERROR',
        'fetchMultipleAccountsWithOwner returned malformed account entry',
      );
    }
    const entry = acc as OwnedRpcAccountEntry;
    if (entry.owner !== expectedOwnerB58) return null;
    return entry.data;
  });
}

function findLiveRootEntry(
  rh: DecodedGlobalRootHistory,
  ringKind: number,
  ringIdx: number,
  superRoot: Uint8Array,
): { superRoot: Uint8Array; slot: bigint } | null {
  // Fast O(1) hint lookup first
  if (ringKind === ROOT_RING_SLOT && ringIdx < rh.slotCount) {
    const e = rh.slotRing[ringIdx];
    if (e && !isAllZero32(e.superRoot) && bytesEqual(e.superRoot, superRoot)) return e;
  } else if (ringKind === ROOT_RING_EPOCH && ringIdx < rh.epochCount) {
    const e = rh.epochRing[ringIdx];
    if (e && !isAllZero32(e.superRoot) && bytesEqual(e.superRoot, superRoot)) return e;
  }
  // Fallback scan across populated slot_ring and epoch_ring (handles ring promotion/rotation in flight)
  for (let i = 0; i < rh.slotCount && i < rh.slotRing.length; i++) {
    const e = rh.slotRing[i]!;
    if (!isAllZero32(e.superRoot) && bytesEqual(e.superRoot, superRoot)) return e;
  }
  for (let i = 0; i < rh.epochCount && i < rh.epochRing.length; i++) {
    const e = rh.epochRing[i]!;
    if (!isAllZero32(e.superRoot) && bytesEqual(e.superRoot, superRoot)) return e;
  }
  return null;
}

function verifySummaryAgainstRootHistoryAndNullifiers(
  summary: VerifiedBalanceProofSummary,
  rh: DecodedGlobalRootHistory | null,
  checkpointsByRootHex: ReadonlyMap<string, { address: string; data: Uint8Array | null }>,
  nfExists: readonly boolean[],
  maxAge: bigint | null,
  verifiedAtSlot: bigint | null,
): VerifiedBalanceProofSummary {
  if (nfExists.length !== summary.uniqueNullifiers.length) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'nullifierAccountExists length mismatch');
  }
  if (rh !== null && rh.poolId !== summary.poolId) {
    throw new AudrenBalanceProofError('ROOT_MISMATCH', 'GlobalRootHistory poolId mismatch');
  }

  const rootsProvenance: VerifiedRootProvenance[] = [];
  for (const sr of summary.superRoots) {
    const srHex = toHex(sr.superRoot);
    let provenance: VerifiedRootProvenance | null = null;
    const liveEntry = rh !== null ? findLiveRootEntry(rh, sr.rootRingKind, sr.rootRingIdx, sr.superRoot) : null;
    if (liveEntry !== null) {
      provenance = {
        superRootHex: srHex,
        rootSlot: liveEntry.slot,
        source: 'live_root_history',
      };
    } else {
      const cpEntry = checkpointsByRootHex.get(srHex);
      if (cpEntry && cpEntry.data !== null) {
        let cp;
        try {
          cp = decodeRootCheckpoint(cpEntry.data);
        } catch (err) {
          throw new AudrenBalanceProofError(
            'ROOT_MISMATCH',
            `malformed RootCheckpoint account ${cpEntry.address}: ${err instanceof Error ? err.message : String(err)}`,
            { cause: err },
          );
        }
        if (cp.poolId !== summary.poolId || !bytesEqual(cp.superRoot, sr.superRoot)) {
          throw new AudrenBalanceProofError(
            'ROOT_MISMATCH',
            `RootCheckpoint ${cpEntry.address} poolId or superRoot mismatch`,
          );
        }
        provenance = {
          superRootHex: srHex,
          rootSlot: cp.rootSlot,
          source: 'root_checkpoint',
          checkpointPda: cpEntry.address,
          archivedSlot: cp.archivedSlot,
        };
      }
    }

    if (!provenance) {
      const ringName = sr.rootRingKind === ROOT_RING_EPOCH ? 'epoch_ring' : 'slot_ring';
      throw new AudrenBalanceProofError(
        'ROOT_MISMATCH',
        `superRoot not found in live GlobalRootHistory (${ringName}[${sr.rootRingIdx}]) or permanent RootCheckpoint — check cluster selection, archive the root with ArchiveRoot (Tag 10), or regenerate from a settled note`,
      );
    }

    if (maxAge !== null) {
      if (verifiedAtSlot === null || verifiedAtSlot <= 0n) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          'live verifiedAtSlot (> 0) via rpcUrl, fetchMultipleAccountsWithContext, or pre-fetched verifiedAtSlot is required when maxRootAgeSlots is set',
        );
      }
      if (verifiedAtSlot < provenance.rootSlot) {
        throw new AudrenBalanceProofError(
          'ROOT_MISMATCH',
          `verifiedAtSlot (${verifiedAtSlot.toString()}) precedes proof rootSlot (${provenance.rootSlot.toString()})`,
        );
      }
      const age = verifiedAtSlot - provenance.rootSlot;
      if (age > maxAge) {
        throw new AudrenBalanceProofError(
          'ROOT_MISMATCH',
          `superRoot exceeds maxRootAgeSlots (age ${age.toString()} slots > max ${maxAge.toString()} slots; generate a fresher proof)`,
        );
      }
    }
    rootsProvenance.push(provenance);
  }

  if (nfExists.some(Boolean)) {
    throw new AudrenBalanceProofError(
      'NOTE_SPENT',
      'one or more backing notes are already spent on-chain — re-sync your wallet and generate a fresh proof from current unspent notes',
    );
  }

  return {
    ...summary,
    ...(verifiedAtSlot !== null ? { verifiedAtSlot } : {}),
    roots: rootsProvenance,
  };
}

async function defaultFetchMultipleAccountsChunk(
  rpcUrl: string,
  addresses: readonly string[],
  expectedOwnerB58: string,
  commitment: 'confirmed' | 'finalized',
  fn: typeof fetch,
  signal: AbortSignal,
): Promise<{ contextSlot: bigint | null; accounts: Array<Uint8Array | null> }> {
  let resp: Response;
  let json: {
    error?: { message?: string };
    result?: {
      context?: { slot?: number | string };
      value?: Array<{ owner?: string; data?: [string, string] } | null>;
    };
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
      throw new AudrenBalanceProofError(
        'RPC_ERROR',
        `Solana RPC getMultipleAccounts returned unexpected HTTP ${resp.status || 302} redirect`,
      );
    }
    if (!resp.ok) {
      await resp.body?.cancel?.().catch(() => {});
      throw new AudrenBalanceProofError(
        'RPC_ERROR',
        `Solana RPC getMultipleAccounts failed with HTTP ${resp.status}`,
      );
    }
    json = (await resp.json()) as {
      error?: { message?: string };
      result?: {
        context?: { slot?: number | string };
        value?: Array<{ owner?: string; data?: [string, string] } | null>;
      };
    };
  } catch (err) {
    if (err instanceof AudrenBalanceProofError) throw err;
    throw new AudrenBalanceProofError(
      'RPC_ERROR',
      err instanceof Error ? err.message : 'Solana RPC request failed',
      { cause: err },
    );
  }
  if (!json || typeof json !== 'object' || Array.isArray(json)) {
    throw new AudrenBalanceProofError(
      'RPC_ERROR',
      'Solana RPC getMultipleAccounts returned malformed JSON envelope',
    );
  }
  if (json.error) {
    throw new AudrenBalanceProofError(
      'RPC_ERROR',
      `Solana RPC error: ${json.error.message ?? JSON.stringify(json.error)}`,
    );
  }
  const values = json.result?.value;
  if (!Array.isArray(values) || values.length !== addresses.length) {
    throw new AudrenBalanceProofError(
      'RPC_ERROR',
      'Solana RPC getMultipleAccounts returned unexpected account count',
    );
  }
  let contextSlot: bigint | null = null;
  const rawSlot = json.result?.context?.slot;
  if (rawSlot !== undefined) {
    if (typeof rawSlot === 'number') {
      if (!Number.isSafeInteger(rawSlot) || rawSlot <= 0) {
        throw new AudrenBalanceProofError(
          'RPC_ERROR',
          `Solana RPC getMultipleAccounts returned invalid context.slot: ${String(rawSlot)}`,
        );
      }
      contextSlot = BigInt(rawSlot);
    } else if (typeof rawSlot === 'string' && /^\d+$/.test(rawSlot)) {
      const parsedSlot = BigInt(rawSlot);
      if (parsedSlot <= 0n || parsedSlot > U64_MAX) {
        throw new AudrenBalanceProofError(
          'RPC_ERROR',
          `Solana RPC getMultipleAccounts returned out-of-range context.slot: ${rawSlot}`,
        );
      }
      contextSlot = parsedSlot;
    } else {
      throw new AudrenBalanceProofError(
        'RPC_ERROR',
        `Solana RPC getMultipleAccounts returned malformed context.slot: ${String(rawSlot)}`,
      );
    }
  }
  const accounts = values.map((acc) => {
    if (acc === null || acc === undefined) return null;
    if (
      typeof acc !== 'object' ||
      typeof acc.owner !== 'string' ||
      acc.owner.length === 0 ||
      !Array.isArray(acc.data) ||
      typeof acc.data[0] !== 'string' ||
      acc.data[1] !== 'base64'
    ) {
      throw new AudrenBalanceProofError(
        'RPC_ERROR',
        'Solana RPC getMultipleAccounts returned malformed account entry',
      );
    }
    // Filter strictly by on-chain account owner:
    // - Spent NullifierPDAs have `owner === programId` and `space = 0` (`data: ["", "base64"]`),
    //   so returning `new Uint8Array(0)` (non-null) marks them spent.
    // - 1-lamport SystemProgram dust on an unspent NullifierPDA has `owner === SystemProgram`
    //   and returns `null` (defeats dust griefing).
    // - Spoofed GlobalRootHistory / RootCheckpoint accounts owned by another program return `null`.
    if (acc.owner !== expectedOwnerB58) {
      return null;
    }
    try {
      return decodeBase64Std(acc.data[0]);
    } catch (err) {
      throw new AudrenBalanceProofError(
        'RPC_ERROR',
        'Solana RPC getMultipleAccounts returned invalid base64 account data',
        { cause: err },
      );
    }
  });
  return { contextSlot, accounts };
}

async function defaultFetchMultipleAccounts(
  rpcUrl: string,
  addresses: readonly string[],
  expectedOwnerB58: string,
  commitment: 'confirmed' | 'finalized',
  fetchImpl?: typeof fetch,
  timeoutMs: number = DEFAULT_RPC_TIMEOUT_MS,
  callerSignal?: AbortSignal,
): Promise<{ contextSlot: bigint | null; accounts: Array<Uint8Array | null> }> {
  const fn = fetchImpl ?? globalThis.fetch;
  if (typeof fn !== 'function') {
    throw new AudrenBalanceProofError('RPC_ERROR', 'fetch is not available in this runtime');
  }
  if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs < 0) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      `timeoutMs must be a non-negative finite number, got ${String(timeoutMs)}`,
    );
  }
  if (addresses.length === 0) return { contextSlot: null, accounts: [] };
  const effectiveTimeoutMs = Math.min(MAX_SET_TIMEOUT_MS, Math.trunc(timeoutMs));
  const controller = new AbortController();
  const timer =
    effectiveTimeoutMs > 0
      ? setTimeout(
          () => controller.abort(new Error(`Solana RPC timed out after ${effectiveTimeoutMs} ms`)),
          effectiveTimeoutMs,
        )
      : null;
  const onCallerAbort = () => controller.abort(callerSignal?.reason);
  if (callerSignal) {
    if (callerSignal.aborted) {
      if (timer !== null) clearTimeout(timer);
      controller.abort(callerSignal.reason);
    } else {
      callerSignal.addEventListener('abort', onCallerAbort, { once: true });
    }
  }
  try {
    if (addresses.length <= MAX_RPC_MULTIPLE_ACCOUNTS) {
      return await defaultFetchMultipleAccountsChunk(
        rpcUrl,
        addresses,
        expectedOwnerB58,
        commitment,
        fn,
        controller.signal,
      );
    }
    const results: Array<Uint8Array | null> = [];
    // Conservatively report the earliest context slot across chunks so callers never assume
    // a note read in an earlier batch was still unspent at a later batch's slot.
    let minSlot: bigint | null = null;
    let allChunksHaveSlot = true;
    for (let offset = 0; offset < addresses.length; offset += MAX_RPC_MULTIPLE_ACCOUNTS) {
      const slice = addresses.slice(offset, offset + MAX_RPC_MULTIPLE_ACCOUNTS);
      const chunk = await defaultFetchMultipleAccountsChunk(
        rpcUrl,
        slice,
        expectedOwnerB58,
        commitment,
        fn,
        controller.signal,
      );
      if (chunk.contextSlot === null) {
        allChunksHaveSlot = false;
      } else if (minSlot === null || chunk.contextSlot < minSlot) {
        minSlot = chunk.contextSlot;
      }
      results.push(...chunk.accounts);
    }
    return { contextSlot: allChunksHaveSlot ? minSlot : null, accounts: results };
  } finally {
    if (timer !== null) clearTimeout(timer);
    callerSignal?.removeEventListener('abort', onCallerAbort);
  }
}

/**
 * Full live solvency verification of a Mode 3 `ThresholdBalanceProof` against Solana:
 *
 * 1. Runs full offline `verifyThresholdBalanceProofCrypto` first (fail-fast before any RPC).
 * 2. Fetches `[GlobalRootHistory, ...unique RootCheckpoints, ...unique NullifierPDAs]` in ONE
 *    `getMultipleAccounts` batch (default `'finalized'` commitment, extracting RPC `context.slot`).
 * 3. Verifies every sub-proof's `superRoot` exists in live `GlobalRootHistory` OR a permanent
 *    `RootCheckpoint` (`AUD1CP01`) PDA created by `ArchiveRoot` (`Tag 10`), enforces optional
 *    `maxRootAgeSlots` strictly against live `verifiedAtSlot > 0n` (via `rpcUrl`,
 *    `fetchMultipleAccountsWithContext`, or pre-fetched `verifiedAtSlot`), AND verifies every
 *    `NullifierPDA` is `null` (currently unspent).
 */
export async function verifyThresholdBalanceProofOnChain(
  proofOrEncoded: ThresholdBalanceProof | string,
  expected: BalanceProofVerifyExpectation,
  options: VerifyBalanceProofOnChainOptions,
): Promise<VerifiedBalanceProofSummary> {
  const proof = resolveBalanceProofInput(proofOrEncoded);
  const summary = verifyThresholdBalanceProofCrypto(proof, expected);
  const rpcAccs = getBalanceProofRpcAccounts(proof);
  const maxAge =
    options.maxRootAgeSlots !== undefined
      ? parseU64(options.maxRootAgeSlots, 'maxRootAgeSlots')
      : null;

  let rootHistoryBytes: Uint8Array | null = null;
  let nfExists: readonly boolean[];
  let verifiedAtSlot: bigint | null =
    options.verifiedAtSlot !== undefined ? parseU64(options.verifiedAtSlot, 'verifiedAtSlot') : null;
  const checkpointsByRootHex = new Map<string, { address: string; data: Uint8Array | null }>();

  if (options.nullifierAccountExists !== undefined && (options.rootHistoryAccountData !== undefined || options.checkpointAccountData !== undefined)) {
    if (maxAge !== null && (verifiedAtSlot === null || verifiedAtSlot <= 0n)) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        'live verifiedAtSlot (> 0) via rpcUrl, fetchMultipleAccountsWithContext, or pre-fetched verifiedAtSlot is required when maxRootAgeSlots is set',
      );
    }
    rootHistoryBytes = options.rootHistoryAccountData ?? null;
    nfExists = options.nullifierAccountExists;
    if (options.checkpointAccountData !== undefined) {
      if (options.checkpointAccountData.length !== rpcAccs.checkpointPdas.length) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          'checkpointAccountData length mismatch',
        );
      }
      for (let i = 0; i < rpcAccs.checkpointPdas.length; i++) {
        const cp = rpcAccs.checkpointPdas[i]!;
        checkpointsByRootHex.set(cp.superRootHex, {
          address: cp.address,
          data: options.checkpointAccountData[i] ?? null,
        });
      }
    }
  } else {
    const commitment = options.commitment ?? 'finalized';
    let accounts: Array<Uint8Array | null>;
    if (options.fetchMultipleAccountsWithContext) {
      try {
        const ctxRes = await options.fetchMultipleAccountsWithContext(rpcAccs.allAddresses, commitment);
        if (!ctxRes || typeof ctxRes !== 'object') {
          throw new AudrenBalanceProofError(
            'RPC_ERROR',
            'fetchMultipleAccountsWithContext returned malformed response',
          );
        }
        verifiedAtSlot = parseU64(ctxRes.contextSlot, 'contextSlot');
        accounts = extractProgramOwnedAccountData(
          ctxRes.accounts,
          rpcAccs.allAddresses.length,
          summary.programId,
        );
      } catch (err) {
        if (err instanceof AudrenBalanceProofError) throw err;
        throw new AudrenBalanceProofError(
          'RPC_ERROR',
          err instanceof Error ? err.message : 'fetchMultipleAccountsWithContext failed',
          { cause: err },
        );
      }
    } else if (options.fetchMultipleAccountsWithOwner) {
      if (maxAge !== null && (verifiedAtSlot === null || verifiedAtSlot <= 0n)) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          'live verifiedAtSlot (> 0) via rpcUrl, fetchMultipleAccountsWithContext, or pre-fetched verifiedAtSlot is required when maxRootAgeSlots is set',
        );
      }
      try {
        const owned = await options.fetchMultipleAccountsWithOwner(rpcAccs.allAddresses, commitment);
        accounts = extractProgramOwnedAccountData(owned, rpcAccs.allAddresses.length, summary.programId);
      } catch (err) {
        if (err instanceof AudrenBalanceProofError) throw err;
        throw new AudrenBalanceProofError(
          'RPC_ERROR',
          err instanceof Error ? err.message : 'fetchMultipleAccountsWithOwner failed',
          { cause: err },
        );
      }
    } else if (options.fetchMultipleAccounts) {
      if (
        (options.fetchMultipleAccounts as unknown as Record<symbol, unknown>)[
          AUDREN_UNOWNED_BATCH_FETCHER
        ] === true
      ) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          'Do not pass createSolanaRpcBatchFetcher to fetchMultipleAccounts — it drops account owners and treats 0-byte spent NullifierPDAs as null. Pass { rpcUrl }, { fetchMultipleAccountsWithContext }, or { fetchMultipleAccountsWithOwner } instead.',
        );
      }
      if (maxAge !== null && (verifiedAtSlot === null || verifiedAtSlot <= 0n)) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          'live verifiedAtSlot (> 0) via rpcUrl, fetchMultipleAccountsWithContext, or pre-fetched verifiedAtSlot is required when maxRootAgeSlots is set',
        );
      }
      try {
        accounts = await options.fetchMultipleAccounts(rpcAccs.allAddresses, commitment);
      } catch (err) {
        if (err instanceof AudrenBalanceProofError) throw err;
        throw new AudrenBalanceProofError(
          'RPC_ERROR',
          err instanceof Error ? err.message : 'fetchMultipleAccounts failed',
          { cause: err },
        );
      }
    } else if (options.rpcUrl) {
      const rpcRes = await defaultFetchMultipleAccounts(
        options.rpcUrl,
        rpcAccs.allAddresses,
        summary.programId,
        commitment,
        options.fetchImpl,
        options.timeoutMs ?? DEFAULT_RPC_TIMEOUT_MS,
        options.signal,
      );
      accounts = rpcRes.accounts;
      if (rpcRes.contextSlot !== null) {
        verifiedAtSlot = rpcRes.contextSlot;
      }
    } else {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        'verifyThresholdBalanceProofOnChain requires rpcUrl, fetchMultipleAccountsWithContext, fetchMultipleAccountsWithOwner, fetchMultipleAccounts, or pre-fetched account data + nullifierAccountExists',
      );
    }
    if (!Array.isArray(accounts) || accounts.length !== rpcAccs.allAddresses.length) {
      throw new AudrenBalanceProofError('RPC_ERROR', 'getMultipleAccounts returned mismatched length');
    }
    rootHistoryBytes = accounts[0] ?? null;
    const cpCount = rpcAccs.checkpointPdas.length;
    for (let i = 0; i < cpCount; i++) {
      const cp = rpcAccs.checkpointPdas[i]!;
      checkpointsByRootHex.set(cp.superRootHex, {
        address: cp.address,
        data: accounts[1 + i] ?? null,
      });
    }
    // On-chain spent NullifierPDAs are 0-byte accounts owned by `programId`, so any non-null
    // program-owned account (including 0-byte `new Uint8Array(0)`) proves the note is spent.
    // SystemProgram-owned 1-lamport dust accounts are filtered to `null` by owner check above.
    nfExists = accounts.slice(1 + cpCount).map((acc) => acc !== null);
  }

  let rh: DecodedGlobalRootHistory | null = null;
  if (rootHistoryBytes !== null) {
    try {
      rh = decodeGlobalRootHistory(rootHistoryBytes);
    } catch (err) {
      throw new AudrenBalanceProofError(
        'ROOT_MISMATCH',
        err instanceof Error ? err.message : 'invalid GlobalRootHistory account data',
        { cause: err },
      );
    }
  } else if (checkpointsByRootHex.size === 0) {
    throw new AudrenBalanceProofError(
      'ROOT_MISMATCH',
      `GlobalRootHistory account not found on-chain for Pool #${summary.poolId} — verify that you selected the right Solana cluster (Mainnet vs Devnet) and programId`,
    );
  }

  return verifySummaryAgainstRootHistoryAndNullifiers(
    summary,
    rh,
    checkpointsByRootHex,
    nfExists,
    maxAge,
    verifiedAtSlot,
  );
}

/** Ergonomic alias for {@link verifyThresholdBalanceProofOnChain}. */
export const verifyHoldings = verifyThresholdBalanceProofOnChain;

export interface PortfolioHoldingsClaim {
  /** Required shielded asset mint (Base58 or 32-byte pubkey). */
  mint: Uint8Array | string;
  /** Minimum holdings threshold in atomic base units (defaults to `1n` = hidden asset ownership). */
  minThreshold?: bigint | number | string;
  /** Optional per-asset sub-proof cap (`1..=8`). */
  maxSubProofs?: number;
}

export interface VerifyPortfolioHoldingsExpected {
  programId?: Uint8Array | string;
  poolId?: number;
  /** Distinct per-asset claims that must ALL be satisfied by the submitted portfolio proofs. */
  claims: readonly PortfolioHoldingsClaim[];
  /** Exact verifier domain bound into every proof's `ctx_hash`. */
  verifierDomain: string;
  /**
   * Shared challenge (or rolling window of candidate challenges) bound into every proof in the
   * portfolio bundle. When a rolling array is passed, ALL asset proofs MUST verify against the
   * **same** selected candidate challenge.
   */
  challenge: Uint8Array | string | readonly (Uint8Array | string)[];
  nowUnix?: bigint | number | null;
  requireExpiry?: boolean;
  maxSubProofs?: number;
}

export interface VerifiedPortfolioHoldingsSummary {
  programId: string;
  poolId: number;
  verifierDomain: string;
  challengeHex: string;
  /** Verified summaries aligned 1:1 with `expected.claims`. */
  claims: VerifiedBalanceProofSummary[];
}

/**
 * Effortless 1-call multi-asset Mode 3 portfolio verifier (`>= X SOL AND >= Y USDC`, etc.).
 *
 * 1. Verifies every Groth16 sub-proof in pure JS (`@noble/curves/bn254`) fail-fast before touching RPC.
 * 2. Matches proofs 1:1 against distinct `expected.claims` mints (rejecting missing, duplicate mints,
 *    mismatched rolling challenges, or duplicate nullifiers across portfolio proofs).
 * 3. Checks `GlobalRootHistory` and every backing `NullifierPDA` across the entire portfolio in ONE
 *    single batched `getMultipleAccounts` RPC call (sharing `rootsPda` across all claims).
 */
export async function verifyPortfolioHoldings(
  proofs: readonly (ThresholdBalanceProof | string)[],
  expected: VerifyPortfolioHoldingsExpected,
  onChain: Omit<VerifyBalanceProofOnChainOptions, 'nullifierAccountExists'> & {
    /** Optional per-proof pre-fetched `NullifierPDA` existence flags aligned with `proofs`. */
    nullifierAccountExistsByProof?: readonly (readonly boolean[])[];
  },
): Promise<VerifiedPortfolioHoldingsSummary> {
  if (!Array.isArray(expected.claims) || expected.claims.length === 0) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      'expected.claims must be a non-empty array of per-mint holdings claims',
    );
  }
  if (!Array.isArray(proofs) || proofs.length !== expected.claims.length) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      `expected ${expected.claims.length} portfolio proof(s), got ${Array.isArray(proofs) ? proofs.length : 0}`,
    );
  }
  const programIdBytes = parsePubkeyStrict(expected.programId ?? AUDREN_PROGRAM_ID, 'programId');
  const programIdB58 = base58Encode(programIdBytes);
  const poolId = expected.poolId ?? 0;
  if (!Number.isInteger(poolId) || poolId < 0 || poolId > U32_MAX) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'poolId must be u32');
  }
  validateVerifierDomain(expected.verifierDomain);
  const expectedChallengesRaw = Array.isArray(expected.challenge)
    ? expected.challenge
    : [expected.challenge];
  if (expectedChallengesRaw.length === 0) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      'expected.challenge must contain at least one challenge',
    );
  }
  const expectedChallenges = expectedChallengesRaw.map((c, idx) =>
    parseChallengeInput(c, `expected.challenge[${idx}]`),
  );

  const claimByMint = new Map<string, { idx: number; claim: PortfolioHoldingsClaim }>();
  for (let i = 0; i < expected.claims.length; i++) {
    const claim = expected.claims[i]!;
    const mintB58 = base58Encode(parsePubkeyStrict(claim.mint, `claims[${i}].mint`));
    if (claimByMint.has(mintB58)) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        `duplicate mint in expected.claims: ${mintB58}`,
      );
    }
    claimByMint.set(mintB58, { idx: i, claim });
  }

  // Step 1: Decode and run full offline Groth16 crypto verification for every proof fail-fast.
  const matchedEntries: Array<{
    proof: ThresholdBalanceProof;
    summary: VerifiedBalanceProofSummary;
    rpcAccounts: BalanceProofRpcAccounts;
    origIndex: number;
  } | null> = new Array(expected.claims.length).fill(null);
  const decodedProofs: ThresholdBalanceProof[] = [];
  const seenPortfolioNullifiers = new Set<string>();
  let selectedChallengeBytes: Uint8Array | null = null;
  let selectedChallengeHex = '';

  for (let i = 0; i < proofs.length; i++) {
    const decoded = resolveBalanceProofInput(proofs[i]!);
    const proofMintB58 = base58Encode(parsePubkeyStrict(decoded.mint, 'proof.mint'));

    const slot = claimByMint.get(proofMintB58);
    if (!slot) {
      throw new AudrenBalanceProofError(
        'INVALID_PROOF',
        `portfolio proof mint ${proofMintB58} is not in expected.claims`,
      );
    }
    if (matchedEntries[slot.idx] !== null) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        `duplicate portfolio proof supplied for mint ${proofMintB58}`,
      );
    }
    if (selectedChallengeBytes !== null) {
      const proofChallenge = parseHexExact(decoded.challengeHex, 32, 'proof.challengeHex');
      if (!bytesEqual(proofChallenge, selectedChallengeBytes)) {
        throw new AudrenBalanceProofError(
          'INVALID_PROOF',
          'all portfolio proofs must verify against the same challenge',
        );
      }
    }
    const summary = verifyThresholdBalanceProofCrypto(decoded, {
      programId: programIdBytes,
      poolId,
      mint: slot.claim.mint,
      minThreshold: slot.claim.minThreshold ?? 1n,
      verifierDomain: expected.verifierDomain,
      challenge: selectedChallengeBytes ?? expectedChallenges,
      nowUnix: expected.nowUnix,
      requireExpiry: expected.requireExpiry,
      maxSubProofs: slot.claim.maxSubProofs ?? expected.maxSubProofs,
    });
    if (selectedChallengeBytes === null) {
      selectedChallengeBytes = parseHexExact(decoded.challengeHex, 32, 'proof.challengeHex');
      selectedChallengeHex = toHex(selectedChallengeBytes);
    }
    const rpcAccounts = getBalanceProofRpcAccounts(decoded);
    for (const nf of rpcAccounts.nullifierPdas) {
      const nfHex = toHex(nf.nullifier);
      if (seenPortfolioNullifiers.has(nfHex)) {
        throw new AudrenBalanceProofError(
          'INVALID_PROOF',
          'duplicate nullifier across portfolio proofs',
        );
      }
      seenPortfolioNullifiers.add(nfHex);
    }
    decodedProofs.push(decoded);
    matchedEntries[slot.idx] = { proof: decoded, summary, rpcAccounts, origIndex: i };
  }

  const orderedEntries = matchedEntries as Array<{
    proof: ThresholdBalanceProof;
    summary: VerifiedBalanceProofSummary;
    rpcAccounts: BalanceProofRpcAccounts;
    origIndex: number;
  }>;

  // Step 2: Fetch GlobalRootHistory + ALL unique RootCheckpoints + ALL unique NullifierPDAs across
  // every claim in ONE RPC batch (ordered identically to `getPortfolioBalanceProofRpcAccounts(proofs)`).
  const portfolioRpc = getPortfolioBalanceProofRpcAccounts(decodedProofs);
  const maxAge =
    onChain.maxRootAgeSlots !== undefined
      ? parseU64(onChain.maxRootAgeSlots, 'maxRootAgeSlots')
      : null;
  let rootHistoryData: Uint8Array | null = null;
  let verifiedAtSlot: bigint | null =
    onChain.verifiedAtSlot !== undefined ? parseU64(onChain.verifiedAtSlot, 'verifiedAtSlot') : null;
  const nfExistsByAddr = new Map<string, boolean>();
  const checkpointsByRootHex = new Map<string, { address: string; data: Uint8Array | null }>();
  const uniqueCpEntries = portfolioRpc.checkpointPdas;
  const uniqueNfAddrs = portfolioRpc.nullifierPdas.map((n) => n.address);

  if (
    onChain.nullifierAccountExistsByProof !== undefined &&
    (onChain.rootHistoryAccountData !== undefined || onChain.checkpointAccountData !== undefined)
  ) {
    if (maxAge !== null && (verifiedAtSlot === null || verifiedAtSlot <= 0n)) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        'live verifiedAtSlot (> 0) via rpcUrl, fetchMultipleAccountsWithContext, or pre-fetched verifiedAtSlot is required when maxRootAgeSlots is set',
      );
    }
    if (
      !Array.isArray(onChain.nullifierAccountExistsByProof) ||
      onChain.nullifierAccountExistsByProof.length !== proofs.length
    ) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        'nullifierAccountExistsByProof length mismatch',
      );
    }
    rootHistoryData = onChain.rootHistoryAccountData ?? null;
    if (onChain.checkpointAccountData !== undefined) {
      if (onChain.checkpointAccountData.length !== uniqueCpEntries.length) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          `checkpointAccountData length mismatch: expected ${uniqueCpEntries.length}, got ${onChain.checkpointAccountData.length}`,
        );
      }
      for (let i = 0; i < uniqueCpEntries.length; i++) {
        const cp = uniqueCpEntries[i]!;
        checkpointsByRootHex.set(cp.superRootHex, {
          address: cp.address,
          data: onChain.checkpointAccountData[i] ?? null,
        });
      }
    }
    for (const entry of orderedEntries) {
      const flags = onChain.nullifierAccountExistsByProof[entry.origIndex];
      if (!Array.isArray(flags)) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          `nullifierAccountExistsByProof[${entry.origIndex}] must be an array of booleans`,
        );
      }
      if (flags.length !== entry.rpcAccounts.nullifierPdas.length) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          'nullifierAccountExists length mismatch',
        );
      }
      for (let j = 0; j < flags.length; j++) {
        if (typeof flags[j] !== 'boolean') {
          throw new AudrenBalanceProofError(
            'INVALID_FORMAT',
            `nullifierAccountExistsByProof[${entry.origIndex}][${j}] must be a boolean`,
          );
        }
        const addr = entry.rpcAccounts.nullifierPdas[j]!.address;
        const prev = nfExistsByAddr.get(addr);
        if (prev !== undefined && prev !== flags[j]) {
          throw new AudrenBalanceProofError(
            'INVALID_FORMAT',
            `inconsistent nullifierAccountExistsByProof boolean flags for ${addr}`,
          );
        }
        nfExistsByAddr.set(addr, flags[j]!);
      }
    }
  } else {
    const allAddresses = portfolioRpc.accounts;
    const commitment = onChain.commitment ?? 'finalized';
    let fetched: Array<Uint8Array | null>;
    if (onChain.fetchMultipleAccountsWithContext) {
      try {
        const ctxRes = await onChain.fetchMultipleAccountsWithContext(allAddresses, commitment);
        if (!ctxRes || typeof ctxRes !== 'object') {
          throw new AudrenBalanceProofError(
            'RPC_ERROR',
            'fetchMultipleAccountsWithContext returned malformed response',
          );
        }
        verifiedAtSlot = parseU64(ctxRes.contextSlot, 'contextSlot');
        fetched = extractProgramOwnedAccountData(ctxRes.accounts, allAddresses.length, programIdB58);
      } catch (err) {
        if (err instanceof AudrenBalanceProofError) throw err;
        throw new AudrenBalanceProofError(
          'RPC_ERROR',
          err instanceof Error ? err.message : 'fetchMultipleAccountsWithContext failed',
          { cause: err },
        );
      }
    } else if (onChain.fetchMultipleAccountsWithOwner) {
      if (maxAge !== null && (verifiedAtSlot === null || verifiedAtSlot <= 0n)) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          'live verifiedAtSlot (> 0) via rpcUrl, fetchMultipleAccountsWithContext, or pre-fetched verifiedAtSlot is required when maxRootAgeSlots is set',
        );
      }
      let owned: unknown;
      try {
        owned = await onChain.fetchMultipleAccountsWithOwner(allAddresses, commitment);
      } catch (err) {
        if (err instanceof AudrenBalanceProofError) throw err;
        throw new AudrenBalanceProofError(
          'RPC_ERROR',
          err instanceof Error ? err.message : 'fetchMultipleAccountsWithOwner failed',
          { cause: err },
        );
      }
      fetched = extractProgramOwnedAccountData(owned, allAddresses.length, programIdB58);
    } else if (onChain.fetchMultipleAccounts) {
      if ((onChain.fetchMultipleAccounts as { [AUDREN_UNOWNED_BATCH_FETCHER]?: true })[AUDREN_UNOWNED_BATCH_FETCHER]) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          'Do not pass createSolanaRpcBatchFetcher to verifyPortfolioHoldings.fetchMultipleAccounts (it drops account.owner and maps 0-byte spent NullifierPDAs to null). Pass rpcUrl, fetchMultipleAccountsWithContext, or fetchMultipleAccountsWithOwner instead.',
        );
      }
      if (maxAge !== null && (verifiedAtSlot === null || verifiedAtSlot <= 0n)) {
        throw new AudrenBalanceProofError(
          'INVALID_FORMAT',
          'live verifiedAtSlot (> 0) via rpcUrl, fetchMultipleAccountsWithContext, or pre-fetched verifiedAtSlot is required when maxRootAgeSlots is set',
        );
      }
      try {
        fetched = await onChain.fetchMultipleAccounts(allAddresses, commitment);
      } catch (err) {
        if (err instanceof AudrenBalanceProofError) throw err;
        throw new AudrenBalanceProofError(
          'RPC_ERROR',
          err instanceof Error ? err.message : 'fetchMultipleAccounts failed',
          { cause: err },
        );
      }
      if (!Array.isArray(fetched) || fetched.length !== allAddresses.length) {
        throw new AudrenBalanceProofError(
          'RPC_ERROR',
          'fetchMultipleAccounts returned unexpected account count',
        );
      }
    } else if (onChain.rpcUrl) {
      const rpcRes = await defaultFetchMultipleAccounts(
        onChain.rpcUrl,
        allAddresses,
        programIdB58,
        commitment,
        onChain.fetchImpl,
        onChain.timeoutMs ?? DEFAULT_RPC_TIMEOUT_MS,
        onChain.signal,
      );
      fetched = rpcRes.accounts;
      if (rpcRes.contextSlot !== null) {
        verifiedAtSlot = rpcRes.contextSlot;
      }
    } else {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        'verifyPortfolioHoldings requires rpcUrl, fetchMultipleAccountsWithContext, fetchMultipleAccountsWithOwner, fetchMultipleAccounts, or pre-fetched rootHistoryAccountData + nullifierAccountExistsByProof',
      );
    }
    rootHistoryData = fetched[0] ?? null;
    for (let j = 0; j < uniqueCpEntries.length; j++) {
      const cp = uniqueCpEntries[j]!;
      checkpointsByRootHex.set(cp.superRootHex, {
        address: cp.address,
        data: fetched[1 + j] ?? null,
      });
    }
    const nfBase = 1 + uniqueCpEntries.length;
    for (let j = 0; j < uniqueNfAddrs.length; j++) {
      nfExistsByAddr.set(uniqueNfAddrs[j]!, fetched[nfBase + j] !== null);
    }
  }

  // Step 3: Decode GlobalRootHistory ONCE (if present) and validate root membership (live OR
  // permanent RootCheckpoint), maxRootAgeSlots, and live NullifierPDA non-existence per claim.
  let rh: DecodedGlobalRootHistory | null = null;
  if (rootHistoryData !== null) {
    try {
      rh = decodeGlobalRootHistory(rootHistoryData);
    } catch (err) {
      throw new AudrenBalanceProofError(
        'ROOT_MISMATCH',
        err instanceof Error ? err.message : 'invalid GlobalRootHistory account data',
        { cause: err },
      );
    }
  } else if (checkpointsByRootHex.size === 0) {
    throw new AudrenBalanceProofError(
      'ROOT_MISMATCH',
      'GlobalRootHistory account not found on Solana',
    );
  }

  const summaries: VerifiedBalanceProofSummary[] = [];
  for (const entry of orderedEntries) {
    const nfFlags = entry.rpcAccounts.nullifierPdas.map(
      (nf) => nfExistsByAddr.get(nf.address) ?? true,
    );
    summaries.push(
      verifySummaryAgainstRootHistoryAndNullifiers(
        entry.summary,
        rh,
        checkpointsByRootHex,
        nfFlags,
        maxAge,
        verifiedAtSlot,
      ),
    );
  }

  return {
    programId: programIdB58,
    poolId,
    verifierDomain: expected.verifierDomain,
    challengeHex: selectedChallengeHex,
    claims: summaries,
  };
}

const B64URL_ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function base64urlEncodeNoPad(input: Uint8Array): string {
  let out = '';
  let i = 0;
  for (; i + 3 <= input.byteLength; i += 3) {
    const n = (input[i]! << 16) | (input[i + 1]! << 8) | input[i + 2]!;
    out +=
      B64URL_ALPHA[(n >>> 18) & 0x3f]! +
      B64URL_ALPHA[(n >>> 12) & 0x3f]! +
      B64URL_ALPHA[(n >>> 6) & 0x3f]! +
      B64URL_ALPHA[n & 0x3f]!;
  }
  const rem = input.byteLength - i;
  if (rem === 1) {
    const n = input[i]! << 16;
    out += B64URL_ALPHA[(n >>> 18) & 0x3f]! + B64URL_ALPHA[(n >>> 12) & 0x3f]!;
  } else if (rem === 2) {
    const n = (input[i]! << 16) | (input[i + 1]! << 8);
    out +=
      B64URL_ALPHA[(n >>> 18) & 0x3f]! +
      B64URL_ALPHA[(n >>> 12) & 0x3f]! +
      B64URL_ALPHA[(n >>> 6) & 0x3f]!;
  }
  return out;
}

function b64urlVal(code: number): number {
  if (code >= 65 && code <= 90) return code - 65;
  if (code >= 97 && code <= 122) return code - 97 + 26;
  if (code >= 48 && code <= 57) return code - 48 + 52;
  if (code === 45) return 62;
  if (code === 95) return 63;
  return -1;
}

function base64urlDecodeNoPad(str: string): Uint8Array {
  let pad = 0;
  while (pad < str.length && str.charCodeAt(str.length - 1 - pad) === 61) pad++;
  if (pad > 2 || (pad > 0 && str.length % 4 !== 0)) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'invalid base64url padding');
  }
  const s = pad > 0 ? str.slice(0, str.length - pad) : str;
  if (s.length % 4 === 1) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'invalid base64url length');
  }
  const out = new Uint8Array(Math.floor((s.length * 3) / 4));
  let oi = 0;
  let i = 0;
  for (; i + 4 <= s.length; i += 4) {
    const v0 = b64urlVal(s.charCodeAt(i));
    const v1 = b64urlVal(s.charCodeAt(i + 1));
    const v2 = b64urlVal(s.charCodeAt(i + 2));
    const v3 = b64urlVal(s.charCodeAt(i + 3));
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      throw new AudrenBalanceProofError('INVALID_FORMAT', 'invalid base64url char');
    }
    const n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[oi++] = (n >>> 16) & 0xff;
    out[oi++] = (n >>> 8) & 0xff;
    out[oi++] = n & 0xff;
  }
  const rem = s.length - i;
  if (rem === 2) {
    const v0 = b64urlVal(s.charCodeAt(i));
    const v1 = b64urlVal(s.charCodeAt(i + 1));
    if (v0 < 0 || v1 < 0) {
      throw new AudrenBalanceProofError('INVALID_FORMAT', 'invalid base64url char');
    }
    if ((v1 & 0x0f) !== 0) {
      throw new AudrenBalanceProofError('INVALID_FORMAT', 'non-canonical base64url padding bits');
    }
    out[oi++] = (v0 << 2) | (v1 >>> 4);
  } else if (rem === 3) {
    const v0 = b64urlVal(s.charCodeAt(i));
    const v1 = b64urlVal(s.charCodeAt(i + 1));
    const v2 = b64urlVal(s.charCodeAt(i + 2));
    if (v0 < 0 || v1 < 0 || v2 < 0) {
      throw new AudrenBalanceProofError('INVALID_FORMAT', 'invalid base64url char');
    }
    if ((v2 & 0x03) !== 0) {
      throw new AudrenBalanceProofError('INVALID_FORMAT', 'non-canonical base64url padding bits');
    }
    out[oi++] = (v0 << 2) | (v1 >>> 4);
    out[oi++] = ((v1 & 0x0f) << 4) | (v2 >>> 2);
  }
  return out;
}

/**
 * Encode a `ThresholdBalanceProof` into compact URL-safe base64 JSON suitable for the
 * `X-Audren-Holdings-Proof` HTTP header (`<= 16 KiB`).
 */
export function encodeBalanceProofHeader(proof: ThresholdBalanceProof): string {
  const validated = validateDecodedProofShape(proof);
  let jsonText: string;
  try {
    jsonText = JSON.stringify(validated);
  } catch (err) {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'balance proof is not JSON-serializable', {
      cause: err,
    });
  }
  const bytes = UTF8_ENCODER.encode(jsonText);
  const encoded = base64urlEncodeNoPad(bytes);
  if (encoded.length > MAX_BALANCE_PROOF_HEADER_BYTES) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      `encoded balance proof header exceeds ${MAX_BALANCE_PROOF_HEADER_BYTES} B`,
    );
  }
  return encoded;
}

/**
 * Decode a compact URL-safe base64 JSON `X-Audren-Holdings-Proof` HTTP header (`<= 16 KiB`).
 */
export function decodeBalanceProofHeader(header: string): ThresholdBalanceProof {
  if (typeof header !== 'string') {
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'balance proof header must be a string');
  }
  const trimmed = header.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_BALANCE_PROOF_HEADER_BYTES) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      `balance proof header empty or exceeds ${MAX_BALANCE_PROOF_HEADER_BYTES} B`,
    );
  }
  let parsed: unknown;
  try {
    const jsonText = UTF8_DECODER.decode(base64urlDecodeNoPad(trimmed));
    parsed = JSON.parse(jsonText);
  } catch (err) {
    if (err instanceof AudrenBalanceProofError) throw err;
    throw new AudrenBalanceProofError('INVALID_FORMAT', 'invalid balance proof JSON payload', {
      cause: err,
    });
  }
  return validateDecodedProofShape(parsed);
}
