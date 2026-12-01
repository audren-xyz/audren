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
  DOMAIN_PUB_HASH_A,
  DOMAIN_PUB_HASH_B,
  DOMAIN_PUB_HASH_FINAL,
  EPOCH_RING_LEN,
  GROTH16_PROOF_LEN,
  ROOT_RING_EPOCH,
  ROOT_RING_SLOT,
  SLOT_RING_LEN,
  VK_ID_DEFAULT,
} from './constants.js';
import { type AudrenKeys } from './keys.js';
import { decodeGlobalRootHistory } from './layout.js';
import {
  base58Decode,
  base58Encode,
  deriveNullifierPdaSync,
  deriveRootsPdaSync,
} from './pda.js';
import {
  bytesToBigIntBe,
  deriveAssetId,
  frFromBeBytesStrict,
  frToBeBytes,
  maskToFrBe,
  poseidon4,
  poseidon5,
} from './poseidon.js';
import { emptyMerklePath4Ary, type MerklePath4Ary, type OwnedNote } from './store.js';

export const BALANCE_PROOF_SCHEMA = 'audren-balance-proof/v1' as const;
export const BALANCE_PROOF_CTX_DOMAIN = 'audren/v1/balance_proof' as const;
export const MAX_BALANCE_PROOF_SUB_PROOFS = 8 as const;
export const MAX_VERIFIER_DOMAIN_BYTES = 128 as const;
export const MAX_BALANCE_PROOF_HEADER_BYTES = 16_384 as const;
export const BALANCE_PROOF_HTTP_HEADER = 'X-Audren-Holdings-Proof' as const;

const U64_MAX = 0xffff_ffff_ffff_ffffn;
const U32_MAX = 0xffff_ffff;
const U16_MAX = 0xffff;
const SHIFT64 = 1n << 64n;
const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });
const BALANCE_PROOF_CTX_DOMAIN_BYTES = UTF8_ENCODER.encode(BALANCE_PROOF_CTX_DOMAIN);

// Canonical `vk_id = 0` VerifyingKey constants (`576 B`, verbatim from `program/src/vk_generated.rs`).
export const VK_JOINSPLIT_DEFAULT_IC_0 = new Uint8Array([
  4, 72, 223, 254, 35, 47, 89, 140, 173, 62, 248, 8, 235, 126, 82, 174, 127, 226, 128, 17, 87,
  39, 251, 142, 34, 215, 170, 102, 211, 245, 228, 177, 42, 61, 112, 160, 121, 130, 9, 214, 91,
  171, 35, 170, 189, 13, 150, 143, 193, 233, 127, 198, 62, 168, 177, 180, 167, 184, 222, 74,
  175, 226, 19, 75,
]);

export const VK_JOINSPLIT_DEFAULT_IC_1 = new Uint8Array([
  1, 121, 179, 220, 240, 77, 13, 4, 136, 177, 33, 96, 126, 154, 233, 80, 174, 214, 38, 209, 7,
  56, 74, 44, 138, 34, 219, 229, 127, 226, 34, 199, 32, 222, 83, 74, 131, 77, 186, 74, 249, 198,
  115, 30, 50, 136, 219, 151, 36, 63, 32, 149, 245, 104, 212, 26, 64, 48, 40, 135, 4, 0, 6, 243,
]);

export const VK_JOINSPLIT_DEFAULT_ALPHA_G1 = new Uint8Array([
  45, 77, 154, 167, 227, 2, 217, 223, 65, 116, 157, 85, 7, 148, 157, 5, 219, 234, 51, 251, 177,
  108, 100, 59, 34, 245, 153, 162, 190, 109, 242, 226, 20, 190, 221, 80, 60, 55, 206, 176, 97,
  216, 236, 96, 32, 159, 227, 69, 206, 137, 131, 10, 25, 35, 3, 1, 240, 118, 202, 255, 0, 77,
  25, 38,
]);

export const VK_JOINSPLIT_DEFAULT_BETA_G2 = new Uint8Array([
  9, 103, 3, 47, 203, 247, 118, 209, 175, 201, 133, 248, 136, 119, 241, 130, 211, 132, 128, 166,
  83, 242, 222, 202, 169, 121, 76, 188, 59, 243, 6, 12, 14, 24, 120, 71, 173, 76, 121, 131, 116,
  208, 214, 115, 43, 245, 1, 132, 125, 214, 139, 192, 224, 113, 36, 30, 2, 19, 188, 127, 193,
  61, 183, 171, 48, 76, 251, 209, 224, 138, 112, 74, 153, 245, 232, 71, 217, 63, 140, 60, 170,
  253, 222, 196, 107, 122, 13, 55, 157, 166, 154, 77, 17, 35, 70, 167, 23, 57, 193, 177, 164,
  87, 168, 199, 49, 49, 35, 210, 77, 47, 145, 146, 248, 150, 183, 198, 62, 234, 5, 169, 213,
  127, 6, 84, 122, 208, 206, 200,
]);

export const VK_JOINSPLIT_DEFAULT_GAMMA_G2 = new Uint8Array([
  25, 142, 147, 147, 146, 13, 72, 58, 114, 96, 191, 183, 49, 251, 93, 37, 241, 170, 73, 51, 53,
  169, 231, 18, 151, 228, 133, 183, 174, 243, 18, 194, 24, 0, 222, 239, 18, 31, 30, 118, 66,
  106, 0, 102, 94, 92, 68, 121, 103, 67, 34, 212, 247, 94, 218, 221, 70, 222, 189, 92, 217, 146,
  246, 237, 9, 6, 137, 208, 88, 95, 240, 117, 236, 158, 153, 173, 105, 12, 51, 149, 188, 75, 49,
  51, 112, 179, 142, 243, 85, 172, 218, 220, 209, 34, 151, 91, 18, 200, 94, 165, 219, 140, 109,
  235, 74, 171, 113, 128, 141, 203, 64, 143, 227, 209, 231, 105, 12, 67, 211, 123, 76, 230, 204,
  1, 102, 250, 125, 170,
]);

export const VK_JOINSPLIT_DEFAULT_DELTA_G2 = new Uint8Array([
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
    throw new RangeError(`${label} must be ${expectedBytes * 2} hex chars`);
  }
  const out = new Uint8Array(expectedBytes);
  for (let i = 0; i < expectedBytes; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function toBytes32(v: Uint8Array | string, label: string): Uint8Array {
  if (typeof v === 'string') {
    const decoded = base58Decode(v, 64);
    if (decoded.byteLength !== 32) throw new RangeError(`${label} must decode to 32 bytes`);
    return decoded;
  }
  if (!(v instanceof Uint8Array) || v.byteLength !== 32) {
    throw new RangeError(`${label} must be 32 bytes or base58 pubkey`);
  }
  return v;
}

function parseU64(v: bigint | number | string, label: string): bigint {
  let n: bigint;
  if (typeof v === 'bigint') {
    n = v;
  } else if (typeof v === 'number') {
    if (!Number.isSafeInteger(v) || v < 0) {
      throw new RangeError(`${label} must be a non-negative safe integer`);
    }
    n = BigInt(v);
  } else if (typeof v === 'string' && /^\d+$/.test(v)) {
    n = BigInt(v);
  } else {
    throw new RangeError(`${label} must be a non-negative u64`);
  }
  if (n < 0n || n > U64_MAX) throw new RangeError(`${label} out of u64 range`);
  return n;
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
    throw new RangeError('verifierDomain must be a string');
  }
  const bytes = UTF8_ENCODER.encode(domain);
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_VERIFIER_DOMAIN_BYTES) {
    throw new RangeError(`verifierDomain must be 1..=${MAX_VERIFIER_DOMAIN_BYTES} ASCII bytes`);
  }
  for (let i = 0; i < bytes.byteLength; i++) {
    const c = bytes[i]!;
    if (c < 0x21 || c > 0x7e) {
      throw new RangeError('verifierDomain must contain only printable non-whitespace ASCII');
    }
  }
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
  const programId = toBytes32(params.programId ?? AUDREN_PROGRAM_ID, 'programId');
  const poolId = params.poolId ?? 0;
  if (!Number.isInteger(poolId) || poolId < 0 || poolId > U32_MAX) {
    throw new RangeError('poolId must be u32');
  }
  const vkId = params.vkId ?? VK_ID_DEFAULT;
  if (vkId !== VK_ID_DEFAULT) {
    throw new RangeError('balance proof vkId must be 0');
  }
  const mint = toBytes32(params.mint, 'mint');
  const minThreshold = parseU64(params.minThreshold, 'minThreshold');
  const subThreshold = parseU64(params.subThreshold, 'subThreshold');
  if (minThreshold === 0n || subThreshold === 0n) {
    throw new RangeError('minThreshold and subThreshold must be >= 1');
  }
  if (
    !Number.isInteger(params.subCount) ||
    params.subCount < 1 ||
    params.subCount > MAX_BALANCE_PROOF_SUB_PROOFS
  ) {
    throw new RangeError(`subCount must be in 1..=${MAX_BALANCE_PROOF_SUB_PROOFS}`);
  }
  if (!Number.isInteger(params.subIndex) || params.subIndex < 0 || params.subIndex >= params.subCount) {
    throw new RangeError('subIndex must be in 0..subCount');
  }
  validateVerifierDomain(params.verifierDomain);
  const domainBytes = UTF8_ENCODER.encode(params.verifierDomain);
  const challenge =
    typeof params.challenge === 'string'
      ? parseHexExact(params.challenge, 32, 'challenge')
      : params.challenge;
  if (!(challenge instanceof Uint8Array) || challenge.byteLength !== 32) {
    throw new RangeError('challenge must be 32 bytes or 64-char hex');
  }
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
  minThreshold: bigint | number | string;
  verifierDomain: string;
  challenge: Uint8Array | string;
  /** Current Unix timestamp in seconds (`null` / `undefined` disables wall-clock expiry check). */
  nowUnix?: bigint | number | null;
  /** When `true`, proofs with `expiresAtUnix === 0` are rejected. */
  requireExpiry?: boolean;
  /** Maximum sub-proofs allowed (clamped to `1..=8`). */
  maxSubProofs?: number;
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
}

export interface BalanceProofRpcAccounts {
  rootsPda: string;
  nullifierPdas: Array<{ nullifier: Uint8Array; address: string }>;
  /** Ordered `[rootsPda, ...nullifierPdas.map(n => n.address)]` for 1-batch `getMultipleAccounts`. */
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
}

/**
 * Deterministically plan `1..=maxSubProofs` disjoint chunks of unspent same-mint `OwnedNote`s
 * covering `minThreshold` without requiring on-chain consolidation.
 *
 * Prefers epoch-settled notes (longest `GlobalRootHistory` validity window), then picks:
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
  for (const n of sameMintNotes) {
    if (n.spent || n.amount <= 0n) continue;
    if (!expectedMint) expectedMint = n.mint;
    else if (!bytesEqual(n.mint, expectedMint)) continue;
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
  keys: Pick<AudrenKeys, 'spendSk'>;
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

export interface BalanceProofWitnessInputSlot {
  spendSk: bigint;
  tweak: bigint;
  assetId: bigint;
  amount: bigint;
  blinding: bigint;
  isDummy: boolean;
  merklePath: MerklePath4Ary;
}

export interface BalanceProofWitnessOutputSlot {
  stealthOwner: bigint;
  assetId: bigint;
  amount: bigint;
  blinding: bigint;
}

export interface BalanceProofJoinSplitWitness {
  superRoot: bigint;
  txAssetId: bigint;
  publicAssetId: bigint;
  publicAmountOut: bigint;
  relayerFeeAmount: bigint;
  ctxHash: bigint;
  omitNf1: boolean;
  inputs: [BalanceProofWitnessInputSlot, BalanceProofWitnessInputSlot];
  outputs: [
    BalanceProofWitnessOutputSlot,
    BalanceProofWitnessOutputSlot,
    BalanceProofWitnessOutputSlot,
  ];
}

export interface PreparedThresholdSubWitness {
  subIndex: number;
  subThreshold: bigint;
  superRootHex: string;
  rootRingKind: number;
  rootRingIdx: number;
  ctxHashHex: string;
  witness: BalanceProofJoinSplitWitness;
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
    throw new RangeError('rootRingIdx must be u16');
  }
  if (ringKind === ROOT_RING_SLOT && ringIdx < SLOT_RING_LEN) return;
  if (ringKind === ROOT_RING_EPOCH && ringIdx < EPOCH_RING_LEN) return;
  throw new RangeError(`invalid rootRingKind=${ringKind} / rootRingIdx=${ringIdx}`);
}

/**
 * Prepare zero-WASM `JoinSplitWitness` payloads for every sub-proof in a Mode 3 holdings proof
 * bundle. Feed each `sub.witness` into `AudrenWasmProver.proveJoinsplit` or a Web Worker prover,
 * then pass the resulting proofs to `assembleThresholdBalanceProof`.
 */
export function buildThresholdBalanceWitnesses(
  params: BuildBalanceProofWitnessesParams,
): PreparedThresholdBalanceBundle {
  const programIdBytes = toBytes32(params.programId ?? AUDREN_PROGRAM_ID, 'programId');
  const poolId = params.poolId ?? 0;
  if (!Number.isInteger(poolId) || poolId < 0 || poolId > U32_MAX) {
    throw new RangeError('poolId must be u32');
  }
  const mintBytes = toBytes32(params.mint, 'mint');
  const minThreshold = parseU64(params.minThreshold, 'minThreshold');
  if (minThreshold === 0n) {
    throw new RangeError('minThreshold must be >= 1 (use 1n to prove hidden asset ownership)');
  }
  validateVerifierDomain(params.verifierDomain);
  const challengeBytes =
    typeof params.challenge === 'string'
      ? parseHexExact(params.challenge, 32, 'challenge')
      : params.challenge;
  if (!(challengeBytes instanceof Uint8Array) || challengeBytes.byteLength !== 32) {
    throw new RangeError('challenge must be 32 bytes or 64-char hex');
  }
  const expiresAtUnixBig = parseU64(params.expiresAtUnix ?? 0n, 'expiresAtUnix');
  if (expiresAtUnixBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new RangeError('expiresAtUnix must fit in safe integer');
  }
  const expiresAtUnix = Number(expiresAtUnixBig);
  const omitNf1 = params.omitNf1 ?? false;

  if (
    !Array.isArray(params.subInputs) ||
    params.subInputs.length === 0 ||
    params.subInputs.length > MAX_BALANCE_PROOF_SUB_PROOFS
  ) {
    throw new RangeError(`subInputs length must be in 1..=${MAX_BALANCE_PROOF_SUB_PROOFS}`);
  }

  const assetId = deriveAssetId(mintBytes);
  const subCount = params.subInputs.length;
  let sumSubThresholds = 0n;
  const subWitnesses: PreparedThresholdSubWitness[] = [];

  for (let idx = 0; idx < subCount; idx++) {
    const sub = params.subInputs[idx]!;
    if (
      sub.notes.length < 1 ||
      sub.notes.length > 2 ||
      sub.notes.length !== sub.merklePaths.length
    ) {
      throw new RangeError('each sub-proof requires 1 or 2 notes with matching merklePaths');
    }
    const subThreshold = parseU64(sub.subThreshold, `subInputs[${idx}].subThreshold`);
    if (subThreshold === 0n) {
      throw new RangeError('subThreshold must be >= 1');
    }
    validateRingBounds(sub.rootRingKind, sub.rootRingIdx);

    const superRootBytes =
      typeof sub.superRoot === 'bigint' ? frToBeBytes(sub.superRoot) : sub.superRoot;
    const superRootFr = frFromBeBytesStrict(superRootBytes);

    let totalIn = 0n;
    for (const n of sub.notes) {
      if (!bytesEqual(n.mint, mintBytes)) {
        throw new RangeError('sub-proof note mint mismatch');
      }
      if (n.poolId !== poolId) {
        throw new RangeError('sub-proof note poolId mismatch');
      }
      totalIn += n.amount;
    }
    if (totalIn < subThreshold) {
      throw new RangeError('sub-proof notes do not cover subThreshold');
    }
    const change = totalIn - subThreshold;
    if (change > U64_MAX) {
      throw new RangeError('sub-proof change exceeds u64::MAX');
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
    const ctxHashFr = frFromBeBytesStrict(ctxHashBytes);

    const makeReal = (n: OwnedNote, path: MerklePath4Ary): BalanceProofWitnessInputSlot => ({
      spendSk: params.keys.spendSk,
      tweak: frFromBeBytesStrict(n.tweak),
      assetId,
      amount: n.amount,
      blinding: frFromBeBytesStrict(n.blinding),
      isDummy: false,
      merklePath: path,
    });

    const in0 = makeReal(sub.notes[0]!, sub.merklePaths[0]!);
    const isSingle = sub.notes.length === 1;
    const in1: BalanceProofWitnessInputSlot = isSingle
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

    const witness: BalanceProofJoinSplitWitness = {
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
    throw new RangeError('sum of subThresholds is less than minThreshold');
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
  if (provedOutputs.length !== prepared.subWitnesses.length) {
    throw new RangeError('provedOutputs length must match prepared.subWitnesses length');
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

function computePublicInputHashBe32(
  superRoot: bigint,
  nf0: bigint,
  nf1: bigint,
  cm0: bigint,
  cm1: bigint,
  cm2: bigint,
  publicAssetId: bigint,
  publicAmountOut: bigint,
  relayerFeeAmount: bigint,
  ctxHash: bigint,
): Uint8Array {
  const packed = publicAmountOut + relayerFeeAmount * SHIFT64;
  const hA = poseidon5(DOMAIN_PUB_HASH_A, superRoot, nf0, nf1, cm0);
  const hB = poseidon5(DOMAIN_PUB_HASH_B, cm1, cm2, publicAssetId, packed);
  return frToBeBytes(poseidon4(DOMAIN_PUB_HASH_FINAL, hA, hB, ctxHash));
}

/**
 * Pure offline cryptographic verification of a Mode 3 `ThresholdBalanceProof`.
 *
 * Verifies schema, bindings, expiry, threshold sum, pairwise-distinct non-zero nullifiers,
 * canonical `Fr`/`Fq` bounds, G1/G2 curve + G2 prime-order subgroup checks, and every `192 B`
 * Groth16 pairing equation against `vk_id = 0` (`576 B` VK — zero WASM, zero 3.93 MB PK).
 *
 * **Important:** Always pair with `verifyThresholdBalanceProofOnChain` to confirm `GlobalRootHistory`
 * membership and live `NullifierPDA` non-existence (defeating spent-note replay).
 */
export function verifyThresholdBalanceProofCrypto(
  proof: ThresholdBalanceProof,
  expected: BalanceProofVerifyExpectation,
): VerifiedBalanceProofSummary {
  if (!proof || typeof proof !== 'object') {
    throw new Error('balance proof must be an object');
  }
  if (proof.schema !== BALANCE_PROOF_SCHEMA) {
    throw new Error(`unsupported balance proof schema: ${String(proof.schema)}`);
  }
  if (proof.vkId !== VK_ID_DEFAULT) {
    throw new Error(`unsupported vkId: ${String(proof.vkId)}`);
  }
  const expectedProgramBytes = toBytes32(expected.programId ?? AUDREN_PROGRAM_ID, 'expected.programId');
  const proofProgramBytes = toBytes32(proof.programId, 'proof.programId');
  if (!bytesEqual(proofProgramBytes, expectedProgramBytes)) {
    throw new Error('balance proof programId mismatch');
  }
  const expectedPoolId = expected.poolId ?? 0;
  if (proof.poolId !== expectedPoolId) {
    throw new Error('balance proof poolId mismatch');
  }
  const expectedMintBytes = toBytes32(expected.mint, 'expected.mint');
  const proofMintBytes = toBytes32(proof.mint, 'proof.mint');
  if (!bytesEqual(proofMintBytes, expectedMintBytes)) {
    throw new Error('balance proof mint mismatch');
  }
  validateVerifierDomain(proof.verifierDomain);
  if (proof.verifierDomain !== expected.verifierDomain) {
    throw new Error('balance proof verifierDomain mismatch');
  }
  const expectedChallenge =
    typeof expected.challenge === 'string'
      ? parseHexExact(expected.challenge, 32, 'expected.challenge')
      : expected.challenge;
  if (!(expectedChallenge instanceof Uint8Array) || expectedChallenge.byteLength !== 32) {
    throw new RangeError('expected.challenge must be 32 bytes or 64-char hex');
  }
  const proofChallenge = parseHexExact(proof.challengeHex, 32, 'proof.challengeHex');
  if (!bytesEqual(proofChallenge, expectedChallenge)) {
    throw new Error('balance proof challenge mismatch');
  }

  const expiresAtUnix = parseU64(proof.expiresAtUnix, 'proof.expiresAtUnix');
  if (expected.requireExpiry && expiresAtUnix === 0n) {
    throw new Error('balance proof expiresAtUnix is required by verifier');
  }
  if (expected.nowUnix !== undefined && expected.nowUnix !== null) {
    const nowUnix = parseU64(expected.nowUnix, 'expected.nowUnix');
    if (expiresAtUnix !== 0n && nowUnix > expiresAtUnix) {
      throw new Error('balance proof has expired');
    }
  }

  const expectedMinThreshold = parseU64(expected.minThreshold, 'expected.minThreshold');
  if (expectedMinThreshold === 0n) {
    throw new RangeError('expected.minThreshold must be >= 1');
  }
  const proofMinThreshold = parseU64(proof.minThreshold, 'proof.minThreshold');
  if (proofMinThreshold < expectedMinThreshold) {
    throw new Error('balance proof minThreshold is below verifier requirement');
  }

  const rawMax = expected.maxSubProofs ?? MAX_BALANCE_PROOF_SUB_PROOFS;
  const cap = Math.max(1, Math.min(MAX_BALANCE_PROOF_SUB_PROOFS, Math.floor(rawMax)));
  if (!Array.isArray(proof.proofs) || proof.proofs.length === 0 || proof.proofs.length > cap) {
    throw new Error(`balance proof sub-proof count must be in 1..=${cap}`);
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
      throw new Error(`proofs[${idx}] must be an object`);
    }
    const subThreshold = parseU64(sub.subThreshold, `proofs[${idx}].subThreshold`);
    if (subThreshold === 0n) {
      throw new Error(`proofs[${idx}].subThreshold must be >= 1`);
    }
    validateRingBounds(sub.rootRingKind, sub.rootRingIdx);

    const superRootBytes = parseHexExact(sub.superRootHex, 32, `proofs[${idx}].superRootHex`);
    const superRoot = frFromBeBytesStrict(superRootBytes);

    if (!Array.isArray(sub.nullifiersHex) || sub.nullifiersHex.length !== 2) {
      throw new Error(`proofs[${idx}].nullifiersHex must have 2 entries`);
    }
    const nf0Bytes = parseHexExact(sub.nullifiersHex[0], 32, `proofs[${idx}].nullifiersHex[0]`);
    if (isAllZero32(nf0Bytes)) {
      throw new Error(`proofs[${idx}].nullifiersHex[0] must be non-zero`);
    }
    const nf0 = frFromBeBytesStrict(nf0Bytes);
    const nf0Key = toHex(nf0Bytes);
    if (seenNullifiers.has(nf0Key)) {
      throw new Error('duplicate nullifier across balance proof');
    }
    seenNullifiers.add(nf0Key);
    uniqueNullifiers.push(nf0Bytes);

    const nf1Bytes = parseHexExact(sub.nullifiersHex[1], 32, `proofs[${idx}].nullifiersHex[1]`);
    let nf1 = 0n;
    if (!isAllZero32(nf1Bytes)) {
      nf1 = frFromBeBytesStrict(nf1Bytes);
      const nf1Key = toHex(nf1Bytes);
      if (seenNullifiers.has(nf1Key)) {
        throw new Error('duplicate nullifier across balance proof');
      }
      seenNullifiers.add(nf1Key);
      uniqueNullifiers.push(nf1Bytes);
    }

    if (!Array.isArray(sub.outCommitmentsHex) || sub.outCommitmentsHex.length !== 3) {
      throw new Error(`proofs[${idx}].outCommitmentsHex must have 3 entries`);
    }
    const cm0 = frFromBeBytesStrict(
      parseHexExact(sub.outCommitmentsHex[0], 32, `proofs[${idx}].outCommitmentsHex[0]`),
    );
    const cm1 = frFromBeBytesStrict(
      parseHexExact(sub.outCommitmentsHex[1], 32, `proofs[${idx}].outCommitmentsHex[1]`),
    );
    const cm2 = frFromBeBytesStrict(
      parseHexExact(sub.outCommitmentsHex[2], 32, `proofs[${idx}].outCommitmentsHex[2]`),
    );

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
    const pubHashBe32 = computePublicInputHashBe32(
      superRoot,
      nf0,
      nf1,
      cm0,
      cm1,
      cm2,
      publicAssetId,
      subThreshold,
      0n,
      ctxHash,
    );
    const proof192 = parseHexExact(sub.proofHex, GROTH16_PROOF_LEN, `proofs[${idx}].proofHex`);
    if (!verifyGroth16Proof192(proof192, pubHashBe32)) {
      throw new Error(`proofs[${idx}] Groth16 pairing verification failed`);
    }

    sumSubThresholds += subThreshold;
    superRoots.push({
      rootRingKind: sub.rootRingKind,
      rootRingIdx: sub.rootRingIdx,
      superRoot: superRootBytes,
    });
  }

  if (sumSubThresholds < proofMinThreshold || sumSubThresholds < expectedMinThreshold) {
    throw new Error('sum of subThresholds does not satisfy minThreshold');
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
 */
export function getBalanceProofRpcAccounts(proof: ThresholdBalanceProof): BalanceProofRpcAccounts {
  if (!proof || proof.schema !== BALANCE_PROOF_SCHEMA) {
    throw new Error('unsupported balance proof schema');
  }
  if (!Array.isArray(proof.proofs) || proof.proofs.length === 0 || proof.proofs.length > MAX_BALANCE_PROOF_SUB_PROOFS) {
    throw new Error('invalid sub-proof count');
  }
  const programIdBytes = toBytes32(proof.programId, 'proof.programId');
  const programIdB58 = base58Encode(programIdBytes);
  const rootsPda = deriveRootsPdaSync(proof.poolId, programIdB58).address;

  const seen = new Set<string>();
  const nullifierPdas: Array<{ nullifier: Uint8Array; address: string }> = [];
  for (let i = 0; i < proof.proofs.length; i++) {
    const sub = proof.proofs[i]!;
    for (let slot = 0; slot < 2; slot++) {
      const nf = parseHexExact(sub.nullifiersHex[slot]!, 32, `proofs[${i}].nullifiersHex[${slot}]`);
      if (isAllZero32(nf)) {
        if (slot === 0) throw new Error(`proofs[${i}].nullifiersHex[0] must be non-zero`);
        continue;
      }
      const key = toHex(nf);
      if (seen.has(key)) {
        throw new Error('duplicate nullifier across balance proof');
      }
      seen.add(key);
      const address = deriveNullifierPdaSync(proof.poolId, nf, programIdB58).address;
      nullifierPdas.push({ nullifier: nf, address });
    }
  }
  return {
    rootsPda,
    nullifierPdas,
    allAddresses: [rootsPda, ...nullifierPdas.map((n) => n.address)],
  };
}

export interface VerifyBalanceProofOnChainOptions {
  /** Ordinary Solana JSON-RPC URL (`getMultipleAccounts` called in 1 batch). */
  rpcUrl?: string;
  /**
   * Optional custom `getMultipleAccounts` fetcher (e.g. proxy endpoint `/api/rpc/accounts`).
   *
   * **Owner filtering contract (CRITICAL):** On Solana, a spent `NullifierPDA` is allocated with
   * `space = 0` (`owner === programId`, `data.byteLength === 0`), whereas a 1-lamport dust-griefed
   * unspent `NullifierPDA` has `owner === SystemProgram` and `data.byteLength === 0`. Custom
   * fetchers MUST filter by `acc.owner === expectedProgramId` and return:
   *   - `new Uint8Array(0)` (non-null) for a 0-byte program-owned spent `NullifierPDA`,
   *   - `null` for missing accounts or non-program-owned accounts (e.g. SystemProgram dust).
   */
  fetchMultipleAccounts?: (
    addresses: readonly string[],
    commitment: 'confirmed' | 'finalized',
  ) => Promise<Array<Uint8Array | null>>;
  /** Optional pre-fetched `GlobalRootHistory` account bytes (skips RPC when paired with `nullifierAccountExists`). */
  rootHistoryAccountData?: Uint8Array;
  /** Optional pre-fetched `NullifierPDA` existence flags matching `getBalanceProofRpcAccounts(proof).nullifierPdas`. */
  nullifierAccountExists?: readonly boolean[];
  /** Commitment level when fetching via RPC (default `'confirmed'`). */
  commitment?: 'confirmed' | 'finalized';
  /** Optional maximum slot age (`latestSlot - entrySlot <= maxRootAgeSlots`). */
  maxRootAgeSlots?: bigint | number;
  /** Optional custom `fetch` implementation for RPC requests. */
  fetchImpl?: typeof fetch;
}

function decodeBase64Std(b64: string): Uint8Array {
  const normalized = b64.replace(/\+/g, '-').replace(/\//g, '_');
  return base64urlDecodeNoPad(normalized);
}

async function defaultFetchMultipleAccounts(
  rpcUrl: string,
  addresses: readonly string[],
  expectedOwnerB58: string,
  commitment: 'confirmed' | 'finalized',
  fetchImpl?: typeof fetch,
): Promise<Array<Uint8Array | null>> {
  const fn = fetchImpl ?? globalThis.fetch;
  if (typeof fn !== 'function') {
    throw new Error('fetch is not available in this runtime');
  }
  const resp = await fn(rpcUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'getMultipleAccounts',
      params: [addresses, { encoding: 'base64', commitment }],
    }),
  });
  if (!resp.ok) {
    throw new Error(`Solana RPC getMultipleAccounts failed with HTTP ${resp.status}`);
  }
  const json = (await resp.json()) as {
    error?: { message?: string };
    result?: { value?: Array<{ owner?: string; data?: [string, string] } | null> };
  };
  if (json.error) {
    throw new Error(`Solana RPC error: ${json.error.message ?? JSON.stringify(json.error)}`);
  }
  const values = json.result?.value;
  if (!Array.isArray(values) || values.length !== addresses.length) {
    throw new Error('Solana RPC getMultipleAccounts returned unexpected account count');
  }
  return values.map((acc) => {
    if (!acc) return null;
    if (!Array.isArray(acc.data) || typeof acc.data[0] !== 'string') {
      throw new Error('Solana RPC getMultipleAccounts returned malformed account data');
    }
    // Filter strictly by on-chain account owner:
    // - Spent NullifierPDAs have `owner === programId` and `space = 0` (`data: ["", "base64"]`),
    //   so returning `new Uint8Array(0)` (non-null) marks them spent.
    // - 1-lamport SystemProgram dust on an unspent NullifierPDA has `owner === SystemProgram`
    //   and returns `null` (defeats dust griefing).
    // - Spoofed GlobalRootHistory accounts owned by another program return `null`.
    if (acc.owner !== expectedOwnerB58) {
      return null;
    }
    return decodeBase64Std(acc.data[0]);
  });
}

/**
 * Full live solvency verification of a Mode 3 `ThresholdBalanceProof` against Solana:
 *
 * 1. Runs full offline `verifyThresholdBalanceProofCrypto` first (fail-fast before any RPC).
 * 2. Fetches `[GlobalRootHistory, ...unique NullifierPDAs]` in ONE `getMultipleAccounts` batch
 *    (or validates caller-supplied pre-fetched account data).
 * 3. Verifies every sub-proof's `superRoot` exists at its ring index in on-chain `GlobalRootHistory`
 *    (enforcing optional `maxRootAgeSlots`) AND every `NullifierPDA` is `null` (currently unspent).
 */
export async function verifyThresholdBalanceProofOnChain(
  proof: ThresholdBalanceProof,
  expected: BalanceProofVerifyExpectation,
  options: VerifyBalanceProofOnChainOptions,
): Promise<VerifiedBalanceProofSummary> {
  const summary = verifyThresholdBalanceProofCrypto(proof, expected);

  let rootHistoryBytes: Uint8Array;
  let nfExists: readonly boolean[];

  if (options.rootHistoryAccountData && options.nullifierAccountExists) {
    rootHistoryBytes = options.rootHistoryAccountData;
    nfExists = options.nullifierAccountExists;
  } else {
    const rpcAccs = getBalanceProofRpcAccounts(proof);
    const commitment = options.commitment ?? 'confirmed';
    let accounts: Array<Uint8Array | null>;
    if (options.fetchMultipleAccounts) {
      accounts = await options.fetchMultipleAccounts(rpcAccs.allAddresses, commitment);
    } else if (options.rpcUrl) {
      accounts = await defaultFetchMultipleAccounts(
        options.rpcUrl,
        rpcAccs.allAddresses,
        summary.programId,
        commitment,
        options.fetchImpl,
      );
    } else {
      throw new RangeError(
        'verifyThresholdBalanceProofOnChain requires rpcUrl, fetchMultipleAccounts, or pre-fetched rootHistoryAccountData + nullifierAccountExists',
      );
    }
    if (accounts.length !== rpcAccs.allAddresses.length) {
      throw new Error('getMultipleAccounts returned mismatched length');
    }
    if (!accounts[0]) {
      throw new Error('GlobalRootHistory account not found on-chain');
    }
    rootHistoryBytes = accounts[0];
    // On-chain spent NullifierPDAs are 0-byte accounts owned by `programId`, so any non-null
    // program-owned account (including 0-byte `new Uint8Array(0)`) proves the note is spent.
    // SystemProgram-owned 1-lamport dust accounts are filtered to `null` by owner check above.
    nfExists = accounts.slice(1).map((acc) => acc !== null);
  }

  if (nfExists.length !== summary.uniqueNullifiers.length) {
    throw new Error('nullifierAccountExists length mismatch');
  }

  const rh = decodeGlobalRootHistory(rootHistoryBytes);
  if (rh.poolId !== summary.poolId) {
    throw new Error('GlobalRootHistory poolId mismatch');
  }

  const maxAge =
    options.maxRootAgeSlots !== undefined
      ? parseU64(options.maxRootAgeSlots, 'maxRootAgeSlots')
      : null;

  for (const sr of summary.superRoots) {
    let entry: { superRoot: Uint8Array; slot: bigint } | undefined;
    if (sr.rootRingKind === ROOT_RING_SLOT && sr.rootRingIdx < rh.slotCount) {
      entry = rh.slotRing[sr.rootRingIdx];
    } else if (sr.rootRingKind === ROOT_RING_EPOCH && sr.rootRingIdx < rh.epochCount) {
      entry = rh.epochRing[sr.rootRingIdx];
    }
    if (!entry || isAllZero32(entry.superRoot) || !bytesEqual(entry.superRoot, sr.superRoot)) {
      throw new Error('superRoot not found at ring index in on-chain GlobalRootHistory');
    }
    if (maxAge !== null) {
      const age = rh.latestSlot > entry.slot ? rh.latestSlot - entry.slot : 0n;
      if (age > maxAge) {
        throw new Error('superRoot exceeds maxRootAgeSlots');
      }
    }
  }

  if (nfExists.some(Boolean)) {
    throw new Error('one or more backing notes are already spent on-chain');
  }

  return summary;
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
  const s = str.replace(/=+$/, '');
  if (s.length % 4 === 1) throw new RangeError('invalid base64url length');
  const out = new Uint8Array(Math.floor((s.length * 3) / 4));
  let oi = 0;
  let i = 0;
  for (; i + 4 <= s.length; i += 4) {
    const v0 = b64urlVal(s.charCodeAt(i));
    const v1 = b64urlVal(s.charCodeAt(i + 1));
    const v2 = b64urlVal(s.charCodeAt(i + 2));
    const v3 = b64urlVal(s.charCodeAt(i + 3));
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) throw new RangeError('invalid base64url char');
    const n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[oi++] = (n >>> 16) & 0xff;
    out[oi++] = (n >>> 8) & 0xff;
    out[oi++] = n & 0xff;
  }
  const rem = s.length - i;
  if (rem === 2) {
    const v0 = b64urlVal(s.charCodeAt(i));
    const v1 = b64urlVal(s.charCodeAt(i + 1));
    if (v0 < 0 || v1 < 0) throw new RangeError('invalid base64url char');
    if ((v1 & 0x0f) !== 0) throw new RangeError('non-canonical base64url padding bits');
    out[oi++] = (v0 << 2) | (v1 >>> 4);
  } else if (rem === 3) {
    const v0 = b64urlVal(s.charCodeAt(i));
    const v1 = b64urlVal(s.charCodeAt(i + 1));
    const v2 = b64urlVal(s.charCodeAt(i + 2));
    if (v0 < 0 || v1 < 0 || v2 < 0) throw new RangeError('invalid base64url char');
    if ((v2 & 0x03) !== 0) throw new RangeError('non-canonical base64url padding bits');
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
  const bytes = UTF8_ENCODER.encode(JSON.stringify(proof));
  const encoded = base64urlEncodeNoPad(bytes);
  if (encoded.length > MAX_BALANCE_PROOF_HEADER_BYTES) {
    throw new RangeError(`encoded balance proof header exceeds ${MAX_BALANCE_PROOF_HEADER_BYTES} B`);
  }
  return encoded;
}

/**
 * Decode a compact URL-safe base64 JSON `X-Audren-Holdings-Proof` HTTP header (`<= 16 KiB`).
 */
export function decodeBalanceProofHeader(header: string): ThresholdBalanceProof {
  if (typeof header !== 'string') {
    throw new RangeError('balance proof header must be a string');
  }
  const trimmed = header.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_BALANCE_PROOF_HEADER_BYTES) {
    throw new RangeError(`balance proof header empty or exceeds ${MAX_BALANCE_PROOF_HEADER_BYTES} B`);
  }
  const jsonText = UTF8_DECODER.decode(base64urlDecodeNoPad(trimmed));
  const parsed = JSON.parse(jsonText) as ThresholdBalanceProof;
  if (!parsed || typeof parsed !== 'object' || parsed.schema !== BALANCE_PROOF_SCHEMA) {
    throw new RangeError('invalid balance proof JSON payload');
  }
  return parsed;
}
