/**
 * Zero-Dependency Solana Transaction v1 (`0x81`, SIMD-0385 / SIMD-0742 `8,192 B` / `12,288 B`),
 * Transaction v2 (`0x82`, SIMD-0759 Typed Transaction Signers: Ed25519 `0x00` + FIPS 204 ML-DSA-44 `0x01`),
 * Legacy Compiler, Dynamic Proof Chunk Planner, System/ATA/ComputeBudget Builders, and JSON-RPC Client.
 *
 * Works identically in browsers, Cloudflare Workers, and Node 22+.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import {
  ASSET_KIND,
  ASSET_VAULT_SIZE,
  ASSOCIATED_TOKEN_PROGRAM_ID,
  COMPUTE_BUDGET_PROGRAM_ID,
  DEFAULT_PROGRAM_ID,
  MAGIC,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  WSOL_MINT,
} from "./constants.js";
import {
  HTTP_MAX_JSON_BYTES,
  HttpBoundsError,
  decodeUtf8,
  fetchBounded,
  parseBoundedJson,
  sanitizeRemoteText,
} from "./http.js";
import {
  assetVaultPda,
  associatedTokenAddress,
  base58Decode,
  base58Encode,
  bytesEqual,
  concatBytes,
  createProgramAddress,
  findProgramAddress,
  isFeePayerSignature,
  isPubkeyString,
  pubkeyBytes,
  sha256Slices,
  u16le,
  u32le,
  u64le,
  utf8,
  type AssetRef,
} from "./pda.js";
import {
  deriveMetaplexMetadataPda,
  lookupWellKnownToken,
  parseMetaplexMetadataAccount,
  parseMintAccountData,
  resolveTokenLabel,
  shortMintLabel,
  type ParsedMintInfo,
  type TokenDescriptor,
} from "./tokens.js";
import { parseAssetVault, type ParsedAssetVault } from "./trees.js";
import { describeTransactionError } from "./tx-error.js";

export const SOLANA_TX_V1_PREFIX = 0x81;
export const SOLANA_TX_V2_PREFIX = 0x82; // SIMD-0759 Typed Transaction Signers (VersionByte = 130)
export const SOLANA_TX_V1_MAX_SIZE = 4_096;
export const SOLANA_TX_SIZE_SIMD_0742 = 8_192; // Planned SIMD-0742 (merged, pending activation)
export const SOLANA_TX_SIZE_12KB = 12_288; // Hypothetical 12 kB ceiling (not an accepted SIMD)
export const SOLANA_TX_V1_MAX_ACCOUNTS = 64;
export const SOLANA_TX_MAX_ACCOUNTS_SIMD_0743 = 128; // SIMD-0743 (merged Nov 30, 2026)
export const SOLANA_TX_V1_MAX_SIGNATURES = 12;
export const SOLANA_TX_V1_DEFAULT_LOADED_ACCOUNTS_DATA_SIZE = 64 * 1024 * 1024;

export const TYPED_SIGNER_SCHEME = {
  ED25519: 0x00,
  ML_DSA_44: 0x01,
} as const;
export type TypedSignerScheme = (typeof TYPED_SIGNER_SCHEME)[keyof typeof TYPED_SIGNER_SCHEME];

export const ED25519_TYPED_SIG_LEN = 1 + 64; // 65 B
export const ML_DSA_44_PK_LEN = 1_312;
export const ML_DSA_44_SIG_LEN = 2_420;
export const ML_DSA_44_TYPED_SIG_LEN = 1 + 1 + ML_DSA_44_PK_LEN + ML_DSA_44_SIG_LEN; // 3,734 B
const SIMD_0759_TYPED_SIGNER_SEED = "typed-signer";
const SIMD_0759_ML_DSA_44_DERIVE_PREFIX = "solana-ml-dsa-44-key-derive-v1";

const CONFIG_MASK_PRIORITY_FEE = 0b11;
const CONFIG_MASK_COMPUTE_UNIT_LIMIT = 0b100;
const CONFIG_MASK_LOADED_ACCOUNTS_DATA_SIZE = 0b1000;
const CONFIG_MASK_HEAP_SIZE = 0b10000;
const CONFIG_MASK_KNOWN =
  CONFIG_MASK_PRIORITY_FEE | CONFIG_MASK_COMPUTE_UNIT_LIMIT | CONFIG_MASK_LOADED_ACCOUNTS_DATA_SIZE | CONFIG_MASK_HEAP_SIZE;

export interface AccountMeta {
  pubkey: string;
  isSigner: boolean;
  isWritable: boolean;
}

export interface SolanaInstruction {
  programId: string;
  keys: AccountMeta[];
  data: Uint8Array;
}

export interface V1TransactionConfig {
  computeUnitLimit: number;
  loadedAccountsDataSizeLimit?: number;
  priorityFeeLamports?: bigint;
  heapSize?: number;
}

export interface CompiledV1Message {
  messageBytes: Uint8Array;
  numRequiredSignatures: number;
  signerPubkeys: string[];
}

export interface CompiledLegacyMessage {
  messageBytes: Uint8Array;
  numRequiredSignatures: number;
  signerPubkeys: string[];
}

export interface Ed25519Signer {
  readonly publicKey: string;
  readonly publicKeyBytes: Uint8Array;
  sign(message: Uint8Array): Uint8Array;
}

/**
 * SIMD-0759 Typed Transaction Signer (`0x00` Ed25519 or `0x01` FIPS 204 ML-DSA-44).
 * For `ML-DSA-44`, `publicKey` is the off-curve System Program PDA `["typed-signer", 0x01, sha256(pk), bump]`
 * and `sign(msg)` passes `publicKeyBytes` as the FIPS 204 `ctx` signing context.
 */
export interface TypedSigner extends Ed25519Signer {
  readonly scheme: TypedSignerScheme;
  readonly bump: number;
  readonly schemePublicKeyBytes: Uint8Array;
  readonly typedSignatureLength: number;
  signTyped(message: Uint8Array): Uint8Array;
}

export type AnySolanaSigner = Ed25519Signer | TypedSigner;

export function isTypedSigner(signer: AnySolanaSigner): signer is TypedSigner {
  return "scheme" in signer && typeof (signer as TypedSigner).signTyped === "function";
}

export function typedSignatureLengthForScheme(scheme: TypedSignerScheme): number {
  return scheme === TYPED_SIGNER_SCHEME.ML_DSA_44 ? ML_DSA_44_TYPED_SIG_LEN : ED25519_TYPED_SIG_LEN;
}

/**
 * SIMD-0759 §Key derivation: `xi = sha256("solana-ml-dsa-44-key-derive-v1" || seed32)` -> `ML-DSA.KeyGen_internal(xi)`.
 */
export function deriveMlDsa44KeypairFromSeed(seed32: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array } {
  if (seed32.length !== 32) {
    throw new RangeError(`Expected 32-byte ML-DSA-44 seed, got ${seed32.length}`);
  }
  const xi = sha256Slices(utf8(SIMD_0759_ML_DSA_44_DERIVE_PREFIX), seed32);
  return ml_dsa44.keygen(xi);
}

/**
 * SIMD-0759 §Typed signer addresses:
 * - Scheme `0x00` (Ed25519): raw 32-byte public key (`bump = 0`).
 * - Scheme `0x01` (ML-DSA-44): canonical off-curve System Program PDA
 *   `sha256("typed-signer" || scheme || sha256(public_key) || bump || SYSTEM_PROGRAM_ID || "ProgramDerivedAddress")`.
 */
export function deriveTypedSignerAddress(
  scheme: TypedSignerScheme,
  schemePublicKeyBytes: Uint8Array,
): { address: string; addressBytes: Uint8Array; bump: number } {
  if (scheme === TYPED_SIGNER_SCHEME.ED25519) {
    if (schemePublicKeyBytes.length !== 32) {
      throw new RangeError(`Expected 32-byte Ed25519 public key, got ${schemePublicKeyBytes.length}`);
    }
    return {
      address: base58Encode(schemePublicKeyBytes),
      addressBytes: schemePublicKeyBytes.slice(),
      bump: 0,
    };
  }
  if (scheme === TYPED_SIGNER_SCHEME.ML_DSA_44) {
    if (schemePublicKeyBytes.length !== ML_DSA_44_PK_LEN) {
      throw new RangeError(`Expected ${ML_DSA_44_PK_LEN}-byte ML-DSA-44 public key, got ${schemePublicKeyBytes.length}`);
    }
    const pkHash = sha256Slices(schemePublicKeyBytes);
    const pda = findProgramAddress(
      [utf8(SIMD_0759_TYPED_SIGNER_SEED), new Uint8Array([scheme]), pkHash],
      SYSTEM_PROGRAM_ID,
    );
    return { address: pda.address, addressBytes: pda.bytes, bump: pda.bump };
  }
  throw new RangeError(`Unsupported SIMD-0759 signature scheme 0x${Number(scheme).toString(16)}`);
}

/** Create a SIMD-0759 FIPS 204 ML-DSA-44 (`0x01`) typed signer from a 32-byte seed. */
export function createMlDsa44Signer(seed32: Uint8Array): TypedSigner {
  const { publicKey: pk, secretKey: sk } = deriveMlDsa44KeypairFromSeed(seed32);
  const { address, addressBytes, bump } = deriveTypedSignerAddress(TYPED_SIGNER_SCHEME.ML_DSA_44, pk);
  return {
    scheme: TYPED_SIGNER_SCHEME.ML_DSA_44,
    publicKey: address,
    publicKeyBytes: addressBytes,
    bump,
    schemePublicKeyBytes: pk,
    typedSignatureLength: ML_DSA_44_TYPED_SIG_LEN,
    sign(message: Uint8Array): Uint8Array {
      return ml_dsa44.sign(message, sk, { context: addressBytes });
    },
    signTyped(message: Uint8Array): Uint8Array {
      const sig = ml_dsa44.sign(message, sk, { context: addressBytes });
      return concatBytes(new Uint8Array([TYPED_SIGNER_SCHEME.ML_DSA_44, bump]), pk, sig);
    },
  };
}

export function generateMlDsa44Signer(): { signer: TypedSigner; seed32: Uint8Array } {
  const seed32 = crypto.getRandomValues(new Uint8Array(32));
  return { signer: createMlDsa44Signer(seed32), seed32 };
}

/** Lift an `Ed25519Signer` (or pass through an existing `TypedSigner`) into a SIMD-0759 `TypedSigner`. */
export function asTypedSigner(signer: AnySolanaSigner): TypedSigner {
  if (isTypedSigner(signer)) return signer;
  return {
    scheme: TYPED_SIGNER_SCHEME.ED25519,
    publicKey: signer.publicKey,
    publicKeyBytes: signer.publicKeyBytes,
    bump: 0,
    schemePublicKeyBytes: signer.publicKeyBytes,
    typedSignatureLength: ED25519_TYPED_SIG_LEN,
    sign: (m) => signer.sign(m),
    signTyped: (m) => concatBytes(new Uint8Array([TYPED_SIGNER_SCHEME.ED25519]), signer.sign(m)),
  };
}

/**
 * Verify a single SIMD-0759 typed signature against `signerAddressBytes` and `messageBytes`.
 * Accepts any bump yielding an off-curve PDA matching `signerAddressBytes` per SIMD-0759.
 */
export function verifyTypedSignature(
  signerAddressBytes: Uint8Array,
  messageBytes: Uint8Array,
  typedSigBytes: Uint8Array,
): { ok: boolean; scheme: number; rawSignature?: Uint8Array } {
  if (signerAddressBytes.length !== 32 || typedSigBytes.length < 1) {
    return { ok: false, scheme: -1 };
  }
  const scheme = typedSigBytes[0];
  if (scheme === TYPED_SIGNER_SCHEME.ED25519) {
    if (typedSigBytes.length !== ED25519_TYPED_SIG_LEN) return { ok: false, scheme };
    const sig = typedSigBytes.subarray(1, 65);
    // Strict rules, as Solana applies them: an address of small order has signatures anybody can write.
    return { ok: ed25519.verify(sig, messageBytes, signerAddressBytes, { zip215: false }), scheme, rawSignature: sig };
  }
  if (scheme === TYPED_SIGNER_SCHEME.ML_DSA_44) {
    if (typedSigBytes.length !== ML_DSA_44_TYPED_SIG_LEN) return { ok: false, scheme };
    const bump = typedSigBytes[1];
    const pk = typedSigBytes.subarray(2, 2 + ML_DSA_44_PK_LEN);
    const sig = typedSigBytes.subarray(2 + ML_DSA_44_PK_LEN, ML_DSA_44_TYPED_SIG_LEN);
    const pkHash = sha256Slices(pk);
    const derived = createProgramAddress(
      [utf8(SIMD_0759_TYPED_SIGNER_SEED), new Uint8Array([scheme]), pkHash, new Uint8Array([bump])],
      SYSTEM_PROGRAM_ID,
    );
    if (!derived || !bytesEqual(derived, signerAddressBytes)) {
      return { ok: false, scheme };
    }
    const ok = ml_dsa44.verify(sig, messageBytes, pk, { context: signerAddressBytes });
    return { ok, scheme, rawSignature: sig };
  }
  return { ok: false, scheme };
}

function encodeShortVec(len: number): Uint8Array {
  const out: number[] = [];
  let rem = len >>> 0;
  for (;;) {
    let elem = rem & 0x7f;
    rem >>>= 7;
    if (rem === 0) {
      out.push(elem);
      return new Uint8Array(out);
    }
    elem |= 0x80;
    out.push(elem);
  }
}

export function createEd25519Signer(secretKey32Or64: Uint8Array): Ed25519Signer {
  if (secretKey32Or64.length !== 32 && secretKey32Or64.length !== 64) {
    throw new RangeError(`Expected 32-byte seed or 64-byte Solana keypair, got ${secretKey32Or64.length}`);
  }
  const seed = secretKey32Or64.slice(0, 32);
  const pub = ed25519.getPublicKey(seed);
  if (secretKey32Or64.length === 64) {
    for (let i = 0; i < 32; i++) {
      if (pub[i] !== secretKey32Or64[32 + i]) {
        throw new Error("Keypair public key bytes do not match Ed25519 secret seed");
      }
    }
  }
  const publicKey = base58Encode(pub);
  return {
    publicKey,
    publicKeyBytes: pub,
    sign(message: Uint8Array): Uint8Array {
      return ed25519.sign(message, seed);
    },
  };
}

export function generateEd25519Signer(): { signer: Ed25519Signer; secretKey64: Uint8Array } {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const signer = createEd25519Signer(seed);
  const secretKey64 = concatBytes(seed, signer.publicKeyBytes);
  return { signer, secretKey64 };
}

function collectOrderedAccounts(
  feePayer: string,
  instructions: SolanaInstruction[],
): {
  metas: Array<{ pubkey: Uint8Array; b58: string; isSigner: boolean; isWritable: boolean }>;
  numRequiredSignatures: number;
  numReadonlySigned: number;
  numReadonlyUnsigned: number;
  indexByB58: Map<string, number>;
} {
  const map = new Map<string, { pubkey: Uint8Array; b58: string; isSigner: boolean; isWritable: boolean }>();
  const add = (pk: string, isSigner: boolean, isWritable: boolean) => {
    const prev = map.get(pk);
    if (!prev) {
      map.set(pk, { pubkey: pubkeyBytes(pk), b58: pk, isSigner, isWritable });
    } else {
      prev.isSigner = prev.isSigner || isSigner;
      prev.isWritable = prev.isWritable || isWritable;
    }
  };
  add(feePayer, true, true);
  for (const ix of instructions) {
    for (const k of ix.keys) add(k.pubkey, k.isSigner, k.isWritable);
    add(ix.programId, false, false);
  }
  const cmp32 = (a: Uint8Array, b: Uint8Array): number => {
    for (let i = 0; i < 32; i++) {
      if (a[i] !== b[i]) return a[i] - b[i];
    }
    return 0;
  };
  const metas = Array.from(map.values()).sort((a, b) => {
    const aFee = a.b58 === feePayer ? 0 : 1;
    const bFee = b.b58 === feePayer ? 0 : 1;
    if (aFee !== bFee) return aFee - bFee;
    const rank = (m: { isSigner: boolean; isWritable: boolean }) => (m.isSigner ? 0 : 2) + (m.isWritable ? 0 : 1);
    const diff = rank(a) - rank(b);
    return diff !== 0 ? diff : cmp32(a.pubkey, b.pubkey);
  });
  const numRequiredSignatures = metas.filter((m) => m.isSigner).length;
  const numReadonlySigned = metas.filter((m) => m.isSigner && !m.isWritable).length;
  const numReadonlyUnsigned = metas.filter((m) => !m.isSigner && !m.isWritable).length;
  const indexByB58 = new Map<string, number>();
  metas.forEach((m, i) => indexByB58.set(m.b58, i));
  return { metas, numRequiredSignatures, numReadonlySigned, numReadonlyUnsigned, indexByB58 };
}

/**
 * Compile instructions + inline `V1TransactionConfig` into a Solana Transaction v1 (`0x81`, `<= 4,096 B`) message.
 */
export function compileV1Message(params: {
  feePayer: string;
  recentBlockhash: string;
  instructions: SolanaInstruction[];
  config: V1TransactionConfig;
  maxWireSize?: number;
  maxAccountLocks?: number;
}): CompiledV1Message {
  const maxWireSize = params.maxWireSize ?? SOLANA_TX_V1_MAX_SIZE;
  const maxAccounts = params.maxAccountLocks ?? (maxWireSize > SOLANA_TX_V1_MAX_SIZE ? SOLANA_TX_MAX_ACCOUNTS_SIMD_0743 : SOLANA_TX_V1_MAX_ACCOUNTS);
  const blockhash = pubkeyBytes(params.recentBlockhash);
  if (params.instructions.length === 0 || params.instructions.length > 64) {
    throw new RangeError(`V1 instruction count must be 1..=64, got ${params.instructions.length}`);
  }
  const { metas, numRequiredSignatures, numReadonlySigned, numReadonlyUnsigned, indexByB58 } =
    collectOrderedAccounts(params.feePayer, params.instructions);
  if (metas.length > maxAccounts) throw new Error(`V1 address count ${metas.length} exceeds ${maxAccounts}`);
  if (numRequiredSignatures > SOLANA_TX_V1_MAX_SIGNATURES) {
    throw new RangeError(`V1 required signatures ${numRequiredSignatures} exceeds ${SOLANA_TX_V1_MAX_SIGNATURES}`);
  }

  let configMask = 0;
  const configValues: Uint8Array[] = [];
  if (params.config.priorityFeeLamports !== undefined && params.config.priorityFeeLamports > 0n) {
    configMask |= CONFIG_MASK_PRIORITY_FEE;
    configValues.push(u64le(params.config.priorityFeeLamports));
  }
  if (!Number.isInteger(params.config.computeUnitLimit) || params.config.computeUnitLimit < 1 || params.config.computeUnitLimit > 1_400_000) {
    throw new RangeError(`Invalid computeUnitLimit: ${params.config.computeUnitLimit}`);
  }
  configMask |= CONFIG_MASK_COMPUTE_UNIT_LIMIT;
  configValues.push(u32le(params.config.computeUnitLimit));

  const loaded = params.config.loadedAccountsDataSizeLimit ?? SOLANA_TX_V1_DEFAULT_LOADED_ACCOUNTS_DATA_SIZE;
  configMask |= CONFIG_MASK_LOADED_ACCOUNTS_DATA_SIZE;
  configValues.push(u32le(loaded));

  if (params.config.heapSize !== undefined) {
    if (!Number.isInteger(params.config.heapSize) || params.config.heapSize < 32_768 || params.config.heapSize > 262_144 || params.config.heapSize % 1_024 !== 0) {
      throw new RangeError(`Invalid V1 heapSize: ${params.config.heapSize}`);
    }
    configMask |= CONFIG_MASK_HEAP_SIZE;
    configValues.push(u32le(params.config.heapSize));
  }

  const ixHeaders: Uint8Array[] = [];
  const ixPayloads: Uint8Array[] = [];
  for (const ix of params.instructions) {
    const pidIdx = indexByB58.get(ix.programId)!;
    if (pidIdx === 0) throw new Error("Program ID cannot be fee payer in a V1 transaction");
    if (ix.keys.length > 255) throw new RangeError(`V1 instruction account count ${ix.keys.length} exceeds 255`);
    const accIdx = new Uint8Array(ix.keys.map((k) => indexByB58.get(k.pubkey)!));
    ixHeaders.push(concatBytes(new Uint8Array([pidIdx, accIdx.length]), u16le(ix.data.byteLength)));
    ixPayloads.push(accIdx, ix.data);
  }

  const messageBytes = concatBytes(
    new Uint8Array([SOLANA_TX_V1_PREFIX, numRequiredSignatures, numReadonlySigned, numReadonlyUnsigned]),
    u32le(configMask),
    blockhash,
    new Uint8Array([params.instructions.length, metas.length]),
    ...metas.map((m) => m.pubkey),
    ...configValues,
    ...ixHeaders,
    ...ixPayloads,
  );
  const wireLen = messageBytes.byteLength + numRequiredSignatures * 64;
  if (wireLen > maxWireSize) {
    throw new Error(`Compiled V1 transaction size ${wireLen} B exceeds ${maxWireSize} B limit`);
  }
  return {
    messageBytes,
    numRequiredSignatures,
    signerPubkeys: metas.slice(0, numRequiredSignatures).map((m) => m.b58),
  };
}

export function serializeV1Transaction(compiled: CompiledV1Message, signatures: Uint8Array[]): Uint8Array {
  if (signatures.length !== compiled.numRequiredSignatures) {
    throw new RangeError(`Expected ${compiled.numRequiredSignatures} signatures, got ${signatures.length}`);
  }
  for (const s of signatures) {
    if (s.length !== 64) throw new RangeError(`Expected 64-byte signature, got ${s.length}`);
  }
  return concatBytes(compiled.messageBytes, ...signatures);
}

export function buildAndSignV1Transaction(params: {
  feePayer: Ed25519Signer;
  extraSigners?: Ed25519Signer[];
  recentBlockhash: string;
  instructions: SolanaInstruction[];
  config: V1TransactionConfig;
  maxWireSize?: number;
  maxAccountLocks?: number;
}): { wireBytes: Uint8Array; signature: string; compiled: CompiledV1Message } {
  const compiled = compileV1Message({
    feePayer: params.feePayer.publicKey,
    recentBlockhash: params.recentBlockhash,
    instructions: params.instructions,
    config: params.config,
    maxWireSize: params.maxWireSize,
    maxAccountLocks: params.maxAccountLocks,
  });
  const byPk = new Map<string, Ed25519Signer>([[params.feePayer.publicKey, params.feePayer]]);
  for (const s of params.extraSigners ?? []) byPk.set(s.publicKey, s);
  const sigs = compiled.signerPubkeys.map((pk) => {
    const signer = byPk.get(pk);
    if (!signer) throw new Error(`Missing Ed25519 signer for required account ${pk}`);
    return signer.sign(compiled.messageBytes);
  });
  const wireBytes = serializeV1Transaction(compiled, sigs);
  return { wireBytes, signature: base58Encode(sigs[0]), compiled };
}

export interface CompiledV2Message {
  messageBytes: Uint8Array;
  numRequiredSignatures: number;
  signerPubkeys: string[];
  signerSchemes: TypedSignerScheme[];
}

/**
 * Compile a Solana Transaction v2 (`0x82`, SIMD-0759) message carrying typed signatures
 * (`0x00` Ed25519 `65 B` or `0x01` FIPS 204 ML-DSA-44 `3,734 B`).
 */
export function compileV2Message(params: {
  feePayer: string;
  recentBlockhash: string;
  instructions: SolanaInstruction[];
  config: V1TransactionConfig;
  signerSchemes?: Record<string, TypedSignerScheme>;
  maxWireSize?: number;
  maxAccountLocks?: number;
}): CompiledV2Message {
  const maxWireSize = params.maxWireSize ?? SOLANA_TX_SIZE_12KB;
  const maxAccounts =
    params.maxAccountLocks ??
    (maxWireSize > SOLANA_TX_V1_MAX_SIZE ? SOLANA_TX_MAX_ACCOUNTS_SIMD_0743 : SOLANA_TX_V1_MAX_ACCOUNTS);
  const blockhash = pubkeyBytes(params.recentBlockhash);
  if (params.instructions.length === 0 || params.instructions.length > 64) {
    throw new RangeError(`V2 instruction count must be 1..=64, got ${params.instructions.length}`);
  }
  const { metas, numRequiredSignatures, numReadonlySigned, numReadonlyUnsigned, indexByB58 } =
    collectOrderedAccounts(params.feePayer, params.instructions);
  if (metas.length > maxAccounts) throw new Error(`V2 address count ${metas.length} exceeds ${maxAccounts}`);
  if (numRequiredSignatures > SOLANA_TX_V1_MAX_SIGNATURES) {
    throw new RangeError(`V2 required signatures ${numRequiredSignatures} exceeds ${SOLANA_TX_V1_MAX_SIGNATURES}`);
  }

  let configMask = 0;
  const configValues: Uint8Array[] = [];
  if (params.config.priorityFeeLamports !== undefined && params.config.priorityFeeLamports > 0n) {
    configMask |= CONFIG_MASK_PRIORITY_FEE;
    configValues.push(u64le(params.config.priorityFeeLamports));
  }
  if (!Number.isInteger(params.config.computeUnitLimit) || params.config.computeUnitLimit < 1 || params.config.computeUnitLimit > 1_400_000) {
    throw new RangeError(`Invalid computeUnitLimit: ${params.config.computeUnitLimit}`);
  }
  configMask |= CONFIG_MASK_COMPUTE_UNIT_LIMIT;
  configValues.push(u32le(params.config.computeUnitLimit));

  const loaded = params.config.loadedAccountsDataSizeLimit ?? SOLANA_TX_V1_DEFAULT_LOADED_ACCOUNTS_DATA_SIZE;
  configMask |= CONFIG_MASK_LOADED_ACCOUNTS_DATA_SIZE;
  configValues.push(u32le(loaded));

  if (params.config.heapSize !== undefined) {
    if (!Number.isInteger(params.config.heapSize) || params.config.heapSize < 32_768 || params.config.heapSize > 262_144 || params.config.heapSize % 1_024 !== 0) {
      throw new RangeError(`Invalid V2 heapSize: ${params.config.heapSize}`);
    }
    configMask |= CONFIG_MASK_HEAP_SIZE;
    configValues.push(u32le(params.config.heapSize));
  }

  const ixHeaders: Uint8Array[] = [];
  const ixPayloads: Uint8Array[] = [];
  for (const ix of params.instructions) {
    const pidIdx = indexByB58.get(ix.programId)!;
    if (pidIdx === 0) throw new Error("Program ID cannot be fee payer in a V2 transaction");
    if (ix.keys.length > 255) throw new RangeError(`V2 instruction account count ${ix.keys.length} exceeds 255`);
    const accIdx = new Uint8Array(ix.keys.map((k) => indexByB58.get(k.pubkey)!));
    ixHeaders.push(concatBytes(new Uint8Array([pidIdx, accIdx.length]), u16le(ix.data.byteLength)));
    ixPayloads.push(accIdx, ix.data);
  }

  const messageBytes = concatBytes(
    new Uint8Array([SOLANA_TX_V2_PREFIX, numRequiredSignatures, numReadonlySigned, numReadonlyUnsigned]),
    u32le(configMask),
    blockhash,
    new Uint8Array([params.instructions.length, metas.length]),
    ...metas.map((m) => m.pubkey),
    ...configValues,
    ...ixHeaders,
    ...ixPayloads,
  );
  const signerPubkeys = metas.slice(0, numRequiredSignatures).map((m) => m.b58);
  const signerSchemes = signerPubkeys.map((pk) => params.signerSchemes?.[pk] ?? TYPED_SIGNER_SCHEME.ED25519);
  const totalTypedSigBytes = signerSchemes.reduce<number>((acc, s) => acc + typedSignatureLengthForScheme(s), 0);
  const wireLen = messageBytes.byteLength + totalTypedSigBytes;
  if (wireLen > maxWireSize) {
    throw new Error(`Compiled V2 transaction size ${wireLen} B exceeds ${maxWireSize} B limit`);
  }
  return { messageBytes, numRequiredSignatures, signerPubkeys, signerSchemes };
}

export function serializeV2Transaction(compiled: CompiledV2Message, typedSignatures: Uint8Array[]): Uint8Array {
  if (typedSignatures.length !== compiled.numRequiredSignatures) {
    throw new RangeError(`Expected ${compiled.numRequiredSignatures} typed signatures, got ${typedSignatures.length}`);
  }
  for (let i = 0; i < typedSignatures.length; i++) {
    const expectedLen = typedSignatureLengthForScheme(compiled.signerSchemes[i]);
    if (typedSignatures[i].length !== expectedLen || typedSignatures[i][0] !== compiled.signerSchemes[i]) {
      throw new RangeError(
        `Typed signature #${i} mismatch: expected scheme 0x${compiled.signerSchemes[i].toString(16)} (${expectedLen} B), got 0x${typedSignatures[i][0]?.toString(16)} (${typedSignatures[i].length} B)`,
      );
    }
  }
  return concatBytes(compiled.messageBytes, ...typedSignatures);
}

/**
 * Compile and sign a SIMD-0759 Solana Transaction v2 (`0x82`) with Ed25519 and/or ML-DSA-44 signers.
 * Note: `signature` is the base58 encoding of the first signer's raw signature bytes (`64 B` Ed25519 or `2,420 B` ML-DSA-44)
 * matching SIMD-0759 §Entry hashing (never assuming a fixed 64-byte signature).
 */
export function buildAndSignV2Transaction(params: {
  feePayer: AnySolanaSigner;
  extraSigners?: AnySolanaSigner[];
  recentBlockhash: string;
  instructions: SolanaInstruction[];
  config: V1TransactionConfig;
  maxWireSize?: number;
  maxAccountLocks?: number;
}): { wireBytes: Uint8Array; signature: string; rawSignatureBytes: Uint8Array; compiled: CompiledV2Message } {
  const feeTyped = asTypedSigner(params.feePayer);
  const byPk = new Map<string, TypedSigner>([[feeTyped.publicKey, feeTyped]]);
  const signerSchemes: Record<string, TypedSignerScheme> = { [feeTyped.publicKey]: feeTyped.scheme };
  for (const s of params.extraSigners ?? []) {
    const t = asTypedSigner(s);
    byPk.set(t.publicKey, t);
    signerSchemes[t.publicKey] = t.scheme;
  }
  const compiled = compileV2Message({
    feePayer: feeTyped.publicKey,
    recentBlockhash: params.recentBlockhash,
    instructions: params.instructions,
    config: params.config,
    signerSchemes,
    maxWireSize: params.maxWireSize,
    maxAccountLocks: params.maxAccountLocks,
  });
  const typedSigs = compiled.signerPubkeys.map((pk) => {
    const signer = byPk.get(pk);
    if (!signer) throw new Error(`Missing typed signer for required account ${pk}`);
    return signer.signTyped(compiled.messageBytes);
  });
  const wireBytes = serializeV2Transaction(compiled, typedSigs);
  const rawSignatureBytes =
    compiled.signerSchemes[0] === TYPED_SIGNER_SCHEME.ML_DSA_44
      ? typedSigs[0].subarray(2 + ML_DSA_44_PK_LEN)
      : typedSigs[0].subarray(1);
  return { wireBytes, signature: base58Encode(rawSignatureBytes), rawSignatureBytes, compiled };
}

export interface ParsedV2Transaction {
  version: 2;
  messageBytes: Uint8Array;
  numRequiredSignatures: number;
  numReadonlySigned: number;
  numReadonlyUnsigned: number;
  configMask: number;
  recentBlockhash: string;
  accountKeys: string[];
  accountKeyBytes: Uint8Array[];
  typedSignatures: Array<{ scheme: TypedSignerScheme; bytes: Uint8Array; rawSignature: Uint8Array }>;
}

/**
 * Parse a SIMD-0759 Solana Transaction v2 (`0x82`) enforcing exact wire boundaries
 * (rejects unknown schemes, truncated fields, and trailing bytes per SIMD-0759 §Transaction format).
 *
 * Also rejects what no Solana validator accepts: a message without a required signature (its first account
 * would be named as fee payer without having signed), more signers than accounts, a read-only fee payer,
 * unknown configuration bits, an account listed twice, and an instruction that points outside the account
 * list or runs the fee payer as a program.
 */
export function parseV2Transaction(wireBytes: Uint8Array): ParsedV2Transaction {
  if (wireBytes.length < 42 || wireBytes[0] !== SOLANA_TX_V2_PREFIX) {
    throw new Error(`Invalid V2 transaction prefix 0x${wireBytes[0]?.toString(16) ?? "empty"} (expected 0x82)`);
  }
  const numRequiredSignatures = wireBytes[1];
  const numReadonlySigned = wireBytes[2];
  const numReadonlyUnsigned = wireBytes[3];
  const dv = new DataView(wireBytes.buffer, wireBytes.byteOffset, wireBytes.byteLength);
  const configMask = dv.getUint32(4, true);
  const recentBlockhash = base58Encode(wireBytes.subarray(8, 40));
  const numInstructions = wireBytes[40];
  const numAccounts = wireBytes[41];
  if (numRequiredSignatures < 1) throw new Error("Invalid V2 transaction: it requires no signature, so nobody authorised it");
  if (numRequiredSignatures > SOLANA_TX_V1_MAX_SIGNATURES || numRequiredSignatures > numAccounts) {
    throw new Error(`Invalid V2 transaction: ${numRequiredSignatures} required signatures for ${numAccounts} accounts (at most ${SOLANA_TX_V1_MAX_SIGNATURES})`);
  }
  if (numReadonlySigned >= numRequiredSignatures) throw new Error("Invalid V2 transaction: its fee payer is read-only");
  if (numReadonlyUnsigned > numAccounts - numRequiredSignatures) throw new Error("Invalid V2 transaction: more read-only accounts than accounts");
  if ((configMask & ~CONFIG_MASK_KNOWN) !== 0) throw new Error("Invalid V2 transaction: unknown configuration bits");
  const priorityFeeBits = configMask & CONFIG_MASK_PRIORITY_FEE;
  if (priorityFeeBits !== 0 && priorityFeeBits !== CONFIG_MASK_PRIORITY_FEE) {
    throw new Error("Invalid V2 transaction: incomplete priority fee configuration");
  }
  if (numInstructions < 1 || numInstructions > 64) throw new Error(`Invalid V2 transaction: ${numInstructions} instructions (must be 1..=64)`);
  let p = 42;

  const accountKeyBytes: Uint8Array[] = [];
  const accountKeys: string[] = [];
  for (let i = 0; i < numAccounts; i++) {
    if (p + 32 > wireBytes.length) throw new Error("Truncated V2 account list");
    const k = wireBytes.subarray(p, p + 32);
    accountKeyBytes.push(k);
    accountKeys.push(base58Encode(k));
    p += 32;
  }
  if (new Set(accountKeys).size !== accountKeys.length) throw new Error("Invalid V2 transaction: an account is listed twice");
  // Config values per SIMD-0385 bitmask: bits 0..1 priorityFee (u64 if nonzero), bit 2 CU limit (u32), bit 3 loadedData (u32), bit 4 heap (u32)
  if ((configMask & CONFIG_MASK_PRIORITY_FEE) !== 0) p += 8;
  if ((configMask & CONFIG_MASK_COMPUTE_UNIT_LIMIT) !== 0) p += 4;
  if ((configMask & CONFIG_MASK_LOADED_ACCOUNTS_DATA_SIZE) !== 0) p += 4;
  if ((configMask & CONFIG_MASK_HEAP_SIZE) !== 0) p += 4;

  const ixLengths: Array<{ accCount: number; dataLen: number }> = [];
  for (let i = 0; i < numInstructions; i++) {
    if (p + 4 > wireBytes.length) throw new Error("Truncated V2 instruction header");
    const programIndex = wireBytes[p];
    if (programIndex === 0 || programIndex >= numAccounts) throw new Error(`Invalid V2 transaction: instruction #${i} names no program of its account list`);
    const accCount = wireBytes[p + 1];
    const dataLen = dv.getUint16(p + 2, true);
    ixLengths.push({ accCount, dataLen });
    p += 4;
  }
  ixLengths.forEach((ix, i) => {
    if (p + ix.accCount + ix.dataLen > wireBytes.length) throw new Error("Truncated V2 instruction payloads");
    if (wireBytes.subarray(p, p + ix.accCount).some((index) => index >= numAccounts)) {
      throw new Error(`Invalid V2 transaction: instruction #${i} uses an account outside its account list`);
    }
    p += ix.accCount + ix.dataLen;
  });
  const messageBytes = wireBytes.subarray(0, p);

  const typedSignatures: Array<{ scheme: TypedSignerScheme; bytes: Uint8Array; rawSignature: Uint8Array }> = [];
  for (let i = 0; i < numRequiredSignatures; i++) {
    if (p >= wireBytes.length) throw new Error(`Missing V2 typed signature #${i}`);
    const scheme = wireBytes[p];
    if (scheme !== TYPED_SIGNER_SCHEME.ED25519 && scheme !== TYPED_SIGNER_SCHEME.ML_DSA_44) {
      throw new Error(`Unknown SIMD-0759 signature scheme 0x${scheme.toString(16)}`);
    }
    const len = typedSignatureLengthForScheme(scheme);
    if (p + len > wireBytes.length) throw new Error(`Truncated V2 typed signature #${i}`);
    const bytes = wireBytes.subarray(p, p + len);
    const rawSignature =
      scheme === TYPED_SIGNER_SCHEME.ML_DSA_44 ? bytes.subarray(2 + ML_DSA_44_PK_LEN) : bytes.subarray(1);
    typedSignatures.push({ scheme, bytes, rawSignature });
    p += len;
  }
  if (p !== wireBytes.length) {
    throw new Error(`V2 transaction sanitization failed: ${wireBytes.length - p} trailing byte(s) after TypedSignatures`);
  }
  return {
    version: 2,
    messageBytes,
    numRequiredSignatures,
    numReadonlySigned,
    numReadonlyUnsigned,
    configMask,
    recentBlockhash,
    accountKeys,
    accountKeyBytes,
    typedSignatures,
  };
}

/** Parse and cryptographically verify every typed signature on a SIMD-0759 V2 transaction (`0x82`). */
export function verifyV2Transaction(wireBytes: Uint8Array): { ok: boolean; parsed?: ParsedV2Transaction; error?: string } {
  try {
    const parsed = parseV2Transaction(wireBytes);
    for (let i = 0; i < parsed.numRequiredSignatures; i++) {
      const check = verifyTypedSignature(
        parsed.accountKeyBytes[i],
        parsed.messageBytes,
        parsed.typedSignatures[i].bytes,
      );
      if (!check.ok) {
        return { ok: false, parsed, error: `Invalid typed signature #${i} (scheme 0x${parsed.typedSignatures[i].scheme.toString(16)})` };
      }
    }
    return { ok: true, parsed };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export interface ProofUploadChunkPlan {
  txVersion: 1 | 2;
  maxTxSize: number;
  signerScheme: TypedSignerScheme;
  chunkMax: number;
  tailMax: number;
  estimatedUploadTxs: number;
  estimatedTotalTxs: number;
}

/**
 * Computes optimal dynamic proof chunking for `0x09 WriteProofChunk` + `0x04 SpendMasp` / `0x05 ExecViaEscrowMasp` / `0x0D OpenDefiEscrow`
 * across today's `4,096 B` TxV1, planned `8,192 B` (`SIMD-0742`), and hypothetical `12,288 B` (`SIMD-0759` ML-DSA-44).
 *
 * When `proofBytes <= tailMax`, returns `estimatedUploadTxs = 0, estimatedTotalTxs = 1` (true 1-TX inline execution!).
 */
export function computeProofUploadPlan(params: {
  totalBytes: number;
  kind: "spend" | "defi" | "open_defi_ticket" | "exit";
  maxTxSize?: number;
  txVersion?: 1 | 2;
  signerScheme?: TypedSignerScheme;
  hasSetupIxs?: boolean;
  uploadConfig?: V1TransactionConfig;
}): ProofUploadChunkPlan {
  const maxTxSize = params.maxTxSize ?? SOLANA_TX_V1_MAX_SIZE;
  const signerScheme = params.signerScheme ?? TYPED_SIGNER_SCHEME.ED25519;
  const txVersion: 1 | 2 = params.txVersion ?? (signerScheme === TYPED_SIGNER_SCHEME.ML_DSA_44 ? 2 : 1);
  const sigBytes = txVersion === 2 ? typedSignatureLengthForScheme(signerScheme) : 64;
  const hasSetup = params.hasSetupIxs ?? false;

  // Compute exact `0x09 WriteProofChunk` message overhead from the real V1/V2 compiler
  // (4 unique keys: authority, proofBuf, systemProgram, programId; 14-byte 0x09 header). Without `uploadConfig` there is
  // room for every setting a transaction can have, so a chunk fits whichever of them the caller uses.
  const uploadConfig: V1TransactionConfig = params.uploadConfig ?? {
    computeUnitLimit: 100_000,
    priorityFeeLamports: 1_000n,
    heapSize: 262_144,
  };
  const probeAuthority = base58Encode(new Uint8Array(32).fill(0x11));
  const probeProofBuf = base58Encode(new Uint8Array(32).fill(0x22));
  const probeMsg = compileV1Message({
    feePayer: probeAuthority,
    recentBlockhash: SYSTEM_PROGRAM_ID,
    instructions: [
      {
        programId: DEFAULT_PROGRAM_ID,
        keys: [
          { pubkey: probeAuthority, isSigner: true, isWritable: true },
          { pubkey: probeProofBuf, isSigner: false, isWritable: true },
          { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
        ],
        data: new Uint8Array(14),
      },
    ],
    config: uploadConfig,
    maxWireSize: Math.max(maxTxSize, SOLANA_TX_SIZE_12KB),
  });
  const uploadTxOverhead = probeMsg.messageBytes.byteLength + sigBytes;

  // On-chain `0x09 WriteProofChunk` allocates/resizes at most 10,240 B per tx (48 B ProofBuf header + 10,192 B payload).
  const MAX_PROGRAM_PROOF_CHUNK_BYTES = 10_192;
  const chunkMax = Math.min(MAX_PROGRAM_PROOF_CHUNK_BYTES, maxTxSize - uploadTxOverhead);
  const settleOverhead =
    params.kind === "defi"
      ? 1_550 + (hasSetup ? 300 : 0)
      : params.kind === "open_defi_ticket"
        ? 1_100 + (hasSetup ? 300 : 0)
        : 760 + (hasSetup ? 300 : 0);
  const tailMax = Math.max(0, maxTxSize - sigBytes - settleOverhead);

  if (chunkMax < 512) {
    throw new RangeError(
      `maxTxSize (${maxTxSize} B) is too small for signer scheme 0x${signerScheme.toString(16)} (${sigBytes} B sig); need >= 8,192 B for ML-DSA-44`,
    );
  }
  const remForBuf = Math.max(0, params.totalBytes - tailMax);
  const estimatedUploadTxs = remForBuf === 0 ? 0 : Math.ceil(remForBuf / chunkMax);
  const estimatedTotalTxs = estimatedUploadTxs + 1;
  return {
    txVersion,
    maxTxSize,
    signerScheme,
    chunkMax,
    tailMax,
    estimatedUploadTxs,
    estimatedTotalTxs,
  };
}

/**
 * Compile a standard Solana Legacy transaction (`<= 1,232 B`, universally supported by browser wallets).
 */
export function compileLegacyMessage(params: {
  feePayer: string;
  recentBlockhash: string;
  instructions: SolanaInstruction[];
}): CompiledLegacyMessage {
  const blockhash = pubkeyBytes(params.recentBlockhash);
  const { metas, numRequiredSignatures, numReadonlySigned, numReadonlyUnsigned, indexByB58 } =
    collectOrderedAccounts(params.feePayer, params.instructions);
  const compiledIxs: Uint8Array[] = [];
  for (const ix of params.instructions) {
    const pidIdx = indexByB58.get(ix.programId)!;
    const accIdx = new Uint8Array(ix.keys.map((k) => indexByB58.get(k.pubkey)!));
    compiledIxs.push(
      concatBytes(
        new Uint8Array([pidIdx]),
        encodeShortVec(accIdx.length),
        accIdx,
        encodeShortVec(ix.data.byteLength),
        ix.data,
      ),
    );
  }
  const messageBytes = concatBytes(
    new Uint8Array([numRequiredSignatures, numReadonlySigned, numReadonlyUnsigned]),
    encodeShortVec(metas.length),
    ...metas.map((m) => m.pubkey),
    blockhash,
    encodeShortVec(params.instructions.length),
    ...compiledIxs,
  );
  return {
    messageBytes,
    numRequiredSignatures,
    signerPubkeys: metas.slice(0, numRequiredSignatures).map((m) => m.b58),
  };
}

export const SOLANA_LEGACY_TX_MAX_SIZE = 1_232;

export function serializeLegacyTransaction(compiled: CompiledLegacyMessage, signatures: Uint8Array[]): Uint8Array {
  if (signatures.length !== compiled.numRequiredSignatures) {
    throw new RangeError(`Expected ${compiled.numRequiredSignatures} signatures, got ${signatures.length}`);
  }
  for (const s of signatures) {
    if (s.length !== 64) throw new RangeError(`Expected 64-byte signature, got ${s.length}`);
  }
  const wire = concatBytes(encodeShortVec(signatures.length), ...signatures, compiled.messageBytes);
  if (wire.byteLength > SOLANA_LEGACY_TX_MAX_SIZE) {
    throw new Error(`Compiled Legacy transaction size ${wire.byteLength} B exceeds ${SOLANA_LEGACY_TX_MAX_SIZE} B limit (use V1 0x81 instead)`);
  }
  return wire;
}

export function buildAndSignLegacyTransaction(params: {
  feePayer: Ed25519Signer;
  extraSigners?: Ed25519Signer[];
  recentBlockhash: string;
  instructions: SolanaInstruction[];
}): { wireBytes: Uint8Array; signature: string; compiled: CompiledLegacyMessage } {
  const compiled = compileLegacyMessage({
    feePayer: params.feePayer.publicKey,
    recentBlockhash: params.recentBlockhash,
    instructions: params.instructions,
  });
  const byPk = new Map<string, Ed25519Signer>([[params.feePayer.publicKey, params.feePayer]]);
  for (const s of params.extraSigners ?? []) byPk.set(s.publicKey, s);
  const sigs = compiled.signerPubkeys.map((pk) => {
    const signer = byPk.get(pk);
    if (!signer) throw new Error(`Missing Ed25519 signer for required account ${pk}`);
    return signer.sign(compiled.messageBytes);
  });
  const wireBytes = serializeLegacyTransaction(compiled, sigs);
  return { wireBytes, signature: base58Encode(sigs[0]), compiled };
}

// =============================================================================
// Standard System / ComputeBudget / ATA / SPL Helpers
// =============================================================================

export function buildSetComputeUnitLimitIx(units: number): SolanaInstruction {
  return { programId: COMPUTE_BUDGET_PROGRAM_ID, keys: [], data: concatBytes(new Uint8Array([2]), u32le(units)) };
}

export function buildSetComputeUnitPriceIx(microLamports: bigint): SolanaInstruction {
  return { programId: COMPUTE_BUDGET_PROGRAM_ID, keys: [], data: concatBytes(new Uint8Array([3]), u64le(microLamports)) };
}

export function buildSystemCreateAccountIx(params: {
  from: string;
  newAccount: string;
  lamports: bigint;
  space: bigint;
  owner: string;
}): SolanaInstruction {
  return {
    programId: SYSTEM_PROGRAM_ID,
    keys: [
      { pubkey: params.from, isSigner: true, isWritable: true },
      { pubkey: params.newAccount, isSigner: true, isWritable: true },
    ],
    data: concatBytes(u32le(0), u64le(params.lamports), u64le(params.space), pubkeyBytes(params.owner)),
  };
}

export function buildSystemTransferIx(params: {
  from: string;
  to: string;
  lamports: bigint;
}): SolanaInstruction {
  return {
    programId: SYSTEM_PROGRAM_ID,
    keys: [
      { pubkey: params.from, isSigner: true, isWritable: true },
      { pubkey: params.to, isSigner: false, isWritable: true },
    ],
    data: concatBytes(u32le(2), u64le(params.lamports)),
  };
}

export function buildCreateAtaIdempotentIx(params: {
  payer: string;
  owner: string;
  mint: string;
  tokenProgramId?: string;
}): { instruction: SolanaInstruction; ata: string } {
  const tokenProg = params.tokenProgramId ?? SPL_TOKEN_PROGRAM_ID;
  const ata = associatedTokenAddress(params.owner, params.mint, tokenProg).address;
  return {
    ata,
    instruction: {
      programId: ASSOCIATED_TOKEN_PROGRAM_ID,
      keys: [
        { pubkey: params.payer, isSigner: true, isWritable: true },
        { pubkey: ata, isSigner: false, isWritable: true },
        { pubkey: params.owner, isSigner: false, isWritable: false },
        { pubkey: params.mint, isSigner: false, isWritable: false },
        { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
        { pubkey: tokenProg, isSigner: false, isWritable: false },
      ],
      data: new Uint8Array([1]), // CreateIdempotent
    },
  };
}

export function buildSplTransferIx(params: {
  source: string;
  destination: string;
  authority: string;
  amount: bigint;
  tokenProgramId?: string;
}): SolanaInstruction {
  return {
    programId: params.tokenProgramId ?? SPL_TOKEN_PROGRAM_ID,
    keys: [
      { pubkey: params.source, isSigner: false, isWritable: true },
      { pubkey: params.destination, isSigner: false, isWritable: true },
      { pubkey: params.authority, isSigner: true, isWritable: false },
    ],
    data: concatBytes(new Uint8Array([3]), u64le(params.amount)),
  };
}

export function buildSplSyncNativeIx(account: string): SolanaInstruction {
  return {
    programId: SPL_TOKEN_PROGRAM_ID,
    keys: [{ pubkey: account, isSigner: false, isWritable: true }],
    data: new Uint8Array([17]),
  };
}

/** Exact Solana `Pubkey::create_with_seed(base, seed, owner)` derivation (`SHA-256(base || seed || owner)`). */
export function deriveAddressWithSeed(base: string, seed: string, owner: string): string {
  const baseBytes = pubkeyBytes(base);
  const ownerBytes = pubkeyBytes(owner);
  const seedBytes = utf8(seed);
  if (seedBytes.length > 32) throw new Error(`Seed '${seed}' exceeds Solana 32-byte limit`);
  return base58Encode(sha256Slices(baseBytes, seedBytes, ownerBytes));
}

/** Exact Solana `SystemInstruction::CreateAccountWithSeed` (tag `3`). */
export function buildCreateAccountWithSeedIx(params: {
  payer: string;
  newAccount: string;
  base: string;
  seed: string;
  lamports: bigint;
  space: number;
  owner: string;
}): SolanaInstruction {
  const seedBytes = utf8(params.seed);
  if (seedBytes.length > 32) throw new Error(`Seed '${params.seed}' exceeds Solana 32-byte limit`);
  const keys: AccountMeta[] = [
    { pubkey: params.payer, isSigner: true, isWritable: true },
    { pubkey: params.newAccount, isSigner: false, isWritable: true },
  ];
  if (params.base !== params.payer) {
    keys.push({ pubkey: params.base, isSigner: true, isWritable: false });
  }
  return {
    programId: SYSTEM_PROGRAM_ID,
    keys,
    data: concatBytes(
      u32le(3),
      pubkeyBytes(params.base),
      u64le(BigInt(seedBytes.length)),
      seedBytes,
      u64le(params.lamports),
      u64le(BigInt(params.space)),
      pubkeyBytes(params.owner),
    ),
  };
}

export interface RichAccountInfo {
  lamports: bigint;
  owner: string;
  executable: boolean;
  data: Uint8Array;
}

export interface WalletTokenBalance {
  /** Token account pubkey (may be canonical ATA or an auxiliary non-ATA token account). */
  account: string;
  mint: string;
  tokenProgram: string;
  amount: bigint;
  decimals: number;
  state: "initialized" | "frozen" | "uninitialized";
  isCanonicalAta: boolean;
  descriptor: TokenDescriptor;
}

export interface DiscoveredWalletAssets {
  owner: string;
  solLamports: bigint;
  /** True when the SOL `getBalance` RPC call failed (distinguishes RPC failure from a genuine 0 SOL balance). */
  solUnavailable: boolean;
  /** All positive-balance Classic SPL & Token-2022 accounts (including WSOL distinct from native SOL!). */
  tokens: WalletTokenBalance[];
  /** Every initialized token account address held by `owner` (including 0-balance accounts). */
  existingTokenAccounts: Set<string>;
  /** All discovered mint descriptors keyed by mint address. */
  mintDescriptors: Map<string, TokenDescriptor>;
  partialTokens: boolean;
}

/** A token with a vault in the pool. `mint`, `decimals` and `attempt` are the ones its asset id is made of. */
export interface DiscoveredPoolMint extends Required<AssetRef> {
  tokenProgram: string;
  vaultAta: string;
}

// =============================================================================
// Lightweight Fetch-Based Solana JSON-RPC Client (Browser + Worker + Node)
// =============================================================================

export function bytesToBase64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s);
}

/** Largest account a Solana validator will store (`MAX_PERMITTED_DATA_LENGTH`). */
export const SOLANA_MAX_ACCOUNT_BYTES = 10 * 1024 * 1024;

/**
 * Decodes standard base64 from an untrusted source. The encoded length is checked against
 * `maxDecodedBytes` BEFORE any allocation, so an oversized payload costs nothing to reject.
 */
export function base64ToBytes(s: string, maxDecodedBytes: number = SOLANA_MAX_ACCOUNT_BYTES): Uint8Array {
  if (typeof s !== "string") throw new TypeError("base64 payload must be a string");
  if (s.length > Math.ceil(maxDecodedBytes / 3) * 4) {
    throw new RangeError(`base64 payload exceeds ${maxDecodedBytes} decoded bytes`);
  }
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** A Solana RPC endpoint answered with an HTTP error status. `retryAfterMs` is set when it said when to come back. */
export class SolanaRpcHttpError extends Error {
  readonly status: number;
  readonly retryAfterMs?: number;

  constructor(status: number, message: string, retryAfterMs?: number) {
    super(message);
    this.name = "SolanaRpcHttpError";
    this.status = status;
    this.retryAfterMs = retryAfterMs;
  }
}

/** Longest byte prefix a discovery scan is narrowed to before giving up. */
const SCAN_RANGE_MAX_PREFIX_BYTES = 4;
/** Pause between range requests: 120 a minute, leaving room under a typical per-minute RPC rate limit for everything else. */
const SCAN_RANGE_DELAY_MS = 500;
/** How often one request is asked again after the RPC said "too many requests", and the longest single wait. */
const SCAN_RANGE_MAX_RETRIES = 5;
const SCAN_RANGE_MAX_WAIT_MS = 30_000;
/** The same for any single RPC call. */
const RPC_RATE_LIMIT_RETRIES = 3;
const RPC_RATE_LIMIT_MAX_WAIT_MS = 15_000;
/** Most signatures asked about in one `getSignatureStatuses` request. */
const SIGNATURE_STATUS_BATCH = 64;

/** Range walks run one at a time: two at once would compete for the same per-minute allowance. */
let scanRangeQueue: Promise<unknown> = Promise.resolve();
/** Scans (per `memo` object and offset) already known not to fit in one answer. */
const scansNeedingRanges = new WeakMap<object, Set<number>>();

const pause = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Runs a pool-wide `getProgramAccounts` scan that keeps working when the full answer no longer fits
 * under the response ceiling or the deadline: the scan is repeated as 256 ranges, one per leading
 * byte of a hash-distributed field at `prefixOffset`, and a range that is still too large is split one
 * byte deeper (up to four bytes). The ranges are always all 256 values in order, so the requests never
 * depend on what a wallet owns. Results are merged by `key`.
 *
 * A request answered with "too many requests" is repeated after the wait the RPC named, and one that
 * ran into the deadline is repeated once: an RPC that was slow for a moment must not turn one request
 * into hundreds. Pass the RPC client as `memo` to skip the single-answer attempt once it is known not to fit.
 */
export async function scanProgramAccountsInRanges<T>(
  scan: (range?: { memcmp: { offset: number; bytes: string } }) => Promise<T[]>,
  opts: { prefixOffset: number; key: (item: T) => string; delayMs?: number; memo?: object },
): Promise<T[]> {
  const doesNotFit = (err: unknown): boolean => err instanceof HttpBoundsError && (err.reason === "too_large" || err.reason === "timeout");
  const ask = async (range?: { memcmp: { offset: number; bytes: string } }): Promise<T[]> => {
    let limited = 0;
    let timedOut = false;
    for (;;) {
      try {
        return await scan(range);
      } catch (err) {
        if (err instanceof HttpBoundsError && err.reason === "timeout" && !timedOut) {
          timedOut = true;
        } else if (err instanceof SolanaRpcHttpError && err.status === 429 && limited++ < SCAN_RANGE_MAX_RETRIES) {
          await pause(Math.min(err.retryAfterMs ?? 2_000, SCAN_RANGE_MAX_WAIT_MS));
        } else {
          throw err;
        }
      }
    }
  };
  const known = opts.memo ? scansNeedingRanges.get(opts.memo) : undefined;
  if (!known?.has(opts.prefixOffset)) {
    try {
      return await ask();
    } catch (err) {
      if (!doesNotFit(err)) throw err;
    }
    if (opts.memo) scansNeedingRanges.set(opts.memo, (known ?? new Set<number>()).add(opts.prefixOffset));
  }
  const delayMs = opts.delayMs ?? SCAN_RANGE_DELAY_MS;
  const merged = new Map<string, T>();
  const walk = async (prefix: number[]): Promise<void> => {
    for (let b = 0; b < 256; b++) {
      const bytes = Uint8Array.from([...prefix, b]);
      if (delayMs > 0) await pause(delayMs);
      try {
        for (const item of await ask({ memcmp: { offset: opts.prefixOffset, bytes: base58Encode(bytes) } })) merged.set(opts.key(item), item);
      } catch (err) {
        if (!doesNotFit(err) || bytes.length >= SCAN_RANGE_MAX_PREFIX_BYTES) throw err;
        await walk(Array.from(bytes));
      }
    }
  };
  const run = scanRangeQueue.then(() => walk([]));
  scanRangeQueue = run.catch(() => undefined);
  await run;
  return Array.from(merged.values());
}

/** JSON-RPC methods whose result is a few scalars; everything else may carry account data. */
const SCALAR_RPC_METHODS: ReadonlySet<string> = new Set([
  "getLatestBlockhash",
  "getSlot",
  "getBlockHeight",
  "getEpochInfo",
  "getBalance",
  "getMinimumBalanceForRentExemption",
  "sendTransaction",
  "getSignatureStatuses",
  "getGenesisHash",
  "getHealth",
  "getVersion",
  "getFeeForMessage",
  "isBlockhashValid",
]);

interface SignatureStatus {
  slot: number;
  err?: unknown;
  confirmationStatus?: string;
}

export interface SolanaRpcClientOptions {
  fetch?: typeof fetch;
  /** One deadline per RPC call covering headers and body (default 20 s). */
  timeoutMs?: number;
  /**
   * Ceiling on the body of account-carrying calls (default 24 MiB: one maximum-size Solana account
   * in base64 plus framing). Scalar calls are always capped at 256 KiB.
   */
  maxAccountResponseBytes?: number;
}

export const RPC_DEFAULT_TIMEOUT_MS = 20_000;
export const RPC_DEFAULT_MAX_ACCOUNT_RESPONSE_BYTES = 24 * 1024 * 1024;

/** An address in an RPC answer. It can end up in a message, so text that is no address is refused here. */
function rpcAddress(value: unknown): string {
  if (!isPubkeyString(value)) throw new Error("Solana RPC returned an account with an invalid address");
  return value;
}

/**
 * The descriptor of a mint read from an RPC. The registry pins the decimals and token program of the tokens it
 * verifies, and an amount scaled with other decimals would be a power of ten off. So the pinned values always
 * win, and a mint account that contradicts them is neither verified nor offered for use.
 */
function describeMint(label: { symbol: string; name: string }, parsed: ParsedMintInfo, wk: TokenDescriptor | undefined): TokenDescriptor {
  const contradicted = wk !== undefined && (parsed.decimals !== wk.decimals || parsed.tokenProgram !== wk.tokenProgram);
  return {
    mint: parsed.mint,
    ...label,
    decimals: wk?.decimals ?? parsed.decimals,
    tokenProgram: wk?.tokenProgram ?? parsed.tokenProgram,
    verified: wk !== undefined && !contradicted,
    isToken2022: wk?.isToken2022 ?? parsed.isToken2022,
    shortMint: shortMintLabel(parsed.mint),
    hasPermanentDelegate: parsed.hasPermanentDelegate,
    isNonTransferable: parsed.isNonTransferable,
    defaultFrozen: parsed.defaultFrozen,
    hasTransferFee: parsed.hasTransferFee,
    transferFeeBps: parsed.transferFeeBps,
    transferFeeMax: parsed.transferFeeMax,
    transferFeeEpochUnknown: parsed.transferFeeEpochUnknown,
    hasTransferHook: parsed.hasTransferHook,
    transferHookProgram: parsed.transferHookProgram,
    ataSpace: parsed.ataSpace,
    unsupportedReason: contradicted
      ? `The RPC describes ${label.symbol} with other decimals or another token program than the verified registry, so its answers cannot be trusted. Your tokens are not affected. Switch to another RPC endpoint and refresh.`
      : parsed.unsupportedReason,
    isCardSupported: parsed.isCardSupported && !contradicted,
  };
}

/** An RPC node that has not reached the `minContextSlot` of the request yet (JSON-RPC error -32016). */
class NodeBehindError extends Error {}
const NODE_BEHIND_CODE = -32_016;
const NODE_BEHIND_RETRIES = 10;
const NODE_BEHIND_PAUSE_MS = 800;

export class SolanaRpcClient {
  /**
   * The newest slot that what this client sends rests on: that of the last blockhash it was given and of the
   * last transaction it saw confirmed. An endpoint is many nodes, and one that has not reached this slot would
   * fail the preflight of a good transaction, because it does not know the blockhash or an account just created.
   */
  private restsOnSlot = 0;
  private readonly rpcUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly maxAccountResponseBytes: number;

  constructor(rpcUrl: string, opts?: typeof fetch | SolanaRpcClientOptions) {
    const o: SolanaRpcClientOptions = typeof opts === "function" ? { fetch: opts } : (opts ?? {});
    this.rpcUrl = rpcUrl;
    this.fetchImpl = o.fetch ?? globalThis.fetch.bind(globalThis);
    this.timeoutMs = o.timeoutMs ?? RPC_DEFAULT_TIMEOUT_MS;
    this.maxAccountResponseBytes = o.maxAccountResponseBytes ?? RPC_DEFAULT_MAX_ACCOUNT_RESPONSE_BYTES;
  }

  /**
   * One JSON-RPC call under a deadline and a body ceiling. The RPC endpoint is untrusted input:
   * an oversized or never-ending answer is an `HttpBoundsError`, and RPC-supplied error text is
   * sanitised and truncated before it reaches the thrown message. `retryUntilMs` (a `Date.now()` value)
   * stops the waits below at a deadline of the caller's own.
   */
  async call<T>(method: string, params: unknown[], opts?: { retryUntilMs?: number }): Promise<T> {
    // "Too many requests" and "this node is not at `minContextSlot` yet" ask for a pause and are no failure:
    // wait (as long as the endpoint said, bounded) and ask again, a limited number of times. Nothing was
    // processed, so repeating is safe.
    for (let attempt = 0; ; attempt++) {
      try {
        return await this.callOnce<T>(method, params);
      } catch (err) {
        const limited = err instanceof SolanaRpcHttpError && err.status === 429;
        if (!limited && !(err instanceof NodeBehindError)) throw err;
        if (attempt >= (limited ? RPC_RATE_LIMIT_RETRIES : NODE_BEHIND_RETRIES)) throw err;
        const waitMs = limited ? Math.min(err.retryAfterMs ?? 1_000, RPC_RATE_LIMIT_MAX_WAIT_MS) : NODE_BEHIND_PAUSE_MS;
        if (opts?.retryUntilMs !== undefined && Date.now() + waitMs >= opts.retryUntilMs) throw err;
        await pause(waitMs);
      }
    }
  }

  private async callOnce<T>(method: string, params: unknown[]): Promise<T> {
    const resp = await fetchBounded(
      this.fetchImpl,
      this.rpcUrl,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      },
      {
        label: `Solana RPC ${method}`,
        timeoutMs: this.timeoutMs,
        maxBytes: SCALAR_RPC_METHODS.has(method) ? HTTP_MAX_JSON_BYTES : this.maxAccountResponseBytes,
        redirect: "manual",
      },
    );
    if (!resp.ok) {
      const text = sanitizeRemoteText(decodeUtf8(resp.bytes), 200);
      // A proxy in front of the RPC reports an answer above ITS ceiling with this code; it means the same as ours.
      // (A bare 413 is not enough: it is also the status for a request body that is too large.)
      if (/"RESPONSE_TOO_LARGE"/.test(text)) {
        throw new HttpBoundsError("too_large", `Solana RPC ${method} answer is larger than the endpoint will relay`);
      }
      // A gateway timeout (504, or Cloudflare's 524) is the same event as our own deadline, seen from closer to the RPC.
      if (resp.status === 504 || resp.status === 524) {
        throw new HttpBoundsError("timeout", `Solana RPC ${method} timed out behind the endpoint (HTTP ${resp.status})`);
      }
      const retryAfter = resp.headers.get("retry-after");
      const retryAfterSec = retryAfter !== null && /^\d{1,6}$/.test(retryAfter.trim()) ? Number(retryAfter.trim()) : undefined;
      throw new SolanaRpcHttpError(
        resp.status,
        `Solana RPC ${method} HTTP ${resp.status}: ${text}`,
        retryAfterSec !== undefined ? retryAfterSec * 1000 : undefined,
      );
    }
    const j = parseBoundedJson<{ result?: T; error?: { code?: unknown; message?: unknown } } | null>(
      resp,
      `Solana RPC ${method}`,
    );
    if (j === null || typeof j !== "object" || Array.isArray(j)) {
      throw new Error(`Solana RPC ${method} returned a malformed JSON-RPC envelope`);
    }
    if (j.error) {
      const code = typeof j.error.code === "number" && Number.isInteger(j.error.code) ? String(j.error.code) : "?";
      const text = `Solana RPC ${method} error (${code}): ${sanitizeRemoteText(j.error.message, 300) || "unspecified"}`;
      throw j.error.code === NODE_BEHIND_CODE ? new NodeBehindError(text) : new Error(text);
    }
    return j.result as T;
  }

  async getLatestBlockhash(commitment: "processed" | "confirmed" | "finalized" = "confirmed"): Promise<{
    blockhash: string;
    lastValidBlockHeight: number;
  }> {
    const r = await this.call<{ context?: { slot?: unknown }; value: { blockhash: string; lastValidBlockHeight: number } }>(
      "getLatestBlockhash",
      [{ commitment }],
    );
    if (!isPubkeyString(r?.value?.blockhash)) throw new Error("Solana RPC getLatestBlockhash returned no valid blockhash");
    this.restsOn(r.context?.slot);
    return r.value;
  }

  private restsOn(slot: unknown): void {
    if (typeof slot === "number" && Number.isSafeInteger(slot) && slot > this.restsOnSlot) this.restsOnSlot = slot;
  }

  async getSlot(commitment: "processed" | "confirmed" | "finalized" = "confirmed"): Promise<number> {
    return this.call<number>("getSlot", [{ commitment }]);
  }

  async getBlockHeight(commitment: "processed" | "confirmed" | "finalized" = "confirmed"): Promise<number> {
    return this.call<number>("getBlockHeight", [{ commitment }]);
  }

  async getEpochInfo(
    commitment: "processed" | "confirmed" | "finalized" = "confirmed",
  ): Promise<{ epoch: number; slotIndex: number; slotsInEpoch: number; absoluteSlot: number; blockHeight: number }> {
    const info = await this.call<{ epoch: number; slotIndex: number; slotsInEpoch: number; absoluteSlot: number; blockHeight: number }>(
      "getEpochInfo",
      [{ commitment }],
    );
    for (const field of ["epoch", "slotIndex", "slotsInEpoch", "absoluteSlot", "blockHeight"] as const) {
      if (!Number.isSafeInteger(info?.[field]) || info[field] < 0) throw new Error(`Solana RPC getEpochInfo returned a malformed ${field}`);
    }
    return info;
  }

  async getBalance(pubkey: string, commitment: "processed" | "confirmed" | "finalized" = "confirmed"): Promise<bigint> {
    const r = await this.call<{ value: number }>("getBalance", [pubkey, { commitment }]);
    return BigInt(r.value);
  }

  async getMinimumBalanceForRentExemption(dataLen: number): Promise<bigint> {
    const v = await this.call<number>("getMinimumBalanceForRentExemption", [dataLen]);
    return BigInt(v);
  }

  async getAccountInfo(
    pubkey: string,
    commitment: "processed" | "confirmed" | "finalized" = "confirmed",
  ): Promise<{ lamports: bigint; owner: string; executable: boolean; data: Uint8Array } | null> {
    const r = await this.call<{
      value: { lamports: number; owner: string; executable: boolean; data: [string, string] } | null;
    }>("getAccountInfo", [pubkey, { encoding: "base64", commitment }]);
    if (!r.value) return null;
    return {
      lamports: BigInt(r.value.lamports),
      owner: rpcAddress(r.value.owner),
      executable: r.value.executable,
      data: base64ToBytes(r.value.data[0]),
    };
  }

  async getMultipleAccounts(
    pubkeys: string[],
    commitment: "processed" | "confirmed" | "finalized" = "confirmed",
  ): Promise<Array<Uint8Array | null>> {
    const rich = await this.getMultipleAccountsRich(pubkeys, commitment);
    return rich.map((a) => (a ? a.data : null));
  }

  /** Batched `getMultipleAccounts` (100/batch) preserving `owner`, `lamports`, `executable`, and strict response length! */
  async getMultipleAccountsRich(
    pubkeys: string[],
    commitment: "processed" | "confirmed" | "finalized" = "confirmed",
  ): Promise<Array<RichAccountInfo | null>> {
    return (await this.getMultipleAccountsWithContext(pubkeys, commitment)).accounts;
  }

  /**
   * `getMultipleAccounts` plus the slot the answer describes. `slot` is the LOWEST context slot of
   * the batches read, so "this account did not hold X as of `slot`" is a statement the same RPC
   * answer backs (a separate `getSlot` may be served by a node that is further ahead).
   * `minContextSlot` makes the RPC refuse to answer from a node that has not reached that slot.
   */
  async getMultipleAccountsWithContext(
    pubkeys: string[],
    commitment: "processed" | "confirmed" | "finalized" = "confirmed",
    opts?: { minContextSlot?: number },
  ): Promise<{ slot: number; accounts: Array<RichAccountInfo | null> }> {
    const out: Array<RichAccountInfo | null> = [];
    const config: Record<string, unknown> = { encoding: "base64", commitment };
    if (opts?.minContextSlot !== undefined) {
      if (!Number.isSafeInteger(opts.minContextSlot) || opts.minContextSlot < 0) throw new RangeError("minContextSlot must be a non-negative integer");
      config.minContextSlot = opts.minContextSlot;
    }
    let slot = Number.MAX_SAFE_INTEGER;
    for (let i = 0; i < pubkeys.length; i += 100) {
      const batch = pubkeys.slice(i, i + 100);
      const r = await this.call<{
        context?: { slot?: unknown };
        value: Array<{ lamports: number; owner: string; executable: boolean; data: [string, string] } | null>;
      }>("getMultipleAccounts", [batch, config]);
      const entries = Array.isArray(r?.value) ? r.value.length : 0;
      if (entries !== batch.length) {
        throw new Error(`Solana RPC getMultipleAccounts returned ${entries} entries for ${batch.length} requested keys`);
      }
      const ctxSlot = r.context?.slot;
      if (typeof ctxSlot !== "number" || !Number.isSafeInteger(ctxSlot) || ctxSlot < 0) {
        throw new Error("Solana RPC getMultipleAccounts returned no context slot");
      }
      if (opts?.minContextSlot !== undefined && ctxSlot < opts.minContextSlot) {
        throw new Error("Solana RPC getMultipleAccounts answered from before the requested minContextSlot");
      }
      slot = Math.min(slot, ctxSlot);
      for (const acc of r.value) {
        out.push(
          acc
            ? {
                lamports: BigInt(acc.lamports),
                owner: rpcAddress(acc.owner),
                executable: acc.executable,
                data: base64ToBytes(acc.data[0]),
              }
            : null,
        );
      }
    }
    return { slot: pubkeys.length === 0 ? 0 : slot, accounts: out };
  }

  /** Generic `getProgramAccounts` query returning raw `base64`-decoded account data + lamports + owner. */
  async getProgramAccounts(
    programId: string,
    opts?: {
      filters?: Array<{ dataSize: number } | { memcmp: { offset: number; bytes: string } }>;
      commitment?: "processed" | "confirmed" | "finalized";
    },
  ): Promise<Array<{ pubkey: string; lamports: bigint; owner: string; executable: boolean; data: Uint8Array }>> {
    const r = await this.call<
      Array<{ pubkey: string; account: { lamports: number; owner: string; executable: boolean; data: [string, string] } }>
    >("getProgramAccounts", [
      programId,
      {
        encoding: "base64",
        commitment: opts?.commitment ?? "confirmed",
        ...(opts?.filters && opts.filters.length > 0 ? { filters: opts.filters } : {}),
      },
    ]);
    return (r ?? []).map((item) => ({
      pubkey: item.pubkey,
      lamports: BigInt(item.account.lamports),
      owner: item.account.owner,
      executable: item.account.executable,
      data: base64ToBytes(item.account.data[0]),
    }));
  }

  /** Reads all SPL or Token-2022 accounts owned by `owner` using raw base64 layout (works on every standard Solana RPC!). */
  async getTokenAccountsByOwner(
    owner: string,
    tokenProgramId: string = SPL_TOKEN_PROGRAM_ID,
    commitment: "processed" | "confirmed" | "finalized" = "confirmed",
  ): Promise<Array<{ pubkey: string; mint: string; amount: bigint; state: "initialized" | "frozen" | "uninitialized"; tokenProgram: string }>> {
    const r = await this.call<{
      value: Array<{ pubkey: string; account: { owner: string; data: [string, string] } }>;
    }>("getTokenAccountsByOwner", [owner, { programId: tokenProgramId }, { encoding: "base64", commitment }]);
    const out: Array<{ pubkey: string; mint: string; amount: bigint; state: "initialized" | "frozen" | "uninitialized"; tokenProgram: string }> = [];
    for (const item of r?.value ?? []) {
      const raw = base64ToBytes(item.account.data[0]);
      if (raw.length < 165) continue;
      const mint = base58Encode(raw.subarray(0, 32));
      const amount = new DataView(raw.buffer, raw.byteOffset, raw.byteLength).getBigUint64(64, true);
      const stByte = raw[108];
      const state = stByte === 1 ? "initialized" : stByte === 2 ? "frozen" : "uninitialized";
      out.push({ pubkey: item.pubkey, mint, amount, state, tokenProgram: item.account.owner });
    }
    return out;
  }

  /**
   * Inspects ANY Classic SPL or Token-2022 mint directly on Solana RPC (decimals, Token-2022 extensions,
   * PermanentDelegate / NonTransferable / TransferFeeConfig / TokenMetadata TLV, plus Metaplex PDA name/symbol).
   */
  async getMintDescriptor(
    mint: string,
    cluster: "mainnet-beta" | "devnet" | "localnet" = "mainnet-beta",
  ): Promise<TokenDescriptor & { parsed?: ParsedMintInfo }> {
    const extractEpoch = (info: { epoch?: number } | null | undefined): number | undefined =>
      typeof info?.epoch === "number" && Number.isInteger(info.epoch) && info.epoch >= 0 ? info.epoch : undefined;
    const wk = lookupWellKnownToken(mint, cluster);
    const metaPda = deriveMetaplexMetadataPda(mint);
    let epochErr: unknown = null;
    const [accs, epoch] = await Promise.all([
      this.getMultipleAccountsRich([mint, metaPda], "confirmed"),
      this.getEpochInfo("confirmed")
        .then((e) => extractEpoch(e))
        .catch((err) => {
          epochErr = err;
          return undefined;
        }),
    ]);
    const mintAcc = accs[0];
    if (!mintAcc) {
      return {
        mint,
        symbol: wk?.symbol ?? shortMintLabel(mint),
        name: wk?.name ?? `Unknown (${shortMintLabel(mint)})`,
        decimals: wk?.decimals ?? 0,
        tokenProgram: wk?.tokenProgram ?? SPL_TOKEN_PROGRAM_ID,
        verified: Boolean(wk),
        isToken2022: false,
        shortMint: shortMintLabel(mint),
        unsupportedReason: `Mint ${shortMintLabel(mint)} does not exist on ${cluster}.`,
        isCardSupported: false,
      };
    }
    let parsed = parseMintAccountData(mint, mintAcc.owner, mintAcc.data, epoch);
    if (parsed.transferFeeEpochUnknown) {
      let retryEpoch: number | undefined;
      try {
        retryEpoch = extractEpoch(await this.getEpochInfo("confirmed"));
      } catch (err) {
        epochErr = err;
      }
      if (retryEpoch === undefined) {
        const detail = epochErr instanceof Error ? epochErr.message : String(epochErr ?? "missing epoch");
        throw new Error(
          `Unable to verify active Token-2022 transfer fee for ${shortMintLabel(mint)}: Solana getEpochInfo failed (${detail}).`,
        );
      }
      parsed = parseMintAccountData(mint, mintAcc.owner, mintAcc.data, retryEpoch);
    }
    const metaplex = accs[1] ? parseMetaplexMetadataAccount(accs[1].data) : null;
    const { symbol, name } = resolveTokenLabel({
      mint,
      cluster,
      embeddedSymbol: parsed.embeddedSymbol,
      embeddedName: parsed.embeddedName,
      metaplexSymbol: metaplex?.symbol,
      metaplexName: metaplex?.name,
    });
    const descriptor = describeMint({ symbol, name }, parsed, wk);
    const { decimals, tokenProgram, isToken2022, unsupportedReason, isCardSupported } = descriptor;
    return { ...descriptor, parsed: { ...parsed, decimals, tokenProgram, isToken2022, unsupportedReason, isCardSupported } };
  }

  /**
   * Parallel multi-asset discovery for a connected Solana wallet:
   * reads Native SOL, ALL Classic SPL accounts, ALL Token-2022 accounts, on-chain mint extensions,
   * and on-chain Token-2022/Metaplex symbols — zero third-party API dependency!
   */
  async discoverWalletAssets(
    owner: string,
    cluster: "mainnet-beta" | "devnet" | "localnet" = "mainnet-beta",
  ): Promise<DiscoveredWalletAssets> {
    const [solRes, splRes, t22Res, epochRes] = await Promise.allSettled([
      this.getBalance(owner, "confirmed"),
      this.getTokenAccountsByOwner(owner, SPL_TOKEN_PROGRAM_ID, "confirmed"),
      this.getTokenAccountsByOwner(owner, TOKEN_2022_PROGRAM_ID, "confirmed"),
      this.getEpochInfo("confirmed"),
    ]);
    const solUnavailable = solRes.status === "rejected";
    const solLamports = solRes.status === "fulfilled" ? solRes.value : 0n;
    const splAccs = splRes.status === "fulfilled" ? splRes.value : [];
    const t22Accs = t22Res.status === "fulfilled" ? t22Res.value : [];
    const partialTokens = splRes.status === "rejected" || t22Res.status === "rejected";
    let currentEpoch =
      epochRes.status === "fulfilled" &&
      typeof epochRes.value?.epoch === "number" &&
      Number.isInteger(epochRes.value.epoch) &&
      epochRes.value.epoch >= 0
        ? epochRes.value.epoch
        : undefined;
    let epochRetryAttempted = currentEpoch !== undefined;

    const allRaw = [...splAccs, ...t22Accs];
    const existingTokenAccounts = new Set<string>(allRaw.map((a) => a.pubkey));
    const positiveRaw = allRaw.filter((a) => a.amount > 0n);

    const uniqueMints = Array.from(new Set(positiveRaw.map((a) => a.mint)));
    const mintDescriptors = new Map<string, TokenDescriptor>();

    // Batch fetch all held mint accounts + Metaplex PDAs for non-well-known mints in one uniform RPC sweep!
    const unknownMints = uniqueMints.filter((m) => !lookupWellKnownToken(m, cluster));
    const fetchKeys = [...uniqueMints, ...unknownMints.map((m) => deriveMetaplexMetadataPda(m))];
    const richAccs = fetchKeys.length > 0 ? await this.getMultipleAccountsRich(fetchKeys, "confirmed") : [];

    const metaplexByMint = new Map<string, { name?: string; symbol?: string } | null>();
    for (let i = 0; i < unknownMints.length; i++) {
      const mAcc = richAccs[uniqueMints.length + i];
      metaplexByMint.set(unknownMints[i], mAcc ? parseMetaplexMetadataAccount(mAcc.data) : null);
    }

    for (let i = 0; i < uniqueMints.length; i++) {
      const mint = uniqueMints[i];
      const wk = lookupWellKnownToken(mint, cluster);
      const rawMint = richAccs[i];
      if (!rawMint) {
        if (wk) mintDescriptors.set(mint, wk);
        continue;
      }
      let parsed = parseMintAccountData(mint, rawMint.owner, rawMint.data, currentEpoch);
      if (parsed.transferFeeEpochUnknown && !epochRetryAttempted) {
        epochRetryAttempted = true;
        try {
          const retryInfo = await this.getEpochInfo("confirmed");
          if (typeof retryInfo?.epoch === "number" && Number.isInteger(retryInfo.epoch) && retryInfo.epoch >= 0) {
            currentEpoch = retryInfo.epoch;
            parsed = parseMintAccountData(mint, rawMint.owner, rawMint.data, currentEpoch);
          }
        } catch {
          // Leave transferFeeEpochUnknown = true so preview/execution callers fail closed on unknown epoch.
        }
      }
      const mp = metaplexByMint.get(mint);
      const { symbol, name } = resolveTokenLabel({
        mint,
        cluster,
        embeddedSymbol: parsed.embeddedSymbol,
        embeddedName: parsed.embeddedName,
        metaplexSymbol: mp?.symbol,
        metaplexName: mp?.name,
      });
      mintDescriptors.set(mint, describeMint({ symbol, name }, parsed, wk));
    }

    const tokens: WalletTokenBalance[] = positiveRaw
      .map((raw) => {
        const desc = mintDescriptors.get(raw.mint) ?? {
          mint: raw.mint,
          symbol: shortMintLabel(raw.mint),
          name: `Token ${shortMintLabel(raw.mint)}`,
          // The mint account could not be read, so its decimals are unknown: nothing is guessed, the
          // amount stays in atomic units and the token is not offered for use.
          decimals: 0,
          tokenProgram: raw.tokenProgram,
          verified: false,
          isToken2022: raw.tokenProgram === TOKEN_2022_PROGRAM_ID,
          shortMint: shortMintLabel(raw.mint),
          unsupportedReason: `Mint ${shortMintLabel(raw.mint)} could not be read from the RPC; its decimals are unknown.`,
          isCardSupported: false,
        };
        const canonical = associatedTokenAddress(owner, raw.mint, raw.tokenProgram).address;
        const frozenReason = raw.state === "frozen" ? "This token account is frozen and cannot transfer." : undefined;
        return {
          account: raw.pubkey,
          mint: raw.mint,
          tokenProgram: raw.tokenProgram,
          amount: raw.amount,
          decimals: desc.decimals,
          state: raw.state,
          isCanonicalAta: canonical === raw.pubkey,
          descriptor: frozenReason ? { ...desc, unsupportedReason: frozenReason } : desc,
        };
      })
      .sort((a, b) => {
        // Verified compatible first, then unverified compatible, then unsupported
        const rank = (t: WalletTokenBalance) =>
          t.descriptor.unsupportedReason ? 2 : t.descriptor.verified ? 0 : 1;
        return rank(a) - rank(b) || a.descriptor.symbol.localeCompare(b.descriptor.symbol);
      });

    return { owner, solLamports, solUnavailable, tokens, existingTokenAccounts, mintDescriptors, partialTokens };
  }

  /**
   * Finds every token that has an `AssetVault` in `epoch`, straight from the program's accounts: no list of mints and
   * no indexer. Native SOL is left out, since every pool has it.
   */
  async discoverPoolMints(
    programId: string = DEFAULT_PROGRAM_ID,
    extraMints: readonly string[] = [],
    epoch = 0,
  ): Promise<{ mints: string[]; poolAccounts: DiscoveredPoolMint[]; classicSplMints: string[] }> {
    type VaultRow = { pubkey: string; account: { owner: string; data: [string, string] } };
    // Offset 32 is the vault's mint: one byte of it splits the vaults evenly.
    const r = await scanProgramAccountsInRanges<VaultRow>(
      async (range) => {
        const rows = await this.call<VaultRow[]>("getProgramAccounts", [
          programId,
          {
            encoding: "base64",
            commitment: "confirmed",
            filters: [
              { dataSize: ASSET_VAULT_SIZE },
              { memcmp: { offset: 0, bytes: base58Encode(utf8(MAGIC.VAULT)) } },
              ...(range ? [range] : []),
            ],
          },
        ]);
        if (!Array.isArray(rows)) throw new Error("Solana RPC getProgramAccounts returned a malformed result");
        return rows.filter((row) => typeof row?.pubkey === "string");
      },
      { prefixOffset: 32, key: (row) => row.pubkey, memo: this },
    );

    const poolAccounts: DiscoveredPoolMint[] = [];
    const seen = new Set<string>([WSOL_MINT]);
    const classicSplSet = new Set<string>([WSOL_MINT]);

    for (const item of r) {
      // An RPC can return any bytes: keep only accounts the program owns, at the vault PDA of the mint they name.
      if (item?.account?.owner !== programId || !Array.isArray(item.account.data)) continue;
      let vault: ParsedAssetVault;
      try {
        vault = parseAssetVault(base64ToBytes(item.account.data[0], ASSET_VAULT_SIZE));
      } catch {
        continue;
      }
      if (vault.epoch !== epoch || vault.assetKind === ASSET_KIND.NATIVE_SOL) continue;
      if (item.pubkey !== assetVaultPda(programId, epoch, vault.assetId).address) continue;
      const { mintKey: mint, decimals, attempt, tokProgKey: tokenProgram, canonVaultKey: vaultAta } = vault;
      poolAccounts.push({ mint, decimals, attempt, tokenProgram, vaultAta });
      seen.add(mint);
      if (tokenProgram === SPL_TOKEN_PROGRAM_ID) classicSplSet.add(mint);
    }
    for (const m of extraMints) {
      if (m && m.length >= 32) seen.add(m);
    }
    return {
      mints: Array.from(seen),
      poolAccounts,
      classicSplMints: Array.from(classicSplSet),
    };
  }

  async getTokenAccountBalance(pubkey: string): Promise<bigint> {
    const info = await this.getAccountInfo(pubkey);
    if (!info || info.data.length < 72) return 0n;
    return new DataView(info.data.buffer, info.data.byteOffset, info.data.byteLength).getBigUint64(64, true);
  }

  /**
   * Sends signed wire bytes. The node that preflights them has to have reached the newest blockhash and
   * confirmation this client has seen; one that is behind is waited for, a few seconds at most.
   */
  async sendRawTransaction(
    wireBytes: Uint8Array,
    opts?: {
      skipPreflight?: boolean;
      preflightCommitment?: "processed" | "confirmed" | "finalized";
      maxRetries?: number;
      /**
       * The transaction's signature as computed locally when it was signed. When given, it is what
       * this method returns: the RPC's reply is only an acknowledgement, and a different string from
       * the RPC cannot make the caller track some other transaction.
       */
      expectedSignature?: string;
    },
  ): Promise<string> {
    if (opts?.expectedSignature !== undefined) {
      if (!isFeePayerSignature(opts.expectedSignature)) throw new RangeError("expectedSignature is not a transaction signature");
      // The signature must be one this very transaction carries; otherwise the caller would track something never sent.
      const sig = base58Decode(opts.expectedSignature, opts.expectedSignature.length);
      let found = false;
      for (let off = 0; off + sig.length <= wireBytes.length && !found; off++) {
        found = wireBytes[off] === sig[0] && bytesEqual(wireBytes.subarray(off, off + sig.length), sig);
      }
      if (!found) throw new RangeError("expectedSignature is not a signature of this transaction");
    }
    const signature = await this.call<unknown>("sendTransaction", [
      bytesToBase64(wireBytes),
      {
        encoding: "base64",
        skipPreflight: opts?.skipPreflight ?? false,
        preflightCommitment: opts?.preflightCommitment ?? "confirmed",
        maxRetries: opts?.maxRetries ?? 5,
        ...(this.restsOnSlot > 0 && !opts?.skipPreflight ? { minContextSlot: this.restsOnSlot } : {}),
      },
    ]);
    if (!isFeePayerSignature(signature)) throw new Error("Solana RPC sendTransaction did not return a transaction signature");
    return opts?.expectedSignature ?? signature;
  }

  /**
   * Reads what Solana itself reports for up to 256 transaction signatures: `"landed"` (confirmed or
   * finalized without error), `"failed"` (confirmed or finalized with an error), or `"unknown"` (not
   * seen at the `confirmed` level — never landed, dropped, still only processed, or not yet visible).
   * Malformed signatures are `"unknown"`.
   */
  async getSignatureOutcomes(
    signatures: readonly string[],
  ): Promise<Array<{ outcome: "landed" | "failed" | "unknown"; slot?: number }>> {
    if (signatures.length > 256) throw new RangeError("getSignatureOutcomes accepts at most 256 signatures");
    const valid = signatures.map((s) => isFeePayerSignature(s));
    const query = signatures.filter((_, i) => valid[i]);
    const out: Array<{ outcome: "landed" | "failed" | "unknown"; slot?: number }> = signatures.map(() => ({
      outcome: "unknown",
    }));
    if (query.length === 0) return out;
    const statuses: Array<{ slot?: unknown; err?: unknown; confirmationStatus?: unknown } | null> = [];
    for (let from = 0; from < query.length; from += SIGNATURE_STATUS_BATCH) {
      const batch = query.slice(from, from + SIGNATURE_STATUS_BATCH);
      const r = await this.call<{
        value: Array<{ slot?: unknown; err?: unknown; confirmationStatus?: unknown } | null>;
      }>("getSignatureStatuses", [batch, { searchTransactionHistory: true }]);
      if (!r || !Array.isArray(r.value) || r.value.length !== batch.length) {
        throw new Error("Solana RPC getSignatureStatuses returned a malformed result");
      }
      statuses.push(...r.value);
    }
    let qi = 0;
    for (let i = 0; i < signatures.length; i++) {
      if (!valid[i]) continue;
      const st = statuses[qi++];
      if (!st) continue;
      const slot = typeof st.slot === "number" && Number.isSafeInteger(st.slot) && st.slot >= 0 ? st.slot : undefined;
      // Only an explicit `err` says how a transaction ended.
      if ((st.confirmationStatus !== "confirmed" && st.confirmationStatus !== "finalized") || st.err === undefined) continue;
      out[i] = { outcome: st.err === null ? "landed" : "failed", slot };
      this.restsOn(slot);
    }
    return out;
  }

  /**
   * Waits until `signature` reaches `commitment`. Throws when Solana shows that it failed, or when
   * `timeoutMs` (default 60 s) is over. A status request that fails says nothing about the transaction,
   * so it is asked again until then.
   */
  async confirmTransaction(
    signature: string,
    opts?: { commitment?: "confirmed" | "finalized"; timeoutMs?: number; pollMs?: number },
  ): Promise<{ slot: number; confirmationStatus: string }> {
    const target = opts?.commitment ?? "confirmed";
    const timeoutMs = opts?.timeoutMs ?? 60_000;
    const pollMs = opts?.pollMs ?? 800;
    const deadline = Date.now() + timeoutMs;
    let readFailure = "";
    while (Date.now() < deadline) {
      let st: SignatureStatus | null = null;
      try {
        const r = await this.call<{ value?: Array<SignatureStatus | null> } | null>(
          "getSignatureStatuses",
          [[signature], { searchTransactionHistory: true }],
          { retryUntilMs: deadline },
        );
        st = r?.value?.[0] ?? null;
        readFailure = "";
      } catch (err) {
        readFailure = `; the last status request failed: ${err instanceof Error ? err.message : String(err)}`;
      }
      // A block that is merely processed can still be dropped, and only an explicit `err` says how a transaction ended.
      if ((st?.confirmationStatus === "confirmed" || st?.confirmationStatus === "finalized") && st.err !== undefined) {
        if (st.err !== null) throw new Error(`Transaction ${signature} failed on-chain: ${describeTransactionError(st.err)}`);
        if (!Number.isSafeInteger(st.slot)) {
          readFailure = "; the RPC reported the transaction without a valid slot";
        } else if (target === "confirmed" || st.confirmationStatus === target) {
          this.restsOn(st.slot);
          return { slot: st.slot, confirmationStatus: st.confirmationStatus };
        }
      }
      await new Promise((res) => setTimeout(res, pollMs));
    }
    throw new Error(`Transaction ${signature} confirmation timed out after ${timeoutMs} ms${readFailure}`);
  }

  async sendAndConfirmV1(params: {
    feePayer: Ed25519Signer;
    extraSigners?: Ed25519Signer[];
    instructions: SolanaInstruction[];
    config: V1TransactionConfig;
    maxWireSize?: number;
    maxAccountLocks?: number;
    skipPreflight?: boolean;
    commitment?: "confirmed" | "finalized";
    timeoutMs?: number;
  }): Promise<{ signature: string; slot: number; wireBytes: Uint8Array }> {
    const { blockhash } = await this.getLatestBlockhash("confirmed");
    const { wireBytes, signature: localSignature } = buildAndSignV1Transaction({
      feePayer: params.feePayer,
      extraSigners: params.extraSigners,
      recentBlockhash: blockhash,
      instructions: params.instructions,
      config: params.config,
      maxWireSize: params.maxWireSize,
      maxAccountLocks: params.maxAccountLocks,
    });
    const signature = await this.sendRawTransaction(wireBytes, {
      skipPreflight: params.skipPreflight,
      expectedSignature: localSignature,
    });
    const conf = await this.confirmTransaction(signature, {
      commitment: params.commitment ?? "confirmed",
      timeoutMs: params.timeoutMs,
    });
    return { signature, slot: conf.slot, wireBytes };
  }

  /** Build, sign, send, and confirm a SIMD-0759 Solana Transaction v2 (`0x82`, Ed25519 or ML-DSA-44). */
  async sendAndConfirmV2(params: {
    feePayer: AnySolanaSigner;
    extraSigners?: AnySolanaSigner[];
    instructions: SolanaInstruction[];
    config: V1TransactionConfig;
    maxWireSize?: number;
    maxAccountLocks?: number;
    skipPreflight?: boolean;
    commitment?: "confirmed" | "finalized";
    timeoutMs?: number;
  }): Promise<{ signature: string; slot: number; wireBytes: Uint8Array }> {
    const { blockhash } = await this.getLatestBlockhash("confirmed");
    const { wireBytes, signature: localSignature } = buildAndSignV2Transaction({
      feePayer: params.feePayer,
      extraSigners: params.extraSigners,
      recentBlockhash: blockhash,
      instructions: params.instructions,
      config: params.config,
      maxWireSize: params.maxWireSize,
      maxAccountLocks: params.maxAccountLocks,
    });
    const signature = await this.sendRawTransaction(wireBytes, {
      skipPreflight: params.skipPreflight,
      expectedSignature: localSignature,
    });
    const conf = await this.confirmTransaction(signature, {
      commitment: params.commitment ?? "confirmed",
      timeoutMs: params.timeoutMs,
    });
    return { signature, slot: conf.slot, wireBytes };
  }

  async sendAndConfirmLegacy(params: {
    feePayer: Ed25519Signer;
    extraSigners?: Ed25519Signer[];
    instructions: SolanaInstruction[];
    skipPreflight?: boolean;
    commitment?: "confirmed" | "finalized";
    timeoutMs?: number;
  }): Promise<{ signature: string; slot: number; wireBytes: Uint8Array }> {
    const { blockhash } = await this.getLatestBlockhash("confirmed");
    const { wireBytes, signature: localSignature } = buildAndSignLegacyTransaction({
      feePayer: params.feePayer,
      extraSigners: params.extraSigners,
      recentBlockhash: blockhash,
      instructions: params.instructions,
    });
    const signature = await this.sendRawTransaction(wireBytes, {
      skipPreflight: params.skipPreflight,
      expectedSignature: localSignature,
    });
    const conf = await this.confirmTransaction(signature, {
      commitment: params.commitment ?? "confirmed",
      timeoutMs: params.timeoutMs,
    });
    return { signature, slot: conf.slot, wireBytes };
  }
}
