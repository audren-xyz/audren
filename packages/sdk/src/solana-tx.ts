/**
 * Zero-Dependency Solana Transaction v1 (`0x81`, `4,096 B`, SIMD-0385) + Legacy Compiler,
 * Ed25519 Signer, System/ATA/ComputeBudget Instruction Builders, and JSON-RPC Client.
 *
 * Works identically in browsers, Cloudflare Workers, and Node 22+.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  COMPUTE_BUDGET_PROGRAM_ID,
  DEFAULT_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  WSOL_MINT,
} from "./constants.js";
import {
  associatedTokenAddress,
  base58Decode,
  base58Encode,
  bytesToHex,
  concatBytes,
  pubkeyBytes,
  sha256Slices,
  utf8,
  vaultAuthPda,
} from "./pda.js";
import {
  deriveMetaplexMetadataPda,
  lookupWellKnownToken,
  parseMetaplexMetadataAccount,
  parseMintAccountData,
  shortMintLabel,
  type ParsedMintInfo,
  type TokenDescriptor,
} from "./tokens.js";

export const SOLANA_TX_V1_PREFIX = 0x81;
export const SOLANA_TX_V1_MAX_SIZE = 4_096;
export const SOLANA_TX_V1_MAX_SIGNATURES = 12;
export const SOLANA_TX_V1_DEFAULT_LOADED_ACCOUNTS_DATA_SIZE = 64 * 1024 * 1024;

const CONFIG_MASK_PRIORITY_FEE = 0b11;
const CONFIG_MASK_COMPUTE_UNIT_LIMIT = 0b100;
const CONFIG_MASK_LOADED_ACCOUNTS_DATA_SIZE = 0b1000;
const CONFIG_MASK_HEAP_SIZE = 0b10000;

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

function u16le(n: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n, true);
  return b;
}

function u32le(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
}

function u64le(n: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, true);
  return b;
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
}): CompiledV1Message {
  const maxWireSize = params.maxWireSize ?? SOLANA_TX_V1_MAX_SIZE;
  const blockhash = pubkeyBytes(params.recentBlockhash);
  if (params.instructions.length === 0 || params.instructions.length > 64) {
    throw new RangeError(`V1 instruction count must be 1..=64, got ${params.instructions.length}`);
  }
  const { metas, numRequiredSignatures, numReadonlySigned, numReadonlyUnsigned, indexByB58 } =
    collectOrderedAccounts(params.feePayer, params.instructions);
  if (metas.length > 64) throw new Error(`V1 address count ${metas.length} exceeds 64`);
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
}): { wireBytes: Uint8Array; signature: string; compiled: CompiledV1Message } {
  const compiled = compileV1Message({
    feePayer: params.feePayer.publicKey,
    recentBlockhash: params.recentBlockhash,
    instructions: params.instructions,
    config: params.config,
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

export interface DiscoveredPoolMint {
  mint: string;
  tokenProgram: string;
  vaultAta: string;
  vaultBalance: bigint;
}

// =============================================================================
// Lightweight Fetch-Based Solana JSON-RPC Client (Browser + Worker + Node)
// =============================================================================

export function bytesToBase64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s);
}

export function base64ToBytes(s: string): Uint8Array {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

export class SolanaRpcClient {
  private readonly rpcUrl: string;
  private readonly fetchImpl: typeof fetch;

  constructor(rpcUrl: string, fetchImpl?: typeof fetch) {
    this.rpcUrl = rpcUrl;
    this.fetchImpl = fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  async call<T>(method: string, params: unknown[]): Promise<T> {
    const resp = await this.fetchImpl(this.rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    if (!resp.ok) {
      throw new Error(`Solana RPC ${method} HTTP ${resp.status}: ${await resp.text().catch(() => "")}`);
    }
    const j = (await resp.json()) as { result?: T; error?: { code?: number; message?: string; data?: unknown } };
    if (j.error) {
      throw new Error(`Solana RPC ${method} error (${j.error.code ?? "?"}): ${j.error.message ?? JSON.stringify(j.error)}`);
    }
    return j.result as T;
  }

  async getLatestBlockhash(commitment: "processed" | "confirmed" | "finalized" = "confirmed"): Promise<{
    blockhash: string;
    lastValidBlockHeight: number;
  }> {
    const r = await this.call<{ value: { blockhash: string; lastValidBlockHeight: number } }>(
      "getLatestBlockhash",
      [{ commitment }],
    );
    return r.value;
  }

  async getSlot(commitment: "processed" | "confirmed" | "finalized" = "confirmed"): Promise<number> {
    return this.call<number>("getSlot", [{ commitment }]);
  }

  async getBlockHeight(commitment: "processed" | "confirmed" | "finalized" = "confirmed"): Promise<number> {
    return this.call<number>("getBlockHeight", [{ commitment }]);
  }

  async getEpochInfo(
    commitment: "processed" | "confirmed" | "finalized" = "confirmed",
  ): Promise<{ epoch: number; slotIndex: number; slotsInEpoch: number; absoluteSlot: number }> {
    return this.call<{ epoch: number; slotIndex: number; slotsInEpoch: number; absoluteSlot: number }>("getEpochInfo", [{ commitment }]);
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
      owner: r.value.owner,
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
    const out: Array<RichAccountInfo | null> = [];
    for (let i = 0; i < pubkeys.length; i += 100) {
      const batch = pubkeys.slice(i, i + 100);
      const r = await this.call<{
        value: Array<{ lamports: number; owner: string; executable: boolean; data: [string, string] } | null>;
      }>("getMultipleAccounts", [batch, { encoding: "base64", commitment }]);
      if (!r?.value || r.value.length !== batch.length) {
        throw new Error(
          `Solana RPC getMultipleAccounts returned ${r?.value?.length ?? 0} entries for ${batch.length} requested keys`,
        );
      }
      for (const acc of r.value) {
        out.push(
          acc
            ? {
                lamports: BigInt(acc.lamports),
                owner: acc.owner,
                executable: acc.executable,
                data: base64ToBytes(acc.data[0]),
              }
            : null,
        );
      }
    }
    return out;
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
    const symbol = wk?.symbol ?? parsed.embeddedSymbol ?? metaplex?.symbol ?? shortMintLabel(mint);
    const name = wk?.name ?? parsed.embeddedName ?? metaplex?.name ?? `Token ${shortMintLabel(mint)}`;
    return {
      mint,
      symbol,
      name,
      decimals: parsed.decimals,
      tokenProgram: parsed.tokenProgram,
      verified: Boolean(wk),
      isToken2022: parsed.isToken2022,
      shortMint: shortMintLabel(mint),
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
      unsupportedReason: parsed.unsupportedReason,
      isCardSupported: parsed.isCardSupported,
      parsed,
    };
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
      const symbol = wk?.symbol ?? parsed.embeddedSymbol ?? mp?.symbol ?? shortMintLabel(mint);
      const name = wk?.name ?? parsed.embeddedName ?? mp?.name ?? `Token ${shortMintLabel(mint)}`;
      mintDescriptors.set(mint, {
        mint,
        symbol,
        name,
        decimals: parsed.decimals,
        tokenProgram: parsed.tokenProgram,
        verified: Boolean(wk),
        isToken2022: parsed.isToken2022,
        shortMint: shortMintLabel(mint),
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
        unsupportedReason: parsed.unsupportedReason,
        isCardSupported: parsed.isCardSupported,
      });
    }

    const tokens: WalletTokenBalance[] = positiveRaw
      .map((raw) => {
        const desc = mintDescriptors.get(raw.mint) ?? {
          mint: raw.mint,
          symbol: shortMintLabel(raw.mint),
          name: `Token ${shortMintLabel(raw.mint)}`,
          decimals: 6,
          tokenProgram: raw.tokenProgram,
          verified: false,
          isToken2022: raw.tokenProgram === TOKEN_2022_PROGRAM_ID,
          shortMint: shortMintLabel(raw.mint),
          isCardSupported: raw.tokenProgram === SPL_TOKEN_PROGRAM_ID,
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
   * Discovers ALL arbitrary Classic SPL & Token-2022 mints that have canonical Vault ATAs on `vaultAuthPda`
   * (including 0-balance canonical ATAs whose notes were later withdrawn!), enabling 100% arbitrary-mint
   * shielded note recovery with ZERO hardcoded mint list and ZERO off-chain indexer!
   */
  async discoverPoolMints(
    programId: string = DEFAULT_PROGRAM_ID,
    extraMints: readonly string[] = [],
  ): Promise<{ mints: string[]; poolAccounts: DiscoveredPoolMint[]; classicSplMints: string[] }> {
    const va = vaultAuthPda(programId).address;
    const [splRes, t22Res] = await Promise.allSettled([
      this.getTokenAccountsByOwner(va, SPL_TOKEN_PROGRAM_ID, "confirmed"),
      this.getTokenAccountsByOwner(va, TOKEN_2022_PROGRAM_ID, "confirmed"),
    ]);
    const rawAll = [
      ...(splRes.status === "fulfilled" ? splRes.value : []),
      ...(t22Res.status === "fulfilled" ? t22Res.value : []),
    ];
    const poolAccounts: DiscoveredPoolMint[] = [];
    const seen = new Set<string>([WSOL_MINT]);
    const classicSplSet = new Set<string>([WSOL_MINT]);

    for (const acc of rawAll) {
      const canonical = associatedTokenAddress(va, acc.mint, acc.tokenProgram).address;
      if (canonical !== acc.pubkey) continue; // Only canonical Vault custody ATAs
      poolAccounts.push({
        mint: acc.mint,
        tokenProgram: acc.tokenProgram,
        vaultAta: acc.pubkey,
        vaultBalance: acc.amount,
      });
      seen.add(acc.mint);
      if (acc.tokenProgram === SPL_TOKEN_PROGRAM_ID) classicSplSet.add(acc.mint);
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

  async sendRawTransaction(
    wireBytes: Uint8Array,
    opts?: { skipPreflight?: boolean; preflightCommitment?: "processed" | "confirmed" | "finalized" },
  ): Promise<string> {
    return this.call<string>("sendTransaction", [
      bytesToBase64(wireBytes),
      {
        encoding: "base64",
        skipPreflight: opts?.skipPreflight ?? false,
        preflightCommitment: opts?.preflightCommitment ?? "confirmed",
        maxRetries: 5,
      },
    ]);
  }

  async confirmTransaction(
    signature: string,
    opts?: { commitment?: "confirmed" | "finalized"; timeoutMs?: number; pollMs?: number },
  ): Promise<{ slot: number; confirmationStatus: string }> {
    const target = opts?.commitment ?? "confirmed";
    const timeoutMs = opts?.timeoutMs ?? 60_000;
    const pollMs = opts?.pollMs ?? 800;
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const r = await this.call<{
        value: Array<{
          slot: number;
          err: unknown;
          confirmationStatus?: string;
        } | null>;
      }>("getSignatureStatuses", [[signature], { searchTransactionHistory: true }]);
      const st = r.value[0];
      if (st) {
        if (st.err) {
          throw new Error(`Transaction ${signature} failed on-chain: ${JSON.stringify(st.err)}`);
        }
        const ok =
          target === "finalized"
            ? st.confirmationStatus === "finalized"
            : st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized";
        if (ok) return { slot: st.slot, confirmationStatus: st.confirmationStatus ?? target };
      }
      await new Promise((res) => setTimeout(res, pollMs));
    }
    throw new Error(`Transaction ${signature} confirmation timed out after ${timeoutMs} ms`);
  }

  async sendAndConfirmV1(params: {
    feePayer: Ed25519Signer;
    extraSigners?: Ed25519Signer[];
    instructions: SolanaInstruction[];
    config: V1TransactionConfig;
    skipPreflight?: boolean;
  }): Promise<{ signature: string; slot: number; wireBytes: Uint8Array }> {
    const { blockhash } = await this.getLatestBlockhash("confirmed");
    const { wireBytes } = buildAndSignV1Transaction({
      feePayer: params.feePayer,
      extraSigners: params.extraSigners,
      recentBlockhash: blockhash,
      instructions: params.instructions,
      config: params.config,
    });
    const signature = await this.sendRawTransaction(wireBytes, { skipPreflight: params.skipPreflight });
    const conf = await this.confirmTransaction(signature, { commitment: "confirmed" });
    return { signature, slot: conf.slot, wireBytes };
  }

  async sendAndConfirmLegacy(params: {
    feePayer: Ed25519Signer;
    extraSigners?: Ed25519Signer[];
    instructions: SolanaInstruction[];
    skipPreflight?: boolean;
  }): Promise<{ signature: string; slot: number; wireBytes: Uint8Array }> {
    const { blockhash } = await this.getLatestBlockhash("confirmed");
    const { wireBytes } = buildAndSignLegacyTransaction({
      feePayer: params.feePayer,
      extraSigners: params.extraSigners,
      recentBlockhash: blockhash,
      instructions: params.instructions,
    });
    const signature = await this.sendRawTransaction(wireBytes, { skipPreflight: params.skipPreflight });
    const conf = await this.confirmTransaction(signature, { commitment: "confirmed" });
    return { signature, slot: conf.slot, wireBytes };
  }
}

export { base58Decode, base58Encode, bytesToHex };
