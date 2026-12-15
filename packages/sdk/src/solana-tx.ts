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
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
} from "./constants.js";
import { associatedTokenAddress, base58Decode, base58Encode, bytesToHex, concatBytes, pubkeyBytes } from "./pda.js";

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
    const out: Array<Uint8Array | null> = [];
    for (let i = 0; i < pubkeys.length; i += 100) {
      const batch = pubkeys.slice(i, i + 100);
      const r = await this.call<{ value: Array<{ data: [string, string] } | null> }>("getMultipleAccounts", [
        batch,
        { encoding: "base64", commitment },
      ]);
      for (const acc of r.value) out.push(acc ? base64ToBytes(acc.data[0]) : null);
    }
    return out;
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
