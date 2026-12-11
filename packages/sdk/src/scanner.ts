/**
 * Privacy-first zero-indexer ordinary-RPC account fetchers, decoy-batched `KemKeyRegistry`
 * lookup planner, Rendezvous (HRW) decoy selector, and 2-pass `CompactWalletStore` synchronizer
 * for Audren v2 (`H = 26` unified Regular Redundant Binary Forest), matching
 * `crates/client/src/scanner.rs` bit-for-bit.
 */

import { sha256 } from '@noble/hashes/sha2.js';
import {
  AUDREN_PROGRAM_ID,
  BUNDLES_PER_PAGE,
  BUNDLE_MAGIC,
  BUNDLE_PAGE_LEN,
  BN_OFF_BUNDLES,
  EPOCH_RING_LEN,
  KEMS_PER_PAGE,
  MAX_BUNDLES,
  MAX_ROOT_EPOCH_INTERVAL,
  MEMO_INDEX_NONE,
  MEMO_MAGIC,
  MEMO_META_FLAG_HAS_KEM,
  MEMO_META_LEN,
  MEMO_NOTES_PER_PAGE,
  MEMO_PAGE_LEN,
  MM_OFF_METAS,
  NF_PER_PAGE,
  PG_OFF_CLOSED_SLOT,
  PG_OFF_COUNT,
  PG_OFF_MAGIC,
  PG_OFF_PAGE_SEQ,
  PG_OFF_POOL_ID,
  PG_OFF_VERSION,
  PROTOCOL_VERSION,
  SIBLINGS_PER_PAGE,
  SLOT_RING_LEN,
  SUBROOTS_PER_PAGE,
  SUBROOT_CHUNK_BUNDLES,
  SUBROOT_CHUNK_LEVELS,
  VK_ID_DEFAULT,
} from './constants.js';
import type { FullViewingKey } from './keys.js';
import {
  decodeGlobalRootHistory,
  decodeKemKeyRegistry,
  decodeMemoMeta,
  decodePoolGuardian,
  decodePoolState,
  decodeRootCheckpoint,
  decodeTreeState,
  decodeVaultGuard,
  type GlobalRootHistory,
  type KemKeyRegistry,
  type PoolGuardian,
  type PoolState,
  type RootCheckpoint,
  type TreeState,
  type VaultGuard,
} from './layout.js';
import {
  base58Encode,
  deriveBundlePdaSync,
  deriveGuardianPdaSync,
  deriveKemKeyRegistryPdaSync,
  deriveKemPdaSync,
  deriveMemoPdaSync,
  deriveNfPagePdaSync,
  derivePoolPdaSync,
  deriveRootCheckpointPdaSync,
  deriveRootsPdaSync,
  deriveSiblingPdaSync,
  deriveSubrootPdaSync,
  deriveTreePdaSync,
  deriveVaultGuardPdaSync,
  toPubkeyBytes,
} from './pda.js';
import {
  computeBinaryChunk256RootAndSiblings,
  frFromBeBytesStrict,
  frToBeBytes,
} from './poseidon.js';
import { CompactWalletStore, computeAGlobalCompressedCached, type PageInput } from './store.js';

export const RPC_BATCH_CHUNK = 100;
export const STRICT_DECOY_PAGE_TARGET = 8;
export const MAX_SYNC_PAGES_PER_CALL = 4_096;
export const MAX_MEMO_SYNC_PAGES_PER_CALL = 256;

const utf8Encoder = new TextEncoder();
const asciiDecoder = new TextDecoder('ascii');
const DECOY_DOMAIN_PQ1 = utf8Encoder.encode('audren/pq1/decoy');
const KEM_REGISTRY_DECOY_DOMAIN = utf8Encoder.encode('audren/pq1/kem_lookup_decoy');

export type SyncPrivacyMode = 'strict' | 'fast';

export interface SyncOptions {
  privacyMode?: SyncPrivacyMode;
  decoyEpochBucket?: bigint;
  programId?: string;
}

export interface SyncSummary {
  discoveredNotes: number;
  markedSpent: number;
  fullyCaughtUp: boolean;
  treeHeader: TreeState;
  treeRaw: Uint8Array;
  rootHistory: GlobalRootHistory;
}

export interface KemKeyLookupPlan {
  targetPda: string;
  addresses: string[];
  targetIndex: number;
}

export interface RpcAccountInfo {
  data: Uint8Array;
  owner: string;
  lamports: bigint;
}

export type AccountBatchFetcher = (addresses: readonly string[]) => Promise<Array<Uint8Array | null>>;

function divCeil(a: bigint, b: bigint): bigint {
  return (a + b - 1n) / b;
}

function u64le(n: bigint): Uint8Array {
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

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

function compareBytesLex(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.byteLength, b.byteLength);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i]! < b[i]! ? -1 : 1;
  }
  return a.byteLength - b.byteLength;
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Parse a Solana JSON-RPC response string while quoting bare `"lamports"` numeric literals so
 * valid u64 lamport balances above `Number.MAX_SAFE_INTEGER` (`9007199254740991`) never suffer
 * silent IEEE-754 rounding before `BigInt` conversion, escaped keys (`"lamp\u006frts"`) are
 * decoded accurately, invalid JSON (`0007`) fails closed, and non-integer floats
 * (`1.00000000000000001`) are preserved verbatim for strict unsigned-integer validation
 * (Codex R4 L5 + R5 L01).
 */
function parseJsonLosslessLamports(rawText: string): unknown {
  // 1. Validate strict RFC 8259 JSON syntax first so malformed tokens like `0007` fail closed.
  JSON.parse(rawText);
  let out = '';
  let i = 0;
  const n = rawText.length;
  while (i < n) {
    const ch = rawText[i]!;
    if (ch === '"') {
      const start = i;
      i++;
      while (i < n) {
        const c = rawText[i]!;
        if (c === '\\') {
          i += 2;
        } else if (c === '"') {
          i++;
          break;
        } else {
          i++;
        }
      }
      const keyToken = rawText.slice(start, i);
      out += keyToken;
      let j = i;
      while (j < n && (rawText[j] === ' ' || rawText[j] === '\t' || rawText[j] === '\n' || rawText[j] === '\r')) {
        j++;
      }
      if (j < n && rawText[j] === ':') {
        const decodedKey = keyToken.includes('\\')
          ? (JSON.parse(keyToken) as string)
          : keyToken.slice(1, -1);
        if (decodedKey === 'lamports') {
          j++;
          while (j < n && (rawText[j] === ' ' || rawText[j] === '\t' || rawText[j] === '\n' || rawText[j] === '\r')) {
            j++;
          }
          const numStart = j;
          const first = rawText[numStart];
          if (first !== undefined && (first === '-' || (first >= '0' && first <= '9'))) {
            while (
              j < n &&
              ((rawText[j]! >= '0' && rawText[j]! <= '9') ||
                rawText[j] === '.' ||
                rawText[j] === 'e' ||
                rawText[j] === 'E' ||
                rawText[j] === '+' ||
                rawText[j] === '-')
            ) {
              j++;
            }
            out += rawText.slice(i, numStart) + '"' + rawText.slice(numStart, j) + '"';
            i = j;
          }
        }
      }
    } else {
      out += ch;
      i++;
    }
  }
  return JSON.parse(out);
}

/**
 * Perform an ordinary Solana JSON-RPC `getMultipleAccounts` call (chunked to <= 100 accounts).
 * Returns `contextSlot: null` when multiple chunks disagree on snapshot slot (with exact
 * per-chunk slots exposed in `chunkSlots`) so mixed-slot reads never masquerade as one slot.
 */
export async function fetchMultipleAccountsRpc(
  rpcUrl: string,
  addresses: readonly string[],
  options?: {
    commitment?: 'processed' | 'confirmed' | 'finalized';
    fetchImpl?: typeof fetch;
    headers?: Record<string, string>;
  },
): Promise<{
  contextSlot: bigint | null;
  chunkSlots: Array<bigint | null>;
  accounts: Array<RpcAccountInfo | null>;
}> {
  const fetchFn = options?.fetchImpl ?? globalThis.fetch;
  if (typeof fetchFn !== 'function') {
    throw new Error('fetch is unavailable; pass options.fetchImpl');
  }
  const commitment = options?.commitment ?? 'confirmed';
  const accounts: Array<RpcAccountInfo | null> = [];
  const chunkSlots: Array<bigint | null> = [];
  let contextSlot: bigint | null = null;
  let slotDiverged = false;

  for (let i = 0; i < addresses.length; i += RPC_BATCH_CHUNK) {
    const chunk = addresses.slice(i, i + RPC_BATCH_CHUNK);
    const res = await fetchFn(rpcUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(options?.headers ?? {}),
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'getMultipleAccounts',
        params: [chunk, { encoding: 'base64', commitment }],
      }),
    });
    if (!res.ok) {
      throw new Error(`Solana RPC getMultipleAccounts HTTP ${res.status}`);
    }
    const rawText = await res.text();
    const body = parseJsonLosslessLamports(rawText) as {
      error?: { message?: string; code?: number };
      result?: {
        context?: { slot?: number };
        value?: Array<{
          data?: [string, string] | string;
          owner?: string;
          lamports?: string | number;
        } | null>;
      };
    };
    if (body.error) {
      throw new Error(
        `Solana RPC getMultipleAccounts error: ${body.error.message ?? String(body.error.code)}`,
      );
    }
    const vals = body.result?.value;
    if (!Array.isArray(vals) || vals.length !== chunk.length) {
      throw new Error('Solana RPC getMultipleAccounts returned mismatched account count');
    }
    const chunkSlot =
      typeof body.result?.context?.slot === 'number' &&
      Number.isSafeInteger(body.result.context.slot) &&
      body.result.context.slot >= 0
        ? BigInt(body.result.context.slot)
        : null;
    chunkSlots.push(chunkSlot);
    if (chunkSlots.length === 1) {
      contextSlot = chunkSlot;
    } else if (chunkSlot === null || contextSlot === null || chunkSlot !== contextSlot) {
      slotDiverged = true;
      contextSlot = null;
    }
    for (const entry of vals) {
      if (entry === null) {
        accounts.push(null);
      } else {
        if (typeof entry !== 'object' || Array.isArray(entry)) {
          throw new Error('Malformed non-null account row from Solana RPC');
        }
        if (
          !Array.isArray(entry.data) ||
          entry.data.length !== 2 ||
          typeof entry.data[0] !== 'string' ||
          entry.data[1] !== 'base64' ||
          typeof entry.owner !== 'string'
        ) {
          throw new Error('Malformed or non-base64 account data tuple from Solana RPC');
        }
        const b64 = entry.data[0];
        let lamportsBig: bigint;
        if (typeof entry.lamports === 'string') {
          if (!/^(?:0|[1-9]\d*)$/.test(entry.lamports)) {
            throw new Error('Malformed lamports value from Solana RPC');
          }
          lamportsBig = BigInt(entry.lamports);
        } else if (typeof entry.lamports === 'number') {
          if (!Number.isSafeInteger(entry.lamports) || entry.lamports < 0) {
            throw new Error('Unsafe or non-integer lamports value from Solana RPC');
          }
          lamportsBig = BigInt(entry.lamports);
        } else {
          throw new Error('Missing or malformed lamports value from Solana RPC');
        }
        if (lamportsBig > 0xffff_ffff_ffff_ffffn) {
          throw new Error('Out-of-range u64 lamports value from Solana RPC');
        }
        accounts.push({
          data: base64ToBytes(b64),
          owner: entry.owner,
          lamports: lamportsBig,
        });
      }
    }
  }
  return { contextSlot: slotDiverged ? null : contextSlot, chunkSlots, accounts };
}

/** Validate `GlobalRootHistory` (`AUDQRT01`) ring bounds, epoch consistency, and compressed G1 framing. */
export function validateGlobalRootHistory(roots: GlobalRootHistory, poolId: number): void {
  if (roots.poolId !== poolId || roots.version !== PROTOCOL_VERSION) {
    throw new Error('GlobalRootHistory header mismatch');
  }
  if (
    roots.slotCount < 1 ||
    roots.slotCount > SLOT_RING_LEN ||
    roots.slotCursor >= roots.slotCount ||
    roots.epochCount < 1 ||
    roots.epochCount > EPOCH_RING_LEN ||
    roots.epochCursor >= roots.epochCount
  ) {
    throw new Error('GlobalRootHistory ring cursor or count out of bounds');
  }
  if (roots.epochInterval < 1n || roots.epochInterval > MAX_ROOT_EPOCH_INTERVAL) {
    throw new Error('GlobalRootHistory epochInterval out of bounds');
  }
  if (roots.stableSlot > roots.latestSlot) {
    throw new Error('GlobalRootHistory stableSlot exceeds latestSlot');
  }
  const latest = roots.slotRing[roots.slotCursor];
  const stable = roots.epochRing[roots.epochCursor];
  if (!latest || !stable || (latest.aGlobal[0]! & 0x80) === 0 || (stable.aGlobal[0]! & 0x80) === 0) {
    throw new Error('GlobalRootHistory compressed G1 point flag invalid');
  }
}

export async function fetchPoolState(
  rpcUrl: string,
  poolId = 0,
  programId = AUDREN_PROGRAM_ID,
  options?: { commitment?: 'processed' | 'confirmed' | 'finalized'; fetchImpl?: typeof fetch },
): Promise<PoolState | null> {
  const pda = derivePoolPdaSync(poolId, programId).address;
  const { accounts } = await fetchMultipleAccountsRpc(rpcUrl, [pda], options);
  const acc = accounts[0];
  if (!acc || acc.owner !== programId) return null;
  return decodePoolState(acc.data);
}

export async function fetchTreeState(
  rpcUrl: string,
  poolId = 0,
  programId = AUDREN_PROGRAM_ID,
  options?: { commitment?: 'processed' | 'confirmed' | 'finalized'; fetchImpl?: typeof fetch },
): Promise<{ header: TreeState; raw: Uint8Array } | null> {
  const pda = deriveTreePdaSync(poolId, programId).address;
  const { accounts } = await fetchMultipleAccountsRpc(rpcUrl, [pda], options);
  const acc = accounts[0];
  if (!acc || acc.owner !== programId) return null;
  return { header: decodeTreeState(acc.data), raw: acc.data };
}

export async function fetchGlobalRootHistory(
  rpcUrl: string,
  poolId = 0,
  programId = AUDREN_PROGRAM_ID,
  options?: { commitment?: 'processed' | 'confirmed' | 'finalized'; fetchImpl?: typeof fetch },
): Promise<GlobalRootHistory | null> {
  const pda = deriveRootsPdaSync(poolId, programId).address;
  const { accounts } = await fetchMultipleAccountsRpc(rpcUrl, [pda], options);
  const acc = accounts[0];
  if (!acc || acc.owner !== programId) return null;
  const roots = decodeGlobalRootHistory(acc.data);
  validateGlobalRootHistory(roots, poolId);
  return roots;
}

export async function fetchPoolGuardian(
  rpcUrl: string,
  poolId = 0,
  programId = AUDREN_PROGRAM_ID,
  options?: { commitment?: 'processed' | 'confirmed' | 'finalized'; fetchImpl?: typeof fetch },
): Promise<PoolGuardian | null> {
  const pda = deriveGuardianPdaSync(poolId, programId).address;
  const { accounts } = await fetchMultipleAccountsRpc(rpcUrl, [pda], options);
  const acc = accounts[0];
  if (!acc || acc.owner !== programId) return null;
  return decodePoolGuardian(acc.data);
}

export async function fetchVaultGuard(
  rpcUrl: string,
  poolId: number,
  mint: string | Uint8Array,
  programId = AUDREN_PROGRAM_ID,
  options?: { commitment?: 'processed' | 'confirmed' | 'finalized'; fetchImpl?: typeof fetch },
): Promise<VaultGuard | null> {
  const pda = deriveVaultGuardPdaSync(poolId, mint, programId).address;
  const { accounts } = await fetchMultipleAccountsRpc(rpcUrl, [pda], options);
  const acc = accounts[0];
  if (!acc || acc.owner !== programId) return null;
  return decodeVaultGuard(acc.data);
}

export async function fetchRootCheckpoint(
  rpcUrl: string,
  poolId: number,
  vkId: number,
  aGlobal48: Uint8Array,
  sha256Root32: Uint8Array,
  programId = AUDREN_PROGRAM_ID,
  options?: { commitment?: 'processed' | 'confirmed' | 'finalized'; fetchImpl?: typeof fetch },
): Promise<RootCheckpoint | null> {
  const pda = deriveRootCheckpointPdaSync(poolId, vkId, aGlobal48, sha256Root32, programId).address;
  const { accounts } = await fetchMultipleAccountsRpc(rpcUrl, [pda], options);
  const acc = accounts[0];
  if (!acc || acc.owner !== programId) return null;
  return decodeRootCheckpoint(acc.data);
}

export async function fetchKemKeyRegistry(
  rpcUrl: string,
  kemKeyHash32: Uint8Array,
  programId = AUDREN_PROGRAM_ID,
  options?: { commitment?: 'processed' | 'confirmed' | 'finalized'; fetchImpl?: typeof fetch },
): Promise<KemKeyRegistry | null> {
  const pda = deriveKemKeyRegistryPdaSync(kemKeyHash32, programId).address;
  const { accounts } = await fetchMultipleAccountsRpc(rpcUrl, [pda], options);
  const acc = accounts[0];
  if (!acc || acc.owner !== programId) return null;
  return decodeKemKeyRegistry(acc.data, kemKeyHash32);
}

/**
 * Build a decoy-batched `KemKeyRegistry` lookup plan matching `crates/client/src/scanner.rs`
 * byte-for-byte, selecting real decoy PDAs from `candidateExistingPdas` first before padding.
 */
export function planKemKeyRegistryLookup(params: {
  targetKemKeyHash: Uint8Array;
  decoyKey: Uint8Array;
  decoyCount: number;
  candidateExistingPdas?: readonly string[];
  programId?: string;
}): KemKeyLookupPlan {
  if (params.targetKemKeyHash.byteLength !== 32 || params.decoyKey.byteLength !== 32) {
    throw new RangeError('targetKemKeyHash and decoyKey must be 32 bytes');
  }
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const targetPda = deriveKemKeyRegistryPdaSync(params.targetKemKeyHash, programId).address;
  const cap = Math.max(0, Math.min(31, Math.trunc(params.decoyCount)));
  const set = new Map<string, Uint8Array>();
  set.set(targetPda, toPubkeyBytes(targetPda));

  const candidates = params.candidateExistingPdas ?? [];
  if (candidates.length > 0 && cap > 0) {
    const scored: Array<{ score: Uint8Array; pda: string; raw: Uint8Array }> = [];
    for (const c of candidates) {
      const raw = toPubkeyBytes(c);
      const b58 = base58Encode(raw);
      if (b58 === targetPda) continue;
      const score = sha256(
        concatBytes(KEM_REGISTRY_DECOY_DOMAIN, params.decoyKey, params.targetKemKeyHash, raw),
      );
      scored.push({ score, pda: b58, raw });
    }
    scored.sort((a, b) => compareBytesLex(a.score, b.score) || compareBytesLex(a.raw, b.raw));
    for (const item of scored) {
      if (set.size >= 1 + cap) break;
      set.set(item.pda, item.raw);
    }
  }

  let nonce = 0n;
  while (set.size < 1 + cap) {
    const decoyHash = sha256(
      concatBytes(
        KEM_REGISTRY_DECOY_DOMAIN,
        params.decoyKey,
        params.targetKemKeyHash,
        u64le(nonce),
      ),
    );
    const derived = deriveKemKeyRegistryPdaSync(decoyHash, programId);
    set.set(derived.address, derived.addressBytes);
    nonce += 1n;
  }

  const sorted = [...set.entries()].sort((a, b) => compareBytesLex(a[1], b[1]));
  const addresses = sorted.map(([addr]) => addr);
  const targetIndex = addresses.indexOf(targetPda);
  return { targetPda, addresses, targetIndex };
}

/** Deterministic Rendezvous (HRW) decoy page selection over `[startSeq..endSeq)` keyed by `decoyKey` (fresh per-sync CSPRNG key in strict RPC sync). */
export function selectHrwPageDecoys(params: {
  decoyKey: Uint8Array;
  scope: string | Uint8Array;
  epochBucket: bigint;
  startSeq: bigint;
  endSeq: bigint;
  alreadySelected: ReadonlySet<bigint>;
  targetTotal: number;
}): bigint[] {
  if (params.decoyKey.byteLength !== 32) throw new RangeError('decoyKey must be 32 bytes');
  if (params.startSeq > params.endSeq) throw new RangeError('startSeq > endSeq');
  const scopeBytes =
    typeof params.scope === 'string' ? utf8Encoder.encode(params.scope) : params.scope;
  const span = params.endSeq - params.startSeq;
  const cappedTarget = BigInt(Math.max(0, Math.trunc(params.targetTotal))) < span
    ? Math.max(0, Math.trunc(params.targetTotal))
    : Number(span);

  let alreadyInRange = 0;
  for (const s of params.alreadySelected) {
    if (s >= params.startSeq && s < params.endSeq) alreadyInRange++;
  }
  const need = Math.max(0, cappedTarget - alreadyInRange);
  if (need === 0) return [];

  if (span <= BigInt(cappedTarget)) {
    const out: bigint[] = [];
    for (let s = params.startSeq; s < params.endSeq; s++) {
      if (!params.alreadySelected.has(s)) out.push(s);
    }
    return out;
  }

  if (span > 16_384n) {
    const chosen = new Set<bigint>();
    let ctr = 0n;
    const maxIters = BigInt(Math.max(256, need * 64));
    while (chosen.size < need && ctr < maxIters) {
      const d = sha256(
        concatBytes(
          params.decoyKey,
          DECOY_DOMAIN_PQ1,
          scopeBytes,
          u64le(params.epochBucket),
          u64le(ctr),
        ),
      );
      const v = new DataView(d.buffer, d.byteOffset, d.byteLength).getBigUint64(0, true);
      const cand = params.startSeq + (v % span);
      if (!params.alreadySelected.has(cand)) chosen.add(cand);
      ctr++;
    }
    if (chosen.size < need) {
      const d = sha256(
        concatBytes(params.decoyKey, DECOY_DOMAIN_PQ1, scopeBytes, u64le(params.epochBucket)),
      );
      const baseOff = new DataView(d.buffer, d.byteOffset, d.byteLength).getBigUint64(0, true) % span;
      for (let step = 0n; chosen.size < need && step < span; step++) {
        const cand = params.startSeq + ((baseOff + step) % span);
        if (!params.alreadySelected.has(cand)) chosen.add(cand);
      }
    }
    return [...chosen].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  }

  const preimage = concatBytes(
    params.decoyKey,
    DECOY_DOMAIN_PQ1,
    scopeBytes,
    u64le(params.epochBucket),
    new Uint8Array(8),
  );
  const seqOff = preimage.byteLength - 8;
  const pv = new DataView(preimage.buffer, preimage.byteOffset, preimage.byteLength);
  const scored: Array<{ score: Uint8Array; seq: bigint }> = [];
  for (let s = params.startSeq; s < params.endSeq; s++) {
    if (params.alreadySelected.has(s)) continue;
    pv.setBigUint64(seqOff, s, true);
    scored.push({ score: sha256(preimage), seq: s });
  }
  // Keep the `need` pages with the HIGHEST SHA-256 score (tie-breaking on smallest seq),
  // matching `crates/client/src/scanner.rs::try_select_hrw_page_decoys` bit-for-bit.
  scored.sort(
    (a, b) => compareBytesLex(b.score, a.score) || (a.seq < b.seq ? -1 : a.seq > b.seq ? 1 : 0),
  );
  return scored.slice(0, need).map((e) => e.seq);
}

async function fetchBatchedChecked(
  fetchBatch: AccountBatchFetcher,
  addrs: readonly string[],
): Promise<Array<Uint8Array | null>> {
  const out: Array<Uint8Array | null> = [];
  for (let i = 0; i < addrs.length; i += RPC_BATCH_CHUNK) {
    const chunk = addrs.slice(i, i + RPC_BATCH_CHUNK);
    const resp = await fetchBatch(chunk);
    if (!Array.isArray(resp) || resp.length !== chunk.length) {
      throw new Error('RPC batch fetcher returned truncated or mismatched response count');
    }
    for (const item of resp) out.push(item);
  }
  return out;
}

async function findBirthdayMemoPage(
  fetchBatch: AccountBatchFetcher,
  programId: string,
  poolId: number,
  totalMemoPages: bigint,
  birthdaySlot: bigint,
): Promise<bigint> {
  if (birthdaySlot === 0n || totalMemoPages <= 1n) return 0n;
  let lo = 0n;
  let hi = totalMemoPages - 1n;
  while (lo < hi) {
    const mid = lo + (hi - lo) / 2n;
    const pda = deriveMemoPdaSync(poolId, mid, programId).address;
    const resp = await fetchBatch([pda]);
    let closed = 0n;
    const raw = resp[0];
    if (raw && raw.byteLength === MEMO_PAGE_LEN) {
      const v = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
      if (
        asciiDecoder.decode(raw.subarray(PG_OFF_MAGIC, PG_OFF_MAGIC + 8)) === MEMO_MAGIC &&
        raw[PG_OFF_VERSION] === PROTOCOL_VERSION &&
        v.getUint32(PG_OFF_POOL_ID, true) === poolId &&
        v.getBigUint64(PG_OFF_PAGE_SEQ, true) === mid
      ) {
        closed = v.getBigUint64(PG_OFF_CLOSED_SLOT, true);
      }
    }
    if (closed > 0n && closed < birthdaySlot) lo = mid + 1n;
    else hi = mid;
  }
  return lo;
}

/**
 * Complete zero-indexer 2-pass synchronization of `CompactWalletStore` over any ordinary Solana
 * account batch fetcher (or RPC URL via `syncCompactWalletStoreRpc`), matching
 * `crates/client/src/scanner.rs::sync_compact_store_with_batch` bit-for-bit.
 */
const STORE_SYNC_LOCKS = new WeakMap<CompactWalletStore, Promise<void>>();
/** Cap frontier BundlePage lookahead while memos are catching up so birthday-0 restore stays < 1 MiB. */
const MAX_FRONTIER_BUNDLES_WHILE_CATCHING_UP = 24_576;
const MAX_BUNDLE_PAGES_WHILE_CATCHING_UP = 68;

function generateEphemeralSyncDecoyKey(): Uint8Array {
  const key = new Uint8Array(32);
  globalThis.crypto.getRandomValues(key);
  return key;
}

/**
 * Synchronize a `CompactWalletStore` over ordinary Solana RPC (`getMultipleAccounts`).
 * Serialized per `store` instance so concurrent overlapping sync calls never roll state backward.
 */
export async function syncCompactWalletStore(
  store: CompactWalletStore,
  fvk: FullViewingKey,
  fetchBatch: AccountBatchFetcher,
  options: SyncOptions = {},
): Promise<SyncSummary> {
  // Capture store generation synchronously at public entry (before waiting on any queue lock or
  // RPC fetch) so a reset()/resetForRescan() invoked while queued or awaiting head accounts can
  // NEVER be overwritten by a stale scan from a prior wallet/birthday generation.
  const startGeneration = store.generation;
  const prev = STORE_SYNC_LOCKS.get(store) ?? Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((resolve) => {
    release = resolve;
  });
  const chained = prev.catch(() => {}).then(() => current);
  STORE_SYNC_LOCKS.set(store, chained);
  await prev.catch(() => {});
  try {
    if (store.generation !== startGeneration) {
      throw new Error('Wallet store was reset while queued for RPC sync; aborting stale sync');
    }
    return await syncCompactWalletStoreUnlocked(store, fvk, fetchBatch, options, startGeneration);
  } finally {
    release();
    if (STORE_SYNC_LOCKS.get(store) === chained) {
      STORE_SYNC_LOCKS.delete(store);
    }
  }
}

async function syncCompactWalletStoreUnlocked(
  store: CompactWalletStore,
  fvk: FullViewingKey,
  fetchBatch: AccountBatchFetcher,
  options: SyncOptions = {},
  startGeneration: number = store.generation,
): Promise<SyncSummary> {
  const programId = options.programId ?? AUDREN_PROGRAM_ID;
  const rawPrivacyMode = options.privacyMode ?? 'strict';
  if (rawPrivacyMode !== 'strict' && rawPrivacyMode !== 'fast') {
    throw new RangeError(
      `Unsupported sync privacyMode "${String(rawPrivacyMode)}" (expected "strict" or "fast")`,
    );
  }
  const privacyMode: SyncPrivacyMode = rawPrivacyMode;
  const epochBucket = options.decoyEpochBucket ?? 0n;
  const poolId = store.poolId;

  const treePda = deriveTreePdaSync(poolId, programId).address;
  const rootsPda = deriveRootsPdaSync(poolId, programId).address;
  const head = await fetchBatch([treePda, rootsPda]);
  const treeRaw = head[0];
  const rootsRaw = head[1];
  if (!treeRaw) throw new Error('TreeState account missing');
  if (!rootsRaw) throw new Error('GlobalRootHistory account missing');

  const treeHdr = decodeTreeState(treeRaw);
  if (treeHdr.poolId !== poolId) throw new Error('TreeState poolId mismatch');
  if (
    treeHdr.nextBundleIndex > MAX_BUNDLES ||
    treeHdr.subrootCount > treeHdr.nextBundleIndex / SUBROOT_CHUNK_BUNDLES ||
    treeHdr.nextMemoIndex > MAX_BUNDLES * 4n
  ) {
    throw new Error('TreeState counter exceeds protocol bounds');
  }
  const rootHistory = decodeGlobalRootHistory(rootsRaw);
  validateGlobalRootHistory(rootHistory, poolId);
  if (rootHistory.vkId !== VK_ID_DEFAULT) {
    throw new Error(
      `Unsupported rotated vkId=${rootHistory.vkId}: upgrade @audren-xyz/sdk to match active pool VK`,
    );
  }

  // Upfront A_global verification BEFORE fetching/decrypting ANY pages (zero oracle!)
  const { live: liveSnapHead } = CompactWalletStore.snapshotsFromTreeAndRoots(treeRaw, rootHistory);
  let expectedSubrootCount = 0n;
  for (let h = SUBROOT_CHUNK_LEVELS; h < liveSnapHead.digits.length; h++) {
    expectedSubrootCount += BigInt(liveSnapHead.digits[h]!) << BigInt(h - SUBROOT_CHUNK_LEVELS);
  }
  if (treeHdr.subrootCount !== expectedSubrootCount) {
    throw new Error('TreeState subrootCount disagrees with live peak digits');
  }
  if (!bytesEqual(computeAGlobalCompressedCached(liveSnapHead.peaks), liveSnapHead.aGlobal)) {
    throw new Error('TreeState live peaks A_global disagrees with GlobalRootHistory under active VK');
  }

  // Reject regressing/lagging RPC head behind our already-synced local store
  const localFrontierEnd = store.frontierBundleStart + BigInt(store.frontierBundles.length);
  if (
    treeHdr.subrootCount < BigInt(store.finalizedSubroots.length) ||
    treeHdr.nextBundleIndex < localFrontierEnd ||
    treeHdr.nextMemoIndex < store.nextMemoIndex ||
    treeHdr.nfCount < store.nextNfIndex ||
    store.notes.some((n) => n.bundleIndex >= treeHdr.nextBundleIndex)
  ) {
    throw new Error('RPC returned regressing TreeState head behind local wallet store');
  }

  if (store.generation !== startGeneration) {
    throw new Error('Wallet store was reset during RPC head fetch; aborting stale sync');
  }
  // Fresh CSPRNG 32-byte decoy key per sync call across ALL passes (incl. freeze pass):
  // neither recomputable by the RPC from public TreeState nor linkable across sessions via wallet nk.
  const ephemeralSyncDecoyKey = generateEphemeralSyncDecoyKey();
  const working = store.clone();
  let highestScannedBundleIndex: bigint | null = null;

  // Pass 1A: Sync finalized height-8 SubrootPages
  const haveSubroots = BigInt(working.finalizedSubroots.length);
  if (treeHdr.subrootCount > haveSubroots) {
    const startSr = haveSubroots / BigInt(SUBROOTS_PER_PAGE);
    const endSr = (treeHdr.subrootCount - 1n) / BigInt(SUBROOTS_PER_PAGE);
    const seqs: bigint[] = [];
    for (let s = startSr; s <= endSr && seqs.length < MAX_SYNC_PAGES_PER_CALL; s++) seqs.push(s);
    const pdas = seqs.map((s) => deriveSubrootPdaSync(poolId, s, programId).address);
    const fetched = await fetchBatchedChecked(fetchBatch, pdas);
    const pages: PageInput[] = seqs.map((seq, i) => {
      const raw = fetched[i];
      if (!raw) throw new Error(`SubrootPage ${seq} missing`);
      return { pageSeq: seq, data: raw };
    });
    working.ingestSubrootPages(pages, treeHdr.subrootCount);
    if (seqs[seqs.length - 1] === endSr && BigInt(working.finalizedSubroots.length) < treeHdr.subrootCount) {
      throw new Error('tail SubrootPage truncated below TreeState.subrootCount');
    }
  }

  // Pass 1B: Sync frontier BundlePages
  if (
    working.nextMemoIndex === 0n &&
    working.notes.length === 0 &&
    working.frontierBundles.length === 0 &&
    treeHdr.stableBundleIndex >= SUBROOT_CHUNK_BUNDLES &&
    working.birthdaySlot > 0n
  ) {
    const stableChunks = treeHdr.stableBundleIndex / SUBROOT_CHUNK_BUNDLES;
    const safeChunks =
      stableChunks < BigInt(working.finalizedSubroots.length)
        ? stableChunks
        : BigInt(working.finalizedSubroots.length);
    if (safeChunks > 0n) {
      working.frontierBundleStart = safeChunks * SUBROOT_CHUNK_BUNDLES;
    }
  }
  const effectiveFrontierEnd = working.frontierBundleStart + BigInt(working.frontierBundles.length);
  const bundlePageCache: PageInput[] = [];
  const fetchedBundleSeqs = new Set<bigint>();
  const memosCatchingUp = treeHdr.nextMemoIndex > working.nextMemoIndex;
  const maxBundlePagesThisPass = memosCatchingUp
    ? working.frontierBundles.length >= MAX_FRONTIER_BUNDLES_WHILE_CATCHING_UP
      ? 0
      : Math.min(
          MAX_BUNDLE_PAGES_WHILE_CATCHING_UP,
          Math.max(
            1,
            Math.ceil(
              (MAX_FRONTIER_BUNDLES_WHILE_CATCHING_UP - working.frontierBundles.length) /
                BUNDLES_PER_PAGE,
            ),
          ),
        )
    : MAX_MEMO_SYNC_PAGES_PER_CALL;
  if (treeHdr.nextBundleIndex > effectiveFrontierEnd && maxBundlePagesThisPass > 0) {
    const startBp = effectiveFrontierEnd / BigInt(BUNDLES_PER_PAGE);
    const endBp = (treeHdr.nextBundleIndex - 1n) / BigInt(BUNDLES_PER_PAGE);
    const seqs: bigint[] = [];
    for (let s = startBp; s <= endBp && seqs.length < maxBundlePagesThisPass; s++) seqs.push(s);
    const pdas = seqs.map((s) => deriveBundlePdaSync(poolId, s, programId).address);
    const fetched = await fetchBatchedChecked(fetchBatch, pdas);
    for (let i = 0; i < seqs.length; i++) {
      const raw = fetched[i];
      if (!raw) throw new Error(`BundlePage ${seqs[i]} missing`);
      fetchedBundleSeqs.add(seqs[i]!);
      bundlePageCache.push({ pageSeq: seqs[i]!, data: raw });
    }
    working.ingestBundlePages(bundlePageCache, treeHdr.nextBundleIndex);
    if (
      seqs[seqs.length - 1] === endBp &&
      working.frontierBundleStart + BigInt(working.frontierBundles.length) < treeHdr.nextBundleIndex
    ) {
      throw new Error('tail BundlePage truncated below TreeState.nextBundleIndex');
    }
  }

  // Authenticate every covered subroot & frontier leaf against TreeState.livePeaks BEFORE decrypting any memo!
  working.verifyForestAgainstTreeAndVk(treeRaw, rootHistory);

  // Pass 1C: Sync new MemoPages (+ needed KemEnvelopePages, SiblingPages, extra BundlePages)
  let discoveredNotes = 0;
  const allSubrootsSynced = BigInt(working.finalizedSubroots.length) === expectedSubrootCount;
  const rawFrontierEnd = working.frontierBundleStart + BigInt(working.frontierBundles.length);
  const authenticatedBundleLimit = !allSubrootsSynced
    ? BigInt(working.finalizedSubroots.length) * SUBROOT_CHUNK_BUNDLES
    : rawFrontierEnd < treeHdr.nextBundleIndex
      ? (rawFrontierEnd / SUBROOT_CHUNK_BUNDLES) * SUBROOT_CHUNK_BUNDLES
      : rawFrontierEnd;

  if (treeHdr.nextMemoIndex > working.nextMemoIndex) {
    const totalMemoPages = divCeil(treeHdr.nextMemoIndex, BigInt(MEMO_NOTES_PER_PAGE));
    if (working.nextMemoIndex === 0n && working.birthdaySlot > 0n && totalMemoPages > 1n) {
      const startPg = await findBirthdayMemoPage(
        fetchBatch,
        programId,
        poolId,
        totalMemoPages,
        working.birthdaySlot,
      );
      working.nextMemoIndex = startPg * BigInt(MEMO_NOTES_PER_PAGE);
    }
    const startMp = working.nextMemoIndex / BigInt(MEMO_NOTES_PER_PAGE);
    const endMp = (treeHdr.nextMemoIndex - 1n) / BigInt(MEMO_NOTES_PER_PAGE);
    const mpSeqs: bigint[] = [];
    for (let s = startMp; s <= endMp && mpSeqs.length < MAX_MEMO_SYNC_PAGES_PER_CALL; s++) {
      mpSeqs.push(s);
    }
    const mpPdas = mpSeqs.map((s) => deriveMemoPdaSync(poolId, s, programId).address);
    const mpFetched = await fetchBatchedChecked(fetchBatch, mpPdas);

    const memoPages: PageInput[] = [];
    const neededKemSeqs = new Set<bigint>();
    const neededSibSeqs = new Set<bigint>();
    const neededExtraBundleSeqs = new Set<bigint>();
    let memoCapLimit = treeHdr.nextMemoIndex;

    mpLoop: for (let i = 0; i < mpSeqs.length; i++) {
      const seq = mpSeqs[i]!;
      const raw = mpFetched[i];
      if (!raw) throw new Error(`MemoPage ${seq} missing`);
      if (raw.byteLength !== MEMO_PAGE_LEN) throw new Error('invalid MemoPage length');
      const v = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
      if (
        asciiDecoder.decode(raw.subarray(PG_OFF_MAGIC, PG_OFF_MAGIC + 8)) !== MEMO_MAGIC ||
        raw[PG_OFF_VERSION] !== PROTOCOL_VERSION ||
        v.getUint32(PG_OFF_POOL_ID, true) !== poolId ||
        v.getBigUint64(PG_OFF_PAGE_SEQ, true) !== seq
      ) {
        throw new Error('invalid MemoPage header');
      }
      const cnt = v.getUint16(PG_OFF_COUNT, true);
      if (cnt > MEMO_NOTES_PER_PAGE) throw new Error('MemoPage count out of range');
      const pageBase = seq * BigInt(MEMO_NOTES_PER_PAGE);
      const pageCap = pageBase + BigInt(MEMO_NOTES_PER_PAGE);
      const pageFilled = pageBase + BigInt(cnt);
      const requiredEnd = pageCap < treeHdr.nextMemoIndex ? pageCap : treeHdr.nextMemoIndex;
      if (pageFilled < requiredEnd) {
        throw new Error('MemoPage truncated below TreeState.nextMemoIndex');
      }
      const startSlot = working.nextMemoIndex > pageBase ? Number(working.nextMemoIndex - pageBase) : 0;
      const effEnd = pageFilled < treeHdr.nextMemoIndex ? pageFilled : treeHdr.nextMemoIndex;
      const limitSlot = effEnd > pageBase ? Number(effEnd - pageBase) : 0;

      for (let slot = startSlot; slot < limitSlot; slot++) {
        const meta = decodeMemoMeta(raw, MM_OFF_METAS + slot * MEMO_META_LEN);
        if (meta) {
          const bi = BigInt(meta.bundleIndex >>> 0);
          if (bi >= treeHdr.nextBundleIndex) {
            throw new Error('MemoMeta bundleIndex exceeds TreeState.nextBundleIndex');
          }
          if (highestScannedBundleIndex === null || bi > highestScannedBundleIndex) {
            highestScannedBundleIndex = bi;
          }
          const chunkIdx = bi / SUBROOT_CHUNK_BUNDLES;
          const isSealedChunk = Number(chunkIdx) < working.finalizedSubroots.length;
          if (bi >= authenticatedBundleLimit && !isSealedChunk) {
            memoCapLimit = pageBase + BigInt(slot);
            if (slot > startSlot) memoPages.push({ pageSeq: seq, data: raw });
            break mpLoop;
          }
          if ((meta.flags & MEMO_META_FLAG_HAS_KEM) !== 0 && meta.kemIndex !== MEMO_INDEX_NONE) {
            neededKemSeqs.add(BigInt(meta.kemIndex >>> 0) / BigInt(KEMS_PER_PAGE));
          }
          if (meta.siblingIndex !== MEMO_INDEX_NONE) {
            neededSibSeqs.add(BigInt(meta.siblingIndex >>> 0) / BigInt(SIBLINGS_PER_PAGE));
          }
          const inFrontier = bi >= working.frontierBundleStart && bi < authenticatedBundleLimit;
          if (!inFrontier && isSealedChunk) {
            const startBi = chunkIdx * SUBROOT_CHUNK_BUNDLES;
            const endBi = startBi + SUBROOT_CHUNK_BUNDLES - 1n;
            for (
              let bseq = startBi / BigInt(BUNDLES_PER_PAGE);
              bseq <= endBi / BigInt(BUNDLES_PER_PAGE);
              bseq++
            ) {
              if (!fetchedBundleSeqs.has(bseq)) neededExtraBundleSeqs.add(bseq);
            }
          }
        }
      }
      memoPages.push({ pageSeq: seq, data: raw });
    }

    if (privacyMode === 'strict') {
      const totalKemPages = divCeil(treeHdr.nextKemIndex, BigInt(KEMS_PER_PAGE));
      if (neededKemSeqs.size > 0 && totalKemPages > 1n) {
        for (const d of selectHrwPageDecoys({
          decoyKey: ephemeralSyncDecoyKey,
          scope: 'kem',
          epochBucket,
          startSeq: 0n,
          endSeq: totalKemPages,
          alreadySelected: neededKemSeqs,
          targetTotal: STRICT_DECOY_PAGE_TARGET,
        })) {
          neededKemSeqs.add(d);
        }
      }
      const totalSibPages = divCeil(treeHdr.nextSiblingIndex, BigInt(SIBLINGS_PER_PAGE));
      if (neededSibSeqs.size > 0 && totalSibPages > 1n) {
        for (const d of selectHrwPageDecoys({
          decoyKey: ephemeralSyncDecoyKey,
          scope: 'sib',
          epochBucket,
          startSeq: 0n,
          endSeq: totalSibPages,
          alreadySelected: neededSibSeqs,
          targetTotal: STRICT_DECOY_PAGE_TARGET,
        })) {
          neededSibSeqs.add(d);
        }
      }
      const totalBundlePages = divCeil(treeHdr.nextBundleIndex, BigInt(BUNDLES_PER_PAGE));
      if (neededExtraBundleSeqs.size > 0 && totalBundlePages > 1n) {
        for (const d of selectHrwPageDecoys({
          decoyKey: ephemeralSyncDecoyKey,
          scope: 'bnd',
          epochBucket,
          startSeq: 0n,
          endSeq: totalBundlePages,
          alreadySelected: neededExtraBundleSeqs,
          targetTotal: STRICT_DECOY_PAGE_TARGET,
        })) {
          neededExtraBundleSeqs.add(d);
        }
      }
    }

    const sortBig = (s: Set<bigint>) => [...s].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

    const kemPages: PageInput[] = [];
    const kemSeqs = sortBig(neededKemSeqs);
    if (kemSeqs.length > 0) {
      const pdas = kemSeqs.map((s) => deriveKemPdaSync(poolId, s, programId).address);
      const fetched = await fetchBatchedChecked(fetchBatch, pdas);
      for (let i = 0; i < kemSeqs.length; i++) {
        const raw = fetched[i];
        if (!raw) throw new Error(`KemEnvelopePage ${kemSeqs[i]} missing`);
        kemPages.push({ pageSeq: kemSeqs[i]!, data: raw });
      }
    }

    const sibPages: PageInput[] = [];
    const sibSeqs = sortBig(neededSibSeqs);
    if (sibSeqs.length > 0) {
      const pdas = sibSeqs.map((s) => deriveSiblingPdaSync(poolId, s, programId).address);
      const fetched = await fetchBatchedChecked(fetchBatch, pdas);
      for (let i = 0; i < sibSeqs.length; i++) {
        const raw = fetched[i];
        if (!raw) throw new Error(`SiblingPage ${sibSeqs[i]} missing`);
        sibPages.push({ pageSeq: sibSeqs[i]!, data: raw });
      }
    }

    const extraBSeqs = sortBig(neededExtraBundleSeqs);
    if (extraBSeqs.length > 0) {
      const pdas = extraBSeqs.map((s) => deriveBundlePdaSync(poolId, s, programId).address);
      const fetched = await fetchBatchedChecked(fetchBatch, pdas);
      for (let i = 0; i < extraBSeqs.length; i++) {
        const raw = fetched[i];
        if (!raw) throw new Error(`BundlePage ${extraBSeqs[i]} missing`);
        bundlePageCache.push({ pageSeq: extraBSeqs[i]!, data: raw });
      }
    }

    discoveredNotes = working.ingestMemoPages({
      fvk,
      memoPages,
      bundlePages: bundlePageCache,
      siblingPages: sibPages,
      kemPages,
      maxMemoIndex: memoCapLimit,
    });
  }

  // Freeze any pre-existing owned notes in newly sealed chunks whose BundlePages weren't in frontier
  const unfrozenChunks = new Set<bigint>();
  for (const n of working.notes) {
    if (!n.spent && n.frozenIntraSiblings === null) {
      const c = n.bundleIndex / SUBROOT_CHUNK_BUNDLES;
      if (Number(c) < working.finalizedSubroots.length) unfrozenChunks.add(c);
    }
  }
  if (unfrozenChunks.size > 0) {
    const neededBp = new Set<bigint>();
    for (const c of unfrozenChunks) {
      const startBi = c * SUBROOT_CHUNK_BUNDLES;
      const endBi = startBi + SUBROOT_CHUNK_BUNDLES - 1n;
      for (
        let bseq = startBi / BigInt(BUNDLES_PER_PAGE);
        bseq <= endBi / BigInt(BUNDLES_PER_PAGE);
        bseq++
      ) {
        neededBp.add(bseq);
      }
    }
    const realSeqs = [...neededBp].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const totalBundlePages = divCeil(treeHdr.nextBundleIndex, BigInt(BUNDLES_PER_PAGE));
    const windowEpoch = epochBucket ^ (treeHdr.nextBundleIndex / SUBROOT_CHUNK_BUNDLES);
    const bmap = new Map<bigint, Uint8Array>();
    const MAX_REAL_PER_FREEZE_BATCH = 4;
    for (let bIdx = 0; bIdx * MAX_REAL_PER_FREEZE_BATCH < realSeqs.length; bIdx++) {
      const chunkReal = realSeqs.slice(
        bIdx * MAX_REAL_PER_FREEZE_BATCH,
        (bIdx + 1) * MAX_REAL_PER_FREEZE_BATCH,
      );
      const batchSet = new Set<bigint>(chunkReal);
      if (privacyMode === 'strict' && totalBundlePages > 1n) {
        for (const d of selectHrwPageDecoys({
          decoyKey: ephemeralSyncDecoyKey,
          scope: 'frz',
          epochBucket: (windowEpoch + BigInt(bIdx)) & 0xffff_ffff_ffff_ffffn,
          startSeq: 0n,
          endSeq: totalBundlePages,
          alreadySelected: batchSet,
          targetTotal: STRICT_DECOY_PAGE_TARGET,
        })) {
          batchSet.add(d);
        }
      }
      const seqs = [...batchSet].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const pdas = seqs.map((s) => deriveBundlePdaSync(poolId, s, programId).address);
      const fetched = await fetchBatchedChecked(fetchBatch, pdas);
      for (let i = 0; i < seqs.length; i++) {
        const seq = seqs[i]!;
        const raw = fetched[i];
        if (!raw) throw new Error(`BundlePage ${seq} missing for freeze`);
        if (raw.byteLength !== BUNDLE_PAGE_LEN) throw new Error('invalid BundlePage during freeze');
        const v = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
        if (
          asciiDecoder.decode(raw.subarray(PG_OFF_MAGIC, PG_OFF_MAGIC + 8)) !== BUNDLE_MAGIC ||
          raw[PG_OFF_VERSION] !== PROTOCOL_VERSION ||
          v.getUint32(PG_OFF_POOL_ID, true) !== poolId ||
          v.getBigUint64(PG_OFF_PAGE_SEQ, true) !== seq
        ) {
          throw new Error('invalid BundlePage header during freeze');
        }
        const cnt = v.getUint16(PG_OFF_COUNT, true);
        if (cnt > BUNDLES_PER_PAGE) throw new Error('BundlePage count out of range during freeze');
        const base = seq * BigInt(BUNDLES_PER_PAGE);
        for (let k = 0; k < cnt; k++) {
          const leaf = new Uint8Array(
            raw.subarray(BN_OFF_BUNDLES + k * 32, BN_OFF_BUNDLES + (k + 1) * 32),
          );
          frFromBeBytesStrict(leaf);
          bmap.set(base + BigInt(k), leaf);
        }
      }
    }
    for (const c of unfrozenChunks) {
      const startBi = c * SUBROOT_CHUNK_BUNDLES;
      const chunkFr: bigint[] = [];
      const chunkBe: Uint8Array[] = [];
      for (let off = 0n; off < SUBROOT_CHUNK_BUNDLES; off++) {
        const leaf = bmap.get(startBi + off);
        if (!leaf) throw new Error('incomplete 256-bundle chunk for freeze');
        chunkBe.push(leaf);
        chunkFr.push(frFromBeBytesStrict(leaf));
      }
      const { root } = computeBinaryChunk256RootAndSiblings(chunkFr, 0);
      if (!bytesEqual(frToBeBytes(root), working.finalizedSubroots[Number(c)]!)) {
        throw new Error('BundlePage chunk root disagrees with finalizedSubroots during freeze');
      }
      for (const note of working.notes) {
        if (
          !note.spent &&
          note.frozenIntraSiblings === null &&
          note.bundleIndex / SUBROOT_CHUNK_BUNDLES === c
        ) {
          const offset = Number(note.bundleIndex - startBi);
          if (!bytesEqual(chunkBe[offset]!, note.bundleLeaf)) {
            throw new Error('owned note bundleLeaf disagrees with verified chunk during freeze');
          }
          const { siblings } = computeBinaryChunk256RootAndSiblings(chunkFr, offset);
          note.frozenIntraSiblings = siblings.map((s) => frToBeBytes(s));
        }
      }
    }
  }

  const memosCaughtUp = working.nextMemoIndex >= treeHdr.nextMemoIndex;
  if (!memosCaughtUp && highestScannedBundleIndex !== null) {
    // Memo bundle_index is monotonically non-decreasing on-chain, so sealed chunks strictly
    // below highestScannedBundleIndex are safe to prune incrementally during birthday-0 catch-up.
    const safeBound =
      highestScannedBundleIndex < treeHdr.stableBundleIndex
        ? highestScannedBundleIndex
        : treeHdr.stableBundleIndex;
    working.pruneFrontier(safeBound);
  }
  let markedSpent = 0;
  if (memosCaughtUp) {
    working.pruneFrontier(treeHdr.stableBundleIndex);

    // Pass 2: Stream all new NullifierPages up to treeHdr.nfCount AND reconcile a trailing
    // reorg lookback window (up to 1 full NullifierPage = 600 nullifiers) whenever the wallet
    // owns notes near the tip, so equal-count fork swaps / rollbacks update spend status cleanly.
    const nfGap = treeHdr.nfCount > working.nextNfIndex ? treeHdr.nfCount - working.nextNfIndex : 0n;
    const needsReorgLookback =
      working.notes.length > 0 &&
      working.nextNfIndex > 0n &&
      treeHdr.nfCount > 0n &&
      nfGap <= BigInt(Math.max(1, MAX_SYNC_PAGES_PER_CALL - 2)) * BigInt(NF_PER_PAGE);
    if (treeHdr.nfCount > working.nextNfIndex || needsReorgLookback) {
      const endNf = (treeHdr.nfCount - 1n) / BigInt(NF_PER_PAGE);
      if (needsReorgLookback) {
        const recheckFrom =
          working.nextNfIndex > BigInt(NF_PER_PAGE)
            ? working.nextNfIndex - BigInt(NF_PER_PAGE)
            : 0n;
        const startNf = recheckFrom / BigInt(NF_PER_PAGE);
        const windowStart = startNf * BigInt(NF_PER_PAGE);
        const seqs: bigint[] = [];
        for (let s = startNf; s <= endNf && seqs.length < MAX_SYNC_PAGES_PER_CALL; s++) seqs.push(s);
        const pdas = seqs.map((s) => deriveNfPagePdaSync(poolId, s, programId).address);
        const fetched = await fetchBatchedChecked(fetchBatch, pdas);
        const pages: PageInput[] = seqs.map((seq, i) => {
          const raw = fetched[i];
          if (!raw) throw new Error(`NullifierPage ${seq} missing`);
          return { pageSeq: seq, data: raw };
        });
        markedSpent = working.reconcileNullifierPages(pages, windowStart, treeHdr.nfCount);
        if (seqs[seqs.length - 1] === endNf && working.nextNfIndex < treeHdr.nfCount) {
          throw new Error('tail NullifierPage truncated below TreeState.nfCount');
        }
        working.verifiedNfHorizon = working.nextNfIndex;
      } else {
        const startNf = working.nextNfIndex / BigInt(NF_PER_PAGE);
        const seqs: bigint[] = [];
        for (let s = startNf; s <= endNf && seqs.length < MAX_SYNC_PAGES_PER_CALL; s++) seqs.push(s);
        const pdas = seqs.map((s) => deriveNfPagePdaSync(poolId, s, programId).address);
        const fetched = await fetchBatchedChecked(fetchBatch, pdas);
        const pages: PageInput[] = seqs.map((seq, i) => {
          const raw = fetched[i];
          if (!raw) throw new Error(`NullifierPage ${seq} missing`);
          return { pageSeq: seq, data: raw };
        });
        markedSpent = working.ingestNullifierPages(pages, treeHdr.nfCount);
        if (seqs[seqs.length - 1] === endNf && working.nextNfIndex < treeHdr.nfCount) {
          throw new Error('tail NullifierPage truncated below TreeState.nfCount');
        }
        working.verifiedNfHorizon = working.nextNfIndex;
      }
    }
  }

  const fullyCaughtUp =
    BigInt(working.finalizedSubroots.length) === treeHdr.subrootCount &&
    working.frontierBundleStart + BigInt(working.frontierBundles.length) >= treeHdr.nextBundleIndex &&
    working.nextMemoIndex >= treeHdr.nextMemoIndex &&
    working.nextNfIndex >= treeHdr.nfCount;

  if (fullyCaughtUp) {
    working.authenticateNotesWithFvk(fvk, treeRaw, rootHistory);
  }

  // Refuse to commit if store.reset() / store.resetForRescan() ran while this sync awaited RPC
  if (store.generation !== startGeneration) {
    for (const n of working.notes) {
      n.tweak.fill(0);
      n.blinding.fill(0);
    }
    throw new Error('CompactWalletStore was reset while sync was in progress');
  }

  // Commit working copy atomically to caller's store
  store.birthdaySlot = working.birthdaySlot;
  store.finalizedSubroots = working.finalizedSubroots;
  store.frontierBundleStart = working.frontierBundleStart;
  store.frontierBundles = working.frontierBundles;
  store.nextMemoIndex = working.nextMemoIndex;
  store.nextNfIndex = working.nextNfIndex;
  store.verifiedNfHorizon = working.verifiedNfHorizon;
  store.notes = working.notes;

  return {
    discoveredNotes,
    markedSpent,
    fullyCaughtUp,
    treeHeader: treeHdr,
    treeRaw,
    rootHistory,
  };
}

/** Convenience wrapper calling `syncCompactWalletStore` directly against an ordinary Solana RPC URL. */
export async function syncCompactWalletStoreRpc(
  rpcUrl: string,
  store: CompactWalletStore,
  fvk: FullViewingKey,
  options?: SyncOptions & {
    commitment?: 'processed' | 'confirmed' | 'finalized';
    fetchImpl?: typeof fetch;
    headers?: Record<string, string>;
  },
): Promise<SyncSummary> {
  const programId = options?.programId ?? AUDREN_PROGRAM_ID;
  const fetchBatch: AccountBatchFetcher = async (addrs) => {
    const { accounts } = await fetchMultipleAccountsRpc(rpcUrl, addrs, {
      commitment: options?.commitment,
      fetchImpl: options?.fetchImpl,
      headers: options?.headers,
    });
    return accounts.map((a) => (a && a.owner === programId ? a.data : null));
  };
  return syncCompactWalletStore(store, fvk, fetchBatch, options);
}
