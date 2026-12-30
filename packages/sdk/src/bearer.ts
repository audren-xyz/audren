/**
 * Zero-KEM Portable Bearer Claim Links (`audb1…`, BIP-350 Bech32m).
 *
 * Anyone can create a claim link for any SPL / Token-2022 / Native SOL asset, fund it with
 * ZERO `CiphertextPage` rent (1-TX `0x03 DepositMasp` or `0x04 SpendMasp` using a compact `55 B` SelfBackup
 * encrypted to the bearer wallet), and share the `audb1…` token in a URL `#fragment`.
 *
 * Matches `crates/audren-client/src/lib.rs::derive_bearer_note_keys` byte-for-byte.
 */

import { sha256 } from "@noble/hashes/sha2.js";
import { hkdfSha256 } from "./aead.js";
import { decodeBearerLink, encodeBearerLink } from "./address.js";
import { DEFAULT_PROGRAM_ID, MEMO_FLAG, SELF_BACKUP_LEN, VIEW_TAG_LEN } from "./constants.js";
import { poolCluster } from "./internal.js";
import { base58Decode, bytesToHex, canonicalClusterName, deriveAssetId, digestFromSeed, sha256Slices, u16le, u32le, u64le, U64_MAX, utf8, type AssetRef } from "./pda.js";
import { assetIdToBytes, type AssetIdKb, type DigestKb } from "./poseidon2.js";
import { AudrenWallet, type AudrenLedgerState, type ImtClient, type RecoveredNote } from "./trees.js";
import { sealSelfBackupDeterministic, sealSelfBackupRandom } from "./xwing.js";

const SELF_BACKUP_HKDF_INFO = utf8("AUDREN-SELF|");
const BEARER_ID_TAG = utf8("AUDR-BEARER-ID|");
const SELF_BK_TAG = utf8("AUDR-SELF-BK|");

/** A claim link key must never be used twice, so every change to what goes into it needs a new tag. */
export const DOM_BEARER_SENDER_SEED = "AUDR-BEARER-SENDER-V3|";

export interface SenderBearerScope {
  /** Cluster name (`"mainnet-beta"`, `"devnet"`, `"localnet"`), taken as `canonicalClusterName` gives it. Links of one cluster do not exist on another. */
  cluster: string;
  /** Audren program ID (Base58 or 32 bytes; defaults to canonical `DEFAULT_PROGRAM_ID`). */
  programId?: string | Uint8Array;
  /** Pool epoch (defaults to `0`). */
  epoch?: number;
}

export interface BearerClaimLinkCreated {
  link: string;
  urlFragment: string;
  bearerSeed: Uint8Array;
  assetHint: Uint8Array;
  assetId: AssetIdKb;
  wallet: AudrenWallet;
  linkIndex?: bigint;
}

export interface DiscoveredSenderBearerLink {
  linkIndex: bigint;
  status: "claimable" | "claimed";
  link: string;
  urlFragment: string;
  bearerSeed: Uint8Array;
  assetHint: Uint8Array;
  wallet: AudrenWallet;
  allNotes: RecoveredNote[];
  unspentNotes: RecoveredNote[];
  totalUnspentByAssetHex: Record<string, bigint>;
}

function resolveProgramIdBytes(programId?: string | Uint8Array): Uint8Array {
  const raw = programId === undefined
    ? base58Decode(DEFAULT_PROGRAM_ID)
    : typeof programId === "string"
      ? base58Decode(programId)
      : programId;
  if (raw.length !== 32) throw new RangeError("programId must be 32 bytes");
  return raw;
}

/** Deterministic sender-owned bearer seed scoped strictly to `(programId, cluster, epoch)`.
 * Matches `crates/audren-client/src/lib.rs::derive_sender_bearer_seed` byte-for-byte so a Devnet
 * or prior-epoch Claim Link can never collide with a Mainnet or future-epoch Claim Link. */
export function deriveSenderBearerSeed(
  masterSeed32: Uint8Array,
  linkIndex: number | bigint,
  scope: SenderBearerScope,
): Uint8Array {
  if (masterSeed32.length !== 32) throw new RangeError("masterSeed must be exactly 32 bytes");
  const clBytes = utf8(canonicalClusterName(scope?.cluster));
  if (clBytes.length > 0xffff) throw new RangeError("scope.cluster is too long");
  const epoch = scope.epoch ?? 0;
  if (!Number.isInteger(epoch) || epoch < 0 || epoch > 0xffff_ffff) {
    throw new RangeError("scope.epoch must be a uint32 >= 0");
  }
  const idx = typeof linkIndex === "bigint" ? linkIndex : BigInt(linkIndex);
  if (idx < 0n || idx > U64_MAX) throw new RangeError("linkIndex must be a uint64 >= 0");
  const pidBytes = resolveProgramIdBytes(scope.programId);
  return sha256Slices(
    utf8(DOM_BEARER_SENDER_SEED),
    pidBytes,
    u16le(clBytes.length),
    clBytes,
    u32le(epoch),
    masterSeed32,
    u64le(idx),
  );
}

/** Creates a deterministic seed-recoverable outbound Bearer Claim Link (`audb1…`) at `linkIndex`,
 * strictly scoped to `(programId, cluster, epoch)`. */
export function createSenderBearerClaimLink(
  masterSeed32: Uint8Array,
  linkIndex: number | bigint,
  asset: AssetRef,
  scope: SenderBearerScope,
): BearerClaimLinkCreated {
  const idx = typeof linkIndex === "bigint" ? linkIndex : BigInt(linkIndex);
  const seed = deriveSenderBearerSeed(masterSeed32, idx, scope);
  return { ...createBearerClaimLink(asset, seed), linkIndex: idx };
}

/** Per wallet and pool: the index after the highest one this process has given out. Two calls at the same time must not get one index. */
const reservedLinkIndexes = new Map<string, bigint>();

/**
 * Makes the next claim link of this wallet, and never gives its index out again. Two payments to one index both belong to
 * whoever holds that link, and a payment that seems to have failed can still land.
 *
 * `nextIndex` is the number `persistNextIndex` stored last, or 0 before the first link. `persistNextIndex` must have stored the
 * new one for good when it resolves. Links that are on Solana already are skipped, also when that number was lost. Make the
 * links of a seed on one device at a time: a second one cannot see an index before its payment has landed.
 */
export async function reserveSenderBearerClaimLink(
  masterSeed32: Uint8Array,
  ledger: AudrenLedgerState,
  asset: AssetRef,
  opts: { cluster: string; programId?: string; nextIndex: number; persistNextIndex: (next: number) => void | Promise<void> },
): Promise<BearerClaimLinkCreated> {
  const { cluster, programId, nextIndex, persistNextIndex } = opts;
  if (!Number.isSafeInteger(nextIndex) || nextIndex < 0) {
    throw new RangeError(`nextIndex must be the whole number that persistNextIndex stored last, or 0 before the first link, got ${nextIndex}. No link was made.`);
  }
  const scope: SenderBearerScope = { cluster, programId, epoch: ledger.epoch };
  const key = bearerCacheScopeKey(masterSeed32, { ...scope, cluster: canonicalClusterName(cluster) });
  const reserved = reservedLinkIndexes.get(key) ?? 0n;
  const startIndex = reserved > BigInt(nextIndex) ? reserved : BigInt(nextIndex);
  const { nextUnusedIndex } = scanSenderBearerLinks(masterSeed32, ledger, { cluster, programId, startIndex });
  reservedLinkIndexes.set(key, nextUnusedIndex + 1n);
  await persistNextIndex(Number(nextUnusedIndex + 1n));
  return createSenderBearerClaimLink(masterSeed32, nextUnusedIndex, asset, scope);
}

/**
 * How many unused indices in a row end a claim link scan. A wallet skips the index of a link whose funding may still
 * land, so one restored from its seed can meet a run of unused ones before the next funded link.
 */
export const BEARER_LINK_GAP_LIMIT = 100;

interface BearerNegCacheEntry {
  prefixCount: number;
  prefixHashHex: string;
  /** Maps visited link index -> exact `candidateMemos` prefix count certified negative (no view-tag match). */
  emptyIndices: Map<bigint, number>;
}

const BEARER_NEG_CACHE_MAX_SCOPES = 32;
const BEARER_NEG_CACHE_MAX_INDICES_PER_SCOPE = 65_536;
const bearerNegCache = new Map<string, BearerNegCacheEntry>();

function bearerCacheScopeKey(masterSeed32: Uint8Array, scope: SenderBearerScope): string {
  const seedHash = bytesToHex(sha256(masterSeed32));
  const pidHex = bytesToHex(resolveProgramIdBytes(scope.programId));
  return `${seedHash}|${scope.cluster}|${pidHex}|${scope.epoch ?? 0}`;
}

function hashCandidateMemoPrefix(
  candidateMemos: ReadonlyArray<{ globalPos: number; flags: number; viewTag: Uint8Array; payload: Uint8Array }>,
  prefixCount: number,
): { prefixHashHex: string; fullHashHex: string } {
  const hasher = sha256.create();
  const flagBuf = new Uint8Array(1);
  let prefixHashHex = "";
  const clampedPrefix = Math.min(prefixCount, candidateMemos.length);
  for (let i = 0; i < candidateMemos.length; i++) {
    if (i === clampedPrefix) {
      prefixHashHex = bytesToHex(hasher.clone().digest());
    }
    const m = candidateMemos[i];
    hasher.update(u32le(m.globalPos));
    flagBuf[0] = m.flags & 0xff;
    hasher.update(flagBuf);
    hasher.update(m.viewTag);
    hasher.update(m.payload);
  }
  const fullHashHex = bytesToHex(hasher.digest());
  if (clampedPrefix === candidateMemos.length) {
    prefixHashHex = fullHashHex;
  }
  return { prefixHashHex, fullHashHex };
}

/** Clears the session-only negative-only Claim Link prefilter cache (call on wallet lock, seed switch, or ledger-floor reset). */
export function clearSenderBearerScanCache(): void {
  bearerNegCache.clear();
}

/** Returns diagnostic counters for the session-only Claim Link prefilter cache. */
export function getSenderBearerScanCacheStats(): { scopes: number; emptyEntries: number } {
  let emptyEntries = 0;
  for (const v of bearerNegCache.values()) emptyEntries += v.emptyIndices.size;
  return { scopes: bearerNegCache.size, emptyEntries };
}

/** Cold-scans `AudrenLedgerState` for outbound seed-derived Bearer Claim Links funded via zero-KEM
 * `55 B` `SelfBackup` memos (`DEPOSIT_SB`, `SPEND_CHG_SB`, `CONTACT_CH`) using BIP-44 gap scanning,
 * scoped to `(programId, cluster, ledger.epoch)`.
 * The scan ends when `gapLimit` indices in a row were never funded, and for no other reason: a scan cut short could name
 * an index as unused that is in use, and two payments to one index both belong to whoever holds the link. Claimed links
 * count as used.
 *
 * Uses a dispensable session-only per-index negative-only view-tag prefilter cache that preserves
 * exact cold-scan equivalence across arbitrary `startIndex`, `minNextIndex`, `gapLimit`,
 * and `spentNullifiers` calls. */
export function scanSenderBearerLinks(
  masterSeed32: Uint8Array,
  ledger: AudrenLedgerState,
  opts: {
    cluster: string;
    programId?: string | Uint8Array;
    spentNullifiers?: ReadonlySet<string> | ImtClient;
    /** Where to begin. Links before it are not listed. To get only the next free index, begin at your own record's. */
    startIndex?: number | bigint;
    /** Defaults to `BEARER_LINK_GAP_LIMIT`. */
    gapLimit?: number;
    /**
     * Highest link index this sender has already handed out, plus one, from the sender's own durable
     * record. Unused indices below it do not count towards `gapLimit`. While `PoolConfig` authenticates
     * covered memo prefixes via rolling SHA-256, mutable active pages, uncovered records, and unanchored
     * or stale ledger sources can still omit an in-flight or recent funding memo; with this floor a
     * hidden or pending memo can never make `nextUnusedIndex` point at an index that was already used.
     */
    minNextIndex?: number | bigint;
    /** Enable session-only per-index negative-only prefilter cache (default `true`; set `false` for forced cold scan). */
    useSessionCache?: boolean;
  },
): { links: DiscoveredSenderBearerLink[]; nextUnusedIndex: bigint } {
  if (masterSeed32.length !== 32) throw new RangeError("masterSeed must be exactly 32 bytes");
  const cluster = canonicalClusterName(opts?.cluster);
  poolCluster(ledger.config, cluster);
  const start = BigInt(opts.startIndex ?? 0);
  if (start < 0n) throw new RangeError("startIndex must be >= 0");
  const gapLimit = opts.gapLimit ?? BEARER_LINK_GAP_LIMIT;
  if (!Number.isSafeInteger(gapLimit) || gapLimit < 1) throw new RangeError("gapLimit must be a whole number from 1");
  const scope: SenderBearerScope = { cluster, programId: opts.programId, epoch: ledger.epoch };
  const links: DiscoveredSenderBearerLink[] = [];
  let gap = 0;
  let nextUnusedIndex = start;
  const floor = opts.minNextIndex !== undefined ? BigInt(opts.minNextIndex) : 0n;
  const spent: ReadonlySet<string> | ImtClient =
    opts.spentNullifiers ??
    (Array.isArray(ledger.spentNullifiers)
      ? new Set(ledger.spentNullifiers.map((nf) => bytesToHex(nf)))
      : new Set<string>());
  // Pre-filter candidate SelfBackup memos once so empty gap slots run 0 ML-KEM-768 keygens and 0 Poseidon2 hashes!
  const candidateMemos = ledger.memos.filter(
    (m) =>
      m.globalPos < ledger.leaves.length &&
      m.viewTag.length === VIEW_TAG_LEN &&
      m.payload.length === SELF_BACKUP_LEN &&
      (m.flags === MEMO_FLAG.DEPOSIT_SB || m.flags === MEMO_FLAG.SPEND_CHG_SB || m.flags === MEMO_FLAG.CONTACT_CH),
  );

  const useCache = opts.useSessionCache !== false;
  let cacheEntry: BearerNegCacheEntry | null = null;
  if (useCache) {
    const scopeKey = bearerCacheScopeKey(masterSeed32, scope);
    let existing = bearerNegCache.get(scopeKey);
    if (existing) {
      // Refresh LRU position.
      bearerNegCache.delete(scopeKey);
      bearerNegCache.set(scopeKey, existing);
    } else {
      if (bearerNegCache.size >= BEARER_NEG_CACHE_MAX_SCOPES) {
        const oldest = bearerNegCache.keys().next().value;
        if (oldest !== undefined) bearerNegCache.delete(oldest);
      }
      existing = { prefixCount: 0, prefixHashHex: "", emptyIndices: new Map() };
      bearerNegCache.set(scopeKey, existing);
    }

    if (existing.prefixCount > candidateMemos.length || existing.prefixCount === 0) {
      if (existing.prefixCount > candidateMemos.length) {
        existing.emptyIndices.clear();
        existing.prefixCount = 0;
      }
      const { fullHashHex } = hashCandidateMemoPrefix(candidateMemos, 0);
      existing.prefixCount = candidateMemos.length;
      existing.prefixHashHex = fullHashHex;
    } else {
      const { prefixHashHex, fullHashHex } = hashCandidateMemoPrefix(candidateMemos, existing.prefixCount);
      if (prefixHashHex !== existing.prefixHashHex) {
        existing.emptyIndices.clear();
      }
      existing.prefixCount = candidateMemos.length;
      existing.prefixHashHex = fullHashHex;
    }
    cacheEntry = existing;
  }

  for (let linkIndex = start; gap < gapLimit; linkIndex++) {
    const bearerSeed = deriveSenderBearerSeed(masterSeed32, linkIndex, scope);
    const idSeed = sha256Slices(BEARER_ID_TAG, bearerSeed);
    const selfBackupKey = sha256Slices(SELF_BK_TAG, idSeed);
    const certifiedCount = cacheEntry ? (cacheEntry.emptyIndices.get(linkIndex) ?? 0) : 0;
    let viewTagHit = false;
    for (let mi = certifiedCount; mi < candidateMemos.length; mi++) {
      const m = candidateMemos[mi];
      const okm = hkdfSha256(selfBackupKey, m.payload.subarray(0, 12), SELF_BACKUP_HKDF_INFO, 67);
      if (((m.viewTag[0] ^ okm[64]) | (m.viewTag[1] ^ okm[65]) | (m.viewTag[2] ^ okm[66])) === 0) {
        viewTagHit = true;
        break;
      }
    }
    if (!viewTagHit) {
      if (cacheEntry) {
        if (!cacheEntry.emptyIndices.has(linkIndex) && cacheEntry.emptyIndices.size >= BEARER_NEG_CACHE_MAX_INDICES_PER_SCOPE) {
          const oldestIdx = cacheEntry.emptyIndices.keys().next().value;
          if (oldestIdx !== undefined) cacheEntry.emptyIndices.delete(oldestIdx);
        }
        cacheEntry.emptyIndices.set(linkIndex, candidateMemos.length);
      }
      if (linkIndex >= floor) gap += 1;
      continue;
    }
    // Positive hit (including false-positive view tag): NEVER cache `linkIndex`!
    if (cacheEntry) cacheEntry.emptyIndices.delete(linkIndex);
    const { wallet } = deriveBearerNoteKeys(bearerSeed);
    const { notes: allNotes, unspent: unspentNotes } = wallet.recoverFromLedger(ledger, { spentNullifiers: spent });
    if (allNotes.length === 0) {
      if (linkIndex >= floor) gap += 1;
      continue;
    }
    gap = 0;
    nextUnusedIndex = linkIndex + 1n;
    const assetHint = assetIdToBytes(allNotes[0].assetId).slice(0, 2);
    const link = encodeBearerLink(bearerSeed, assetHint);
    const totalUnspentByAssetHex: Record<string, bigint> = {};
    for (const note of unspentNotes) {
      const key = bytesToHex(assetIdToBytes(note.assetId));
      totalUnspentByAssetHex[key] = (totalUnspentByAssetHex[key] ?? 0n) + note.amount;
    }
    links.push({
      linkIndex,
      status: unspentNotes.length > 0 ? "claimable" : "claimed",
      link,
      urlFragment: `#claim=${link}`,
      bearerSeed,
      assetHint,
      wallet,
      allNotes,
      unspentNotes,
      totalUnspentByAssetHex,
    });
  }
  return { links, nextUnusedIndex: nextUnusedIndex > floor ? nextUnusedIndex : floor };
}

/** Deterministic bearer key + note `rho` derivation matching Rust `derive_bearer_keys`. */
export function deriveBearerNoteKeys(bearerSeed32: Uint8Array): {
  wallet: AudrenWallet;
  rho: DigestKb;
} {
  if (bearerSeed32.length !== 32) throw new RangeError("bearerSeed must be exactly 32 bytes");
  const idSeed = sha256Slices(BEARER_ID_TAG, bearerSeed32);
  const wallet = AudrenWallet.fromSeed(idSeed);
  const rho = digestFromSeed("AUDR-BEARER-RHO|", bearerSeed32);
  return { wallet, rho };
}

/** Creates a fresh zero-KEM portable bearer claim link (`audb1…`) for any token (or native SOL). */
export function createBearerClaimLink(
  asset: AssetRef,
  bearerSeed?: Uint8Array,
): BearerClaimLinkCreated {
  const seed = bearerSeed ? bearerSeed.slice() : crypto.getRandomValues(new Uint8Array(32));
  if (seed.length !== 32) throw new RangeError("bearerSeed must be exactly 32 bytes");
  const assetId = deriveAssetId(asset.mint, asset.decimals, asset.attempt);
  const assetHint = assetIdToBytes(assetId).slice(0, 2);
  const link = encodeBearerLink(seed, assetHint);
  const { wallet } = deriveBearerNoteKeys(seed);
  return {
    link,
    urlFragment: `#claim=${link}`,
    bearerSeed: seed,
    assetHint,
    assetId,
    wallet,
  };
}

export function extractBearerLinkFromUrl(input: string): { link: string; viaFragment: boolean } | null {
  const trimmed = input.trim();
  if (!trimmed) return null;
  if (decodeBearerLink(trimmed)) return { link: trimmed, viaFragment: false };
  const hashIdx = trimmed.indexOf("#");
  if (hashIdx >= 0) {
    const frag = trimmed.slice(hashIdx + 1);
    const params = new URLSearchParams(frag);
    const candidate = params.get("claim") ?? params.get("link") ?? frag.replace(/^\/+/, "");
    if (candidate && decodeBearerLink(candidate)) return { link: candidate, viaFragment: true };
  }
  return null;
}

/** Encodes a `55 B` zero-KEM memo directly to the bearer wallet (`0x03 DepositMasp` or `0x04 SpendMasp`). */
export function sealBearerFundingMemo(
  bearerWallet: AudrenWallet,
  amount: bigint,
  assetId: AssetIdKb,
  nonce12?: Uint8Array,
  invRef?: Uint8Array | string,
): { rho: DigestKb; cm: DigestKb; viewTag: Uint8Array; backup55: Uint8Array } {
  return nonce12
    ? sealSelfBackupDeterministic(bearerWallet.selfBackupKey, bearerWallet.ownerPk, amount, assetId, nonce12, invRef)
    : sealSelfBackupRandom(bearerWallet.selfBackupKey, bearerWallet.ownerPk, amount, assetId, invRef);
}

export interface BearerClaimLinkInspection {
  status: "claimable" | "claimed_or_empty";
  link: string;
  wallet: AudrenWallet;
  assetHint: Uint8Array;
  unspentNotes: RecoveredNote[];
  /** The same notes, as one transaction each can take them: one or two of the same token. Take all of them to empty the link. */
  spends: RecoveredNote[][];
  totalByAssetHex: Record<string, bigint>;
}

/** Decodes an `audb1…` claim link and inspects its live claimable notes directly against a verified `AudrenLedgerState`. */
export function inspectBearerClaimLink(
  linkOrUrl: string,
  ledger: AudrenLedgerState,
  spentNullifiers?: ReadonlySet<string> | ImtClient,
): BearerClaimLinkInspection {
  const extracted = extractBearerLinkFromUrl(linkOrUrl);
  if (!extracted) throw new Error("Invalid audb1 bearer claim link or URL fragment");
  const dec = decodeBearerLink(extracted.link);
  if (!dec) throw new Error("Invalid audb1 Bech32m checksum");
  const { wallet } = deriveBearerNoteKeys(dec.bearerSeed);
  const { unspent: unspentNotes } = wallet.recoverFromLedger(ledger, { spentNullifiers });
  const totalByAssetHex: Record<string, bigint> = {};
  const spends: RecoveredNote[][] = [];
  const halfFull = new Map<string, RecoveredNote[]>();
  for (const note of unspentNotes) {
    const key = bytesToHex(assetIdToBytes(note.assetId));
    totalByAssetHex[key] = (totalByAssetHex[key] ?? 0n) + note.amount;
    const pair = halfFull.get(key);
    if (pair) {
      pair.push(note);
      halfFull.delete(key);
    } else {
      const spend = [note];
      spends.push(spend);
      halfFull.set(key, spend);
    }
  }
  return {
    status: unspentNotes.length > 0 ? "claimable" : "claimed_or_empty",
    link: extracted.link,
    wallet,
    assetHint: dec.assetHint,
    unspentNotes,
    spends,
    totalByAssetHex,
  };
}
