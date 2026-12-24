/**
 * Unified Zero-Indexer Portfolio Discovery & Seed-Only Wallet Recovery.
 *
 * Recovers a user's Audren portfolio from ONLY their 32-byte `masterSeed` + any standard Solana RPC
 * (zero required Gateway, zero external indexer, zero localStorage):
 *   1. Verified `AudrenLedgerState` (Vault notes, grouped balances by asset, incoming Contact Channels)
 *   2. Active Spending Cards across scanned nonces (`0..maxNonce-1`, paginated via `startNonce`) across
 *      all assets, `inactivitySlots`, and custom `reclaimDest`s (precomputed 1-hash-per-card matcher +
 *      batched balances + cold reclaim without the WOTS+ tree + lazy WOTS+ signer)
 *   3. Deterministic outbound Bearer Claim Links (`audb1…`, both `claimable` and `claimed`, with `nextUnusedIndex`)
 *   4. Open or expired 2-TX Private DeFi Escrow Tickets (`AUDRTKT1`) matched 100% locally via privacy-preserving
 *      `AUDRTKT1` `getProgramAccounts` (ZERO spent nullifiers sent to the RPC by default!)
 *   5. Optional verified `StealthDir` (`aud1…` short address matching this Vault's `ownerPk`)
 *
 * Every primitive is also exported individually so apps can call any piece standalone or build raw zero-SDK clients.
 * For outgoing Contact Channel recovery per recipient, call `recoverOutgoingContactChannel(...)`.
 */

import { encodeCompactAddress } from "./address.js";
import { scanSenderBearerLinks, type DiscoveredSenderBearerLink } from "./bearer.js";
import {
  CARD_NUMBERS,
  PqSpendingCard,
  clusterCardNonceOffset,
  computeCardConfigHash,
  deriveCardId,
  deriveCardSeedsFromMaster,
  deriveLegacyNativeSolCardId,
  matchCardAccountToMasterSeed,
  precomputeCardNonceSeeds,
  signCardColdReclaim,
} from "./card.js";
import {
  ASSET_KIND,
  CARD_ACCOUNT_SIZE,
  CARD_MAX_TAPS,
  CHECKPOINT_RING_SIZE,
  COMPACT_MEMO_CAP,
  COMPACT_MEMO_PAGE_SIZE,
  CT_PAGE_CAP,
  CT_PAGE_SIZE,
  DEFAULT_PROGRAM_ID,
  DEFI_TICKET_SIZE,
  LEAF_PAGE_SIZE,
  MAGIC,
  MASP_POOL_SIZE,
  NF_PAGE_SIZE,
  POOL_CFG_AUTH_VERSION_V1,
  POOL_CONFIG_SIZE,
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  WSOL_MINT,
} from "./constants.js";
import {
  MAX_PROOF_ENVELOPE_BYTES,
  PAYMENT_RECEIPT_VERSION,
  SELECTIVE_DISCLOSURE_BUNDLE_VERSION,
  extractTxViewKeyFromUrl,
  verifyPaymentReceiptOnChain,
  verifySelectiveDisclosureBundleOnChain,
  type OnChainBundleVerification,
  type OnChainReceiptVerification,
  type PaymentReceiptEnvelope,
  type SelectiveDisclosureBundle,
} from "./disclosure.js";
import type { AudrenGatewayClient } from "./gateway-client.js";
import {
  associatedTokenAddress,
  base58Decode,
  base58Encode,
  bytesEqual,
  bytesToHex,
  cardAtaPda,
  cardPda,
  checkpointRingPda,
  ctPagePda,
  defiTicketPda,
  deriveAssetId,
  escrowAuthPda,
  maspPoolPda,
  memoPagePda,
  poolConfigPda,
  pubkeyBytes,
  sha256Slices,
  stealthDirPda,
  utf8,
} from "./pda.js";
import { sanitizeRemoteText } from "./http.js";
import { assetIdToBytes, digestEqual, digestToBytes, type AssetIdKb } from "./poseidon2.js";
import { base64ToBytes, scanProgramAccountsInRanges } from "./solana-tx.js";
import { getWellKnownTokens } from "./tokens.js";
import {
  AudrenLedgerState,
  AudrenWallet,
  computeLedgerSnapshotId,
  parseAssetVault,
  parseCardState,
  parseDefiTicket,
  parseMaspPool,
  parsePoolConfig,
  parseStealthDir,
  scanLedgerWithFvk,
  scanLedgerWithIvk,
  type GmaRpcAccountReader,
  type LedgerFloors,
  type ParsedCardAccount,
  type ParsedDefiTicket,
  type ParsedStealthDir,
  type RecoveredNote,
} from "./trees.js";
import { FullViewingKey, IncomingViewingKey, type ContactChannel } from "./xwing.js";

export type AudrenClusterId = "mainnet-beta" | "devnet" | "localnet";

/** Minimal Solana RPC interface compatible with `SolanaRpcClient` or any custom `@solana/kit` / `@solana/web3.js` adapter. */
export interface PortfolioRpcReader extends GmaRpcAccountReader {
  getSlot?(commitment?: "processed" | "confirmed" | "finalized"): Promise<number>;
  getBalance?(pubkey: string, commitment?: "processed" | "confirmed" | "finalized"): Promise<bigint>;
  getMinimumBalanceForRentExemption?(dataLen: number): Promise<bigint>;
  getProgramAccounts?(
    programId: string,
    opts?: {
      filters?: Array<{ dataSize: number } | { memcmp: { offset: number; bytes: string } }>;
      commitment?: "processed" | "confirmed" | "finalized";
    },
  ): Promise<Array<{ pubkey: string; lamports: bigint; owner: string; executable: boolean; data: Uint8Array }>>;
}

export interface PortfolioKnownAsset {
  mint: string;
  symbol?: string;
  decimals?: number;
  tokenProgram?: string;
  /** MUST be explicitly `true` for Native SOL (`assetKind = 0`) and `false`/omitted for SPL `WSOL_MINT` (`assetKind = 1`)! */
  isNativeSol?: boolean;
  isToken2022?: boolean;
  assetId?: AssetIdKb;
}

export interface PortfolioAssetBalance {
  assetId: AssetIdKb;
  assetIdHex: string;
  totalAtomic: bigint;
  noteCount: number;
  notes: RecoveredNote[];
  isNativeSol: boolean;
  mint?: string;
  symbol?: string;
  decimals?: number;
  tokenProgram?: string;
  isToken2022?: boolean;
}

const SOL_ASSET_ID = deriveAssetId(new Uint8Array(32));
const SOL_ASSET_HEX = bytesToHex(assetIdToBytes(SOL_ASSET_ID));

/**
 * Group unspent Vault notes by `assetId` with exact `bigint` totals and optional mint/symbol metadata.
 * Preserves distinct Native SOL (`assetKind = 0`) vs SPL Wrapped SOL (`WSOL_MINT`, `assetKind = 1`) identities.
 */
export function summarizeUnspentBalances(
  unspent: readonly RecoveredNote[],
  opts?: { cluster?: AudrenClusterId; knownAssets?: readonly PortfolioKnownAsset[] },
): PortfolioAssetBalance[] {
  const byAsset = new Map<string, { assetId: AssetIdKb; totalAtomic: bigint; notes: RecoveredNote[] }>();
  for (const n of unspent) {
    const key = bytesToHex(assetIdToBytes(n.assetId));
    const cur = byAsset.get(key);
    if (cur) {
      cur.totalAtomic += n.amount;
      cur.notes.push(n);
    } else {
      byAsset.set(key, { assetId: n.assetId, totalAtomic: n.amount, notes: [n] });
    }
  }

  const metaByHex = new Map<string, PortfolioKnownAsset>();
  metaByHex.set(SOL_ASSET_HEX, {
    mint: WSOL_MINT,
    symbol: "SOL",
    decimals: 9,
    tokenProgram: SPL_TOKEN_PROGRAM_ID,
    isNativeSol: true,
    isToken2022: false,
    assetId: SOL_ASSET_ID,
  });
  for (const wk of getWellKnownTokens(opts?.cluster ?? "mainnet-beta")) {
    const aid = deriveAssetId(wk.mint);
    const hex = bytesToHex(assetIdToBytes(aid));
    if (hex === SOL_ASSET_HEX) continue;
    metaByHex.set(hex, {
      mint: wk.mint,
      symbol: wk.mint === WSOL_MINT ? "WSOL" : wk.symbol,
      decimals: wk.decimals,
      tokenProgram: wk.tokenProgram,
      isNativeSol: false,
      isToken2022: wk.isToken2022,
      assetId: aid,
    });
  }
  for (const custom of opts?.knownAssets ?? []) {
    const aid = custom.assetId ?? (custom.isNativeSol ? SOL_ASSET_ID : deriveAssetId(custom.mint));
    const hex = bytesToHex(assetIdToBytes(aid));
    metaByHex.set(hex, { ...metaByHex.get(hex), ...custom, assetId: aid });
  }

  return Array.from(byAsset.entries())
    .map(([assetIdHex, entry]) => {
      const meta = metaByHex.get(assetIdHex);
      const isNativeSol = assetIdHex === SOL_ASSET_HEX;
      return {
        assetId: entry.assetId,
        assetIdHex,
        totalAtomic: entry.totalAtomic,
        noteCount: entry.notes.length,
        notes: entry.notes,
        isNativeSol,
        mint: meta?.mint,
        symbol: meta?.symbol,
        decimals: meta?.decimals,
        tokenProgram: meta?.tokenProgram,
        isToken2022: meta?.isToken2022,
      };
    })
    .sort((a, b) => (a.isNativeSol ? -1 : b.isNativeSol ? 1 : a.assetIdHex.localeCompare(b.assetIdHex)));
}

/**
 * Fetch and verify `AudrenLedgerState` from an optional community Gateway's public
 * `GET /v1/ledger/pages` endpoint (zero user keys or filters sent to the Gateway!).
 *
 * Security model:
 * - Pins `snapshotNextSeq` across paginated requests so pages from different snapshots can never be mixed.
 * - Verifies `LeafPage`s against `MaspPool.roots`, `NullifierPage`s against `MaspPool.nfCount`, and exact
 *   `CompactMemoPage`/`CiphertextPage` counts against `PoolConfig` via `AudrenLedgerState.fromGmaVerified(...)`.
 * - **When `opts.rpc` is supplied (REQUIRED for trustless consensus verification):**
 *   1. Cross-checks live `MaspPool` (exact `nextSeq`, `nfCount`, `sealedCount`, `digits`, `activeBasePos`,
 *      and every forest root) AND live `PoolConfig` (`activeMemoPage`, `activeCtPage`, and rolling SHA-256
 *      `memoChainHead` / `ctChainHead` / authenticated counts) directly against Solana RPC
 *      — failing closed if the Gateway is stale, ahead, or equivocating!
 *   2. Re-fetches the mutable active `CompactMemoPage` & `CiphertextPage` directly from `opts.rpc` so a
 *      Gateway can never withhold recent memos or X-Wing mails!
 *   3. Verifies every touched `ImtShard` root directly against `opts.rpc` (unless `verifyTouchedShards === false`).
 *   4. Reads the `CheckpointRing` from `opts.rpc`, so spend anchors never come from Gateway-supplied bytes.
 * - Without `opts.rpc`, the result is only self-consistent with the Gateway's own `MaspPool` and `PoolConfig`
 *   (unverified against Solana consensus).
 * - The program and epoch are ALWAYS the caller's (`opts.programId ?? DEFAULT_PROGRAM_ID`, `opts.epoch ?? 0`); a
 *   Gateway that names any other program or epoch is rejected, so it can never steer verification to a pool of its own.
 * - Independently sourced `PoolConfig` chain heads authenticate the exact covered historical `CompactMemoPage` and
 *   `CiphertextPage` prefixes; mutable active pages and any uncovered records are fetched from the trusted RPC.
 *   A dishonest RPC supplying both anchors and pages can still present a stale or forked view, providers can refuse
 *   service, and commitments cannot force a sender to encrypt a usable memo. Always pass the `floors` of your last
 *   verified sync so a stale snapshot is refused.
 */
export async function syncLedgerFromGateway(
  gatewayClient: Pick<AudrenGatewayClient, "ledgerPages">,
  opts?: {
    rpc?: GmaRpcAccountReader;
    programId?: string;
    epoch?: number;
    commitment?: string;
    pageLimit?: number;
    maxRequests?: number;
    /** Base backoff delay (ms) after a `409 SNAPSHOT_CHANGED` before restarting pagination (default `350`, scales linearly up to `2500`). */
    snapshotRetryDelayMs?: number;
    verifyTouchedShards?: boolean;
    /** High-water marks persisted from an earlier verified sync; a snapshot behind any of them is rejected as stale. */
    floors?: LedgerFloors;
  },
): Promise<AudrenLedgerState> {
  const limit = Math.min(100, Math.max(1, opts?.pageLimit ?? 50));
  const maxReqs = Math.min(200, Math.max(1, opts?.maxRequests ?? 64));
  let fromLeafPage = 0;
  let fromNfPage = 0;
  let fromMemoPage = 0;
  let fromCtPage = 0;
  let pinnedSnapshotNextSeq: number | undefined;
  let pinnedSnapshotId: string | undefined;

  let poolData: Uint8Array | null = null;
  let cfgData: Uint8Array | null = null;
  let ckptData: Uint8Array | null = null;
  const expectedProgramId = opts?.programId ?? DEFAULT_PROGRAM_ID;
  const expectedEpoch = opts?.epoch ?? 0;
  let expectedLeafCount = 0;
  let expectedNfCount = 0;
  let expectedMemoCount = 0;
  let expectedCtCount = 0;

  const leafMap = new Map<number, Uint8Array>();
  const nfMap = new Map<number, Uint8Array>();
  const memoMap = new Map<number, Uint8Array | null>();
  const ctMap = new Map<number, Uint8Array | null>();

  const resetPagination = () => {
    fromLeafPage = 0;
    fromNfPage = 0;
    fromMemoPage = 0;
    fromCtPage = 0;
    pinnedSnapshotNextSeq = undefined;
    pinnedSnapshotId = undefined;
    poolData = null;
    cfgData = null;
    ckptData = null;
    expectedLeafCount = 0;
    expectedNfCount = 0;
    expectedMemoCount = 0;
    expectedCtCount = 0;
    leafMap.clear();
    nfMap.clear();
    memoMap.clear();
    ctMap.clear();
  };

  let completedPagination = false;
  let lastSnapshotShiftError: Error | null = null;
  let snapshotShifts = 0;
  const maxSnapshotShifts = 12;
  const baseRetryDelayMs = Math.max(0, Math.min(5_000, opts?.snapshotRetryDelayMs ?? 350));
  for (let reqNum = 0; reqNum < maxReqs; reqNum++) {
    let resp: Awaited<ReturnType<Pick<AudrenGatewayClient, "ledgerPages">["ledgerPages"]>>;
    try {
      resp = await gatewayClient.ledgerPages({
        fromLeafPage,
        fromNfPage,
        fromMemoPage,
        fromCtPage,
        ...(pinnedSnapshotNextSeq !== undefined ? { snapshotNextSeq: pinnedSnapshotNextSeq } : {}),
        ...(pinnedSnapshotId !== undefined ? { snapshotId: pinnedSnapshotId } : {}),
        limit,
      });
    } catch (err) {
      const status = typeof (err as { status?: unknown })?.status === "number" ? (err as { status: number }).status : 0;
      const code = typeof (err as { code?: unknown })?.code === "string" ? (err as { code: string }).code : "";
      const isShift = status === 409 && (code === "SNAPSHOT_CHANGED" || code === "" || /snapshot/i.test(String(err)));
      if (isShift && pinnedSnapshotId !== undefined && snapshotShifts < maxSnapshotShifts && reqNum + 1 < maxReqs) {
        snapshotShifts += 1;
        lastSnapshotShiftError = err instanceof Error ? err : new Error(String(err));
        resetPagination();
        const delayMs = Math.min(2_500, baseRetryDelayMs * snapshotShifts);
        if (delayMs > 0) {
          await new Promise<void>((resolve) => setTimeout(resolve, delayMs));
        }
        continue;
      }
      throw err;
    }
    if (resp.programId !== expectedProgramId) {
      throw new Error(`Gateway serves a different program than ${expectedProgramId}`);
    }
    if (resp.epoch !== expectedEpoch) {
      throw new Error(`Gateway epoch mismatch: expected epoch ${expectedEpoch}`);
    }

    const respPoolData = base64ToBytes(resp.poolBase64, MASP_POOL_SIZE);
    const respCfgData = base64ToBytes(resp.configBase64, POOL_CONFIG_SIZE);
    const respPool = parseMaspPool(respPoolData);
    const respCfg = parsePoolConfig(respCfgData);
    const derivedSnapId = computeLedgerSnapshotId(expectedProgramId, respPool, respCfg);
    if (resp.snapshotId !== undefined && resp.snapshotId !== derivedSnapId) {
      throw new Error(`Gateway snapshotId mismatch: header reported ${resp.snapshotId}, decoded accounts hash to ${derivedSnapId}`);
    }
    const respSnapSeq = resp.snapshotNextSeq ?? resp.nextSeq;
    if (respSnapSeq !== respPool.nextSeq) {
      throw new Error(
        `Gateway snapshot shifted or inconsistent: snapshotNextSeq=${respSnapSeq} does not match decoded MaspPool.nextSeq=${respPool.nextSeq}`,
      );
    }
    if (pinnedSnapshotId === undefined) {
      pinnedSnapshotNextSeq = respSnapSeq;
      pinnedSnapshotId = derivedSnapId;
    } else if (respSnapSeq !== pinnedSnapshotNextSeq || derivedSnapId !== pinnedSnapshotId) {
      lastSnapshotShiftError = new Error(
        `Gateway snapshot shifted mid-pagination (expected snapshotNextSeq=${pinnedSnapshotNextSeq}, snapshotId=${pinnedSnapshotId}; got ${respSnapSeq}, ${derivedSnapId})`,
      );
      if (reqNum + 1 >= maxReqs) throw lastSnapshotShiftError;
      resetPagination();
      continue;
    }

    poolData = respPoolData;
    cfgData = respCfgData;
    ckptData = resp.checkpointRingBase64 ? base64ToBytes(resp.checkpointRingBase64, CHECKPOINT_RING_SIZE) : null;
    expectedLeafCount = resp.leafPageCount;
    expectedNfCount = resp.nfPageCount;
    expectedMemoCount = resp.memoPageCount;
    expectedCtCount = resp.ctPageCount;

    for (const p of resp.leafPages) leafMap.set(p.pageId, base64ToBytes(p.dataBase64, LEAF_PAGE_SIZE));
    for (const p of resp.nfPages) nfMap.set(p.pageId, base64ToBytes(p.dataBase64, NF_PAGE_SIZE));
    for (const p of resp.memoPages) {
      memoMap.set(p.pageId, p.dataBase64 ? base64ToBytes(p.dataBase64, COMPACT_MEMO_PAGE_SIZE) : null);
    }
    for (const p of resp.ctPages) ctMap.set(p.pageId, p.dataBase64 ? base64ToBytes(p.dataBase64, CT_PAGE_SIZE) : null);

    if (!resp.hasMore) {
      completedPagination = true;
      break;
    }
    const advanced =
      resp.nextCursor.fromLeafPage > fromLeafPage ||
      resp.nextCursor.fromNfPage > fromNfPage ||
      resp.nextCursor.fromMemoPage > fromMemoPage ||
      resp.nextCursor.fromCtPage > fromCtPage;
    if (!advanced) throw new Error("Gateway ledgerPages pagination stalled without advancing nextCursor");
    fromLeafPage = resp.nextCursor.fromLeafPage;
    fromNfPage = resp.nextCursor.fromNfPage;
    fromMemoPage = resp.nextCursor.fromMemoPage;
    fromCtPage = resp.nextCursor.fromCtPage;
  }

  if (!completedPagination) {
    throw lastSnapshotShiftError ?? new Error(`Gateway ledgerPages exceeded maxRequests=${maxReqs} without completing snapshot`);
  }

  if (!poolData || !cfgData) {
    throw new Error("Gateway ledgerPages returned empty MaspPool/PoolConfig");
  }

  const gwPool = parseMaspPool(poolData);
  const gwCfg = parsePoolConfig(cfgData);
  if (gwPool.epoch !== expectedEpoch) {
    throw new Error(`Gateway MaspPool epoch mismatch: expected epoch ${expectedEpoch}, got epoch ${gwPool.epoch}`);
  }

  if (expectedMemoCount !== gwCfg.activeMemoPage + 1) {
    throw new Error(
      `Gateway memoPageCount (${expectedMemoCount}) != PoolConfig.activeMemoPage + 1 (${gwCfg.activeMemoPage + 1})`,
    );
  }
  if (expectedCtCount !== gwCfg.activeCtPage + 1) {
    throw new Error(
      `Gateway ctPageCount (${expectedCtCount}) != PoolConfig.activeCtPage + 1 (${gwCfg.activeCtPage + 1})`,
    );
  }

  const leafPages: Uint8Array[] = [];
  for (let i = 0; i < expectedLeafCount; i++) {
    const page = leafMap.get(i);
    if (!page) throw new Error(`Incomplete Gateway response: missing LeafPage #${i}`);
    leafPages.push(page);
  }
  const nfPages: Uint8Array[] = [];
  for (let i = 0; i < expectedNfCount; i++) {
    const page = nfMap.get(i);
    if (!page) throw new Error(`Incomplete Gateway response: missing NullifierPage #${i}`);
    nfPages.push(page);
  }
  const memoPages: Array<Uint8Array | null> = [];
  for (let i = 0; i < expectedMemoCount; i++) {
    if (!memoMap.has(i)) throw new Error(`Incomplete Gateway response: missing CompactMemoPage #${i}`);
    memoPages.push(memoMap.get(i) ?? null);
  }
  const ctPages: Array<Uint8Array | null> = [];
  for (let i = 0; i < expectedCtCount; i++) {
    if (!ctMap.has(i)) throw new Error(`Incomplete Gateway response: missing CiphertextPage #${i}`);
    ctPages.push(ctMap.get(i) ?? null);
  }

  // Strict consensus verification against live Solana RPC when `opts.rpc` is supplied!
  if (opts?.rpc) {
    const commitment = opts.commitment ?? "confirmed";
    const poolAddr = maspPoolPda(expectedProgramId, gwPool.epoch).address;
    const cfgAddr = poolConfigPda(expectedProgramId, gwPool.epoch).address;
    const activeMemoAddr = memoPagePda(expectedProgramId, gwPool.epoch, gwCfg.activeMemoPage).address;
    const activeCtAddr = ctPagePda(expectedProgramId, gwPool.epoch, gwCfg.activeCtPage).address;
    const ckptAddr = checkpointRingPda(expectedProgramId, gwPool.epoch).address;

    const rpcCheck = await readAccountsBatched(
      opts.rpc,
      [poolAddr, cfgAddr, activeMemoAddr, activeCtAddr, ckptAddr],
      commitment,
    );
    const [onchainPoolAcc, onchainCfgAcc, onchainActiveMemoAcc, onchainActiveCtAcc, onchainCkptAcc] = rpcCheck;
    if (!onchainPoolAcc || (onchainPoolAcc.owner && onchainPoolAcc.owner !== expectedProgramId)) {
      throw new Error(`RPC verification failed: MaspPool (${poolAddr}) missing or wrong owner`);
    }
    if (!onchainCfgAcc || (onchainCfgAcc.owner && onchainCfgAcc.owner !== expectedProgramId)) {
      throw new Error(`RPC verification failed: PoolConfig (${cfgAddr}) missing or wrong owner`);
    }

    const onchainPool = parseMaspPool(onchainPoolAcc.data);
    const onchainCfg = parsePoolConfig(onchainCfgAcc.data);
    if (
      onchainPool.nextSeq !== gwPool.nextSeq ||
      onchainPool.nfCount !== gwPool.nfCount ||
      onchainPool.sealedCount !== gwPool.sealedCount ||
      !bytesEqual(onchainPool.digits, gwPool.digits)
    ) {
      throw new Error(
        `Gateway MaspPool snapshot (nextSeq=${gwPool.nextSeq}, nfCount=${gwPool.nfCount}) does not match live Solana RPC (nextSeq=${onchainPool.nextSeq}, nfCount=${onchainPool.nfCount})`,
      );
    }
    for (let i = 0; i < onchainPool.activeBasePos.length; i++) {
      if (onchainPool.activeBasePos[i] !== gwPool.activeBasePos[i]) {
        throw new Error(`Gateway MaspPool activeBasePos[${i}] diverged from live Solana RPC`);
      }
    }
    for (let i = 0; i < onchainPool.roots.length; i++) {
      if (!digestEqual(onchainPool.roots[i], gwPool.roots[i])) {
        throw new Error(`Gateway MaspPool root[${i}] diverged from live Solana RPC`);
      }
    }
    if (onchainCfg.activeMemoPage !== gwCfg.activeMemoPage || onchainCfg.activeCtPage !== gwCfg.activeCtPage) {
      throw new Error(
        `Gateway PoolConfig active pages (${gwCfg.activeMemoPage}/${gwCfg.activeCtPage}) diverged from live Solana RPC (${onchainCfg.activeMemoPage}/${onchainCfg.activeCtPage})`,
      );
    }

    // Substitute RPC-authoritative mutable active memo & ciphertext pages AND any historical pages containing
    // records not yet covered by PoolConfig's authenticated rolling SHA-256 history heads!
    memoPages[gwCfg.activeMemoPage] =
      onchainActiveMemoAcc && (!onchainActiveMemoAcc.owner || onchainActiveMemoAcc.owner === expectedProgramId)
        ? onchainActiveMemoAcc.data
        : null;
    ctPages[gwCfg.activeCtPage] =
      onchainActiveCtAcc && (!onchainActiveCtAcc.owner || onchainActiveCtAcc.owner === expectedProgramId)
        ? onchainActiveCtAcc.data
        : null;

    const firstUncoveredMemoPage =
      onchainCfg.authVersion === POOL_CFG_AUTH_VERSION_V1
        ? Math.floor(onchainCfg.authMemoCount / COMPACT_MEMO_CAP)
        : 0;
    const firstUncoveredCtPage =
      onchainCfg.authVersion === POOL_CFG_AUTH_VERSION_V1
        ? Math.floor(onchainCfg.authCtCount / CT_PAGE_CAP)
        : 0;
    const uncoveredTargets: Array<{ kind: "memo" | "ct"; pageId: number; address: string }> = [];
    for (let p = firstUncoveredMemoPage; p < onchainCfg.activeMemoPage; p++) {
      uncoveredTargets.push({ kind: "memo", pageId: p, address: memoPagePda(expectedProgramId, gwPool.epoch, p).address });
    }
    for (let p = firstUncoveredCtPage; p < onchainCfg.activeCtPage; p++) {
      uncoveredTargets.push({ kind: "ct", pageId: p, address: ctPagePda(expectedProgramId, gwPool.epoch, p).address });
    }
    if (uncoveredTargets.length > 0) {
      const uncoveredAccs = await readAccountsBatched(
        opts.rpc,
        uncoveredTargets.map((t) => t.address),
        commitment,
      );
      for (let i = 0; i < uncoveredTargets.length; i++) {
        const t = uncoveredTargets[i];
        const acc = uncoveredAccs[i];
        const data = acc && (!acc.owner || acc.owner === expectedProgramId) ? acc.data : null;
        if (t.kind === "memo") memoPages[t.pageId] = data;
        else ctPages[t.pageId] = data;
      }
    }

    poolData = onchainPoolAcc.data;
    cfgData = onchainCfgAcc.data;
    ckptData =
      onchainCkptAcc && (!onchainCkptAcc.owner || onchainCkptAcc.owner === expectedProgramId)
        ? onchainCkptAcc.data
        : null;
  }

  const ledger = AudrenLedgerState.fromGmaVerified({
    programId: expectedProgramId,
    poolData,
    cfgData,
    ckptData,
    leafPages,
    nfPages,
    memoPages,
    ctPages,
    floors: opts?.floors,
  });

  if (opts?.rpc && opts.verifyTouchedShards !== false && ledger.spentNullifiers.length > 0) {
    const commitment = opts.commitment ?? "confirmed";
    const touched = Array.from(new Set(ledger.spentNullifiers.map((nf) => nf[0])));
    await ledger.fetchImtShards(opts.rpc, touched, { programId: expectedProgramId, commitment });
    for (const s of touched) {
      const onchain = ledger.imtShards.get(s);
      const local = ledger.imt.shards[s];
      if (!onchain || onchain.nextIdx !== local.nextIdx() || !bytesEqual(onchain.root, local.root())) {
        throw new Error(`ImtShard #${s} mismatch between Gateway NullifierPages and live Solana RPC`);
      }
    }
  }

  return ledger;
}

// =============================================================================
// Spending Card Discovery (one gPA scan matched locally, or opt-in per-address gMA lookup)
// =============================================================================

export interface DiscoveredSpendingCard {
  address: string;
  ataAddress: string;
  status: "active";
  effectiveCardNonce: number;
  displayCardNonce: number;
  nonceOffset: number;
  assetKind: number;
  isNativeSol: boolean;
  isToken2022: boolean;
  mint: string;
  tokenProgram: string;
  decimals: number;
  balance: bigint;
  nextTap: number;
  remainingTaps: number;
  reclaimDest: string;
  inactivitySlots: bigint;
  reclaimAfterSlot: bigint;
  cardId: Uint8Array;
  configHash: Uint8Array;
  recoveryRoot: Uint8Array;
  /** The signing root the account states. Anyone can create a card that carries this wallet's `cardId` and their own root; `openSigner` tells them apart. */
  wotsRoot: Uint8Array;
  cardAccount: ParsedCardAccount;
  /**
   * Builds the 1,024-leaf WOTS+ signer for `0x0F CardPay` or `0x12 CardSwap`, on first use. Throws when the card's
   * signing key is not this wallet's, so call it before sending the card any money.
   */
  openSigner(persistedNextTap?: number): PqSpendingCard;
  /** The deterministic `576 B` signature of `0x11 CardReclaim mode=0`, made without building the WOTS+ tree. */
  signColdReclaim(): Uint8Array;
}

export interface ClosedSpendingCardRef {
  address: string;
  effectiveCardNonce: number;
  displayCardNonce: number;
  nonceOffset: number;
  assetKind: number;
  mint: string;
  reclaimDest: string;
  inactivitySlots: bigint;
  status: "closed";
}

export interface CardDiscoveryResult {
  active: DiscoveredSpendingCard[];
  closed: ClosedSpendingCardRef[];
  method: "gpa" | "gma" | "skipped";
  /** Inclusive display-nonce window searched (`start .. start + count - 1`). Pass `startNonce: start + count` to continue scanning higher nonces. */
  searchedDisplayNonces: { start: number; count: number };
  warnings: string[];
}

function readSplTokenAmount(data: Uint8Array | null | undefined): bigint {
  if (!data || data.length < 72) return 0n;
  return new DataView(data.buffer, data.byteOffset, data.byteLength).getBigUint64(64, true);
}

async function readAccountsBatched(
  rpc: PortfolioRpcReader,
  keys: string[],
  commitment: "processed" | "confirmed" | "finalized" | string,
): Promise<Array<{ data: Uint8Array; owner: string; lamports?: bigint } | null>> {
  if (keys.length === 0) return [];
  const out: Array<{ data: Uint8Array; owner: string; lamports?: bigint } | null> = [];
  for (let off = 0; off < keys.length; off += 100) {
    const batch = keys.slice(off, off + 100);
    if (rpc.getMultipleAccountsRich) {
      out.push(...(await rpc.getMultipleAccountsRich(batch, commitment)));
    } else if (rpc.getMultipleAccounts) {
      const raw = await rpc.getMultipleAccounts(batch, commitment);
      out.push(...raw.map((d) => (d ? { data: d, owner: "" } : null)));
    } else {
      out.push(...(await Promise.all(batch.map((k) => rpc.getAccountInfo(k, commitment)))));
    }
  }
  return out;
}

/** Up to this many token cards in the pool, every card token account is read (perfect cover). */
const CARD_BALANCE_READ_ALL_LIMIT = 1024;
/** Above that, the wallet's own card token accounts are read together with about one in this many of the others. */
const CARD_BALANCE_COVER_ONE_IN = 8;

/**
 * Chooses which card token accounts to read so the request does not single out this wallet's cards.
 * A companion account is read when its hash under a key derived from the seed falls below a fixed
 * threshold. Membership depends only on the account and the seed, never on how many cards exist, so
 * a companion read once is read on every later sync and repeated requests cannot be intersected
 * down to this wallet's cards as the pool grows.
 */
function cardBalanceCoverSet(masterSeed32: Uint8Array, all: ReadonlySet<string>, owned: readonly string[]): string[] {
  if (all.size <= CARD_BALANCE_READ_ALL_LIMIT) return Array.from(all).sort();
  const key = sha256Slices(utf8("AUDR-CARD-BALANCE-COVER|"), masterSeed32);
  const threshold = Math.floor(0x1_0000_0000 / CARD_BALANCE_COVER_ONE_IN);
  const companions: string[] = [];
  for (const a of all) {
    const h = sha256Slices(key, utf8(a));
    const rank = ((h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3]) >>> 0;
    if (rank < threshold) companions.push(a);
  }
  return Array.from(new Set([...owned, ...companions])).sort();
}

/** Rent of a 288-byte card at 6,960 lamports per byte, above what Solana charges: without an answer from the RPC the balance shown can be too low, never too high. */
const HIGHEST_CARD_RENT_LAMPORTS = 2_895_360n;

/** The rent a card account keeps, which is not part of what it can spend. */
async function readCardRent(rpc: PortfolioRpcReader, warnings: string[]): Promise<bigint> {
  if (!rpc.getMinimumBalanceForRentExemption) return HIGHEST_CARD_RENT_LAMPORTS;
  try {
    return await rpc.getMinimumBalanceForRentExemption(CARD_ACCOUNT_SIZE);
  } catch (err) {
    warnings.push(
      `Card rent could not be read (${err instanceof Error ? err.message : String(err)}); SOL card balances assume ${HIGHEST_CARD_RENT_LAMPORTS} lamports of rent.`,
    );
    return HIGHEST_CARD_RENT_LAMPORTS;
  }
}

/**
 * Discover active Spending Cards owned by `masterSeed32` within `startNonce .. startNonce + maxNonce - 1`
 * across all assets, `inactivitySlots`, and custom `reclaimDest`s — purely from standard Solana RPC!
 *
 * - **Default (`mode: "gpa"`):** queries `CardAccount` (`AUDRCRD1`, 288 B),
 *   precomputes per-nonce seeds ONCE, matches ownership in 1 SHA-256 per `(card, nonce)` + `recoveryRoot`
 *   verification (zero WOTS+ tree builds!), and fetches all SPL/Token-2022 balances in ONE batched `getMultipleAccounts` call.
 * - **Per-address lookup (`mode: "gma"` only, never automatic):** deterministically scans
 *   `cardPda` candidates for supplied `assets` + `ownerPubkey` across `inactivitySlotsCandidates` with gap limit,
 *   detecting both active `AUDRCRD1` cards and closed `AUDRCDCL` tombstones while keeping Native SOL distinct from SPL `WSOL_MINT`.
 */
export async function discoverSpendingCards(
  masterSeed32: Uint8Array,
  rpc: PortfolioRpcReader,
  opts?: {
    programId?: string;
    cluster?: AudrenClusterId;
    commitment?: "processed" | "confirmed" | "finalized";
    /** `"gpa"` (default) scans all card accounts and matches locally; `"gma"` looks this wallet's card addresses up one by one, which reveals them to the RPC. */
    mode?: "gpa" | "gma";
    startNonce?: number;
    maxNonce?: number;
    nonceOffsets?: readonly number[];
    /** Optional `reclaimDest` filter ONLY if caller wants filtered `gPA` (unfiltered by default for privacy + custom reclaimDests). */
    filterByReclaimDests?: readonly string[];
    /** Wallet owner and assets to derive card addresses from. Required by `mode: "gma"`, ignored by `"gpa"`. */
    ownerPubkey?: string;
    assets?: readonly PortfolioKnownAsset[];
    inactivitySlotsCandidates?: readonly bigint[];
    /** Optional explicit custom `reclaimDest` candidates searched in `mode: "gma"` alongside the default owner / owner-ATA destination. */
    reclaimDestCandidates?: readonly string[];
    gmaGapLimit?: number;
  },
): Promise<CardDiscoveryResult> {
  if (masterSeed32.length !== 32) throw new RangeError("masterSeed must be exactly 32 bytes");
  const programId = opts?.programId ?? DEFAULT_PROGRAM_ID;
  const cluster = opts?.cluster ?? "mainnet-beta";
  const commitment = opts?.commitment ?? "confirmed";
  const mode = opts?.mode ?? "gpa";
  const startNonce = Math.max(0, Math.trunc(opts?.startNonce ?? 0));
  const maxNonce = Math.min(Math.max(1, Math.trunc(opts?.maxNonce ?? CARD_NUMBERS)), 4096);
  const warnings: string[] = [];

  const buildDiscovered = (
    address: string,
    parsed: ParsedCardAccount,
    matched: {
      effectiveCardNonce: number;
      displayCardNonce: number;
      nonceOffset: number;
      cardSeed: Uint8Array;
      recoverySeed: Uint8Array;
    },
    balance: bigint,
  ): DiscoveredSpendingCard => {
    const isNativeSol = parsed.assetKind === ASSET_KIND.NATIVE_SOL;
    const isToken2022 = parsed.assetKind === ASSET_KIND.TOKEN_2022 || parsed.tokProgKey === TOKEN_2022_PROGRAM_ID;
    const ataAddress = isNativeSol ? address : parsed.cardAtaKey;
    const mint = isNativeSol ? WSOL_MINT : parsed.mintKey;
    const cardSeedCopy = matched.cardSeed.slice();
    const recoverySeedCopy = matched.recoverySeed.slice();
    const cardIdCopy = parsed.cardId.slice();
    let cachedSigner: PqSpendingCard | null = null;
    return {
      address,
      ataAddress,
      status: "active",
      effectiveCardNonce: matched.effectiveCardNonce,
      displayCardNonce: matched.displayCardNonce,
      nonceOffset: matched.nonceOffset,
      assetKind: parsed.assetKind,
      isNativeSol,
      isToken2022,
      mint,
      tokenProgram: isNativeSol ? SPL_TOKEN_PROGRAM_ID : parsed.tokProgKey,
      decimals: parsed.decimals,
      balance,
      nextTap: parsed.nextTap,
      remainingTaps: Math.max(0, CARD_MAX_TAPS - parsed.nextTap),
      reclaimDest: parsed.reclaimDest,
      inactivitySlots: parsed.inactivitySlots,
      reclaimAfterSlot: parsed.reclaimAfterSlot,
      cardId: cardIdCopy,
      configHash: parsed.configHash.slice(),
      recoveryRoot: parsed.recoveryRoot.slice(),
      wotsRoot: parsed.wotsRoot.slice(),
      cardAccount: parsed,
      openSigner(persistedNextTap?: number): PqSpendingCard {
        const floor = Math.max(parsed.nextTap, persistedNextTap ?? 0);
        if (!cachedSigner) {
          const signer = PqSpendingCard.fromPersistedState(cardSeedCopy, recoverySeedCopy, cardIdCopy, floor);
          if (!bytesEqual(signer.root, parsed.wotsRoot)) {
            throw new Error(`Card ${address} was created with a signing key that is not this wallet's; do not fund it`);
          }
          cachedSigner = signer;
        } else {
          cachedSigner.advanceMinTap(floor);
        }
        return cachedSigner;
      },
      signColdReclaim(): Uint8Array {
        return signCardColdReclaim(recoverySeedCopy, cardIdCopy, address, parsed.reclaimDest);
      },
    };
  };

  if (mode !== "gma" && typeof rpc.getProgramAccounts === "function") {
    try {
      const magicB58 = base58Encode(utf8(MAGIC.CARD));
      let rawAccounts: Array<{ pubkey: string; lamports: bigint; owner: string; data: Uint8Array }> = [];
      if (opts?.filterByReclaimDests && opts.filterByReclaimDests.length > 0) {
        const uniqDests = Array.from(new Set(opts.filterByReclaimDests));
        const batches = await Promise.all(
          uniqDests.map((dest) =>
            rpc.getProgramAccounts!(programId, {
              commitment,
              filters: [
                { dataSize: CARD_ACCOUNT_SIZE },
                { memcmp: { offset: 0, bytes: magicB58 } },
                { memcmp: { offset: 176, bytes: dest } },
              ],
            }),
          ),
        );
        const byPk = new Map<string, { pubkey: string; lamports: bigint; owner: string; data: Uint8Array }>();
        for (const list of batches) {
          for (const item of list) byPk.set(item.pubkey, item);
        }
        rawAccounts = Array.from(byPk.values());
      } else {
        // Offset 256 is the card's config hash, which the program computes from the card's fixed
        // parameters: choosing its leading bytes costs a hash search per card, unlike the free-form card id.
        const scanAll = rpc.getProgramAccounts.bind(rpc);
        rawAccounts = await scanProgramAccountsInRanges(
          (range) =>
            scanAll(programId, {
              commitment,
              filters: [{ dataSize: CARD_ACCOUNT_SIZE }, { memcmp: { offset: 0, bytes: magicB58 } }, ...(range ? [range] : [])],
            }),
          { prefixOffset: 256, key: (item) => item.pubkey, memo: rpc },
        );
      }

      // Per-nonce seeds are the same for every card, so they are derived once.
      const precomputedSeeds = precomputeCardNonceSeeds(masterSeed32, {
        startNonce,
        maxNonce,
        nonceOffsets: opts?.nonceOffsets,
        cluster,
      });

      const matchedEntries: Array<{
        address: string;
        lamports: bigint;
        parsed: ParsedCardAccount;
        matched: ReturnType<typeof matchCardAccountToMasterSeed> & {};
      }> = [];

      const everyTokenCardAta = new Set<string>();
      for (const acc of rawAccounts) {
        if (acc.owner !== programId || acc.data.length !== CARD_ACCOUNT_SIZE) continue;
        let state;
        try {
          state = parseCardState(acc.data);
        } catch {
          continue;
        }
        if (state.tombstone) continue;
        if (state.assetKind !== ASSET_KIND.NATIVE_SOL) everyTokenCardAta.add(state.cardAtaKey);
        const matched = matchCardAccountToMasterSeed(masterSeed32, state, { precomputedSeeds });
        if (!matched) continue;
        // The address is where the user sends money: take it only if it is the one these card parameters derive.
        if (acc.pubkey !== cardPda(programId, state.cardId, state.configHash).address) continue;
        if (state.assetKind !== ASSET_KIND.NATIVE_SOL && state.cardAtaKey !== cardAtaPda(programId, acc.pubkey).address) continue;
        matchedEntries.push({ address: acc.pubkey, lamports: acc.lamports, parsed: state, matched });
      }

      // The balance read must not tell the RPC which cards are this wallet's: the rent call is always
      // made, and the token accounts requested are a cover set chosen independently of ownership.
      const tokenCardAtas = cardBalanceCoverSet(
        masterSeed32,
        everyTokenCardAta,
        matchedEntries.filter((e) => e.parsed.assetKind !== ASSET_KIND.NATIVE_SOL).map((e) => e.parsed.cardAtaKey),
      );

      const [cardRent, ataInfos] = await Promise.all([
        readCardRent(rpc, warnings),
        tokenCardAtas.length > 0 ? readAccountsBatched(rpc, tokenCardAtas, commitment) : Promise.resolve([]),
      ]);

      const ataBalByKey = new Map<string, bigint>();
      for (let i = 0; i < tokenCardAtas.length; i++) {
        ataBalByKey.set(tokenCardAtas[i], readSplTokenAmount(ataInfos[i]?.data));
      }

      const active = matchedEntries
        .map((e) => {
          const bal =
            e.parsed.assetKind === ASSET_KIND.NATIVE_SOL
              ? e.lamports > cardRent
                ? e.lamports - cardRent
                : 0n
              : (ataBalByKey.get(e.parsed.cardAtaKey) ?? 0n);
          return buildDiscovered(e.address, e.parsed, e.matched, bal);
        })
        .sort((a, b) =>
          a.isNativeSol !== b.isNativeSol
            ? a.isNativeSol
              ? -1
              : 1
            : a.mint.localeCompare(b.mint) || a.displayCardNonce - b.displayCardNonce,
        );

      return { active, closed: [], method: "gpa", searchedDisplayNonces: { start: startNonce, count: maxNonce }, warnings };
    } catch (err) {
      warnings.push(
        `getProgramAccounts card discovery unavailable (${sanitizeRemoteText(err instanceof Error ? err.message : String(err), 200)}). ` +
          'Pass mode: "gma" to look cards up by address instead; that reveals this wallet\'s card addresses to the RPC.',
      );
      return {
        active: [],
        closed: [],
        method: "skipped",
        searchedDisplayNonces: { start: startNonce, count: 0 },
        warnings,
      };
    }
  } else if (mode !== "gma") {
    warnings.push(
      'RPC reader does not implement getProgramAccounts; card discovery skipped. Pass mode: "gma" to look cards up by ' +
        "address instead; that reveals this wallet's card addresses to the RPC.",
    );
    return {
      active: [],
      closed: [],
      method: "skipped",
      searchedDisplayNonces: { start: startNonce, count: 0 },
      warnings,
    };
  }

  // Explicit `mode: "gma"`: per-address lookups of this wallet's own card PDAs. The RPC sees exactly
  // which card addresses this wallet derives, so this path is never taken unless the caller asks for it.
  if (!opts?.ownerPubkey || !opts?.assets || opts.assets.length === 0) {
    warnings.push(
      "Spending Card discovery skipped: gMA lookup requires both `ownerPubkey` and non-empty `assets`.",
    );
    return {
      active: [],
      closed: [],
      method: "skipped",
      searchedDisplayNonces: { start: startNonce, count: 0 },
      warnings,
    };
  }

  const slotsList = opts.inactivitySlotsCandidates ?? [432_000n, 216_000n];
  const offsets = opts.nonceOffsets ?? (cluster === "devnet" ? [1_000_000, 0] : [0]);
  const gmaCount = Math.min(maxNonce, 16);
  // By default scan the entire advertised `gmaCount` window so pagination (`startNonce: start + count`)
  // NEVER skips cards after a nonce gap; only apply early gap termination when explicitly requested
  // via `gmaGapLimit`, and report the actual fully-searched count when early termination occurs.
  const explicitGapLimit = opts.gmaGapLimit !== undefined ? Math.max(1, opts.gmaGapLimit) : null;
  let minFullySearched = gmaCount;
  let stoppedEarly = false;
  const active: DiscoveredSpendingCard[] = [];
  const closed: ClosedSpendingCardRef[] = [];
  const seenPda = new Set<string>();
  const cardRent = await readCardRent(rpc, warnings);

  for (const asset of opts.assets) {
    // Strictly respect explicit `isNativeSol` so SPL Wrapped SOL (`WSOL_MINT`) is NEVER misclassified as Native SOL!
    const isSol = Boolean(asset.isNativeSol);
    const tokProg = asset.tokenProgram ?? (asset.isToken2022 ? TOKEN_2022_PROGRAM_ID : SPL_TOKEN_PROGRAM_ID);
    const assetKind = isSol
      ? ASSET_KIND.NATIVE_SOL
      : tokProg === TOKEN_2022_PROGRAM_ID
        ? ASSET_KIND.TOKEN_2022
        : ASSET_KIND.SPL_TOKEN;
    const mintKey = isSol ? new Uint8Array(32) : pubkeyBytes(asset.mint);
    const defaultReclaimDest = isSol
      ? opts.ownerPubkey
      : associatedTokenAddress(opts.ownerPubkey, asset.mint, tokProg).address;
    const destCandidates = opts.reclaimDestCandidates && opts.reclaimDestCandidates.length > 0
      ? Array.from(new Set([defaultReclaimDest, ...opts.reclaimDestCandidates]))
      : [defaultReclaimDest];

    for (const reclaimDest of destCandidates) {
    for (const nonceOffset of offsets) {
      for (const inactivitySlots of slotsList) {
        let gap = 0;
        let searchedInBranch = 0;
        const deriveCands = (i: number) => {
          const displayCardNonce = startNonce + i;
          const effectiveCardNonce = nonceOffset + displayCardNonce;
          const { cardSeed, recoverySeed, nonce32 } = deriveCardSeedsFromMaster(masterSeed32, effectiveCardNonce);
          const cardIds = [
            deriveCardId({
              cardSeed,
              recoverySeed,
              nonce32,
              assetKind,
              mintKey,
              reclaimDest,
              inactivitySlots,
            }),
          ];
          if (isSol) {
            cardIds.push(
              deriveLegacyNativeSolCardId({
                cardSeed,
                recoverySeed,
                nonce32,
                reclaimDest,
                inactivitySlots,
              }),
            );
          }
          return cardIds.map((cardId) => {
            const signer = PqSpendingCard.fromPersistedState(cardSeed, recoverySeed, cardId, 0);
            const cfgHash = computeCardConfigHash({
              assetKind,
              mintKey,
              wotsRoot: signer.root,
              recoveryRoot: signer.recoveryRoot,
              reclaimDest,
              inactivitySlots,
            });
            const address = cardPda(programId, cardId, cfgHash).address;
            return { displayCardNonce, effectiveCardNonce, cardSeed, recoverySeed, address };
          });
        };

        const precomputedGroups =
          explicitGapLimit === null && rpc.getMultipleAccountsRich
            ? Array.from({ length: gmaCount }, (_, i) => deriveCands(i))
            : null;
        let fetchedRichFlat: Array<{ lamports?: bigint; owner: string; data: Uint8Array } | null> | null = null;
        if (precomputedGroups && rpc.getMultipleAccountsRich) {
          const allAddrs = precomputedGroups.flatMap((g) => g.map((c) => c.address));
          fetchedRichFlat = [];
          for (let off = 0; off < allAddrs.length; off += 100) {
            const batch = await rpc.getMultipleAccountsRich(allAddrs.slice(off, off + 100), commitment);
            fetchedRichFlat.push(...batch);
          }
        }

        let flatIdx = 0;
        for (let i = 0; i < gmaCount; i++) {
          searchedInBranch = i + 1;
          const group = precomputedGroups ? precomputedGroups[i] : deriveCands(i);
          let matchedInNonce = false;
          for (const cand of group) {
            const richAcc = fetchedRichFlat ? fetchedRichFlat[flatIdx++] : undefined;
            if (seenPda.has(cand.address)) {
              matchedInNonce = true;
              continue;
            }
            const acc = fetchedRichFlat ? richAcc : await rpc.getAccountInfo(cand.address, commitment);
            if (!acc || acc.owner !== programId) continue;
            seenPda.add(cand.address);
            let state;
            try {
              state = parseCardState(acc.data);
              if (!isSol && !state.tombstone && state.cardAtaKey !== cardAtaPda(programId, cand.address).address) {
                throw new Error("The card names a token account that is not its own");
              }
            } catch {
              continue;
            }
            matchedInNonce = true;
            if (state.tombstone) {
              closed.push({
                address: cand.address,
                effectiveCardNonce: cand.effectiveCardNonce,
                displayCardNonce: cand.displayCardNonce,
                nonceOffset,
                assetKind,
                mint: isSol ? WSOL_MINT : asset.mint,
                reclaimDest,
                inactivitySlots,
                status: "closed",
              });
            } else {
              let bal = 0n;
              if (isSol) {
                const lam = acc.lamports ?? (rpc.getBalance ? await rpc.getBalance(cand.address, commitment) : 0n);
                bal = lam > cardRent ? lam - cardRent : 0n;
              } else {
                const ataAcc = await rpc.getAccountInfo(state.cardAtaKey, commitment);
                bal = readSplTokenAmount(ataAcc?.data);
              }
              active.push(
                buildDiscovered(
                  cand.address,
                  state,
                  {
                    effectiveCardNonce: cand.effectiveCardNonce,
                    displayCardNonce: cand.displayCardNonce,
                    nonceOffset,
                    cardSeed: cand.cardSeed,
                    recoverySeed: cand.recoverySeed,
                  },
                  bal,
                ),
              );
            }
          }
          if (matchedInNonce) {
            gap = 0;
          } else {
            gap += 1;
            if (explicitGapLimit !== null && gap >= explicitGapLimit) {
              stoppedEarly = true;
              break;
            }
          }
        }
        if (searchedInBranch < minFullySearched) {
          minFullySearched = searchedInBranch;
        }
      }
    }
    }
  }

  if (stoppedEarly) {
    warnings.push(
      `gMA card lookup stopped early after gmaGapLimit=${explicitGapLimit} consecutive misses; searched ${minFullySearched}/${gmaCount} nonces starting at ${startNonce}.`,
    );
  }
  return {
    active,
    closed,
    method: "gma",
    searchedDisplayNonces: { start: startNonce, count: minFullySearched },
    warnings,
  };
}

/**
 * Tombstone-aware next card nonce finder for a specific `(asset, reclaimDest, inactivitySlots)`.
 * Automatically skips permanently closed `AUDRCDCL` tombstones on fresh devices so the user never
 * lands on a dead Card #0 slot!
 */
export async function findNextUnusedCardNonce(
  masterSeed32: Uint8Array,
  rpc: PortfolioRpcReader,
  params: {
    assetKind: number;
    mintKey: string | Uint8Array;
    reclaimDest: string;
    inactivitySlots: bigint;
    cluster?: AudrenClusterId;
    programId?: string;
    commitment?: "processed" | "confirmed" | "finalized";
    startDisplayNonce?: number;
    maxScan?: number;
    nonceOffset?: number;
  },
): Promise<{
  displayCardNonce: number;
  effectiveCardNonce: number;
  status: "uninitialized" | "active";
  address: string;
  ataAddress: string;
  closedNonces: number[];
}> {
  if (masterSeed32.length !== 32) throw new RangeError("masterSeed must be exactly 32 bytes");
  const programId = params.programId ?? DEFAULT_PROGRAM_ID;
  const cluster = params.cluster ?? "mainnet-beta";
  const commitment = params.commitment ?? "confirmed";
  const offset = params.nonceOffset ?? clusterCardNonceOffset(cluster);
  const start = Math.max(0, Math.trunc(params.startDisplayNonce ?? 0));
  const maxScan = Math.min(Math.max(1, params.maxScan ?? 32), 256);
  const isSol = params.assetKind === ASSET_KIND.NATIVE_SOL;
  const mintBytes = isSol ? new Uint8Array(32) : pubkeyBytes(params.mintKey);
  const closedNonces: number[] = [];

  for (let i = 0; i < maxScan; i++) {
    const displayCardNonce = start + i;
    const effectiveCardNonce = offset + displayCardNonce;
    const { cardSeed, recoverySeed, nonce32 } = deriveCardSeedsFromMaster(masterSeed32, effectiveCardNonce);
    const derivePdaForId = (cid: Uint8Array) => {
      const signer = PqSpendingCard.fromPersistedState(cardSeed, recoverySeed, cid, 0);
      const cfgHash = computeCardConfigHash({
        assetKind: params.assetKind,
        mintKey: mintBytes,
        wotsRoot: signer.root,
        recoveryRoot: signer.recoveryRoot,
        reclaimDest: params.reclaimDest,
        inactivitySlots: params.inactivitySlots,
      });
      return cardPda(programId, cid, cfgHash).address;
    };
    const canonicalAddress = derivePdaForId(
      deriveCardId({
        cardSeed,
        recoverySeed,
        nonce32,
        assetKind: params.assetKind,
        mintKey: mintBytes,
        reclaimDest: params.reclaimDest,
        inactivitySlots: params.inactivitySlots,
      }),
    );
    const candidateAddrs = isSol
      ? [
          canonicalAddress,
          derivePdaForId(
            deriveLegacyNativeSolCardId({
              cardSeed,
              recoverySeed,
              nonce32,
              reclaimDest: params.reclaimDest,
              inactivitySlots: params.inactivitySlots,
            }),
          ),
        ]
      : [canonicalAddress];
    let sawTombstone = false;
    for (const addr of candidateAddrs) {
      const acc = await rpc.getAccountInfo(addr, commitment);
      if (!acc || acc.owner !== programId) continue;
      if (parseCardState(acc.data).tombstone) {
        sawTombstone = true;
        continue;
      }
      return {
        displayCardNonce,
        effectiveCardNonce,
        status: "active",
        address: addr,
        ataAddress: isSol ? addr : cardAtaPda(programId, addr).address,
        closedNonces,
      };
    }
    if (sawTombstone) {
      closedNonces.push(displayCardNonce);
      continue;
    }
    return {
      displayCardNonce,
      effectiveCardNonce,
      status: "uninitialized",
      address: canonicalAddress,
      ataAddress: isSol ? canonicalAddress : cardAtaPda(programId, canonicalAddress).address,
      closedNonces,
    };
  }
  throw new Error(`All scanned card nonces (${start}..${start + maxScan - 1}) are closed tombstones`);
}

/**
 * Exhaustive fresh-card nonce finder over the complete display-nonce range `0..255` (wrapping once
 * from `startDisplayNonce % 256` and stopping after at most 256 distinct candidates).
 *
 * Unlike `findNextUnusedCardNonce` (which preserves resumption semantics by returning `"active"` cards),
 * `findNextFreshCardNonce` skips BOTH active cards and permanently closed tombstones, returning strictly
 * an uninitialized PDA ready for `0x0C InitSpendingCard`. RPC lookup failures propagate immediately and
 * are never confused with an uninitialized PDA.
 */
export async function findNextFreshCardNonce(
  masterSeed32: Uint8Array,
  rpc: PortfolioRpcReader,
  params: {
    assetKind: number;
    mintKey: string | Uint8Array;
    reclaimDest: string;
    inactivitySlots: bigint;
    cluster?: AudrenClusterId;
    programId?: string;
    commitment?: "processed" | "confirmed" | "finalized";
    startDisplayNonce?: number;
    nonceOffset?: number;
  },
): Promise<{
  displayCardNonce: number;
  effectiveCardNonce: number;
  status: "uninitialized";
  address: string;
  ataAddress: string;
  activeNonces: number[];
  closedNonces: number[];
}> {
  if (masterSeed32.length !== 32) throw new RangeError("masterSeed must be exactly 32 bytes");
  const programId = params.programId ?? DEFAULT_PROGRAM_ID;
  const cluster = params.cluster ?? "mainnet-beta";
  const commitment = params.commitment ?? "confirmed";
  const offset = params.nonceOffset ?? clusterCardNonceOffset(cluster);
  const rawStart = Math.trunc(params.startDisplayNonce ?? 0);
  const start = ((rawStart % CARD_NUMBERS) + CARD_NUMBERS) % CARD_NUMBERS;
  const isSol = params.assetKind === ASSET_KIND.NATIVE_SOL;
  const mintBytes = isSol ? new Uint8Array(32) : pubkeyBytes(params.mintKey);
  const activeNonces: number[] = [];
  const closedNonces: number[] = [];

  for (let step = 0; step < CARD_NUMBERS; step++) {
    const displayCardNonce = (start + step) % CARD_NUMBERS;
    const effectiveCardNonce = offset + displayCardNonce;
    const { cardSeed, recoverySeed, nonce32 } = deriveCardSeedsFromMaster(masterSeed32, effectiveCardNonce);
    const derivePdaForId = (cid: Uint8Array) => {
      const signer = PqSpendingCard.fromPersistedState(cardSeed, recoverySeed, cid, 0);
      const cfgHash = computeCardConfigHash({
        assetKind: params.assetKind,
        mintKey: mintBytes,
        wotsRoot: signer.root,
        recoveryRoot: signer.recoveryRoot,
        reclaimDest: params.reclaimDest,
        inactivitySlots: params.inactivitySlots,
      });
      return cardPda(programId, cid, cfgHash).address;
    };
    const canonicalAddress = derivePdaForId(
      deriveCardId({
        cardSeed,
        recoverySeed,
        nonce32,
        assetKind: params.assetKind,
        mintKey: mintBytes,
        reclaimDest: params.reclaimDest,
        inactivitySlots: params.inactivitySlots,
      }),
    );
    const candidateAddrs = isSol
      ? [
          canonicalAddress,
          derivePdaForId(
            deriveLegacyNativeSolCardId({
              cardSeed,
              recoverySeed,
              nonce32,
              reclaimDest: params.reclaimDest,
              inactivitySlots: params.inactivitySlots,
            }),
          ),
        ]
      : [canonicalAddress];
    let sawActive = false;
    let sawTombstone = false;
    for (const addr of candidateAddrs) {
      const acc = await rpc.getAccountInfo(addr, commitment);
      if (!acc || acc.owner !== programId) continue;
      if (parseCardState(acc.data).tombstone) sawTombstone = true;
      else sawActive = true;
    }
    if (sawActive) {
      activeNonces.push(displayCardNonce);
    } else if (sawTombstone) {
      closedNonces.push(displayCardNonce);
    } else {
      return {
        displayCardNonce,
        effectiveCardNonce,
        status: "uninitialized",
        address: canonicalAddress,
        ataAddress: isSol ? canonicalAddress : cardAtaPda(programId, canonicalAddress).address,
        activeNonces,
        closedNonces,
      };
    }
  }
  throw new Error(
    `All ${CARD_NUMBERS} card nonces (0..${CARD_NUMBERS - 1}) are occupied (${activeNonces.length} active, ${closedNonces.length} closed)`,
  );
}

/**
 * Exhaustive paginated wrapper around opt-in `discoverSpendingCards(..., { mode: "gma" })`.
 * Loops up to 16 windows of 16 nonces (covering `startNonce .. startNonce + maxNonce - 1`, default `0..255`)
 * using actual `searchedDisplayNonces.count` with gap termination disabled and a zero-progress guard.
 * Note: `mode: "gma"` reveals derived card PDAs to the RPC; prefer default `mode: "gpa"` unless `gPA` is unavailable.
 */
export async function discoverSpendingCardsGmaAll(
  masterSeed32: Uint8Array,
  rpc: PortfolioRpcReader,
  opts: {
    programId?: string;
    cluster?: AudrenClusterId;
    commitment?: "processed" | "confirmed" | "finalized";
    ownerPubkey: string;
    assets: readonly PortfolioKnownAsset[];
    nonceOffsets?: readonly number[];
    inactivitySlotsCandidates?: readonly bigint[];
    reclaimDestCandidates?: readonly string[];
    startNonce?: number;
    maxNonce?: number;
  },
): Promise<CardDiscoveryResult> {
  const start = Math.max(0, Math.trunc(opts.startNonce ?? 0));
  const totalRequested = Math.min(Math.max(1, Math.trunc(opts.maxNonce ?? CARD_NUMBERS)), CARD_NUMBERS);
  const activeByAddr = new Map<string, DiscoveredSpendingCard>();
  const closedByAddr = new Map<string, ClosedSpendingCardRef>();
  const warnings: string[] = [];
  let cursor = start;
  let totalSearched = 0;

  for (let window = 0; window < 16 && totalSearched < totalRequested; window++) {
    const remaining = totalRequested - totalSearched;
    const res = await discoverSpendingCards(masterSeed32, rpc, {
      ...opts,
      mode: "gma",
      startNonce: cursor,
      maxNonce: Math.min(16, remaining),
      gmaGapLimit: undefined,
    });
    for (const w of res.warnings) if (!warnings.includes(w)) warnings.push(w);
    for (const c of res.active) activeByAddr.set(c.address, c);
    for (const c of res.closed) closedByAddr.set(c.address, c);
    const step = res.searchedDisplayNonces.count;
    if (step <= 0) {
      warnings.push(`gMA pagination stopped early at nonce ${cursor} due to zero progress`);
      break;
    }
    cursor += step;
    totalSearched += step;
  }

  return {
    active: Array.from(activeByAddr.values()).sort((a, b) =>
      a.isNativeSol !== b.isNativeSol
        ? a.isNativeSol
          ? -1
          : 1
        : a.mint.localeCompare(b.mint) || a.displayCardNonce - b.displayCardNonce,
    ),
    closed: Array.from(closedByAddr.values()),
    method: totalSearched > 0 ? "gma" : "skipped",
    searchedDisplayNonces: { start, count: totalSearched },
    warnings,
  };
}

// =============================================================================
// Open / Expired 2-TX Heavy-DeFi Escrow Ticket Discovery (Privacy-Preserving gPA Default!)
// =============================================================================

export interface DiscoveredDefiEscrow {
  ticketAddress: string;
  escrowAuthAddress: string;
  epoch: number;
  nf1: Uint8Array;
  nf1Hex: string;
  srcVault: string;
  dstVault: string;
  srcAssetId?: AssetIdKb;
  dstAssetId?: AssetIdKb;
  srcMint?: string;
  dstMint?: string;
  srcTokenProgram?: string;
  dstTokenProgram?: string;
  srcDecimals?: number;
  dstDecimals?: number;
  srcIsNativeSol?: boolean;
  dstIsNativeSol?: boolean;
  swapInAmount: bigint;
  minOut: bigint;
  fundedDelta: bigint;
  expirySlot: bigint;
  currentSlot: number | null;
  /** True iff `currentSlot > expirySlot` (matches on-chain `0x0E SettleDefiEscrow mode=1` rule). */
  isExpired: boolean;
  canTimeoutRefund: boolean;
  refundLeftover: boolean;
  ticket: ParsedDefiTicket;
}

/**
 * Privacy-preserving discovery of ALL open or expired 2-TX Private DeFi Escrow Tickets (`AUDRTKT1`)
 * belonging to a wallet or watch-only `FullViewingKey` (`fvk`).
 *
 * - **Default (`mode: "gpa"`):** Fetches all live short-lived `AUDRTKT1` (`480 B`) ticket accounts on the
 *   Audren program and matches `parsed.nf1` against the caller's spent nullifier set **100% locally in memory** —
 *   ZERO spent nullifiers are ever sent to the RPC!
 * - **Explicit opt-in (`mode: "gma"`):** Queries `defiTicketPda(programId, epoch, nf1)` directly via
 *   `getMultipleAccounts` (useful only on RPCs that disable `getProgramAccounts`; note that querying individual
 *   ticket PDAs reveals which spent nullifiers belong to the querying client to the RPC operator).
 */
export async function discoverOpenDefiEscrows(
  notesOrNullifiers: readonly (RecoveredNote | Uint8Array)[],
  rpc: PortfolioRpcReader,
  opts?: {
    programId?: string;
    epoch?: number;
    commitment?: "processed" | "confirmed" | "finalized";
    /** Defaults to privacy-preserving `"gpa"` (never reveals spent nullifiers to RPC). Set `"gma"` only if you explicitly opt in to per-nullifier PDA lookups. */
    mode?: "gpa" | "gma";
    /** Optional pre-fetched current slot to avoid an extra `getSlot` RPC call. */
    currentSlot?: number | null;
  },
): Promise<DiscoveredDefiEscrow[]> {
  const programId = opts?.programId ?? DEFAULT_PROGRAM_ID;
  const epoch = opts?.epoch ?? 0;
  const commitment = opts?.commitment ?? "confirmed";
  const mode = opts?.mode ?? "gpa";

  const nfMap = new Map<string, Uint8Array>();
  for (const item of notesOrNullifiers) {
    const nf = item instanceof Uint8Array ? item : item.nullifierBytes;
    if (!nf || nf.length !== 32) continue;
    const hex = bytesToHex(nf);
    if (!nfMap.has(hex)) nfMap.set(hex, nf.slice());
  }
  const uniqueNfs = Array.from(nfMap.entries());
  if (uniqueNfs.length === 0) return [];

  const found: Array<{ ticketAddress: string; nf1: Uint8Array; nf1Hex: string; ticket: ParsedDefiTicket }> = [];
  const vaultKeys = new Set<string>();
  let liveSlot: number | null = null;

  if (mode === "gpa") {
    if (typeof rpc.getProgramAccounts !== "function") {
      throw new Error(
        'RPC reader does not implement getProgramAccounts for privacy-preserving AUDRTKT1 discovery (pass mode: "gma" explicitly if you accept per-nullifier PDA lookups).',
      );
    }
    const scanTickets = rpc.getProgramAccounts.bind(rpc);
    const [rawTickets, slotRes] = await Promise.all([
      // Offset 56 is the ticket's nullifier: one byte of it splits the tickets evenly.
      scanProgramAccountsInRanges(
        (range) =>
          scanTickets(programId, {
            commitment,
            filters: [
              { dataSize: DEFI_TICKET_SIZE },
              { memcmp: { offset: 0, bytes: base58Encode(utf8(MAGIC.TKT)) } },
              ...(range ? [range] : []),
            ],
          }),
        { prefixOffset: 56, key: (item) => item.pubkey, memo: rpc },
      ),
      opts?.currentSlot !== undefined
        ? Promise.resolve(opts.currentSlot)
        : rpc.getSlot
          ? rpc.getSlot(commitment).catch(() => null)
          : Promise.resolve(null),
    ]);
    liveSlot = slotRes;
    for (const acc of rawTickets) {
      if (acc.owner !== programId || acc.data.length !== DEFI_TICKET_SIZE) continue;
      let parsed: ParsedDefiTicket;
      try {
        parsed = parseDefiTicket(acc.data);
      } catch {
        continue;
      }
      if (parsed.epoch !== epoch) continue;
      // Vault metadata is read for every open ticket's vaults, so the follow-up read does not single out this wallet's tickets.
      vaultKeys.add(parsed.srcVault);
      vaultKeys.add(parsed.dstVault);
      const nf1Hex = bytesToHex(parsed.nf1);
      const localNf = nfMap.get(nf1Hex);
      if (!localNf) continue;
      // Verify canonical PDA address to prevent spoofed accounts
      if (defiTicketPda(programId, epoch, localNf).address !== acc.pubkey) continue;
      found.push({ ticketAddress: acc.pubkey, nf1: localNf, nf1Hex, ticket: parsed });
    }
  } else {
    const ticketAddrs = uniqueNfs.map(([, nf]) => defiTicketPda(programId, epoch, nf).address);
    const [ticketAccs, slotRes] = await Promise.all([
      readAccountsBatched(rpc, ticketAddrs, commitment),
      opts?.currentSlot !== undefined
        ? Promise.resolve(opts.currentSlot)
        : rpc.getSlot
          ? rpc.getSlot(commitment).catch(() => null)
          : Promise.resolve(null),
    ]);
    liveSlot = slotRes;
    for (let i = 0; i < uniqueNfs.length; i++) {
      const acc = ticketAccs[i];
      if (!acc || (acc.owner && acc.owner !== programId)) continue;
      try {
        const parsed = parseDefiTicket(acc.data);
        if (parsed.epoch !== epoch) continue;
        const [nf1Hex, nf1] = uniqueNfs[i];
        found.push({ ticketAddress: ticketAddrs[i], nf1, nf1Hex, ticket: parsed });
        vaultKeys.add(parsed.srcVault);
        vaultKeys.add(parsed.dstVault);
      } catch {
        // ignore non-ticket data
      }
    }
  }

  if (found.length === 0) return [];

  const vaultList = Array.from(vaultKeys);
  const vaultAccs = await readAccountsBatched(rpc, vaultList, commitment);
  const parsedVaults = new Map<string, ReturnType<typeof parseAssetVault>>();
  for (let i = 0; i < vaultList.length; i++) {
    const acc = vaultAccs[i];
    if (!acc || (acc.owner && acc.owner !== programId)) continue;
    try {
      parsedVaults.set(vaultList[i], parseAssetVault(acc.data));
    } catch {
      // ignore
    }
  }

  return found.map(({ ticketAddress, nf1, nf1Hex, ticket }) => {
    const srcV = parsedVaults.get(ticket.srcVault);
    const dstV = parsedVaults.get(ticket.dstVault);
    const isExpired = liveSlot !== null && BigInt(liveSlot) > ticket.expirySlot;
    return {
      ticketAddress,
      escrowAuthAddress: escrowAuthPda(programId, epoch, nf1).address,
      epoch,
      nf1,
      nf1Hex,
      srcVault: ticket.srcVault,
      dstVault: ticket.dstVault,
      srcAssetId: srcV?.assetId,
      dstAssetId: dstV?.assetId,
      srcMint: srcV ? (srcV.assetKind === ASSET_KIND.NATIVE_SOL ? WSOL_MINT : srcV.mintKey) : undefined,
      dstMint: dstV ? (dstV.assetKind === ASSET_KIND.NATIVE_SOL ? WSOL_MINT : dstV.mintKey) : undefined,
      srcTokenProgram: srcV?.tokProgKey,
      dstTokenProgram: dstV?.tokProgKey,
      srcDecimals: srcV?.decimals,
      dstDecimals: dstV?.decimals,
      srcIsNativeSol: srcV ? srcV.assetKind === ASSET_KIND.NATIVE_SOL : undefined,
      dstIsNativeSol: dstV ? dstV.assetKind === ASSET_KIND.NATIVE_SOL : undefined,
      swapInAmount: ticket.swapInAmount,
      minOut: ticket.minOut,
      fundedDelta: ticket.fundedDelta,
      expirySlot: ticket.expirySlot,
      currentSlot: liveSlot,
      isExpired,
      canTimeoutRefund: isExpired,
      refundLeftover: ticket.refundLeftover,
      ticket,
    };
  });
}

// =============================================================================
// One-Front-Door Unified Portfolio Recovery (`recoverWalletPortfolio`)
// =============================================================================

export interface WalletPortfolioSnapshot {
  cluster: AudrenClusterId;
  epoch: number;
  programId: string;
  ledger: AudrenLedgerState;
  ledgerSource: "rpc" | "gateway_verified" | "provided";
  vault: {
    notes: RecoveredNote[];
    unspent: RecoveredNote[];
    balancesByAsset: PortfolioAssetBalance[];
    incomingChannels: ContactChannel[];
  };
  cards: CardDiscoveryResult;
  claimLinks: {
    links: DiscoveredSenderBearerLink[];
    claimable: DiscoveredSenderBearerLink[];
    claimed: DiscoveredSenderBearerLink[];
    nextUnusedIndex: bigint;
    truncated: boolean;
  };
  openDefiEscrows: DiscoveredDefiEscrow[];
  stealthDir?: {
    address: string;
    status: "matched" | "mismatched" | "none" | "unavailable";
    /** True ONLY when an on-chain `StealthDir` exists AND its `ownerPk` matches this Vault's `ownerPk`. */
    registered: boolean;
    compactAddress?: string;
    parsed?: ParsedStealthDir;
  };
  warnings: string[];
}

/**
 * One-call, zero-indexer, zero-lock-in portfolio recovery from a user's 32-byte `masterSeed` (or `AudrenWallet`)
 * and any standard Solana RPC.
 *
 * Recovers in a single pass:
 *   - Verified `AudrenLedgerState` (via direct Solana RPC `gMA`, OR optional RPC-verified Gateway `GET /v1/ledger/pages`)
 *   - Shielded Vault notes, grouped per-asset balances, and incoming Contact Channels
 *   - Active Spending Cards within the scanned nonce window (`0..maxCardNonce-1`, paginated via `startCardNonce`)
 *   - Deterministic outbound Bearer Claim Links (`claimable` + `claimed` + `nextUnusedIndex`)
 *   - Open or expired 2-TX Private DeFi Escrow Tickets (`AUDRTKT1`) matched locally with zero nullifiers sent to RPC
 *   - Optional `StealthDir` (`aud1…` short receiving address verified against this Vault's `ownerPk`)
 */
export async function recoverWalletPortfolio(
  walletOrSeed: AudrenWallet | Uint8Array,
  rpc: PortfolioRpcReader,
  opts?: {
    cluster?: AudrenClusterId;
    epoch?: number;
    programId?: string;
    commitment?: "processed" | "confirmed" | "finalized";
    /** Optional pre-synced `AudrenLedgerState` to reuse without re-fetching pages. */
    ledger?: AudrenLedgerState;
    /** Optional community Gateway client to load public pages via `GET /v1/ledger/pages` (verified against `rpc`!). */
    gatewayClient?: Pick<AudrenGatewayClient, "ledgerPages">;
    /** Optional connected Solana public key (checks the `StealthDir` match; `cardMode: "gma"` needs it to derive card addresses). */
    ownerPubkey?: string;
    /** Optional additional known assets for balance symbols; `cardMode: "gma"` also looks up a card for each. */
    knownAssets?: readonly PortfolioKnownAsset[];
    includeCards?: boolean;
    /** `"gpa"` (default) never reveals card addresses; `"gma"` looks this wallet's card addresses up one by one. */
    cardMode?: "gpa" | "gma";
    /** High-water marks this wallet persisted from earlier syncs (`ledger.floors()`); a snapshot behind any of them is refused as stale. */
    floors?: LedgerFloors;
    startCardNonce?: number;
    maxCardNonce?: number;
    includeClaimLinks?: boolean;
    /** Defaults to `BEARER_LINK_GAP_LIMIT`. */
    claimLinkGapLimit?: number;
    claimLinkMaxScan?: number;
    includeOpenDefiEscrows?: boolean;
    /** Defaults to privacy-preserving `"gpa"` (never reveals spent nullifiers to RPC). */
    defiEscrowMode?: "gpa" | "gma";
    maxChannelRotations?: number;
    extraChannels?: readonly ContactChannel[];
  },
): Promise<WalletPortfolioSnapshot> {
  const wallet = walletOrSeed instanceof AudrenWallet ? walletOrSeed : AudrenWallet.fromSeed(walletOrSeed);
  const cluster = opts?.cluster ?? "mainnet-beta";
  const programId = opts?.programId ?? DEFAULT_PROGRAM_ID;
  const epoch = opts?.epoch ?? opts?.ledger?.epoch ?? 0;
  const commitment = opts?.commitment ?? "confirmed";
  const warnings: string[] = [];

  let ledger: AudrenLedgerState;
  let ledgerSource: "rpc" | "gateway_verified" | "provided";
  if (opts?.ledger) {
    ledger = opts.ledger;
    ledgerSource = "provided";
  } else if (opts?.gatewayClient) {
    try {
      ledger = await syncLedgerFromGateway(opts.gatewayClient, {
        rpc,
        programId,
        epoch,
        commitment,
        floors: opts.floors,
      });
      ledgerSource = "gateway_verified";
    } catch (err) {
      warnings.push(
        `Gateway ledger sync failed (${err instanceof Error ? err.message : String(err)}); fell back directly to Solana RPC.`,
      );
      ledger = await AudrenLedgerState.syncFromRpc(rpc, {
        programId,
        epoch,
        commitment,
        floors: opts.floors,
      });
      ledgerSource = "rpc";
    }
  } else {
    ledger = await AudrenLedgerState.syncFromRpc(rpc, {
      programId,
      epoch,
      commitment,
      floors: opts?.floors,
    });
    ledgerSource = "rpc";
  }

  const vaultRec = wallet.recoverFromLedger(ledger, {
    maxChannelRotations: opts?.maxChannelRotations,
    extraChannels: opts?.extraChannels,
  });
  const balancesByAsset = summarizeUnspentBalances(vaultRec.unspent, {
    cluster,
    knownAssets: opts?.knownAssets,
  });

  // `cardMode: "gma"` looks a card up per asset: the caller's assets, or else SOL, the curated tokens and the
  // tokens the vault holds whose mint is known (a note names its asset by a hash, not by its mint).
  const cardLookupAssets: PortfolioKnownAsset[] = (() => {
    if (opts?.knownAssets && opts.knownAssets.length > 0) return [...opts.knownAssets];
    const list: PortfolioKnownAsset[] = [
      { mint: WSOL_MINT, symbol: "SOL", decimals: 9, tokenProgram: SPL_TOKEN_PROGRAM_ID, isNativeSol: true },
    ];
    const seenMints = new Set<string>();
    for (const wk of getWellKnownTokens(cluster)) {
      if (seenMints.has(wk.mint)) continue;
      seenMints.add(wk.mint);
      list.push({
        mint: wk.mint,
        symbol: wk.mint === WSOL_MINT ? "WSOL" : wk.symbol,
        decimals: wk.decimals,
        tokenProgram: wk.tokenProgram,
        isNativeSol: false,
        isToken2022: wk.isToken2022,
      });
    }
    for (const b of balancesByAsset) {
      if (!b.isNativeSol && b.mint && !seenMints.has(b.mint)) {
        seenMints.add(b.mint);
        list.push({
          mint: b.mint,
          symbol: b.symbol,
          decimals: b.decimals,
          tokenProgram: b.tokenProgram,
          isNativeSol: false,
          isToken2022: b.isToken2022,
        });
      }
    }
    return list;
  })();

  const claimLinksRaw =
    opts?.includeClaimLinks === false
      ? { links: [] as DiscoveredSenderBearerLink[], nextUnusedIndex: 0n, truncated: false }
      : scanSenderBearerLinks(wallet.masterSeed, ledger, {
          cluster,
          programId,
          spentNullifiers: ledger.imt,
          gapLimit: opts?.claimLinkGapLimit,
          maxScan: opts?.claimLinkMaxScan ?? 4096,
        });

  const spentNotes = vaultRec.notes.filter((n) => n.nullifierBytes && ledger.imt.contains(n.nullifierBytes));

  const [cards, openDefiEscrows, stealthDir] = await Promise.all([
    opts?.includeCards === false
      ? Promise.resolve<CardDiscoveryResult>({
          active: [],
          closed: [],
          method: "skipped",
          searchedDisplayNonces: { start: 0, count: 0 },
          warnings: [],
        })
      : discoverSpendingCards(wallet.masterSeed, rpc, {
          programId,
          cluster,
          commitment,
          mode: opts?.cardMode ?? "gpa",
          startNonce: opts?.startCardNonce,
          maxNonce: opts?.maxCardNonce,
          ownerPubkey: opts?.ownerPubkey,
          assets: cardLookupAssets,
        }),
    opts?.includeOpenDefiEscrows === false
      ? Promise.resolve<DiscoveredDefiEscrow[]>([])
      : discoverOpenDefiEscrows(spentNotes, rpc, {
          programId,
          epoch: ledger.epoch,
          commitment,
          mode: opts?.defiEscrowMode ?? "gpa",
        }).catch((err) => {
          warnings.push(
            `Open DeFi escrow discovery unavailable (${err instanceof Error ? err.message : String(err)}).`,
          );
          return [] as DiscoveredDefiEscrow[];
        }),
    opts?.ownerPubkey
      ? (async () => {
          const dirAddr = stealthDirPda(programId, opts.ownerPubkey!).address;
          try {
            const acc = await rpc.getAccountInfo(dirAddr, commitment);
            if (!acc || acc.owner !== programId) {
              return { address: dirAddr, status: "none" as const, registered: false };
            }
            const parsed = parseStealthDir(acc.data);
            const matchesWallet = digestEqual(parsed.ownerPk, wallet.ownerPk);
            if (!matchesWallet) {
              return { address: dirAddr, status: "mismatched" as const, registered: false, parsed };
            }
            return {
              address: dirAddr,
              status: "matched" as const,
              registered: true,
              compactAddress: encodeCompactAddress(digestToBytes(wallet.ownerPk), base58Decode(opts.ownerPubkey!)),
              parsed,
            };
          } catch {
            return { address: dirAddr, status: "unavailable" as const, registered: false };
          }
        })()
      : Promise.resolve(undefined),
  ]);

  warnings.push(...cards.warnings);

  return {
    cluster,
    epoch: ledger.epoch,
    programId,
    ledger,
    ledgerSource,
    vault: {
      notes: vaultRec.notes,
      unspent: vaultRec.unspent,
      balancesByAsset,
      incomingChannels: vaultRec.incomingChannels,
    },
    cards,
    claimLinks: {
      links: claimLinksRaw.links,
      claimable: claimLinksRaw.links.filter((l) => l.status === "claimable"),
      claimed: claimLinksRaw.links.filter((l) => l.status === "claimed"),
      nextUnusedIndex: claimLinksRaw.nextUnusedIndex,
      truncated: claimLinksRaw.truncated,
    },
    openDefiEscrows,
    ...(stealthDir ? { stealthDir } : {}),
    warnings,
  };
}

// =============================================================================
// Read-Only Viewing Key Inspection (`audivk1…` / `audfvk1…`) &
// One-Front-Door Auditor Verifier (`verifyAudrenDisclosure`)
// =============================================================================

export interface ReadOnlyViewingKeyInspection {
  ok: boolean;
  reason?: string;
  keyKind?: "ivk" | "fvk";
  /** `"incoming_only"` for `audivk1…` (merchant receipts, no spent tracking); `"full_watch_only"` for `audfvk1…` (all notes + spentness). */
  scope?: "incoming_only" | "full_watch_only";
  /** `true` for `audfvk1…` (which holds `nk` to check nullifiers); `false` for `audivk1…` (incoming-only cannot determine spent status). */
  spentStatusAvailable: boolean;
  canSpend: false;
  cluster: AudrenClusterId;
  epoch: number;
  programId: string;
  ledgerSource?: "rpc" | "gateway_verified" | "provided";
  ownerPkHex?: string;
  notes: Array<RecoveredNote & { spent?: boolean }>;
  /** Populated ONLY when `spentStatusAvailable === true` (`audfvk1…`). Empty for `audivk1…` so spent incoming notes are never misclassified as unspent! */
  unspentNotes: RecoveredNote[];
  /** Unspent balances for `audfvk1…`, or total incoming received amounts for `audivk1…` (`spentStatusAvailable === false`). */
  balancesByAsset: PortfolioAssetBalance[];
  incomingChannelCount: number;
}

/**
 * Inspect an Audren Read-Only Viewing Key (`audivk1…` incoming-only OR `audfvk1…` full watch-only)
 * directly against Solana RPC (or optional RPC-verified Gateway pages) — ZERO spend capability!
 */
export async function inspectReadOnlyViewingKeyOnChain(
  viewKeyBech32: string,
  rpc: PortfolioRpcReader,
  opts?: {
    cluster?: AudrenClusterId;
    epoch?: number;
    programId?: string;
    commitment?: "processed" | "confirmed" | "finalized";
    ledger?: AudrenLedgerState;
    gatewayClient?: Pick<AudrenGatewayClient, "ledgerPages">;
    knownAssets?: readonly PortfolioKnownAsset[];
    maxChannelRotations?: number;
  },
): Promise<ReadOnlyViewingKeyInspection> {
  const cluster: AudrenClusterId = opts?.cluster ?? "mainnet-beta";
  const epoch = opts?.epoch ?? 0;
  const programId = opts?.programId ?? DEFAULT_PROGRAM_ID;
  const commitment = opts?.commitment ?? "confirmed";
  const trimmed = viewKeyBech32.trim();

  let fvk: FullViewingKey | null = null;
  let ivk: IncomingViewingKey | null = null;
  try {
    if (trimmed.toLowerCase().startsWith("audfvk1")) {
      fvk = FullViewingKey.fromBech32(trimmed);
    } else if (trimmed.toLowerCase().startsWith("audivk1")) {
      ivk = IncomingViewingKey.fromBech32(trimmed);
    } else {
      return {
        ok: false,
        spentStatusAvailable: false,
        canSpend: false,
        cluster,
        epoch,
        programId,
        notes: [],
        unspentNotes: [],
        balancesByAsset: [],
        incomingChannelCount: 0,
        reason: "Expected a Bech32m audivk1… (incoming-only) or audfvk1… (full watch-only) viewing key",
      };
    }
  } catch (err) {
    return {
      ok: false,
      spentStatusAvailable: false,
      canSpend: false,
      cluster,
      epoch,
      programId,
      notes: [],
      unspentNotes: [],
      balancesByAsset: [],
      incomingChannelCount: 0,
      reason: `Invalid viewing key: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  let ledger: AudrenLedgerState;
  let ledgerSource: "rpc" | "gateway_verified" | "provided";
  if (opts?.ledger) {
    ledger = opts.ledger;
    ledgerSource = "provided";
  } else if (opts?.gatewayClient) {
    try {
      ledger = await syncLedgerFromGateway(opts.gatewayClient, { rpc, programId, epoch, commitment });
      ledgerSource = "gateway_verified";
    } catch {
      ledger = await AudrenLedgerState.syncFromRpc(rpc, { programId, epoch, commitment });
      ledgerSource = "rpc";
    }
  } else {
    ledger = await AudrenLedgerState.syncFromRpc(rpc, { programId, epoch, commitment });
    ledgerSource = "rpc";
  }

  if (fvk) {
    const scan = scanLedgerWithFvk(fvk, ledger, { maxChannelRotations: opts?.maxChannelRotations });
    const annotated = scan.notes.map((n) => ({
      ...n,
      spent: Boolean(n.nullifierBytes && ledger.imt.contains(n.nullifierBytes)),
    }));
    const balancesByAsset = summarizeUnspentBalances(scan.unspent, { cluster, knownAssets: opts?.knownAssets });
    return {
      ok: true,
      keyKind: "fvk",
      scope: "full_watch_only",
      spentStatusAvailable: true,
      canSpend: false,
      cluster,
      epoch: ledger.epoch,
      programId,
      ledgerSource,
      ownerPkHex: bytesToHex(digestToBytes(fvk.ownerPk)),
      notes: annotated,
      unspentNotes: scan.unspent,
      balancesByAsset,
      incomingChannelCount: scan.incomingChannels.length,
    };
  }

  const scan = scanLedgerWithIvk(ivk!, ledger, opts?.maxChannelRotations);
  const balancesByAsset = summarizeUnspentBalances(scan.notes, { cluster, knownAssets: opts?.knownAssets });
  return {
    ok: true,
    keyKind: "ivk",
    scope: "incoming_only",
    spentStatusAvailable: false,
    canSpend: false,
    cluster,
    epoch: ledger.epoch,
    programId,
    ledgerSource,
    ownerPkHex: bytesToHex(digestToBytes(ivk!.ownerPk)),
    notes: scan.notes,
    unspentNotes: [],
    balancesByAsset,
    incomingChannelCount: scan.incomingChannels.length,
  };
}

export type AudrenDisclosureVerification =
  | ({ kind: "single_tx" } & OnChainReceiptVerification)
  | ({ kind: "bundle" } & OnChainBundleVerification)
  | ({ kind: "viewing_key" } & ReadOnlyViewingKeyInspection)
  | { kind: "unknown"; ok: false; reason: string };

/**
 * One-Front-Door Auditor & Counterparty Verifier (`verifyAudrenDisclosure`).
 *
 * Accepts ANY Audren disclosure format — auto-detecting cleanly with ZERO mode switching:
 *   1. Scoped Single-TX View Key (`audtx1…`) or `#verify=audtx1…` link -> checked against its `LeafPage` PDA
 *   2. Mode 1 `PaymentReceiptEnvelope` JSON (`audren-receipt/v2`) -> checked against its `LeafPage` PDA
 *   3. Multi-TX `SelectiveDisclosureBundle` JSON (`audren-disclosure-bundle/v1`) -> its `LeafPage` PDAs are read 100 at a time
 *   4. Read-Only Viewing Key (`audivk1…` incoming-only or `audfvk1…` full watch-only) -> verified via direct RPC sync
 *
 * Formats 1 to 3 also read the mint account of a token other than SOL and WSOL, for its decimals and symbol. `expectedMint`, `expectedMinAmount` and
 * `expectedRecipientAddress` describe a payment, so they are not checked for a viewing key.
 */
export async function verifyAudrenDisclosure(
  input: string | PaymentReceiptEnvelope | SelectiveDisclosureBundle,
  rpc: PortfolioRpcReader,
  opts?: {
    cluster?: AudrenClusterId;
    epoch?: number;
    programId?: string;
    commitment?: "processed" | "confirmed" | "finalized";
    expectedCluster?: string;
    expectedProgramId?: string;
    expectedMint?: string;
    expectedMinAmount?: bigint;
    expectedRecipientAddress?: string;
    ledger?: AudrenLedgerState;
    gatewayClient?: Pick<AudrenGatewayClient, "ledgerPages">;
    knownAssets?: readonly PortfolioKnownAsset[];
  },
): Promise<AudrenDisclosureVerification> {
  const effectiveProgramId = opts?.expectedProgramId ?? opts?.programId ?? DEFAULT_PROGRAM_ID;
  const verifyOpts = {
    ...opts,
    expectedProgramId: effectiveProgramId,
    programId: effectiveProgramId,
    // The cluster the verifier is connected to is the cluster a disclosure must be for.
    expectedCluster: opts?.expectedCluster ?? opts?.cluster,
  };

  if (typeof input === "object" && input !== null) {
    if ((input as PaymentReceiptEnvelope).version === PAYMENT_RECEIPT_VERSION) {
      const res = await verifyPaymentReceiptOnChain(input as PaymentReceiptEnvelope, rpc, verifyOpts);
      return { kind: "single_tx", ...res };
    }
    if ((input as SelectiveDisclosureBundle).version === SELECTIVE_DISCLOSURE_BUNDLE_VERSION) {
      const res = await verifySelectiveDisclosureBundleOnChain(input as SelectiveDisclosureBundle, rpc, verifyOpts);
      return { kind: "bundle", ...res };
    }
    return { kind: "unknown", ok: false, reason: "Unrecognized disclosure object version." };
  }

  if (typeof input === "string" && input.length > MAX_PROOF_ENVELOPE_BYTES) {
    return { kind: "unknown", ok: false, reason: `Disclosure text exceeds ${MAX_PROOF_ENVELOPE_BYTES} characters.` };
  }
  const trimmed = typeof input === "string" ? input.trim() : "";
  if (!trimmed) {
    return { kind: "unknown", ok: false, reason: "Paste an audtx1… key, verify link, receipt/bundle JSON, or audivk1…/audfvk1… viewing key." };
  }

  // 1. Scoped Single-TX View Key (`audtx1…` or `#verify=audtx1…` URL)
  const txKey = extractTxViewKeyFromUrl(trimmed);
  if (txKey) {
    const res = await verifyPaymentReceiptOnChain(txKey, rpc, verifyOpts);
    return { kind: "single_tx", ...res };
  }

  // 2. Read-Only Viewing Key (`audivk1…` or `audfvk1…`)
  if (/^aud(ivk|fvk)1[0-9a-zA-Z]+$/.test(trimmed)) {
    const res = await inspectReadOnlyViewingKeyOnChain(trimmed, rpc, verifyOpts);
    return { kind: "viewing_key", ...res };
  }

  // 3. JSON Envelope (`audren-receipt/v2` or `audren-disclosure-bundle/v1`)
  if (trimmed.startsWith("{")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return { kind: "unknown", ok: false, reason: "Invalid JSON — check that the entire receipt or audit bundle was copied." };
    }
    if (typeof parsed === "object" && parsed !== null) {
      const ver = (parsed as { version?: unknown }).version;
      if (ver === PAYMENT_RECEIPT_VERSION) {
        const res = await verifyPaymentReceiptOnChain(parsed as PaymentReceiptEnvelope, rpc, verifyOpts);
        return { kind: "single_tx", ...res };
      }
      if (ver === SELECTIVE_DISCLOSURE_BUNDLE_VERSION) {
        const res = await verifySelectiveDisclosureBundleOnChain(parsed as SelectiveDisclosureBundle, rpc, verifyOpts);
        return { kind: "bundle", ...res };
      }
    }
    return {
      kind: "unknown",
      ok: false,
      reason: 'JSON must be a valid Audren Payment Receipt ("audren-receipt/v2") or Audit Bundle ("audren-disclosure-bundle/v1").',
    };
  }

  return {
    kind: "unknown",
    ok: false,
    reason:
      "Unrecognized input. Paste a Scoped TX View Key (audtx1…), a #verify= link, a Payment Receipt / Audit Bundle JSON, or a Read-Only Viewing Key (audivk1… / audfvk1…).",
  };
}
