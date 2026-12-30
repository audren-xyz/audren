/**
 * Everything a wallet owns, from its 32-byte seed and any Solana RPC: vault notes and balances, open Spending Cards,
 * claim links, open swaps and the receiving directory entry. No gateway, indexer or local storage is needed.
 *
 * Every part is also exported on its own. For the notes sent to one recipient, see `recoverOutgoingContactChannel`.
 */

import { scanSenderBearerLinks, type DiscoveredSenderBearerLink } from "./bearer.js";
import { PqSpendingCard, matchCardAccountToMasterSeed, type CardTerms } from "./card.js";
import {
  ASSET_KIND,
  CARD_ACCOUNT_SIZE,
  CARD_MAX_TAPS,
  CHECKPOINT_RING_SIZE,
  COMPACT_MEMO_PAGE_SIZE,
  CT_PAGE_SIZE,
  DEFAULT_PROGRAM_ID,
  DEFI_TICKET_SIZE,
  LEAF_PAGE_SIZE,
  MAGIC,
  MASP_POOL_SIZE,
  NF_PAGE_SIZE,
  POOL_CONFIG_SIZE,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  WSOL_MINT,
} from "./constants.js";
import { TimeSlice, poolCluster, tokenBalance } from "./internal.js";
import {
  MAX_PROOF_ENVELOPE_BYTES,
  PAYMENT_RECEIPT_VERSION,
  SELECTIVE_DISCLOSURE_BUNDLE_VERSION,
  extractTxViewKeyFromUrl,
  resolveExpectedRecipient,
  verifyPaymentReceiptOnChain,
  verifySelectiveDisclosureBundleOnChain,
  type OnChainBundleVerification,
  type OnChainReceiptVerification,
  type PaymentReceiptEnvelope,
  type SelectiveDisclosureBundle,
} from "./disclosure.js";
import type { AudrenGatewayClient } from "./gateway-client.js";
import {
  assetVaultPda,
  base58Encode,
  bytesEqual,
  bytesToHex,
  cardAtaPda,
  canonicalClusterName,
  cardPda,
  checkpointRingPda,
  clusterId,
  defiTicketPda,
  deriveAssetId,
  escrowAuthPda,
  isPubkeyString,
  maspPoolPda,
  NATIVE_SOL_ASSET,
  poolConfigPda,
  sha256Slices,
  stealthDirPda,
  utf8,
  type AssetRef,
  type ClusterRef,
} from "./pda.js";
import { remoteErrorText } from "./http.js";
import { lookupReceivingKeys, ReceivingKeysError, type ReceivingKeys } from "./directory.js";
import { assetIdToBytes, digestToBytes, type AssetIdKb } from "./poseidon2.js";
import type { AudrenWasmProver } from "./prover-entry.js";
import { base64ToBytes, scanProgramAccountsInRanges } from "./solana-tx.js";
import { getWellKnownTokens, registryDecimals } from "./tokens.js";
import {
  AudrenLedgerState,
  AudrenWallet,
  assertSyncPageBudget,
  assetIdIsOf,
  assetMintProblem,
  computeLedgerSnapshotId,
  parseAssetVault,
  parseCardState,
  parseDefiTicket,
  parseMaspPool,
  parsePoolConfig,
  readAssetVaults,
  scanLedgerWithFvk,
  scanLedgerWithIvk,
  type ContactChannelScanStatus,
  type GmaRpcAccountReader,
  type LedgerFloors,
  type ParsedAssetVault,
  type ParsedCardAccount,
  type ParsedDefiTicket,
  type RecoveredNote,
} from "./trees.js";
import { verifyFvk } from "./viewing-key.js";
import { IncomingViewingKey, type ContactChannel, type FullViewingKey } from "./xwing.js";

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
  /** The decimals of the mint. They are part of the asset id: with wrong ones the token is not named. */
  decimals: number;
  tokenProgram?: string;
  /** MUST be explicitly `true` for Native SOL (`assetKind = 0`) and `false`/omitted for SPL `WSOL_MINT` (`assetKind = 1`)! */
  isNativeSol?: boolean;
  isToken2022?: boolean;
}

export interface PortfolioAssetBalance {
  assetId: AssetIdKb;
  assetIdHex: string;
  totalAtomic: bigint;
  noteCount: number;
  notes: RecoveredNote[];
  isNativeSol: boolean;
  /**
   * The mint the on-chain vault of this asset id holds (`WSOL_MINT` for native SOL). Without a `symbol`, it is not a
   * token this wallet was asked to name. `undefined` when no vault for the id was read: the token is then unknown.
   */
  mint?: string;
  symbol?: string;
  decimals?: number;
  tokenProgram?: string;
  isToken2022?: boolean;
}

/** The tokens `summarizeUnspentBalances` can name: SOL, the curated registry and the caller's own. */
function nameableAssets(cluster: AudrenClusterId, knownAssets: readonly PortfolioKnownAsset[] | undefined): AssetRef[] {
  const own = (knownAssets ?? []).filter((a) => !a.isNativeSol && isPubkeyString(a.mint) && Number.isInteger(a.decimals));
  const assets = new Map<string, AssetRef>([["", NATIVE_SOL_ASSET]]);
  for (const { mint, decimals } of [...getWellKnownTokens(cluster), ...own]) assets.set(`${mint}|${decimals}`, { mint, decimals });
  return [...assets.values()];
}

/**
 * Groups notes per token and names each token by its on-chain vault. The vaults read are those of every token that can
 * be named, whatever the notes hold, so the read tells the RPC nothing about them.
 */
async function nameBalances(
  notes: readonly RecoveredNote[],
  rpc: PortfolioRpcReader,
  opts: {
    programId: string;
    epoch: number;
    cluster: AudrenClusterId;
    commitment: string;
    knownAssets?: readonly PortfolioKnownAsset[];
    warnings: string[];
  },
): Promise<PortfolioAssetBalance[]> {
  const assets = nameableAssets(opts.cluster, opts.knownAssets);
  let assetVaults: ParsedAssetVault[];
  try {
    assetVaults = await readAssetVaults(rpc, { ...opts, assets });
  } catch (err) {
    opts.warnings.push(
      `Token names could not be confirmed (${remoteErrorText(err)}), so balances are shown without them. Your funds are safe; refresh to try again.`,
    );
    return summarizeUnspentBalances(notes, opts);
  }
  const balances = summarizeUnspentBalances(notes, { ...opts, assetVaults });
  const heldIds = new Set(balances.map((b) => b.assetIdHex));
  for (const asset of assets) {
    // Notes under a later attempt of a token exist only when another mint had its first id, and then they are named too.
    if (!heldIds.has(bytesToHex(assetIdToBytes(deriveAssetId(asset.mint, asset.decimals))))) continue;
    const problem = assetMintProblem(assetVaults, opts.epoch, asset);
    if (problem) opts.warnings.push(`A balance looks like ${asset.mint} but is not shown as that token. ${problem}.`);
  }
  return balances;
}

/**
 * Group unspent Vault notes by `assetId` with exact `bigint` totals and optional mint/symbol metadata.
 * Preserves distinct Native SOL (`assetKind = 0`) vs SPL Wrapped SOL (`WSOL_MINT`, `assetKind = 1`) identities.
 *
 * A note carries only a 62-bit id of its token. `assetVaults` (`readAssetVaults`, for the notes' epoch) says which mint
 * is behind it: a token is named, and its decimals are given, only by the vault whose own fields hash to the note's id.
 */
export function summarizeUnspentBalances(
  unspent: readonly RecoveredNote[],
  opts?: {
    cluster?: AudrenClusterId;
    knownAssets?: readonly PortfolioKnownAsset[];
    assetVaults?: readonly ParsedAssetVault[];
  },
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

  // Metadata per full mint, native SOL under `SYSTEM_PROGRAM_ID` as in its vault.
  const metaByMint = new Map<string, PortfolioKnownAsset>();
  metaByMint.set(SYSTEM_PROGRAM_ID, {
    mint: WSOL_MINT,
    symbol: "SOL",
    decimals: 9,
    tokenProgram: SPL_TOKEN_PROGRAM_ID,
    isToken2022: false,
  });
  for (const wk of getWellKnownTokens(opts?.cluster ?? "mainnet-beta")) {
    metaByMint.set(wk.mint, {
      mint: wk.mint,
      symbol: wk.mint === WSOL_MINT ? "WSOL" : wk.symbol,
      decimals: wk.decimals,
      tokenProgram: wk.tokenProgram,
      isToken2022: wk.isToken2022,
    });
  }
  for (const custom of opts?.knownAssets ?? []) {
    const key = custom.isNativeSol ? SYSTEM_PROGRAM_ID : custom.mint;
    metaByMint.set(key, { ...metaByMint.get(key), ...custom });
  }
  const vaultByHex = new Map((opts?.assetVaults ?? []).map((v) => [bytesToHex(assetIdToBytes(v.assetId)), v]));

  return Array.from(byAsset.entries())
    .map(([assetIdHex, entry]) => {
      const claimed = vaultByHex.get(assetIdHex);
      const vault = claimed && assetIdIsOf(entry.assetId, claimed) ? claimed : undefined;
      const meta = vault && metaByMint.get(vault.mintKey);
      const isNativeSol = vault?.assetKind === ASSET_KIND.NATIVE_SOL;
      return {
        assetId: entry.assetId,
        assetIdHex,
        totalAtomic: entry.totalAtomic,
        noteCount: entry.notes.length,
        notes: entry.notes,
        isNativeSol,
        mint: meta?.mint ?? vault?.mintKey,
        symbol: meta?.symbol,
        decimals: vault?.decimals,
        tokenProgram: meta?.tokenProgram ?? vault?.tokProgKey,
        isToken2022: meta?.isToken2022 ?? (vault && vault.tokProgKey === TOKEN_2022_PROGRAM_ID),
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
 * - `AudrenLedgerState.fromGmaVerified` checks every page: leaves against the forest roots of `MaspPool`, spent notes
 *   against its count, memos and mails against the counts and the SHA-256 history heads of `PoolConfig`.
 * - **With `opts.rpc` (REQUIRED to trust the result)** `MaspPool`, `PoolConfig` and the `CheckpointRing` come from Solana
 *   and not from the Gateway, so it cannot leave out, change or add a record. The nullifier shards of the spent notes are
 *   compared with Solana too (unless `verifyTouchedShards === false`).
 * - Without `opts.rpc` the result only agrees with itself: the Gateway supplied the roots as well.
 * - The program and epoch are ALWAYS the caller's (`opts.programId ?? DEFAULT_PROGRAM_ID`, `opts.epoch ?? 0`); a
 *   Gateway that names any other program or epoch is rejected.
 * - A dishonest RPC can still present an old or made-up ledger, and nothing forces a sender to encrypt a usable memo.
 *   Always pass the `floors` of your last verified sync so that a stale snapshot is refused.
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
    /** Ceiling on the ledger pages one sync will read (default `DEFAULT_MAX_SYNC_PAGES`). */
    maxPages?: number;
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
    assertSyncPageBudget(respPool, respCfg, opts?.maxPages);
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

  const commitment = opts?.commitment ?? "confirmed";
  if (opts?.rpc) {
    // The pages are then verified against Solana's own roots, counts and history heads instead of the Gateway's.
    const poolAddr = maspPoolPda(expectedProgramId, expectedEpoch).address;
    const cfgAddr = poolConfigPda(expectedProgramId, expectedEpoch).address;
    const ckptAddr = checkpointRingPda(expectedProgramId, expectedEpoch).address;
    const [poolAcc, cfgAcc, ckptAcc] = (await readAccountsBatched(opts.rpc, [poolAddr, cfgAddr, ckptAddr], commitment)).map(
      (acc) => (acc && (!acc.owner || acc.owner === expectedProgramId) ? acc : null),
    );
    if (!poolAcc) throw new Error(`RPC verification failed: MaspPool (${poolAddr}) missing or wrong owner`);
    if (!cfgAcc) throw new Error(`RPC verification failed: PoolConfig (${cfgAddr}) missing or wrong owner`);
    const live = parseMaspPool(poolAcc.data);
    const liveCfg = parsePoolConfig(cfgAcc.data);
    if (
      live.nextSeq !== gwPool.nextSeq ||
      live.nfCount !== gwPool.nfCount ||
      liveCfg.authMemoCount !== gwCfg.authMemoCount ||
      liveCfg.authCtCount !== gwCfg.authCtCount
    ) {
      throw new Error(
        `Gateway MaspPool snapshot (nextSeq=${gwPool.nextSeq}, nfCount=${gwPool.nfCount}) does not match live Solana RPC (nextSeq=${live.nextSeq}, nfCount=${live.nfCount})`,
      );
    }
    poolData = poolAcc.data;
    cfgData = cfgAcc.data;
    ckptData = ckptAcc?.data ?? null;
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

  const { rpc } = opts ?? {};
  if (rpc && opts?.verifyTouchedShards !== false && ledger.spentNullifiers.length > 0) {
    await ledger.matchTouchedShards(expectedProgramId, async (keys) => {
      const accounts = await readAccountsBatched(rpc, keys, commitment);
      return {
        data: accounts.map((acc) => (acc && (!acc.owner || acc.owner === expectedProgramId) ? acc.data : null)),
        ownerVerified: accounts.every((acc) => acc?.owner === expectedProgramId),
      };
    });
  }

  return ledger;
}

// =============================================================================
// Spending Card Discovery (one scan of all Cards, matched locally)
// =============================================================================

export interface DiscoveredSpendingCard {
  address: string;
  ataAddress: string;
  /** The random number this wallet gave the Card. With `terms` it is all `PqSpendingCard.fromSeed` needs. */
  cardNumber: bigint;
  terms: CardTerms;
  assetKind: number;
  isNativeSol: boolean;
  isToken2022: boolean;
  mint: string;
  tokenProgram: string;
  decimals: number;
  /** What the Card can spend. Left out when its token account could not be read: that is not zero, and `warnings` says so. */
  balance?: bigint;
  nextTap: number;
  remainingTaps: number;
  reclaimDest: string;
  inactivitySlots: bigint;
  reclaimAfterSlot: bigint;
  cardId: Uint8Array;
  configHash: Uint8Array;
  recoveryRoot: Uint8Array;
  wotsRoot: Uint8Array;
  cardAccount: ParsedCardAccount;
  /**
   * Builds the 1,024-leaf WOTS+ signer for `0x0F CardPay` or `0x12 CardSwap`, on first use (about a second).
   *
   * Each tap uses a one-time key, and two different payments signed with one tap let anyone forge a third. Use a card on
   * ONE device only, store the tap number before a signature leaves it (`persistNextTap`), hold a lock across tabs, and
   * pass the stored number here. On a restored or second device do not sign payments: use `signColdReclaim` and open a
   * fresh card.
   */
  openSigner(persistedNextTap?: number): PqSpendingCard;
  /** The deterministic `576 B` signature of `0x11 CardReclaim mode=0`. Builds the signer on first use, like `openSigner`. */
  signColdReclaim(): Uint8Array;
}

export interface CardDiscoveryResult {
  /**
   * The wallet's own open Cards, every one safe to load. A closed Card cannot be found from the seed: to sweep SOL that
   * reaches it later (`ixCardSweepClosed`), an app must have stored its number and terms.
   */
  active: DiscoveredSpendingCard[];
  /** `false` when Cards were not looked for, or the RPC could not list them: `active` then says nothing. */
  searched: boolean;
  warnings: string[];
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

/** Rent of a 304-byte card at 6,960 lamports per byte, above what Solana charges: without an answer from the RPC the balance shown can be too low, never too high. */
const HIGHEST_CARD_RENT_LAMPORTS = 3_006_720n;

/** The rent a card account keeps, which is not part of what it can spend. */
async function readCardRent(rpc: PortfolioRpcReader, warnings: string[]): Promise<bigint> {
  if (!rpc.getMinimumBalanceForRentExemption) return HIGHEST_CARD_RENT_LAMPORTS;
  try {
    return await rpc.getMinimumBalanceForRentExemption(CARD_ACCOUNT_SIZE);
  } catch (err) {
    warnings.push(
      `Card rent could not be read (${remoteErrorText(err)}); SOL card balances assume ${HIGHEST_CARD_RENT_LAMPORTS} lamports of rent.`,
    );
    return HIGHEST_CARD_RENT_LAMPORTS;
  }
}

/** Config hashes of own Cards by card id, kept with the RPC client so that a refresh does not derive every Card again. */
const ownCardConfigHashes = new WeakMap<object, Map<string, Uint8Array>>();

/**
 * Finds the open Spending Cards of a wallet, whatever their token, number, terms or payout address.
 *
 * It reads ALL Cards of the program and opens the 16-byte hint of each with the seed (one hash per Card), so the RPC does
 * not learn which ones are this wallet's. A Card that opens is then derived from the seed in full, its signing root included,
 * and left out unless the account is exactly that Card: anyone can create a look-alike whose money only they can spend. That
 * takes about a second for each own Card, once per `rpc` object, in short slices that keep a page responsive.
 */
export async function discoverSpendingCards(
  masterSeed32: Uint8Array,
  rpc: PortfolioRpcReader,
  opts?: {
    programId?: string;
    /** Defaults to `"mainnet-beta"`. For a local validator pass its genesis hash. */
    cluster?: ClusterRef;
    commitment?: "processed" | "confirmed" | "finalized";
  },
): Promise<CardDiscoveryResult> {
  if (masterSeed32.length !== 32) throw new RangeError("masterSeed must be exactly 32 bytes");
  const programId = opts?.programId ?? DEFAULT_PROGRAM_ID;
  const scope = { programId, cluster: clusterId(opts?.cluster ?? "mainnet-beta") };
  const commitment = opts?.commitment ?? "confirmed";
  const warnings: string[] = [];
  const masterSeed = masterSeed32.slice();

  const describe = (address: string, parsed: ParsedCardAccount, cardNumber: bigint, balance: bigint | undefined): DiscoveredSpendingCard => {
    const isNativeSol = parsed.assetKind === ASSET_KIND.NATIVE_SOL;
    const mint = isNativeSol ? WSOL_MINT : parsed.mintKey;
    const terms: CardTerms = {
      ...scope,
      assetKind: parsed.assetKind,
      mintKey: parsed.mintKey,
      reclaimDest: parsed.reclaimDest,
      inactivitySlots: parsed.inactivitySlots,
    };
    const chainNextTap = parsed.nextTap;
    let cachedSigner: PqSpendingCard | null = null;
    const ownSigner = (): PqSpendingCard =>
      (cachedSigner ??= PqSpendingCard.fromSeed({ masterSeed, cardNumber, terms, nextTap: chainNextTap }));
    return {
      address,
      ataAddress: isNativeSol ? address : parsed.cardAtaKey,
      cardNumber,
      terms,
      assetKind: parsed.assetKind,
      isNativeSol,
      isToken2022: parsed.assetKind === ASSET_KIND.TOKEN_2022,
      mint,
      tokenProgram: isNativeSol ? SPL_TOKEN_PROGRAM_ID : parsed.tokProgKey,
      decimals: registryDecimals(mint) ?? parsed.decimals,
      ...(balance === undefined ? {} : { balance }),
      nextTap: parsed.nextTap,
      remainingTaps: Math.max(0, CARD_MAX_TAPS - parsed.nextTap),
      reclaimDest: parsed.reclaimDest,
      inactivitySlots: parsed.inactivitySlots,
      reclaimAfterSlot: parsed.reclaimAfterSlot,
      cardId: parsed.cardId.slice(),
      configHash: parsed.configHash.slice(),
      recoveryRoot: parsed.recoveryRoot.slice(),
      wotsRoot: parsed.wotsRoot.slice(),
      cardAccount: parsed,
      openSigner(persistedNextTap?: number): PqSpendingCard {
        const signer = ownSigner();
        signer.advanceMinTap(Math.max(chainNextTap, persistedNextTap ?? 0));
        return signer;
      },
      signColdReclaim(): Uint8Array {
        return ownSigner().signReclaim();
      },
    };
  };

  const listCards = rpc.getProgramAccounts?.bind(rpc);
  if (!listCards) {
    warnings.push("Spending Cards were not looked up: this RPC reader has no getProgramAccounts. The funds on them are safe.");
    return { active: [], searched: false, warnings };
  }
  try {
    // Offset 256 is the card's config hash, which the program computes from the card's fixed parameters: choosing its
    // leading bytes costs a hash search per card, unlike the free-form card id.
    const accounts = await scanProgramAccountsInRanges(
      (range) =>
        listCards(programId, {
          commitment,
          filters: [
            { dataSize: CARD_ACCOUNT_SIZE },
            { memcmp: { offset: 0, bytes: base58Encode(utf8(MAGIC.CARD)) } },
            ...(range ? [range] : []),
          ],
        }),
      { prefixOffset: 256, key: (item) => item.pubkey, memo: rpc },
    );

    const own: Array<{ address: string; lamports: bigint; parsed: ParsedCardAccount; cardNumber: bigint }> = [];
    const everyTokenCardAta = new Set<string>();
    let configHashes = ownCardConfigHashes.get(rpc);
    if (!configHashes) ownCardConfigHashes.set(rpc, (configHashes = new Map()));
    const slice = new TimeSlice();
    for (const acc of accounts) {
      if (slice.isOver()) await slice.next();
      if (acc.owner !== programId || acc.data.length !== CARD_ACCOUNT_SIZE) continue;
      let parsed;
      try {
        parsed = parseCardState(acc.data);
      } catch {
        continue;
      }
      if (parsed.tombstone) continue;
      if (parsed.assetKind !== ASSET_KIND.NATIVE_SOL) everyTokenCardAta.add(parsed.cardAtaKey);
      const matched = await matchCardAccountToMasterSeed(masterSeed, parsed, scope, configHashes);
      if (!matched) continue;
      // The address is where the user sends money: take it only if it is the one these card parameters derive.
      if (acc.pubkey !== cardPda(programId, parsed.cardId, parsed.configHash).address) continue;
      if (parsed.assetKind !== ASSET_KIND.NATIVE_SOL && parsed.cardAtaKey !== cardAtaPda(programId, acc.pubkey).address) continue;
      own.push({ address: acc.pubkey, lamports: acc.lamports, parsed, cardNumber: matched.cardNumber });
    }

    // The balance read must not tell the RPC which cards are this wallet's: the rent call is always
    // made, and the token accounts requested are a cover set chosen independently of ownership.
    const tokenCardAtas = cardBalanceCoverSet(
      masterSeed,
      everyTokenCardAta,
      own.filter((c) => c.parsed.assetKind !== ASSET_KIND.NATIVE_SOL).map((c) => c.parsed.cardAtaKey),
    );
    const [cardRent, ataInfos] = await Promise.all([
      readCardRent(rpc, warnings),
      readAccountsBatched(rpc, tokenCardAtas, commitment),
    ]);
    const ataInfoOf = new Map(tokenCardAtas.map((ata, i) => [ata, ataInfos[i]]));
    const balanceOf = ({ address, parsed, lamports }: (typeof own)[number]): bigint | undefined => {
      if (parsed.assetKind === ASSET_KIND.NATIVE_SOL) return lamports > cardRent ? lamports - cardRent : 0n;
      const info = ataInfoOf.get(parsed.cardAtaKey);
      const tokenProgram = parsed.tokProgKey;
      // A reader that returns no owners leaves the mint and the authority to check.
      const balance = tokenBalance(info && { ...info, owner: info.owner || tokenProgram }, { mint: parsed.mintKey, owner: address, tokenProgram });
      if (balance === undefined) {
        warnings.push(
          `The balance of Card ${address} could not be read, because the RPC did not return its token account ${parsed.cardAtaKey}. ` +
            "The funds on it are safe. Try again, or use another RPC.",
        );
      }
      return balance;
    };

    const active = own
      .map((c) => describe(c.address, c.parsed, c.cardNumber, balanceOf(c)))
      .sort((a, b) =>
        a.isNativeSol !== b.isNativeSol ? (a.isNativeSol ? -1 : 1) : a.mint.localeCompare(b.mint) || a.address.localeCompare(b.address),
      );
    return { active, searched: true, warnings };
  } catch (err) {
    warnings.push(
      `Spending Cards could not be looked up (${remoteErrorText(err)}). The funds on them are safe. Try again, or use an RPC that ` +
        "allows getProgramAccounts for this program.",
    );
    return { active: [], searched: false, warnings };
  }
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
  /** True iff `currentSlot > expirySlot`: anybody can now refund it (`ixSettleDefiEscrow` without a route or key). */
  isExpired: boolean;
  refundLeftover: boolean;
  ticket: ParsedDefiTicket;
}

/**
 * Finds the open swaps of a wallet, or of a `FullViewingKey`. The wallet's owner can end each of them at any time and gets
 * the input back: pass `AudrenWallet.ticketCancelKey(ticket)` as `cancelKey` to `ixSettleDefiEscrow`.
 *
 * - **Default (`mode: "gpa"`):** Fetches all open tickets of the Audren program and matches `parsed.nf1` against the caller's spent nullifier set **100% locally in memory** —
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
  // With nothing to look up, the "gpa" reads still run as usual: skipping them would tell the RPC that nothing was spent.
  if (uniqueNfs.length === 0 && (mode === "gma" || typeof rpc.getProgramAccounts !== "function")) return [];

  const found: Array<{ ticketAddress: string; nf1: Uint8Array; nf1Hex: string; ticket: ParsedDefiTicket }> = [];
  const vaultKeys = new Set<string>();
  let liveSlot: number | null = null;

  if (mode === "gpa") {
    if (typeof rpc.getProgramAccounts !== "function") {
      throw new Error(
        'RPC reader does not implement getProgramAccounts for privacy-preserving swap discovery (pass mode: "gma" explicitly if you accept per-nullifier PDA lookups).',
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
      // Vault metadata is read for every open ticket's vaults, also when none is this wallet's, so the follow-up read tells the RPC nothing.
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

  const vaultList = Array.from(vaultKeys);
  const vaultAccs = await readAccountsBatched(rpc, vaultList, commitment);
  const parsedVaults = new Map<string, ReturnType<typeof parseAssetVault>>();
  for (let i = 0; i < vaultList.length; i++) {
    const acc = vaultAccs[i];
    if (!acc || (acc.owner && acc.owner !== programId)) continue;
    try {
      const vault = parseAssetVault(acc.data);
      if (assetVaultPda(programId, epoch, vault.assetId).address === vaultList[i]) parsedVaults.set(vaultList[i], vault);
    } catch {
      // ignore
    }
  }

  const mintOf = (vault: ParsedAssetVault | undefined): string | undefined =>
    vault && (vault.assetKind === ASSET_KIND.NATIVE_SOL ? WSOL_MINT : vault.mintKey);
  return found.map(({ ticketAddress, nf1, nf1Hex, ticket }) => {
    const srcV = parsedVaults.get(ticket.srcVault);
    const dstV = parsedVaults.get(ticket.dstVault);
    const srcMint = mintOf(srcV);
    const dstMint = mintOf(dstV);
    const isExpired = liveSlot !== null && BigInt(liveSlot) > ticket.expirySlot;
    return {
      ticketAddress,
      escrowAuthAddress: escrowAuthPda(programId, epoch, nf1, ticket.escrowSalt).address,
      epoch,
      nf1,
      nf1Hex,
      srcVault: ticket.srcVault,
      dstVault: ticket.dstVault,
      srcAssetId: srcV?.assetId,
      dstAssetId: dstV?.assetId,
      srcMint,
      dstMint,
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
      refundLeftover: ticket.refundLeftover,
      ticket,
    };
  });
}

// =============================================================================
// One-Front-Door Unified Portfolio Recovery (`recoverWalletPortfolio`)
// =============================================================================

/** Says in words what a contact-channel scan left out, if anything. */
function channelScanWarnings(scan: ContactChannelScanStatus, canContinue: boolean): string[] {
  const out: string[] = [];
  if (!scan.complete) {
    out.push(
      "Not every repeat payment was looked for, because this pool holds very many of them. Received funds may be missing here; " +
        `they are safe. To see them, ${canContinue ? "scan again with the same wallet object, or " : ""}pass maxChannelChecks: Infinity to finish in one go.`,
    );
  }
  if (scan.channelsAtRotationLimit > 0) {
    out.push(
      `${scan.channelsAtRotationLimit} sender(s) used very many address rotations. If a payment from one of them is missing, ` +
        "it is safe: scan again with a higher maxChannelRotations.",
    );
  }
  return out;
}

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
    /** What the search for repeat payments covered; `warnings` says it in words when it is not complete. */
    channelScan: ContactChannelScanStatus;
  };
  cards: CardDiscoveryResult;
  claimLinks: {
    links: DiscoveredSenderBearerLink[];
    claimable: DiscoveredSenderBearerLink[];
    claimed: DiscoveredSenderBearerLink[];
    /** The index for the next link. Left out with `includeClaimLinks: false`: without a scan no index is known to be free. */
    nextUnusedIndex?: bigint;
  };
  /** Left out when open swaps were not looked for or could not be listed (`warnings` says so): that is not "none". */
  openDefiEscrows?: DiscoveredDefiEscrow[];
  /** The receiving directory entry of `ownerPubkey`, as a sender sees it. */
  stealthDir?: {
    address: string;
    /**
     * - `"matched"`: signed by the wallet and holds this Vault's keys, so payments to the Solana address arrive here.
     * - `"mismatched"`: signed by the wallet, but for the keys of another Vault.
     * - `"revoked"`: switched off for good.
     * - `"wrong_signature"`: this Vault's keys, but the stored signature is wrong, so senders who only have the Solana address
     *   refuse it. Registering again (`ixRegisterStealthDir`) repairs it; `compactAddress` works meanwhile.
     * - `"not_genuine"`: other keys, not signed by the wallet, so senders refuse it.
     * - `"none"`: not registered. `"unavailable"`: the RPC did not answer.
     */
    status: "matched" | "mismatched" | "revoked" | "wrong_signature" | "not_genuine" | "none" | "unavailable";
    /** The short address (`aud1…`), when the entry holds this Vault's keys. */
    compactAddress?: string;
    /** The registered keys, when they are signed by the wallet or this Vault's own. */
    keys?: ReceivingKeys;
  };
  warnings: string[];
}

/**
 * Everything a wallet owns, from its 32-byte `masterSeed` (or `AudrenWallet`) and any Solana RPC, in one call: vault notes,
 * balances and incoming channels, open Spending Cards, claim links, open swaps, and the directory entry of `ownerPubkey`.
 *
 * Balances are named only after their mint was compared with the on-chain vault; `warnings` says when one was not.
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
    /** The connected Solana address: its receiving directory entry is compared with this Vault. */
    ownerPubkey?: string;
    /** Assets to name besides SOL and the curated tokens. */
    knownAssets?: readonly PortfolioKnownAsset[];
    includeCards?: boolean;
    /** High-water marks this wallet persisted from earlier syncs (`ledger.floors()`); a snapshot behind any of them is refused as stale. */
    floors?: LedgerFloors;
    includeClaimLinks?: boolean;
    /** Defaults to `BEARER_LINK_GAP_LIMIT`. */
    claimLinkGapLimit?: number;
    includeOpenDefiEscrows?: boolean;
    /** Defaults to privacy-preserving `"gpa"` (never reveals spent nullifiers to RPC). */
    defiEscrowMode?: "gpa" | "gma";
    maxChannelRotations?: number;
    /** See `AudrenWallet.recoverFromLedger`. A scan continues only with the same `AudrenWallet` object, not with a seed. */
    maxChannelChecks?: number;
    extraChannels?: readonly ContactChannel[];
  },
): Promise<WalletPortfolioSnapshot> {
  const wallet = walletOrSeed instanceof AudrenWallet ? walletOrSeed : AudrenWallet.fromSeed(walletOrSeed);
  const cluster = canonicalClusterName(opts?.cluster ?? "mainnet-beta") as AudrenClusterId;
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
        `Gateway ledger sync failed (${remoteErrorText(err)}); fell back directly to Solana RPC.`,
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

  const network = poolCluster(ledger.config, cluster);
  const vaultRec = wallet.recoverFromLedger(ledger, {
    maxChannelRotations: opts?.maxChannelRotations,
    maxChannelChecks: opts?.maxChannelChecks,
    extraChannels: opts?.extraChannels,
  });
  warnings.push(...channelScanWarnings(vaultRec.channelScan, wallet === walletOrSeed));
  const balancesByAsset = await nameBalances(vaultRec.unspent, rpc, {
    programId,
    epoch: ledger.epoch,
    cluster,
    commitment,
    knownAssets: opts?.knownAssets,
    warnings,
  });

  const claimLinksRaw: { links: DiscoveredSenderBearerLink[]; nextUnusedIndex?: bigint } =
    opts?.includeClaimLinks === false
      ? { links: [] }
      : scanSenderBearerLinks(wallet.masterSeed, ledger, {
          cluster,
          programId,
          spentNullifiers: ledger.imt,
          gapLimit: opts?.claimLinkGapLimit,
        });

  const spentNotes = vaultRec.notes.filter((n) => n.nullifierBytes && ledger.imt.contains(n.nullifierBytes));

  const [cards, openDefiEscrows, stealthDir] = await Promise.all([
    opts?.includeCards === false
      ? Promise.resolve<CardDiscoveryResult>({ active: [], searched: false, warnings: [] })
      : discoverSpendingCards(wallet.masterSeed, rpc, { programId, cluster: network, commitment }),
    opts?.includeOpenDefiEscrows === false
      ? Promise.resolve(undefined)
      : discoverOpenDefiEscrows(spentNotes, rpc, {
          programId,
          epoch: ledger.epoch,
          commitment,
          mode: opts?.defiEscrowMode ?? "gpa",
        }).catch((err) => {
          warnings.push(`Open swaps could not be looked up (${remoteErrorText(err)}). The funds in them are safe. Try again.`);
          return undefined;
        }),
    opts?.ownerPubkey
      ? inspectDirectoryEntry(wallet, opts.ownerPubkey, rpc, { programId, cluster: network, commitment }, warnings)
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
      channelScan: vaultRec.channelScan,
    },
    cards,
    claimLinks: {
      links: claimLinksRaw.links,
      claimable: claimLinksRaw.links.filter((l) => l.status === "claimable"),
      claimed: claimLinksRaw.links.filter((l) => l.status === "claimed"),
      nextUnusedIndex: claimLinksRaw.nextUnusedIndex,
    },
    ...(openDefiEscrows ? { openDefiEscrows } : {}),
    ...(stealthDir ? { stealthDir } : {}),
    warnings,
  };
}

async function inspectDirectoryEntry(
  wallet: AudrenWallet,
  owner: string,
  rpc: PortfolioRpcReader,
  scope: { programId: string; cluster: ClusterRef; commitment: string },
  warnings: string[],
): Promise<NonNullable<WalletPortfolioSnapshot["stealthDir"]>> {
  const address = stealthDirPda(scope.programId, owner).address;
  const unavailable = (err: unknown): { address: string; status: "unavailable" } => {
    warnings.push(`The directory entry of ${owner} could not be read (${remoteErrorText(err)}), so its state is not known. Try again, or use another RPC.`);
    return { address, status: "unavailable" };
  };
  try {
    const keys = await lookupReceivingKeys(owner, rpc, scope);
    if (bytesEqual(keys.keyId, wallet.keyId)) return { address, status: "matched", compactAddress: wallet.compactAddress(owner), keys };
    warnings.push(
      `The directory entry of ${owner} holds the keys of another Vault, so payments to that Solana address do not arrive here. If ` +
        "that is not a Vault of yours, revoke the entry and stop using that Solana wallet. Funds already in this Vault are safe.",
    );
    return { address, status: "mismatched", keys };
  } catch (err) {
    const code = err instanceof ReceivingKeysError ? err.code : undefined;
    if (code === "NOT_REGISTERED") return { address, status: "none" };
    if (code === "REVOKED") return { address, status: "revoked" };
    if (code === "KEYS_NOT_GENUINE") {
      // The short address names this Vault's keys, so its lookup succeeds exactly when only the signature is wrong.
      const compactAddress = wallet.compactAddress(owner);
      let keys: ReceivingKeys | undefined;
      try {
        keys = await lookupReceivingKeys(compactAddress, rpc, scope);
      } catch (failure) {
        if (!(failure instanceof ReceivingKeysError)) return unavailable(failure);
      }
      if (keys) {
        warnings.push(
          `The directory entry of ${owner} holds your keys but a wrong signature, so nobody can pay you at that Solana address. ` +
            "Register again to repair it. Your short address (aud1…) and the funds in this Vault are not affected.",
        );
        return { address, status: "wrong_signature", compactAddress, keys };
      }
      warnings.push(
        `The directory entry of ${owner} is not signed by that wallet, so nobody can pay you at that Solana address. Give senders ` +
          "your long address (audpq1…) instead. Funds in this Vault are safe.",
      );
      return { address, status: "not_genuine" };
    }
    return unavailable(err);
  }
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
  /** `true` for `audfvk1…`, whose proof shows that it tells spent notes from unspent ones; `false` for `audivk1…`. */
  spentStatusAvailable: boolean;
  /** Whether the key was compared with `expectedRecipientAddress` (`false` means nobody checked whose vault this is). */
  recipientChecked: boolean;
  recipientMatches?: boolean;
  recipientCheckError?: string;
  canSpend: false;
  cluster: AudrenClusterId;
  epoch: number;
  programId: string;
  ledgerSource?: "rpc" | "gateway_verified" | "provided";
  ownerPkHex?: string;
  notes: Array<RecoveredNote & { spent?: boolean }>;
  /** Populated ONLY when `spentStatusAvailable === true` (`audfvk1…`). Empty for `audivk1…` so spent incoming notes are never misclassified as unspent! */
  unspentNotes: RecoveredNote[];
  /**
   * Unspent balances for `audfvk1…`, or everything ever received for `audivk1…`. What is listed is real, but it is a lower
   * bound: a holder can hand out a key that does not open every note.
   */
  balancesByAsset: PortfolioAssetBalance[];
  incomingChannelCount: number;
  /** What a reader has to know before relying on the result, in words. */
  warnings: string[];
}

/**
 * Inspect an Audren Read-Only Viewing Key (`audivk1…` incoming-only OR `audfvk1…` full watch-only)
 * directly against Solana RPC (or optional RPC-verified Gateway pages) — ZERO spend capability!
 *
 * `ok` means that the key could be read and, with `expectedRecipientAddress`, that it is that recipient's. It does not
 * mean that anything was paid.
 */
export async function inspectReadOnlyViewingKeyOnChain(
  viewKeyBech32: string,
  rpc: PortfolioRpcReader,
  opts?: {
    /** Checks the proof inside an `audfvk1…` key. Required for one: without the check its spent status would mean nothing. */
    prover?: Pick<AudrenWasmProver, "verifyMode3">;
    /** The network whose vault is meant, `"mainnet-beta"` unless given. An RPC of another network gives `ok: false`. */
    cluster?: AudrenClusterId;
    epoch?: number;
    programId?: string;
    commitment?: "processed" | "confirmed" | "finalized";
    ledger?: AudrenLedgerState;
    gatewayClient?: Pick<AudrenGatewayClient, "ledgerPages">;
    knownAssets?: readonly PortfolioKnownAsset[];
    maxChannelRotations?: number;
    /** See `AudrenWallet.recoverFromLedger`; `Infinity` scans everything in one go. */
    maxChannelChecks?: number;
    /**
     * Optional `aud1…`, `audpq1…`, registered Solana address, or 64-hex `ownerPk` whose key this must be. An address is
     * compared with both keys of the vault, a bare `ownerPk` only with the owner key.
     */
    expectedRecipientAddress?: string;
  },
): Promise<ReadOnlyViewingKeyInspection> {
  const cluster = canonicalClusterName(opts?.cluster ?? "mainnet-beta") as AudrenClusterId;
  const epoch = opts?.epoch ?? 0;
  const programId = opts?.programId ?? DEFAULT_PROGRAM_ID;
  const commitment = opts?.commitment ?? "confirmed";
  const trimmed = viewKeyBech32.trim();
  const expectedRecipient = opts?.expectedRecipientAddress?.trim() ?? "";
  const recipientChecked = expectedRecipient !== "";
  const failed = (reason: string, extra?: Partial<ReadOnlyViewingKeyInspection>): ReadOnlyViewingKeyInspection => ({
    ok: false,
    spentStatusAvailable: false,
    canSpend: false,
    cluster,
    epoch,
    programId,
    recipientChecked,
    notes: [],
    unspentNotes: [],
    balancesByAsset: [],
    incomingChannelCount: 0,
    warnings: [],
    reason,
    ...extra,
  });

  let fvk: FullViewingKey | null = null;
  let ivk: IncomingViewingKey | null = null;
  try {
    if (trimmed.toLowerCase().startsWith("audfvk1")) {
      if (!opts?.prover) {
        return failed("A full viewing key is only read after its proof was checked. Pass an AudrenWasmProver as prover");
      }
      fvk = verifyFvk(opts.prover, trimmed);
    } else if (trimmed.toLowerCase().startsWith("audivk1")) {
      ivk = IncomingViewingKey.fromBech32(trimmed);
    } else {
      return failed("Expected a Bech32m audivk1… (incoming-only) or audfvk1… (full watch-only) viewing key");
    }
  } catch (err) {
    return failed(err instanceof Error ? err.message : String(err));
  }

  const viewKey = fvk ?? ivk!;
  const identity = {
    keyKind: fvk ? ("fvk" as const) : ("ivk" as const),
    ownerPkHex: bytesToHex(digestToBytes(viewKey.ownerPk)),
  };
  if (recipientChecked) {
    const expected = await resolveExpectedRecipient(expectedRecipient, { cluster, programId, commitment }, rpc);
    // Anyone can put a public owner key next to an encryption key of their own, so the owner key alone is not enough.
    const problem = !expected.ok
      ? expected.error
      : expected.ownerPkHex !== identity.ownerPkHex
        ? "This viewing key belongs to another vault than the expected recipient address"
        : expected.xwingPk && !bytesEqual(expected.xwingPk, viewKey.xwingPk)
          ? "This viewing key names the expected recipient but holds another encryption key, so it cannot show what that address received"
          : undefined;
    if (problem) return failed(problem, { ...identity, recipientMatches: false, recipientCheckError: problem });
  }
  const recipient = { recipientChecked, ...(recipientChecked ? { recipientMatches: true } : {}) };
  const warnings: string[] = [];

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

  try {
    poolCluster(ledger.config, cluster);
  } catch (err) {
    return failed(remoteErrorText(err), identity);
  }

  const naming = { programId, epoch: ledger.epoch, cluster, commitment, knownAssets: opts?.knownAssets, warnings };
  const { maxChannelRotations, maxChannelChecks } = opts ?? {};
  if (fvk) {
    const scan = scanLedgerWithFvk(fvk, ledger, { maxChannelRotations, maxChannelChecks });
    const annotated = scan.notes.map((n) => ({
      ...n,
      spent: Boolean(n.nullifierBytes && ledger.imt.contains(n.nullifierBytes)),
    }));
    warnings.push(
      "Every note shown is confirmed on Solana, and so is whether it was spent. The holder may have more than this key shows, and " +
        "swap results are listed as notes but not counted, because a viewing key cannot confirm them.",
      ...channelScanWarnings(scan.channelScan, false),
    );
    const balancesByAsset = await nameBalances(scan.unspent, rpc, naming);
    return {
      ok: true,
      ...identity,
      ...recipient,
      scope: "full_watch_only",
      spentStatusAvailable: true,
      canSpend: false,
      cluster,
      epoch: ledger.epoch,
      programId,
      ledgerSource,
      notes: annotated,
      unspentNotes: scan.unspent,
      balancesByAsset,
      incomingChannelCount: scan.incomingChannels.length,
      warnings,
    };
  }

  const scan = scanLedgerWithIvk(ivk!, ledger, maxChannelRotations, { maxChannelChecks });
  warnings.push(...channelScanWarnings(scan.channelScan, false));
  const balancesByAsset = await nameBalances(scan.notes, rpc, naming);
  return {
    ok: true,
    ...identity,
    ...recipient,
    scope: "incoming_only",
    spentStatusAvailable: false,
    canSpend: false,
    cluster,
    epoch: ledger.epoch,
    programId,
    ledgerSource,
    notes: scan.notes,
    unspentNotes: [],
    balancesByAsset,
    incomingChannelCount: scan.incomingChannels.length,
    warnings,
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
 *   2. Mode 1 `PaymentReceiptEnvelope` JSON (`audren-receipt/v3`) -> checked against its `LeafPage` PDA
 *   3. Multi-TX `SelectiveDisclosureBundle` JSON (`audren-disclosure-bundle/v1`) -> its `LeafPage` PDAs are read 100 at a time
 *   4. Read-Only Viewing Key (`audivk1…` incoming-only or `audfvk1…` full watch-only) -> the notes it opens, via direct RPC sync
 *
 * Formats 1 to 3 also read the token's `AssetVault`, and the mint account of a token the SDK does not know for its symbol. Every expectation is met or the result is `ok: false`. A viewing key is compared with `expectedRecipientAddress`; it proves
 * no particular payment, so with `expectedMint` or `expectedMinAmount` it is refused. Without them `ok` says that the key could be
 * read, not that anything was paid: check `kind`. An `audfvk1…` key needs `prover`.
 */
export async function verifyAudrenDisclosure(
  input: string | PaymentReceiptEnvelope | SelectiveDisclosureBundle,
  rpc: PortfolioRpcReader,
  opts?: {
    /** Needed for an `audfvk1…` key, as in `inspectReadOnlyViewingKeyOnChain`. */
    prover?: Pick<AudrenWasmProver, "verifyMode3">;
    /** The network the disclosure must be for. It has the same meaning as `expectedCluster`: give one of the two. */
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
    /** Viewing keys only: how much of a very large vault is read, as in `inspectReadOnlyViewingKeyOnChain`. */
    maxChannelRotations?: number;
    maxChannelChecks?: number;
  },
): Promise<AudrenDisclosureVerification> {
  const effectiveProgramId = opts?.expectedProgramId ?? opts?.programId ?? DEFAULT_PROGRAM_ID;
  const expectedCluster = opts?.expectedCluster ?? opts?.cluster;
  if (opts?.cluster && expectedCluster && canonicalClusterName(opts.cluster) !== canonicalClusterName(expectedCluster)) {
    return { kind: "unknown", ok: false, reason: `cluster (${opts.cluster}) and expectedCluster (${expectedCluster}) name two networks. Give one of the two.` };
  }
  const verifyOpts = {
    ...opts,
    expectedProgramId: effectiveProgramId,
    programId: effectiveProgramId,
    expectedCluster,
    cluster: expectedCluster as AudrenClusterId | undefined,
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
  if (/^aud(ivk|fvk)1[0-9a-z]+$/i.test(trimmed)) {
    if (opts?.expectedMint !== undefined || opts?.expectedMinAmount !== undefined) {
      return {
        kind: "viewing_key",
        ok: false,
        reason:
          "This is a viewing key, which does not prove that the expected token or amount was paid. Ask for the payment's own key (audtx1…) or its receipt.",
        spentStatusAvailable: false,
        canSpend: false,
        cluster: canonicalClusterName(expectedCluster ?? "mainnet-beta") as AudrenClusterId,
        epoch: opts.epoch ?? 0,
        programId: effectiveProgramId,
        recipientChecked: false,
        notes: [],
        unspentNotes: [],
        balancesByAsset: [],
        incomingChannelCount: 0,
        warnings: [],
      };
    }
    const res = await inspectReadOnlyViewingKeyOnChain(trimmed, rpc, verifyOpts);
    return { kind: "viewing_key", ...res };
  }

  // 3. JSON Envelope (`audren-receipt/v3` or `audren-disclosure-bundle/v1`)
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
      reason: 'JSON must be a valid Audren Payment Receipt ("audren-receipt/v3") or Audit Bundle ("audren-disclosure-bundle/v1").',
    };
  }

  return {
    kind: "unknown",
    ok: false,
    reason:
      "Unrecognized input. Paste a Scoped TX View Key (audtx1…), a #verify= link, a Payment Receipt / Audit Bundle JSON, or a Read-Only Viewing Key (audivk1… / audfvk1…).",
  };
}
