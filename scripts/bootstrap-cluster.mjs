#!/usr/bin/env node
/**
 * Audren Idempotent Cluster Bootstrapper (Devnet & Mainnet).
 *
 * Ensures Epoch 0 is live and ready for zero-indexer `gMA` sync and Gateway settlement:
 *   1. `0x01 InitMaspEpoch` (PoolConfig + MaspPool + RootHistory + CheckpointRing for epoch 0) together with
 *      `0x02 RegisterAssetVault` for Native SOL & USDC, so nobody can register those vaults first
 *   2. `0x0B InitLeafPage` (page 0)
 *   3. `0x08 InitCompactMemoPage` (page 0)
 *   4. `0x07 InitCiphertextPage` (page 0)
 *   5. `0x02` for any `--register-mint <mint>` flags, and for a vault that a stranger registered without its limits
 *   6. Relayer USDC ATA (idempotent) for Gateway fee settlement
 *
 * Also supports idempotent permissionless rolling-history catch-up (`catch-up` / `--catch-up`):
 *   - Submits bounded `0x08` (`CompactMemoPage`) and `0x07` (`CiphertextPage`) 11-byte `mode=1`
 *     maintenance instructions (`CU_LIMITS.HISTORY_CATCH_UP = 60_000`, $0 persistent rent),
 *     re-reading live cursors and counts until both authenticated prefixes cover all observed history,
 *     and cross-checks computed off-chain rolling SHA-256 heads against `PoolConfig`.
 *
 * Flags: `[catch-up]`, `--catch-up`, `--cluster <devnet|mainnet>`, `--epoch <n>`,
 * `--timelock-slots <n>`, `--ckpt-interval-slots <n>`, `--register-mint <mint>` (repeatable),
 * `--expect-memo-prefix <count>:<sha256hex>`, `--expect-ct-prefix <count>:<sha256hex>`.
 *
 * Credentials strictly via env vars (NEVER hardcoded):
 *   DEVNET_RPC_URL / MAINNET_RPC_URL
 *   AUDREN_KEYPAIR_PATH   (upgrade authority / pool authority / fee payer)
 *   RELAYER_KEYPAIR_PATH  (optional; Gateway relayer pubkey for fee ATA setup)
 */

import fs from "node:fs";
import {
  ASSET_KIND,
  AudrenLedgerState,
  COMPACT_MEMO_CAP,
  COMPACT_MEMO_HDR,
  COMPACT_MEMO_ENTRY,
  CT_PAGE_CAP,
  CT_PAGE_HDR,
  CT_REC_TOTAL,
  CU_LIMITS,
  DEFAULT_PROGRAM_ID,
  DOM_MAIL_CHAIN,
  DOM_MEMO_CHAIN,
  MASP_POOL_SIZE,
  POOL_CONFIG_SIZE,
  SolanaRpcClient,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  USDC_MINT,
  USDC_MINT_DEVNET,
  assetVaultPda,
  associatedTokenAddress,
  buildAndSignLegacyTransaction,
  buildCreateAtaIdempotentIx,
  buildSetComputeUnitLimitIx,
  buildSetComputeUnitPriceIx,
  bytesToHex,
  checkpointRingPda,
  computeHistoryChainStep,
  createEd25519Signer,
  ctPagePda,
  deriveAssetId,
  ixCatchUpCiphertextPage,
  ixCatchUpCompactMemoPage,
  ixInitCiphertextPage,
  ixInitCompactMemoPage,
  ixInitLeafPage,
  ixInitMaspEpoch,
  ixRegisterAssetVault,
  leafPagePda,
  maspPoolPda,
  memoPagePda,
  nfPagePda,
  parseAssetVault,
  parsePoolConfig,
  poolConfigPda,
  rootHistPda,
  vaultAuthPda,
} from "../packages/sdk/dist/index.js";

function argVal(flag, fallback) {
  const i = process.argv.indexOf(flag);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : fallback;
}

function argAll(flag) {
  const out = [];
  for (let i = 0; i < process.argv.length - 1; i++) {
    if (process.argv[i] === flag) out.push(process.argv[i + 1]);
  }
  return out;
}

function loadKeypair(path) {
  const raw = JSON.parse(fs.readFileSync(path, "utf8"));
  return createEd25519Signer(new Uint8Array(raw));
}

const rawCluster = argVal("--cluster", "devnet").trim().toLowerCase();
if (rawCluster !== "mainnet" && rawCluster !== "mainnet-beta" && rawCluster !== "devnet") {
  console.error(`ERROR: Unsupported --cluster "${rawCluster}". Expected "mainnet-beta" (or "mainnet") or "devnet".`);
  process.exit(1);
}
const cluster = rawCluster === "mainnet" ? "mainnet-beta" : rawCluster;
const isMainnet = cluster === "mainnet-beta";
const programId = process.env.AUDREN_PROGRAM_ID || DEFAULT_PROGRAM_ID;
const rpcUrl = isMainnet ? process.env.MAINNET_RPC_URL : process.env.DEVNET_RPC_URL;
const payerPath = process.env.AUDREN_KEYPAIR_PATH;
const relayerPath = process.env.RELAYER_KEYPAIR_PATH || payerPath;
const epoch = Number(argVal("--epoch", "0"));
const timelockSlots = BigInt(argVal("--timelock-slots", isMainnet ? "432000" : "100"));
const minCkptIntervalSlots = BigInt(argVal("--ckpt-interval-slots", isMainnet ? "150" : "5"));
const usdcMint = isMainnet ? USDC_MINT : USDC_MINT_DEVNET;
const extraMints = argAll("--register-mint");

if (!rpcUrl || !payerPath) {
  console.error("ERROR: Set DEVNET_RPC_URL / MAINNET_RPC_URL and AUDREN_KEYPAIR_PATH.");
  process.exit(1);
}

const rpc = new SolanaRpcClient(rpcUrl);
const payer = loadKeypair(payerPath);
const relayer = loadKeypair(relayerPath);
const cuPrice = isMainnet ? 15_000n : 1_000n;

async function sendLegacy(instructions, extraSigners = [], cuLimit = 300_000) {
  const { blockhash } = await rpc.getLatestBlockhash("confirmed");
  const { wireBytes } = buildAndSignLegacyTransaction({
    feePayer: payer,
    extraSigners,
    recentBlockhash: blockhash,
    instructions: [
      buildSetComputeUnitLimitIx(cuLimit),
      buildSetComputeUnitPriceIx(cuPrice),
      ...instructions,
    ],
  });
  const sig = await rpc.sendRawTransaction(wireBytes, { skipPreflight: false, preflightCommitment: "confirmed" });
  const conf = await rpc.confirmTransaction(sig, { commitment: "confirmed", timeoutMs: 60_000 });
  return { sig, slot: conf.slot };
}

const solAssetId = deriveAssetId(new Uint8Array(32));
const usdcAssetId = deriveAssetId(usdcMint);

const report = {
  cluster,
  epoch,
  programId,
  authority: payer.publicKey,
  relayer: relayer.publicKey,
  timelockDelaySlots: timelockSlots.toString(),
  minCkptIntervalSlots: minCkptIntervalSlots.toString(),
  poolConfigPda: poolConfigPda(programId, epoch).address,
  maspPoolPda: maspPoolPda(programId, epoch).address,
  rootHistPda: rootHistPda(programId, epoch).address,
  checkpointRingPda: checkpointRingPda(programId, epoch).address,
  leafPage0: leafPagePda(programId, epoch, 0).address,
  nfPage0: nfPagePda(programId, epoch, 0).address,
  memoPage0: memoPagePda(programId, epoch, 0).address,
  ctPage0: ctPagePda(programId, epoch, 0).address,
  solAssetVault: assetVaultPda(programId, epoch, solAssetId).address,
  solVaultAuth: vaultAuthPda(programId, epoch, solAssetId).address,
  usdcAssetVault: assetVaultPda(programId, epoch, usdcAssetId).address,
  usdcVaultAuth: vaultAuthPda(programId, epoch, usdcAssetId).address,
  relayerUsdcAta: associatedTokenAddress(relayer.publicKey, usdcMint).address,
  transactions: [],
};

// 0. Verify program is deployed & executable
const progInfo = await rpc.getAccountInfo(programId, "confirmed");
if (!progInfo || !progInfo.executable) {
  console.error(`ERROR: Program ${programId} is not deployed/executable on ${cluster}.`);
  process.exit(1);
}

const isCatchUp = process.argv.includes("catch-up") || process.argv.includes("--catch-up");
if (isCatchUp) {
  function readU16LE(bytes, off) {
    return bytes[off] | (bytes[off + 1] << 8);
  }
  function parsePrefixExpectation(raw) {
    if (!raw) return null;
    const [countStr, hex] = raw.split(":");
    const count = Number(countStr);
    if (!Number.isInteger(count) || count < 0 || !/^[0-9a-f]{64}$/i.test(hex || "")) {
      console.error(`ERROR: Invalid prefix expectation "${raw}". Expected "<count>:<64-hex>".`);
      process.exit(1);
    }
    return { count, hex: hex.toLowerCase() };
  }
  const expectMemoPrefix = parsePrefixExpectation(argVal("--expect-memo-prefix", ""));
  const expectCtPrefix = parsePrefixExpectation(argVal("--expect-ct-prefix", ""));

  const catchUpReport = {
    mode: "catch-up",
    cluster,
    epoch,
    programId,
    payer: payer.publicKey,
    poolConfigPda: report.poolConfigPda,
    transactions: [],
  };

  let finalCfg = null;
  let totalMemos = 0;
  let totalCts = 0;
  for (let round = 0; round < 64; round++) {
    const cfgRaw = await rpc.getAccountInfo(report.poolConfigPda, "confirmed");
    if (!cfgRaw || cfgRaw.data.length !== POOL_CONFIG_SIZE) {
      console.error(`ERROR: PoolConfig ${report.poolConfigPda} missing or invalid on ${cluster}.`);
      process.exit(1);
    }
    const cfg = parsePoolConfig(cfgRaw.data);
    finalCfg = cfg;
    const [activeMemoRaw, activeCtRaw] = await rpc.getMultipleAccounts(
      [
        memoPagePda(programId, epoch, cfg.activeMemoPage).address,
        ctPagePda(programId, epoch, cfg.activeCtPage).address,
      ],
      "confirmed",
    );
    totalMemos = cfg.activeMemoPage * COMPACT_MEMO_CAP + (activeMemoRaw ? readU16LE(activeMemoRaw, 16) : 0);
    totalCts = cfg.activeCtPage * CT_PAGE_CAP + (activeCtRaw ? readU16LE(activeCtRaw, 18) : 0);

    if (cfg.authMemoCount > totalMemos || cfg.authCtCount > totalCts) {
      console.error(
        `ERROR: PoolConfig auth counts (${cfg.authMemoCount}/${cfg.authCtCount}) exceed live totals (${totalMemos}/${totalCts}).`,
      );
      process.exit(1);
    }

    let submittedThisRound = 0;
    if (cfg.authMemoCount < totalMemos) {
      const startPage = Math.floor(cfg.authMemoCount / COMPACT_MEMO_CAP);
      for (let pageId = startPage; pageId <= cfg.activeMemoPage; pageId++) {
        const pageStart = pageId * COMPACT_MEMO_CAP;
        const pageEnd = pageId < cfg.activeMemoPage ? (pageId + 1) * COMPACT_MEMO_CAP : totalMemos;
        if (pageEnd <= pageStart || pageEnd <= cfg.authMemoCount) continue;
        if (pageId === cfg.activeMemoPage && !activeMemoRaw) continue;
        const r = await sendLegacy(
          [ixCatchUpCompactMemoPage({ programId, payer: payer.publicKey, epoch, pageId })],
          [],
          CU_LIMITS.HISTORY_CATCH_UP,
        );
        catchUpReport.transactions.push({
          step: `0x08 CatchUpCompactMemoPage (page ${pageId})`,
          pageId,
          ...r,
        });
        submittedThisRound++;
      }
    }
    if (cfg.authCtCount < totalCts) {
      const startPage = Math.floor(cfg.authCtCount / CT_PAGE_CAP);
      for (let pageId = startPage; pageId <= cfg.activeCtPage; pageId++) {
        const pageStart = pageId * CT_PAGE_CAP;
        const pageEnd = pageId < cfg.activeCtPage ? (pageId + 1) * CT_PAGE_CAP : totalCts;
        if (pageEnd <= pageStart || pageEnd <= cfg.authCtCount) continue;
        if (pageId === cfg.activeCtPage && !activeCtRaw) continue;
        const r = await sendLegacy(
          [ixCatchUpCiphertextPage({ programId, payer: payer.publicKey, epoch, pageId })],
          [],
          CU_LIMITS.HISTORY_CATCH_UP,
        );
        catchUpReport.transactions.push({
          step: `0x07 CatchUpCiphertextPage (page ${pageId})`,
          pageId,
          ...r,
        });
        submittedThisRound++;
      }
    }

    if (submittedThisRound === 0) break;
  }

  // Re-fetch PoolConfig + all pages & independently verify rolling SHA-256 chain heads + optional reference prefix
  const verifyCfgRaw = await rpc.getAccountInfo(report.poolConfigPda, "confirmed");
  if (!verifyCfgRaw) {
    console.error("ERROR: PoolConfig vanished during verification.");
    process.exit(1);
  }
  finalCfg = parsePoolConfig(verifyCfgRaw.data);
  const memoAddrs = Array.from({ length: finalCfg.activeMemoPage + 1 }, (_, p) => memoPagePda(programId, epoch, p).address);
  const ctAddrs = Array.from({ length: finalCfg.activeCtPage + 1 }, (_, p) => ctPagePda(programId, epoch, p).address);
  const memoPages = await rpc.getMultipleAccounts(memoAddrs, "confirmed");
  const ctPages = await rpc.getMultipleAccounts(ctAddrs, "confirmed");

  let memoHead = new Uint8Array(32);
  let memoOrd = 0;
  let observedMemoPrefixHex = expectMemoPrefix?.count === 0 ? bytesToHex(memoHead) : null;
  for (let p = 0; p < memoPages.length; p++) {
    const raw = memoPages[p];
    if (!raw) break;
    const count = readU16LE(raw, 16);
    for (let i = 0; i < count && memoOrd < finalCfg.authMemoCount; i++) {
      const off = COMPACT_MEMO_HDR + i * COMPACT_MEMO_ENTRY;
      memoHead = computeHistoryChainStep(
        DOM_MEMO_CHAIN,
        programId,
        epoch,
        memoOrd,
        memoHead,
        raw.subarray(off, off + COMPACT_MEMO_ENTRY),
      );
      memoOrd++;
      if (expectMemoPrefix && memoOrd === expectMemoPrefix.count) {
        observedMemoPrefixHex = bytesToHex(memoHead);
      }
    }
  }
  let ctHead = new Uint8Array(32);
  let ctOrd = 0;
  let observedCtPrefixHex = expectCtPrefix?.count === 0 ? bytesToHex(ctHead) : null;
  for (let p = 0; p < ctPages.length; p++) {
    const raw = ctPages[p];
    if (!raw) break;
    const count = readU16LE(raw, 18);
    for (let i = 0; i < count && ctOrd < finalCfg.authCtCount; i++) {
      const off = CT_PAGE_HDR + i * CT_REC_TOTAL;
      ctHead = computeHistoryChainStep(
        DOM_MAIL_CHAIN,
        programId,
        epoch,
        ctOrd,
        ctHead,
        raw.subarray(off, off + CT_REC_TOTAL),
      );
      ctOrd++;
      if (expectCtPrefix && ctOrd === expectCtPrefix.count) {
        observedCtPrefixHex = bytesToHex(ctHead);
      }
    }
  }

  const onChainMemoHead = bytesToHex(finalCfg.memoChainHead);
  const onChainCtHead = bytesToHex(finalCfg.ctChainHead);
  const computedMemoHead = bytesToHex(memoHead);
  const computedCtHead = bytesToHex(ctHead);

  if (memoOrd !== finalCfg.authMemoCount || computedMemoHead !== onChainMemoHead) {
    console.error(
      `ERROR: Memo chain head mismatch: computed (${memoOrd}) ${computedMemoHead} != on-chain (${finalCfg.authMemoCount}) ${onChainMemoHead}`,
    );
    process.exit(1);
  }
  if (ctOrd !== finalCfg.authCtCount || computedCtHead !== onChainCtHead) {
    console.error(
      `ERROR: Ciphertext chain head mismatch: computed (${ctOrd}) ${computedCtHead} != on-chain (${finalCfg.authCtCount}) ${onChainCtHead}`,
    );
    process.exit(1);
  }
  if (expectMemoPrefix && observedMemoPrefixHex !== expectMemoPrefix.hex) {
    console.error(
      `ERROR: Reference memo prefix (${expectMemoPrefix.count}) mismatch: got ${observedMemoPrefixHex} != expected ${expectMemoPrefix.hex}`,
    );
    process.exit(1);
  }
  if (expectCtPrefix && observedCtPrefixHex !== expectCtPrefix.hex) {
    console.error(
      `ERROR: Reference ciphertext prefix (${expectCtPrefix.count}) mismatch: got ${observedCtPrefixHex} != expected ${expectCtPrefix.hex}`,
    );
    process.exit(1);
  }

  // Also verify cold end-to-end RPC sync succeeds against the newly authenticated heads
  const synced = await AudrenLedgerState.syncFromRpc(rpc, {
    programId,
    epoch,
    commitment: "confirmed",
    verifyTouchedShards: true,
    usePageCache: false,
  });

  catchUpReport.authVersion = finalCfg.authVersion;
  catchUpReport.authMemoCount = finalCfg.authMemoCount;
  catchUpReport.authCtCount = finalCfg.authCtCount;
  catchUpReport.memoChainHeadHex = onChainMemoHead;
  catchUpReport.ctChainHeadHex = onChainCtHead;
  catchUpReport.syncedNextSeq = synced.pool.nextSeq;
  catchUpReport.syncedNfCount = synced.pool.nfCount;
  if (expectMemoPrefix) {
    catchUpReport.verifiedMemoPrefix = { count: expectMemoPrefix.count, hex: observedMemoPrefixHex };
  }
  if (expectCtPrefix) {
    catchUpReport.verifiedCtPrefix = { count: expectCtPrefix.count, hex: observedCtPrefixHex };
  }
  console.log(JSON.stringify(catchUpReport, null, 2));
  process.exit(0);
}

// 1. The vaults this cluster should have (Native SOL + USDC + any extra mints)
const vaultTargets = [
  {
    label: "Native SOL",
    assetKind: ASSET_KIND.NATIVE_SOL,
    mint: undefined,
    tokenProg: undefined,
    vaultAddr: report.solAssetVault,
    minDeposit: 1_000_000n, // 0.001 SOL
    guardEnabled: true,
    guardMaxOut: 500_000_000_000n, // 500 SOL / window
    guardMaxSingle: 100_000_000_000n, // 100 SOL / tx
    guardWindowSlots: 9_000n, // ~30m at 200ms slots (~1h at 400ms slots)
  },
  {
    label: "USDC",
    assetKind: ASSET_KIND.SPL_TOKEN,
    mint: usdcMint,
    tokenProg: SPL_TOKEN_PROGRAM_ID,
    vaultAddr: report.usdcAssetVault,
    minDeposit: 10_000n, // 0.01 USDC
    guardEnabled: true,
    guardMaxOut: 100_000_000_000n, // 100,000 USDC / window
    guardMaxSingle: 25_000_000_000n, // 25,000 USDC / tx
    guardWindowSlots: 9_000n,
  },
];

for (const mint of extraMints) {
  const mintInfo = await rpc.getAccountInfo(mint, "confirmed");
  if (!mintInfo) {
    console.error(`ERROR: --register-mint ${mint} not found on ${cluster}.`);
    process.exit(1);
  }
  const isT22 = mintInfo.owner === TOKEN_2022_PROGRAM_ID;
  const aid = deriveAssetId(mint);
  vaultTargets.push({
    label: mint,
    assetKind: isT22 ? ASSET_KIND.TOKEN_2022 : ASSET_KIND.SPL_TOKEN,
    mint,
    tokenProg: mintInfo.owner,
    vaultAddr: assetVaultPda(programId, epoch, aid).address,
    minDeposit: 1n,
    guardEnabled: false,
    guardMaxOut: 0n,
    guardMaxSingle: 0n,
    guardWindowSlots: 0n,
  });
}

function registerVaultIx(v) {
  return ixRegisterAssetVault({
    programId,
    payerOrAuth: payer.publicKey,
    epoch,
    assetKind: v.assetKind,
    mint: v.mint,
    tokenProg: v.tokenProg,
    guardEnabled: v.guardEnabled,
    allowFreezable: true,
    minDeposit: v.minDeposit,
    guardMaxOut: v.guardMaxOut,
    guardMaxSingle: v.guardMaxSingle,
    guardWindowSlots: v.guardWindowSlots,
  });
}

// 2. 0x01 InitMaspEpoch (PoolConfig + MaspPool + RootHistory + CheckpointRing). The guarded vaults go in the SAME
//    transaction: 0x02 is permissionless, so in a later one a stranger could register them first without the guard.
const [cfgInfo, poolInfo] = await rpc.getMultipleAccounts([report.poolConfigPda, report.maspPoolPda], "confirmed");
if (!cfgInfo || cfgInfo.length < POOL_CONFIG_SIZE || !poolInfo || poolInfo.length < MASP_POOL_SIZE) {
  const guarded = vaultTargets.filter((v) => v.guardEnabled);
  const r = await sendLegacy(
    [
      ixInitMaspEpoch({
        programId,
        authorityPayer: payer.publicKey,
        epoch,
        timelockDelaySlots: timelockSlots,
        minCkptIntervalSlots,
        guardian: payer.publicKey,
      }),
      ...guarded.map(registerVaultIx),
    ],
    [],
    900_000,
  );
  report.transactions.push({ step: `0x01 InitMaspEpoch (epoch ${epoch}) + 0x02 for ${guarded.map((v) => v.label).join(", ")}`, ...r });
}

// 3. Initial sequential pages: LeafPage #0, CompactMemoPage #0, CiphertextPage #0
const [lp0, mp0, cp0] = await rpc.getMultipleAccounts([report.leafPage0, report.memoPage0, report.ctPage0], "confirmed");
const pageIxs = [];
if (!lp0) pageIxs.push(ixInitLeafPage({ programId, payer: payer.publicKey, epoch, pageId: 0 }));
if (!mp0) pageIxs.push(ixInitCompactMemoPage({ programId, payer: payer.publicKey, epoch, pageId: 0 }));
if (!cp0) pageIxs.push(ixInitCiphertextPage({ programId, payer: payer.publicKey, epoch, pageId: 0 }));
if (pageIxs.length > 0) {
  const r = await sendLegacy(pageIxs, [], 250_000);
  report.transactions.push({ step: "0x0B/0x08/0x07 Init LeafPage#0 + CompactMemoPage#0 + CiphertextPage#0", ...r });
}

// 4. 0x02 RegisterAssetVault for vaults that are missing, or that a stranger registered first with the neutral defaults
const NEUTRAL_CONFIG = {
  guardEnabled: false,
  allowFreezable: true,
  minDeposit: 1n,
  guardMaxOut: 0n,
  guardMaxSingle: 0n,
  guardWindowSlots: 0n,
  vaultTvlCap: 0n,
  depositAttester: SYSTEM_PROGRAM_ID,
};

/** The settings in which a vault on chain differs from `expected`; anything `expected` leaves out must be neutral. */
function vaultDifferences(expected, onChain) {
  return Object.keys(NEUTRAL_CONFIG)
    .map((field) => [field, onChain[field], expected[field] ?? NEUTRAL_CONFIG[field]])
    .filter(([, actual, wanted]) => actual !== wanted)
    .map(([field, actual, wanted]) => `${field} is ${actual}, expected ${wanted}`);
}

const existingVaults = await rpc.getMultipleAccounts(
  vaultTargets.map((v) => v.vaultAddr),
  "confirmed",
);
for (let i = 0; i < vaultTargets.length; i++) {
  const v = vaultTargets[i];
  const onChain = existingVaults[i] ? parseAssetVault(existingVaults[i]) : null;
  const differences = onChain ? vaultDifferences(v, onChain) : [];
  if (onChain && differences.length === 0) continue;
  if (onChain && vaultDifferences(NEUTRAL_CONFIG, onChain).length > 0) {
    // Only the pool authority can have set this, so it is left alone.
    console.error(`NOTE: the ${v.label} vault has its own configuration: ${differences.join("; ")}.`);
    report.vaultDifferences = { ...report.vaultDifferences, [v.label]: differences };
    continue;
  }
  try {
    const r = await sendLegacy([registerVaultIx(v)], [], 250_000);
    report.transactions.push({ step: `0x02 RegisterAssetVault (${v.label})`, vault: v.vaultAddr, ...r });
  } catch (err) {
    if (!onChain) throw err;
    console.error(
      `ERROR: the ${v.label} vault was registered without its limits (${differences.join("; ")}), and they could not be ` +
        `applied with 0x02: ${err instanceof Error ? err.message : err}\n` +
        "If the vault already holds funds, set them with a timelocked 0x10 AdminControl. Do not announce this cluster before that.",
    );
    process.exitCode = 1;
  }
}

// 5. Relayer USDC ATA (so Gateway can collect USDC fees immediately; Native SOL requires no ATA)
const relayerAtaInfo = await rpc.getAccountInfo(report.relayerUsdcAta, "confirmed");
if (!relayerAtaInfo) {
  const r = await sendLegacy(
    [
      buildCreateAtaIdempotentIx({
        payer: payer.publicKey,
        owner: relayer.publicKey,
        mint: usdcMint,
      }).instruction,
    ],
    [],
    150_000,
  );
  report.transactions.push({ step: "Create Relayer USDC ATA", ata: report.relayerUsdcAta, ...r });
}

console.log(JSON.stringify(report, null, 2));
