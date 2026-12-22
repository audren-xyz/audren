#!/usr/bin/env node
/**
 * Audren Idempotent Cluster Bootstrapper (Devnet & Mainnet).
 *
 * Ensures Epoch 0 is live and ready for zero-indexer `gMA` sync and Gateway settlement:
 *   1. `0x01 InitMaspEpoch` (PoolConfig + MaspPool + RootHistory + CheckpointRing for epoch 0)
 *   2. `0x0B InitLeafPage` (page 0)
 *   3. `0x08 InitCompactMemoPage` (page 0)
 *   4. `0x07 InitCiphertextPage` (page 0)
 *   5. `0x02 RegisterAssetVault` for Native SOL & USDC (plus any `--register-mint <mint>` flags)
 *   6. Relayer USDC ATA (idempotent) for Gateway fee settlement
 *
 * Flags: `--cluster <devnet|mainnet>`, `--epoch <n>`, `--timelock-slots <n>`, `--ckpt-interval-slots <n>`,
 * `--register-mint <mint>` (repeatable).
 *
 * Credentials strictly via env vars (NEVER hardcoded):
 *   DEVNET_RPC_URL / MAINNET_RPC_URL
 *   AUDREN_KEYPAIR_PATH   (upgrade authority / pool authority / fee payer)
 *   RELAYER_KEYPAIR_PATH  (optional; Gateway relayer pubkey for fee ATA setup)
 */

import fs from "node:fs";
import {
  ASSET_KIND,
  DEFAULT_PROGRAM_ID,
  MASP_POOL_SIZE,
  POOL_CONFIG_SIZE,
  SolanaRpcClient,
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  USDC_MINT,
  USDC_MINT_DEVNET,
  assetVaultPda,
  associatedTokenAddress,
  buildAndSignLegacyTransaction,
  buildCreateAtaIdempotentIx,
  buildSetComputeUnitLimitIx,
  buildSetComputeUnitPriceIx,
  checkpointRingPda,
  createEd25519Signer,
  ctPagePda,
  deriveAssetId,
  ixInitCiphertextPage,
  ixInitCompactMemoPage,
  ixInitLeafPage,
  ixInitMaspEpoch,
  ixRegisterAssetVault,
  leafPagePda,
  maspPoolPda,
  memoPagePda,
  nfPagePda,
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

// 1. 0x01 InitMaspEpoch (PoolConfig + MaspPool + RootHistory + CheckpointRing)
const [cfgInfo, poolInfo] = await rpc.getMultipleAccounts([report.poolConfigPda, report.maspPoolPda], "confirmed");
if (!cfgInfo || cfgInfo.length < POOL_CONFIG_SIZE || !poolInfo || poolInfo.length < MASP_POOL_SIZE) {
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
    ],
    [],
    400_000,
  );
  report.transactions.push({ step: `0x01 InitMaspEpoch (epoch ${epoch})`, ...r });
}

// 2. Initial sequential pages: LeafPage #0, CompactMemoPage #0, CiphertextPage #0
const [lp0, mp0, cp0] = await rpc.getMultipleAccounts([report.leafPage0, report.memoPage0, report.ctPage0], "confirmed");
const pageIxs = [];
if (!lp0) pageIxs.push(ixInitLeafPage({ programId, payer: payer.publicKey, epoch, pageId: 0 }));
if (!mp0) pageIxs.push(ixInitCompactMemoPage({ programId, payer: payer.publicKey, epoch, pageId: 0 }));
if (!cp0) pageIxs.push(ixInitCiphertextPage({ programId, payer: payer.publicKey, epoch, pageId: 0 }));
if (pageIxs.length > 0) {
  const r = await sendLegacy(pageIxs, [], 250_000);
  report.transactions.push({ step: "0x0B/0x08/0x07 Init LeafPage#0 + CompactMemoPage#0 + CiphertextPage#0", ...r });
}

// 3. 0x02 RegisterAssetVault (Native SOL + USDC + any extra mints)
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

const existingVaults = await rpc.getMultipleAccounts(
  vaultTargets.map((v) => v.vaultAddr),
  "confirmed",
);
for (let i = 0; i < vaultTargets.length; i++) {
  if (!existingVaults[i]) {
    const v = vaultTargets[i];
    const r = await sendLegacy(
      [
        ixRegisterAssetVault({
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
        }),
      ],
      [],
      250_000,
    );
    report.transactions.push({ step: `0x02 RegisterAssetVault (${v.label})`, vault: v.vaultAddr, ...r });
  }
}

// 4. Relayer USDC ATA (so Gateway can collect USDC fees immediately; Native SOL requires no ATA)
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
