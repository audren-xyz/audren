#!/usr/bin/env node
/**
 * Audren Idempotent Cluster Bootstrapper (Devnet & Mainnet).
 *
 * Ensures Pool #0, CompactLedgerPage #0, KemPage #0, Vault WSOL & USDC ATAs,
 * per-mint VaultGuards, sol_sink rent cushion, Escrow Shard #0 ATAs,
 * Relayer WSOL & USDC ATAs, and pooled 36,048 B ProofBuffer accounts are live.
 *
 * Credentials strictly via env vars (NEVER hardcoded):
 *   DEVNET_RPC_URL / MAINNET_RPC_URL
 *   AUDREN_KEYPAIR_PATH   (pool authority / payer)
 *   RELAYER_KEYPAIR_PATH  (optional; owns pooled ProofBuffers + fee ATAs)
 */

import fs from "node:fs";
import {
  DEFAULT_PROGRAM_ID,
  POOL_LEN,
  SolanaRpcClient,
  USDC_MINT,
  USDC_MINT_DEVNET,
  WSOL_MINT,
  associatedTokenAddress,
  buildAndSignLegacyTransaction,
  buildCreateAtaIdempotentIx,
  buildSetComputeUnitLimitIx,
  buildSetComputeUnitPriceIx,
  buildSystemCreateAccountIx,
  buildSystemTransferIx,
  createEd25519Signer,
  createInitOrResetBufIx,
  createInitPoolIx,
  createInitVaultGuardIx,
  createOpenPageIx,
  escrowPda,
  generateEd25519Signer,
  kemPagePda,
  ledgerPagePda,
  poolPda,
  solSinkPda,
  vaultAuthPda,
  vaultGuardPda,
} from "../packages/sdk/dist/index.js";

const POOLED_BUF_SPACE = 36_048;

function argVal(flag, fallback) {
  const i = process.argv.indexOf(flag);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : fallback;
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
const numBuffers = Number(argVal("--buffers", "2"));
const existingBuffersArg = argVal("--existing-buffers", "");
const usdcMint = isMainnet ? USDC_MINT : USDC_MINT_DEVNET;

if (!rpcUrl || !payerPath) {
  console.error("ERROR: Set DEVNET_RPC_URL / MAINNET_RPC_URL and AUDREN_KEYPAIR_PATH.");
  process.exit(1);
}

const rpc = new SolanaRpcClient(rpcUrl);
const payer = loadKeypair(payerPath);
const relayer = loadKeypair(relayerPath);
const cuPrice = isMainnet ? 5_000n : 1_000n;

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

const report = {
  cluster,
  programId,
  authority: payer.publicKey,
  relayer: relayer.publicKey,
  poolPda: poolPda(programId).address,
  vaultAuthPda: vaultAuthPda(programId).address,
  solSinkPda: solSinkPda(programId).address,
  ledgerPage0: ledgerPagePda(programId, 0).address,
  kemPage0: kemPagePda(programId, 0).address,
  vaultWsolAta: associatedTokenAddress(vaultAuthPda(programId).address, WSOL_MINT).address,
  vaultUsdcAta: associatedTokenAddress(vaultAuthPda(programId).address, usdcMint).address,
  relayerWsolAta: associatedTokenAddress(relayer.publicKey, WSOL_MINT).address,
  relayerUsdcAta: associatedTokenAddress(relayer.publicKey, usdcMint).address,
  escrow0Pda: escrowPda(programId, 0).address,
  escrow0WsolAta: associatedTokenAddress(escrowPda(programId, 0).address, WSOL_MINT).address,
  escrow0UsdcAta: associatedTokenAddress(escrowPda(programId, 0).address, usdcMint).address,
  pooledBuffers: [],
  transactions: [],
};

// 0. Verify program is deployed & executable
const progInfo = await rpc.getAccountInfo(programId, "confirmed");
if (!progInfo || !progInfo.executable) {
  console.error(`ERROR: Program ${programId} is not deployed/executable on ${cluster}.`);
  process.exit(1);
}

// 1. InitPool (0x01)
const poolInfo = await rpc.getAccountInfo(report.poolPda, "confirmed");
if (!poolInfo || poolInfo.data.length < POOL_LEN) {
  const r = await sendLegacy([createInitPoolIx(payer.publicKey, programId)], [], 300_000);
  report.transactions.push({ step: "0x01 InitPool", ...r });
}

// 2. OpenPage(0=Ledger, seq=0) and OpenPage(1=Kem, seq=0)
const [lp0Info, kp0Info] = await rpc.getMultipleAccounts([report.ledgerPage0, report.kemPage0], "confirmed");
const pageIxs = [];
if (!lp0Info) {
  pageIxs.push(createOpenPageIx({ payer: payer.publicKey, pageKind: 0, curSeq: 0, targetSeq: 0, programId }));
}
if (!kp0Info) {
  pageIxs.push(createOpenPageIx({ payer: payer.publicKey, pageKind: 1, curSeq: 0, targetSeq: 0, programId }));
}
if (pageIxs.length > 0) {
  const r = await sendLegacy(pageIxs, [], 200_000);
  report.transactions.push({ step: "0x03 OpenPage (Ledger#0 + Kem#0)", ...r });
}

// 3. Vault ATAs (WSOL + USDC), Relayer ATAs (WSOL + USDC), Escrow Shard #0 ATAs (WSOL + USDC), sol_sink rent cushion
const ataTargets = [
  { owner: report.vaultAuthPda, mint: WSOL_MINT, addr: report.vaultWsolAta },
  { owner: report.vaultAuthPda, mint: usdcMint, addr: report.vaultUsdcAta },
  { owner: relayer.publicKey, mint: WSOL_MINT, addr: report.relayerWsolAta },
  { owner: relayer.publicKey, mint: usdcMint, addr: report.relayerUsdcAta },
  { owner: report.escrow0Pda, mint: WSOL_MINT, addr: report.escrow0WsolAta },
  { owner: report.escrow0Pda, mint: usdcMint, addr: report.escrow0UsdcAta },
];
const ataExisting = await rpc.getMultipleAccounts(ataTargets.map((t) => t.addr), "confirmed");
const setupIxs = [];
for (let i = 0; i < ataTargets.length; i++) {
  if (!ataExisting[i]) {
    setupIxs.push(
      buildCreateAtaIdempotentIx({
        payer: payer.publicKey,
        owner: ataTargets[i].owner,
        mint: ataTargets[i].mint,
      }).instruction,
    );
  }
}
const sinkBal = await rpc.getBalance(report.solSinkPda, "confirmed");
if (sinkBal < 1_000_000n) {
  setupIxs.push(buildSystemTransferIx({ from: payer.publicKey, to: report.solSinkPda, lamports: 1_000_000n - sinkBal }));
}
if (setupIxs.length > 0) {
  const r = await sendLegacy(setupIxs, [], 400_000);
  report.transactions.push({ step: "Create Vault/Relayer/Escrow0 ATAs + sol_sink cushion", ...r });
}

// 4. Per-mint VaultGuards (WSOL + USDC)
const wsolGuardPda = vaultGuardPda(programId, WSOL_MINT).address;
const usdcGuardPda = vaultGuardPda(programId, usdcMint).address;
const [wgInfo, ugInfo] = await rpc.getMultipleAccounts([wsolGuardPda, usdcGuardPda], "confirmed");
const guardIxs = [];
if (!wgInfo) {
  guardIxs.push(
    createInitVaultGuardIx({
      authority: payer.publicKey,
      mint: WSOL_MINT,
      maxSingleTx: 100_000_000_000n, // 100 SOL
      windowCap: 500_000_000_000n,   // 500 SOL / 150-slot window
      programId,
    }),
  );
}
if (!ugInfo) {
  guardIxs.push(
    createInitVaultGuardIx({
      authority: payer.publicKey,
      mint: usdcMint,
      maxSingleTx: 25_000_000_000n,  // 25,000 USDC
      windowCap: 100_000_000_000n,   // 100,000 USDC / 150-slot window
      programId,
    }),
  );
}
if (guardIxs.length > 0) {
  const r = await sendLegacy(guardIxs, [], 200_000);
  report.transactions.push({ step: "0x0F InitVaultGuard (WSOL + USDC)", ...r });
}

// 5. Pooled 36,048 B ProofBuffer accounts owned by Audren program, initialized to relayer!
const existingBufs = existingBuffersArg
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);
for (const b of existingBufs) {
  const info = await rpc.getAccountInfo(b, "confirmed");
  if (info && info.owner === programId && info.data.length >= POOLED_BUF_SPACE) {
    report.pooledBuffers.push(b);
  }
}
const bufRent = await rpc.getMinimumBalanceForRentExemption(POOLED_BUF_SPACE);
while (report.pooledBuffers.length < numBuffers) {
  const { signer: bufKp } = generateEd25519Signer();
  const extraSigners = relayer.publicKey === payer.publicKey ? [bufKp] : [bufKp, relayer];
  const r = await sendLegacy(
    [
      buildSystemCreateAccountIx({
        from: payer.publicKey,
        newAccount: bufKp.publicKey,
        lamports: bufRent,
        space: BigInt(POOLED_BUF_SPACE),
        owner: programId,
      }),
      createInitOrResetBufIx({
        owner: relayer.publicKey,
        buffer: bufKp.publicKey,
        totalLen: 0,
        sessionId: 0,
        chunk0: new Uint8Array(0),
        programId,
      }),
    ],
    extraSigners,
    100_000,
  );
  report.pooledBuffers.push(bufKp.publicKey);
  report.transactions.push({ step: `Create + Init Pooled ProofBuffer (${bufKp.publicKey})`, rentLamports: bufRent.toString(), ...r });
}

console.log(JSON.stringify(report, null, 2));
