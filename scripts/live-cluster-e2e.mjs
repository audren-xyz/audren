#!/usr/bin/env node
/**
 * Audren Strict Live Cluster End-to-End Verification Harness (Devnet & Mainnet).
 *
 * Executes REAL on-chain Solana transactions using `@audren-xyz/sdk` + real `audren_prover.wasm`
 * (`0 B` trusted setup) and live Audren Gateway endpoints:
 *   1. Cluster Epoch 0 + Gateway health/info readiness verification
 *   2. 0x03 DepositMasp (1-TX real Native SOL into Epoch 0 MASP Forest) + pure-`gMA` recovery
 *   3. 0x16 PinCheckpoint (permissionless CheckpointRing snapshot)
 *   4. 0x04 SpendMasp (`SUITE_1IN_UNION` zero-conjecture) + 1,166 B X-Wing first-contact mail w/ encrypted `inv_ref`
 *      (relayed through live Gateway `/v1/relay/vault` when `--gateway-url` is supplied, or direct!)
 *      + Watch-Only `FullViewingKey` (`audfvk1…`) & Merchant `IncomingViewingKey` (`audivk1…`) recovery check
 *   5. 0x04 SpendMasp (`SUITE_1IN_UNION`) + 55 B Contact Channel repeat payment w/ encrypted `inv_ref` to Bob
 *   6. 2-Stage Resumable `0x13 StartResumableSpend` -> `0x14 FinishResumableSpend` (`SUITE_2IN_UNION` 2-in merge)
 *      — Bob merges BOTH notes & exits cleanly back to payer (auto-closing `ProofState` & `ProofBuf`!)
 *   7. Everyday Spending Card: 0x0C InitSpendingCard -> 0x0F CardPay (1-TX today!) ->
 *      0x11 CardReclaim (576 B cold-seed reclaim + permanent 16 B `AUDRCDCL` tombstone check)
 *   8. Optional (`--with-jupiter-swap` on Mainnet): Live 2-TX Private Jupiter Swap (`0x0D` + `0x0E`)
 *      from Private USDC -> Private WSOL with zero dust + watch-only FVK & cold-seed output recovery
 *   9. Zero-TX Mode 3 Proof Permission verified against live on-chain `MaspPool` + IMT shards
 *
 * Credentials strictly via env vars (NEVER hardcoded):
 *   DEVNET_RPC_URL / MAINNET_RPC_URL
 *   AUDREN_KEYPAIR_PATH
 *   JUPITER_API_KEY (optional, for `--with-jupiter-swap` on Mainnet)
 */

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  ASSET_KIND,
  AudrenGatewayClient,
  AudrenLedgerState,
  AudrenSwapRouter,
  AudrenWallet,
  CH_DIR_INIT_TO_RESP,
  DEFAULT_PROGRAM_ID,
  MAGIC,
  PermissionProofVerifier,
  SPEND_FLAGS,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  SolanaRpcClient,
  TKT_FLAGS,
  SPL_TOKEN_PROGRAM_ID,
  USDC_MINT,
  USDC_MINT_DEVNET,
  WSOL_MINT,
  WalletPermissionController,
  assetVaultPda,
  associatedTokenAddress,
  buildAndSignLegacyTransaction,
  buildCreateAtaIdempotentIx,
  buildSetComputeUnitLimitIx,
  buildSetComputeUnitPriceIx,
  buildSystemTransferIx,
  bytesToBase64,
  bytesToHex,
  computeForestSnapshotHash,
  computeSpendCtx,
  computeTicketOpenCtx,
  createEd25519Signer,
  createPaymentReceipt,
  createSelectiveDisclosureBundle,
  createSenderBearerClaimLink,
  decodeInvRefUtf8,
  deriveAssetId,
  deriveDefiEphemeralRandom,
  deriveSenderBearerSeed,
  digestEqual,
  verifyMode3ThresholdProof,
  computePermissionChallenge,
  sha256Slices,
  utf8,
  verifySelectiveDisclosureBundle,
  digestToBytes,
  encodeDefiRecBundle,
  escrowAuthPda,
  generateEd25519Signer,
  hashRouterSpec,
  ixCardPay,
  ixCardReclaim,
  ixDepositMasp,
  ixFinishResumableSpend,
  ixInitSpendingCard,
  ixOpenDefiEscrow,
  ixPinCheckpoint,
  ixRegisterAssetVault,
  ixSettleDefiEscrow,
  ixSpendMasp,
  ixStartResumableSpend,
  ixWriteProofChunk,
  maspPoolPda,
  normalizeRouterAccountsForHash,
  proofBufPda,
  scanLedgerWithFvk,
  scanLedgerWithIvk,
  scanSenderBearerLinks,
  sealSelfBackupRandom,
  sendStealthXwingRandom,
} from "../packages/sdk/dist/index.js";
import { AudrenWasmProver } from "../packages/sdk/dist/prover-entry.js";

const PROOF_CHUNK_MAX_V1 = 900; // Fits cleanly in legacy 1,232 B Solana txs!
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const wasmBytes = new Uint8Array(fs.readFileSync(path.join(__dirname, "../packages/sdk/wasm/audren_prover.wasm")));

function argVal(flag, fallback = undefined) {
  const i = process.argv.indexOf(flag);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : fallback;
}
function hasFlag(flag) {
  return process.argv.includes(flag);
}
function loadKeypair(filePath) {
  const raw = JSON.parse(fs.readFileSync(filePath, "utf8"));
  return createEd25519Signer(new Uint8Array(raw));
}
function randomBytes(n) {
  return new Uint8Array(crypto.randomBytes(n));
}
function randomU64() {
  return crypto.randomBytes(8).readBigUInt64LE(0);
}

const rawCluster = (argVal("--cluster", "devnet") || "devnet").trim().toLowerCase();
if (rawCluster !== "mainnet" && rawCluster !== "mainnet-beta" && rawCluster !== "devnet") {
  console.error(`ERROR: Unsupported --cluster "${rawCluster}". Expected "mainnet" or "devnet".`);
  process.exit(1);
}
const cluster = rawCluster === "mainnet" ? "mainnet-beta" : rawCluster;
const isMainnet = cluster === "mainnet-beta";
const epoch = Number(argVal("--epoch", "0"));
const programId = process.env.AUDREN_PROGRAM_ID || DEFAULT_PROGRAM_ID;
const rpcUrl = isMainnet ? process.env.MAINNET_RPC_URL : process.env.DEVNET_RPC_URL;
const payerPath = process.env.AUDREN_KEYPAIR_PATH;
const gatewayUrl = argVal("--gateway-url", "");
const withJupiterSwap = hasFlag("--with-jupiter-swap");
const onlyJupiterSwap = hasFlag("--only-jupiter-swap");
const usdcMint = isMainnet ? USDC_MINT : USDC_MINT_DEVNET;

if (!rpcUrl || !payerPath) {
  console.error("ERROR: Set DEVNET_RPC_URL / MAINNET_RPC_URL and AUDREN_KEYPAIR_PATH.");
  process.exit(1);
}

const rpc = new SolanaRpcClient(rpcUrl);
const payer = loadKeypair(payerPath);
const cuPrice = isMainnet ? 15_000n : 1_000n;
const gw = gatewayUrl ? new AudrenGatewayClient(gatewayUrl) : null;
const prover = await AudrenWasmProver.fromBytes(wasmBytes);

const report = {
  cluster,
  epoch,
  programId,
  payer: payer.publicKey,
  gatewayUrl: gatewayUrl || null,
  withJupiterSwap,
  steps: [],
};

function record(step, sig, extra = {}) {
  const entry = { step, sig, ...extra };
  report.steps.push(entry);
  console.log(`[PASS] ${step}: ${sig}${extra.detail ? ` (${extra.detail})` : ""}`);
}

async function sendV1(instructions, cuLimit = 350_000, heapSize = undefined) {
  const priorityFeeLamports = cuPrice > 0n ? BigInt(Math.max(1_000, Math.ceil((Number(cuPrice) * cuLimit) / 1_000_000))) : 0n;
  const res = await rpc.sendAndConfirmV1({
    feePayer: payer,
    instructions,
    config: {
      computeUnitLimit: cuLimit,
      priorityFeeLamports,
      ...(heapSize ? { heapSize } : {}),
    },
    commitment: "confirmed",
    timeoutMs: 90_000,
  });
  return { sig: res.signature, slot: res.slot };
}

async function sendLegacy(instructions, extraSigners = [], cuLimit = 350_000) {
  if (extraSigners.length === 0) {
    return sendV1(instructions, cuLimit, cuLimit >= 1_000_000 ? 262_144 : undefined);
  }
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
  const conf = await rpc.confirmTransaction(sig, { commitment: "confirmed", timeoutMs: 90_000 });
  return { sig, slot: conf.slot };
}

async function uploadProofDirect(proofBytes) {
  const nonce = randomU64();
  const pbuf = proofBufPda(programId, payer.publicKey, nonce).address;
  const sigs = [];
  for (let off = 0; off < proofBytes.length; off += PROOF_CHUNK_MAX_V1) {
    const chunk = proofBytes.subarray(off, Math.min(proofBytes.length, off + PROOF_CHUNK_MAX_V1));
    const ix = ixWriteProofChunk({
      programId,
      authority: payer.publicKey,
      nonce,
      offset: off,
      totalLen: proofBytes.length,
      chunk,
    });
    const res = await sendV1([ix], 120_000);
    sigs.push(res.sig);
  }
  return { nonce, pbuf, sigs };
}

async function syncLedger(minNextSeq = 0, minNfCount = 0) {
  for (let attempt = 0; attempt < 20; attempt++) {
    const l = await AudrenLedgerState.syncFromRpc(rpc, { programId, epoch, commitment: "confirmed" });
    if (l.pool.nextSeq >= minNextSeq && l.pool.nfCount >= minNfCount) return l;
    await new Promise((r) => setTimeout(r, 750));
  }
  return AudrenLedgerState.syncFromRpc(rpc, { programId, epoch, commitment: "confirmed" });
}

// ---------------------------------------------------------------------------
// 1. Cluster & Optional Gateway Readiness Probe
// ---------------------------------------------------------------------------
const initialLedger = await syncLedger();
console.log(
  `[INFO] Cluster ${cluster} Epoch ${epoch}: nextSeq=${initialLedger.pool.nextSeq}, nfCount=${initialLedger.pool.nfCount}, checkpoints=${initialLedger.checkpointRing?.entries.length ?? 0}`,
);
let gwInfo = null;
if (gw) {
  const h = await gw.health();
  assert.equal(h.ok, true, "Gateway /v1/health ok must be true");
  assert.equal(h.ready, true, "Gateway /v1/health ready must be true");
  gwInfo = await gw.info();
  assert.equal(gwInfo.programId, programId, "Gateway programId mismatch");
  console.log(`[INFO] Gateway ${gatewayUrl}: feePayer=${gwInfo.feePayer}, maxConcurrent=${gwInfo.maxConcurrentProofs}`);
}

const alice = AudrenWallet.fromSeed(randomBytes(32));
const bob = AudrenWallet.fromSeed(randomBytes(32));
const solAssetId = deriveAssetId(new Uint8Array(32));
const usdcAssetId = deriveAssetId(usdcMint);
const wsolAssetId = deriveAssetId(WSOL_MINT);
const solVaultAddr = assetVaultPda(programId, epoch, solAssetId).address;

// ---------------------------------------------------------------------------
// 2. 0x03 DepositMasp (Native SOL) + Pure-gMA Recovery
// ---------------------------------------------------------------------------
const depositAmt = isMainnet ? 12_000_000n : 20_000_000n;
let ledgerAfterDep = initialLedger;
let aliceNote1 = null;
let fProof1 = null;
let bobBundleNotes = [];
if (!onlyJupiterSwap) {
const depSb = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, depositAmt, solAssetId, "DEP-E2E");
const depIx = ixDepositMasp({
  programId,
  depositor: payer.publicKey,
  epoch,
  assetKind: ASSET_KIND.NATIVE_SOL,
  grossAmount: depositAmt,
  ownerPk: alice.ownerPk,
  rho: depSb.rho,
  leafPageId: initialLedger.pool.nextSeq >>> 8,
  sb55: {
    viewTag: depSb.viewTag,
    backup55: depSb.backup55,
    memoPageId: initialLedger.config.activeMemoPage,
  },
});
const depRes = await sendLegacy([depIx], [], 200_000);
record("1. 0x03 DepositMasp (Native SOL, 1-TX + 55 B SelfBackup)", depRes.sig, {
  detail: `${Number(depositAmt) / 1e9} SOL -> MaspPool Epoch ${epoch}`,
});

// Permissionless 0x16 PinCheckpoint (may return CheckpointTooSoon 7146 if pinned recently — handle gracefully!)
try {
  const ckptRes = await sendV1([ixPinCheckpoint({ programId, epoch })], 50_000);
  record("1b. 0x16 PinCheckpoint (Permissionless CheckpointRing)", ckptRes.sig, {
    detail: `pinned active-peaks snapshot into Epoch ${epoch} CheckpointRing`,
  });
} catch (ckptErr) {
  const msg = String(ckptErr?.message ?? ckptErr);
  if (msg.includes("0x1bea") || msg.includes("7146")) {
    console.log("[INFO] 0x16 PinCheckpoint skipped: fresh checkpoint already pinned within min_ckpt_interval_slots");
  } else {
    throw ckptErr;
  }
}

ledgerAfterDep = await syncLedger(initialLedger.pool.nextSeq + 1, initialLedger.pool.nfCount);
const aliceRec1 = alice.recoverFromLedger(ledgerAfterDep);
aliceNote1 = aliceRec1.unspent.find(
  (n) => n.amount === depositAmt && n.assetId[0] === solAssetId[0] && n.assetId[1] === solAssetId[1],
);
assert.ok(aliceNote1, "Alice MUST recover her freshly deposited Native SOL note purely from gMA!");
assert.equal(decodeInvRefUtf8(aliceNote1.invRef), "DEP-E2E", "Alice MUST decrypt 88-bit invRef from 55 B SelfBackup!");

// ---------------------------------------------------------------------------
// 3. 0x04 SpendMasp (SUITE_1IN_UNION zero-conjecture) + 1,166 B X-Wing Mail to Bob
// ---------------------------------------------------------------------------
const payBob1Amt = depositAmt / 3n;
let gwFee1 = 0n;
let gwQuote1 = null;
if (gw && gwInfo) {
  gwQuote1 = await gw.quote({ operation: "spend", mint: SYSTEM_PROGRAM_ID, suiteId: SUITE_1IN_UNION, hasXwing: true });
  gwFee1 = BigInt(gwQuote1.totalFeeAtomic);
  if (gwFee1 + payBob1Amt >= aliceNote1.amount) gwFee1 = 0n;
}
const useGw1 = Boolean(gw && gwInfo && gwQuote1 && gwFee1 > 0n);
const chg1Amt = aliceNote1.amount - payBob1Amt - (useGw1 ? gwFee1 : 0n);

const chg1Sb = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, chg1Amt, solAssetId);
const bobMail = sendStealthXwingRandom(bob.ownerPk, bob.xwingPk, payBob1Amt, solAssetId, "INV-XW-01");
const aliceChanToBob = bobMail.channel;

const imtWit1 = ledgerAfterDep.imt.buildWitness(aliceNote1.nullifierBytes);
fProof1 = ledgerAfterDep.forest.witnessFor(
  alice.spendSk,
  alice.nk,
  aliceNote1.rho,
  aliceNote1.amount,
  aliceNote1.assetId,
  aliceNote1.globalPos,
);
const flags1 =
  SPEND_FLAGS.HAS_CHG |
  SPEND_FLAGS.HAS_BOB |
  SPEND_FLAGS.HAS_SB55 |
  SPEND_FLAGS.HAS_BOB_XWING |
  (useGw1 ? SPEND_FLAGS.BOUND_RELAYER : 0);
const domainCtx1 = computeSpendCtx({
  programId,
  epoch,
  suiteId: SUITE_1IN_UNION,
  flags: flags1,
  targetSeq: ledgerAfterDep.pool.nextSeq,
  pubAmount: 0n,
  relayerFee: useGw1 ? gwFee1 : 0n,
  feeDest: useGw1 ? gwQuote1.feeDest : undefined,
  assetVault: useGw1 ? solVaultAddr : undefined,
  sb55: { viewTag: chg1Sb.viewTag, backup55: chg1Sb.backup55 },
  bobXwing: bobMail.mail1166,
  boundRelayer: useGw1 ? gwInfo.feePayer : undefined,
});

const t0Union = Date.now();
const proofUnion = prover.proveSpend({
  suiteId: SUITE_1IN_UNION,
  domainCtx: domainCtx1,
  forestRoots: ledgerAfterDep.forest.forestRoots(),
  forestBasePos: ledgerAfterDep.forest.forestBasePos(),
  in1: fProof1,
  chgOwnerPk: alice.ownerPk,
  chgRho: chg1Sb.rho,
  chgAmount: chg1Amt,
  hasChg: true,
  bobOwnerPk: bob.ownerPk,
  bobRho: bobMail.rho,
  bobAmount: payBob1Amt,
  hasBob: true,
  pubTotal: useGw1 ? gwFee1 : 0n,
  pubAsset: useGw1 ? solAssetId : [0, 0],
});
const unionMs = Date.now() - t0Union;

let sigUnion = "";
if (useGw1) {
  const placeholderBuf = proofBufPda(programId, gwInfo.feePayer, 0n).address;
  const spendIxGw = ixSpendMasp({
    programId,
    payer: gwInfo.feePayer,
    epoch,
    suiteId: SUITE_1IN_UNION,
    targetSeq: ledgerAfterDep.pool.nextSeq,
    liveNextSeq: ledgerAfterDep.pool.nextSeq,
    liveNfCount: ledgerAfterDep.pool.nfCount,
    nf1: aliceNote1.nullifierBytes,
    imtWit1,
    cmChg: chg1Sb.cm,
    cmBob: bobMail.cm,
    relayerFee: gwFee1,
    assetKind: ASSET_KIND.NATIVE_SOL,
    assetId: solAssetId,
    feeDest: gwQuote1.feeDest,
    sb55: { viewTag: chg1Sb.viewTag, backup55: chg1Sb.backup55 },
    bobXwing: bobMail.mail1166,
    memoPage1: ledgerAfterDep.config.activeMemoPage,
    ctPage: ledgerAfterDep.config.activeCtPage,
    proofBuf: { address: placeholderBuf, autoClose: true },
    proofInline: new Uint8Array(0),
    boundRelayer: gwInfo.feePayer,
  });
  const proofBufIdx = spendIxGw.keys.findIndex((k) => k.pubkey === placeholderBuf);
  const relayRes = await gw.relayVault({
    kind: "spend",
    suiteId: SUITE_1IN_UNION,
    quoteId: gwQuote1.quoteId,
    proofBase64: bytesToBase64(proofUnion.proofBytes),
    settlementIxBase64: bytesToBase64(spendIxGw.data),
    settlementAccounts: spendIxGw.keys,
    proofBufAccountIndex: proofBufIdx >= 0 ? proofBufIdx : undefined,
    computeUnitLimit: 1_400_000,
  });
  sigUnion = relayRes.signature ?? relayRes.finalSignature ?? "gateway-relayed";
} else {
  const up1 = await uploadProofDirect(proofUnion.proofBytes);
  const spendIxDirect = ixSpendMasp({
    programId,
    payer: payer.publicKey,
    epoch,
    suiteId: SUITE_1IN_UNION,
    targetSeq: ledgerAfterDep.pool.nextSeq,
    liveNextSeq: ledgerAfterDep.pool.nextSeq,
    liveNfCount: ledgerAfterDep.pool.nfCount,
    nf1: aliceNote1.nullifierBytes,
    imtWit1,
    cmChg: chg1Sb.cm,
    cmBob: bobMail.cm,
    assetKind: ASSET_KIND.NATIVE_SOL,
    assetId: solAssetId,
    sb55: { viewTag: chg1Sb.viewTag, backup55: chg1Sb.backup55 },
    bobXwing: bobMail.mail1166,
    memoPage1: ledgerAfterDep.config.activeMemoPage,
    ctPage: ledgerAfterDep.config.activeCtPage,
    proofBuf: { address: up1.pbuf, autoClose: true },
    proofInline: new Uint8Array(0),
  });
  const res1 = await sendLegacy([spendIxDirect], [], 1_400_000);
  sigUnion = res1.sig;
}
record(`2. 0x04 SpendMasp (SUITE_1IN_UNION + 1,166 B X-Wing Mail, ${useGw1 ? "Gateway" : "Direct"})`, sigUnion, {
  detail: `${proofUnion.proofBytes.length} B proof in ${unionMs} ms, Bob=${Number(payBob1Amt) / 1e9} SOL`,
});

const ledgerAfterUnion = await syncLedger(ledgerAfterDep.pool.nextSeq + 2, ledgerAfterDep.pool.nfCount + 1);
const aliceRec2 = alice.recoverFromLedger(ledgerAfterUnion);
const bobRec1 = bob.recoverFromLedger(ledgerAfterUnion);
const aliceChgNote = aliceRec2.unspent.find((n) => digestEqual(n.cm, chg1Sb.cm));
const bobNote1 = bobRec1.unspent.find((n) => digestEqual(n.cm, bobMail.cm));
assert.ok(aliceChgNote, "Alice MUST recover her 55 B SelfBackup change via pure gMA!");
assert.ok(bobNote1, "Bob MUST recover his 1,166 B X-Wing first-contact mail purely from seed + gMA!");
assert.equal(decodeInvRefUtf8(bobNote1.invRef), "INV-XW-01", "Bob MUST decrypt 88-bit invRef from X-Wing mail!");
assert.equal(bobRec1.incomingChannels.length, 1, "Bob MUST auto-discover the incoming Contact Channel!");

// Verify 3-tier split viewing keys (`FullViewingKey` watch-only + `IncomingViewingKey` merchant)!
const bobFvkScan = scanLedgerWithFvk(bob.exportFvk(), ledgerAfterUnion);
const bobIvkScan = scanLedgerWithIvk(bob.exportIvk(), ledgerAfterUnion);
assert.equal(bobFvkScan.unspent.length, 1, "Bob watch-only FVK MUST detect 1 unspent note with zero spendSk!");
assert.equal(bobIvkScan.notes.length, 1, "Bob merchant IVK MUST detect 1 incoming payment + invRef!");
assert.equal(decodeInvRefUtf8(bobIvkScan.notes[0].invRef), "INV-XW-01");

// ---------------------------------------------------------------------------
// 4. 0x04 SpendMasp (SUITE_1IN_UNION) + 55 B Contact Channel Repeat Payment to Bob!
// ---------------------------------------------------------------------------
const payBob2Amt = aliceChgNote.amount;
const repeatPay = aliceChanToBob.sealPaymentRandom(CH_DIR_INIT_TO_RESP, payBob2Amt, solAssetId, "INV-CH-02");
const imtWit2 = ledgerAfterUnion.imt.buildWitness(aliceChgNote.nullifierBytes);
const fProof2 = ledgerAfterUnion.forest.witnessFor(
  alice.spendSk,
  alice.nk,
  aliceChgNote.rho,
  aliceChgNote.amount,
  aliceChgNote.assetId,
  aliceChgNote.globalPos,
);
const slotForRep = BigInt(await rpc.getSlot("confirmed"));
const validUntilRep = slotForRep + 900n;
const domainCtx2 = computeSpendCtx({
  programId,
  epoch,
  suiteId: SUITE_1IN_UNION,
  flags: SPEND_FLAGS.HAS_BOB | SPEND_FLAGS.HAS_BOB_CH55,
  targetSeq: ledgerAfterUnion.pool.nextSeq,
  pubAmount: 0n,
  relayerFee: 0n,
  bobCh55: { viewTag: repeatPay.viewTag, memo55: repeatPay.memo55 },
  validUntilSlot: validUntilRep,
});
const t0Rep = Date.now();
const proofRep = prover.proveSpend({
  suiteId: SUITE_1IN_UNION,
  domainCtx: domainCtx2,
  forestRoots: ledgerAfterUnion.forest.forestRoots(),
  forestBasePos: ledgerAfterUnion.forest.forestBasePos(),
  in1: fProof2,
  bobOwnerPk: bob.ownerPk,
  bobRho: repeatPay.rho,
  bobAmount: payBob2Amt,
  hasBob: true,
  pubTotal: 0n,
  pubAsset: [0, 0],
});
const repMs = Date.now() - t0Rep;
const up2 = await uploadProofDirect(proofRep.proofBytes);
const spendRepIx = ixSpendMasp({
  programId,
  payer: payer.publicKey,
  epoch,
  suiteId: SUITE_1IN_UNION,
  targetSeq: ledgerAfterUnion.pool.nextSeq,
  liveNextSeq: ledgerAfterUnion.pool.nextSeq,
  liveNfCount: ledgerAfterUnion.pool.nfCount,
  nf1: aliceChgNote.nullifierBytes,
  imtWit1: imtWit2,
  cmBob: repeatPay.cm,
  assetKind: ASSET_KIND.NATIVE_SOL,
  assetId: solAssetId,
  bobCh55: { viewTag: repeatPay.viewTag, memo55: repeatPay.memo55 },
  memoPage1: ledgerAfterUnion.config.activeMemoPage,
  proofBuf: { address: up2.pbuf, autoClose: true },
  proofInline: new Uint8Array(0),
  validUntilSlot: validUntilRep,
});
const res2 = await sendLegacy([spendRepIx], [], 1_400_000);
record("3. 0x04 SpendMasp (SUITE_1IN_UNION + 55 B Contact Channel + inv_ref + validUntilSlot)", res2.sig, {
  detail: `${proofRep.proofBytes.length} B proof in ${repMs} ms, validUntilSlot=${validUntilRep.toString()}, 0 B X-Wing overhead`,
});

// ---------------------------------------------------------------------------
// 5. 2-Stage Resumable `0x13 StartResumableSpend` -> `0x14 FinishResumableSpend`
//    (`SUITE_2IN_UNION` Zero-Conjecture 2-in Merge + Full Exit!)
// ---------------------------------------------------------------------------
const ledgerAfterRepeat = await syncLedger(ledgerAfterUnion.pool.nextSeq + 1, ledgerAfterUnion.pool.nfCount + 1);
const bobRec2 = bob.recoverFromLedger(ledgerAfterRepeat);
bobBundleNotes = bobRec2.unspent;
assert.equal(bobRec2.unspent.length, 2, "Bob MUST recover both first-contact + 55 B repeat notes!");
assert.ok(
  bobRec2.unspent.some((n) => decodeInvRefUtf8(n.invRef) === "INV-CH-02"),
  "Bob MUST decrypt 88-bit invRef from 55 B Contact Channel memo!",
);
const [bn1, bn2] = bobRec2.unspent;
const exitGross = bn1.amount + bn2.amount;
let gwFeeMerge = 0n;
let gwQuoteMerge = null;
if (gw && gwInfo) {
  gwQuoteMerge = await gw.quote({ operation: "exit", mint: SYSTEM_PROGRAM_ID, suiteId: SUITE_2IN_UNION });
  gwFeeMerge = BigInt(gwQuoteMerge.totalFeeAtomic);
  if (gwFeeMerge >= exitGross) gwFeeMerge = 0n;
}
const useGwMerge = Boolean(gw && gwInfo && gwQuoteMerge && gwFeeMerge > 0n);
const exitPubAmt = exitGross - (useGwMerge ? gwFeeMerge : 0n);

const fB1 = ledgerAfterRepeat.forest.witnessFor(bob.spendSk, bob.nk, bn1.rho, bn1.amount, bn1.assetId, bn1.globalPos);
const fB2 = ledgerAfterRepeat.forest.witnessFor(bob.spendSk, bob.nk, bn2.rho, bn2.amount, bn2.assetId, bn2.globalPos);
const slotForMerge = BigInt(await rpc.getSlot("confirmed"));
const validUntilMerge = slotForMerge + 900n;
const domainCtxMerge = computeSpendCtx({
  programId,
  epoch,
  suiteId: SUITE_2IN_UNION,
  flags: useGwMerge ? SPEND_FLAGS.BOUND_RELAYER : 0,
  targetSeq: ledgerAfterRepeat.pool.nextSeq,
  pubAmount: exitPubAmt,
  relayerFee: useGwMerge ? gwFeeMerge : 0n,
  recipient: payer.publicKey,
  feeDest: useGwMerge ? gwQuoteMerge.feeDest : undefined,
  assetVault: solVaultAddr,
  boundRelayer: useGwMerge ? gwInfo.feePayer : undefined,
  validUntilSlot: validUntilMerge,
});
const t0Merge = Date.now();
const proofMerge = prover.proveSpend({
  suiteId: SUITE_2IN_UNION,
  domainCtx: domainCtxMerge,
  forestRoots: ledgerAfterRepeat.forest.forestRoots(),
  forestBasePos: ledgerAfterRepeat.forest.forestBasePos(),
  in1: fB1,
  in2: fB2,
  pubTotal: exitGross,
  pubAsset: solAssetId,
});
const mergeMs = Date.now() - t0Merge;
if (useGwMerge) {
  const placeholderBuf = proofBufPda(programId, gwInfo.feePayer, 0n).address;
  const { instruction: startIxGw, proofStateAddress: placeholderPs } = ixStartResumableSpend({
    programId,
    payer: gwInfo.feePayer,
    epoch,
    suiteId: SUITE_2IN_UNION,
    pstateNonce: 0n,
    targetSeq: ledgerAfterRepeat.pool.nextSeq,
    nf1: bn1.nullifierBytes,
    nf2: bn2.nullifierBytes,
    pubAmount: exitPubAmt,
    relayerFee: gwFeeMerge,
    assetId: solAssetId,
    recipient: payer.publicKey,
    feeDest: gwQuoteMerge.feeDest,
    proofBuf: placeholderBuf,
    boundRelayer: gwInfo.feePayer,
    validUntilSlot: validUntilMerge,
  });
  const imtWitB1 = ledgerAfterRepeat.imt.buildWitnessAndInsert(bn1.nullifierBytes);
  const imtWitB2 = ledgerAfterRepeat.imt.buildWitness(bn2.nullifierBytes);
  const finIxGw = ixFinishResumableSpend({
    programId,
    payer: gwInfo.feePayer,
    epoch,
    suiteId: SUITE_2IN_UNION,
    proofState: placeholderPs,
    proofBuf: placeholderBuf,
    autoCloseProof: true,
    liveNextSeq: ledgerAfterRepeat.pool.nextSeq,
    liveNfCount: ledgerAfterRepeat.pool.nfCount,
    nf1: bn1.nullifierBytes,
    imtWit1: imtWitB1,
    nf2: { nf: bn2.nullifierBytes, imtWit: imtWitB2 },
    pubAmount: exitPubAmt,
    relayerFee: gwFeeMerge,
    assetKind: ASSET_KIND.NATIVE_SOL,
    assetId: solAssetId,
    recipient: payer.publicKey,
    feeDest: gwQuoteMerge.feeDest,
  });
  const relayMerge = await gw.relayVault({
    kind: "resumable_spend",
    suiteId: SUITE_2IN_UNION,
    quoteId: gwQuoteMerge.quoteId,
    proofBase64: bytesToBase64(proofMerge.proofBytes),
    startIxBase64: bytesToBase64(startIxGw.data),
    startAccounts: startIxGw.keys,
    settlementIxBase64: bytesToBase64(finIxGw.data),
    settlementAccounts: finIxGw.keys,
    proofBufAccountIndex: 5,
    resumableNullifiers: {
      nf1Hex: bytesToHex(bn1.nullifierBytes),
      nf2Hex: bytesToHex(bn2.nullifierBytes),
    },
    computeUnitLimit: 1_050_000,
  });
  const sigMerge = relayMerge.finalSignature ?? relayMerge.signatures.at(-1) ?? "gateway-relayed";
  record("4. 0x13/0x14 Resumable Spend (SUITE_2IN_UNION 2-in Merge + Full Exit, Gateway)", sigMerge, {
    detail: `${proofMerge.proofBytes.length} B proof in ${mergeMs} ms, ${relayMerge.signatures.length} txs relayed, returned ${Number(exitPubAmt) / 1e9} SOL`,
  });
} else {
  const upMerge = await uploadProofDirect(proofMerge.proofBytes);
  const pstateNonce = randomU64();
  const { instruction: startIx, proofStateAddress } = ixStartResumableSpend({
    programId,
    payer: payer.publicKey,
    epoch,
    suiteId: SUITE_2IN_UNION,
    pstateNonce,
    targetSeq: ledgerAfterRepeat.pool.nextSeq,
    nf1: bn1.nullifierBytes,
    nf2: bn2.nullifierBytes,
    pubAmount: exitPubAmt,
    assetId: solAssetId,
    recipient: payer.publicKey,
    proofBuf: upMerge.pbuf,
    validUntilSlot: validUntilMerge,
  });
  const startRes = await sendV1([startIx], 1_350_000, 262_144);
  record("4a. 0x13 StartResumableSpend (TX A — SUITE_2IN_UNION Zero-Conjecture)", startRes.sig, {
    detail: `${proofMerge.proofBytes.length} B proof in ${mergeMs} ms, ProofState=${proofStateAddress}`,
  });

  const ledgerPostStart = await syncLedger();
  const imtWitB1 = ledgerPostStart.imt.buildWitnessAndInsert(bn1.nullifierBytes);
  const imtWitB2 = ledgerPostStart.imt.buildWitness(bn2.nullifierBytes);
  const finIx = ixFinishResumableSpend({
    programId,
    payer: payer.publicKey,
    epoch,
    suiteId: SUITE_2IN_UNION,
    proofState: proofStateAddress,
    proofBuf: upMerge.pbuf,
    autoCloseProof: true,
    liveNextSeq: ledgerPostStart.pool.nextSeq,
    liveNfCount: ledgerPostStart.pool.nfCount,
    nf1: bn1.nullifierBytes,
    imtWit1: imtWitB1,
    nf2: { nf: bn2.nullifierBytes, imtWit: imtWitB2 },
    pubAmount: exitPubAmt,
    assetKind: ASSET_KIND.NATIVE_SOL,
    assetId: solAssetId,
    recipient: payer.publicKey,
  });
  const finRes = await sendV1([finIx], 1_050_000, 262_144);
  const [psAfter, pbAfter] = await rpc.getMultipleAccounts([proofStateAddress, upMerge.pbuf], "confirmed");
  assert.equal(psAfter, null, "ProofState MUST be unconditionally closed on TX B!");
  assert.equal(pbAfter, null, "ProofBuf MUST be auto-closed on TX B!");
  record("4b. 0x14 FinishResumableSpend (TX B — 2-in Merge + Full Exit + 100% Rent Refund)", finRes.sig, {
    detail: `returned ${Number(exitPubAmt) / 1e9} SOL to payer, ProofState & ProofBuf closed`,
  });
}

// ---------------------------------------------------------------------------
// 6. Everyday 1,024-Tap PQ Spending Card (0x0C -> 0x0F 1-TX -> 0x11 Cold Reclaim + Tombstone!)
// ---------------------------------------------------------------------------
const card = alice.deriveSpendingCard({
  cardNonce: 0,
  assetKind: ASSET_KIND.NATIVE_SOL,
  mintKey: new Uint8Array(32),
  reclaimDest: payer.publicKey,
  inactivitySlots: 216_000n,
});
const { instruction: initCardIx, cardAddress } = ixInitSpendingCard({
  programId,
  payer: payer.publicKey,
  assetKind: ASSET_KIND.NATIVE_SOL,
  cardId: card.cardId,
  wotsRoot: card.root,
  recoveryRoot: card.recoveryRoot,
  reclaimDest: payer.publicKey,
  inactivitySlots: 216_000n,
});
const cardLoadLam = 4_000_000n;
const cardPayLam = 1_000_000n;
const initCardRes = await sendLegacy(
  [
    initCardIx,
    buildSystemTransferIx({ from: payer.publicKey, to: cardAddress, lamports: cardLoadLam }),
  ],
  [],
  200_000,
);
record("5a. 0x0C InitSpendingCard + Fund Pocket", initCardRes.sig, { detail: `card=${cardAddress}` });

const curSlot = BigInt(await rpc.getSlot("confirmed"));
const expirySlot = curSlot + 300n;
const merchant = generateEd25519Signer().signer;
const { proof: cardPaySig } = await card.signTapPersisted({
  cardPda: cardAddress,
  leafIdx: 0,
  recipient: merchant.publicKey,
  relayer: payer.publicKey,
  amount: cardPayLam,
  fee: 0n,
  flags: 2, // CARD_FLAG_BIND_PAYER
  expirySlot,
  persistNextTap: () => {},
});
const cardPayIx = ixCardPay({
  programId,
  payer: payer.publicKey,
  cardPda: cardAddress,
  assetKind: ASSET_KIND.NATIVE_SOL,
  recipient: merchant.publicKey,
  flags: 2, // CARD_FLAG_BIND_PAYER
  leafIdx: 0,
  amount: cardPayLam,
  fee: 0n,
  expirySlot,
  proof: cardPaySig,
});
const cardPayRes = await sendLegacy([cardPayIx], [], 120_000);
record("5b. 0x0F CardPay (1-TX Post-Quantum WOTS+ Tap)", cardPayRes.sig, {
  detail: `paid ${Number(cardPayLam) / 1e9} SOL to ${merchant.publicKey} in 1 TX`,
});

const coldSig = card.signReclaim(cardAddress, payer.publicKey);
const reclaimIx = ixCardReclaim({
  programId,
  payer: payer.publicKey,
  cardPda: cardAddress,
  assetKind: ASSET_KIND.NATIVE_SOL,
  reclaimDest: payer.publicKey,
  coldSig,
});
const reclaimRes = await sendLegacy([reclaimIx], [], 120_000);
const closedCardAcc = await rpc.getAccountInfo(cardAddress, "confirmed");
assert.ok(closedCardAcc && closedCardAcc.data.length === 16, "Reclaimed card MUST shrink to exact 16 B tombstone!");
assert.equal(new TextDecoder().decode(closedCardAcc.data.subarray(0, 8)), MAGIC.CARD_CLOSED);
record("5c. 0x11 CardReclaim (576 B Cold-Seed Reclaim + 16 B AUDRCDCL Tombstone)", reclaimRes.sig, {
  detail: `verified 16 B AUDRCDCL tombstone & SOL reclaimed to ${payer.publicKey}`,
});
}

// ---------------------------------------------------------------------------
// 7. Optional Mainnet Live 2-TX Private Jupiter Swap (0x0D OpenDefiEscrow + 0x0E SettleDefiEscrow)
// ---------------------------------------------------------------------------
if (withJupiterSwap || onlyJupiterSwap) {
  assert.ok(isMainnet, "--with-jupiter-swap requires --cluster mainnet");
  // Ensure WSOL AssetVault is registered permissionlessly for Epoch 0
  const wsolVaultAddr = assetVaultPda(programId, epoch, wsolAssetId).address;
  const wsolVaultInfo = await rpc.getAccountInfo(wsolVaultAddr, "confirmed");
  if (!wsolVaultInfo) {
    const regWsol = await sendLegacy(
      [
        ixRegisterAssetVault({
          programId,
          payerOrAuth: payer.publicKey,
          epoch,
          assetKind: ASSET_KIND.SPL_TOKEN,
          mint: WSOL_MINT,
          tokenProg: SPL_TOKEN_PROGRAM_ID,
          minDeposit: 1_000n,
        }),
      ],
      [],
      250_000,
    );
    record("6.0 0x02 RegisterAssetVault (WSOL)", regWsol.sig);
  }

  const payerUsdcAta = associatedTokenAddress(payer.publicKey, usdcMint).address;
  const payerUsdcInfo = await rpc.getAccountInfo(payerUsdcAta, "confirmed");
  assert.ok(payerUsdcInfo && payerUsdcInfo.data.length >= 72, "Payer needs USDC balance for live Mainnet Jupiter swap E2E");
  const swapAmt = 100_000n; // 0.10 USDC -> WSOL

  const ledgerPreSwap = await syncLedger();
  const usdcSb = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, swapAmt, usdcAssetId);
  const depUsdcIx = ixDepositMasp({
    programId,
    depositor: payer.publicKey,
    epoch,
    assetKind: ASSET_KIND.SPL_TOKEN,
    mint: usdcMint,
    tokenProg: SPL_TOKEN_PROGRAM_ID,
    userAta: payerUsdcAta,
    grossAmount: swapAmt,
    ownerPk: alice.ownerPk,
    rho: usdcSb.rho,
    leafPageId: ledgerPreSwap.pool.nextSeq >>> 8,
    sb55: {
      viewTag: usdcSb.viewTag,
      backup55: usdcSb.backup55,
      memoPageId: ledgerPreSwap.config.activeMemoPage,
    },
  });
  const depUsdcRes = await sendLegacy([depUsdcIx], [], 220_000);
  record("6a. 0x03 DepositMasp (0.10 USDC for Live Jupiter Swap)", depUsdcRes.sig);

  const ledgerForSwap = await syncLedger(ledgerPreSwap.pool.nextSeq + 1, ledgerPreSwap.pool.nfCount);
  const aliceUsdc = alice.recoverFromLedger(ledgerForSwap).unspent.find((n) => digestEqual(n.cm, usdcSb.cm));
  assert.ok(aliceUsdc, "Alice MUST recover her deposited USDC note via gMA");

  const escAuth = escrowAuthPda(programId, epoch, aliceUsdc.nullifierBytes).address;
  const escSrcAta = associatedTokenAddress(escAuth, usdcMint).address;
  const escDstAta = associatedTokenAddress(escAuth, WSOL_MINT).address;
  await sendLegacy(
    [
      buildCreateAtaIdempotentIx({ payer: payer.publicKey, owner: escAuth, mint: usdcMint }).instruction,
      buildCreateAtaIdempotentIx({ payer: payer.publicKey, owner: escAuth, mint: WSOL_MINT }).instruction,
    ],
    [],
    200_000,
  );

  // The escrow holds the two sides of the swap only, so a route through a third token is not taken. This is
  // settled before the proof is made and before anything is locked, as the wallet does.
  const swapRouter = new AudrenSwapRouter(programId, { jupiter: { apiKey: process.env.JUPITER_API_KEY } });
  const { plan: route } = await swapRouter.planPrivateSwap({
    provider: "jupiter",
    epoch,
    nf1: aliceUsdc.nullifierBytes,
    inputMint: usdcMint,
    outputMint: WSOL_MINT,
    amount: swapAmt,
    slippageBps: 150,
    onlyDirectRoutes: true,
    requireNoIntermediateEscrowAtas: true,
    verifySettlementTxFit: true,
  });
  // `route.remainingAccounts` already carries run-time writable flags; normalising again is a no-op that
  // keeps this script correct for any hand-built route too.
  const normAccs = normalizeRouterAccountsForHash(route.remainingAccounts, { demoteEscrowAuth: escAuth });
  const { routerIxHash, routerAccsHash } = hashRouterSpec(route.routerIxData, normAccs);
  const swapSlot = BigInt(await rpc.getSlot("confirmed"));
  const swapExpiry = swapSlot + 240n;
  const eph = deriveDefiEphemeralRandom(alice.spendSk, alice.defiViewKey);
  const recBundle = encodeDefiRecBundle(eph);

  const imtWitSwap = ledgerForSwap.imt.buildWitness(aliceUsdc.nullifierBytes);
  const fSwap = ledgerForSwap.forest.witnessFor(
    alice.spendSk,
    alice.nk,
    aliceUsdc.rho,
    aliceUsdc.amount,
    aliceUsdc.assetId,
    aliceUsdc.globalPos,
  );
  const defiCtx = computeTicketOpenCtx({
    programId,
    epoch,
    suiteId: SUITE_1IN_UNION,
    flags: TKT_FLAGS.REFUND_LEFTOVER,
    nRouter: normAccs.length,
    targetSeq: ledgerForSwap.pool.nextSeq,
    swapInAmount: swapAmt,
    relayerFee: 0n,
    minOut: route.effectiveMinOut,
    expirySlot: swapExpiry,
    srcVault: assetVaultPda(programId, epoch, usdcAssetId).address,
    dstVault: wsolVaultAddr,
    escrowSrcAta: escSrcAta,
    escrowDstAta: escDstAta,
    recBundle,
    routerProg: route.routerProgramId,
    routerIxHash,
    routerAccsHash,
  });
  const swapProof = prover.proveSpend({
    suiteId: SUITE_1IN_UNION,
    domainCtx: defiCtx,
    forestRoots: ledgerForSwap.forest.forestRoots(),
    forestBasePos: ledgerForSwap.forest.forestBasePos(),
    in1: fSwap,
    pubTotal: swapAmt,
    pubAsset: usdcAssetId,
  });
  const upSwap = await uploadProofDirect(swapProof.proofBytes);
  const openIx = ixOpenDefiEscrow({
    programId,
    payer: payer.publicKey,
    epoch,
    suiteId: SUITE_1IN_UNION,
    targetSeq: ledgerForSwap.pool.nextSeq,
    liveNextSeq: ledgerForSwap.pool.nextSeq,
    liveNfCount: ledgerForSwap.pool.nfCount,
    nf1: aliceUsdc.nullifierBytes,
    imtWit1: imtWitSwap,
    swapInAmount: swapAmt,
    relayerFee: 0n,
    minOut: route.effectiveMinOut,
    expirySlot: swapExpiry,
    refundLeftover: true,
    nRouter: normAccs.length,
    srcAssetId: usdcAssetId,
    srcMint: usdcMint,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: escSrcAta,
    escrowDstAta: escDstAta,
    dstAssetId: wsolAssetId,
    routerProg: route.routerProgramId,
    routerIxHash,
    routerAccsHash,
    recBundle,
    proofBuf: { address: upSwap.pbuf, autoClose: true },
    proofInline: new Uint8Array(0),
  });
  const openRes = await sendLegacy([openIx], [], 1_400_000);
  record("6b. 0x0D OpenDefiEscrow (TX 1 — ZK Verify & Lock Escrow)", openRes.sig);

  const ledgerPreSettle = await syncLedger(ledgerForSwap.pool.nextSeq, ledgerForSwap.pool.nfCount + 1);
  const settleIx = ixSettleDefiEscrow({
    programId,
    payer: payer.publicKey,
    epoch,
    nf1: aliceUsdc.nullifierBytes,
    srcAssetId: usdcAssetId,
    srcMint: usdcMint,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: escSrcAta,
    escrowDstAta: escDstAta,
    dstAssetId: wsolAssetId,
    dstMint: WSOL_MINT,
    dstTokProg: SPL_TOKEN_PROGRAM_ID,
    liveNextSeq: ledgerPreSettle.pool.nextSeq,
    refundLeftover: true,
    memoPage1: ledgerPreSettle.config.activeMemoPage,
    executeRouter: {
      routerProg: route.routerProgramId,
      routerAccs: normAccs,
      routerIxData: route.routerIxData,
    },
  });
  const settleRes = await sendLegacy([settleIx], [], 1_400_000);
  const ledgerPostSettle = await syncLedger(ledgerPreSettle.pool.nextSeq + 1, ledgerPreSettle.pool.nfCount);
  const aliceWsolCold = alice.recoverFromLedger(ledgerPostSettle).unspent.find(
    (n) => n.assetId[0] === wsolAssetId[0] && n.assetId[1] === wsolAssetId[1] && n.amount >= route.effectiveMinOut,
  );
  // A viewing key cannot recompute the commitment of a swap output (that needs the spend key), so it
  // reports the note as a hint with `commitmentAuthenticated: false` and does not count it as balance.
  const isSwapOutput = (n) => n.assetId[0] === wsolAssetId[0] && n.assetId[1] === wsolAssetId[1] && n.amount >= route.effectiveMinOut;
  const fvkScan = scanLedgerWithFvk(alice.exportFvk(), ledgerPostSettle);
  const aliceWsolFvk = fvkScan.notes.find(isSwapOutput);
  assert.ok(aliceWsolCold, "Alice cold seed MUST recover her ephemeral DeFi WSOL swap output via gMA!");
  assert.ok(aliceWsolFvk, "Alice watch-only FullViewingKey MUST see her ephemeral DeFi WSOL swap output without spendSk!");
  assert.equal(aliceWsolFvk.commitmentAuthenticated, false, "A watch-only swap output MUST be flagged as not commitment-authenticated");
  assert.ok(!fvkScan.unspent.some(isSwapOutput), "A watch-only swap output MUST NOT be counted as spendable balance");
  record("6c. 0x0E SettleDefiEscrow (TX 2 — Live Mainnet Jupiter Swap USDC -> WSOL)", settleRes.sig, {
    detail: `in=0.10 USDC, out=${aliceWsolCold.amount.toString()} WSOL lamports (verified via Cold Seed; Watch-Only FVK sees it as an unauthenticated hint)`,
  });
  if (onlyJupiterSwap) {
    ledgerAfterDep = ledgerForSwap;
    aliceNote1 = aliceUsdc;
    fProof1 = fSwap;
  }
}

// ---------------------------------------------------------------------------
// 8. Zero-TX Mode 3 Proof Permission Verified Against Live On-Chain MaspPool + IMT
// ---------------------------------------------------------------------------
const finalLedger = await syncLedger();
const liveSlotNow = BigInt(await rpc.call("getSlot", [{ commitment: "confirmed" }]));
const slotBefore = liveSlotNow > 1n ? liveSlotNow - 1n : 1n;
const shard1 = aliceNote1.nullifierBytes[0];
const snapBefore = {
  slot: slotBefore,
  epoch,
  forestSeq: ledgerAfterDep.pool.nextSeq,
  forestHash: computeForestSnapshotHash(ledgerAfterDep.forest.forestRoots(), ledgerAfterDep.forest.forestBasePos()),
  imtShards: [
    {
      shardId: shard1,
      nextIdx: ledgerAfterDep.imt.shards[shard1].nextIdx(),
      root: ledgerAfterDep.imt.shards[shard1].root(),
    },
  ],
};
const snapAfter = {
  slot: liveSlotNow,
  epoch,
  forestSeq: finalLedger.pool.nextSeq,
  forestHash: computeForestSnapshotHash(finalLedger.forest.forestRoots(), finalLedger.forest.forestBasePos()),
  imtShards: [
    {
      shardId: shard1,
      nextIdx: finalLedger.imt.shards[shard1].nextIdx(),
      root: finalLedger.imt.shards[shard1].root(),
    },
  ],
};
const nowSec = Math.floor(Date.now() / 1000);
const permCtrl = new WalletPermissionController();
const permVerBefore = new PermissionProofVerifier();
const permVerAfter = new PermissionProofVerifier();
const grant = permCtrl.approveGrant({
  cluster,
  programId,
  poolPda: maspPoolPda(programId, epoch).address,
  epoch,
  recipient: "Audren Live E2E Verifier",
  purpose: "Live Cluster Proof Permission Audit",
  mint: onlyJupiterSwap ? usdcMint : "11111111111111111111111111111111",
  minAmount: onlyJupiterSwap ? 50_000n : depositAmt / 2n,
  validFromSec: nowSec - 60,
  validUntilSec: nowSec + 3600,
  cadenceSec: 0,
  maxUses: 1,
  proofTtlSec: 300,
  snapshotKind: "live",
  singleUse: true,
});
// The verifier states its own terms; a grant that differs from them is refused at registration.
const grantTerms = {
  cluster,
  programId,
  epoch,
  mint: grant.mint,
  minAmount: grant.minAmount,
  recipient: "Audren Live E2E Verifier",
  purpose: "Live Cluster Proof Permission Audit",
};
permVerBefore.registerGrant(grant, grantTerms);
permVerAfter.registerGrant(grant, grantTerms);
assert.throws(
  () => new PermissionProofVerifier().registerGrant(grant, { ...grantTerms, minAmount: grant.minAmount + 1n }),
  (e) => e.code === "min_amount_mismatch",
  "A grant below the verifier's own threshold MUST be refused",
);
const permReq = permVerBefore.issueRequest({ grantId: grant.grantId, snapshot: snapBefore, nowSec });
permVerAfter.registerIssuedRequest(permReq);
const permAns = permCtrl.answerRequest({
  prover,
  grantId: grant.grantId,
  request: permReq,
  forestRoots: ledgerAfterDep.forest.forestRoots(),
  forestBasePos: ledgerAfterDep.forest.forestBasePos(),
  imt: ledgerAfterDep.imt,
  in1: fProof1,
  expiresAtSlot: slotBefore + BigInt(grant.proofTtlSec) * 3n,
  scopeId: 1,
  nowSec,
});
assert.equal(permAns.ok, true, "Mode 3 permission proof against pre-spend snapshot MUST generate");
const preSpendCheck = permVerBefore.verifyPresentation({
  prover,
  presentation: permAns.presentation,
  forestRoots: ledgerAfterDep.forest.forestRoots(),
  forestBasePos: ledgerAfterDep.forest.forestBasePos(),
  expectedRecipient: "Audren Live E2E Verifier",
  expectedPurpose: "Live Cluster Proof Permission Audit",
  trustedSnapshot: snapBefore, latestSlot: snapBefore.slot,
  nowSec,
});
assert.equal(preSpendCheck.ok, true, `Pre-spend Mode 3 permission MUST verify cleanly against unspent snapshot: ${preSpendCheck.reason ?? ""}`);
const livePostSpendCheck = permVerAfter.verifyPresentation({
  prover,
  presentation: permAns.presentation,
  forestRoots: finalLedger.forest.forestRoots(),
  forestBasePos: finalLedger.forest.forestBasePos(),
  expectedRecipient: "Audren Live E2E Verifier",
  expectedPurpose: "Live Cluster Proof Permission Audit",
  trustedSnapshot: snapAfter, latestSlot: snapAfter.slot,
  nowSec,
});
assert.equal(livePostSpendCheck.ok, false, "Post-spend Mode 3 permission MUST reject against live spent snapshot!");
assert.equal(
  livePostSpendCheck.code,
  "snapshot_mismatch",
  `Expected post-spend permission presentation rejection code 'snapshot_mismatch', got '${livePostSpendCheck.code}'`,
);
// Also verify Mode 3 cryptographic IMT rejection directly against the post-spend IMT shard root
// (keeping ledgerAfterDep's forest roots so verification passes the forest-root check and fails specifically on spent IMT!)
const snapPostSpendImtOnly = {
  ...snapBefore,
  slot: liveSlotNow,
  imtShards: snapAfter.imtShards,
};
const directPostSpendCrypto = verifyMode3ThresholdProof({
  prover,
  proof: permAns.presentation.proof,
  forestRoots: ledgerAfterDep.forest.forestRoots(),
  forestBasePos: ledgerAfterDep.forest.forestBasePos(),
  snapshot: snapPostSpendImtOnly,
  currentSlot: liveSlotNow,
  expected: {
    programId,
    mint: grant.mint,
    minThreshold: grant.minAmount,
    verifierId: sha256Slices(utf8("verifier|"), utf8("Audren Live E2E Verifier")),
    challenge: computePermissionChallenge(grant, permReq),
  },
});
assert.equal(directPostSpendCrypto.ok, false, "Direct Mode 3 threshold verification MUST reject spent note against live post-spend IMT!");
assert.match(
  String(directPostSpendCrypto.reason ?? ""),
  /IMT|nullifier|spent|non-membership/i,
  `Expected specific IMT post-spend rejection reason, got: ${directPostSpendCrypto.reason ?? "(none)"}`,
);
record("7. Zero-TX Mode 3 Proof Permission (Pre-Spend Verified + Post-Spend Snapshot & IMT Rejected)", "0-tx-offchain", {
  detail: `live slot=${liveSlotNow.toString()}, spent nullifiers=${finalLedger.spentNullifiers.length}, preSpend=ok, permPostSpend=${livePostSpendCheck.code}, imtPostSpend=rejected`,
});

// 8. Multi-TX Selective Disclosure Bundle verified against LIVE on-chain LeafPages + Seed-Recoverable Bearer Link Scan
if (!onlyJupiterSwap && bobBundleNotes.length >= 2) {
  const [b0, b1] = bobBundleNotes;
  const rcpt0 = createPaymentReceipt({
    cluster, programId, epoch, globalPos: b0.globalPos, mint: SYSTEM_PROGRAM_ID,
    amount: b0.amount, ownerPk: bob.ownerPk, rho: b0.rho, invRef: b0.invRef,
  });
  const rcpt1 = createPaymentReceipt({
    cluster, programId, epoch, globalPos: b1.globalPos, mint: SYSTEM_PROGRAM_ID,
    amount: b1.amount, ownerPk: bob.ownerPk, rho: b1.rho, invRef: b1.invRef,
  });
  const bundle = createSelectiveDisclosureBundle({ label: "Live Cluster Multi-TX Audit", receipts: [rcpt0, rcpt1] });
  const vOk = verifySelectiveDisclosureBundle(bundle, { ledger: finalLedger, expectedCluster: cluster, expectedProgramId: programId });
  assert.equal(vOk.ok, true, `Live SelectiveDisclosureBundle MUST verify: ${vOk.reason ?? ""}`);
  assert.equal(vOk.verifiedCount, 2);
  assert.equal(vOk.totalsByMint[SYSTEM_PROGRAM_ID], b0.amount + b1.amount);
  const vDup = verifySelectiveDisclosureBundle(
    createSelectiveDisclosureBundle({ label: "Dup Reject", receipts: [rcpt0, rcpt0] }),
    { ledger: finalLedger },
  );
  assert.equal(vDup.ok, false, "Duplicate receipt MUST be rejected in live bundle");

  const senderSeed = randomBytes(32);
  const bearerScope = { cluster, programId, epoch: finalLedger.epoch };
  const det0 = createSenderBearerClaimLink(senderSeed, 0, SYSTEM_PROGRAM_ID, bearerScope);
  assert.equal(bytesToHex(det0.bearerSeed), bytesToHex(deriveSenderBearerSeed(senderSeed, 0, bearerScope)));
  const scanEmpty = scanSenderBearerLinks(senderSeed, finalLedger, { cluster, programId, gapLimit: 3 });
  assert.equal(scanEmpty.nextUnusedIndex, 0n);
  assert.equal(scanEmpty.truncated, false);

  record("8. Zero-TX Multi-TX SelectiveDisclosureBundle + Seed-Recoverable Bearer Scan", "0-tx-offchain", {
    detail: `verifiedCount=2, total=${Number(b0.amount + b1.amount) / 1e9} SOL against live LeafPages, duplicateRejected=true`,
  });
}

console.log("\n=== LIVE CLUSTER E2E SUMMARY ===");
console.log(JSON.stringify(report, null, 2));
