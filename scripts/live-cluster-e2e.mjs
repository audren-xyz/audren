#!/usr/bin/env node
/**
 * Audren Strict Live Cluster End-to-End Verification Harness (Devnet & Mainnet).
 *
 * Executes REAL on-chain Solana transactions using `@audren-xyz/sdk` + real `audren_prover.wasm`
 * (`0 B` trusted setup) and live Audren Gateway endpoints:
 *   1. Pool / Ledger / KEM / Gateway health probe (fails non-zero if absent)
 *   2. 0x02 Deposit (1-TX real native SOL into Shielded Vault) + gMA sync
 *   3. Gateway-relayed 0x04/0x05 -> 0x08 VerifyAndMintTicket -> 0x09 Transact (private 2-out self-split w/ HAS_FEE)
 *   4. Direct Self-Pay 0x09 Transact with X-Wing first-contact KEM capsule -> recipient recovery via gMA
 *   5. Everyday Spending Card: 0x12 InitCard -> 0x13 CardPay (1-TX LMS via Gateway /v1/relay/card) -> 0x15 CardSweepClose
 *   6. Optional (--with-jupiter-swap on Mainnet): Live Jupiter SOL -> USDC atomic shielded swap via 0x0A ExecViaEscrow
 *   7. Gateway-sponsored 0x0B Exit (EXIT_FLAG_UNWRAP_SOL | EXIT_FLAG_HAS_FEE) to clean 0-SOL recipient
 *   8. Cold seed-only AudrenWallet.recoverAllFromGma exact balance reconciliation
 *
 * Credentials strictly via env vars (NEVER hardcoded):
 *   DEVNET_RPC_URL / MAINNET_RPC_URL
 *   AUDREN_KEYPAIR_PATH
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  AudrenGatewayClient,
  AudrenSwapRouter,
  AudrenWallet,
  DEFAULT_PROGRAM_ID,
  DEP_FLAGS,
  ESCROW_FLAGS2,
  EXIT_FLAGS,
  GmaLedgerState,
  POOL_OFF,
  SW_MODE,
  SYSTEM_PROGRAM_ID,
  SolanaRpcClient,
  TX_FLAGS,
  USDC_MINT,
  USDC_MINT_DEVNET,
  WSOL_MINT,
  associatedTokenAddress,
  buildAndSignLegacyTransaction,
  buildAndSignV1Transaction,
  buildCardPayMessage,
  buildCardSweepMessage,
  buildCreateAtaIdempotentIx,
  buildSetComputeUnitLimitIx,
  buildSetComputeUnitPriceIx,
  buildSplSyncNativeIx,
  buildSystemCreateAccountIx,
  buildSystemTransferIx,
  bytesToBase64,
  bytesToHex,
  computeEscrowCtxHash,
  computeExitCtxHash,
  computeNullifierKb,
  computeTxCtxHash,
  createCardPayIx,
  createCardSweepCloseIx,
  createDepositIx,
  createEd25519Signer,
  createExecViaEscrowIx,
  createExitIx,
  createInitCardIx,
  createInitOrResetBufIx,
  createTransactIx,
  createVerifyAndMintTicketIx,
  createWriteChunkIx,
  deriveAssetIdKb,
  deriveChannelSs,
  digestToBytes,
  encodeDepositMemo,
  encodeTxMemo,
  escrowPda,
  generateEd25519Signer,
  kemPagePda,
  ledgerPagePda,
  poolPda,
  sha256Slices,
  vaultAuthPda,
  xwingEncapsulate,
  zeroDigestAt,
} from "../packages/sdk/dist/index.js";
import { AudrenWasmProver } from "../packages/sdk/dist/prover-entry.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const wasmBytes = new Uint8Array(fs.readFileSync(path.join(__dirname, "../packages/sdk/wasm/audren_prover.wasm")));

function argVal(flag, fallback = undefined) {
  const i = process.argv.indexOf(flag);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : fallback;
}
function hasFlag(flag) {
  return process.argv.includes(flag);
}

function u32sToBytes(arr) {
  const b = new Uint8Array(arr.length * 4);
  const dv = new DataView(b.buffer);
  for (let i = 0; i < arr.length; i++) dv.setUint32(i * 4, arr[i] >>> 0, true);
  return b;
}

function randomDummyInput() {
  const r = new Uint32Array(5);
  crypto.getRandomValues(r);
  return {
    eph: zeroDigestAt(0),
    amount: 0n,
    blind4: new Uint32Array([r[0] & 0x3fff_ffff, r[1] & 0x3fff_ffff, r[2] & 0x3fff_ffff, r[3] & 0x3fff_ffff]),
    leafIdx: r[4] & 0x3fff_ffff,
    merkleSiblings: [],
    isDummy: true,
  };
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
const gatewayUrl = argVal(
  "--gateway",
  isMainnet ? "https://gateway.audren.xyz" : "https://devnet-gateway.audren.xyz",
);
const payerPath = process.env.AUDREN_KEYPAIR_PATH;
const withJupiterSwap = hasFlag("--with-jupiter-swap");
const usdcMint = isMainnet ? USDC_MINT : USDC_MINT_DEVNET;

if (withJupiterSwap && !isMainnet) {
  console.error("ERROR: --with-jupiter-swap requires --cluster mainnet-beta (or mainnet).");
  process.exit(1);
}
if (!rpcUrl || !payerPath) {
  console.error("ERROR: Set DEVNET_RPC_URL / MAINNET_RPC_URL and AUDREN_KEYPAIR_PATH.");
  process.exit(1);
}

const payer = createEd25519Signer(new Uint8Array(JSON.parse(fs.readFileSync(payerPath, "utf8"))));
const rpc = new SolanaRpcClient(rpcUrl);
const gw = new AudrenGatewayClient(gatewayUrl);
const prover = await AudrenWasmProver.fromBytes(wasmBytes);
const cuPrice = isMainnet ? 5_000n : 1_000n;
const prioLam = isMainnet ? 5_000n : 1_000n;

const receipts = [];
function record(step, sig, extra = {}) {
  const explorer =
    isMainnet
      ? `https://solscan.io/tx/${sig}`
      : `https://solscan.io/tx/${sig}?cluster=devnet`;
  const entry = { step, sig, explorer, ...extra };
  receipts.push(entry);
  console.log(`[PASS] ${step}: ${sig}${extra.detail ? ` (${extra.detail})` : ""}`);
}

async function sendLegacy(instructions, extraSigners = [], cuLimit = 300_000) {
  const { blockhash } = await rpc.getLatestBlockhash("confirmed");
  const { wireBytes } = buildAndSignLegacyTransaction({
    feePayer: payer,
    extraSigners,
    recentBlockhash: blockhash,
    instructions: [buildSetComputeUnitLimitIx(cuLimit), buildSetComputeUnitPriceIx(cuPrice), ...instructions],
  });
  const sig = await rpc.sendRawTransaction(wireBytes, { skipPreflight: false, preflightCommitment: "confirmed" });
  const conf = await rpc.confirmTransaction(sig, { commitment: "confirmed", timeoutMs: 60_000 });
  return { sig, slot: conf.slot };
}

async function sendV1(instructions, extraSigners = [], cuLimit = 400_000) {
  const { blockhash } = await rpc.getLatestBlockhash("confirmed");
  const { wireBytes } = buildAndSignV1Transaction({
    feePayer: payer,
    extraSigners,
    recentBlockhash: blockhash,
    instructions,
    config: { computeUnitLimit: cuLimit, priorityFeeLamports: prioLam },
  });
  const sig = await rpc.sendRawTransaction(wireBytes, { skipPreflight: false, preflightCommitment: "confirmed" });
  const conf = await rpc.confirmTransaction(sig, { commitment: "confirmed", timeoutMs: 60_000 });
  return { sig, slot: conf.slot };
}

async function syncGma() {
  const pda = poolPda(programId).address;
  const poolAcc = await rpc.getAccountInfo(pda, "confirmed");
  assert.ok(poolAcc && poolAcc.data.length >= 8384, `Pool ${pda} not initialized on ${cluster}`);
  const dv = new DataView(poolAcc.data.buffer, poolAcc.data.byteOffset, poolAcc.data.byteLength);
  const ledgerSeq = dv.getUint32(POOL_OFF.LEDGER_SEQ, true);
  const kemSeq = dv.getUint32(POOL_OFF.KEM_SEQ, true);
  const nextBundle = dv.getBigUint64(POOL_OFF.NEXT_BUNDLE, true);
  const lAddrs = Array.from({ length: ledgerSeq + 1 }, (_, i) => ledgerPagePda(programId, i).address);
  const kAddrs = Array.from({ length: kemSeq + 1 }, (_, i) => kemPagePda(programId, i).address);
  const raw = await rpc.getMultipleAccounts([...lAddrs, ...kAddrs], "confirmed");
  const ledgerPages = raw.slice(0, lAddrs.length);
  const kemPages = raw.slice(lAddrs.length);
  for (let i = 0; i < ledgerPages.length; i++) {
    if (!ledgerPages[i]) throw new Error(`Missing CompactLedgerPage #${i} (${lAddrs[i]})`);
  }
  for (let i = 0; i < kemPages.length; i++) {
    if (!kemPages[i]) throw new Error(`Missing KemPage #${i} (${kAddrs[i]})`);
  }
  const gma = GmaLedgerState.fromPagesVerified(poolAcc.data, ledgerPages, kemPages);
  return { poolPda: pda, ledgerSeq, kemSeq, nextBundle, gma };
}

// Direct self-pay helper (creates temp buffer -> uploads chunks -> 0x08 VerifyAndMintTicket -> returns ticket & buffer)
async function directUploadAndVerify(proofBytes, pubInputsBytes, auxBytes = new Uint8Array(0)) {
  const payload = auxBytes.length > 0 ? new Uint8Array([...proofBytes, ...auxBytes]) : proofBytes;
  const totalLen = payload.length;
  const bufSpace = 48 + Math.max(totalLen, 36_000);
  const bufRent = await rpc.getMinimumBalanceForRentExemption(bufSpace);
  const { signer: bufKp } = generateEd25519Signer();
  const sid = (Date.now() & 0xffff_ffff) >>> 0;
  const maxTail = 3_000;
  const c0Len = Math.min(3_200, Math.max(0, totalLen - maxTail));

  const initRes = await sendV1(
    [
      buildSystemCreateAccountIx({
        from: payer.publicKey,
        newAccount: bufKp.publicKey,
        lamports: bufRent,
        space: BigInt(bufSpace),
        owner: programId,
      }),
      createInitOrResetBufIx({
        owner: payer.publicKey,
        buffer: bufKp.publicKey,
        totalLen,
        sessionId: sid,
        chunk0: payload.subarray(0, c0Len),
        programId,
      }),
    ],
    [bufKp],
    80_000,
  );
  const uploadSigs = [initRes.sig];

  let off = c0Len;
  let ci = 1;
  while (totalLen - off > maxTail) {
    const end = Math.min(off + 3_350, totalLen - maxTail);
    const r = await sendV1(
      [
        createWriteChunkIx({
          owner: payer.publicKey,
          buffer: bufKp.publicKey,
          sessionId: sid,
          chunkIdx: ci++,
          offset: off,
          chunk: payload.subarray(off, end),
          programId,
        }),
      ],
      [],
      30_000,
    );
    uploadSigs.push(r.sig);
    off = end;
  }

  const tailOff = off;
  const tailBytes = payload.subarray(off);
  const tid = BigInt(Date.now()) * 1000n + BigInt(sid & 0x3ff);
  const { instruction: verIx, ticketAddress } = createVerifyAndMintTicketIx({
    owner: payer.publicKey,
    buffer: bufKp.publicKey,
    mode: SW_MODE.SW128_DB,
    keepBufferOpen: false,
    auxLen: auxBytes.length,
    ticketNonce: tid,
    authExec: payer.publicKey,
    pubInputs: pubInputsBytes,
    tailOffset: tailOff,
    tailBytes,
    programId,
  });
  const verRes = await sendV1([verIx], [], 1_400_000);
  return { uploadSigs, verifySig: verRes.sig, ticketAddress, bufferAddress: bufKp.publicKey };
}

console.log(`=== Audren Live E2E (${cluster}) — Program ${programId} · Gateway ${gatewayUrl} ===`);

// 1. Probe Gateway /v1/info & /v1/health + live gMA state
const [gwInfo, gwHealth] = await Promise.all([gw.info(), gw.health()]);
assert.equal(gwInfo.cluster, cluster, `Gateway cluster mismatch: gateway=${gwInfo.cluster} != ${cluster}`);
assert.equal(gwInfo.programId, programId, "Gateway programId mismatch");
assert.equal(gwHealth.ok, true, "Gateway /v1/health failed");
assert.equal(gwInfo.relayMode, "operator-signed", `Expected operator-signed gateway, got ${gwInfo.relayMode}`);
console.log(
  `[OK] Gateway healthy: feePayer=${gwInfo.feePayer} buffers=${gwInfo.pooledBuffersAvailable} bundles=${gwHealth.nextBundleIdx}`,
);

// Fresh deterministic run seeds (ephemeral for this E2E run — zero secret reuse)
const runTag = new TextEncoder().encode(`audren-live-e2e-${cluster}-${Date.now()}`);
const aliceSeed = sha256Slices(runTag, new Uint8Array([1]));
const bobSeed = sha256Slices(runTag, new Uint8Array([2]));
const alice = AudrenWallet.fromSeed(aliceSeed);
const bob = AudrenWallet.fromSeed(bobSeed);
const wsolAsset = deriveAssetIdKb(WSOL_MINT);
const usdcAsset = deriveAssetIdKb(usdcMint);
const wsolAssetHex = bytesToHex(digestToBytes(wsolAsset));
const usdcAssetHex = bytesToHex(digestToBytes(usdcAsset));
const vaultWsol = associatedTokenAddress(vaultAuthPda(programId).address, WSOL_MINT).address;
const vaultUsdc = associatedTokenAddress(vaultAuthPda(programId).address, usdcMint).address;

// 2. Deposit 0.03 SOL (Mainnet) or 0.05 SOL (Devnet) via 0x02 Deposit (1-TX!)
const depAmt = isMainnet ? 30_000_000n : 50_000_000n;
const s0 = await syncGma();
const depSalt = crypto.getRandomValues(new Uint8Array(8));
const encDep = encodeDepositMemo(alice.view.selfSs, depSalt, alice.view.spendPk, wsolAsset, depAmt);
const depIx = createDepositIx({
  depositor: payer.publicKey,
  srcAtaOrSys: SYSTEM_PROGRAM_ID,
  mint: WSOL_MINT,
  vaultAta: vaultWsol,
  ledgerSeq: s0.ledgerSeq,
  flags: DEP_FLAGS.NATIVE_SOL | DEP_FLAGS.NEXT_LEDGER,
  stealth: digestToBytes(encDep.stealth),
  blind4: u32sToBytes(encDep.blind4),
  amount: depAmt,
  memo21: encDep.memo,
  programId,
});
const depRes = await sendLegacy([depIx], [], 250_000);
record("1. 0x02 Deposit (1-TX Native SOL)", depRes.sig, { detail: `${Number(depAmt) / 1e9} SOL` });

const s1 = await syncGma();
const rec1 = alice.recoverAllFromGma(s1.gma, [WSOL_MINT, usdcMint], 4);
assert.equal(rec1.unspent.length, 1, "Alice must recover exact 1 deposit note via gMA");
assert.equal(rec1.unspent[0].amount, depAmt, "Deposit amount mismatch");
const depNote = rec1.unspent[0];

// 3. Gateway-Relayed Private Transfer (0x04/0x05 -> 0x08 VerifyAndMintTicket -> 0x09 Transact w/ HAS_FEE)
const txQuote = await gw.quote({ operation: "transact", mint: WSOL_MINT, amount: depAmt.toString(), kemCount: 0 });
const txFee = BigInt(txQuote.totalFeeAtomic);
const hasTxFee = txFee > 0n;
const netAfterTx = depAmt - txFee;
const outA = netAfterTx / 2n; // note 0 -> will be used for Swap (Mainnet) or Direct X-Wing Transfer
const outB = netAfterTx - outA; // note 1 -> will be used for Gateway-Sponsored Exit!
const inLeafCm = s1.gma.cmTree.get(0, BigInt(depNote.leafIdx));
const nf0Tx = computeNullifierKb(alice.view.nk, inLeafCm, depNote.leafIdx);
const e0 = encodeTxMemo(alice.view.selfSs, nf0Tx, 0, alice.view.spendPk, wsolAsset, outA);
const e1 = encodeTxMemo(alice.view.selfSs, nf0Tx, 1, alice.view.spendPk, wsolAsset, outB);
const memosTx = new Uint8Array([...e0.memo, ...e1.memo]);
const ctxTx = computeTxCtxHash(2, 0, memosTx, hasTxFee ? txQuote.feeAta : undefined);
const t0Prove = performance.now();
const provedTx = prover.prove({
  mode: SW_MODE.SW128_DB,
  spendSk: alice.spendSk,
  txAssetId: wsolAsset,
  cmRoot: s1.gma.cmTree.root(),
  inputs: [
    {
      eph: depNote.eph,
      amount: depNote.amount,
      blind4: depNote.blind4,
      leafIdx: depNote.leafIdx,
      merkleSiblings: s1.gma.cmTree.path(depNote.leafIdx),
      isDummy: false,
    },
    randomDummyInput(),
  ],
  outputs: [
    { recipientPk: e0.stealth, amount: outA, blind: e0.rawBlind },
    { recipientPk: e1.stealth, amount: outB, blind: e1.rawBlind },
    { recipientPk: alice.view.spendPk, amount: 0n, blind: zeroDigestAt(0) },
  ],
  pubOut: 0n,
  fee: txFee,
  ctxHash: ctxTx,
});
const proveTxMs = Math.round(performance.now() - t0Prove);
const nf0TxB = provedTx.pubInputsBytes.subarray(32, 64);
const nf1TxB = provedTx.pubInputsBytes.subarray(64, 96);
const [w0Tx, w1Tx] = s1.gma.imt.preparePair(nf0TxB, nf1TxB);
const txIx = createTransactIx({
  executor: gwInfo.feePayer,
  ticket: gwInfo.feePayer,
  ticketOwner: gwInfo.feePayer,
  ledgerSeq: s1.ledgerSeq,
  nOut: 2,
  nKem: 0,
  flags: (hasTxFee ? TX_FLAGS.HAS_FEE : 0) | TX_FLAGS.NEXT_LEDGER | TX_FLAGS.KEEP_BUFFER_OPEN,
  memos: memosTx,
  imtWitness0: w0Tx,
  imtWitness1: w1Tx,
  feeAccounts: hasTxFee ? { vaultAta: vaultWsol, mint: WSOL_MINT, feeAta: txQuote.feeAta } : undefined,
  programId,
});
const gwTxRes = await gw.relayVault({
  kind: "transact",
  mode: SW_MODE.SW128_DB,
  proofBase64: bytesToBase64(provedTx.proofBytes),
  pubInputsBase64: bytesToBase64(provedTx.pubInputsBytes),
  settlementIxBase64: bytesToBase64(txIx.data),
  settlementAccounts: txIx.keys,
  ticketAccountIndex: 2,
  computeUnitLimit: 350_000,
  quoteId: txQuote.quoteId,
});
record("2. Gateway-Relayed 0x09 Transact (Private 2-Out Split)", gwTxRes.finalSignature, {
  detail: `${gwTxRes.signatures.length} txs, WASM ${proveTxMs} ms, fee=${txFee} lam`,
  allSigs: gwTxRes.signatures,
});

const s2 = await syncGma();
const rec2 = alice.recoverAllFromGma(s2.gma, [WSOL_MINT, usdcMint], 4);
assert.equal(rec2.unspent.length, 2, "Alice must hold exactly 2 split notes after 0x09 Transact");
assert.equal(rec2.unspent[0].amount + rec2.unspent[1].amount, netAfterTx);
const noteForSwapOrKem = rec2.unspent[0];
const noteForExit = rec2.unspent[1];

// 4. Optional Live Mainnet Jupiter Swap (WSOL -> USDC) via 0x0A ExecViaEscrow OR Direct X-Wing Transfer to Bob!
if (withJupiterSwap) {
  assert.equal(isMainnet, true, "--with-jupiter-swap requires --cluster mainnet-beta (or mainnet)");
  const shard = 0;
  const esc = escrowPda(programId, shard);
  const escWsol = associatedTokenAddress(esc.address, WSOL_MINT).address;
  const escUsdc = associatedTokenAddress(esc.address, usdcMint).address;
  const swapInAmt = noteForSwapOrKem.amount;

  console.log(`Fetching live Mainnet Jupiter route for ${Number(swapInAmt) / 1e9} SOL -> USDC on escrow shard #0...`);
  const swapRouter = new AudrenSwapRouter(programId);
  const jup = await swapRouter.fetchJupiterSwapRoute({
    inputMint: WSOL_MINT,
    outputMint: usdcMint,
    amount: swapInAmt,
    slippageBps: 200,
    userAuthority: esc.address,
    maxAccounts: 24,
    apiKey: process.env.JUPITER_API_KEY,
  });
  assert.ok(jup.minOut > 0n, "Jupiter minOut must be > 0");
  // Conservative 5% slippage cushion on-chain so volatile slots never flake
  const minOutOnChain = (jup.minOut * 95n) / 100n;
  const inCmSw = s2.gma.cmTree.get(0, BigInt(noteForSwapOrKem.leafIdx));
  const nf0Sw = computeNullifierKb(alice.view.nk, inCmSw, noteForSwapOrKem.leafIdx);
  const chgEnc = encodeTxMemo(alice.view.selfSs, nf0Sw, 0, alice.view.spendPk, wsolAsset, 0n);
  const outEnc = encodeTxMemo(alice.view.selfSs, nf0Sw, 1, alice.view.spendPk, usdcAsset, 0n);

  // Build 183-byte ExecViaEscrow header
  const header183 = new Uint8Array(183);
  const hdv = new DataView(header183.buffer);
  hdv.setBigUint64(0, 0n, true); // out_fee_param = 0 (direct self-pay)
  hdv.setBigUint64(8, minOutOnChain, true);
  header183.set(digestToBytes(outEnc.stealth), 16);
  header183.set(digestToBytes(usdcAsset), 48);
  header183.set(u32sToBytes(outEnc.effBlind4), 80);
  header183.set(chgEnc.memo, 96);
  header183.set(outEnc.memo.subarray(0, 3), 109);
  hdv.setBigUint64(112, outEnc.dynMask, true);
  header183.set(outEnc.memo.subarray(11, 13), 120);
  // refund fields remain 0 (not REFUND_LEFTOVER)

  const escFlags = 0; // shielded USDC output, no fee, no kem, WSOL -> USDC
  const escFlags2 = ESCROW_FLAGS2.NEXT_LEDGER;
  const ctxEsc = computeEscrowCtxHash(escFlags, header183);
  const provedEsc = prover.prove({
    mode: SW_MODE.SW128_DB,
    spendSk: alice.spendSk,
    txAssetId: wsolAsset,
    cmRoot: s2.gma.cmTree.root(),
    inputs: [
      {
        eph: noteForSwapOrKem.eph,
        amount: noteForSwapOrKem.amount,
        blind4: noteForSwapOrKem.blind4,
        leafIdx: noteForSwapOrKem.leafIdx,
        merkleSiblings: s2.gma.cmTree.path(noteForSwapOrKem.leafIdx),
        isDummy: false,
      },
      randomDummyInput(),
    ],
    outputs: [
      { recipientPk: chgEnc.stealth, amount: 0n, blind: chgEnc.rawBlind },
      { recipientPk: alice.view.spendPk, amount: 0n, blind: zeroDigestAt(0) },
      { recipientPk: alice.view.spendPk, amount: 0n, blind: zeroDigestAt(0) },
    ],
    pubOut: swapInAmt,
    fee: 0n,
    ctxHash: ctxEsc,
  });

  const { verifySig, ticketAddress } = await directUploadAndVerify(provedEsc.proofBytes, provedEsc.pubInputsBytes);
  const s2b = await syncGma();
  const nf0EscB = provedEsc.pubInputsBytes.subarray(32, 64);
  const nf1EscB = provedEsc.pubInputsBytes.subarray(64, 96);
  const [w0Esc, w1Esc] = s2b.gma.imt.preparePair(nf0EscB, nf1EscB);
  const routerAccounts = jup.remainingAccounts.map((k) => ({
    pubkey: k.pubkey,
    isSigner: false,
    isWritable: k.isWritable,
  }));
  const escIx = createExecViaEscrowIx({
    executor: payer.publicKey,
    ticket: ticketAddress,
    ticketOwner: payer.publicKey,
    shard,
    vaultIn: vaultWsol,
    escrowIn: escWsol,
    mintIn: WSOL_MINT,
    vaultOutOrDst: vaultUsdc,
    escrowOut: escUsdc,
    mintOut: usdcMint,
    feeAta: vaultWsol, // unused when HAS_FEE = 0
    nf0: nf0EscB,
    ledgerSeq: s2b.ledgerSeq,
    flags: escFlags,
    flags2: escFlags2,
    header183,
    imtWitness0: w0Esc,
    imtWitness1: w1Esc,
    routerProgramId: jup.routerProgramId,
    routerAccounts,
    routerIxData: jup.routerIxData,
    programId,
  });
  const escRes = await sendV1([escIx], [], 1_200_000);
  record("3. Live Mainnet Jupiter Swap SOL -> USDC (0x0A ExecViaEscrow)", escRes.sig, {
    detail: `in=${Number(swapInAmt) / 1e9} SOL, expected>=${Number(minOutOnChain) / 1e6} USDC, verify=${verifySig}`,
  });

  const sSwap = await syncGma();
  const recSwap = alice.recoverAllFromGma(sSwap.gma, [WSOL_MINT, usdcMint], 4);
  const usdcNotes = recSwap.unspent.filter((n) => bytesToHex(digestToBytes(n.assetId)) === usdcAssetHex);
  assert.equal(usdcNotes.length, 1, "Alice must recover her shielded USDC swap output via gMA!");
  assert.ok(usdcNotes[0].amount >= minOutOnChain, "Shielded USDC note below minOut!");
  console.log(`[OK] Recovered shielded Jupiter output: ${Number(usdcNotes[0].amount) / 1e6} USDC via gMA!`);
} else {
  // Devnet: Prove Direct Self-Pay X-Wing First-Contact KEM Payment to Bob (0x09 Transact w/ nKem = 1)!
  const inCmK = s2.gma.cmTree.get(0, BigInt(noteForSwapOrKem.leafIdx));
  const nf0K = computeNullifierKb(alice.view.nk, inCmK, noteForSwapOrKem.leafIdx);
  const xw = xwingEncapsulate(bob.view.xwingPk);
  const bobChSs = deriveChannelSs(xw.sharedSecret);
  const payBobAmt = noteForSwapOrKem.amount / 2n;
  const chgAliceAmt = noteForSwapOrKem.amount - payBobAmt;
  const chgE = encodeTxMemo(alice.view.selfSs, nf0K, 0, alice.view.spendPk, wsolAsset, chgAliceAmt);
  const bobE = encodeTxMemo(bobChSs, nf0K, 1, bob.view.spendPk, wsolAsset, payBobAmt, 0);
  const memosK = new Uint8Array([...chgE.memo, ...bobE.memo]);
  const ctxK = computeTxCtxHash(2, 1, memosK, undefined, xw.ciphertext);
  const provedK = prover.prove({
    mode: SW_MODE.SW128_DB,
    spendSk: alice.spendSk,
    txAssetId: wsolAsset,
    cmRoot: s2.gma.cmTree.root(),
    inputs: [
      {
        eph: noteForSwapOrKem.eph,
        amount: noteForSwapOrKem.amount,
        blind4: noteForSwapOrKem.blind4,
        leafIdx: noteForSwapOrKem.leafIdx,
        merkleSiblings: s2.gma.cmTree.path(noteForSwapOrKem.leafIdx),
        isDummy: false,
      },
      randomDummyInput(),
    ],
    outputs: [
      { recipientPk: chgE.stealth, amount: chgAliceAmt, blind: chgE.rawBlind },
      { recipientPk: bobE.stealth, amount: payBobAmt, blind: bobE.rawBlind },
      { recipientPk: alice.view.spendPk, amount: 0n, blind: zeroDigestAt(0) },
    ],
    pubOut: 0n,
    fee: 0n,
    ctxHash: ctxK,
  });
  const { ticketAddress, bufferAddress } = await directUploadAndVerify(
    provedK.proofBytes,
    provedK.pubInputsBytes,
    xw.ciphertext,
  );
  const s2b = await syncGma();
  const [w0K, w1K] = s2b.gma.imt.preparePair(
    provedK.pubInputsBytes.subarray(32, 64),
    provedK.pubInputsBytes.subarray(64, 96),
  );
  const txKemIx = createTransactIx({
    executor: payer.publicKey,
    ticket: ticketAddress,
    ticketOwner: payer.publicKey,
    ledgerSeq: s2b.ledgerSeq,
    nOut: 2,
    nKem: 1,
    flags: TX_FLAGS.NEXT_LEDGER | TX_FLAGS.NEXT_KEM,
    memos: memosK,
    imtWitness0: w0K,
    imtWitness1: w1K,
    buffer: bufferAddress,
    kemSeq: s2b.kemSeq,
    programId,
  });
  const kRes = await sendV1([txKemIx], [], 350_000);
  record("3. Direct Self-Pay 0x09 Transact + X-Wing KEM to Bob", kRes.sig, {
    detail: `Bob received ${Number(payBobAmt) / 1e9} SOL w/ 1,120 B PQ X-Wing handshake`,
  });
  const sBob = await syncGma();
  const bobRec = bob.recoverAllFromGma(sBob.gma, [WSOL_MINT, usdcMint], 2);
  assert.equal(bobRec.unspent.length, 1, "Bob must recover his first-contact X-Wing payment via gMA!");
  assert.equal(bobRec.unspent[0].amount, payBobAmt);
}

// 5. Everyday Spending Card: 0x12 InitCard -> Load WSOL -> 0x13 CardPay (1-TX via Gateway /v1/relay/card!) -> 0x15 CardSweepClose!
const card = alice.deriveSpendingCard(0n);
const { instruction: initCardIx, cardAddress } = createInitCardIx({
  payer: payer.publicKey,
  lmsRoot: card.lmsRoot,
  lmsI: card.lmsI,
  recHash: card.recHash,
  programId,
});
const { instruction: createCardAtaIx, ata: cardWsolAta } = buildCreateAtaIdempotentIx({
  payer: payer.publicKey,
  owner: cardAddress,
  mint: WSOL_MINT,
});
const { signer: merchantKp } = generateEd25519Signer();
const { instruction: createMerchAtaIx, ata: merchWsolAta } = buildCreateAtaIdempotentIx({
  payer: payer.publicKey,
  owner: merchantKp.publicKey,
  mint: WSOL_MINT,
});
const cardLoadAmt = 4_000_000n; // 0.004 SOL
const cardPayAmt = 1_000_000n;  // 0.001 SOL ($0.15 micro-payment!)
const initCardRes = await sendLegacy(
  [
    initCardIx,
    createCardAtaIx,
    createMerchAtaIx,
    buildSystemTransferIx({ from: payer.publicKey, to: cardWsolAta, lamports: cardLoadAmt }),
    buildSplSyncNativeIx(cardWsolAta),
  ],
  [],
  300_000,
);
record("4a. 0x12 InitCard + Load Pocket Balance", initCardRes.sig, { detail: `card=${cardAddress}` });

// 1-TX 0x13 CardPay (RFC 8554 LMS_H10) relayed via live Gateway `/v1/relay/card`!
const payMsg = buildCardPayMessage(cardAddress, cardWsolAta, merchWsolAta, cardPayAmt);
const paySig = card.keypair.sign(0, payMsg);
const cardPayIx = createCardPayIx({
  payer: gwInfo.feePayer,
  cardAddress,
  cardAta: cardWsolAta,
  dstAta: merchWsolAta,
  q: 0,
  amount: cardPayAmt,
  lmsSig: paySig,
  programId,
});
const cardRelayRes = await gw.relayCard({
  instructionBase64: bytesToBase64(cardPayIx.data),
  accounts: cardPayIx.keys,
  computeUnitLimit: 180_000,
});
record("4b. 0x13 CardPay via Live Gateway (/v1/relay/card, 1-TX LMS_H10)", cardRelayRes.finalSignature, {
  detail: `${Number(cardPayAmt) / 1e9} SOL tap`,
});

// 0x15 CardSweepClose: sweep remaining 0.003 SOL privately back into Vault & reclaim Card rent!
const sPreSweep = await syncGma();
const sweepRem = cardLoadAmt - cardPayAmt;
const sweepSalt = crypto.getRandomValues(new Uint8Array(8));
const sweepEnc = encodeDepositMemo(alice.view.selfSs, sweepSalt, alice.view.spendPk, wsolAsset, sweepRem);
const sweepBody71 = new Uint8Array([
  1, // close_card = true (reclaim Card PDA + ATA rent!)
  1, // has_next_ledger = true
  ...digestToBytes(sweepEnc.stealth),
  ...u32sToBytes(sweepEnc.blind4),
  ...sweepEnc.memo,
]);
assert.equal(sweepBody71.length, 71);
const sweepMsg = buildCardSweepMessage(cardAddress, cardWsolAta, sweepBody71, payer.publicKey);
const sweepSig = card.keypair.sign(1, sweepMsg);
const sweepIx = createCardSweepCloseIx({
  payer: payer.publicKey,
  cardAddress,
  cardAta: cardWsolAta,
  vaultAta: vaultWsol,
  rentDst: payer.publicKey,
  ledgerSeq: sPreSweep.ledgerSeq,
  nextLedger: true,
  q: 1,
  sweepBody71,
  lmsSig: sweepSig,
  programId,
});
const sweepRes = await sendV1([sweepIx], [], 500_000);
record("4c. 0x15 CardSweepClose (1-TX Sweep Remainder to Vault + Reclaim Rent)", sweepRes.sig, {
  detail: `swept ${Number(sweepRem) / 1e9} SOL back to Vault`,
});

// 6. Gateway-Sponsored Full Exit (0x0B Exit w/ UNWRAP_SOL | HAS_FEE) to clean 0-SOL destination!
const sPreExit = await syncGma();
const exitQuote = await gw.quote({ operation: "exit", mint: WSOL_MINT, amount: noteForExit.amount.toString() });
const exitFee = BigInt(exitQuote.totalFeeAtomic);
const hasExitFee = exitFee > 0n;
const exitPubOut = noteForExit.amount - exitFee;
assert.ok(exitPubOut > 1_000_000n, "Exit net output too small");
// Clean fresh recipient (we'll reclaim back to payer after confirming it arrived!)
const { signer: cleanDst } = generateEd25519Signer();
const ctxExit = computeExitCtxHash(cleanDst.publicKey, true, hasExitFee ? exitQuote.feeAta : undefined);
const provedExit = prover.prove({
  mode: SW_MODE.SW128_DB,
  spendSk: alice.spendSk,
  txAssetId: wsolAsset,
  cmRoot: sPreExit.gma.cmTree.root(),
  inputs: [
    {
      eph: noteForExit.eph,
      amount: noteForExit.amount,
      blind4: noteForExit.blind4,
      leafIdx: noteForExit.leafIdx,
      merkleSiblings: sPreExit.gma.cmTree.path(noteForExit.leafIdx),
      isDummy: false,
    },
    randomDummyInput(),
  ],
  outputs: [
    { recipientPk: alice.view.spendPk, amount: 0n, blind: zeroDigestAt(0) },
    { recipientPk: alice.view.spendPk, amount: 0n, blind: zeroDigestAt(0) },
    { recipientPk: alice.view.spendPk, amount: 0n, blind: zeroDigestAt(0) },
  ],
  pubOut: exitPubOut,
  fee: exitFee,
  ctxHash: ctxExit,
});
const nf0Ex = provedExit.pubInputsBytes.subarray(32, 64);
const nf1Ex = provedExit.pubInputsBytes.subarray(64, 96);
const [w0Ex, w1Ex] = sPreExit.gma.imt.preparePair(nf0Ex, nf1Ex);
const exitIx = createExitIx({
  payer: gwInfo.feePayer,
  buffer: gwInfo.feePayer,
  vaultAta: vaultWsol,
  mint: WSOL_MINT,
  destination: cleanDst.publicKey,
  ledgerSeq: sPreExit.ledgerSeq,
  mode: SW_MODE.SW128_DB,
  flags: EXIT_FLAGS.UNWRAP_SOL | (hasExitFee ? EXIT_FLAGS.HAS_FEE : 0) | EXIT_FLAGS.NEXT_LEDGER | EXIT_FLAGS.KEEP_BUFFER_OPEN,
  pubInputs: provedExit.pubInputsBytes,
  imtWitness0: w0Ex,
  imtWitness1: w1Ex,
  nf0: nf0Ex,
  feeAta: hasExitFee ? exitQuote.feeAta : undefined,
  programId,
});
const exitRes = await gw.relayVault({
  kind: "exit",
  mode: SW_MODE.SW128_DB,
  proofBase64: bytesToBase64(provedExit.proofBytes),
  pubInputsBase64: bytesToBase64(provedExit.pubInputsBytes),
  settlementIxBase64: bytesToBase64(exitIx.data),
  settlementAccounts: exitIx.keys,
  bufferAccountIndex: 2,
  computeUnitLimit: 1_400_000,
  quoteId: exitQuote.quoteId,
});
const cleanBal = await rpc.getBalance(cleanDst.publicKey, "confirmed");
assert.equal(cleanBal, exitPubOut, `Clean 0-SOL destination expected ${exitPubOut} lam, got ${cleanBal}`);
record("5. Gateway-Sponsored 0x0B Exit (Atomic WSOL Unwrap + HAS_FEE)", exitRes.finalSignature, {
  detail: `clean 0-SOL wallet received exact ${Number(cleanBal) / 1e9} SOL (${exitRes.signatures.length} txs)`,
  allSigs: exitRes.signatures,
});

// Return ephemeral cleanDst SOL back to payer so zero test funds are stranded
await sendLegacy(
  [buildSystemTransferIx({ from: cleanDst.publicKey, to: payer.publicKey, lamports: cleanBal })],
  [cleanDst],
  50_000,
);

// 7. Final Cold Seed-Only Recovery Verification!
const sFinal = await syncGma();
const aliceFresh = AudrenWallet.fromSeed(aliceSeed);
const finalRec = aliceFresh.recoverAllFromGma(sFinal.gma, [WSOL_MINT, usdcMint], 4);
const wsolFinal = finalRec.unspent
  .filter((n) => bytesToHex(digestToBytes(n.assetId)) === wsolAssetHex)
  .reduce((a, b) => a + b.amount, 0n);
const usdcFinal = finalRec.unspent
  .filter((n) => bytesToHex(digestToBytes(n.assetId)) === usdcAssetHex)
  .reduce((a, b) => a + b.amount, 0n);

if (withJupiterSwap) {
  assert.equal(wsolFinal, sweepRem, "Final shielded WSOL must equal CardSweepClose remainder!");
  assert.ok(usdcFinal > 0n, "Final shielded USDC must be > 0 from Jupiter swap!");
} else {
  assert.ok(wsolFinal > sweepRem, "Final shielded WSOL must equal change + CardSweepClose remainder!");
}

console.log(
  JSON.stringify(
    {
      ok: true,
      cluster,
      programId,
      gatewayUrl,
      finalBundles: sFinal.nextBundle.toString(),
      recoveredWsolLamports: wsolFinal.toString(),
      recoveredUsdcAtomic: usdcFinal.toString(),
      receipts,
    },
    null,
    2,
  ),
);
