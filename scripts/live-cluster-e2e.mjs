#!/usr/bin/env node
/**
 * Audren live test on a real cluster (devnet or mainnet), with real transactions, the real prover WASM and, with
 * `--gateway-url`, a real gateway:
 *   1. Pool and gateway are ready
 *   2. 0x06: a Solana address gets signed receiving keys, and other keys are refused (devnet, or `--with-directory`: the entry's
 *      rent is never paid back)
 *   3. 0x03 deposit, found again from the seed; 0x16 checkpoint
 *   4. 0x04 first payment to Bob (X-Wing mail); the seed alone finds the contact channel again; Bob's viewing keys see it, and
 *      his `audfvk1…` proves itself
 *   5. 0x04 second payment on that channel, with an expiry slot
 *   6. 0x13 / 0x14: Bob merges both notes and withdraws
 *   7. Two spends into one nullifier shard with witnesses from the same moment, then 0x17
 *   8. Spending Card: 0x0C, tap 0x0F, reclaim 0x11
 *   9. 0x0D opens a swap whose route does not exist, 0x0E mode 2 cancels it at once
 *  10. `--with-jupiter-swap` (mainnet): 0x0D + 0x0E swap USDC to WSOL (`--only-jupiter-swap` runs this step alone)
 *  11. A holdings proof holds before the spend and is refused after it; a disclosure bundle verifies
 *  12. Everything this run still holds goes back to the payer, also when a step failed: open swaps, notes, the Card, SOL of the
 *      made-up people, and the rent of proof accounts left open
 *
 * `--open-shards`, once for a new pool, is not a test: it opens every `ImtShard` nobody has used yet by paying itself, so
 * that nobody's payment has to carry the rent of one (0.00824 SOL each, 0.53 SOL for all 64).
 *
 * All keys of a run are derived from the payer's key and a run id. The command that does step 12 alone for that run is
 * printed first.
 *
 * Credentials only through the environment: DEVNET_RPC_URL / MAINNET_RPC_URL, AUDREN_KEYPAIR_PATH, JUPITER_API_KEY (optional).
 */

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import {
  ASSET_KIND,
  AudrenGatewayClient,
  AudrenLedgerState,
  AudrenSwapRouter,
  AudrenWallet,
  CARD_FLAGS,
  CH_DIR_INIT_TO_RESP,
  CLUSTER_ID_DEVNET,
  CLUSTER_ID_MAINNET,
  DEFAULT_PROGRAM_ID,
  MAGIC,
  NATIVE_SOL_ASSET,
  PERMISSION_MAX_SLOTS_PER_SEC,
  PermissionProofVerifier,
  SPEND_FLAGS,
  SPL_TOKEN_PROGRAM_ID,
  STEALTH_DIR_SIZE,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  SolanaRpcClient,
  TKT_FLAGS,
  USDC_MINT,
  USDC_MINT_DEVNET,
  WSOL_MINT,
  WalletPermissionController,
  assetVaultPda,
  associatedTokenAddress,
  buildCreateAtaIdempotentIx,
  buildFoldInstructions,
  buildSystemTransferIx,
  bytesToBase64,
  bytesToHex,
  computeForestSnapshotHash,
  computePermissionChallenge,
  computeSpendCtx,
  computeTicketOpenCtx,
  createEd25519Signer,
  createPaymentReceipt,
  createSelectiveDisclosureBundle,
  createSenderBearerClaimLink,
  decodeInvRefUtf8,
  deriveAssetId,
  deriveDefiEphemeralRandom,
  deriveNativeSolAssetId,
  digestEqual,
  digestToBytes,
  directoryText,
  discoverOpenDefiEscrows,
  encodeDefiRecBundle,
  escrowAuthPda,
  hashNullifier,
  hashRouterSpec,
  imtShardOf,
  ixCardPay,
  ixCardReclaim,
  ixCloseProofBuf,
  ixCloseProofState,
  ixDepositMasp,
  ixFinishResumableSpend,
  ixInitSpendingCard,
  ixOpenDefiEscrow,
  ixPinCheckpoint,
  ixRegisterStealthDir,
  ixSettleDefiEscrow,
  ixSpendMasp,
  ixStartResumableSpend,
  ixWriteProofChunk,
  lookupReceivingKeys,
  maspPoolPda,
  normalizeRouterAccountsForHash,
  proofBufPda,
  proofStatePda,
  proveFvk,
  readAssetVaults,
  recoverOutgoingContactChannel,
  scanLedgerWithFvk,
  scanLedgerWithIvk,
  scanSenderBearerLinks,
  sealSelfBackupRandom,
  sendFirstContact,
  sha256Slices,
  utf8,
  verifyFvk,
  verifyMode3ThresholdProof,
  verifySelectiveDisclosureBundle,
} from "../packages/sdk/dist/index.js";
import { AudrenWasmProver } from "../packages/sdk/dist/prover-entry.js";

const PROOF_CHUNK_BYTES = 900; // Small enough for a 1,232 B transaction.
const BIG_HEAP = 262_144;

const hasFlag = (flag) => process.argv.includes(flag);
function argVal(flag, fallback = undefined) {
  const i = process.argv.indexOf(flag);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : fallback;
}
const loadKeypair = (path) => createEd25519Signer(new Uint8Array(JSON.parse(fs.readFileSync(path, "utf8"))));

const rawCluster = argVal("--cluster", "devnet").trim().toLowerCase();
if (!["mainnet", "mainnet-beta", "devnet"].includes(rawCluster)) {
  console.error(`ERROR: Unsupported --cluster "${rawCluster}". Expected "mainnet" or "devnet".`);
  process.exit(1);
}
const isMainnet = rawCluster !== "devnet";
const cluster = isMainnet ? "mainnet-beta" : "devnet";
const epoch = Number(argVal("--epoch", "0"));
const programId = process.env.AUDREN_PROGRAM_ID || DEFAULT_PROGRAM_ID;
const rpcUrl = isMainnet ? process.env.MAINNET_RPC_URL : process.env.DEVNET_RPC_URL;
const payerPath = process.env.AUDREN_KEYPAIR_PATH;
const gatewayUrl = argVal("--gateway-url", "");
const onlyJupiterSwap = hasFlag("--only-jupiter-swap");
const openShardsOnly = hasFlag("--open-shards");
const withJupiterSwap = onlyJupiterSwap || hasFlag("--with-jupiter-swap");
const withDirectory = !isMainnet || hasFlag("--with-directory");
const returnFundsOnly = hasFlag("--return-funds");
const runId = returnFundsOnly ? argVal("--return-funds") : crypto.randomBytes(8).toString("hex");

if (!/^[0-9a-f]{16}$/.test(runId ?? "")) {
  console.error("ERROR: --return-funds takes the 16-digit run id an earlier run printed.");
  process.exit(1);
}
if (!rpcUrl || !payerPath) {
  console.error("ERROR: Set DEVNET_RPC_URL / MAINNET_RPC_URL and AUDREN_KEYPAIR_PATH.");
  process.exit(1);
}
if (withJupiterSwap && !isMainnet) {
  console.error("ERROR: The Jupiter swap needs --cluster mainnet.");
  process.exit(1);
}

const rpc = new SolanaRpcClient(rpcUrl);
assert.equal(
  await rpc.call("getGenesisHash", []),
  isMainnet ? CLUSTER_ID_MAINNET : CLUSTER_ID_DEVNET,
  `The RPC endpoint does not serve ${cluster}`,
);
const payer = loadKeypair(payerPath);
const cuPrice = isMainnet ? 15_000 : 1_000;
const prover = await AudrenWasmProver.fromBytes(
  new Uint8Array(fs.readFileSync(new URL("../packages/sdk/wasm/audren_prover.wasm", import.meta.url))),
);

// Only the payer can sign this message, so only the payer can derive a run's seeds from its id.
const runSeed = (who) => sha256Slices(payer.sign(utf8(`audren live e2e | ${cluster} | ${runId} | ${who}`)));
const u64Of = (who) => new DataView(runSeed(who).buffer).getBigUint64(0, true);
const alice = AudrenWallet.fromSeed(runSeed("alice"));
const bob = AudrenWallet.fromSeed(runSeed("bob"));
const merchant = createEd25519Signer(runSeed("merchant"));
const bobSolana = createEd25519Signer(runSeed("bob's Solana wallet"));

const sol = { ...NATIVE_SOL_ASSET, id: deriveNativeSolAssetId() };
const token = (mint, decimals) => ({ mint, decimals, id: deriveAssetId(mint, decimals) });
const usdc = token(isMainnet ? USDC_MINT : USDC_MINT_DEVNET, 6);
const wsol = token(WSOL_MINT, 9);
const vaultOf = (asset) => assetVaultPda(programId, epoch, asset.id).address;
const payerAta = (asset) => associatedTokenAddress(payer.publicKey, asset.mint).address;
const nullifierHex = (note) => bytesToHex(note.nullifierBytes);
const inSol = (lamports) => `${Number(lamports) / 1e9} SOL`;

const report = { cluster, epoch, programId, payer: payer.publicKey, runId, gatewayUrl: gatewayUrl || null, steps: [] };
function record(step, sig, detail) {
  report.steps.push({ step, sig, ...(detail ? { detail } : {}) });
  console.log(`[PASS] ${step}: ${sig}${detail ? ` (${detail})` : ""}`);
}

// ---------------------------------------------------------------------------
// Sending and reading
// ---------------------------------------------------------------------------
async function send(instructions, computeUnitLimit = 200_000, feePayer = payer) {
  const { signature } = await rpc.sendAndConfirmV1({
    feePayer,
    instructions,
    config: {
      computeUnitLimit,
      priorityFeeLamports: BigInt(Math.max(1_000, Math.ceil((cuPrice * computeUnitLimit) / 1_000_000))),
      ...(computeUnitLimit >= 1_000_000 ? { heapSize: BIG_HEAP } : {}),
    },
    commitment: "confirmed",
    timeoutMs: 90_000,
  });
  return signature;
}

/** Nonces of a run's proof accounts, so that accounts a failed step left open can be found again and closed. */
const PROOF_NONCES = Array.from({ length: 32 }, (_, i) => u64Of(`proof ${i}`));
let proofsUploaded = 0;

async function uploadProof(proofBytes) {
  // A settlement closes its buffer, so a long run can use the nonces again.
  const nonce = PROOF_NONCES[proofsUploaded++ % PROOF_NONCES.length];
  const write = (offset) => {
    const chunk = proofBytes.subarray(offset, offset + PROOF_CHUNK_BYTES);
    return send([ixWriteProofChunk({ programId, authority: payer.publicKey, nonce, offset, totalLen: proofBytes.length, chunk })], 120_000);
  };
  // The program opens the buffer 10,240 bytes at a time. Once it has its full size, chunks can land in any order.
  const offsets = Array.from({ length: Math.ceil(proofBytes.length / PROOF_CHUNK_BYTES) }, (_, i) => i * PROOF_CHUNK_BYTES);
  for (const offset of offsets.splice(0, 1 + Math.floor(proofBytes.length / 10_000))) await write(offset);
  await Promise.all(offsets.map(write));
  return { nonce, address: proofBufPda(programId, payer.publicKey, nonce).address };
}

/** The ledger once it has at least this many notes and spends, and `ready` says it shows what the caller waits for. */
async function syncLedger(minNextSeq = 0, minNfCount = 0, ready = () => true) {
  for (let attempt = 0; ; attempt++) {
    const l = await AudrenLedgerState.syncFromRpc(rpc, { programId, epoch, commitment: "confirmed" });
    if (l.pool.nextSeq >= minNextSeq && l.pool.nfCount >= minNfCount && ready(l)) return l;
    assert.ok(attempt < 30, "The RPC does not show the transactions of this run");
    await new Promise((r) => setTimeout(r, 750));
  }
}

// ---------------------------------------------------------------------------
// Building blocks
// ---------------------------------------------------------------------------
function depositIx({ wallet, asset, amount, invRef, seal, seq, ledger }) {
  const sb = seal ?? sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, amount, asset.id, invRef);
  const isSol = asset.mint === SYSTEM_PROGRAM_ID;
  const instruction = ixDepositMasp({
    programId,
    depositor: payer.publicKey,
    epoch,
    asset,
    ...(isSol ? {} : { tokenProg: SPL_TOKEN_PROGRAM_ID, userAta: payerAta(asset) }),
    grossAmount: amount,
    ownerPk: wallet.ownerPk,
    rho: sb.rho,
    leafPageId: seq >>> 8,
    sb55: { viewTag: sb.viewTag, backup55: sb.backup55, memoPageId: ledger.config.activeMemoPage },
  });
  return { instruction, cm: sb.cm };
}

/** The spend keys of a note: the output or refund of a swap belongs to a one-time key, which its note carries. */
const inputOf = (wallet, note, ledger) =>
  ledger.forest.witnessFor(note.ephemSpendSk ?? wallet.spendSk, note.ephemNk ?? wallet.nk, note.rho, note.amount, note.assetId, note.globalPos);

/** What the gateway charges to spend `notes`, or `null` when this run pays its own transactions. */
async function relayQuote(operation, notes, extra = {}) {
  if (!gw) return null;
  const quote = await gw.quote({
    operation,
    mint: SYSTEM_PROGRAM_ID,
    suiteId: notes.length === 2 ? SUITE_2IN_UNION : SUITE_1IN_UNION,
    newImtShards: ledger.imt.countNewShards(notes.map((n) => n.nullifierBytes)),
    ...extra,
  });
  return { quote, fee: BigInt(quote.totalFeeAtomic), payer: gwInfo.feePayer };
}

/**
 * The signature of the transaction that settled a relayed spend, confirmed through this script's own RPC. The others a
 * gateway lists are proof uploads, which confirm whether or not the spend does.
 */
async function relayedSignature(res) {
  assert.ok(res.finalSignature, `Gateway named no settling transaction (status ${res.status}, operation ${res.operationId ?? "without id"})`);
  await rpc.confirmTransaction(res.finalSignature, { commitment: "confirmed", timeoutMs: 90_000 });
  return res.finalSignature;
}

/**
 * `0x04` with one input: `change` back to the wallet, a payment to `payee`, and `withdraw` in public. `spentBefore` counts
 * spends that landed after `ledger` was read: the witness is then deliberately an old one.
 */
async function privateSpend({ wallet, note, asset, ledger, change, payee, withdraw, relay, validUntilSlot, spentBefore = 0 }) {
  const isSol = asset.mint === SYSTEM_PROGRAM_ID;
  const pubAmount = withdraw?.amount ?? 0n;
  const relayerFee = relay?.fee ?? 0n;
  const targetSeq = ledger.pool.nextSeq;
  const sb55 = change && { viewTag: change.viewTag, backup55: change.backup55 };
  const bobCh55 = payee?.memo55 && { viewTag: payee.viewTag, memo55: payee.memo55 };
  const shared = {
    programId,
    epoch,
    suiteId: SUITE_1IN_UNION,
    targetSeq,
    pubAmount,
    relayerFee,
    recipient: withdraw?.recipient,
    feeDest: relayerFee > 0n ? relay.quote.feeDest : undefined,
    sb55,
    bobCh55,
    bobXwing: payee?.mail1166,
    boundRelayer: relay?.payer,
    validUntilSlot,
  };
  const startedAt = Date.now();
  const { proofBytes } = prover.proveSpend({
    suiteId: SUITE_1IN_UNION,
    domainCtx: computeSpendCtx({
      ...shared,
      flags:
        (change ? SPEND_FLAGS.HAS_CHG | SPEND_FLAGS.HAS_SB55 : 0) |
        (payee ? SPEND_FLAGS.HAS_BOB : 0) |
        (bobCh55 ? SPEND_FLAGS.HAS_BOB_CH55 : 0) |
        (payee?.mail1166 ? SPEND_FLAGS.HAS_BOB_XWING : 0) |
        (relay ? SPEND_FLAGS.BOUND_RELAYER : 0),
      assetVault: pubAmount + relayerFee > 0n ? vaultOf(asset) : undefined,
    }),
    forestRoots: ledger.forest.forestRoots(),
    forestBasePos: ledger.forest.forestBasePos(),
    in1: inputOf(wallet, note, ledger),
    ...(change ? { hasChg: true, chgOwnerPk: wallet.ownerPk, chgRho: change.rho, chgAmount: change.amount } : {}),
    ...(payee ? { hasBob: true, bobOwnerPk: payee.ownerPk, bobRho: payee.rho, bobAmount: payee.amount } : {}),
    pubTotal: pubAmount + relayerFee,
    pubAsset: pubAmount + relayerFee > 0n ? asset.id : [0, 0],
  });
  const detail = `${proofBytes.length} B proof in ${Date.now() - startedAt} ms`;
  const settlementIx = (sender, proofBuf) =>
    ixSpendMasp({
      ...shared,
      payer: sender,
      liveNextSeq: targetSeq,
      liveNfCount: ledger.pool.nfCount + spentBefore,
      nf1: note.nullifierBytes,
      imtWit1: ledger.imt.buildWitness(note.nullifierBytes),
      cmChg: change?.cm,
      cmBob: payee?.cm,
      assetKind: isSol ? ASSET_KIND.NATIVE_SOL : ASSET_KIND.SPL_TOKEN,
      assetId: asset.id,
      ...(isSol ? {} : { mint: asset.mint, tokenProg: SPL_TOKEN_PROGRAM_ID }),
      memoPage1: ledger.config.activeMemoPage,
      ctPage: ledger.config.activeCtPage,
      proofBuf: { address: proofBuf, autoClose: true },
      proofInline: new Uint8Array(0),
    });
  if (!relay) {
    const { address } = await uploadProof(proofBytes);
    return { sig: await send([settlementIx(payer.publicKey, address)], 1_400_000), detail };
  }
  const ix = settlementIx(relay.payer, proofBufPda(programId, relay.payer, 0n).address);
  const relayed = await gw.relayVault({
    kind: "spend",
    suiteId: SUITE_1IN_UNION,
    quoteId: relay.quote.quoteId,
    proofBase64: bytesToBase64(proofBytes),
    settlementIxBase64: bytesToBase64(ix.data),
    settlementAccounts: ix.keys,
    computeUnitLimit: 1_400_000,
  });
  return { sig: await relayedSignature(relayed), detail };
}

/** Withdraws one note in full to the payer: native SOL to its wallet, a token to its associated token account. */
async function withdrawNote(wallet, note, ledger, spentBefore = 0) {
  const asset = [sol, usdc, wsol].find((a) => digestEqual(a.id, note.assetId));
  if (!asset) throw new Error("This script does not know the token of a note it owns");
  let recipient = payer.publicKey;
  if (asset !== sol) {
    recipient = payerAta(asset);
    await send([buildCreateAtaIdempotentIx({ payer: payer.publicKey, owner: payer.publicKey, mint: asset.mint }).instruction], 60_000);
  }
  const { sig } = await privateSpend({ wallet, note, asset, ledger, withdraw: { amount: note.amount, recipient }, spentBefore });
  return { sig, detail: `${note.amount} atomic units of ${asset === sol ? "native SOL" : asset.mint}` };
}

/** The run's one Spending Card, which can always be reclaimed to the payer. */
function runCard() {
  const card = alice.deriveSpendingCard({
    programId,
    cluster,
    cardNumber: u64Of("card number"),
    assetKind: ASSET_KIND.NATIVE_SOL,
    mintKey: SYSTEM_PROGRAM_ID,
    reclaimDest: payer.publicKey,
    inactivitySlots: 216_000n,
  });
  const reclaimIx = ixCardReclaim({
    programId,
    payer: payer.publicKey,
    cardPda: card.address,
    assetKind: ASSET_KIND.NATIVE_SOL,
    reclaimDest: payer.publicKey,
    coldSig: card.signReclaim(),
  });
  return { card, reclaim: () => send([reclaimIx], 120_000) };
}

/** `0x0D`: locks a whole note of Alice in an escrow that only this route can empty, or Alice's cancel key. */
async function openSwap({ note, src, dst, ledger, eph, minOut, expirySlot, route }) {
  const escrow = escrowAuthPda(programId, epoch, note.nullifierBytes, eph.escrowSalt).address;
  const escrowSrcAta = associatedTokenAddress(escrow, src.mint).address;
  const escrowDstAta = associatedTokenAddress(escrow, dst.mint).address;
  await send(
    [src, dst].map(({ mint }) => buildCreateAtaIdempotentIx({ payer: payer.publicKey, owner: escrow, mint }).instruction),
    200_000,
  );
  const shared = {
    programId,
    epoch,
    suiteId: SUITE_1IN_UNION,
    nRouter: route.accounts.length,
    targetSeq: ledger.pool.nextSeq,
    swapInAmount: note.amount,
    relayerFee: 0n,
    minOut,
    expirySlot,
    escrowSrcAta,
    escrowDstAta,
    recBundle: encodeDefiRecBundle(eph),
    routerProg: route.program,
    ...hashRouterSpec(route.data, route.accounts),
    escrowSalt: eph.escrowSalt,
    cancelHash: eph.cancelHash,
  };
  const { proofBytes } = prover.proveSpend({
    suiteId: SUITE_1IN_UNION,
    domainCtx: computeTicketOpenCtx({ ...shared, flags: TKT_FLAGS.REFUND_LEFTOVER, srcVault: vaultOf(src), dstVault: vaultOf(dst) }),
    forestRoots: ledger.forest.forestRoots(),
    forestBasePos: ledger.forest.forestBasePos(),
    in1: inputOf(alice, note, ledger),
    pubTotal: note.amount,
    pubAsset: src.id,
  });
  const { address } = await uploadProof(proofBytes);
  const openIx = ixOpenDefiEscrow({
    ...shared,
    payer: payer.publicKey,
    liveNextSeq: ledger.pool.nextSeq,
    liveNfCount: ledger.pool.nfCount,
    nf1: note.nullifierBytes,
    imtWit1: ledger.imt.buildWitness(note.nullifierBytes),
    refundLeftover: true,
    srcAssetId: src.id,
    srcMint: src.mint,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    dstAssetId: dst.id,
    proofBuf: { address, autoClose: true },
    proofInline: new Uint8Array(0),
  });
  return send([openIx], 1_400_000);
}

/** `0x0E` for one of Alice's open swaps: runs it when `route` is given, else cancels it with the key only her seed gives. */
async function endSwap(swap, ledger, route) {
  const { ticket, nf1 } = swap;
  const [src, dst] = [swap.srcVault, swap.dstVault].map((vault) => [usdc, wsol].find((a) => vaultOf(a) === vault));
  const cancelKey = route ? undefined : alice.ticketCancelKey(ticket);
  if (!route && !cancelKey) throw new Error("This swap is not Alice's");
  return send(
    [
      ixSettleDefiEscrow({
        programId,
        payer: payer.publicKey,
        epoch,
        nf1,
        escrowSalt: ticket.escrowSalt,
        srcAssetId: src.id,
        srcMint: src.mint,
        srcTokProg: SPL_TOKEN_PROGRAM_ID,
        escrowSrcAta: ticket.escrowSrcAta,
        escrowDstAta: ticket.escrowDstAta,
        dstAssetId: dst.id,
        dstMint: dst.mint,
        dstTokProg: SPL_TOKEN_PROGRAM_ID,
        liveNextSeq: ledger.pool.nextSeq,
        refundLeftover: ticket.refundLeftover,
        memoPage1: ledger.config.activeMemoPage,
        executeRouter: route && { routerProg: route.program, routerAccs: route.accounts, routerIxData: route.data },
        cancelKey,
      }),
    ],
    route ? 1_400_000 : 300_000,
  );
}

/**
 * Opens every `ImtShard` nobody has used yet. A spend opens the shard its nullifier falls into, so Alice passes one small
 * note on to herself and picks each new note for a shard that is still missing.
 */
async function openShards(ledger) {
  const amount = 1_000_000n; // The least the SOL vault takes.
  const missing = () => ledger.imt.shards.flatMap((shard, i) => (shard.claimed() === 0 ? [i] : []));
  const total = missing().length;
  if (total === 0) return console.log("[INFO] Every shard is open");
  /** A new note of Alice whose spend opens a missing shard other than `taken`, if one is left. */
  const sealAt = (seq, taken) => {
    const wanted = missing().filter((shard) => shard !== taken);
    for (;;) {
      const seal = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, amount, sol.id);
      if (wanted.length === 0 || wanted.includes(imtShardOf(digestToBytes(hashNullifier(alice.nk, seal.rho, seq))))) return seal;
    }
  };
  const holds = (cm) => (l) => l.leaves.some((leaf) => digestEqual(leaf, cm));
  let seal = sealAt(ledger.pool.nextSeq);
  await send([depositIx({ wallet: alice, asset: sol, amount, seal, seq: ledger.pool.nextSeq, ledger }).instruction]);
  ledger = await syncLedger(ledger.pool.nextSeq + 1, 0, holds(seal.cm));
  while (missing().length > 0) {
    const note = alice.recoverFromLedger(ledger).unspent.find((n) => digestEqual(n.cm, seal.cm));
    const shard = imtShardOf(note.nullifierBytes);
    seal = sealAt(ledger.pool.nextSeq, shard);
    const { sig } = await privateSpend({ wallet: alice, note, asset: sol, ledger, change: { ...seal, amount } });
    ledger = await syncLedger(ledger.pool.nextSeq + 1, ledger.pool.nfCount + 1, holds(seal.cm));
    console.log(`[INFO] ${total - missing().length} of ${total}: shard ${shard} is open (${sig})`);
  }
  record("Every shard is open", "listed above", `${total} opened by this run`);
}

const openSwaps = (notes) => discoverOpenDefiEscrows(notes, rpc, { programId, epoch, mode: "gma" });

/**
 * Sends everything this run still holds back to the payer and returns whether nothing is left. What cannot be returned is
 * named and does not hold up the rest.
 */
async function returnFunds() {
  const failed = [];
  let returned = 0;
  const attempt = async (what, run) => {
    try {
      const res = await run();
      const { sig, detail } = typeof res === "string" ? { sig: res } : res;
      record(`12. Returned to the payer: ${what}`, sig, detail);
      returned++;
      return true;
    } catch (err) {
      failed.push(`${what}: ${err instanceof Error ? err.message : err}`);
      return false;
    }
  };

  const states = PROOF_NONCES.map((nonce) => proofStatePda(programId, payer.publicKey, nonce).address);
  const buffers = PROOF_NONCES.map((nonce) => proofBufPda(programId, payer.publicKey, nonce).address);
  const accounts = await rpc.getMultipleAccountsRich([...states, ...buffers], "confirmed");
  const isOpen = (i) => accounts[i]?.owner === programId;
  for (const [i, nonce] of PROOF_NONCES.entries()) {
    if (isOpen(i)) await attempt("rent of a proof state", () => send([ixCloseProofState({ programId, payer: payer.publicKey, proofState: states[i] })], 30_000));
    if (isOpen(PROOF_NONCES.length + i)) await attempt("rent of a proof buffer", () => send([ixCloseProofBuf({ programId, authority: payer.publicKey, nonce })], 30_000));
  }

  const { card, reclaim } = runCard();
  const cardAccount = await rpc.getAccountInfo(card.address, "confirmed");
  // A reclaimed Card stays behind as a 16-byte marker.
  if (cardAccount?.owner === programId && cardAccount.data.length > 16) await attempt("the Spending Card", reclaim);

  let ledger = await syncLedger();
  for (const swap of await openSwaps(alice.recoverFromLedger(ledger).notes)) {
    const { nextSeq, nfCount } = ledger.pool;
    if (await attempt("an open swap, as a note of Alice", () => endSwap(swap, ledger))) ledger = await syncLedger(nextSeq + 1, nfCount);
  }

  for (const [who, wallet] of [["Alice", alice], ["Bob", bob]]) {
    const tried = new Set();
    for (;;) {
      const note = wallet.recoverFromLedger(ledger).unspent.find((n) => !tried.has(nullifierHex(n)));
      if (!note) break;
      tried.add(nullifierHex(note));
      const { nextSeq, nfCount } = ledger.pool;
      const done = await attempt(`a note of ${who}`, () =>
        withdrawNote(wallet, note, ledger).catch(async (err) => {
          // A withdrawal whose confirmation was not seen may have landed: the ledger decides.
          if (!(await syncLedger(nextSeq, nfCount)).imt.contains(note.nullifierBytes)) throw err;
          return { sig: "confirmed late" };
        }),
      );
      ledger = await syncLedger(nextSeq, nfCount + (done ? 1 : 0));
    }
  }

  for (const [who, signer] of [["the merchant", merchant], ["Bob's Solana wallet", bobSolana]]) {
    const held = await rpc.getBalance(signer.publicKey, "confirmed");
    const lamports = held - 6_000n; // Signature and priority fee.
    if (lamports <= 0n) continue;
    await attempt(`SOL of ${who}`, async () => {
      const { signature } = await rpc.sendAndConfirmV1({
        feePayer: signer,
        instructions: [buildSystemTransferIx({ from: signer.publicKey, to: payer.publicKey, lamports })],
        config: { computeUnitLimit: 1_000, priorityFeeLamports: 1_000n },
        commitment: "confirmed",
        timeoutMs: 90_000,
      });
      return { sig: signature, detail: `${lamports} lamports` };
    });
  }

  for (const line of failed) console.error(`[LEFT] ${line}`);
  console.log(`[INFO] Run ${runId} on ${cluster} epoch ${epoch}: ${returned} returned, ${failed.length} left`);
  return failed.length === 0;
}

const returnCommand = `node scripts/live-cluster-e2e.mjs --cluster ${isMainnet ? "mainnet" : "devnet"} --epoch ${epoch} --return-funds ${runId}`;
if (returnFundsOnly) {
  const returned = await returnFunds().catch((err) => console.error(err));
  if (!returned) console.error(`To look again for funds of this run: ${returnCommand}`);
  process.exit(returned ? 0 : 1);
}
console.log(`[INFO] If this run stops early, this brings its funds back: ${returnCommand}`);
process.once("uncaughtException", async (err) => {
  console.error(err);
  await returnFunds().catch((returnErr) => console.error(returnErr));
  // A transaction that was still on its way when the run stopped may land after this.
  console.error(`To look again for funds of this run: ${returnCommand}`);
  process.exit(1);
});

// ---------------------------------------------------------------------------
// 1. Pool and gateway
// ---------------------------------------------------------------------------
let ledger = await syncLedger();
console.log(`[INFO] ${cluster} epoch ${epoch}: ${ledger.pool.nextSeq} notes, ${ledger.pool.nfCount} spends`);
const gw = gatewayUrl ? new AudrenGatewayClient(gatewayUrl) : null;
let gwInfo = null;
if (gw) {
  const health = await gw.health();
  assert.equal(health.ok && health.ready, true, "The gateway must be ready");
  gwInfo = await gw.info();
  assert.equal(gwInfo.programId, programId, "The gateway serves another program");
}

/** The note and pool state the holdings proof of step 11 is about. */
let before = null;
let bobNotes = [];
if (openShardsOnly) {
  await openShards(ledger);
  process.exit((await returnFunds()) ? 0 : 1);
}
if (!onlyJupiterSwap) {
  // -------------------------------------------------------------------------
  // 2. Receiving keys
  // -------------------------------------------------------------------------
  let bobAddress = bob.fullAddress();
  if (withDirectory) {
    const rent = await rpc.getMinimumBalanceForRentExemption(STEALTH_DIR_SIZE);
    await send([buildSystemTransferIx({ from: payer.publicKey, to: bobSolana.publicKey, lamports: rent + 2_000_000n })], 1_000);
    const register = (wallet) => {
      const keys = { programId, cluster, owner: bobSolana.publicKey, ownerPk: wallet.ownerPk, xwingPk: wallet.xwingPk };
      return ixRegisterStealthDir({ ...keys, signature: bobSolana.sign(utf8(directoryText(keys))) });
    };
    const sig = await send([register(bob)], 60_000, bobSolana);
    await assert.rejects(send([register(alice)], 60_000, bobSolana), /7150|0x1bee/i, "An entry must never change to other keys");
    bobAddress = bob.compactAddress(bobSolana.publicKey);
    const bySolanaAddress = await lookupReceivingKeys(bobSolana.publicKey, rpc, { cluster, programId });
    assert.deepEqual(bySolanaAddress.keyId, bob.keyId, "Bob's Solana address must lead to Bob's keys");
    record("2. 0x06 receiving keys registered, other keys refused", sig, `${bobAddress.slice(0, 16)}…`);
  }
  const bobKeys = await lookupReceivingKeys(bobAddress, rpc, { cluster, programId });

  // -------------------------------------------------------------------------
  // 3. Deposit
  // -------------------------------------------------------------------------
  // Through a gateway, the fee of step 6 can hold the rent of two new `ImtShard`s, 0.0165 SOL.
  const depositAmount = gw ? 40_000_000n : isMainnet ? 12_000_000n : 20_000_000n;
  const deposit = depositIx({ wallet: alice, asset: sol, amount: depositAmount, invRef: "DEP-E2E", seq: ledger.pool.nextSeq, ledger });
  record("3. 0x03 deposit", await send([deposit.instruction]), inSol(depositAmount));
  ledger = await syncLedger(ledger.pool.nextSeq + 1, 0, (l) => l.leaves.some((cm) => digestEqual(cm, deposit.cm)));
  const deposited = alice.recoverFromLedger(ledger).unspent.find((n) => digestEqual(n.cm, deposit.cm));
  assert.ok(deposited, "Alice must find her deposit from the seed");
  assert.equal(decodeInvRefUtf8(deposited.invRef), "DEP-E2E");
  before = { note: deposited, asset: sol, ledger, slot: BigInt(await rpc.getSlot("confirmed")) };

  await send([ixPinCheckpoint({ programId, epoch })], 50_000).then(
    (sig) => record("3b. 0x16 checkpoint", sig),
    (err) => {
      if (!/7146|0x1bea/i.test(String(err?.message ?? err))) throw err;
      console.log("[INFO] 0x16 skipped: a fresh checkpoint exists");
    },
  );

  // -------------------------------------------------------------------------
  // 4. First payment to Bob
  // -------------------------------------------------------------------------
  const firstAmount = depositAmount / 3n;
  const relay = await relayQuote("spend", [deposited], { hasXwing: true });
  const changeAmount = deposited.amount - firstAmount - (relay?.fee ?? 0n);
  const contact = sendFirstContact({
    senderSeed: alice.masterSeed,
    recipient: bobKeys,
    amount: firstAmount,
    assetId: sol.id,
    cluster,
    programId,
    epoch,
    invRef: "INV-XW-01",
  });
  const changeSeal = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, changeAmount, sol.id, contact.salt);
  const first = await privateSpend({
    wallet: alice,
    note: deposited,
    asset: sol,
    ledger,
    change: { ...changeSeal, amount: changeAmount },
    payee: { ownerPk: bobKeys.ownerPk, rho: contact.rho, cm: contact.cm, amount: firstAmount, mail1166: contact.mail1166 },
    relay,
  });
  record(`4. 0x04 first payment (${relay ? "gateway" : "direct"})`, first.sig, first.detail);

  ledger = await syncLedger(ledger.pool.nextSeq + 2, ledger.pool.nfCount + 1, (l) => l.imt.contains(deposited.nullifierBytes));
  const aliceNow = alice.recoverFromLedger(ledger);
  const bobNow = bob.recoverFromLedger(ledger);
  const change = aliceNow.unspent.find((n) => digestEqual(n.cm, changeSeal.cm));
  const received = bobNow.unspent.find((n) => digestEqual(n.cm, contact.cm));
  assert.ok(change, "Alice must find her change from the seed");
  assert.ok(received, "Bob must find the payment from the seed");
  assert.equal(decodeInvRefUtf8(received.invRef), "INV-XW-01");

  const fvkText = await proveFvk(prover, bob.identity);
  const watchOnly = scanLedgerWithFvk(verifyFvk(prover, fvkText), ledger);
  assert.equal(watchOnly.unspent.length, 1, "Bob's viewing key must show his one unspent note");
  assert.throws(() => verifyFvk(prover, `${fvkText.slice(0, -1)}${fvkText.endsWith("q") ? "p" : "q"}`), "A changed viewing key must be refused");
  const incoming = scanLedgerWithIvk(bob.exportIvk(), ledger);
  assert.equal(decodeInvRefUtf8(incoming.notes[0].invRef), "INV-XW-01", "Bob's incoming viewing key must show the payment");

  // -------------------------------------------------------------------------
  // 5. Second payment, on the channel that Alice's seed finds again
  // -------------------------------------------------------------------------
  const contactAgain = recoverOutgoingContactChannel(alice.masterSeed, bobKeys.ownerPk, bobKeys.xwingPk, ledger, {
    salts: aliceNow.notes.map((n) => n.invRef),
    cluster,
    programId,
    epoch,
  });
  assert.ok(contactAgain?.recipientCanFollow, "Alice's seed must find the contact channel again");
  const repeat = contactAgain.channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, change.amount, sol.id, "INV-CH-02");
  const second = await privateSpend({
    wallet: alice,
    note: change,
    asset: sol,
    ledger,
    payee: { ...repeat, ownerPk: bobKeys.ownerPk, amount: change.amount },
    validUntilSlot: BigInt(await rpc.getSlot("confirmed")) + 900n,
  });
  record("5. 0x04 second payment on the contact channel, with an expiry slot", second.sig, second.detail);
  ledger = await syncLedger(ledger.pool.nextSeq + 1, ledger.pool.nfCount + 1, (l) => l.imt.contains(change.nullifierBytes));
  bobNotes = bob.recoverFromLedger(ledger).unspent;
  assert.equal(bobNotes.length, 2, "Bob must find both payments");
  assert.ok(bobNotes.some((n) => decodeInvRefUtf8(n.invRef) === "INV-CH-02"));

  // -------------------------------------------------------------------------
  // 6. Bob merges both notes and withdraws, in two transactions
  // -------------------------------------------------------------------------
  const [n1, n2] = bobNotes;
  const gross = n1.amount + n2.amount;
  const mergeRelay = await relayQuote("exit", bobNotes);
  const fee = mergeRelay?.fee ?? 0n;
  const sender = mergeRelay?.payer ?? payer.publicKey;
  const merge = {
    programId,
    epoch,
    suiteId: SUITE_2IN_UNION,
    targetSeq: ledger.pool.nextSeq,
    pubAmount: gross - fee,
    relayerFee: fee,
    recipient: payer.publicKey,
    feeDest: fee > 0n ? mergeRelay.quote.feeDest : undefined,
    boundRelayer: mergeRelay?.payer,
    validUntilSlot: BigInt(await rpc.getSlot("confirmed")) + 900n,
  };
  const { proofBytes } = prover.proveSpend({
    suiteId: SUITE_2IN_UNION,
    domainCtx: computeSpendCtx({ ...merge, flags: mergeRelay ? SPEND_FLAGS.BOUND_RELAYER : 0, assetVault: vaultOf(sol) }),
    forestRoots: ledger.forest.forestRoots(),
    forestBasePos: ledger.forest.forestBasePos(),
    in1: inputOf(bob, n1, ledger),
    in2: inputOf(bob, n2, ledger),
    pubTotal: gross,
    pubAsset: sol.id,
  });
  const upload = mergeRelay ? { nonce: 0n, address: proofBufPda(programId, sender, 0n).address } : await uploadProof(proofBytes);
  const start = ixStartResumableSpend({
    ...merge,
    payer: sender,
    pstateNonce: upload.nonce,
    nf1: n1.nullifierBytes,
    nf2: n2.nullifierBytes,
    assetId: sol.id,
    proofBuf: upload.address,
  });
  // Both witnesses come from the same tree, so a stranger's spend between them does no harm.
  const finishIx = (live) =>
    ixFinishResumableSpend({
      ...merge,
      payer: sender,
      proofState: start.proofStateAddress,
      proofBuf: upload.address,
      autoCloseProof: true,
      liveNextSeq: live.pool.nextSeq,
      liveNfCount: live.pool.nfCount,
      nf1: n1.nullifierBytes,
      imtWit1: live.imt.buildWitness(n1.nullifierBytes),
      nf2: { nf: n2.nullifierBytes, imtWit: live.imt.buildWitness(n2.nullifierBytes) },
      assetKind: ASSET_KIND.NATIVE_SOL,
      assetId: sol.id,
    });
  if (mergeRelay) {
    const finish = finishIx(ledger);
    const relayed = await gw.relayVault({
      kind: "resumable_spend",
      suiteId: SUITE_2IN_UNION,
      quoteId: mergeRelay.quote.quoteId,
      proofBase64: bytesToBase64(proofBytes),
      startIxBase64: bytesToBase64(start.instruction.data),
      startAccounts: start.instruction.keys,
      settlementIxBase64: bytesToBase64(finish.data),
      settlementAccounts: finish.keys,
      resumableNullifiers: { nf1Hex: nullifierHex(n1), nf2Hex: nullifierHex(n2) },
      computeUnitLimit: 1_050_000,
    });
    record("6. 0x13 / 0x14 merge and withdrawal (gateway)", await relayedSignature(relayed), inSol(gross - fee));
  } else {
    const startSig = await send([start.instruction], 1_350_000);
    record("6a. 0x13 start of the merge", startSig);
    const finishSig = await send([finishIx(await syncLedger())], 1_050_000);
    const closed = await rpc.getMultipleAccounts([start.proofStateAddress, upload.address], "confirmed");
    assert.deepEqual(closed, [null, null], "The proof accounts must be closed");
    record("6b. 0x14 merge and withdrawal", finishSig, inSol(gross));
  }
  ledger = await syncLedger(ledger.pool.nextSeq, ledger.pool.nfCount + 2, (l) => l.imt.contains(n2.nullifierBytes));
  assert.equal(bob.recoverFromLedger(ledger).unspent.length, 0, "Both notes of Bob must be spent");

  // -------------------------------------------------------------------------
  // 7. Two spends into one shard with witnesses from the same moment
  // -------------------------------------------------------------------------
  const raceAmount = 2_000_000n;
  let pair = null;
  for (let round = 0; !pair; round++) {
    assert.ok(round < 5, "Somebody else's deposits keep landing between the two of this run");
    const seq = ledger.pool.nextSeq;
    const seals = [];
    for (let shard; seals.length < 2; ) {
      const seal = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, raceAmount, sol.id);
      const nf = digestToBytes(hashNullifier(alice.nk, seal.rho, seq + seals.length));
      if (shard !== undefined && imtShardOf(nf) !== shard) continue;
      shard = imtShardOf(nf);
      seals.push(seal);
    }
    const deposits = seals.map((seal, i) => depositIx({ wallet: alice, asset: sol, amount: raceAmount, seal, seq: seq + i, ledger }));
    await send(deposits.map((d) => d.instruction), 400_000);
    ledger = await syncLedger(seq + 2, 0, (l) => l.leaves.some((cm) => digestEqual(cm, seals[1].cm)));
    const notes = alice.recoverFromLedger(ledger).unspent.filter((n) => seals.some((s) => digestEqual(s.cm, n.cm)));
    if (imtShardOf(notes[0].nullifierBytes) === imtShardOf(notes[1].nullifierBytes)) pair = notes;
  }
  const shard = imtShardOf(pair[0].nullifierBytes);
  await withdrawNote(alice, pair[0], ledger);
  const raced = await withdrawNote(alice, pair[1], ledger, 1);
  record("7a. 0x04 with a witness that another spend had overtaken", raced.sig, `shard ${shard}`);
  ledger = await syncLedger(ledger.pool.nextSeq, ledger.pool.nfCount + 2, (l) => l.imt.contains(pair[1].nullifierBytes));
  assert.ok(ledger.imt.shards[shard].pending.some((nf) => bytesToHex(nf) === nullifierHex(pair[1])), "The second spend must wait in the queue");
  assert.ok(!alice.recoverFromLedger(ledger).unspent.some((n) => pair.some((p) => p.globalPos === n.globalPos)), "A waiting spend must count as spent");
  const foldSig = await send(buildFoldInstructions({ programId, epoch, imt: ledger.imt, nullifiers: [pair[1].nullifierBytes] }), 60_000);
  ledger = await syncLedger(ledger.pool.nextSeq, ledger.pool.nfCount, (l) => l.imt.shards[shard].pending.length === 0);
  assert.ok(ledger.imt.contains(pair[1].nullifierBytes), "A folded spend must still count as spent");
  record("7b. 0x17 moved it into the tree", foldSig);

  // -------------------------------------------------------------------------
  // 8. Spending Card
  // -------------------------------------------------------------------------
  const { card, reclaim } = runCard();
  const initIx = ixInitSpendingCard({ payer: payer.publicKey, card, epoch }).instruction;
  const loadIx = buildSystemTransferIx({ from: payer.publicKey, to: card.address, lamports: 4_000_000n });
  record("8a. 0x0C Card opened and loaded", await send([initIx, loadIx]), card.address);
  const tap = {
    recipient: merchant.publicKey,
    amount: 1_000_000n,
    fee: 0n,
    flags: CARD_FLAGS.BIND_PAYER,
    expirySlot: BigInt(await rpc.getSlot("confirmed")) + 300n,
  };
  const { leafIdx, proof } = await card.signTapPersisted({ ...tap, relayer: payer.publicKey, persistNextTap: () => {} });
  const payIx = ixCardPay({ ...tap, programId, payer: payer.publicKey, cardPda: card.address, assetKind: ASSET_KIND.NATIVE_SOL, leafIdx, proof });
  record("8b. 0x0F Card payment", await send([payIx], 120_000), inSol(tap.amount));
  assert.equal(await rpc.getBalance(merchant.publicKey, "confirmed"), tap.amount, "The merchant must have exactly the amount");
  const reclaimSig = await reclaim();
  const marker = await rpc.getAccountInfo(card.address, "confirmed");
  assert.equal(marker?.data.length, 16, "A closed Card must leave a 16-byte marker");
  assert.equal(new TextDecoder().decode(marker.data.subarray(0, 8)), MAGIC.CARD_CLOSED);
  record("8c. 0x11 Card reclaimed and closed", reclaimSig);

  // -------------------------------------------------------------------------
  // 9. A swap that cannot settle, cancelled at once
  // -------------------------------------------------------------------------
  const [src, dst, swapAmount] = isMainnet ? [usdc, wsol, 100_000n] : [wsol, usdc, 2_000_000n];
  const fundIxs = [];
  if (src === wsol) {
    const { instruction, ata } = buildCreateAtaIdempotentIx({ payer: payer.publicKey, owner: payer.publicKey, mint: src.mint });
    const syncNative = { programId: SPL_TOKEN_PROGRAM_ID, keys: [{ pubkey: ata, isSigner: false, isWritable: true }], data: new Uint8Array([17]) };
    fundIxs.push(instruction, buildSystemTransferIx({ from: payer.publicKey, to: ata, lamports: swapAmount }), syncNative);
  }
  const swapDeposit = depositIx({ wallet: alice, asset: src, amount: swapAmount, seq: ledger.pool.nextSeq, ledger });
  await send([...fundIxs, swapDeposit.instruction], 250_000);
  ledger = await syncLedger(ledger.pool.nextSeq + 1, 0, (l) => l.leaves.some((cm) => digestEqual(cm, swapDeposit.cm)));
  const swapNote = alice.recoverFromLedger(ledger).unspent.find((n) => digestEqual(n.cm, swapDeposit.cm));
  const openSig = await openSwap({
    note: swapNote,
    src,
    dst,
    ledger,
    eph: deriveDefiEphemeralRandom(alice.spendSk, alice.defiViewKey),
    minOut: 1n,
    expirySlot: BigInt(await rpc.getSlot("confirmed")) + 5_000n,
    route: { program: merchant.publicKey, data: new Uint8Array(8), accounts: [{ pubkey: merchant.publicKey, isSigner: false, isWritable: false }] },
  });
  record("9a. 0x0D swap opened, with a route that does not exist", openSig);
  ledger = await syncLedger(ledger.pool.nextSeq, ledger.pool.nfCount + 1, (l) => l.imt.contains(swapNote.nullifierBytes));
  const [open] = await openSwaps(alice.recoverFromLedger(ledger).notes);
  assert.equal(open?.nf1Hex, nullifierHex(swapNote), "Alice's seed must find her open swap");
  const cancelSig = await endSwap(open, ledger);
  ledger = await syncLedger(ledger.pool.nextSeq + 1, ledger.pool.nfCount);
  const refund = alice.recoverFromLedger(ledger).unspent.find((n) => digestEqual(n.assetId, src.id));
  assert.equal(refund?.amount, swapAmount, "The cancelled swap must come back in full as a private note");
  assert.equal(await rpc.getAccountInfo(open.ticketAddress, "confirmed"), null, "The ticket must be closed");
  record("9b. 0x0E swap cancelled long before its expiry", cancelSig, `${refund.amount} atomic units back as a private note`);
}

// ---------------------------------------------------------------------------
// 10. A real private swap
// ---------------------------------------------------------------------------
if (withJupiterSwap) {
  const swapAmount = 100_000n; // 0.10 USDC
  const deposit = depositIx({ wallet: alice, asset: usdc, amount: swapAmount, seq: ledger.pool.nextSeq, ledger });
  record("10a. 0x03 deposit of 0.10 USDC", await send([deposit.instruction], 220_000));
  ledger = await syncLedger(ledger.pool.nextSeq + 1, 0, (l) => l.leaves.some((cm) => digestEqual(cm, deposit.cm)));
  const note = alice.recoverFromLedger(ledger).unspent.find((n) => digestEqual(n.cm, deposit.cm));
  assert.ok(note, "Alice must find her USDC deposit from the seed");
  before ??= { note, asset: usdc, ledger, slot: BigInt(await rpc.getSlot("confirmed")) };

  const eph = deriveDefiEphemeralRandom(alice.spendSk, alice.defiViewKey);
  const router = new AudrenSwapRouter(programId, { jupiter: { apiKey: process.env.JUPITER_API_KEY } });
  const { plan, escrowAuthority, testedOutAmount } = await router.planPrivateSwap({
    provider: "jupiter",
    rpc,
    epoch,
    nf1: note.nullifierBytes,
    escrowSalt: eph.escrowSalt,
    inputMint: usdc.mint,
    outputMint: wsol.mint,
    amount: swapAmount,
    slippageBps: 150,
    onlyDirectRoutes: true,
    requireNoIntermediateEscrowAtas: true,
    verifySettlementTxFit: true,
  });
  assert.ok(testedOutAmount >= plan.effectiveMinOut, "The route must have been tested before anything is locked");
  const route = {
    program: plan.routerProgramId,
    data: plan.routerIxData,
    accounts: normalizeRouterAccountsForHash(plan.remainingAccounts, { demoteEscrowAuth: escrowAuthority.address }),
  };
  const openSig = await openSwap({
    note,
    src: usdc,
    dst: wsol,
    ledger,
    eph,
    minOut: plan.effectiveMinOut,
    expirySlot: BigInt(await rpc.getSlot("confirmed")) + 240n,
    route,
  });
  record("10b. 0x0D swap opened", openSig);
  ledger = await syncLedger(ledger.pool.nextSeq, ledger.pool.nfCount + 1, (l) => l.imt.contains(note.nullifierBytes));
  const open = (await openSwaps(alice.recoverFromLedger(ledger).notes)).find((s) => s.nf1Hex === nullifierHex(note));
  const settleSig = await endSwap(open, ledger, route);
  ledger = await syncLedger(ledger.pool.nextSeq + 1, ledger.pool.nfCount);
  const isOutput = (n) => digestEqual(n.assetId, wsol.id) && n.amount >= plan.effectiveMinOut;
  const output = alice.recoverFromLedger(ledger).unspent.find(isOutput);
  assert.ok(output, "Alice must find the swap's output from the seed");
  // Only the spend key can check the commitment of a swap output, so a viewing key reports it as a hint, not as balance.
  const watchOnly = scanLedgerWithFvk(alice.exportFvk(), ledger);
  assert.equal(watchOnly.notes.find(isOutput)?.commitmentAuthenticated, false);
  assert.ok(!watchOnly.unspent.some(isOutput));
  record("10c. 0x0E swap settled through Jupiter", settleSig, `0.10 USDC for ${output.amount} lamports of WSOL`);
}

// ---------------------------------------------------------------------------
// 11. Holdings proof and disclosure
// ---------------------------------------------------------------------------
ledger = await syncLedger();
{
  const { note, asset } = before;
  const snapshotOf = (l, slot) => ({
    slot,
    epoch,
    forestSeq: l.pool.nextSeq,
    forestHash: computeForestSnapshotHash(l.forest.forestRoots(), l.forest.forestBasePos()),
    imtShards: l.imt.snapshotFor([note.nullifierBytes]),
  });
  const snapBefore = snapshotOf(before.ledger, before.slot);
  const snapAfter = snapshotOf(ledger, BigInt(await rpc.getSlot("confirmed")));
  // A proof names its token only by a 62-bit id. The vaults on chain say which token that is.
  const assetVaults = await readAssetVaults(rpc, { programId, epoch, assets: [NATIVE_SOL_ASSET, usdc] });
  const nowSec = Math.floor(Date.now() / 1000);
  const terms = {
    cluster,
    programId,
    epoch,
    recipient: "Audren live test",
    purpose: "Holdings check",
    mint: asset.mint,
    decimals: asset.decimals,
    minAmount: note.amount / 2n,
  };
  const wallet = new WalletPermissionController();
  const grant = wallet.approveGrant({
    ...terms,
    poolPda: maspPoolPda(programId, epoch).address,
    validFromSec: nowSec - 60,
    validUntilSec: nowSec + 3_600,
    maxUses: 1,
    proofTtlSec: 300,
    snapshotKind: "live",
    singleUse: true,
  });
  const verifierBefore = new PermissionProofVerifier();
  const verifierAfter = new PermissionProofVerifier();
  verifierBefore.registerGrant(grant, terms);
  verifierAfter.registerGrant(grant, terms);
  assert.throws(
    () => new PermissionProofVerifier().registerGrant(grant, { ...terms, minAmount: grant.minAmount + 1n }),
    (e) => e.code === "min_amount_mismatch",
    "A grant below the verifier's own threshold must be refused",
  );
  const request = verifierBefore.issueRequest({ grantId: grant.grantId, snapshot: snapBefore, nowSec });
  verifierAfter.registerIssuedRequest(request);
  const answer = wallet.answerRequest({
    prover,
    grantId: grant.grantId,
    request,
    forestRoots: before.ledger.forest.forestRoots(),
    forestBasePos: before.ledger.forest.forestBasePos(),
    imt: before.ledger.imt,
    in1: inputOf(alice, note, before.ledger),
    expiresAtSlot: snapBefore.slot + BigInt(grant.proofTtlSec) * PERMISSION_MAX_SLOTS_PER_SEC,
    scopeId: 1,
    nowSec,
  });
  assert.equal(answer.ok, true, answer.reason);
  const verify = (verifier, l, snapshot) =>
    verifier.verifyPresentation({
      prover,
      presentation: answer.presentation,
      forestRoots: l.forest.forestRoots(),
      forestBasePos: l.forest.forestBasePos(),
      expectedRecipient: terms.recipient,
      expectedPurpose: terms.purpose,
      trustedSnapshot: snapshot,
      latestSlot: snapshot.slot,
      assetVaults,
      nowSec,
    });
  const unspent = verify(verifierBefore, before.ledger, snapBefore);
  assert.equal(unspent.ok, true, `The holdings proof must hold before the spend: ${unspent.reason ?? ""}`);
  assert.equal(verify(verifierAfter, ledger, snapAfter).code, "snapshot_mismatch", "The holdings proof must be refused after the spend");
  // The same proof against the later nullifier shard alone, everything else unchanged: refused because the note is spent.
  const spent = verifyMode3ThresholdProof({
    prover,
    proof: answer.presentation.proof,
    forestRoots: before.ledger.forest.forestRoots(),
    forestBasePos: before.ledger.forest.forestBasePos(),
    snapshot: { ...snapBefore, imtShards: snapAfter.imtShards },
    currentSlot: snapBefore.slot,
    assetVaults,
    expected: {
      programId,
      asset,
      minThreshold: grant.minAmount,
      verifierId: sha256Slices(utf8("verifier|"), utf8(terms.recipient)),
      challenge: computePermissionChallenge(grant, request),
    },
  });
  assert.equal(spent.ok, false);
  assert.match(String(spent.reason), /IMT|nullifier|spent|non-membership/i);
  record("11a. Holdings proof accepted before the spend, refused after it", "no transaction");
}

if (bobNotes.length === 2) {
  const receipts = bobNotes.map((n) =>
    createPaymentReceipt({
      cluster,
      programId,
      epoch,
      globalPos: n.globalPos,
      asset: NATIVE_SOL_ASSET,
      amount: n.amount,
      ownerPk: bob.ownerPk,
      rho: n.rho,
      invRef: n.invRef,
    }),
  );
  const trust = {
    ledger,
    assetVaults: await readAssetVaults(rpc, { programId, epoch, assets: [NATIVE_SOL_ASSET] }),
    expectedCluster: cluster,
    expectedProgramId: programId,
  };
  const check = verifySelectiveDisclosureBundle(createSelectiveDisclosureBundle({ label: "Live test", receipts }), trust);
  assert.equal(check.ok, true, check.reason);
  assert.equal(check.totalsByMint[SYSTEM_PROGRAM_ID], bobNotes[0].amount + bobNotes[1].amount);
  const twice = createSelectiveDisclosureBundle({ label: "Same receipt twice", receipts: [receipts[0], receipts[0]] });
  assert.equal(verifySelectiveDisclosureBundle(twice, trust).ok, false, "One payment must not count twice");

  const linkScope = { cluster, programId, epoch };
  assert.deepEqual(
    createSenderBearerClaimLink(alice.masterSeed, 0, NATIVE_SOL_ASSET, linkScope).bearerSeed,
    createSenderBearerClaimLink(alice.masterSeed, 0, NATIVE_SOL_ASSET, linkScope).bearerSeed,
    "The seed must give the same claim link again",
  );
  assert.equal(scanSenderBearerLinks(alice.masterSeed, ledger, { cluster, programId, gapLimit: 3 }).nextUnusedIndex, 0n);
  record("11b. Disclosure bundle of both payments verified against the chain", "no transaction");
}

assert.ok(await returnFunds(), "Everything this run holds must go back to the payer");

console.log("\n=== LIVE TEST SUMMARY ===");
console.log(JSON.stringify(report, null, 2));
