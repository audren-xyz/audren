'use client'

import { useState } from 'react'
import Link from 'next/link'
import { ArrowLeft, ArrowRight, ArrowUpRight, Check, Copy } from 'lucide-react'
import { SiteHeader } from '@/components/SiteHeader'
import { SiteFooter } from '@/components/SiteFooter'
import { AUDREN, explorerAddress } from '@/lib/protocol'
import styles from '@/components/SubpageShell.module.css'
import { IntegrationPipeline } from '@/components/motion/IntegrationPipeline'

type SnippetId = 'ts' | 'execCpi' | 'audrenCpi' | 'holdings' | 'bearer' | 'rust' | 'swift' | 'kotlin'

const SNIPPETS: Record<SnippetId, { tab: string; file: string; code: string }> = {
  ts: {
    tab: 'TypeScript (Web / Node)',
    file: `packages/sdk · @audren-xyz/sdk@${AUDREN.publishedSdkVersion} on npm (zero-WASM core + BLS12-381 Groth16 WASM prover + 1-tx X-Wing KEM + /worker)`,
    code: `import {
  AUDREN_DEFAULT_GATEWAY_URL,
  AudrenGatewayClient,
  CompactWalletStore,
  WSOL_MINT,
  base58Decode,
  buildAudrenPaymentUri,
  buildRegisterKemKeyInstruction,
  decodeKemKeyRegistry,
  deriveDefiSessionKeypair,
  deriveKeysFromSeed,
  derivePoolPdaSync,
  deriveRootsPdaSync,
  deriveSubaccountKeys,
  encodePaymentId,
  exportFullViewingKey,
  exportSelectiveDisclosureProof,
  exportSubaccountFullViewingKey,
  fetchMultipleAccountsRpc,
  inspectToken2022SelfPaySafety,
  parseAudrenPaymentUri,
  parseAudrenShortAddress,
  planKemKeyRegistryLookup,
  resolveCompactAudrenAddress,
  syncCompactWalletStoreRpc,
  AudrenSwapRouter,
} from '@audren-xyz/sdk';
import { AudrenWasmProver } from '@audren-xyz/sdk/prover';

// 1. Keys: zero-RPC audpq1… & compact aud1… addresses, sub-account, viewing keys, DefiSessionKeypair
const seed32   = crypto.getRandomValues(new Uint8Array(32)); // load from encrypted backup in production
const rpcUrl   = 'https://your-solana-rpc.example.com';
const keys     = deriveKeysFromSeed(seed32);
const merchant = deriveSubaccountKeys(seed32, 2); // isolated #2 Merchant sub-account
const fvk      = exportFullViewingKey(keys); // { spendPk, nk, xwingSeed }
const merchFvk = exportSubaccountFullViewingKey(seed32, 2); // watch-only backend (auto-decrypts payment_id)
const session  = deriveDefiSessionKeypair(seed32, 'audren-app-session', 0); // public when it touches external DeFi

// Optional one-time RegisterKemKey (0x13) to receive via compact aud1… (audpq1… needs zero RPC lookup)
const payerPubkeyB58 = 'YOUR_WALLET_PUBLIC_KEY';
const regKemIx = buildRegisterKemKeyInstruction({ payer: payerPubkeyB58, xwingPk: keys.xwingPk });
// Sender resolving a compact aud1… recipient via 7-decoy batched KemKeyRegistry lookup (8 sorted PDAs):
const compactRecip = parseAudrenShortAddress(keys.shortAddress);
const kemPlan = planKemKeyRegistryLookup({
  targetKemKeyHash: compactRecip.kemKeyHash,
  decoyKey: crypto.getRandomValues(new Uint8Array(32)),
  decoyCount: 7,
});
const { accounts: kemAccs } = await fetchMultipleAccountsRpc(rpcUrl, kemPlan.addresses);
const kemReg = kemAccs[kemPlan.targetIndex]
  ? decodeKemKeyRegistry(kemAccs[kemPlan.targetIndex]!.data, compactRecip.kemKeyHash)
  : null;
const resolvedFull = kemReg ? resolveCompactAudrenAddress(compactRecip, kemReg.xwingPk) : null;

// 2. Private checkout invoice URI (cleartext query in URI; encrypted inside the on-chain 106 B static memo)
const invoiceUri = buildAudrenPaymentUri({
  address: merchant.fullAddress,
  memo: 'INV-2026-0042', // UTF-8 <= 14 B or 0x + up to 28 even hex digits
});
const parsed = parseAudrenPaymentUri(invoiceUri);
const paymentId14 = parsed.paymentId ?? encodePaymentId('INV-2026-0042'); // pass to encryptNoteMemo(..., paymentId14)

// 3. Canonical PDAs (18 audren_pq1_* seeds)
const poolPda  = derivePoolPdaSync(0).address;
const rootsPda = deriveRootsPdaSync(0).address;

// 4. Zero-indexer sync over ordinary Solana RPC (loop until res.fullyCaughtUp, then authenticate)
const store = new CompactWalletStore(0);
const merchantStore = new CompactWalletStore(0);
let treeRaw: Uint8Array | null = null;
let rootHistory = null;
for (const [targetStore, viewKey] of [[store, fvk], [merchantStore, merchFvk]] as const) {
  let synced = false;
  for (let i = 0; i < 10_000; i++) {
    const res = await syncCompactWalletStoreRpc(rpcUrl, targetStore, viewKey);
    if (targetStore === store) {
      treeRaw = res.treeRaw;
      rootHistory = res.rootHistory;
    }
    if (res.fullyCaughtUp) {
      targetStore.authenticateNotesWithFvk(viewKey, res.treeRaw, res.rootHistory);
      synced = true;
      break;
    }
  }
  if (!synced) throw new Error('Wallet sync incomplete; do not display balance or spend');
}

// Reconcile paid merchant invoices on merchantStore (synced with read-only Mode 2 merchFvk)
const paidNotes = merchantStore.notesByPaymentId(paymentId14, true);
console.log(keys.fullAddress, regKemIx.data.length, resolvedFull?.encoded, poolPda, rootsPda, session.pubkeyBase58, paidNotes.length);

// 5. Same-asset note selection + GlobalRootHistory + witnesses + Mode 1 receipt
const wsolBytes = base58Decode(WSOL_MINT);
const notes = store.unspentNotes(wsolBytes).slice(0, 2);
if (notes.length > 0 && treeRaw && rootHistory) {
  const { snapshot, paths } = store.buildWitnessesFromTreeAndRoots(notes, treeRaw, rootHistory);
  // Mode 1 receipt proves exact token + amount against BundlePage/SiblingPage without exposing private payment_id
  const receipt = exportSelectiveDisclosureProof(notes[0]!, fvk.spendPk);
  console.log(snapshot.peaks.length, paths.length, receipt.bundleIndex);
}

// 6. Local BLS12-381 Groth16 prover + 6-DEX swap router + Token-2022 preflight + optional Gateway
const prover = await AudrenWasmProver.init({
  wasmUrl: '/wasm/audren_circuits.wasm', // omit URLs in Node 22+; browsers can use @audren-xyz/sdk/worker
  pkUrl: '/wasm/audren_joinsplit.upk',
});
const swapRouter = AudrenSwapRouter.fromEnv(process.env); // Jupiter, DFlow, OKX, Titan, Bedrock, bloXroute
const gateway = new AudrenGatewayClient(AUDREN_DEFAULT_GATEWAY_URL, {
  bearerToken: undefined, // optional JWT, apiKey, or Mode 3 holdingsProof; hybrid fallback returns maxFeeBps: null
});
void inspectToken2022SelfPaySafety; // preflight Token-2022 mints (PermanentDelegate / NonTransferable rejected)
void swapRouter;`,
  },
  execCpi: {
    tab: 'Custom ExecViaEscrow CPI',
    file: `Planning snippet (@audren-xyz/sdk@${AUDREN.publishedSdkVersion}) · full executable example in audren-xyz/examples/typescript/custom-escrow-cpi/index.mjs`,
    code: `import {
  AudrenGatewayClient,
  CLASSIC_TOKEN_PROGRAM_ID,
  VK_ID_DEFAULT,
  base58Decode,
  buildExecViaEscrowInstruction,
  checkGatewayPreIxCompatibility,
  computeExecCtxHash,
  deriveAssetId,
  deriveKeysFromSeed,
  exportFullViewingKey,
  frToBeBytes,
  prepareDynamicSelfNoteMemo,
  prepareExecViaEscrowAction,
  type SolanaAccountMeta,
  type SolanaInstructionPayload,
} from '@audren-xyz/sdk';

// 1. Discover Gateway policy FIRST so shard selection, target allowlists, and pre-ix rules
//    are checked BEFORE spending ~4s generating a local BLS12-381 proof:
const gateway = new AudrenGatewayClient('https://your-gateway.example');
const info = await gateway.getInfo('mainnet');
const allowedShards =
  Array.isArray(info.escrowShards) && info.escrowShards.length > 0 ? info.escrowShards : [0];
const shardId = allowedShards[crypto.getRandomValues(new Uint8Array(1))[0]! % allowedShards.length]!;

const customProgramId = 'YOUR_CUSTOM_SOLANA_PROGRAM_ID';
const allowedTargets = info.policy?.allowedTargetPrograms ?? [];
const targetAllowed = allowedTargets.length === 0 || allowedTargets.includes(customProgramId);
const preIxCheck = checkGatewayPreIxCompatibility(info, optionalPreInstructions);

// Explicitly choose Gateway vs Direct Self-Pay BEFORE binding ctx_hash (Direct Self-Pay
// uses your connected wallet as the public Solana fee payer):
let gatewayIncompatReason: string | null = null;
if (!info.relayerPubkey) {
  gatewayIncompatReason = 'Gateway missing fee payer for cluster.';
} else if (!targetAllowed) {
  gatewayIncompatReason = 'Gateway policy excludes target program.';
} else if (!preIxCheck.compatible) {
  gatewayIncompatReason = \`Gateway policy rejected required pre-ix: \${preIxCheck.reason}\`;
}
const useGateway = gatewayIncompatReason === null;
if (!useGateway && !directSelfPayWalletPubkey) {
  throw new Error(\`\${gatewayIncompatReason} Pick another Gateway or enable Direct Self-Pay.\`);
}
const effectivePayer = useGateway ? info.relayerPubkey! : directSelfPayWalletPubkey!;

// 2. Build ANY Solana program instruction whose authority/owner is the chosen escrow PDA:
//    Include the active escrow PDA when your program requires its signature
//    (prepareExecViaEscrowAction strips isSigner so ctx_hash matches on-chain CPI);
//    never include other audren_pq1_* PDAs or Audren vault ATAs (rejected by Escrow Firewall).
const customAccounts: SolanaAccountMeta[] = [
  // { pubkey: escrowPda, isSigner: true, isWritable: false },
  // Escrow ATA(s), protocol pool state, oracle, token program(s)...
];
const preIxWritableAccounts: string[] = optionalPreInstructions
  .flatMap((ix: SolanaInstructionPayload) => ix.accounts.filter((a) => a.isWritable).map((a) => a.pubkey));
const prepared = prepareExecViaEscrowAction({
  poolId: 0,
  shardId,
  targetProgram: customProgramId,
  inputMint: mintIn,
  outputMint: mintOut,
  inputTokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  outputTokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  refundLeftover: true, // validated BEFORE proving (rejects same-mint matching native-SOL mode)
  actionAccounts: customAccounts,
  payer: effectivePayer,
  extraWritablePubkeys: preIxWritableAccounts,
});

// 3. Prepare PQ dynamic output memo, bind ctx_hash, prove locally, and build 0x15 instruction:
const keys = deriveKeysFromSeed(seed32);
const dyn = prepareDynamicSelfNoteMemo(exportFullViewingKey(keys), crypto.getRandomValues(new Uint8Array(32)));
const ctxHash = computeExecCtxHash({
  poolId: 0,
  vkId: VK_ID_DEFAULT,
  escrowShard: shardId,
  changeMask: 0,
  options: { refundLeftover: true }, // lossless shielded refund if custom program leaves input dust
  assetIn: frToBeBytes(deriveAssetId(base58Decode(mintIn))),
  amountIn,
  assetOut: frToBeBytes(deriveAssetId(base58Decode(mintOut))),
  minAmountOut,
  routerProgram: customProgramId,
  routerAccounts: prepared.routerAccounts,
  writableCtx: {
    payer: effectivePayer,
    escrowInAta: prepared.escrowInAta,
    escrowOutAta: prepared.escrowOutAta,
    vaultInAta: prepared.vaultInAta,
    vaultOutAta: prepared.vaultOutAta,
    extraWritable: preIxWritableAccounts,
  },
  outStealthOwner: dyn.stealthOwner,
  outBlinding: dyn.blinding,
  dynMemoHead: dyn.dynMemoHead,
  dynMask72: dyn.dynMask72,
  routerIxData: yourProgramCalldataBytes, // raw Uint8Array (NOT base64)
  changeMemos: new Uint8Array(0),
});
void buildExecViaEscrowInstruction; // submit via chosen path (Gateway or Direct Self-Pay Tx v1 <= 4,096 B)
console.log('Custom ExecViaEscrow planned on shard', shardId, 'via', useGateway ? 'gateway' : 'direct', 'ctxHash:', ctxHash.toString(16));`,
  },
  audrenCpi: {
    tab: 'audren-cpi (On-Chain)',
    file: 'crates/audren-cpi · #![no_std] zero-allocation Solana program CPI (Pinocchio default or default-features = false)',
    code: `use audren_cpi::pinocchio_cpi::{
    deposit, verify_root_checkpoint, DepositAccounts, DepositParams, AUDREN_PROGRAM_ADDRESS,
};

// Inbound Solana program CPI into Audren Pool #0 (Deposit 0x12 with SEPARATE_RENT_PAYER + DYNAMIC_MEMO):
// Also supports OpenPage (0x11), RegisterKemKey (0x13), Transact (0x14), and ArchiveRoot (0x19).
// Works with zero-lamport PDA depositors (separate user rent_payer) and Token-2022 TransferFeeConfig.
pub fn shield_protocol_proceeds<'a>(
    deposit_accounts: &DepositAccounts<'a>,
    amount: u64,
    user_pre: [u8; 32],
    dynamic_memo_input: [u8; 106],
    pda_signer: pinocchio::cpi::Signer<'_, '_>,
) -> pinocchio::ProgramResult {
    deposit(
        &AUDREN_PROGRAM_ADDRESS,
        deposit_accounts,
        &DepositParams {
            pool_id: 0,
            amount,
            user_pre: &user_pre,
            memo_or_dynamic_input_106: &dynamic_memo_input,
            kem_ct: None,            // or Some(&xwing_ct_1120) for 3rd-party PQ recipients
            native_sol: false,
            fee_from_amount: false,
            dynamic_memo: true,      // on-chain AUDQDYN1 stamps exact net post-fee deposit
        },
        &[pda_signer],
    )
}

// Verify an archived 128 B RootCheckpoint PDA (0x19) on-chain inside your program:
let _cp = verify_root_checkpoint(&AUDREN_PROGRAM_ADDRESS, cp_acc, 0, &seed_hash, &a_global, &sha256_root, 0)?;`,
  },
  holdings: {
    tab: 'Mode 3 Holdings & Portfolio',
    file: `packages/sdk · @audren-xyz/sdk@${AUDREN.publishedSdkVersion} on npm (pure-JS @noble/curves/bls12-381 verifier, zero WASM) + @audren-xyz/sdk/prover`,
    code: `import {
  AudrenGatewayClient,
  WSOL_MINT,
  decodeBalanceProofHeader,
  deriveGatewayHoldingsChallenge,
  encodeBalanceProofHeader,
  verifyPortfolioHoldingsEndToEnd,
  verifyThresholdBalanceProofCrypto,
  verifyThresholdBalanceProofEndToEnd,
} from '@audren-xyz/sdk';
import { AudrenWasmProver } from '@audren-xyz/sdk/prover';

const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';

// 1. Single-asset Mode 3 proof (client-side using keys/store/treeRaw/rootHistory/prover from Tab 1):
//    Prove live unspent >= 20 SOL (hidden exact balance for disclosed mint; pass 1n for >= 1 ownership)
const challenge = crypto.getRandomValues(new Uint8Array(32)); // verifier-issued 32-byte challenge
const proof = prover.proveThresholdBalanceFromStore({
  keys,
  store,
  treeRaw: treeRaw!,
  rootHistory: rootHistory!,
  mint: WSOL_MINT,
  minThreshold: 20_000_000_000n,
  verifierDomain: 'myapp.example',
  challenge,
  expiresAtUnix: Math.floor(Date.now() / 1000) + 900,
});
const header = encodeBalanceProofHeader(proof); // compact base64url <= 16,384 B

// 2. Verifier (server / browser / Cloudflare Worker: pure-JS BLS12-381, zero WASM):
const decoded = decodeBalanceProofHeader(header);
// 2a. Offline cryptographic pairing + domain + expiry check (zero RPC):
const offlineSummary = verifyThresholdBalanceProofCrypto(decoded, {
  mint: WSOL_MINT,
  minThreshold: 20_000_000_000n,
  verifierDomain: 'myapp.example',
  challenge,
  requireExpiry: true,
});
// 2b. Live end-to-end check (crypto + GlobalRootHistory / RootCheckpoint + NullifierPDA unspentness):
const verified = await verifyThresholdBalanceProofEndToEnd({
  rpcUrl: process.env.SOLANA_RPC_URL!,
  proof: decoded,
  expect: {
    mint: WSOL_MINT,
    minThreshold: 20_000_000_000n,
    verifierDomain: 'myapp.example',
    challenge,
    requireExpiry: true,
  },
});
console.log('Verified live unspent >=', offlineSummary.provenThreshold, verified.summary.provenThreshold);

// 3. Multi-asset portfolio verification across multiple distinct mints concurrently:
const usdcProof = prover.proveThresholdBalanceFromStore({
  keys,
  store,
  treeRaw: treeRaw!,
  rootHistory: rootHistory!,
  mint: USDC_MINT,
  minThreshold: 10_000_000_000n, // >= 10,000 USDC
  verifierDomain: 'otc.example',
  challenge,
  expiresAtUnix: Math.floor(Date.now() / 1000) + 900,
});
const portfolioVerified = await verifyPortfolioHoldingsEndToEnd({
  rpcUrl: process.env.SOLANA_RPC_URL!,
  claims: [
    {
      proof,
      expect: { mint: WSOL_MINT, minThreshold: 20_000_000_000n, verifierDomain: 'myapp.example', challenge, requireExpiry: true },
    },
    {
      proof: usdcProof,
      expect: { mint: USDC_MINT, minThreshold: 10_000_000_000n, verifierDomain: 'otc.example', challenge, requireExpiry: true },
    },
  ],
});
console.log('Verified portfolio claims:', portfolioVerified.length);

// 4. VIP Gateway Mode 3 auto-discovery (reads policy.holdingsGate from /v1/info & derives rolling challenge):
const vipGateway = new AudrenGatewayClient('https://gateway.myapp.example');
const info = await vipGateway.getInfo();
const gate = info.policy?.holdingsGate;
if (gate && gate.challengeBucketSec) {
  const nowSec = Math.floor(Date.now() / 1000);
  const bucket = BigInt(Math.floor(nowSec / gate.challengeBucketSec));
  const maxAgeSec =
    typeof gate.maxProofAgeSec === 'number' && gate.maxProofAgeSec > 0
      ? gate.maxProofAgeSec
      : gate.challengeBucketSec;
  const safetySkewSec = maxAgeSec > 5 ? 5 : 0;
  const expiresAtUnix = Math.min(
    nowSec + Math.max(1, maxAgeSec - safetySkewSec),
    Number(bucket + 2n) * gate.challengeBucketSec,
  );
  const gwChallenge = deriveGatewayHoldingsChallenge(gate.verifierDomain, gate.mint, bucket);
  const gwProof = prover.proveThresholdBalanceFromStore({
    keys,
    store,
    treeRaw: treeRaw!,
    rootHistory: rootHistory!,
    mint: gate.mint,
    minThreshold: BigInt(gate.minThreshold),
    verifierDomain: gate.verifierDomain,
    challenge: gwChallenge,
    expiresAtUnix,
  });
  const authedGateway = new AudrenGatewayClient('https://gateway.myapp.example', {
    holdingsProof: encodeBalanceProofHeader(gwProof),
  });
  // Discovery (/v1/info) omits the proof header; send a policy-evaluated request (such as
  // /v1/fee-quote or /v1/relay/submit) to confirm the Gateway accepted your Mode 3 proof:
  const vipQuote = await authedGateway.getFeeQuote({
    cluster: 'mainnet',
    op: 'transfer',
    mint: gate.mint,
  });
  console.log(
    'VIP gateway evaluated Mode 3 proof on /v1/fee-quote · billingMode:',
    vipQuote.billingMode,
    'relayerFee:',
    vipQuote.relayerFee,
  );
}`,
  },
  bearer: {
    tab: 'Bearer Notes (audb1)',
    file: `packages/sdk · @audren-xyz/sdk@${AUDREN.publishedSdkVersion} on npm (audren-bearer/v2 PQ symmetric portable claim links)`,
    code: `import {
  ASSET_MODE_PRIVATE,
  AUDREN_PROGRAM_ID,
  MEMO_INDEX_NONE,
  MEMO_META_LEN,
  MEMO_NOTES_PER_PAGE,
  MM_OFF_METAS,
  VK_ID_DEFAULT,
  WSOL_MINT,
  buildBearerClaimUri,
  computeTransactCtxHash,
  decodeBearerNote,
  decodeMemoMeta,
  deriveAssetId,
  deriveBearerKeys,
  deriveBearerSeed,
  deriveKeysFromSeed,
  encodeBearerNote,
  encryptSelfNoteMemo,
  exportFullViewingKey,
  fetchMultipleAccountsRpc,
  frFromBeBytesStrict,
  maskToFrBe,
  planBearerInspectNullifiers,
  planBearerInspectPages,
  planBearerInspectSiblings,
  prepareBearerNote,
  verifyBearerNoteFromAccounts,
  type BearerNetwork,
  type ForestMerklePath,
} from '@audren-xyz/sdk';
import { AudrenWasmProver, dummyInputWitness, dummyOutputWitness } from '@audren-xyz/sdk/prover';

// 1. Sender Step A: use fresh CSPRNG secret (or atomically reserved unique bearerIndex) -> PQ memo
export function prepareBearerGift(params: { masterSeed32?: Uint8Array; uniqueBearerIndex?: number }) {
  const secret =
    params.masterSeed32 && params.uniqueBearerIndex !== undefined
      ? deriveBearerSeed(params.masterSeed32, params.uniqueBearerIndex) // NEVER reuse an index across gifts
      : crypto.getRandomValues(new Uint8Array(32));
  const prepared = prepareBearerNote({
    secret,
    amount: 50_000_000n, // 0.05 SOL
    mint: WSOL_MINT,
    paymentId: 'GIFT-01', // optional <= 14 B encrypted in static on-chain memo
  });
  // Public funding (Deposit 0x12): pass prepared.userPre & prepared.memo106.
  // Private funding (Transact 0x14): pass prepared.stealthOwner & raw prepared.blinding in JoinSplitOutputWitness (circuit mixes rho_j -> cm_j) & pass prepared.memo106.
  return { secret, prepared };
}

// 2. Sender Step B: after on-chain confirmation at (poolId, bundleIndex, memoIndex), encode #fragment URI
export function encodeConfirmedBearerLink(params: {
  network: BearerNetwork; // must match the cluster where the note confirmed
  poolId: number;
  bundleIndex: bigint;
  memoIndex: bigint;
  secret: Uint8Array;
  baseUrl?: string;
}) {
  const token = encodeBearerNote(params);
  // Share over an E2EE channel; #fragment keeps audb1 out of HTTP logs & Referer (query/path rejected fail-closed)
  return buildBearerClaimUri(token, params.baseUrl ?? 'https://wallet.example/claim');
}

// 3. Recipient: decoy-padded owner-aware RPC inspect + 1-input PQ self-claim proof (sponsored 0-fee path)
export async function inspectAndProveBearerClaim(params: {
  claimUri: string;
  rpcUrl: string; // cluster must match decoded.network
  totalBundles: bigint;
  totalSiblings: bigint;
  totalMemos: bigint;
  recipientSeed32: Uint8Array;
  merklePath: ForestMerklePath;
  peaks52: bigint[];
  prover: AudrenWasmProver;
}) {
  const decoded = decodeBearerNote(params.claimUri);
  const pagePlan = planBearerInspectPages({
    decoded,
    totalBundles: params.totalBundles,
    totalMemos: params.totalMemos,
  });
  const { accounts: pageAccs } = await fetchMultipleAccountsRpc(params.rpcUrl, pagePlan.addresses);
  const bundlePageRaw = pageAccs[pagePlan.targetBundleIndex]?.data ?? null;
  const memoPageRaw = pageAccs[pagePlan.targetMemoIndex]?.data ?? null;
  if (!bundlePageRaw || !memoPageRaw) throw new Error('Bearer BundlePage or MemoPage not found');

  // If the bearer note was funded privately via Transact/ExecViaEscrow, also fetch its decoy-padded SiblingPage.
  const mSlot = Number(decoded.memoIndex % BigInt(MEMO_NOTES_PER_PAGE));
  const memoMeta = decodeMemoMeta(memoPageRaw, MM_OFF_METAS + mSlot * MEMO_META_LEN);
  if (!memoMeta) throw new Error('Corrupt bearer MemoMeta');
  let siblingPageRaw: Uint8Array | null = null;
  if (memoMeta.siblingIndex !== MEMO_INDEX_NONE) {
    const sibPlan = planBearerInspectSiblings({
      decoded,
      siblingIndex: memoMeta.siblingIndex,
      totalSiblings: params.totalSiblings,
    });
    const { accounts: sibAccs } = await fetchMultipleAccountsRpc(params.rpcUrl, sibPlan.addresses);
    siblingPageRaw = sibAccs[sibPlan.targetSiblingIndex]?.data ?? null;
  }

  const prelim = verifyBearerNoteFromAccounts({
    decoded,
    bundlePageRaw,
    memoPageRaw,
    siblingPageRaw,
    nullifierPdaOwnedByProgram: false,
  });
  const nfPlan = planBearerInspectNullifiers({ decoded, nullifier32: prelim.ownedNote.nullifier });
  const { accounts: nfAccs } = await fetchMultipleAccountsRpc(params.rpcUrl, nfPlan.addresses);
  const nfAcc = nfAccs[nfPlan.targetNullifierIndex];
  const inspected = verifyBearerNoteFromAccounts({
    decoded,
    bundlePageRaw,
    memoPageRaw,
    siblingPageRaw,
    nullifierPdaOwnedByProgram: nfAcc !== null && nfAcc !== undefined && nfAcc.owner === AUDREN_PROGRAM_ID,
  });
  if (inspected.status !== 'unclaimed') throw new Error(\`Bearer note is \${inspected.status}\`);

  const bearerKeys = deriveBearerKeys(decoded.secret);
  const recipientKeys = deriveKeysFromSeed(params.recipientSeed32);
  const recipientFvk = exportFullViewingKey(recipientKeys);
  const assetId = deriveAssetId(inspected.ownedNote.mint);
  // Self-claim into your own vault uses PQ symmetric nk memo (zero X-Wing capsule rent) & isolates future spends
  const selfMemo = encryptSelfNoteMemo(recipientFvk, inspected.ownedNote.amount, inspected.ownedNote.mint);
  const ctxHash = computeTransactCtxHash({
    poolId: decoded.poolId,
    vkId: VK_ID_DEFAULT,
    assetMode: ASSET_MODE_PRIVATE,
    outputMask: 0b001,
    kemMask: 0,
    memosBytes: selfMemo.memoEntry,
  });
  const dummyBlinding = frFromBeBytesStrict(maskToFrBe(crypto.getRandomValues(new Uint8Array(32))));
  const proof = params.prover.prove({
    peaks: params.peaks52,
    txAssetId: assetId,
    publicAssetId: 0n,
    publicAmountOut: 0n,
    relayerFeeAmount: 0n,
    ctxHash,
    omitNf1: true,
    inputs: [
      {
        spendSk: bearerKeys.spendSk,
        tweak: frFromBeBytesStrict(inspected.ownedNote.tweak),
        assetId,
        amount: inspected.ownedNote.amount,
        blinding: frFromBeBytesStrict(inspected.ownedNote.blinding),
        isDummy: false,
        bundleKind: inspected.ownedNote.bundleKind,
        slotInBundle: inspected.ownedNote.slotInBundle,
        bundleIndex: inspected.ownedNote.bundleIndex,
        sibA: frFromBeBytesStrict(inspected.ownedNote.sibA),
        sibB: frFromBeBytesStrict(inspected.ownedNote.sibB),
        sibC: frFromBeBytesStrict(inspected.ownedNote.sibC),
        producerNf0: frFromBeBytesStrict(inspected.ownedNote.producerNf0),
        execOtherOutAmount: inspected.ownedNote.execOtherOutAmount,
        execOtherRfdAmount: inspected.ownedNote.execOtherRfdAmount,
        merklePath: params.merklePath,
      },
      dummyInputWitness(bearerKeys.spendSk, assetId, dummyBlinding),
    ],
    outputs: [
      {
        isActive: true,
        stealthOwner: frFromBeBytesStrict(selfMemo.stealthOwner),
        assetId,
        amount: inspected.ownedNote.amount,
        blinding: frFromBeBytesStrict(selfMemo.blinding),
      },
      dummyOutputWitness(assetId),
      dummyOutputWitness(assetId),
    ],
  });
  return { inspected, proof, memoEntry: selfMemo.memoEntry };
}`,
  },
  rust: {
    tab: 'Rust (Cargo)',
    file: 'crates/client · audren-client (git dependency) + solana-address',
    code: `use audren_client::{
    audren_core::AUDREN_PROGRAM_ID,
    keys::AudrenKeys,
    pda::{derive_pool_pda, derive_roots_pda},
    prover::AudrenProver,
    router::DEFAULT_GATEWAY_URL,
    scanner::{sync_compact_store_with_batch, SyncOptions},
    store::CompactWalletStore,
};
use solana_address::Address;

// 1. Keys: reusable aud1… / audpq1… addresses, sub-account, read-only viewing key, DefiSessionKeypair
let alice   = AudrenKeys::from_seed(&seed_32)?;
let trading = AudrenKeys::derive_subaccount(&seed_32, 1)?;
let fvk     = alice.full_viewing_key();
let session = alice.derive_defi_session_keypair("kamino", 0)?; // public on external DeFi
println!("{}", alice.full_address().encode()?);

// 2. Canonical PDAs (18 audren_pq1_* seeds)
let pid = Address::new_from_array(AUDREN_PROGRAM_ID);
let (pool_pda, _)  = derive_pool_pda(&pid, 0);
let (roots_pda, _) = derive_roots_pda(&pid, 0);

// 3. Sync over ordinary Solana RPC (strict privacy mode by default, looping until fully_caught_up);
//    rpc_get_multiple_accounts is your getMultipleAccounts closure
let mut store = CompactWalletStore::new(0, 0);
loop {
    let summary = sync_compact_store_with_batch(
        &mut store,
        &fvk,
        &pid,
        &mut rpc_get_multiple_accounts,
        SyncOptions::default(),
    )?;
    if summary.fully_caught_up {
        break;
    }
}

// 4. Mode 1 receipt for one note (a verifier checks it against the on-chain BundlePage/SiblingPage)
if let Some(note) = store.unspent_notes(None).first() {
    let receipt = note.selective_disclosure_proof(alice.spend_pk);
    println!("bundle {} slot {}", receipt.bundle_index, receipt.slot_in_bundle);
}

// 5. Native BLS12-381 Groth16 prover
let prover = AudrenProver::from_canonical_pk();
println!("Pool: {pool_pda} · Gateway: {DEFAULT_GATEWAY_URL}");`,
  },
  swift: {
    tab: 'Swift (iOS / macOS)',
    file: 'packages/swift · AudrenSDK via UniFFI over crates/audren-ffi',
    code: `import AudrenSDK
import Foundation

// 1. Keys: reusable aud1… / audpq1… addresses, sub-account, viewing key, DefiSessionKeypair
let alice   = try deriveKeysFromSeed(seed: seed32)
let trading = try deriveSubaccountKeys(masterSeed: seed32, index: 1)
let fvk     = try exportFullViewingKey(seed: seed32)
let session = try deriveDefiSessionKeypair(seed: seed32, protocolTag: "my-protocol", sessionNonce: 0)
print(alice.fullAddress)

// 2. Canonical PDAs (18 audren_pq1_* seeds)
let pool  = try derivePoolPda(programId: canonicalProgramId(), poolId: 0)
let roots = try deriveRootsPda(programId: canonicalProgramId(), poolId: 0)

// 3. Open one memo you fetched over RPC (106 B MemoPage entry + optional 1,120 B X-Wing capsule)
if let note = try tryDecryptMemoEntryFfi(fvk: fvk, memoEntry: memo106, kemCt: kemCt, isDynamic: false, isRefund: false) {
    print(note.amount)
}

// 4. Verify a Mode 1 receipt someone sent you against the on-chain bundle leaf
let valid = try verifySelectiveDisclosureProof(proof: receivedReceipt, bundleLeaf: bundleLeaf, siblingRecordOpt: nil)

// 5. Prove natively in 1 call from CompactWalletStore (BLS12-381 Groth16)
let proof = try compactStoreProveJoinsplitFfi(params: joinSplitParams)`,
  },
  kotlin: {
    tab: 'Kotlin (Android / JVM)',
    file: 'packages/kotlin · xyz.audren.sdk via UniFFI + JNA over crates/audren-ffi',
    code: `import xyz.audren.sdk.*

// 1. Keys: reusable aud1… / audpq1… addresses, sub-account, viewing key, DefiSessionKeypair
val alice   = deriveKeysFromSeed(seed32)
val trading = deriveSubaccountKeys(seed32, 1u)
val fvk     = exportFullViewingKey(seed32)
val session = deriveDefiSessionKeypair(seed32, "my-protocol", 0uL)
println(alice.fullAddress)

// 2. Canonical PDAs (18 audren_pq1_* seeds)
val pool  = derivePoolPda(canonicalProgramId(), 0u)
val roots = deriveRootsPda(canonicalProgramId(), 0u)

// 3. Open one memo you fetched over RPC (106 B MemoPage entry + optional 1,120 B X-Wing capsule)
tryDecryptMemoEntryFfi(fvk, memo106, kemCt, false, false)?.let { println(it.amount) }

// 4. Verify a Mode 1 receipt someone sent you against the on-chain bundle leaf
val valid = verifySelectiveDisclosureProof(receivedReceipt, bundleLeaf, null)

// 5. Prove natively in 1 call from CompactWalletStore (BLS12-381 Groth16)
val proof = compactStoreProveJoinsplitFfi(joinSplitParams)`,
  },
}

const PIPELINE_STEPS = [
  {
    tag: '1. Sync',
    title: 'CompactWalletStore',
    line1: 'getMultipleAccounts RPC',
    line2: 'Freeze sealed siblings, drop pages',
    foot: '~1.28 MB disk · <= 25.6 MB warm cache',
  },
  {
    tag: '2. Prove',
    title: 'BLS12-381 Groth16 locally',
    line1: '27,166 R1CS · 192 B BLS12-381 proof',
    line2: 'Bind ctx_hash, X-Wing KEM & router accounts',
    foot: 'spend_sk stays on device',
  },
  {
    tag: '3. Submit',
    title: 'One Transaction v1',
    line1: 'Solana Tx v1 0x81 (4,096 B, <= 64 keys)',
    line2: 'Gateway or Direct Self-Pay + Auto-OpenPage',
    foot: '200k to 720k CU calibrated budgets',
  },
  {
    tag: '4. Settle',
    title: 'Confirm and verify',
    line1: 'NullifierPage marks spends',
    line2: 'Mode 1 receipt · Mode 2 FVK · Mode 3 holdings',
    foot: 'Encrypted seed backup',
  },
] as const

export function DevelopersExperience() {
  const [tab, setTab] = useState<SnippetId>('ts')
  const [copied, setCopied] = useState(false)
  const snippet = SNIPPETS[tab]

  const copyCode = () => {
    navigator.clipboard?.writeText(snippet.code).catch(() => {})
    setCopied(true)
    window.setTimeout(() => setCopied(false), 1600)
  }

  return (
    <div className={`page-shell ${styles.page}`}>
      <SiteHeader current="developers" />

      <main>
        {/* HERO */}
        <section className={styles.hero}>
          <div className="container">
          <Link href="/" className={styles.backLink}>
            <ArrowLeft size={12} /> audren.xyz
          </Link>
          <div className={styles.heroSingle}>
            <h1>Build your own way in.</h1>
            <p className={styles.heroLead}>
              No Audren account, API gate, or mandatory indexer. Call the program directly via its
              published Codama and Anchor IDLs, or use four optional Apache-2.0 SDKs (Rust,
              TypeScript with WASM Groth16 prover, Swift for iOS, and Kotlin for Android), verified
              byte-for-byte against <code>spec/test-vectors.json</code> on every CI run.
            </p>
          </div>

          <div className={styles.heroMetaStrip}>
            <div className={styles.heroMetaCell}>
              <span>Program ({AUDREN.deployedReleaseTag}) · SDK (v{AUDREN.publishedSdkVersion})</span>
              <span className={`${styles.heroMetaValue} mono`}>
                <a href={explorerAddress(AUDREN.programId, 'verified-build')} target="_blank" rel="noreferrer">
                  {AUDREN.programId.slice(0, 12)}…{AUDREN.programId.slice(-6)} <ArrowUpRight size={11} />
                </a>
              </span>
            </div>
            <div className={styles.heroMetaCell}>
              <span>Published IDLs</span>
              <span className={styles.heroMetaValue}>
                <a href={explorerAddress(AUDREN.programId, 'idl')} target="_blank" rel="noreferrer">
                  Codama 1.8.0 &amp; Anchor <ArrowUpRight size={11} />
                </a>
              </span>
            </div>
            <div className={styles.heroMetaCell}>
              <span>4 standardized SDKs</span>
              <span className={styles.heroMetaValue}>Rust · TypeScript · Swift · Kotlin</span>
            </div>
            <div className={styles.heroMetaCell}>
              <span>Conformance and license</span>
              <span className={styles.heroMetaValue}>
                <a
                  href={`${AUDREN.githubCore}/blob/main/spec/test-vectors.json`}
                  target="_blank"
                  rel="noreferrer"
                >
                  spec/test-vectors.json <ArrowUpRight size={11} />
                </a>{' '}
                · Apache-2.0
              </span>
            </div>
          </div>
          </div>
        </section>

        {/* INTEGRATION PIPELINE */}
        <section className={styles.section}>
          <div className="container">
          <div className={styles.sectionIntro}>
            <div>
              <h2>Zero-indexer integration with explicit responsibilities.</h2>
            </div>
            <p>
              Ordinary Solana RPC keeps infrastructure minimal, while wallet recovery, encrypted
              local persistence, confirmation handling, and privacy disclosures remain core
              application responsibilities.
            </p>
          </div>

          <div className={styles.diagramStage}>
            <div className={styles.stageHead}>
              <div className={styles.stageTitle}>End-to-end client integration pipeline</div>
              <span>Ordinary Solana RPC · Local Groth16 proving · Optional Gateway</span>
            </div>
            <IntegrationPipeline steps={PIPELINE_STEPS} />
          </div>
          </div>
        </section>

        {/* FOUR STANDARDIZED SDKS */}
        <section className={styles.sectionAlt}>
          <div className="container">
            <div className={styles.sectionIntro}>
              <div>
                <h2>Four standardized SDKs with zero cryptographic drift.</h2>
              </div>
              <p>
                Rust, TypeScript (+ WASM), Swift, and Kotlin share the exact same HorizenLabs
                BLS12-381 Poseidon2(t=3) parameters, 27,166-R1CS Groth16 circuit, 1-tx hybrid PQ
                X-Wing KEM memos (1,120 B capsules), versioned 72 B ChaCha20-Poly1305 AEAD memos
                (106 B wire entries), BIP-350 Bech32m <code>audpq1…</code> / <code>aud1…</code>{' '}
                addresses, and 18 canonical <code>audren_pq1_*</code> PDAs, verified byte-for-byte in
                CI against <code>spec/test-vectors.json</code>.
              </p>
            </div>

            <div className={styles.ledger2}>
              <article className={`${styles.ledgerCell} ${styles.ledgerCellHighlight}`}>
                <span className={styles.cellIndex}>Rust · Services and CLIs</span>
                <h3><code>crates/client</code> &amp; <code>crates/audren-circuits</code></h3>
                <p className={styles.cellLead}>
                  Canonical native proving client, frozen R1CS circuit, and zero-indexer{' '}
                  <code>CompactWalletStore</code>. Pin directly via git in <code>Cargo.toml</code>.
                </p>
                <ul className={styles.dashList}>
                  <li>HKDF-SHA256 spend and view keys (Poseidon2 <code>spend_pk</code> and <code>nk</code>, hybrid PQ X-Wing KEM keypair), sub-accounts, read-only FVK, <code>audren:</code> payment URIs &amp; <code>audren-bearer/v2</code> bearer notes with PQ-symmetric memos</li>
                  <li>Native BLS12-381 Groth16 proving over the unified H = 26 Regular Redundant Binary Forest</li>
                  <li>All 10 instruction builders (<code>0x10..=0x19</code>) + exact <code>ctx_hash</code> transcripts + <code>#![no_std]</code> <code>audren-cpi</code> crate</li>
                  <li>Full LiteSVM &amp; adversarial DeFi regression test suite included</li>
                  <li>Not on crates.io yet: add <code>audren-client</code> as a git dependency pinned to SDK tag <code>{AUDREN.nativeSdkGitTag}</code> (keep <code>v2.0.0</code> for the frozen on-chain program build), plus <code>solana-address</code></li>
                </ul>
                <div className={styles.cellFoot}>
                  <a
                    href={`${AUDREN.githubCore}/tree/main/crates/client`}
                    target="_blank"
                    rel="noreferrer"
                    className={styles.textLink}
                  >
                    Read crates/client on GitHub <ArrowUpRight size={13} />
                  </a>
                </div>
              </article>

              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>TypeScript · Web, Node 22+, and Workers</span>
                <h3><code>@audren-xyz/sdk</code> + <code>@audren-xyz/sdk/prover</code></h3>
                <p className={styles.cellLead}>
                  Zero-WASM pure-TS root entrypoint (runs natively in Cloudflare Workers) paired
                  with the exact Rust-compiled <code>audren_circuits.wasm</code> Groth16 prover.
                </p>
                <ul className={styles.dashList}>
                  <li><code>@audren-xyz/sdk</code>: zero-WASM pure-TS BLS12-381 Poseidon2, X-Wing hybrid PQ KEM, ChaCha20-Poly1305 AEAD (+ PQ self-memos), BIP-350 Bech32m <code>audpq1…</code> / <code>aud1…</code> (<code>isValidAudrenAddress</code> + <code>audren:</code> payment URIs), <code>audren-bearer/v2</code> PQ portable bearer notes (<code>audb1…</code>, <code>#fragment</code>-only URIs, HRW decoy inspection), <code>CompactWalletStore</code>, Mode 3 live ZK holdings verifier (<code>@noble/curves/bls12-381</code> + <code>RootCheckpoint</code>), <code>RegisterKemKey</code> (<code>0x13</code>), <code>ArchiveRoot</code> (<code>0x19</code>), Transaction v1 (<code>0x81</code>), <code>AudrenSwapRouter</code> (Jupiter, DFlow, OKX, Titan, Bedrock, bloXroute) &amp; optional <code>AudrenGatewayClient</code> (IDLs on <code>@audren-xyz/sdk/idl</code>, browser Web Worker client on <code>@audren-xyz/sdk/worker</code>)</li>
                  <li><code>@audren-xyz/sdk/prover</code>: the Rust prover compiled to <code>audren_circuits.wasm</code>, producing the same 192 B proof as native Rust for the same witness and seed</li>
                  <li>Published on npm: install with <code>pnpm add @audren-xyz/sdk@{AUDREN.publishedSdkVersion}</code> (upgrade anytime via <code>pnpm update @audren-xyz/sdk --latest</code>)</li>
                  <li>Cross-SDK LiteSVM tests verify TS WASM proofs directly on <code>audren.so</code></li>
                </ul>
                <div className={styles.cellFoot}>
                  <a
                    href={`${AUDREN.githubCore}/tree/main/packages/sdk`}
                    target="_blank"
                    rel="noreferrer"
                    className={styles.textLink}
                  >
                    Inspect packages/sdk on GitHub <ArrowUpRight size={13} />
                  </a>
                </div>
              </article>

              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Swift · iOS 15+ and macOS 13+</span>
                <h3><code>packages/swift</code> (<code>AudrenSDK</code>)</h3>
                <p className={styles.cellLead}>
                  Native Swift Package generated via UniFFI directly over{' '}
                  <code>crates/audren-ffi</code> so iOS wallets inherit the exact Rust Groth16
                  prover with zero re-implementation drift.
                </p>
                <ul className={styles.dashList}>
                  <li>Native local BLS12-381 Groth16 proving &amp; X-Wing KEM on Apple Silicon &amp; iPhone ARM64</li>
                  <li>138 zero-panic UniFFI exports (23 <code>&lt;REDACTED&gt;</code> secret types): keys, X-Wing KEM, FVK, <code>isValidAudrenAddress</code>, <code>audren:</code> payment URIs, <code>audren-bearer/v2</code> bearer notes with PQ-symmetric memos (<code>audb1…</code>), 18 <code>audren_pq1_*</code> PDAs, full <code>CompactWalletStore</code> ingestion/pruning/witness/1-call JoinSplit proving (backed by process-wide slab-shared <code>SubrootMerkleCache</code>), HRW decoys, X-Wing + PQ self-memo &amp; <code>AUDQRFD1</code> decryption, coin-selection, Token-2022 helpers, Mode 1 receipt, native 1-call Mode 3 holdings proving/verification (+ <code>RootCheckpoint</code>), <code>ExecViaEscrow</code> action planning &amp; all 10 ix builders</li>
                  <li>Build <code>AudrenFFI.xcframework</code> locally from SDK tag <code>{AUDREN.nativeSdkGitTag}</code> with <code>scripts/build-mobile-sdks.sh ios</code> (keep <code>v2.0.0</code> for the frozen on-chain program)</li>
                  <li>Verified in CI via <code>swift test</code> against <code>spec/test-vectors.json</code></li>
                </ul>
                <div className={styles.cellFoot}>
                  <a
                    href={`${AUDREN.githubCore}/tree/main/packages/swift`}
                    target="_blank"
                    rel="noreferrer"
                    className={styles.textLink}
                  >
                    Inspect packages/swift on GitHub <ArrowUpRight size={13} />
                  </a>
                </div>
              </article>

              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Kotlin · Android API 24+ and JVM 21+</span>
                <h3><code>packages/kotlin</code> (<code>xyz.audren.sdk</code>)</h3>
                <p className={styles.cellLead}>
                  Native Kotlin SDK generated via UniFFI + JNA over{' '}
                  <code>crates/audren-ffi</code> for Android wallets and JVM backend services.
                </p>
                <ul className={styles.dashList}>
                  <li>Native local BLS12-381 Groth16 proving &amp; X-Wing KEM on Android ARM64 / x86_64 &amp; JVM 21+</li>
                  <li>Same 138-export FFI surface as Swift: keys, X-Wing KEM, <code>isValidAudrenAddress</code>, <code>audren:</code> payment URIs, <code>audren-bearer/v2</code> bearer notes with PQ-symmetric memos (<code>audb1…</code>), 18 <code>audren_pq1_*</code> PDAs, full <code>CompactWalletStore</code> ingestion/pruning/witness/1-call JoinSplit proving (backed by process-wide slab-shared <code>SubrootMerkleCache</code>), HRW decoys, X-Wing + PQ self-memo &amp; <code>AUDQRFD1</code> decryption, coin-selection, Token-2022 helpers, Mode 1 receipt, native 1-call Mode 3 holdings proving/verification (+ <code>RootCheckpoint</code>), <code>ExecViaEscrow</code> action planning &amp; all 10 ix builders</li>
                  <li>Build Android <code>jniLibs</code> locally from SDK tag <code>{AUDREN.nativeSdkGitTag}</code> with <code>scripts/build-mobile-sdks.sh android</code>; no Maven artifact yet</li>
                  <li>Verified in CI via <code>gradle test</code> against <code>spec/test-vectors.json</code></li>
                </ul>
                <div className={styles.cellFoot}>
                  <a
                    href={`${AUDREN.githubCore}/tree/main/packages/kotlin`}
                    target="_blank"
                    rel="noreferrer"
                    className={styles.textLink}
                  >
                    Inspect packages/kotlin on GitHub <ArrowUpRight size={13} />
                  </a>
                </div>
              </article>
            </div>
          </div>
        </section>

        {/* COPYABLE CODE WORKBENCH (ALL 4 LANGUAGES) */}
        <section className={styles.section}>
          <div className="container">
          <div className={styles.sectionIntro}>
            <div>
              <h2>Same primitives in every language.</h2>
            </div>
            <p>
              TypeScript and Rust run the full flow: keys → PDAs → ordinary-RPC{' '}
              <code>CompactWalletStore</code> sync → Mode 1/2/3 disclosure &amp; holdings proofs →
              local BLS12-381 Groth16 prover (plus custom outbound <code>ExecViaEscrow</code> CPI
              and inbound <code>#![no_std]</code> <code>audren-cpi</code>). Swift and Kotlin expose
              138 zero-panic UniFFI exports including keys, X-Wing hybrid PQ KEM, <code>audren:</code>{' '}
              payment URIs, <code>audren-bearer/v2</code> bearer notes with PQ-symmetric memos, 18
              PDAs, full <code>CompactWalletStore</code> page ingestion, pruning, witness building,
              and 1-call JoinSplit proving, memo decryption, Mode 1 receipt export &amp;
              verification, native 1-call Mode 3 holdings proving &amp; verification,{' '}
              <code>ExecViaEscrow</code> planning helpers, all 10 instruction builders, and native
              proving; only HTTP/RPC transport stays in your app layer.
            </p>
          </div>

          <div className={styles.tabBar} role="tablist" aria-label="SDK code snippets">
            {(Object.keys(SNIPPETS) as SnippetId[]).map((id) => {
              const s = SNIPPETS[id]
              return (
                <button
                  key={id}
                  id={`sdk-tab-${id}`}
                  type="button"
                  role="tab"
                  aria-selected={tab === id}
                  aria-controls={`sdk-panel-${id}`}
                  onClick={() => {
                    setTab(id)
                    setCopied(false)
                  }}
                  className={`${styles.tabBtn} ${tab === id ? styles.tabBtnActive : ''}`}
                >
                  {s.tab}
                </button>
              )
            })}
          </div>

          <div
            id={`sdk-panel-${tab}`}
            role="tabpanel"
            aria-labelledby={`sdk-tab-${tab}`}
            className={styles.codePanel}
          >
            <div className={styles.codeBar}>
              <span>{snippet.file}</span>
              <button type="button" className={styles.copyBtn} onClick={copyCode}>
                {copied ? <Check size={12} /> : <Copy size={12} />}
                {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className={styles.codePre}>
              <code>{snippet.code}</code>
            </pre>
          </div>
          </div>
        </section>

        {/* DEPLOY YOUR OWN GATEWAY */}
        <section className={styles.sectionAlt} id="deploy-gateway">
          <div className="container">
            <div className={styles.sectionIntro}>
              <div>
                <h2>Deploy your own Audren Gateway in ~45 seconds.</h2>
              </div>
              <p>
                Gateways are optional third-party Solana fee payers implementing the open{' '}
                <code>audren-gateway/v1</code> HTTP spec and 15-invariant Core Firewall. Deploy the
                standalone Mainnet Cloudflare Workers reference in one click or customize fee
                models, compliance hooks, and Mode 3 VIP holder gating visually.
              </p>
            </div>

            <div className={styles.ledger2}>
              <article className={`${styles.ledgerCell} ${styles.ledgerCellHighlight}`}>
                <span className={styles.cellIndex}>Zero-friction Mainnet starter</span>
                <h3>One-click Cloudflare Workers deploy</h3>
                <p className={styles.cellLead}>
                  <code>audren-xyz/gateway/tree/main/cloudflare</code> ships pre-configured for
                  Solana Mainnet (<code>CLUSTER=mainnet</code>, working public Mainnet RPC,{' '}
                  <code>FEE_MODEL=hybrid</code>, bounded onboarding sponsorship, all compliance
                  hooks off). Paste a single hot fee-payer private key into{' '}
                  <code>RELAYER_SECRETS_JSON</code> (Phantom Base58, <code>solana-keygen</code>{' '}
                  JSON, or base64 array), fund it with ~0.05 to 0.25 SOL, and your Gateway is live.
                </p>
                <div className={styles.cellFoot} style={{ alignItems: 'center' }}>
                  <a
                    href={AUDREN.cloudflareDeployGatewayUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="btn-ink"
                  >
                    Deploy to Cloudflare Workers <ArrowUpRight size={15} />
                  </a>
                  <Link href="/gateways" className={styles.textLink}>
                    Open visual Policy Builder &amp; keygen <ArrowRight size={14} />
                  </Link>
                </div>
              </article>

              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Spec &amp; 24-check verification</span>
                <h3>Verify any Gateway implementation</h3>
                <p className={styles.cellLead}>
                  Run the open-source 24-check conformance CLI against your Cloudflare Worker or
                  any custom Rust, Go, Node.js, or Bun implementation of{' '}
                  <code>audren-gateway/v1</code>.
                </p>
                <div className={styles.codePanel} style={{ marginBottom: 16 }}>
                  <pre className={styles.codePre} style={{ padding: '14px 16px' }}>
                    <code>{`npx --yes @audren-xyz/gateway-conformance \\
  --url https://your-gateway.workers.dev \\
  --cluster mainnet`}</code>
                  </pre>
                </div>
                <div className={styles.cellFoot}>
                  <a href={AUDREN.githubGateway} target="_blank" rel="noreferrer" className={styles.textLink}>
                    audren-xyz/gateway repository <ArrowUpRight size={13} />
                  </a>
                  <Link href="/gateways#hooks" className={styles.textLink}>
                    Inspect 4 typed hooks + Mode 3 VIP gate <ArrowRight size={13} />
                  </Link>
                </div>
              </article>
            </div>
          </div>
        </section>

        {/* EXAMPLES & CHECKLIST */}
        <section className={styles.section}>
          <div className="container">
            <div className={styles.ledger2}>
              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Examples and escrow DeFi CPI</span>
                <h3>Runnable examples across all four languages</h3>
                <p className={styles.cellLead}>
                  <code>audren-xyz/examples</code> mirrors the core Audren flows (keys,
                  sub-accounts, encrypted 14 B payment memos &amp; merchant invoicing (
                  <code>merchant-invoicing</code>), pseudonymous DeFi Sessions (<code>B₀, B₁…</code>
                  ), local WASM/native Groth16 proving, Mode 1/2/3 disclosure &amp; live ZK single
                  and portfolio holdings proofs (<code>holdings-proof</code>,{' '}
                  <code>institutional-audit</code>), and <code>ExecViaEscrow</code> instruction
                  building) across Rust, TypeScript, Swift, and Kotlin, with full ordinary-RPC{' '}
                  <code>CompactWalletStore</code> sync, live swap quoting &amp; <code>audren-bearer/v2</code>{' '}
                  offline proving, and transaction-building examples in Rust and TypeScript.
                </p>
                <ul className={styles.dashList}>
                  <li><code>ExecViaEscrow</code> (<code>0x15</code>) supports any compatible PDA-signing Native SOL, SPL, or Token-2022 Solana program CPI (including lossless partial-fill <code>AUDQRFD1</code> refunds via <code>EXEC_FLAG_REFUND_LEFTOVER</code>, zero-output actions via <code>EXEC_FLAG_ZERO_OUTPUT</code>, direct native SOL legs via <code>EXEC_FLAG_NATIVE_SOL_IN</code> / <code>EXEC_EXT_FLAG_NATIVE_SOL_OUT</code>, separate <code>TransferHook</code> accounts via <code>EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS</code>, and input/output gateway fees via <code>EXEC_FLAG_FEE_ON_OUTPUT</code>) with strict pre/post escrow integrity checks.</li>
                  <li>Solana programs can CPI directly into Audren via the zero-allocation <code>#![no_std]</code> <code>audren-cpi</code> crate using <code>Deposit</code> (<code>0x12</code>) flags <code>DEPOSIT_FLAG_SEPARATE_RENT_PAYER</code> (<code>0x10</code>) and <code>DEPOSIT_FLAG_DYNAMIC_MEMO</code> (<code>0x20</code>, stamping net post-fee amounts on-chain into <code>AUDQDYN1</code> memos), and anyone can permanently anchor live roots via permissionless <code>ArchiveRoot</code> (<code>0x19</code>, 128 B <code>AUDQCP01</code> <code>RootCheckpoint</code> storing both <code>a_global</code> and STARK-ready <code>sha256_root</code>).</li>
                  <li>TypeScript apps on <code>@audren-xyz/sdk@{AUDREN.publishedSdkVersion}</code> get zero-boilerplate browser proving via <code>@audren-xyz/sdk/worker</code>, zero-indexer RPC syncing via <code>syncCompactWalletStoreRpc</code>, proactive <code>planAutoOpenPages</code> lookahead, and pending-spend exclusion via <code>excludeNullifiers</code>. Runtime-agnostic gateway embedding is published on npm as <code>@audren-xyz/gateway-core@{AUDREN.gatewayCoreVersion}</code>.</li>
                  <li>Self-paying <code>Transact</code> (<code>0x14</code>) supports atomic <code>WITHDRAW_FLAG_UNWRAP_WSOL</code> to fund 0-SOL wallets or session keypairs (plus 2 sequential 2 → 1 merges per Solana Transaction v1), paired with unified zero-dust <code>Deposit(DEPOSIT_FLAG_NATIVE_SOL | DEPOSIT_FLAG_FEE_FROM_AMOUNT)</code> sweeps.</li>
                  <li>All four example suites import the official SDKs directly with zero duplicated cryptography.</li>
                </ul>
                <div className={styles.cellFoot}>
                  <a href={AUDREN.githubExamples} target="_blank" rel="noreferrer" className={styles.textLink}>
                    Explore audren-xyz/examples <ArrowUpRight size={13} />
                  </a>
                  <Link href="/demo" className={styles.textLink}>
                    Try the live app <ArrowRight size={13} />
                  </Link>
                </div>
              </article>

              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Checklist</span>
                <h3>Read before integrating</h3>
                <p className={styles.cellLead}>
                  Cryptographic posture: Hash-based note ownership, hybrid post-quantum
                  confidentiality for supported recipient memos, and classical BLS12-381 spend
                  soundness. Audren verifies BLS12-381 proofs under Zcash Powers of Tau (
                  <code>phase1radix2m15</code>, 87 contributions plus beacon #88) plus a BGM17
                  Phase-2 ceremony that so far has Audren’s three contributions (
                  <code>ceremony/transcript.json</code>, upgradeable in place via timelocked{' '}
                  <code>UpdatePool(RotateVk)</code>), and remains pre-audit with direct operator BPF
                  upgrade authority (planned for hardware multisig; Pool #0 governance actions use
                  selective on-chain timelocks) pending independent security review.
                </p>
                <ul className={styles.dashList}>
                  <li>Persist <code>CompactWalletStore</code> locally (IndexedDB / mobile disk) with an optional birthday slot so recovery skips pages closed before the wallet existed, and always call <code>authenticateNotesWithFvk</code> before displaying or spending balances.</li>
                  <li>Back up the encrypted 32-byte master seed (PBKDF2-SHA256 600k + AES-256-GCM); lost spend keys cannot be recovered by any operator, and portable backups preserve access across future Solana PQ wallet migrations.</li>
                  <li>Use post-quantum symmetric self-memos (<code>encryptSelfNoteMemo</code> for static AEAD deposits/change and <code>prepareDynamicSelfNoteMemo</code> for on-chain XOR-masked swap outputs and refunds), keep default <code>strict</code> per-sync CSPRNG HRW decoys and 7-decoy <code>planKemKeyRegistryLookup</code> enabled, and wire <code>VaultGuard</code> / <code>PoolGuardian</code> / <code>TripSoundnessCanary</code> handling per <code>docs/CRYPTOGRAPHIC_RESPONSE.md</code>.</li>
                  <li>Token-2022 rules: <code>TransferFeeConfig</code> (net vault delta) and <code>TransferHook</code> (sanitized extra accounts) are supported; <code>PermanentDelegate</code> mints are rejected on-chain (<code>InvalidTokenAccount</code>), and <code>NonTransferable</code> mints are rejected by Token-2022 and SDK preflight (<code>inspectToken2022SelfPaySafety</code>).</li>
                  <li>Direct Self-Pay wire &amp; browser wallet guards: Audren needs zero Address Lookup Tables; Direct Self-Pay compiles Transaction v0 (<code>0x80</code>, &le; 1,232 B, supporting external swap-router ALTs) and auto-upgrades to Transaction v1 (<code>0x81</code>, &le; 4,096 B, &le; 64 static accounts) whenever payloads exceed 1,232 B. Wallet signature verifiers should permit paired Phantom Lighthouse <code>MemoryWrite</code> / <code>MemoryClose</code> guard instructions closing temporary PDAs back to the fee payer.</li>
                  <li>Fetch <code>GlobalRootHistory</code> via <code>fetchGlobalRootHistory(rpcUrl, 0)</code> (and derive authenticated height-26 witnesses with <code>CompactWalletStore.buildWitnessesFromTreeAndRoots</code> for instant spendability upon single-slot confirmation on Solana Mainnet), and prepend <code>buildAutoOpenPageInstructions</code> on direct transactions with calibrated tight CU limits.</li>
                  <li>Gateways (<code>audren-gateway/v1</code>) are strictly optional: submit via Direct Self-Pay, fund a one-time burner wallet for zero-gateway spends, or use any Gateway. In <code>hybrid</code> mode, when sponsored quota is exhausted, <code>/v1/fee-quote</code> automatically falls back to <code>self_paying</code> at the flat cost floor (<code>feeBps: 0</code>, <code>maxFeeBps: null</code>; treat <code>null</code> as uncapped flat floor, not 0 bps).</li>
                </ul>
                <div className={styles.cellFoot}>
                  <Link href="/gateways" className={styles.textLink}>
                    Operate a Gateway <ArrowRight size={13} />
                  </Link>
                  <Link href="/architecture" className={styles.textLink}>
                    Protocol specification <ArrowRight size={13} />
                  </Link>
                  <Link href="/architecture#quantum-readiness" className={styles.textLink}>
                    Quantum readiness <ArrowRight size={13} />
                  </Link>
                  <a href={AUDREN.cryptoResponseUrl} target="_blank" rel="noreferrer" className={styles.textLink}>
                    Post-Quantum Security Guide <ArrowUpRight size={13} />
                  </a>
                  <a href={AUDREN.engineeringReviewUrl} target="_blank" rel="noreferrer" className={styles.textLink}>
                    Engineering &amp; Scaling Review <ArrowUpRight size={13} />
                  </a>
                  <Link href="/compare" className={styles.textLink}>
                    Privacy comparison <ArrowRight size={13} />
                  </Link>
                  <Link href="/faq" className={styles.textLink}>
                    FAQ <ArrowRight size={13} />
                  </Link>
                  <a href="/llms-full.txt" className={styles.textLink}>
                    AI agent handbook (llms-full.txt) <ArrowUpRight size={13} />
                  </a>
                </div>
              </article>
            </div>
          </div>
        </section>

        {/* CLOSING */}
        <section className={styles.closing}>
          <div className={`container ${styles.closingInner}`}>
            <div>
              <h2>Inspect the on-chain specification.</h2>
              <p>
                Exact fixed &le;10 KiB account layouts, 27,166-R1CS BLS12-381 Groth16 constraints, 1-tx X-Wing KEM memos, and
                measured Compute Units.
              </p>
            </div>
            <div className={styles.closingActions}>
              <Link href="/architecture" className="btn-paper">
                Protocol specification
              </Link>
              <a href={AUDREN.githubCore} target="_blank" rel="noreferrer" className={styles.closingLink}>
                Apache-2.0 source <ArrowUpRight size={15} />
              </a>
            </div>
          </div>
        </section>
      </main>

      <SiteFooter current="developers" />
    </div>
  )
}
