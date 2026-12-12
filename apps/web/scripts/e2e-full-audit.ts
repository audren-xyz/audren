/**
 * End-to-end cryptographic & WASM prover audit check for `apps/web`.
 *
 * Verifies local key derivation, BIP-350 Bech32m `aud1...` / `audpq1...` address checksums,
 * versioned 72 B AEAD (106 B SoA) memo + X-Wing encryption/decryption, unified H = 26 forest path,
 * real WASM BLS12-381 Groth16 proving for `Transact` (`Tag 0x14`), and Mode 1 selective disclosure.
 */

import { ed25519 } from '@noble/curves/ed25519.js'
import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import {
  checkGatewayExecRouteCompatibility,
  decidePendingSubmissionResolution,
  ensureAllowedEscrowShard,
  getAllowedGatewayEscrowShards,
  parsePersistedPendingSubmission,
  pickAllowedEscrowShard,
  reconcileReceiptWithPendingOutcome,
  runMultiPassWalletSync,
  serializePersistedPendingSubmission,
} from '../lib/vault-ux-helpers'
import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  AUDREN_PROGRAM_ID,
  BUNDLE_KIND_DEPOSIT,
  CU_LIMIT_DEPOSIT,
  CU_LIMIT_EXEC_VIA_ESCROW_BASE,
  CU_LIMIT_TRANSACT_FULL_EXIT,
  CU_LIMIT_TRANSACT_PRIVATE,
  CU_LIMIT_TRANSACT_WITHDRAW,
  DEPOSIT_FLAG_DYNAMIC_MEMO,
  DEPOSIT_FLAG_FEE_FROM_AMOUNT,
  DEPOSIT_FLAG_NATIVE_SOL,
  DEPOSIT_FLAG_NEXT_KEM,
  DEPOSIT_FLAG_SEPARATE_RENT_PAYER,
  DYN_MEMO_MAGIC,
  MEMO_ENTRY_WIRE_LEN,
  OPEN_PAGE_WIRE_LEN,
  ROOT_RING_EPOCH,
  ROOT_RING_SLOT,
  TAG_DEPOSIT,
  TAG_TRIP_SOUNDNESS_CANARY,
  VK_ID_DEFAULT,
  WSOL_MINT,
  RedundantForest,
  audrenInstructionToSolana,
  base58Decode,
  buildDepositInstruction,
  buildExecViaEscrowInstruction,
  buildOpenPageInstruction,
  buildTransactInstruction,
  buildTripSoundnessCanaryInstruction,
  bytesEqual,
  computeDepositBundle,
  computeDepositUserPre,
  computeNoteCommitment,
  computeTransactCtxHash,
  deriveAssetId,
  deriveKeysFromSeed,
  deriveRootsPdaSync,
  deriveVaultAuthPdaSync,
  deriveVaultGuardPdaSync,
  encryptNoteMemo,
  encryptSelfNoteMemo,
  exportFullViewingKey,
  formatAudrenAddress,
  formatAudrenFullAddress,
  frFromBeBytesStrict,
  frToBeBytes,
  parseAudrenAddress,
  prepareDynamicSelfNoteMemo,
  recommendedDepositCuLimit,
  recommendedTransactCuLimit,
  tryDecryptMemoEntry,
  verifySelectiveDisclosureAgainstOnchainBundle,
  verifySelectiveDisclosureFieldConsistency,
  OPEN_PAGE_KIND_MEMO,
} from '../lib/audren-crypto'
import {
  CLASSIC_TOKEN_PROGRAM_ID,
  CompactWalletStore,
  POOL_MAGIC,
  POOL_STATE_LEN,
  PROTOCOL_VERSION,
  ROOT_HISTORY_LEN,
  ROOTS_MAGIC,
  TREE_MAGIC,
  TREE_STATE_LEN,
  TR_OFF_DIGITS,
  TR_OFF_LIVE_PEAKS,
  TR_OFF_MAGIC,
  TR_OFF_NEXT_BUNDLE,
  TR_OFF_NEXT_MEMO,
  TR_OFF_NF_COUNT,
  TR_OFF_POOL_ID,
  TR_OFF_STABLE_BUNDLE_INDEX,
  TR_OFF_STABLE_DIGITS,
  TR_OFF_STABLE_EPOCH_ID,
  TR_OFF_STABLE_PEAKS,
  TR_OFF_VERSION,
  RT_OFF_EPOCH_COUNT,
  RT_OFF_EPOCH_CURSOR,
  RT_OFF_EPOCH_INTERVAL,
  RT_OFF_MAGIC,
  RT_OFF_POOL_ID,
  RT_OFF_SLOT_COUNT,
  RT_OFF_SLOT_CURSOR,
  RT_OFF_SLOT_RING,
  RT_OFF_VERSION,
  base58Encode,
  computeAGlobalCompressed,
  deriveAssociatedTokenAddressSync,
  deriveEscrowPdaSync,
  selectInputNotes,
  type OwnedNote,
} from '@audren-xyz/sdk'
import {
  AudrenWasmProver,
  dummyInputWitness,
  dummyOutputWitness,
  proveJoinsplitInBrowser,
  type JoinSplitInputWitness,
  type JoinSplitOutputWitness,
  type JoinSplitWitness,
} from '../lib/audren-prover'
import {
  MAX_AUTO_CONSOLIDATION_ROUNDS,
  buildNotesFingerprint,
  checkExecFeeSafetyCeiling,
  collectAchievableSpendTotals,
  computeBestKaminoMergedBudget,
  computeSwapGrossMinOut,
  convergeInputSideExecFeeQuote,
  createConstantBudgetPositiveChangeFinder,
  createExactPositiveChangeFinder,
  createExactPositiveChangeFinderFromTotals,
  createKaminoMergedBudgetSpec,
  decodeCheckedRpcAccountsChunk,
  extractRpcProxyError,
  validateCheckedRpcAccountsAndOwners,
  extractSwapRouteIntermediateMints,
  formatKaminoMaxButtonLabel,
  isAmountTooSmallGatewayError,
  maxAutoConsolidationMerges,
  resolveExecInputSideFeePreview,
  resolveGatewayEffectiveMaxBatchPairs,
  resolveKaminoInputSideFeePreview,
  simulateKaminoConsolidatedSelection,
  solveExecMaxAcrossBudgets,
} from '../lib/max-fee-solver'
import { AUDREN } from '../lib/protocol'
import { compileKitV0Transaction, verifySignedTransactionMessageIntegrity } from '../lib/solana-wallet'
import {
  captureVaultClearToken,
  decryptCompactStoreEnvelope,
  decryptMintMetaEnvelope,
  encryptCompactStoreEnvelope,
  encryptMintMetaEnvelope,
  exportEncryptedVaultBackup,
  importEncryptedVaultBackup,
  isVaultClearTokenCurrent,
  loadEncryptedCompactStore,
  loadEncryptedMintMeta,
  saveEncryptedCompactStore,
  saveEncryptedMintMeta,
  type PersistedMintMeta,
} from '../lib/vault-storage'
import webWorker, { verifySignedScreeningSnapshot } from '../worker/index'

async function main() {
  const seed = new Uint8Array(32).fill(7)
  const keys = deriveKeysFromSeed(seed)
  const fvk = exportFullViewingKey(keys)

  // Verify canonical BIP-350 Bech32m `aud1...` (short) & `audpq1...` (full X-Wing) codecs & typo rejection
  if (!keys.shortAddress.startsWith('aud1') || keys.shortAddress.length !== 114) {
    throw new Error(`Expected 114-char Bech32m aud1 address, got ${keys.shortAddress.length}`)
  }
  if (!keys.fullAddress.startsWith('audpq1')) {
    throw new Error(`Expected audpq1 full address, got ${keys.fullAddress.slice(0, 12)}`)
  }
  const parsedShort = parseAudrenAddress(keys.shortAddress)
  const parsedFull = parseAudrenAddress(keys.fullAddress)
  if (parsedShort.kind !== 'compact' || parsedFull.kind !== 'full') {
    throw new Error('Unexpected parsed address kinds')
  }
  if (formatAudrenAddress(parsedShort.spendPk, parsedShort.kemKeyHash) !== keys.shortAddress) {
    throw new Error('Bech32m aud1 round-trip mismatch')
  }
  if (formatAudrenFullAddress(parsedFull.spendPk, parsedFull.xwingPk) !== keys.fullAddress) {
    throw new Error('Bech32m audpq1 round-trip mismatch')
  }
  const typoAddr =
    keys.shortAddress.slice(0, -1) + (keys.shortAddress.endsWith('q') ? 'p' : 'q')
  let typoRejected = false
  try {
    parseAudrenAddress(typoAddr)
  } catch {
    typoRejected = true
  }
  if (!typoRejected) {
    throw new Error('Bech32m checksum failed to reject 1-character typo')
  }

  const mint = base58Decode(WSOL_MINT)
  const assetId = deriveAssetId(mint)
  const amount = 5_000_000n

  // X-Wing hybrid PQ 3rd-party note memo encryption/decryption
  const encXw = encryptNoteMemo(keys.fullAddress, amount, mint)
  if (encXw.memoEntry.byteLength !== MEMO_ENTRY_WIRE_LEN || encXw.kemCt.byteLength !== 1120) {
    throw new Error(`Expected ${MEMO_ENTRY_WIRE_LEN} B memo + 1120 B X-Wing capsule`)
  }
  const stealthOwner = frFromBeBytesStrict(encXw.stealthOwner)
  const blinding = frFromBeBytesStrict(encXw.blinding)
  const tweak = frFromBeBytesStrict(encXw.tweak)
  const commitment = computeNoteCommitment(stealthOwner, assetId, amount, blinding)
  const userPre = computeDepositUserPre(stealthOwner, blinding)
  const bundleLeaf = computeDepositBundle(userPre, assetId, amount, 0n)

  const dec = tryDecryptMemoEntry(fvk, encXw.memoEntry, encXw.kemCt, false, false)
  if (!dec || dec.amount !== amount) {
    throw new Error('106 B + 1,120 B X-Wing memo decryption/verification mismatch')
  }

  // Build H=26 RedundantForest witness for Deposit bundle #0
  const forest = new RedundantForest()
  forest.append(bundleLeaf)
  const path = forest.witness(0n)
  const peaksFr = forest.peaks

  const wasmBytes = await readFile(resolve(process.cwd(), 'public/wasm/audren_circuits.wasm'))
  const pkUncompressed = await readFile(resolve(process.cwd(), 'public/wasm/audren_joinsplit.upk'))
  const workerPinSrc = await readFile(resolve(process.cwd(), 'public/wasm/prover-worker.js'), 'utf8')
  const workerShaMatch = workerPinSrc.match(/CANONICAL_WASM_SHA256\s*=\s*\n?\s*'([0-9a-f]{64})'/)
  if (!workerShaMatch) {
    throw new Error('prover-worker.js missing CANONICAL_WASM_SHA256 pin')
  }
  const actualWasmSha = createHash('sha256').update(wasmBytes).digest('hex')
  if (actualWasmSha !== workerShaMatch[1]) {
    throw new Error(
      `public/wasm/audren_circuits.wasm SHA-256 mismatch: got ${actualWasmSha}, expected ${workerShaMatch[1]}`,
    )
  }
  const prover = await AudrenWasmProver.init({ wasmBytes, pkUncompressed, verifyWasmHash: false })
  const selfOut = encryptSelfNoteMemo(fvk, amount, mint)
  const ctxHash = computeTransactCtxHash({
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    outputMask: 0b001,
    kemMask: 0,
    assetMode: ASSET_MODE_PRIVATE,
    unwrapWsol: false,
    publicAssetId: new Uint8Array(32),
    publicAmountOut: 0n,
    relayerFeeAmount: 0n,
    memosBytes: selfOut.memoEntry,
  })
  const sampleWitness: JoinSplitWitness = {
    peaks: peaksFr,
    txAssetId: assetId,
    publicAssetId: 0n,
    publicAmountOut: 0n,
    relayerFeeAmount: 0n,
    ctxHash,
    omitNf1: false,
    inputs: [
      {
        isDummy: false,
        spendSk: keys.spendSk,
        tweak,
        assetId,
        amount,
        blinding,
        bundleKind: BUNDLE_KIND_DEPOSIT,
        slotInBundle: 0,
        bundleIndex: 0n,
        sibA: 0n,
        sibB: 0n,
        sibC: 0n,
        producerNf0: 0n,
        execOtherOutAmount: 0n,
        execOtherRfdAmount: 0n,
        merklePath: path,
      } satisfies JoinSplitInputWitness,
      dummyInputWitness(keys.spendSk, assetId, 11n),
    ],
    outputs: [
      {
        isActive: true,
        stealthOwner: frFromBeBytesStrict(selfOut.stealthOwner),
        assetId,
        amount,
        blinding: frFromBeBytesStrict(selfOut.blinding),
      } satisfies JoinSplitOutputWitness,
      dummyOutputWitness(assetId),
      dummyOutputWitness(assetId),
    ],
  }
  const t0 = performance.now()
  const proved = prover.prove(sampleWitness)
  const ms = Math.round(performance.now() - t0)
  if (proved.proof192.byteLength !== 192) {
    throw new Error(`Expected 192-byte Groth16 proof, got ${proved.proof192.byteLength}`)
  }

  // Empirical regression test: proveJoinsplitInBrowser transfers wb.buffer & s.buffer
  {
    const g = globalThis as unknown as { Worker?: typeof Worker }
    const origWorker = g.Worker
    let detachedWitnessObserved = false
    let detachedSeedObserved = false
    class StructuredCloneTransferMockWorker {
      onmessage: ((ev: MessageEvent) => void) | null = null
      onerror: ((ev: ErrorEvent) => void) | null = null
      onmessageerror: (() => void) | null = null
      postMessage(msg: { id: number; witnessBytes?: Uint8Array; seed32?: Uint8Array }, transfer?: Transferable[]) {
        const cloned = structuredClone(msg, transfer ? { transfer } : undefined)
        detachedWitnessObserved = (msg.witnessBytes?.byteLength ?? -1) === 0
        detachedSeedObserved = (msg.seed32?.byteLength ?? -1) === 0
        queueMicrotask(() => {
          this.onmessage?.({
            data: { id: cloned.id, ok: true, result: proved, elapsedMs: 12 },
          } as MessageEvent)
        })
      }
      terminate() {}
    }
    try {
      g.Worker = StructuredCloneTransferMockWorker as unknown as typeof Worker
      const browserProved = await proveJoinsplitInBrowser(sampleWitness, new Uint8Array(32).fill(0x55))
      if (!detachedWitnessObserved || !detachedSeedObserved) {
        throw new Error('Expected structuredClone transfer to genuinely detach witnessBytes and seed32 ArrayBuffers')
      }
      if (
        browserProved.result.proof192.byteLength !== 192 ||
        !bytesEqual(browserProved.result.proof192, proved.proof192) ||
        browserProved.elapsedMs !== 12
      ) {
        throw new Error('proveJoinsplitInBrowser returned mismatched proof after detached buffer transfer')
      }
    } finally {
      if (origWorker === undefined) delete g.Worker
      else g.Worker = origWorker
    }
  }

  // Mode 1 SelectiveDisclosureProof verification against Deposit bundle leaf
  const validSdp = {
    recipientSpendPk: keys.spendPkBytes,
    mint,
    amount,
    tweak: encXw.tweak,
    effectiveBlinding: encXw.blinding,
    stealthOwner: encXw.stealthOwner,
    commitment: frToBeBytes(commitment),
    bundleIndex: 0n,
    slotInBundle: 0,
  }
  if (
    !verifySelectiveDisclosureFieldConsistency(validSdp) ||
    !verifySelectiveDisclosureAgainstOnchainBundle(validSdp, frToBeBytes(bundleLeaf), null)
  ) {
    throw new Error('SelectiveDisclosureProof failed on valid Deposit bundle')
  }
  // Reject forged u64::MAX + 1 amount
  if (verifySelectiveDisclosureFieldConsistency({ ...validSdp, amount: 0x1_0000_0000_0000_0000n })) {
    throw new Error('SelectiveDisclosureProof failed to reject amount > u64::MAX')
  }

  // Verify v2.0.0 register, canonical rootsPda, prover-worker.js pins, tight CU limits, & Tx v1 compilation
  if (AUDREN.version !== '2.0.0' || AUDREN.releaseTag !== 'v2.0.0') {
    throw new Error(`Expected AUDREN version 2.0.0 / v2.0.0, got ${AUDREN.version} / ${AUDREN.releaseTag}`)
  }
  const derivedRoots = deriveRootsPdaSync(0, AUDREN_PROGRAM_ID)
  if (derivedRoots.address !== AUDREN.rootsPda) {
    throw new Error(
      `rootsPda mismatch: expected ${AUDREN.rootsPda}, got ${derivedRoots.address}`,
    )
  }

  const workerSrc = await readFile(resolve(process.cwd(), 'public/wasm/prover-worker.js'), 'utf8')
  if (
    !workerSrc.includes('?v=b40616d4') ||
    !workerSrc.includes('CANONICAL_WASM_BYTES') ||
    !workerSrc.includes('WebAssembly.RuntimeError') ||
    !workerSrc.includes('CANONICAL_WASM_SHA256') ||
    !workerSrc.includes('pkPtr, pkBytes.byteLength).fill(0)') ||
    !workerSrc.includes('oPtr, PROVE_OUTPUT_BYTES).fill(0)')
  ) {
    throw new Error('prover-worker.js missing b40616d4 cache-buster, byte-length check, RuntimeError reset, WASM SHA-256 pin, or pkPtr/oPtr scrub')
  }
  const vaultAuthPda = deriveVaultAuthPdaSync(0, AUDREN_PROGRAM_ID).address
  const wsolVaultAta = deriveAssociatedTokenAddressSync(vaultAuthPda, WSOL_MINT, CLASSIC_TOKEN_PROGRAM_ID).address
  const sampleIx = buildTransactInstruction({
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    outputMask: 0b111,
    kemMask: 0,
    rootRingKind: ROOT_RING_SLOT,
    rootRingIdx: 0,
    payer: AUDREN.mainnetRelayer,
    proof192: proved.proof192,
    nf0: proved.nf0,
    nf1: proved.nf1,
    cm0: proved.cm0,
    cm1: proved.cm1,
    cm2: proved.cm2,
    bInner: proved.bInner,
    publicAmountOut: 0n,
    relayerFeeAmount: 0n,
    memos: [selfOut.memoEntry, selfOut.memoEntry, selfOut.memoEntry],
    bundleSeq: 0n,
    siblingSeq: 0n,
    subrootSeq: 0n,
    memoSeq: 0n,
    nfPageSeq: 0n,
  })
  if (sampleIx.accounts[2]?.pubkey !== AUDREN.rootsPda || !sampleIx.accounts[2].isWritable) {
    throw new Error('Private Transact accounts[2] must be writable canonical rootsPda')
  }
  const fullExitIx = buildTransactInstruction({
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    outputMask: 0,
    kemMask: 0,
    rootRingKind: ROOT_RING_EPOCH,
    rootRingIdx: 0,
    payer: AUDREN.mainnetRelayer,
    proof192: proved.proof192,
    nf0: proved.nf0,
    nf1: proved.nf1,
    cm0: proved.cm0,
    cm1: proved.cm1,
    cm2: proved.cm2,
    bInner: proved.bInner,
    publicAmountOut: amount,
    relayerFeeAmount: 0n,
    memos: [],
    bundleSeq: 0n,
    siblingSeq: 0n,
    subrootSeq: 0n,
    memoSeq: 0n,
    nfPageSeq: 0n,
    publicOutflow: {
      mint: WSOL_MINT,
      vaultAta: wsolVaultAta,
      tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
      recipient: AUDREN.mainnetRelayer,
      unwrapWsol: true,
    },
  })
  if (fullExitIx.accounts[2]?.pubkey !== AUDREN.rootsPda || fullExitIx.accounts[2].isWritable) {
    throw new Error('Full-exit Transact (outputMask=0) accounts[2] must be read-only rootsPda')
  }
  const expectedWsolGuard = deriveVaultGuardPdaSync(0, WSOL_MINT, AUDREN_PROGRAM_ID).address
  if (!fullExitIx.accounts.some((a) => a.pubkey === expectedWsolGuard && a.isWritable)) {
    throw new Error('Public Transact must include writable VaultGuard PDA')
  }
  // Verify TripSoundnessCanary (Tag 0x18) builder + PQ self-memos
  const canaryIx = buildTripSoundnessCanaryInstruction({
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    proof192: new Uint8Array(192),
  })
  if (canaryIx.data[0] !== TAG_TRIP_SOUNDNESS_CANARY || canaryIx.data.byteLength !== 198 || canaryIx.accounts.length !== 1) {
    throw new Error(`Invalid TripSoundnessCanary instruction shape (tag=${canaryIx.data[0]}, len=${canaryIx.data.byteLength}, accs=${canaryIx.accounts.length})`)
  }
  const selfMemo = encryptSelfNoteMemo(fvk, amount, mint, undefined, new Uint8Array(32).fill(0x21))
  const decSelf = tryDecryptMemoEntry(fvk, selfMemo.memoEntry, null, false, false)
  if (!decSelf || decSelf.amount !== amount) {
    throw new Error('PQ self-memo round-trip verification failed')
  }
  const dynSelf = prepareDynamicSelfNoteMemo(fvk, new Uint8Array(32).fill(0x31))
  const dynMaskPayload = new Uint8Array(72)
  dynMaskPayload.set(new TextEncoder().encode(DYN_MEMO_MAGIC), 0)
  new DataView(dynMaskPayload.buffer).setBigUint64(8, amount, true)
  dynMaskPayload.set(mint, 16)
  for (let i = 0; i < 72; i++) dynMaskPayload[i] = dynMaskPayload[i]! ^ dynSelf.dynMask72[i]!
  const dynWire = new Uint8Array(106)
  dynWire.set(dynSelf.dynMemoHead, 0)
  dynWire.set(dynMaskPayload, 34)
  const decDyn = tryDecryptMemoEntry(fvk, dynWire, null, true, false)
  if (!decDyn || decDyn.amount !== amount) {
    throw new Error('PQ dynamic self-memo round-trip verification failed')
  }
  if (
    recommendedDepositCuLimit() !== CU_LIMIT_DEPOSIT ||
    recommendedTransactCuLimit({ assetMode: ASSET_MODE_PUBLIC, outputMask: 0 }) !==
      CU_LIMIT_TRANSACT_FULL_EXIT ||
    recommendedTransactCuLimit({ assetMode: ASSET_MODE_PUBLIC, outputMask: 1 }) !==
      CU_LIMIT_TRANSACT_WITHDRAW ||
    recommendedTransactCuLimit({ assetMode: ASSET_MODE_PRIVATE, outputMask: 0b111 }) !==
      CU_LIMIT_TRANSACT_PRIVATE
  ) {
    throw new Error('Calibrated CU limit helpers drifted from canonical v2.0.0 budgets')
  }

  const v0Wire = compileKitV0Transaction({
    feePayer: AUDREN.mainnetRelayer,
    recentBlockhash: '11111111111111111111111111111111',
    lastValidBlockHeight: 1n,
    instructions: [audrenInstructionToSolana(sampleIx)],
    computeUnitLimit: CU_LIMIT_TRANSACT_PRIVATE,
    
  })
  if (v0Wire.byteLength > 4096) {
    throw new Error(`Direct Self-Pay Transact exceeded Solana Tx v1 4,096 B (${v0Wire.byteLength} B)`)
  }

  // Verify SEO canonical redirects (www -> apex, non-slash -> 301 slash, agent aliases) & Accept: text/markdown negotiation
  const seoAssetsEnv = {
    CANONICAL_HOST: 'audren.xyz',
    ASSETS: {
      fetch: async (req: Request) => {
        const p = new URL(req.url).pathname
        if (p === '/llms.txt') {
          return new Response('# Audren Index\n', {
            status: 200,
            headers: { 'content-type': 'text/plain; charset=utf-8' },
          })
        }
        if (p === '/llms-full.txt') {
          return new Response('# Audren Full Spec\n', {
            status: 200,
            headers: { 'content-type': 'text/plain; charset=utf-8' },
          })
        }
        return new Response('<html><body>Audren</body></html>', {
          status: 200,
          headers: { 'content-type': 'text/html; charset=utf-8' },
        })
      },
    },
  }
  const wwwRes = await webWorker.fetch(new Request('https://www.audren.xyz/developers/?x=1'), seoAssetsEnv)
  if (wwwRes.status !== 301 || wwwRes.headers.get('location') !== 'https://audren.xyz/developers/?x=1') {
    throw new Error(`Expected 301 www -> apex redirect, got ${wwwRes.status} -> ${wwwRes.headers.get('location')}`)
  }
  const slashRes = await webWorker.fetch(new Request('https://audren.xyz/developers?ref=agent'), seoAssetsEnv)
  if (slashRes.status !== 301 || slashRes.headers.get('location') !== 'https://audren.xyz/developers/?ref=agent') {
    throw new Error(`Expected 301 trailing-slash redirect, got ${slashRes.status} -> ${slashRes.headers.get('location')}`)
  }
  const wellKnownLlms = await webWorker.fetch(new Request('https://audren.xyz/.well-known/llms.txt'), seoAssetsEnv)
  if (wellKnownLlms.status !== 301 || wellKnownLlms.headers.get('location') !== 'https://audren.xyz/llms.txt') {
    throw new Error(`Expected 301 /.well-known/llms.txt -> /llms.txt, got ${wellKnownLlms.status}`)
  }
  const mdHome = await webWorker.fetch(
    new Request('https://audren.xyz/', { headers: { accept: 'text/markdown, text/html;q=0.9' } }),
    seoAssetsEnv,
  )
  if (
    mdHome.status !== 200 ||
    !mdHome.headers.get('content-type')?.startsWith('text/markdown') ||
    mdHome.headers.get('x-content-source') !== '/llms.txt' ||
    mdHome.headers.get('vary') !== 'Accept' ||
    !(await mdHome.text()).includes('# Audren Index')
  ) {
    throw new Error(`Accept: text/markdown on / did not return /llms.txt markdown cleanly`)
  }
  const mdSub = await webWorker.fetch(
    new Request('https://audren.xyz/developers/', { headers: { accept: 'text/markdown' } }),
    seoAssetsEnv,
  )
  if (
    mdSub.status !== 200 ||
    !mdSub.headers.get('content-type')?.startsWith('text/markdown') ||
    mdSub.headers.get('x-content-source') !== '/llms-full.txt' ||
    !(await mdSub.text()).includes('# Audren Full Spec')
  ) {
    throw new Error(`Accept: text/markdown on /developers/ did not return /llms-full.txt markdown cleanly`)
  }
  const browserHtml = await webWorker.fetch(
    new Request('https://audren.xyz/', {
      headers: { accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8' },
    }),
    seoAssetsEnv,
  )
  if (
    browserHtml.status !== 200 ||
    !browserHtml.headers.get('content-type')?.startsWith('text/html') ||
    browserHtml.headers.get('vary') !== 'Accept'
  ) {
    throw new Error(`Browser Accept: text/html on / did not preserve HTML + Vary: Accept`)
  }
  const curlStar = await webWorker.fetch(
    new Request('https://audren.xyz/', { headers: { accept: '*/*' } }),
    seoAssetsEnv,
  )
  if (curlStar.status !== 200 || !curlStar.headers.get('content-type')?.startsWith('text/html')) {
    throw new Error(`Accept: */* on / must return HTML, not markdown`)
  }

  // Verify apps/web worker CSRF guard, security headers, and swap route clamps
  const dummyEnv = {
    ASSETS: { fetch: async () => new Response('not found', { status: 404 }) },
  }
  const ctReject = await webWorker.fetch(
    new Request('https://audren.xyz/api/devnet/deposit', {
      method: 'POST',
      headers: { 'content-type': 'text/plain', origin: 'https://audren.xyz' },
      body: '{}',
    }),
    dummyEnv,
  )
  if (ctReject.status !== 415) {
    throw new Error(`Expected 415 for non-JSON POST /api/*, got ${ctReject.status}`)
  }
  if (
    ctReject.headers.get('x-content-type-options') !== 'nosniff' ||
    ctReject.headers.get('referrer-policy') !== 'no-referrer' ||
    !ctReject.headers.get('strict-transport-security')?.includes('max-age=')
  ) {
    throw new Error('jsonResponse missing required security headers')
  }
  const csrfReject = await webWorker.fetch(
    new Request('https://audren.xyz/api/devnet/deposit', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'https://evil.example',
        'sec-fetch-site': 'cross-site',
      },
      body: '{}',
    }),
    dummyEnv,
  )
  if (csrfReject.status !== 403) {
    throw new Error(`Expected 403 for cross-origin POST /api/*, got ${csrfReject.status}`)
  }
  const missingOriginReject = await webWorker.fetch(
    new Request('https://audren.xyz/api/devnet/deposit', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    }),
    dummyEnv,
  )
  if (missingOriginReject.status !== 403) {
    throw new Error(`Expected 403 when both Origin and Sec-Fetch-Site are absent, got ${missingOriginReject.status}`)
  }

  // Verify /api/rpc/send accepts 22-byte v2 OpenPage (0x11) and rejects truncated 14-byte OpenPage
  const openPage22 = buildOpenPageInstruction({
    payer: AUDREN.mainnetRelayer,
    pageKind: OPEN_PAGE_KIND_MEMO,
    poolId: 0,
    pageSeq: 1n,
    maxPayerDeficit: 0n,
  })
  if (openPage22.data.byteLength !== OPEN_PAGE_WIRE_LEN) {
    throw new Error(`Expected ${OPEN_PAGE_WIRE_LEN}-byte OpenPage, got ${openPage22.data.byteLength}`)
  }
  const tx22 = compileKitV0Transaction({
    feePayer: AUDREN.mainnetRelayer,
    recentBlockhash: '11111111111111111111111111111111',
    lastValidBlockHeight: 1n,
    instructions: [audrenInstructionToSolana(openPage22)],
    computeUnitLimit: 60_000,
  })
  const openPage14 = { ...openPage22, data: openPage22.data.slice(0, 14) }
  const tx14 = compileKitV0Transaction({
    feePayer: AUDREN.mainnetRelayer,
    recentBlockhash: '11111111111111111111111111111111',
    lastValidBlockHeight: 1n,
    instructions: [audrenInstructionToSolana(openPage14)],
    computeUnitLimit: 60_000,
  })
  const envWithDummyRpc = { ...dummyEnv, MAINNET_RPC_URL: 'https://rpc.example.invalid' }
  const res14 = await webWorker.fetch(
    new Request('https://audren.xyz/api/rpc/send', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'https://audren.xyz',
        'sec-fetch-site': 'same-origin',
      },
      body: JSON.stringify({ cluster: 'mainnet', transactionB64: Buffer.from(tx14).toString('base64') }),
    }),
    envWithDummyRpc,
  )
  if (res14.status !== 403) {
    throw new Error(`Expected 403 for truncated 14-byte OpenPage on /api/rpc/send, got ${res14.status}`)
  }
  const origFetch = globalThis.fetch
  const tx22ExpectedSig = base58Encode(tx22.subarray(1, 65))
  try {
    globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
      const rpcBody = JSON.parse(String(init?.body ?? '{}')) as { method?: string }
      if (rpcBody.method === 'getGenesisHash') {
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 1, result: '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d' }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        )
      }
      if (rpcBody.method === 'getSignatureStatuses') {
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            result: { value: [{ slot: 123_456, err: null, confirmationStatus: 'confirmed' }] },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        )
      }
      return new Response(
        JSON.stringify({ jsonrpc: '2.0', id: 1, result: tx22ExpectedSig }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      )
    }) as typeof fetch
    const res22 = await webWorker.fetch(
      new Request('https://audren.xyz/api/rpc/send', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://audren.xyz',
          'sec-fetch-site': 'same-origin',
        },
        body: JSON.stringify({ cluster: 'mainnet', transactionB64: Buffer.from(tx22).toString('base64') }),
      }),
      envWithDummyRpc,
    )
    if (res22.status !== 200) {
      throw new Error(`Expected 200 for canonical 22-byte OpenPage on /api/rpc/send, got ${res22.status}`)
    }
    // Regression: spoofed RPC signature MUST return 504 pending with localSig (never 200)
    globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
      const rpcBody = JSON.parse(String(init?.body ?? '{}')) as { method?: string }
      if (rpcBody.method === 'getGenesisHash') {
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 1, result: '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d' }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        )
      }
      return new Response(
        JSON.stringify({ jsonrpc: '2.0', id: 1, result: '5SpoofedWrongSig111111111111111111111111111' }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      )
    }) as typeof fetch
    const resSpoofed = await webWorker.fetch(
      new Request('https://audren.xyz/api/rpc/send', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://audren.xyz',
          'sec-fetch-site': 'same-origin',
        },
        body: JSON.stringify({ cluster: 'mainnet', transactionB64: Buffer.from(tx22).toString('base64') }),
      }),
      envWithDummyRpc,
    )
    const spoofedJson = (await resSpoofed.json().catch(() => ({}))) as {
      signature?: string
      timedOut?: boolean
      broadcasted?: boolean
    }
    if (
      resSpoofed.status !== 504 ||
      spoofedJson.signature !== tx22ExpectedSig ||
      spoofedJson.timedOut !== true ||
      spoofedJson.broadcasted === false
    ) {
      throw new Error(
        `Expected 504 with localSig on mismatched sendTransaction result, got ${resSpoofed.status} ${JSON.stringify(spoofedJson)}`,
      )
    }
    // Regression: AlreadyProcessed (-32002) MUST return 503 BROADCAST_AMBIGUOUS with localSig (NOT 422 broadcasted:false)
    globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
      const rpcBody = JSON.parse(String(init?.body ?? '{}')) as { method?: string }
      if (rpcBody.method === 'getGenesisHash') {
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 1, result: '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d' }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        )
      }
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          error: {
            code: -32002,
            message: 'Transaction simulation failed: This transaction has already been processed',
            data: { err: 'AlreadyProcessed', logs: [] },
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      )
    }) as typeof fetch
    const resAlready = await webWorker.fetch(
      new Request('https://audren.xyz/api/rpc/send', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://audren.xyz',
          'sec-fetch-site': 'same-origin',
        },
        body: JSON.stringify({ cluster: 'mainnet', transactionB64: Buffer.from(tx22).toString('base64') }),
      }),
      envWithDummyRpc,
    )
    const alreadyJson = (await resAlready.json().catch(() => ({}))) as {
      code?: string
      signature?: string
      broadcasted?: boolean
    }
    if (
      resAlready.status !== 503 ||
      alreadyJson.code !== 'BROADCAST_AMBIGUOUS' ||
      alreadyJson.signature !== tx22ExpectedSig ||
      alreadyJson.broadcasted === false
    ) {
      throw new Error(
        `Expected 503 BROADCAST_AMBIGUOUS on AlreadyProcessed, got ${resAlready.status} ${JSON.stringify(alreadyJson)}`,
      )
    }
    // Regression: getGenesisHash JSON-RPC error on primary MUST fail over to fallback URL
    let fallbackUsed = false
    globalThis.fetch = (async (url: RequestInfo | URL, init?: RequestInit) => {
      const urlStr = String(url)
      const rpcBody = JSON.parse(String(init?.body ?? '{}')) as { method?: string }
      if (urlStr.includes('primary-genesis-err.example.invalid')) {
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 1, error: { code: -32005, message: 'Node behind' } }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        )
      }
      fallbackUsed = true
      if (rpcBody.method === 'getGenesisHash') {
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 1, result: '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d' }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        )
      }
      if (rpcBody.method === 'getSignatureStatuses') {
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            result: { value: [{ slot: 123_457, err: null, confirmationStatus: 'confirmed' }] },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        )
      }
      return new Response(
        JSON.stringify({ jsonrpc: '2.0', id: 1, result: tx22ExpectedSig }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      )
    }) as typeof fetch
    const resFailover = await webWorker.fetch(
      new Request('https://audren.xyz/api/rpc/send', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://audren.xyz',
          'sec-fetch-site': 'same-origin',
        },
        body: JSON.stringify({ cluster: 'mainnet', transactionB64: Buffer.from(tx22).toString('base64') }),
      }),
      {
        ...envWithDummyRpc,
        MAINNET_RPC_URL: 'https://primary-genesis-err.example.invalid',
        MAINNET_RPC_FALLBACK_URL: 'https://fallback-genesis-ok.example.invalid',
      },
    )
    if (resFailover.status !== 200 || !fallbackUsed) {
      throw new Error(
        `Expected 200 failover when primary getGenesisHash returns JSON-RPC error, got ${resFailover.status} fallbackUsed=${fallbackUsed}`,
      )
    }
    // Regression: explicit empty/null cluster MUST return 400 INVALID_CLUSTER
    const resEmptyClusterQuery = await webWorker.fetch(
      new Request('https://audren.xyz/api/rpc/blockhash?cluster=', { method: 'GET' }),
      envWithDummyRpc,
    )
    const resNullClusterBody = await webWorker.fetch(
      new Request('https://audren.xyz/api/rpc/send', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://audren.xyz',
          'sec-fetch-site': 'same-origin',
        },
        body: JSON.stringify({ cluster: null, transactionB64: Buffer.from(tx22).toString('base64') }),
      }),
      envWithDummyRpc,
    )
    if (resEmptyClusterQuery.status !== 400 || resNullClusterBody.status !== 400) {
      throw new Error(
        `Expected 400 INVALID_CLUSTER for empty/null cluster, got query=${resEmptyClusterQuery.status} body=${resNullClusterBody.status}`,
      )
    }
    // Wrong-cluster genesis hash MUST fail closed 503 RPC_CLUSTER_MISMATCH before sendTransaction
    let sentOnMismatch = false
    globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
      const rpcBody = JSON.parse(String(init?.body ?? '{}')) as { method?: string }
      if (rpcBody.method === 'getGenesisHash') {
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 1, result: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG' }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        )
      }
      if (rpcBody.method === 'sendTransaction') sentOnMismatch = true
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: null }), { status: 200 })
    }) as typeof fetch
    const resMismatch = await webWorker.fetch(
      new Request('https://audren.xyz/api/rpc/send', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://audren.xyz',
          'sec-fetch-site': 'same-origin',
        },
        body: JSON.stringify({ cluster: 'mainnet', transactionB64: Buffer.from(tx22).toString('base64') }),
      }),
      { ...envWithDummyRpc, MAINNET_RPC_URL: 'https://wrong-cluster-rpc.example.invalid' },
    )
    const mismatchJson = (await resMismatch.json().catch(() => ({}))) as { code?: string }
    if (resMismatch.status !== 503 || mismatchJson.code !== 'RPC_CLUSTER_MISMATCH' || sentOnMismatch) {
      throw new Error(
        `Expected 503 RPC_CLUSTER_MISMATCH with 0 broadcasts on wrong genesis, got ${resMismatch.status}/${mismatchJson.code} sent=${sentOnMismatch}`,
      )
    }
  } finally {
    globalThis.fetch = origFetch
  }

  // Layer 1 signed-snapshot depositor screening on Tag 0x12 Deposit in /api/rpc/send
  const screenSk = new Uint8Array(32).fill(0x42)
  const screenPk = ed25519.getPublicKey(screenSk)
  const screenPkHex = Buffer.from(screenPk).toString('hex')
  const nowSec = Math.floor(Date.now() / 1000)
  const blockedDepositor = AUDREN.mainnetRelayer
  const payloadObj = {
    addresses: [blockedDepositor],
    schema: 'audren-gateway-screen-v1',
    sources: ['ofac-sdn'],
    updatedAt: nowSec - 60,
    verifiedAt: nowSec - 30,
    version: 1,
  }
  const canonicalMsg = new TextEncoder().encode(
    `audren-gateway-screen-v1\n${JSON.stringify(payloadObj)}`,
  )
  const screenSigHex = Buffer.from(ed25519.sign(canonicalMsg, screenSk)).toString('hex')
  const signedSnapJson = JSON.stringify({ ...payloadObj, signatureHex: screenSigHex })
  const verifyOk = verifySignedScreeningSnapshot(signedSnapJson, screenPkHex, 3600, nowSec)
  if (!verifyOk.ok || !verifyOk.blockedSet.has(blockedDepositor)) {
    throw new Error('verifySignedScreeningSnapshot failed on valid Ed25519 snapshot')
  }
  const verifyStale = verifySignedScreeningSnapshot(signedSnapJson, screenPkHex, 10, nowSec)
  if (verifyStale.ok) {
    throw new Error('verifySignedScreeningSnapshot must reject stale snapshot')
  }

  const depIx = buildDepositInstruction({
    poolId: 0,
    depositor: blockedDepositor,
    nativeSol: true,
    mint: WSOL_MINT,
    sourceAccount: blockedDepositor,
    vaultAta: wsolVaultAta,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
    amount,
    userPre: frToBeBytes(userPre),
    memo106: selfMemo.memoEntry,
    bundleSeq: 0n,
    subrootSeq: 0n,
    memoSeq: 0n,
  })
  const depWire = compileKitV0Transaction({
    feePayer: blockedDepositor,
    recentBlockhash: '11111111111111111111111111111111',
    lastValidBlockHeight: 1n,
    instructions: [audrenInstructionToSolana(depIx)],
    computeUnitLimit: CU_LIMIT_DEPOSIT,
    
  })
  const envWithScreening = {
    ...envWithDummyRpc,
    SCREENING_ENABLED: 'true',
    SCREENING_LIST_URL: 'r2://screening-v1.json',
    SCREENING_SIGNING_PUBKEY_HEX: screenPkHex,
    SCREENING_MAX_AGE_SEC: '3600',
    SCREENING_BUCKET: {
      get: async (key: string) =>
        key === 'screening-v1.json' ? { text: async () => signedSnapJson } : null,
    },
  }
  const blockedRes = await webWorker.fetch(
    new Request('https://audren.xyz/api/rpc/send', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'https://audren.xyz',
        'sec-fetch-site': 'same-origin',
      },
      body: JSON.stringify({ cluster: 'mainnet', transactionB64: Buffer.from(depWire).toString('base64') }),
    }),
    envWithScreening,
  )
  const blockedText = await blockedRes.text()
  if (
    blockedRes.status !== 403 ||
    !blockedText.includes('POLICY_DENIED') ||
    blockedText.includes(blockedDepositor) ||
    blockedText.includes('ofac')
  ) {
    throw new Error(`Expected opaque 403 POLICY_DENIED for blocked depositor, got ${blockedRes.status}: ${blockedText}`)
  }

  const envWithMissingScreening = {
    ...envWithDummyRpc,
    SCREENING_ENABLED: 'true',
    SCREENING_LIST_URL: 'r2://missing.json',
    SCREENING_SIGNING_PUBKEY_HEX: screenPkHex,
    SCREENING_BUCKET: { get: async () => null },
  }
  const unavailRes = await webWorker.fetch(
    new Request('https://audren.xyz/api/rpc/send', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'https://audren.xyz',
        'sec-fetch-site': 'same-origin',
      },
      body: JSON.stringify({ cluster: 'mainnet', transactionB64: Buffer.from(depWire).toString('base64') }),
    }),
    envWithMissingScreening,
  )
  if (unavailRes.status !== 503) {
    throw new Error(`Expected fail-closed 503 SCREENING_UNAVAILABLE when snapshot missing, got ${unavailRes.status}`)
  }

  // Regression: Tag 0x14 Transact (ASSET_MODE_PUBLIC) must screen relayer_fee_acc when relayerFeeAmount > 0
  const cleanPayer = '3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV'
  const cleanRecipient = 'H2JcTKgrP5Hqj7v2hTuz5u6Tt1VB8yrznotT62hhp3vY'
  const feeAccScreenIx = buildTransactInstruction({
    payer: cleanPayer,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    outputMask: 0,
    kemMask: 0,
    rootRingKind: ROOT_RING_SLOT,
    rootRingIdx: 0,
    proof192: new Uint8Array(192).fill(1),
    nf0: new Uint8Array(32).fill(2),
    nf1: new Uint8Array(32),
    cm0: new Uint8Array(32),
    cm1: new Uint8Array(32),
    cm2: new Uint8Array(32),
    bInner: new Uint8Array(32),
    publicAmountOut: 1n,
    relayerFeeAmount: 100_000n,
    memos: [],
    bundleSeq: 0n,
    siblingSeq: 0n,
    subrootSeq: 0n,
    memoSeq: 0n,
    nfPageSeq: 0n,
    publicOutflow: {
      mint: WSOL_MINT,
      vaultAta: wsolVaultAta,
      tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
      recipient: cleanRecipient,
      relayerFeeRecipient: blockedDepositor,
      unwrapWsol: true,
    },
  })
  const feeAccWire = compileKitV0Transaction({
    feePayer: cleanPayer,
    recentBlockhash: '11111111111111111111111111111111',
    lastValidBlockHeight: 1n,
    instructions: [audrenInstructionToSolana(feeAccScreenIx)],
    computeUnitLimit: CU_LIMIT_TRANSACT_FULL_EXIT,
    
  })
  const blockedFeeAccRes = await webWorker.fetch(
    new Request('https://audren.xyz/api/rpc/send', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'https://audren.xyz',
        'sec-fetch-site': 'same-origin',
      },
      body: JSON.stringify({ cluster: 'mainnet', transactionB64: Buffer.from(feeAccWire).toString('base64') }),
    }),
    envWithScreening,
  )
  if (blockedFeeAccRes.status !== 403) {
    throw new Error(
      `Expected opaque 403 POLICY_DENIED for blocked Tag 0x14 relayer_fee_acc, got ${blockedFeeAccRes.status}: ${await blockedFeeAccRes.text()}`,
    )
  }

  // Regression: Tag 0x15 ExecViaEscrow post-simulation screening catches mid-CPI SPL account initialization to a sanctioned owner
  const execRouterProg = 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4'
  const execRouterAcc = '6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P'
  const usdcMintAddr = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'
  const execEscrow0 = deriveEscrowPdaSync(0, 0, AUDREN_PROGRAM_ID).address
  const execIx = buildExecViaEscrowInstruction({
    payer: cleanPayer,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    escrowShard: 0,
    changeMask: 0,
    options: { feeOnOutput: false },
    rootRingKind: ROOT_RING_SLOT,
    rootRingIdx: 0,
    proof192: new Uint8Array(192).fill(1),
    nf0: new Uint8Array(32).fill(3),
    nf1: new Uint8Array(32),
    cm0: new Uint8Array(32),
    cm1: new Uint8Array(32),
    execPre: new Uint8Array(32).fill(4),
    outPre: new Uint8Array(32).fill(5),
    rfdPre: new Uint8Array(32).fill(6),
    amountIn: 1_000_000n,
    minAmountOut: 100n,
    relayerFeeAmount: 0n,
    outStealthOwner: dynSelf.stealthOwner,
    outBlinding: dynSelf.blinding,
    dynMemoHead: dynSelf.dynMemoHead,
    dynMask72: dynSelf.dynMask72,
    routerProgram: execRouterProg,
    routerIxData: new Uint8Array([1, 2, 3]),
    routerAccounts: [{ pubkey: execRouterAcc, isSigner: false, isWritable: true }],
    changeMemos: [],
    mintIn: WSOL_MINT,
    vaultInAta: wsolVaultAta,
    escrowInSlot: deriveAssociatedTokenAddressSync(execEscrow0, WSOL_MINT, CLASSIC_TOKEN_PROGRAM_ID).address,
    tokenProgIn: CLASSIC_TOKEN_PROGRAM_ID,
    mintOut: usdcMintAddr,
    vaultOutAta: deriveAssociatedTokenAddressSync(vaultAuthPda, usdcMintAddr, CLASSIC_TOKEN_PROGRAM_ID).address,
    escrowOutSlot: deriveAssociatedTokenAddressSync(execEscrow0, usdcMintAddr, CLASSIC_TOKEN_PROGRAM_ID).address,
    tokenProgOut: CLASSIC_TOKEN_PROGRAM_ID,
    bundleSeq: 0n,
    siblingSeq: 0n,
    subrootSeq: 0n,
    memoSeq: 0n,
    nfPageSeq: 0n,
  })
  const execWire = compileKitV0Transaction({
    feePayer: cleanPayer,
    recentBlockhash: '11111111111111111111111111111111',
    lastValidBlockHeight: 1n,
    instructions: [audrenInstructionToSolana(execIx)],
    computeUnitLimit: CU_LIMIT_EXEC_VIA_ESCROW_BASE,
    
  })
  const fakePostSimSpl = new Uint8Array(165)
  fakePostSimSpl.set(base58Decode(WSOL_MINT), 0)
  fakePostSimSpl.set(base58Decode(blockedDepositor), 32) // owner = sanctioned address initialized mid-CPI
  fakePostSimSpl[108] = 1 // SPL Token AccountState::Initialized
  let postSimRpcSimulated = false
  globalThis.fetch = (async (_url: unknown, init?: RequestInit) => {
    const rpcReq = JSON.parse(String(init?.body ?? '{}')) as { method?: string }
    if (rpcReq.method === 'getGenesisHash') {
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          result: '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      )
    }
    if (rpcReq.method === 'getMultipleAccounts') {
      // Account does not exist pre-simulation
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { value: [null] } }))
    }
    if (rpcReq.method === 'simulateTransaction') {
      postSimRpcSimulated = true
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          result: {
            value: {
              err: null,
              accounts: [
                {
                  owner: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
                  data: [Buffer.from(fakePostSimSpl).toString('base64'), 'base64'],
                },
              ],
            },
          },
        }),
      )
    }
    throw new Error(`Unexpected RPC call after post-sim denial: ${rpcReq.method}`)
  }) as typeof fetch
  try {
    const blockedExecRes = await webWorker.fetch(
      new Request('https://audren.xyz/api/rpc/send', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://audren.xyz',
          'sec-fetch-site': 'same-origin',
        },
        body: JSON.stringify({ cluster: 'mainnet', transactionB64: Buffer.from(execWire).toString('base64') }),
      }),
      envWithScreening,
    )
    if (!postSimRpcSimulated || blockedExecRes.status !== 403) {
      throw new Error(
        `Expected post-sim opaque 403 POLICY_DENIED for Tag 0x15 ExecViaEscrow CPI SPL owner, got ${blockedExecRes.status} (simulated=${postSimRpcSimulated}): ${await blockedExecRes.text()}`,
      )
    }
  } finally {
    globalThis.fetch = origFetch
  }

  // Regression: Cloudflare Workers (`workerd`) throws synchronously on `redirect: 'error'` — enforce `redirect: 'manual'`
  const workerSource = await readFile(resolve('worker/index.ts'), 'utf8')
  if (/redirect\s*:\s*['"]error['"]/.test(workerSource)) {
    throw new Error("apps/web/worker/index.ts must use redirect: 'manual' (Cloudflare workerd throws on redirect: 'error')")
  }

  // Multi-aggregator Worker routes: GET /api/swap/aggregators, POST /api/swap/quote (auto racing), POST /api/swap/instructions
  const {
    AUDREN_AUDITED_SWAP_ROUTERS: auditedRouters,
    deriveEscrowPdaSync: deriveEscrow,
    deriveAssociatedTokenAddressSync: deriveAta,
    CLASSIC_TOKEN_PROGRAM_ID: splTokenProg,
    WSOL_MINT: wsolMint,
  } = await import('@audren-xyz/sdk')
  const usdcMint = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'
  const escrow0 = deriveEscrow(0, 2).address
  const escrowIn = deriveAta(escrow0, wsolMint, splTokenProg).address
  const escrowOut = deriveAta(escrow0, usdcMint, splTokenProg).address
  const swapEnv = {
    ...dummyEnv,
    MAINNET_RPC_URL: 'https://mock-rpc.example.com',
    JUPITER_API_KEY: 'test-jup-key',
    DFLOW_API_KEY: 'test-dflow-key',
    OKX_API_KEY: 'test-okx-key',
    OKX_SECRET_KEY: 'test-okx-secret',
    OKX_PASSPHRASE: 'test-okx-pass',
    TITAN_API_KEY: 'test-titan-key',
    BEDROCK_API_URL: 'https://bedrock.example.com',
    BLOXROUTE_API_URL: 'https://api-dev.blox.ag',
  }
  const aggListRes = await webWorker.fetch(
    new Request('https://audren.xyz/api/swap/aggregators', { method: 'GET' }),
    swapEnv,
  )
  if (aggListRes.status !== 200) {
    throw new Error(`GET /api/swap/aggregators expected 200, got ${aggListRes.status}`)
  }
  const aggListJson = (await aggListRes.json()) as { aggregators: Array<{ id: string; enabled: boolean }> }
  if (aggListJson.aggregators.length !== 6 || !aggListJson.aggregators.every((a) => a.enabled)) {
    throw new Error(`Expected all 6 aggregators enabled on /api/swap/aggregators, got ${JSON.stringify(aggListJson.aggregators)}`)
  }
  const mockRouterAccounts = [
    { pubkey: escrow0, isSigner: true, isWritable: false },
    { pubkey: escrowIn, isSigner: false, isWritable: true },
    { pubkey: escrowOut, isSigner: false, isWritable: true },
  ]
  const origSwapFetch = globalThis.fetch
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const u = String(input)
    if (u.startsWith('https://api.jup.ag/swap/v1/quote')) {
      return Response.json({ inputMint: wsolMint, outputMint: usdcMint, inAmount: '10000000', outAmount: '704000', routePlan: [{ swapInfo: { label: 'Raydium' }, percent: 100 }] })
    }
    if (u.startsWith('https://quote-api.dflow.net/quote')) {
      return Response.json({ inputMint: wsolMint, outputMint: usdcMint, inAmount: '10000000', outAmount: '704200', routePlan: [{ venue: 'Meteora' }] })
    }
    if (u.startsWith('https://web3.okx.com/api/v6/dex/aggregator/swap-instruction')) {
      return Response.json({
        code: '0',
        data: [{
          routerResult: {
            fromTokenAmount: '10000000',
            toTokenAmount: '705500',
            fromToken: { tokenContractAddress: wsolMint },
            toToken: { tokenContractAddress: usdcMint },
            dexRouterList: [{ dexProtocol: { dexName: 'Whirlpool', percent: '100' } }],
          },
          instructionLists: [{ programId: auditedRouters[4], accounts: mockRouterAccounts, data: 'AQID' }],
          addressLookupTableAccount: [],
        }],
      })
    }
    if (u.startsWith('https://api.titan.exchange/api/v1/quote/swap')) {
      return Response.json({
        inputMint: wsolMint,
        outputMint: usdcMint,
        metadata: { ExpectedWinner: 'orca' },
        quotes: { orca: { inAmount: '10000000', outAmount: '704900', steps: [{ label: 'Orca' }], instructions: [{ p: auditedRouters[3], a: mockRouterAccounts, d: 'AQID' }] } },
      })
    }
    if (u.startsWith('https://bedrock.example.com/quote')) {
      throw new Error('upstream fetch failed at https://secret-bedrock.example.com/key=123')
    }
    if (u.startsWith('https://api-dev.blox.ag/v1/swap-instructions')) {
      return Response.json({
        inputMint: wsolMint,
        inputAmount: 10000000,
        outputMint: usdcMint,
        outputAmount: 705100,
        outputAmountMin: 701574,
        priceImpact: -0.01,
        routeSteps: [{ platform: 'OrcaWhirlpool', inputMint: wsolMint, inputAmount: 10000000, outputMint: usdcMint, outputAmount: 705100, percent: 100 }],
        transactionConfig: { computeUnitLimit: 360000, heapSize: 262144 },
        setupInstructions: [],
        swapInstruction: { programId: auditedRouters[6], accounts: mockRouterAccounts, data: 'AQID' },
      })
    }
    if (u === swapEnv.MAINNET_RPC_URL) {
      const rpcBody =
        typeof init?.body === 'string'
          ? (JSON.parse(init.body) as { method?: string; params?: unknown[] })
          : null
      if (rpcBody?.method === 'getGenesisHash') {
        return Response.json({
          jsonrpc: '2.0',
          id: 1,
          result: '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d',
        })
      }
      const addrsLen =
        rpcBody?.method === 'getMultipleAccounts' && Array.isArray(rpcBody.params?.[0])
          ? rpcBody.params[0].length
          : 4
      return Response.json({
        jsonrpc: '2.0',
        id: 1,
        result: { value: Array.from({ length: addrsLen }, () => null) },
      })
    }
    throw new Error(`Unexpected fetch during /api/swap test: ${u}`)
  }) as typeof fetch
  try {
    // Non-string provider and same-mint must fail cleanly with HTTP 400 (never 500)
    const badProvRes = await webWorker.fetch(
      new Request('https://audren.xyz/api/swap/quote', {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://audren.xyz', 'sec-fetch-site': 'same-origin' },
        body: JSON.stringify({ cluster: 'mainnet', provider: 123, inputMint: wsolMint, outputMint: usdcMint, amount: '10000000' }),
      }),
      swapEnv,
    )
    if (badProvRes.status !== 400) {
      throw new Error(`Non-string provider expected 400, got ${badProvRes.status}`)
    }
    const sameMintRes = await webWorker.fetch(
      new Request('https://audren.xyz/api/swap/quote', {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://audren.xyz', 'sec-fetch-site': 'same-origin' },
        body: JSON.stringify({ cluster: 'mainnet', inputMint: wsolMint, outputMint: wsolMint, amount: '10000000' }),
      }),
      swapEnv,
    )
    if (sameMintRes.status !== 400) {
      throw new Error(`Same input/output mint expected 400, got ${sameMintRes.status}`)
    }

    const autoQuoteRes = await webWorker.fetch(
      new Request('https://audren.xyz/api/swap/quote', {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://audren.xyz', 'sec-fetch-site': 'same-origin' },
        body: JSON.stringify({ cluster: 'mainnet', provider: 'auto', poolId: 0, shardId: 2, inputMint: wsolMint, outputMint: usdcMint, amount: '10000000', slippageBps: 50 }),
      }),
      swapEnv,
    )
    if (autoQuoteRes.status !== 200) {
      throw new Error(`POST /api/swap/quote expected 200, got ${autoQuoteRes.status}: ${await autoQuoteRes.text()}`)
    }
    const autoQuoteJson = (await autoQuoteRes.json()) as {
      provider: string
      outAmount: string
      rawQuote: Record<string, unknown>
      candidates: Array<{ provider: string; error?: string }>
    }
    if (autoQuoteJson.provider !== 'okx' || autoQuoteJson.outAmount !== '705500' || autoQuoteJson.candidates.length !== 6) {
      throw new Error(`Expected OKX to win 6-way auto race, got ${JSON.stringify(autoQuoteJson)}`)
    }
    const bloxQuoteRes = await webWorker.fetch(
      new Request('https://audren.xyz/api/swap/quote', {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://audren.xyz', 'sec-fetch-site': 'same-origin' },
        body: JSON.stringify({ cluster: 'mainnet', provider: 'bloxroute', poolId: 0, shardId: 2, inputMint: wsolMint, outputMint: usdcMint, amount: '10000000', slippageBps: 50 }),
      }),
      swapEnv,
    )
    if (bloxQuoteRes.status !== 200) {
      throw new Error(`POST /api/swap/quote (bloxroute) expected 200, got ${bloxQuoteRes.status}: ${await bloxQuoteRes.text()}`)
    }
    const bloxQuoteJson = (await bloxQuoteRes.json()) as { provider: string; rawQuote: Record<string, unknown> }
    const bloxIxRes = await webWorker.fetch(
      new Request('https://audren.xyz/api/swap/instructions', {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://audren.xyz', 'sec-fetch-site': 'same-origin' },
        body: JSON.stringify({
          cluster: 'mainnet',
          provider: 'bloxroute',
          quoteResponse: bloxQuoteJson.rawQuote,
          poolId: 0,
          shardId: 2,
          inputMint: wsolMint,
          outputMint: usdcMint,
        }),
      }),
      swapEnv,
    )
    if (bloxIxRes.status !== 200) {
      throw new Error(`POST /api/swap/instructions (bloxroute) expected 200, got ${bloxIxRes.status}: ${await bloxIxRes.text()}`)
    }
    const bloxIxJson = (await bloxIxRes.json()) as { swapInstruction?: { programId?: string }; heapSize?: number }
    if (bloxIxJson.swapInstruction?.programId !== auditedRouters[6] || bloxIxJson.heapSize !== 262144) {
      throw new Error(`bloXroute /api/swap/instructions mismatch: ${JSON.stringify(bloxIxJson)}`)
    }
    const bedrockCand = autoQuoteJson.candidates.find((c) => c.provider === 'bedrock')
    if (!bedrockCand?.error || bedrockCand.error.includes('secret-bedrock') || !bedrockCand.error.includes('[redacted-url]')) {
      throw new Error(`Expected redacted URL in failing candidate error, got ${JSON.stringify(bedrockCand)}`)
    }
    const buildIxRes = await webWorker.fetch(
      new Request('https://audren.xyz/api/swap/instructions', {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://audren.xyz', 'sec-fetch-site': 'same-origin' },
        body: JSON.stringify({
          cluster: 'mainnet',
          provider: 'okx',
          quoteResponse: autoQuoteJson.rawQuote,
          poolId: 0,
          shardId: 2,
          inputMint: wsolMint,
          outputMint: usdcMint,
        }),
      }),
      swapEnv,
    )
    if (buildIxRes.status !== 200) {
      throw new Error(`POST /api/swap/instructions expected 200, got ${buildIxRes.status}: ${await buildIxRes.text()}`)
    }
    const builtIxJson = (await buildIxRes.json()) as { provider: string; swapInstruction: { programId: string } }
    if (builtIxJson.provider !== 'okx' || builtIxJson.swapInstruction.programId !== auditedRouters[4]) {
      throw new Error(`Unexpected /api/swap/instructions payload: ${JSON.stringify(builtIxJson)}`)
    }

    // Verify 2-hop multi-hop intermediate escrow ATA discovery (USDC -> WSOL -> JLP on shard #11)
    const jlpMint = '27G8MtK7VtTcCHkpASjSDdkWWYfoqT6ggEuKidVJidD4'
    const shard11Escrow = deriveEscrowPdaSync(0, 11, AUDREN_PROGRAM_ID).address
    const shard11WsolAta = deriveAssociatedTokenAddressSync(
      shard11Escrow,
      wsolMint,
      CLASSIC_TOKEN_PROGRAM_ID,
    ).address
    const dflowSwapRes = await webWorker.fetch(
      new Request('https://audren.xyz/api/swap/instructions', {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://audren.xyz', 'sec-fetch-site': 'same-origin' },
        body: JSON.stringify({
          cluster: 'mainnet',
          provider: 'okx',
          quoteResponse: {
            escrowPubkey: shard11Escrow,
            routerResult: {
              toTokenAmount: '150000',
              dexRouterList: [
                {
                  fromToken: { tokenContractAddress: usdcMint },
                  toToken: { tokenContractAddress: wsolMint },
                  dexProtocol: { dexName: 'Raydium', percent: '100' },
                },
                {
                  fromToken: { tokenContractAddress: wsolMint },
                  toToken: { tokenContractAddress: jlpMint },
                  dexProtocol: { dexName: 'Orca', percent: '100' },
                },
              ],
            },
            instructionLists: [
              {
                programId: auditedRouters[4],
                accounts: [
                  { pubkey: shard11Escrow, isSigner: true, isWritable: true },
                  { pubkey: shard11WsolAta, isSigner: false, isWritable: true },
                ],
                data: 'AQID',
              },
            ],
            addressLookupTableAccount: [],
          },
          poolId: 0,
          shardId: 11,
          inputMint: usdcMint,
          outputMint: jlpMint,
        }),
      }),
      swapEnv,
    )
    if (dflowSwapRes.status !== 200) {
      throw new Error(`2-hop /api/swap/instructions expected 200, got ${dflowSwapRes.status}: ${await dflowSwapRes.text()}`)
    }
    const twoHopJson = (await dflowSwapRes.json()) as {
      missingAtas?: Array<{ ata: string; owner: string; mint: string; tokenProgram: string }>
    }
    const hasIntermediateWsolAta = (twoHopJson.missingAtas ?? []).some(
      (a) => a.ata === shard11WsolAta && a.owner === shard11Escrow && a.mint === wsolMint,
    )
    if (!hasIntermediateWsolAta) {
      throw new Error(`Expected 2-hop /api/swap/instructions to emit intermediate escrow WSOL ATA in missingAtas, got ${JSON.stringify(twoHopJson.missingAtas)}`)
    }
  } finally {
    globalThis.fetch = origSwapFetch
  }

  // Verify Web Vault IndexedDB AES-256-GCM nk-pq1 KDF, domain separation, tamper checks,
  // and strict fail-closed rejection of untagged or downgraded envelopes.
  {
    const storeV2 = new CompactWalletStore(0)
    const v2Json = JSON.stringify(storeV2.toJSON())
    const v2Raw = await encryptCompactStoreEnvelope(keys, 'mainnet', 0, v2Json)
    const v2Parsed = JSON.parse(v2Raw) as { kdf?: string; iv: string; ct: string }
    if (v2Parsed.kdf !== 'nk-pq1') {
      throw new Error(`Expected compact store v2 kdf="nk-pq1", got ${String(v2Parsed.kdf)}`)
    }

    // 1. Decrypts cleanly with nkBytes alone
    const decOk = await decryptCompactStoreEnvelope(
      { spendPkBytes: keys.spendPkBytes, nkBytes: keys.nkBytes },
      'mainnet',
      0,
      v2Raw,
    )
    if (decOk.plainJson !== v2Json) {
      throw new Error('v2 CompactWalletStore envelope round-trip failed')
    }

    // 2. Fails decryption when substituting xwingSeed for nkBytes
    let wrongKeyFailed = false
    try {
      await decryptCompactStoreEnvelope(
        { spendPkBytes: keys.spendPkBytes, nkBytes: keys.xwingSeed },
        'mainnet',
        0,
        v2Raw,
      )
    } catch {
      wrongKeyFailed = true
    }
    if (!wrongKeyFailed) {
      throw new Error('v2 CompactWalletStore ciphertext MUST NOT decrypt with xwingSeed')
    }

    // 3. Domain separation: v2 store ciphertext MUST NOT decrypt as v2 mint-meta (and vice versa)
    const sampleMeta: Record<string, PersistedMintMeta> = {
      EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v: {
        symbol: 'USDC',
        name: 'USD Coin',
        decimals: 6,
        tokenProgram: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
      },
    }
    const v2MetaRaw = await encryptMintMetaEnvelope(keys, 'mainnet', 0, sampleMeta)
    const v2MetaParsed = JSON.parse(v2MetaRaw) as { v: number; kdf?: string; iv: string; ct: string }
    if (v2MetaParsed.v !== 2 || v2MetaParsed.kdf !== 'nk-pq1') {
      throw new Error(`Expected mint meta v2 envelope, got ${v2MetaRaw}`)
    }
    let crossDomainFailed = false
    try {
      await decryptMintMetaEnvelope(
        keys,
        'mainnet',
        0,
        JSON.stringify({ v: 2, kdf: 'nk-pq1', iv: v2Parsed.iv, ct: v2Parsed.ct }),
      )
    } catch {
      crossDomainFailed = true
    }
    if (!crossDomainFailed) {
      throw new Error('CompactWalletStore v2 ciphertext MUST NOT decrypt under MintMeta v2 key')
    }

    // 4. Tampered AAD (spendPkBytes), tampered ciphertext, downgrade (stripped kdf), and unknown kdf fail closed
    const wrongSpendPk = new Uint8Array(keys.spendPkBytes)
    wrongSpendPk[0] ^= 0xff
    const tamperedCtBytes = Buffer.from(v2Parsed.ct, 'base64')
    tamperedCtBytes[0] ^= 0x01
    const failCases: Array<{ label: string; run: () => Promise<unknown> }> = [
      {
        label: 'tampered AAD',
        run: () =>
          decryptCompactStoreEnvelope(
            { spendPkBytes: wrongSpendPk, nkBytes: keys.nkBytes },
            'mainnet',
            0,
            v2Raw,
          ),
      },
      {
        label: 'tampered ciphertext',
        run: () =>
          decryptCompactStoreEnvelope(
            keys,
            'mainnet',
            0,
            JSON.stringify({ kdf: 'nk-pq1', iv: v2Parsed.iv, ct: tamperedCtBytes.toString('base64') }),
          ),
      },
      {
        label: 'kdf downgrade strip',
        run: () =>
          decryptCompactStoreEnvelope(
            keys,
            'mainnet',
            0,
            JSON.stringify({ iv: v2Parsed.iv, ct: v2Parsed.ct }),
          ),
      },
      {
        label: 'unsupported kdf tag rejection',
        run: () =>
          decryptCompactStoreEnvelope(
            keys,
            'mainnet',
            0,
            JSON.stringify({ kdf: 'unsupported-kdf', iv: v2Parsed.iv, ct: v2Parsed.ct }),
          ),
      },
      {
        label: 'mint meta unknown version',
        run: () =>
          decryptMintMetaEnvelope(
            keys,
            'mainnet',
            0,
            JSON.stringify({ v: 3, iv: v2MetaParsed.iv, ct: v2MetaParsed.ct }),
          ),
      },
      {
        label: 'mint meta v2 stripped kdf',
        run: () =>
          decryptMintMetaEnvelope(
            keys,
            'mainnet',
            0,
            JSON.stringify({ v: 2, iv: v2MetaParsed.iv, ct: v2MetaParsed.ct }),
          ),
      },
      {
        label: 'mint meta v2 -> v1 downgrade',
        run: () =>
          decryptMintMetaEnvelope(
            keys,
            'mainnet',
            0,
            JSON.stringify({ v: 1, iv: v2MetaParsed.iv, ct: v2MetaParsed.ct }),
          ),
      },
      {
        label: 'reverse MintMeta v2 -> CompactStore v2 cross-domain',
        run: () =>
          decryptCompactStoreEnvelope(
            keys,
            'mainnet',
            0,
            JSON.stringify({ kdf: 'nk-pq1', iv: v2MetaParsed.iv, ct: v2MetaParsed.ct }),
          ),
      },
      {
        label: 'non-12-byte IV on CompactStore',
        run: () =>
          decryptCompactStoreEnvelope(
            keys,
            'mainnet',
            0,
            JSON.stringify({ kdf: 'nk-pq1', iv: Buffer.alloc(16, 1).toString('base64'), ct: v2Parsed.ct }),
          ),
      },
    ]
    for (const fc of failCases) {
      let threw = false
      try {
        await fc.run()
      } catch {
        threw = true
      }
      if (!threw) throw new Error(`Vault storage check MUST fail closed on ${fc.label}`)
    }

    // 4b. Vault backup export/import rejects bad seed length, bad IV/salt length, null backup, and bad cluster
    const validBackup = await exportEncryptedVaultBackup({
      seed: new Uint8Array(32).fill(9),
      audrenAddress: keys.address,
      cluster: 'mainnet',
      passphrase: 'strong-passphrase-123',
      birthdaySlot: 1234n,
    })
    const restoredBackup = await importEncryptedVaultBackup(validBackup, 'strong-passphrase-123')
    if (restoredBackup.cluster !== 'mainnet' || restoredBackup.birthdaySlot !== 1234n || restoredBackup.seed.byteLength !== 32) {
      throw new Error('Valid vault backup round-trip failed')
    }
    // Explicit non-zero birthdaySlot must NOT be clobbered when birthdaySlots[cluster] is 0n
    const nonClobberBackup = await exportEncryptedVaultBackup({
      seed: new Uint8Array(32).fill(9),
      audrenAddress: keys.address,
      cluster: 'mainnet',
      passphrase: 'strong-passphrase-123',
      birthdaySlot: 480_123_456n,
      birthdaySlots: { mainnet: 0n, devnet: 0n },
    })
    const nonClobberRestored = await importEncryptedVaultBackup(nonClobberBackup, 'strong-passphrase-123')
    if (
      nonClobberRestored.birthdaySlot !== 480_123_456n ||
      nonClobberRestored.birthdaySlots?.mainnet !== 480_123_456n
    ) {
      throw new Error(
        `Non-zero birthdaySlot clobbered by 0n map entry: got ${String(nonClobberRestored.birthdaySlot)}`,
      )
    }
    const backupFailCases: Array<{ label: string; run: () => Promise<unknown> }> = [
      {
        label: 'export invalid seed length',
        run: () =>
          exportEncryptedVaultBackup({
            seed: new Uint8Array(16),
            audrenAddress: keys.address,
            cluster: 'mainnet',
            passphrase: 'strong-passphrase-123',
          }),
      },
      {
        label: 'import null backup',
        run: () => importEncryptedVaultBackup(null as never, 'strong-passphrase-123'),
      },
      {
        label: 'import non-12-byte IV',
        run: () =>
          importEncryptedVaultBackup(
            { ...validBackup, ivB64: Buffer.alloc(16, 2).toString('base64') },
            'strong-passphrase-123',
          ),
      },
      {
        label: 'import non-16-byte salt',
        run: () =>
          importEncryptedVaultBackup(
            { ...validBackup, saltB64: Buffer.alloc(8, 2).toString('base64') },
            'strong-passphrase-123',
          ),
      },
      {
        label: 'import invalid cluster',
        run: () =>
          importEncryptedVaultBackup(
            { ...validBackup, cluster: 'testnet' as 'mainnet' },
            'strong-passphrase-123',
          ),
      },
    ]
    for (const bfc of backupFailCases) {
      let threw = false
      try {
        await bfc.run()
      } catch {
        threw = true
      }
      if (!threw) throw new Error(`Vault backup check MUST fail closed on ${bfc.label}`)
    }

    // 5. Untagged or unknown-version envelopes are strictly rejected (nk-pq1 only); direct save/load works cleanly
    const enc = new TextEncoder()
    const altInfo = enc.encode('audren/untrusted/compact-store-key:mainnet:0')
    const altPre = new Uint8Array(keys.xwingSeed.byteLength + altInfo.byteLength)
    altPre.set(keys.xwingSeed, 0)
    altPre.set(altInfo, keys.xwingSeed.byteLength)
    const altDigest = new Uint8Array(await crypto.subtle.digest('SHA-256', altPre))
    const altAesKey = await crypto.subtle.importKey('raw', altDigest, 'AES-GCM', false, ['encrypt'])
    const altAad = new Uint8Array(keys.spendPkBytes)
    const altIv1 = crypto.getRandomValues(new Uint8Array(12))
    const altStoreCt = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: altIv1, additionalData: altAad },
        altAesKey,
        enc.encode(v2Json),
      ),
    )
    const untaggedStorePayload = JSON.stringify({
      iv: Buffer.from(altIv1).toString('base64'),
      ct: Buffer.from(altStoreCt).toString('base64'),
    })
    const altIv2 = crypto.getRandomValues(new Uint8Array(12))
    const altMetaCt = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: altIv2, additionalData: altAad },
        altAesKey,
        enc.encode(JSON.stringify(sampleMeta)),
      ),
    )
    const untaggedMetaPayload = JSON.stringify({
      v: 1,
      iv: Buffer.from(altIv2).toString('base64'),
      ct: Buffer.from(altMetaCt).toString('base64'),
    })

    const memStorage = new Map<string, string>()
    const origWindow = (globalThis as { window?: unknown }).window
    ;(globalThis as { window?: unknown }).window = {
      localStorage: {
        get length() {
          return memStorage.size
        },
        key: (i: number) => Array.from(memStorage.keys())[i] ?? null,
        getItem: (k: string) => memStorage.get(k) ?? null,
        setItem: (k: string, v: string) => {
          memStorage.set(k, v)
        },
        removeItem: (k: string) => {
          memStorage.delete(k)
        },
      },
    }
    try {
      const hashPre = enc.encode(`audren/pq1/store-key:mainnet:0:local:${base58Encode(keys.spendPkBytes)}`)
      const hashHex = Buffer.from(await crypto.subtle.digest('SHA-256', hashPre)).toString('hex')
      const hashedKey = `audren_pq1_store:mainnet:0:${hashHex}`
      const metaKey = `${hashedKey}:mints:onchain`

      memStorage.set(hashedKey, untaggedStorePayload)
      memStorage.set(metaKey, untaggedMetaPayload)

      const loadedLegacyStore = await loadEncryptedCompactStore(keys, 'mainnet', 0, 'local')
      if (loadedLegacyStore !== null) {
        throw new Error('Untagged CompactWalletStore envelope MUST be rejected')
      }
      const loadedLegacyMeta = await loadEncryptedMintMeta(keys, 'mainnet', 0, 'local')
      if (Object.keys(loadedLegacyMeta).length !== 0) {
        throw new Error('Untagged PersistedMintMeta envelope MUST be rejected')
      }

      // Direct v2 save -> load roundtrip works with nkBytes alone
      await saveEncryptedCompactStore({ spendPkBytes: keys.spendPkBytes, nkBytes: keys.nkBytes }, 'mainnet', 0, storeV2, 'local')
      await saveEncryptedMintMeta({ spendPkBytes: keys.spendPkBytes, nkBytes: keys.nkBytes }, 'mainnet', 0, sampleMeta, 'local')
      const reloadNoView = await loadEncryptedCompactStore({ spendPkBytes: keys.spendPkBytes, nkBytes: keys.nkBytes }, 'mainnet', 0, 'local')
      const reloadMetaNoView = await loadEncryptedMintMeta({ spendPkBytes: keys.spendPkBytes, nkBytes: keys.nkBytes }, 'mainnet', 0, 'local')
      if (!reloadNoView || JSON.stringify(reloadNoView.toJSON()) !== v2Json || reloadMetaNoView.EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v?.decimals !== 6) {
        throw new Error('v2 save/load with nkBytes failed')
      }
      // Codex R19 #34: Exercise CRDT delta-only recovery by deleting main key while retaining `${metaKey}:delta:*`
      memStorage.delete(metaKey)
      const deltaKeysPresent = Array.from(memStorage.keys()).filter((k) => k.startsWith(`${metaKey}:delta:`))
      if (deltaKeysPresent.length === 0) {
        throw new Error('Expected CRDT localStorage delta key during IndexedDB-unavailable save')
      }
      const reloadMetaFromDelta = await loadEncryptedMintMeta({ spendPkBytes: keys.spendPkBytes, nkBytes: keys.nkBytes }, 'mainnet', 0, 'local')
      if (reloadMetaFromDelta.EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v?.decimals !== 6) {
        throw new Error('CRDT delta-only recovery failed when main localStorage key was absent')
      }
    } finally {
      if (origWindow === undefined) {
        delete (globalThis as { window?: unknown }).window
      } else {
        ;(globalThis as { window?: unknown }).window = origWindow
      }
    }
  }

  // Wallet post-sign integrity verification: allow safe ComputeBudget adjustments + Phantom Lighthouse
  // guards (even when static/ALT indices shift), while rejecting mutated instructions or unknown programs.
  {
    const extractMsg = (wire: Uint8Array): Uint8Array => wire.subarray(1 + wire[0]! * 64)
    const testFeePayer = AUDREN.mainnetRelayer
    const testDepIx = audrenInstructionToSolana(
      buildDepositInstruction({
        poolId: 0,
        depositor: testFeePayer,
        nativeSol: true,
        mint: WSOL_MINT,
        sourceAccount: testFeePayer,
        vaultAta: wsolVaultAta,
        tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
        amount,
        userPre: frToBeBytes(userPre),
        memo106: selfMemo.memoEntry,
        bundleSeq: 0n,
        subrootSeq: 0n,
        memoSeq: 0n,
      }),
    )
    const expectedWire = compileKitV0Transaction({
      feePayer: testFeePayer,
      recentBlockhash: '11111111111111111111111111111111',
      lastValidBlockHeight: 1n,
      instructions: [testDepIx],
      computeUnitLimit: CU_LIMIT_DEPOSIT,
      priorityMicroLamportsPerCu: 10_000n,
      
    })
    const expectedMsg = extractMsg(expectedWire)
    const exactOk = verifySignedTransactionMessageIntegrity(expectedMsg, expectedMsg, testFeePayer)
    if (!exactOk.ok) throw new Error(`Expected exact tx integrity pass, got: ${exactOk.reason}`)

    const lighthouseIx = {
      programId: base58Decode('L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95'),
      accounts: [{ pubkey: base58Decode(testFeePayer), isSigner: false, isWritable: false }],
      data: new Uint8Array([2, 1, 2, 3]),
    }
    const phantomAdjustedWire = compileKitV0Transaction({
      feePayer: testFeePayer,
      recentBlockhash: '11111111111111111111111111111111',
      lastValidBlockHeight: 1n,
      instructions: [...Array.from({ length: 10 }, () => lighthouseIx), testDepIx, lighthouseIx, lighthouseIx],
      computeUnitLimit: CU_LIMIT_DEPOSIT + 40_000,
      priorityMicroLamportsPerCu: 250_000n,
      
    })
    const phantomOk = verifySignedTransactionMessageIntegrity(
      expectedMsg,
      extractMsg(phantomAdjustedWire),
      testFeePayer,
    )
    if (!phantomOk.ok) {
      throw new Error(`Expected Phantom ComputeBudget+Lighthouse tx pass, got: ${phantomOk.reason}`)
    }

    // Phantom Blowfish/Lighthouse MemoryWrite (0) + AssertAccountDelta (4) + MemoryClose (1) closed pair
    {
      const { sha256: sha256Audit } = await import('@noble/hashes/sha2.js')
      const { ed25519: ed25519Audit } = await import('@noble/curves/ed25519.js')
      const lhProgBytes = base58Decode('L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95')
      const sysProgBytes = base58Decode('11111111111111111111111111111111')
      const payerBytes = base58Decode(testFeePayer)
      let memBump = 255
      let memPdaBytes: Uint8Array | null = null
      const memSeed = new TextEncoder().encode('memory')
      const pdaMarker = new TextEncoder().encode('ProgramDerivedAddress')
      for (let b = 255; b >= 0; b--) {
        const pre = new Uint8Array(memSeed.byteLength + 32 + 2 + 32 + pdaMarker.byteLength)
        let o = 0
        pre.set(memSeed, o); o += memSeed.byteLength
        pre.set(payerBytes, o); o += 32
        pre[o++] = 0
        pre[o++] = b
        pre.set(lhProgBytes, o); o += 32
        pre.set(pdaMarker, o)
        const cand = sha256Audit(pre)
        let onCurve = false
        try { ed25519Audit.Point.fromBytes(cand); onCurve = true } catch { onCurve = false }
        if (!onCurve) { memBump = b; memPdaBytes = cand; break }
      }
      if (!memPdaBytes) throw new Error('Failed to derive Lighthouse test memory PDA')
      const memWriteIx = {
        programId: lhProgBytes,
        accounts: [
          { pubkey: lhProgBytes, isSigner: false, isWritable: false },
          { pubkey: sysProgBytes, isSigner: false, isWritable: false },
          { pubkey: payerBytes, isSigner: true, isWritable: true },
          { pubkey: memPdaBytes, isSigner: false, isWritable: true },
          { pubkey: payerBytes, isSigner: false, isWritable: false },
        ],
        data: new Uint8Array([0, 0, memBump, 0, 1, 0]),
      }
      const assertDeltaIx = {
        programId: lhProgBytes,
        accounts: [
          { pubkey: payerBytes, isSigner: false, isWritable: false },
          { pubkey: memPdaBytes, isSigner: false, isWritable: false },
        ],
        data: new Uint8Array([4, 0, 0, 1]),
      }
      const memCloseIx = {
        programId: lhProgBytes,
        accounts: [
          { pubkey: lhProgBytes, isSigner: false, isWritable: false },
          { pubkey: payerBytes, isSigner: true, isWritable: true },
          { pubkey: memPdaBytes, isSigner: false, isWritable: true },
        ],
        data: new Uint8Array([1, 0, memBump]),
      }
      const pairedWire = compileKitV0Transaction({
        feePayer: testFeePayer,
        recentBlockhash: '11111111111111111111111111111111',
        lastValidBlockHeight: 1n,
        instructions: [memWriteIx, testDepIx, assertDeltaIx, memCloseIx],
        computeUnitLimit: CU_LIMIT_DEPOSIT + 60_000,
        priorityMicroLamportsPerCu: 50_000n,
        
      })
      const pairedRes = verifySignedTransactionMessageIntegrity(expectedMsg, extractMsg(pairedWire), testFeePayer)
      if (!pairedRes.ok) {
        throw new Error(`Expected paired Lighthouse MemoryWrite+MemoryClose pass, got: ${pairedRes.reason}`)
      }
      // Unclosed MemoryWrite without MemoryClose must be rejected
      const unclosedWire = compileKitV0Transaction({
        feePayer: testFeePayer,
        recentBlockhash: '11111111111111111111111111111111',
        lastValidBlockHeight: 1n,
        instructions: [memWriteIx, testDepIx, assertDeltaIx],
        computeUnitLimit: CU_LIMIT_DEPOSIT + 60_000,
        priorityMicroLamportsPerCu: 50_000n,
        
      })
      const unclosedRes = verifySignedTransactionMessageIntegrity(expectedMsg, extractMsg(unclosedWire), testFeePayer)
      if (unclosedRes.ok) {
        throw new Error('Expected unclosed Lighthouse MemoryWrite without MemoryClose to be rejected')
      }
    }

    // Malicious extra SystemProgram instruction must be rejected
    const rogueSysIx = {
      programId: base58Decode('11111111111111111111111111111111'),
      accounts: [{ pubkey: base58Decode(testFeePayer), isSigner: true, isWritable: true }],
      data: new Uint8Array([2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]),
    }
    const rogueWire = compileKitV0Transaction({
      feePayer: testFeePayer,
      recentBlockhash: '11111111111111111111111111111111',
      lastValidBlockHeight: 1n,
      instructions: [testDepIx, rogueSysIx],
      computeUnitLimit: CU_LIMIT_DEPOSIT,
      priorityMicroLamportsPerCu: 10_000n,
      
    })
    const rogueRes = verifySignedTransactionMessageIntegrity(
      expectedMsg,
      extractMsg(rogueWire),
      testFeePayer,
    )
    if (rogueRes.ok) throw new Error('Expected rogue SystemProgram injection to be rejected')

    // Mutated core Audren instruction payload must be rejected
    const mutatedDepIx = { ...testDepIx, data: new Uint8Array(testDepIx.data) }
    mutatedDepIx.data[mutatedDepIx.data.length - 1] ^= 0x01
    const mutatedWire = compileKitV0Transaction({
      feePayer: testFeePayer,
      recentBlockhash: '11111111111111111111111111111111',
      lastValidBlockHeight: 1n,
      instructions: [mutatedDepIx],
      computeUnitLimit: CU_LIMIT_DEPOSIT,
      priorityMicroLamportsPerCu: 10_000n,
      
    })
    const mutatedRes = verifySignedTransactionMessageIntegrity(
      expectedMsg,
      extractMsg(mutatedWire),
      testFeePayer,
    )
    if (mutatedRes.ok) throw new Error('Expected mutated Audren instruction to be rejected')

    // Excessive wallet priority fee must be rejected
    const crazyFeeWire = compileKitV0Transaction({
      feePayer: testFeePayer,
      recentBlockhash: '11111111111111111111111111111111',
      lastValidBlockHeight: 1n,
      instructions: [testDepIx],
      computeUnitLimit: CU_LIMIT_DEPOSIT,
      priorityMicroLamportsPerCu: 99_000_000n,
      
    })
    const crazyFeeRes = verifySignedTransactionMessageIntegrity(
      expectedMsg,
      extractMsg(crazyFeeWire),
      testFeePayer,
    )
    if (crazyFeeRes.ok) throw new Error('Expected excessive wallet priority fee to be rejected')

    // Worker /api/rpc/send must accept Phantom Lighthouse companion instruction alongside Audren Deposit
    const origFetchLh = globalThis.fetch
    try {
      globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
        const rpcBody = JSON.parse(String(init?.body ?? '{}')) as { method?: string }
        if (rpcBody.method === 'getGenesisHash') {
          return new Response(
            JSON.stringify({ jsonrpc: '2.0', id: 1, result: '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d' }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          )
        }
        if (rpcBody.method === 'getSignatureStatuses') {
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: 1,
              result: { value: [{ slot: 999_999, err: null, confirmationStatus: 'confirmed' }] },
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          )
        }
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            result: base58Encode(phantomAdjustedWire.subarray(1, 65)),
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        )
      }) as typeof fetch
      const lhRes = await webWorker.fetch(
        new Request('https://audren.xyz/api/rpc/send', {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            origin: 'https://audren.xyz',
            'sec-fetch-site': 'same-origin',
          },
          body: JSON.stringify({
            cluster: 'mainnet',
            transactionB64: Buffer.from(phantomAdjustedWire).toString('base64'),
          }),
        }),
        { ...dummyEnv, MAINNET_RPC_URL: 'https://rpc.example.invalid' },
      )
      if (lhRes.status !== 200) {
        throw new Error(`Expected 200 for Deposit + Phantom Lighthouse on /api/rpc/send, got ${lhRes.status}`)
      }

      // Regression: Deposit with DEPOSIT_FLAG_NEXT_KEM without DEPOSIT_FLAG_KEM_CAPSULE MUST be rejected
      const badFlagDepData = new Uint8Array(testDepIx.data)
      badFlagDepData[5] = DEPOSIT_FLAG_NEXT_KEM
      const badFlagWire = compileKitV0Transaction({
        feePayer: testFeePayer,
        recentBlockhash: '11111111111111111111111111111111',
        lastValidBlockHeight: 1n,
        instructions: [{ ...testDepIx, data: badFlagDepData }],
        computeUnitLimit: CU_LIMIT_DEPOSIT,
        
      })
      const badFlagRes = await webWorker.fetch(
        new Request('https://audren.xyz/api/rpc/send', {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            origin: 'https://audren.xyz',
            'sec-fetch-site': 'same-origin',
          },
          body: JSON.stringify({
            cluster: 'mainnet',
            transactionB64: Buffer.from(badFlagWire).toString('base64'),
          }),
        }),
        { ...dummyEnv, MAINNET_RPC_URL: 'https://rpc.example.invalid' },
      )
      const badFlagText = await badFlagRes.text()
      if (badFlagRes.status !== 403 || !/DEPOSIT_FLAG_NEXT_KEM/i.test(badFlagText)) {
        throw new Error(`Expected 403 DEPOSIT_FLAG_NEXT_KEM error, got ${badFlagRes.status}: ${badFlagText}`)
      }

      // Regression: Deposit with mutually exclusive DEPOSIT_FLAG_SEPARATE_RENT_PAYER | DEPOSIT_FLAG_FEE_FROM_AMOUNT MUST be rejected
      const badComboDepData = new Uint8Array(testDepIx.data)
      badComboDepData[5] =
        DEPOSIT_FLAG_NATIVE_SOL |
        DEPOSIT_FLAG_DYNAMIC_MEMO |
        DEPOSIT_FLAG_SEPARATE_RENT_PAYER |
        DEPOSIT_FLAG_FEE_FROM_AMOUNT
      const badComboWire = compileKitV0Transaction({
        feePayer: testFeePayer,
        recentBlockhash: '11111111111111111111111111111111',
        lastValidBlockHeight: 1n,
        instructions: [{ ...testDepIx, data: badComboDepData }],
        computeUnitLimit: CU_LIMIT_DEPOSIT,
        
      })
      const badComboRes = await webWorker.fetch(
        new Request('https://audren.xyz/api/rpc/send', {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            origin: 'https://audren.xyz',
            'sec-fetch-site': 'same-origin',
          },
          body: JSON.stringify({
            cluster: 'mainnet',
            transactionB64: Buffer.from(badComboWire).toString('base64'),
          }),
        }),
        { ...dummyEnv, MAINNET_RPC_URL: 'https://rpc.example.invalid' },
      )
      const badComboText = await badComboRes.text()
      if (badComboRes.status !== 403 || !/mutually exclusive/i.test(badComboText)) {
        throw new Error(
          `Expected 403 mutually exclusive for SEPARATE_RENT_PAYER | FEE_FROM_AMOUNT, got ${badComboRes.status}: ${badComboText}`,
        )
      }

      // Regression: Deposit with DEPOSIT_FLAG_SEPARATE_RENT_PAYER (0x10) has rent_payer at slot 14 (NOT a TransferHook account).
      const rentPayerBytes = new Uint8Array(32).fill(0x9a)
      const sepRentDepData = new Uint8Array(testDepIx.data)
      sepRentDepData[5] = DEPOSIT_FLAG_SEPARATE_RENT_PAYER | DEPOSIT_FLAG_NATIVE_SOL
      const sepRentAccounts = [
        ...testDepIx.accounts.slice(0, 14),
        { pubkey: rentPayerBytes, isSigner: true, isWritable: true },
      ]
      const sepRentWire = compileKitV0Transaction({
        feePayer: testFeePayer,
        recentBlockhash: '11111111111111111111111111111111',
        lastValidBlockHeight: 1n,
        instructions: [{ ...testDepIx, accounts: sepRentAccounts, data: sepRentDepData }],
        computeUnitLimit: CU_LIMIT_DEPOSIT,
        priorityMicroLamportsPerCu: 2_000_000n,
        
      })
      const sepRentOkRes = await webWorker.fetch(
        new Request('https://audren.xyz/api/rpc/send', {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            origin: 'https://audren.xyz',
            'sec-fetch-site': 'same-origin',
          },
          body: JSON.stringify({
            cluster: 'mainnet',
            transactionB64: Buffer.from(sepRentWire).toString('base64'),
          }),
        }),
        { ...dummyEnv, MAINNET_RPC_URL: 'https://rpc.example.invalid' },
      )
      if (sepRentOkRes.status !== 200) {
        throw new Error(
          `Expected 200 for Deposit with DEPOSIT_FLAG_SEPARATE_RENT_PAYER (rent_payer must not be misclassified as TransferHook), got ${sepRentOkRes.status}: ${await sepRentOkRes.text()}`,
        )
      }
    } finally {
      globalThis.fetch = origFetchLh
    }
  }

  // Kamino Lending & Yield Vault ExecViaEscrow plan + /api/defi/kamino-quote + /api/rpc/send KLend refreshReserve guard
  {
    const {
      KLEND_PROGRAM_ID,
      KVAULT_PROGRAM_ID,
      USDC_MAINNET_MINT,
      KLEND_CUSDC_MINT,
      KVAULT_PRIME_USDC_SHARES_MINT,
      DISC_KLEND_REFRESH_RESERVE,
      buildKaminoExecPlan,
    } = await import('../lib/kamino-defi')
    const escrow0 = deriveEscrow(0, 0).address
    const pSupply = buildKaminoExecPlan({ action: 'klend_supply', escrowPda: escrow0, amountIn: 1_000_000n })
    if (
      pSupply.routerProg !== KLEND_PROGRAM_ID ||
      pSupply.inMint !== USDC_MAINNET_MINT ||
      pSupply.outMint !== KLEND_CUSDC_MINT ||
      pSupply.routerAccounts.length !== 12 ||
      pSupply.preInstructions.length !== 1 ||
      pSupply.preInstructions[0]!.accounts.some((a) => a.isSigner) ||
      pSupply.feeOnOutput !== false
    ) {
      throw new Error('Unexpected klend_supply plan layout')
    }
    const pRedeem = buildKaminoExecPlan({ action: 'klend_redeem', escrowPda: escrow0, amountIn: 800_000n })
    if (pRedeem.routerAccounts.length !== 12 || pRedeem.feeOnOutput !== true || pRedeem.preInstructions.length !== 1) {
      throw new Error('Unexpected klend_redeem plan layout')
    }
    const pVDep = buildKaminoExecPlan({ action: 'kvault_deposit', escrowPda: escrow0, amountIn: 1_000_000n })
    if (
      pVDep.routerProg !== KVAULT_PROGRAM_ID ||
      pVDep.outMint !== KVAULT_PRIME_USDC_SHARES_MINT ||
      pVDep.routerAccounts.length !== 15 ||
      pVDep.preInstructions.length !== 0
    ) {
      throw new Error('Unexpected kvault_deposit plan layout')
    }
    const pVWAvail = buildKaminoExecPlan({
      action: 'kvault_withdraw',
      escrowPda: escrow0,
      amountIn: 900_000n,
      useDisinvestWithdraw: false,
    })
    const pVWDisinv = buildKaminoExecPlan({
      action: 'kvault_withdraw',
      escrowPda: escrow0,
      amountIn: 900_000n,
      useDisinvestWithdraw: true,
    })
    if (
      pVWAvail.routerAccounts.length !== 16 ||
      pVWAvail.preInstructions.length !== 0 ||
      pVWAvail.feeOnOutput !== true ||
      pVWDisinv.routerAccounts.length !== 27 ||
      pVWDisinv.preInstructions.length !== 1 ||
      pVWDisinv.feeOnOutput !== true
    ) {
      throw new Error('Unexpected kvault_withdraw plan layout')
    }

    // Worker /api/defi/kamino-quote must reject bad actions/amounts cleanly with 400
    const badKaminoRes = await webWorker.fetch(
      new Request('https://audren.xyz/api/defi/kamino-quote?action=bogus&amount=1000000', { method: 'GET' }),
      dummyEnv,
    )
    if (badKaminoRes.status !== 400) {
      throw new Error(`Expected 400 for bogus kamino-quote action, got ${badKaminoRes.status}`)
    }
    const zeroKaminoRes = await webWorker.fetch(
      new Request('https://audren.xyz/api/defi/kamino-quote?action=klend_supply&amount=0', { method: 'GET' }),
      dummyEnv,
    )
    if (zeroKaminoRes.status !== 400) {
      throw new Error(`Expected 400 for zero kamino-quote amount, got ${zeroKaminoRes.status}`)
    }

    // Worker /api/rpc/send must reject a non-refreshReserve KLend instruction
    const badKlendWire = compileKitV0Transaction({
      feePayer: keys.spendPk ? deriveEscrow(0, 1).address : escrow0,
      recentBlockhash: '11111111111111111111111111111111',
      lastValidBlockHeight: 1n,
      instructions: [
        {
          programId: base58Decode(KLEND_PROGRAM_ID),
          accounts: pSupply.preInstructions[0]!.accounts.map((a) => ({
            pubkey: base58Decode(a.pubkey),
            isSigner: a.isSigner,
            isWritable: a.isWritable,
          })),
          data: Uint8Array.from([0xff, ...DISC_KLEND_REFRESH_RESERVE.slice(1)]),
        },
        {
          programId: base58Decode(AUDREN_PROGRAM_ID),
          accounts: [],
          data: Uint8Array.from([TAG_DEPOSIT, 0, 0, 0, 0]),
        },
      ],
      computeUnitLimit: 300_000,
      
    })
    const badKlendRes = await webWorker.fetch(
      new Request('https://audren.xyz/api/rpc/send', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://audren.xyz',
          'sec-fetch-site': 'same-origin',
        },
        body: JSON.stringify({
          cluster: 'mainnet',
          transactionB64: Buffer.from(badKlendWire).toString('base64'),
        }),
      }),
      dummyEnv,
    )
    if (badKlendRes.status !== 403 && badKlendRes.status !== 400) {
      throw new Error(`Expected 403/400 for non-refreshReserve KLend ix on /api/rpc/send, got ${badKlendRes.status}`)
    }
    const badKlendText = await badKlendRes.text()
    if (!/refreshReserve|allowlist|not permitted/i.test(badKlendText)) {
      throw new Error(`Expected KLend refreshReserve rejection detail, got ${badKlendText}`)
    }

    // Worker /api/rpc/send must also reject a standalone KLend refreshReserve without an Audren instruction
    const standaloneKlendWire = compileKitV0Transaction({
      feePayer: keys.spendPk ? deriveEscrow(0, 1).address : escrow0,
      recentBlockhash: '11111111111111111111111111111111',
      lastValidBlockHeight: 1n,
      instructions: [
        {
          programId: base58Decode(KLEND_PROGRAM_ID),
          accounts: pSupply.preInstructions[0]!.accounts.map((a) => ({
            pubkey: base58Decode(a.pubkey),
            isSigner: a.isSigner,
            isWritable: a.isWritable,
          })),
          data: DISC_KLEND_REFRESH_RESERVE,
        },
      ],
      computeUnitLimit: 100_000,
      
    })
    const standaloneKlendRes = await webWorker.fetch(
      new Request('https://audren.xyz/api/rpc/send', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://audren.xyz',
          'sec-fetch-site': 'same-origin',
        },
        body: JSON.stringify({
          cluster: 'mainnet',
          transactionB64: Buffer.from(standaloneKlendWire).toString('base64'),
        }),
      }),
      dummyEnv,
    )
    if (standaloneKlendRes.status !== 403) {
      throw new Error(
        `Expected 403 for standalone KLend refreshReserve without Audren ix, got ${standaloneKlendRes.status}`,
      )
    }
  }

  // Additional RPC broadcast & cluster-guard regressions:
  // (a) Wrong-cluster genesis hash on READ routes (/api/rpc/accounts) MUST fail closed 503 RPC_CLUSTER_MISMATCH
  // (b) All-URLs-failed-genesis on /api/rpc/send MUST return pre-broadcast broadcasted: false (NOT timedOut/pending)
  {
    const origFetchR9 = globalThis.fetch
    try {
      let readMethodCalledOnWrongCluster = false
      globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
        const rpcBody = JSON.parse(String(init?.body ?? '{}')) as { method?: string }
        if (rpcBody.method === 'getGenesisHash') {
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: 1,
              result: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG', // Devnet genesis on Mainnet endpoint
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          )
        }
        readMethodCalledOnWrongCluster = true
        return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { value: [null] } }))
      }) as typeof fetch
      const readMismatchRes = await webWorker.fetch(
        new Request('https://audren.xyz/api/rpc/accounts', {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            origin: 'https://audren.xyz',
            'sec-fetch-site': 'same-origin',
          },
          body: JSON.stringify({
            cluster: 'mainnet',
            addresses: [AUDREN_PROGRAM_ID],
          }),
        }),
        { ...dummyEnv, MAINNET_RPC_URL: 'https://wrong-cluster-read-r9.example.invalid' },
      )
      const readMismatchJson = (await readMismatchRes.json()) as { code?: string }
      if (
        readMismatchRes.status !== 503 ||
        readMismatchJson.code !== 'RPC_CLUSTER_MISMATCH' ||
        readMethodCalledOnWrongCluster
      ) {
        throw new Error(
          `Expected 503 RPC_CLUSTER_MISMATCH with 0 read calls on wrong genesis, got ${readMismatchRes.status}/${readMismatchJson.code} readCalled=${readMethodCalledOnWrongCluster}`,
        )
      }

      let sendCalledWhenGenesisDown = false
      globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
        const rpcBody = JSON.parse(String(init?.body ?? '{}')) as { method?: string }
        if (rpcBody.method === 'getGenesisHash') {
          return new Response('upstream down', { status: 503 })
        }
        sendCalledWhenGenesisDown = true
        return new Response('unexpected', { status: 500 })
      }) as typeof fetch
      const preBroadcastRes = await webWorker.fetch(
        new Request('https://audren.xyz/api/rpc/send', {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            origin: 'https://audren.xyz',
            'sec-fetch-site': 'same-origin',
          },
          body: JSON.stringify({
            cluster: 'mainnet',
            transactionB64: Buffer.from(v0Wire).toString('base64'),
          }),
        }),
        { ...dummyEnv, MAINNET_RPC_URL: 'https://genesis-503-r9.example.invalid' },
      )
      const preBroadcastJson = (await preBroadcastRes.json()) as {
        broadcasted?: boolean
        timedOut?: boolean
        code?: string
      }
      if (
        preBroadcastRes.status !== 503 ||
        preBroadcastJson.broadcasted !== false ||
        preBroadcastJson.timedOut === true ||
        sendCalledWhenGenesisDown
      ) {
        throw new Error(
          `Expected 503 broadcasted:false (pre-broadcast) when genesis check fails on all URLs, got ${preBroadcastRes.status} ${JSON.stringify(preBroadcastJson)} sendCalled=${sendCalledWhenGenesisDown}`,
        )
      }
    } finally {
      globalThis.fetch = origFetchR9
    }
  }

  // Round 2 web regressions:
  // 1. H01: Pin exact released v2.0.0 wallet key-derivation prompt & deterministic vault address
  {
    const testSk = new Uint8Array(32).fill(0x19)
    const testWallet = base58Encode(ed25519.getPublicKey(testSk))
    const v2Prompt = `Audren Vault Key Derivation\nCluster: mainnet\nWallet: ${testWallet}`
    const sig = ed25519.sign(new TextEncoder().encode(v2Prompt), testSk)
    const seed = new Uint8Array(createHash('sha256').update(sig).digest())
    const derived = deriveKeysFromSeed(seed)
    const liveVaultSrc = await readFile(resolve('components/LiveWalletVault.tsx'), 'utf8')
    if (
      !liveVaultSrc.includes('`Audren Vault Key Derivation\\nCluster: ${targetCluster}\\nWallet: ${targetWallet}`')
    ) {
      throw new Error('H01 regression: LiveWalletVault.tsx drifted from canonical released v2.0.0 key-derivation prompt')
    }
    if (!derived.shortAddress.startsWith('aud1') || derived.shortAddress.length < 40) {
      throw new Error(`H01 regression: unexpected derived address ${derived.shortAddress}`)
    }
  }

  // 2. M02: compileKitV0Transaction upgrades 62-meta + LUT instruction to Transaction v1 (0x81) instead of overflowing 64 v0 accounts
  {
    const feePayer = base58Encode(new Uint8Array(32).fill(0x01))
    const progIdBytes = new Uint8Array(32).fill(0x02)
    const metas = Array.from({ length: 62 }, (_, idx) => {
      const b = new Uint8Array(32)
      b[0] = 0x10
      b[1] = idx + 1
      return { pubkey: b, isSigner: false, isWritable: false }
    })
    const altAddr = base58Encode(new Uint8Array(32).fill(0xee))
    const wireWithAlt = compileKitV0Transaction({
      feePayer,
      recentBlockhash: base58Encode(new Uint8Array(32).fill(0x55)),
      lastValidBlockHeight: 123_456n,
      instructions: [{ programId: progIdBytes, accounts: metas, data: new Uint8Array([0x14, 0x01]) }],
      computeUnitLimit: 300_000,
      lookupTables: { [altAddr]: metas.slice(0, 10).map((m) => base58Encode(m.pubkey)) },
    })
    // Transaction v1 (0x81) wire begins with version prefix byte 0x81 (SIMD-0385) before signatures
    if (wireWithAlt[0] !== 0x81 || wireWithAlt.byteLength > 4_096) {
      throw new Error(
        `M02 regression: expected Transaction v1 (0x81, <= 4096 B) for 62-meta + LUT + ComputeBudget tx, got prefix=0x${wireWithAlt[0]?.toString(16)} len=${wireWithAlt.byteLength}`,
      )
    }
  }

  // 3. H02 (19-decimal SPL mint), M05 (processed tx error stays failed: false), L01 (strict /api/rpc/rent rejects null -> 503)
  {
    const origFetchR2 = globalThis.fetch
    const mint19 = base58Encode(new Uint8Array(32).fill(0x7a))
    const owner19 = base58Encode(new Uint8Array(32).fill(0x7b))
    const ata19 = base58Encode(new Uint8Array(32).fill(0x7c))
    const sigProcessedErr = base58Encode(new Uint8Array(64).fill(0x7d))
    try {
      globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
        const rpcBody = JSON.parse(String(init?.body ?? '{}')) as { method?: string; params?: unknown[] }
        if (rpcBody.method === 'getGenesisHash') {
          return Response.json({ jsonrpc: '2.0', id: 1, result: '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d' })
        }
        if (rpcBody.method === 'getBalance') {
          return Response.json({ jsonrpc: '2.0', id: 1, result: { value: 500_000_000 } })
        }
        if (rpcBody.method === 'getTokenAccountsByOwner') {
          const progFilter = (rpcBody.params?.[1] as { programId?: string } | undefined)?.programId
          if (progFilter === 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA') {
            return Response.json({
              jsonrpc: '2.0',
              id: 1,
              result: {
                value: [
                  {
                    pubkey: ata19,
                    account: {
                      data: {
                        parsed: {
                          info: {
                            mint: mint19,
                            tokenAmount: {
                              amount: '10000000000000000000',
                              decimals: 19,
                              uiAmountString: '1',
                            },
                          },
                        },
                      },
                    },
                  },
                ],
              },
            })
          }
          return Response.json({ jsonrpc: '2.0', id: 1, result: { value: [] } })
        }
        if (rpcBody.method === 'getSignatureStatuses') {
          return Response.json({
            jsonrpc: '2.0',
            id: 1,
            result: { value: [{ slot: 123, err: { InstructionError: [0, { Custom: 1 }] }, confirmationStatus: 'processed' }] },
          })
        }
        if (rpcBody.method === 'getMinimumBalanceForRentExemption') {
          return Response.json({ jsonrpc: '2.0', id: 1, result: null })
        }
        return Response.json({ jsonrpc: '2.0', id: 1, result: null })
      }) as typeof fetch

      const r2Env = { ...dummyEnv, MAINNET_RPC_URL: 'https://r2-audit-mock.example.invalid' }

      // H02: 19-decimal SPL token must be returned by /api/wallet/balances
      const balRes = await webWorker.fetch(
        new Request(`https://audren.xyz/api/wallet/balances?cluster=mainnet&owner=${owner19}`, { method: 'GET' }),
        r2Env,
      )
      const balJson = (await balRes.json()) as { tokens?: Array<{ mint: string; decimals: number; amount: string }> }
      if (
        balRes.status !== 200 ||
        !balJson.tokens?.some((t) => t.mint === mint19 && t.decimals === 19 && t.amount === '10000000000000000000')
      ) {
        throw new Error(`H02 regression: /api/wallet/balances dropped 19-decimal SPL mint: ${JSON.stringify(balJson)}`)
      }

      // M05: processed error on /api/rpc/tx-status must stay confirmed=false, failed=false
      const txStRes = await webWorker.fetch(
        new Request('https://audren.xyz/api/rpc/tx-status', {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            origin: 'https://audren.xyz',
            'sec-fetch-site': 'same-origin',
          },
          body: JSON.stringify({ cluster: 'mainnet', signature: sigProcessedErr }),
        }),
        r2Env,
      )
      const txStJson = (await txStRes.json()) as { confirmed?: boolean; failed?: boolean; confirmationStatus?: string }
      if (txStRes.status !== 200 || txStJson.confirmed !== false || txStJson.failed !== false) {
        throw new Error(`M05 regression: processed RPC error must not set failed=true: ${JSON.stringify(txStJson)}`)
      }

      // L01: strict /api/rpc/rent must reject null RPC rent results with 503 instead of caching estimates
      const rentRes = await webWorker.fetch(
        new Request('https://audren.xyz/api/rpc/rent?cluster=devnet', { method: 'GET' }),
        { ...dummyEnv, DEVNET_RPC_URL: 'https://r2-rent-null.example.invalid' },
      )
      if (rentRes.status !== 503) {
        throw new Error(`L01 regression: strict /api/rpc/rent returned HTTP ${rentRes.status} on null RPC rent values`)
      }
    } finally {
      globalThis.fetch = origFetchR2
    }
  }

  // Round 20 & Round 21 committed regression suite:
  //   1. vault-storage: clearToken delayed cross-tab scan (#1), staggered backwards-clock 3-tab
  //      + simultaneous 3-tab w/ 100ms delayed acks (#2), IDB-only mid-decryption clear fail-closed
  //      on final IDB open UnknownError (#3), and QuotaExceededError propagation (#12).
  //   2. max-fee-solver: non-monotone settlement boundary (#4), >16 unsolvable pair step-down (#5),
  //      Kamino post-merge preview parity (#6 / Claude #2), and 16-round consolidation Max parity (#11).
  {
    const idbStores = new Map<string, Map<string, unknown>>()
    const getStoreMap = (name: string) => {
      let m = idbStores.get(name)
      if (!m) {
        m = new Map()
        idbStores.set(name, m)
      }
      return m
    }
    let ackDelayMs = 0
    let failNextOpen = false
    let failPutQuota = false
    let suppressBc = false
    let channels: Array<{
      name: string
      onmessage: ((ev: { data: unknown }) => void) | null
      closed: boolean
    }> = []
    class MockBC {
      name: string
      onmessage: ((ev: { data: unknown }) => void) | null = null
      closed = false
      constructor(name: string) {
        this.name = name
        channels.push(this)
      }
      postMessage(data: unknown) {
        if (this.closed || suppressBc) return
        const msg = data as { type?: string }
        const delay = msg?.type === 'save_start_ack' ? ackDelayMs : 0
        const targets = channels.filter((c) => c !== this && !c.closed && c.name === this.name)
        for (const t of targets) {
          if (delay > 0) {
            setTimeout(() => {
              if (!t.closed) t.onmessage?.({ data })
            }, delay)
          } else {
            queueMicrotask(() => {
              if (!t.closed) t.onmessage?.({ data })
            })
          }
        }
      }
      close() {
        this.closed = true
        channels = channels.filter((c) => c !== this)
      }
    }
    // Serialized readwrite transaction queue matching the IndexedDB specification
    let rwChain = Promise.resolve()
    let failNextReadonlyTx = false
    let idbOpenCount = 0
    const fakeIndexedDB = {
      open() {
        idbOpenCount += 1
        const req: Record<string, unknown> = { result: null, error: null }
        if (failNextOpen) {
          failNextOpen = false
          queueMicrotask(() => {
            req.error = new Error('UnknownError')
            ;(req.onerror as (() => void) | null)?.()
          })
          return req
        }
        let dbClosed = false
        const db = {
          objectStoreNames: { contains: (s: string) => idbStores.has(s) },
          createObjectStore: (s: string) => {
            getStoreMap(s)
            return {}
          },
          transaction: (_stores: string | string[], mode = 'readonly') => {
            // Codex R25 #2: Mirror real IndexedDB / fake-indexeddb@6.2.9 — opening a transaction on
            // a closed IDBDatabase handle MUST throw InvalidStateError so premature close bugs fail loudly.
            if (dbClosed) {
              const e = new Error('InvalidStateError: The database connection is closing.')
              e.name = 'InvalidStateError'
              throw e
            }
            const tx: Record<string, unknown> = {
              oncomplete: null,
              onerror: null,
              onabort: null,
              error: null,
            }
            const shouldFailTx = mode === 'readonly' && failNextReadonlyTx
            if (shouldFailTx) failNextReadonlyTx = false
            const ops: Array<() => void> = []
            let scheduled = false
            const flush = () => {
              if (scheduled) return
              scheduled = true
              const run = () => {
                try {
                  if (shouldFailTx) {
                    throw new Error('UnknownError')
                  }
                  while (ops.length > 0) {
                    ops.shift()!()
                  }
                  ;(tx.oncomplete as (() => void) | null)?.()
                } catch (err) {
                  tx.error = err
                  ;(tx.onerror as (() => void) | null)?.()
                }
              }
              if (mode === 'readwrite') {
                rwChain = rwChain.then(
                  () =>
                    new Promise<void>((r) => {
                      queueMicrotask(() => {
                        run()
                        r()
                      })
                    }),
                )
              } else {
                queueMicrotask(run)
              }
            }
            tx.objectStore = (s: string) => {
              const map = getStoreMap(s)
              return {
                get: (k: string) => {
                  const r: Record<string, unknown> = { result: undefined }
                  ops.push(() => {
                    r.result = map.get(k)
                    ;(r.onsuccess as (() => void) | null)?.()
                  })
                  flush()
                  return r
                },
                put: (val: unknown, k: string) => {
                  const r: Record<string, unknown> = { result: k }
                  ops.push(() => {
                    if (failPutQuota) {
                      const e = new Error('QuotaExceededError')
                      e.name = 'QuotaExceededError'
                      throw e
                    }
                    map.set(k, val)
                    ;(r.onsuccess as (() => void) | null)?.()
                  })
                  flush()
                  return r
                },
                delete: (k: string) => {
                  const r: Record<string, unknown> = {}
                  ops.push(() => {
                    map.delete(k)
                    ;(r.onsuccess as (() => void) | null)?.()
                  })
                  flush()
                  return r
                },
              }
            }
            return tx
          },
          close: () => {
            dbClosed = true
          },
        }
        queueMicrotask(() => {
          req.result = db
          ;(req.onupgradeneeded as ((e: unknown) => void) | null)?.({ target: req })
          ;(req.onsuccess as (() => void) | null)?.()
        })
        return req
      },
    }

    const origWindow = (globalThis as Record<string, unknown>).window
    const origBC = (globalThis as Record<string, unknown>).BroadcastChannel
    const origIdb = (globalThis as Record<string, unknown>).indexedDB
    const origNavDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator')
    const origDateNow = Date.now
    const origDecrypt = crypto.subtle.decrypt.bind(crypto.subtle)
    const origEncrypt = crypto.subtle.encrypt.bind(crypto.subtle)
    try {
      ;(globalThis as Record<string, unknown>).BroadcastChannel = MockBC
      ;(globalThis as Record<string, unknown>).indexedDB = fakeIndexedDB
      ;(globalThis as Record<string, unknown>).window = {
        localStorage: {
          length: 0,
          key: () => null,
          getItem: () => null,
          setItem: () => {
            const e = new Error('QuotaExceededError')
            e.name = 'QuotaExceededError'
            throw e
          },
          removeItem: () => {},
        },
        indexedDB: fakeIndexedDB,
        addEventListener: () => {},
        removeEventListener: () => {},
      }
      Object.defineProperty(globalThis, 'navigator', { value: {}, configurable: true })

      const vKeys = { spendPkBytes: keys.spendPkBytes, nkBytes: keys.nkBytes }
      const makeSt = (slot: bigint) => {
        const s = new CompactWalletStore(0, slot)
        return s
      }
      type VaultMod = typeof import('../lib/vault-storage')
      const loadTabMod = async (tag: string): Promise<VaultMod> => {
        const url = new URL(`../lib/vault-storage.ts?r21tab=${tag}`, import.meta.url).href
        const m = (await import(url)) as VaultMod & { default?: VaultMod }
        return m.default ?? m
      }

      const [tA, tB, tC] = await Promise.all([loadTabMod('1'), loadTabMod('2'), loadTabMod('3')])

      // R21 #1: Clear token captured at scan start aborts persistence even with cross-tab BC suppressed
      await saveEncryptedCompactStore(vKeys, 'mainnet', 0, makeSt(123n), 'r21-scan')
      const scanToken = await captureVaultClearToken(vKeys.spendPkBytes, 'mainnet', 0, 'r21-scan')
      suppressBc = true
      await tB.clearEncryptedCompactStore(vKeys.spendPkBytes, 'mainnet', 0, 'r21-scan')
      suppressBc = false
      await saveEncryptedCompactStore(vKeys, 'mainnet', 0, makeSt(123n), 'r21-scan', scanToken)
      if (await isVaultClearTokenCurrent(scanToken)) {
        throw new Error('R21 #1 regression: clearToken stayed current after cross-tab peer clear')
      }
      const afterDelayedClear = await loadEncryptedCompactStore(vKeys, 'mainnet', 0, 'r21-scan')
      if (afterDelayedClear !== null) {
        throw new Error('R21 #1 regression: scan save resurrected cleared snapshot')
      }

      // R22 #1 / Claude R22 #1: Transient initial IDB open failure at scan start OR loader start fails closed
      await saveEncryptedCompactStore(vKeys, 'mainnet', 0, makeSt(777n), 'r22-transient')
      failNextOpen = true
      const transientToken = await captureVaultClearToken(
        vKeys.spendPkBytes,
        'mainnet',
        0,
        'r22-transient',
      )
      if (!transientToken.idbOpenFailedAtStart) {
        throw new Error('R22 #1 setup error: expected idbOpenFailedAtStart=true on transient IDB open error')
      }
      suppressBc = true
      await tB.clearEncryptedCompactStore(vKeys.spendPkBytes, 'mainnet', 0, 'r22-transient')
      suppressBc = false
      await saveEncryptedCompactStore(vKeys, 'mainnet', 0, makeSt(777n), 'r22-transient', transientToken)
      if (await isVaultClearTokenCurrent(transientToken)) {
        throw new Error('R22 #1 regression: transient-start token returned true after IDB recovered & cleared')
      }
      if ((await loadEncryptedCompactStore(vKeys, 'mainnet', 0, 'r22-transient')) !== null) {
        throw new Error('R22 #1 regression: transient-start save resurrected cleared snapshot')
      }
      // Also verify loadEncryptedCompactStore fails closed when its initial readIdbStartState fails transiently
      await saveEncryptedCompactStore(vKeys, 'mainnet', 0, makeSt(778n), 'r22-load-transient')
      failNextOpen = true
      const loadedOnInitialFail = await loadEncryptedCompactStore(
        vKeys,
        'mainnet',
        0,
        'r22-load-transient',
      )
      if (loadedOnInitialFail !== null) {
        throw new Error('R22 #1 regression: compact loader opened unguarded IDB after initial readIdbStartState failed')
      }

      // R21 #2 / Claude R21 #1: Backwards clock + 100ms delayed ack + oldest encrypt released first -> newest wins
      idbStores.clear()
      ackDelayMs = 100
      let fakeNow = 30_000
      Date.now = () => fakeNow
      const gates: Array<() => void> = []
      ;(crypto.subtle as unknown as { encrypt: typeof crypto.subtle.encrypt }).encrypt = async (
        ...args
      ) => {
        await new Promise<void>((r) => gates.push(r))
        return origEncrypt(...args)
      }
      const p101 = tA.saveEncryptedCompactStore(vKeys, 'mainnet', 0, makeSt(101n), 'r21-stagger')
      await new Promise((r) => setTimeout(r, 10))
      fakeNow = 20_000
      const p102 = tB.saveEncryptedCompactStore(vKeys, 'mainnet', 0, makeSt(102n), 'r21-stagger')
      await new Promise((r) => setTimeout(r, 10))
      fakeNow = 10_000
      const p103 = tC.saveEncryptedCompactStore(vKeys, 'mainnet', 0, makeSt(103n), 'r21-stagger')
      await new Promise((r) => setTimeout(r, 10))
      while (gates.length < 3) await new Promise((r) => setTimeout(r, 5))
      // Release oldest first (101, then 102, then 103)
      gates[0]!()
      await new Promise((r) => setTimeout(r, 15))
      gates[1]!()
      await new Promise((r) => setTimeout(r, 15))
      gates[2]!()
      await Promise.all([p101, p102, p103])
      ;(crypto.subtle as unknown as { encrypt: typeof crypto.subtle.encrypt }).encrypt = origEncrypt
      Date.now = origDateNow
      ackDelayMs = 0
      const staggeredLoaded = await loadEncryptedCompactStore(vKeys, 'mainnet', 0, 'r21-stagger')
      if (!staggeredLoaded || staggeredLoaded.birthdaySlot !== 103n) {
        throw new Error(
          `R21 #2 regression: expected newest backwards-clock tab 103, got ${staggeredLoaded?.birthdaySlot ?? 'null'}`,
        )
      }

      // R20 #1: Simultaneous 3-tab save with 100ms delayed acks persists >= 1 snapshot (never 0 writes)
      ackDelayMs = 100
      await Promise.all([
        tA.saveEncryptedCompactStore(vKeys, 'mainnet', 0, makeSt(201n), 'r21-sim'),
        tB.saveEncryptedCompactStore(vKeys, 'mainnet', 0, makeSt(202n), 'r21-sim'),
        tC.saveEncryptedCompactStore(vKeys, 'mainnet', 0, makeSt(203n), 'r21-sim'),
      ])
      ackDelayMs = 0
      const simLoaded = await loadEncryptedCompactStore(vKeys, 'mainnet', 0, 'r21-sim')
      if (!simLoaded || ![201n, 202n, 203n].includes(simLoaded.birthdaySlot)) {
        throw new Error(`R20 #1 regression: simultaneous 3-tab save yielded ${simLoaded?.birthdaySlot ?? 'null'}`)
      }

      // R23 #2 + R24 #3: Rejected save (`idbOpenFailedAtStart: true` after IDB recovers) in either
      // another tab OR the same tab MUST NOT bump IDB `writeSeq` or same-tab `saveSeqBySlot` and
      // cancel an earlier valid in-flight save — tested BOTH with localStorage throwing AND with
      // writable localStorage where IDB also fails the pre-check and recovers at commit (`forbidIdbRecovery`).
      const origLsRef = (globalThis.window as { localStorage: Storage }).localStorage
      const writableLsMap = new Map<string, string>()
      const writableLsMock = {
        get length() {
          return writableLsMap.size
        },
        key: (i: number) => Array.from(writableLsMap.keys())[i] ?? null,
        getItem: (k: string) => writableLsMap.get(k) ?? null,
        setItem: (k: string, v: string) => {
          writableLsMap.set(k, v)
        },
        removeItem: (k: string) => {
          writableLsMap.delete(k)
        },
      }
      for (const [sameTab, writableLs, failPreCheck] of [
        [false, false, false],
        [true, false, false],
        [false, true, false],
        [true, true, true],
      ] as const) {
        writableLsMap.clear()
        ;(globalThis.window as { localStorage: unknown }).localStorage = writableLs
          ? writableLsMock
          : origLsRef
        const scope = `r24-reject-${sameTab ? 'same' : 'cross'}-${writableLs ? 'ls' : 'nols'}-${failPreCheck ? 'rec' : 'imm'}`
        await tA.saveEncryptedCompactStore(vKeys, 'mainnet', 0, makeSt(500n), scope)
        failNextOpen = true
        const badToken = await (sameTab ? tA : tB).captureVaultClearToken(
          vKeys.spendPkBytes,
          'mainnet',
          0,
          scope,
        )
        if (!badToken.idbOpenFailedAtStart) {
          throw new Error(`R23 #2 / R24 #3 setup error: expected idbOpenFailedAtStart=true (${scope})`)
        }
        let enteredValidEncrypt!: () => void
        const enteredValidP = new Promise<void>((r) => {
          enteredValidEncrypt = r
        })
        let releaseValidEncrypt!: () => void
        let hookedValid = false
        ;(crypto.subtle as unknown as { encrypt: typeof crypto.subtle.encrypt }).encrypt = async (
          ...args
        ) => {
          if (!hookedValid) {
            hookedValid = true
            enteredValidEncrypt()
            await new Promise<void>((r) => {
              releaseValidEncrypt = r
            })
          }
          return origEncrypt(...args)
        }
        const validSaveP = tA.saveEncryptedCompactStore(vKeys, 'mainnet', 0, makeSt(501n), scope)
        await enteredValidP
        const opensBeforeReject = idbOpenCount
        if (failPreCheck) failNextOpen = true
        await (sameTab ? tA : tB).saveEncryptedCompactStore(
          vKeys,
          'mainnet',
          0,
          makeSt(499n),
          scope,
          badToken,
        )
        if (writableLs && idbOpenCount === opensBeforeReject) {
          throw new Error(`R24 #3 setup error: rejected save did not exercise IDB check (${scope})`)
        }
        releaseValidEncrypt()
        await validSaveP
        ;(crypto.subtle as unknown as { encrypt: typeof crypto.subtle.encrypt }).encrypt = origEncrypt
        const persisted = await loadEncryptedCompactStore(vKeys, 'mainnet', 0, scope)
        if (!persisted || persisted.birthdaySlot !== 501n) {
          throw new Error(
            `R23 #2 / R24 #3 regression (${scope}): rejected save cancelled valid pending save (got ${persisted?.birthdaySlot ?? 'null'})`,
          )
        }
      }

      // R24 #5: Lazy migration from localStorage back to IndexedDB opens IndexedDB ONCE (`calls === 1`)
      // for BOTH `loadEncryptedCompactStore` and `loadEncryptedMintMeta`, migrating cleanly even if a
      // hypothetical second `indexedDB.open()` would fail.
      {
        writableLsMap.clear()
        ;(globalThis.window as { localStorage: unknown }).localStorage = writableLsMock
        const origOpen = fakeIndexedDB.open.bind(fakeIndexedDB)
        const usdcMint = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'
        for (const kind of ['store', 'mint'] as const) {
          const scope = `r24-lazy-mig-${kind}`
          const recordsBefore = getStoreMap('compact_stores').size
          ;(globalThis.window as { indexedDB?: unknown }).indexedDB = undefined
          ;(globalThis as { indexedDB?: unknown }).indexedDB = undefined
          if (kind === 'store') {
            await tA.saveEncryptedCompactStore(vKeys, 'mainnet', 0, makeSt(826n), scope)
          } else {
            await tA.saveEncryptedMintMeta(
              vKeys,
              'mainnet',
              0,
              {
                [usdcMint]: {
                  symbol: 'USDC',
                  name: 'USDC',
                  decimals: 6,
                  tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
                },
              },
              scope,
            )
          }
          ;(globalThis.window as { indexedDB?: unknown }).indexedDB = fakeIndexedDB
          ;(globalThis as { indexedDB?: unknown }).indexedDB = fakeIndexedDB
          let calls = 0
          fakeIndexedDB.open = () => {
            if (++calls === 2) failNextOpen = true
            return origOpen()
          }
          const loadedVal =
            kind === 'store'
              ? (await tA.loadEncryptedCompactStore(vKeys, 'mainnet', 0, scope))?.birthdaySlot
              : (await tA.loadEncryptedMintMeta(vKeys, 'mainnet', 0, scope))[usdcMint]?.symbol
          fakeIndexedDB.open = origOpen
          const addedRecords = getStoreMap('compact_stores').size - recordsBefore
          // Verify subsequent IDB-only load (with localStorage empty) recovers the migrated record
          writableLsMap.clear()
          const idbOnlyVal =
            kind === 'store'
              ? (await tA.loadEncryptedCompactStore(vKeys, 'mainnet', 0, scope))?.birthdaySlot
              : (await tA.loadEncryptedMintMeta(vKeys, 'mainnet', 0, scope))[usdcMint]?.symbol
          const expected = kind === 'store' ? 826n : 'USDC'
          if (calls !== 1 || addedRecords < 1 || loadedVal !== expected || idbOnlyVal !== expected) {
            throw new Error(
              `R24 #5 regression (${kind}): calls=${calls} added=${addedRecords} loaded=${String(loadedVal)} idbOnly=${String(idbOnlyVal)}`,
            )
          }

          // R25 #2: Aborting the lazy-migration write (`failPutQuota = true`) MUST NOT close the
          // loader's shared `openDb` handle; intact wallet data must still load cleanly on that call!
          const abortScope = `r25-abort-mig-${kind}`
          writableLsMap.clear()
          ;(globalThis.window as { indexedDB?: unknown }).indexedDB = undefined
          ;(globalThis as { indexedDB?: unknown }).indexedDB = undefined
          if (kind === 'store') {
            await tA.saveEncryptedCompactStore(vKeys, 'mainnet', 0, makeSt(826n), abortScope)
          } else {
            await tA.saveEncryptedMintMeta(
              vKeys,
              'mainnet',
              0,
              {
                [usdcMint]: {
                  symbol: 'USDC',
                  name: 'USDC',
                  decimals: 6,
                  tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
                },
              },
              abortScope,
            )
          }
          ;(globalThis.window as { indexedDB?: unknown }).indexedDB = fakeIndexedDB
          ;(globalThis as { indexedDB?: unknown }).indexedDB = fakeIndexedDB
          failPutQuota = true
          let abortedLoadVal: unknown
          try {
            abortedLoadVal =
              kind === 'store'
                ? (await tA.loadEncryptedCompactStore(vKeys, 'mainnet', 0, abortScope))?.birthdaySlot
                : (await tA.loadEncryptedMintMeta(vKeys, 'mainnet', 0, abortScope))[usdcMint]?.symbol
          } finally {
            failPutQuota = false
          }
          if (abortedLoadVal !== expected) {
            throw new Error(
              `R25 #2 regression (${kind}): aborted lazy migration closed shared IDB handle (got ${String(abortedLoadVal)}, expected ${String(expected)})`,
            )
          }
        }
        ;(globalThis.window as { localStorage: unknown }).localStorage = origLsRef
      }

      // R23 #3: `loadEncryptedCompactStore` opens IndexedDB ONCE (reusing `openDb` for pre-decrypt
      // read and post-decrypt clear-seq verify), so a transient failure on any second open never
      // makes a present wallet cache appear empty (`314n, 314n, 314n`).
      {
        const scope = 'r23-single-open'
        await saveEncryptedCompactStore(vKeys, 'mainnet', 0, makeSt(314n), scope)
        const opensBefore = idbOpenCount
        const before = (await loadEncryptedCompactStore(vKeys, 'mainnet', 0, scope))?.birthdaySlot ?? null
        const opensPerLoad = idbOpenCount - opensBefore
        if (before !== 314n || opensPerLoad !== 1) {
          throw new Error(
            `R23 #3 regression: expected 1 IDB open & slot 314n, got opens=${opensPerLoad} slot=${before}`,
          )
        }
        const origOpen = fakeIndexedDB.open.bind(fakeIndexedDB)
        let callNum = 0
        fakeIndexedDB.open = () => {
          if (++callNum === 2) failNextOpen = true
          return origOpen()
        }
        const middle = (await loadEncryptedCompactStore(vKeys, 'mainnet', 0, scope))?.birthdaySlot ?? null
        fakeIndexedDB.open = origOpen
        const after = (await loadEncryptedCompactStore(vKeys, 'mainnet', 0, scope))?.birthdaySlot ?? null
        if (middle !== 314n || after !== 314n) {
          throw new Error(
            `R23 #3 regression: redundant 2nd open emptied present cache (got ${before}, ${middle}, ${after})`,
          )
        }
      }

      // R21 #3: IDB-only mid-decryption peer clear AND post-decryption IDB transaction error both
      // fail closed (null / {}) on the single reused IndexedDB handle.
      for (const mode of ['store', 'mint'] as const) {
        for (const scenario of ['peer_clear', 'post_tx_error'] as const) {
          const scope = `r21-failclosed-${scenario}`
          if (mode === 'store') {
            await saveEncryptedCompactStore(vKeys, 'mainnet', 0, makeSt(321n), scope)
          } else {
            await saveEncryptedMintMeta(
              vKeys,
              'mainnet',
              0,
              {
                EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v: {
                  symbol: 'USDC',
                  name: 'USD Coin',
                  decimals: 6,
                  tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
                },
              },
              scope,
            )
          }
          let releaseDec!: () => void
          let enteredDec!: () => void
          const enteredP = new Promise<void>((r) => {
            enteredDec = r
          })
          let intercepted = false
          ;(crypto.subtle as unknown as { decrypt: typeof crypto.subtle.decrypt }).decrypt = async (
            ...args
          ) => {
            if (!intercepted) {
              intercepted = true
              enteredDec()
              await new Promise<void>((r) => {
                releaseDec = r
              })
            }
            return origDecrypt(...args)
          }
          const loadP =
            mode === 'store'
              ? loadEncryptedCompactStore(vKeys, 'mainnet', 0, scope)
              : loadEncryptedMintMeta(vKeys, 'mainnet', 0, scope)
          await enteredP
          if (scenario === 'peer_clear') {
            suppressBc = true
            await tB.clearEncryptedCompactStore(vKeys.spendPkBytes, 'mainnet', 0, scope)
            suppressBc = false
          } else {
            failNextReadonlyTx = true
          }
          releaseDec()
          const out = await loadP
          ;(crypto.subtle as unknown as { decrypt: typeof crypto.subtle.decrypt }).decrypt = origDecrypt
          if (scenario === 'post_tx_error' && failNextReadonlyTx) {
            throw new Error(
              `R21 #3 test setup error: post-decryption IDB readonly tx was not exercised for mode=${mode}`,
            )
          }
          if (mode === 'store' && out !== null) {
            throw new Error(
              `R21 #3 regression (${scenario}): compact store loader failed open on post-decryption check`,
            )
          }
          if (mode === 'mint' && Object.keys(out as Record<string, unknown>).length !== 0) {
            throw new Error(
              `R21 #3 regression (${scenario}): mint meta loader failed open on post-decryption check`,
            )
          }
        }
      }

      // R21 #12: saveEncryptedCompactStore propagates QuotaExceededError when both backends fail
      failPutQuota = true
      let quotaThrew = false
      try {
        await saveEncryptedCompactStore(vKeys, 'mainnet', 0, makeSt(456n), 'r21-quota')
      } catch {
        quotaThrew = true
      } finally {
        failPutQuota = false
      }
      if (!quotaThrew) {
        throw new Error('R21 #12 regression: saveEncryptedCompactStore swallowed QuotaExceededError')
      }
    } finally {
      Date.now = origDateNow
      ;(crypto.subtle as unknown as { decrypt: typeof crypto.subtle.decrypt }).decrypt = origDecrypt
      ;(crypto.subtle as unknown as { encrypt: typeof crypto.subtle.encrypt }).encrypt = origEncrypt
      ;(globalThis as Record<string, unknown>).BroadcastChannel = origBC
      ;(globalThis as Record<string, unknown>).indexedDB = origIdb
      if (origNavDesc) Object.defineProperty(globalThis, 'navigator', origNavDesc)
      if (origWindow === undefined) {
        delete (globalThis as { window?: unknown }).window
      } else {
        ;(globalThis as Record<string, unknown>).window = origWindow
      }
    }

    // R21 #4 & #5: max-fee-solver non-monotone settlement boundary + 21-note >16-step exact solver
    const wsolBytes = base58Decode(WSOL_MINT)
    const makeOwned = (amt: bigint, idx: number, bundleIndex: bigint): OwnedNote => ({
      poolId: 0,
      bundleIndex,
      slotInBundle: 0,
      bundleKind: 0,
      memoIndex: BigInt(idx),
      mint: wsolBytes,
      amount: amt,
      tweak: new Uint8Array(32).fill(idx + 1),
      blinding: new Uint8Array(32).fill(idx + 2),
      stealthOwner: new Uint8Array(32).fill(idx + 3),
      commitment: new Uint8Array(32).fill(idx + 11),
      bundleLeaf: new Uint8Array(32).fill(idx + 12),
      nullifier: new Uint8Array(32).fill(idx + 21),
      sibA: new Uint8Array(32),
      sibB: new Uint8Array(32),
      sibC: new Uint8Array(32),
      producerNf0: new Uint8Array(32),
      execOtherOutAmount: 0n,
      execOtherRfdAmount: 0n,
      // Codex R22 #12: Canonical PAYMENT_ID_BYTES = 14 (28 hex chars), round-trip verified below.
      paymentId: new Uint8Array(14),
      isDynamic: false,
      isRefund: false,
      spent: false,
      authenticated: true,
      frozenIntraSiblings: null,
    })
    // Verify makeOwned fixture round-trips cleanly through CompactWalletStore serialization
    {
      const rtStore = new CompactWalletStore(0, 10n)
      rtStore.notes.push(makeOwned(1_000_000n, 0, 1n))
      const rtParsed = CompactWalletStore.fromJSON(rtStore.toJSON())
      if (rtParsed.notes.length !== 1 || rtParsed.notes[0]!.paymentId.byteLength !== 14) {
        throw new Error('R22 #12 regression: makeOwned note failed CompactWalletStore JSON round-trip')
      }
    }
    const makeTariffClient = (reject2Out = false) => ({
      async getFeeQuote(req: { amount?: string; outputCount?: number }) {
        const amt = BigInt(req.amount ?? '100000000')
        const outCnt = req.outputCount ?? 2
        if (reject2Out && outCnt === 2) {
          const e = new Error('AMOUNT_TOO_SMALL') as Error & { code?: string; status?: number }
          e.code = 'AMOUNT_TOO_SMALL'
          e.status = 400
          throw e
        }
        const pct = (amt * 1000n) / 10000n
        const floor = outCnt === 1 ? 1_000_000n : 16_000_000n
        const fee = pct > floor ? pct : floor
        if (fee > (amt * 1500n) / 10000n) {
          const e = new Error('AMOUNT_TOO_SMALL') as Error & { code?: string; status?: number }
          e.code = 'AMOUNT_TOO_SMALL'
          e.status = 400
          throw e
        }
        return {
          billingMode: 'self_paying' as const,
          feeMint: WSOL_MINT,
          relayerFee: fee.toString(),
          feeBps: 1000,
          maxFeeBps: 1500,
          minFlatFeeUnits: floor.toString(),
          lamportsPerSol: '1000000000',
        }
      },
    })

    // R21 #4: [44M (settled), 65M (unsettled), 29M (unsettled)] -> 66_363_637n both w/ and w/o achievableTotals & t2=null
    const r4Notes = [makeOwned(44_000_000n, 0, 10n), makeOwned(65_000_000n, 1, 200n), makeOwned(29_000_000n, 2, 201n)]
    const r4Sel = (need: bigint) =>
      selectInputNotes(r4Notes, need, { strategy: 'privacy_consolidate', stableBundleIndex: 100n })?.reduce(
        (s: bigint, n: OwnedNote) => s + n.amount,
        0n,
      ) ?? 109_000_000n
    for (const [withTotals, reject2] of [
      [false, false],
      [false, true],
      [true, false],
    ] as const) {
      const res4 = await solveExecMaxAcrossBudgets({
        client: makeTariffClient(reject2) as never,
        cluster: 'mainnet',
        mint: WSOL_MINT,
        feeModel: 'onchain',
        missingAtaCount: 0,
        extraAtaMints: [],
        budgets: [
          {
            budget: 109_000_000n,
            omitNf1: false,
            selectedTotalFor: r4Sel,
            omitNf1For: () => false,
            findPositiveChangeBelow: createExactPositiveChangeFinder(r4Notes, {
              strategy: 'privacy_consolidate',
              stableBundleIndex: 100n,
            }),
            ...(withTotals ? { achievableTotals: collectAchievableSpendTotals(r4Notes, 109_000_000n) } : {}),
          },
        ],
        isCurrent: () => true,
      })
      if (res4.bestAmt !== 66_363_637n) {
        throw new Error(`R21 #4 regression (withTotals=${withTotals}, t2Null=${reject2}): expected 66363637, got ${res4.bestAmt}`)
      }
    }

    // R21 #5: 60M + 19 notes (49_999_999 - 11k) + 45M -> 95_454_546n (beyond old 16-step cap!)
    const r5Notes = [
      makeOwned(60_000_000n, 0, 10n),
      ...Array.from({ length: 19 }, (_, k) => makeOwned(49_999_999n - BigInt(k) * 11n, k + 1, 11n + BigInt(k))),
      makeOwned(45_000_000n, 20, 31n),
    ]
    const r5Sel = (need: bigint) =>
      selectInputNotes(r5Notes, need, { strategy: 'privacy_consolidate', stableBundleIndex: 100n })?.reduce(
        (s: bigint, n: OwnedNote) => s + n.amount,
        0n,
      ) ?? 109_999_999n
    for (const reject2 of [false, true]) {
      const res5 = await solveExecMaxAcrossBudgets({
        client: makeTariffClient(reject2) as never,
        cluster: 'mainnet',
        mint: WSOL_MINT,
        feeModel: 'onchain',
        missingAtaCount: 0,
        extraAtaMints: [],
        budgets: [
          {
            budget: 109_999_999n,
            omitNf1: false,
            selectedTotalFor: r5Sel,
            omitNf1For: () => false,
            findPositiveChangeBelow: createExactPositiveChangeFinder(r5Notes, {
              strategy: 'privacy_consolidate',
              stableBundleIndex: 100n,
            }),
          },
        ],
        isCurrent: () => true,
      })
      if (res5.bestAmt !== 95_454_546n) {
        throw new Error(`R21 #5 regression (t2Null=${reject2}): expected 95454546, got ${res5.bestAmt}`)
      }
    }

    // R19 & R20 controls: [60M, 49_999_999, 49_999_998] -> 99_999_999n and [60M, 49_999_999, 45M] -> 95_454_546n
    {
      const r19Notes = [makeOwned(60_000_000n, 0, 10n), makeOwned(49_999_999n, 1, 11n), makeOwned(49_999_998n, 2, 12n)]
      const r19Sel = (need: bigint) =>
        selectInputNotes(r19Notes, need, { strategy: 'privacy_consolidate', stableBundleIndex: 100n })?.reduce(
          (s: bigint, n: OwnedNote) => s + n.amount,
          0n,
        ) ?? 109_999_999n
      const res19 = await solveExecMaxAcrossBudgets({
        client: makeTariffClient(false) as never,
        cluster: 'mainnet',
        mint: WSOL_MINT,
        feeModel: 'onchain',
        missingAtaCount: 0,
        extraAtaMints: [],
        budgets: [
          {
            budget: 109_999_999n,
            omitNf1: false,
            selectedTotalFor: r19Sel,
            omitNf1For: () => false,
            findPositiveChangeBelow: createExactPositiveChangeFinder(r19Notes, {
              strategy: 'privacy_consolidate',
              stableBundleIndex: 100n,
            }),
          },
        ],
        isCurrent: () => true,
      })
      if (res19.bestAmt !== 99_999_999n) {
        throw new Error(`R19 control regression: expected 99999999, got ${res19.bestAmt}`)
      }
    }

    // R22 #3: 65 settled notes (60M + 63 x 49_999_999 + 45M) with collectAchievableSpendTotals -> 95_454_546n
    {
      const r65Notes = [
        makeOwned(60_000_000n, 0, 10n),
        ...Array.from({ length: 63 }, (_, k) => makeOwned(49_999_999n, k + 1, 11n + BigInt(k))),
        makeOwned(45_000_000n, 64, 80n),
      ]
      const r65Sel = (need: bigint) =>
        selectInputNotes(r65Notes, need, { strategy: 'privacy_consolidate', stableBundleIndex: 100n })?.reduce(
          (s: bigint, n: OwnedNote) => s + n.amount,
          0n,
        ) ?? 109_999_999n
      const r65Totals = collectAchievableSpendTotals(r65Notes, 109_999_999n)
      for (const reject2 of [false, true]) {
        const res65 = await solveExecMaxAcrossBudgets({
          client: makeTariffClient(reject2) as never,
          cluster: 'mainnet',
          mint: WSOL_MINT,
          feeModel: 'onchain',
          missingAtaCount: 0,
          extraAtaMints: [],
          budgets: [
            {
              budget: 109_999_999n,
              omitNf1: false,
              selectedTotalFor: r65Sel,
              omitNf1For: () => false,
              achievableTotals: r65Totals,
              findPositiveChangeBelow: createExactPositiveChangeFinder(r65Notes, {
                strategy: 'privacy_consolidate',
                stableBundleIndex: 100n,
              }),
            },
          ],
          isCurrent: () => true,
        })
        if (res65.bestAmt !== 95_454_546n) {
          throw new Error(`R22 #3 65-note regression (t2Null=${reject2}): expected 95454546, got ${res65.bestAmt}`)
        }
      }
    }

    // R22 #4: Narrow non-monotone settlement island [44M settled, 72_919_802 unsettled, 29M unsettled]
    // (10 bps fee, 15% cap, 1 / 16M floors) WITHOUT achievableTotals -> 72_927_073n
    {
      const narrowNotes = [
        makeOwned(44_000_000n, 0, 10n),
        makeOwned(72_919_802n, 1, 200n),
        makeOwned(29_000_000n, 2, 201n),
      ]
      const narrowSel = (need: bigint) =>
        selectInputNotes(narrowNotes, need, { strategy: 'privacy_consolidate', stableBundleIndex: 100n })?.reduce(
          (s: bigint, n: OwnedNote) => s + n.amount,
          0n,
        ) ?? 116_919_802n
      const make10BpsClient = (reject2Out: boolean) => ({
        async getFeeQuote(req: { amount?: string; outputCount?: number }) {
          const amt = BigInt(req.amount ?? '100000000')
          const outCnt = req.outputCount ?? 2
          if (reject2Out && outCnt === 2) {
            const e = new Error('AMOUNT_TOO_SMALL') as Error & { code?: string; status?: number }
            e.code = 'AMOUNT_TOO_SMALL'
            e.status = 400
            throw e
          }
          const pct = (amt * 10n) / 10000n
          const floor = outCnt === 1 ? 1n : 16_000_000n
          const fee = pct > floor ? pct : floor
          if (fee > (amt * 1500n) / 10000n) {
            const e = new Error('AMOUNT_TOO_SMALL') as Error & { code?: string; status?: number }
            e.code = 'AMOUNT_TOO_SMALL'
            e.status = 400
            throw e
          }
          return {
            billingMode: 'self_paying' as const,
            feeMint: WSOL_MINT,
            relayerFee: fee.toString(),
            feeBps: 10,
            maxFeeBps: 1500,
            minFlatFeeUnits: floor.toString(),
            lamportsPerSol: '1000000000',
          }
        },
      })
      for (const reject2 of [false, true]) {
        const resNarrow = await solveExecMaxAcrossBudgets({
          client: make10BpsClient(reject2) as never,
          cluster: 'mainnet',
          mint: WSOL_MINT,
          feeModel: 'onchain',
          missingAtaCount: 0,
          extraAtaMints: [],
          budgets: [
            {
              budget: 116_919_802n,
              omitNf1: false,
              selectedTotalFor: narrowSel,
              omitNf1For: () => false,
              findPositiveChangeBelow: createExactPositiveChangeFinder(narrowNotes, {
                strategy: 'privacy_consolidate',
                stableBundleIndex: 100n,
              }),
            },
          ],
          isCurrent: () => true,
        })
        if (resNarrow.bestAmt !== 72_927_073n) {
          throw new Error(`R22 #4 narrow-island regression (t2Null=${reject2}): expected 72927073, got ${resNarrow.bestAmt}`)
        }
      }
    }

    // R21 #6 & Claude R21 #2 & R22 #7: Post-merge simulation parity + unfundable covered=false check
    const claude2Sim = simulateKaminoConsolidatedSelection({
      notes: [makeOwned(10_000_000n, 0, 1n), makeOwned(10_000_000n, 1, 2n), makeOwned(10_000_000n, 2, 3n)],
      targetAmount: 29_000_000n,
      perMergeFee: 1_000_000n,
      maxPairsPerRound: 1,
      economyMode: false,
    })
    if (!claude2Sim || !claude2Sim.covered || claude2Sim.selectedTotal !== 29_000_000n) {
      throw new Error(`Claude R21 #2 regression: expected covered post-merge total 29000000, got ${claude2Sim?.selectedTotal} (covered=${claude2Sim?.covered})`)
    }
    const unfundable30Sim = simulateKaminoConsolidatedSelection({
      notes: [makeOwned(10_000_000n, 0, 1n), makeOwned(10_000_000n, 1, 2n), makeOwned(10_000_000n, 2, 3n)],
      targetAmount: 30_000_000n,
      perMergeFee: 1_000_000n,
      maxPairsPerRound: 1,
      economyMode: false,
    })
    if (!unfundable30Sim || unfundable30Sim.covered !== false || unfundable30Sim.selectedTotal !== 29_000_000n) {
      throw new Error(`Codex R22 #7 regression: expected covered=false on unfundable 30M redemption, got ${JSON.stringify(unfundable30Sim)}`)
    }
    const codex6Sim = simulateKaminoConsolidatedSelection({
      notes: [makeOwned(40_000_000n, 0, 1n), makeOwned(40_000_000n, 1, 2n), makeOwned(40_000_000n, 2, 3n)],
      targetAmount: 100_000_000n,
      perMergeFee: 10_000_000n,
      maxPairsPerRound: 1,
      economyMode: false,
    })
    if (!codex6Sim || codex6Sim.selectedTotal !== 110_000_000n) {
      throw new Error(`Codex R21 #6 regression: expected post-merge total 110000000, got ${codex6Sim?.selectedTotal}`)
    }

    // R21 #11: 6x 40M notes w/ 1M paid merge fee -> 236M reachable within MAX_AUTO_CONSOLIDATION_ROUNDS
    const sixNotes = Array.from({ length: 6 }, (_, i) => makeOwned(40_000_000n, i, BigInt(i + 1)))
    const max6 = computeBestKaminoMergedBudget(sixNotes, 1_000_000n)
    const sim6 = simulateKaminoConsolidatedSelection({
      notes: sixNotes,
      targetAmount: max6,
      perMergeFee: 1_000_000n,
      maxPairsPerRound: 1,
      economyMode: false,
      maxRounds: MAX_AUTO_CONSOLIDATION_ROUNDS,
    })
    if (max6 !== 236_000_000n || !sim6 || sim6.selectedTotal !== 236_000_000n) {
      throw new Error(`Codex R21 #11 regression: 6-note consolidation max=${max6}, sim=${sim6?.selectedTotal}`)
    }

    // R23 #4: 5-note wallet ([94M, 58M, 18M] settled + [180M, 34M] unsettled, rejectTwoOutputs=true)
    // lands on 198M at spend=180M (fee=18M exact zero-change) even though select(198M)=274M.
    {
      const mkDistinctNotes = (amounts: readonly bigint[], settledCount = amounts.length) =>
        amounts.map((amt, i) => {
          const n = makeOwned(amt, i, BigInt(i < settledCount ? i + 1 : 1001 + i))
          new DataView(n.commitment.buffer).setUint32(0, i + 1)
          new DataView(n.nullifier.buffer).setUint32(0, i + 1)
          return n
        })
      const r23FiveNotes = mkDistinctNotes(
        [94_000_000n, 58_000_000n, 18_000_000n, 180_000_000n, 34_000_000n],
        3,
      )
      const pickFive = (need: bigint) =>
        selectInputNotes(r23FiveNotes, need, {
          strategy: 'privacy_consolidate',
          stableBundleIndex: 1000n,
        })?.reduce((s: bigint, n: OwnedNote) => s + n.amount, 0n) ?? 274_000_000n
      for (const totals of [
        collectAchievableSpendTotals(r23FiveNotes, 274_000_000n),
        undefined,
      ]) {
        const resFive = await solveExecMaxAcrossBudgets({
          client: makeTariffClient(true) as never,
          cluster: 'mainnet',
          mint: WSOL_MINT,
          feeModel: 'onchain',
          missingAtaCount: 0,
          extraAtaMints: [],
          budgets: [
            {
              budget: 274_000_000n,
              omitNf1: false,
              selectedTotalFor: pickFive,
              omitNf1For: () => false,
              findPositiveChangeBelow: createExactPositiveChangeFinder(r23FiveNotes, {
                strategy: 'privacy_consolidate',
                stableBundleIndex: 1000n,
              }),
              ...(totals ? { achievableTotals: totals } : {}),
            },
          ],
          isCurrent: () => true,
        })
        if (resFive.bestAmt !== 180_000_000n) {
          throw new Error(
            `R23 #4 regression (hasTotals=${Boolean(totals)}): expected 180000000, got ${resFive.bestAmt}`,
          )
        }
      }

      // R24 #1 + R30 #1: 12-note wallet ([100,80,79..70]*1M) with 20M 1-out fee, 30M 2-out fee, 15% cap:
      // With R30 #1 expanded 1-output zero-change reconciliation in both Max and submission, `160M`
      // (`160M + 20M = 180M`, `12.5% <= 15%`, expanded to `[100M, 80M] = 180M`) is executable even
      // though 2-output (`30M / 160M = 18.75% > 15%`) rejects, and unreachable intermediate pairs in
      // `achievableTotals` are filtered in pure arithmetic without exhausting `MAX_LIVE_STEP_CHECKS`.
      {
        const flatFeeClient = (reject2Out: boolean, counter?: { calls: number }) => ({
          async getFeeQuote(req: { amount?: string; outputCount?: number }) {
            if (counter) counter.calls += 1
            const outCnt = req.outputCount ?? 2
            if (reject2Out && outCnt === 2) {
              const e = new Error('AMOUNT_TOO_SMALL') as Error & { code?: string; status?: number }
              e.code = 'AMOUNT_TOO_SMALL'
              e.status = 400
              throw e
            }
            const fee = (outCnt === 1 ? 20n : 30n) * 1_000_000n
            if (req.amount && fee * 10_000n > BigInt(req.amount) * 1_500n) {
              const e = new Error('AMOUNT_TOO_SMALL') as Error & { code?: string; status?: number }
              e.code = 'AMOUNT_TOO_SMALL'
              e.status = 400
              throw e
            }
            return {
              billingMode: 'self_paying' as const,
              feeMint: WSOL_MINT,
              relayerFee: fee.toString(),
              minFlatFeeUnits: fee.toString(),
              feeBps: 0,
              maxFeeBps: 1500,
              lamportsPerSol: '1000000000',
            }
          },
        })
        const base12 = [100, 80, 79, 78, 77, 76, 75, 74, 73, 72, 71, 70].map(
          (v) => BigInt(v) * 1_000_000n,
        )
        const extra260 = Array.from({ length: 260 }, (_, k) => 10_000_000n - BigInt(k) * 1_000n)
        for (const [label, amounts, reject2] of [
          ['12notes_t2_present', base12, false],
          ['12notes_t2_null', base12, true],
          ['272notes_t2_present', [...base12, ...extra260], false],
        ] as const) {
          const ns = mkDistinctNotes(amounts)
          const pick = (need: bigint) =>
            selectInputNotes(ns, need, {
              strategy: 'privacy_consolidate',
              stableBundleIndex: 1000n,
            })?.reduce((s: bigint, n: OwnedNote) => s + n.amount, 0n) ?? 180_000_000n
          const counter = { calls: 0 }
          const res12 = await solveExecMaxAcrossBudgets({
            client: flatFeeClient(reject2, counter) as never,
            cluster: 'mainnet',
            mint: WSOL_MINT,
            feeModel: 'onchain',
            missingAtaCount: 0,
            extraAtaMints: [],
            budgets: [
              {
                budget: 180_000_000n,
                omitNf1: false,
                selectedTotalFor: pick,
                omitNf1For: () => false,
                achievableTotals: collectAchievableSpendTotals(ns, 180_000_000n),
                findPositiveChangeBelow: createExactPositiveChangeFinder(ns, {
                  strategy: 'privacy_consolidate',
                  stableBundleIndex: 1000n,
                }),
              },
            ],
            isCurrent: () => true,
          })
          if (res12.bestAmt !== 160_000_000n) {
            throw new Error(`R24 #1 + R30 #1 regression (${label}): expected 160000000, got ${res12.bestAmt}`)
          }
          if (counter.calls > 8) {
            throw new Error(`R24 #1 regression (${label}): expected <= 8 quote calls, got ${counter.calls}`)
          }
        }
      }

      // R25 #1: Hybrid Swap Max with [30M, 20M, 19_999_999] (1-out floor 1_671_590, 2-out floor
      // 2_579_932, 450 bps cap, micro-subsidy enabled) MUST find sponsored 2-output 49_999_998n
      // (1 lamport below exact pair 49_999_999n) instead of falling back to paid 1-output 48_328_410n.
      {
        const hybTotals = [19_999_999n, 20_000_000n, 30_000_000n, 39_999_999n, 49_999_999n, 50_000_000n]
        const hybSel = (a: bigint) => hybTotals.find((t) => t >= a) ?? 0n
        const hybClient = {
          async getFeeQuote(req: { amount?: string; outputCount?: number }) {
            const floor = (req.outputCount ?? 2) === 1 ? 1_671_590n : 2_579_932n
            const amt = BigInt(req.amount ?? '50000000')
            const paid = floor <= (amt * 450n) / 10_000n
            return {
              feeMint: WSOL_MINT,
              billingMode: paid ? ('self_paying' as const) : ('sponsored' as const),
              relayerFee: String(paid ? floor : 0n),
              minFlatFeeUnits: String(paid ? floor : 0n),
              feeBps: 0,
              maxFeeBps: 450,
            }
          },
        }
        const resHyb = await solveExecMaxAcrossBudgets({
          client: hybClient as never,
          cluster: 'mainnet',
          mint: WSOL_MINT,
          feeModel: 'hybrid',
          missingAtaCount: 0,
          extraAtaMints: [],
          budgets: [
            {
              budget: 50_000_000n,
              omitNf1: false,
              omitNf1For: () => false,
              selectedTotalFor: hybSel,
              achievableTotals: [...hybTotals].reverse(),
              findPositiveChangeBelow: createExactPositiveChangeFinderFromTotals(hybTotals, 50_000_000n),
            },
          ],
          isCurrent: () => true,
        })
        if (resHyb.bestAmt !== 49_999_998n) {
          throw new Error(`R25 #1 regression: expected 49999998n, got ${resHyb.bestAmt}`)
        }

        // R26 #1: Hybrid Swap Max MUST remain unbounded past 512 consecutive exact pair totals
        // (both with `achievableTotals`, with truncated `achievableTotals`, without `achievableTotals`,
        // over a 10,000-step consecutive run, and across mixed settled/pending settlement tiers).
        const notes515 = [30_000_000n, ...Array.from({ length: 514 }, (_, i) => 20_000_000n - BigInt(i))]
        const totals515Asc = Array.from(
          new Set(notes515.flatMap((x, i) => [x, ...notes515.slice(i + 1).map((y) => x + y)])),
        ).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
        const sel515 = (need: bigint): bigint => {
          let l = 0
          let r = totals515Asc.length
          while (l < r) {
            const m = (l + r) >>> 1
            if (totals515Asc[m]! < need) l = m + 1
            else r = m
          }
          return l < totals515Asc.length ? totals515Asc[l]! : 0n
        }
        const totals515Desc = [...totals515Asc].reverse()
        const trunc515Desc = totals515Desc.filter((t) => t !== 49_999_487n)
        const finder515 = createExactPositiveChangeFinderFromTotals(totals515Desc, 50_000_000n)
        for (const [label, ach] of [
          ['with_achievableTotals', totals515Desc],
          ['truncated_achievableTotals', trunc515Desc],
          ['without_achievableTotals', undefined],
        ] as const) {
          const r515 = await solveExecMaxAcrossBudgets({
            client: hybClient as never,
            cluster: 'mainnet',
            mint: WSOL_MINT,
            feeModel: 'hybrid',
            missingAtaCount: 0,
            extraAtaMints: [],
            budgets: [
              {
                budget: 50_000_000n,
                omitNf1: false,
                omitNf1For: () => false,
                selectedTotalFor: sel515,
                findPositiveChangeBelow: finder515,
                ...(ach ? { achievableTotals: ach } : {}),
              },
            ],
            isCurrent: () => true,
          })
          if (r515.bestAmt !== 49_999_486n) {
            throw new Error(`R26 #1 regression (${label}): expected 49999486n, got ${r515.bestAmt}`)
          }
        }
        // 10,000-step consecutive exact plateau -> exact O(1) finder returns 49_990_000n
        const plateauFinder = (plateauFloor: bigint) => (hi: bigint, floor: bigint): bigint => {
          const cand = hi < plateauFloor ? hi : plateauFloor - 1n
          return cand > floor ? cand : 0n
        }
        const r10k = await solveExecMaxAcrossBudgets({
          client: hybClient as never,
          cluster: 'mainnet',
          mint: WSOL_MINT,
          feeModel: 'hybrid',
          missingAtaCount: 0,
          extraAtaMints: [],
          budgets: [
            {
              budget: 50_000_000n,
              omitNf1: false,
              omitNf1For: () => false,
              selectedTotalFor: (need: bigint) => (need >= 49_990_001n ? need : 49_990_001n),
              findPositiveChangeBelow: plateauFinder(49_990_001n),
            },
          ],
          isCurrent: () => true,
        })
        if (r10k.bestAmt !== 49_990_000n) {
          throw new Error(`R26 #1 regression (10k plateau): expected 49990000n, got ${r10k.bestAmt}`)
        }
        // Mixed settled/pending tier: solver MUST find 49_999_979n (not skip down to 49_999_486n).
        const rTier = await solveExecMaxAcrossBudgets({
          client: hybClient as never,
          cluster: 'mainnet',
          mint: WSOL_MINT,
          feeModel: 'hybrid',
          missingAtaCount: 0,
          extraAtaMints: [],
          budgets: [
            {
              budget: 50_000_000n,
              omitNf1: false,
              omitNf1For: () => false,
              selectedTotalFor: (need: bigint) => (need >= 49_999_980n ? need : 49_999_980n),
              achievableTotals: totals515Desc,
              findPositiveChangeBelow: plateauFinder(49_999_980n),
            },
          ],
          isCurrent: () => true,
        })
        if (rTier.bestAmt !== 49_999_979n) {
          throw new Error(`R26 #1 regression (settled/pending tier): expected 49999979n, got ${rTier.bestAmt}`)
        }

        // Claude/Codex R27 #1 + Codex R28 #1: Dense wallets where `achievableTotals` includes
        // unselectable non-anchor pairs or interior pending notes at ANY depth (k=19, i=21, i=2500)
        // MUST return the exact largest sponsored 2-output spend via `createExactPositiveChangeFinder`.
        const mkR27Note = (amt: bigint, i: number, bundleIdx: bigint): OwnedNote => {
          const n = makeOwned(amt, i, bundleIdx)
          n.commitment = new Uint8Array(32)
          n.commitment[0] = 1
          n.commitment[1] = (i >> 8) & 0xff
          n.commitment[2] = i & 0xff
          n.nullifier = new Uint8Array(32)
          n.nullifier[0] = 2
          n.nullifier[1] = (i >> 8) & 0xff
          n.nullifier[2] = i & 0xff
          return n
        }
        // 1) Claude R27 #1: 61 notes (25_000_005 + 25_000_000 - k, missing k=19), real selectInputNotes
        const claude61 = [
          25_000_005n,
          ...Array.from({ length: 61 }, (_, k) => k)
            .filter((k) => k !== 19)
            .map((k) => 25_000_000n - BigInt(k)),
        ].map((amt, i) => mkR27Note(amt, i, BigInt(i + 1)))
        const claude61Budget = 50_000_005n
        const claude61Sel = (x: bigint) =>
          selectInputNotes(claude61, x, { strategy: 'privacy_consolidate' })?.reduce(
            (s, n) => s + n.amount,
            0n,
          ) ?? 0n
        const claude61Finder = createExactPositiveChangeFinder(claude61)
        for (const [label, withTot] of [
          ['claude61_with_totals', true],
          ['claude61_no_totals', false],
        ] as const) {
          const r = await solveExecMaxAcrossBudgets({
            client: hybClient as never,
            cluster: 'mainnet',
            mint: WSOL_MINT,
            feeModel: 'hybrid',
            missingAtaCount: 0,
            extraAtaMints: [],
            budgets: [
              {
                budget: claude61Budget,
                omitNf1: false,
                omitNf1For: () => false,
                selectedTotalFor: claude61Sel,
                findPositiveChangeBelow: claude61Finder,
                ...(withTot
                  ? { achievableTotals: collectAchievableSpendTotals(claude61, claude61Budget, null) }
                  : {}),
              },
            ],
            isCurrent: () => true,
          })
          if (r.bestAmt !== 49_999_986n) {
            throw new Error(`R27 #1 regression (${label}): expected 49999986n, got ${r.bestAmt}`)
          }
        }
        // 2) Codex R27 #1 & R28 #1: 515 notes (pending i=21 -> 49_999_980n) AND 3,020 notes
        //    (pending i=2,500 -> 49_997_501n) MUST return the exact sponsored Max under production,
        //    truncated, reversed, and omitted `achievableTotals`.
        for (const [caseName, len, pendingIdx, sbi, expectedAmt] of [
          ['codex515_i21', 515, 21, 1000n, 49_999_980n],
          ['codex3020_i2500', 3020, 2500, 5000n, 49_997_501n],
        ] as const) {
          const ns = Array.from({ length: len }, (_, i) =>
            mkR27Note(
              i === 0 ? 30_000_000n : 20_000_001n - BigInt(i),
              i,
              BigInt(i === pendingIdx ? Number(sbi) : i),
            ),
          )
          const selFn = (x: bigint) =>
            selectInputNotes(ns, x, { stableBundleIndex: sbi })?.reduce((s, n) => s + n.amount, 0n) ?? 0n
          const finderFn = createExactPositiveChangeFinder(ns, { stableBundleIndex: sbi })
          const prodTot = collectAchievableSpendTotals(ns, 50_000_000n)
          for (const [label, ach] of [
            [`${caseName}_prod`, prodTot],
            [`${caseName}_trunc`, prodTot.slice(0, 200)],
            [`${caseName}_reversed`, [...prodTot].reverse()],
            [`${caseName}_none`, undefined],
          ] as const) {
            const r = await solveExecMaxAcrossBudgets({
              client: hybClient as never,
              cluster: 'mainnet',
              mint: WSOL_MINT,
              feeModel: 'hybrid',
              missingAtaCount: 0,
              extraAtaMints: [],
              budgets: [
                {
                  budget: 50_000_000n,
                  omitNf1: false,
                  omitNf1For: () => false,
                  selectedTotalFor: selFn,
                  findPositiveChangeBelow: finderFn,
                  ...(ach ? { achievableTotals: ach } : {}),
                },
              ],
              isCurrent: () => true,
            })
            if (r.bestAmt !== expectedAmt) {
              throw new Error(`R28 #1 regression (${label}): expected ${expectedAmt}n, got ${r.bestAmt}`)
            }
          }
        }
        // 3) Deep 3,020-note wallet with single missing note at k=2,500
        const deep3020 = [
          25_000_005n,
          ...Array.from({ length: 3020 }, (_, k) => k)
            .filter((k) => k !== 2500)
            .map((k) => 25_000_000n - BigInt(k)),
        ].map((amt, i) => mkR27Note(amt, i, BigInt(i + 1)))
        const deep3020Finder = createExactPositiveChangeFinder(deep3020)
        if (deep3020Finder(50_000_005n, 48_000_000n) !== 49_997_505n) {
          throw new Error(
            `R27 #1 regression (3020-note k=2500 finder): expected 49997505n, got ${deep3020Finder(50_000_005n, 48_000_000n)}`,
          )
        }
        // 4) Differential parity: `createExactPositiveChangeFinder` matches brute-force `selectInputNotes`
        //    across all 3 strategies, preferredNote, and stableBundleIndex.
        const diffNotes = [
          mkR27Note(100n, 0, 1n),
          mkR27Note(99n, 1, 2n),
          mkR27Note(98n, 2, 100n),
          mkR27Note(97n, 3, 3n),
          mkR27Note(95n, 4, 4n),
          mkR27Note(50n, 5, 100n),
          mkR27Note(10n, 6, 5n),
        ]
        for (const strategy of ['privacy_consolidate', 'economy', 'largest_first'] as const) {
          for (const pref of [null, diffNotes[2]!, diffNotes[4]!]) {
            for (const sbi of [null, 50n]) {
              const finder = createExactPositiveChangeFinder(diffNotes, {
                strategy,
                preferredNote: pref,
                stableBundleIndex: sbi,
              })
              for (let hi = 200n; hi >= 1n; hi -= 7n) {
                const got = finder(hi, 0n)
                let expected = 0n
                for (let c = hi; c > 0n; c--) {
                  const sel = selectInputNotes(diffNotes, c, {
                    strategy,
                    preferredNote: pref,
                    stableBundleIndex: sbi,
                  })
                  const sum = sel ? sel.reduce((s, n) => s + n.amount, 0n) : 0n
                  if (sum > c) {
                    expected = c
                    break
                  }
                }
                if (got !== expected) {
                  throw new Error(
                    `R27 #1 differential mismatch (${strategy} pref=${pref?.amount ?? 'none'} sbi=${sbi} hi=${hi}): got ${got}, expected ${expected}`,
                  )
                }
              }
            }
          }
        }
        // 5) 40,001-value contiguous-run control -> 49_959_999n
        const r40k = await solveExecMaxAcrossBudgets({
          client: hybClient as never,
          cluster: 'mainnet',
          mint: WSOL_MINT,
          feeModel: 'hybrid',
          missingAtaCount: 0,
          extraAtaMints: [],
          budgets: [
            {
              budget: 50_000_000n,
              omitNf1: false,
              omitNf1For: () => false,
              selectedTotalFor: (need: bigint) => (need >= 49_960_000n ? need : 49_960_000n),
              findPositiveChangeBelow: plateauFinder(49_960_000n),
            },
          ],
          isCurrent: () => true,
        })
        if (r40k.bestAmt !== 49_959_999n) {
          throw new Error(`R27 #1 regression (40001 contiguous): expected 49959999n, got ${r40k.bestAmt}`)
        }

        // Codex R29 #1: Kamino Max merged-budget MUST simulate actual multi-note consolidation
        // stop-points (`createKaminoMergedBudgetSpec`): with `[15M, 15M, 15M, 1]` (`kaminoMaxPair = 30M`,
        // `bestMergedBudget = 45_000_001`) and hybrid tariff, consolidation stops at 45_000_000 (1-out
        // paid fee = 1_671_590 > balance), so Max MUST return sponsored 2-output `44_999_999n` (NOT
        // `45_000_000n` which fee preview rejects!).
        {
          const kamNotes4 = [15_000_000n, 15_000_000n, 15_000_000n, 1n].map((amt, i) =>
            mkR27Note(amt, i, BigInt(i + 1)),
          )
          const kamBestMerged = computeBestKaminoMergedBudget(kamNotes4, 0n)
          const kamSpec = createKaminoMergedBudgetSpec({
            notes: kamNotes4,
            bestMergedBudget: kamBestMerged,
            kaminoMaxPair: 30_000_000n,
            perMergeFee: 0n,
            maxPairsPerRound: 1,
            economyMode: false,
            stableBundleIndex: 100n,
          })
          const kamRes = await solveExecMaxAcrossBudgets({
            client: hybClient as never,
            cluster: 'mainnet',
            mint: WSOL_MINT,
            feeModel: 'hybrid',
            missingAtaCount: 0,
            extraAtaMints: [],
            budgets: [kamSpec],
            isCurrent: () => true,
          })
          if (kamRes.bestAmt !== 44_999_999n) {
            throw new Error(`R29 #1 Kamino merged-budget regression: expected 44999999n, got ${kamRes.bestAmt}`)
          }
          const kamSim = simulateKaminoConsolidatedSelection({
            notes: kamNotes4,
            targetAmount: kamRes.bestAmt,
            perMergeFee: 0n,
            maxPairsPerRound: 1,
            economyMode: false,
            stableBundleIndex: 100n,
          })
          if (!kamSim?.covered || kamSim.selectedTotal !== 45_000_000n) {
            throw new Error(`R29 #1 Kamino preview consistency failed: ${JSON.stringify(kamSim)}`)
          }
          const liveVaultKamMerged = await readFile(resolve('components/LiveWalletVault.tsx'), 'utf8')
          if (!liveVaultKamMerged.includes('createKaminoMergedBudgetSpec({')) {
            throw new Error('R29 #1 regression: LiveWalletVault.tsx must build Kamino merged budgets via createKaminoMergedBudgetSpec(...)')
          }
          if (!liveVaultKamMerged.includes('resolveKaminoInputSideFeePreview({')) {
            throw new Error('R30 #2 regression: LiveWalletVault.tsx must resolve input-side Kamino preview via resolveKaminoInputSideFeePreview(...)')
          }

          // Codex R30 #1 & #2: `[25M, 25M, 25M, 1M]` (`kaminoMaxPair = 50M`, `bestMergedBudget = 76M`)
          // with output-dependent hybrid tariff (`fee1 = 1_671_590`, `fee2 = 2_579_932`):
          // - Max MUST consolidate `cand + fee1 = 76M` and return `74_328_410n` (not `73_420_067n`).
          // - Preview MUST approve `74_328_410n` as 1-output (`fee = 1_671_590`, `totalIn = 76M`, zero change)
          //   and MUST reject `74_000_000n` (`null`), because `74M + 1_671_590 = 75_671_590 < 76M` leaves
          //   positive change (`328_410`) requiring 2 outputs (`74M + 2_579_932 > 76M`).
          const kamNotesR30 = [25_000_000n, 25_000_000n, 25_000_000n, 1_000_000n].map((amt, i) =>
            mkR27Note(amt, i, BigInt(i + 1)),
          )
          const kamOptR30 = {
            notes: kamNotesR30,
            bestMergedBudget: computeBestKaminoMergedBudget(kamNotesR30, 0n),
            kaminoMaxPair: 50_000_000n,
            perMergeFee: 0n,
            maxPairsPerRound: 1,
            economyMode: false,
            stableBundleIndex: 100n,
          }
          const kamMaxR30 = await solveExecMaxAcrossBudgets({
            client: hybClient as never,
            cluster: 'mainnet',
            mint: WSOL_MINT,
            feeModel: 'hybrid',
            missingAtaCount: 0,
            extraAtaMints: [],
            budgets: [createKaminoMergedBudgetSpec(kamOptR30)],
            isCurrent: () => true,
          })
          if (kamMaxR30.bestAmt !== 74_328_410n) {
            throw new Error(`R30 #1 Kamino Max regression: expected 74328410n, got ${kamMaxR30.bestAmt}`)
          }
          const pickR30 = (ns: readonly OwnedNote[], amt: bigint) =>
            selectInputNotes(ns, amt, { strategy: 'privacy_consolidate', stableBundleIndex: 100n })
          const prev74 = await resolveKaminoInputSideFeePreview({
            rawUnits: 74_000_000n,
            economyMode: false,
            selectDirect: (v) => pickR30(kamNotesR30, v),
            resolveConsolidated: async (v) =>
              simulateKaminoConsolidatedSelection({ ...kamOptR30, targetAmount: v }),
            canConsolidate: true,
            quoteOnce: (out) =>
              hybClient.getFeeQuote({ amount: '74000000', outputCount: out }),
            isActive: () => true,
          })
          if (prev74 !== null) {
            throw new Error(`R30 #2 Kamino preview regression: 74M must be rejected, got out=${prev74.outputCount} fee=${prev74.relayerFee}`)
          }
          const prev74328 = await resolveKaminoInputSideFeePreview({
            rawUnits: 74_328_410n,
            economyMode: false,
            selectDirect: (v) => pickR30(kamNotesR30, v),
            resolveConsolidated: async (v) =>
              simulateKaminoConsolidatedSelection({ ...kamOptR30, targetAmount: v }),
            canConsolidate: true,
            quoteOnce: (out) =>
              hybClient.getFeeQuote({ amount: '74328410', outputCount: out }),
            isActive: () => true,
          })
          if (
            !prev74328 ||
            prev74328.outputCount !== 1 ||
            prev74328.relayerFee !== 1_671_590n ||
            prev74328.totalIn !== 76_000_000n
          ) {
            throw new Error(`R30 #1/#2 Kamino preview 74328410 regression: ${JSON.stringify(prev74328, (_k, v) => (typeof v === 'bigint' ? v.toString() : v))}`)
          }
          // Exact-2-output zero-change guard: `[10M, 10M, 10M, 10M]` at `29M` with `f1=600k, f2=1M`
          // lands on `totalIn = 30M === 29M + 1M` under 2-output quote and MUST NOT downgrade to `f1=600k`
          // (which leaves `400k` positive change requiring 2 outputs).
          const trapNotes = [10_000_000n, 10_000_000n, 10_000_000n, 10_000_000n].map((amt, i) =>
            mkR27Note(amt, i, BigInt(i + 1)),
          )
          const trapPrev = await resolveKaminoInputSideFeePreview({
            rawUnits: 29_000_000n,
            economyMode: false,
            selectDirect: (v) => pickR30(trapNotes, v),
            resolveConsolidated: async (v) =>
              simulateKaminoConsolidatedSelection({
                notes: trapNotes,
                targetAmount: v,
                perMergeFee: 0n,
                maxPairsPerRound: 1,
                economyMode: false,
                stableBundleIndex: 100n,
              }),
            canConsolidate: true,
            quoteOnce: async (out) => ({
              billingMode: 'self_paying',
              relayerFee: out === 1 ? '600000' : '1000000',
            }),
            isActive: () => true,
          })
          if (!trapPrev || trapPrev.outputCount !== 2 || trapPrev.relayerFee !== 1_000_000n) {
            throw new Error(`R30 #2 exact-2-out trap regression: expected out=2 fee=1000000, got ${JSON.stringify(trapPrev, (_k, v) => (typeof v === 'bigint' ? v.toString() : v))}`)
          }
          // Direct 3-note sibling regression (`[50M, 49M, 50M]`): initial selection `[50M, 49M] = 99M`,
          // 2-output exceeds `100M`, expanded 1-output `[50M, 50M] = 100M === 98_328_410 + 1_671_590`.
          const direct3Notes = [50_000_000n, 49_000_000n, 50_000_000n].map((amt, i) =>
            mkR27Note(amt, i, BigInt(i + 1)),
          )
          const direct3Max = await solveExecMaxAcrossBudgets({
            client: hybClient as never,
            cluster: 'mainnet',
            mint: WSOL_MINT,
            feeModel: 'hybrid',
            missingAtaCount: 0,
            extraAtaMints: [],
            budgets: [
              {
                budget: 100_000_000n,
                omitNf1: false,
                selectedTotalFor: (v) => (pickR30(direct3Notes, v) ?? []).reduce((s, n) => s + n.amount, 0n),
                omitNf1For: () => false,
                achievableTotals: collectAchievableSpendTotals(direct3Notes, 100_000_000n),
                findPositiveChangeBelow: createExactPositiveChangeFinder(direct3Notes, {
                  economyMode: false,
                  stableBundleIndex: 100n,
                }),
              },
            ],
            isCurrent: () => true,
          })
          if (direct3Max.bestAmt !== 98_328_410n) {
            throw new Error(`R30 #1 direct 3-note sibling regression: expected 98328410n, got ${direct3Max.bestAmt}`)
          }

          // Codex R31 #1: Swap/Kamino preview for directly fundable `[50M, 49M, 50M]` at `98_328_410`
          // MUST settle direct 1-output (`fee=1_671_590`, `consolidationTarget: null`), never forcing consolidation.
          const direct3Prev = await resolveExecInputSideFeePreview({
            rawUnits: 98_328_410n,
            economyMode: false,
            selectDirect: (v) => pickR30(direct3Notes, v),
            selectFromNotes: (ns, v) => pickR30(ns, v),
            resolveConsolidated: async (v) =>
              simulateKaminoConsolidatedSelection({
                notes: direct3Notes,
                targetAmount: v,
                perMergeFee: 0n,
                maxPairsPerRound: 1,
                economyMode: false,
                stableBundleIndex: 100n,
              }),
            canConsolidate: true,
            quoteOnce: (out) => hybClient.getFeeQuote({ amount: '98328410', outputCount: out }),
            isActive: () => true,
          })
          if (
            !direct3Prev ||
            direct3Prev.consolidationTarget !== null ||
            direct3Prev.outputCount !== 1 ||
            direct3Prev.relayerFee !== 1_671_590n
          ) {
            throw new Error(`R31 #1 direct preview consolidation regression: ${JSON.stringify(direct3Prev, (_k, v) => (typeof v === 'bigint' ? v.toString() : v))}`)
          }

          // Codex R31 #2: Economy mode `[201_000_000, 1_789_975]` at `200_000_000` (pinned & unpinned):
          // expanding from 1-note to 2-note flips `omitNf1` (`true -> false`), raising 1-output fee from
          // `2_362_608` to `2_789_975` (`200M + 2_789_975 = 202_789_975` exact zero change).
          for (const pinLarger of [false, true]) {
            const r31Notes2 = [201_000_000n, 1_789_975n].map((amt, i) => mkR27Note(amt, i, BigInt(i + 1)))
            const pref2 = pinLarger ? r31Notes2[0]! : null
            const pickEco2 = (ns: readonly OwnedNote[], v: bigint) =>
              selectInputNotes(ns, v, { strategy: 'economy', preferredNote: pref2, stableBundleIndex: 100n })
            const r31Fees2 = [2_362_608n, 2_789_975n, 3_407_201n, 3_834_569n]
            const r31Client2 = {
              async getFeeQuote(req: { outputCount?: number; omitNf1?: boolean }) {
                const outCnt = req.outputCount ?? 2
                const f = r31Fees2[(outCnt - 1) * 2 + (req.omitNf1 ? 0 : 1)]!
                return {
                  billingMode: 'self_paying' as const,
                  feeMint: WSOL_MINT,
                  relayerFee: f.toString(),
                  minFlatFeeUnits: f.toString(),
                  feeBps: 25,
                  maxFeeBps: 450,
                }
              },
            }
            const budgets2 = [202_789_975n, 201_000_000n].map((b) => ({
              budget: b,
              omitNf1: b === 201_000_000n,
              selectedTotalFor: (v: bigint) => (pickEco2(r31Notes2, v) ?? []).reduce((s, n) => s + n.amount, 0n),
              omitNf1For: (v: bigint) => (pickEco2(r31Notes2, v)?.length ?? 2) <= 1,
              achievableTotals: collectAchievableSpendTotals(r31Notes2, b, pref2),
              findPositiveChangeBelow: createExactPositiveChangeFinder(r31Notes2, {
                economyMode: true,
                preferredNote: pref2,
                stableBundleIndex: 100n,
              }),
            }))
            const r31Max2 = await solveExecMaxAcrossBudgets({
              client: r31Client2 as never,
              cluster: 'mainnet',
              mint: WSOL_MINT,
              feeModel: 'hybrid',
              missingAtaCount: 1,
              extraAtaMints: [WSOL_MINT],
              budgets: budgets2,
              isCurrent: () => true,
            })
            const r31Prev2 = await resolveKaminoInputSideFeePreview({
              rawUnits: 200_000_000n,
              economyMode: true,
              selectDirect: (v) => pickEco2(r31Notes2, v),
              selectFromNotes: pickEco2,
              resolveConsolidated: async () => null,
              canConsolidate: false,
              quoteOnce: (out, om) => r31Client2.getFeeQuote({ outputCount: out, omitNf1: om }),
              isActive: () => true,
            })
            const r31Sub2 = await convergeInputSideExecFeeQuote({
              amount: 200_000_000n,
              selectForNeed: (v) => {
                const s = pickEco2(r31Notes2, v)
                return s ? { totalIn: s.reduce((a, n) => a + n.amount, 0n), omitNf1: s.length <= 1, selection: s } : null
              },
              quoteOnce: (out, om) => r31Client2.getFeeQuote({ outputCount: out, omitNf1: om }),
              parseFee: (q) => BigInt(q.relayerFee),
              isActive: () => true,
            })
            if (
              r31Max2.bestAmt !== 200_000_000n ||
              !r31Prev2 ||
              r31Prev2.outputCount !== 1 ||
              r31Prev2.omitNf1 !== false ||
              r31Prev2.relayerFee !== 2_789_975n ||
              r31Sub2.status !== 'ok' ||
              r31Sub2.result.fee !== 2_789_975n
            ) {
              throw new Error(`R31 #2 omitNf1-flip regression (pinned=${pinLarger}): max=${r31Max2.bestAmt}`)
            }
          }

          // Codex R31 #3: `[40M, 1.6M]` economy mode with `450 bps` cap (`1.8M` ceiling): post-expansion
          // 2-output re-quote (`1.98M`) throws `AMOUNT_TOO_SMALL`; Max, Preview, and Submit MUST all
          // reconcile cleanly to 2-input 1-output (`1.6M`, zero change) at `40M`.
          {
            const r31Notes3 = [40_000_000n, 1_600_000n].map((amt, i) => mkR27Note(amt, i, BigInt(i + 1)))
            const pickEco3 = (ns: readonly OwnedNote[], v: bigint) =>
              selectInputNotes(ns, v, { strategy: 'economy', stableBundleIndex: 100n })
            const r31Fees3 = [1_000_000n, 1_600_000n, 1_380_000n, 1_980_000n]
            const r31Client3 = {
              async getFeeQuote(req: { amount?: string; outputCount?: number; omitNf1?: boolean }) {
                const a = BigInt(req.amount ?? '1000000000')
                const outCnt = req.outputCount ?? 2
                const f = r31Fees3[(outCnt - 1) * 2 + (req.omitNf1 ? 0 : 1)]!
                if (f * 10_000n > a * 450n) {
                  const e = new Error('AMOUNT_TOO_SMALL') as Error & { code?: string; status?: number }
                  e.code = 'AMOUNT_TOO_SMALL'
                  e.status = 400
                  throw e
                }
                return {
                  billingMode: 'self_paying' as const,
                  feeMint: WSOL_MINT,
                  relayerFee: f.toString(),
                  minFlatFeeUnits: f.toString(),
                  feeBps: 0,
                  maxFeeBps: 450,
                }
              },
            }
            const budgets3 = [41_600_000n, 40_000_000n].map((b) => ({
              budget: b,
              omitNf1: b === 40_000_000n,
              selectedTotalFor: (v: bigint) => (pickEco3(r31Notes3, v) ?? []).reduce((s, n) => s + n.amount, 0n),
              omitNf1For: (v: bigint) => (pickEco3(r31Notes3, v)?.length ?? 2) <= 1,
              achievableTotals: collectAchievableSpendTotals(r31Notes3, b),
              findPositiveChangeBelow: createExactPositiveChangeFinder(r31Notes3, {
                economyMode: true,
                stableBundleIndex: 100n,
              }),
            }))
            const r31Max3 = await solveExecMaxAcrossBudgets({
              client: r31Client3 as never,
              cluster: 'mainnet',
              mint: WSOL_MINT,
              feeModel: 'onchain',
              missingAtaCount: 0,
              extraAtaMints: [],
              budgets: budgets3,
              isCurrent: () => true,
            })
            const r31Prev3 = await resolveKaminoInputSideFeePreview({
              rawUnits: 40_000_000n,
              economyMode: true,
              selectDirect: (v) => pickEco3(r31Notes3, v),
              selectFromNotes: pickEco3,
              resolveConsolidated: async () => null,
              canConsolidate: false,
              quoteOnce: (out, om) =>
                r31Client3.getFeeQuote({ amount: '40000000', outputCount: out, omitNf1: om }),
              isActive: () => true,
            })
            const r31Sub3 = await convergeInputSideExecFeeQuote({
              amount: 40_000_000n,
              selectForNeed: (v) => {
                const s = pickEco3(r31Notes3, v)
                return s ? { totalIn: s.reduce((a, n) => a + n.amount, 0n), omitNf1: s.length <= 1, selection: s } : null
              },
              quoteOnce: (out, om) =>
                r31Client3.getFeeQuote({ amount: '40000000', outputCount: out, omitNf1: om }),
              parseFee: (q) => BigInt(q.relayerFee),
              isActive: () => true,
            })
            if (
              r31Max3.bestAmt !== 40_000_000n ||
              !r31Prev3 ||
              r31Prev3.outputCount !== 1 ||
              r31Prev3.relayerFee !== 1_600_000n ||
              r31Sub3.status !== 'ok' ||
              r31Sub3.result.fee !== 1_600_000n
            ) {
              throw new Error(`R31 #3 post-expansion AMOUNT_TOO_SMALL regression: max=${r31Max3.bestAmt}`)
            }
          }

          // Claude R31 #1 + Codex R33 #3:
          // (a) With SDK 2.0.23 exact 2-note economy matching, `[26_615_489, 27M, 21M, 20M, 5M, 26M]`
          //     settles `[26_615_489, 26M] = 52_615_489` DIRECTLY without consolidation (`consolidationTarget: null`).
          // (b) When direct spend is genuinely impossible (`[26M, 26_615_489, 27M]` with `f(1,true)=172_474`,
          //     `f(1,false)=1_500_000`, `f(2,false)=1_972_474`), Step B.2 replays exact post-merge note
          //     selection (`[52_615_489, 27M]`) so preview displays `out=1`, `omitNf1=true`, `fee=172_474`
          //     alongside `consolidationTarget=54_415_489`.
          {
            const clNotesDirect = [26_615_489n, 27_000_000n, 21_000_000n, 20_000_000n, 5_000_000n, 26_000_000n].map(
              (amt, i) => mkR27Note(amt, i, BigInt(i + 1)),
            )
            const pickCl1 = (ns: readonly OwnedNote[], v: bigint) =>
              selectInputNotes(ns, v, { strategy: 'economy', stableBundleIndex: 100n })
            const clPrevDirect = await resolveKaminoInputSideFeePreview({
              rawUnits: 52_443_015n,
              economyMode: true,
              selectDirect: (v) => pickCl1(clNotesDirect, v),
              selectFromNotes: pickCl1,
              resolveConsolidated: async (v) =>
                simulateKaminoConsolidatedSelection({
                  notes: clNotesDirect,
                  targetAmount: v,
                  perMergeFee: 0n,
                  maxPairsPerRound: 1,
                  economyMode: true,
                  stableBundleIndex: 100n,
                }),
              canConsolidate: true,
              quoteOnce: async (out) => ({
                billingMode: 'self_paying',
                relayerFee: out === 1 ? '172474' : '1972474',
              }),
              isActive: () => true,
            })
            if (
              !clPrevDirect ||
              clPrevDirect.outputCount !== 1 ||
              clPrevDirect.omitNf1 !== false ||
              clPrevDirect.relayerFee !== 172_474n ||
              clPrevDirect.consolidationTarget !== null
            ) {
              throw new Error(`Claude R31 #1 / Codex R33 #3 direct exact-pair regression: ${JSON.stringify(clPrevDirect, (_k, v) => (typeof v === 'bigint' ? v.toString() : v))}`)
            }

            const clNotesMerged = [26_000_000n, 26_615_489n, 27_000_000n].map(
              (amt, i) => mkR27Note(amt, i, BigInt(i + 1)),
            )
            const clPrevMerged = await resolveKaminoInputSideFeePreview({
              rawUnits: 52_443_015n,
              economyMode: true,
              selectDirect: (v) => pickCl1(clNotesMerged, v),
              selectFromNotes: pickCl1,
              resolveConsolidated: async (v) =>
                simulateKaminoConsolidatedSelection({
                  notes: clNotesMerged,
                  targetAmount: v,
                  perMergeFee: 0n,
                  maxPairsPerRound: 1,
                  economyMode: true,
                  stableBundleIndex: 100n,
                }),
              canConsolidate: true,
              quoteOnce: async (out, omitNf1) => ({
                billingMode: 'self_paying',
                relayerFee: out === 1 ? (omitNf1 ? '172474' : '1500000') : '1972474',
              }),
              isActive: () => true,
            })
            if (
              !clPrevMerged ||
              clPrevMerged.outputCount !== 1 ||
              clPrevMerged.omitNf1 !== true ||
              clPrevMerged.relayerFee !== 172_474n ||
              clPrevMerged.consolidationTarget !== 54_415_489n
            ) {
              throw new Error(`Claude R31 #1 post-merge preview parity regression: ${JSON.stringify(clPrevMerged, (_k, v) => (typeof v === 'bigint' ? v.toString() : v))}`)
            }
          }

          // Round 32 regression suite (Claude R32 #1 + Codex R32 #1-#6):
          // (a) Claude R32 #1: `resolveKaminoInputSideFeePreview` / `resolveExecInputSideFeePreview`
          //     MUST propagate `AMOUNT_TOO_SMALL` instead of returning `null` (which blamed insufficient balance).
          for (const noteCnt of [2, 3]) {
            const r32SmallNotes = Array.from({ length: noteCnt }, (_, i) =>
              mkR27Note(100_000_000n, i, BigInt(i + 1)),
            )
            const pickSmall = (ns: readonly OwnedNote[], v: bigint) =>
              selectInputNotes(ns, v, { strategy: 'economy', stableBundleIndex: 100n })
            let caughtErr: unknown = null
            try {
              await resolveKaminoInputSideFeePreview({
                rawUnits: 1_000n,
                economyMode: true,
                selectDirect: (v) => pickSmall(r32SmallNotes, v),
                selectFromNotes: pickSmall,
                resolveConsolidated: async (v) =>
                  simulateKaminoConsolidatedSelection({
                    notes: r32SmallNotes,
                    targetAmount: v,
                    perMergeFee: 0n,
                    maxPairsPerRound: 1,
                    economyMode: true,
                    stableBundleIndex: 100n,
                  }),
                canConsolidate: noteCnt > 2,
                quoteOnce: async () => {
                  const e = new Error('Fee exceeds maxFeeBps cap') as Error & { code?: string; status?: number }
                  e.code = 'AMOUNT_TOO_SMALL'
                  e.status = 400
                  throw e
                },
                isActive: () => true,
              })
            } catch (err) {
              caughtErr = err
            }
            if (!isAmountTooSmallGatewayError(caughtErr)) {
              throw new Error(`Claude R32 #1 AMOUNT_TOO_SMALL propagation regression (notes=${noteCnt}): got ${String(caughtErr)}`)
            }
          }

          // (b) Codex R32 #2a & #2b + 3-note exact single-note economy rescue:
          //     - `[202.5M, 289_975]` at `200M` (unpinned & pinned larger) -> `2_789_975`, 1-out, `omitNf1=false`
          //     - `[201M, 202_362_608]` at `200M` (unpinned) -> `2_362_608`, 1-out, `omitNf1=true` (not `3_834_569`!)
          //     - `[100M, 100M, 202_362_608]` at `200M` -> `2_362_608`, 1-out, `omitNf1=true`
          {
            const r32Fees1 = [2_362_608n, 2_789_975n, 3_407_201n, 3_834_569n]
            const quoteR32 = async (outCnt: 1 | 2, omitNf1: boolean) => ({
              billingMode: 'self_paying' as const,
              relayerFee: r32Fees1[(outCnt - 1) * 2 + (omitNf1 ? 0 : 1)]!.toString(),
            })
            const r32NotesA = [202_500_000n, 289_975n].map((a, i) => mkR27Note(a, i, BigInt(i + 1)))
            for (const pin of [-1, 0, 1]) {
              const pickA = (ns: readonly OwnedNote[], v: bigint) =>
                selectInputNotes(ns, v, {
                  strategy: 'economy',
                  preferredNote: pin >= 0 ? r32NotesA[pin]! : null,
                  stableBundleIndex: 100n,
                })
              const resA = await resolveExecInputSideFeePreview({
                rawUnits: 200_000_000n,
                economyMode: true,
                selectDirect: (v) => pickA(r32NotesA, v),
                selectFromNotes: pickA,
                resolveConsolidated: async () => null,
                canConsolidate: false,
                quoteOnce: quoteR32,
                isActive: () => true,
              })
              if (!resA || resA.relayerFee !== 2_789_975n || resA.outputCount !== 1 || resA.omitNf1 !== false) {
                throw new Error(`Codex R32 #2a regression (pin=${pin}): got ${resA?.relayerFee ?? 'null'}`)
              }
            }
            const r32NotesB = [201_000_000n, 202_362_608n].map((a, i) => mkR27Note(a, i, BigInt(i + 1)))
            const pickB = (ns: readonly OwnedNote[], v: bigint) =>
              selectInputNotes(ns, v, { strategy: 'economy', stableBundleIndex: 100n })
            const resB = await resolveExecInputSideFeePreview({
              rawUnits: 200_000_000n,
              economyMode: true,
              selectDirect: (v) => pickB(r32NotesB, v),
              selectFromNotes: pickB,
              resolveConsolidated: async () => null,
              canConsolidate: false,
              quoteOnce: quoteR32,
              isActive: () => true,
            })
            if (!resB || resB.relayerFee !== 2_362_608n || resB.outputCount !== 1 || resB.omitNf1 !== true) {
              throw new Error(`Codex R32 #2b one-note zero-change regression: got ${resB?.relayerFee ?? 'null'}`)
            }
            const r32NotesC = [100_000_000n, 100_000_000n, 202_362_608n].map((a, i) =>
              mkR27Note(a, i, BigInt(i + 1)),
            )
            const resC = await resolveExecInputSideFeePreview({
              rawUnits: 200_000_000n,
              economyMode: true,
              selectDirect: (v) => pickB(r32NotesC, v),
              selectFromNotes: pickB,
              resolveConsolidated: async () => null,
              canConsolidate: true,
              quoteOnce: async (outCnt, omitNf1) => {
                const f = r32Fees1[(outCnt - 1) * 2 + (omitNf1 ? 0 : 1)]!
                if (f > 2_500_000n) {
                  const e = new Error('AMOUNT_TOO_SMALL') as Error & { code?: string; status?: number }
                  e.code = 'AMOUNT_TOO_SMALL'
                  e.status = 400
                  throw e
                }
                return { billingMode: 'self_paying' as const, relayerFee: f.toString() }
              },
              isActive: () => true,
            })
            if (!resC || resC.relayerFee !== 2_362_608n || resC.outputCount !== 1 || resC.omitNf1 !== true || resC.consolidationTarget !== null) {
              throw new Error(`R32 3-note exact single-note economy rescue (under maxFeeBps cap) regression: got ${resC?.relayerFee ?? 'null'}`)
            }
          }

          // (c) Codex R32 #3: 15% safety ceiling & output coverage guard MUST reject 16M on 90M (17.78%).
          if (
            checkExecFeeSafetyCeiling({ relayerFee: 16_000_000n, feeOnOutput: false, amountIn: 90_000_000n, grossMinOut: 90_000_000n }) !== 'exceeds_15pct' ||
            checkExecFeeSafetyCeiling({ relayerFee: 13_500_000n, feeOnOutput: false, amountIn: 90_000_000n, grossMinOut: 90_000_000n }) !== 'ok' ||
            checkExecFeeSafetyCeiling({ relayerFee: 10_000_000n, feeOnOutput: true, amountIn: 90_000_000n, grossMinOut: 10_000_000n }) !== 'exceeds_output'
          ) {
            throw new Error('Codex R32 #3 checkExecFeeSafetyCeiling invariant regression')
          }

          // (d) Codex R32 #4 + Claude R33 #1: `buildNotesFingerprint` MUST use strict `<`
          //     matching `isEpochSettled` (`wallet-planner.ts:177`, `LiveWalletVault.tsx:1230`),
          //     changing synchronously on added note OR `stableBundleIndex` crossing `b -> b+1`.
          {
            const fpOld = Array.from({ length: 16 }, (_, i) => mkR27Note(1_600_000n, i, BigInt(i + 1)))
            const fpFresh = [...fpOld, mkR27Note(21_000_000n, 16, 17n)]
            if (
              buildNotesFingerprint(fpOld, 100n) === buildNotesFingerprint(fpFresh, 100n) ||
              buildNotesFingerprint(fpOld, 100n) !== buildNotesFingerprint([...fpOld].reverse(), 100n) ||
              buildNotesFingerprint(fpFresh, 17n) === buildNotesFingerprint(fpFresh, 18n) ||
              buildNotesFingerprint(fpFresh, 18n) !== buildNotesFingerprint(fpFresh, 19n)
            ) {
              throw new Error('Codex R32 #4 / Claude R33 #1 buildNotesFingerprint strict-< regression')
            }
          }

          // (e) Codex R33 #3: Exact 2-note economy selection (`[110M, 100M, 92_789_975]` and
          //     `[250M, 110M, 100M, 92_789_975]` at `200M`) MUST select `[110M, 92_789_975]`
          //     (`fee=2_789_975`, `out=1`) under both `3M` cap and `5M` cap.
          {
            const r33Fees = [2_362_608n, 2_789_975n, 3_407_201n, 3_834_569n]
            for (const amts of [
              [110_000_000n, 100_000_000n, 92_789_975n],
              [250_000_000n, 110_000_000n, 100_000_000n, 92_789_975n],
            ]) {
              const ns33 = amts.map((a, i) => mkR27Note(a, i, BigInt(i + 1)))
              const pick33 = (xs: readonly OwnedNote[], v: bigint) =>
                selectInputNotes(xs, v, { strategy: 'economy', stableBundleIndex: 100n })
              for (const cap33 of [3_000_000n, 5_000_000n]) {
                const res33 = await resolveExecInputSideFeePreview({
                  rawUnits: 200_000_000n,
                  economyMode: true,
                  selectDirect: (v) => pick33(ns33, v),
                  selectFromNotes: pick33,
                  resolveConsolidated: async () => null,
                  canConsolidate: true,
                  quoteOnce: async (o, m) => {
                    const f = r33Fees[(o - 1) * 2 + (m ? 0 : 1)]!
                    if (f > cap33) {
                      const e = new Error('AMOUNT_TOO_SMALL') as Error & { code?: string; status?: number }
                      e.code = 'AMOUNT_TOO_SMALL'
                      e.status = 400
                      throw e
                    }
                    return { billingMode: 'self_paying' as const, relayerFee: f.toString() }
                  },
                  isActive: () => true,
                })
                if (
                  !res33 ||
                  res33.relayerFee !== 2_789_975n ||
                  res33.outputCount !== 1 ||
                  res33.consolidationTarget !== null
                ) {
                  throw new Error(`Codex R33 #3 exact 2-note economy regression (n=${amts.length}, cap=${cap33}): got ${res33?.relayerFee ?? 'null'}`)
                }
              }
            }
          }

          // (f) Codex R33 #4: `extractSwapRouteIntermediateMints` MUST detect confirmed direct routes
          //     (`hasExplicitRoute=true`, 0 intermediates) AND walk Titan `route.steps`.
          {
            const validPk = (s: string) => /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(s)
            const usdcMint = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'
            const directEx = extractSwapRouteIntermediateMints({
              inMint: usdcMint,
              outMint: WSOL_MINT,
              routePlan: [{ swapInfo: { inputMint: usdcMint, outputMint: WSOL_MINT } }],
              isValidPubkey: validPk,
            })
            const titanMid = 'JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN'
            const titanEx = extractSwapRouteIntermediateMints({
              inMint: usdcMint,
              outMint: WSOL_MINT,
              rawQuote: {
                route: {
                  steps: [
                    { inputMint: usdcMint, outputMint: titanMid },
                    { inputMint: titanMid, outputMint: WSOL_MINT },
                  ],
                },
              },
              isValidPubkey: validPk,
            })
            if (
              !directEx.hasExplicitRoute ||
              directEx.intermediateMints.length !== 0 ||
              !titanEx.hasExplicitRoute ||
              titanEx.intermediateMints.length !== 1 ||
              titanEx.intermediateMints[0] !== titanMid
            ) {
              throw new Error('Codex R33 #4 extractSwapRouteIntermediateMints regression')
            }
          }

          // (g) Codex R34 #2 & #3: Adding a note matching exact `2-in/1-out` fee (`202_789_975`) or
          //     exact `1-in/2-out` fee (`203_407_201`) MUST still settle at `1-out` `2_789_975` under
          //     BOTH `3_000_000` and `5_000_000` caps (never fail AMOUNT_TOO_SMALL or overpay 617,226).
          {
            for (const extra of [202_789_975n, 203_407_201n, 0n]) {
              for (const cap34 of [3_000_000n, 5_000_000n]) {
                const amts34 = extra > 0n
                  ? [extra, 110_000_000n, 92_789_975n]
                  : [110_000_000n, 92_789_975n]
                const notes34 = amts34.map((a, idx) => mkR27Note(a, idx, BigInt(idx + 1)))
                const res34 = await resolveExecInputSideFeePreview({
                  rawUnits: 200_000_000n,
                  economyMode: true,
                  selectDirect: (v) => selectInputNotes(notes34, v, { strategy: 'economy' }),
                  canConsolidate: false,
                  resolveConsolidated: async () => null,
                  isActive: () => true,
                  quoteOnce: async (outCnt, omitNf1) => {
                    const fee = [2_362_608n, 2_789_975n, 3_407_201n, 3_834_569n][
                      2 * (outCnt - 1) + (omitNf1 ? 0 : 1)
                    ]!
                    if (fee > cap34) {
                      const e = new Error('AMOUNT_TOO_SMALL') as Error & { code?: string; status?: number }
                      e.code = 'AMOUNT_TOO_SMALL'
                      e.status = 400
                      throw e
                    }
                    return { relayerFee: fee.toString() }
                  },
                })
                if (
                  !res34 ||
                  res34.relayerFee !== 2_789_975n ||
                  res34.outputCount !== 1 ||
                  res34.omitNf1 !== false
                ) {
                  throw new Error(
                    `Codex R34 #2/#3 regression (extra=${extra}, cap=${cap34}): expected 1-out fee=2789975, got ${res34?.relayerFee ?? 'null'} (out=${res34?.outputCount})`,
                  )
                }
              }
            }
          }

          // (h) Codex R34 #4: `extractSwapRouteIntermediateMints` MUST surface SDK `rawQuote.intermediateMints`
          //     AND MUST NOT mark synthetic Titan/bloXroute placeholder legs (`instructions` without `steps`) as explicit direct routes.
          {
            const validPk = (s: string) => /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(s)
            const usdcMint = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'
            const usdtMint = 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB'
            const titanWithPrebuiltMints = extractSwapRouteIntermediateMints({
              inMint: usdcMint,
              outMint: usdtMint,
              routePlan: [{ swapInfo: { inputMint: usdcMint, outputMint: usdtMint } }],
              rawQuote: {
                routeStepsSynthetic: true,
                intermediateMints: [WSOL_MINT],
                route: { instructions: [{ p: 'p', a: [], d: 'AQID' }] },
              },
              isValidPubkey: validPk,
            })
            const titanWithoutStepsOrMints = extractSwapRouteIntermediateMints({
              inMint: usdcMint,
              outMint: usdtMint,
              routePlan: [{ swapInfo: { inputMint: usdcMint, outputMint: usdtMint } }],
              rawQuote: {
                route: { instructions: [{ p: 'p', a: [], d: 'AQID' }] },
              },
              isValidPubkey: validPk,
            })
            if (
              !titanWithPrebuiltMints.hasExplicitRoute ||
              titanWithPrebuiltMints.intermediateMints.length !== 1 ||
              titanWithPrebuiltMints.intermediateMints[0] !== WSOL_MINT ||
              titanWithoutStepsOrMints.hasExplicitRoute
            ) {
              throw new Error('Codex R34 #4 extractSwapRouteIntermediateMints synthetic Titan regression')
            }
          }

          // Round 31, 32, 33 & 34 wiring guards in LiveWalletVault.tsx
          if (
            liveVaultKamMerged.includes('fetcher(flatAddrs).catch(() => flatAddrs.map(() => null))') ||
            !liveVaultKamMerged.includes('RPC returned incomplete escrow/vault ATA probe response') ||
            !liveVaultKamMerged.includes('convergeInputSideExecFeeQuote({') ||
            !liveVaultKamMerged.includes('resolveExecInputSideFeePreview({') ||
            !liveVaultKamMerged.includes('probeSwapMissingAtas({') ||
            !liveVaultKamMerged.includes('extractSwapRouteIntermediateMints({') ||
            !liveVaultKamMerged.includes('probeDirectSwapCandidate(') ||
            !liveVaultKamMerged.includes('evalSwapSafetyCeiling(') ||
            !liveVaultKamMerged.includes("kind: 'zero_net_output'") ||
            !liveVaultKamMerged.includes('checkExecFeeSafetyCeiling({') ||
            !liveVaultKamMerged.includes('isAmountTooSmallGatewayError(') ||
            !liveVaultKamMerged.includes('kaminoNotesFingerprint') ||
            !liveVaultKamMerged.includes('activeMintNotesFingerprint') ||
            !liveVaultKamMerged.includes('isKaminoFeeBlocked') ||
            !liveVaultKamMerged.includes('isSwapFeeBlocked') ||
            !liveVaultKamMerged.includes('rerouteForInsufficient')
          ) {
            throw new Error('R31-R34 wiring regression: LiveWalletVault.tsx missing required fee-convergence, fail-closed ATA-probe, direct-before-consolidation, T22-zero-output, 15%-ceiling, note-fingerprint, AMOUNT_TOO_SMALL, or early-reroute guards')
          }
        }
      }

      // R25 #3: Compliant `free` and `offchain` gateways returning 404/NOT_FOUND on optional
      // `/v1/fee-quote` (`gateway-v1.md:48`) MUST succeed with full zero-fee max in Swap/Kamino Max.
      for (const fm of ['free', 'offchain'] as const) {
        const disabledQuoteClient = {
          async getFeeQuote() {
            const e = new Error('Fee quotes disabled.') as Error & { code?: string; status?: number }
            e.code = 'NOT_FOUND'
            e.status = 404
            throw e
          },
        }
        const resFree = await solveExecMaxAcrossBudgets({
          client: disabledQuoteClient as never,
          cluster: 'mainnet',
          mint: WSOL_MINT,
          feeModel: fm,
          missingAtaCount: 0,
          extraAtaMints: [],
          budgets: [
            {
              budget: 25_000_000n,
              omitNf1: false,
              omitNf1For: () => false,
              selectedTotalFor: () => 25_000_000n,
              findPositiveChangeBelow: createConstantBudgetPositiveChangeFinder(25_000_000n),
            },
          ],
          isCurrent: () => true,
        })
        if (resFree.bestAmt !== 25_000_000n) {
          throw new Error(`R25 #3 regression (${fm} 404): expected 25000000n, got ${resFree.bestAmt}`)
        }
      }

      // R23 #5: 257 distinct note amounts -> must find 117_272_730n (129_000_003 - 11_727_273)
      // both with collectAchievableSpendTotals, with a truncated achievableTotals list, and without.
      const r23ManyNotes = mkDistinctNotes([
        80_000_002n,
        ...Array.from({ length: 255 }, (_, i) => 49_999_999n - 11n * BigInt(i)),
        49_000_001n,
      ])
      const pickMany = (need: bigint) =>
        selectInputNotes(r23ManyNotes, need, {
          strategy: 'privacy_consolidate',
          stableBundleIndex: 1000n,
        })?.reduce((s: bigint, n: OwnedNote) => s + n.amount, 0n) ?? 130_000_001n
      const fullManyTotals = collectAchievableSpendTotals(r23ManyNotes, 130_000_001n)
      const deliberatelyTruncatedTotals = fullManyTotals.filter((t) => t !== 129_000_003n)
      for (const [label, totals] of [
        ['collected', fullManyTotals],
        ['truncated_fallback', deliberatelyTruncatedTotals],
        ['none', undefined],
      ] as const) {
        const resMany = await solveExecMaxAcrossBudgets({
          client: makeTariffClient(false) as never,
          cluster: 'mainnet',
          mint: WSOL_MINT,
          feeModel: 'onchain',
          missingAtaCount: 0,
          extraAtaMints: [],
          budgets: [
            {
              budget: 130_000_001n,
              omitNf1: false,
              selectedTotalFor: pickMany,
              omitNf1For: () => false,
              findPositiveChangeBelow: createExactPositiveChangeFinder(r23ManyNotes, {
                strategy: 'privacy_consolidate',
                stableBundleIndex: 1000n,
              }),
              ...(totals ? { achievableTotals: totals } : {}),
            },
          ],
          isCurrent: () => true,
        })
        if (resMany.bestAmt !== 117_272_730n) {
          throw new Error(`R23 #5 regression (${label}): expected 117272730, got ${resMany.bestAmt}`)
        }
      }

      // R23 #6: Kamino Max consolidation cap matches execution (`maxAutoConsolidationMerges`) for
      // both Direct Self-Pay / 2-pair free gateways (34 notes max, 33 with preferred) and 1-pair
      // gateways (18 notes max).
      const notes35 = mkDistinctNotes(Array.from({ length: 35 }, () => 1_000_000n))
      const directMax35 = computeBestKaminoMergedBudget(
        notes35,
        0n,
        null,
        maxAutoConsolidationMerges(2, false),
      )
      const simDirect34 = simulateKaminoConsolidatedSelection({
        notes: notes35,
        targetAmount: directMax35,
        perMergeFee: 0n,
        maxPairsPerRound: 2,
        economyMode: false,
        stableBundleIndex: 1000n,
      })
      const simDirect35 = simulateKaminoConsolidatedSelection({
        notes: notes35,
        targetAmount: 35_000_000n,
        perMergeFee: 0n,
        maxPairsPerRound: 2,
        economyMode: false,
        stableBundleIndex: 1000n,
      })
      if (
        directMax35 !== 34_000_000n ||
        !simDirect34?.covered ||
        simDirect34.selectedTotal !== 34_000_000n ||
        simDirect35?.covered !== false
      ) {
        throw new Error(
          `R23 #6 Direct 35-note regression: max=${directMax35} sim34=${simDirect34?.covered}/${simDirect34?.selectedTotal} sim35=${simDirect35?.covered}`,
        )
      }
      const prefMax35 = computeBestKaminoMergedBudget(
        notes35,
        0n,
        notes35[0],
        maxAutoConsolidationMerges(2, true),
      )
      const simPref33 = simulateKaminoConsolidatedSelection({
        notes: notes35,
        targetAmount: prefMax35,
        perMergeFee: 0n,
        maxPairsPerRound: 2,
        economyMode: false,
        preferredNote: notes35[0],
        stableBundleIndex: 1000n,
      })
      const simPref34 = simulateKaminoConsolidatedSelection({
        notes: notes35,
        targetAmount: 34_000_000n,
        perMergeFee: 0n,
        maxPairsPerRound: 2,
        economyMode: false,
        preferredNote: notes35[0],
        stableBundleIndex: 1000n,
      })
      if (
        prefMax35 !== 33_000_000n ||
        !simPref33?.covered ||
        simPref34?.covered !== false
      ) {
        throw new Error(
          `R23 #6 Preferred-note 35-note regression: max=${prefMax35} sim33=${simPref33?.covered} sim34=${simPref34?.covered}`,
        )
      }

      // R26 #6: Verify BOTH the Kamino Max button label helper (Direct unpinned/pinned vs Relayed
      // <= 2 notes vs Relayed > 2 notes plain `Max`) AND that LiveWalletVault.tsx delegates its
      // rendered Kamino Max button to `formatKaminoMaxButtonLabel(...)` (so restoring the legacy
      // relayed `Max (34 USDC)` label in LiveWalletVault.tsx fails this suite).
      {
        const labelCases: Array<[string, Parameters<typeof formatKaminoMaxButtonLabel>[0], string]> = [
          [
            'quoting',
            {
              quoting: true,
              useRelayer: true,
              noteCount: 35,
              formattedPairMax: '2',
              formattedDirectReachableMax: '34',
              symbol: 'USDC',
            },
            'Quoting max…',
          ],
          [
            'direct_unpinned_35',
            {
              quoting: false,
              useRelayer: false,
              noteCount: 35,
              formattedPairMax: '2',
              formattedDirectReachableMax: '34',
              symbol: 'USDC',
            },
            'Max (34 USDC)',
          ],
          [
            'direct_pinned_35',
            {
              quoting: false,
              useRelayer: false,
              noteCount: 35,
              formattedPairMax: '2',
              formattedDirectReachableMax: '33',
              symbol: 'USDC',
            },
            'Max (33 USDC)',
          ],
          [
            'relayed_1_note',
            {
              quoting: false,
              useRelayer: true,
              noteCount: 1,
              formattedPairMax: '1',
              formattedDirectReachableMax: '1',
              symbol: 'USDC',
            },
            'Max (1 USDC)',
          ],
          [
            'relayed_2_notes',
            {
              quoting: false,
              useRelayer: true,
              noteCount: 2,
              formattedPairMax: '2',
              formattedDirectReachableMax: '2',
              symbol: 'USDC',
            },
            'Max (2 USDC)',
          ],
          [
            'relayed_35_notes_plain_max',
            {
              quoting: false,
              useRelayer: true,
              noteCount: 35,
              formattedPairMax: '2',
              formattedDirectReachableMax: '34',
              symbol: 'USDC',
            },
            'Max',
          ],
        ]
        for (const [name, input, expected] of labelCases) {
          const got = formatKaminoMaxButtonLabel(input)
          if (got !== expected) {
            throw new Error(`R26 #6 regression (${name}): expected ${JSON.stringify(expected)}, got ${JSON.stringify(got)}`)
          }
        }
        const liveVaultSrcKamino = await readFile(resolve('components/LiveWalletVault.tsx'), 'utf8')
        const kaminoBtnIdx = liveVaultSrcKamino.indexOf('handleClickMaxKamino()')
        if (kaminoBtnIdx < 0) {
          throw new Error('R26 #6 regression: missing handleClickMaxKamino() button in LiveWalletVault.tsx')
        }
        const kaminoBtnEnd = liveVaultSrcKamino.indexOf('</button>', kaminoBtnIdx)
        const kaminoBtnSlice =
          kaminoBtnEnd > kaminoBtnIdx ? liveVaultSrcKamino.slice(kaminoBtnIdx, kaminoBtnEnd) : ''
        if (
          !kaminoBtnSlice.includes('formatKaminoMaxButtonLabel(') ||
          !kaminoBtnSlice.includes('quoting: quotingMaxKamino') ||
          !kaminoBtnSlice.includes('useRelayer') ||
          !kaminoBtnSlice.includes('noteCount: kaminoNotes.length') ||
          !kaminoBtnSlice.includes('formattedPairMax: formatUnits(kaminoMaxPair, 6)') ||
          !kaminoBtnSlice.includes('formattedDirectReachableMax: formatUnits(kaminoDirectReachableMax, 6)')
        ) {
          throw new Error(
            'R26 #6 regression: Kamino Max button in LiveWalletVault.tsx must render via formatKaminoMaxButtonLabel(...)',
          )
        }
      }
      const notes19 = mkDistinctNotes(Array.from({ length: 19 }, () => 1_000_000n))
      const max19Pairs2 = computeBestKaminoMergedBudget(
        notes19,
        0n,
        null,
        maxAutoConsolidationMerges(2, false),
      )
      const max19Pairs1 = computeBestKaminoMergedBudget(
        notes19,
        0n,
        null,
        maxAutoConsolidationMerges(1, false),
      )
      const sim19Pairs2 = simulateKaminoConsolidatedSelection({
        notes: notes19,
        targetAmount: max19Pairs2,
        perMergeFee: 0n,
        maxPairsPerRound: 2,
        economyMode: false,
        stableBundleIndex: 1000n,
      })
      const sim19Pairs1At18 = simulateKaminoConsolidatedSelection({
        notes: notes19,
        targetAmount: max19Pairs1,
        perMergeFee: 0n,
        maxPairsPerRound: 1,
        economyMode: false,
        stableBundleIndex: 1000n,
      })
      const sim19Pairs1At19 = simulateKaminoConsolidatedSelection({
        notes: notes19,
        targetAmount: 19_000_000n,
        perMergeFee: 0n,
        maxPairsPerRound: 1,
        economyMode: false,
        stableBundleIndex: 1000n,
      })
      if (
        max19Pairs2 !== 19_000_000n ||
        !sim19Pairs2?.covered ||
        max19Pairs1 !== 18_000_000n ||
        !sim19Pairs1At18?.covered ||
        sim19Pairs1At19?.covered !== false
      ) {
        throw new Error(
          `R23 #6 19-note regression: p2=${max19Pairs2}/${sim19Pairs2?.covered} p1=${max19Pairs1}/${sim19Pairs1At18?.covered} p1@19=${sim19Pairs1At19?.covered}`,
        )
      }

      // R23 #7 / Claude R23 #1: `resolveGatewayEffectiveMaxBatchPairs` MUST read
      // `supportedOperations.transfer.maxBatchSize` & `batch-private` capability (never bogus
      // top-level `maxBatchSize` or `allowPublicOnboardingSubsidy`).
      const baseGw = {
        feeModel: 'free' as const,
        capabilities: ['batch-private'],
        supportedOperations: { transfer: { enabled: true, maxBatchSize: 1 } },
      } as unknown as Parameters<typeof resolveGatewayEffectiveMaxBatchPairs>[0]
      if (resolveGatewayEffectiveMaxBatchPairs(baseGw, 0n) !== 1) {
        throw new Error('R23 #7 regression: free gateway with maxBatchSize=1 returned >1 pairs')
      }
      const noCapGw = {
        feeModel: 'free' as const,
        capabilities: [],
        maxBatchSize: 2,
      } as unknown as Parameters<typeof resolveGatewayEffectiveMaxBatchPairs>[0]
      if (resolveGatewayEffectiveMaxBatchPairs(noCapGw, 0n) !== 1) {
        throw new Error('R23 #7 regression: free gateway without batch-private returned >1 pairs')
      }
      const batchFreeGw = {
        feeModel: 'free' as const,
        capabilities: ['batch-private'],
        supportedOperations: { transfer: { enabled: true, maxBatchSize: 2 } },
      } as unknown as Parameters<typeof resolveGatewayEffectiveMaxBatchPairs>[0]
      if (resolveGatewayEffectiveMaxBatchPairs(batchFreeGw, 0n) !== 2) {
        throw new Error('R23 #7 regression: free gateway with maxBatchSize=2 did not return 2 pairs')
      }
      if (resolveGatewayEffectiveMaxBatchPairs(batchFreeGw, 1_000n) !== 1) {
        throw new Error('R23 #7 regression: paid merge must stay capped at 1 pair')
      }
      const hybridSubsidyGw = {
        feeModel: 'hybrid' as const,
        capabilities: ['batch-private'],
        supportedOperations: { transfer: { enabled: true, maxBatchSize: 2 } },
        policy: { allowPublicOnboardingSubsidy: true },
      } as unknown as Parameters<typeof resolveGatewayEffectiveMaxBatchPairs>[0]
      if (resolveGatewayEffectiveMaxBatchPairs(hybridSubsidyGw, 0n) !== 1) {
        throw new Error('R23 #7 regression: hybrid gateway zero-fee merge must stay capped at 1 pair')
      }

      // Codex R35 #4: Quoted `otherAmountThreshold = "2"` on `outAmount = "2"` with 50 bps slippage
      // and a 1% Token-2022 transfer fee capped at 1 base unit leaves net output = 1 (> 0) and MUST NOT
      // be falsely downgraded to grossMin = 1 / net = 0 (`zero_net_output`).
      {
        const { computeToken2022NetAmount } = await import('@audren-xyz/sdk')
        const grossMin = computeSwapGrossMinOut(2n, 50, '2')
        const netAfterT22 = computeToken2022NetAmount(grossMin, { epoch: 0n, bps: 100n, maxFee: 1n })
        if (grossMin !== 2n || netAfterT22 !== 1n) {
          throw new Error(
            `Codex R35 #4 regression: expected grossMin=2n & netAfterT22=1n, got grossMin=${grossMin} net=${netAfterT22}`,
          )
        }
        // Invalid/stale threshold above outAmount or below slippage floor safely falls back
        if (computeSwapGrossMinOut(1000n, 50, '900') !== 995n) {
          throw new Error('Codex R35 #4 regression: below-slippage threshold must fall back to 995n')
        }
        if (computeSwapGrossMinOut(1000n, 50, '1001') !== 995n) {
          throw new Error('Codex R35 #4 regression: above-outAmount threshold must fall back to 995n')
        }
      }

      // Codex R35 #5: Short `/api/rpc/accounts` response (1 row for 2 requested) MUST throw instead
      // of silently padding index 1 with `null` (which inflated missing ATA counts).
      {
        let shortThrew = false
        try {
          decodeCheckedRpcAccountsChunk(['AA=='], 2, (s) => Buffer.from(s, 'base64'))
        } catch {
          shortThrew = true
        }
        if (!shortThrew) {
          throw new Error('Codex R35 #5 regression: short accounts batch must throw instead of padding null')
        }
        const okChunk = decodeCheckedRpcAccountsChunk(
          ['', null, 'AA=='],
          3,
          (s) => Buffer.from(s, 'base64'),
        )
        if (
          okChunk.length !== 3 ||
          okChunk[0]?.byteLength !== 0 ||
          okChunk[1] !== null ||
          okChunk[2]?.byteLength !== 1
        ) {
          throw new Error(
            'Codex R35 #5 / R36 #11 regression: valid accounts batch (including 0-byte "") decoded unexpectedly',
          )
        }
        // Codex R36 #12 + R37 #4/#6: Mode 1 & pending-send status checks MUST fail closed (return null)
        // on empty/short arrays, JSON `null` bodies, non-null owner for missing account, or empty/null/malformed
        // owner paired with a 0-byte account!
        if (validateCheckedRpcAccountsAndOwners(true, { accounts: [], owners: [] }, 2) !== null) {
          throw new Error('Codex R36 #12 regression: empty accounts array must be rejected for expectedLength=2')
        }
        if (validateCheckedRpcAccountsAndOwners(true, { accounts: [''], owners: [] }, 1) !== null) {
          throw new Error('Codex R36 #12 regression: mismatched owners length must be rejected')
        }
        if (validateCheckedRpcAccountsAndOwners(true, null, 2) !== null) {
          throw new Error('Codex R37 #6 regression: JSON null response body must fail closed without throwing')
        }
        if (extractRpcProxyError(null) !== null) {
          throw new Error('Codex R37 #6 regression: extractRpcProxyError(null) must return null')
        }
        for (const badOwner of ['', null, 17, 'not-a-pubkey']) {
          if (validateCheckedRpcAccountsAndOwners(true, { accounts: [''], owners: [badOwner] }, 1) !== null) {
            throw new Error(`Codex R37 #4 regression: malformed owner ${String(badOwner)} on 0-byte account must fail closed`)
          }
        }
        if (validateCheckedRpcAccountsAndOwners(true, { accounts: [null], owners: [AUDREN.programId] }, 1) !== null) {
          throw new Error('Codex R37 #4 regression: non-null owner for null account must fail closed')
        }
        const checkedMissing = validateCheckedRpcAccountsAndOwners(
          true,
          { accounts: [null], owners: [null] },
          1,
        )
        if (!checkedMissing || checkedMissing.accounts[0] !== null || checkedMissing.owners[0] !== null) {
          throw new Error('Codex R37 #4 regression: valid missing account failed validation')
        }
        const checkedEmpty = validateCheckedRpcAccountsAndOwners(
          true,
          { accounts: [''], owners: [AUDREN.programId] },
          1,
        )
        if (!checkedEmpty || checkedEmpty.accounts[0] !== '' || checkedEmpty.owners[0] !== AUDREN.programId) {
          throw new Error('Codex R36 #11/#12 regression: valid 0-byte program-owned account failed validation')
        }

        // Codex R38 #2, #3, #4, #6: Worker regressions for /api/rpc/accounts empty owner (502),
        // /api/pool missing TreeState (503), /api/pool damaged stable peak (200 live counters),
        // and /api/swap/instructions forwarding onlyDirectRoutes=true to Bedrock!
        const origFetchR38 = globalThis.fetch
        try {
          const MAINNET_GEN = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d'
          // (a) R38 #4: /api/rpc/accounts MUST return 502 on empty owner string ""
          globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
            const rpcBody = JSON.parse(String(init?.body ?? '{}')) as { method?: string }
            if (rpcBody.method === 'getGenesisHash') {
              return Response.json({ jsonrpc: '2.0', id: 1, result: MAINNET_GEN })
            }
            return Response.json({
              jsonrpc: '2.0',
              id: 1,
              result: { value: [{ data: ['', 'base64'], owner: '', lamports: 1000 }] },
            })
          }) as typeof fetch
          const badOwnerRes = await webWorker.fetch(
            new Request('https://audren.xyz/api/rpc/accounts', {
              method: 'POST',
              headers: {
                'content-type': 'application/json',
                origin: 'https://audren.xyz',
                'sec-fetch-site': 'same-origin',
              },
              body: JSON.stringify({ cluster: 'mainnet', addresses: [AUDREN_PROGRAM_ID] }),
            }),
            { ...dummyEnv, MAINNET_RPC_URL: 'https://r38-bad-owner.example.invalid' },
          )
          if (badOwnerRes.status !== 502) {
            throw new Error(`Codex R38 #4 regression: expected 502 on empty owner, got ${badOwnerRes.status}`)
          }

          // Build minimal valid PoolState, TreeState (nextBundle=3, zeroed occupied stable peak), and GlobalRootHistory
          const encAscii = new TextEncoder()
          const poolBuf = new Uint8Array(POOL_STATE_LEN)
          poolBuf.set(encAscii.encode(POOL_MAGIC), 0)
          poolBuf[8] = PROTOCOL_VERSION
          new DataView(poolBuf.buffer).setBigUint64(16, 64n, true) // PL_OFF_ROOT_EPOCH_INTERVAL
          const treeBuf = new Uint8Array(TREE_STATE_LEN)
          const tv = new DataView(treeBuf.buffer)
          treeBuf.set(encAscii.encode(TREE_MAGIC), TR_OFF_MAGIC)
          treeBuf[TR_OFF_VERSION] = PROTOCOL_VERSION
          tv.setUint32(TR_OFF_POOL_ID, 0, true)
          tv.setBigUint64(TR_OFF_NEXT_BUNDLE, 3n, true)
          tv.setBigUint64(TR_OFF_NEXT_MEMO, 3n, true)
          tv.setBigUint64(TR_OFF_NF_COUNT, 7n, true)
          tv.setBigUint64(TR_OFF_STABLE_BUNDLE_INDEX, 3n, true)
          tv.setBigUint64(TR_OFF_STABLE_EPOCH_ID, 1n, true)
          treeBuf[TR_OFF_DIGITS + 0] = 1
          treeBuf[TR_OFF_DIGITS + 1] = 1
          treeBuf[TR_OFF_STABLE_DIGITS + 0] = 1
          treeBuf[TR_OFF_STABLE_DIGITS + 1] = 1
          treeBuf[TR_OFF_LIVE_PEAKS + 31] = 1
          treeBuf[TR_OFF_LIVE_PEAKS + 2 * 32 + 31] = 2
          treeBuf[TR_OFF_STABLE_PEAKS + 31] = 1
          // Leave TR_OFF_STABLE_PEAKS + 2*32 zeroed despite stable_digits[1]=1 (damaged stable peak!)
          const rootsBuf = new Uint8Array(ROOT_HISTORY_LEN)
          const rv = new DataView(rootsBuf.buffer)
          rootsBuf.set(encAscii.encode(ROOTS_MAGIC), RT_OFF_MAGIC)
          rootsBuf[RT_OFF_VERSION] = PROTOCOL_VERSION
          rv.setUint32(RT_OFF_POOL_ID, 0, true)
          rv.setUint16(RT_OFF_SLOT_CURSOR, 0, true)
          rv.setUint16(RT_OFF_SLOT_COUNT, 1, true)
          rv.setUint16(RT_OFF_EPOCH_CURSOR, 0, true)
          rv.setUint16(RT_OFF_EPOCH_COUNT, 1, true)
          rv.setUint32(RT_OFF_EPOCH_INTERVAL, 64, true)
          const rootsBadAGlobalB64 = Buffer.from(rootsBuf).toString('base64')
          const livePeaksForAGlobal = Array.from({ length: 52 }, (_, i) =>
            frFromBeBytesStrict(treeBuf.subarray(TR_OFF_LIVE_PEAKS + i * 32, TR_OFF_LIVE_PEAKS + (i + 1) * 32)),
          )
          const validLiveAGlobal = computeAGlobalCompressed(livePeaksForAGlobal)
          rootsBuf.set(validLiveAGlobal, RT_OFF_SLOT_RING)
          const poolB64 = Buffer.from(poolBuf).toString('base64')
          const treeB64 = Buffer.from(treeBuf).toString('base64')
          const rootsB64 = Buffer.from(rootsBuf).toString('base64')

          // (b) R38 #6 + R39 #2/#3/#4: /api/pool MUST fail closed on missing TreeState (503),
          // missing PoolState with intact TreeState/Roots (503), empty "" PoolState (502),
          // missing owner metadata (502), and mismatched/zero live A_global (502)!
          const runPoolCase = async (
            rpcLabel: string,
            rows: unknown[],
            expectedStatus: number,
          ) => {
            globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
              const rpcBody = JSON.parse(String(init?.body ?? '{}')) as { method?: string }
              if (rpcBody.method === 'getGenesisHash') {
                return Response.json({ jsonrpc: '2.0', id: 1, result: MAINNET_GEN })
              }
              if (rpcBody.method === 'getMultipleAccounts') {
                return Response.json({ jsonrpc: '2.0', id: 1, result: { value: rows } })
              }
              if (rpcBody.method === 'getEpochInfo') {
                return Response.json({ jsonrpc: '2.0', id: 1, result: { epoch: 990, absoluteSlot: 480_000_000 } })
              }
              return Response.json({ jsonrpc: '2.0', id: 1, result: 10_000_000 })
            }) as typeof fetch
            const res = await webWorker.fetch(
              new Request('https://audren.xyz/api/pool?cluster=mainnet&poolId=0'),
              { ...dummyEnv, MAINNET_RPC_URL: `https://${rpcLabel}.example.invalid` },
            )
            if (res.status !== expectedStatus) {
              throw new Error(
                `Pool regression ${rpcLabel}: expected HTTP ${expectedStatus}, got ${res.status}: ${await res.text()}`,
              )
            }
            return res
          }
          await runPoolCase(
            'r38-missing-tree',
            [
              { data: [poolB64, 'base64'], owner: AUDREN_PROGRAM_ID, lamports: 1_000_000 },
              { data: [rootsB64, 'base64'], owner: AUDREN_PROGRAM_ID, lamports: 1_000_000 },
              null,
              null,
            ],
            503,
          )
          await runPoolCase(
            'r39-missing-pool-with-tree',
            [
              null,
              { data: [rootsB64, 'base64'], owner: AUDREN_PROGRAM_ID, lamports: 1_000_000 },
              { data: [treeB64, 'base64'], owner: AUDREN_PROGRAM_ID, lamports: 1_000_000 },
              null,
            ],
            503,
          )
          await runPoolCase(
            'r39-empty-pool-data',
            [
              { data: ['', 'base64'], owner: AUDREN_PROGRAM_ID, lamports: 1_000_000 },
              { data: [rootsB64, 'base64'], owner: AUDREN_PROGRAM_ID, lamports: 1_000_000 },
              { data: [treeB64, 'base64'], owner: AUDREN_PROGRAM_ID, lamports: 1_000_000 },
              null,
            ],
            502,
          )
          await runPoolCase(
            'r39-missing-owner',
            [
              { data: [poolB64, 'base64'], lamports: 1_000_000 },
              { data: [rootsB64, 'base64'], lamports: 1_000_000 },
              { data: [treeB64, 'base64'], lamports: 1_000_000 },
              null,
            ],
            502,
          )
          await runPoolCase(
            'r39-bad-aglobal',
            [
              { data: [poolB64, 'base64'], owner: AUDREN_PROGRAM_ID, lamports: 1_000_000 },
              { data: [rootsBadAGlobalB64, 'base64'], owner: AUDREN_PROGRAM_ID, lamports: 1_000_000 },
              { data: [treeB64, 'base64'], owner: AUDREN_PROGRAM_ID, lamports: 1_000_000 },
              null,
            ],
            502,
          )

          // (c) R38 #3 + R39 #2: /api/pool MUST return 200 with verified live A_global & live counters
          // when only an occupied stable peak is zeroed
          const damagedStablePoolRes = await runPoolCase(
            'r38-damaged-stable',
            [
              { data: [poolB64, 'base64'], owner: AUDREN_PROGRAM_ID, lamports: 1_000_000 },
              { data: [rootsB64, 'base64'], owner: AUDREN_PROGRAM_ID, lamports: 1_000_000 },
              { data: [treeB64, 'base64'], owner: AUDREN_PROGRAM_ID, lamports: 1_000_000 },
              null,
            ],
            200,
          )
          const damagedStablePoolJson = (await damagedStablePoolRes.json()) as {
            initialized?: boolean
            totalBundles?: string
            totalNullifiers?: string
            rootHistory?: { latestAGlobalHex?: string }
          }
          if (
            damagedStablePoolJson.initialized !== true ||
            damagedStablePoolJson.totalBundles !== '3' ||
            damagedStablePoolJson.totalNullifiers !== '7' ||
            damagedStablePoolJson.rootHistory?.latestAGlobalHex !== Buffer.from(validLiveAGlobal).toString('hex')
          ) {
            throw new Error(
              `Codex R38 #3 / R39 #2 regression: /api/pool damaged stable peak failed: ${JSON.stringify(damagedStablePoolJson)}`,
            )
          }

          // (c2) Claude R39 F3: POST /api/swap/quote MUST reject non-boolean onlyDirectRoutes with 400
          const badQuoteDirectRes = await webWorker.fetch(
            new Request('https://audren.xyz/api/swap/quote', {
              method: 'POST',
              headers: {
                'content-type': 'application/json',
                origin: 'https://audren.xyz',
                'sec-fetch-site': 'same-origin',
              },
              body: JSON.stringify({
                cluster: 'mainnet',
                provider: 'jupiter',
                inputMint: WSOL_MINT,
                outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
                amount: '1000',
                onlyDirectRoutes: 'true',
              }),
            }),
            {
              ...dummyEnv,
              JUPITER_API_URL: 'https://jup-r39.example.invalid',
              JUPITER_API_KEY: 'test-key',
              MAINNET_RPC_URL: 'https://r39-quote-direct.example.invalid',
            },
          )
          if (badQuoteDirectRes.status !== 400) {
            throw new Error(
              `Claude R39 F3 regression: /api/swap/quote non-boolean onlyDirectRoutes must return 400, got ${badQuoteDirectRes.status}`,
            )
          }

          // (d) R38 #2: POST /api/swap/instructions MUST forward onlyDirectRoutes=true to Bedrock
          const USDC_R38 = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'
          const USDT_R38 = 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB'
          const ESCROW0_R38 = deriveEscrowPdaSync(0, 0, AUDREN_PROGRAM_ID).address
          let observedWorkerBedrockBody: Record<string, unknown> | null = null
          globalThis.fetch = (async (url: RequestInfo | URL, init?: RequestInit) => {
            const u = String(url)
            if (u.includes('bedrock-r38.example.invalid')) {
              observedWorkerBedrockBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>
              return Response.json({
                inputMint: WSOL_MINT,
                outputMint: USDC_R38,
                inAmount: '1000',
                outAmount: '2000',
                otherAmountThreshold: '1980',
                slippageBps: 100,
                routePlan: [
                  { swapInfo: { label: 'Whirlpool', inputMint: WSOL_MINT, outputMint: USDT_R38, inAmount: '1000', outAmount: '1000' } },
                  { swapInfo: { label: 'Raydium', inputMint: USDT_R38, outputMint: USDC_R38, inAmount: '1000', outAmount: '2000' } },
                ],
                swapInstruction: {
                  programId: 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4',
                  accounts: [
                    { pubkey: ESCROW0_R38, isSigner: true, isWritable: true },
                    { pubkey: deriveAssociatedTokenAddressSync(ESCROW0_R38, WSOL_MINT, CLASSIC_TOKEN_PROGRAM_ID).address, isSigner: false, isWritable: true },
                    { pubkey: deriveAssociatedTokenAddressSync(ESCROW0_R38, USDC_R38, CLASSIC_TOKEN_PROGRAM_ID).address, isSigner: false, isWritable: true },
                  ],
                  data: 'AQID',
                },
              })
            }
            return Response.json({ jsonrpc: '2.0', id: 1, result: MAINNET_GEN })
          }) as typeof fetch
          const workerDirectRes = await webWorker.fetch(
            new Request('https://audren.xyz/api/swap/instructions', {
              method: 'POST',
              headers: {
                'content-type': 'application/json',
                origin: 'https://audren.xyz',
                'sec-fetch-site': 'same-origin',
              },
              body: JSON.stringify({
                cluster: 'mainnet',
                provider: 'bedrock',
                onlyDirectRoutes: true,
                inputMint: WSOL_MINT,
                outputMint: USDC_R38,
                poolId: 0,
                shardId: 0,
                quoteResponse: {
                  inputMint: WSOL_MINT,
                  outputMint: USDC_R38,
                  inAmount: '1000',
                  outAmount: '2000',
                  otherAmountThreshold: '1980',
                  slippageBps: 100,
                  routePlan: [{ swapInfo: { label: 'Whirlpool', inputMint: WSOL_MINT, outputMint: USDC_R38, inAmount: '1000', outAmount: '2000' } }],
                },
              }),
            }),
            {
              ...dummyEnv,
              BEDROCK_API_URL: 'https://bedrock-r38.example.invalid',
              BEDROCK_API_KEY: 'test-key',
              MAINNET_RPC_URL: 'https://r38-bedrock.example.invalid',
            },
          )
          const observedBody = observedWorkerBedrockBody as Record<string, unknown> | null
          if (
            workerDirectRes.status !== 502 ||
            observedBody?.onlyDirectRoutes !== true ||
            observedBody?.maxHops !== 1
          ) {
            throw new Error(
              `Codex R38 #2 regression: /api/swap/instructions did not forward onlyDirectRoutes=true/maxHops=1 (${workerDirectRes.status}, body=${JSON.stringify(observedWorkerBedrockBody)})`,
            )
          }
        } finally {
          globalThis.fetch = origFetchR38
        }
      }

      // Round 42 regression: /api/rpc/send confirmed on-chain revert returns 422 { signature, landed: true }
      // AND /api/rpc/tx-status uses isValidSolanaTxId (rejects malformed signatures, accepts 64-byte base58).
      {
        const origFetchR42 = globalThis.fetch
        try {
          globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
            const rpcBody = JSON.parse(String(init?.body ?? '{}')) as { method?: string }
            if (rpcBody.method === 'getGenesisHash') {
              return new Response(
                JSON.stringify({ jsonrpc: '2.0', id: 1, result: '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d' }),
                { status: 200, headers: { 'content-type': 'application/json' } },
              )
            }
            if (rpcBody.method === 'getSignatureStatuses') {
              return new Response(
                JSON.stringify({
                  jsonrpc: '2.0',
                  id: 1,
                  result: { value: [{ slot: 999_001, err: { InstructionError: [0, { Custom: 6033 }] }, confirmationStatus: 'confirmed' }] },
                }),
                { status: 200, headers: { 'content-type': 'application/json' } },
              )
            }
            return new Response(
              JSON.stringify({ jsonrpc: '2.0', id: 1, result: tx22ExpectedSig }),
              { status: 200, headers: { 'content-type': 'application/json' } },
            )
          }) as typeof fetch
          const revertRes = await webWorker.fetch(
            new Request('https://audren.xyz/api/rpc/send', {
              method: 'POST',
              headers: {
                'content-type': 'application/json',
                origin: 'https://audren.xyz',
                'sec-fetch-site': 'same-origin',
              },
              body: JSON.stringify({ cluster: 'mainnet', transactionB64: Buffer.from(tx22).toString('base64') }),
            }),
            envWithDummyRpc,
          )
          const revertBody = (await revertRes.json()) as { signature?: string; landed?: boolean; error?: string }
          if (revertRes.status !== 422 || revertBody.landed !== true || revertBody.signature !== tx22ExpectedSig) {
            throw new Error(
              `Round 42 regression: confirmed on-chain revert on /api/rpc/send must return 422 with { landed: true, signature } (got status=${revertRes.status} body=${JSON.stringify(revertBody)})`,
            )
          }
          const badSigRes = await webWorker.fetch(
            new Request('https://audren.xyz/api/rpc/tx-status', {
              method: 'POST',
              headers: {
                'content-type': 'application/json',
                origin: 'https://audren.xyz',
                'sec-fetch-site': 'same-origin',
              },
              body: JSON.stringify({ cluster: 'mainnet', signature: 'not-a-valid-sig' }),
            }),
            envWithDummyRpc,
          )
          if (badSigRes.status !== 400) {
            throw new Error(`Round 42 regression: /api/rpc/tx-status must reject malformed signature with 400 (got ${badSigRes.status})`)
          }
        } finally {
          globalThis.fetch = origFetchR42
        }
      }
    }
  }

  // Round 43 regression: Empirical verification of Web Vault UX helpers (Items #1, #2, #3)
  {
    // #1: Pending Send & Withdraw guard persistence (minimal identifiers only) + receipt reconciliation
    const persistedWithdraw = serializePersistedPendingSubmission({
      mode: 'withdraw',
      signature: '5'.repeat(88),
      cluster: 'mainnet',
      nf0Pda: '11111111111111111111111111111111',
      conflict: false,
      spentUnconfirmed: false,
    })
    const parsedWithdraw = parsePersistedPendingSubmission(persistedWithdraw, 'mainnet')
    if (
      !parsedWithdraw ||
      parsedWithdraw.state.mode !== 'withdraw' ||
      parsedWithdraw.state.spentUnconfirmed !== false ||
      parsedWithdraw.needsRewrite
    ) {
      throw new Error('Round 43 #1: failed to round-trip withdraw pending submission state')
    }
    const parsedLegacy = parsePersistedPendingSubmission(
      JSON.stringify({
        signature: null,
        cluster: 'mainnet',
        nf0Pda: '11111111111111111111111111111111',
        recipient: 'SHOULD_BE_SCRUBBED',
      }),
      'mainnet',
    )
    if (!parsedLegacy || parsedLegacy.state.mode !== 'send' || !parsedLegacy.needsRewrite) {
      throw new Error('Round 43 #1: legacy pending submission entry must default mode=send and scrub extra fields')
    }
    const pendingSendReceipt = {
      kind: 'Transact Private Transfer (0x14)',
      category: 'send' as const,
      signature: 'SigA1111111111111111111111111111111111111111',
      cluster: 'mainnet' as const,
      relayed: true,
      pending: true,
      failed: false,
      summary: 'Pending confirmation…',
      settledSummary: 'Sent 0.25 SOL privately',
    }
    const confirmedReceipt = reconcileReceiptWithPendingOutcome(
      pendingSendReceipt,
      pendingSendReceipt.signature,
      'confirmed',
      'send',
    )
    if (!confirmedReceipt || confirmedReceipt.pending || confirmedReceipt.failed || confirmedReceipt.summary !== 'Sent 0.25 SOL privately') {
      throw new Error('Round 43 #1: confirmed resolution must clear pending and restore settledSummary')
    }
    const failedReceipt = reconcileReceiptWithPendingOutcome(
      pendingSendReceipt,
      pendingSendReceipt.signature,
      'failed',
      'withdraw',
    )
    if (!failedReceipt || failedReceipt.pending || !failedReceipt.failed) {
      throw new Error('Round 43 #1: failed resolution must mark failed=true and never appear confirmed')
    }
    const ambiguousWithdrawReceipt = {
      kind: 'Transact Withdraw (0x14)',
      category: 'withdraw' as const,
      signature: 'SigW3333333333333333333333333333333333333333',
      cluster: 'mainnet' as const,
      relayed: true,
      pending: true,
      failed: false,
      summary: 'Broadcast outcome is pending confirmation…',
    }
    const conflictedWithdraw = reconcileReceiptWithPendingOutcome(
      ambiguousWithdrawReceipt,
      ambiguousWithdrawReceipt.signature,
      'conflict',
      'withdraw',
    )
    if (
      !conflictedWithdraw ||
      !conflictedWithdraw.failed ||
      !conflictedWithdraw.summary.includes('verify destination balances')
    ) {
      throw new Error('Round 43 #1: withdraw conflict must mark failed=true and say verify destination balances')
    }
    const confirmedAfterConflict = reconcileReceiptWithPendingOutcome(
      conflictedWithdraw,
      ambiguousWithdrawReceipt.signature,
      'confirmed',
      'withdraw',
    )
    if (
      !confirmedAfterConflict ||
      confirmedAfterConflict.pending ||
      confirmedAfterConflict.failed ||
      confirmedAfterConflict.summary.includes('Conflict detected')
    ) {
      throw new Error('Round 43 #1: confirmed resolution after conflict must clear conflict text cleanly')
    }

    // Round 44 #1: Unconfirmed/missing signature + spent note must stay visibly pending (NEVER Failed on Solana)
    for (const mode of ['send', 'withdraw'] as const) {
      for (const txStatus of [
        { found: false, confirmed: false, failed: false },
        { found: true, confirmed: false, failed: false },
      ]) {
        const decision = decidePendingSubmissionResolution({ txStatus, nfSpentOnChain: true })
        if (decision !== 'spent_unconfirmed') {
          throw new Error(
            `Round 44 #1: expected spent_unconfirmed for ${mode} ${JSON.stringify(txStatus)}, got ${decision}`,
          )
        }
        const pendingRec = {
          kind: mode === 'send' ? 'Transact Private Transfer (0x14)' : 'Transact Withdraw (0x14)',
          category: mode,
          signature: 'SigP4444444444444444444444444444444444444444',
          cluster: 'mainnet' as const,
          relayed: true,
          pending: true,
          failed: false,
          settledSummary: mode === 'send' ? 'Sent 0.1 SOL privately' : 'Withdrew 0.1 SOL as native SOL',
          summary: 'Broadcast outcome is pending confirmation…',
        }
        const intermediate = reconcileReceiptWithPendingOutcome(
          pendingRec,
          pendingRec.signature,
          decision,
          mode,
        )
        if (!intermediate || !intermediate.pending || intermediate.failed) {
          throw new Error(`Round 44 #1: ${mode} spent_unconfirmed receipt must stay pending=true, failed=false`)
        }
        if (/failed|another transaction|no funds/i.test(intermediate.summary)) {
          throw new Error(`Round 44 #1: ${mode} spent_unconfirmed must not attribute failure/conflict`)
        }
        const laterDecision = decidePendingSubmissionResolution({
          txStatus: { found: true, confirmed: true, failed: false },
          nfSpentOnChain: true,
        })
        if (laterDecision !== 'confirmed') {
          throw new Error('Round 44 #1: subsequent confirmed status must resolve to confirmed')
        }
        const settled = reconcileReceiptWithPendingOutcome(
          intermediate,
          pendingRec.signature,
          laterDecision,
          mode,
        )
        if (!settled || settled.pending || settled.failed || settled.summary !== pendingRec.settledSummary) {
          throw new Error(`Round 44 #1: ${mode} confirmation after spent_unconfirmed must restore settledSummary`)
        }
      }
      if (
        decidePendingSubmissionResolution({
          txStatus: { found: true, confirmed: true, failed: true },
          nfSpentOnChain: false,
        }) !== 'failed'
      ) {
        throw new Error('Round 44 #1: explicit failure with unspent note must resolve to failed')
      }
      if (
        decidePendingSubmissionResolution({
          txStatus: { found: true, confirmed: true, failed: true },
          nfSpentOnChain: true,
        }) !== 'conflict'
      ) {
        throw new Error('Round 44 #1: explicit failure with spent note must resolve to conflict')
      }
      if (
        decidePendingSubmissionResolution({
          txStatus: { found: false, confirmed: false, failed: false },
          nfSpentOnChain: false,
        }) !== 'still_pending'
      ) {
        throw new Error('Round 44 #1: unconfirmed status with unspent note must remain still_pending')
      }
    }
    const newerReceipt = {
      ...pendingSendReceipt,
      signature: 'SigB2222222222222222222222222222222222222222',
      pending: false,
      summary: 'Newer confirmed payment',
    }
    const untouchedReceipt = reconcileReceiptWithPendingOutcome(
      newerReceipt,
      pendingSendReceipt.signature,
      'failed',
      'send',
    )
    if (untouchedReceipt !== newerReceipt) {
      throw new Error('Round 43 #1: stale status response must leave a newer receipt completely intact')
    }

    // #2: Multi-pass bounded, cancellable wallet recovery sync
    const fakeStore: {
      nextMemoIndex: bigint
      nextNfIndex: bigint
      verifiedNfHorizon: bigint
      frontierBundleStart: bigint
      frontierBundles: Uint8Array[]
      finalizedSubroots: Uint8Array[]
    } = {
      nextMemoIndex: 511n,
      nextNfIndex: 0n,
      verifiedNfHorizon: 0n,
      frontierBundleStart: 256n,
      frontierBundles: [],
      finalizedSubroots: [new Uint8Array(32)],
    }
    const seenPasses: number[] = []
    const catchupRes = await runMultiPassWalletSync({
      store: fakeStore,
      isCancelled: () => false,
      onPassComplete: (p) => {
        seenPasses.push(p.pass)
      },
      syncPass: async () => {
        const nextMemo = fakeStore.nextMemoIndex + 20_480n
        const caughtUp = nextMemo >= 50_000n
        fakeStore.nextMemoIndex = caughtUp ? 50_000n : nextMemo
        fakeStore.frontierBundleStart += 10_000n
        return {
          discoveredNotes: 1,
          markedSpent: 0,
          fullyCaughtUp: caughtUp,
          treeHeader: { nextMemoIndex: 50_000n, nextBundleIndex: 35_000n } as never,
          treeRaw: new Uint8Array(0),
          rootHistory: {} as never,
        }
      },
    })
    if (!catchupRes.fullyCaughtUp || catchupRes.stopReason !== 'caught_up' || catchupRes.passes !== 3 || seenPasses.length !== 3) {
      throw new Error(`Round 43 #2: expected 3-pass catch-up, got ${JSON.stringify(catchupRes)}`)
    }

    // Cancel after pass 1 and resume seamlessly from checkpoint
    const resumableStore: {
      nextMemoIndex: bigint
      nextNfIndex: bigint
      verifiedNfHorizon: bigint
      frontierBundleStart: bigint
      frontierBundles: Uint8Array[]
      finalizedSubroots: Uint8Array[]
    } = {
      nextMemoIndex: 0n,
      nextNfIndex: 0n,
      verifiedNfHorizon: 0n,
      frontierBundleStart: 0n,
      frontierBundles: [],
      finalizedSubroots: [],
    }
    let cancelAfterOne = false
    const pausedRes = await runMultiPassWalletSync({
      store: resumableStore,
      isCancelled: () => cancelAfterOne,
      onPassComplete: (p) => {
        if (p.pass === 1) cancelAfterOne = true
      },
      syncPass: async () => {
        resumableStore.nextMemoIndex += 20_480n
        const done = resumableStore.nextMemoIndex >= 40_960n
        return {
          discoveredNotes: 0,
          markedSpent: 0,
          fullyCaughtUp: done,
          treeHeader: { nextMemoIndex: 40_960n, nextBundleIndex: 20_000n } as never,
          treeRaw: new Uint8Array(0),
          rootHistory: {} as never,
        }
      },
    })
    if (pausedRes.fullyCaughtUp || pausedRes.stopReason !== 'cancelled' || resumableStore.nextMemoIndex !== 20_480n) {
      throw new Error('Round 43 #2: cancellation must stop after pass 1 while preserving checkpointed cursor')
    }
    const resumedRes = await runMultiPassWalletSync({
      store: resumableStore,
      isCancelled: () => false,
      syncPass: async () => {
        resumableStore.nextMemoIndex += 20_480n
        const done = resumableStore.nextMemoIndex >= 40_960n
        return {
          discoveredNotes: 2,
          markedSpent: 1,
          fullyCaughtUp: done,
          treeHeader: { nextMemoIndex: 40_960n, nextBundleIndex: 20_000n } as never,
          treeRaw: new Uint8Array(0),
          rootHistory: {} as never,
        }
      },
    })
    if (!resumedRes.fullyCaughtUp || resumedRes.passes !== 1 || BigInt(resumableStore.nextMemoIndex) !== 40_960n) {
      throw new Error('Round 43 #2: resumed sync must finish in 1 remaining pass')
    }

    // Zero-progress and rate-limit stops
    const stalledStore = {
      nextMemoIndex: 100n,
      nextNfIndex: 0n,
      verifiedNfHorizon: 0n,
      frontierBundleStart: 50n,
      frontierBundles: [] as Uint8Array[],
      finalizedSubroots: [] as Uint8Array[],
    }
    const stalledRes = await runMultiPassWalletSync({
      store: stalledStore,
      isCancelled: () => false,
      syncPass: async () => ({
        discoveredNotes: 0,
        markedSpent: 0,
        fullyCaughtUp: false,
        treeHeader: { nextMemoIndex: 100_000n, nextBundleIndex: 50_000n } as never,
        treeRaw: new Uint8Array(0),
        rootHistory: {} as never,
      }),
    })
    if (stalledRes.stopReason !== 'no_progress' || stalledRes.passes !== 1) {
      throw new Error('Round 43 #2: zero cursor progress must stop cleanly on pass 1')
    }
    const rateLimitedRes = await runMultiPassWalletSync({
      store: stalledStore,
      isCancelled: () => false,
      syncPass: async () => {
        throw new Error('HTTP 429 rate limited')
      },
    })
    if (rateLimitedRes.stopReason !== 'error' || !rateLimitedRes.error) {
      throw new Error('Round 43 #2: RPC/rate-limit error must stop cleanly with stopReason=error')
    }

    // #3: Custom Gateway restricted escrowShards [2, 11] & policy.allowedTargetPrograms
    const restrictedGatewayInfo = {
      protocolVersion: 2,
      relayerPubkey: '11111111111111111111111111111111',
      escrowShards: [2, 11],
      policy: {
        allowedTargetPrograms: ['JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4'],
        allowedPreIxRules: [],
      },
    } as never
    const allowedShards = getAllowedGatewayEscrowShards(restrictedGatewayInfo)
    if (allowedShards.length !== 2 || allowedShards[0] !== 2 || allowedShards[1] !== 11) {
      throw new Error(`Round 43 #3: expected [2, 11], got ${JSON.stringify(allowedShards)}`)
    }
    for (let i = 0; i < 64; i++) {
      const picked = pickAllowedEscrowShard(allowedShards, () => i)
      if (picked !== 2 && picked !== 11) {
        throw new Error(`Round 43 #3: pickAllowedEscrowShard returned disallowed shard ${picked}`)
      }
    }
    if (ensureAllowedEscrowShard(11, allowedShards) !== 11) {
      throw new Error('Round 43 #3: already-allowed shard 11 must be preserved')
    }
    const replaced = ensureAllowedEscrowShard(7, allowedShards, () => 0)
    if (replaced !== 2) {
      throw new Error(`Round 43 #3: disallowed shard 7 must be replaced by allowed shard 2, got ${replaced}`)
    }
    const shardReject = checkGatewayExecRouteCompatibility(restrictedGatewayInfo, {
      escrowShard: 7,
      targetProgramId: 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4',
      targetLabel: 'jupiter',
    })
    if (shardReject.compatible || !shardReject.shardMismatch) {
      throw new Error('Round 43 #3: disallowed shard must fail compatibility check with shardMismatch=true')
    }
    const targetReject = checkGatewayExecRouteCompatibility(restrictedGatewayInfo, {
      escrowShard: 2,
      targetProgramId: 'KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD',
      targetLabel: 'Kamino Lending',
    })
    if (
      targetReject.compatible ||
      !targetReject.reason?.includes('Direct Self-Pay') ||
      !targetReject.reason?.includes('public Solana fee payer')
    ) {
      throw new Error('Round 43 #3: excluded target must reject with Direct Self-Pay fee-payer visibility explanation')
    }
    const okRoute = checkGatewayExecRouteCompatibility(restrictedGatewayInfo, {
      escrowShard: 11,
      targetProgramId: 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4',
      targetLabel: 'jupiter',
    })
    if (!okRoute.compatible) {
      throw new Error(`Round 43 #3: allowed shard 11 + allowed target must pass: ${okRoute.reason}`)
    }
  }

  console.log(
    `Audren full BLS12-381 + X-Wing + RedundantForest + Bech32m + Tx v1 (${v0Wire.byteLength} B) + Worker CSRF/headers/OpenPage22/Layer1-Screening/Lighthouse/Kamino-DeFi/6-Aggregator-Router + VaultStorage-nkPq1 + WASM prover audit PASSED (192 B BLS12-381 Groth16 in ${ms} ms)`,
  )
}

let auditCompleted = false
process.on('beforeExit', () => {
  if (!auditCompleted) {
    console.error('FATAL: e2e-full-audit event loop drained before completing all assertions')
    process.exit(1)
  }
})

main()
  .then(() => {
    auditCompleted = true
  })
  .catch((err) => {
    console.error(err)
    process.exit(1)
  })
