/**
 * End-to-end cryptographic & WASM prover audit check for `apps/web`.
 *
 * Verifies local key derivation, BIP-350 Bech32m `aud1...` address checksums,
 * versioned 72 B AEAD (106 B SoA) memo encryption/decryption, 4-ary Depth-20 Merkle path,
 * real WASM BN254 Groth16 proving for `Transact` (`Tag 5`), and Mode 1 selective disclosure.
 */

import { ed25519 } from '@noble/curves/ed25519.js'
import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  AUDREN_PROGRAM_ID,
  CU_LIMIT_DEPOSIT,
  CU_LIMIT_EXEC_VIA_ESCROW_BASE,
  CU_LIMIT_TRANSACT_FULL_EXIT,
  CU_LIMIT_TRANSACT_PRIVATE,
  CU_LIMIT_TRANSACT_WITHDRAW,
  DEPOSIT_FLAG_FEE_FROM_AMOUNT,
  DEPOSIT_FLAG_SEPARATE_RENT_PAYER,
  MEMO_ENTRY_WIRE_LEN,
  NUM_LANES,
  PROTOCOL_VERSION,
  ROOTS_MAGIC,
  ROOT_HISTORY_LEN,
  ROOT_RING_EPOCH,
  ROOT_RING_SLOT,
  RT_OFF_BUMP,
  RT_OFF_EPOCH_COUNT,
  RT_OFF_EPOCH_CURSOR,
  RT_OFF_EPOCH_INTERVAL,
  RT_OFF_EPOCH_RING,
  RT_OFF_LATEST_LANE_COUNTS,
  RT_OFF_LATEST_LANE_ROOTS,
  RT_OFF_LATEST_SLOT,
  RT_OFF_LATEST_SUPER_ROOT,
  RT_OFF_POOL_ID,
  RT_OFF_SLOT_COUNT,
  RT_OFF_SLOT_CURSOR,
  RT_OFF_SLOT_RING,
  RT_OFF_STABLE_LANE_COUNTS,
  RT_OFF_STABLE_LANE_ROOTS,
  RT_OFF_STABLE_SLOT,
  RT_OFF_STABLE_SUPER_ROOT,
  RT_OFF_VERSION,
  VK_ID_DEFAULT,
  WSOL_MINT,
  ZERO_HASHES_4ARY,
  audrenInstructionToSolana,
  base58Decode,
  buildDepositInstruction,
  buildExecViaEscrowInstruction,
  buildTransactInstruction,
  buildTripSoundnessCanaryInstruction,
  buildWitnessFromFrozenSubsiblings,
  bytesEqual,
  computeMerkleRoot4Ary,
  computeNoteCommitment,
  computeSubtree256Root,
  computeSuperRoot4Ary,
  computeTransactCtxHash,
  decodeGlobalRootHistory,
  deriveAssetId,
  deriveKeysFromSeed,
  deriveRootsPdaSync,
  deriveStealthOwner,
  deriveVaultGuardPdaSync,
  encryptNoteMemo,
  encryptSelfNoteMemo,
  exportFullViewingKey,
  extractIntraSubtreeSiblings,
  formatAudrenAddress,
  frToBeBytes,
  parseAudrenAddress,
  prepareDynamicSelfNoteMemo,
  recommendedDepositCuLimit,
  recommendedTransactCuLimit,
  selectRootSnapshotForNotes,
  tryDecryptAndVerifyMemo,
  verifySelectiveDisclosureProof,
} from '../lib/audren-crypto'
import {
  CLASSIC_TOKEN_PROGRAM_ID,
  CompactWalletStore,
  base58Encode,
  deriveAssociatedTokenAddressSync,
  deriveEscrowPdaSync,
} from '@audren-xyz/sdk'
import {
  AudrenWasmProver,
  dummyInputWitness,
  dummyOutputWitness,
  proveJoinsplitInBrowser,
} from '../lib/audren-prover'
import { AUDREN, getPool0LookupTable } from '../lib/protocol'
import { compileKitV0Transaction, verifySignedTransactionMessageIntegrity } from '../lib/solana-wallet'
import {
  decryptCompactStoreEnvelope,
  decryptMintMetaEnvelope,
  encryptCompactStoreEnvelope,
  encryptMintMetaEnvelope,
  exportEncryptedVaultBackup,
  importEncryptedVaultBackup,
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

  // Verify canonical 114-char lowercase BIP-350 Bech32m `aud1...` codec & typo rejection
  if (!keys.address.startsWith('aud1') || keys.address.length !== 114) {
    throw new Error(`Expected 114-char Bech32m aud1 address, got ${keys.address.length}`)
  }
  const parsedAddr = parseAudrenAddress(keys.address)
  const reencoded = formatAudrenAddress(parsedAddr.spendPk, parsedAddr.viewPk)
  if (reencoded !== keys.address) {
    throw new Error('Bech32m aud1 round-trip mismatch')
  }
  const typoAddr =
    keys.address.slice(0, -1) + (keys.address.endsWith('q') ? 'p' : 'q')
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

  const { tweak, blinding, memo } = encryptNoteMemo(
    keys.viewPk,
    new Uint8Array(32).fill(9),
    amount,
    mint,
  )
  if (memo.byteLength !== MEMO_ENTRY_WIRE_LEN) {
    throw new Error(`Expected ${MEMO_ENTRY_WIRE_LEN}-byte memo, got ${memo.byteLength}`)
  }
  const stealthOwner = deriveStealthOwner(keys.spendPk, tweak)
  const commitment = computeNoteCommitment(stealthOwner, assetId, amount, blinding)

  const dec = tryDecryptAndVerifyMemo(fvk, memo, frToBeBytes(commitment))
  if (!dec || dec.amount !== amount) {
    throw new Error('106 B versioned memo decryption/verification mismatch')
  }

  const leaves = [commitment]
  const { siblings, positions } = extractIntraSubtreeSiblings(leaves, 1, 0)
  const lane0Root = computeSubtree256Root(leaves, 1)
  const laneRoots = Array.from({ length: NUM_LANES }, (_, i) =>
    i === 0 ? lane0Root : ZERO_HASHES_4ARY[18]!,
  )
  const path = buildWitnessFromFrozenSubsiblings({
    laneId: 0,
    targetLeafIdx: 0n,
    intraSiblings: siblings,
    intraPositions: positions,
    laneRoots,
    laneLeafCount: 1n,
    finalizedSubtreeRoots: [],
    frontierPageLeaves: leaves,
  })
  const superRoot = computeMerkleRoot4Ary(path, commitment)

  const wasmBytes = await readFile(resolve(process.cwd(), 'public/wasm/audren_circuits.wasm'))
  const pkCompressed = await readFile(resolve(process.cwd(), 'public/wasm/audren_joinsplit.pk'))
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
  // actualWasmSha was already verified fail-closed against prover-worker.js CANONICAL_WASM_SHA256 above;
  // verifyWasmHash: false keeps this script resilient if a future WASM rebuild precedes an npm SDK bump.
  const prover = await AudrenWasmProver.init({ wasmBytes, pkCompressed, verifyWasmHash: false })
  const ctxHash = computeTransactCtxHash({
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    outLaneId: 1,
    outputMask: 0b001,
    assetMode: ASSET_MODE_PRIVATE,
    unwrapWsol: false,
    recipient: null,
    relayerFeeRecipient: null,
    publicAssetId: new Uint8Array(32),
    publicAmountOut: 0n,
    relayerFeeAmount: 0n,
    memosBytes: memo,
  })
  const sampleWitness = {
    superRoot,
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
        merklePath: path,
      },
      dummyInputWitness(keys.spendSk, assetId, 11n),
    ] as [
      {
        isDummy: false
        spendSk: bigint
        tweak: bigint
        assetId: bigint
        amount: bigint
        blinding: bigint
        merklePath: typeof path
      },
      ReturnType<typeof dummyInputWitness>,
    ],
    outputs: [
      { stealthOwner, assetId, amount, blinding },
      dummyOutputWitness(assetId, 12n),
      dummyOutputWitness(assetId, 13n),
    ] as [
      { stealthOwner: bigint; assetId: bigint; amount: bigint; blinding: bigint },
      ReturnType<typeof dummyOutputWitness>,
      ReturnType<typeof dummyOutputWitness>,
    ],
  }
  const t0 = performance.now()
  const proved = prover.proveJoinsplit(sampleWitness)
  const ms = Math.round(performance.now() - t0)
  if (proved.proof192.byteLength !== 192) {
    throw new Error(`Expected 192-byte Groth16 proof, got ${proved.proof192.byteLength}`)
  }

  // Empirical regression test: proveJoinsplitInBrowser transfers wb.buffer & s.buffer
  // to the Web Worker (genuinely detaching both ArrayBuffers via structuredClone transfer).
  // The finally block MUST NOT throw TypeError when attempting to zero detached TypedArrays.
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

  const sdpOk = verifySelectiveDisclosureProof(
    {
      poolId: 0,
      laneId: 0,
      leafIndex: 0n,
      stealthOwner: frToBeBytes(stealthOwner),
      mint,
      amount,
      blinding: frToBeBytes(blinding),
      commitment: frToBeBytes(commitment),
    },
    frToBeBytes(commitment),
  )
  if (!sdpOk) throw new Error('SelectiveDisclosureProof failed')

  // Reject forged u64::MAX + 1 amount in Mode 1 SelectiveDisclosureProof
  const forgedAmountOk = verifySelectiveDisclosureProof(
    {
      poolId: 0,
      laneId: 0,
      leafIndex: 0n,
      stealthOwner: frToBeBytes(stealthOwner),
      mint,
      amount: 0x1_0000_0000_0000_0000n,
      blinding: frToBeBytes(blinding),
      commitment: frToBeBytes(commitment),
    },
    frToBeBytes(commitment),
  )
  if (forgedAmountOk) throw new Error('SelectiveDisclosureProof failed to reject amount > u64::MAX')

  // Verify v1.7.0 register, canonical rootsPda, GlobalRootHistory decoder + selector,
  // frozen Pool #0 ALTs (73 entries each), prover-worker.js, tight CU limits, & v0 ALT compression <= 1,232 B
  if (AUDREN.version !== '1.7.0' || AUDREN.releaseTag !== 'v1.7.0') {
    throw new Error(`Expected AUDREN version 1.7.0 / v1.7.0, got ${AUDREN.version} / ${AUDREN.releaseTag}`)
  }
  const derivedRoots = deriveRootsPdaSync(0, AUDREN_PROGRAM_ID)
  if (derivedRoots.address !== AUDREN.rootsPda || derivedRoots.bump !== 254) {
    throw new Error(
      `rootsPda mismatch: expected ${AUDREN.rootsPda} (bump 254), got ${derivedRoots.address} (bump ${derivedRoots.bump})`,
    )
  }

  // Synthesize canonical 10,216 B GlobalRootHistory (`AUD1RT01`) and verify decode + snapshot selection
  const rootsBuf = new Uint8Array(ROOT_HISTORY_LEN)
  rootsBuf.set(new TextEncoder().encode(ROOTS_MAGIC), 0)
  rootsBuf[RT_OFF_VERSION] = PROTOCOL_VERSION
  rootsBuf[RT_OFF_BUMP] = derivedRoots.bump
  const dv = new DataView(rootsBuf.buffer)
  dv.setUint16(RT_OFF_SLOT_CURSOR, 0, true)
  dv.setUint32(RT_OFF_POOL_ID, 0, true)
  dv.setUint16(RT_OFF_EPOCH_CURSOR, 0, true)
  dv.setUint16(RT_OFF_SLOT_COUNT, 1, true)
  dv.setUint16(RT_OFF_EPOCH_COUNT, 1, true)
  dv.setBigUint64(RT_OFF_LATEST_SLOT, 100n, true)
  dv.setBigUint64(RT_OFF_STABLE_SLOT, 64n, true)
  dv.setBigUint64(RT_OFF_EPOCH_INTERVAL, 32n, true)
  const superRootBytes = frToBeBytes(superRoot)
  const emptyLaneRoots = Array.from({ length: NUM_LANES }, () => ZERO_HASHES_4ARY[18]!)
  const emptySuperRootBytes = frToBeBytes(computeSuperRoot4Ary(emptyLaneRoots))
  rootsBuf.set(superRootBytes, RT_OFF_LATEST_SUPER_ROOT)
  rootsBuf.set(emptySuperRootBytes, RT_OFF_STABLE_SUPER_ROOT)
  for (let l = 0; l < NUM_LANES; l++) {
    rootsBuf.set(frToBeBytes(laneRoots[l]!), RT_OFF_LATEST_LANE_ROOTS + l * 32)
    dv.setBigUint64(RT_OFF_LATEST_LANE_COUNTS + l * 8, l === 0 ? 1n : 0n, true)
    rootsBuf.set(frToBeBytes(emptyLaneRoots[l]!), RT_OFF_STABLE_LANE_ROOTS + l * 32)
    dv.setBigUint64(RT_OFF_STABLE_LANE_COUNTS + l * 8, 0n, true)
  }
  rootsBuf.set(superRootBytes, RT_OFF_SLOT_RING)
  dv.setBigUint64(RT_OFF_SLOT_RING + 32, 100n, true)
  rootsBuf.set(emptySuperRootBytes, RT_OFF_EPOCH_RING)
  dv.setBigUint64(RT_OFF_EPOCH_RING + 32, 64n, true)
  const decodedRoots = decodeGlobalRootHistory(rootsBuf)
  const instantSnap = selectRootSnapshotForNotes(decodedRoots, [{ laneId: 0, leafIndex: 0n }])
  if (!instantSnap || instantSnap.ringKind !== ROOT_RING_SLOT || instantSnap.ringIdx !== 0) {
    throw new Error('selectRootSnapshotForNotes failed instant slot-ring fallback for fresh note')
  }
  const stableSnap = selectRootSnapshotForNotes(decodedRoots, [])
  if (!stableSnap || stableSnap.ringKind !== ROOT_RING_EPOCH || stableSnap.ringIdx !== 0) {
    throw new Error('selectRootSnapshotForNotes failed stable epoch-ring preference')
  }

  for (const cluster of ['mainnet', 'devnet'] as const) {
    const alt = AUDREN[cluster].pool0Alt
    if (alt.entries.length !== 73 || alt.entries[0] !== AUDREN_PROGRAM_ID) {
      throw new Error(`Invalid ${cluster} Pool #0 ALT register`)
    }
    for (const addr of alt.entries) {
      if (base58Decode(addr).byteLength !== 32) {
        throw new Error(`Invalid pubkey in ${cluster} Pool #0 ALT: ${addr}`)
      }
    }
  }
  const workerSrc = await readFile(resolve(process.cwd(), 'public/wasm/prover-worker.js'), 'utf8')
  if (
    !workerSrc.includes('?v=1f9c110f') ||
    !workerSrc.includes('CANONICAL_WASM_BYTES') ||
    !workerSrc.includes('WebAssembly.RuntimeError') ||
    !workerSrc.includes('CANONICAL_WASM_SHA256') ||
    !workerSrc.includes('pkPtr, pkBytes.byteLength).fill(0)') ||
    !workerSrc.includes('oPtr, PROVE_OUTPUT_BYTES).fill(0)')
  ) {
    throw new Error('prover-worker.js missing 1f9c110f cache-buster, byte-length check, RuntimeError reset, WASM SHA-256 pin, or pkPtr/oPtr scrub')
  }
  const sampleMemos = new Uint8Array(MEMO_ENTRY_WIRE_LEN * 3)
  sampleMemos.set(memo, 0)
  sampleMemos.set(memo, MEMO_ENTRY_WIRE_LEN)
  sampleMemos.set(memo, MEMO_ENTRY_WIRE_LEN * 2)
  const sampleIx = buildTransactInstruction({
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    rootRingKind: ROOT_RING_SLOT,
    rootRingIdx: 0,
    outLaneId: 0,
    outSubSeq: 0n,
    outRootSeq: 0n,
    outMemoSeq: 0n,
    outNfSeq: 0n,
    payer: AUDREN.mainnetRelayer,
    proof192: proved.proof192,
    nf0: proved.nf0,
    nf1: proved.nf1,
    cm0: proved.cm0,
    cm1: proved.cm1,
    cm2: proved.cm2,
    outputMask: 0b111,
    assetMode: ASSET_MODE_PRIVATE,
    unwrapWsol: false,
    publicAmountOut: 0n,
    relayerFeeAmount: 0n,
    memosBytes: sampleMemos,
  })
  if (sampleIx.accounts[2]?.pubkey !== AUDREN.rootsPda || !sampleIx.accounts[2].isWritable) {
    throw new Error('Private Transact accounts[2] must be writable canonical rootsPda')
  }
  const fullExitIx = buildTransactInstruction({
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    rootRingKind: ROOT_RING_EPOCH,
    rootRingIdx: 0,
    outLaneId: 0,
    outSubSeq: 0n,
    outRootSeq: 0n,
    outMemoSeq: 0n,
    outNfSeq: 0n,
    payer: AUDREN.mainnetRelayer,
    proof192: proved.proof192,
    nf0: proved.nf0,
    nf1: proved.nf1,
    cm0: proved.cm0,
    cm1: proved.cm1,
    cm2: proved.cm2,
    outputMask: 0,
    assetMode: ASSET_MODE_PUBLIC,
    unwrapWsol: true,
    publicAmountOut: amount,
    relayerFeeAmount: 0n,
    recipient: AUDREN.mainnetRelayer,
    memosBytes: new Uint8Array(0),
  })
  if (fullExitIx.accounts[2]?.pubkey !== AUDREN.rootsPda || fullExitIx.accounts[2].isWritable) {
    throw new Error('Full-exit Transact (outputMask=0) accounts[2] must be read-only rootsPda')
  }
  const expectedWsolGuard = deriveVaultGuardPdaSync(0, WSOL_MINT, AUDREN_PROGRAM_ID).address
  if (fullExitIx.accounts[18]?.pubkey !== expectedWsolGuard || !fullExitIx.accounts[18].isWritable) {
    throw new Error('Public Transact accounts[18] must be writable VaultGuard PDA')
  }
  // Verify Track 1 TripSoundnessCanary (Tag 9) builder + Track 2 PQ self-memos
  const canaryIx = buildTripSoundnessCanaryInstruction({
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    proof192: new Uint8Array(192),
  })
  if (canaryIx.data[0] !== 9 || canaryIx.data.byteLength !== 198 || canaryIx.accounts.length !== 1) {
    throw new Error(`Invalid TripSoundnessCanary instruction shape (tag=${canaryIx.data[0]}, len=${canaryIx.data.byteLength}, accs=${canaryIx.accounts.length})`)
  }
  const selfMemo = encryptSelfNoteMemo(keys.nkBytes, new Uint8Array(32).fill(0x21), amount, base58Decode(WSOL_MINT))
  const selfOwner = deriveStealthOwner(keys.spendPk, selfMemo.tweak)
  const selfCm = computeNoteCommitment(selfOwner, deriveAssetId(base58Decode(WSOL_MINT)), amount, selfMemo.blinding)
  const decSelf = tryDecryptAndVerifyMemo(fvk, selfMemo.memo, frToBeBytes(selfCm))
  if (!decSelf || decSelf.amount !== amount) {
    throw new Error('Track 2 PQ self-memo round-trip verification failed')
  }
  const dynSelf = prepareDynamicSelfNoteMemo(keys.nkBytes, new Uint8Array(32).fill(0x31))
  const dynMaskPayload = new Uint8Array(72)
  dynMaskPayload.set(new TextEncoder().encode('AUD1DYN1'), 0)
  new DataView(dynMaskPayload.buffer).setBigUint64(8, amount, true)
  dynMaskPayload.set(base58Decode(WSOL_MINT), 16)
  for (let i = 0; i < 72; i++) dynMaskPayload[i] = dynMaskPayload[i]! ^ dynSelf.dynMask72[i]!
  const dynWire = new Uint8Array(106)
  dynWire.set(dynSelf.dynHead34, 0)
  dynWire.set(dynMaskPayload, 34)
  const dynOwner = deriveStealthOwner(keys.spendPk, dynSelf.tweak)
  const dynCm = computeNoteCommitment(dynOwner, deriveAssetId(base58Decode(WSOL_MINT)), amount, dynSelf.blinding)
  const decDyn = tryDecryptAndVerifyMemo(fvk, dynWire, frToBeBytes(dynCm))
  if (!decDyn || decDyn.amount !== amount) {
    throw new Error('Track 2 PQ dynamic self-memo round-trip verification failed')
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
    throw new Error('Calibrated CU limit helpers drifted from canonical v1.6.0 budgets')
  }

  const v0Wire = compileKitV0Transaction({
    feePayer: AUDREN.mainnetRelayer,
    recentBlockhash: '11111111111111111111111111111111',
    lastValidBlockHeight: 1n,
    instructions: [audrenInstructionToSolana(sampleIx)],
    computeUnitLimit: CU_LIMIT_TRANSACT_PRIVATE,
    lookupTables: getPool0LookupTable('mainnet'),
  })
  if (v0Wire.byteLength > 1232) {
    throw new Error(`Direct Self-Pay v0 Transact with Pool #0 ALT exceeded 1,232 B (${v0Wire.byteLength} B)`)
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

  // Verify /api/rpc/send accepts 23-byte OpenPage and rejects truncated 15-byte OpenPage
  const { buildOpenPageInstruction, OPEN_PAGE_KIND_MEMO } = await import('@audren-xyz/sdk')
  const openPage23 = buildOpenPageInstruction({
    payer: AUDREN.mainnetRelayer,
    pageKind: OPEN_PAGE_KIND_MEMO,
    poolId: 0,
    laneId: 0,
    pageSeq: 1n,
    maxPayerDeficit: 0n,
  })
  const tx23 = compileKitV0Transaction({
    feePayer: AUDREN.mainnetRelayer,
    recentBlockhash: '11111111111111111111111111111111',
    lastValidBlockHeight: 1n,
    instructions: [audrenInstructionToSolana(openPage23)],
    computeUnitLimit: 60_000,
  })
  const openPage15 = { ...openPage23, data: openPage23.data.slice(0, 15) }
  const tx15 = compileKitV0Transaction({
    feePayer: AUDREN.mainnetRelayer,
    recentBlockhash: '11111111111111111111111111111111',
    lastValidBlockHeight: 1n,
    instructions: [audrenInstructionToSolana(openPage15)],
    computeUnitLimit: 60_000,
  })
  const envWithDummyRpc = { ...dummyEnv, MAINNET_RPC_URL: 'https://rpc.example.invalid' }
  const res15 = await webWorker.fetch(
    new Request('https://audren.xyz/api/rpc/send', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'https://audren.xyz',
        'sec-fetch-site': 'same-origin',
      },
      body: JSON.stringify({ cluster: 'mainnet', transactionB64: Buffer.from(tx15).toString('base64') }),
    }),
    envWithDummyRpc,
  )
  if (res15.status !== 403) {
    throw new Error(`Expected 403 for legacy 15-byte OpenPage on /api/rpc/send, got ${res15.status}`)
  }
  const origFetch = globalThis.fetch
  try {
    globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
      const rpcBody = JSON.parse(String(init?.body ?? '{}')) as { method?: string }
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
        JSON.stringify({ jsonrpc: '2.0', id: 1, result: '5OpenPage23OkSig11111111111111111111111111' }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      )
    }) as typeof fetch
    const res23 = await webWorker.fetch(
      new Request('https://audren.xyz/api/rpc/send', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://audren.xyz',
          'sec-fetch-site': 'same-origin',
        },
        body: JSON.stringify({ cluster: 'mainnet', transactionB64: Buffer.from(tx23).toString('base64') }),
      }),
      envWithDummyRpc,
    )
    if (res23.status !== 200) {
      throw new Error(`Expected 200 for canonical 23-byte OpenPage on /api/rpc/send, got ${res23.status}`)
    }
  } finally {
    globalThis.fetch = origFetch
  }

  // Layer 1 signed-snapshot depositor screening on Tag 3 Deposit in /api/rpc/send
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
    laneId: 0,
    subPageSeq: 0n,
    rootPageSeq: 0n,
    memoPageSeq: 0n,
    depositor: blockedDepositor,
    nativeSol: true,
    amount,
    stealthOwner,
    blinding,
    memo,
  })
  const depWire = compileKitV0Transaction({
    feePayer: blockedDepositor,
    recentBlockhash: '11111111111111111111111111111111',
    lastValidBlockHeight: 1n,
    instructions: [audrenInstructionToSolana(depIx)],
    computeUnitLimit: CU_LIMIT_DEPOSIT,
    lookupTables: getPool0LookupTable('mainnet'),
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

  // Regression: Tag 5 Transact (ASSET_MODE_PUBLIC) must screen `accounts[17]` (`relayer_fee_acc`) when relayerFeeAmount > 0
  const cleanPayer = '3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV'
  const cleanRecipient = 'H2JcTKgrP5Hqj7v2hTuz5u6Tt1VB8yrznotT62hhp3vY'
  const feeAccScreenIx = buildTransactInstruction({
    payer: cleanPayer,
    poolId: 0,
    rootRingKind: ROOT_RING_SLOT,
    rootRingIdx: 0,
    outLaneId: 0,
    outSubSeq: 0n,
    outRootSeq: 0n,
    outMemoSeq: 0n,
    outNfSeq: 0n,
    outputMask: 0,
    assetMode: ASSET_MODE_PUBLIC,
    unwrapWsol: true,
    proof192: new Uint8Array(192).fill(1),
    nf0: new Uint8Array(32).fill(2),
    nf1: new Uint8Array(32),
    cm0: new Uint8Array(32),
    cm1: new Uint8Array(32),
    cm2: new Uint8Array(32),
    publicAmountOut: 1n,
    relayerFeeAmount: 100_000n,
    recipient: cleanRecipient,
    relayerFeeRecipient: blockedDepositor,
    memosBytes: new Uint8Array(0),
  })
  const feeAccWire = compileKitV0Transaction({
    feePayer: cleanPayer,
    recentBlockhash: '11111111111111111111111111111111',
    lastValidBlockHeight: 1n,
    instructions: [audrenInstructionToSolana(feeAccScreenIx)],
    computeUnitLimit: CU_LIMIT_TRANSACT_FULL_EXIT,
    lookupTables: getPool0LookupTable('mainnet'),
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
      `Expected opaque 403 POLICY_DENIED for blocked Tag 5 accounts[17] relayer_fee_acc, got ${blockedFeeAccRes.status}: ${await blockedFeeAccRes.text()}`,
    )
  }

  // Regression: Tag 6 ExecViaEscrow post-simulation screening catches mid-CPI SPL account initialization to a sanctioned owner
  const execRouterProg = 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4'
  const execRouterAcc = '6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P'
  const execIx = buildExecViaEscrowInstruction({
    payer: cleanPayer,
    poolId: 0,
    rootRingKind: ROOT_RING_SLOT,
    rootRingIdx: 0,
    outLaneId: 0,
    outSubSeq: 0n,
    outRootSeq: 0n,
    outMemoSeq: 0n,
    outNfSeq: 0n,
    escrowShard: 0,
    changeMask: 0,
    feeOnOutput: false,
    proof192: new Uint8Array(192).fill(1),
    nf0: new Uint8Array(32).fill(3),
    nf1: new Uint8Array(32),
    cm0: new Uint8Array(32),
    cm1: new Uint8Array(32),
    cm2: new Uint8Array(32),
    inLeg: { mint: WSOL_MINT },
    outLeg: { mint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v' },
    amountIn: 1_000_000n,
    relayerFeeAmount: 0n,
    minAmountOut: 100n,
    outStealthOwner: new Uint8Array(32).fill(4),
    outBlinding: new Uint8Array(32).fill(5),
    dynMemoHead: new Uint8Array(34).fill(6),
    dynMemoMask: new Uint8Array(72).fill(7),
    changeMemos: new Uint8Array(0),
    routerProg: execRouterProg,
    routerIxData: new Uint8Array([1, 2, 3]),
    routerAccounts: [{ pubkey: execRouterAcc, isSigner: false, isWritable: true }],
  })
  const execWire = compileKitV0Transaction({
    feePayer: cleanPayer,
    recentBlockhash: '11111111111111111111111111111111',
    lastValidBlockHeight: 1n,
    instructions: [audrenInstructionToSolana(execIx)],
    computeUnitLimit: CU_LIMIT_EXEC_VIA_ESCROW_BASE,
    lookupTables: getPool0LookupTable('mainnet'),
  })
  const fakePostSimSpl = new Uint8Array(165)
  fakePostSimSpl.set(base58Decode(WSOL_MINT), 0)
  fakePostSimSpl.set(base58Decode(blockedDepositor), 32) // owner = sanctioned address initialized mid-CPI
  fakePostSimSpl[108] = 1 // SPL Token AccountState::Initialized
  let postSimRpcSimulated = false
  globalThis.fetch = (async (_url: unknown, init?: RequestInit) => {
    const rpcReq = JSON.parse(String(init?.body ?? '{}')) as { method?: string }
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
        `Expected post-sim opaque 403 POLICY_DENIED for Tag 6 ExecViaEscrow CPI SPL owner, got ${blockedExecRes.status} (simulated=${postSimRpcSimulated}): ${await blockedExecRes.text()}`,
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
          routerResult: { toTokenAmount: '705500', dexRouterList: [{ dexProtocol: { dexName: 'Whirlpool', percent: '100' } }] },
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

  // Verify Web Vault IndexedDB AES-256-GCM nk-v2 KDF, domain separation, tamper checks,
  // and strict fail-closed rejection of deleted legacy v1 (`viewSk`) envelopes.
  {
    const storeV2 = new CompactWalletStore(0)
    const v2Json = storeV2.toJSON()
    const v2Raw = await encryptCompactStoreEnvelope(keys, 'mainnet', 0, v2Json)
    const v2Parsed = JSON.parse(v2Raw) as { kdf?: string; iv: string; ct: string }
    if (v2Parsed.kdf !== 'nk-v2') {
      throw new Error(`Expected compact store v2 kdf="nk-v2", got ${String(v2Parsed.kdf)}`)
    }

    // 1. Decrypts cleanly with nkBytes alone (even with viewSk omitted!)
    const decOk = await decryptCompactStoreEnvelope(
      { spendPkBytes: keys.spendPkBytes, nkBytes: keys.nkBytes },
      'mainnet',
      0,
      v2Raw,
    )
    if (decOk.plainJson !== v2Json) {
      throw new Error('v2 CompactWalletStore envelope round-trip failed')
    }

    // 2. Fails decryption when only viewSk is known (substituting viewSk for nkBytes)
    let viewSkFailed = false
    try {
      await decryptCompactStoreEnvelope(
        { spendPkBytes: keys.spendPkBytes, nkBytes: keys.viewSk },
        'mainnet',
        0,
        v2Raw,
      )
    } catch {
      viewSkFailed = true
    }
    if (!viewSkFailed) {
      throw new Error('v2 CompactWalletStore ciphertext MUST NOT decrypt with viewSk alone')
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
    if (v2MetaParsed.v !== 2 || v2MetaParsed.kdf !== 'nk-v2') {
      throw new Error(`Expected mint meta v2 envelope, got ${v2MetaRaw}`)
    }
    let crossDomainFailed = false
    try {
      await decryptMintMetaEnvelope(
        keys,
        'mainnet',
        0,
        JSON.stringify({ v: 2, kdf: 'nk-v2', iv: v2Parsed.iv, ct: v2Parsed.ct }),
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
            JSON.stringify({ kdf: 'nk-v2', iv: v2Parsed.iv, ct: tamperedCtBytes.toString('base64') }),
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
        label: 'unknown kdf version',
        run: () =>
          decryptCompactStoreEnvelope(
            keys,
            'mainnet',
            0,
            JSON.stringify({ kdf: 'nk-v99', iv: v2Parsed.iv, ct: v2Parsed.ct }),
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
            JSON.stringify({ kdf: 'nk-v2', iv: v2MetaParsed.iv, ct: v2MetaParsed.ct }),
          ),
      },
      {
        label: 'non-12-byte IV on CompactStore',
        run: () =>
          decryptCompactStoreEnvelope(
            keys,
            'mainnet',
            0,
            JSON.stringify({ kdf: 'nk-v2', iv: Buffer.alloc(16, 1).toString('base64'), ct: v2Parsed.ct }),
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
    // Round 1 audit: explicit non-zero birthdaySlot must NOT be clobbered when birthdaySlots[cluster] is 0n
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

    // 5. Legacy v1 (`viewSk`) envelopes are strictly rejected (zero-legacy nk-v2 only); direct v2 save/load works cleanly
    const enc = new TextEncoder()
    const v1Info = enc.encode('audren/v1/compact-store-key:mainnet:0')
    const v1Pre = new Uint8Array(keys.viewSk.byteLength + v1Info.byteLength)
    v1Pre.set(keys.viewSk, 0)
    v1Pre.set(v1Info, keys.viewSk.byteLength)
    const v1Digest = new Uint8Array(await crypto.subtle.digest('SHA-256', v1Pre))
    const v1AesKey = await crypto.subtle.importKey('raw', v1Digest, 'AES-GCM', false, ['encrypt'])
    const v1Aad = new Uint8Array(keys.spendPkBytes)
    const v1Iv1 = crypto.getRandomValues(new Uint8Array(12))
    const v1StoreCt = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: v1Iv1, additionalData: v1Aad },
        v1AesKey,
        enc.encode(v2Json),
      ),
    )
    const legacyStorePayload = JSON.stringify({
      iv: Buffer.from(v1Iv1).toString('base64'),
      ct: Buffer.from(v1StoreCt).toString('base64'),
    })
    const v1Iv2 = crypto.getRandomValues(new Uint8Array(12))
    const v1MetaCt = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: v1Iv2, additionalData: v1Aad },
        v1AesKey,
        enc.encode(JSON.stringify(sampleMeta)),
      ),
    )
    const legacyMetaPayload = JSON.stringify({
      v: 1,
      iv: Buffer.from(v1Iv2).toString('base64'),
      ct: Buffer.from(v1MetaCt).toString('base64'),
    })

    const memStorage = new Map<string, string>()
    const origWindow = (globalThis as { window?: unknown }).window
    ;(globalThis as { window?: unknown }).window = {
      localStorage: {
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
      const hashPre = enc.encode(`audren/v1/store-key:mainnet:0:local:${base58Encode(keys.spendPkBytes)}`)
      const hashHex = Buffer.from(await crypto.subtle.digest('SHA-256', hashPre)).toString('hex')
      const hashedKey = `audren_store_v2:mainnet:0:${hashHex}`
      const metaKey = `${hashedKey}:mints`

      memStorage.set(hashedKey, legacyStorePayload)
      memStorage.set(metaKey, legacyMetaPayload)

      const loadedLegacyStore = await loadEncryptedCompactStore(keys, 'mainnet', 0, 'local')
      if (loadedLegacyStore !== null) {
        throw new Error('Legacy v1 CompactWalletStore MUST be rejected (no v1 fallback)')
      }
      const loadedLegacyMeta = await loadEncryptedMintMeta(keys, 'mainnet', 0, 'local')
      if (Object.keys(loadedLegacyMeta).length !== 0) {
        throw new Error('Legacy v1 PersistedMintMeta MUST be rejected (no v1 fallback)')
      }

      // Direct v2 save -> load roundtrip works with nkBytes alone
      await saveEncryptedCompactStore({ spendPkBytes: keys.spendPkBytes, nkBytes: keys.nkBytes }, 'mainnet', 0, storeV2, 'local')
      await saveEncryptedMintMeta({ spendPkBytes: keys.spendPkBytes, nkBytes: keys.nkBytes }, 'mainnet', 0, sampleMeta, 'local')
      const reloadNoView = await loadEncryptedCompactStore({ spendPkBytes: keys.spendPkBytes, nkBytes: keys.nkBytes }, 'mainnet', 0, 'local')
      const reloadMetaNoView = await loadEncryptedMintMeta({ spendPkBytes: keys.spendPkBytes, nkBytes: keys.nkBytes }, 'mainnet', 0, 'local')
      if (!reloadNoView || reloadNoView.toJSON() !== v2Json || reloadMetaNoView.EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v?.decimals !== 6) {
        throw new Error('v2 save/load without viewSk failed')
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
        laneId: 0,
        subPageSeq: 0n,
        rootPageSeq: 0n,
        memoPageSeq: 0n,
        depositor: testFeePayer,
        nativeSol: true,
        amount,
        stealthOwner,
        blinding,
        memo,
      }),
    )
    const expectedWire = compileKitV0Transaction({
      feePayer: testFeePayer,
      recentBlockhash: '11111111111111111111111111111111',
      lastValidBlockHeight: 1n,
      instructions: [testDepIx],
      computeUnitLimit: CU_LIMIT_DEPOSIT,
      priorityMicroLamportsPerCu: 10_000n,
      lookupTables: getPool0LookupTable('mainnet'),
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
      lookupTables: getPool0LookupTable('mainnet'),
    })
    const phantomOk = verifySignedTransactionMessageIntegrity(
      expectedMsg,
      extractMsg(phantomAdjustedWire),
      testFeePayer,
    )
    if (!phantomOk.ok) {
      throw new Error(`Expected Phantom ComputeBudget+Lighthouse tx pass, got: ${phantomOk.reason}`)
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
      lookupTables: getPool0LookupTable('mainnet'),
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
      lookupTables: getPool0LookupTable('mainnet'),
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
      lookupTables: getPool0LookupTable('mainnet'),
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
          JSON.stringify({ jsonrpc: '2.0', id: 1, result: '5LighthouseOkSig111111111111111111111111111' }),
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

      // Regression: Deposit with unsupported flag bit (0x40) MUST be rejected by /api/rpc/send
      const badFlagDepData = new Uint8Array(testDepIx.data)
      badFlagDepData[6] = 0x40
      const badFlagWire = compileKitV0Transaction({
        feePayer: testFeePayer,
        recentBlockhash: '11111111111111111111111111111111',
        lastValidBlockHeight: 1n,
        instructions: [{ ...testDepIx, data: badFlagDepData }],
        computeUnitLimit: CU_LIMIT_DEPOSIT,
        lookupTables: getPool0LookupTable('mainnet'),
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
      if (badFlagRes.status !== 403 || !/Unsupported Deposit flags/i.test(badFlagText)) {
        throw new Error(`Expected 403 Unsupported Deposit flags for 0x40, got ${badFlagRes.status}: ${badFlagText}`)
      }

      // Regression: Deposit with mutually exclusive DEPOSIT_FLAG_SEPARATE_RENT_PAYER | DEPOSIT_FLAG_FEE_FROM_AMOUNT MUST be rejected
      const badComboDepData = new Uint8Array(testDepIx.data)
      badComboDepData[6] = DEPOSIT_FLAG_SEPARATE_RENT_PAYER | DEPOSIT_FLAG_FEE_FROM_AMOUNT
      const badComboWire = compileKitV0Transaction({
        feePayer: testFeePayer,
        recentBlockhash: '11111111111111111111111111111111',
        lastValidBlockHeight: 1n,
        instructions: [{ ...testDepIx, data: badComboDepData }],
        computeUnitLimit: CU_LIMIT_DEPOSIT,
        lookupTables: getPool0LookupTable('mainnet'),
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
      // High priority fee must NOT trigger external-CPI cap falsely, and screening MUST screen slot 14 as a non-hook signer.
      const rentPayerBytes = new Uint8Array(32).fill(0x9a)
      const sepRentDepData = new Uint8Array(testDepIx.data)
      sepRentDepData[6] = DEPOSIT_FLAG_SEPARATE_RENT_PAYER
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
        lookupTables: getPool0LookupTable('mainnet'),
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
          data: Uint8Array.from([3, 0, 0, 0, 0]),
        },
      ],
      computeUnitLimit: 300_000,
      lookupTables: getPool0LookupTable('mainnet'),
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
      lookupTables: getPool0LookupTable('mainnet'),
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

  console.log(
    `Audren v1.7.0 full crypto + GlobalRootHistory + Bech32m + Pool #0 ALT (${v0Wire.byteLength} B v0) + Worker CSRF/headers/OpenPage23/Layer1-Screening/Lighthouse/Kamino-DeFi/6-Aggregator-Router + VaultStorage-nkV2 + WASM prover audit PASSED (192 B Groth16 in ${ms} ms)`,
  )
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
