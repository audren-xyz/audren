import assert from 'node:assert/strict'
import { registerHooks } from 'node:module'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === 'cloudflare:workers') {
      return {
        shortCircuit: true,
        url: 'data:text/javascript,export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }',
      }
    }
    return nextResolve(specifier, context)
  },
})
import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  AUDREN_PROGRAM_ID,
  BUNDLES_PER_PAGE,
  CLASSIC_TOKEN_PROGRAM_ID,
  CU_LIMIT_EXEC_VIA_ESCROW_BASE,
  CU_LIMIT_OPEN_PAGE,
  CU_LIMIT_TRANSACT_FULL_EXIT,
  CU_LIMIT_TRANSACT_PRIVATE,
  CU_LIMIT_TRANSACT_WITHDRAW,
  CU_LIMIT_TRANSACT_WITHDRAW_HOOK,
  KEMS_PER_PAGE,
  MEMO_NOTES_PER_PAGE,
  NF_PER_PAGE,
  OPEN_PAGE_KIND_BUNDLE,
  OPEN_PAGE_KIND_KEM,
  OPEN_PAGE_KIND_MEMO,
  OPEN_PAGE_KIND_NULLIFIER,
  OPEN_PAGE_KIND_SIBLING,
  OPEN_PAGE_KIND_SUBROOT,
  OPEN_PAGE_WIRE_LEN,
  PROTOCOL_VERSION,
  ROOT_RING_EPOCH,
  ROOT_RING_SLOT,
  SIBLINGS_PER_PAGE,
  SUBROOTS_PER_PAGE,
  SYSTEM_PROGRAM_ID,
  TAG_DEPOSIT,
  TAG_EXEC_VIA_ESCROW,
  TAG_REGISTER_KEM_KEY,
  TAG_TRANSACT,
  TOKEN_2022_PROGRAM_ID,
  TREE_MAGIC,
  TREE_STATE_LEN,
  TR_OFF_DIGITS,
  TR_OFF_LIVE_PEAKS,
  TR_OFF_MAGIC,
  TR_OFF_NEXT_BUNDLE,
  TR_OFF_NEXT_KEM,
  TR_OFF_NEXT_MEMO,
  TR_OFF_NEXT_SIBLING,
  TR_OFF_NF_COUNT,
  TR_OFF_POOL_ID,
  TR_OFF_SUBROOT_COUNT,
  TR_OFF_VERSION,
  VK_ID_DEFAULT,
  WSOL_MINT,
  buildDepositInstruction,
  buildExecViaEscrowInstruction,
  buildRegisterKemKeyInstruction,
  buildTransactInstruction,
  computeNoteCommitment,
  computeTransactEffBlinding,
  deriveAssetId,
  deriveBundlePdaSync,
  deriveEscrowPdaSync,
  deriveKemPdaSync,
  deriveMemoPdaSync,
  deriveNfPagePdaSync,
  derivePoolPdaSync,
  deriveRentVaultPdaSync,
  deriveRootsPdaSync,
  deriveSiblingPdaSync,
  deriveSubrootPdaSync,
  deriveTreePdaSync,
  deriveVaultAuthPdaSync,
  encryptNoteMemo,
  encryptSelfNoteMemo,
  exportFullViewingKey,
  frFromBeBytesStrict,
  frToBeBytes,
  deriveKeysFromSeed,
  prepareDynamicSelfNoteMemo,
  toPubkeyBytes,
} from '@audren-xyz/sdk'
import { ed25519 } from '@noble/curves/ed25519.js'
import { getRelayerFvk, loadPolicyConfig, type Env } from '../src/env'
import { FirewallError, resolveShieldedCm2Fees, validateRelaySubmission } from '../src/policy/firewall'
import { computeNativeFeeQuote } from '../src/policy/pricing'
import {
  listProactiveLookaheadCandidates,
  parseExecEscrowMeta,
  parseMintSafetyInfo,
  parseTransactMeta,
  planBatchMissingOpenPageIxs,
  verifyShieldedCm2RelayerFee,
  type FetchedAccountMeta,
} from '../src/solana/audren'
import { base58Encode, deriveAta, toBase64, toHex } from '../src/solana/codec'
import type { LiveRentSchedule } from '../src/solana/rpc'

const {
  RELAY_VERSION,
  computeAudrenInstructionCuLimit,
  estimateV1TxWireLen,
} = await import('../src/index')
const { RelayGuard } = await import('../src/policy/guard-do')

const JUPITER_ROUTER = 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4'
const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'

function makeDummyKeypair(seedByte: number): { secret32: Uint8Array; pubkey: Uint8Array; b58: string } {
  const secret32 = new Uint8Array(32).fill(seedByte)
  const pubkey = ed25519.getPublicKey(secret32)
  return { secret32, pubkey, b58: base58Encode(pubkey) }
}

function makeNonZeroFr(byteVal: number): Uint8Array {
  const b = new Uint8Array(32)
  b[31] = byteVal
  return b
}

function makeTreeStateBytes(counts: {
  nextBundle?: bigint
  nextSibling?: bigint
  nextMemo?: bigint
  nextKem?: bigint
  nfCount?: bigint
}): Uint8Array {
  const buf = new Uint8Array(TREE_STATE_LEN)
  buf.set(new TextEncoder().encode(TREE_MAGIC), TR_OFF_MAGIC)
  buf[TR_OFF_VERSION] = 2
  const nb = counts.nextBundle ?? 0n
  const dv = new DataView(buf.buffer)
  dv.setUint32(TR_OFF_POOL_ID, 0, true)
  dv.setBigUint64(TR_OFF_NEXT_BUNDLE, nb, true)
  dv.setBigUint64(TR_OFF_NEXT_SIBLING, counts.nextSibling ?? 0n, true)
  dv.setBigUint64(TR_OFF_NEXT_MEMO, counts.nextMemo ?? 0n, true)
  dv.setBigUint64(TR_OFF_NEXT_KEM, counts.nextKem ?? 0n, true)
  dv.setBigUint64(TR_OFF_NF_COUNT, counts.nfCount ?? 0n, true)
  dv.setBigUint64(TR_OFF_SUBROOT_COUNT, nb >> 8n, true)
  for (let h = 0; h < 26; h++) {
    if (((nb >> BigInt(h)) & 1n) === 1n) {
      buf[TR_OFF_DIGITS + h] = 1
      buf[TR_OFF_LIVE_PEAKS + (2 * h) * 32 + 31] = 1
    }
  }
  return buf
}

test('Audren v2 version, protocol constants, and FVK X-Wing env parsing', () => {
  assert.equal(RELAY_VERSION, '2.0.0')
  assert.equal(PROTOCOL_VERSION, 2)

  const seed = new Uint8Array(32).fill(0x2a)
  const keys = deriveKeysFromSeed(seed)
  const fvk = exportFullViewingKey(keys)

  const env = {
    MAINNET_RELAYER_FVK_JSON: JSON.stringify({
      spendPkHex: toHex(fvk.spendPk),
      nkHex: toHex(fvk.nk),
      xwingSeedHex: toHex(fvk.xwingSeed),
    }),
  } as Env
  const parsed = getRelayerFvk(env, 'mainnet')
  assert.ok(parsed)
  assert.equal(parsed.shieldedAddress, keys.fullAddress)
  assert.ok(parsed.shieldedAddress.startsWith('audpq1'))

  // Malformed FVK fails closed to null
  assert.equal(getRelayerFvk({ MAINNET_RELAYER_FVK_JSON: '{"spendPkHex":"bad"}' } as Env, 'mainnet'), null)
})

test('Audren v2 Transact (0x14): 2-capsule X-Wing private transfer + cm2 fee verification + lifted CU limits', () => {
  const relayer = makeDummyKeypair(7)
  const relayerKeys = deriveKeysFromSeed(new Uint8Array(32).fill(0x11))
  const relayerFvk = exportFullViewingKey(relayerKeys)
  const bobKeys = deriveKeysFromSeed(new Uint8Array(32).fill(0x22))
  const aliceKeys = deriveKeysFromSeed(new Uint8Array(32).fill(0x33))
  const aliceFvk = exportFullViewingKey(aliceKeys)

  const wsolBytes = toPubkeyBytes(WSOL_MINT)
  const nf0 = makeNonZeroFr(0x55)
  const nf1 = makeNonZeroFr(0x66)

  // Output 0: Bob (X-Wing), Output 1: Alice self-change (PQ symmetric), Output 2: Relayer cm2 fee (X-Wing)
  const bobMemo = encryptNoteMemo(bobKeys.fullAddress, 500_000_000n, wsolBytes)
  const changeMemo = encryptSelfNoteMemo(aliceFvk, 495_000_000n, wsolBytes)
  const feeAmount = 5_000_000n
  const feeMemo = encryptNoteMemo(relayerKeys.fullAddress, feeAmount, wsolBytes)

  const nf0Fr = frFromBeBytesStrict(nf0)
  const cm0 = frToBeBytes(
    computeNoteCommitment(
      frFromBeBytesStrict(bobMemo.stealthOwner),
      deriveAssetId(wsolBytes),
      500_000_000n,
      computeTransactEffBlinding(nf0Fr, 0, frFromBeBytesStrict(bobMemo.blinding)),
    ),
  )
  const cm1 = frToBeBytes(
    computeNoteCommitment(
      frFromBeBytesStrict(changeMemo.stealthOwner),
      deriveAssetId(wsolBytes),
      495_000_000n,
      computeTransactEffBlinding(nf0Fr, 1, frFromBeBytesStrict(changeMemo.blinding)),
    ),
  )
  const cm2 = frToBeBytes(
    computeNoteCommitment(
      frFromBeBytesStrict(feeMemo.stealthOwner),
      deriveAssetId(wsolBytes),
      feeAmount,
      computeTransactEffBlinding(nf0Fr, 2, frFromBeBytesStrict(feeMemo.blinding)),
    ),
  )

  const ix = buildTransactInstruction({
    payer: relayer.b58,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    outputMask: 0b111,
    kemMask: 0b101, // 2 X-Wing capsules (Bob + Relayer cm2)
    rootRingKind: ROOT_RING_EPOCH,
    rootRingIdx: 0,
    proof192: new Uint8Array(192).fill(0x01),
    nf0,
    nf1,
    cm0,
    cm1,
    cm2,
    bInner: makeNonZeroFr(0x99),
    memos: [bobMemo.memoEntry, changeMemo.memoEntry, feeMemo.memoEntry],
    kemCts: [bobMemo.kemCt, feeMemo.kemCt],
    bundleSeq: 0n,
    siblingSeq: 0n,
    subrootSeq: 0n,
    memoSeq: 0n,
    nfPageSeq: 0n,
    kemSeq: 0n,
  })

  const verdict = validateRelaySubmission(
    {
      instructionDataB64: toBase64(ix.data),
      accounts: ix.accounts,
    },
    relayer.pubkey,
    new Set(),
    relayerFvk,
  )
  assert.equal(verdict.opKind, 'transfer')
  assert.equal(verdict.tag, TAG_TRANSACT)
  assert.equal(verdict.transactMeta?.kemCount, 2)
  assert.ok(verdict.shieldedCm2Fee)
  assert.equal(verdict.shieldedCm2Fee.mint, WSOL_MINT)
  assert.equal(verdict.shieldedCm2Fee.amount, feeAmount)

  // Verify deferred cm2 verification path as well
  const deferred = validateRelaySubmission(
    { instructionDataB64: toBase64(ix.data), accounts: ix.accounts },
    relayer.pubkey,
    new Set(),
    relayerFvk,
    { deferCm2Verification: true },
  )
  assert.equal(deferred.shieldedCm2Fee, null)
  resolveShieldedCm2Fees(deferred, relayerFvk)
  assert.equal(deferred.shieldedCm2Fee?.amount, feeAmount)

  // Verify wrong FVK rejects cm2 fee cleanly
  assert.equal(verifyShieldedCm2RelayerFee(aliceFvk, verdict.transactMeta!), null)

  // Verify lifted v2 CU budget
  const cu = computeAudrenInstructionCuLimit(verdict.audrenInstructions[0]!)
  assert.equal(cu.defaultCu, CU_LIMIT_TRANSACT_PRIVATE)
  assert.ok(cu.maxCapCu >= 800_000, `v2 private CU cap must be >= 800k, got ${cu.maxCapCu}`)

  // Verify fits comfortably inside 4,096 B Tx v1
  const est = estimateV1TxWireLen(relayer.pubkey, [
    {
      programId: toPubkeyBytes(AUDREN_PROGRAM_ID),
      accounts: verdict.decodedAccounts,
      data: verdict.ixData,
    },
  ])
  assert.ok(est.wireLen <= 4096, `2-capsule Transact exceeded 4,096 B: ${est.wireLen}`)
})

test('Audren v2 Transact (0x14) full exit WSOL unwrap & fail-closed legacy v1 / Deposit / RegisterKemKey rejection', () => {
  const relayer = makeDummyKeypair(8)
  const recipient = makeDummyKeypair(9)
  const vaultAuth = deriveVaultAuthPdaSync(0).addressBytes
  const wsolBytes = toPubkeyBytes(WSOL_MINT)
  const classicBytes = toPubkeyBytes(CLASSIC_TOKEN_PROGRAM_ID)
  const vaultWsolAta = base58Encode(deriveAta(vaultAuth, classicBytes, wsolBytes))

  const fullExit = buildTransactInstruction({
    payer: relayer.b58,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    outputMask: 0,
    kemMask: 0,
    rootRingKind: ROOT_RING_SLOT,
    rootRingIdx: 0,
    proof192: new Uint8Array(192).fill(0x02),
    nf0: makeNonZeroFr(0x12),
    nf1: new Uint8Array(32),
    cm0: new Uint8Array(32),
    cm1: new Uint8Array(32),
    cm2: new Uint8Array(32),
    bInner: new Uint8Array(32),
    publicAmountOut: 100_000_000n,
    relayerFeeAmount: 2_000_000n,
    memos: [],
    kemCts: [],
    bundleSeq: 0n,
    siblingSeq: 0n,
    subrootSeq: 0n,
    memoSeq: 0n,
    nfPageSeq: 0n,
    publicOutflow: {
      mint: WSOL_MINT,
      vaultAta: vaultWsolAta,
      tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
      recipient: recipient.b58,
      relayerFeeRecipient: relayer.b58,
      unwrapWsol: true,
    },
  })

  const verdict = validateRelaySubmission(
    { instructionDataB64: toBase64(fullExit.data), accounts: fullExit.accounts },
    relayer.pubkey,
    new Set(),
  )
  assert.equal(verdict.opKind, 'withdraw')
  assert.equal(verdict.nativeSolFeeToRelayer, 2_000_000n)
  assert.equal(verdict.nativeSolFeeRecipient, relayer.b58)
  const cu = computeAudrenInstructionCuLimit(verdict.audrenInstructions[0]!)
  assert.equal(cu.defaultCu, CU_LIMIT_TRANSACT_FULL_EXIT)

  // Reject Deposit (0x12)
  const aliceKeys = deriveKeysFromSeed(new Uint8Array(32).fill(0x44))
  const depMemo = encryptSelfNoteMemo(exportFullViewingKey(aliceKeys), 1_000_000n, wsolBytes)
  const depIx = buildDepositInstruction({
    depositor: relayer.b58,
    poolId: 0,
    mint: WSOL_MINT,
    sourceAccount: relayer.b58,
    vaultAta: vaultWsolAta,
    amount: 1_000_000n,
    userPre: makeNonZeroFr(0x05),
    memo106: depMemo.memoEntry,
    nativeSol: true,
    bundleSeq: 0n,
    subrootSeq: 0n,
    memoSeq: 0n,
  })
  assert.equal(depIx.data[0], TAG_DEPOSIT)
  assert.throws(
    () =>
      validateRelaySubmission(
        { instructionDataB64: toBase64(depIx.data), accounts: depIx.accounts },
        relayer.pubkey,
        new Set(),
      ),
    FirewallError,
  )

  // Reject RegisterKemKey (0x13)
  const regIx = buildRegisterKemKeyInstruction({ payer: relayer.b58, xwingPk: aliceKeys.xwingPk })
  assert.equal(regIx.data[0], TAG_REGISTER_KEM_KEY)
  assert.throws(
    () =>
      validateRelaySubmission(
        { instructionDataB64: toBase64(regIx.data), accounts: regIx.accounts },
        relayer.pubkey,
        new Set(),
      ),
    FirewallError,
  )

  // Reject legacy v1 Tag 5 (0x05)
  const legacyV1Data = new Uint8Array(412)
  legacyV1Data[0] = 0x05
  assert.throws(
    () =>
      validateRelaySubmission(
        { instructionDataB64: toBase64(legacyV1Data), accounts: fullExit.accounts },
        relayer.pubkey,
        new Set(),
      ),
    FirewallError,
  )
})

test('Audren v2 ExecViaEscrow (0x15) parsing, firewall & lifted CU budget', () => {
  const relayer = makeDummyKeypair(10)
  const aliceKeys = deriveKeysFromSeed(new Uint8Array(32).fill(0x55))
  const aliceFvk = exportFullViewingKey(aliceKeys)
  const vaultAuth = deriveVaultAuthPdaSync(0).addressBytes
  const escrow = deriveEscrowPdaSync(0, 3).addressBytes
  const wsolBytes = toPubkeyBytes(WSOL_MINT)
  const usdcBytes = toPubkeyBytes(USDC_MINT)
  const classicBytes = toPubkeyBytes(CLASSIC_TOKEN_PROGRAM_ID)

  const dyn = prepareDynamicSelfNoteMemo(aliceFvk)
  const relayerUsdcAta = base58Encode(deriveAta(relayer.pubkey, classicBytes, usdcBytes))
  const dummyPoolAcc = makeDummyKeypair(11).b58

  const ix = buildExecViaEscrowInstruction({
    payer: relayer.b58,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    escrowShard: 3,
    changeMask: 0,
    options: { feeOnOutput: true, refundLeftover: true },
    rootRingKind: ROOT_RING_EPOCH,
    rootRingIdx: 0,
    proof192: new Uint8Array(192).fill(0x03),
    nf0: makeNonZeroFr(0x31),
    nf1: makeNonZeroFr(0x32),
    cm0: new Uint8Array(32),
    cm1: new Uint8Array(32),
    execPre: makeNonZeroFr(0x33),
    outPre: makeNonZeroFr(0x34),
    rfdPre: makeNonZeroFr(0x35),
    amountIn: 500_000_000n,
    minAmountOut: 40_000_000n,
    relayerFeeAmount: 500_000n,
    outStealthOwner: dyn.stealthOwner,
    outBlinding: dyn.blinding,
    dynMemoHead: dyn.dynMemoHead,
    dynMask72: dyn.dynMask72,
    routerProgram: JUPITER_ROUTER,
    routerIxData: new Uint8Array([1, 2, 3, 4]),
    routerAccounts: [{ pubkey: dummyPoolAcc, isSigner: false, isWritable: true }],
    changeMemos: [],
    mintIn: WSOL_MINT,
    vaultInAta: base58Encode(deriveAta(vaultAuth, classicBytes, wsolBytes)),
    escrowInSlot: base58Encode(deriveAta(escrow, classicBytes, wsolBytes)),
    tokenProgIn: CLASSIC_TOKEN_PROGRAM_ID,
    mintOut: USDC_MINT,
    vaultOutAta: base58Encode(deriveAta(vaultAuth, classicBytes, usdcBytes)),
    escrowOutSlot: base58Encode(deriveAta(escrow, classicBytes, usdcBytes)),
    tokenProgOut: CLASSIC_TOKEN_PROGRAM_ID,
    feeOutAta: relayerUsdcAta,
    bundleSeq: 0n,
    siblingSeq: 0n,
    subrootSeq: 0n,
    memoSeq: 0n,
    nfPageSeq: 0n,
  })

  const verdict = validateRelaySubmission(
    { instructionDataB64: toBase64(ix.data), accounts: ix.accounts },
    relayer.pubkey,
    new Set(),
  )
  assert.equal(verdict.opKind, 'exec_escrow')
  assert.equal(verdict.tag, TAG_EXEC_VIA_ESCROW)
  assert.equal(verdict.execMeta?.feeOnOutput, true)
  assert.equal(verdict.execMeta?.refundLeftover, true)
  assert.equal(verdict.watchedRelayerFeeAta, relayerUsdcAta)
  assert.equal(verdict.watchedRelayerFeeMint, USDC_MINT)

  const cu = computeAudrenInstructionCuLimit(verdict.audrenInstructions[0]!)
  assert.ok(cu.minFloorCu >= CU_LIMIT_EXEC_VIA_ESCROW_BASE)
  assert.equal(cu.maxCapCu, 1_400_000)
})

test('Audren v2 OpenPage (0x11) planning across all 6 page kinds & kemCount pricing', () => {
  const relayer = makeDummyKeypair(12)
  const treePda = deriveTreePdaSync(0).address
  const fetched = new Map<string, FetchedAccountMeta | null>()
  fetched.set(treePda, {
    owner: AUDREN_PROGRAM_ID,
    bytes: makeTreeStateBytes({
      nextBundle: BigInt(BUNDLES_PER_PAGE - 2),
      nextSibling: BigInt(SIBLINGS_PER_PAGE - 1),
      nextMemo: BigInt(MEMO_NOTES_PER_PAGE - 2),
      nextKem: BigInt(KEMS_PER_PAGE - 1),
      nfCount: BigInt(NF_PER_PAGE - 1),
    }),
  })
  // Mark primary page 0 accounts initialized
  for (const pda of [
    deriveBundlePdaSync(0, 0n).address,
    deriveSiblingPdaSync(0, 0n).address,
    deriveSubrootPdaSync(0, 0n).address,
    deriveMemoPdaSync(0, 0n).address,
    deriveKemPdaSync(0, 0n).address,
    deriveNfPagePdaSync(0, 0n).address,
  ]) {
    fetched.set(pda, { owner: AUDREN_PROGRAM_ID, bytes: new Uint8Array(64) })
  }

  const plan = planBatchMissingOpenPageIxs({
    payerB58: relayer.b58,
    entries: [
      {
        poolId: 0,
        outLaneId: 0,
        outputCount: 3,
        kemCount: 2,
        nullifierCount: 2,
        pages: {
          bundlePage: deriveBundlePdaSync(0, 0n).address,
          siblingPage: deriveSiblingPdaSync(0, 0n).address,
          subrootPage: deriveSubrootPdaSync(0, 0n).address,
          memoPage: deriveMemoPdaSync(0, 0n).address,
          kemPage: deriveKemPdaSync(0, 0n).address,
          nfPage: deriveNfPagePdaSync(0, 0n).address,
          nextBundle: deriveBundlePdaSync(0, 1n).address,
          nextSibling: deriveSiblingPdaSync(0, 1n).address,
          nextMemo: deriveMemoPdaSync(0, 1n).address,
          nextKem: deriveKemPdaSync(0, 1n).address,
          nextNf: deriveNfPagePdaSync(0, 1n).address,
        },
      },
    ],
    fetchedAccounts: fetched,
    maxPayerDeficit: 100_000_000n,
  })
  assert.equal(plan.ok, true)
  if (plan.ok) {
    assert.equal(plan.openPageIxs.length, 5)
    for (const openIx of plan.openPageIxs) {
      assert.equal(openIx.data.length, OPEN_PAGE_WIRE_LEN)
    }
    const kinds = new Set(plan.openPageIxs.map((ix) => ix.data[1]!))
    assert.ok(kinds.has(OPEN_PAGE_KIND_BUNDLE))
    assert.ok(kinds.has(OPEN_PAGE_KIND_SIBLING))
    assert.ok(kinds.has(OPEN_PAGE_KIND_MEMO))
    assert.ok(kinds.has(OPEN_PAGE_KIND_KEM))
    assert.ok(kinds.has(OPEN_PAGE_KIND_NULLIFIER))
  }

  const lookahead = listProactiveLookaheadCandidates({
    entries: [{ poolId: 0, outLaneId: 0, outputCount: 3, kemCount: 2, nullifierCount: 2 }],
    fetchedAccounts: fetched,
    alreadyScheduledPdas: new Set(),
  })
  assert.ok(lookahead.some((c) => c.pageKind === OPEN_PAGE_KIND_BUNDLE && c.pageSeq === 1n))
  assert.ok(lookahead.some((c) => c.pageKind === OPEN_PAGE_KIND_KEM && c.pageSeq === 1n))

  // Verify pricing includes kemRentPerCapsuleLamports
  const cfg = loadPolicyConfig({} as Env)
  const rent: LiveRentSchedule = {
    nullifierRentLamports: 650_240n,
    nfPageRentPerNfLamports: 82_906n,
    noteRentPerLeafLamports: 1_000_000n,
    kemRentPerCapsuleLamports: 5_800_000n,
    ataRentLamports: 1_488_440n,
    baseTxFeeLamports: 5_000n,
    swapBaselineLamports: 3_500_000n,
    fetchedAt: Date.now(),
  }
  const q0 = computeNativeFeeQuote({
    cluster: 'mainnet',
    op: 'transfer',
    cfg,
    rentSchedule: rent,
    feeMint: WSOL_MINT,
    feeTokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
    feeDecimals: 9,
    kemCount: 0,
    feeRecipient: null,
    feeShieldedAddress: 'audpq1dummy',
    feeRecipientExists: true,
    solPriceUsd: 150,
    feeTokenPriceUsd: 150,
  })
  const q2 = computeNativeFeeQuote({
    cluster: 'mainnet',
    op: 'transfer',
    cfg,
    rentSchedule: rent,
    feeMint: WSOL_MINT,
    feeTokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
    feeDecimals: 9,
    kemCount: 2,
    feeRecipient: null,
    feeShieldedAddress: 'audpq1dummy',
    feeRecipientExists: true,
    solPriceUsd: 150,
    feeTokenPriceUsd: 150,
  })
  assert.ok(BigInt(q2.relayerFee) > BigInt(q0.relayerFee))

  // Verify mint safety inspection
  assert.equal(parseMintSafetyInfo(WSOL_MINT, CLASSIC_TOKEN_PROGRAM_ID, null).safeForSelfPay, true)
  assert.equal(parseMintSafetyInfo(USDC_MINT, TOKEN_2022_PROGRAM_ID, new Uint8Array(10)).safeForSelfPay, false)
  assert.ok(CU_LIMIT_TRANSACT_WITHDRAW >= 700_000 && CU_LIMIT_TRANSACT_WITHDRAW_HOOK >= 800_000 && CU_LIMIT_OPEN_PAGE === 35_000)
  // Silence unused import lint checks if any
  assert.ok(parseTransactMeta && parseExecEscrowMeta && derivePoolPdaSync && deriveRootsPdaSync && deriveRentVaultPdaSync && SYSTEM_PROGRAM_ID)
})

test('Audren v2 Firewall regressions: unwrapWsol recipient == payer, protected setupAtas, relayer in router_accounts, disallowed preInstructions, and duplicate batch nullifiers', () => {
  const relayer = makeDummyKeypair(21)
  const vaultAuth = deriveVaultAuthPdaSync(0).addressBytes
  const escrow = deriveEscrowPdaSync(0, 1).addressBytes
  const wsolBytes = toPubkeyBytes(WSOL_MINT)
  const usdcBytes = toPubkeyBytes(USDC_MINT)
  const classicBytes = toPubkeyBytes(CLASSIC_TOKEN_PROGRAM_ID)
  const vaultWsolAta = base58Encode(deriveAta(vaultAuth, classicBytes, wsolBytes))
  const aliceKeys = deriveKeysFromSeed(new Uint8Array(32).fill(0x61))
  const aliceFvk = exportFullViewingKey(aliceKeys)

  // 1. unwrapWsol recipient == relayer fee payer MUST be rejected
  const selfRecipientUnwrap = buildTransactInstruction({
    payer: relayer.b58,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    outputMask: 0,
    kemMask: 0,
    rootRingKind: ROOT_RING_EPOCH,
    rootRingIdx: 0,
    proof192: new Uint8Array(192).fill(0x04),
    nf0: makeNonZeroFr(0x71),
    nf1: new Uint8Array(32),
    cm0: new Uint8Array(32),
    cm1: new Uint8Array(32),
    cm2: new Uint8Array(32),
    bInner: new Uint8Array(32),
    publicAmountOut: 10_000_000n,
    relayerFeeAmount: 1_000_000n,
    memos: [],
    kemCts: [],
    bundleSeq: 0n,
    siblingSeq: 0n,
    subrootSeq: 0n,
    memoSeq: 0n,
    nfPageSeq: 0n,
    publicOutflow: {
      mint: WSOL_MINT,
      vaultAta: vaultWsolAta,
      tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
      recipient: relayer.b58,
      relayerFeeRecipient: relayer.b58,
      unwrapWsol: true,
    },
  })
  assert.throws(
    () =>
      validateRelaySubmission(
        { instructionDataB64: toBase64(selfRecipientUnwrap.data), accounts: selfRecipientUnwrap.accounts },
        relayer.pubkey,
        new Set(),
      ),
    FirewallError,
  )

  // 2. Relayer pubkey inside ExecViaEscrow router_accounts MUST be rejected
  const dyn = prepareDynamicSelfNoteMemo(aliceFvk)
  const badRouterExec = buildExecViaEscrowInstruction({
    payer: relayer.b58,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    escrowShard: 1,
    changeMask: 0,
    rootRingKind: ROOT_RING_EPOCH,
    rootRingIdx: 0,
    proof192: new Uint8Array(192).fill(0x05),
    nf0: makeNonZeroFr(0x72),
    nf1: new Uint8Array(32),
    cm0: new Uint8Array(32),
    cm1: new Uint8Array(32),
    execPre: makeNonZeroFr(0x73),
    outPre: makeNonZeroFr(0x74),
    rfdPre: new Uint8Array(32),
    amountIn: 100_000_000n,
    minAmountOut: 10_000_000n,
    relayerFeeAmount: 0n,
    outStealthOwner: dyn.stealthOwner,
    outBlinding: dyn.blinding,
    dynMemoHead: dyn.dynMemoHead,
    dynMask72: dyn.dynMask72,
    routerProgram: JUPITER_ROUTER,
    routerIxData: new Uint8Array([1, 2, 3]),
    routerAccounts: [{ pubkey: relayer.b58, isSigner: false, isWritable: true }],
    changeMemos: [],
    mintIn: WSOL_MINT,
    vaultInAta: vaultWsolAta,
    escrowInSlot: base58Encode(deriveAta(escrow, classicBytes, wsolBytes)),
    tokenProgIn: CLASSIC_TOKEN_PROGRAM_ID,
    mintOut: USDC_MINT,
    vaultOutAta: base58Encode(deriveAta(vaultAuth, classicBytes, usdcBytes)),
    escrowOutSlot: base58Encode(deriveAta(escrow, classicBytes, usdcBytes)),
    tokenProgOut: CLASSIC_TOKEN_PROGRAM_ID,
    bundleSeq: 0n,
    siblingSeq: 0n,
    subrootSeq: 0n,
    memoSeq: 0n,
    nfPageSeq: 0n,
  })
  assert.throws(
    () =>
      validateRelaySubmission(
        { instructionDataB64: toBase64(badRouterExec.data), accounts: badRouterExec.accounts },
        relayer.pubkey,
        new Set(),
      ),
    FirewallError,
  )

  // 3. Disallowed preInstruction & unrelated setupAta rejected on ExecViaEscrow
  const goodRouterExec = buildExecViaEscrowInstruction({
    payer: relayer.b58,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    escrowShard: 1,
    changeMask: 0,
    rootRingKind: ROOT_RING_EPOCH,
    rootRingIdx: 0,
    proof192: new Uint8Array(192).fill(0x06),
    nf0: makeNonZeroFr(0x75),
    nf1: new Uint8Array(32),
    cm0: new Uint8Array(32),
    cm1: new Uint8Array(32),
    execPre: makeNonZeroFr(0x76),
    outPre: makeNonZeroFr(0x77),
    rfdPre: new Uint8Array(32),
    amountIn: 100_000_000n,
    minAmountOut: 10_000_000n,
    relayerFeeAmount: 0n,
    outStealthOwner: dyn.stealthOwner,
    outBlinding: dyn.blinding,
    dynMemoHead: dyn.dynMemoHead,
    dynMask72: dyn.dynMask72,
    routerProgram: JUPITER_ROUTER,
    routerIxData: new Uint8Array([1, 2, 3]),
    routerAccounts: [{ pubkey: makeDummyKeypair(22).b58, isSigner: false, isWritable: false }],
    changeMemos: [],
    mintIn: WSOL_MINT,
    vaultInAta: vaultWsolAta,
    escrowInSlot: base58Encode(deriveAta(escrow, classicBytes, wsolBytes)),
    tokenProgIn: CLASSIC_TOKEN_PROGRAM_ID,
    mintOut: USDC_MINT,
    vaultOutAta: base58Encode(deriveAta(vaultAuth, classicBytes, usdcBytes)),
    escrowOutSlot: base58Encode(deriveAta(escrow, classicBytes, usdcBytes)),
    tokenProgOut: CLASSIC_TOKEN_PROGRAM_ID,
    bundleSeq: 0n,
    siblingSeq: 0n,
    subrootSeq: 0n,
    memoSeq: 0n,
    nfPageSeq: 0n,
  })
  assert.throws(
    () =>
      validateRelaySubmission(
        {
          instructionDataB64: toBase64(goodRouterExec.data),
          accounts: goodRouterExec.accounts,
          preInstructions: [{ programId: makeDummyKeypair(23).b58, accounts: [], data: toBase64(new Uint8Array([1, 2])) }],
        },
        relayer.pubkey,
        new Set(),
      ),
    FirewallError,
  )
  assert.throws(
    () =>
      validateRelaySubmission(
        {
          instructionDataB64: toBase64(goodRouterExec.data),
          accounts: goodRouterExec.accounts,
          setupAtas: [{ owner: makeDummyKeypair(24).b58, mint: WSOL_MINT, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID }],
        },
        relayer.pubkey,
        new Set(),
      ),
    FirewallError,
  )

  // 4. Duplicate nullifier across 2-instruction private batch rejected
  const dupBatchIx = buildTransactInstruction({
    payer: relayer.b58,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    outputMask: 0b01,
    kemMask: 0,
    rootRingKind: ROOT_RING_EPOCH,
    rootRingIdx: 0,
    proof192: new Uint8Array(192).fill(0x07),
    nf0: makeNonZeroFr(0x78),
    nf1: new Uint8Array(32),
    cm0: makeNonZeroFr(0x79),
    cm1: new Uint8Array(32),
    cm2: new Uint8Array(32),
    bInner: makeNonZeroFr(0x7a),
    memos: [encryptSelfNoteMemo(aliceFvk, 1_000_000n, wsolBytes).memoEntry],
    kemCts: [],
    bundleSeq: 0n,
    siblingSeq: 0n,
    subrootSeq: 0n,
    memoSeq: 0n,
    nfPageSeq: 0n,
  })
  assert.throws(
    () =>
      validateRelaySubmission(
        {
          instructions: [
            { instructionDataB64: toBase64(dupBatchIx.data), accounts: dupBatchIx.accounts },
            { instructionDataB64: toBase64(dupBatchIx.data), accounts: dupBatchIx.accounts },
          ],
        },
        relayer.pubkey,
        new Set(),
      ),
    FirewallError,
  )
})

test('RelayGuard keeps unsettled pending_broadcasts sponsored budget held past pending_reservations pruning', async () => {
  const db = new DatabaseSync(':memory:')
  const sql = {
    exec(query: string, ...bindings: unknown[]) {
      const trimmed = query.trim().toUpperCase()
      if (trimmed.startsWith('SELECT') || trimmed.startsWith('PRAGMA')) {
        const rows = db.prepare(query).all(...(bindings as never[])) as Array<Record<string, unknown>>
        return { toArray: () => rows, one: () => rows[0] ?? {} }
      }
      if (bindings.length === 0) {
        db.exec(query)
        return { toArray: () => [], one: () => ({}) }
      }
      db.prepare(query).run(...(bindings as never[]))
      return { toArray: () => [], one: () => ({}) }
    },
  }
  const fakeCtx = {
    storage: { sql, setAlarm: async () => {} },
    blockConcurrencyWhile: async (fn: () => Promise<void>) => {
      await fn()
    },
  }
  const guard = new RelayGuard(fakeCtx as never, {} as never)
  await new Promise((r) => setTimeout(r, 10))
  const limits = {
    maxDailySponsoredLamports: 100_000,
    maxDailyRevertBurnLamports: 50_000,
    ipMaxSponsoredPerHour: 10,
    ipMaxSponsoredPerDay: 20,
    ipCooldownSec: 0,
    selfPayPerIpPer10m: 20,
  }
  const b1 = await guard.begin({ clientIp: '198.51.100.1', cluster: 'mainnet', nullifiers: ['nf-do-1'], limits })
  assert.equal(b1.allowed, true)
  const a1 = await guard.authorizeSpend({
    ipHash: b1.ipHash!,
    cluster: 'mainnet',
    opKind: 'transfer',
    nullifiers: ['nf-do-1'],
    lockOwner: b1.lockOwner,
    sponsoredLamports: 80_000,
    selfPaying: false,
    maxRevertBurnLamports: 10_000,
    limits,
  })
  assert.equal(a1.allowed, true)
  await guard.recordPendingBroadcast({
    signature: 'sig-do-1',
    cluster: 'mainnet',
    payerPubkey: 'payer-1',
    opKind: 'transfer',
    ipHash: b1.ipHash,
    reservationId: a1.reservationId,
    selfPaying: false,
    sponsoredLamports: 80_000,
    burnedFeeLamports: 10_000,
    lastValidBlockHeight: 1000,
    nullifiers: ['nf-do-1'],
    lockOwner: b1.lockOwner,
  })

  // Force pending_reservations expiry while pending_broadcasts remains unsettled
  db.exec('DELETE FROM pending_reservations')
  const b2 = await guard.begin({ clientIp: '198.51.100.2', cluster: 'mainnet', nullifiers: ['nf-do-2'], limits })
  assert.equal(b2.allowed, true)
  const a2 = await guard.authorizeSpend({
    ipHash: b2.ipHash!,
    cluster: 'mainnet',
    opKind: 'transfer',
    nullifiers: ['nf-do-2'],
    lockOwner: b2.lockOwner,
    sponsoredLamports: 30_000,
    selfPaying: false,
    maxRevertBurnLamports: 5_000,
    limits,
  })
  assert.equal(a2.allowed, false)
  assert.equal(a2.code, 'DAILY_SPONSOR_BUDGET_REACHED')

  // Once settled as expired, budget is freed cleanly
  assert.equal(await guard.settlePendingBroadcast({ signature: 'sig-do-1', outcome: 'expired' }), true)
  const b3 = await guard.begin({ clientIp: '198.51.100.3', cluster: 'mainnet', nullifiers: ['nf-do-3'], limits })
  assert.equal(b3.allowed, true)
  const a3 = await guard.authorizeSpend({
    ipHash: b3.ipHash!,
    cluster: 'mainnet',
    opKind: 'transfer',
    nullifiers: ['nf-do-3'],
    lockOwner: b3.lockOwner,
    sponsoredLamports: 90_000,
    selfPaying: false,
    maxRevertBurnLamports: 5_000,
    limits,
  })
  assert.equal(a3.allowed, true)
})

test('Round 4 Relay security: unsigned refill simulation, PRICE_CACHE scoping, ALT bounds, CORS/413/configErrors & WAL nullifier retention', async () => {
  const { clearPriceCache, fetchMintPricesUsd } = await import('../src/policy/pricing')
  const { runAutoRefill } = await import('../src/cron/refill')
  const { MAX_ALT_RESOLVE_COUNT, resolveLookupTables } = await import('../src/solana/rpc')
  const workerDefault = (await import('../src/index')).default

  // 1. PRICE_CACHE scopes by feed URL & API key and returns {} immediately when feed disabled
  clearPriceCache()
  const origFetch = globalThis.fetch
  let feedCalls = 0
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    feedCalls += 1
    const urlStr = String(input)
    const usdPrice = urlStr.includes('feed-a') ? 1 : 2
    return new Response(JSON.stringify({ data: { [USDC_MINT]: { usdPrice } } }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })
  }) as typeof fetch
  try {
    const p1 = await fetchMintPricesUsd({ JUPITER_API_URL: 'https://feed-a.example' } as Env, [USDC_MINT])
    const p2 = await fetchMintPricesUsd({ JUPITER_API_URL: 'https://feed-b.example' } as Env, [USDC_MINT])
    const pDisabled = await fetchMintPricesUsd({} as Env, [USDC_MINT])
    assert.equal(p1[USDC_MINT], 1)
    assert.equal(p2[USDC_MINT], 2, 'Different price feed URL must NOT reuse cached quote')
    assert.equal(pDisabled[USDC_MINT], undefined, 'Disabled feed must return empty prices, never stale cache')
    assert.equal(feedCalls, 2)
  } finally {
    globalThis.fetch = origFetch
    clearPriceCache()
  }

  // 2. resolveLookupTables caps at MAX_ALT_RESOLVE_COUNT, ignores wrong-owner & oversized accounts, and decodes valid ALTs
  {
    const { ADDRESS_LOOKUP_TABLE_PROGRAM_ID_STR, ALT_HEADER_LEN, ALT_MAX_DATA_LEN } = await import(
      '../src/solana/rpc'
    )
    const addrs = Array.from({ length: MAX_ALT_RESOLVE_COUNT + 3 }, (_, i) => makeDummyKeypair(i + 10).b58)
    let seenBatchLen = 0
    globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      const req = JSON.parse(String(init?.body ?? '{}')) as { params: [string[], { dataSlice?: { length: number } }] }
      seenBatchLen = req.params[0].length
      assert.equal(req.params[1]?.dataSlice?.length, ALT_MAX_DATA_LEN + 1)
      const validAlt = new Uint8Array(ALT_HEADER_LEN + 32)
      validAlt.set(makeDummyKeypair(99).pubkey, ALT_HEADER_LEN)
      const oversizedAlt = new Uint8Array(ALT_MAX_DATA_LEN + 1)
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          result: {
            value: req.params[0].map((_, idx) => {
              if (idx === 0) {
                return { owner: ADDRESS_LOOKUP_TABLE_PROGRAM_ID_STR, lamports: 1, data: [toBase64(validAlt), 'base64'] }
              }
              if (idx === 1) {
                return { owner: SYSTEM_PROGRAM_ID, lamports: 1, data: [toBase64(validAlt), 'base64'] }
              }
              if (idx === 2) {
                return { owner: ADDRESS_LOOKUP_TABLE_PROGRAM_ID_STR, lamports: 1, data: [toBase64(oversizedAlt), 'base64'] }
              }
              return null
            }),
          },
        }),
        { status: 200 },
      )
    }) as typeof fetch
    try {
      const resolved = await resolveLookupTables('https://rpc.example', addrs)
      assert.equal(seenBatchLen, MAX_ALT_RESOLVE_COUNT, 'Must cap resolved ALTs at MAX_ALT_RESOLVE_COUNT')
      assert.deepEqual(Object.keys(resolved), [addrs[0]])
      assert.deepEqual(resolved[addrs[0]!], [makeDummyKeypair(99).b58])
    } finally {
      globalThis.fetch = origFetch
    }
  }

  // 3. Worker enforces fail-closed configErrors (503 POLICY_ERROR), CORS allowlist, and 413 body cap
  const badCfgRes = await workerDefault.fetch(
    new Request('https://relay.test/v1/aggregators', {
      method: 'GET',
      headers: { origin: 'https://audren.xyz' },
    }),
    { ALLOWED_PRE_IX_RULES_JSON: '{invalid-json', CORS_ORIGINS: 'https://audren.xyz' } as unknown as Env,
  )
  assert.equal(badCfgRes.status, 503)
  assert.equal(((await badCfgRes.json()) as { code: string }).code, 'POLICY_ERROR')
  assert.equal(badCfgRes.headers.get('access-control-allow-origin'), 'https://audren.xyz')

  const badCorsRes = await workerDefault.fetch(
    new Request('https://relay.test/health', {
      method: 'GET',
      headers: { origin: 'https://evil.example' },
    }),
    { CORS_ORIGINS: 'https://audren.xyz' } as unknown as Env,
  )
  assert.equal(badCorsRes.headers.get('access-control-allow-origin'), null)

  const hugeBody = 'x'.repeat(40 * 1024)
  const tooBigRes = await workerDefault.fetch(
    new Request('https://relay.test/v1/relay/submit', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: hugeBody,
    }),
    {} as unknown as Env,
  )
  assert.equal(tooBigRes.status, 413)

  // 4. Auto-refill WSOL unwrap MUST simulate unsigned (all-zero 64 B signature) and NEVER sign on rejection
  const relayer = makeDummyKeypair(42)
  const wsolMintBytes = toPubkeyBytes(WSOL_MINT)
  const wsolAtaB58 = base58Encode(deriveAta(relayer.pubkey, toPubkeyBytes(CLASSIC_TOKEN_PROGRAM_ID), wsolMintBytes))
  const wsolRaw = new Uint8Array(165)
  wsolRaw.set(wsolMintBytes, 0)
  wsolRaw.set(relayer.pubkey, 32)
  new DataView(wsolRaw.buffer).setBigUint64(64, 15_000_000n, true) // 0.015 WSOL
  const simSigs: Uint8Array[] = []
  let sendCount = 0
  globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    const req = JSON.parse(String(init?.body ?? '{}')) as { method: string; params: unknown[] }
    if (req.method === 'getBalance') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { value: 5_000_000 } }), { status: 200 })
    }
    if (req.method === 'getTokenAccountsByOwner') {
      const prog = (req.params[1] as { programId: string }).programId
      const vals =
        prog === CLASSIC_TOKEN_PROGRAM_ID
          ? [
              {
                pubkey: wsolAtaB58,
                account: {
                  owner: CLASSIC_TOKEN_PROGRAM_ID,
                  lamports: 17_039_280,
                  data: [toBase64(wsolRaw), 'base64'],
                },
              },
            ]
          : []
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { value: vals } }), { status: 200 })
    }
    if (req.method === 'getGenesisHash') {
      return new Response(
        JSON.stringify({ jsonrpc: '2.0', id: 1, result: '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d' }),
        { status: 200 },
      )
    }
    if (req.method === 'getLatestBlockhash') {
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          result: { value: { blockhash: '11111111111111111111111111111111', lastValidBlockHeight: 100 } },
        }),
        { status: 200 },
      )
    }
    if (req.method === 'getMultipleAccounts') {
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          result: {
            context: { slot: 100 },
            value: [{ lamports: 5_000_000, owner: SYSTEM_PROGRAM_ID, data: ['', 'base64'] }],
          },
        }),
        { status: 200 },
      )
    }
    if (req.method === 'simulateTransaction') {
      const wire = Uint8Array.from(Buffer.from(String(req.params[0]), 'base64'))
      // SIMD-0385 Transaction v1 (0x81) appends the 64-byte signature trailer at the end of wireBytes.
      assert.equal(wire[0], 0x81)
      const sigBytes = wire.subarray(wire.length - 64)
      simSigs.push(sigBytes)
      // Return NO net SOL gain (post <= pre) so refill MUST abort without signing or broadcasting!
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          result: {
            context: { slot: 100 },
            value: {
              err: null,
              logs: [],
              accounts: [{ lamports: 4_995_000, owner: SYSTEM_PROGRAM_ID, data: ['', 'base64'] }],
            },
          },
        }),
        { status: 200 },
      )
    }
    if (req.method === 'sendTransaction') {
      sendCount += 1
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: 'sig' }), { status: 200 })
    }
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: null }), { status: 200 })
  }) as typeof fetch
  try {
    const env = {
      MAINNET_RPC_URL: 'https://rpc.example',
      MAINNET_RELAYER_SECRET_B64: toBase64(relayer.secret32),
      REFILL_MIN_SOL: '0.1',
    } as unknown as Env
    const report = await runAutoRefill(env, loadPolicyConfig(env))
    assert.equal(simSigs.length, 1, 'Expected exactly 1 unwrap simulation')
    assert.ok(simSigs[0]!.every((b) => b === 0), 'Refill simulation MUST transmit unsigned (all-zero) signature')
    assert.equal(sendCount, 0, 'Rejected refill simulation MUST NOT broadcast')
    assert.equal(report.action, 'no_fees_to_swap')
  } finally {
    globalThis.fetch = origFetch
  }

  // 5. RelayGuard retains inflight_nullifiers while pending_broadcasts is unsettled, scopes listPendingBroadcasts by cluster,
  //    and debits confirmed revert burns + UTC rollover accounting consistently.
  const db = new DatabaseSync(':memory:')
  const sql = {
    exec(query: string, ...bindings: unknown[]) {
      const trimmed = query.trim().toUpperCase()
      if (trimmed.startsWith('SELECT') || trimmed.startsWith('PRAGMA')) {
        const rows = db.prepare(query).all(...(bindings as never[])) as Array<Record<string, unknown>>
        return { toArray: () => rows, one: () => rows[0] ?? {} }
      }
      if (bindings.length === 0) {
        db.exec(query)
        return { toArray: () => [], one: () => ({}) }
      }
      db.prepare(query).run(...(bindings as never[]))
      return { toArray: () => [], one: () => ({}) }
    },
  }
  const fakeCtx = {
    storage: { sql, setAlarm: async () => {} },
    blockConcurrencyWhile: async (fn: () => Promise<void>) => {
      await fn()
    },
  }
  const guard = new RelayGuard(fakeCtx as never, {} as never)
  await new Promise((r) => setTimeout(r, 10))

  const b1 = await guard.begin({ clientIp: '198.51.100.9', cluster: 'mainnet', nullifiers: ['nf-keep-1'] })
  assert.equal(b1.allowed, true)
  await guard.recordPendingBroadcast({
    signature: 'sig-keep-1',
    cluster: 'mainnet',
    payerPubkey: 'payer-m',
    opKind: 'transfer',
    selfPaying: false,
    sponsoredLamports: 15_000,
    burnedFeeLamports: 10_000,
    lastValidBlockHeight: 5000,
    nullifiers: ['nf-keep-1'],
    lockOwner: b1.lockOwner,
  })
  // Backdate inflight_nullifiers.expires_at past 90s while pending_broadcasts still exists!
  db.prepare('UPDATE inflight_nullifiers SET expires_at = ? WHERE nullifier = ?').run(1, 'nf-keep-1')
  // Trigger prune via begin(): nf-keep-1 MUST stay locked because sig-keep-1 is still unsettled!
  const dup = await guard.begin({ clientIp: '198.51.100.10', cluster: 'mainnet', nullifiers: ['nf-keep-1'] })
  assert.equal(dup.allowed, false, 'Unsettled pending_broadcast MUST keep inflight_nullifiers locked past 90s')
  assert.equal(dup.code, 'DUPLICATE_NULLIFIER')
  // Cluster-scoped pending list returns only requested cluster
  assert.equal((await guard.listPendingBroadcasts('mainnet')).length, 1)
  assert.equal((await guard.listPendingBroadcasts('devnet')).length, 0)
  // Settling with past accounting day (e.g. UTC midnight rollover) debits that exact day in daily_revert_burns
  db.prepare('UPDATE pending_broadcasts SET day = ? WHERE signature = ?').run('2026-12-08', 'sig-keep-1')
  assert.equal(await guard.settlePendingBroadcast({ signature: 'sig-keep-1', outcome: 'failed' }), true)
  const burnRow = db
    .prepare("SELECT burned_lamports, revert_count FROM daily_revert_burns WHERE day = '2026-12-08' AND cluster = 'mainnet'")
    .get() as { burned_lamports: number; revert_count: number } | undefined
  assert.equal(burnRow?.burned_lamports, 10_000)
  assert.equal(burnRow?.revert_count, 1)

  // 6. Round 5 hardening: unresolved pending_broadcasts survive past 8 days in prune(),
  //    verifyRpcGenesisHash fails closed on wrong cluster, and refill preserves pendingSignatures on ambiguous broadcast.
  const b2 = await guard.begin({ clientIp: '198.51.100.11', cluster: 'mainnet', nullifiers: ['nf-keep-8d'] })
  assert.equal(b2.allowed, true)
  await guard.recordPendingBroadcast({
    signature: 'sig-keep-8d',
    cluster: 'mainnet',
    payerPubkey: 'payer-m',
    opKind: 'transfer',
    selfPaying: false,
    sponsoredLamports: 15_000,
    burnedFeeLamports: 10_000,
    lastValidBlockHeight: 9999,
    nullifiers: ['nf-keep-8d'],
    lockOwner: b2.lockOwner,
  })
  // Backdate created_at by 10 days: unresolved pending_broadcasts MUST NOT be deleted purely by age!
  db.prepare('UPDATE pending_broadcasts SET created_at = ? WHERE signature = ?').run(
    Date.now() - 10 * 86_400_000,
    'sig-keep-8d',
  )
  await guard.begin({ clientIp: '198.51.100.12', cluster: 'mainnet', nullifiers: ['nf-trigger-prune'] })
  assert.equal(
    (await guard.listPendingBroadcasts('mainnet')).some((p) => p.signature === 'sig-keep-8d'),
    true,
    'Unsettled pending_broadcasts MUST survive age-based prune until reconciliation settles them',
  )

  const {
    verifyRpcGenesisHash,
    clearGenesisHashCacheForTests,
    RpcClusterMismatchError,
    DEVNET_GENESIS_HASH,
    MAINNET_GENESIS_HASH,
  } = await import('../src/solana/rpc.ts')
  clearGenesisHashCacheForTests()
  const origFetch2 = globalThis.fetch
  try {
    globalThis.fetch = (async () =>
      new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: DEVNET_GENESIS_HASH }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })) as typeof fetch
    await assert.rejects(
      () => verifyRpcGenesisHash('https://wrong-cluster.example', 'mainnet'),
      (err: unknown) => err instanceof RpcClusterMismatchError,
      'verifyRpcGenesisHash MUST reject devnet genesis on mainnet cluster',
    )
    globalThis.fetch = (async () =>
      new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: MAINNET_GENESIS_HASH }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })) as typeof fetch
    await verifyRpcGenesisHash('https://good-mainnet.example', 'mainnet')
  } finally {
    globalThis.fetch = origFetch2
    clearGenesisHashCacheForTests()
  }

  // Ambiguous WSOL unwrap sendTransaction error in runAutoRefill MUST preserve pendingSignatures and action='sent_unconfirmed'
  const origFetch3 = globalThis.fetch
  clearGenesisHashCacheForTests()
  try {
    const unwrapRelayer = makeDummyKeypair(55)
    const unwrapPub = unwrapRelayer.pubkey
    const unwrapPubB58 = base58Encode(unwrapPub)
    const unwrapSecret = unwrapRelayer.secret32
    const unwrapWsolAta = base58Encode(deriveAta(unwrapPub, toPubkeyBytes(CLASSIC_TOKEN_PROGRAM_ID), toPubkeyBytes(WSOL_MINT)))
    const wsolRaw = new Uint8Array(165)
    wsolRaw.set(toPubkeyBytes(WSOL_MINT), 0)
    wsolRaw.set(unwrapPub, 32)
    new DataView(wsolRaw.buffer).setBigUint64(64, 25_000_000n, true)
    wsolRaw[108] = 1
    globalThis.fetch = (async (_u: RequestInfo | URL, init?: RequestInit) => {
      const req = JSON.parse(String(init?.body ?? '{}')) as { method: string; params: unknown[] }
      if (req.method === 'getGenesisHash') {
        return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: MAINNET_GENESIS_HASH }), { status: 200 })
      }
      if (req.method === 'getBalance') {
        return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { value: 5_000_000 } }), { status: 200 })
      }
      if (req.method === 'getTokenAccountsByOwner') {
        const progId = (req.params[1] as { programId: string }).programId
        const vals =
          progId === CLASSIC_TOKEN_PROGRAM_ID
            ? [
                {
                  pubkey: unwrapWsolAta,
                  account: { owner: CLASSIC_TOKEN_PROGRAM_ID, lamports: 27_039_280, data: [toBase64(wsolRaw), 'base64'] },
                },
              ]
            : []
        return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { value: vals } }), { status: 200 })
      }
      if (req.method === 'getLatestBlockhash') {
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            result: { value: { blockhash: '11111111111111111111111111111111', lastValidBlockHeight: 100 } },
          }),
          { status: 200 },
        )
      }
      if (req.method === 'getMultipleAccounts') {
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            result: {
              context: { slot: 800 },
              value: [{ lamports: 5_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }],
            },
          }),
          { status: 200 },
        )
      }
      if (req.method === 'simulateTransaction') {
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            result: {
              context: { slot: 800 },
              value: { err: null, accounts: [{ lamports: 29_990_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }] },
            },
          }),
          { status: 200 },
        )
      }
      if (req.method === 'sendTransaction') {
        return new Response('upstream timeout', { status: 504 })
      }
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: null }), { status: 200 })
    }) as typeof fetch
    const report = await runAutoRefill(
      { MAINNET_RPC_URL: 'https://rpc.ambiguous-refill.test', MAINNET_RELAYER_SECRET_B64: toBase64(unwrapSecret) } as never,
      loadPolicyConfig({} as never),
    )
    assert.equal(report.relayerPubkey, unwrapPubB58)
    assert.equal(report.action, 'sent_unconfirmed', 'Ambiguous refill send MUST report action=sent_unconfirmed')
    assert.equal(report.hadUnconfirmedBroadcast, true)
    assert.equal(report.pendingSignatures?.length, 1, 'Ambiguous refill send MUST preserve deterministic signature')

    // Post-unwrap getBalance failure after ambiguous broadcast MUST still return sent_unconfirmed + pendingSignatures
    let balCalls = 0
    const prevFetch = globalThis.fetch
    globalThis.fetch = (async (u: RequestInfo | URL, init?: RequestInit) => {
      const req = JSON.parse(String(init?.body ?? '{}')) as { method: string }
      if (req.method === 'getBalance') {
        balCalls += 1
        if (balCalls === 2) return new Response('rpc timeout', { status: 503 })
      }
      return prevFetch(u, init)
    }) as typeof fetch
    const reportBalFail = await runAutoRefill(
      { MAINNET_RPC_URL: 'https://rpc.ambiguous-refill.test', MAINNET_RELAYER_SECRET_B64: toBase64(unwrapSecret) } as never,
      loadPolicyConfig({} as never),
    )
    assert.equal(reportBalFail.action, 'sent_unconfirmed')
    assert.equal(reportBalFail.hadUnconfirmedBroadcast, true)
    assert.equal(reportBalFail.pendingSignatures?.length, 1)
  } finally {
    globalThis.fetch = origFetch3
    clearGenesisHashCacheForTests()
  }

  // 7. Round 6 E2E: mistyped cluster returns 400 INVALID_CLUSTER, and scheduled reconciliation transitions processed -> confirmed
  const relayWorker = (await import('../src/index.ts')).default
  const { RELAY_GUARD_ENV_MOCK } = (() => {
    const stubEnv = {
      RELAY_GUARD: {
        idFromName: () => 'guard-id',
        get: () => guard,
      },
      MAINNET_RPC_URL: 'https://rpc.reconcile-e2e.test',
    } as never
    return { RELAY_GUARD_ENV_MOCK: stubEnv }
  })()
  const badClusterRes = await relayWorker.fetch(
    new Request('https://relay.example/v1/info?cluster=testnet', {
      headers: { 'cf-connecting-ip': '198.51.100.77' },
    }),
    RELAY_GUARD_ENV_MOCK,
  )
  assert.equal(badClusterRes.status, 400)
  const badClusterJson = (await badClusterRes.json()) as { code?: string }
  assert.equal(badClusterJson.code, 'INVALID_CLUSTER')

  const origFetch4 = globalThis.fetch
  clearGenesisHashCacheForTests()
  try {
    let statusStep = 0
    globalThis.fetch = (async (_u: RequestInfo | URL, init?: RequestInit) => {
      const req = JSON.parse(String(init?.body ?? '{}')) as { method: string; params?: unknown[] }
      if (req.method === 'getGenesisHash') {
        return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: MAINNET_GENESIS_HASH }), { status: 200 })
      }
      if (req.method === 'getSignatureStatuses') {
        const sigs = (req.params?.[0] as string[]) ?? []
        statusStep += 1
        const vals = sigs.map(() =>
          statusStep === 1
            ? { err: null, confirmationStatus: 'processed' }
            : { err: null, confirmationStatus: 'confirmed' },
        )
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 1, result: { context: { slot: 20_500 }, value: vals } }),
          { status: 200 },
        )
      }
      if (req.method === 'getEpochInfo') {
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 1, result: { epoch: 800, absoluteSlot: 20_500, blockHeight: 500 } }),
          { status: 200 },
        )
      }
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: null }), { status: 200 })
    }) as typeof fetch
    // First scheduled tick sees 'processed' -> row remains pending
    const pending1: Promise<unknown>[] = []
    await relayWorker.scheduled({ cron: '*/2 * * * *' } as never, RELAY_GUARD_ENV_MOCK, {
      waitUntil: (p: Promise<unknown>) => {
        pending1.push(p)
      },
    } as never)
    await Promise.all(pending1)
    assert.equal(
      (await guard.listPendingBroadcasts('mainnet')).some((p) => p.signature === 'sig-keep-8d'),
      true,
      'processed status MUST keep pending_broadcast row unsettled',
    )
    // Second scheduled tick sees 'confirmed' -> row settles & clears from pending_broadcasts
    const pending2: Promise<unknown>[] = []
    await relayWorker.scheduled({ cron: '*/2 * * * *' } as never, RELAY_GUARD_ENV_MOCK, {
      waitUntil: (p: Promise<unknown>) => {
        pending2.push(p)
      },
    } as never)
    await Promise.all(pending2)
    assert.equal(
      (await guard.listPendingBroadcasts('mainnet')).some((p) => p.signature === 'sig-keep-8d'),
      false,
      'confirmed status MUST settle and clear pending_broadcast row',
    )
  } finally {
    globalThis.fetch = origFetch4
    clearGenesisHashCacheForTests()
  }
})
