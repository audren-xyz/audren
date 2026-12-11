'use client'

import { Suspense, useCallback, useEffect, useRef, useState } from 'react'
import Link from 'next/link'
import { useSearchParams } from 'next/navigation'
import {
  AlertCircle,
  ArrowLeft,
  ArrowUpRight,
  Check,
  Copy,
  Cpu,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Lock,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Wallet,
} from 'lucide-react'
import { SiteHeader } from '@/components/SiteHeader'
import { SiteFooter } from '@/components/SiteFooter'
import { LiveWalletVault } from '@/components/LiveWalletVault'
import { Mode3HoldingsPanel } from '@/components/Mode3HoldingsPanel'
import {
  decodeCheckedRpcAccountsChunk,
  extractRpcProxyError,
  validateCheckedRpcAccountsAndOwners,
} from '@/lib/max-fee-solver'
import {
  ASSET_MODE_PRIVATE,
  AUDREN_PROGRAM_ID,
  BALANCE_PROOF_HTTP_HEADER,
  BN_OFF_BUNDLES,
  BUNDLES_PER_PAGE,
  BUNDLE_KIND_DEPOSIT,
  BUNDLE_MAGIC,
  BUNDLE_PAGE_LEN,
  MEMO_CT_LEN,
  MEMO_INDEX_NONE,
  MEMO_MAGIC,
  MEMO_PAGE_LEN,
  MM_OFF_CIPHERTEXTS,
  MM_OFF_EPHEMERAL_PKS,
  MM_OFF_METAS,
  MM_OFF_VIEW_TAGS,
  PAUSE_HARD_FREEZE,
  PG_OFF_COUNT,
  PG_OFF_MAGIC,
  PG_OFF_PAGE_SEQ,
  PG_OFF_POOL_ID,
  PG_OFF_VERSION,
  PROTOCOL_VERSION,
  ROOTS_MAGIC,
  ROOT_HISTORY_LEN,
  RT_OFF_EPOCH_COUNT,
  RT_OFF_EPOCH_CURSOR,
  RT_OFF_EPOCH_INTERVAL,
  RT_OFF_EPOCH_RING,
  RT_OFF_LATEST_SHA256_ROOT,
  RT_OFF_LATEST_SLOT,
  RT_OFF_MAGIC,
  RT_OFF_POOL_ID,
  RT_OFF_SLOT_COUNT,
  RT_OFF_SLOT_CURSOR,
  RT_OFF_SLOT_RING,
  RT_OFF_STABLE_EPOCH_ID,
  RT_OFF_STABLE_SLOT,
  RT_OFF_VERSION,
  RT_OFF_VK_ID,
  TREE_MAGIC,
  TREE_STATE_LEN,
  TR_OFF_DIGITS,
  TR_OFF_LIVE_PEAKS,
  TR_OFF_MAGIC,
  TR_OFF_NEXT_BUNDLE,
  TR_OFF_NEXT_MEMO,
  TR_OFF_POOL_ID,
  TR_OFF_STABLE_BUNDLE_INDEX,
  TR_OFF_STABLE_DIGITS,
  TR_OFF_STABLE_PEAKS,
  TR_OFF_VERSION,
  VK_ID_DEFAULT,
  WSOL_MINT,
  AudrenBalanceProofError,
  CompactWalletStore,
  RedundantForest,
  assembleThresholdBalanceProof,
  base58Decode,
  buildThresholdBalanceWitnesses,
  buildTransactInstruction,
  bytes32ToFrMasked,
  computeAGlobalCompressed,
  computeDepositBundle,
  computeDepositUserPre,
  computePageRollovers,
  computeTransactCtxHash,
  decodeBundlePage,
  decodeGlobalRootHistory,
  decodeTreeStateWithOptionalStable,
  deriveAssetId,
  deriveBalanceProofRpcAccounts,
  deriveBundlePdaSync,
  deriveKeysFromSeed,
  deriveNullifierPdaSync,
  encodeBalanceProofHeader,
  encodeMemoMeta,
  encodePaymentId,
  encryptNoteMemo,
  encryptSelfNoteMemo,
  exportFullViewingKey,
  exportSelectiveDisclosureProof,
  formatPaymentId,
  frFromBeBytesStrict,
  frToBeBytes,
  fromBase64,
  fromHex,
  recommendedTransactCuLimit,
  syncCompactWalletStore,
  toBase64,
  toHex,
  verifyBalanceProofOnChainState,
  verifySelectiveDisclosureAgainstOnchainBundle,
  verifyThresholdBalanceProofCrypto,
  type AccountBatchFetcher,
  type AudrenKeys,
  type GlobalRootHistory,
  type OwnedNote,
  type ThresholdBalanceProof,
} from '@/lib/audren-crypto'
import {
  dummyInputWitness,
  dummyOutputWitness,
  proveJoinsplitInBrowser,
  warmBrowserWasmProver,
} from '@/lib/audren-prover'
import { AUDREN, shortHash, solscanAddress, solscanTx } from '@/lib/protocol'

type DemoMode = 'wallet' | 'sandbox' | 'verify'

interface DevnetPoolSnapshot {
  error?: string
  initialized?: boolean
  paused?: boolean | number
  vkId?: number
  rootsPda?: string
  treePda?: string
  relayerAvailable?: boolean
  relayerAddress?: string | null
  faucetLamports?: string | number | null
  tree?: {
    nextBundleIndex: string
    nextSiblingIndex: string
    nextMemoIndex: string
    nextKemIndex: string
    nfCount: string
    subrootCount: string
    stableBundleIndex: string
    stableEpochId: string
  } | null
  rootHistory?: {
    slotCursor: number
    epochCursor: number
    slotCount: number
    epochCount: number
    latestSlot: string
    stableSlot: string
    epochInterval: string
    latestAGlobalHex: string
    stableAGlobalHex: string
    latestSha256RootHex: string
    stableSha256RootHex: string
  } | null
  currentSlot?: string
}

interface SandboxNote {
  isLiveDevnet: boolean
  bundleIndex: bigint
  amountLamports: bigint
  assetId: bigint
  memo: Uint8Array
  paymentId: Uint8Array
  store: CompactWalletStore
  treeRaw: Uint8Array
  rootHistory: GlobalRootHistory
  ownedNote: OwnedNote
  aGlobalHex: string
  devnetSig?: string
}

const ASCII_ENC = new TextEncoder()

function buildOfflineSingleNoteState(
  keys: AudrenKeys,
  amount: bigint,
  paymentId?: Uint8Array,
): {
  store: CompactWalletStore
  treeRaw: Uint8Array
  rootHistory: GlobalRootHistory
  ownedNote: OwnedNote
  memo: Uint8Array
  aGlobalHex: string
} {
  const fvk = exportFullViewingKey(keys)
  const assetId = deriveAssetId(WSOL_MINT_BYTES)
  const enc = encryptSelfNoteMemo(fvk, amount, WSOL_MINT_BYTES, paymentId)
  const stealth = frFromBeBytesStrict(enc.stealthOwner)
  const blind = frFromBeBytesStrict(enc.blinding)
  const leaf = computeDepositBundle(computeDepositUserPre(stealth, blind), assetId, amount, 0n)
  const forest = new RedundantForest()
  forest.append(leaf)

  const bundlePage = new Uint8Array(BUNDLE_PAGE_LEN)
  bundlePage.set(ASCII_ENC.encode(BUNDLE_MAGIC), PG_OFF_MAGIC)
  bundlePage[PG_OFF_VERSION] = PROTOCOL_VERSION
  const bdv = new DataView(bundlePage.buffer)
  bdv.setUint16(PG_OFF_COUNT, 1, true)
  bdv.setUint32(PG_OFF_POOL_ID, 0, true)
  bdv.setBigUint64(PG_OFF_PAGE_SEQ, 0n, true)
  bundlePage.set(frToBeBytes(leaf), BN_OFF_BUNDLES)

  const memoPage = new Uint8Array(MEMO_PAGE_LEN)
  memoPage.set(ASCII_ENC.encode(MEMO_MAGIC), PG_OFF_MAGIC)
  memoPage[PG_OFF_VERSION] = PROTOCOL_VERSION
  const mdv = new DataView(memoPage.buffer)
  mdv.setUint16(PG_OFF_COUNT, 1, true)
  mdv.setUint32(PG_OFF_POOL_ID, 0, true)
  mdv.setBigUint64(PG_OFF_PAGE_SEQ, 0n, true)
  memoPage.set(enc.memoEntry.subarray(0, 2), MM_OFF_VIEW_TAGS)
  memoPage.set(enc.memoEntry.subarray(2, 34), MM_OFF_EPHEMERAL_PKS)
  memoPage.set(enc.memoEntry.subarray(34, 34 + MEMO_CT_LEN), MM_OFF_CIPHERTEXTS)
  memoPage.set(
    encodeMemoMeta({
      bundleIndex: 0,
      siblingIndex: MEMO_INDEX_NONE,
      kemIndex: MEMO_INDEX_NONE,
      bundleKind: BUNDLE_KIND_DEPOSIT,
      slotInBundle: 0,
      flags: 0,
      reserved: 0,
    }),
    MM_OFF_METAS,
  )

  const aGlobal = computeAGlobalCompressed(forest.peaks)
  const shaRoot = new Uint8Array(32).fill(0x42)

  const treeRaw = new Uint8Array(TREE_STATE_LEN)
  treeRaw.set(ASCII_ENC.encode(TREE_MAGIC), TR_OFF_MAGIC)
  treeRaw[TR_OFF_VERSION] = PROTOCOL_VERSION
  const tdv = new DataView(treeRaw.buffer)
  tdv.setUint32(TR_OFF_POOL_ID, 0, true)
  tdv.setBigUint64(TR_OFF_NEXT_BUNDLE, 1n, true)
  tdv.setBigUint64(TR_OFF_NEXT_MEMO, 1n, true)
  tdv.setBigUint64(TR_OFF_STABLE_BUNDLE_INDEX, 1n, true)
  treeRaw.set(forest.digits, TR_OFF_DIGITS)
  treeRaw.set(forest.digits, TR_OFF_STABLE_DIGITS)
  for (let i = 0; i < forest.peaks.length; i++) {
    const pkBytes = frToBeBytes(forest.peaks[i]!)
    treeRaw.set(pkBytes, TR_OFF_LIVE_PEAKS + i * 32)
    treeRaw.set(pkBytes, TR_OFF_STABLE_PEAKS + i * 32)
  }

  const rootsRaw = new Uint8Array(ROOT_HISTORY_LEN)
  rootsRaw.set(ASCII_ENC.encode(ROOTS_MAGIC), RT_OFF_MAGIC)
  rootsRaw[RT_OFF_VERSION] = PROTOCOL_VERSION
  rootsRaw[RT_OFF_VK_ID] = VK_ID_DEFAULT
  const rdv = new DataView(rootsRaw.buffer)
  rdv.setUint32(RT_OFF_POOL_ID, 0, true)
  rdv.setUint16(RT_OFF_SLOT_CURSOR, 0, true)
  rdv.setUint16(RT_OFF_EPOCH_CURSOR, 0, true)
  rdv.setUint16(RT_OFF_SLOT_COUNT, 1, true)
  rdv.setUint16(RT_OFF_EPOCH_COUNT, 1, true)
  rdv.setBigUint64(RT_OFF_LATEST_SLOT, 100n, true)
  rdv.setBigUint64(RT_OFF_STABLE_EPOCH_ID, 1n, true)
  rdv.setBigUint64(RT_OFF_STABLE_SLOT, 64n, true)
  rdv.setBigUint64(RT_OFF_EPOCH_INTERVAL, 64n, true)
  rootsRaw.set(shaRoot, RT_OFF_LATEST_SHA256_ROOT)
  rootsRaw.set(aGlobal, RT_OFF_SLOT_RING)
  rdv.setBigUint64(RT_OFF_SLOT_RING + 48, 100n, true)
  rootsRaw.set(aGlobal, RT_OFF_EPOCH_RING)
  rootsRaw.set(shaRoot, RT_OFF_EPOCH_RING + 48)
  rdv.setBigUint64(RT_OFF_EPOCH_RING + 80, 64n, true)
  rdv.setBigUint64(RT_OFF_EPOCH_RING + 88, 0n, true)

  const rootHistory = decodeGlobalRootHistory(rootsRaw)
  const store = new CompactWalletStore(0)
  store.ingestBundlePages([{ pageSeq: 0n, data: bundlePage }])
  store.ingestMemoPages({
    fvk,
    bundlePages: [{ pageSeq: 0n, data: bundlePage }],
    siblingPages: [],
    memoPages: [{ pageSeq: 0n, data: memoPage }],
    kemPages: [],
  })
  store.authenticateNotesWithFvk(fvk, treeRaw, rootHistory)
  const ownedNote = store.unspentNotes()[0]
  if (!ownedNote) {
    throw new Error('Failed to build local offline Audren sandbox note')
  }
  return {
    store,
    treeRaw,
    rootHistory,
    ownedNote,
    memo: enc.memoEntry,
    aGlobalHex: toHex(aGlobal),
  }
}

interface SandboxProofArtifact {
  elapsedMs: number
  proofHex: string
  proofBytes: number
  nf0Hex: string
  cm0Hex: string
  recipientAmountLamports: bigint
  changeAmountLamports: bigint
  transactDevnetSig?: string
  wireBytes?: number
}

interface SandboxMode3Artifact {
  proof: ThresholdBalanceProof
  header: string
  elapsedMs: number
  challengeHex: string
  thresholdLamports: bigint
  isLiveDevnet: boolean
}

const PRESET_AMOUNTS = [
  { label: '0.001 SOL', lamports: 1_000_000n },
  { label: '0.002 SOL', lamports: 2_000_000n },
  { label: '0.005 SOL', lamports: 5_000_000n },
] as const

const WSOL_MINT_BYTES = base58Decode(WSOL_MINT)

function randomFr(): bigint {
  return bytes32ToFrMasked(crypto.getRandomValues(new Uint8Array(32)))
}

function createDevnetBatchFetcher(
  commitment: 'confirmed' | 'finalized' = 'confirmed',
): AccountBatchFetcher {
  return async (addresses: readonly string[]) => {
    const out: (Uint8Array | null)[] = new Array(addresses.length).fill(null)
    for (let off = 0; off < addresses.length; off += 100) {
      const chunk = addresses.slice(off, off + 100)
      const res = await fetch('/api/rpc/accounts', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ cluster: 'devnet', addresses: chunk, commitment }),
      })
      const json = (await res.json().catch(() => ({}))) as unknown
      const checkedChunk = validateCheckedRpcAccountsAndOwners(res.ok, json, chunk.length)
      if (!checkedChunk) {
        throw new Error(extractRpcProxyError(json) ?? `Devnet RPC batch fetch failed (HTTP ${res.status})`)
      }
      const decodedChunk = decodeCheckedRpcAccountsChunk(
        checkedChunk.accounts,
        chunk.length,
        fromBase64,
        'Devnet RPC batch fetch',
      )
      for (let i = 0; i < chunk.length; i++) {
        out[off + i] = decodedChunk[i]!
      }
    }
    return out
  }
}

function DemoUrlSync({
  onSync,
}: {
  onSync: (params: {
    mode: string | null
    cluster: string | null
    sample: string | null
  }) => void
}) {
  const searchParams = useSearchParams()
  const urlMode = searchParams.get('mode')
  const urlCluster = searchParams.get('cluster')
  const urlSample = searchParams.get('sample')

  useEffect(() => {
    onSync({ mode: urlMode, cluster: urlCluster, sample: urlSample })
  }, [urlMode, urlCluster, urlSample, onSync])

  return null
}

export function DevnetDemoExperience() {
  const [mode, setMode] = useState<DemoMode>('wallet')
  const [verifyCluster, setVerifyCluster] = useState<'mainnet' | 'devnet'>('mainnet')
  const [verifyPreload, setVerifyPreload] = useState<string>('')
  const [verifyPreloadNonce, setVerifyPreloadNonce] = useState<number>(0)
  const [verifyPreloadIsOffline, setVerifyPreloadIsOffline] = useState<boolean>(false)
  const [verifySampleId, setVerifySampleId] = useState<string | null>(null)
  const [keys, setKeys] = useState<AudrenKeys | null>(null)
  const [strangerView, setStrangerView] = useState(false)
  const [selectedAmount, setSelectedAmount] = useState<bigint>(PRESET_AMOUNTS[0].lamports)
  const [sandboxMemoText, setSandboxMemoText] = useState<string>('INV-1042')
  const sandboxMemoCheck = (() => {
    const trimmed = sandboxMemoText.trim()
    if (!trimmed) return { label: '0 / 14 B', error: null as string | null }
    try {
      encodePaymentId(trimmed)
      if (/^0x[0-9a-fA-F]+$/i.test(trimmed)) {
        const hexBytes = (trimmed.length - 2) / 2
        return { label: `${hexBytes} / 14 B hex`, error: null as string | null }
      }
      const bytes = new TextEncoder().encode(trimmed).byteLength
      return { label: `${bytes} / 14 B`, error: null as string | null }
    } catch {
      if (/^0x/i.test(trimmed)) {
        return {
          label: 'Invalid hex',
          error: 'Hex memo must be 0x followed by an even number of hex chars (up to 28 hex chars = 14 bytes).',
        }
      }
      const bytes = new TextEncoder().encode(trimmed).byteLength
      return {
        label: `${bytes} / 14 B`,
        error: `Encrypted memo is ${bytes} bytes (max 14 bytes). Shorten it to 14 UTF-8 bytes or enter 0x hex.`,
      }
    }
  })()
  const [sandboxNote, setSandboxNote] = useState<SandboxNote | null>(null)
  const [pendingDevnetDeposit, setPendingDevnetDeposit] = useState<{
    signature: string
    bundleIndex?: string
    hintMinBundleIndex?: string
    preDepositSlot?: string
    memoB64?: string
    amountLamports?: string
    userPreHex?: string
    confirmed: boolean
  } | null>(null)
  const [checkingPendingTransfer, setCheckingPendingTransfer] = useState(false)
  const [pendingTransferCheckedUnspent, setPendingTransferCheckedUnspent] = useState(false)
  const [noteSpentOnDevnet, setNoteSpentOnDevnet] = useState<string | null>(null)
  const [pendingTransferSig, setPendingTransferSig] = useState<string | null>(null)
  const [proofArtifact, setProofArtifact] = useState<SandboxProofArtifact | null>(null)
  const [receiptTampered, setReceiptTampered] = useState(false)
  const [receiptValid, setReceiptValid] = useState<'valid' | 'invalid' | 'unavailable' | null>(null)
  const [receiptSourceNote, setReceiptSourceNote] = useState<string | null>(null)
  const [verifyingReceipt, setVerifyingReceipt] = useState(false)
  const [sandboxMode3Proving, setSandboxMode3Proving] = useState(false)
  const [sandboxMode3Verifying, setSandboxMode3Verifying] = useState(false)
  const [sandboxMode3Artifact, setSandboxMode3Artifact] = useState<SandboxMode3Artifact | null>(null)
  const [sandboxMode3Verdict, setSandboxMode3Verdict] = useState<{
    kind: 'valid' | 'invalid' | 'error'
    detail: string
  } | null>(null)
  const [sandboxMode3Copied, setSandboxMode3Copied] = useState(false)
  const [proving, setProving] = useState(false)
  const [fundingDevnet, setFundingDevnet] = useState(false)
  const [devnetRelayerAvailable, setDevnetRelayerAvailable] = useState(false)
  const [devnetRelayerAddress, setDevnetRelayerAddress] = useState<string | null>(null)
  const [devnetPoolLoaded, setDevnetPoolLoaded] = useState(false)
  const [devnetFaucetEmpty, setDevnetFaucetEmpty] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)

  const sandboxEpochRef = useRef(0)
  const pendingDepositStoreRef = useRef<CompactWalletStore | null>(null)
  const pendingDepositIdemKeyRef = useRef<string | null>(null)
  const unsavedEphemeralRef = useRef(false)

  const handleUnsavedEphemeralChange = useCallback((unsaved: boolean) => {
    unsavedEphemeralRef.current = unsaved
  }, [])

  const initSandboxKeys = useCallback(() => {
    sandboxEpochRef.current += 1
    const seed = crypto.getRandomValues(new Uint8Array(32))
    const derived = deriveKeysFromSeed(seed)
    setKeys(derived)
    setSandboxNote(null)
    setPendingDevnetDeposit(null)
    pendingDepositStoreRef.current = null
    pendingDepositIdemKeyRef.current = null
    setNoteSpentOnDevnet(null)
    setPendingTransferSig(null)
    setPendingTransferCheckedUnspent(false)
    setProofArtifact(null)
    setReceiptValid(null)
    setReceiptSourceNote(null)
    setReceiptTampered(false)
    setSandboxMode3Proving(false)
    setSandboxMode3Verifying(false)
    setSandboxMode3Artifact(null)
    setSandboxMode3Verdict(null)
    setFundingDevnet(false)
    setProving(false)
    setVerifyingReceipt(false)
    setErrorMsg(null)
  }, [])

  const selectMode = useCallback(
    (next: DemoMode) => {
      if (
        next !== 'wallet' &&
        mode === 'wallet' &&
        unsavedEphemeralRef.current &&
        typeof window !== 'undefined' &&
        !window.confirm(
          'Your standalone local vault has not been backed up. Switching tabs will clear its seed from memory. Continue?',
        )
      ) {
        return
      }
      if (next !== 'verify') {
        setVerifyPreload('')
        setVerifySampleId(null)
        setVerifyPreloadIsOffline(false)
      }
      setMode(next)
      if (typeof window !== 'undefined') {
        const nextUrl = new URL(window.location.href)
        if (next === 'wallet') {
          nextUrl.searchParams.delete('mode')
          nextUrl.searchParams.delete('sample')
        } else if (next === 'sandbox') {
          nextUrl.searchParams.set('mode', 'sandbox')
          nextUrl.searchParams.delete('sample')
        } else {
          nextUrl.searchParams.set('mode', 'verify')
        }
        window.history.replaceState(null, '', nextUrl.toString())
      }
      if (next === 'sandbox' && !keys) {
        initSandboxKeys()
      }
    },
    [mode, keys, initSandboxKeys],
  )

  const handleUrlSync = useCallback(
    ({
      mode: urlModeParam,
      cluster: urlClusterParam,
      sample: urlSampleParam,
    }: {
      mode: string | null
      cluster: string | null
      sample: string | null
    }) => {
      if (urlModeParam === 'verify') {
        if (urlClusterParam === 'devnet' || urlClusterParam === 'mainnet') {
          setVerifyCluster(urlClusterParam)
        }
        if (urlSampleParam) {
          setVerifyPreload('')
          setVerifyPreloadIsOffline(true)
          setVerifySampleId(urlSampleParam)
        }
        setMode('verify')
      } else if (urlModeParam === 'sandbox') {
        setVerifyPreload('')
        setVerifySampleId(null)
        setMode('sandbox')
        setKeys((prev) => prev ?? deriveKeysFromSeed(crypto.getRandomValues(new Uint8Array(32))))
      } else {
        setVerifyPreload('')
        setVerifySampleId(null)
        setMode('wallet')
      }
    },
    [],
  )

  useEffect(() => {
    if (mode !== 'sandbox') return
    let active = true
    void warmBrowserWasmProver().catch(() => {})
    fetch('/api/devnet/pool')
      .then((r) => (r.ok ? r.json() : null))
      .then((d: DevnetPoolSnapshot | null) => {
        if (!active) return
        setDevnetRelayerAvailable(Boolean(d?.relayerAvailable))
        setDevnetRelayerAddress(d?.relayerAddress ?? null)
        const rawFaucet = d?.faucetLamports
        let faucetLamportsBig: bigint | null = null
        if (typeof rawFaucet === 'string' && /^(?:0|[1-9]\d*)$/.test(rawFaucet)) {
          faucetLamportsBig = BigInt(rawFaucet)
        } else if (typeof rawFaucet === 'number' && Number.isSafeInteger(rawFaucet) && rawFaucet >= 0) {
          faucetLamportsBig = BigInt(rawFaucet)
        }
        setDevnetFaucetEmpty(faucetLamportsBig !== null && faucetLamportsBig < 13_506_000n)
        setDevnetPoolLoaded(true)
      })
      .catch(() => {
        if (!active) return
        setDevnetRelayerAvailable(false)
        setDevnetRelayerAddress(null)
        setDevnetPoolLoaded(true)
      })
    return () => {
      active = false
    }
  }, [mode])

  const syncLiveDevnetNote = async (
    activeKeys: AudrenKeys,
    targetBundleIndex: bigint | null,
    memoBytes: Uint8Array,
    devnetSig?: string,
    existingStore?: CompactWalletStore,
    hintMinBundleIndex?: bigint,
    expectedDepositMatch?: {
      userPreHex?: string
      amountLamports?: bigint
    },
  ): Promise<SandboxNote> => {
    const poolRes = await fetch('/api/devnet/pool').catch(() => null)
    if (poolRes?.ok) {
      const pool = (await poolRes.json().catch(() => null)) as DevnetPoolSnapshot | null
      if (pool?.relayerAddress) setDevnetRelayerAddress(pool.relayerAddress)
    }
    const fvk = exportFullViewingKey(activeKeys)
    const store = existingStore ?? new CompactWalletStore(0)
    const fetchConfirmed = createDevnetBatchFetcher('confirmed')
    let summary = await syncCompactWalletStore(store, fvk, fetchConfirmed, {
      privacyMode: 'fast',
      programId: AUDREN_PROGRAM_ID,
    })
    let rounds = 0
    while (!summary.fullyCaughtUp && rounds < 12) {
      summary = await syncCompactWalletStore(store, fvk, fetchConfirmed, {
        privacyMode: 'fast',
        programId: AUDREN_PROGRAM_ID,
      })
      rounds += 1
    }
    const unspent = store.unspentNotes()
    const expectedUserPreFr = expectedDepositMatch?.userPreHex
      ? frFromBeBytesStrict(fromHex(expectedDepositMatch.userPreHex))
      : null
    const matchesExpectedDeposit = (n: OwnedNote): boolean => {
      if (
        expectedDepositMatch?.amountLamports !== undefined &&
        n.amount !== expectedDepositMatch.amountLamports
      ) {
        return false
      }
      if (expectedUserPreFr !== null) {
        const expectedLeafHex = toHex(
          frToBeBytes(
            computeDepositBundle(
              expectedUserPreFr,
              deriveAssetId(n.mint),
              n.amount,
              n.bundleIndex,
            ),
          ),
        )
        if (toHex(n.bundleLeaf) !== expectedLeafHex) {
          return false
        }
      }
      return true
    }
    if (targetBundleIndex === null && expectedUserPreFr === null) {
      throw new Error(
        'Cannot safely match pending Devnet deposit without a confirmed bundleIndex or cryptographic userPre commitment.',
      )
    }
    const found =
      targetBundleIndex !== null
        ? unspent.find((n) => n.bundleIndex === targetBundleIndex && matchesExpectedDeposit(n))
        : unspent.find(
            (n) => n.bundleIndex >= (hintMinBundleIndex ?? 0n) && matchesExpectedDeposit(n),
          )
    if (!found) {
      throw new Error(
        targetBundleIndex !== null
          ? `Confirmed Devnet deposit at bundle #${targetBundleIndex.toString()} was not yet visible in CompactWalletStore; retry shortly.`
          : 'Pending Devnet deposit has not landed in CompactWalletStore yet; retry recovery shortly without double-funding.',
      )
    }
    const latestEntry = summary.rootHistory.slotRing[summary.rootHistory.slotCursor]
    return {
      isLiveDevnet: true,
      bundleIndex: found.bundleIndex,
      amountLamports: found.amount,
      assetId: deriveAssetId(found.mint),
      memo: memoBytes,
      paymentId: found.paymentId,
      store,
      treeRaw: summary.treeRaw,
      rootHistory: summary.rootHistory,
      ownedNote: found,
      aGlobalHex: latestEntry ? toHex(latestEntry.aGlobal) : '',
      devnetSig,
    }
  }

  const handleShieldSandboxNote = async (broadcastDevnet: boolean) => {
    if (
      !keys ||
      fundingDevnet ||
      proving ||
      verifyingReceipt ||
      sandboxMode3Proving ||
      sandboxMode3Verifying
    ) {
      return
    }
    const startEpoch = ++sandboxEpochRef.current
    setErrorMsg(null)
    setProofArtifact(null)
    setReceiptValid(null)
    setReceiptSourceNote(null)
    setReceiptTampered(false)
    setSandboxMode3Artifact(null)
    setSandboxMode3Verdict(null)

    try {
      const assetId = deriveAssetId(WSOL_MINT_BYTES)

      let memoPaymentId: Uint8Array | undefined
      if (sandboxMemoText.trim()) {
        memoPaymentId = encodePaymentId(sandboxMemoText.trim())
      }

      if (!broadcastDevnet) {
        const built = buildOfflineSingleNoteState(keys, selectedAmount, memoPaymentId)
        setSandboxNote({
          isLiveDevnet: false,
          bundleIndex: 0n,
          amountLamports: selectedAmount,
          assetId,
          memo: built.memo,
          paymentId: built.ownedNote.paymentId,
          store: built.store,
          treeRaw: built.treeRaw,
          rootHistory: built.rootHistory,
          ownedNote: built.ownedNote,
          aGlobalHex: built.aGlobalHex,
        })
        setNoteSpentOnDevnet(null)
        setPendingTransferSig(null)
        setPendingTransferCheckedUnspent(false)
        return
      }

      // Live Devnet unified Deposit via faucet (hybrid PQ X-Wing to audpq1...), then sync CompactWalletStore.
      // If a pending or confirmed deposit was already broadcast for this session (e.g. 503 hydration lag
      // or 504 confirmation timeout), recover that exact deposit by cryptographic userPre/bundleIndex
      // instead of double-POSTing /api/devnet/deposit.
      setFundingDevnet(true)
      if (pendingDevnetDeposit) {
        if (
          pendingDevnetDeposit.memoB64 &&
          (pendingDevnetDeposit.bundleIndex || pendingDevnetDeposit.userPreHex)
        ) {
          const memo = fromBase64(pendingDevnetDeposit.memoB64)
          const recoveryBirthdaySlot =
            pendingDevnetDeposit.preDepositSlot && /^\d+$/.test(pendingDevnetDeposit.preDepositSlot)
              ? BigInt(pendingDevnetDeposit.preDepositSlot)
              : 0n
          const recoveryStore =
            pendingDepositStoreRef.current ?? new CompactWalletStore(0, recoveryBirthdaySlot)
          pendingDepositStoreRef.current = recoveryStore
          const hydrated = await syncLiveDevnetNote(
            keys,
            pendingDevnetDeposit.bundleIndex ? BigInt(pendingDevnetDeposit.bundleIndex) : null,
            memo,
            pendingDevnetDeposit.signature,
            recoveryStore,
            pendingDevnetDeposit.hintMinBundleIndex
              ? BigInt(pendingDevnetDeposit.hintMinBundleIndex)
              : 0n,
            {
              userPreHex: pendingDevnetDeposit.userPreHex,
              amountLamports: pendingDevnetDeposit.amountLamports
                ? BigInt(pendingDevnetDeposit.amountLamports)
                : undefined,
            },
          )
          if (sandboxEpochRef.current !== startEpoch) return
          setSandboxNote(hydrated)
          setPendingDevnetDeposit(null)
          pendingDepositStoreRef.current = null
          pendingDepositIdemKeyRef.current = null
          setNoteSpentOnDevnet(null)
          setPendingTransferSig(null)
          setPendingTransferCheckedUnspent(false)
          return
        }
        throw new Error(
          `Previous Devnet deposit tx ${shortHash(pendingDevnetDeposit.signature, 10, 8)} is still pending confirmation without recovery metadata. Check Solscan or generate fresh sandbox keys in Step 1 before retrying.`,
        )
      }
      let preDepositSlot: string | undefined
      const poolRes = await fetch('/api/devnet/pool').catch(() => null)
      if (sandboxEpochRef.current !== startEpoch) return
      if (poolRes?.ok) {
        const pool = (await poolRes.json().catch(() => null)) as DevnetPoolSnapshot | null
        if (sandboxEpochRef.current !== startEpoch) return
        if (pool?.currentSlot && /^\d+$/.test(pool.currentSlot)) {
          preDepositSlot = pool.currentSlot
        }
        if (pool?.relayerAddress) setDevnetRelayerAddress(pool.relayerAddress)
      }
      if (!pendingDepositIdemKeyRef.current) {
        const rand = crypto.getRandomValues(new Uint8Array(12))
        pendingDepositIdemKeyRef.current = toHex(rand)
      }
      const res = await fetch('/api/devnet/deposit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          recipientAddress: keys.fullAddress,
          amountLamports: selectedAmount.toString(),
          poolId: 0,
          idempotencyKey: pendingDepositIdemKeyRef.current,
          ...(sandboxMemoText.trim() ? { paymentId: sandboxMemoText.trim() } : {}),
        }),
      })
      const j = (await res.json().catch(() => ({}))) as {
        signature?: string
        bundleIndex?: string
        hintMinBundleIndex?: string
        amountLamports?: string
        bundleLeafHex?: string
        userPreHex?: string
        memoB64?: string
        confirmed?: boolean
        timedOut?: boolean
        error?: string
      }
      if (sandboxEpochRef.current !== startEpoch) return
      if (!res.ok || !j.signature || !j.memoB64 || !j.bundleIndex) {
        if (j.signature) {
          pendingDepositStoreRef.current = new CompactWalletStore(
            0,
            preDepositSlot ? BigInt(preDepositSlot) : 0n,
          )
          setPendingDevnetDeposit({
            signature: j.signature,
            bundleIndex: j.bundleIndex,
            hintMinBundleIndex: j.hintMinBundleIndex,
            preDepositSlot,
            memoB64: j.memoB64,
            amountLamports: j.amountLamports,
            userPreHex: j.userPreHex,
            confirmed: Boolean(j.confirmed),
          })
        }
        const sigNote = j.signature
          ? j.confirmed
            ? ` (tx ${shortHash(j.signature, 10, 8)} confirmed on Devnet; awaiting page sync)`
            : ` (tx ${shortHash(j.signature, 10, 8)} broadcast to Devnet; confirmation still pending)`
          : ''
        throw new Error(
          `${j.error ?? `Devnet faucet deposit failed (HTTP ${res.status})`}${sigNote}. Click again to recover without double-funding, or try Offline Sandbox while Devnet catches up.`,
        )
      }

      // Persist confirmed deposit coordinates BEFORE page hydration so any transient RPC retry
      // re-hydrates this note instead of sending a duplicate faucet deposit.
      const depositStore = new CompactWalletStore(
        0,
        preDepositSlot ? BigInt(preDepositSlot) : 0n,
      )
      pendingDepositStoreRef.current = depositStore
      setPendingDevnetDeposit({
        signature: j.signature,
        bundleIndex: j.bundleIndex,
        preDepositSlot,
        memoB64: j.memoB64,
        amountLamports: j.amountLamports,
        userPreHex: j.userPreHex,
        confirmed: true,
      })
      const memo = fromBase64(j.memoB64)
      const hydrated = await syncLiveDevnetNote(
        keys,
        BigInt(j.bundleIndex),
        memo,
        j.signature,
        depositStore,
        undefined,
        {
          userPreHex: j.userPreHex,
          amountLamports: j.amountLamports ? BigInt(j.amountLamports) : undefined,
        },
      )
      if (sandboxEpochRef.current !== startEpoch) return
      setSandboxNote(hydrated)
      setPendingDevnetDeposit(null)
      pendingDepositStoreRef.current = null
      pendingDepositIdemKeyRef.current = null
      setNoteSpentOnDevnet(null)
      setPendingTransferSig(null)
      setPendingTransferCheckedUnspent(false)
    } catch (err) {
      if (sandboxEpochRef.current === startEpoch) {
        setErrorMsg(err instanceof Error ? err.message : String(err))
      }
    } finally {
      if (broadcastDevnet && sandboxEpochRef.current === startEpoch) {
        setFundingDevnet(false)
      }
    }
  }

  const handleRunBrowserWasmProof = async (broadcastLiveTransact: boolean) => {
    if (
      !keys ||
      !sandboxNote ||
      fundingDevnet ||
      proving ||
      verifyingReceipt ||
      sandboxMode3Proving ||
      sandboxMode3Verifying
    ) {
      return
    }
    const startEpoch = sandboxEpochRef.current
    setProving(true)
    setErrorMsg(null)
    try {
      const sendAmt = sandboxNote.amountLamports / 2n
      const changeAmt = sandboxNote.amountLamports - sendAmt
      const recKeys = deriveKeysFromSeed(crypto.getRandomValues(new Uint8Array(32)))
      const fvk = exportFullViewingKey(keys)

      let relayerPayer = devnetRelayerAddress
      let activeNote = sandboxNote
      if (activeNote.isLiveDevnet) {
        if (broadcastLiveTransact) {
          const poolRes = await fetch('/api/devnet/pool')
          const pool = (await poolRes.json().catch(() => ({}))) as DevnetPoolSnapshot
          if (sandboxEpochRef.current !== startEpoch) return
          if (!poolRes.ok || !pool.initialized || !pool.relayerAddress) {
            throw new Error(
              pool.error ??
                'Live Devnet sandbox relayer is temporarily unavailable. You can still run proofs locally in Offline WASM mode.',
            )
          }
          if (pool.paused) {
            throw new Error(
              pool.paused === PAUSE_HARD_FREEZE
                ? 'Devnet Pool #0 is hard-frozen (PAUSE_HARD_FREEZE); all live spends are frozen'
                : 'Devnet Pool #0 is currently paused; private spends are temporarily disabled',
            )
          }
          relayerPayer = pool.relayerAddress
          setDevnetRelayerAddress(pool.relayerAddress)
        }
        activeNote = await syncLiveDevnetNote(
          keys,
          activeNote.bundleIndex,
          activeNote.memo,
          activeNote.devnetSig,
          activeNote.store,
        )
        if (sandboxEpochRef.current !== startEpoch) return
        setSandboxNote(activeNote)
      }

      const { snapshot, paths } = activeNote.store.buildWitnessesFromTreeAndRoots(
        [activeNote.ownedNote],
        activeNote.treeRaw,
        activeNote.rootHistory,
      )
      const notePath = paths[0]!
      const treeState = decodeTreeStateWithOptionalStable(activeNote.treeRaw)

      const mintBytes = WSOL_MINT_BYTES
      const transferPid = sandboxMemoText.trim() ? encodePaymentId(sandboxMemoText.trim()) : undefined
      // Output 0: third-party recipient via hybrid PQ X-Wing (kemMask bit 0)
      const m0 = encryptNoteMemo(recKeys.fullAddress, sendAmt, mintBytes, transferPid)
      // Output 1: sender change via PQ symmetric nk self-memo; Output 2: inactive dummy (circuit requires amount > 0 for active outputs)
      const m1 = encryptSelfNoteMemo(fvk, changeAmt, mintBytes)
      const memos = [m0.memoEntry, m1.memoEntry]
      const memosConcat = new Uint8Array(m0.memoEntry.byteLength * 2)
      memosConcat.set(m0.memoEntry, 0)
      memosConcat.set(m1.memoEntry, m0.memoEntry.byteLength)

      const outputMask = 0b011
      const kemMask = 0b001
      if (activeNote.rootHistory.vkId !== VK_ID_DEFAULT) {
        throw new Error(
          `Pool #0 rotated to verifying key vk_id=${activeNote.rootHistory.vkId}. Hard-refresh this page to load the updated proving key.`,
        )
      }
      const ctxHash = computeTransactCtxHash({
        poolId: 0,
        vkId: VK_ID_DEFAULT,
        outputMask,
        kemMask,
        assetMode: ASSET_MODE_PRIVATE,
        unwrapWsol: false,
        memosBytes: memosConcat,
      })

      const note = activeNote.ownedNote
      const { result, elapsedMs } = await proveJoinsplitInBrowser({
        peaks: snapshot.peaks.map((b) => frFromBeBytesStrict(b)),
        txAssetId: activeNote.assetId,
        publicAssetId: 0n,
        publicAmountOut: 0n,
        relayerFeeAmount: 0n,
        ctxHash,
        omitNf1: false,
        inputs: [
          {
            isDummy: false,
            spendSk: keys.spendSk,
            tweak: frFromBeBytesStrict(note.tweak),
            assetId: activeNote.assetId,
            amount: note.amount,
            blinding: frFromBeBytesStrict(note.blinding),
            bundleKind: note.bundleKind,
            slotInBundle: note.slotInBundle,
            bundleIndex: note.bundleIndex,
            sibA: frFromBeBytesStrict(note.sibA),
            sibB: frFromBeBytesStrict(note.sibB),
            sibC: frFromBeBytesStrict(note.sibC),
            producerNf0: frFromBeBytesStrict(note.producerNf0),
            execOtherOutAmount: note.execOtherOutAmount,
            execOtherRfdAmount: note.execOtherRfdAmount,
            merklePath: notePath,
          },
          dummyInputWitness(keys.spendSk, activeNote.assetId, randomFr()),
        ],
        outputs: [
          {
            isActive: true,
            stealthOwner: frFromBeBytesStrict(m0.stealthOwner),
            assetId: activeNote.assetId,
            amount: sendAmt,
            blinding: frFromBeBytesStrict(m0.blinding),
          },
          {
            isActive: true,
            stealthOwner: frFromBeBytesStrict(m1.stealthOwner),
            assetId: activeNote.assetId,
            amount: changeAmt,
            blinding: frFromBeBytesStrict(m1.blinding),
          },
          dummyOutputWitness(activeNote.assetId),
        ],
      })
      if (sandboxEpochRef.current !== startEpoch) return

      let transactDevnetSig: string | undefined
      let wireBytes: number | undefined
      if (broadcastLiveTransact) {
        if (!relayerPayer) {
          throw new Error('Live Devnet sandbox relayer address is missing')
        }
        const roll = computePageRollovers({
          tree: treeState,
          numBundles: 1,
          numSiblings: 1,
          numMemos: memos.length,
          numKems: 1,
          numNfs: 2,
          includeBurstLookahead: true,
        })
        const ix = buildTransactInstruction({
          poolId: 0,
          vkId: VK_ID_DEFAULT,
          outputMask,
          kemMask,
          rootRingKind: snapshot.ringKind,
          rootRingIdx: snapshot.ringIdx,
          payer: relayerPayer,
          proof192: result.proof192,
          nf0: result.nf0,
          nf1: result.nf1,
          cm0: result.cm0,
          cm1: result.cm1,
          cm2: result.cm2,
          bInner: result.bInner,
          publicAmountOut: 0n,
          relayerFeeAmount: 0n,
          memos,
          kemCts: [m0.kemCt],
          bundleSeq: roll.bundleSeq,
          siblingSeq: roll.siblingSeq,
          subrootSeq: roll.subrootSeq,
          memoSeq: roll.memoSeq,
          nfPageSeq: roll.nfSeq,
          kemSeq: roll.kemSeq,
          nextBundleSeq: roll.nextBundleSeq,
          nextSiblingSeq: roll.nextSiblingSeq,
          nextMemoSeq: roll.nextMemoSeq,
          nextKemSeq: roll.nextKemSeq,
          nextNfSeq: roll.nextNfSeq,
        })
        const subRes = await fetch('/api/relay/submit', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            cluster: 'devnet',
            instructionDataB64: toBase64(ix.data),
            accounts: ix.accounts,
            computeUnitLimit: recommendedTransactCuLimit({
              assetMode: ASSET_MODE_PRIVATE,
              outputMask,
            }),
          }),
        })
        const subJson = (await subRes.json().catch(() => ({}))) as {
          signature?: string
          wireBytes?: number
          timedOut?: boolean
          error?: string
        }
        if (sandboxEpochRef.current !== startEpoch) return
        if (!subRes.ok || !subJson.signature) {
          if (subJson.signature) {
            setPendingTransferSig(subJson.signature)
            setPendingTransferCheckedUnspent(false)
          }
          const pendingSuffix = subJson.signature
            ? ` (tx ${shortHash(subJson.signature, 10, 8)} broadcast to Devnet; confirmation still pending)`
            : ''
          throw new Error(
            `${subJson.error ?? `Devnet relay submit HTTP ${subRes.status}`}${pendingSuffix}`,
          )
        }
        transactDevnetSig = subJson.signature
        wireBytes = subJson.wireBytes
        setPendingTransferSig(null)
        setPendingTransferCheckedUnspent(false)
        setNoteSpentOnDevnet(subJson.signature)
      }

      if (sandboxEpochRef.current !== startEpoch) return
      if (transactDevnetSig) {
        // Clear any pre-spend "Live unspent" badge so Step 4 prompts a fresh post-spend re-verify
        setSandboxMode3Verdict(null)
      }
      setProofArtifact({
        elapsedMs,
        proofHex: toHex(result.proof192),
        proofBytes: result.proof192.byteLength,
        nf0Hex: toHex(result.nf0),
        cm0Hex: toHex(result.cm0),
        recipientAmountLamports: sendAmt,
        changeAmountLamports: changeAmt,
        transactDevnetSig: transactDevnetSig ?? undefined,
        wireBytes,
      })
    } catch (err) {
      if (sandboxEpochRef.current === startEpoch) {
        setErrorMsg(err instanceof Error ? err.message : String(err))
      }
    } finally {
      if (sandboxEpochRef.current === startEpoch) {
        setProving(false)
      }
    }
  }

  const handleCheckSelectiveDisclosure = async (tamper: boolean) => {
    if (
      !keys ||
      !sandboxNote ||
      fundingDevnet ||
      proving ||
      verifyingReceipt ||
      sandboxMode3Proving ||
      sandboxMode3Verifying
    ) {
      return
    }
    const startEpoch = sandboxEpochRef.current
    setReceiptTampered(tamper)
    setVerifyingReceipt(true)
    setReceiptValid(null)
    setReceiptSourceNote(null)
    try {
      const baseProof = exportSelectiveDisclosureProof(sandboxNote.ownedNote, keys.spendPkBytes)
      const sdp = tamper
        ? { ...baseProof, amount: baseProof.amount + 1n }
        : baseProof
      if (sandboxNote.isLiveDevnet) {
        const bundleSeq = sandboxNote.bundleIndex / BigInt(BUNDLES_PER_PAGE)
        const offset = Number(sandboxNote.bundleIndex % BigInt(BUNDLES_PER_PAGE))
        const pda = deriveBundlePdaSync(0, bundleSeq, AUDREN_PROGRAM_ID).address
        let rpcRes: Response
        try {
          rpcRes = await fetch('/api/rpc/accounts', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ cluster: 'devnet', addresses: [pda] }),
          })
        } catch {
          if (sandboxEpochRef.current === startEpoch) {
            setReceiptValid('unavailable')
            setReceiptSourceNote('Devnet RPC network request failed; retry shortly.')
          }
          return
        }
        if (sandboxEpochRef.current !== startEpoch) return
        const rpcJson = (await rpcRes.json().catch(() => ({}))) as unknown
        if (sandboxEpochRef.current !== startEpoch) return
        const checkedRpc = validateCheckedRpcAccountsAndOwners(rpcRes.ok, rpcJson, 1)
        if (!checkedRpc) {
          setReceiptValid('unavailable')
          setReceiptSourceNote(
            extractRpcProxyError(rpcJson) ?? `RPC BundlePage fetch failed (HTTP ${rpcRes.status}); retry shortly.`,
          )
          return
        }
        const rawB64 = checkedRpc.accounts[0]
        const owner = checkedRpc.owners[0]
        if (rawB64 === null) {
          setReceiptValid('invalid')
          setReceiptSourceNote(`On-chain BundlePage ${shortHash(pda, 6, 4)} not found on Devnet`)
          return
        }
        if (owner !== AUDREN_PROGRAM_ID) {
          setReceiptValid('invalid')
          setReceiptSourceNote(
            `Account owner mismatch on ${shortHash(pda, 6, 4)}: expected Audren program ${shortHash(AUDREN_PROGRAM_ID, 6, 4)}`,
          )
          return
        }
        if (rawB64.length === 0) {
          setReceiptValid('unavailable')
          setReceiptSourceNote(
            `RPC returned empty data for Devnet BundlePage ${shortHash(pda, 6, 4)}; retry shortly.`,
          )
          return
        }
        const page = decodeBundlePage(fromBase64(rawB64))
        if (page.poolId !== 0 || page.pageSeq !== bundleSeq) {
          setReceiptValid('invalid')
          setReceiptSourceNote(
            `BundlePage header mismatch on ${shortHash(pda, 6, 4)} (got pool=${page.poolId}, seq=${page.pageSeq.toString()})`,
          )
          return
        }
        const leaf = offset < page.count ? page.bundles[offset] : undefined
        if (!leaf) {
          setReceiptValid('invalid')
          setReceiptSourceNote(
            `Bundle #${sandboxNote.bundleIndex.toString()} out of range on Devnet BundlePage ${shortHash(pda, 6, 4)}`,
          )
          return
        }
        setReceiptValid(verifySelectiveDisclosureAgainstOnchainBundle(sdp, leaf, null) ? 'valid' : 'invalid')
        setReceiptSourceNote(`Verified against live Devnet BundlePage ${shortHash(pda, 6, 4)}`)
      } else {
        setReceiptValid(
          verifySelectiveDisclosureAgainstOnchainBundle(sdp, sandboxNote.ownedNote.bundleLeaf, null)
            ? 'valid'
            : 'invalid',
        )
        setReceiptSourceNote('Verified against local offline BundlePage entry')
      }
    } catch (err) {
      if (sandboxEpochRef.current === startEpoch) {
        setReceiptValid('unavailable')
        setReceiptSourceNote(err instanceof Error ? err.message : String(err))
      }
    } finally {
      if (sandboxEpochRef.current === startEpoch) {
        setVerifyingReceipt(false)
      }
    }
  }

  const handleProveSandboxMode3 = async (kind: 'ownership' | 'half') => {
    if (
      !keys ||
      !sandboxNote ||
      fundingDevnet ||
      proving ||
      verifyingReceipt ||
      sandboxMode3Proving ||
      sandboxMode3Verifying
    ) {
      return
    }
    const startEpoch = sandboxEpochRef.current
    setErrorMsg(null)
    setSandboxMode3Proving(true)
    setSandboxMode3Verdict(null)
    const t0 = performance.now()
    try {
      let activeNote = sandboxNote
      if (activeNote.isLiveDevnet) {
        activeNote = await syncLiveDevnetNote(
          keys,
          activeNote.bundleIndex,
          activeNote.memo,
          activeNote.devnetSig,
          activeNote.store,
        )
        if (sandboxEpochRef.current !== startEpoch) return
        setSandboxNote(activeNote)
      }
      const thresholdLamports =
        kind === 'ownership' ? 1n : activeNote.amountLamports / 2n || 1n
      const challengeBytes = crypto.getRandomValues(new Uint8Array(32))
      const challengeHex = toHex(challengeBytes)
      const expiresAtUnix = Math.floor(Date.now() / 1000) + 900
      const prepared = buildThresholdBalanceWitnesses({
        spendSk: keys.spendSk,
        store: activeNote.store,
        treeRaw: activeNote.treeRaw,
        rootHistory: activeNote.rootHistory,
        programId: AUDREN_PROGRAM_ID,
        mint: WSOL_MINT,
        minThreshold: thresholdLamports,
        verifierDomain: 'audren.xyz',
        challenge: challengeBytes,
        expiresAtUnix,
      })
      const { result } = await proveJoinsplitInBrowser(prepared.chunks[0]!.witness)
      if (sandboxEpochRef.current !== startEpoch) return
      const proof = assembleThresholdBalanceProof(prepared, [result])
      const header = encodeBalanceProofHeader(proof)
      setSandboxMode3Artifact({
        proof,
        header,
        elapsedMs: Math.round(performance.now() - t0),
        challengeHex,
        thresholdLamports,
        isLiveDevnet: activeNote.isLiveDevnet,
      })
    } catch (err) {
      if (sandboxEpochRef.current === startEpoch) {
        setErrorMsg(err instanceof Error ? err.message : String(err))
      }
    } finally {
      if (sandboxEpochRef.current === startEpoch) {
        setSandboxMode3Proving(false)
      }
    }
  }

  const handleVerifySandboxMode3 = async (liveDevnet: boolean) => {
    if (!sandboxMode3Artifact || sandboxMode3Proving || sandboxMode3Verifying) return
    const startEpoch = sandboxEpochRef.current
    setSandboxMode3Verifying(true)
    setSandboxMode3Verdict(null)
    const t0 = performance.now()
    try {
      const expectation = {
        programId: AUDREN_PROGRAM_ID,
        poolId: 0,
        expectedVkId: VK_ID_DEFAULT,
        mint: WSOL_MINT,
        minThreshold: sandboxMode3Artifact.thresholdLamports,
        verifierDomain: 'audren.xyz',
        challenge: fromHex(sandboxMode3Artifact.challengeHex),
        nowUnix: Math.floor(Date.now() / 1000),
        requireExpiry: true,
      }
      const threshLabel =
        sandboxMode3Artifact.thresholdLamports === 1n
          ? 'SOL ownership (amount hidden, >= 1 lamport)'
          : `>= ${(Number(sandboxMode3Artifact.thresholdLamports) / 1e9).toFixed(4)} SOL`

      const summary = verifyThresholdBalanceProofCrypto(sandboxMode3Artifact.proof, expectation)
      if (!liveDevnet) {
        if (sandboxEpochRef.current !== startEpoch) return
        setSandboxMode3Verdict({
          kind: 'valid',
          detail: `Offline BLS12-381 Groth16 pairing valid (${Math.round(performance.now() - t0)} ms) · ${threshLabel} · ${summary.uniqueNullifiers.length} padded nullifiers`,
        })
        return
      }

      const rpcSpec = deriveBalanceProofRpcAccounts(summary)
      const queryAddrs = [
        rpcSpec.rootsPda,
        ...rpcSpec.checkpointPdas.map((c) => c.pda),
        ...rpcSpec.nullifierPdas.map((n) => n.pda),
      ]
      const res = await fetch('/api/rpc/accounts', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          cluster: 'devnet',
          addresses: queryAddrs,
          commitment: 'confirmed',
        }),
      })
      const json = (await res.json().catch(() => ({}))) as unknown
      const checkedMode3 = validateCheckedRpcAccountsAndOwners(res.ok, json, queryAddrs.length)
      if (!checkedMode3) {
        throw new AudrenBalanceProofError(
          'RPC_ERROR',
          extractRpcProxyError(json) ?? `Devnet RPC accounts proxy HTTP ${res.status}`,
        )
      }
      const rootsB64 = checkedMode3.accounts[0]
      if (!rootsB64 || checkedMode3.owners[0] !== summary.programId) {
        throw new AudrenBalanceProofError('RPC_ERROR', 'Devnet GlobalRootHistory account missing')
      }
      const cpLen = rpcSpec.checkpointPdas.length
      const checkpointsRaw = checkedMode3.accounts
        .slice(1, 1 + cpLen)
        .map((b64, idx) => (b64 && checkedMode3.owners[1 + idx] === summary.programId ? fromBase64(b64) : null))
      const nullifiersOwnedByProgram = checkedMode3.accounts
        .slice(1 + cpLen)
        .map((b64, idx) => Boolean(b64 !== null && checkedMode3.owners[1 + cpLen + idx] === summary.programId))
      verifyBalanceProofOnChainState({
        summary,
        rootsRaw: fromBase64(rootsB64),
        checkpointsRaw,
        nullifiersOwnedByProgram,
      })
      if (sandboxEpochRef.current !== startEpoch) return
      setSandboxMode3Verdict({
        kind: 'valid',
        detail: `Live unspent on Solana Devnet (${Math.round(performance.now() - t0)} ms, 1 RPC batch) · ${threshLabel} · GlobalRootHistory + ${summary.uniqueNullifiers.length} unspent NullifierPDAs verified`,
      })
    } catch (err) {
      if (sandboxEpochRef.current === startEpoch) {
        const isRpcFailure =
          (err instanceof AudrenBalanceProofError && err.code === 'RPC_ERROR') ||
          !(err instanceof AudrenBalanceProofError)
        const detail =
          err instanceof AudrenBalanceProofError && err.code === 'NOTE_SPENT'
            ? 'This sandbox note has already been spent on Devnet, so the proof no longer passes a live unspent check (double-spend protection worked!). Shield a fresh test note in Step 2 to generate a new live proof.'
            : err instanceof AudrenBalanceProofError && err.code === 'EXPIRED'
              ? 'This sandbox balance proof expired. Click Prove again to generate a fresh one.'
              : err instanceof Error
                ? err.message
                : String(err)
        setSandboxMode3Verdict({
          kind: isRpcFailure ? 'error' : 'invalid',
          detail,
        })
      }
    } finally {
      if (sandboxEpochRef.current === startEpoch) {
        setSandboxMode3Verifying(false)
      }
    }
  }

  return (
    <div className="page-shell demo-page">
      <Suspense fallback={null}>
        <DemoUrlSync onSync={handleUrlSync} />
      </Suspense>
      <SiteHeader current="demo" />

      <main>
        <div className="container">
        <div className="demo-topbar">
          <Link href="/" className="lv-inline-link">
            <ArrowLeft size={13} /> audren.xyz
          </Link>
          <div className="demo-meta-tags mono">
            <span>Program {AUDREN.deployedReleaseTag} · SDK v{AUDREN.publishedSdkVersion}</span>
            <span>Private transfers &amp; DeFi</span>
            <span>Private balance proofs</span>
          </div>
        </div>

        <header className="demo-header">
          <div className="demo-header-row">
            <div className="demo-header-copy">
              <h1>Audren Wallet &amp; Playground</h1>
              <p>
                Connect Phantom, Solflare, or Backpack for private SOL/token transfers, swaps, and
                yield, or try the free Devnet sandbox and real sample balance proofs with no wallet
                needed.
              </p>
            </div>
          </div>

          <div className="demo-mode-tabs" role="tablist" aria-label="App mode">
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'wallet'}
              className={`demo-mode-tab ${mode === 'wallet' ? 'is-active' : ''}`}
              onClick={() => selectMode('wallet')}
            >
              <Wallet size={14} /> Wallet (Mainnet / Devnet)
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'sandbox'}
              className={`demo-mode-tab ${mode === 'sandbox' ? 'is-active' : ''}`}
              onClick={() => selectMode('sandbox')}
            >
              <Cpu size={14} /> Free Devnet sandbox
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'verify'}
              className={`demo-mode-tab ${mode === 'verify' ? 'is-active' : ''}`}
              onClick={() => selectMode('verify')}
            >
              <ShieldCheck size={14} /> Verify &amp; try sample proofs
            </button>
          </div>
        </header>

        {mode === 'wallet' ? (
          <LiveWalletVault
            onUnsavedEphemeralChange={handleUnsavedEphemeralChange}
            onOpenSandbox={() => selectMode('sandbox')}
          />
        ) : mode === 'verify' ? (
          <div className="lv-shell">
            <Mode3HoldingsPanel
              cluster={verifyCluster}
              allowClusterSwitch={true}
              showProver={false}
              initialVerifyInput={verifyPreload}
              initialVerifyNonce={verifyPreloadNonce}
              initialVerifyIsOffline={verifyPreloadIsOffline}
              initialSampleId={verifySampleId}
              onOpenSandbox={() => selectMode('sandbox')}
            />
          </div>
        ) : (
          <div className="lv-shell">
            <div className="lv-topbar">
              <div className="lv-wallet-bar">
                <span className="lv-wallet-pill mono">
                  <Lock size={12} /> Proves locally in your browser
                </span>
                <span className="lv-wallet-pill mono">No wallet or SOL needed</span>
                <span className="lv-wallet-pill mono">Keys stay on device</span>
              </div>
              <div className="lv-wallet-bar">
                <button
                  type="button"
                  className={`lv-eyes-toggle ${strangerView ? 'is-active' : ''}`}
                  onClick={() => setStrangerView((v) => !v)}
                >
                  {strangerView ? <EyeOff size={13} /> : <Eye size={13} />}
                  {strangerView ? 'Stranger view' : 'Owner view'}
                </button>
                <button
                  type="button"
                  className="lv-mini-btn"
                  disabled={
                    fundingDevnet ||
                    proving ||
                    verifyingReceipt ||
                    sandboxMode3Proving ||
                    sandboxMode3Verifying
                  }
                  onClick={() => {
                    if (
                      fundingDevnet ||
                      proving ||
                      verifyingReceipt ||
                      sandboxMode3Proving ||
                      sandboxMode3Verifying
                    ) {
                      return
                    }
                    initSandboxKeys()
                  }}
                >
                  <RefreshCw size={12} /> New ephemeral keys
                </button>
              </div>
            </div>

            {devnetRelayerAvailable && devnetFaucetEmpty && (
              <div className="lv-notice-bar is-warn" role="status">
                <AlertCircle size={15} />
                <span style={{ flex: 1 }}>
                  The shared Devnet test SOL faucet is temporarily low on funds. You can still run
                  every zero-knowledge proof locally using Offline WASM mode right now.
                </span>
              </div>
            )}

            {errorMsg && (
              <div className="lv-error-bar">
                <AlertCircle size={14} />
                <span>{errorMsg}</span>
              </div>
            )}

            <div className="lv-workspace">
              <section className={`lv-card lv-private-card ${strangerView ? 'is-stranger' : ''}`}>
                <div className="lv-card-head">
                  <span className="lv-ledger-kicker is-ok">
                    {strangerView ? 'On-chain observer view' : 'Step 1 · Temporary sandbox wallet'}
                  </span>
                </div>

                {keys && (
                  <div className="lv-simple-body">
                    <div
                      className="lv-addr-row"
                      style={{
                        display: 'flex',
                        flexDirection: 'column',
                        alignItems: 'stretch',
                        gap: '4px',
                        width: '100%',
                      }}
                    >
                      <span className="mono" style={{ fontSize: '12px', opacity: 0.78 }}>
                        audpq1… full PQ address (zero-RPC X-Wing)
                      </span>
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: '8px',
                          flexWrap: 'nowrap',
                          width: '100%',
                          minWidth: 0,
                        }}
                      >
                        <code
                          className="mono"
                          style={{
                            minWidth: 0,
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                            wordBreak: 'normal',
                          }}
                        >
                          {shortHash(keys.fullAddress, 12, 8)}
                        </code>
                        <button
                          type="button"
                          className="lv-copy-chip"
                          style={{ flexShrink: 0 }}
                          onClick={() => {
                            navigator.clipboard?.writeText(keys.fullAddress).catch(() => {})
                            setCopied(true)
                            setTimeout(() => setCopied(false), 1500)
                          }}
                        >
                          {copied ? <Check size={12} /> : <Copy size={12} />}
                          {copied ? 'Copied' : 'Copy'}
                        </button>
                      </div>
                    </div>

                    <div className="lv-balance-list">
                      <div className="lv-balance-row">
                        <div>
                          <span className="lv-row-title">Spend public key (BLS12-381 Fr)</span>
                          <span className="mono">Poseidon2(spend_sk, 0, DOMAIN_PK)</span>
                        </div>
                        <span className="mono">{shortHash(toHex(keys.spendPkBytes), 10, 8)}</span>
                      </div>
                      <div className="lv-balance-row">
                        <div>
                          <span className="lv-row-title">KEM key hash (X-Wing ML-KEM-768 + X25519)</span>
                          <span className="mono">1,120 B hybrid PQ capsule · 106 B SoA memo</span>
                        </div>
                        <span className="mono">{shortHash(toHex(keys.kemKeyHash), 10, 8)}</span>
                      </div>
                    </div>

                    {sandboxNote && (
                      <div className="sb-mini-proof is-dark-proof">
                        <div className="sb-mini-proof-top">
                          <span className="mono">
                            {sandboxNote.isLiveDevnet ? 'Live Devnet note' : 'Local note'} (bundle #{sandboxNote.bundleIndex.toString()})
                          </span>
                          <span className="sb-confirmed-pill mono">Poseidon2 verified</span>
                        </div>
                        {strangerView ? (
                          <p className="mono">
                            View tag: 0x{toHex(sandboxNote.memo.subarray(0, 2))} · Memo (106 B):{' '}
                            {shortHash(toHex(sandboxNote.memo), 18, 12)} · Commitment:{' '}
                            {shortHash(toHex(sandboxNote.ownedNote.commitment), 12, 8)}
                          </p>
                        ) : (
                          <p>
                            {sandboxNote.isLiveDevnet ? (
                              <>Decrypted locally via hybrid PQ X-Wing viewing key (faucet-funded deposit):</>
                            ) : (
                              <>
                                Decrypted locally via PQ symmetric <code>nk</code> self-memo:
                              </>
                            )}{' '}
                            <span className="lv-strong">{(Number(sandboxNote.amountLamports) / 1e9).toFixed(4)} SOL</span>
                            {formatPaymentId(sandboxNote.paymentId) && (
                              <>
                                {' '}
                                · Encrypted memo:{' '}
                                <code className="mono">{formatPaymentId(sandboxNote.paymentId)}</code>
                              </>
                            )}
                            {sandboxNote.aGlobalHex && (
                              <>
                                {' '}
                                · A_global:{' '}
                                <code className="mono">
                                  {shortHash(sandboxNote.aGlobalHex, 12, 8)}
                                </code>
                              </>
                            )}
                          </p>
                        )}
                        {sandboxNote.devnetSig && (
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.75rem', alignItems: 'center' }}>
                            <a
                              href={solscanTx(sandboxNote.devnetSig, 'devnet')}
                              target="_blank"
                              rel="noreferrer"
                              className="lv-ledger-ext mono"
                            >
                              Devnet Deposit {shortHash(sandboxNote.devnetSig, 8, 6)} <ArrowUpRight size={12} />
                            </a>
                            <span className="mono" style={{ fontSize: '0.75rem', opacity: 0.78 }}>
                              GlobalRootHistory (confirmed) · instant spend
                            </span>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </section>

              <section className="lv-card lv-simple-action">
                <div className="lv-simple-body">
                  <div className="lv-field-block">
                    <span className="lv-label">Step 2 · Shield free Devnet test SOL</span>
                    <div className="lv-quick-pills">
                      {PRESET_AMOUNTS.map((p) => (
                        <button
                          key={p.label}
                          type="button"
                          className={`lv-quick-pill mono ${selectedAmount === p.lamports ? 'is-active' : ''}`}
                          onClick={() => setSelectedAmount(p.lamports)}
                        >
                          {p.label}
                        </button>
                      ))}
                    </div>
                    <div style={{ marginTop: '0.65rem', display: 'flex', flexDirection: 'column', gap: '4px' }}>
                      <div className="lv-receipt-head">
                        <label className="lv-label" htmlFor="sandbox-memo-input">
                          Optional encrypted payment memo / invoice ref (≤ 14 bytes · private on-chain)
                        </label>
                        <span
                          className="mono"
                          style={{
                            fontSize: '12px',
                            color: sandboxMemoCheck.error ? '#9c2d19' : 'var(--ink-secondary)',
                          }}
                        >
                          {sandboxMemoCheck.label}
                        </span>
                      </div>
                      <input
                        id="sandbox-memo-input"
                        type="text"
                        className="lv-input mono"
                        value={sandboxMemoText}
                        onChange={(e) => setSandboxMemoText(e.target.value)}
                        placeholder="e.g. INV-1042 or Split dinner"
                      />
                      {sandboxMemoCheck.error && (
                        <span className="lv-receipt-verdict is-forged">{sandboxMemoCheck.error}</span>
                      )}
                    </div>
                    <div className="lv-unlock-actions" style={{ marginTop: '0.75rem' }}>
                      {(!devnetPoolLoaded || (devnetRelayerAvailable && !devnetFaucetEmpty)) && (
                        <button
                          type="button"
                          className="btn-primary lv-submit-btn"
                          disabled={
                            !devnetPoolLoaded ||
                            !keys ||
                            Boolean(sandboxMemoCheck.error) ||
                            fundingDevnet ||
                            proving ||
                            verifyingReceipt ||
                            sandboxMode3Proving ||
                            sandboxMode3Verifying
                          }
                          onClick={() => handleShieldSandboxNote(true)}
                        >
                          {fundingDevnet ? (
                            <Loader2 size={15} className="spin" />
                          ) : (
                            <ArrowUpRight size={15} />
                          )}
                          {fundingDevnet
                            ? pendingDevnetDeposit
                              ? 'Recovering Devnet deposit…'
                              : 'Sending Devnet test SOL…'
                            : !devnetPoolLoaded
                              ? 'Checking Devnet pool…'
                              : pendingDevnetDeposit
                                ? 'Recover pending Devnet Deposit'
                                : 'Broadcast live Devnet Deposit'}
                        </button>
                      )}
                      {pendingDevnetDeposit && (
                        <button
                          type="button"
                          className="btn-secondary lv-submit-btn"
                          disabled={fundingDevnet || proving}
                          onClick={initSandboxKeys}
                        >
                          <RotateCcw size={15} /> Clear pending &amp; reset sandbox keys
                        </button>
                      )}
                      <button
                        type="button"
                        className={`${!devnetPoolLoaded || (devnetRelayerAvailable && !devnetFaucetEmpty) ? 'btn-secondary' : 'btn-primary'} lv-submit-btn`}
                        disabled={
                          !keys ||
                          Boolean(sandboxMemoCheck.error) ||
                          fundingDevnet ||
                          proving ||
                          verifyingReceipt ||
                          sandboxMode3Proving ||
                          sandboxMode3Verifying
                        }
                        onClick={() => handleShieldSandboxNote(false)}
                      >
                        <KeyRound size={15} /> Shield note locally (offline WASM)
                      </button>
                    </div>
                  </div>

                  <div className="lv-field-block">
                    <span className="lv-label">
                      Step 3 · Prove what you hold (≥ 50% SOL or token ownership · zero tx fees)
                    </span>
                    {!sandboxNote && (
                      <p className="lv-receipt-copy" style={{ marginBottom: '0.5rem' }}>
                        Complete Step 2 above first to shield a test note, then prove holdings here.
                      </p>
                    )}
                    <div className="lv-receipt-actions">
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={
                          !sandboxNote ||
                          fundingDevnet ||
                          proving ||
                          verifyingReceipt ||
                          sandboxMode3Proving ||
                          sandboxMode3Verifying
                        }
                        onClick={() => void handleProveSandboxMode3('half')}
                      >
                        {sandboxMode3Proving ? (
                          <Loader2 size={13} className="spin" />
                        ) : (
                          <ShieldCheck size={13} />
                        )}
                        {sandboxMode3Proving
                          ? 'Proving holdings in browser…'
                          : 'Prove ≥ 50% SOL holdings'}
                      </button>
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={
                          !sandboxNote ||
                          fundingDevnet ||
                          proving ||
                          verifyingReceipt ||
                          sandboxMode3Proving ||
                          sandboxMode3Verifying
                        }
                        onClick={() => void handleProveSandboxMode3('ownership')}
                      >
                        <ShieldCheck size={13} /> Prove SOL ownership (amount secret)
                      </button>
                    </div>

                    {sandboxMode3Artifact && (
                      <div className="lv-audit-card" style={{ marginTop: '0.75rem' }}>
                        <div className="lv-audit-head">
                          <h4>
                            Holdings proof ready ({sandboxMode3Artifact.header.length} B{' '}
                            <code>{BALANCE_PROOF_HTTP_HEADER}</code>)
                          </h4>
                          <span className="sb-confirmed-pill mono">
                            {sandboxMode3Artifact.elapsedMs} ms
                          </span>
                        </div>
                        <p className="lv-receipt-copy" style={{ marginBottom: '0.6rem' }}>
                          {sandboxMode3Artifact.isLiveDevnet
                            ? proofArtifact?.transactDevnetSig
                              ? 'You spent this note in Step 4. Click "Verify live on Solana Devnet" again to watch Solana reject the spent proof.'
                              : 'Verify live on Solana Devnet now while unspent, then run Step 4 below to spend this note and re-verify to watch spent-note rejection.'
                            : 'Offline local note proved; verify the math below or shield a live Devnet note in Step 2 for live Solana RPC checks.'}
                        </p>
                        <div className="lv-receipt-actions">
                          {sandboxMode3Artifact.isLiveDevnet && (
                            <button
                              type="button"
                              className="lv-mini-btn is-active"
                              disabled={sandboxMode3Verifying}
                              onClick={() => void handleVerifySandboxMode3(true)}
                            >
                              {sandboxMode3Verifying ? (
                                <Loader2 size={13} className="spin" />
                              ) : (
                                <ShieldCheck size={13} />
                              )}
                              Verify live on Solana Devnet
                            </button>
                          )}
                          <button
                            type="button"
                            className="lv-mini-btn"
                            disabled={sandboxMode3Verifying}
                            onClick={() => void handleVerifySandboxMode3(false)}
                          >
                            <ShieldCheck size={13} /> Verify crypto (offline)
                          </button>
                          <button
                            type="button"
                            className="lv-mini-btn"
                            onClick={() => {
                              navigator.clipboard
                                ?.writeText(sandboxMode3Artifact.header)
                                .catch(() => {})
                              setSandboxMode3Copied(true)
                              setTimeout(() => setSandboxMode3Copied(false), 1500)
                            }}
                          >
                            {sandboxMode3Copied ? <Check size={12} /> : <Copy size={12} />}
                            {sandboxMode3Copied ? 'Copied header' : 'Copy header'}
                          </button>
                          <button
                            type="button"
                            className="lv-mini-btn"
                            onClick={() => {
                              setVerifyCluster(
                                sandboxMode3Artifact.isLiveDevnet ? 'devnet' : 'mainnet',
                              )
                              setVerifyPreload(sandboxMode3Artifact.header)
                              setVerifyPreloadIsOffline(!sandboxMode3Artifact.isLiveDevnet)
                              setVerifyPreloadNonce((n) => n + 1)
                              selectMode('verify')
                            }}
                          >
                            Open in Verifier tab
                          </button>
                        </div>
                        {sandboxMode3Verdict && !proofArtifact?.transactDevnetSig && (
                          <div
                            className={`lv-receipt-verdict ${
                              sandboxMode3Verdict.kind === 'valid'
                                ? 'is-valid'
                                : sandboxMode3Verdict.kind === 'error'
                                  ? 'is-unavailable'
                                  : 'is-forged'
                            }`}
                            style={{ marginTop: '0.6rem' }}
                          >
                            {sandboxMode3Verdict.kind === 'valid'
                              ? `Valid · ${sandboxMode3Verdict.detail}`
                              : sandboxMode3Verdict.kind === 'error'
                                ? `Verification unavailable (RPC error) · ${sandboxMode3Verdict.detail}`
                                : `Rejected · ${sandboxMode3Verdict.detail}`}
                          </div>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="lv-field-block">
                    <span className="lv-label">Step 4 · Spend privately on Devnet</span>
                    <div className="lv-unlock-actions">
                      {sandboxNote?.isLiveDevnet &&
                        devnetRelayerAvailable &&
                        !devnetFaucetEmpty && (
                          <button
                            type="button"
                            className="btn-primary lv-submit-btn"
                            disabled={
                              Boolean(noteSpentOnDevnet || pendingTransferSig || proofArtifact?.transactDevnetSig) ||
                              fundingDevnet ||
                              proving ||
                              verifyingReceipt ||
                              sandboxMode3Proving ||
                              sandboxMode3Verifying
                            }
                            onClick={() => handleRunBrowserWasmProof(true)}
                          >
                            {proving ? <Loader2 size={15} className="spin" /> : <ArrowUpRight size={15} />}
                            {noteSpentOnDevnet || proofArtifact?.transactDevnetSig
                              ? 'Already spent on Devnet'
                              : pendingTransferSig
                                ? `Transfer pending (${shortHash(pendingTransferSig, 6, 4)})`
                                : 'Prove & broadcast live Devnet Transact'}
                          </button>
                        )}
                      {pendingTransferSig &&
                        sandboxNote?.isLiveDevnet &&
                        (!noteSpentOnDevnet || noteSpentOnDevnet === 'CONFLICT_UNATTRIBUTED') && (
                        <>
                          <button
                            type="button"
                            className="btn-secondary lv-submit-btn"
                            disabled={checkingPendingTransfer || proving}
                            onClick={async () => {
                              if (!sandboxNote) return
                              const startEpoch = sandboxEpochRef.current
                              setCheckingPendingTransfer(true)
                              setErrorMsg(null)
                              try {
                                const nfPda = deriveNullifierPdaSync(
                                  0,
                                  sandboxNote.ownedNote.nullifier,
                                  AUDREN_PROGRAM_ID,
                                ).address
                                const res = await fetch('/api/rpc/accounts', {
                                  method: 'POST',
                                  headers: { 'content-type': 'application/json' },
                                  body: JSON.stringify({
                                    cluster: 'devnet',
                                    commitment: 'confirmed',
                                    addresses: [nfPda],
                                  }),
                                })
                                const json = (await res.json().catch(() => ({}))) as unknown
                                if (sandboxEpochRef.current !== startEpoch) return
                                const checkedNf = validateCheckedRpcAccountsAndOwners(res.ok, json, 1)
                                if (!checkedNf) {
                                  throw new Error(
                                    extractRpcProxyError(json) ?? `Devnet RPC accounts proxy HTTP ${res.status}`,
                                  )
                                }
                                // First verify the pending signature itself at confirmed commitment before attributing the spend.
                                const statusRes = await fetch('/api/rpc/tx-status', {
                                  method: 'POST',
                                  headers: { 'content-type': 'application/json' },
                                  body: JSON.stringify({
                                    cluster: 'devnet',
                                    signature: pendingTransferSig,
                                  }),
                                })
                                const statusJson = (await statusRes.json().catch(() => ({}))) as {
                                  confirmed?: boolean
                                  failed?: boolean
                                  error?: string
                                } | null
                                if (sandboxEpochRef.current !== startEpoch) return
                                if (!statusRes.ok || !statusJson || typeof statusJson !== 'object') {
                                  throw new Error(
                                    extractRpcProxyError(statusJson) ?? `Devnet tx-status proxy HTTP ${statusRes.status}`,
                                  )
                                }
                                if (statusJson.confirmed && !statusJson.failed) {
                                  setNoteSpentOnDevnet(pendingTransferSig)
                                  setPendingTransferSig(null)
                                  setPendingTransferCheckedUnspent(false)
                                  return
                                }
                                // NullifierPDA is a 0-byte program-owned account (data === "", owner === AUDREN_PROGRAM_ID)
                                const isSpent = Boolean(
                                  checkedNf.accounts[0] !== null && checkedNf.owners[0] === AUDREN_PROGRAM_ID,
                                )
                                if (isSpent) {
                                  // Nullifier is spent on-chain, but pendingTransferSig is NOT yet confirmed as the winning tx.
                                  // Never attach an unverified signature to proof artifacts.
                                  setNoteSpentOnDevnet('CONFLICT_UNATTRIBUTED')
                                  setPendingTransferCheckedUnspent(false)
                                  if (statusJson.failed) {
                                    setPendingTransferSig(null)
                                    setErrorMsg(
                                      `Conflict: this note's nullifier is already spent on Devnet while tx ${shortHash(pendingTransferSig, 8, 6)} failed on-chain. Another transaction consumed this note; no unverified signature was attached to the proof artifact.`,
                                    )
                                  } else {
                                    // Keep pendingTransferSig & recheck control available until attribution positively resolves.
                                    setErrorMsg(
                                      `Spent on Devnet: transaction attribution pending for tx ${shortHash(pendingTransferSig, 8, 6)}. No unverified signature was attached to the proof artifact; click "Check Devnet status" again once confirmation settles.`,
                                    )
                                  }
                                } else if (statusJson.failed) {
                                  setNoteSpentOnDevnet(null)
                                  setPendingTransferSig(null)
                                  setPendingTransferCheckedUnspent(false)
                                  setErrorMsg(
                                    `Previous transfer tx ${shortHash(pendingTransferSig, 8, 6)} failed on Devnet and the note is still unspent. You may safely retry.`,
                                  )
                                } else {
                                  setNoteSpentOnDevnet(null)
                                  setPendingTransferCheckedUnspent(true)
                                  setErrorMsg(
                                    `Nullifier is not yet spent on Devnet (tx ${shortHash(pendingTransferSig, 8, 6)} may still be confirming or expired). Check Solscan first, then click "Allow retry broadcast" only after confirming the previous tx expired.`,
                                  )
                                }
                              } catch (err) {
                                if (sandboxEpochRef.current === startEpoch) {
                                  setErrorMsg(
                                    err instanceof Error
                                      ? err.message
                                      : 'Failed to check Devnet spend status',
                                  )
                                }
                              } finally {
                                if (sandboxEpochRef.current === startEpoch) {
                                  setCheckingPendingTransfer(false)
                                }
                              }
                            }}
                          >
                            {checkingPendingTransfer ? (
                              <Loader2 size={15} className="spin" />
                            ) : (
                              <RefreshCw size={15} />
                            )}
                            Check Devnet status
                          </button>
                          {pendingTransferCheckedUnspent && (
                            <button
                              type="button"
                              className="btn-secondary lv-submit-btn"
                              disabled={checkingPendingTransfer || proving}
                              onClick={() => {
                                setNoteSpentOnDevnet(null)
                                setPendingTransferSig(null)
                                setPendingTransferCheckedUnspent(false)
                                setErrorMsg(null)
                              }}
                            >
                              Allow retry broadcast
                            </button>
                          )}
                        </>
                      )}
                      <button
                        type="button"
                        className={`${
                          sandboxNote?.isLiveDevnet &&
                          devnetRelayerAvailable &&
                          !devnetFaucetEmpty
                            ? 'btn-secondary'
                            : 'btn-primary'
                        } lv-submit-btn`}
                        disabled={
                          !sandboxNote ||
                          fundingDevnet ||
                          proving ||
                          verifyingReceipt ||
                          sandboxMode3Proving ||
                          sandboxMode3Verifying
                        }
                        onClick={() => handleRunBrowserWasmProof(false)}
                      >
                        {proving ? <Loader2 size={15} className="spin" /> : <Cpu size={15} />}
                        {proving
                          ? 'Building zero-knowledge proof in browser…'
                          : 'Prove private transfer locally'}
                      </button>
                    </div>

                    {proofArtifact && (
                      <div className="lv-audit-card" style={{ marginTop: '0.85rem' }}>
                        <div className="lv-audit-head">
                          <h4>
                            {proofArtifact.transactDevnetSig
                              ? 'Live Devnet private transfer verified on-chain'
                              : '192-byte zero-knowledge proof generated in browser'}
                          </h4>
                          <span className="sb-confirmed-pill mono">{proofArtifact.elapsedMs} ms</span>
                        </div>
                        {proofArtifact.transactDevnetSig && (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', marginBottom: '0.6rem' }}>
                            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center' }}>
                              <a
                                href={solscanTx(proofArtifact.transactDevnetSig, 'devnet')}
                                target="_blank"
                                rel="noreferrer"
                                className="lv-ledger-ext mono"
                              >
                                Solscan Devnet Transact {shortHash(proofArtifact.transactDevnetSig, 10, 8)}
                                {proofArtifact.wireBytes ? ` (${proofArtifact.wireBytes} B Tx v1)` : ''}{' '}
                                <ArrowUpRight size={12} />
                              </a>
                              {sandboxMode3Artifact?.isLiveDevnet && (
                                <button
                                  type="button"
                                  className="lv-mini-btn is-active"
                                  disabled={sandboxMode3Verifying}
                                  onClick={() => void handleVerifySandboxMode3(true)}
                                >
                                  {sandboxMode3Verifying ? (
                                    <Loader2 size={12} className="spin" />
                                  ) : (
                                    <ShieldAlert size={12} />
                                  )}
                                  {sandboxMode3Verifying
                                    ? 'Checking Solana…'
                                    : 'Re-verify Step 3 proof (now spent)'}
                                </button>
                              )}
                            </div>
                            {sandboxMode3Artifact?.isLiveDevnet && sandboxMode3Verdict && (
                              <div
                                className={`lv-receipt-verdict ${
                                  sandboxMode3Verdict.kind === 'valid'
                                    ? 'is-valid'
                                    : sandboxMode3Verdict.kind === 'error'
                                      ? 'is-unavailable'
                                      : 'is-forged'
                                }`}
                              >
                                {sandboxMode3Verdict.kind === 'valid'
                                  ? `Valid · ${sandboxMode3Verdict.detail}`
                                  : sandboxMode3Verdict.kind === 'error'
                                    ? `Verification unavailable (RPC error) · ${sandboxMode3Verdict.detail}`
                                    : `Rejected · ${sandboxMode3Verdict.detail}`}
                              </div>
                            )}
                          </div>
                        )}
                        <div className="lv-balance-list">
                          <div className="lv-balance-row">
                            <div>
                              <span className="lv-row-title">Proof wire bytes (pi_a || pi_b || pi_c)</span>
                              <span className="mono">{proofArtifact.proofBytes} bytes · BLS12-381</span>
                            </div>
                            <code className="mono">{shortHash(proofArtifact.proofHex, 12, 10)}</code>
                          </div>
                          <div className="lv-balance-row">
                            <div>
                              <span className="lv-row-title">Spend mark (nullifier nf0)</span>
                              <span className="mono">Prevents double-spending without revealing which deposit</span>
                            </div>
                            <code className="mono">{shortHash(proofArtifact.nf0Hex, 10, 8)}</code>
                          </div>
                          <div className="lv-balance-row">
                            <div>
                              <span className="lv-row-title">Private output commitments</span>
                              <span className="mono">
                                {(Number(proofArtifact.recipientAmountLamports) / 1e9).toFixed(4)} +{' '}
                                {(Number(proofArtifact.changeAmountLamports) / 1e9).toFixed(4)} SOL (hidden on-chain)
                              </span>
                            </div>
                            <code className="mono">{shortHash(proofArtifact.cm0Hex, 10, 8)}</code>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>

                  <div className="lv-field-block">
                    <span className="lv-label">Step 5 · Single-payment receipt check</span>
                    <p className="lv-receipt-copy" style={{ marginBottom: '0.5rem' }}>
                      A single-payment receipt proves a specific deposit or transfer happened on-chain
                      without revealing your private encrypted payment note (<code>payment_id</code>)
                      or any other vault balance. Unlike Step 3 live holdings proofs, a historical
                      receipt stays valid for accounting even after the note is spent.
                    </p>
                    <div className="lv-receipt-actions">
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={
                          !sandboxNote ||
                          fundingDevnet ||
                          proving ||
                          verifyingReceipt ||
                          sandboxMode3Proving ||
                          sandboxMode3Verifying
                        }
                        onClick={() => void handleCheckSelectiveDisclosure(false)}
                      >
                        {verifyingReceipt ? <Loader2 size={13} className="spin" /> : <ShieldCheck size={13} />}
                        Verify genuine note receipt
                      </button>
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={
                          !sandboxNote ||
                          fundingDevnet ||
                          proving ||
                          verifyingReceipt ||
                          sandboxMode3Proving ||
                          sandboxMode3Verifying
                        }
                        onClick={() => void handleCheckSelectiveDisclosure(true)}
                      >
                        <ShieldAlert size={13} /> Tamper amount (+1 lamport)
                      </button>
                    </div>
                    {receiptValid !== null && (
                      <div
                        className={`lv-receipt-verdict ${
                          receiptValid === 'valid'
                            ? 'is-valid'
                            : receiptValid === 'unavailable'
                              ? 'is-unavailable'
                              : 'is-forged'
                        }`}
                        style={{ marginTop: '0.6rem' }}
                      >
                        {receiptValid === 'valid'
                          ? sandboxNote?.isLiveDevnet
                            ? `Valid · Receipt matches the on-chain commitment (${receiptSourceNote ?? 'verified'})`
                            : `Valid · Receipt matches the local offline bundle commitment (${receiptSourceNote ?? 'verified offline'})`
                          : receiptValid === 'unavailable'
                            ? `Verification unavailable · ${receiptSourceNote ?? 'RPC verification temporarily unavailable; retry shortly.'}`
                            : receiptTampered
                              ? `Rejected · Changing the amount by 1 lamport broke the receipt check (${receiptSourceNote ?? 'mismatch'})`
                              : `Invalid · ${receiptSourceNote ?? 'Commitment mismatch'}`}
                      </div>
                    )}
                  </div>
                </div>
              </section>
            </div>

            <div className="lv-backup-meta mono">
              <span>Canonical program ID: </span>
              <a href={solscanAddress(AUDREN.programId, 'devnet')} target="_blank" rel="noreferrer">
                {AUDREN.programId}
              </a>
            </div>
          </div>
        )}
        </div>
      </main>

      <SiteFooter current="demo" />
    </div>
  )
}
