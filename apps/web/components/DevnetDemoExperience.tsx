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
  ShieldAlert,
  ShieldCheck,
  Wallet,
} from 'lucide-react'
import { SiteHeader } from '@/components/SiteHeader'
import { SiteFooter } from '@/components/SiteFooter'
import { LiveWalletVault } from '@/components/LiveWalletVault'
import { Mode3HoldingsPanel } from '@/components/Mode3HoldingsPanel'
import {
  ASSET_MODE_PRIVATE,
  AUDREN_PROGRAM_ID,
  BALANCE_PROOF_HTTP_HEADER,
  NUM_LANES,
  ROOT_RING_EPOCH,
  SUBTREE_LEAVES,
  VK_ID_DEFAULT,
  WSOL_MINT,
  ZERO_HASHES_4ARY,
  assembleThresholdBalanceProof,
  AudrenBalanceProofError,
  base58Decode,
  buildThresholdBalanceWitnesses,
  buildTransactInstruction,
  buildWitnessFromFrozenSubsiblings,
  bytes32ToFrMasked,
  computeMerkleRoot4Ary,
  computeNoteCommitment,
  computeRealNullifier,
  computePageRollovers,
  computeSubtree256Root,
  computeTransactCtxHash,
  decodeSubtreePage,
  deriveAssetId,
  deriveKeysFromSeed,
  deriveStealthOwner,
  deriveSubtreePdaSync,
  encodeBalanceProofHeader,
  encodePaymentId,
  encryptNoteMemo,
  encryptSelfNoteMemo,
  exportFullViewingKey,
  extractIntraSubtreeSiblings,
  fetchGlobalRootHistory,
  formatPaymentId,
  frFromBeBytesStrict,
  frToBeBytes,
  fromBase64,
  fromHex,
  generateBalanceProofChallenge,
  PAUSE_HARD_FREEZE,
  pickRandomLaneId,
  recommendedTransactCuLimit,
  reconstructWitness,
  toBase64,
  toHex,
  tryDecryptAndVerifyMemo,
  verifyHoldings,
  verifySelectiveDisclosureProof,
  verifyThresholdBalanceProofCrypto,
  type AccountBatchFetcher,
  type AudrenKeys,
  type MerklePath4Ary,
  type OwnedNote,
  type SelectiveDisclosureProof,
  type ThresholdBalanceProof,
} from '@/lib/audren-crypto'
import {
  dummyInputWitness,
  proveJoinsplitInBrowser,
  warmBrowserWasmProver,
} from '@/lib/audren-prover'
import { AUDREN, shortHash, solscanAddress, solscanTx } from '@/lib/protocol'

type DemoMode = 'wallet' | 'sandbox' | 'verify'

interface DevnetPoolSnapshot {
  error?: string
  initialized?: boolean
  paused?: boolean | number
  activeLanes?: number
  rootsPda?: string
  relayerAvailable?: boolean
  relayerAddress?: string | null
  faucetLamports?: number | null
  lanes?: Array<{ laneId: number; nextLeaf: string; nfCount: string } | null>
  rootHistory?: {
    slotCursor: number
    epochCursor: number
    slotCount: number
    epochCount: number
    latestSlot: string
    stableSlot: string
    epochInterval: string
    latestSuperRoot: string
    stableSuperRoot: string
    latestLaneCounts: string[]
    stableLaneCounts: string[]
  } | null
}

interface SandboxNote {
  isLiveDevnet: boolean
  rootRingKind?: number
  rootRingIdx?: number
  rootCommitment?: 'finalized' | 'confirmed'
  laneId: number
  leafIndex: bigint
  amountLamports: bigint
  tweak: bigint
  blinding: bigint
  stealthOwner: bigint
  assetId: bigint
  commitment: bigint
  memo: Uint8Array
  paymentId: Uint8Array
  path: MerklePath4Ary | null
  superRoot: bigint | null
  devnetSig?: string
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
      const json = (await res.json().catch(() => ({}))) as { accounts?: Array<string | null>; error?: string }
      if (!res.ok || !json.accounts) {
        throw new Error(json.error ?? `Devnet RPC batch fetch HTTP ${res.status}`)
      }
      for (let i = 0; i < chunk.length; i++) {
        const b64 = json.accounts[i]
        out[off + i] = b64 ? fromBase64(b64) : null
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
  const [proofArtifact, setProofArtifact] = useState<SandboxProofArtifact | null>(null)
  const [receiptTampered, setReceiptTampered] = useState(false)
  const [receiptValid, setReceiptValid] = useState<boolean | null>(null)
  const [receiptSourceNote, setReceiptSourceNote] = useState<string | null>(null)
  const [verifyingReceipt, setVerifyingReceipt] = useState(false)
  const [sandboxMode3Proving, setSandboxMode3Proving] = useState(false)
  const [sandboxMode3Verifying, setSandboxMode3Verifying] = useState(false)
  const [sandboxMode3Artifact, setSandboxMode3Artifact] = useState<SandboxMode3Artifact | null>(null)
  const [sandboxMode3Verdict, setSandboxMode3Verdict] = useState<{
    kind: 'valid' | 'invalid'
    detail: string
  } | null>(null)
  const [sandboxMode3Copied, setSandboxMode3Copied] = useState(false)
  const [proving, setProving] = useState(false)
  const [fundingDevnet, setFundingDevnet] = useState(false)
  const [devnetRelayerAvailable, setDevnetRelayerAvailable] = useState(false)
  const [devnetRelayerAddress, setDevnetRelayerAddress] = useState<string | null>(null)
  const [devnetPoolLoaded, setDevnetPoolLoaded] = useState(false)
  const [devnetFaucetEmpty, setDevnetFaucetEmpty] = useState(false)
  const [devnetRootHistoryMigrating, setDevnetRootHistoryMigrating] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)

  const sandboxEpochRef = useRef(0)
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
        setDevnetFaucetEmpty(
          typeof d?.faucetLamports === 'number' && d.faucetLamports < 6_000_000,
        )
        setDevnetPoolLoaded(true)
        setDevnetRootHistoryMigrating(Boolean(d?.initialized && !d?.rootHistory))
      })
      .catch(() => {
        if (!active) return
        setDevnetRelayerAvailable(false)
        setDevnetRelayerAddress(null)
        setDevnetRootHistoryMigrating(false)
        setDevnetPoolLoaded(true)
      })
    return () => {
      active = false
    }
  }, [mode])

  const syncLiveDevnetWitness = async (note: SandboxNote): Promise<SandboxNote> => {
    const poolRes = await fetch('/api/devnet/pool').catch(() => null)
    if (poolRes?.ok) {
      const pool = (await poolRes.json().catch(() => null)) as DevnetPoolSnapshot | null
      if (pool?.relayerAddress) setDevnetRelayerAddress(pool.relayerAddress)
      if (pool?.initialized && !pool.rootHistory) {
        setDevnetRootHistoryMigrating(true)
        throw new Error('Pool #0 GlobalRootHistory is initializing; retry shortly')
      }
      if (pool?.rootHistory) {
        setDevnetRootHistoryMigrating(false)
      }
    }
    const fetchFinalized = createDevnetBatchFetcher('finalized')
    const fetchConfirmed = createDevnetBatchFetcher('confirmed')
    const { history, snapshot, commitment } = await fetchGlobalRootHistory({
      poolId: 0,
      programId: AUDREN_PROGRAM_ID,
      fetchFinalized,
      fetchConfirmed,
      requiredNotes: [{ laneId: note.laneId, leafIndex: note.leafIndex }],
    })
    const { superRoot, path, rootRingKind, rootRingIdx } = await reconstructWitness({
      fetchBatch: commitment === 'finalized' ? fetchFinalized : fetchConfirmed,
      poolId: 0,
      laneId: note.laneId,
      leafIdx: note.leafIndex,
      rootHistory: history,
      rootSnapshot: snapshot,
      nk: keys?.nkBytes,
    })
    return {
      ...note,
      rootRingKind,
      rootRingIdx,
      rootCommitment: commitment,
      path,
      superRoot,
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
    if (broadcastDevnet && devnetRootHistoryMigrating) {
      setErrorMsg('Pool #0 GlobalRootHistory is initializing; retry shortly')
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
      const mintBytes = WSOL_MINT_BYTES
      const assetId = deriveAssetId(mintBytes)
      const fvk = exportFullViewingKey(keys)

      let memoPaymentId: Uint8Array | undefined
      if (sandboxMemoText.trim()) {
        memoPaymentId = encodePaymentId(sandboxMemoText.trim())
      }

      if (!broadcastDevnet) {
        const { tweak, blinding, memo } = encryptSelfNoteMemo(
          keys.nkBytes,
          crypto.getRandomValues(new Uint8Array(32)),
          selectedAmount,
          mintBytes,
          memoPaymentId,
        )
        const stealthOwner = deriveStealthOwner(keys.spendPk, tweak)
        const commitment = computeNoteCommitment(stealthOwner, assetId, selectedAmount, blinding)
        const dec = tryDecryptAndVerifyMemo(fvk, memo, frToBeBytes(commitment))
        if (!dec || dec.amount !== selectedAmount) {
          throw new Error('Local symmetric ChaCha20-Poly1305 self-memo verification failed')
        }

        const laneId = 0
        const leafIndex = 0n
        const leaves = [commitment]
        const { siblings: intraSiblings, positions: intraPositions } = extractIntraSubtreeSiblings(
          leaves,
          1,
          0,
        )
        const lane0Root = computeSubtree256Root(leaves, 1)
        const emptyLaneRoot = ZERO_HASHES_4ARY[18]!
        const laneRoots = Array.from({ length: NUM_LANES }, (_, i) =>
          i === laneId ? lane0Root : emptyLaneRoot,
        )
        const path = buildWitnessFromFrozenSubsiblings({
          laneId,
          targetLeafIdx: leafIndex,
          intraSiblings,
          intraPositions,
          laneRoots,
          laneLeafCount: 1n,
          finalizedSubtreeRoots: [],
          frontierPageLeaves: leaves,
        })
        const superRoot = computeMerkleRoot4Ary(path, commitment)

        setSandboxNote({
          isLiveDevnet: false,
          laneId,
          leafIndex,
          amountLamports: selectedAmount,
          tweak,
          blinding,
          stealthOwner,
          assetId,
          commitment,
          memo,
          paymentId: dec.paymentId,
          path,
          superRoot,
        })
        return
      }

      // Live Devnet unified Deposit via faucet, then decrypt real on-chain memo & sync Merkle witness
      setFundingDevnet(true)
      const poolRes = await fetch('/api/devnet/pool').catch(() => null)
      if (sandboxEpochRef.current !== startEpoch) return
      if (poolRes?.ok) {
        const pool = (await poolRes.json().catch(() => null)) as DevnetPoolSnapshot | null
        if (sandboxEpochRef.current !== startEpoch) return
        if (pool?.relayerAddress) setDevnetRelayerAddress(pool.relayerAddress)
        if (pool?.initialized && !pool.rootHistory) {
          setDevnetRootHistoryMigrating(true)
          throw new Error('Pool #0 GlobalRootHistory is initializing; retry shortly')
        }
        if (pool?.rootHistory) {
          setDevnetRootHistoryMigrating(false)
        }
      }
      const res = await fetch('/api/devnet/deposit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          recipientAddress: keys.address,
          amountLamports: selectedAmount.toString(),
          poolId: 0,
          ...(sandboxMemoText.trim() ? { paymentId: sandboxMemoText.trim() } : {}),
        }),
      })
      const j = (await res.json().catch(() => ({}))) as {
        signature?: string
        laneId?: number
        leafIndex?: string
        amountLamports?: string
        commitmentHex?: string
        memoB64?: string
        error?: string
      }
      if (sandboxEpochRef.current !== startEpoch) return
      if (!res.ok || !j.signature || !j.memoB64 || !j.commitmentHex) {
        if (j.error?.includes('GlobalRootHistory')) {
          setDevnetRootHistoryMigrating(true)
        }
        const sigNote = j.signature ? ` (tx ${shortHash(j.signature, 10, 8)} landed on Devnet)` : ''
        throw new Error(
          `${j.error ?? `Devnet faucet deposit failed (HTTP ${res.status})`}${sigNote}. You can also try the Offline Sandbox button while Devnet catches up.`,
        )
      }

      const memo = fromBase64(j.memoB64)
      const cmBytes = fromHex(j.commitmentHex)
      const dec = tryDecryptAndVerifyMemo(fvk, memo, cmBytes)
      if (!dec) {
        throw new Error('Failed to decrypt & verify live Devnet 106 B memo against on-chain commitment')
      }
      const tweak = dec.tweak
      const blinding = dec.blinding
      const stealthOwner = deriveStealthOwner(keys.spendPk, tweak)
      const commitment = frFromBeBytesStrict(cmBytes)

      const baseNote: SandboxNote = {
        isLiveDevnet: true,
        laneId: j.laneId ?? 0,
        leafIndex: BigInt(j.leafIndex ?? '0'),
        amountLamports: dec.amount,
        tweak,
        blinding,
        stealthOwner,
        assetId,
        commitment,
        memo,
        paymentId: dec.paymentId,
        path: null,
        superRoot: null,
        devnetSig: j.signature,
      }
      const hydrated = await syncLiveDevnetWitness(baseNote)
      if (sandboxEpochRef.current !== startEpoch) return
      setSandboxNote(hydrated)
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
      !sandboxNote.path ||
      sandboxNote.superRoot === null ||
      fundingDevnet ||
      proving ||
      verifyingReceipt ||
      sandboxMode3Proving ||
      sandboxMode3Verifying
    ) {
      return
    }
    if (broadcastLiveTransact && devnetRootHistoryMigrating) {
      setErrorMsg('Pool #0 GlobalRootHistory is initializing; retry shortly')
      return
    }
    const startEpoch = sandboxEpochRef.current
    setProving(true)
    setErrorMsg(null)
    try {
      const sendAmt = sandboxNote.amountLamports / 2n
      const changeAmt = sandboxNote.amountLamports - sendAmt
      const recKeys = deriveKeysFromSeed(crypto.getRandomValues(new Uint8Array(32)))

      let outLaneId = pickRandomLaneId(4)
      let outSubSeq = 0n
      let outRootSeq = 0n
      let outMemoSeq = 0n
      let outNfSeq = 0n
      let rollover: { nextSubSeq?: bigint | null; nextMemoSeq?: bigint | null; nextNfSeq?: bigint | null } | undefined
      let relayerPayer = devnetRelayerAddress

      if (broadcastLiveTransact) {
        const poolRes = await fetch('/api/devnet/pool')
        const pool = (await poolRes.json().catch(() => ({}))) as DevnetPoolSnapshot
        if (sandboxEpochRef.current !== startEpoch) return
        if (poolRes.ok && pool.initialized && !pool.rootHistory) {
          setDevnetRootHistoryMigrating(true)
          throw new Error('Devnet Pool #0 is syncing; retry in a moment')
        }
        if (poolRes.ok && pool.rootHistory) {
          setDevnetRootHistoryMigrating(false)
        }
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
        const activeLanes = pool.activeLanes ?? 0
        if (!Number.isInteger(activeLanes) || activeLanes <= 0) {
          throw new Error('Devnet Pool #0 has no active lanes yet')
        }
        outLaneId = pickRandomLaneId(activeLanes)
        const outLane = pool.lanes?.[outLaneId]
        if (!outLane) {
          throw new Error(`Devnet Pool #0 lane #${outLaneId} state is unavailable; retry in a moment`)
        }
        const nextLeaf = BigInt(outLane.nextLeaf)
        const nfCount = BigInt(outLane.nfCount)
        const roll = computePageRollovers({
          leafCount: nextLeaf,
          outputCount: 3,
          nfCount,
          spentNullifiers: 2,
        })
        outSubSeq = BigInt(roll.outSubSeq)
        outRootSeq = BigInt(roll.outRootSeq)
        outMemoSeq = BigInt(roll.outMemoSeq)
        outNfSeq = BigInt(roll.nfPageSeq)
        rollover = {
          nextSubSeq: roll.nextSubSeq !== undefined ? BigInt(roll.nextSubSeq) : null,
          nextMemoSeq: roll.nextMemoSeq !== undefined ? BigInt(roll.nextMemoSeq) : null,
          nextNfSeq: roll.nextNfSeq !== undefined ? BigInt(roll.nextNfSeq) : null,
        }
      }

      let activeNote = sandboxNote
      if (activeNote.isLiveDevnet) {
        activeNote = await syncLiveDevnetWitness(activeNote)
        if (sandboxEpochRef.current !== startEpoch) return
        setSandboxNote(activeNote)
      }
      if (!activeNote.path || activeNote.superRoot === null) {
        throw new Error('Failed to synchronize fresh Devnet GlobalRootHistory witness before proving')
      }

      const mintBytes = WSOL_MINT_BYTES
      const transferPid = sandboxMemoText.trim() ? encodePaymentId(sandboxMemoText.trim()) : undefined
      const m0 = encryptNoteMemo(recKeys.viewPk, crypto.getRandomValues(new Uint8Array(32)), sendAmt, mintBytes, transferPid)
      const recOwner = deriveStealthOwner(recKeys.spendPk, m0.tweak)
      const m1 = encryptSelfNoteMemo(keys.nkBytes, crypto.getRandomValues(new Uint8Array(32)), changeAmt, mintBytes)
      const chOwner = deriveStealthOwner(keys.spendPk, m1.tweak)
      const dummyKeys = deriveKeysFromSeed(crypto.getRandomValues(new Uint8Array(32)))
      const m2 = encryptNoteMemo(dummyKeys.viewPk, crypto.getRandomValues(new Uint8Array(32)), 0n, mintBytes)
      const dummyOwner = deriveStealthOwner(dummyKeys.spendPk, m2.tweak)

      const memosConcat = new Uint8Array(
        m0.memo.byteLength + m1.memo.byteLength + m2.memo.byteLength,
      )
      memosConcat.set(m0.memo, 0)
      memosConcat.set(m1.memo, m0.memo.byteLength)
      memosConcat.set(m2.memo, m0.memo.byteLength + m1.memo.byteLength)

      const ctxHash = computeTransactCtxHash({
        poolId: 0,
        vkId: VK_ID_DEFAULT,
        outLaneId,
        outputMask: 0b111,
        assetMode: ASSET_MODE_PRIVATE,
        unwrapWsol: false,
        recipient: null,
        relayerFeeRecipient: null,
        publicAssetId: new Uint8Array(32),
        publicAmountOut: 0n,
        relayerFeeAmount: 0n,
        memosBytes: memosConcat,
      })

      const { result, elapsedMs } = await proveJoinsplitInBrowser({
        superRoot: activeNote.superRoot,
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
            tweak: activeNote.tweak,
            assetId: activeNote.assetId,
            amount: activeNote.amountLamports,
            blinding: activeNote.blinding,
            merklePath: activeNote.path,
          },
          dummyInputWitness(keys.spendSk, activeNote.assetId, randomFr()),
        ],
        outputs: [
          {
            stealthOwner: recOwner,
            assetId: activeNote.assetId,
            amount: sendAmt,
            blinding: m0.blinding,
          },
          {
            stealthOwner: chOwner,
            assetId: activeNote.assetId,
            amount: changeAmt,
            blinding: m1.blinding,
          },
          {
            stealthOwner: dummyOwner,
            assetId: activeNote.assetId,
            amount: 0n,
            blinding: m2.blinding,
          },
        ],
      })
      if (sandboxEpochRef.current !== startEpoch) return

      let transactDevnetSig: string | undefined
      let wireBytes: number | undefined
      if (broadcastLiveTransact) {
        if (
          !relayerPayer ||
          activeNote.rootRingKind === undefined ||
          activeNote.rootRingIdx === undefined
        ) {
          throw new Error('Live Devnet GlobalRootHistory snapshot or relayer address is missing')
        }
        const ix = buildTransactInstruction({
          poolId: 0,
          vkId: VK_ID_DEFAULT,
          rootRingKind: activeNote.rootRingKind,
          rootRingIdx: activeNote.rootRingIdx,
          outLaneId,
          outSubSeq,
          outRootSeq,
          outMemoSeq,
          outNfSeq,
          rollover,
          payer: relayerPayer,
          proof192: result.proof192,
          nf0: result.nf0,
          nf1: result.nf1,
          cm0: result.cm0,
          cm1: result.cm1,
          cm2: result.cm2,
          outputMask: 0b111,
          assetMode: ASSET_MODE_PRIVATE,
          unwrapWsol: false,
          publicAmountOut: 0n,
          relayerFeeAmount: 0n,
          memosBytes: memosConcat,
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
              outputMask: 0b111,
            }),
          }),
        })
        const subJson = (await subRes.json().catch(() => ({}))) as {
          signature?: string
          wireBytes?: number
          error?: string
        }
        if (sandboxEpochRef.current !== startEpoch) return
        if (!subRes.ok || !subJson.signature) {
          throw new Error(subJson.error ?? `Devnet relay submit HTTP ${subRes.status}`)
        }
        transactDevnetSig = subJson.signature
        wireBytes = subJson.wireBytes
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
        transactDevnetSig,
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
      const sdp: SelectiveDisclosureProof = {
        poolId: 0,
        laneId: sandboxNote.laneId,
        leafIndex: sandboxNote.leafIndex,
        stealthOwner: frToBeBytes(sandboxNote.stealthOwner),
        mint: WSOL_MINT_BYTES,
        amount: tamper ? sandboxNote.amountLamports + 1n : sandboxNote.amountLamports,
        blinding: frToBeBytes(sandboxNote.blinding),
        commitment: frToBeBytes(sandboxNote.commitment),
      }
      if (sandboxNote.isLiveDevnet) {
        const subSeq = sandboxNote.leafIndex / BigInt(SUBTREE_LEAVES)
        const offset = Number(sandboxNote.leafIndex % BigInt(SUBTREE_LEAVES))
        const pda = deriveSubtreePdaSync(0, sandboxNote.laneId, subSeq, AUDREN_PROGRAM_ID).address
        const rpcRes = await fetch('/api/rpc/accounts', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ cluster: 'devnet', addresses: [pda] }),
        })
        if (sandboxEpochRef.current !== startEpoch) return
        const rpcJson = (await rpcRes.json().catch(() => ({}))) as {
          accounts?: Array<string | null>
          owners?: Array<string | null>
          error?: string
        }
        if (sandboxEpochRef.current !== startEpoch) return
        if (!rpcRes.ok || !rpcJson.accounts) {
          throw new Error(rpcJson.error ?? `RPC SubtreePage fetch HTTP ${rpcRes.status}`)
        }
        const rawB64 = rpcJson.accounts[0]
        const owner = rpcJson.owners?.[0] ?? null
        if (!rawB64) {
          setReceiptValid(false)
          setReceiptSourceNote(`On-chain SubtreePage ${shortHash(pda, 6, 4)} not found on Devnet`)
          return
        }
        if (owner !== AUDREN_PROGRAM_ID) {
          setReceiptValid(false)
          setReceiptSourceNote(
            `Account owner mismatch on ${shortHash(pda, 6, 4)}: expected Audren program ${shortHash(AUDREN_PROGRAM_ID, 6, 4)}`,
          )
          return
        }
        const page = decodeSubtreePage(fromBase64(rawB64))
        if (page.poolId !== 0 || page.laneId !== sandboxNote.laneId || page.pageSeq !== subSeq) {
          setReceiptValid(false)
          setReceiptSourceNote(
            `SubtreePage header mismatch on ${shortHash(pda, 6, 4)} (got pool=${page.poolId}, lane=${page.laneId}, seq=${page.pageSeq.toString()})`,
          )
          return
        }
        const leaf = offset < page.count ? page.leaves[offset] : undefined
        if (!leaf) {
          setReceiptValid(false)
          setReceiptSourceNote(
            `Leaf #${sandboxNote.leafIndex.toString()} out of range on Devnet SubtreePage ${shortHash(pda, 6, 4)}`,
          )
          return
        }
        setReceiptValid(verifySelectiveDisclosureProof(sdp, leaf))
        setReceiptSourceNote(`Verified against live Devnet SubtreePage ${shortHash(pda, 6, 4)}`)
      } else {
        setReceiptValid(verifySelectiveDisclosureProof(sdp, frToBeBytes(sandboxNote.commitment)))
        setReceiptSourceNote('Verified against local offline SubtreePage leaf')
      }
    } catch (err) {
      if (sandboxEpochRef.current === startEpoch) {
        setReceiptValid(false)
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
      !sandboxNote.path ||
      sandboxNote.superRoot === null ||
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
        // Refresh GlobalRootHistory witness (prefers durable ROOT_RING_EPOCH over short-lived slot ring)
        // so subsequent live Devnet verification never races 128-slot ring eviction.
        activeNote = await syncLiveDevnetWitness(activeNote)
        if (sandboxEpochRef.current !== startEpoch) return
        setSandboxNote(activeNote)
      }
      if (!activeNote.path || activeNote.superRoot === null) {
        throw new Error('Sandbox note Merkle witness is missing')
      }
      const thresholdLamports =
        kind === 'ownership' ? 1n : activeNote.amountLamports / 2n || 1n
      const globalLeafIndex = (BigInt(activeNote.laneId) << 36n) | activeNote.leafIndex
      const ownedNote: OwnedNote = {
        poolId: 0,
        laneId: activeNote.laneId,
        leafIndex: activeNote.leafIndex,
        globalLeafIndex,
        mint: WSOL_MINT_BYTES,
        amount: activeNote.amountLamports,
        tweak: frToBeBytes(activeNote.tweak),
        blinding: frToBeBytes(activeNote.blinding),
        stealthOwner: frToBeBytes(activeNote.stealthOwner),
        commitment: frToBeBytes(activeNote.commitment),
        nullifier: frToBeBytes(computeRealNullifier(keys.nk, activeNote.commitment, globalLeafIndex)),
        paymentId: activeNote.paymentId,
        isDynamic: false,
        spent: false,
        frozenIntraSiblings: null,
        frozenIntraPositions: null,
      }
      const challengeHex = toHex(generateBalanceProofChallenge())
      const expiresAtUnix = Math.floor(Date.now() / 1000) + 900
      const prepared = buildThresholdBalanceWitnesses({
        keys,
        programId: AUDREN_PROGRAM_ID,
        poolId: 0,
        mint: WSOL_MINT,
        minThreshold: thresholdLamports,
        verifierDomain: 'audren.xyz',
        challenge: challengeHex,
        expiresAtUnix,
        omitNf1: false,
        subInputs: [
          {
            notes: [ownedNote],
            merklePaths: [activeNote.path],
            subThreshold: thresholdLamports,
            superRoot: activeNote.superRoot,
            rootRingKind: activeNote.rootRingKind ?? ROOT_RING_EPOCH,
            rootRingIdx: activeNote.rootRingIdx ?? 0,
          },
        ],
      })
      const { result } = await proveJoinsplitInBrowser(prepared.subWitnesses[0]!.witness)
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
        mint: WSOL_MINT,
        minThreshold: sandboxMode3Artifact.thresholdLamports,
        verifierDomain: 'audren.xyz',
        challenge: sandboxMode3Artifact.challengeHex,
        nowUnix: Math.floor(Date.now() / 1000),
        requireExpiry: true,
      }
      const threshLabel =
        sandboxMode3Artifact.thresholdLamports === 1n
          ? 'SOL ownership (amount hidden, >= 1 lamport)'
          : `>= ${(Number(sandboxMode3Artifact.thresholdLamports) / 1e9).toFixed(4)} SOL`

      if (!liveDevnet) {
        const summary = verifyThresholdBalanceProofCrypto(sandboxMode3Artifact.proof, expectation)
        if (sandboxEpochRef.current !== startEpoch) return
        setSandboxMode3Verdict({
          kind: 'valid',
          detail: `Offline BN254 Groth16 pairing valid (${Math.round(performance.now() - t0)} ms) · ${threshLabel} · ${summary.uniqueNullifiers.length} padded nullifiers`,
        })
        return
      }

      const summary = await verifyHoldings(sandboxMode3Artifact.proof, expectation, {
        commitment: 'confirmed',
        fetchMultipleAccountsWithOwner: async (addresses, commitment) => {
          const res = await fetch('/api/rpc/accounts', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              cluster: 'devnet',
              addresses,
              commitment,
            }),
          })
          const json = (await res.json().catch(() => ({}))) as {
            accounts?: Array<string | null>
            owners?: Array<string | null>
            error?: string
          }
          if (
            !res.ok ||
            !Array.isArray(json.accounts) ||
            !Array.isArray(json.owners) ||
            json.owners.length !== json.accounts.length
          ) {
            throw new Error(json.error ?? `Devnet RPC accounts proxy HTTP ${res.status}`)
          }
          return json.accounts.map((rawB64, idx) => {
            const owner = json.owners![idx]
            const hasData = rawB64 !== null && rawB64 !== undefined
            const hasOwner = typeof owner === 'string' && owner.length > 0
            if (!hasData && (owner === null || owner === undefined)) return null
            if (!hasData || !hasOwner || typeof rawB64 !== 'string') {
              throw new Error('Devnet RPC accounts proxy returned malformed account entry')
            }
            return {
              owner,
              data: rawB64 === '' ? new Uint8Array(0) : fromBase64(rawB64),
            }
          })
        },
      })
      if (sandboxEpochRef.current !== startEpoch) return
      setSandboxMode3Verdict({
        kind: 'valid',
        detail: `Live unspent on Solana Devnet (${Math.round(performance.now() - t0)} ms, 1 RPC batch) · ${threshLabel} · GlobalRootHistory + ${summary.uniqueNullifiers.length} unspent NullifierPDAs verified`,
      })
    } catch (err) {
      if (sandboxEpochRef.current === startEpoch) {
        const detail =
          err instanceof AudrenBalanceProofError && err.code === 'NOTE_SPENT'
            ? 'This sandbox note has already been spent on Devnet, so the proof no longer passes a live unspent check (double-spend protection worked!). Shield a fresh test note in Step 2 to generate a new live proof.'
            : err instanceof AudrenBalanceProofError && err.code === 'EXPIRED'
              ? 'This sandbox balance proof expired. Click Prove again to generate a fresh one.'
              : err instanceof Error
                ? err.message
                : String(err)
        setSandboxMode3Verdict({
          kind: 'invalid',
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

            {devnetRootHistoryMigrating && (
              <div className="lv-notice-bar is-warn" role="status">
                <AlertCircle size={15} />
                <span style={{ flex: 1 }}>
                  Devnet Pool #0 is syncing right now; live Devnet deposits and relayed spends are
                  temporarily paused while Offline WASM sandbox proving remains available.
                </span>
              </div>
            )}

            {devnetRelayerAvailable && devnetFaucetEmpty && !devnetRootHistoryMigrating && (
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
                        aud1… address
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
                          {shortHash(keys.address, 10, 8)}
                        </code>
                        <button
                          type="button"
                          className="lv-copy-chip"
                          style={{ flexShrink: 0 }}
                          onClick={() => {
                            navigator.clipboard?.writeText(keys.address).catch(() => {})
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
                          <span className="lv-row-title">Spend public key (BN254 Fr)</span>
                          <span className="mono">Poseidon2(DOMAIN_PK, spend_sk)</span>
                        </div>
                        <span className="mono">{shortHash(toHex(keys.spendPkBytes), 10, 8)}</span>
                      </div>
                      <div className="lv-balance-row">
                        <div>
                          <span className="lv-row-title">View public key (X25519)</span>
                          <span className="mono">72 B versioned AEAD memo · 106 B SoA entry</span>
                        </div>
                        <span className="mono">{shortHash(toHex(keys.viewPk), 10, 8)}</span>
                      </div>
                    </div>

                    {sandboxNote && (
                      <div className="sb-mini-proof is-dark-proof">
                        <div className="sb-mini-proof-top">
                          <span className="mono">
                            {sandboxNote.isLiveDevnet ? 'Live Devnet note' : 'Local note'} (lane #{sandboxNote.laneId} · leaf #{sandboxNote.leafIndex.toString()})
                          </span>
                          <span className="sb-confirmed-pill mono">Poseidon verified</span>
                        </div>
                        {strangerView ? (
                          <p className="mono">
                            View tag: 0x{toHex(sandboxNote.memo.subarray(0, 2))} · Memo (106 B):{' '}
                            {shortHash(toHex(sandboxNote.memo), 18, 12)} · Commitment:{' '}
                            {shortHash(toHex(frToBeBytes(sandboxNote.commitment)), 12, 8)}
                          </p>
                        ) : (
                          <p>
                            {sandboxNote.isLiveDevnet ? (
                              <>Decrypted locally via X25519 viewing key (faucet-funded deposit):</>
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
                            {sandboxNote.superRoot !== null && (
                              <>
                                {' '}
                                · SuperRoot:{' '}
                                <code className="mono">
                                  {shortHash(toHex(frToBeBytes(sandboxNote.superRoot)), 12, 8)}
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
                            {sandboxNote.rootCommitment && (
                              <span className="mono" style={{ fontSize: '0.75rem', opacity: 0.78 }}>
                                GlobalRootHistory ({sandboxNote.rootCommitment}) · instant spend
                              </span>
                            )}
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
                      {(!devnetPoolLoaded || (devnetRelayerAvailable && !devnetRootHistoryMigrating && !devnetFaucetEmpty)) && (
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
                            ? 'Sending Devnet test SOL…'
                            : !devnetPoolLoaded
                              ? 'Checking Devnet pool…'
                              : 'Broadcast live Devnet Deposit'}
                        </button>
                      )}
                      <button
                        type="button"
                        className={`${!devnetPoolLoaded || (devnetRelayerAvailable && !devnetRootHistoryMigrating && !devnetFaucetEmpty) ? 'btn-secondary' : 'btn-primary'} lv-submit-btn`}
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
                          !sandboxNote.path ||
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
                          !sandboxNote.path ||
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
                        {sandboxMode3Verdict && (
                          <div
                            className={`lv-receipt-verdict ${sandboxMode3Verdict.kind === 'valid' ? 'is-valid' : 'is-forged'}`}
                            style={{ marginTop: '0.6rem' }}
                          >
                            {sandboxMode3Verdict.kind === 'valid'
                              ? `Valid · ${sandboxMode3Verdict.detail}`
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
                        !devnetRootHistoryMigrating &&
                        !devnetFaucetEmpty && (
                          <button
                            type="button"
                            className="btn-primary lv-submit-btn"
                            disabled={
                              !sandboxNote.path ||
                              Boolean(proofArtifact?.transactDevnetSig) ||
                              fundingDevnet ||
                              proving ||
                              verifyingReceipt ||
                              sandboxMode3Proving ||
                              sandboxMode3Verifying
                            }
                            onClick={() => handleRunBrowserWasmProof(true)}
                          >
                            {proving ? <Loader2 size={15} className="spin" /> : <ArrowUpRight size={15} />}
                            {proofArtifact?.transactDevnetSig
                              ? 'Already spent on Devnet'
                              : 'Prove & broadcast live Devnet Transact'}
                          </button>
                        )}
                      <button
                        type="button"
                        className={`${
                          sandboxNote?.isLiveDevnet &&
                          devnetRelayerAvailable &&
                          !devnetRootHistoryMigrating &&
                          !devnetFaucetEmpty
                            ? 'btn-secondary'
                            : 'btn-primary'
                        } lv-submit-btn`}
                        disabled={
                          !sandboxNote ||
                          !sandboxNote.path ||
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
                                className={`lv-receipt-verdict ${sandboxMode3Verdict.kind === 'valid' ? 'is-valid' : 'is-forged'}`}
                              >
                                {sandboxMode3Verdict.kind === 'valid'
                                  ? `Valid · ${sandboxMode3Verdict.detail}`
                                  : `Rejected · ${sandboxMode3Verdict.detail}`}
                              </div>
                            )}
                          </div>
                        )}
                        <div className="lv-balance-list">
                          <div className="lv-balance-row">
                            <div>
                              <span className="lv-row-title">Proof wire bytes (pi_a || pi_b || pi_c)</span>
                              <span className="mono">{proofArtifact.proofBytes} bytes · alt_bn128 pairing ready</span>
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
                        className={`lv-receipt-verdict ${receiptValid ? 'is-valid' : 'is-forged'}`}
                        style={{ marginTop: '0.6rem' }}
                      >
                        {receiptValid
                          ? `Valid · Receipt matches the on-chain commitment (${receiptSourceNote ?? 'verified'})`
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
