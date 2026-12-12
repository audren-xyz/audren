'use client'

import { useMemo, useState } from 'react'
import Link from 'next/link'
import { useRouter } from 'next/navigation'
import { ArrowLeft, ArrowRight, ArrowUpRight, Check, Copy, Download, KeyRound } from 'lucide-react'
import { ed25519 } from '@noble/curves/ed25519.js'
import { SiteHeader } from '@/components/SiteHeader'
import { SiteFooter } from '@/components/SiteFooter'
import { base58Decode, base58Encode, toBase64 } from '@/lib/audren-crypto'
import { AUDREN } from '@/lib/protocol'
import shell from '@/components/SubpageShell.module.css'
import styles from '@/components/GatewaysExperience.module.css'

type FeeModel = 'free' | 'onchain' | 'offchain' | 'hybrid'
type AuthMode = 'none' | 'apikey' | 'jwt' | 'either'
type JwtAllowedAlgs = 'EdDSA,ES256,RS256' | 'EdDSA,ES256' | 'RS256'
type HookTab = 'onRequest' | 'holdingsGate' | 'onQuoteFee' | 'onBeforeBroadcast' | 'onAfterSubmit'

const COUNTRY_PRESETS: ReadonlyArray<{ code: string; label: string }> = [
  { code: 'CU', label: 'CU (Cuba)' },
  { code: 'IR', label: 'IR (Iran)' },
  { code: 'KP', label: 'KP (North Korea)' },
  { code: 'SY', label: 'SY (Syria)' },
  { code: 'RU', label: 'RU (Russia)' },
  { code: 'BY', label: 'BY (Belarus)' },
]

const US_STATE_PRESETS: ReadonlyArray<{ code: string; label: string }> = [
  { code: 'NY', label: 'NY (New York)' },
  { code: 'TX', label: 'TX (Texas)' },
]

const HOOK_EXAMPLES: Record<Exclude<HookTab, 'holdingsGate'>, { title: string; file: string; summary: string; code: string }> = {
  onRequest: {
    title: 'onRequest: GeoIP, API Keys, JWT/KYC & x402',
    file: 'Conceptual snippet (full recipe: cloudflare/src/hooks/examples/x402-micropayment.ts)',
    summary:
      'Runs before any RPC call or simulation. Enforce regional access rules, API key or JWT/KYC claims, per-caller rate limits, or HTTP 402 micropayments.',
    code: `import type { GatewayHooks } from '../types';

// Register in cloudflare/src/hooks/index.ts (CUSTOM_HOOKS).
// Full production recipe: createX402MicropaymentHook(...) verifies PAYMENT-SIGNATURE
// against a facilitator (add "payment-signature" to CORS_EXTRA_ALLOW_HEADERS).
export const CUSTOM_HOOKS: readonly GatewayHooks[] = [
  {
    async onRequest(ctx) {
      if (ctx.route === 'submit' && !ctx.callerId) {
        const challenge = btoa(
          JSON.stringify({
            x402Version: 2,
            resource: {
              url: 'https://<your-gateway>/v1/relay/submit',
              description: 'Audren Gateway relay request',
            },
            accepts: [
              {
                scheme: 'exact',
                network: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
                amount: '10000',
                asset: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
                payTo: '<YOUR_USDC_TREASURY_PUBKEY>',
                maxTimeoutSeconds: 60,
              },
            ],
          }),
        );
        return {
          allow: false,
          status: 402,
          code: 'PAYMENT_REQUIRED',
          error: 'Attach PAYMENT-SIGNATURE or API key to submit',
          headers: { 'payment-required': challenge },
        };
      }
      return { allow: true };
    },
  },
];`,
  },
  onQuoteFee: {
    title: 'onQuoteFee: Custom Swap Bps, Flat Tolls & Partner Discounts',
    file: 'Conceptual snippet (full recipe: cloudflare/src/hooks/examples/tiered-toll.ts)',
    summary:
      'Customize fee quotes per caller tier, token mint, or target DeFi program. Charge convenience bps on swaps, flat tolls on transfers, or waive fees on your partner router.',
    code: `import { WSOL_MINT } from '@audren-xyz/sdk';
import type { GatewayHooks } from '../types';

const PARTNER_ROUTER = 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4';

// Register in cloudflare/src/hooks/index.ts (CUSTOM_HOOKS).
export const CUSTOM_HOOKS: readonly GatewayHooks[] = [
  {
    async onQuoteFee(ctx, draft) {
      if (draft.billingMode !== 'self_paying') return draft;
      // 0 bps on a partner router (keeps cost + flat floor intact)
      if (ctx.op === 'exec_escrow' && ctx.targetProgramId === PARTNER_ROUTER) {
        return {
          ...draft,
          feeBps: 0,
          requiredNetUnits: draft.minFlatFeeUnits,
        };
      }
      // Add a 0.0001 SOL flat toll only when quoting in WSOL (keep units consistent)
      if (ctx.feeMint === WSOL_MINT) {
        const extraToll = 100_000n;
        return {
          ...draft,
          flatTollUnits: draft.flatTollUnits + extraToll,
          minFlatFeeUnits: draft.minFlatFeeUnits + extraToll,
          requiredNetUnits: draft.requiredNetUnits + extraToll,
        };
      }
      return draft;
    },
  },
];`,
  },
  onBeforeBroadcast: {
    title: 'onBeforeBroadcast: OFAC Screening, Risk APIs, KYC Caps & Proof-of-Innocence',
    file: 'Conceptual snippet (recipes: screen.ts, realtime-risk-api.ts, kyc-attestation.ts, poi-verifier.ts)',
    summary:
      'Runs after slot-pinned simulation with all decoded public recipients, token account owners, delegates, close authorities, and router targets. Plug in signed OFAC snapshots, real-time vendor risk APIs (TRM, Chainalysis, Elliptic via realtime-risk-api.ts), KYC caps, or Proof-of-Innocence. Core enforces opaque 403 POLICY_DENIED on every denial.',
    code: `import type { GatewayHooks } from '../types';

// Register in cloudflare/src/hooks/index.ts (CUSTOM_HOOKS).
// Full production recipes in cloudflare/src/hooks/examples/:
//   - poi-verifier.ts: verifies tx.innocenceProof against accepted ASP roots
//   - realtime-risk-api.ts: fail-closed TRM / Chainalysis / Elliptic screening
//   - kyc-attestation.ts: per-tier public withdrawal and swap caps
export const CUSTOM_HOOKS: readonly GatewayHooks[] = [
  {
    async onBeforeBroadcast(ctx, tx) {
      // tx.involvedAddresses contains decoded SPL/Token-2022 owners,
      // delegates, closeAuthorities, recipients, and router accounts.
      if (tx.op === 'withdraw' || tx.op === 'exec_escrow') {
        if (!tx.innocenceProof || !(await verifyAspProof(tx.innocenceProof, tx))) {
          return { allow: false, status: 403, code: 'POLICY_DENIED' };
        }
      }
      return { allow: true };
    },
  },
];`,
  },
  onAfterSubmit: {
    title: 'onAfterSubmit: Billing, SIEM & R2 Audit Archival (No Raw IPs)',
    file: 'Conceptual snippet (full implementation: cloudflare/src/hooks/audit.ts)',
    summary:
      'Dispatches R2/webhook delivery asynchronously inside ctx.waitUntil() after serializing the audit record (minimal synchronous overhead). Never emits raw IPs, IP hashes, or nullifier hashes (emits callerId and country only on non-anonymous authenticated requests; anonymous requests record both as null).',
    code: `import { isSafePublicHttpsUrl } from '../config';
import type { GatewayHooks } from '../types';

// Register in cloudflare/src/hooks/index.ts (CUSTOM_HOOKS).
export const CUSTOM_HOOKS: readonly GatewayHooks[] = [
  {
    async onAfterSubmit(ctx, outcome) {
      // Full audit.ts also supports R2 AUDIT_BUCKET archival and AUDIT_WEBHOOK_AUTH.
      const url = ctx.env.AUDIT_WEBHOOK_URL?.trim();
      if (!url || !isSafePublicHttpsUrl(url)) return;
      await fetch(url, {
        method: 'POST',
        redirect: 'manual',
        signal: AbortSignal.timeout(5_000),
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          schema: 'audren-gateway-audit-v1',
          requestId: ctx.requestId,
          callerId: !ctx.anonymousIdentity && ctx.callerId ? ctx.callerId : null,
          op: outcome.op,
          status: outcome.status,
          signature: outcome.signature,
          feeMint: outcome.feeMint,
          feePaidUnits: outcome.feePaidUnits,
        }),
      });
    },
  },
];`,
  },
}

const HOLDINGS_GATE_HOOK_META = {
  title: 'Mode 3 Holdings Gate: VIP / Token-Gated Relay (>= X SOL or USDC)',
  file: 'Production drop-in recipe: cloudflare/src/hooks/examples/holdings-threshold-gate.ts',
  summary:
    'Verify a live audren-balance-proof/v2 proof from X-Audren-Holdings-Proof in pure JavaScript (@noble/curves/bls12-381, zero WASM, 1 batched Solana RPC call) to grant fee-exempt or gated relay without learning exact balances or addresses. Core automatically adds x-audren-holdings-proof to CORS when this hook is registered, and wallets read policy.holdingsGate from /v1/info to prove via deriveGatewayHoldingsChallenge() + prover.proveThresholdBalanceFromStore(). Privacy boundary: live NullifierPDA unspentness shares backing note nullifiers with the Gateway; users can rotate the note via a private self-transfer to isolate future spends.',
}

function isValidBase58Pubkey(raw: string): boolean {
  const trimmed = raw.trim()
  if (!trimmed) return false
  try {
    return base58Decode(trimmed).byteLength === 32
  } catch {
    return false
  }
}

function isValidTestGatewayUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw.trim())
    if (parsed.username || parsed.password || parsed.search || parsed.hash) return false
    // URL query handoff (?gateway=) strictly requires https:// (enter http://localhost manually inside "Use your own gateway")
    return parsed.protocol === 'https:'
  } catch {
    return false
  }
}

export function GatewaysExperience() {
  const router = useRouter()

  const [workerName, setWorkerName] = useState('my-audren-gateway')
  const [cluster, setCluster] = useState<'mainnet' | 'devnet'>('mainnet')
  const [programId, setProgramId] = useState<string>(AUDREN.programId)
  const [allowedPools, setAllowedPools] = useState('0')

  const [feeModel, setFeeModel] = useState<FeeModel>('hybrid')
  const [feeOwnerPubkey, setFeeOwnerPubkey] = useState('')
  const [swapWithdrawBps, setSwapWithdrawBps] = useState('25')
  const [maxFeeBps, setMaxFeeBps] = useState('450')
  const [costMultiplierBps, setCostMultiplierBps] = useState('11000')
  const [wsolMinLamports, setWsolMinLamports] = useState('2000000')
  const [usdcMinUnits, setUsdcMinUnits] = useState('250000')
  const [flatTollLamports, setFlatTollLamports] = useState('0')
  const [enablePriceFeed, setEnablePriceFeed] = useState(false)
  const [priceFeedUrl, setPriceFeedUrl] = useState('https://api.jup.ag/price/v3')
  const [allowOnboardingSubsidy, setAllowOnboardingSubsidy] = useState(true)

  const [blockedCountries, setBlockedCountries] = useState<string[]>([])
  const [customCountries, setCustomCountries] = useState('')
  const [blockedUsStates, setBlockedUsStates] = useState<string[]>([])
  const [customUsStates, setCustomUsStates] = useState('')
  const [blockTorExit, setBlockTorExit] = useState(false)
  const [geoFailClosed, setGeoFailClosed] = useState(true)
  const [geoBlockInfo, setGeoBlockInfo] = useState(false)
  const [enableScreening, setEnableScreening] = useState(false)
  const [screeningPubkeyHex, setScreeningPubkeyHex] = useState('')
  const [authMode, setAuthMode] = useState<AuthMode>('none')
  const [authRequired, setAuthRequired] = useState(false)
  const [requireAuthOnInfo, setRequireAuthOnInfo] = useState(false)
  const [jwtJwksUrl, setJwtJwksUrl] = useState('')
  const [jwtIssuer, setJwtIssuer] = useState('')
  const [jwtAudience, setJwtAudience] = useState('')
  const [jwtAllowedAlgs, setJwtAllowedAlgs] = useState<JwtAllowedAlgs>('EdDSA,ES256,RS256')
  const [jwtKycClaim, setJwtKycClaim] = useState(false)

  const [useSendRpc, setUseSendRpc] = useState(false)
  const [allowedTargets, setAllowedTargets] = useState('')
  const [trustedTargets, setTrustedTargets] = useState('')
  const [allowedEscrowShards, setAllowedEscrowShards] = useState('')
  const [corsOrigins, setCorsOrigins] = useState('*')
  const [corsExtraHeaders, setCorsExtraHeaders] = useState('')
  const [enableHoldingsGate, setEnableHoldingsGate] = useState(false)
  const [holdingsGateMode, setHoldingsGateMode] = useState<'sponsor_if_proven' | 'require_proof'>(
    'sponsor_if_proven',
  )
  const [holdingsGateGrantExempt, setHoldingsGateGrantExempt] = useState(true)
  const [holdingsGateAsset, setHoldingsGateAsset] = useState<'SOL' | 'USDC' | 'CUSTOM'>('SOL')
  const [holdingsGateCustomMint, setHoldingsGateCustomMint] = useState('')
  const [holdingsGateOwnershipOnly, setHoldingsGateOwnershipOnly] = useState(false)
  const [holdingsGateMin, setHoldingsGateMin] = useState('20')
  const [holdingsGateDomain, setHoldingsGateDomain] = useState('')
  const [holdingsGateBucketSec, setHoldingsGateBucketSec] = useState('300')
  const [holdingsGateRequireExpiry, setHoldingsGateRequireExpiry] = useState(true)
  const [holdingsGateMaxRootAgeSlots, setHoldingsGateMaxRootAgeSlots] = useState('500')
  const [holdingsGateMaxSubProofs, setHoldingsGateMaxSubProofs] = useState('4')
  const [holdingsGateMaxProofAgeSec, setHoldingsGateMaxProofAgeSec] = useState('600')
  const [holdingsGateRateLimitPerMin, setHoldingsGateRateLimitPerMin] = useState('30')
  const [holdingsGateVerifyPerIpPerMin, setHoldingsGateVerifyPerIpPerMin] = useState('60')

  // Advanced budgets, rate limits, webhooks & operator metadata
  const [allowMicroSubsidy, setAllowMicroSubsidy] = useState(false)
  const [maxDailySponsoredSol, setMaxDailySponsoredSol] = useState('')
  const [maxDailyExemptSol, setMaxDailyExemptSol] = useState('')
  const [maxDailyRevertBurnSol, setMaxDailyRevertBurnSol] = useState('')
  const [sponsoredPerIpHour, setSponsoredPerIpHour] = useState('')
  const [sponsoredPerIpDay, setSponsoredPerIpDay] = useState('')
  const [sponsoredCooldownSec, setSponsoredCooldownSec] = useState('')
  const [selfPayPerIp10m, setSelfPayPerIp10m] = useState('')
  const [jwtRateLimitPerMin, setJwtRateLimitPerMin] = useState('')
  const [selfPayFeeMints, setSelfPayFeeMints] = useState('')
  const [allowedPreIxRulesJson, setAllowedPreIxRulesJson] = useState('')
  const [refillMinSol, setRefillMinSol] = useState('')
  const [termsUrl, setTermsUrl] = useState('')
  const [policyUrl, setPolicyUrl] = useState('')
  const [enableAuditWebhook, setEnableAuditWebhook] = useState(false)
  const [enableAdminToken, setEnableAdminToken] = useState(false)
  const [enableR2Audit, setEnableR2Audit] = useState(false)
  const [enableRefillCron, setEnableRefillCron] = useState(false)
  const [enableLookaheadCron, setEnableLookaheadCron] = useState(false)

  const [activeOutputTab, setActiveOutputTab] = useState<'wrangler' | 'commands' | 'devvars'>('wrangler')
  const [activeHookTab, setActiveHookTab] = useState<HookTab>('onRequest')
  const [copiedId, setCopiedId] = useState<string | null>(null)
  const [testGatewayUrl, setTestGatewayUrl] = useState('')
  const [testGatewayError, setTestGatewayError] = useState<string | null>(null)
  const [activePreset, setActivePreset] = useState<'starter' | 'vip' | 'devnet' | 'institutional' | null>(null)
  const [generatedHotKey, setGeneratedHotKey] = useState<{
    pubkeyB58: string
    secretsJson: string
    solanaKeygenJson: string
  } | null>(null)

  const handleGenerateHotKeypair = () => {
    const seed32 = crypto.getRandomValues(new Uint8Array(32))
    const pubkey = ed25519.getPublicKey(seed32)
    const keypair64 = new Uint8Array(64)
    keypair64.set(seed32, 0)
    keypair64.set(pubkey, 32)
    setGeneratedHotKey({
      pubkeyB58: base58Encode(pubkey),
      secretsJson: JSON.stringify([toBase64(seed32)]),
      solanaKeygenJson: JSON.stringify(Array.from(keypair64)),
    })
  }

  const handleDownloadHotKeypair = () => {
    if (!generatedHotKey) return
    const blob = new Blob([generatedHotKey.solanaKeygenJson + '\n'], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `audren-gateway-key-${generatedHotKey.pubkeyB58.slice(0, 6)}.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  const applyPreset = (preset: 'starter' | 'vip' | 'devnet' | 'institutional') => {
    setActivePreset(preset)
    // Reset ALL policy builder fields cleanly so no stale overrides survive preset switches
    setProgramId(AUDREN.programId)
    setAllowedPools('0')
    setFeeOwnerPubkey('')
    setSwapWithdrawBps('25')
    setMaxFeeBps('450')
    setCostMultiplierBps('11000')
    setWsolMinLamports('2000000')
    setUsdcMinUnits('250000')
    setFlatTollLamports('0')
    setEnablePriceFeed(false)
    setPriceFeedUrl('https://api.jup.ag/price/v3')
    setBlockedCountries([])
    setCustomCountries('')
    setBlockedUsStates([])
    setCustomUsStates('')
    setBlockTorExit(false)
    setGeoFailClosed(true)
    setGeoBlockInfo(false)
    setEnableScreening(false)
    setScreeningPubkeyHex('')
    setAuthMode('none')
    setAuthRequired(false)
    setRequireAuthOnInfo(false)
    setJwtJwksUrl('')
    setJwtIssuer('')
    setJwtAudience('')
    setJwtAllowedAlgs('EdDSA,ES256,RS256')
    setJwtKycClaim(false)
    setUseSendRpc(false)
    setAllowedTargets('')
    setTrustedTargets('')
    setAllowedEscrowShards('')
    setCorsOrigins('*')
    setCorsExtraHeaders('')
    setEnableHoldingsGate(false)
    setHoldingsGateGrantExempt(true)
    setHoldingsGateAsset('SOL')
    setHoldingsGateCustomMint('')
    setHoldingsGateOwnershipOnly(false)
    setHoldingsGateMin('20')
    setHoldingsGateDomain('')
    setHoldingsGateBucketSec('300')
    setHoldingsGateRequireExpiry(true)
    setHoldingsGateMaxRootAgeSlots('500')
    setHoldingsGateMaxSubProofs('4')
    setHoldingsGateMaxProofAgeSec('600')
    setHoldingsGateRateLimitPerMin('30')
    setHoldingsGateVerifyPerIpPerMin('60')
    setAllowOnboardingSubsidy(false)
    setAllowMicroSubsidy(false)
    setMaxDailySponsoredSol('')
    setMaxDailyExemptSol('')
    setMaxDailyRevertBurnSol('')
    setSponsoredPerIpHour('')
    setSponsoredPerIpDay('')
    setSponsoredCooldownSec('')
    setSelfPayPerIp10m('')
    setJwtRateLimitPerMin('')
    setSelfPayFeeMints('')
    setAllowedPreIxRulesJson('')
    setRefillMinSol('')
    setTermsUrl('')
    setPolicyUrl('')
    setEnableAuditWebhook(false)
    setEnableAdminToken(false)
    setEnableR2Audit(false)
    setEnableRefillCron(false)
    setEnableLookaheadCron(false)

    if (preset === 'starter') {
      setWorkerName('audren-gateway')
      setCluster('mainnet')
      setFeeModel('hybrid')
      setAllowOnboardingSubsidy(true)
      setAllowMicroSubsidy(false)
      return
    }
    if (preset === 'vip') {
      setWorkerName('audren-vip-gateway')
      setCluster('mainnet')
      setFeeModel('hybrid')
      setAllowOnboardingSubsidy(true)
      setAllowMicroSubsidy(true)
      setEnableHoldingsGate(true)
      setHoldingsGateMode('sponsor_if_proven')
      setHoldingsGateAsset('SOL')
      setHoldingsGateOwnershipOnly(false)
      setHoldingsGateMin('20')
      setActiveHookTab('holdingsGate')
      return
    }
    if (preset === 'devnet') {
      setWorkerName('audren-devnet-gateway')
      setCluster('devnet')
      setFeeModel('free')
      return
    }
    // institutional
    setWorkerName('audren-gateway-prod')
    setCluster('mainnet')
    setFeeModel('hybrid')
    setCostMultiplierBps('11500')
    setUseSendRpc(true)
    setAllowOnboardingSubsidy(true)
    setAllowMicroSubsidy(true)
    setBlockedCountries(['CU', 'IR', 'KP', 'SY'])
    setEnableScreening(true)
    setAuthMode('jwt')
    setAuthRequired(true)
    setJwtKycClaim(true)
  }

  const toggleItem = (list: string[], code: string, setter: (next: string[]) => void) => {
    setter(list.includes(code) ? list.filter((c) => c !== code) : [...list, code])
  }

  // Cap at 53 chars so `${sanitizedWorkerName}-screening` stays <= 63 chars (R2 bucket name limit)
  const sanitizedWorkerName =
    workerName
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 53)
      .replace(/-+$/g, '') || 'my-audren-gateway'

  const mergedBlockedCountries = useMemo(() => {
    const extra = customCountries
      .split(',')
      .map((c) => c.trim().toUpperCase())
      .filter((c) => /^[A-Z]{2}$/.test(c))
    return Array.from(new Set([...blockedCountries, ...extra]))
  }, [blockedCountries, customCountries])

  const mergedBlockedUsStates = useMemo(() => {
    const extra = customUsStates
      .split(',')
      .map((s) => s.trim().toUpperCase())
      .filter((s) => /^[A-Z]{2}$/.test(s))
    return Array.from(new Set([...blockedUsStates, ...extra]))
  }, [blockedUsStates, customUsStates])

  const programIdError = useMemo(() => {
    const raw = programId.trim()
    if (!raw) return 'Enter a valid 32-byte Base58 Audren Program ID (or keep canonical Pool #0).'
    return isValidBase58Pubkey(raw) ? null : 'Invalid Base58 Program ID (expected a 32-byte Solana pubkey).'
  }, [programId])

  const allowedPoolsError = useMemo(() => {
    const raw = allowedPools.trim()
    if (!raw) return 'Enter at least one pool ID (for example: 0).'
    const parts = raw.split(',').map((s) => s.trim()).filter(Boolean)
    if (parts.length === 0) return 'Enter at least one non-negative integer pool ID.'
    const bad = parts.find((p) => !/^\d+$/.test(p) || BigInt(p) > 0xffff_ffffn)
    return bad ? `Invalid pool ID "${bad}" (use comma-separated u32 integers 0..4294967295).` : null
  }, [allowedPools])

  const allowedEscrowShardsError = useMemo(() => {
    const raw = allowedEscrowShards.trim()
    if (!raw) return null
    const parts = raw.split(',').map((s) => s.trim()).filter(Boolean)
    if (parts.length === 0) return 'Remove stray commas or leave blank to allow all 16 shards (0..15).'
    const bad = parts.find((p) => !/^\d{1,2}$/.test(p) || Number(p) > 15)
    return bad ? `Invalid escrow shard "${bad}" (use 1-2 digit integers 0..15, matching Gateway config validation).` : null
  }, [allowedEscrowShards])

  const selfPayFeeMintsError = useMemo(() => {
    const raw = selfPayFeeMints.trim()
    if (!raw) return null
    const parts = raw.split(',').map((s) => s.trim()).filter(Boolean)
    if (parts.length === 0) return 'Remove stray commas or leave blank.'
    const bad = parts.find((p) => !isValidBase58Pubkey(p))
    return bad ? `Invalid SELF_PAY_FEE_MINTS pubkey "${bad}" (expected 32-byte Base58 Solana mint address).` : null
  }, [selfPayFeeMints])

  const feeOwnerError = useMemo(() => {
    const raw = feeOwnerPubkey.trim()
    if (!raw) return null
    return isValidBase58Pubkey(raw) ? null : 'Invalid Base58 Fee Owner pubkey (expected 32 bytes).'
  }, [feeOwnerPubkey])

  const allowedTargetsError = useMemo(() => {
    const raw = allowedTargets.trim()
    if (!raw) return null
    const parts = raw.split(',').map((s) => s.trim()).filter(Boolean)
    if (parts.length === 0) return 'Remove stray commas or clear the field to allow all target programs.'
    const bad = parts.find((p) => !isValidBase58Pubkey(p))
    return bad ? `Invalid Solana program address "${bad}". Check for typos.` : null
  }, [allowedTargets])

  const trustedTargetsError = useMemo(() => {
    const raw = trustedTargets.trim()
    if (!raw) return null
    const parts = raw.split(',').map((s) => s.trim()).filter(Boolean)
    if (parts.length === 0) return 'Remove stray commas or clear the field to keep the default audited router set.'
    const bad = parts.find((p) => !isValidBase58Pubkey(p))
    return bad ? `Invalid trusted Solana program address "${bad}". Check for typos.` : null
  }, [trustedTargets])

  const priceFeedUrlError = useMemo(() => {
    if (!(cluster === 'mainnet' && (feeModel === 'onchain' || feeModel === 'hybrid') && enablePriceFeed)) {
      return null
    }
    const raw = priceFeedUrl.trim()
    if (!raw) return 'Enter a valid HTTPS price feed URL or uncheck the live price feed.'
    try {
      const u = new URL(raw)
      if (u.protocol !== 'https:') return 'PRICE_FEED_URL must use https://.'
      if (u.username || u.password) {
        return 'PRICE_FEED_URL must not contain embedded username/password credentials (use secret headers or a public feed).'
      }
      const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '')
      if (
        !host ||
        host === 'localhost' ||
        host === '0.0.0.0' ||
        host === '::' ||
        host === '::1' ||
        host.endsWith('.localhost') ||
        host.endsWith('.local') ||
        host.endsWith('.internal') ||
        /^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(host) ||
        host.startsWith('::ffff:') ||
        /^f[cd][0-9a-f]{0,2}:/.test(host) ||
        /^fe[89ab][0-9a-f]?:/.test(host)
      ) {
        return 'PRICE_FEED_URL must target a public hostname (loopback and private network hosts fail closed with HTTP 503).'
      }
      return null
    } catch {
      return 'Invalid HTTPS URL for PRICE_FEED_URL.'
    }
  }, [cluster, feeModel, enablePriceFeed, priceFeedUrl])

  const screeningPubkeyError = useMemo(() => {
    if (!enableScreening) return null
    const raw = screeningPubkeyHex.trim().replace(/^0x/i, '')
    if (!raw) return null
    return /^[0-9a-fA-F]{64}$/.test(raw)
      ? null
      : 'Expected a 64-character hex Ed25519 public key (output as signingPubkeyHex by gateway-screening-publisher).'
  }, [enableScreening, screeningPubkeyHex])

  const screeningConfigWarning = useMemo(() => {
    if (!enableScreening) return null
    const cleanScreenPub = screeningPubkeyHex.trim().replace(/^0x/i, '')
    if (!cleanScreenPub) {
      return 'Paste your 64-hex Ed25519 signingPubkeyHex before deploying (deploying with the <YOUR_ED25519_SIGNING_PUBKEY_HEX> placeholder fails closed with 503 POLICY_ERROR).'
    }
    return null
  }, [enableScreening, screeningPubkeyHex])

  const jwtConfigWarning = useMemo(() => {
    const eff = feeModel === 'offchain' && authMode === 'none' ? 'apikey' : authMode
    if (eff !== 'jwt' && eff !== 'either') return null
    const jwks = jwtJwksUrl.trim()
    const iss = jwtIssuer.trim()
    const aud = jwtAudience.trim()
    if (jwks && !jwks.startsWith('https://')) return 'JWT_JWKS_URL must use https://.'
    if (iss && !iss.startsWith('https://')) return 'JWT_ISSUER must use https://.'
    if (!jwks || !iss || !aud) {
      return 'Fill in JWT_JWKS_URL, JWT_ISSUER, and JWT_AUDIENCE before deploying (JWT auth requires explicit issuer and audience claims; placeholders fail closed).'
    }
    return null
  }, [feeModel, authMode, jwtJwksUrl, jwtIssuer, jwtAudience])

  const numericConfigWarnings = useMemo(() => {
    const issues: string[] = []
    const checkSolAmount = (raw: string, label: string, maxSol: number) => {
      const s = raw.trim()
      if (!s) return
      if (!/^\d+(?:\.\d+)?$/.test(s)) {
        issues.push(`${label} must be a non-negative decimal SOL amount (got "${s}").`)
        return
      }
      const [whole, fracRaw = ''] = s.split('.')
      const fracTrimmed = fracRaw.replace(/0+$/, '')
      if (fracTrimmed.length > 9) {
        issues.push(`${label} exceeds 9 decimal places / 1 lamport precision (got "${s}").`)
        return
      }
      const lamports = BigInt(whole!) * 1_000_000_000n + BigInt(fracTrimmed.padEnd(9, '0'))
      if (lamports > BigInt(maxSol) * 1_000_000_000n) {
        issues.push(`${label} exceeds safe bound (${maxSol} SOL).`)
      }
    }
    const checkUint = (raw: string, label: string, minVal: number, maxVal: number) => {
      const s = raw.trim()
      if (!s) return
      if (!/^\d+$/.test(s)) {
        issues.push(`${label} must be a whole integer (got "${s}").`)
        return
      }
      const n = Number(s)
      if (!Number.isSafeInteger(n) || n < minVal || n > maxVal) {
        issues.push(`${label} must be between ${minVal} and ${maxVal}.`)
      }
    }
    const checkU64BaseUnits = (raw: string, label: string) => {
      const s = raw.trim()
      if (!s) return
      if (!/^(0|[1-9]\d*)$/.test(s)) {
        issues.push(`${label} must be a canonical non-negative integer in base units (got "${s}").`)
        return
      }
      if (BigInt(s) > 18_446_744_073_709_551_615n) {
        issues.push(`${label} exceeds u64 max (18446744073709551615).`)
      }
    }
    if (feeModel === 'onchain' || feeModel === 'hybrid') {
      checkUint(swapWithdrawBps, 'FEE_SCHEDULE bps', 0, 2_000)
      checkUint(maxFeeBps, 'FEE_SCHEDULE maxFeeBps', 1, 5_000)
      checkUint(costMultiplierBps, 'FEE_SCHEDULE costMultiplierBps', 10_000, 50_000)
      checkU64BaseUnits(wsolMinLamports, 'WSOL minFeeBaseUnits')
      checkU64BaseUnits(usdcMinUnits, 'USDC minFeeBaseUnits')
      checkU64BaseUnits(flatTollLamports, 'WSOL flatTollBaseUnits')
      // Codex R4 M8: Resolve the exact effective defaults used by `generatedWrangler` BEFORE
      // checking `bps <= maxFeeBps` so setting bps=500 with a blank maxFeeBps (default 450)
      // fails validation instead of silently emitting an invalid schedule that Gateway rejects.
      const bpsTrim = swapWithdrawBps.trim()
      const maxTrim = maxFeeBps.trim()
      const effectiveBps = /^\d+$/.test(bpsTrim) ? Number(bpsTrim) : 0
      const effectiveMaxBps = /^\d+$/.test(maxTrim) ? Number(maxTrim) : 450
      if (effectiveBps > effectiveMaxBps) {
        issues.push(
          `FEE_SCHEDULE bps (${effectiveBps}) cannot exceed maxFeeBps (${effectiveMaxBps}). Lower bps or raise maxFeeBps.`,
        )
      }
    }
    checkSolAmount(maxDailySponsoredSol, 'MAX_DAILY_SPONSORED_SOL', 1000)
    checkSolAmount(maxDailyExemptSol, 'MAX_DAILY_EXEMPT_SOL', 1000)
    checkSolAmount(maxDailyRevertBurnSol, 'MAX_DAILY_REVERT_BURN_SOL', 100)
    checkSolAmount(refillMinSol, 'REFILL_MIN_SOL', 100)
    checkUint(sponsoredPerIpHour, 'SPONSORED_PER_IP_PER_HOUR', 0, 10_000)
    checkUint(sponsoredPerIpDay, 'SPONSORED_PER_IP_PER_DAY', 0, 100_000)
    checkUint(sponsoredCooldownSec, 'SPONSORED_COOLDOWN_SEC', 0, 3_600)
    checkUint(selfPayPerIp10m, 'SELF_PAY_PER_IP_PER_10M', 1, 10_000)
    const effectiveAuth = feeModel === 'offchain' && authMode === 'none' ? 'apikey' : authMode
    if (effectiveAuth === 'jwt' || effectiveAuth === 'either') {
      checkUint(jwtRateLimitPerMin, 'JWT_RATE_LIMIT_PER_MIN', 1, 10_000)
    }
    return issues
  }, [
    feeModel,
    authMode,
    swapWithdrawBps,
    maxFeeBps,
    costMultiplierBps,
    wsolMinLamports,
    usdcMinUnits,
    flatTollLamports,
    maxDailySponsoredSol,
    maxDailyExemptSol,
    maxDailyRevertBurnSol,
    refillMinSol,
    sponsoredPerIpHour,
    sponsoredPerIpDay,
    sponsoredCooldownSec,
    selfPayPerIp10m,
    jwtRateLimitPerMin,
  ])

  const usdcFloorWarning = useMemo(() => {
    if (feeModel !== 'onchain' && feeModel !== 'hybrid') return null
    const effectivePriceFeed = cluster === 'mainnet' && enablePriceFeed
    if (usdcMinUnits.trim() === '0' && !effectivePriceFeed) {
      return 'USDC floor is 0 with live USD price feed disabled: USDC fees will not self-price. Set a positive floor (e.g. 250000 = 0.25 USDC) or enable the Mainnet price feed.'
    }
    return null
  }, [feeModel, cluster, enablePriceFeed, usdcMinUnits])

  const preIxRulesError = useMemo(() => {
    const raw = allowedPreIxRulesJson.trim()
    if (!raw) return null
    let parsed: unknown
    try {
      parsed = JSON.parse(raw)
    } catch {
      return 'ALLOWED_PRE_IX_RULES_JSON must be valid JSON.'
    }
    if (!Array.isArray(parsed)) return 'ALLOWED_PRE_IX_RULES_JSON must be a JSON array.'
    for (let i = 0; i < parsed.length; i++) {
      const item = parsed[i]
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        return `ALLOWED_PRE_IX_RULES_JSON[${i}] must be a JSON object.`
      }
      const obj = item as Record<string, unknown>
      const programId = typeof obj.programId === 'string' ? obj.programId.trim() : ''
      let validProg = false
      try {
        validProg = programId.length > 0 && base58Decode(programId).byteLength === 32
      } catch {
        validProg = false
      }
      if (!validProg) {
        return `ALLOWED_PRE_IX_RULES_JSON[${i}].programId must be a valid 32-byte Base58 Solana program ID.`
      }
      const rawMaxLen = obj.maxDataLen
      if (typeof rawMaxLen !== 'number' || !Number.isInteger(rawMaxLen) || rawMaxLen < 1 || rawMaxLen > 512) {
        return `ALLOWED_PRE_IX_RULES_JSON[${i}].maxDataLen must be an integer between 1 and 512.`
      }
      const discRaw =
        typeof obj.discriminatorPrefixHex === 'string' ? obj.discriminatorPrefixHex.trim() : ''
      const cleanHex = discRaw.replace(/^0x/i, '')
      if (!cleanHex || cleanHex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(cleanHex)) {
        return `ALLOWED_PRE_IX_RULES_JSON[${i}].discriminatorPrefixHex must be non-empty even-length hex.`
      }
      const byteLen = cleanHex.length / 2
      if (byteLen > rawMaxLen) {
        return `ALLOWED_PRE_IX_RULES_JSON[${i}].discriminatorPrefixHex (${byteLen} B) exceeds maxDataLen (${rawMaxLen} B).`
      }
    }
    return null
  }, [allowedPreIxRulesJson])

  const blockingConfigErrors = useMemo(() => {
    return [
      programIdError,
      allowedPoolsError,
      feeOwnerError,
      allowedTargetsError,
      trustedTargetsError,
      priceFeedUrlError,
      screeningPubkeyError,
      preIxRulesError,
      allowedEscrowShardsError,
      selfPayFeeMintsError,
      ...numericConfigWarnings,
    ].filter((msg): msg is string => Boolean(msg))
  }, [
    programIdError,
    allowedPoolsError,
    feeOwnerError,
    allowedTargetsError,
    trustedTargetsError,
    priceFeedUrlError,
    screeningPubkeyError,
    preIxRulesError,
    allowedEscrowShardsError,
    selfPayFeeMintsError,
    numericConfigWarnings,
  ])

  const generatedWrangler = useMemo(() => {
    const bpsNum = /^\d+$/.test(swapWithdrawBps.trim()) ? Number(swapWithdrawBps.trim()) : 0
    const maxBpsNum = /^\d+$/.test(maxFeeBps.trim()) ? Number(maxFeeBps.trim()) : 450
    const multNum = /^\d+$/.test(costMultiplierBps.trim()) ? Number(costMultiplierBps.trim()) : 11500
    const wsolMin = /^(0|[1-9]\d*)$/.test(wsolMinLamports.trim()) ? wsolMinLamports.trim() : '2000000'
    const usdcMin = /^(0|[1-9]\d*)$/.test(usdcMinUnits.trim()) ? usdcMinUnits.trim() : '250000'
    const flatToll = /^(0|[1-9]\d*)$/.test(flatTollLamports.trim()) ? flatTollLamports.trim() : '0'

    const usdcMint =
      cluster === 'devnet'
        ? '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU'
        : 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'

    const feeSchedule =
      feeModel === 'onchain' || feeModel === 'hybrid'
        ? {
            So11111111111111111111111111111111111111112: {
              minFeeBaseUnits: wsolMin,
              flatTollBaseUnits: flatToll,
              bps: bpsNum,
              maxFeeBps: maxBpsNum,
              costMultiplierBps: multNum,
              ops: {
                transfer: { minFeeBaseUnits: wsolMin, bps: 0 },
                withdraw: { minFeeBaseUnits: wsolMin, bps: bpsNum },
                exec_escrow: { minFeeBaseUnits: wsolMin, bps: bpsNum },
              },
            },
            [usdcMint]: {
              minFeeBaseUnits: usdcMin,
              flatTollBaseUnits: '0',
              bps: bpsNum,
              maxFeeBps: maxBpsNum,
              costMultiplierBps: multNum,
              perMissingAtaBaseUnits: '300000',
              ops: {
                transfer: { minFeeBaseUnits: usdcMin, bps: 0 },
              },
            },
          }
        : {}

    const effectiveAuthMode =
      feeModel === 'offchain' && authMode === 'none' ? 'apikey' : authMode
    const effectiveAuthRequired =
      feeModel === 'offchain' ? true : effectiveAuthMode === 'none' ? false : authRequired
    const effectiveEnablePriceFeed =
      cluster === 'mainnet' && (feeModel === 'onchain' || feeModel === 'hybrid') && enablePriceFeed

    const effectiveEnableRefillCron =
      enableRefillCron &&
      (feeModel === 'onchain' || feeModel === 'hybrid') &&
      feeOwnerPubkey.trim().length === 0

    const extraHeaderList = corsExtraHeaders
      .split(',')
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean)
    if (enableHoldingsGate && !extraHeaderList.includes('x-audren-holdings-proof')) {
      extraHeaderList.push('x-audren-holdings-proof')
    }
    const mergedCorsExtraHeaders = Array.from(new Set(extraHeaderList)).join(',')
    const cleanScreenPub = screeningPubkeyHex.trim().replace(/^0x/i, '').toLowerCase()
    const cleanCorsOrigins = corsOrigins.trim() || '*'

    const cleanEscrowShards = allowedEscrowShards
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .map((s) => (/^\d{1,2}$/.test(s) && Number(s) <= 15 ? String(Number(s)) : s))
      .join(',')

    const sanitizeSolExport = (raw: string, fallback: string, maxSol: number): string => {
      const s = raw.trim()
      if (!s || !/^\d+(?:\.\d+)?$/.test(s)) return fallback
      const [whole, fracRaw = ''] = s.split('.')
      const fracTrimmed = fracRaw.replace(/0+$/, '')
      if (fracTrimmed.length > 9) return fallback
      const lamports = BigInt(whole!) * 1_000_000_000n + BigInt(fracTrimmed.padEnd(9, '0'))
      if (lamports < 0n || lamports > BigInt(maxSol) * 1_000_000_000n) return fallback
      return fracTrimmed.length > 0 ? `${whole}.${fracTrimmed}` : whole!
    }
    const sanitizeUintExport = (raw: string, minVal: number, maxVal: number): string | null => {
      const s = raw.trim()
      if (!s || !/^\d+$/.test(s)) return null
      const n = Number(s)
      if (!Number.isSafeInteger(n)) return null
      return String(Math.max(minVal, Math.min(maxVal, n)))
    }
    const cleanSponsoredHour = sanitizeUintExport(sponsoredPerIpHour, 0, 10_000)
    const cleanSponsoredDay = sanitizeUintExport(sponsoredPerIpDay, 0, 100_000)
    const cleanCooldownSec = sanitizeUintExport(sponsoredCooldownSec, 0, 3_600)
    const cleanSelfPay10m = sanitizeUintExport(selfPayPerIp10m, 1, 10_000)
    const cleanJwtRate = sanitizeUintExport(jwtRateLimitPerMin, 1, 10_000)
    const cleanMaxDailySponsored = sanitizeSolExport(
      maxDailySponsoredSol,
      cluster === 'devnet' ? '1.0' : '0.05',
      1000,
    )
    const cleanMaxDailyExempt = maxDailyExemptSol.trim()
      ? sanitizeSolExport(maxDailyExemptSol, '', 1000)
      : ''
    const cleanMaxDailyRevert = maxDailyRevertBurnSol.trim()
      ? sanitizeSolExport(maxDailyRevertBurnSol, '', 100)
      : ''
    const cleanRefillMinSol = refillMinSol.trim() ? sanitizeSolExport(refillMinSol, '', 100) : ''

    const vars: Record<string, string> = {
      CLUSTER: cluster,
      ENVIRONMENT: 'production',
      PROGRAM_ID: programId.trim() || AUDREN.programId,
      ALLOWED_POOL_IDS: allowedPools.trim() || '0',
      FEE_MODEL: feeModel,
      FEE_OWNER_PUBKEY: feeOwnerPubkey.trim(),
      FEE_SCHEDULE_JSON: JSON.stringify(feeSchedule),
      SELF_PAY_MARGIN_BPS: String(multNum),
      PRICE_FEED_URL: effectiveEnablePriceFeed ? priceFeedUrl.trim() || 'https://api.jup.ag/price/v3' : '',
      ALLOW_PUBLIC_ONBOARDING_SUBSIDY:
        feeModel === 'hybrid' && allowOnboardingSubsidy ? 'true' : 'false',
      ...(feeModel === 'hybrid' ? { ALLOW_MICRO_SUBSIDY: allowMicroSubsidy ? 'true' : 'false' } : {}),
      MAX_DAILY_SPONSORED_SOL: cleanMaxDailySponsored,
      ...(cleanMaxDailyExempt ? { MAX_DAILY_EXEMPT_SOL: cleanMaxDailyExempt } : {}),
      ...(cleanMaxDailyRevert ? { MAX_DAILY_REVERT_BURN_SOL: cleanMaxDailyRevert } : {}),
      ...(cleanSponsoredHour !== null ? { SPONSORED_PER_IP_PER_HOUR: cleanSponsoredHour } : {}),
      ...(cleanSponsoredDay !== null ? { SPONSORED_PER_IP_PER_DAY: cleanSponsoredDay } : {}),
      ...(cleanCooldownSec !== null ? { SPONSORED_COOLDOWN_SEC: cleanCooldownSec } : {}),
      ...(cleanSelfPay10m !== null ? { SELF_PAY_PER_IP_PER_10M: cleanSelfPay10m } : {}),
      ...(selfPayFeeMints.trim() ? { SELF_PAY_FEE_MINTS: selfPayFeeMints.trim() } : {}),
      BLOCKED_COUNTRIES: mergedBlockedCountries.join(','),
      BLOCKED_US_STATES: mergedBlockedUsStates.join(','),
      BLOCK_TOR_EXIT: blockTorExit ? 'true' : 'false',
      GEO_FAIL_CLOSED: geoFailClosed ? 'true' : 'false',
      ...(geoBlockInfo ? { GEO_BLOCK_INFO: 'true' } : {}),
      SCREENING_ENABLED: enableScreening ? 'true' : 'false',
      SCREENING_LIST_URL: enableScreening ? 'r2://screening/ofac-solana.json' : '',
      SCREENING_SIGNING_PUBKEY_HEX: enableScreening
        ? cleanScreenPub || '<YOUR_ED25519_SIGNING_PUBKEY_HEX>'
        : '',
      SCREENING_MAX_AGE_SEC: '86400',
      AUTH_MODE: effectiveAuthMode,
      AUTH_REQUIRED: effectiveAuthRequired ? 'true' : 'false',
      ...(requireAuthOnInfo && effectiveAuthMode !== 'none'
        ? { REQUIRE_AUTH_ON_INFO: 'true' }
        : {}),
      ...(effectiveAuthMode === 'jwt' || effectiveAuthMode === 'either'
        ? {
            JWT_JWKS_URL: jwtJwksUrl.trim() || 'https://<your-idp>/.well-known/jwks.json',
            JWT_ISSUER: jwtIssuer.trim() || 'https://<your-idp>',
            JWT_AUDIENCE: jwtAudience.trim() || sanitizedWorkerName,
            JWT_ALLOWED_ALGS: jwtAllowedAlgs,
            ...(cleanJwtRate !== null ? { JWT_RATE_LIMIT_PER_MIN: cleanJwtRate } : {}),
            ...(jwtKycClaim ? { JWT_REQUIRED_CLAIMS_JSON: JSON.stringify({ kyc_verified: true }) } : {}),
          }
        : {}),
      ALLOWED_TARGET_PROGRAMS: allowedTargets.trim(),
      ...(trustedTargets.trim() ? { TRUSTED_TARGET_PROGRAMS: trustedTargets.trim() } : {}),
      ...(cleanEscrowShards ? { ALLOWED_ESCROW_SHARDS: cleanEscrowShards } : {}),
      ...(allowedPreIxRulesJson.trim()
        ? { ALLOWED_PRE_IX_RULES_JSON: allowedPreIxRulesJson.trim() }
        : {}),
      CORS_ORIGINS: cleanCorsOrigins,
      ...(mergedCorsExtraHeaders ? { CORS_EXTRA_ALLOW_HEADERS: mergedCorsExtraHeaders } : {}),
      ...(termsUrl.trim() ? { TERMS_URL: termsUrl.trim() } : {}),
      ...(policyUrl.trim() ? { POLICY_URL: policyUrl.trim() } : {}),
      ENABLE_REFILL_CRON: effectiveEnableRefillCron ? 'true' : 'false',
      ...(effectiveEnableRefillCron && cleanRefillMinSol
        ? { REFILL_MIN_SOL: cleanRefillMinSol }
        : {}),
      ENABLE_OPEN_PAGE_LOOKAHEAD_CRON: enableLookaheadCron ? 'true' : 'false',
    }

    const r2Buckets: Array<{ binding: string; bucket_name: string }> = []
    if (enableScreening) {
      r2Buckets.push({ binding: 'SCREENING_BUCKET', bucket_name: `${sanitizedWorkerName}-screening` })
    }
    if (enableR2Audit) {
      r2Buckets.push({ binding: 'AUDIT_BUCKET', bucket_name: `${sanitizedWorkerName}-audit` })
    }

    const cfg: Record<string, unknown> = {
      $schema: './node_modules/wrangler/config-schema.json',
      name: sanitizedWorkerName,
      main: './src/index.ts',
      compatibility_date: '2026-11-01',
      minify: true,
      workers_dev: true,
      observability: { enabled: false },
      triggers: { crons: ['*/2 * * * *'] },
      durable_objects: {
        bindings: [{ name: 'RELAY_GUARD', class_name: 'RelayGuard' }],
      },
      migrations: [{ tag: 'v1', new_sqlite_classes: ['RelayGuard'] }],
      ...(r2Buckets.length > 0 ? { r2_buckets: r2Buckets } : {}),
      vars,
    }

    return `// Zero-secret Cloudflare Worker config\n// Save: gateway/cloudflare/wrangler.prod.jsonc\n// Secrets: npx --yes pnpm@10 exec wrangler secret put <NAME> --config wrangler.prod.jsonc\n${JSON.stringify(cfg, null, 2)}\n`
  }, [
    sanitizedWorkerName,
    cluster,
    programId,
    allowedPools,
    feeModel,
    feeOwnerPubkey,
    swapWithdrawBps,
    maxFeeBps,
    costMultiplierBps,
    wsolMinLamports,
    usdcMinUnits,
    flatTollLamports,
    enablePriceFeed,
    allowOnboardingSubsidy,
    allowMicroSubsidy,
    maxDailySponsoredSol,
    maxDailyExemptSol,
    maxDailyRevertBurnSol,
    sponsoredPerIpHour,
    sponsoredPerIpDay,
    sponsoredCooldownSec,
    selfPayPerIp10m,
    selfPayFeeMints,
    mergedBlockedCountries,
    mergedBlockedUsStates,
    blockTorExit,
    geoFailClosed,
    geoBlockInfo,
    enableScreening,
    screeningPubkeyHex,
    authMode,
    authRequired,
    requireAuthOnInfo,
    jwtJwksUrl,
    jwtIssuer,
    jwtAudience,
    jwtAllowedAlgs,
    jwtRateLimitPerMin,
    jwtKycClaim,
    allowedTargets,
    trustedTargets,
    priceFeedUrl,
    allowedEscrowShards,
    allowedPreIxRulesJson,
    corsOrigins,
    corsExtraHeaders,
    termsUrl,
    policyUrl,
    enableHoldingsGate,
    enableR2Audit,
    enableRefillCron,
    refillMinSol,
    enableLookaheadCron,
  ])

  const generatedCommands = useMemo(() => {
    const cfgFlag = '--config wrangler.prod.jsonc'
    const pn = 'npx --yes pnpm@10'
    const effectiveAuthMode = feeModel === 'offchain' && authMode === 'none' ? 'apikey' : authMode
    const effectiveAuthRequired =
      feeModel === 'offchain' ? true : effectiveAuthMode === 'none' ? false : authRequired
    const lines = [
      '# 1. Clone standalone Audren Gateway, install (Node >= 22.13, pnpm 10), and sign in to Cloudflare',
      'git clone https://github.com/audren-xyz/gateway.git',
      `cd gateway/cloudflare && ${pn} install --frozen-lockfile`,
      `${pn} run typecheck && ${pn} test`,
      `${pn} exec wrangler login`,
      '# Download wrangler.prod.jsonc from the previous tab into gateway/cloudflare/wrangler.prod.jsonc (gitignored)',
    ]
    if ((effectiveAuthMode === 'jwt' || effectiveAuthMode === 'either') && (!jwtJwksUrl.trim() || !jwtIssuer.trim())) {
      lines.push('# Before deploying: set real https:// JWT_JWKS_URL and JWT_ISSUER in wrangler.prod.jsonc')
    }
    if (enableHoldingsGate) {
      lines.push('# Mode 3 Holdings Gate enabled: register createHoldingsThresholdGateHook(...) in cloudflare/src/hooks/index.ts (copy snippet from the Mode 3 Holdings Gate tab below)')
    }
    if (enableScreening || enableR2Audit) {
      lines.push('')
      lines.push('# 2. Provision required R2 buckets (and signed OFAC screening snapshot BEFORE deploy if enabled)')
    }
    if (enableScreening) {
      lines.push('export SCREENING_KEY_PATH="<path-to-screening-signing-key-file>" # keep outside repo')
      lines.push('export SCREENING_SNAPSHOT_PATH="<path-to-screening-snapshot-file>" # keep outside repo')
      lines.push('umask 077 && mkdir -p "$(dirname "$SCREENING_KEY_PATH")" "$(dirname "$SCREENING_SNAPSHOT_PATH")"')
      lines.push(`${pn} exec wrangler r2 bucket create ${sanitizedWorkerName}-screening ${cfgFlag}`)
      lines.push('test -f "$SCREENING_KEY_PATH" || npx --yes @audren-xyz/gateway-screening-publisher --generate-key > "$SCREENING_KEY_PATH"')
      lines.push('node -e \'const fs=require("fs"); console.log(JSON.parse(fs.readFileSync(process.env.SCREENING_KEY_PATH,"utf8")).signingPubkeyHex)\'')
      lines.push('# Paste that 64-hex signingPubkeyHex into SCREENING_SIGNING_PUBKEY_HEX inside wrangler.prod.jsonc (never upload signingKeySeedHex to the Worker)')
      lines.push('SCREENING_SIGNING_KEY_HEX=$(node -e \'const fs=require("fs"); console.log(JSON.parse(fs.readFileSync(process.env.SCREENING_KEY_PATH,"utf8")).signingKeySeedHex)\') \\')
      lines.push('  npx --yes @audren-xyz/gateway-screening-publisher --out "$SCREENING_SNAPSHOT_PATH" --min-addresses 1')
      lines.push(`${pn} exec wrangler r2 object put ${sanitizedWorkerName}-screening/screening/ofac-solana.json --file "$SCREENING_SNAPSHOT_PATH" --content-type application/json --remote ${cfgFlag}`)
      lines.push('# Schedule refreshes within SCREENING_MAX_AGE_SEC=86400 (e.g. .github/workflows/publish-screening.yml every 6h)')
    }
    if (enableR2Audit) {
      lines.push(`${pn} exec wrangler r2 bucket create ${sanitizedWorkerName}-audit ${cfgFlag}`)
    }
    const deployStepNum = enableScreening || enableR2Audit ? 3 : 2
    lines.push('')
    lines.push(`# ${deployStepNum}. Dry-run (< 150 KiB gzip) and deploy the Worker FIRST so Cloudflare registers the service`)
    lines.push(`${pn} exec wrangler deploy --dry-run ${cfgFlag}`)
    lines.push(`${pn} exec wrangler deploy ${cfgFlag}`)
    lines.push('')
    lines.push(
      `# ${deployStepNum + 1}. Generate a dedicated hot fee-payer keypair outside the repo, fund it (~0.25 SOL; 0.02 SOL LOW_BALANCE cutoff), and attach secrets`,
    )
    lines.push('export RELAYER_KEYPAIR_PATH="<path-to-keypair-file>" # keep outside repo')
    lines.push('umask 077 && mkdir -p "$(dirname "$RELAYER_KEYPAIR_PATH")"')
    lines.push('solana-keygen new --no-bip39-passphrase -o "$RELAYER_KEYPAIR_PATH"')
    if (cluster === 'devnet') {
      lines.push('solana airdrop 1 "$(solana-keygen pubkey "$RELAYER_KEYPAIR_PATH")" --url devnet')
    } else {
      lines.push('# Transfer ~0.25 SOL on Mainnet to: solana-keygen pubkey "$RELAYER_KEYPAIR_PATH"')
    }
    lines.push(`${pn} exec wrangler secret put RELAYER_SECRETS_JSON ${cfgFlag} < "$RELAYER_KEYPAIR_PATH"`)
    lines.push(`printf '%s' "https://your-solana-${cluster}-rpc.example.com" | ${pn} exec wrangler secret put RPC_URL ${cfgFlag}`)
    if (useSendRpc) {
      lines.push('# Optional staked SWQoS / Jito / Sender landing endpoint')
      lines.push(`printf '%s' "https://your-staked-send-rpc.example.com" | ${pn} exec wrangler secret put SEND_RPC_URL ${cfgFlag}`)
      lines.push('# Optional send-host HTTP headers forwarded to SEND_RPC_URL (sendTransaction + send-host getGenesisHash; never read RPC):')
      lines.push(`# printf '%s' '{"X-API-Key":"<YOUR_SEND_RPC_KEY>"}' | ${pn} exec wrangler secret put SEND_RPC_HEADERS_JSON ${cfgFlag}`)
    }
    if (feeModel === 'onchain' || feeModel === 'hybrid') {
      lines.push(
        feeModel === 'onchain'
          ? '# Required for private transfers in onchain mode: export read-only Mode 2 FullViewingKey from an OFFLINE master seed (zero spend authority on the Worker)'
          : '# Required in hybrid mode to enable self-paying cm2 private transfers once onboarding sponsorship quota is reached (read-only Mode 2 FullViewingKey; keep master seed strictly offline)',
      )
      lines.push('# One-liner to derive RELAYER_FVK_JSON offline using @audren-xyz/sdk (uncomment both lines once ready):')
      lines.push('# FVK_JSON=$(node --input-type=module -e "import { randomBytes } from \'node:crypto\'; import { deriveKeysFromSeed, exportFullViewingKey } from \'@audren-xyz/sdk\'; const seed = randomBytes(32); console.error(\'SAVE OFFLINE SEED HEX:\', seed.toString(\'hex\')); const fvk = exportFullViewingKey(deriveKeysFromSeed(seed)); console.log(JSON.stringify({ spendPkHex: Buffer.from(fvk.spendPk).toString(\'hex\'), nkHex: Buffer.from(fvk.nk).toString(\'hex\'), xwingSeedHex: Buffer.from(fvk.xwingSeed).toString(\'hex\') }));")')
      lines.push(`# printf '%s' "$FVK_JSON" | ${pn} exec wrangler secret put RELAYER_FVK_JSON ${cfgFlag}`)
    }
    const effectiveEnablePriceFeed =
      cluster === 'mainnet' && (feeModel === 'onchain' || feeModel === 'hybrid') && enablePriceFeed
    if (effectiveEnablePriceFeed) {
      lines.push(`printf '%s' "<YOUR_PRICE_FEED_API_KEY>" | ${pn} exec wrangler secret put PRICE_FEED_API_KEY ${cfgFlag}`)
    }
    if (effectiveAuthMode === 'apikey' || effectiveAuthMode === 'either') {
      const defaultKeyFeeExempt = feeModel === 'offchain' || feeModel === 'free'
      lines.push('# Hash a fresh API key with SHA-256 and store only the hash in API_KEYS_JSON (set feeExempt: true explicitly only for sponsored/offchain partners):')
      lines.push('RAW_KEY="aud_live_$(openssl rand -hex 24)" && echo "SAVE CLIENT KEY: $RAW_KEY"')
      lines.push(`API_KEYS_JSON=$(node -e "const c=require('crypto'); const h=c.createHash('sha256').update(process.argv[1]).digest('hex'); console.log(JSON.stringify([{ keySha256Hex: h, callerId: 'partner-a', rateLimitPerMin: 120, feeExempt: ${defaultKeyFeeExempt} }]))" "$RAW_KEY")`)
      lines.push(`printf '%s' "$API_KEYS_JSON" | ${pn} exec wrangler secret put API_KEYS_JSON ${cfgFlag}`)
    }
    if (enableAuditWebhook) {
      lines.push(`printf '%s' "https://siem.example.com/audren-audit" | ${pn} exec wrangler secret put AUDIT_WEBHOOK_URL ${cfgFlag}`)
      lines.push(`printf '%s' "Bearer <YOUR_WEBHOOK_SECRET>" | ${pn} exec wrangler secret put AUDIT_WEBHOOK_AUTH ${cfgFlag}`)
    }
    if (enableAdminToken) {
      lines.push('# Enables GET /v1/stats and POST /v1/admin/refill (Bearer token)')
      lines.push('ADMIN_TOKEN="$(openssl rand -hex 32)" && echo "SAVE ADMIN TOKEN: $ADMIN_TOKEN"')
      lines.push(`printf '%s' "$ADMIN_TOKEN" | ${pn} exec wrangler secret put ADMIN_TOKEN ${cfgFlag}`)
      lines.push('# Optional isolated read-only /v1/stats token (grants GET /v1/stats without authorizing POST /v1/admin/refill):')
      lines.push('# STATS_TOKEN="$(openssl rand -hex 32)" && echo "SAVE STATS TOKEN: $STATS_TOKEN"')
      lines.push(`# printf '%s' "$STATS_TOKEN" | ${pn} exec wrangler secret put STATS_TOKEN ${cfgFlag}`)
    }
    lines.push('')
    lines.push(`# ${deployStepNum + 2}. Verify against the 24-check Gateway v1 conformance suite`)
    const conformanceArgs: string[] = []
    if ((effectiveAuthRequired || requireAuthOnInfo) && effectiveAuthMode !== 'none') {
      conformanceArgs.push(effectiveAuthMode === 'jwt' ? '--bearer "<YOUR_JWT>"' : '--api-key "$RAW_KEY"')
    }
    if (enableHoldingsGate && holdingsGateMode === 'require_proof') {
      lines.push('# Generate <YOUR_MODE3_PROOF_HEADER> via deriveGatewayHoldingsChallenge() + prover.proveThresholdBalanceFromStore() + encodeBalanceProofHeader() in @audren-xyz/sdk')
      conformanceArgs.push('--holdings-proof "<YOUR_MODE3_PROOF_HEADER>"')
    }
    if (enableScreening) {
      conformanceArgs.push('--test-blocked-address "<SANCTIONED_SOL_PUBKEY>"')
    }
    const argSuffix = conformanceArgs.length > 0 ? ` ${conformanceArgs.join(' ')}` : ''
    lines.push(
      `npx --yes @audren-xyz/gateway-conformance --url https://${sanitizedWorkerName}.<your-subdomain>.workers.dev --cluster ${cluster}${argSuffix}`,
    )
    return lines.join('\n')
  }, [
    useSendRpc,
    feeModel,
    enablePriceFeed,
    authMode,
    authRequired,
    requireAuthOnInfo,
    jwtJwksUrl,
    jwtIssuer,
    enableScreening,
    enableHoldingsGate,
    holdingsGateMode,
    enableR2Audit,
    enableAuditWebhook,
    enableAdminToken,
    sanitizedWorkerName,
    cluster,
  ])

  const generatedDevVars = useMemo(() => {
    const effectiveAuthMode = feeModel === 'offchain' && authMode === 'none' ? 'apikey' : authMode
    const effectiveEnablePriceFeed =
      cluster === 'mainnet' && (feeModel === 'onchain' || feeModel === 'hybrid') && enablePriceFeed
    const lines = [
      '# Local development secrets for `npx --yes pnpm@10 exec wrangler dev --config wrangler.prod.jsonc` (save as gateway/cloudflare/.dev.vars; gitignored)',
      'ENVIRONMENT="local"',
      `RPC_URL="https://your-solana-${cluster}-rpc.example.com"`,
      'RELAYER_SECRETS_JSON=\'["<BASE64_32_OR_64_BYTE_ED25519_KEY>"]\'',
    ]
    if (useSendRpc) {
      lines.push('SEND_RPC_URL="https://your-staked-send-rpc.example.com"')
      lines.push('# Optional headers forwarded to SEND_RPC_URL (sendTransaction + send-host getGenesisHash; never read RPC):')
      lines.push('# SEND_RPC_HEADERS_JSON=\'{"X-API-Key":"<YOUR_SEND_RPC_KEY>"}\'')
    }
    if (feeModel === 'onchain' || feeModel === 'hybrid') {
      lines.push(
        feeModel === 'onchain'
          ? '# Required for private transfers in onchain mode:'
          : '# Required in hybrid mode for self-paying cm2 private-transfer fallback once onboarding quota is exhausted:',
      )
      lines.push('# RELAYER_FVK_JSON=\'{"spendPkHex":"...","nkHex":"...","xwingSeedHex":"..."}\'')
    }
    if (effectiveEnablePriceFeed) {
      lines.push('PRICE_FEED_API_KEY="<YOUR_PRICE_FEED_API_KEY>"')
    }
    if (effectiveAuthMode === 'apikey' || effectiveAuthMode === 'either') {
      const defaultKeyFeeExempt = feeModel === 'offchain' || feeModel === 'free'
      lines.push(`API_KEYS_JSON='[{"keySha256Hex":"<64_HEX_SHA256>","callerId":"local-dev","rateLimitPerMin":120,"feeExempt":${defaultKeyFeeExempt}}]'`)
    }
    if (enableAuditWebhook) {
      lines.push('AUDIT_WEBHOOK_URL="https://siem.example.com/audren-audit"')
      lines.push('AUDIT_WEBHOOK_AUTH="Bearer <YOUR_WEBHOOK_SECRET>"')
    }
    if (enableAdminToken) {
      lines.push('ADMIN_TOKEN="local-dev-admin-token"')
      lines.push('# Optional read-only stats token (grants GET /v1/stats without authorizing /v1/admin/refill):')
      lines.push('# STATS_TOKEN="local-dev-readonly-stats-token"')
    }
    return `${lines.join('\n')}\n`
  }, [
    cluster,
    useSendRpc,
    feeModel,
    enablePriceFeed,
    authMode,
    enableAuditWebhook,
    enableAdminToken,
  ])

  const copyText = (id: string, text: string) => {
    void navigator.clipboard
      ?.writeText(text)
      .then(() => {
        setCopiedId(id)
        setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1600)
      })
      .catch(() => {})
  }

  const downloadWrangler = () => {
    const blob = new Blob([generatedWrangler], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'wrangler.prod.jsonc'
    a.click()
    URL.revokeObjectURL(url)
  }

  const handleOpenInVault = () => {
    const trimmed = testGatewayUrl.trim()
    if (!isValidTestGatewayUrl(trimmed)) {
      setTestGatewayError('Enter a valid https:// gateway URL (no query or hash); enter http://localhost directly in the Web Vault.')
      return
    }
    setTestGatewayError(null)
    let targetCluster = cluster
    try {
      const host = new URL(trimmed).hostname.toLowerCase()
      if (host === 'devnet-gateway.audren.xyz' || host.startsWith('devnet-') || host.startsWith('devnet.')) {
        targetCluster = 'devnet'
      } else if (host === 'gateway.audren.xyz') {
        targetCluster = 'mainnet'
      }
    } catch {
      // keep builder cluster
    }
    router.push(`/demo/?gateway=${encodeURIComponent(trimmed)}&cluster=${targetCluster}`)
  }

  const holdingsGateMintError = useMemo(() => {
    if (holdingsGateAsset !== 'CUSTOM') return null
    const raw = holdingsGateCustomMint.trim()
    if (!raw) return null
    try {
      const decoded = base58Decode(raw)
      if (decoded.byteLength !== 32) {
        return 'Invalid Solana token mint address. Paste a full Base58 mint address (32 to 44 characters).'
      }
      return null
    } catch {
      return 'Invalid Solana token mint address (check for typos or invalid characters like 0, O, I, l).'
    }
  }, [holdingsGateAsset, holdingsGateCustomMint])

  const normalizeHoldingsDomain = (rawInput: string) =>
    rawInput
      .trim()
      .replace(/^[a-z][a-z0-9+.-]*:\/\//i, '')
      .replace(/[/?#].*$/, '')
      .replace(/[^\x21-\x7e]/g, '')
      .toLowerCase()

  const holdingsGateDomainError = useMemo(() => {
    const raw = holdingsGateDomain.trim()
    if (!raw) return null
    const norm = normalizeHoldingsDomain(raw)
    if (norm.length > 128) {
      return `verifierDomain is ${norm.length} ASCII bytes; maximum allowed by createHoldingsThresholdGateHook is 128 bytes.`
    }
    return null
  }, [holdingsGateDomain])

  const holdingsGateDomainWarning = useMemo(() => {
    const raw = holdingsGateDomain.trim()
    if (!raw) {
      return enableHoldingsGate
        ? `Set verifierDomain to your exact deployed hostname (e.g. "${sanitizedWorkerName}.your-subdomain.workers.dev" or "gateway.yourdomain.com") before deploying; placeholder domains are rejected by the SDK verifier domain check.`
        : null
    }
    if (/:\/\/|[/?#]/.test(raw)) {
      const stripped = normalizeHoldingsDomain(raw)
      return `Normalized to bare hostname "${stripped || `${sanitizedWorkerName}.<your-subdomain>.workers.dev`}" (no scheme, path, query, or hash).`
    }
    if (/\s/.test(raw)) {
      return 'Spaces removed: verifierDomain must be a bare ASCII hostname.'
    }
    const norm = normalizeHoldingsDomain(raw)
    if (norm.includes('<') || norm.includes('>')) {
      return 'Replace angle-bracket placeholders with your exact deployed hostname.'
    }
    return null
  }, [enableHoldingsGate, holdingsGateDomain, sanitizedWorkerName])

  const holdingsGateThresholdError = useMemo(() => {
    if (holdingsGateOwnershipOnly) return null
    const cleanMin = holdingsGateMin.trim()
    if (!cleanMin) return 'Enter a positive threshold (or check "Token ownership only" for >= 1 base unit).'
    if (cleanMin.includes(',')) {
      return 'Omit commas and use a period (.) for decimals (e.g. 0.5).'
    }
    const decimals = holdingsGateAsset === 'SOL' ? 9 : holdingsGateAsset === 'USDC' ? 6 : 0
    if (decimals === 0) {
      if (!/^\d+$/.test(cleanMin)) return 'For a custom mint, enter a whole integer in base units (e.g. 1000000).'
      const val = BigInt(cleanMin)
      if (val < 1n || val > 0xffff_ffff_ffff_ffffn) return 'Base units must be at least 1 and within Solana maximum token supply.'
      return null
    }
    if (!/^\d*(?:\.\d+)?$/.test(cleanMin) || cleanMin === '.') {
      return `Enter a positive number in ${holdingsGateAsset} (e.g. ${holdingsGateAsset === 'SOL' ? '20' : '300'}).`
    }
    const [wholePart = '0', fracPart = ''] = cleanMin.split('.')
    if (fracPart.length > decimals) {
      return `Maximum ${decimals} decimal places for ${holdingsGateAsset}.`
    }
    const val = BigInt(`${wholePart || '0'}${fracPart.padEnd(decimals, '0')}`)
    if (val < 1n || val > 0xffff_ffff_ffff_ffffn) return 'Threshold must be greater than 0 and within Solana maximum token supply.'
    return null
  }, [holdingsGateAsset, holdingsGateMin, holdingsGateOwnershipOnly])

  const holdingsGateBucketSecError = useMemo(() => {
    const raw = holdingsGateBucketSec.trim()
    if (!raw) return null
    if (!/^\d+$/.test(raw)) {
      return 'Must be 0 (custom expectedChallenge callback) or a whole integer >= 60 seconds (blank uses default 3600).'
    }
    const val = Number(raw)
    if (!Number.isSafeInteger(val) || (val > 0 && val < 60)) {
      return 'Must be 0 (custom expectedChallenge callback) or >= 60 seconds (values 1..59 are rejected by the hook).'
    }
    return null
  }, [holdingsGateBucketSec])

  const holdingsGateMaxRootAgeError = useMemo(() => {
    const raw = holdingsGateMaxRootAgeSlots.trim()
    if (!raw) return null
    if (!/^\d+$/.test(raw)) {
      return 'Must be a non-negative whole integer >= 0 (0 = current slot only; leave blank to disable maxRootAgeSlots).'
    }
    const val = Number(raw)
    if (!Number.isSafeInteger(val) || val < 0) {
      return 'Must be a non-negative whole integer >= 0 (0 = current slot only; leave blank to disable maxRootAgeSlots).'
    }
    return null
  }, [holdingsGateMaxRootAgeSlots])

  const holdingsGateMaxSubProofsError = useMemo(() => {
    const raw = holdingsGateMaxSubProofs.trim()
    if (!raw) return null
    if (!/^\d+$/.test(raw)) return 'Must be a whole integer between 1 and 8.'
    const val = Number(raw)
    if (!Number.isSafeInteger(val) || val < 1 || val > 8) {
      return 'Must be between 1 and 8 (enforced by createHoldingsThresholdGateHook).'
    }
    return null
  }, [holdingsGateMaxSubProofs])

  const holdingsGateMaxProofAgeError = useMemo(() => {
    const raw = holdingsGateMaxProofAgeSec.trim()
    if (!raw) return null
    if (!/^\d+$/.test(raw)) {
      return 'Must be a positive whole integer >= 1 (or leave blank to disable maxProofAgeSec).'
    }
    const val = Number(raw)
    if (!Number.isSafeInteger(val) || val < 1) {
      return 'Must be a positive whole integer >= 1 (or leave blank to disable maxProofAgeSec).'
    }
    return null
  }, [holdingsGateMaxProofAgeSec])

  const holdingsGateRateLimitError = useMemo(() => {
    const raw = holdingsGateRateLimitPerMin.trim()
    if (!raw) return null
    if (!/^\d+$/.test(raw)) return 'Must be a positive whole integer >= 1 (blank uses default 30).'
    const val = Number(raw)
    if (!Number.isSafeInteger(val) || val < 1) {
      return 'Must be a positive whole integer >= 1 (blank uses default 30).'
    }
    return null
  }, [holdingsGateRateLimitPerMin])

  const effectiveDefaultVerifyPerIp = useMemo(() => {
    const rawRate = holdingsGateRateLimitPerMin.trim()
    const parsedRate =
      /^\d+$/.test(rawRate) && Number.isSafeInteger(Number(rawRate)) && Number(rawRate) >= 1
        ? Number(rawRate)
        : 30
    return Math.max(60, parsedRate * 2)
  }, [holdingsGateRateLimitPerMin])

  const holdingsGateVerifyPerIpError = useMemo(() => {
    const raw = holdingsGateVerifyPerIpPerMin.trim()
    if (!raw) return null
    if (!/^\d+$/.test(raw) || !Number.isSafeInteger(Number(raw))) {
      return `Must be a non-negative whole integer >= 0 (0 disables IP pre-pairing limit; blank uses default ${effectiveDefaultVerifyPerIp} = max(60, 2x rateLimitPerMin)).`
    }
    return null
  }, [holdingsGateVerifyPerIpPerMin, effectiveDefaultVerifyPerIp])

  const holdingsGateHookErrors = useMemo(() => {
    return [
      holdingsGateMintError,
      holdingsGateDomainError,
      holdingsGateThresholdError,
      holdingsGateBucketSecError,
      holdingsGateMaxRootAgeError,
      holdingsGateMaxSubProofsError,
      holdingsGateMaxProofAgeError,
      holdingsGateRateLimitError,
      holdingsGateVerifyPerIpError,
    ].filter((err): err is string => Boolean(err))
  }, [
    holdingsGateMintError,
    holdingsGateDomainError,
    holdingsGateThresholdError,
    holdingsGateBucketSecError,
    holdingsGateMaxRootAgeError,
    holdingsGateMaxSubProofsError,
    holdingsGateMaxProofAgeError,
    holdingsGateRateLimitError,
    holdingsGateVerifyPerIpError,
  ])

  const dynamicHoldingsGateCode = useMemo(() => {
    const usdcMint =
      cluster === 'devnet'
        ? '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU'
        : 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'
    const decimals = holdingsGateAsset === 'SOL' ? 9 : holdingsGateAsset === 'USDC' ? 6 : 0
    const defaultLabel =
      holdingsGateAsset === 'SOL'
        ? '20 SOL (fallback: fix threshold input above)'
        : holdingsGateAsset === 'USDC'
          ? '300 USDC (fallback: fix threshold input above)'
          : '1 base unit (fallback: fix threshold input above)'
    const cleanMin = holdingsGateMin.trim()
    let baseUnitsStr = holdingsGateOwnershipOnly
      ? '1n'
      : holdingsGateAsset === 'SOL'
        ? '20_000_000_000n'
        : holdingsGateAsset === 'USDC'
          ? '300_000_000n'
          : '1n'
    let effectiveMinLabel = holdingsGateOwnershipOnly
      ? '1 base unit (token ownership, amount hidden)'
      : defaultLabel
    if (!holdingsGateOwnershipOnly) {
      if (decimals === 0 && /^\d+$/.test(cleanMin)) {
        const val = BigInt(cleanMin)
        if (val > 0n && val <= 0xffff_ffff_ffff_ffffn) {
          baseUnitsStr = `${val.toString()}n`
          effectiveMinLabel = `${cleanMin} base units`
        }
      } else if (decimals > 0 && /^\d*(?:\.\d+)?$/.test(cleanMin) && cleanMin !== '.') {
        const [wholePart = '0', fracPart = ''] = cleanMin.split('.')
        if (fracPart.length <= decimals) {
          const val = BigInt(`${wholePart || '0'}${fracPart.padEnd(decimals, '0')}`)
          if (val > 0n && val <= 0xffff_ffff_ffff_ffffn) {
            baseUnitsStr = `${val.toString()}n`
            effectiveMinLabel = `${cleanMin} ${holdingsGateAsset}`
          }
        }
      }
    }
    const mintImport = holdingsGateAsset === 'SOL' ? `import { WSOL_MINT } from '@audren-xyz/sdk';\n` : ''
    const trimmedCustomMint = holdingsGateCustomMint.trim()
    const customMintValid = Boolean(trimmedCustomMint) && !holdingsGateMintError
    const mintExpr =
      holdingsGateAsset === 'SOL'
        ? 'WSOL_MINT'
        : holdingsGateAsset === 'USDC'
          ? `'${usdcMint}'`
          : JSON.stringify(customMintValid ? trimmedCustomMint : '<YOUR_SPL_OR_TOKEN2022_MINT_BASE58>')
    const rawDomain = normalizeHoldingsDomain(holdingsGateDomain)
    const cleanDomain = rawDomain || `${sanitizedWorkerName}.<your-subdomain>.workers.dev`
    const tierLabel =
      holdingsGateAsset === 'SOL'
        ? 'vip_sol'
        : holdingsGateAsset === 'USDC'
          ? 'vip_usdc'
          : 'vip_token'
    const modeComment =
      holdingsGateMode === 'require_proof'
        ? 'gates /v1/relay/submit by default (pass protectedRoutes to also gate /v1/fee-quote)'
        : 'applies to /v1/fee-quote and /v1/relay/submit'
    const effGrantExempt = holdingsGateMode === 'sponsor_if_proven' ? true : holdingsGateGrantExempt
    const parseStrictUint = (raw: string): number | null => {
      const s = raw.trim()
      if (!/^\d+$/.test(s)) return null
      const n = Number(s)
      return Number.isSafeInteger(n) ? n : null
    }
    const bucketSecNum = parseStrictUint(holdingsGateBucketSec)
    const maxRootAgeNum = parseStrictUint(holdingsGateMaxRootAgeSlots)
    const maxSubProofsNum = parseStrictUint(holdingsGateMaxSubProofs)
    const maxProofAgeNum = parseStrictUint(holdingsGateMaxProofAgeSec)
    const rateLimitNum = parseStrictUint(holdingsGateRateLimitPerMin)
    const verifyPerIpNum = parseStrictUint(holdingsGateVerifyPerIpPerMin)

    const firstPoolId = (() => {
      const firstToken = allowedPools
        .split(',')
        .map((s) => s.trim())
        .find((s) => /^\d+$/.test(s))
      const parsed = firstToken ? Number.parseInt(firstToken, 10) : 0
      return Number.isSafeInteger(parsed) && parsed > 0 && parsed <= 0xffff_ffff ? parsed : 0
    })()

    const optionLines: string[] = [
      `    mint: ${mintExpr},`,
      `    minThreshold: ${baseUnitsStr}, // >= ${effectiveMinLabel}`,
      `    verifierDomain: ${JSON.stringify(cleanDomain)},`,
      `    mode: '${holdingsGateMode}', // ${modeComment}`,
      `    grantFeeExempt: ${effGrantExempt ? 'true' : 'false'},`,
      `    tierLabel: '${tierLabel}',`,
    ]
    if (firstPoolId > 0) {
      optionLines.push(`    poolId: ${firstPoolId},`)
    }
    if (effGrantExempt) {
      optionLines.push(`    maxSimulatedCostLamports: 15_000_000n, // rent-arbitrage guard`)
    }
    if (bucketSecNum !== null && bucketSecNum >= 60) {
      optionLines.push(`    challengeBucketSec: ${bucketSecNum},`)
    } else if (bucketSecNum === 0) {
      optionLines.push(
        `    // Custom challenge mode (fails closed until you return a 64-hex challenge):`,
        `    expectedChallenge: async (_ctx) => { throw new Error('Implement custom 64-hex challenge'); },`,
      )
    }
    optionLines.push(`    requireExpiry: ${holdingsGateRequireExpiry ? 'true' : 'false'},`)
    if (maxRootAgeNum !== null && maxRootAgeNum >= 0) {
      optionLines.push(`    maxRootAgeSlots: ${maxRootAgeNum},`)
    }
    if (maxSubProofsNum !== null && maxSubProofsNum >= 1 && maxSubProofsNum <= 8) {
      optionLines.push(`    maxSubProofs: ${maxSubProofsNum},`)
    }
    if (maxProofAgeNum !== null && maxProofAgeNum > 0) {
      optionLines.push(`    maxProofAgeSec: ${maxProofAgeNum},`)
    }
    if (rateLimitNum !== null && rateLimitNum >= 1) {
      optionLines.push(`    rateLimitPerMin: ${rateLimitNum},`)
    }
    if (verifyPerIpNum !== null && verifyPerIpNum >= 0) {
      optionLines.push(`    maxVerifyAttemptsPerIpPerMin: ${verifyPerIpNum},`)
    }
    return `${mintImport}import type { GatewayHooks } from '../types';
import { createHoldingsThresholdGateHook } from './examples/holdings-threshold-gate';

// Register in cloudflare/src/hooks/index.ts (CUSTOM_HOOKS).
// Gateway core automatically allows x-audren-holdings-proof in CORS whenever this hook is registered.
export const CUSTOM_HOOKS: readonly GatewayHooks[] = [
  createHoldingsThresholdGateHook({
${optionLines.join('\n')}
  }),
];`
  }, [
    cluster,
    allowedPools,
    holdingsGateAsset,
    holdingsGateCustomMint,
    holdingsGateMintError,
    holdingsGateOwnershipOnly,
    holdingsGateMin,
    holdingsGateDomain,
    holdingsGateMode,
    holdingsGateGrantExempt,
    holdingsGateBucketSec,
    holdingsGateRequireExpiry,
    holdingsGateMaxRootAgeSlots,
    holdingsGateMaxSubProofs,
    holdingsGateMaxProofAgeSec,
    holdingsGateRateLimitPerMin,
    holdingsGateVerifyPerIpPerMin,
    sanitizedWorkerName,
  ])

  const currentHook =
    activeHookTab === 'holdingsGate'
      ? { ...HOLDINGS_GATE_HOOK_META, code: dynamicHoldingsGateCode }
      : HOOK_EXAMPLES[activeHookTab]

  const activeOutputText =
    activeOutputTab === 'wrangler'
      ? generatedWrangler
      : activeOutputTab === 'commands'
        ? generatedCommands
        : generatedDevVars

  return (
    <div className={`page-shell ${shell.page}`}>
      <SiteHeader current="gateways" />

      <main>
        {/* HERO */}
        <section className={shell.hero}>
          <div className="container">
          <Link href="/" className={shell.backLink}>
            <ArrowLeft size={13} /> audren.xyz
          </Link>
          <div className={shell.heroSingle}>
            <h1>Run an Audren Gateway on your own rules, or transact with none.</h1>
            <p className={shell.heroLead}>
              On Solana, every transaction needs a fee payer for network fees and account rent. An
              Audren Gateway pays those fees on your behalf so your main public wallet stays off the
              transaction while your spending keys never leave your device. Gateways are 100%
              optional, non-custodial, and can even sponsor free transactions for VIP holders who
              attach a zero-knowledge proof of holdings.
            </p>
          </div>

          <div className={shell.heroMetaStrip}>
            <div className={shell.heroMetaCell}>
              <span>Protocol spec</span>
              <span className="mono">audren-gateway/v1</span>
            </div>
            <div className={shell.heroMetaCell}>
              <span>Required HTTP endpoints</span>
              <span>3 core + 1 optional quote</span>
            </div>
            <div className={shell.heroMetaCell}>
              <span>VIP &amp; fee models</span>
              <span>Free · On-chain · Subscriptions · Mode 3 VIP</span>
            </div>
            <div className={shell.heroMetaCell}>
              <span>Reference repository</span>
              <a href={AUDREN.githubGateway} target="_blank" rel="noreferrer">
                audren-xyz/gateway <ArrowUpRight size={13} />
              </a>
            </div>
          </div>
          </div>
        </section>

        {/* SECTION 1: THREE PERMISSIONLESS SUBMISSION MODES */}
        <section className={shell.section} id="modes">
          <div className="container">
          <div className={shell.sectionIntro}>
            <div>
              <h2>Three permissionless ways to submit. Zero gateway lock-in.</h2>
            </div>
            <p>
              Audren updates pool roots inline inside every transaction and opens new storage pages
              automatically. No user or wallet is ever forced to route through a hosted gateway.
            </p>
          </div>

          <div className={shell.ledger3}>
            <article className={shell.ledgerCell}>
              <span className={styles.modeTag}>Mode A · No gateway</span>
              <h3>Direct self-pay wallet</h3>
              <p className={shell.cellLead}>
                Sign and submit directly from Phantom, Solflare, or Backpack with no intermediary at
                all.
              </p>
              <ul className={shell.dashList}>
                <li>Zero third-party gateway and zero operator markup</li>
                <li>Pays standard Solana transaction fees, priority fees, and rent directly</li>
                <li>Trade-off: your connected public wallet appears on-chain as the fee payer</li>
              </ul>
            </article>

            <article className={shell.ledgerCell}>
              <span className={styles.modeTag}>Mode B · No ongoing gateway</span>
              <h3>One-time burner wallet</h3>
              <p className={shell.cellLead}>
                Fund a fresh disposable wallet once (from an external SOL source or a one-time
                private SOL withdrawal) to pay all later fees yourself.
              </p>
              <ul className={shell.dashList}>
                <li>Once funded, subsequent spends keep your main public wallet off-chain with zero gateway</li>
                <li>When pointed at your own RPC endpoint, avoids third-party relayer IP or timing exposure (the hosted web demo routes browser RPC calls through its own proxy unless you self-host or use an SDK directly)</li>
                <li>Trade-off: you manage initial funding and a small local SOL float for fees and rent</li>
              </ul>
            </article>

            <article className={`${shell.ledgerCell} ${shell.ledgerCellHighlight}`}>
              <span className={styles.modeTag}>Mode C · User-chosen operator</span>
              <h3>Any Audren Gateway</h3>
              <p className={shell.cellLead}>
                An independent operator acts as the sole transaction fee payer, delivering zero-SOL
                confirmations in one Solana Transaction v1.
              </p>
              <ul className={shell.dashList}>
                <li>Hides your main wallet from the on-chain fee-payer field</li>
                <li>Monetize via on-chain fees, API subscriptions, or sponsor free VIP transactions for holders proving ≥ X balance via Mode 3 ZK proofs</li>
                <li>Pick the hosted reference, an RPC provider, a wallet gateway, or deploy your own</li>
              </ul>
            </article>
          </div>
          </div>
        </section>

        {/* SECTION 2: INTERACTIVE POLICY BUILDER */}
        <section className={shell.sectionAlt} id="builder">
          <div className="container">
            <div className={shell.sectionIntro}>
              <div>
                <h2>Configure and deploy your own Gateway.</h2>
              </div>
              <p>
                Every policy toggle below runs 100% locally in your browser. All compliance and
                monetization hooks ship disabled by default in the open-source template so you
                choose only the rules your users and jurisdiction require.
              </p>
            </div>

            <div className={styles.builderGrid}>
              {/* LEFT: CONTROLS */}
              <div className={styles.panel}>
                <div className={styles.presetBar} role="group" aria-label="Quick policy presets">
                  <span className={styles.presetLabel}>Quick presets:</span>
                  {(
                    [
                      ['starter', 'Mainnet Starter (1-Click)'],
                      ['vip', 'Mainnet VIP Mode 3 Gate'],
                      ['devnet', 'Devnet Free Sandbox'],
                      ['institutional', 'Institutional (GeoIP + OFAC + JWT)'],
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      className={`${styles.chipBtn} ${activePreset === id ? styles.chipBtnActive : ''}`}
                      onClick={() => applyPreset(id)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <div className={styles.group}>
                  <h3 className={styles.groupTitle}>1. Network and pool scope</h3>
                  <div className={styles.fieldGrid}>
                    <label className={styles.field}>
                      <span className={styles.fieldLabel}>Worker name</span>
                      <input
                        className={`${styles.input} mono`}
                        value={workerName}
                        onChange={(e) => setWorkerName(e.target.value)}
                      />
                    </label>
                    <label className={styles.field}>
                      <span className={styles.fieldLabel}>Solana cluster (single-cluster)</span>
                      <select
                        className={styles.select}
                        value={cluster}
                        onChange={(e) => setCluster(e.target.value as 'mainnet' | 'devnet')}
                      >
                        <option value="mainnet">mainnet</option>
                        <option value="devnet">devnet</option>
                      </select>
                    </label>
                    <label className={`${styles.field} ${styles.fieldFull}`}>
                      <span className={styles.fieldLabel}>Audren Program ID (Pool #0 or custom deployment)</span>
                      <input
                        className={`${styles.input} mono`}
                        value={programId}
                        onChange={(e) => setProgramId(e.target.value)}
                      />
                      {programIdError && <span className={styles.errorNote}>{programIdError}</span>}
                    </label>
                    <label className={styles.field}>
                      <span className={styles.fieldLabel}>Allowed Pool IDs</span>
                      <input
                        className={`${styles.input} mono`}
                        value={allowedPools}
                        onChange={(e) => setAllowedPools(e.target.value)}
                        placeholder="0"
                      />
                      {allowedPoolsError && <span className={styles.errorNote}>{allowedPoolsError}</span>}
                    </label>
                    <label className={styles.field}>
                      <span className={styles.fieldLabel}>Cold Fee Owner Pubkey (optional)</span>
                      <input
                        className={`${styles.input} mono`}
                        value={feeOwnerPubkey}
                        onChange={(e) => setFeeOwnerPubkey(e.target.value)}
                        placeholder="Defaults to hot fee payer"
                      />
                      {feeOwnerError && <span className={styles.errorNote}>{feeOwnerError}</span>}
                    </label>
                  </div>
                </div>

                <div className={styles.group}>
                  <h3 className={styles.groupTitle}>2. Monetization and fee schedule</h3>
                  <div className={styles.fieldGrid}>
                    <label className={`${styles.field} ${styles.fieldFull}`}>
                      <span className={styles.fieldLabel}>Commercial fee model</span>
                      <select
                        className={styles.select}
                        value={feeModel}
                        onChange={(e) => setFeeModel(e.target.value as FeeModel)}
                      >
                        <option value="free">free (sponsored / Devnet / personal self-host)</option>
                        <option value="onchain">onchain (pure self-pay tolls and swap bps)</option>
                        <option value="offchain">offchain (API key / JWT subscription billing)</option>
                        <option value="hybrid">hybrid (on-chain tolls + partner keys + bounded onboarding)</option>
                      </select>
                    </label>
                    {(feeModel === 'onchain' || feeModel === 'hybrid') && (
                      <>
                        <label className={styles.field}>
                          <span className={styles.fieldLabel}>Swap / Withdraw bps (e.g. 25 = 0.25%)</span>
                          <input
                            className={`${styles.input} mono`}
                            value={swapWithdrawBps}
                            onChange={(e) => setSwapWithdrawBps(e.target.value)}
                          />
                        </label>
                        <label className={styles.field}>
                          <span className={styles.fieldLabel}>Max fee cap bps</span>
                          <input
                            className={`${styles.input} mono`}
                            value={maxFeeBps}
                            onChange={(e) => setMaxFeeBps(e.target.value)}
                          />
                        </label>
                        <label className={styles.field}>
                          <span className={styles.fieldLabel}>WSOL &amp; USDC costMultiplierBps (&gt;= 10000)</span>
                          <input
                            className={`${styles.input} mono`}
                            value={costMultiplierBps}
                            onChange={(e) => setCostMultiplierBps(e.target.value)}
                          />
                        </label>
                        <label className={styles.field}>
                          <span className={styles.fieldLabel}>Flat operator toll (lamports)</span>
                          <input
                            className={`${styles.input} mono`}
                            value={flatTollLamports}
                            onChange={(e) => setFlatTollLamports(e.target.value)}
                          />
                        </label>
                        <label className={styles.field}>
                          <span className={styles.fieldLabel}>WSOL floor (lamports)</span>
                          <input
                            className={`${styles.input} mono`}
                            value={wsolMinLamports}
                            onChange={(e) => setWsolMinLamports(e.target.value)}
                          />
                        </label>
                        <label className={styles.field}>
                          <span className={styles.fieldLabel}>USDC floor (base units)</span>
                          <input
                            className={`${styles.input} mono`}
                            value={usdcMinUnits}
                            onChange={(e) => setUsdcMinUnits(e.target.value)}
                          />
                        </label>
                        {usdcFloorWarning && (
                          <p className={`${styles.warnNote} ${styles.fieldFull}`}>
                            {usdcFloorWarning}
                          </p>
                        )}
                        <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                          <input
                            type="checkbox"
                            checked={cluster === 'mainnet' && enablePriceFeed}
                            disabled={cluster !== 'mainnet'}
                            onChange={(e) => setEnablePriceFeed(e.target.checked)}
                          />
                          <span>
                            Enable opt-in live USD price feed (dynamic multi-mint floor pricing
                            {cluster !== 'mainnet' ? ', Mainnet only' : ''})
                          </span>
                        </label>
                        {cluster === 'mainnet' && enablePriceFeed && (
                          <label className={`${styles.field} ${styles.fieldFull}`}>
                            <span className={styles.fieldLabel}>
                              Price feed HTTPS URL (any compatible JSON feed)
                            </span>
                            <input
                              className={`${styles.input} mono`}
                              value={priceFeedUrl}
                              onChange={(e) => setPriceFeedUrl(e.target.value)}
                              placeholder="https://api.jup.ag/price/v3"
                            />
                            {priceFeedUrlError && (
                              <span className={styles.errorNote}>{priceFeedUrlError}</span>
                            )}
                          </label>
                        )}
                      </>
                    )}
                    {feeModel === 'hybrid' && (
                      <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                        <input
                          type="checkbox"
                          checked={allowOnboardingSubsidy}
                          onChange={(e) => setAllowOnboardingSubsidy(e.target.checked)}
                        />
                        <span>Sponsor bounded single private transfers for public onboarding (requires RELAYER_FVK_JSON for self-paying flat-floor fallback once quota is reached)</span>
                      </label>
                    )}
                  </div>
                </div>

                <div className={styles.group}>
                  <h3 className={styles.groupTitle}>3. Compliance, access control and execution</h3>
                  <div className={styles.fieldGrid}>
                    <div className={`${styles.field} ${styles.fieldFull}`}>
                      <span className={styles.fieldLabel}>Blocked ISO countries (geo.ts)</span>
                      <div className={styles.chipRow}>
                        {COUNTRY_PRESETS.map((c) => {
                          const active = blockedCountries.includes(c.code)
                          return (
                            <button
                              key={c.code}
                              type="button"
                              aria-pressed={active}
                              className={`${styles.chipBtn} ${active ? styles.chipBtnActive : ''}`}
                              onClick={() => toggleItem(blockedCountries, c.code, setBlockedCountries)}
                            >
                              {c.label}
                            </button>
                          )
                        })}
                      </div>
                      <input
                        className={`${styles.input} mono`}
                        value={customCountries}
                        onChange={(e) => setCustomCountries(e.target.value)}
                        placeholder="Additional 2-letter ISO codes (comma-separated, e.g. MM, VE)"
                        aria-label="Additional blocked ISO country codes"
                      />
                    </div>

                    <div className={`${styles.field} ${styles.fieldFull}`}>
                      <span className={styles.fieldLabel}>Blocked US states (optional)</span>
                      <div className={styles.chipRow}>
                        {US_STATE_PRESETS.map((s) => {
                          const active = blockedUsStates.includes(s.code)
                          return (
                            <button
                              key={s.code}
                              type="button"
                              aria-pressed={active}
                              className={`${styles.chipBtn} ${active ? styles.chipBtnActive : ''}`}
                              onClick={() => toggleItem(blockedUsStates, s.code, setBlockedUsStates)}
                            >
                              {s.label}
                            </button>
                          )
                        })}
                      </div>
                      <input
                        className={`${styles.input} mono`}
                        value={customUsStates}
                        onChange={(e) => setCustomUsStates(e.target.value)}
                        placeholder="Additional 2-letter US state codes (comma-separated, e.g. WA, HI)"
                        aria-label="Additional blocked US state codes"
                      />
                    </div>

                    <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                      <input
                        type="checkbox"
                        checked={blockTorExit}
                        onChange={(e) => setBlockTorExit(e.target.checked)}
                      />
                      <span>Block Tor exit nodes via Cloudflare GeoIP (BLOCK_TOR_EXIT)</span>
                    </label>

                    <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                      <input
                        type="checkbox"
                        checked={geoFailClosed}
                        onChange={(e) => setGeoFailClosed(e.target.checked)}
                      />
                      <span>
                        Fail closed when GeoIP metadata is missing (GEO_FAIL_CLOSED). When country
                        or state blocking is active, Cloudflare Tor exits (T1) return 503 under
                        fail-closed mode; uncheck to allow Tor, or enable BLOCK_TOR_EXIT for
                        explicit 403 GEO_BLOCKED.
                      </span>
                    </label>

                    <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                      <input
                        type="checkbox"
                        checked={geoBlockInfo}
                        onChange={(e) => setGeoBlockInfo(e.target.checked)}
                      />
                      <span>Also enforce GeoIP blocks on GET /v1/info (GEO_BLOCK_INFO)</span>
                    </label>

                    <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                      <input
                        type="checkbox"
                        checked={enableScreening}
                        onChange={(e) => setEnableScreening(e.target.checked)}
                      />
                      <span>
                        Enable signed OFAC SDN / multi-feed address screening (screen.ts + R2 snapshot)
                      </span>
                    </label>

                    {enableScreening && (
                      <label className={`${styles.field} ${styles.fieldFull}`}>
                        <span className={styles.fieldLabel}>
                          Ed25519 Screening Signing Public Key (64-hex SCREENING_SIGNING_PUBKEY_HEX)
                        </span>
                        <input
                          className={`${styles.input} mono`}
                          value={screeningPubkeyHex}
                          onChange={(e) => setScreeningPubkeyHex(e.target.value)}
                          placeholder="Paste 64-hex signingPubkeyHex from gateway-screening-publisher --generate-key"
                        />
                        {screeningPubkeyError && (
                          <span className={styles.errorNote}>{screeningPubkeyError}</span>
                        )}
                        {screeningConfigWarning && (
                          <p className={styles.warnNote}>{screeningConfigWarning}</p>
                        )}
                      </label>
                    )}

                    <label className={styles.field}>
                      <span className={styles.fieldLabel}>Authentication mode</span>
                      <select
                        className={styles.select}
                        value={feeModel === 'offchain' && authMode === 'none' ? 'apikey' : authMode}
                        onChange={(e) => {
                          const next = e.target.value as AuthMode
                          setAuthMode(next)
                          if (next === 'none') {
                            setAuthRequired(false)
                            setRequireAuthOnInfo(false)
                          }
                        }}
                      >
                        <option value="none" disabled={feeModel === 'offchain'}>
                          none (public)
                        </option>
                        <option value="apikey">apikey (x-api-key · SHA-256, zero ECC)</option>
                        <option value="jwt">jwt (Bearer JWKS)</option>
                        <option value="either">either (API key or JWT)</option>
                      </select>
                    </label>

                    <label className={styles.field}>
                      <span className={styles.fieldLabel}>Allowed ExecViaEscrow (0x15) target programs</span>
                      <input
                        className={`${styles.input} mono`}
                        value={allowedTargets}
                        onChange={(e) => setAllowedTargets(e.target.value)}
                        placeholder="Empty = permissionless"
                      />
                      {allowedTargetsError && (
                        <span className={styles.errorNote}>{allowedTargetsError}</span>
                      )}
                    </label>

                    <label className={styles.field}>
                      <span className={styles.fieldLabel}>
                        Trusted ExecViaEscrow targets (TRUSTED_TARGET_PROGRAMS)
                      </span>
                      <input
                        className={`${styles.input} mono`}
                        value={trustedTargets}
                        onChange={(e) => setTrustedTargets(e.target.value)}
                        placeholder="Empty = default 7 swap routers; list custom programs to avoid untrusted-CPI fee clamp"
                      />
                      {trustedTargetsError && (
                        <span className={styles.errorNote}>{trustedTargetsError}</span>
                      )}
                      {allowedTargets.trim() && !trustedTargets.trim() && (
                        <span className={styles.fieldHint}>
                          Custom programs listed in Allowed targets are still capped at 5,000 lamports priority fee and sponsored-tier IP limits unless also added here.
                        </span>
                      )}
                    </label>

                    {(feeModel === 'offchain' ||
                      authMode === 'apikey' ||
                      authMode === 'jwt' ||
                      authMode === 'either') && (
                      <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                        <input
                          type="checkbox"
                          checked={authRequired || feeModel === 'offchain'}
                          disabled={feeModel === 'offchain'}
                          onChange={(e) => setAuthRequired(e.target.checked)}
                        />
                        <span>Require authentication on /v1/relay/submit and /v1/fee-quote</span>
                      </label>
                    )}

                    {(authMode === 'jwt' || authMode === 'either') && (
                      <>
                        <label className={`${styles.field} ${styles.fieldFull}`}>
                          <span className={styles.fieldLabel}>JWT JWKS URL (JWT_JWKS_URL)</span>
                          <input
                            className={`${styles.input} mono`}
                            value={jwtJwksUrl}
                            onChange={(e) => setJwtJwksUrl(e.target.value)}
                            placeholder="https://idp.example.com/.well-known/jwks.json"
                          />
                        </label>
                        <label className={styles.field}>
                          <span className={styles.fieldLabel}>JWT Issuer (JWT_ISSUER)</span>
                          <input
                            className={`${styles.input} mono`}
                            value={jwtIssuer}
                            onChange={(e) => setJwtIssuer(e.target.value)}
                            placeholder="https://idp.example.com"
                          />
                        </label>
                        <label className={styles.field}>
                          <span className={styles.fieldLabel}>JWT Audience (JWT_AUDIENCE)</span>
                          <input
                            className={`${styles.input} mono`}
                            value={jwtAudience}
                            onChange={(e) => setJwtAudience(e.target.value)}
                            placeholder={sanitizedWorkerName}
                          />
                        </label>
                        <label className={`${styles.field} ${styles.fieldFull}`}>
                          <span className={styles.fieldLabel}>Allowed JWT Algorithms (JWT_ALLOWED_ALGS)</span>
                          <select
                            className={styles.select}
                            value={jwtAllowedAlgs}
                            onChange={(e) => setJwtAllowedAlgs(e.target.value as JwtAllowedAlgs)}
                          >
                            <option value="EdDSA,ES256,RS256">EdDSA,ES256,RS256 (default, broad IdP support)</option>
                            <option value="EdDSA,ES256">EdDSA,ES256 (T1: block RSA-2048 JWS)</option>
                            <option value="RS256">RS256 only (T3: RSA-3072+ stopgap)</option>
                          </select>
                        </label>
                        {jwtConfigWarning && (
                          <p className={`${styles.warnNote} ${styles.fieldFull}`}>
                            {jwtConfigWarning}
                          </p>
                        )}
                        <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                          <input
                            type="checkbox"
                            checked={jwtKycClaim}
                            onChange={(e) => setJwtKycClaim(e.target.checked)}
                          />
                          <span>Require JWT claim kyc_verified: true (zero-code KYC gating)</span>
                        </label>
                        <p className={`${styles.helperNote} ${styles.fieldFull}`}>
                          Defaults to JWT_ALLOWED_ALGS=&quot;EdDSA,ES256,RS256&quot; (matching
                          gateway runtime defaults). Choose &quot;EdDSA,ES256&quot; to block
                          RSA-2048 JWS (T1), or under a 256-bit ECC / CNSA 2.0 advisory (T3) prefer
                          AUTH_MODE=&quot;apikey&quot; (constant-time SHA-256, zero ECC) or pin
                          &quot;RS256&quot; with RSA-3072+ issuer keys.
                        </p>
                      </>
                    )}

                    <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                      <input
                        type="checkbox"
                        checked={enableHoldingsGate}
                        onChange={(e) => {
                          const checked = e.target.checked
                          setEnableHoldingsGate(checked)
                          if (checked) setActiveHookTab('holdingsGate')
                        }}
                      />
                      <span>
                        Enable Mode 3 ZK Holdings Gate (auto-adds x-audren-holdings-proof to CORS_EXTRA_ALLOW_HEADERS)
                      </span>
                    </label>

                    {enableHoldingsGate && (
                      <>
                        <label className={styles.field}>
                          <span className={styles.fieldLabel}>Holdings gate mode</span>
                          <select
                            className={styles.select}
                            value={holdingsGateMode}
                            onChange={(e) =>
                              setHoldingsGateMode(
                                e.target.value as 'sponsor_if_proven' | 'require_proof',
                              )
                            }
                          >
                            <option value="sponsor_if_proven">sponsor_if_proven (VIP 0-fee)</option>
                            <option value="require_proof">require_proof (403 gate)</option>
                          </select>
                        </label>
                        <label className={styles.field}>
                          <span className={styles.fieldLabel}>Proven asset</span>
                          <select
                            className={styles.select}
                            value={holdingsGateAsset}
                            onChange={(e) => {
                              const nextAsset = e.target.value as 'SOL' | 'USDC' | 'CUSTOM'
                              setHoldingsGateAsset(nextAsset)
                              setHoldingsGateMin(
                                nextAsset === 'SOL' ? '20' : nextAsset === 'USDC' ? '300' : '1000000',
                              )
                            }}
                          >
                            <option value="SOL">SOL (WSOL)</option>
                            <option value="USDC">USDC ({cluster})</option>
                            <option value="CUSTOM">Custom SPL / Token-2022 mint</option>
                          </select>
                        </label>
                        {holdingsGateAsset === 'CUSTOM' && (
                          <label className={`${styles.field} ${styles.fieldFull}`}>
                            <span className={styles.fieldLabel}>Custom token mint (Base58)</span>
                            <input
                              className={`${styles.input} mono`}
                              value={holdingsGateCustomMint}
                              onChange={(e) => setHoldingsGateCustomMint(e.target.value)}
                              placeholder="e.g. J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn"
                            />
                            {holdingsGateMintError && (
                              <span className={styles.errorNote}>
                                {holdingsGateMintError}
                              </span>
                            )}
                          </label>
                        )}
                        <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                          <input
                            type="checkbox"
                            checked={holdingsGateOwnershipOnly}
                            onChange={(e) => setHoldingsGateOwnershipOnly(e.target.checked)}
                          />
                          <span>
                            Token ownership only (&gt;= 1 base unit: proves they hold the token without setting a minimum amount)
                          </span>
                        </label>
                        {!holdingsGateOwnershipOnly && (
                          <label className={styles.field}>
                            <span className={styles.fieldLabel}>
                              Min {holdingsGateAsset === 'CUSTOM' ? 'base units' : `${holdingsGateAsset} threshold`}
                            </span>
                            <input
                              className={`${styles.input} mono`}
                              value={holdingsGateMin}
                              onChange={(e) => setHoldingsGateMin(e.target.value)}
                              placeholder={
                                holdingsGateAsset === 'SOL' ? '20' : holdingsGateAsset === 'USDC' ? '300' : '1000000'
                              }
                            />
                            {holdingsGateThresholdError && (
                              <span className={styles.errorNote}>
                                {holdingsGateThresholdError}
                              </span>
                            )}
                          </label>
                        )}
                        <label className={styles.field}>
                          <span className={styles.fieldLabel}>Verifier domain (bare hostname)</span>
                          <input
                            className={`${styles.input} mono`}
                            value={holdingsGateDomain}
                            onChange={(e) => setHoldingsGateDomain(e.target.value)}
                            placeholder={`${sanitizedWorkerName}.<your-subdomain>.workers.dev`}
                          />
                          {holdingsGateDomainError ? (
                            <span className={styles.errorNote}>{holdingsGateDomainError}</span>
                          ) : holdingsGateDomainWarning ? (
                            <span className={styles.warnNote}>{holdingsGateDomainWarning}</span>
                          ) : !holdingsGateDomain.trim() ? (
                            <span className={styles.fieldHint}>
                              Set your exact deployed hostname so browsers accept the proof binding.
                            </span>
                          ) : null}
                        </label>
                        {holdingsGateMode === 'require_proof' && (
                          <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                            <input
                              type="checkbox"
                              checked={holdingsGateGrantExempt}
                              onChange={(e) => setHoldingsGateGrantExempt(e.target.checked)}
                            />
                            <span>
                              Grant fee-exempt sponsorship to proven holders (grantFeeExempt: true; uncheck to gate access while still collecting normal on-chain fees)
                            </span>
                          </label>
                        )}
                      </>
                    )}

                    <label className={`${styles.field} ${styles.fieldFull}`}>
                      <span className={styles.fieldLabel}>
                        Extra CORS allowed request headers (CORS_EXTRA_ALLOW_HEADERS)
                      </span>
                      <input
                        className={`${styles.input} mono`}
                        value={corsExtraHeaders}
                        onChange={(e) => setCorsExtraHeaders(e.target.value)}
                        placeholder={
                          enableHoldingsGate
                            ? 'x-audren-holdings-proof auto-included'
                            : 'e.g. x-audren-holdings-proof'
                        }
                      />
                    </label>

                    <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                      <input
                        type="checkbox"
                        checked={useSendRpc}
                        onChange={(e) => setUseSendRpc(e.target.checked)}
                      />
                      <span>Use dedicated SEND_RPC_URL for SWQoS / Jito / Sender landing</span>
                    </label>

                    <label className={styles.checkRow}>
                      <input
                        type="checkbox"
                        checked={enableR2Audit}
                        onChange={(e) => setEnableR2Audit(e.target.checked)}
                      />
                      <span>R2 audit logs (no raw IPs or nullifiers)</span>
                    </label>

                    <label className={styles.checkRow}>
                      <input
                        type="checkbox"
                        checked={
                          enableRefillCron &&
                          (feeModel === 'onchain' || feeModel === 'hybrid') &&
                          feeOwnerPubkey.trim().length === 0
                        }
                        disabled={
                          (feeModel !== 'onchain' && feeModel !== 'hybrid') ||
                          feeOwnerPubkey.trim().length > 0
                        }
                        onChange={(e) => setEnableRefillCron(e.target.checked)}
                      />
                      <span>WSOL auto-unwrap refill (hot payer ATAs only)</span>
                    </label>

                    <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                      <input
                        type="checkbox"
                        checked={enableLookaheadCron}
                        onChange={(e) => setEnableLookaheadCron(e.target.checked)}
                      />
                      <span>Optional warm-path OpenPage pre-opener cron at 90% page occupancy</span>
                    </label>
                  </div>

                  <details className={styles.advancedDrawer}>
                    <summary className={styles.advancedSummary}>
                      <span>Advanced budgets, rate limits, CORS &amp; webhooks</span>
                      <span className={styles.fieldHint}>Optional overrides</span>
                    </summary>
                    <div className={styles.advancedBody}>
                      {feeModel === 'hybrid' && (
                        <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                          <input
                            type="checkbox"
                            checked={allowMicroSubsidy}
                            onChange={(e) => setAllowMicroSubsidy(e.target.checked)}
                          />
                          <span>Sponsor micro transactions below self-pay fee floor (ALLOW_MICRO_SUBSIDY)</span>
                        </label>
                      )}
                      <label className={styles.field}>
                        <span className={styles.fieldLabel}>MAX_DAILY_SPONSORED_SOL</span>
                        <input
                          className={`${styles.input} mono`}
                          value={maxDailySponsoredSol}
                          onChange={(e) => setMaxDailySponsoredSol(e.target.value)}
                          placeholder={cluster === 'devnet' ? '1.0' : '0.05'}
                        />
                      </label>
                      <label className={styles.field}>
                        <span className={styles.fieldLabel}>MAX_DAILY_EXEMPT_SOL</span>
                        <input
                          className={`${styles.input} mono`}
                          value={maxDailyExemptSol}
                          onChange={(e) => setMaxDailyExemptSol(e.target.value)}
                          placeholder={cluster === 'devnet' ? '2.0' : '0.5'}
                        />
                      </label>
                      <label className={styles.field}>
                        <span className={styles.fieldLabel}>MAX_DAILY_REVERT_BURN_SOL</span>
                        <input
                          className={`${styles.input} mono`}
                          value={maxDailyRevertBurnSol}
                          onChange={(e) => setMaxDailyRevertBurnSol(e.target.value)}
                          placeholder={cluster === 'devnet' ? '0.25' : '0.05'}
                        />
                      </label>
                      <label className={styles.field}>
                        <span className={styles.fieldLabel}>SPONSORED_PER_IP_PER_HOUR</span>
                        <input
                          className={`${styles.input} mono`}
                          value={sponsoredPerIpHour}
                          onChange={(e) => setSponsoredPerIpHour(e.target.value)}
                          placeholder={cluster === 'devnet' ? '40' : '6'}
                        />
                      </label>
                      <label className={styles.field}>
                        <span className={styles.fieldLabel}>SPONSORED_PER_IP_PER_DAY</span>
                        <input
                          className={`${styles.input} mono`}
                          value={sponsoredPerIpDay}
                          onChange={(e) => setSponsoredPerIpDay(e.target.value)}
                          placeholder={cluster === 'devnet' ? '150' : '12'}
                        />
                      </label>
                      <label className={styles.field}>
                        <span className={styles.fieldLabel}>SPONSORED_COOLDOWN_SEC</span>
                        <input
                          className={`${styles.input} mono`}
                          value={sponsoredCooldownSec}
                          onChange={(e) => setSponsoredCooldownSec(e.target.value)}
                          placeholder={cluster === 'devnet' ? '2' : '15'}
                        />
                      </label>
                      <label className={styles.field}>
                        <span className={styles.fieldLabel}>SELF_PAY_PER_IP_PER_10M</span>
                        <input
                          className={`${styles.input} mono`}
                          value={selfPayPerIp10m}
                          onChange={(e) => setSelfPayPerIp10m(e.target.value)}
                          placeholder="40"
                        />
                      </label>
                      {(authMode === 'jwt' || authMode === 'either') && (
                        <label className={styles.field}>
                          <span className={styles.fieldLabel}>JWT_RATE_LIMIT_PER_MIN</span>
                          <input
                            className={`${styles.input} mono`}
                            value={jwtRateLimitPerMin}
                            onChange={(e) => setJwtRateLimitPerMin(e.target.value)}
                            placeholder="60"
                          />
                        </label>
                      )}
                      <label className={`${styles.field} ${styles.fieldFull}`}>
                        <span className={styles.fieldLabel}>CORS_ORIGINS (comma-separated origins or *)</span>
                        <input
                          className={`${styles.input} mono`}
                          value={corsOrigins}
                          onChange={(e) => setCorsOrigins(e.target.value)}
                          placeholder="*"
                        />
                      </label>
                      {(feeModel === 'offchain' || authMode !== 'none') && (
                        <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                          <input
                            type="checkbox"
                            checked={requireAuthOnInfo}
                            onChange={(e) => setRequireAuthOnInfo(e.target.checked)}
                          />
                          <span>Require authentication on GET /v1/info as well (REQUIRE_AUTH_ON_INFO)</span>
                        </label>
                      )}
                      <label className={`${styles.field} ${styles.fieldFull}`}>
                        <span className={styles.fieldLabel}>SELF_PAY_FEE_MINTS (optional additional accepted fee mints CSV)</span>
                        <input
                          className={`${styles.input} mono`}
                          value={selfPayFeeMints}
                          onChange={(e) => setSelfPayFeeMints(e.target.value)}
                          placeholder="Combined with mints in FEE_SCHEDULE_JSON (to remove a default mint, edit FEE_SCHEDULE_JSON)"
                        />
                        {selfPayFeeMintsError && (
                          <span className={styles.errorNote}>{selfPayFeeMintsError}</span>
                        )}
                      </label>
                      <label className={`${styles.field} ${styles.fieldFull}`}>
                        <span className={styles.fieldLabel}>ALLOWED_ESCROW_SHARDS (optional 0..15 CSV; blank = all 16 shards)</span>
                        <input
                          className={`${styles.input} mono`}
                          value={allowedEscrowShards}
                          onChange={(e) => setAllowedEscrowShards(e.target.value)}
                          placeholder="e.g. 0,1,2,3 (leave blank to allow all 16 shards 0..15)"
                        />
                        {allowedEscrowShardsError && (
                          <span className={styles.errorNote}>{allowedEscrowShardsError}</span>
                        )}
                      </label>
                      <label className={`${styles.field} ${styles.fieldFull}`}>
                        <span className={styles.fieldLabel}>ALLOWED_PRE_IX_RULES_JSON (discriminator lock array)</span>
                        <input
                          className={`${styles.input} mono`}
                          value={allowedPreIxRulesJson}
                          onChange={(e) => setAllowedPreIxRulesJson(e.target.value)}
                          placeholder='[{"programId":"...","discriminatorPrefixHex":"aabbccdd","maxDataLen":64}]'
                        />
                        {preIxRulesError && <span className={styles.errorNote}>{preIxRulesError}</span>}
                      </label>
                      <label className={styles.field}>
                        <span className={styles.fieldLabel}>REFILL_MIN_SOL (when refill cron active)</span>
                        <input
                          className={`${styles.input} mono`}
                          value={refillMinSol}
                          onChange={(e) => setRefillMinSol(e.target.value)}
                          placeholder="0.08"
                        />
                      </label>
                      <label className={styles.field}>
                        <span className={styles.fieldLabel}>TERMS_URL (advertised on /v1/info)</span>
                        <input
                          className={`${styles.input} mono`}
                          value={termsUrl}
                          onChange={(e) => setTermsUrl(e.target.value)}
                          placeholder="https://example.com/terms"
                        />
                      </label>
                      <label className={`${styles.field} ${styles.fieldFull}`}>
                        <span className={styles.fieldLabel}>POLICY_URL (advertised on /v1/info)</span>
                        <input
                          className={`${styles.input} mono`}
                          value={policyUrl}
                          onChange={(e) => setPolicyUrl(e.target.value)}
                          placeholder="https://example.com/privacy"
                        />
                      </label>
                      <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                        <input
                          type="checkbox"
                          checked={enableAuditWebhook}
                          onChange={(e) => setEnableAuditWebhook(e.target.checked)}
                        />
                        <span>Emit AUDIT_WEBHOOK_URL &amp; AUDIT_WEBHOOK_AUTH secrets for SIEM forwarding</span>
                      </label>
                      <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                        <input
                          type="checkbox"
                          checked={enableAdminToken}
                          onChange={(e) => setEnableAdminToken(e.target.checked)}
                        />
                        <span>Emit ADMIN_TOKEN / STATS_TOKEN secrets (GET /v1/stats and POST /v1/admin/refill)</span>
                      </label>
                      {enableHoldingsGate && (
                        <>
                          <label className={styles.field}>
                            <span className={styles.fieldLabel}>Holdings challengeBucketSec (&gt;= 60; 0 = custom callback)</span>
                            <input
                              className={`${styles.input} mono`}
                              value={holdingsGateBucketSec}
                              onChange={(e) => setHoldingsGateBucketSec(e.target.value)}
                              placeholder="3600"
                            />
                            {holdingsGateBucketSecError && (
                              <span className={styles.errorNote}>{holdingsGateBucketSecError}</span>
                            )}
                          </label>
                          <label className={styles.field}>
                            <span className={styles.fieldLabel}>Holdings maxRootAgeSlots</span>
                            <input
                              className={`${styles.input} mono`}
                              value={holdingsGateMaxRootAgeSlots}
                              onChange={(e) => setHoldingsGateMaxRootAgeSlots(e.target.value)}
                              placeholder="Optional (0 = current slot only, e.g. 500)"
                            />
                            {holdingsGateMaxRootAgeError && (
                              <span className={styles.errorNote}>{holdingsGateMaxRootAgeError}</span>
                            )}
                          </label>
                          <label className={styles.field}>
                            <span className={styles.fieldLabel}>Holdings maxSubProofs (1..8)</span>
                            <input
                              className={`${styles.input} mono`}
                              value={holdingsGateMaxSubProofs}
                              onChange={(e) => setHoldingsGateMaxSubProofs(e.target.value)}
                              placeholder="4"
                            />
                            {holdingsGateMaxSubProofsError && (
                              <span className={styles.errorNote}>{holdingsGateMaxSubProofsError}</span>
                            )}
                          </label>
                          <label className={styles.field}>
                            <span className={styles.fieldLabel}>Holdings maxProofAgeSec</span>
                            <input
                              className={`${styles.input} mono`}
                              value={holdingsGateMaxProofAgeSec}
                              onChange={(e) => setHoldingsGateMaxProofAgeSec(e.target.value)}
                              placeholder="Optional (disabled by default, e.g. 600)"
                            />
                            {holdingsGateMaxProofAgeError && (
                              <span className={styles.errorNote}>{holdingsGateMaxProofAgeError}</span>
                            )}
                          </label>
                          <label className={styles.field}>
                            <span className={styles.fieldLabel}>Holdings rateLimitPerMin (per proof)</span>
                            <input
                              className={`${styles.input} mono`}
                              value={holdingsGateRateLimitPerMin}
                              onChange={(e) => setHoldingsGateRateLimitPerMin(e.target.value)}
                              placeholder="30"
                            />
                            {holdingsGateRateLimitError && (
                              <span className={styles.errorNote}>{holdingsGateRateLimitError}</span>
                            )}
                          </label>
                          <label className={styles.field}>
                            <span className={styles.fieldLabel}>Pre-pairing IP verify limit / min</span>
                            <input
                              className={`${styles.input} mono`}
                              value={holdingsGateVerifyPerIpPerMin}
                              onChange={(e) => setHoldingsGateVerifyPerIpPerMin(e.target.value)}
                              placeholder={`Default ${effectiveDefaultVerifyPerIp} (max(60, 2x rateLimitPerMin))`}
                            />
                            {holdingsGateVerifyPerIpError ? (
                              <span className={styles.errorNote}>{holdingsGateVerifyPerIpError}</span>
                            ) : !holdingsGateVerifyPerIpPerMin.trim() ? (
                              <span className={styles.fieldHint}>
                                Blank uses default {effectiveDefaultVerifyPerIp} attempts/min (max(60, 2x rateLimitPerMin)); 0 disables.
                              </span>
                            ) : null}
                          </label>
                          <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                            <input
                              type="checkbox"
                              checked={holdingsGateRequireExpiry}
                              onChange={(e) => setHoldingsGateRequireExpiry(e.target.checked)}
                            />
                            <span>Require expiresAtUnix on Mode 3 holdings proofs (requireExpiry)</span>
                          </label>
                        </>
                      )}
                    </div>
                  </details>
                </div>
              </div>

              {/* RIGHT: LIVE GENERATED OUTPUT + 1-CLICK DEPLOY + TEST IN VAULT */}
              <div className={styles.stickyOutput}>
                <div className={styles.panelDark}>
                  <div className={styles.outputHead}>
                    <div className={styles.outputActions}>
                      <button
                        type="button"
                        className={styles.darkBtn}
                        onClick={() => setActiveOutputTab('wrangler')}
                        aria-pressed={activeOutputTab === 'wrangler'}
                      >
                        wrangler.prod.jsonc
                      </button>
                      <button
                        type="button"
                        className={styles.darkBtn}
                        onClick={() => setActiveOutputTab('commands')}
                        aria-pressed={activeOutputTab === 'commands'}
                      >
                        CLI setup &amp; verify
                      </button>
                      <button
                        type="button"
                        className={styles.darkBtn}
                        onClick={() => setActiveOutputTab('devvars')}
                        aria-pressed={activeOutputTab === 'devvars'}
                      >
                        .dev.vars
                      </button>
                    </div>
                    <div className={styles.outputActions}>
                      <button
                        type="button"
                        className={styles.darkBtn}
                        disabled={blockingConfigErrors.length > 0}
                        title={
                          blockingConfigErrors.length > 0
                            ? 'Fix invalid configuration settings below before exporting'
                            : undefined
                        }
                        onClick={() => copyText(activeOutputTab, activeOutputText)}
                      >
                        {copiedId === activeOutputTab ? <Check size={12} /> : <Copy size={12} />}
                        {copiedId === activeOutputTab ? 'Copied' : 'Copy'}
                      </button>
                      {activeOutputTab === 'wrangler' && (
                        <button
                          type="button"
                          className={styles.darkBtn}
                          disabled={blockingConfigErrors.length > 0}
                          title={
                            blockingConfigErrors.length > 0
                              ? 'Fix invalid configuration settings below before downloading'
                              : undefined
                          }
                          onClick={downloadWrangler}
                        >
                          <Download size={12} /> Download
                        </button>
                      )}
                    </div>
                  </div>
                  <pre className={styles.codeBox}>
                    <code>{activeOutputText}</code>
                  </pre>
                  {(screeningConfigWarning ||
                    jwtConfigWarning ||
                    blockingConfigErrors.length > 0 ||
                    (enableHoldingsGate && holdingsGateDomainWarning)) && (
                    <div style={{ padding: '10px 14px', borderTop: '1px solid rgba(255,255,255,0.12)', fontSize: '12px', color: '#f3c778', display: 'flex', flexDirection: 'column', gap: '4px' }}>
                      {screeningConfigWarning && <span>{screeningConfigWarning}</span>}
                      {jwtConfigWarning && <span>{jwtConfigWarning}</span>}
                      {enableHoldingsGate && holdingsGateDomainWarning && <span>{holdingsGateDomainWarning}</span>}
                      {blockingConfigErrors.map((errMsg) => (
                        <span key={errMsg}>{errMsg}</span>
                      ))}
                    </div>
                  )}
                </div>

                <div className={styles.deployCard}>
                  <h3>
                    {cluster === 'devnet'
                      ? 'Deploy Gateway in 1 click (Mainnet default) or Devnet via CLI'
                      : 'Deploy Mainnet Gateway in 1 click (~45s)'}
                  </h3>
                  <p>
                    {cluster === 'devnet' ? (
                      <>
                        The 1-click Cloudflare button deploys the Mainnet starter out of the gate;
                        for a Devnet sandbox, either change <code>CLUSTER</code> to{' '}
                        <code>devnet</code> and <code>RPC_URL</code> to a Solana Devnet RPC endpoint
                        in your fork&rsquo;s <code>cloudflare/wrangler.jsonc</code>, or deploy the
                        Devnet <code>wrangler.prod.jsonc</code> generated above. Only{' '}
                        <code>RELAYER_SECRETS_JSON</code> is needed (generate a fresh hot keypair
                        locally below and fund with Devnet SOL).
                      </>
                    ) : (
                      <>
                        Pre-configured for Solana Mainnet out of the gate (working public Mainnet
                        RPC, hybrid self-paying fees, bounded onboarding sponsorship, zero blank
                        optional fields). Only <code>RELAYER_SECRETS_JSON</code> is needed: paste a
                        Phantom / Solflare 64-byte Base58 key, a <code>solana-keygen</code> JSON
                        file, or generate a fresh hot keypair locally below. Fund the address with
                        ~0.05 to 0.25 SOL, and swap <code>RPC_URL</code> anytime for QuickNode, Helius,
                        or Triton.
                      </>
                    )}
                  </p>

                  {generatedHotKey ? (
                    <div className={styles.keygenBox}>
                      <div className={styles.keygenRow}>
                        <span className={styles.fieldLabel}>
                          {cluster === 'devnet'
                            ? '1. Solana address to fund (Devnet SOL airdrop)'
                            : '1. Solana address to fund (~0.05 to 0.25 SOL on Mainnet)'}
                        </span>
                        <div className={styles.keygenCodeRow}>
                          <code className="mono">{generatedHotKey.pubkeyB58}</code>
                          <button
                            type="button"
                            className={styles.secondaryBtn}
                            onClick={() => copyText('hotPub', generatedHotKey.pubkeyB58)}
                          >
                            {copiedId === 'hotPub' ? <Check size={12} /> : <Copy size={12} />}
                            {copiedId === 'hotPub' ? 'Copied' : 'Copy address'}
                          </button>
                        </div>
                      </div>
                      <div className={styles.keygenRow}>
                        <span className={styles.fieldLabel}>
                          2. Paste into Cloudflare RELAYER_SECRETS_JSON
                        </span>
                        <div className={styles.keygenCodeRow}>
                          <code className="mono">{generatedHotKey.secretsJson}</code>
                          <button
                            type="button"
                            className={styles.secondaryBtn}
                            onClick={() => copyText('hotSecret', generatedHotKey.secretsJson)}
                          >
                            {copiedId === 'hotSecret' ? <Check size={12} /> : <Copy size={12} />}
                            {copiedId === 'hotSecret' ? 'Copied' : 'Copy secret'}
                          </button>
                        </div>
                      </div>
                      <div className={styles.keygenActions}>
                        <button
                          type="button"
                          className={styles.secondaryBtn}
                          onClick={handleDownloadHotKeypair}
                        >
                          <Download size={12} /> Save keypair backup
                        </button>
                        <button
                          type="button"
                          className={styles.secondaryBtn}
                          onClick={handleGenerateHotKeypair}
                        >
                          <KeyRound size={12} /> Regenerate
                        </button>
                        <button
                          type="button"
                          className={styles.secondaryBtn}
                          onClick={() => setGeneratedHotKey(null)}
                        >
                          Clear
                        </button>
                      </div>
                      <span className={styles.fieldHint}>
                        Generated 100% locally in your browser via Web Crypto (never sent to any
                        server). Save your backup file and keep only a small SOL working float in
                        this hot fee-payer wallet.
                      </span>
                    </div>
                  ) : (
                    <div className={styles.keygenActions}>
                      <button
                        type="button"
                        className={styles.secondaryBtn}
                        onClick={handleGenerateHotKeypair}
                      >
                        <KeyRound size={14} /> Generate fresh fee-payer keypair (local)
                      </button>
                    </div>
                  )}

                  <div className={styles.deployActions}>
                    <a
                      href={AUDREN.cloudflareDeployGatewayUrl}
                      target="_blank"
                      rel="noreferrer"
                      className={styles.primaryBtn}
                    >
                      Deploy to Cloudflare Workers <ArrowUpRight size={15} />
                    </a>
                    <a
                      href={AUDREN.githubGateway}
                      target="_blank"
                      rel="noreferrer"
                      className={styles.secondaryLink}
                    >
                      Inspect reference source <ArrowUpRight size={13} />
                    </a>
                  </div>
                </div>

                <div className={styles.vaultTestBox}>
                  <span className={styles.fieldLabel}>Test your Gateway in the Web Vault</span>
                  <span className={styles.fieldHint}>
                    Opens /demo/ with an explicit confirmation banner for your https:// Gateway URL
                    (for http://localhost, enter it manually inside &ldquo;Use your own gateway&rdquo;).
                  </span>
                  <form
                    className={styles.vaultTestRow}
                    onSubmit={(e) => {
                      e.preventDefault()
                      handleOpenInVault()
                    }}
                  >
                    <input
                      type="url"
                      className={`${styles.input} mono`}
                      value={testGatewayUrl}
                      onChange={(e) => {
                        setTestGatewayUrl(e.target.value)
                        setTestGatewayError(null)
                      }}
                      placeholder={`https://${sanitizedWorkerName}.example.workers.dev`}
                      aria-label="Your deployed Audren Gateway URL"
                    />
                    <button type="submit" className={styles.primaryBtn}>
                      Test in Web Vault <ArrowRight size={14} />
                    </button>
                  </form>
                  {testGatewayError && <p className={styles.errorNote}>{testGatewayError}</p>}
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* SECTION 3: 4-HOOK MIDDLEWARE SHOWCASE */}
        <section className={shell.section} id="hooks">
          <div className="container">
          <div className={shell.sectionIntro}>
            <div>
              <h2>Four typed hooks + Mode 3 Holdings Gate. Fifteen non-overridable firewall invariants.</h2>
            </div>
            <p>
              Core enforces transaction wire validity, PDA bindings, calibrated Compute Unit caps,
              slot-pinned simulation, and anti-oracle opaque denials. Your hooks own commercial and
              compliance policy cleanly on top.
            </p>
          </div>

          <div className={shell.tabBar} role="tablist" aria-label="Gateway middleware hooks">
            {(['onRequest', 'holdingsGate', 'onQuoteFee', 'onBeforeBroadcast', 'onAfterSubmit'] as const).map(
              (hookKey) => (
                <button
                  key={hookKey}
                  id={`gw-hook-tab-${hookKey}`}
                  type="button"
                  role="tab"
                  aria-selected={activeHookTab === hookKey}
                  aria-controls={`gw-hook-panel-${hookKey}`}
                  className={`${shell.tabBtn} ${activeHookTab === hookKey ? shell.tabBtnActive : ''}`}
                  onClick={() => setActiveHookTab(hookKey)}
                >
                  <span className="mono">
                    {hookKey === 'holdingsGate' ? 'Mode 3 Holdings Gate' : hookKey}
                  </span>
                </button>
              ),
            )}
          </div>

          <div
            id={`gw-hook-panel-${activeHookTab}`}
            role="tabpanel"
            aria-labelledby={`gw-hook-tab-${activeHookTab}`}
            className={styles.panelDark}
          >
            <div className={styles.outputHead}>
              <div>
                <div className={styles.outputTitle}>{currentHook.title}</div>
                <div className="mono" style={{ fontSize: '12px', color: '#a5a298', marginTop: '4px' }}>
                  {currentHook.file}
                </div>
              </div>
              <button
                type="button"
                className={styles.darkBtn}
                disabled={activeHookTab === 'holdingsGate' && holdingsGateHookErrors.length > 0}
                title={
                  activeHookTab === 'holdingsGate' && holdingsGateHookErrors.length > 0
                    ? 'Fix invalid Holdings Gate settings before copying hook code'
                    : undefined
                }
                onClick={() => copyText('hook', currentHook.code)}
              >
                {copiedId === 'hook' ? <Check size={12} /> : <Copy size={12} />}
                {copiedId === 'hook' ? 'Copied' : 'Copy'}
              </button>
            </div>
            {activeHookTab === 'holdingsGate' && holdingsGateHookErrors.length > 0 && (
              <div
                role="alert"
                style={{
                  margin: '0 0 12px',
                  padding: '10px 12px',
                  borderRadius: '8px',
                  border: '1px solid rgba(255, 118, 117, 0.5)',
                  background: 'rgba(180, 35, 24, 0.16)',
                  color: '#ffd8d6',
                  fontSize: '13px',
                  lineHeight: 1.5,
                }}
              >
                Fix invalid Holdings Gate field{holdingsGateHookErrors.length > 1 ? 's' : ''} before copying: {holdingsGateHookErrors[0]}
              </div>
            )}
            <p style={{ margin: '0 0 12px', fontSize: '14px', lineHeight: 1.55, color: '#d6d2c7' }}>
              {currentHook.summary}
            </p>
            <pre className={styles.codeBox}>
              <code>{currentHook.code}</code>
            </pre>
          </div>
          </div>
        </section>

        {/* SECTION 4: BUILD IN ANY LANGUAGE */}
        <section className={shell.sectionAlt} id="spec">
          <div className="container">
            <div className={shell.sectionIntro}>
              <div>
                <h2>Implement in Cloudflare Workers, Rust, Go, Node.js, or Bun.</h2>
              </div>
              <p>
                Cloudflare Workers is the fast reference template, not a lock-in. Any HTTP service
                implementing the 3 required Gateway v1 endpoints and passing all 24 conformance
                checks works immediately with every Audren SDK and the Web Vault.
              </p>
            </div>

            <div className={shell.ledger3}>
              <article className={shell.ledgerCell}>
                <span className={shell.cellIndex}>Specification</span>
                <h3>audren-gateway/v1 &amp; OpenAPI 3.1</h3>
                <p className={shell.cellLead}>
                  Normative wire, firewall, error-code, and privacy-boundary contract for third-party
                  fee payers: GET /health, GET /v1/info, POST /v1/relay/submit, and optional GET
                  /v1/fee-quote. Swap routing (AudrenSwapRouter across Jupiter, DFlow, OKX, Titan,
                  Bedrock, and bloXroute on your app backend) and DeFi actions (such as Kamino Lending &amp;
                  Vaults via prepareExecViaEscrowAction) stay decoupled so Gateway operators never
                  need DEX aggregator keys or swap proxies.
                </p>
                <div className={shell.cellFoot}>
                  <a
                    href={`${AUDREN.githubGateway}/blob/main/spec/gateway-v1.md`}
                    target="_blank"
                    rel="noreferrer"
                    className={shell.textLink}
                  >
                    Read spec/gateway-v1.md <ArrowUpRight size={13} />
                  </a>
                </div>
              </article>

              <article className={shell.ledgerCell}>
                <span className={shell.cellIndex}>Automated verification</span>
                <h3>24-check conformance CLI</h3>
                <p className={shell.cellLead}>
                  Verify firewall rejections, read-only GlobalRootHistory full exits, CU clamping,
                  untrusted CPI priority-fee caps, opaque policy denials, and 200/202 settlement
                  against any deployment.
                </p>
                <div className={shell.cellFoot}>
                  <span className="mono" style={{ fontSize: '13px', color: 'var(--ink-muted)' }}>
                    npx --yes @audren-xyz/gateway-conformance
                  </span>
                </div>
              </article>

              <article className={shell.ledgerCell}>
                <span className={shell.cellIndex}>Production reference</span>
                <h3>Live hosted reference Gateways</h3>
                <p className={shell.cellLead}>
                  Audren runs live standalone Gateways directly from the open reference template
                  with signed US Treasury OFAC screening on R2, GeoIP blocking (CU, IR, KP, SY),
                  hybrid Mainnet fees, and free Devnet sponsorship.
                </p>
                <div className={shell.cellFoot}>
                  <a
                    href={`${AUDREN.gatewayUrl}/v1/info`}
                    target="_blank"
                    rel="noreferrer"
                    className={shell.textLink}
                  >
                    gateway.audren.xyz <ArrowUpRight size={13} />
                  </a>
                  <a
                    href={`${AUDREN.devnetGatewayUrl}/v1/info`}
                    target="_blank"
                    rel="noreferrer"
                    className={shell.textLink}
                  >
                    devnet-gateway.audren.xyz <ArrowUpRight size={13} />
                  </a>
                </div>
              </article>
            </div>

            <article className={`${shell.ledgerCell} ${shell.ledgerFull}`}>
              <span className={shell.cellIndex}>Post-quantum &amp; cryptographic hardening</span>
              <h3>Edge TLS 1.3 (X25519MLKEM768), VaultGuard pre-flight &amp; key rotation</h3>
              <ul className={`${shell.dashList} ${shell.dashListTwoCol}`}>
                <li>
                  Cryptographic posture: Hash-based note ownership, hybrid post-quantum
                  confidentiality for supported recipient memos, and classical BLS12-381 spend
                  soundness. Hosted reference Gateways (<code>gateway.audren.xyz</code> and{' '}
                  <code>devnet-gateway.audren.xyz</code>) enforce Minimum TLS Version 1.3 with
                  hybrid post-quantum <code>X25519MLKEM768</code> key exchange preferred for
                  supporting clients (classical X25519 TLS 1.3 fallback permitted for TLS 1.3
                  clients without PQ support; TLS 1.2 <code>kRSA</code> disabled, Always Use HTTPS
                  enabled) over a non-P-256 P-384 CA chain (Let&apos;s Encrypt <code>YE2</code> via
                  Workers Routes, clearing the February 23, 2027 (Windows) and March 15, 2027
                  (Chrome &amp; Edge) P-256 CA distrust deadlines), protecting connections negotiating{' '}
                  <code>X25519MLKEM768</code> against harvest-now-decrypt-later eavesdropping.
                </li>
                <li>
                  Core firewall enforces per-mint <code>VaultGuard</code> PDA bindings on every
                  public exit and <code>ExecViaEscrow</code>, pre-flighting rolling outflow caps
                  before simulation (returning <code>429 OUTFLOW_CAP_EXCEEDED</code> without
                  wasting RPC CU), enforcing optional <code>ALLOWED_ESCROW_SHARDS</code> and{' '}
                  <code>maxValidBlockHeight</code> deadlines (<code>408 DEADLINE_EXCEEDED</code>),
                  and blocking <code>PoolGuardian</code>, <code>VaultGuard</code>, permissionless{' '}
                  <code>TripSoundnessCanary (0x18)</code>, and <code>ArchiveRoot (0x19)</code> from
                  relayed traffic.
                </li>
                <li>
                  Standalone Node 22.13+, Bun, Deno, Fastify, or Hono servers can embed the same
                  firewall, pricing, and SQLite durable guard without Cloudflare bindings via{' '}
                  <code>@audren-xyz/gateway-core</code> (published on npm from{' '}
                  <code>audren-xyz/gateway/packages/gateway-core/</code>), with a pre-broadcast
                  durable WAL, in-flight nullifier/page locks with zero IP or reservation columns on
                  disk (rate-limit and pending reservation tables store daily RAM-salted IP digests
                  plus authenticated caller IDs when caller quotas apply, never raw IPs),
                  deterministic payload-matched idempotent retries, isolated read-only{' '}
                  <code>STATS_TOKEN</code> monitoring, and <code>SEND_RPC_HEADERS_JSON</code>{' '}
                  send-only forwarding.
                </li>
                <li>
                  Keep accumulated revenue in a cold hardware/multisig{' '}
                  <code>FEE_OWNER_PUBKEY</code> separate from hot Worker keys, rotate{' '}
                  <code>RELAYER_SECRETS_JSON</code> with zero downtime via dual-key overlap, and
                  select <code>AUTH_MODE=&quot;apikey&quot;</code> (constant-time SHA-256) whenever
                  zero-ECC inbound auth is required.
                </li>
                <li>
                  Because hot fee-payers and OFAC snapshot signing use Solana Ed25519 today,
                  operators can plan to register Solana native PQ Recovery Keys (targeted March 31,
                  2027) for cold treasuries and follow the Post-Quantum Security &amp; Cryptographic
                  Response Guide.
                </li>
              </ul>
              <div className={shell.cellFoot}>
                <a
                  href={AUDREN.cryptoResponseUrl}
                  target="_blank"
                  rel="noreferrer"
                  className={shell.textLink}
                >
                  Post-Quantum Security Guide <ArrowUpRight size={13} />
                </a>
                <Link href="/architecture#quantum-readiness" className={shell.textLink}>
                  Protocol quantum readiness matrix <ArrowRight size={13} />
                </Link>
              </div>
            </article>
          </div>
        </section>

        {/* CLOSING */}
        <section className={shell.closing}>
          <div className={`container ${shell.closingInner}`}>
            <div>
              <h2>Ready to integrate or run your own infrastructure?</h2>
              <p>
                Use AudrenGatewayClient with API keys or Bearer JWTs from @audren-xyz/sdk, or open the
                Web Vault and point it to your newly deployed Gateway.
              </p>
            </div>
            <div className={shell.closingActions}>
              <Link href="/demo" className="btn-paper">
                Open Web Vault
              </Link>
              <Link href="/developers" className={shell.closingLink}>
                SDK documentation <ArrowRight size={15} />
              </Link>
            </div>
          </div>
        </section>
      </main>

      <SiteFooter current="gateways" />
    </div>
  )
}
