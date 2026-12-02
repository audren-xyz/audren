'use client'

import { useMemo, useState } from 'react'
import Link from 'next/link'
import { useRouter } from 'next/navigation'
import { ArrowLeft, ArrowRight, ArrowUpRight, Check, Copy, Download } from 'lucide-react'
import { SiteHeader } from '@/components/SiteHeader'
import { SiteFooter } from '@/components/SiteFooter'
import { base58Decode } from '@/lib/audren-crypto'
import { AUDREN } from '@/lib/protocol'
import shell from '@/components/SubpageShell.module.css'
import styles from '@/components/GatewaysExperience.module.css'

type FeeModel = 'free' | 'onchain' | 'offchain' | 'hybrid'
type AuthMode = 'none' | 'apikey' | 'jwt' | 'either'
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

const HOOK_EXAMPLES: Record<HookTab, { title: string; file: string; summary: string; code: string }> = {
  onRequest: {
    title: 'onRequest: GeoIP, API Keys, JWT/KYC & x402',
    file: 'Conceptual snippet (full recipe: cloudflare/src/hooks/examples/x402-micropayment.ts)',
    summary:
      'Runs before any RPC call or simulation. Enforce regional access rules, API key or JWT/KYC claims, per-caller rate limits, or HTTP 402 micropayments.',
    code: `import type { GatewayHooks } from '../../types';

// Full production recipe: createX402MicropaymentHook(...) verifies PAYMENT-SIGNATURE
// against a facilitator (add "payment-signature" to CORS_EXTRA_ALLOW_HEADERS).
export const hooks: GatewayHooks = {
  async onRequest(ctx) {
    if (ctx.route === 'submit' && !ctx.callerId) {
      const challenge = btoa(
        JSON.stringify({
          x402Version: 2,
          scheme: 'exact',
          network: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
          asset: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
          payTo: '<YOUR_USDC_TREASURY_PUBKEY>',
          maxAmountRequired: '10000',
          description: 'Audren Gateway relay request',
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
};`,
  },
  holdingsGate: {
    title: 'Mode 3 Holdings Gate: VIP / Token-Gated Relay (>= X SOL or USDC)',
    file: 'Production drop-in recipe: cloudflare/src/hooks/examples/holdings-threshold-gate.ts',
    summary:
      'Verify a live audren-balance-proof/v1 proof from X-Audren-Holdings-Proof in pure JavaScript (@noble/curves/bn254, zero WASM, 1 batched Solana RPC call) to grant fee-exempt or gated relay without learning exact balances or addresses. Wallets auto-discover policy.holdingsGate from /v1/info via proveHoldingsForGateway(). Privacy boundary: live NullifierPDA unspentness shares backing note nullifiers with the Gateway; users can rotate the note via a private self-transfer to isolate future spends.',
    code: `import { WSOL_MINT } from '@audren-xyz/sdk';
import { createHoldingsThresholdGateHook } from './examples/holdings-threshold-gate';

// Register in cloudflare/src/hooks/index.ts (CUSTOM_HOOKS)
// Add "x-audren-holdings-proof" to CORS_EXTRA_ALLOW_HEADERS in wrangler.jsonc
export const CUSTOM_HOOKS = [
  createHoldingsThresholdGateHook({
    mint: WSOL_MINT,
    minThreshold: 20_000_000_000n, // >= 20 SOL (use 1n for hidden-asset ownership)
    verifierDomain: 'relay.myapp.com',
    mode: 'sponsor_if_proven', // or 'require_proof' for strict 403 gating
    tierLabel: 'vip_sol',
    maxSimulatedCostLamports: 15_000_000n, // rent-arbitrage guard
  }),
];`,
  },
  onQuoteFee: {
    title: 'onQuoteFee: Custom Swap Bps, Flat Tolls & Partner Discounts',
    file: 'Conceptual snippet (full recipe: cloudflare/src/hooks/examples/tiered-toll.ts)',
    summary:
      'Customize fee quotes per caller tier, token mint, or target DeFi program. Charge convenience bps on swaps, flat tolls on transfers, or waive fees on your partner router.',
    code: `import type { GatewayHooks } from '../../types';

const PARTNER_ROUTER = 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4';

export const hooks: GatewayHooks = {
  async onQuoteFee(ctx, draft) {
    if (draft.billingMode !== 'self_paying') return draft;
    // 0 bps on a partner router (keeps underlying flat/cost floor); custom toll otherwise
    if (ctx.op === 'exec_escrow' && ctx.targetProgramId === PARTNER_ROUTER) {
      return { ...draft, feeBps: 0, requiredNetUnits: draft.minFlatFeeUnits };
    }
    return {
      ...draft,
      requiredNetUnits: draft.requiredNetUnits + 100_000n,
    };
  },
};`,
  },
  onBeforeBroadcast: {
    title: 'onBeforeBroadcast: OFAC Screening, KYC Caps & Proof-of-Innocence',
    file: 'Conceptual snippet (full recipe: cloudflare/src/hooks/examples/poi-verifier.ts)',
    summary:
      'Runs after slot-pinned simulation with all decoded public recipients, token account owners, and router targets. Core enforces opaque 403 POLICY_DENIED on every policy denial.',
    code: `import type { GatewayHooks } from '../../types';

// Full production recipe: createPoiVerifierHook(...) also checks aspId,
// aspRootHex against accepted ASP roots, and verifies the cryptographic proof.
export const hooks: GatewayHooks = {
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
};`,
  },
  onAfterSubmit: {
    title: 'onAfterSubmit: Zero-PII Billing, SIEM & R2 Audit Archival',
    file: 'Conceptual snippet (full implementation: cloudflare/src/hooks/audit.ts)',
    summary:
      'Executes asynchronously inside ctx.waitUntil() after the HTTP response is returned, adding zero latency to user confirmations. Never emits raw IPs or nullifier hashes.',
    code: `import { isSafePublicHttpsUrl } from '../config';
import type { GatewayHooks } from '../types';

export const hooks: GatewayHooks = {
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
        callerId: ctx.callerId,
        op: outcome.op,
        status: outcome.status,
        signature: outcome.signature,
        feeMint: outcome.feeMint,
        feePaidUnits: outcome.feePaidUnits,
      }),
    });
  },
};`,
  },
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
  const [costMultiplierBps, setCostMultiplierBps] = useState('11500')
  const [wsolMinLamports, setWsolMinLamports] = useState('2000000')
  const [usdcMinUnits, setUsdcMinUnits] = useState('250000')
  const [flatTollLamports, setFlatTollLamports] = useState('0')
  const [enablePriceFeed, setEnablePriceFeed] = useState(false)
  const [allowOnboardingSubsidy, setAllowOnboardingSubsidy] = useState(true)

  const [blockedCountries, setBlockedCountries] = useState<string[]>(['CU', 'IR', 'KP', 'SY'])
  const [blockedUsStates, setBlockedUsStates] = useState<string[]>([])
  const [blockTorExit, setBlockTorExit] = useState(false)
  const [enableScreening, setEnableScreening] = useState(true)
  const [authMode, setAuthMode] = useState<AuthMode>('none')
  const [authRequired, setAuthRequired] = useState(false)
  const [jwtKycClaim, setJwtKycClaim] = useState(false)

  const [useSendRpc, setUseSendRpc] = useState(true)
  const [allowedTargets, setAllowedTargets] = useState('')
  const [corsExtraHeaders, setCorsExtraHeaders] = useState('')
  const [enableHoldingsGate, setEnableHoldingsGate] = useState(false)
  const [holdingsGateMode, setHoldingsGateMode] = useState<'sponsor_if_proven' | 'require_proof'>(
    'sponsor_if_proven',
  )
  const [holdingsGateAsset, setHoldingsGateAsset] = useState<'SOL' | 'USDC' | 'CUSTOM'>('SOL')
  const [holdingsGateCustomMint, setHoldingsGateCustomMint] = useState('')
  const [holdingsGateOwnershipOnly, setHoldingsGateOwnershipOnly] = useState(false)
  const [holdingsGateMin, setHoldingsGateMin] = useState('20')
  const [holdingsGateDomain, setHoldingsGateDomain] = useState('')
  const [enableR2Audit, setEnableR2Audit] = useState(false)
  const [enableRefillCron, setEnableRefillCron] = useState(false)
  const [enableLookaheadCron, setEnableLookaheadCron] = useState(false)

  const [activeOutputTab, setActiveOutputTab] = useState<'wrangler' | 'commands'>('wrangler')
  const [activeHookTab, setActiveHookTab] = useState<HookTab>('onRequest')
  const [copiedId, setCopiedId] = useState<string | null>(null)
  const [testGatewayUrl, setTestGatewayUrl] = useState('')
  const [testGatewayError, setTestGatewayError] = useState<string | null>(null)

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

  const generatedWrangler = useMemo(() => {
    const bpsNum = Math.max(0, Math.min(2000, Number.parseInt(swapWithdrawBps || '0', 10) || 0))
    const rawMaxBps = Math.max(50, Math.min(5000, Number.parseInt(maxFeeBps || '450', 10) || 450))
    const maxBpsNum = Math.max(bpsNum, rawMaxBps)
    const multNum = Math.max(10000, Math.min(50000, Number.parseInt(costMultiplierBps || '11500', 10) || 11500))
    const wsolMin = /^\d+$/.test(wsolMinLamports.trim()) ? wsolMinLamports.trim() : '2000000'
    const usdcMin = /^\d+$/.test(usdcMinUnits.trim()) ? usdcMinUnits.trim() : '250000'
    const flatToll = /^\d+$/.test(flatTollLamports.trim()) ? flatTollLamports.trim() : '0'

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

    const vars: Record<string, string> = {
      CLUSTER: cluster,
      ENVIRONMENT: 'production',
      PROGRAM_ID: programId.trim() || AUDREN.programId,
      ALLOWED_POOL_IDS: allowedPools.trim() || '0',
      FEE_MODEL: feeModel,
      FEE_OWNER_PUBKEY: feeOwnerPubkey.trim(),
      FEE_SCHEDULE_JSON: JSON.stringify(feeSchedule),
      SELF_PAY_MARGIN_BPS: String(multNum),
      PRICE_FEED_URL: effectiveEnablePriceFeed ? 'https://api.jup.ag/price/v3' : '',
      ALLOW_PUBLIC_ONBOARDING_SUBSIDY:
        feeModel === 'hybrid' && allowOnboardingSubsidy ? 'true' : 'false',
      MAX_DAILY_SPONSORED_SOL: cluster === 'devnet' ? '1.0' : '0.05',
      BLOCKED_COUNTRIES: blockedCountries.join(','),
      BLOCKED_US_STATES: blockedUsStates.join(','),
      BLOCK_TOR_EXIT: blockTorExit ? 'true' : 'false',
      GEO_FAIL_CLOSED: 'true',
      SCREENING_ENABLED: enableScreening ? 'true' : 'false',
      SCREENING_LIST_URL: enableScreening ? 'r2://screening/ofac-solana.json' : '',
      SCREENING_SIGNING_PUBKEY_HEX: enableScreening ? '<YOUR_ED25519_SIGNING_PUBKEY_HEX>' : '',
      SCREENING_MAX_AGE_SEC: '86400',
      AUTH_MODE: effectiveAuthMode,
      AUTH_REQUIRED: effectiveAuthRequired ? 'true' : 'false',
      ...(effectiveAuthMode === 'jwt' || effectiveAuthMode === 'either'
        ? {
            JWT_JWKS_URL: 'https://<your-idp>/.well-known/jwks.json',
            JWT_ISSUER: 'https://<your-idp>',
            JWT_AUDIENCE: sanitizedWorkerName,
            JWT_ALLOWED_ALGS: 'EdDSA,ES256',
            ...(jwtKycClaim ? { JWT_REQUIRED_CLAIMS_JSON: JSON.stringify({ kyc_verified: true }) } : {}),
          }
        : {}),
      ALLOWED_TARGET_PROGRAMS: allowedTargets.trim(),
      CORS_ORIGINS: '*',
      ...(mergedCorsExtraHeaders ? { CORS_EXTRA_ALLOW_HEADERS: mergedCorsExtraHeaders } : {}),
      ENABLE_REFILL_CRON: effectiveEnableRefillCron ? 'true' : 'false',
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

    return `// Zero-secret Cloudflare Worker config\n// Save: gateway/cloudflare/wrangler.prod.jsonc\n// Secrets: wrangler secret put -c wrangler.prod.jsonc\n${JSON.stringify(cfg, null, 2)}\n`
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
    blockedCountries,
    blockedUsStates,
    blockTorExit,
    enableScreening,
    authMode,
    authRequired,
    jwtKycClaim,
    allowedTargets,
    corsExtraHeaders,
    enableHoldingsGate,
    enableR2Audit,
    enableRefillCron,
    enableLookaheadCron,
  ])

  const generatedCommands = useMemo(() => {
    const cfgFlag = '--config wrangler.prod.jsonc'
    const effectiveAuthMode = feeModel === 'offchain' && authMode === 'none' ? 'apikey' : authMode
    const effectiveAuthRequired =
      feeModel === 'offchain' ? true : effectiveAuthMode === 'none' ? false : authRequired
    const lines = [
      '# 1. Clone the standalone Audren Gateway reference repository and install (Node >= 22.13, pnpm 10)',
      'git clone https://github.com/audren-xyz/gateway.git',
      'cd gateway/cloudflare && npx --yes pnpm@10 install --frozen-lockfile',
      '# Download wrangler.prod.jsonc from the previous tab into gateway/cloudflare/wrangler.prod.jsonc (gitignored)',
    ]
    if (effectiveAuthMode === 'jwt' || effectiveAuthMode === 'either') {
      lines.push('# Before deploying: replace https://<your-idp> in JWT_JWKS_URL and JWT_ISSUER inside wrangler.prod.jsonc')
    }
    if (enableHoldingsGate) {
      lines.push('# Mode 3 Holdings Gate enabled: register createHoldingsThresholdGateHook(...) in cloudflare/src/hooks/index.ts (copy snippet from the Mode 3 Holdings Gate tab below)')
    }
    if (enableScreening || enableR2Audit) {
      lines.push('')
      lines.push('# 2. Provision required R2 buckets (and signed OFAC screening snapshot if enabled)')
    }
    if (enableScreening) {
      lines.push(`pnpm exec wrangler r2 bucket create ${sanitizedWorkerName}-screening ${cfgFlag}`)
      lines.push('npx --yes @audren-xyz/gateway-screening-publisher --generate-key  # paste signingPubkeyHex into SCREENING_SIGNING_PUBKEY_HEX inside wrangler.prod.jsonc before deploying')
      lines.push('SCREENING_SIGNING_KEY_HEX=<YOUR_64_HEX_SEED> npx --yes @audren-xyz/gateway-screening-publisher --out /tmp/ofac-solana.json --min-addresses 1')
      lines.push(`pnpm exec wrangler r2 object put ${sanitizedWorkerName}-screening/screening/ofac-solana.json --file /tmp/ofac-solana.json --content-type application/json --remote ${cfgFlag}`)
      lines.push('# Schedule refreshes within SCREENING_MAX_AGE_SEC=86400 (e.g. .github/workflows/publish-screening.yml every 6h: configure GitHub production secrets SCREENING_SIGNING_KEY_HEX, SCREENING_R2_BUCKET, CLOUDFLARE_ACCOUNT_ID, CLOUDFLARE_API_TOKEN)')
    }
    if (enableR2Audit) {
      lines.push(`pnpm exec wrangler r2 bucket create ${sanitizedWorkerName}-audit ${cfgFlag}`)
    }
    const deployStepNum = enableScreening || enableR2Audit ? 3 : 2
    lines.push('')
    lines.push(`# ${deployStepNum}. Deploy the Worker first so Cloudflare creates the service before attaching secrets`)
    lines.push(`pnpm exec wrangler deploy ${cfgFlag}`)
    lines.push('')
    lines.push(
      `# ${deployStepNum + 1}. Generate a dedicated hot fee-payer keypair outside the repo, fund it (>= 0.02 SOL; ~0.25 SOL recommended), and upload secrets`,
    )
    lines.push('mkdir -p ~/.config/audren-gateway && chmod 700 ~/.config/audren-gateway')
    lines.push('solana-keygen new --no-bip39-passphrase -o ~/.config/audren-gateway/payer.json')
    if (cluster === 'devnet') {
      lines.push('solana airdrop 1 "$(solana-keygen pubkey ~/.config/audren-gateway/payer.json)" --url devnet')
    } else {
      lines.push('# Transfer ~0.25 SOL on Mainnet to: solana-keygen pubkey ~/.config/audren-gateway/payer.json')
    }
    lines.push('KEY_B64=$(node -e "const os=require(\'os\'),fs=require(\'fs\'); const a=JSON.parse(fs.readFileSync(os.homedir()+\'/.config/audren-gateway/payer.json\',\'utf8\')); console.log(Buffer.from(a).toString(\'base64\'))")')
    lines.push(`printf '["%s"]\\n' "$KEY_B64" | pnpm exec wrangler secret put RELAYER_SECRETS_JSON ${cfgFlag}`)
    lines.push(`pnpm exec wrangler secret put RPC_URL ${cfgFlag}`)
    if (useSendRpc) {
      lines.push('# Optional staked SWQoS / Jito / Sender landing endpoint')
      lines.push(`pnpm exec wrangler secret put SEND_RPC_URL ${cfgFlag}`)
    }
    if (feeModel === 'onchain' || feeModel === 'hybrid') {
      lines.push(
        feeModel === 'onchain'
          ? '# Required for private transfers in onchain mode: read-only Mode 2 FullViewingKey JSON {"spendPkHex":"...","nkHex":"...","viewSkHex":"...","viewPkHex":"..."}'
          : '# Optional read-only Mode 2 FullViewingKey JSON {"spendPkHex":"...","nkHex":"...","viewSkHex":"...","viewPkHex":"..."} for shielded cm2 transfer fees',
      )
      lines.push(`pnpm exec wrangler secret put RELAYER_FVK_JSON ${cfgFlag}`)
    }
    const effectiveEnablePriceFeed =
      cluster === 'mainnet' && (feeModel === 'onchain' || feeModel === 'hybrid') && enablePriceFeed
    if (effectiveEnablePriceFeed) {
      lines.push(`pnpm exec wrangler secret put PRICE_FEED_API_KEY ${cfgFlag}`)
    }
    if (effectiveAuthMode === 'apikey' || effectiveAuthMode === 'either') {
      lines.push(
        '# API_KEYS_JSON format: [{"keySha256Hex":"<sha256_hex_of_key>","callerId":"partner-a","rateLimitPerMin":120,"feeExempt":true}]',
      )
      lines.push(`pnpm exec wrangler secret put API_KEYS_JSON ${cfgFlag}`)
    }
    lines.push('')
    lines.push(`# ${deployStepNum + 2}. Verify against the 24-check Gateway v1 conformance suite`)
    const conformanceAuthArg = effectiveAuthRequired
      ? effectiveAuthMode === 'jwt'
        ? ' --bearer <YOUR_JWT>'
        : ' --api-key <YOUR_API_KEY>'
      : ''
    lines.push(
      `npx --yes @audren-xyz/gateway-conformance --url https://${sanitizedWorkerName}.<your-subdomain>.workers.dev --cluster ${cluster}${conformanceAuthArg}`,
    )
    return lines.join('\n')
  }, [
    useSendRpc,
    feeModel,
    enablePriceFeed,
    authMode,
    authRequired,
    enableScreening,
    enableHoldingsGate,
    enableR2Audit,
    sanitizedWorkerName,
    cluster,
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
    router.push(`/demo/?gateway=${encodeURIComponent(trimmed)}&cluster=${cluster}`)
  }

  const holdingsGateMintError = useMemo(() => {
    if (holdingsGateAsset !== 'CUSTOM') return null
    const raw = holdingsGateCustomMint.trim()
    if (!raw) return null
    try {
      const decoded = base58Decode(raw)
      if (decoded.byteLength !== 32) {
        return `Invalid Solana mint address (decoded ${decoded.byteLength} bytes; expected 32 bytes).`
      }
      return null
    } catch {
      return 'Invalid Base58 Solana mint address (check for typos or invalid characters like 0, O, I, l).'
    }
  }, [holdingsGateAsset, holdingsGateCustomMint])

  const normalizeHoldingsDomain = (rawInput: string) =>
    rawInput
      .trim()
      .replace(/^[a-z][a-z0-9+.-]*:\/\//i, '')
      .replace(/[/?#].*$/, '')
      .replace(/[^\x21-\x7e]/g, '')
      .toLowerCase()

  const holdingsGateDomainWarning = useMemo(() => {
    const raw = holdingsGateDomain.trim()
    if (!raw) return null
    if (/:\/\/|[/?#]/.test(raw)) {
      const stripped = normalizeHoldingsDomain(raw)
      return `Normalized to bare hostname "${stripped || `${sanitizedWorkerName}.<your-subdomain>.workers.dev`}" (no scheme, path, query, or hash).`
    }
    if (/\s/.test(raw)) {
      return 'Spaces removed: verifierDomain must be a bare ASCII hostname.'
    }
    return null
  }, [holdingsGateDomain, sanitizedWorkerName])

  const holdingsGateThresholdError = useMemo(() => {
    if (holdingsGateOwnershipOnly) return null
    const cleanMin = holdingsGateMin.trim().replace(/,/g, '')
    if (!cleanMin) return 'Enter a positive threshold (or check "Asset ownership only" for >= 1 base unit).'
    const decimals = holdingsGateAsset === 'SOL' ? 9 : holdingsGateAsset === 'USDC' ? 6 : 0
    if (decimals === 0) {
      if (!/^\d+$/.test(cleanMin)) return 'For a custom mint, enter a whole integer in base units (e.g. 1000000).'
      const val = BigInt(cleanMin)
      if (val < 1n || val > 0xffff_ffff_ffff_ffffn) return 'Base units must be between 1 and u64::MAX.'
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
    if (val < 1n || val > 0xffff_ffff_ffff_ffffn) return 'Threshold must be greater than 0 and fit in u64.'
    return null
  }, [holdingsGateAsset, holdingsGateMin, holdingsGateOwnershipOnly])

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
    const cleanMin = holdingsGateMin.trim().replace(/,/g, '')
    let baseUnitsStr = holdingsGateOwnershipOnly
      ? '1n'
      : holdingsGateAsset === 'SOL'
        ? '20_000_000_000n'
        : holdingsGateAsset === 'USDC'
          ? '300_000_000n'
          : '1n'
    let effectiveMinLabel = holdingsGateOwnershipOnly
      ? '1 base unit (hidden asset ownership)'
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
    return `${mintImport}import { createHoldingsThresholdGateHook } from './examples/holdings-threshold-gate';

// Register in cloudflare/src/hooks/index.ts (CUSTOM_HOOKS)
// Add "x-audren-holdings-proof" to CORS_EXTRA_ALLOW_HEADERS in wrangler.prod.jsonc
// (auto-included when Mode 3 Holdings Gate is checked in the Policy Builder above).
export const CUSTOM_HOOKS = [
  createHoldingsThresholdGateHook({
    mint: ${mintExpr},
    minThreshold: ${baseUnitsStr}, // >= ${effectiveMinLabel}
    verifierDomain: ${JSON.stringify(cleanDomain)},
    mode: '${holdingsGateMode}', // ${modeComment}
    tierLabel: '${tierLabel}',
    maxSimulatedCostLamports: 15_000_000n, // rent-arbitrage guard
  }),
];`
  }, [
    cluster,
    holdingsGateAsset,
    holdingsGateCustomMint,
    holdingsGateMintError,
    holdingsGateOwnershipOnly,
    holdingsGateMin,
    holdingsGateDomain,
    holdingsGateMode,
    sanitizedWorkerName,
  ])

  const currentHook =
    activeHookTab === 'holdingsGate'
      ? { ...HOOK_EXAMPLES.holdingsGate, code: dynamicHoldingsGateCode }
      : HOOK_EXAMPLES[activeHookTab]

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
                <li>Zero third-party IP or timing exposure outside your own RPC provider</li>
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
                    </label>
                    <label className={styles.field}>
                      <span className={styles.fieldLabel}>Allowed Pool IDs</span>
                      <input
                        className={`${styles.input} mono`}
                        value={allowedPools}
                        onChange={(e) => setAllowedPools(e.target.value)}
                        placeholder="0"
                      />
                    </label>
                    <label className={styles.field}>
                      <span className={styles.fieldLabel}>Cold Fee Owner Pubkey (optional)</span>
                      <input
                        className={`${styles.input} mono`}
                        value={feeOwnerPubkey}
                        onChange={(e) => setFeeOwnerPubkey(e.target.value)}
                        placeholder="Defaults to hot fee payer"
                      />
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
                      </>
                    )}
                    {feeModel === 'hybrid' && (
                      <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                        <input
                          type="checkbox"
                          checked={allowOnboardingSubsidy}
                          onChange={(e) => setAllowOnboardingSubsidy(e.target.checked)}
                        />
                        <span>Sponsor bounded single private transfers for public onboarding</span>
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
                        checked={enableScreening}
                        onChange={(e) => setEnableScreening(e.target.checked)}
                      />
                      <span>
                        Enable signed OFAC SDN / multi-feed address screening (screen.ts + R2 snapshot)
                      </span>
                    </label>

                    <label className={styles.field}>
                      <span className={styles.fieldLabel}>Authentication mode</span>
                      <select
                        className={styles.select}
                        value={feeModel === 'offchain' && authMode === 'none' ? 'apikey' : authMode}
                        onChange={(e) => {
                          const next = e.target.value as AuthMode
                          setAuthMode(next)
                          if (next === 'none') setAuthRequired(false)
                        }}
                      >
                        <option value="none" disabled={feeModel === 'offchain'}>
                          none (public)
                        </option>
                        <option value="apikey">apikey (x-api-key)</option>
                        <option value="jwt">jwt (Bearer JWKS)</option>
                        <option value="either">either (API key or JWT)</option>
                      </select>
                    </label>

                    <label className={styles.field}>
                      <span className={styles.fieldLabel}>Allowed Tag 6 target programs</span>
                      <input
                        className={`${styles.input} mono`}
                        value={allowedTargets}
                        onChange={(e) => setAllowedTargets(e.target.value)}
                        placeholder="Empty = permissionless"
                      />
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
                      <label className={`${styles.checkRow} ${styles.fieldFull}`}>
                        <input
                          type="checkbox"
                          checked={jwtKycClaim}
                          onChange={(e) => setJwtKycClaim(e.target.checked)}
                        />
                        <span>Require JWT claim kyc_verified: true (zero-code KYC gating)</span>
                      </label>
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
                              <span style={{ fontSize: 12, color: '#9c2d19' }}>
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
                            Hidden asset ownership only (&gt;= 1 base unit: proves they hold the token without setting a minimum amount)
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
                              <span style={{ fontSize: 12, color: '#9c2d19' }}>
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
                          {holdingsGateDomainWarning && (
                            <span style={{ fontSize: 12, color: '#8a5a00' }}>
                              {holdingsGateDomainWarning}
                            </span>
                          )}
                        </label>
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
                            ? 'x-audren-holdings-proof (auto-added) + optional extras'
                            : 'e.g. x-audren-holdings-proof, x-kyc-token'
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
                      <span>Zero-PII R2 audit logs</span>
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
                    </div>
                    <div className={styles.outputActions}>
                      <button
                        type="button"
                        className={styles.darkBtn}
                        onClick={() =>
                          copyText(
                            activeOutputTab,
                            activeOutputTab === 'wrangler' ? generatedWrangler : generatedCommands,
                          )
                        }
                      >
                        {copiedId === activeOutputTab ? <Check size={12} /> : <Copy size={12} />}
                        {copiedId === activeOutputTab ? 'Copied' : 'Copy'}
                      </button>
                      {activeOutputTab === 'wrangler' && (
                        <button type="button" className={styles.darkBtn} onClick={downloadWrangler}>
                          <Download size={12} /> Download
                        </button>
                      )}
                    </div>
                  </div>
                  <pre className={styles.codeBox}>
                    <code>{activeOutputTab === 'wrangler' ? generatedWrangler : generatedCommands}</code>
                  </pre>
                </div>

                <div className={styles.deployCard}>
                  <h3>Deploy to Cloudflare Workers in a few clicks</h3>
                  <p>
                    Forks the standalone cloudflare/ directory into your own GitHub and Cloudflare
                    account with the SQLite RelayGuard Durable Object pre-wired. Add your RPC_URL
                    and RELAYER_SECRETS_JSON secrets, paste the generated vars into your Wrangler
                    config, and you are live.
                  </p>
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
                onClick={() => copyText('hook', currentHook.code)}
              >
                {copiedId === 'hook' ? <Check size={12} /> : <Copy size={12} />}
                {copiedId === 'hook' ? 'Copied' : 'Copy'}
              </button>
            </div>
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
                  and Bedrock) stays decoupled on the client so Gateway operators never need DEX
                  aggregator keys or swap proxies.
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
                    npx @audren-xyz/gateway-conformance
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
                    href={`${AUDREN.devnetRelayUrl}/v1/info`}
                    target="_blank"
                    rel="noreferrer"
                    className={shell.textLink}
                  >
                    devnet-relay.audren.xyz <ArrowUpRight size={13} />
                  </a>
                </div>
              </article>
            </div>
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
