import type { AggregatorId, Cluster } from './types'
import type { RelayGuard } from './policy/guard-do'
import type { FullViewingKey } from '@audren-xyz/sdk'
import { base58Decode, formatAudrenAddress, validateNk } from '@audren-xyz/sdk'
import { x25519 } from '@noble/curves/ed25519.js'

export interface Env {
  RELAY_GUARD: DurableObjectNamespace<RelayGuard>

  // Secrets (configured exclusively via `wrangler secret put`)
  MAINNET_RPC_URL?: string
  DEVNET_RPC_URL?: string
  MAINNET_RELAYER_SECRET_B64?: string
  DEVNET_RELAYER_SECRET_B64?: string
  /**
   * Optional JSON array of base64 32- or 64-byte Ed25519 fee-payer secrets (`>= active_lanes`)
   * for parallel fee-payer isolation across independent lane rollovers and read-only full exits.
   * Falls back to single `*_RELAYER_SECRET_B64`.
   */
  MAINNET_RELAYER_SECRETS_JSON?: string
  DEVNET_RELAYER_SECRETS_JSON?: string
  /**
   * Optional read-only relayer `FullViewingKey` JSON
   * (`{ spendPkHex, nkHex, viewSkHex, viewPkHex }`)
   * with ZERO spend authority on the hot Worker, enabling Mode 1 shielded `cm2` fee verification
   * on private `Transact` transfers (`ASSET_MODE_PRIVATE`).
   */
  MAINNET_RELAYER_FVK_JSON?: string
  DEVNET_RELAYER_FVK_JSON?: string

  // Aggregator API credentials
  JUPITER_API_URL?: string
  JUPITER_API_KEY?: string
  BEDROCK_API_URL?: string
  BEDROCK_API_KEY?: string
  BEDROCK_SIGNING_KEY?: string
  BEDROCK_JWT_KID?: string
  BEDROCK_JWT_ISS?: string
  BEDROCK_JWT_AUD?: string
  BEDROCK_JWT_SUB?: string
  DFLOW_API_URL?: string
  DFLOW_API_KEY?: string
  TITAN_API_URL?: string
  TITAN_API_KEY?: string
  OKX_API_URL?: string
  OKX_API_KEY?: string
  OKX_SECRET_KEY?: string
  OKX_PASSPHRASE?: string
  BLOXROUTE_API_URL?: string
  BLOXROUTE_AUTH_HEADER?: string

  // Optional internal admin bearer token for manual treasury refill
  RELAY_ADMIN_TOKEN?: string

  // Non-secret tunable policy vars (from wrangler.jsonc)
  DEFAULT_AGGREGATOR?: string
  ENABLED_AGGREGATORS?: string
  ALLOWED_PRE_IX_PROGRAMS?: string
  ALLOWED_PRE_IX_RULES_JSON?: string
  AUDITED_SWAP_ROUTER_PROGRAMS?: string
  SELF_PAY_FEE_MINTS?: string
  BASE_SWAP_FEE_BPS?: string
  MAX_SELF_PAY_BPS?: string
  MICRO_SWAP_FEE_BPS?: string
  ALLOW_MICRO_SWAP_SUBSIDY?: string
  SELF_PAY_MARGIN_BPS?: string
  MAX_DAILY_SPONSORED_SOL_MAINNET?: string
  MAX_DAILY_SPONSORED_SOL_DEVNET?: string
  MAX_DAILY_REVERT_BURN_SOL_MAINNET?: string
  MAX_DAILY_REVERT_BURN_SOL_DEVNET?: string
  SPONSORED_PER_IP_PER_HOUR_MAINNET?: string
  SPONSORED_PER_IP_PER_DAY_MAINNET?: string
  SPONSORED_COOLDOWN_SEC_MAINNET?: string
  SELF_PAY_PER_IP_PER_10M?: string
  REFILL_MIN_SOL?: string
  REFILL_MIN_TOKEN_USD?: string
  CORS_ORIGINS?: string
}

export interface PreIxRule {
  programId: string
  discriminatorPrefixHex: string
  discriminatorBytes: Uint8Array
  maxDataLen: number
}

export interface RelayPolicyConfig {
  defaultAggregator: AggregatorId
  enabledAggregators: Set<AggregatorId>
  /** Strictly allowlisted zero-signer crank programs permitted in `preInstructions` before Tag 6. */
  allowedPreIxPrograms: Set<string>
  /** Optional stricter per-instruction discriminator + max-length rules for `preInstructions` (`null` = unset; `[]` = deny all). */
  allowedPreIxRules: PreIxRule[] | null
  /** Non-empty when security-critical operator config failed validation (causes fail-closed 503 POLICY_ERROR). */
  configErrors: string[]
  /**
   * Audited Solana DEX aggregator router programs governing BOTH automated treasury refill swaps
   * AND `/v1/relay/submit` `ExecViaEscrow` untrusted-CPI classification (unlisted routers are
   * treated as untrusted CPI targets: `5_000` vs `50_000` lamport priority-fee cap, pre-sim and
   * in-flight revert-burn cooldown serialization, and `DAILY_SPONSOR_BUDGET_REACHED` gating).
   */
  auditedSwapRouterPrograms: Set<string>
  /**
   * Liquid, vetted SPL / Token-2022 mints permitted to earn `isSelfPaying = true` fee credit
   * and eligible for automated treasury refill.
   */
  selfPayFeeMints: Set<string>
  baseSwapFeeBps: number
  maxSelfPayBps: number
  microSwapFeeBps: number
  allowMicroSwapSubsidy: boolean
  /** Basis points multiplier over raw lamport cost (11000 = 1.10x). */
  selfPayMarginBps: number
  maxDailySponsoredLamports: Record<Cluster, bigint>
  /** Independent daily global revert-burn ceiling so self-pay-only relays (`MAX_DAILY_SPONSORED_SOL_*=0`) do not halt on a single revert. */
  maxDailyRevertBurnLamports: Record<Cluster, bigint>
  sponsoredPerIpPerHour: Record<Cluster, number>
  sponsoredPerIpPerDay: Record<Cluster, number>
  sponsoredCooldownSec: Record<Cluster, number>
  selfPayPerIpPer10m: number
  refillMinSol: number
  refillMinTokenUsd: number
  corsOrigins: string[]
}

const VALID_AGGREGATORS: readonly AggregatorId[] = ['jupiter', 'bedrock', 'dflow', 'titan', 'okx', 'bloxroute']

/**
 * Default zero-signer DeFi refresh/oracle crank programs permitted in `preInstructions`
 * immediately before Audren Tag 6 (`ExecViaEscrow`):
 *   - Kamino Lending (`KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD`)
 *   - Kamino Vaults (`KvauGMspG5k6rtzrqqn7WNn3oZdyKqLKwK2XWQ8FLjd` + legacy `kvauTFR8qm1dhniz6pYuBZkuene3Hfrs1VQhVRgCNrr`)
 *   - Pyth Solana Receiver (`rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ`)
 *   - Sanctum S Controller (`5ocnV1qiCgaQR8Jb8xWnVbApfaygJ8tNoZfgPwsgx9kx`)
 */
export const DEFAULT_ALLOWED_PRE_IX_PROGRAMS: readonly string[] = [
  'KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD',
  'KvauGMspG5k6rtzrqqn7WNn3oZdyKqLKwK2XWQ8FLjd',
  'kvauTFR8qm1dhniz6pYuBZkuene3Hfrs1VQhVRgCNrr',
  'rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ',
  '5ocnV1qiCgaQR8Jb8xWnVbApfaygJ8tNoZfgPwsgx9kx',
]

/**
 * Audited Solana mainnet DEX aggregator router programs governing BOTH automated treasury refill
 * swaps AND `/v1/relay/submit` `ExecViaEscrow` untrusted-CPI classification:
 *   - Jupiter v6 Aggregator (`JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4`)
 *   - DFlow Aggregator v4 (`DF1ow4tspfHX9JwWJsAb9epbkA8hmpSEAtxXy1V27QBH`)
 *   - OKX DEX Router v1 (`6m2CDdhRgxpH4WjvdzxAYbGxwdGUz5MziiL5jek2kBma`)
 *   - Titan Meta-Aggregator (`T1TANpTeScyeqVzzgNViGDNrkQ6qHz9KrSBS4aNXvGT`)
 *   - OKX DEX Aggregation Router V2/V6 (`proVF4pMXVaYqmy4NjniPh4pqKNfMmsihgd4wdkCX3u`)
 *   - Bedrock / Order OS Router (`BrqCvvZwUaJY2fxkByyahaDuvdbmTXiAghQnfQsHvJoc`)
 *   - bloXroute Solana Aggregator (`BLXJD1miMgFTjCNR9B9KRPnhXMQZQaANvC7EGRVeTphD`)
 *
 * Unlisted `ExecViaEscrow` routers are classified as untrusted CPI targets on `/v1/relay/submit`
 * (priority-fee cap `5_000` vs `50_000` lamports, pre-sim/in-flight revert-burn cooldown
 * serialization, and `DAILY_SPONSOR_BUDGET_REACHED` gating). Operators adding a custom audited
 * router (e.g. a private AMM router) may override via `AUDITED_SWAP_ROUTER_PROGRAMS`.
 */
export const DEFAULT_AUDITED_SWAP_ROUTER_PROGRAMS: readonly string[] = [
  'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4',
  'DF1ow4tspfHX9JwWJsAb9epbkA8hmpSEAtxXy1V27QBH',
  '6m2CDdhRgxpH4WjvdzxAYbGxwdGUz5MziiL5jek2kBma',
  'T1TANpTeScyeqVzzgNViGDNrkQ6qHz9KrSBS4aNXvGT',
  'proVF4pMXVaYqmy4NjniPh4pqKNfMmsihgd4wdkCX3u',
  'BrqCvvZwUaJY2fxkByyahaDuvdbmTXiAghQnfQsHvJoc',
  'BLXJD1miMgFTjCNR9B9KRPnhXMQZQaANvC7EGRVeTphD',
]

/**
 * Default liquid, oracle-vetted SPL / Token-2022 mints permitted to earn relayer `self_paying`
 * fee credit and eligible for automated treasury refill (overrideable via `SELF_PAY_FEE_MINTS`):
 *   WSOL, USDC, USDT, JitoSOL, mSOL, bSOL, JUP, EURC, cbBTC, WBTC, WETH.
 * (PYUSD is intentionally excluded because Mainnet PYUSD carries `PermanentDelegate` +
 * `TransferHook` extensions rejected by `parseMintSafetyInfo`.)
 */
export const DEFAULT_SELF_PAY_FEE_MINTS: readonly string[] = [
  'So11111111111111111111111111111111111111112', // WSOL
  'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', // USDC
  'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB', // USDT
  'J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn', // JitoSOL
  'mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So', // mSOL
  'bSo13r4TkiE4KumL71LsHTPpL2euBYLFx6h9HP3piy1', // bSOL
  'JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN', // JUP
  'HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr', // EURC
  'cbbtcf3aa214zXHbiAZQwf4122FBYbraNdFqgw4iMij', // cbBTC
  '3NZ9JMVBmGAqocybic2c7LQCJScmgsAZ6vQqTDzcqmJh', // WBTC
  '7vfCXTUXx5WJV5JADk17DUJ4ksgau7utNKj4b963voxs', // WETH
]

/**
 * Known regulated fiat-backed stablecoins permitted to carry an on-chain SPL `FreezeAuthority`
 * while remaining eligible for self-pay fee settlement (USDC, USDT, EURC).
 */
export const TRUSTED_FREEZE_AUTHORITY_MINTS: ReadonlySet<string> = new Set([
  'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', // USDC
  'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB', // USDT
  'HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr', // EURC
])

/** Cluster-aware trusted FreezeAuthority mints including Circle Devnet USDC. */
export const DEVNET_TRUSTED_FREEZE_AUTHORITY_MINTS: ReadonlySet<string> = new Set([
  ...TRUSTED_FREEZE_AUTHORITY_MINTS,
  '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU', // Circle Devnet USDC
])

export function getTrustedFreezeAuthorityMints(cluster: Cluster): ReadonlySet<string> {
  return cluster === 'devnet' ? DEVNET_TRUSTED_FREEZE_AUTHORITY_MINTS : TRUSTED_FREEZE_AUTHORITY_MINTS
}

function isValidPubkey32(raw: string): boolean {
  if (raw.length < 32 || raw.length > 44) return false
  try {
    return base58Decode(raw).byteLength === 32
  } catch {
    return false
  }
}

function parseBoolStrict(
  raw: string | undefined,
  fallback: boolean,
  name: string,
  configErrors: string[],
): boolean {
  if (raw === undefined || raw.trim() === '') return fallback
  const v = raw.trim().toLowerCase()
  if (v === 'true' || v === '1' || v === 'yes') return true
  if (v === 'false' || v === '0' || v === 'no') return false
  configErrors.push(`Invalid boolean ${name} "${raw.trim()}" (expected "true" or "false")`)
  return fallback
}

function parseNumStrict(
  raw: string | undefined,
  fallback: number,
  min: number,
  max: number,
  name: string,
  configErrors: string[],
): number {
  if (raw === undefined || raw.trim() === '') return fallback
  const n = Number(raw.trim())
  if (!Number.isFinite(n) || n < min || n > max) {
    configErrors.push(`Invalid numeric ${name} "${raw.trim()}" (expected ${min}..=${max})`)
    return fallback
  }
  return n
}

function parseSolToLamportsStrict(
  raw: string | undefined,
  fallbackSol: number,
  name: string,
  configErrors: string[],
): bigint {
  const sol = parseNumStrict(raw, fallbackSol, 0, 100, name, configErrors)
  return BigInt(Math.round(sol * 1_000_000_000))
}

function parsePubkeyCsvStrict(
  raw: string | undefined,
  fallback: readonly string[],
  name: string,
  configErrors: string[],
): Set<string> {
  if (raw === undefined) return new Set(fallback)
  const items = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
  const out = new Set<string>()
  for (const item of items) {
    if (!isValidPubkey32(item)) {
      configErrors.push(`${name} contains invalid base58 pubkey "${item}"`)
      continue
    }
    out.add(item)
  }
  return out
}

function parsePreIxRules(
  raw: string | undefined,
  configErrors: string[],
): PreIxRule[] | null {
  if (raw === undefined || raw.trim() === '') return null
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    configErrors.push('Malformed ALLOWED_PRE_IX_RULES_JSON')
    return []
  }
  if (!Array.isArray(parsed)) {
    configErrors.push('ALLOWED_PRE_IX_RULES_JSON must be a JSON array')
    return []
  }
  const rules: PreIxRule[] = []
  for (let i = 0; i < parsed.length; i++) {
    const item = parsed[i]
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      configErrors.push(`ALLOWED_PRE_IX_RULES_JSON[${i}] must be a JSON object`)
      continue
    }
    const obj = item as Record<string, unknown>
    const programId = typeof obj.programId === 'string' ? obj.programId.trim() : ''
    const discHex =
      typeof obj.discriminatorPrefixHex === 'string'
        ? obj.discriminatorPrefixHex.trim().replace(/^0x/i, '').toLowerCase()
        : ''
    const rawMaxLen = obj.maxDataLen
    const maxDataLen =
      typeof rawMaxLen === 'number' && Number.isInteger(rawMaxLen) && rawMaxLen >= 1 && rawMaxLen <= 512
        ? rawMaxLen
        : 0
    if (
      !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(programId) ||
      !/^[0-9a-f]+$/.test(discHex) ||
      discHex.length % 2 !== 0 ||
      maxDataLen <= 0
    ) {
      configErrors.push(
        `ALLOWED_PRE_IX_RULES_JSON[${i}] has invalid programId, discriminatorPrefixHex, or maxDataLen`,
      )
      continue
    }
    const discBytes = new Uint8Array(discHex.length / 2)
    for (let j = 0; j < discBytes.length; j++) {
      discBytes[j] = Number.parseInt(discHex.slice(j * 2, j * 2 + 2), 16)
    }
    if (discBytes.length === 0 || discBytes.length > maxDataLen) {
      configErrors.push(`ALLOWED_PRE_IX_RULES_JSON[${i}] discriminator exceeds maxDataLen`)
      continue
    }
    rules.push({
      programId,
      discriminatorPrefixHex: discHex,
      discriminatorBytes: discBytes,
      maxDataLen,
    })
  }
  return rules
}

export function loadPolicyConfig(env: Env): RelayPolicyConfig {
  const configErrors: string[] = []
  const rawDefaultStr = (env.DEFAULT_AGGREGATOR ?? 'jupiter').trim().toLowerCase()
  let defaultAggregator: AggregatorId = 'jupiter'
  if (VALID_AGGREGATORS.includes(rawDefaultStr as AggregatorId)) {
    defaultAggregator = rawDefaultStr as AggregatorId
  } else if (env.DEFAULT_AGGREGATOR !== undefined && env.DEFAULT_AGGREGATOR.trim() !== '') {
    configErrors.push(`Invalid DEFAULT_AGGREGATOR "${env.DEFAULT_AGGREGATOR.trim()}"`)
  }

  const rawEnabledTokens = (env.ENABLED_AGGREGATORS ?? 'jupiter,bedrock,dflow,titan,okx,bloxroute')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
  const rawEnabled: AggregatorId[] = []
  for (const tok of rawEnabledTokens) {
    if (VALID_AGGREGATORS.includes(tok as AggregatorId)) {
      rawEnabled.push(tok as AggregatorId)
    } else if (env.ENABLED_AGGREGATORS !== undefined) {
      configErrors.push(`Invalid aggregator "${tok}" in ENABLED_AGGREGATORS`)
    }
  }
  if (env.ENABLED_AGGREGATORS !== undefined && rawEnabled.length === 0) {
    configErrors.push('ENABLED_AGGREGATORS must enable at least one valid aggregator')
  }

  const allowedPreIxPrograms = parsePubkeyCsvStrict(
    env.ALLOWED_PRE_IX_PROGRAMS,
    DEFAULT_ALLOWED_PRE_IX_PROGRAMS,
    'ALLOWED_PRE_IX_PROGRAMS',
    configErrors,
  )
  const auditedSwapRouterPrograms = parsePubkeyCsvStrict(
    env.AUDITED_SWAP_ROUTER_PROGRAMS,
    DEFAULT_AUDITED_SWAP_ROUTER_PROGRAMS,
    'AUDITED_SWAP_ROUTER_PROGRAMS',
    configErrors,
  )
  const selfPayFeeMints = parsePubkeyCsvStrict(
    env.SELF_PAY_FEE_MINTS,
    DEFAULT_SELF_PAY_FEE_MINTS,
    'SELF_PAY_FEE_MINTS',
    configErrors,
  )

  for (const [label, rawJson] of [
    ['MAINNET_RELAYER_SECRETS_JSON', env.MAINNET_RELAYER_SECRETS_JSON],
    ['DEVNET_RELAYER_SECRETS_JSON', env.DEVNET_RELAYER_SECRETS_JSON],
  ] as const) {
    if (rawJson !== undefined && rawJson.trim() !== '') {
      try {
        const parsed = JSON.parse(rawJson) as unknown
        if (
          !Array.isArray(parsed) ||
          parsed.length === 0 ||
          !parsed.every((s) => typeof s === 'string' && s.trim().length > 0)
        ) {
          configErrors.push(`${label} must be a non-empty JSON array of base64 secret strings`)
        }
      } catch {
        configErrors.push(`Malformed ${label}`)
      }
    }
  }

  for (const [label, cluster, rawFvk] of [
    ['MAINNET_RELAYER_FVK_JSON', 'mainnet', env.MAINNET_RELAYER_FVK_JSON],
    ['DEVNET_RELAYER_FVK_JSON', 'devnet', env.DEVNET_RELAYER_FVK_JSON],
  ] as const) {
    if (rawFvk !== undefined && rawFvk.trim() !== '' && getRelayerFvk(env, cluster) === null) {
      configErrors.push(`Invalid ${label}`)
    }
  }

  const corsOrigins = (env.CORS_ORIGINS ?? '*')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)

  const maxDailySponsoredMainnet = parseSolToLamportsStrict(
    env.MAX_DAILY_SPONSORED_SOL_MAINNET,
    0.05,
    'MAX_DAILY_SPONSORED_SOL_MAINNET',
    configErrors,
  )
  const maxDailySponsoredDevnet = parseSolToLamportsStrict(
    env.MAX_DAILY_SPONSORED_SOL_DEVNET,
    1.0,
    'MAX_DAILY_SPONSORED_SOL_DEVNET',
    configErrors,
  )
  const defaultRevertBurnMainnet =
    maxDailySponsoredMainnet > 50_000_000n ? maxDailySponsoredMainnet : 50_000_000n
  const defaultRevertBurnDevnet =
    maxDailySponsoredDevnet > 250_000_000n ? maxDailySponsoredDevnet : 250_000_000n
  const maxDailyRevertBurnMainnet =
    env.MAX_DAILY_REVERT_BURN_SOL_MAINNET !== undefined &&
    env.MAX_DAILY_REVERT_BURN_SOL_MAINNET.trim() !== ''
      ? parseSolToLamportsStrict(
          env.MAX_DAILY_REVERT_BURN_SOL_MAINNET,
          0.05,
          'MAX_DAILY_REVERT_BURN_SOL_MAINNET',
          configErrors,
        )
      : defaultRevertBurnMainnet
  const maxDailyRevertBurnDevnet =
    env.MAX_DAILY_REVERT_BURN_SOL_DEVNET !== undefined &&
    env.MAX_DAILY_REVERT_BURN_SOL_DEVNET.trim() !== ''
      ? parseSolToLamportsStrict(
          env.MAX_DAILY_REVERT_BURN_SOL_DEVNET,
          0.25,
          'MAX_DAILY_REVERT_BURN_SOL_DEVNET',
          configErrors,
        )
      : defaultRevertBurnDevnet

  return {
    defaultAggregator,
    enabledAggregators: new Set(rawEnabled.length > 0 ? rawEnabled : ['jupiter']),
    allowedPreIxPrograms,
    allowedPreIxRules: parsePreIxRules(env.ALLOWED_PRE_IX_RULES_JSON, configErrors),
    configErrors,
    auditedSwapRouterPrograms,
    selfPayFeeMints,
    baseSwapFeeBps: Math.trunc(
      parseNumStrict(env.BASE_SWAP_FEE_BPS, 25, 0, 1000, 'BASE_SWAP_FEE_BPS', configErrors),
    ),
    maxSelfPayBps: Math.trunc(
      parseNumStrict(env.MAX_SELF_PAY_BPS, 450, 25, 2000, 'MAX_SELF_PAY_BPS', configErrors),
    ),
    microSwapFeeBps: Math.trunc(
      parseNumStrict(env.MICRO_SWAP_FEE_BPS, 50, 0, 1000, 'MICRO_SWAP_FEE_BPS', configErrors),
    ),
    allowMicroSwapSubsidy: parseBoolStrict(
      env.ALLOW_MICRO_SWAP_SUBSIDY,
      true,
      'ALLOW_MICRO_SWAP_SUBSIDY',
      configErrors,
    ),
    selfPayMarginBps: Math.trunc(
      parseNumStrict(
        env.SELF_PAY_MARGIN_BPS,
        11_000,
        10_000,
        20_000,
        'SELF_PAY_MARGIN_BPS',
        configErrors,
      ),
    ),
    maxDailySponsoredLamports: {
      mainnet: maxDailySponsoredMainnet,
      devnet: maxDailySponsoredDevnet,
    },
    maxDailyRevertBurnLamports: {
      mainnet: maxDailyRevertBurnMainnet,
      devnet: maxDailyRevertBurnDevnet,
    },
    sponsoredPerIpPerHour: {
      mainnet: Math.trunc(
        parseNumStrict(
          env.SPONSORED_PER_IP_PER_HOUR_MAINNET,
          12,
          1,
          500,
          'SPONSORED_PER_IP_PER_HOUR_MAINNET',
          configErrors,
        ),
      ),
      devnet: 40,
    },
    sponsoredPerIpPerDay: {
      mainnet: Math.trunc(
        parseNumStrict(
          env.SPONSORED_PER_IP_PER_DAY_MAINNET,
          25,
          1,
          2000,
          'SPONSORED_PER_IP_PER_DAY_MAINNET',
          configErrors,
        ),
      ),
      devnet: 150,
    },
    sponsoredCooldownSec: {
      mainnet: Math.trunc(
        parseNumStrict(
          env.SPONSORED_COOLDOWN_SEC_MAINNET,
          12,
          0,
          3600,
          'SPONSORED_COOLDOWN_SEC_MAINNET',
          configErrors,
        ),
      ),
      devnet: 2,
    },
    selfPayPerIpPer10m: Math.trunc(
      parseNumStrict(
        env.SELF_PAY_PER_IP_PER_10M,
        40,
        1,
        2000,
        'SELF_PAY_PER_IP_PER_10M',
        configErrors,
      ),
    ),
    refillMinSol: parseNumStrict(env.REFILL_MIN_SOL, 0.08, 0.01, 50, 'REFILL_MIN_SOL', configErrors),
    refillMinTokenUsd: parseNumStrict(
      env.REFILL_MIN_TOKEN_USD,
      5.0,
      0.5,
      10_000,
      'REFILL_MIN_TOKEN_USD',
      configErrors,
    ),
    corsOrigins,
  }
}

export function getRpcUrl(env: Env, cluster: Cluster): string | null {
  return cluster === 'mainnet' ? env.MAINNET_RPC_URL ?? null : env.DEVNET_RPC_URL ?? null
}

export function getRelayerSecretsB64(env: Env, cluster: Cluster): string[] {
  const poolJson =
    cluster === 'mainnet' ? env.MAINNET_RELAYER_SECRETS_JSON : env.DEVNET_RELAYER_SECRETS_JSON
  if (poolJson?.trim()) {
    try {
      const parsed = JSON.parse(poolJson) as unknown
      if (Array.isArray(parsed)) {
        const list = parsed.filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
        if (list.length > 0) return list
      }
    } catch {
      // fall back to single secret
    }
  }
  const single =
    cluster === 'mainnet' ? env.MAINNET_RELAYER_SECRET_B64 : env.DEVNET_RELAYER_SECRET_B64
  return single?.trim() ? [single.trim()] : []
}

function hexToBytes32(hex: unknown): Uint8Array | null {
  if (typeof hex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(hex.trim())) return null
  const h = hex.trim()
  const out = new Uint8Array(32)
  for (let i = 0; i < 32; i++) out[i] = Number.parseInt(h.slice(i * 2, i * 2 + 2), 16)
  return out
}

export function getRelayerFvk(
  env: Env,
  cluster: Cluster,
): { fvk: FullViewingKey; shieldedAddress: string } | null {
  const raw = cluster === 'mainnet' ? env.MAINNET_RELAYER_FVK_JSON : env.DEVNET_RELAYER_FVK_JSON
  if (!raw?.trim()) return null
  try {
    const obj = JSON.parse(raw) as Record<string, unknown>
    const spendPk = hexToBytes32(obj.spendPkHex)
    const nk = hexToBytes32(obj.nkHex)
    const viewSk = hexToBytes32(obj.viewSkHex)
    const viewPk = hexToBytes32(obj.viewPkHex)
    if (!spendPk || !nk || !viewSk || !viewPk) return null
    validateNk(nk)
    const derivedViewPk = x25519.getPublicKey(viewSk)
    if (
      derivedViewPk.byteLength !== viewPk.byteLength ||
      derivedViewPk.some((b, i) => b !== viewPk[i])
    ) {
      return null
    }
    const fvk: FullViewingKey = { spendPk, nk, viewSk, viewPk }
    return { fvk, shieldedAddress: formatAudrenAddress(spendPk, viewPk) }
  } catch {
    return null
  }
}
