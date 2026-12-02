import assert from 'node:assert/strict'
import { registerHooks } from 'node:module'
import test from 'node:test'
import {
  BLOXROUTE_ROUTER_PROGRAM_ID,
  CLASSIC_TOKEN_PROGRAM_ID,
  WSOL_MINT,
  deriveAssociatedTokenAddressSync,
  deriveEscrowPdaSync,
} from '@audren-xyz/sdk'
import { bloxrouteAdapter } from '../src/aggregators/bloxroute'
import { listAggregators } from '../src/aggregators/registry'
import {
  DEFAULT_AUDITED_SWAP_ROUTER_PROGRAMS,
  loadPolicyConfig,
  type Env,
} from '../src/env'

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === 'cloudflare:workers') {
      return { url: 'node:cloudflare-workers-stub', shortCircuit: true }
    }
    return nextResolve(specifier, context)
  },
  load(url, context, nextLoad) {
    if (url === 'node:cloudflare-workers-stub') {
      return {
        format: 'module',
        source: 'export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }',
        shortCircuit: true,
      }
    }
    return nextLoad(url, context)
  },
})

const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'

test('apps/relay bloXroute adapter, audited router list, and v1 heapSize validation', async () => {
  assert.equal(
    DEFAULT_AUDITED_SWAP_ROUTER_PROGRAMS.includes(BLOXROUTE_ROUTER_PROGRAM_ID),
    true,
    'DEFAULT_AUDITED_SWAP_ROUTER_PROGRAMS must include bloXroute router',
  )

  const env = {
    BLOXROUTE_API_URL: 'https://api-dev.blox.ag',
  } as unknown as Env
  const cfg = loadPolicyConfig(env)
  assert.equal(cfg.enabledAggregators.has('bloxroute'), true)
  const listed = listAggregators(env, cfg)
  const bloxEntry = listed.find((a) => a.id === 'bloxroute')
  assert.ok(bloxEntry)
  assert.equal(bloxEntry.enabled, true)
  assert.equal(bloxEntry.configured, true)
  assert.equal(bloxEntry.capabilities.supportsPlatformFeeBps, true)
  assert.equal(bloxEntry.capabilities.feeAccountStyle, 'ata')

  const escrowPda = deriveEscrowPdaSync(0, 0).address
  const escrowInAta = deriveAssociatedTokenAddressSync(escrowPda, WSOL_MINT, CLASSIC_TOKEN_PROGRAM_ID).address
  const escrowOutAta = deriveAssociatedTokenAddressSync(escrowPda, USDC_MINT, CLASSIC_TOKEN_PROGRAM_ID).address
  const feeAta = deriveAssociatedTokenAddressSync(
    '71tX1f8pL1b3bJ5r3Z9X2Y4W6V8U1T3S5R7Q9P2N4M6L',
    USDC_MINT,
    CLASSIC_TOKEN_PROGRAM_ID,
  ).address

  const origFetch = globalThis.fetch
  let seenUrl: URL | null = null
  let seenAuth: string | null = null
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    seenUrl = new URL(String(input))
    seenAuth = new Headers(init?.headers).get('authorization')
    return Response.json({
      inputMint: WSOL_MINT,
      inputAmount: 1000000000,
      outputMint: USDC_MINT,
      outputAmount: 71400000,
      outputAmountMin: 71043000,
      priceImpact: -0.008,
      platformFee: { amount: 178500, bps: 25, mint: USDC_MINT, mode: 'outputMint' },
      routeSteps: [
        {
          platform: 'OrcaWhirlpool',
          inputMint: WSOL_MINT,
          inputAmount: 1000000000,
          outputMint: USDC_MINT,
          outputAmount: 71400000,
          percent: 100,
        },
      ],
      transactionConfig: { computeUnitLimit: 360000, heapSize: 262144 },
      setupInstructions: [],
      swapInstruction: {
        programId: BLOXROUTE_ROUTER_PROGRAM_ID,
        accounts: [
          { pubkey: escrowPda, isSigner: true, isWritable: true },
          { pubkey: escrowInAta, isSigner: false, isWritable: true },
          { pubkey: escrowOutAta, isSigner: false, isWritable: true },
        ],
        data: 'AQID',
      },
    })
  }) as typeof fetch

  try {
    const authEnv = {
      BLOXROUTE_AUTH_HEADER: 'MY_RAW_BLOX_KEY',
    } as unknown as Env
    const q = await bloxrouteAdapter.quote(authEnv, {
      inputMint: WSOL_MINT,
      outputMint: USDC_MINT,
      amount: '1000000000',
      slippageBps: 50,
      escrowPubkey: escrowPda,
      platformFeeBps: 25,
      relayerFeeAta: feeAta,
    })
    assert.equal(q.provider, 'bloxroute')
    assert.equal(q.outAmount, '71400000')
    assert.equal(q.platformFee?.feeBps, 25)
    assert.equal(q.platformFee?.amount, '178500')
    assert.equal(seenUrl!.origin, 'https://api.blox.ag')
    assert.equal(seenAuth, 'MY_RAW_BLOX_KEY')
    assert.equal(seenUrl!.searchParams.get('platformFeeBps'), '25')
    assert.equal(seenUrl!.searchParams.get('platformFeeMode'), 'outputMint')
    assert.equal(seenUrl!.searchParams.get('platformFeeAccount'), feeAta)

    const built = await bloxrouteAdapter.swapInstructions(authEnv, {
      quoteResponse: q.rawQuote,
      escrowPubkey: escrowPda,
      inputMint: WSOL_MINT,
      outputMint: USDC_MINT,
      feeAccountAta: feeAta,
      platformFeeBps: 25,
    })
    assert.equal(built.provider, 'bloxroute')
    assert.equal(built.swapInstruction.programId, BLOXROUTE_ROUTER_PROGRAM_ID)
    assert.equal(built.heapSize, 262144)
  } finally {
    globalThis.fetch = origFetch
  }

  // GET /v1/aggregators exposes bloxroute
  const { default: worker } = await import('../src/index')
  const aggRes = await worker.fetch(new Request('https://relay.test/v1/aggregators'), env)
  assert.equal(aggRes.status, 200)
  const aggJson = (await aggRes.json()) as {
    aggregators: Array<{ id: string; enabled: boolean; configured: boolean }>
  }
  const aggBlox = aggJson.aggregators.find((a) => a.id === 'bloxroute')
  assert.ok(aggBlox)
  assert.equal(aggBlox.enabled, true)
  assert.equal(aggBlox.configured, true)
})
