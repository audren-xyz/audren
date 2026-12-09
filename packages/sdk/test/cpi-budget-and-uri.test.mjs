import test from 'node:test';
import assert from 'node:assert/strict';

import {
  AudrenSwapRouter,
  CLASSIC_TOKEN_PROGRAM_ID,
  MAX_EXEC_ROUTER_CPI_ACCOUNTS,
  WSOL_MINT,
  base58Encode,
  createBedrockSwapAdapter,
  createDFlowSwapAdapter,
  createJupiterSwapAdapter,
  deriveAssociatedTokenAddressSync,
  deriveEscrowPdaSync,
  deriveKeysFromSeed,
  isValidAudrenAddress,
} from '../dist/index.js';

const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const BEDROCK_ROUTER = 'BrqCvvZwUaJY2fxkByyahaDuvdbmTXiAghQnfQsHvJoc';
const JUPITER_ROUTER = 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4';

function mkAccounts(escrow, inputMint, outputMint, totalMetas, uniqueExtras = 8) {
  const inAta = deriveAssociatedTokenAddressSync(escrow, inputMint, CLASSIC_TOKEN_PROGRAM_ID).address;
  const outAta = deriveAssociatedTokenAddressSync(escrow, outputMint, CLASSIC_TOKEN_PROGRAM_ID).address;
  const base = [
    { pubkey: escrow, isSigner: true, isWritable: true },
    { pubkey: inAta, isSigner: false, isWritable: true },
    { pubkey: outAta, isSigner: false, isWritable: true },
  ];
  const extras = [];
  for (let i = 0; i < uniqueExtras; i++) {
    const b = new Uint8Array(32);
    b[0] = 0x55;
    b[31] = i + 1;
    extras.push({ pubkey: base58Encode(b), isSigner: false, isWritable: false });
  }
  const out = [...base];
  while (out.length < totalMetas) {
    out.push(extras[(out.length - base.length) % extras.length]);
  }
  return out;
}

test('Bedrock/Order OS adapter sends canonical jit/maxPaths/maxRouteSplits/maxHops on both /quote and /swap-instructions and retries 2-hop >64 AccountMeta overflow', async () => {
  const escrow = deriveEscrowPdaSync(0, 3).address;
  const seenQuoteUrls = [];
  const seenSwapBodies = [];

  const bedrock = createBedrockSwapAdapter({
    apiUrl: 'https://order-os.example.com',
    apiKey: 'test-key',
    fetchImpl: async (url, init) => {
      const u = new URL(String(url));
      if (u.pathname === '/quote') {
        seenQuoteUrls.push(u);
        const direct = u.searchParams.get('onlyDirectRoutes') === 'true';
        return Response.json({
          inputMint: WSOL_MINT,
          outputMint: USDC_MINT,
          inAmount: '10000000',
          outAmount: direct ? '702000' : '705000',
          otherAmountThreshold: direct ? '698500' : '701500',
          slippageBps: 50,
          routePlan: [],
        });
      }
      const body = JSON.parse(String(init?.body ?? '{}'));
      seenSwapBodies.push(body);
      const isDirect = body.onlyDirectRoutes === true || body.maxHops === 1;
      // Simulate 2-hop CLMM+CLMM returning 68 total AccountMetas (<= 11 unique!) -> trips 64-meta CPI cap,
      // then 1-hop direct retry returning 28 total AccountMetas -> succeeds.
      const accounts = mkAccounts(escrow, WSOL_MINT, USDC_MINT, isDirect ? 28 : 68, 8);
      return Response.json({
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        inAmount: '10000000',
        outAmount: isDirect ? '702000' : '705000',
        otherAmountThreshold: isDirect ? '698500' : '701500',
        slippageBps: 50,
        swapInstruction: {
          programId: BEDROCK_ROUTER,
          accounts,
          data: 'AQID',
        },
      });
    },
  });

  const router = new AudrenSwapRouter({
    customAdapters: [bedrock],
    defaultProvider: 'bedrock',
  });

  const planned = await router.planPrivateSwap({
    poolId: 0,
    shardId: 3,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '10000000',
    slippageBps: 50,
  });

  assert.equal(seenQuoteUrls.length, 2);
  // Attempt 0: CPI-safe Order OS defaults (jit=false, maxPaths=1, maxRouteSplits=1, maxHops=2)
  assert.equal(seenQuoteUrls[0].searchParams.get('jit'), 'false');
  assert.equal(seenQuoteUrls[0].searchParams.get('maxPaths'), '1');
  assert.equal(seenQuoteUrls[0].searchParams.get('maxRouteSplits'), '1');
  assert.equal(seenQuoteUrls[0].searchParams.get('maxHops'), '2');
  assert.equal(seenQuoteUrls[0].searchParams.get('onlyDirectRoutes'), null);

  // Attempt 0 /swap-instructions echoed exact saved constraints
  assert.equal(seenSwapBodies[0].jit, false);
  assert.equal(seenSwapBodies[0].maxPaths, 1);
  assert.equal(seenSwapBodies[0].maxRouteSplits, 1);
  assert.equal(seenSwapBodies[0].maxHops, 2);
  assert.equal('onlyDirectRoutes' in seenSwapBodies[0], false);

  // Retry 1: tightened to 1-hop direct without starving unique maxAccounts
  assert.equal(seenQuoteUrls[1].searchParams.get('onlyDirectRoutes'), 'true');
  assert.equal(seenQuoteUrls[1].searchParams.get('maxHops'), '1');
  assert.equal(seenQuoteUrls[1].searchParams.get('jit'), 'false');
  assert.equal(seenQuoteUrls[1].searchParams.get('maxPaths'), '1');
  assert.equal(seenQuoteUrls[1].searchParams.get('maxRouteSplits'), '1');
  assert.equal(seenQuoteUrls[1].searchParams.get('maxAccounts'), seenQuoteUrls[0].searchParams.get('maxAccounts'));

  // Retry 1 /swap-instructions persisted exact tightened constraints
  assert.equal(seenSwapBodies[1].onlyDirectRoutes, true);
  assert.equal(seenSwapBodies[1].maxHops, 1);
  assert.equal(seenSwapBodies[1].jit, false);
  assert.equal(seenSwapBodies[1].maxPaths, 1);
  assert.equal(seenSwapBodies[1].maxRouteSplits, 1);

  assert.equal(planned.provider, 'bedrock');
  assert.equal(planned.instructions.swapInstruction.accounts.length, 28);
  assert.ok(planned.instructions.swapInstruction.accounts.length <= MAX_EXEC_ROUTER_CPI_ACCOUNTS);
});

test('AudrenSwapRouter auto race falls back to runner-up candidate when #1 quote overflows 64 AccountMetas on buildSwapInstructions', async () => {
  const escrow = deriveEscrowPdaSync(0, 1).address;
  let overflowQuoteCalls = 0;

  const mkMockAdapter = (id, outAmount, totalMetas) => ({
    id,
    name: id,
    capabilities: {
      supportsPlatformFeeBps: false,
      supportsSwapInstructions: true,
      quoteRequiresUserPubkey: false,
      feeSide: 'output',
      feeAccountStyle: 'ata',
      nativeProgramAuthoritySupport: true,
      maxAccountsIncludesBaseAccounts: true,
    },
    isConfigured: () => true,
    async quote(req) {
      if (id === 'bloated') overflowQuoteCalls += 1;
      return {
        provider: id,
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        inAmount: req.amount,
        outAmount,
        otherAmountThreshold: outAmount,
        slippageBps: req.slippageBps,
        routePlan: [],
        latencyMs: 5,
        rawQuote: { id },
      };
    },
    async swapInstructions(req) {
      return {
        provider: id,
        swapInstruction: {
          programId: JUPITER_ROUTER,
          accounts: mkAccounts(req.escrowPubkey, req.inputMint, req.outputMint, totalMetas, 10),
          data: 'AQID',
        },
        addressLookupTableAddresses: [],
        computeUnitLimit: 600_000,
        feeAccount: null,
      };
    },
  });

  const router = new AudrenSwapRouter({
    customAdapters: [
      mkMockAdapter('bloated', '900000', 75), // highest quote, overflows 64 metas (even with only 13 unique keys!)
      mkMockAdapter('lean', '895000', 26),    // runner-up, fits cleanly in 64 metas
    ],
    defaultProvider: 'auto',
  });

  const planned = await router.planPrivateSwap({
    poolId: 0,
    shardId: 1,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '10000000',
    slippageBps: 50,
  });

  assert.equal(planned.provider, 'lean');
  assert.equal(planned.prepared.escrowPda, escrow);
  assert.equal(planned.instructions.swapInstruction.accounts.length, 26);
  // Fell back in-band to runner-up without triggering a second quote round-trip!
  assert.equal(overflowQuoteCalls, 1);
  const bloatedCand = planned.candidates.find((c) => c.provider === 'bloated');
  assert.match(bloatedCand?.error ?? '', /exceeds ExecViaEscrow max 64/);
});

test('AudrenSwapRouter steps down maxAccounts (44 -> 28 -> 20) even when caller started with onlyDirectRoutes=true', async () => {
  const escrow = deriveEscrowPdaSync(0, 0).address;
  const seenMaxAccounts = [];

  const jup = createJupiterSwapAdapter({
    apiKey: 'jup-key',
    fetchImpl: async (url) => {
      const u = new URL(String(url));
      if (u.pathname.endsWith('/quote')) {
        const ma = Number(u.searchParams.get('maxAccounts'));
        seenMaxAccounts.push(ma);
        return Response.json({
          inputMint: WSOL_MINT,
          outputMint: USDC_MINT,
          inAmount: '10000000',
          outAmount: '700000',
          otherAmountThreshold: '696500',
          slippageBps: 50,
          routePlan: [],
          _testMaxAccounts: ma,
        });
      }
      const ma = seenMaxAccounts[seenMaxAccounts.length - 1];
      // Only <= 20 produces <= 64 total AccountMetas
      const totalMetas = ma > 20 ? 70 : 24;
      return Response.json({
        swapInstruction: {
          programId: JUPITER_ROUTER,
          accounts: mkAccounts(escrow, WSOL_MINT, USDC_MINT, totalMetas, 8),
          data: 'AQID',
        },
      });
    },
  });

  const router = new AudrenSwapRouter({
    customAdapters: [jup],
    defaultProvider: 'jupiter',
  });

  const planned = await router.planPrivateSwap({
    poolId: 0,
    shardId: 0,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '10000000',
    slippageBps: 50,
    onlyDirectRoutes: true,
    maxHops: 1,
    maxPaths: 1,
    maxRouteSplits: 1,
    jit: false,
  });

  assert.deepEqual(seenMaxAccounts, [44, 28, 20]);
  assert.equal(planned.instructions.swapInstruction.accounts.length, 24);
});

test('DFlow honors maxHops via maxRouteLength and validateQuoteParams rejects invalid routing bounds', async () => {
  let seenUrl = null;
  const dflow = createDFlowSwapAdapter({
    apiKey: 'dflow-key',
    fetchImpl: async (url) => {
      seenUrl = new URL(String(url));
      return Response.json({
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        inAmount: '10000000',
        outAmount: '700000',
        minOutAmount: '696500',
        slippageBps: 50,
        routePlan: [],
      });
    },
  });

  await dflow.quote({
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '10000000',
    slippageBps: 50,
    maxHops: 1,
  });
  assert.equal(seenUrl?.searchParams.get('maxRouteLength'), '1');

  await assert.rejects(
    () =>
      dflow.quote({
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        amount: '10000000',
        slippageBps: 50,
        maxHops: 0,
      }),
    RangeError,
  );
  await assert.rejects(
    () =>
      dflow.quote({
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        amount: '10000000',
        slippageBps: 50,
        maxPaths: 9,
      }),
    RangeError,
  );
  await assert.rejects(
    () =>
      dflow.quote({
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        amount: '10000000',
        slippageBps: 50,
        jit: /** @type {any} */ ('false'),
      }),
    RangeError,
  );
});

test('isValidAudrenAddress validates canonical Bech32m aud1... & audpq1... addresses strictly', () => {
  const keys = deriveKeysFromSeed(new Uint8Array(32).fill(0x42));
  assert.equal(isValidAudrenAddress(keys.address), true);
  assert.equal(isValidAudrenAddress(keys.address.toUpperCase()), true);
  assert.equal(isValidAudrenAddress(keys.fullAddress), true);
  assert.equal(isValidAudrenAddress(keys.fullAddress.toUpperCase()), true);
  // Mixed case forbidden by BIP-350
  assert.equal(isValidAudrenAddress(keys.address[0].toUpperCase() + keys.address.slice(1)), false);
  // Leading/trailing whitespace forbidden
  assert.equal(isValidAudrenAddress(` ${keys.address}`), false);
  // Corrupted checksum character
  const badChar = keys.address.endsWith('q') ? 'p' : 'q';
  assert.equal(isValidAudrenAddress(keys.address.slice(0, -1) + badChar), false);
  assert.equal(isValidAudrenAddress(''), false);
  assert.equal(isValidAudrenAddress('So11111111111111111111111111111111111111112'), false);
});
