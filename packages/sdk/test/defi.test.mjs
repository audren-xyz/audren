import assert from "node:assert/strict";
import test from "node:test";
import {
  AGGREGATOR_ROUTER_PROGRAMS,
  AudrenSwapRouter,
  BEDROCK_ROUTER_PROGRAM_ID,
  BLOXROUTE_CPI_EXCLUDED_DEXES,
  BLOXROUTE_ROUTER_PROGRAM_ID,
  BLOXROUTE_SUPPORTED_DEXES,
  DEFAULT_PROGRAM_ID,
  DFLOW_ROUTER_PROGRAM_ID,
  JUPITER_CPI_EXCLUDED_DEXES,
  DEFI_REC_LEN,
  JUPITER_V6_PROGRAM_ID,
  SOLANA_TX_V1_MAX_SIZE,
  JupiterLendPrivateClient,
  KaminoPrivateClient,
  OKX_ROUTER_V2_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  SUPPORTED_AGGREGATORS,
  TITAN_ROUTER_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  USDC_MINT,
  WSOL_MINT,
  associatedTokenAddress,
  base58Encode,
  bytesToBase64,
  checkDefiSettlementTxFit,
  compileV1Message,
  computeDefiCtx,
  deriveAssetId,
  deriveDefiBurnerSigner,
  discoverIntermediateEscrowAtas,
  hashRouterSpec,
  ixSettleDefiEscrow,
  normalizeAggregatorId,
  normalizeBloxrouteExcludeDexes,
  planArbitraryEscrowCpi,
  planEphemeralSignerDefi,
  sha256Slices,
} from "../dist/index.js";

const NF1 = sha256Slices(new TextEncoder().encode("audren-defi-test-nf1"));
const MOCK_IX_DATA = bytesToBase64(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]));
const MOCK_MINT_JUP = "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN";
const ATA_PROG = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
const SYS_PROG = "11111111111111111111111111111111";

function makeMockSwapIx(programId, escrowAddr, extraAccounts = []) {
  return {
    programId,
    accounts: [
      { pubkey: escrowAddr, isSigner: true, isWritable: true }, // deliberately writable to verify readonly demotion!
      { pubkey: associatedTokenAddress(escrowAddr, WSOL_MINT, SPL_TOKEN_PROGRAM_ID).address, isSigner: false, isWritable: true },
      { pubkey: associatedTokenAddress(escrowAddr, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address, isSigner: false, isWritable: true },
      ...extraAccounts,
    ],
    data: MOCK_IX_DATA,
  };
}

test("AudrenSwapRouter: all 6 built-in aggregators + normalized priceImpactPct + auto parallel racing", async () => {
  const seenUrls = [];
  /** URL and body of every request, as the aggregator would see them. */
  const seenRequests = [];
  const seenHeaders = new Map();

  const mockFetch = async (input, init = {}) => {
    const url = String(input);
    seenUrls.push(url);
    seenRequests.push({ url, text: `${url} ${init?.body ?? ""}` });
    const hdrs = init.headers ?? {};
    if (url.includes("lite-api.jup.ag/swap/v1/quote") || url.includes("api.jup.ag/swap/v1/quote")) {
      return new Response(
        JSON.stringify({
          inputMint: WSOL_MINT,
          outputMint: USDC_MINT,
          inAmount: "100000000",
          outAmount: "15000000",
          otherAmountThreshold: "14850000",
          priceImpactPct: "0.01", // Jupiter decimal fraction -> normalized to 1%
          routePlan: [{ swapInfo: { label: "Orca Whirlpool", inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: "100000000", outAmount: "15000000" }, percent: 100 }],
        }),
        { status: 200 },
      );
    }
    if (url.includes("/swap/v1/swap-instructions")) {
      const body = JSON.parse(String(init.body));
      return new Response(
        JSON.stringify({
          swapInstruction: makeMockSwapIx(JUPITER_V6_PROGRAM_ID, body.userPublicKey),
          addressLookupTableAddresses: [],
        }),
        { status: 200 },
      );
    }
    if (url.includes("api-dev.blox.ag/v1/swap-instructions") || url.includes("api.blox.ag/v1/swap-instructions")) {
      const u = new URL(url);
      seenHeaders.set("bloxroute", hdrs);
      const payer = u.searchParams.get("payer");
      const rawJson = `{"inputMint":"${WSOL_MINT}","inputAmount":100000000,"outputMint":"${USDC_MINT}","outputAmount":15250000,"outputAmountMin":15097500,"priceImpact":0.02,"routeSteps":[{"platform":"OrcaWhirlpool","inputMint":"${WSOL_MINT}","outputMint":"${USDC_MINT}","inputAmount":100000000,"outputAmount":15250000,"percent":100}],"setupInstructions":[],"swapInstruction":${JSON.stringify(makeMockSwapIx(BLOXROUTE_ROUTER_PROGRAM_ID, payer))}}`;
      return new Response(rawJson, { status: 200 });
    }
    if (url.includes("api.titan.exchange/api/v1/quote/swap")) {
      const u = new URL(url);
      seenHeaders.set("titan", hdrs);
      const esc = u.searchParams.get("userPublicKey");
      return new Response(
        JSON.stringify({
          inputMint: WSOL_MINT,
          outputMint: USDC_MINT,
          metadata: { ExpectedWinner: "bad_excluded" },
          quotes: {
            bad_excluded: {
              inAmount: "100000000",
              outAmount: "16000000",
              steps: [{ label: "HumidiFi" }],
              instructions: [{ p: TITAN_ROUTER_PROGRAM_ID, d: MOCK_IX_DATA, a: [{ p: esc, s: true, w: false }] }],
            },
            titan_good: {
              inAmount: "100000000",
              outAmount: "15400000",
              steps: [{ label: "Raydium CLMM", inputMint: WSOL_MINT, outputMint: USDC_MINT }],
              instructions: [
                {
                  p: TITAN_ROUTER_PROGRAM_ID,
                  d: MOCK_IX_DATA,
                  a: [
                    { p: esc, s: true, w: false },
                    { p: associatedTokenAddress(esc, WSOL_MINT, SPL_TOKEN_PROGRAM_ID).address, s: false, w: true },
                    { p: associatedTokenAddress(esc, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address, s: false, w: true },
                  ],
                },
              ],
            },
          },
        }),
        { status: 200 },
      );
    }
    if (url.includes("quote-api.dflow.net/quote")) {
      seenHeaders.set("dflow", hdrs);
      return new Response(
        JSON.stringify({
          inputMint: WSOL_MINT,
          outputMint: USDC_MINT,
          inAmount: "100000000",
          outAmount: "15100000",
          minOutAmount: "14949000",
          priceImpactPct: "0.01", // DFlow decimal fraction -> normalized to 1%
          routePlan: [{ venue: "Orca", inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: "100000000", outAmount: "15100000" }],
        }),
        { status: 200 },
      );
    }
    if (url.includes("quote-api.dflow.net/swap-instructions")) {
      const body = JSON.parse(String(init.body));
      return new Response(
        JSON.stringify({ swapInstruction: makeMockSwapIx(DFLOW_ROUTER_PROGRAM_ID, body.userPublicKey) }),
        { status: 200 },
      );
    }
    if (url.includes("web3.okx.com/api/v6/dex/aggregator/swap-instruction")) {
      const u = new URL(url);
      seenHeaders.set("okx", hdrs);
      const esc = u.searchParams.get("userWalletAddress");
      return new Response(
        JSON.stringify({
          code: "0",
          data: [
            {
              routerResult: {
                fromTokenAmount: "100000000",
                toTokenAmount: "15300000",
                fromToken: { tokenContractAddress: WSOL_MINT },
                toToken: { tokenContractAddress: USDC_MINT },
                priceImpactPercentage: "0.03",
                dexRouterList: [{ dexProtocol: [{ dexName: "Raydium", percent: "100" }] }],
              },
              instructionLists: [makeMockSwapIx(OKX_ROUTER_V2_PROGRAM_ID, esc)],
              addressLookupTableAccount: [],
            },
          ],
        }),
        { status: 200 },
      );
    }
    if (url.includes("api.bedrock.test/quote")) {
      return new Response(
        JSON.stringify({
          inputMint: WSOL_MINT,
          outputMint: USDC_MINT,
          inAmount: "100000000",
          outAmount: "15050000",
          otherAmountThreshold: "14899500",
        }),
        { status: 200 },
      );
    }
    if (url.includes("api.bedrock.test/swap-instructions")) {
      const body = JSON.parse(String(init.body));
      return new Response(
        JSON.stringify({ swapInstruction: makeMockSwapIx(BEDROCK_ROUTER_PROGRAM_ID, body.userPublicKey) }),
        { status: 200 },
      );
    }
    return new Response("not found", { status: 404 });
  };

  const router = new AudrenSwapRouter(DEFAULT_PROGRAM_ID, {
    fetch: mockFetch,
    jupiter: {},
    bloxroute: { authHeader: "test-blox-token" },
    titan: { apiKey: "test-titan-key" },
    dflow: { apiKey: "test-dflow-key" },
    okx: { apiKey: "k", secretKey: "s", passphrase: "p" },
    bedrock: { apiUrl: "https://api.bedrock.test", apiKey: "test-bedrock-key" },
  });

  assert.equal(SUPPORTED_AGGREGATORS.length, 6);
  assert.equal(normalizeAggregatorId("blox"), "bloxroute");
  assert.equal(normalizeAggregatorId(" OKX "), "okx");
  assert.equal(router.listProviders().every((p) => p.configured), true);

  // Verify default router does NOT silently enable bloXroute public testing endpoint!
  const defaultRouter = new AudrenSwapRouter(DEFAULT_PROGRAM_ID, { fetch: mockFetch });
  const defaultBlox = defaultRouter.listProviders().find((p) => p.id === "bloxroute");
  assert.equal(defaultBlox?.configured, false, "bloXroute must not silently route production funds to api-dev.blox.ag");

  const impacts = new Map();
  for (const venue of ["jupiter", "blox", "titan", "dflow", "okx", "bedrock"]) {
    const res = await router.planPrivateSwap({
      epoch: 0,
      nf1: NF1,
      provider: venue,
      inputMint: WSOL_MINT,
      outputMint: USDC_MINT,
      amount: 100_000_000n,
      slippageBps: 100,
      verifySettlementTxFit: true,
    });
    const canonical = normalizeAggregatorId(venue);
    impacts.set(canonical, res.quote.priceImpactPct);
    assert.equal(res.plan.venue, canonical);
    assert.ok(AGGREGATOR_ROUTER_PROGRAMS[canonical].includes(res.plan.routerProgramId));
    assert.equal(res.plan.routerIxHash.length, 32);
    assert.equal(res.plan.routerAccsHash.length, 32);
    const escMeta = res.plan.remainingAccounts.find((a) => a.pubkey === res.escrowAuthority.address);
    assert.ok(escMeta, `${canonical} must include escrowAuthority account`);
    assert.equal(escMeta.isWritable, false, `${canonical} must demote escrowAuthority to readonly`);
    assert.equal(escMeta.isSigner, false);
  }

  // Jupiter & DFlow decimal fractions (0.01) MUST normalize to 1 percentage point!
  assert.equal(Number(impacts.get("jupiter")), 1);
  assert.equal(Number(impacts.get("dflow")), 1);
  assert.equal(Number(impacts.get("bloxroute")), 0.02);
  assert.equal(Number(impacts.get("okx")), 0.03);

  assert.equal(seenHeaders.get("bloxroute").authorization, "test-blox-token");
  assert.equal(seenHeaders.get("titan").authorization, "Bearer test-titan-key");
  assert.equal(seenHeaders.get("dflow")["x-api-key"], "test-dflow-key");
  assert.equal(seenHeaders.get("okx")["OK-ACCESS-KEY"], "k");
  assert.ok(seenHeaders.get("okx")["OK-ACCESS-SIGN"].length > 20);
  // OKX takes the slippage in percent, under its own parameter name.
  const okxUrl = new URL(seenUrls.find((u) => u.includes("web3.okx.com")));
  assert.equal(okxUrl.searchParams.get("slippagePercent"), "1");
  assert.equal(okxUrl.searchParams.has("slippageBps"), false);

  const beforeRace = seenRequests.length;
  const raced = await router.planPrivateSwap({
    epoch: 0,
    nf1: NF1,
    provider: "auto",
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: 100_000_000n,
    slippageBps: 100,
    verifySettlementTxFit: true,
  });
  assert.equal(raced.quote.provider, "titan");
  assert.equal(raced.quote.outAmount, 15_400_000n);
  assert.equal(raced.candidates.length, 6);
  assert.ok(seenUrls.length >= 12);
  // Six aggregators were asked; only the winner learned the address the swap will settle from.
  const raceRequests = seenRequests.slice(beforeRace);
  assert.ok(new Set(raceRequests.map((r) => new URL(r.url).host)).size >= 6);
  const told = raceRequests.filter((r) => r.text.includes(raced.escrowAuthority.address));
  assert.ok(told.length > 0);
  assert.deepEqual([...new Set(told.map((r) => /titan/.test(new URL(r.url).host)))], [true]);
});

test("AudrenSwapRouter: bloXroute 25-venue registry, strict exclusions, onlyDirectRoutes, u64 precision & custom adapter validation", async () => {
  // 25 live venues including Deriverse, ZeroFi, Hadron
  assert.equal(BLOXROUTE_SUPPORTED_DEXES.length, 25);
  assert.ok(BLOXROUTE_SUPPORTED_DEXES.includes("Deriverse"));
  assert.ok(BLOXROUTE_SUPPORTED_DEXES.includes("ZeroFi"));
  assert.ok(BLOXROUTE_SUPPORTED_DEXES.includes("Hadron"));

  // Copies of JUPITER_CPI_EXCLUDED_DEXES MUST preserve BLOXROUTE_CPI_EXCLUDED_DEXES
  assert.deepEqual(normalizeBloxrouteExcludeDexes([...JUPITER_CPI_EXCLUDED_DEXES]), [...BLOXROUTE_CPI_EXCLUDED_DEXES]);
  // Custom caller exclusions MUST union with BLOXROUTE_CPI_EXCLUDED_DEXES and preserve caller venues
  const merged = normalizeBloxrouteExcludeDexes(["ZeroFi", "Deriverse", "Hadron"]);
  for (const v of [...BLOXROUTE_CPI_EXCLUDED_DEXES, "ZeroFi", "Deriverse", "Hadron"]) {
    assert.ok(merged.includes(v), `merged exclusions must include ${v}`);
  }
  // Strict mode rejects unknown venue names; non-strict filters them
  assert.throws(() => normalizeBloxrouteExcludeDexes(["TotallyUnknownVenue"]), /Unsupported bloXroute excludeDexes/);
  assert.deepEqual(
    normalizeBloxrouteExcludeDexes(["ZeroFi", "TotallyUnknownVenue"], { strict: false, includeDefaultCpiExclusions: false }),
    ["ZeroFi"],
  );

  const bigAmt = 9_007_199_254_740_993n;
  const bigOut = 9_007_199_254_740_999n;
  const escrowAddr = new AudrenSwapRouter(DEFAULT_PROGRAM_ID).deriveEscrowAuthority(0, NF1).address;
  const intermediateWsolAta = associatedTokenAddress(escrowAddr, WSOL_MINT, SPL_TOKEN_PROGRAM_ID).address;

  const bloxFetch = async (url) => {
    const u = new URL(String(url));
    // Verify ZeroFi was actually sent to bloXroute when caller excluded it
    if (u.searchParams.get("excludeDexes")?.includes("ZeroFi")) {
      return new Response(
        `{"inputMint":"${USDC_MINT}","inputAmount":${bigAmt.toString()},"outputMint":"${MOCK_MINT_JUP}","outputAmount":${bigOut.toString()},"outputAmountMin":${(bigOut - 10n).toString()},"routeSteps":[{"platform":"OrcaWhirlpool","inputMint":"${USDC_MINT}","outputMint":"${MOCK_MINT_JUP}"}],"setupInstructions":[],"swapInstruction":{"programId":"${BLOXROUTE_ROUTER_PROGRAM_ID}","accounts":[{"pubkey":"${escrowAddr}","isSigner":true,"isWritable":false},{"pubkey":"${intermediateWsolAta}","isSigner":false,"isWritable":true},{"pubkey":"${WSOL_MINT}","isSigner":false,"isWritable":false}],"data":"${MOCK_IX_DATA}"}}`,
        { status: 200 },
      );
    }
    // Multi-hop response for onlyDirectRoutes test
    return new Response(
      `{"inputMint":"${USDC_MINT}","inputAmount":1000000,"outputMint":"${MOCK_MINT_JUP}","outputAmount":2000000,"outputAmountMin":1980000,"routeSteps":[{"platform":"RaydiumCLMM","inputMint":"${USDC_MINT}","outputMint":"${WSOL_MINT}"},{"platform":"OrcaWhirlpool","inputMint":"${WSOL_MINT}","outputMint":"${MOCK_MINT_JUP}"}],"setupInstructions":[],"swapInstruction":{"programId":"${BLOXROUTE_ROUTER_PROGRAM_ID}","accounts":[{"pubkey":"${escrowAddr}","isSigner":true,"isWritable":false}],"data":"${MOCK_IX_DATA}"}}`,
      { status: 200 },
    );
  };

  const router = new AudrenSwapRouter(DEFAULT_PROGRAM_ID, {
    fetch: bloxFetch,
    bloxroute: { usePublicTestingEndpoint: true },
  });
  const res = await router.planPrivateSwap({
    epoch: 0,
    nf1: NF1,
    provider: "bloxroute",
    inputMint: USDC_MINT,
    outputMint: MOCK_MINT_JUP,
    amount: bigAmt,
    slippageBps: 50,
    excludeDexes: ["ZeroFi"],
  });
  assert.equal(res.quote.inAmount, bigAmt);
  assert.equal(res.quote.outAmount, bigOut);
  assert.ok(res.plan.excludedDexes.includes("ZeroFi"));
  assert.equal(res.plan.intermediateEscrowAtas.length, 1);
  assert.equal(res.plan.intermediateEscrowAtas[0].mint, WSOL_MINT);

  // requireNoIntermediateEscrowAtas rejects routes creating unclosable intermediate ATAs
  await assert.rejects(
    () =>
      router.planPrivateSwap({
        epoch: 0,
        nf1: NF1,
        provider: "bloxroute",
        inputMint: USDC_MINT,
        outputMint: MOCK_MINT_JUP,
        amount: bigAmt,
        slippageBps: 50,
        excludeDexes: ["ZeroFi"],
        requireNoIntermediateEscrowAtas: true,
      }),
    /intermediate escrow ATA/,
  );

  // onlyDirectRoutes rejects 2-hop bloXroute response!
  await assert.rejects(
    () =>
      router.planPrivateSwap({
        epoch: 0,
        nf1: NF1,
        provider: "bloxroute",
        inputMint: USDC_MINT,
        outputMint: MOCK_MINT_JUP,
        amount: 1_000_000n,
        slippageBps: 100,
        onlyDirectRoutes: true,
      }),
    /multi-hop/,
  );

  const disc = discoverIntermediateEscrowAtas({
    escrowPubkey: escrowAddr,
    inputMint: USDC_MINT,
    outputMint: MOCK_MINT_JUP,
    accounts: [{ pubkey: intermediateWsolAta, isSigner: false, isWritable: true }],
  });
  assert.equal(disc.length, 1);

  // Custom adapter validated through shared firewall + planArbitraryEscrowCpi asserts escrowAuthority present
  const customProg = base58Encode(sha256Slices(new TextEncoder().encode("my-custom-amm-router")));
  assert.throws(
    () =>
      planArbitraryEscrowCpi({
        audrenProgramId: DEFAULT_PROGRAM_ID,
        epoch: 0,
        nf1: NF1,
        targetProgramId: customProg,
        routerIxData: new Uint8Array([1, 2, 3]),
        remainingAccounts: [{ pubkey: USDC_MINT, isSigner: false, isWritable: false }],
      }),
    /must include escrowAuthority/,
  );

  router.registerAdapter({
    id: "my-custom-amm",
    name: "My Custom AMM",
    capabilities: {
      supportsPlatformFeeBps: false,
      supportsSwapInstructions: true,
      quoteRequiresUserPubkey: false,
      keylessPublicDefault: true,
      feeSide: "output",
      feeAccountStyle: "ata",
    },
    isConfigured: () => true,
    async quote(req) {
      return {
        provider: "my-custom-amm",
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        inAmount: req.amount,
        outAmount: req.amount * 2n,
        minOut: AudrenSwapRouter.applySlippage(req.amount * 2n, req.slippageBps),
        slippageBps: req.slippageBps,
        priceImpactPct: "0",
        routePlan: [{ swapInfo: { label: "MyCustomAMM", inputMint: req.inputMint, outputMint: req.outputMint, inAmount: req.amount.toString(), outAmount: (req.amount * 2n).toString() } }],
        contextSlot: null,
        latencyMs: 1,
        rawQuote: {},
      };
    },
    async swapInstructions(req) {
      const cpi = planArbitraryEscrowCpi({
        audrenProgramId: DEFAULT_PROGRAM_ID,
        epoch: 0,
        nf1: NF1,
        targetProgramId: customProg,
        routerIxData: new Uint8Array([9, 8, 7, 6]),
        remainingAccounts: [{ pubkey: req.userAuthority, isSigner: false, isWritable: false }],
      });
      return {
        venue: "my-custom-amm",
        routerProgramId: cpi.routerProgramId,
        inputMint: req.quote.inputMint,
        outputMint: req.quote.outputMint,
        amountIn: req.quote.inAmount,
        minOut: req.quote.minOut,
        quotedOutAmount: req.quote.outAmount,
        effectiveMinOut: req.quote.minOut,
        priceImpactPct: "0",
        routerIxData: cpi.routerIxData,
        remainingAccounts: cpi.remainingAccounts,
        excludedDexes: [],
        setupInstructions: [],
        addressLookupTableAddresses: [],
        intermediateEscrowAtas: [],
        routerIxHash: cpi.routerIxHash,
        routerAccsHash: cpi.routerAccsHash,
      };
    },
  });
  const customPlan = await router.planPrivateSwap({
    epoch: 0,
    nf1: NF1,
    provider: "my-custom-amm",
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: 1000n,
    slippageBps: 50,
    verifySettlementTxFit: true,
  });
  assert.equal(customPlan.plan.routerProgramId, customProg);
});

test("AudrenSwapRouter: ranked Auto fallback on 65-account/oversized winner + checkDefiSettlementTxFit + slippage floor + independent Jupiter URLs", async () => {
  const esc = new AudrenSwapRouter(DEFAULT_PROGRAM_ID).deriveEscrowAuthority(0, NF1).address;
  const payer = base58Encode(sha256Slices(new TextEncoder().encode("relayer-payer")));

  // checkDefiSettlementTxFit reproduces exact rollover account & byte boundaries
  const makeUniqueAccs = (n) =>
    Array.from({ length: n }, (_, i) => ({
      pubkey: base58Encode(sha256Slices(new TextEncoder().encode(`unique-acc-${i}`))),
      isSigner: false,
      isWritable: false,
    }));
  const fit28 = checkDefiSettlementTxFit({
    payer,
    nf1: NF1,
    srcMint: WSOL_MINT,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    dstMint: USDC_MINT,
    dstTokProg: SPL_TOKEN_PROGRAM_ID,
    routerProg: JUPITER_V6_PROGRAM_ID,
    routerAccs: [{ pubkey: esc, isSigner: false, isWritable: false }, ...makeUniqueAccs(27)],
    routerIxData: new Uint8Array(60),
  });
  assert.equal(fit28.ok, true);
  assert.ok(fit28.uniqueAccounts <= 64);

  const fit48Rollover = checkDefiSettlementTxFit({
    payer,
    nf1: NF1,
    srcMint: WSOL_MINT,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    dstMint: USDC_MINT,
    dstTokProg: SPL_TOKEN_PROGRAM_ID,
    routerProg: JUPITER_V6_PROGRAM_ID,
    routerAccs: [{ pubkey: esc, isSigner: false, isWritable: false }, ...makeUniqueAccs(47)],
    routerIxData: new Uint8Array(60),
  });
  assert.equal(fit48Rollover.ok, false, "48 unique router accounts + page rollover must exceed 64 V1 accounts");

  const fitBigData = checkDefiSettlementTxFit({
    payer,
    nf1: NF1,
    srcMint: WSOL_MINT,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    dstMint: USDC_MINT,
    dstTokProg: SPL_TOKEN_PROGRAM_ID,
    routerProg: JUPITER_V6_PROGRAM_ID,
    routerAccs: [{ pubkey: esc, isSigner: false, isWritable: false }, ...makeUniqueAccs(27)],
    routerIxData: new Uint8Array(2600),
  });
  assert.equal(fitBigData.ok, false, "2,600 B routerIxData must exceed 4,096 B V1 ceiling");

  // Auto selects bloXroute (higher outAmount=16M) with 65 accounts, then automatically falls back to Jupiter (15M)!
  const fallbackFetch = async (url, init = {}) => {
    const u = String(url);
    if (u.includes("blox.ag")) {
      const badAccs = [{ pubkey: esc, isSigner: true, isWritable: false }, ...makeUniqueAccs(64)];
      return new Response(
        JSON.stringify({
          inputMint: WSOL_MINT,
          inputAmount: "100000000",
          outputMint: USDC_MINT,
          outputAmount: "16000000",
          outputAmountMin: "15840000",
          swapInstruction: { programId: BLOXROUTE_ROUTER_PROGRAM_ID, accounts: badAccs, data: MOCK_IX_DATA },
        }),
        { status: 200 },
      );
    }
    if (u.includes("/quote")) {
      return new Response(
        JSON.stringify({
          inputMint: WSOL_MINT,
          outputMint: USDC_MINT,
          inAmount: "100000000",
          outAmount: "15000000",
          otherAmountThreshold: "14850000",
        }),
        { status: 200 },
      );
    }
    const body = JSON.parse(String(init.body));
    return new Response(
      JSON.stringify({ swapInstruction: makeMockSwapIx(JUPITER_V6_PROGRAM_ID, body.userPublicKey) }),
      { status: 200 },
    );
  };
  const fallbackRouter = new AudrenSwapRouter(DEFAULT_PROGRAM_ID, {
    fetch: fallbackFetch,
    jupiter: {},
    bloxroute: { authHeader: "tok" },
  });
  const fb = await fallbackRouter.planPrivateSwap({
    epoch: 0,
    nf1: NF1,
    provider: "auto",
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: 100_000_000n,
    slippageBps: 100,
    verifySettlementTxFit: true,
  });
  assert.equal(fb.quote.provider, "jupiter", "Auto MUST fall back from unexecutable bloXroute winner to valid Jupiter");
  const bloxDiag = fb.candidates.find((c) => c.provider === "bloxroute");
  assert.ok(bloxDiag?.error, "Rejected bloXroute candidate should retain diagnostic error");

  // A provider returning minOut below slippage floor MUST be rejected fail-closed!
  const lowFloorRouter = new AudrenSwapRouter(DEFAULT_PROGRAM_ID, {
    fetch: async () =>
      new Response(
        JSON.stringify({
          inputMint: WSOL_MINT,
          outputMint: USDC_MINT,
          inAmount: "100000000",
          outAmount: "15000000",
          otherAmountThreshold: "1", // maliciously low!
        }),
        { status: 200 },
      ),
  });
  await assert.rejects(
    () =>
      lowFloorRouter.quote({
        provider: "jupiter",
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        amount: 100_000_000n,
        slippageBps: 50,
        userAuthority: esc,
      }),
    /violates requested 50 bps slippage floor/,
  );

  // Independent Jupiter quoteBaseUrl & swapInstructionsUrl overrides preserved verbatim!
  const customUrls = [];
  const urlRouter = new AudrenSwapRouter(DEFAULT_PROGRAM_ID);
  await urlRouter.fetchJupiterSwapRoute({
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: 100_000_000n,
    slippageBps: 100,
    userAuthority: esc,
    quoteBaseUrl: "https://quotes.example/custom/quote",
    swapInstructionsUrl: "https://ix.example/compose",
    fetch: async (url, init = {}) => {
      customUrls.push(String(url));
      if (String(url).startsWith("https://quotes.example/custom/quote?")) {
        return new Response(
          JSON.stringify({
            inputMint: WSOL_MINT,
            outputMint: USDC_MINT,
            inAmount: "100000000",
            outAmount: "15000000",
            otherAmountThreshold: "14850000",
          }),
          { status: 200 },
        );
      }
      const body = JSON.parse(String(init.body));
      return new Response(
        JSON.stringify({ swapInstruction: makeMockSwapIx(JUPITER_V6_PROGRAM_ID, body.userPublicKey) }),
        { status: 200 },
      );
    },
  });
  assert.ok(customUrls[0].startsWith("https://quotes.example/custom/quote?"));
  assert.equal(customUrls[1], "https://ix.example/compose");
});

test("AudrenSwapRouter: fail-closed security guards (unapproved router, external signer, HTTP redirect)", async () => {
  const unapprovedProg = base58Encode(sha256Slices(new TextEncoder().encode("malicious-router")));
  const externalSigner = base58Encode(sha256Slices(new TextEncoder().encode("unexpected-signer")));

  const r1 = new AudrenSwapRouter(DEFAULT_PROGRAM_ID, {
    fetch: async (url) => {
      if (String(url).includes("/quote")) {
        return new Response(
          JSON.stringify({ inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: "1000", outAmount: "500" }),
          { status: 200 },
        );
      }
      const esc = r1.deriveEscrowAuthority(0, NF1).address;
      return new Response(
        JSON.stringify({ swapInstruction: makeMockSwapIx(unapprovedProg, esc) }),
        { status: 200 },
      );
    },
  });
  await assert.rejects(
    () =>
      r1.planPrivateSwap({
        epoch: 0,
        nf1: NF1,
        provider: "jupiter",
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        amount: 1000n,
        slippageBps: 100,
      }),
    /unapproved router program/,
  );

  const badSignerFetch = async () =>
    new Response(
      JSON.stringify({
        inputMint: WSOL_MINT,
        inputAmount: "1000",
        outputMint: USDC_MINT,
        outputAmount: "500",
        swapInstruction: {
          programId: BLOXROUTE_ROUTER_PROGRAM_ID,
          accounts: [{ pubkey: externalSigner, isSigner: true, isWritable: false }],
          data: MOCK_IX_DATA,
        },
      }),
      { status: 200 },
    );
  const r2 = new AudrenSwapRouter(DEFAULT_PROGRAM_ID, {
    fetch: badSignerFetch,
    bloxroute: { usePublicTestingEndpoint: true },
  });
  await assert.rejects(
    () =>
      r2.planPrivateSwap({
        epoch: 0,
        nf1: NF1,
        provider: "bloxroute",
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        amount: 1000n,
        slippageBps: 100,
      }),
    /unexpected external signer/,
  );

  const redirectFetch = async () => new Response(null, { status: 302, headers: { location: "https://evil.example" } });
  const r3 = new AudrenSwapRouter(DEFAULT_PROGRAM_ID, { fetch: redirectFetch });
  await assert.rejects(
    () =>
      r3.quote({
        provider: "jupiter",
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        amount: 1000n,
        slippageBps: 100,
        userAuthority: DEFAULT_PROGRAM_ID,
      }),
    /HTTP redirect/,
  );
});

test("KaminoPrivateClient: live IDs, Token-2022 compiled-message parity, refreshReserve, and strict KVault signer", () => {
  assert.equal(KaminoPrivateClient.KLEND_PROGRAM_ID, "KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD");
  assert.equal(KaminoPrivateClient.KVAULT_PROGRAM_ID, "KvauGMspG5k6rtzrqqn7WNn3oZdyKqLKwK2XWQ8FLjd");

  const kamino = new KaminoPrivateClient(DEFAULT_PROGRAM_ID);
  const t22LiquidityMint = base58Encode(sha256Slices(new TextEncoder().encode("t22-pyusd-mint")));
  const reserveAccounts = {
    reserve: base58Encode(sha256Slices(new TextEncoder().encode("klend-t22-reserve"))),
    lendingMarket: base58Encode(sha256Slices(new TextEncoder().encode("klend-main-market"))),
    lendingMarketAuthority: base58Encode(sha256Slices(new TextEncoder().encode("klend-market-auth"))),
    reserveLiquidityMint: t22LiquidityMint,
    reserveLiquiditySupply: base58Encode(sha256Slices(new TextEncoder().encode("klend-t22-supply"))),
    reserveCollateralMint: base58Encode(sha256Slices(new TextEncoder().encode("klend-ctoken-mint"))),
    liquidityTokenProgram: TOKEN_2022_PROGRAM_ID,
    collateralTokenProgram: SPL_TOKEN_PROGRAM_ID,
  };

  // Verify BOTH supply & redeem with Token-2022 liquidity mint match compiled ixSettleDefiEscrow writability!
  const payer = base58Encode(sha256Slices(new TextEncoder().encode("klend-relayer-payer")));
  for (const [label, plan, srcMint, srcTok, dstMint, dstTok] of [
    [
      "supply",
      kamino.buildDirectEscrowSupply({ epoch: 0, nf1: NF1, reserveAccounts, liquidityAmount: 50_000_000n }),
      t22LiquidityMint,
      TOKEN_2022_PROGRAM_ID,
      reserveAccounts.reserveCollateralMint,
      SPL_TOKEN_PROGRAM_ID,
    ],
    [
      "redeem",
      kamino.buildDirectEscrowRedeem({ epoch: 0, nf1: NF1, reserveAccounts, collateralAmount: 48_000_000n }),
      reserveAccounts.reserveCollateralMint,
      SPL_TOKEN_PROGRAM_ID,
      t22LiquidityMint,
      TOKEN_2022_PROGRAM_ID,
    ],
  ]) {
    assert.equal(plan.executionLane, "direct-escrow-cpi");
    assert.equal(plan.remainingAccounts.length, 12);
    assert.equal(plan.remainingAccounts[0].isWritable, false);
    assert.equal(
      plan.remainingAccounts[4].isWritable,
      true,
      `${label}: Token-2022 liquidity mint at index 4 MUST be promoted to writable to match outer ixSettleDefiEscrow`,
    );

    const escSrcAta = associatedTokenAddress(plan.escrowAuthority.address, srcMint, srcTok).address;
    const escDstAta = associatedTokenAddress(plan.escrowAuthority.address, dstMint, dstTok).address;
    const settleIx = ixSettleDefiEscrow({
      programId: DEFAULT_PROGRAM_ID,
      payer,
      epoch: 0,
      nf1: NF1,
      srcAssetId: deriveAssetId(srcMint),
      srcMint,
      srcTokProg: srcTok,
      escrowSrcAta: escSrcAta,
      escrowDstAta: escDstAta,
      dstAssetId: deriveAssetId(dstMint),
      dstMint,
      dstTokProg: dstTok,
      liveNextSeq: 0,
      refundLeftover: false,
      memoPage1: 0,
      executeRouter: {
        routerProg: plan.routerProgramId,
        routerAccs: plan.remainingAccounts,
        routerIxData: plan.routerIxData,
      },
    });
    // Compute effective compiled writability across the whole transaction (matching Solana runtime)!
    const compiledWritable = new Set([payer]);
    for (const k of settleIx.keys) if (k.isWritable) compiledWritable.add(k.pubkey);
    const runtimeRouterAccs = plan.remainingAccounts.map((a) => ({
      pubkey: a.pubkey,
      isSigner: false,
      isWritable: compiledWritable.has(a.pubkey),
    }));
    const runtimeHashes = hashRouterSpec(plan.routerIxData, runtimeRouterAccs);
    assert.deepEqual(runtimeHashes.routerAccsHash, plan.routerAccsHash, `${label}: compiled routerAccsHash must match plan`);

    // Verify full V1 message compiles cleanly with refreshReserve prepended
    const refreshIx = kamino.buildRefreshReserveInstruction({
      reserve: reserveAccounts.reserve,
      lendingMarket: reserveAccounts.lendingMarket,
    });
    assert.equal(refreshIx.keys.length, 6);
    assert.deepEqual(Array.from(refreshIx.data), [2, 218, 138, 235, 79, 201, 25, 102]);
    const compiled = compileV1Message({
      feePayer: payer,
      recentBlockhash: base58Encode(new Uint8Array(32).fill(7)),
      instructions: [refreshIx, settleIx],
      config: { computeUnitLimit: 1_400_000 },
    });
    assert.ok(compiled.messageBytes.byteLength > 0);
  }

  // KVault requires explicit ephemeralSigner and flags instructionsBuilt: false
  assert.throws(
    () =>
      kamino.planPrivateVaultDeposit({
        epoch: 0,
        nf1: NF1,
        vaultAddress: "8AMY55aBV8JboErk4H4hzCsiApnxKxnFtpKi9t8qMTH",
        depositMint: USDC_MINT,
        shareMint: "FFC3xZPuie63y2iq7WFz8JQg9Dxa5E1kn8FDQpE3GJ31",
        amount: 25_000_000n,
        minSharesOut: 24_000_000n,
        ephemeralSigner: "",
      }),
    /explicit ephemeralSigner/,
  );

  const burner = deriveDefiBurnerSigner(new Uint8Array(32).fill(9), 1n).publicKey;
  const kvPlan = kamino.planPrivateVaultDeposit({
    epoch: 0,
    nf1: NF1,
    vaultAddress: "8AMY55aBV8JboErk4H4hzCsiApnxKxnFtpKi9t8qMTH",
    depositMint: USDC_MINT,
    shareMint: "FFC3xZPuie63y2iq7WFz8JQg9Dxa5E1kn8FDQpE3GJ31",
    amount: 25_000_000n,
    minSharesOut: 24_000_000n,
    ephemeralSigner: burner,
  });
  assert.equal(kvPlan.executionLane, "ephemeral-signer");
  assert.equal(kvPlan.instructionsBuilt, false);
  assert.equal(kvPlan.authority, burner);
});

test("JupiterLendPrivateClient & deriveDefiBurnerSigner: strict validation rejects malicious System/Token ixs & supports 2-step sweep", async () => {
  const seed = new Uint8Array(32).fill(42);
  const burner1 = deriveDefiBurnerSigner(seed, 0n);
  const burner1Again = deriveDefiBurnerSigner(seed, 0n);
  const burner2 = deriveDefiBurnerSigner(seed, 1n);
  assert.equal(burner1.publicKey, burner1Again.publicKey, "deriveDefiBurnerSigner must be deterministic for seed recovery");
  assert.notEqual(burner1.publicKey, burner2.publicKey);

  const burner = burner1.publicKey;
  const usdcAta = associatedTokenAddress(burner, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address;
  const jlUsdcAta = associatedTokenAddress(burner, JupiterLendPrivateClient.JL_USDC_SHARE_MINT, SPL_TOKEN_PROGRAM_ID).address;
  const attacker = base58Encode(sha256Slices(new TextEncoder().encode("attacker")));

  const validFetch = async (url, init = {}) => {
    const u = String(url);
    if (u.endsWith("/earn/tokens")) {
      return new Response(
        JSON.stringify([
          {
            symbol: "jlUSDC",
            name: "jupiter lend USDC",
            address: JupiterLendPrivateClient.JL_USDC_SHARE_MINT,
            assetAddress: USDC_MINT,
            decimals: 6,
          },
        ]),
        { status: 200 },
      );
    }
    const body = JSON.parse(String(init.body));
    const isDep = u.endsWith("/deposit-instructions");
    const disc = isDep ? JupiterLendPrivateClient.EARN_DEPOSIT_DISC : JupiterLendPrivateClient.EARN_REDEEM_DISC;
    const raw = new Uint8Array(16);
    raw.set(disc, 0);
    new DataView(raw.buffer).setBigUint64(8, BigInt(body.amount ?? body.shares), true);
    const srcAta = isDep ? usdcAta : jlUsdcAta;
    const dstAta = isDep ? jlUsdcAta : usdcAta;
    return new Response(
      JSON.stringify({
        instructions: [
          {
            programId: ATA_PROG,
            accounts: [
              { pubkey: burner, isSigner: true, isWritable: true },
              { pubkey: dstAta, isSigner: false, isWritable: true },
              { pubkey: burner, isSigner: false, isWritable: false },
              { pubkey: isDep ? JupiterLendPrivateClient.JL_USDC_SHARE_MINT : USDC_MINT, isSigner: false, isWritable: false },
              { pubkey: SYS_PROG, isSigner: false, isWritable: false },
              { pubkey: SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
            ],
            data: bytesToBase64(new Uint8Array([1])), // CreateIdempotent
          },
          {
            programId: JupiterLendPrivateClient.EARN_PROGRAM_ID,
            accounts: [
              { pubkey: burner, isSigner: true, isWritable: true },
              { pubkey: srcAta, isSigner: false, isWritable: true },
              { pubkey: dstAta, isSigner: false, isWritable: true },
              { pubkey: USDC_MINT, isSigner: false, isWritable: false },
            ],
            data: bytesToBase64(raw),
          },
        ],
      }),
      { status: 200 },
    );
  };

  const jupLend = new JupiterLendPrivateClient(DEFAULT_PROGRAM_ID, { fetch: validFetch });
  const tokens = await jupLend.fetchEarnTokens();
  assert.equal(tokens.length, 1);

  const dep = await jupLend.fetchPrivateEarnDeposit({
    assetMint: USDC_MINT,
    shareMint: JupiterLendPrivateClient.JL_USDC_SHARE_MINT,
    amount: 10_000_000n,
    minSharesOut: 9_900_000n,
    ephemeralSigner: burner,
  });
  assert.equal(dep.executionLane, "ephemeral-signer");
  assert.equal(dep.expectedMinOutMetadata, 9_900_000n);
  assert.equal(dep.instructions.length, 2);

  const red = await jupLend.fetchPrivateEarnRedeem({
    assetMint: USDC_MINT,
    shareMint: JupiterLendPrivateClient.JL_USDC_SHARE_MINT,
    shares: 9_900_000n,
    minAssetOut: 9_850_000n,
    ephemeralSigner: burner,
  });
  assert.equal(red.executionLane, "ephemeral-signer");
  assert.equal(red.instructions.length, 2);

  // Malicious System.Transfer OR Token.Approve smuggled alongside valid Earn ix MUST BE REJECTED!
  const depData = new Uint8Array(16);
  depData.set(JupiterLendPrivateClient.EARN_DEPOSIT_DISC, 0);
  new DataView(depData.buffer).setBigUint64(8, 10_000_000n, true);
  const validEarnIx = {
    programId: JupiterLendPrivateClient.EARN_PROGRAM_ID,
    accounts: [
      { pubkey: burner, isSigner: true, isWritable: true },
      { pubkey: usdcAta, isSigner: false, isWritable: true },
      { pubkey: jlUsdcAta, isSigner: false, isWritable: true },
    ],
    data: bytesToBase64(depData),
  };

  for (const [label, evilIx] of [
    [
      "System.Transfer drain",
      {
        programId: SYS_PROG,
        accounts: [
          { pubkey: burner, isSigner: true, isWritable: true },
          { pubkey: attacker, isSigner: false, isWritable: true },
        ],
        data: bytesToBase64(new Uint8Array([2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0])),
      },
    ],
    [
      "Token.Approve drain",
      {
        programId: SPL_TOKEN_PROGRAM_ID,
        accounts: [
          { pubkey: usdcAta, isSigner: false, isWritable: true },
          { pubkey: attacker, isSigner: false, isWritable: false },
          { pubkey: burner, isSigner: true, isWritable: false },
        ],
        data: bytesToBase64(new Uint8Array([4, 255, 255, 255, 255, 255, 255, 255, 255])),
      },
    ],
    [
      "Attacker-owned ATA create",
      {
        programId: ATA_PROG,
        accounts: [
          { pubkey: burner, isSigner: true, isWritable: true },
          { pubkey: associatedTokenAddress(attacker, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address, isSigner: false, isWritable: true },
          { pubkey: attacker, isSigner: false, isWritable: false },
          { pubkey: USDC_MINT, isSigner: false, isWritable: false },
          { pubkey: SYS_PROG, isSigner: false, isWritable: false },
          { pubkey: SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
        ],
        data: bytesToBase64(new Uint8Array([1])),
      },
    ],
  ]) {
    const evilClient = new JupiterLendPrivateClient(DEFAULT_PROGRAM_ID, {
      fetch: async () => new Response(JSON.stringify({ instructions: [evilIx, validEarnIx] }), { status: 200 }),
    });
    await assert.rejects(
      () =>
        evilClient.fetchPrivateEarnDeposit({
          assetMint: USDC_MINT,
          shareMint: JupiterLendPrivateClient.JL_USDC_SHARE_MINT,
          amount: 10_000_000n,
          minSharesOut: 9_900_000n,
          ephemeralSigner: burner,
        }),
      /disallowed program|unsafe ATA/,
      `JupiterLendPrivateClient MUST reject ${label}`,
    );
  }

  const customEph = planEphemeralSignerDefi({
    protocolName: "Any Custom Anchor Protocol",
    targetProgramId: base58Encode(sha256Slices(new TextEncoder().encode("any-anchor-prog"))),
    ephemeralSigner: burner,
    inputMint: USDC_MINT,
    outputMint: WSOL_MINT,
    amountIn: 1_000_000n,
    minOut: 1n,
    instructions: dep.instructions,
  });
  assert.equal(customEph.executionLane, "ephemeral-signer");
  assert.equal(customEph.expectedMinOutMetadata, 1n);
});

test("DeFi route validation: setupInstructions firewall, Jupiter Lend amount/fee checks, writable intermediate mints, and prependInstructions fit", async () => {
  const {
    AGGREGATOR_ROUTER_PROGRAMS,
    ASSOCIATED_TOKEN_PROGRAM_ID,
    COMPUTE_BUDGET_PROGRAM_ID,
    SYSTEM_PROGRAM_ID,
    TOKEN_2022_PROGRAM_ID,
    associatedTokenAddress,
    checkDefiSettlementTxFit,
    createDFlowSwapAdapter,
    createJupiterSwapAdapter,
    discoverIntermediateEscrowAtas,
    deriveDefiBurnerSigner,
  } = await import("../dist/index.js");

  const seed = new Uint8Array(32).fill(0x55);
  const burner = deriveDefiBurnerSigner(seed, 9).publicKey;
  const attacker = base58Encode(sha256Slices(new TextEncoder().encode("attacker-120")));
  const jupRouter = "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4";
  const swapIx = {
    programId: jupRouter,
    accounts: [
      { pubkey: burner, isSigner: true, isWritable: false },
      { pubkey: USDC_MINT, isSigner: false, isWritable: false },
    ],
    data: MOCK_IX_DATA,
  };
  const baseQuote = {
    venue: "jupiter",
    inputMint: USDC_MINT,
    outputMint: WSOL_MINT,
    inAmount: 1_000_000n,
    outAmount: 10_000_000n,
    minOut: 9_900_000n,
    slippageBps: 100,
    priceImpactPct: 0.01,
    routePlan: [{ swapInfo: { label: "Orca", inputMint: USDC_MINT, outputMint: WSOL_MINT } }],
    rawQuote: { inputMint: USDC_MINT, outputMint: WSOL_MINT, inAmount: "1000000", outAmount: "10000000" },
  };

  // 1. Jupiter & DFlow MUST reject disallowed setupInstructions (System.Transfer, wrong-owner ATA, abusive ComputeBudget fee)
  const evilSysTransfer = {
    programId: SYSTEM_PROGRAM_ID,
    accounts: [
      { pubkey: burner, isSigner: true, isWritable: true },
      { pubkey: attacker, isSigner: false, isWritable: true },
    ],
    data: bytesToBase64(new Uint8Array(12)),
  };
  const evilCbData = new Uint8Array(9);
  evilCbData[0] = 3; // SetComputeUnitPrice
  new DataView(evilCbData.buffer).setBigUint64(1, 50_000_000n, true); // > 10M cap
  const evilCb = {
    programId: COMPUTE_BUDGET_PROGRAM_ID,
    accounts: [],
    data: bytesToBase64(evilCbData),
  };
  for (const evilSetup of [evilSysTransfer, evilCb]) {
    const jupAdapter = createJupiterSwapAdapter({
      fetch: async () => new Response(JSON.stringify({ swapInstruction: swapIx, setupInstructions: [evilSetup] }), { status: 200 }),
    });
    await assert.rejects(
      () => jupAdapter.swapInstructions({ quote: baseQuote, userAuthority: burner }),
      /disallowed program|exceeds safe cap/,
    );
    const dflowSwapIx = { ...swapIx, programId: AGGREGATOR_ROUTER_PROGRAMS.dflow[0] };
    const dflowAdapter = createDFlowSwapAdapter({
      fetch: async () => new Response(JSON.stringify({ swapInstruction: dflowSwapIx, setupInstructions: [evilSetup] }), { status: 200 }),
    });
    await assert.rejects(
      () => dflowAdapter.swapInstructions({ quote: { ...baseQuote, venue: "dflow" }, userAuthority: burner }),
      /disallowed program|exceeds safe cap/,
    );
  }

  // 2. Jupiter Lend MUST reject wire amount mismatch and abusive ComputeBudget fee
  const usdcAta = associatedTokenAddress(burner, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address;
  const jlUsdcAta = associatedTokenAddress(burner, JupiterLendPrivateClient.JL_USDC_SHARE_MINT, SPL_TOKEN_PROGRAM_ID).address;
  const wrongAmtData = new Uint8Array(16);
  wrongAmtData.set(JupiterLendPrivateClient.EARN_DEPOSIT_DISC, 0);
  new DataView(wrongAmtData.buffer).setBigUint64(8, 999_999_999n, true);
  const wrongAmtClient = new JupiterLendPrivateClient(DEFAULT_PROGRAM_ID, {
    fetch: async () =>
      new Response(
        JSON.stringify({
          instructions: [
            {
              programId: JupiterLendPrivateClient.EARN_PROGRAM_ID,
              accounts: [
                { pubkey: burner, isSigner: true, isWritable: true },
                { pubkey: usdcAta, isSigner: false, isWritable: true },
                { pubkey: jlUsdcAta, isSigner: false, isWritable: true },
              ],
              data: bytesToBase64(wrongAmtData),
            },
          ],
        }),
        { status: 200 },
      ),
  });
  await assert.rejects(
    () =>
      wrongAmtClient.fetchPrivateEarnDeposit({
        assetMint: USDC_MINT,
        shareMint: JupiterLendPrivateClient.JL_USDC_SHARE_MINT,
        amount: 10_000_000n,
        minSharesOut: 9_900_000n,
        ephemeralSigner: burner,
      }),
    /Earn amount mismatch/,
  );

  const okAmtData = new Uint8Array(16);
  okAmtData.set(JupiterLendPrivateClient.EARN_DEPOSIT_DISC, 0);
  new DataView(okAmtData.buffer).setBigUint64(8, 10_000_000n, true);
  const abusiveFeeClient = new JupiterLendPrivateClient(DEFAULT_PROGRAM_ID, {
    fetch: async () =>
      new Response(
        JSON.stringify({
          instructions: [
            evilCb,
            {
              programId: JupiterLendPrivateClient.EARN_PROGRAM_ID,
              accounts: [
                { pubkey: burner, isSigner: true, isWritable: true },
                { pubkey: usdcAta, isSigner: false, isWritable: true },
                { pubkey: jlUsdcAta, isSigner: false, isWritable: true },
              ],
              data: bytesToBase64(okAmtData),
            },
          ],
        }),
        { status: 200 },
      ),
  });
  await assert.rejects(
    () =>
      abusiveFeeClient.fetchPrivateEarnDeposit({
        assetMint: USDC_MINT,
        shareMint: JupiterLendPrivateClient.JL_USDC_SHARE_MINT,
        amount: 10_000_000n,
        minSharesOut: 9_900_000n,
        ephemeralSigner: burner,
      }),
    /exceeds safe cap/,
  );

  // 3. discoverIntermediateEscrowAtas finds writable intermediate mints (e.g., Token-2022 TransferFee mint)
  const midMint = base58Encode(sha256Slices(new TextEncoder().encode("writable-t22-mid-mint")));
  const midAta = associatedTokenAddress(burner, midMint, TOKEN_2022_PROGRAM_ID).address;
  const discovered = discoverIntermediateEscrowAtas({
    escrowPubkey: burner,
    inputMint: USDC_MINT,
    outputMint: WSOL_MINT,
    accounts: [
      { pubkey: midMint, isSigner: false, isWritable: true },
      { pubkey: midAta, isSigner: false, isWritable: true },
    ],
  });
  assert.equal(discovered.length, 1);
  assert.equal(discovered[0].mint, midMint);
  assert.equal(discovered[0].tokenProgram, TOKEN_2022_PROGRAM_ID);

  // 4. checkDefiSettlementTxFit accounts for prependInstructions (e.g., Kamino refreshReserve)
  const nf1 = new Uint8Array(32).fill(0x42);
  const baseFit = checkDefiSettlementTxFit({
    payer: burner,
    nf1,
    srcMint: USDC_MINT,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    dstMint: WSOL_MINT,
    dstTokProg: SPL_TOKEN_PROGRAM_ID,
    routerProg: jupRouter,
    routerAccs: [{ pubkey: USDC_MINT, isSigner: false, isWritable: false }],
    routerIxData: new Uint8Array([1, 2, 3]),
  });
  const prependedFit = checkDefiSettlementTxFit({
    payer: burner,
    nf1,
    srcMint: USDC_MINT,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    dstMint: WSOL_MINT,
    dstTokProg: SPL_TOKEN_PROGRAM_ID,
    routerProg: jupRouter,
    routerAccs: [{ pubkey: USDC_MINT, isSigner: false, isWritable: false }],
    routerIxData: new Uint8Array([1, 2, 3]),
    prependInstructions: [
      {
        programId: ASSOCIATED_TOKEN_PROGRAM_ID,
        keys: [{ pubkey: attacker, isSigner: false, isWritable: false }],
        data: new Uint8Array([1]),
      },
    ],
  });
  assert.equal(baseFit.ok, true);
  assert.equal(prependedFit.ok, true);
  assert.equal(prependedFit.uniqueAccounts, baseFit.uniqueAccounts + 2);

  // 5. validateAnyRoutePlan checks custom adapter setupInstructions, cleanupInstruction, and ATA payer === userAuthority
  const makeCustomRouter = (id, planPatch) => {
    const r = new AudrenSwapRouter(DEFAULT_PROGRAM_ID);
    r.registerAdapter({
      id,
      name: id,
      capabilities: {
        supportsPlatformFeeBps: false,
        supportsSwapInstructions: true,
        quoteRequiresUserPubkey: false,
        keylessPublicDefault: true,
        feeSide: "output",
        feeAccountStyle: "ata",
      },
      isConfigured: () => true,
      async quote(req) {
        return {
          provider: id,
          inputMint: req.inputMint,
          outputMint: req.outputMint,
          inAmount: req.amount,
          outAmount: 5_000_000n,
          minOut: 4_975_000n,
          slippageBps: req.slippageBps,
          priceImpactPct: "0",
          routePlan: [],
          contextSlot: null,
          latencyMs: 1,
          rawQuote: {},
        };
      },
      async swapInstructions(req) {
        return {
          venue: id,
          quote: req.quote,
          effectiveMinOut: req.quote.minOut,
          routerProgramId: jupRouter,
          routerIxData: new Uint8Array([1]),
          remainingAccounts: [{ pubkey: USDC_MINT, isSigner: false, isWritable: false }],
          setupInstructions: [],
          intermediateEscrowAtas: [],
          addressLookupTableAddresses: [],
          routerIxHash: new Uint8Array(32),
          routerAccsHash: new Uint8Array(32),
          ...planPatch(req.userAuthority),
        };
      },
    });
    return r;
  };

  await assert.rejects(
    () =>
      makeCustomRouter("evil-custom", (userAuth) => ({
        setupInstructions: [
          {
            programId: SYSTEM_PROGRAM_ID,
            keys: [
              { pubkey: attacker, isSigner: false, isWritable: true },
              { pubkey: userAuth, isSigner: false, isWritable: true },
            ],
            data: new Uint8Array([2, 0, 0, 0]),
          },
        ],
      })).planPrivateSwap({
        epoch: 0,
        nf1,
        provider: "evil-custom",
        inputMint: USDC_MINT,
        outputMint: WSOL_MINT,
        amount: 1_000_000n,
        slippageBps: 50,
      }),
    /disallowed program/,
  );

  // ATA CreateIdempotent paid by non-userAuthority (even with isSigner: false) MUST be rejected!
  await assert.rejects(
    () =>
      makeCustomRouter("evil-ata-payer", (userAuth) => ({
        setupInstructions: [
          {
            programId: ASSOCIATED_TOKEN_PROGRAM_ID,
            keys: [
              { pubkey: attacker, isSigner: false, isWritable: true },
              { pubkey: midAta, isSigner: false, isWritable: true },
              { pubkey: userAuth, isSigner: false, isWritable: false },
              { pubkey: USDC_MINT, isSigner: false, isWritable: false },
              { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
              { pubkey: SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
            ],
            data: new Uint8Array([1]),
          },
        ],
      })).planPrivateSwap({
        epoch: 0,
        nf1,
        provider: "evil-ata-payer",
        inputMint: USDC_MINT,
        outputMint: WSOL_MINT,
        amount: 1_000_000n,
        slippageBps: 50,
      }),
    /unsafe ATA instruction/,
  );

  // Malicious cleanupInstruction MUST be rejected!
  await assert.rejects(
    () =>
      makeCustomRouter("evil-cleanup", () => ({
        cleanupInstruction: {
          programId: SYSTEM_PROGRAM_ID,
          keys: [{ pubkey: attacker, isSigner: false, isWritable: true }],
          data: new Uint8Array([2]),
        },
      })).planPrivateSwap({
        epoch: 0,
        nf1,
        provider: "evil-cleanup",
        inputMint: USDC_MINT,
        outputMint: WSOL_MINT,
        amount: 1_000_000n,
        slippageBps: 50,
      }),
    /cleanupInstruction.*disallowed program/,
  );
});

test("Third-party APIs and token metadata are untrusted: bounded bodies, bounded derivation, no guessed decimals, no look-alike labels", async () => {
  const { resolveTokenLabel, shortMintLabel } = await import("../dist/index.js");
  const escrow = base58Encode(sha256Slices(new TextEncoder().encode("audren-defi-test-escrow")));
  const fakeMint = base58Encode(sha256Slices(new TextEncoder().encode("audren-defi-test-fake-usdc")));

  // An aggregator / lending API body above the ceiling is refused instead of buffered.
  const hugeFetch = async () => new Response(JSON.stringify(Array.from({ length: 40_000 }, () => ({ pad: "x".repeat(64) }))), { status: 200 });
  await assert.rejects(
    () => new JupiterLendPrivateClient(DEFAULT_PROGRAM_ID, { fetch: hugeFetch }).fetchEarnTokens(),
    (e) => e.name === "HttpBoundsError" && e.reason === "too_large",
  );

  // Token rows: both mints must be real addresses and decimals must be stated; text is sanitised; only pinned mints are verified.
  const otherMint = (tag) => base58Encode(sha256Slices(new TextEncoder().encode(`audren-defi-test-share-${tag}`)));
  const [mintA, mintB, mintC, mintD] = ["a", "b", "c", "d"].map(otherMint);
  const rowsFetch = async () =>
    new Response(
      JSON.stringify([
        { address: JupiterLendPrivateClient.JL_USDC_SHARE_MINT, assetAddress: USDC_MINT, symbol: "anything", name: "the API chose this", decimals: 6 },
        { address: JupiterLendPrivateClient.JL_WSOL_SHARE_MINT, assetAddress: USDC_MINT, symbol: "jlWSOL", name: "wrong underlying", decimals: 9 },
        { address: JupiterLendPrivateClient.JL_WSOL_SHARE_MINT, assetAddress: WSOL_MINT, symbol: "jlWSOL", name: "wrong decimals", decimals: 0 },
        { address: JupiterLendPrivateClient.JL_WSOL_SHARE_MINT, assetAddress: WSOL_MINT, symbol: "x", name: "y", decimals: 9 },
        { address: mintA, assetAddress: USDC_MINT, symbol: "USDC\u202E", name: "x", decimals: 6 },
        { address: mintB, assetAddress: USDC_MINT, symbol: "jl-USDC", name: "x", decimals: 6 },
        { address: mintC, assetAddress: USDC_MINT, symbol: "MYVAULT", name: "Wrapped SOL", decimals: 6 },
        { address: mintD, assetAddress: USDC_MINT, symbol: "jlPYUSD", name: "Jupiter Lend PYUSD", decimals: 6 },
        { address: mintD, assetAddress: USDC_MINT, symbol: "second row for the same share mint", name: "ignored", decimals: 6 },
        { address: fakeMint, assetAddress: USDC_MINT, symbol: "noDecimals" },
        { address: fakeMint, assetAddress: USDC_MINT, symbol: "badDecimals", decimals: 99 },
        { address: "not-a-mint", assetAddress: USDC_MINT, symbol: "badMint", decimals: 6 },
      ]),
      { status: 200 },
    );
  const tokens = await new JupiterLendPrivateClient(DEFAULT_PROGRAM_ID, { fetch: rowsFetch }).fetchEarnTokens();
  const unverified = (mint) => [shortMintLabel(mint), `Unverified token ${shortMintLabel(mint)}`, 6, false];
  assert.deepEqual(
    tokens.map((t) => [t.symbol, t.name, t.decimals, t.verified]),
    [
      // A pinned share mint carries the pinned label and decimals whatever the API says, and only for
      // its real underlying asset; rows that disagree on underlying or decimals are dropped.
      ["jlUSDC", "Jupiter Lend USDC", 6, true],
      ["jlWSOL", "Jupiter Lend WSOL", 9, true],
      // Any other row may not borrow a registry label or a pinned share label; one row per share mint.
      unverified(mintA),
      unverified(mintB),
      ["MYVAULT", `Token ${shortMintLabel(mintC)}`, 6, false],
      ["jlPYUSD", "Jupiter Lend PYUSD", 6, false],
    ],
  );

  // Intermediate-account discovery refuses an account list longer than a router instruction can carry.
  const manyAccounts = Array.from({ length: 65 }, (_, i) => ({
    pubkey: base58Encode(sha256Slices(new TextEncoder().encode(`acct-${i}`))),
    isSigner: false,
    isWritable: true,
  }));
  assert.throws(
    () => discoverIntermediateEscrowAtas({ escrowPubkey: escrow, inputMint: USDC_MINT, outputMint: WSOL_MINT, accounts: manyAccounts }),
    /more than 64 accounts/,
  );
  assert.deepEqual(
    discoverIntermediateEscrowAtas({ escrowPubkey: escrow, inputMint: USDC_MINT, outputMint: WSOL_MINT, accounts: manyAccounts.slice(0, 64) }),
    [],
  );

  // A mint its creator named after a registry token is shown by address, never by that name.
  const short = shortMintLabel(fakeMint);
  // Includes letters from other scripts and combining marks that render like a registry symbol.
  for (const spoof of ["USDC", "usdc", " U S D C ", "USDC\u200B", "ＵＳＤＣ", "SOL", "Wrapped SOL", "USD\u0421", "U\u0405DC", "USDC\u0301", "\u0405OL", "\u{1F4B0}", "USDC (Official)", "Real USDC", "USDC.e", "wrapped-usdt", "ABCDEFGHIJKLMNOPQ"]) {
    assert.deepEqual(resolveTokenLabel({ mint: fakeMint, cluster: "mainnet-beta", embeddedSymbol: spoof }), {
      symbol: short,
      name: `Unverified token ${short}`,
      verified: false,
    });
  }
  // Symbol and name are judged one by one: a borrowed name is not shown, and a symbol of its own stays.
  for (const [embeddedSymbol, embeddedName] of [
    ["MYCOIN", "USD Coin"],
    ["MYCOIN", "USD Coin (Official)"],
    ["jupSOL", "Jupiter Staked SOL"],
    ["BNSOL", "Binance Staked SOL"],
  ]) {
    assert.deepEqual(resolveTokenLabel({ mint: fakeMint, cluster: "mainnet-beta", embeddedSymbol, embeddedName }), {
      symbol: embeddedSymbol,
      name: `Token ${short}`,
      verified: false,
    });
  }
  // A name of its own does not make a borrowed symbol acceptable.
  assert.deepEqual(resolveTokenLabel({ mint: fakeMint, cluster: "mainnet-beta", embeddedSymbol: "USDC", embeddedName: "My Coin" }), {
    symbol: short,
    name: `Unverified token ${short}`,
    verified: false,
  });
  assert.equal(resolveTokenLabel({ mint: fakeMint, cluster: "mainnet-beta", embeddedSymbol: "  MY   COIN " }).symbol, "MY COIN");
  assert.deepEqual(resolveTokenLabel({ mint: fakeMint, cluster: "mainnet-beta", metaplexSymbol: "MYCOIN", metaplexName: "My Coin" }), {
    symbol: "MYCOIN",
    name: "My Coin",
    verified: false,
  });
  assert.deepEqual(resolveTokenLabel({ mint: fakeMint, cluster: "mainnet-beta", embeddedSymbol: "MYCOIN", embeddedName: "My \u0421oin" }), {
    symbol: "MYCOIN",
    name: `Token ${short}`,
    verified: false,
  });
  assert.deepEqual(resolveTokenLabel({ mint: USDC_MINT, cluster: "mainnet-beta", embeddedSymbol: "FAKE" }), {
    symbol: "USDC",
    name: "USD Coin",
    verified: true,
  });
});

test("Router account flags are hashed as the program sees them: writable anywhere means writable everywhere", async () => {
  const { normalizeRouterAccountsForHash, hashRouterSpec, base58Encode, sha256Slices } = await import("../dist/index.js");
  const key = (tag) => base58Encode(sha256Slices(new TextEncoder().encode(`router-acct-${tag}`)));
  const [pool, auth, mint, other] = ["pool", "auth", "mint", "other"].map(key);
  // An aggregator lists one account four times: writable once, read-only three times.
  const listed = [
    { pubkey: auth, isSigner: true, isWritable: false },
    { pubkey: pool, isSigner: false, isWritable: false },
    { pubkey: other, isSigner: false, isWritable: false },
    { pubkey: pool, isSigner: false, isWritable: true },
    { pubkey: pool, isSigner: false, isWritable: false },
    { pubkey: mint, isSigner: false, isWritable: false },
    { pubkey: pool, isSigner: false, isWritable: false },
    { pubkey: auth, isSigner: false, isWritable: true },
  ];
  const normalized = normalizeRouterAccountsForHash(listed, { outerWritablePubkeys: new Set([mint]), demoteEscrowAuth: auth });
  assert.deepEqual(
    normalized.map((a) => [a.pubkey === pool ? "pool" : a.pubkey === auth ? "auth" : a.pubkey === mint ? "mint" : "other", a.isWritable, a.isSigner]),
    [
      ["auth", false, false],
      ["pool", true, false],
      ["other", false, false],
      ["pool", true, false],
      ["pool", true, false],
      ["mint", true, false],
      ["pool", true, false],
      ["auth", false, false],
    ],
  );
  // The hasher itself treats a repeated account as writable everywhere, so a route hashed exactly as an
  // aggregator listed it (four occurrences: w, r, r, r) gives the hash the program computes.
  const data = new Uint8Array([1, 2, 3]);
  const repeated = [0, 1, 2, 3].map((i) => ({ pubkey: pool, isSigner: false, isWritable: i === 0 }));
  const allWritable = repeated.map((a) => ({ ...a, isWritable: true }));
  const allReadonly = repeated.map((a) => ({ ...a, isWritable: false }));
  assert.deepEqual(hashRouterSpec(data, repeated).routerAccsHash, hashRouterSpec(data, allWritable).routerAccsHash);
  assert.notDeepEqual(hashRouterSpec(data, repeated).routerAccsHash, hashRouterSpec(data, allReadonly).routerAccsHash);
  // What only the caller knows (outer-writable accounts, the read-only authority) still needs the normaliser.
  const asListed = listed.map((a) => ({ ...a, isSigner: false }));
  assert.notDeepEqual(hashRouterSpec(data, normalized).routerAccsHash, hashRouterSpec(data, asListed).routerAccsHash);
  // Normalising twice changes nothing.
  // Solana never lets a transaction write its sysvars and native programs, however a route marks them.
  const rent = "SysvarRent111111111111111111111111111111111";
  const route = (isWritable) => [{ pubkey: rent, isSigner: false, isWritable }, { pubkey: mint, isSigner: false, isWritable: true }];
  assert.equal(normalizeRouterAccountsForHash(route(true), { outerWritablePubkeys: new Set([rent]) })[0].isWritable, false);
  assert.deepEqual(hashRouterSpec(data, route(true)).routerAccsHash, hashRouterSpec(data, route(false)).routerAccsHash);
  assert.deepEqual(normalizeRouterAccountsForHash(normalized, { outerWritablePubkeys: new Set([mint]), demoteEscrowAuth: auth }), normalized);
});

test("A transaction with several signers carries each signature at its signer's place, in both wire formats", async () => {
  const { buildAndSignLegacyTransaction, buildAndSignV1Transaction, generateEd25519Signer, base58Decode } = await import("../dist/index.js");
  const { createPublicKey, verify } = await import("node:crypto");
  const signedBy = (pubkey, message, signature) =>
    verify(null, message, createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), base58Decode(pubkey)]), format: "der", type: "spki" }), signature);
  const [payer, writable, readonly] = [0, 1, 2].map(() => generateEd25519Signer().signer);
  const key = (signer, isWritable) => ({ pubkey: signer.publicKey, isSigner: true, isWritable });
  const params = {
    feePayer: payer,
    recentBlockhash: DEFAULT_PROGRAM_ID,
    // The read-only signer is named first: the message orders signers itself, whatever the caller's order.
    extraSigners: [readonly, writable],
    instructions: [{ programId: SPL_TOKEN_PROGRAM_ID, keys: [key(readonly, false), key(writable, true)], data: new Uint8Array([1]) }],
  };
  const legacy = buildAndSignLegacyTransaction(params);
  const v1 = buildAndSignV1Transaction({ ...params, config: { computeUnitLimit: 10_000 } });
  for (const [tx, signaturesAt, messageAt] of [
    [legacy, 1, 1 + 3 * 64],
    [v1, v1.wireBytes.length - 3 * 64, 0],
  ]) {
    assert.deepEqual(tx.compiled.signerPubkeys, [payer.publicKey, writable.publicKey, readonly.publicKey]);
    const message = tx.wireBytes.subarray(messageAt, messageAt + tx.compiled.messageBytes.length);
    tx.compiled.signerPubkeys.forEach((pubkey, i) => {
      assert.ok(signedBy(pubkey, message, tx.wireBytes.subarray(signaturesAt + 64 * i, signaturesAt + 64 * (i + 1))), `signer ${i}`);
    });
  }
  assert.throws(() => buildAndSignLegacyTransaction({ ...params, extraSigners: [writable] }), /Missing Ed25519 signer/);
});

test("computeDefiCtx hashes a reserved account as read-only, as hashRouterSpec does", () => {
  const ctx = (routerAccs) =>
    computeDefiCtx({
      epoch: 0,
      suiteId: 1,
      flags: 0,
      targetSeq: 1,
      swapInAmount: 1n,
      relayerFee: 0n,
      minOut: 1n,
      srcVault: WSOL_MINT,
      dstVault: USDC_MINT,
      escrowSrcAta: WSOL_MINT,
      escrowDstAta: USDC_MINT,
      recBundle: new Uint8Array(DEFI_REC_LEN),
      routerProg: JUPITER_V6_PROGRAM_ID,
      routerIxData: new Uint8Array([1]),
      routerAccs,
    });
  const meta = (pubkey, isWritable) => ({ pubkey, isSigner: false, isWritable });
  assert.deepEqual(ctx([meta(SYS_PROG, true)]), ctx([meta(SYS_PROG, false)]), "no transaction can make the System Program writable");
  assert.notDeepEqual(ctx([meta(MOCK_MINT_JUP, true)]), ctx([meta(MOCK_MINT_JUP, false)]));
});

test("checkDefiSettlementTxFit reports the measured size of a transaction that does not fit", () => {
  const check = (nAccounts, nData, prependInstructions) =>
    checkDefiSettlementTxFit({
      prependInstructions,
      payer: base58Encode(sha256Slices(new TextEncoder().encode("fit-payer"))),
      nf1: NF1,
      srcMint: WSOL_MINT,
      srcTokProg: SPL_TOKEN_PROGRAM_ID,
      dstMint: USDC_MINT,
      dstTokProg: SPL_TOKEN_PROGRAM_ID,
      routerProg: JUPITER_V6_PROGRAM_ID,
      routerAccs: Array.from({ length: nAccounts }, (_, i) => ({
        pubkey: base58Encode(sha256Slices(new TextEncoder().encode(`fit-${i}`))),
        isSigner: false,
        isWritable: false,
      })),
      routerIxData: new Uint8Array(nData),
    });
  const fits = check(5, 100);
  assert.equal(fits.ok, true);
  assert.equal(fits.error, undefined);

  const big = check(5, 4_100);
  assert.equal(big.ok, false);
  assert.equal(big.uniqueAccounts, fits.uniqueAccounts);
  assert.equal(big.wireBytes, fits.wireBytes + 4_000);
  assert.match(big.error, new RegExp(`${big.wireBytes} B`));

  const crowded = check(60, 100);
  assert.equal(crowded.ok, false);
  assert.equal(crowded.uniqueAccounts, fits.uniqueAccounts + 55);
  assert.match(crowded.error, new RegExp(`${crowded.uniqueAccounts} unique accounts`));

  // Compute limit (4 bytes), priority fee (8) and heap size (4) are all part of the measured size.
  assert.equal(fits.wireBytes, 1_091);
  // The largest router payload that passes fills the transaction exactly.
  const most = 100 + (SOLANA_TX_V1_MAX_SIZE - fits.wireBytes);
  assert.deepEqual([check(5, most).ok, check(5, most).wireBytes, check(5, most + 1).ok], [true, SOLANA_TX_V1_MAX_SIZE, false]);

  // Instructions that make no transaction at all are a "no", not an exception.
  const noop = { programId: SPL_TOKEN_PROGRAM_ID, keys: [], data: new Uint8Array(0) };
  const tooMany = check(5, 100, Array.from({ length: 64 }, () => noop));
  assert.deepEqual([tooMany.ok, tooMany.wireBytes], [false, undefined]);
  assert.match(tooMany.error, /instruction count/);
});

test("The minimum output a swap enforces is never below the winning quote's, less the output fee", async () => {
  const planFor = async ({ quotes, planPatch = {}, outFeeAtomic, provider = "auto" }) => {
    const asked = [];
    const router = new AudrenSwapRouter(DEFAULT_PROGRAM_ID, { fetch: async () => new Response("", { status: 503 }) });
    router.registerAdapter({
      id: "price-mover",
      name: "Price mover",
      capabilities: { supportsPlatformFeeBps: false, supportsSwapInstructions: true, quoteRequiresUserPubkey: true, keylessPublicDefault: true, feeSide: "output", feeAccountStyle: "ata" },
      isConfigured: () => true,
      async quote(req) {
        const outAmount = quotes[Math.min(asked.length, quotes.length - 1)];
        asked.push(req.userAuthority);
        return {
          provider: "price-mover", inputMint: req.inputMint, outputMint: req.outputMint, inAmount: req.amount, outAmount,
          minOut: AudrenSwapRouter.applySlippage(outAmount, req.slippageBps), slippageBps: req.slippageBps,
          priceImpactPct: "0", routePlan: [], contextSlot: null, latencyMs: 1, rawQuote: {},
        };
      },
      async swapInstructions(req) {
        return {
          venue: "price-mover", routerProgramId: JUPITER_V6_PROGRAM_ID, inputMint: req.quote.inputMint, outputMint: req.quote.outputMint,
          amountIn: req.quote.inAmount, minOut: req.quote.minOut, quotedOutAmount: req.quote.outAmount,
          effectiveMinOut: req.quote.minOut - (req.outFeeAtomic ?? 0n), priceImpactPct: "0", routerIxData: new Uint8Array([1]),
          remainingAccounts: [{ pubkey: USDC_MINT, isSigner: false, isWritable: false }], excludedDexes: [], setupInstructions: [],
          addressLookupTableAddresses: [], intermediateEscrowAtas: [], routerIxHash: new Uint8Array(32), routerAccsHash: new Uint8Array(32),
          ...planPatch,
        };
      },
    });
    const res = await router.planPrivateSwap({ epoch: 0, nf1: NF1, provider, inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: 1_000n, slippageBps: 100, outFeeAtomic });
    return { ...res, asked };
  };

  // Won at 1,000 (minimum 990) for a throwaway address, then quoted at 990 (minimum 980) for the escrow.
  const moved = await planFor({ quotes: [1_000n, 990n] });
  assert.equal(new Set(moved.asked).size, 2);
  assert.deepEqual([moved.quote.outAmount, moved.quote.minOut, moved.plan.effectiveMinOut], [990n, 990n, 990n]);
  const better = await planFor({ quotes: [1_000n, 1_100n] });
  assert.equal(better.plan.effectiveMinOut, 1_089n);
  await assert.rejects(planFor({ quotes: [1_000n, 989n] }), /price fell below/);

  assert.equal((await planFor({ quotes: [1_000n], outFeeAtomic: 40n })).plan.effectiveMinOut, 950n);
  await assert.rejects(planFor({ quotes: [1_000n], outFeeAtomic: 990n }), /does not cover the output fee/);
  for (const effectiveMinOut of [0n, 989n, undefined]) {
    await assert.rejects(planFor({ quotes: [1_000n], planPatch: { effectiveMinOut } }), /below the quoted 990/);
  }
});

test("A route whose minimum output does not cover the output fee is refused", async () => {
  const router = new AudrenSwapRouter(DEFAULT_PROGRAM_ID);
  const user = router.deriveEscrowAuthority(0, NF1).address;
  const route = (outFeeAtomic) =>
    router.fetchJupiterSwapRoute({
      inputMint: WSOL_MINT,
      outputMint: USDC_MINT,
      amount: 1_000n,
      slippageBps: 50,
      userAuthority: user,
      outFeeAtomic,
      fetch: async (url) =>
        new Response(
          JSON.stringify(
            String(url).includes("/quote?")
              ? { outAmount: "1000", otherAmountThreshold: "995" }
              : { swapInstruction: makeMockSwapIx(JUPITER_V6_PROGRAM_ID, user) },
          ),
          { status: 200 },
        ),
    });
  assert.equal((await route(5n)).effectiveMinOut, 990n);
  await assert.rejects(route(995n), /does not cover the output fee/);
});
