import assert from "node:assert/strict";
import test from "node:test";
import {
  AGGREGATOR_ROUTER_PROGRAMS,
  AudrenSwapRouter,
  AudrenWallet,
  BEDROCK_ROUTER_PROGRAM_ID,
  BLOXROUTE_CPI_EXCLUDED_DEXES,
  BLOXROUTE_ROUTER_PROGRAM_ID,
  BLOXROUTE_SUPPORTED_DEXES,
  DEFAULT_PROGRAM_ID,
  DEFI_REC_LEN,
  DFLOW_ROUTER_PROGRAM_ID,
  IX_TAG,
  JUPITER_CPI_EXCLUDED_DEXES,
  JUPITER_V6_PROGRAM_ID,
  JupiterLendPrivateClient,
  KaminoPrivateClient,
  OKX_ROUTER_V2_PROGRAM_ID,
  SOLANA_TX_V1_MAX_SIZE,
  SPL_TOKEN_PROGRAM_ID,
  SUPPORTED_AGGREGATORS,
  TITAN_ROUTER_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  USDC_MINT,
  WSOL_MINT,
  assetVaultPda,
  associatedTokenAddress,
  base58Decode,
  base58Encode,
  base64ToBytes,
  bytesToBase64,
  cardAtaPda,
  checkDefiSettlementTxFit,
  compileV1Message,
  computeDefiCtx,
  createJupiterSwapAdapter,
  deriveAssetId,
  deriveDefiBurnerSigner,
  deriveDefiEphemeralRandom,
  discoverIntermediateEscrowAtas,
  escrowAuthPda,
  findProgramAddress,
  hashRouterSpec,
  ixCardSwap,
  ixExecViaEscrowMasp,
  ixSettleDefiEscrow,
  maspPoolPda,
  normalizeAggregatorId,
  normalizeBloxrouteExcludeDexes,
  normalizeRouterAccountsForHash,
  parseDefiTicket,
  planArbitraryEscrowCpi,
  planEphemeralSignerDefi,
  sha256Slices,
  vaultAtaPda,
  vaultAuthPda,
} from "../dist/index.js";
import { mockAsset, mockAssetVault, mockDefiTicket, mockMintData } from "./mock-ledger.mjs";

const NF1 = sha256Slices(new TextEncoder().encode("audren-defi-test-nf1"));
const SALT = sha256Slices(new TextEncoder().encode("audren-defi-test-salt"));
const ESCROW = escrowAuthPda(DEFAULT_PROGRAM_ID, 0, NF1, SALT).address;
const WSOL = mockAsset(WSOL_MINT);
const USDC = mockAsset(USDC_MINT);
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

const pubkey = (fill) => base58Encode(new Uint8Array(32).fill(fill));
const LEADER = pubkey(21);
const LURE = "Wallet locked! Enter your seed at evil.example";
const acc = (pk, isWritable = false) => ({ pubkey: pk, isSigner: false, isWritable });
const ata = (owner, mint, program = SPL_TOKEN_PROGRAM_ID) => associatedTokenAddress(owner, mint, program).address;

/**
 * Solana as `planPrivateSwap` sees it, with a vault for both tokens of a swap. `delivers` is what a route pays out: one
 * amount for all of them, or a map from adapter ids to an amount or an error. `leaves` is what it does not take of its
 * input, the same way. A transaction that uses one of the accounts in `absent` fails, and those in `programOwned` belong to
 * Audren.
 */
function fakeSolana({
  input = WSOL, output = USDC, inProgram = SPL_TOKEN_PROGRAM_ID, delivers = 10n ** 17n, attester, vaultHolds = 10n ** 17n, minDeposit = 0n, feeBps = 0, laterFeeBps = feeBps,
  inFeeBps = 0, laterInFeeBps = inFeeBps, leaves = 0n, srcAttester, srcMinDeposit = 0n, vaultAccount, outputAccount, fundingFails,
  outProgram = feeBps ? TOKEN_2022_PROGRAM_ID : SPL_TOKEN_PROGRAM_ID, epoch = 5, simulates = true, leader = LEADER, absent = [], programOwned = [], registered = [input, output],
} = {}) {
  const srcAsset = deriveAssetId(input.mint, input.decimals);
  const standIn = vaultAuthPda(DEFAULT_PROGRAM_ID, 0, srcAsset).address;
  const out = associatedTokenAddress(standIn, output.mint, outProgram).address;
  const held = associatedTokenAddress(standIn, input.mint, inProgram).address;
  const account = (owner, data, lamports = 1n) => ({ owner, data, lamports, executable: false });
  const token = (mint, amount) => {
    const data = new Uint8Array(165);
    data.set(base58Decode(mint), 0);
    data.set(base58Decode(standIn), 32);
    new DataView(data.buffer).setBigUint64(64, amount, true);
    return data;
  };
  const vaults = registered.map((token) => mockAssetVault(token.mint));
  for (const [side, min, signer] of [[input, srcMinDeposit, srcAttester], [output, minDeposit, attester]]) {
    const vault = vaults.find(([address]) => address === assetVaultPda(DEFAULT_PROGRAM_ID, 0, deriveAssetId(side.mint, side.decimals)).address);
    if (!vault) continue;
    new DataView(vault[1].data.buffer).setBigUint64(128, min, true);
    if (signer) vault[1].data.set(base58Decode(signer), 208);
  }
  const accounts = new Map([
    ...programOwned.map((key) => [key, account(DEFAULT_PROGRAM_ID, new Uint8Array(8))]),
    ...vaults,
    [vaultAtaPda(DEFAULT_PROGRAM_ID, 0, srcAsset).address, vaultAccount ?? account(inProgram, token(input.mint, vaultHolds))],
    [out, outputAccount ?? account(outProgram, token(output.mint, 7n))],
    [held, account(inProgram, token(input.mint, 3n))],
    [input.mint, account(inProgram, mockMintData({ decimals: input.decimals, feeBps: inFeeBps, laterFeeBps: laterInFeeBps }))],
    [output.mint, account(outProgram, mockMintData({ decimals: output.decimals, feeBps, laterFeeBps }))],
    [LEADER, account(SYS_PROG, new Uint8Array(0), 10n ** 9n)],
  ]);
  const sent = [];
  return {
    sent,
    async getAccountInfo(key) {
      sent.push(key);
      return accounts.get(key) ?? null;
    },
    async getMultipleAccountsRich(keys) {
      sent.push(JSON.stringify(keys));
      return keys.map((k) => accounts.get(k) ?? null);
    },
    async call(method, params) {
      sent.push(JSON.stringify(params));
      if (method === "getSlotLeader") return leader;
      if (method === "getEpochInfo") return { epoch };
      assert.equal(method, "simulateTransaction");
      if (!simulates) throw new Error("HTTP 403: method not allowed");
      assert.deepEqual([params[1].sigVerify, params[1].replaceRecentBlockhash, params[1].accounts.addresses], [false, true, [out, held]]);
      const wire = Buffer.from(base64ToBytes(params[0]));
      sent.push(wire.toString("latin1"));
      if (absent.some((key) => wire.includes(Buffer.from(base58Decode(key))))) return { value: { err: { InstructionError: [1, { Custom: 3012 }] }, accounts: null } };
      if (fundingFails) return { value: { err: fundingFails, accounts: null } };
      const id = [...Object.keys(delivers), ...Object.keys(leaves)].find((name) => wire.includes(Buffer.from(name)));
      const result = typeof delivers === "bigint" ? delivers : id === undefined ? 0n : delivers[id];
      if (result instanceof Error) throw result;
      if (typeof result !== "bigint") return { value: { err: result, accounts: null } };
      const rest = typeof leaves === "bigint" ? leaves : leaves[id] === undefined ? 0n : leaves[id];
      const after = (owner, data) => ({ owner, lamports: 1, executable: false, data: [bytesToBase64(data), "base64"] });
      return { value: { err: null, accounts: [after(outProgram, token(output.mint, 7n + result)), rest === null ? null : after(inProgram, token(input.mint, 3n + rest))] } };
    },
  };
}

const SWAP = { epoch: 0, nf1: NF1, escrowSalt: SALT, inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: 1_000n, slippageBps: 100, rpc: fakeSolana() };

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
                priceImpactPercent: "-0.03", // the name in OKX's v6 documentation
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

  const configured = {
    fetch: mockFetch,
    jupiter: {},
    bloxroute: { authHeader: "test-blox-token" },
    titan: { apiKey: "test-titan-key" },
    dflow: { apiKey: "test-dflow-key" },
    okx: { apiKey: "k", secretKey: "s", passphrase: "p" },
    bedrock: { apiUrl: "https://api.bedrock.test", apiKey: "test-bedrock-key" },
  };
  const router = new AudrenSwapRouter(DEFAULT_PROGRAM_ID, configured);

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
      escrowSalt: SALT,
      rpc: fakeSolana(),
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
  assert.equal(Number(impacts.get("okx")), 0.03, "OKX states a loss as negative");
  // Titan's and Bedrock's answers above state none.
  assert.deepEqual([impacts.get("titan"), impacts.get("bedrock")], ["unknown", "unknown"]);

  // An impact that is missing or no number is "unknown" for every provider, and never the "0" that reads as none.
  const impactsWith = async (value, okxName = "priceImpactPercent") => {
    const out = {};
    const fetch = async (input, init) => {
      const text = (await (await mockFetch(input, init)).text()).replace('"priceImpactPercent"', `"${okxName}"`);
      return new Response(JSON.stringify(JSON.parse(text, (key, v) => (/^priceImpact/.test(key) ? value : v))));
    };
    const patched = new AudrenSwapRouter(DEFAULT_PROGRAM_ID, { ...configured, fetch });
    for (const provider of ["jupiter", "bloxroute", "dflow", "okx"]) {
      const { quote, plan } = await patched.planPrivateSwap({ ...SWAP, provider, amount: 100_000_000n });
      assert.equal(plan.priceImpactPct, quote.priceImpactPct);
      out[provider] = quote.priceImpactPct;
    }
    return out;
  };
  for (const none of [undefined, null, "", " ", "n/a", {}, []]) {
    assert.deepEqual(await impactsWith(none), { jupiter: "unknown", bloxroute: "unknown", dflow: "unknown", okx: "unknown" }, JSON.stringify(none));
  }
  assert.equal((await impactsWith("0.04", "priceImpactPercentage")).okx, "-0.04", "OKX's other name for it");
  assert.deepEqual(await impactsWith("0"), { jupiter: "0", bloxroute: "0", dflow: "0", okx: "0" });
  assert.deepEqual(await impactsWith("-0.12"), { jupiter: "-12", bloxroute: "-0.12", dflow: "-12", okx: "0.12" });
  assert.equal((await impactsWith({ percent: 0.5, infinity: "INF_NOT" })).bloxroute, "0.5");
  assert.equal((await impactsWith({ percent: 0, infinity: "INF_POSITIVE" })).bloxroute, "unknown");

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
    escrowSalt: SALT,
    rpc: fakeSolana(),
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
  const raceRequests = seenRequests.slice(beforeRace);
  assert.ok(new Set(raceRequests.map((r) => new URL(r.url).host)).size >= 6);

  // A card's swap is quoted and built in two calls, which are the other way to the same requests.
  const escrow = raced.escrowAuthority.address;
  const card = pubkey(71);
  const dstAta = ata(pubkey(72), USDC_MINT);
  const pair = { inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: 100_000_000n, slippageBps: 100, userAuthority: card };
  for (const quote of (await router.quote({ ...pair, provider: "auto" })).rankedQuotes) {
    const { remainingAccounts } = await router.planCardSwap({ quote, card, dstAta });
    assert.deepEqual(remainingAccounts.map((a) => a.pubkey), [card, cardAtaPda(DEFAULT_PROGRAM_ID, card).address, dstAta], quote.provider);
  }

  // No aggregator, the winner included, was ever told the address the swap settles from or one of its accounts.
  const ownAccounts = [escrow, ata(escrow, WSOL_MINT), ata(escrow, USDC_MINT)];
  assert.deepEqual(seenRequests.filter((r) => [...ownAccounts, card, dstAta].some((a) => r.text.includes(a))), []);
  assert.deepEqual(raced.escrowAddressSharedWith, []);
  // Each request pair used an address of its own.
  const users = seenRequests.map((r) => /(?:userPublicKey|payer|userWalletAddress)["=:]+([1-9A-HJ-NP-Za-km-z]{32,44})/.exec(r.text)?.[1]).filter(Boolean);
  assert.equal(new Set(users).size, users.length);
  // The route handed back pays into the escrow's own token accounts.
  for (const a of ownAccounts) assert.ok(raced.plan.remainingAccounts.some((x) => x.pubkey === a));
});

test("AudrenSwapRouter: bloXroute 25-venue registry, strict exclusions, onlyDirectRoutes, u64 precision & custom adapter validation", async () => {
  // 25 live venues including Deriverse, ZeroFi, Hadron
  assert.equal(BLOXROUTE_SUPPORTED_DEXES.length, 25);
  assert.ok(BLOXROUTE_SUPPORTED_DEXES.includes("Deriverse"));
  assert.ok(BLOXROUTE_SUPPORTED_DEXES.includes("ZeroFi"));
  assert.ok(BLOXROUTE_SUPPORTED_DEXES.includes("Hadron"));

  // Both fail for a Card or escrow address as user, seen on Mainnet
  for (const list of [JUPITER_CPI_EXCLUDED_DEXES, BLOXROUTE_CPI_EXCLUDED_DEXES]) {
    assert.ok(list.includes("Manifest") && list.includes("Kipseli"));
  }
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
  const JUP = mockAsset(MOCK_MINT_JUP);
  const intermediateWsolAta = ata(ESCROW, WSOL_MINT);

  const bloxFetch = async (url) => {
    const u = new URL(String(url));
    // Verify ZeroFi was actually sent to bloXroute when caller excluded it
    if (u.searchParams.get("excludeDexes")?.includes("ZeroFi")) {
      return new Response(
        `{"inputMint":"${USDC_MINT}","inputAmount":${bigAmt.toString()},"outputMint":"${MOCK_MINT_JUP}","outputAmount":${bigOut.toString()},"outputAmountMin":${(bigOut - 10n).toString()},"routeSteps":[{"platform":"OrcaWhirlpool","inputMint":"${USDC_MINT}","outputMint":"${MOCK_MINT_JUP}"}],"setupInstructions":[],"swapInstruction":{"programId":"${BLOXROUTE_ROUTER_PROGRAM_ID}","accounts":[{"pubkey":"${ESCROW}","isSigner":true,"isWritable":false},{"pubkey":"${intermediateWsolAta}","isSigner":false,"isWritable":true},{"pubkey":"${WSOL_MINT}","isSigner":false,"isWritable":false}],"data":"${MOCK_IX_DATA}"}}`,
        { status: 200 },
      );
    }
    // Multi-hop response for onlyDirectRoutes test
    return new Response(
      `{"inputMint":"${USDC_MINT}","inputAmount":1000000,"outputMint":"${MOCK_MINT_JUP}","outputAmount":2000000,"outputAmountMin":1980000,"routeSteps":[{"platform":"RaydiumCLMM","inputMint":"${USDC_MINT}","outputMint":"${WSOL_MINT}"},{"platform":"OrcaWhirlpool","inputMint":"${WSOL_MINT}","outputMint":"${MOCK_MINT_JUP}"}],"setupInstructions":[],"swapInstruction":{"programId":"${BLOXROUTE_ROUTER_PROGRAM_ID}","accounts":[{"pubkey":"${ESCROW}","isSigner":true,"isWritable":false}],"data":"${MOCK_IX_DATA}"}}`,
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
    escrowSalt: SALT,
    rpc: fakeSolana({ input: USDC, output: JUP }),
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
        escrowSalt: SALT,
        rpc: fakeSolana({ input: USDC, output: JUP }),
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
        escrowSalt: SALT,
        rpc: fakeSolana({ input: USDC, output: JUP }),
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
    escrowPubkey: ESCROW,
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
        escrowSalt: SALT,
        assets: [WSOL, USDC],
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
        escrowSalt: SALT,
        assets: [WSOL, USDC],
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
    escrowSalt: SALT,
    rpc: fakeSolana(),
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
  const esc = ESCROW;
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
    escrowSalt: SALT,
    srcAsset: WSOL,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    dstAsset: USDC,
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
    escrowSalt: SALT,
    srcAsset: WSOL,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    dstAsset: USDC,
    dstTokProg: SPL_TOKEN_PROGRAM_ID,
    routerProg: JUPITER_V6_PROGRAM_ID,
    routerAccs: [{ pubkey: esc, isSigner: false, isWritable: false }, ...makeUniqueAccs(47)],
    routerIxData: new Uint8Array(60),
  });
  assert.equal(fit48Rollover.ok, false, "48 unique router accounts + page rollover must exceed 64 V1 accounts");

  const fitBigData = checkDefiSettlementTxFit({
    payer,
    nf1: NF1,
    escrowSalt: SALT,
    srcAsset: WSOL,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    dstAsset: USDC,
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
    escrowSalt: SALT,
    rpc: fakeSolana(),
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

  // Independent Jupiter quoteUrl & swapInstructionsUrl overrides preserved verbatim!
  const customUrls = [];
  const urlRouter = new AudrenSwapRouter(DEFAULT_PROGRAM_ID, {
    defaultProvider: "jupiter",
    jupiter: { quoteUrl: "https://quotes.example/custom/quote", swapInstructionsUrl: "https://ix.example/compose" },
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
  await urlRouter.planPrivateSwap({ ...SWAP, amount: 100_000_000n });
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
      return new Response(
        JSON.stringify({ swapInstruction: makeMockSwapIx(unapprovedProg, ESCROW) }),
        { status: 200 },
      );
    },
  });
  await assert.rejects(
    () =>
      r1.planPrivateSwap({
        epoch: 0,
        nf1: NF1,
        escrowSalt: SALT,
        rpc: fakeSolana(),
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
        escrowSalt: SALT,
        rpc: fakeSolana(),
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
    liquidity: { mint: t22LiquidityMint, decimals: 6 },
    reserveLiquiditySupply: base58Encode(sha256Slices(new TextEncoder().encode("klend-t22-supply"))),
    collateral: { mint: base58Encode(sha256Slices(new TextEncoder().encode("klend-ctoken-mint"))), decimals: 6 },
    liquidityTokenProgram: TOKEN_2022_PROGRAM_ID,
    collateralTokenProgram: SPL_TOKEN_PROGRAM_ID,
  };

  // Verify BOTH supply & redeem with Token-2022 liquidity mint match compiled ixSettleDefiEscrow writability!
  const payer = base58Encode(sha256Slices(new TextEncoder().encode("klend-relayer-payer")));
  for (const [label, plan, { mint: srcMint }, srcTok, { mint: dstMint }, dstTok] of [
    [
      "supply",
      kamino.buildDirectEscrowSupply({ epoch: 0, nf1: NF1, escrowSalt: SALT, reserveAccounts, liquidityAmount: 50_000_000n }),
      reserveAccounts.liquidity,
      TOKEN_2022_PROGRAM_ID,
      reserveAccounts.collateral,
      SPL_TOKEN_PROGRAM_ID,
    ],
    [
      "redeem",
      kamino.buildDirectEscrowRedeem({ epoch: 0, nf1: NF1, escrowSalt: SALT, reserveAccounts, collateralAmount: 48_000_000n }),
      reserveAccounts.collateral,
      SPL_TOKEN_PROGRAM_ID,
      reserveAccounts.liquidity,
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
      escrowSalt: SALT,
      srcAssetId: deriveAssetId(srcMint, 6),
      srcMint,
      srcTokProg: srcTok,
      escrowSrcAta: escSrcAta,
      escrowDstAta: escDstAta,
      dstAssetId: deriveAssetId(dstMint, 6),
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

  // The plan without instructions names the same escrow.
  const supply = kamino.planPrivateLendingSupply({
    epoch: 0, nf1: NF1, escrowSalt: SALT, reserveAddress: reserveAccounts.reserve, liquidityMint: t22LiquidityMint, collateralMint: reserveAccounts.collateral.mint, amount: 1n, minCollateralOut: 1n,
  });
  assert.equal(supply.authority, ESCROW);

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
    [
      "the signer's own account for another mint, at the signer's cost",
      {
        programId: ATA_PROG,
        accounts: [
          { pubkey: burner, isSigner: true, isWritable: true },
          { pubkey: associatedTokenAddress(burner, WSOL_MINT, SPL_TOKEN_PROGRAM_ID).address, isSigner: false, isWritable: true },
          { pubkey: burner, isSigner: false, isWritable: false },
          { pubkey: WSOL_MINT, isSigner: false, isWritable: false },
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
    escrowSalt: SALT,
    srcAsset: USDC,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    dstAsset: WSOL,
    dstTokProg: SPL_TOKEN_PROGRAM_ID,
    routerProg: jupRouter,
    routerAccs: [{ pubkey: USDC_MINT, isSigner: false, isWritable: false }],
    routerIxData: new Uint8Array([1, 2, 3]),
  });
  const prependedFit = checkDefiSettlementTxFit({
    payer: burner,
    nf1,
    escrowSalt: SALT,
    srcAsset: USDC,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    dstAsset: WSOL,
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
        const routerIxData = new Uint8Array([1]);
        const remainingAccounts = [{ pubkey: req.userAuthority, isSigner: false, isWritable: false }];
        return {
          venue: id,
          quote: req.quote,
          effectiveMinOut: req.quote.minOut,
          routerProgramId: jupRouter,
          routerIxData,
          remainingAccounts,
          setupInstructions: [],
          intermediateEscrowAtas: [],
          addressLookupTableAddresses: [],
          ...hashRouterSpec(routerIxData, remainingAccounts),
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
        escrowSalt: SALT,
        rpc: fakeSolana({ input: USDC, output: WSOL }),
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
        escrowSalt: SALT,
        rpc: fakeSolana({ input: USDC, output: WSOL }),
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
        escrowSalt: SALT,
        rpc: fakeSolana({ input: USDC, output: WSOL }),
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
      escrowSalt: SALT,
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
      escrowSalt: SALT,
      srcAsset: WSOL,
      srcTokProg: SPL_TOKEN_PROGRAM_ID,
      dstAsset: USDC,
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
        const routerIxData = new Uint8Array([1]);
        const remainingAccounts = [{ pubkey: req.userAuthority, isSigner: false, isWritable: false }];
        return {
          venue: "price-mover", routerProgramId: JUPITER_V6_PROGRAM_ID, inputMint: req.quote.inputMint, outputMint: req.quote.outputMint,
          amountIn: req.quote.inAmount, minOut: req.quote.minOut, quotedOutAmount: req.quote.outAmount,
          effectiveMinOut: req.quote.minOut - (req.outFeeAtomic ?? 0n), priceImpactPct: "0", routerIxData, remainingAccounts,
          excludedDexes: [], setupInstructions: [], addressLookupTableAddresses: [], intermediateEscrowAtas: [], ...hashRouterSpec(routerIxData, remainingAccounts),
          ...planPatch,
        };
      },
    });
    const res = await router.planPrivateSwap({ ...SWAP, provider, outFeeAtomic });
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

/** A router with one built-in aggregator whose build step answers with `route(user)`. */
const jupiterAnswering = (route, config = {}) =>
  new AudrenSwapRouter(DEFAULT_PROGRAM_ID, {
    ...config,
    defaultProvider: "jupiter",
    fetch: async (url, init) =>
      Response.json(String(url).includes("/quote?") ? { outAmount: "1000", otherAmountThreshold: "990" } : route(JSON.parse(init.body).userPublicKey)),
  });

test("A route whose minimum output does not cover the output fee is refused", async () => {
  const route = (outFeeAtomic) =>
    jupiterAnswering((user) => ({ swapInstruction: makeMockSwapIx(JUPITER_V6_PROGRAM_ID, user) })).planPrivateSwap({ ...SWAP, outFeeAtomic });
  assert.equal((await route(5n)).plan.effectiveMinOut, 985n);
  await assert.rejects(route(990n), /does not cover the output fee/);
});






test("A route built for the throwaway address is moved to the escrow whole, or refused", async () => {
  const bonk = "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263";
  const pump = "pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA";
  const listed = (pk, isWritable = true) => ({ pubkey: pk, isSigner: false, isWritable });
  const moved = await jupiterAnswering((user) => ({
    swapInstruction: makeMockSwapIx(JUPITER_V6_PROGRAM_ID, user, [listed(associatedTokenAddress(user, bonk, TOKEN_2022_PROGRAM_ID).address), listed(bonk, false)]),
  })).planPrivateSwap(SWAP);
  const escrow = moved.escrowAuthority.address;
  const middle = associatedTokenAddress(escrow, bonk, TOKEN_2022_PROGRAM_ID).address;
  assert.deepEqual(moved.plan.remainingAccounts.map((a) => a.pubkey), [
    escrow,
    associatedTokenAddress(escrow, WSOL_MINT, SPL_TOKEN_PROGRAM_ID).address,
    associatedTokenAddress(escrow, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address,
    middle,
    bonk,
  ]);
  assert.deepEqual(moved.plan.intermediateEscrowAtas.map((x) => x.ata), [middle]);
  assert.deepEqual(moved.plan.routerAccsHash, hashRouterSpec(moved.plan.routerIxData, moved.plan.remainingAccounts).routerAccsHash);

  // Pump derives an account per user, which holds token accounts of its own.
  const volumeOf = (user) => findProgramAddress([new TextEncoder().encode("user_volume_accumulator"), base58Decode(user)], pump).address;
  const volumeAta = (user) => associatedTokenAddress(volumeOf(user), WSOL_MINT, SPL_TOKEN_PROGRAM_ID).address;
  const pumped = await jupiterAnswering((user) => ({
    swapInstruction: makeMockSwapIx(JUPITER_V6_PROGRAM_ID, user, [listed(pump, false), listed(volumeOf(user)), listed(volumeAta(user))]),
  })).planPrivateSwap(SWAP);
  assert.deepEqual(pumped.plan.remainingAccounts.slice(3).map((a) => a.pubkey), [pump, volumeOf(escrow), volumeAta(escrow)]);

  const withData = (keyOf) => (user) => ({
    swapInstruction: { ...makeMockSwapIx(JUPITER_V6_PROGRAM_ID, user), data: bytesToBase64(new Uint8Array([1, 2, ...base58Decode(keyOf(user)), 3])) },
  });
  for (const tied of [
    withData((user) => user),
    withData((user) => associatedTokenAddress(user, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address),
  ]) {
    await assert.rejects(jupiterAnswering(tied).planPrivateSwap(SWAP), /only works for the temporary address.*Nothing was sent.*another aggregator/);
  }
  // A route for some third account cannot spend the escrow's input.
  await assert.rejects(
    jupiterAnswering(() => ({ swapInstruction: { ...makeMockSwapIx(JUPITER_V6_PROGRAM_ID, pubkey(8)), accounts: [listed(pubkey(8))] } })).planPrivateSwap(SWAP),
    /does not name the account that holds the swap's input/,
  );
});

test("Text an aggregator puts in place of an address, a code or a name never reaches a message", async () => {
  const swapIx = (user, patch = {}) => ({ ...makeMockSwapIx(JUPITER_V6_PROGRAM_ID, user), ...patch });
  const meta = (pk, isSigner = false) => ({ pubkey: pk, isSigner, isWritable: false });
  const routes = [
    (user) => ({ swapInstruction: swapIx(user, { programId: LURE }) }),
    (user) => ({ swapInstruction: swapIx(user, { accounts: [meta(user, true), meta(LURE, true)] }) }),
    (user) => ({ swapInstruction: swapIx(user), setupInstructions: [{ programId: LURE, accounts: [], data: "" }] }),
    (user) => ({ swapInstruction: swapIx(user), setupInstructions: [{ programId: SPL_TOKEN_PROGRAM_ID, accounts: [meta(LURE, true)], data: "" }] }),
    (user) => ({ swapInstruction: swapIx(user), cleanupInstruction: { programId: LURE, accounts: [], data: "" } }),
  ];
  for (const route of routes) {
    await assert.rejects(
      jupiterAnswering(route).planPrivateSwap(SWAP),
      (err) => /^No aggregator produced.*(missing valid swapInstruction|malformed instruction list)/.test(err.message) && !err.message.includes("evil"),
    );
  }

  // Each quote step on its own: the whole answer is chosen by the aggregator.
  const quoteFrom = (provider, body, status = 200) =>
    new AudrenSwapRouter(DEFAULT_PROGRAM_ID, {
      fetch: async () => new Response(typeof body === "string" ? body : JSON.stringify(body), { status }),
      titan: { apiKey: "k" },
      dflow: { apiKey: "k" },
      okx: { apiKey: "k", secretKey: "s", passphrase: "p" },
      bloxroute: { authHeader: "k" },
      bedrock: { apiUrl: "https://api.bedrock.test" },
    }).quote({ ...SWAP, provider, userAuthority: pubkey(4) });
  const answers = [
    ["jupiter", { outAmount: "1000", otherAmountThreshold: LURE }],
    ["okx", { code: LURE }],
    ["okx", { code: { toString: LURE } }],
    ["titan", { inputMint: WSOL_MINT, outputMint: USDC_MINT, quotes: { [LURE]: { inAmount: "1000", outAmount: "1000", instructions: [] } } }],
    ["titan", { inputMint: WSOL_MINT, outputMint: USDC_MINT, quotes: { [LURE]: { inAmount: "1", outAmount: "1000", instructions: [] } } }],
    ...["jupiter", "bloxroute", "titan", "dflow", "okx", "bedrock"].map((provider) => [provider, LURE]),
  ];
  for (const [provider, body] of answers) {
    await assert.rejects(quoteFrom(provider, body), (err) => {
      assert.match(err.message, /^All swap aggregators failed to quote/);
      assert.ok(!err.message.includes("evil"), err.message);
      return true;
    });
  }

  // Names and numbers of a route that is shown to the user.
  const long = `${"x".repeat(80)}\u202e`;
  const { winner } = await quoteFrom("jupiter", {
    outAmount: "1000",
    otherAmountThreshold: "990",
    routePlan: [{ swapInfo: { label: long, ammKey: LURE, inputMint: LURE, outputMint: USDC_MINT, inAmount: LURE, outAmount: "7" }, percent: LURE }],
  });
  const [leg] = winner.routePlan;
  assert.ok(leg.swapInfo.label.length <= 65 && !leg.swapInfo.label.includes("\u202e"));
  assert.deepEqual(
    [leg.swapInfo.ammKey, leg.swapInfo.inputMint, leg.swapInfo.outputMint, leg.swapInfo.inAmount, leg.swapInfo.outAmount, leg.percent],
    [undefined, "(not a valid address)", USDC_MINT, "1000", "7", undefined],
  );
});

/** A custom adapter that claims `out` and routes through `program`; it records the requests it gets. */
const claiming = (id, out, { program = JUPITER_V6_PROGRAM_ID, capabilities = { keepsUserAuthorityPrivate: true }, seen = [], error } = {}) => ({
  id,
  name: id,
  seen,
  capabilities: { supportsPlatformFeeBps: false, supportsSwapInstructions: true, quoteRequiresUserPubkey: false, keylessPublicDefault: true, feeSide: "output", feeAccountStyle: "ata", ...capabilities },
  isConfigured: () => true,
  async quote(req) {
    seen.push(req);
    if (error) throw new Error(error);
    return {
      provider: id, inputMint: req.inputMint, outputMint: req.outputMint, inAmount: req.amount, outAmount: out,
      minOut: AudrenSwapRouter.applySlippage(out, req.slippageBps), slippageBps: req.slippageBps,
      priceImpactPct: "0", routePlan: [], contextSlot: null, latencyMs: 1, rawQuote: {},
    };
  },
  async swapInstructions(req) {
    seen.push(req);
    const routerIxData = new TextEncoder().encode(id);
    const ata = (mint) => ({ pubkey: associatedTokenAddress(req.userAuthority, mint, SPL_TOKEN_PROGRAM_ID).address, isSigner: false, isWritable: true });
    const remainingAccounts = [{ pubkey: req.userAuthority, isSigner: false, isWritable: false }, ata(WSOL_MINT), ata(USDC_MINT)];
    return {
      venue: id, routerProgramId: program, inputMint: WSOL_MINT, outputMint: USDC_MINT, amountIn: req.quote.inAmount,
      minOut: req.quote.minOut, quotedOutAmount: out, effectiveMinOut: req.quote.minOut - (req.outFeeAtomic ?? 0n), priceImpactPct: "0",
      routerIxData, remainingAccounts, excludedDexes: [], setupInstructions: [], addressLookupTableAddresses: [], intermediateEscrowAtas: [],
      ...hashRouterSpec(routerIxData, remainingAccounts),
    };
  },
});

const routerWith = (adapters, config = {}) =>
  new AudrenSwapRouter(DEFAULT_PROGRAM_ID, { fetch: async () => new Response("", { status: 503 }), customAdapters: adapters, ...config });

test("A configured list of router programs binds every adapter, and an empty one admits none", async () => {
  const mine = pubkey(11);
  const other = pubkey(12);
  const plan = (config, request = {}, program = other) => routerWith([claiming("mine", 1_000n, { program })], config).planPrivateSwap({ ...SWAP, provider: "mine", ...request });

  // The developer's own adapter needs no list, and keeps working without one.
  assert.equal((await plan({})).plan.routerProgramId, other);
  assert.equal((await plan({ allowedRouterPrograms: [mine] }, {}, mine)).plan.routerProgramId, mine);
  for (const [config, request] of [
    [{ allowedRouterPrograms: [mine] }],
    [{ allowedRouterPrograms: [] }],
    [{ allowedRouterPrograms: [mine], allowUnverifiedRouter: true }],
    [{ allowedRouterPrograms: [mine] }, { allowUnverifiedRouter: true }],
    [{}, { allowedRouterPrograms: [mine] }],
    [{ allowUnverifiedRouter: false }],
    [{}, { allowUnverifiedRouter: false }],
  ]) {
    await assert.rejects(plan(config, request), /unapproved router program/, JSON.stringify([config, request]));
  }
  assert.equal((await plan({ allowedRouterPrograms: [mine] }, { allowedRouterPrograms: [other] })).plan.routerProgramId, other);

  // A card's swap follows the same configuration.
  const cardRoute = async (config) => {
    const router = jupiterAnswering((user) => ({ swapInstruction: makeMockSwapIx(JUPITER_V6_PROGRAM_ID, user) }), config);
    const { winner: quote } = await router.quote({ ...SWAP, userAuthority: pubkey(4) });
    return router.planCardSwap({ quote, card: pubkey(4), dstAta: ata(pubkey(5), USDC_MINT) });
  };
  assert.equal((await cardRoute({})).routerProgramId, JUPITER_V6_PROGRAM_ID);
  await assert.rejects(cardRoute({ allowedRouterPrograms: [mine] }), /unapproved router program/);
});

test("Only an adapter that cannot keep the escrow address private gets it, and the caller learns which one", async () => {
  const plain = claiming("plain", 1_100n, { capabilities: {} });
  const careful = claiming("careful", 1_000n);
  const res = await routerWith([plain, careful]).planPrivateSwap(SWAP);
  const escrow = res.escrowAuthority.address;
  assert.deepEqual([res.quote.provider, res.escrowAddressSharedWith], ["plain", ["plain"]]);
  // The race itself told neither of them, and no request names the note.
  assert.notEqual(plain.seen[0].userAuthority, escrow);
  assert.notEqual(careful.seen[0].userAuthority, escrow);
  for (const req of [...plain.seen, ...careful.seen]) for (const own of ["nf1", "escrowSalt", "epoch", "rpc"]) assert.ok(!(own in req), own);

  // One that was told and then failed is named too. The salt makes the address worthless: the next plan has another one.
  const broken = { ...claiming("broken", 1_200n, { capabilities: {} }), swapInstructions: async () => { throw new Error("down"); } };
  assert.deepEqual((await routerWith([broken, careful]).planPrivateSwap(SWAP)).escrowAddressSharedWith, ["broken"]);
  await assert.rejects(routerWith([broken]).planPrivateSwap(SWAP), /\(broken: down\)\. Nothing was sent and your funds have not moved$/);
});

test("A quote that two agreeing aggregators contradict is ranked last", async () => {
  const ranked = async (...outs) => {
    const { rankedQuotes, candidates } = await routerWith(outs.map((out, i) => claiming(`a${i}`, out))).quote({ ...SWAP, provider: "auto", userAuthority: pubkey(4) });
    return { order: rankedQuotes.map((q) => q.outAmount), warned: candidates.filter((c) => c.warning).map((c) => c.provider) };
  };
  assert.deepEqual(await ranked(5_000n, 1_000n, 995n), { order: [1_000n, 995n, 5_000n], warned: ["a0"] });
  // A better price within the slippage, two that disagree, and too few to compare: the best claim stays first.
  assert.deepEqual(await ranked(1_005n, 1_000n, 995n), { order: [1_005n, 1_000n, 995n], warned: [] });
  assert.deepEqual(await ranked(5_000n, 1_000n, 500n), { order: [5_000n, 1_000n, 500n], warned: [] });
  assert.deepEqual(await ranked(5_000n, 1_000n), { order: [5_000n, 1_000n], warned: [] });
  assert.deepEqual(await ranked(1_000n), { order: [1_000n], warned: [] });
});



test("A race is won by the output a route demonstrates, not by the one it claims", async () => {
  const race = (claims, chain) => {
    const adapters = Object.entries(claims).map(([id, out]) => claiming(id, out));
    return routerWith(adapters).planPrivateSwap({ ...SWAP, rpc: chain });
  };

  // One liar and one honest aggregator: nothing but the test run can tell them apart.
  const chain = fakeSolana({ delivers: { liar: 900n, honest: 998n } });
  const won = await race({ liar: 5_000n, honest: 1_000n }, chain);
  assert.deepEqual([won.quote.provider, won.testedOutAmount], ["honest", 998n]);
  assert.match(won.candidates.find((c) => c.provider === "liar").error, /delivers 900 in a test run, less than the 4950/);
  // The RPC learned neither the escrow address nor its token accounts.
  const escrow = won.escrowAuthority.address;
  for (const own of [escrow, associatedTokenAddress(escrow, WSOL_MINT, SPL_TOKEN_PROGRAM_ID).address, associatedTokenAddress(escrow, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address]) {
    const raw = Buffer.from(base58Decode(own)).toString("latin1");
    assert.ok(!chain.sent.some((text) => text.includes(own) || text.includes(raw)));
  }

  // A claim that holds only at its own minimum loses to a route that delivers more.
  const closer = await race({ optimist: 1_010n, steady: 1_005n }, fakeSolana({ delivers: { optimist: 1_000n, steady: 1_005n } }));
  assert.deepEqual([closer.quote.provider, closer.testedOutAmount], ["steady", 1_005n]);

  // A route that fails, one that breaks the test itself, and one that empties the output account are all dropped.
  for (const bad of [{ InstructionError: [1, { Custom: 6001 }] }, "TooManyAccountLocks", new Error("bad request"), undefined, 0n]) {
    const res = await race({ liar: 5_000n, honest: 1_000n }, fakeSolana({ delivers: { liar: bad, honest: 1_000n } }));
    assert.equal(res.quote.provider, "honest", String(bad));
  }
  // The only aggregator is used when it is honest, and refused before anything is locked when it is not.
  assert.equal((await race({ honest: 1_000n }, fakeSolana({ delivers: { honest: 1_000n } }))).testedOutAmount, 1_000n);
  await assert.rejects(race({ liar: 5_000n }, fakeSolana({ delivers: { liar: 1_000n } })), /test run.*Nothing was sent and your funds have not moved/);
  // The vault's own minimum deposit is part of what a settlement demands.
  await assert.rejects(race({ honest: 1_000n }, fakeSolana({ delivers: { honest: 1_000n }, minDeposit: 1_001n })), /less than the 1001/);
});

test("An output token that takes a transfer fee is planned and tested net of that fee", async () => {
  // Claims 10,000 at 1% slippage: at least 9,900 reach the escrow, and 5% of that (495) stays behind on the way into the vault.
  const plan = (delivered, request = {}) =>
    routerWith([claiming("honest", 10_000n)]).planPrivateSwap({
      ...SWAP, rpc: fakeSolana({ delivers: { honest: delivered }, feeBps: 500 }), ...request,
    });
  assert.deepEqual([(await plan(10_000n)).plan.effectiveMinOut, (await plan(9_900n)).testedOutAmount], [9_405n, 9_900n]);
  await assert.rejects(plan(9_899n), /delivers 9899 in a test run, less than the 9900/);
  // A caller that says it takes nothing off demands the full minimum in the vault, which this route cannot credit.
  await assert.rejects(plan(10_000n, { outFeeAtomic: 0n }), /delivers 10000 in a test run, less than the 10422/);
});

test("An input token that takes a transfer fee is quoted, routed and tested for what reaches the escrow", async () => {
  const asked = claiming("honest", 10_000n);
  const chain = (more) => fakeSolana({ inProgram: TOKEN_2022_PROGRAM_ID, inFeeBps: 100, delivers: { honest: 10_000n }, ...more });
  const plan = (rpc, request = {}) => routerWith([asked]).planPrivateSwap({ ...SWAP, amount: 1_000n, rpc, ...request });
  const rpc = chain();
  const { quote, terms, accounts, execute, plan: route } = await plan(rpc);
  // 1% of 1,000 stays behind: the vault pays 1,000 and the route may take 990.
  assert.deepEqual([asked.seen.flatMap((req) => req.amount ?? []), quote.inAmount, terms.swapInAmount], [[990n], 990n, 1_000n]);

  // The test run moves the input out of the vault as the program does, so the token takes its fee there too.
  const srcAsset = deriveAssetId(WSOL_MINT, 9);
  const standIn = vaultAuthPda(DEFAULT_PROGRAM_ID, 0, srcAsset).address;
  const transferChecked = Buffer.from([12, 0xe8, 3, 0, 0, 0, 0, 0, 0, 9]).toString("latin1");
  const ran = rpc.sent.filter((text) => text.includes(transferChecked));
  assert.equal(ran.length, 1);
  for (const key of [vaultAtaPda(DEFAULT_PROGRAM_ID, 0, srcAsset).address, ata(standIn, WSOL_MINT, TOKEN_2022_PROGRAM_ID), ata(standIn, USDC_MINT)]) {
    assert.ok(ran[0].includes(Buffer.from(base58Decode(key)).toString("latin1")), key);
  }

  // What the plan says is what the ticket, its context and the settlement take.
  assert.deepEqual(accounts, [
    { ata: ata(ESCROW, WSOL_MINT, TOKEN_2022_PROGRAM_ID), owner: ESCROW, mint: WSOL_MINT, tokenProgram: TOKEN_2022_PROGRAM_ID },
    { ata: ata(ESCROW, USDC_MINT), owner: ESCROW, mint: USDC_MINT, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  ]);
  assert.deepEqual([terms.escrowSrcAta, terms.escrowDstAta], accounts.map((a) => a.ata));
  assert.deepEqual([terms.minOut, terms.nRouter, terms.routerProg], [route.effectiveMinOut, route.remainingAccounts.length, route.routerProgramId]);
  assert.deepEqual(hashRouterSpec(execute.routerIxData, execute.routerAccs), { routerIxHash: terms.routerIxHash, routerAccsHash: terms.routerAccsHash });

  // Nothing is planned on a fee nobody knows, or for an amount that the fee eats.
  asked.seen.length = 0;
  await assert.rejects(plan(chain({ laterInFeeBps: 900, epoch: null })), /did not return the transfer fee of the input token.*funds have not moved/);
  await assert.rejects(plan(chain({ inFeeBps: 10_000 })), /takes the whole amount.*larger amount.*funds have not moved/);
  // The vault pays the whole amount, not only what arrives.
  await assert.rejects(plan(chain({ vaultHolds: 999n })), /holds less than 1000/);
  assert.equal(asked.seen.length, 0);
});

test("Input that a route leaves over must be able to go back to its vault", async () => {
  const attester = pubkey(31);
  const race = (chain, request = {}) =>
    routerWith([claiming("wasteful", 1_010n), claiming("thorough", 1_000n)]).planPrivateSwap({ ...SWAP, rpc: fakeSolana({ leaves: { wasteful: 100n }, ...chain }), ...request });

  // An open vault takes any rest that is not below its minimum deposit.
  assert.equal((await race({ srcMinDeposit: 100n })).quote.provider, "wasteful");
  const tooSmall = await race({ srcMinDeposit: 101n });
  assert.equal(tooSmall.quote.provider, "thorough");
  assert.match(tooSmall.candidates.find((c) => c.provider === "wasteful").error, /too small for the vault to take back.*another amount/);
  // The minimum counts after the token's own fee: 100 less 1%.
  const fee = { inProgram: TOKEN_2022_PROGRAM_ID, inFeeBps: 100 };
  assert.equal((await race({ ...fee, srcMinDeposit: 99n })).quote.provider, "wasteful");
  assert.equal((await race({ ...fee, srcMinDeposit: 100n })).quote.provider, "thorough");

  // A vault with an attester takes it back only when that key signs too.
  const unsigned = await race({ srcAttester: attester });
  assert.deepEqual([unsigned.quote.provider, unsigned.terms.srcDepositAttester], ["thorough", undefined]);
  assert.match(unsigned.candidates.find((c) => c.provider === "wasteful").error, new RegExp(`only go back to its vault when ${attester} co-signs. Pass that key as srcDepositAttester`));
  const signed = await race({ srcAttester: attester }, { srcDepositAttester: attester, verifySettlementTxFit: true });
  assert.deepEqual([signed.quote.provider, signed.terms.srcDepositAttester], ["wasteful", attester]);
  await assert.rejects(race({ srcAttester: attester }, { srcDepositAttester: pubkey(32) }), new RegExp(`srcDepositAttester is not the key.*${attester}.*funds have not moved`));
  await assert.rejects(race({}, { srcDepositAttester: LURE }), /srcDepositAttester is not a valid address$/);
  assert.equal((await race({}, { srcDepositAttester: attester })).terms.srcDepositAttester, undefined, "an open vault needs none");

  // The program reads the input account after the route ran, so a route that closes it cannot settle.
  assert.equal((await race({ leaves: { wasteful: null } })).quote.provider, "thorough");
});

test("What the RPC does not show is not taken for an empty account, and a refused transfer is not blamed on the RPC", async () => {
  const plan = (chain) => routerWith([claiming("honest", 1_000n)]).planPrivateSwap({ ...SWAP, rpc: fakeSolana(chain) });
  const unreadable = { owner: SPL_TOKEN_PROGRAM_ID, data: new Uint8Array(10), lamports: 1n };
  await assert.rejects(plan({ vaultAccount: unreadable }), /no readable token account of the Audren vault.*another RPC endpoint/);
  await assert.rejects(plan({ outputAccount: unreadable }), /no readable token account of the Audren vault/);
  // Somebody sent lamports to an address where no token account is yet.
  const onlyLamports = { owner: SYS_PROG, data: new Uint8Array(0), lamports: 5n };
  assert.equal((await plan({ outputAccount: onlyLamports, delivers: { honest: 1_000n } })).testedOutAmount, 1_007n);
  await assert.rejects(plan({ fundingFails: { InstructionError: [1, { Custom: 17 }] } }), (err) => /refuses to move the input token out of its vault/.test(err.message) && !/did not run the test/.test(err.message));
});

test("A transfer fee that changes with the epoch is read for the current one, or the plan is refused", async () => {
  const plan = (chain, request = {}) => routerWith([claiming("honest", 10_000n)]).planPrivateSwap({ ...SWAP, rpc: fakeSolana({ feeBps: 500, laterFeeBps: 900, ...chain }), ...request });
  assert.equal((await plan({ epoch: 5 })).plan.effectiveMinOut, 9_405n);
  assert.equal((await plan({ epoch: 9 })).plan.effectiveMinOut, 9_900n - 891n);
  await assert.rejects(plan({ epoch: null }), /did not return the transfer fee of the output token.*funds have not moved/);
});

test("A swap that cannot be tested is not planned, and the reason says what to do", async () => {
  const asked = claiming("honest", 1_000n);
  const plan = (chain) => routerWith([asked]).planPrivateSwap({ ...SWAP, rpc: chain });
  for (const [chain, reason] of [
    [undefined, /needs rpc, for example new SolanaRpcClient/],
    [fakeSolana({ leader: LURE }), /no account that could pay.*never opened untested/],
    [fakeSolana({ vaultHolds: 999n }), /holds less than 1000.*Check the amount/],
    [fakeSolana({ registered: [WSOL] }), /output token EPj\w+ is not registered in Audren yet.*ixRegisterAssetVault/],
    [fakeSolana({ registered: [USDC] }), /holds no So1\w+ yet, so there is nothing to swap/],
    [fakeSolana({ input: mockAsset(MOCK_MINT_JUP) }), /knows no token So1/],
  ]) {
    await assert.rejects(plan(chain), (err) => reason.test(err.message) && !err.message.includes("evil"), String(reason));
  }
  assert.equal(asked.seen.length, 0, "no aggregator was asked");
  await assert.rejects(plan(fakeSolana({ simulates: false })), /did not run the test of this route; try again, or use another RPC.*funds have not moved/);
});

test("A swap whose route fails to settle is cancelled with the owner's key and planned again without that aggregator", async () => {
  const wallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x61));
  const routers = routerWith([claiming("flaky", 1_010n), claiming("steady", 1_000n)]);
  const plan = (keys, more = {}) => routers.planPrivateSwap({ ...SWAP, escrowSalt: keys.escrowSalt, ...more });
  const first = deriveDefiEphemeralRandom(wallet.spendSk, wallet.defiViewKey);
  const failed = await plan(first);
  assert.equal(failed.quote.provider, "flaky");

  // The wallet has only the ticket. Its key ends the swap at once, and the input goes back through the same escrow.
  const { data } = mockDefiTicket({ nf: NF1, srcVault: pubkey(51), dstVault: pubkey(52), keys: first, amount: 1_000n, expirySlot: 10n ** 9n });
  const cancelKey = wallet.ticketCancelKey(parseDefiTicket(data));
  const cancel = ixSettleDefiEscrow({
    payer: pubkey(41), epoch: 0, nf1: NF1, escrowSalt: first.escrowSalt, srcAssetId: deriveAssetId(WSOL_MINT, 9), srcMint: WSOL_MINT, srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: ata(failed.escrowAuthority.address, WSOL_MINT), escrowDstAta: ata(failed.escrowAuthority.address, USDC_MINT),
    dstAssetId: deriveAssetId(USDC_MINT, 6), dstMint: USDC_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID, liveNextSeq: 1, refundLeftover: true, memoPage1: 0, cancelKey,
  });
  assert.deepEqual([...cancel.data], [IX_TAG.SettleDefiEscrow, 2, ...first.cancelKey]);
  assert.deepEqual(ixSettleDefiEscrow({ payer: pubkey(41), ...failed.terms, liveNextSeq: 1, memoPage1: 0, cancelKey }), cancel, "the plan's terms describe the same settlement");
  assert.ok(cancel.keys.some((k) => k.pubkey === failed.escrowAuthority.address));

  const again = await plan(deriveDefiEphemeralRandom(wallet.spendSk, wallet.defiViewKey), { excludeProviders: ["flaky"] });
  assert.equal(again.quote.provider, "steady");
  assert.ok(!again.candidates.some((c) => c.provider === "flaky"));
  assert.notEqual(again.escrowAuthority.address, failed.escrowAuthority.address, "a new salt is a new escrow");
});

test("A swap into a vault with a deposit attester stops before any aggregator is asked", async () => {
  const attester = pubkey(31);
  const asked = claiming("honest", 1_000n);
  const plan = (request, chain = fakeSolana({ delivers: { honest: 1_000n }, attester })) =>
    routerWith([asked]).planPrivateSwap({ ...SWAP, rpc: chain, ...request });
  await assert.rejects(plan({}), new RegExp(`only accepts deposits that ${attester} co-signs, and no dstDepositAttester was given.*or swap into another token.*funds have not moved`));
  await assert.rejects(plan({ dstDepositAttester: pubkey(32) }), /another dstDepositAttester was given/);
  await assert.rejects(plan({ dstDepositAttester: LURE }), /dstDepositAttester is not a valid address$/);
  const down = { ...fakeSolana(), getAccountInfo: async () => { throw new Error("HTTP 500"); }, getMultipleAccountsRich: async () => { throw new Error("HTTP 500"); } };
  await assert.rejects(plan({}, down), /did not return the two tokens.*HTTP 500.*another RPC endpoint.*funds have not moved/);
  assert.equal(asked.seen.length, 0);

  const attested = await plan({ dstDepositAttester: attester, verifySettlementTxFit: true });
  assert.deepEqual([attested.testedOutAmount, attested.terms.dstDepositAttester], [1_000n, attester]);
  // A vault without an attester needs none, whatever the caller passes, and the zero key counts as none.
  const open = fakeSolana({ delivers: { honest: 1_000n } });
  for (const given of [undefined, SYS_PROG, attester]) assert.equal((await plan({ dstDepositAttester: given }, open)).terms.dstDepositAttester, undefined);
  await assert.rejects(plan({ dstDepositAttester: SYS_PROG }), /no dstDepositAttester was given/);
});

test("The settlement size check counts the attester's account and signature", async () => {
  const attester = pubkey(31);
  const payer = pubkey(41);
  const routerAccs = (n) => Array.from({ length: n }, (_, i) => ({ pubkey: pubkey(100 + i), isSigner: false, isWritable: true }));
  const check = (accounts, dataLen, dstDepositAttester) =>
    checkDefiSettlementTxFit({
      payer, nf1: NF1, escrowSalt: SALT, srcAsset: WSOL, srcTokProg: SPL_TOKEN_PROGRAM_ID, dstAsset: USDC, dstTokProg: SPL_TOKEN_PROGRAM_ID,
      routerProg: JUPITER_V6_PROGRAM_ID, routerAccs: routerAccs(accounts), routerIxData: new Uint8Array(dataLen), dstDepositAttester,
    });

  const base = check(5, 100);
  const signed = check(5, 100, attester);
  assert.deepEqual([signed.uniqueAccounts - base.uniqueAccounts, signed.wireBytes - base.wireBytes], [1, 97]);
  for (const none of [undefined, SYS_PROG]) assert.deepEqual(check(5, 100, none), base);
  // An attester that is in the transaction anyway, as its payer, costs one index byte.
  const paying = check(5, 100, payer);
  assert.deepEqual([paying.uniqueAccounts - base.uniqueAccounts, paying.wireBytes - base.wireBytes], [0, 1]);

  // Accounts: the last route that fits without an attester has one too many with it.
  const most = 5 + (64 - base.uniqueAccounts);
  assert.deepEqual([check(most, 100).ok, check(most, 100, SYS_PROG).ok, check(most + 1, 100).ok], [true, true, false]);
  assert.deepEqual([check(most - 1, 100, attester).ok, check(most, 100, attester).ok], [true, false]);
  assert.match(check(most, 100, attester).error, /65 unique accounts/);

  // Bytes: 4,096 without an attester are 4,193 with one.
  const full = 100 + (SOLANA_TX_V1_MAX_SIZE - base.wireBytes);
  assert.deepEqual([check(5, full).ok, check(5, full).wireBytes, check(5, full + 1).ok], [true, 4_096, false]);
  assert.deepEqual([check(5, full - 97, attester).ok, check(5, full - 96, attester).ok], [true, false]);
  assert.match(check(5, full, attester).error, /4193 B/);

  // What the check says is what compiling the real settlement does.
  const compiles = (accounts, dataLen, dstDepositAttester) => {
    const settle = ixSettleDefiEscrow({
      payer, epoch: 0, nf1: NF1, escrowSalt: SALT, srcAssetId: deriveAssetId(WSOL_MINT, 9), srcMint: WSOL_MINT, srcTokProg: SPL_TOKEN_PROGRAM_ID,
      escrowSrcAta: pubkey(51), escrowDstAta: pubkey(52), dstAssetId: deriveAssetId(USDC_MINT, 6), dstMint: USDC_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID,
      liveNextSeq: 255, refundLeftover: true, memoPage1: 0, memoPage2: 1,
      executeRouter: { routerProg: JUPITER_V6_PROGRAM_ID, routerAccs: routerAccs(accounts), routerIxData: new Uint8Array(dataLen) },
      dstDepositAttester,
    });
    try {
      compileV1Message({ feePayer: payer, recentBlockhash: pubkey(9), instructions: [settle], config: { computeUnitLimit: 1_400_000, priorityFeeLamports: 1_000n, heapSize: 262_144 } });
      return true;
    } catch {
      return false;
    }
  };
  for (const [accounts, dataLen] of [[most - 1, 100], [most, 100], [most + 1, 100], [5, full - 97], [5, full - 96], [5, full], [5, full + 1]]) {
    for (const key of [undefined, SYS_PROG, attester]) {
      assert.equal(check(accounts, dataLen, key).ok, compiles(accounts, dataLen, key), `${accounts} accounts, ${dataLen} bytes, attester ${key}`);
    }
  }

  // The planner sizes with the key it reads from the vault. The escrow and its two token accounts are in the settlement already.
  const wide = claiming("honest", 1_000n);
  const { swapInstructions } = wide;
  wide.swapInstructions = async (req) => {
    const plan = await swapInstructions(req);
    const remainingAccounts = [...plan.remainingAccounts, ...routerAccs(most)];
    return { ...plan, remainingAccounts, ...hashRouterSpec(plan.routerIxData, remainingAccounts) };
  };
  const plan = (chain, dstDepositAttester) => routerWith([wide]).planPrivateSwap({ ...SWAP, rpc: chain, verifySettlementTxFit: true, dstDepositAttester });
  assert.equal((await plan(fakeSolana({ delivers: { honest: 1_000n } }))).quote.provider, "honest");
  await assert.rejects(plan(fakeSolana({ delivers: { honest: 1_000n }, attester }), attester), /65 unique accounts/);
});

const HOP_MINT = pubkey(61);

/** `router_accs_hash` as the program takes it: over the writable flags that the finished instruction gives the route's accounts. */
const liveAccsHash = (ix, plan) => {
  const writable = new Set(ix.keys.filter((k) => k.isWritable).map((k) => k.pubkey));
  return hashRouterSpec(plan.routerIxData, plan.remainingAccounts.map((a) => acc(a.pubkey, writable.has(a.pubkey)))).routerAccsHash;
};

/** The two instructions that can carry a route from WSOL to USDC out of the escrow, built by the real builders. */
const settlements = (plan, inProgram, outProgram, payer = pubkey(41)) => {
  const shared = {
    payer, epoch: 0, nf1: NF1, escrowSalt: SALT, srcAssetId: deriveAssetId(WSOL_MINT, 9), srcMint: WSOL_MINT, srcTokProg: inProgram, escrowSrcAta: ata(ESCROW, WSOL_MINT, inProgram),
    dstAssetId: deriveAssetId(USDC_MINT, 6), dstMint: USDC_MINT, dstTokProg: outProgram, escrowDstAta: ata(ESCROW, USDC_MINT, outProgram),
    liveNextSeq: 255, refundLeftover: true, memoPage1: 0, memoPage2: 1,
  };
  const route = { routerProg: plan.routerProgramId, routerAccs: plan.remainingAccounts, routerIxData: plan.routerIxData };
  return [
    ixSettleDefiEscrow({ ...shared, executeRouter: route }),
    ixExecViaEscrowMasp({
      ...shared, ...route, suiteId: 1, targetSeq: 0, useCheckpoint: true, liveNfCount: 0, imtWit1: new Uint8Array(0), swapInAmount: 1n, relayerFee: 0n, minOut: 1n,
      recBundle: new Uint8Array(0), proofInline: new Uint8Array(0),
    }),
  ];
};

/** A custom adapter whose route lists `extra(req)` too, with flags and hashes done as documented. `patch` spoils the result. */
const routing = (extra = () => [], patch = () => ({})) => {
  const base = claiming("mine", 1_000n);
  return {
    ...base,
    async swapInstructions(req) {
      const plan = await base.swapInstructions(req);
      const remainingAccounts = normalizeRouterAccountsForHash([...plan.remainingAccounts, ...extra(req)], {
        outerWritablePubkeys: req.outerWritablePubkeys,
        demoteEscrowAuth: req.userAuthority,
      });
      const done = { ...plan, remainingAccounts, ...hashRouterSpec(plan.routerIxData, remainingAccounts) };
      return { ...done, ...patch(done) };
    },
  };
};

test("A swap with a Token-2022 mint settles under the hash it was opened with, and the caller names no token program", async () => {
  const programs = [SPL_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID];
  for (const inProgram of programs) {
    for (const outProgram of programs) {
      // As a route lists them: the mints read-only, and here even the token accounts.
      const listed = (user) => [acc(ata(user, WSOL_MINT, inProgram)), acc(ata(user, USDC_MINT, outProgram)), acc(WSOL_MINT), acc(USDC_MINT)];
      const answer = (user) => ({ swapInstruction: { programId: JUPITER_V6_PROGRAM_ID, accounts: [acc(user), ...listed(user)], data: MOCK_IX_DATA } });
      const router = jupiterAnswering(answer);
      const rpc = fakeSolana({ inProgram, outProgram });
      const { plan, terms } = await router.planPrivateSwap({ ...SWAP, rpc });
      assert.deepEqual([terms.srcTokProg, terms.dstTokProg], [inProgram, outProgram]);
      const plans = {
        jupiter: plan,
        custom: (await routerWith([routing((req) => listed(req.userAuthority))]).planPrivateSwap({ ...SWAP, rpc })).plan,
        arbitrary: planArbitraryEscrowCpi({
          audrenProgramId: DEFAULT_PROGRAM_ID, epoch: 0, nf1: NF1, escrowSalt: SALT, assets: [WSOL, USDC], targetProgramId: JUPITER_V6_PROGRAM_ID,
          routerIxData: new Uint8Array([1]), remainingAccounts: [acc(ESCROW), ...listed(ESCROW)],
        }),
      };
      for (const [way, made] of Object.entries(plans)) {
        for (const ix of settlements(made, inProgram, outProgram)) {
          assert.deepEqual(liveAccsHash(ix, made), made.routerAccsHash, `${way} ${inProgram} ${outProgram} tag ${ix.data[0]}`);
        }
      }
    }
  }
});

test("A plan is refused when its hashes, its authority or its accounts would fail at settlement", async () => {
  const plan = (adapter, request = {}) => routerWith([adapter]).planPrivateSwap({ ...SWAP, ...request });
  assert.equal((await plan(routing())).quote.provider, "mine");
  const nine = new Uint8Array(32).fill(9);
  for (const patch of [
    () => ({ routerAccsHash: nine }),
    () => ({ routerIxHash: nine }),
    () => ({ routerIxData: new Uint8Array([7]) }),
    () => ({ routerAccsHash: undefined }),
    // Hashed as they are, but not as the settlement will mark them.
    (done) => {
      const remainingAccounts = done.remainingAccounts.map((a) => acc(a.pubkey));
      return { remainingAccounts, ...hashRouterSpec(done.routerIxData, remainingAccounts) };
    },
    // The right hash for accounts that are handed over with other flags.
    (done) => ({ remainingAccounts: done.remainingAccounts.map((a) => acc(a.pubkey)) }),
  ]) {
    await assert.rejects(plan(routing(undefined, patch)), /hashes that do not match its data and accounts.*outerWritablePubkeys/, String(patch));
  }
  await assert.rejects(
    plan(routing(undefined, (done) => {
      const remainingAccounts = done.remainingAccounts.filter((a) => a.pubkey !== ESCROW);
      return { remainingAccounts, ...hashRouterSpec(done.routerIxData, remainingAccounts) };
    })),
    /does not list the account that holds the swap's input/,
  );

  // Every account the two settlements bring along themselves, except what a route has to use.
  const payer = pubkey(41);
  const attester = pubkey(31);
  const free = new Set([SYS_PROG, WSOL_MINT, USDC_MINT, SPL_TOKEN_PROGRAM_ID, ESCROW, ata(ESCROW, WSOL_MINT), ata(ESCROW, USDC_MINT), JUPITER_V6_PROGRAM_ID]);
  const { plan: clean } = await plan(routing());
  const own = new Set(settlements(clean, SPL_TOKEN_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID, payer).flatMap((ix) => ix.keys.map((k) => k.pubkey)).filter((key) => !free.has(key)));
  own.add(attester);
  let byOwner = 0;
  for (const key of own) {
    const adapter = routing(() => [acc(key)]);
    const request = { settlementPayer: payer, dstDepositAttester: attester };
    const refused = new RegExp(`lists ${key}, an account that Audren itself uses`);
    try {
      await plan(adapter, { ...request, rpc: fakeSolana({ attester }) });
      byOwner += 1;
    } catch (err) {
      assert.match(err.message, refused);
    }
    await assert.rejects(plan(adapter, { ...request, rpc: fakeSolana({ delivers: { mine: 1_000n }, programOwned: [key], attester }) }), refused);
  }
  // By their address alone only the pages are not recognised; that Audren owns them gives those away: two leaf pages, two memo pages and one nullifier page.
  assert.deepEqual([own.size, byOwner], [18, 5]);

  // Also when no test run is possible, and without telling the RPC an account of the escrow.
  const chain = fakeSolana({ simulates: false, programOwned: [pubkey(62)] });
  await assert.rejects(plan(routing(() => [acc(pubkey(62))]), { rpc: chain }), /Audren itself uses/);
  for (const key of [ESCROW, ata(ESCROW, WSOL_MINT), ata(ESCROW, USDC_MINT)]) assert.ok(!chain.sent.some((text) => text.includes(key)));
  const flaky = fakeSolana();
  const failing = { ...flaky, getMultipleAccountsRich: async (keys) => { if (keys.includes(pubkey(63))) throw new Error("HTTP 500"); return flaky.getMultipleAccountsRich(keys); } };
  await assert.rejects(plan(routing(() => [acc(pubkey(63))]), { rpc: failing }), /did not return the accounts of this route.*HTTP 500.*funds have not moved/);

  // A hand-made instruction is held to the same list.
  for (const key of [vaultAtaPda(DEFAULT_PROGRAM_ID, 0, deriveAssetId(USDC_MINT, 6)).address, assetVaultPda(DEFAULT_PROGRAM_ID, 0, deriveAssetId(USDC_MINT, 6)).address]) {
    assert.throws(
      () => planArbitraryEscrowCpi({ audrenProgramId: DEFAULT_PROGRAM_ID, epoch: 0, nf1: NF1, escrowSalt: SALT, assets: [WSOL, USDC], targetProgramId: pubkey(12), routerIxData: new Uint8Array([1]), remainingAccounts: [acc(ESCROW), acc(USDC_MINT), acc(key, true)] }),
      /Audren itself uses/,
    );
  }
});

test("A route that needs an escrow account for another token is refused with requireNoIntermediateEscrowAtas, and prepared and tested without it", async () => {
  /** A Jupiter that routes through a mint it names in the quote, in the setup, or nowhere. */
  const hopping = ({ quote = false, setup = false, account = true }) => {
    const seen = { urls: [], hops: [] };
    const fetch = async (url, init) => {
      seen.urls.push(String(url));
      const leg = (inputMint, outputMint) => ({ swapInfo: { label: "Raydium", inputMint, outputMint } });
      if (String(url).includes("/quote?")) return Response.json({ outAmount: "1000", routePlan: quote ? [leg(WSOL_MINT, HOP_MINT), leg(HOP_MINT, USDC_MINT)] : [] });
      const user = JSON.parse(init.body).userPublicKey;
      const hop = ata(user, HOP_MINT);
      seen.hops.push(hop);
      const create = { programId: ATA_PROG, data: bytesToBase64(new Uint8Array([1])), accounts: [{ ...acc(user, true), isSigner: true }, acc(hop, true), acc(user), acc(HOP_MINT), acc(SYS_PROG), acc(SPL_TOKEN_PROGRAM_ID)] };
      return Response.json({ setupInstructions: setup ? [create] : [], swapInstruction: makeMockSwapIx(JUPITER_V6_PROGRAM_ID, user, account ? [acc(hop, true)] : []) });
    };
    return { seen, router: new AudrenSwapRouter(DEFAULT_PROGRAM_ID, { fetch, defaultProvider: "jupiter" }) };
  };
  const strict = { requireNoIntermediateEscrowAtas: true };
  const says = (text) => new RegExp(`${text}.*funds have not moved`);
  for (const where of [{ quote: true }, { setup: true }, { setup: true, account: false }]) {
    await assert.rejects(hopping(where).router.planPrivateSwap({ ...SWAP, ...strict }), (err) => /intermediate escrow ATA/.test(err.message) && err.message.includes(HOP_MINT), JSON.stringify(where));
  }
  // A leg that hides its token behind something that is no address could hide such an account too.
  await assert.rejects(routerWith([{ ...routing(), quote: async (req) => ({ ...(await claiming("mine", 1_000n).quote(req)), routePlan: [{ swapInfo: { label: "x", inputMint: WSOL_MINT, outputMint: LURE } }] }) }]).planPrivateSwap({ ...SWAP, ...strict }), (err) => /names a token that is no address/.test(err.message) && !err.message.includes("evil"));
  // A router that holds the other token in its own accounts leaves nothing behind.
  const inside = hopping({ quote: true, account: false });
  assert.deepEqual((await inside.router.planPrivateSwap({ ...SWAP, ...strict })).plan.intermediateEscrowAtas, []);
  // Direct routes are asked for only when the caller wants them.
  assert.doesNotMatch(inside.seen.urls[0], /onlyDirectRoutes=true/);
  await assert.rejects(inside.router.planPrivateSwap({ ...SWAP, ...strict, onlyDirectRoutes: true }), /multi-hop route/);

  // Without the option, a hop that is named somewhere is moved to the escrow, listed, and created in the test run.
  const delivers = { [Buffer.from(base64ToBytes(MOCK_IX_DATA)).toString("latin1")]: 1_000n };
  for (const where of [{ quote: true }, { setup: true }]) {
    const { router, seen } = hopping(where);
    const chain = fakeSolana({ delivers, absent: seen.hops });
    const { plan, testedOutAmount } = await router.planPrivateSwap({ ...SWAP, rpc: chain });
    assert.deepEqual(plan.intermediateEscrowAtas, [{ ata: ata(ESCROW, HOP_MINT), owner: ESCROW, mint: HOP_MINT, tokenProgram: SPL_TOKEN_PROGRAM_ID }]);
    assert.ok(plan.remainingAccounts.some((a) => a.pubkey === ata(ESCROW, HOP_MINT)) && !plan.remainingAccounts.some((a) => seen.hops.includes(a.pubkey)));
    assert.equal(testedOutAmount, 1_000n);
    // The route itself does not list the mint: only the creation of the account does.
    assert.ok(chain.sent.some((wire) => wire.includes(Buffer.from(base58Decode(HOP_MINT)).toString("latin1"))));
  }
  // One that is named nowhere cannot be prepared, and the test run finds that before anything is locked.
  for (const option of [{}, strict]) {
    const { router, seen } = hopping({});
    await assert.rejects(router.planPrivateSwap({ ...SWAP, ...option, rpc: fakeSolana({ delivers, absent: seen.hops }) }), says("fails in a test run"));
  }

  // A custom adapter's plan is completed with an account it forgot to list.
  const { plan } = await routerWith([routing((req) => [acc(ata(req.userAuthority, HOP_MINT), true), acc(HOP_MINT)])]).planPrivateSwap(SWAP);
  assert.deepEqual(plan.intermediateEscrowAtas.map((x) => x.mint), [HOP_MINT]);
});

test("A card's swap spends from the card's own token account and pays into one that is not the card's", async () => {
  const card = pubkey(71);
  const cardAta = cardAtaPda(DEFAULT_PROGRAM_ID, card).address;
  const mine = ata(pubkey(72), USDC_MINT);
  const vault = vaultAtaPda(DEFAULT_PROGRAM_ID, 0, deriveAssetId(USDC_MINT, 6)).address;
  const base = { inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: 1_000n, slippageBps: 100, userAuthority: card };
  const answering = (inProgram, extra = () => []) => async (url, init) => {
    if (String(url).includes("/quote?")) return Response.json({ outAmount: "1000" });
    const user = JSON.parse(init.body).userPublicKey;
    const create = { programId: ATA_PROG, data: bytesToBase64(new Uint8Array([1])), accounts: [{ ...acc(user, true), isSigner: true }, acc(ata(user, USDC_MINT), true), acc(user), acc(USDC_MINT), acc(SYS_PROG), acc(SPL_TOKEN_PROGRAM_ID)] };
    const accounts = [{ ...acc(user, true), isSigner: true }, acc(ata(user, WSOL_MINT, inProgram)), acc(ata(user, USDC_MINT)), acc(WSOL_MINT), ...extra(user)];
    return Response.json({ setupInstructions: [create], swapInstruction: { programId: JUPITER_V6_PROGRAM_ID, accounts, data: MOCK_IX_DATA } });
  };
  for (const inProgram of [SPL_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID]) {
    const fetch = answering(inProgram);
    const adapter = createJupiterSwapAdapter({ fetch });
    const quote = await adapter.quote(base);
    const told = { inputTokenProgram: inProgram, outputTokenProgram: SPL_TOKEN_PROGRAM_ID };
    for (const dstAta of [mine, vault]) {
      for (const plan of [
        await adapter.swapInstructions({ quote, userAuthority: card, demoteCardPda: card, dstAta, ...told }),
        await new AudrenSwapRouter(DEFAULT_PROGRAM_ID, { fetch }).planCardSwap({ quote, card, dstAta, ...told }),
      ]) {
        assert.deepEqual(plan.remainingAccounts.map((a) => a.pubkey), [card, cardAta, dstAta, WSOL_MINT]);
        assert.deepEqual([plan.setupInstructions, plan.intermediateEscrowAtas], [[], []]);
        const ix = ixCardSwap({
          payer: pubkey(41), cardPda: card, cardAta, dstAta, srcMint: WSOL_MINT, srcTokProg: inProgram, dstMint: USDC_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID,
          routerProg: plan.routerProgramId, routerAccs: plan.remainingAccounts, flags: 1, leafIdx: 0, maxIn: 1n, minOut: 1n, expirySlot: 1n,
          proof: new Uint8Array(896), routerIxData: plan.routerIxData,
        });
        // The program hashes the card itself read-only, as it must not be writable for the router.
        const live = { ...ix, keys: ix.keys.filter((k) => k.pubkey !== card) };
        assert.deepEqual(liveAccsHash(live, plan), plan.routerAccsHash);
      }
    }
  }

  const route = async (request, extra) => {
    const router = new AudrenSwapRouter(DEFAULT_PROGRAM_ID, { fetch: answering(SPL_TOKEN_PROGRAM_ID, extra) });
    return router.planCardSwap({ quote: (await router.quote({ ...base, provider: "jupiter" })).winner, card, ...request });
  };
  await assert.rejects(route({}), /needs the addresses of the card and of the token account that receives the output/);
  for (const dstAta of [card, cardAta, ata(card, USDC_MINT), ata(card, USDC_MINT, TOKEN_2022_PROGRAM_ID)]) {
    await assert.rejects(route({ dstAta }), /belongs to the card.*7125.*no tap was used/);
  }
  await assert.rejects(route({ dstAta: mine }, (user) => [acc(ata(user, HOP_MINT), true), acc(HOP_MINT)]), /another token account of the card.*7125.*onlyDirectRoutes/);
  // A route that lists the pool is refused, for the epoch the swap is in.
  await assert.rejects(route({ dstAta: mine, epoch: 3 }, () => [acc(maspPoolPda(DEFAULT_PROGRAM_ID, 3).address)]), /Audren itself uses/);
  // A custom adapter gets both accounts, and its route has to use them.
  const custom = async (adapter) => {
    const made = routerWith([adapter]);
    return made.planCardSwap({ quote: (await made.quote({ ...base, provider: "mine" })).winner, card, dstAta: mine });
  };
  await assert.rejects(custom(routing()), /does not spend from the card's own token account/);
  const plain = claiming("mine", 1_000n);
  const { remainingAccounts } = await custom({
    ...plain,
    async swapInstructions(req) {
      const accounts = [acc(req.userAuthority), acc(req.cardAta, true), acc(req.dstAta, true)];
      const plan = await plain.swapInstructions(req);
      return { ...plan, remainingAccounts: accounts, ...hashRouterSpec(plan.routerIxData, accounts) };
    },
  });
  assert.deepEqual(remainingAccounts.map((a) => a.pubkey), [card, cardAta, mine]);
});
