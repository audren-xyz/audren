import assert from "node:assert/strict";
import test from "node:test";
import {
  ASSET_VAULT_SIZE,
  AudrenSwapRouter,
  DEFAULT_PROGRAM_ID,
  JUPITER_V6_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  SolanaRpcClient,
  USDC_MINT,
  WSOL_MINT,
  assetVaultPda,
  associatedTokenAddress,
  base58Decode,
  base58Encode,
  bytesToHex,
  deriveAssetId,
  hashRouterSpec,
  vaultAtaPda,
  vaultAuthPda,
} from "@audren-xyz/sdk";
import worker from "../dist/test-lib/worker/index.js";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { EXTRA_ACCOUNT_REFUSAL, planFailure, priceImpactText, routeCheckText, routeCredit, swapDestinationRefusal, swapQuoteExpired, swapRouteRequest } = await loadLib("swap-check");
const key = (fill) => base58Encode(new Uint8Array(32).fill(fill));
const NO_FEE = { bps: 0, max: 0n };
const nf1 = new Uint8Array(32).fill(77);

test("A swap quote older than a minute is not acted on", () => {
  const at = 1_000_000;
  assert.deepEqual([0, 59_999, 60_000, 60_001, 3_600_000, -1].map((age) => swapQuoteExpired(at, at + age)), [false, false, false, true, true, true]);
  assert.equal(swapQuoteExpired(undefined, at), true);
});

test("A price impact that nobody reported is never shown as zero", () => {
  for (const missing of [undefined, null, "", "  ", "unknown", "n/a", NaN, {}, true]) assert.equal(priceImpactText(missing), "not reported", String(missing));
  assert.deepEqual(["0", "0.0000", "1.25", "-0.12", 3, "10"].map(priceImpactText), ["0%", "0%", "1.25%", "-0.12%", "3%", "10%"]);
});

test("A swap into a vault whose operator must co-sign is stopped, in words that name the token and the way out", () => {
  assert.equal(swapDestinationRefusal(null, "USDC"), null);
  assert.equal(swapDestinationRefusal({ depositAttester: SYSTEM_PROGRAM_ID }, "USDC"), null);
  const text = swapDestinationRefusal({ depositAttester: key(9) }, "USDC");
  assert.match(text, /USDC.*Nothing was sent.*another output token/);
  assert.doesNotMatch(text, /attester|simulat/i);
});

test("A route whose own minimum is below the agreed one is refused, with the output's transfer fee taken off once", () => {
  const route = (outAmount, minOut, outputCheck = { tested: false, reason: "x" }) => ({ quote: { outAmount, minOut }, outputCheck });
  assert.equal(routeCredit(route(1_000n, 990n), NO_FEE, 990n), 1_000n);
  assert.equal(routeCredit(route(1_000n, 989n), NO_FEE, 990n), null);
  assert.equal(routeCredit(route(1_000n, 990n, { tested: true, outAmount: 995n }), NO_FEE, 990n), 995n);
  // 5 %: 9,900 reach the escrow at least, 9,405 the Vault.
  const fee = { bps: 500, max: 1_000_000n };
  assert.equal(routeCredit(route(10_000n, 9_900n), fee, 9_405n), 9_500n);
  assert.equal(routeCredit(route(10_000n, 9_900n), fee, 9_406n), null);
  // What is shown tells a tried route from an untried one, without the reason's technical words.
  assert.match(routeCheckText({ tested: true, outAmount: 995n }, "9.95 USDC"), /tried out on Solana before the swap: it credits about 9\.95 USDC/);
  const untried = routeCheckText({ tested: false, reason: "simulateTransaction HTTP 403" }, "9.95 USDC");
  assert.match(untried, /could not be tried out.*funds return to your Vault/);
  assert.doesNotMatch(untried, /simulat|HTTP|9\.95/);
});

/** Solana behind this site's own RPC proxy. Collects every body the upstream gets. */
function proxiedSolana({ paysOut, attester } = {}) {
  const srcAsset = deriveAssetId(WSOL_MINT);
  const standIn = vaultAuthPda(DEFAULT_PROGRAM_ID, 0, srcAsset).address;
  const out = associatedTokenAddress(standIn, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address;
  const leader = key(21);
  const token = (mint, amount) => {
    const data = new Uint8Array(165);
    data.set(base58Decode(mint), 0);
    data.set(base58Decode(standIn), 32);
    new DataView(data.buffer).setBigUint64(64, amount, true);
    return data;
  };
  const vault = new Uint8Array(ASSET_VAULT_SIZE);
  vault.set(new TextEncoder().encode("AUDRVLT1"));
  if (attester) vault.set(base58Decode(attester), 208);
  const mint = new Uint8Array(82);
  mint[44] = 6;
  mint[45] = 1;
  const wire = (owner, data, lamports = 1) => ({ owner, lamports, executable: false, rentEpoch: 0, space: data.length, data: [Buffer.from(data).toString("base64"), "base64"] });
  const accounts = new Map([
    [assetVaultPda(DEFAULT_PROGRAM_ID, 0, deriveAssetId(USDC_MINT)).address, wire(DEFAULT_PROGRAM_ID, vault)],
    [vaultAtaPda(DEFAULT_PROGRAM_ID, 0, srcAsset).address, wire(SPL_TOKEN_PROGRAM_ID, token(WSOL_MINT, 10_000n))],
    [out, wire(SPL_TOKEN_PROGRAM_ID, token(USDC_MINT, 7n))],
    [USDC_MINT, wire(SPL_TOKEN_PROGRAM_ID, mint)],
    [leader, wire(SYSTEM_PROGRAM_ID, new Uint8Array(0), 1e9)],
  ]);
  const seen = [];
  const statuses = [];
  const env = { MAINNET_RPC_URL: "https://upstream.test", DEVNET_RPC_URL: "https://upstream-devnet.test", ASSETS: { fetch: async () => new Response("", { status: 404 }) } };
  const upstream = async (_url, init) => {
    const body = JSON.parse(String(init.body));
    seen.push(body);
    const context = { slot: 100 };
    const result = {
      getSlotLeader: () => leader,
      getEpochInfo: () => ({ epoch: 5, absoluteSlot: 100, slotIndex: 0, slotsInEpoch: 432_000 }),
      getMultipleAccounts: () => ({ context, value: body.params[0].map((k) => accounts.get(k) ?? null) }),
      getAccountInfo: () => ({ context, value: accounts.get(body.params[0]) ?? null }),
      simulateTransaction: () => ({ context, value: { err: null, logs: [], accounts: [wire(SPL_TOKEN_PROGRAM_ID, token(USDC_MINT, 7n + paysOut))] } }),
    }[body.method]();
    return Response.json({ jsonrpc: "2.0", id: body.id, result });
  };
  const rpc = new SolanaRpcClient("https://audren.xyz/api/rpc/mainnet", {
    fetch: async (url, init) => {
      const original = globalThis.fetch;
      globalThis.fetch = upstream;
      try {
        const res = await worker.fetch(new Request(url, { ...init, headers: { ...init.headers, origin: "https://audren.xyz", "sec-fetch-site": "same-origin" } }), env);
        statuses.push(res.status);
        return res;
      } finally {
        globalThis.fetch = original;
      }
    },
  });
  return { rpc, seen, statuses };
}

test("The quote on display and the route that is executed are asked for with the same limits", async () => {
  const token = (mint, isToken2022 = false) => ({ mint, tokenProgram: SPL_TOKEN_PROGRAM_ID, isToken2022, symbol: "x" });
  const request = swapRouteRequest(token(WSOL_MINT), token(USDC_MINT), 1_000n, 100);
  assert.deepEqual([request.inputMint, request.outputMint, request.amount, request.slippageBps, request.useSharedAccounts], [WSOL_MINT, USDC_MINT, 1_000n, 100, true]);
  assert.equal(swapRouteRequest(token(WSOL_MINT), token(USDC_MINT, true), 1n, 1).useSharedAccounts, false);

  asked.length = 0;
  const router = () => new AudrenSwapRouter(DEFAULT_PROGRAM_ID, { fetch: async () => new Response("", { status: 503 }), customAdapters: [adapter] });
  await router().quote({ ...request, provider: "honest", userAuthority: key(4) });
  await router().planPrivateSwap({ ...request, provider: "honest", epoch: 0, nf1, rpc: proxiedSolana({ paysOut: 995n }).rpc });
  const limits = ({ maxAccounts, onlyDirectRoutes, amount, slippageBps, inputMint, outputMint }) => ({ maxAccounts, onlyDirectRoutes, amount, slippageBps, inputMint, outputMint });
  assert.equal(asked.length, 2);
  assert.ok(asked.every((req) => !req.onlyDirectRoutes), "routes through other tokens are welcome");
  assert.deepEqual(limits(asked[0]), limits(asked[1]));

  const source = readSource("components/DemoExperience.tsx");
  assert.equal(source.match(/\.\.\.swapRouteRequest\(activeAsset, dstAsset, netEscrowIn, /g)?.length, 2);
  assert.doesNotMatch(source, /maxAccounts:|onlyDirectRoutes|requireNoIntermediateEscrowAtas/, "the limits live in one place");
});

test("A route through another token is planned when the router holds it, and refused in plain words when the escrow would", async () => {
  const request = swapRouteRequest({ mint: WSOL_MINT, tokenProgram: SPL_TOKEN_PROGRAM_ID, isToken2022: false }, { mint: USDC_MINT, tokenProgram: SPL_TOKEN_PROGRAM_ID, isToken2022: false }, 1_000n, 100);
  const through = key(55);
  const hop = (escrowHolds) => ({
    ...adapter,
    async quote(req) {
      const leg = (inputMint, outputMint) => ({ swapInfo: { label: "x", inputMint, outputMint, inAmount: "1", outAmount: "1" }, percent: 100 });
      return { ...(await adapter.quote(req)), routePlan: [leg(WSOL_MINT, through), leg(through, USDC_MINT)] };
    },
    async swapInstructions(req) {
      const built = await adapter.swapInstructions(req);
      const account = escrowHolds ? associatedTokenAddress(req.userAuthority, through, SPL_TOKEN_PROGRAM_ID).address : key(56);
      const remainingAccounts = [...built.remainingAccounts, { pubkey: account, isSigner: false, isWritable: true }];
      return { ...built, remainingAccounts, ...hashRouterSpec(built.routerIxData, remainingAccounts) };
    },
  });
  const planThrough = (escrowHolds) =>
    new AudrenSwapRouter(DEFAULT_PROGRAM_ID, { fetch: async () => new Response("", { status: 503 }), customAdapters: [hop(escrowHolds)] })
      .planPrivateSwap({ ...request, provider: "honest", epoch: 0, nf1, rpc: proxiedSolana({ paysOut: 995n }).rpc })
      .catch((e) => { throw planFailure(e); });
  assert.equal((await planThrough(false)).outputCheck.tested, true);
  await assert.rejects(planThrough(true), { message: EXTRA_ACCOUNT_REFUSAL });
  assert.match(EXTRA_ACCOUNT_REFUSAL, /funds have not moved.*another aggregator/);
  const other = new Error("something else");
  assert.equal(planFailure(other), other);
});

const asked = [];
const adapter = {
  id: "honest",
  name: "honest",
  capabilities: { supportsPlatformFeeBps: false, supportsSwapInstructions: true, quoteRequiresUserPubkey: false, keylessPublicDefault: true, feeSide: "output", feeAccountStyle: "ata", keepsUserAuthorityPrivate: true },
  isConfigured: () => true,
  async quote(req) {
    asked.push(req);
    return {
      provider: "honest", inputMint: req.inputMint, outputMint: req.outputMint, inAmount: req.amount, outAmount: 1_000n, minOut: 990n,
      slippageBps: req.slippageBps, priceImpactPct: "0", routePlan: [], contextSlot: null, latencyMs: 1, rawQuote: {},
    };
  },
  async swapInstructions(req) {
    const routerIxData = new TextEncoder().encode("honest");
    const ata = (mint) => ({ pubkey: associatedTokenAddress(req.userAuthority, mint, SPL_TOKEN_PROGRAM_ID).address, isSigner: false, isWritable: true });
    const remainingAccounts = [{ pubkey: req.userAuthority, isSigner: false, isWritable: false }, ata(WSOL_MINT), ata(USDC_MINT)];
    return {
      venue: "honest", routerProgramId: JUPITER_V6_PROGRAM_ID, inputMint: WSOL_MINT, outputMint: USDC_MINT, amountIn: req.quote.inAmount,
      minOut: req.quote.minOut, quotedOutAmount: 1_000n, effectiveMinOut: req.quote.minOut - (req.outFeeAtomic ?? 0n), priceImpactPct: "0",
      routerIxData, remainingAccounts, excludedDexes: [], setupInstructions: [], addressLookupTableAddresses: [], intermediateEscrowAtas: [],
      ...hashRouterSpec(routerIxData, remainingAccounts),
    };
  },
};

const plan = (rpc) =>
  new AudrenSwapRouter(DEFAULT_PROGRAM_ID, { fetch: async () => new Response("", { status: 503 }), customAdapters: [adapter] }).planPrivateSwap({
    epoch: 0, nf1, provider: "honest", inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: 1_000n, slippageBps: 100,
    inputTokenProgram: SPL_TOKEN_PROGRAM_ID, outputTokenProgram: SPL_TOKEN_PROGRAM_ID, requireNoIntermediateEscrowAtas: true, verifySettlementTxFit: true, rpc,
  });

test("The site's RPC proxy relays the SDK's test run of a route, and what it relays names neither the swap's escrow nor its note", async () => {
  const solana = proxiedSolana({ paysOut: 995n });
  const planned = await plan(solana.rpc);
  assert.deepEqual(planned.outputCheck, { tested: true, outAmount: 995n });
  assert.ok(solana.statuses.length > 0 && solana.statuses.every((s) => s === 200), JSON.stringify(solana.statuses));
  assert.ok(solana.seen.some((b) => b.method === "simulateTransaction") && solana.seen.some((b) => b.method === "getSlotLeader"));

  const escrow = planned.escrowAuthority.address;
  const secrets = [escrow, ...[WSOL_MINT, USDC_MINT].map((m) => associatedTokenAddress(escrow, m, SPL_TOKEN_PROGRAM_ID).address), base58Encode(nf1)];
  for (const body of solana.seen) {
    const text = JSON.stringify(body);
    const raw = body.method === "simulateTransaction" ? Buffer.from(body.params[0], "base64").toString("hex") : "";
    for (const secret of secrets) assert.ok(!text.includes(secret) && !raw.includes(bytesToHex(base58Decode(secret))), `${body.method} names ${secret}`);
  }

  // A route that delivers less than its minimum is refused before anything is locked.
  await assert.rejects(plan(proxiedSolana({ paysOut: 989n }).rpc), /Nothing was sent and your funds have not moved/);
});

test("The wallet reads the output vault before it asks an aggregator for anything, and plans every swap with the test run", async () => {
  asked.length = 0;
  await assert.rejects(plan(proxiedSolana({ paysOut: 995n, attester: key(9) }).rpc), /funds have not moved/);
  assert.equal(asked.length, 0);

  const source = readSource("components/DemoExperience.tsx");
  const execute = source.slice(source.indexOf("async function handleExecutePrivateSwap("), source.indexOf("async function handleRefundExpiredDefiTicket("));
  const order = ["swapQuoteExpired(", "requireSwapVault(", ".planPrivateSwap(", "routeCredit(", "openDirectBurner("].map((step) => execute.indexOf(step));
  assert.ok(order.every((at, i) => at > 0 && (i === 0 || at > order[i - 1])), `steps out of order: ${order}`);
  assert.match(execute, /planPrivateSwap\(\{[^}]*\n\s+rpc,\n/);
  assert.doesNotMatch(execute, /\.swapInstructions\(|router\.quote\(/, "no second way to build a route");
  const quote = source.slice(source.indexOf("async function handleQuotePrivateSwap("), source.indexOf("async function handleExecutePrivateSwap("));
  assert.ok(quote.indexOf("requireSwapVault(") > 0 && quote.indexOf("requireSwapVault(") < quote.indexOf("router.quote("));
});
