import assert from "node:assert/strict";
import test from "node:test";
import {
  AudrenSwapRouter,
  AudrenWallet,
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
  deriveDefiEphemeralRandom,
  deriveTicketCancelKey,
  hashRouterSpec,
  vaultAtaPda,
  vaultAuthPda,
} from "@audren-xyz/sdk";
import worker from "../dist/test-lib/worker/index.js";
import { assetVaultData } from "./helpers/accounts.mjs";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { SwapRouteFailure, awaitSwapResult, planFailure, priceImpactText, routeCredit, swapDestinationRefusal, swapQuoteExpired, swapResult, swapRouteRequest } = await loadLib("swap-check");
const key = (fill) => base58Encode(new Uint8Array(32).fill(fill));
const NO_FEE = { bps: 0, max: 0n };
const nf1 = new Uint8Array(32).fill(77);
const escrowSalt = new Uint8Array(32).fill(78);
const [WSOL_ID, USDC_ID] = [deriveAssetId(WSOL_MINT, 9, 0), deriveAssetId(USDC_MINT, 6, 0)];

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
  const route = (testedOutAmount, minOut) => ({ quote: { minOut }, testedOutAmount });
  assert.equal(routeCredit(route(995n, 990n), NO_FEE, 990n), 995n, "what the test run delivered, not what was promised");
  assert.equal(routeCredit(route(1_000n, 989n), NO_FEE, 990n), null);
  // 5 %: 9,900 reach the escrow at least, 9,405 the Vault.
  const fee = { bps: 500, max: 1_000_000n };
  assert.equal(routeCredit(route(10_000n, 9_900n), fee, 9_405n), 9_500n);
  assert.equal(routeCredit(route(10_000n, 9_900n), fee, 9_406n), null);
});

test("The note a swap leaves says whether it completed or came back, and only this swap's own note counts", () => {
  const wallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(3));
  const [swap, other] = [1, 2].map(() => deriveDefiEphemeralRandom(wallet.spendSk, wallet.defiViewKey));
  const of = (...rhos) => swapResult(wallet, swap.defiNonce, rhos.map((rho) => ({ rho })));
  assert.equal(of(), null);
  assert.equal(of(other.dstRho, other.refundRho), null);
  assert.equal(of(other.dstRho, swap.refundRho), "returned");
  assert.equal(of(swap.dstRho), "completed");
  assert.equal(of(swap.refundRho, swap.dstRho), "completed", "a completed swap can return unused input as well");
  // After a reload the seed and the nonce on the ticket give the same cancel key again.
  const reopened = AudrenWallet.fromSeed(new Uint8Array(32).fill(3));
  assert.deepEqual(deriveTicketCancelKey(reopened.spendSk, swap.defiNonce), swap.cancelKey);
});

test("How a swap ended is read again until a note shows it, and an RPC that fails is no answer", async () => {
  const answers = [new Error("offline"), null, "returned", "completed"];
  let reads = 0;
  const read = async () => {
    const answer = answers[reads++];
    if (answer instanceof Error) throw answer;
    return answer;
  };
  assert.equal(await awaitSwapResult(read, { waitMs: 0 }), "returned");
  assert.equal(reads, 3);
  reads = 0;
  assert.equal(await awaitSwapResult(async () => (reads++, null), { tries: 4, waitMs: 0 }), null, "unknown stays unknown");
  assert.equal(reads, 4);
});

/** Solana behind this site's own RPC proxy. Collects every body the upstream gets. */
function proxiedSolana({ paysOut, attester } = {}) {
  const standIn = vaultAuthPda(DEFAULT_PROGRAM_ID, 0, WSOL_ID).address;
  const out = associatedTokenAddress(standIn, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address;
  const leader = key(21);
  const token = (mint, amount) => {
    const data = new Uint8Array(165);
    data.set(base58Decode(mint), 0);
    data.set(base58Decode(standIn), 32);
    new DataView(data.buffer).setBigUint64(64, amount, true);
    return data;
  };
  const mint = (decimals) => {
    const data = new Uint8Array(82);
    data[44] = decimals;
    data[45] = 1;
    return data;
  };
  const wire = (owner, data, lamports = 1) => ({ owner, lamports, executable: false, rentEpoch: 0, space: data.length, data: [Buffer.from(data).toString("base64"), "base64"] });
  const accounts = new Map([
    [assetVaultPda(DEFAULT_PROGRAM_ID, 0, WSOL_ID).address, wire(DEFAULT_PROGRAM_ID, assetVaultData({ mint: WSOL_MINT, decimals: 9 }))],
    [assetVaultPda(DEFAULT_PROGRAM_ID, 0, USDC_ID).address, wire(DEFAULT_PROGRAM_ID, assetVaultData({ mint: USDC_MINT, attester }))],
    [vaultAtaPda(DEFAULT_PROGRAM_ID, 0, WSOL_ID).address, wire(SPL_TOKEN_PROGRAM_ID, token(WSOL_MINT, 10_000n))],
    [out, wire(SPL_TOKEN_PROGRAM_ID, token(USDC_MINT, 7n))],
    [WSOL_MINT, wire(SPL_TOKEN_PROGRAM_ID, mint(9))],
    [USDC_MINT, wire(SPL_TOKEN_PROGRAM_ID, mint(6))],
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
  await router().planPrivateSwap({ ...request, provider: "honest", epoch: 0, nf1, escrowSalt, rpc: proxiedSolana({ paysOut: 995n }).rpc });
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
      .planPrivateSwap({ ...request, provider: "honest", epoch: 0, nf1, escrowSalt, rpc: proxiedSolana({ paysOut: 995n }).rpc })
      .catch((e) => { throw planFailure(e); });
  assert.equal((await planThrough(false)).testedOutAmount, 995n);
  await assert.rejects(planThrough(true), (e) => {
    assert.ok(e instanceof SwapRouteFailure);
    assert.match(e.message, /Nothing was sent and your funds have not moved/);
    return true;
  });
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
    epoch: 0, nf1, escrowSalt, provider: "honest", inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: 1_000n, slippageBps: 100,
    inputTokenProgram: SPL_TOKEN_PROGRAM_ID, outputTokenProgram: SPL_TOKEN_PROGRAM_ID, requireNoIntermediateEscrowAtas: true, verifySettlementTxFit: true, rpc,
  });

test("The site's RPC proxy relays the SDK's test run of a route, and what it relays names neither the swap's escrow nor its note", async () => {
  const solana = proxiedSolana({ paysOut: 995n });
  const planned = await plan(solana.rpc);
  assert.equal(planned.testedOutAmount, 995n);
  assert.ok(solana.statuses.length > 0 && solana.statuses.every((s) => s === 200), JSON.stringify(solana.statuses));
  assert.ok(solana.seen.some((b) => b.method === "simulateTransaction") && solana.seen.some((b) => b.method === "getSlotLeader"));

  const escrow = planned.escrowAuthority.address;
  const secrets = [escrow, ...[WSOL_MINT, USDC_MINT].map((m) => associatedTokenAddress(escrow, m, SPL_TOKEN_PROGRAM_ID).address), base58Encode(nf1), base58Encode(escrowSalt)];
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
  const execute = source.slice(source.indexOf("async function handleExecutePrivateSwap("), source.indexOf("async function settlementPages("));
  const order = ["swapQuoteExpired(", "deriveDefiEphemeralRandom(", "findSwapVault(", ".planPrivateSwap(", "routeCredit(", "openDirectBurner("].map((step) => execute.indexOf(step));
  assert.ok(order.every((at, i) => at > 0 && (i === 0 || at > order[i - 1])), `steps out of order: ${order}`);
  assert.match(execute, /planPrivateSwap\(\{[^}]*\n\s+rpc,\n/);
  assert.doesNotMatch(execute, /\.swapInstructions\(|router\.quote\(/, "no second way to build a route");
  const quote = source.slice(source.indexOf("async function handleQuotePrivateSwap("), source.indexOf("async function handleExecutePrivateSwap("));
  assert.ok(quote.indexOf("findSwapVault(") > 0 && quote.indexOf("findSwapVault(") < quote.indexOf("router.quote("));
});

test("A swap that fails is cancelled in the same session, tried again without its aggregator, and can be cancelled by hand at any time", () => {
  const source = readSource("components/DemoExperience.tsx");
  const between = (from, to) => source.slice(source.indexOf(from), source.indexOf(to));
  const flow = between("async function executeDirectSelfPay(", "async function submitVaultSpend(");
  assert.match(flow, /catch \(stepError\) \{[\s\S]*params\.undoSteps[\s\S]*throw stepError;/);

  const execute = between("async function handleExecutePrivateSwap(", "async function settlementPages(");
  const undo = execute.slice(execute.indexOf("undoSteps: async"));
  // The settlement can have landed although its confirmation got lost: then there is nothing to cancel.
  assert.ok(undo.indexOf("swapResult(") > 0 && undo.indexOf("swapResult(") < undo.indexOf("cancelSwapInstructions("));
  assert.match(undo, /cancelSwapInstructions\(burnerPayer, tktRec, \{ escrowSalt, cancelKey \}, live\)/);
  assert.match(undo, /requoteWithout\(swapQuote\.provider\)/);
  assert.match(execute, /e instanceof SwapRouteFailure\) \{\s*const next = await requoteWithout\(swapQuote\.provider\)/, "a route that fails its test run is replaced as well");
  assert.match(between("async function requoteWithout(", "async function handleExecutePrivateSwap("), /handleQuotePrivateSwap\(\{ venue: "auto", without \}\)/);
  assert.match(between("async function handleQuotePrivateSwap(", "async function handleExecutePrivateSwap("), /excludeProviders: ask\.without,/);

  const cancel = between("async function handleCancelSwap(", "// TAB 6: PUBLIC WITHDRAWAL");
  assert.match(cancel, /wallet\.ticketCancelKey\(open\.ticket\)/);
  assert.doesNotMatch(cancel, /expirySlot|getSlot/, "nothing waits for the expiry");
});
