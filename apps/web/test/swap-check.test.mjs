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
  TOKEN_2022_PROGRAM_ID,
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

const { SwapRouteFailure, awaitSwapResult, closedSwapText, planFailure, priceImpactText, routeCredit, swapDestinationRefusal, swapNoticeText, swapQuoteExpired, swapResult, swapRouteRequest } = await loadLib("swap-check");
const key = (fill) => base58Encode(new Uint8Array(32).fill(fill));
const NO_FEE = { bps: 0, max: 0n };
const nf1 = new Uint8Array(32).fill(77);
const escrowSalt = new Uint8Array(32).fill(78);
const USDC_ID = deriveAssetId(USDC_MINT, 6, 0);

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

test("A route is refused only when its test run delivers less than the agreed minimum, after the output's transfer fee", () => {
  const route = (testedOutAmount, minOut) => ({ quote: { minOut }, testedOutAmount });
  assert.equal(routeCredit(route(995n, 990n), NO_FEE, 990n), 995n, "what the test run delivered, not what was promised");
  // The price fell a little after the quote, and with it the minimum the new route names: 1 % below 607,050 instead of 607,966.
  assert.equal(routeCredit(route(607_050n, 600_980n), NO_FEE, 601_887n), 607_050n);
  assert.equal(routeCredit(route(990n, 980n), NO_FEE, 990n), 990n);
  assert.equal(routeCredit(route(989n, 980n), NO_FEE, 990n), null);
  // 5 %: 9,500 of the 10,000 that reach the escrow come into the Vault.
  const fee = { bps: 500, max: 1_000_000n };
  assert.equal(routeCredit(route(10_000n, 9_900n), fee, 9_500n), 9_500n);
  assert.equal(routeCredit(route(10_000n, 9_900n), fee, 9_501n), null);
});

test("The note a swap leaves says whether it completed or came back, and only this swap's own note counts", () => {
  const wallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(3));
  const [swap, other] = [1, 2].map(() => deriveDefiEphemeralRandom(wallet.spendSk, wallet.defiViewKey));
  const of = (...rhos) => swapResult(wallet, swap.defiNonce, rhos.map((rho, i) => ({ rho, amount: BigInt(i + 5) })));
  assert.equal(of(), null);
  assert.equal(of(other.dstRho, other.refundRho), null);
  assert.deepEqual(of(other.dstRho, swap.refundRho), { outcome: "returned", amount: 6n });
  assert.deepEqual(of(swap.dstRho), { outcome: "completed", amount: 5n });
  assert.deepEqual(of(swap.refundRho, swap.dstRho), { outcome: "completed", amount: 6n }, "a completed swap can return unused input as well");
  // After a reload the seed and the nonce on the ticket give the same cancel key again.
  const reopened = AudrenWallet.fromSeed(new Uint8Array(32).fill(3));
  assert.deepEqual(deriveTicketCancelKey(reopened.spendSk, swap.defiNonce), swap.cancelKey);
});

test("How a swap ended is read again until a note shows it, and an RPC that fails is no answer", async () => {
  const back = { outcome: "returned", amount: 990n };
  const answers = [new Error("offline"), null, back];
  let reads = 0;
  const read = async () => {
    const answer = answers[reads++];
    if (answer instanceof Error) throw answer;
    return answer;
  };
  assert.equal(await awaitSwapResult(read, { waitMs: 0 }), back);
  assert.equal(reads, 3);
  reads = 0;
  assert.equal(await awaitSwapResult(async () => (reads++, null), { tries: 4, waitMs: 0 }), "open", "Solana was read, and no note shows an end");
  assert.equal(reads, 4);
  assert.equal(await awaitSwapResult(async () => { throw new Error("offline"); }, { tries: 2, waitMs: 0 }), "unread", "no answer says nothing about the swap");
});

test("What came back from a swap is named as it arrived, not as it was sent", () => {
  const swap = { srcSymbol: "FEE", dstSymbol: "USDC" };
  // 100 FEE went in. The token took 1 % on the way into the escrow and again on the way back.
  assert.equal(closedSwapText(swap, { outcome: "returned", amount: 98_010_000n }, 6), "Your FEE → USDC swap did not go through. 98.01 FEE came back to your Vault.");
  assert.equal(closedSwapText(swap, { outcome: "completed", amount: 5n }, 6), "Your FEE → USDC swap completed. The USDC is in your Vault.");
  assert.match(closedSwapText(swap, { outcome: "returned", amount: 98_010_000n }, undefined), /Your FEE is back in your Vault\.$/, "without the decimals no amount is made up");
  assert.match(closedSwapText(swap, null, 6), /is closed\. Your balance shows the USDC if it completed, or your FEE if not\.$/);
  // Its record was discarded, and Solana never showed it.
  const unseen = closedSwapText({ ...swap, status: "prepared" }, null, 6);
  assert.match(unseen, /^Your FEE → USDC swap has expired\. The wallet never saw it open on Solana/);
  assert.doesNotMatch(unseen, /closed|completed/);
  assert.match(closedSwapText({ ...swap, status: "prepared" }, { outcome: "completed", amount: 5n }, 6), /swap completed/, "what the Vault shows comes first");
  const handler = readSource("components/DemoExperience.tsx").match(/async function handleExecutePrivateSwap[\s\S]*?\n  \}\n/)[0];
  assert.match(handler, /returnedText\(tokenLabel\(activeAsset\), result\.amount, activeAsset\.decimals\)/);
});

test("The notice about a swap says its escrow holds the funds only when Solana showed it open", () => {
  assert.match(swapNoticeText({ status: "open" }, false), /^holds the funds of this swap\. Cancel it/);
  for (const status of ["prepared", "submitted"]) {
    for (const unsettled of [true, false]) assert.doesNotMatch(swapNoticeText({ status }, unsettled), /holds the funds/);
    assert.match(swapNoticeText({ status }, true), /If the swap never opens, its funds have not moved\.$/);
  }
  assert.match(swapNoticeText({ status: "submitted" }, false), /^took the funds of this swap/);
  const unknown = swapNoticeText({ status: "prepared" }, false);
  assert.match(unknown, /^may not have opened/, "nobody watches the payment that opens it any more");
  assert.doesNotMatch(unknown, /took the funds|have not moved/);
  assert.match(swapNoticeText({ status: "open", failure: "The price moved." }, false), /What stopped it: The price moved\.$/);
});

const WSOL = { mint: WSOL_MINT, decimals: 9, tokenProgram: SPL_TOKEN_PROGRAM_ID, isToken2022: false, feeBps: 0 };

/** Solana behind this site's own RPC proxy, for swaps from `from` to USDC. Collects every body the upstream gets. */
function proxiedSolana({ paysOut, attester, from = WSOL } = {}) {
  const fromId = deriveAssetId(from.mint, from.decimals, 0);
  const standIn = vaultAuthPda(DEFAULT_PROGRAM_ID, 0, fromId).address;
  const out = associatedTokenAddress(standIn, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address;
  const leader = key(21);
  const input = associatedTokenAddress(standIn, from.mint, from.tokenProgram).address;
  const token = (mint, amount) => {
    const data = new Uint8Array(165);
    data.set(base58Decode(mint), 0);
    data.set(base58Decode(standIn), 32);
    new DataView(data.buffer).setBigUint64(64, amount, true);
    return data;
  };
  const mint = (decimals, feeBps = 0) => {
    const data = new Uint8Array(feeBps ? 278 : 82);
    data[44] = decimals;
    data[45] = 1;
    if (feeBps) {
      // The TransferFeeConfig extension with one fee for every epoch.
      const view = new DataView(data.buffer);
      data[165] = 1;
      view.setUint16(166, 1, true);
      view.setUint16(168, 108, true);
      for (const at of [170 + 80, 170 + 98]) view.setBigUint64(at, 1_000_000n, true);
      for (const at of [170 + 88, 170 + 106]) view.setUint16(at, feeBps, true);
    }
    return data;
  };
  const wire = (owner, data, lamports = 1) => ({ owner, lamports, executable: false, rentEpoch: 0, space: data.length, data: [Buffer.from(data).toString("base64"), "base64"] });
  const accounts = new Map([
    [assetVaultPda(DEFAULT_PROGRAM_ID, 0, fromId).address, wire(DEFAULT_PROGRAM_ID, assetVaultData(from))],
    [assetVaultPda(DEFAULT_PROGRAM_ID, 0, USDC_ID).address, wire(DEFAULT_PROGRAM_ID, assetVaultData({ mint: USDC_MINT, attester }))],
    [vaultAtaPda(DEFAULT_PROGRAM_ID, 0, fromId).address, wire(from.tokenProgram, token(from.mint, 10_000n))],
    [out, wire(SPL_TOKEN_PROGRAM_ID, token(USDC_MINT, 7n))],
    [from.mint, wire(from.tokenProgram, mint(from.decimals, from.feeBps))],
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
      simulateTransaction: () => ({ context, value: { err: null, logs: [], accounts: body.params[1].accounts.addresses.map((a) => (a === input ? wire(from.tokenProgram, token(from.mint, 0n)) : wire(SPL_TOKEN_PROGRAM_ID, token(USDC_MINT, 7n + paysOut)))) } }),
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

  const router = () => new AudrenSwapRouter(DEFAULT_PROGRAM_ID, { fetch: async () => new Response("", { status: 503 }), customAdapters: [adapter] });
  const limits = ({ maxAccounts, onlyDirectRoutes, amount, slippageBps, inputMint, outputMint }) => ({ maxAccounts, onlyDirectRoutes, amount, slippageBps, inputMint, outputMint });
  // A token that keeps 10 % of every transfer: 900 of 1,000 reach the escrow, so that is what a route is priced for.
  const feeToken = { mint: key(31), decimals: 9, tokenProgram: TOKEN_2022_PROGRAM_ID, isToken2022: true, feeBps: 1_000 };
  for (const [from, net] of [[WSOL, 1_000n], [feeToken, 900n]]) {
    asked.length = 0;
    const to = token(USDC_MINT);
    await router().quote({ ...swapRouteRequest(from, to, net, 100), provider: "honest", userAuthority: key(4) });
    await router().planPrivateSwap({ ...swapRouteRequest(from, to, 1_000n, 100), provider: "honest", epoch: 0, nf1, escrowSalt, rpc: proxiedSolana({ paysOut: 995n, from }).rpc });
    assert.equal(asked.length, 2);
    assert.ok(asked.every((req) => !req.onlyDirectRoutes), "routes through other tokens are welcome");
    assert.deepEqual(limits(asked[0]), limits(asked[1]));
    assert.equal(asked[1].amount, net);
  }

  const source = readSource("components/DemoExperience.tsx");
  assert.match(source, /router\.quote\(\{\s+\.\.\.swapRouteRequest\(activeAsset, dstAsset, netEscrowIn, /, "a quote is for what reaches the escrow");
  assert.match(source, /planPrivateSwap\(\{\s+\.\.\.swapRouteRequest\(activeAsset, dstAsset, swapQuote\.inAmount, /, "the plan takes the fee off itself");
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
    const ata = (mint, tokenProgram) => ({ pubkey: associatedTokenAddress(req.userAuthority, mint, tokenProgram).address, isSigner: false, isWritable: true });
    const remainingAccounts = [{ pubkey: req.userAuthority, isSigner: false, isWritable: false }, ata(req.quote.inputMint, req.inputTokenProgram), ata(USDC_MINT, req.outputTokenProgram)];
    return {
      venue: "honest", routerProgramId: JUPITER_V6_PROGRAM_ID, inputMint: req.quote.inputMint, outputMint: USDC_MINT, amountIn: req.quote.inAmount,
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

test("Cancel does not end a swap that the wallet never saw open", () => {
  const wallet = readSource("components/DemoExperience.tsx");
  const cancel = wallet.slice(wallet.indexOf("async function handleCancelSwap("), wallet.indexOf("async function handleWithdrawOrExit("));
  // What the swap left in the Vault comes first: that ends it, whatever its record says.
  assert.match(cancel, /if \(!result && \(unsettled \|\| swap\.status === "prepared"\)\) \{\n\s+return showDraftError\(/);
  assert.ok(cancel.indexOf("const result = swapResult(") < cancel.indexOf("if (!result && (unsettled") && cancel.indexOf("if (!result && (unsettled") < cancel.indexOf("await endSwap("));
});
