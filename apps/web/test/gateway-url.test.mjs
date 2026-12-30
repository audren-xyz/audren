import assert from "node:assert/strict";
import test from "node:test";
import { AudrenGatewayClient, GatewayClientError, HttpBoundsError, SolanaRpcClient, SolanaRpcHttpError } from "@audren-xyz/sdk";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { GatewayMismatchError, checkGatewayUrl, gatewayReported, explainOperationError, hasFinalText, linkedGatewayPrompt, resolveActiveGateway } =
  await loadLib("gateway-url");
const { InDoubtBlockError, PaymentNotCompletedError } = await loadLib("settlement");

test("Gateway address rule: https anywhere, http only on this machine, no credentials", () => {
  const ok = checkGatewayUrl("  https://Gateway.Example.com/relay/  ");
  assert.equal(ok.ok, true);
  assert.equal(ok.baseUrl, "https://gateway.example.com/relay");
  assert.equal(ok.origin, "https://gateway.example.com");
  assert.equal(ok.host, "gateway.example.com");

  assert.equal(checkGatewayUrl("http://localhost:8787").ok, true);
  assert.equal(checkGatewayUrl("http://127.0.0.1:8787").ok, true);
  assert.equal(checkGatewayUrl("https://gw.example:8443").host, "gw.example:8443");

  for (const bad of [
    "",
    "   ",
    "gateway.example.com",
    "http://gateway.example.com",
    "http://192.168.1.10:8787",
    "javascript:alert(1)",
    "ftp://gateway.example.com",
    "https://user:pass@gateway.example.com",
    "//gateway.example.com",
    "https://",
  ]) {
    const res = checkGatewayUrl(bad);
    assert.equal(res.ok, false, `must reject ${JSON.stringify(bad)}`);
    assert.ok(res.reason.length > 10, "a rejected address carries a reason to show under the field");
  }
});

test("Gateway text is labelled and stripped of control and direction-override characters", () => {
  assert.equal(gatewayReported("fee too low"), "Gateway reported: fee too low");
  const hostile = gatewayReported("ok\u202Eevil\u0000\n" + "x".repeat(500));
  assert.ok(hostile.startsWith("Gateway reported: ok"));
  assert.equal(/[\u0000-\u001f\u202a-\u202e]/.test(hostile), false);
  assert.ok(hostile.length < 280);
  assert.equal(gatewayReported(""), "Gateway reported: no details");
});

test("A gateway's error text is never interpreted as a Solana program error", () => {
  const programErrorText = explainOperationError(new Error("Transaction failed: Custom(7109)"));
  assert.match(programErrorText, /already spent/);

  const fromGateway = explainOperationError(new GatewayClientError(400, "REJECTED", "Custom(7109) error 7109 0x1bc5", undefined, "Custom(7109) error 7109 0x1bc5"));
  assert.equal(fromGateway, "The gateway answered with an error (HTTP 400). Gateway reported: Custom(7109) error 7109 0x1bc5");
  assert.equal(/already spent/.test(fromGateway), false);

  const quoted = "Gateway reported: error 7109 Custom(7109) (HTTP 500).";
  for (const error of [new PaymentNotCompletedError("Withdrawal of 5 USDC", quoted), new InDoubtBlockError(quoted, "may_still_land", [])]) {
    assert.equal(explainOperationError(error), error.message, "a message that quotes a gateway is shown as written");
  }
  assert.equal(explainOperationError(new GatewayMismatchError("Gateway reported: cluster 0x1bc5")), "Gateway reported: cluster 0x1bc5");

  const otherService = explainOperationError(new HttpBoundsError("timeout", "Jupiter did not answer within 15000 ms"));
  assert.equal(otherService, "Jupiter did not answer within 15000 ms.", "a swap venue's failure is named as the SDK names it");
});

test("Each rejected address gets the reason that applies to it", () => {
  assert.match(checkGatewayUrl("http://user@localhost:8787").reason, /username or password/);
  assert.match(checkGatewayUrl("http://[::1]:8787").reason, /http:\/\/localhost or http:\/\/127\.0\.0\.1/);
  assert.equal(checkGatewayUrl("http://127.0.0.1:8787").ok, true);
  assert.match(checkGatewayUrl("https://user:pw@gw.example").reason, /username or password/);
  assert.match(checkGatewayUrl("http://gw.example").reason, /only for localhost/);
  assert.match(checkGatewayUrl("https://gw.example/v1?key=abc").reason, /query string/);
  assert.match(checkGatewayUrl("https://gw.example/#frag").reason, /query string|fragment/);
  assert.match(checkGatewayUrl("ftp://gw.example").reason, /must use https/);
});

test("A custom gateway is in use only while the field shows the applied address", () => {
  const base = { defaultUrl: "https://gateway.audren.xyz", customDraft: "", customApplied: "" };
  assert.deepEqual(resolveActiveGateway({ ...base, route: "gateway" }), { url: "https://gateway.audren.xyz", thirdPartyHost: null });
  assert.deepEqual(resolveActiveGateway({ ...base, route: "direct" }), { url: null, thirdPartyHost: null });
  assert.deepEqual(resolveActiveGateway({ ...base, route: "custom" }), { url: null, thirdPartyHost: null }, "an empty field never falls back to the default gateway");

  const applied = { ...base, route: "custom", customDraft: "https://gw.example/", customApplied: "https://gw.example" };
  assert.deepEqual(resolveActiveGateway(applied), { url: "https://gw.example", thirdPartyHost: "gw.example" });
  assert.equal(resolveActiveGateway({ ...applied, customDraft: "https://gw.exampl" }).url, null, "an edited field is not in use until applied");
  assert.equal(resolveActiveGateway({ ...applied, customDraft: "gw.example" }).url, null, "an invalid field is never in use");
  assert.equal(resolveActiveGateway({ ...applied, customDraft: "http://gw.example", customApplied: "http://gw.example" }).url, null);
});

test("A gateway address from a link is only offered for confirmation, with its full address", () => {
  assert.deepEqual(linkedGatewayPrompt(null, null), { kind: "none" });
  assert.deepEqual(linkedGatewayPrompt("https://gw.example/relay/", null), { kind: "confirm", baseUrl: "https://gw.example/relay", host: "gw.example" });
  assert.equal(linkedGatewayPrompt("http://evil.example", null).kind, "rejected");
  assert.equal(linkedGatewayPrompt("javascript:alert(1)", null).kind, "rejected");
  assert.deepEqual(linkedGatewayPrompt("https://gw.example", "https://gw.example"), { kind: "none" }, "a dismissed link stays dismissed");
});

test("The wallet's own verdict on a malformed gateway answer is not labelled as gateway text", () => {
  const text = explainOperationError(new GatewayClientError(502, "GATEWAY_MALFORMED_RESPONSE", "Gateway returned a malformed response: quote.totalFeeAtomic"));
  assert.equal(text.startsWith("Gateway reported:"), false);
  assert.match(text, /not in the expected format/);
});

test("A gateway error is stated once, without the request path, and with the gateway's own words only when it sent any", () => {
  const bare = explainOperationError(new GatewayClientError(500, "HTTP_500", "Gateway POST /v1/relay/vault failed (500)."));
  assert.equal(bare, "The gateway answered with an error (HTTP 500).");

  const withBody = explainOperationError(new GatewayClientError(503, "HTTP_503", "Gateway POST /v1/relay/card failed (503): upstream busy", undefined, "upstream busy"));
  assert.equal(withBody, "The gateway answered with an error (HTTP 503). Gateway reported: upstream busy");

  const ownMessage = explainOperationError(new GatewayClientError(402, "FEE_TOO_LOW", "fee too low", undefined, "fee too low"));
  assert.equal(ownMessage, "The gateway answered with an error (HTTP 402). Gateway reported: fee too low");

  for (const text of [bare, withBody, ownMessage, explainOperationError(new GatewayClientError(404, "HTTP_404", "Gateway GET /v1/operations/abc failed (404)."))]) {
    assert.equal(/\/v1\//.test(text), false, "no internal route is shown");
    assert.equal((text.match(/HTTP \d+/g) ?? []).length, 1, "the status is said once");
    assert.equal(/failed \(\d+\)/.test(text), false);
  }
});

test("A gateway or an RPC that gave no answer is described as unreachable, not with the browser's fetch wording", async () => {
  const offline = async () => { throw new TypeError("Failed to fetch"); };
  const failure = (request) => request.then(() => assert.fail("must fail"), (e) => e);
  const unreachable = "could not be reached, or the connection dropped before it answered.";
  const gateway = new AudrenGatewayClient("https://gw.example", { fetch: offline });
  assert.equal(explainOperationError(await failure(gateway.quote({ operation: "card_pay", mint: "11111111111111111111111111111111" }))), `The gateway ${unreachable}`);
  assert.equal(explainOperationError(await failure(new SolanaRpcClient("https://rpc.example", { fetch: offline }).getSlot())), `Solana RPC ${unreachable}`);
  assert.equal(explainOperationError(new GatewayClientError(500, "HTTP_500", "Gateway POST /v1/relay/vault failed (500).")), "The gateway answered with an error (HTTP 500).");
});

test("An answer the wallet gave up on is described without the request path or the raw limit", () => {
  const relayTimeout = explainOperationError(new HttpBoundsError("timeout", "Gateway POST /v1/relay/vault did not answer within 180000 ms"));
  assert.equal(relayTimeout, "The gateway did not answer in time.");
  assert.equal(explainOperationError(new HttpBoundsError("timeout", "Gateway POST /v1/relay/card did not answer within 180000 ms")), "The gateway did not answer in time.");
  const tooLarge = explainOperationError(new HttpBoundsError("too_large", "Gateway response exceeds 262144 bytes"));
  assert.equal(tooLarge, "The gateway sent an answer larger than the wallet accepts, so the wallet ignored it.");
  const redirect = explainOperationError(new HttpBoundsError("redirect", "Gateway POST /v1/quote returned unexpected HTTP redirect (302)"));
  assert.equal(redirect, "The gateway answered with a redirect, which the wallet does not follow.");
  const rpc = explainOperationError(new HttpBoundsError("timeout", "Solana RPC getMultipleAccounts did not answer within 15000 ms"));
  assert.equal(rpc, "Solana RPC did not answer in time.");
  for (const text of [relayTimeout, tooLarge, redirect, rpc]) {
    assert.equal(/\/v1\/|\d{4,}|getMultipleAccounts/.test(text), false, text);
    assert.equal(text.startsWith("Gateway reported:"), false, "these are the wallet's own words");
  }
});

test("An HTTP error from the RPC endpoint is said as that, with the pause it asked for and without its method or body", () => {
  const limited = explainOperationError(new SolanaRpcHttpError(429, "Solana RPC getProgramAccounts HTTP 429: <html>Too Many Requests</html>", 12_000));
  assert.equal(limited, "Solana RPC is limiting requests (HTTP 429) after retries. It asked for a pause of 12 s. Refresh your Vault shortly.");
  assert.match(explainOperationError(new SolanaRpcHttpError(429, "Solana RPC getSlot HTTP 429: slow down")), /^Solana RPC is limiting requests \(HTTP 429\)[^0-9]*Refresh your Vault shortly/);
  assert.match(explainOperationError(new SolanaRpcHttpError(501, "Solana RPC getSlot HTTP 501")), /not connected to Solana for this network\. Its operator has to set an RPC endpoint\. Your funds are safe/);
  const down = explainOperationError(new SolanaRpcHttpError(503, "Solana RPC getSlot HTTP 503: error 7109 Custom(7109)"));
  assert.equal(down, "Solana RPC could not complete the request (HTTP 503).", "an error page is never read as a program error");
  for (const text of [limited, down]) assert.equal(/getProgramAccounts|getSlot|html|7109/.test(text), false);
  assert.equal(
    explainOperationError(new SolanaRpcHttpError(502, "upstream error")),
    "Solana RPC could not complete the request (HTTP 502).",
  );
  const expiredBh = explainOperationError(new Error("Solana RPC sendTransaction error (-32002): Transaction blockhash expired before broadcast"));
  assert.match(expiredBh, /blockhash expired before broadcast/i);
  assert.doesNotMatch(expiredBh, /no funds moved|retry/i);
  // Compound multi-step errors mentioning blockhash expiry must NOT be overwritten with a generic retry string.
  const compoundErr = explainOperationError(new Error("Funds moved to escrow, then Solana RPC sendTransaction error (-32002): blockhash expired"));
  assert.match(compoundErr, /Funds moved to escrow/);
});

test("A gateway link matching the selected network's exact default needs no custom route or third-party label", () => {
  for (const url of ["https://gateway.audren.xyz", "https://devnet-gateway.audren.xyz"]) {
    assert.equal(linkedGatewayPrompt(url + "/", null, url).kind, "none");
    assert.equal(linkedGatewayPrompt(url + "/relay", null, url).kind, "confirm");
    assert.equal(linkedGatewayPrompt("https://operator.example", null, url).kind, "confirm");
    const custom = { route: "custom", customDraft: url, customApplied: url, defaultUrl: url };
    assert.deepEqual(resolveActiveGateway(custom), { url, thirdPartyHost: null });
    assert.equal(resolveActiveGateway({ ...custom, customDraft: "" }).url, null);
  }
});

test("An unsupported fee token points to another route without repeating operator configuration", () => {
  const unpriced = new GatewayClientError(422, "UNPRICED_MINT", "not priced", undefined, "MINT_RATES_JSON");
  const message = explainOperationError(unpriced);
  assert.match(message, /another gateway/);
  assert.match(message, /SOL with Direct Self-Pay/);
  assert.doesNotMatch(message, /422|MINT_RATES_JSON/);
  assert.match(explainOperationError(new GatewayClientError(422, "OTHER", "other")), /HTTP 422/);
});

test("A payment that stopped before it left says so after the reason, and never after it was settled", () => {
  const wallet = readSource("components/DemoExperience.tsx");
  const report = wallet.slice(wallet.indexOf("function reportOperationError("), wallet.indexOf("async function readPlausibleSlot("));
  assert.match(report, /action && !hasFinalText\(e\) && !spendSettled\.current \? `\$\{explainOperationError\(e\)\} \$\{relayActionUndone\(action\)\}`/);
  assert.match(wallet, /if \(operationBusy && operationStartedAt\.current === null\) spendSettled\.current = false;/);
  // Whatever fails once the answer about the payment is there is not about the payment.
  for (const call of ["relayAndSettleTap(", "const settled = await relayAndSettleSpend("]) {
    const from = wallet.indexOf(call, wallet.indexOf("async function submitVaultSpend("));
    assert.match(wallet.slice(from, from + 6_500), /^[\s\S]*?\n      \}\);\n      spendSettled\.current = true;\n/, call);
  }
  for (const [name, final] of [["PaymentNotCompletedError", true], ["InDoubtBlockError", true], ["Error", false]]) {
    assert.equal(hasFinalText(Object.assign(new Error("x"), { name })), final, name);
  }
});
