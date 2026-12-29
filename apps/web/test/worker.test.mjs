import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { loadLib } from "./helpers/load-lib.mjs";
import worker from "../dist/test-lib/worker/index.js";

test("Web Cloudflare Worker: allowlists getBlockHeight on mainnet/devnet RPC proxy and never marks 404 /wasm/ as immutable application/wasm", async () => {
  const origFetch = globalThis.fetch;
  const forwarded = [];
  globalThis.fetch = async (url, init) => {
    forwarded.push({ url: String(url), body: String(init?.body ?? "") });
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: 1001 }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };

  const env = {
    MAINNET_RPC_URL: "https://upstream-mainnet.test",
    DEVNET_RPC_URL: "https://upstream-devnet.test",
    ASSETS: {
      async fetch(req) {
        const u = new URL(req.url);
        if (u.pathname === "/wasm/audren_prover.wasm") {
          return new Response(new Uint8Array([0, 97, 115, 109]), {
            status: 200,
            headers: { "content-type": "application/octet-stream" },
          });
        }
        if (u.pathname === "/llms.txt" || u.pathname === "/llms-full.txt") {
          return new Response("# Audren", { status: 200 });
        }
        if (u.pathname === "/manifest.webmanifest") {
          return new Response("{}", { status: 200 });
        }
        return new Response("Not Found", {
          status: 404,
          headers: { "content-type": "text/plain; charset=utf-8" },
        });
      },
    },
  };

  const sameOriginRpcHeaders = {
    "content-type": "application/json",
    "sec-fetch-site": "same-origin",
  };
  const syntheticReclaimOwner = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU";

  try {
    // 0. Bare non-browser curl (missing Origin & Sec-Fetch-Site) to /api/rpc/* MUST fail closed with 403
    const bareRpc = await worker.fetch(
      new Request("https://audren.xyz/api/rpc/mainnet", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getSlot", params: [] }),
      }),
      env,
    );
    assert.equal(bareRpc.status, 403, "Bare curl to /api/rpc/mainnet must be rejected with 403");

    // 1. Both /api/rpc/mainnet and /api/rpc/devnet MUST allow getBlockHeight (required by Direct Self-Pay recovery!)
    for (const [path, expectedUpstream] of [
      ["/api/rpc/mainnet", "https://upstream-mainnet.test"],
      ["/api/rpc/devnet", "https://upstream-devnet.test"],
    ]) {
      const res = await worker.fetch(
        new Request(`https://audren.xyz${path}`, {
          method: "POST",
          headers: sameOriginRpcHeaders,
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getBlockHeight", params: [{ commitment: "confirmed" }] }),
        }),
        env,
      );
      assert.equal(res.status, 200, `${path} must allow getBlockHeight`);
      const body = await res.json();
      assert.equal(body.result, 1001);
      assert.equal(forwarded[forwarded.length - 1].url, expectedUpstream);
    }

    // 1b. Duplicate-key JSON smuggling MUST be neutralized by forwarding re-serialized JSON.stringify(parsed)
    const dupRes = await worker.fetch(
      new Request("https://audren.xyz/api/rpc/mainnet", {
        method: "POST",
        headers: sameOriginRpcHeaders,
        body: '{"jsonrpc":"2.0","id":1,"method":"getProgramAccounts","method":"getSlot","params":[]}',
      }),
      env,
    );
    assert.equal(dupRes.status, 200);
    assert.equal(forwarded[forwarded.length - 1].body.includes("getProgramAccounts"), false, "Upstream must receive normalized JSON without smuggled duplicate key");

    // 2. Arbitrary / unscoped getProgramAccounts MUST still fail closed with 403
    for (const badBody of [
      { jsonrpc: "2.0", id: 1, method: "getProgramAccounts", params: [] },
      {
        jsonrpc: "2.0",
        id: 1,
        method: "getProgramAccounts",
        params: [
          "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
          { encoding: "base64", filters: [{ dataSize: 288 }, { memcmp: { offset: 0, bytes: "Bvp8mj7wjb6" } }] },
        ],
      },
      {
        jsonrpc: "2.0",
        id: 1,
        method: "getProgramAccounts",
        params: [
          "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt",
          { encoding: "base64", filters: [{ dataSize: 288 }] },
        ],
      },
      {
        jsonrpc: "2.0",
        id: 1,
        method: "getProgramAccounts",
        params: [
          "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt",
          { encoding: "jsonParsed", filters: [{ dataSize: 288 }, { memcmp: { offset: 0, bytes: "Bvp8mj7wjb6" } }] },
        ],
      },
    ]) {
      const denied = await worker.fetch(
        new Request("https://audren.xyz/api/rpc/mainnet", {
          method: "POST",
          headers: sameOriginRpcHeaders,
          body: JSON.stringify(badBody),
        }),
        env,
      );
      assert.equal(denied.status, 403, `Unscoped getProgramAccounts must be rejected: ${JSON.stringify(badBody)}`);
    }

    // 2b. Strictly scoped AUDRCRD1 (288 B) and AUDRTKT1 (480 B) discovery queries MUST be allowed (200)
    for (const goodBody of [
      {
        jsonrpc: "2.0",
        id: 1,
        method: "getProgramAccounts",
        params: [
          "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt",
          {
            encoding: "base64",
            commitment: "confirmed",
            filters: [{ dataSize: 288 }, { memcmp: { offset: 0, bytes: "Bvp8mj7wjb6" } }],
          },
        ],
      },
      {
        jsonrpc: "2.0",
        id: 1,
        method: "getProgramAccounts",
        params: [
          "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt",
          {
            encoding: "base64",
            commitment: "confirmed",
            filters: [
              { dataSize: 288 },
              { memcmp: { offset: 0, bytes: "Bvp8mj7wjb6" } },
              { memcmp: { offset: 176, bytes: syntheticReclaimOwner } },
            ],
          },
        ],
      },
      {
        jsonrpc: "2.0",
        id: 1,
        method: "getProgramAccounts",
        params: [
          "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt",
          {
            encoding: "base64",
            commitment: "confirmed",
            filters: [{ dataSize: 480 }, { memcmp: { offset: 0, bytes: "Bvp8mjZ7CE4" } }],
          },
        ],
      },
    ]) {
      const okGpa = await worker.fetch(
        new Request("https://audren.xyz/api/rpc/mainnet", {
          method: "POST",
          headers: sameOriginRpcHeaders,
          body: JSON.stringify(goodBody),
        }),
        env,
      );
      assert.equal(okGpa.status, 200, `Scoped Audren discovery gPA must be allowed: ${JSON.stringify(goodBody)}`);
    }

    // 3. The prover under the URL that names its content gets immutable + application/wasm
    const okWasm = await worker.fetch(new Request("https://audren.xyz/wasm/audren_prover.wasm?v=5d7666e2"), env);
    assert.equal(okWasm.status, 200);
    assert.equal(okWasm.headers.get("cache-control"), "public, max-age=31536000, immutable");
    assert.equal(okWasm.headers.get("content-type"), "application/wasm");

    // 4. Missing 404 /wasm/missing.wasm MUST NOT get immutable cache-control or application/wasm!
    const missingWasm = await worker.fetch(new Request("https://audren.xyz/wasm/missing.wasm"), env);
    assert.equal(missingWasm.status, 404);
    assert.notEqual(missingWasm.headers.get("cache-control"), "public, max-age=31536000, immutable");
    assert.notEqual(missingWasm.headers.get("content-type"), "application/wasm");

    // 5. /llms.txt, /llms-full.txt & /manifest.webmanifest receive canonical UTF-8 content-types & CSP header
    for (const p of ["/llms.txt", "/llms-full.txt"]) {
      const r = await worker.fetch(new Request(`https://audren.xyz${p}`), env);
      assert.equal(r.status, 200);
      assert.equal(r.headers.get("content-type"), "text/plain; charset=utf-8");
      const csp = r.headers.get("content-security-policy") ?? "";
      assert.match(csp, /frame-ancestors 'none'/);
      assert.match(csp, /https:\/\/static\.cloudflareinsights\.com/);
      assert.match(csp, /http:\/\/localhost:\*/);
      assert.match(csp, /http:\/\/127\.0\.0\.1:\*/);
    }
    const man = await worker.fetch(new Request("https://audren.xyz/manifest.webmanifest"), env);
    assert.equal(man.status, 200);
    assert.equal(man.headers.get("content-type"), "application/manifest+json; charset=utf-8");

    // 6. Cross-origin requests to /api/rpc/* and /api/jupiter/* MUST be rejected with 403
    const crossRpc = await worker.fetch(
      new Request("https://audren.xyz/api/rpc/mainnet", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "https://evil.example" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getSlot", params: [] }),
      }),
      env,
    );
    assert.equal(crossRpc.status, 403);
    const crossJup = await worker.fetch(
      new Request("https://audren.xyz/api/jupiter/quote?inputMint=a&outputMint=b&amount=1", {
        method: "GET",
        headers: { origin: "https://evil.example" },
      }),
      env,
    );
    assert.equal(crossJup.status, 403);

    // 7. Multi-aggregator /api/swap/providers + bloXroute/Titan/DFlow/OKX proxies, strict browser same-origin & query allowlist
    const provRes = await worker.fetch(new Request("https://audren.xyz/api/swap/providers"), env);
    assert.equal(provRes.status, 200);
    const provJson = await provRes.json();
    assert.deepEqual(provJson.providers, {
      jupiter: true,
      bloxroute: true,
      titan: false,
      dflow: false,
      okx: false,
    });
    assert.equal(provJson.bloxrouteMode, "public-testing");

    const sameOriginBrowserHeaders = { "sec-fetch-site": "same-origin" };

    // Bare non-browser curl (missing Origin & Sec-Fetch-Site) MUST fail closed with 403 on aggregator proxies!
    for (const p of [
      "/api/bloxroute/swap-instructions?inputMint=a&outputMint=b&amount=1",
      "/api/titan/quote/swap?inputMint=a",
      "/api/dflow/quote?inputMint=a",
      "/api/okx/swap-instruction?chainIndex=501&amount=1",
    ]) {
      const bareCurl = await worker.fetch(new Request(`https://audren.xyz${p}`), env);
      assert.equal(bareCurl.status, 403, `Bare curl to ${p} must be rejected with 403`);
    }

    // Unconfigured keyed aggregators fail cleanly with 503 for same-origin browser calls
    for (const p of [
      "/api/titan/quote/swap?inputMint=a",
      "/api/dflow/quote?inputMint=a",
      "/api/okx/swap-instruction?chainIndex=501&amount=1",
    ]) {
      const r503 = await worker.fetch(new Request(`https://audren.xyz${p}`, { headers: sameOriginBrowserHeaders }), env);
      assert.equal(r503.status, 503, `${p} must return 503 when unconfigured`);
    }

    // Unknown query parameters MUST be rejected with 400 (prevents arbitrary query injection / HMAC signing)
    const badParamBlox = await worker.fetch(
      new Request("https://audren.xyz/api/bloxroute/swap-instructions?inputMint=a&evilParam=1", {
        headers: sameOriginBrowserHeaders,
      }),
      env,
    );
    assert.equal(badParamBlox.status, 400);

    // Same-origin browser bloXroute proxies cleanly to api-dev.blox.ag, and cross-origin is rejected with 403
    const bloxRes = await worker.fetch(
      new Request("https://audren.xyz/api/bloxroute/swap-instructions?inputMint=a&outputMint=b&amount=1", {
        headers: sameOriginBrowserHeaders,
      }),
      env,
    );
    assert.equal(bloxRes.status, 200);
    assert.match(forwarded[forwarded.length - 1].url, /^https:\/\/api-dev\.blox\.ag\/v1\/swap-instructions\?/);
    const crossBlox = await worker.fetch(
      new Request("https://audren.xyz/api/bloxroute/swap-instructions?inputMint=a", {
        headers: { origin: "https://evil.example" },
      }),
      env,
    );
    assert.equal(crossBlox.status, 403);

    // Configured OKX / Titan / DFlow / production bloXroute report production mode & require strict same-origin browser headers
    const keyedEnv = {
      ...env,
      BLOXROUTE_AUTH_HEADER: "bt",
      TITAN_API_KEY: "tk",
      DFLOW_API_KEY: "dk",
      OKX_API_KEY: "ok",
      OKX_SECRET_KEY: "os",
      OKX_PASSPHRASE: "op",
    };
    const keyedProv = await (await worker.fetch(new Request("https://audren.xyz/api/swap/providers"), keyedEnv)).json();
    assert.deepEqual(keyedProv.providers, {
      jupiter: true,
      bloxroute: true,
      titan: true,
      dflow: true,
      okx: true,
    });
    assert.equal(keyedProv.bloxrouteMode, "production");

    const bareKeyedOkx = await worker.fetch(
      new Request("https://audren.xyz/api/okx/swap-instruction?chainIndex=501&amount=1"),
      keyedEnv,
    );
    assert.equal(bareKeyedOkx.status, 403, "Bare curl MUST NOT get OKX HMAC signatures");

    const badParamOkx = await worker.fetch(
      new Request("https://audren.xyz/api/okx/swap-instruction?chainIndex=501&inject=evil", {
        headers: sameOriginBrowserHeaders,
      }),
      keyedEnv,
    );
    assert.equal(badParamOkx.status, 400);

    const okxRes = await worker.fetch(
      new Request("https://audren.xyz/api/okx/swap-instruction?chainIndex=501&amount=1", {
        headers: sameOriginBrowserHeaders,
      }),
      keyedEnv,
    );
    assert.equal(okxRes.status, 200);
    assert.match(forwarded[forwarded.length - 1].url, /^https:\/\/web3\.okx\.com\/api\/v6\/dex\/aggregator\/swap-instruction\?/);
  } finally {
    globalThis.fetch = origFetch;
  }
});

// ---------------------------------------------------------------------------------------------
// Bounds on what an /api/* caller can make this deployment and its upstreams do
// ---------------------------------------------------------------------------------------------

const ORIGIN = "https://audren.xyz";
const sameOrigin = { "content-type": "application/json", "sec-fetch-site": "same-origin" };
const KEY_A = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU";
const KEY_B = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const PROGRAM = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";
const SIG = "5".repeat(88);
const TX_B64 = Buffer.from(new Uint8Array(300).fill(7)).toString("base64");
const SLOT_CALL = { jsonrpc: "2.0", id: 1, method: "getSlot", params: [] };
const MINUTE = 60_000;

function baseEnv(extra = {}) {
  return {
    MAINNET_RPC_URL: "https://upstream-mainnet.test",
    DEVNET_RPC_URL: "https://upstream-devnet.test",
    ASSETS: { async fetch() { return new Response("Not Found", { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } }); } },
    ...extra,
  };
}

function rpcRequest(body, headers = {}) {
  return new Request(`${ORIGIN}/api/rpc/mainnet`, {
    method: "POST",
    headers: { ...sameOrigin, ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

async function withFetch(mock, fn) {
  const orig = globalThis.fetch;
  globalThis.fetch = mock;
  try {
    return await fn();
  } finally {
    globalThis.fetch = orig;
  }
}

const okUpstream = (calls) => async (url, init) => {
  calls.push({ url: String(url), init, body: init?.body ? JSON.parse(String(init.body)) : null });
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: 1 }), { status: 200 });
};

/** Freezes `Date.now()` inside one rate-limit window so a test never straddles a minute boundary. */
function freezeClock(t, windowIndex) {
  t.mock.timers.enable({ apis: ["Date"], now: windowIndex * MINUTE + 1_000 });
}

const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58(bytes) {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros += 1;
  let value = 0n;
  for (const b of bytes) value = value * 256n + BigInt(b);
  let out = "";
  for (; value > 0n; value /= 58n) out = BASE58[Number(value % 58n)] + out;
  return "1".repeat(zeros) + out;
}

/**
 * An upstream response body that behaves like a real one: it is produced chunk by chunk as the
 * consumer pulls, counts what it has handed over, and fails when the request's signal aborts.
 */
function upstreamBody(init, { chunks, chunkBytes = 64 * 1024, stallAfter = Infinity }) {
  const state = { produced: 0, aborted: false };
  const stream = new ReadableStream({
    start(controller) {
      init.signal.addEventListener("abort", () => {
        state.aborted = true;
        try { controller.error(new DOMException("aborted", "AbortError")); } catch { /* already closed */ }
      });
    },
    pull(controller) {
      if (state.produced >= stallAfter) return new Promise(() => {});
      if (state.produced >= chunks) { controller.close(); return undefined; }
      state.produced += 1;
      controller.enqueue(new Uint8Array(chunkBytes).fill(0x20));
      return undefined;
    },
  }, { highWaterMark: 0 });
  return { state, stream };
}

/** Lets pending promise reactions and immediates run without advancing mocked timers. */
const settle = async () => { for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r)); };
const outcome = (promise) => Promise.race([promise.then(() => "resolved", () => "rejected"), settle().then(() => "pending")]);

test("/api/* is rate limited per client address (IPv6 by /64) before any upstream work, and a 429 says when the budget returns", async (t) => {
  freezeClock(t, 10);
  const calls = [];
  await withFetch(okUpstream(calls), async () => {
    const env = baseEnv();
    const call = (ip) => worker.fetch(rpcRequest(SLOT_CALL, { "cf-connecting-ip": ip }), env);

    // 300 requests per minute for the whole /64, however many addresses inside it are used.
    for (let i = 0; i < 300; i++) {
      const r = await call(`2001:db8:77:1::${(i + 1).toString(16)}`);
      assert.equal(r.status, 200, `request ${i + 1} within the limit`);
    }
    const forwardedAtLimit = calls.length;
    const limited = await call("2001:db8:77:1:ffff:ffff:ffff:ffff");
    assert.equal(limited.status, 429);
    assert.equal(limited.headers.get("retry-after"), "59", "the window began one second ago, so the budget returns in 59 s");
    assert.equal(limited.headers.get("x-content-type-options"), "nosniff");
    assert.equal(calls.length, forwardedAtLimit, "a limited request is refused before it reaches the upstream");
    assert.equal((await call("2001:db8:77:2::1")).status, 200, "a different /64 has its own budget");
    assert.equal((await call("198.51.100.20")).status, 200);

    // The hint counts down with the window and never reaches zero.
    t.mock.timers.setTime(10 * MINUTE + 45_200);
    assert.equal((await call("2001:db8:77:1::1")).headers.get("retry-after"), "15");
    t.mock.timers.setTime(10 * MINUTE + 59_999);
    assert.equal((await call("2001:db8:77:1::1")).headers.get("retry-after"), "1");
    t.mock.timers.setTime(11 * MINUTE);
    assert.equal((await call("2001:db8:77:1::1")).status, 200, "the next minute starts a fresh budget");

    // Static assets are not part of the API budget.
    t.mock.timers.setTime(12 * MINUTE + 1_000);
    for (let i = 0; i < 300; i++) await call("2001:db8:77:1::1");
    const asset = await worker.fetch(new Request(`${ORIGIN}/llms.txt`, { headers: { "cf-connecting-ip": "2001:db8:77:1::1" } }), env);
    assert.notEqual(asset.status, 429);

    // With the Workers Rate Limiting binding, the binding decides, keyed the same way. It does not
    // say when a key recovers, so its whole period is reported.
    const bindingKeys = [];
    const bound = baseEnv({ API_RATE_LIMITER: { async limit({ key }) { bindingKeys.push(key); return { success: key !== "v6:2001:db8:99:1" }; } } });
    const viaBinding = (ip) => worker.fetch(rpcRequest(SLOT_CALL, { "cf-connecting-ip": ip }), bound);
    const refusedByBinding = await viaBinding("2001:db8:99:1::5");
    assert.equal(refusedByBinding.status, 429);
    assert.equal(refusedByBinding.headers.get("retry-after"), "60");
    assert.equal((await viaBinding("2001:db8:99:1:abcd::6")).status, 429);
    assert.equal((await viaBinding("203.0.113.44")).status, 200);
    assert.deepEqual(bindingKeys, ["v6:2001:db8:99:1", "v6:2001:db8:99:1", "v4:203.0.113.44"]);

    // A failing binding does not lift the limit: the in-isolate limiter takes over.
    const broken = baseEnv({ API_RATE_LIMITER: { async limit() { throw new Error("binding unavailable"); } } });
    for (let i = 0; i < 300; i++) {
      await worker.fetch(rpcRequest(SLOT_CALL, { "cf-connecting-ip": "198.51.100.99" }), broken);
    }
    const afterBroken = await worker.fetch(rpcRequest(SLOT_CALL, { "cf-connecting-ip": "198.51.100.99" }), broken);
    assert.equal(afterBroken.status, 429);
  });
});

test("Requests another website makes from a visitor's browser are refused before the limiter and never spend the visitor's budget", async (t) => {
  freezeClock(t, 14);
  const calls = [];
  await withFetch(okUpstream(calls), async () => {
    const env = baseEnv();
    const VISITOR = "203.0.113.80";
    const own = () => worker.fetch(rpcRequest(SLOT_CALL, { "cf-connecting-ip": VISITOR }), env);
    // What a hostile page can send: no-cors fetches, images and form posts to any /api path, marked cross-site by the browser.
    const hostile = (path, init = {}) =>
      worker.fetch(new Request(`${ORIGIN}${path}`, { ...init, headers: { "cf-connecting-ip": VISITOR, "sec-fetch-site": "cross-site", ...(init.headers ?? {}) } }), env);

    assert.equal((await own()).status, 200);
    const statuses = {};
    for (let i = 0; i < 1_000; i++) {
      const r = await hostile(i % 3 === 0 ? "/api/x" : i % 3 === 1 ? "/api/swap/providers" : "/api/rpc/mainnet", i % 3 === 2 ? { method: "POST", body: "{}", headers: { origin: "https://evil.example" } } : {});
      statuses[r.status] = (statuses[r.status] ?? 0) + 1;
      if (r.status === 429) assert.equal(r.headers.get("retry-after"), "59");
    }
    assert.deepEqual(statuses, { 403: 300, 429: 700 }, "refused requests have a budget of their own and are cut off once it is spent");
    assert.equal(calls.length, 1, "none of them reached an upstream");

    // The visitor's wallet still has its whole budget: 299 more requests this minute.
    for (let i = 0; i < 299; i++) {
      const r = await own();
      if (r.status !== 200) assert.fail(`the visitor's own request ${i + 2} must be served, got ${r.status}`);
    }
    assert.equal((await own()).status, 429);

    // The binding sees refused requests under their own key.
    const bindingKeys = [];
    const bound = baseEnv({ API_RATE_LIMITER: { async limit({ key }) { bindingKeys.push(key); return { success: true }; } } });
    await worker.fetch(new Request(`${ORIGIN}/api/x`, { headers: { "cf-connecting-ip": "2001:db8:5::9", "sec-fetch-site": "cross-site" } }), bound);
    await worker.fetch(rpcRequest(SLOT_CALL, { "cf-connecting-ip": "2001:db8:5::9" }), bound);
    assert.deepEqual(bindingKeys, ["refused:v6:2001:db8:5:0", "v6:2001:db8:5:0"]);
  });
});

test("Each /api route admits only this site's own pages: Origin and Sec-Fetch-Site decide, and neither header alone can be forged around the other", async () => {
  const calls = [];
  await withFetch(okUpstream(calls), async () => {
    const env = baseEnv();
    let client = 0;
    const send = (path, method, headers, body) => {
      client += 1;
      return worker.fetch(new Request(`${ORIGIN}${path}`, { method, headers: { "cf-connecting-ip": `100.70.${client >> 8}.${client & 0xff}`, ...headers }, body }), env);
    };
    // [headers, admitted to a credentialed route (RPC), admitted to an open route (provider list, unknown path)]
    const cases = [
      [{ "sec-fetch-site": "same-origin" }, true, true],
      [{ origin: ORIGIN }, true, true],
      [{ origin: ORIGIN, "sec-fetch-site": "same-origin" }, true, true],
      [{ "sec-fetch-site": "none" }, false, true],
      [{}, false, true],
      [{ "sec-fetch-site": "same-site" }, false, false],
      [{ "sec-fetch-site": "cross-site" }, false, false],
      [{ origin: "null" }, false, false],
      [{ origin: "null", "sec-fetch-site": "same-origin" }, false, false],
      [{ origin: "https://evil.example", "sec-fetch-site": "same-origin" }, false, false],
      [{ origin: ORIGIN, "sec-fetch-site": "cross-site" }, false, false],
      [{ origin: ORIGIN, "sec-fetch-site": "same-site" }, false, false],
      [{ origin: "https://audren.xyz.evil.example" }, false, false],
      [{ origin: "http://audren.xyz" }, false, false],
      [{ origin: "https://app.audren.xyz", "sec-fetch-site": "same-site" }, false, false],
    ];
    for (const [headers, credentialed, open] of cases) {
      const label = JSON.stringify(headers);
      const rpc = await send("/api/rpc/mainnet", "POST", { "content-type": "application/json", ...headers }, JSON.stringify(SLOT_CALL));
      assert.equal(rpc.status, credentialed ? 200 : 403, `RPC with ${label}`);
      const providers = await send("/api/swap/providers", "GET", headers);
      assert.equal(providers.status, open ? 200 : 403, `provider list with ${label}`);
      const unknown = await send("/api/no-such-route", "GET", headers);
      assert.equal(unknown.status, open ? 404 : 403, `unknown path with ${label}`);
      for (const r of [rpc, providers, unknown]) assert.equal(r.headers.get("x-content-type-options"), "nosniff");
    }
    // A browser asks for a CORS preflight only on behalf of another origin, and no such origin is ever allowed.
    for (const headers of [{ origin: "https://evil.example" }, { "sec-fetch-site": "cross-site" }]) {
      const preflight = await send("/api/rpc/mainnet", "OPTIONS", headers);
      assert.equal(preflight.status, 403);
      assert.equal(preflight.headers.get("access-control-allow-origin"), null);
    }
    // The page itself never asks for one, so its own OPTIONS request is a wrong method like any other.
    for (const path of ["/api/rpc/mainnet", "/api/swap/providers"]) {
      assert.equal((await send(path, "OPTIONS", { "sec-fetch-site": "same-origin" })).status, 405, path);
    }
    // The Jupiter route is open until it carries this deployment's key.
    const keyed = baseEnv({ JUPITER_API_KEY: "jk" });
    const jupiter = (env2, headers) => worker.fetch(new Request(`${ORIGIN}/api/jupiter/quote?inputMint=a&outputMint=b&amount=1`, { headers: { "cf-connecting-ip": "100.71.0.1", ...headers } }), env2);
    assert.equal((await jupiter(env, {})).status, 200);
    assert.equal((await jupiter(keyed, {})).status, 403);
    assert.equal((await jupiter(keyed, { "sec-fetch-site": "same-origin" })).status, 200);
    assert.equal((await jupiter(env, { "sec-fetch-site": "cross-site" })).status, 403);
  });
});

test("Every spelling of a client address maps to one rate-limit key: IPv6 by its /64, IPv4-mapped IPv6 as IPv4, anything else as unknown", async () => {
  const keys = [];
  const env = baseEnv({ API_RATE_LIMITER: { async limit({ key }) { keys.push(key); return { success: true }; } } });
  const keyOf = async (ip) => {
    keys.length = 0;
    await worker.fetch(new Request(`${ORIGIN}/api/swap/providers`, { headers: ip === undefined ? {} : { "cf-connecting-ip": ip } }), env);
    return keys[0];
  };
  const expected = {
    "2001:db8:99:1::5": "v6:2001:db8:99:1",
    "2001:0DB8:0099:0001:0000:0000:0000:0005": "v6:2001:db8:99:1",
    "2001:db8:99:1:ffff:ffff:ffff:ffff": "v6:2001:db8:99:1",
    "[2001:db8:99:1::5]": "v6:2001:db8:99:1",
    "2001:db8:99:1::5%eth0": "v6:2001:db8:99:1",
    "  2001:db8:99:1::5  ": "v6:2001:db8:99:1",
    "2001:db8:99:2::5": "v6:2001:db8:99:2",
    "2001:db8::1": "v6:2001:db8:0:0",
    "::1": "v6:0:0:0:0",
    "203.0.113.44": "v4:203.0.113.44",
    "::ffff:203.0.113.44": "v4:203.0.113.44",
    "::ffff:cb00:712c": "v4:203.0.113.44",
    "0:0:0:0:0:ffff:cb00:712c": "v4:203.0.113.44",
    "64:ff9b::203.0.113.44": "v6:64:ff9b:0:0",
    "203.0.113.256": "unknown",
    "1.2.3.4.5": "unknown",
    "2001:db8:::1": "unknown",
    "2001:db8:99:1:0:0:0:0:5": "unknown",
    "gggg::1": "unknown",
    "not an address": "unknown",
    "": "unknown",
    ["2001:db8:" + "0:".repeat(40) + "1"]: "unknown",
  };
  for (const [ip, key] of Object.entries(expected)) {
    assert.equal(await keyOf(ip), key, `key for ${JSON.stringify(ip)}`);
  }
  assert.equal(await keyOf(undefined), "unknown", "a request without the header");
});

test("The in-isolate limiter's table cannot be filled from one IPv6 /48, and when it is full new clients share an overflow bucket instead of being refused", async (t) => {
  freezeClock(t, 20);
  const TABLE = 20_000;
  const SHARED_PER_MINUTE = 3_000;
  await withFetch(okUpstream([]), async () => {
    const env = baseEnv();
    const call = (ip) => worker.fetch(rpcRequest(SLOT_CALL, { "cf-connecting-ip": ip }), env);
    const refusedCall = (ip) => worker.fetch(new Request(`${ORIGIN}/api/x`, { headers: { "cf-connecting-ip": ip, "sec-fetch-site": "cross-site" } }), env);
    const tabled = (i) => `10.${(i >> 16) & 0xff}.${(i >> 8) & 0xff}.${i & 0xff}`;
    const late = (i) => `172.16.${(i >> 8) & 0xff}.${i & 0xff}`;
    const expectAll = async (count, make, status, what) => {
      for (let i = 0; i < count; i++) {
        const r = await make(i);
        if (r.status !== status) assert.fail(`${what} ${i}: expected ${status}, got ${r.status}`);
      }
    };

    // Below half a table, every /64 has a bucket of its own.
    await expectAll(TABLE / 2 - 1, (i) => call(tabled(i)), 200, "client");
    assert.equal((await call("2001:db8:aa:1::1")).status, 200);
    for (let i = 0; i < 299; i++) await call("2001:db8:aa:1::1");
    assert.equal((await call("2001:db8:aa:1::1")).status, 429, "that /64 has its own 300 a minute");

    // From half a table on, a /64 not seen before is counted with its /48: 3,000 a minute for the
    // whole /48, in one bucket, however many /64s it walks through.
    await expectAll(SHARED_PER_MINUTE, (i) => call(`2001:db8:bb:${(i + 1).toString(16)}::1`), 200, "/64 of one /48");
    assert.equal((await call("2001:db8:bb:ffff::1")).status, 429, "the /48 is spent as a whole");
    assert.equal((await call("2001:db8:cc:1::1")).status, 200, "another /48 has its own bucket");
    assert.equal((await call("198.51.100.77")).status, 200, "an IPv4 client still gets its own bucket");

    // The rest of the table fills with distinct IPv4 clients (it now holds 9,999 + 1 + 2 + 1 buckets).
    await expectAll(TABLE - (TABLE / 2 + 3), (i) => call(tabled(TABLE / 2 + i)), 200, "client");

    // Refused requests from new addresses overflow into a bucket of their own.
    await expectAll(SHARED_PER_MINUTE, (i) => refusedCall(late(i)), 403, "refused late client");
    assert.equal((await refusedCall(late(SHARED_PER_MINUTE))).status, 429);

    // Admitted clients arriving now are still served, out of one budget they share, which the refused flood did not touch.
    await expectAll(SHARED_PER_MINUTE, (i) => call(late(i)), 200, "late client");
    const beyond = await call(late(SHARED_PER_MINUTE));
    assert.equal(beyond.status, 429, "the overflow budget is shared: a further new client does not get a bucket of its own");
    assert.equal(beyond.headers.get("retry-after"), "59");
    assert.equal((await call(late(0))).status, 429, "a late client has no private allowance either");

    // Clients that hold a bucket keep their own budget, whatever happens in the overflow bucket.
    await expectAll(299, () => call(tabled(7)), 200, "request of a tabled client");
    assert.equal((await call(tabled(7))).status, 429);
    assert.equal((await call(tabled(8))).status, 200);
  });

  // In the next minute every bucket is stale: the table is reused and late clients get buckets again.
  t.mock.timers.setTime(21 * MINUTE + 1_000);
  await withFetch(okUpstream([]), async () => {
    const env = baseEnv();
    for (let i = 0; i < 301; i++) {
      const r = await worker.fetch(rpcRequest(SLOT_CALL, { "cf-connecting-ip": "172.16.0.0" }), env);
      assert.equal(r.status, i < 300 ? 200 : 429, `request ${i + 1} of a client with its own bucket`);
    }
  });
});

test("Request bodies are capped while they stream, RPC batches are refused, and each RPC method only relays the parameter shapes the app uses", async () => {
  const calls = [];
  await withFetch(okUpstream(calls), async () => {
    const env = baseEnv();

    // A declared oversized body is refused without reading a byte.
    let pulled = 0;
    const endless = () => new ReadableStream({
      pull(controller) {
        pulled += 64 * 1024;
        controller.enqueue(new Uint8Array(64 * 1024).fill(0x20));
        if (pulled > 64 * 1024 * 1024) controller.close();
      },
    });
    const declared = await worker.fetch(
      new Request(`${ORIGIN}/api/rpc/mainnet`, { method: "POST", headers: { ...sameOrigin, "content-length": String(50 * 1024 * 1024) }, body: endless(), duplex: "half" }),
      env,
    );
    assert.equal(declared.status, 413);
    assert.ok(pulled <= 128 * 1024, `an oversized declared body must not be read (read ${pulled} bytes)`);

    // An undeclared (chunked) oversized body is cut off at the cap, not buffered to the end.
    pulled = 0;
    const chunked = await worker.fetch(
      new Request(`${ORIGIN}/api/rpc/mainnet`, { method: "POST", headers: sameOrigin, body: endless(), duplex: "half" }),
      env,
    );
    assert.equal(chunked.status, 413);
    assert.ok(pulled < 2 * 1024 * 1024, `the body stream must be abandoned at the 256 KiB cap (read ${pulled} bytes)`);
    for (const path of ["/api/jupiter/swap-instructions", "/api/dflow/swap-instructions"]) {
      pulled = 0;
      const r = await worker.fetch(
        new Request(`${ORIGIN}${path}`, { method: "POST", headers: sameOrigin, body: endless(), duplex: "half" }),
        baseEnv({ DFLOW_API_KEY: "dk" }),
      );
      assert.equal(r.status, 413, `${path} caps its body`);
      assert.ok(pulled < 2 * 1024 * 1024);
    }
    assert.equal(calls.length, 0);

    const rpc = (method, params, extra = {}) => worker.fetch(rpcRequest({ jsonrpc: "2.0", id: 1, method, params, ...extra }), env);
    const b64cfg = { encoding: "base64", commitment: "confirmed" };

    // Shapes the SDK and app send are relayed, with their parameters unchanged.
    const allowed = [
      ["getAccountInfo", [KEY_A, b64cfg]],
      ["getMultipleAccounts", [Array(100).fill(KEY_A), b64cfg]],
      ["getMultipleAccounts", [[KEY_A, KEY_B], { ...b64cfg, minContextSlot: 0 }]],
      ["getMultipleAccounts", [[KEY_A, KEY_B], { ...b64cfg, minContextSlot: 387_512_004 }]],
      ["getMultipleAccounts", [[KEY_A], { ...b64cfg, minContextSlot: Number.MAX_SAFE_INTEGER }]],
      ["getLatestBlockhash", [{ commitment: "confirmed" }]],
      ["getSlot", []],
      ["getEpochInfo", [{ commitment: "finalized" }]],
      ["getSlotLeader", [{ commitment: "confirmed" }]],
      ["simulateTransaction", ["A".repeat(5_464), { ...b64cfg, sigVerify: false, replaceRecentBlockhash: true, accounts: { encoding: "base64", addresses: [KEY_A] } }]],
      ["getBalance", [KEY_A, { commitment: "confirmed" }]],
      ["getMinimumBalanceForRentExemption", [165]],
      ["getTokenAccountsByOwner", [KEY_A, { programId: TOKEN_PROGRAM }, b64cfg]],
      ["getTokenAccountsByOwner", [KEY_A, { programId: "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb" }, b64cfg]],
      ["sendTransaction", [TX_B64, { encoding: "base64", skipPreflight: false, preflightCommitment: "confirmed", maxRetries: 5 }]],
      ["sendTransaction", [TX_B64, { encoding: "base64", preflightCommitment: "confirmed", minContextSlot: 5 }]],
      ["getSignatureStatuses", [[SIG], { searchTransactionHistory: true }]],
      ["getSignatureStatuses", [Array(64).fill(SIG), { searchTransactionHistory: true }]],
      ["getSignaturesForAddress", [KEY_A, { limit: 25, commitment: "confirmed" }]],
      ["getTransaction", [SIG, { encoding: "base64", commitment: "confirmed", maxSupportedTransactionVersion: 2 }]],
    ];
    for (const [method, params] of allowed) {
      const r = await rpc(method, params);
      assert.equal(r.status, 200, `${method} ${JSON.stringify(params).slice(0, 80)} must be relayed`);
      assert.deepEqual(calls.at(-1).body, { jsonrpc: "2.0", id: 1, method, params }, `${method} is forwarded as sent`);
    }
    const relayed = calls.length;
    assert.equal(relayed, allowed.length);

    // Anything else is refused with 400 before the upstream is contacted.
    const testRun = { ...b64cfg, sigVerify: false, replaceRecentBlockhash: true, accounts: { encoding: "base64", addresses: [KEY_A] } };
    const without = (key) => Object.fromEntries(Object.entries(testRun).filter(([k]) => k !== key));
    const refused = [
      // Only the SDK's own test run of a swap route is a simulation this proxy relays.
      ["simulateTransaction", [TX_B64]],
      ["simulateTransaction", ["not base64!", testRun]],
      ["simulateTransaction", ["A".repeat(5_468), testRun]],
      ["simulateTransaction", [TX_B64, testRun, null]],
      ["simulateTransaction", [TX_B64, { ...testRun, sigVerify: true }]],
      ["simulateTransaction", [TX_B64, { ...testRun, replaceRecentBlockhash: false }]],
      ["simulateTransaction", [TX_B64, { ...testRun, commitment: "processed" }]],
      ["simulateTransaction", [TX_B64, { ...testRun, encoding: "base58" }]],
      ["simulateTransaction", [TX_B64, { ...testRun, innerInstructions: true }]],
      ["simulateTransaction", [TX_B64, { ...testRun, accounts: { encoding: "jsonParsed", addresses: [KEY_A] } }]],
      ["simulateTransaction", [TX_B64, { ...testRun, accounts: { encoding: "base64", addresses: [KEY_A, KEY_B] } }]],
      ["simulateTransaction", [TX_B64, { ...testRun, accounts: { encoding: "base64", addresses: ["not-a-key"] } }]],
      ["simulateTransaction", [TX_B64, { ...testRun, accounts: { encoding: "base64", addresses: [KEY_A], extra: 1 } }]],
      ...Object.keys(testRun).map((key) => ["simulateTransaction", [TX_B64, without(key)]]),
      ["getSlotLeader", [{ commitment: "confirmed", minContextSlot: 5 }]],
      ["getSlotLeader", [{ commitment: "confirmed" }, "extra"]],
      ["getAccountInfo", [KEY_A]], // base58 default encoding
      ["getAccountInfo", [KEY_A, { encoding: "jsonParsed" }]],
      ["getAccountInfo", ["not-a-key", b64cfg]],
      ["getAccountInfo", [KEY_A, { ...b64cfg, dataSlice: { offset: 0, length: 289 } }]],
      ["getAccountInfo", [KEY_A, { ...b64cfg, minContextSlot: 5 }]],
      ["getMultipleAccounts", [[KEY_A], { ...b64cfg, dataSlice: { offset: 0, length: 32 } }]],
      ["getTokenAccountsByOwner", [KEY_A, { programId: TOKEN_PROGRAM }, { ...b64cfg, minContextSlot: 5 }]],
      ["getLatestBlockhash", [{ commitment: "confirmed", minContextSlot: 5 }]],
      ["getBalance", [KEY_A, { commitment: "confirmed", minContextSlot: 5 }]],
      ["sendTransaction", [TX_B64, { encoding: "base64", minContextSlot: -5 }]],
      ["getAccountInfo", [KEY_A, { ...b64cfg, withContext: true }]],
      ["getMultipleAccounts", [Array(101).fill(KEY_A), b64cfg]],
      ["getMultipleAccounts", [[], b64cfg]],
      ["getMultipleAccounts", [[KEY_A, 7], b64cfg]],
      ["getMultipleAccounts", [[KEY_A], { encoding: "base64+zstd" }]],
      ["getMultipleAccounts", [[KEY_A], { ...b64cfg, minContextSlot: -1 }]],
      ["getMultipleAccounts", [[KEY_A], { ...b64cfg, minContextSlot: 1.5 }]],
      ["getMultipleAccounts", [[KEY_A], { ...b64cfg, minContextSlot: "387512004" }]],
      ["getMultipleAccounts", [[KEY_A], { ...b64cfg, minContextSlot: null }]],
      ["getMultipleAccounts", [[KEY_A], { ...b64cfg, minContextSlot: 2 ** 53 }]],
      ["getMultipleAccounts", [[KEY_A], { ...b64cfg, minContextSlot: 5, maxSupportedTransactionVersion: 0 }]],
      ["getTokenAccountsByOwner", [KEY_A, { programId: KEY_B }, b64cfg]],
      ["getTokenAccountsByOwner", [KEY_A, { programId: TOKEN_PROGRAM }, { encoding: "jsonParsed" }]],
      ["getTokenAccountsByOwner", [KEY_A, { programId: TOKEN_PROGRAM, mint: KEY_B }, b64cfg]],
      ["getTokenAccountsByOwner", [KEY_A, { mint: KEY_B }, b64cfg]],
      ["sendTransaction", [TX_B64]],
      ["sendTransaction", [TX_B64, { encoding: "base58" }]],
      ["sendTransaction", ["not base64!", { encoding: "base64" }]],
      ["sendTransaction", ["A".repeat(60_000), { encoding: "base64" }]],
      ["sendTransaction", [TX_B64, { encoding: "base64", maxRetries: 1_000_000 }]],
      ["sendTransaction", [TX_B64, { encoding: "base64", sigVerify: true }]],
      ["getSignatureStatuses", [Array(65).fill(SIG), { searchTransactionHistory: true }]],
      ["getSignatureStatuses", [["short"]]],
      ["getSignaturesForAddress", [KEY_A]],
      ["getSignaturesForAddress", [KEY_A, { commitment: "confirmed" }]],
      ["getSignaturesForAddress", [KEY_A, { limit: 0 }]],
      ["getSignaturesForAddress", [KEY_A, { limit: 26 }]],
      ["getSignaturesForAddress", [KEY_A, { limit: 5, before: SIG }]],
      ["getSignaturesForAddress", ["not-a-key", { limit: 5 }]],
      ["getTransaction", [SIG]],
      ["getTransaction", [SIG, { encoding: "jsonParsed" }]],
      ["getTransaction", [SIG, { ...b64cfg, maxSupportedTransactionVersion: 3 }]],
      ["getTransaction", ["short", b64cfg]],
      ["getMinimumBalanceForRentExemption", [1e12]],
      ["getBalance", [KEY_A, { commitment: "bogus" }]],
      ["getSlot", [{ commitment: "confirmed" }, "extra"]],
    ];
    for (const [method, params] of refused) {
      const r = await rpc(method, params);
      assert.equal(r.status, 400, `${method} ${JSON.stringify(params).slice(0, 80)} must be refused`);
    }
    assert.equal((await worker.fetch(rpcRequest({ jsonrpc: "2.0", id: 1, method: "getSlot", params: { commitment: "confirmed" } }), env)).status, 400);

    // Methods no caller of this proxy uses are not relayed in any shape.
    const unlisted = [
      ["getTokenAccountBalance", [KEY_A]],
      ["getTokenAccountBalance", [KEY_A, { commitment: "confirmed" }]],
      ["getBlockTime", [1]],
      ["getProgramAccounts", [TOKEN_PROGRAM, b64cfg]],
      ["constructor", []],
      ["__proto__", []],
    ];
    for (const [method, params] of unlisted) {
      const r = await rpc(method, params);
      assert.equal(r.status, 403, `${method} must not be relayed`);
    }
    assert.equal(calls.length, relayed, "no refused call reaches the upstream");

    // Only the four JSON-RPC members are forwarded, whatever else the caller attaches.
    await worker.fetch(rpcRequest({ jsonrpc: "2.0", id: "abc", method: "getSlot", params: [], extra: { nested: true }, __proto__: null }), env);
    assert.deepEqual(Object.keys(calls.at(-1).body).sort(), ["id", "jsonrpc", "method", "params"]);

    // A batch is refused whatever it holds: one valid call, several, or none.
    const afterSingles = calls.length;
    for (const batch of [
      [SLOT_CALL],
      [SLOT_CALL, { jsonrpc: "2.0", id: 2, method: "getBalance", params: [KEY_A] }],
      Array.from({ length: 10 }, (_, i) => ({ jsonrpc: "2.0", id: i, method: "getMultipleAccounts", params: [Array(100).fill(KEY_A), b64cfg] })),
      [],
    ]) {
      const r = await worker.fetch(rpcRequest(batch), env);
      assert.equal(r.status, 400, `a batch of ${batch.length} must be refused`);
      assert.match((await r.json()).error, /batch/i);
    }
    assert.equal(calls.length, afterSingles, "no batch reaches the upstream");
  });
});

test("Aggregator swap-instruction bodies are forwarded only with the members the app sends, each of the expected type", async () => {
  const calls = [];
  await withFetch(okUpstream(calls), async () => {
    const env = baseEnv({ DFLOW_API_KEY: "dk" });
    const post = (path, body) =>
      worker.fetch(new Request(`${ORIGIN}${path}`, { method: "POST", headers: sameOrigin, body: typeof body === "string" ? body : JSON.stringify(body) }), env);
    const quoteResponse = { inputMint: KEY_A, outputMint: KEY_B, inAmount: "1000", routePlan: [{ swapInfo: { ammKey: KEY_A }, percent: 100 }] };
    const jupiterBody = { quoteResponse, userPublicKey: KEY_A, wrapAndUnwrapSol: false, useSharedAccounts: true, dynamicComputeUnitLimit: false, feeAccount: KEY_B };
    const dflowBody = { userPublicKey: KEY_A, quoteResponse, wrapAndUnwrapSol: false, transactionVersion: "v1" };

    const jup = await post("/api/jupiter/swap-instructions", jupiterBody);
    assert.equal(jup.status, 200);
    assert.match(calls.at(-1).url, /\/swap-instructions$/);
    assert.deepEqual(calls.at(-1).body, jupiterBody, "the body the SDK builds is forwarded member for member");
    const dflow = await post("/api/dflow/swap-instructions", dflowBody);
    assert.equal(dflow.status, 200);
    assert.deepEqual(calls.at(-1).body, dflowBody);
    const forwarded = calls.length;

    const refused = {
      "form-encoded text": "userPublicKey=abc",
      "a JSON array": [1, 2],
      "an unknown member": { ...jupiterBody, prioritizationFeeLamports: { priorityLevelWithMaxLamports: { maxLamports: 10_000_000 } } },
      "a member of another aggregator": { ...jupiterBody, transactionVersion: "v1" },
      "a non-pubkey userPublicKey": { ...jupiterBody, userPublicKey: "not-a-key" },
      "a non-pubkey feeAccount": { ...jupiterBody, feeAccount: 7 },
      "a string where a boolean belongs": { ...jupiterBody, wrapAndUnwrapSol: "false" },
      "a quoteResponse that is not an object": { ...jupiterBody, quoteResponse: "…" },
      "no quoteResponse": { userPublicKey: KEY_A },
      "no userPublicKey": { quoteResponse },
      "a __proto__ member": `{"quoteResponse":{},"userPublicKey":"${KEY_A}","__proto__":{"x":1}}`,
    };
    for (const [what, body] of Object.entries(refused)) {
      const r = await post("/api/jupiter/swap-instructions", body);
      assert.equal(r.status, 400, `a Jupiter body with ${what} must be refused`);
    }
    assert.equal((await post("/api/dflow/swap-instructions", { ...dflowBody, useSharedAccounts: true })).status, 400);
    assert.equal((await post("/api/dflow/swap-instructions", { ...dflowBody, transactionVersion: "v1; DROP" })).status, 400);
    assert.equal(calls.length, forwarded, "no refused body reaches an aggregator");
  });
});

test("Upstream fetches refuse redirects, cap the response per call kind with a typed answer, and pass on a 429 with its delay", async () => {
  const env = baseEnv({ JUPITER_API_KEY: "jk" });
  const quoteRequest = () => new Request(`${ORIGIN}/api/jupiter/quote?inputMint=a&outputMint=b&amount=1`, { headers: sameOrigin });

  // Every upstream fetch is made with redirect: "manual" and an abort signal.
  let seenInit = null;
  await withFetch(async (_u, init) => { seenInit = init; return new Response("{}", { status: 200 }); }, async () => {
    await worker.fetch(rpcRequest(SLOT_CALL), env);
    assert.equal(seenInit.redirect, "manual", "the RPC fetch never follows a redirect");
    assert.ok(seenInit.signal instanceof AbortSignal);
    await worker.fetch(quoteRequest(), env);
    assert.equal(seenInit.redirect, "manual");
    assert.ok(seenInit.signal instanceof AbortSignal);
    assert.equal(seenInit.headers["x-api-key"], "jk");
  });

  // A redirect is answered with 502: its target is neither fetched nor named, and the upstream's body is dropped.
  for (const status of [301, 302, 303, 307, 308]) {
    const fetched = [];
    let cancelled = false;
    const redirect = async (url) => {
      fetched.push(String(url));
      const body = new ReadableStream({ pull(c) { c.enqueue(new TextEncoder().encode("moved to https://elsewhere.example/steal")); }, cancel() { cancelled = true; } });
      return new Response(status === 303 ? null : body, { status, headers: { location: "https://elsewhere.example/steal?key=jk" } });
    };
    await withFetch(redirect, async () => {
      for (const req of [rpcRequest(SLOT_CALL), quoteRequest()]) {
        const r = await worker.fetch(req, env);
        assert.equal(r.status, 502, `upstream ${status}`);
        const text = await r.text();
        assert.equal(JSON.parse(text).error, `Upstream returned unexpected redirect (${status})`);
        assert.doesNotMatch(text, /elsewhere|steal|jk/);
        assert.equal(r.headers.get("location"), null);
      }
      assert.equal(fetched.length, 2, "one fetch per request: the redirect target is never requested");
      assert.ok(fetched.every((u) => !u.includes("elsewhere")));
      if (status !== 303) assert.equal(cancelled, true, "the redirect's body is discarded");
    });
  }

  // An answer declared larger than the cap gets the typed answer a client can act on, for every kind of call.
  const discoveryScan = {
    jsonrpc: "2.0", id: "caps", method: "getProgramAccounts",
    params: [PROGRAM, { encoding: "base64", commitment: "confirmed", filters: [{ dataSize: 288 }, { memcmp: { offset: 0, bytes: "Bvp8mj7wjb6" } }] }],
  };
  const MIB = 1024 * 1024;
  const declaredAs = (bytes) => async () => new Response("{}", { status: 200, headers: { "content-length": String(bytes) } });
  for (const [request, cap] of [[() => rpcRequest(SLOT_CALL), 8 * MIB], [() => rpcRequest(discoveryScan), 32 * MIB], [quoteRequest, MIB]]) {
    await withFetch(declaredAs(cap + 1), async () => {
      const r = await worker.fetch(request(), env);
      assert.equal(r.status, 413);
      assert.equal(r.headers.get("content-type"), "application/json");
      assert.equal(r.headers.get("cache-control"), "no-store");
      assert.equal(r.headers.get("x-content-type-options"), "nosniff");
      const body = await r.json();
      assert.deepEqual(Object.keys(body).sort(), ["error", "maxBytes", "message"]);
      assert.equal(body.error, "RESPONSE_TOO_LARGE");
      assert.equal(body.maxBytes, cap);
      assert.equal(typeof body.message, "string");
    });
    await withFetch(declaredAs(cap), async () => {
      assert.equal((await worker.fetch(request(), env)).status, 200, "an answer of exactly the cap is relayed");
    });
  }

  // An undeclared oversized response fails mid-stream after the cap: the client gets an error, not a
  // truncated body. The cap is the one for the call that was made: 8 MiB for an ordinary RPC call,
  // 1 MiB for an aggregator, 32 MiB for a scoped discovery scan and for nothing else.
  const bodyOf = (mib) => async (_u, init) => new Response(upstreamBody(init, { chunks: mib * 4, chunkBytes: 256 * 1024 }).stream, { status: 200 });
  const received = async (response) => {
    try {
      return { status: response.status, bytes: (await response.arrayBuffer()).byteLength, failed: false };
    } catch {
      return { status: response.status, failed: true };
    }
  };
  const accountsRead = { jsonrpc: "2.0", id: 1, method: "getMultipleAccounts", params: [[KEY_A], { encoding: "base64" }] };
  await withFetch(bodyOf(7), async () => {
    assert.deepEqual(await received(await worker.fetch(rpcRequest(accountsRead), env)), { status: 200, bytes: 7 * MIB, failed: false });
  });
  await withFetch(bodyOf(9), async () => {
    assert.deepEqual(await received(await worker.fetch(rpcRequest(accountsRead), env)), { status: 200, failed: true }, "an account read stops at 8 MiB");
    assert.deepEqual(await received(await worker.fetch(rpcRequest(discoveryScan), env)), { status: 200, bytes: 9 * MIB, failed: false }, "a discovery scan may be larger");
  });
  await withFetch(bodyOf(33), async () => {
    assert.deepEqual(await received(await worker.fetch(rpcRequest(discoveryScan), env)), { status: 200, failed: true }, "a discovery scan stops at 32 MiB");
  });
  await withFetch(bodyOf(2), async () => {
    assert.deepEqual(await received(await worker.fetch(quoteRequest(), env)), { status: 200, failed: true }, "an aggregator response stops at 1 MiB");
  });
  // The upstream is abandoned at the cap, not drained.
  let abandoned = null;
  await withFetch(async (_u, init) => { abandoned = upstreamBody(init, { chunks: 4_000, chunkBytes: 256 * 1024 }); return new Response(abandoned.stream, { status: 200 }); }, async () => {
    assert.equal((await received(await worker.fetch(rpcRequest(SLOT_CALL), env))).failed, true);
    assert.ok(abandoned.state.produced <= 40, `the upstream produced ${abandoned.state.produced} chunks of 256 KiB for an 8 MiB cap`);
    assert.equal(abandoned.state.aborted, true, "the upstream request is aborted");
  });

  // An upstream's own 429 is passed on with a delay: the upstream's when it names a whole number of
  // seconds (at most two minutes), a short default otherwise.
  for (const [named, sent] of [["7", "7"], ["1", "1"], ["120", "120"], ["86400", "120"], [null, "5"], ["0", "5"], ["-3", "5"], ["1.5", "5"], ["Wed, 21 Oct 2026 07:28:00 GMT", "5"]]) {
    await withFetch(async () => new Response(JSON.stringify({ error: "slow down, key jk" }), { status: 429, headers: named === null ? {} : { "retry-after": named } }), async () => {
      for (const req of [rpcRequest(SLOT_CALL), quoteRequest()]) {
        const r = await worker.fetch(req, env);
        assert.equal(r.status, 429);
        assert.equal(r.headers.get("retry-after"), sent, `upstream retry-after ${named}`);
        assert.doesNotMatch(await r.text(), /jk/);
      }
    });
  }
});

test("An upstream's error body never reaches the client as sent: auth and server errors are replaced, an aggregator's reason is sanitised", async () => {
  const env = baseEnv({ JUPITER_API_KEY: "jk-SUPERSECRET-0001" });
  const quoteRequest = () => new Request(`${ORIGIN}/api/jupiter/quote?inputMint=a&outputMint=b&amount=1`, { headers: sameOrigin });

  // Auth / server error bodies (which can name the key, plan or endpoint) are replaced.
  const SECRET = "api key jk-SUPERSECRET-0001 is over quota for endpoint https://private.example/abc";
  for (const status of [401, 402, 403, 405, 410, 418, 500, 502, 503]) {
    await withFetch(async () => new Response(JSON.stringify({ error: SECRET }), { status }), async () => {
      for (const req of [rpcRequest(SLOT_CALL), quoteRequest()]) {
        const r = await worker.fetch(req, env);
        assert.equal(r.status, 502, `upstream ${status}`);
        assert.deepEqual(await r.json(), { error: `Upstream returned HTTP ${status}` });
      }
    });
  }

  // An aggregator's 400 / 404 / 409 / 422 keeps its status and the reason it gave; an RPC's is replaced.
  const reasonFor = async (status, upstreamBody) => {
    let result = null;
    await withFetch(async () => new Response(typeof upstreamBody === "string" ? upstreamBody : JSON.stringify(upstreamBody), { status }), async () => {
      const q = await worker.fetch(quoteRequest(), env);
      assert.equal(q.status, status);
      assert.equal(q.headers.get("x-content-type-options"), "nosniff");
      result = await q.json();
      assert.equal((await worker.fetch(rpcRequest(SLOT_CALL), env)).status, 502, "an RPC endpoint's client error is not passed on");
    });
    return result;
  };
  assert.deepEqual(await reasonFor(400, { error: "No routes found" }), { error: "No routes found" });
  assert.deepEqual(await reasonFor(404, { message: "Market not found", code: "MARKET_NOT_FOUND" }), { error: "Market not found", code: "MARKET_NOT_FOUND" });
  assert.deepEqual(await reasonFor(422, { error: { message: "slippage exceeded", code: "SLIPPAGE" } }), { error: "slippage exceeded", code: "SLIPPAGE" });
  assert.deepEqual(await reasonFor(409, { errorCode: "COULD_NOT_FIND_ANY_ROUTE" }), { error: "Upstream rejected the request (HTTP 409)", code: "COULD_NOT_FIND_ANY_ROUTE" });
  // Only the reason is passed on, without this deployment's key, without addresses, in printable ASCII, and bounded.
  assert.deepEqual(
    await reasonFor(400, { error: `bad amount for key jk-SUPERSECRET-0001 at https://private.example/v1?key=abc\u0000\r\n<script>`, plan: "enterprise", upstream: "10.0.0.7" }),
    { error: "bad amount for key [redacted] at [url] <script>" },
  );
  assert.equal((await reasonFor(400, { error: "x".repeat(5_000) })).error, "Upstream rejected the request (HTTP 400)", "a body too long to read whole gives no reason");
  assert.equal((await reasonFor(400, { error: "y".repeat(900) })).error, "y".repeat(200));
  assert.deepEqual(await reasonFor(400, "<html>Bad Request from nginx at internal.example</html>"), { error: "Upstream rejected the request (HTTP 400)" });
  assert.deepEqual(await reasonFor(400, [1, 2, 3]), { error: "Upstream rejected the request (HTTP 400)" });
  assert.deepEqual(await reasonFor(400, { error: 42, message: null }), { error: "Upstream rejected the request (HTTP 400)" });

  await withFetch(async () => { throw new TypeError("fetch failed: getaddrinfo ENOTFOUND private.example"); }, async () => {
    const r = await worker.fetch(rpcRequest(SLOT_CALL), env);
    assert.equal(r.status, 502);
    assert.doesNotMatch(await r.text(), /private\.example|ENOTFOUND/);
  });

  // QuickNode returns HTTP 500 with a JSON-RPC -32602 body when a signed tx's blockhash expires.
  // For sendTransaction only, map that exact condition to a static JSON-RPC -32002 error without echoing upstream text.
  const sendTxCall = {
    jsonrpc: "2.0",
    id: 7,
    method: "sendTransaction",
    params: [Buffer.alloc(128, 1).toString("base64"), { encoding: "base64", skipPreflight: false, preflightCommitment: "confirmed" }],
  };
  await withFetch(
    async () =>
      new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 7,
          error: { code: -32602, message: `transaction contains an expired blockhash (${SECRET})` },
        }),
        { status: 500, headers: { "content-type": "application/json" } },
      ),
    async () => {
      const r = await worker.fetch(rpcRequest(sendTxCall), env);
      assert.equal(r.status, 200);
      const body = await r.json();
      assert.deepEqual(body, {
        jsonrpc: "2.0",
        id: 7,
        error: { code: -32002, message: "Transaction blockhash expired before broadcast" },
      });
      assert.doesNotMatch(JSON.stringify(body), /SUPERSECRET|private\.example/);
    },
  );
  // Non-blockhash, wrong-code, or mismatched-id HTTP 500 on sendTransaction still returns generic 502 with zero upstream leak.
  for (const badBody of [
    { error: SECRET },
    { jsonrpc: "2.0", id: 99, error: { code: -32602, message: "transaction contains an expired blockhash" } },
    { jsonrpc: "2.0", id: 7, error: { code: -32016, message: "Blockhash not found" } },
  ]) {
    await withFetch(
      async () => new Response(JSON.stringify(badBody), { status: 500 }),
      async () => {
        const r = await worker.fetch(rpcRequest(sendTxCall), env);
        assert.equal(r.status, 502);
        assert.deepEqual(await r.json(), { error: "Upstream returned HTTP 500" });
      },
    );
  }
});

test("The upstream deadline covers the wait for headers; the body has an idle timeout that only runs while the upstream is awaited, and a five-minute ceiling", async (t) => {
  const env = baseEnv();
  t.mock.timers.enable({ apis: ["setTimeout"] });

  // An upstream that never sends headers is given up on at 15 s.
  await withFetch((_u, init) => new Promise((_res, rej) => { init.signal.addEventListener("abort", () => rej(new DOMException("aborted", "AbortError"))); }), async () => {
    const pending = worker.fetch(rpcRequest(SLOT_CALL), env);
    await settle();
    t.mock.timers.tick(14_999);
    assert.equal(await outcome(pending), "pending", "not before the deadline");
    t.mock.timers.tick(1);
    const r = await pending;
    assert.equal(r.status, 504);
  });

  // A client that takes its time between chunks is not cut off by the idle timeout: that clock does
  // not run while the Worker waits for the client, and none is left over from the wait for headers.
  let live = null;
  await withFetch(async (_u, init) => { live = upstreamBody(init, { chunks: 6 }); return new Response(live.stream, { status: 200 }); }, async () => {
    const res = await worker.fetch(rpcRequest(SLOT_CALL), env);
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    let total = 0;
    for (;;) {
      const step = await reader.read();
      if (step.done) break;
      total += step.value.byteLength;
      await settle();
      t.mock.timers.tick(45_000);
      await settle();
    }
    assert.equal(total, 6 * 64 * 1024, "the whole body arrives over a 4.5-minute download");
    assert.equal(live.state.aborted, false);
  });

  // An upstream that stops mid-body is cut off 10 s after the chunk the client is waiting for was due.
  let stalled = null;
  await withFetch(async (_u, init) => { stalled = upstreamBody(init, { chunks: 6, stallAfter: 2 }); return new Response(stalled.stream, { status: 200 }); }, async () => {
    const res = await worker.fetch(rpcRequest(SLOT_CALL), env);
    const reader = res.body.getReader();
    assert.equal((await reader.read()).value.byteLength, 64 * 1024);
    assert.equal((await reader.read()).value.byteLength, 64 * 1024);
    const third = reader.read();
    await settle();
    t.mock.timers.tick(9_999);
    assert.equal(await outcome(third), "pending", "a pause shorter than the idle timeout is tolerated");
    t.mock.timers.tick(1);
    assert.equal(await outcome(third), "rejected", "the stalled body fails for the client instead of hanging");
    assert.equal(stalled.state.aborted, true, "and the upstream request is aborted");
  });

  // Five minutes after its headers, a response still open is ended as a failure, whoever is slow:
  // here the client stops reading with most of the body still to come.
  let held = null;
  await withFetch(async (_u, init) => { held = upstreamBody(init, { chunks: 50 }); return new Response(held.stream, { status: 200 }); }, async () => {
    const res = await worker.fetch(rpcRequest(SLOT_CALL), env);
    const reader = res.body.getReader();
    assert.equal((await reader.read()).value.byteLength, 64 * 1024);
    await settle();
    t.mock.timers.tick(299_999);
    await settle();
    assert.equal(held.state.aborted, false, "not before the ceiling");
    t.mock.timers.tick(1);
    await settle();
    assert.equal(held.state.aborted, true, "the upstream request is given up at the ceiling");
    const rest = (async () => { for (;;) { const step = await reader.read(); if (step.done) return; } })();
    assert.equal(await outcome(rest), "rejected", "what the client had not read yet ends in an error, not in a short body");
    assert.ok(held.state.produced <= 3, "the upstream was not drained into memory while the client was away");
  });
  // The ceiling ends a body that is still trickling in, too: one chunk every nine seconds never trips the idle timeout.
  let trickle = null;
  await withFetch(async (_u, init) => { trickle = upstreamBody(init, { chunks: 100 }); return new Response(trickle.stream, { status: 200 }); }, async () => {
    const res = await worker.fetch(rpcRequest(SLOT_CALL), env);
    const reader = res.body.getReader();
    let chunks = 0;
    let failed = false;
    for (;;) {
      let step;
      try { step = await reader.read(); } catch { failed = true; break; }
      if (step.done) break;
      chunks += 1;
      await settle();
      t.mock.timers.tick(9_000);
      await settle();
    }
    assert.equal(failed, true, "the download is ended as a failure");
    assert.ok(chunks >= 33 && chunks <= 35, `about 300 s / 9 s chunks arrive first (got ${chunks})`);
    assert.equal(trickle.state.aborted, true);
  });
});

// ---------------------------------------------------------------------------------------------
// Response headers and the per-document Content-Security-Policy
// ---------------------------------------------------------------------------------------------

const sha256Base64 = (text) => createHash("sha256").update(text, "utf8").digest("base64");
const directive = (csp, name) => (csp ?? "").split(";").map((d) => d.trim()).find((d) => d.startsWith(`${name} `)) ?? "";
const listedHashes = (csp) => [...directive(csp, "script-src").matchAll(/'sha256-([^']+)'/g)].map((m) => m[1]).sort();
const hashesOf = (...scripts) => scripts.map(sha256Base64).sort();
const htmlDocument = (...inlineScripts) =>
  `<!DOCTYPE html><html><head><script src="/_next/static/chunks/a.js" async=""></script></head><body><h1>Audren</h1>` +
  `${inlineScripts.map((body) => `<script>${body}</script>`).join("")}</body></html>`;

/** A static-asset binding over a path -> { body, etag } table that honours If-None-Match and Range like an origin server. */
function assetsOf(pages, { log = [], notFound, typeOn304 = false } = {}) {
  return {
    log,
    async fetch(req) {
      const u = new URL(req.url);
      const range = req.headers.get("range");
      log.push({ method: req.method, path: u.pathname, range, ifNoneMatch: req.headers.get("if-none-match") });
      const head = req.method === "HEAD";
      const page = pages[u.pathname];
      if (!page) {
        return notFound
          ? new Response(head ? null : notFound.body, { status: 404, headers: { "content-type": "text/html; charset=utf-8", etag: notFound.etag } })
          : new Response(head ? null : "Not Found", { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } });
      }
      const type = page.type ?? "text/html; charset=utf-8";
      if (req.headers.get("if-none-match") === page.etag) {
        return new Response(null, { status: 304, headers: { etag: page.etag, ...(typeOn304 ? { "content-type": type } : {}) } });
      }
      if (head) return new Response(null, { status: 200, headers: { "content-type": type, etag: page.etag } });
      const bytes = new TextEncoder().encode(page.body);
      const m = /^bytes=(\d+)-(\d+)$/.exec(range ?? "");
      if (m) {
        const part = bytes.subarray(Number(m[1]), Number(m[2]) + 1);
        return new Response(part, { status: 206, headers: { "content-type": type, etag: page.etag, "content-range": `bytes ${m[1]}-${m[2]}/${bytes.length}` } });
      }
      return new Response(bytes, { status: 200, headers: { "content-type": type, etag: page.etag } });
    },
  };
}

test("Static HTML declares UTF-8 on first load, cached loads and HEAD without changing the exported bytes", async () => {
  const body = htmlDocument('self.label = "Alice → Bob";');
  const env = baseEnv({ ASSETS: assetsOf({ "/payment/": { body, type: "text/html", etag: '"payment-v1"' } }) });
  for (const method of ["GET", "GET", "HEAD"]) {
    const response = await worker.fetch(new Request(`${ORIGIN}/payment/`, { method }), env);
    assert.equal(response.headers.get("content-type"), "text/html; charset=utf-8");
    assert.equal(await response.text(), method === "HEAD" ? "" : body);
  }
});

test("Only fresh HTTP/3 WebKit HTML gets a separate first chunk, with identical bytes and policy", async () => {
  const body = htmlDocument(`self.amount = "30 USDC → Bob"; // ${"ü".repeat(10000)}`);
  const etag = '"cold-sample-v1"';
  const env = baseEnv({ ASSETS: assetsOf({ "/cold-sample/": { body, etag } }) });
  const safari = "Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 Version/26.4 Safari/605.1.15";
  async function get(protocol, ua, headers = {}) {
    const req = new Request(`${ORIGIN}/cold-sample/`, { headers: { "user-agent": ua, ...headers } });
    req.cf = { httpProtocol: protocol };
    return worker.fetch(req, env);
  }
  let policy;
  for (const [protocol, ua, split, headers] of [
    ["HTTP/3", safari, true, { "sec-fetch-dest": "document" }],
    ["HTTP/3", "Mozilla/5.0 (iPhone) AppleWebKit/605.1.15 Mobile/15E148", true],
    ["HTTP/3", safari, false, { "sec-fetch-dest": "empty" }],
    ["HTTP/3", safari, false, { "sec-fetch-dest": "iframe" }],
    ["HTTP/3", safari, false, { "if-modified-since": new Date(0).toUTCString() }],
    ["HTTP/3", safari, false, { range: "bytes=0-12" }],
    ["HTTP/2", safari, false],
    ["HTTP/3", "Mozilla/5.0 AppleWebKit/537.36 Chrome/148 Safari/537.36", false],
    ["HTTP/3", "Mozilla/5.0 Gecko/20100101 Firefox/149.0", false],
  ]) {
    const response = await get(protocol, ua, headers);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("etag"), etag);
    policy ??= response.headers.get("content-security-policy");
    assert.match(policy, /'sha256-/);
    assert.equal(response.headers.get("content-security-policy"), policy);
    const chunks = [];
    for await (const chunk of response.body) chunks.push(chunk);
    assert.equal(chunks.length, split ? 2 : 1);
    assert.equal(Buffer.concat(chunks).toString(), body);
  }
  const fresh = await get("HTTP/3", safari);
  await fresh.body.cancel();
  assert.equal((await get("HTTP/3", safari, { "if-none-match": etag })).status, 304);
});

test("Every response carries the security headers, and an HTML document's script-src lists exactly the hashes of its own inline scripts", async () => {
  const inlineA = `(self.__next_f=self.__next_f||[]).push([0])`;
  const inlineB = `self.__next_f.push([1,"1:\\"$Sreact.fragment\\"\\n"])`;
  const jsonLd = `{"@context":"https://schema.org"}`;
  const html = `<!DOCTYPE html><html><head><script src="/_next/static/chunks/a.js" async=""></script></head><body><h1>Audren</h1>` +
    `<script id="_R_">${inlineA}</script><script>${inlineB}</script><script type="application/ld+json">${jsonLd}</script></body></html>`;
  const env = baseEnv({
    ASSETS: assetsOf(
      {
        "/": { body: html, etag: '"home-v1"' },
        "/demo/": { body: html, etag: '"demo-v1"' },
        "/other/": { body: htmlDocument("window.other=1"), etag: '"other-v1"' },
        "/_next/static/chunks/a.js": { body: "console.log(1)", etag: '"js-v1"', type: "application/javascript" },
      },
      { notFound: { body: "<html><body>404<script>window.x=1</script></body></html>", etag: '"nf-v1"' } },
    ),
  });

  const page = await worker.fetch(new Request(`${ORIGIN}/`), env);
  assert.equal(page.status, 200);
  assert.equal(await page.text(), html, "the document is served byte-for-byte");
  const csp = page.headers.get("content-security-policy");
  const scriptSrc = directive(csp, "script-src");
  assert.deepEqual(listedHashes(csp), hashesOf(inlineA, inlineB, jsonLd), "the hash sources are the document's inline scripts and nothing else");
  assert.deepEqual(
    scriptSrc.split(" ").filter((source) => !source.startsWith("'sha256-")),
    ["script-src", "'self'", "'wasm-unsafe-eval'", "https://static.cloudflareinsights.com"],
    "no 'unsafe-inline', no 'unsafe-eval', no scheme or wildcard source",
  );
  assert.match(csp, /object-src 'none'/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.equal(
    directive(csp, "connect-src"),
    "connect-src 'self' https: http://localhost:* http://127.0.0.1:*",
    "a user-chosen https gateway and a gateway on localhost / 127.0.0.1 stay reachable; no websocket scheme and no source a browser would discard",
  );

  // Each document gets the hashes of its own scripts, not another document's.
  const other = await worker.fetch(new Request(`${ORIGIN}/other/`), env);
  assert.deepEqual(listedHashes(other.headers.get("content-security-policy")), hashesOf("window.other=1"));

  // A revalidation (304) must not swap the cached document's policy for one without its hashes.
  const revalidated = await worker.fetch(new Request(`${ORIGIN}/`, { headers: { "if-none-match": '"home-v1"' } }), env);
  assert.equal(revalidated.status, 304);
  assert.equal(revalidated.headers.get("content-security-policy"), csp, "a 304 re-sends the policy computed for that ETag");
  assert.equal(revalidated.headers.get("x-frame-options"), "DENY");

  // The 404 document gets hashes for its own inline script only.
  const notFound = await worker.fetch(new Request(`${ORIGIN}/missing-page`), env);
  assert.equal(notFound.status, 404);
  assert.deepEqual(listedHashes(notFound.headers.get("content-security-policy")), hashesOf("window.x=1"));
  // Non-HTML responses carry the policy with no inline allowance at all.
  const js = await worker.fetch(new Request(`${ORIGIN}/_next/static/chunks/a.js`), env);
  assert.deepEqual(listedHashes(js.headers.get("content-security-policy")), []);
  assert.doesNotMatch(directive(js.headers.get("content-security-policy"), "script-src"), /unsafe-inline/);

  const apiError = await worker.fetch(new Request(`${ORIGIN}/api/rpc/mainnet`, { method: "POST", body: "{}" }), env);
  assert.equal(apiError.status, 403);
  for (const r of [page, notFound, js, apiError]) {
    assert.equal(r.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
    assert.equal(r.headers.get("cross-origin-opener-policy"), "same-origin");
    assert.equal(r.headers.get("x-content-type-options"), "nosniff");
    assert.equal(r.headers.get("x-frame-options"), "DENY");
    assert.match(r.headers.get("content-security-policy") ?? "", /object-src 'none'/);
  }
});

test("An HTML document is always served whole, and only a complete document's policy is remembered for its ETag", async () => {
  const bootstrap = `self.__next_f.push([1,"bootstrap"])`;
  const html = htmlDocument(`window.first=1`, bootstrap);
  const pages = { "/wallet/": { body: html, etag: '"wallet-v1"' }, "/terms/": { body: htmlDocument("window.terms=1"), etag: '"terms-v1"' } };
  const assets = assetsOf(pages, { notFound: { body: "<html><body>404<script>window.nf=1</script></body></html>", etag: '"nf-v2"' } });
  const env = baseEnv({ ASSETS: assets });
  const expected = hashesOf("window.first=1", bootstrap);

  // The first request this isolate sees for the document asks for its first 50 bytes.
  const partial = await worker.fetch(new Request(`${ORIGIN}/wallet/`, { headers: { range: "bytes=0-49", "if-range": '"wallet-v1"' } }), env);
  assert.equal(partial.status, 200, "the range is dropped and the whole document served");
  assert.equal(await partial.text(), html);
  assert.equal(partial.headers.get("content-range"), null);
  assert.deepEqual(listedHashes(partial.headers.get("content-security-policy")), expected, "with the policy for the bytes that were sent");
  assert.deepEqual(
    assets.log.filter((e) => e.path === "/wallet/").map((e) => e.range),
    ["bytes=0-49", null],
    "the document is fetched again without the range",
  );

  // Every later visitor gets the document with all of its scripts allowed.
  for (let i = 0; i < 3; i++) {
    const full = await worker.fetch(new Request(`${ORIGIN}/wallet/`), env);
    assert.equal(full.status, 200);
    assert.equal(await full.text(), html);
    assert.deepEqual(listedHashes(full.headers.get("content-security-policy")), expected, "the bootstrap script stays allowed");
  }

  // A binding that answers part of a document unasked: the part is hashed as sent and not remembered.
  const truncating = {
    calls: 0,
    async fetch() {
      this.calls += 1;
      const bytes = new TextEncoder().encode(htmlDocument("window.guide=1"));
      // The first request and the range-free retry that follows it both get the first 120 bytes.
      return this.calls <= 2
        ? new Response(bytes.subarray(0, 120), { status: 206, headers: { "content-type": "text/html", etag: '"guide-v1"', "content-range": `bytes 0-119/${bytes.length}` } })
        : new Response(bytes, { status: 200, headers: { "content-type": "text/html", etag: '"guide-v1"' } });
    },
  };
  const truncEnv = baseEnv({ ASSETS: truncating });
  const stillPartial = await worker.fetch(new Request(`${ORIGIN}/guide/`), truncEnv);
  assert.equal(stillPartial.status, 206);
  assert.deepEqual(listedHashes(stillPartial.headers.get("content-security-policy")), [], "an incomplete script is not allowed");
  const guide = await worker.fetch(new Request(`${ORIGIN}/guide/`), truncEnv);
  assert.equal(guide.status, 200);
  assert.deepEqual(listedHashes(guide.headers.get("content-security-policy")), hashesOf("window.guide=1"), "the complete document is unaffected by the partial one");

  // A binding that ignores a range and answers the whole document: it is served, but a request that
  // asked for a range never decides what is remembered for the ETag.
  const originalDecode = TextDecoder.prototype.decode;
  let decodes = 0;
  TextDecoder.prototype.decode = function (...args) { decodes += 1; return originalDecode.apply(this, args); };
  try {
    const openEnded = await worker.fetch(new Request(`${ORIGIN}/terms/`, { headers: { range: "bytes=0-" } }), env);
    assert.equal(openEnded.status, 200);
    assert.deepEqual(listedHashes(openEnded.headers.get("content-security-policy")), hashesOf("window.terms=1"));
    decodes = 0;
    const plain = await worker.fetch(new Request(`${ORIGIN}/terms/`), env);
    assert.equal(decodes, 1, "the document is hashed again: the ranged request left nothing behind");
    assert.deepEqual(listedHashes(plain.headers.get("content-security-policy")), hashesOf("window.terms=1"));
    decodes = 0;
    await worker.fetch(new Request(`${ORIGIN}/terms/`), env);
    assert.equal(decodes, 0, "the plain request's policy is remembered");
  } finally {
    TextDecoder.prototype.decode = originalDecode;
  }

  // A range request for something that is not HTML passes through as a range.
  const jsAssets = assetsOf({ "/_next/static/chunks/big.js": { body: "x".repeat(500), etag: '"big-v1"', type: "application/javascript" } });
  const jsPart = await worker.fetch(new Request(`${ORIGIN}/_next/static/chunks/big.js`, { headers: { range: "bytes=0-99" } }), baseEnv({ ASSETS: jsAssets }));
  assert.equal(jsPart.status, 206);
  assert.equal((await jsPart.arrayBuffer()).byteLength, 100);
  assert.equal(jsAssets.log.length, 1);
});

test("A document whose policy is already known streams through without being decoded again, and the not-found page shares one entry", async () => {
  const html = htmlDocument("window.cached=1");
  const assets = assetsOf({ "/faq/": { body: html, etag: '"faq-v1"' } }, { notFound: { body: "<html><body>404<script>window.nf=3</script></body></html>", etag: '"nf-v3"' } });
  const env = baseEnv({ ASSETS: assets });
  const originalDecode = TextDecoder.prototype.decode;
  let decodes = 0;
  TextDecoder.prototype.decode = function (...args) { decodes += 1; return originalDecode.apply(this, args); };
  const load = async (path) => {
    decodes = 0;
    const res = await worker.fetch(new Request(`${ORIGIN}${path}`), env);
    const duringServe = decodes;
    return { res, duringServe, bytes: new Uint8Array(await res.arrayBuffer()) };
  };
  try {
    const first = await load("/faq/");
    assert.equal(first.duringServe, 1, "the first load reads the document once to hash its scripts");
    const second = await load("/faq/");
    assert.equal(second.duringServe, 0, "a load of the same asset version does not decode the document");
    assert.deepEqual(second.bytes, first.bytes);
    assert.equal(new TextDecoder().decode(second.bytes), html);
    assert.equal(second.res.headers.get("content-security-policy"), first.res.headers.get("content-security-policy"));
    assert.deepEqual(listedHashes(second.res.headers.get("content-security-policy")), hashesOf("window.cached=1"));

    // The not-found page is one asset whatever path was asked for.
    const missingA = await load("/no-such-page-a");
    assert.equal(missingA.res.status, 404);
    assert.equal(missingA.duringServe, 1);
    const missingB = await load("/no-such-page-b/deeper");
    assert.equal(missingB.res.status, 404);
    assert.equal(missingB.duringServe, 0, "a second unknown path reuses the not-found page's policy");
    assert.deepEqual(listedHashes(missingB.res.headers.get("content-security-policy")), hashesOf("window.nf=3"));
    // Many unknown paths do not push a real document's policy out of the table.
    for (let i = 0; i < 200; i++) await load(`/probe-${i}`);
    assert.equal((await load("/faq/")).duringServe, 0);
  } finally {
    TextDecoder.prototype.decode = originalDecode;
  }
});

test("HEAD and a revalidation carry the document's own policy, also in an isolate that has not served the document", async () => {
  const html = htmlDocument("window.account=1", "self.__next_f.push([1,\"acct\"])");
  const expected = hashesOf("window.account=1", "self.__next_f.push([1,\"acct\"])");
  const notFoundBody = "<html><body>404<script>window.nf=7</script></body></html>";
  const freshIsolate = (suffix, opts = {}) => {
    // A path and ETag no earlier request has used stand in for an isolate that has not seen the document.
    const path = `/account-${suffix}/`;
    const assets = assetsOf(
      { [path]: { body: html, etag: `"account-${suffix}"` }, [`/chunk-${suffix}.js`]: { body: "console.log(1)", etag: `"chunk-${suffix}"`, type: "application/javascript" } },
      { notFound: { body: notFoundBody, etag: `"nf-${suffix}"` }, ...opts },
    );
    return { path, etag: `"account-${suffix}"`, assets, env: baseEnv({ ASSETS: assets }) };
  };

  // HEAD first: the policy is the one a GET returns, not the one without hashes.
  {
    const { path, assets, env } = freshIsolate("head");
    const head = await worker.fetch(new Request(`${ORIGIN}${path}`, { method: "HEAD" }), env);
    assert.equal(head.status, 200);
    assert.equal(await head.text(), "");
    assert.deepEqual(listedHashes(head.headers.get("content-security-policy")), expected);
    const get = await worker.fetch(new Request(`${ORIGIN}${path}`), env);
    assert.equal(get.headers.get("content-security-policy"), head.headers.get("content-security-policy"), "HEAD and GET agree");
    const headAgain = await worker.fetch(new Request(`${ORIGIN}${path}`, { method: "HEAD" }), env);
    assert.equal(headAgain.headers.get("content-security-policy"), get.headers.get("content-security-policy"));
    assert.deepEqual(assets.log.map((e) => e.method), ["HEAD", "GET", "GET", "HEAD"], "only the first HEAD needs the document read for it");
    // HEAD of the not-found page and of a script.
    const missing = await worker.fetch(new Request(`${ORIGIN}/nowhere-head`, { method: "HEAD" }), env);
    assert.equal(missing.status, 404);
    assert.deepEqual(listedHashes(missing.headers.get("content-security-policy")), hashesOf("window.nf=7"));
    const script = await worker.fetch(new Request(`${ORIGIN}/chunk-head.js`, { method: "HEAD" }), env);
    assert.deepEqual(listedHashes(script.headers.get("content-security-policy")), []);
    assert.match(script.headers.get("content-security-policy"), /frame-ancestors 'none'/);
  }

  // A revalidation first: the browser's copy is current, so it gets a 304, and with it the policy
  // of that copy. Without the header the browser would keep whatever policy it stored with the copy.
  for (const typeOn304 of [false, true]) {
    const { path, etag, assets, env } = freshIsolate(`reval-${typeOn304}`, { typeOn304 });
    const revalidated = await worker.fetch(new Request(`${ORIGIN}${path}`, { headers: { "if-none-match": etag } }), env);
    assert.equal(revalidated.status, 304);
    assert.equal(await revalidated.text(), "");
    assert.deepEqual(listedHashes(revalidated.headers.get("content-security-policy")), expected);
    assert.equal(revalidated.headers.get("etag"), etag);
    assert.deepEqual(
      assets.log.map((e) => [e.method, e.ifNoneMatch]),
      [["GET", etag], ["GET", null]],
      "the document is read once, without the validator, to compute the policy",
    );
    const again = await worker.fetch(new Request(`${ORIGIN}${path}`, { headers: { "if-none-match": etag } }), env);
    assert.equal(again.status, 304);
    assert.equal(again.headers.get("content-security-policy"), revalidated.headers.get("content-security-policy"));
    assert.equal(assets.log.length, 3, "a second revalidation needs no further read");
    // A conditional HEAD behaves the same way.
    const headReval = await worker.fetch(new Request(`${ORIGIN}${path}`, { method: "HEAD", headers: { "if-none-match": etag } }), env);
    assert.equal(headReval.status, 304);
    assert.deepEqual(listedHashes(headReval.headers.get("content-security-policy")), expected);
  }

  // A revalidation of something that is not a document keeps the policy without hashes.
  {
    const named = freshIsolate("js-typed", { typeOn304: true });
    const typed = await worker.fetch(new Request(`${ORIGIN}/chunk-js-typed.js`, { headers: { "if-none-match": '"chunk-js-typed"' } }), named.env);
    assert.equal(typed.status, 304);
    assert.deepEqual(listedHashes(typed.headers.get("content-security-policy")), []);
    assert.match(typed.headers.get("content-security-policy"), /object-src 'none'/);
    assert.equal(named.assets.log.length, 1, "a 304 that names a non-HTML type needs no second read");
    const unnamed = freshIsolate("js-untyped");
    const untyped = await worker.fetch(new Request(`${ORIGIN}/chunk-js-untyped.js`, { headers: { "if-none-match": '"chunk-js-untyped"' } }), unnamed.env);
    assert.equal(untyped.status, 304);
    assert.deepEqual(listedHashes(untyped.headers.get("content-security-policy")), []);
    assert.match(untyped.headers.get("content-security-policy"), /object-src 'none'/);
  }

  // The asset changes between the 304 and the read: the current document goes out whole, with its own policy.
  {
    let fetches = 0;
    const changed = htmlDocument("window.account=2");
    const racing = {
      async fetch(req) {
        fetches += 1;
        if (req.headers.get("if-none-match") === '"race-v1"') return new Response(null, { status: 304, headers: { etag: '"race-v1"' } });
        return new Response(changed, { status: 200, headers: { "content-type": "text/html; charset=utf-8", etag: '"race-v2"' } });
      },
    };
    const res = await worker.fetch(new Request(`${ORIGIN}/race/`, { headers: { "if-none-match": '"race-v1"' } }), baseEnv({ ASSETS: racing }));
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("etag"), '"race-v2"');
    assert.equal(await res.text(), changed);
    assert.deepEqual(listedHashes(res.headers.get("content-security-policy")), hashesOf("window.account=2"));
    assert.equal(fetches, 2);
  }
});

test("Inline scripts are delimited and hashed as a browser's parser delivers them", async () => {
  const load = async (path, body) => {
    const res = await worker.fetch(new Request(`${ORIGIN}${path}`), baseEnv({ ASSETS: assetsOf({ [path]: { body, etag: `"${path}"` } }) }));
    assert.equal(await res.text(), body, "the document itself is served byte-for-byte");
    return listedHashes(res.headers.get("content-security-policy"));
  };
  const page = (inner) => `<!DOCTYPE html><html><body>${inner}</body></html>`;

  // Newlines: the parser turns CR LF and a lone CR into LF before the script's text exists, and NUL into U+FFFD.
  assert.deepEqual(await load("/crlf/", page("<script>var a = 1;\r\nvar b = 2;\rvar c = 3;\n</script>")), hashesOf("var a = 1;\nvar b = 2;\nvar c = 3;\n"));
  assert.deepEqual(await load("/nul/", page("<script>var s = 'a\u0000b';</script>")), hashesOf("var s = 'a\uFFFDb';"));
  assert.deepEqual(await load("/lf/", page("<script>\n  let x = 'é→✓';\n</script>")), hashesOf("\n  let x = 'é→✓';\n"));

  // Delimiters: any case, an end tag with trailing space or attributes, and `>` inside a quoted attribute value.
  assert.deepEqual(await load("/end-space/", page("<script>window.a=1</script >")), hashesOf("window.a=1"));
  assert.deepEqual(await load("/end-attr/", page("<SCRIPT>window.b=1</SCRIPT data-x>")), hashesOf("window.b=1"));
  assert.deepEqual(await load("/quoted-gt/", page(`<script data-note="a>b" id='x>y'>window.c=1</script>`)), hashesOf("window.c=1"));
  assert.deepEqual(await load("/end-lookalike/", page("<script>var t = '</scripts>';</script>")), hashesOf("var t = '</scripts>';"));
  // What is not an inline script gets no hash: an external script (even with text inside), an empty
  // one, and an element whose name merely starts with "script".
  assert.deepEqual(await load("/external/", page(`<script src="/a.js">window.ignored=1</script><script  SRC = "/b.js"></script><script></script>`)), []);
  assert.deepEqual(await load("/custom-element/", page("<script-box>window.d=1</script-box>")), []);
  // An attribute that only ends in "src" does not make a script external.
  assert.deepEqual(await load("/data-src/", page(`<script data-src="/x.js">window.e=1</script>`)), hashesOf("window.e=1"));
  // Several scripts, one of them repeated: each distinct text once.
  assert.deepEqual(
    await load("/several/", page("<script>one()</script><p>text</p><script type=\"application/ld+json\">{\"a\":1}</script><script>one()</script>")),
    hashesOf("one()", "{\"a\":1}"),
  );
});

test("The policy table holds 64 asset versions, and a new ETag at the same path is a new version", async () => {
  const originalDecode = TextDecoder.prototype.decode;
  let decodes = 0;
  TextDecoder.prototype.decode = function (...args) { decodes += 1; return originalDecode.apply(this, args); };
  try {
    const pages = {};
    for (let i = 0; i < 66; i++) pages[`/bound-${i}/`] = { body: htmlDocument(`window.bound=${i}`), etag: `"bound-${i}"` };
    const env = baseEnv({ ASSETS: assetsOf(pages) });
    const hashedAgain = async (i) => {
      decodes = 0;
      const res = await worker.fetch(new Request(`${ORIGIN}/bound-${i}/`), env);
      assert.deepEqual(listedHashes(res.headers.get("content-security-policy")), hashesOf(`window.bound=${i}`));
      await res.arrayBuffer();
      return decodes === 1;
    };
    for (let i = 0; i < 64; i++) assert.equal(await hashedAgain(i), true, `first load of document ${i}`);
    for (let i = 0; i < 64; i++) assert.equal(await hashedAgain(i), false, `document ${i} is among the 64 remembered`);
    assert.equal(await hashedAgain(64), true);
    assert.equal(await hashedAgain(0), true, "the 65th version pushed the oldest one out");
    assert.equal(await hashedAgain(64), false);
    assert.equal(await hashedAgain(2), false, "and only the oldest");

    // The same path under a new ETag is hashed for its new bytes; the old version's policy is not reused.
    pages["/bound-65/"] = { body: htmlDocument("window.release=1"), etag: '"release-1"' };
    const first = await worker.fetch(new Request(`${ORIGIN}/bound-65/`), env);
    assert.deepEqual(listedHashes(first.headers.get("content-security-policy")), hashesOf("window.release=1"));
    pages["/bound-65/"] = { body: htmlDocument("window.release=2"), etag: '"release-2"' };
    decodes = 0;
    const second = await worker.fetch(new Request(`${ORIGIN}/bound-65/`), env);
    assert.equal(decodes, 1);
    assert.deepEqual(listedHashes(second.headers.get("content-security-policy")), hashesOf("window.release=2"));
    // A document without an ETag is hashed every time and never remembered.
    const untagged = { async fetch() { return new Response(htmlDocument("window.untagged=1"), { status: 200, headers: { "content-type": "text/html" } }); } };
    for (let i = 0; i < 2; i++) {
      decodes = 0;
      const res = await worker.fetch(new Request(`${ORIGIN}/untagged/`), baseEnv({ ASSETS: untagged }));
      assert.equal(decodes, 1);
      assert.deepEqual(listedHashes(res.headers.get("content-security-policy")), hashesOf("window.untagged=1"));
    }
  } finally {
    TextDecoder.prototype.decode = originalDecode;
  }
});

test("Without an RPC setting the proxy names the missing setting and asks no public endpoint", async () => {
  for (const [network, setting, other] of [["mainnet", "MAINNET_RPC_URL", "DEVNET_RPC_URL"], ["devnet", "DEVNET_RPC_URL", "MAINNET_RPC_URL"]]) {
    for (const missing of [undefined, "", "  "]) {
      const asked = [];
      const ask = (init) => new Request(`${ORIGIN}/api/rpc/${network}`, { method: "POST", headers: sameOrigin, body: JSON.stringify(SLOT_CALL), ...init });
      await withFetch(async (url) => { asked.push(String(url)); return new Response("Forbidden", { status: 403 }); }, async () => {
        const res = await worker.fetch(ask(), baseEnv({ [setting]: missing }));
        assert.equal(res.status, 501);
        const { error } = await res.json();
        assert.match(error, new RegExp(`no Solana RPC for ${network}\\. Operator: set ${setting} on this Worker`));
        assert.ok(!error.includes(other));
        // The guard still comes first.
        assert.equal((await worker.fetch(ask({ headers: { origin: "https://evil.example" } }), baseEnv({ [setting]: missing }))).status, 403);
      });
      assert.deepEqual(asked, []);
    }
  }
});

test("An unexpected failure answers 500 JSON with the security headers and an error id, and logs the cause under that id only", async () => {
  const logged = [];
  const originalError = console.error;
  console.error = (...args) => { logged.push(args.map(String).join(" ")); };
  try {
    const failingAssets = baseEnv({ ASSETS: { async fetch() { throw new Error("assets binding exploded at /private/path"); } } });
    const failingConfig = baseEnv({ MAINNET_RPC_URL: { trim() { throw new TypeError("secret-config-cause"); } } });
    for (const [request, env, cause] of [
      [new Request(`${ORIGIN}/demo/`), failingAssets, "assets binding exploded at /private/path"],
      [rpcRequest(SLOT_CALL), failingConfig, "secret-config-cause"],
    ]) {
      const res = await worker.fetch(request, env);
      assert.equal(res.status, 500);
      assert.equal(res.headers.get("content-type"), "application/json");
      assert.equal(res.headers.get("cache-control"), "no-store");
      assert.equal(res.headers.get("x-content-type-options"), "nosniff");
      assert.equal(res.headers.get("x-frame-options"), "DENY");
      assert.equal(res.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
      assert.match(res.headers.get("content-security-policy") ?? "", /frame-ancestors 'none'/);
      const text = await res.text();
      const body = JSON.parse(text);
      assert.match(body.errorId, /^[0-9a-f]{16}$/);
      assert.equal(body.error, `Internal error (ref ${body.errorId})`);
      assert.ok(!text.includes(cause), "the cause is not returned");
      const entry = logged.map((line) => { try { return JSON.parse(line); } catch { return null; } }).find((e) => e?.errorId === body.errorId);
      assert.ok(entry, "the cause is logged under the returned id");
      assert.equal(entry.message, cause);
    }
  } finally {
    console.error = originalError;
  }
});

// ---------------------------------------------------------------------------------------------
// Scoped getProgramAccounts discovery scans
// ---------------------------------------------------------------------------------------------

const CARD_MAGIC = "Bvp8mj7wjb6"; // base58("AUDRCRD1")
const TICKET_MAGIC = "Bvp8mjZ7CE4"; // base58("AUDRTKT1")
const VAULT_MAGIC = "Bvp8mjc5WGg"; // base58("AUDRVLT1")
const scan = (filters, { programId = PROGRAM, config = {}, id = 1 } = {}) => ({
  jsonrpc: "2.0",
  id,
  method: "getProgramAccounts",
  params: [programId, { encoding: "base64", commitment: "confirmed", filters, ...config }],
});
const magicAt0 = (magic) => ({ memcmp: { offset: 0, bytes: magic } });

test("A discovery scan's answer is reused for five seconds and shared by identical scans in flight; nothing else is cached", async (t) => {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: 40 * MINUTE });
  const MIB = 1024 * 1024;
  const cards = (id, extraFilters = []) => scan([{ dataSize: 288 }, magicAt0(CARD_MAGIC), ...extraFilters], { id });
  const calls = [];
  let reply = (n) => new Response(JSON.stringify({ jsonrpc: "2.0", result: [{ pubkey: KEY_A, serial: n }], id: 1 }), { status: 200 });
  const upstream = async (url, init) => {
    calls.push({ url: String(url), body: JSON.parse(String(init.body)), init });
    return reply(calls.length, init);
  };
  let client = 0;
  const send = (body, cluster = "mainnet", ctx = undefined) => {
    client += 1;
    return worker.fetch(
      new Request(`${ORIGIN}/api/rpc/${cluster}`, { method: "POST", headers: { ...sameOrigin, "cf-connecting-ip": `100.80.${client >> 8}.${client & 0xff}` }, body: JSON.stringify(body) }),
      baseEnv(),
      ctx,
    );
  };
  const text = async (body, cluster) => { const r = await send(body, cluster); assert.equal(r.status, 200); return r.text(); };

  await withFetch(upstream, async () => {
    // The same scan from different clients within five seconds reaches the upstream once.
    const first = await text(cards("reuse"));
    assert.equal(await text(cards("reuse")), first);
    assert.equal(await text(cards("reuse")), first);
    assert.equal(calls.length, 1);
    // The key is the cluster and the exact call: another cluster, another id, another filter each ask the upstream.
    await text(cards("reuse"), "devnet");
    await text(cards("reuse-other-id"));
    await text(cards("reuse", [{ memcmp: { offset: 256, bytes: "2" } }]));
    assert.equal(calls.length, 4);
    assert.equal(await text(cards("reuse"), "devnet"), JSON.stringify({ jsonrpc: "2.0", result: [{ pubkey: KEY_A, serial: 2 }], id: 1 }));
    assert.equal(calls.length, 4);
    // The answer expires.
    t.mock.timers.tick(4_999);
    assert.equal(await text(cards("reuse")), first);
    t.mock.timers.tick(2);
    assert.notEqual(await text(cards("reuse")), first);
    assert.equal(calls.length, 5);

    // No other call is ever answered from memory.
    const before = calls.length;
    for (const body of [SLOT_CALL, SLOT_CALL, { jsonrpc: "2.0", id: 1, method: "getMultipleAccounts", params: [[KEY_A], { encoding: "base64" }] }, { jsonrpc: "2.0", id: 1, method: "getMultipleAccounts", params: [[KEY_A], { encoding: "base64" }] }]) await text(body);
    assert.equal(calls.length, before + 4);

    // An RPC-level error and an HTTP error are not kept.
    reply = () => new Response(JSON.stringify({ jsonrpc: "2.0", error: { code: -32005, message: "Node is behind" }, id: 1 }), { status: 200 });
    await text(cards("rpc-error"));
    await text(cards("rpc-error"));
    reply = () => new Response("{}", { status: 503 });
    assert.equal((await send(cards("http-error"))).status, 502);
    assert.equal((await send(cards("http-error"))).status, 502);
    assert.equal(calls.length, before + 8);
  });

  // An answer over 2 MiB is streamed and not kept; it still arrives whole and in order.
  calls.length = 0;
  const largeAnswer = JSON.stringify({ jsonrpc: "2.0", result: Array.from({ length: 30_000 }, (_, i) => `account-${i}-${"x".repeat(88)}`), id: 1 });
  assert.ok(largeAnswer.length > 2.5 * MIB);
  const inChunks = (text, chunkBytes) => {
    const bytes = new TextEncoder().encode(text);
    let sent = 0;
    return new ReadableStream({
      pull(controller) {
        if (sent >= bytes.length) { controller.close(); return; }
        controller.enqueue(bytes.subarray(sent, sent + chunkBytes));
        sent += chunkBytes;
      },
    }, { highWaterMark: 0 });
  };
  await withFetch(async () => { calls.push(1); return new Response(inChunks(largeAnswer, 100_000), { status: 200 }); }, async () => {
    for (let i = 0; i < 2; i++) assert.equal(await text(cards("large")), largeAnswer);
    assert.equal(calls.length, 2);
  });

  // A scan being read into memory when the five-minute ceiling passes ends as a failure with a
  // status of its own. It is never a short answer presented, and kept, as complete.
  calls.length = 0;
  await withFetch(async () => {
    calls.push(1);
    if (calls.length > 1) return new Response(JSON.stringify({ jsonrpc: "2.0", result: ["whole"], id: 1 }), { status: 200 });
    let sent = 0;
    const trickle = new ReadableStream({
      async pull(controller) {
        if (sent > 0) await new Promise((resolve) => setTimeout(resolve, 9_000));
        sent += 1;
        controller.enqueue(new TextEncoder().encode(sent === 1 ? '{"jsonrpc":"2.0","result":["' : "x".repeat(1_000)));
      },
    }, { highWaterMark: 0 });
    return new Response(trickle, { status: 200 });
  }, async () => {
    const pending = send(cards("ceiling"));
    for (let elapsed = 0; elapsed < 306_000; elapsed += 9_000) {
      await settle();
      t.mock.timers.tick(9_000);
    }
    const r = await pending;
    assert.equal(r.status, 504);
    assert.deepEqual(await r.json(), { error: "Upstream request timed out" });
    assert.equal(await text(cards("ceiling")), JSON.stringify({ jsonrpc: "2.0", result: ["whole"], id: 1 }), "nothing was kept: the next request asks the upstream again");
    assert.equal(calls.length, 2);
  });
  t.mock.timers.tick(400_000);
  await settle();

  // Identical scans in flight share one upstream request.
  calls.length = 0;
  let release = null;
  const gate = new Promise((resolve) => { release = resolve; });
  reply = async () => { await gate; return new Response(JSON.stringify({ jsonrpc: "2.0", result: ["shared"], id: 1 }), { status: 200 }); };
  await withFetch(upstream, async () => {
    const pending = Array.from({ length: 6 }, () => send(cards("in-flight")));
    await settle();
    assert.equal(calls.length, 1, "five followers wait for the first");
    release();
    const bodies = await Promise.all(pending.map(async (p) => (await p).text()));
    assert.deepEqual(new Set(bodies), new Set([JSON.stringify({ jsonrpc: "2.0", result: ["shared"], id: 1 })]));
    assert.equal(calls.length, 1);
  });

  // A scan is kept running for the others who wait for it when the client that started it goes away.
  calls.length = 0;
  const kept = [];
  reply = async () => new Response(JSON.stringify({ jsonrpc: "2.0", result: ["kept"], id: 1 }), { status: 200 });
  await withFetch(upstream, async () => {
    const abandoned = send(cards("abandoned"), "mainnet", { waitUntil: (p) => kept.push(p) });
    await settle();
    assert.equal(kept.length, 1, "the scan is registered with waitUntil before it has finished");
    await Promise.all(kept);
    await abandoned;
    assert.equal(await text(cards("abandoned")), JSON.stringify({ jsonrpc: "2.0", result: ["kept"], id: 1 }));
    assert.equal(calls.length, 1);
  });

  // A follower waits three seconds for a scan in flight, then asks the upstream itself.
  calls.length = 0;
  let releaseSlow = null;
  const slowGate = new Promise((resolve) => { releaseSlow = resolve; });
  reply = async (n) => { if (n === 1) await slowGate; return new Response(JSON.stringify({ jsonrpc: "2.0", result: [n], id: 1 }), { status: 200 }); };
  await withFetch(upstream, async () => {
    const leader = send(cards("slow-leader"));
    await settle();
    const follower = send(cards("slow-leader"));
    await settle();
    t.mock.timers.tick(2_999);
    await settle();
    assert.equal(calls.length, 1);
    t.mock.timers.tick(1);
    assert.equal(await (await follower).text(), JSON.stringify({ jsonrpc: "2.0", result: [2], id: 1 }));
    assert.equal(calls.length, 2);
    releaseSlow();
    assert.equal(await (await leader).text(), JSON.stringify({ jsonrpc: "2.0", result: [1], id: 1 }));
  });

  // The table holds 32 answers and 16 MiB: the oldest go first.
  t.mock.timers.tick(10_000);
  calls.length = 0;
  reply = (n) => new Response(JSON.stringify({ jsonrpc: "2.0", result: [n], id: 1 }), { status: 200 });
  await withFetch(upstream, async () => {
    for (let i = 0; i < 33; i++) await text(cards(`entry-${i}`));
    assert.equal(calls.length, 33);
    await text(cards("entry-32"));
    await text(cards("entry-1"));
    assert.equal(calls.length, 33, "the newest 32 are kept");
    await text(cards("entry-0"));
    assert.equal(calls.length, 34, "the 33rd answer pushed the oldest out");

    t.mock.timers.tick(10_000);
    calls.length = 0;
    const filler = "x".repeat(1_900_000);
    reply = (n) => new Response(JSON.stringify({ jsonrpc: "2.0", result: [n, filler], id: 1 }), { status: 200 });
    for (let i = 0; i < 9; i++) await text(cards(`bulk-${i}`));
    assert.equal(calls.length, 9);
    await text(cards("bulk-8"));
    await text(cards("bulk-1"));
    assert.equal(calls.length, 9, "eight answers of 1.9 MB fit in 16 MiB");
    await text(cards("bulk-0"));
    assert.equal(calls.length, 10, "the ninth pushed the oldest out");
  });

  // At most eight scans are read into memory at once; a ninth is streamed straight through.
  t.mock.timers.tick(10_000);
  calls.length = 0;
  const bodies = [];
  await withFetch(async (url, init) => {
    calls.push(1);
    // One chunk, then silence: a scan being read for the cache stays pending, a streamed one answers at once.
    const body = upstreamBody(init, { chunks: 4, stallAfter: 1 });
    bodies.push(body);
    return new Response(body.stream, { status: 200 });
  }, async () => {
    const reading = Array.from({ length: 8 }, (_, i) => send(cards(`reading-${i}`)));
    await settle();
    assert.equal(calls.length, 8);
    for (const p of reading) assert.equal(await outcome(p), "pending");
    const ninth = await send(cards("reading-8"));
    assert.equal(ninth.status, 200, "the ninth answer starts streaming without waiting for its end");
    // The stalled scans end with a status of their own once the idle timeout passes; none of them was a short 200.
    t.mock.timers.tick(10_000);
    for (const p of reading) {
      const r = await p;
      assert.equal(r.status, 504);
      assert.deepEqual(await r.json(), { error: "Upstream request timed out" });
    }
    // The streamed one fails in the client's hands once its own upstream has been silent for ten seconds.
    const streamed = ninth.arrayBuffer();
    await settle();
    t.mock.timers.tick(10_000);
    await assert.rejects(streamed);
    assert.ok(bodies.every((b) => b.state.aborted), "every stalled upstream request was given up");
    // The slots are free again.
    reply = (n) => new Response(JSON.stringify({ jsonrpc: "2.0", result: [n], id: 1 }), { status: 200 });
  });
  calls.length = 0;
  await withFetch(upstream, async () => {
    await text(cards("after-stall"));
    await text(cards("after-stall"));
    assert.equal(calls.length, 1);
  });
});

test("The asset-vault discovery query (AUDRVLT1, 288 B) is forwarded on both clusters, and nothing broader is", async () => {
  const vaultQuery = (overrides = {}) => scan(overrides.filters ?? [{ dataSize: 288 }, magicAt0(VAULT_MAGIC)], overrides);
  const calls = [];
  await withFetch(okUpstream(calls), async () => {
    const env = baseEnv();
    const send = (cluster, body) =>
      worker.fetch(
        new Request(`${ORIGIN}/api/rpc/${cluster}`, { method: "POST", headers: { ...sameOrigin, "cf-connecting-ip": "198.51.100.61" }, body: JSON.stringify(body) }),
        env,
      );

    // The exact request the wallet sends is forwarded, unchanged, to the cluster's upstream.
    for (const [cluster, upstream] of [["mainnet", "https://upstream-mainnet.test"], ["devnet", "https://upstream-devnet.test"]]) {
      const res = await send(cluster, vaultQuery());
      assert.equal(res.status, 200, `asset-vault discovery must be relayed on ${cluster}`);
      const fwd = calls.at(-1);
      assert.equal(fwd.url, upstream);
      assert.equal(fwd.body.method, "getProgramAccounts");
      assert.deepEqual(fwd.body.params, vaultQuery().params);
    }
    const forwarded = calls.length;
    assert.equal(forwarded, 2);

    // Anything broader, or aimed elsewhere, is refused before the upstream is contacted.
    const rejected = {
      "a different magic at offset 0": vaultQuery({ filters: [{ dataSize: 288 }, magicAt0("Bvp8mjc5WGh")] }),
      "a pubkey filter": vaultQuery({ filters: [{ dataSize: 288 }, magicAt0(VAULT_MAGIC), { memcmp: { offset: 176, bytes: KEY_A } }] }),
      "an extra memcmp at another offset": vaultQuery({ filters: [{ dataSize: 288 }, magicAt0(VAULT_MAGIC), { memcmp: { offset: 8, bytes: KEY_A } }] }),
      "a missing dataSize": vaultQuery({ filters: [magicAt0(VAULT_MAGIC)] }),
      "a missing dataSize with the magic repeated": vaultQuery({ filters: [magicAt0(VAULT_MAGIC), magicAt0(VAULT_MAGIC)] }),
      "another dataSize": vaultQuery({ filters: [{ dataSize: 480 }, magicAt0(VAULT_MAGIC)] }),
      "the magic at another offset": vaultQuery({ filters: [{ dataSize: 288 }, { memcmp: { offset: 8, bytes: VAULT_MAGIC } }] }),
      "an encoding key inside memcmp": vaultQuery({ filters: [{ dataSize: 288 }, { memcmp: { offset: 0, bytes: VAULT_MAGIC, encoding: "base58" } }] }),
      "another program id": vaultQuery({ programId: TOKEN_PROGRAM }),
      "a dataSlice": vaultQuery({ config: { dataSlice: { offset: 0, length: 0 } } }),
      "jsonParsed encoding": vaultQuery({ config: { encoding: "jsonParsed" } }),
      "no filters": vaultQuery({ filters: [] }),
    };
    for (const [what, body] of Object.entries(rejected)) {
      for (const cluster of ["mainnet", "devnet"]) {
        const res = await send(cluster, body);
        assert.equal(res.status, 403, `asset-vault query with ${what} must be rejected on ${cluster}`);
      }
    }
    assert.equal(calls.length, forwarded, "no rejected query reaches the upstream");

    // The card entry that shares dataSize 288 keeps its own magic and its optional reclaim filter.
    const cardWithReclaim = scan([{ dataSize: 288 }, magicAt0(CARD_MAGIC), { memcmp: { offset: 176, bytes: KEY_A } }]);
    assert.equal((await send("mainnet", cardWithReclaim)).status, 200);
  });
});

test("A discovery scan may be narrowed to a 1..4-byte prefix of its kind's hash-distributed field, and to nothing else", async () => {
  const KINDS = {
    card: { dataSize: 288, magic: CARD_MAGIC, prefixOffset: 256 },
    ticket: { dataSize: 480, magic: TICKET_MAGIC, prefixOffset: 56 },
    vault: { dataSize: 288, magic: VAULT_MAGIC, prefixOffset: 32 },
  };
  const prefixed = (kind, bytes, offset = KINDS[kind].prefixOffset) => [
    { dataSize: KINDS[kind].dataSize },
    magicAt0(KINDS[kind].magic),
    { memcmp: { offset, bytes } },
  ];
  const calls = [];
  await withFetch(okUpstream(calls), async () => {
    const env = baseEnv();
    // Each request comes from its own address, so the per-client rate limit is not what is measured.
    let client = 0;
    const send = (body) => {
      client += 1;
      return worker.fetch(rpcRequest(body, { "cf-connecting-ip": `100.64.${client >> 8}.${client & 0xff}` }), env);
    };

    // All 256 one-byte ranges of every kind are relayed with the filter unchanged: a client that reads
    // a kind range by range asks the same 256 questions whatever it holds.
    for (const kind of Object.keys(KINDS)) {
      for (let b = 0; b < 256; b++) {
        const filters = prefixed(kind, base58([b]));
        const res = await send(scan(filters));
        if (res.status !== 200) assert.fail(`${kind} range 0x${b.toString(16)} (${base58([b])}) must be relayed, got ${res.status}`);
        assert.deepEqual(calls.at(-1).body.params[1].filters, filters);
      }
    }
    // Longer prefixes split a range that is still too large, down to four bytes.
    for (const bytes of [[0, 0], [0, 255], [255, 255], [1, 2, 3], [0, 0, 0, 0], [0, 0, 0, 1], [255, 255, 255, 255]]) {
      const res = await send(scan(prefixed("card", base58(bytes))));
      assert.equal(res.status, 200, `card prefix ${JSON.stringify(bytes)} (${base58(bytes)}) must be relayed`);
    }
    // A card scan may carry its reclaim-destination filter as well, in any order.
    const both = [{ memcmp: { offset: 176, bytes: KEY_A } }, { memcmp: { offset: 256, bytes: base58([0x4f]) } }, magicAt0(CARD_MAGIC), { dataSize: 288 }];
    assert.equal((await send(scan(both))).status, 200);
    const forwarded = calls.length;
    assert.equal(forwarded, 3 * 256 + 7 + 1);

    const rejected = {
      "a five-byte prefix": scan(prefixed("card", base58([1, 2, 3, 4, 5]))),
      "five zero bytes": scan(prefixed("card", "11111")),
      "a whole 32-byte value": scan(prefixed("card", KEY_A)),
      "an empty prefix": scan(prefixed("card", "")),
      "a character outside base58 (0)": scan(prefixed("card", "0")),
      "a character outside base58 (l)": scan(prefixed("card", "l")),
      "a numeric prefix": scan(prefixed("card", 7)),
      "a card prefix at the vault offset": scan(prefixed("card", base58([9]), 32)),
      "a card prefix at the ticket offset": scan(prefixed("card", base58([9]), 56)),
      "a card prefix at the card id (offset 8), which a card's creator chooses": scan(prefixed("card", base58([9]), 8)),
      "a vault prefix at the card offset": scan(prefixed("vault", base58([9]), 256)),
      "a ticket prefix at the card offset": scan(prefixed("ticket", base58([9]), 256)),
      "a prefix at offset 257": scan(prefixed("card", base58([9]), 257)),
      "a fractional offset": scan(prefixed("card", base58([9]), 256.5)),
      "two prefix filters": scan([...prefixed("card", base58([9])), { memcmp: { offset: 256, bytes: base58([10]) } }]),
      "a prefix with an encoding key": scan([{ dataSize: 288 }, magicAt0(CARD_MAGIC), { memcmp: { offset: 256, bytes: base58([9]), encoding: "base58" } }]),
      "a prefix without the magic": scan([{ dataSize: 288 }, { memcmp: { offset: 256, bytes: base58([9]) } }]),
      "a prefix without dataSize": scan([magicAt0(CARD_MAGIC), { memcmp: { offset: 256, bytes: base58([9]) } }]),
      "a ticket scan with a pubkey filter": scan([{ dataSize: 480 }, magicAt0(TICKET_MAGIC), { memcmp: { offset: 176, bytes: KEY_A } }]),
      "five filters": scan([...both, { dataSize: 288 }]),
      "a prefix on another program": scan(prefixed("card", base58([9])), { programId: TOKEN_PROGRAM }),
      "a prefix with a dataSlice": scan(prefixed("card", base58([9])), { config: { dataSlice: { offset: 0, length: 32 } } }),
    };
    for (const [what, body] of Object.entries(rejected)) {
      const res = await send(body);
      assert.equal(res.status, 403, `a scan with ${what} must be rejected`);
    }
    assert.equal(calls.length, forwarded, "no rejected scan reaches the upstream");
  });
});

test("Only the prover file under the URL that names its content is cached for good", async () => {
  const { AUDREN } = await loadLib("protocol");
  const env = baseEnv({ ASSETS: { async fetch() { return new Response("bytes", { status: 200 }); } } });
  const cacheOf = async (path) => (await worker.fetch(new Request(`${ORIGIN}${path}`), env)).headers.get("cache-control");
  const pinned = AUDREN.wasmSha256.slice(0, 8);
  // The page, the Worker and the file that is served must name the same prover.
  const served = createHash("sha256").update(readFileSync(new URL("../public/wasm/audren_prover.wasm", import.meta.url))).digest("hex");
  assert.equal(served, AUDREN.wasmSha256);
  assert.equal(await cacheOf(`/wasm/audren_prover.wasm?v=${pinned}`), "public, max-age=31536000, immutable");
  for (const path of ["/wasm/audren_prover.wasm", "/wasm/audren_prover.wasm?v=", "/wasm/audren_prover.wasm?v=00000000", `/wasm/other.wasm?v=${pinned}`, `/wasm/glue.js?v=${pinned}`]) {
    assert.equal(await cacheOf(path), "no-cache", path);
  }
});

test("A request body that stops arriving is given up after a fixed time, however it trickles in", async (t) => {
  const real = setImmediate;
  const settle = async () => { for (let i = 0; i < 5; i += 1) await new Promise((r) => real(r)); };
  t.mock.timers.enable({ apis: ["setTimeout", "setInterval"] });
  const env = baseEnv({ JUPITER_API_KEY: "jk-1" });
  for (const path of ["/api/rpc/mainnet", "/api/jupiter/swap-instructions"]) {
    let cancelled = false;
    let feed;
    const body = new ReadableStream({ start(c) { feed = c; c.enqueue(new TextEncoder().encode("{")); }, cancel() { cancelled = true; } });
    let response = null;
    let upstream = 0;
    await withFetch(async () => { upstream += 1; return new Response("{}"); }, async () => {
      const pending = worker.fetch(new Request(`${ORIGIN}${path}`, { method: "POST", headers: sameOrigin, body, duplex: "half" }), env).then((r) => { response = r; });
      for (let second = 0; second < 15 && !response; second += 1) {
        await settle();
        // One more byte each second does not buy more time.
        if (!cancelled) feed.enqueue(new TextEncoder().encode(" "));
        t.mock.timers.tick(1_000);
        await settle();
      }
      assert.ok(response, `${path} must answer within 15 s`);
      await pending;
    });
    assert.equal(response.status, 408, path);
    assert.match((await response.json()).error, /did not arrive in time/);
    assert.equal(cancelled, true, "the rest of the body is not read");
    assert.equal(upstream, 0);
  }
});

test("An aggregator's error text repeats no part of this deployment's address or credentials", async () => {
  const reason = async (extra, path, error) => {
    let text = "";
    await withFetch(async () => Response.json({ error }, { status: 400 }), async () => {
      const r = await worker.fetch(new Request(`${ORIGIN}${path}`, { headers: sameOrigin }), baseEnv(extra));
      assert.equal(r.status, 400);
      text = (await r.json()).error;
    });
    return text;
  };
  const quote = "/api/jupiter/quote?inputMint=a&outputMint=b&amount=1";
  // The token of a private endpoint sits in the path, in the query or before the host.
  const JUPITER_API_URL = "https://us%2Der:pa55word@private-jup.example/pathTOKEN77/swap/v1?key=queryTOKEN88";
  assert.equal(
    await reason({ JUPITER_API_URL }, quote, "plan of pathTOKEN77 / PATHTOKEN77 / queryTOKEN88 / pa55word / us-er ended at private-jup.example, no swap v1 quote"),
    "plan of [redacted] / [redacted] / [redacted] / [redacted] / [redacted] ended at [redacted], no swap v1 quote",
  );
  assert.equal(await reason({}, quote, "no route for this swap"), "no route for this swap", "ordinary words stay");
  // An upstream may repeat the bare token of the `Authorization` value.
  const blox = "/api/bloxroute/swap-instructions?inputMint=a&outputMint=b&amount=1";
  for (const scheme of ["Bearer ", "Basic ", ""]) {
    const out = await reason({ BLOXROUTE_AUTH_HEADER: `${scheme}tok-ABCDEF99` }, blox, "token tok-ABCDEF99 is not valid for this basic plan");
    assert.equal(out, "token [redacted] is not valid for this basic plan", scheme);
  }
});
