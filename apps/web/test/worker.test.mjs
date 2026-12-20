import assert from "node:assert/strict";
import test from "node:test";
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

    // 3. Valid 200 /wasm/audren_prover.wasm gets immutable + application/wasm
    const okWasm = await worker.fetch(new Request("https://audren.xyz/wasm/audren_prover.wasm"), env);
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

    // 7. Multi-aggregator /api/swap/providers + bloXroute/Titan/DFlow/OKX proxies, strict browser same-origin & query allowlist (Claude M4)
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
