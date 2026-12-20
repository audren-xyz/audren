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

  try {
    // 1. Both /api/rpc/mainnet and /api/rpc/devnet MUST allow getBlockHeight (required by Direct Self-Pay recovery!)
    for (const [path, expectedUpstream] of [
      ["/api/rpc/mainnet", "https://upstream-mainnet.test"],
      ["/api/rpc/devnet", "https://upstream-devnet.test"],
    ]) {
      const res = await worker.fetch(
        new Request(`https://audren.xyz${path}`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getBlockHeight", params: [{ commitment: "confirmed" }] }),
        }),
        env,
      );
      assert.equal(res.status, 200, `${path} must allow getBlockHeight`);
      const body = await res.json();
      assert.equal(body.result, 1001);
      assert.equal(forwarded[forwarded.length - 1].url, expectedUpstream);
    }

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
          headers: { "content-type": "application/json" },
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
              { memcmp: { offset: 176, bytes: "3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV" } },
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
          headers: { "content-type": "application/json" },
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
  } finally {
    globalThis.fetch = origFetch;
  }
});
