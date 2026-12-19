export interface Env {
  ASSETS: { fetch(request: Request): Promise<Response> };
  MAINNET_RPC_URL?: string;
  DEVNET_RPC_URL?: string;
  JUPITER_API_URL?: string;
  JUPITER_API_KEY?: string;
}

const SECURITY_HEADERS: Record<string, string> = {
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "x-frame-options": "DENY",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "content-security-policy":
    "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' https://static.cloudflareinsights.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: https:; connect-src 'self' https: wss: http://localhost:* http://127.0.0.1:*; worker-src 'self' blob:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
};

function isSameOriginApiRequest(request: Request): boolean {
  const reqOrigin = new URL(request.url).origin;
  const originHeader = request.headers.get("origin");
  if (originHeader && originHeader !== reqOrigin) return false;
  const fetchSite = request.headers.get("sec-fetch-site");
  if (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none") return false;
  return true;
}

const ALLOWED_RPC_METHODS = new Set([
  "getAccountInfo",
  "getMultipleAccounts",
  "getLatestBlockhash",
  "getBalance",
  "getSlot",
  "getBlockHeight",
  "getEpochInfo",
  "getMinimumBalanceForRentExemption",
  "sendTransaction",
  "simulateTransaction",
  "getSignatureStatuses",
  "getTokenAccountBalance",
  "getTokenAccountsByOwner",
]);

function jsonError(message: string, status: number): Response {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: { "content-type": "application/json", ...SECURITY_HEADERS },
  });
}

async function handleRpcProxy(request: Request, upstreamUrl: string): Promise<Response> {
  if (!isSameOriginApiRequest(request)) {
    return jsonError("Cross-origin API requests are not permitted on this proxy.", 403);
  }
  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        "access-control-allow-origin": new URL(request.url).origin,
        "access-control-allow-methods": "POST,OPTIONS",
        "access-control-allow-headers": "content-type",
        vary: "Origin",
      },
    });
  }
  if (request.method !== "POST") return jsonError("Method not allowed", 405);
  const bodyText = await request.text();
  if (bodyText.length > 256 * 1024) return jsonError("RPC payload too large", 413);
  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    return jsonError("Invalid JSON-RPC payload", 400);
  }
  const items = Array.isArray(parsed) ? parsed : [parsed];
  if (items.length === 0 || items.length > 10) return jsonError("Invalid RPC batch size", 400);
  for (const item of items) {
    const method = typeof item === "object" && item !== null ? (item as { method?: unknown }).method : null;
    if (typeof method !== "string" || !ALLOWED_RPC_METHODS.has(method)) {
      return jsonError(`RPC method not allowlisted: ${String(method)}`, 403);
    }
  }
  const upstream = await fetch(upstreamUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: bodyText,
  });
  return new Response(upstream.body, {
    status: upstream.status,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
      ...SECURITY_HEADERS,
    },
  });
}

async function handleJupiterProxy(request: Request, env: Env, kind: "quote" | "swap-instructions"): Promise<Response> {
  if (!isSameOriginApiRequest(request)) {
    return jsonError("Cross-origin API requests are not permitted on this proxy.", 403);
  }
  const base = (env.JUPITER_API_URL?.trim() || "https://lite-api.jup.ag/swap/v1").replace(/\/+$/, "");
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (env.JUPITER_API_KEY?.trim()) headers["x-api-key"] = env.JUPITER_API_KEY.trim();

  if (kind === "quote") {
    if (request.method !== "GET") return jsonError("Method not allowed", 405);
    const url = new URL(request.url);
    const upstream = await fetch(`${base}/quote${url.search}`, { headers });
    return new Response(upstream.body, {
      status: upstream.status,
      headers: { "content-type": "application/json", "cache-control": "no-store", ...SECURITY_HEADERS },
    });
  }
  if (request.method !== "POST") return jsonError("Method not allowed", 405);
  const bodyText = await request.text();
  if (bodyText.length > 256 * 1024) return jsonError("Payload too large", 413);
  const upstream = await fetch(`${base}/swap-instructions`, { method: "POST", headers, body: bodyText });
  return new Response(upstream.body, {
    status: upstream.status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...SECURITY_HEADERS },
  });
}

const worker = {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/api/rpc/mainnet") {
      return handleRpcProxy(request, env.MAINNET_RPC_URL?.trim() || "https://api.mainnet-beta.solana.com");
    }
    if (url.pathname === "/api/rpc/devnet") {
      return handleRpcProxy(request, env.DEVNET_RPC_URL?.trim() || "https://api.devnet.solana.com");
    }
    if (url.pathname === "/api/jupiter/quote") {
      return handleJupiterProxy(request, env, "quote");
    }
    if (url.pathname === "/api/jupiter/swap-instructions") {
      return handleJupiterProxy(request, env, "swap-instructions");
    }

    const assetResponse = await env.ASSETS.fetch(request);
    const headers = new Headers(assetResponse.headers);
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
      headers.set(k, v);
    }
    if (assetResponse.ok && url.pathname.startsWith("/wasm/")) {
      headers.set("cache-control", "public, max-age=31536000, immutable");
      if (url.pathname.endsWith(".wasm")) {
        headers.set("content-type", "application/wasm");
      }
    } else if (
      assetResponse.ok &&
      (url.pathname === "/llms.txt" ||
        url.pathname === "/llms-full.txt" ||
        url.pathname === "/robots.txt" ||
        url.pathname === "/.well-known/security.txt")
    ) {
      headers.set("content-type", "text/plain; charset=utf-8");
      headers.set("cache-control", "public, max-age=300");
    } else if (assetResponse.ok && url.pathname === "/manifest.webmanifest") {
      headers.set("content-type", "application/manifest+json; charset=utf-8");
    }
    return new Response(assetResponse.body, {
      status: assetResponse.status,
      statusText: assetResponse.statusText,
      headers,
    });
  },
};

export default worker;
