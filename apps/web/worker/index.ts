export interface Env {
  ASSETS: { fetch(request: Request): Promise<Response> };
  MAINNET_RPC_URL?: string;
  DEVNET_RPC_URL?: string;
  JUPITER_API_URL?: string;
  JUPITER_API_KEY?: string;
  BLOXROUTE_API_URL?: string;
  BLOXROUTE_AUTH_HEADER?: string;
  TITAN_API_URL?: string;
  TITAN_API_KEY?: string;
  DFLOW_API_URL?: string;
  DFLOW_API_KEY?: string;
  OKX_API_URL?: string;
  OKX_API_KEY?: string;
  OKX_SECRET_KEY?: string;
  OKX_PASSPHRASE?: string;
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

/**
 * Browser same-origin guard for credentialed RPC & aggregator proxy endpoints:
 * rejects cross-origin browser requests and bare non-browser clients (missing both
 * `Origin` and `Sec-Fetch-Site`). Note that HTTP headers can be forged by non-browser
 * scripts, so production deployments should pair this guard with Cloudflare WAF rate
 * limits on `/api/*`.
 */
function isStrictSameOriginBrowserRequest(request: Request): boolean {
  const reqOrigin = new URL(request.url).origin;
  const originHeader = request.headers.get("origin");
  const fetchSite = request.headers.get("sec-fetch-site");
  if (originHeader && originHeader !== reqOrigin) return false;
  if (fetchSite && fetchSite !== "same-origin") return false;
  return originHeader === reqOrigin || fetchSite === "same-origin";
}

const JUPITER_QUERY_PARAMS = new Set([
  "inputMint",
  "outputMint",
  "amount",
  "slippageBps",
  "onlyDirectRoutes",
  "maxAccounts",
  "excludeDexes",
  "platformFeeBps",
  "swapMode",
]);
const BLOXROUTE_QUERY_PARAMS = new Set([
  "inputMint",
  "outputMint",
  "amount",
  "payer",
  "slippageBps",
  "wrapUnwrapSol",
  "maxAccounts",
  "excludeDexes",
  "forJitoBundle",
  "platformFeeBps",
  "platformFeeMode",
  "platformFeeAccount",
]);
const TITAN_QUERY_PARAMS = new Set([
  "inputMint",
  "outputMint",
  "amount",
  "slippageBps",
  "userPublicKey",
  "outputWsol",
  "accountsLimitTotal",
  "excludeDexes",
  "onlyDirectRoutes",
  "feeBps",
  "feeAccount",
]);
const DFLOW_QUERY_PARAMS = new Set([
  "inputMint",
  "outputMint",
  "amount",
  "slippageBps",
  "transactionVersion",
  "excludeDexes",
  "onlyDirectRoutes",
  "maxRouteLength",
  "platformFeeBps",
]);
const OKX_QUERY_PARAMS = new Set([
  "chainIndex",
  "amount",
  "fromTokenAddress",
  "toTokenAddress",
  "slippagePercent",
  "userWalletAddress",
  "swapMode",
  "directRoute",
  "feePercent",
  "toTokenReferrerWalletAddress",
]);

function validateAndFilterQuery(url: URL, allowed: ReadonlySet<string>): { ok: true; search: string } | { ok: false; badKey: string } {
  const clean = new URLSearchParams();
  for (const [k, v] of url.searchParams.entries()) {
    if (!allowed.has(k)) return { ok: false, badKey: k };
    if (v.length > 512) return { ok: false, badKey: k };
    clean.append(k, v);
  }
  const qs = clean.toString();
  return { ok: true, search: qs ? `?${qs}` : "" };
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

const CANONICAL_AUDREN_PROGRAM_ID = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";
const CARD_ACCOUNT_SIZE = 288;
const CARD_MAGIC_BASE58 = "Bvp8mj7wjb6"; // base58("AUDRCRD1")
const DEFI_TICKET_SIZE = 480;
const DEFI_TICKET_MAGIC_BASE58 = "Bvp8mjZ7CE4"; // base58("AUDRTKT1")
const BASE58_PUBKEY_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const ALLOWED_COMMITMENTS = new Set(["processed", "confirmed", "finalized"]);

/**
 * Strictly scoped allowlist for Audren's two small live-account discovery queries:
 * - Active Spending Cards (`AUDRCRD1`, 288 B, optional reclaimDest filter at offset 176)
 * - Active short-lived Heavy-DeFi Escrow Tickets (`AUDRTKT1`, 480 B, privacy-preserving local nf1 matching)
 * All other `getProgramAccounts` calls remain blocked with HTTP 403.
 */
function isAllowedScopedProgramAccounts(item: unknown): boolean {
  if (typeof item !== "object" || item === null) return false;
  const req = item as { method?: unknown; params?: unknown };
  if (req.method !== "getProgramAccounts" || !Array.isArray(req.params) || req.params.length !== 2) {
    return false;
  }
  const [programId, cfg] = req.params;
  if (programId !== CANONICAL_AUDREN_PROGRAM_ID) return false;
  if (typeof cfg !== "object" || cfg === null || Array.isArray(cfg)) return false;
  const cfgObj = cfg as Record<string, unknown>;
  for (const key of Object.keys(cfgObj)) {
    if (key !== "encoding" && key !== "commitment" && key !== "filters") return false;
  }
  if (cfgObj.encoding !== "base64") return false;
  if (
    cfgObj.commitment !== undefined &&
    (typeof cfgObj.commitment !== "string" || !ALLOWED_COMMITMENTS.has(cfgObj.commitment))
  ) {
    return false;
  }
  if (!Array.isArray(cfgObj.filters) || cfgObj.filters.length < 2 || cfgObj.filters.length > 3) {
    return false;
  }

  let dataSize: number | null = null;
  let magicBytes: string | null = null;
  let hasReclaimFilter = false;

  for (const f of cfgObj.filters) {
    if (typeof f !== "object" || f === null || Array.isArray(f)) return false;
    const fObj = f as Record<string, unknown>;
    const fKeys = Object.keys(fObj);
    if (fKeys.length !== 1) return false;
    if (fKeys[0] === "dataSize") {
      if (typeof fObj.dataSize !== "number" || dataSize !== null) return false;
      dataSize = fObj.dataSize;
    } else if (fKeys[0] === "memcmp") {
      const m = fObj.memcmp;
      if (typeof m !== "object" || m === null || Array.isArray(m)) return false;
      const mObj = m as Record<string, unknown>;
      for (const mk of Object.keys(mObj)) {
        if (mk !== "offset" && mk !== "bytes" && mk !== "encoding") return false;
      }
      if (mObj.encoding !== undefined && mObj.encoding !== "base58") return false;
      if (typeof mObj.offset !== "number" || typeof mObj.bytes !== "string") return false;
      if (mObj.offset === 0) {
        if (magicBytes !== null) return false;
        magicBytes = mObj.bytes;
      } else if (mObj.offset === 176) {
        if (hasReclaimFilter || !BASE58_PUBKEY_RE.test(mObj.bytes)) return false;
        hasReclaimFilter = true;
      } else {
        return false;
      }
    } else {
      return false;
    }
  }

  if (dataSize === CARD_ACCOUNT_SIZE && magicBytes === CARD_MAGIC_BASE58) {
    return true;
  }
  if (dataSize === DEFI_TICKET_SIZE && magicBytes === DEFI_TICKET_MAGIC_BASE58 && !hasReclaimFilter) {
    return true;
  }
  return false;
}

function jsonError(message: string, status: number): Response {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: { "content-type": "application/json", ...SECURITY_HEADERS },
  });
}

function jsonOk(body: unknown, cacheControl = "no-store"): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: {
      "content-type": "application/json",
      "cache-control": cacheControl,
      ...SECURITY_HEADERS,
    },
  });
}

function bytesToBase64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]!);
  return btoa(s);
}

async function proxyUpstream(url: string, init: RequestInit): Promise<Response> {
  const upstream = await fetch(url, { ...init, redirect: "manual" });
  if (upstream.status >= 300 && upstream.status < 400) {
    await upstream.body?.cancel?.().catch(() => {});
    return jsonError(`Upstream returned unexpected redirect (${upstream.status})`, 502);
  }
  return new Response(upstream.body, {
    status: upstream.status,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
      ...SECURITY_HEADERS,
    },
  });
}

async function handleRpcProxy(request: Request, upstreamUrl: string): Promise<Response> {
  if (request.method === "OPTIONS") {
    if (!isSameOriginApiRequest(request)) {
      return jsonError("Cross-origin API requests are not permitted on this proxy.", 403);
    }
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
  if (!isStrictSameOriginBrowserRequest(request)) {
    return jsonError("Same-origin browser requests are required on this proxy.", 403);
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
    const allowed =
      typeof method === "string" &&
      (ALLOWED_RPC_METHODS.has(method) || isAllowedScopedProgramAccounts(item));
    if (!allowed) {
      return jsonError(`RPC method not allowlisted: ${String(method)}`, 403);
    }
  }
  // Forward the re-serialized parsed JSON (never raw bodyText) to eliminate duplicate-key JSON smuggling.
  const upstream = await fetch(upstreamUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(parsed),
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
  const hasKey = Boolean(env.JUPITER_API_KEY?.trim());
  const originOk = hasKey ? isStrictSameOriginBrowserRequest(request) : isSameOriginApiRequest(request);
  if (!originOk) {
    return jsonError("Same-origin browser requests are required on this proxy.", 403);
  }
  const base = (env.JUPITER_API_URL?.trim() || "https://lite-api.jup.ag/swap/v1").replace(/\/+$/, "");
  const headers: Record<string, string> = { accept: "application/json", "content-type": "application/json" };
  if (env.JUPITER_API_KEY?.trim()) headers["x-api-key"] = env.JUPITER_API_KEY.trim();

  if (kind === "quote") {
    if (request.method !== "GET") return jsonError("Method not allowed", 405);
    const filtered = validateAndFilterQuery(new URL(request.url), JUPITER_QUERY_PARAMS);
    if (!filtered.ok) return jsonError(`Unsupported query parameter: ${filtered.badKey}`, 400);
    return proxyUpstream(`${base}/quote${filtered.search}`, { headers });
  }
  if (request.method !== "POST") return jsonError("Method not allowed", 405);
  const bodyText = await request.text();
  if (bodyText.length > 256 * 1024) return jsonError("Payload too large", 413);
  return proxyUpstream(`${base}/swap-instructions`, { method: "POST", headers, body: bodyText });
}

async function handleBloxrouteProxy(request: Request, env: Env): Promise<Response> {
  if (!isStrictSameOriginBrowserRequest(request)) {
    return jsonError("Same-origin browser requests are required on this proxy.", 403);
  }
  if (request.method !== "GET") return jsonError("Method not allowed", 405);
  const filtered = validateAndFilterQuery(new URL(request.url), BLOXROUTE_QUERY_PARAMS);
  if (!filtered.ok) return jsonError(`Unsupported query parameter: ${filtered.badKey}`, 400);
  const auth = env.BLOXROUTE_AUTH_HEADER?.trim() ?? "";
  const base = (
    env.BLOXROUTE_API_URL?.trim() ||
    (auth ? "https://api.blox.ag" : "https://api-dev.blox.ag")
  ).replace(/\/+$/, "");
  const headers: Record<string, string> = { accept: "application/json" };
  if (auth) headers.authorization = auth;
  return proxyUpstream(`${base}/v1/swap-instructions${filtered.search}`, { headers });
}

async function handleTitanProxy(request: Request, env: Env): Promise<Response> {
  if (!isStrictSameOriginBrowserRequest(request)) {
    return jsonError("Same-origin browser requests are required on this proxy.", 403);
  }
  if (request.method !== "GET") return jsonError("Method not allowed", 405);
  const filtered = validateAndFilterQuery(new URL(request.url), TITAN_QUERY_PARAMS);
  if (!filtered.ok) return jsonError(`Unsupported query parameter: ${filtered.badKey}`, 400);
  const apiKey = env.TITAN_API_KEY?.trim() ?? "";
  const rawUrl = env.TITAN_API_URL?.trim() ?? "";
  if (!apiKey && !rawUrl) {
    return jsonError("Titan aggregator is not configured on this deployment (set TITAN_API_KEY or use the SDK directly).", 503);
  }
  const base = (rawUrl || "https://api.titan.exchange/api/v1").replace(/\/+$/, "");
  const headers: Record<string, string> = { accept: "application/json" };
  if (apiKey) {
    headers.authorization = `Bearer ${apiKey}`;
    headers["x-api-key"] = apiKey;
  }
  return proxyUpstream(`${base}/quote/swap${filtered.search}`, { headers });
}

async function handleDFlowProxy(request: Request, env: Env, kind: "quote" | "swap-instructions"): Promise<Response> {
  if (!isStrictSameOriginBrowserRequest(request)) {
    return jsonError("Same-origin browser requests are required on this proxy.", 403);
  }
  const apiKey = env.DFLOW_API_KEY?.trim() ?? "";
  const rawUrl = env.DFLOW_API_URL?.trim() ?? "";
  if (!apiKey && !rawUrl) {
    return jsonError("DFlow aggregator is not configured on this deployment (set DFLOW_API_KEY or use the SDK directly).", 503);
  }
  const base = (rawUrl || "https://quote-api.dflow.net").replace(/\/+$/, "");
  const headers: Record<string, string> = { accept: "application/json", "content-type": "application/json" };
  if (apiKey) headers["x-api-key"] = apiKey;

  if (kind === "quote") {
    if (request.method !== "GET") return jsonError("Method not allowed", 405);
    const filtered = validateAndFilterQuery(new URL(request.url), DFLOW_QUERY_PARAMS);
    if (!filtered.ok) return jsonError(`Unsupported query parameter: ${filtered.badKey}`, 400);
    return proxyUpstream(`${base}/quote${filtered.search}`, { headers });
  }
  if (request.method !== "POST") return jsonError("Method not allowed", 405);
  const bodyText = await request.text();
  if (bodyText.length > 256 * 1024) return jsonError("Payload too large", 413);
  return proxyUpstream(`${base}/swap-instructions`, { method: "POST", headers, body: bodyText });
}

async function handleOkxProxy(request: Request, env: Env): Promise<Response> {
  if (!isStrictSameOriginBrowserRequest(request)) {
    return jsonError("Same-origin browser requests are required on this proxy.", 403);
  }
  if (request.method !== "GET") return jsonError("Method not allowed", 405);
  const filtered = validateAndFilterQuery(new URL(request.url), OKX_QUERY_PARAMS);
  if (!filtered.ok) return jsonError(`Unsupported query parameter: ${filtered.badKey}`, 400);
  const apiKey = env.OKX_API_KEY?.trim() ?? "";
  const secretKey = env.OKX_SECRET_KEY?.trim() ?? "";
  const passphrase = env.OKX_PASSPHRASE?.trim() ?? "";
  if (!apiKey || !secretKey || !passphrase) {
    return jsonError("OKX aggregator is not configured on this deployment (set OKX_API_KEY/OKX_SECRET_KEY/OKX_PASSPHRASE or use the SDK directly).", 503);
  }
  const base = (env.OKX_API_URL?.trim() || "https://web3.okx.com").replace(/\/+$/, "");
  const reqPath = "/api/v6/dex/aggregator/swap-instruction";
  const timestamp = new Date().toISOString().replace(/\.\d{3}Z$/, ".000Z");
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secretKey),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, enc.encode(`${timestamp}GET${reqPath}${filtered.search}`)),
  );
  const headers: Record<string, string> = {
    accept: "application/json",
    "OK-ACCESS-KEY": apiKey,
    "OK-ACCESS-SIGN": bytesToBase64(sig),
    "OK-ACCESS-TIMESTAMP": timestamp,
    "OK-ACCESS-PASSPHRASE": passphrase,
  };
  return proxyUpstream(`${base}${reqPath}${filtered.search}`, { headers });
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
    if (url.pathname === "/api/swap/providers") {
      if (!isSameOriginApiRequest(request)) {
        return jsonError("Cross-origin API requests are not permitted on this proxy.", 403);
      }
      if (request.method !== "GET") return jsonError("Method not allowed", 405);
      const bloxProduction = Boolean(env.BLOXROUTE_AUTH_HEADER?.trim() || env.BLOXROUTE_API_URL?.trim());
      return jsonOk(
        {
          providers: {
            jupiter: true,
            bloxroute: true,
            titan: Boolean(env.TITAN_API_KEY?.trim() || env.TITAN_API_URL?.trim()),
            dflow: Boolean(env.DFLOW_API_KEY?.trim() || env.DFLOW_API_URL?.trim()),
            okx: Boolean(env.OKX_API_KEY?.trim() && env.OKX_SECRET_KEY?.trim() && env.OKX_PASSPHRASE?.trim()),
          },
          bloxrouteMode: bloxProduction ? "production" : "public-testing",
        },
        "public, max-age=60",
      );
    }
    if (url.pathname === "/api/jupiter/quote") {
      return handleJupiterProxy(request, env, "quote");
    }
    if (url.pathname === "/api/jupiter/swap-instructions") {
      return handleJupiterProxy(request, env, "swap-instructions");
    }
    if (url.pathname === "/api/bloxroute/swap-instructions") {
      return handleBloxrouteProxy(request, env);
    }
    if (url.pathname === "/api/titan/quote/swap") {
      return handleTitanProxy(request, env);
    }
    if (url.pathname === "/api/dflow/quote") {
      return handleDFlowProxy(request, env, "quote");
    }
    if (url.pathname === "/api/dflow/swap-instructions") {
      return handleDFlowProxy(request, env, "swap-instructions");
    }
    if (url.pathname === "/api/okx/swap-instruction") {
      return handleOkxProxy(request, env);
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
