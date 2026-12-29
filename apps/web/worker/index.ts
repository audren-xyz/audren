/**
 * Cloudflare Worker for the Audren web app: static assets plus same-origin proxies for Solana RPC
 * and swap aggregators.
 *
 * Every `/api/*` request passes, in order: the same-origin browser guard of its route, the
 * per-client rate limit, a request-body cap enforced while the body streams, and validation of what
 * is forwarded. A request the guard refuses is counted under a key of its own, so requests another
 * website makes from a visitor's browser never spend that visitor's budget. A Solana RPC call is
 * validated per method and parameter, and only single calls are relayed (no batches). An aggregator
 * query is validated by parameter name; an aggregator POST body by member name and type, with the
 * quote object inside it forwarded as the aggregator issued it. Every upstream call has a deadline
 * to its response headers, an idle timeout between body chunks and a ceiling on the whole transfer,
 * refuses redirects, and streams its response through a byte cap; an upstream's error body never
 * reaches the client as sent. Every response carries the security headers below, including the one
 * for an unexpected failure.
 */

/** Workers Rate Limiting binding (`ratelimits` in `wrangler.jsonc`). */
interface RateLimitBinding {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface Env {
  ASSETS: { fetch(request: Request): Promise<Response> };
  /**
   * `/api/*` limiter. Cloudflare counts per location and approximately (counts are eventually
   * consistent), so the limit holds per client per location, not worldwide. Without the binding each
   * isolate applies the same limit on its own.
   */
  API_RATE_LIMITER?: RateLimitBinding;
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

// The Workers runtime treats every named export of this module as an entrypoint, so nothing but the
// default handler is exported.

/** `/api/*` requests per client address per minute; must match the `API_RATE_LIMITER` binding in `wrangler.jsonc`. */
const API_REQUESTS_PER_MINUTE = 300;
const MAX_API_BODY_BYTES = 256 * 1024;
/** Longest wait for the whole body of a request. A client that stops sending must not hold what it sent so far. */
const REQUEST_BODY_TIMEOUT_MS = 12_000;
/** Longest wait for an upstream's response headers. */
const UPSTREAM_HEADERS_TIMEOUT_MS = 15_000;
/** Longest wait for the next chunk of an upstream's response body, counted only while one is awaited. */
const UPSTREAM_IDLE_TIMEOUT_MS = 10_000;
/**
 * Longest an upstream response is kept open from its headers to its last byte, however the time is
 * spent. The largest body relayed (32 MiB) still arrives in full for a client reading at 112 KiB/s
 * or faster; an ordinary 8 MiB response needs 28 KiB/s.
 */
const UPSTREAM_TRANSFER_CEILING_MS = 5 * 60_000;
/** Largest ordinary RPC response relayed (a 100-account ledger read is about 1.4 MiB). */
const MAX_RPC_RESPONSE_BYTES = 8 * 1024 * 1024;
/**
 * Largest scoped `getProgramAccounts` discovery response relayed. An answer declared larger is
 * refused with the typed `RESPONSE_TOO_LARGE` error. An answer of undeclared length is streamed, so
 * it can only fail mid-body at this cap; the cap therefore sits above the SDK's own 24 MiB bound on
 * an account response, which stops such a download first with the SDK's typed size error. Either
 * error is the signal to repeat the scan in prefix ranges.
 */
const MAX_DISCOVERY_RESPONSE_BYTES = 32 * 1024 * 1024;
const MAX_AGGREGATOR_RESPONSE_BYTES = 1024 * 1024;

/**
 * Content-Security-Policy for one response. Inline scripts run only when their SHA-256 is listed:
 * the hashes are computed from the inline scripts of the exact HTML document being served, so the
 * bootstrap scripts Next.js emits run and any script injected into the page afterwards does not.
 * `connect-src` allows same-origin proxies, a gateway or RPC the user chooses over HTTPS, and a
 * gateway on this machine reached as `http://localhost` or `http://127.0.0.1`. A CSP source
 * expression cannot name an IPv6 literal (browsers discard `http://[::1]:*` as an invalid source),
 * so a gateway addressed as `http://[::1]` is not reachable from the page.
 */
function contentSecurityPolicy(inlineScriptHashes: readonly string[] = []): string {
  const hashes = inlineScriptHashes.map((h) => ` 'sha256-${h}'`).join("");
  return (
    `default-src 'self'; script-src 'self' 'wasm-unsafe-eval' https://static.cloudflareinsights.com${hashes}; ` +
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; " +
    "img-src 'self' data: https:; connect-src 'self' https: http://localhost:* http://127.0.0.1:*; " +
    "worker-src 'self' blob:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
  );
}

const SECURITY_HEADERS: Record<string, string> = {
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "x-frame-options": "DENY",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "cross-origin-opener-policy": "same-origin",
  "content-security-policy": contentSecurityPolicy(),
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
 * Browser same-origin guard for the credentialed RPC & aggregator proxies: rejects cross-origin
 * browser requests and clients that send neither `Origin` nor `Sec-Fetch-Site`. It keeps other
 * websites from spending this deployment's upstream quota through a visitor's browser. A script can
 * forge both headers, so the guard is not the limit on upstream cost: the per-client rate limit and
 * the per-request bounds are.
 */
function isStrictSameOriginBrowserRequest(request: Request): boolean {
  const reqOrigin = new URL(request.url).origin;
  const originHeader = request.headers.get("origin");
  const fetchSite = request.headers.get("sec-fetch-site");
  if (originHeader && originHeader !== reqOrigin) return false;
  if (fetchSite && fetchSite !== "same-origin") return false;
  return originHeader === reqOrigin || fetchSite === "same-origin";
}

// ---------------------------------------------------------------------------------------------
// Rate limiting
// ---------------------------------------------------------------------------------------------

const IPV4_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

function ipv6Groups(ip: string): number[] | null {
  let text = ip;
  let tail: number[] = [];
  const lastColon = text.lastIndexOf(":");
  const maybeV4 = text.slice(lastColon + 1);
  if (maybeV4.includes(".")) {
    if (!IPV4_RE.test(maybeV4)) return null;
    const o = maybeV4.split(".").map(Number);
    tail = [(o[0]! << 8) | o[1]!, (o[2]! << 8) | o[3]!];
    text = text.slice(0, lastColon + 1);
    if (!text.endsWith("::") && text.endsWith(":")) text = text.slice(0, -1);
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const side = (part: string): number[] | null => {
    if (part === "") return [];
    const out: number[] = [];
    for (const g of part.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(Number.parseInt(g, 16));
    }
    return out;
  };
  const head = side(halves[0]!);
  if (!head) return null;
  if (halves.length === 1) {
    const all = [...head, ...tail];
    return all.length === 8 ? all : null;
  }
  const rest = side(halves[1]!);
  if (!rest) return null;
  const right = [...rest, ...tail];
  const fill = 8 - head.length - right.length;
  if (fill < 1) return null;
  return [...head, ...new Array<number>(fill).fill(0), ...right];
}

/**
 * Rate-limit bucket for a client address: an IPv4 address is its own bucket, an IPv6 address shares
 * one with its whole /64, and anything that is not an IP address lands in one shared bucket.
 */
function rateLimitKeyForAddress(raw: string | null | undefined): string {
  if (typeof raw !== "string") return "unknown";
  let ip = raw.trim().toLowerCase();
  if (ip.length === 0 || ip.length > 64) return "unknown";
  if (ip.startsWith("[")) {
    const end = ip.indexOf("]");
    if (end < 0) return "unknown";
    ip = ip.slice(1, end);
  }
  const zone = ip.indexOf("%");
  if (zone >= 0) ip = ip.slice(0, zone);
  if (IPV4_RE.test(ip)) return `v4:${ip}`;
  if (!ip.includes(":")) return "unknown";
  const g = ipv6Groups(ip);
  if (!g) return "unknown";
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
    return `v4:${g[6]! >> 8}.${g[6]! & 0xff}.${g[7]! >> 8}.${g[7]! & 0xff}`;
  }
  return `v6:${g.slice(0, 4).map((x) => x.toString(16)).join(":")}`;
}

const LOCAL_LIMITER_MAX_KEYS = 20_000;
/**
 * Above this many buckets, an IPv6 client that has none yet is counted with its /48 instead of being
 * given one for its /64, so one routed prefix cannot fill the table by walking its /64s.
 */
const LOCAL_LIMITER_FOLD_AT = LOCAL_LIMITER_MAX_KEYS / 2;
/** Requests per minute of a bucket that several clients share: a folded /48, or the overflow bucket. */
const LOCAL_SHARED_REQUESTS_PER_MINUTE = 10 * API_REQUESTS_PER_MINUTE;
const LOCAL_OVERFLOW_KEY = "overflow";
/** Prefix of the keys under which guard-refused requests are counted, apart from admitted ones. */
const REFUSED_SCOPE = "refused:";
const localBuckets = new Map<string, { window: number; count: number }>();
let localBucketsSweptAt = 0;

/** The outcome of charging one request to a rate-limit key: allowed, or how long until the key has budget again. */
type Budget = { ok: true } | { ok: false; retryAfterSeconds: number };

/**
 * In-isolate fixed-window limiter used when the `API_RATE_LIMITER` binding is absent or fails. The
 * table holds at most `LOCAL_LIMITER_MAX_KEYS` client buckets (plus one overflow bucket per scope)
 * and never drops a live one. A client that arrives while it is full is counted in the shared
 * overflow bucket of its scope, so filling the table costs later clients their own budget, not their
 * access. Refused requests have their own scope: they share neither a client's bucket nor the
 * overflow bucket of admitted requests.
 */
function takeLocally(key: string, nowMs: number): Budget {
  const window = Math.floor(nowMs / 60_000);
  const take = (bucketKey: string, limit: number): Budget => {
    const cur = localBuckets.get(bucketKey);
    if (cur && cur.window === window) {
      if (cur.count >= limit) return { ok: false, retryAfterSeconds: Math.max(1, Math.ceil((60_000 - (nowMs % 60_000)) / 1_000)) };
      cur.count += 1;
      return { ok: true };
    }
    localBuckets.set(bucketKey, { window, count: 1 });
    return { ok: true };
  };
  if (localBuckets.has(key)) return take(key, API_REQUESTS_PER_MINUTE);
  if (localBuckets.size >= LOCAL_LIMITER_FOLD_AT && nowMs - localBucketsSweptAt >= 1_000) {
    localBucketsSweptAt = nowMs;
    for (const [k, v] of localBuckets) {
      if (v.window !== window) localBuckets.delete(k);
    }
  }
  const scope = key.startsWith(REFUSED_SCOPE) ? REFUSED_SCOPE : "";
  const overflowKey = `${scope}${LOCAL_OVERFLOW_KEY}`;
  const clientBuckets =
    localBuckets.size - (localBuckets.has(LOCAL_OVERFLOW_KEY) ? 1 : 0) - (localBuckets.has(`${REFUSED_SCOPE}${LOCAL_OVERFLOW_KEY}`) ? 1 : 0);
  const full = clientBuckets >= LOCAL_LIMITER_MAX_KEYS;
  if (clientBuckets >= LOCAL_LIMITER_FOLD_AT) {
    const address = key.slice(scope.length);
    if (address.startsWith("v6:")) {
      const networkKey = `${scope}v6net:${address.slice(3).split(":").slice(0, 3).join(":")}`;
      if (localBuckets.has(networkKey) || !full) return take(networkKey, LOCAL_SHARED_REQUESTS_PER_MINUTE);
    }
  }
  if (full) return take(overflowKey, LOCAL_SHARED_REQUESTS_PER_MINUTE);
  return take(key, API_REQUESTS_PER_MINUTE);
}

/**
 * Charges one request to `key`. The binding decides when it is present; it does not say when a
 * refused key recovers, so its whole 60-second period is reported.
 */
async function takeApiBudget(env: Env, key: string): Promise<Budget> {
  if (env.API_RATE_LIMITER) {
    try {
      return (await env.API_RATE_LIMITER.limit({ key })).success ? { ok: true } : { ok: false, retryAfterSeconds: 60 };
    } catch {
      // Fall through to the in-isolate limiter: a failing binding must not lift the limit.
    }
  }
  return takeLocally(key, Date.now());
}

// ---------------------------------------------------------------------------------------------
// Bounded request bodies and upstream fetches
// ---------------------------------------------------------------------------------------------

function jsonError(message: string, status: number, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...SECURITY_HEADERS, ...extraHeaders },
  });
}

function tooManyRequests(message: string, retryAfterSeconds: number): Response {
  return jsonError(message, 429, { "retry-after": String(retryAfterSeconds) });
}

/**
 * Response for a failure this Worker did not anticipate. The cause is logged under `errorId` and the
 * client is given only that id.
 */
function unexpectedError(request: Request, err: unknown): Response {
  const errorId = Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, "0")).join("");
  let route = "";
  try {
    route = `${request.method} ${new URL(request.url).pathname.slice(0, 120)}`;
  } catch {
    route = request.method;
  }
  console.error(
    JSON.stringify({
      level: "error",
      errorId,
      route,
      name: err instanceof Error ? err.name : typeof err,
      message: err instanceof Error ? err.message : String(err),
    }),
  );
  return new Response(JSON.stringify({ error: `Internal error (ref ${errorId})`, errorId }), {
    status: 500,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...SECURITY_HEADERS },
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

/**
 * Reads a request body of at most `maxBytes` within `REQUEST_BODY_TIMEOUT_MS`. The declared length is
 * checked first and the stream is counted as it arrives, so an oversized body is rejected without ever
 * being buffered.
 */
async function readBodyCapped(request: Request, maxBytes: number): Promise<{ ok: true; text: string } | { ok: false; response: Response }> {
  const tooLarge = () => ({ ok: false as const, response: jsonError("Request body is too large", 413) });
  const declared = Number(request.headers.get("content-length") ?? "");
  if (Number.isFinite(declared) && declared > maxBytes) return tooLarge();
  if (!request.body) return { ok: true, text: "" };
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<"late">((resolve) => {
    timer = setTimeout(() => resolve("late"), REQUEST_BODY_TIMEOUT_MS);
  });
  try {
    for (;;) {
      const next = await Promise.race([reader.read(), deadline]);
      if (next === "late") {
        void reader.cancel().catch(() => {});
        return { ok: false, response: jsonError("The request body did not arrive in time. Send the request again.", 408) };
      }
      if (next.done) break;
      if (!next.value) continue;
      total += next.value.byteLength;
      if (total > maxBytes) {
        void reader.cancel().catch(() => {});
        return tooLarge();
      }
      chunks.push(next.value);
    }
  } finally {
    clearTimeout(timer);
  }
  const merged = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    merged.set(c, off);
    off += c.byteLength;
  }
  return { ok: true, text: new TextDecoder().decode(merged) };
}

/** Upstream statuses that concern the caller's request; an aggregator's reason for one is passed on in sanitised form. */
const CLIENT_ERROR_STATUSES_WITH_REASON = new Set([400, 404, 409, 422]);
/** How much of an upstream error body is read to find its reason, and how much of the reason is passed on. */
const MAX_UPSTREAM_REASON_BYTES = 4 * 1024;
const MAX_UPSTREAM_REASON_CHARS = 200;
/** `retry-after` sent with an upstream's 429 when the upstream named no usable delay. */
const UPSTREAM_RETRY_AFTER_DEFAULT_SECONDS = 5;
const UPSTREAM_RETRY_AFTER_MAX_SECONDS = 120;

interface UpstreamOptions {
  /** Largest response body relayed. */
  maxBytes: number;
  /** Whether the upstream's reason for a 400 / 404 / 409 / 422 is passed on (aggregators) or replaced (RPC). */
  passClientErrorReason: boolean;
  /** Credentials sent to this upstream; they are removed from any reason passed on. */
  secrets?: readonly string[];
  /**
   * For Solana `sendTransaction` calls, the validated JSON-RPC request `id`. Some RPC providers
   * (e.g. QuickNode) return HTTP 500 with a JSON-RPC `-32602` or `-32002` error body when a signed
   * transaction's blockhash expires; matching only that exact error code, response `id`, and expiry
   * phrase maps it to a static JSON-RPC `-32002` error without ever echoing upstream text.
   */
  rpcSendTransactionId?: string | number | null;
}

/** Why an upstream body could not be relayed to its end. */
type BodyFailure = "stalled" | "failed" | "too_large" | "transfer_ceiling";

class UpstreamBodyError extends Error {
  constructor(readonly failure: BodyFailure) {
    super(
      failure === "too_large"
        ? "Upstream response too large"
        : failure === "stalled"
          ? "Upstream response stalled"
          : failure === "transfer_ceiling"
            ? "Upstream response exceeded the transfer time limit"
            : "Upstream response failed",
    );
  }
}

/** An upstream response body read chunk by chunk under the byte cap, the idle timeout and the transfer ceiling. */
interface UpstreamBody {
  /** The next non-empty chunk, or `null` at the end of the body. Rejects with an `UpstreamBodyError`. */
  next(): Promise<Uint8Array | null>;
  /** Abandons the upstream request. */
  stop(): void;
  /** Called once if the transfer ceiling ends the body while no chunk is being awaited. */
  onCeiling?: () => void;
}

type OpenedUpstream = { ok: true; status: number; body: UpstreamBody | null } | { ok: false; response: Response };

const UPSTREAM_RESPONSE_HEADERS = { "content-type": "application/json", "cache-control": "no-store", ...SECURITY_HEADERS };

/**
 * The typed answer for an upstream response larger than this proxy relays. `error` is the code a
 * client matches on; the SDK repeats a discovery scan in prefix ranges when it sees it.
 */
function responseTooLarge(maxBytes: number): Response {
  return new Response(
    JSON.stringify({
      error: "RESPONSE_TOO_LARGE",
      message: `The upstream answer is larger than the ${maxBytes} bytes this proxy relays for this call. Ask for less at a time.`,
      maxBytes,
    }),
    { status: 413, headers: UPSTREAM_RESPONSE_HEADERS },
  );
}

/** Response for a body that failed before any of it was sent to the client. */
function bodyFailureResponse(err: unknown, maxBytes: number): Response {
  const failure = err instanceof UpstreamBodyError ? err.failure : "failed";
  if (failure === "too_large") return responseTooLarge(maxBytes);
  if (failure === "stalled" || failure === "transfer_ceiling") return jsonError("Upstream request timed out", 504);
  return jsonError("Upstream request failed", 502);
}

/** Printable ASCII with URLs and this deployment's credentials removed, at most `MAX_UPSTREAM_REASON_CHARS` long. */
function sanitizeReason(text: string, secrets: readonly string[]): string {
  let out = text;
  for (const secret of [...secrets].sort((a, b) => b.length - a.length)) {
    if (secret.length >= 4) out = out.replace(new RegExp(secret.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi"), "[redacted]");
  }
  return out
    .replace(/[a-z][a-z0-9+.-]*:\/\/\S+/gi, "[url]")
    .replace(/[^\x20-\x7e]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, MAX_UPSTREAM_REASON_CHARS);
}

/**
 * The answer for an aggregator's 400 / 404 / 409 / 422: the same status with the reason the
 * aggregator gave, taken from the `error` / `message` (and `code`) members of its JSON body and
 * sanitised. Nothing else of the upstream body is passed on.
 */
async function clientErrorResponse(status: number, body: UpstreamBody | null, secrets: readonly string[]): Promise<Response> {
  let reason = "";
  let code = "";
  if (body) {
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      for (let chunk = await body.next(); chunk !== null; chunk = await body.next()) {
        chunks.push(chunk);
        total += chunk.byteLength;
        if (total > MAX_UPSTREAM_REASON_BYTES) break;
      }
    } catch {
      total = Number.POSITIVE_INFINITY;
    }
    body.stop();
    // An error body that is longer than a reason needs, or cannot be read to its end, gives none.
    if (total > MAX_UPSTREAM_REASON_BYTES) chunks.length = 0;
    try {
      const parsed: unknown = JSON.parse(new TextDecoder().decode(concatBytes(chunks)));
      if (isPlainObject(parsed)) {
        const nested = isPlainObject(parsed.error) ? parsed.error : {};
        const firstString = (...values: unknown[]): string => {
          const found = values.find((v) => typeof v === "string" && v.length > 0);
          return typeof found === "string" ? found : "";
        };
        reason = sanitizeReason(firstString(parsed.error, parsed.message, nested.message, parsed.msg, parsed.detail), secrets);
        code = sanitizeReason(firstString(parsed.errorCode, parsed.code, nested.code), secrets).slice(0, 64);
      }
    } catch {
      // Not JSON: no reason is passed on.
    }
  }
  return new Response(JSON.stringify({ error: reason || `Upstream rejected the request (HTTP ${status})`, ...(code ? { code } : {}) }), {
    status,
    headers: UPSTREAM_RESPONSE_HEADERS,
  });
}

function concatBytes(chunks: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const c of chunks) total += c.byteLength;
  const merged = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    merged.set(c, off);
    off += c.byteLength;
  }
  return merged;
}

/** A timer that does not keep a Node process alive (the Workers runtime has no such notion). */
function backgroundTimer(fn: () => void, ms: number): ReturnType<typeof setTimeout> {
  const timer = setTimeout(fn, ms);
  (timer as { unref?: () => void }).unref?.();
  return timer;
}

/**
 * Opens one upstream request and settles everything its status line and headers decide. The headers
 * must arrive within `UPSTREAM_HEADERS_TIMEOUT_MS`. Redirects are refused, so credentials never
 * follow one. A 429 is passed on with a `retry-after`. An auth or server error is replaced by a
 * generic body, so nothing the upstream says about this deployment's credentials or plan reaches the
 * client; a client error keeps at most a sanitised reason. A response declared larger than
 * `maxBytes` is refused with the typed `RESPONSE_TOO_LARGE` answer. What is left is a body to relay.
 */
async function openUpstream(
  url: string,
  init: { method?: string; headers?: Record<string, string>; body?: string },
  opts: UpstreamOptions,
): Promise<OpenedUpstream> {
  const controller = new AbortController();
  const headersTimer = setTimeout(() => controller.abort(), UPSTREAM_HEADERS_TIMEOUT_MS);
  let upstream: Response;
  try {
    upstream = await fetch(url, { ...init, redirect: "manual", signal: controller.signal });
  } catch {
    const timedOut = controller.signal.aborted;
    return { ok: false, response: jsonError(timedOut ? "Upstream request timed out" : "Upstream request failed", timedOut ? 504 : 502) };
  } finally {
    clearTimeout(headersTimer);
  }
  const discard = async (): Promise<void> => {
    await upstream.body?.cancel().catch(() => {});
    controller.abort();
  };
  if (upstream.status >= 300 && upstream.status < 400) {
    await discard();
    return { ok: false, response: jsonError(`Upstream returned unexpected redirect (${upstream.status})`, 502) };
  }
  if (upstream.status === 429) {
    const named = Number(upstream.headers.get("retry-after") ?? "");
    const seconds =
      Number.isInteger(named) && named >= 1 ? Math.min(named, UPSTREAM_RETRY_AFTER_MAX_SECONDS) : UPSTREAM_RETRY_AFTER_DEFAULT_SECONDS;
    await discard();
    return { ok: false, response: tooManyRequests("Upstream rate limit reached; retry shortly", seconds) };
  }
  const clientError = CLIENT_ERROR_STATUSES_WITH_REASON.has(upstream.status);
  const inspectSendTx500 = upstream.status === 500 && opts.rpcSendTransactionId !== undefined;
  if (!upstream.ok && !(clientError && opts.passClientErrorReason) && !inspectSendTx500) {
    await discard();
    return { ok: false, response: jsonError(`Upstream returned HTTP ${upstream.status}`, 502) };
  }
  const declared = Number(upstream.headers.get("content-length") ?? "");
  if (upstream.ok && Number.isFinite(declared) && declared > opts.maxBytes) {
    await discard();
    return { ok: false, response: responseTooLarge(opts.maxBytes) };
  }

  let body: UpstreamBody | null = null;
  if (upstream.body) {
    const reader = upstream.body.getReader();
    let total = 0;
    let ended: BodyFailure | "done" | null = null;
    const stop = (): void => {
      clearTimeout(ceilingTimer);
      controller.abort();
      void reader.cancel().catch(() => {});
    };
    const fail = (failure: BodyFailure): UpstreamBodyError => {
      if (ended === null) ended = failure;
      stop();
      return new UpstreamBodyError(failure);
    };
    const opened: UpstreamBody = {
      async next() {
        for (;;) {
          if (ended !== null && ended !== "done") throw new UpstreamBodyError(ended);
          if (ended === "done") return null;
          let idleTimer: ReturnType<typeof setTimeout> | undefined;
          const idle = new Promise<"idle">((resolve) => {
            idleTimer = setTimeout(() => resolve("idle"), UPSTREAM_IDLE_TIMEOUT_MS);
          });
          let step: ReadableStreamReadResult<Uint8Array> | "idle";
          try {
            step = await Promise.race([reader.read(), idle]);
          } catch {
            throw fail("failed");
          } finally {
            clearTimeout(idleTimer);
          }
          // A body the ceiling ended while this chunk was awaited ends as a failure, never as a short body.
          if (ended !== null && ended !== "done") throw new UpstreamBodyError(ended);
          if (step === "idle") throw fail("stalled");
          if (step.done) {
            ended = "done";
            clearTimeout(ceilingTimer);
            return null;
          }
          if (step.value.byteLength === 0) continue;
          total += step.value.byteLength;
          if (total > opts.maxBytes) throw fail("too_large");
          return step.value;
        }
      },
      stop() {
        if (ended === null) ended = "failed";
        stop();
      },
    };
    const ceilingTimer = backgroundTimer(() => {
      if (ended !== null) return;
      ended = "transfer_ceiling";
      stop();
      opened.onCeiling?.();
    }, UPSTREAM_TRANSFER_CEILING_MS);
    body = opened;
  }
  if (!upstream.ok) {
    if (inspectSendTx500) {
      if (body) {
        const chunks: Uint8Array[] = [];
        let total = 0;
        try {
          for (let chunk = await body.next(); chunk !== null; chunk = await body.next()) {
            chunks.push(chunk);
            total += chunk.byteLength;
            if (total > MAX_UPSTREAM_REASON_BYTES) break;
          }
        } catch {
          total = Number.POSITIVE_INFINITY;
        }
        body.stop();
        if (total <= MAX_UPSTREAM_REASON_BYTES) {
          try {
            const parsed: unknown = JSON.parse(new TextDecoder().decode(concatBytes(chunks)));
            if (
              isPlainObject(parsed) &&
              parsed.jsonrpc === "2.0" &&
              parsed.id === opts.rpcSendTransactionId &&
              isPlainObject(parsed.error) &&
              (parsed.error.code === -32602 || parsed.error.code === -32002) &&
              typeof parsed.error.message === "string" &&
              /\b(?:expired blockhash|blockhash not found|blockhash expired)\b/i.test(parsed.error.message)
            ) {
              return {
                ok: false,
                response: new Response(
                  JSON.stringify({
                    jsonrpc: "2.0",
                    id: opts.rpcSendTransactionId,
                    error: { code: -32002, message: "Transaction blockhash expired before broadcast" },
                  }),
                  { status: 200, headers: UPSTREAM_RESPONSE_HEADERS },
                ),
              };
            }
          } catch {
            // Fall through to generic 502 below; never leak upstream body.
          }
        }
      }
      return { ok: false, response: jsonError("Upstream returned HTTP 500", 502) };
    }
    return { ok: false, response: await clientErrorResponse(upstream.status, body, opts.secrets ?? []) };
  }
  return { ok: true, status: upstream.status, body };
}

/**
 * The client's view of an upstream body: `buffered` chunks first, then the rest pulled one chunk at a
 * time, only when the client is ready for more. No clock runs while the Worker waits for the client
 * except the transfer ceiling, so a client that reads slowly is not cut off by the idle timeout while
 * an upstream that stops sending is. A body that cannot be relayed to its end fails mid-stream: the
 * client sees an error, never a short body presented as complete.
 */
function relayBody(body: UpstreamBody, buffered: Uint8Array[] = [], onBufferedSent?: () => void): ReadableStream<Uint8Array> {
  const pending = buffered.slice();
  let bufferedSent = pending.length === 0;
  const releaseBuffered = (): void => {
    if (bufferedSent) return;
    bufferedSent = true;
    pending.length = 0;
    onBufferedSent?.();
  };
  if (bufferedSent) onBufferedSent?.();
  return new ReadableStream<Uint8Array>({
    start(ctl) {
      body.onCeiling = () => {
        releaseBuffered();
        try {
          ctl.error(new UpstreamBodyError("transfer_ceiling"));
        } catch {
          // The stream already ended.
        }
      };
    },
    async pull(ctl) {
      const next = pending.shift();
      if (next) {
        ctl.enqueue(next);
        if (pending.length === 0) releaseBuffered();
        return;
      }
      try {
        const chunk = await body.next();
        if (chunk === null) ctl.close();
        else ctl.enqueue(chunk);
      } catch (err) {
        try {
          ctl.error(err);
        } catch {
          // The stream already ended.
        }
      }
    },
    cancel() {
      releaseBuffered();
      body.stop();
    },
  });
}

/** Relays one upstream response under the bounds of `openUpstream` and `relayBody`. */
async function proxyUpstream(
  url: string,
  init: { method?: string; headers?: Record<string, string>; body?: string },
  opts: UpstreamOptions,
): Promise<Response> {
  const opened = await openUpstream(url, init, opts);
  if (!opened.ok) return opened.response;
  return new Response(opened.body ? relayBody(opened.body) : null, { status: opened.status, headers: UPSTREAM_RESPONSE_HEADERS });
}

// ---------------------------------------------------------------------------------------------
// Short-lived cache for the discovery scans
// ---------------------------------------------------------------------------------------------

/** How long a discovery answer is reused. Every wallet asks the same scans, so a few seconds absorb a burst. */
const DISCOVERY_CACHE_TTL_MS = 5_000;
const DISCOVERY_CACHE_MAX_ENTRIES = 32;
/** Largest answer kept; a larger one is streamed straight through and never held. */
const DISCOVERY_CACHE_MAX_ENTRY_BYTES = 2 * 1024 * 1024;
const DISCOVERY_CACHE_MAX_TOTAL_BYTES = 16 * 1024 * 1024;
/** Scans being read into memory for the cache at one time; beyond that a scan is streamed straight through. */
const DISCOVERY_MAX_BUFFERING = 8;
/** Longest a request waits for an identical scan already in flight before asking the upstream itself. */
const DISCOVERY_SHARE_WAIT_MS = 3_000;
const DISCOVERY_MAX_KEY_CHARS = 1_024;

/** The part of the Workers execution context this Worker uses. */
interface Waiter {
  waitUntil(promise: Promise<unknown>): void;
}

const discoveryCache = new Map<string, { expiresAt: number; bytes: Uint8Array<ArrayBuffer> }>();
let discoveryCacheBytes = 0;
const discoveryInFlight = new Map<string, Promise<Uint8Array<ArrayBuffer> | null>>();
let discoveryBuffering = 0;

function rememberDiscovery(key: string, bytes: Uint8Array<ArrayBuffer>, nowMs: number): void {
  const dropped = discoveryCache.get(key);
  if (dropped) {
    discoveryCacheBytes -= dropped.bytes.byteLength;
    discoveryCache.delete(key);
  }
  discoveryCache.set(key, { expiresAt: nowMs + DISCOVERY_CACHE_TTL_MS, bytes });
  discoveryCacheBytes += bytes.byteLength;
  for (const [k, v] of discoveryCache) {
    const over = discoveryCache.size > DISCOVERY_CACHE_MAX_ENTRIES || discoveryCacheBytes > DISCOVERY_CACHE_MAX_TOTAL_BYTES;
    if (!over && v.expiresAt > nowMs) break;
    discoveryCache.delete(k);
    discoveryCacheBytes -= v.bytes.byteLength;
  }
}

/** Whether a complete upstream body is a JSON-RPC result (an RPC-level error is never kept). */
function isRpcResult(bytes: Uint8Array): boolean {
  const head = new TextDecoder().decode(bytes.subarray(0, 96));
  return head.includes('"result"') && !head.includes('"error"');
}

/**
 * Relays one scoped discovery scan. The answer depends only on the cluster and the validated call,
 * never on who asks, so an answer of at most `DISCOVERY_CACHE_MAX_ENTRY_BYTES` is kept for
 * `DISCOVERY_CACHE_TTL_MS` and identical scans in flight share one upstream request. Such an answer
 * is read to its end before anything is sent, so a failure of it has a proper status. A larger answer
 * is streamed as it arrives and held nowhere. Memory is bounded by the cache's entry and byte limits
 * plus `DISCOVERY_MAX_BUFFERING` answers being read.
 *
 * The scan is handed to `waitUntil`: others may be waiting for it, so it is read to its end, and gives
 * back its place among the scans in flight, even when the client that started it goes away.
 */
function relayDiscoveryScan(upstreamUrl: string, cluster: string, call: Json, ctx?: Waiter): Promise<Response> {
  const scan = runDiscoveryScan(upstreamUrl, cluster, call);
  ctx?.waitUntil(scan.then(() => undefined, () => undefined));
  return scan;
}

async function runDiscoveryScan(upstreamUrl: string, cluster: string, call: Json): Promise<Response> {
  const init = { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(call) };
  const opts: UpstreamOptions = { maxBytes: MAX_DISCOVERY_RESPONSE_BYTES, passClientErrorReason: false };
  const key = `${cluster}|${init.body}`;
  const fromMemory = (bytes: Uint8Array<ArrayBuffer>): Response => new Response(bytes, { status: 200, headers: UPSTREAM_RESPONSE_HEADERS });
  if (key.length > DISCOVERY_MAX_KEY_CHARS) return proxyUpstream(upstreamUrl, init, opts);

  const cached = discoveryCache.get(key);
  if (cached && cached.expiresAt > Date.now()) return fromMemory(cached.bytes);
  const inFlight = discoveryInFlight.get(key);
  if (inFlight) {
    let waitTimer: ReturnType<typeof setTimeout> | undefined;
    const waited = new Promise<null>((resolve) => {
      waitTimer = setTimeout(() => resolve(null), DISCOVERY_SHARE_WAIT_MS);
    });
    const shared = await Promise.race([inFlight, waited]);
    clearTimeout(waitTimer);
    return shared ? fromMemory(shared) : proxyUpstream(upstreamUrl, init, opts);
  }
  if (discoveryBuffering >= DISCOVERY_MAX_BUFFERING) return proxyUpstream(upstreamUrl, init, opts);

  discoveryBuffering += 1;
  let buffering = true;
  const doneBuffering = (): void => {
    if (!buffering) return;
    buffering = false;
    discoveryBuffering -= 1;
  };
  let share: (bytes: Uint8Array<ArrayBuffer> | null) => void = () => {};
  discoveryInFlight.set(key, new Promise<Uint8Array<ArrayBuffer> | null>((resolve) => { share = resolve; }));
  let handedToStream = false;
  try {
    const opened = await openUpstream(upstreamUrl, init, opts);
    if (!opened.ok) return opened.response;
    if (!opened.body) return new Response(null, { status: opened.status, headers: UPSTREAM_RESPONSE_HEADERS });
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      let chunk: Uint8Array | null;
      try {
        chunk = await opened.body.next();
      } catch (err) {
        return bodyFailureResponse(err, opts.maxBytes);
      }
      if (chunk === null) break;
      chunks.push(chunk);
      total += chunk.byteLength;
      if (total > DISCOVERY_CACHE_MAX_ENTRY_BYTES) {
        // Too large to keep: what was read goes out first and the rest is streamed. The buffering
        // slot stays taken until the client has been handed what was read.
        share(null);
        handedToStream = true;
        return new Response(relayBody(opened.body, chunks, doneBuffering), { status: opened.status, headers: UPSTREAM_RESPONSE_HEADERS });
      }
    }
    const bytes = concatBytes(chunks);
    if (opened.status === 200 && isRpcResult(bytes)) {
      rememberDiscovery(key, bytes, Date.now());
      share(bytes);
    }
    return new Response(bytes, { status: opened.status, headers: UPSTREAM_RESPONSE_HEADERS });
  } finally {
    share(null);
    discoveryInFlight.delete(key);
    if (!handedToStream) doneBuffering();
  }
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

// ---------------------------------------------------------------------------------------------
// Solana RPC proxy: method allow-list with per-method parameter validation
// ---------------------------------------------------------------------------------------------

const BASE58_PUBKEY_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
/** Base58 transaction signature: 64-byte Ed25519 (87..88 chars) up to 2,420-byte ML-DSA-44 (about 3,305 chars). */
const BASE58_SIGNATURE_RE = /^[1-9A-HJ-NP-Za-km-z]{64,3400}$/;
const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
/** Base64 length of the largest transaction any Solana transaction format carries (32,768 B). */
const MAX_TX_BASE64_CHARS = 43_692;
const ALLOWED_COMMITMENTS = new Set(["processed", "confirmed", "finalized"]);
const TOKEN_PROGRAM_IDS = new Set([
  "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
  "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
]);
const MAX_ACCOUNT_SPACE = 10 * 1024 * 1024;
/** Signatures per `getSignatureStatuses` call: the most one gateway relay reports. */
const MAX_SIGNATURE_STATUSES = 64;
/** Signatures per `getSignaturesForAddress` call. */
const MAX_SIGNATURES_LISTED = 25;

type Json = Record<string, unknown>;

function isPlainObject(v: unknown): v is Json {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function isUint(v: unknown, max = Number.MAX_SAFE_INTEGER): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= max;
}

/**
 * Validates an RPC config object: every key must be listed in `allowed`, and each listed key must
 * satisfy its own check. `encoding: "base64"` is the only encoding relayed, so a response is never
 * expanded by `jsonParsed` and never capped at the 128 bytes `base58` allows.
 */
function validConfig(cfg: unknown, allowed: readonly string[], requireBase64: boolean): boolean {
  if (cfg === undefined) return !requireBase64;
  if (!isPlainObject(cfg)) return false;
  for (const key of Object.keys(cfg)) {
    if (!allowed.includes(key)) return false;
  }
  if (requireBase64 ? cfg.encoding !== "base64" : cfg.encoding !== undefined && cfg.encoding !== "base64") return false;
  if (cfg.commitment !== undefined && (typeof cfg.commitment !== "string" || !ALLOWED_COMMITMENTS.has(cfg.commitment))) return false;
  if (cfg.preflightCommitment !== undefined && (typeof cfg.preflightCommitment !== "string" || !ALLOWED_COMMITMENTS.has(cfg.preflightCommitment))) return false;
  if (cfg.minContextSlot !== undefined && !isUint(cfg.minContextSlot)) return false;
  for (const flag of ["skipPreflight", "searchTransactionHistory"]) {
    if (cfg[flag] !== undefined && typeof cfg[flag] !== "boolean") return false;
  }
  if (cfg.maxRetries !== undefined && !isUint(cfg.maxRetries, 20)) return false;
  return true;
}

function isBase64Tx(v: unknown): boolean {
  return typeof v === "string" && v.length > 0 && v.length <= MAX_TX_BASE64_CHARS && BASE64_RE.test(v);
}

const ACCOUNT_READ_KEYS = ["encoding", "commitment"] as const;
const COMMITMENT_KEYS = ["commitment"] as const;
/** Base64 length of the largest v1 transaction (4,096 B), the only kind the swap test run builds. */
const MAX_TEST_RUN_BASE64_CHARS = 5_464;

/**
 * The test run of a swap route before anything is locked, exactly as the SDK sends it: unsigned, against
 * the current state, with one account read back. No other simulation is relayed.
 */
function isSwapTestRun(p: unknown[]): boolean {
  const [tx, cfg] = p;
  if (p.length !== 2 || !isBase64Tx(tx) || (tx as string).length > MAX_TEST_RUN_BASE64_CHARS) return false;
  if (!isPlainObject(cfg) || Object.keys(cfg).length !== 5) return false;
  const { accounts } = cfg;
  return (
    cfg.encoding === "base64" &&
    cfg.commitment === "confirmed" &&
    cfg.sigVerify === false &&
    cfg.replaceRecentBlockhash === true &&
    isPlainObject(accounts) &&
    Object.keys(accounts).length === 2 &&
    accounts.encoding === "base64" &&
    Array.isArray(accounts.addresses) &&
    accounts.addresses.length === 1 &&
    typeof accounts.addresses[0] === "string" &&
    BASE58_PUBKEY_RE.test(accounts.addresses[0])
  );
}

/**
 * Per-method parameter rules. Only methods the app calls are listed, and only with the options it
 * sends: bounded key counts, base64-only whole-account data, `minContextSlot` on the batched
 * account read and the send alone, and no option that makes the upstream do more work than the method needs.
 */
const RPC_PARAM_RULES: Record<string, (p: unknown[]) => boolean> = {
  getAccountInfo: (p) =>
    p.length === 2 && typeof p[0] === "string" && BASE58_PUBKEY_RE.test(p[0]) && validConfig(p[1], ACCOUNT_READ_KEYS, true),
  getMultipleAccounts: (p) =>
    p.length === 2 &&
    Array.isArray(p[0]) &&
    p[0].length >= 1 &&
    p[0].length <= 100 &&
    p[0].every((k) => typeof k === "string" && BASE58_PUBKEY_RE.test(k)) &&
    validConfig(p[1], [...ACCOUNT_READ_KEYS, "minContextSlot"], true),
  getLatestBlockhash: (p) => p.length <= 1 && validConfig(p[0], COMMITMENT_KEYS, false),
  getSlot: (p) => p.length <= 1 && validConfig(p[0], COMMITMENT_KEYS, false),
  getBlockHeight: (p) => p.length <= 1 && validConfig(p[0], COMMITMENT_KEYS, false),
  getEpochInfo: (p) => p.length <= 1 && validConfig(p[0], COMMITMENT_KEYS, false),
  // The leader's identity pays for the test run of a swap route, so the run names nobody's own account.
  getSlotLeader: (p) => p.length <= 1 && validConfig(p[0], COMMITMENT_KEYS, false),
  simulateTransaction: isSwapTestRun,
  getBalance: (p) =>
    p.length >= 1 && p.length <= 2 && typeof p[0] === "string" && BASE58_PUBKEY_RE.test(p[0]) && validConfig(p[1], COMMITMENT_KEYS, false),
  getMinimumBalanceForRentExemption: (p) =>
    p.length >= 1 && p.length <= 2 && isUint(p[0], MAX_ACCOUNT_SPACE) && validConfig(p[1], ["commitment"], false),
  // By token program only: that is the one filter the app sends.
  getTokenAccountsByOwner: (p) =>
    p.length === 3 &&
    typeof p[0] === "string" &&
    BASE58_PUBKEY_RE.test(p[0]) &&
    isPlainObject(p[1]) &&
    Object.keys(p[1]).length === 1 &&
    typeof p[1].programId === "string" &&
    TOKEN_PROGRAM_IDS.has(p[1].programId) &&
    validConfig(p[2], ACCOUNT_READ_KEYS, true),
  sendTransaction: (p) =>
    p.length === 2 &&
    isBase64Tx(p[0]) &&
    validConfig(p[1], ["encoding", "skipPreflight", "preflightCommitment", "maxRetries", "minContextSlot"], true),
  getSignatureStatuses: (p) =>
    p.length >= 1 &&
    p.length <= 2 &&
    Array.isArray(p[0]) &&
    p[0].length >= 1 &&
    p[0].length <= MAX_SIGNATURE_STATUSES &&
    p[0].every((sig) => typeof sig === "string" && BASE58_SIGNATURE_RE.test(sig)) &&
    validConfig(p[1], ["searchTransactionHistory"], false),
  // The wallet checks that a recipient's own Solana wallet signed their directory entry: it lists the newest
  // transactions of that entry and reads a few of them.
  getSignaturesForAddress: (p) =>
    p.length === 2 &&
    typeof p[0] === "string" &&
    BASE58_PUBKEY_RE.test(p[0]) &&
    isPlainObject(p[1]) &&
    p[1].encoding === undefined &&
    isUint(p[1].limit, MAX_SIGNATURES_LISTED) &&
    p[1].limit > 0 &&
    validConfig(p[1], ["limit", "commitment"], false),
  getTransaction: (p) =>
    p.length === 2 &&
    typeof p[0] === "string" &&
    BASE58_SIGNATURE_RE.test(p[0]) &&
    isPlainObject(p[1]) &&
    (p[1].maxSupportedTransactionVersion === undefined || isUint(p[1].maxSupportedTransactionVersion, 2)) &&
    validConfig(p[1], ["encoding", "commitment", "maxSupportedTransactionVersion"], true),
};

const CANONICAL_AUDREN_PROGRAM_ID = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/** Longest byte prefix a discovery scan may be narrowed to. */
const MAX_SCAN_PREFIX_BYTES = 4;

/** Number of bytes a short base58 string decodes to, or `null` when it is not base58 or is longer than 8 characters. */
function shortBase58ByteLength(text: string): number | null {
  if (text.length === 0 || text.length > 8) return null;
  let zeros = 0;
  while (zeros < text.length && text[zeros] === "1") zeros += 1;
  let value = 0;
  for (let i = zeros; i < text.length; i++) {
    const digit = BASE58_ALPHABET.indexOf(text[i]!);
    if (digit < 0) return null;
    value = value * 58 + digit;
  }
  let significant = 0;
  for (let v = value; v > 0; v = Math.floor(v / 256)) significant += 1;
  return zeros + significant;
}

/**
 * The three live-account scans the app runs. Each is identified by its `(dataSize, magic at offset
 * 0)` pair, because sizes are shared between kinds. `prefixOffset` is where a hash-distributed field
 * of the account starts: a card's config hash (computed by the program, so a card's creator cannot
 * choose it), a ticket's nullifier, a vault's mint. A scan may be narrowed to accounts whose field
 * begins with a given 1..4-byte prefix, which lets a client that can no longer fit the whole kind in
 * one response read it as a fixed set of ranges that does not depend on what the wallet holds.
 * `pubkeyOffset` is the one further `memcmp` a kind accepts (a card's reclaim destination).
 */
const SCOPED_DISCOVERY_KINDS: ReadonlyArray<{ dataSize: number; magic: string; prefixOffset: number; pubkeyOffset?: number }> = [
  { dataSize: 288, magic: "Bvp8mj7wjb6", prefixOffset: 256, pubkeyOffset: 176 }, // Spending Cards, base58("AUDRCRD1")
  { dataSize: 480, magic: "Bvp8mjZ7CE4", prefixOffset: 56 }, // Heavy-DeFi escrow tickets, base58("AUDRTKT1")
  { dataSize: 288, magic: "Bvp8mjc5WGg", prefixOffset: 32 }, // Registered asset vaults, base58("AUDRVLT1")
];

/**
 * Whether a `getProgramAccounts` call is one of the scoped discovery scans: the canonical program,
 * base64 encoding, and exactly a `dataSize` filter and the kind's magic at offset 0, optionally with
 * the kind's prefix filter and its pubkey filter, each at most once. A `memcmp` carries `offset` and
 * `bytes` only. Every other `getProgramAccounts` call is refused with HTTP 403.
 */
function isAllowedScopedProgramAccounts(item: unknown): boolean {
  if (!isPlainObject(item)) return false;
  if (item.method !== "getProgramAccounts" || !Array.isArray(item.params) || item.params.length !== 2) return false;
  const [programId, cfg] = item.params as unknown[];
  if (programId !== CANONICAL_AUDREN_PROGRAM_ID || !isPlainObject(cfg)) return false;
  for (const key of Object.keys(cfg)) {
    if (key !== "encoding" && key !== "commitment" && key !== "filters") return false;
  }
  if (cfg.encoding !== "base64") return false;
  if (cfg.commitment !== undefined && (typeof cfg.commitment !== "string" || !ALLOWED_COMMITMENTS.has(cfg.commitment))) return false;
  if (!Array.isArray(cfg.filters) || cfg.filters.length < 2 || cfg.filters.length > 4) return false;

  let dataSize: number | null = null;
  const memcmpAt = new Map<number, string>();
  for (const filter of cfg.filters) {
    if (!isPlainObject(filter)) return false;
    const keys = Object.keys(filter);
    if (keys.length !== 1) return false;
    if (keys[0] === "dataSize") {
      if (!isUint(filter.dataSize) || dataSize !== null) return false;
      dataSize = filter.dataSize;
    } else if (keys[0] === "memcmp") {
      const m = filter.memcmp;
      if (!isPlainObject(m) || Object.keys(m).length !== 2 || !isUint(m.offset) || typeof m.bytes !== "string") return false;
      if (memcmpAt.has(m.offset)) return false;
      memcmpAt.set(m.offset, m.bytes);
    } else {
      return false;
    }
  }

  const kind = SCOPED_DISCOVERY_KINDS.find((k) => k.dataSize === dataSize && k.magic === memcmpAt.get(0));
  if (!kind) return false;
  for (const [offset, bytes] of memcmpAt) {
    if (offset === 0) continue;
    if (offset === kind.prefixOffset) {
      const length = shortBase58ByteLength(bytes);
      if (length === null || length < 1 || length > MAX_SCAN_PREFIX_BYTES) return false;
    } else if (offset === kind.pubkeyOffset) {
      if (!BASE58_PUBKEY_RE.test(bytes)) return false;
    } else {
      return false;
    }
  }
  return true;
}

type RpcCheck = { ok: true; call: Json; discovery: boolean } | { ok: false; status: number; message: string };

/** Validates one JSON-RPC call and returns the exact object forwarded upstream (only the four standard members). */
function checkRpcCall(item: unknown): RpcCheck {
  if (!isPlainObject(item)) return { ok: false, status: 400, message: "Invalid JSON-RPC payload" };
  const { method } = item;
  const params = item.params === undefined ? [] : item.params;
  const id = item.id;
  if (typeof method !== "string" || method.length > 64) {
    return { ok: false, status: 403, message: "RPC method not allowlisted" };
  }
  if (id !== undefined && id !== null && typeof id !== "number" && !(typeof id === "string" && id.length <= 64)) {
    return { ok: false, status: 400, message: "Invalid JSON-RPC id" };
  }
  if (!Array.isArray(params)) return { ok: false, status: 400, message: `Invalid params for ${method}` };
  const call: Json = id === undefined ? { jsonrpc: "2.0", method, params } : { jsonrpc: "2.0", id, method, params };
  if (method === "getProgramAccounts") {
    return isAllowedScopedProgramAccounts(call)
      ? { ok: true, call, discovery: true }
      : { ok: false, status: 403, message: "RPC method not allowlisted: getProgramAccounts" };
  }
  const rule = Object.hasOwn(RPC_PARAM_RULES, method) ? RPC_PARAM_RULES[method] : undefined;
  if (!rule) return { ok: false, status: 403, message: `RPC method not allowlisted: ${method.slice(0, 64)}` };
  if (!rule(params)) return { ok: false, status: 400, message: `Invalid params for ${method}` };
  return { ok: true, call, discovery: false };
}

async function handleRpcProxy(request: Request, upstreamUrl: string | undefined, cluster: "mainnet" | "devnet", ctx?: Waiter): Promise<Response> {
  if (request.method !== "POST") return jsonError("Method not allowed", 405);
  // There is no default: Solana's public endpoints answer 403 to every request that comes from a Worker.
  if (!upstreamUrl) {
    const setting = cluster === "mainnet" ? "MAINNET_RPC_URL" : "DEVNET_RPC_URL";
    return jsonError(
      `This site has no Solana RPC for ${cluster}. Operator: set ${setting} on this Worker to an RPC endpoint that accepts requests from Cloudflare Workers. Solana's public endpoints refuse them.`,
      501,
    );
  }
  const body = await readBodyCapped(request, MAX_API_BODY_BYTES);
  if (!body.ok) return body.response;
  let parsed: unknown;
  try {
    parsed = JSON.parse(body.text);
  } catch {
    return jsonError("Invalid JSON-RPC payload", 400);
  }
  // One call per request: the app never batches, and a batch would multiply what one rate-limit unit
  // can make the upstream do.
  if (Array.isArray(parsed)) return jsonError("JSON-RPC batches are not accepted; send one call per request", 400);
  const checked = checkRpcCall(parsed);
  if (!checked.ok) return jsonError(checked.message, checked.status);
  // Only the validated, re-built call is forwarded: never the raw body, never an unknown member.
  if (checked.discovery) return relayDiscoveryScan(upstreamUrl, cluster, checked.call, ctx);
  return proxyUpstream(
    upstreamUrl,
    { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(checked.call) },
    {
      maxBytes: MAX_RPC_RESPONSE_BYTES,
      passClientErrorReason: false,
      ...(checked.call.method === "sendTransaction"
        ? { rpcSendTransactionId: (checked.call.id ?? null) as string | number | null }
        : {}),
    },
  );
}

type BodyMemberCheck = (value: unknown) => boolean;
const isPubkeyMember: BodyMemberCheck = (v) => typeof v === "string" && BASE58_PUBKEY_RE.test(v);
const isBooleanMember: BodyMemberCheck = (v) => typeof v === "boolean";

/** Members of the `swap-instructions` bodies the app sends. `quoteResponse` is the aggregator's own quote, forwarded as issued. */
const JUPITER_SWAP_BODY: Readonly<Record<string, BodyMemberCheck>> = {
  quoteResponse: isPlainObject,
  userPublicKey: isPubkeyMember,
  feeAccount: isPubkeyMember,
  wrapAndUnwrapSol: isBooleanMember,
  useSharedAccounts: isBooleanMember,
  dynamicComputeUnitLimit: isBooleanMember,
};
const DFLOW_SWAP_BODY: Readonly<Record<string, BodyMemberCheck>> = {
  quoteResponse: isPlainObject,
  userPublicKey: isPubkeyMember,
  feeAccount: isPubkeyMember,
  wrapAndUnwrapSol: isBooleanMember,
  transactionVersion: (v) => typeof v === "string" && /^[a-z0-9]{1,8}$/.test(v),
};

/**
 * Reads an aggregator POST body of at most 256 KiB and returns it re-serialized. It must be a JSON
 * object that names a `quoteResponse` and a `userPublicKey` and carries no member outside `members`,
 * each of the expected type.
 */
async function readSwapBody(
  request: Request,
  members: Readonly<Record<string, BodyMemberCheck>>,
): Promise<{ ok: true; body: string } | { ok: false; response: Response }> {
  const raw = await readBodyCapped(request, MAX_API_BODY_BYTES);
  if (!raw.ok) return raw;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw.text);
  } catch {
    return { ok: false, response: jsonError("Request body must be JSON", 400) };
  }
  if (!isPlainObject(parsed)) return { ok: false, response: jsonError("Request body must be a JSON object", 400) };
  for (const [key, value] of Object.entries(parsed)) {
    const check = Object.hasOwn(members, key) ? members[key] : undefined;
    if (!check) return { ok: false, response: jsonError(`Unsupported body member: ${key.slice(0, 64)}`, 400) };
    if (!check(value)) return { ok: false, response: jsonError(`Invalid body member: ${key}`, 400) };
  }
  if (parsed.quoteResponse === undefined || parsed.userPublicKey === undefined) {
    return { ok: false, response: jsonError("Request body must carry quoteResponse and userPublicKey", 400) };
  }
  return { ok: true, body: JSON.stringify(parsed) };
}

/** Path words that name an API. Any other part of a configured URL can be an access token. */
const PUBLIC_PATH_WORDS = new Set(["api", "swap", "quote", "dex", "aggregator", "jupiter", "titan", "dflow", "v1", "v2", "v3", "v4", "v5", "v6"]);

/** The parts of an upstream's base URL that its error texts may repeat but this proxy must not. */
function urlSecrets(base: string): string[] {
  let url: URL;
  try {
    url = new URL(base);
  } catch {
    return [base];
  }
  const parts = [url.host, url.username, url.password, ...url.pathname.split("/"), ...url.searchParams.values()];
  return parts
    .flatMap((part) => {
      try {
        return [part, decodeURIComponent(part)];
      } catch {
        return [part];
      }
    })
    .filter((part) => part.length > 0 && !PUBLIC_PATH_WORDS.has(part.toLowerCase()));
}

/**
 * Upstream bounds for an aggregator call to `base` that carries `credentials`. A header value such as
 * `Bearer X` is a secret as a whole and in its parts, because an upstream may repeat the bare token.
 */
function aggregatorUpstream(base: string, ...credentials: string[]): UpstreamOptions {
  const tokens = credentials.flatMap((c) => [c, ...c.split(/\s+/).filter((part) => !/^(?:bearer|basic|token)$/i.test(part))]);
  return { maxBytes: MAX_AGGREGATOR_RESPONSE_BYTES, passClientErrorReason: true, secrets: [...urlSecrets(base), ...tokens].filter((c) => c.length > 0) };
}

async function handleJupiterProxy(request: Request, env: Env, kind: "quote" | "swap-instructions"): Promise<Response> {
  const apiKey = env.JUPITER_API_KEY?.trim() ?? "";
  const base = (env.JUPITER_API_URL?.trim() || "https://lite-api.jup.ag/swap/v1").replace(/\/+$/, "");
  const headers: Record<string, string> = { accept: "application/json", "content-type": "application/json" };
  if (apiKey) headers["x-api-key"] = apiKey;
  const upstream = aggregatorUpstream(base, apiKey);

  if (kind === "quote") {
    if (request.method !== "GET") return jsonError("Method not allowed", 405);
    const filtered = validateAndFilterQuery(new URL(request.url), JUPITER_QUERY_PARAMS);
    if (!filtered.ok) return jsonError(`Unsupported query parameter: ${filtered.badKey}`, 400);
    return proxyUpstream(`${base}/quote${filtered.search}`, { headers }, upstream);
  }
  if (request.method !== "POST") return jsonError("Method not allowed", 405);
  const body = await readSwapBody(request, JUPITER_SWAP_BODY);
  if (!body.ok) return body.response;
  return proxyUpstream(`${base}/swap-instructions`, { method: "POST", headers, body: body.body }, upstream);
}

async function handleBloxrouteProxy(request: Request, env: Env): Promise<Response> {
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
  return proxyUpstream(`${base}/v1/swap-instructions${filtered.search}`, { headers }, aggregatorUpstream(base, auth));
}

async function handleTitanProxy(request: Request, env: Env): Promise<Response> {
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
  return proxyUpstream(`${base}/quote/swap${filtered.search}`, { headers }, aggregatorUpstream(base, apiKey));
}

async function handleDFlowProxy(request: Request, env: Env, kind: "quote" | "swap-instructions"): Promise<Response> {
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
    return proxyUpstream(`${base}/quote${filtered.search}`, { headers }, aggregatorUpstream(base, apiKey));
  }
  if (request.method !== "POST") return jsonError("Method not allowed", 405);
  const body = await readSwapBody(request, DFLOW_SWAP_BODY);
  if (!body.ok) return body.response;
  return proxyUpstream(`${base}/swap-instructions`, { method: "POST", headers, body: body.body }, aggregatorUpstream(base, apiKey));
}

async function handleOkxProxy(request: Request, env: Env): Promise<Response> {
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
  return proxyUpstream(`${base}${reqPath}${filtered.search}`, { headers }, aggregatorUpstream(base, apiKey, secretKey, passphrase, bytesToBase64(sig)));
}

// ---------------------------------------------------------------------------------------------
// Static assets
// ---------------------------------------------------------------------------------------------

/**
 * A `<script>` element as the HTML tokenizer delimits it: a start tag whose attribute values may hold
 * `>` inside quotes, then raw text up to the first `</script` that is followed by whitespace, `/` or `>`.
 */
const INLINE_SCRIPT_RE = /<script(?=[\s/>])((?:[^>"']|"[^"]*"|'[^']*')*)>([\s\S]*?)<\/script(?=[\s/>])/gi;
const HTML_CSP_CACHE_ENTRIES = 64;
/** Policy of a complete HTML document, by asset version: `<path>|<ETag>`, or `404|<ETag>` for the not-found page. */
const htmlCspCache = new Map<string, string>();

/**
 * Base64 SHA-256 of every inline `<script>` in an HTML document, in the form CSP `'sha256-…'`
 * sources take. A browser hashes the script's text as its parser produced it, so the text is put
 * through the same input preprocessing first: CR LF and a lone CR become LF, and NUL becomes U+FFFD.
 */
async function inlineScriptHashes(html: string): Promise<string[]> {
  const hashes = new Set<string>();
  const enc = new TextEncoder();
  for (const m of html.matchAll(INLINE_SCRIPT_RE)) {
    const attrs = m[1] ?? "";
    const body = (m[2] ?? "").replace(/\r\n?/g, "\n").replace(/\0/g, "\uFFFD");
    if (/(?:^|\s)src\s*=/i.test(attrs) || body.length === 0) continue;
    hashes.add(bytesToBase64(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(body)))));
  }
  return [...hashes];
}

function rememberHtmlCsp(cacheKey: string, csp: string): void {
  htmlCspCache.set(cacheKey, csp);
  if (htmlCspCache.size > HTML_CSP_CACHE_ENTRIES) {
    const oldest = htmlCspCache.keys().next().value;
    if (oldest !== undefined) htmlCspCache.delete(oldest);
  }
}

function isHtmlResponse(response: Response): boolean {
  return (response.headers.get("content-type") ?? "").toLowerCase().includes("text/html");
}

/** Key under which the policy of a complete document response is remembered, or `null` when it has no ETag. */
function htmlCspKey(status: number, pathname: string, etag: string | null): string | null {
  return etag ? `${status === 404 ? "404" : pathname}|${etag}` : null;
}

/** The request for the whole current document at this URL: a GET with no range and no validators. */
function wholeDocumentRequest(request: Request): Request {
  const headers = new Headers(request.headers);
  for (const name of ["range", "if-range", "if-none-match", "if-modified-since"]) headers.delete(name);
  return new Request(request.url, { method: "GET", headers });
}

/**
 * Fetches the whole document at this URL and returns it with its policy, remembering the policy for
 * its version. `null` when what comes back is not a complete HTML document.
 */
async function fetchDocumentWithPolicy(
  request: Request,
  env: Env,
  url: URL,
): Promise<{ response: Response; bytes: Uint8Array<ArrayBuffer>; csp: string; etag: string | null } | null> {
  const response = await env.ASSETS.fetch(wholeDocumentRequest(request));
  if (!isHtmlResponse(response) || (response.status !== 200 && response.status !== 404) || response.headers.has("content-range")) {
    await response.body?.cancel().catch(() => {});
    return null;
  }
  const bytes = new Uint8Array(await response.arrayBuffer());
  const csp = contentSecurityPolicy(await inlineScriptHashes(new TextDecoder().decode(bytes)));
  const etag = response.headers.get("etag");
  const cacheKey = htmlCspKey(response.status, url.pathname, etag);
  if (cacheKey) rememberHtmlCsp(cacheKey, csp);
  return { response, bytes, csp, etag };
}

/** The first 8 hex digits of the prover's SHA-256 (`AUDREN.wasmSha256` in lib/protocol.ts), as the app requests it. */
const PROVER_WASM_VERSION = "5d7666e2";

function assetHeaders(assetResponse: Response, url: URL): Headers {
  const headers = new Headers(assetResponse.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    headers.set(k, v);
  }
  // The static export and the inline script hashes both use UTF-8. Tell the
  // browser up front, even when the asset binding returns a bare media type.
  if (headers.get("content-type")?.toLowerCase() === "text/html") {
    headers.set("content-type", "text/html; charset=utf-8");
  }
  if (assetResponse.ok && url.pathname.startsWith("/wasm/")) {
    // Only a URL that names the content may be kept for good. Under any other one, a file cached once would
    // stay after an update, and the prover and the page would no longer fit together.
    const pinned = url.pathname === "/wasm/audren_prover.wasm" && url.searchParams.get("v") === PROVER_WASM_VERSION;
    headers.set("cache-control", pinned ? "public, max-age=31536000, immutable" : "no-cache");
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
  return headers;
}

// In fresh macOS and iOS WebKit views, a small HTTP/3 navigation can finish with
// status 200 but an empty DOM before a single script loads. Write the beginning
// immediately and defer the rest for these initial navigations only. Preserve
// the bytes, CSP and validators, and let the edge handle analytics and compression.
function splitWebKitDocument(request: Request): boolean {
  const protocol = (request as Request & { cf?: { httpProtocol?: string } }).cf?.httpProtocol;
  if (protocol !== "HTTP/3" || request.method !== "GET") return false;
  const { headers } = request;
  if (headers.has("if-none-match") || headers.has("if-modified-since") || headers.has("range")) return false;
  const dest = headers.get("sec-fetch-dest");
  if (dest && dest !== "document") return false;
  const ua = headers.get("user-agent") ?? "";
  return ua.includes("AppleWebKit/") && !ua.includes("Chrome/");
}

function streamDocument(bytes: Uint8Array): ReadableStream<Uint8Array> {
  let timer: ReturnType<typeof setTimeout>;
  return new ReadableStream<Uint8Array>({
    start(controller) {
      const split = Math.min(8192, Math.floor(bytes.length / 2));
      controller.enqueue(bytes.subarray(0, split));
      timer = setTimeout(() => {
        controller.enqueue(bytes.subarray(split));
        controller.close();
      }, 40);
    },
    cancel() {
      clearTimeout(timer);
    },
  });
}

/**
 * Serves one static asset. Every answer about an HTML document carries the policy computed from that
 * document's own bytes, whatever the method and whether or not this isolate has seen the document:
 * - GET: the document is hashed, or streamed through when its version's policy is already known.
 * - HEAD: the policy of the document a GET would return.
 * - 304: the policy of the version being revalidated. A browser keeps the headers stored with its
 *   cached copy except those a 304 repeats, so a 304 without the policy would leave whatever policy
 *   that copy was first served with in force. When the policy is not known here, the document is
 *   fetched and hashed; if it is still the version the browser holds, the 304 goes out with its
 *   policy, and otherwise the current document does.
 * - A range of a document is never served: the whole document is, with its policy.
 */
async function serveAsset(request: Request, env: Env, url: URL): Promise<Response> {
  let assetResponse = await env.ASSETS.fetch(request);
  let ranged = request.headers.has("range");
  if (assetResponse.status === 206 && isHtmlResponse(assetResponse)) {
    await assetResponse.body?.cancel().catch(() => {});
    const whole = new Headers(request.headers);
    whole.delete("range");
    whole.delete("if-range");
    assetResponse = await env.ASSETS.fetch(new Request(request, { headers: whole }));
    ranged = false;
  }
  const headers = assetHeaders(assetResponse, url);
  const etag = headers.get("etag");
  const isHead = request.method === "HEAD";

  if (assetResponse.status === 304) {
    const known = etag ? htmlCspCache.get(`${url.pathname}|${etag}`) : undefined;
    if (known) {
      headers.set("content-security-policy", known);
      return new Response(null, { status: 304, statusText: assetResponse.statusText, headers });
    }
    // A 304 that names a type other than HTML is not a document: the policy without hashes applies.
    if (headers.has("content-type") && !isHtmlResponse(assetResponse)) {
      return new Response(null, { status: 304, statusText: assetResponse.statusText, headers });
    }
    const current = await fetchDocumentWithPolicy(request, env, url);
    if (!current) return new Response(null, { status: 304, statusText: assetResponse.statusText, headers });
    if (current.response.status === 200 && current.etag !== null && current.etag === etag) {
      headers.set("content-security-policy", current.csp);
      return new Response(null, { status: 304, statusText: assetResponse.statusText, headers });
    }
    const currentHeaders = assetHeaders(current.response, url);
    currentHeaders.set("content-security-policy", current.csp);
    return new Response(isHead ? null : current.bytes, { status: current.response.status, statusText: current.response.statusText, headers: currentHeaders });
  }

  if (isHtmlResponse(assetResponse) && isHead) {
    const known = htmlCspCache.get(htmlCspKey(assetResponse.status, url.pathname, etag) ?? "");
    const csp = known ?? (await fetchDocumentWithPolicy(request, env, url))?.csp;
    if (csp) headers.set("content-security-policy", csp);
    else headers.delete("content-security-policy");
    return new Response(null, { status: assetResponse.status, statusText: assetResponse.statusText, headers });
  }

  if (isHtmlResponse(assetResponse) && assetResponse.body) {
    // A policy is remembered only for a complete document: a 200, or the not-found page, answering a
    // request that asked for no range. Anything else is hashed for the bytes sent and not remembered.
    const complete =
      !ranged && !headers.has("content-range") && (assetResponse.status === 200 || assetResponse.status === 404);
    const cacheKey = complete ? htmlCspKey(assetResponse.status, url.pathname, etag) : null;
    const known = cacheKey ? htmlCspCache.get(cacheKey) : undefined;
    const split = complete && assetResponse.status === 200 && splitWebKitDocument(request);
    if (known && !split) {
      // Same asset version as one already hashed: the body streams through untouched.
      headers.set("content-security-policy", known);
      return new Response(assetResponse.body, { status: assetResponse.status, statusText: assetResponse.statusText, headers });
    }
    // The document is served byte-for-byte; it is only read here to list its inline scripts in the CSP.
    const bytes = new Uint8Array(await assetResponse.arrayBuffer());
    const csp = known ?? contentSecurityPolicy(await inlineScriptHashes(new TextDecoder().decode(bytes)));
    if (cacheKey && !known) rememberHtmlCsp(cacheKey, csp);
    headers.set("content-security-policy", csp);
    const body = split && bytes.length > 1 ? streamDocument(bytes) : bytes;
    return new Response(body, { status: assetResponse.status, statusText: assetResponse.statusText, headers });
  }
  return new Response(assetResponse.body, {
    status: assetResponse.status,
    statusText: assetResponse.statusText,
    headers,
  });
}

/** One `/api/*` route: which same-origin guard admits a request to it, and what serves an admitted request. */
interface ApiRoute {
  /** `true`: only this site's own pages (an `Origin` or `Sec-Fetch-Site: same-origin` must say so). `false`: anything but another site. */
  strict: boolean;
  serve(): Promise<Response>;
}

function apiRoute(request: Request, env: Env, pathname: string, ctx?: Waiter): ApiRoute {
  switch (pathname) {
    case "/api/rpc/mainnet":
      return {
        strict: true,
        serve: () => handleRpcProxy(request, env.MAINNET_RPC_URL?.trim(), "mainnet", ctx),
      };
    case "/api/rpc/devnet":
      return {
        strict: true,
        serve: () => handleRpcProxy(request, env.DEVNET_RPC_URL?.trim(), "devnet", ctx),
      };
    case "/api/swap/providers":
      return {
        strict: false,
        serve: async () => {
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
        },
      };
    // Without a key the Jupiter route spends nothing of this deployment's own.
    case "/api/jupiter/quote":
      return { strict: Boolean(env.JUPITER_API_KEY?.trim()), serve: () => handleJupiterProxy(request, env, "quote") };
    case "/api/jupiter/swap-instructions":
      return { strict: Boolean(env.JUPITER_API_KEY?.trim()), serve: () => handleJupiterProxy(request, env, "swap-instructions") };
    case "/api/bloxroute/swap-instructions":
      return { strict: true, serve: () => handleBloxrouteProxy(request, env) };
    case "/api/titan/quote/swap":
      return { strict: true, serve: () => handleTitanProxy(request, env) };
    case "/api/dflow/quote":
      return { strict: true, serve: () => handleDFlowProxy(request, env, "quote") };
    case "/api/dflow/swap-instructions":
      return { strict: true, serve: () => handleDFlowProxy(request, env, "swap-instructions") };
    case "/api/okx/swap-instruction":
      return { strict: true, serve: () => handleOkxProxy(request, env) };
    default:
      return { strict: false, serve: async () => jsonError("Not found", 404) };
  }
}

async function route(request: Request, env: Env, ctx?: Waiter): Promise<Response> {
  const url = new URL(request.url);
  if (!url.pathname.startsWith("/api/")) return serveAsset(request, env, url);

  // Cloudflare sets CF-Connecting-IP on every request it delivers to a Worker.
  const client = rateLimitKeyForAddress(request.headers.get("cf-connecting-ip"));
  const target = apiRoute(request, env, url.pathname, ctx);
  // The guard comes first. A request it refuses is charged to the client's "refused" key, never to
  // the key its own requests use: another website can make a visitor's browser send requests here,
  // and those must not use up the budget of the visitor's wallet.
  const admitted = target.strict ? isStrictSameOriginBrowserRequest(request) : isSameOriginApiRequest(request);
  const budget = await takeApiBudget(env, admitted ? client : `${REFUSED_SCOPE}${client}`);
  if (!budget.ok) return tooManyRequests("Too many requests; retry shortly", budget.retryAfterSeconds);
  if (!admitted) {
    return jsonError(
      target.strict ? "Same-origin browser requests are required on this proxy." : "Cross-origin API requests are not permitted on this proxy.",
      403,
    );
  }
  return target.serve();
}

const worker = {
  async fetch(request: Request, env: Env, ctx?: Waiter): Promise<Response> {
    try {
      return await route(request, env, ctx);
    } catch (err) {
      return unexpectedError(request, err);
    }
  },
};

export default worker;
