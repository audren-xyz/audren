/**
 * Bounded HTTP reads for every remote the SDK talks to (Solana RPC, gateways, aggregators, WASM hosts).
 *
 * A remote endpoint is untrusted input: it can answer with a body of any size or never finish one.
 * `fetchBounded` gives each request one deadline that covers headers AND body, refuses bodies above a
 * byte ceiling before and while reading, and hands back the bytes exactly once.
 */

export type HttpBoundsReason = "timeout" | "too_large" | "redirect" | "unreachable";

export class HttpBoundsError extends Error {
  readonly reason: HttpBoundsReason;

  constructor(reason: HttpBoundsReason, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "HttpBoundsError";
    this.reason = reason;
  }
}

export interface HttpBounds {
  /** Label used in error messages (e.g. `Solana RPC`, `Gateway`, `Jupiter`). */
  label: string;
  /** One deadline for connect + headers + full body. */
  timeoutMs: number;
  /** Hard ceiling on the decoded response body in bytes. */
  maxBytes: number;
  /** `"manual"` turns any 3xx into an `HttpBoundsError("redirect")`. */
  redirect?: "follow" | "manual";
}

export interface BoundedResponse {
  status: number;
  ok: boolean;
  headers: Headers;
  bytes: Uint8Array;
}

/** Bodies of JSON control-plane calls (quotes, relay receipts, scalar RPC results). */
export const HTTP_MAX_JSON_BYTES = 256 * 1024;
/** Text kept from an error body for diagnostics; the rest is never read. */
export const HTTP_MAX_ERROR_BYTES = 4 * 1024;
export const HTTP_DEFAULT_TIMEOUT_MS = 15_000;

function concatChunks(chunks: Uint8Array[], total: number): Uint8Array {
  if (chunks.length === 1) return chunks[0];
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

async function readBodyBounded(res: Response, bounds: HttpBounds, cap: number): Promise<Uint8Array> {
  const tooLarge = () =>
    new HttpBoundsError("too_large", `${bounds.label} response exceeds ${cap} bytes`);
  const declared = Number(res.headers?.get?.("content-length") ?? "");
  if (Number.isFinite(declared) && declared > cap) {
    await res.body?.cancel?.().catch(() => {});
    throw tooLarge();
  }
  const reader = res.body?.getReader?.();
  if (!reader) {
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.length > cap) throw tooLarge();
    return buf;
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.length;
    if (total > cap) {
      await reader.cancel().catch(() => {});
      throw tooLarge();
    }
    chunks.push(value);
  }
  return chunks.length === 0 ? new Uint8Array(0) : concatChunks(chunks, total);
}

/**
 * Performs one HTTP request under a single deadline and a byte ceiling.
 * Non-2xx bodies are read up to `HTTP_MAX_ERROR_BYTES` only (truncated, never rejected for size),
 * so an error page can be reported without buffering it.
 */
export async function fetchBounded(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  bounds: HttpBounds,
): Promise<BoundedResponse> {
  const ctl = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    ctl.abort();
  }, bounds.timeoutMs);
  const outer = init.signal ?? undefined;
  const onOuterAbort = () => ctl.abort();
  if (outer) {
    if (outer.aborted) ctl.abort();
    else outer.addEventListener("abort", onOuterAbort, { once: true });
  }
  try {
    const res = await fetchImpl(url, { ...init, redirect: bounds.redirect ?? "follow", signal: ctl.signal });
    // A browser `fetch` with `redirect: "manual"` hides the redirect behind an opaque response (status 0).
    const redirected = (res.status >= 300 && res.status < 400) || res.status === 0 || res.type === "opaqueredirect";
    if (bounds.redirect === "manual" && redirected) {
      await res.body?.cancel?.().catch(() => {});
      throw new HttpBoundsError("redirect", `${bounds.label} returned unexpected HTTP redirect (${res.status})`);
    }
    let bytes: Uint8Array;
    if (res.ok) {
      bytes = await readBodyBounded(res, bounds, bounds.maxBytes);
    } else {
      bytes = await readErrorPrefix(res);
    }
    return { status: res.status, ok: res.ok, headers: res.headers, bytes };
  } catch (e) {
    if (timedOut) {
      throw new HttpBoundsError("timeout", `${bounds.label} did not answer within ${bounds.timeoutMs} ms`);
    }
    // `fetch` reports every network failure as a bare TypeError that names neither the remote nor the request.
    if (e instanceof TypeError && !outer?.aborted) {
      throw new HttpBoundsError("unreachable", `${bounds.label} could not be reached, or the connection dropped before it answered`, { cause: e });
    }
    throw e;
  } finally {
    clearTimeout(timer);
    outer?.removeEventListener("abort", onOuterAbort);
  }
}

async function readErrorPrefix(res: Response): Promise<Uint8Array> {
  const reader = res.body?.getReader?.();
  if (!reader) {
    const buf = new Uint8Array(await res.arrayBuffer().catch(() => new ArrayBuffer(0)));
    return buf.subarray(0, HTTP_MAX_ERROR_BYTES);
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (total < HTTP_MAX_ERROR_BYTES) {
    const { done, value } = await reader.read().catch(() => ({ done: true, value: undefined }));
    if (done) break;
    if (!value) continue;
    const room = HTTP_MAX_ERROR_BYTES - total;
    chunks.push(value.length > room ? value.subarray(0, room) : value);
    total += Math.min(value.length, room);
  }
  await reader.cancel().catch(() => {});
  return chunks.length === 0 ? new Uint8Array(0) : concatChunks(chunks, total);
}

export function decodeUtf8(bytes: Uint8Array): string {
  return new TextDecoder().decode(bytes);
}

/** Parses a bounded response body as JSON; a non-JSON body is an error naming the remote, not a `SyntaxError`. */
export function parseBoundedJson<T>(res: BoundedResponse, label: string): T {
  try {
    return JSON.parse(decodeUtf8(res.bytes)) as T;
  } catch {
    throw new Error(`${label} returned a non-JSON body (HTTP ${res.status})`);
  }
}

const UNSAFE_TEXT = /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g;

/** Removes control, zero-width and bidirectional-override characters from untrusted text. */
export function stripUnsafeText(value: string): string {
  return value.replace(UNSAFE_TEXT, "");
}

/**
 * Makes remote-supplied text safe to show or log: strips control, zero-width and bidirectional-override
 * characters and truncates to `maxLen` characters.
 */
export function sanitizeRemoteText(value: unknown, maxLen: number): string {
  if (typeof value !== "string") return "";
  const cleaned = value.replace(UNSAFE_TEXT, " ").trim();
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen)}…` : cleaned;
}

/** The message of an error that may quote an RPC or gateway, made safe to show. */
export function remoteErrorText(err: unknown): string {
  return sanitizeRemoteText(err instanceof Error ? err.message : String(err), 200);
}

const UNSAFE_JSON_KEYS: ReadonlySet<string> = new Set(["__proto__", "constructor", "prototype"]);

/**
 * Copies a parsed JSON value from an untrusted service into plain data: strings are stripped of
 * control and direction-override characters and truncated to `maxString`, objects lose
 * `__proto__`/`constructor`/`prototype` keys, and anything deeper than `maxDepth` or longer than
 * `maxItems` is dropped.
 */
export function sanitizeRemoteJson(value: unknown, limits: { maxString?: number; maxDepth?: number; maxItems?: number } = {}): unknown {
  const maxString = limits.maxString ?? 512;
  const maxDepth = limits.maxDepth ?? 6;
  const maxItems = limits.maxItems ?? 4096;
  const walk = (v: unknown, depth: number): unknown => {
    if (v === null || typeof v === "boolean") return v;
    if (typeof v === "number") return Number.isFinite(v) ? v : undefined;
    if (typeof v === "string") return sanitizeRemoteText(v, maxString);
    if (typeof v !== "object" || depth >= maxDepth) return undefined;
    if (Array.isArray(v)) {
      const arr: unknown[] = [];
      for (const item of v.slice(0, maxItems)) {
        const c = walk(item, depth + 1);
        if (c !== undefined) arr.push(c);
      }
      return arr;
    }
    const out: Record<string, unknown> = {};
    let n = 0;
    for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
      if (n >= maxItems) break;
      if (UNSAFE_JSON_KEYS.has(k) || k.length > 64) continue;
      const c = walk(val, depth + 1);
      if (c === undefined) continue;
      out[k] = c;
      n++;
    }
    return out;
  };
  return walk(value, 0);
}

/**
 * Validates a remote base URL: `https://` anywhere, `http://` only on loopback. Returns origin + path
 * with trailing slashes removed.
 */
export function normalizeRemoteBaseUrl(url: string, label: string): string {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`${label} base URL is not a valid URL`);
  }
  const isHttps = parsed.protocol === "https:";
  const isLoopback =
    parsed.protocol === "http:" &&
    (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1" || parsed.hostname === "[::1]");
  if (!isHttps && !isLoopback) {
    throw new Error(`${label} base URL must use https:// (or http://localhost for local dev)`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} base URL must not carry credentials`);
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}`;
}
