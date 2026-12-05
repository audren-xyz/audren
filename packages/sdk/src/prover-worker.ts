/**
 * Standalone browser Web Worker for Audren BN254 Groth16 proving (`@audren-xyz/sdk/prover-worker.js`).
 *
 * - Verifies exact byte length AND SHA-256 of both `audren_circuits.wasm` and `audren_joinsplit.pk`
 *   before instantiating WebAssembly (fails closed on mismatch or truncated fetch).
 * - Optionally caches verified WASM + PK bytes in `CacheStorage` with graceful fallback when
 *   `caches` is unavailable (opaque origins, Private Browsing, restricted WebViews).
 * - Keeps the deserialized proving key warm in WASM RAM across proofs so the main UI thread stays
 *   responsive during 17,861-R1CS proving, and scrubs witness/seed/scratch buffers in `finally`.
 */

import {
  CANONICAL_PK_BYTES,
  CANONICAL_PK_SHA256,
  CANONICAL_WASM_BYTES,
  CANONICAL_WASM_SHA256,
  PROVE_OUTPUT_BYTES,
  WITNESS_TOTAL_BYTES,
} from './constants.js';

interface WasmProverExports {
  memory: WebAssembly.Memory;
  wasm_alloc(size: number): number;
  wasm_dealloc(ptr: number, size: number): void;
  wasm_load_pk_compressed(ptr: number, len: number): number;
  wasm_prove_joinsplit(wPtr: number, wLen: number, sPtr: number, oPtr: number): number;
}

interface ReadyHandle {
  exports: WasmProverExports;
  poisoned: boolean;
}

interface WorkerRequestMsg {
  id: number;
  type: 'warm' | 'prove';
  wasmUrl?: string;
  pkUrl?: string;
  cacheName?: string | false;
  witnessBytes?: Uint8Array | ArrayBuffer;
  seed32?: Uint8Array | ArrayBuffer;
}

const DEFAULT_WASM_URL = `/wasm/audren_circuits.wasm?v=${CANONICAL_WASM_SHA256.slice(0, 8)}`;
const DEFAULT_PK_URL = `/wasm/audren_joinsplit.pk?v=${CANONICAL_PK_SHA256.slice(0, 8)}`;
const DEFAULT_CACHE_NAME = 'audren-prover-v1';

let readyPromise: Promise<ReadyHandle> | null = null;

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', copy.buffer);
  return bytesToHex(new Uint8Array(digest));
}

async function openCacheSafe(cacheName: string | false | undefined): Promise<Cache | null> {
  if (cacheName === false) return null;
  const name = typeof cacheName === 'string' && cacheName.trim() ? cacheName.trim() : DEFAULT_CACHE_NAME;
  try {
    if (typeof globalThis.caches === 'undefined' || !globalThis.caches?.open) return null;
    return await globalThis.caches.open(name);
  } catch {
    return null;
  }
}

async function fetchVerifiedArtifact(
  url: string,
  expectedBytes: number,
  expectedSha256: string,
  label: string,
  cache: Cache | null,
): Promise<ArrayBuffer> {
  if (cache) {
    try {
      const cached = await cache.match(url);
      if (cached && cached.ok) {
        const buf = await cached.arrayBuffer();
        const bytes = new Uint8Array(buf);
        if (bytes.byteLength === expectedBytes && (await sha256Hex(bytes)) === expectedSha256) {
          return buf;
        }
        await cache.delete(url).catch(() => {});
      }
    } catch {
      // Cache read failure must never block network fallback.
    }
  }

  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`Failed to fetch ${label}: HTTP ${res.status}`);
  }
  const buf = await res.arrayBuffer();
  const bytes = new Uint8Array(buf);
  if (bytes.byteLength !== expectedBytes) {
    throw new Error(
      `${label} size mismatch: got ${bytes.byteLength} B, expected ${expectedBytes} B`,
    );
  }
  const digest = await sha256Hex(bytes);
  if (digest !== expectedSha256) {
    throw new Error(`${label} SHA-256 mismatch: got ${digest}, expected ${expectedSha256}`);
  }

  if (cache) {
    try {
      await cache.put(
        url,
        new Response(buf.slice(0), {
          headers: { 'content-type': 'application/octet-stream' },
        }),
      );
    } catch {
      // Quota / opaque-origin cache write failure is non-fatal.
    }
  }
  return buf;
}

async function initWasmProver(
  wasmUrl: string,
  pkUrl: string,
  cacheName: string | false | undefined,
): Promise<ReadyHandle> {
  const cache = await openCacheSafe(cacheName);
  const [wasmBuf, pkBuf] = await Promise.all([
    fetchVerifiedArtifact(wasmUrl, CANONICAL_WASM_BYTES, CANONICAL_WASM_SHA256, 'Audren WASM prover', cache),
    fetchVerifiedArtifact(pkUrl, CANONICAL_PK_BYTES, CANONICAL_PK_SHA256, 'Audren ceremony PK', cache),
  ]);
  const pkBytes = new Uint8Array(pkBuf);
  const { instance } = await WebAssembly.instantiate(wasmBuf, {});
  const exports = instance.exports as unknown as WasmProverExports;
  let pkPtr = 0;
  let deallocFailed = false;
  try {
    pkPtr = exports.wasm_alloc(pkBytes.byteLength);
    if (!pkPtr) {
      throw new Error('wasm_alloc returned null pointer for proving key');
    }
    new Uint8Array(exports.memory.buffer, pkPtr, pkBytes.byteLength).set(pkBytes);
    const rc = exports.wasm_load_pk_compressed(pkPtr, pkBytes.byteLength);
    if (rc !== 0) {
      throw new Error(`wasm_load_pk_compressed failed with code ${rc}`);
    }
  } finally {
    if (pkPtr) {
      try {
        new Uint8Array(exports.memory.buffer, pkPtr, pkBytes.byteLength).fill(0);
        exports.wasm_dealloc(pkPtr, pkBytes.byteLength);
      } catch {
        deallocFailed = true;
      }
    }
    pkBytes.fill(0);
  }
  if (deallocFailed) {
    throw new Error('WASM proving key buffer cleanup trapped; discarding instance');
  }
  return { exports, poisoned: false };
}

function invalidateReady(targetPromise: Promise<ReadyHandle> | null, handle: ReadyHandle | null): void {
  if (handle) handle.poisoned = true;
  if (targetPromise && readyPromise === targetPromise) {
    readyPromise = null;
  }
}

function ensureReady(
  wasmUrl?: string,
  pkUrl?: string,
  cacheName?: string | false,
): Promise<ReadyHandle> {
  if (!readyPromise) {
    const current = initWasmProver(
      wasmUrl || DEFAULT_WASM_URL,
      pkUrl || DEFAULT_PK_URL,
      cacheName,
    ).catch((err) => {
      if (readyPromise === current) readyPromise = null;
      throw err;
    });
    readyPromise = current;
  }
  return readyPromise;
}

function scrubBytes(val: unknown): void {
  if (!val) return;
  try {
    if (val instanceof Uint8Array) {
      if (val.byteLength > 0) val.fill(0);
    } else if (val instanceof ArrayBuffer) {
      if (val.byteLength > 0) new Uint8Array(val).fill(0);
    } else if (ArrayBuffer.isView(val) && val.byteLength > 0) {
      new Uint8Array(val.buffer, val.byteOffset, val.byteLength).fill(0);
    }
  } catch {
    // Ignore detached or non-writable buffer views.
  }
}

type WorkerGlobal = {
  addEventListener: (type: 'message', listener: (ev: MessageEvent<WorkerRequestMsg>) => void) => void;
  postMessage: (message: unknown, transfer?: Transferable[]) => void;
};

const workerSelf = globalThis as unknown as WorkerGlobal;

if (typeof workerSelf.addEventListener === 'function' && typeof workerSelf.postMessage === 'function') {
  workerSelf.addEventListener('message', async (event: MessageEvent<WorkerRequestMsg>) => {
    const data = (event?.data ?? {}) as WorkerRequestMsg;
    const id = data.id;
    try {
      if (data.type === 'warm') {
        const p = ensureReady(data.wasmUrl, data.pkUrl, data.cacheName);
        const h = await p;
        if (h.poisoned) {
          invalidateReady(p, h);
          await ensureReady(data.wasmUrl, data.pkUrl, data.cacheName);
        }
        workerSelf.postMessage({ id, ok: true });
        return;
      }

      if (data.type === 'prove') {
        let handlePromise: Promise<ReadyHandle> | null = null;
        let handle: ReadyHandle | null = null;
        let exports: WasmProverExports | null = null;
        let witnessBytes: Uint8Array | null = null;
        let seed: Uint8Array | null = null;
        let wPtr = 0;
        let sPtr = 0;
        let oPtr = 0;
        let raw: Uint8Array;
        let elapsedMs = 0;
        try {
          if (data.witnessBytes instanceof Uint8Array) {
            witnessBytes = data.witnessBytes;
          } else if (data.witnessBytes instanceof ArrayBuffer) {
            witnessBytes = new Uint8Array(data.witnessBytes);
          } else {
            throw new RangeError('witnessBytes must be a Uint8Array or ArrayBuffer');
          }
          if (witnessBytes.byteLength !== WITNESS_TOTAL_BYTES) {
            throw new RangeError(
              `Expected ${WITNESS_TOTAL_BYTES}-byte witness, got ${witnessBytes.byteLength}`,
            );
          }
          if (data.seed32 === undefined) {
            seed = globalThis.crypto.getRandomValues(new Uint8Array(32));
          } else if (data.seed32 instanceof Uint8Array && data.seed32.byteLength === 32) {
            seed = data.seed32;
          } else if (data.seed32 instanceof ArrayBuffer && data.seed32.byteLength === 32) {
            seed = new Uint8Array(data.seed32);
          } else {
            throw new RangeError(
              `seed32 must be a 32-byte Uint8Array or ArrayBuffer, got ${data.seed32 instanceof Uint8Array || data.seed32 instanceof ArrayBuffer ? `${data.seed32.byteLength} bytes` : typeof data.seed32}`,
            );
          }

          handlePromise = ensureReady(data.wasmUrl, data.pkUrl, data.cacheName);
          handle = await handlePromise;
          if (handle.poisoned) {
            invalidateReady(handlePromise, handle);
            handlePromise = ensureReady(data.wasmUrl, data.pkUrl, data.cacheName);
            handle = await handlePromise;
            if (handle.poisoned) {
              throw new Error('WASM prover instance is poisoned');
            }
          }
          exports = handle.exports;

          const t0 = globalThis.performance.now();
          wPtr = exports.wasm_alloc(WITNESS_TOTAL_BYTES);
          sPtr = exports.wasm_alloc(32);
          oPtr = exports.wasm_alloc(PROVE_OUTPUT_BYTES);
          if (!wPtr || !sPtr || !oPtr) {
            invalidateReady(handlePromise, handle);
            throw new Error('wasm_alloc returned null pointer for proveJoinsplit');
          }
          new Uint8Array(exports.memory.buffer, wPtr, WITNESS_TOTAL_BYTES).set(witnessBytes);
          new Uint8Array(exports.memory.buffer, sPtr, 32).set(seed);
          const rc = exports.wasm_prove_joinsplit(wPtr, WITNESS_TOTAL_BYTES, sPtr, oPtr);
          if (rc === -6) {
            throw new Error('Groth16 witness failed off-chain R1CS verification (rc=-6)');
          }
          if (rc !== 0) {
            throw new Error(`wasm_prove_joinsplit failed with code ${rc}`);
          }
          raw = new Uint8Array(exports.memory.buffer, oPtr, PROVE_OUTPUT_BYTES).slice();
          elapsedMs = Math.round(globalThis.performance.now() - t0);
        } catch (proveErr) {
          if (proveErr instanceof WebAssembly.RuntimeError) {
            invalidateReady(handlePromise, handle);
          }
          throw proveErr;
        } finally {
          if (exports && oPtr) {
            try {
              new Uint8Array(exports.memory.buffer, oPtr, PROVE_OUTPUT_BYTES).fill(0);
              exports.wasm_dealloc(oPtr, PROVE_OUTPUT_BYTES);
            } catch {
              invalidateReady(handlePromise, handle);
            }
          }
          if (exports && sPtr) {
            try {
              new Uint8Array(exports.memory.buffer, sPtr, 32).fill(0);
              exports.wasm_dealloc(sPtr, 32);
            } catch {
              invalidateReady(handlePromise, handle);
            }
          }
          if (exports && wPtr) {
            try {
              new Uint8Array(exports.memory.buffer, wPtr, WITNESS_TOTAL_BYTES).fill(0);
              exports.wasm_dealloc(wPtr, WITNESS_TOTAL_BYTES);
            } catch {
              invalidateReady(handlePromise, handle);
            }
          }
          scrubBytes(seed);
          scrubBytes(data.seed32);
          scrubBytes(witnessBytes);
          scrubBytes(data.witnessBytes);
        }

        const result = {
          proof192: raw.slice(0, 192),
          nf0: raw.slice(192, 224),
          nf1: raw.slice(224, 256),
          cm0: raw.slice(256, 288),
          cm1: raw.slice(288, 320),
          cm2: raw.slice(320, 352),
          publicInputHash: raw.slice(352, 384),
        };
        workerSelf.postMessage({ id, ok: true, result, elapsedMs }, [
          result.proof192.buffer,
          result.nf0.buffer,
          result.nf1.buffer,
          result.cm0.buffer,
          result.cm1.buffer,
          result.cm2.buffer,
          result.publicInputHash.buffer,
        ]);
        return;
      }

      throw new Error(`Unsupported prover worker message type: ${String((data as { type?: unknown }).type)}`);
    } catch (err) {
      workerSelf.postMessage({
        id,
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });
}
