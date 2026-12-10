/**
 * Standalone browser Web Worker for Audren v2 BLS12-381 Groth16 proving
 * (`@audren-xyz/sdk/prover-worker.js`).
 *
 * - Verifies exact byte length AND SHA-256 of `audren_circuits.wasm` and `audren_joinsplit.upk`
 *   (or compressed `audren_joinsplit.pk`) before instantiating WebAssembly.
 * - Optionally caches verified WASM + UPK/PK bytes in `CacheStorage` with graceful fallback.
 * - Keeps the deserialized BLS12-381 proving key warm in WASM RAM across proofs (`~3.7 s` warm,
 *   `< 105 MiB` linear memory) and scrubs all witness/seed buffers in `finally`.
 */

// Self-contained frozen ceremony & WASM ABI constants (zero sibling imports so
// `@audren-xyz/sdk/prover-worker.js` can be served directly as a standalone static asset).
const WASM_ABI_VERSION = 2;
const WITNESS_TOTAL_BYTES = 4_457;
const PROVE_OUTPUT_BYTES = 480;
const CANONICAL_PK_BYTES = 8_105_136;
const CANONICAL_PK_SHA256 =
  '1ce92006cbe487e55395b194f409496e98abc9f4faf5e7935b31ffcb7747b3f6';
const CANONICAL_UPK_BYTES = 16_210_224;
const CANONICAL_UPK_SHA256 =
  '4a4eb5d81f9d5fef7e02afdbbb14f18be4e2c314cc64723753a2b90a82a0bf09';
const CANONICAL_WASM_BYTES = 880_349;
const CANONICAL_WASM_SHA256 =
  'b40616d40ad0c1da20fe466fcdfeff2faa7de3797778bc856ed1e5401e828072';

interface WasmProverExports {
  memory: WebAssembly.Memory;
  wasm_abi_version(): number;
  wasm_witness_len(): number;
  wasm_prove_output_len(): number;
  wasm_alloc(size: number): number;
  wasm_dealloc(ptr: number, size: number): void;
  wasm_load_pk_compressed(ptr: number, len: number): number;
  wasm_load_pk_uncompressed(ptr: number, len: number): number;
  wasm_prove_joinsplit(
    wPtr: number,
    wLen: number,
    sPtr: number,
    oPtr: number,
    oLen: number,
  ): number;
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
const DEFAULT_PK_URL = `/wasm/audren_joinsplit.upk?v=${CANONICAL_UPK_SHA256.slice(0, 8)}`;
const DEFAULT_CACHE_NAME = 'audren-prover-v2';

let readyPromise: Promise<ReadyHandle> | null = null;

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.byteLength; i++) out += bytes[i]!.toString(16).padStart(2, '0');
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
  const name =
    typeof cacheName === 'string' && cacheName.trim() ? cacheName.trim() : DEFAULT_CACHE_NAME;
  try {
    if (typeof globalThis.caches === 'undefined' || !globalThis.caches?.open) return null;
    return await globalThis.caches.open(name);
  } catch {
    return null;
  }
}

async function fetchVerifiedWasm(url: string, cache: Cache | null): Promise<ArrayBuffer> {
  if (cache) {
    try {
      const cached = await cache.match(url);
      if (cached && cached.ok) {
        const buf = await cached.arrayBuffer();
        const bytes = new Uint8Array(buf);
        if (bytes.byteLength === CANONICAL_WASM_BYTES && (await sha256Hex(bytes)) === CANONICAL_WASM_SHA256) {
          return buf;
        }
        await cache.delete(url).catch(() => {});
      }
    } catch {
      // fallback to network
    }
  }
  const res = await fetch(url);
  if (!res.ok) throw new Error(`Failed to fetch Audren WASM prover: HTTP ${res.status}`);
  const buf = await res.arrayBuffer();
  const bytes = new Uint8Array(buf);
  if (bytes.byteLength !== CANONICAL_WASM_BYTES) {
    throw new Error(`Audren WASM size mismatch: got ${bytes.byteLength} B, expected ${CANONICAL_WASM_BYTES} B`);
  }
  const digest = await sha256Hex(bytes);
  if (digest !== CANONICAL_WASM_SHA256) {
    throw new Error(`Audren WASM SHA-256 mismatch: got ${digest}`);
  }
  if (cache) {
    try {
      await cache.put(
        url,
        new Response(buf.slice(0), { headers: { 'content-type': 'application/wasm' } }),
      );
    } catch {
      // non-fatal
    }
  }
  return buf;
}

async function fetchVerifiedPk(
  url: string,
  cache: Cache | null,
): Promise<{ buf: ArrayBuffer; uncompressed: boolean }> {
  const verify = async (buf: ArrayBuffer): Promise<boolean | null> => {
    const bytes = new Uint8Array(buf);
    if (bytes.byteLength === CANONICAL_UPK_BYTES) {
      return (await sha256Hex(bytes)) === CANONICAL_UPK_SHA256 ? true : null;
    }
    if (bytes.byteLength === CANONICAL_PK_BYTES) {
      return (await sha256Hex(bytes)) === CANONICAL_PK_SHA256 ? false : null;
    }
    return null;
  };
  if (cache) {
    try {
      const cached = await cache.match(url);
      if (cached && cached.ok) {
        const buf = await cached.arrayBuffer();
        const kind = await verify(buf);
        if (kind !== null) return { buf, uncompressed: kind };
        await cache.delete(url).catch(() => {});
      }
    } catch {
      // fallback to network
    }
  }
  const res = await fetch(url);
  if (!res.ok) throw new Error(`Failed to fetch Audren ceremony PK: HTTP ${res.status}`);
  const buf = await res.arrayBuffer();
  const kind = await verify(buf);
  if (kind === null) {
    throw new Error(
      `Audren ceremony PK size/SHA-256 mismatch (got ${buf.byteLength} B; expected ${CANONICAL_UPK_BYTES} B .upk or ${CANONICAL_PK_BYTES} B .pk)`,
    );
  }
  if (cache) {
    try {
      await cache.put(
        url,
        new Response(buf.slice(0), { headers: { 'content-type': 'application/octet-stream' } }),
      );
    } catch {
      // non-fatal
    }
  }
  return { buf, uncompressed: kind };
}

async function initWasmProver(
  wasmUrl: string,
  pkUrl: string,
  cacheName: string | false | undefined,
): Promise<ReadyHandle> {
  const cache = await openCacheSafe(cacheName);
  const [wasmBuf, pkRes] = await Promise.all([
    fetchVerifiedWasm(wasmUrl, cache),
    fetchVerifiedPk(pkUrl, cache),
  ]);
  const pkBytes = new Uint8Array(pkRes.buf);
  const { instance } = await WebAssembly.instantiate(wasmBuf, {});
  const exports = instance.exports as unknown as WasmProverExports;
  if (
    exports.wasm_abi_version() !== WASM_ABI_VERSION ||
    exports.wasm_witness_len() !== WITNESS_TOTAL_BYTES ||
    exports.wasm_prove_output_len() !== PROVE_OUTPUT_BYTES
  ) {
    throw new Error('WASM prover ABI version mismatch');
  }
  let pkPtr = 0;
  let deallocFailed = false;
  try {
    pkPtr = exports.wasm_alloc(pkBytes.byteLength);
    if (!pkPtr) throw new Error('wasm_alloc returned null pointer for proving key');
    new Uint8Array(exports.memory.buffer, pkPtr, pkBytes.byteLength).set(pkBytes);
    const rc = pkRes.uncompressed
      ? exports.wasm_load_pk_uncompressed(pkPtr, pkBytes.byteLength)
      : exports.wasm_load_pk_compressed(pkPtr, pkBytes.byteLength);
    if (rc !== 0) throw new Error(`WASM proving key load failed with code ${rc}`);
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

function invalidateReady(
  targetPromise: Promise<ReadyHandle> | null,
  handle: ReadyHandle | null,
): void {
  if (handle) handle.poisoned = true;
  if (targetPromise && readyPromise === targetPromise) readyPromise = null;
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
    if (val instanceof Uint8Array) val.fill(0);
    else if (val instanceof ArrayBuffer) new Uint8Array(val).fill(0);
  } catch {
    // ignore detached
  }
}

function toBytesStrict(val: Uint8Array | ArrayBuffer | undefined, label: string): Uint8Array {
  if (val instanceof Uint8Array) return val;
  if (val instanceof ArrayBuffer) return new Uint8Array(val);
  throw new Error(`${label} must be a Uint8Array or ArrayBuffer`);
}

const workerScope = globalThis as unknown as {
  onmessage: ((ev: MessageEvent<WorkerRequestMsg>) => void) | null;
  postMessage(message: unknown, transfer?: Transferable[]): void;
};

workerScope.onmessage = async (ev: MessageEvent<WorkerRequestMsg>) => {
  const msg = ev.data;
  if (!msg || typeof msg !== 'object' || typeof msg.id !== 'number') return;

  if (msg.type === 'warm') {
    try {
      await ensureReady(msg.wasmUrl, msg.pkUrl, msg.cacheName);
      workerScope.postMessage({ id: msg.id, ok: true });
    } catch (err) {
      workerScope.postMessage({
        id: msg.id,
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
    return;
  }

  if (msg.type === 'prove') {
    let targetPromise: Promise<ReadyHandle> | null = null;
    let handle: ReadyHandle | null = null;
    let witnessBytes: Uint8Array | null = null;
    let seedBytes: Uint8Array | null = null;
    let wPtr = 0;
    let sPtr = 0;
    let oPtr = 0;

    try {
      witnessBytes = toBytesStrict(msg.witnessBytes, 'witnessBytes');
      if (witnessBytes.byteLength !== WITNESS_TOTAL_BYTES) {
        throw new Error(
          `Expected ${WITNESS_TOTAL_BYTES}-byte witness, got ${witnessBytes.byteLength}`,
        );
      }
      if (msg.seed32 !== undefined) {
        seedBytes = toBytesStrict(msg.seed32, 'seed32');
        if (seedBytes.byteLength !== 32 || seedBytes.every((b) => b === 0)) {
          throw new Error('seed32 must be a non-zero 32-byte Uint8Array');
        }
      } else {
        const rnd = new Uint8Array(32);
        do {
          globalThis.crypto.getRandomValues(rnd);
        } while (rnd.every((b) => b === 0));
        seedBytes = rnd;
      }

      targetPromise = ensureReady(msg.wasmUrl, msg.pkUrl, msg.cacheName);
      handle = await targetPromise;
      if (handle.poisoned) {
        invalidateReady(targetPromise, handle);
        targetPromise = ensureReady(msg.wasmUrl, msg.pkUrl, msg.cacheName);
        handle = await targetPromise;
      }

      const exp = handle.exports;
      const t0 = performance.now();
      wPtr = exp.wasm_alloc(WITNESS_TOTAL_BYTES);
      sPtr = exp.wasm_alloc(32);
      oPtr = exp.wasm_alloc(PROVE_OUTPUT_BYTES);
      if (!wPtr || !sPtr || !oPtr) {
        invalidateReady(targetPromise, handle);
        throw new Error('wasm_alloc failed inside prover worker');
      }
      new Uint8Array(exp.memory.buffer, wPtr, WITNESS_TOTAL_BYTES).set(witnessBytes);
      new Uint8Array(exp.memory.buffer, sPtr, 32).set(seedBytes);
      const rc = exp.wasm_prove_joinsplit(wPtr, WITNESS_TOTAL_BYTES, sPtr, oPtr, PROVE_OUTPUT_BYTES);
      if (rc !== 0) {
        throw new Error(`wasm_prove_joinsplit failed with code ${rc}`);
      }
      const outCopy = new Uint8Array(exp.memory.buffer, oPtr, PROVE_OUTPUT_BYTES).slice();
      const elapsedMs = performance.now() - t0;

      const result = {
        proof192: outCopy.slice(0, 192),
        nf0: outCopy.slice(192, 224),
        nf1: outCopy.slice(224, 256),
        cm0: outCopy.slice(256, 288),
        cm1: outCopy.slice(288, 320),
        cm2: outCopy.slice(320, 352),
        bInner: outCopy.slice(352, 384),
        execPre: outCopy.slice(384, 416),
        outPre: outCopy.slice(416, 448),
        rfdPre: outCopy.slice(448, 480),
      };
      workerScope.postMessage(
        { id: msg.id, ok: true, result, elapsedMs },
        [
          result.proof192.buffer,
          result.nf0.buffer,
          result.nf1.buffer,
          result.cm0.buffer,
          result.cm1.buffer,
          result.cm2.buffer,
          result.bInner.buffer,
          result.execPre.buffer,
          result.outPre.buffer,
          result.rfdPre.buffer,
        ],
      );
    } catch (err) {
      if (err instanceof WebAssembly.RuntimeError) {
        invalidateReady(targetPromise, handle);
      }
      workerScope.postMessage({
        id: msg.id,
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      });
    } finally {
      scrubBytes(witnessBytes ?? msg.witnessBytes);
      scrubBytes(seedBytes ?? msg.seed32);
      if (handle) {
        const exp = handle.exports;
        for (const [ptr, len] of [
          [wPtr, WITNESS_TOTAL_BYTES],
          [sPtr, 32],
          [oPtr, PROVE_OUTPUT_BYTES],
        ] as const) {
          if (ptr) {
            try {
              new Uint8Array(exp.memory.buffer, ptr, len).fill(0);
              exp.wasm_dealloc(ptr, len);
            } catch {
              invalidateReady(targetPromise, handle);
            }
          }
        }
      }
    }
  }
};
