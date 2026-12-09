/**
 * Dedicated zero-dependency Web Worker for Audren v2 BLS12-381 Groth16 proving
 * (`audren_circuits.wasm` + verified ceremony proving key `audren_joinsplit.upk` / `.pk`).
 *
 * Keeps the deserialized proving key warm in WASM RAM across proofs (`~3.7 s` warm,
 * `< 105 MiB` linear memory) with `CacheStorage` caching so the browser UI thread
 * stays responsive during 27,166-R1CS proving.
 */

const WASM_ABI_VERSION = 2
const CANONICAL_PK_BYTES = 8105136
const CANONICAL_PK_SHA256 =
  '1ce92006cbe487e55395b194f409496e98abc9f4faf5e7935b31ffcb7747b3f6'
const CANONICAL_UPK_BYTES = 16210224
const CANONICAL_UPK_SHA256 =
  '4a4eb5d81f9d5fef7e02afdbbb14f18be4e2c314cc64723753a2b90a82a0bf09'
const CANONICAL_WASM_BYTES = 880350
const CANONICAL_WASM_SHA256 =
  'e7fd40f1d5580b938f55a3139a1a63f9eb74c4e8fb79270e014aca31a5055db9'
const WITNESS_TOTAL_BYTES = 4457
const PROVE_OUTPUT_BYTES = 480
const DEFAULT_WASM_URL = '/wasm/audren_circuits.wasm?v=e7fd40f1'
const DEFAULT_PK_URL = '/wasm/audren_joinsplit.upk?v=4a4eb5d8'
const DEFAULT_CACHE_NAME = 'audren-prover-v2'

let readyPromise = null

function bytesToHex(bytes) {
  let out = ''
  for (let i = 0; i < bytes.byteLength; i++) {
    out += bytes[i].toString(16).padStart(2, '0')
  }
  return out
}

async function sha256Hex(bytes) {
  const copy = new Uint8Array(bytes.byteLength)
  copy.set(bytes)
  const digest = await globalThis.crypto.subtle.digest('SHA-256', copy.buffer)
  return bytesToHex(new Uint8Array(digest))
}

async function openCacheSafe(cacheName) {
  if (cacheName === false) return null
  const name =
    typeof cacheName === 'string' && cacheName.trim() ? cacheName.trim() : DEFAULT_CACHE_NAME
  try {
    if (typeof globalThis.caches === 'undefined' || !globalThis.caches?.open) return null
    return await globalThis.caches.open(name)
  } catch {
    return null
  }
}

async function fetchVerifiedWasm(url, cache) {
  if (cache) {
    try {
      const cached = await cache.match(url)
      if (cached && cached.ok) {
        const buf = await cached.arrayBuffer()
        const bytes = new Uint8Array(buf)
        if (
          bytes.byteLength === CANONICAL_WASM_BYTES &&
          (await sha256Hex(bytes)) === CANONICAL_WASM_SHA256
        ) {
          return buf
        }
        await cache.delete(url).catch(() => {})
      }
    } catch {
      // fallback to network
    }
  }
  const wasmRes = await fetch(url)
  if (!wasmRes.ok) {
    throw new Error(`Failed to fetch Audren WASM prover: HTTP ${wasmRes.status}`)
  }
  const wasmBuf = await wasmRes.arrayBuffer()
  const wasmBytes = new Uint8Array(wasmBuf)
  if (wasmBytes.byteLength !== CANONICAL_WASM_BYTES) {
    throw new Error(
      `Audren WASM prover size/SHA-256 mismatch: got ${wasmBytes.byteLength} B, expected ${CANONICAL_WASM_BYTES} B`,
    )
  }
  const wasmDigest = await sha256Hex(wasmBytes)
  if (wasmDigest !== CANONICAL_WASM_SHA256) {
    throw new Error(
      `Audren WASM prover SHA-256 mismatch: got ${wasmDigest}, expected ${CANONICAL_WASM_SHA256}`,
    )
  }
  if (cache) {
    try {
      await cache.put(
        url,
        new Response(wasmBuf.slice(0), { headers: { 'content-type': 'application/wasm' } }),
      )
    } catch {
      // non-fatal
    }
  }
  return wasmBuf
}

async function fetchVerifiedPk(url, cache) {
  const verify = async (buf) => {
    const bytes = new Uint8Array(buf)
    if (bytes.byteLength === CANONICAL_UPK_BYTES) {
      return (await sha256Hex(bytes)) === CANONICAL_UPK_SHA256 ? true : null
    }
    if (bytes.byteLength === CANONICAL_PK_BYTES) {
      return (await sha256Hex(bytes)) === CANONICAL_PK_SHA256 ? false : null
    }
    return null
  }
  if (cache) {
    try {
      const cached = await cache.match(url)
      if (cached && cached.ok) {
        const buf = await cached.arrayBuffer()
        const kind = await verify(buf)
        if (kind !== null) return { buf, uncompressed: kind }
        await cache.delete(url).catch(() => {})
      }
    } catch {
      // fallback to network
    }
  }
  const pkRes = await fetch(url)
  if (!pkRes.ok) {
    throw new Error(`Failed to fetch Audren ceremony PK: HTTP ${pkRes.status}`)
  }
  const pkBuf = await pkRes.arrayBuffer()
  const kind = await verify(pkBuf)
  if (kind === null) {
    throw new Error(
      `Audren proving key size/SHA-256 mismatch: got ${pkBuf.byteLength} B (expected ${CANONICAL_UPK_BYTES} B .upk or ${CANONICAL_PK_BYTES} B .pk)`,
    )
  }
  if (cache) {
    try {
      await cache.put(
        url,
        new Response(pkBuf.slice(0), { headers: { 'content-type': 'application/octet-stream' } }),
      )
    } catch {
      // non-fatal
    }
  }
  return { buf: pkBuf, uncompressed: kind }
}

async function initWasmProver(wasmUrl, pkUrl, cacheName) {
  const cache = await openCacheSafe(cacheName)
  const [wasmBuf, pkRes] = await Promise.all([
    fetchVerifiedWasm(wasmUrl, cache),
    fetchVerifiedPk(pkUrl, cache),
  ])
  const pkBytes = new Uint8Array(pkRes.buf)

  const { instance } = await WebAssembly.instantiate(wasmBuf, {})
  const exports = instance.exports
  if (
    exports.wasm_abi_version() !== WASM_ABI_VERSION ||
    exports.wasm_witness_len() !== WITNESS_TOTAL_BYTES ||
    exports.wasm_prove_output_len() !== PROVE_OUTPUT_BYTES
  ) {
    throw new Error('WASM prover ABI version mismatch')
  }

  let pkPtr = 0
  let deallocFailed = false
  try {
    pkPtr = exports.wasm_alloc(pkBytes.byteLength)
    if (!pkPtr) {
      throw new Error('wasm_alloc returned null pointer for proving key')
    }
    new Uint8Array(exports.memory.buffer, pkPtr, pkBytes.byteLength).set(pkBytes)
    const rc = pkRes.uncompressed
      ? exports.wasm_load_pk_uncompressed(pkPtr, pkBytes.byteLength)
      : exports.wasm_load_pk_compressed(pkPtr, pkBytes.byteLength)
    if (rc !== 0) {
      throw new Error(`WASM proving key load failed with code ${rc}`)
    }
  } finally {
    if (pkPtr) {
      try {
        new Uint8Array(exports.memory.buffer, pkPtr, pkBytes.byteLength).fill(0)
        exports.wasm_dealloc(pkPtr, pkBytes.byteLength)
      } catch {
        deallocFailed = true
      }
    }
    pkBytes.fill(0)
  }
  if (deallocFailed) {
    throw new Error('WASM proving key buffer cleanup trapped; discarding instance')
  }
  return { exports, poisoned: false }
}

function invalidateReady(targetPromise, handle) {
  if (handle) handle.poisoned = true
  if (targetPromise && readyPromise === targetPromise) {
    readyPromise = null
  }
}

function ensureReady(wasmUrl, pkUrl, cacheName) {
  if (!readyPromise) {
    const current = initWasmProver(
      wasmUrl || DEFAULT_WASM_URL,
      pkUrl || DEFAULT_PK_URL,
      cacheName,
    ).catch((err) => {
      if (readyPromise === current) readyPromise = null
      throw err
    })
    readyPromise = current
  }
  return readyPromise
}

function scrubBytes(val) {
  if (!val) return
  try {
    if (val instanceof Uint8Array) {
      if (val.byteLength > 0) val.fill(0)
    } else if (val instanceof ArrayBuffer) {
      if (val.byteLength > 0) new Uint8Array(val).fill(0)
    } else if (ArrayBuffer.isView(val) && val.byteLength > 0) {
      new Uint8Array(val.buffer, val.byteOffset, val.byteLength).fill(0)
    }
  } catch {
    // Ignore detached or non-writable buffer views
  }
}

globalThis.addEventListener('message', async (event) => {
  const data = event.data || {}
  const id = data.id
  try {
    if (data.type === 'warm') {
      const p = ensureReady(data.wasmUrl, data.pkUrl, data.cacheName)
      const h = await p
      if (h.poisoned) {
        invalidateReady(p, h)
        await ensureReady(data.wasmUrl, data.pkUrl, data.cacheName)
      }
      globalThis.postMessage({ id, ok: true })
      return
    }

    if (data.type === 'prove') {
      let handlePromise = null
      let handle = null
      let exports = null
      let witnessBytes = null
      let seed = null
      let wPtr = 0
      let sPtr = 0
      let oPtr = 0
      let raw
      let elapsedMs = 0
      try {
        handlePromise = ensureReady(data.wasmUrl, data.pkUrl, data.cacheName)
        handle = await handlePromise
        if (handle.poisoned) {
          invalidateReady(handlePromise, handle)
          handlePromise = ensureReady(data.wasmUrl, data.pkUrl, data.cacheName)
          handle = await handlePromise
          if (handle.poisoned) {
            throw new Error('WASM prover instance is poisoned')
          }
        }
        exports = handle.exports
        witnessBytes =
          data.witnessBytes instanceof Uint8Array
            ? data.witnessBytes
            : new Uint8Array(data.witnessBytes)
        if (witnessBytes.byteLength !== WITNESS_TOTAL_BYTES) {
          throw new RangeError(
            `Expected ${WITNESS_TOTAL_BYTES}-byte witness, got ${witnessBytes.byteLength}`,
          )
        }
        if (data.seed32 instanceof Uint8Array && data.seed32.byteLength === 32) {
          seed = data.seed32
        } else if (data.seed32 && data.seed32.byteLength === 32) {
          seed = new Uint8Array(data.seed32)
        } else {
          seed = globalThis.crypto.getRandomValues(new Uint8Array(32))
        }

        const t0 = globalThis.performance.now()
        wPtr = exports.wasm_alloc(WITNESS_TOTAL_BYTES)
        sPtr = exports.wasm_alloc(32)
        oPtr = exports.wasm_alloc(PROVE_OUTPUT_BYTES)
        if (!wPtr || !sPtr || !oPtr) {
          invalidateReady(handlePromise, handle)
          throw new Error('wasm_alloc returned null pointer for proveJoinsplit')
        }
        new Uint8Array(exports.memory.buffer, wPtr, WITNESS_TOTAL_BYTES).set(witnessBytes)
        new Uint8Array(exports.memory.buffer, sPtr, 32).set(seed)
        const rc = exports.wasm_prove_joinsplit(
          wPtr,
          WITNESS_TOTAL_BYTES,
          sPtr,
          oPtr,
          PROVE_OUTPUT_BYTES,
        )
        if (rc === -6) {
          throw new Error('Groth16 witness failed off-chain R1CS verification (rc=-6)')
        }
        if (rc !== 0) {
          throw new Error(`wasm_prove_joinsplit failed with code ${rc}`)
        }
        raw = new Uint8Array(exports.memory.buffer, oPtr, PROVE_OUTPUT_BYTES).slice()
        elapsedMs = Math.round(globalThis.performance.now() - t0)
      } catch (proveErr) {
        if (proveErr instanceof WebAssembly.RuntimeError) {
          invalidateReady(handlePromise, handle)
        }
        throw proveErr
      } finally {
        if (exports && oPtr) {
          try {
            new Uint8Array(exports.memory.buffer, oPtr, PROVE_OUTPUT_BYTES).fill(0)
            exports.wasm_dealloc(oPtr, PROVE_OUTPUT_BYTES)
          } catch {
            invalidateReady(handlePromise, handle)
          }
        }
        if (exports && sPtr) {
          try {
            new Uint8Array(exports.memory.buffer, sPtr, 32).fill(0)
            exports.wasm_dealloc(sPtr, 32)
          } catch {
            invalidateReady(handlePromise, handle)
          }
        }
        if (exports && wPtr) {
          try {
            new Uint8Array(exports.memory.buffer, wPtr, WITNESS_TOTAL_BYTES).fill(0)
            exports.wasm_dealloc(wPtr, WITNESS_TOTAL_BYTES)
          } catch {
            invalidateReady(handlePromise, handle)
          }
        }
        scrubBytes(seed)
        scrubBytes(data.seed32)
        scrubBytes(witnessBytes)
        scrubBytes(data.witnessBytes)
      }
      const result = {
        proof192: raw.slice(0, 192),
        nf0: raw.slice(192, 224),
        nf1: raw.slice(224, 256),
        cm0: raw.slice(256, 288),
        cm1: raw.slice(288, 320),
        cm2: raw.slice(320, 352),
        bInner: raw.slice(352, 384),
        execPre: raw.slice(384, 416),
        outPre: raw.slice(416, 448),
        rfdPre: raw.slice(448, 480),
      }
      globalThis.postMessage({ id, ok: true, result, elapsedMs }, [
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
      ])
      return
    }

    throw new Error(`Unsupported prover worker message type: ${String(data.type)}`)
  } catch (err) {
    globalThis.postMessage({
      id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    })
  }
})
