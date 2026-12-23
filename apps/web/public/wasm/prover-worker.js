// Standalone browser Web Worker for Audren SmallWood+GKR (`0 B` proving key).
const EXPECTED_BYTES = 652586;
const EXPECTED_SHA256 = "52c3a69d6b70a5f5fd3837beaf3744d1024eb7b47759011171e292dde50091c3";
const DEFAULT_WASM_URL = "/wasm/audren_prover.wasm?v=52c3a69d";
const WASM_SEED_LEN = 32;
const WASM_MAX_WITNESS_LEN = 20 * 1024;
let wasmUrl = DEFAULT_WASM_URL;
let compiledModule = null;
let ex = null;

async function sha256Hex(buf) {
  const d = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, "0")).join("");
}

// Reads a body whose exact size is known in advance, stopping as soon as it runs past that size.
async function readAtMost(resp, maxBytes) {
  const declared = Number(resp.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) throw new Error("WASM prover is larger than expected");
  if (!resp.body) {
    const all = new Uint8Array(await resp.arrayBuffer());
    if (all.byteLength > maxBytes) throw new Error("WASM prover is larger than expected");
    return all;
  }
  const reader = resp.body.getReader();
  const out = new Uint8Array(maxBytes);
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (n + value.byteLength > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Error("WASM prover is larger than expected");
    }
    out.set(value, n);
    n += value.byteLength;
  }
  return out.subarray(0, n);
}

async function init() {
  if (ex) return ex;
  if (!compiledModule) {
    const resp = await fetch(wasmUrl);
    if (!resp.ok) throw new Error(`HTTP ${resp.status} fetching WASM prover`);
    const bytes = await readAtMost(resp, EXPECTED_BYTES);
    if (bytes.byteLength !== EXPECTED_BYTES) throw new Error(`WASM size mismatch: got ${bytes.byteLength}, expected ${EXPECTED_BYTES}`);
    const digest = await sha256Hex(bytes);
    if (digest !== EXPECTED_SHA256) throw new Error(`WASM SHA-256 mismatch: got ${digest}`);
    compiledModule = await WebAssembly.compile(bytes);
  }
  const instance = await WebAssembly.instantiate(compiledModule, {});
  ex = instance.exports;
  return ex;
}

function recreateAfterTrap() {
  ex = null;
  if (!compiledModule) return;
  try {
    ex = new WebAssembly.Instance(compiledModule, {}).exports;
  } catch {
    ex = null;
  }
}

function wipeWasmInputs(w, writtenWitLen) {
  if (!w) return;
  try {
    const mem = new Uint8Array(w.memory.buffer);
    const sOff = w.seed_ptr();
    if (sOff >= 0 && sOff + WASM_SEED_LEN <= mem.byteLength) {
      mem.fill(0, sOff, sOff + WASM_SEED_LEN);
    }
    if (writtenWitLen > 0) {
      const wOff = w.witness_ptr();
      const clamped = Math.min(writtenWitLen, WASM_MAX_WITNESS_LEN);
      if (wOff >= 0 && wOff + clamped <= mem.byteLength) {
        mem.fill(0, wOff, wOff + clamped);
      }
    }
  } catch {
    // Ignore if trapped memory is unavailable.
  }
}

function isNonZeroSeed32(seedBytes) {
  if (seedBytes.length !== WASM_SEED_LEN) return false;
  let acc = 0;
  for (let i = 0; i < WASM_SEED_LEN; i++) acc |= seedBytes[i];
  return acc !== 0;
}

self.onmessage = async (ev) => {
  const msg = ev.data || {};
  if (msg.type === "init") {
    if (typeof msg.wasmUrl === "string" && msg.wasmUrl.length > 0) {
      if (msg.wasmUrl !== wasmUrl) {
        compiledModule = null;
        ex = null;
      }
      wasmUrl = msg.wasmUrl;
    }
    try {
      await init();
      self.postMessage({ type: "ready", gen: msg.gen });
    } catch (err) {
      self.postMessage({
        type: "init_error",
        gen: msg.gen,
        error: err instanceof Error ? err.message : String(err),
      });
    }
    return;
  }

  if (msg.type !== "prove_spend" && msg.type !== "prove_mode3") return;
  const { id, gen, type = "prove_spend", suiteId = 1 } = msg;
  const wireBytes = msg.wire instanceof Uint8Array ? msg.wire : new Uint8Array(msg.wire ?? 0);
  const seedBytes = msg.seed instanceof Uint8Array ? msg.seed : new Uint8Array(msg.seed ?? 0);
  let w = null;
  let writtenWitLen = 0;
  try {
    if (seedBytes.length !== WASM_SEED_LEN || wireBytes.length === 0 || wireBytes.length > WASM_MAX_WITNESS_LEN) {
      throw new RangeError("prover request does not fit the WASM seed/witness buffers");
    }
    if (!isNonZeroSeed32(seedBytes)) {
      throw new Error("prover seed must not be all-zero");
    }
    w = await init();
    const mem = new Uint8Array(w.memory.buffer);
    mem.set(seedBytes, w.seed_ptr());
    mem.set(wireBytes, w.witness_ptr());
    writtenWitLen = wireBytes.byteLength;

    const t0 = performance.now();
    let len = 0;
    let pubLen = 128;
    try {
      if (type === "prove_mode3") {
        len = w.prove_mode3_wasm(suiteId, wireBytes.byteLength);
        pubLen = 96;
      } else {
        len = w.prove_spend_wasm(suiteId, wireBytes.byteLength);
        pubLen = 128;
      }
    } catch (err) {
      if (err instanceof WebAssembly.RuntimeError) {
        wipeWasmInputs(w, writtenWitLen);
        recreateAfterTrap();
        w = ex;
      }
      throw err;
    }
    const proveMs = performance.now() - t0;
    if (!len) throw new Error(`SmallWood+GKR WASM prover returned 0 (${type}, suite=${suiteId})`);

    const post = new Uint8Array(w.memory.buffer);
    const proofBytes = post.slice(w.proof_ptr(), w.proof_ptr() + len);
    const pubOutBytes = post.slice(w.pub_out_ptr(), w.pub_out_ptr() + pubLen);
    self.postMessage(
      { id, gen, ok: true, proofBytes, pubOutBytes, proveMs },
      [proofBytes.buffer, pubOutBytes.buffer],
    );
  } catch (err) {
    self.postMessage({ id, gen, ok: false, error: err instanceof Error ? err.message : String(err) });
  } finally {
    if (wireBytes.byteLength > 0) wireBytes.fill(0);
    if (seedBytes.byteLength > 0) seedBytes.fill(0);
    wipeWasmInputs(w, writtenWitLen);
  }
};
