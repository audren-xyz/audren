// Standalone browser Web Worker for Audren SmallWood+GKR (`0 B` proving key).
const EXPECTED_BYTES = 636513;
const EXPECTED_SHA256 = "149ec01bac3de768712db0a4982a0cffffffb6cfabe222e6bc6772d634d39b15";
const DEFAULT_WASM_URL = "/wasm/audren_prover.wasm?v=149ec01b";
let wasmUrl = DEFAULT_WASM_URL;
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
  const resp = await fetch(wasmUrl);
  if (!resp.ok) throw new Error(`HTTP ${resp.status} fetching WASM prover`);
  const bytes = await readAtMost(resp, EXPECTED_BYTES);
  if (bytes.byteLength !== EXPECTED_BYTES) throw new Error(`WASM size mismatch: got ${bytes.byteLength}, expected ${EXPECTED_BYTES}`);
  const digest = await sha256Hex(bytes);
  if (digest !== EXPECTED_SHA256) throw new Error(`WASM SHA-256 mismatch: got ${digest}`);
  const { instance } = await WebAssembly.instantiate(bytes, {});
  ex = instance.exports;
  return ex;
}

self.onmessage = async (ev) => {
  const msg = ev.data || {};
  if (msg.type === "init") {
    if (typeof msg.wasmUrl === "string" && msg.wasmUrl.length > 0) {
      wasmUrl = msg.wasmUrl;
    }
    try {
      await init();
    } catch {
      // Deferred to proving call so caller receives a structured error.
    }
    return;
  }

  const { id, type = "prove_spend", suiteId = 1, wire, seed } = msg;
  try {
    const w = await init();
    const wireBytes = new Uint8Array(wire);
    const seedBytes = new Uint8Array(seed);
    // The prover's seed and witness buffers are fixed-size; lengths are checked before the write.
    if (seedBytes.length !== 32 || wireBytes.length === 0 || wireBytes.length > 20 * 1024) {
      throw new RangeError("prover request does not fit the WASM seed/witness buffers");
    }
    const mem = new Uint8Array(w.memory.buffer);
    mem.set(seedBytes, w.seed_ptr());
    mem.set(wireBytes, w.witness_ptr());

    const t0 = performance.now();
    let len = 0;
    let pubLen = 128;
    if (type === "prove_mode3") {
      len = w.prove_mode3_wasm(suiteId, wireBytes.byteLength);
      pubLen = 96;
    } else {
      len = w.prove_spend_wasm(suiteId, wireBytes.byteLength);
      pubLen = 128;
    }
    const proveMs = performance.now() - t0;
    if (!len) throw new Error(`SmallWood+GKR WASM prover returned 0 (${type}, suite=${suiteId})`);

    const post = new Uint8Array(w.memory.buffer);
    const proofBytes = post.slice(w.proof_ptr(), w.proof_ptr() + len);
    const pubOutBytes = post.slice(w.pub_out_ptr(), w.pub_out_ptr() + pubLen);
    self.postMessage(
      { id, ok: true, proofBytes, pubOutBytes, proveMs },
      [proofBytes.buffer, pubOutBytes.buffer],
    );
  } catch (err) {
    self.postMessage({ id, ok: false, error: err instanceof Error ? err.message : String(err) });
  }
};
