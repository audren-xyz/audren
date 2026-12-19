// Standalone browser Web Worker for Audren SmallWood+GKR (`0 B` proving key).
const EXPECTED_BYTES = 632236;
const EXPECTED_SHA256 = "8b640d4c41634dfb6a87e5cd03db518af62955ddde538ea8fcf4b369cabe427c";
const DEFAULT_WASM_URL = "/wasm/audren_prover.wasm?v=8b640d4c";
let wasmUrl = DEFAULT_WASM_URL;
let ex = null;

async function sha256Hex(buf) {
  const d = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function init() {
  if (ex) return ex;
  const resp = await fetch(wasmUrl);
  if (!resp.ok) throw new Error(`HTTP ${resp.status} fetching WASM prover`);
  const bytes = new Uint8Array(await resp.arrayBuffer());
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
