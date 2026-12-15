// Standalone browser Web Worker for Audren SmallWood+GKR (`0 B` proving key).
const EXPECTED_BYTES = 420792;
const EXPECTED_SHA256 = "d53072282e3e94d2d1027bdef8683be7ebb41c15be80b127ee1c19e10962a999";
const WASM_URL = "/wasm/audren_prover.wasm?v=d5307228";
let ex = null;

async function sha256Hex(buf) {
  const d = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function init() {
  if (ex) return ex;
  const resp = await fetch(WASM_URL);
  if (!resp.ok) throw new Error(`HTTP ${resp.status} fetching WASM prover`);
  const bytes = new Uint8Array(await resp.arrayBuffer());
  if (bytes.byteLength !== EXPECTED_BYTES) throw new Error("WASM size mismatch");
  const digest = await sha256Hex(bytes);
  if (digest !== EXPECTED_SHA256) throw new Error("WASM SHA-256 mismatch");
  const { instance } = await WebAssembly.instantiate(bytes, {});
  ex = instance.exports;
  return ex;
}

self.onmessage = async (ev) => {
  const { id, mode, wire, seed } = ev.data || {};
  try {
    const w = await init();
    const mem = new Uint8Array(w.memory.buffer);
    mem.set(new Uint8Array(seed), w.seed_ptr());
    mem.set(new Uint8Array(wire), w.witness_ptr());
    const t0 = performance.now();
    const len = w.prove_joinsplit_wasm(mode ?? 2, wire.byteLength);
    const proveMs = performance.now() - t0;
    if (!len) throw new Error("SmallWood+GKR prover returned 0");
    const post = new Uint8Array(w.memory.buffer);
    const proofBytes = post.slice(w.proof_ptr(), w.proof_ptr() + len);
    const pubInputsBytes = post.slice(w.pub_out_ptr(), w.pub_out_ptr() + 272);
    const verified = w.verify_joinsplit_wasm(mode ?? 2, len) === 1;
    self.postMessage({ id, ok: true, proofBytes, pubInputsBytes, proveMs, verified }, [proofBytes.buffer, pubInputsBytes.buffer]);
  } catch (err) {
    self.postMessage({ id, ok: false, error: err instanceof Error ? err.message : String(err) });
  }
};
