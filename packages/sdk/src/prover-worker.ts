/**
 * Dedicated Web Worker entrypoint for `@audren-xyz/sdk/worker` (`0 B` proving key).
 */

import { sha256 } from "@noble/hashes/sha2.js";
import { CANONICAL_WASM_BYTES, CANONICAL_WASM_SHA256 } from "./constants.js";
import { bytesToHex } from "./pda.js";

let wasmExports: {
  memory: WebAssembly.Memory;
  seed_ptr(): number;
  witness_ptr(): number;
  proof_ptr(): number;
  pub_out_ptr(): number;
  prove_spend_wasm(suiteId: number, witnessLen: number): number;
  prove_mode3_wasm(suiteId: number, reqLen: number): number;
  wasm_clear_secrets(): number;
} | null = null;

/** Reads a body whose exact size is known in advance, stopping as soon as it runs past that size. */
async function readAtMost(resp: Response, maxBytes: number): Promise<Uint8Array<ArrayBuffer>> {
  const declared = Number(resp.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) throw new Error("audren_prover.wasm is larger than expected");
  if (!resp.body) {
    const all = new Uint8Array(await resp.arrayBuffer());
    if (all.byteLength > maxBytes) throw new Error("audren_prover.wasm is larger than expected");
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
      throw new Error("audren_prover.wasm is larger than expected");
    }
    out.set(value, n);
    n += value.byteLength;
  }
  return out.subarray(0, n);
}

async function ensureWasm(wasmUrl: string) {
  if (wasmExports) return wasmExports;
  const resp = await fetch(wasmUrl);
  if (!resp.ok) throw new Error(`HTTP ${resp.status} loading ${wasmUrl}`);
  const bytes = await readAtMost(resp, CANONICAL_WASM_BYTES);
  if (bytes.byteLength !== CANONICAL_WASM_BYTES || bytesToHex(sha256(bytes)) !== CANONICAL_WASM_SHA256) {
    throw new Error("audren_prover.wasm integrity check failed in worker");
  }
  const { instance } = await WebAssembly.instantiate(bytes, {});
  wasmExports = instance.exports as unknown as typeof wasmExports;
  return wasmExports!;
}

let configuredUrl = "/wasm/audren_prover.wasm";

self.onmessage = async (ev: MessageEvent) => {
  const msg = ev.data;
  if (msg?.type === "init" && typeof msg.wasmUrl === "string") {
    configuredUrl = msg.wasmUrl;
    return;
  }
  if (msg?.type !== "prove_spend" && msg?.type !== "prove_mode3") return;
  try {
    const ex = await ensureWasm(configuredUrl);
    const wire = new Uint8Array(msg.wire);
    const seed = new Uint8Array(msg.seed);
    // The prover's seed and witness buffers are fixed-size; lengths are checked before the write.
    if (seed.length !== 32 || wire.length === 0 || wire.length > 20 * 1024) {
      throw new RangeError("prover request does not fit the WASM seed/witness buffers");
    }
    const mem = new Uint8Array(ex.memory.buffer);
    mem.set(seed, ex.seed_ptr());
    mem.set(wire, ex.witness_ptr());
    const t0 = performance.now();
    const len =
      msg.type === "prove_spend"
        ? ex.prove_spend_wasm(msg.suiteId, wire.length)
        : ex.prove_mode3_wasm(msg.suiteId, wire.length);
    const proveMs = performance.now() - t0;
    if (len === 0) throw new Error("WASM prover failed");
    const post = new Uint8Array(ex.memory.buffer);
    const proofBytes = post.slice(ex.proof_ptr(), ex.proof_ptr() + len);
    const pubLen = msg.type === "prove_spend" ? 128 : 96;
    const pubOutBytes = post.slice(ex.pub_out_ptr(), ex.pub_out_ptr() + pubLen);
    (self as unknown as Worker).postMessage(
      { id: msg.id, ok: true, proofBytes, pubOutBytes, proveMs },
      [proofBytes.buffer, pubOutBytes.buffer],
    );
  } catch (err) {
    (self as unknown as Worker).postMessage({
      id: msg.id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  }
};
