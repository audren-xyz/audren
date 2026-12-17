/**
 * Dedicated Web Worker entrypoint for `@audren-xyz/sdk/worker` (`0 B` proving key).
 */

import { CANONICAL_WASM_BYTES, CANONICAL_WASM_SHA256, PUB_INPUT_LEN } from "./constants.js";
import { bytesToHex } from "./pda.js";
import { sha256 } from "@noble/hashes/sha2.js";

let wasmExports: {
  memory: WebAssembly.Memory;
  seed_ptr(): number;
  witness_ptr(): number;
  proof_ptr(): number;
  pub_out_ptr(): number;
  prove_joinsplit_wasm(mode: number, witnessLen: number): number;
  verify_joinsplit_wasm(mode: number, proofLen: number): number;
} | null = null;

async function ensureWasm(wasmUrl: string) {
  if (wasmExports) return wasmExports;
  const resp = await fetch(wasmUrl);
  if (!resp.ok) throw new Error(`HTTP ${resp.status} loading ${wasmUrl}`);
  const bytes = new Uint8Array(await resp.arrayBuffer());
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
  if (msg?.type !== "prove") return;
  try {
    const ex = await ensureWasm(configuredUrl);
    const wire = new Uint8Array(msg.wire);
    const seed = new Uint8Array(msg.seed);
    const mem = new Uint8Array(ex.memory.buffer);
    mem.set(seed, ex.seed_ptr());
    mem.set(wire, ex.witness_ptr());
    const t0 = performance.now();
    const len = ex.prove_joinsplit_wasm(msg.mode, wire.length);
    const proveMs = performance.now() - t0;
    if (len === 0) throw new Error("WASM prover failed");
    const verified = ex.verify_joinsplit_wasm(msg.mode, len) === 1;
    if (!verified) throw new Error("WASM proof failed local verification");
    const post = new Uint8Array(ex.memory.buffer);
    const proofBytes = post.slice(ex.proof_ptr(), ex.proof_ptr() + len);
    const pubInputsBytes = post.slice(ex.pub_out_ptr(), ex.pub_out_ptr() + PUB_INPUT_LEN);
    (self as unknown as Worker).postMessage(
      { id: msg.id, ok: true, verified: true, proofBytes, pubInputsBytes, proveMs },
      [proofBytes.buffer, pubInputsBytes.buffer],
    );
  } catch (err) {
    (self as unknown as Worker).postMessage({
      id: msg.id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  }
};
