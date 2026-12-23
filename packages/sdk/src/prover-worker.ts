/**
 * Dedicated Web Worker entrypoint for `@audren-xyz/sdk/worker` (`0 B` proving key).
 * Performs explicit `ready` / `init_error` handshake, retains the verified `WebAssembly.Module`
 * for clean trap recovery, and wipes received/WASM input buffers in `finally`.
 */

import { sha256 } from "@noble/hashes/sha2.js";
import { CANONICAL_WASM_BYTES, CANONICAL_WASM_SHA256 } from "./constants.js";
import { bytesToHex } from "./pda.js";

interface WorkerWasmExports {
  memory: WebAssembly.Memory;
  seed_ptr(): number;
  witness_ptr(): number;
  proof_ptr(): number;
  pub_out_ptr(): number;
  prove_spend_wasm(suiteId: number, witnessLen: number): number;
  prove_mode3_wasm(suiteId: number, reqLen: number): number;
  wasm_clear_secrets(): number;
}

const WASM_SEED_LEN = 32;
const WASM_MAX_WITNESS_LEN = 20 * 1024;

let compiledModule: WebAssembly.Module | null = null;
let wasmExports: WorkerWasmExports | null = null;
let configuredUrl = "/wasm/audren_prover.wasm";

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

async function ensureWasm(wasmUrl: string): Promise<WorkerWasmExports> {
  if (wasmExports) return wasmExports;
  if (!compiledModule) {
    const resp = await fetch(wasmUrl);
    if (!resp.ok) throw new Error(`HTTP ${resp.status} loading ${wasmUrl}`);
    const bytes = await readAtMost(resp, CANONICAL_WASM_BYTES);
    if (bytes.byteLength !== CANONICAL_WASM_BYTES || bytesToHex(sha256(bytes)) !== CANONICAL_WASM_SHA256) {
      throw new Error("audren_prover.wasm integrity check failed in worker");
    }
    compiledModule = await WebAssembly.compile(bytes);
  }
  const instance = await WebAssembly.instantiate(compiledModule, {});
  wasmExports = instance.exports as unknown as WorkerWasmExports;
  return wasmExports;
}

function recreateExportsAfterTrap(): void {
  wasmExports = null;
  if (!compiledModule) return;
  try {
    wasmExports = new WebAssembly.Instance(compiledModule, {}).exports as unknown as WorkerWasmExports;
  } catch {
    wasmExports = null;
  }
}

function wipeWasmInputBuffers(ex: WorkerWasmExports | null, writtenWitLen: number): void {
  if (!ex) return;
  try {
    const mem = new Uint8Array(ex.memory.buffer);
    const sOff = ex.seed_ptr();
    if (sOff >= 0 && sOff + WASM_SEED_LEN <= mem.byteLength) {
      mem.fill(0, sOff, sOff + WASM_SEED_LEN);
    }
    if (writtenWitLen > 0) {
      const wOff = ex.witness_ptr();
      const clamped = Math.min(writtenWitLen, WASM_MAX_WITNESS_LEN);
      if (wOff >= 0 && wOff + clamped <= mem.byteLength) {
        mem.fill(0, wOff, wOff + clamped);
      }
    }
  } catch {
    /* ignore if trapped memory is unavailable */
  }
}

function isNonZeroSeed32(seed: Uint8Array): boolean {
  if (seed.length !== WASM_SEED_LEN) return false;
  let acc = 0;
  for (let i = 0; i < WASM_SEED_LEN; i++) acc |= seed[i];
  return acc !== 0;
}

self.onmessage = async (ev: MessageEvent) => {
  const msg = ev.data ?? {};
  if (msg.type === "init") {
    if (typeof msg.wasmUrl === "string" && msg.wasmUrl.length > 0) {
      if (msg.wasmUrl !== configuredUrl) {
        compiledModule = null;
        wasmExports = null;
      }
      configuredUrl = msg.wasmUrl;
    }
    try {
      await ensureWasm(configuredUrl);
      (self as unknown as Worker).postMessage({ type: "ready", gen: msg.gen });
    } catch (err) {
      (self as unknown as Worker).postMessage({
        type: "init_error",
        gen: msg.gen,
        error: err instanceof Error ? err.message : String(err),
      });
    }
    return;
  }
  if (msg.type !== "prove_spend" && msg.type !== "prove_mode3") return;

  const wire = msg.wire instanceof Uint8Array ? msg.wire : new Uint8Array(msg.wire ?? 0);
  const seed = msg.seed instanceof Uint8Array ? msg.seed : new Uint8Array(msg.seed ?? 0);
  let activeEx: WorkerWasmExports | null = null;
  let writtenWitLen = 0;
  try {
    if (seed.length !== WASM_SEED_LEN || wire.length === 0 || wire.length > WASM_MAX_WITNESS_LEN) {
      throw new RangeError("prover request does not fit the WASM seed/witness buffers");
    }
    if (!isNonZeroSeed32(seed)) {
      throw new Error("prover seed must not be all-zero");
    }
    activeEx = await ensureWasm(configuredUrl);
    const mem = new Uint8Array(activeEx.memory.buffer);
    mem.set(seed, activeEx.seed_ptr());
    mem.set(wire, activeEx.witness_ptr());
    writtenWitLen = wire.length;

    const t0 = performance.now();
    let len: number;
    try {
      len =
        msg.type === "prove_spend"
          ? activeEx.prove_spend_wasm(msg.suiteId, wire.length)
          : activeEx.prove_mode3_wasm(msg.suiteId, wire.length);
    } catch (err) {
      if (err instanceof WebAssembly.RuntimeError) {
        wipeWasmInputBuffers(activeEx, writtenWitLen);
        recreateExportsAfterTrap();
        activeEx = wasmExports;
      }
      throw err;
    }
    const proveMs = performance.now() - t0;
    if (len === 0) throw new Error("WASM prover failed");
    const post = new Uint8Array(activeEx.memory.buffer);
    const proofBytes = post.slice(activeEx.proof_ptr(), activeEx.proof_ptr() + len);
    const pubLen = msg.type === "prove_spend" ? 128 : 96;
    const pubOutBytes = post.slice(activeEx.pub_out_ptr(), activeEx.pub_out_ptr() + pubLen);
    (self as unknown as Worker).postMessage(
      { id: msg.id, gen: msg.gen, ok: true, proofBytes, pubOutBytes, proveMs },
      [proofBytes.buffer, pubOutBytes.buffer],
    );
  } catch (err) {
    (self as unknown as Worker).postMessage({
      id: msg.id,
      gen: msg.gen,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  } finally {
    if (wire.byteLength > 0) wire.fill(0);
    if (seed.byteLength > 0) seed.fill(0);
    wipeWasmInputBuffers(activeEx, writtenWitLen);
  }
};
