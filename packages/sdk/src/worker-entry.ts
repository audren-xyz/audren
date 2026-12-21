/**
 * `@audren-xyz/sdk/worker` — Non-blocking Web Worker Prover Client (`0 B` proving key!)
 * with progress stages and safe pre-submission cancellation.
 */

import { SUITE_1IN_UNION } from "./constants.js";
import {
  serializeMode3ProveWire,
  serializeSpendWitnessWire,
  type WasmMode3ProveRequest,
  type WasmMode3ProveResult,
  type WasmSpendRequest,
  type WasmSpendResult,
} from "./prover-entry.js";

/** `"proved"` means the worker returned a proof; the worker does not verify it. */
export type WorkerProveStage = "initializing" | "proving" | "proved" | "cancelled";

export interface WorkerProveOptions {
  signal?: AbortSignal;
  onProgress?: (stage: WorkerProveStage) => void;
}

export class AudrenWorkerProverClient {
  private worker: Worker | null;
  private terminated = false;
  private readonly workerUrl: string | URL;
  private readonly wasmUrl: string;
  private reqId = 1;
  private pending = new Map<
    number,
    {
      resolve: (v: { proofBytes: Uint8Array; pubOutBytes: Uint8Array; proveMs: number }) => void;
      reject: (e: Error) => void;
      onProgress?: (s: WorkerProveStage) => void;
    }
  >();

  constructor(workerUrl: string | URL, wasmUrl: string) {
    this.workerUrl = workerUrl;
    this.wasmUrl = wasmUrl;
    this.worker = this.spawnWorker();
  }

  private failAndRetireWorker(w: Worker, err: Error): void {
    if (this.worker === w) this.worker = null;
    try { w.terminate(); } catch { /* ignore */ }
    const entries = Array.from(this.pending.values());
    this.pending.clear();
    for (const p of entries) p.reject(err);
  }

  private spawnWorker(): Worker {
    const w = new Worker(this.workerUrl, { type: "module" });
    w.onmessage = (ev: MessageEvent) => {
      const { id, ok, proofBytes, pubOutBytes, proveMs, error } = ev.data ?? {};
      const slot = this.pending.get(id);
      if (!slot) return;
      this.pending.delete(id);
      if (ok) {
        slot.onProgress?.("proved");
        slot.resolve({ proofBytes, pubOutBytes, proveMs });
      } else {
        slot.reject(new Error(error ?? "Worker proving failed"));
      }
    };
    w.onerror = (ev: ErrorEvent) => this.failAndRetireWorker(w, new Error(ev?.message || "Worker runtime error"));
    w.onmessageerror = () => this.failAndRetireWorker(w, new Error("Worker message deserialization failed"));
    w.postMessage({ type: "init", wasmUrl: this.wasmUrl });
    return w;
  }

  private ensureWorker(): Worker {
    if (this.terminated) throw new Error("Worker prover client has been terminated");
    if (!this.worker) this.worker = this.spawnWorker();
    return this.worker;
  }

  private runJob(
    type: "prove_spend" | "prove_mode3",
    suiteId: number,
    wire: Uint8Array,
    seed: Uint8Array,
    opts?: WorkerProveOptions,
  ): Promise<{ proofBytes: Uint8Array; pubOutBytes: Uint8Array; proveMs: number }> {
    if (this.terminated) return Promise.reject(new Error("Worker prover client has been terminated"));
    if (opts?.signal?.aborted) {
      opts.onProgress?.("cancelled");
      return Promise.reject(new Error("Proving cancelled before start"));
    }
    const activeWorker = this.ensureWorker();
    const id = this.reqId++;
    opts?.onProgress?.("proving");
    return new Promise((resolve, reject) => {
      const onAbort = () => {
        const slot = this.pending.get(id);
        if (!slot) return;
        this.pending.delete(id);
        slot.onProgress?.("cancelled");
        const dead = this.worker;
        this.worker = null;
        if (dead) try { dead.terminate(); } catch { /* ignore */ }
        const others = Array.from(this.pending.values());
        this.pending.clear();
        for (const o of others) o.reject(new Error("Proving cancelled"));
        if (!this.terminated) this.worker = this.spawnWorker();
        reject(new Error("Proving cancelled before submission"));
      };
      opts?.signal?.addEventListener("abort", onAbort, { once: true });
      this.pending.set(id, {
        resolve: (v) => { opts?.signal?.removeEventListener("abort", onAbort); resolve(v); },
        reject: (e) => { opts?.signal?.removeEventListener("abort", onAbort); reject(e); },
        onProgress: opts?.onProgress,
      });
      activeWorker.postMessage({ type, id, suiteId, wire, seed }, [wire.buffer, seed.buffer]);
    });
  }

  async proveSpend(req: WasmSpendRequest, opts?: WorkerProveOptions): Promise<WasmSpendResult> {
    const wire = serializeSpendWitnessWire(req);
    const seed = req.seed ? req.seed.slice() : crypto.getRandomValues(new Uint8Array(32));
    const res = await this.runJob("prove_spend", req.suiteId ?? SUITE_1IN_UNION, wire, seed, opts);
    return {
      proofBytes: res.proofBytes,
      nf1: res.pubOutBytes.slice(0, 32),
      nf2: res.pubOutBytes.slice(32, 64),
      cmChg: res.pubOutBytes.slice(64, 96),
      cmBob: res.pubOutBytes.slice(96, 128),
      proveMs: res.proveMs,
    };
  }

  async proveMode3(req: WasmMode3ProveRequest, opts?: WorkerProveOptions): Promise<WasmMode3ProveResult> {
    const wire = serializeMode3ProveWire(req);
    const seed = req.seed ? req.seed.slice() : crypto.getRandomValues(new Uint8Array(32));
    const res = await this.runJob("prove_mode3", req.suiteId, wire, seed, opts);
    return {
      proofBytes: res.proofBytes,
      nf1: res.pubOutBytes.slice(0, 32),
      nf2: res.pubOutBytes.slice(32, 64),
      remCm: res.pubOutBytes.slice(64, 96),
      proveMs: res.proveMs,
    };
  }

  terminate(): void {
    this.terminated = true;
    const w = this.worker;
    this.worker = null;
    if (w) try { w.terminate(); } catch { /* ignore */ }
    const entries = Array.from(this.pending.values());
    this.pending.clear();
    for (const p of entries) p.reject(new Error("Worker terminated"));
  }
}
