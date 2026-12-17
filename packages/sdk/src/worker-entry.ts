/**
 * `@audren-xyz/sdk/worker` — Non-blocking Web Worker Prover Client (`0 B` proving key!)
 * with progress stages and safe pre-submission cancellation.
 *
 * Boundary: aborting a local worker cancels proving BEFORE submission; it can never cancel a
 * Solana transaction that has already been broadcast on-chain.
 */

import type { WasmJoinSplitRequest, WasmJoinSplitResult } from "./prover-entry.js";
import { serializeWitnessWire } from "./prover-entry.js";
import { SW_MODE } from "./constants.js";

export type WorkerProveStage = "initializing" | "proving" | "verified" | "cancelled";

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
    { resolve: (v: WasmJoinSplitResult) => void; reject: (e: Error) => void; onProgress?: (s: WorkerProveStage) => void }
  >();

  constructor(workerUrl: string | URL, wasmUrl: string) {
    this.workerUrl = workerUrl;
    this.wasmUrl = wasmUrl;
    this.worker = this.spawnWorker();
  }

  private failAndRetireWorker(w: Worker, err: Error): void {
    if (this.worker === w) {
      this.worker = null;
    }
    try {
      w.terminate();
    } catch {
      // ignore terminate errors on dead worker
    }
    const entries = Array.from(this.pending.values());
    this.pending.clear();
    for (const p of entries) p.reject(err);
  }

  private spawnWorker(): Worker {
    const w = new Worker(this.workerUrl, { type: "module" });
    w.onmessage = (ev: MessageEvent) => {
      const { id, ok, verified, proofBytes, pubInputsBytes, proveMs, error } = ev.data ?? {};
      const slot = this.pending.get(id);
      if (!slot) return;
      this.pending.delete(id);
      if (ok) {
        if (verified === false) {
          slot.reject(new Error("Worker proof failed local verification"));
          return;
        }
        slot.onProgress?.("verified");
        slot.resolve({ proofBytes, pubInputsBytes, proveMs });
      } else {
        slot.reject(new Error(error ?? "Worker proving failed"));
      }
    };
    w.onerror = (ev: ErrorEvent) => {
      const err = new Error(ev?.message || "Worker runtime error");
      this.failAndRetireWorker(w, err);
    };
    w.onmessageerror = () => {
      this.failAndRetireWorker(w, new Error("Worker message deserialization failed"));
    };
    w.postMessage({ type: "init", wasmUrl: this.wasmUrl });
    return w;
  }

  private ensureWorker(): Worker {
    if (this.terminated) {
      throw new Error("Worker prover client has been terminated");
    }
    if (!this.worker) {
      this.worker = this.spawnWorker();
    }
    return this.worker;
  }

  prove(req: WasmJoinSplitRequest, opts?: WorkerProveOptions): Promise<WasmJoinSplitResult> {
    if (this.terminated) {
      return Promise.reject(new Error("Worker prover client has been terminated"));
    }
    if (opts?.signal?.aborted) {
      opts.onProgress?.("cancelled");
      return Promise.reject(new Error("Proving cancelled before start"));
    }
    let activeWorker: Worker;
    try {
      activeWorker = this.ensureWorker();
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
    const id = this.reqId++;
    const wire = serializeWitnessWire(req);
    const seed = req.seed ? req.seed.slice() : crypto.getRandomValues(new Uint8Array(32));
    opts?.onProgress?.("proving");
    return new Promise((resolve, reject) => {
      const onAbort = () => {
        const slot = this.pending.get(id);
        if (!slot) return;
        this.pending.delete(id);
        slot.onProgress?.("cancelled");
        // Terminate and retire worker so cancelled WASM work does not tie up CPU; next prove() spawns fresh!
        const dead = this.worker;
        this.worker = null;
        if (dead) {
          try {
            dead.terminate();
          } catch {
            // ignore
          }
        }
        const others = Array.from(this.pending.values());
        this.pending.clear();
        for (const other of others) other.reject(new Error("Proving cancelled"));
        if (!this.terminated) {
          this.worker = this.spawnWorker();
        }
        reject(new Error("Proving cancelled before submission"));
      };
      if (opts?.signal) {
        opts.signal.addEventListener("abort", onAbort, { once: true });
      }
      this.pending.set(id, {
        resolve: (v) => {
          opts?.signal?.removeEventListener("abort", onAbort);
          resolve(v);
        },
        reject: (e) => {
          opts?.signal?.removeEventListener("abort", onAbort);
          reject(e);
        },
        onProgress: opts?.onProgress,
      });
      activeWorker.postMessage(
        { type: "prove", id, mode: req.mode ?? SW_MODE.SW128_DB, wire, seed },
        [wire.buffer, seed.buffer],
      );
    });
  }

  terminate(): void {
    this.terminated = true;
    const w = this.worker;
    this.worker = null;
    if (w) {
      try {
        w.terminate();
      } catch {
        // ignore
      }
    }
    const entries = Array.from(this.pending.values());
    this.pending.clear();
    for (const p of entries) p.reject(new Error("Worker terminated"));
  }
}
