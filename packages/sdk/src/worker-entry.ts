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
  private worker: Worker;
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

  private spawnWorker(): Worker {
    const w = new Worker(this.workerUrl, { type: "module" });
    w.onmessage = (ev: MessageEvent) => {
      const { id, ok, proofBytes, pubInputsBytes, proveMs, error } = ev.data ?? {};
      const slot = this.pending.get(id);
      if (!slot) return;
      this.pending.delete(id);
      if (ok) {
        slot.onProgress?.("verified");
        slot.resolve({ proofBytes, pubInputsBytes, proveMs });
      } else {
        slot.reject(new Error(error ?? "Worker proving failed"));
      }
    };
    w.postMessage({ type: "init", wasmUrl: this.wasmUrl });
    return w;
  }

  prove(req: WasmJoinSplitRequest, opts?: WorkerProveOptions): Promise<WasmJoinSplitResult> {
    if (opts?.signal?.aborted) {
      opts.onProgress?.("cancelled");
      return Promise.reject(new Error("Proving cancelled before start"));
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
        // Terminate and cleanly respawn worker so cancelled WASM work does not tie up CPU!
        this.worker.terminate();
        for (const [, other] of this.pending) other.reject(new Error("Proving cancelled"));
        this.pending.clear();
        this.worker = this.spawnWorker();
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
      this.worker.postMessage(
        { type: "prove", id, mode: req.mode ?? SW_MODE.SW128_DB, wire, seed },
        [wire.buffer, seed.buffer],
      );
    });
  }

  terminate(): void {
    this.worker.terminate();
    for (const [, p] of this.pending) p.reject(new Error("Worker terminated"));
    this.pending.clear();
  }
}
