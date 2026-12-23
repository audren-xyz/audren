/**
 * `@audren-xyz/sdk/worker` — Non-blocking Web Worker Prover Client (`0 B` proving key!)
 * with explicit `ready` / `init_error` handshake, generation-isolated lifecycle,
 * bounded initialization deadline, and owned-buffer hygiene.
 */

import { SUITE_1IN_UNION } from "./constants.js";
import {
  assertValidProverSeed,
  serializeMode3ProveWire,
  serializeSpendWitnessWire,
  type WasmMode3ProveRequest,
  type WasmMode3ProveResult,
  type WasmSpendRequest,
  type WasmSpendResult,
} from "./prover-entry.js";

/** `"proved"` means the worker returned a proof; the worker does not verify it. */
export type WorkerProveStage = "proving" | "proved" | "cancelled";

export interface WorkerProveOptions {
  signal?: AbortSignal;
  onProgress?: (stage: WorkerProveStage) => void;
}

export interface WorkerClientOptions {
  /** Maximum milliseconds to wait for the worker's explicit `ready` handshake (default `30_000`). */
  initTimeoutMs?: number;
}

/**
 * Thrown strictly when a worker fails BEFORE a proving request is dispatched (constructor failure,
 * script-load `onerror`, `init_error`, or initialization timeout). Callers may fall back to
 * main-thread proving ONLY on this pre-dispatch error and must never replay a dispatched job.
 */
export class AudrenWorkerInitError extends Error {
  readonly preDispatch = true as const;
  constructor(message: string) {
    super(message);
    this.name = "AudrenWorkerInitError";
  }
}

interface PendingJob {
  gen: number;
  resolve: (v: { proofBytes: Uint8Array; pubOutBytes: Uint8Array; proveMs: number }) => void;
  reject: (e: Error) => void;
  onProgress?: (s: WorkerProveStage) => void;
}

interface WorkerGeneration {
  gen: number;
  worker: Worker;
  ready: boolean;
  retired: boolean;
  readyPromise: Promise<void>;
  resolveReady: () => void;
  rejectReady: (e: Error) => void;
  initTimer: ReturnType<typeof setTimeout> | null;
  initWaiters: number;
  settledInitError: Error | null;
}

const DEFAULT_WORKER_INIT_TIMEOUT_MS = 30_000;

export class AudrenWorkerProverClient {
  private active: WorkerGeneration | null = null;
  private terminated = false;
  private readonly workerUrl: string | URL;
  private readonly wasmUrl: string;
  private readonly initTimeoutMs: number;
  private nextGen = 1;
  private reqId = 1;
  private pending = new Map<number, PendingJob>();

  constructor(workerUrl: string | URL, wasmUrl: string, opts?: WorkerClientOptions) {
    this.workerUrl = workerUrl;
    this.wasmUrl = wasmUrl;
    const timeout = opts?.initTimeoutMs ?? DEFAULT_WORKER_INIT_TIMEOUT_MS;
    if (!Number.isFinite(timeout) || timeout <= 0) {
      throw new RangeError("initTimeoutMs must be a positive finite number");
    }
    this.initTimeoutMs = timeout;
    this.active = this.spawnWorker();
  }

  private clearInitTimer(g: WorkerGeneration): void {
    if (g.initTimer !== null) {
      clearTimeout(g.initTimer);
      g.initTimer = null;
    }
  }

  private retireGeneration(g: WorkerGeneration, err: Error, keepDeferredInitError = false): void {
    if (g.retired) return;
    g.retired = true;
    this.clearInitTimer(g);
    g.worker.onmessage = null;
    g.worker.onerror = null;
    g.worker.onmessageerror = null;
    try { g.worker.terminate(); } catch { /* ignore */ }

    if (!g.ready) {
      g.settledInitError = err;
      g.rejectReady(err);
    }

    if (this.active === g && (!keepDeferredInitError || g.ready || g.initWaiters > 0)) {
      this.active = null;
    }

    for (const [id, slot] of Array.from(this.pending.entries())) {
      if (slot.gen !== g.gen) continue;
      this.pending.delete(id);
      slot.reject(err);
    }
  }

  private spawnWorker(): WorkerGeneration {
    const gen = this.nextGen++;
    let w: Worker;
    try {
      w = new Worker(this.workerUrl, { type: "module" });
    } catch (err) {
      throw new AudrenWorkerInitError(
        `Failed to construct prover worker: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    let resolveReady!: () => void;
    let rejectReady!: (e: Error) => void;
    const readyPromise = new Promise<void>((resolve, reject) => {
      resolveReady = resolve;
      rejectReady = reject;
    });
    // Prevent unhandled rejection if initialization fails before a job awaits `readyPromise`.
    readyPromise.catch(() => {});

    const g: WorkerGeneration = {
      gen,
      worker: w,
      ready: false,
      retired: false,
      readyPromise,
      resolveReady,
      rejectReady,
      initTimer: null,
      initWaiters: 0,
      settledInitError: null,
    };

    g.initTimer = setTimeout(() => {
      if (g.retired || g.ready) return;
      this.retireGeneration(
        g,
        new AudrenWorkerInitError(`Prover worker initialization timed out after ${this.initTimeoutMs} ms`),
        true,
      );
    }, this.initTimeoutMs);

    w.onmessage = (ev: MessageEvent) => {
      if (g.retired || this.active !== g) return;
      const msg = ev.data ?? {};
      if (msg.type === "ready") {
        if (msg.gen !== undefined && msg.gen !== g.gen) return;
        if (!g.ready) {
          g.ready = true;
          this.clearInitTimer(g);
          g.resolveReady();
        }
        return;
      }
      if (msg.type === "init_error") {
        if (msg.gen !== undefined && msg.gen !== g.gen) return;
        this.retireGeneration(
          g,
          new AudrenWorkerInitError(msg.error ?? "Worker WASM initialization failed"),
          true,
        );
        return;
      }
      const { id, ok, proofBytes, pubOutBytes, proveMs, error } = msg;
      const slot = this.pending.get(id);
      if (!slot || slot.gen !== g.gen) return;
      this.pending.delete(id);
      if (ok) {
        try {
          slot.onProgress?.("proved");
        } catch (cbErr) {
          slot.reject(cbErr instanceof Error ? cbErr : new Error(String(cbErr)));
          return;
        }
        slot.resolve({ proofBytes, pubOutBytes, proveMs });
      } else {
        slot.reject(new Error(error ?? "Worker proving failed"));
      }
    };

    w.onerror = (ev: ErrorEvent) => {
      if (g.retired) return;
      const message = ev?.message || "Worker runtime error";
      const err = g.ready ? new Error(message) : new AudrenWorkerInitError(message);
      this.retireGeneration(g, err, !g.ready);
    };

    w.onmessageerror = () => {
      if (g.retired) return;
      const message = "Worker message deserialization failed";
      const err = g.ready ? new Error(message) : new AudrenWorkerInitError(message);
      this.retireGeneration(g, err, !g.ready);
    };

    try {
      w.postMessage({ type: "init", wasmUrl: this.wasmUrl, gen });
    } catch (err) {
      const initErr = new AudrenWorkerInitError(
        `Failed to post init to prover worker: ${err instanceof Error ? err.message : String(err)}`,
      );
      this.retireGeneration(g, initErr, false);
      throw initErr;
    }
    return g;
  }

  private async ensureReadyWorker(signal?: AbortSignal): Promise<WorkerGeneration> {
    if (this.terminated) throw new Error("Worker prover client has been terminated");
    if (this.active && this.active.retired && this.active.settledInitError) {
      const err = this.active.settledInitError;
      this.active = null;
      throw err;
    }
    if (!this.active || this.active.retired) {
      this.active = this.spawnWorker();
    }
    const g = this.active;
    if (g.ready) return g;

    g.initWaiters += 1;
    try {
      if (signal) {
        await new Promise<void>((resolve, reject) => {
          if (signal.aborted) {
            reject(new Error("Proving cancelled before start"));
            return;
          }
          const onAbort = () => {
            signal.removeEventListener("abort", onAbort);
            reject(new Error("Proving cancelled before start"));
          };
          signal.addEventListener("abort", onAbort, { once: true });
          g.readyPromise.then(
            () => { signal.removeEventListener("abort", onAbort); resolve(); },
            (err) => { signal.removeEventListener("abort", onAbort); reject(err); },
          );
        });
      } else {
        await g.readyPromise;
      }
      if (this.terminated) throw new Error("Worker prover client has been terminated");
      if (g.retired || this.active !== g) {
        throw g.settledInitError ?? new AudrenWorkerInitError("Prover worker retired during initialization");
      }
      return g;
    } finally {
      g.initWaiters -= 1;
      if (g.retired && this.active === g) {
        this.active = null;
      }
    }
  }

  private async runJob(
    type: "prove_spend" | "prove_mode3",
    suiteId: number,
    wire: Uint8Array,
    seed: Uint8Array,
    opts?: WorkerProveOptions,
  ): Promise<{ proofBytes: Uint8Array; pubOutBytes: Uint8Array; proveMs: number }> {
    try {
      if (this.terminated) throw new Error("Worker prover client has been terminated");
      if (opts?.signal?.aborted) {
        opts.onProgress?.("cancelled");
        throw new Error("Proving cancelled before start");
      }
      assertValidProverSeed(seed);

      let g: WorkerGeneration;
      try {
        g = await this.ensureReadyWorker(opts?.signal);
      } catch (initErr) {
        if (opts?.signal?.aborted) {
          try {
            opts.onProgress?.("cancelled");
          } catch {
            // Preserve cancellation error even if progress listener throws.
          }
        }
        throw initErr;
      }
      if (opts?.signal?.aborted) {
        opts.onProgress?.("cancelled");
        throw new Error("Proving cancelled before start");
      }
      if (this.terminated || g.retired || this.active !== g) {
        throw new Error(this.terminated ? "Worker prover client has been terminated" : "Prover worker retired before dispatch");
      }

      const id = this.reqId++;
      opts?.onProgress?.("proving");
      if (opts?.signal?.aborted) {
        opts.onProgress?.("cancelled");
        throw new Error("Proving cancelled before start");
      }
      if (this.terminated || g.retired || this.active !== g) {
        throw new Error(this.terminated ? "Worker prover client has been terminated" : "Prover worker retired before dispatch");
      }
      return await new Promise((resolve, reject) => {
        const onAbort = () => {
          const slot = this.pending.get(id);
          if (!slot || slot.gen !== g.gen) return;
          this.pending.delete(id);
          opts?.signal?.removeEventListener("abort", onAbort);
          try {
            slot.onProgress?.("cancelled");
          } catch {
            // Always retire & settle rejection even if progress callback throws.
          }
          // Settle cancellation and retire this generation; a fresh worker is created lazily on the next job.
          this.retireGeneration(g, new Error("Proving cancelled"), false);
          reject(new Error("Proving cancelled before submission"));
        };
        opts?.signal?.addEventListener("abort", onAbort, { once: true });
        this.pending.set(id, {
          gen: g.gen,
          resolve: (v) => { opts?.signal?.removeEventListener("abort", onAbort); resolve(v); },
          reject: (e) => { opts?.signal?.removeEventListener("abort", onAbort); reject(e); },
          onProgress: opts?.onProgress,
        });
        try {
          g.worker.postMessage({ type, id, gen: g.gen, suiteId, wire, seed }, [wire.buffer, seed.buffer]);
        } catch (err) {
          this.pending.delete(id);
          opts?.signal?.removeEventListener("abort", onAbort);
          reject(err instanceof Error ? err : new Error(String(err)));
        }
      });
    } finally {
      if (wire.byteLength > 0) wire.fill(0);
      if (seed.byteLength > 0) seed.fill(0);
    }
  }

  async proveSpend(req: WasmSpendRequest, opts?: WorkerProveOptions): Promise<WasmSpendResult> {
    const seed = req.seed ? new Uint8Array(req.seed) : crypto.getRandomValues(new Uint8Array(32));
    let wire: Uint8Array | null = null;
    try {
      assertValidProverSeed(seed);
      wire = serializeSpendWitnessWire(req);
      const res = await this.runJob("prove_spend", req.suiteId ?? SUITE_1IN_UNION, wire, seed, opts);
      return {
        proofBytes: res.proofBytes,
        nf1: res.pubOutBytes.slice(0, 32),
        nf2: res.pubOutBytes.slice(32, 64),
        cmChg: res.pubOutBytes.slice(64, 96),
        cmBob: res.pubOutBytes.slice(96, 128),
        proveMs: res.proveMs,
      };
    } finally {
      if (wire && wire.byteLength > 0) wire.fill(0);
      if (seed.byteLength > 0) seed.fill(0);
    }
  }

  async proveMode3(req: WasmMode3ProveRequest, opts?: WorkerProveOptions): Promise<WasmMode3ProveResult> {
    const seed = req.seed ? new Uint8Array(req.seed) : crypto.getRandomValues(new Uint8Array(32));
    let wire: Uint8Array | null = null;
    try {
      assertValidProverSeed(seed);
      wire = serializeMode3ProveWire(req);
      const res = await this.runJob("prove_mode3", req.suiteId, wire, seed, opts);
      return {
        proofBytes: res.proofBytes,
        nf1: res.pubOutBytes.slice(0, 32),
        nf2: res.pubOutBytes.slice(32, 64),
        remCm: res.pubOutBytes.slice(64, 96),
        proveMs: res.proveMs,
      };
    } finally {
      if (wire && wire.byteLength > 0) wire.fill(0);
      if (seed.byteLength > 0) seed.fill(0);
    }
  }

  terminate(): void {
    this.terminated = true;
    const g = this.active;
    this.active = null;
    if (g) {
      this.retireGeneration(g, new Error("Worker terminated"), false);
    }
    const remaining = Array.from(this.pending.values());
    this.pending.clear();
    for (const p of remaining) p.reject(new Error("Worker terminated"));
  }
}
