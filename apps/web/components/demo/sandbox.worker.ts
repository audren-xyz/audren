import type { ProofSuiteId } from "@audren-xyz/sdk";
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";
import { AUDREN } from "@/lib/protocol";

export type SandboxRun = { suite: ProofSuiteId; hasBob: boolean };
export type SandboxReply = ReturnType<AudrenWasmProver["runSandboxSuite"]> | { error: string };

// This worker only runs the SDK's built-in examples. It never receives vault data.
let ready: Promise<AudrenWasmProver> | undefined;
function loadProver() {
  return ready ??= AudrenWasmProver.fromUrl(`/wasm/audren_prover.wasm?v=${AUDREN.wasmSha256.slice(0, 8)}`, true);
}

// Share one integrity-checked download between warm-up and the first run.
void loadProver().catch(() => { ready = undefined; });

self.onmessage = async ({ data }: MessageEvent<SandboxRun>) => {
  try {
    const prover = await loadProver();
    self.postMessage(prover.runSandboxSuite(data.suite, data.hasBob));
  } catch (error) {
    ready = undefined;
    self.postMessage({ error: error instanceof Error ? error.message : "Could not run the sample proof." });
  }
};
