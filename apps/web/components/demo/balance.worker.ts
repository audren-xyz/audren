import { checkBalanceExample, type PreviewRequest } from "@/lib/permission-checks";
import { loadVerifiedProver } from "./demo-types";

// A named example and cluster are the entire request. No wallet, proof or
// witness crosses the worker boundary.
self.onmessage = async ({ data }: MessageEvent<PreviewRequest>) => {
  try {
    const prover = await loadVerifiedProver();
    self.postMessage(checkBalanceExample(data, prover));
  } catch {
    self.postMessage(null);
  }
};
