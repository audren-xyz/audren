import { createPermissionSample, type PermissionSampleRequest, type PortfolioRequest } from "@/lib/permission-checks";
import { loadVerifiedProver } from "./demo-types";

const evaluate = createPermissionSample();

// Only user-selected example terms enter this worker. No live notes or wallet data.
self.onmessage = async ({ data }: MessageEvent<PermissionSampleRequest | PortfolioRequest>) => {
  try {
    self.postMessage(evaluate(data, await loadVerifiedProver()));
  } catch {
    self.postMessage(null);
  }
};
