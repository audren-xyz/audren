import { createLivePermission, type LivePermissionRequest } from "@/lib/permission-checks";
import { loadVerifiedProver } from "./demo-types";

// Dedicated to one local live grant. No RPC, storage or extension access.
// The page supplies the selected witnesses and authenticated snapshot only.
const session = createLivePermission();
self.onmessage = async ({ data }: MessageEvent<LivePermissionRequest>) => {
  try {
    self.postMessage(session.evaluate(data, await loadVerifiedProver()));
  } catch {
    session.clear();
    self.postMessage(null);
  }
};
