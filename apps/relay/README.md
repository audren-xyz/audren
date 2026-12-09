# Audren Bundled Multi-Cluster Relayer Template (`apps/relay`, `v2.0.0`)

Open-source multi-cluster Cloudflare Worker relayer template for Audren v2 (`PROTOCOL_VERSION = 2`, zero BN254). Independent operators should deploy the standalone single-cluster **[`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)** (`@audren-xyz/gateway-core@2.0.0`); see [`docs/DEPLOY_YOUR_OWN_RELAY.md`](../../docs/DEPLOY_YOUR_OWN_RELAY.md).

## Verification

```bash
CI=1 npx --yes pnpm@10 --dir apps/relay typecheck
CI=1 npx --yes pnpm@10 --dir apps/relay test
CI=1 npx --yes pnpm@10 --dir apps/relay exec wrangler deploy --dry-run --outdir /tmp/wrangler-relay-dry && rm -rf /tmp/wrangler-relay-dry
```
