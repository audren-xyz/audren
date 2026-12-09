# `apps/relay` — Bundled Multi-Cluster Privacy Relayer Template (`v2.0.0`)

Read the root [`AGENTS.md`](../../AGENTS.md) first. For live production standalone gateways, deploy [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) (`@audren-xyz/gateway-core@2.0.0`); `apps/relay/` is the un-deployed open-source multi-cluster Cloudflare Worker template.

## 1. Audren v2 Rules

- **Version & Protocol Parity:** `apps/relay/package.json` (`2.0.0`) and `src/index.ts` (`RELAY_VERSION = '2.0.0'`) must match `program/Cargo.toml` (`2.0.0`), enforced by `python3 idl/verify-idl.py`.
- **Zero-BN254 Gate:** Zero BN254 dependencies or imports anywhere in `apps/relay/package.json` or `apps/relay/src/**`.
- **v2 Firewall:** Allows ONLY Audren v2 `Transact` (`0x14`) and `ExecViaEscrow` (`0x15`) on canonical `audren_pq1_*` Pool `#0`, rejects legacy v1 tags `0x00..=0x0A` and `Deposit` (`0x12`) / `RegisterKemKey` (`0x13`) / governance tags `0x16..=0x19`, verifies X-Wing `cm2` fees using `computeTransactEffBlinding(nf0, 2, blinding)`, and enforces lifted v2 CU ceilings (`850k` private / `900k` withdraw / `1M` T22 hook / `1.4M` ExecViaEscrow).
- **Clean Public `wrangler.jsonc`:** Never commit `account_id`, `routes`, or private RPC URLs to `apps/relay/wrangler.jsonc`.

## 2. Verification

```bash
CI=1 npx --yes pnpm@10 --dir apps/relay install --frozen-lockfile
CI=1 npx --yes pnpm@10 --dir apps/relay typecheck
CI=1 npx --yes pnpm@10 --dir apps/relay test
CI=1 npx --yes pnpm@10 --dir apps/relay exec wrangler deploy --dry-run --outdir /tmp/wrangler-relay-dry && rm -rf /tmp/wrangler-relay-dry
```
