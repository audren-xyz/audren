# Deploy Your Own Audren Gateway (`audren-gateway/v1`)

Gateways are **100% optional**—users and integrators can always talk directly to Solana without any gateway. When you want sponsored fees or clean 0-SOL exits, anyone can operate an independent, non-custodial Audren Gateway on **Cloudflare Workers** (`74.87 KiB` raw / `~27.5 KiB` gzipped) or **Node 22+** with **zero external database and zero indexer**.

Canonical standalone repository: [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)

## 1. Quickstart on Cloudflare Workers

1. Clone [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) or use the interactive Policy Builder at `https://audren.xyz/gateways/`.
2. Pre-create pooled `36,048 B` `ProofBuffer` accounts owned by your hot fee-payer keypair (`node scripts/bootstrap-cluster.mjs --cluster mainnet --buffers 2`; `~0.0932 SOL` refundable rent each, reclaimable anytime via `0x0C CloseProofBuf`).
3. Copy `cloudflare/wrangler.jsonc` to a gitignored `cloudflare/wrangler.prod.jsonc` and configure `FEE_PAYER`, `FEE_ATA_WSOL`, `FEE_ATA_USDC`, and required `POOLED_BUFFERS`.
4. Attach your private RPC & hot operator signer as Wrangler secrets (`npx wrangler secret put SOLANA_RPC_URL` and `npx wrangler secret put RELAYER_SECRET_KEY`).
5. Run `pnpm --dir cloudflare deploy:prod` and confirm `relayMode: "operator-signed"`, `pooledBuffersAvailable >= 1`, and 7/7 pass on `@audren-xyz/gateway-conformance`.

## 2. Standard HTTP Endpoints (`audren-gateway/v1`)

- `GET /v1/info` — Cluster, program ID, pool PDA, supported mints, and pooled buffer availability.
- `GET /v1/health` — Live `gMA` commitment + nullifier root verification and page fill status.
- `POST /v1/quote` — Transparent base fee + amortized page-rollover rent (`0` ledger rent for Everyday Spending Card taps).
- `POST /v1/witness` — Fresh `1,040 B` Depth-30 IMT witness pair (cross-verified locally by every client).
- `POST /v1/relay/vault` — Leases a pooled `36 KB` proof buffer, uploads chunks, and submits settlement.
- `POST /v1/relay/card` — Relays a 1-TX Everyday Spending Card transaction (`~$0.001`).

## 3. Non-Custodial Guarantees

A Gateway never sees user spending keys, viewing keys, or private note plaintexts. Every Vault spend proof cryptographically commits to all outputs and fees (`ContextHashMismatch = 7034` if altered), and every Spending Card tap commits to exact destination and amount under `RFC 8554 LMS_H10`.
