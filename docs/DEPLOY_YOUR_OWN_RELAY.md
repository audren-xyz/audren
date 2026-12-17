# Deploy Your Own Audren Gateway (`audren-gateway/v1`)

Gateways are **100% optional**—users and integrators can always talk directly to Solana without any gateway. When you want sponsored fees, automatic ATA creation for 0-SOL recipients, or clean exits across **any supported Classic SPL or Token-2022 asset**, anyone can operate an independent, non-custodial Audren Gateway on **Cloudflare Workers** (`147.83 KiB` raw / `50.99 KiB` gzipped, incl. SIMD-0759 FIPS 204 ML-DSA-44 TxV2 support) or **Node 22+** with **zero external database, zero indexer, and zero manual token-account setup**.

Canonical standalone repository: [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)

## 1. Zero-Config Quickstart on Cloudflare Workers (Only 1 Required Secret!)

1. Clone [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) (or use the 3-step interactive setup at `https://audren.xyz/gateways/`), install dependencies, and build:
   ```bash
   git clone https://github.com/audren-xyz/gateway.git
   cd gateway && pnpm install && pnpm -r build
   cd cloudflare
   ```
2. Copy `wrangler.jsonc` to a gitignored `wrangler.prod.jsonc` (defaults: `CLUSTER = "mainnet-beta"`, `PRICING_MODE = "cost-recovery"`, `MINT_POLICY = "any"`, `POOL_BUFFER_COUNT = "2"`).
3. Attach your operator keypair secret (and optional private RPC) against `wrangler.prod.jsonc`:
   ```bash
   npx wrangler secret put RELAYER_SECRET_KEY --config wrangler.prod.jsonc
   npx wrangler secret put SOLANA_RPC_URL --config wrangler.prod.jsonc # optional; defaults to public cluster RPC
   ```
4. Fund the derived operator address with `~0.22 SOL` (`~0.0932 SOL` refundable rent per `36,048 B` deterministic `CreateAccountWithSeed` proof buffer + `>= 0.020 SOL` working gas). You do **not** need to pre-create `FEE_ATA_WSOL`, `FEE_ATA_USDC`, `POOL_PDA`, or `POOLED_BUFFERS`—every token fee ATA and seeded proof buffer is derived and created automatically on first use (`CreateAssociatedTokenAccountIdempotent` / `CreateAccountWithSeed`).
5. Deploy (`npx wrangler deploy --config wrangler.prod.jsonc`) and verify `GET /v1/health` (`ready: true`, `blockers: []`) plus `npx @audren-xyz/gateway-conformance@1.2.5 --require-ready https://<your-worker>.workers.dev`.

Power operators can still override `FEE_OWNER`, `FEE_ATAS_JSON`, `FEE_ATA_WSOL`, `FEE_ATA_USDC`, `POOLED_BUFFERS`, `POOL_BUFFER_COUNT`, `MINT_POLICY=allowlist`, `SUPPORTED_MINTS`, `PRICING_MODE=subsidized`, `MAX_DAILY_SPONSORED_SOL`, `MARGIN_BPS`, `PRICE_ORACLE`, `SOL_PRICE_USD`, `MINT_RATES_JSON`, `AUTO_CREATE_ATAS`, `AUTO_PROVISION_BUFFERS`, and `CORS_ORIGINS`.

## 2. Standard HTTP Endpoints (`audren-gateway/v1`)

- `GET /v1/info` — Cluster, program ID, pool PDA, `mintPolicy` (`"any"` | `"allowlist"`), pricing mode, auto-ATA support, and buffer pool status.
- `GET /v1/health` — Live `gMA` commitment + nullifier root verification, operator SOL balance, and actionable `ready` + `blockers[]` readiness diagnostics.
- `POST /v1/quote` — On-chain SPL/Token-2022 inspection (blocking `PermanentDelegate` / `NonTransferable` / `DefaultFrozen` upfront with `422`), exact transfer-fee & missing-ATA rent pricing, and transparent `cost-recovery` or `subsidized` `$0` quotes.
- `POST /v1/witness` — Fresh Depth-30 IMT witness pair (`2 × 1,040 B` = `2,080 B` total, cross-verified locally by every client).
- `POST /v1/relay/vault` — Pre-upload fee policy validation, atomic `CreateAccountWithSeed + 0x04` buffer initialization, chunk upload, and either `0x08` verification + atomic `CreateIdempotent` ATA creation + settlement (`0x09`/`0x0A`) or fused verify-and-exit (`0x0B`).
- `POST /v1/relay/card` — Relays a 1-TX Everyday Spending Card instruction (`0x13..=0x16`).
- `GET /v1/operations/:id` — Idempotent operation lookup & receipt reconciliation.

## 3. Non-Custodial Guarantees

A Gateway never sees user spending keys, viewing keys, or private note plaintexts. Every Vault spend proof cryptographically commits to all outputs and fees (`ContextHashMismatch = 7034` if altered), and every Spending Card tap commits to exact destination and amount under `RFC 8554 LMS_H10`. Note: when a Vault relay fee is paid in a token on-chain (`fee > 0`), the fee token mint, fee amount, and Gateway fee token account are visible on Solana (Sponsored `0`-fee relays and Direct Self-Pay avoid that public token-fee leg).
