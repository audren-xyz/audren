# `audren-relay`

> **Standalone Gateway v1 (`audren-xyz/gateway`):** Independent operators should deploy the standalone, non-opinionated **[`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)** (`audren-gateway/v1`, single-cluster per deployment, 4 commercial fee models, 4 opt-in compliance/auth/audit middlewares, 6 operator hook recipes, 24-check `@audren-xyz/gateway-conformance` CLI, and interactive policy builder at [`https://audren.xyz/gateways/`](https://audren.xyz/gateways/)). See [`../../docs/DEPLOY_YOUR_OWN_RELAY.md`](../../docs/DEPLOY_YOUR_OWN_RELAY.md). `apps/relay` is the bundled multi-cluster worker in this repository.

Bundled multi-cluster, open-source, router-agnostic Cloudflare Worker Privacy Relayer for the **Audren** shielded protocol (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`).

`audren-relay` allows Audren users and integrators to submit private transfers (including up to 4 parallel `2 -> 1` private merge batches), withdrawals, atomic WSOL unwraps, and protocol-agnostic DeFi swaps in **one Solana Transaction Version 1 (`0x81`, `4,096 B`)** without their public wallet ever signing or appearing as a fee payer on-chain. The protocol is completely relayer-agnostic: anyone can deploy their own instance in under 5 minutes (see [`../../docs/DEPLOY_YOUR_OWN_RELAY.md`](../../docs/DEPLOY_YOUR_OWN_RELAY.md)) and point the Audren Web UI ("Use your own gateway") or `@audren-xyz/sdk` at it.

For deep firewall invariants, TOCTOU defenses, Durable Object schema, and the full HTTP error-code triage matrix, see [`AGENTS.md`](AGENTS.md).

## Privacy boundary

Anyone can operate a compatible relay; users can choose a provider or submit directly. A relay supplies the network fee payer without receiving user spending keys. Public deposits, withdrawals, and external DeFi details remain observable by design. Relaying separates the user wallet from the fee-payer field; it does not guarantee that other evidence cannot link activity.

The service sees connection metadata and public instruction/quote parameters. `src/policy/guard-do.ts` generates a random 32-byte secret salt rotated and purged daily strictly in memory inside the `RelayGuard` Durable Object (never persisted to SQLite storage), never derived from any public key or environment variable, normalizes IPv6 addresses to `/64`, and hashes client IPs strictly inside the Durable Object. `inflight_nullifiers` stores only `(nullifier, expires_at, owner_token)` with zero IP-hash linkage. Its `prune` method removes expired entries during guard operations (`DAY_MS`, `HOUR_MS`, `INFLIGHT_TTL_MS`). Hashing is not anonymization, and infrastructure logs are a separate operator responsibility.

## How it fits together

```text
  Client (Web UI, @audren-xyz/sdk, Rust / Swift / Kotlin SDKs, custom wallet)
    │  1. Generates 192 B BN254 Groth16 proof locally (spending & viewing keys never leave client)
    │  2. POST /v1/swap/quote & /v1/swap/instructions (for Tag 6 ExecViaEscrow swaps; random shardId 0..15)
    │  3. POST /v1/relay/submit (unsigned Audren Tag 5 / 1..=4 private Tag 5 batch / Tag 6 wire payload)
    ▼
  audren-relay (Cloudflare Worker + SQLite Durable Object `RelayGuard`)
    │  • Firewall: allows ONLY Audren Tag 5 (`Transact`, vk_id=0, 380 B fixed) & Tag 6 (`ExecViaEscrow`, vk_id=0, 560 B fixed + optional `ext_flags` prefix), canonical `GlobalRootHistory` (`audren_roots`) at [2] (read-only on full exits and 0-note zero-output `ExecViaEscrow`), canonical ATAs, accounts[0] == relayer, 0 extra signers
    │  • Zero-crank Auto-OpenPage: inline idempotent `OpenPage` (Tag 2) at exact rollover boundaries & `>= 90%` lane occupancy when `LaneRentVault` covers rent
    │  • Live RPC pricing: fetches mint decimals/program & live rent schedule (`MemoPage` 10,240 B / 96 notes) via Solana RPC + Jupiter Price API v3
    │  • Pre-flight simulation: verifies exact lamport outflow, shielded cm2 fee(s) (via read-only FVK), or public withdraw / ExecViaEscrow fee inflow
    │  • Atomic RelayGuard reservation: ephemeral daily-salted IP rate limits, daily SOL & revert-burn circuit breakers, per-lane `open_page_locks` & IP-unlinked nullifier locks
    │  • Signs & broadcasts single Solana Transaction v1 (`0x81`, <= 4,096 B) with calibrated tight CU limits
    ▼
  Solana Mainnet & Devnet RPC
```

## Layout

```text
src/index.ts                  HTTP router, relayer rotation, inline auto-OpenPage, tight CU compilation, simulation accounting, broadcast & cron coordinator
src/env.ts                    Environment & Wrangler var parser (`RelayPolicyConfig`, multi-payer, FVK & circuit-breaker config)
src/types.ts                  Wire & internal request/response types
src/policy/firewall.ts        Zero-trust Audren v1.7.0 Tag 5 / Tag 6 / batch, GlobalRootHistory, VaultGuard/PoolGuardian & allowlisted preInstruction firewall
src/policy/pricing.ts         Dynamic SwapFeePlan, Jupiter Price API v3 oracle & native fee-quote calculation from live rent (default omitNf1=false)
src/policy/guard-do.ts        SQLite Durable Object (`RelayGuard`, 8 SQLite tables incl. IP-unlinked nullifier locks, open_page_locks, daily_revert_burns, pending_broadcasts, refill_locks; ephemeral UTC-day IP salt lives strictly in RAM)
src/solana/codec.ts           Base58, ATA builder, Solana Transaction v1 (`0x81`) serializer
src/solana/audren.ts          Audren v1.7.0 PoolState / PoolGuardian / VaultGuard / LaneTreeState / GlobalRootHistory / Page decoders, canonical ATA & mint safety checks, rollover/lookahead helpers (via `@audren-xyz/sdk`)
src/solana/rpc.ts             Solana JSON-RPC client (`fetchMintMetasWithData`, `fetchLiveRentSchedule`, Token-2022 fee deduction, `simulateV1Transaction`)
src/aggregators/              Pluggable DEX adapters: `jupiter.ts`, `bedrock.ts`, `dflow.ts`, `titan.ts`, `okx.ts`, `bloxroute.ts`, `registry.ts`
src/cron/refill.ts            Treasury SOL auto-refill from collected fee tokens (run alongside `reconcilePendingBroadcasts` on `*/2 * * * *`)
scripts/bootstrap-relayer.ts  Idempotent keypair creation, funding & common ATA pre-opening
scripts/e2e-relay.ts          Live empirical E2E suite (health, info, multi-aggregator quotes, firewall rejections)
wrangler.jsonc                Self-hostable open-source Cloudflare Worker configuration
.dev.vars.example             Template for local development & Wrangler secrets
```

## HTTP endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/` , `/health` | Service liveness check (`spec: 'audren-gateway/v1'`, `version`, `programId`, `rootsPda`; `/` also lists `endpoints`) |
| `GET` | `/v1/info?cluster=mainnet\|devnet` | Gateway v1 metadata (`spec`, `version`, canonical Pool #0 `rootsPda`, rotated `relayerPubkey` + `relayerPubkeys`, `lowBalance` with `balanceSol: null` redacted publicly, live rent schedule, optional shielded fee address, `capabilities`, `limits`, `auth`, `allowedPreIxPrograms`, `auditedSwapRouterPrograms`, `acceptedFeeMints`, and active aggregators) |
| `GET` | `/v1/aggregators` | Configured DEX aggregators and per-adapter capabilities |
| `GET` | `/v1/stats` | Admin-gated (`Authorization: Bearer <RELAY_ADMIN_TOKEN>`; `404` when unset) daily aggregate relay counts and remaining sponsor budget (zero PII) |
| `GET` | `/v1/fee-quote` | Dynamic `relayer_fee` quote (default `omitNf1=false` across all ops, random `shardId` for `exec_escrow`): flat per-mint shielded `cm2` fee for `transfer` (`amount` omitted/ignored) and self-paying quotes for `withdraw` (`WITHDRAW_FLAG_UNWRAP_WSOL`) & `ExecViaEscrow` (`EXEC_FLAG_FEE_ON_OUTPUT`) |
| `GET` / `POST` | `/v1/swap/quote` | Multi-aggregator swap quote (`jupiter`, `bedrock`, `dflow`, `titan`, `okx`, `bloxroute`, or `auto` parallel race; defaults `onlyDirectRoutes=true`, `includeFee=false`, random `shardId`) with Token-2022 `TransferFeeConfig` net input deduction + dynamic `SwapFeePlan` |
| `POST` | `/v1/swap/instructions` | Normalized `swapInstruction`, `missingAtas`, `lookupTables`, tight `computeUnitLimit`, and fee-account wiring for `ExecViaEscrow` |
| `POST` | `/v1/relay/submit` | Firewall (single Tag 5 / 1..=4 private Tag 5 batch / Tag 6 + allowlisted zero-signer `preInstructions`, `<= 32 KiB` body) -> pre-flight `PoolState` pause & `VaultGuard` rolling outflow cap check (`429 OUTFLOW_CAP_EXCEEDED`) -> inline exact & `>= 90%` lookahead `OpenPage` prepending -> tight CU compilation -> `simulateV1Transaction` -> atomic `RelayGuard` reserve -> Solana Transaction v1 (`0x81`, `<= 4,096 B`) sign, send & confirm (`200` confirmed, `202` `sent_unconfirmed`, `422` `TRANSACTION_REVERTED`) |
| `POST` | `/v1/admin/refill` | Admin-gated (`Authorization: Bearer <RELAY_ADMIN_TOKEN>`; `404` when unset) manual pending-broadcast reconciliation (`reconcilePendingBroadcasts`) + locked treasury auto-refill (`runLockedAutoRefill`) trigger |

## Pluggable aggregators & on-chain fee rails

- **Multi-aggregator routing & Jupiter Price v3 oracle:** Select `provider` per request or pass `auto` to race all configured adapters in parallel (`findExcludedCpiVenue` enforces CPI-excluded venues across all 6 adapters). Exact credentials differ per adapter:
  - `jupiter` / `dflow`: `*_API_KEY` or `*_API_URL` (`JUPITER_API_KEY` or `JUPITER_API_URL` also powers Jupiter Price API v3 `/price/v3` for non-WSOL USD fee pricing and treasury refill — without either, only WSOL self-prices 1:1 with SOL).
  - `bedrock` / `titan`: `*_API_URL` is **required** (`BEDROCK_SIGNING_KEY` for Order OS EdDSA JWT auth or `*_API_KEY` optional; Bedrock router `BrqCvvZwUaJY2fxkByyahaDuvdbmTXiAghQnfQsHvJoc` is included in `DEFAULT_AUDITED_SWAP_ROUTER_PROGRAMS`).
  - `bloxroute`: start with `BLOXROUTE_API_URL="https://api-dev.blox.ag"` (bloXroute's free, rate-limited keyless public testing endpoint for out-of-the-box self-hosting); once API-whitelisted by bloXroute, set `BLOXROUTE_AUTH_HEADER` (raw `Authorization` header, no `Bearer` prefix) and migrate `BLOXROUTE_API_URL` to `https://api.blox.ag` (or remove `BLOXROUTE_API_URL`, since `@audren-xyz/sdk` defaults to `https://api.blox.ag` automatically). Router `BLXJD1miMgFTjCNR9B9KRPnhXMQZQaANvC7EGRVeTphD` is in `DEFAULT_AUDITED_SWAP_ROUTER_PROGRAMS`, with `platformFeeBps`/`platformFeeAccount` and Transaction v1 `heapSize` passthrough.
  - `okx`: **all three** of `OKX_API_KEY`, `OKX_SECRET_KEY`, and `OKX_PASSPHRASE` are required (`OKX_API_URL` optional).
- **Shielded `cm2` rail — Private transfer & merge batch fee (`Tag 5`, `ASSET_MODE_PRIVATE`):** When `MAINNET_RELAYER_FVK_JSON` / `DEVNET_RELAYER_FVK_JSON` is configured, the hot Worker decrypts `106 B` output memo `cm2` (across single or 1..=4 batched `2 -> 1` merge instructions) using its read-only `FullViewingKey` (zero spend key on the Worker) and verifies `cm2 == Poseidon5(owner, asset_id, fee_amount, blinding)` before relaying.
- **Public withdraw rail — SPL / Token-2022 & atomic WSOL unwrap (`Tag 5`, `ASSET_MODE_PUBLIC`):** Reimburses the relayer via `relayer_fee` (quoted by `/v1/fee-quote`, covering 100% of live Solana transaction fees, priority fees, rent, and any ATA creation) or atomic `WITHDRAW_FLAG_UNWRAP_WSOL` when funding a 0-SOL wallet or DeFi session keypair. Full exits (`outputMask === 0`, non-Token-2022) lock `GlobalRootHistory` read-only (`165,000` CU budget; Token-2022/Hook withdraws use `295,000` CU).
- **Escrow DeFi rail — Self-paying DeFi CPI (`Tag 6`, `ExecViaEscrow`):** Protocol-neutral Native SOL, SPL, and Token-2022 execution (`EXEC_FLAG_REFUND_LEFTOVER`, `EXEC_FLAG_ZERO_OUTPUT`, `EXEC_FLAG_NATIVE_SOL_IN`, `EXEC_FLAG_EXTENDED` + `EXEC_EXT_FLAG_NATIVE_SOL_OUT` / `EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS`); supports both input-asset and output-asset (`EXEC_FLAG_FEE_ON_OUTPUT`) relayer fees deducted atomically from proceeds after CPI (`285,000` CU base, `+15,000` per native SOL leg, `+25,000` for `EXEC_FLAG_REFUND_LEFTOVER` and `+25,000` for Token-2022/hook legs — additive, `+40,000` per `preInstruction`, plus `350,000` single-hop or `550,000` multi-hop / OKX / unknown-CU router headroom).
- **Zero-crank cron (`*/2 * * * *`):** Runs zero protocol cranks. Each tick runs `reconcilePendingBroadcasts` (settling any confirmation-timed-out broadcasts in `pending_broadcasts`) alongside `runLockedAutoRefill` (Mainnet-only conversion of accumulated fee tokens back into native SOL fee float when below `REFILL_MIN_SOL`, guarded by `refill_locks`).

## Secrets, policy vars & deployment

See [`../../docs/DEPLOY_YOUR_OWN_RELAY.md`](../../docs/DEPLOY_YOUR_OWN_RELAY.md) for deploying the standalone Gateway v1 reference (`audren-xyz/gateway`). `apps/relay` installs [`@audren-xyz/sdk`](https://www.npmjs.com/package/@audren-xyz/sdk) directly from npm (`Node 22+`, `pnpm 10`).

**Wrangler secrets (`npx wrangler secret put <NAME>`):**
- Required (Mainnet): `MAINNET_RPC_URL`, `MAINNET_RELAYER_SECRET_B64` (32-byte or 64-byte base64 Ed25519 key).
- Optional (Devnet): `DEVNET_RPC_URL`, `DEVNET_RELAYER_SECRET_B64`.
- Optional multi-payer pool & shielded `cm2` read-only FVK: `MAINNET_RELAYER_SECRETS_JSON` / `DEVNET_RELAYER_SECRETS_JSON` (overrides `*_SECRET_B64`), `MAINNET_RELAYER_FVK_JSON`, `DEVNET_RELAYER_FVK_JSON`.
- DEX aggregators & price oracle: `JUPITER_API_KEY` (+ optional `JUPITER_API_URL`), `DFLOW_API_KEY` / `DFLOW_API_URL`, `BEDROCK_API_URL` (+ optional `BEDROCK_SIGNING_KEY` or `BEDROCK_API_KEY`), `TITAN_API_URL` (+ optional `TITAN_API_KEY`), `OKX_API_KEY` + `OKX_SECRET_KEY` + `OKX_PASSPHRASE` (+ optional `OKX_API_URL`), `BLOXROUTE_API_URL` / `BLOXROUTE_AUTH_HEADER`.
- Optional admin token: `RELAY_ADMIN_TOKEN`.
- Optional policy vars (`wrangler.jsonc` or gitignored `wrangler.prod.jsonc`): `SELF_PAY_FEE_MINTS`, `AUDITED_SWAP_ROUTER_PROGRAMS`, `ALLOWED_PRE_IX_PROGRAMS`, `ALLOWED_PRE_IX_RULES_JSON`, `MAX_DAILY_REVERT_BURN_SOL_MAINNET`, `MAX_DAILY_REVERT_BURN_SOL_DEVNET`, `CORS_ORIGINS`, `REFILL_MIN_SOL`, `REFILL_MIN_TOKEN_USD`.

**Commands (from `audren/` repo root):**

```bash
pnpm --dir apps/relay install --frozen-lockfile
pnpm --dir apps/relay typecheck                        # TypeScript strict check
pnpm --dir apps/relay test                             # 92 tests (firewall, RelayGuard DO, all 3 fee rails, batch, TOCTOU, VaultGuard, revert-burn) via tsx --test
pnpm --dir apps/relay exec wrangler deploy --dry-run --outdir /tmp/wrangler-relay-dry && rm -rf /tmp/wrangler-relay-dry
pnpm --dir apps/relay dev                              # Local Worker + SQLite DO at http://localhost:8788 (reads apps/relay/.dev.vars)
pnpm --dir apps/relay run deploy                       # Deploy open-source wrangler.jsonc to your Cloudflare account
pnpm --dir apps/relay deploy:prod                      # Deploy operator gitignored wrangler.prod.jsonc (custom domain / account_id)
```

## Empirical end-to-end testing

```bash
RELAY_BASE="http://localhost:8788" pnpm --dir apps/relay e2e
```

Audren's hosted Mainnet and Devnet gateways run standalone [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) (`https://gateway.audren.xyz` and `https://devnet-gateway.audren.xyz`, validated automatically via `.github/workflows/verify-production.yml`).
