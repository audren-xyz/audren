# Deploy Your Own Audren Privacy Relayer

Audren is **100% relayer-agnostic** and **zero-crank**. Anyone can run an independent Privacy Relayer in under 5 minutes on Cloudflare Workers (free or paid plan) with zero shared credentials, zero trust in `relay.audren.xyz`, and full support for all three fee settlement modes:

1. **Private Transfers (`Transact` Tag 5, `ASSET_MODE_PRIVATE`)** — collects an encrypted shielded `cm2` fee note verified instantaneously in the Worker via a read-only `FullViewingKey` (zero spend authority in hot Worker memory).
2. **Public Withdrawals (`Transact` Tag 5, `ASSET_MODE_PUBLIC` + optional `WITHDRAW_FLAG_UNWRAP_WSOL`)** — collects an explicit on-chain `relayer_fee` directly to the relayer fee recipient (or atomic unwrapped Native SOL).
3. **Shielded DeFi Execution (`ExecViaEscrow` Tag 6)** — routes through Jupiter, Bedrock, DFlow, Titan, or OKX via isolated `escrow` shards with input-leg or post-CPI output-leg (`EXEC_FLAG_FEE_ON_OUTPUT`) fee deduction.

A relayer **never** receives user spending keys or viewing keys — its strict firewall rejects `Deposit` (`Tag 3`) and admin instructions (`InitPool`, `InitLane`, `InitRootHistory`, `SetPaused`, `UpdatePool`), requires a configured `relayerPool` member to be the sole signer (`accounts[0]`), validates canonical `GlobalRootHistory` (`rootsPda`) at account `[2]` (requiring read-only `rootsPda` on `output_mask == 0` full exits and blocking `rootsPda` from `router_accounts` / `preInstructions` / `setupAtas`), auto-prepends idempotent `LaneRentVault`-funded `OpenPage` (`Tag 2`) pre-instructions inline at rollover or `>= 90%` lookahead under Durable Object `open_page_locks` mutual exclusion, enforces calibrated tight Compute Unit budgets, enforces a configurable `SELF_PAY_FEE_MINTS` allowlist with on-chain mint safety inspection (rejecting Token-2022 `Pausable`, `DefaultAccountState=Frozen`, `ScaledUiAmount`, `PermanentDelegate`, `NonTransferable`, active/mutable `TransferHook`, mutable `TransferFeeConfig` or `> 500 bps`, and untrusted `FreezeAuthority`), uses `AUDITED_SWAP_ROUTER_PROGRAMS` both to restrict relayer treasury auto-refill swaps and to classify `/v1/relay/submit` `ExecViaEscrow` untrusted CPI targets (enforcing the `5_000` vs `50_000` lamport priority-fee cap, pre-sim/in-flight revert-burn cooldown serialization, and `DAILY_SPONSOR_BUDGET_REACHED`; `ExecViaEscrow` self-pay always requires an on-chain `relayer_fee > 0`), enforces a global daily revert-burn circuit breaker (`REVERT_BURN_CIRCUIT_BREAKER`), pins pre-state and simulation slots (`preSlot`/`simSlot`) with a deterministic minimum-outflow floor, enforces self-pay (`isSelfPaying`) and `<= 2` outputs/ix on multi-instruction merge batches, keeps its UTC-day domain-separated IP-hash salt strictly in ephemeral DO memory, and runs zero background protocol cranks (its `*/2 * * * *` scheduled cron runs only `reconcilePendingBroadcasts` for confirmation-timed-out signatures and `runLockedAutoRefill` to convert collected fee tokens back into SOL gas float).

---

## Step 0 — Build `@audren/sdk` First (Required on Fresh Clones)

`apps/relay` depends on `"@audren/sdk": "file:../../packages/sdk"`, whose `./dist/` output is gitignored. Build `packages/sdk` first using Node `22+` and `pnpm 10`:

```bash
pnpm --dir packages/sdk install --frozen-lockfile
pnpm --dir packages/sdk build
```

---

## Step 1 — Generate Rotating Fee-Payer Keypairs & Read-Only Relayer FVK

You can either run the idempotent bootstrap helper (`apps/relay/scripts/bootstrap-relayer.ts`, which creates keypairs under gitignored `.credentials/`, funds them with `0.10 SOL` Mainnet / `0.25 SOL` Devnet, and pre-opens WSOL/USDC ATAs) or generate keypairs manually:

```bash
mkdir -p .credentials && chmod 700 .credentials
solana-keygen new --no-bip39-passphrase -o .credentials/my-relayer-mainnet.json
chmod 600 .credentials/my-relayer-mainnet.json
solana-keygen pubkey .credentials/my-relayer-mainnet.json
```

Convert the first 32 bytes (Ed25519 seed) to base64:

```bash
node -e "const k=JSON.parse(require('fs').readFileSync('.credentials/my-relayer-mainnet.json','utf8')); console.log(Buffer.from(k.slice(0,32)).toString('base64'))"
```

For Mode 1 shielded `cm2` transfer fees, keep your relayer's Audren master seed **offline** (cold storage) and derive/export **only** its read-only `FullViewingKey` JSON (e.g., offline via `@audren/sdk` `deriveKeysFromSeed` + `exportFullViewingKey` or `audren-client`) as `{ "spendPkHex": "<hex>", "nkHex": "<hex>", "viewSkHex": "<hex>", "viewPkHex": "<hex>" }` (short aliases `spendPk`/`nk`/`viewSk`/`viewPk` are also accepted) into the Worker secret `MAINNET_RELAYER_FVK_JSON`.

> **Multi-payer pool precedence:** If `MAINNET_RELAYER_SECRETS_JSON` (JSON array of base64 32-byte or 64-byte seeds) is set, it takes precedence over `MAINNET_RELAYER_SECRET_B64`. Same for `DEVNET_RELAYER_SECRETS_JSON` vs `DEVNET_RELAYER_SECRET_B64`.

---

## Step 2 — Configure Wrangler Secrets & Policy Vars

Run from the `audren/` repository root:

```bash
pnpm --dir apps/relay install --frozen-lockfile
pnpm --dir apps/relay exec wrangler login

# Required for Mainnet relaying:
pnpm --dir apps/relay exec wrangler secret put MAINNET_RPC_URL
pnpm --dir apps/relay exec wrangler secret put MAINNET_RELAYER_SECRET_B64
# Optional rotating multi-payer pool (JSON array of base64 seeds; overrides *_SECRET_B64):
# pnpm --dir apps/relay exec wrangler secret put MAINNET_RELAYER_SECRETS_JSON
# Optional read-only FVK for shielded cm2 transfer fees:
# pnpm --dir apps/relay exec wrangler secret put MAINNET_RELAYER_FVK_JSON

# Optional — enable Devnet relaying too:
pnpm --dir apps/relay exec wrangler secret put DEVNET_RPC_URL
pnpm --dir apps/relay exec wrangler secret put DEVNET_RELAYER_SECRET_B64

# Strongly recommended — Jupiter powers BOTH swap routing AND Jupiter Price API v3 (/price/v3)
# for non-WSOL USD fee pricing & treasury auto-refill! Without JUPITER_API_KEY (or JUPITER_API_URL),
# only WSOL self-prices (1:1 with SOL); non-WSOL mints fall back to sponsored / skip auto-refill.
pnpm --dir apps/relay exec wrangler secret put JUPITER_API_KEY

# Optional additional aggregators (exact credential requirements differ per adapter):
# - DFlow:   DFLOW_API_KEY or DFLOW_API_URL (default https://quote-api.dflow.net)
# - Bedrock: BEDROCK_API_URL is REQUIRED (BEDROCK_API_KEY optional); ALSO add Bedrock's router ID
#            to AUDITED_SWAP_ROUTER_PROGRAMS if you want it treated as an audited router.
# - Titan:   TITAN_API_URL is REQUIRED (TITAN_API_KEY optional)
# - OKX:     ALL THREE of OKX_API_KEY, OKX_SECRET_KEY, and OKX_PASSPHRASE are REQUIRED
#            (OKX_API_URL optional, default https://web3.okx.com)

# Optional manual admin refill/reconcile endpoint (`POST /v1/admin/refill` with `x-admin-token`):
# pnpm --dir apps/relay exec wrangler secret put RELAY_ADMIN_TOKEN
```

Optional non-secret firewall, solvency, and CORS overrides in `apps/relay/wrangler.jsonc` (`vars`, or gitignored `wrangler.prod.jsonc`):

- `SELF_PAY_FEE_MINTS` — comma-separated allowlist of liquid self-pay fee mints (defaults to WSOL, USDC, USDT, and verified liquid blue-chips; non-allowlisted mints and unsafe Token-2022 mints never earn self-pay credit).
- `AUDITED_SWAP_ROUTER_PROGRAMS` — comma-separated allowlist of audited DEX router program IDs governing both relayer treasury auto-refill swaps and `/v1/relay/submit` `ExecViaEscrow` untrusted-CPI classification (unlisted routers are capped at `5_000` vs `50_000` lamports priority fee, serialized under pre-sim/in-flight revert-burn cooldowns, and gated by `DAILY_SPONSOR_BUDGET_REACHED`; add custom audited routers such as Bedrock here; `ExecViaEscrow` self-pay always requires an on-chain `relayer_fee > 0`).
- `ALLOWED_PRE_IX_PROGRAMS` — comma-separated allowlist of zero-signer DeFi refresh/oracle crank programs permitted in `preInstructions` before `ExecViaEscrow`.
- `MAX_DAILY_REVERT_BURN_SOL_MAINNET` / `MAX_DAILY_REVERT_BURN_SOL_DEVNET` — global daily revert-burn circuit-breaker ceiling (defaults to `max(MAX_DAILY_SPONSORED_SOL_*, 0.05)` Mainnet / `max(MAX_DAILY_SPONSORED_SOL_*, 0.25)` Devnet), returning `429 REVERT_BURN_CIRCUIT_BREAKER` across both `sponsored` and `self_paying` traffic when exceeded.
- `REFILL_MIN_SOL` (`"0.08"`) & `REFILL_MIN_TOKEN_USD` (`"5.0"`) — thresholds for `*/2 * * * *` automatic fee-token-to-SOL conversion.
- `CORS_ORIGINS` (`"*"` or comma-separated allowed origins).

---

## Step 3 — Local Test, Deploy & Verify

For local development, copy `apps/relay/.dev.vars.example` to gitignored `apps/relay/.dev.vars`, then run `pnpm --dir apps/relay dev` (`http://localhost:8788`, backed by local SQLite Durable Object `RelayGuard`).

```bash
# Run from audren/ repo root:
pnpm --dir apps/relay typecheck && pnpm --dir apps/relay test
pnpm --dir apps/relay exec wrangler deploy --dry-run --outdir /tmp/wrangler-relay-dry && rm -rf /tmp/wrangler-relay-dry

# Deploy to your Cloudflare *.workers.dev subdomain (includes SQLite DO migration `v1` for `RelayGuard`):
pnpm --dir apps/relay deploy

# Or for custom domains / operator account_id, copy apps/relay/wrangler.jsonc -> gitignored apps/relay/wrangler.prod.jsonc and run:
# pnpm --dir apps/relay deploy:prod
```

Verify your live Worker immediately:

```bash
RELAY_URL="https://audren-relay.<your-subdomain>.workers.dev"
curl -fsSL "$RELAY_URL/health" | jq .
curl -fsSL "$RELAY_URL/v1/info?cluster=mainnet" | jq .
RELAY_BASE="$RELAY_URL" pnpm --dir apps/relay e2e
```

If `RELAY_ADMIN_TOKEN` is configured, you can trigger immediate pending-broadcast reconciliation + treasury refill at any time:

```bash
curl -fsSL -X POST "$RELAY_URL/v1/admin/refill" -H "x-admin-token: $RELAY_ADMIN_TOKEN" | jq .
```

---

## Step 4 — Connect Clients to Your Relayer

- **In the Audren Web UI (`/demo/`):** Click **Use your own relay**, paste your Worker URL (`https://...` or `http://localhost:...`), and save.
- **In `@audren/sdk`:**

```ts
import { AudrenRelayClient } from '@audren/sdk';

const relay = new AudrenRelayClient('https://audren-relay.<your-subdomain>.workers.dev');
const info = await relay.getInfo('mainnet');
console.log('Relayer fee payer:', info.relayerPubkey);
console.log('GlobalRootHistory PDA:', info.rootsPda);
```
