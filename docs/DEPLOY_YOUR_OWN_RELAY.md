# Deploy Your Own Audren Gateway (`audren-gateway/v1`)

Audren is **100% gateway-agnostic** and **zero-crank**. Users can transact directly via self-paid wallets (or one-time session wallets) with zero intermediaries, use a hosted reference gateway, or point any wallet or SDK at an independent operator's **Audren Gateway**.

A Gateway acts purely as an optional **Solana fee payer / cosigner** (`accounts[0]`) for `Transact` (`Tag 5`) and `ExecViaEscrow` (`Tag 6`) transactions, separating the user's public wallet from the on-chain fee-payer field so users can transact with zero SOL. Gateways **never** receive user spending keys or viewing keys, **never** take custody of user funds, and **never** require DEX aggregator API keys (wallets route Jupiter, DFlow, OKX, Titan, Bedrock, or Kamino client-side via `AudrenSwapRouter` and submit standard Audren instructions).

The standalone, non-opinionated Gateway v1 reference implementation, normative specification, signed OFAC/multi-feed screening publisher, and 24-check conformance CLI live in **[`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)**.

---

## Option A — Interactive Visual Policy Builder & One-Click Cloudflare Deploy

Use the interactive policy builder at **[`https://audren.xyz/gateways/`](https://audren.xyz/gateways/)** to pick your cluster (`mainnet` or `devnet`), commercial fee model, optional compliance/auth middlewares, and target programs, download a ready-to-deploy `wrangler.prod.jsonc`, and test your live gateway directly in the Web Vault via `/demo/?gateway=<url>&cluster=<cluster>`.

You can also deploy the standalone `cloudflare/` package directly via Cloudflare's one-click button:
`https://deploy.workers.cloudflare.com/?url=https://github.com/audren-xyz/gateway/tree/main/cloudflare`

---

## Option B — CLI Deployment (`audren-xyz/gateway`)

Each deployment serves **one Solana cluster** (`CLUSTER="mainnet"` or `CLUSTER="devnet"`), ships 100% neutral by default (all compliance/auth/audit hooks disabled), and stays under `150 KiB` gzipped on Cloudflare Workers + SQLite Durable Object (`RelayGuard`).

### Step 1 — Clone & Install

Requires Node `>= 22.13` and `pnpm 10`:

```bash
git clone https://github.com/audren-xyz/gateway.git
cd gateway/cloudflare
pnpm install
```

### Step 2 — Deploy the Worker, Generate & Fund a Dedicated Hot Fee-Payer Keypair, and Set Secrets

Never reuse a personal wallet as a hot fee payer. Keep only a small SOL fee float (`~0.25 SOL`, minimum `0.02 SOL` to stay above `LOW_BALANCE`) in your rotating hot fee payers (`RELAYER_SECRETS_JSON`) and optionally route all collected tolls to a separate hardware/multisig `FEE_OWNER_PUBKEY`.

First run `pnpm run deploy` so Cloudflare creates the Worker service (if your config enables R2 screening/audit buckets, create them first with `pnpm exec wrangler r2 bucket create` and upload the initial signed screening snapshot plus `SCREENING_SIGNING_PUBKEY_HEX` before deploying), then generate and fund the hot payer and upload secrets:

```bash
# 1. Verify tests and deploy the Worker so Cloudflare registers the service
pnpm typecheck && pnpm test
pnpm run deploy

# 2. Generate and fund a dedicated hot fee-payer keypair (gitignored by .gitignore)
solana-keygen new --no-bip39-passphrase -o hot-payer.json
# Devnet:
solana airdrop 1 "$(solana-keygen pubkey hot-payer.json)" --url devnet
# Mainnet: transfer ~0.25 SOL to $(solana-keygen pubkey hot-payer.json)
HOT_SECRET_B64=$(node -e 'console.log(Buffer.from(JSON.parse(require("fs").readFileSync("hot-payer.json","utf8"))).toString("base64"))')

# 3. Upload required secrets (never commit to git):
printf '%s' "https://your-solana-rpc.example.com" | pnpm exec wrangler secret put RPC_URL
printf '["%s"]' "$HOT_SECRET_B64" | pnpm exec wrangler secret put RELAYER_SECRETS_JSON

# Optional secrets:
# pnpm exec wrangler secret put SEND_RPC_URL          # Dedicated staked SWQoS / Jito / Sender landing RPC
# pnpm exec wrangler secret put RELAYER_FVK_JSON      # Read-only FVK for shielded cm2 transfer fees
# pnpm exec wrangler secret put PRICE_FEED_API_KEY    # API key for live non-WSOL price oracle (PRICE_FEED_URL)
# pnpm exec wrangler secret put API_KEYS_JSON         # SHA-256 hashed caller API keys + per-caller overrides
# pnpm exec wrangler secret put ADMIN_TOKEN           # Enables GET /v1/stats and POST /v1/admin/refill
```

For shielded `cm2` private transfer fees, keep your gateway's Audren master seed **offline** and export **only** its read-only Mode 2 `FullViewingKey` JSON (`{ "spendPkHex", "nkHex", "viewSkHex", "viewPkHex" }`) into the Worker secret `RELAYER_FVK_JSON`.

### Step 3 — Choose Your Operator Policy Rules

Choose your operator policy in `wrangler.jsonc` (or gitignored `wrangler.prod.jsonc`):

- **4 Commercial Fee Models (`FEE_MODEL`):**
  - `free` — Sponsor Solana transaction fees, priority fees, and rent under per-IP and daily SOL budgets (`MAX_DAILY_SPONSORED_SOL`, `SPONSORED_PER_IP_PER_HOUR`, `SPONSORED_PER_IP_PER_DAY`, `SPONSORED_COOLDOWN_SEC`).
  - `offchain` — Require API key or Bearer JWT (`AUTH_REQUIRED` forced `true`) and monetize via subscriptions, Stripe, or enterprise plans.
  - `onchain` — Collect self-paying flat tolls, percentage bps (including `EXEC_FLAG_FEE_ON_OUTPUT` swap tolls), and dynamic `costMultiplierBps` floors directly on-chain (`FEE_SCHEDULE_JSON`, `SELF_PAY_MARGIN_BPS`, optional cold `FEE_OWNER_PUBKEY`).
  - `hybrid` — Self-paying on-chain fees with optional bounded onboarding (`ALLOW_PUBLIC_ONBOARDING_SUBSIDY`) and micro-transaction (`ALLOW_MICRO_SUBSIDY`) sponsorship.
- **4 Built-In Opt-In Middlewares (`cloudflare/src/hooks/`):**
  - `geo.ts` — `BLOCKED_COUNTRIES`, `BLOCKED_US_STATES`, `BLOCK_TOR_EXIT`, `GEO_FAIL_CLOSED`, `GEO_BLOCK_INFO`.
  - `auth.ts` — `AUTH_MODE` (`none | apikey | jwt | either`), `AUTH_REQUIRED`, `REQUIRE_AUTH_ON_INFO`, `API_KEYS_JSON`, `JWT_JWKS_URL`, `JWT_ISSUER`, `JWT_AUDIENCE`, `JWT_REQUIRED_CLAIMS_JSON`, `JWT_ALLOWED_ALGS`, `JWT_RATE_LIMIT_PER_MIN`.
    - **JWT algorithm hardening:** `auth.ts` unconditionally rejects `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `HS256`, and `none`, and allows only `EdDSA`, `ES256`, and `RS256`. Configure your IdP to sign tokens with **`EdDSA`** or **`ES256`** and pin `JWT_ALLOWED_ALGS="EdDSA,ES256"` so the gateway rejects all six RFC 7518 RSA JWS algorithms (`RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`) even if your IdP publishes RSA keys in its JWKS — or prefer SHA-256 hashed `API_KEYS_JSON` (`AUTH_MODE=apikey`) to eliminate asymmetric JWT verification entirely.
  - `screen.ts` — Ed25519-verified Layer 1 address screening (`audren-gateway-screen-v1`, configured via `SCREENING_ENABLED`, `SCREENING_LIST_URL`, `SCREENING_SIGNING_PUBKEY_HEX`, `SCREENING_MAX_AGE_SEC`) over public-boundary `tx.involvedAddresses` (direct recipients, target programs, router accounts, plus pre-/post-simulation decoded SPL/Token-2022 `owner`, `delegate`, and `closeAuthority` pubkeys; purely shielded private transfers have zero public counterparty addresses). Returns opaque `403 POLICY_DENIED` on match and fails closed `503 SCREENING_UNAVAILABLE` on missing/stale snapshots. Publish signed OFAC + multi-feed snapshots with `npx --yes @audren-xyz/gateway-screening-publisher` (`tools/screening-publisher/`) and schedule refreshes within `SCREENING_MAX_AGE_SEC`.
  - `audit.ts` — Zero-PII async R2 / webhook archival (`onAfterSubmit` in `ctx.waitUntil()`, zero IP or nullifier fields; records `country` only on authenticated requests).
- **6 Drop-In Operator Recipes (`cloudflare/src/hooks/examples/`):**
  - `tiered-toll.ts` (partner router `0 bps` discounts & caller tiers), `x402-micropayment.ts` (HTTP `402` per-request micropayments), `kyc-attestation.ts` (KYC tiers & public withdrawal caps), `realtime-risk-api.ts` (fail-closed external risk API), `poi-verifier.ts` (Layer 2 Proof-of-Innocence hook consuming `tx.innocenceProof`), and `holdings-threshold-gate.ts` (Mode 3 live ZK proof of holdings `X-Audren-Holdings-Proof` gate verified in pure JS with zero WASM; note live unspentness shares backing note nullifier(s) with the gateway).

All 15 Core Firewall invariants (strict `Tag 5` / `Tag 6` allowlist, single fee-payer signer isolation, canonical `GlobalRootHistory` `audren_roots` read-only full-exit check, ElGamal Registry ban, cold `FEE_OWNER_PUBKEY` enforcement, discriminator-locked `preInstructions`, slot-pinned simulation with exact `OpenPage` deficit tightening and `setupAtas` convergence, tight CU & unaudited-router priority-fee clamping, and global daily revert-burn circuit breaker) are enforced unconditionally in core and cannot be weakened by hooks.

### Step 4 — Re-deploy After Policy Edits & Run the 24-Check Conformance Suite

```bash
pnpm run deploy        # or `pnpm run deploy:prod` if using gitignored wrangler.prod.jsonc (pass `--config wrangler.prod.jsonc` to `wrangler secret put` too)
npx --yes @audren-xyz/gateway-conformance --url https://audren-gateway.<your-subdomain>.workers.dev --cluster devnet
```

---

## Step 5 — Connect Wallets & SDKs to Your Gateway

- **In the Audren Web Vault (`/demo/`):** Click **Use your own gateway** (or open `https://audren.xyz/demo/?gateway=https://your-gateway.workers.dev&cluster=mainnet`), optionally add an origin-scoped session `x-api-key`, `Bearer` JWT, or `X-Audren-Holdings-Proof` Mode 3 header, and save.
- **In `@audren-xyz/sdk`:**

```ts
import { AudrenGatewayClient } from '@audren-xyz/sdk';

const gateway = new AudrenGatewayClient('https://your-gateway.workers.dev', {
  // Optional: apiKey, bearerToken, or Mode 3 holdingsProof (ThresholdBalanceProof | string)
});
const info = await gateway.getInfo('mainnet');
console.log('Gateway spec:', info.spec);
console.log('Fee payer:', info.relayerPubkey);
console.log('Fee owner:', info.feeOwner);
console.log('GlobalRootHistory PDA:', info.rootsPda);
```

> **Bundled `apps/relay/` worker:** For documentation on the bundled multi-cluster worker in this repository, see [`apps/relay/README.md`](../apps/relay/README.md). Independent operators should always start from [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway).
