# Deploy Your Own Audren Gateway (`audren-gateway/v1`)

Audren is **100% gateway-agnostic** and **zero-crank**. Users can submit transactions directly from self-paid wallets (or one-time burner wallets) with zero intermediaries, use a hosted reference gateway, or point any wallet or SDK at an independent operator's **Audren Gateway**.

A Gateway acts purely as an optional **Solana fee payer / cosigner** (`accounts[0]`) for `Transact` (`Tag 5`) and `ExecViaEscrow` (`Tag 6`) transactions, separating the user's public wallet from the on-chain fee-payer field so users can transact with zero SOL. Gateways **never** receive user spending keys or user viewing keys, **never** take custody of user funds, and **never** require DEX aggregator API keys (application and wallet backends route Jupiter, DFlow, OKX, Titan, Bedrock, and bloXroute server-side via `AudrenSwapRouter` and compose DeFi CPIs like Kamino Lending & Vaults via `prepareExecViaEscrowAction`, then submit standard Audren instructions).

The standalone, non-opinionated Gateway v1 reference implementation, normative specification (`spec/gateway-v1.md` + `spec/openapi.yaml`), signed OFAC/multi-feed screening publisher (`@audren-xyz/gateway-screening-publisher`), and 24-check conformance CLI (`@audren-xyz/gateway-conformance`) live in **[`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)**.

---

## Standalone `audren-xyz/gateway` vs Bundled `apps/relay`

| Dimension | Standalone [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) (Recommended) | Bundled `apps/relay/` (in `audren-xyz/audren`) |
|---|---|---|
| Cluster scope | Single cluster per Worker (`CLUSTER="mainnet"` or `"devnet"`) | Multi-cluster (`?cluster=mainnet\|devnet`) |
| Hosted references | `https://gateway.audren.xyz` (Mainnet, default `AUDREN_DEFAULT_GATEWAY_URL`), `https://devnet-gateway.audren.xyz` (Devnet, default `AUDREN_DEFAULT_DEVNET_GATEWAY_URL`) | Un-deployed open-source multi-cluster template (live reference gateways run standalone `audren-xyz/gateway`) |
| Commercial fee models | All 4 (`free`, `onchain`, `offchain`, `hybrid`) + cold `FEE_OWNER_PUBKEY` | Hybrid self-paying + bounded sponsorship |
| Compliance & VIP hooks | Built-in opt-in GeoIP, API-Key/JWKS JWT, signed R2 OFAC screening, no-raw-IP R2/webhook audit (`callerId` & `country` emitted on authenticated requests, redacted on anonymous requests), + 6 recipes (`holdings-threshold-gate`, `x402`, `kyc`, `realtime-risk-api`, `poi-verifier`, `tiered-toll`) | Core firewall & anti-abuse only |
| Swap proxy routes | Zero swap API keys needed (pure `audren-gateway/v1`) | Includes `/v1/swap/*` proxy routes for `audren.xyz` |
| Conformance target | 24/24 `@audren-xyz/gateway-conformance` | Core firewall, security headers, and error-code parity |

Independent operators should always clone and deploy **[`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)**.

---

## Cryptographic Privacy & Encrypted-Memo Blindness

- **Spending keys & shielded balances:** Never leave the user's device. The Gateway only receives unsigned `Transact` (`Tag 5`) or `ExecViaEscrow` (`Tag 6`) instructions plus optional `setupAtas` / allowlisted zero-signer `preInstructions`.
- **Encrypted `106 B` memos & `14 B` `payment_id`:** Every static shielded output memo (`34 B` header/AAD + `72 B` AEAD ciphertext) encrypts the note opening and optional `14 B` `payment_id` invoice/memo reference using **post-quantum symmetric `nk`-keyed ChaCha20-Poly1305** for self-owned static deposits and change (`encryptSelfNoteMemo`, wire-indistinguishable from X25519 memos with zero recipient X25519 HNDL exposure) and **X25519 ECDH** to the recipient's viewing key for third-party recipient memos. Dynamic memos (`AUD1DYN1`/`AUD1RFD1`, no Poly1305 tag or `payment_id`) derive their `72 B` XOR keystream mask from `nk` for self-owned outputs (`prepareDynamicSelfNoteMemo`) or from X25519 for third-party dynamic deposits (`prepareDynamicNoteMemo` / `prepareDynamicDepositForRecipient`), and on `Tag 6 ExecViaEscrow` the public instruction data carries `dyn_mask_72` alongside the already-public DeFi output amount and mint stamped on-chain. When an operator configures a read-only `RELAYER_FVK_JSON` to accept shielded `cm2` fee notes, the fee verifier inspects `cm2` (cryptographically, that FVK can decrypt any note addressed to the operator's viewing key, while remaining blind to other users' static `cm0`/`cm1` memos, recipient stealth addresses, and `14 B` `payment_id` references).
- **Public boundary:** Public withdrawals (`Tag 5`, `ASSET_MODE_PUBLIC`) and DeFi CPIs (`Tag 6`, `ExecViaEscrow`) expose their public destination/router accounts by design; Layer 1 address screening (`screen.ts`) operates strictly on those public accounts (plus pre-/post-simulation SPL/Token-2022 `owner`, `delegate`, and `closeAuthority` fields).
- **Mode 3 Holdings Gate privacy boundary:** Verifying live `NullifierPDA` unspentness shares the backing note nullifier(s) with the Gateway (allowing it to observe if that specific note is later spent on-chain). Users can isolate future spends by rotating the note via a private `Transact` self-transfer. Audit logs (`audit.ts`) mark proof-only Mode 3 requests as `anonymousIdentity: true` so `country` is always redacted (`null`).
- **Telemetry & Zero-IP Broadcast WAL:** Cloudflare `observability` is disabled (`{ "enabled": false }`). Client IPs are read strictly from `cf-connecting-ip`, IPv6 is masked to `/64`, and IP hashes use an ephemeral per-UTC-day 32-byte random salt kept strictly in Durable Object RAM (rate-limit buckets `rate_buckets` and short-lived `pending_reservations` persist daily-RAM-salted IP digests plus authenticated caller IDs when caller quotas apply, never raw IPs, while `inflight_nullifiers`, `open_page_locks`, and `pending_broadcasts` persist zero IP or reservation correlation on disk). Supports deterministic payload-matched idempotent retries (excluding server-selected payer keys), `maxValidBlockHeight` deadlines (`408 DEADLINE_EXCEEDED`), `ALLOWED_ESCROW_SHARDS`, `SEND_RPC_HEADERS_JSON` send-only forwarding, isolated read-only `STATS_TOKEN` monitoring, and runtime-agnostic Node 22.13+ / Bun / Deno embedding via published `@audren-xyz/gateway-core@1.1.1` on npm.

## Post-Quantum & Cryptographic Hardening for Gateway Operators

- **Hybrid PQ edge transport (`TLS 1.3 + X25519MLKEM768`) & non-P-256 CA chain:** Enforce **Minimum TLS Version = `1.3`** and **Always Use HTTPS** on your Cloudflare zone (closing TLS 1.2 `kRSA`), confirm hybrid post-quantum `X25519MLKEM768` (IETF RFC 10024) negotiates on all Gateway endpoints, and verify zero intermediate/root CAs use `ECDSA P-256` ahead of Chrome's **March 15, 2027** `P-256` CA distrust deadline. Note that Cloudflare Workers Custom Domains (`custom_domain: true`) can auto-provision Google Trust Services `WE1` (`P-256` intermediate) packs overriding zone Universal SSL — route via **Workers Routes (`<host>/*` + proxied `AAAA 100::`)** over Let's Encrypt Universal SSL (`YE1`/`YE2` `P-384` intermediate) as verified live on `gateway.audren.xyz` and `devnet-gateway.audren.xyz` (see OpenSSL 3 verification commands in [`docs/CRYPTOGRAPHIC_RESPONSE.md`](./CRYPTOGRAPHIC_RESPONSE.md)).
- **`v1.6.0+` `VaultGuard` pre-flight & `Tag 9`/`Tag 10` isolation:** The Core Firewall requires canonical writable `VaultGuard` PDAs on every public withdrawal and `ExecViaEscrow`, pre-flights per-mint rolling outflow caps before simulation (fast-rejecting with `429 OUTFLOW_CAP_EXCEEDED` and zero abuse strike), and rejects `PoolGuardian`, `VaultGuard`, permissionless `Tag 9 TripSoundnessCanary`, and `Tag 10 ArchiveRoot` from relayed traffic.
- **Auth algorithm policy (`T1` vs. `T3`):** Use `JWT_ALLOWED_ALGS="EdDSA,ES256"` to disable RSA-2048 under an RSA-only (`T1`) advisory. Under a 256-bit ECC / CNSA 2.0 (`T3`) advisory (such as NSA `PP-26-4956`), switch inbound auth to **`AUTH_MODE="apikey"`** (constant-time SHA-256, zero ECC) or RSA-3072+ `RS256` rather than pinning `EdDSA`/`ES256`.
- **Cold revenue & zero-downtime key rotation:** Route accumulated on-chain fees straight to a separate cold/hardware `FEE_OWNER_PUBKEY`, rotate hot `RELAYER_SECRETS_JSON` fee-payer keys via dual-key overlap (`["<NEW>","<OLD>"]` -> wait 60s -> `["<NEW>"]` -> wait 120s for `refill_locks` expiry), roll `SCREENING_SIGNING_PUBKEY_HEX` via versioned R2 object keys, and register Solana PQ Recovery Keys (targeted March 31, 2027) on `FEE_OWNER_PUBKEY` once live. Full guide & operator playbooks: [`docs/CRYPTOGRAPHIC_RESPONSE.md`](./CRYPTOGRAPHIC_RESPONSE.md).

---

## Option A — Interactive Policy Builder & One-Click Cloudflare Deploy

Use the interactive policy builder at **[`https://audren.xyz/gateways/`](https://audren.xyz/gateways/)** to configure your cluster (`mainnet` or `devnet`), commercial fee model, GeoIP, API-key/JWT auth, Ed25519-signed OFAC screening, Mode 3 ZK holdings gate, and advanced budgets/rate limits, download `wrangler.prod.jsonc` and `.dev.vars`, and test your deployed Gateway directly in the Web Vault (`/demo/?gateway=<url>&cluster=<cluster>`).

One-click Cloudflare Workers deploy (forks `audren-xyz/gateway/cloudflare` with the SQLite `RelayGuard` Durable Object pre-wired):
`https://deploy.workers.cloudflare.com/?url=https://github.com/audren-xyz/gateway/tree/main/cloudflare`

> `cloudflare/wrangler.jsonc` ships pre-configured for Mainnet (`CLUSTER="mainnet"`, Pocket Network public Mainnet RPC `https://solana.api.pocket.network`, `FEE_MODEL="hybrid"`, `ALLOW_PUBLIC_ONBOARDING_SUBSIDY="true"`). You only need to paste `RELAYER_SECRETS_JSON` (accepts a Phantom/Solflare 64-byte Base58 private key, raw `solana-keygen` JSON byte array, or `["<base64>"]`); swap `RPC_URL` anytime for QuickNode, Helius, or Triton, and provision R2 buckets first if enabling signed screening or R2 audit archival.

---

## Option B1 — Mainnet Starter CLI Quickstart (`wrangler.jsonc`, < 5 Minutes)

Requires **Node `>= 22.13`**, **`pnpm 10`**, Solana CLI (`solana-keygen`, `solana`), and a Cloudflare account.

```bash
# 1. Clone, install with pnpm 10, verify tests, and log in to Cloudflare
git clone https://github.com/audren-xyz/gateway.git
cd gateway/cloudflare
npx --yes pnpm@10 install --frozen-lockfile
npx --yes pnpm@10 run typecheck && npx --yes pnpm@10 test
npx --yes pnpm@10 exec wrangler login

# 2. Deploy the default Mainnet starter Worker first so Cloudflare creates the service
#    (ships pre-configured for CLUSTER=mainnet, Pocket public Mainnet RPC, FEE_MODEL=hybrid,
#    ALLOW_PUBLIC_ONBOARDING_SUBSIDY=true; use Option B2 below for custom Devnet or production policies)
npx --yes pnpm@10 exec wrangler deploy --dry-run
npx --yes pnpm@10 run deploy

# 3. Generate a dedicated hot fee-payer outside the repo and fund ~0.05-0.25 SOL on Mainnet
umask 077 && mkdir -p ~/.config/audren-gateway
solana-keygen new --no-bip39-passphrase -o ~/.config/audren-gateway/hot-payer.json
# Transfer ~0.25 SOL on Mainnet to $(solana-keygen pubkey ~/.config/audren-gateway/hot-payer.json)

# 4. Attach your hot fee-payer secret (accepts raw solana-keygen JSON, Phantom Base58, or ["<base64>"])
npx --yes pnpm@10 exec wrangler secret put RELAYER_SECRETS_JSON < ~/.config/audren-gateway/hot-payer.json

# 5. Verify all 24 audren-gateway/v1 conformance checks
npx --yes @audren-xyz/gateway-conformance \
  --url https://audren-gateway.<your-subdomain>.workers.dev \
  --cluster mainnet
```

---

## Option B2 — Custom Mainnet Production Runbook (`wrangler.prod.jsonc`)

Never reuse a starter or Devnet Worker name, Durable Object namespace, or personal wallet in production. Always edit `wrangler.prod.jsonc` **before** provisioning R2 buckets or deploying, upload the initial signed screening snapshot **before** deploying when `SCREENING_ENABLED="true"`, deploy the Worker **before** attaching secrets, and pass `--config wrangler.prod.jsonc` to every `wrangler` command.

```bash
# 1. Clone, install, verify, and create gitignored wrangler.prod.jsonc
git clone https://github.com/audren-xyz/gateway.git
cd gateway/cloudflare
npx --yes pnpm@10 install --frozen-lockfile
npx --yes pnpm@10 run typecheck && npx --yes pnpm@10 test
npx --yes pnpm@10 exec wrangler login
cp wrangler.jsonc wrangler.prod.jsonc
# Or download wrangler.prod.jsonc directly from https://audren.xyz/gateways/

# 2. (If SCREENING_ENABLED="true") Generate Ed25519 signing key outside repo & build initial signed OFAC snapshot locally
umask 077 && mkdir -p ~/.config/audren-gateway-mainnet
test -f ~/.config/audren-gateway-mainnet/screening-key.json || npx --yes @audren-xyz/gateway-screening-publisher --generate-key > ~/.config/audren-gateway-mainnet/screening-key.json
node -p 'JSON.parse(require("fs").readFileSync(process.env.HOME+"/.config/audren-gateway-mainnet/screening-key.json","utf8")).signingPubkeyHex'
SCREENING_SIGNING_KEY_HEX=$(node -p 'JSON.parse(require("fs").readFileSync(process.env.HOME+"/.config/audren-gateway-mainnet/screening-key.json","utf8")).signingKeySeedHex') \
  npx --yes @audren-xyz/gateway-screening-publisher --out ~/.config/audren-gateway-mainnet/ofac-solana.json --min-addresses 1

# 3. Edit wrangler.prod.jsonc BEFORE provisioning R2 or deploying:
#    - Rename "name" (e.g. "audren-gateway-mainnet")
#    - Remove "RPC_URL" from "vars" so you can attach a private QuickNode / Helius / Triton URL as a Wrangler secret
#    - Configure your policy vars (CLUSTER, FEE_MODEL, BLOCKED_COUNTRIES, AUTH_MODE, JWT_ISSUER exact match, etc.)
#    - If SCREENING_ENABLED="true", uncomment r2_buckets with "bucket_name": "audren-mainnet-screening", set
#      "SCREENING_LIST_URL": "r2://screening/ofac-solana.json", and paste signingPubkeyHex into
#      SCREENING_SIGNING_PUBKEY_HEX (NEVER upload signingKeySeedHex to the Worker!)

# 4. Provision the R2 bucket & upload the initial signed snapshot BEFORE deploy
npx --yes pnpm@10 exec wrangler r2 bucket create audren-mainnet-screening --config wrangler.prod.jsonc
npx --yes pnpm@10 exec wrangler r2 object put audren-mainnet-screening/screening/ofac-solana.json \
  --file ~/.config/audren-gateway-mainnet/ofac-solana.json --content-type application/json --remote --config wrangler.prod.jsonc

# 5. Verify bundle size (< 150 KiB gzipped) and deploy Mainnet Worker FIRST
npx --yes pnpm@10 exec wrangler deploy --dry-run --config wrangler.prod.jsonc
npx --yes pnpm@10 run deploy:prod

# 6. Generate & fund dedicated hot fee-payer (~0.25 SOL recommended; 0.02 SOL is LOW_BALANCE cutoff)
solana-keygen new --no-bip39-passphrase -o ~/.config/audren-gateway-mainnet/hot-payer.json
solana-keygen pubkey ~/.config/audren-gateway-mainnet/hot-payer.json
# Transfer ~0.25 SOL on Mainnet to that pubkey (optionally add 2..4 keys to RELAYER_SECRETS_JSON for parallel lane isolation)

# 7. Attach required & optional Worker secrets (ALWAYS with --config wrangler.prod.jsonc)
printf '%s' "https://your-mainnet-rpc.example.com" | npx --yes pnpm@10 exec wrangler secret put RPC_URL --config wrangler.prod.jsonc
npx --yes pnpm@10 exec wrangler secret put RELAYER_SECRETS_JSON --config wrangler.prod.jsonc < ~/.config/audren-gateway-mainnet/hot-payer.json
# Optional secrets:
# printf '%s' "https://your-staked-send-rpc.example.com" | npx --yes pnpm@10 exec wrangler secret put SEND_RPC_URL --config wrangler.prod.jsonc
# printf '%s' '{"Authorization":"Bearer <send-token>"}'  | npx --yes pnpm@10 exec wrangler secret put SEND_RPC_HEADERS_JSON --config wrangler.prod.jsonc
# printf '%s' "$FVK_JSON"           | npx --yes pnpm@10 exec wrangler secret put RELAYER_FVK_JSON --config wrangler.prod.jsonc
# printf '%s' "<api-key>"           | npx --yes pnpm@10 exec wrangler secret put PRICE_FEED_API_KEY --config wrangler.prod.jsonc
# printf '%s' "$API_KEYS_JSON"      | npx --yes pnpm@10 exec wrangler secret put API_KEYS_JSON --config wrangler.prod.jsonc
# printf '%s' "$STATS_BEARER"       | npx --yes pnpm@10 exec wrangler secret put STATS_TOKEN --config wrangler.prod.jsonc
# printf '%s' "$ADMIN_BEARER"       | npx --yes pnpm@10 exec wrangler secret put ADMIN_TOKEN --config wrangler.prod.jsonc
# printf '%s' "https://siem/hook"   | npx --yes pnpm@10 exec wrangler secret put AUDIT_WEBHOOK_URL --config wrangler.prod.jsonc
# printf '%s' "Bearer <secret>"     | npx --yes pnpm@10 exec wrangler secret put AUDIT_WEBHOOK_AUTH --config wrangler.prod.jsonc

# 8. Run the full 24-check conformance suite (pass --api-key / --bearer / --holdings-proof / --test-blocked-address as applicable)
npx --yes @audren-xyz/gateway-conformance \
  --url https://audren-gateway-mainnet.<your-subdomain>.workers.dev \
  --cluster mainnet \
  --test-blocked-address "<SANCTIONED_SOL_PUBKEY>"
```

When `SCREENING_ENABLED="true"`, schedule snapshot refreshes well inside `SCREENING_MAX_AGE_SEC` (`86400` s default) so the Gateway never fails closed with `503 SCREENING_UNAVAILABLE` (see `.github/workflows/publish-screening.yml` in `audren-xyz/gateway`, running every 6 hours).

---

## Mode 3 ZK Holdings Gate (VIP / Token-Gated Relay)

Operators can sponsor free VIP transactions (`mode: 'sponsor_if_proven'`) or enforce strict token-gated access (`mode: 'require_proof'`) using **`cloudflare/src/hooks/examples/holdings-threshold-gate.ts`** with zero WASM (`@noble/curves/bn254` pure JS + 1 batched Solana RPC call):

```ts
// cloudflare/src/hooks/index.ts
import { WSOL_MINT } from '@audren-xyz/sdk';
import { createHoldingsThresholdGateHook } from './examples/holdings-threshold-gate';

export const CUSTOM_HOOKS = [
  createHoldingsThresholdGateHook({
    mint: WSOL_MINT,
    minThreshold: 20_000_000_000n, // >= 20 SOL (or 1n for token ownership with exact amount hidden)
    verifierDomain: 'gateway.myapp.com',
    mode: 'sponsor_if_proven', // or 'require_proof'
    grantFeeExempt: true,
    tierLabel: 'vip_sol',
    maxSimulatedCostLamports: 15_000_000n, // rent-arbitrage guard when grantFeeExempt: true
    challengeBucketSec: 300,
    requireExpiry: true,
    maxRootAgeSlots: 500,
    maxSubProofs: 4,
    maxProofAgeSec: 600,
    rateLimitPerMin: 30, // cross-isolate proof-bound nullifier hash bucket
    maxVerifyAttemptsPerIpPerMin: 20, // pre-pairing IP throttle
  }),
];
```

- **Auto-CORS:** Gateway core automatically appends `x-audren-holdings-proof` to `Access-Control-Allow-Headers` whenever any registered hook advertises `holdingsGateInfo` (no manual `CORS_EXTRA_ALLOW_HEADERS` edit needed).
- **Automatic client discovery:** Wallets and `@audren-xyz/sdk/prover` read `policy.holdingsGate` from `GET /v1/info`, generate the time-bucketed proof in one call via `proveHoldingsForGateway()`, and attach `X-Audren-Holdings-Proof` on `/v1/fee-quote` and `/v1/relay/submit`.
- **Conformance testing gated instances:** Pass `--holdings-proof <header>` to `npx --yes @audren-xyz/gateway-conformance` to verify all 24 checks against a `require_proof` Gateway.

---

## Complete Policy & Secret Reference

### Non-Secret Wrangler Vars (`wrangler.prod.jsonc`)

- **Network & Scope:** `CLUSTER` (`mainnet | devnet`), `ENVIRONMENT`, `PROGRAM_ID`, `ALLOWED_POOL_IDS`, `ALLOWED_ESCROW_SHARDS` (optional comma-separated escrow shard subset `0..15`), `ALLOWED_TARGET_PROGRAMS`, `AUDITED_SWAP_ROUTER_PROGRAMS` (audited `ExecViaEscrow` router program allowlist governing priority-fee/untrusted-CPI classification), `ALLOWED_PRE_IX_RULES_JSON` (discriminator + `maxDataLen` lock array for Tag 6 `preInstructions`), `TERMS_URL`, `POLICY_URL`.
- **Commercial Fee Models (`FEE_MODEL`):** `free`, `onchain`, `offchain`, `hybrid`; `FEE_OWNER_PUBKEY` (optional cold hardware/multisig treasury), `FEE_SCHEDULE_JSON`, `SELF_PAY_MARGIN_BPS`, `SELF_PAY_FEE_MINTS`, `PRICE_FEED_URL`, `ALLOW_PUBLIC_ONBOARDING_SUBSIDY`, `ALLOW_MICRO_SUBSIDY`.
- **Budgets & Anti-Abuse (`RelayGuard` SQLite DO):** `MAX_DAILY_SPONSORED_SOL` (default `0.05` Mainnet / `1.0` Devnet), `MAX_DAILY_EXEMPT_SOL` (caps daily fee-exempt spend across API-key, JWT, and Mode 3 VIP holders), `MAX_DAILY_REVERT_BURN_SOL` (global daily confirmed-revert circuit breaker), `SPONSORED_PER_IP_PER_HOUR`, `SPONSORED_PER_IP_PER_DAY`, `SPONSORED_COOLDOWN_SEC`, `SELF_PAY_PER_IP_PER_10M`, `JWT_RATE_LIMIT_PER_MIN`.
- **GeoIP (`geo.ts`):** `BLOCKED_COUNTRIES` (2-letter ISO), `BLOCKED_US_STATES` (2-letter US postal), `BLOCK_TOR_EXIT`, `GEO_FAIL_CLOSED`, `GEO_BLOCK_INFO`.
- **Authentication (`auth.ts`):** `AUTH_MODE` (`none | apikey | jwt | either`), `AUTH_REQUIRED`, `REQUIRE_AUTH_ON_INFO`, `JWT_JWKS_URL`, `JWT_ISSUER`, `JWT_AUDIENCE`, `JWT_REQUIRED_CLAIMS_JSON`, `JWT_ALLOWED_ALGS` (pin `"EdDSA,ES256"` to reject all RSA JWS algorithms; `none` and `HS*` are unconditionally rejected).
- **Screening (`screen.ts`):** `SCREENING_ENABLED`, `SCREENING_LIST_URL` (`r2://...` or `https://...`), `SCREENING_SIGNING_PUBKEY_HEX`, `SCREENING_MAX_AGE_SEC`.
- **CORS & Background Crons:** `CORS_ORIGINS`, `CORS_EXTRA_ALLOW_HEADERS`, `ENABLE_REFILL_CRON` (+ `REFILL_MIN_SOL` for hot payer WSOL auto-unwrap), `ENABLE_OPEN_PAGE_LOOKAHEAD_CRON` (warm-path `OpenPage` pre-opener at `>= 90%` occupancy).

### Worker Secrets (`wrangler secret put`)

- **Required:** `RELAYER_SECRETS_JSON` (accepts a Phantom/Solflare 64-byte Base58 private key, raw `solana-keygen` JSON byte array, or `["<base64_key>", ...]`). For custom production configs (`wrangler.prod.jsonc`), remove `RPC_URL` from `vars` and attach your dedicated QuickNode / Helius / Triton endpoint via `wrangler secret put RPC_URL`.
- **Optional:** `SEND_RPC_URL` (SWQoS / Jito / Sender landing), `SEND_RPC_HEADERS_JSON` (JSON object of custom HTTP headers forwarded exclusively to `SEND_RPC_URL`), `RELAYER_FVK_JSON` (read-only Mode 2 FVK for shielded `cm2` fees & 4-merge batches), `PRICE_FEED_API_KEY`, `API_KEYS_JSON` (SHA-256 hashed keys), `STATS_TOKEN` (dedicated read-only Bearer token isolated strictly to `GET /v1/stats` monitoring without granting refill access), `ADMIN_TOKEN` (privileged Bearer token enabling `POST /v1/admin/refill` and `GET /v1/stats`), `AUDIT_WEBHOOK_URL`, `AUDIT_WEBHOOK_AUTH`.

All **15 Core Firewall invariants** (strict `Tag 5`/`Tag 6` allowlist, single fee-payer signer isolation, canonical `GlobalRootHistory` `audren_roots` read-only full-exit check, ElGamal Registry ban, cold `FEE_OWNER_PUBKEY` enforcement, discriminator-locked `preInstructions`, slot-pinned simulation with deterministic `minExpectedCostLamports` & exact `OpenPage` deficit tightening, tight CU & unaudited-router priority-fee clamping, and global daily revert-burn circuit breaker) are enforced unconditionally in core and cannot be weakened by hooks.

---

## Connect Wallets & `@audren-xyz/sdk@1.7.4`

- **Audren Web Vault (`/demo/`):** Click **Use your own gateway** (or open `https://audren.xyz/demo/?gateway=https://your-gateway.workers.dev&cluster=mainnet`), optionally attach a session `x-api-key`, `Bearer` JWT, or Mode 3 `X-Audren-Holdings-Proof` header, and save.
- **TypeScript SDK (`npm install --save-exact @audren-xyz/sdk@1.7.4`):**

```ts
import {
  AUDREN_DEFAULT_GATEWAY_URL,
  AudrenGatewayClient,
} from '@audren-xyz/sdk';
import {
  AudrenWasmProver,
  proveHoldingsForGateway,
} from '@audren-xyz/sdk/prover';

// 1. Discover Gateway capabilities and optional Mode 3 VIP gate
const gateway = new AudrenGatewayClient(AUDREN_DEFAULT_GATEWAY_URL);
const info = await gateway.getInfo('mainnet');
console.log(info.spec, info.feeModel, info.relayerPubkey, info.feeOwner, info.rootsPda);

// 2. If the Gateway advertises policy.holdingsGate, prove holdings in 1 call (zero manual challenge wiring)
if (info.policy?.holdingsGate) {
  const prover = await AudrenWasmProver.init();
  try {
    const { header } = await proveHoldingsForGateway(prover, gateway, {
      rpcUrl: 'https://your-solana-mainnet-rpc.example.com',
      keys,
      store,
      cluster: 'mainnet',
      gatewayInfo: info,
    });
    const vipGateway = new AudrenGatewayClient(AUDREN_DEFAULT_GATEWAY_URL, {
      holdingsProof: header,
    });
    const quote = await vipGateway.getFeeQuote({ op: 'transfer', mint: info.policy.holdingsGate.mint });
    console.log('VIP quote:', quote.billingMode, quote.relayerFee);
  } finally {
    prover.dispose();
  }
}
```
