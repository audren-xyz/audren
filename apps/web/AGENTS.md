# `apps/web` — Agent & Operations Rules

Read the root [`AGENTS.md`](../../AGENTS.md) first. On-chain wire layouts are owned by `crates/audren-core/` and `program/`; the standalone Gateway v1 (`audren-gateway/v1`) contract lives in [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) (the bundled multi-cluster worker rules live in [`../relay/AGENTS.md`](../relay/AGENTS.md)).

## 1. Runtime Architecture & Boundaries

- **Published `@audren-xyz/sdk` dependency:** `apps/web` consumes the published `"@audren-xyz/sdk": "^1.7.4"` package from npm (not `file:../../packages/sdk`). After publishing a new `@audren-xyz/sdk` release (see [`packages/sdk/AGENTS.md`](../../packages/sdk/AGENTS.md#3-publishing--upgrading-audren-xyzsdk-on-npm)), upgrade `apps/web` with `CI=1 npx --yes pnpm@10 --dir apps/web update @audren-xyz/sdk --latest` so `apps/web/pnpm-lock.yaml` stays pinned under CI's Node `22+` / **`pnpm 10`** requirement.
- **Cloudflare Worker with Static Assets:** Next.js 16 exports static pages to `out/` (`output: 'export'`), served behind `worker/index.ts` (`run_worker_first: true`). Tracked `wrangler.jsonc` is 100% open-source and self-hostable (zero `account_id`, zero `routes`, zero private RPC hostnames — enforced by `idl/verify-idl.py`); operator production overrides (custom domains, `account_id`, optional private service bindings, `CANONICAL_HOST`, `TOKEN_GATEWAY_ORIGIN`) live strictly in gitignored `wrangler.prod.jsonc` (`pnpm deploy:prod`).
- **`next dev` vs `wrangler dev`:** `pnpm dev` (`next dev --port 3040`) serves **only** static Next.js pages — `/api/*` endpoints do NOT exist on port `3040`. To test `/api/*` locally (including `pnpm e2e:api`, which defaults `BASE_URL=http://127.0.0.1:8787`), copy `.dev.vars.example` to gitignored `.dev.vars`, run `pnpm build`, and start `npx wrangler dev` (port `8787`).
- **Clear separation between `apps/web` and Audren Gateways (`audren-xyz/gateway`):**
  - `apps/web` serves the web UI (including `/gateways/` interactive policy builder), static `/wasm/audren_circuits.wasm` + `/wasm/audren_joinsplit.pk` + `/wasm/prover-worker.js`, ordinary Solana RPC read/broadcast proxy (`/api/pool`, `/api/rpc/accounts`, `/api/wallet/balances`, `/api/rpc/blockhash`, `/api/rpc/send` with opt-in Layer 1 signed-snapshot screening & v0 ALT resolution), token metadata/decimals proxy (`/api/tokens/resolve` — note: NO logo proxy; `logoUrl` is always `null`), live Mainnet Kamino rate/APY quote proxy (`GET /api/defi/kamino-quote`), multi-aggregator swap routing proxy (`/api/swap/aggregators`, `/api/swap/quote` with Token-2022 output transfer fee headers & `'auto'` parallel racing across configured Jupiter / DFlow / OKX / Titan / Bedrock / bloXroute via `AudrenSwapRouter.fromEnv(env)`, and `/api/swap/instructions` with bounded `dataSlice` resolved ALTs + batched `missingAtas`, serving both Direct Self-Pay and Gateway v1 swaps so gateways never need swap API keys), and the optional no-wallet Devnet Sandbox (`/api/devnet/pool` augmenting `/api/pool` with `relayerAvailable`/`relayerAddress`/`faucetLamports`, `/api/devnet/deposit`, and Devnet-only private `Tag 5` `/api/relay/submit` using `DEVNET_DEMO_SECRET_B64`).
  - `apps/web` holds **no** Mainnet fee-payer private key. Wallet-mode relaying calls the user-configured Gateway v1 URL directly from the browser (`NEXT_PUBLIC_AUDREN_GATEWAY_URL` default `https://gateway.audren.xyz` on Mainnet, `NEXT_PUBLIC_AUDREN_DEVNET_GATEWAY_URL` default `https://devnet-gateway.audren.xyz` on Devnet, or custom `https:` / `http://localhost` / `http://127.0.0.1` URL stored per-cluster in `localStorage` key `audren_custom_relay_url:<cluster>` via `"Use your own gateway"`, with optional origin-scoped `sessionStorage` `x-api-key` / `Bearer` JWT auth and explicit confirmation banner for `https://` `?gateway=&cluster=` handoff from `/gateways/`).
- **Standardized Swap Aggregator & Jupiter API usage:** Always route swaps through `AudrenSwapRouter.fromEnv(env)` (`/api/swap/*`) and use authenticated `JUPITER_API_URL` (default `https://api.jup.ag`, SSRF-guarded via `isSafePublicHttpsUrl` with `redirect: 'manual'` and explicit 3xx rejection — note Cloudflare `workerd` throws on `redirect: 'error'`) with `JUPITER_API_KEY` for Jupiter routing and token metadata fallbacks — never fall back to unauthenticated public endpoints.

## 2. Single Source of Truth, Thin SDK Wrappers & Route Map

- **`lib/protocol.ts`:** Central registry for all deployed Program IDs, PDAs (`pool0Pda`, `idlPda`, `securityPda`, `otterVerifyPda`, `guardianPda`), `guardianPubkey`, `version`/`releaseTag`/`deployedReleaseTag`, `verifiedCommit`, `elfBytes`/`elfSha256`/`executableHash`, `pkCompressedSha256`, `operatorAuthority`, `mainnetRelayer`, `mainnet.vaultGuards` / `devnet.vaultGuards`, deployment slots & empirical tx signatures, frozen 73-entry Mainnet/Devnet Pool #0 ALTs (`getPool0LookupTable`), `WELL_KNOWN_TOKENS` (25 mints), and measured CU benchmarks. Cross-checked automatically by `python3 idl/verify-idl.py`, `./scripts/upgrade-program.sh check mainnet`, and `.github/workflows/verify-production.yml` (which regex-parses `executableHash` directly from `lib/protocol.ts`!).
- **Thin `@audren-xyz/sdk` wrappers (byte-ceiling enforced by `idl/verify-idl.py`):**
  - `lib/audren-prover.ts` MUST import from `@audren-xyz/sdk/prover` and stay `< 2,500 B` (never duplicate prover logic).
  - `lib/audren-crypto.ts` MUST re-export from `@audren-xyz/sdk` and stay `< 3,000 B` (never duplicate crypto/wire logic).
- **`JUPITER_CPI_EXCLUDED_DEXES` (8 venues):** Keep verbatim in `worker/index.ts` synced with `crates/client/src/router.rs`, `packages/sdk/src/swap.ts`, and `apps/relay/src/aggregators/jupiter.ts` (enforced by `idl/verify-idl.py`).
- **Component & route ownership:** `/` (`components/LandingExperience.tsx`), `/how-it-works/` (`components/HowAudrenWorksVisual.tsx`), `/compare/` (`components/CompareExperience.tsx`), `/developers/` (`components/DevelopersExperience.tsx` — MUST retain all 4 SDK tab keys `ts:`, `rust:`, `swift:`, `kotlin:` checked by `idl/verify-idl.py`), `/gateways/` (`components/GatewaysExperience.tsx`, `app/gateways/page.tsx`), `/demo/` (`components/LiveWalletVault.tsx`, `components/DevnetDemoExperience.tsx`), `/architecture/` (`components/ArchitectureExperience.tsx`), `/faq/` (`components/FaqExperience.tsx`), `/privacy/` (`components/PrivacyExperience.tsx`), `/terms/` (`app/terms/page.tsx`), plus interactive SVG visuals in `components/motion/*`.

## 3. Mandatory CI Zero-Slop, Typography, SEO & Hygiene Gates

`.github/workflows/ci.yml` runs a strict Python audit on built `apps/web/out/` that **fails CI** on ANY violation:
1. At least `10` exported static HTML pages exist in `apps/web/out/`.
2. **Zero `<strong>` tags** (case-insensitive) anywhere in exported HTML.
3. **Zero rendered em-dashes (`—`)** anywhere in exported HTML body outside `<script>`/`<style>` (use commas, colons, parentheses, or spaced hyphens if needed).
4. **Zero bold / italic / uppercase CSS & Tailwind v4 `@source` scoping:** Typography (`app/layout.tsx`) loads ONLY weights `400` and `500` (`style: ['normal']`) for `Newsreader`, `Instrument_Sans`, and `IBM_Plex_Mono`. Exported CSS MUST contain zero `font-weight: 600|700|800|900|bold`, zero `font-style: italic`, and zero `text-transform: uppercase`. Keep `app/globals.css` pinned to `@import 'tailwindcss' source(none); @source '../app'; @source '../components'; @source '../lib';` so Tailwind v4 never scans markdown docs (`AGENTS.md`, `README.md`), `scripts/`, or `worker/` and accidentally emits unused utility classes into production CSS bundles.
5. **SEO, AI-agent discovery & security artifacts:** Every non-404 HTML page MUST include `property="og:url"` and `name="twitter:card"` and `apps/web/out/.well-known/security.txt` MUST exist (enforced by `.github/workflows/ci.yml`), while `scripts/e2e-web-ui.ts` additionally verifies Schema.org `application/ld+json` (`@graph` in `app/layout.tsx`, plus `FAQPage` in `app/faq/page.tsx` sourced from `lib/faq-data.ts`) and HTTP 200 content on `/llms.txt`, `/llms-full.txt`, `/robots.txt`, and `/sitemap.xml`. `public/og-image.png` MUST be byte-identical to `assets/brand/audren-social-preview.png` and `public/llms.txt` + `public/llms-full.txt` MUST stay synchronized with source APIs, vault domains, and Gateway config keys (enforced by `idl/verify-idl.py`).
6. **Code & copy hygiene:** Never use `eslint-disable`, `TODO`, or `FIXME` in source files; never default to public Solana RPC; never write "Mainnet-Beta" anywhere (`idl/verify-idl.py` fails on these tokens across the repo). Every code example on `/developers` and `/architecture` must match real SDK signatures across Rust, TypeScript, Swift, and Kotlin. Maintain clean desktop and mobile (`390px`) layouts with zero horizontal overflow (`docScrollWidth === innerWidth`).
7. **Privacy claims:** Public entry/exit and permissionless optional relayers are intentional boundaries. Do not imply unconditional unlinkability, anonymity proportional to TVL, ring slots equal users, or visible assets prove all private liabilities.
8. **Mandatory Cryptographic & Post-Quantum Readiness Sync (root `AGENTS.md` Section 11):** Whenever [`docs/CRYPTOGRAPHIC_RESPONSE.md`](../../docs/CRYPTOGRAPHIC_RESPONSE.md) or external PQ/cryptanalysis status changes, review and update `components/ArchitectureExperience.tsx` (`QUANTUM_MATRIX`, `#quantum-readiness` cards, and `Last reviewed:` date — mechanically checked against `docs/CRYPTOGRAPHIC_RESPONSE.md` by `idl/verify-idl.py`), `lib/faq-data.ts` (`quantum-readiness` & `quantum-user-action`), `components/PrivacyExperience.tsx`, `app/terms/page.tsx`, and `public/llms*.txt` using clear, user-first language (zero PRD jargon, zero em-dashes `—`, zero `<strong>`).

## 4. WASM Prover & Immutable `/wasm/*` Cache-Busting Checklist

`public/_headers` serves `/wasm/*` with `Cache-Control: public, max-age=31536000, immutable`. `public/wasm/prover-worker.js` fails closed on byte-length or SHA-256 mismatch (`CANONICAL_WASM_BYTES = 2440431`, `CANONICAL_WASM_SHA256 = 1f9c110f...`, `CANONICAL_PK_BYTES = 3927280`, `CANONICAL_PK_SHA256 = 2b22603e...`).

Whenever `audren_circuits.wasm`, `audren_joinsplit.pk`, or `public/wasm/prover-worker.js` changes, you MUST update the `?v=<first-8-hex>` cache-busters & pins across ALL of these files (enforced by `idl/verify-idl.py`):
1. `packages/sdk/wasm/audren_circuits.wasm` == `apps/web/public/wasm/audren_circuits.wasm`, `crates/audren-circuits/params/audren_joinsplit.pk` == `packages/sdk/wasm/audren_joinsplit.pk` == `apps/web/public/wasm/audren_joinsplit.pk`, and `packages/sdk/src/constants.ts` (`CANONICAL_WASM_*`, `CANONICAL_PK_*`)
2. `apps/web/public/wasm/prover-worker.js` (`CANONICAL_WASM_*`, `CANONICAL_PK_*`, `DEFAULT_WASM_URL`, `DEFAULT_PK_URL`)
3. `apps/web/lib/audren-prover.ts` (`WASM_URL`, `PK_URL`)
4. `apps/web/lib/prover-worker-client.ts` (`PROVER_WORKER_URL = '/wasm/prover-worker.js?v=<sha256[:8] of prover-worker.js>'`)
5. `apps/web/scripts/e2e-full-audit.ts` & `apps/web/scripts/e2e-web-ui.ts`

**Prover debugging notes:** Warm timeout is `30s` (does NOT kill an active prove); prove timeout is `45s`; `WebAssembly.RuntimeError` poisons and resets the WASM instance; `rc === -6` means off-chain R1CS witness satisfaction failed; all witness/seed/output/PK buffers are zeroized with `.fill(0)`.

## 5. Client Privacy, Wallet Adapter & Worker Firewall Invariants

- **Zero-leak shielded mint resolution & encrypted local persistence (`LiveWalletVault.tsx`, `lib/vault-storage.ts`):** NEVER send shielded note mints to `/api/tokens/resolve`, and NEVER issue pinpoint single-mint or `[recipientPubkey]` `/api/rpc/accounts` probes on Private Send or shielded balance rendering (Direct Self-Pay public withdrawals and swaps necessarily resolve the public destination ATA or public swap output mint before compiling a public-boundary transaction). Resolve common mints locally from `WELL_KNOWN_TOKENS` (25 mints in `lib/protocol.ts`) + AES-256-GCM encrypted IndexedDB cache (`audren_vault_store` / `compact_stores`, falling back to encrypted `localStorage` if IndexedDB is unavailable). `nk-v2` keys are derived as `SHA-256(nkBytes || utf8(domain))` with exact domains `audren/v2/compact-store-key:${cluster}:${poolId}` and `audren/v2/mint-meta-key:${cluster}:${poolId}` and AAD = raw 32-byte `spendPkBytes` (zero legacy `v1` `viewSk` fallback; non-`nk-v2` envelopes fail closed, verified in `scripts/e2e-full-audit.ts`).
- **Zero-leak quote hooks (`LiveWalletVault.tsx`):** Keep `useCallback`/`useEffect` dependency arrays for quote fetchers strictly primitive-only (prevents infinite re-quote loops); never fire Send fee quotes eagerly on tab switch or transmit private amounts; never fire Withdraw fee quotes when `withdrawAmount` is empty; never feed `feePreview` back into note selection.
- **Wallet adapter (`lib/solana-wallet.ts`):** Pure `@solana/kit` + Wallet Standard (zero `@solana/web3.js`). `signUtf8MessageWithWallet` and `signCompiledTransactionsWithWallet` verify Ed25519 signatures and exact unsigned `messageBytes` equality before returning/broadcasting. Silent reconnect includes a Phantom `window.phantom.solana.connect({ onlyIfTrusted: true })` fallback. HTTP `504` with `timedOut: true` + `signature` is treated as `pending: true`.
- **Direct Self-Pay v0 vs Relayed v1 (`worker/index.ts`):**
  - Every `POST /api/*` requires `Content-Type: application/json` (`415` otherwise) and same-origin `Origin` or `Sec-Fetch-Site: same-origin` (`403` otherwise — pass `-H "Origin: https://audren.xyz"` when curling manually!). Max POST body is `64 KiB` (`413`).
  - `/api/rpc/send` rejects Solana v1 (`0x81`) with `403` (Direct Self-Pay only — compiles legacy/v0 `<= 1,232 B` using the frozen 73-entry Pool #0 ALT; base64 cap `2,000` chars) and permits ONLY `{AUDREN_PROGRAM_ID, ComputeBudget, Lighthouse (optional assertion ix), AssociatedTokenProgram (CreateIdempotent 0x01, max 5), KLEND_PROGRAM_ID (zero-signer refreshReserve pre-ix before ExecViaEscrow)}` and Audren tags `{OpenPage (23 B), Deposit (185 B), Transact (>= 380 B), ExecViaEscrow (>= 560 B)}` on Pool #0.
  - Isolate rate limits (`RATE_BUCKETS`, max 2,048 entries): `120/min` reads, `40/min` multi-aggregator swap routes, `30/min` `/api/rpc/send`, `8/10min` Devnet deposit & Devnet relay, plus Devnet daily faucet cap `0.25 SOL / 100 requests` (`0.0001..0.005 SOL` per deposit).
- **Security headers split:** Static assets use `public/_headers` (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `HSTS max-age=31536000; includeSubDomains; preload`, `COOP: same-origin`, `Permissions-Policy`, `CSP` with `'wasm-unsafe-eval'`, `worker-src 'self' blob:`, `connect-src 'self' https: http://localhost:* http://127.0.0.1:*`); Worker JSON API responses set `cache-control: no-store`, `HSTS max-age=31536000; includeSubDomains; preload`, `content-security-policy: default-src 'none'; frame-ancestors 'none'`, `cross-origin-opener-policy: same-origin`, `referrer-policy: no-referrer`, `x-content-type-options: nosniff`, `x-frame-options: DENY`.

## 6. Verification, Deployment & CD

Run from `audren/` repo root:

```bash
# Install (pulls published @audren-xyz/sdk from npm — no local SDK pre-build required), typecheck, lint, Next.js static export, full crypto/WASM/worker audit & Wrangler bundle dry-run:
pnpm --dir apps/web install --frozen-lockfile
pnpm --dir apps/web check                                                               # tsc --noEmit && eslint . && next build
pnpm --dir apps/web e2e:audit                                                           # crypto, WASM Groth16, ALTs, worker CSRF/headers & OpenPage firewall
pnpm --dir apps/web exec wrangler deploy --dry-run --outdir /tmp/wrangler-web-dry && rm -rf /tmp/wrangler-web-dry

# Production deploy (local operator gitignored wrangler.prod.jsonc) & live verification:
pnpm --dir apps/web deploy:prod
BASE_URL="https://audren.xyz" pnpm --dir apps/web e2e:api
BASE_URL="https://audren.xyz" pnpm --dir apps/web e2e:ui
```

Automated CD (`.github/workflows/deploy.yml`) and 6-hourly live verification (`.github/workflows/verify-production.yml`) also validate `audren.xyz`, `/.well-known/security.txt`, and live WASM SHA-256 parity automatically after every green `main` CI run.

<!-- BEGIN:nextjs-agent-rules -->

# This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` (resolved from this file's directory; in monorepos the `next` package may not be visible from the repo root) before writing any code. Heed deprecation notices.

This block is written and re-added by `next dev` — verify at `node_modules/next/dist/server/lib/generate-agent-files.js`. Removing it from a diff only re-creates the uncommitted change; committing it with your work keeps the tree clean.

<!-- END:nextjs-agent-rules -->
