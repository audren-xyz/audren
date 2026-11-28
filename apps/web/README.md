# `apps/web` (`audren-web`)

Next.js 16 static frontend and Cloudflare Worker API proxy for **Audren**, providing the protocol landing page, technical specification, live Mainnet & Devnet interactive privacy wallet, and no-wallet browser WASM Groth16 sandbox.

For full agent editing constraints (CI zero-slop/SEO gates, WASM cache-busting pins, client privacy invariants, and Worker firewall rules), read [`AGENTS.md`](AGENTS.md).

## Pages & UI capabilities

| Route | Entrypoint & Components | Purpose |
|---|---|---|
| `/` | `app/page.tsx`, `components/LandingExperience.tsx`, `components/LandingExperience.module.css`, `components/motion/{PoolScene,EscrowRail}` | Three-way public-visibility comparison, four interactive global MASP flow diagrams, 6-primitive DeFi rail ledger (`ExecViaEscrow` + Private DeFi Sessions), local-key/on-chain-proof model, deployment evidence links, and security boundaries |
| `/how-it-works/` | `app/how-it-works/page.tsx`, `components/HowAudrenWorksVisual.tsx`, `components/motion/{StealthDemo,ViewTagScanner,AttackSimulator}` | Address anatomy (`aud1…`), four detailed privacy flows (`Deposit`, `Private Transfer`, `ExecViaEscrow`, `Self-Paying Exit & Sessions`), and cryptographic checks |
| `/compare/` | `app/compare/page.tsx`, `components/CompareExperience.tsx` | Sourced native and protocol comparison with explicit operation-specific privacy limits |
| `/developers/` | `app/developers/page.tsx`, `components/DevelopersExperience.tsx`, `components/motion/IntegrationPipeline` | Unified 4-language SDK overview (Rust, TypeScript, Swift iOS, Kotlin Android), 6 building blocks, `spec/test-vectors.json` conformance, and copyable code workbench |
| `/demo/` | `app/demo/page.tsx`, `components/LiveWalletVault.tsx`, `components/DevnetDemoExperience.tsx` | Full Mainnet & Devnet Wallet Vault (**Shield** Native SOL, Classic SPL, and Token-2022 via unified `Deposit` with `DEPOSIT_FLAG_NATIVE_SOL` / `DEPOSIT_FLAG_FEE_FROM_AMOUNT` and zero-crank auto-`OpenPage`, **Private Send** & opportunistic consolidation via `Transact` with inline `GlobalRootHistory` instant spendability on `~150ms` Alpenglow confirmation, **Shielded DeFi Swaps** via `ExecViaEscrow` with `EXEC_FLAG_FEE_ON_OUTPUT`, **Withdraw** with atomic `WITHDRAW_FLAG_UNWRAP_WSOL` and read-only `GlobalRootHistory` on full exits, **DeFi Session `B_0, B_1…`**, **Stranger View**, **Encrypted Vault Backup Export/Restore** with `birthdaySlot`, **Mode 1 Selective Disclosure Receipts** with on-chain `SubtreePage` verification, **Mode 2 FullViewingKey**, **Use your own relay** + **Direct Self-Pay**) plus a no-wallet **Browser WASM Groth16 Sandbox** (dedicated Web Worker `/wasm/prover-worker.js`) with live Devnet `Deposit` & instant `Transact` relay |
| `/architecture/` | `app/architecture/page.tsx`, `components/ArchitectureExperience.tsx`, `components/motion/MemoFetchModes` | On-chain instruction register (`0x00..=0x08`), inline dual-ring `GlobalRootHistory` (`10,216 B` `AUD1RT01`), `MemoPage` SoA layout (`10,240 B`, `96` notes/page, `72 B` versioned ciphertexts / `106 B` entries), frozen `17,861`-R1CS BN254 Groth16 circuit spec, optional zero-crank Privacy Relay overview, and measured sBPFv3 Compute Units & tight CU budgets |
| `/faq/` | `app/faq/page.tsx`, `components/FaqExperience.tsx` | Protocol, privacy model, relayer optionality, and Token-2022 FAQ |
| `/privacy/` | `app/privacy/page.tsx`, `components/PrivacyExperience.tsx`, `components/motion/DataBoundaryMap` | Privacy notice |
| `/terms/` | `app/terms/page.tsx` | Open-source protocol terms |

## Privacy claims

The homepage, FAQ, and protocol specification distinguish public entry/exit by design from possible correlation across those boundaries. Relayers are permissionless and optional; local key custody does not imply network anonymity. Pool size is not a guaranteed anonymity count, TVL is not a privacy metric, and visible vault assets do not independently prove all private liabilities.

## Architecture & wiring

```text
  Browser (Web UI)
    │  • Client-side BN254 Poseidon + ChaCha20-Poly1305 (`@audren/sdk`) & WASM Groth16 prover (`@audren/sdk/prover` + `/wasm/audren_circuits.wasm` + `/wasm/audren_joinsplit.pk` + `/wasm/prover-worker.js`, SHA-256 verified)
    │  • Pure `@solana/kit` Wallet Standard connection (`lib/solana-wallet.ts`: Phantom, Solflare, Backpack)
    │  • Encrypted local IndexedDB vault & mint cache (`lib/vault-storage.ts`, AES-256-GCM) + 24 local `WELL_KNOWN_TOKENS` (`lib/protocol.ts`)
    │
    ├──► audren-web Worker (`worker/index.ts`, same-origin `/api/*`, POST CSRF + JSON enforced)
    │      • Ordinary Solana Mainnet & Devnet RPC reads (`/api/pool`, `/api/rpc/accounts`, `/api/wallet/balances`, `/api/rpc/blockhash`, firewalled Direct Self-Pay `/api/rpc/send`)
    │      • Dynamic token symbol/decimals resolution (`/api/tokens/resolve`) via optional `GATEWAY`, Jupiter API (`JUPITER_API_KEY`), or direct RPC fallback (no logo proxy)
    │      • Direct Self-Pay Jupiter proxy (`/api/jupiter/quote`, `/api/jupiter/swap-instructions` with resolved ALTs) via `JUPITER_API_KEY`
    │      • Optional no-wallet Devnet Sandbox (`/api/devnet/pool`, `/api/devnet/deposit`, Devnet-only private `Tag 5` `/api/relay/submit`)
    │
    └──► Pluggable Zero-Crank Privacy Relayer (configurable via `NEXT_PUBLIC_AUDREN_RELAY_URL`, default `https://relay.audren.xyz`, or user-supplied HTTPS/localhost URL)
           • `/v1/info`, `/v1/fee-quote`, `/v1/swap/quote`, `/v1/swap/instructions`, `/v1/relay/submit`
           • Auto-prepends idempotent `OpenPage` if needed & signs/submits single Solana Transaction v1 (`0x81`, `<= 4,096 B`) with 0 user wallet signers
```

## Worker API routes (`worker/index.ts`)

All `POST /api/*` routes enforce `Content-Type: application/json`, same-origin `Origin` / `Sec-Fetch-Site: same-origin` CSRF checks, and a `64 KiB` body limit.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/pool?cluster=mainnet\|devnet` | Live `PoolState` (`rootEpochInterval`), active `LaneTreeState` headers, and live `GlobalRootHistory` (`rootsPda` dual-ring `latest` & `stable` snapshot summaries) |
| `GET` | `/api/devnet/pool` | Devnet Pool #0 state augmented with `relayerAvailable`, `relayerAddress`, and `faucetLamports` for the no-wallet Devnet Sandbox |
| `POST` | `/api/rpc/accounts` | Ordinary batched `getMultipleAccounts` proxy powering zero-indexer `CompactWalletStore` sync (`SubtreePage`, `SubtreeRootPage`, `MemoPage`, `NullifierPage`, `GlobalRootHistory`) |
| `GET` | `/api/wallet/balances?cluster=...&owner=...` | Public SOL, Classic SPL, and Token-2022 balances |
| `POST` | `/api/tokens/resolve` | Dynamic token symbol, program, and on-chain `decimals` resolution (`logoUrl` is always `null`) |
| `GET` / `POST` | `/api/rpc/blockhash`, `/api/rpc/send` | Fresh blockhash and firewalled Direct Self-Pay legacy/v0 transaction submission + confirmation (rejects v1 `0x81` and non-allowlisted programs/tags) |
| `POST` | `/api/jupiter/quote`, `/api/jupiter/swap-instructions` | Jupiter swap routing + ALT resolution used when the user chooses **Direct Self-Pay (NO RELAYER)** |
| `POST` | `/api/devnet/deposit`, `/api/relay/submit` | Free Devnet Sandbox faucet deposit (`0.0001..0.005 SOL`, `0.25 SOL/day` cap) and hardened Devnet-only private `Tag 5` sandbox relay (`DEVNET_DEMO_SECRET_B64`) |

## Self-hosting, local development, secrets & deployment

Requires Node `22+` and `pnpm 10`. **Build `packages/sdk` first on fresh clones** (`apps/web` consumes gitignored `packages/sdk/dist/`):

```bash
pnpm --dir packages/sdk install --frozen-lockfile && pnpm --dir packages/sdk build
```

`wrangler.jsonc` is a clean, self-hostable Cloudflare Worker config with zero private account IDs, custom routes, or RPC URLs:
- **Static assets:** `./out` (`ASSETS`, `run_worker_first: true`)
- **Wrangler secrets (`npx wrangler secret put <NAME>`):**
  - Required: `MAINNET_RPC_URL`
  - Required for Direct Self-Pay swaps & Jupiter token search: `JUPITER_API_KEY` (and optional `JUPITER_API_URL`, defaults to `https://api.jup.ag`)
  - Optional: `DEVNET_RPC_URL`, `DEVNET_DEMO_SECRET_B64`
- **Build-time relayer default:** Set `NEXT_PUBLIC_AUDREN_RELAY_URL="https://your-relay.workers.dev"` before `pnpm build` to point the UI at your own relayer by default.
- **Operator custom domain / private service bindings:** Copy `wrangler.jsonc` to gitignored `wrangler.prod.jsonc` and deploy with `pnpm deploy:prod` (or via `.github/workflows/deploy.yml` using the GitHub `production` environment secrets).

```bash
# Run from audren/ repo root:
pnpm --dir apps/web install --frozen-lockfile

pnpm --dir apps/web dev              # Static Next.js UI only on http://localhost:3040 (NO /api/* routes)
pnpm --dir apps/web check            # tsc --noEmit && eslint . && next build (exports ./out)

# Full-stack local Worker + static ./out + /api/* on http://127.0.0.1:8787 (copy apps/web/.dev.vars.example -> apps/web/.dev.vars):
pnpm --dir apps/web exec wrangler dev

# Pre-deploy bundle sanity check (mirrors CI):
pnpm --dir apps/web exec wrangler deploy --dry-run --outdir /tmp/wrangler-web-dry && rm -rf /tmp/wrangler-web-dry

pnpm --dir apps/web deploy           # pnpm check && wrangler deploy (open-source wrangler.jsonc)
pnpm --dir apps/web deploy:prod      # pnpm check && wrangler deploy --config wrangler.prod.jsonc (gitignored operator config)
```

## Empirical end-to-end testing

```bash
pnpm --dir apps/web e2e:audit                             # Local keys/Bech32m/memo/Merkle/WASM Groth16 prover, GlobalRootHistory, 73-entry ALTs, prover-worker.js pins & in-process Worker CSRF/headers/OpenPage firewall audit
BASE_URL="https://audren.xyz" pnpm --dir apps/web e2e:api # Live Worker API smoke suite (defaults to http://127.0.0.1:8787 when BASE_URL is unset)
BASE_URL="https://audren.xyz" pnpm --dir apps/web e2e:ui  # Live 9-route HTTP 200 & legacy-snippet sweep, /wasm/audren_circuits.wasm magic/size & /wasm/prover-worker.js pin check
```

Production deployments are also continuously verified every 6 hours and after every green `main` CI run by `.github/workflows/verify-production.yml`.
