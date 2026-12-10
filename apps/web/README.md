# `apps/web` (`audren-web`)

Next.js 16 static frontend and Cloudflare Worker API proxy for **Audren**, providing the protocol landing page, technical specification, live Mainnet & Devnet interactive privacy wallet, and no-wallet browser WASM Groth16 sandbox.

For full agent editing constraints (CI zero-slop/SEO gates, WASM cache-busting pins, client privacy invariants, and Worker firewall rules), read [`AGENTS.md`](AGENTS.md).

## Pages & UI capabilities

| Route | Entrypoint & Components | Purpose |
|---|---|---|
| `/` | `app/page.tsx`, `components/LandingExperience.tsx`, `components/LandingExperience.module.css`, `components/motion/{PoolScene,EscrowRail}` | Three-way public-visibility comparison, four interactive global MASP flow diagrams, 6-primitive DeFi rail ledger (`ExecViaEscrow` + Private DeFi Sessions), local-key/on-chain-proof model, deployment evidence links, security boundaries, and post-quantum readiness summary |
| `/how-it-works/` | `app/how-it-works/page.tsx`, `components/HowAudrenWorksVisual.tsx`, `components/motion/{StealthDemo,ViewTagScanner,AttackSimulator}` | Dual address anatomy (`audpq1…` zero-RPC & `aud1…` compact), five detailed privacy flows (`Deposit`, `Private Transfer`, `ExecViaEscrow`, `Prove Holdings`, `Self-Paying Exit & Sessions`), and 8 cryptographic & quantum-readiness checks |
| `/compare/` | `app/compare/page.tsx`, `components/CompareExperience.tsx` | Sourced native and protocol comparison with explicit operation-specific privacy limits and post-quantum readiness posture |
| `/developers/` | `app/developers/page.tsx`, `components/DevelopersExperience.tsx`, `components/motion/IntegrationPipeline` | Unified 4-language SDK overview (Rust, TypeScript, Swift iOS, Kotlin Android), 6 building blocks, `spec/test-vectors.json` conformance, copyable code workbench, and integration checklist (including PQ self-memos & `VaultGuard`/`TripSoundnessCanary`) |
| `/gateways/` | `app/gateways/page.tsx`, `components/GatewaysExperience.tsx`, `components/GatewaysExperience.module.css` | Open Gateway ecosystem overview (`audren-gateway/v1`), Direct Self-Pay vs Gateway comparison, interactive policy builder generating ready-to-deploy `wrangler.prod.jsonc` & CLI commands, 5-hook code tabs, 1-click Cloudflare deploy, post-quantum hardening (`TLS 1.3 + X25519MLKEM768`, `VaultGuard` pre-flight, key rotation), and `/demo/?gateway=...&cluster=...` handoff |
| `/demo/` | `app/demo/page.tsx`, `components/LiveWalletVault.tsx`, `components/DevnetDemoExperience.tsx` | Full Mainnet-first & Devnet Wallet Vault (**Shield** Native SOL, Classic SPL, and Token-2022 via unified `Deposit 0x12` with `DEPOSIT_FLAG_NATIVE_SOL` / `DEPOSIT_FLAG_FEE_FROM_AMOUNT` / optional X-Wing KEM capsule and zero-crank auto-`OpenPage 0x11`, 1-click `RegisterKemKey 0x13` for compact `aud1…` addresses alongside zero-RPC `audpq1…`, **Private Send** & consolidation via `Transact 0x14` with inline `GlobalRootHistory` instant spendability, **Shielded DeFi Swaps** via `ExecViaEscrow 0x15` with `EXEC_FLAG_FEE_ON_OUTPUT` decoupled onto `/api/swap/*`, **DeFi (Kamino)** Lending & Yield Vaults, **Withdraw** with atomic `WITHDRAW_FLAG_UNWRAP_WSOL`, **DeFi Sessions (`DefiSessionKeypair`)**, **Stranger View**, **Encrypted Vault Backup Export/Restore**, **Mode 1 Selective Disclosure Receipts** with on-chain `BundlePage`/`SiblingPage` verification, **Mode 2 FullViewingKey**, **Mode 3 Live BLS12-381 ZK Proof of Holdings** prover & no-wallet verifier, **Use your own gateway** + **Direct Self-Pay Transaction v1 `0x81`**) plus a free no-wallet **Browser WASM BLS12-381 Groth16 Sandbox** |
| `/architecture/` | `app/architecture/page.tsx`, `components/ArchitectureExperience.tsx`, `components/motion/MemoFetchModes` | On-chain instruction register (`0x10..=0x19`, including `RegisterKemKey 0x13`, `RotateVk 0x17`, `TripSoundnessCanary 0x18`, and `ArchiveRoot 0x19` `128 B` `AUDQCP01` `RootCheckpoint`), inline dual-ring `GlobalRootHistory` (`10,144 B` `AUDQRT01`), `TreeState` (`4,816 B` `AUDQTR01`), `MemoPage` SoA layout (`9,824 B`, `80` notes/page + `16 B` `MemoMeta`), `KemEnvelopePage` (`10,144 B`, `9` x `1,120 B` X-Wing capsules), frozen `27,166`-R1CS BLS12-381 Groth16 circuit spec, `#quantum-readiness` primitive readiness matrix, and measured sBPFv3 Compute Units |
| `/faq/` | `app/faq/page.tsx`, `lib/faq-data.ts`, `components/FaqExperience.tsx` | Protocol FAQ covering privacy boundaries, X-Wing hybrid memos, interim BLS12-381 soundness, Mode 3 balance proofs, DeFi CPIs, relayer optionality, Token-2022, recovery, authorities, ceremony, and audit status (plus Schema.org `FAQPage` JSON-LD) |
| `/privacy/` | `app/privacy/page.tsx`, `components/PrivacyExperience.tsx`, `components/motion/DataBoundaryMap` | Privacy notice & post-quantum confidentiality boundaries (1-tx X-Wing recipient memos, `nk` self-memos, `nk-pq1` IndexedDB, hybrid PQ TLS 1.3) |
| `/terms/` | `app/terms/page.tsx` | Open-source protocol terms, canonical deployment register & mutable upgrade authority rationale |
| `/llms.txt`, `/llms-full.txt` | `public/llms.txt`, `public/llms-full.txt` | Machine-readable AI agent index (`llmstxt.org`) and complete single-fetch protocol/SDK/Gateway handbook (advertised via `Link:` HTTP header, `<link rel="alternate" type="text/plain">`, `robots.txt`, `sitemap.xml`, and footer) |

## Privacy claims

The homepage, FAQ, and protocol specification distinguish public entry/exit by design from possible correlation across those boundaries. Relayers are permissionless and optional; local key custody does not imply network anonymity. Pool size is not a guaranteed anonymity count, TVL is not a privacy metric, and visible vault assets do not independently prove all private liabilities.

## Architecture & wiring

```text
  Browser (Web UI)
    │  • Client-side BLS12-381 HorizenLabs Poseidon2 + X-Wing KEM + ChaCha20-Poly1305 (`@audren-xyz/sdk@2.0.12`) & WASM Groth16 prover (`@audren-xyz/sdk/prover` + `/wasm/audren_circuits.wasm` + `/wasm/audren_joinsplit.upk` + `/wasm/prover-worker.js`, SHA-256 verified)
    │  • Pure `@solana/kit` Wallet Standard connection (`lib/solana-wallet.ts`: Phantom, Solflare, Backpack)
    │  • Encrypted local IndexedDB vault & mint cache (`lib/vault-storage.ts`, AES-256-GCM) + 25 local `WELL_KNOWN_TOKENS` (`lib/protocol.ts`)
    │
    ├──► audren-web Worker (`worker/index.ts`, same-origin `/api/*`, POST CSRF + JSON enforced)
    │      • Ordinary Solana Mainnet & Devnet RPC reads (`/api/pool`, `/api/rpc/accounts`, `/api/rpc/rent`, `/api/rpc/tx-status`, `/api/wallet/balances`, `/api/rpc/blockhash`, firewalled Direct Self-Pay `/api/rpc/send` with opt-in Layer 1 Ed25519 signed-snapshot screening & v0 ALT resolution)
    │      • Dynamic token symbol/name lookup (`/api/tokens/resolve`) via Jupiter API (`JUPITER_API_KEY`) paired with direct on-chain SPL/Token-2022 mint reads for authoritative `decimals` and `tokenProgram` (no logo proxy)
    │      • Plug-and-play multi-aggregator swap routing (`/api/swap/aggregators`, `/api/swap/quote`, `/api/swap/instructions`) powered by `@audren-xyz/sdk`'s `AudrenSwapRouter` across Jupiter, DFlow, OKX, Titan, Bedrock, and bloXroute with `'auto'` best-price racing, Token-2022 transfer fee headers, ALT resolution & batched `missingAtas` (powers both Direct Self-Pay and Gateway v1 swaps)
    │      • Optional no-wallet Devnet Sandbox (`/api/devnet/pool`, `/api/devnet/deposit`, Devnet-only private `Transact 0x14` `/api/relay/submit`)
    │
    └──► Pluggable Audren Gateway v1 (`audren-gateway/v1`, configurable via `NEXT_PUBLIC_AUDREN_GATEWAY_URL` / `NEXT_PUBLIC_AUDREN_DEVNET_GATEWAY_URL`, defaults `https://gateway.audren.xyz` Mainnet & `https://devnet-gateway.audren.xyz` Devnet, or user-supplied HTTPS/localhost URL + optional `x-api-key` / `Bearer` JWT / `X-Audren-Holdings-Proof`)
           • `/health`, `/v1/info`, `/v1/fee-quote`, `/v1/relay/submit` (no swap proxy required on gateways)
           • Auto-prepends idempotent `OpenPage` if needed & signs/submits single Solana Transaction v1 (`0x81`, `<= 4,096 B`) with 0 user wallet signers
```

## Worker API routes (`worker/index.ts`)

All `POST /api/*` routes enforce `Content-Type: application/json`, same-origin `Origin` / `Sec-Fetch-Site: same-origin` CSRF checks, and a `64 KiB` body limit.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/pool?cluster=mainnet\|devnet` | Live `PoolState` (`rootEpochInterval`, `vkId`, `timelockDelaySlots`), `TreeState` (`AUDQTR01`), and live `GlobalRootHistory` (`rootsPda` dual-ring `latest` & `stable` snapshot summaries) |
| `GET` | `/api/devnet/pool` | Devnet Pool #0 state augmented with `relayerAvailable`, `relayerAddress`, and `faucetLamports` for the no-wallet Devnet Sandbox |
| `POST` | `/api/rpc/accounts` | Ordinary batched `getMultipleAccounts` proxy powering zero-indexer `CompactWalletStore` sync (`BundlePage`, `SiblingPage`, `SubrootPage`, `MemoPage`, `KemEnvelopePage`, `KemKeyRegistry`, `NullifierPage`, `GlobalRootHistory`) |
| `GET` | `/api/rpc/rent?cluster=mainnet\|devnet` | Live Solana `getMinimumBalanceForRentExemption` helper returning current cluster rent floors (`bundlePageLamports`, `siblingPageLamports`, `subrootPageLamports`, `memoPageLamports`, `kemPageLamports`, `nfPageLamports`, `ataLamports`, `nullifierPdaLamports`, `rentVaultReserveLamports`) |
| `GET` | `/api/wallet/balances?cluster=...&owner=...` | Public SOL, Classic SPL, and Token-2022 balances |
| `POST` | `/api/tokens/resolve` | Dynamic token symbol/name lookup paired with authoritative on-chain SPL/Token-2022 `decimals` and `tokenProgram` (`decimalsOnChain: boolean`; `logoUrl` is always `null`) |
| `GET` / `POST` | `/api/rpc/blockhash`, `/api/rpc/send`, `/api/rpc/tx-status` | Fresh blockhash, firewalled Direct Self-Pay legacy/v0/v1 (`0x81`, `<= 4,096 B`) transaction submission + confirmation (enforces tags `0x11..=0x15` and `ArchiveRoot 0x19`, plus opt-in Layer 1 signed-snapshot screening via `SCREENING_ENABLED`), and signature status lookup for ambiguous-broadcast recovery |
| `GET` / `POST` | `/api/swap/aggregators`, `/api/swap/quote`, `/api/swap/instructions` | Plug-and-play multi-aggregator routing (`AudrenSwapRouter`: Jupiter, DFlow, OKX, Titan, Bedrock, bloXroute + `'auto'` best-price racing) + ALT resolution + batched `missingAtas` + Token-2022 output transfer fee headers powering both **Direct Self-Pay** and **Gateway v1** shielded swaps |
| `GET` | `/api/defi/kamino-quote` | Live Mainnet Kamino Lending (`USDC <-> cUSDC`) and Kamino Prime USDC Vault (`USDC <-> kPrimeUSDC`) on-chain exchange rate, APY/TVL, and disinvest-withdraw preview |
| `POST` | `/api/devnet/deposit`, `/api/relay/submit` | Free Devnet Sandbox faucet deposit (`0.0001..0.005 SOL`, `0.25 SOL/day` cap per Cloudflare Worker isolate, including any mandatory `OpenPage`/ATA rent deficit) and Devnet-only private `Transact 0x14` sandbox relay (`DEVNET_DEMO_SECRET_B64`) |

## Self-hosting, local development, secrets & deployment

Requires Node `22+` and `pnpm 10`. `apps/web` installs [`@audren-xyz/sdk`](https://www.npmjs.com/package/@audren-xyz/sdk) directly from npm (no local SDK pre-build required; upgrade via `CI=1 npx --yes pnpm@10 --dir apps/web update @audren-xyz/sdk --latest`).

`wrangler.jsonc` is a clean, self-hostable Cloudflare Worker config with zero private account IDs, custom routes, or RPC URLs:
- **Static assets:** `./out` (`ASSETS`, `run_worker_first: true`)
- **Wrangler secrets (`npx wrangler secret put <NAME>`):**
  - Required: `MAINNET_RPC_URL`
  - Shielded swap aggregators (configure any subset; `'auto'` races all active providers via `AudrenSwapRouter`): `JUPITER_API_KEY` (optional `JUPITER_API_URL`), `DFLOW_API_KEY` (optional `DFLOW_API_URL`), `OKX_API_KEY` + `OKX_SECRET_KEY` + `OKX_PASSPHRASE` (optional `OKX_API_URL`), `TITAN_API_KEY` / `TITAN_API_URL`, `BEDROCK_API_URL` (with optional `BEDROCK_SIGNING_KEY` EdDSA JWT or `BEDROCK_API_KEY`), `BLOXROUTE_API_URL` (template defaults to bloXroute's free keyless public testing endpoint `https://api-dev.blox.ag`; once whitelisted by bloXroute, set `BLOXROUTE_AUTH_HEADER` and migrate to `https://api.blox.ag` or remove `BLOXROUTE_API_URL`), plus optional `ENABLED_AGGREGATORS`, `DEFAULT_AGGREGATOR`, `AUDITED_SWAP_ROUTER_PROGRAMS`
  - Optional: `DEVNET_RPC_URL`, `DEVNET_DEMO_SECRET_B64`, and opt-in Layer 1 broadcast screening (`SCREENING_ENABLED="true"`, `SCREENING_LIST_URL`, `SCREENING_SIGNING_PUBKEY_HEX`, `SCREENING_MAX_AGE_SEC`, `SCREENING_BUCKET` R2 binding)
- **Build-time gateway defaults:** Set `NEXT_PUBLIC_AUDREN_GATEWAY_URL` (Mainnet, default `https://gateway.audren.xyz`) and `NEXT_PUBLIC_AUDREN_DEVNET_GATEWAY_URL` (Devnet, default `https://devnet-gateway.audren.xyz`) before `pnpm build` to point the UI at your own gateways by default.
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

pnpm --dir apps/web run deploy       # pnpm check && wrangler deploy (open-source wrangler.jsonc)
pnpm --dir apps/web deploy:prod      # pnpm check && wrangler deploy --config wrangler.prod.jsonc (gitignored operator config)
```

## Empirical end-to-end testing

```bash
pnpm --dir apps/web e2e:audit                             # Local keys/Bech32m/memo/forest/WASM Groth16 prover, GlobalRootHistory, Transaction v1 (0x81), prover-worker.js pins & in-process Worker CSRF/headers/OpenPage firewall audit
BASE_URL="https://audren.xyz" pnpm --dir apps/web e2e:api # Live Worker API smoke suite (defaults to http://127.0.0.1:8787 when BASE_URL is unset)
BASE_URL="https://audren.xyz" pnpm --dir apps/web e2e:ui  # Live 10-route HTTP 200 & stale-identifier sweep, /wasm/audren_circuits.wasm magic/size & /wasm/prover-worker.js pin check
```

Production deployments are also continuously verified every 6 hours and after every green `main` CI run by `.github/workflows/verify-production.yml`.
