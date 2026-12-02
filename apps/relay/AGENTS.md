# `apps/relay` — Agent & Operations Rules

> **Scope:** `apps/relay` is the bundled multi-cluster Cloudflare Worker relayer in `audren`. Standalone Gateway v1 (`audren-gateway/v1`) development, operator compliance/commercial hooks, signed OFAC screening, and the 24-check conformance suite live in **[`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)**. Keep `apps/relay` passing `idl/verify-idl.py` and CI.

Read the root [`AGENTS.md`](../../AGENTS.md) first. On-chain wire layouts and instruction tags are owned by `crates/audren-core/` and `program/`.

## 1. Prerequisites & Architectural Boundaries

- **Published `@audren-xyz/sdk` dependency:** `apps/relay` consumes the published `@audren-xyz/sdk` package from npm. After publishing a new `@audren-xyz/sdk` version (see [`packages/sdk/AGENTS.md`](../../packages/sdk/AGENTS.md#3-publishing--upgrading-audren-xyzsdk-on-npm)), upgrade via `CI=1 npx --yes pnpm@10 --dir apps/relay update @audren-xyz/sdk --latest`. CI pins Node `22+` and **`pnpm 10`**.
- **Bundled multi-cluster service:** `apps/relay` runs as an independent Cloudflare Worker (`v1.5.1`) decoupled from `apps/web` (for the canonical standalone single-cluster Gateway v1 reference, see `audren-xyz/gateway`). Any web client, mobile wallet, or backend SDK can target a hosted instance or self-host via `wrangler.jsonc` implementing `/health`, `/`, `/v1/info`, `/v1/aggregators`, `/v1/stats`, `/v1/fee-quote`, `/v1/swap/quote`, `/v1/swap/instructions`, `/v1/relay/submit`, and `/v1/admin/refill`.
- **Zero-trust Audren instruction firewall (`src/policy/firewall.ts`):**
  - Permit **only** Audren `Tag 5` (`Transact`, `380 B` fixed header — private transfer or public SPL/Token-2022/WSOL-unwrap withdraw, plus 1..=4 batched parallel `2 -> 1` private `Transact` merges capped at `<= 2` outputs/ix) and `Tag 6` (`ExecViaEscrow`, `560 B` base header + optional `ext_flags` / `router_account_count` — protocol-neutral SPL/Token-2022/Native-SOL atomic DeFi CPI with optional `EXEC_FLAG_FEE_ON_OUTPUT`, `EXEC_FLAG_REFUND_LEFTOVER`, `EXEC_FLAG_ZERO_OUTPUT`, `EXEC_FLAG_NATIVE_SOL_IN`, `EXEC_EXT_FLAG_NATIVE_SOL_OUT`, and `EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS`) targeting `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` on Pool #0 (`audren_pool`, up to `96` instruction accounts matching Pinocchio while Solana v1 enforces `<= 64` unique accounts), enforcing `vk_id === 0`, valid dual-ring root bounds (`rootRingKind = 0` `< 128`, `rootRingKind = 1` `< 89`), canonical `GlobalRootHistory` (`audren_roots`, `249YJTuRtiKAnh346Tc18kF9bHrktdrTzyJMtvUKUgC7`) at `accounts[2]` with `isWritable: false` on full exits (`outputMask === 0`) and zero-output no-note `ExecViaEscrow`, and `isWritable: true` on note-appending transactions, blocking forbidden `targetProgramId` (Audren, System, Token, Token-2022, ATA, ElGamal Registry) and forbidden Audren custody PDAs in `router_accounts` / `preInstructions`, restricting sponsored `setupAtas` to vault/escrow ATAs only, and applying `SELF_PAY_FEE_MINTS` + `parseMintSafetyInfo` + strictly allowlisted zero-signer `preInstructions` immediately preceding single `Tag 6`.
  - Block `rootsPda` (`audren_roots`) from appearing outside `accounts[2]` in `Transact` or `ExecViaEscrow`, or in `preInstructions` or `setupAtas`.
  - Explicitly reject `Tag 3` (`Deposit`) and `Tag 4` (`InitRootHistory`).
  - Require `accounts[0]` to match a configured relayer fee-payer keypair (`isSigner: true, isWritable: true`) and **zero** other signers across all accounts. Rotates advertised fee-payer pubkeys uniformly across configured `*_RELAYER_SECRETS_JSON` pools (which take precedence over `*_RELAYER_SECRET_B64`; accepts optional `relayerPubkey` pin on quote/instruction routes and any pool member as fee recipient) to distribute SOL float and eliminate fee-payer write-lock contention on read-only full exits (`outputMask === 0`).

## 2. Zero-Crank Auto-`OpenPage`, TOCTOU Defenses & Calibrated CU Limits (`src/index.ts`, `src/solana/audren.ts`)

- **`planRolloverOpenPages`:** Splits mandatory exact rollover `OpenPage` (`Tag 2`, `40_000` CU + `(240 - bump) * 1_500` when `bump < 240`, skipping all 5 note/memo page slots `outSub`/`outRoot`/`outMemo`/`nextSub`/`nextMemo` on `outputCount === 0` full exits) from optional proactive `>= 90%` lookahead (`subRem <= 26`, `memoRem <= 10`, `nfRem <= 60`, `subrootSlot >= 280`). Exact rollover lanes acquire mandatory `openPageLock` (returning `503 LANE_ROLLOVER_BUSY` only on exact rollover contention); proactive-only lanes acquire locks opportunistically (dropping busy lanes cleanly). Proactive lookahead runs strictly when live rent is known (`rentSchedule !== null`), `LaneRentVault` covers 100% of full `pageRent` (`0n` deficit without subtracting un-pinned pre-funded lamports), and account (`<= 64`), wire-size (`<= 4,096 B`, `65 B`/page), and bump-aware CU (`<= 1,400,000`) caps permit. Any wire overflow, post-pin proactive deficit, `sim.err`, or proactive-only `SLOT_SKEW` drops optional proactive pages, releases proactive-only locks, and recompiles with exact pages only (preserving `preCtxCommitment` and failing closed with `503 SLOT_SKEW` whenever `preCtx.slot === null || sim.slot === null`).
- **Slot-pinned `OpenPage` & `setupAtas` TOCTOU protections:**
  - Exact `OpenPage` `max_payer_deficit` is tightened from `300M` down to exact slot-pinned `perExactDeficits[idx]` and re-signed before broadcast.
  - `setupAtas` already initialized on-chain are stripped pre-compile and across up to 3 post-pin convergence passes (returning `503 SLOT_SKEW` if still mutating after 3 passes); user-owned `isWithdrawRecipientAta` never credits pre-funded lamports in `setupAtaDeficitFloor`, and sponsored (`!isSelfPaying`) non-`vault_or_escrow` `setupAtas` (`withdraw_recipient`, `intermediate_escrow`, and `relayer_fee`) are unconditionally blocked (`402 FEE_REQUIRED`) across all mints to prevent `CloseAccount` SOL extraction and uncompensated ATA rent griefing.
- **Revert-burn accounting & priority-fee clamps:** Confirmed on-chain reverts (`TransactionFailedOnChainError`) charge `5_000 + priorityFeeLamports` against `daily_budgets` (`failed = 1`) and `daily_revert_burns`, count toward per-IP `SPONSOR_COOLDOWN`, hourly/daily limits on both sponsored and `selfPaying` requests, gate `selfPaying` requests with `DAILY_SPONSOR_BUDGET_REACHED` whenever `revertBurnsDay > 0 || hasUntrustedCpiTarget`, clamp priority fee to `5_000` lamports for untrusted CPI targets (unaudited `ExecViaEscrow` routers, non-allowlisted Token-2022 `ExecViaEscrow` legs, `Transact` `TransferHook` withdrawals) **or** any IP with `beginDecision.hasRecentRevert` (`>= 1` revert today), enforce the global daily revert-burn circuit breaker (`MAX_DAILY_REVERT_BURN_SOL_MAINNET` / `MAX_DAILY_REVERT_BURN_SOL_DEVNET` -> `429 REVERT_BURN_CIRCUIT_BREAKER` across all traffic), and immediately release `open_page_locks` (`graceTtlMs = 0`).
- **Calibrated CU limits (capped at `1_400_000`):**
  - `computeAudrenInstructionCuLimit` checks `isHookOrToken2022` **before** `outputMask === 0` (`295_000` CU for Token-2022/Hook withdraw including full exits; otherwise `165_000` Full Exit, `255_000` Withdraw `outputMask !== 0`, `235_000` Private `Transact`, `N * 235_000` multi-ix batch).
  - `ExecViaEscrow`: `285_000` base (`+ 25_000` if either leg is Token-2022/hook, `+ 15_000` per `nativeSolIn`/`nativeSolOut` leg, and `+ 25_000` for `refundLeftover`, additive) + router headroom (`350_000` single-hop direct / `550_000` multi-hop, OKX, or unknown CU).
  - Add-ons: `+ 40_000` per `preInstruction`, `+ 40_000` per prepended `OpenPage` (+ bump-aware `(240 - bump) * 1_500` when `bump < 240`), `+ 30_000` per Classic SPL `setupAta`, `+ 45_000` per Token-2022 `setupAta`.

## 3. On-Chain Fee Rails, Aggregators & Cron Reconciliation

- **Three on-chain fee rails (`src/policy/pricing.ts`):** Default `omitNf1 = false` (2 nullifiers) across ALL ops (`transfer`, `withdraw`, `exec_escrow`) and uniformly random default `shardId` (`0..15`). `/v1/swap/quote` defaults `onlyDirectRoutes = true` (pass `false` for multi-hop) and `includeFee = false` (protocol-enforced `EXEC_FLAG_FEE_ON_OUTPUT`).
  - Shielded `cm2` (`ASSET_MODE_PRIVATE`, 1 or 1..=4 merge batch): shielded `cm2` fee note(s) verified via read-only `*_RELAYER_FVK_JSON` after `guard.begin()`; multi-ix batches unconditionally require `isSelfPaying === true`.
  - Public withdraw (`ASSET_MODE_PUBLIC` Withdraw): `WITHDRAW_FLAG_UNWRAP_WSOL` SOL to relayer pubkey or SPL/T22 to canonical relayer ATA.
  - Escrow DeFi (`ExecViaEscrow`): SPL/T22 input-leg or `EXEC_FLAG_FEE_ON_OUTPUT` output-leg verified via slot-pinned `simulateV1Transaction` (`minExpectedCostLamports` floor, `SELF_PAY_MARGIN_BPS`, `2x` T22 transfer-fee haircut on pre-receipt shielded `cm2` / `1x` on post-receipt withdraw/escrow ATA deltas).
- **Exact aggregator credentials & hidden Jupiter Price API v3 dependency (`src/aggregators/`, `src/policy/pricing.ts`):**
  - `jupiter` / `dflow`: active when either `*_API_KEY` or `*_API_URL` is set.
  - `bedrock` / `titan`: **`*_API_URL` is REQUIRED** (`BEDROCK_SIGNING_KEY` / `ORDER_OS_SIGNING_KEY` for Order OS EdDSA JWT auth or `*_API_KEY` optional; Bedrock router `BrqCvvZwUaJY2fxkByyahaDuvdbmTXiAghQnfQsHvJoc` is included in `DEFAULT_AUDITED_SWAP_ROUTER_PROGRAMS`).
  - `okx`: **ALL THREE** of `OKX_API_KEY`, `OKX_SECRET_KEY`, and `OKX_PASSPHRASE` are required (`OKX_API_URL` optional).
  - `bloxroute`: active when `BLOXROUTE_API_URL` (e.g. keyless `https://api-dev.blox.ag`) or `BLOXROUTE_AUTH_HEADER` / `BLOXROUTE_API_KEY` (defaults to `https://api.blox.ag`, raw `Authorization` header with NO `Bearer` prefix) is set; router `BLXJD1miMgFTjCNR9B9KRPnhXMQZQaANvC7EGRVeTphD` is in `DEFAULT_AUDITED_SWAP_ROUTER_PROGRAMS`.
  - **Jupiter Price v3 dependency:** `fetchMintPricesUsd()` queries ONLY `${JUPITER_API_URL || 'https://api.jup.ag'}/price/v3` whenever `JUPITER_API_KEY` or `JUPITER_API_URL` is set. Without either, non-WSOL mints cannot be USD-priced (quotes fall back to `sponsored` and auto-refill skips non-WSOL tokens; WSOL still self-prices 1:1 with SOL).
  - `findExcludedCpiVenue` enforces all 8 `JUPITER_CPI_EXCLUDED_DEXES` across **all 6 aggregators** (plus bloXroute's `BLOXROUTE_CPI_EXCLUDED_DEXES` in `@audren-xyz/sdk`; keep `src/aggregators/jupiter.ts` synced with `crates/client/src/router.rs`, `packages/sdk/src/swap.ts`, and `apps/web/worker/index.ts`).
- **Scheduled cron (`*/2 * * * *`) & `POST /v1/admin/refill` (`src/index.ts`, `src/cron/refill.ts`):**
  - Both run `Promise.all([reconcilePendingBroadcasts(env), runLockedAutoRefill(env, cfg)])` — zero protocol cranks!
  - `reconcilePendingBroadcasts` resolves ambiguous/confirmation-timed-out signatures stored in DO table `pending_broadcasts` (`getSignatureStatuses` + `getBlockHeight` -> `confirmed` / `failed` / `expired`).
  - `runLockedAutoRefill` acquires DO `refill_locks` (`global-refill`, 120s TTL) and runs Mainnet-only `runAutoRefill` across all configured payers (95% oracle floor on 1x net T22 amount + slot-pinned simulation). Both `GET /v1/stats` and `POST /v1/admin/refill` return `404 NOT_FOUND` when `RELAY_ADMIN_TOKEN` is unset and `401 AUTH_REQUIRED` (`WWW-Authenticate: Bearer`) when unauthorized (accepting `Authorization: Bearer <token>` or legacy `x-admin-token`).

## 4. `RelayGuard` Durable Object (`src/policy/guard-do.ts`) & Isolate Caches

- **8 SQLite tables:** `ip_events`, `daily_budgets`, `daily_revert_burns`, `inflight_nullifiers (nullifier, expires_at, owner_token)` (zero `ip_hash` linkage), `pending_reservations` (tracks `burn_risk_lamports`), `open_page_locks` (`60s` TTL, strictly renewed via `renewOpenPageLock` before broadcast), `pending_broadcasts`, and `refill_locks`.
- **Ephemeral IP hashing & telemetry:** Cloudflare `observability` is disabled (`{ "enabled": false }`). Client IPs are extracted strictly from `cf-connecting-ip` (ignoring spoofable `x-forwarded-for`), normalized (`::ffff:a.b.c.d` -> IPv4, IPv6 -> `/64`), and hashed inside DO RAM using a random 32-byte daily salt (never persisted to SQLite; rotated/purged via UTC day rollover & UTC midnight DO `alarm()`, label `audren/relay/ip-salt`). `GET /v1/info` redacts `balanceSol: null` publicly (exposing only `lowBalance`).
- **Policy defaults vs `wrangler.jsonc`:** Code fallbacks in `src/env.ts` are `12/hr`, `25/day` (Mainnet) and hardcoded `40/hr`, `150/day`, `2s` cooldown (Devnet), whereas `wrangler.jsonc` sets Mainnet to `4/hr` and `8/day`. `MAX_DAILY_REVERT_BURN_SOL_*` defaults to `max(maxDailySponsored, 0.05)` Mainnet / `max(maxDailySponsored, 0.25)` Devnet. Optional `ALLOWED_PRE_IX_RULES_JSON` enforces per-program discriminator prefix + `maxDataLen` on `preInstructions`.
- **In-memory isolate caches (for debugging stale values):** `BALANCE_CACHE` 15s, `STATS_CACHE` 15s, `RENT_CACHE` 5m, `MINT_META_CACHE` 60s (max 512), `EPOCH_CACHE` 60s, `PRICE_CACHE` 60s (max 512).

## 5. HTTP Error-Code Triage Matrix (`/v1/relay/submit` & Read Routes)

| HTTP | `code` | Root Cause / Investigation |
|---|---|---|
| `202` | `sent_unconfirmed` (`status` field; `BROADCAST_AMBIGUOUS` on ambiguous `sendTransaction`) | `waitForConfirmation` timed out or `sendTransaction` returned an ambiguous error after broadcast — returns `{ ok: true, status: 'sent_unconfirmed', signature, ... }`, persists a row in `pending_broadcasts` for cron reconciliation, extends the reservation `180s`, and holds a `10s` `open_page_locks` grace lease. |
| `400` | `FIREWALL_REJECTED`, `INVALID_PAGE_PDA`, `DUPLICATE_NULLIFIER`, `TX_TOO_LARGE`, `SIMULATION_FAILED`, `COST_CEILING_EXCEEDED` | Invalid Audren wire/accounts/signer/rootsPda, relayer/fee-ATA in router or trailing hook accounts, unwrapWsol recipient == relayer, spoofed or premature rollover page, intra-batch duplicate nullifier, `> 4,096 B` or `> 64` accounts, simulation error (inspect `logs` tail 8 + `unitsConsumed`), or outflow `> 50M` lamports (`> 300M` self-pay OpenPage deficit). |
| `401` / `404` | `AUTH_REQUIRED` / `NOT_FOUND` | Admin routes (`GET /v1/stats`, `POST /v1/admin/refill`) return `404` when `RELAY_ADMIN_TOKEN` is unset and `401` (`WWW-Authenticate: Bearer`) on missing/invalid credentials. |
| `402` | `FEE_REQUIRED` | (1) Sponsored (`!isSelfPaying`) request attempting to create `withdraw_recipient`, `intermediate_escrow`, or `relayer_fee` `setupAtas`, (2) multi-ix batch failing pre-sim verified `cm2` fee check or `!isSelfPaying`, or (3) `ExecViaEscrow` with `!isSelfPaying && !ALLOW_MICRO_SWAP_SUBSIDY`. |
| `409` | `DUPLICATE_NULLIFIER` | Nullifier currently locked in `inflight_nullifiers` (`45s` TTL + `10s` post-commit grace). |
| `413` | `PAYLOAD_TOO_LARGE` | Request body `> 32 KiB` on `/v1/relay/submit` (`> 64 KiB` on `/v1/swap/*`). |
| `422` | `TRANSACTION_REVERTED` | Confirmed on-chain revert (`TransactionFailedOnChainError`, includes `signature`), charging burned fee against `daily_budgets` & `daily_revert_burns` and releasing `open_page_locks`. |
| `429` | `RATE_LIMITED`, `TOO_MANY_FAILURES`, `SPONSOR_COOLDOWN`, `IP_HOURLY_SPONSOR_LIMIT`, `IP_DAILY_SPONSOR_LIMIT`, `SELF_PAY_BURST_LIMIT`, `DAILY_SPONSOR_BUDGET_REACHED`, `REVERT_BURN_CIRCUIT_BREAKER` | Per-isolate read bucket exceeded (`/v1/info` & `/v1/stats` 60/m, `/v1/fee-quote` 120/m, `/v1/swap/*` 60/m), `>= 30` failures/hr, per-IP sponsor/burst limit, daily sponsor cap, or global `daily_revert_burns` circuit breaker tripped. |
| `502` | `SIMULATION_INCOMPLETE`, or plain `{ error }` | RPC simulation incomplete or unexpected RPC/submission error. |
| `503` | `GUARD_UNAVAILABLE`, `LANE_ROLLOVER_BUSY`, `SLOT_SKEW` | DO unavailable (`Retry-After: 5`), mandatory exact rollover lane locked (dynamic `Retry-After` from lease TTL), or `preCtx.slot`/`sim.slot` null/skewed across 3 attempts or `setupAtas` mutating across 3 convergence passes (`Retry-After: 1`). |

## 6. Credentials, Verification & Deployment

- Read RPC URLs, relayer fee-payer secrets, read-only FVKs, aggregator keys, and `RELAY_ADMIN_TOKEN` exclusively from Wrangler secrets or gitignored `.dev.vars`. Keep `wrangler.jsonc` 100% self-hostable (`wrangler.prod.jsonc` is gitignored).

Run from `audren/` repo root:

```bash
# Install (pulls published @audren-xyz/sdk from npm — no local SDK pre-build required), typecheck, 84-test suite & Wrangler dry-run:
pnpm --dir apps/relay install --frozen-lockfile
pnpm --dir apps/relay typecheck && pnpm --dir apps/relay test
pnpm --dir apps/relay exec wrangler deploy --dry-run --outdir /tmp/wrangler-relay-dry && rm -rf /tmp/wrangler-relay-dry

# Production deploy (gitignored wrangler.prod.jsonc) & live smoke checks:
pnpm --dir apps/relay deploy:prod
RELAY_BASE="https://relay.audren.xyz" pnpm --dir apps/relay e2e
```

Automated CD (`.github/workflows/deploy.yml`) and 6-hourly live verification (`.github/workflows/verify-production.yml`) also validate `relay.audren.xyz/health` and `/v1/info` after every green `main` CI run.
