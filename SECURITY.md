# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in the Audren on-chain program, BN254 Groth16 circuit, SDKs, Audren Gateway (`audren-xyz/gateway`), bundled relayer, or web application, please report it privately to:

- **Email:** `security@audren.xyz`
- **RFC 9116 `security.txt`:** [`https://audren.xyz/.well-known/security.txt`](https://audren.xyz/.well-known/security.txt) (`apps/web/public/.well-known/security.txt`, verified in CI & 6-hourly production checks)
- **Preferred language:** English (`en`)

Please include:
- Affected component and commit hash, tag, or deployed address (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`)
- Clear reproduction steps, proof-of-concept transaction or test case, and impact assessment
- Any suggested remediation if known

Do not open public GitHub issues or disclose active vulnerabilities publicly before coordinated remediation.

## Scope

In-scope components:
- `program/` — Audren on-chain Solana sBPFv3 program (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`)
- `crates/audren-core/` — shared wire layouts, 12 PDA derivations, 9 tags, tight CU limits, and 33 error codes
- `crates/audren-circuits/` — BN254 Groth16 `JoinSplit4AryCircuit` (`17,861` R1CS) and `audren_circuits.wasm` prover
- `crates/client/` — Rust SDK (prover, `CompactWalletStore`, RPC scanner, selective disclosure, `ExecViaEscrow` builder, deterministic `DefiSessionKeypair`)
- `crates/audren-ffi/` — zero-panic UniFFI native mobile bridge backing Swift & Kotlin (`64` synced zero-panic exports: `50` fallible `Result` + `14` infallible)
- `packages/sdk/` — `@audren-xyz/sdk` + `@audren-xyz/sdk/prover` TypeScript SDK, WASM prover, and published IDLs
- `packages/swift/` — `AudrenSDK` Swift (iOS 15+ / macOS 13+) SDK
- `packages/kotlin/` — `xyz.audren.sdk` Kotlin (Android API 24+ / JVM 21+) SDK
- [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) — standalone open-source Audren Gateway v1 (`audren-gateway/v1`) specification, Cloudflare Workers reference firewall, opt-in GeoIP/JWT/API-key/OFAC screening hooks, and 24-check conformance CLI
- `apps/relay/` — bundled multi-cluster zero-crank Cloudflare Worker relayer firewall, FVK fee verification, inline auto-`OpenPage`, broadcast reconciliation, and treasury refill
- `apps/web/` — client-side browser WASM prover, wallet integration (`nk-v2` AES-256-GCM IndexedDB cache), `/gateways/` policy builder, and Worker RPC/swap proxy

## Deployment Status & Boundaries

- **Groth16 ceremony provenance & pre-audit status:** `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` verifies proofs under the BGM17 Groth16 ceremony keys anchored to the official Hermez Perpetual Powers of Tau (`powersOfTau28_hez_final_15.ptau`, 54 public contributions plus a beacon) + two Audren-generated Phase-2 contributions + live drand Quicknet (`#34194203`) & Solana Mainnet finalized slot `472705896` blockhash beacon ([`ceremony/transcript.json`](ceremony/transcript.json)). Until an independent contributor joins, Phase-2 soundness relies on Audren having destroyed its contribution secrets. Additional community Phase-2 contributions remain open (adopted only through a program upgrade). The program is pre-audit and upgradeable by a single operator key (`3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV`, not a multisig); any decision to transfer or revoke the upgrade authority will be announced separately.
- **On-chain & web security metadata:** Canonical security metadata is published on-chain via Solana Program Metadata (`ProgM6JCCvbYkfKqJYHePx4xxSUSqJp7rh8Lyv7nk7S`, seed `"security"`, PDA `GU7K3e7p8zUHoKQuQ1fidi9atxQc3UN1e3Q1Xomzs2Lj`) from [`idl/security.json`](idl/security.json), embedded directly in the sBPFv3 program binary as a `.security.txt` section, and published on the web at `https://audren.xyz/.well-known/security.txt`.
- **Reproducible verified builds:** Mainnet releases are built deterministically in the Solana Foundation `solana-verifiable-build` Docker container (`Agave 4.3.0`, `platform-tools v1.57`, `sBPFv3`) and attested on-chain via the Otter Verify PDA (`FUQpuou8R4iDA5iMVTZiCB6X8uMdWdhSXxgo85Viv4Qt`, program `verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC`) and [`verify.osec.io`](https://verify.osec.io/status/AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3).
- **Protocol & infrastructure security invariants:**
  - **On-chain sBPFv3 (`program/`):** Pure-integer (`u128`) exact IEEE-754 binary64 emulation of Agave's `SysvarRent::minimum_balance` with zero floating-point ops; `>= 1` lamport zero-rent floor preventing PDA/nullifier reaping on zero-rent clusters; inline dual-ring `GlobalRootHistory` (`AUD1RT01`, `10,216 B`, PDA `249YJTuRtiKAnh346Tc18kF9bHrktdrTzyJMtvUKUgC7`) with immutable `root_epoch_interval` after initialization, authority-gated one-shot `InitRootHistory` (`Tag 4`), strict ring bounds and `super_root` binding (`InvalidRootRing = 6007`, `RootIndexOutOfBounds = 6008`, `RootHistoryMismatch = 6009`), and read-only `GlobalRootHistory` on `output_mask == 0` full exits; post-transfer vault validation and exact outflow delta checks on `!unwrap_wsol` `Transact` and `ExecViaEscrow` input legs; recipient/fee-account anti-aliasing and `TOKEN_2022_ID`-gated TLV validation.
  - **Cryptography & 4-language SDKs:** BIP-350 Bech32m `aud1...` encoding and decoding reject non-canonical BN254 `spend_pk`, whitespace, mixed case, and all-zero / order-8 low-order X25519 `view_pk` points (RFC 7748 probe scalar `[0x09; 32]`); default `'strict'` scanner uses Rendezvous (HRW) wallet-keyed decoys and uniform batched witness reconstruction; zero-panic UniFFI API across all `64` exports (`50` fallible `Result` + `14` infallible) with `<redacted>` in Rust `Debug` and `<REDACTED>` in Swift/Kotlin, plus `extra_writable_pubkeys` writability promotion in `ExecViaEscrow` builders.
  - **Audren Gateway (`audren-xyz/gateway`) & bundled relayer (`apps/relay/`):** Both enforce zero background protocol cranks (inline idempotent `OpenPage` pre-instructions under Durable Object `open_page_locks`), strict `rootsPda` validation at account `[2]` (read-only required on `output_mask == 0` full exits and 0-note `EXEC_FLAG_ZERO_OUTPUT` `ExecViaEscrow`; blocked in `router_accounts` / `preInstructions` / `setupAtas`), calibrated tight CU budgets, `SELF_PAY_FEE_MINTS` allowlist with on-chain mint safety inspection (rejecting Token-2022 `Pausable`, `DefaultAccountState=Frozen`, `ScaledUiAmount`, `PermanentDelegate`, `NonTransferable`, active/mutable `TransferHook`, `InterestBearingConfig`, mutable `TransferFeeConfig` or `> 500 bps`, and untrusted `FreezeAuthority`), audited swap router allowlist (`AUDITED_SWAP_ROUTER_PROGRAMS`) governing untrusted `/v1/relay/submit` `ExecViaEscrow` CPI classification (`ExecViaEscrow` self-pay always requires an on-chain `relayer_fee > 0`), global daily revert-burn circuit breaker (`REVERT_BURN_CIRCUIT_BREAKER`), slot-pinned simulation (`preSlot`/`simSlot`) with deterministic minimum-outflow floor, and ephemeral in-memory UTC-day domain-separated IP-hash salt. Standalone `audren-xyz/gateway` additionally provides cold `FEE_OWNER_PUBKEY` enforcement and opt-in GeoIP, fail-closed `JWT_ALLOWED_ALGS` auth, and Ed25519-verified OFAC screening snapshots (the bundled `apps/relay/` worker does not include `FEE_OWNER_PUBKEY`, GeoIP, inbound auth, or OFAC screening).
- **Intentional public boundaries (not vulnerabilities):** Unified public deposits (`Tag 3 Deposit`), public withdrawals (`Tag 5 Transact` with `ASSET_MODE_PUBLIC`, including `WITHDRAW_FLAG_UNWRAP_WSOL`), external DeFi CPI execution (`Tag 6 ExecViaEscrow`), authority-gated pause toggles (`Tag 7 SetPaused`, while full exits remain pause-immune), stateful DeFi positions opened by deterministic `DefiSessionKeypair` wallets, transaction fee payers, optional 1-input vs 2-input arity selection, and relayer/RPC network metadata are documented public boundaries. See [`ARCHITECTURE.md`](ARCHITECTURE.md#5-privacy-boundaries-and-effective-anonymity) for the complete threat model and [`docs/CRYPTOGRAPHIC_RESPONSE.md`](docs/CRYPTOGRAPHIC_RESPONSE.md) for the standby cryptographic incident response runbook.
