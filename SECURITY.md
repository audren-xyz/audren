# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in the Audren v2 on-chain program, BLS12-381 Groth16 circuit, X-Wing hybrid KEM memo implementation, SDKs, Audren Gateway (`audren-xyz/gateway`), bundled relayer, or web application, please report it privately to:

- **Email:** `security@audren.xyz`
- **RFC 9116 `security.txt`:** [`https://audren.xyz/.well-known/security.txt`](https://audren.xyz/.well-known/security.txt) (`apps/web/public/.well-known/security.txt`, verified in CI & 6-hourly production checks)
- **Preferred language:** English (`en`)

Please include:
- Affected component and commit hash, tag, or deployed address (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`)
- Clear reproduction steps, proof-of-concept transaction or test case, and impact assessment
- Any suggested remediation if known

Do not open public GitHub issues or disclose active vulnerabilities publicly before coordinated remediation.

## Scope

In-scope components (`v2.0.0`, `PROTOCOL_VERSION = 2`, Artifact-Level Zero-BN254 enforced in CI):
- `program/` — Audren v2 on-chain Solana sBPFv3 program (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`, `SIMD-0388` BLS12-381 verifier + radix-2^29 `Poseidon2(t=3)`)
- `crates/audren-core/` — shared wire layouts, 18 `audren_pq1_*` PDAs, 14 `AUDQ*` accounts, 10 tags `0x10..=0x19`, tight CU limits, and 42 error codes (`6000..=6041`)
- `crates/audren-cpi/` — `#![no_std]` zero-allocation instruction wire encoders and Pinocchio CPI wrappers for external Solana programs
- `crates/audren-circuits/` — BLS12-381 Groth16 `JoinSplitRedundantForestCircuit` (`27,166` R1CS, `2^15` FFT) and `audren_circuits.wasm` prover (`880 KiB`)
- `crates/client/` — Rust SDK (BLS12-381 prover, X-Wing KEM, `CompactWalletStore`, RPC scanner, Mode 1/2/3 disclosures, `audren-bearer/v2`, `ExecViaEscrow`, deterministic `DefiSessionKeypair`)
- `crates/audren-ffi/` — zero-panic UniFFI native mobile bridge backing Swift & Kotlin (`124` synced zero-panic exports, `21` `<REDACTED>` sensitive structs)
- `packages/sdk/` — `@audren-xyz/sdk@2.0.0`, `@audren-xyz/sdk/prover`, `@audren-xyz/sdk/idl`, `@audren-xyz/sdk/worker`
- `packages/swift/` — `AudrenSDK` Swift (iOS 15+ / macOS 13+) SDK
- `packages/kotlin/` — `xyz.audren.sdk` Kotlin (Android API 24+ / JVM 21+) SDK
- [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) — standalone open-source Audren Gateway v1 (`audren-gateway/v1`, `@audren-xyz/gateway-core@2.0.0` on npm) running `gateway.audren.xyz` & `devnet-gateway.audren.xyz`
- `apps/relay/` — un-deployed open-source multi-cluster Cloudflare Worker template
- `apps/web/` — client-side browser WASM prover, wallet vault (`nk-pq1` AES-256-GCM IndexedDB cache, Transaction v1 `0x81` direct self-pay, X-Wing registration/sending), `/gateways/` policy builder, and Worker RPC/swap proxy

## Cryptographic Posture, Ceremony Provenance & Boundaries

- **Radical Cryptographic Honesty:** Zero BN254 in Audren v2, hash-based note ownership, hybrid PQ confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. `BLS12-381` is treated explicitly as an interim classical curve protected by per-mint `VaultGuard` rolling outflow caps, selective on-chain timelock, escalation-only `PoolGuardian`, tested in-place `RotateVk`, permissionless provably unsatisfiable `TripSoundnessCanary` (`0x18`), and pause-exempt `ArchiveRoot` (`0x19`) `128 B` `SHA-256` checkpoints.
- **Ceremony provenance & pre-audit status:** `vk_id = 0` is anchored to official **Zcash Powers of Tau** (`phase1radix2m15`, 87 public contributors + #88 Bitcoin beacon, SHA-256 `90a4fdbad4714f3126cd3665f6e229d935813c6d60f990c8e9b879ed16ddf933`) plus Audren's verifiable BGM17 Phase-2 ceremony (`ceremony/transcript.json`, drand Quicknet `#34658371` + Solana Mainnet slot `479205145` beacon). Because the initial `vk_id = 0` Phase-2 contributions ran inside the Audren release environment, Phase-2 soundness relies on Audren having destroyed those contribution secrets until an independent multi-party community Phase-2 ceremony is adopted in place via timelocked `UpdatePool(RotateVk)` (`ceremony/README.md`). The protocol is pre-audit and upgrade authority remains mutable (with selective on-chain timelock and multisig-ready upgrade tooling; planned hardware multisig + Q1 2027 Solana Native Recovery Keys).
- **On-chain & web security metadata:** Canonical security metadata is published on-chain via Solana Program Metadata (`ProgM6JCCvbYkfKqJYHePx4xxSUSqJp7rh8Lyv7nk7S`, seed `"security"`, PDA `GU7K3e7p8zUHoKQuQ1fidi9atxQc3UN1e3Q1Xomzs2Lj`) from [`idl/security.json`](idl/security.json), embedded directly in the sBPFv3 program binary as a `.security.txt` section, and published at `https://audren.xyz/.well-known/security.txt`.
- **Reproducible verified builds:** Mainnet releases are built deterministically in the Solana Foundation `solana-verifiable-build` Docker container (`Agave 4.3.0`, `platform-tools v1.57`, `sBPFv3`) and attested via the Otter Verify PDA (`FUQpuou8R4iDA5iMVTZiCB6X8uMdWdhSXxgo85Viv4Qt`) and [`verify.osec.io`](https://verify.osec.io/status/AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3).
- **Intentional public boundaries (not vulnerabilities):** Public deposits (`0x12`), public withdrawals (`0x14` `ASSET_MODE_PUBLIC`), external DeFi CPI (`0x15`), deterministic `DefiSessionKeypair` positions, transaction fee payers, 1-vs-2-capsule X-Wing transfer shapes (unless constant-shape padding is enabled), compact `aud1...` `KemKeyRegistry` RPC lookups (use `audpq1...` for zero-RPC lookup), off-chain `#audb1...` bearer link secrecy and sender claim visibility, Mode 3 disclosed `mint` + backing nullifiers, and RPC/gateway network metadata are documented boundaries. See [`ARCHITECTURE.md`](ARCHITECTURE.md#5-privacy-boundaries-and-effective-anonymity) and [`docs/CRYPTOGRAPHIC_RESPONSE.md`](docs/CRYPTOGRAPHIC_RESPONSE.md).
