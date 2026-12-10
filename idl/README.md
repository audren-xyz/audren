# Audren Program IDLs, Metadata & Zero-Drift Verifier

Complete, machine-verified Interface Definition Languages (IDLs), canonical on-chain security metadata, and the repo-wide zero-drift CI verifier for Audren (`v2.0.0`, `PROTOCOL_VERSION = 2`).

## Published & Generated Files

| File | Standard / Role | Program / Scope | Address |
| :--- | :--- | :--- | :--- |
| [`audren.codama.json`](./audren.codama.json) | **Codama v1.8.0** (canonical Solana standard) | `audren` (`program/`) | `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` |
| [`audren.anchor.json`](./audren.anchor.json) | **Anchor v0.31+ compatible** (`spec: 0.1.0`; stock `BorshInstructionCoder` requires `@coral-xyz/anchor >= 0.31` for 1-byte Pinocchio discriminators) | `audren` (`program/`) | `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` |
| [`security.json`](./security.json) | **Solana Program Metadata (`security`)** | `audren` (`program/`) | `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` |
| [`audren-mock-router.codama.json`](./audren-mock-router.codama.json) | **Codama v1.8.0** | `audren-mock-router` (`tests/mock-router/`) | Test-only (ephemeral LiteSVM ID) |

Running `python3 idl/generate-idl.py` deterministically updates all of the following from `crates/audren-core/src/{lib.rs,instruction.rs,layout.rs}`, `program/Cargo.toml`, and `tests/mock-router/Cargo.toml`:
- `idl/audren.codama.json`, `idl/audren.anchor.json`, `idl/audren-mock-router.codama.json`
- `packages/sdk/idl/audren.codama.json`, `packages/sdk/idl/audren.anchor.json`
- `packages/sdk/src/idl.ts` (`AUDREN_CODAMA_IDL`, `AUDREN_ANCHOR_IDL` — never edit by hand)
- `idl/security.json` (`version` and `source_release` synced to `program/Cargo.toml`)

```ts
import { AUDREN_CODAMA_IDL, AUDREN_ANCHOR_IDL } from "@audren-xyz/sdk/idl";
```

> **Direct IDL vs. Prover/Raw Framing Scope:** Fixed-header instructions — `InitPool` (`0x10`), `OpenPage` (`0x11`), non-KEM `Deposit` (`0x12` without `DEPOSIT_FLAG_KEM_CAPSULE`), `RegisterKemKey` (`0x13`), `SetPaused` (`0x16`), `TripSoundnessCanary` (`0x18`), and `ArchiveRoot` (`0x19`) — match the Anchor and Codama fixed args byte-for-byte. Instructions carrying unprefixed variable-length trailing payloads — KEM `Deposit` (`optional_kem_ct` 1,120 B), `UpdatePool` (`0x17` action payloads), shielded `Transact` (`0x14`), and `ExecViaEscrow` (`0x15`, which also require local BLS12-381 Groth16 proving) — use raw Pinocchio trailing bytes (no Borsh `u32` length prefix) as specified in [`docs/WIRE_STABILITY.md`](../docs/WIRE_STABILITY.md) and implemented across all 4 official SDKs. For on-chain Solana program CPI, `#![no_std]` [`crates/audren-cpi`](../crates/audren-cpi/README.md) provides zero-allocation encoders & Pinocchio wrappers specifically for the 5 CPI-supported instructions (`OpenPage 0x11`, `Deposit 0x12`, `RegisterKemKey 0x13`, `Transact 0x14`, and `ArchiveRoot 0x19`; nested `ExecViaEscrow` and governance instructions are intentionally excluded from CPI).

## Regenerating & Running the Zero-Drift Verifier

```bash
python3 idl/generate-idl.py
python3 idl/verify-idl.py
```

`idl/verify-idl.py` runs on every CI build (`Zero-Drift & Docs Verification`):
1. Byte-for-byte freshness of all 5 IDL JSONs and `packages/sdk/src/idl.ts`.
2. Exact 10 instruction tags (`0x10..=0x19`), 42 error codes (`6000..=6041`), 14 fixed `AUDQ*` account layouts (Codama & Anchor round-trip sizing), and 18 `audren_pq1_*` PDA seeds.
3. Unified release version alignment (`2.0.0` protocol/program/crates/Kotlin + `2.0.15` published `@audren-xyz/sdk`) across manifests + `idl/security.json` + embedded `.security.txt`.
4. Verifiable build toolchain pins (`rust-toolchain.toml`, `scripts/build-sbf.py`, `scripts/upgrade-program.sh`, `program/Cargo.toml`, `tests/mock-*/Cargo.toml`, `.github/workflows/ci.yml`).
5. Cross-layer wire constant & `JUPITER_CPI_EXCLUDED_DEXES` (3 layers: Rust client, TypeScript SDK, Web Worker) parity.
6. Byte-identical BLS12-381 `.pk`, `.upk`, `.wasm`, `ceremony/transcript.json`, `program/src/vk_generated.rs` (`VK_IS_CEREMONY_FROZEN = true`), mechanical 52-peak + 17-direct VerifyingKey parity with `packages/sdk/src/vk-constants.ts`, and WASM/UPK/worker `?v=` cache-buster pins.
7. `apps/web/lib/protocol.ts`, `docs/DEPLOYMENTS.md`, `docs/CRYPTOGRAPHIC_RESPONSE.md`, `apps/web/public/llms*.txt`, `spec/test-vectors.json`, all `135` UniFFI Swift/Kotlin exports + `23` `<REDACTED>` overrides, and artifact-level supply-chain hygiene across manifests, lockfiles, source, `audren_circuits.wasm`, and `audren.so`.

## On-Chain Solana Program Metadata (`ProgM6JCCvbYkfKqJYHePx4xxSUSqJp7rh8Lyv7nk7S`)

Audren publishes both its canonical **Codama IDL** (`seed: "idl"`, PDA `5QoLwK1C3NpUXjsHEV14RsQE65MaaiT9WxGvoTyxBPsn`) and **Security metadata** (`seed: "security"`, PDA `GU7K3e7p8zUHoKQuQ1fidi9atxQc3UN1e3Q1Xomzs2Lj`) on-chain via `@solana-program/program-metadata@0.11.0`. Use `./scripts/upgrade-program.sh metadata <devnet|mainnet>` or `./scripts/upgrade-program.sh check <devnet|mainnet>`.
