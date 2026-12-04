# Audren Program IDLs, Metadata & Zero-Drift Verifier

Complete, machine-verified Interface Definition Languages (IDLs), canonical on-chain security metadata, and the repo-wide 20-category zero-drift verifier for Audren.

## Published & Generated Files

| File | Standard / Role | Program / Scope | Address |
| :--- | :--- | :--- | :--- |
| [`audren.codama.json`](./audren.codama.json) | **Codama v1.8.0** (canonical Solana standard) | `audren` (`program/`) | `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` |
| [`audren.anchor.json`](./audren.anchor.json) | **Anchor v0.30+ compatible** (`spec: 0.1.0`) | `audren` (`program/`) | `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` |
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

> **Direct IDL vs. Prover/Raw Framing Scope:** `Deposit` (`Tag 3`; `v1.7.0` source on `main` adds `0x10 SEPARATE_RENT_PAYER` & `0x20 DYNAMIC_MEMO` pending Mainnet upgrade), `OpenPage` (`Tag 2`), `ArchiveRoot` (`Tag 10`, `64 B` `RootCheckpoint` `AUD1CP01`, `v1.7.0` source pending Mainnet upgrade), and pool/lane admin instructions are directly callable from the published IDLs alone (and via `#![no_std]` `crates/audren-cpi` for on-chain Solana program CPIs). Shielded spends (`Tag 5 Transact`) and atomic DeFi CPIs (`Tag 6 ExecViaEscrow`) additionally require local BN254 Groth16 proof generation (`audren_joinsplit.pk`) and raw (un-length-prefixed) binary trailing framing plus conditional rollover/token/router accounts defined in [`docs/WIRE_STABILITY.md`](../docs/WIRE_STABILITY.md), [`program/src/lib.rs`](../program/src/lib.rs), and [`crates/client/src/instructions.rs`](../crates/client/src/instructions.rs) (with tags/flags/domains in [`crates/audren-core/src/instruction.rs`](../crates/audren-core/src/instruction.rs)) and implemented in the optional open-source SDK builders (`audren-client`, `@audren-xyz/sdk`, Swift, Kotlin). Anchor's default Borsh serializer prefixes `bytes` fields with a `u32` length, which the on-chain program rejects on `Transact`, `ExecViaEscrow`, and `UpdatePool`.

## Regenerating & Running the 20-Category Zero-Drift Verifier

```bash
python3 idl/generate-idl.py
python3 idl/verify-idl.py
```

`idl/verify-idl.py` is not just an IDL diff — it is the authoritative cross-repository consistency gate run on every CI build (`Zero-Drift & Docs Verification`):
1. Byte-for-byte freshness of all 5 IDL JSONs and `packages/sdk/src/idl.ts`.
2. Exact 11 instruction tags (`0..=10`), 34 error codes (`6000..=6033`), 11 fixed account layouts (Codama & Anchor round-trip sizing), and 15 PDA seeds (`audren_*`).
3. Unified release version alignment across all 14 Rust, TypeScript, and Kotlin manifests + `idl/security.json` + embedded `.security.txt` in `program/src/lib.rs` and `tests/mock-router/src/lib.rs`.
4. Verifiable build toolchain pins (`rust-toolchain.toml`, `scripts/build-sbf.py`, `scripts/upgrade-program.sh`, `program/Cargo.toml`, `tests/mock-{router,hook,cpi-caller}/Cargo.toml`, `.github/workflows/ci.yml`).
5. Cross-layer wire constant, `JUPITER_CPI_EXCLUDED_DEXES` (4 layers), `DEFAULT_GATEWAY_URL` / `DEFAULT_DEVNET_GATEWAY_URL`, and thin-wrapper byte-ceiling checks (`apps/web/lib/audren-prover.ts < 2,500 B`, `apps/web/lib/audren-crypto.ts < 3,000 B`).
6. Byte-identical WASM prover & ceremony ProvingKey parity across Rust, SDK, Web, `ceremony/transcript.json`, `program/src/vk_generated.rs`, and all 7 WASM/PK/worker `?v=<8-hex>` cache-buster pins (across 5 files).
7. `apps/web/lib/protocol.ts` & `docs/DEPLOYMENTS.md` register parity, Apache-2.0 license & `og-image.png` brand parity, relative markdown link resolution, forbidden/stale token scanning, clean public `wrangler.jsonc` hygiene, `spec/test-vectors.json`, `apps/web/public/llms.txt` / `llms-full.txt` source parity, `docs/CRYPTOGRAPHIC_RESPONSE.md` review-date/no-PRD-smell/PQ cross-reference parity (Check 20), and all 103 UniFFI Swift/Kotlin export + `<REDACTED>` redaction checks.

## On-Chain Solana Program Metadata (`ProgM6JCCvbYkfKqJYHePx4xxSUSqJp7rh8Lyv7nk7S`)

Audren publishes both its canonical **Codama IDL** (`seed: "idl"`, PDA `5QoLwK1C3NpUXjsHEV14RsQE65MaaiT9WxGvoTyxBPsn`) and **Security metadata** (`seed: "security"`, PDA `GU7K3e7p8zUHoKQuQ1fidi9atxQc3UN1e3Q1Xomzs2Lj`) on-chain via the Solana Foundation Program Metadata standard (`@solana-program/program-metadata@0.11.0`), read directly by Solana Explorer, Solscan, and Codama tooling.

Use `./scripts/upgrade-program.sh metadata <devnet|mainnet>` to publish and round-trip verify both accounts, or `./scripts/upgrade-program.sh check <devnet|mainnet>` to audit live cluster parity.
