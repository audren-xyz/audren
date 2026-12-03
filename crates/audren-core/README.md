# `audren-core`

Zero-dependency `#![no_std]` single source of truth for the Audren v1 (`PROTOCOL_VERSION = 1`) wire protocol, shared directly between the on-chain sBPFv3 program (`program/`), the Rust SDK (`crates/client/`), and the IDL generator (`idl/generate-idl.py`).

## Module Map

- **`src/lib.rs`** — `PROTOCOL_VERSION = 1`, `AUDREN_PROGRAM_ID`, all 14 canonical PDA seeds (`audren_*`), 12 calibrated tight `CU_LIMIT_*` budgets, Poseidon `DOMAIN_*` constants, and 34 `AudrenError` codes (`6000..=6033`).
- **`src/layout.rs`** — Exact fixed byte lengths, 8-byte ASCII magics (`AUD1*`), dynamic memo magics (`DYN_MEMO_MAGIC` `AUD1DYN1`, `DYN_REFUND_MAGIC` `AUD1RFD1`), and field offsets for all 10 zero-`realloc` accounts (`PoolState` `128 B`, `LaneRentVault` `16 B`, `LaneTreeState` `1,824 B`, `SubtreePage` `8,256 B`, `SubtreeRootPage` `9,664 B`, `MemoPage` `10,240 B`, `NullifierPage` `9,664 B`, `GlobalRootHistory` `10,216 B`, `PoolGuardian` `64 B`, `VaultGuard` `96 B`) plus `106 B` SoA memo entry layout (`34 B` header/AAD + `72 B` ciphertext).
- **`src/instruction.rs`** — All 10 instruction tags (`TAG_*`, `0x00..=0x09`), flag & mode bitmasks (`DEPOSIT_FLAG_*`, `ASSET_MODE_*`, `WITHDRAW_FLAG_UNWRAP_WSOL`, `EXEC_FLAG_FEE_ON_OUTPUT`, `EXEC_FLAG_REFUND_LEFTOVER`, `EXEC_FLAG_ZERO_OUTPUT`, `EXEC_FLAG_NATIVE_SOL_IN`, `EXEC_FLAG_EXTENDED`, `EXEC_EXT_FLAG_NATIVE_SOL_OUT`, `EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS`, `PAUSE_OPEN`/`PAUSE_SOFT`/`PAUSE_HARD_FREEZE`, `UPDATE_POOL_*`, `OPEN_PAGE_*`), `GROTH16_PROOF_LEN`, `VK_ID_DEFAULT`, and SHA-256 transcript/KDF domain separators (`ASSET_ID_DOMAIN`, `CTX_DOMAIN*`, `KDF_DOMAIN*`, `KDF_DOMAIN_REFUND_*`, `SOUNDNESS_CANARY_DOMAIN`). Full instruction payload byte offsets and trailing account contracts live in [`program/src/lib.rs`](../../program/src/lib.rs), [`crates/client/src/instructions.rs`](../client/src/instructions.rs), and [`idl/audren.codama.json`](../../idl/audren.codama.json).

## Downstream Sync Checklist

Any change to constants, layouts, tags, PDA seeds, or errors in `crates/audren-core/` MUST be propagated and verified before merging:

1. Regenerate IDLs & TypeScript mirrors: `python3 idl/generate-idl.py`.
2. Sync TypeScript constants (`packages/sdk/src/constants.ts`), decoders, and builders (`packages/sdk/src/`), then rebuild `packages/sdk`.
3. Sync Rust SDK (`crates/client/`), UniFFI exports (`crates/audren-ffi/` -> `./scripts/build-mobile-sdks.sh bindings`), standalone Gateway ([`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)), bundled Relayer (`apps/relay/`), and Web App (`apps/web/`).
4. Run `cargo test -p audren-core` and `python3 idl/verify-idl.py` (verifies every constant, offset, tag, seed, and error code across Rust, IDLs, and TypeScript).
