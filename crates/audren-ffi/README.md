# `audren-ffi` — UniFFI Native Mobile Bridge

Zero-panic UniFFI `0.32.2` native FFI facade (`cdylib` + `staticlib`) over `crates/client` + `crates/audren-circuits`, generating the official Swift (`packages/swift/`) and Kotlin (`packages/kotlin/`) mobile SDKs with zero cryptographic re-implementation drift.

## Export Surface (`64` Zero-Panic Exports)

`src/lib.rs` exports **64** `#[uniffi::export]` functions (configured by `uniffi.toml` and verified 1:1 against Swift & Kotlin bindings by `python3 idl/verify-idl.py`):
- **50 fallible exports** returning `Result<_, AudrenFfiError>` (`throws` in Swift / `@Throws(AudrenFfiException)` in Kotlin), including unopinionated coin selection & multi-note consolidation planning (`plan_multi_note_spend_ffi`), `v1.5.0` protocol-neutral `ExecViaEscrow` flags (`EXEC_FLAG_REFUND_LEFTOVER`, `EXEC_FLAG_ZERO_OUTPUT`, `EXEC_FLAG_NATIVE_SOL_IN`, `EXEC_EXT_FLAG_NATIVE_SOL_OUT`, `EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS`), and `AUD1RFD1` refund memo decryption.
- **14 pure infallible exports** returning values directly: `protocol_version`, `canonical_program_id`, `default_relay_url`, `default_devnet_relay_url`, `jupiter_cpi_excluded_dexes`, `deterministic_note_rent_fee_ffi`, `compute_page_rollovers_ffi`, `recommended_cu_limit_open_page`, `recommended_cu_limit_deposit`, `recommended_cu_limit_transact`, `recommended_cu_limit_exec_via_escrow`, `parse_token2022_transfer_hook_ffi`, `inspect_token2022_unsafe_self_pay_ffi`, `compute_exec_router_input_amount_ffi`.
- **`OpenPage` fail-closed default:** `build_open_page_ix` defaults `max_payer_deficit: Option<u64>` = `None` to **`0`** (fail-closed) so mobile callers never unexpectedly pay unbounded `OpenPage` deficits unless an explicit cap is supplied.
- **Secret redaction:** `FfiAudrenKeys`, `FfiDefiSessionKeypair`, and `FfiFullViewingKey` redact private key fields with `<REDACTED>` in Rust (`Debug`), Kotlin (`toString()`), and Swift (`CustomStringConvertible` & `CustomDebugStringConvertible`).

## Workflow: Editing Exports & Regenerating Bindings

- **Running Swift/Kotlin tests without editing `crates/audren-ffi`:** Bindings are already committed in git — simply run `cargo build -p audren-ffi --release` (override lookup path via `AUDREN_FFI_LIB_DIR` if using a custom target dir).
- **After adding or modifying `#[uniffi::export]` signatures in `src/lib.rs`:**
  ```bash
  ./scripts/build-mobile-sdks.sh bindings   # Rebuilds release lib, runs uniffi-bindgen, and auto-applies Kotlin & Swift <REDACTED> overrides
  python3 idl/verify-idl.py                 # Confirms all 64 exports + <REDACTED> parity across Swift & Kotlin
  ```

## Verification (`conformance_ffi` & `cross_sdk_litesvm`)

`tests/cross_sdk_litesvm.rs` executes Rust, UniFFI, and TypeScript (`node packages/sdk/test/litesvm-driver.mjs`) side by side against real sBPFv3 `target/deploy/{audren,audren_mock_router,audren_mock_hook}.so` binaries. **Both `packages/sdk/dist/` AND all three `.so` files MUST be built first:**

```bash
# 1. Fast native UniFFI conformance suite
cargo test -p audren-ffi --release --test conformance_ffi

# 2. Full real-sBPFv3 cross-SDK LiteSVM integration suite
pnpm --dir packages/sdk install --frozen-lockfile && pnpm --dir packages/sdk build
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-router/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-hook/Cargo.toml --sbf-out-dir target/deploy
cargo test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture
```
