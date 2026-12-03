# `audren-ffi` — UniFFI Native Mobile Bridge

Zero-panic UniFFI `0.32.2` native FFI facade (`cdylib` + `staticlib` + `lib`) over `crates/client` + `crates/audren-circuits`, generating the official Swift (`packages/swift/`) and Kotlin (`packages/kotlin/`) mobile SDKs with zero cryptographic re-implementation drift.

## Export Surface (`86` Zero-Panic Exports)

`src/lib.rs` exports **86** `#[uniffi::export]` functions (configured by `uniffi.toml` and verified 1:1 against Swift & Kotlin bindings by `python3 idl/verify-idl.py`):
- **71 fallible exports** returning `Result<_, AudrenFfiError>` (`throws` in Swift / `@Throws(AudrenFfiException::class)` in Kotlin), including PQ symmetric self-memos (`derive_self_memo_key`, `derive_decoy_key`, `encrypt_self_note_memo`, `prepare_dynamic_self_note_memo`), Track 1 blast-radius PDAs/decoders/builders (`derive_guardian_pda`, `derive_vault_guard_pda`, `decode_pool_guardian_account`, `decode_vault_guard_account`, `decayed_vault_guard_used`, `evaluate_vault_guard_outflow`, `compute_soundness_canary_public_input`, `build_trip_soundness_canary_ix`), unopinionated coin selection & multi-note consolidation planning (`plan_multi_note_spend_ffi`), native 1-call Mode 3 live ZK holdings proving/planning/verification/challenge/header codecs (`derive_gateway_holdings_challenge_ffi`, `prove_threshold_balance_from_store_ffi`, `compute_balance_proof_ctx_hash`, `plan_threshold_balance_proof_ffi`, `verify_groth16_proof_192_ffi`, `verify_threshold_balance_proof_crypto_ffi`, `balance_proof_rpc_accounts_ffi`, `verify_threshold_balance_proof_on_chain_ffi`, `encode_balance_proof_header_ffi`, `decode_balance_proof_header_ffi`), protocol-neutral `ExecViaEscrow` flags exposed as boolean fields (`refund_leftover`, `zero_output`, `native_sol_in`, `native_sol_out`, `separate_hook_accounts`, plus `hook_accounts`) on `FfiExecCtxHashParams` / `FfiExecViaEscrowParams`, and `AUD1RFD1` refund memo decryption.
- **15 pure infallible exports** returning values directly: `protocol_version`, `canonical_program_id`, `default_relay_url`, `default_devnet_relay_url`, `jupiter_cpi_excluded_dexes`, `deterministic_note_rent_fee_ffi`, `compute_page_rollovers_ffi`, `recommended_cu_limit_open_page`, `recommended_cu_limit_deposit`, `recommended_cu_limit_transact`, `recommended_cu_limit_exec_via_escrow`, `recommended_cu_limit_trip_soundness_canary`, `parse_token2022_transfer_hook_ffi`, `inspect_token2022_unsafe_self_pay_ffi`, `compute_exec_router_input_amount_ffi`.
- **`OpenPage` fail-closed default:** `build_open_page_ix` defaults `max_payer_deficit: Option<u64>` = `None` to **`0`** (fail-closed) so mobile callers never unexpectedly pay unbounded `OpenPage` deficits unless an explicit cap is supplied.
- **Secret redaction:** All 10 secret-bearing structs (`FfiAudrenKeys`, `FfiDefiSessionKeypair`, `FfiFullViewingKey`, `FfiProveHoldingsParams`, `FfiEncryptedMemo`, `FfiDynamicMemoPrep`, `FfiDecryptedMemo`, `FfiDepositParams`, `FfiExecCtxHashParams`, `FfiExecViaEscrowParams`) redact secret fields with `<redacted>` in Rust (`Debug`) and `<REDACTED>` in Kotlin (`toString()`) and Swift (`CustomStringConvertible` & `CustomDebugStringConvertible`).

## Workflow: Editing Exports & Regenerating Bindings

- **Running Swift/Kotlin tests without editing `crates/audren-ffi`:** Bindings are already committed in git — simply run `cargo build -p audren-ffi --release` (override lookup path via `AUDREN_FFI_LIB_DIR` if using a custom target dir).
- **After adding or modifying `#[uniffi::export]` signatures in `src/lib.rs`:**
  ```bash
  ./scripts/build-mobile-sdks.sh bindings   # Rebuilds release lib, runs uniffi-bindgen, and auto-applies Kotlin & Swift <REDACTED> overrides
  python3 idl/verify-idl.py                 # Confirms all 86 exports + <REDACTED> parity across Swift & Kotlin
  ```

## Verification (`conformance_ffi` & `cross_sdk_litesvm`)

`tests/cross_sdk_litesvm.rs` executes Rust, UniFFI, and TypeScript (`node packages/sdk/test/litesvm-driver.mjs`) side by side against the real sBPFv3 `target/deploy/audren.so` binary. **Both `packages/sdk/dist/` AND `target/deploy/audren.so` MUST be built first:**

```bash
# 1. Fast native UniFFI conformance suite
cargo test -p audren-ffi --release --test conformance_ffi

# 2. Full real-sBPFv3 cross-SDK LiteSVM integration suite
pnpm --dir packages/sdk install --frozen-lockfile && pnpm --dir packages/sdk build
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy
cargo test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture
```
