# `audren-ffi` — UniFFI Native Mobile Bridge

Zero-panic UniFFI `0.32.2` native FFI facade (`cdylib` + `staticlib` + `lib`) over `crates/client` + `crates/audren-circuits`, generating the official Swift (`packages/swift/`) and Kotlin (`packages/kotlin/`) mobile SDKs with zero cryptographic re-implementation drift.

## Export Surface (`118` Zero-Panic Exports)

`src/lib.rs` exports **118** `#[uniffi::export]` functions (configured by `uniffi.toml` and verified 1:1 against Swift & Kotlin bindings by `python3 idl/verify-idl.py`):
- **100 fallible exports** returning `Result<_, AudrenFfiError>` (`throws` in Swift / `@Throws(AudrenFfiException::class)` in Kotlin), including canonical `audren:<aud1...>` payment URI codecs (`build_audren_payment_uri`, `parse_audren_payment_uri`), `audren-bearer/v1` portable PQ bearer notes (`derive_bearer_seed_ffi`, `derive_bearer_keys_ffi`, `prepare_bearer_note_ffi`, `prepare_dynamic_bearer_deposit_ffi`, `encode_bearer_note_ffi`, `build_bearer_claim_uri_ffi`, `decode_bearer_note_ffi`, `plan_bearer_inspect_pages_ffi`, `plan_bearer_inspect_nullifiers_ffi`, `verify_bearer_note_from_accounts_ffi`, `scan_pages_for_bearer_secret_ffi`), full zero-indexer `CompactWalletStore` lane/subroot/nullifier ingestion, pruning, summaries, offline witness extraction, 1-call store JoinSplit proving (`compact_store_prove_joinsplit_ffi`), Mode 1 selective-disclosure export, Rendezvous HRW decoy selection (`select_hrw_sealed_decoys_ffi`), multi-asset portfolio holdings verification (`portfolio_balance_proof_rpc_accounts_ffi`, `verify_portfolio_holdings_on_chain_ffi`), `exclude_nullifiers` across coin-selection/consolidation/threshold planners, `v1.7.0` `Deposit` `0x10 SEPARATE_RENT_PAYER` & `0x20 DYNAMIC_MEMO` (`prepare_dynamic_deposit_for_recipient_ffi`, `build_deposit_ix` via `FfiDepositParams { rent_payer, dynamic_memo }`), `ArchiveRoot` (`Tag 10`) & `RootCheckpoint` (`AUD1CP01`) (`derive_root_checkpoint_pda`, `decode_root_checkpoint`, `build_archive_root_ix`, `verify_threshold_balance_proof_on_chain_with_checkpoints_ffi`), PQ symmetric self-memos (`derive_self_memo_key`, `derive_decoy_key`, `encrypt_self_note_memo`, `prepare_dynamic_self_note_memo`), Track 1 blast-radius PDAs/decoders/builders (`derive_guardian_pda`, `derive_vault_guard_pda`, `decode_pool_guardian_account`, `decode_vault_guard_account`, `decayed_vault_guard_used`, `evaluate_vault_guard_outflow`, `compute_soundness_canary_public_input`, `build_trip_soundness_canary_ix`), unopinionated coin selection & multi-note consolidation planning (`plan_multi_note_spend_ffi`), native 1-call Mode 3 live ZK holdings proving/planning/verification/challenge/header codecs, protocol-neutral `ExecViaEscrow` flags exposed as boolean fields on `FfiExecCtxHashParams` / `FfiExecViaEscrowParams`, and `AUD1RFD1` refund memo decryption.
- **18 pure infallible exports** returning values directly (including `is_valid_audren_address`, `is_valid_bearer_note_ffi`, and `recommended_cu_limit_archive_root_ffi`).
- **`OpenPage` fail-closed default:** `build_open_page_ix` defaults `max_payer_deficit: Option<u64>` = `None` to **`0`** (fail-closed) so mobile callers never unexpectedly pay unbounded `OpenPage` deficits unless an explicit cap is supplied.
- **Secret redaction:** The 20 secret-bearing mobile structs (including `FfiEncodeBearerNoteParams`, `FfiDecodedBearerNote`, `FfiPreparedBearerNote`, `FfiPreparedDynamicBearerDeposit`, `FfiInspectedBearerNote`, `FfiDynamicDepositPrep`, `FfiIngestLanePagesResult`, `FfiIngestNullifierPagesResult`, `FfiJoinSplitOutputSpec`, and `FfiProveJoinSplitFromStoreParams`) redact key/secret fields (`secret`, `spend_sk`, `nk`, `view_sk`, `tweak`, `blinding`, `token`, etc.) with `<redacted>` / `<REDACTED>` in Rust (`Debug`) and `<REDACTED>` in Kotlin (`toString()`) and Swift (`CustomStringConvertible` & `CustomDebugStringConvertible`). Note that non-secret metadata fields (e.g., locator, amount, `payment_id_display`, `nullifier_pda` on `FfiInspectedBearerNote`) and explicit disclosure objects (`FfiSelectiveDisclosureProof`, whose `blinding` is redacted in Rust `Debug`) should still not be logged carelessly in production telemetry.

## Workflow: Editing Exports & Regenerating Bindings

- **Running Swift/Kotlin tests without editing `crates/audren-ffi`:** Bindings are already committed in git — simply run `cargo build -p audren-ffi --release` (override lookup path via `AUDREN_FFI_LIB_DIR` if using a custom target dir).
- **After adding or modifying `#[uniffi::export]` signatures in `src/lib.rs`:**
  ```bash
  ./scripts/build-mobile-sdks.sh bindings   # Rebuilds release lib, runs uniffi-bindgen, and auto-applies Kotlin & Swift <REDACTED> overrides
  python3 idl/verify-idl.py                 # Confirms all 118 exports + <REDACTED> parity across Swift & Kotlin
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
