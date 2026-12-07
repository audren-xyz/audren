# `packages/swift` (`AudrenSDK`) — Agent & Maintainer Rules

Read the root [`AGENTS.md`](../../AGENTS.md) and [`crates/audren-ffi/README.md`](../../crates/audren-ffi/README.md) first.

## 1. Platform, Toolchain & SwiftPM Constraints

- **Platform & Swift version:** Targets **iOS 15+** and **macOS 13+** (`swift-tools-version: 5.10`). `Sources/AudrenFFI/include/module.modulemap` declares `use "Darwin"`, so `swift test` runs on **macOS only** (verified on `macos-latest` in CI).
- **Running tests without editing `crates/audren-ffi`:** Bindings (`Sources/AudrenSDK/AudrenSDK.swift`, `Sources/AudrenFFI/include/*`) are already committed. Build ONLY the native Rust library: `cargo build -p audren-ffi --release`, then run `(cd packages/swift && swift test)`. Override library lookup path via `AUDREN_FFI_LIB_DIR` (defaults to `../../target/release` in `Package.swift`).
- **SwiftPM `.unsafeFlags` vs `AudrenFFI.xcframework`:** `Package.swift` links the host library via `.unsafeFlags(["-L...", "-laudren_ffi", ...])`, which SwiftPM forbids in versioned remote `.package(url: ..., from: ...)` dependencies. Local packages consume it via `.package(path: ...)` (as in [`audren-xyz/examples/swift/quickstart/Package.swift`](https://github.com/audren-xyz/examples/blob/main/swift/quickstart/Package.swift)). For remote/App Store iOS distribution, consume the prebuilt universal Apple XCFramework attached to GitHub Release [`v1.7.0`](https://github.com/audren-xyz/audren/releases/tag/v1.7.0) via `.binaryTarget(name: "AudrenFFI", url: "https://github.com/audren-xyz/audren/releases/download/v1.7.0/AudrenFFI.xcframework.zip", checksum: "20d107890668d0c66512d0c03787d87a9724df9f030b74dba8048bc8eed22ea0")`, or run `./scripts/build-mobile-sdks.sh ios` to build `AudrenFFI.xcframework` locally and switch the C target in your consumer manifest to `.binaryTarget(name: "AudrenFFI", path: "AudrenFFI.xcframework")`.

## 2. Regenerating Bindings & Parity Checks

- **Whenever `crates/audren-ffi/src/lib.rs` changes:**
  ```bash
  ./scripts/build-mobile-sdks.sh bindings   # Regenerates Swift + Kotlin bindings and auto-reapplies <REDACTED> extensions
  python3 idl/verify-idl.py                 # Verifies all 118 exports + CustomStringConvertible <REDACTED> parity
  ```
- **118 zero-panic exports (`100` `throws` + `18` infallible):** Do not mark infallible helpers (`isValidAudrenAddress`, `isValidBearerNoteFfi`, `protocolVersion`, `canonicalProgramId`, `defaultRelayUrl`, `defaultDevnetRelayUrl`, `jupiterCpiExcludedDexes`, `deterministicNoteRentFeeFfi`, `computePageRolloversFfi`, `recommendedCuLimit*`, `parseToken2022TransferHookFfi`, `inspectToken2022UnsafeSelfPayFfi`, `computeExecRouterInputAmountFfi`) with `try`.
- **Secret redaction:** `AudrenSDK.swift` appends `CustomStringConvertible` & `CustomDebugStringConvertible` `<REDACTED>` extensions on all 20 secret-bearing structs (`FfiAudrenKeys`, `FfiDefiSessionKeypair`, `FfiFullViewingKey`, `FfiProveHoldingsParams`, `FfiEncryptedMemo`, `FfiDynamicMemoPrep`, `FfiDynamicDepositPrep`, `FfiDecryptedMemo`, `FfiDepositParams`, `FfiExecCtxHashParams`, `FfiExecViaEscrowParams`, `FfiIngestLanePagesResult`, `FfiIngestNullifierPagesResult`, `FfiJoinSplitOutputSpec`, `FfiProveJoinSplitFromStoreParams`, `FfiEncodeBearerNoteParams`, `FfiDecodedBearerNote`, `FfiPreparedBearerNote`, `FfiPreparedDynamicBearerDeposit`, `FfiInspectedBearerNote`, re-applied automatically by `scripts/build-mobile-sdks.sh`, asserted in `Tests/AudrenSDKTests/ConformanceTests.swift` and `idl/verify-idl.py`).
- **`OpenPage` fail-closed default:** `buildOpenPageIx` defaults `maxPayerDeficit = nil` to `0` (pass an explicit cap if the payer should fund a `LaneRentVault` shortfall).
