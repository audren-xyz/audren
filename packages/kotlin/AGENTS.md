# `packages/kotlin` (`xyz.audren.sdk`) — Agent & Maintainer Rules

Read the root [`AGENTS.md`](../../AGENTS.md) and [`crates/audren-ffi/README.md`](../../crates/audren-ffi/README.md) first.

## 1. Toolchain, Coordinates & Gradle Constraints

- **Coordinate & version pin:** `xyz.audren:audren-sdk-kotlin:1.7.0` (`build.gradle.kts` version is cross-checked against `program/Cargo.toml` by `idl/verify-idl.py`). Not published to Maven Central yet — include via Gradle composite build (`includeBuild("/path/to/audren/packages/kotlin")` in `settings.gradle.kts`).
- **Required toolchain:** **JDK `21`** + **Gradle `9.7.1`** + Kotlin `2.3.20` + JNA `5.15.0`. There is **no `./gradlew` wrapper** in this directory — system Gradle `< 9` may fail on Kotlin `2.3.20`.
- **Native library path:** Running JVM tests or apps requires `libaudren_ffi.{so,dylib}` from `cargo build -p audren-ffi --release`. `build.gradle.kts` passes `-Djna.library.path=...` using `AUDREN_FFI_LIB_DIR` (defaults to `../../target/release`); JVM apps fail with `UnsatisfiedLinkError` if `jna.library.path` is unset.
- **Android packaging caveats:** `build.gradle.kts` is a `kotlin("jvm")` module depending on desktop `net.java.dev.jna:jna:5.15.0`. Android app modules should depend on `net.java.dev.jna:jna:5.15.0@aar`, exclude desktop `net.java.dev.jna:jna` from `xyz.audren:audren-sdk-kotlin`, and point `android.sourceSets["main"].jniLibs.srcDirs` at `packages/kotlin/src/main/jniLibs` (or copy the 3 `.so` files from `./scripts/build-mobile-sdks.sh android`, requiring rustup targets `aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`).

## 2. Bindings Regeneration & Secret Redaction

- **Running tests without editing `crates/audren-ffi`:** Bindings (`src/main/kotlin/xyz/audren/sdk/audren_ffi.kt`) are already committed — run `cargo build -p audren-ffi --release` and `(cd packages/kotlin && gradle test)`.
- **Whenever `crates/audren-ffi/src/lib.rs` changes:**
  ```bash
  ./scripts/build-mobile-sdks.sh bindings   # Regenerates Kotlin + Swift bindings AND automatically re-applies all 20 <REDACTED> toString() overrides
  python3 idl/verify-idl.py                 # Verifies all 118 exports + <REDACTED> overrides
  (cd packages/kotlin && gradle test --rerun-tasks)
  ```
- **Never run raw `uniffi-bindgen generate --language kotlin` directly** without the post-processor in `scripts/build-mobile-sdks.sh`, or all 20 `<REDACTED>` `toString()` overrides on secret-bearing structs (`FfiAudrenKeys`, `FfiDefiSessionKeypair`, `FfiFullViewingKey`, `FfiProveHoldingsParams`, `FfiEncryptedMemo`, `FfiDynamicMemoPrep`, `FfiDynamicDepositPrep`, `FfiDecryptedMemo`, `FfiDepositParams`, `FfiExecCtxHashParams`, `FfiExecViaEscrowParams`, `FfiIngestLanePagesResult`, `FfiIngestNullifierPagesResult`, `FfiJoinSplitOutputSpec`, `FfiProveJoinSplitFromStoreParams`, `FfiEncodeBearerNoteParams`, `FfiDecodedBearerNote`, `FfiPreparedBearerNote`, `FfiPreparedDynamicBearerDeposit`, `FfiInspectedBearerNote`) will be wiped and `ConformanceTest.kt` + `idl/verify-idl.py` will fail.
- **118 zero-panic exports (`100` `@Throws(AudrenFfiException::class)` + `18` infallible)** and **`buildOpenPageIx` fail-closed default** (`maxPayerDeficit = null` -> `0uL`).
