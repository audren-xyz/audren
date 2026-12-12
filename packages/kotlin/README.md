# `xyz.audren.sdk` (`packages/kotlin`) — Kotlin SDK for Android & JVM

Official Apache-2.0 Kotlin SDK (`packages/kotlin`, JVM `21+` / Android NDK `jniLibs`, Gradle `9.7.1`, local Gradle include — not published on Maven Central) for **Audren** (`v2.0.0`, `PROTOCOL_VERSION = 2`) backed by `crates/audren-ffi` (`138` zero-panic UniFFI exports including `ExecViaEscrow` planning helpers and canonical Mode 1 receipt JSON `exportSelectiveDisclosureProofJson` / `parseSelectiveDisclosureProofJson`, `23` `<REDACTED>` sensitive structs, native Rust-speed BLS12-381 prover + X-Wing hybrid PQ memos + process-wide `SubrootMerkleCache`).

> **Cryptographic Posture:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. See [`docs/CRYPTOGRAPHIC_RESPONSE.md`](../../docs/CRYPTOGRAPHIC_RESPONSE.md).

## Native FFI Library Setup (JVM & Android)

- **JVM / Desktop (Gradle `kotlin("jvm")`):** Include `packages/kotlin` via Gradle `includeBuild("../audren/packages/kotlin")` in your `settings.gradle.kts`, declare `implementation("xyz.audren:audren-sdk-kotlin:2.0.0")` in your module's `build.gradle.kts`, build `cargo build -p audren-ffi --release`, and pass `-Djna.library.path=/path/to/audren/target/release` to your consuming application's JVM (this project's own `gradle test` task sets `jna.library.path` from `AUDREN_FFI_LIB_DIR` or `../../target/release`).
- **Android (`arm64-v8a`, `armeabi-v7a`, `x86_64`):** Build Android `.so` libraries into `jniLibs/` via `./scripts/build-mobile-sdks.sh android` (requires `cargo-ndk` + Android NDK) and include `src/main/kotlin/xyz/audren/sdk/audren_ffi.kt` plus `net.java.dev.jna:jna:5.15.0@aar` in your Android Gradle module (the `packages/kotlin` build file targets JVM; Android apps package the Kotlin source + `jniLibs/` in an Android module).

## Quickstart Snippet

```kotlin
import xyz.audren.sdk.*

val programId = canonicalProgramId() // AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3
val keys = deriveKeysFromSeed(seed32) // Use java.security.SecureRandom in production
val fvk = exportFullViewingKey(seed32)

println("Zero-RPC full address: ${keys.fullAddress}")  // audpq1...
println("Compact address      : ${keys.shortAddress}") // aud1...

val poolPda = derivePoolPda(programId, 0u).address
val rootsPda = deriveRootsPda(programId, 0u).address
val regIx = buildRegisterKemKeyIx(programId, payerPubkeyB58, keys.xwingPk)
```

See the complete 6-building-block Kotlin quickstart in [`audren-xyz/examples/kotlin/quickstart`](https://github.com/audren-xyz/examples/tree/main/kotlin/quickstart).

## Local Build & Conformance Test

```bash
cargo build -p audren-ffi --release
(cd packages/kotlin && gradle test --rerun-tasks)
```
