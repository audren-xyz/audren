# `xyz.audren.sdk` (`packages/kotlin`) — Kotlin SDK for Android & JVM

Official Apache-2.0 Kotlin SDK (`xyz.audren:audren-sdk-kotlin:2.0.0`, Android API `24+` / JVM `21+`, Gradle `9.7.1`) for **Audren** (`v2.0.0`, `PROTOCOL_VERSION = 2`) backed by `crates/audren-ffi` (`124` zero-panic UniFFI exports, `21` `<REDACTED>` sensitive structs, native Rust-speed BLS12-381 prover + X-Wing hybrid PQ memos).

> **Cryptographic Posture:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. See [`docs/CRYPTOGRAPHIC_RESPONSE.md`](../../docs/CRYPTOGRAPHIC_RESPONSE.md).

## Native FFI Library Setup (JVM & Android)

- **JVM / Desktop:** Build `cargo build -p audren-ffi --release` and pass `AUDREN_FFI_LIB_DIR=/path/to/lib` (or `-Djna.library.path=/path/to/lib`; Gradle defaults to `../../target/release`).
- **Android (`arm64-v8a`, `armeabi-v7a`, `x86_64`):** Build `jniLibs/` via `./scripts/build-mobile-sdks.sh android` (requires `cargo-ndk` + Android NDK) and bundle the generated `.so` libraries alongside `net.java.dev.jna:jna:5.15.0@aar`.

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
val regIx = buildRegisterKemKeyInstruction(programId, payerPubkeyB58, keys.xwingPk)
```

See the complete 6-building-block Kotlin quickstart in [`audren-xyz/examples/kotlin/quickstart`](https://github.com/audren-xyz/examples/tree/main/kotlin/quickstart).

## Local Build & Conformance Test

```bash
cargo build -p audren-ffi --release
(cd packages/kotlin && gradle test --rerun-tasks)
```
