# `xyz.audren.sdk` (`packages/kotlin`) — Kotlin SDK for Android & JVM

Official Apache-2.0 Kotlin SDK (`xyz.audren:audren-sdk-kotlin:2.0.0`, Android API `24+` / JVM `21+`, Gradle `9.7.1`) for Audren v2 (`v2.0.0`, `PROTOCOL_VERSION = 2`) backed by `crates/audren-ffi` (`124` zero-panic UniFFI exports, `21` `<REDACTED>` sensitive structs, native BLS12-381 prover + X-Wing hybrid PQ memos, zero BN254).

> **Cryptographic Posture:** Zero BN254 in Audren v2, hash-based note ownership, hybrid PQ confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. See [`docs/CRYPTOGRAPHIC_RESPONSE.md`](../../docs/CRYPTOGRAPHIC_RESPONSE.md).

## Local Build & Conformance Test

```bash
cargo build -p audren-ffi --release
(cd packages/kotlin && gradle test --rerun-tasks)
```
