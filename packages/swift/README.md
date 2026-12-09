# `AudrenSDK` (`packages/swift`) — Swift SDK for iOS & macOS

Official Apache-2.0 Swift SDK (`iOS 15+` / `macOS 13+`, Swift `5.10`) for Audren v2 (`v2.0.0`, `PROTOCOL_VERSION = 2`) backed by `crates/audren-ffi` (`124` zero-panic UniFFI exports, `21` `<REDACTED>` sensitive structs, native BLS12-381 prover + X-Wing hybrid PQ memos, zero BN254).

> **Cryptographic Posture:** Zero BN254 in Audren v2, hash-based note ownership, hybrid PQ confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. See [`docs/CRYPTOGRAPHIC_RESPONSE.md`](../../docs/CRYPTOGRAPHIC_RESPONSE.md).

## Prebuilt XCFramework & ABI Notice

- **Audren `v2.0.0` (`124`-export ABI):** Build a matching iOS device + simulator `AudrenFFI.xcframework` locally via `./scripts/build-mobile-sdks.sh ios` (or use the `v2.0.0` release XCFramework once attached to the `v2.0.0` GitHub Release). Do **not** link `v2.0.0` Swift sources against older `v1.7.0` (`103`-export) XCFramework binaries.

## Local Build & Conformance Test

```bash
cargo build -p audren-ffi --release
(cd packages/swift && swift test)
```
