# `AudrenSDK` (`packages/swift`) — Swift SDK for iOS & macOS

Official Apache-2.0 Swift SDK (`iOS 15+` / `macOS 13+`, Swift `5.10`) for **Audren** (`v2.0.0`, `PROTOCOL_VERSION = 2`) backed by `crates/audren-ffi` (`138` zero-panic UniFFI exports including `ExecViaEscrow` planning helpers and canonical Mode 1 receipt JSON `exportSelectiveDisclosureProofJson` / `parseSelectiveDisclosureProofJson`, `23` `<REDACTED>` sensitive structs, native Rust-speed BLS12-381 prover + X-Wing hybrid PQ memos + process-wide `SubrootMerkleCache`).

> **Cryptographic Posture:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. See [`docs/CRYPTOGRAPHIC_RESPONSE.md`](../../docs/CRYPTOGRAPHIC_RESPONSE.md).

## Package Integration & Native FFI Library

- **Local monorepo / macOS (SwiftPM):** Build `cargo build -p audren-ffi --release` (defaults to `../../target/release` via `Package.swift`) or override the native library directory with `AUDREN_FFI_LIB_DIR=/path/to/lib`.
- **iOS App Store / Device + Simulator (XCFramework):** Run `./scripts/build-mobile-sdks.sh ios` to produce `packages/swift/AudrenFFI.xcframework` (`aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64-apple-ios`), then add it to your iOS app's Xcode project or SwiftPM manifest as a `.binaryTarget(name: "AudrenFFI", path: ".../AudrenFFI.xcframework")` alongside `Sources/AudrenSDK/AudrenSDK.swift` (note: `packages/swift/Package.swift` links the host macOS Rust library directly and does not declare an iOS `.binaryTarget`).

```swift
// Package.swift
dependencies: [
    .package(path: "../audren/packages/swift"), // or build AudrenFFI.xcframework for iOS
],
targets: [
    .executableTarget(
        name: "MyApp",
        dependencies: [.product(name: "AudrenSDK", package: "swift")]
    ),
]
```

## Quickstart Snippet

```swift
import Foundation
import AudrenSDK

let programId = canonicalProgramId() // AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3
let keys = try deriveKeysFromSeed(seed: seed32) // Use SecRandomCopyBytes in production
let fvk = try exportFullViewingKey(seed: seed32)

print("Zero-RPC full address:", keys.fullAddress)   // audpq1...
print("Compact address      :", keys.shortAddress)  // aud1...

let poolPda = try derivePoolPda(programId: programId, poolId: 0).address
let rootsPda = try deriveRootsPda(programId: programId, poolId: 0).address
let regIx = try buildRegisterKemKeyIx(
    programId: programId,
    payer: payerPubkeyB58,
    xwingPk: keys.xwingPk
)
```

See the complete 6-building-block Swift quickstart in [`audren-xyz/examples/swift/quickstart`](https://github.com/audren-xyz/examples/tree/main/swift/quickstart).

## Local Build & Conformance Test

```bash
cargo build -p audren-ffi --release
(cd packages/swift && swift test)
```
