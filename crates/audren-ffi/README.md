# `audren-ffi` (`crates/audren-ffi`) — UniFFI Native Mobile Bridge

Zero-panic UniFFI `0.32.2` bridge over `crates/client` generating the official Swift (`packages/swift/`) and Kotlin (`packages/kotlin/`) SDKs for Audren v2 (`v2.0.0`, `PROTOCOL_VERSION = 2`) with zero cryptographic re-implementation drift.

> **Cryptographic Posture:** Zero BN254 in Audren v2, hash-based note ownership, hybrid PQ confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

## Export Surface (`124` Zero-Panic Exports, `21` `<REDACTED>` Structs)

`src/lib.rs` exports **124** `#[uniffi::export]` functions verified 1:1 against Swift and Kotlin bindings by `python3 idl/verify-idl.py`:
- Full v2 BLS12-381 JoinSplit proving, X-Wing (`draft-connolly-cfrg-xwing-kem-11`) keygen/encap/decap, `KemKeyRegistry`, dual `aud1...` / `audpq1...` addresses, `audren:` URIs, `audren-bearer/v2` portable bearer notes with PQ-symmetric memos, PQ symmetric self-memos, `CompactWalletStore` ingestion/authentication/witness/1-call proving, selective timelock + `RotateVk` + `PoolGuardian` + `VaultGuard` + `TripSoundnessCanary` + `ArchiveRoot`, Mode 1/2/3 disclosures, and `ExecViaEscrow`.
- **21** secret-bearing FFI structs override Rust `Debug`, Swift `CustomStringConvertible`/`CustomDebugStringConvertible`, and Kotlin `toString()` with `<REDACTED>`.

## Regenerate Bindings & Verify

```bash
./scripts/build-mobile-sdks.sh bindings
python3 idl/verify-idl.py
cargo test -p audren-ffi --release --test conformance_ffi
cargo test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture
```
