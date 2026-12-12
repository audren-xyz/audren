# `audren-ffi` (`crates/audren-ffi`) — UniFFI Native Mobile Bridge

Zero-panic UniFFI `0.32.2` bridge over `crates/client` generating the official Swift (`packages/swift/`) and Kotlin (`packages/kotlin/`) SDKs for Audren (`v2.0.0`, `PROTOCOL_VERSION = 2`) with zero cryptographic re-implementation drift.

> **Cryptographic Posture:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

## Export Surface (`138` Zero-Panic Exports, `23` `<REDACTED>` Structs)

`src/lib.rs` exports **138** `#[uniffi::export]` functions verified 1:1 against Swift and Kotlin bindings by `python3 idl/verify-idl.py`:
- Full BLS12-381 JoinSplit proving, X-Wing (`draft-connolly-cfrg-xwing-kem-11`) keygen/encap/decap, `KemKeyRegistry`, dual `aud1...` / `audpq1...` addresses, `audren:` URIs, `audren-bearer/v2` portable bearer notes with PQ-symmetric memos, PQ symmetric self-memos, `CompactWalletStore` ingestion/authentication/witness/1-call proving (backed by the process-wide slab-shared `SubrootMerkleCache` surviving cross-call JSON FFI), selective timelock + `RotateVk` + `PoolGuardian` + `VaultGuard` + `TripSoundnessCanary` + `ArchiveRoot`, Mode 1/2/3 disclosures (including canonical cross-SDK Mode 1 JSON `export_selective_disclosure_proof_json` / `parse_selective_disclosure_proof_json`), and full `ExecViaEscrow` planning/building (`prepare_escrow_accounts_for_audren_ffi`, `prepare_exec_via_escrow_action_ffi`, `pick_random_escrow_shard_ffi`).
- **23** secret-bearing FFI structs override Rust `Debug`, Swift `CustomStringConvertible`/`CustomDebugStringConvertible`, and Kotlin `toString()` with `<REDACTED>`.

## Regenerate Bindings & Verify

```bash
./scripts/build-mobile-sdks.sh bindings
python3 idl/verify-idl.py
cargo test -p audren-ffi --release --test conformance_ffi
cargo test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture
```
