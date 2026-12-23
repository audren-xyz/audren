# Audren IDLs & Zero-Drift Verification (`PROTOCOL_VERSION = 1`)

- **`audren.codama.json`** — Deterministic Codama `v1.8.0` IDL covering all **22 instructions (`0x01..=0x16`)**, **16 account layouts (`AUDR*`)**, **19 `audren_*` PDA seeds**, and all **41 `AudrenError` codes (`7101..=7149`)**.
- **`audren.anchor.json`** — Deterministic Anchor `v0.31+` compatible metadata IDL (variable-length instructions use raw unprefixed wire encoding; use `@audren-xyz/sdk` builders or `audren-cpi` for instruction serialization).
- **`security.json`** — On-chain `security` Program Metadata record (`v1.1.0`).
- **`generate-idl.py`** — Parses `crates/audren-core/src/lib.rs` directly as single source of truth.
- **`verify-idl.py`** — CI zero-drift gate enforcing IDL parity, zero elliptic-curve pairing/SNARK crates in production manifests/binaries, `0 B` proving key hygiene (no `.pk`/`.upk`), version alignment, pinned verifiable Docker toolchain, and byte-identical `audren_prover.wasm` mirrors.

```bash
python3 idl/generate-idl.py
python3 idl/verify-idl.py
```
