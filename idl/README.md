# Audren IDLs & Zero-Drift Verification (`PROTOCOL_VERSION = 2`)

- **`audren.codama.json`** — Deterministic Codama `v1.8.0` IDL covering all **23 instructions (`0x01..=0x17`)**, **16 account layouts (`AUDR*`)**, **19 `audren2_*` PDA seeds**, and all **43 `AudrenError` codes (`7101..=7151`)**.
- **`audren.anchor.json`** — Deterministic Anchor `v0.31+` compatible metadata IDL (variable-length instructions use raw unprefixed wire encoding; use `@audren-xyz/sdk` builders or `audren-cpi` for instruction serialization).
- **`security.json`** — On-chain `security` Program Metadata record (`v2.0.0`).
- **`generate-idl.py`** — Parses `crates/audren-core/src/lib.rs` directly as single source of truth.
- **`verify-idl.py`** — CI zero-drift gate enforcing IDL parity, zero elliptic-curve pairing/SNARK crates in production manifests/binaries, `0 B` proving key hygiene (no `.pk`/`.upk`), version alignment, pinned verifiable Docker toolchain, and byte-identical `audren_prover.wasm` mirrors.

```bash
python3 idl/generate-idl.py
python3 idl/verify-idl.py
```
