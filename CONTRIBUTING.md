# Contributing to Audren

Thank you for your interest in contributing to Audren. Every pull request is verified automatically in CI across on-chain program layouts, IDLs, all 4 SDKs, relayer policy, web zero-slop/SEO gates, and documentation.

## Before You Start

1. Read [`AGENTS.md`](AGENTS.md) for workspace boundaries, frozen artifacts, pinned toolchains, and operational rules.
2. Read [`ARCHITECTURE.md`](ARCHITECTURE.md) and [`program/AGENTS.md`](program/AGENTS.md) if your change touches `program/`, `crates/audren-core/`, or `crates/client/`.
3. Read [`apps/web/AGENTS.md`](apps/web/AGENTS.md) before editing landing/vault UI or copy (CI enforces strict zero-slop typography, HTML, SEO, and WASM cache-buster gates).
4. For standalone Audren Gateway v1 (`audren-gateway/v1`) features, hooks, or conformance tests, contribute directly to [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway). Read [`apps/relay/AGENTS.md`](apps/relay/AGENTS.md) before editing the bundled multi-cluster worker in `apps/relay/`.
5. For security vulnerabilities, **do not** open a public issue or pull request — follow [`SECURITY.md`](SECURITY.md) (`security@audren.xyz`).

## Local Verification Checklist (Cold-Start Order)

Requires Rust `1.97.1` (`rust-toolchain.toml`), Python `>= 3.11`, Node `22+`, and `pnpm 10` (plus JDK `21` + Gradle `9.7.1` for Kotlin, and macOS 13+ / Swift `5.10` for Swift).

```bash
# 1. Zero-drift verification (IDLs, 4 SDKs, 103 UniFFI exports + redaction, WASM/PK/worker pins, docs, 14 manifests)
python3 idl/verify-idl.py
for s in scripts/upgrade-program.sh scripts/build-mobile-sdks.sh; do bash -n "$s"; done
python3 -m py_compile scripts/build-sbf.py idl/generate-idl.py idl/verify-idl.py
node --check scripts/live-cluster-e2e.mjs

# 2. Rust isolated program manifests, mock programs, audren-cpi, circuits, ceremony & host workspace
cargo check --manifest-path program/Cargo.toml
cargo check --manifest-path program/Cargo.toml --features no-entrypoint
cargo clippy --manifest-path program/Cargo.toml -- -D warnings
cargo clippy --manifest-path program/Cargo.toml --features no-entrypoint -- -D warnings
cargo test --manifest-path program/Cargo.toml
cargo clippy --manifest-path tests/mock-router/Cargo.toml -- -D warnings
cargo clippy --manifest-path tests/mock-hook/Cargo.toml -- -D warnings
cargo clippy --manifest-path tests/mock-cpi-caller/Cargo.toml -- -D warnings
cargo test --manifest-path crates/audren-cpi/Cargo.toml --test golden_wire_conformance
cargo test --manifest-path crates/audren-cpi/Cargo.toml --no-default-features --test golden_wire_conformance
cargo clippy --workspace --tests -- -D warnings
cargo test -p audren-core
cargo test -p audren-circuits --release
cargo run -p audren-circuits --release --bin ceremony -- verify \
  --transcript ceremony/transcript.json \
  --pk crates/audren-circuits/params/audren_joinsplit.pk \
  --vk-rs program/src/vk_generated.rs
cargo test -p audren-client --release --lib
cargo test -p audren-client --release --test conformance_vectors
cargo test -p audren-ffi --release --test conformance_ffi

# 3. TypeScript SDK (local dist/ required by cross_sdk_litesvm & cluster scripts)
pnpm --dir packages/sdk install --frozen-lockfile
pnpm --dir packages/sdk typecheck && pnpm --dir packages/sdk test

# 4. Privacy Relayer & Web UI checks + Wrangler bundle dry-runs (consume published @audren-xyz/sdk from npm)
pnpm --dir apps/relay install --frozen-lockfile
pnpm --dir apps/relay typecheck && pnpm --dir apps/relay test
pnpm --dir apps/relay exec wrangler deploy --dry-run --outdir /tmp/wrangler-relay-dry && rm -rf /tmp/wrangler-relay-dry

pnpm --dir apps/web install --frozen-lockfile
pnpm --dir apps/web check && pnpm --dir apps/web e2e:audit
pnpm --dir apps/web exec wrangler deploy --dry-run --outdir /tmp/wrangler-web-dry && rm -rf /tmp/wrangler-web-dry

# 5. Mobile SDK conformance suites (bindings are already committed; rebuild native libaudren_ffi only)
cargo build -p audren-ffi --release
swift test --package-path packages/swift          # macOS 13+ / Swift 5.10
gradle -p packages/kotlin test --rerun-tasks      # JDK 21 + Gradle 9.7.1 (no wrapper)
```

### When Updating Specific Surfaces

- **Core layouts, instruction tags, PDA seeds, error codes, or `security.json`:**
  ```bash
  python3 idl/generate-idl.py && python3 idl/verify-idl.py
  ```
- **UniFFI exports (`crates/audren-ffi/src/lib.rs`):**
  ```bash
  ./scripts/build-mobile-sdks.sh bindings   # Regenerates Swift & Kotlin bindings + re-applies <REDACTED> overrides
  python3 idl/verify-idl.py
  ```
- **WASM prover (`crates/audren-circuits`):** Follow the exact `--remap-path-prefix` deterministic rebuild and hash/cache-buster pin checklist in [`AGENTS.md`](AGENTS.md#5-deterministic-wasm-prover-rebuild--pin-checklist).
- **On-chain program (`program/`, `tests/mock-router/`, `tests/mock-hook/`, `tests/mock-cpi-caller/`):** Build deterministic sBPFv3 ELFs and run both LiteSVM suites (24 `litesvm_e2e` suites + `cross_sdk_litesvm`, with `packages/sdk` already built above):
  ```bash
  python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy
  python3 scripts/build-sbf.py --manifest-path tests/mock-router/Cargo.toml --sbf-out-dir target/deploy
  python3 scripts/build-sbf.py --manifest-path tests/mock-hook/Cargo.toml --sbf-out-dir target/deploy
  python3 scripts/build-sbf.py --manifest-path tests/mock-cpi-caller/Cargo.toml --sbf-out-dir target/deploy
  cargo test -p audren-client --release --test litesvm_e2e -- --nocapture
  cargo test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture
  ```

## Pull Request Guidelines

- Branch protection on `main` requires all 4 CI jobs (`Zero-Drift & Docs Verification`, `Rust Circuits, sBPFv3, SDK, FFI & Kotlin (Android/JVM)`, `Swift (iOS/macOS) SDK Conformance`, `TypeScript SDK, Relayer & Web App Build`) to pass.
- Keep pull requests focused and include tests for new behavior or bug fixes.
- Never commit private keypairs, local credential directories, `.npmrc` token files, `wrangler.prod.jsonc`, `.dev.vars`, private RPC URLs, or personal Cloudflare account IDs.
- All changes are licensed under [Apache-2.0](LICENSE).
