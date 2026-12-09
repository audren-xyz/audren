# Contributing to Audren

Thank you for your interest in contributing to Audren v2 (`v2.0.0`). Every pull request is verified automatically in CI across on-chain program layouts, IDLs, the **Artifact-Level Zero-BN254 CI Gate**, all 4 SDKs, relayer policy, web zero-slop/SEO gates, and documentation.

## Before You Start

1. Read [`AGENTS.md`](AGENTS.md) for workspace boundaries, frozen BLS12-381 artifacts, pinned toolchains, and operational rules.
2. Read [`ARCHITECTURE.md`](ARCHITECTURE.md) and [`program/AGENTS.md`](program/AGENTS.md) if your change touches `program/`, `crates/audren-core/`, or `crates/client/`.
3. Read [`apps/web/AGENTS.md`](apps/web/AGENTS.md) before editing landing/vault UI or copy (CI enforces strict zero-slop typography, HTML, SEO, and WASM/UPK cache-buster gates).
4. For standalone Audren Gateway v1 (`audren-gateway/v1`) features, hooks, or conformance tests, contribute directly to [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway). Read [`apps/relay/AGENTS.md`](apps/relay/AGENTS.md) before editing the bundled multi-cluster worker in `apps/relay/`.
5. For security vulnerabilities, **do not** open a public issue or pull request — follow [`SECURITY.md`](SECURITY.md) (`security@audren.xyz`).

## Local Verification Checklist (Cold-Start Order)

Requires Rust `1.97.1` (`rust-toolchain.toml`), Python `>= 3.11`, Node `22+`, and `pnpm 10` (plus JDK `21` + Gradle `9.7.1` for Kotlin, and macOS 13+ / Swift `5.10` for Swift).

```bash
# 1. Zero-drift + Artifact-Level Zero-BN254 verifier & script syntax checks
python3 idl/verify-idl.py
for s in scripts/upgrade-program.sh scripts/build-mobile-sdks.sh; do bash -n "$s"; done
python3 -m py_compile scripts/build-sbf.py idl/generate-idl.py idl/verify-idl.py
node --check scripts/live-cluster-e2e.mjs

# 2. Rust isolated program manifests, mock programs, audren-cpi, circuits & host workspace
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
cargo test -p audren-client --release --lib
cargo test -p audren-client --release --test conformance_vectors
cargo test -p audren-ffi --release --test conformance_ffi

# 3. TypeScript SDK, Relay & Web
CI=1 npx --yes pnpm@10 --dir packages/sdk install --frozen-lockfile
CI=1 npx --yes pnpm@10 --dir packages/sdk typecheck && CI=1 npx --yes pnpm@10 --dir packages/sdk test
CI=1 npx --yes pnpm@10 --dir apps/relay install --frozen-lockfile
CI=1 npx --yes pnpm@10 --dir apps/relay typecheck && CI=1 npx --yes pnpm@10 --dir apps/relay test
CI=1 npx --yes pnpm@10 --dir apps/web install --frozen-lockfile
CI=1 npx --yes pnpm@10 --dir apps/web check && CI=1 npx --yes pnpm@10 --dir apps/web e2e:audit

# 4. Mobile SDK conformance suites
cargo build -p audren-ffi --release
swift test --package-path packages/swift
gradle -p packages/kotlin test --rerun-tasks

# 5. Deterministic sBPFv3 ELFs & full LiteSVM + Cross-SDK suites
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --features test-vk-rotation --sbf-out-dir target/deploy-vk-rot
python3 scripts/build-sbf.py --manifest-path tests/mock-router/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-hook/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-cpi-caller/Cargo.toml --sbf-out-dir target/deploy
cargo test -p audren-client --release --test litesvm_e2e -- --nocapture
cargo test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture
```

## Pull Request Guidelines

- Branch protection on `main` requires all 4 CI jobs to pass.
- Never commit private keypairs, local credential directories, `.npmrc` token files, `wrangler.prod.jsonc`, `.dev.vars`, private RPC URLs, or personal Cloudflare account IDs.
- All changes are licensed under [Apache-2.0](LICENSE).
