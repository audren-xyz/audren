# `audren-circuits` (`crates/audren-circuits`)

Frozen **BLS12-381** Groth16 `JoinSplitRedundantForestCircuit` (`27,166` R1CS constraints, `27,146` witnesses, `70` instance variables, `2^15 = 32,768` FFT domain, unified `H = 26` Regular Redundant Binary Forest with `52` pre-accumulated peaks + `17` direct scalars = `69` public inputs, HorizenLabs `POSEIDON2_BLS_3_PARAMS`, `192 B` proof), BGM17 Phase-2 ceremony CLI (`ceremony`), and the deterministic `wasm32-unknown-unknown` `extern "C"` browser/Node prover (`audren_circuits.wasm`, `880,349 B`).

> **Cryptographic Posture:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

## Frozen Artifacts (DO NOT OVERWRITE CASUALLY)

- `params/audren_joinsplit.pk` (`8,105,136 B`, SHA-256 `1ce92006cbe487e55395b194f409496e98abc9f4faf5e7935b31ffcb7747b3f6`) — compressed proving key.
- `packages/sdk/wasm/audren_joinsplit.upk` (`16,210,224 B`, SHA-256 `4a4eb5d81f9d5fef7e02afdbbb14f18be4e2c314cc64723753a2b90a82a0bf09`) — uncompressed proving key for fast single-threaded WASM proving (`~3.7 s` warm, `104.56 MiB` peak linear memory measured).
- `program/src/vk_generated.rs` (`VK_IS_CEREMONY_FROZEN = true`, SHA-256 `4341cc94e0b899b420a1d817b809d478c635215506228ca8ab60b29925d1a622`) — SHA-256 pinned in `ceremony/transcript.json`.

## Build & Verification

```bash
cargo test -p audren-circuits --release

# Bit-for-bit reproducible host-path-free WASM build on Linux amd64 (checked in CI ubuntu-latest;
# macOS arm64 produces a functional local build that differs by 1 byte from Linux amd64):
CARGO_HOME_EFF="${CARGO_HOME:-$HOME/.cargo}"
CARGO_INCREMENTAL=0 RUSTFLAGS="--remap-path-prefix=${CARGO_HOME_EFF}=/cargo --remap-path-prefix=$(pwd)=/audren" \
  cargo build -p audren-circuits --target wasm32-unknown-unknown --release --no-default-features --features wasm
sha256sum target/wasm32-unknown-unknown/release/audren_circuits.wasm
```
