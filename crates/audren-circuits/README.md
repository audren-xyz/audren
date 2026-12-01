# `audren-circuits`

Frozen BN254 Groth16 `JoinSplit4AryCircuit` (`17,861` R1CS constraints, `2^15 = 32,768` FFT domain, 4-ary Depth-20 global MASP, 16-lane-capable, `192 B` proof), BGM17 Phase-2 ceremony tooling, and the `wasm32-unknown-unknown` `extern "C"` browser/Node prover (`audren_circuits.wasm`).

## Frozen Circuit & Ceremony Rules

- **Do NOT alter circuit constraints** (`src/joinsplit.rs`, `src/merkle.rs`, `src/note.rs`, `src/poseidon.rs`) without running a brand-new BGM17 Phase-2 ceremony and coordinated on-chain program upgrade (see [`ceremony/README.md`](../../ceremony/README.md)).
- **Frozen Proving Key:** `params/audren_joinsplit.pk` (`3,927,280 B`, SHA-256 `2b22603e466c79b6710e01898dc8b458b09a3ee905b25db996f0c59e76187ee4`), mirrored byte-identically into `packages/sdk/wasm/audren_joinsplit.pk` and `apps/web/public/wasm/audren_joinsplit.pk`, pinned by `CANONICAL_PK_BYTES` / `CANONICAL_PK_SHA256` in `src/lib.rs` and enforced by `idl/verify-idl.py`.
- **`gen_vk` / `ceremony export` footgun:** `program/src/vk_generated.rs` is SHA-256 pinned in `ceremony/transcript.json` (`vk_generated_rs_sha256`). Do **not** run `gen_vk` or `ceremony export` against the current ceremony — it overwrites the frozen v1.2.0 header string and breaks `ceremony verify` and `idl/verify-idl.py`. (`gen_vk --dump-ts-poseidon [out_path]` writes Circom BN254 Poseidon constants directly to disk — defaulting to `packages/sdk/src/poseidon-constants.ts` — and leaves `vk_generated.rs` untouched.)

## Source & Binary Map

- `src/lib.rs` — Public proving/verifying API, `CANONICAL_PK_BYTES`/`CANONICAL_PK_SHA256`, exact `4,611 B` binary witness decoder -> `384 B` proof output ABI (`192 B` proof + `nf0`/`nf1`/`cm0`/`cm1`/`cm2`/`public_input_hash`), and `wasm32` `extern "C"` exports (`wasm_load_pk_compressed`, `wasm_prove_joinsplit`, etc.; returns `rc = -6` on unsatisfied R1CS witness).
- `src/joinsplit.rs`, `src/merkle.rs`, `src/note.rs`, `src/poseidon.rs` — R1CS circuit gadgets & Circom BN254 Poseidon.
- `src/solana_export.rs` — Exports Groth16 VK into `groth16-solana` `alt_bn128` byte layout.
- `src/bin/ceremony.rs` — BGM17 Phase-2 CLI (`init`, `contribute`, `beacon`, `verify`, `export`).
- `src/bin/gen_vk.rs` — VK codegen & `--dump-ts-poseidon` utility.

## Deterministic Host-Path-Free WASM Prover Build

CI enforces bit-for-bit equality against a fresh host-path-free build on Rust `1.97.1` (`--no-default-features --features wasm` disables `parallel`, and `--remap-path-prefix` strips local paths):

```bash
rustup target add wasm32-unknown-unknown
CARGO_HOME_EFF="${CARGO_HOME:-$HOME/.cargo}"
CARGO_INCREMENTAL=0 RUSTFLAGS="--remap-path-prefix=${CARGO_HOME_EFF}=/cargo --remap-path-prefix=$(pwd)=/audren" \
  cargo build -p audren-circuits --target wasm32-unknown-unknown --release --no-default-features --features wasm

cp target/wasm32-unknown-unknown/release/audren_circuits.wasm packages/sdk/wasm/audren_circuits.wasm
cp target/wasm32-unknown-unknown/release/audren_circuits.wasm apps/web/public/wasm/audren_circuits.wasm
sha256sum packages/sdk/wasm/audren_circuits.wasm
```

Whenever the compiled WASM digest changes, update `CANONICAL_WASM_BYTES`, `CANONICAL_WASM_SHA256`, and the WASM `?v=<wasm-sha256-8>` query pins across the 5 WASM pin sites (`packages/sdk/src/constants.ts`, `apps/web/public/wasm/prover-worker.js`, `apps/web/lib/audren-prover.ts`, `apps/web/scripts/e2e-full-audit.ts`, `apps/web/scripts/e2e-web-ui.ts`) plus `apps/web/public/llms-full.txt`, then recompute the first 8 hex chars of `SHA-256(apps/web/public/wasm/prover-worker.js)` and update `PROVER_WORKER_URL` `?v=` in `apps/web/lib/prover-worker-client.ts`, rebuild `packages/sdk`, and run `python3 idl/verify-idl.py`.

## Verification

```bash
cargo test -p audren-circuits --release
cargo run -p audren-circuits --release --bin ceremony -- verify \
  --transcript ceremony/transcript.json \
  --pk crates/audren-circuits/params/audren_joinsplit.pk \
  --vk-rs program/src/vk_generated.rs
```
