# `packages/sdk/` — `@audren-xyz/sdk` Agent Handbook

Official optional TypeScript ESM SDK (`@audren-xyz/sdk@1.10.8`) exposing `.`, `/prover`, `/idl`, and `/worker`.

## Rules

- Keep `packages/sdk/wasm/audren_prover.wasm` byte-identical to `target/wasm32-unknown-unknown/release/audren_prover.wasm` and `apps/web/public/wasm/audren_prover.wasm`.
- Keep `packages/sdk/src/constants.ts` (`AUDREN_ERROR`, `SEEDS`, `MAGIC`, `DOM`, `CANONICAL_WASM_BYTES`, `CANONICAL_WASM_SHA256`, `JUPITER_CPI_EXCLUDED_DEXES`) synced 1-to-1 with `crates/audren-core/src/lib.rs`.
- Never depend on `@noble/curves/bls12-381`, `@noble/curves/bn254`, or any ceremony `.pk`/`.upk` key files.
- Verify with `CI=1 npx --yes pnpm@10 --dir packages/sdk typecheck && CI=1 npx --yes pnpm@10 --dir packages/sdk test` and `python3 idl/verify-idl.py`.
