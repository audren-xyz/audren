# `packages/sdk/` — `@audren-xyz/sdk` Agent Handbook

Official optional TypeScript ESM SDK (`@audren-xyz/sdk@2.0.0`) exposing `.`, `/prover`, `/idl`, and `/worker`.

## Rules

- Keep `packages/sdk/wasm/audren_prover.wasm` byte-identical to `target/wasm32-unknown-unknown/release/audren_prover.wasm` and `apps/web/public/wasm/audren_prover.wasm`.
- Keep `packages/sdk/src/constants.ts` in step with `crates/audren-core/src/lib.rs` (`AUDREN_ERROR`, `SEEDS`, `MAGIC`, `JUPITER_CPI_EXCLUDED_DEXES` and every integer constant both files name), and `CANONICAL_WASM_BYTES` / `CANONICAL_WASM_SHA256` with the prover binary itself. `python3 idl/verify-idl.py` checks both.
- Never depend on `@noble/curves/bls12-381`, `@noble/curves/bn254`, or any ceremony `.pk`/`.upk` key files.
- Verify with `CI=1 npx --yes pnpm@10 --dir packages/sdk typecheck && CI=1 npx --yes pnpm@10 --dir packages/sdk test` and `python3 idl/verify-idl.py`.
- `test/guide-examples.test.mjs` typechecks every `ts` example of `README.md` and `docs/INTEGRATION_GUIDE.md`. Change the examples together with the API.
- Pass every cluster name through `canonicalClusterName` before it goes into a hash, a key, a cache key or a comparison. The Rust client does the same; a second spelling would give a wallet other claim links and first contacts, which it then cannot find.
- What the program refuses whatever happens, refuse before a proof is made or a card tap is used up. The shared checks are in `src/internal.ts`; `program/src/` decides what belongs there.
