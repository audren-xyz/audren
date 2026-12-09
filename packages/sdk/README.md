# `@audren-xyz/sdk` (`v2.0.0`) — Audren v2 TypeScript SDK

Official Apache-2.0 TypeScript ESM SDK for Audren v2 (`PROTOCOL_VERSION = 2`, Program ID `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`) — zero BN254 across every export, lockfile entry, and WASM binary.

> **Cryptographic Posture:** Zero BN254 in Audren v2, hash-based note ownership, hybrid PQ confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. See [`docs/CRYPTOGRAPHIC_RESPONSE.md`](../../docs/CRYPTOGRAPHIC_RESPONSE.md).

## Subpath Exports

- **`@audren-xyz/sdk`** (`"sideEffects": false`, zero WASM): Keys, hybrid PQ **X-Wing** (`draft-connolly-cfrg-xwing-kem-11`), dual Bech32m `aud1...` / `audpq1...` addresses, `audren:` payment URIs, `audren-bearer/v2` portable bearer notes with PQ-symmetric memos, HorizenLabs `Poseidon2(t=3)` over BLS12-381 `Fr`, unified `H = 26` `RedundantForest`, all 18 `audren_pq1_*` PDAs & 14 `AUDQ*` decoders, 10 instruction builders (`0x10..=0x19`), `CompactWalletStore` + `authenticateNotesWithFvk` + `syncCompactWalletStoreRpc`, `AudrenSwapRouter` (Jupiter/DFlow/OKX/Titan/Bedrock/bloXroute), `AudrenGatewayClient`, Solana Transaction v1 (`0x81`), and pure-JS `@noble/curves/bls12-381` Mode 3 `verifyThresholdBalanceProofCrypto` / `verifyThresholdBalanceProofEndToEnd` / `verifyPortfolioHoldingsEndToEnd` (zero WASM).
- **`@audren-xyz/sdk/prover`**: Single-threaded BLS12-381 WASM Groth16 prover (`audren_circuits.wasm` `880 KiB` + uncompressed `audren_joinsplit.upk` `16.2 MB` / compressed `.pk` `8.1 MB`, ~3.7 s warm / 104.6 MiB peak linear memory measured, SHA-256 verification enabled by default, automatic WASM linear-memory zeroization).
- **`@audren-xyz/sdk/worker`**: Dedicated browser Web Worker prover client (`createBrowserProverClient`).
- **`@audren-xyz/sdk/idl`**: Auto-generated `AUDREN_CODAMA_IDL` (Codama v1.8.0) and `AUDREN_ANCHOR_IDL` (Anchor v0.30+).

## Install & Verify

```bash
npm install @audren-xyz/sdk@2.0.0
```

```bash
CI=1 npx --yes pnpm@10 --dir packages/sdk install --frozen-lockfile
CI=1 npx --yes pnpm@10 --dir packages/sdk typecheck && CI=1 npx --yes pnpm@10 --dir packages/sdk test
```
