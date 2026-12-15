# Audren Empirical Engineering & Scalability Review

Summary of measured LiteSVM, WebAssembly, and Cloudflare Workers benchmarks for **Audren `v1.0.0`**.

## 1. On-Chain Compute & Capacity

- **Commitment Tree:** Depth `31` (`536,870,912` 4-leaf bundles = `14.7 years` at `100,000` Vault ops/day, `147 years` at `10,000` ops/day).
- **Nullifier Tree (IMT):** Depth `30` (`1,073,741,824` nullifiers = `536,870,912` 2-input spends, exact 1:1 capacity match with zero per-spend rent accounts).
- **Measured sBPFv3 Compute (`audren.so`, `520,840 B`):**
  - `0x13 CardPay`: `~89k–114k CU` (`91.9–93.7%` free)
  - `0x14 CardSwap`: `~109k–116k CU` (`91.7–92.2%` free for DEX routes)
  - `0x09 Transact`: `213,822 CU`
  - `0x0A ExecViaEscrow`: `282,412 CU` (`79.8%` free for Jupiter / Kamino CPI)
  - `0x08 VerifyAndMintTicket`: `1,075,122 CU`
  - `0x0B Exit` (fused verify + WSOL unwrap + optional Gateway fee): `1,126,082 CU`

## 2. Client Proving & Direct Recovery

- **Browser / Node WASM Prover:** `420,792 B` (`0 B` proving key download), verified in Node (`~350–550 ms`) and Chrome (`~490–930 ms` single-threaded) producing `~28.6–29.1 KB` `SW128-DB` proofs.
- **24-Bit View-Tag Scanning:** Eliminates `99.999994%` of unrelated memos before decryption, allowing direct `getMultipleAccounts` wallet recovery with zero proprietary indexer.
- **Gateway Edge Footprint:** `@audren-xyz/gateway-cloudflare` bundles to `109.88 KiB` raw (`~37.9 KiB` gzipped) with zero external database, on-chain SPL/Token-2022 TLV inspection & Jupiter v3 pricing, zero-config `CreateAccountWithSeed` buffers (`3,868 B`, `257 CU` atomic `0x04`), atomic `CreateIdempotent` 3-ATA + `0x0A` Token-2022 5%-fee double-hop settlement (`3,066 B`, `281,880 CU`), idempotent `operationId` reconciliation (`/v1/operations/:id`), and full live `wrangler dev` Miniflare conformance.
