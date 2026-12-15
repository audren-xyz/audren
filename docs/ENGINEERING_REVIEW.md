# Audren Empirical Engineering & Scalability Review

Summary of measured LiteSVM, WebAssembly, and Cloudflare Workers benchmarks for **Audren `v1.0.0`**.

## 1. On-Chain Compute & Capacity

- **Commitment Tree:** Depth `31` (`536,870,912` 4-leaf bundles = `14.7 years` at `100,000` Vault ops/day, `147 years` at `10,000` ops/day).
- **Nullifier Tree (IMT):** Depth `30` (`1,073,741,824` nullifiers = `536,870,912` 2-input spends, exact 1:1 capacity match with zero per-spend rent accounts).
- **Measured sBPFv3 Compute (`audren.so`, `517,600 B`):**
  - `0x13 CardPay`: `94,660 CU` (`93.2%` free)
  - `0x14 CardSwap`: `107,125 CU` (`92.3%` free for DEX routes)
  - `0x09 Transact`: `213,798 CU`
  - `0x0A ExecViaEscrow`: `278,558 CU` (`80.1%` free for Jupiter / Kamino CPI)
  - `0x08 VerifyAndMintTicket`: `1,075,152 CU`
  - `0x0B Exit` (fused verify + WSOL unwrap + optional Gateway fee): `1,125,354 CU`

## 2. Client Proving & Direct Recovery

- **Browser / Node WASM Prover:** `420,792 B` (`0 B` proving key download), verified in Node (`~350–550 ms`) and Chrome (`~926 ms` single-threaded uncached run) producing `~28.6–29.1 KB` `SW128-DB` proofs.
- **24-Bit View-Tag Scanning:** Eliminates `99.999994%` of unrelated memos before decryption, allowing direct `getMultipleAccounts` wallet recovery with zero proprietary indexer.
- **Gateway Edge Footprint:** `@audren-xyz/gateway-cloudflare` bundles to `69.17 KiB` (`25.81 KiB` gzipped) with zero external database and passes full live `wrangler dev` Miniflare conformance.
