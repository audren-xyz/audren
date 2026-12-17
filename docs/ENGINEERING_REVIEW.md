# Audren Empirical Engineering & Scalability Review

Summary of measured LiteSVM, WebAssembly, and Cloudflare Workers benchmarks for **Audren `v1.0.0`**.

## 1. On-Chain Compute & Capacity

- **Commitment Tree:** Depth `31` (`536,870,912` 4-leaf bundles = `14.7 years` at `100,000` Vault ops/day, `147 years` at `10,000` ops/day).
- **Nullifier Tree (IMT):** Depth `30` (`1,073,741,824` nullifiers = `536,870,912` 2-input spends, exact 1:1 capacity match with zero per-spend rent accounts).
- **Measured sBPFv3 Full-Transaction Compute (`audren.so`, `521,240 B` Docker verifiable ELF, LiteSVM `crates/audren-client/tests/litesvm_e2e.rs`):**
  - `0x13 CardPay`: `89k–114k CU` (`91.9–93.7%` free)
  - `0x14 CardSwap`: `102k–116k CU` (`91.7–92.7%` free for DEX routes)
  - `0x02 Deposit`: `145k–229k CU` (incl. Token-2022 5% transfer-fee path)
  - `0x09 Transact`: `214k–223k CU` (incl. 2-KEM first-contact split)
  - `0x0A ExecViaEscrow`: `217k–284k CU` (incl. 3× Auto-ATA + Token-2022; `~80%` free for Jupiter / Kamino CPI)
  - `0x08 VerifyAndMintTicket`: `1,074,942 CU` (`325k CU` headroom under `1.4M` cap)
  - `0x0B Exit` (fused verify + WSOL unwrap + optional Gateway fee): `1,127,180 CU` (`273k CU` headroom under `1.4M` cap)

## 2. Client Proving & Direct Recovery

- **Browser / Node WASM Prover:** `420,792 B` (`0 B` proving key download), producing `~28.6–29.1 KB` `SW128-DB` proofs (`pow_bits = 20` geometric PoW grinding). Measured ~`260–800 ms` typical on desktop Node/Chrome (`3.1 ms` WASM load, `0.3 ms` verify), with multi-second tail or mobile/throttled-CPU runs; the browser Sandbox runs proving off-thread via Web Worker (`/wasm/prover-worker.js`) so controls stay responsive (live Wallet spend flows currently invoke WASM proving on-thread).
- **24-Bit View-Tag Scanning & Recovery Split:** A 24-bit (3-byte) view tag eliminates `~99.999994%` of unrelated memos before decryption, enabling direct `getMultipleAccounts` wallet recovery with zero proprietary indexer (bandwidth/CPU scale with ledger history). Your recovery seed alone restores spendable Vault balances, incoming notes, spent marks, and Card sweep rights (executing `0x16 EmergencySweepCard` is a signed Solana transaction); an encrypted wallet backup additionally preserves saved outgoing contact channels, receipts, labels, pending operation records, Proof Permissions, and Card signing counters.
- **Gateway Edge Footprint:** `@audren-xyz/gateway-cloudflare` bundles to `147.83 KiB` raw (`50.99 KiB` gzipped, including SIMD-0759 FIPS 204 `ML-DSA-44` TxV2 signing & dynamic `4/8/12 kB` chunking) with zero external database, on-chain SPL/Token-2022 TLV inspection & Jupiter v3 pricing, zero-config `CreateAccountWithSeed` buffers (`3,868 B`, `257 CU` atomic `0x04`), atomic `CreateIdempotent` 3-ATA + `0x0A` Token-2022 5%-fee double-hop settlement (`3,066 B`, `281,880 CU`), idempotent `operationId` reconciliation (`/v1/operations/:id`), and full live `wrangler dev` Miniflare conformance.
