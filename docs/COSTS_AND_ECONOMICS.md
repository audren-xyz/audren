# Audren Costs, Rent & Economics

All figures below are empirically measured against `audren.so` in LiteSVM 0.18.3 (`AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De`). Gateway quotes combine configured Solana fee/rent policy parameters with live or operator-configured asset prices; the `8 kB` and `12 kB` columns reflect planned Solana transaction-size proposals (`SIMD-0742` and follow-on `12 kB`).

## 1. On-Chain Compute & Transaction Count

| Operation | Measured CU (`audren.so`) | TXs Today (`4 kB`) | Planned `8 kB` | Planned `12 kB` (Ed25519 fee-payer) | Permanent Per-Op Rent |
|---|---:|---:|---:|---:|---|
| `0x03 DepositMasp` (0-hash / 1-hash `O(1)`) | `41,822` / `71,940 CU` | `1` | `1` | `1` | Amortized `LeafPage` + `CompactMemoPage` (~`0.00024 SOL`) |
| `0x0F CardPay` (1,024-tap WOTS+) | `48,364 CU` | `1` | `1` | `1` | **`0 lamports`** (`$0` permanent rent!) |
| `0x04 SpendMasp` (`SUITE_1IN_UNION`, worst-case `act_d = 30`) | `1,257,516 CU` | `5` | `2` | `2` | **`$0` nullifier PDA rent**; amortized page rent (~`0.00024 SOL` repeat / `~0.008 SOL` w/ first-contact X-Wing) |
| `0x04 SpendMasp` (`SUITE_1IN_COMPACT`, worst-case `act_d = 30`) | `935,368 CU` | `4` | `2` | **`1`** *(repeat/self)* · `2` *(X-Wing)* | Same amortized page rent |
| `0x04 SpendMasp` (`SUITE_2IN_COMPACT`, worst-case `act_d = 30`) | `1,214,426 CU` | `4` | `2` | `2` | Same amortized page rent |
| `0x0D` + `0x0E` Heavy-DeFi Ticket | `944k–1,258k` + `66.8k–72.6k CU` (`~1.33M CU` free for DEX!) | `5–6` | `3` | `2–3` | `DefiTicket` (`480 B`) refunded on settle/timeout |
| `0x11 CardReclaim` (`576 B` cold-seed) | `~45,000 CU` | `1` | `1` | `1` | Returns remaining balance & excess rent (leaves `16 B` `AUDRCDCL` tombstone) |
| Mode 3 Proof Permissions (`audren-permission/v2`) | Off-chain (`0` on-chain CU) | **`0`** | **`0`** | **`0`** | **`0 lamports`** |

## 2. Why Nullifier Rent Is `$0` Per Spend

Instead of allocating a permanent `~0.001 SOL` PDA per spent nullifier, Audren inserts spent nullifiers into a `256`-shard Depth-30 SHA-256 Indexed Merkle Tree (`ImtShard`, `1,056 B` each, fixed max footprint for the entire epoch) and appends the 32-byte nullifier into a shared sequential `NullifierPage` (`8,256 B` / `256` nullifiers = `32 B` amortized per spend). Ephemeral `ProofBuf` PDAs created by `0x09 WriteProofChunk` are automatically closed back to the fee-payer on settlement (`AUTO_CLOSE_PROOF`), so Gateways require **zero pooled proof-buffer rent lockup**.

## 3. Repeat Contact-Channel Savings (`1,155 B` -> `44 B`)

- **First contact to `@bob`:** Appends `1,155 B` X-Wing mail into `CiphertextPage` (`9,600 B`, 8 mails/page) and establishes a symmetric Contact Channel automatically.
- **Every subsequent payment to `@bob`:** Uses only a `44 B` memo in `CompactMemoPage` (`8,256 B`, `128` memos/page) — cutting default 1-in/2-out amortized page rent by **`~83.4%`** while keeping forward-secure key rotation and `24-bit` view tags (`99.999994%` skip rate).

## 4. Everyday Micropayments via Spending Cards

For recurring small payments (`$5` coffee, tips, point-of-sale), load a disposable `1,024`-tap Spending Card privately from the shielded vault once. Every tap thereafter settles in a single Solana transaction, costs only the Solana base transaction fee (`~0.000005 SOL` + optional priority/gateway fee, `0` permanent pool rent), signs in **`0.157 ms`** in browser/mobile WASM, and returns all remaining balance plus excess rent (above the permanent `16 B` tombstone) to your configured reclaim destination on `0x11 CardReclaim`.
