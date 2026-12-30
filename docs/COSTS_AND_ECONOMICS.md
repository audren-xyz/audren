# Audren Costs, Rent & Economics

All figures below are empirically measured against `audren.so` in LiteSVM 0.18.3 (`AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt`). Gateway quotes combine configured Solana fee/rent policy parameters with live or operator-configured asset prices; the `8 kB` column reflects `SIMD-0742`, which Solana has merged but not activated; the `12 kB` column shows what a larger limit would change, and no such proposal is accepted.

## 1. On-Chain Compute & Protocol Transaction Count

The table below lists **protocol execution transactions** (as relayed by a Gateway or signed by a native keypair). When using **direct browser self-pay** without a Gateway, the web app streams proofs in `3,600 B` chunks (`0 B` inline tail so every chunk fits safely inside `4,096 B` Solana Tx v1) and adds two temporary wallet-orchestration transactions (funding a disposable session signer with a refundable temporary SOL advance—starting at `0.070 SOL` 1-in, `0.105 SOL` 2-in, or `0.095–0.125 SOL` swap and scaled automatically from live RPC rent whenever page/shard rollovers are needed—and sweeping all unused SOL back afterward) so browser wallet extensions only ask for one approval instead of multiple popups (`8` transactions total for 1-in / `10` transactions for 2-in before any one-time account setup).

| Operation | Measured CU (`audren.so`) | Today (`4 kB` Ed25519) | Planned `8 kB` (Ed25519 / `ML-DSA-44`) | If `12 kB` (Ed25519 / `ML-DSA-44`) | Permanent Per-Op Rent |
|---|---:|---:|---:|---:|---|
| `0x03 DepositMasp` (at most 1 hash, `O(1)`) | `42k–74k CU` | `1` | `1` / `1` | `1` / `1` | Amortized `LeafPage` + `CompactMemoPage` (~`0.00025 SOL`) |
| `0x0F CardPay` (1,024-tap WOTS+) | `~50k CU` | `1` | `1` / `1` | `1` / `1` | **`0 lamports`** (no permanent rent) |
| `0x12 CardSwap` (SPL/T22 WOTS+ DEX swap / `+0x04` atomic re-shield) | `58k` / `109k–138k CU` (`~1.26M–1.34M CU` free) | `1` | `1` / `1` | `1` / `1` | **`0 lamports`** plain; amortized `LeafPage` + `CompactMemoPage` when `CARD_FLAG_RE_SHIELD = 0x04` |
| `0x04 SpendMasp` (`SUITE_1IN_UNION`, worst-case `act_d = 30`) | `1,214k–1,260k CU` | `5` | `2` / `4` | `2` / `2` | **`$0` nullifier PDA rent**; default 1-in/2-out amortized page rent at `2,575 lpb` (`~0.00059 SOL` / `590,322` lamports repeat Contact Channel vs `~0.00355 SOL` / `3,552,859` lamports first-contact X-Wing = **`83.38%`** reduction) |
| `0x05 ExecViaEscrowMasp` (1-step DeFi escrow CPI) | `1,286k–1,354k CU` | `5` | `3` / `4` | `2` / `2` | `ProofBuf` refunded; amortized output `LeafPage` + `CompactMemoPage` |
| `0x13` + `0x14` Resumable (`SUITE_2IN_UNION`, 2-in merge/pay, `2× act_d = 30`) | TX A `1,159k–1,163k` · TX B `812k–846k CU` | `7` | `5` / `7` | `4` / `5` | `~0.00067 SOL` (`674,654` lamports) repeat Contact Channel vs `~0.00364 SOL` (`3,637,191` lamports) first-contact X-Wing (`2×` `32 B` `NullifierPage` slots; `ProofBuf` + `ProofState` rent refunded) |
| `0x0D` + `0x0E` Heavy-DeFi Ticket | `1,250k` + `61k–99k CU` (`~1.3M CU` free for the router) | `6` | `3` / `5` | `3` / `3` | `DefiTicket` (`544 B`) refunded on settle/refund |
| `0x11 CardReclaim` (`576 B` cold-seed) | `35k–59k CU` (`~35k` SOL; `48k–59k` SPL/T22) | `1` | `1` / `1` | `1` / `1` | Returns remaining balance & excess rent (leaves `16 B` `AUDRCDC2` tombstone) |
| `0x16 PinCheckpoint` (permissionless) | `5.4k–5.8k CU` | `1` | `1` / `1` | `1` / `1` | **`0 lamports`** (in-place ring overwrite) |
| `0x17 FoldNullifiers` (permissionless, up to 3 spends per transaction) | `20k CU` + `18.5k` per further spend | `1` | `1` / `1` | `1` / `1` | **`0 lamports`** |
| Mode 3 Proof Permissions (`audren-permission/v2`) | Off-chain (`0` on-chain CU) | **`0`** | **`0`** | **`0`** | **`0 lamports`** |

## 2. Why Nullifier Rent Is `$0` Per Spend

Instead of allocating a permanent `~0.001 SOL` PDA per spent nullifier, Audren inserts spent nullifiers into `64` shards (`ImtShard`, `3,072 B` each: a Depth-30 SHA-256 Indexed Merkle Tree with its last `32` roots and claims; fixed footprint for the entire epoch) and appends the 32-byte nullifier into a shared sequential `NullifierPage` (`8,256 B` / `256` nullifiers = `32 B` amortized per spend). Ephemeral `ProofBuf` and `ProofState` PDAs created during proof verification are automatically closed back to the fee-payer on settlement (`0x04`/`0x05`/`0x0D`/`0x14`), so Gateways require **zero persistent proof-buffer rent lockup**.

### Who pays for a ledger page

The per-payment figures above are each payment's share of a page. On chain, the whole rent is paid by whoever opens the page, and it is permanent: about `0.022 SOL` for a `LeafPage`, `CompactMemoPage` or `NullifierPage`, `0.025 SOL` for a `CiphertextPage`, `0.008 SOL` for an `ImtShard` (`64` per epoch). Opening one is permissionless (`0x07`, `0x08`, `0x0B`, or inside the settlement that needs it).

- **Through a Gateway:** the Gateway opens pages, collects each payment's share in its fee, and covers the difference from a daily allowance. Once most of that allowance is used, the quote for a payment that is the first to need a page includes its rent (`ledgerOpenRentLamports`), and the wallet shows the fee before you confirm.
- **Direct Self-Pay:** the payment that needs a new page opens it and pays its rent. The wallet includes it in the SOL it asks for.

Deposits do not pay a share, so someone who makes many small deposits with first-contact mails can fill `CiphertextPage`s cheaply and make others open new ones. That raises costs; it puts no funds at risk.

## 3. Repeat Contact-Channel Savings (`1,166 B` -> `55 B`)

- **First contact to `@bob`:** Appends `1,166 B` X-Wing mail (carrying an encrypted 88-bit `inv_ref`) into `CiphertextPage` (`9,600 B`, 8 mails/page) and establishes a symmetric Contact Channel automatically.
- **Every subsequent payment to `@bob`:** Uses only a `55 B` memo (which also carries the encrypted `inv_ref`, at no extra rent) inside the fixed `64 B` slot of `CompactMemoPage` (`8,256 B`, `128` memos/page) — cutting default 1-in/2-out amortized page rent by **`~83.4%`** with the same `24-bit` view tags (`99.999994%` skip rate).

## 4. Everyday Micropayments via Spending Cards

For recurring small payments (`$5` coffee, tips, point-of-sale), load a disposable `1,024`-tap Spending Card privately from the shielded vault once. Each active card taps exclusively from one device with durable storage and Web Locks (`1,161 B` base legacy / `1,173 B` v1+CU SOL tap; `1,272 B` token v1 tap with CU limit / `1,280 B` with priority fee; without a Gateway, the web wallet adds one transaction that funds a temporary signer for a token tap and one that returns the rest), costs only the Solana base transaction fee (`~0.000005 SOL` + optional priority/gateway fee, `0` permanent pool rent), signs in **`0.157 ms`** in browser/mobile WASM, and on `0x11 CardReclaim mode=0` (`576 B` stateless cold-seed signature inside a `578 B` instruction) sweeps remaining balance to immutable `reclaim_dest` (for SOL, remaining balance + excess PDA rent above `16 B` tombstone rent; for SPL/Token-2022, remaining token proceeds minus applicable Token-2022 transfer fees while excess ATA and Card PDA rent refund to the reclaim instruction payer `accounts[0]`, retaining `16 B` tombstone rent).

## 5. Gateway (`gateway.audren.xyz`) vs Direct Self-Pay Comparison

| User Flow | Gateway (`gateway.audren.xyz`, default 5% margin) | Direct Self-Pay (Zero Gateway) | Privacy Tradeoff |
|---|---|---|---|
| **Private Send (`0x04` / `0x13`+`0x14`)** | Quoted token/SOL fee (base TXs + amortized page/KEM rent + 5% margin + `ledgerOpenRentLamports` if >75% daily allowance used); `5 TX` (1-in) / `7 TX` (2-in). | Solana base/priority fees + full rent of any newly opened page/shard (`0` token fee); native `5`/`7 TX`, browser `8`/`10 TX` (refundable `>= 0.070`/`0.105 SOL` temp advance). | Token-fee Gateway hides your SOL wallet as fee payer, but exposes fee mint/amount/ATA on-chain + Gateway sees IP/timing. Direct Self-Pay (or `$0` sponsored Gateway) hides the payment asset, while Direct Self-Pay reveals your SOL fee-payer wallet. |
| **Claim Links (`audb1…`)** | Funding same as repeat Private Send (`5`/`7 TX`); redeeming works for **0-SOL** recipients (fee deducted from claimed note). | Funding & redeeming pay SOL gas (`5`/`7` native; `8`/`10` browser); recipient receives 100% of note amount. | Same as Private Send (fee mint visible on token-fee Gateway; SOL fee payer visible on Direct Self-Pay). |
| **Spending Card (`0x0F` / `0x12`)** | **`$0` user fee** up to `100` free taps/Card/UTC day (unless `0x0F` opens a missing recipient ATA, which requires a quoted token fee). `0x12` is `$0` against the 100/day cap (`computeUnitLimit` defaults to `300k`—pass higher for multi-hop DEX routes). Always **`1 TX`**. | SOL base/priority fee (+ recipient ATA rent if missing). Native `1 TX`; browser `0x0F` is **`1 TX`** for Native SOL (`1,161 B`) vs **`3 TX`** for SPL/Token-2022 (`1,272 B` > `1,232 B`, same `3 TX` fund + execute + sweep for browser `0x12`). | Card balance, merchant/router, amount, token, and `reclaim_dest` are public either way; Gateway hides only the SOL fee payer. |
| **Private DeFi (`0x05` / `0x0D`–`0x0E`)** | Quoted token/SOL fee + `DefiTicket` rent upfront on `0x0D` (no second fee on `0x0E`); Gateway auto-refunds expired `0x0E mode=1` tickets. `5`/`6 TX`. | SOL gas + any missing page/shard/ATA rent (`DefiTicket` rent goes to whoever sends the settlement or the timeout refund). Native `5`/`6 TX`; browser `8`/`9 TX` (`+1` chunk TX from `3,600 B` `0`-tail chunking + `2` session-signer orchestration TXs, `0.095–0.125 SOL` refundable temp advance). | Escrow PDA, router, pair, amounts, and timing are public either way; Gateway prevents linking your SOL fee-payer wallet. |
| **Withdraw (Partial / Full Exit)** | Quoted token/SOL fee (+ missing ATA rent); full exit deducts fee from payout, enabling **0-SOL fresh-wallet** exits. `5`/`7 TX`. | SOL gas + any missing ATA/page/shard rent; recipient gets 100% of withdrawn amount (minus any T22 transfer fee). `5`/`7` native; `8`/`10` browser. | Destination address, asset, and amount are public either way; Gateway avoids linking a fresh recipient wallet to an existing SOL fee payer. |
