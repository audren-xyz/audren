# Audren Real-World Costs, Rent & Unit Economics

> **Radical Honesty & Empirical Basis:** Every figure below is measured directly against the live Solana Mainnet program (`AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De`), live Mainnet RPC `getMinimumBalanceForRentExemption` (`2,575` lamports/byte under `SIMD-0437-3`), live `https://gateway.audren.xyz/v1/quote` responses (measured 2026-12-17 at implied `SOL ≈ $57.03`), and LiteSVM execution against the exact OtterSec-verified Docker Mainnet binary (`521,240 B`, raw SHA-256 `ca65d4e21c015a9177b859d5c474004ec4f68592783980c4091eb8cdf23dc072`, `solana-verify` hash `a4c22d59c87d652f9f8257f0e932bda14063df7ae3436317fe284934f91eb9d6`). USD equivalents float with the SOL price; lamport counts and page capacities are protocol constants.

---

## 1. Exact On-Chain Rent Schedule (Solana Mainnet, `2,575` lamports/byte)

Solana charges `getMinimumBalanceForRentExemption(bytes)` whenever a new account is created (`329,600` lamports base overhead + `2,575` lamports/byte). Some accounts are **100% refundable** when closed, some are **shared/amortized** across dozens or hundreds of operations, and a few are **permanent** by design.

| Account | Size | Mainnet Rent (lamports) | Mainnet Rent (SOL) | Approx. USD (@ `$57/SOL`) | Lifecycle & Refundability |
|---|---:|---:|---:|---:|---|
| `VaultGuard` (`AUDRGRD0`) | `48 B` | `453,200` | `0.000453` | `$0.026` | Permanent per guarded mint (optional; unguarded mints work permissionlessly) |
| **`CardState` (`AUDRCARD`)** | `128 B` | **`659,200`** | **`0.000659`** | **`$0.038`** | **Permanent tombstone** (`next_q = 1024`, `rec_hash = 0` on close) — **NOT refunded**; prevents PDA recreation & LMS replay |
| **SPL / Token-2022 ATA** | `165 B` | **`754,475`** | **`0.000754`** | **`$0.043`** | **100% refundable on close** (`0x15` returns to `rent_dst`; `0x16` wraps & shields directly back into owner's Vault!) |
| `VerifiedTicket` (`AUDRTCKT`) | `360 B` | `1,256,600` | `0.001257` | `$0.072` | **100% refundable** automatically when consumed by `0x09`/`0x0A` (or after 300 slots via `0x0D`) |
| `KemKeyRegistry` (`AUDRKREG`) | `1,224 B` | `3,481,400` | `0.003481` | `$0.199` | One-time optional registration for short `aud1…` addresses (`0` lamports if using full `audpq1…` addresses) |
| `PoolState` (`AUDRPOOL`) | `8,384 B` | `21,918,400` | `0.021918` | `$1.250` | One-time singleton pool account (already created on Mainnet & Devnet) |
| **`CompactLedgerPage` (`AUDRLEDG`)** | `10,240 B` | `26,697,600` | `0.026698` | `$1.522` | Shared permanent page — amortized across `50–182` operations (see §2) |
| **`KemPage` (`AUDRKEMP`)** | `10,240 B` | `26,697,600` | `0.026698` | `$1.522` | Shared permanent page — **9 X-Wing capsules/page (`2,966,400` lamports = `0.002966 SOL` each)**; **0 B on repeat sends & Claim Links!** |
| `ProofBuffer` (`AUDRPBUF`) | `36,048 B` | `93,153,200` | `0.093153` | `$5.312` | **100% refundable** via `0x0C CloseProofBuf` (Direct Self-Pay auto-closes; Gateways reuse a pooled buffer) |
| `CommittedProofBuffer` (`AUDRCBUF`) | `36,432 B` | `94,142,000` | `0.094142` | `$5.369` | **100% refundable** via `0x0C CloseProofBuf` |

---

## 2. Shared Page Amortization (`CompactLedgerPage` & `KemPage`)

Both `CompactLedgerPage` and `KemPage` are `10,240 B` (`16 B` header + `10,224 B` framed records). Permissionless `0x03 OpenPage` unlocks at `75%` fill (`7,684 B`), or the transaction crossing the page boundary auto-opens the next page atomically.

| Record Type | Framed Size | Records / Page | Amortized Page Rent (lamports) | Amortized Page Rent (SOL) | Approx. USD (@ `$57/SOL`) |
|---|---:|---:|---:|---:|---:|
| `0x02 Deposit` (`1` note, `21 B` memo, no KEM) | `56 B` | `182` | `146,690` | `0.000147` | `$0.0084` |
| `0x0B Exit` (whole-note withdrawal) | `67 B` | `152` | `175,643` | `0.000176` | `$0.0100` |
| `0x09 Transact` (`1` output, `0` KEM — self-merge / Claim Link sweep) | `113 B` | `90` | `296,640` | `0.000297` | `$0.0169` |
| `0x09 Transact` / `0x0A ExecViaEscrow` (`2` outputs, `0` KEM — repeat contact / Claim Link fund / swap) | `158 B` | `64` | `417,150` | `0.000417` | `$0.0238` |
| `0x09 Transact` (`3` outputs, `0` KEM) | `203 B` | `50` | `533,952` | `0.000534` | `$0.0304` |
| **`KemPage` X-Wing Capsule (first contact ONLY)** | **`1,131 B`** | **`9`** | **`2,966,400`** | **`0.002966`** | **`$0.1692`** |

> **Why First Contact vs Repeat Contact Matters So Much:** The `1,120 B` hybrid post-quantum X-Wing ciphertext is written to `KemPage` **once per sender→recipient relationship**. Every subsequent private transfer over that Contact Channel — and every **Portable Bearer Claim Link (`audb1…`)** — writes `0 B` to `KemPage` and only `13 B` to `CompactLedgerPage`, cutting Gateway settlement cost by **86.0%** (`$0.2065 → $0.0289`).

---

## 3. Complete Operation Cost Table (Direct Self-Pay vs Live Mainnet Gateway)

Audren is a **neutral protocol**: every operation works either **Direct Self-Pay** (your wallet signs & pays Solana fees directly; zero Gateway fee, your fee-payer wallet address is public) OR via any **permissionless Gateway** (you pay in the shielded token; Gateway hides your fee-payer wallet and smooths out page-boundary rent).

| Operation | TX Count | Measured CU (LiteSVM / Mainnet) | Direct Self-Pay Net Cost (Typical / Page Boundary) | Live Mainnet Gateway Quote (`gateway.audren.xyz`, 2026-12-17) | Refundable Temp Deposit (Self-Pay) |
|---|---:|---:|---|---|---|
| **Shield (`0x02 Deposit`, no KEM)** | `1` | `145k–229k` | `5,000` lamports (`$0.0003`) · `+0.0267 SOL` on `1/182` page rollover (+`0.000754 SOL` once per brand-new mint's Vault ATA) | Self-paid (`0x02` is direct from public wallet) | `0` |
| **Register Short Address (`0x0E RegisterKemKey`)** | `1` | `~22k` | `3,486,400` lamports (`0.00349 SOL` / `$0.199`, one-time optional) | Self-paid | `0` |
| **Private Send — First Contact (`0x09`, `2-out, kem=1`)** | `9–10` | `1,076k` (`0x08`) + `214k` (`0x09`) | `~50k` lamports (`$0.0029`) · `+0.0267 SOL` on `1/9` `KemPage` or `1/64` `LedgerPage` rollover | **`$0.2065`** (`206,504` µUSDC / `3,620,977` lamports = `65k` base + `417k` ledger + `2,966k` KEM + 5%) | `0.0932 SOL` buffer + `0.0013 SOL` ticket (100% auto-refunded) |
| **Private Send — Repeat Contact (`0x09`, `2-out, kem=0`)** | `9–10` | `1,076k` (`0x08`) + `199k` (`0x09`) | `~50k` lamports (`$0.0029`) · `0` KEM rollover (`1/64` `LedgerPage` only) | **`$0.0289`** (`28,872` µUSDC / `506,257` lamports = `65k` base + `417k` ledger + `0` KEM + 5%) — **86.0% cheaper** | `0.0932 SOL` + `0.0013 SOL` (100% refunded) |
| **Private Send — 2 New Strangers + Change (`0x09`, `3-out, kem=2`)** | `10` | `1,076k` (`0x08`) + `218k` (`0x09`) | `~55k` lamports (`$0.0031`) · `2/9` `KemPage` exposure | **`$0.3911`** (`391,130` µUSDC / `6,858,339` lamports = `65k` base + `534k` ledger + `5,933k` KEM + 5%) | `0.0932 SOL` + `0.0013 SOL` (100% refunded) |
| **Fund Bearer Claim Link (`audb1…`) from Vault (`0x09`, `2-out, kem=0`)** | `9–10` | `1,076k` (`0x08`) + `199k` (`0x09`) | `~50k` lamports (`$0.0029`) · **`0 B` KEM** | **`$0.0289`** (`28,872` µUSDC / `506,257` lamports) — **0 B `KemPage` rent!** | `0.0932 SOL` + `0.0013 SOL` (100% refunded) |
| **Claim Bearer Link Privately into Vault (`0x09`, `1-out, kem=0`)** | `9–10` | `1,076k` (`0x08`) + `199k` (`0x09`) | `~50k` lamports (`$0.0029`) · **`0 B` KEM** | **`$0.0217`** (`21,656` µUSDC / `379,722` lamports = `65k` base + `297k` ledger + 5%) | `0.0932 SOL` + `0.0013 SOL` (100% refunded) |
| **Private Swap / DeFi / Partial Exit / Card Fund (`0x0A ExecViaEscrow`)** | `9–10` | `1,076k` (`0x08`) + `216k–291k` (`0x0A`) + router | `~50k` lamports (`$0.0029`) + DEX fee (+`0.000754 SOL` one-time if escrow/recipient ATA missing) | **`$0.0289`** (`28,872` µUSDC / `506,257` lamports) + DEX fee (+ATA only if missing) | `0.0932 SOL` + `0.0013 SOL` (100% refunded) |
| **Whole-Note Public Withdrawal (`0x0B Exit`, atomic WSOL unwrap)** | `8–9` | `1,135k` (fused verify + exit) | `~45k` lamports (`$0.0026`) · skips `VerifiedTicket`! | **`$0.0141`** (`14,111` µUSDC / `247,425` lamports = `60k` base + `176k` ledger + 5%) | `0.0932 SOL` buffer only (100% refunded) |
| **Create Spending Card (`0x12 InitCard` + Card ATA)** | `1` | `~42k` | **`659,200` lamports permanent (`$0.038`)** + `5k` fee (+`754,475` lamports refundable Card ATA) | Self-paid (`0x12`) | `0.000754 SOL` Card ATA (100% refunded on close) |
| **Spending Card Payment (`0x13 CardPay` — multi-tap, single-use `q=1023`, or `N`-use)** | **`1`** | **`97k–103k`** | **`5,000` lamports (`0.000005 SOL` / `$0.00029`)** · `0 B` ledger · `0 B` KEM | **`$0.00` user fee (sponsored on `gateway.audren.xyz`)** · underlying `6,300` lamports (`$0.00036`) | **`0`** |
| **Spending Card Swap (`0x14 CardSwap`)** | **`1`** | `102k–116k` + router | `5,000` lamports (`$0.00029`) + DEX fee | Optional / self-paid | **`0`** |
| **Close Card Normally (`0x15 CardSweepClose`)** | **`1`** | `~125k` (budget `260k`) | `5,000` lamports (`$0.00029`) · **refunds `754,475` lamports ATA rent** to `rent_dst` | Self-paid or Gateway | Refunds `0.000754 SOL` ATA rent (`CardState` stays tombstoned) |
| **Reclaim / Lost-Phone / Keeper Close (`0x16 EmergencySweepCard`, `close=1`)** | **`1`** | **`439,205`** (**budget `500k`!**) | `5,000` lamports (`$0.00029`) · **shields `754,475` lamports ATA rent + leftover tokens privately to Vault!** | Keeper tip `<= 10,000` lamports (`$0.00057`) deducted from recovered ATA rent | Refunds `0.000754 SOL` ATA rent privately into Vault (`CardState` stays tombstoned) |
| **Proof Permissions & Mode 1/2/3 Disclosures (`audren-permission/v1`)** | **`0`** | Off-chain WASM | **`$0.00` (`0` lamports)** | **`$0.00` (`0` lamports)** | **`0`** |

> **Priority Fees:** Base Solana transaction fees are `5,000` lamports per signature. During congestion, optional priority fees (`SetComputeUnitPrice`) add proportionally to CU requested; `gateway.audren.xyz` includes dynamic priority fee estimation inside `baseFeeLamports`.

---

## 4. Break-Even & Ergonomic Routing Rules

| User Intent | Best Primitive | Net Cost (Gateway) | Why |
|---|---|---:|---|
| **One-off private payment to an existing contact** | Direct Vault (`0x09`, `kem=0`) | **`$0.0289`** | Maximum privacy (amount, asset, sender, recipient all shielded) |
| **Send money to someone with NO Audren wallet yet** | **Bearer Claim Link (`audb1…`)** | **`$0.0289` fund + `$0.0141–$0.0217` claim** | **4.5×–7× cheaper** than X-Wing first contact (`$0.2065`), works for 0-SOL recipients! |
| **1–2 public merchant payments** | Direct Vault One-Way Escrow (`0x0A`) | `$0.0289` each | Avoids paying permanent `0.000659 SOL` (`$0.038`) `CardState` tombstone for a single purchase |
| **3 to 1,024 coffees / recurring merchant payments** | **Everyday Spending Card (`0x12..0x16`)** | `$0.067` setup + **`$0.00` (`$0.0003` self-paid) per tap** | `1 TX`, `~400 ms` finality, `0 B` pool growth; leftover balance + `0.000754 SOL` ATA rent sweep privately back in 1 TX! |
| **Delegated AI agent / strict 1-spend or `N`-spend allowance** | **Delegated Single-Use (`q=1023`) or `N`-Use Card** | `$0.067` setup + `$0.0003` tap | On-chain cryptographically enforces `<= N` spends (`7046` on `N+1`), owner reclaims leftover + ATA rent in 1 TX via `0x16` |
| **Private DEX swap / DeFi supply (any SPL or Token-2022)** | **Vault Escrow (`0x0A ExecViaEscrow`)** | **`$0.0289` + DEX fee** | 16 shared escrow shards break wallet linkage; exact output shielded atomically in same TX |
| **Prove balance / solvency / payment receipt to an institution** | **Proof Permissions (`audren-permission/v1`)** | **`$0.00` (`0` TX)** | Scoped by recipient, purpose, TTL, cadence, and instant revocation with zero Solana transactions |

---

## 5. Crucial Compute-Unit & Rent Gotchas for Integrators

1. **Budget `500,000 CU` for `0x16 EmergencySweepCard` (`close_card = 1`):** Unlike single-note `0x15 CardSweepClose` (`~125k CU`, `260k` budget), closing a non-empty Card ATA via `0x16` performs **two** `Poseidon2-KB` Merkle insertions (leftover token note + wrapped ATA rent note) plus 3 CPIs, empirically consuming **`439,205 CU`** in LiteSVM. Always use `CU_LIMITS.EMERGENCY_SWEEP_CLOSE = 500_000`.
2. **Never claim `CardState` rent is refunded:** Closing a Card (`0x15` or `0x16`) refunds **100% of the Card ATA rent (`754,475` lamports)**, while the `128 B` `CardState` account (`659,200` lamports) remains permanently tombstoned (`next_q = 1024`, `rec_hash = 0`) to guarantee historical LMS non-replay.
3. **Zero-Config Seeded Buffers (`36,048 B` = `0.093153 SOL`):** Direct Self-Pay clients and Gateways can use `CreateAccountWithSeed("audren_buf_0")` + `0x04 InitOrResetBuf` in 1 TX (`3,868 B`, `257 CU`) and reclaim 100% via `0x0C CloseProofBuf` (or keep a small reusable pool for concurrent users).
4. **First-Ever Deposit of a New Token Mint:** Audren supports any standard SPL or safe Token-2022 mint permissionlessly with zero listing step. The very first deposit of a new mint creates the pool's canonical `vault_auth` ATA (`754,475` lamports one-time via `CreateIdempotent`); every subsequent deposit of that mint pays `0` ATA rent.

---

## 6. Solana Q1 2027 TX-Count & Base-Fee Trajectory (Zero Program Redeploy)

Because frozen `audren.so` (`program/src/buffers.rs`) enforces **no hardcoded proof-chunk ceiling** and `SIMD-0759` leaves the Solana program ABI untouched, activating Anza’s accelerated Q1 2027 transaction size upgrades automatically shrinks Vault TX counts and base network fees via `@audren-xyz/sdk@1.12.0` (`maxTxSize`) and `@audren-xyz/gateway-core@1.5.0` (`MAX_TX_SIZE` / `RELAYER_SIGNER_SCHEME`):

| Solana L1 Envelope | Outer Signer | Max Chunk / TX | `0x0B` Exit TXs (Base Fee) | `0x09` Send / `0x0A` Swap TXs (Base Fee) | `0x13`/`0x14` Card TXs |
|---|---|---:|---:|---:|---|
| **Today (`4,096 B` TxV1)** | Ed25519 (`64 B`) | `~3,400 B` | `9–10 TX` (`60,000` lam) | `10–11 TX` (`65,000` lam) | `1 TX` |
| **Jan 2027 (`8,192 B` · `SIMD-0742`)** | Ed25519 (`64 B`) | `~7,900 B` | **`4 TX`** (`24,000` lam) | **`5 TX`** (`30,000` lam) | `1 TX` |
| **Feb 2027 (`12,288 B`)** | Ed25519 (`64 B`) | `~12,000 B` | **`3 TX`** (`18,000` lam) | **`4 TX`** (`24,000` lam) | `1 TX` |
| **Feb 2027 (`12,288 B` + `SIMD-0759`)** | **ML-DSA-44 (`3,734 B`)** | `~8,250 B` | **`4 TX`** (`24,000` lam · **100% PQ**) | **`5 TX`** (`30,000` lam · **100% PQ**) | **`1 TX` (100% PQ)** |

*(Amortized `CompactLedgerPage` and `KemPage` rent stay unchanged; base Solana signature fees drop by 50–70% as chunk counts halve.)*
