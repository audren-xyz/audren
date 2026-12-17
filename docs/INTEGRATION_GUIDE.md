# Audren Integrator Guide — Unopinionated Protocol Integration

> **Protocol Neutrality First:** Audren is an unopinionated, permissionless Solana privacy protocol (`AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De`). You do **not** have to use an Audren SDK, an Audren Gateway, or any proprietary indexer. Every account layout, PDA seed, instruction byte, and error code is published in [`idl/audren.codama.json`](../idl/audren.codama.json), [`idl/audren.anchor.json`](../idl/audren.anchor.json), [`crates/audren-core/src/lib.rs`](../crates/audren-core/src/lib.rs), and [`docs/WIRE_STABILITY.md`](WIRE_STABILITY.md). Our four Apache-2.0 SDKs (TypeScript, Rust, Swift, Kotlin), `#![no_std]` `audren-cpi` crate, and open-source Gateway reference exist purely to save you weeks of wire-level plumbing.

For exact measured Mainnet costs, rent tables, and CU budgets for every flow below, see [`docs/COSTS_AND_ECONOMICS.md`](COSTS_AND_ECONOMICS.md).

---

## 1. Choosing Your Integration Mode

| Integration Layer | What You Use | Mandatory Dependencies | Best For |
|---|---|---|---|
| **Raw Wire / Zero-SDK** | Published Codama/Anchor IDLs + Solana RPC `getMultipleAccounts` (`gMA`) | None (zero Audren SDK, zero Gateway) | Custom engines, hardware wallets, audited minimal-dep pipelines ([`raw-zero-sdk.mjs`](https://github.com/audren-xyz/examples/blob/main/typescript/examples/raw-zero-sdk.mjs)) |
| **Direct Self-Pay SDK** | `@audren-xyz/sdk` / `audren-client` / Swift / Kotlin + any Solana RPC | Zero Gateway, zero indexer | Wallets, self-custody apps, treasuries, power users |
| **SDK + Any Gateway** | Same SDK + `AudrenGatewayClient` pointed at `gateway.audren.xyz` or your own CF Worker | Zero proprietary indexer; Gateways are 100% stateless & replaceable | Consumer apps hiding fee-payer SOL & letting users pay fees in USDC/any shielded token |
| **On-Chain Solana Program CPI** | `audren-cpi` (`#![no_std]`, zero-alloc Pinocchio or pure wire encoder) | Zero SDK runtime | Solana programs depositing into or routing out of Audren atomically |

---

## 2. How State Sync & Recovery Work (Zero Indexer)

Audren never requires a centralized indexer. The entire commitment tree (`Depth 31`, `536,870,912` bundles) and indexed nullifier tree (`Depth 30`, SHA-256 IMT) reconstruct bit-for-bit directly from `PoolState` (`8,384 B`) + `CompactLedgerPage #0..=ledger_page_seq` (`10,240 B` each) + `KemPage #0..=kem_page_seq` (`10,240 B` each) via ordinary Solana RPC `getMultipleAccounts`.

- **Warm incremental sync:** Cache `ledgerSeq`, `kemSeq`, and page cursors; on refresh fetch only `PoolState` + pages `cachedSeq..=liveSeq` (often 1 RPC call!).
- **24-bit view tags (`3 B`):** Skip `~99.999994%` of unrelated `13 B`/`21 B` memos before decryption.
- **Seed-only vs encrypted backup:**
  - **32-byte recovery seed alone** deterministically recovers all spendable Vault balances, incoming notes, spent nullifier marks, and Spending Card emergency sweep keys (`0x16`).
  - **Encrypted wallet backup (`encryptVaultBackup`)** additionally preserves saved outgoing contact channels (avoiding repeat first-contact KEM setup), payment receipts, Proof Permissions, labels, and local Card signing counters.

---

## 3. Private Transfers & Contact Channels (`0x09 Transact`)

Every shielded spend proves a `SmallWood+GKR` (`SW128-DB`, `0 B` proving key, zero elliptic curves) 2-input / 3-output JoinSplit:

1. **First contact with a new recipient (`n_kem = 1`):**
   - Resolve recipient's `1,216 B` X-Wing public key either directly from their full `audpq1…` address or by reading their `KemKeyRegistry` PDA (`["audren_kem_key", kem_id]`) from their short `aud1…` address.
   - Encapsulate a hybrid post-quantum `IETF X-Wing` (`ML-KEM-768 + X25519`) shared secret -> `1,120 B` ciphertext rides in the proof buffer auxiliary tail (`VERIFY_FLAGS.HAS_AUX`) and lands on `KemPage` (`1/9` page = `0.002966 SOL` amortized).
   - Both sender and recipient derive a reusable `channel_ss = SHA256("audren/pq/chan|" || xwing_ss)` with `O(1)` pruned lookahead counters (`k = 0, 1, 2, …`).
2. **Repeat transfers (`n_kem = 0` — 86% cheaper!):**
   - Reuse `channel_ss` with `k += 1`. Write **zero bytes** to `KemPage` and only a **`13 B`** memo to `CompactLedgerPage` (`$0.0289` via Gateway vs `$0.2065` first contact).
3. **Upload → Verify → Settle pipeline:**
   - Upload the `~29 KB` proof in `<= 3,600 B` chunks via `0x04 InitOrResetBuf` + `0x05 WriteChunk` (or trustless SHA-256 committed `0x06`/`0x07`).
   - `0x08 VerifyAndMintTicket` (`1,075,858 CU`) verifies the proof on-chain and mints a `360 B` `VerifiedTicket` PDA (valid `<= 300` slots, `auth_exec` optionally pinned to a specific executor).
   - `0x09 Transact` (`199k–218k CU`) consumes the ticket (refunding its `1,256,600` lamports rent), inserts `nf0`/`nf1` into the IMT via `1,040 B` non-membership witnesses, appends up to `3` output commitments + `13 B` memos, and enforces `ctx_hash` binding so no relayer can alter outputs, memos, or fees.

---

## 4. Zero-KEM Portable Bearer Claim Links (`audb1…`)

Send value to **anyone** — even someone with **no Audren wallet, no prior contact channel, and `0 SOL`** — without paying first-contact X-Wing `KemPage` rent.

### How It Works Under the Hood (Native on Frozen `v1.0.0`)

1. **Create (`createBearerClaimLink(mint)`):** Generates a fresh 32-byte `bearerSeed`, derives an ephemeral `bearerWallet = AudrenWallet.fromSeed(bearerSeed)`, and encodes `ver=0x01 || bearerSeed(32) || assetHint(2)` as BIP-350 Bech32m `audb1…`.
2. **Fund with `0 B` `KemPage` rent:**
   - **Private funding from Vault (`0x09`, `n_out = 2, n_kem = 0`):** Encrypt the recipient output memo using `buildBearerClaimLinkFundingMemo(bearer.wallet, nf0, 1, assetId, amount)` (uses `bearer.wallet.view.selfSs`, so **`n_kem = 0`** and `KemPage` is never touched -> **`$0.0289`** via Gateway, 86% cheaper than first contact!).
   - **Public 1-TX funding (`0x02 Deposit`, no KEM):** Use `buildBearerClaimLinkDepositMemo(bearer.wallet, depNonce, assetId, amount)` -> `1 TX`, `~5,000` lamports.
3. **Share safely via URL `#fragment` ONLY:**
   - Format links as `https://your.app/claim#claim=audb1…` (never `?claim=` query parameters, which leak into HTTP logs, proxies, and `Referer` headers). `extractBearerLinkFromUrl` enforces fragment extraction and rejects `?claim=`.
4. **Inspect & Claim (Zero Indexer, Zero SOL Needed):**
   - Recipient calls `inspectBearerClaimLink(url, ledger, knownAssets)` -> scans `GmaLedgerState` directly via `gMA` and returns `{ status: "claimable" | "claimed_or_empty", unspentNotes, totalByAssetHex }`.
   - **Private claim to Vault:** Spend the bearer note in a `1-output, 0-KEM` `0x09 Transact` (`$0.0217` via Gateway) to the recipient's own `selfSs` & `spendPk`.
   - **Public claim to any 0-SOL address:** Spend the bearer note in `0x0B Exit` (`$0.0141` via Gateway, with `EXIT_FLAGS.UNWRAP_SOL` for native SOL) directly to a brand-new `0`-lamport wallet.
   - **Sender cancel / reclaim:** Because the sender generated `bearerSeed`, the sender can reclaim an unclaimed link at any time using the exact same `0x09` 1-out sweep; once claimed by the recipient, its nullifier enters the IMT and double-claiming fails closed with `7021 (NullifierAlreadySpent)`.

> **Security Hygiene:** Treat an `audb1…` link like physical cash. Whoever possesses the string can claim the note until it is swept. Recipients should sweep immediately upon opening.

```ts
import {
  USDC_MINT,
  buildBearerClaimLinkFundingMemo,
  createBearerClaimLink,
  deriveAssetIdKb,
  inspectBearerClaimLink,
} from "@audren-xyz/sdk";

// 1. Sender creates a zero-KEM claim link & shares ONLY in `#fragment`
const claim = createBearerClaimLink(USDC_MINT);
const shareUrl = `https://your.app/claim${claim.urlFragment}`; // #claim=audb1...
const outMemo = buildBearerClaimLinkFundingMemo(claim.wallet, nf0, 1, deriveAssetIdKb(USDC_MINT), 25_000_000n);
// Fund with 0x09 Transact (n_out = 2, n_kem = 0 -> ZERO KemPage rent!)

// 2. Recipient inspects & claims without prior contact or indexer
const info = inspectBearerClaimLink(shareUrl, ledger, [deriveAssetIdKb(USDC_MINT)]);
if (info.status === "claimable") {
  // Claim privately into recipient Vault (0x09 1-out, kem=0) OR publicly to 0-SOL wallet (0x0B Exit)
}
```

---

## 5. Private Swaps, Escrow & Arbitrary DeFi (`0x0A ExecViaEscrow`)

Audren does **not** hardcode any DEX, lender, or token list. `0x0A ExecViaEscrow` is a general-purpose shielded-to-Solana atomic CPI bridge supporting **any** SPL or safe Token-2022 mint (including `TransferFeeConfig` and `TransferHook`; unsafe extensions like `PermanentDelegate` or `CpiGuard` are rejected upfront with `7036`).

### Exact Atomic Execution Sequence Inside `0x0A ExecViaEscrow`

1. **Consume `VerifiedTicket` & spend inputs first:** Verifies `ctx_hash` (cryptographically binding flags, `183 B` header, router program ID, exact router account list & writability, and router instruction bytes so no relayer can tamper with the route or slippage!), inserts `nf0`/`nf1` into the IMT, and shields private change (`cm0`, `13 B` memo).
2. **Release `pub_out` into one of 16 shared Escrow Shards (`["audren_escrow", shard_id]`, `shard_id ∈ 0..15`):**
   - Sharding across 16 stateless zero-data system PDAs eliminates write-lock contention across concurrent DeFi users AND decouples every DeFi trade from your public wallet address.
   - If `ESCROW_FLAGS.NATIVE_SOL_IN` is set, Audren unwraps WSOL directly into lamports on the escrow shard before CPI.
3. **Invoke arbitrary `router_program` via CPI signed ONLY by the active escrow shard:**
   - **Strict Custody Isolation Firewall:** The on-chain program blocks `router_accounts` from passing `PoolState`, `vault_auth`, any `audren_*` PDA, any Vault custody ATA, any `VaultGuard`, or any other escrow shard. Even a malicious router can ONLY touch the exact `pub_out` placed on that one shard!
   - **Jupiter CPI note:** When quoting Jupiter for `0x0A`, pass `excludeDexes: JUPITER_CPI_EXCLUDED_DEXES` (synced verbatim across Rust & TS) so routes avoid CPI-incompatible prop-AMM pools.
   - Works identically with any DEX aggregator (`AudrenSwapRouter` supports 6 venues: Jupiter, DFlow, Titan, OKX, Raydium, Orca), Kamino Lending/Vaults, Drift, Marginfi, or your own custom Solana program.
4. **Verify exact balance delta & shield output atomically (`min_out` enforced on-chain):**
   - Measures the escrow output ATA's post-CPI balance delta (`>= min_out`, failing closed with `7035` on slippage or dust), pulls the output straight back into Audren's Vault ATA, computes the output note commitment `cm1` using the **actual received output amount** (exact Token-2022 transfer-fee safe!), and appends `cm1` + its `13 B` encrypted memo to `CompactLedgerPage` in the **same atomic transaction**!
   - **One-way escrow payouts (`ESCROW_FLAGS.ZERO_OUTPUT`):** Used for **partial withdrawals with private change** (SPL or native SOL via `SystemProgram::Transfer`!) and **private Spending Card funding** (SPL `TransferChecked` directly into the Card ATA) — zero program changes, zero output note needed.

### `0x0A` Flags Quick Reference (`ESCROW_FLAGS`)

| Bit | Flag | Effect |
|---:|---|---|
| `0x01` | `IS_PUBLIC_OUT` | Deliver output to a public destination instead of shielding `cm1` |
| `0x02` | `OUT_KEM_CAPSULE` | Attach a `1,120 B` X-Wing capsule for a different recipient of the swap output |
| `0x04` | `HAS_FEE` | Pay explicit Gateway / relayer fee (`fee` field in witness) |
| `0x08` | `FEE_ON_OUTPUT` | Collect Gateway fee from the swap output mint instead of input mint |
| `0x10` | `REFUND_LEFTOVER` | Sweep any unspent input tokens on the escrow shard back into Vault as `cm2` |
| `0x20` | `ZERO_OUTPUT` | One-way payout (partial public exit with private change, or private Card funding) |
| `0x40` | `NATIVE_SOL_IN` | Unwrap WSOL input into native SOL lamports on the escrow shard before CPI |
| `0x80` | `NATIVE_SOL_OUT` | Wrap native SOL output received by the escrow shard into WSOL before shielding |

> **Privacy Boundary (Honest Disclosure):** On-chain observers see the shared escrow shard PDA, the DEX/router program, input/output mints, and trade amounts. They **cannot** cryptographically link which shielded note funded the trade or which wallet owns the shielded change/output — though timing, unique round amounts, and self-paid fee-payer addresses can still create heuristic side-channel correlation (use a Gateway and standard amounts when mitigating metadata leakage).

---

## 6. Spending Cards — Multi-Tap, Single-Use, `N`-Use, Time-Bounded & Easy Reclaim (`0x12..=0x16`)

Audren Spending Cards separate **high-frequency everyday spending** (`1 TX`, `~100k CU`, `$0.0003` self-paid / `$0` sponsored, `0 B` pool growth) from your main shielded Vault. Cards hold Classic SPL tokens (including WSOL and USDC) and authorize spends via stateful post-quantum **`RFC 8554 §5.1 LMS_SHA256_M32_H10`** (`1,024` one-time leaf keys, `q = 0..1023`, `2,496 B` signature).

> **Privacy Boundary:** Card checkouts (`0x13 CardPay`) and Card swaps (`0x14 CardSwap`) execute publicly on the Card PDA's ATA (amounts & merchant are visible on Solana), while your **main Vault stays completely unlinked** because the Card was funded through `0x0A ExecViaEscrow` (one-way escrow shard) and sweeps leftover funds privately back into your Vault via `0x15` or `0x16`!

### Four Real Card Patterns (All Native on Frozen `v1.0.0`)

#### A. Everyday Multi-Tap Card (`1,024` Spends)
- Derive deterministically from seed: `alice.deriveSpendingCard(cardNonce)` -> `lmsRoot`, `lmsI`, `recClose`, `recSweep`, `recHash`.
- Initialize once (`0x12 InitCard`, `128 B` `CardState` + `165 B` Card ATA), fund privately from Vault via `0x0A` (`ZERO_OUTPUT`), and tap up to `1,024` times via `0x13 CardPay` (`1 TX`, `97k–103k CU`) or swap in 1 TX via `0x14 CardSwap` (`102k–116k CU`).

#### B. Cryptographically Enforced Single-Use Burner Card (`maxSpends = 1`)
Because `CardState` enforces monotonic skip-ahead (`q >= next_q && q < 1024`, then sets `next_q = q + 1`), delegating **ONLY leaf `q = 1023`** creates a **hardware-grade, on-chain-enforced single-use card**:
- Owner calls `exportDelegatedCardLeaves(card, 1)` (TS) or `alice.export_delegated_card_leaves(nonce, 1)` (Rust).
- The exported `audren-delegated-card/v1` bundle contains **only leaf `q = 1023`** (`2,144 B` OTS start hashes + `320 B` auth path) — **ZERO `cardSeed`, ZERO `recClose`, ZERO Vault keys, ZERO earlier leaves**.
- The holder (a burner mobile session, teammate, checkout widget, or AI agent) signs ONE `0x13 CardPay` at `q = 1023`.
- On-chain immediately advances `CardState.next_q = 1024`. **Every subsequent spend attempt fails closed on-chain with `7046 (LmsIndexReplayed)`** — even if someone had earlier leaves!
- **Crucially:** Even though `next_q == 1024`, `0x16 EmergencySweepCard` checks ONLY `rec_hash` (not `next_q`), so the owner STILL reclaims **100% of any unspent token balance + 100% of Card ATA rent (`754,475` lamports)** privately back into their Vault in **1 TX**!

#### C. Cryptographically Enforced `N`-Use Allowance Card (`maxSpends = N`)
- Call `exportDelegatedCardLeaves(card, N)` (`startQ = 1024 - N`, e.g., `N = 3` exports ONLY `q = 1021, 1022, 1023`).
- On-chain cryptographically caps total spends at **at most `N`** (the delegate can use `1021 → 1022 → 1023` or skip ahead, and is permanently locked at `next_q = 1024` after `q = 1023`).
- Combined with funding only the exact allowance amount (e.g., `50 USDC`), both **spend count (`<= N`)** and **maximum amount (`<= 50 USDC`)** are enforced purely by Solana L1!

#### D. Time-Bounded Expiry & Instant 1-TX Private Reclaim (Radical Honesty)
- **What `v1.0.0` enforces on-chain vs off-chain:** Frozen `CardState` (`128 B`) does **not** store an on-chain `expiry_slot` (`0x13 CardPay` does not read `SysvarClock`).
- **How time-bounded cards work safely today:** Pair `expiresAtUnix` in `DelegatedCardBundle` with **trustless scheduled 1-TX `0x16 EmergencySweepCard` reclaim**:
  - Give an expiry scheduler / keeper ONLY `(cardAddress, cardAta, ownerSpendPk, recClose)` — zero spending keys and zero vault keys.
  - At `expiresAtUnix`, the keeper submits `0x16 EmergencySweepCard(close_card = true, tip <= 10,000 lamports)` (`budget 500,000 CU`).
  - **The keeper CANNOT steal or redirect a single lamport:** `rec_hash = SHA256("audren/pq/rec_hash|" || SHA256("audren/pq/rec_sweep|" || rec_close) || owner_spend_pk)` locks the destination strictly to the owner's Vault (`InvalidRecoveryPreimage 7047` on any substitution!) and caps the keeper tip at `<= 10,000` lamports (`0.00001 SOL`), paid out of the recovered `754,475`-lamport Card ATA rent.
  - Worst case if a keeper fires early: the card closes early and **100% of remaining funds + ATA rent land safely inside the owner's private Vault**.
  - *(Note: `CardState` reserves `24 B` unused at offsets `104..128` if a future protocol version ever adds native slot-gated card expiry.)*
- **Easy Owner Reclaim Anytime (`1 TX`):**
  - **Normal close (`0x15 CardSweepClose`, `~125k CU`):** Uses any unused LMS leaf `q` to sweep remaining balance privately to Vault and refund `754,475` lamports ATA rent to any `rent_dst`.
  - **Zero-counter / post-exhaustion / lost-phone / `PAUSE_SOFT` close (`0x16 EmergencySweepCard`, `439k CU`, budget `500k CU`):** Uses `rec_close` from the owner's recovery seed, needs **zero LMS counter state**, works even when `next_q == 1024` or under `PAUSE_SOFT = 1`, and shields BOTH the leftover balance AND the `754,475`-lamport ATA rent directly into the owner's Vault (cold-recoverable from seed alone via `recoverAllFromGma`).
  - **Rent transparency:** `Card ATA` (`754,475` lamports) is **100% refunded**; `CardState` (`128 B`, `659,200` lamports) stays permanently tombstoned (`next_q = 1024, rec_hash = 0`).

```ts
import {
  AudrenWallet,
  CU_LIMITS,
  exportDelegatedCardLeaves,
  parseDelegatedCardBundle,
  serializeDelegatedCardBundle,
  signWithDelegatedCard,
} from "@audren-xyz/sdk";

// Owner creates a cryptographically enforced Single-Use Burner Card (`q = 1023` ONLY)
const card = alice.deriveSpendingCard(7n);
const wire = serializeDelegatedCardBundle(exportDelegatedCardLeaves(card, 1, { expiresAtUnix: 1_900_000_000 }));

// Delegate (AI agent / mobile burner / teammate) can ONLY sign `q = 1023` (ZERO seed or recovery key!)
const bundle = parseDelegatedCardBundle(wire);
const sig = signWithDelegatedCard(bundle, 1023, cardPayMsg);
// After that 1 tap, on-chain `next_q == 1024` -> any 2nd tap rejects with `7046`!
// Owner (or untrusted keeper with `recClose`) reclaims leftover + ATA rent in 1 TX (`0x16`, CU = CU_LIMITS.EMERGENCY_SWEEP_CLOSE).
```

---

## 7. Inbound On-Chain Program CPI (`crates/audren-cpi`)

Solana programs (payroll vaults, DeFi harvest routers, bridges, merchant splitters) can invoke Audren natively via **`audren-cpi`** (`#![no_std]`, zero heap allocations):

- **Default feature (`pinocchio`):** Zero-copy Pinocchio CPI wrappers for `OpenPage` (`0x03`), `Deposit` (`0x02` — including `DEP_FLAG_SEPARATE_RENT_PAYER` so a `0`-lamport user/PDA can deposit while a sponsor/relayer pays page/ATA rent, `DEP_FLAG_DYNAMIC_MEMO` for Token-2022 transfer-fee mints, and `DEP_FLAG_HAS_KEM`), `RegisterKemKey` (`0x0E`), and `Transact` (`0x09`).
- **Framework-agnostic (`--no-default-features`):** Pure byte-slice instruction encoders usable from Anchor, native `solana-program`, or any custom sBPF program.
- Tested end-to-end in `crates/audren-client/tests/litesvm_e2e.rs` via `tests/mock-cpi-caller/`.

---

## 8. First-Class Proof Permissions & Selective Disclosure (`0` TX / `$0`)

Never distribute your permanent viewing key for temporary compliance or solvency checks. Audren provides **`audren-permission/v1`** (10 enforcement modes, `0` Solana transactions):

- **Three separate clocks:** `snapshotSlot` (when funds existed), `proofTtlSec` (how long one proof stays acceptable, e.g., `60 s`–`5 min`), and `validFromSec..validUntilSec` (how long the recipient may request fresh proofs, e.g., `30 days` once daily or `maxUses = 3`).
- **Recipient & purpose binding:** Cryptographically committed into the SmallWood+GKR challenge hash; wrong recipient, wrong purpose, expired proof, replayed nonce, or post-spend replay against updated `PoolState.nf_root` all reject cleanly.
- **Zero-Gateway RPC verification (`verifyPermissionEnvelopeAgainstRpc`):** Verifiers check `PoolState` + `SysvarClock` directly on any Solana RPC.
- **Honest cryptographic boundary:** Expiration and single-use are enforced by cooperating verifiers, and revocation halts all future proofs immediately — already-copied proofs remain mathematically checkable against their historical snapshot, which is why temporary disclosures should always use short-lived Proof Permissions rather than permanent viewing keys.

---

## 9. Runnable Reference Examples (4 Languages)

Every flow in this guide is tested in CI across all four languages in [`audren-xyz/examples`](https://github.com/audren-xyz/examples):

- **Zero-SDK Raw Solana:** `typescript/examples/raw-zero-sdk.mjs`
- **Zero-KEM Bearer Claim Links (`audb1…`):** `typescript/examples/bearer-notes.mjs` · `rust/src/bin/spending_card.rs`
- **Spending Cards (1,024-tap + Single-Use `q=1023` + 1-TX `0x16` Reclaim):** `typescript/examples/spending-card.mjs` · `rust/src/bin/spending_card.rs`
- **Private Swaps & Custom `0x0A` Escrow CPI:** `typescript/examples/private-swap.mjs` · `typescript/examples/custom-escrow-cpi.mjs` · `typescript/examples/kamino-private-defi.mjs` · `rust/src/bin/custom_escrow_cpi.rs`
- **Arbitrary Token-2022 + Auto-ATAs + Seeded Buffer:** `typescript/examples/arbitrary-token2022.mjs`
- **Zero-Indexer `gMA` Sync & Proof Permissions:** `typescript/examples/gma-scanner.mjs` · `typescript/examples/proof-permissions.mjs` · `typescript/examples/holdings-proof.mjs` · `rust/src/bin/institutional_audit.rs`
- **Mobile Native (UniFFI):** `swift/quickstart` · `kotlin/`
