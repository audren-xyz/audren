# Audren Architecture (`PROTOCOL_VERSION = 2`)

Audren is an open-source, neutral protocol for **private payments on Solana**, organized around four clean layers:

## 1. Unified `O(1)` Multi-Asset Shielded Pool (`MaspPool`)

- **Capacity:** `889,192,448` notes per epoch (212 sealed depth-11 4-ary subtrees + 44 active peaks in a `16×16` Redundant Forest), with unlimited sequential epochs (`epoch = 0, 1, 2, …`).
- **`O(1)` Deposits & 1-TX Inbound DeFi Settlement (`0x03 DepositMasp`):** Appending a note hashes at most **1** Plonky3 `Poseidon2-KoalaBear-t32` node (`42k–74k CU`), settling in a single Solana transaction today and under `ML-DSA-44` (`SIMD-0759`). Supports optional `55 B` SelfBackup (`0x01`), `1,166 B` X-Wing stealth mail (`0x02`), or **`DEP_FLAG_HAS_DEFI_DST = 0x04`** (`31 B` tail `[defi_nonce(12), view_tag(3), mask16(16)]`), writing a canonical `MEMO_DEFI_DST` record into `CompactMemoPage` so any external Solana program or vault can swap and deposit exact variable proceeds straight into `MaspPool` in the **same transaction**, recoverable purely from the recipient's cold seed. Note that deposits are public-to-private shielding and carry the recipient `owner_pk` in instruction data; private spends (`0x04`/`0x14`) derive unlinkable stealth notes.
- **Shared Multi-Asset Anonymity Set:** Native SOL, Classic SPL tokens, and Token-2022 mints matching the program's safe 7-extension allowlist (`TransferFeeConfig`, `MetadataPointer`, `TokenMetadata`, `GroupPointer`, `TokenGroup`, `GroupMemberPointer`, `TokenGroupMember`) share one unified forest; each `asset_id` is a domain-separated SHA-256 hash of the mint **and its decimals** (`derive_asset_id` / `deriveAssetId`), so a false decimals value from an RPC never matches a note or a vault. It stays hidden inside private transfers. Spend and 1-step DeFi proofs (`0x04`, `0x05`, `0x13`/`0x14`) support optional user-set on-chain slot expiry (`validUntilSlot`), and 2-TX Heavy-DeFi escrows (`0x0D`) bind a required `expirySlot` into Fiat-Shamir `domain_ctx`.
- **Concurrent Appends & Deposit Bursts (`RootHistory` + `CheckpointRing`):** Dual-Ring `10,048 B` root history keeps a proof valid through **`168–200` later appends** (`168` guaranteed minimum; `256` op ring + `64` merge ring). A `9,952 B` `CheckpointRing` holds the `6` most recent active-peaks snapshots, pinned permissionlessly via `0x16 PinCheckpoint` in `5.4k–5.8k CU`. A proof survives a larger burst only if its exact snapshot was pinned and later pins have not evicted that entry; otherwise the sender re-proves, with no funds at risk.

## 2. Zero-Setup, Zero-Conjecture SmallWood+GKR Spend Proofs (`0 B` Proving Key)

Verified directly on-chain by Solana (`program/src/`) with **zero elliptic curves**, **zero proximity-gap conjecture (`eta = 26` base-field `KoalaBear` DECS repetitions paired with `KoalaBear^4` GKR/LVCS challenges: every GKR/LVCS batching event is `>= 128.09 b` classical ROM using the stated `INIT` degree-32 ceiling; DECS decoding is `133.60 b` and opening is `127.47 b` via the `r = 0, s = 26, A = 48` repetition-and-counting bound vs. `123.52 b` / `128.30 b` under plain Eq. 14 substitution plus 19-bit opening PoW, giving a combined classical per-attempt union bound of `125.99 b` 1-in / `126.07 b` 2-in)**, **zero trusted setup**, and **`0 B` proving key**:

| Suite | ID | Proof Size | Worst-Case Depth-30 IMT CU | Today (`4 kB`) | Planned `8 kB` (Ed25519 / `ML-DSA-44`) | If `12 kB` (Ed25519 / `ML-DSA-44`) |
|---|---:|---:|---:|---|---|---|
| `SUITE_1IN_UNION` (1-in/2-out, 0-conjecture) | `1` | `~15.1 KB` | `1,214k–1,260k CU` | `5 TX` | `2` / `4 TX` | `2` / `2 TX` |
| `SUITE_2IN_UNION` (2-in/2-out, 0-conjecture, 2-stage resumable) | `3` | `~18.3 KB` | TX A `1,159k–1,163k` · TX B `812k–846k CU` | `7 TX` | `5` / `7 TX` | `4` / `5 TX` |

> **Compute Budget Note:** Every ZK verification instruction (`0x04`, `0x05`, `0x0D`, `0x13`, `0x14`) requires a **`256 KiB` (`262,144 B`) heap frame** (via Tx v1 `heapSize` or `ComputeBudget::RequestHeapFrame`). In-circuit split viewing keys (`pk = H_PK(spend_sk, nk)`, `nf = H_NF(nk, rho, pos)`) enable a strict 3-tier hierarchy (Cold `spend_sk`, Watch-only `audfvk1…`, Merchant `audivk1…`) at `0` extra hashes.

## 3. `$0` Per-Spend Nullifier Rent & Pure-`gMA` Zero-Indexer Recovery

- **Nullifiers:** `64` shards (`AUDRIMT2`, `ImtShard`, `3,072 B`), each a Depth-30 SHA-256 Indexed Merkle Tree with its last `32` roots and a log of its last `32` claims. No rent per spend, and no race: a witness stays valid while up to `31` other spends land in the same shard. A nullifier that raced with another one waits in the log, counts as spent at once, and moves into the tree with a later transaction (`0x17 FoldNullifiers`). Gateways send it when something waits. A wallet that pays its own transactions builds it with the SDK; it needs it only when `32` wait.
- **Zero-Indexer `gMA` Pages:** Four sequential on-chain page families let any wallet reconstruct the entire Forest, all 64 nullifier shards, and its own balances using only `getMultipleAccounts` (`gMA`) and a 32-byte seed. A watch-only `FullViewingKey` (`audfvk1…`) reads the same pages. It carries a proof that its spend-detection key belongs to its owner key, so whoever receives it can rely on which of the notes it opens are spent. It does not prove that it opens every note, so the balance it shows is "at least". Swap outputs and refunds appear to it as unauthenticated hints that are not counted in the balance:
  - `LeafPage` (`AUDRLFP2`, `["audren2_leaf", epoch, page_id]`, `8,256 B`, 256 commitments/page)
  - `NullifierPage` (`AUDRNFP2`, `["audren2_nfp", epoch, page_id]`, `8,256 B`, 256 spent nullifiers/page, lazy-auto-initialized)
  - `CompactMemoPage` (`AUDRMEM2`, `["audren2_memo", epoch, page_id]`, `8,256 B`, `128 × 64 B` entries carrying `55 B` SelfBackup & Contact Channel memos with `24-bit` view tags skipping `99.999994%` of unrelated memos and encrypted 88-bit `inv_ref`)
  - `CiphertextPage` (`AUDRCTP2`, `["audren2_ct", epoch, page_id]`, `9,600 B`, `1,166 B` first-contact hybrid PQ X-Wing mails with encrypted 88-bit `inv_ref`)

## 4. Everyday Spending Cards, Private DeFi CPI & Proof Permissions

- **1,024-Tap Spending Cards (`0x0C`/`0x0F`/`0x11`/`0x12`):** Hash-based WOTS+ Merkle tree (`49k–58k CU`, `1,161 B` base legacy / `1,173 B` v1+CU SOL tap, `1,272 B` token v1 tap with CU limit / `1,280 B` with priority fee, settling in a single Solana transaction today and under `ML-DSA-44`, `0.157 ms` WASM), with a random number per Card that the seed finds again from an encrypted hint on the Card account, supporting Native SOL directly on `CardAccount` plus SPL & Token-2022 via canonical `card_ata` PDA, plus `1-TX 0x12 CardSwap` (`~58k–138k CU` overhead, `~1.26M–1.34M CU` free for DEX routes, with optional `CARD_FLAG_RE_SHIELD = 0x04` atomic MASP deposit + `MEMO_DEFI_DST` cold-seed recovery in the same transaction). On-chain `next_tap` prevents replay of consumed indices, while tapping requires exclusive single-device durable storage and origin-wide Web Locks (use independent cards per device; restored or multi-device cards are reclaim-only). Reclaim anytime via instant deterministic stateless `576 B` cold-seed signature inside a `578 B` `0x11 mode=0` ix (payer-agnostic signature; proceeds always route strictly to immutable `reclaim_dest`, minus applicable Token-2022 transfer fees; for SPL/Token-2022 the ATA and Card PDA rent above the permanent `16 B` `AUDRCDC2` tombstone rent refunds to reclaim payer `accounts[0]`) or inactivity timeout (`mode=1`), with optional single-transaction atomic `[0x11 CardReclaim(mode=0), 0x0C InitSpendingCard(new Card)]` replacement.
- **Composable Zero-Dust Private DeFi CPI (`0x05` & `0x0D`/`0x0E`):** Ephemeral per-swap `audren2_esca` PDA + mandatory `146 B` `DefiRecBundle` cold recovery + `funded_delta` dust immunity + full router firewall. `0x0D OpenDefiEscrow` + `0x0E SettleDefiEscrow` gives any compatible external Solana program, DEX, aggregator, or vault (up to `64` router accounts) **`~1.3M CU` free** on TX 2 and a refund that returns the escrowed input privately into the vault: by the owner at any time (`mode=2`, with a key derived from the seed), or by anyone after expiry (`mode=1`). A destination vault with a `deposit_attester` co-signs each swap that pays into it, never the refund.
- **Portable Claim Links, Selective Disclosure & Proof Permissions:** Bearer Claim Links (`audb1…`), Scoped Single-TX View Keys (`audtx1…`), Multi-TX Audit Bundles (`audren-disclosure-bundle/v1`), Mode 1 receipts, 3-tier viewing keys (Cold `spend_sk`, Watch-only `audfvk1…`, Merchant `audivk1…`), Mode 3 unspent threshold proofs, and 10-mode Proof Permissions (`audren-permission/v2`) — `0` Solana transactions for off-chain disclosures.

## 5. On-Chain Program Surface (`23` Instructions, `0x01..=0x17`)

| Tag | Instruction | Purpose |
|---|---|---|
| `0x01` | `InitMaspEpoch` | Initialize `PoolConfig` (with the cluster's genesis hash), `MaspPool`, `RootHistory`, `CheckpointRing` for an epoch |
| `0x02` | `RegisterAssetVault` | Permissionless safe-default or governance-guarded `AssetVault` (`vault_tvl_cap`, optional `deposit_attester`) |
| `0x03` | `DepositMasp` | `O(1)` shielded deposit (SOL / SPL / Token-2022) + optional `DEP_FLAG_HAS_DEFI_DST = 0x04` 1-TX inbound DeFi CPI settlement |
| `0x04` | `SpendMasp` | Single-stage `SUITE_1IN_UNION` private transfer, partial public payout, or whole-note exit |
| `0x05` | `ExecViaEscrowMasp` | 1-step atomic private DeFi CPI through ephemeral escrow |
| `0x06` | `RegisterStealthDir` | Publish the receiving keys of a Solana address once, signed by it (enforcing FIPS 203 §7.2 `EncapsulationKeyCheck`), or revoke them for good |
| `0x07` | `InitCiphertextPage` | Open sequential `CiphertextPage` |
| `0x08` | `InitCompactMemoPage` | Open sequential `CompactMemoPage` |
| `0x09` | `WriteProofChunk` | Stream proof bytes into ephemeral per-proof `ProofBuf` PDA |
| `0x0A` | `CloseProofBuf` | Reclaim rent from an abandoned `ProofBuf` PDA |
| `0x0B` | `InitLeafPage` | Open sequential `LeafPage` |
| `0x0C` | `InitSpendingCard` | Create `1,024`-tap WOTS+ Spending Card (+ canonical `card_ata`) |
| `0x0D` | `OpenDefiEscrow` | TX 1 of 2-TX Heavy-DeFi Ticket (verify ZK proof & lock escrow) |
| `0x0E` | `SettleDefiEscrow` | TX 2 of 2-TX Heavy-DeFi Ticket (`~1.3M CU` free), refund after expiry, or cancel by the owner |
| `0x0F` | `CardPay` | Single-transaction Spending Card payment |
| `0x10` | `AdminControl` | Pause/guardian/timelock/`VaultGuard`/`vault_tvl_cap`/authority governance |
| `0x11` | `CardReclaim` | Cold-seed (`576 B`) or timeout reclaim + permanent `16 B` tombstone; `mode=2` sweeps SOL that arrived after closing |
| `0x12` | `CardSwap` | Single-transaction Spending Card DeFi swap CPI + optional `CARD_FLAG_RE_SHIELD = 0x04` atomic MASP re-shielding |
| `0x13` | `StartResumableSpend` | TX A of 2-stage resumable verification (`SUITE_2IN_UNION` / `SUITE_1IN_UNION`) |
| `0x14` | `FinishResumableSpend` | TX B of 2-stage resumable verification (fresh IMTs, settlement, auto-close `ProofState` & `ProofBuf`) |
| `0x15` | `CloseProofState` | Reclaim rent from an abandoned `ProofState` PDA |
| `0x16` | `PinCheckpoint` | Permissionless time-spaced active-peaks snapshot pin into `CheckpointRing` |
| `0x17` | `FoldNullifiers` | Permissionless: move nullifiers that wait in a shard's log into its tree |
