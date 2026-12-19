# Audren Architecture (`PROTOCOL_VERSION = 1`)

Audren is an open-source, neutral protocol for **private payments on Solana**, organized around four clean layers:

## 1. Unified `O(1)` Multi-Asset Shielded Pool (`MaspPool`)

- **Capacity:** `889,192,448` notes per epoch (212 sealed depth-11 4-ary subtrees + 44 active peaks in a `16×16` Redundant Forest), with unlimited sequential epochs (`epoch = 0, 1, 2, …`).
- **`O(1)` Deposits (`0x03 DepositMasp`):** Appending a note hashes at most **1** Plonky3 `Poseidon2-KoalaBear-t32` node (`~41.8k–71.9k CU`), settling in a single Solana transaction today and under `ML-DSA-44` (`SIMD-0759`).
- **Shared Multi-Asset Anonymity Set:** Native SOL, Classic SPL tokens, and compatible Token-2022 assets (including transfer-fee mints) share one unified forest; each `asset_id` is derived via the canonical domain-separated SHA-256 helper (`asset_id_from_mint` / `deriveAssetId`) and stays hidden inside private transfers.
- **Race Immunity (`RootHistory`):** Dual-Ring `10,048 B` root history guarantees **`>= 168` concurrent appends** (`256` typical) without proof invalidation.

## 2. Zero-Setup SmallWood+GKR Spend Proofs (`0 B` Proving Key)

Verified directly on-chain by Solana (`program/src/`) with **zero elliptic curves**, **zero trusted setup**, and **`0 B` proving key**:

| Suite | ID | Proof Size | Worst-Case Depth-30 IMT CU | Today (`4 kB`) | Planned `8 kB` (`SIMD-0742`) | Planned `12 kB` (Ed25519 fee-payer) |
|---|---:|---:|---:|---|---|---|
| `SUITE_1IN_UNION` (0-conjecture default) | `1` | `~15.0 KB` | `1,257,516 CU` | `5 TX` | `2 TX` | `2 TX` |
| `SUITE_1IN_COMPACT` (governance-gated express) | `2` | `~11.4 KB` | `935,368 CU` | `4 TX` | `2 TX` | **`1 TX`** *(repeat/self)* · `2 TX` *(first-contact X-Wing)* |
| `SUITE_2IN_COMPACT` (2-in/2-out merge) | `4` | `~14.1 KB` | `1,214,426 CU` | `4 TX` | `2 TX` | `2 TX` |

> **Compute Budget Note:** All ZK settlement instructions (`0x04`, `0x05`, `0x0D`) require a **`256 KiB` (`262,144 B`) heap frame** (via Tx v1 `heapSize` or `ComputeBudget::RequestHeapFrame`) and a `1,400,000` CU limit.

## 3. `$0` Per-Spend Nullifier Rent & Pure-`gMA` Zero-Indexer Recovery

- **Nullifiers:** `256`-shard Depth-30 SHA-256 Indexed Merkle Tree (`AUDRIM30`, `ImtShard`) eliminates permanent per-spend nullifier PDA rent (`0 lamports` per spend).
- **Zero-Indexer `gMA` Pages:** Four sequential on-chain page families let any wallet reconstruct the entire Forest, all 256 IMT shards, and every balance using only `getMultipleAccounts` (`gMA`) and a 32-byte seed:
  - `LeafPage` (`AUDRLFP1`, `["audren_leaf", epoch, page_id]`, `8,256 B`, 256 commitments/page)
  - `NullifierPage` (`AUDRNFP1`, `["audren_nfp", epoch, page_id]`, `8,256 B`, 256 spent nullifiers/page, lazy-auto-initialized)
  - `CompactMemoPage` (`AUDRMEM1`, `["audren_memo", epoch, page_id]`, `8,256 B`, `128 × 64 B` entries carrying `44 B` SelfBackup & Contact Channel memos with `24-bit` view tags skipping `99.999994%` of unrelated memos)
  - `CiphertextPage` (`AUDRCTP1`, `["audren_ct", epoch, page_id]`, `9,600 B`, `1,155 B` first-contact hybrid PQ X-Wing mails)

## 4. Everyday Spending Cards, Private DeFi CPI & Proof Permissions

- **1,024-Tap Spending Cards (`0x0C`/`0x0F`/`0x11`/`0x12`):** Hash-based WOTS+ Merkle tree (`~48.4k CU`, `1,309 B` v1, settling in a single Solana transaction today and under `ML-DSA-44`, `0.157 ms` WASM), supporting Native SOL, SPL & Token-2022 via canonical `card_ata` PDA. Reclaim anytime via stateless `576 B` deterministic cold-seed proof (`0x11 mode=0`) or inactivity timeout (`mode=1`), shrinking the PDA permanently to a `16 B` `AUDRCDCL` tombstone.
- **Zero-Dust Private DeFi CPI (`0x05` & `0x0D`/`0x0E`):** Ephemeral per-swap `audren_esca` PDA + mandatory `146 B` `DefiRecBundle` cold recovery + `funded_delta` dust immunity + full router firewall. `0x0D OpenDefiEscrow` + `0x0E SettleDefiEscrow` gives external routers (Jupiter, Kamino, up to `64` accounts) **`~1.33M CU` free** on TX 2 with permissionless timeout refund (`0x0E mode=1`).
- **Selective Disclosure & Proof Permissions:** Mode 1 receipts, Mode 2 separated `ReadOnlyViewKey`, Mode 3 unspent threshold proofs, and 10-mode Proof Permissions (`audren-permission/v2`) — `0` Solana transactions.

## 5. On-Chain Program Surface (`18` Instructions, `0x01..=0x12`)

| Tag | Instruction | Purpose |
|---|---|---|
| `0x01` | `InitMaspEpoch` | Initialize `PoolConfig`, `MaspPool`, `RootHistory` for an epoch |
| `0x02` | `RegisterAssetVault` | Permissionless safe-default or governance-guarded `AssetVault` |
| `0x03` | `DepositMasp` | `O(1)` shielded deposit (SOL / SPL / Token-2022) |
| `0x04` | `SpendMasp` | Private transfer, 2-in merge, partial public payout, or whole-note exit |
| `0x05` | `ExecViaEscrowMasp` | 1-step atomic private DeFi CPI through ephemeral escrow |
| `0x06` | `RegisterStealthDir` | Publish on-chain `X-Wing` (`1,216 B`) public key directory entry |
| `0x07` | `InitCiphertextPage` | Open sequential `CiphertextPage` |
| `0x08` | `InitCompactMemoPage` | Open sequential `CompactMemoPage` |
| `0x09` | `WriteProofChunk` | Stream proof bytes into ephemeral per-proof `ProofBuf` PDA |
| `0x0A` | `CloseProofBuf` | Reclaim rent from an abandoned `ProofBuf` PDA |
| `0x0B` | `InitLeafPage` | Open sequential `LeafPage` |
| `0x0C` | `InitSpendingCard` | Create `1,024`-tap WOTS+ Spending Card (+ canonical `card_ata`) |
| `0x0D` | `OpenDefiEscrow` | TX 1 of 2-TX Heavy-DeFi Ticket (verify ZK proof & lock escrow) |
| `0x0E` | `SettleDefiEscrow` | TX 2 of 2-TX Heavy-DeFi Ticket (`~1.33M CU` free) or timeout refund |
| `0x0F` | `CardPay` | Single-transaction Spending Card payment |
| `0x10` | `AdminControl` | Pause/guardian/timelock/compact-suite/authority governance |
| `0x11` | `CardReclaim` | Cold-seed (`576 B`) or timeout reclaim + permanent `16 B` tombstone |
| `0x12` | `CardSwap` | Single-transaction Spending Card DeFi swap CPI |
