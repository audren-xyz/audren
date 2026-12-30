# Audren Empirical Engineering Review

Institutional engineering record summarizing empirically measured compute, memory, wire-size, and recovery boundaries in `audren.so` (`PROTOCOL_VERSION = 2`).

## 1. Empirical Compute & WASM Proving Measurements

All on-chain CU measurements executed against `audren.so` (sBPFv3, 0 warnings, 0 stack overflows) in `LiteSVM 0.18.3` including worst-case Depth-30 IMT (`act_d = 30`):

| Flow | Proof Size | On-Chain CU | Margin under `1.4M` | Single-Thread V8 WASM |
|---|---:|---:|---:|---:|
| `0x03 DepositMasp` (at most 1 hash, `O(1)`) | — | `42k–74k CU` | `> 1.32M CU` | — |
| `0x04 SpendMasp` (`SUITE_1IN_UNION`, 0-conjecture, `act_d = 30`) | `~15,103 B` | `1,222k–1,271k CU` | `129k–178k CU` | `~1.17–1.21 s` (`~37.6 MiB`) |
| `0x13 StartResumableSpend` (`SUITE_2IN_UNION`, TX A, 0-conjecture) | `~18,293 B` | `1,156k–1,164k CU` | `236k–244k CU` | `~1.66 s` (`~40.4 MiB`) |
| `0x14 FinishResumableSpend` (`SUITE_2IN_UNION`, TX B, `2× act_d = 30`) | — | `819k–848k CU` | `552k–581k CU` | — |
| `0x16 PinCheckpoint` (permissionless `CheckpointRing`) | — | `5.4k–5.8k CU` | `> 1.39M CU` | — |
| `0x0F CardPay` (`1,024`-tap WOTS+) | `896 B` | `45k–57k CU` | `> 1.34M CU` | `0.157 ms` |
| `0x0E SettleDefiEscrow` (TX 2 Heavy-DeFi overhead) | — | `53k–99k CU` | **`~1.3M CU` free for the router** | — |
| `0x0E SettleDefiEscrow` (`mode=1`/`mode=2` refund) | — | `52,579 CU` | `> 1.34M CU` | — |

## 2. Scaling, Concurrency & Capacity

- **Epoch Capacity:** `889,192,448` notes per epoch (e.g., `~24.3 years` at `100,000` notes/day, or `~2.43 years` at `1,000,000` notes/day), with authority-gated rollover (`0x01 InitMaspEpoch`, requiring the previous epoch's `PoolConfig.authority`) to Epoch `1, 2, …` so the protocol never fills up.
- **Concurrent Appends & Deposit Bursts:** Dual-Ring `RootHistory` (`10,048 B`) keeps an in-flight proof valid through **`168–200` later appends** (`168` guaranteed minimum; `256` op ring + `64` merge ring). `CheckpointRing` (`9,952 B`) holds the `6` most recent snapshots pinned via `0x16 PinCheckpoint`. A proof survives a larger burst of deposits only if its exact snapshot was pinned and later pins have not evicted that entry; otherwise the sender re-proves.
- **Concurrent Spends:** Each of the `64` nullifier shards keeps its last `32` roots and its last `32` claims. A witness therefore stays valid while up to `31` other spends land in its shard (less those that already wait there), some `2,000` spends across the pool between reading and landing. A claim that raced waits in the log, counts as spent at once and is moved into the tree by a later transaction (`0x17`, added by the builders). To make a spend fail, somebody would have to land `32` spends of their own in the same shard within that time, and each costs them a proof and fees; the failed sender sends again without any change to the note.
- **Checkpoint Lifetime Bound (what a pin does and does not guarantee):** `0x16 PinCheckpoint` is permissionless and the ring keeps the `6` most recent pins, spaced at least `min_ckpt_interval_slots` apart. A pinned snapshot stays usable until the sixth later pin overwrites it, which cannot happen sooner than `6 × min_ckpt_interval_slots` after it is written. Anyone can submit those pins, one per interval, after which a proof bound to the evicted snapshot is rejected with `7147 BadCheckpoint` and must be re-proved against a current root. No funds are at risk and nothing is spent by the rejected transaction; the cost to the sender is one re-prove. Wallets should bind proofs to a live `RootHistory` root by default, use a checkpoint only as the fallback during an append burst, and submit promptly after proving.
- **Zero-Indexer `gMA` Reconstruction & Watch-Only Sync:** All 4 sequential page accounts (`LeafPage`, `NullifierPage`, `CompactMemoPage`, `CiphertextPage`) are deterministic PDAs indexed `0..N`, allowing pure `getMultipleAccounts` synchronization from either a 32-byte cold seed or a watch-only `FullViewingKey` (`audfvk1…`, zero `spend_sk`).
- **Single-Hop Partial Withdrawals:** `0x04 SpendMasp` (and `0x13`/`0x14` for 2-in) sends partial public withdrawals directly from `AssetVault` to the recipient while minting private change back into the pool in the same proof — avoiding double Token-2022 transfer fees on partial exits.
- **Governance & Guard Invariants:** `VaultGuard` enforces a per-instruction cap (`outflow <= guard_max_single`) and a net outflow cap per window (`net_out <= guard_max_out`, stored as a net position so deposit/exit recycling inside a window neither consumes the budget nor accumulates). The exact bound: within one window a vault's balance never falls more than `guard_max_out` below its level at the window's start; funds that arrive during a window can leave again in it; two adjacent windows allow `2 × guard_max_out` back to back. It is a rate limit shared by all holders of that asset, not a per-holder allowance. A holder with at least `guard_max_out` can deposit in one window and exit in the next, which uses up the next window, and can repeat this at the cost of fees and locked capital; it delays other exits of that mint and does not take funds. Per-vault `vault_tvl_cap` and an optional `deposit_attester` bound exposure on freezable/custodial mints. `PAUSE_SOFT = 1` keeps whole-note public exits within the mint's caps, DeFi refunds and cancels, Spending Card taps/reclaims, and `0x16 PinCheckpoint` live; a note larger than its mint's `guard_max_single` cannot exit whole while the pool is soft-paused.
