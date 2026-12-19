# Audren Empirical Engineering Review

Institutional engineering record summarizing empirically measured compute, memory, wire-size, and recovery boundaries in `audren.so` (`PROTOCOL_VERSION = 1`).

## 1. Empirical Compute & WASM Proving Measurements

All on-chain CU measurements executed against `audren.so` (`557,200 B`, sBPFv3, 0 warnings, 0 stack overflows) in `LiteSVM 0.18.3` including worst-case Depth-30 IMT (`act_d = 30`):

| Flow | Proof Size | On-Chain CU | Margin under `1.4M` | Single-Thread V8 WASM |
|---|---:|---:|---:|---:|
| `0x03 DepositMasp` (0-hash / 1-hash `O(1)`) | — | `41,822` / `71,940 CU` | `> 1.32M CU` | — |
| `0x04 SpendMasp` (`SUITE_1IN_UNION`, `act_d = 30`) | `~15,039 B` | `1,257,516 CU` | `142,484 CU` | `~1.21 s` (`~37.7 MiB`) |
| `0x04 SpendMasp` (`SUITE_1IN_COMPACT`, `act_d = 30`) | `~11,400 B` | `935,368 CU` | `464,632 CU` | `~1.5–1.6 s` |
| `0x04 SpendMasp` (`SUITE_2IN_COMPACT`, `act_d = 30`) | `~14,055 B` | `1,214,426 CU` | `185,574 CU` | `~0.67 s` (`~35.8 MiB`) |
| `0x0F CardPay` (`1,024`-tap WOTS+) | `896 B` | `48,364 CU` | `> 1.35M CU` | `0.157 ms` |
| `0x0E SettleDefiEscrow` (TX 2 Heavy-DeFi overhead) | — | `72,642 CU` | **`1,327,358 CU` free for DEX** | — |
| `0x0E SettleDefiEscrow` (`mode=1` timeout refund) | — | `52,579 CU` | `> 1.34M CU` | — |

## 2. Scaling, Concurrency & Capacity

- **Epoch Capacity:** `889,192,448` notes per epoch (e.g., `~24.4 years` at `100,000` notes/day, or `~2.44 years` at `1,000,000` notes/day), with authority-gated rollover (`0x01 InitMaspEpoch`, requiring the previous epoch's `PoolConfig.authority`) to Epoch `1, 2, …` so the protocol never fills up.
- **Concurrent Append Race Immunity:** Dual-Ring `RootHistory` (`10,048 B`) guarantees **`>= 168` concurrent appends** (`256` typical) without invalidating in-flight proofs.
- **Zero-Indexer `gMA` Reconstruction:** All 4 sequential page accounts (`LeafPage`, `NullifierPage`, `CompactMemoPage`, `CiphertextPage`) are deterministic PDAs indexed `0..N`, allowing pure `getMultipleAccounts` synchronization without any centralized database or historical RPC `getTransaction` archive.
- **Single-Hop Partial Withdrawals:** `0x04 SpendMasp` sends partial public withdrawals directly from `AssetVault` to the recipient while minting private change back into the pool in the same proof — avoiding double Token-2022 transfer fees on partial exits.
- **Governance & Guard Invariants:** Dual-cap `VaultGuard` enforces both `net_out <= guard_max_out` and hard `gross_out <= 4 * guard_max_out`, while `PAUSE_SOFT = 1` keeps whole-note public exits, DeFi timeout refunds, and Spending Card taps/reclaims live.
