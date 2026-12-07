# `audren-cpi` — Zero-Allocation `#![no_std]` Solana CPI Crate for Audren

First-class, vendor-neutral `#![no_std]` CPI helpers, frozen wire encoders, PDA derivation helpers, and zero-copy account decoders for calling the **Audren** shielded protocol (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`, `PROTOCOL_VERSION = 1`) from any Solana smart contract (Pinocchio, Anchor, or classic `solana-program`).

## Features & Installation

> **Cluster & Registry Status:** `audren-cpi` is currently available via git dependency from `audren-xyz/audren` (pending crates.io publish). `Deposit` flags `0x10` / `0x20` and `ArchiveRoot` (`Tag 10`) are live on Mainnet & Devnet Pool `#0` (`v1.7.0`).

- **`default = ["pinocchio"]`** — Zero-allocation `pinocchio 0.12` CPI helpers (`audren_cpi::pinocchio_cpi`) for `OpenPage`, `Deposit` (including 0-lamport read-only PDA deposits via `DEPOSIT_FLAG_SEPARATE_RENT_PAYER` and on-chain dynamic memo stamping via `DEPOSIT_FLAG_DYNAMIC_MEMO`), `Transact`, and `ArchiveRoot`, all 15 PDA derivations, `canonical_ata`, and on-chain `verify_root_checkpoint`.
- **`default-features = false` (zero Solana runtime dependencies)** — Pure `#![no_std]` fixed-stack wire encoders (`audren_cpi::wire`) and canonical account-meta builders compatible with Anchor, `solana-program`, `solana-cpi`, and host tools with zero Solana crate version conflicts.

```toml
# Pinocchio programs (default features)
audren-cpi = { git = "https://github.com/audren-xyz/audren", branch = "main" }

# Anchor / solana-program / pure wire encoders (zero Solana runtime deps)
audren-cpi = { git = "https://github.com/audren-xyz/audren", branch = "main", default-features = false }
```

## CPI Stack-Height Budgets (Solana Max Height = 5)

Solana permits a maximum CPI call stack height of **5** (top-level instruction = height `1`, at most `4` nested CPIs):

| Audren Instruction | Internal CPI Depth | Max Caller Depth (Classic SPL / SOL) | Max Caller Depth (Token-2022 + TransferHook) | Safe for External Program CPI? |
| :--- | :--- | :--- | :--- | :--- |
| `OpenPage` (`Tag 2`) | `+1` (`System`) | Height `3` (caller at `3` -> Audren `4` -> System `5`) | N/A | Yes |
| `ArchiveRoot` (`Tag 10`) | `+1` (`System`) | Height `3` (caller at `3` -> Audren `4` -> System `5`) | N/A | Yes |
| `Deposit` (`Tag 3`) | `+1` (`SPL`/`System`) or `+2..3` (`T22` + `TransferHook`) | Height `3` | Height `2` with 0 hook sub-CPIs (or Height `1` -> Audren `2` -> T22 `3` -> Hook `4`, leaving 1 level for a hook CPI) | **Yes (Tier-1 frozen)** |
| `Transact` (`Tag 5`) | `+1` (`System`/`SPL`) or `+2..3` (`T22` + `TransferHook`) | Height `3` | Height `2` with 0 hook sub-CPIs (Height `1` if hook CPIs) | **Yes (Tier-1 frozen)** |
| `ExecViaEscrow` (`Tag 6`) | `+3..4` (`Router -> AMM -> Token -> Hook`) | Height `1` only | Height `1` only | **Do not nest behind another CPI** |

See [`docs/WIRE_STABILITY.md`](../../docs/WIRE_STABILITY.md) for Audren's append-only `PROTOCOL_VERSION = 1` wire stability guarantee.
