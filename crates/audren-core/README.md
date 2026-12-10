# `audren-core` (`crates/audren-core`)

`#![no_std]`, zero-dependency Single Source of Truth (SSOT) for Audren (`PROTOCOL_VERSION = 2`, release `2.0.0`) wire layouts, 18 canonical `audren_pq1_*` PDA seeds, 14 fixed-size `AUDQ*` accounts (`<= 10,240 B`), 10 instruction tags (`0x10..=0x19`), tight CU limit constants, `audren/pq1/*` domain separators, and 42 `AudrenError` codes (`6000..=6041`).

> **Cryptographic Posture:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

## Modules

- `src/lib.rs` — `PROTOCOL_VERSION = 2`, 18 `*_SEED` (`audren_pq1_*`) constants, unified `H = 26` forest dimensions (`FOREST_HEIGHT = 26`, `TOTAL_PEAKS = 52`, `TOTAL_PUBLIC_INPUTS = 69`), `XWING_PK_LEN = 1216`, `XWING_CT_LEN = 1120`, calibrated `CU_LIMIT_*` constants, `DOMAIN_*` constants, and `AudrenError` (`6000..=6041`).
- `src/layout.rs` — Exact byte lengths and field offsets for all 14 `AUDQ*` accounts (`PoolState`, `RentVault`, `TreeState`, `BundlePage`, `SiblingPage`, `SubrootPage`, `MemoPage`, `KemEnvelopePage`, `KemKeyRegistry`, `NullifierPage`, `GlobalRootHistory`, `PoolGuardian`, `VaultGuard`, `RootCheckpoint`).
- `src/instruction.rs` — Instruction tags `0x10..=0x19`, `GROTH16_PROOF_LEN = 192`, additive fail-closed flags, `UPDATE_POOL_*` action constants (`0..=9` incl. `UPDATE_POOL_PARAMS = 0` and `UPDATE_POOL_ROTATE_VK = 9`), `TIMELOCK_KIND_*`, `OPEN_PAGE_KIND_*` (`0..=5`), and `audren/pq1/*` domain strings.
- `src/poseidon2.rs` — Full `#![no_std]` HorizenLabs `POSEIDON2_BLS_3_PARAMS` round constants and radix-2^29 BLS12-381 `Fr` permutation & compression kernel (`try_poseidon2_hash3`, `try_fr_sub_be`) shared by the `#![no_std]` program and circuit.

## Verification

```bash
cargo test -p audren-core
python3 idl/verify-idl.py
```
