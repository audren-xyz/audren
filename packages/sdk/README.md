# `@audren-xyz/sdk` (`v1.14.2`)

Official **optional** TypeScript ESM SDK for **Audren** (`PROTOCOL_VERSION = 1`) — an open, neutral post-quantum privacy protocol on Solana. Developers never have to use this SDK or any Gateway; the on-chain program, published Anchor/Codama IDLs, and wire specification are always directly callable.

- **Zero elliptic-curve spend proofs:** Perfect-ZK `SmallWood+GKR` over official Plonky3 `Poseidon2-KoalaBear-t32` (`O(1)` `<= 1`-hash `889,192,448`-note/epoch Redundant 4-ary `16×16` MASP Forest, unbounded multi-epoch, **`0 B` proving key**, `632 KB` `audren_prover.wasm`, `~0.6–1.6 s` single-thread Node V8 / desktop browser).
  - `SUITE_1IN_UNION` (default, zero proximity-gap conjecture, `~15.0 KB` proof)
  - `SUITE_1IN_COMPACT` (opt-in express, `~11.4 KB` proof — single-tx ready at `12 KB` Solana transactions)
  - `SUITE_2IN_COMPACT` (2-in/2-out note merge, `~14.1 KB` proof)
- **Zero required off-chain indexer:** Pure Solana `getMultipleAccounts` (`gMA`) sync reconstructing both the `O(1)` Redundant 4-ary Commitment Forest and `256`-shard Depth-30 `SHA-256` Indexed Nullifier Merkle Tree (`$0` permanent nullifier rent).
- **Hybrid PQ Confidentiality & Mode 2 View Keys:** IETF `draft-connolly-cfrg-xwing-kem-11` (`ML-KEM-768 + X25519`, `1,155 B` first-contact mail), `44 B` SelfBackup with separated `ReadOnlyViewKey`, and `44 B` forward-secure rotatable Contact Channels with 24-bit view tags.
- **1-TX Everyday Spending Cards:** `1,024`-tap tweaked-SHA-256 WOTS+ Spending Card (`0x0C`, `0x0F`, `0x11`, `0x12`) with `1 TX` settlement today (even under `ML-DSA-44` TxV2), `0.16 ms` signing, canonical SPL & Token-2022 custody, `576 B` stateless deterministic cold-seed reclaim, and `16 B` permanent tombstone.
- **Protocol-Agnostic Multi-Asset DeFi:** Ephemeral unlinkable DeFi keys (`DefiRecBundle`), dynamic output/refund memos, 1-step `0x05 ExecViaEscrowMasp`, 2-TX `0x0D`/`0x0E` Heavy-DeFi Ticket (`~1.33M CU` free for Jupiter/Kamino/64-account routers), and 1-TX `0x12 CardSwap`.
- **First-Class Proof Permissions (`audren-permission/v2`):** `WalletPermissionController` + `PermissionProofVerifier` separating snapshot time, proof expiration, and permission duration across all 10 modes (one-time, expiring, scheduled, historical as-of slot, recurring, limited uses, recipient-specific, purpose-specific, revocable, ongoing until revoked) with zero Solana transactions per disclosure.
- **Portable Bearer Claim Links (`audb1…`):** Zero-KEM claim links for any SPL, Token-2022, or Native SOL asset.

## Entrypoints

- `@audren-xyz/sdk` — Core wallet, `Poseidon2-KoalaBear-t32`, X-Wing, Contact Channels, WOTS+ Spending Card, `gMA` forest & 256-shard IMT, all 18 instruction builders (`0x01..=0x12`), `AudrenGatewayClient`, dynamic multi-asset token registry, DeFi adapters
- `@audren-xyz/sdk/prover` — Integrity-verified `audren_prover.wasm` prover & verifier (`0 B` proving key)
- `@audren-xyz/sdk/worker` — Non-blocking Web Worker prover client
- `@audren-xyz/sdk/idl` — Embedded Codama `v1.8.0` and Anchor `v0.31+` IDLs
