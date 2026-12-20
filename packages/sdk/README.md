# `@audren-xyz/sdk` (`v1.16.1`)

Official **optional** TypeScript ESM SDK for **Audren** (`PROTOCOL_VERSION = 1`) — an open, neutral protocol for **private payments on Solana**. Developers never have to use this SDK or any Gateway; the on-chain program, published Anchor/Codama IDLs, and wire specification are always directly callable.

- **Zero-Conjecture Shielded Vault & Local Proving:** Multi-asset private savings and transfers across Native SOL, Classic SPL, and compatible Token-2022 (`TransferFeeConfig`, `MetadataPointer`, `TokenMetadata`, `GroupPointer`, `TokenGroup`, `GroupMemberPointer`, `TokenGroupMember`) using the bundled `622 KiB` (`636.5 KB`) browser/Node WASM prover (zero proving key, zero proximity-gap conjecture), optional user-set on-chain `validUntilSlot` proof expiry, seed-recoverable outbound Bearer Claim Links, and Multi-TX Selective Disclosure Bundles:
  - `SUITE_1IN_UNION` (`1`): 1-in/2-out zero-conjecture union bound (`~15.0 KB`, single-TX verify)
  - `SUITE_2IN_UNION` (`3`): 2-in/2-out zero-conjecture payment, merge, and Mode 3 sum proof (`~18.2 KB`, 2-stage resumable verification via `ProofState` PDA with 100% rent refund)
- **Direct Solana RPC Sync (No Indexer) & `CheckpointRing` Immunity:** Reconstructs pool commitments, spent nullifiers, active checkpoints, and wallet balances purely via `getMultipleAccounts` from a 32-byte recovery seed or watch-only viewing key.
- **3-Tier Key Hierarchy & Encrypted Invoice Refs:** Cold spending key (`spendSk`), watch-only `FullViewingKey` (`audfvk1…`, full balances + spentness + DeFi tracking without spend capability), and merchant `IncomingViewingKey` (`audivk1…`, incoming detection + 88-bit encrypted `invRef` at `$0` extra rent), paired with Hybrid post-quantum `X-Wing` (`1,166 B`) and rotatable `55 B` Contact Channels.
- **Everyday Spending Cards:** 1,024-tap disposable cards settling in a single Solana transaction across SOL, SPL, and compatible Token-2022, with cold-seed reclaim.
- **Composable Private DeFi Escrows:** One-time per-swap escrows (`0x05` & `0x0D`/`0x0E`) compatible with any escrow-compatible Solana program, DEX, aggregator, or vault—with ephemeral cold recovery, partial-fill re-shielding, `AudrenSwapRouter` (live Jupiter execution + quote URL builders for 6 venues), and `KaminoPrivateClient` planning helpers.
- **Zero-TX Proof Permissions (`audren-permission/v2`):** `WalletPermissionController` + `PermissionProofVerifier` separating snapshot time, proof expiration, and permission duration across all 10 modes with zero Solana transactions per disclosure.
- **Portable Bearer Claim Links (`audb1…`):** Shareable private claim links for Native SOL, Classic SPL, and compatible Token-2022 assets.

## Entrypoints

- `@audren-xyz/sdk` — Wallet recovery, 3-tier viewing keys, Contact Channels, Spending Cards, all 22 instruction builders (`0x01..=0x16`), `AudrenGatewayClient`, dynamic token discovery, DeFi adapters, and Proof Permissions
- `@audren-xyz/sdk/prover` — Integrity-verified `audren_prover.wasm` local prover and verifier
- `@audren-xyz/sdk/worker` — Non-blocking Web Worker prover client
- `@audren-xyz/sdk/idl` — Embedded Codama `v1.8.0` and Anchor `v0.31+` IDLs
