# `@audren-xyz/sdk` (`v1.14.3`)

Official **optional** TypeScript ESM SDK for **Audren** (`PROTOCOL_VERSION = 1`) — an open, neutral protocol for **private payments on Solana**. Developers never have to use this SDK or any Gateway; the on-chain program, published Anchor/Codama IDLs, and wire specification are always directly callable.

- **Shielded Vault & Local Proving:** Multi-asset private savings and transfers across Native SOL, Classic SPL, and compatible Token-2022 using the bundled `632 KB` browser/Node WASM prover (zero proving key):
  - `SUITE_1IN_UNION` (default zero-conjecture suite, `~15.0 KB`)
  - `SUITE_1IN_COMPACT` (governance-gated express suite, `~11.4 KB`)
  - `SUITE_2IN_COMPACT` (2-in/2-out private merge, `~14.1 KB`)
- **Direct Solana RPC Sync (No Indexer):** Reconstructs pool commitments, spent nullifiers, and wallet balances purely via `getMultipleAccounts` from a 32-byte recovery seed.
- **Encrypted Memos & Contact Channels:** Hybrid post-quantum `X-Wing` for first-contact stealth mail, compact self-backups (with separated read-only view key), and rotatable symmetric channels for repeat contacts.
- **Everyday Spending Cards:** 1,024-tap disposable cards settling in a single Solana transaction across SOL, SPL, and compatible Token-2022, with cold-seed reclaim.
- **Private DeFi Escrows:** One-time per-swap escrows with ephemeral recovery, partial-fill re-shielding, `AudrenSwapRouter`, and `KaminoPrivateClient` planning helpers.
- **Zero-TX Proof Permissions (`audren-permission/v2`):** `WalletPermissionController` + `PermissionProofVerifier` separating snapshot time, proof expiration, and permission duration across all 10 modes with zero Solana transactions per disclosure.
- **Portable Bearer Claim Links (`audb1…`):** Shareable private claim links for Native SOL, Classic SPL, and compatible Token-2022 assets.

## Entrypoints

- `@audren-xyz/sdk` — Wallet recovery, Contact Channels, Spending Cards, instruction builders, `AudrenGatewayClient`, dynamic token discovery, DeFi adapters, and Proof Permissions
- `@audren-xyz/sdk/prover` — Integrity-verified `audren_prover.wasm` local prover and verifier
- `@audren-xyz/sdk/worker` — Non-blocking Web Worker prover client
- `@audren-xyz/sdk/idl` — Embedded Codama `v1.8.0` and Anchor `v0.31+` IDLs
