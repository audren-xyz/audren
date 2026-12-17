# `@audren-xyz/sdk` (`v1.10.8`)

Official **optional** TypeScript ESM SDK for **Audren** (`PROTOCOL_VERSION = 1`) — an open, neutral post-quantum privacy protocol on Solana. (Developers never have to use this SDK or any Gateway; the on-chain program, published Anchor/Codama IDLs, and wire specification are always directly callable.)

- **Zero elliptic-curve spend proofs:** `SmallWood+GKR` over KoalaBear `Poseidon2-KB` (`TREE_DEPTH = 31`, `536.8M` bundles, **`0 B` proving key**, `421 KB` `audren_prover.wasm`, `~0.3–1 s` typical desktop browser/Node V8, slower on mobile/PoW tail).
- **Zero required off-chain indexer:** Pure Solana `getMultipleAccounts` (`gMA`) sync reconstructing both Depth-31 Commitment Tree and Depth-30 `SHA-256` Indexed Nullifier Merkle Tree.
- **Hybrid PQ Confidentiality:** IETF Internet-Draft `draft-connolly-cfrg-xwing-kem-11` + Pruned 24-bit view-tag PQ Contact Channels (`13 B` repeat memos, `21 B` deposit memos; check live Gateway quotes at `https://gateway.audren.xyz/v1/quote`).
- **1-TX Everyday Spending Cards:** Pure-TS RFC 8554 §5.1 `LMS_SHA256_M32_H10` + `LMOTS_SHA256_N32_W4` signing & verification (`0x12..=0x16`).
- **Protocol-Agnostic DeFi:** `AudrenSwapRouter` (Jupiter, DFlow, OKX, Titan, Bedrock, bloXroute) + `KaminoPrivateClient` via 16-shard `0x0A ExecViaEscrow` and 1-TX `0x14 CardSwap`.
- **First-Class Proof Permissions (`audren-permission/v1`):** `WalletPermissionController` + `PermissionProofVerifier` separating snapshot time, proof expiration, and permission duration across all 10 modes (one-time, expiring, scheduled, historical as-of slot, recurring, limited uses, recipient-specific, purpose-specific, revocable, ongoing until revoked) with zero Solana transactions per disclosure.

## Entrypoints

- `@audren-xyz/sdk` — Core wallet, `Poseidon2-KB`, X-Wing, 24-bit memos, `LMS_H10`, `gMA` trees, instruction builders, `AudrenGatewayClient`, DeFi adapters
- `@audren-xyz/sdk/prover` — Integrity-verified `audren_prover.wasm` prover & verifier (`0 B` proving key)
- `@audren-xyz/sdk/worker` — Non-blocking Web Worker prover client
- `@audren-xyz/sdk/idl` — Embedded Codama `v1.8.0` and Anchor `v0.31+` IDLs
