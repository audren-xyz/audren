# Security Policy — Audren

## Cryptographic & Security Invariants

- **Vault Spend Soundness (`0x04`, `0x05`, `0x0D`):** 100% Perfect-ZK hash-based `SmallWood+GKR` over official Plonky3 `Poseidon2-KoalaBear-t32` with two-round SHA-256 tweaks (`SUITE_1IN_UNION` zero-conjecture default, `SUITE_1IN_COMPACT` governance-gated express, `SUITE_2IN_COMPACT` 2-in merge). Zero elliptic curves, zero lattices, and `0 B` trusted setup proving key.
- **Nullifier Double-Spend Prevention:** `256`-shard Depth-30 SHA-256 Indexed Merkle Tree (`AUDRIM30`, `ImtShard`) plus sequential `NullifierPage` (`AUDRNFP1`) — `$0` permanent per-spend nullifier PDA rent with full pure-`gMA` zero-indexer recovery.
- **Everyday Spending Cards (`0x0C`, `0x0F`, `0x11`, `0x12`):** Pure hash-based `1,024`-tap tweaked-SHA-256 WOTS+ one-time signatures (`CardReplay = 7135`), canonical `card_ata` PDA, stateless deterministic `576 B` cold-seed reclaim (`0x11 mode=0`), inactivity timeout reclaim (`0x11 mode=1`), and permanent `16 B` `AUDRCDCL` tombstone preventing post-close replay.
- **Memo Confidentiality (`0x07`, `0x08`):** Hybrid post-quantum IETF X-Wing (`draft-connolly-cfrg-xwing-kem-11`: `ML-KEM-768 + X25519`, `1,155 B` first-contact mail in `CiphertextPage`) plus `44 B` ChaCha20-Poly1305 SelfBackup (with separated Mode 2 `ReadOnlyViewKey`) and forward-secure rotatable `44 B` Contact Channels with `24-bit` view tags in `CompactMemoPage`.
- **Custody Isolation (`0x05 ExecViaEscrowMasp`, `0x0D`/`0x0E` Heavy-DeFi Ticket):** Nullifiers are inserted into the Depth-30 SHA-256 IMT before external router CPI; only an ephemeral per-swap `audren_esca` PDA signs; all program-owned PDAs and vault custody accounts are blocked from `router_accounts`; exact `funded_delta` dust immunity, mandatory `146 B` `DefiRecBundle` cold recovery, per-asset dual-cap `VaultGuard`, and Token-2022 forbidden-extension rejection (`PermanentDelegate`, `NonTransferable`, `DefaultFrozen`) are enforced on-chain.
- **Exit Safety & Governance (`0x04`, `0x10`):** Whole-note public exits (`pub_amount > 0`, zero private change), DeFi timeout refunds (`0x0E mode=1`), and Spending Card taps/reclaims stay open under `PAUSE_SOFT = 1`. PoolGuardian can only tighten/pause up to `PAUSE_SOFT`. Authority transfers use 2-step accept with `[50, 14d]` timelock + `24h` grace window.
- **Solana L1 Boundary:** Outer Solana transaction envelopes are currently authenticated by Ed25519 at the Solana validator layer (upgrading to `SIMD-0759` `ML-DSA-44` on Solana's roadmap). Audren itself has zero elliptic-curve dependencies in spend verification, card signing, or repeat channels.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories:

- https://github.com/audren-xyz/audren/security/advisories/new

Do **not** open public GitHub issues for suspected vulnerabilities, exploit PoCs, or custody bypasses. Include reproduction steps (ideally a LiteSVM or unit test) and expected vs. observed behavior.
