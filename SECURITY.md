# Security Policy — Audren

## Cryptographic & Security Invariants

- **Vault Spend Soundness (`0x04`, `0x05`, `0x0D`, `0x13`/`0x14`):** 100% Perfect-ZK, zero-conjecture hash-based `SmallWood+GKR` (`eta = 26`) over official Plonky3 `Poseidon2-KoalaBear-t32` with two-round SHA-256 tweaks (`SUITE_1IN_UNION` 1-in single-stage and `SUITE_2IN_UNION` 2-in/2-out via 2-stage resumable verification). Zero elliptic curves, zero lattices, zero proximity-gap conjecture, and `0 B` trusted setup proving key.
- **In-Circuit Split Viewing Keys:** `pk = H_PK(spend_sk, nk)` and `nf = H_NF(nk, rho, pos)` separate cold `spend_sk`, watch-only `FullViewingKey` (`audfvk1…`, cannot forge spends), and merchant `IncomingViewingKey` (`audivk1…`, cannot see change or spentness).
- **Nullifier Double-Spend Prevention:** `256`-shard Depth-30 SHA-256 Indexed Merkle Tree (`AUDRIM30`, `ImtShard`) plus sequential `NullifierPage` (`AUDRNFP1`) — `$0` permanent per-spend nullifier PDA rent with full pure-`gMA` zero-indexer recovery.
- **Everyday Spending Cards (`0x0C`, `0x0F`, `0x11`, `0x12`):** Pure hash-based `1,024`-tap tweaked-SHA-256 WOTS+ one-time signatures (`CardReplay = 7135`), canonical `card_ata` PDA, stateless deterministic `576 B` cold-seed reclaim (`0x11 mode=0`), inactivity timeout reclaim (`0x11 mode=1`), and permanent `16 B` `AUDRCDCL` tombstone preventing post-close replay.
- **Memo Confidentiality (`0x07`, `0x08`):** Hybrid post-quantum IETF X-Wing (`draft-connolly-cfrg-xwing-kem-11`: `ML-KEM-768 + X25519`, `1,166 B` first-contact mail in `CiphertextPage`) plus `55 B` ChaCha20-Poly1305 SelfBackup and forward-secure rotatable `55 B` Contact Channels with `24-bit` view tags and encrypted 88-bit `inv_ref` in `CompactMemoPage`.
- **Custody Isolation (`0x05 ExecViaEscrowMasp`, `0x0D`/`0x0E` Heavy-DeFi Ticket):** Nullifiers are inserted into the Depth-30 SHA-256 IMT before external router CPI; only an ephemeral per-swap `audren_esca` PDA signs; all program-owned PDAs and vault custody accounts are blocked from `router_accounts`; exact `funded_delta` dust immunity, mandatory `146 B` `DefiRecBundle` cold recovery, per-asset `VaultGuard` (single-transaction cap + net outflow cap per window), and a strict 7-extension Token-2022 allowlist (`TransferFeeConfig`, `MetadataPointer`, `TokenMetadata`, `GroupPointer`, `TokenGroup`, `GroupMemberPointer`, `TokenGroupMember` — rejecting `PermanentDelegate`, `TransferHook`, `NonTransferable`, `DefaultAccountState`, `ConfidentialTransfer`, `Pausable`, and all other unallowlisted extensions) are enforced on-chain.
- **Exit Safety & Governance (`0x04`, `0x10`, `0x16`):** Whole-note public exits (`pub_amount > 0`, zero private change), DeFi timeout refunds (`0x0E mode=1`), Spending Card taps/reclaims, and permissionless `0x16 PinCheckpoint` stay open under `PAUSE_SOFT = 1`. PoolGuardian can only tighten/pause up to `PAUSE_SOFT`. Authority transfers use 2-step accept with `[100, 14d]` timelock (at `432,000` slots/day) + `24h` grace window. Per-asset `vault_tvl_cap` and optional `deposit_attester` protect freezable/custodial assets.
- **Solana L1 Boundary:** Outer Solana transaction envelopes are currently authenticated by Ed25519 at the Solana validator layer (upgrading to `SIMD-0759` `ML-DSA-44` on Solana's roadmap). Audren itself has zero elliptic-curve dependencies in spend verification, card signing, or repeat channels.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories or email `security@audren.xyz`:

- https://github.com/audren-xyz/audren/security/advisories/new

Do **not** open public GitHub issues for suspected vulnerabilities, exploit PoCs, or custody bypasses. Include reproduction steps (ideally a LiteSVM or unit test) and expected vs. observed behavior.
