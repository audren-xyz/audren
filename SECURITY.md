# Security Policy — Audren

## Cryptographic & Security Invariants

- **Vault Spend Soundness:** Pure hash-based `SmallWood+GKR` (`SW128-DB`) over KoalaBear `Poseidon2-KB(t=16)`. Zero elliptic curves, zero lattices, and `0 B` trusted setup proving key.
- **Everyday Spending Cards (`0x12`–`0x16`):** Pure hash-based `RFC 8554 LMS_H10` one-time signatures (`1,024` spends per card, strictly monotonic index check `LmsIndexReplayed = 7046`, 2-step lost-phone preimage recovery `0x16 EmergencySweepCard`).
- **Memo Confidentiality:** Hybrid post-quantum IETF X-Wing (`ML-KEM-768 + X25519`) for first-contact handshakes plus SHA-256 symmetric stream + 24-bit view-tag Contact Channels for repeat contacts and self-memos.
- **Custody Isolation (`0x0A ExecViaEscrow`):** Nullifiers are inserted into the Depth-30 SHA-256 IMT before external router CPI; only the active system-owned zero-data `audren_escrow` shard (`0..16`) signs; all vault custody accounts and program PDAs are blocked from `router_accounts`; exact vault delta + per-mint `VaultGuard` + Token-2022 `PermanentDelegate`/`CpiGuard` restrictions enforced.
- **Exit Safety (`0x0B Exit`):** Whole-note exits remain open during `PAUSE_SOFT = 1` within per-mint `VaultGuard` caps, and authority renouncement is rejected while finite `VaultGuard` outflow limits remain active (`ActiveGuardsBlockRenounce = 7042`).
- **Solana L1 Boundary:** Outer Solana transaction envelopes are currently authenticated by Ed25519 at the Solana validator layer. Audren itself has zero elliptic-curve dependencies in spend verification, card signing, or repeat channels.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories:

- https://github.com/audren-xyz/audren/security/advisories/new

Do **not** open public GitHub issues for suspected vulnerabilities, exploit PoCs, or custody bypasses. Include reproduction steps (ideally a LiteSVM or unit test) and expected vs. observed behavior.
