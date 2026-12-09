# `audren-client` (`crates/client`) — Rust SDK

Official Apache-2.0 Rust SDK for Audren v2 (`v2.0.0`, `PROTOCOL_VERSION = 2`, zero BN254, zero HTTP dependencies).

> **Cryptographic Posture:** Zero BN254 in Audren v2, hash-based note ownership, hybrid PQ confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. See [`docs/CRYPTOGRAPHIC_RESPONSE.md`](../../docs/CRYPTOGRAPHIC_RESPONSE.md).

## Capabilities

- **Keys, Dual Bech32m Addresses & X-Wing KEM:** Hash-based `spend_sk` / `spend_pk` / `nk`, hybrid PQ **X-Wing** (`draft-connolly-cfrg-xwing-kem-11`, `1,216 B` PK, `1,120 B` CT), compact `aud1...` addresses backed by `KemKeyRegistry`, full zero-RPC `audpq1...` addresses, and `audren:` payment URIs.
- **Native BLS12-381 Prover & Redundant Forest:** Embedded frozen `audren_joinsplit.pk`, HorizenLabs `Poseidon2(t=3)`, unified `H = 26` Regular Redundant Binary Forest (`52` peaks + `17` direct scalars), PQ symmetric `nk` self-memos, `encrypt_self_change_with_xwing_padding` constant-shape option, and `audren-bearer/v2` portable bearer notes with PQ-symmetric memos.
- **All 18 `audren_pq1_*` PDAs & 10 Instruction Builders (`0x10..=0x19`):** Zero-copy decoders for all 14 `AUDQ*` accounts, `GlobalRootHistory` snapshot selection, zero-crank auto-`OpenPage`, selective timelock + in-place `RotateVk` (`0x17` action `9`), `PoolGuardian`, `VaultGuard`, `TripSoundnessCanary` (`0x18`), `ArchiveRoot` (`0x19`), `ExecViaEscrow` (`0x15`), and `DefiSessionKeypair`.
- **Mode 1 / Mode 2 / Mode 3 Disclosures:** `SelectiveDisclosureProof`, `FullViewingKey` (with X-Wing decryption), and `ThresholdBalanceProof` (`audren-balance-proof/v2`, up to 8 subproofs, `<= 16,384 B` header, retired-VK fail-closed).

## Verification

```bash
cargo test -p audren-client --release --lib
cargo test -p audren-client --release --test conformance_vectors
cargo test -p audren-client --release --test litesvm_e2e -- --nocapture
```
