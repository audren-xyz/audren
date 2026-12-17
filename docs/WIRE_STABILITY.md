# Audren Wire Stability Specification (`PROTOCOL_VERSION = 1`)

All wire formats across `program/`, `crates/audren-core/`, `crates/audren-cpi/`, `packages/sdk/`, `packages/swift/`, `packages/kotlin/`, and `audren-xyz/gateway` derive from `crates/audren-core/src/lib.rs`. IDL/error/seed parity and supply-chain checks are enforced by `python3 idl/verify-idl.py`, while byte-for-byte cross-language wire parity is verified in CI by the dedicated Rust (`conformance_vectors`), UniFFI (`conformance_ffi`), TypeScript, Swift, and Kotlin test-vector suites against `spec/test-vectors.json`.

## Canonical Program Identity

- **Program ID:** `AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De`

## Account Discriminators & Exact Sizes (`<= 10,240 B` CPI Page Bound)

- `PoolState` (`AUDRPOOL`): `8,384 B`, seed `["audren_pool"]` (key offsets from `crates/audren-core/src/lib.rs`: `0..8` magic, `8` version, `13` paused, `16..24` `next_bundle_idx`, `24..56` `cm_root`, `72..104` `nf_root`, `104..112` `nf_next`, `112..116` `ledger_seq`, `116..120` `kem_seq`, `120..124` `active_guards`, `128..160` `authority`, `192..224` `guardian`, `224..232` `authority_epoch`)
- `CompactLedgerPage` (`AUDRLEDG`): `10,240 B` (`16 B` header + length-prefixed records), seed `["audren_ledger", seq_le_u32]`
- `KemPage` (`AUDRKEMP`): `10,240 B` (`16 B` header + `9 × 1,129 B` KEM entries [`9 B` header + `1,120 B` X-Wing ciphertext], `1,131 B` framed), seed `["audren_kem", seq_le_u32]`
- `VaultGuard` (`AUDRGRD0`): `48 B`, seed `["audren_guard", mint]` (`0..8` magic, `16..24` `max_single_tx`, `24..32` `window_cap`, `32..40` `window_used`, `40..48` `window_start_slot`; fixed `150`-slot window)
- `KemKeyRegistry` (`AUDRKREG`): `1,224 B` (`8 B` magic + `1,216 B` X-Wing pk), seed `["audren_kem_key", kem_id]`
- `CardState` (`AUDRCARD`): `128 B`, seed `["audren_card", lms_root, lms_i, rec_hash]` (`0..8` magic, `8..40` `lms_root`, `40..56` `lms_i`, `56..60` `next_q` u32 LE, `60` bump, `72..104` `rec_hash`)
- `ProofBuffer` (`AUDRPBUF`): `36,048 B` (`48 B` header + `36,000 B` payload)
- `CommittedProofBuffer` (`AUDRCBUF`): `36,432 B` (`432 B` header: `48 B` base + `12 x 32 B` chunk hashes + `36,000 B` payload)
- `VerifiedTicket` (`AUDRTCKT`): `360 B`, seed `["audren_ticket", payer, nonce_le_u64]`

## Compact Ledger Record Packing

Every record inside `CompactLedgerPage` is prefixed with a `u16` little-endian byte length (`2 B` framing):

- **Deposit (`rec[0] == 0x01`):** `1 B kind + 32 B cm0 + 21 B memo = 54 B` payload (`56 B` framed; `182` deposits per `10,240 B` page).
- **Transact / ExecViaEscrow (`rec[0] == 0x02`):** `1 B kind + 1 B packed(n_out | (n_kem << 2)) + 64 B (nf0 || nf1) + n_out * 32 B cms + n_out * 13 B memos` (`111 B` 1-out / `156 B` 2-out [`158 B` framed; `64`/page] / `201 B` 3-out [`203 B` framed; `50`/page]).
- **Exit (`rec[0] == 0x03`):** `1 B kind + 64 B (nf0 || nf1) = 65 B` payload (`67 B` framed; `152` exits per `10,240 B` page).
- **Fail-Closed Instruction Dispatch:** Unrecognized tags outside `0x01..=0x16` always fail closed with `AudrenError::InvalidInstruction (7000)`. Tags `0x17..=0xFF` and `mode` bytes `5..=127` in `0x08 VerifyAndMintTicket` / `0x0B Exit` are reserved for future cryptographic agility (new PQ proof profiles, optional trustless batch verifiers, or additional card signature schemes) without mutating existing `AUDR*` account layouts.
- **Solana Transaction v1 (`0x81`, `4,096 B` → `8,192 B` `SIMD-0742` → `12,288 B`) & v2 (`0x82`, `SIMD-0759` `ML-DSA-44`):** Multi-kilobyte instructions (`Transact`, `ExecViaEscrow`, `Exit`, `CardPay`, `CardSwap`, `CardSweepClose`, `RegisterKemKey`) target Solana Transaction v1 (`0x81`, `4,096 B` today) and automatically scale to `8,192 B` / `12,288 B` and `SIMD-0759` TxV2 (`0x82`) with zero on-chain program changes (`program/src/buffers.rs` enforces no hardcoded per-chunk ceiling). Compact operations (`InitPool`, `Deposit` without KEM, `OpenPage`, `InitCard`, `EmergencySweepCard`) fit in Legacy (`1,232 B`), v1 (`0x81`), or v2 (`0x82`).
- **Embedded `.security.txt` & On-Chain Program Metadata:** Production `audren.so` embeds an immutable Neodyme `.security.txt` V1 section (zero runtime CU) and mirrors `idl/security.json` and `idl/audren.codama.json` on-chain via `@solana-program/program-metadata@0.11.0`.
