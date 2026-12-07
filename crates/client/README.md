# `audren-client` — Audren Rust SDK

Native Rust SDK for **Audren** (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`), re-exporting `audren_core` and `audren_circuits` and verified byte-for-byte against [`spec/test-vectors.json`](../../spec/test-vectors.json) and real deterministic sBPFv3 `audren.so` in LiteSVM CI.

## Module Map & Capabilities

- **`keys`** — `AudrenKeys`, `FullViewingKey` (Mode 2), `SelectiveDisclosureProof` (Mode 1), deterministic `DefiSessionKeypair`, BIP-350 Bech32m `aud1...` addresses (rejecting non-canonical `spend_pk`, whitespace, mixed case, and low-order X25519 `view_pk` points), `is_valid_audren_address`, `build_audren_payment_uri` / `parse_audren_payment_uri`, and `106 B` SoA versioned memo / PQ symmetric `nk`-keyed self-memo (`encrypt_self_note_memo`, `prepare_dynamic_self_note_memo`) / `AUD1DYN1` dynamic output / `AUD1RFD1` lossless refund memo crypto (`<redacted>` `Debug` formatting on secret types).
- **`bearer`** — `audren-bearer/v1` portable post-quantum bearer notes (`audb1...` BIP-350 Bech32m codec, `#fragment`-only `audren:claim#...` / `https://...#...` claim URI codec rejecting query/path leakage fail-closed, `derive_bearer_seed` / `derive_bearer_keys`, `prepare_bearer_note` / `prepare_dynamic_bearer_deposit`, deterministic `decoy_key` inspection planners `plan_bearer_inspect_pages` [HRW historical page decoys] / `plan_bearer_inspect_nullifiers` [keyed-hash counter decoys], offline verification `verify_bearer_note_from_accounts` taking caller-verified owner-aware `nullifier_exists`, `scan_pages_for_bearer_secret` sender recovery, and `InspectedBearerNote::to_owned_note` feeding generic `prove_joinsplit*` with `omit_nf1 = true` economy spends).
- **`pda`** — All 15 canonical `audren_*` PDAs (including `GlobalRootHistory` `audren_roots` `249YJTuRtiKAnh346Tc18kF9bHrktdrTzyJMtvUKUgC7`, `PoolGuardian` `audren_guardian`, `VaultGuard` `audren_guard`, and `RootCheckpoint` `audren_root_cp`) and canonical ATA derivations.
- **`prover`** — Native `ark-groth16` `AudrenProver` (~90–140 ms locally on `17,861` R1CS) with embedded canonical `audren_joinsplit.pk`, fallible `try_prove_with_seed` (returns `Err` instead of panicking on unsatisfied witnesses), and 1-call store JoinSplit proving (`StoreJoinSplitOutputSpec`, `prove_joinsplit_from_store_with_rng`, `prove_joinsplit_from_store_os_rng`, `prove_joinsplit_from_store_with_seed`).
- **`store`** — Zero-indexer `CompactWalletStore` (freezes `384 B` intra-subtree siblings per owned note, discards raw sealed pages, rejects zero-amount notes, supports bidirectional Rust <-> TypeScript JSON serialization, dual-ring `GlobalRootHistory` snapshot selection via `GlobalRootHistory::select_snapshot_for_notes`, post-seal `prev_sealed_leaves` pruning, and unopinionated coin selection & multi-note consolidation planners with `exclude_nullifiers`: `NoteSelectionStrategy`, `select_input_notes`, `select_input_notes_excluding`, `plan_consolidation_pairs`, `plan_multi_note_spend`).
- **`scanner`** — Privacy-first ordinary Solana RPC `getMultipleAccounts` sync (`SyncPrivacyMode::Strict` default with `nk`-keyed Rendezvous HRW decoys & large-pool dyadic HRW fallback, opt-in `SyncPrivacyMode::Fast` with SoA `dataSlice`), `fetch_root_history` (`finalized`-first + `confirmed`-fallback), and uniform batched witness reconstruction (`reconstruct_witness_for_notes`, `reconstruct_witness_for_notes_with_batch`, `reconstruct_witness_for_notes_with_snapshot_batch`).
- **`instructions`** — Fallible `try_build_*` and panicking `build_*` builders for Tags `0..=10` (`InitPool`, `InitLane`, `OpenPage`, `Deposit` incl. `try_build_deposit_with_options` for `0x10 SEPARATE_RENT_PAYER` & `0x20 DYNAMIC_MEMO`, `InitRootHistory`, `Transact`, `ExecViaEscrow`, `SetPaused`, `UpdatePool`, `TripSoundnessCanary`, `ArchiveRoot` via `try_build_archive_root`), `plan_auto_open_pages` / `build_auto_open_page_ixs` (`u64::MAX` for mandatory rollover pages, `0` for proactive pages; `try_build_open_page` / `build_open_page` require explicit `max_payer_deficit: u64`), `extra_writable_pubkeys` writability promotion on `ExecViaEscrow`, and calibrated bump-aware CU limit helpers.
- **`balance_proof`** — Mode 3 Live ZK Proof of Holdings & Threshold Proofs (`audren-balance-proof/v1`): reuses the frozen `vk_id = 0` Groth16 circuit off-chain with domain separator `"audren/v1/balance_proof"` (`compute_balance_proof_ctx_hash`, `derive_gateway_holdings_challenge`, `plan_threshold_balance_proof`, `plan_threshold_balance_proof_excluding`, `prove_threshold_balance_from_store`, `prove_threshold_balance_from_store_os_rng`, `prove_threshold_balance`, `verify_groth16_proof_192`, `verify_threshold_balance_proof_crypto`, `balance_proof_rpc_accounts`, `verify_threshold_balance_proof_on_chain`, `verify_threshold_balance_proof_on_chain_with_checkpoints`, multi-asset `portfolio_balance_proof_rpc_accounts`, `verify_portfolio_holdings_on_chain_with_checkpoints`, and `encode_balance_proof_header` / `decode_balance_proof_header`) to prove live unspent holdings (`>= 1` ownership or `>= X` threshold with hidden exact balance for a disclosed mint) across `1..=8` disjoint sub-proofs (up to 16 notes, zero consolidation) against live `GlobalRootHistory` or permanent `RootCheckpoint` (`AUD1CP01`) PDAs. Privacy boundary: proofs serialize the disclosed `mint`, `min_threshold`, `verifier_domain`, `challenge`, and `expires_at_unix`, and live unspentness checks each backing note's 0-byte `NullifierPDA` (`owner == program_id`) on Solana, disclosing those nullifier(s) to the verifier; rotate the note via a private self-transfer to isolate future spends.
- **`router`** — `DEFAULT_GATEWAY_URL` (`https://gateway.audren.xyz`), `DEFAULT_DEVNET_GATEWAY_URL` (`https://devnet-gateway.audren.xyz`), `JUPITER_CPI_EXCLUDED_DEXES` (8 venues), Token-2022 `TransferFeeConfig` / `TransferHook` / `ExtraAccountMetaList` / unsafe-self-pay helpers, random lane/shard pickers, and `ExecViaEscrow` account preparation.

> **Post-Quantum Readiness (Program `v1.7.0` / repo tag `v1.7.2`):** Note ownership (`spend_sk`, `spend_pk`, `nk`), commitments, nullifiers, and the Depth-20 Merkle tree are 100% hash-based (zero ECC spend keys); static self-owned deposit/change memos and static `audren-bearer/v1` (`audb1...`) portable bearer memos use PQ symmetric `nk`-keyed ChaCha20-Poly1305 (`encrypt_self_note_memo` / `prepare_bearer_note`, confidentiality independent of recipient X25519 ECDH; dynamic `AUD1DYN1` deposits/swaps and `AUD1RFD1` partial-fill refunds use `nk`-derived XOR masks stamped on-chain while instruction data carries the mask; send `#audb1...` links over an E2EE channel and treat like cash), strict HRW decoys key on `nk`, and Groth16 proofs satisfy formal zero-knowledge relative to public tx fields with fresh 32-byte CSPRNG proving randomness. BN254 proof soundness, third-party recipient X25519 memos (confidentiality only), and Solana L1 `Ed25519` remain classical today and are mitigated via `VaultGuard`, `PoolGuardian`, `PAUSE_HARD_FREEZE`, and permissionless `TripSoundnessCanary` (`Tag 9`). See [`docs/CRYPTOGRAPHIC_RESPONSE.md`](../../docs/CRYPTOGRAPHIC_RESPONSE.md).

> **Scope & optional Gateways:** `audren-client` has zero HTTP dependencies — HTTP Gateway v1 submission (`AudrenGatewayClient`) and Solana Transaction Version 1 (`0x81`) serialization live in TypeScript (`packages/sdk`). Using any Gateway is strictly optional: submit directly with your own wallet, fund a one-time burner wallet (from an external SOL source or a one-time `WITHDRAW_FLAG_UNWRAP_WSOL` withdrawal paid by an already-funded wallet or Gateway) for subsequent zero-gateway spends, or route through any operator running [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) over your own HTTP/RPC transport.

## Installation (`Cargo.toml`)

```toml
[dependencies]
audren-client = { git = "https://github.com/audren-xyz/audren.git", branch = "main" }
solana-address = { version = "~2.7.0", features = ["copy", "curve25519", "std"] }

# Recommended: compile Poseidon & BN254 field arithmetic with opt-level = 2 in dev builds
[profile.dev.package.light-poseidon]
opt-level = 2
[profile.dev.package.ark-ff]
opt-level = 2
```

## Quick Example

```rust
use audren_client::audren_core::AUDREN_PROGRAM_ID;
use audren_client::keys::AudrenKeys;
use audren_client::pda::{derive_pool_pda, derive_roots_pda};
use audren_client::store::CompactWalletStore;
use solana_address::Address;

let seed = [0x42u8; 32]; // Use OS CSPRNG in production!
let keys = AudrenKeys::from_seed(&seed);
let fvk = keys.full_viewing_key();
let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
let (pool_pda, _pool_bump) = derive_pool_pda(&program_id, 0);
let (roots_pda, _roots_bump) = derive_roots_pda(&program_id, 0);
let store = CompactWalletStore::new(0, 0);
```

See runnable examples in [`audren-xyz/examples/rust`](https://github.com/audren-xyz/examples/tree/main/rust) (`quickstart`, `institutional-audit`, `shielded-transfer`).

## Testing & Regenerating Conformance Vectors

```bash
# Unit & canonical conformance tests (ALWAYS use --release for fast Groth16 proving)
cargo clippy -p audren-client --tests -- -D warnings
cargo test -p audren-client --release --lib
cargo test -p audren-client --release --test conformance_vectors

# Full 25-suite LiteSVM E2E against real deterministic sBPFv3 ELFs
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-router/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-hook/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-cpi-caller/Cargo.toml --sbf-out-dir target/deploy
cargo test -p audren-client --release --test litesvm_e2e -- --nocapture

# Regenerate spec/test-vectors.json (ONLY when intentionally updating protocol vectors)
AUDREN_REGEN_VECTORS=1 cargo test -p audren-client --release --test conformance_vectors
```
