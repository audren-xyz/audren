# `audren-client` (`crates/client`) — Rust SDK

Official Apache-2.0 Rust SDK for **Audren** (`v2.0.0`, `PROTOCOL_VERSION = 2`, zero HTTP dependencies — bring your own Solana RPC client or LiteSVM harness).

> **Cryptographic Posture:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. See [`docs/CRYPTOGRAPHIC_RESPONSE.md`](../../docs/CRYPTOGRAPHIC_RESPONSE.md).

## Capabilities

- **Keys, Dual Bech32m Addresses & X-Wing KEM:** Hash-based `spend_sk` / `spend_pk` / `nk`, hybrid PQ **X-Wing** (`draft-connolly-cfrg-xwing-kem-11`, `1,216 B` PK, `1,120 B` CT), compact `aud1...` addresses backed by `KemKeyRegistry`, full zero-RPC `audpq1...` addresses, and `audren:` payment URIs.
- **Native BLS12-381 Prover & Redundant Forest:** Embedded frozen `audren_joinsplit.pk` (~150–285 ms proving), HorizenLabs `Poseidon2(t=3)`, unified `H = 26` Regular Redundant Binary Forest (`52` peaks + `17` direct scalars), slab-shared byte-verified in-memory `SubrootMerkleCache` (`<= 25.60 MB` packed slabs, surviving UniFFI JSON calls), PQ symmetric `nk` self-memos, `encrypt_self_change_with_xwing_padding` constant-shape option, and `audren-bearer/v2` portable bearer notes with PQ-symmetric memos.
- **All 18 `audren_pq1_*` PDAs & 10 Instruction Builders (`0x10..=0x19`):** Zero-copy decoders for all 14 `AUDQ*` accounts, `GlobalRootHistory` dual-ring snapshot selection, zero-crank auto-`OpenPage`, selective timelock + in-place `RotateVk` (`0x17` action `9`), `PoolGuardian`, `VaultGuard`, `TripSoundnessCanary` (`0x18`), `ArchiveRoot` (`0x19`), arbitrary custom-program `ExecViaEscrow` (`0x15` with pre-prove flag validation), and `DefiSessionKeypair`.
- **Mode 1 / Mode 2 / Mode 3 Disclosures:** `SelectiveDisclosureProof`, `FullViewingKey` (with X-Wing decryption), and `ThresholdBalanceProof` (`audren-balance-proof/v2`, up to 8 subproofs, `<= 16,384 B` header, retired-VK fail-closed).

## Quickstart Snippet

```rust
use audren_client::{
    audren_core::{AUDREN_PROGRAM_ID, WSOL_MINT},
    balance_proof::{
        decode_balance_proof_header, verify_threshold_balance_proof_crypto,
        BalanceProofVerifyExpectation,
    },
    instructions::try_build_register_kem_key,
    keys::AudrenKeys,
    pda::{derive_pool_pda, derive_roots_pda, derive_tree_pda},
    prover::AudrenProver,
    store::CompactWalletStore,
};
use solana_address::Address;

// 1. Derive hash-based spend keys + hybrid PQ X-Wing KEM keys (use OsRng in production):
let keys = AudrenKeys::from_seed(&seed_32)?;
let fvk = keys.full_viewing_key();
let full_addr = keys.full_address().encode()?;   // audpq1... (zero-RPC X-Wing PK inline)
let short_addr = keys.address().encode()?;       // aud1... (register once via 0x13)

// 2. Canonical Pool #0 PDAs + one-time RegisterKemKey (0x13) + CompactWalletStore:
let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
let (pool_pda, _) = derive_pool_pda(&program_id, 0);
let (roots_pda, _) = derive_roots_pda(&program_id, 0);
let (tree_pda, _) = derive_tree_pda(&program_id, 0);
let reg_ix = try_build_register_kem_key(program_id, payer, &keys.xwing_pk)?;
let mut store = CompactWalletStore::new(0, 0);

// 3. Load embedded frozen BLS12-381 proving key for Transact / ExecViaEscrow / Mode 3:
let prover = AudrenProver::from_canonical_pk();

// 4. Verify a Mode 3 holdings proof header offline (zero RPC; pair with derive_balance_proof_rpc_accounts):
let proof = decode_balance_proof_header(header_str)?;
let exp = BalanceProofVerifyExpectation::new(WSOL_MINT, 20_000_000_000, "myapp.example", challenge_32);
let summary = verify_threshold_balance_proof_crypto(&proof, &exp)?;
```

See full runnable Rust examples in [`audren-xyz/examples/rust`](https://github.com/audren-xyz/examples/tree/main/rust) (`quickstart`, `shielded-transfer`, `institutional-audit`, `custom-escrow-cpi`).

## Verification

```bash
cargo test -p audren-client --release --lib
cargo test -p audren-client --release --test conformance_vectors
cargo test -p audren-client --release --test litesvm_e2e -- --nocapture
```
