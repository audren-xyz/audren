# Audren Verifier Assurance & Cryptographic Testing Register (`v2.0.0`)

This document records the verifier error-code completeness matrix, the static `unsafe` inventory, date-pinned nightly Miri execution, check-disabling verifier mutation testing, bounded zero-panic fuzzing, and the tests that the deployed ELF itself must pass, for **Audren `v2.0.0`**.

All gates described below run automatically in [`.github/workflows/verifier-assurance.yml`](../.github/workflows/verifier-assurance.yml) (on push to `main`, daily cron, and `workflow_dispatch`) alongside [`.github/workflows/ci.yml`](../.github/workflows/ci.yml).

---

## 1. Disjoint 40-Code Verifier Error Inventory (`20 + 15 + 3 + 2 = 40`)

Every `Err(8xxx)` verifier refusal code in `crates/audren-stark-core` belongs to exactly one of four disjoint classes:

| Class | Count | Error Codes | Verification Mechanism |
|---|---:|---|---|
| **Class 1 — Public Verifier Entrypoints** | **20** | `8102`, `8103`, `8203`, `8204`, `8206`, `8211`, `8212`, `8213`, `8300`, `8301`, `8302`, `8304`, `8305`, `8306`, `8307`, `8390`, `8600`, `8601`, `8602`, `8603` | Isolated negative vectors asserting exact `Err(code)` in `audren_stark_core::tests::verifier_error_code_40_matrix` (including `verify_audren_proof`, `verify_audren_stage1`, `verify_audren_stage2`, `verify_mode3_permission`, `verify_card_sig`, `verify_card_swap_sig`, `verify_card_reclaim_sig`, WOTS+ checksum-chain isolation for `8601`, and `absorb_pow_u32` for `8390`). |
| **Class 2 — Helper-Reachable Checks** | **15** | Public helpers (13): `8101`, `8105`, `8200`, `8201`, `8202`, `8210`, `8220`, `8221`, `8222`, `8223`, `8224`, `8226`, `8227`<br>Internal GKR helpers (2): `8303`, `8391` | Isolated exact `Err(code)` assertions in `verifier_error_code_40_matrix` (`unpack_kb31`, `unpack_kb4`, `digest_from_bytes`, `verify_merkle_multiproof`, `verify_decs_prefix`, `verify_lvcs_open`, `SwParams::validate`) and `gkr::adaptive_negative_tests::internal_verifier_helper_error_codes_and_invariants` (`read_pow_u16`, `read_pow_u32`, `eval_eq_slice`). |
| **Class 3 — Transcript-Exceptional Guards** | **3** | `8311`, `8312`, `8313` | Zero-challenge guards (`r == 0`, `rho_g == 0`; probability `2^-124` over live SHA-256 Fiat-Shamir) exercised directly on internal helpers in `gkr::adaptive_negative_tests::internal_verifier_helper_error_codes_and_invariants`; `8313` is also recorded in [`docs/verifier-mutants-survivors.txt`](./verifier-mutants-survivors.txt). |
| **Class 4 — Structural Invariants** | **2** | `8225`, `8399` | `8225` (`deg_plus_1() > 64`) is statically implied by `MAX_SW_COLS (37) + MAX_SW_ELL (8) = 45 <= 64` (compile-time `const { assert!(...) }`). `8399` (`gpos == gkr_cnt && ppos == pow_slice.len()`) is guaranteed by fixed-layout GKR parsing (`gkr_kb4_count` / `gkr_pow_bytes`). Both are verified structurally and recorded in [`docs/verifier-mutants-survivors.txt`](./verifier-mutants-survivors.txt). |

**Total:** `20 + 15 + 3 + 2 = 40` distinct verifier error codes with zero bare `.is_err()` assertions in the verifier refusal suite.

---

## 2. Static `unsafe` Inventory (`crates/audren-stark-core/src/`)

Static audit of all non-test `unsafe` sites in `crates/audren-stark-core/src/` (**35 sites total**: 1 `unsafe fn` + 34 `unsafe` blocks):

| File | Count | Exact Non-Test Lines | Category & Safety Invariant |
|---|---:|---|---|
| `field.rs` | 7 | `416`, `464`, `470`, `489`, `527`, `572`, `599` | `dot_chunk` (`unsafe fn`), `dot_kb_base`, `dot_kb4_base`, `dot_kb4_kb4` — pointer-incremented unrolled inner products bounded strictly by `a.len() == b.len()` and chunk lengths (`<= 508` / `<= 252`). |
| `sha_backend.rs` | 1 | `260` | `FsTranscript::squeeze_kb` — `out.get_unchecked_mut(written)` guarded strictly by `while written < out.len()`. |
| `poseidon2.rs` | 4 | `472`, `476`, `479`, `482` | `Poseidon2Trace::drop` — `core::ptr::write_volatile` secret-trace zeroization. |
| `smallwood.rs` | 4 | `801`, `804`, `920`, `923` | `SwCommitState::drop` & prover chunk-buffer wipe — `core::ptr::write_volatile` witness/mask polynomial zeroization. |
| `gkr.rs` | 16 | `1821`, `1827`, `1865`, `1891`, `1918`, `3042`, `3045`, `3048`, `3081`, `3084`, `3112`, `3131`, `3152`, `3171`, `3179`, `3375` | 5 zero-copy little-endian byte-slice views (`from_raw_parts` over `#[repr(transparent)] Kb(u32)` / `Kb4([Kb; 4])` under `#[cfg(target_endian = "little")]`) + 11 `core::ptr::write_volatile` prover witness/trace zeroizers. |
| `wallet.rs` | 3 | `1343`, `1351`, `2830` | `zeroize_bytes`, `zeroize_kb_slice`, and WOTS+ secret key wipe (`core::ptr::write_volatile`). |

---

## 3. Date-Pinned Nightly Miri Verification

Miri runs against the verifier-path `unsafe` blocks and volatile cleanup helpers on pinned toolchain **`nightly-2026-04-07`** (`rustc 1.96.0-nightly`, `miri 0.1.0`):

```bash
cargo +nightly-2026-04-07 miri test -p audren-stark-core --features prover,wallet -- \
  miri_verifier_unsafe_paths_and_cleanups \
  internal_verifier_helper_error_codes_and_invariants
```

- **Measured result:** `2 passed; 0 failed; 0 UB` (`216.24s` local run; CI gate in `.github/workflows/verifier-assurance.yml` explicitly parses `test result: ok. N passed` and fails if `N < 2`).

---

## 4. Check-Disabling Verifier Mutation Testing

[`scripts/mutate-verifier.py`](../scripts/mutate-verifier.py) systematically replaces verifier check conditions (`if <cond> { return Err(...); }`) outside `#[cfg(test)]` with `if false { ... }` inside an isolated temporary workspace copy and verifies that the test suite kills every mutant (or that an equivalent/redundant/unreachable survivor is explicitly documented in [`docs/verifier-mutants-survivors.txt`](./verifier-mutants-survivors.txt)):

```bash
python3 scripts/mutate-verifier.py \
  --target stark-core \
  --test-filter "verifier_error_code_40_matrix internal_verifier_helper_error_codes_and_invariants test_imt"
```

- **Target `stark-core` (`field.rs`, `sha_backend.rs`, `smallwood.rs`, `gkr.rs`, `wallet.rs::imt` and `wallet.rs::card_pq`):**
  - **68** check-disabling verifier mutants discovered.
  - **62 killed**, **6 written-justified** (`8225 #1`, `8399 #1`, `8313 #1`, the nullifier-tree position check `IMT_BAD_WITNESS #5` in `wallet.rs`, which the root and frontier checks repeat, and defense-in-depth redundant guards `8304 #2` & `8305 #3` in `verify_mode3_permission` that are identically enforced by `validate_public_inputs`), **0 unjustified survivors**, **0 invalid**, **0 timeouts**.
- **Target `program` (the functions listed in `PROGRAM_FUNCTIONS`: the `0x03`/`0x06`/`0x07`/`0x08`/`0x0B` checks in `program/src/lib.rs` and the nullifier-shard and rolling-history checks in `program/src/helpers.rs`):**
  - **59** check-disabling mutants discovered.
  - **55 killed**, **4 written-justified** (two repeat what `read_pool_config` checked in the same instruction, one is unreachable, one is repeated by the vault's minimum deposit), **0 unjustified survivors**.
  - Not part of CI, because every mutant needs its own program build: run `python3 scripts/mutate-verifier.py --target program` before a release.

---

## 5. Bounded Zero-Panic Fuzzing

- **Cryptographic verifier fuzzing (`crates/audren-stark-core/tests/fuzz_verifier_zero_panic.rs`):**
  Exercises `verify_audren_proof`, `verify_audren_stage1`, `verify_audren_stage2`, `verify_mode3_permission`, `verify_card_sig`, `verify_card_swap_sig`, `verify_card_reclaim_sig`, `unpack_kb31`, `unpack_kb4`, `digest_from_bytes`, `AudrenStage1Checkpoint::read_from`, and the nullifier shard (`claim` and `fold`) on arbitrary, truncated, oversized, and boundary-limb byte streams (`AUDREN_FUZZ_ITERS=256` default, `1024` in CI).
- **On-chain `0x06` FIPS 203 parser fuzzing (`program/src/lib.rs::tests::fips203_0x06_all_768_boundaries_and_zero_panic_fuzz`):**
  Tests all 768 ML-KEM-768 12-bit coefficient positions (`3328` accepted, `3329` and `4095` rejected with `ERR_BAD_NOTE = 7110`), all-zero keys, short slices, and randomized inputs with zero panics.

---

## 6. The Deployed ELF Itself Is Tested

`scripts/upgrade-program.sh test-elf` runs both LiteSVM suites, `crates/audren-client/tests/litesvm_e2e.rs` and `crates/audren-ffi/tests/cross_sdk_litesvm.rs`, complete, against the ELF of the deterministic Docker build (`AUDREN_VERIFIABLE_ELF`, `AUDREN_VERIFIABLE_MANIFEST`). Only after both have passed does it write `program/target/deploy/audren.tested.json`, bound to that ELF and commit, which the same script requires before any Devnet or Mainnet deploy.

Compute units measured in those suites. The number depends a little on the proof and on the addresses involved.

| Instruction | Measured | Limit the SDKs request |
|---|---:|---:|
| `0x03` deposit, SOL / token | 45,004 / 47,760 | 120,000 |
| `0x04` spend, shard trees 30 levels deep, 0 / 31 spends waiting | 1,231,122 / 1,215,040 | 1,380,000 |
| `0x04` spend with a first-contact mail / a repeat payment | 1,260,225 / 1,224,854 | 1,380,000 |
| `0x05` swap in one transaction, with a refund and a transfer fee | 1,353,630 | 1,400,000 |
| `0x0D` open a swap / `0x0E` settle it (without the router) | 1,249,833 / 67,496 | 1,390,000 / 1,400,000 |
| `0x13` + `0x14` spend of two notes, both shard trees 30 levels deep | 1,158,964 + 845,563 | 1,300,000 + 950,000 |
| `0x06` register receiving keys / revoke them | 11,680 / 2,081 | 40,000 |
| `0x0C` open a Card / `0x0F` pay / `0x12` swap / `0x11` cold reclaim | 12,156 / 50,022 / 57,685 / 49,307 | 60,000 / 90,000 / 120,000 + route / 90,000 |
| `0x16` pin a checkpoint | 5,770 | 25,000 |
| `0x17` fold 1 / 2 / 3 / 8 spends into a tree 30 levels deep | 20,316 / 38,783 / 57,250 / 149,545 | 25,000 each |
