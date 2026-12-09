# Audren Post-Quantum Security & Cryptographic Response Guide

**Last reviewed:** `2026-12-08`  
**Protocol target:** Audren `v2.0.0` (`PROTOCOL_VERSION = 2`, Program ID `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`, `ProgramData` `Gj4hW4KuMTNR9YTPmixRPsNcMNwRvYTXdksxLgoGRiVM`, Pool `#0` `haGLF1kLnLNZ2Km2GMVDWvqAgJUf8r36aKxMiiPegPH`)  
**Cryptographic posture (radical honesty):** Zero BN254 in Audren v2, hash-based note ownership, hybrid PQ confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

> **Start here by role:**
> - **Audren wallet users & holders:** Read [Section 1 (At a Glance)](#1-at-a-glance-what-is-quantum-safe-today-vs-what-is-still-classical) and [Section 2.1 (For Wallet Users)](#21-for-wallet-users--depositors).
> - **Institutions, treasury teams & auditors:** Read [Section 1](#1-at-a-glance-what-is-quantum-safe-today-vs-what-is-still-classical), [Section 2.2](#22-for-institutions-treasury-teams--verifiers), and [Section 3 (Active On-Chain Safeguards, Interim Curve Discipline & Verifiable Recovery)](#3-active-on-chain-safeguards-interim-curve-discipline--verifiable-recovery).
> - **Self-hosted Gateway & RPC operators:** Read [Section 2.3](#23-for-self-hosted-gateway--rpc-operators) and [Section 5 (Threat Scenarios, Operator Playbooks & Phase 5 Cutover Runbook)](#5-threat-scenarios-operator-playbooks--phase-5-cutover-runbook).
> - **Security researchers & cryptographers:** See [Section 4 (Solana L1 vs. Audren Roadmap & 2027 Key Inventory)](#4-roadmap-what-solana-l1-covers-vs-what-audren-covers), [Section 6 (Primary-Source Research Ledger)](#6-primary-source-research-ledger--review-policy), and [`SECURITY.md`](../SECURITY.md) (`security@audren.xyz`).

---

## 1. At a Glance: What Is Quantum-Safe Today vs. What Is Still Classical

**Plain-English summary:** Audren v2 completely eliminates `BN254` (`alt_bn128`) following the December 6, 2026 Ethereum Foundation BN254 classical-security warning and upgrades recipient memo confidentiality to 1-transaction hybrid post-quantum **X-Wing** (`ML-KEM-768` + `X25519`). Even so, Audren v2 is **not** fully post-quantum yet, and we draw an exact, honest line: **Zero BN254 in Audren v2, hash-based note ownership, hybrid PQ confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.** `BLS12-381` is treated explicitly as an **interim classical curve** (bounded by per-mint `VaultGuard` rolling caps, escalation-only `PoolGuardian`, selective timelocks, tested in-place `RotateVk`, permissionless provably unsatisfiable `TripSoundnessCanary`, and pause-exempt `ArchiveRoot` `SHA-256` checkpoints) until Solana L1 supports practical single-transaction post-quantum proof verification and native post-quantum account signatures.

### Quantum-Resistant Today in Audren v2

| Surface | Cryptography Used | Why It Holds Against Quantum Computers |
|---|---|---|
| **Note ownership & unified `H = 26` forest** *(hash-based ownership; spend authorization classical)* | `HKDF-SHA256`, HorizenLabs `Poseidon2(t=3)` over BLS12-381 `Fr`, `H = 26` Regular Redundant Binary Forest (`100,663,295` bundle capacity), plus parallel 4-ary depth-14 `SHA-256` migration frontier | Zero elliptic-curve spend keys. `spend_sk`, `spend_pk`, `nk`, stealth owners, commitments, nullifiers, and all forest leaves are strictly hash-based (note spend authorization still verifies a classical BLS12-381 Groth16 proof). Every bundle also updates a parallel 4-ary `SHA-256` mirror archived via `ArchiveRoot` (`128 B` `RootCheckpoint`, `sha256_root` `32 B`) to anchor a future post-quantum STARK migration. |
| **Third-party recipient memos (Audren v2)** | 1-tx hybrid post-quantum **X-Wing** (`draft-connolly-cfrg-xwing-kem-11`: `ML-KEM-768` FIPS 203 + `X25519` + `SHA3-256` combiner; `1,216 B` PK, `1,120 B` CT stored in `KemEnvelopePage` `AUDQKM01`) + static `ChaCha20-Poly1305` AEAD (or X-Wing-derived XOR masks for on-chain dynamic deposit/swap stamping where deposit mint & amount are already public) | Hybrid IND-CCA2 confidentiality resists Harvest-Now-Decrypt-Later (HNDL) as long as **either** `ML-KEM-768` or `X25519` holds. Static third-party transfers authenticate the full memo under `ChaCha20-Poly1305`; dynamic deposits (`DEPOSIT_FLAG_DYNAMIC_MEMO`) and dynamic `ExecViaEscrow` outputs stamp the public on-chain mint/amount through an X-Wing-derived XOR mask so recipient identity stays hidden while public deposit/swap legs remain visible on Solana. Full `audpq1...` Bech32m addresses embed the `1,216 B` X-Wing PK with zero RPC lookup; compact `aud1...` addresses resolve via on-chain `KemKeyRegistry` (`AUDQKR01`, which leaks the queried handle to the RPC unless fetched with decoys or `audpq1...` is used). Optional constant-shape dummy capsule padding (`encryptSelfChangeWithXWingPadding`) hides 1-capsule vs. 2-capsule transfer shapes. *(Note: `draft-connolly-cfrg-xwing-kem-11` is an active IETF Internet-Draft expiring March 27, 2027.)* |
| **Self-owned memos, portable bearer notes with PQ-symmetric memos (`audren-bearer/v2`), RPC decoys & local vault storage** | Static `nk`-keyed `ChaCha20-Poly1305` (`encryptSelfNoteMemo` / `prepareBearerNote`), dynamic `nk`-derived XOR masks (`prepareDynamicSelfNoteMemo` / `AUDQDYN1` / `AUDQRFD1`), fresh per-sync CSPRNG 32-byte Rendezvous HRW RPC decoys (non-recomputable by RPC and free of per-wallet `nk` cross-session fingerprints), `nk-pq1` `AES-256-GCM` IndexedDB cache, `PBKDF2-SHA256` (600,000 rounds) + `AES-256-GCM` portable backups | Zero elliptic-curve dependency. Ideal exhaustive search on a uniformly CSPRNG-generated 256-bit bearer `secret` has a 128-bit Grover bound. **RPC decoy privacy boundary:** fresh per-sync CSPRNG decoys prevent a single-sync RPC from subtracting decoys or linking sessions via `nk`, though an adversary observing repeated re-fetches of the *same* historical sealed page across multiple syncs can still perform multi-sync intersection unless the wallet caches synced pages locally or uses a self-hosted/private RPC. **Off-chain bearer link note:** `#audb1...` carries the raw 32-byte spending secret (`#fragment` stays out of HTTP requests/`Referer`, but messaging apps and claim-page JS can read it — send over E2EE, treat like cash, and claim promptly). |
| **Web & Gateway transport encryption** | `TLS 1.3` with `X25519MLKEM768` (IETF **RFC 10024**) preferred for supporting clients (`X25519` fallback permitted for legacy TLS 1.3 clients), `TLS 1.2` `kRSA` disabled, `Always Use HTTPS`, non-P-256 CA chain (`Let's Encrypt YE2` -> `Root YE` -> `ISRG Root X2`, all `ECDSA P-384` CAs -> `ISRG Root X1` `RSA-4096`) | Live across `audren.xyz`, `www.audren.xyz`, `gateway.audren.xyz`, and `devnet-gateway.audren.xyz`: connections negotiating `X25519MLKEM768` receive hybrid post-quantum HNDL protection, and all 4 endpoints clear Chrome's March 15, 2027 `P-256` CA distrust deadline. *(Server leaf certificates remain Cloudflare-managed automated 90-day `ECDSA P-256` until Cloudflare rolls out `P-384` / Merkle Tree Certificates.)* |
| **Privacy of past `192 B` Groth16 proofs** | Groth16 mathematical zero-knowledge property (relying on fresh OS/WebCrypto CSPRNG proving randomness) | Mathematically, Groth16 proofs generated with independent uniform randomness reveal no witness secrets (`spend_sk`, spent note, hidden asset/amount) beyond public transaction fields, independent of elliptic-curve discrete-log hardness. |
| **Gateway API-key authentication** | Constant-time `SHA-256` (`AUTH_MODE="apikey"`) | Zero elliptic-curve or RSA dependency for client-to-Gateway authentication. |

### Still Classical Today (Exact Exposure & Active Mitigations)

| Surface | Cryptography Used | Exact Exposure If Broken | Active Mitigation Today |
|---|---|---|---|
| **On-chain, bearer claim & Mode 3 spend soundness (INTERIM CURVE)** | `BLS12-381` pairing-based Groth16 via Solana `SIMD-0388` syscalls (`Transact` `0x14`, `ExecViaEscrow` `0x15`, `audren-bearer/v2` claims, Mode 3 `ThresholdBalanceProof`; `0` BN254 anywhere) | A fault-tolerant quantum computer — or an unexpected classical break of BLS12-381 — could recover the trusted-setup trapdoor and **forge proofs** to drain vaults or spoof Mode 3 holdings checks. *(Does **not** deanonymize past proofs. Bearer claim sender visibility remains a separate boundary: the sender holds `secret` and `NullifierPDA` and can observe the claim tx on-chain.)* | Treated strictly as an **interim** curve: per-mint `VaultGuard` rolling outflow caps (`OutflowCapExceeded = 6033`) sized to an assumed attacker budget, escalation-only `PoolGuardian`, 1-tx `PAUSE_HARD_FREEZE = 2`, selective timelock on cap loosening & governance, tested in-place timelocked `RotateVk` (`0x17` action `9`), permissionless provably unsatisfiable `TripSoundnessCanary` (`0x18`), pause-exempt `ArchiveRoot` (`0x19`) `SHA-256` checkpoints, and mutable upgrade authority enabling STARK cutover. |
| **Solana L1 & Gateway signatures** | `Ed25519` wallets, `DefiSessionKeypair`, hot fee-payers, OFAC screening snapshots, and `EdDSA`/`ES256` JWTs | Forged Solana L1 transactions or spoofed signed screening snapshots if 256-bit ECC breaks. *(Note: RFC 8032 deterministic signing mixes a hidden `SHA-512` prefix, so pure ECDLP alone does not replay the Web Vault `signMessage` derivation signature.)* | Portable encrypted vault backups (`PBKDF2-SHA256` + `AES-256-GCM`), cold `FEE_OWNER_PUBKEY`, zero-downtime key rotation, `AUTH_MODE="apikey"` (`SHA-256`), and full key-inventory readiness for Solana Native Recovery Keys (targeted March 31, 2027) and `Quantumglow` (targeted end of 2027). |
| **Historical retired v1 Pool `#0` third-party memos** | Retired `v1` `106 B` `X25519` memos on historical Solana ledger | Legacy v1 Pool `#0` (`5Bvt5f5QMfsVb9TyX8bzkRMvAX6JSWwRtnymGveF9U3G`) is reconciled and hard-frozen (`PAUSE_HARD_FREEZE = 2`) prior to v2 program activation on each cluster; historical v1 third-party memos remain on-chain with X25519 HNDL exposure. **Never** reveals `spend_sk`, `nk`, v1.6+ self-memos, or any Audren v2 notes/memos. | Legacy v1 instruction tags `0x00..=0x0A` fail closed (`Custom(6000)`) under the v2 program; all v2 third-party recipient memos use hybrid PQ X-Wing. |

---

## 2. What You Should Do Today

### 2.1 For Wallet Users & Depositors

1. **Register your on-chain X-Wing KEM key (`KemKeyRegistry`) or share your full `audpq1...` address.**  
   To receive third-party shielded transfers with compact `aud1...` addresses, register your `1,216 B` X-Wing public key once via `RegisterKemKey` (`0x13`), or share your full zero-RPC `audpq1...` address directly so senders never query an RPC for your recipient key.
2. **Export an optional encrypted portable backup (`PBKDF2-SHA256` 600,000 rounds + `AES-256-GCM`).**  
   Wallet-derived vaults recover deterministically from the same Solana wallet; an encrypted portable backup additionally protects against future browser wallet changes during Solana's post-quantum signature transition and accelerates birthday-slot rescans.
3. **Self-owned notes and local storage use PQ symmetric cryptography automatically.**  
   Deposits to self and change notes use `nk`-keyed ChaCha20-Poly1305 (or `AUDQDYN1`/`AUDQRFD1` dynamic masks for swaps/refunds) — zero X-Wing capsule rent overhead unless you explicitly opt into constant-shape padding (`encryptSelfChangeWithXWingPadding`).
4. **Sweep idle `DefiSessionKeypair` wallets back into the shielded pool and verify origins.**  
   Deterministic DeFi session wallets (`B_i`) are ordinary Solana `Ed25519` accounts. Only sign wallet-derivation prompts on `https://audren.xyz`, a local self-hosted instance, or via the open-source SDK/CLI.

### 2.2 For Institutions, Treasury Teams & Verifiers

1. **Independently verify zero-BN254 artifacts and live v2 Pool `#0` safeguards.**  
   Every release passes the automated **Artifact-Level Zero-BN254 CI Gate** (`idl/verify-idl.py`), scanning Rust/TS manifests, lockfiles, compiled `audren_circuits.wasm`, and compiled `audren.so` for zero BN254 symbols. Verify live Pool `#0` (`haGLF1kLnLNZ2Km2GMVDWvqAgJUf8r36aKxMiiPegPH`), `PoolGuardian`, per-mint `VaultGuard` caps, selective timelock configuration, and OtterSec verified build (`verify.osec.io`) in [`docs/DEPLOYMENTS.md`](./DEPLOYMENTS.md).
2. **Verify the BLS12-381 Phase-1 + Phase-2 ceremony independently and understand `vk_id = 0` provenance.**  
   Anyone can reproduce the frozen `JoinSplitRedundantForestCircuit` R1CS and verify Zcash `phase1radix2m15` + Audren's Phase-2 transcript end-to-end (`ceremony/README.md`). As disclosed transparently in `ceremony/README.md`, `vk_id = 0` Phase-2 contributions were executed inside Audren's release environment with zeroization; Audren v2 ships a **tested, timelocked in-place `UpdatePool(RotateVk)` path** (`vk_id = 0 -> 1`, `<= 600,000 CU`) to adopt a future multi-party community Phase-2 ceremony without creating a new pool or forcing user exits.
3. **Treat `BLS12-381` soundness in Mode 3 (`ThresholdBalanceProof`) as interim classical soundness.**  
   Mode 3 (`audren-balance-proof/v2`) reuses the active BLS12-381 Groth16 verifying key off-chain (up to 8 subproofs, `<= 16,384 B` header) and rejects retired VKs fail-closed. Keep a feature flag to disable VIP fee sponsorship or token-gating backed by `X-Audren-Holdings-Proof` if a verified BLS12-381 soundness break occurs.
4. **Track governance & compliance timelines honestly.**  
   Audren is pre-audit with mutable program upgrade authority (currently held directly by the operator keypair, planned for hardware multisig migration; Solana's BPF Loader upgrade authority is **not** timelocked on-chain) and Pool `#0` governance protected by selective on-chain timelock (`PoolState.timelock_delay_slots`) plus multisig-ready upgrade tooling (`scripts/upgrade-program.sh`), planned for hardware multisig migration and Solana Q1 2027 PQ Recovery Keys registration. Upgrade authority is intentionally **not** revoked (`--final`) while Pool `#0` verifies classical BLS12-381 Groth16 proofs, preserving emergency response and Phase 5 STARK cutover capability. See **NSA Advisory `PP-26-4956` (Dec 2, 2026)** and **NIST IR 8547 (Oct 2026)** in [Section 6](#6-primary-source-research-ledger--review-policy).

### 2.3 For Self-Hosted Gateway & RPC Operators

1. **Enforce Minimum `TLS 1.3` with hybrid `X25519MLKEM768` (RFC 10024) preferred and zero `P-256` CAs before March 15, 2027.**  
   Route Cloudflare Worker hostnames via **Workers Routes (`<host>/*` + proxied `AAAA 100::`)** over **Let's Encrypt Universal SSL (`YE2` `P-384` intermediate)** rather than Workers Custom Domain `WE1` (`P-256` intermediate) packs, enable `Always Use HTTPS`, and verify with OpenSSL 3 ([Section 5.1](#51-edge-tls-configuration--openssl-3-verification)).
2. **Prefer `AUTH_MODE="apikey"` (`SHA-256`) under any 256-bit ECC advisory.**  
   Follow the **T1 vs. T3 Guardrail** in [Section 5](#5-threat-scenarios-operator-playbooks--phase-5-cutover-runbook): never pin `P-256` edge certs or restrict JWTs to `EdDSA`/`ES256` when responding to a 256-bit ECC advisory.
3. **Isolate hot fee-payer float from accumulated fee revenue.**  
   Keep `RELAYER_SECRETS_JSON` funded only with operational SOL (`~0.15–0.25 SOL`), route revenue to a cold/hardware `FEE_OWNER_PUBKEY`, and use read-only `RELAYER_FVK_JSON` (zero spend capability) for shielded `cm2` (both PQ self-memo and X-Wing) fee verification.
4. **Run `audren-xyz/gateway` (`audren-gateway/v1`, `@audren-xyz/gateway-core@2.0.0`).**  
   Gateway v1 (`audren-gateway/v1` updated for Audren v2) enforces v2 `audren_pq1_*` PDA allowlists, v2 instruction tags `0x14`/`0x15` (rejecting all other tags and legacy v1), lifted v2 compute-unit caps (`<= 1,400,000 CU`), 2-capsule X-Wing `cm2` fee verification, and pre-flight `PAUSE_SOFT`/`PAUSE_HARD_FREEZE` + `VaultGuard` checks.

---

## 3. Active On-Chain Safeguards, Interim Curve Discipline & Verifiable Recovery

Audren v2 runs **six** layered on-chain defenses on Pool `#0` (`haGLF1kLnLNZ2Km2GMVDWvqAgJUf8r36aKxMiiPegPH`) because `BLS12-381` is treated strictly as an interim classical curve:

| Layer | On-Chain Mechanism | Protection Provided |
|---|---|---|
| **1. Automatic rate-limiting before any human reacts** | Per-mint **`VaultGuard`** (`AUDQVG01`, `96 B`, `OutflowCapExceeded = 6033`) enforces a per-instruction single-transfer ceiling (`max_single_tx`) and a continuous token-bucket outflow budget (`max_outflow` refilling linearly over `window_slots`, e.g., `216,000` slots) on every `Transact(PUBLIC)` and `ExecViaEscrow`. | Bounds worst-case vault outflow across WSOL, USDC, USDT, PYUSD, EURC, JitoSOL, and JLP even before a human or canary reacts; caps are sized to an assumed classical/quantum attacker budget. |
| **2. Selective on-chain timelock** | `PoolState.timelock_delay_slots` (`<= 216,000` slots) + `timelock_action_hash` + `timelock_eta_slot` (`TIMELOCK_KIND_UNPAUSE = 1`, `LOOSEN_VAULT_GUARD = 2`, `REDUCE_DELAY = 3`, `ROTATE_VK = 4`, `SET_GUARDIAN = 5`, `ACCEPT_AUTHORITY = 6`, `RENOUNCE_AUTHORITY = 7`). | Loosening caps, rotating the VK, unpausing, reducing delay, changing guardian, or changing/renouncing authority requires an explicit on-chain queue + delay window so users can inspect and exit; **defensive** actions (pausing, tightening caps, raising delay) stay instant. |
| **3. Dedicated pause-only rapid response** | **`PoolGuardian`** (`AUDQGD01`, `64 B`) delegates pause escalation (`0 -> 1 -> 2`) to a separate rapid-response key with **zero** ability to unpause, loosen caps, or touch vault funds. Auto-revoked on authority epoch increment. | Immediate 1-tx freeze capability decoupled from cold governance keys. |
| **4. One-transaction cryptographic hard freeze** | Tri-state **`SetPaused`** (`0x16`): `PAUSE_OPEN = 0`, `PAUSE_SOFT = 1` (keeps 100% full exits open), and `PAUSE_HARD_FREEZE = 2` (halts **all** vault outflows, including full exits). | Callable in 1 transaction by pool authority or `PoolGuardian`; unpausing is authority-only and subject to selective timelock when configured. |
| **5. Zero-privilege provably unsatisfiable circuit breaker** | **`TripSoundnessCanary`** (`0x18`): anyone presenting a valid BLS12-381 Groth16 proof against the active VK for the hash-derived canary sentinel (`mask_to_fr_be(SHA256("audren/pq1/canary" \|\| program_id \|\| pool_id_le4 \|\| vk_id))` — which forces `is_canary = 1` with no valid witness) immediately sets `PAUSE_HARD_FREEZE = 2`. | Works permissionlessly even if pool authority were unreachable, compromised, or renounced. |
| **6. Tested in-place VK rotation + pause-exempt `SHA-256` migration anchoring** | **`UpdatePool(RotateVk = 9)`** (`<= 600,000 CU`, empirically measured `554,058 CU` worst-case 104-G1-mul `A_global` recomputation across all 52 live + 52 stable peaks) + pause-exempt **`ArchiveRoot`** (`0x19`) writing immutable `128 B` `RootCheckpoint` (`AUDQCP01`: `root_slot`, `a_global` `48 B`, `sha256_root` `32 B`, `archived_slot`, `vk_id`). | Rotates the verifying key in place without forcing a new pool, and anchors a canonical `SHA-256` super-root + `A_global` checkpoint on-chain even while frozen for Phase 5 STARK cutover. |

### Why Depositors Keep a Verifiable Recovery Path into a Future Post-Quantum Proof System (Phase 5)

*(Note: activating a future PQ claim/cutover verifier requires a Solana program upgrade by the pool/program upgrade authority to deploy the new verifier.)*

Even if Pool `#0` enters `PAUSE_HARD_FREEZE = 2` due to a future BLS12-381 soundness break:
1. **Hash-based ownership stays unbroken:** Every unspent note's `spend_pk`, `nk`, stealth owner, commitment, nullifier, and `H = 26` forest leaf rely exclusively on `HKDF-SHA256` and `Poseidon2(t=3)` — zero elliptic curves.
2. **Confidentiality stays protected:** Third-party v2 recipient memos use hybrid PQ **X-Wing** (`ML-KEM-768` + `X25519`), self-memos and bearer notes use PQ symmetric `nk` encryption, and past `192 B` Groth16 proofs satisfy formal zero-knowledge relative to public transaction fields.
3. **Clean STARK / PQ proof migration anchored on `ArchiveRoot` (`sha256_root` `32 B`):** Given an authenticated pre-break `RootCheckpoint` (`AUDQCP01`, `128 B`, pinning `root_slot`, `a_global` `48 B`, `sha256_root` `32 B`, `archived_slot`, `vk_id`, `ring_kind`) paired with the same-slot frozen `TreeState` (`AUDQTR01`, reading `next_bundle` at offset `16..24` and `nf_count` at offset `48..56`), the corresponding spent nullifier set, and the vault collateral remaining at the freeze slot (recognizing `VaultGuard` only bounds configured mints and outflows before freeze may have reduced collateral), honest depositors can prove ownership of unspent leaves in a future hash-based STARK circuit without trusting an operator to reconstruct balances.
4. **Why Audren does *not* claim "PQ SNARKs" via wrapper tricks:** Wrapping `ML-DSA` inside a classical pairing Groth16 proof does **not** achieve post-quantum spend soundness, because a quantum adversary breaks the outer pairing check directly. True post-quantum spend soundness requires replacing the outer proof system itself when Solana L1 makes single-transaction PQ proof verification practical.

---

## 4. Roadmap: What Solana L1 Covers vs. What Audren Covers

Solana L1 post-quantum upgrades protect **account signatures and validator consensus** — they do **not** automatically make on-chain ZK proof verification or application-layer recipient memos post-quantum. Audren tracks both tracks separately and honestly:

| Milestone | Owner & Status (as of `2026-12-08`) | What It Protects | Audren Alignment |
|---|---|---|---|
| **Solana `SIMD-0388` (BLS12-381), Transaction v1 (`0x81`, `4,096 B`) & `Alpenglow`** | **Shipped & live on Mainnet & Devnet** (BLS12-381 active since epoch 986; Tx v1 live Sep 15, 2026; Alpenglow live Oct 2026) | Single-transaction `4,096 B` payloads (enabling 1-tx X-Wing KEM envelopes + Groth16 proofs + DeFi CPI) and native BLS12-381 syscalls. | Targeted by Audren `v2.0.0` across program, SDKs, Web Vault, and Gateways (per-cluster live deployment status in [`docs/DEPLOYMENTS.md`](./DEPLOYMENTS.md)). |
| **Audren `v2.0.0` Zero-BN254 & Hybrid PQ Memo Upgrade** | **Release `v2.0.0` (pre-audit; per-cluster live status in [`docs/DEPLOYMENTS.md`](./DEPLOYMENTS.md))** | 100% removal of BN254 (`alt_bn128`), migration to interim `BLS12-381` Groth16 + `Poseidon2(t=3)` unified `H = 26` forest, 1-tx hybrid PQ **X-Wing** third-party memos, selective timelock, tested in-place `RotateVk`, provably unsatisfiable `TripSoundnessCanary`, and `128 B` `ArchiveRoot` `SHA-256` checkpoints. | **Pre-audit** (no independent third-party audit published yet); enforced by the Artifact-Level Zero-BN254 CI Gate across production manifests, lockfiles, WASM, and release ELF. |
| **Solana Native Recovery Keys Program** | **Solana target: Q1 2027 (March 31, 2027)** — blocked on Solana L1 activation. Supports `Falcon-512` (`FN-DSA`, NIST **FIPS 206 still in development**), `ML-DSA-44` (**FIPS 204** final), and `SLH-DSA-128s` (**FIPS 205** final). | Pre-registers post-quantum recovery keys on Solana accounts to switch away from `Ed25519` if compromised. | Complete operator key inventory maintained below for immediate registration upon Mainnet activation. |
| **`SIMD-0579` (`sol_keccak_p1600` Syscall)** | **Solana status: `Idea`** (merged Nov 27, 2026; targeted Q1 2027, not yet accepted/active) | Cuts on-chain Keccak-p[1600] permutation cost (`~70 CU` / `~130 CU` vs `~6,000` / `~12,000 CU` in BPF software), a key building block for affordable on-chain hash-based ZK & PQ signatures. | Monitored as a primary enabler for single-tx Phase 5 STARK cutover. |
| **Solana `Quantumglow` Consensus** | **Solana target: End of 2027** (Anza research published Jul 30, 2026) | Replaces `BLS12-381` validator consensus votes with hash-based `Ax` signatures (XMSS family). | Secures L1 consensus finality with zero breaking impact on Audren v2 account layouts. |
| **Cloudflare "Project Quantum Leap" & Post-Quantum WebPKI** | **Accelerated target: End of 2027 (Dec 3, 2026)**; Chrome stops trusting `P-256` CA keys **March 15, 2027** and targets **Merkle Tree Certificates (MTC)** in 2027 | Eliminates classical signature trust on browser-to-edge HTTPS certificates alongside existing `X25519MLKEM768` key exchange. | All 4 Audren hostnames run Workers Routes + `Let's Encrypt YE2` (`P-384` CA chain); will adopt Cloudflare `P-384`/MTC leaves automatically upon rollout. |
| **Audren Phase 5 Post-Quantum Spend Soundness (STARK Cutover)** | **Blocked on Solana L1 single-tx PQ proof size/CU budgets** (no multi-tx workaround in v2) | Replaces interim classical `BLS12-381` Groth16 spend soundness with a post-quantum proof system (e.g., hash-based STARKs). | Turnkey-ready via v2's hash-based commitments/nullifiers, `ArchiveRoot` `sha256_root_32B` checkpoints, and Phase 5 runbook below. |

### Q1 2027 Solana Native Recovery Keys — Complete Operational Key Inventory

Every `Ed25519` operational key controlled by Audren or self-hosted Gateway operators is tracked here so PQ Recovery Keys (`ML-DSA-44` FIPS 204 / `SLH-DSA-128s` FIPS 205; evaluating `FN-DSA` only once FIPS 206 is finalized) can be registered immediately when Solana activates the Native Recovery Keys program (targeted March 31, 2027):

| Key Role | Current Public Address / Scope | Privilege Level | Q1 2027 Action Upon Solana L1 Activation |
|---|---|---|---|
| **Program Upgrade Authority & Pool `#0` Governance Authority** | `3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV` *(planned hardware multisig)* | Program upgrades, `UpdatePool`, unpause (timelocked), `RotateVk` (timelocked) | Register hardware-backed `ML-DSA-44` + cold `SLH-DSA-128s` recovery keys on the authority and every multisig member account. |
| **Dedicated `PoolGuardian` Signer** | `LGTbuMZfJGmLxQ1bTKRhNQ2QzwqcKZgAqKEyhGAgtA2` | Pause escalation ONLY (`0 -> 1 -> 2`); zero spend/unpause rights | Register `ML-DSA-44` recovery key and verify rapid-response freeze playbook. |
| **Mainnet Reference Gateway Hot Fee-Payer** | `H2JcTKgrP5Hqj7v2hTuz5u6Tt1VB8yrznotT62hhp3vY` (`gateway.audren.xyz`) | Low-balance operational SOL float (`~0.15–0.25 SOL`) | Rotate hot fee-payer periodically; register PQ recovery key or re-key under native PQ account once wallets/SDKs support it. |
| **Devnet Reference Gateway Hot Fee-Payer** | `G3tGgntjaDAcamZX2Jcgn616PrjArKYdGXv5C13MzMP` (`devnet-gateway.audren.xyz`) | Devnet test float only | Test Native Recovery Keys registration and recovery drill on Devnet first. |
| **Gateway Cold Revenue Recipient (`FEE_OWNER_PUBKEY`)** | Operator-configured cold/hardware address (never in git) | Receives accumulated Gateway fee revenue | Register cold `SLH-DSA-128s` + `ML-DSA-44` recovery keys immediately on activation. |
| **OFAC Screening Snapshot Signer (`SCREENING_SIGNING_PUBKEY_HEX`)** | Operator-configured offline signing key (Gateway R2 snapshots) | Signs Gateway compliance screening JSON snapshots | Dual-sign snapshots with `ML-DSA-44` once Gateway verifier adds FIPS 204 verification alongside `Ed25519`. |

---

## 5. Threat Scenarios, Operator Playbooks & Phase 5 Cutover Runbook

Activate an incident playbook **only** on verified primary-source evidence (published reproducible break, NIST/NSA/IETF/Solana Foundation advisory, or independently reproduced exploit — never unverified social-media claims). Do **not** execute on-chain freeze steps during normal operations.

| Scenario | Primary-Source Trigger | Affected Surface | Operator Response |
|---|---|---|---|
| **Scenario 1 (`T1`) — RSA-2048 Break Only** | Practical break of **RSA-2048** alone (`TLS 1.2` `kRSA`, RSA fallback leaf, `RS256` JWKS; ECC intact) | Edge TLS (if `kRSA` or RSA leaf remains enabled) and third-party IdPs signing `RS256` JWTs. **Zero** impact on Audren's on-chain BLS12-381/Poseidon2/X-Wing/Ed25519 protocol. | Run [Section 5.1 (`T1` ECDSA-only path)](#51-edge-tls-configuration--openssl-3-verification) + pin `JWT_ALLOWED_ALGS="EdDSA,ES256"` or `AUTH_MODE="apikey"` on gateways. |
| **Scenario 2 (`T2`) — `BLS12-381` / Pairing Soundness Break** | Practical break or severe NFS/TNFS soundness erosion of **`BLS12-381`** / pairing-based cryptography (forged Groth16 proofs) | On-chain `Transact` (`0x14`) & `ExecViaEscrow` (`0x15`) vault solvency (`L4q7Lav7xFgpVH6Tr2LhLAD1nGpcLBagUgmzGHVWH3P`) and off-chain Mode 3 `ThresholdBalanceProof` soundness. *(Past `192 B` proofs remain zero-knowledge; note ownership, X-Wing memos & `SHA-256` checkpoints remain intact.)* | Run [Section 5.2](#52-bls12-381-soundness-emergency-freeze-t2--t5) immediately (`SetPaused(PAUSE_HARD_FREEZE = 2)` via authority or `PoolGuardian`, OR permissionless `TripSoundnessCanary` `0x18` + `ArchiveRoot` `0x19` + disable Mode 3 gating; `VaultGuard` caps bound worst-case outflow before freeze lands). |
| **Scenario 3 (`T3`) — 256-Bit ECC Break or Advisory** | Practical break or severe weakening of **256-bit elliptic curves (`Curve25519/X25519/Ed25519`, `P-256`)** | Solana L1 `Ed25519` signatures (wallets, authority, hot relayers, `DefiSessionKeypair`), Gateway `EdDSA`/`ES256` JWTs & `P-256` edge certs, and `Ed25519` OFAC snapshot signing. *(Audren v2 X-Wing memos remain protected by `ML-KEM-768`; hash-based `spend_sk`/`nk`, PQ symmetric self-memos, per-sync CSPRNG HRW decoys, and `nk-pq1` IndexedDB remain unaffected.)* | Run [Section 5.1 (`T3` TLS path)](#51-edge-tls-configuration--openssl-3-verification) + [Section 5.3](#53-zero-downtime-key-rotation-screening-rollover--volume-audit) (rotate keys, switch gateways to `AUTH_MODE="apikey"`, sweep sessions, verify user encrypted backups, activate Solana PQ Recovery Keys). |
| **Scenario 4 (`T4`) — `ML-KEM-768` Break Alone** | Break of **`ML-KEM-768`** alone while classical `X25519` / ECDSA remain intact | Hybrid `TLS 1.3` (`X25519MLKEM768`) and Audren v2 hybrid **X-Wing** recipient memos fall back seamlessly to classical `X25519` IND-CCA2 confidentiality with zero regression below classical ECC. | **No emergency freeze required**; monitor IETF CFRG / NIST PQC updates. |
| **Scenario 5 (`T5`) — Combined 256-Bit ECC + Pairing Collapse** | Simultaneous break hitting **`BLS12-381` + `Curve25519`/`Ed25519`** together | On-chain Groth16 soundness and `Ed25519` signer integrity. *(Hash-based ownership, `ML-KEM-768` inside X-Wing, PQ self-memos, and `SHA-256` checkpoints remain intact.)* | Run [Section 5.2](#52-bls12-381-soundness-emergency-freeze-t2--t5) + [Section 5.3](#53-zero-downtime-key-rotation-screening-rollover--volume-audit) + [Section 5.5 (Phase 5 STARK Cutover Runbook)](#55-phase-5-pre-break-stark-cutover-runbook-future-post-quantum-soundness-migration). |

> **Critical Policy Guardrail (`T1` vs. `T3`):** Never apply the **`T1`** RSA-elimination steps (`P-256`-only edge certificates or `JWT_ALLOWED_ALGS="EdDSA,ES256"`) in response to a **`T3` / CNSA 2.0 256-bit ECC advisory** (such as **NSA Advisory `PP-26-4956`**, December 2, 2026, which flags non-P-384/P-521 curves, `EdDSA`, and pairing-based cryptography while approving `RSA-3072` and `P-384` as interim CNSA 1.0 stopgaps alongside `ML-KEM`/`ML-DSA`).

### 5.1 Edge TLS Configuration & OpenSSL 3 Verification

Applies to all 4 Cloudflare Workers hostnames: `audren.xyz`, `www.audren.xyz`, `gateway.audren.xyz`, `devnet-gateway.audren.xyz` (routed via Cloudflare Workers Routes `<host>/*` + proxied `AAAA 100::` so Universal SSL `Let's Encrypt YE2` `P-384` intermediate serves instead of Workers Custom Domain `WE1` `P-256` packs).

- **Baseline (Always On — Normal Operations, `T1`, and `T3`):**
  1. In Cloudflare Dashboard (`SSL/TLS -> Edge Certificates`), enforce **Minimum TLS Version = `1.3`** (disabling `TLS 1.2` `kRSA`), enable **Always Use HTTPS**, confirm hybrid post-quantum key agreement **`X25519MLKEM768`** (`0x11EC`, RFC 10024) negotiates across all 4 hostnames, and verify **zero** intermediate or root CAs in the served chain use `ECDSA P-256` (clearing Chrome's March 15, 2027 `P-256` CA distrust deadline — verified live via `Let's Encrypt YE2` -> `Root YE` -> `ISRG Root X2`, all `P-384`, -> `ISRG Root X1` `RSA-4096`).
  2. Do **not** publish a `pki.goog`-only `CAA` record unless `T1` ECDSA-only Advanced Certificate Manager pinning is active.
- **`T1` Path Only (Full RSA-2048 Leaf Removal When 256-Bit ECC Is Intact):**
  1. Enable **Cloudflare Advanced Certificate Manager (ACM)** on the `audren.xyz` zone and order an **ECDSA-only** edge certificate for `audren.xyz` and `*.audren.xyz` pinned to Google Trust Services (`pki.goog`).
  2. Query `GET /client/v4/zones/{zone_id}/ssl/certificate_packs` and verify every active pack covering all 4 hostnames is ECDSA-only `pki.goog`, then disable Universal SSL dual-RSA and publish `CAA` records (`pki.goog` + `mailto:security@audren.xyz`).
- **`T3` Path (256-Bit ECC / CNSA 2.0 Alignment):**
  1. Keep **Minimum TLS Version = `1.3`** and verify **`X25519MLKEM768`** negotiates on all 4 hostnames.
  2. Do **not** pin `P-256`-only edge certificates; prefer **`P-384`**, **`RSA-3072+`**, or Cloudflare post-quantum **Merkle Tree / `ML-DSA`** certificates as they become generally available.
  3. Switch self-hosted `audren-xyz/gateway` instances off `EdDSA`/`ES256` JWTs to **`AUTH_MODE="apikey"`** (constant-time `SHA-256`) or `RSA-3072+` `RS256` (`JWT_ALLOWED_ALGS="RS256"`).
- **OpenSSL 3 Verification Command** *(macOS `/usr/bin/openssl` is LibreSSL — use Homebrew OpenSSL 3)*:
  ```bash
  OSSL="$(command -v /opt/homebrew/opt/openssl@3/bin/openssl || command -v openssl)"
  for h in audren.xyz www.audren.xyz gateway.audren.xyz devnet-gateway.audren.xyz; do
    echo "=== $h ==="
    echo | "$OSSL" s_client -connect "$h:443" -servername "$h" -tls1_2 -cipher 'kRSA' 2>&1 | grep -E 'Cipher is|alert|error'
    echo | "$OSSL" s_client -connect "$h:443" -servername "$h" -groups X25519MLKEM768:X25519 2>/dev/null | grep -E 'Protocol|Cipher|Negotiated TLS1.3 group|Peer signature type'
    echo | "$OSSL" s_client -connect "$h:443" -servername "$h" -showcerts -groups X25519MLKEM768:X25519 2>/dev/null \
      | awk 'BEGIN{c=0} /-----BEGIN CERTIFICATE-----/{c++; out=""} {out=out $0 "\n"} /-----END CERTIFICATE-----/{print "  cert " c ":"; cmd="\"'"$OSSL"'\" x509 -noout -subject -issuer -text | grep -E \"Subject:|Issuer:|NIST CURVE|Public-Key:\""; print out | cmd; close(cmd)}'
  done
  ```

### 5.2 BLS12-381 Soundness Emergency Freeze (`T2` / `T5`)

#### Audren v2 On-Chain `SetPaused`, Selective Timelock & `TripSoundnessCanary` Instruction Matrix (`0x10..=0x19`)

*(All legacy v1 instruction tags `0x00..=0x0A` are rejected fail-closed with `InvalidInstruction (6000)`.)*

| Tag | Instruction | `PAUSE_SOFT = 1` | `PAUSE_HARD_FREEZE = 2` | Custody & Governance Impact |
|---|---|---|---|---|
| `0x10` | `InitPool` | Unaffected (new pool) | Unaffected (new pool) | Separates `payer` from `authority`; initializes `PoolState`, `RentVault`, `TreeState`, `GlobalRootHistory`, and initial pages |
| `0x11` | `OpenPage` | **Open** (allows full-exit rollover) | **Open** (zero vault outflow) | Idempotent `RentVault`-funded page allocation (`Bundle`, `Sibling`, `Subroot`, `Memo`, `KemEnvelope`, `Nullifier`) |
| `0x12` | `Deposit` | **Blocked** (`PoolPaused`) | **Blocked** (`PoolPaused`) | Stops new inflows |
| `0x13` | `RegisterKemKey` | **Open** (zero vault outflow) | **Open** (zero vault outflow) | Permissionless X-Wing `1,216 B` PK registration (`AUDQKR01`, `1,248 B`) |
| `0x14` | `Transact` (`ASSET_MODE_PRIVATE` or `output_mask != 0`) | **Blocked** (`PoolPaused`) | **Blocked** (`PoolPaused`) | Stops private transfers & partial exits |
| `0x14` | `Transact` (`ASSET_MODE_PUBLIC && output_mask == 0 && public_amount_out > 0`, incl. `WITHDRAW_FLAG_UNWRAP_WSOL`) | **Open** (soft-pause escape hatch, still bounded by `VaultGuard`) | **Blocked** (`PoolPaused`) | **Zero vault outflow under `PAUSE_HARD_FREEZE = 2`** |
| `0x15` | `ExecViaEscrow` | **Blocked** (`PoolPaused`) | **Blocked** (`PoolPaused`) | Stops DeFi CPI outflows (bounded by `VaultGuard` when open) |
| `0x16` | `SetPaused` | Authority or `PoolGuardian` escalates (`0 -> 1 -> 2`) instantly; only authority lowers/unpauses (subject to `TIMELOCK_KIND_UNPAUSE` when delay > 0) | Authority-only to lower/unpause (timelocked when delay > 0) | Instant 1-tx hard freeze |
| `0x17` | `UpdatePool` | `UpdateFees`, `SetGuardian` (timelocked), `SetVaultGuard` (tightening instant; loosening timelocked), `SetTimelockDelay` (reducing timelocked), `QueueTimelock`, `CancelTimelock`, `ProposeAuthority`, `AcceptAuthority` (timelocked), `RotateVk` (timelocked, `<= 600k CU`), `RenounceAuthority` (**Blocked** while paused, timelocked) | Same (`AcceptAuthority` open; `RenounceAuthority` blocked) | Selective timelock prevents unilateral cap loosening or stealth VK swaps while keeping emergency defenses instant |
| `0x18` | `TripSoundnessCanary` | **Permissionless** -> escalates to `PAUSE_HARD_FREEZE = 2` | Reverts (`PoolPaused = 6027`, already frozen) | Any caller with a forged BLS12-381 Groth16 proof over `audren/pq1/canary` freezes Pool `#0` in 1 tx |
| `0x19` | `ArchiveRoot` | **Open (pause-exempt)** | **Open (pause-exempt)** | Zero vault outflow — permanently archives the latest `slot_ring` tip or any retained `epoch_ring` `GlobalRootHistory` entry into an immutable `128 B` `RootCheckpoint` (`AUDQCP01`: `root_slot`, `a_global`, `sha256_root`, `archived_slot`, `vk_id`) |

#### Step-by-Step Freeze Procedure

1. **Immediate (`T+0`, 1 transaction): Engage `PAUSE_HARD_FREEZE = 2` and anchor `ArchiveRoot`.**
   - Submit `SetPaused(pool_id = 0, paused = PAUSE_HARD_FREEZE)` (`0x16`) via pool authority OR `PoolGuardian` (`LGTbuMZfJGmLxQ1bTKRhNQ2QzwqcKZgAqKEyhGAgtA2`), OR any third party with a forged canary proof calls permissionless `TripSoundnessCanary` (`0x18`).
   - Immediately call pause-exempt **`ArchiveRoot` (`0x19`)** on the current `slot_ring` tip (or any retained `epoch_ring` entry; older non-tip `slot_ring` entries are not newly archivable) to lock its `a_global` (`48 B`), `sha256_root` (`32 B`), `root_slot`, `archived_slot`, `vk_id`, and `ring_kind` permanently in a `128 B` `RootCheckpoint` PDA (`AUDQCP01`), and record the same-slot finalized `TreeState` (`next_bundle` + `nf_count`) alongside it.
   - Disable `X-Audren-Holdings-Proof` Mode 3 gating across hosted Gateways.
2. **Optional Fallback (`T+2 min`): Emergency Offline Agave `4.3.0` ELF Upgrade** (supports hardware multisig `write-buffer` + `set-buffer-authority` via `scripts/upgrade-program.sh`):
   ```bash
   TMP_OUT="$(mktemp -d /tmp/audren-offline-check.XXXXXX)"
   python3 scripts/build-sbf.py --offline --manifest-path program/Cargo.toml --sbf-out-dir "$TMP_OUT"
   python3 scripts/build-sbf.py --check-elf "$TMP_OUT/audren.so"
   rm -rf "$TMP_OUT"
   ```
3. **Post-freeze transparency:** Publish the freeze slot, `RootCheckpoint` PDA (`AUDQCP01`), `sha256_root_32B`, and Phase 5 STARK migration timeline on `audren.xyz` and GitHub.

### 5.3 Zero-Downtime Key Rotation, Screening Rollover & Volume Audit

#### Hot Gateway / Relayer Key Rotation (Refill-Lock-Safe)

Secret names: **`RELAYER_SECRETS_JSON`** + **`FEE_OWNER_PUBKEY`** on standalone `audren-xyz/gateway` (`gateway.audren.xyz` / `devnet-gateway.audren.xyz`); **`MAINNET_RELAYER_SECRETS_JSON`** / **`DEVNET_RELAYER_SECRETS_JSON`** on `apps/relay/`.

1. Generate a fresh `Ed25519` hot fee-payer (`NEW`) funded with `0.15–0.25 SOL`; keep `FEE_OWNER_PUBKEY` pointed at a separate cold/hardware address.
2. Upload **`["<NEW_B64>","<OLD_B64>"]`** so in-flight `ctx_hash`-bound transactions referencing `OLD` still confirm. Wait **60 seconds**.
3. Upload **`["<NEW_B64>"]`** to remove `OLD` from active signing, wait **120 seconds** (`REFILL_LOCK_TTL_MS = 120_000`), then sweep remaining SOL and token ATAs from `OLD` to cold storage.

#### Screening Snapshot Signing Key Rollover (`SCREENING_SIGNING_PUBKEY_HEX`)

Publish the newly signed OFAC/blocklist snapshot to a new versioned R2 key (e.g., `r2://screening-v2.json`), update `SCREENING_LIST_URL` and `SCREENING_SIGNING_PUBKEY_HEX` atomically in one `wrangler deploy`, verify `GET /v1/info` and `403 POLICY_DENIED` on a known-blocked probe, then retire the previous object.

#### Quantifying Live v2 Pool `#0` Volume (Zero-Indexer Check)

`TreeState` (`AUDQTR01`, PDA `5ruVXDhuhbnZTeRFYcQKCEvaD6vCvmDqYQavZjfNGFFz`) stores `next_bundle` (`u64` LE at offset `16..24`, `TR_OFF_NEXT_BUNDLE`), `next_sibling` (`24..32`), `next_memo` (`32..40`), `next_kem` (`40..48`), and `nf_count` (`u64` LE at offset `48..56`, `TR_OFF_NF_COUNT`):

```bash
curl -fsSL "https://audren.xyz/api/pool?cluster=mainnet&poolId=0" | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log({ currentSlot: d.currentSlot, totalBundles: d.totalBundles, totalNullifiers: d.totalNullifiers, vkId: d.vkId, paused: d.paused })"
```

### 5.4 Public Incident Advisories

- **RSA-2048 Advisory (`T1` — No On-Chain Impact):**  
  > **Audren Security Notice (RSA-2048):** Audren v2's on-chain Solana program verifies BLS12-381 Groth16 and Poseidon2 (while SDKs use hybrid post-quantum X-Wing for third-party memos and Solana verifies Ed25519 transaction signatures) — **zero RSA**. Shielded funds and on-chain proofs are unaffected. Edge endpoints enforce `TLS 1.3` (negotiating hybrid `X25519MLKEM768` for supporting clients, with classical `X25519` TLS 1.3 permitted for legacy clients) and disable `TLS 1.2 kRSA`.
- **BLS12-381 Soundness Emergency Freeze (`T2`):**  
  > **URGENT — Audren v2 Pool `#0` Cryptographic Hard Freeze (BLS12-381):** Following a verified primary-source break affecting BLS12-381 Groth16 soundness, Pool `#0` (`haGLF1kLnLNZ2Km2GMVDWvqAgJUf8r36aKxMiiPegPH`) has been placed into hard freeze (`PAUSE_HARD_FREEZE = 2`), its pre-break `RootCheckpoint` (`AUDQCP01`, carrying `a_global` `48 B` and `sha256_root` `32 B`) has been permanently archived via `ArchiveRoot`, and Mode 3 holdings-proof gating has been disabled. Do **not** deposit into Pool `#0`. Past Groth16 proofs remain zero-knowledge, third-party v2 X-Wing memos remain ML-KEM-768 protected, and all hash-based note ownership stays intact; verified Phase 5 STARK migration instructions anchored to `sha256_root`, same-slot `TreeState` counters, the spent nullifier set, and reconciled vault collateral will be published at `https://audren.xyz` and `https://github.com/audren-xyz/audren`.
- **256-Bit ECC Advisory (`T3` — `Curve25519` / `Ed25519` / `P-256`):**  
  > **Audren Security Notice (256-Bit ECC):** Following a verified primary-source advisory affecting 256-bit elliptic curves (`Curve25519`/`Ed25519`/`P-256`), we have rotated Gateway hot fee-payer and screening keys, kept `TLS 1.3` (preferring hybrid `X25519MLKEM768` for supporting clients) active, and recommend self-hosted Gateway operators switch inbound auth to `AUTH_MODE="apikey"` (`SHA-256`). Audren v2 spend keys (`spend_sk`, `nk`), self-memos, local IndexedDB caches, and hybrid PQ **X-Wing** third-party memos (`ML-KEM-768` component) remain protected. Export an encrypted portable backup (`PBKDF2-SHA256` + `AES-256-GCM`), sweep idle DeFi session wallets, and follow Solana Foundation Native Recovery Keys guidance.

### 5.5 Phase 5 Pre-Break STARK Cutover Runbook (Future Post-Quantum Soundness Migration)

Audren v2 builds all on-chain state prerequisites so that once Solana L1 supports single-transaction post-quantum proof verification (e.g., via `SIMD-0579` Keccak / native PQ hash syscalls and sufficient transaction/CU budgets), Pool `#0` can migrate cleanly to a post-quantum proof system (e.g., hash-based STARKs) **without trusting an operator to reconstruct private balances**:

1. **Freeze & Canonical Anchor:** Engage `PAUSE_HARD_FREEZE = 2` (`0x16`) on v2 Pool `#0` and call pause-exempt `ArchiveRoot` (`0x19`) on the last pre-break `GlobalRootHistory` entry, creating an immutable `128 B` `RootCheckpoint` (`AUDQCP01`) pinning `(root_slot, a_global_48B, sha256_root_32B, archived_slot, vk_id, ring_kind)`. Simultaneously snapshot finalized `TreeState` (`AUDQTR01`, offsets `16..24` `next_bundle` and `48..56` `nf_count`) and authenticate that its 52 live/stable peaks accumulate to `RootCheckpoint.a_global` and its 4-ary depth-14 SHA-256 frontier root equals `RootCheckpoint.sha256_root`.
2. **Nullifier Set & Collateral Reconciliation:** Extract the complete set of full 32-byte spent nullifiers from finalized spend instruction history (both top-level and inner CPI instructions for `Transact` `0x14` and `ExecViaEscrow` `0x15`) from pool genesis through the freeze slot, cross-check every derived `audren_pq1_nf` PDA address against the on-chain `0 B` `NullifierPDA` accounts, cross-check every 16-byte prefix and total count against the append-only `NullifierPage` (`AUDQNF01`) pages and `TreeState.nf_count`, and reconcile exact remaining SPL/Token-2022/WSOL balances in `vault_auth` (`L4q7Lav7xFgpVH6Tr2LhLAD1nGpcLBagUgmzGHVWH3P`) at the freeze slot.
3. **Deterministic 4-ary Depth-14 `SHA-256` Forest Reconstruction:** Reconstruct the canonical `SHA-256` leaf vector across `BundlePage` (`AUDQBN01`, indices `0..next_bundle`) and verify its 4-ary depth-14 (`SHA256_TREE_DEPTH_4ARY = 14`) root equals `RootCheckpoint.sha256_root` bit-for-bit.
4. **Verifiable Post-Quantum Claim / Cutover:** Deploy the v3 STARK claim verifier (via a Solana program upgrade) referencing the frozen `RootCheckpoint.sha256_root` (`32 B`) + authenticated spent nullifier set. Each depositor proves knowledge of their hash-based `(spend_sk, note)` opening to an unspent bundle leaf inside `sha256_root` whose `nullifier` is absent from the frozen nullifier set, migrating directly into the post-quantum v3 pool (or exiting pro-rata if pre-freeze collateral was partially affected prior to freeze).

---

## 6. Primary-Source Research Ledger & Review Policy

### Living Document Review Policy

This guide is a **living security document**, not a static release note. Per root [`AGENTS.md`](../AGENTS.md), every security review, cryptographic dependency change, protocol/SDK/web/gateway release, or major cryptanalysis/standards announcement **must** re-verify primary sources, update `Last reviewed:` at the top of this file, record new evidence in the ledger below, and synchronize all 14 user-facing surfaces across `audren-xyz/audren`, `audren-xyz/gateway`, `audren-xyz/examples`, and `audren-xyz/.github`.

### Verified Primary-Source Ledger (as of `2026-12-08`)

| Date | Primary Source | Key Verified Findings | Concrete Impact on Audren |
|---|---|---|---|
| `2026-12-08` | **Ethereum Foundation BN254 Security Warning** (Justin Drake & Antonio Sanso, Dec 6, 2026), **`ePrint 2026/2831`** (*Twisted Towers*, Gautam Botrel, Nov 17, 2026 — BN254 vs. BLS12-381 STNFS pairing analysis), **`ePrint 2026/306`** (*Skipping Class: Algebraic Attacks exploiting weak matrices and operation modes of Poseidon2(b)*), **OpenAI/Anthropic Joint Disclosure** (Dec 5, 2026), **Vitalik Buterin BLS12-381 Interim Caution** (Dec 6, 2026), **IETF `draft-connolly-cfrg-xwing-kem-11`** (expires Mar 27, 2027), & **Solana `SIMD-0388` BLS12-381 Syscalls** | Ethereum Foundation formally warned that **BN254 (`alt_bn128`) should be treated as insecure against classical attackers**; `ePrint 2026/2831` conditionally models complete-run STNFS scalar ARM instruction costs at **$2^{95.4}$ for BN254** vs. **$2^{120.4}$ for BLS12-381** (excluding RAM costs), while Vitalik Buterin explicitly cautioned that **BLS12-381 itself should be treated as an interim curve** rather than permanently comfortable against nation-state or quantum adversaries. Separately, **`ePrint 2026/306`** introduces round-skipping algebraic attacks on Poseidon2(b) in compression mode (reaching ~$2^{106}$ collision complexity against weak linear layers / reduced-round settings), while the authors explicitly note their results **do not imply Poseidon2(b) falls short of its claimed security level**; Audren v2 uses standard full-margin HorizenLabs `POSEIDON2_BLS_3_PARAMS` (`t = 3`, `d = 5`, `R_F = 8`, `R_P = 56`, feed-forward compression `Perm(s)[0] + s[0]`) paired with a parallel 4-ary depth-14 **SHA-256** migration frontier. Solana Mainnet & Devnet have active `SIMD-0388` BLS12-381 syscalls (since epoch 986) and `4,096 B` Transaction v1 (`0x81`, live Sep 15, 2026). | **Built Audren `v2.0.0` (pre-audit; staged per `docs/DEPLOYMENTS.md`):** Reconciles & hard-freezes retired BN254 Pool `#0` (`PAUSE_HARD_FREEZE = 2`) prior to cluster upgrade, removes 100% of BN254 across every production crate, SDK, lockfile, WASM, and sBPFv3 binary (enforced by the Artifact-Level Zero-BN254 CI Gate), introduces unified `H = 26` Regular Redundant Binary Forest on interim **BLS12-381 Groth16** (`Poseidon2(t=3)` + `A_global` pre-accumulation) + 1-tx hybrid PQ **X-Wing** third-party memos + selective timelock + tested in-place `RotateVk` + provably unsatisfiable `TripSoundnessCanary` + `128 B` `ArchiveRoot` `SHA-256` checkpoints, and standardizes radical cryptographic honesty across all 14 surfaces across all 4 repositories. |
| `2026-12-07` | **Audren `v1.7.2`–`v1.7.4` Cryptographic & Ecosystem Release Review** | Verified `audren-bearer/v1` portable bearer notes with PQ-symmetric memos (`nk`-keyed ChaCha20-Poly1305 on-chain memos, `#fragment`-only transport, owner-aware `0 B` `NullifierPDA` spent checks) and Gateway pre-broadcast simulation hardening. | Carried forward natively into Audren `v2.0.0` (`audren-bearer/v2` over BLS12-381 `Poseidon2` with zero BN254). |
| `2026-12-05` | **Google Chrome P-256 CA Distrust Policy** (Dec 3, 2026), **Cloudflare "Project Quantum Leap"** (Dec 3, 2026) & **Audren Live Edge CA Audit** | Google Chrome stops trusting `ECDSA P-256` CA keys on **March 15, 2027** and targets **Merkle Tree Certificates (MTC)** in 2027; Cloudflare accelerated full PQ roadmap to **end of 2027**. | Migrated all 4 hostnames (`audren.xyz`, `www.audren.xyz`, `gateway.audren.xyz`, `devnet-gateway.audren.xyz`) onto Workers Routes + `Let's Encrypt YE2` (`P-384` CA chain) with `TLS 1.3 + X25519MLKEM768` and zero `P-256` CA exposure. |
| `2026-12-02` | **NSA Cybersecurity Advisory `PP-26-4956`** (*Immediate Actions to Push Toward Post-Quantum*, EO 14412 / CNSA 2.0) | Instructs phasing out non-`P-384`/`P-521` ECC (`P-256`, `Curve25519`), `EdDSA`, and pairing-based cryptography; recommends `TLS 1.3` + **RFC 10024** hybrid key exchange and `ML-KEM`/`ML-DSA`. | Validates `T1` vs. `T3` guardrail, `TLS 1.3 + X25519MLKEM768`, `AUTH_MODE="apikey"`, and treating BLS12-381 strictly as an interim curve. |
| `2026-12-03` & `2026-11-27` | **Solana Foundation Post-Quantum Roadmap** (Dec 3, 2026) & **`SIMD-0579`** (`sol_keccak_p1600`, Nov 27, 2026) | Targets **March 31, 2027** for Native Recovery Keys (`Falcon-512`, `ML-DSA-44`, `SLH-DSA-128s`) and **end of 2027** for **`Quantumglow`**. `SIMD-0579` remains at **`Idea`** status. | Drives the Q1 2027 Operational Key Inventory and Phase 5 STARK cutover readiness without relying on unshipped L1 syscalls. |
| `2026-10-16` & `2026-08-24` | **Initio Intelligence** (*Shor Resource Frontier*) & **Babbush et al.** (*arXiv:2603.28846v2*) | Fault-tolerant Shor estimates for 256-bit ECDLP dropped to `<= 1,200–1,457` logical qubits and `27.5M–90M` Toffoli gates; Groth16 zero-knowledge privacy remains formal zero-knowledge with fresh CSPRNG proving randomness. | Reinforces eliminating HNDL exposure now via X-Wing memos while bounding interim classical soundness with `VaultGuard`, `PoolGuardian`, selective timelock, `TripSoundnessCanary`, and `ArchiveRoot`. |
| `2026-10` | **NIST IR 8547** (*Transition to Post-Quantum Cryptography Standards*) | **`FIPS 203`** (`ML-KEM`), **`FIPS 204`** (`ML-DSA`), **`FIPS 205`** (`SLH-DSA`) final; **`FIPS 206`** (`FN-DSA` / Falcon) still in development. | Distinguishes final `FIPS 203/204/205` from in-development `FIPS 206` across institutional & key-inventory guidance. |
| `2026-08` & `2026-06-17` | **IETF RFC 10024** (*PQ/T Hybrid Key Agreement for TLS 1.3*) & **Cloudflare PQC Docs** | Standardizes `X25519MLKEM768` (`0x11EC`); Cloudflare serves RFC 10024 inbound/origin TLS and origin `ML-DSA` certificates. | Confirmed active across all 4 Audren edge domains. |
