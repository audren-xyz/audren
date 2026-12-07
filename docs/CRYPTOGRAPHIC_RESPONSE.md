# Audren Post-Quantum Security & Cryptographic Response Guide

**Last reviewed:** `2026-12-07`  
**Protocol target:** Audren `v1.7.0` (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`, `ProgramData` `Gj4hW4KuMTNR9YTPmixRPsNcMNwRvYTXdksxLgoGRiVM`)  
**Current posture:** Normal operations — no known practical break affects deployed Pool `#0` primitives today. Accelerated post-quantum transition is active across Audren's cryptography, transport layer, on-chain circuit breakers, and Solana L1 alignment.

> **Start here by role:**
> - **Audren wallet users & holders:** Read [Section 1 (At a Glance)](#1-at-a-glance-what-is-quantum-safe-today-vs-what-is-still-classical) and [Section 2.1 (For Wallet Users)](#21-for-wallet-users--depositors).
> - **Institutions, treasury teams & auditors:** Read [Section 1](#1-at-a-glance-what-is-quantum-safe-today-vs-what-is-still-classical), [Section 2.2](#22-for-institutions-treasury-teams--verifiers), and [Section 3 (Active On-Chain Safeguards & Recovery)](#3-active-on-chain-safeguards--trustless-recovery-path).
> - **Self-hosted Gateway & RPC operators:** Read [Section 2.3](#23-for-self-hosted-gateway--rpc-operators) and [Section 5 (Threat Scenarios & Operator Playbooks)](#5-threat-scenarios--operator-playbooks).
> - **Security researchers & cryptographers:** See [Section 4 (Solana L1 vs. Audren Roadmap)](#4-roadmap-what-solana-l1-covers-vs-what-audren-covers), [Section 6 (Primary-Source Research Ledger)](#6-primary-source-research-ledger--review-policy), and [`SECURITY.md`](../SECURITY.md) (`security@audren.xyz`).

---

## 1. At a Glance: What Is Quantum-Safe Today vs. What Is Still Classical

**Plain-English summary:** Audren is **not** fully post-quantum yet, and we draw an exact line between what is already safe against quantum computers today and what still relies on classical elliptic-curve cryptography. Your note spend keys, self-owned memos, encrypted local wallet cache, web/gateway transport encryption, and past proof privacy are **already hash-based, symmetric, hybrid post-quantum, or formal zero-knowledge (with fresh CSPRNG proving randomness) today**. On-chain proof soundness (`BN254`), third-party recipient memos (`X25519`), and Solana L1 transaction signatures (`Ed25519`) remain classical today and are protected by live on-chain outflow caps, instant hard-freeze circuit breakers, and a trustless hash-based migration path.

### Already Quantum-Resistant Today

| Surface | Cryptography Used | Why It Holds Against Quantum Computers |
|---|---|---|
| **Note ownership & global Merkle tree** | `HKDF-SHA256`, `Poseidon2/3/4/5`, 4-ary Depth-20 Merkle tree | Zero elliptic-curve spend keys. `spend_sk`, `spend_pk`, `nk`, stealth owners, commitments, nullifiers, and all Merkle leaves are purely hash-based, preserving trustless ownership proof under a future post-quantum proof system. |
| **Self-owned memos, portable PQ bearer notes (`audren-bearer/v1`), RPC decoys & local vault storage (`v1.6.0+`)** | Static `nk`-keyed `ChaCha20-Poly1305` (`encryptSelfNoteMemo` / `prepareBearerNote`), dynamic `nk`-derived XOR masks (`prepareDynamicSelfNoteMemo` / `AUD1DYN1` / `AUD1RFD1`), `nk`-keyed Rendezvous HRW decoys, `nk-v2` `AES-256-GCM` IndexedDB cache, `PBKDF2-SHA256` (600,000 rounds) + `AES-256-GCM` portable backups | Static self-owned deposit/change memos and static `audren-bearer/v1` (`audb1...`) on-chain `MemoPage` entries use `nk`-keyed `ChaCha20-Poly1305` whose confidentiality is independent of recipient `X25519` ECDH (zero `X25519` HNDL exposure; ideal exhaustive search on a uniformly CSPRNG-generated 256-bit bearer `secret` has a 128-bit Grover bound). Dynamic deposits, swap outputs, and partial-fill refunds (`AUD1DYN1`/`AUD1RFD1`) use `nk`-derived XOR keystream masks passed in public instruction data while the on-chain program stamps `amount` and `mint` (with all-zero `payment_id`), whereas third-party deposits to another user's `aud1...` address use classical `X25519`. **Off-chain link note:** `#audb1...` carries the raw 32-byte spending secret (`#fragment` stays out of HTTP requests/`Referer` but messaging providers and claim-page JavaScript can still read it — send over an E2EE channel, treat like cash, and claim promptly). Local scan state, decoy selection, and backup encryption rely strictly on hash/symmetric primitives. |
| **Web & Gateway transport encryption** | `TLS 1.3` with `X25519MLKEM768` (IETF **RFC 10024**) preferred for supporting clients (`X25519` fallback permitted for legacy TLS 1.3 clients), `TLS 1.2` `kRSA` disabled, `Always Use HTTPS`, non-P-256 CA chain (`Let's Encrypt YE2` -> `Root YE` -> `ISRG Root X2`, all `ECDSA P-384` CAs -> `ISRG Root X1` `RSA-4096`) | Live across `audren.xyz`, `www.audren.xyz`, `gateway.audren.xyz`, and `devnet-gateway.audren.xyz`: connections negotiating `X25519MLKEM768` receive hybrid post-quantum HNDL protection on Web Vault, RPC proxy, and Gateway traffic, and all 4 endpoints clear Chrome's March 15, 2027 `P-256` CA distrust deadline. *(Server leaf certificate authentication remains Cloudflare-managed automated 90-day `ECDSA P-256` until Cloudflare rolls out `P-384` / Merkle Tree Certificates.)* |
| **Privacy of past `192 B` Groth16 proofs** | BN254 Groth16 zero-knowledge property | Groth16 provides formal zero-knowledge relative to the public transaction statement assuming fresh 32-byte CSPRNG proving randomness (production provers draw OS/WebCrypto CSPRNG; deterministic seeds are test-only): historical `192 B` proofs posted to Solana leak no witness secrets (`spend_sk`, spent note, hidden asset/amount) beyond the public transaction fields, even to an unbounded quantum adversary. |
| **Gateway API-key authentication** | Constant-time `SHA-256` (`AUTH_MODE="apikey"`) | Zero elliptic-curve or RSA dependency for client-to-Gateway authentication. |

### Still Classical Today (Exact Exposure & Active Mitigations)

| Surface | Cryptography Used | Exact Exposure If Broken | Active Mitigation Today |
|---|---|---|---|
| **On-chain, bearer claim & Mode 3 proof soundness** | BN254 pairing-based Groth16 (`Transact` Tag 5, `ExecViaEscrow` Tag 6, `audren-bearer/v1` claims, Mode 3 `ThresholdBalanceProof`) | A fault-tolerant quantum computer (or classical pairing break) could recover the trusted-setup trapdoor and **forge proofs** to drain vaults or spoof Mode 3 holdings checks. *(Does **not** deanonymize past proofs; bearer-link off-chain transport confidentiality and sender visibility remain separate boundaries: because the sender holds `secret` and `NullifierPDA`, they can observe the claim tx and its output commitments on-chain — public unshield reveals destination and amount to the sender, while shielded `aud1...` claims hide destination and isolate subsequent spends under fresh keys.)* | Live Mainnet Pool `#0` per-mint `VaultGuard` rolling outflow caps (`OutflowCapExceeded = 6033`), escalation-only `PoolGuardian`, 1-tx `PAUSE_HARD_FREEZE = 2`, permissionless `TripSoundnessCanary` (`Tag 9`), and mutable upgrade authority enabling migration to a PQ proof system (e.g., STARKs). |
| **Third-party recipient memos** | `106 B` `X25519` ECDH + `ChaCha20-Poly1305` in `MemoPage` | HNDL confidentiality exposure on **third-party recipient memos only** — breaking the `X25519` shared secret decrypts the memo plaintext (`amount`, `mint`, `version`, `flags`, `payment_id`) and re-derives the note's `tweak` and `blinding`. **Never** reveals `spend_sk`, `nk`, note spend authority, `v1.6.0` static self-memos, HRW decoys, or `nk-v2` IndexedDB caches. | Self-owned static notes already use PQ symmetric `nk` memos in `v1.6.0`; third-party memos will move to a post-quantum KEM (`ML-KEM` hybrid / stateless PQ encryption) in Audren v2. |
| **Solana L1 & Gateway signatures** | `Ed25519` wallets, `DefiSessionKeypair`, hot fee-payers, OFAC screening snapshots, and `EdDSA`/`ES256` JWTs | Forged Solana L1 transactions or spoofed signed screening snapshots if 256-bit ECC breaks. *(Note: RFC 8032 deterministic wallet signing mixes a hidden `SHA-512` prefix, so pure ECDLP alone does not replay the Web Vault `signMessage` derivation signature.)* | Portable encrypted vault backups (`PBKDF2-SHA256` + `AES-256-GCM`), cold `FEE_OWNER_PUBKEY`, zero-downtime key rotation, `AUTH_MODE="apikey"` (`SHA-256`), and alignment with Solana's native PQ Recovery Keys program (targeted Q1 2027) and `Quantumglow` (targeted end of 2027). |

---

## 2. What You Should Do Today

### 2.1 For Wallet Users & Depositors

1. **Your Solana wallet recovers wallet-derived vaults; export an optional encrypted backup for extra future-proofing.**  
   When you unlock with Phantom, Solflare, or Backpack, closing the tab or clearing browser storage never loses funds — reconnecting the same wallet re-derives your keys and rescans directly from Solana RPC. Exporting an optional portable backup (`PBKDF2-SHA256` with 600,000 iterations + `AES-256-GCM`) adds faster birthday-slot rescans and guarantees independent recovery directly from your hash-based master seed even if you switch wallets or browser wallets later change/deprecate `Ed25519` `signMessage` during Solana's post-quantum wallet migration. *(Only standalone no-wallet local vaults require saving a backup before depositing.)*
2. **Use `v1.6.0+` defaults for self-owned notes and local storage (automatic).**  
   Since `v1.6.0`, self-owned static deposits and change notes automatically use post-quantum symmetric `nk`-keyed ChaCha20-Poly1305 memos (and dynamic swap outputs/refunds use `nk`-derived XOR masks stamped on-chain), strict RPC decoys are keyed on hash-based `nk`, and local IndexedDB caches use `nk-v2` encryption exclusively.
3. **Sweep idle `DefiSessionKeypair` wallets back into the shielded pool.**  
   Deterministic DeFi session wallets (`B_i`) are ordinary Solana `Ed25519` accounts. Do not leave long-lived funds sitting on exposed session pubkeys; sweep idle balances back via zero-dust `Deposit` (`DEPOSIT_FLAG_NATIVE_SOL | DEPOSIT_FLAG_FEE_FROM_AMOUNT`).
4. **Verify origins before signing any wallet-derivation prompt.**  
   Only sign vault key-derivation prompts on `https://audren.xyz`, a local self-hosted instance (`wrangler dev --local-protocol https`), or directly via the open-source SDK/CLI — never on unverified third-party mirrors.

### 2.2 For Institutions, Treasury Teams & Verifiers

1. **Independently verify live Pool `#0` on-chain safeguards before allocating capital.**  
   Inspect the live `PoolGuardian` PDA (`9i5Fpw4vd7YSdxfyEtnaLwPiHqrRfozkBXNo5m8cYLwV`), the 7 active Mainnet `VaultGuard` per-mint rolling outflow caps (finalized slot `477,127,016`), and the OtterSec verified build (`verify.osec.io`) documented in [`docs/DEPLOYMENTS.md`](./DEPLOYMENTS.md).
2. **Account for BN254 soundness in Mode 3 (`ThresholdBalanceProof`) integrations.**  
   Mode 3 (`audren-balance-proof/v1`) reuses the frozen BN254 Groth16 verifying key off-chain. Keep a clean feature flag to disable VIP fee sponsorship or token-gating backed by `X-Audren-Holdings-Proof` if a verified BN254 soundness break occurs.
3. **Track governance & compliance timelines honestly.**  
   Audren is currently pre-audit with a single mutable upgrade & pool authority (`3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV`), planned for multisig migration plus Solana Q1 2027 PQ Recovery Keys registration. Upgrade authority is intentionally **not** revoked (`--final`) while Pool `#0` verifies classical BN254 Groth16 proofs, preserving emergency freeze and PQ v2 migration capability. For federal/enterprise compliance mapping, see **NSA Advisory `PP-26-4956` (Dec 2, 2026)** and **NIST IR 8547 (Oct 2026)** in [Section 6](#6-primary-source-research-ledger--review-policy).

### 2.3 For Self-Hosted Gateway & RPC Operators

1. **Enforce Minimum `TLS 1.3` with hybrid `X25519MLKEM768` (RFC 10024) preferred for supporting clients (classical `X25519` TLS 1.3 fallback permitted), disable `TLS 1.2` `kRSA`, and eliminate `P-256` intermediate CAs before March 15, 2027.**
   Chrome stops trusting `ECDSA P-256` CA keys (such as Google Trust Services `WE1`) on **March 15, 2027**. On Cloudflare Workers, note that `custom_domain: true` can auto-provision `Google Trust Services` `WE1` (`P-256` intermediate) managed packs that override zone Universal SSL; route hostnames via **Workers Routes (`<host>/*` + proxied `AAAA 100::`)** over **Let's Encrypt Universal SSL (`YE1`/`YE2` `P-384` intermediate)** (or an equivalent non-P-256 CA chain), enable `Always Use HTTPS`, and verify edge chains regularly with OpenSSL 3 ([Section 5.1](#51-edge-tls-configuration--openssl-3-verification)).
2. **Choose quantum-resilient inbound authentication under 256-bit ECC guidance.**  
   For `audren-xyz/gateway`, prefer **`AUTH_MODE="apikey"`** (constant-time `SHA-256`, zero ECC/RSA) or `RSA-3072+` `RS256` during any 256-bit ECC advisory. **Never** pin `P-256` edge certs or restrict JWTs to `EdDSA`/`ES256` when responding to a 256-bit ECC advisory (see the **T1 vs. T3 Guardrail** in [Section 5](#5-threat-scenarios--operator-playbooks)).
3. **Isolate hot fee-payer float from accumulated fee revenue.**  
   Keep `RELAYER_SECRETS_JSON` funded only with operational SOL (`~0.15–0.25 SOL`), route revenue to a cold/hardware `FEE_OWNER_PUBKEY`, and use read-only `RELAYER_FVK_JSON` (zero spend capability) for shielded `cm2` fee verification.
4. **Stay current on `audren-xyz/gateway` releases.**  
   Current Gateway v1 deployments mirror `v1.6.0+` `PAUSE_SOFT` / `PAUSE_HARD_FREEZE` and `VaultGuard` rolling outflow checks pre-flight before signing with the fee-payer key.

---

## 3. Active On-Chain Safeguards & Trustless Recovery Path

Audren `v1.6.0+` runs four layered on-chain defenses on Pool `#0` (`5Bvt5f5QMfsVb9TyX8bzkRMvAX6JSWwRtnymGveF9U3G`) so a cryptographic soundness emergency can be bounded automatically and halted in a single Solana transaction without waiting for a program upgrade:

| Layer | On-Chain Mechanism | Live Production State (Mainnet & Devnet) |
|---|---|---|
| **1. Automatic rate-limiting before any human reacts** | Per-mint **`VaultGuard`** (`AUD1VG01`, `96 B`, `OutflowCapExceeded = 6033`) enforces rolling `216,000`-slot outflow windows and per-transaction ceilings on every `Transact(PUBLIC)` and `ExecViaEscrow`. | **7 active Mainnet caps** (slot `477,127,016`, tx `2iQCMsiY…M8CTvp`): WSOL `500 / 100`, USDC/USDT/PYUSD/EURC `100,000 / 25,000`, JitoSOL `500 / 100`, JLP `25,000 / 5,000` (window / single-tx). **2 active Devnet caps** (slot `529,163,450`): WSOL `500 / 100`, USDC `100,000 / 25,000`. See [`docs/DEPLOYMENTS.md`](./DEPLOYMENTS.md) for all PDA addresses. |
| **2. Dedicated pause-only rapid response** | **`PoolGuardian`** (`AUD1GD01`, `64 B`) delegates pause escalation (`0 -> 1 -> 2`) to a separate rapid-response key with **zero** ability to unpause, modify parameters, or touch vault funds. Auto-revoked on authority change (`authority_epoch`). | Live on Mainnet & Devnet: PDA `9i5Fpw4vd7YSdxfyEtnaLwPiHqrRfozkBXNo5m8cYLwV`, dedicated pause-only signer `LGTbuMZfJGmLxQ1bTKRhNQ2QzwqcKZgAqKEyhGAgtA2`, `authority_epoch = 0`. |
| **3. One-transaction cryptographic hard freeze** | Tri-state **`SetPaused`** (`Tag 7`, `~8k CU`): `PAUSE_OPEN = 0`, `PAUSE_SOFT = 1` (keeps 100% full exits open), and `PAUSE_HARD_FREEZE = 2` (halts **all** vault outflows, including full exits). | Callable in 1 transaction by pool authority or `PoolGuardian`; only pool authority can unpause. |
| **4. Zero-privilege public circuit breaker** | **`TripSoundnessCanary`** (`Tag 9`, `81,345 CU`): anyone presenting a valid Groth16 proof for the hash-derived canary sentinel public input (`mask_to_fr_be(SHA256("audren/v1/soundness_canary" \|\| program_id \|\| pool_id_le4 \|\| vk_id))`, which has no known witness) immediately forces `PAUSE_HARD_FREEZE = 2`. | Live and permissionless on Pool `#0` — works even if pool authority were compromised or renounced. |

In addition, permissionless, pause-exempt **`ArchiveRoot`** (`Tag 10`, `7,639 CU` standalone) anchors any live `GlobalRootHistory` super-root into an immutable `64 B` `RootCheckpoint` PDA (`AUD1CP01`) even while Pool `#0` is frozen, giving auditors and migration tooling a durable on-chain root checkpoint during freeze and migration workflows.

### Why Depositors Stay Trustlessly Recoverable into Post-Quantum Audren v2

Even in the worst-case scenario where Pool `#0` enters `PAUSE_HARD_FREEZE = 2` due to a BN254 break:
1. **Hash-based ownership stays unbroken:** Every unspent note's spend key (`spend_pk = Poseidon2(DOMAIN_PK, spend_sk)`), nullifier key (`nk = Poseidon2(DOMAIN_NK, spend_sk)`), stealth owner (`Poseidon3`), commitment (`Poseidon5`), nullifier (`Poseidon4`), and Depth-20 Merkle leaf use zero elliptic curves.
2. **Historical privacy stays intact:** Past `192 B` Groth16 proofs (generated with fresh 32-byte CSPRNG proving randomness) satisfy formal zero-knowledge relative to public transaction fields and reveal zero note preimages even to a quantum computer.
3. **Clean STARK / PQ proof migration (conditional on pre-break state & available collateral):** Given an authenticated pre-break Merkle root snapshot, the corresponding spent nullifier set, and the vault collateral remaining at the freeze slot (note that `VaultGuard` rate limits apply only to configured mints and outflows before a freeze can already have reduced collateral), honest depositors can prove ownership of unspent leaves using a future post-quantum proof system (such as hash-based STARKs) to migrate into an Audren v2 pool without trusting an operator to reconstruct private balances.
4. **Why Audren does *not* claim "PQ SNARKs" via wrapper tricks:** Wrapping a post-quantum signature (e.g., `ML-DSA`) inside a BN254 Groth16 proof does **not** achieve post-quantum soundness, because a quantum adversary breaks the outer BN254 pairing check directly and forges the proof without touching the inner signature. True post-quantum proof soundness requires replacing the outer proof system itself.

---

## 4. Roadmap: What Solana L1 Covers vs. What Audren Covers

Solana L1 post-quantum upgrades protect **account signatures and validator consensus** — they do **not** automatically make Audren's BN254 Groth16 verifier or `X25519` third-party memos post-quantum. Audren tracks both tracks separately and honestly:

| Milestone | Owner & Status (as of `2026-12-07`) | What It Protects | Audren Alignment |
|---|---|---|---|
| **Solana Transaction v1 (`0x81`, `4,096 B`) & `Alpenglow`** | **Shipped** (Tx v1 live Sep 15, 2026; Alpenglow live Oct 2026; `Ed25519-PoKoS` Apr 2026) | Larger transaction capacity for PQ signatures & single-tx shielded operations; sub-second finality. | Audren `v1.6.0+` already uses Tx v1 (`0x81`, `4,096 B`) natively across SDKs and Gateways. |
| **Audren `v1.6.0` Cryptographic Hardening** | **Shipped** (Mainnet & Devnet live) | Hash-based note ownership, PQ symmetric `nk` self-memos, `nk` HRW decoys, `nk-v2` IndexedDB, `TLS 1.3 + X25519MLKEM768`, `VaultGuard`, `PoolGuardian`, `PAUSE_HARD_FREEZE`, `TripSoundnessCanary`. | Complete and verified on-chain. |
| **Solana Native Recovery Keys Program** | **Solana target: Q1 2027 (March 31, 2027)** — not yet live on Mainnet. Supports `Falcon-512` (`FN-DSA`, NIST **FIPS 206 still in development**), `ML-DSA-44` (**FIPS 204** final), and `SLH-DSA-128s` (**FIPS 205** final). | Allows Solana accounts to pre-register post-quantum backup keys and switch away from `Ed25519` if compromised. | Register PQ Recovery Keys on Audren Upgrade/Pool Authority (alongside multisig), cold `FEE_OWNER_PUBKEY`, and hot Gateway keys upon Mainnet activation. |
| **`SIMD-0579` (`sol_keccak_p1600` Syscall)** | **Solana status: `Idea`** (merged Nov 27, 2026; targeted Q1 2027, not yet accepted/active) | Cuts on-chain Keccak-p[1600] permutation cost (`~70 CU` per 12-round / `~130 CU` per 24-round permutation vs `~6,000` / `~12,000 CU` in BPF software), a core primitive for `SHAKE-256` / `TurboSHAKE` / PQ signatures & hash-based ZK. | Monitored as a key building block for affordable on-chain PQ signatures and hash-based ZK verification. |
| **Solana `Quantumglow` Consensus** | **Solana target: End of 2027** (Anza research published Jul 30, 2026) | Replaces `BLS12-381` validator consensus votes with hash-based `Ax` signatures (XMSS family). | Secures Solana L1 consensus finality; zero breaking impact on Audren account layouts. |
| **Cloudflare "Project Quantum Leap" & Post-Quantum WebPKI Certificates** | **Accelerated target: End of 2027 (announced Dec 3, 2026)**; origin `ML-DSA` live (Jun 17, 2026); Chrome stops trusting `P-256` CA keys **March 15, 2027** and targets inbound **Merkle Tree Certificates (MTC)** in 2027 | Eliminates classical signature trust on browser-to-edge HTTPS certificates alongside existing `X25519MLKEM768` key exchange. | All 4 Audren hostnames migrated on `2026-12-05` from Workers Custom Domain `WE1` (`P-256` intermediate) onto Workers Routes + `Let's Encrypt YE2` (`P-384` CA chain, 90d rotation); will adopt Cloudflare `P-384` / MTC edge leaves automatically upon rollout. |
| **Audren v2 Post-Quantum Proof & Memo Upgrade** | **Protocol-owned design track** (dependent on practical Solana on-chain PQ proof verification compute/size budgets) | Replaces classical BN254 Groth16 soundness with a post-quantum proof system (e.g., hash-based STARKs) and replaces third-party `X25519` memos with a post-quantum KEM (`ML-KEM` hybrid). | Enabled cleanly by Pool `#0`'s 100% hash-based note commitments/Merkle tree and mutable upgrade authority. |

---

## 5. Threat Scenarios & Operator Playbooks

Activate an incident playbook **only** on verified primary-source evidence (published reproducible break, NIST/NSA/IETF/Solana Foundation advisory, or independently reproduced exploit — never unverified social-media claims). Do **not** execute on-chain freeze steps during normal operations.

| Scenario | Primary-Source Trigger | Affected Surface | Operator Response |
|---|---|---|---|
| **Scenario 1 (`T1`) — RSA-2048 Break Only** | Practical break of **RSA-2048** alone (`TLS 1.2` `kRSA`, RSA fallback leaf, `RS256` JWKS; 256-bit ECC intact) | Edge TLS (if `kRSA` or RSA leaf remains enabled) and third-party IdPs signing `RS256` JWTs. **Zero** impact on Audren's on-chain BN254/Poseidon/X25519/Ed25519 protocol. | Run [Section 5.1 (`T1` ECDSA-only path)](#51-edge-tls-configuration--openssl-3-verification) + pin `JWT_ALLOWED_ALGS="EdDSA,ES256"` or `AUTH_MODE="apikey"` on gateways. |
| **Scenario 2 (`T2`) — BN254 / Pairing Soundness Break** | Practical break or severe NFS/TNFS soundness erosion of **BN254** / pairing-based cryptography (forged Groth16 proofs) | On-chain `Transact` (`Tag 5`) & `ExecViaEscrow` (`Tag 6`) vault solvency (`3aMtBvVMatfBvoBWQaTxCPwQ2SWyW5ejceVgLFTtk2WF`) and off-chain Mode 3 `ThresholdBalanceProof` soundness. *(Past `192 B` proofs remain zero-knowledge; note ownership & Merkle leaves remain intact.)* | Run [Section 5.2](#52-bn254-soundness-emergency-freeze-t2--t5) immediately (`SetPaused(PAUSE_HARD_FREEZE = 2)` via authority or `PoolGuardian`, OR permissionless `TripSoundnessCanary` `Tag 9` + disable Mode 3 gating; `VaultGuard` caps bound worst-case outflow before freeze lands). |
| **Scenario 3 (`T3`) — 256-Bit ECC Break or Advisory** | Practical break or severe weakening of **256-bit elliptic curves (`Curve25519/X25519/Ed25519`, `P-256`)** | Solana L1 `Ed25519` signatures (wallets, authority, hot relayers, `DefiSessionKeypair`), third-party `106 B` `X25519` `MemoPage` confidentiality (HNDL), Gateway `EdDSA`/`ES256` JWTs & `P-256` edge certs, and `Ed25519` OFAC snapshot signing. *(Hash-based `spend_sk`/`nk`, `v1.6.0` PQ symmetric self-memos, `nk` HRW decoys, and `nk-v2` IndexedDB remain unaffected.)* | Run [Section 5.1 (`T3` TLS path)](#51-edge-tls-configuration--openssl-3-verification) + [Section 5.3](#53-zero-downtime-key-rotation-screening-rollover--volume-audit) (rotate keys, switch gateways to `AUTH_MODE="apikey"`, sweep sessions, verify user encrypted backups, align with Solana PQ Recovery Keys). |
| **Scenario 4 (`T4`) — ML-KEM-768 Break Alone** | Break of **ML-KEM-768** alone while classical `X25519` / ECDSA remain intact | Hybrid `TLS 1.3` (`X25519MLKEM768`) falls back to classical `X25519` confidentiality with no regression below classical TLS. | **No protocol action required**; monitor Cloudflare/IETF RFC 10024 group updates. |
| **Scenario 5 (`T5`) — Combined 256-Bit ECC + Pairing Collapse** | Simultaneous break hitting **BN254 + Curve25519/Ed25519** together | Full on-chain Groth16 soundness, third-party `X25519` memo confidentiality, and `Ed25519` signer integrity. | Run [Section 5.2](#52-bn254-soundness-emergency-freeze-t2--t5) + [Section 5.3](#53-zero-downtime-key-rotation-screening-rollover--volume-audit) immediately and coordinate trustless hash-based Merkle recovery into Audren v2. |

> **Critical Policy Guardrail (`T1` vs. `T3`):** Never apply the **`T1`** RSA-elimination steps (`P-256`-only edge certificates or `JWT_ALLOWED_ALGS="EdDSA,ES256"`) in response to a **`T3` / CNSA 2.0 256-bit ECC advisory** (such as **NSA Advisory `PP-26-4956`**, December 2, 2026, which explicitly flags non-P-384/P-521 curves, `EdDSA`, and pairing-based cryptography while approving `RSA-3072` and `P-384` as interim CNSA 1.0 stopgaps alongside `ML-KEM`/`ML-DSA`).

### 5.1 Edge TLS Configuration & OpenSSL 3 Verification

Applies to all 4 Cloudflare Workers hostnames: `audren.xyz`, `www.audren.xyz`, `gateway.audren.xyz`, `devnet-gateway.audren.xyz` (routed via Cloudflare Workers Routes `<host>/*` + proxied `AAAA 100::` so Universal SSL `Let's Encrypt YE2` `P-384` intermediate serves instead of Workers Custom Domain `WE1` `P-256` packs).

- **Baseline (Always On — Normal Operations, `T1`, and `T3`):**
  1. In Cloudflare Dashboard (`SSL/TLS -> Edge Certificates`), enforce **Minimum TLS Version = `1.3`** (disabling `TLS 1.2` `kRSA`), enable **Always Use HTTPS**, confirm hybrid post-quantum key agreement **`X25519MLKEM768`** (`0x11EC`, RFC 10024) negotiates across all 4 hostnames, and verify **zero** intermediate or root CAs in the served chain use `ECDSA P-256` (clearing Chrome's March 15, 2027 `P-256` CA distrust deadline — verified live via `Let's Encrypt YE2` -> `Root YE` -> `ISRG Root X2`, all `P-384`, -> `ISRG Root X1` `RSA-4096`).
  2. Do **not** publish a `pki.goog`-only `CAA` record unless `T1` ECDSA-only Advanced Certificate Manager pinning is active.
- **`T1` Path Only (Full RSA-2048 Leaf Removal When 256-Bit ECC Is Intact):**
  1. Enable **Cloudflare Advanced Certificate Manager (ACM)** on the `audren.xyz` zone and order an **ECDSA-only** edge certificate for `audren.xyz` and `*.audren.xyz` pinned to Google Trust Services (`pki.goog`).
  2. **Pre-CAA gate:** Query `GET /client/v4/zones/{zone_id}/ssl/certificate_packs` and verify every active pack covering all 4 hostnames is ECDSA-only `pki.goog`, then disable Universal SSL dual-RSA.
  3. Only after Step 2 succeeds, publish DNS `CAA` records:
     ```text
     audren.xyz.  IN CAA 0 issue "pki.goog"
     audren.xyz.  IN CAA 0 issuewild "pki.goog"
     audren.xyz.  IN CAA 0 iodef "mailto:security@audren.xyz"
     ```
- **`T3` Path (256-Bit ECC / CNSA 2.0 Alignment):**
  1. Keep **Minimum TLS Version = `1.3`** and verify **`X25519MLKEM768`** negotiates on all 4 hostnames.
  2. Do **not** pin `P-256`-only edge certificates; prefer **`P-384`**, **`RSA-3072+`**, or Cloudflare post-quantum **Merkle Tree / `ML-DSA`** certificates as they become generally available.
  3. Switch self-hosted `audren-xyz/gateway` instances off `EdDSA`/`ES256` JWTs to **`AUTH_MODE="apikey"`** (constant-time `SHA-256`) or `RSA-3072+` `RS256` (`JWT_ALLOWED_ALGS="RS256"`).
- **Self-Hosted Local Web Vault Mirror (Zero Trust in Remote Edge Host):**
  ```bash
  pnpm --dir apps/web install --frozen-lockfile
  NEXT_PUBLIC_AUDREN_GATEWAY_URL="https://gateway.audren.xyz" \
    NEXT_PUBLIC_AUDREN_DEVNET_GATEWAY_URL="https://devnet-gateway.audren.xyz" \
    pnpm --dir apps/web build
  cp apps/web/.dev.vars.example apps/web/.dev.vars
  # Populate MAINNET_RPC_URL (and optional aggregator keys) in gitignored apps/web/.dev.vars
  pnpm --dir apps/web exec wrangler dev --local-protocol https
  ```
  If deploying an official mirror domain, add the mirror origin to `CORS_ORIGINS` on the target gateway. **Anti-phishing rule:** Never ask users to sign wallet key-derivation prompts on unverified third-party mirrors.

- **OpenSSL 3 Verification Command** *(macOS `/usr/bin/openssl` is LibreSSL — use Homebrew OpenSSL 3)*:
  ```bash
  OSSL="$(command -v /opt/homebrew/opt/openssl@3/bin/openssl || command -v openssl)"
  for h in audren.xyz www.audren.xyz gateway.audren.xyz devnet-gateway.audren.xyz; do
    echo "=== $h ==="
    # Must FAIL across all postures (TLS 1.2 kRSA rejected):
    echo | "$OSSL" s_client -connect "$h:443" -servername "$h" -tls1_2 -cipher 'kRSA' 2>&1 | grep -E 'Cipher is|alert|error'
    # T1 ECDSA-only check (skip under T3 if using RSA-3072 interim stopgap):
    echo | "$OSSL" s_client -connect "$h:443" -servername "$h" -tls1_3 -sigalgs rsa_pss_rsae_sha256 2>&1 | grep -E 'Peer signature type|alert|error'
    echo | "$OSSL" s_client -connect "$h:443" -servername "$h" -tls1_2 -sigalgs RSA+SHA256 2>&1 | grep -E 'Peer signature type|alert|error'
    # Must SUCCEED and report `Negotiated TLS1.3 group: X25519MLKEM768` (fallback `X25519` also offered by server for legacy TLS 1.3 clients) with a non-P-256 CA chain:
    echo | "$OSSL" s_client -connect "$h:443" -servername "$h" -groups X25519MLKEM768:X25519 2>/dev/null | grep -E 'Protocol|Cipher|Negotiated TLS1.3 group|Peer signature type'
    echo | "$OSSL" s_client -connect "$h:443" -servername "$h" -showcerts -groups X25519MLKEM768:X25519 2>/dev/null \
      | awk 'BEGIN{c=0} /-----BEGIN CERTIFICATE-----/{c++; out=""} {out=out $0 "\n"} /-----END CERTIFICATE-----/{print "  cert " c ":"; cmd="\"'"$OSSL"'\" x509 -noout -subject -issuer -text | grep -E \"Subject:|Issuer:|NIST CURVE|Public-Key:\""; print out | cmd; close(cmd)}'
  done
  dig +short CAA audren.xyz
  ```

### 5.2 BN254 Soundness Emergency Freeze (`T2` / `T5`)

#### On-Chain `SetPaused` & `TripSoundnessCanary` Instruction Matrix (`program/src/lib.rs`)

| Tag | Instruction | `PAUSE_SOFT = 1` | `PAUSE_HARD_FREEZE = 2` | Custody Impact |
|---|---|---|---|---|
| `0` | `InitPool` | Unaffected (new pool) | Unaffected (new pool) | None on Pool `#0` |
| `1` | `InitLane` | Authority-only (`cfg.authority`) | Authority-only (`cfg.authority`) | None |
| `2` | `OpenPage` | **Open** (allows full-exit rollover) | **Open** (no vault outflow) | No vault outflow |
| `3` | `Deposit` | **Blocked** (`PoolPaused`) | **Blocked** (`PoolPaused`) | Stops new inflows |
| `4` | `InitRootHistory` | Authority-only one-shot | Authority-only one-shot | Already initialized on Pool `#0` |
| `5` | `Transact` (`ASSET_MODE_PRIVATE` or `output_mask != 0`) | **Blocked** (`PoolPaused`) | **Blocked** (`PoolPaused`) | Stops private transfers & partial exits |
| `5` | `Transact` (`ASSET_MODE_PUBLIC && output_mask == 0 && public_amount_out > 0`, incl. `WITHDRAW_FLAG_UNWRAP_WSOL`) | **Open** (soft-pause escape hatch, still bounded by `VaultGuard`) | **Blocked** (`PoolPaused`) | **Zero vault outflow under `PAUSE_HARD_FREEZE = 2`** |
| `6` | `ExecViaEscrow` | **Blocked** (`PoolPaused`) | **Blocked** (`PoolPaused`) | Stops DeFi CPI outflows (bounded by `VaultGuard` when open) |
| `7` | `SetPaused` | Authority or `PoolGuardian` can escalate (`1 -> 2`); only authority can lower/unpause (`-> 0`); disabled if authority renounced | Authority-only to lower (`2 -> 1`) or unpause (`2 -> 0`); disabled if authority renounced | Instant 1-tx hard freeze (`~8k CU`) |
| `8` | `UpdatePool` | `params` / `propose` / `set_guardian` / `set_vault_guard` (`cfg.authority`-only); `accept_authority` (`pending_authority`-only); `renounce` **Blocked** while paused | Same (`accept_authority` **Open**; `renounce` **Blocked**) | Prevents irreversible lockout |
| `9` | `TripSoundnessCanary` | **Permissionless** -> escalates to `PAUSE_HARD_FREEZE = 2` | Reverts (`PoolPaused = 6027`, already frozen) | Any caller with a forged proof over `audren/v1/soundness_canary` freezes Pool `#0` in 1 tx (`81,345 CU`) |
| `10` | `ArchiveRoot` | **Open (pause-exempt)** | **Open (pause-exempt)** | Zero vault outflow — permanently archives any live `GlobalRootHistory` root into a `64 B` `RootCheckpoint` (`AUD1CP01`, `7,639 CU` standalone / `8,191 CU` CPI) |

#### Step-by-Step Freeze Procedure

1. **Immediate (`T+0`, 1 transaction): Engage `PAUSE_HARD_FREEZE = 2`.**
   - **Authority / Guardian path:** Submit `SetPaused(pool_id = 0, paused = PAUSE_HARD_FREEZE)` signed by `cfg.authority` (`3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV`) OR the dedicated pause-only `PoolGuardian` signer (`LGTbuMZfJGmLxQ1bTKRhNQ2QzwqcKZgAqKEyhGAgtA2`, PDA `9i5Fpw4vd7YSdxfyEtnaLwPiHqrRfozkBXNo5m8cYLwV`).
   - **Permissionless Canary path (`Tag 9`):** Any third party with a forged BN254 Groth16 proof submits `TripSoundnessCanary(pool_id = 0, vk_id = 0, forged_sentinel_proof)` without any privilege, atomically forcing `PoolState.paused = PAUSE_HARD_FREEZE = 2`.
   - **Disable Mode 3 proof-gating:** Immediately turn off `X-Audren-Holdings-Proof` VIP sponsorship or token-gating hooks on hosted Gateways.
2. **Optional Fallback (`T+2 min`): Emergency Offline Agave `4.3.0` ELF Upgrade** *(only needed if on-chain code replacement is required beyond `PAUSE_HARD_FREEZE`)*:
   - **Verified on-chain headroom:** Mainnet `ProgramData` (`Gj4hW4KuMTNR9YTPmixRPsNcMNwRvYTXdksxLgoGRiVM`) has **`295,312 B`** (`0x48190`) allocated vs. the `203,792 B` `v1.7.0` binary (zero `solana program extend` needed; keep `>= 1.5 SOL` on upgrade authority for temporary `~1.05 SOL` buffer rent + priority fees, refunded on deploy).
   - **Non-mutating offline build verification:**
     ```bash
     TMP_OUT="$(mktemp -d /tmp/audren-offline-check.XXXXXX)"
     python3 scripts/build-sbf.py --offline --manifest-path program/Cargo.toml --sbf-out-dir "$TMP_OUT"
     python3 scripts/build-sbf.py --check-elf "$TMP_OUT/audren.so"
     rm -rf "$TMP_OUT"
     ```
   - **Emergency raw Agave `4.3.0` two-step RPC deploy** *(explicitly enforces Agave `>= 3.x` required for sBPFv3 ELFs)*:
     ```bash
     # From an isolated emergency branch (e.g. emergency/v1.7.0-freeze) rejecting Tag 3/5/6 while preserving accounts:
     # Ensure MAINNET_RPC_URL and AUDREN_KEYPAIR_PATH are exported in your local shell environment.
     : "${MAINNET_RPC_URL:?Set MAINNET_RPC_URL}"
     : "${AUDREN_KEYPAIR_PATH:?Set AUDREN_KEYPAIR_PATH to the upgrade authority keypair JSON}"
     SOLANA_BIN="${AUDREN_SOLANA_BIN:-$( (ls -1d "$HOME"/.local/share/solana/install/releases/4.*/solana-release/bin/solana) 2>/dev/null | sort -V | tail -n1 )}"
     SOLANA_BIN="${SOLANA_BIN:-$(command -v solana)}"
     SOLANA_KEYGEN_BIN="$(dirname "$SOLANA_BIN")/solana-keygen"
     "$SOLANA_BIN" --version | grep -Eq 'solana-cli [3-9]\.' || { echo "Need Agave >= 3.x CLI for sBPFv3"; exit 1; }
     KEYPAIR="$AUDREN_KEYPAIR_PATH"

     TMP_FREEZE="$(mktemp -d /tmp/audren-freeze.XXXXXX)"
     python3 scripts/build-sbf.py --offline --manifest-path program/Cargo.toml --sbf-out-dir "$TMP_FREEZE"
     python3 scripts/build-sbf.py --check-elf "$TMP_FREEZE/audren.so"

     BUFFER_KP="$TMP_FREEZE/buffer.json"
     "$SOLANA_KEYGEN_BIN" new --no-bip39-passphrase -o "$BUFFER_KP" --force
     BUF_PUBKEY="$("$SOLANA_KEYGEN_BIN" pubkey "$BUFFER_KP")"

     "$SOLANA_BIN" program write-buffer "$TMP_FREEZE/audren.so" \
       --buffer "$BUFFER_KP" \
       --buffer-authority "$KEYPAIR" \
       --keypair "$KEYPAIR" \
       --url "$MAINNET_RPC_URL" \
       --commitment confirmed --use-rpc --with-compute-unit-price 50000

     "$SOLANA_BIN" program deploy \
       --program-id AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3 \
       --buffer "$BUF_PUBKEY" \
       --upgrade-authority "$KEYPAIR" \
       --keypair "$KEYPAIR" \
       --url "$MAINNET_RPC_URL" \
       --commitment confirmed --use-rpc --with-compute-unit-price 50000
     ```
3. **Post-freeze transparency:** Push the freeze branch, publish the exact deployed ELF SHA-256 and freeze slot, and publish the Merkle-snapshot recovery plan on `audren.xyz` and GitHub.

### 5.3 Zero-Downtime Key Rotation, Screening Rollover & Volume Audit

#### Hot Gateway / Relayer Key Rotation (Refill-Lock-Safe)

Secret names: **`RELAYER_SECRETS_JSON`** + **`FEE_OWNER_PUBKEY`** on standalone `audren-xyz/gateway` (`gateway.audren.xyz` / `devnet-gateway.audren.xyz`); **`MAINNET_RELAYER_SECRETS_JSON`** / **`DEVNET_RELAYER_SECRETS_JSON`** on the self-hosted `apps/relay/` template.

1. Generate a fresh `Ed25519` hot fee-payer (`NEW`) funded with `0.15–0.25 SOL`; keep `FEE_OWNER_PUBKEY` pointed at a separate cold/hardware address.
2. Upload **`["<NEW_B64>","<OLD_B64>"]`** so in-flight `ctx_hash`-bound transactions referencing `OLD` still confirm. Standalone `audren-gateway/v1` deterministically advertises `NEW` (index `0`, once funded `>= 0.02 SOL`). Wait **60 seconds**.
3. Upload **`["<NEW_B64>"]`** to remove `OLD` from active signing.
4. Wait **120 seconds** (`REFILL_LOCK_TTL_MS = 120_000`) so any active `refill_locks` lease clears with zero swap contention.
5. Sweep remaining SOL and fee token ATAs from `OLD` to cold storage and retire `OLD`.

#### Screening Snapshot Signing Key Rollover (`SCREENING_SIGNING_PUBKEY_HEX`)

1. Publish the newly signed OFAC/blocklist snapshot to a **new versioned R2 object key** (e.g., `r2://screening-v2.json`).
2. Update `SCREENING_LIST_URL` and `SCREENING_SIGNING_PUBKEY_HEX` atomically in one `wrangler deploy`.
3. Verify `GET /v1/info` and confirm a known-blocked probe returns opaque `403 POLICY_DENIED`, then retire `r2://screening-v1.json`.

#### Quantifying Live Pool `#0` Note Volume (Zero-Indexer Check)

Each `LaneTreeState` (`AUD1LN01`) stores `next_leaf` (`u64` LE at byte offset `16..24`, `LN_OFF_NEXT_LEAF`) and spent `nf_count` (`u64` LE at `24..32`, `LN_OFF_NF_COUNT`). Inspect exact live counts across all active lanes directly:

```bash
curl -fsSL https://audren.xyz/api/pool | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log({ currentSlot: d.currentSlot, totalNotes: d.totalNotes, totalNullifiers: d.totalNullifiers, lanes: d.lanes?.map(l => l ? { lane: l.laneId, nextLeaf: l.nextLeaf, nfCount: l.nfCount } : null) })"
```

### 5.4 Public Incident Advisories

Use plain, accurate notices tailored to the verified scenario:

- **RSA-2048 Advisory (`T1` — No On-Chain Impact):**  
  > **Audren Security Notice (RSA-2048):** Audren's on-chain Solana program verifies BN254 Groth16 and Poseidon (while client SDKs use X25519 for third-party memos and the Solana runtime verifies Ed25519 transaction signatures) — **zero RSA**. Shielded funds and on-chain proofs are unaffected. As a precaution, TLS 1.2 `kRSA` and RSA edge certificates are disabled across `audren.xyz`, `www.audren.xyz`, `gateway.audren.xyz`, and `devnet-gateway.audren.xyz` (serving `TLS 1.3` with `X25519MLKEM768` + ECDSA), and self-hosted Gateway operators should set `JWT_ALLOWED_ALGS="EdDSA,ES256"` or `AUTH_MODE="apikey"`.
- **BN254 Soundness Emergency Freeze (`T2`):**  
  > **URGENT — Audren Pool `#0` Cryptographic Hard Freeze (BN254):** Following a verified primary-source break affecting BN254 Groth16 soundness, Pool `#0` has been placed into hard freeze (`PAUSE_HARD_FREEZE = 2`, halting all vault outflows including full exits via `SetPaused` / permissionless `TripSoundnessCanary`, backed by per-mint `VaultGuard` caps on configured mints), and Mode 3 holdings-proof gating has been disabled across `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` to protect remaining vaulted assets (`3aMtBvVMatfBvoBWQaTxCPwQ2SWyW5ejceVgLFTtk2WF`). Do **not** deposit into Pool `#0`. Past Groth16 proofs remain zero-knowledge relative to public transaction fields and all hash-based note ownership (`Poseidon`) stays intact; verified recovery instructions (anchored to an authenticated pre-break snapshot, spent nullifier set, and available vault collateral at the freeze slot) will be published at `https://audren.xyz` and `https://github.com/audren-xyz/audren`.
- **256-Bit ECC Advisory (`T3` — `Curve25519` / `Ed25519` / `P-256`):**  
  > **Audren Security Notice (256-Bit ECC):** Following a verified primary-source advisory affecting 256-bit elliptic curves (`Curve25519`/`Ed25519`/`P-256`), we have rotated Gateway hot fee-payer and screening keys, kept `TLS 1.3 + X25519MLKEM768` active across all endpoints, and recommend self-hosted Gateway operators switch inbound auth to `AUTH_MODE="apikey"` (`SHA-256`). Audren spend keys (`spend_sk`, `nk`), `v1.6.0+` self-owned memos, and local IndexedDB caches (`nk-v2`) are hash-based/symmetric and cannot be derived from public `X25519` `view_pk` (funds cannot be spent via `X25519` recovery, though historical third-party `X25519` memos carry HNDL confidentiality exposure). Users should export an encrypted portable backup (`PBKDF2-SHA256` + `AES-256-GCM`), sweep idle DeFi session wallets, and follow Solana Foundation post-quantum Recovery Keys guidance.

---

## 6. Primary-Source Research Ledger & Review Policy

### Living Document Review Policy

This guide is a **living security document**, not a static release note. Per root [`AGENTS.md`](../AGENTS.md), every security review, cryptographic dependency change, protocol/SDK/web/gateway release, or major cryptanalysis/standards announcement **must** re-verify primary sources, update `Last reviewed:` at the top of this file, record new evidence in the ledger below, and synchronize all user-facing surfaces (`ARCHITECTURE.md`, `SECURITY.md`, `README.md`, `apps/web/components/ArchitectureExperience.tsx`, `apps/web/lib/faq-data.ts`, `apps/web/components/PrivacyExperience.tsx`, `apps/web/app/terms/page.tsx`, `apps/web/public/llms*.txt`, `audren-xyz/gateway/SECURITY.md`, and `audren-xyz/.github/SECURITY.md`).

### Verified Primary-Source Ledger (as of `2026-12-07`)

| Date | Primary Source | Key Verified Findings | Concrete Impact on Audren |
|---|---|---|---|
| `2026-12-07` | **Audren `v1.7.2`–`v1.7.4` Cryptographic & Ecosystem Release Review** (`audren-xyz/audren`, `audren-xyz/gateway`, `audren-xyz/examples`, `audren-xyz/.github`) | Verified no new cryptanalysis breaks or standards/roadmap status changes since `2026-12-05` across NIST (`FIPS 203/204/205` final; `FIPS 206` in development), NSA (`PP-26-4956`), Cloudflare Project Quantum Leap (end of 2027), Chrome March 15, 2027 `P-256` CA cutoff, and Solana PQ Recovery Keys (Q1 2027) / `SIMD-0579` (`Idea`) / `Quantumglow` (end of 2027). Audited the newly shipped `audren-bearer/v1` portable bearer note primitive (`@audren-xyz/sdk@1.7.2+` / `1.7.4`, Rust, Swift, Kotlin — zero on-chain/ceremony changes) plus Gateway pre-broadcast simulation hardening (dummy signature until post-screening broadcast) and automated 6-hour OFAC R2 screening publisher cron. | Confirms normal operations on Pool `#0` (`v1.7.0`), verifies static `audren-bearer/v1` on-chain `MemoPage` confidentiality is `nk`-keyed ChaCha20-Poly1305 independent of recipient X25519 ECDH (`#fragment`-only transport, owner-aware `0 B` `NullifierPDA` spent check, deterministic `decoy_key` decoys) while honestly documenting off-chain link E2EE channel hygiene, BN254 claim soundness, and sender visibility on claim transactions, and updates all 13 synchronized surfaces (with `idl/verify-idl.py` enforcing `Last reviewed: 2026-12-07` across the 3 in-repo web/discovery mirrors). |
| `2026-12-05` | **Google Chrome P-256 CA Distrust Policy** (*Keeping HTTPS Connections Safe in Chrome*, Dec 3, 2026), **Cloudflare "Project Quantum Leap"** (Dec 3, 2026) & **Audren Live Edge CA Audit** | Google Chrome announced it will **stop trusting `ECDSA P-256` CA keys (intermediate or root) on March 15, 2027** (affecting Google Trust Services `WE1` and other `P-256` intermediates) and targets **Merkle Tree Certificates (MTC)** in 2027; Cloudflare accelerated its full post-quantum roadmap from 2029 to **end of 2027**. Live TLS audit showed all 4 Audren hostnames were serving Cloudflare Workers Custom Domain managed `Advanced` packs chained to Google `WE1` (`P-256` intermediate), overriding the zone's active `Let's Encrypt YE2` (`P-384` intermediate) Universal SSL cert. | Migrated all 4 hostnames (`audren.xyz`, `www.audren.xyz`, `gateway.audren.xyz`, `devnet-gateway.audren.xyz`) from Workers Custom Domains (`WE1` `P-256`) to **Workers Routes (`<host>/*` + proxied `AAAA 100::`)** over **Let's Encrypt Universal SSL (`YE2` -> `Root YE` -> `ISRG Root X2`, all `P-384` CAs -> `ISRG Root X1` `RSA-4096`)**, enabled `Always Use HTTPS`, verified `TLS 1.3 + X25519MLKEM768` with zero `P-256` CA exposure across all 4 endpoints (clearing the March 15, 2027 Chrome cutoff), and documented the Workers Custom Domain vs. Workers Routes guidance for self-hosted Gateway operators. *(Server leaf key remains Cloudflare Universal SSL's automated 90-day `ECDSA P-256` until Cloudflare rolls out `P-384` / MTC leaves.)* |
| `2026-12-04` | **Audren `v1.7.0` Cryptographic & Gateway Review** (`audren-xyz/audren` + `audren-xyz/gateway`) | Verified no new breaks to Poseidon, SHA-256, ChaCha20-Poly1305, AES-256-GCM, or deployed Pool `#0` primitives; `v1.7.0` live on Mainnet & Devnet preserves all `v1.6.0` PQ symmetric self-memos, `VaultGuard` / `PoolGuardian` / `TripSoundnessCanary` circuit breakers, and `RFC 10024` hybrid PQ edge TLS while adding pause-exempt permanent `RootCheckpoint` (`ArchiveRoot`, Tag 10), `#![no_std]` `audren-cpi` composability, Gateway zero-IP pre-broadcast WAL + deterministic idempotent retries (`@audren-xyz/gateway-core@1.1.1` on npm), fail-closed `maxRootAgeSlots` verification, and the open community `vk_id = 1` ceremony runbook (`ceremony/README.md`) with mechanical 576 B VerifyingKey parity enforcement across all 3 verifiers (`idl/verify-idl.py`). | Re-affirms normal operations on Pool `#0` (`v1.7.0` live on Mainnet & Devnet), locks `Last reviewed: 2026-12-04` across all 13 synchronized surfaces, and prepares a clean zero-downtime `vk_id = 1` rotation path once external community Phase-2 contributors participate. |
| `2026-12-02` | **NSA Cybersecurity Advisory `PP-26-4956`** (*Immediate Actions to Push Toward Post-Quantum*, EO 14412 / CNSA 2.0) | Instructs organizations to inventory and phase out algorithms outside CNSA 1.0/2.0, explicitly citing non-`P-384`/`P-521` ECC (`P-256`, `Curve25519`), `EdDSA` (`Ed25519`), deprecated DH groups, and **pairing-based cryptography** (noting frontier research disclosures alongside quantum risk). Recommends `TLS 1.3` + **RFC 10024** hybrid key exchange, `ML-KEM`/`ML-DSA` first, and `RSA-3072` / `P-384` as interim stopgaps. | Validates Audren's strict `T1` vs. `T3` guardrail (never pin `P-256`/`EdDSA` under an ECC advisory), confirms `TLS 1.3 + X25519MLKEM768` and `AUTH_MODE="apikey"` (`SHA-256`), and reinforces active BN254 blast-radius protection (`VaultGuard`, `PoolGuardian`, `TripSoundnessCanary`). |
| `2026-12-03` & `2026-11-27` | **Solana Foundation Post-Quantum Roadmap** (Dec 3, 2026, *Solana Is Going Post-Quantum*) & **`SIMD-0579`** (merged Nov 27, 2026, `sol_keccak_p1600`) | Targets **March 31, 2027** (Q1 2027) for Solana's native **Recovery Keys** program (`Falcon-512`, `ML-DSA-44`, `SLH-DSA-128s`) and **end of 2027** for **`Quantumglow`** (replacing `BLS12-381` consensus with hash-based `Ax` signatures). Transaction v1 (`4,096 B`) shipped Sep 15, 2026 and `Alpenglow` Oct 2026. **`SIMD-0579`** (`sol_keccak_p1600`, `~70/130 CU` per 12/24-round Keccak-p[1600] permutation vs `~6,000/12,000 CU` in BPF software) was merged Nov 27, 2026 at **`Idea`** status (not yet accepted or active). | Aligns Audren's authority/relayer PQ Recovery Key registration schedule to Q1 2027 while keeping `SIMD-0579` accurately labeled as `Idea` status and clarifying Solana L1 PQ does not replace BN254 Groth16 soundness. |
| `2026-10-16` & `2026-08-24` | **Initio Intelligence** (*Shor Resource Frontier on `secp256k1` & `P-256`*) & **Babbush et al.** (*arXiv:2603.28846v2*, Google Quantum AI / UC Berkeley / EF / Stanford) | Fault-tolerant Shor circuit estimates for 256-bit ECDLP dropped to **`<= 1,200–1,457` logical qubits** and **`27.5M–90M` Toffoli gates** (`< 500k` physical qubits at `10^-3` physical error rate). Pairing-friendly ~256-bit subgroup curves (`BN254`) sit in a comparable resource regime for soundness breaks, whereas Groth16's zero-knowledge privacy remains formal zero-knowledge with fresh CSPRNG proving randomness. | Validates shipping live `v1.6.0` on-chain rate caps (`VaultGuard`), instant hard-freeze (`PoolGuardian` + `PAUSE_HARD_FREEZE`), permissionless `TripSoundnessCanary`, and keeping upgrade authority mutable for a STARK/PQ v2 transition. |
| `2026-10` | **NIST IR 8547** (*Transition to Post-Quantum Cryptography Standards*, EO 14412 & OMB M-26-15) | **`FIPS 203`** (`ML-KEM`), **`FIPS 204`** (`ML-DSA`), and **`FIPS 205`** (`SLH-DSA`) are final; **`FIPS 206`** (`FN-DSA` / Falcon) remains **in development** with no final standard yet. Federal high-impact systems require PQC key establishment by Dec 31, 2030 and signatures by Dec 31, 2031; quantum-vulnerable PKC deprecated after 2030 and disallowed after 2035 (`TLS 1.3` required by Jan 2, 2030). | Ensures institutional docs accurately distinguish final `FIPS 203/204/205` from in-development `FIPS 206` (`Falcon-512`) and align compliance guidance to NIST's published schedule. |
| `2026-08` & `2026-06-17` | **IETF RFC 10024** (*PQ/T Hybrid Key Agreement for TLS 1.3*) & **Cloudflare PQC Docs / Changelog** | Standardizes `X25519MLKEM768` (`0x11EC`), `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024` as Standards Track. Cloudflare serves `X25519MLKEM768` for inbound & origin TLS, added origin-side `ML-DSA` certificates (AOP/COTS, Jun 17, 2026), and plans inbound visitor-to-edge PQ certificates via **Merkle Tree Certificates (MTC)**. | Confirms all 4 Audren domains run Standards Track RFC 10024 hybrid PQ key agreement today and tracks Cloudflare MTC rollout for browser-facing PQ certificates. |
