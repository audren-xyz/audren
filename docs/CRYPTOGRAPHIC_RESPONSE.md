# Audren Cryptographic Incident Response Runbook (Standby)

**Protocol Target:** Audren `v1.6.0` (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`, `ProgramData` `Gj4hW4KuMTNR9YTPmixRPsNcMNwRvYTXdksxLgoGRiVM`)  
**Scope:** Standby operator playbooks for cryptographic primitive breaks or severe security-level erosion. Do **not** execute destructive on-chain freeze steps during normal `T0` operations.

See [`SECURITY.md`](../SECURITY.md) for disclosure contacts and [`docs/DEPLOYMENTS.md`](./DEPLOYMENTS.md) for canonical cluster addresses and upgrade prerequisites.

---

## 1. Trigger Matrix (`T1`–`T5`)

Activate an incident playbook **only** on primary-source verification (published reproducible break, NIST/NSA/IETF/Solana Foundation advisory, or independently reproduced exploit — never social-media rumor):

| Level | Primary-Source Trigger | Affected Surface | Required Action |
|---|---|---|---|
| **T1** | Practical break of **RSA-2048** only (TLS `kRSA`, RSA fallback leaf, RSA JWKS; 256-bit ECC intact) | Cloudflare edge TLS (if TLS 1.2 `kRSA` or RSA leaf remains enabled), third-party IdPs signing `RS256` JWTs. **Zero** impact on Audren's on-chain BN254/Poseidon/X25519/Ed25519 protocol. | Execute **Section 2 (T1 path)** (enforce TLS 1.3 + `X25519MLKEM768`, ECDSA-only edge certs + pin `JWT_ALLOWED_ALGS="EdDSA,ES256"` or `AUTH_MODE="apikey"` on gateways). |
| **T2** | Practical break or severe NFS/TNFS soundness erosion of **BN254** / pairing-based cryptography (forged Groth16 proofs) | On-chain `Transact` (`Tag 5`) & `ExecViaEscrow` (`Tag 6`) vault solvency (`3aMtBvVMatfBvoBWQaTxCPwQ2SWyW5ejceVgLFTtk2WF`), plus off-chain Mode 3 `ThresholdBalanceProof` (`audren-balance-proof/v1`) soundness. *(Note: Groth16 is perfect zero-knowledge so past 192 B proofs do not leak secrets, and note ownership/commitments/nullifiers/Merkle tree are 100% hash-based Poseidon/SHA-256.)* | Execute **Section 3** immediately (`T+0` `SetPaused(PAUSE_HARD_FREEZE = 2)` via pool authority or delegated `PoolGuardian`, OR permissionless `TripSoundnessCanary` `Tag 9` + disable Mode 3 proof-gating; `VaultGuard` rate caps bound worst-case outflow before hard-freeze lands). |
| **T3** | Practical break or severe weakening of **256-bit elliptic curves (`Curve25519/X25519/Ed25519`, `P-256`)** | Solana L1 `Ed25519` transaction signatures (user wallets, upgrade/pool authority, hot relayers, `DefiSessionKeypair`), third-party `106 B` X25519 ECDH `MemoPage` confidentiality (HNDL), Gateway `EdDSA`/`ES256` JWTs & `P-256` edge certs, and `Ed25519` OFAC screening signatures. *(Note: `spend_sk`, `nk`, note spend authority, `v1.6.0` PQ symmetric `nk`-keyed self-memos, `nk`-rooted strict HRW decoys, and Web Vault `nk-v2` IndexedDB encryption are 100% hash-based/symmetric and immune to X25519 `view_pk` recovery.)* | Execute **Section 2 (T3 TLS path)** + **Section 4** (key rotation, Gateway `AUTH_MODE="apikey"`, session sweep, encrypted wallet backups, memo HNDL quantification, and Solana PQ Recovery Keys migration). |
| **T4** | Break of **ML-KEM-768** alone (classical X25519 / ECDSA intact) | Hybrid TLS 1.3 (`X25519MLKEM768`) falls back to classical `X25519` security without loss of confidentiality. | **No-op** for Audren protocol; monitor Cloudflare TLS group defaults. |
| **T5** | Simultaneous multi-primitive collapse (e.g., general ~256-bit ECC + pairing break hitting **BN254 + Curve25519/Ed25519** together) | Full on-chain Groth16 soundness, X25519 memo confidentiality, and Ed25519 signer integrity. | Execute **Section 3** + **Section 4** immediately and coordinate trustless hash-based Merkle recovery into an Audren v2 PQ protocol. |

> **Critical Policy Guardrail (T1 vs. T3):** Never apply the **T1** RSA-elimination playbook (`P-256`-only edge certificates or `JWT_ALLOWED_ALGS="EdDSA,ES256"`) during a **T3 / CNSA 2.0 256-bit ECC advisory** (such as the December 2, 2026 NSA advisory flagging non-P-384/P-521 curves, EdDSA, and pairing-based cryptography while retaining RSA-3072 and P-384 as interim stopgaps alongside ML-KEM/ML-DSA).

---

## 2. P0 Edge TLS & Web Vault Mirror Runbook (`T1` / `T3`)

### 2.1 Cloudflare Edge TLS Hardening Across All 4 Custom-Domain Hostnames

Scope: `audren.xyz`, `www.audren.xyz`, `gateway.audren.xyz`, `devnet-gateway.audren.xyz` (all configured as Workers Custom Domains).

- **Baseline (All levels — `T0`, `T1`, `T3` — `$0` immediate hardening):**
  1. In Cloudflare Dashboard (`SSL/TLS -> Edge Certificates`), set **Minimum TLS Version = `1.3`** (closes TLS 1.2 `kRSA` non-PFS key exchange) and confirm hybrid post-quantum key exchange **`X25519MLKEM768`** (RFC 10024) is active across all 4 hostnames.
  2. Do **not** publish a `pki.goog`-only `CAA` record unless Tier 2 ACM pinning is active.
- **T1-Only Tier 2 (Full RSA-2048 leaf elimination when 256-bit ECC is intact — requires Cloudflare Advanced Certificate Manager):**
  1. Enable **Advanced Certificate Manager (ACM)** on the `audren.xyz` zone.
  2. Order an **ECDSA-only** edge certificate for `audren.xyz` and `*.audren.xyz` pinned to Google Trust Services (`pki.goog`).
  3. **Pre-CAA gate:** Query `GET /client/v4/zones/{zone_id}/ssl/certificate_packs` and confirm **every** active certificate pack covering all 4 hostnames is ECDSA-only `pki.goog` (no active Let's Encrypt / SSL.com pack), then disable Universal SSL dual-RSA.
  4. Set **Minimum TLS Version = `1.3`** (or restrict TLS 1.2 ciphers to `ECDHE-ECDSA-*` only if legacy TLS 1.2 clients without Conscrypt must be supported).
  5. **Only after Step 3 passes**, publish DNS `CAA` records:
     ```text
     audren.xyz.  IN CAA 0 issue "pki.goog"
     audren.xyz.  IN CAA 0 issuewild "pki.goog"
     audren.xyz.  IN CAA 0 iodef "mailto:security@audren.xyz"
     ```
- **T3 Path (256-bit ECC / `P-256` / `Ed25519` advisory — CNSA 2.0 / PQC alignment):**
  1. Keep **Minimum TLS Version = `1.3`** and verify **`X25519MLKEM768`** negotiates for key exchange (closes HNDL on edge RPC/Gateway/Web Vault traffic).
  2. Do **not** pin `P-256`-only edge certificates; prefer **P-384**, **RSA-3072+**, or **ML-DSA** edge certificates as Cloudflare rolls out post-quantum WebPKI roots.
  3. On self-hosted `audren-xyz/gateway` instances, move off `EdDSA`/`ES256` JWTs to **`AUTH_MODE="apikey"`** (constant-time SHA-256) or RSA-3072+ `RS256` (`cloudflare/src/hooks/auth.ts` supports `apikey`, `RS256`, `ES256`, and `EdDSA`).
- **Tier 3 (Emergency Web Vault mirror / local self-host):**
  - Operators or users can run the static Next.js export + Cloudflare Worker locally with zero trust in any remote edge host:
    ```bash
    pnpm --dir apps/web install --frozen-lockfile
    NEXT_PUBLIC_AUDREN_GATEWAY_URL="https://gateway.audren.xyz" \
      NEXT_PUBLIC_AUDREN_DEVNET_GATEWAY_URL="https://devnet-gateway.audren.xyz" \
      pnpm --dir apps/web build
    cp apps/web/.dev.vars.example apps/web/.dev.vars
    # Populate MAINNET_RPC_URL (and optional aggregator keys) in gitignored apps/web/.dev.vars
    pnpm --dir apps/web exec wrangler dev --local-protocol https
    ```
  - When standing up an official mirror origin, rebuild with `NEXT_PUBLIC_AUDREN_GATEWAY_URL` / `NEXT_PUBLIC_AUDREN_DEVNET_GATEWAY_URL`, upload Worker secrets, and add the mirror origin to `CORS_ORIGINS` on the target gateway.
  - **Anti-phishing rule:** Never instruct users to sign wallet-derivation messages (`Sign-In` / `signMessage`) on ad-hoc unverified third-party mirrors; direct users to either the verified primary origin (`https://audren.xyz`), local `wrangler dev --local-protocol https`, or the CLI/SDK directly.

### 2.2 Verification Gate (Requires OpenSSL 3; macOS `/usr/bin/openssl` is LibreSSL)

```bash
OSSL="$(command -v /opt/homebrew/opt/openssl@3/bin/openssl || command -v openssl)"
for h in audren.xyz www.audren.xyz gateway.audren.xyz devnet-gateway.audren.xyz; do
  echo "=== $h ==="
  # Must FAIL on Baseline & T1 Tier 2 (TLS 1.2 kRSA rejected):
  echo | "$OSSL" s_client -connect "$h:443" -servername "$h" -tls1_2 -cipher 'kRSA' 2>&1 | grep -E 'Cipher is|alert|error'
  # T1 Tier 2 ONLY (verify RSA-2048 fallback leaf rejected; skip under T3 if using RSA-3072 stopgap):
  echo | "$OSSL" s_client -connect "$h:443" -servername "$h" -tls1_3 -sigalgs rsa_pss_rsae_sha256 2>&1 | grep -E 'Peer signature type|alert|error'
  echo | "$OSSL" s_client -connect "$h:443" -servername "$h" -tls1_2 -sigalgs RSA+SHA256 2>&1 | grep -E 'Peer signature type|alert|error'
  # Must SUCCEED with TLS 1.3 + X25519MLKEM768 (inspect negotiated group & peer signature type):
  echo | "$OSSL" s_client -connect "$h:443" -servername "$h" -groups X25519MLKEM768:X25519 2>/dev/null | grep -E 'Protocol|Cipher|Negotiated TLS1.3 group|Peer signature type'
done
dig +short CAA audren.xyz
```

---

## 3. P1 BN254 Soundness Emergency Runbook (`T2` / `T5`)

### 3.1 On-Chain `SetPaused` Matrix & `v1.6.0` Blast-Radius Protection (`program/src/lib.rs`)

As of `v1.6.0`, `PoolState.paused` is a 3-state enum (`PAUSE_OPEN = 0`, `PAUSE_SOFT = 1`, `PAUSE_HARD_FREEZE = 2`), paired with mandatory per-mint `VaultGuard` token-bucket outflow caps (`OutflowCapExceeded = 6033`), a delegated `PoolGuardian` (`audren_guardian`), and the permissionless BN254 soundness canary (`TripSoundnessCanary`, `Tag 9`, `81,345 CU`):

| Tag | Instruction | `PAUSE_SOFT = 1` | `PAUSE_HARD_FREEZE = 2` | Custody Impact |
|---|---|---|---|---|
| `0` | `InitPool` | Unaffected (new pool) | Unaffected (new pool) | None on Pool #0 |
| `1` | `InitLane` | Authority-only (`cfg.authority`) | Authority-only (`cfg.authority`) | None |
| `2` | `OpenPage` | **Open** (allows full-exit rollover) | **Open** (no vault outflow) | No vault outflow |
| `3` | `Deposit` | **Blocked** (`PoolPaused`) | **Blocked** (`PoolPaused`) | Stops new inflows |
| `4` | `InitRootHistory` | Authority-only one-shot | Authority-only one-shot | Already initialized on Pool #0 |
| `5` | `Transact` (`ASSET_MODE_PRIVATE` or `output_mask != 0`) | **Blocked** (`PoolPaused`) | **Blocked** (`PoolPaused`) | Stops private transfers & partial withdrawals |
| `5` | `Transact` (`ASSET_MODE_PUBLIC && output_mask == 0 && public_amount_out > 0`, incl. `WITHDRAW_FLAG_UNWRAP_WSOL`) | **OPEN** (soft-pause escape hatch, still bounded by `VaultGuard`) | **Blocked** (`PoolPaused`) | **Zero vault outflow under `PAUSE_HARD_FREEZE = 2`!** |
| `6` | `ExecViaEscrow` | **Blocked** (`PoolPaused`) | **Blocked** (`PoolPaused`) | Stops DeFi CPI outflows (bounded by `VaultGuard` when open) |
| `7` | `SetPaused` | Authority or `PoolGuardian` can escalate (`1 -> 2`); only authority can unpause (`-> 0`) | Authority only to unpause (`-> 0`) | Single-tx instant hard freeze (`~8k CU`) |
| `8` | `UpdatePool` | `params` / `propose` / `set_guardian` / `set_vault_guard` (`cfg.authority`-only); `renounce` **Blocked** while paused | Same (`renounce` **Blocked**) | Prevents irreversible lock |
| `9` | `TripSoundnessCanary` | **Permissionless** -> escalates to `PAUSE_HARD_FREEZE = 2` | Reverts (`PoolPaused = 6027`, already frozen) | Any caller with a forged proof over `mask_to_fr_be(SHA-256("audren/v1/soundness_canary" \|\| program_id \|\| pool_id_le4 \|\| vk_id))` freezes Pool #0 in 1 tx (`81,345 CU`) |

### 3.2 Instant On-Chain Hard Freeze (`T+0`) + Optional Fallback Upgrade Freeze

With `v1.6.0`, halting ALL vault outflows (including full exits) during a **BN254 soundness break** no longer requires waiting 2 minutes for an emergency ELF upload:

1. **`T+0` (milliseconds, 1 transaction): Engage `PAUSE_HARD_FREEZE = 2` immediately:**
   - **Operator / Guardian path:** Submit `SetPaused(pool_id = 0, paused = PAUSE_HARD_FREEZE)` signed by either `cfg.authority` (`3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV`) OR the delegated pause-only `PoolGuardian` signer (`LGTbuMZfJGmLxQ1bTKRhNQ2QzwqcKZgAqKEyhGAgtA2`, PDA `9i5Fpw4vd7YSdxfyEtnaLwPiHqrRfozkBXNo5m8cYLwV` — no upgrade key needed!).
   - **Permissionless Soundness Canary path (`Tag 9`):** ANY third party who can forge a BN254 Groth16 proof can submit `TripSoundnessCanary(pool_id = 0, vk_id = 0, forged_sentinel_proof)` without any privilege, atomically setting `PoolState.paused = PAUSE_HARD_FREEZE = 2`.
   - **Before hard-freeze lands:** Per-mint `VaultGuard` token-bucket rate caps (`OutflowCapExceeded = 6033`, enforced on every `Transact(PUBLIC)` and `ExecViaEscrow`) bound the maximum single-window drain across all outflows.
   - Disable off-chain Mode 3 `ThresholdBalanceProof` (`X-Audren-Holdings-Proof`, `audren-balance-proof/v1`) acceptance on any VIP/rate-limit-exempt Gateways, since forged BN254 Groth16 proofs bypass Mode 3 soundness.
2. **Optional Fallback (`T+2min`): Emergency raw Agave `4.3.0` ELF upgrade** (if governance ever needs to replace on-chain logic beyond `PAUSE_HARD_FREEZE`):
   - **Capacities & rent (empirically verified on Mainnet):**
     - On-chain `ProgramData` (`Gj4hW4KuMTNR9YTPmixRPsNcMNwRvYTXdksxLgoGRiVM`) allocated length: **`295,312 B`** (`0x48190`) — ample headroom for any freeze or upgraded ELF without `solana program extend`.
     - Current `v1.6.0` ELF headroom: on-chain `ProgramData` (`295,312 B`) comfortably covers the `194,496 B` binary (`solana rent 194533` ≈ `0.99 SOL` for the `194,496 B` ELF + `37 B` buffer header; keep `>= 1.5 SOL` on the upgrade authority to cover buffer rent + priority fees comfortably; buffer rent is refunded upon deploy).
   - **Pre-warmed local offline build check (non-mutating, verified in `/tmp`):**
     ```bash
     TMP_OUT="$(mktemp -d /tmp/audren-offline-check.XXXXXX)"
     python3 scripts/build-sbf.py --offline --manifest-path program/Cargo.toml --sbf-out-dir "$TMP_OUT"
     python3 scripts/build-sbf.py --check-elf "$TMP_OUT/audren.so"
     rm -rf "$TMP_OUT"
     ```
   - **Emergency raw Agave `4.3.0` two-step RPC deploy** (bypasses `upgrade-program.sh` Docker wait, immutable `v*` release tag ruleset `id: 28192228`, and `main` branch `litesvm_e2e` gate during an active drain; explicitly resolves Agave `>= 3.x` because `solana < 3.x` cannot deploy sBPFv3 ELFs):
     ```bash
     # From an isolated emergency branch (e.g. emergency/v1.6.0-freeze) with a minimal freeze entrypoint
     # that rejects Tag 3, Tag 5, and Tag 6 unconditionally while preserving PoolState/vault accounts:
     source .credentials/operator.env
     SOLANA_BIN="${AUDREN_SOLANA_BIN:-$( (ls -1d "$HOME"/.local/share/solana/install/releases/4.*/solana-release/bin/solana) 2>/dev/null | sort -V | tail -n1 )}"
     SOLANA_BIN="${SOLANA_BIN:-$(command -v solana)}"
     SOLANA_KEYGEN_BIN="$(dirname "$SOLANA_BIN")/solana-keygen"
     "$SOLANA_BIN" --version | grep -Eq 'solana-cli [3-9]\.' || { echo "Need Agave >= 3.x CLI for sBPFv3"; exit 1; }
     KEYPAIR="${AUDREN_KEYPAIR_PATH:-.credentials/funder.json}"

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
3. **Post-freeze transparency, governance guardrail & hash-based recovery basis:**
   - Immediately push the `emergency/v1.6.0-freeze` branch, publish the SHA-256 of the deployed freeze ELF, and publish an incident notice explaining the freeze, exact snapshot slot, and Merkle-verified recovery plan for honest depositors.
   - **Upgrade authority guardrail:** Do **not** permanently revoke (`--final`) the BPF upgrade authority while Pool #0 verifies BN254 Groth16 proofs, or this emergency freeze and any future post-quantum proof migration becomes impossible. Migrate `3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV` to a multisig and register Solana Q1 2027 PQ Recovery Keys as soon as available.
   - **Why Pool #0 funds stay trustlessly recoverable:** Every note's ownership (`spend_pk = Poseidon2(DOMAIN_PK, spend_sk)`), stealth owner (`Poseidon3`), commitment (`Poseidon5`), nullifier (`Poseidon4`), and Depth-20 Merkle tree are 100% hash-based (zero ECC spend keys), and past Groth16 proofs are perfect zero-knowledge. Honest depositors can therefore prove ownership of unspent leaves in the frozen Pool #0 Merkle snapshot under a post-quantum proof system (e.g., STARK) to migrate into Audren v2.

---

## 4. P1/P2 Key Rotation, Solana PQ Migration & HNDL Quick-Reference (`T3`)

### 4.1 Hot Relayer / Gateway Key Rotation (Zero-Downtime, Refill-Cron-Safe)

Secret names differ by deployment:
- **Standalone `audren-gateway/v1` (`gateway.audren.xyz` / `devnet-gateway.audren.xyz`):** secret **`RELAYER_SECRETS_JSON`** + non-secret var **`FEE_OWNER_PUBKEY`** (cold/hardware revenue destination).
- **Self-hosted multi-cluster `apps/relay/` template (if deployed independently):** secrets **`MAINNET_RELAYER_SECRETS_JSON`** / **`DEVNET_RELAYER_SECRETS_JSON`**.

Safe rotation sequence (respects `REFILL_LOCK_TTL_MS = 120_000` / 120s in `refill_locks` and in-flight `ctx_hash`-bound transactions):
1. Generate a fresh Ed25519 hot fee-payer keypair (`NEW`) funded with `0.15–0.25 SOL`; set `FEE_OWNER_PUBKEY` to a separate cold/hardware address so accumulated fee revenue never sits on the hot Worker key.
2. Upload **`["<NEW_B64>","<OLD_B64>"]`** so in-flight transactions referencing `OLD` still settle cleanly. On standalone `audren-gateway/v1`, `/v1/info` and `/v1/fee-quote` deterministically advertise `NEW` (index `0`, once funded `>= 0.02 SOL`); on the bundled multi-cluster `apps/relay/`, quotes select uniformly at random across the pool until Step 3 removes `OLD`. Wait **60 seconds**.
3. Upload **`["<NEW_B64>"]`** (removes `OLD` from active signing).
4. Wait **120 seconds** so any active `refill_locks` lease expires cleanly (zero concurrent swap contention on `OLD`'s token ATAs).
5. Sweep remaining SOL and fee token ATAs off `OLD` to cold storage and retire `OLD`.

### 4.2 Screening Publisher Ed25519 Key Rollover

To rotate `SCREENING_SIGNING_PUBKEY_HEX` (`audren-gateway/v1` and `apps/web`) with zero `503 SCREENING_UNAVAILABLE` window:
1. Publish the newly signed snapshot to a **new versioned object key** (e.g. `r2://screening-v2.json`).
2. Update `SCREENING_LIST_URL` and `SCREENING_SIGNING_PUBKEY_HEX` atomically in one `wrangler deploy`.
3. Verify `GET /v1/info` + a known-blocked screening probe returns opaque `403 POLICY_DENIED`, then retire `r2://screening-v1.json`.

### 4.3 `DefiSessionKeypair`, Local Wallet Seed & HNDL Exposure Notes

- **Deterministic DeFi sessions (`deriveDefiSessionKeypair`):** Each session wallet is an on-chain Ed25519 keypair derived from a 32-byte HKDF seed (`SigningKey::from_bytes`). Under `T3`, sweep all active DeFi positions and native SOL back via zero-dust `Deposit` (`DEPOSIT_FLAG_NATIVE_SOL | DEPOSIT_FLAG_FEE_FROM_AMOUNT`), avoid reusing exposed session pubkeys, and register Solana PQ recovery keys once available for any long-lived session accounts.
- **RFC 8032 wallet-seed derivation & backup requirement:** Web Vault wallet-derived seeds compute `SHA-256(Ed25519_sig("Audren Vault Key Derivation..."))`. Because RFC 8032 deterministic signing mixes the hidden `prefix = SHA-512(wallet_seed)[32..64]` into nonce `r`, pure ECDLP (`A -> a`) does not reproduce the deterministic signature, and domain-separated HKDF-SHA256 isolation (`audren/v1/defi_session` vs `audren/v1/root`) ensures a compromised `DefiSessionKeypair` seed never reveals `seed32`, `spendSk`, or `nk`. **Operational action:** instruct wallet-derived vault users to export an encrypted portable backup (`PBKDF2-SHA256` 600k + `AES-256-GCM`) so they retain uninterrupted access if Solana wallets deprecate Ed25519 `signMessage` during PQ migration.
- **Exact X25519 HNDL scope vs. safe boundaries:** Recovering `view_sk` from public `view_pk` (or breaking on-chain `epk` in `MemoPage`) reveals ONLY third-party X25519 ECDH memo plaintexts (`amount`, `mint`, `payment_id`, `tweak`, `blinding`). As of `v1.6.0`, self-owned deposits, change, dynamic swap outputs, and partial-fill refunds use post-quantum symmetric `nk`-keyed ChaCha20-Poly1305 self-memos (`encryptSelfNoteMemo` / `prepareDynamicSelfNoteMemo`), strict-mode HRW RPC decoys (`crates/client/src/scanner.rs`, `packages/sdk/src/scanner.ts`) are keyed on hash-based `nk` (never `view_sk`), and Web Vault IndexedDB caches use `nk-v2` exclusively (`apps/web/lib/vault-storage.ts`, zero legacy `v1` fallback). Breaking X25519 therefore does **not** recover `spend_sk`, `nk`, note spend authority, self-owned memo plaintexts, HRW decoy sets, or local IndexedDB caches.
- **Quantifying live shielded note volume (`LaneTreeState.next_leaf`) via RPC:**
  Each `LaneTreeState` (`AUD1LN01`) stores `next_leaf` as little-endian `u64` at byte offset **`16..24`** (`LN_OFF_NEXT_LEAF = 16`, with spent `nf_count` at **`24..32`**, `LN_OFF_NF_COUNT = 24`). Operators can inspect exact live Pool #0 note counts across all 4 active lanes without any indexer:
  ```bash
  curl -fsSL https://audren.xyz/api/pool | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log({ currentSlot: d.currentSlot, totalNotes: d.totalNotes, totalNullifiers: d.totalNullifiers, lanes: d.lanes?.map(l => ({ lane: l.laneId, nextLeaf: l.nextLeaf, nfCount: l.nfCount })) })"
  ```

### 4.4 Solana Post-Quantum Migration & Gateway Auth (`T3`)

- **Solana L1 PQ milestones (what Solana covers vs. what Audren covers):**
  - **Q1 2027 (target March 31, 2027):** Solana native Recovery Keys program (`Falcon-512` / `ML-DSA-44` / `SLH-DSA-128s`), `Ed25519-PoKoS` seed migration proofs, and `SIMD-0579` Keccak-p1600 syscall. As soon as mainnet activation lands, register PQ recovery keys for the Audren Upgrade & Pool #0 Authority (`3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV`), cold `FEE_OWNER_PUBKEY`, and hot relayer fee-payer keys.
  - **End of 2027 (target):** Solana `Quantumglow` replaces `BLS12-381` validator consensus with hash-based `Ax` signatures.
  - **Audren-owned boundary:** Solana L1 PQ upgrades secure Ed25519 account signing and consensus, **not** Audren's BN254 Groth16 verifier (`T2`) or X25519 `MemoPage` encryption (`T3`).
- **Gateway inbound auth under `T3`:** Switch `audren-xyz/gateway` instances off 256-bit ECC JWTs (`EdDSA`/`ES256`) to **`AUTH_MODE="apikey"`** (constant-time SHA-256) or RSA-3072+ `RS256` (`JWT_ALLOWED_ALGS="RS256"`), and keep TLS 1.3 `X25519MLKEM768` enabled on all edges (Section 2.1).

---

## 5. Pre-Approved User Communication Templates

### T1 — RSA-2048 Advisory (No Protocol Impact)
> **Audren Security Update (T1 — RSA-2048):** Audren's on-chain Solana protocol uses BN254 Groth16, Poseidon, X25519, and Ed25519 — **zero RSA**. Funds and on-chain proofs are unaffected. As a precaution, we have disabled TLS 1.2 `kRSA` / RSA edge certificates on `audren.xyz`, `www.audren.xyz`, `gateway.audren.xyz`, and `devnet-gateway.audren.xyz` (enforcing TLS 1.3 + `X25519MLKEM768` + ECDSA) and recommend self-hosted gateway operators set `JWT_ALLOWED_ALGS="EdDSA,ES256"` or use `AUTH_MODE=apikey`.

### T2 — BN254 Soundness Emergency Freeze
> **URGENT — Audren Pool #0 Emergency Freeze (T2 — BN254):** Following a verified primary-source break affecting BN254 Groth16 soundness, Pool #0 has been placed into cryptographic hard freeze (`PAUSE_HARD_FREEZE = 2`, halting all vault outflows including full exits via `SetPaused` / permissionless `TripSoundnessCanary`, backed by per-mint `VaultGuard` outflow rate caps), and Mode 3 holdings-proof gating has been disabled across `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` to protect all vaulted assets (`3aMtBvVMatfBvoBWQaTxCPwQ2SWyW5ejceVgLFTtk2WF`). Do **not** deposit into Pool #0. Past Groth16 proofs remain zero-knowledge and all note ownership (`Poseidon`) and vault balances at the freeze slot are preserved intact; verified recovery instructions will be published at `https://audren.xyz` and `https://github.com/audren-xyz/audren`.

### T3 — 256-Bit ECC (`Curve25519` / `Ed25519` / `P-256`) Advisory
> **Audren Security Update (T3 — 256-bit ECC):** Following a verified primary-source advisory affecting 256-bit elliptic curves (`Curve25519`/`Ed25519`/`P-256`), we have rotated gateway hot fee-payer and screening keys, kept TLS 1.3 `X25519MLKEM768` active across all endpoints, and recommend self-hosted gateway operators switch JWT auth to `AUTH_MODE=apikey` (SHA-256). Note that Audren spend keys (`spend_sk`, `nk`) and Web Vault local IndexedDB caches (`nk-v2`) are hash-based and cannot be derived from public X25519 `view_pk` (funds cannot be spent via X25519 recovery, though historical on-chain X25519 memos carry HNDL confidentiality exposure). Users should export an encrypted vault backup (`PBKDF2-SHA256` + `AES-256-GCM`), sweep active DeFi session wallets, and follow Solana Foundation post-quantum recovery-key guidance.
