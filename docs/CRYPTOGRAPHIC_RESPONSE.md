# Audren Cryptographic Incident Response Runbook (Standby)

**Protocol Target:** Audren `v1.5.1` (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`, `ProgramData` `Gj4hW4KuMTNR9YTPmixRPsNcMNwRvYTXdksxLgoGRiVM`)  
**Scope:** Standby operator playbooks for cryptographic primitive breaks or severe security-level erosion. Do **not** execute destructive on-chain freeze steps during normal `T0` operations.

See [`SECURITY.md`](../SECURITY.md) for disclosure contacts and [`docs/DEPLOYMENTS.md`](./DEPLOYMENTS.md) for canonical cluster addresses and upgrade prerequisites.

---

## 1. Trigger Matrix (`T1`–`T5`)

Activate an incident playbook **only** on primary-source verification (published reproducible break, NIST/IETF/Solana Foundation advisory, or independently reproduced exploit — never social-media rumor):

| Level | Primary-Source Trigger | Affected Surface | Required Action |
|---|---|---|---|
| **T1** | Practical break of **RSA-2048** (TLS `kRSA`, RSA fallback leaf, RSA JWKS) | Cloudflare edge TLS (if TLS 1.2 `kRSA` or RSA leaf remains enabled), third-party IdPs signing `RS256` JWTs. **Zero** impact on Audren's on-chain BN254/Poseidon/X25519/Ed25519 protocol. | Execute **Section 2** (enforce TLS 1.3 / ECDSA-only edge certs + pin `JWT_ALLOWED_ALGS="EdDSA,ES256"` on gateways). |
| **T2** | Practical break or severe NFS/TNFS soundness erosion of **BN254** (forged Groth16 proofs) | On-chain `Transact` (`Tag 5`) & `ExecViaEscrow` (`Tag 6`) vault solvency (`3aMtBvVMatfBvoBWQaTxCPwQ2SWyW5ejceVgLFTtk2WF`). | Execute **Section 3** immediately (`T+0` `SetPaused(true)` + `T+2min` emergency freeze ELF deploy). |
| **T3** | Practical break of **Curve25519 / Ed25519** ECDLP | Solana transaction signatures (chain-wide), Audren `106 B` X25519 ECDH memo confidentiality (HNDL), `DefiSessionKeypair` / hot relayer Ed25519 keys. *(Note: Web Vault local IndexedDB uses `nkBytes` v2 KDF — immune to X25519 `viewSk` recovery.)* | Execute **Section 4** (key rotation, session sweep, memo HNDL quantification) + follow Solana Foundation validator guidance. |
| **T4** | Break of **ML-KEM-768** alone (classical X25519 / ECDSA intact) | Hybrid TLS 1.3 (`X25519MLKEM768`) falls back to classical `X25519` security without loss of confidentiality. | **No-op** for Audren protocol; monitor Cloudflare TLS group defaults. |
| **T5** | Simultaneous multi-primitive collapse (e.g., BN254 + Ed25519) | Full on-chain soundness and signer integrity. | Execute **Section 3** + **Section 4** immediately and coordinate full migration to v2 protocol. |

---

## 2. P0 Edge TLS & Web Vault Mirror Runbook (`T1`)

### 2.1 Cloudflare Edge TLS Hardening Across All 5 Custom-Domain Hostnames

Scope: `audren.xyz`, `www.audren.xyz`, `relay.audren.xyz`, `gateway.audren.xyz`, `devnet-relay.audren.xyz` (all configured as Workers Custom Domains).

- **Tier 1 (`$0` immediate stopgap — closes TLS 1.2 `kRSA` non-PFS key exchange):**
  1. In Cloudflare Dashboard (`SSL/TLS -> Edge Certificates`), set **Minimum TLS Version = `1.3`**.
  2. Do **not** publish a `pki.goog`-only `CAA` record unless Tier 2 ACM pinning is active.
- **Tier 2 (Full RSA-leaf elimination — requires Cloudflare Advanced Certificate Manager):**
  1. Enable **Advanced Certificate Manager (ACM)** on the `audren.xyz` zone.
  2. Order an **ECDSA-only** edge certificate for `audren.xyz` and `*.audren.xyz` pinned to Google Trust Services (`pki.goog`).
  3. **Pre-CAA gate:** Query `GET /client/v4/zones/{zone_id}/ssl/certificate_packs` and confirm **every** active certificate pack covering all 5 hostnames is ECDSA-only `pki.goog` (no active Let's Encrypt / SSL.com pack), then disable Universal SSL dual-RSA.
  4. Set **Minimum TLS Version = `1.3`** (or restrict TLS 1.2 ciphers to `ECDHE-ECDSA-*` only if legacy TLS 1.2 clients without Conscrypt must be supported).
  5. **Only after Step 3 passes**, publish DNS `CAA` records:
     ```text
     audren.xyz.  IN CAA 0 issue "pki.goog"
     audren.xyz.  IN CAA 0 issuewild "pki.goog"
     audren.xyz.  IN CAA 0 iodef "mailto:security@audren.xyz"
     ```
- **Tier 3 (Emergency Web Vault mirror / local self-host):**
  - Operators or users can run the static Next.js export + Cloudflare Worker locally with zero trust in any remote edge host:
    ```bash
    pnpm --dir apps/web install --frozen-lockfile
    NEXT_PUBLIC_AUDREN_RELAY_URL="https://gateway.audren.xyz" \
      NEXT_PUBLIC_AUDREN_DEVNET_RELAY_URL="https://devnet-relay.audren.xyz" \
      pnpm --dir apps/web build
    cp apps/web/.dev.vars.example apps/web/.dev.vars
    # Populate MAINNET_RPC_URL (and optional aggregator keys) in gitignored apps/web/.dev.vars
    pnpm --dir apps/web exec wrangler dev --local-protocol https
    ```
  - When standing up an official mirror origin, rebuild with `NEXT_PUBLIC_AUDREN_RELAY_URL` / `NEXT_PUBLIC_AUDREN_DEVNET_RELAY_URL`, upload Worker secrets, and add the mirror origin to `CORS_ORIGINS` on the target gateway.
  - **Anti-phishing rule:** Never instruct users to sign wallet-derivation messages (`Sign-In` / `signMessage`) on ad-hoc unverified third-party mirrors; direct users to either the verified primary origin (`https://audren.xyz`), local `wrangler dev --local-protocol https`, or the CLI/SDK directly.

### 2.2 Verification Gate (Requires OpenSSL 3; macOS `/usr/bin/openssl` is LibreSSL)

```bash
OSSL="$(command -v /opt/homebrew/opt/openssl@3/bin/openssl || command -v openssl)"
for h in audren.xyz www.audren.xyz relay.audren.xyz gateway.audren.xyz devnet-relay.audren.xyz; do
  echo "=== $h ==="
  # Must FAIL on Tier 1 & Tier 2 (TLS 1.2 kRSA rejected):
  echo | "$OSSL" s_client -connect "$h:443" -servername "$h" -tls1_2 -cipher 'kRSA' 2>&1 | grep -E 'Cipher is|alert|error'
  # Must FAIL on Tier 2 (RSA-2048 fallback leaf rejected):
  echo | "$OSSL" s_client -connect "$h:443" -servername "$h" -tls1_3 -sigalgs rsa_pss_rsae_sha256 2>&1 | grep -E 'Peer signature type|alert|error'
  echo | "$OSSL" s_client -connect "$h:443" -servername "$h" -tls1_2 -sigalgs RSA+SHA256 2>&1 | grep -E 'Peer signature type|alert|error'
  # Must SUCCEED with TLS 1.3 + X25519MLKEM768 + ECDSA P-256:
  echo | "$OSSL" s_client -connect "$h:443" -servername "$h" -groups X25519MLKEM768:X25519 2>/dev/null | grep -E 'Protocol|Cipher|Negotiated TLS1.3 group|Peer signature type'
done
dig +short CAA audren.xyz
```

---

## 3. P1 BN254 Soundness Emergency Runbook (`T2` / `T5`)

### 3.1 On-Chain `SetPaused` Matrix (`program/src/lib.rs`)

Understanding what `SetPaused(true)` (`Tag 7`) blocks — and **does not** block — is critical:

| Tag | Instruction | Behavior when `PoolState.paused == true` | Custody Impact |
|---|---|---|---|
| `0` | `InitPool` | Unaffected (creates new pool) | None on Pool #0 |
| `1` | `InitLane` | Authority-only (`cfg.authority`) | None |
| `2` | `OpenPage` | **Open** (required so full exits can open rollover `NullifierPage`) | No vault outflow |
| `3` | `Deposit` | **Blocked** (`PoolPaused`) | Stops new inflows |
| `4` | `InitRootHistory` | Authority-only one-shot | Already initialized on Pool #0 |
| `5` | `Transact` (`ASSET_MODE_PRIVATE` or `output_mask != 0`) | **Blocked** (`PoolPaused`) | Stops private transfers & partial withdrawals |
| `5` | `Transact` (`ASSET_MODE_PUBLIC && output_mask == 0 && public_amount_out > 0`, incl. `WITHDRAW_FLAG_UNWRAP_WSOL`) | **OPEN (non-custodial escape hatch)** | **A forged BN254 proof CAN still drain vault custody while paused!** |
| `6` | `ExecViaEscrow` | **Blocked** (`PoolPaused`) | Stops DeFi CPI outflows |
| `7` | `SetPaused` | Authority-only toggle | Controls `PoolState.paused` |
| `8` | `UpdatePool` | `params` / `propose` (`cfg.authority`-only), `accept` (`cfg.pending_authority`-only); `renounce` **Blocked** (`PoolPaused`) while paused | Prevents irreversible lock |

### 3.2 Two-Stage Emergency Halt (`T+0` Pause -> `T+2min` Upgrade Freeze)

Because full-exit `Transact` intentionally remains open under `SetPaused(true)`, halting vault drainage during a **BN254 soundness break** requires upgrading `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` via the upgrade authority (`3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV`):

1. **`T+0` (seconds): Pause new deposits, private transfers, partial withdrawals, and `ExecViaEscrow`:**
   Submit `SetPaused(pool_id = 0, paused = true)` signed by `3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV` (stops all new inflows and DeFi CPI immediately).
2. **`T+2min`: Deploy an emergency freeze ELF using the pre-warmed offline sBPFv3 toolchain:**
   - **Capacities & rent (empirically verified on Mainnet):**
     - On-chain `ProgramData` (`Gj4hW4KuMTNR9YTPmixRPsNcMNwRvYTXdksxLgoGRiVM`) allocated length: **`295,312 B`** (`0x48190`) — ample headroom for any freeze or upgraded ELF without `solana program extend`.
     - Current `v1.5.1` ELF headroom: on-chain `ProgramData` (`295,312 B`) comfortably covers the `172,632 B` binary (`solana rent 172669` ≈ `1.20 SOL` for the `172,632 B` ELF + `37 B` buffer header; keep `>= 1.5 SOL` on the upgrade authority to cover buffer rent + priority fees comfortably; buffer rent is refunded upon deploy).
   - **Pre-warmed local offline build check (non-mutating, verified in `/tmp`):**
     ```bash
     TMP_OUT="$(mktemp -d /tmp/audren-offline-check.XXXXXX)"
     python3 scripts/build-sbf.py --offline --manifest-path program/Cargo.toml --sbf-out-dir "$TMP_OUT"
     python3 scripts/build-sbf.py --check-elf "$TMP_OUT/audren.so"
     rm -rf "$TMP_OUT"
     ```
   - **Emergency raw Agave `4.3.0` two-step RPC deploy** (bypasses `upgrade-program.sh` Docker wait, immutable `v*` release tag ruleset `id: 28192228`, and `main` branch `litesvm_e2e` gate during an active drain; explicitly resolves Agave `>= 3.x` because `solana < 3.x` cannot deploy sBPFv3 ELFs):
     ```bash
     # From an isolated emergency branch (e.g. emergency/v1.5.1-freeze) with a minimal freeze entrypoint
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
3. **Post-freeze transparency & attestation:**
   - Immediately push the `emergency/v1.5.1-freeze` branch, publish the SHA-256 of the deployed freeze ELF, and publish an incident notice explaining the freeze, exact snapshot slot, and Merkle-verified recovery plan for honest depositors.

---

## 4. P1/P2 Key Rotation & HNDL Quick-Reference (`T3`)

### 4.1 Hot Relayer / Gateway Key Rotation (Zero-Downtime, Refill-Cron-Safe)

Secret names differ by deployment:
- **Standalone `audren-gateway/v1` (`gateway.audren.xyz` / `devnet-relay.audren.xyz`):** secret **`RELAYER_SECRETS_JSON`** + non-secret var **`FEE_OWNER_PUBKEY`** (cold/hardware revenue destination).
- **Bundled multi-cluster `apps/relay/` (`relay.audren.xyz`):** secrets **`MAINNET_RELAYER_SECRETS_JSON`** / **`DEVNET_RELAYER_SECRETS_JSON`**.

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

### 4.3 `DefiSessionKeypair` & Local Wallet Seed Notes

- **Deterministic DeFi sessions (`deriveDefiSessionKeypair`):** Each session wallet is an on-chain Ed25519 keypair. Under `T3`, sweep all active DeFi positions and native SOL back via zero-dust `Deposit` (`DEPOSIT_FLAG_NATIVE_SOL | DEPOSIT_FLAG_FEE_FROM_AMOUNT`) and avoid reusing exposed session pubkeys.
- **RFC 8032 wallet-seed derivation:** Standard Solana wallet signatures use Ed25519; domain-separated HKDF-SHA256 isolation (`audren/v1/defi_session` vs `audren/v1/root`) ensures a compromised `DefiSessionKeypair` seed never reveals the master `seed32`, `spendSk`, or `nk`.
- **Quantifying live shielded note volume (`LaneTreeState.next_leaf`) via RPC:**
  Each `LaneTreeState` (`AUD1LN01`) stores `next_leaf` as little-endian `u64` at byte offset **`16..24`** (`LN_OFF_NEXT_LEAF = 16`, with spent `nf_count` at **`24..32`**, `LN_OFF_NF_COUNT = 24`). Operators can inspect exact live Pool #0 note counts across all 4 active lanes without any indexer:
  ```bash
  curl -fsSL https://audren.xyz/api/pool | node -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log({ currentSlot: d.currentSlot, totalNotes: d.totalNotes, totalNullifiers: d.totalNullifiers, lanes: d.lanes?.map(l => ({ lane: l.laneId, nextLeaf: l.nextLeaf, nfCount: l.nfCount })) })"
  ```

---

## 5. Pre-Approved User Communication Templates

### T1 — RSA-2048 Advisory (No Protocol Impact)
> **Audren Security Update (T1 — RSA-2048):** Audren's on-chain Solana protocol uses BN254 Groth16, Poseidon, X25519, and Ed25519 — **zero RSA**. Funds and on-chain proofs are unaffected. As a precaution, we have disabled TLS 1.2 `kRSA` / RSA edge certificates on `audren.xyz`, `www.audren.xyz`, `relay.audren.xyz`, `gateway.audren.xyz`, and `devnet-relay.audren.xyz` (enforcing TLS 1.3 + `X25519MLKEM768` + ECDSA) and recommend self-hosted gateway operators set `JWT_ALLOWED_ALGS="EdDSA,ES256"` or use `AUTH_MODE=apikey`.

### T2 — BN254 Soundness Emergency Freeze
> **URGENT — Audren Pool #0 Emergency Freeze (T2 — BN254):** Following a verified primary-source break affecting BN254 Groth16 soundness, we paused Pool #0 (`SetPaused`) and deployed an emergency freeze upgrade to `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` to protect all vaulted assets (`3aMtBvVMatfBvoBWQaTxCPwQ2SWyW5ejceVgLFTtk2WF`). Do **not** deposit into Pool #0. All vault balances and Merkle state at the freeze slot are preserved intact; verified recovery instructions will be published at `https://audren.xyz` and `https://github.com/audren-xyz/audren`.

### T3 — Curve25519 / Ed25519 Advisory
> **Audren Security Update (T3 — Curve25519/Ed25519):** Following a verified primary-source advisory affecting Curve25519/Ed25519, we have rotated gateway hot fee-payer keys and screening signing keys. Users should monitor Solana Foundation network guidance, sweep active DeFi session wallets, and note that Audren Web Vault local IndexedDB caches use hash-derived `nkBytes` (`nk-v2`) encryption independent of public X25519 `viewPk`.
