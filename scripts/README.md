# Audren Build, Verifiable Release & E2E Scripts

Repeatable operator runbook for building deterministic Docker sBPFv3 artifacts, deploying to Devnet and Mainnet, publishing on-chain Solana Program Metadata (`security` + `idl`), completing OtterSec `verify.osec.io` remote attestation, and cutting GitHub Releases.

## Script Index

| Script | Purpose |
|---|---|
| `scripts/build-sbf.py` | Local sBPFv3 compiler wrapper (`--arch v3`, platform-tools `v1.57`, stack-overflow gate) and `--check-elf <path>` ELF64 header/hash verifier. |
| `scripts/upgrade-program.sh` | Complete repeatable operator script for Docker verifiable builds (`solana-verify`), cluster upgrades, Program Metadata (`@solana-program/program-metadata@0.11.0`), OtterSec remote attestation (`verify.osec.io`), read-only compliance audits, and GitHub Releases. |
| `scripts/bootstrap-cluster.mjs` | Idempotent Epoch 0 cluster initializer (`0x01 InitMaspEpoch`, `0x0B`/`0x08`/`0x07` initial pages, `0x02 RegisterAssetVault` for Native SOL, USDC, and custom mints). |
| `scripts/live-cluster-e2e.mjs` | Live Devnet/Mainnet end-to-end transaction verification suite (`0x03`, `0x16 PinCheckpoint`, `0x04` `SUITE_1IN_UNION` + `1,166 B` X-Wing + `55 B` Contact Channel + `inv_ref` + FVK/IVK watch-only check, `0x13`/`0x14` 2-stage resumable `SUITE_2IN_UNION` 2-in merge, WOTS+ Spending Card `0x0C`/`0x0F`/`0x11`, optional live Jupiter `0x0D`/`0x0E`, and Mode 3 Permission verification). |
| `scripts/build-mobile-sdks.sh` | Generates Swift (`packages/swift/`) and Kotlin (`packages/kotlin/`) UniFFI bindings from `audren-ffi`. |

---

## Prerequisites (One-Time Operator Setup)

1. **Docker Desktop** running (uses pinned `solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd`).
2. **`solana-verify` v0.5.2:**
   ```bash
   cargo install solana-verify \
     --git https://github.com/solana-foundation/solana-verifiable-build \
     --tag v0.5.2 --locked
   ```
3. **Agave CLI 4.3.0**, **Node.js 22+**, **Python 3.11+**, and **`gh` CLI** (authenticated for GitHub Releases).
4. **Environment variables** (never commit credentials or private RPC URLs; keep them in a gitignored env file passed via `AUDREN_ENV_FILE`):
   ```bash
   export MAINNET_RPC_URL="https://..."
   export DEVNET_RPC_URL="https://..."
   export AUDREN_KEYPAIR_PATH="/path/to/upgrade-authority.json"
   ```

---

## Repeatable 2-Commit Mainnet Release Runbook

Always use the **2-Commit Release Pattern** so OtterSec `verify.osec.io` can verify a clean, immutable GitHub commit SHA while Commit 2 records the verified hashes and receipts on `main` and `audren.xyz`:

### Step 1 — Push Commit 1 & Confirm Green CI
```bash
python3 idl/generate-idl.py && python3 idl/verify-idl.py
git status # must be clean
git push origin main
```
Wait for **Audren CI** (`.github/workflows/ci.yml`) to finish `success` across all 4 jobs (which builds `audren.so` inside the exact pinned Docker image and runs all LiteSVM, cross-SDK, Swift, Kotlin, TypeScript, and Web checks).

### Step 2 — Deterministic Docker Build (`build-verifiable`)
```bash
COMMIT_1="$(git rev-parse HEAD)"
./scripts/upgrade-program.sh build-verifiable
```
This clones committed `HEAD` into a clean temp checkout, builds `program/target/deploy/audren.so` inside the pinned `solanafoundation/solana-verifiable-build` container, validates the sBPFv3 ELF64 header, embedded `.security.txt`, and zero-curve gate, and writes `program/target/deploy/audren.verifiable.json`.

### Step 3 — Deploy Devnet First & Smoke-Test
```bash
./scripts/upgrade-program.sh devnet --commit "$COMMIT_1"
./scripts/upgrade-program.sh check devnet
```
`devnet` validates the Devnet genesis hash, auto-extends `ProgramData` if needed, deploys via two-step RPC buffer write/deploy, verifies the on-chain executable hash, and publishes + round-trip-verifies Devnet `security` and `idl` Program Metadata PDAs.

### Step 4 — Deploy Mainnet, Publish Program Metadata & Attest on OtterSec
```bash
./scripts/upgrade-program.sh mainnet --commit "$COMMIT_1"
```
`mainnet` performs all Devnet checks against the Mainnet genesis hash, upgrades `AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt`, publishes & round-trip-verifies Mainnet `security` + `idl` Program Metadata PDAs, writes the on-chain Otter Verify PDA (`solana-verify verify-from-repo`), submits the remote build job to `verify.osec.io`, and waits until OtterSec returns `is_verified: true` with matching `commit`, `on_chain_hash`, and `executable_hash`.

### Step 5 — Cut GitHub Release
```bash
./scripts/upgrade-program.sh release --commit "$COMMIT_1"
```
Confirms OtterSec `is_verified: true` and publishes/updates the GitHub Release attaching the deterministic `audren.so`, `audren.so.sha256`, `audren_prover.wasm`, `audren.codama.json`, `audren.anchor.json`, and `security.json`.

### Step 6 — Commit 2: Stamp Hashes, Update Web & Confirm Daily Production Verification
1. Record `COMMIT_1`, `programSizeBytes`, `programSha256`, `programExecutableHash`, and `verifiedCommit` in `apps/web/lib/protocol.ts`, `docs/DEPLOYMENTS.md`, `AGENTS.md`, and `apps/web/public/llms*.txt`.
2. Deploy `apps/web` (`https://audren.xyz`).
3. Push Commit 2 and run:
   ```bash
   ./scripts/upgrade-program.sh check mainnet
   ./scripts/upgrade-program.sh check devnet
   gh workflow run verify-production.yml -R audren-xyz/audren
   ```

---

## Standalone Commands & CI/CD Automation

- **Re-sync only on-chain Program Metadata** (after an IDL or `security.json` doc update without changing `audren.so`):
  ```bash
  ./scripts/upgrade-program.sh metadata devnet
  ./scripts/upgrade-program.sh metadata mainnet
  ```
- **Read-only compliance audit (zero keypair required):**
  ```bash
  ./scripts/upgrade-program.sh check mainnet
  ./scripts/upgrade-program.sh check devnet
  ```
- **GitHub Actions workflows:**
  - `.github/workflows/ci.yml` — builds `audren.so` + mock test programs inside the exact pinned `solanafoundation/solana-verifiable-build` Docker image on every PR/push and verifies zero stack warnings, sBPFv3 ELF64 header, embedded `.security.txt`, zero-curve hygiene, and full LiteSVM + 4-SDK parity.
  - `.github/workflows/verifiable-build.yml` — manual `workflow_dispatch` (or `v*` tag) deterministic Docker build uploading `audren.so`, `audren.so.sha256`, and `audren.verifiable.json` as verifiable build artifacts.
  - `.github/workflows/verify-production.yml` — daily (`06:00 UTC`) + `workflow_dispatch` live verification of `audren.xyz`, WASM SHA-256 parity, live Mainnet & Devnet Gateways (`7/7` conformance), OtterSec `verify.osec.io` parity, and Mainnet/Devnet on-chain Program Metadata (`security` + `idl`) parity.
