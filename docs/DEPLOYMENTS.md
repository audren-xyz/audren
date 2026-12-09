# Audren Canonical Deployments

All addresses below are public on-chain Solana accounts. No private keys or RPC credentials are stored in this repository.

> **Cryptographic Posture:** Zero BN254 in Audren v2, hash-based note ownership, hybrid PQ confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

## On-Chain Program (`audren` v2.0.0)

| Field | Value |
|---|---|
| **Program ID (Mainnet & Devnet)** | `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` |
| **ProgramData Account** | `Gj4hW4KuMTNR9YTPmixRPsNcMNwRvYTXdksxLgoGRiVM` |
| **Protocol Version** | `PROTOCOL_VERSION = 2` (`audren_pq1_*` 18-PDA architecture, 14 `AUDQ*` fixed-size accounts `<= 10,240 B`, instruction tags `0x10..=0x19` failing closed on retired v1 `0x00..=0x0A`, unified `H = 26` Regular Redundant Binary Forest, inline `GlobalRootHistory` + `A_global` pre-accumulation, 1-tx hybrid PQ X-Wing `KemEnvelopePage` + `KemKeyRegistry`, selective timelock + in-place `RotateVk`, provably unsatisfiable `TripSoundnessCanary`, `128 B` `ArchiveRoot` `RootCheckpoint` with `sha256_root_32B`) |
| **v2 Pool #0 PDA (`audren_pq1_pool`)** | `haGLF1kLnLNZ2Km2GMVDWvqAgJUf8r36aKxMiiPegPH` |
| **v2 GlobalRootHistory PDA (`audren_pq1_roots`)** | `CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY` (`10,144 B` `AUDQRT01` dual-ring root history: `104` slot + `44` epoch entries) |
| **v2 TreeState PDA (`audren_pq1_tree`)** | `5ruVXDhuhbnZTeRFYcQKCEvaD6vCvmDqYQavZjfNGFFz` (`4,816 B` `AUDQTR01`, unified `H = 26` forest + `A_global` + 4-ary depth-14 `SHA-256` frontier) |
| **v2 RentVault PDA (`audren_pq1_rent_vault`)** | `GoMg1s9FCPuybetsGzbhQDdtDPQkV3MXhxHDA1ve2Mhq` (`16 B` `AUDQRV01`) |
| **v2 Vault Authority PDA (`audren_pq1_vault_auth`)** | `L4q7Lav7xFgpVH6Tr2LhLAD1nGpcLBagUgmzGHVWH3P` |
| **Program Upgrade Authority (BPF Loader v3)** | `3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV` (Solana BPF Loader upgrade authority has no native on-chain timelock; planned hardware multisig + Q1 2027 Solana Native Recovery Keys) |
| **Pool #0 Governance Authority** | `3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV` (protected by Pool #0 selective on-chain timelock on unpause, VaultGuard loosening, delay reduction, `RotateVk`, guardian changes, and authority transfer) |
| **Instruction Architecture** | Solana sBPFv3 (`pinocchio 0.12.0` SIMD-0449 `r2` entrypoint, `#![no_std]`) + Transaction v1 (`0x81`, `4,096 B`) |
| **ZK Proof Verification** | `192 B` **BLS12-381** Groth16 (`27,166` R1CS, `2^15` FFT, `69` public inputs = `52` pre-accumulated peaks + `17` direct scalars) via Solana `SIMD-0388` BLS12-381 syscalls (`0` BN254 anywhere) |
| **Verifying Key Provenance** | Phase 1: Official **Zcash Powers of Tau** (`phase1radix2m15`, 87 contributors + #88 Bitcoin beacon, SHA-256 `90a4fdbad4714f3126cd3665f6e229d935813c6d60f990c8e9b879ed16ddf933`) · Phase 2: Audren v2 BGM17 ceremony (drand Quicknet `#34658371` + Solana Mainnet finalized slot `479205145`, [`ceremony/transcript.json`](../ceremony/transcript.json)) · In-place timelocked `RotateVk` ready for community `vk_id = 1` · Pre-audit |
| **Proving Key Compressed (`audren_joinsplit.pk`)** | `8,105,136 B` · SHA-256 `1ce92006cbe487e55395b194f409496e98abc9f4faf5e7935b31ffcb7747b3f6` |
| **Proving Key Uncompressed (`audren_joinsplit.upk`)** | `16,210,224 B` · SHA-256 `4a4eb5d81f9d5fef7e02afdbbb14f18be4e2c314cc64723753a2b90a82a0bf09` |
| **Deterministic WASM Prover (`audren_circuits.wasm`)** | `880,349 B` · SHA-256 `b40616d40ad0c1da20fe466fcdfeff2faa7de3797778bc856ed1e5401e828072` |
| **Compiled sBPFv3 ELF (`v2.0.0`, local build prior to Docker verifiable deploy)** | `303,792 B` · SHA-256 `b88b24b271e13be97c45d6856ee1eee3e18044f1493b46fadde58c7f65a9da40` *(final Mainnet Docker verifiable ELF SHA-256, `solana-verify` hash, and Commit 1 SHA recorded in Commit 2 upon live deployment)* |
| **Published IDLs** | [`idl/audren.codama.json`](../idl/audren.codama.json) (Codama v1.8.0) · [`idl/audren.anchor.json`](../idl/audren.anchor.json) (Anchor v0.30+) |
| **Security Policy & Post-Quantum Guide** | [`SECURITY.md`](../SECURITY.md) · [`docs/CRYPTOGRAPHIC_RESPONSE.md`](CRYPTOGRAPHIC_RESPONSE.md) · [`idl/security.json`](../idl/security.json) (`security@audren.xyz`) · [`https://audren.xyz/.well-known/security.txt`](https://audren.xyz/.well-known/security.txt) |

## On-Chain Program Metadata (`ProgM6JCCvbYkfKqJYHePx4xxSUSqJp7rh8Lyv7nk7S`)

Canonical metadata accounts published via the Solana Foundation Program Metadata standard:

| Seed | Canonical PDA | Source File | Explorer |
|---|---|---|---|
| `idl` | `5QoLwK1C3NpUXjsHEV14RsQE65MaaiT9WxGvoTyxBPsn` | [`idl/audren.codama.json`](../idl/audren.codama.json) | [Mainnet IDL](https://explorer.solana.com/address/AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3/idl) |
| `security` | `GU7K3e7p8zUHoKQuQ1fidi9atxQc3UN1e3Q1Xomzs2Lj` | [`idl/security.json`](../idl/security.json) | [Mainnet Security](https://explorer.solana.com/address/AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3/security) |

## Solana Verified Builds (`verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC`)

Mainnet releases use deterministic Linux/Docker builds via the Solana Foundation [`solana-verifiable-build`](https://github.com/solana-foundation/solana-verifiable-build) pipeline and OtterSec remote verification:

| Field | Value |
|---|---|
| **Base Docker Image** | `solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd` (Agave `4.3.0`, platform-tools `v1.57`) |
| **Target Architecture** | `sBPFv3` (`--arch v3 --cargo-build-sbf-args="--tools-version v1.57"`) |
| **Workspace / Library** | `--workspace-path program --library-name audren` |
| **Otter Verify PDA (Mainnet)** | `FUQpuou8R4iDA5iMVTZiCB6X8uMdWdhSXxgo85Viv4Qt` |
| **Latest Verified Mainnet Release (pending v2.0.0 live upgrade)** | `v1.7.0` commit `b932f8c520f78a1beb4468f5e8c1f071e307330a` · `solana-verify` `d1953ccc875084900609c1a0553ee497f2121211492a08853521f01bc53a0e0e` *(updated to v2.0.0 verified commit & executable hash in Commit 2 immediately after Mainnet upgrade)* |
| **Source Repository** | `https://github.com/audren-xyz/audren` |
| **Explorer / OtterSec Status** | [Mainnet Verified Build](https://explorer.solana.com/address/AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3/verified-build) · [`verify.osec.io`](https://verify.osec.io/status/AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3) |

## Measured Local LiteSVM v2 On-Chain Compute Units (Frozen BLS12-381 Keys)

Measured on LiteSVM `0.18.3` against the frozen `303,792 B` production sBPFv3 binary (`b88b24b2...`):

| Flow | Instruction & Mode | Measured CU | Notes |
|---|---|---|---|
| **Pool Initialization** | `0x10 InitPool` | `48,117 CU` | Unified `H = 26` forest + `GlobalRootHistory` + `RentVault` |
| **Native SOL Deposit + X-Wing** | `0x12 Deposit` (`NATIVE_SOL \| KEM_CAPSULE`) | `243,246 CU` | Includes `1,120 B` X-Wing envelope write + `Poseidon2(t=3)` + `A_global` G1 update |
| **Private Transfer (1 X-Wing + 1 PQ Self-Memo)** | `0x14 Transact` (TS WASM BLS12-381 proof) | `143,780 CU` | Full BLS12-381 Groth16 verification + `Poseidon2` forest update + X-Wing envelope |
| **Full Exit + Atomic WSOL Unwrap** | `0x14 Transact` (`UNWRAP_WSOL`, UniFFI / TS WASM) | `123,298`–`124,129 CU` | Read-only `GlobalRootHistory` |
| **In-Place Saturated `RotateVk`** | `0x17 UpdatePool(RotateVk = 9)` | `554,058 CU` | Worst-case 104-G1-mul recomputation of `A_global` (52 live + 52 stable peaks), `<= 600,000 CU` budget |

*(Live Devnet & Mainnet v2.0.0 transaction signatures, slots, and `PoolGuardian` / `VaultGuard` PDAs will be recorded here in Commit 2 immediately after live cluster deployment.)*

## Legacy BN254 v1 Pool #0 Retirement Procedure

Following the December 6, 2026 Ethereum Foundation BN254 classical-security warning, legacy BN254 v1 Pool `#0` (`5Bvt5f5QMfsVb9TyX8bzkRMvAX6JSWwRtnymGveF9U3G`, `vault_auth` `3aMtBvVMatfBvoBWQaTxCPwQ2SWyW5ejceVgLFTtk2WF`, `GlobalRootHistory` `249YJTuRtiKAnh346Tc18kF9bHrktdrTzyJMtvUKUgC7`, `v1.7.0` ELF `b4d2fe776326e09d9a11211c352582ee4dd5ce9a70e9305aa21eaf8f4eff6c34` deployed at Mainnet slot `477,380,166` tx `2WwnpLq3asxHQJwkuqcqNBmnd3bNh3tm8hrM8mXfWY7xVVBzuvqaRCsa1cbmhx1mNQ2i9jxBz99jPVGR6SCiHiCS`) must have all remaining vault balances reconciled/withdrawn and be hard-frozen on each cluster via legacy v1 `Tag 7 SetPaused(0, 2)` (`PAUSE_HARD_FREEZE = 2`) **before** upgrading `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` to Audren `v2.0.0` (enforced by `scripts/upgrade-program.sh`). Final per-cluster hard-freeze transaction signatures are recorded here in Commit 2 upon live upgrade. `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` is never closed.

## Deployment, Metadata, Verified Build & Release Workflow (2-Commit Pattern)

### Prerequisites & Credential Boundaries

- **Pinned operator tools:** Docker, Rust `1.97.1`, Python `>= 3.11`, Node `22+`, `pnpm 10`, `solana` CLI `4.3.0`, `solana-verify` `v0.5.2`, `gh` CLI, and `npx` (`@solana-program/program-metadata@0.11.0`).
- **Solana cluster credentials:** Export `MAINNET_RPC_URL`, `DEVNET_RPC_URL`, and `AUDREN_KEYPAIR_PATH` via environment variables (or `AUDREN_ENV_FILE`). Supports hardware multisig buffer workflows via `scripts/upgrade-program.sh`.
- **Cloudflare Worker credentials:** Local deploys read gitignored `apps/web/wrangler.prod.jsonc`; CI/CD reads the `main`-locked GitHub `production` environment secrets.
- **Immutable release tags:** GitHub tag ruleset `"Protect release tags"` (`id: 28192228`) locks `refs/tags/v*` with zero bypass actors.

### Exact 2-Commit Mainnet Release Sequence

```bash
# --- Commit 1: Code + aligned 2.0.0 manifests + IDLs + Zero-BN254 CI Gate ---
python3 idl/generate-idl.py && python3 idl/verify-idl.py
CI=1 npx --yes pnpm@10 --dir packages/sdk install --frozen-lockfile
CI=1 npx --yes pnpm@10 --dir packages/sdk build
# Publish @audren-xyz/sdk@2.0.0 (and update downstream lockfiles) -> push clean Commit 1 -> wait for 4/4 CI green.

# Build deterministic Linux/Docker sBPFv3 artifact
./scripts/upgrade-program.sh build-verifiable

# Upgrade Devnet first (auto-extends ProgramData, deploys ELF, initializes v2 Pool #0, syncs metadata)
./scripts/upgrade-program.sh devnet
node scripts/live-cluster-e2e.mjs --cluster devnet --init-guards

# Upgrade Mainnet from clean Commit 1 (verifies legacy v1 paused=2, extends ProgramData, deploys buffer,
# initializes v2 Pool #0, syncs security + idl metadata, and runs OtterSec verify.osec.io attestation)
./scripts/upgrade-program.sh mainnet
# Initialize PoolGuardian + all 7 VaultGuards + run full live Mainnet E2E smoke (zero residual SOL)
node scripts/live-cluster-e2e.mjs --cluster mainnet --init-guards
# Publish immutable v2.0.0 tag & GitHub Release ONLY after guards + live smoke pass
./scripts/upgrade-program.sh release --commit <COMMIT_1_SHA>

# --- Commit 2: Post-deploy register parity + Cloudflare web & gateway deploy ---
# Update apps/web/lib/protocol.ts, docs/DEPLOYMENTS.md, AGENTS.md, program/AGENTS.md, and apps/web/public/llms*.txt
# with Commit 1's SHA, Docker ELF SHA-256, solana-verify executableHash, and live Mainnet/Devnet tx signatures.
python3 idl/verify-idl.py
./scripts/upgrade-program.sh check mainnet
```

## Public Reference Infrastructure (Optional)

Audren is permissionless and gateway-agnostic — you may use direct self-pay Transaction v1 (`0x81`), the reference endpoints below, or deploy your own independent Gateway ([`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) · [`docs/DEPLOY_YOUR_OWN_RELAY.md`](DEPLOY_YOUR_OWN_RELAY.md) · [`https://audren.xyz/gateways/`](https://audren.xyz/gateways/)). All 4 hosted domains (`audren.xyz`, `www.audren.xyz`, `gateway.audren.xyz`, `devnet-gateway.audren.xyz`) enforce Minimum TLS Version `1.3` with hybrid post-quantum `X25519MLKEM768` preferred over a non-P-256 `P-384` CA chain (`Let's Encrypt YE2` -> `Root YE` -> `ISRG Root X2`).

| Service | Endpoint | Public Signer Address |
|---|---|---|
| **Reference Web App** | `https://audren.xyz` | — (holds no Mainnet fee-payer key) |
| **Reference Gateway (Mainnet, `audren-gateway/v1`)** | `https://gateway.audren.xyz` | `H2JcTKgrP5Hqj7v2hTuz5u6Tt1VB8yrznotT62hhp3vY` |
| **Reference Gateway (Devnet, `audren-gateway/v1`)** | `https://devnet-gateway.audren.xyz` | `G3tGgntjaDAcamZX2Jcgn616PrjArKYdGXv5C13MzMP` |
