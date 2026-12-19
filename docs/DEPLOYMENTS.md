# Canonical Cluster Deployments & Release Register

## 1. Program & Epoch 0 Canonical Addresses (Mainnet & Devnet)

| Resource | Address |
|---|---|
| **Audren Program ID** | `AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt` |
| **ProgramData PDA** | `2TbSzQQ16hw2GgvD1eCNW5pNxRV3JeEepHBg5yxzfZUN` |
| **Epoch 0 `PoolConfig` (`AUDRCFG1`)** | `79gfBwoJBqeCvH1LH1ty86hxtJohzxyMqsBsMdM8kW1z` |
| **Epoch 0 `MaspPool` (`AUDRMSP1`)** | `2uQotuqt6B6Q7ZRRvXWYawCfi3EwSkgWy97oHN3dan1N` |
| **Epoch 0 `RootHistory` (`AUDRHST1`)** | `9SqeumXy7MZwGqRehnb9wTXqAwmNDuY7r98WrymLsqGL` |
| **Epoch 0 `CheckpointRing` (`AUDRCKP1`)** | `9canPMF92peZAcJJkd4qHGrwF7P3hMXXEhuRE2yrB3mh` |
| **Epoch 0 `LeafPage #0` (`AUDRLFP1`)** | `dEccJKDun1fzas2pJ4j5TWHB5BJqmeWpbLWLdHBbjCA` |
| **Epoch 0 `NullifierPage #0` (`AUDRNFP1`)** | `9nkjjXTVoxDZasZESVQ6prV4FJdQqhGyZTEzYHMrgRZa` |
| **Epoch 0 `CompactMemoPage #0` (`AUDRMEM1`)** | `3o9sj1Q6qChZ8mSEfYx5zsfKM552Z7eyf4cgYNibVXNQ` |
| **Epoch 0 `CiphertextPage #0` (`AUDRCTP1`)** | `DhYuf8hBEERf94DurLLuxcRAney5jKjnci6Ynw6P6fCR` |
| **Epoch 0 Native SOL `AssetVault`** | `AAm1CSFEdEiD6GMwQUkf4ds8HRk9PHCnQaA8HDz8Xaxz` |
| **Epoch 0 USDC `AssetVault` (Mainnet)** | `4rvRBc2Sv3wobS1eTSJzDCYFNtGXgobi556E1K8iETL5` |
| **Epoch 0 WSOL `AssetVault` (Mainnet)** | `BaBegCBUsnefkrbeeACKsSKwFCqugkZebGBuuCaU1sZw` |

## 2. Published Packages & Verifiable Build Artifacts

| Artifact | Version / Size | Verification |
|---|---|---|
| `audren.so` (Verifiable Docker sBPFv3 ELF) | `v1.0.0` | Verifiable Docker build + OtterSec attestation stamped post-deploy |
| `audren_prover.wasm` | `636,513 B` (`0 B` proving key) | SHA-256 `149ec01bac3de768712db0a4982a0cffffffb6cfabe222e6bc6772d634d39b15` |
| `@audren-xyz/sdk` | `1.15.0` | Published on npm (`latest`) |
| `@audren-xyz/gateway-core` | `1.7.0` | Published on npm (`latest`) |
| `@audren-xyz/gateway-conformance` | `1.4.0` | Published on npm (`latest`) |
| Verifiable Docker Base Image | Pinned digest | `solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd` |

## 3. Public Endpoints

| Service | URL |
|---|---|
| **Web App, Wallet Vault, Permissions & Sandbox** | `https://audren.xyz` |
| **Mainnet Reference Gateway (`audren-gateway/v1`)** | `https://gateway.audren.xyz` |
| **Devnet Reference Gateway (`audren-gateway/v1`)** | `https://devnet-gateway.audren.xyz` |
| **OtterSec Verified Build Attestation** | `https://verify.osec.io/status/AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt` |
