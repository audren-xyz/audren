# Canonical Cluster Deployments & Release Register

## 1. Program & Epoch 0 Addresses

The same on mainnet and devnet, unless the row says otherwise. Every address can be derived from the program id and the seeds in [`crates/audren-core`](../crates/audren-core/src/lib.rs).

| Resource | Address |
|---|---|
| **Audren Program ID** | `AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt` |
| **ProgramData PDA** | `2TbSzQQ16hw2GgvD1eCNW5pNxRV3JeEepHBg5yxzfZUN` |
| **On-Chain Metadata (`security`)** | `4paoPtQ9i7sQAaYCwrmEAKrQbasMhWXdB2QzoZSsTeRc` |
| **On-Chain Metadata (`idl`, Codama)** | `EeUffYRhnMo1ewWmeQLGVrRDoon5QuEh6NQc5CnV7Xk4` |
| Epoch 0 `PoolConfig` (`AUDRCFG2`) | `2a5nuyjE1wUezdU9mJRyn5av7HraQBbPzMaoU2uVdiVh` |
| Epoch 0 `MaspPool` (`AUDRMSP2`) | `6n9iXNs3rLcHncobrkkVj1FKbSDpaJKQ6mDHz3FGexYP` |
| Epoch 0 `RootHistory` (`AUDRHST2`) | `5RjteC4Ci2KpxzJgVbkxdP1uy8751SawRPEdzPbPDBeY` |
| Epoch 0 `CheckpointRing` (`AUDRCKP2`) | `BEgKqAvPz3TLjLrzmNN1LqGf4a45rzPrWd3MsZUa6GWb` |
| Epoch 0 `LeafPage #0` (`AUDRLFP2`) | `AxqC49Zn4KkTwUgrSzxFYBEQCAW67X2Aovgi8ig2CsW7` |
| Epoch 0 `NullifierPage #0` (`AUDRNFP2`) | `9t5JKVJDv6gzBS8C6pxVXLjUHuAYENVcVd7WwuP1iMGL` |
| Epoch 0 `CompactMemoPage #0` (`AUDRMEM2`) | `EHX7oh4E9YCtpk1zCWZKLViKZdangTDe49fEAk1TALuj` |
| Epoch 0 `CiphertextPage #0` (`AUDRCTP2`) | `AW6vxergotq2rbpfsyKtdkSikzqMgDuekbEdyPSCrTuv` |
| Epoch 0 native SOL `AssetVault` | `9sPNaZ3WgRmXbB87qgpiM6ei1SZUi9tk2S2LWi8dtVFa` |
| Epoch 0 USDC `AssetVault` (mainnet) | `4nMxxQbmDzJ5PmzmDJvYuc9dXdA8TvobSs31mdqaUK9U` |
| Epoch 0 USDC `AssetVault` (devnet) | `EfnWFb7uHTkMuPZDhNkmDDAV6wpD48eKXShyE1AaEsVQ` |
| Epoch 0 WSOL `AssetVault` | `67tQEALaKS2wJmwNgVeKeBhv85KmwevjxCdzseeNYaHY` |

A pool stores the genesis hash of its cluster (`PoolConfig[256..288]`), and Cards and receiving keys are bound to it. So the same address on two clusters never accepts the same signature.

## 2. Published Packages & Verifiable Build Artifacts

| Artifact | Version / Size | Verification |
|---|---|---|
| `audren.so` (verifiable Docker sBPFv3 ELF) | `641,600 B` (`v2.0.0`) | Raw SHA-256 `281c5e70ec9afab49d3e766d3f8be40ee61b936ac5973dcb102d5ab6f3945434` · `solana-verify` hash `b6eaaacb5f6d16b76acd2be6cde80991a855692a6e7a2ea1dfba39f06a7499ef` · OtterSec `is_verified: true` |
| `audren_prover.wasm` | `654,245 B` (`0 B` proving key) | SHA-256 `e7fc2efa6d02c98bcc2519505ff62aa55754133ba18d3c467cc9d41d44fe6043` |
| `@audren-xyz/sdk` | `2.1.0` | Published on npm (`latest`) |
| `@audren-xyz/gateway-core` | `2.1.0` | Published on npm (`latest`) |
| `@audren-xyz/gateway-conformance` | `2.1.0` | Published on npm (`latest`) |
| Verifiable Docker base image | Pinned digest | `solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd` |
| GitHub release | `v2.0.0` | `https://github.com/audren-xyz/audren/releases/tag/v2.0.0` |

## 3. Public Endpoints

| Service | URL |
|---|---|
| **Web app, wallet, permissions & sandbox** | `https://audren.xyz` |
| **Mainnet reference gateway (`audren-gateway/v1`)** | `https://gateway.audren.xyz` |
| **Devnet reference gateway (`audren-gateway/v1`)** | `https://devnet-gateway.audren.xyz` |
| **OtterSec verified build attestation** | `https://verify.osec.io/status/AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt` |
