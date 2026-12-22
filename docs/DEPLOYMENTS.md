# Canonical Cluster Deployments & Release Register

## 1. Program & Epoch 0 Canonical Addresses (Mainnet & Devnet)

| Resource | Address |
|---|---|
| **Audren Program ID** | `AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt` |
| **ProgramData PDA** | `2TbSzQQ16hw2GgvD1eCNW5pNxRV3JeEepHBg5yxzfZUN` |
| **On-Chain Metadata (`security`)** | `4paoPtQ9i7sQAaYCwrmEAKrQbasMhWXdB2QzoZSsTeRc` |
| **On-Chain Metadata (`idl`, Codama)** | `EeUffYRhnMo1ewWmeQLGVrRDoon5QuEh6NQc5CnV7Xk4` |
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
| `audren.so` (Verifiable Docker sBPFv3 ELF) | `609,672 B` (`v1.0.0`, commit `3ca967b741408b030a46b3cfa3ad9b52fcf68d8f`) | Raw SHA-256 `395c541bfcc6556c253b2e90ff8e7535f0597230593d820b617b0e44618b5f99` · `solana-verify` hash `082faba35bd54ac6d5c768d59a8c42c00ed44ec610ab571681810cbf3c936724` · OtterSec `is_verified: true` |
| `audren_prover.wasm` | `636,513 B` (`0 B` proving key) | SHA-256 `149ec01bac3de768712db0a4982a0cffffffb6cfabe222e6bc6772d634d39b15` |
| `@audren-xyz/sdk` | `1.22.0` | Published on npm (`latest`) |
| `@audren-xyz/gateway-core` | `1.12.0` | Published on npm (`latest`) |
| `@audren-xyz/gateway-conformance` | `1.5.0` | Published on npm (`latest`) |
| Verifiable Docker Base Image | Pinned digest | `solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd` |
| GitHub Release | `v1.0.0` | `https://github.com/audren-xyz/audren/releases/tag/v1.0.0` |

## 3. Public Endpoints

| Service | URL |
|---|---|
| **Web App, Wallet Vault, Permissions & Sandbox** | `https://audren.xyz` |
| **Mainnet Reference Gateway (`audren-gateway/v1`)** | `https://gateway.audren.xyz` |
| **Devnet Reference Gateway (`audren-gateway/v1`)** | `https://devnet-gateway.audren.xyz` |
| **OtterSec Verified Build Attestation** | `https://verify.osec.io/status/AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt` |

## 4. Verified Live Cluster Transaction Receipts

### Mainnet (`mainnet-beta`, verified commit `3ca967b741408b030a46b3cfa3ad9b52fcf68d8f`)

| Operation | Signature |
|---|---|
| Verifiable sBPFv3 Program Deploy (`609,672 B`) | `3hx1HX8pfZpgNX4xqjmddn4f76JEZLB6wkeECZuJcfqCaPnc4gr8aiGjBHeB7bxakDE7oxRxn3Kp6jnEcgYFPYpT` |
| Otter Verify PDA Upload (`verify.osec.io` `is_verified: true`) | `3ytYQV7bU8tdXVyRU51rNX45cTAebUnP79DG2h7m5d48xE7VRH4g4JHTFTeTLaTWem3pR4wDCGYGGhGps3ZsvuSg` |
| `0x01 InitMaspEpoch` (Epoch 0, `432,000`-slot timelock, `150`-slot checkpoint interval) | `5AzpHCcRDMVRTthngR5bMHDrjQndqcXzBf4PQzKz4vPg72KAKjDHaiBdRefm4abEJdmVLBLDLe7zc48TCtoe9sGA` |
| `0x0B/0x08/0x07` Initial Pages (`LeafPage#0`, `MemoPage#0`, `CtPage#0`) | `3s3iLLrvCYTQ6En7WreAmmUQgppayXqrg3cE9tpZCFJDot7K3B16f2NwdjaJ6MtrksKFazZkfRorcGixYzSabeAJ` |
| `0x02 RegisterAssetVault` (Native SOL / USDC / WSOL) | `4HvxCXBKqAb8vBzmbPC9KjzN6VtEm2uL4bSgkkyaHJKBpmQdh7UZgFA8eXFPJ12pSHmiPPShKBQBp7LPnmx4CboH` · `5qYH3KybfZv9mXHPuydbM2Yf77wv846pVDfEdp34yfyzd2qoSqz4FDwXoiiYjPwKyi2F6xi7XBC2q65VSLztMiAF` · `5tGghkeJpYq7mMj3hPEtWShebuVdaFYfrC9DT78RTvShYGm5CvNk1HGrvGFcZCYm4zQgP89txBKRrVPNvDZnsxYd` |
| `0x03 DepositMasp` (Native SOL + `55 B` SelfBackup + `inv_ref`) | `1xks9KDkHuZpDxEDmGDyeBUaPwGJiK5npKyQXjUyQcA69c2buUXodptHkASKq5KVL8zH9fd7HWaenedmmQmqr3L` |
| `0x16 PinCheckpoint` (Permissionless `CheckpointRing` pin) | `2m1nrtX3RbQgyHWPLzeBWjLKnj7m12VhLaP54JDLKjGE4ZaQyGjrEWwdypYjzepL9o2KYeZVCDwWM6mzvB2sLeEc` |
| `0x04 SpendMasp` (`SUITE_1IN_UNION` + `1,166 B` X-Wing + `inv_ref`, relayed via `gateway.audren.xyz`, verified via FVK & IVK) | `WDLQBGEkd5cmTgbKf5efRG6e89hnYsziaNdWiFqFBiQwt9Lms2vR2gNFJqenyPFgpDmVucKQQS9QYUMtwkRHCMS` |
| `0x04 SpendMasp` (`SUITE_1IN_UNION` + `55 B` Contact Channel + `inv_ref` + on-chain `validUntilSlot` proof expiry) | `4ML8M4fwGhLhea7SbkzJic2AdiBcYeq7jorDAVGEvXH89RD41Wtt6bSCtrD1B8eLaaccQdJNuddVLUvYq94rVeoX` |
| `0x13`/`0x14` Resumable Spend (`SUITE_2IN_UNION` 2-in Merge + Full Exit + `validUntilSlot`, 7 TXs relayed via `gateway.audren.xyz`) | `615nSN4yHWwjdKMYGkygKv2fANpNbBbywY42PYbfDyJqxYLAAHCPf6uGVJfzPm61CzRtrKVJ2W1WRexfU1eTBXTW` |
| `0x0C` / `0x0F` / `0x11` Spending Card (Init, Tap, `576 B` Cold Reclaim + `16 B` Tombstone) | `5RhcJMwAgTXVLAEZYHEVA3cxJUhepiXUm3zhNm2c3w5WYwyZ6tRkJmgKpKMaMNPVgxQhav1qYKRVEo4mkfUNWGn8` · `25DZnNcTEYcJQVGhRzQzfwNuHKktgcknR6ygc95Fr8Z8VrwtQf9tVCjbrA9a5UuwywaL17j9jUMEaaEDtYXDUt4o` · `2KRdAcXnav4d9a3mC9K8xvYf387kP9t6E5ubn2AMDn4o3i5p8VY8hBsWoziofzV7Wk9C6Xkv5hVDV7xhctVB6PHf` |
| `0x03` / `0x0D` / `0x0E` Live Mainnet Private Aggregator Swap via Jupiter (`0.10 USDC -> 0.001750617 WSOL` / `1,750,617` WSOL lamports, verified via Cold Seed; Watch-Only FVK reports the output as an unauthenticated hint) | `5aAHt3skcAkWEMMm2XNtq7YA8bvZksHPAjihEeAfAXzK361UqSWfVUkaWPQftEpSUbxbaKsEHArBkhz1HK3P8qA8` · `pABWXzZfJ5JGzaHVjYYLBfpAx4jP1NiLFomMVABkggEoo1YRLLUjWz5bsFWMpv3Gj1xMSpSmptTPZebJBXqMWEd` · `4PSR2p2JN2jh7suiLspXXfeZA6tZbgYfLmDtXCaQDuyroUoMzmrmURmEJ8aqHrPzuzt5CydaiMW1x74HR5Af3DPG` |
| `0x0E SettleDefiEscrow` timeout refund (expired ticket closed, refund note appended) | `5H5TAAK3Ar4n3MwZDha9mtqksE1UP59Q5otuedKwwMSAQsuTEE1kAGXhHhPjLg6HnTqNTTGf9x4WxGK1t9rCniR3` |

### Devnet (`devnet`, verified commit `3ca967b741408b030a46b3cfa3ad9b52fcf68d8f`)

| Operation | Signature |
|---|---|
| Verifiable sBPFv3 Program Deploy (`609,672 B`) | `5bAdorzCzr6Wc9w56FZb87uGeGWGBbpKxKvyMeSQWsFVfh1hUizgFJvzRPv3sCuDU4KrLsBfFKqngU3jZ8X8VNk8` |
| `0x01 InitMaspEpoch` (Epoch 0) | `2pgX35UnsxRzySj2Xh6zTTLtaD7uGhvDADADxCQowudSoXHoP6E5Sfc9FUUSNHchWa3b5V9QFFsJKJDnGmBwq6xw` |
| `0x03 DepositMasp` (Native SOL + `55 B` SelfBackup + `inv_ref`) | `V78VdRg4yQngZNd9mrrYJxw9de84btsJ6gVCyo8TaQvVzHsorx4L3SarMKY1LkUpfbJ1QkNWXcd6xbWoyab4uea` |
| `0x16 PinCheckpoint` (Permissionless `CheckpointRing` pin) | `9QP9Xpt7L8occegtQhDBY582QXS69T4FWHg6NsSFfmJR4a2n8mFkPsHrQ5hEcRtsCim5TRx9Q297ZCAvKSre5qf` |
| `0x04 SpendMasp` (`SUITE_1IN_UNION` + `1,166 B` X-Wing + `inv_ref`, relayed via `devnet-gateway.audren.xyz`) | `2M3fLPFXXPgKobk7N3KJnNPUMuFFQ4wEWMXH3QvS1Jyn4A8GPeGuBRmNED95sHMVQLsFSpJhPBSyfbeXcGzkdz96` |
| `0x04 SpendMasp` (`SUITE_1IN_UNION` + `55 B` Contact Channel + `inv_ref` + on-chain `validUntilSlot` proof expiry) | `2nPL2ER3fJX1RW6vZ6YiZWu16nhkXZCfHv8UU2YrXtVRMGqKqoSPkx8LGPMVLUwyoBxgAdac7z5PrnaMkZ62RbNJ` |
| `0x13`/`0x14` Resumable Spend (`SUITE_2IN_UNION` 2-in Merge + Full Exit + `validUntilSlot`, 7 TXs relayed via `devnet-gateway.audren.xyz`) | `3PvbMMpBT6ECBiXS8ZnhmJu3UJr9gaGmQ4BJSy86u7AeMq3DLHUt1uAhXixHqr8tnmibMNQzfL7MEUSgGg2h4MQo` |
| `0x0C` / `0x0F` / `0x11` Spending Card (Init, Tap, `576 B` Reclaim + `16 B` Tombstone) | `5zex9QztTgXmRPmsmoaHduvn7CGEUhX4Ai4CGpCJKQRfyzi95UEVoseNjx5BeNBUDETonqnwNBjEftrnBM3FEZiF` · `3MmbDhyWRwsZeh3MsLCbFBCkJ3FjfpU4oGgeE2TEtyMWk73QRFtDGm8ayJCPrNPQ7fcXSEjTtbhNmnVvs8JpafAo` · `3HFcXQrjhKVzBHfK9U8iGBw1Yg1gAubbdX8qpMxBbbBBhXgZB5S2MBD8NbNMSBosfE1Kh6oA4m9twLbkHxhpb2St` |
