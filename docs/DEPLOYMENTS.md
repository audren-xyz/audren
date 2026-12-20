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
| `audren.so` (Verifiable Docker sBPFv3 ELF) | `609,488 B` (`v1.0.0`, commit `93b435bea3ac261350f1a2b02350e04bcc622559`) | Raw SHA-256 `c827337528b463442dc28aa803002213329bac93eb6f6661230deb145dd339ea` · `solana-verify` hash `8d8b7d694c379b711244518c18fc83c7ee146b496d996e4a1200491a2a48a1f4` · OtterSec `is_verified: true` |
| `audren_prover.wasm` | `636,513 B` (`0 B` proving key) | SHA-256 `149ec01bac3de768712db0a4982a0cffffffb6cfabe222e6bc6772d634d39b15` |
| `@audren-xyz/sdk` | `1.20.1` | Published on npm (`latest`) |
| `@audren-xyz/gateway-core` | `1.10.2` | Published on npm (`latest`) |
| `@audren-xyz/gateway-conformance` | `1.4.2` | Published on npm (`latest`) |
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

### Mainnet (`mainnet-beta`, verified commit `93b435bea3ac261350f1a2b02350e04bcc622559`)

| Operation | Signature |
|---|---|
| Verifiable sBPFv3 Program Deploy (`609,488 B`) | `4NN9oHyYxAmobExB7zYfDJCQEVTcK6agM3u2F28X7UFZ5F5QxgBGiRsENXz9v3XsyHrfJYCE214utxXNrWmMEpNV` |
| Otter Verify PDA Upload (`verify.osec.io` `is_verified: true`) | `YP1NrhV68UnvD1z5iTaTKXErE3i43iZVXHkKBQsEhXtmhU2eh8npNbA2QWQXJZEdcvfRcNkc5sxfptWPfnLDBJF` |
| `0x01 InitMaspEpoch` (Epoch 0, `432,000`-slot timelock, `150`-slot checkpoint interval) | `5AzpHCcRDMVRTthngR5bMHDrjQndqcXzBf4PQzKz4vPg72KAKjDHaiBdRefm4abEJdmVLBLDLe7zc48TCtoe9sGA` |
| `0x0B/0x08/0x07` Initial Pages (`LeafPage#0`, `MemoPage#0`, `CtPage#0`) | `3s3iLLrvCYTQ6En7WreAmmUQgppayXqrg3cE9tpZCFJDot7K3B16f2NwdjaJ6MtrksKFazZkfRorcGixYzSabeAJ` |
| `0x02 RegisterAssetVault` (Native SOL / USDC / WSOL) | `4HvxCXBKqAb8vBzmbPC9KjzN6VtEm2uL4bSgkkyaHJKBpmQdh7UZgFA8eXFPJ12pSHmiPPShKBQBp7LPnmx4CboH` · `5qYH3KybfZv9mXHPuydbM2Yf77wv846pVDfEdp34yfyzd2qoSqz4FDwXoiiYjPwKyi2F6xi7XBC2q65VSLztMiAF` · `5tGghkeJpYq7mMj3hPEtWShebuVdaFYfrC9DT78RTvShYGm5CvNk1HGrvGFcZCYm4zQgP89txBKRrVPNvDZnsxYd` |
| `0x03 DepositMasp` (Native SOL + `55 B` SelfBackup + `inv_ref`) | `47C5qfxgJ2iFcdsYfkEL1Zy4MdZm2adbsb6GrhtzGwjupDbqCoQ5iMd39eGUkXEwX9scbMtzhTcDiyFdJxamRX2r` |
| `0x16 PinCheckpoint` (Permissionless `CheckpointRing` pin) | `2m1nrtX3RbQgyHWPLzeBWjLKnj7m12VhLaP54JDLKjGE4ZaQyGjrEWwdypYjzepL9o2KYeZVCDwWM6mzvB2sLeEc` |
| `0x04 SpendMasp` (`SUITE_1IN_UNION` + `1,166 B` X-Wing + `inv_ref`, relayed via `gateway.audren.xyz`, verified via FVK & IVK) | `3fcZps3F6zMdRsASArqEcjmBMqNDYsMZsiYnMHwgjGACbS14pMq1gYS9vKw4y5GzivqA39rQ11xsmo15KShwobiZ` |
| `0x04 SpendMasp` (`SUITE_1IN_UNION` + `55 B` Contact Channel + `inv_ref` + on-chain `validUntilSlot` proof expiry) | `3QzrrEq5sWEk3FCajEZqsxnCRf1wD1UZsE3pufrrWnttZv2abLBzPY1uMnTw1Sv6xDV8JDrjBpDdAv2AGtJzNiW2` |
| `0x13`/`0x14` Resumable Spend (`SUITE_2IN_UNION` 2-in Merge + Full Exit + `validUntilSlot`, 7 TXs relayed via `gateway.audren.xyz`) | `37o4GjtTnvpfKcwC41B7STSzSQrQr2J43e74YWQHeDHVUV2fDDGvsJoFr4CbEEKsmfCRxCgzNm28YhZXaHBQWNiN` |
| `0x0C` / `0x0F` / `0x11` Spending Card (Init, Tap, `576 B` Cold Reclaim + `16 B` Tombstone) | `5XKAFDDeXSkEv3PjiFwfEFXJ6VKxmBdf8drcK6iakEBvK9DVN21gxKxFJgxDCffiYYxahfmGhnwg6bCx4c4xrviR` · `4jMXGzZNcc1D58BJU2vNypuoWuGekvLM3iys8U4UT93yrrSJWpnP4QjUCTtBTNzC8wgogfJJoFodeVqagHUz18ma` · `5Td4bsVPwHLHxxzW82HFkEvmXdK66fAop5pgjR3suQnp7RQHwPb9gWDamv7U7keZdjgUGiEY6AYnsDukA7y9Z9Qo` |
| `0x03` / `0x0D` / `0x0E` Live Mainnet Private Aggregator Swap via Jupiter (`0.10 USDC -> 0.001666145 WSOL` / `1,666,145` WSOL lamports, verified via Cold Seed + Watch-Only FVK) | `2fjxqpty9zR7sFcHzjWfxyJh3uK5R5HY3d76WS4AxTExQqpeWWoR5kjRYbeZKR8pjRcaK9LvZk35CNkVcCTqVWPT` · `4gPjSBSivn2VLyxcsixn2y8arwBqqJZKvs4VGNxr33VkNnb4T37KoTad4zB4poZfTXuAE2DJ4jhPehvCVEoJgwhr` · `qMiK2Pc6LLRLU6XDNkWeGyuCAQb6XhfCtyYVW7SRgR6v74qxneRixM3qCKqi8RESHKDGCRsev5uJHnBNN6xMcS6` |

### Devnet (`devnet`, verified commit `93b435bea3ac261350f1a2b02350e04bcc622559`)

| Operation | Signature |
|---|---|
| Verifiable sBPFv3 Program Deploy (`609,488 B`) | `5Bb6D2bgNcQzPvDK2npA2KbunCnaZzpW1HtakzNWyBEg4JY9SntNVVz6NfdMKzwAf8ULHcgJoYJdS2GAKzThrJzL` |
| `0x01 InitMaspEpoch` (Epoch 0) | `2pgX35UnsxRzySj2Xh6zTTLtaD7uGhvDADADxCQowudSoXHoP6E5Sfc9FUUSNHchWa3b5V9QFFsJKJDnGmBwq6xw` |
| `0x03 DepositMasp` (Native SOL + `55 B` SelfBackup + `inv_ref`) | `3PDzjQuRrjLcSo8thfRGiG7yussYdnH1peYtSUjxJZyci9RdrD1GPh6NVwAxYKXq4qwZMSteu1apeEfRs8EM7SGB` |
| `0x16 PinCheckpoint` (Permissionless `CheckpointRing` pin) | `23L8CiVCH1EhAyUbkDqFk96wUi7Wuiw3iE4ySfNs2vb2LZ6RcV9xHt9H9JLCGpaAPXosRZX6EBhAwrvaNMSDvzJA` |
| `0x04 SpendMasp` (`SUITE_1IN_UNION` + `1,166 B` X-Wing + `inv_ref`, relayed via `devnet-gateway.audren.xyz`) | `3sXxKsDHTT385uqatyTkC5yKfwTdfPJ3MFtW6hNPkREHXHwdZi5L1qsuLXDWaDzvLRLEMT6EnSstyzdpD3gy83hy` |
| `0x04 SpendMasp` (`SUITE_1IN_UNION` + `55 B` Contact Channel + `inv_ref` + on-chain `validUntilSlot` proof expiry) | `4UdKD9fgDS59ebcaSUXiCCxeNnScFRh9SsuRXrzPKMSAtUznCfVjsPmUWpKaMUD6wD8QVWYUssjpVbtF96VSgiHy` |
| `0x13`/`0x14` Resumable Spend (`SUITE_2IN_UNION` 2-in Merge + Full Exit + `validUntilSlot`, 7 TXs relayed via `devnet-gateway.audren.xyz`) | `9EXGtiM9DfXMdXLvyermYMbjJDuz7HcEkpSXnvwaqCATw8gf7L8YKNci5w7S9UEMxFyN68MaeT5Y3bFH3Gb9cgC` |
| `0x0C` / `0x0F` / `0x11` Spending Card (Init, Tap, `576 B` Reclaim + `16 B` Tombstone) | `paow7PV6jR8fu1GDCQChEWfzh2L2roRvqXp8QdfFiBjaS9D5KmmDKiX5R5fvBYCX8b3RrYGnhXKc7WxiutD3TgQ` · `2ywXFbuPCYVA8haRjf7dcz6mHGAkFJcrZNkSkBUCgHNidogBrGr8skWrvLWkDbDjVUYCrpfYZMf3soA1uGf5dRQN` · `4H9ig7PsdbDAq8o7t125uMzbiekCMEQ1vx9arQnVd9oQSCn1BNc4YFFQ6wAYdxczEpWn3bnzHeXHDcaXMktAakCk` |
