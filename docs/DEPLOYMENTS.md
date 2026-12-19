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
| `audren.so` (Verifiable Docker sBPFv3 ELF) | `606,904 B` (`v1.0.0`, commit `5de7953d306f086fdd145de3bcc8e27be5a7e331`) | Raw SHA-256 `ad9b50552c5a4be4235d51eaa55c1c49a41f62b14c21e3e89d0dd40826ee353a` · `solana-verify` hash `bd1b7e5ed70e6e9f07c9ae402d096c6937811e314a7962fa9f73d72f74b0e118` · OtterSec `is_verified: true` |
| `audren_prover.wasm` | `636,513 B` (`0 B` proving key) | SHA-256 `149ec01bac3de768712db0a4982a0cffffffb6cfabe222e6bc6772d634d39b15` |
| `@audren-xyz/sdk` | `1.16.0` | Published on npm (`latest`) |
| `@audren-xyz/gateway-core` | `1.8.0` | Published on npm (`latest`) |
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

### Mainnet (`mainnet-beta`, verified commit `5de7953d306f086fdd145de3bcc8e27be5a7e331`)

| Operation | Signature |
|---|---|
| Verifiable sBPFv3 Program Deploy (`606,904 B`) | `53XoPGXZdqjsRi85uEsBypGxbqj71rv7NoVGkMPDxx6fW7oN6YuM1vzocEvZ23Gh91pw1PqXxn1hZHUU6USYmDjg` |
| Otter Verify PDA Upload (`verify.osec.io` `is_verified: true`) | `5CLDPQtXxn4jV83dc17qriuG3e5GoV9KHszUmk3D3PMbi3JfVitqtrEtYiJmee3yBUAF1hEHNozahQU1oW4t1aPL` |
| `0x01 InitMaspEpoch` (Epoch 0, `432,000`-slot timelock, `150`-slot checkpoint interval) | `5AzpHCcRDMVRTthngR5bMHDrjQndqcXzBf4PQzKz4vPg72KAKjDHaiBdRefm4abEJdmVLBLDLe7zc48TCtoe9sGA` |
| `0x0B/0x08/0x07` Initial Pages (`LeafPage#0`, `MemoPage#0`, `CtPage#0`) | `3s3iLLrvCYTQ6En7WreAmmUQgppayXqrg3cE9tpZCFJDot7K3B16f2NwdjaJ6MtrksKFazZkfRorcGixYzSabeAJ` |
| `0x02 RegisterAssetVault` (Native SOL / USDC / WSOL) | `4HvxCXBKqAb8vBzmbPC9KjzN6VtEm2uL4bSgkkyaHJKBpmQdh7UZgFA8eXFPJ12pSHmiPPShKBQBp7LPnmx4CboH` · `5qYH3KybfZv9mXHPuydbM2Yf77wv846pVDfEdp34yfyzd2qoSqz4FDwXoiiYjPwKyi2F6xi7XBC2q65VSLztMiAF` · `5tGghkeJpYq7mMj3hPEtWShebuVdaFYfrC9DT78RTvShYGm5CvNk1HGrvGFcZCYm4zQgP89txBKRrVPNvDZnsxYd` |
| `0x03 DepositMasp` (Native SOL + `55 B` SelfBackup + `inv_ref`) | `sh6aszCbQiNB2pSgp9aXENXVY1C23mBDFEHkTcePexG4rrPovGXNFyyNbPq7ARW3yBAQQGspCdzBLyZ1eXCoY8o` |
| `0x16 PinCheckpoint` (Permissionless `CheckpointRing` pin) | `4gDAoKRY5oQrN38B5rEeuKTAPjRAK8thfVnR2PXvHezGhwiVuXvcY5S1ztwKSX8AxmAm7LpHYxueviuR3HRNwhWU` |
| `0x04 SpendMasp` (`SUITE_1IN_UNION` + `1,166 B` X-Wing + `inv_ref`, relayed via `gateway.audren.xyz`, verified via FVK & IVK) | `3JUCNjDnq3EYcScbp5wUM6qVfWVYxbQGzAhbSaDRfBCceiD6UTw5jVTsU79KGQEicVrwafBphtxCGJw4rJkcMtkk` |
| `0x04 SpendMasp` (`SUITE_1IN_UNION` + `55 B` Contact Channel + `inv_ref`) | `3fLysPsKWcwQbFLE155n7jaDYPr7SqjEEZAaR3AT1jfnRdwmC7x8KMx1bibsNb8wuR3AsszMtczfbzTsw57g7v2x` |
| `0x13`/`0x14` Resumable Spend (`SUITE_2IN_UNION` 2-in Merge + Full Exit, 7 TXs relayed via `gateway.audren.xyz`) | `5MFTm6GnPAw3UPAgGsXs9S46pYLPr9wsi8sXY7ApM1aUkPdFHZWkfBdqyQPbQpoPJC5LJ6FtvACX8BiRTNAG7o4i` |
| `0x0C` / `0x0F` / `0x11` Spending Card (Init, Tap, `576 B` Cold Reclaim + `16 B` Tombstone) | `5hEgymbRWMMtKSv92BNhNt8Jd1UyYyo1ZWRMezzadvQRTWYrsevTrTAetRSZnFRjMiAazNUaYB5725yLZGJkTkDc` · `3qA3kqoWazQb6c7u2rJUYiaWACFTbJpmUyDCfFJFs66skCBGr3f7Pp25Wkzc5wfVaUo3CXXAWRXbnADSRNMfNGVn` · `c4ChBGCArhd7ysH1jzbpQK6m7RR415X75LuB3TFTWeXjCwDTdJZboWmDaTbF5cW6iNKvyJXSXz9CWeZLhCC2tH2` |
| `0x03` / `0x0D` / `0x0E` Live Mainnet Private Aggregator Swap via Jupiter (`0.10 USDC -> 0.001666145 WSOL` / `1,666,145` WSOL lamports, verified via Cold Seed + Watch-Only FVK) | `2fjxqpty9zR7sFcHzjWfxyJh3uK5R5HY3d76WS4AxTExQqpeWWoR5kjRYbeZKR8pjRcaK9LvZk35CNkVcCTqVWPT` · `4gPjSBSivn2VLyxcsixn2y8arwBqqJZKvs4VGNxr33VkNnb4T37KoTad4zB4poZfTXuAE2DJ4jhPehvCVEoJgwhr` · `qMiK2Pc6LLRLU6XDNkWeGyuCAQb6XhfCtyYVW7SRgR6v74qxneRixM3qCKqi8RESHKDGCRsev5uJHnBNN6xMcS6` |

### Devnet (`devnet`, verified commit `5de7953d306f086fdd145de3bcc8e27be5a7e331`)

| Operation | Signature |
|---|---|
| Verifiable sBPFv3 Program Deploy (`606,904 B`) | `4pLCZyLqfmHKf5o1crJafNqqohiCi4tbQY1fJxYvcAqQtiPBfrn12HVXGYu4WNK2RJiPDK6RN6cBCXRjwKq6M7hm` |
| `0x01 InitMaspEpoch` (Epoch 0) | `2pgX35UnsxRzySj2Xh6zTTLtaD7uGhvDADADxCQowudSoXHoP6E5Sfc9FUUSNHchWa3b5V9QFFsJKJDnGmBwq6xw` |
| `0x03 DepositMasp` (Native SOL + `55 B` SelfBackup + `inv_ref`) | `3b7x59hFjw453omTX1xfADn4PKRohuA2KJyRVH7abBQLcr5rjak2kYKGG8hk168QTCsvHjrZqtWeiAySddgrQUKg` |
| `0x16 PinCheckpoint` (Permissionless `CheckpointRing` pin) | `23L8CiVCH1EhAyUbkDqFk96wUi7Wuiw3iE4ySfNs2vb2LZ6RcV9xHt9H9JLCGpaAPXosRZX6EBhAwrvaNMSDvzJA` |
| `0x04 SpendMasp` (`SUITE_1IN_UNION` + `1,166 B` X-Wing + `inv_ref`, relayed via `devnet-gateway.audren.xyz`) | `2dbg6F2yHw1h4zYi9S7Cqa3hL9oCL5YFPDqdmwDUvNJfMH3RfYVBT4CshNydJtdKahB4SCdM5ruDLRiDYpjX2k7K` |
| `0x04 SpendMasp` (`SUITE_1IN_UNION` + `55 B` Contact Channel + `inv_ref`) | `Xw353jvVbMZnZnrUPiQKgPQZxwj1SGFuXTK5ZBBDzrrk7HN3qF5ogcSvuLgGUNEsKvSiU7C9FruFoUxdXiF9bED` |
| `0x13`/`0x14` Resumable Spend (`SUITE_2IN_UNION` 2-in Merge + Full Exit, 7 TXs relayed via `devnet-gateway.audren.xyz`) | `5FLxZri7XhAWABd8s1f4J1JSyBg4u31KiESX1RckiXxgLVF3rTAjzUjyzYHLXwC5FW8S8RXSMFLv87J2mmeiyp9n` |
| `0x0C` / `0x0F` / `0x11` Spending Card (Init, Tap, `576 B` Reclaim + `16 B` Tombstone) | `5u1Pp68usWuoi3Cv2c8ZMZhGaDXc3ZW9wDxGmy8Cf9SPbzKeqM8PMdQU9oYGepzmxMbaWjXtDKEvPCQD7CUnBxBF` · `5xgrVBQyoBvJAKuQGz6pxW7jWJfHEnNqbcPJ2o76QRVcdfkJx3bZLrEYAwpSn4CaywCbmXGaiQ3QxT77X244FwNr` · `4eBVvRpx5s46LHmbofHi2BVMfcww89DVcwpGaB3se567Ahm5BNuDJ8fDByGVqRJrdEeS6M2VcTq1YP3A7woorMVL` |
