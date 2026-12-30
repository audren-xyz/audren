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
| `audren.so` (Verifiable Docker sBPFv3 ELF) | `639,072 B` (`v1.3.0`, commit `0e9e11227b17f244108e702c96ed139c1993830e`) | Raw SHA-256 `524ee7629e0196c58b0a523049038c6731b58e97ce4d71afd59144409cc6f9b5` · `solana-verify` hash `bb0782a93c1c8eca2c7c1cdb8f3490587a73e91f8a18e351751f84bfa29ffd8e` · OtterSec `is_verified: true` |
| `audren_prover.wasm` | `652,586 B` (`0 B` proving key) | SHA-256 `5d7666e20a3f3e61334d135e5287f12a271f3d9c989d64b0d572e0261fccaa3f` |
| `@audren-xyz/sdk` | `1.25.0` | Published on npm (`latest`) |
| `@audren-xyz/gateway-core` | `1.16.0` | Published on npm (`latest`) |
| `@audren-xyz/gateway-conformance` | `1.6.1` | Published on npm (`latest`) |
| Verifiable Docker Base Image | Pinned digest | `solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd` |
| GitHub Release | `v1.3.0` | `https://github.com/audren-xyz/audren/releases/tag/v1.3.0` |

## 3. Public Endpoints

| Service | URL |
|---|---|
| **Web App, Wallet Vault, Permissions & Sandbox** | `https://audren.xyz` |
| **Mainnet Reference Gateway (`audren-gateway/v1`)** | `https://gateway.audren.xyz` |
| **Devnet Reference Gateway (`audren-gateway/v1`)** | `https://devnet-gateway.audren.xyz` |
| **OtterSec Verified Build Attestation** | `https://verify.osec.io/status/AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt` |

## 4. Verified Live Cluster Transaction Receipts

### Mainnet (`mainnet-beta`, verified commit `0e9e11227b17f244108e702c96ed139c1993830e`)

| Operation | Signature |
|---|---|
| Verifiable sBPFv3 Program Upgrade (`v1.3.0`, `639,072 B`) | `2ixdR1vNUYS7rKM8xChPmdbKreysvfRvp8E1A7hu29cCfjJJ5YhPwQ3mvHkQW52JXkWr1V4Gu9okAxhwGHzfvH9n` |
| Otter Verify PDA Upload (`verify.osec.io` `is_verified: true` @ `0e9e11227b17`) | `3wBnWnnAtjHwnbbV1NX31BicSNGBjFWvV7zPXW8mBHYbQQeNAdumU9BCJAdYhN1Dw5ZgPpjyShpdPZfXTMn6H9E7` |
| Live `v1.3.0` Full Mainnet E2E (`0x03`, `0x16`, `0x04` X-Wing + Channel, `0x13/0x14` 2-in Merge, `0x0C/0x0F/0x11` Card via `gateway.audren.xyz`) | `4WMNXi55xU34U4K2YccxQWxmFoVxr9hyWt29kJE8sSk6UcnxSY1PtNqX44nZuyV3ijFfvLr2KqLC8FzukTAHsNv` · `56g3ARaytQWcfAhajRVvvVFc5aZmpUuUBabyTDFyV6DJZRCfzKJwVULr81UWDpqvBncsaENvxZogpJJWADWGXN8w` · `U7HvuAeZJg4Bo4qJXhvT46yNTdxsSYwj23CjyXa3jFWJrSkXttANqb1yUdskRKmh4ZBzoCxyrFQGVBAA7LUYUyi` · `3Qs4XUzRpehAxcXQs63mf5uuYSJgq4M3YXu2r1gnQCGJihieSFWcejKWmtMcuNJVVKGLHGC2gZk55JTzbt2hGviQ` · `3xoXV5oq63qkeWnfZrrSGnTGNMt4PzVDgRg3dqABTG93YB7S5747AcWCcgczZXkmJ796bQ5t6CVhAEj7ZCV9wpAp` · `2tsGNQ12fU9AUbNhVdoxcjw3ASXd9MaSmi5hciNRABiaFMjDNVtd62dEmai29yEuRYkYf69EW28gsZcAjsMXsGdM` · `4uqhMXyrPxteVbfCM5tEpDe6ju5U1G33YYYuvfGXBr16YxaG7jiRfYrG6aXKVHWH17cVaeFx8MpurTyMxmWGHMAQ` · `3E3nX1tD4BUwSDMkFw7NN9rFGG2owV2j7JBzJLp7nEWCse95mNW87iiVJcCuqmQ8k3eXmw4emRahHAh6twnJGxbL` |
| Live `v1.3.0` Private Aggregator Swap via Jupiter (`0x03` / `0x0D` / `0x0E`, `0.10 USDC -> 0.001682479 WSOL`, verified via Cold Seed) | `2jkarvdmcnLajDFqqSDTPYgt6TVHtimdmtwPUdqiZzn8b7acwxYsD9ruS98M6BwNYHQDvRkGoRaQ1e7bVF5VCXdu` · `4i1qZns4wdbiVvGMwYpKdQhBN4RbGGifvo3ih5APKoXtNdeTNLJ6z8iFJKksUnUM8KdAt9gadTNntjfJz7EhDzsu` · `5yqx1DVgnejCVP3k119XyNJGi7tnKBt5jEwkjAEm7ZpDSJS24Qgjvcygnm8onafDwr5ucGgbzrCSErBKn347NVVr` |
| Live `v1.3.0` Card closing: closing tap with a stray lamport, `0x11` mode 2 sweep of a closed Card, cold reclaim of a WSOL Card with unsynced SOL | `EVcDFWx7a5y2mLzvqdnA38964y9X5B7CWem3NsSXe2EFNUVHh9Fej3mCjsZdNGWdrYVDvmk8Zs7eoTuEv9nHFJm` · `4YqY4SQg2A1KqGAzqhxSVs4wc2FeQvpu8dSeXztb8yoArPGpaXbkHTsd3W5JWGnzjyd1BYCLEF6TWKfWSYv1iMsW` · `3BC5eyMCp6oo9PoFC6RAc5QjnjSmZzFc4VDgTHMFnbUWQR5sc5zpyM1CukbUHUCKJMzwtaMyb7fEzjwHnQuTcPmb` |
| Verifiable sBPFv3 Program Upgrade (`v1.2.0`, `630,136 B`) | `3HCd7eEqZRW5DGdVk9J7ANhmngEYnjo93zuDBFAe9rroz56uCkwHjqke91zs6UfcefaWoRn6WXVGRiRTawcTKjuC` |
| Otter Verify PDA Upload (`verify.osec.io` `is_verified: true` @ `86772d896f84`) | `2to3g1VqBUvXdxGE2wHaPqsLwMmGRfUkd4FBPQoRBzsxWpBi3n8SQRhdmVrU9biFBGyZbz8a68xjTZsVjADxEXoq` |
| Live `v1.2.0` `0x03 DepositMasp` (`DEP_FLAG_HAS_DEFI_DST = 0x04`, `0.002 SOL`) + cold-seed recovery + `0x04 SpendMasp` | `57i9G8JE2aFaiF7KezUMnVPCUfirimvm3j9P8JP64fsLUodKQVfGevB8jmF7b3pyn76kCY9eGXYGLe4Sjuk9YG4D` · `2SW3YRGPVwNzLLJCnJXg2HyQaSjsr4oZp8FWgv5Xu42JMSLCL6eeRtrKnRhm3DR2WT2gC2AV4rtBrTMT3jkUktYC` |
| Live `v1.2.0` `0x12 CardSwap` (`CARD_FLAG_RE_SHIELD = 0x04`, `0.002 WSOL -> 0.121614 USDC` via Bedrock -> 1-TX MASP) + cold-seed recovery + `0x04 SpendMasp` + `0x11 CardReclaim` | `4nwWLGJeEorWuDFURqaEYfkfqDjgiKR5aTRZV6KPAGqS8Qci2FKQ9tvCH1dvpKnfMZREDjWdtQLMDVzoiDq35Tzp` · `33x129H6BJAdGRVFn9wxcHo96hb1o7U49LuEUCmiV3DmWvJTZ86L5Bq5echJaN8bambeuXZAd8drntPerzUwhjNb` · `2fCnbohTXJmxzdF9y4NFMNGcnJg2uqPqdGHb9r3P3Cu39RuXScE18vFRwj8MMZaXsm5idJeuhbLu63UDZqd1Kstb` · `jPUYFggYvh1r5G13aviDUXrbXGUyBBYUx2y91efVe4Nbxz1F7zVheBBS74VkuDfgHqWJWetmTKBPNAmTD4Mtga2` |
| Live `v1.2.0` Full Mainnet E2E (`0x03`, `0x16`, `0x04` X-Wing + Channel, `0x13/0x14` 2-in Merge, `0x0C/0x0F/0x11` Card) | `2oJUoFB65dCZ6PTSawqL2teS3DPnXxzQSUG7pP2K7Nk4StzrRnrdLse3PWsYvXwkMRCijTC6NLCh8HP68ozKDJ5Q` · `3e6eogV1asYsPfbAA45FWvGWyjURjfnwmWm26KdEyZ5RJMFg6rzmFp8CLKs3qq2JBVKELAEbpC6xHd7Bajwctftu` · `61XMp33kYb32V2hYJf39814ZkUgLgDSE3cQVPuSQhYEtVfZa5uhaG8iL6dcu9An9ukccXhPux99etLinY66fodoU` |
| Verifiable sBPFv3 Program Upgrade (`v1.1.0`, `621,208 B`) | `5EfHiHUbGzsgRJcxHN85ZWh2h6f5GqT36h9E1GQhKY4ob32EUZeXB32EkubESbfxkwTV5qTVG56T7rW4fjDRpWhC` |
| Otter Verify PDA Upload (`verify.osec.io` `is_verified: true` @ `899a0ec56438`) | `3ZryQBSBijmkDJFD93TGBUxWeUgoJrGPf2rbM98QL72sPKq19jpiRbw27P6AkzXH9wF9pMuR2EafcYK6dhL3nL6n` |
| `0x08` / `0x07` Epoch-0 Rolling-History Catch-Up (`authMemoCount=66` -> `5b956830…`, `authCtCount=11` -> `7a11ebbb…`) | `4MbdPAKGsa49XzDadnbNmNPwrmXomJGaGeATo5BUkN5VrVEmqT3LaujFQQYuuKK7NToFcYjq4UFU6PLsW4GYogu7` · `3spt1Tq8TzF2fuKhWh2dGKpg6w4f4vv7Bfj2b8ixsmqbLJLcvMz4CNw4FD6EF2HW5asLv948SrsBsUM3myj33Su6` · `s7LSHHxCWUmyg94ekRiyZqTZxgCYidtdgNn8xu3iCUNXRuhY2PnhE9d4sCUmThVj5HsW9tLYXZBY4Nb2Be2gYVF` |
| Initial Verifiable sBPFv3 Program Deploy (`v1.0.0`, `609,672 B`) | `3hx1HX8pfZpgNX4xqjmddn4f76JEZLB6wkeECZuJcfqCaPnc4gr8aiGjBHeB7bxakDE7oxRxn3Kp6jnEcgYFPYpT` |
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

### Devnet (`devnet`, verified commit `0e9e11227b17f244108e702c96ed139c1993830e`)

| Operation | Signature |
|---|---|
| Verifiable sBPFv3 Program Upgrade (`v1.3.0`, `639,072 B`) | `3FGiw8mZBgzsZmmRHiqYP31WHnvQxXYUPzHSDrDo6d9DChVKNxoGLaZ7XaoSdCUZe9WStTKt5HzBTQkZDrnLErsv` |
| Live `v1.3.0` Devnet E2E (`0x03`, `0x16`, `0x04` X-Wing + Channel, `0x13/0x14` 2-in Merge, `0x0C/0x0F/0x11` Card via `devnet-gateway.audren.xyz`) | `228D2mkDqAv6512AsvdKwyK6Agfvmm6avBCrxqYh6yM69p7vikYjTcbMm7AhdM3umm6eSrkYP5XT1sw7VDUQbiWP` · `5seDn5Nk2B3asqiDuadSNqphswbRaveYe5fviz8dwMkQ5bN64U9KiTMM7wVKXFuDsqjkw6xAd65RsMLuSDCdLerf` · `2uNwaiSZH1pxQ5i2UPVSgTqWCwo5ahzm3yDA3EghrqmfLr89gRncQBeETvmFGZczg1CCvQqe9vttKhNW3QwWHKas` · `UAEb7gjaqDcSPVF3Wjey8K87dCGk5oYAdcDiaPmDVodbSCkFb45p3YoQkBkWDiMopcQKAhb9bR5C64L8LxkMEfo` · `4nSz4zZR4JHYx7dGU2qSYt2EKCzkxMSs8EKWJUUgjDmmVvWokeuokjafxRGmqorLGAFPwjokcgzbPgaxs22voJZ2` · `4nj7T7Y7rLzKtkZsDi7yXPnpR2J5Q5ec9D51NrBw1wbHEcyAWd1ZRjUaokw17H43SJZ9fH1iUtt61bdebcErr8RB` · `3MxDhFFv9x4DmPEwBmjTzXZw4io2RqATs8A2sDZQMZ4pF9WR5gntXZHJeoUvUQTHmALzokWYSHau4oYntCMWLBYH` · `67Ts9GxKdbmw794aQvKZJLyqwoWS7L7xjj4Yf8DQq9nQBhwVX2yRXvLbeurXEDhEpWpTamF4a1xZcijBkoLhjxnj` |
| Live `v1.3.0` `deposit_attester` on every inflow: `0x03` deposit, `0x0D` open, `0x0E` settlement with leftover input (both vaults' attesters sign) | `2dHEGJsDuEwyTncYsvmRxNbYQZHwZH2sYPYKaqkYAB5m1Mzyq6cFcS4Nve56goHHkcSSq7Fcf2MSyYzWpp5bV56H` · `5mL2bDDpjU95ouGpFVytf7kLmoZZ4KeVV1gmSEHdcakQAGTxGucTYhSvRFBov1mJxH7cXbJiEVeAmTMQnsextUtX` · `4pPnvF3uqeQ1Dhbgh1tpU21oeVatNpDKHggw84mhvC83HGR55yKMtudgVR59ewHuz5PzjYCBMUsqmkguXhmo8rp5` |
| Verifiable sBPFv3 Program Upgrade (`v1.2.0`, `630,136 B`) | `2bsaGxCyU8hJxzHiRszWxKtcYommx5KEjH34rZPQbTN6CRStw1JdRwt5C4P878oCQjx2udvoF8Z48bD3QxRwcaZ7` |
| Verifiable sBPFv3 Program Upgrade (`v1.1.0`, `621,208 B`) | `44ygWpSEGUV3GKJmJXwmtqLGJ5uJBcH1zpUW8bMna9ryK6b9gkZnmsKUXzn8ux3iNC6vcouaTKz82tTRdoqoKMzc` |
| `0x08` / `0x07` Epoch-0 Rolling-History Catch-Up (`authMemoCount=69` -> `831a500c…`, `authCtCount=11` -> `c932b600…`) | `2zPQP9FEowF49ArPhABN4gA7gyoWYTXQeyGDS7BJymjU8efyUNKtD9NaTWKwFunvY2kvhBCU6YukTZYa3gbbjAr1` · `3YhxBh2ZMgnJzxmWKSDBfBsJHtjRBzCZFgdtR79DDt5cTNzSFYUu7NaRdcwg5w6DrF4KtNCQxP9czveq1KX3oKE` · `9q3N5zTJ9Q5jMwag14rLCK3w1Je4AzPQuoeyGKg55xFZFpEHYZdhqc9FcpTNFWEHwTumrvq5rAFLHQM7aFsyZxj` |
| Live `v1.1.0` Devnet E2E (`0x03`, `0x16`, `0x04` X-Wing + Channel, `0x13/0x14` 2-in Merge, `0x0C/0x0F/0x11` Card via `devnet-gateway.audren.xyz`) | `GuERmWH8V3HXAYyMuqKwB2AGnwwPqo4p8Y8NNQbzX3Mt2rEfrrDsEgUBeebZgUvi14rYWRkVs8duFFwR1ivHpqM` · `2RVVMjXLRqnhLjiZYxENps9eEv9kt7fSj7ScmWgZwQgfjaxJCwvu8kKvn8K47bYbbS4tgMAbT6mjW2LZqPX5nuF4` · `4aWb3hyB5NqiZf5tAjQYrugAK49wVs2s6GAmFez4p8UE385PGveeKftgFReLEahv89vx7CVfQeaPGGctZraeemgE` |
| Initial Verifiable sBPFv3 Program Deploy (`v1.0.0`, `609,672 B`) | `5bAdorzCzr6Wc9w56FZb87uGeGWGBbpKxKvyMeSQWsFVfh1hUizgFJvzRPv3sCuDU4KrLsBfFKqngU3jZ8X8VNk8` |
| `0x01 InitMaspEpoch` (Epoch 0) | `2pgX35UnsxRzySj2Xh6zTTLtaD7uGhvDADADxCQowudSoXHoP6E5Sfc9FUUSNHchWa3b5V9QFFsJKJDnGmBwq6xw` |
| `0x03 DepositMasp` (Native SOL + `55 B` SelfBackup + `inv_ref`) | `V78VdRg4yQngZNd9mrrYJxw9de84btsJ6gVCyo8TaQvVzHsorx4L3SarMKY1LkUpfbJ1QkNWXcd6xbWoyab4uea` |
| `0x16 PinCheckpoint` (Permissionless `CheckpointRing` pin) | `9QP9Xpt7L8occegtQhDBY582QXS69T4FWHg6NsSFfmJR4a2n8mFkPsHrQ5hEcRtsCim5TRx9Q297ZCAvKSre5qf` |
| `0x04 SpendMasp` (`SUITE_1IN_UNION` + `1,166 B` X-Wing + `inv_ref`, relayed via `devnet-gateway.audren.xyz`) | `2M3fLPFXXPgKobk7N3KJnNPUMuFFQ4wEWMXH3QvS1Jyn4A8GPeGuBRmNED95sHMVQLsFSpJhPBSyfbeXcGzkdz96` |
| `0x04 SpendMasp` (`SUITE_1IN_UNION` + `55 B` Contact Channel + `inv_ref` + on-chain `validUntilSlot` proof expiry) | `2nPL2ER3fJX1RW6vZ6YiZWu16nhkXZCfHv8UU2YrXtVRMGqKqoSPkx8LGPMVLUwyoBxgAdac7z5PrnaMkZ62RbNJ` |
| `0x13`/`0x14` Resumable Spend (`SUITE_2IN_UNION` 2-in Merge + Full Exit + `validUntilSlot`, 7 TXs relayed via `devnet-gateway.audren.xyz`) | `3PvbMMpBT6ECBiXS8ZnhmJu3UJr9gaGmQ4BJSy86u7AeMq3DLHUt1uAhXixHqr8tnmibMNQzfL7MEUSgGg2h4MQo` |
| `0x0C` / `0x0F` / `0x11` Spending Card (Init, Tap, `576 B` Reclaim + `16 B` Tombstone) | `5zex9QztTgXmRPmsmoaHduvn7CGEUhX4Ai4CGpCJKQRfyzi95UEVoseNjx5BeNBUDETonqnwNBjEftrnBM3FEZiF` · `3MmbDhyWRwsZeh3MsLCbFBCkJ3FjfpU4oGgeE2TEtyMWk73QRFtDGm8ayJCPrNPQ7fcXSEjTtbhNmnVvs8JpafAo` · `3HFcXQrjhKVzBHfK9U8iGBw1Yg1gAubbdX8qpMxBbbBBhXgZB5S2MBD8NbNMSBosfE1Kh6oA4m9twLbkHxhpb2St` |
