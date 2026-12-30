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

## 4. Transactions on the Live Clusters

### Mainnet (`mainnet-beta`, commit `1d5aa3e766f686b959a2a7448ad550eae9ddd7e1`)

| Operation | Signature |
|---|---|
| Program upgrade to `v2.0.0` (`641,600 B`) | `NzdwV2n1oBnUXxmogKX5JUX5264chR4USVDSfoBCiqZTMr3VZUNNaXLrr6bgegTUDUttDKz5Tcwb8UnoxQQ27Bm` |
| `0x01 InitMaspEpoch` (epoch 0) | `3tuFCBFWU1hqPynqqeUeMaCFe7cT6QERKTQo7PMRg5MZDM8y7676kacv4QoKxgvMAcL2F96Fj3o5omBeBxcGchLM` |
| `0x0B/0x08/0x07 Init LeafPage#0 + CompactMemoPage#0 + CiphertextPage#0` | `5y3hs3uoCgiEUwtgkyYZyWytYKMnLv9PHyghdnLx82FLMbo46herKCfTXJeLGXdgVZxuo8HvyycojXeucoRSuWKr` |
| `0x02 RegisterAssetVault` (wrapped SOL) | `4AHJwN9P36wY8z1RWLA3sG8ZUThEKSFBY8AK9sC3i3TAPzfU6CQbjZ1EyeBZz4xBq9Spxj4f17kKKByuyLju4fzB` |
| `0x03` deposit | `4KbQiq4bvAqsAuFkMnz4MAwvpecmaTVpcs3ZKQcS9ojCWpipFviy9W6RYqkhNbu2pJ9Uqmij8H4kSvCtg2EFNhwd` |
| `0x16` checkpoint | `3zY2BGVXJpiUg3oWBJgXtVqwFY9KcxzDnBuTFY7bZ83D8Q5dWGjLZ5ycubhn4V8HZroqkpVubbWdTnwBhciATAyP` |
| `0x04` first payment | `4JcCZsDZRBKYoUTMU6uBA5myWbmzeyDRMsrujwfpXy7amoQSComZoGbMzzQAxQTsUKjBBjcaNE1FmGH87UdtiEdq` |
| `0x04` second payment on the contact channel, with an expiry slot | `yv7dVnABW7kToSiKUr4ckzu8z731WKHKLb7gG4P8krH4xdQFdReAs4SyCpC55b3ucKgLypKeDKDVAzcirnPM4FK` |
| `0x13` start of the merge | `HGNRQb2UevkZtDxpo8FKyEd2dtgSRBTrbVqmSwhckP5QicAs6rftMvP5q4Xdd943NeZHT6sLrpXz3mYfLpDApEw` |
| `0x14` merge and withdrawal | `aM4daaR8LNesBAB9pfBTvavVaQ38nLimcFwYajwHdrX4VJvhCkCRNe3a7huVzx4iHXYwvnqRaWmkKancFrDF6N5` |
| `0x04` with a witness that another spend had overtaken | `277jnjyHBxwYFgPYXZtdR44NjKkM6FBe7frzecy446swDS3mPbCh33wyz5wSmLEDqCSSTfAjCHSQ7Eifgctp2M9u` |
| `0x17` moved it into the tree | `3YR3aqSMdBUkTgqzHLrG775b5ne3TkHDoBstvje8FgH8ouMEXbCm5DAgB2zpFgWWUZ4GY3YYggE9dxLP71bcJhZM` |
| `0x0C` Card opened and loaded | `3FpWonYPHLhvuUV8xRdv8gTB9roT7At95eYCFgcQyKG79vrtsxPSgwthVQbnnKHkya6P395LEaxCH2WCmgZ7KzvC` |
| `0x0F` Card payment | `313cQwbk1mM1NP3u72js4gNAJ2sTmwtL5MyvvWjypd1AC2bMateXQddgmqV7757w3qGheTwijxGQCA7qH76txbXL` |
| `0x11` Card reclaimed and closed | `2w5XkEhQ6L7Xi9iHruDqiT4SKBZXWdXAcH9YW4b5EJPjmPdiUuZUHskEdrgHtUnBwrZFehVNDFmtKX5QjkWyugXz` |
| `0x0D` swap opened, with a route that does not exist | `4kt1mQXekDw1eMMmxdgx2nv5QbSoLoTTf22LiUVgY5gDGPMwyVXQxGFfyM7oSkoTZyqHNzrLVqScUFSu2Pomthue` |
| `0x0E` swap cancelled long before its expiry | `2jh8astKgUWqcQewMzMwbCx5NDHCqu5bSEXLdHx5NcJP3pquWafb9MFwZnTgju8LQCKsczZbikGsWycJftFTZdbX` |
| `0x04` first payment, via `gateway.audren.xyz` | `44VLaB3YQsqVEXp2LtZQumky81JnNpccWRasnE4DNJkHgsP6mpjHuzuaG8YJSaAENzEJB4CdWejokM35X8NhfA7P` |
| `0x13` / `0x14` merge and withdrawal, via `gateway.audren.xyz` | `FSaiunpp4m6TZeqbndY3jLXzZ23bZSN5JUPW7P2wLFnTiqyRANPzupdJxoMTD3LtVZVNS5hCEnvk8nmp3u8QpT7` |
| `0x03` deposit of 0.10 USDC, via `gateway.audren.xyz` | `rgT3en1T6kxJuTqM9byTAUZbmFYrVadsWHDUwNY2tzvdxA8JekU4ggrytnBy25PM61mL1U3DfnwAm22FmctRwjc` |
| `0x0D` swap opened, via `gateway.audren.xyz` | `2avh8Pa6at71frNCV499Sxy7tdwhaEruUTjpHZyVvCV5pgE35Mu4u9fssgxVkNpY52u5VRNBsAjjwvf9XdaH1BTM` |
| `0x0E` swap settled through Jupiter, via `gateway.audren.xyz` | `UF2PPHBewocF9XBLWsQbeKaEZdo6YtnU1JncMHAvJJ6m6YrUxE6g15MGZ8Lbxg7bWFGkHVdBECbJvA4yRtetty4` |

### Devnet (`devnet`, commit `1d5aa3e766f686b959a2a7448ad550eae9ddd7e1`)

| Operation | Signature |
|---|---|
| Program upgrade to `v2.0.0` (`641,600 B`) | `5V8i4TejTfGcRzYZEpyAaBY3CkmzMdd829xcWD7D2JgzV3nWpS471CanXHjzDLksrRM5kkmMg72sfgKv9nTeX7fD` |
| `0x01 InitMaspEpoch` (epoch 0) | `BXJ5Qkqcy7mGHBeyM4HpQrWjpdwKGNdYBXJTti7wU9xiJaaiv1Vhsq5NGRXcEgUPwMQUfYxUh3MCeFqajVKaMii` |
| `0x0B/0x08/0x07 Init LeafPage#0 + CompactMemoPage#0 + CiphertextPage#0` | `5BFyazBShbDLErtryQmCejickWpksBH9Z1tgo4UsPmx7SY8KDkqR3VsxAQUCZikmYgqtimwBwu3XAhzUdZTEr4bv` |
| `0x02 RegisterAssetVault` (wrapped SOL) | `F7PdJzNPeMhHH5TJFuLKnhKUNKY8f2Eu1mB14LeK8qsVoQhUF7WUYiq6kW5onzGBCHJC1EfX5SJVa6LT7ufB2ug` |
| `0x06` receiving keys registered, other keys refused | `67BchzGV9XE4pHBrZozpqw2S4sWdf2K3nrvfHjA7DieRVKrXtTGSnTUgnuKLZ71itMYELCrgzrxWLExetaUFSSvM` |
| `0x03` deposit | `2mmruCVRquEhNeLGG5ovmVtNpxqR4uzq5cA3pKkPs3pJQNe2NmdkeQbShKmr2KPTFc9utZbaoh1cyRzJKpweGSZa` |
| `0x16` checkpoint | `Rw1Y1XD3y14cm6CzamgPiK62hA3RwcvDeSommsH3NP7J62Qypd4o3wAzEz3Los3jHzJCbz7SYDA4aY9b58j2c5G` |
| `0x04` first payment | `5MgMZEEfNNsbN86QSD9eXtmtTTf5RkXmFv9ii62kqUz83Ap1SStcKR8xS3EhP7w54ovFBr4dpBPBSyqphAdpeUyR` |
| `0x04` second payment on the contact channel, with an expiry slot | `C2VA5MUZQaZzfX2jZ1hq4c8rKEdq74yAyAJTMCTYGSd23LBuisDe3RVAt29GmSsfE92aaNNJymkukrtQvDtspF4` |
| `0x13` start of the merge | `5eWhD9EBXdkhUi6hur3twi2ugvcwS91fUD7aEfNx4892txmMRRdbXERDeD4iLHDgAwCfJXL3M3yH2uLjfXiatAaZ` |
| `0x14` merge and withdrawal | `3RfkfRySNqjwdDxvLzCK3DHNpmmTM1VWitK9bpZ9bgGQxnexpbXwx4Rdn6MrwcbtzdiS2KWEvguqJAzdrnDTn67H` |
| `0x04` with a witness that another spend had overtaken | `2Z4T8pkiGEU8t5hRHGii2C19WxZbgGyF8nj7TnRurzT7TbiVpFsNcaeZsVkrL1dDonsKhFNbYnig4TwM4zw5n1n9` |
| `0x17` moved it into the tree | `4NmmV6XeWQETVg2XTS2pB2g2zoEuExve1hpz37YZQwx1mz2UMYgtSwJY8riCecdj2tkTidevCY5TNLg1uV64oF3N` |
| `0x0C` Card opened and loaded | `4q7pXBMFm9RzWzVRuLMfKrAdMxraqdakVawgj3AapV3RfxUG52eUr6EfjqSfjzmVq2pLkCvSRCVET1qoWVy6c98H` |
| `0x0F` Card payment | `3XtcffgzdLtxT4nwmZApRBGcVa17Jt4qeFfJSZTrERY16ayvJaRM2x5he8q9Y3JnNwwWyiWY9h8K8BWmGLjfbRZy` |
| `0x11` Card reclaimed and closed | `2t9jV1t6mxY4hn9S6qQWTVCLuHLCz6VjqsFTyqqU6vFxo62FUZjAZdbvJ37YpmNCc6YdeMzCQ3reL9791RZHE9T4` |
| `0x0D` swap opened, with a route that does not exist | `3wqPoACcaNEZsv7MgQybiGvjz5hdR8TwPf1N55SHciFc3Mp2ZfM6xdvNFWttH53SG7pbjya3xbyBf3k9Ts7Lomhi` |
| `0x0E` swap cancelled long before its expiry | `DWKdm1TfqDL4nutswQ7SdcwCYjzc8zAEz47YGEdyKTmKNE7RRY3V9o4QrqLmHx9aM2c8QHa3De8TxAt4T2THXze` |
| `0x04` first payment, via `devnet-gateway.audren.xyz` | `QYWy41eEZJNWywU3vfSKMs3Kni1JtYmAjig9jGR6o9D5BXotHdw96BKwYryj8UZC2t88vd9fdawydk74J6EiDAw` |
| `0x13` / `0x14` merge and withdrawal, via `devnet-gateway.audren.xyz` | `5jKZ4DNw7JYXSkadrmFA1ezYh1FHsrkpxyzZ7PTiSJxrqjq9XWg4jeG9bNkEjFtJ3E7twyajphJXfy6jZwmkTvbZ` |
