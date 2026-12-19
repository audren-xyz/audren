# Canonical Cluster Deployments & Release Register

## 1. Program & Epoch 0 Canonical Addresses (Mainnet & Devnet)

| Resource | Address |
|---|---|
| **Audren Program ID** | `AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De` |
| **ProgramData PDA** | `5WUt7FmjohiAXLtX1RvBnn3huKmabbHFZA1MdoZSunZE` |
| **On-Chain Metadata (`security`)** | `CBwehmeNbMVqhRzV2nALq98RkojehutTusdUWnZQEdQ6` |
| **On-Chain Metadata (`idl`, Codama)** | `AeLHpaeFFKsomEGS2fJK277iEWsUoJoA765ya9Zs782h` |
| **Epoch 0 `PoolConfig` (`AUDRCFG1`)** | `FX3LH2bRXi7f33fzs4feWbq7N1r8F6FeYu8eowFbeGHM` |
| **Epoch 0 `MaspPool` (`AUDRMSP1`)** | `CH7EJdXX9hrBkBqCBHFsaswQinEutTQeToddgZdgjNYi` |
| **Epoch 0 `RootHistory` (`AUDRHST1`)** | `KCkt7uAmu9rVzDKX8fjLxLnY2tkEjsRifvys3rQaUEf` |
| **Epoch 0 `LeafPage #0` (`AUDRLFP1`)** | `6LSxrwiwzLAPFjiGDjFnkJgZdpR5CRn35fksTSK5TUoy` |
| **Epoch 0 `NullifierPage #0` (`AUDRNFP1`)** | `8A89Wx4e8dAbBrvn8jBbvRNQPsj7p7QnNPYZfVQJsoYE` |
| **Epoch 0 `CompactMemoPage #0` (`AUDRMEM1`)** | `CJrSbAhcMpTzPbEpQYxQ14qEkoAmMqEZLtSWmv1DFEsx` |
| **Epoch 0 `CiphertextPage #0` (`AUDRCTP1`)** | `5f1ZkGXVLY8L3pjBsLJemaw99aw7FYbxZSUFRsAjrGBw` |
| **Epoch 0 Native SOL `AssetVault`** | `CVezU79ig5Zjo1PWUTwTiP43EoNZXtWANqMw7MMyBWcX` |
| **Epoch 0 USDC `AssetVault` (Mainnet)** | `7ez6eeJZsgdLDXAxqahHr36ZqE4sTJCN977SPEzgo7xg` |
| **Epoch 0 WSOL `AssetVault` (Mainnet)** | `3B1faQEGGw3K2s2AQaJqcEvoKPsT3RoWJpE5SSEzMVG1` |

## 2. Published Packages & Verifiable Build Artifacts

| Artifact | Version / Size | Verification |
|---|---|---|
| `audren.so` (Verifiable Docker sBPFv3 ELF) | `557,200 B` (`v1.0.0`, commit `4cbc18302f4b12b50a3d763ef8cfc681419f6dc2`) | Raw SHA-256 `a9b54b64cfb5d9ea3600a0375a0087e4de87a83bd064cfa6286cd58940c25716` · `solana-verify` hash `73d6886f4da92a92beee7770eaae3d45858ffa6632b21670eb2f8ba5206b14b7` · OtterSec `is_verified: true` |
| `audren_prover.wasm` | `632,236 B` (`0 B` proving key) | SHA-256 `8b640d4c41634dfb6a87e5cd03db518af62955ddde538ea8fcf4b369cabe427c` |
| `@audren-xyz/sdk` | `1.14.2` | Published on npm (`latest`) |
| `@audren-xyz/gateway-core` | `1.6.1` | Published on npm (`latest`) |
| `@audren-xyz/gateway-conformance` | `1.3.0` | Published on npm (`latest`) |
| Verifiable Docker Base Image | Pinned digest | `solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd` |
| GitHub Release | `v1.0.0` | `https://github.com/audren-xyz/audren/releases/tag/v1.0.0` |

## 3. Public Endpoints

| Service | URL |
|---|---|
| **Web App, Wallet Vault, Permissions & Sandbox** | `https://audren.xyz` |
| **Mainnet Reference Gateway (`audren-gateway/v1`)** | `https://gateway.audren.xyz` |
| **Devnet Reference Gateway (`audren-gateway/v1`)** | `https://devnet-gateway.audren.xyz` |
| **OtterSec Verified Build Attestation** | `https://verify.osec.io/status/AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De` |

## 4. Verified Live Cluster Transaction Receipts

### Mainnet (`mainnet-beta`, verified commit `4cbc18302f4b12b50a3d763ef8cfc681419f6dc2`)

| Operation | Signature |
|---|---|
| Verifiable sBPFv3 Program Deploy (`557,200 B`) | `4qeX1Ev4bKeH4aiXaGRPx5oESvZexRKFw2uKnr28Pmfx1TsEEaqSLaErJNr8cPpzewWxTwNUCoJ3io7C3E4LhQn5` |
| Otter Verify PDA Upload (`verify.osec.io` `is_verified: true`) | `3G39dn3sq7UsyvbmjbKUx5f8rLnEs9KvFDFepJkNr9brWsc5ts2TjW6QWJ5FnQJ5xbwAuNEKpivPQCwaTzhBfG1Q` |
| `0x01 InitMaspEpoch` (Epoch 0, `216,000`-slot timelock) | `3nNkpFVemtwiA8yJAZm2V6gseSnfmja3EU3yhFxFc5749QSq3H29k1HJyjp1f84RgFe52SzT7T6w7fX6gxJv8vi7` |
| `0x0B/0x08/0x07` Initial Pages (`LeafPage#0`, `MemoPage#0`, `CtPage#0`) | `62i5mM2eQm9d2nPLLGSWMYvGY4fArbGykJpHWLmDp94qoM7iArhv8KbuY7CtArqDFmSJnnwHxUHfHoDvYovVbqEe` |
| `0x02 RegisterAssetVault` (Native SOL / USDC / WSOL) | `49invmK4RES6c6fEAfr4tvzEwY4GGKdQuCt1dUipXVpo9KTXGVuZSg7bNMsZcPXobYfHP4X11J4NmjdMTAL7TZga` · `4ZA95gWppMUCw2PAbGTNpML9GhU6WVkHD4EJenmzs8hjJdsygngwotYnEomvwcAsVjsjwQXiaCWEGsX9qk7TQWvs` · `4vd48YVf2Ae1u1N1kWPPXTW6FGgwWnPVrzdDWJkN27cL9xhMivTrhnkpiTDPqjgbyb12wy3iASQgVCyVR6HwzV7w` |
| `0x03 DepositMasp` (Native SOL, 1-TX) | `3VAx5NWRYyzTRxhahnxAAmSTVbWW1TpVQ62LDtKjg6m3xpSbFmMBniN3e1Ns1JeyT1XfiCFv2GzWrQESoQqDJ9fh` |
| `0x04 SpendMasp` (`SUITE_1IN_UNION` + X-Wing, relayed via `gateway.audren.xyz`) | `2tyXCTe3QGMpVtU327oX7C8EQVG1DmuKZC5TqfMt48pMoEHvkaUEmq8EecxZzf9zavQv1xEPm8EN2oZ39PFuzdRY` |
| `0x04 SpendMasp` (`SUITE_1IN_COMPACT` + `44 B` Contact Channel) | `2qYRjSWzNLZq35TvJfNimmAGoihMqjcRr1yaiebZwjVypKsakxcmhhhkBijz3p6X3YjRXfQ5yEJC5VaMDVdGdoVd` |
| `0x04 SpendMasp` (`SUITE_2IN_COMPACT` 2-in Merge + Full Exit) | `3mSi1zEjprntMeWA3RPTxErDuaygsZCK7yaynU43kppJgJNBR2NVMvwaiugSKwVU78mhvQREoty7Kka5tAWt993V` |
| `0x0C` / `0x0F` / `0x11` PQ Spending Card (Init, 1-TX WOTS+ Tap, `576 B` Cold Reclaim + `16 B` Tombstone) | `4ihUQCFGRDHg2FFKdvWXkGo6ggLXs3NZyaeXV1qM8bZzU4qwyNo63FzdZizqX48fe2YGBthUCBQhUtbdJKszgoah` · `4VW9nqdbSW12bfYrA9WsfXjwMgKc7h5UdSC3rBbhoqSJGS93DD4zLkPbEJGY849TAZiXm7mytuXhfqRRrb4ARB2u` · `3TLpKW7EG7R9XpMBgFifL3TaNER1DnzBhBCtGAkkh5VDVFJDZc7o3mMcxai2WcsJwPPe56tSJZgqPbd4q2jYGWAT` |
| `0x03` / `0x0D` / `0x0E` Live Mainnet Private Jupiter Swap (`0.10 USDC -> WSOL`) | `2DxEBV5qTMYjRpsoAvdddR8W1GzkP3Uop3n6Hv8AB8fN6erwrPWNUqwRbmA9crjZ7DRgSTjg2FY5djjQyMC7ByUu` · `5NWP3p2rJ8kAvifRfXTnjvhZGwUYKnGSDE6proJ3nMRXUzV86w3wk34n85DRPXV6oeA7wF4F2HQJshni7tCseE8S` · `4Tk2mvox9FX6cgZg96hpPf5f5LGXLy1c1YE5VBJUxkJ8dKTh8949USq9bjKUzjWJjefQLt3mwgMkFm3JwwztUyWM` |

### Devnet (`devnet`, verified commit `4cbc18302f4b12b50a3d763ef8cfc681419f6dc2`)

| Operation | Signature |
|---|---|
| Verifiable sBPFv3 Program Deploy (`557,200 B`) | `5geWtf96dm3dsSZcyUUzRZMhzBQKNYjJnyFqkWCNdA51GdcScgavt42UmUaqRnduQLfkfMP1FFpF64pxA2RF1Kq8` |
| `0x01 InitMaspEpoch` (Epoch 0) | `3mpT3A6xrmuLvTfu8R4CB7Mitein57bYYgQbWbpiA27QZaq3ZNMMRDewoF2wPCZ78dSD4w2aDy15QB1UumVjYWc9` |
| `0x03 DepositMasp` (Native SOL, 1-TX) | `Ytbqoy5EpUBjhQusfnAuSNcpyniwv55gUHpGC71vC1qLVirUQYxQpVTvfe2Tpfn5LJmqbEEEfTq8vBJNuD1eisZ` |
| `0x04 SpendMasp` (`SUITE_1IN_UNION` + X-Wing, relayed via `devnet-gateway.audren.xyz`) | `2Yqhp7nD1jW4Qo2WDnv1nyH1kZNiNycyj8na2fP3DYAPY47hvDe5BcszfrdByEKVbKyhRkMcbnCHLWMMpHY5WGQ9` |
| `0x04 SpendMasp` (`SUITE_1IN_COMPACT` + `44 B` Contact Channel) | `5hZzqLZW8LRNSoUPZJJRaQpTsbL6iUYfSWU3eqntsTGRtxvxQivG5Rr274uYibxiWsxbTmr753pfR6X48awi3a5V` |
| `0x04 SpendMasp` (`SUITE_2IN_COMPACT` 2-in Merge + Full Exit) | `596caKL47E27iAfUSjYWd1Xk7DgRRADDc1Nw6rkbNTHyVWYENLvc8hr3LDoTKZnT5SUbuymF2BiHqPvLEoRuuzjY` |
| `0x0C` / `0x0F` / `0x11` PQ Spending Card (Init, 1-TX Tap, `576 B` Reclaim + `16 B` Tombstone) | `4eUNKJj74tbWHEMHM9PrEhRftwbEhyzzKNyeZ2ppapEuKatEqDMfpwnAab2TPVCpSzn6BaP8afrTnvH2EcJkRJwK` · `2iimxG534yjdz6GJ4HWssah93h1KGVesWtxuZ5cvf82ey7cap9uT53LK3jdF9sbMEW3ts8CpPry2zvYprjymJwEP` · `3LHWqUr3Vg3gz3u1AzwxsgiCwfbjH29vGnDNriayvZtDact9pWyhGPrPhv4cpBPYHA5vRs7CPyVPxBHKLULHiLpf` |
