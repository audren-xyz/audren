# Audren Canonical Deployments

All addresses below are public on-chain Solana accounts. No private keys or RPC credentials are stored in this repository.

## On-Chain Program (`audren` v1.7.0)

| Field | Value |
|---|---|
| **Program ID (Mainnet & Devnet)** | `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` |
| **ProgramData Account** | `Gj4hW4KuMTNR9YTPmixRPsNcMNwRvYTXdksxLgoGRiVM` |
| **Protocol Version** | `PROTOCOL_VERSION = 1` (`audren_*` 15-PDA architecture in `v1.7.0`, unified SOL=WSOL, inline `GlobalRootHistory`, permanent `RootCheckpoint` `AUD1CP01` via `ArchiveRoot` Tag 10, `Deposit` `0x10`/`0x20` CPI flags, `PoolGuardian`/`VaultGuard`/`TripSoundnessCanary`, `96` memos/page `10,240 B` `MemoPage`) |
| **Pool #0 PDA (`audren_pool`)** | `5Bvt5f5QMfsVb9TyX8bzkRMvAX6JSWwRtnymGveF9U3G` |
| **GlobalRootHistory PDA (`audren_roots`)** | `249YJTuRtiKAnh346Tc18kF9bHrktdrTzyJMtvUKUgC7` (bump `254`, `10,216 B` `AUD1RT01` dual-ring root history) |
| **Upgrade & Pool #0 Authority** | `3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV` (one operator key, not a multisig) |
| **Vault Authority PDA (`audren_vault_auth`)** | `3aMtBvVMatfBvoBWQaTxCPwQ2SWyW5ejceVgLFTtk2WF` |
| **Canonical Pool #0 ALT (Mainnet)** | `CJgLKw3FTErb3MhmkphyMv28gBxmqSfjfATXypabmL3A` (`73` entries, frozen) |
| **Canonical Pool #0 ALT (Devnet)** | `7bwvhuVsmjjXJ1ZPMw2RQpkdwnYKy7upobbdV4FKrCry` (`73` entries, frozen) |
| **Instruction Architecture** | Solana sBPFv3 (`pinocchio 0.12.0` SIMD-0449 `r2` entrypoint, `#![no_std]`) + Transaction v1 (`0x81`, `4,096 B`) |
| **ZK Proof Verification** | `192 B` BN254 Groth16 (`17,861` R1CS, 4-ary Depth-20 global MASP) via `alt_bn128` syscall (`groth16-solana`) |
| **Verifying Key Provenance** | Phase 1: Hermez Perpetual Powers of Tau (`powersOfTau28_hez_final_15.ptau`, 54 contributions plus a beacon) · Phase 2: Audren BGM17 ceremony (drand Quicknet `#34194203` + Solana Mainnet slot `472705896`, [`ceremony/transcript.json`](../ceremony/transcript.json)) · Pre-audit |
| **Proving Key (`audren_joinsplit.pk`)** | `3,927,280 B` · SHA-256 `2b22603e466c79b6710e01898dc8b458b09a3ee905b25db996f0c59e76187ee4` |
| **Compiled sBPFv3 ELF (`v1.7.0`)** | `203,792 B` · SHA-256 `b4d2fe776326e09d9a11211c352582ee4dd5ce9a70e9305aa21eaf8f4eff6c34` · `solana-verify` `d1953ccc875084900609c1a0553ee497f2121211492a08853521f01bc53a0e0e` |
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
| **Verified Source Commit** | `b932f8c520f78a1beb4468f5e8c1f071e307330a` |
| **Source Repository** | `https://github.com/audren-xyz/audren` |
| **GitHub Release (On-Chain Program)** | [`v1.7.0`](https://github.com/audren-xyz/audren/releases/tag/v1.7.0) (includes `AudrenFFI.xcframework.zip` SHA-256 `20d107890668d0c66512d0c03787d87a9724df9f030b74dba8048bc8eed22ea0`, iOS device + simulator slices of the `v1.7.0` `103`-export UniFFI ABI, compatible with `v1.7.0`/`v1.7.1`; SDK tags [`v1.7.2`](https://github.com/audren-xyz/audren/tree/v1.7.2) / [`v1.7.3`](https://github.com/audren-xyz/audren/tree/v1.7.3) / [`v1.7.4`](https://github.com/audren-xyz/audren/tree/v1.7.4) ship `@audren-xyz/sdk@1.7.4` and `118`-export UniFFI bindings without modifying the frozen `v1.7.0` on-chain program — build an updated iOS XCFramework locally via `./scripts/build-mobile-sdks.sh ios`) |
| **Explorer / OtterSec Status** | [Mainnet Verified Build](https://explorer.solana.com/address/AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3/verified-build) · [`verify.osec.io`](https://verify.osec.io/status/AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3) |

## Active Pool #0 Blast-Radius Controls (`PoolGuardian` & `VaultGuard`)

Both Mainnet and Devnet Pool #0 (`5Bvt5f5QMfsVb9TyX8bzkRMvAX6JSWwRtnymGveF9U3G`) run active on-chain `PoolGuardian` (`AUD1GD01`) and per-mint `VaultGuard` (`AUD1VG01`) rolling token-bucket outflow caps (verified finalized on-chain Dec 3, 2026):

- **Dedicated pause-only `PoolGuardian` signer:** `LGTbuMZfJGmLxQ1bTKRhNQ2QzwqcKZgAqKEyhGAgtA2` (`authority_epoch = 0`, strictly distinct from pool authority `3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV`; permitted ONLY to escalate `PAUSE_OPEN (0) -> PAUSE_SOFT (1) -> PAUSE_HARD_FREEZE (2)`; unpausing remains exclusive to pool authority).
- **Canonical `PoolGuardian` PDA (Pool #0, Mainnet & Devnet):** `9i5Fpw4vd7YSdxfyEtnaLwPiHqrRfozkBXNo5m8cYLwV` (bump `254`).
- **Rolling window:** `window_slots = 216,000` (`~24 h` at `400 ms` slots / `~12.9 h` at `215 ms` Alpenglow slots), enforced atomically on every `Transact(PUBLIC)` and `ExecViaEscrow` (`OutflowCapExceeded = 6033`).

### Mainnet Pool #0 (`UpdatePool` actions 4 & 5 — Slot `477,127,016`)

Finalized transaction: `2iQCMsiYamEmZwia2ufKuJm6FGU1p5Nw4U1LdmnMEhfucSB56ASZ1ZFffYYKS9o51rY6jozrZjqnKvn5bXM8CTvp`

| Asset | Mint | `VaultGuard` PDA (`audren_guard`) | Bump | Rolling Window Cap (`216,000` slots) | Single-Tx Cap |
|---|---|---|---|---|---|
| **WSOL** | `So11111111111111111111111111111111111111112` | `FDzK34ua5WzDsaRzQ94xje16eJ456KcAZU1MTew79c7p` | `255` | `500 SOL` | `100 SOL` |
| **USDC** | `EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v` | `Awx5fvqFvDKPhRV4pknamsWURAL3sHJf29F1SnLEotp3` | `255` | `100,000 USDC` | `25,000 USDC` |
| **USDT** | `Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB` | `DkRZoJZYjMp2qGnrfryG2SEqbTFBprhnPhEJ5RdRm5NM` | `252` | `100,000 USDT` | `25,000 USDT` |
| **PYUSD** *(Token-2022)* | `2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo` | `8Q93QDK7QM7aEFitvT9EAFeAAEGJDUzgU8cCLH1oA6Md` | `255` | `100,000 PYUSD` | `25,000 PYUSD` |
| **EURC** | `HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr` | `Gzu2qafUg4YetNhBmSCzHLwh36fkL2J4xBCYquB5uL71` | `254` | `100,000 EURC` | `25,000 EURC` |
| **JitoSOL** | `J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn` | `AYuMYGggDzXSVJZEXZabkVGPJSPjWD4kZcPTDGxEvTAr` | `255` | `500 JitoSOL` | `100 JitoSOL` |
| **JLP** | `27G8MtK7VtTcCHkpASjSDdkWWYfoqT6ggEuKidVJidD4` | `EyHEkpntacXLEA33U9JiJXLo8FULSdwDkD85TmB3ZkVt` | `250` | `25,000 JLP` | `5,000 JLP` |

### Devnet Pool #0 (`UpdatePool` actions 4 & 5 — Slot `529,163,450`)

Finalized transaction: `5mMH5aZWSwLyNbTK7VF3kigpzUWeBh1WQeMo2Ygxzyk6ns2NqVQrkSYZTDCunMGHHeAHS8z11FBCU6pQgN8Qasdd`

| Asset | Mint | `VaultGuard` PDA (`audren_guard`) | Bump | Rolling Window Cap (`216,000` slots) | Single-Tx Cap |
|---|---|---|---|---|---|
| **WSOL** | `So11111111111111111111111111111111111111112` | `FDzK34ua5WzDsaRzQ94xje16eJ456KcAZU1MTew79c7p` | `255` | `500 SOL` | `100 SOL` |
| **USDC (Devnet)** | `4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU` | `HsYoAY7k2z6mvrWumwsaYLtssaa7FajhRBBdk3NZ9E3s` | `253` | `100,000 USDC` | `25,000 USDC` |

## Empirically Verified Mainnet & Devnet Transactions (`v1.7.0`)

The latest deterministic `sBPFv3` binary (`b932f8c520f78a1beb4468f5e8c1f071e307330a`, `203,792 B`, Pinocchio `0.12.0` SIMD-0449 `r2` with `ArchiveRoot` Tag 10 `64 B` `RootCheckpoint` `AUD1CP01`, `Deposit` `0x10 SEPARATE_RENT_PAYER` & `0x20 DYNAMIC_MEMO` for `#![no_std]` `audren-cpi` composability, plus `PoolGuardian`, per-mint `VaultGuard` outflow caps, tri-state `PAUSE_OPEN`/`PAUSE_SOFT`/`PAUSE_HARD_FREEZE`, and permissionless `TripSoundnessCanary`) was deployed at Mainnet slot `477,380,166` (verified via OtterSec `verify.osec.io` job `dc7aca8c-7e7e-4a26-b864-685f96158001` and `24/24` LiteSVM `0.18.3` E2E tests at deployment commit `b932f8c5`; the current `v1.7.4` SDK test target runs `25/25` LiteSVM E2E tests against the same compiled ELF). Pool #0 bootstrap (`InitPool`, `InitRootHistory`) and the 15 historical `v1.3.0` Mainnet verification flow transactions below (slots `473,479,958–473,481,303`, sharing the same Pool #0 PDA, frozen Groth16 verifying key, and `PROTOCOL_VERSION = 1` wire format) are recorded in `apps/web/lib/protocol.ts`:

| Flow | Instruction & Mode | Mainnet Slot | CU | Transaction Signature |
|---|---|---|---|---|
| **Program Upgrade (`v1.7.0`, current `b932f8c`)** | `BPFLoaderUpgradeable` deterministic ELF (`203,792 B`, `ArchiveRoot` Tag 10 `AUD1CP01` + `Deposit` `0x10`/`0x20` CPI flags) | `477,380,166` | — | `2WwnpLq3asxHQJwkuqcqNBmnd3bNh3tm8hrM8mXfWY7xVVBzuvqaRCsa1cbmhx1mNQ2i9jxBz99jPVGR6SCiHiCS` |
| **`ArchiveRoot` (`v1.7.0`, `RootCheckpoint` PDA `8uGXL4B8...xPcB`)** | Tag 10 `ArchiveRoot` (`ringKind=1 EPOCH`, `ringIdx=60`, `64 B` `AUD1CP01`, `rootSlot=476,151,119`; idempotent retry at `477,394,099` `6,305 CU`: `4UZ5hnfD...3R1PcPu`) | `477,394,091` | `8,383` | `2VT36t78E9ywbCgb3bp79qaWER9eAt8h2aN6rp2hDaBwBLccDHrTYL5hZW7YPyRNripLjpdsFpj8oRu5MGs1n1zN` |
| **Pool #0 `PoolGuardian` + 7 `VaultGuard` Caps** | Tag 8 `UpdatePool` (actions 4 & 5: dedicated guardian + WSOL/USDC/USDT/PYUSD/EURC/JitoSOL/JLP caps) | `477,127,016` | — | `2iQCMsiYamEmZwia2ufKuJm6FGU1p5Nw4U1LdmnMEhfucSB56ASZ1ZFffYYKS9o51rY6jozrZjqnKvn5bXM8CTvp` |
| **Prior Program Upgrade (`v1.6.0`, `ae01c9b`)** | `BPFLoaderUpgradeable` deterministic ELF (`194,496 B`, Track 1 `PoolGuardian`/`VaultGuard`/`TripSoundnessCanary`) | `477,052,804` | — | `5nCtmLdkHihr2WM3ERmb77mFuRXRo7Cdo9F9Lukj8QsBrved4GdRVj6miaMgMnqutGwc9aJcPNdGEtkXpAZc3oBD` |
| **Prior Program Upgrade (`v1.5.1`, `0bb655b`)** | `BPFLoaderUpgradeable` deterministic ELF (`172,632 B`, Pinocchio `0.12.0` SIMD-0449 `r2`) | `476,516,707` | — | `5PzzSN7DdXDQFYEj3i6sFPgZjDekXAF4PJf8P42ofXFWTHZt5okBo24bASjrgstJ2mXZLrEY5TLeSxBeX9ab6J1V` |
| **Prior Program Upgrade (`v1.5.0`, `047c314`)** | `BPFLoaderUpgradeable` deterministic ELF (`175,008 B`, protocol-neutral `ExecViaEscrow`) | `475,987,752` | — | `4yfEnJ4BYwJYQ1MA9attiw98NuvuVqLkSzZq7A3D692Y27PLMmFj6ARRstVRcdx7mJMdwCeGGVrKae9mgYq7QfGM` |
| **Prior Program Upgrade (`v1.4.0`, `53ee689`)** | `BPFLoaderUpgradeable` deterministic ELF (`159,024 B`, CLOB dust sweep) | `475,916,829` | — | `3XwjoDTeUqqXUa7cGjfQQoX86EwpkcupZtSExEwwjtWe94mAdTzBZWTxkUm1koc9aHKTWw2aD5xxg4XoJ7hRCLcr` |
| **Prior Program Upgrade (`v1.3.0`, `385d032`)** | `BPFLoaderUpgradeable` deterministic ELF (`158,056 B`) | `474,171,894` | — | `Rs8FmnsumQqg1RJbHXuscrKyKxr78SpuaenW3EjKFNu2pCkbXyQTzBD1mFn9Dm74ZN9M3K2m8DaJuL8JCVxLmfN` |
| **Prior Program Upgrade (`v1.3.0`, `842ada9`)** | `BPFLoaderUpgradeable` deterministic ELF (`157,008 B`) | `473,476,583` | — | `cLnyzjJyqs4nPqsFaA4xPV9hd3SSwyVCryVHsaBd6AxujPU2DGhQP6XYjfKe5KMHJ9PR1AUsmFKt4s67tWPLodv` |
| **Pool #0 Init (`InitPool`)** | Tag 0 `InitPool` (Pool #0) | — | — | `5PXHvSPRzMhXYHzidnoafHe6VVR5GN3ATXBT5Vxw7fovfnzvYnqEPiW1qgRRYXZkwr9L2QT7t1o1qDGKUhv4BJKt` |
| **GlobalRootHistory Migration** | Tag 4 `InitRootHistory` (Pool #0, `AUD1RT01`) | — | — | `3JLHJn1Bb6CraQeSRKx7x92d2vZAC7qf23Mb39o7k4WLUXDNxu9LB9sgjy6G6UGGxQy1o3n5yYt7yh4XMadXemGE` |
| **Native SOL Deposit** | Tag 3 `Deposit` (`DEPOSIT_FLAG_NATIVE_SOL`) | `473,479,958` | `53,950` | `2sxVUPJL4V5EUeXg66jV7Spg4ASMwLE5TCS3Mzyzt37sHuiTFn41B1EwfMevMy9EFVNhgWeeMbdDjYzPTuvnSWPY` |
| **Relayed Private Transfer** | Tag 5 `Transact` (`2-in/3-out`, 0 user signers) | `473,479,987` | `200,561` | `2tYSzyMcSTJpgYXGiWe1uZJLxjZagQobSsVjcnzm4cy86Mty359VHUKJdHaqG6d5FTqRSYS7qZCECfistrzKtXV3` |
| **Relayed Full Exit + WSOL Unwrap** | Tag 5 `Transact` (`WITHDRAW_FLAG_UNWRAP_WSOL`, self-paying) | `473,480,014` | `117,732` | `4mkKXz4cLt5Z3qj5m6xgFoRvtzQ8d5VFYYSkXvnnkxfKn7F9anoBiXa2uTK73DeqwGhC6okfCMxeG7bKr2y5KQc7` |
| **DEX Swap (Jupiter)** | Tag 6 `ExecViaEscrow` (`WSOL -> USDC`, self-paying) | `473,480,325` | `296,516` | `2NDZwvx1uNxhCSYJSZQiodXSWEcaVY6NxPkBDZreDdrcdPtxSXks9PRfSPsKXZFPPHnPNxTMHMrdkkpng2cHj9y6` |
| **DEX Swap (DFlow)** | Tag 6 `ExecViaEscrow` (`USDC -> WSOL`, self-paying) | `473,480,990` | `323,212` | `22NM7tGVsvU78mcWvMqRhxLU8vUuGzpAwaF4XFCvhHa4KPnYz5xqJceLqpQzZLcAP8X7Ypb45774mMPF4D84hLTm` |
| **Liquid Staking (`JitoSOL`) Entry** | Tag 6 `ExecViaEscrow` (`WSOL -> JitoSOL`, self-paying) | `473,480,353` | `289,405` | `44U2GhtPtWT1Z1D9ynMfC2bvfTqte89sHr1K6eLPNMSfXpqcvKVvyAumE1JXdmoS383fZNrPrbEJeUtKSG58gyuX` |
| **Liquid Staking (`JitoSOL`) Unwind** | Tag 6 `ExecViaEscrow` (`JitoSOL -> WSOL`, `EXEC_FLAG_FEE_ON_OUTPUT`) | `473,480,616` | `313,377` | `2aUmfHvrMnioZKReuWGaaRCgvKDxzVPubsR1S2KkkAqq3BMhczvJDVK9BxY32FW2N7H4gDT2dfzCw9HPBs2NWKee` |
| **Perp LP (`JLP`) Entry** | Tag 6 `ExecViaEscrow` (`USDC -> JLP`, self-paying) | `473,480,642` | `271,751` | `5x5WEQEppNed3EurWLcLABJ7KY9Ugb3o9GVrUxZsHu7Cmfpz7vxt5NdfPF2JDvUP1p4oMwzqPhijLdjxsTwpgaTt` |
| **Perp LP (`JLP`) Unwind** | Tag 6 `ExecViaEscrow` (`JLP -> USDC`, `EXEC_FLAG_FEE_ON_OUTPUT`) | `473,480,671` | `212,079` | `4VPnUut1CSooEUUFCiEErdBJQzWkekasAMAPcreRcWZEvTEDVfBdHAfkzcJv1ayKaU1Nr6ApTtvb5P9zzweNk6KN` |
| **Kamino Lending Supply** | Tag 6 `ExecViaEscrow` (`KLend2g3c...` `USDC -> cUSDC`, `refreshReserve` pre-ix) | `473,480,698` | `294,813` | `4CWAS6AexKHc8ZnBDtKXx2teBcfpMA57RkymdRTpxottrF7bVwgTozVwAGpYhUCp9ordizZGZkRe8JtnLXXcUU1J` |
| **Kamino Lending Redeem** | Tag 6 `ExecViaEscrow` (`KLend2g3c...` `cUSDC -> USDC`, `EXEC_FLAG_FEE_ON_OUTPUT`) | `473,480,724` | `227,959` | `5LUiEAPLuouee5jFF2hcdgH4BhLYXS57SxQJr1JP43ScH3JnsHxiBzGJBjdtuqJWy9RiBNgmAXvu9vATRG3Jr1ZD` |
| **Kamino Yield Vault Deposit** | Tag 6 `ExecViaEscrow` (`KvauGMsp...` Prime USDC `USDC -> shares`) | `473,480,927` | `326,306` | `58owZkFXkZ8a2jG2Ntv3fWYMMnwvpFbyHa5ro3hchNokLj4Ee6kYrjce9ixMJx1vLiKTYDQ84U7Ly1HM61TzvTHh` |
| **Kamino Yield Vault Withdraw** | Tag 6 `ExecViaEscrow` (`KvauGMsp...` `withdrawFromAvailable`, `EXEC_FLAG_FEE_ON_OUTPUT`) | `473,480,953` | `268,829` | `3PsDrm3vabFByqtaxmvBxcefYZwj6s1hGxTNNwzgmFgoMP2PiGR35vvp69jzvV6DoN5KdoHVV3ZQX6yMpsvTvuaq` |
| **Session Wallet `B_0` Zero-SOL Fund** | Tag 5 `Transact` (`WITHDRAW_FLAG_UNWRAP_WSOL`, relayed, 0 user signers) | `473,481,297` | `152,960` | `5M9PcjyJjQR8RBk13YhSqZkFoKtRXiVn9E5bGUaAm23QRPmribb3KoVuCQAehF4TKn44YQUULAERXd8oWnYTrZ5v` |
| **Session Wallet `B_0` Zero-Dust Sweep** | Tag 3 `Deposit` (`DEPOSIT_FLAG_NATIVE_SOL \| DEPOSIT_FLAG_FEE_FROM_AMOUNT`, `0` lamports left) | `473,481,303` | `52,964` | `SQgWxMmLYHbDGAk2hcTWcHNhQBXxXLUaZ2qjo3P3SyNdFMNfZV1URu2omgCLUmnxf4AJc4aLGsA4HryBkX1Z5Ns` |

**Devnet reference transactions (`slot 529,388,448` `v1.7.0` deploy, `slot 529,163,450` guardrails, matching `apps/web/lib/protocol.ts`):**
- Program deploy (`v1.7.0`, slot `529,388,448`): `4vxiMWWAcfDe1bmNchUK33NPLrkwLnVJqAvyhrSSqhQVALdke4sh6D9UeCGSr9ExtervXGcAgiuxCq542CKsfedb`
- `ArchiveRoot` (`v1.7.0` Tag 10, `5,383 CU`, slot `529,401,445`, `RootCheckpoint` `8AQfZSKx6RjvGWVgHUSBhsPwXayhbwqsi8LeQy3ovQg3`): `2uax6xBWWsnHFLXvorQXS7PFt7jC6Zo6zEoNQy67WGr3w9wfDVNiUrdCLNQtz1KxLo84ndzkWt6YmVk9WnWxrUFS` (idempotent retry `3,305 CU`, slot `529,401,452`: `5vdv5WtyY8h9T5kbC8xTkRYT2RkqKsKMkfyfYJnvv8ef72etPzqNRvgjYaWKSns95J311XzVcyyNgnTaCfhq6nqD`)
- `Deposit` with `0x10 SEPARATE_RENT_PAYER` + `0x20 DYNAMIC_MEMO` (`v1.7.0` Tag 3, `54,985 CU`, slot `529,401,830`, 0-lamport ephemeral depositor + verified `AUD1DYN1` decryption): `25j6UQ7BnvvCiFbAU8MNctzbib6i1HJRagfiSVLDgQSMf8Q4WAJWmynYXktNYigH66wuMGHHJTvJSjtemyt8sAag`
- Pool #0 `PoolGuardian` + WSOL/USDC `VaultGuard` (`UpdatePool` actions 4 & 5, slot `529,163,450`): `5mMH5aZWSwLyNbTK7VF3kigpzUWeBh1WQeMo2Ygxzyk6ns2NqVQrkSYZTDCunMGHHeAHS8z11FBCU6pQgN8Qasdd`
- Prior program deploy (`v1.6.0`, slot `529,076,776`): `2vwyActWqAoZYHn7mEoy9FabyRMEbD8Qx9SXVWPXDx71xSbA9RLmY3XVTLTArg5ejnFxhCS9QiHskgRMepzTZS19`
- `InitRootHistory`: `4omckSRcLCfjoW3WXr9sfDwvdcxsVAPtzpXgPQJDfqdnn1bnCMTNeJfwNJmeUfzfeCVn6CwSngidwczPa686Dwzz`
- Native SOL Deposit (`53,899 CU`): `61DKgFYnQTGQ6XTd7sZDZxA88AGTPi9178yNNjVQMqJypeMRwWy2oA9out1ufWuzjf2G8dUssb6CTnUPiEX5HShw`
- Private Transfer (`165,260 CU`): `3dmivfUjaPfaL8UncUtBTcnQxkT7uFXpJrGrvDEggemvvxUKHPaHFB5Qv6bVFQxHtojZHeKSGnkkqkJQBoUZVsB3`
- Full-Exit WSOL Unwrap Withdraw (`118,834 CU`): `3FuhiTsrSiLzcZPBVdYKwFd43CbntAtTkBNL6dEYXA8mvJLdEfTYDHKrhqq9Rp3xFmmoVLEE1mkZg5DfGrEEyoPX`

## Deployment, Metadata, Verified Build & Release Workflow (2-Commit Pattern)

### Prerequisites & Credential Boundaries

- **Pinned operator tools:** Docker, Rust `1.97.1`, Python `>= 3.11`, Node `22+`, `pnpm 10`, `solana` CLI `4.3.0`, `solana-verify` `v0.5.2` (`cargo install solana-verify --git https://github.com/solana-foundation/solana-verifiable-build --tag v0.5.2 --locked`), `gh` CLI (for GitHub Release creation), and `npx` (invokes `@solana-program/program-metadata@0.11.0`).
- **Solana cluster credentials (environment variables):** Configure `MAINNET_RPC_URL`, `DEVNET_RPC_URL`, and `AUDREN_KEYPAIR_PATH` (default: `~/.config/solana/id.json`) via environment variables (or an external env file passed via `AUDREN_ENV_FILE`). See [`scripts/README.md`](../scripts/README.md) for all 9 `upgrade-program.sh` subcommands and environment variables.
- **Cloudflare Worker credentials (separate boundary):** Local operator production deploys read gitignored `apps/web/wrangler.prod.jsonc` (`pnpm --dir apps/web deploy:prod`; standalone production Gateways deploy from [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)). Automated GitHub Actions CD (`.github/workflows/deploy.yml`) reads the `main`-locked GitHub **`production` environment** secrets (`CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, `WRANGLER_WEB_PROD_CONFIG`).
- **Immutable release tags:** GitHub tag ruleset `"Protect release tags"` (`id: 28192228`) locks `refs/tags/v*` with zero bypass actors. Verify Commit 1 thoroughly before cutting a release tag.

### Exact 2-Commit Mainnet Release Sequence

```bash
# --- Commit 1: Code + 14 version manifests + RELAY_VERSION + protocol.ts version/releaseTag + e2e-full-audit version ---
# 1. Regenerate & verify all cross-repo parity invariants and build @audren-xyz/sdk (required by upgrade-program.sh)
python3 idl/generate-idl.py && python3 idl/verify-idl.py
pnpm --dir packages/sdk install --frozen-lockfile && pnpm --dir packages/sdk build
# Push clean Commit 1 to origin/main so OtterSec remote verification can clone it.

# 2. Build deterministic Linux/Docker sBPFv3 artifact (`program/target/deploy/audren.so` + `audren.verifiable.json`)
./scripts/upgrade-program.sh build-verifiable

# 3. Upgrade Devnet first (deploys ELF + auto-runs [1c] Pool #0 InitRootHistory + syncs & verifies `security` & `idl`)
./scripts/upgrade-program.sh devnet

# 4. Upgrade Mainnet from the clean, pushed commit (two-step RPC buffer deploy + [1c] InitRootHistory +
#    Program Metadata + OtterSec PDA & verify.osec.io poll + immutable v<version> tag + GitHub Release)
./scripts/upgrade-program.sh mainnet

# --- Commit 2: Post-deploy register parity + Cloudflare web & gateway deploy ---
# 5. Update `apps/web/lib/protocol.ts`, `docs/DEPLOYMENTS.md`, `AGENTS.md`, `program/AGENTS.md`,
#    and `apps/web/public/llms*.txt` with Commit 1's SHA, ELF size/SHA-256, `solana-verify`
#    executableHash, deployment slot & deployTx, then verify and push:
python3 idl/verify-idl.py
pnpm --dir apps/web install --frozen-lockfile
pnpm --dir apps/web check && pnpm --dir apps/web e2e:audit
# Deploy apps/web (via `pnpm --dir apps/web deploy:prod` or GitHub Actions CD) and standalone `audren-xyz/gateway`
# Mainnet/Devnet workers if changed, then audit live Mainnet compliance:
./scripts/upgrade-program.sh check mainnet
```

## Public Reference Infrastructure (Optional)

Audren is permissionless and gateway-agnostic — you may use direct self-pay transactions, the reference endpoints below, or deploy your own independent Gateway ([`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) · [`docs/DEPLOY_YOUR_OWN_RELAY.md`](DEPLOY_YOUR_OWN_RELAY.md) · [`https://audren.xyz/gateways/`](https://audren.xyz/gateways/)). All hosted domains (`audren.xyz`, `www.audren.xyz`, `gateway.audren.xyz`, `devnet-gateway.audren.xyz`) enforce Minimum TLS Version `1.3` with hybrid post-quantum `X25519MLKEM768` preferred for supporting clients (classical `X25519` TLS 1.3 fallback permitted for legacy clients; `TLS 1.2` `kRSA` disabled, `Always Use HTTPS` enabled) over a non-P-256 `P-384` CA chain (`Let's Encrypt YE2` -> `Root YE` -> `ISRG Root X2` via Cloudflare Workers Routes, clearing Chrome's March 15, 2027 `P-256` CA distrust deadline). Continuous live verification runs every 6 hours and after every successful `main` `CD (Deploy Production)` run via `.github/workflows/verify-production.yml`.

| Service | Endpoint | Public Signer Address |
|---|---|---|
| **Reference Web App** | `https://audren.xyz` | — (holds no Mainnet fee-payer key) |
| **Reference Gateway (Mainnet, `audren-gateway/v1`)** | `https://gateway.audren.xyz` *(standalone `audren-xyz/gateway`, GeoIP + signed OFAC screening, default `AUDREN_DEFAULT_GATEWAY_URL`)* | `H2JcTKgrP5Hqj7v2hTuz5u6Tt1VB8yrznotT62hhp3vY` |
| **Reference Gateway (Devnet, `audren-gateway/v1`)** | `https://devnet-gateway.audren.xyz` *(standalone `audren-xyz/gateway`, GeoIP + signed OFAC screening)* | `G3tGgntjaDAcamZX2Jcgn616PrjArKYdGXv5C13MzMP` |
