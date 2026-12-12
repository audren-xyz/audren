# Audren Canonical Deployments

All addresses below are public on-chain Solana accounts. No private keys or RPC credentials are stored in this repository.

> **Cryptographic Posture:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

## On-Chain Program (`audren` v2.0.0)

| Field | Value |
|---|---|
| **Program ID (Mainnet & Devnet)** | `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` |
| **ProgramData Account** | `Gj4hW4KuMTNR9YTPmixRPsNcMNwRvYTXdksxLgoGRiVM` |
| **Protocol Version** | `PROTOCOL_VERSION = 2` (`audren_pq1_*` 18-PDA architecture, 14 `AUDQ*` fixed-size accounts `<= 10,240 B`, instruction tags `0x10..=0x19`, unified `H = 26` Regular Redundant Binary Forest, inline `GlobalRootHistory` + `A_global` pre-accumulation, 1-tx hybrid PQ X-Wing `KemEnvelopePage` + `KemKeyRegistry`, selective timelock + in-place `RotateVk`, provably unsatisfiable `TripSoundnessCanary`, `128 B` `ArchiveRoot` `RootCheckpoint` with `sha256_root_32B`) |
| **Pool #0 PDA (`audren_pq1_pool`)** | `haGLF1kLnLNZ2Km2GMVDWvqAgJUf8r36aKxMiiPegPH` |
| **GlobalRootHistory PDA (`audren_pq1_roots`)** | `CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY` (`10,144 B` `AUDQRT01` dual-ring root history: `104` slot + `44` epoch entries) |
| **TreeState PDA (`audren_pq1_tree`)** | `5ruVXDhuhbnZTeRFYcQKCEvaD6vCvmDqYQavZjfNGFFz` (`4,816 B` `AUDQTR01`, unified `H = 26` forest + `A_global` + 4-ary depth-14 `SHA-256` frontier) |
| **RentVault PDA (`audren_pq1_rent_vault`)** | `GoMg1s9FCPuybetsGzbhQDdtDPQkV3MXhxHDA1ve2Mhq` (`16 B` `AUDQRV01`) |
| **Vault Authority PDA (`audren_pq1_vault_auth`)** | `L4q7Lav7xFgpVH6Tr2LhLAD1nGpcLBagUgmzGHVWH3P` |
| **PoolGuardian PDA (`audren_pq1_guardian`)** | `FfgzoZDVPiVBAxU24wouZMbY6sMqK1eCaWU5z9KLY9Ye` (`64 B` `AUDQGD01`, delegated rapid-response signer `LGTbuMZfJGmLxQ1bTKRhNQ2QzwqcKZgAqKEyhGAgtA2`: `0 -> 1 -> 2` pause escalation + timelock cancellation; auto-revoked on `AcceptAuthority`) |
| **Program Upgrade Authority (BPF Loader v3)** | `3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV` (Solana BPF Loader upgrade authority has no native on-chain timelock; planned hardware/PQ PDA multisig + Q1 2027 Solana PQ Key Registry / Native Recovery Keys) |
| **Pool #0 Governance Authority** | `3WzAUVNX5tm9gJWS2Y2Vg3wMnAtTm23fFX2jHaYy67bV` (protected by Pool #0 selective on-chain timelock on unpause, VaultGuard loosening, delay reduction, `RotateVk`, guardian changes, and authority transfer) |
| **Instruction Architecture** | Solana sBPFv3 (`pinocchio 0.12.0`, `#![no_std]`) + Transaction v1 (`0x81`, `4,096 B`) |
| **ZK Proof Verification** | `192 B` **BLS12-381** Groth16 (`27,166` R1CS, `2^15` FFT, `69` public inputs = `52` pre-accumulated peaks + `17` direct scalars) via native Solana BLS12-381 syscalls |
| **Verifying Key Provenance** | Phase 1: Official **Zcash Powers of Tau** (`phase1radix2m15`, 87 contributors + #88 Bitcoin beacon, SHA-256 `90a4fdbad4714f3126cd3665f6e229d935813c6d60f990c8e9b879ed16ddf933`) · Phase 2: Audren BGM17 ceremony (drand Quicknet `#34658371` + Solana Mainnet finalized slot `479205145`, [`ceremony/transcript.json`](../ceremony/transcript.json)) · In-place timelocked `RotateVk` ready for community `vk_id = 1` · Pre-audit |
| **Proving Key Compressed (`audren_joinsplit.pk`)** | `8,105,136 B` · SHA-256 `1ce92006cbe487e55395b194f409496e98abc9f4faf5e7935b31ffcb7747b3f6` |
| **Proving Key Uncompressed (`audren_joinsplit.upk`)** | `16,210,224 B` · SHA-256 `4a4eb5d81f9d5fef7e02afdbbb14f18be4e2c314cc64723753a2b90a82a0bf09` |
| **Deterministic WASM Prover (`audren_circuits.wasm`)** | `880,349 B` · SHA-256 `b40616d40ad0c1da20fe466fcdfeff2faa7de3797778bc856ed1e5401e828072` |
| **Verifiable sBPFv3 ELF (`v2.0.0`, Docker Linux x86_64)** | `303,792 B` · SHA-256 `d16b022a27dae5fc2ee3683fd71f2201708d6f88ef778f538ec15cf319d557d2` · `solana-verify` `a5eb26d4351727f308f4655a4b8b178ad7fd55ba7cb01c73aec954623b8f6bbd` |
| **Published IDLs** | [`idl/audren.codama.json`](../idl/audren.codama.json) (Codama v1.8.0) · [`idl/audren.anchor.json`](../idl/audren.anchor.json) (Anchor v0.31+) |
| **Security Policy & Post-Quantum Guide** | [`SECURITY.md`](../SECURITY.md) · [`docs/CRYPTOGRAPHIC_RESPONSE.md`](CRYPTOGRAPHIC_RESPONSE.md) · [`idl/security.json`](../idl/security.json) (`security@audren.xyz`) · [`https://audren.xyz/.well-known/security.txt`](https://audren.xyz/.well-known/security.txt) |

## Pool `#0` Active `VaultGuard` PDAs (`audren_pq1_guard`, `96 B` `AUDQVG01`)

All Pool `#0` `VaultGuard` caps use a rolling `216,000`-slot linear refill window (`~12.8 h` at Mainnet's active `200 ms` / `~4.68 slots/s` cadence under `SIMD-0525`). Tightening caps is instant; loosening caps is timelocked (`TIMELOCK_KIND_LOOSEN_VAULT_GUARD = 2`):

| Cluster | Asset | Mint | `VaultGuard` PDA | Rolling Window Cap | Single-Tx Cap |
|---|---|---|---|---:|---:|
| Mainnet | SOL (WSOL) | `So11111111111111111111111111111111111111112` | `5Na4LKkxVAoa2Kaj7AdvxvqrYeX7e3SNkB3DtyKDdZNm` | `500 SOL` | `100 SOL` |
| Mainnet | USDC | `EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v` | `76pSvw6WNQ6eGNg3i64PN6xFtvPrbsoaY85atH2c1Hpj` | `100,000 USDC` | `25,000 USDC` |
| Mainnet | USDT | `Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB` | `F4g9xC6LnoT4ZuUvmBWWibXnWJHRoBko7KMhd87zg11f` | `100,000 USDT` | `25,000 USDT` |
| Mainnet | PYUSD *(T22 — currently rejected on-chain due to active `PermanentDelegate`)* | `2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo` | `4ryJwyAuSAn5VfHe3yBN3iDHT7HFU5Dd9CsXCqWAQ9if` | `100,000 PYUSD` | `25,000 PYUSD` |
| Mainnet | EURC | `HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr` | `7ybsNdTwXskfsNqHUqh4xUGr7UETm3uTRrePwxL3wDRK` | `100,000 EURC` | `25,000 EURC` |
| Mainnet | JitoSOL | `J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn` | `2MBfK6vX5GNg7ccDFauVrcxq1R6eVmGy91CH7rbTbyyH` | `500 JitoSOL` | `100 JitoSOL` |
| Mainnet | JLP | `27G8MtK7VtTcCHkpASjSDdkWWYfoqT6ggEuKidVJidD4` | `Cx3o8wmXR5vDSxctCudst92EtqsdLzqifmsCFAiWz681` | `25,000 JLP` | `5,000 JLP` |
| Devnet | SOL (WSOL) | `So11111111111111111111111111111111111111112` | `5Na4LKkxVAoa2Kaj7AdvxvqrYeX7e3SNkB3DtyKDdZNm` | `500 SOL` | `100 SOL` |
| Devnet | USDC (Devnet) | `4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU` | `2eSDGM4nGSfuiG3Bpq2nrWxLKgn89kso5diF8S4JXRP5` | `100,000 USDC` | `25,000 USDC` |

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
| **Verified Mainnet Release (`v2.0.0`)** | Commit [`92dac860c69c33acc36a5ca159749d59fa2877d6`](https://github.com/audren-xyz/audren/tree/92dac860c69c33acc36a5ca159749d59fa2877d6) · `solana-verify` `a5eb26d4351727f308f4655a4b8b178ad7fd55ba7cb01c73aec954623b8f6bbd` · OtterSec PDA tx `2Kcf5KuU8VjxLSLJo9p1urcjbuKsTt6CdommDpTWLoL9yVQndx1KyDaq71QN2sPE1i9Gc5YaEPBpmVPdng6D4J5W` · [Release `v2.0.0`](https://github.com/audren-xyz/audren/releases/tag/v2.0.0) |
| **Source Repository** | `https://github.com/audren-xyz/audren` |
| **Explorer / OtterSec Status** | [Mainnet Verified Build](https://explorer.solana.com/address/AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3/verified-build) · [`verify.osec.io`](https://verify.osec.io/status/AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3) |

## Measured Local LiteSVM On-Chain Compute Units (Frozen BLS12-381 Keys)

Measured on LiteSVM `0.18.3` against the frozen `303,792 B` production sBPFv3 binary (`program/target/deploy/audren.so`, `d16b022a...` Docker verifiable; except `RotateVk`, which loads `target/deploy-vk-rot/audren.so` built with `--features test-vk-rotation` since the production ELF compiles only `vk_id = 0`). On the unified `H = 26` Regular Redundant Binary Forest, **0-merge** appends occur only at `27` powers-of-two boundaries (`next_bundle = 2^k - 1`, `k = 0..=26`, e.g. empty-pool bundles `0` and `1`); **99.999973%** of steady-state appends execute **exactly 1 on-chain `Poseidon2(t=3)` merge** (`~210k CU`). Full matrix, Agave `4.5.0-rc.1` saturation benchmarks, and live `SIMD-0437-3` (`2,575` lamports/byte) rent economics are documented in [`docs/ENGINEERING_REVIEW.md`](ENGINEERING_REVIEW.md):

| Flow | Instruction & Mode | Measured CU (0-Merge / Steady 1-Merge) | Pinned Budget | Notes |
|---|---|---|---|---|
| **Pool Initialization** | `0x10 InitPool` | `52,742 CU` | `85,000` | Unified `H = 26` forest + `GlobalRootHistory` + `RentVault` |
| **Register KEM Key** | `0x13 RegisterKemKey` | `11,109 CU` *(fresh)* / `9,324 CU` *(idem)* | `25,000` | `1,216 B` X-Wing PK registration (`AUDQKR01`) |
| **Native SOL Deposit + X-Wing** | `0x12 Deposit` (`NATIVE_SOL \| KEM_CAPSULE`) | `246,936 CU` *(0-merge)* / **`458,547 CU`** *(1-merge)* | `520,000` | Worst-case `h = 24` + CoW `stable_peaks` snapshot `466,480 CU`; `h = 7` Subroot + CoW + 2 `OpenPage`s `500,151 CU` |
| **Private Transfer (1–2 X-Wing + Self-Memo)** | `0x14 Transact` (`ASSET_MODE_PRIVATE`) | `143,780–163,468 CU` *(0-merge)* / **`371,574–389,224 CU`** *(1-merge)* | `680,000` | Worst-case 2-in/3-out + 2-KEM + `h = 7` Subroot + CoW + 4 `OpenPage`s `455,124 CU` (`~402k CU` ix alone) |
| **Withdraw + Change (WSOL Unwrap / T22 Hook)** | `0x14 Transact` (`ASSET_MODE_PUBLIC`, change) | **`394,337 CU`** *(WSOL)* / **`385,853 CU`** *(T22 Hook)* | `720,000` / `800,000` | 1-merge steady state + `VaultGuard` + atomic WSOL unwrap / hook CPI |
| **Full Exit + Atomic WSOL Unwrap** | `0x14 Transact` (`output_mask == 0`, `UNWRAP_WSOL`) | **`123,298–146,757 CU`** *(always, no merge)* | `200,000` | Read-only `GlobalRootHistory` (still writes `TreeState`/`RentVault`); succeeds at `MAX_BUNDLES` for notes `<= max_single_tx` |
| **Private DeFi Swap + Refund + KEM** | `0x15 ExecViaEscrow` (mock router, 1-merge) | **`643,083 CU`** *(2 Poseidon2s + router CPI)* | `720,000` + route | Live Mainnet Jupiter/Kamino txs consume `498k–764k CU` |
| **In-Place Saturated `RotateVk`** | `0x17 UpdatePool(RotateVk = 9)` | `554,062 CU` *(`test-vk-rotation` ELF)* | `600,000` | Worst-case 104-G1-mul recomputation of `A_global` (52 live + 52 stable peaks) measured on `target/deploy-vk-rot/audren.so` |

## Live Audren `v2.0.0` Mainnet & Devnet Receipts (Finalized Dec 9, 2026)

### Solana Mainnet (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`)

| Step | Finalized Slot | Transaction Signature |
|---|---|---|
| **Program Upgrade (`v2.0.0`, `303,792 B` sBPFv3 ELF `d16b022a...`)** | `479,478,184` | `42m9f5Assx1rpNuD1A7YdpDMmmzD6iKJWgdhLwaUDBFcobdn74s6L7yJy1db2qrz4hPEd6J1TJtYQhtHkoaSaLcJ` |
| **`0x10 InitPool` (Pool `#0`, `timelock = 216,000`)** | `479,478,199` | `3HkJxpPqUWYEEbrToAdwperkvBGbf3bvvDQkM3SNzMh7A3zFXoUhbm8cYskqm9Ex1qLmyin9eBbgCP2KgxUfcDwa` |
| **Vault WSOL/USDC ATAs (`CreateIdempotent`)** | `479,478,209` | `5EWP2e3vTo8CEL1GyjFtHfR2TwEBXysTk4TPwtmMGZw7HY4DJhLv4Th4rdpNs3J4P2WbNbeVKJwytFVYShDgWV5` |
| **`0x17 SetGuardian` (`LGTbuMZfJGmLxQ1bTKRhNQ2QzwqcKZgAqKEyhGAgtA2`)** | `479,478,215` | `2MbipvYE2YmVHum7rjmYcZbikh631sG8EqtfworVzgYbYUUfc8HNXZLfXkAJbGgQS7VAAHzJ5tivczquQjvphGMF` |
| **`0x17 SetVaultGuard` (WSOL, USDC, USDT, PYUSD)** | `479,478,231` | `3hGFBEp4ZWuhdfQ9pDFu3HyFmXTdyspiygvgjmrSjpQ1D3HEGh4djAK5FSq3As2hGDNkPBU985fTG72wmPbDZ3Ub` |
| **`0x17 SetVaultGuard` (EURC, JitoSOL, JLP)** | `479,478,238` | `26vie9uKWnaj9yxwo8d9cyPRaeFDhGD4DeBGtGLvUa9TToWGaDWGwJaUqt4TyQAmuj1wZqTyvwyc4v9Hy622NygX` |
| **OtterSec Verified Build PDA (`92dac860c69c`, `a5eb26d4...`)** | — | `2Kcf5KuU8VjxLSLJo9p1urcjbuKsTt6CdommDpTWLoL9yVQndx1KyDaq71QN2sPE1i9Gc5YaEPBpmVPdng6D4J5W` |
| **`0x13 RegisterKemKey` (`1,216 B` X-Wing PK)** | `479,478,666` | `4rbkijSam7HbuT7nYSitABh4pvw1Z2U71yxofBRwHFNcsHYMAQuBuvXtVPfsr5QiRM3teQ3XVzo7jzCJK9PtzToZ` |
| **`0x12 Deposit` Native SOL + X-Wing (`0.02 SOL`)** | `479,478,674` | `3AvZuUNeo2WJn7TBoz8p6a2e5s3ZyURNqwbk6v9SbR8VQACuN7Fe1Ge7KampkujZNTizHUM3ByavGDsnSjMUD3HN` |
| **`0x14 Transact` Private Transfer (`192 B` BLS12-381 + X-Wing)** | `479,478,711` | `2nokrRN66KxKkLjv2tPxfdpnY3sJHhYTU6JvXmaEB3hxxDNwMHfrczshkSDZZgwR3Ch3XMSPsoE7fqY8cFyYRwfg` |
| **`0x14 Transact` Bob X-Wing Full Exit (WSOL Unwrap)** | `479,478,748` | `5atwJpUiy2qXoBw2tfqKMYFkEhudwWotZPUkyV3zDZyUVpqskJaV2m6FBoAQmvGXrsMbqqcjeo6GPtNkJMk2jkmC` |
| **`0x14 Transact` Alice Change Full Exit (WSOL Unwrap)** | `479,478,789` | `2Jszri4iTnrnD7KxdeDPNbENsh5Qaf5jg6KNbyGtti39YbnRaAcGtCF485U7F6ViS82sDnc634cXFDg5aNELvqbv` |
| **`0x19 ArchiveRoot` (`RootCheckpoint` `2PAGorUAkViA1KWfVprY3SyqKiTpwcW9ZzCvNdGqTZ2o`)** | `479,478,805` | `281jXS8dfCDZhXaQmn8xkVAftGu1xtHgYBiWrpShHtCfGMc9VHbaTTXippy5XZFK4qB1egTx6J2PJxqRgQfKjNnq` |
| **`0x15 ExecViaEscrow` Private DEX Swap (`0.03 SOL -> 1.856337 USDC`, Jupiter/Meteora, 0 user signers)** | `479,546,584` | `5TQmFa9TgBB9do1JhHpVL7TVc2GhUJKMfMev29q4SoEEGLu7ZbaJPHYzygkTMq5t6djwn82LheEE3JNNUsDVNYhJ` |
| **`0x15 ExecViaEscrow` Kamino Lending Supply (`0.8 USDC -> 0.659223 cUSDC`, 0 user signers)** | `479,546,994` | `5kHC5V8dNdVUSVb4kDFnMQ9ijR9BmDmJ7DgzPuVkhZJcyKpsmV9FRktJDUKi6FR5HefXrcbbxCrQASbiht69j9cH` |
| **`0x15 ExecViaEscrow` Kamino Prime Vault Deposit (`0.8 USDC -> 0.759553 kPrimeUSDC`, 0 user signers)** | `479,547,299` | `9A1qk5mMc97SBYkGStFrGdo5YHhwYYmkf4Lthzv4ChriNt8zNpjzMwFMf8oH3eS6cQZNPqusDTLxVd5XMSnZ1W5` |
| **`0x15 ExecViaEscrow` Kamino Lending Redeem (`0.659223 cUSDC -> 0.8 USDC`, 0 user signers)** | `479,547,608` | `5rVLxFdbTo94v2AFYT1qMQ2rGaGhfV936x5vDeDzNR87TNr9BX2e2HGLLbtyNCcKfvWf2QNUecW4kjBMVVtiQ9gA` |
| **`0x15 ExecViaEscrow` Kamino Prime Vault Withdraw w/ disinvest (`0.759553 kPrimeUSDC -> 0.799999 USDC`, 0 user signers)** | `479,547,925` | `27xK5Ar9rThy9DuTgF4tZBz3W77j845iY3z1DdBxfxQeX5mduj9UsVaePLiVvdbqoJbZL2LJmWC33GpsqwwWwhys` |

### Solana Devnet (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`)

| Step | Finalized Slot | Transaction Signature |
|---|---|---|
| **Program Upgrade (`v2.0.0`, commit `92dac860c69c`)** | `531,250,144` | `M6bRcsB1WyFTUzhm1cRBdgDTBzoTCtnvuLuEuTxEnE9kLWSj369dP3N83PEBBCXcNVWMrqMKCM7TXTSq5HBm1aJ` |
| **`0x10 InitPool` (Pool `#0`)** | `531,242,724` | `5dZ1v6skqEwmbBGUppoUGAkh92rucv7VPj3uujGLUZmGHFvCsJTQTHKDxBgUbsyhvYpx5YxfRRa3B7K8mZXD8PnZ` |
| **`0x17 SetVaultGuard` (WSOL, Devnet USDC)** | `531,242,750` | `4GvSapKnDuGvH1EDZF6CsQjP8eUxamjwZ7uitRwAeJDauop8FHcEknP5QQXY6Cgd4BpLzyWRoFVmEC18c7zFkwKk` |
| **`0x12 Deposit` Native SOL + X-Wing** | `531,250,240` | `46mPoo28BkFChwL3G2ea7fbTMVPk2rbFPqVn1btCcb25XkBgeAD5pCLR7JmdLSchj2kMCgkmJyA94EyUhmTw6PxK` |
| **`0x14 Transact` Private Transfer (BLS12-381 + X-Wing)** | `531,250,272` | `5d4TdtCAKGicbga2arzhJtevSr4TwRXKgVtumNN9hcjgYeFGCJ8aPRqL6LGWhVN4RbQUUoQyFBf4SBFmRPvprk5` |
| **`0x14 Transact` Bob X-Wing Full Exit (WSOL Unwrap)** | `531,250,301` | `3PFpCnpNKBjziZLhWoMEtYBVM8sHrEWkp9cXAmo1QeFr2SMUcyBpQJ64mHiSHUUPydgka3cBo5WcSYFm5yatAD1Z` |
| **`0x19 ArchiveRoot` (`RootCheckpoint`)** | `531,250,349` | `35wc7WgtDphXiNmJXTdVwfokH5YnjjFrFRSzt4dsEGgU9tNTWKPHBfZtpW2KcEwCw3GwCKrPET96ZaqYrYpeNf7Q` |

## Deployment, Metadata, Verified Build & Release Workflow (2-Commit Pattern)

### Prerequisites & Credential Boundaries

- **Pinned operator tools:** Docker, Rust `1.97.1`, Python `>= 3.11`, Node `22+`, `pnpm 10`, `solana` CLI `4.3.0`, `solana-verify` `v0.5.2`, `gh` CLI, and `npx` (`@solana-program/program-metadata@0.11.0`).
- **Solana cluster credentials:** Export `MAINNET_RPC_URL`, `DEVNET_RPC_URL`, and `AUDREN_KEYPAIR_PATH` via environment variables (or `AUDREN_ENV_FILE`). Supports hardware multisig buffer workflows via `scripts/upgrade-program.sh`.
- **Cloudflare Worker credentials & GitHub Actions CD opt-in:** Local deploys read gitignored `apps/web/wrangler.prod.jsonc`; automated `.github/workflows/deploy.yml` runs on `main` require repository variable `ENABLE_PRODUCTION_CD=true` alongside the `main`-locked GitHub `production` environment secrets (`CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, `WRANGLER_WEB_PROD_CONFIG`) — or trigger manually via `workflow_dispatch`.
- **Immutable release tags:** GitHub tag ruleset `"Protect release tags"` locks `refs/tags/v*` with zero bypass actors.

### Exact 2-Commit Mainnet Release Sequence

```bash
# --- Commit 1: Code + aligned 2.0.0 manifests + IDLs ---
python3 idl/generate-idl.py && python3 idl/verify-idl.py
CI=1 npx --yes pnpm@10 --dir packages/sdk install --frozen-lockfile
CI=1 npx --yes pnpm@10 --dir packages/sdk build
# Publish @audren-xyz/sdk@2.0.30 (and update downstream lockfiles) -> push clean Commit 1 -> wait for 4/4 CI green.

# Build deterministic Linux/Docker sBPFv3 artifact
./scripts/upgrade-program.sh build-verifiable

# Upgrade Devnet first (auto-extends ProgramData, deploys ELF, initializes Pool #0, syncs metadata)
./scripts/upgrade-program.sh devnet
node scripts/live-cluster-e2e.mjs --cluster devnet --init-guards

# Upgrade Mainnet from clean Commit 1 (extends ProgramData, deploys buffer,
# initializes Pool #0, syncs security + idl metadata, and runs OtterSec verify.osec.io attestation)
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
