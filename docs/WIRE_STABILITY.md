# Wire Stability, Account Layouts & Transaction Budgets

Single source of truth: `crates/audren-core/src/lib.rs`, with generated Codama IDL (`idl/audren.codama.json`), Anchor IDL (`idl/audren.anchor.json`), TypeScript (`@audren-xyz/sdk@1.25.0`) constants, and WASM pin integrity verified by `python3 idl/verify-idl.py` (and cross-language crypto/wire parity verified across Rust, TypeScript, Swift, and Kotlin via `spec/test-vectors.json`).

## 1. Account Layouts (16 Canonical `AUDR*` Magics)

| Account | Magic | PDA Seed | Exact Size |
|---|---|---|---:|
| `PoolConfig` | `AUDRCFG1` | `["audren_cfg", epoch]` | `256 B` |
| `MaspPool` | `AUDRMSP1` | `["audren_masp", epoch]` | `8,432 B` (`next_seq` @ `16..20`, `nf_count` @ `32..36`) |
| `RootHistory` | `AUDRHST1` | `["audren_hist", epoch]` | `10,048 B` |
| `CheckpointRing` | `AUDRCKP1` | `["audren_ckpt", epoch]` | `9,952 B` (`6` active-peaks snapshots) |
| `ImtShard` | `AUDRIM30` | `["audren_imt", epoch, shard_u8]` | `1,056 B` |
| `AssetVault` | `AUDRVLT1` | `["audren_avlt", epoch, asset_id_8b]` | `288 B` (`vault_tvl_cap` + optional `deposit_attester`) |
| `LeafPage` | `AUDRLFP1` | `["audren_leaf", epoch, page_id]` | `8,256 B` (`256` leaves) |
| `NullifierPage` | `AUDRNFP1` | `["audren_nfp", epoch, page_id]` | `8,256 B` (`256` nullifiers) |
| `CompactMemoPage` | `AUDRMEM1` | `["audren_memo", epoch, page_id]` | `8,256 B` (`128 × 64 B` entries, `55 B` payload @ `[9..64]`) |
| `CiphertextPage` | `AUDRCTP1` | `["audren_ct", epoch, page_id]` | `9,600 B` (`8 × 1,166 B` X-Wing mails) |
| `StealthDir` | `AUDRSDR1` | `["audren_sdir", owner_32b]` | `1,296 B` |
| `ProofBuf` | `AUDRPBF1` | `["audren_pbuf", authority_32b, nonce_u64]` | `48 + proof_len` B (`<= 32 KiB` cap, auto-closed when `AUTO_CLOSE_PROOF` is set) |
| `ProofState` | `AUDRPST1` | `["audren_pstate", payer_32b, nonce_u64]` | `4,288 B` (2-stage resumable checkpoint, auto-closed on TX B!) |
| `DefiTicket` | `AUDRTKT1` | `["audren_dtkt", epoch, nf1_32b]` | `480 B` (closed on settle/refund) |
| `CardAccount` | `AUDRCRD1` | `["audren_crd", card_id_32b, cfg_hash_32b]` | `288 B` |
| `CardTombstone` | `AUDRCDCL` | Same PDA as `CardAccount` after `0x11` or `CARD_FLAG_CLOSE_CARD` (`0x0F`/`0x12`) | `16 B` (permanent) |

Additional canonical signer/custody PDA seeds (no custom header):
- `audren_vauth` (`["audren_vauth", epoch, asset_id_8b]`) — vault authority PDA
- `audren_vata` (`["audren_vata", epoch, asset_id_8b]`) — vault token account PDA
- `audren_esca` (`["audren_esca", epoch, nf1_32b]`) — ephemeral per-swap DeFi escrow signer PDA
- `audren_crda` (`["audren_crda", card_pda]`) — canonical Spending Card token account PDA

## 2. Solana Transaction Wire Sizing (Today `4 kB`, planned `8 kB`, possible `12 kB`)

| Flow | Wire Size (v1) | Today (`4 kB` Ed25519) | Planned `8 kB` (Ed25519 / `ML-DSA-44`) | If `12 kB` (Ed25519 / `ML-DSA-44`) |
|---|---:|---|---|---|
| `0x03 DepositMasp` (Native SOL / SPL & T22) | `579 B` / `711 B` | **`1 TX`** | **`1`** / **`1 TX`** | **`1`** / **`1 TX`** (`4,249 B` / `4,381 B`) |
| `0x0F CardPay` (1,024-tap WOTS+, SOL / SPL & T22) | `1,173 B` / `1,272 B` | **`1 TX`** | **`1`** / **`1 TX`** | **`1`** / **`1 TX`** (`4,843 B` / `4,942 B`) |
| `0x11 CardReclaim` (`576 B` cold-seed) | `~850 B` | **`1 TX`** | **`1`** / **`1 TX`** | **`1`** / **`1 TX`** |
| `0x04 SpendMasp` (`SUITE_1IN_UNION`, `~15.1 KB`) | chunked | `5 TX` | `2` / `4 TX` | `2` / `2 TX` |
| `0x13` + `0x14` Resumable (`SUITE_2IN_UNION`, `~18.3 KB`) | chunked + 2-stage | `7 TX` | `5` / `7 TX` | `4` / `5 TX` |
| `0x0D` + `0x0E` Heavy-DeFi Ticket (`~1.3M CU` router) | `5 + 1` | `6 TX` | `3` / `5 TX` | `3` / `3 TX` |
| `0x16 PinCheckpoint` (permissionless) | `282–290 B` | **`1 TX`** | **`1`** / **`1 TX`** | **`1`** / **`1 TX`** |
| Mode 3 Proof Permissions (`audren-permission/v2`) | off-chain | **`0 TX`** | **`0 TX`** | **`0 TX`** |

## 3. Stability Guarantees

- Instruction tags `0x01..=0x16` and error codes `7101..=7149` are frozen for `PROTOCOL_VERSION = 1`.
- Unrecognized instruction tags fail closed with `BadInstruction (7101)`.
- **Mandatory `256 KiB` Heap Frame for ZK Verification:** Every transaction invoking `0x04 SpendMasp`, `0x05 ExecViaEscrowMasp`, `0x0D OpenDefiEscrow`, `0x13 StartResumableSpend`, or `0x14 FinishResumableSpend` MUST request a **`262,144 B` (`256 KiB`) heap frame** (`heapSize: 262_144` in Solana Tx v1 `0x81` / v2 `0x82` config, or `ComputeBudget::RequestHeapFrame(262_144)`).
- Ephemeral `ProofBuf` and `ProofState` PDAs are created per proof: `0x14 FinishResumableSpend` closes `ProofState` unconditionally, and `ProofBuf` is auto-closed back to the fee-payer on settlement (`0x04`/`0x05`/`0x0D`/`0x14`) when `AUTO_CLOSE_PROOF` is set (always enabled by the Gateway and Web App; passed via explicit `autoClose` in `0x04`/`0x05`/`0x0D` SDK builders and defaulting to `true` in `0x14`), requiring **zero persistent relayer buffer lockup**.
