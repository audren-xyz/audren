# Wire Stability, Account Layouts & Transaction Budgets

Single source of truth: `crates/audren-core/src/lib.rs`, enforced byte-for-byte by `python3 idl/verify-idl.py` across Codama IDL (`idl/audren.codama.json`), Anchor IDL (`idl/audren.anchor.json`), Rust, TypeScript (`@audren-xyz/sdk@1.14.3`), Swift, and Kotlin.

## 1. Account Layouts (14 Canonical `AUDR*` Magics)

| Account | Magic | PDA Seed | Exact Size |
|---|---|---|---:|
| `PoolConfig` | `AUDRCFG1` | `["audren_cfg", epoch]` | `256 B` |
| `MaspPool` | `AUDRMSP1` | `["audren_masp", epoch]` | `8,432 B` (`next_seq` @ `16..20`, `nf_count` @ `32..36`) |
| `RootHistory` | `AUDRHST1` | `["audren_hist", epoch]` | `10,048 B` |
| `ImtShard` | `AUDRIM30` | `["audren_imt", epoch, shard_u8]` | `1,056 B` |
| `AssetVault` | `AUDRVLT1` | `["audren_avlt", epoch, asset_id_8b]` | `224 B` |
| `LeafPage` | `AUDRLFP1` | `["audren_leaf", epoch, page_id]` | `8,256 B` (`256` leaves) |
| `NullifierPage` | `AUDRNFP1` | `["audren_nfp", epoch, page_id]` | `8,256 B` (`256` nullifiers) |
| `CompactMemoPage` | `AUDRMEM1` | `["audren_memo", epoch, page_id]` | `8,256 B` (`128 × 64 B` entries) |
| `CiphertextPage` | `AUDRCTP1` | `["audren_ct", epoch, page_id]` | `9,600 B` (`8 × 1,155 B` mails) |
| `StealthDir` | `AUDRSDR1` | `["audren_sdir", owner_32b]` | `1,296 B` |
| `ProofBuf` | `AUDRPBF1` | `["audren_pbuf", authority_32b, nonce_u64]` | `48 + proof_len` B (`<= 32 KiB` cap, auto-closed!) |
| `DefiTicket` | `AUDRTKT1` | `["audren_dtkt", epoch, nf1_32b]` | `480 B` (closed on settle/refund) |
| `CardAccount` | `AUDRCRD1` | `["audren_crd", card_id_32b, cfg_hash_32b]` | `288 B` |
| `CardTombstone` | `AUDRCDCL` | Same PDA as `CardAccount` after `0x11` | `16 B` (permanent) |

Additional canonical signer/custody PDA seeds (no custom header):
- `audren_vauth` (`["audren_vauth", epoch, asset_id_8b]`) — vault authority PDA
- `audren_vata` (`["audren_vata", epoch, asset_id_8b]`) — vault token account PDA
- `audren_esca` (`["audren_esca", epoch, nf1_32b]`) — ephemeral per-swap DeFi escrow signer PDA
- `audren_crda` (`["audren_crda", card_pda]`) — canonical Spending Card token account PDA

## 2. Solana Transaction Wire Sizing (Today `4 kB` -> Planned `8 kB` -> Planned `12 kB`)

| Flow | Wire Size (v1) | Today (`4 kB`) | Planned `8 kB` (`SIMD-0742`) | Planned `12 kB` (Ed25519 fee-payer) | Under `ML-DSA-44` (`+3,734 B`) |
|---|---:|---|---|---|---|
| `0x03 DepositMasp` (Native SOL / SPL / T22) | `624 B` | **`1 TX`** | **`1 TX`** | **`1 TX`** | **`1 TX`** (`4,294 B`) |
| `0x0F CardPay` (1,024-tap WOTS+) | `1,309 B` | **`1 TX`** | **`1 TX`** | **`1 TX`** | **`1 TX`** (`4,979 B`) |
| `0x11 CardReclaim` (`576 B` cold-seed) | `~850 B` | **`1 TX`** | **`1 TX`** | **`1 TX`** | **`1 TX`** |
| `0x04 SpendMasp` (`SUITE_1IN_UNION`, `~15.0 KB`) | chunked | `5 TX` | `2 TX` | `2 TX` | `2 TX` |
| `0x04 SpendMasp` (`SUITE_1IN_COMPACT`, `~11.4 KB`) | `~11.8 KB` *(repeat/self)* | `4 TX` | `2 TX` | **`1 TX`** *(repeat/self)* · `2 TX` *(X-Wing)* | `2 TX` |
| `0x04 SpendMasp` (`SUITE_2IN_COMPACT`, `~14.1 KB`) | chunked | `4 TX` | `2 TX` | `2 TX` | `2 TX` |
| `0x0D` + `0x0E` Heavy-DeFi Ticket (`~1.33M CU` DEX) | `4/5 + 1` | `5–6 TX` | `3 TX` | `2–3 TX` | `3 TX` |
| Mode 3 Proof Permissions (`audren-permission/v2`) | off-chain | **`0 TX`** | **`0 TX`** | **`0 TX`** | **`0 TX`** |

## 3. Stability Guarantees

- Instruction tags `0x01..=0x12` and error codes `7101..=7144` are frozen for `PROTOCOL_VERSION = 1`.
- Unrecognized instruction tags fail closed with `BadInstruction (7101)`.
- **Mandatory `256 KiB` Heap Frame for ZK Verification:** Every transaction invoking `0x04 SpendMasp`, `0x05 ExecViaEscrowMasp`, or `0x0D OpenDefiEscrow` MUST request a **`262,144 B` (`256 KiB`) heap frame** (`heapSize: 262_144` in Solana Tx v1 `0x81` / v2 `0x82` config, or `ComputeBudget::RequestHeapFrame(262_144)`) plus `computeUnitLimit: 1_400_000`.
- Ephemeral `ProofBuf` PDAs are created per proof by `0x09 WriteProofChunk` and automatically closed back to the fee-payer on `0x04`/`0x05`/`0x0D` (`AUTO_CLOSE_PROOF`), requiring **zero persistent relayer buffer lockup**.
