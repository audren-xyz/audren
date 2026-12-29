# Wire Stability, Account Layouts & Transaction Budgets

Single source of truth: `crates/audren-core/src/lib.rs`, with generated Codama IDL (`idl/audren.codama.json`), Anchor IDL (`idl/audren.anchor.json`), TypeScript (`@audren-xyz/sdk@1.26.0`) constants, and WASM pin integrity verified by `python3 idl/verify-idl.py` (and cross-language crypto/wire parity verified across Rust, TypeScript, Swift, and Kotlin via `spec/test-vectors.json`).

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

## 4. Program Changes in `v1.3.0`

`v1.3.0` changes the behaviour of `v1.2.0` as listed below. [DEPLOYMENTS.md](DEPLOYMENTS.md) records which build runs on each cluster. No error code or account layout changes, and the SDK builders in this repository work with both versions. Existing transactions stay valid with one exception: a swap (`0x05`, `0x0D`, `0x0E mode=0`) into a vault that has a `deposit_attester` now needs that attester's signature, and so does a swap out of one that leaves input over. No vault on mainnet or devnet has an attester today. Before one is set, integrations that swap with that vault must pass the attester to the builder (`dstDepositAttester` and `srcDepositAttester` in TypeScript) and collect its signature; swaps that are already open and cannot get it end in the timeout refund, which never needs it. The new `0x11 mode=2` is answered with `7101` by `v1.2.0`.

| Instruction | Change |
|---|---|
| `0x02 RegisterAssetVault` | If someone registered a vault first with the neutral defaults, the pool authority can still apply its own configuration, as long as every default is in place. The attester, TVL cap and minimum deposit then apply at once, also to a vault that holds funds; they cover swap outputs and leftovers too, so an open swap can be refused (`7111` below the minimum) and then ends in its timeout refund. They never apply to exits or timeout refunds. `VaultGuard` and `allow_freezable = 0` apply only while the vault holds nothing (`7139` otherwise). A `VaultGuard` can still be set through the timelock; `allow_freezable` only records which mints the registration accepted. |
| `0x10`, timelocked vault configuration | Turning a `VaultGuard` on starts a new window. Before, inflow from an earlier window could add to the new limit. |
| `0x05`, `0x0D`, `0x0E mode=0` | When the destination vault has a `deposit_attester`, it signs after all other accounts (`7148` without it), as on `0x03`. It approves the swap, not an amount: tokens that wait on the destination escrow join the output note. The timeout refund never needs it. |
| `0x05`, `0x0E mode=0` | When the source vault has a `deposit_attester` and the swap leaves input over, that attester signs too, as the next account (`7148` without it). One signature is enough when both vaults have the same attester. The leftover becomes a new note, and a route could have put other tokens in the place of the input. |
| `0x0D` | The relayer fee must not go to the swap's own escrow accounts or to the pool's token accounts of its two vaults (`7125`), as on `0x05`. |
| `0x05`, `0x0E` | Leftover and refund notes are worth at most what the vault put into the escrow. Tokens that anyone else sent there are counted in custody, with no note. A timeout refund of a single unit that the token's transfer fee takes whole closes the ticket without a note; before, it stayed open. |
| `0x0E mode=1` | The refund lands even when the destination escrow account or the pool's destination token account is frozen. The destination escrow account then stays open. |
| `0x04`, `0x0F`, `0x14` | A SOL payout to an account of this program reverts with `7112`, unless that account is a live Card. A closed Card can therefore no longer swallow a payment. |
| `0x0F`, `0x12` with `CARD_FLAG_CLOSE_CARD` | A Card that still holds funds after the payment or swap stays open. Before, it reverted, so anyone could block it with one lamport. A confirmed transaction therefore no longer proves that the Card is closed: read the account. |
| `0x11`, and closing `0x0F`/`0x12`, token Cards | The submitter gets back the accounts' rent, at the rate of the day, and nothing else. On `0x11`, wrapped SOL that nobody synced is paid out with the Card's tokens and any other SOL goes to `reclaim_dest`, unless it is too little to open that account: then it waits on the closed Card for `0x11 mode=2`, as all such SOL does after a closing `0x0F`/`0x12`. |
| `0x11 mode=2` (new, `140 B`) | Anyone can send SOL that reached a Card after it was closed to that Card's `reclaim_dest`: `[0x11, 2, card_bump, asset_kind, card_id(32), mint(32), wots_root(32), recovery_root(32), inactivity_slots(8)]`, accounts `[payer(SW), card(W), reclaim_dest(W)]`. |
| `0x12 CardSwap` | The output account must not belong to the Card itself (`7125`), and wrapped SOL that sat unsynced on the input or output account does not count towards `max_in` or `min_out`. A router that changes the size of the Card's token account, or takes SOL from a Card whose tokens are not wrapped SOL (of either token program), is refused (`7125`). |
