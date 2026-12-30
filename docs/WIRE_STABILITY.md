# Wire Stability, Account Layouts & Transaction Budgets

Single source of truth: `crates/audren-core/src/lib.rs`, with generated Codama IDL (`idl/audren.codama.json`), Anchor IDL (`idl/audren.anchor.json`), TypeScript (`@audren-xyz/sdk@2.1.0`) constants, and WASM pin integrity verified by `python3 idl/verify-idl.py` (and cross-language crypto/wire parity verified across Rust, TypeScript, Swift, and Kotlin via `spec/test-vectors.json`).

## 1. Account Layouts (16 Canonical `AUDR*` Magics)

| Account | Magic | PDA Seed | Exact Size |
|---|---|---|---:|
| `PoolConfig` | `AUDRCFG2` | `["audren2_cfg", epoch]` | `288 B` (`cluster_id` @ `256..288`) |
| `MaspPool` | `AUDRMSP2` | `["audren2_masp", epoch]` | `8,432 B` (`next_seq` @ `16..20`, `nf_count` @ `32..36`) |
| `RootHistory` | `AUDRHST2` | `["audren2_hist", epoch]` | `10,048 B` |
| `CheckpointRing` | `AUDRCKP2` | `["audren2_ckpt", epoch]` | `9,952 B` (`6` active-peaks snapshots) |
| `ImtShard` | `AUDRIMT2` | `["audren2_imt", epoch, shard_u8]` | `3,072 B` (`shard = nf[0] & 63`; tree roots @ `1024..2048`, claim log @ `2048..3072`) |
| `AssetVault` | `AUDRVLT2` | `["audren2_avlt", epoch, asset_id_8b]` | `288 B` (`attempt` @ `27`, `vault_tvl_cap`, optional `deposit_attester`) |
| `LeafPage` | `AUDRLFP2` | `["audren2_leaf", epoch, page_id]` | `8,256 B` (`256` leaves) |
| `NullifierPage` | `AUDRNFP2` | `["audren2_nfp", epoch, page_id]` | `8,256 B` (`256` nullifiers) |
| `CompactMemoPage` | `AUDRMEM2` | `["audren2_memo", epoch, page_id]` | `8,256 B` (`128 × 64 B` entries, `55 B` payload @ `[9..64]`) |
| `CiphertextPage` | `AUDRCTP2` | `["audren2_ct", epoch, page_id]` | `9,600 B` (`8 × 1,166 B` X-Wing mails) |
| `StealthDir` | `AUDRSDR2` | `["audren2_sdir", owner_32b]` | `1,360 B` (state @ `72`, Ed25519 signature @ `80..144`, X-Wing key @ `144..1360`) |
| `ProofBuf` | `AUDRPBF2` | `["audren2_pbuf", authority_32b, nonce_u64]` | `48 + proof_len` B (`<= 32 KiB` cap, auto-closed when `AUTO_CLOSE_PROOF` is set) |
| `ProofState` | `AUDRPST2` | `["audren2_pstate", payer_32b, nonce_u64]` | `4,288 B` (2-stage resumable checkpoint, auto-closed on TX B!) |
| `DefiTicket` | `AUDRTKT2` | `["audren2_dtkt", epoch, nf1_32b]` | `544 B` (`escrow_salt` @ `480..512`, `cancel_hash` @ `512..544`; closed on settle/refund) |
| `CardAccount` | `AUDRCRD2` | `["audren2_crd", card_id_32b, cfg_hash_32b]` | `304 B` (`hint` @ `288..304`) |
| `CardTombstone` | `AUDRCDC2` | Same PDA as `CardAccount` after `0x11` or `CARD_FLAG_CLOSE_CARD` (`0x0F`/`0x12`) | `16 B` (permanent) |

Additional canonical signer/custody PDA seeds (no custom header):
- `audren2_vauth` (`["audren2_vauth", epoch, asset_id_8b]`) — vault authority PDA
- `audren2_vata` (`["audren2_vata", epoch, asset_id_8b]`) — vault token account PDA
- `audren2_esca` (`["audren2_esca", epoch, nf1_32b, escrow_salt_32b]`) — ephemeral per-swap DeFi escrow signer PDA
- `audren2_crda` (`["audren2_crda", card_pda]`) — canonical Spending Card token account PDA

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

- Instruction tags `0x01..=0x17` and error codes `7101..=7151` are frozen for `PROTOCOL_VERSION = 2`.
- Unrecognized instruction tags fail closed with `BadInstruction (7101)`.
- **Mandatory `256 KiB` Heap Frame for ZK Verification:** Every transaction invoking `0x04 SpendMasp`, `0x05 ExecViaEscrowMasp`, `0x0D OpenDefiEscrow`, `0x13 StartResumableSpend`, or `0x14 FinishResumableSpend` MUST request a **`262,144 B` (`256 KiB`) heap frame** (`heapSize: 262_144` in Solana Tx v1 `0x81` / v2 `0x82` config, or `ComputeBudget::RequestHeapFrame(262_144)`).
- Ephemeral `ProofBuf` and `ProofState` PDAs are created per proof: `0x14 FinishResumableSpend` closes `ProofState` unconditionally, and `ProofBuf` is auto-closed back to the fee-payer on settlement (`0x04`/`0x05`/`0x0D`/`0x14`) when `AUTO_CLOSE_PROOF` is set (always enabled by the Gateway and Web App; passed via explicit `autoClose` in `0x04`/`0x05`/`0x0D` SDK builders and defaulting to `true` in `0x14`), requiring **zero persistent relayer buffer lockup**.

## 4. Rules That Are Easy to Miss

| Where | Rule |
|---|---|
| `0x01 InitMaspEpoch` | `[57..89]` is the genesis hash of the cluster. It is stored in `PoolConfig` for good, and Card signatures and directory entries are bound to it, so nothing signed on one cluster is valid on another. |
| `0x02 RegisterAssetVault` | `asset_id = H("AUDR-ASSET-ID2|", mint, decimals, attempt)`. `attempt` is `0` unless another mint already holds that 62-bit id; then it is the next free one (at most `3`; taking all four ids of a token costs about `2^63` hashes and can only delay its registration, never move funds, so register important tokens together with a new epoch), and the vaults of the attempts before it follow as read-only accounts. A client names a note's token only when mint, decimals and attempt of the vault give the note's `asset_id`, so an RPC cannot invent the decimals. If someone registered a vault first with the neutral defaults, the pool authority can still apply its own configuration: attester, TVL cap and minimum deposit at any time, `VaultGuard` and `allow_freezable = 0` only while the vault holds nothing (`7139`). |
| `0x04`, `0x05`, `0x0D`, `0x14` nullifier witness | `low_val(32) low_next_val(32) low_next_idx(4) low_idx(4) base(4) siblings(32 x d)`. `base` is the number of nullifiers in the tree that the witness was made from. It stays valid while at most 31 other spends land in the same shard, less those that already waited there when it was made. For two inputs, build both witnesses from the same tree. An older one gives `7141`: read the shard and send again, the note is unspent. |
| `0x17 FoldNullifiers` | A nullifier that raced with another one waits in the shard's log. It counts as spent at once, and any later transaction may move it into the tree with `0x17` (`[0x17, epoch(4), shard(1), n(1), n witnesses]`, one writable account, no signer). Gateways send it when something waits; for wallets that pay their own transactions the SDKs build it. With 32 waiting, a spend in that shard fails with `7151` until one is folded. "Unspent" always means: neither in the tree nor waiting. |
| `0x06 RegisterStealthDir` | `[0x06, 3, bump, owner_pk(32), xwing_pk(1216), signature(64)]` writes an entry once. Sending the same keys again replaces only the signature; other keys fail with `7150`. `[0x06, 0, bump]` revokes it for good. The program stores the signature unchecked, so **every payer must verify it** against the Solana address before using the keys. |
| `0x0C InitSpendingCard` | A `PoolConfig` (any epoch) is the last account. `[141..157] = hint` is the Card number, encrypted for its owner. |
| Card signatures | A tap, swap or reclaim signature binds `config_hash`, which covers program, cluster, Card and all its terms. A signer computes it from the Card's own terms and never accepts one from outside. |
| `0x05`, `0x0D`, `0x0E mode=0` | When the destination vault has a `deposit_attester`, it signs after all other accounts (`7148` without it), as on `0x03`. When the source vault has one and the swap leaves input over, that attester signs too, as the next account. One signature is enough when both vaults have the same attester. A refund never needs either. |
| `0x05`, `0x0D` | The relayer fee must not go to the swap's own escrow accounts or to the pool's token accounts of its two vaults (`7125`). |
| `0x05`, `0x0E` | Leftover and refund notes are worth at most what the vault put into the escrow. Tokens that anyone else sent there are counted in custody, with no note. |
| `0x0E mode=1`, `mode=2` | The refund after expiry (anyone), or at any time for whoever knows the key behind `cancel_hash` (`[0x0E, 2, cancel_key(32)]`, wrong key `7137`). Whoever sends the settlement or refund receives the rent of the ticket and the escrow accounts, so a relayer that opens a swap for somebody must have charged for it. Both land even when the destination escrow account or the pool's destination token account is frozen; that escrow account then stays open. |
| `0x04`, `0x0F`, `0x14` | A SOL payout to an account of this program reverts with `7112`, unless that account is a live Card. |
| `0x0F`, `0x12` with `CARD_FLAG_CLOSE_CARD` | A Card that still holds funds after the payment or swap stays open. A confirmed transaction therefore does not prove that the Card is closed: read the account. |
| `0x11`, and closing `0x0F`/`0x12`, token Cards | The submitter gets back the accounts' rent and nothing else. On `0x11`, wrapped SOL that nobody synced is paid out with the Card's tokens and any other SOL goes to `reclaim_dest`, unless it is too little to open that account: then it waits on the closed Card for `0x11 mode=2`. |
| `0x11 mode=2` | Anyone can send SOL that reached a Card after it was closed to that Card's `reclaim_dest`: `[0x11, 2, card_bump, asset_kind, card_id(32), mint(32), wots_root(32), recovery_root(32), inactivity_slots(8), cluster_id(32), hint(16)]` (`188 B`), accounts `[payer(SW), card(W), reclaim_dest(W)]`. |
| `0x12 CardSwap` | The output account must not belong to the Card itself (`7125`), and wrapped SOL that sat unsynced on the input or output account does not count towards `max_in` or `min_out`. A router that changes the size of the Card's token account, or takes SOL from a Card whose tokens are not wrapped SOL, is refused (`7125`). |
