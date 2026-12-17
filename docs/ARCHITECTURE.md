# Audren Architecture (`v1.0.0`, `PROTOCOL_VERSION = 1`)

## 1. Two-Lane Unified Privacy Architecture

One 32-byte master seed deterministically derives every key in an Audren wallet:

- **Shielded Vault (`0x02`, `0x08`–`0x0B`):** A shared multi-asset shielded pool (`SOL`, `USDC`, `SPL`, `Token-2022`) authenticated by a Depth-31 `Poseidon2-KB` commitment Merkle tree (`536,870,912` 4-leaf bundles = `14.7 years` at `100,000` ops/day) and a Depth-30 SHA-256 Indexed Nullifier Merkle Tree (`1,073,741,824` nullifier slots, zero per-spend nullifier accounts).
- **Everyday Spending Cards (`0x12`–`0x16`):** Capped pocket-money accounts funded from the shielded Vault and authorized by `RFC 8554 §5.1 LMS_SHA256_M32_H10` + `LMOTS_SHA256_N32_W4` one-time hash signatures (`1,024` spends/card, 1 TX, Solana base fee when self-paid or live Gateway quote, `89k–114k CU`, `0 B` pool page growth, plus 2-step lost-phone recovery back into the Vault). Checkouts are public on Solana while unlinked from the main Vault.

## 2. Direct Solana RPC Sync (`CompactLedgerPage` & `KemPage`)

Every Deposit, Transact, ExecViaEscrow, and Exit appends compact, self-describing records to fixed `10,240 B` `CompactLedgerPage` (`AUDRLEDG`) accounts and (only on first contact with a new recipient) `1,129 B` KEM entries (`9 B` header + `1,120 B` X-Wing ciphertext, `1,131 B` framed) to `10,240 B` `KemPage` (`AUDRKEMP`) accounts.

- Wallets and Gateways fetch pages directly with ordinary Solana `getMultipleAccounts` (`gMA`) calls—zero proprietary indexer or external database required.
- Memos begin with a 24-bit (`3 B`) view tag (`< 0.1` false candidate per `100,000` records).
- Repeat payments between two contacts reuse their derived post-quantum Contact Channel (`13 B` memo, `0 B` extra KEM data).
- At 75% page fill (`7,668 B`), permissionless `0x03 OpenPage(seq + 1)` pre-opens the next page without stalling traffic.

## 3. Shared-Escrow DeFi Isolation (`0x0A ExecViaEscrow`)

Audren shards outbound DeFi execution across 16 system-owned zero-data escrow PDAs (`["audren_escrow", shard]`, `shard ∈ 0..16`). Before invoking an external router (Jupiter is empirically verified end-to-end on Mainnet; DFlow, OKX, Titan, Bedrock, bloXroute, and Kamino are provided as SDK integration templates):

1. Both spend nullifiers are inserted into the Depth-30 IMT.
2. All program-owned PDAs, vault custody ATAs, and fee accounts are rejected from `router_accounts`.
3. Only the active escrow shard signs the external CPI.
4. Post-CPI, Audren checks exact vault balance delta `>= min_out` and immediately shields proceeds into a fresh note commitment.

## 4. First-Class Proof Permissions (`audren-permission/v1`) & Neutral Integration

- **Proof Permissions:** Separates snapshot time, proof validity (`proofTtlSec`), and permission duration (`validFromSec..validUntilSec`) across all 10 modes (one-time, expiring, scheduled, historical as-of slot, recurring, limited uses, recipient-specific, purpose-specific, revocable, ongoing) via domain-separated Mode 3 challenges (`audren/pq/disclose_perm/v1|`) with `0` Solana transactions per check, zero viewing-key exposure, and independent on-chain `PoolState` + `SysvarC1ock` RPC verification (no Gateway required).
- **Neutral Solana Protocol:** Neither Audren’s SDKs nor any Gateway are ever required. Any wallet, backend, or Solana program can read `AUDRPOOL` / `AUDRLEDG` / `AUDRKEMP` directly via standard RPC and encode raw `0x01..=0x16` instructions straight from [`idl/audren.codama.json`](../idl/audren.codama.json), [`idl/audren.anchor.json`](../idl/audren.anchor.json), [`docs/WIRE_STABILITY.md`](WIRE_STABILITY.md), and canonical field offsets in [`crates/audren-core/src/lib.rs`](../crates/audren-core/src/lib.rs).

## 5. Complete Instruction & Account Register

See [`idl/audren.codama.json`](../idl/audren.codama.json) and [`crates/audren-core/src/lib.rs`](../crates/audren-core/src/lib.rs) for byte-exact offsets of all 9 `AUDR*` accounts and all 22 instructions (`0x01..=0x16`).
