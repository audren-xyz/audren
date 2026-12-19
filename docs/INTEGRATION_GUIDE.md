# Audren Developer Integration Guide

Audren is a **neutral protocol**: integrate using our official Apache-2.0 SDKs (**TypeScript `@audren-xyz/sdk@1.15.1`**, **Rust `audren-client`**, **`#![no_std]` `audren-cpi`**, **Swift `AudrenSDK`**, **Kotlin `xyz.audren.sdk`**), OR build raw Solana instructions directly from `idl/audren.codama.json` / `idl/audren.anchor.json` with zero SDK or Gateway dependency.

---

## 1. TypeScript Quickstart (`@audren-xyz/sdk@1.15.1`)

```bash
npm install @audren-xyz/sdk
```

```ts
import {
  ASSET_KIND,
  AudrenLedgerState,
  AudrenWallet,
  SolanaRpcClient,
  deriveAssetId,
  ixDepositMasp,
  sealSelfBackupRandom,
} from "@audren-xyz/sdk";

// 1. Derive deterministic Audren wallet from a 32-byte seed
const seed = crypto.getRandomValues(new Uint8Array(32));
const wallet = AudrenWallet.fromSeed(seed);
console.log("Shareable address:", wallet.fullAddress());

// 2. Sync Epoch 0 purely from Solana RPC via getMultipleAccounts (zero indexer)
const rpc = new SolanaRpcClient("https://api.mainnet-beta.solana.com");
const ledger = await AudrenLedgerState.syncFromRpc(rpc, { epoch: 0 });
const { unspent, incomingChannels } = wallet.recoverFromLedger(ledger);

// 3. Shield Native SOL (single Solana transaction, <= 1 hash)
const solAssetId = deriveAssetId(new Uint8Array(32));
const sb = sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, 100_000_000n, solAssetId);
const depositIx = ixDepositMasp({
  depositor: payerPubkey,
  epoch: 0,
  assetKind: ASSET_KIND.NATIVE_SOL,
  grossAmount: 100_000_000n,
  ownerPk: wallet.ownerPk,
  rho: sb.rho,
  leafPageId: ledger.pool.nextSeq >>> 8,
  sb55: { viewTag: sb.viewTag, backup55: sb.backup55, memoPageId: ledger.config.activeMemoPage },
});
```

---

## 2. Browser & Node WASM Prover

```ts
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";
import { SPEND_FLAGS, SUITE_1IN_UNION, computeSpendCtx } from "@audren-xyz/sdk";

const prover = await AudrenWasmProver.fromUrl("/wasm/audren_prover.wasm");
const domainCtx = computeSpendCtx({
  epoch: 0,
  suiteId: SUITE_1IN_UNION,
  flags: SPEND_FLAGS.HAS_CHG | SPEND_FLAGS.HAS_BOB | SPEND_FLAGS.HAS_SB55 | SPEND_FLAGS.HAS_BOB_XWING,
  targetSeq: ledger.pool.nextSeq,
  pubAmount: 0n,
  relayerFee: 0n,
  sb55: { viewTag: chg.viewTag, backup55: chg.backup55 },
  bobXwing: mail.mail1166,
});

const result = prover.proveSpend({
  suiteId: SUITE_1IN_UNION, // zero-conjecture 1-in (~15.1 KB, no proving key)
  forestRoots: ledger.forest.forestRoots(),
  forestBasePos: ledger.forest.forestBasePos(),
  domainCtx,
  in1: ledger.forest.witnessFor(wallet.spendSk, wallet.nk, note.rho, note.amount, note.assetId, note.globalPos),
  chgOwnerPk: wallet.ownerPk,
  chgRho: chg.rho,
  chgAmount: chgAmt,
  hasChg: true,
  bobOwnerPk: bobPk,
  bobRho: mail.rho,
  bobAmount: payAmt,
  hasBob: true,
});
```

> **Mandatory Compute Budget for On-Chain ZK Verification:** Every transaction invoking `0x04 SpendMasp`, `0x05 ExecViaEscrowMasp`, `0x0D OpenDefiEscrow`, `0x13 StartResumableSpend`, or `0x14 FinishResumableSpend` MUST set **`heapSize: 262_144` (`256 KiB`)** (`computeUnitLimit: 1_400_000` for single-stage / `1_300_000` TX A / `950_000` TX B). Pass `config: { computeUnitLimit: 1_400_000, heapSize: 262_144 }` explicitly to `rpc.sendAndConfirmV1` (`audren-gateway/v1` sets both automatically when relaying).

For non-blocking browser UIs, import the Web Worker client from `@audren-xyz/sdk/worker`.

---

## 3. First-Contact Stealth Mail, 55 B Contact Channels & 3-Tier Viewing Keys

1. **First payment to `@bob`:** Resolve Bob's `X-Wing` public key from his `audpq1…` address or on-chain `StealthDir` (`0x06 RegisterStealthDir`), call `sendStealthXwingRandom(bob.ownerPk, bob.xwingPk, amount, assetId, "INV-1001")`, and attach `bobXwing: sent.mail1166` (`1,166 B`, carrying an encrypted 88-bit `inv_ref`).
2. **Repeat payments to `@bob`:** Persist `sent.channel` (a `ContactChannel` instance) and call `channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, amount, assetId, "INV-1002")` (`55 B` memo + `24-bit` view tag + encrypted `inv_ref` at `$0` extra rent — **`~83%` lower amortized memo page rent** under default Gateway page assumptions than a fresh handshake). Call `channel.rotate()` whenever you want to advance forward-secure epochs.
3. **Zero-Indexer Recovery & 3-Tier Keys:** On any fresh device, `wallet.recoverFromLedger(ledger)` (or `scanLedgerWithFvk(wallet.exportFvk(), ledger)` for watch-only balance tracking without `spendSk`, or `scanLedgerWithIvk(wallet.exportIvk(), ledger)` for merchant incoming detection) scans `CompactMemoPage` (skipping `99.999994%` of non-matching memos via 24-bit view tags) and `CiphertextPage`, automatically decrypting incoming X-Wing mails, discovering Contact Channels, and reconstructing all unspent notes.

---

## 4. Everyday 1,024-Tap Spending Cards

- **Create:** `ixInitSpendingCard` (`0x0C`) creates a `288 B` `CardAccount` (`AUDRCRD1`) PDA (and canonical `card_ata` PDA for SPL/Token-2022 assets).
- **Tap to Pay (single Solana transaction, `0.157 ms` WASM):** Call `await card.signTapPersisted({ cardPda, recipient, relayer, amount, fee, flags, expirySlot, persistNextTap })` and submit `ixCardPay` (`0x0F`).
- **Cold-Seed Reclaim:** Call `card.signReclaim(cardPda, reclaimDest)` and submit `ixCardReclaim` (`0x11 mode=0`, `576 B`) — works purely from your 32-byte recovery seed even if your phone is lost, returning remaining funds to `reclaimDest` and excess rent while shrinking the PDA to a permanent `16 B` `AUDRCDCL` tombstone.

---

## 5. Private DeFi CPI (`0x05` 1-Step & `0x0D`/`0x0E` 2-TX Heavy-DeFi Ticket)

Use `AudrenSwapRouter` (`jupiter`, `dflow`, `okx`, `titan`, `bedrock`, `bloxroute`) for executable DEX routing or the `KaminoPrivateClient` planning helper (`planPrivateVaultDeposit`) alongside:
- **`0x0D OpenDefiEscrow`** (TX 1: verifies ZK proof with `256 KiB` heap frame, locks ephemeral `audren_esca` PDA + `146 B` `DefiRecBundle` cold recovery)
- **`0x0E SettleDefiEscrow`** (TX 2: executes router CPI with **`~1.33M CU` free** for up to `64` router accounts, re-shields swap output + any leftover input privately with zero dust — or call `mode=1` permissionlessly after `expirySlot` for a full private refund!).

---

## 6. Zero-TX Proof Permissions (`audren-permission/v2`)

Use `WalletPermissionController` (`approveGrant`, `answerRequest`, `revokeGrant`) and `PermissionProofVerifier` (`registerGrant`, `issueRequest`, `verifyPresentation`) to generate and verify recipient-bound, purpose-bound, expiring, cadence-limited, revocable threshold proofs (`>= $X` unspent against live `MaspPool` + `ImtShard` state) in **0 Solana transactions** without ever exposing your spending key or permanent viewing key.

---

## 7. On-Chain Program CPI (`#![no_std]` `audren-cpi`)

Solana programs can invoke `cpi_deposit_sol` and `cpi_deposit_token` directly from `#![no_std]` Pinocchio programs via `crates/audren-cpi` (plus pure `--no-default-features` wire encoders for `DepositMasp`, `RegisterAssetVault`, `InitLeafPage`, `InitCompactMemoPage`, `InitCiphertextPage`, and `InitSpendingCard`, verified E2E via `tests/mock-cpi-caller/`). See [`audren-xyz/examples`](https://github.com/audren-xyz/examples) for full runnable Rust, TypeScript, Swift, and Kotlin projects.
