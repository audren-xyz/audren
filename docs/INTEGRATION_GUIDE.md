# Audren Developer Integration Guide

Audren is a **neutral protocol**: integrate using our official Apache-2.0 SDKs (**TypeScript `@audren-xyz/sdk@1.14.1`**, **Rust `audren-client`**, **`#![no_std]` `audren-cpi`**, **Swift `AudrenSDK`**, **Kotlin `xyz.audren.sdk`**), OR build raw Solana instructions directly from `idl/audren.codama.json` / `idl/audren.anchor.json` with zero SDK or Gateway dependency.

---

## 1. TypeScript Quickstart (`@audren-xyz/sdk@1.14.1`)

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

// 1. Derive deterministic post-quantum wallet from a 32-byte seed
const seed = crypto.getRandomValues(new Uint8Array(32));
const wallet = AudrenWallet.fromSeed(seed);
console.log("Full X-Wing address:", wallet.fullAddress());

// 2. Sync Epoch 0 purely from Solana RPC via getMultipleAccounts (zero indexer!)
const rpc = new SolanaRpcClient("https://api.mainnet-beta.solana.com");
const ledger = await AudrenLedgerState.fetchVerifiedFromRpc({ rpc, epoch: 0 });
const { unspent, discoveredChannels } = wallet.recoverFromLedger(ledger);

// 3. Shield Native SOL (1 TX today, O(1) <= 1-hash)
const solAssetId = deriveAssetId(new Uint8Array(32));
const sb = sealSelfBackupRandom(wallet.spendSk, wallet.ownerPk, 100_000_000n, solAssetId);
const depositIx = ixDepositMasp({
  depositor: payerPubkey,
  epoch: 0,
  assetKind: ASSET_KIND.NATIVE_SOL,
  grossAmount: 100_000_000n,
  ownerPk: wallet.ownerPk,
  rho: sb.rho,
  leafPageId: ledger.pool.nextSeq >>> 8,
  sb44: { viewTag: sb.viewTag, backup44: sb.backup44, memoPageId: ledger.config.activeMemoPage },
});
```

---

## 2. Browser & Node WASM Prover (`0 B` Proving Key)

```ts
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";
import { SUITE_1IN_UNION, computeSpendDomainCtx } from "@audren-xyz/sdk";

const prover = await AudrenWasmProver.fromUrl("/wasm/audren_prover.wasm");
const result = prover.proveSpend({
  suiteId: SUITE_1IN_UNION, // zero-conjecture default (~15.0 KB, 0 B setup)
  spendSk: wallet.spendSk,
  inNote1: note,
  forestProof1: ledger.forest.prove(note.globalPos),
  imtWitness1: ledger.imt.prepareInsert(note.nf).witness,
  outChg: { ownerPk: wallet.ownerPk, amount: chgAmt, rho: chg.rho, assetId },
  outBob: { ownerPk: bobPk, amount: payAmt, rho: mail.rho, assetId },
  pubAmount: 0n,
  relayerFee: 0n,
  domainCtx,
});
```

For non-blocking browser UIs, import the Web Worker client from `@audren-xyz/sdk/worker`.

---

## 3. Hybrid PQ First-Contact Mail & 44 B Contact Channels

1. **First payment to `@bob`:** Resolve Bob's `X-Wing` public key from his `audpq1…` address or on-chain `StealthDir` (`0x06 RegisterStealthDir`), call `sealXwingMailRandom(bob.xwingPk, bob.ownerPk, amount, assetId)`, and attach `bobXwing` (`1,155 B`).
2. **Repeat payments to `@bob`:** Construct `new ContactChannel(bob.ownerPk, mail.chKey, 0)` and call `channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, amount, assetId)` (`44 B` memo + `24-bit` view tag — **> 85% cheaper** than a fresh handshake). Call `channel.rotate()` to advance forward-secure epochs.
3. **Zero-Indexer Recovery:** On any fresh device, `wallet.recoverFromLedger(ledger)` scans `CompactMemoPage` (skipping `99.999994%` of non-matching memos via 24-bit view tags) and `CiphertextPage`, automatically decrypting incoming X-Wing mails, discovering Contact Channels, and reconstructing all unspent notes.

---

## 4. Everyday 1,024-Tap PQ Spending Cards (`1 TX` Today)

- **Create:** `ixInitSpendingCard` (`0x0C`) creates a `288 B` `SpendingCard` PDA (and canonical `card_ata` PDA for SPL/Token-2022 assets).
- **Tap to Pay (`1 TX` today, `0.157 ms` WASM):** Call `card.signPay(...)` and submit `ixCardPay` (`0x0F`).
- **Cold-Seed Reclaim:** Call `card.signColdReclaim(cardPda)` and submit `ixCardReclaim` (`0x11 mode=0`, `576 B`) — works purely from your 32-byte recovery seed even if your phone is lost, reclaiming all remaining funds + rent and shrinking the PDA to a permanent `16 B` `AUDRCDCL` tombstone.

---

## 5. Private DeFi CPI (`0x05` 1-Step & `0x0D`/`0x0E` 2-TX Heavy-DeFi Ticket)

Use `AudrenSwapRouter` (`jupiter`, `dflow`, `okx`, `titan`, `bedrock`, `bloxroute`) or `KaminoPrivateClient` to build router accounts and call:
- **`0x0D OpenDefiEscrow`** (TX 1: verifies ZK proof, locks ephemeral `audren_esca` PDA + `146 B` `DefiRecBundle` cold recovery)
- **`0x0E SettleDefiEscrow`** (TX 2: executes router CPI with **`~1.33M CU` free** for up to `64` router accounts, re-shields swap output + any leftover input privately with zero dust — or call `mode=1` permissionlessly after `expirySlot` for a full private refund!).

---

## 6. Zero-TX Proof Permissions (`audren-permission/v2`)

Use `createPermissionProof` and `verifyPermissionProof` to generate recipient-bound, purpose-bound, expiring, cadence-limited, revocable threshold proofs (`>= $X` unspent against live `MaspPool` + `ImtShard` state) in **0 Solana transactions** without ever exposing your spending key or permanent viewing key.

---

## 7. On-Chain Program CPI (`#![no_std]` `audren-cpi`)

Solana programs can invoke `DepositMasp`, `SpendMasp`, `RegisterAssetVault`, `InitLeafPage`, and `CardPay` directly from `#![no_std]` Pinocchio/Anchor programs via `crates/audren-cpi` (verified E2E via `tests/mock-cpi-caller/`). See [`audren-xyz/examples`](https://github.com/audren-xyz/examples) for full runnable Rust, TypeScript, Swift, and Kotlin projects.
