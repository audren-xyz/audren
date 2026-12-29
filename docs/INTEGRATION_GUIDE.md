# Audren Developer Integration Guide

Audren is a **neutral protocol**: integrate using our official Apache-2.0 SDKs (**TypeScript `@audren-xyz/sdk@1.26.0`**, **Rust `audren-client`**, **`#![no_std]` `audren-cpi`**, **Swift `AudrenSDK`**, **Kotlin `xyz.audren.sdk`**), OR build raw Solana instructions directly from `idl/audren.codama.json` / `idl/audren.anchor.json` with zero SDK or Gateway dependency.

---

## 0. SDK & Integration Capability Matrix

| Surface / Capability | Status | Transport / Scope |
|---|---|---|
| TypeScript `@audren-xyz/sdk@1.26.0` | **Full SDK** | Built-in `SolanaRpcClient` (`gMA` sync), one-call `recoverWalletPortfolio` (Vault + Cards + Claim Links + Open DeFi Escrows + Contacts), Scoped Single-TX View Keys (`audtx1…`) + `verifyAudrenDisclosure`, WASM prover (`/prover`, `/worker`), all 22 ix builders (incl. `validUntilSlot` proof expiry), multi-aggregator `AudrenSwapRouter` + `checkDefiSettlementTxFit` + Kamino/Jupiter Lend helpers, cluster-scoped seed-recoverable Claim Links, Multi-TX Disclosure Bundles, Cards, Permissions, optional Gateway client (`GET /v1/ledger/pages`) |
| Rust `audren-client` | **Native SDK** | Native prover, wallet & outgoing-channel recovery, 3-tier keys, Spending Card matching over the full configuration & cold reclaim from the seed, local DeFi ticket matching (`match_defi_tickets`) & ix builders (`0x05`/`0x0D`/`0x0E`), Permissions, LiteSVM E2E (caller supplies RPC transport) |
| `#![no_std]` `audren-cpi` | **Inbound CPI SDK** | On-chain Solana program CPI (`cpi_deposit_sol`, `cpi_deposit_token`) + `--no-default-features` wire encoders |
| Swift `AudrenSDK` & Kotlin `xyz.audren.sdk` | **Native Mobile SDKs** | UniFFI native wallet, local proving, Card matching over the full configuration & cold reclaim from the seed (`audrenCardSignColdReclaim`), outbound Claim Link scanning, local DeFi ticket matching (`audrenMatchDefiTickets`), Channels, authenticated ledger recovery from **caller-supplied account data** with persisted `floors` and typed read errors, and Mode 3 verification against the relying party's own `FfiGrantExpectations` |
| Raw Solana + Codama/Anchor IDLs | **Zero-SDK Protocol Path** | Direct RPC + PDA derivation + wire encoding for any instruction (see Section 9; private spends require a compatible prover) |
| Private DeFi Escrow (`0x05`, `0x0D`/`0x0E`, `0x12`) | **General Protocol Primitive** | Works with any escrow-compatible SPL/Token-2022 Solana program, aggregator, DEX, or vault (Native SOL wraps to WSOL) |
| `AudrenSwapRouter` (TypeScript) | **Executable Multi-Aggregator Router** | Live executable quote + CPI instruction builders + `'auto'` parallel racing across **Jupiter**, **bloXroute (Blox)**, **Titan**, **DFlow**, **OKX** (WebCrypto HMAC-SHA256), **Bedrock**, and `customAdapters` |
| `KaminoPrivateClient` & `JupiterLendPrivateClient` (TypeScript) | **Optional Lending / Yield Examples** | Kamino `KLend` 12-account Direct Escrow CPI (`depositReserveLiquidity` / `redeemReserveCollateral`), Kamino `KVault` planning metadata & Jupiter Lend Earn (`USDC <-> jlUSDC`) 2-Step Seed-Derived Disposable Signer flows, plus generic `planArbitraryEscrowCpi` / `planEphemeralSignerDefi` |

---

## 1. TypeScript Quickstart (`@audren-xyz/sdk@1.26.0`)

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
const payerPubkey = "<YOUR_SOLANA_WALLET_BASE58>";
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
// Sign and submit `depositIx` via your wallet or `rpc.sendAndConfirmV1(...)`, then re-sync before spending.
```

Every `ix*` builder returns plain data, `{ programId, keys, data }` (`ixInitSpendingCard` and `ixStartResumableSpend` return it as `.instruction`, next to the addresses they open), so it fits the Solana client your app already uses:

```ts
// @solana/kit
import { AccountRole, address } from "@solana/kit";
const kitIx = {
  programAddress: address(depositIx.programId),
  accounts: depositIx.keys.map((k) => ({
    address: address(k.pubkey),
    role: k.isSigner
      ? k.isWritable ? AccountRole.WRITABLE_SIGNER : AccountRole.READONLY_SIGNER
      : k.isWritable ? AccountRole.WRITABLE : AccountRole.READONLY,
  })),
  data: depositIx.data,
};

// @solana/web3.js
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
const web3Ix = new TransactionInstruction({
  programId: new PublicKey(depositIx.programId),
  keys: depositIx.keys.map((k) => ({ ...k, pubkey: new PublicKey(k.pubkey) })),
  data: Buffer.from(depositIx.data),
});
```

---

## 2. Browser & Node WASM Prover

```ts
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";
import {
  SPEND_FLAGS,
  SUITE_1IN_UNION,
  computeSpendCtx,
  sendStealthXwingRandom,
} from "@audren-xyz/sdk";

// Continuing after Section 1's deposit confirms on-chain (`wallet`, `rpc`, `solAssetId`, `sealSelfBackupRandom`):
const freshLedger = await AudrenLedgerState.syncFromRpc(rpc, { epoch: 0 });
const { unspent: freshUnspent } = wallet.recoverFromLedger(freshLedger);
const payAmt = 50_000_000n;
const note = freshUnspent.find(
  (n) => n.assetId[0] === solAssetId[0] && n.assetId[1] === solAssetId[1] && n.amount > payAmt,
);
if (!note) {
  throw new Error("Submit and confirm Section 1's deposit transaction on-chain before proving a spend.");
}
const chgAmt = note.amount - payAmt;
const bob = AudrenWallet.fromSeed(crypto.getRandomValues(new Uint8Array(32))); // replace with recipient's audpq1… keys
const bobPk = bob.ownerPk;
const chg = sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, chgAmt, solAssetId);
const mail = sendStealthXwingRandom(bobPk, bob.xwingPk, payAmt, solAssetId);

// Browser: fetch("/wasm/audren_prover.wasm") via fromUrl(...)
// Node.js: AudrenWasmProver.fromBytes(readFileSync(wasmPath))
// Cloudflare Workers: AudrenWasmProver.fromModule(wasmModule) (static .wasm import)
const prover = await AudrenWasmProver.fromUrl("/wasm/audren_prover.wasm");
const domainCtx = computeSpendCtx({
  epoch: 0,
  suiteId: SUITE_1IN_UNION,
  flags: SPEND_FLAGS.HAS_CHG | SPEND_FLAGS.HAS_BOB | SPEND_FLAGS.HAS_SB55 | SPEND_FLAGS.HAS_BOB_XWING,
  targetSeq: freshLedger.pool.nextSeq,
  pubAmount: 0n,
  relayerFee: 0n,
  sb55: { viewTag: chg.viewTag, backup55: chg.backup55 },
  bobXwing: mail.mail1166,
});

const result = prover.proveSpend({
  suiteId: SUITE_1IN_UNION, // zero-conjecture 1-in (~15.1 KB, no proving key)
  forestRoots: freshLedger.forest.forestRoots(),
  forestBasePos: freshLedger.forest.forestBasePos(),
  domainCtx,
  in1: freshLedger.forest.witnessFor(wallet.spendSk, wallet.nk, note.rho, note.amount, note.assetId, note.globalPos),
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

1. **First payment to `@bob`:** Resolve Bob's `X-Wing` public key from his `audpq1…` address or on-chain `StealthDir` (`0x06 RegisterStealthDir`), call `sendStealthXwingSeedRecoverable(wallet.masterSeed, bob.ownerPk, bob.xwingPk, amount, assetId, ledger, { cluster: "mainnet-beta", invRef: "INV-1001", minChannelIndex })` (strictly scoped to `(programId, cluster, epoch)` — persist `channelIndex + 1` as the next `minChannelIndex` before proving/broadcasting; the index chosen is never below that floor and never fills a gap below the highest index seen on chain, so a timed-out or withheld send can never reuse a ChaCha20-Poly1305 `(key, nonce)`; or use `sendStealthXwingRandom(...)` for non-deterministic ephemeral handshakes), and attach `bobXwing: sent.mail1166` (`1,166 B`, carrying an encrypted 88-bit `inv_ref`).
2. **Repeat payments to `@bob`:** Persist `sent.channel` (a `ContactChannel` instance) once the first payment has confirmed: Bob learns the channel key from that first message, so nobody can read a payment on a channel whose first message is not in the pool. Or recover it on any device purely from seed via `recoverOutgoingContactChannel(wallet.masterSeed, bob.ownerPk, bob.xwingPk, ledger, { cluster: "mainnet-beta" })`, which finds only channels the pool holds and returns the newest. Pay on it only when its `recipientCanFollow` is `true`, else make a new first contact: Bob's scan would not reach the payment. Its `earlierChannels` hold the payments on the ones before it, so a history of your payments to Bob needs both; `newestOnly: true` skips them when you only prepare a payment. Two things keep that history from being a statement of account: Bob holds the channel key too and can add entries you never paid (`createdBy: "either_side"`), and a payment made after more than `maxRotations` (default `128`) skipped rotations is missing from it, also when `complete` is `true`. Compare it with your own records. Then call `channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, amount, assetId, "INV-1002")` (`55 B` memo + `24-bit` view tag + encrypted `inv_ref` at `$0` extra rent — **`~83%` lower amortized memo page rent** under default Gateway page assumptions than a fresh handshake). `channel.rotate()` replaces the channel key with a one-way hash of itself, and your app must call it: nothing rotates a channel automatically. Rotation protects earlier payments only; a leaked channel key opens every later payment, so start a new channel if a key leaks. Recipients look `64` rotations past the last payment they found (`DEFAULT_CHANNEL_ROTATION_GAP`), and never past rotation `MAX_CHANNEL_ROTATIONS` (`1,024`). So rotate at most once per confirmed payment, and beyond rotation 1,024 pay with a new first contact.
3. **Zero-Indexer Recovery & 3-Tier Keys:** On any fresh device, `wallet.recoverFromLedger(ledger)` (or `scanLedgerWithFvk(wallet.exportFvk(), ledger)` for watch-only tracking without `spendSk`, which returns swap outputs and refunds with `commitmentAuthenticated: false` and leaves them out of `unspent`, or `scanLedgerWithIvk(wallet.exportIvk(), ledger)` for merchant incoming detection) scans `CompactMemoPage` (skipping `99.999994%` of non-matching memos via 24-bit view tags) and `CiphertextPage`, automatically decrypting incoming X-Wing mails, discovering incoming Contact Channels, and reconstructing all unspent notes. Anyone can add memos to the pool, so the search for repeat payments stops after 8,388,608 checks; the result then says `channelScan.complete: false`, and calling again with the same wallet or key object continues where it stopped (`maxChannelChecks` sets the limit, `Infinity` removes it).

### 3b. One-Call Portfolio Recovery (Vault + Cards + Claim Links + Open DeFi Escrows)

Apps never have to stitch together five recovery loops or require a Gateway or indexer. Call **`recoverWalletPortfolio`** with ONLY a 32-byte seed (or `AudrenWallet`) and any Solana RPC (note: Vault notes, Claim Links, and `cardMode: "gma"` Card discovery use pure `getMultipleAccounts`, whereas unrestricted `cardMode: "gpa"` and open DeFi ticket discovery rely on `getProgramAccounts` and surface explicit warnings if an RPC disables `gPA`):

```ts
import { AudrenWallet, SolanaRpcClient, recoverWalletPortfolio } from "@audren-xyz/sdk";

const rpc = new SolanaRpcClient("https://api.mainnet-beta.solana.com");
const portfolio = await recoverWalletPortfolio(wallet, rpc, {
  cluster: "mainnet-beta",
  ownerPubkey, // optional: verifies registered aud1… StealthDir; also needed to look Cards up by address (cardMode: "gma")
  // gatewayClient, // optional: loads public pages via GET /v1/ledger/pages; verified against RPC roots & PoolConfig rolling SHA-256 heads (§7b)
});

portfolio.vault.balancesByAsset;   // exact bigint totals across SOL, SPL & Token-2022, each named after the mint in its on-chain vault (+ incomingChannels)
portfolio.cards.active;            // active Spending Cards #0..255 (with cardMode: "gma", 16 numbers per call from startCardNonce)
portfolio.claimLinks.claimable;    // unclaimed seed-derived Claim Links (bearer SelfBackup memos) + nextUnusedIndex
portfolio.openDefiEscrows;         // open/expired 2-TX DeFi tickets (AUDRTKT1) matched locally via gPA (no nullifier is sent to the RPC)
portfolio.stealthDir;              // optional registered aud1… short address status ("matched" | "mismatched" | "none" | "unavailable")
portfolio.warnings;                // show these: anything that could not be read, confirmed or searched to the end
```

Every piece is also exported individually (`discoverSpendingCards`, `findNextUnusedCardNonce`, `scanSenderBearerLinks`, `discoverOpenDefiEscrows`, `recoverOutgoingContactChannel`, `syncLedgerFromGateway`) — and every derivation is documented below so zero-SDK apps can implement the exact same discovery directly against Solana RPC. Pass `{ rpc }` to `syncLedgerFromGateway` so that Gateway pages are checked against roots read from your own RPC (without `rpc`, pages are only self-consistent with the Gateway's own `MaspPool`). §7b lists what that check covers.

---

## 4. Everyday 1,024-Tap Spending Cards

- **Create:** `ixInitSpendingCard` (`0x0C`) creates a `288 B` `CardAccount` (`AUDRCRD1`) PDA (and canonical `card_ata` PDA for SPL/Token-2022 assets). The account stores `reclaim_dest` in plain form, so a card that reclaims to your main wallet is publicly linked to that wallet.
- **Tap to Pay (single Solana transaction, `0.157 ms` WASM):** Call `await card.signTapPersisted({ cardPda, recipient, relayer, amount, fee, flags, expirySlot, persistNextTap })` and submit `ixCardPay` (`0x0F`). Note the strict on-chain relayer rule: pass the all-zero pubkey (`11111111111111111111111111111111` / `[0u8; 32]`) as `relayer` when `fee == 0n && (flags & CARD_FLAGS.BIND_PAYER) === 0`, and never combine `CARD_FLAGS.BIND_PAYER` with `fee > 0n`.
- **1-TX Everyday Card Swap & Atomic Re-Shield (`0x12 CardSwap`, SPL/Token-2022 cards only, `~1.26M–1.34M CU` free):** Swap SPL/Token-2022 card balances directly through any compatible Solana DEX router via `ixCardSwap` (`0x12`, up to `64` router accounts; Native SOL cards `asset_kind == 0` are rejected). Instruction data is `926 B` fixed header + `router_ix_data` + a conditional **`100 B` trailer** (`[n_router(1), epoch(4), owner_pk(32), rho(32), defi_nonce(12), vt_dst(3), mask_dst(16)]`) when `CARD_FLAGS.RE_SHIELD` (`0x04`) is set alongside `reShield: { epoch, ownerPk, rho, defiNonce, viewTag, mask16, leafPageId, memoPageId }` (signing over `computeCardSwapReshieldDst(...)` as `dstAta` and appending `6–7` MASP tail accounts `[masp_pool(W), root_hist(W), pool_config(W), dst_asset_vault(W), leaf_page(W), memo_page(W), (deposit_attester(S))?]`). When `0x04` is set, the pool must be live (`PoolConfig.paused == PAUSE_LIVE`), `dst_ata` (`accounts[3]`) must equal canonical `dst_vault_ata`, and the verified post-CPI balance delta is atomically shielded into `MaspPool` + `MEMO_FLAG.DEFI_DST` (`flags = 2`) in **one single transaction**—recoverable purely from the wallet's 32-byte cold seed. When relaying `0x12` through a Gateway (`POST /v1/relay/card`), pass an explicit `computeUnitLimit` (e.g. `1_400_000`) for multi-hop DEX routes because `POST /v1/relay/card` defaults to `300_000 CU` (and relays `0x12` fee-free against the Card's 100/day free tap cap without auto-opening full ledger pages or ATAs).
- **Cold-Seed Reclaim & Optional Atomic Replacement:** Call `DiscoveredSpendingCard.signColdReclaim()` (or `card.signReclaim(cardPda, reclaimDest)` on a card from `deriveSpendingCard`; both refuse a look-alike card, the low-level `signCardColdReclaim` cannot) to produce the deterministic `576 B` cold-seed signature and submit `ixCardReclaim` (`0x11 mode=0`, `578 B` instruction data; payer-agnostic signature; proceeds always route strictly to immutable `reclaimDest`) — works purely from your 32-byte recovery seed even if your phone is lost, shrinking the PDA to a permanent `16 B` `AUDRCDCL` tombstone (for SOL, remaining balance + excess PDA rent return to `reclaimDest`; for SPL/Token-2022, remaining token proceeds return to `reclaimDest` minus applicable Token-2022 transfer fees while the ATA and Card PDA rent refunds to the reclaim instruction payer `accounts[0]`). SOL that reaches a Card after it was closed is not lost: anyone can submit `ixCardSweepClosed` (`0x11 mode=2`), which pays only the Card's own `reclaimDest`. It needs program `v1.3.0` or later ([WIRE_STABILITY.md](WIRE_STABILITY.md) section 4). Restored or multi-device cards are reclaim-only to prevent WOTS+ leaf reuse; callers can optionally compose `[0x11 CardReclaim(mode=0), 0x0C InitSpendingCard(fresh_nonce)]` in one transaction (`findNextFreshCardNonce` searches `0..255` skipping both active cards and tombstones).

---

## 5. Composable Private DeFi CPI (`0x05` 1-Step & `0x0D`/`0x0E` 2-TX Heavy-DeFi Ticket)

Audren's outbound escrow CPI is **protocol-neutral** — your application chooses any escrow-compatible Solana program, DEX, aggregator, or vault (SPL or compatible Token-2022; wrap Native SOL to WSOL before invoking token escrows):
- **`0x0D OpenDefiEscrow`** (TX 1: verifies ZK proof with `256 KiB` heap frame, locks ephemeral `audren_esca` PDA + `146 B` `DefiRecBundle` cold recovery). Ensure the epoch has at least 3 note slots remaining before epoch capacity (`889,192,448`) for change on open plus swap output and any leftover refund on settlement, and — for Token-2022 mints with transfer fees — ensure `swapInAmount` remains positive after both transfer-fee hops (Vault → escrow under the opening fee schedule, then escrow → Vault under the fee schedule active at refund time, including any scheduled epoch fee change).
- **`0x0E SettleDefiEscrow`** (TX 2: executes your chosen router/program CPI with **`~1.3M CU` free** for up to `64` router accounts, re-shields swap output + any leftover input privately with zero dust — or, after `expirySlot`, `mode=1` returns the escrowed input to your Vault. Anyone can send that refund and only the owner receives it: the note's owner is fixed by the proof that opened the ticket, and the instruction names no recipient. Gateways send it automatically, normally within a few minutes of the expiry; the sender keeps the closed accounts' rent).
- **Vaults with a deposit attester:** Read `depositAttester` from the destination `AssetVault`. When it is not the zero key, pass it as `dstDepositAttester` to `ixExecViaEscrowMasp`, `ixOpenDefiEscrow` and `ixSettleDefiEscrow` (Rust: `with_dst_deposit_attester`) and collect its signature. When the source `AssetVault` has one and the swap may leave input over, pass that key as `srcDepositAttester` to `ixExecViaEscrowMasp` and `ixSettleDefiEscrow` (Rust: `with_src_deposit_attester`); a swap that uses its whole input does not need it. Without a signature it needs, the program answers `7148`. The timeout refund needs neither.

In TypeScript, `AudrenSwapRouter` provides executable CPI adapters, `'auto'` ranked executable fallback, and pre-prove `checkDefiSettlementTxFit` across **Jupiter**, **bloXroute (Blox)**, **Titan**, **DFlow**, **OKX** (WebCrypto HMAC-SHA256), **Bedrock**, and user-supplied `customAdapters`. Pass `rpc` to `planPrivateSwap` so that a route is tested before you open the ticket (see “Swap routes” in section 7b). For lending & yield optionality, `KaminoPrivateClient` provides exact 12-account `KLend` Direct Escrow CPI builders (`buildDirectEscrowSupply`, `buildDirectEscrowRedeem`, `buildRefreshReserveInstruction` — readonly `owner`) alongside `KVault` planning metadata (`instructionsBuilt: false`), and `JupiterLendPrivateClient` validates live Jupiter Lend Earn (`USDC <-> jlUSDC`) instructions for Audren's **2-Step Seed-Derived Disposable Signer** sweep (`0x04 SpendMasp` -> Step A protocol IX -> read exact live share balance -> Step B `[optional ixRegisterAssetVault + 0x03 DepositMasp(exact) + CloseAccount]`, also exposed generically via `planArbitraryEscrowCpi`, `deriveDefiBurnerSigner`, and `planEphemeralSignerDefi`; note that burner address, target program, token pair, amounts, and timing remain public on Solana). In Rust, `audren-client` exposes the raw `0x05` / `0x0D` / `0x0E` instruction builders directly for any custom program.

---

## 6. Portable Bearer Claim Links (`audb1…`)

Fund a private bearer note that anyone with the link can claim directly into their own shielded Vault (Native SOL, Classic SPL, or compatible Token-2022):
- **Create (seed-recoverable — recommended):** `const created = createSenderBearerClaimLink(masterSeed, linkIndex, mint, { cluster, epoch })` derives a cluster- and epoch-scoped bearer wallet deterministically from your wallet seed (`recoverWalletPortfolio` and `scanSenderBearerLinks` rediscover unclaimed links automatically; a scan ends after 100 unused indices in a row, or later when `minNextIndex` names a higher index you handed out). Fund it via `sealBearerFundingMemo(created.wallet, amount, assetId)` attached to `0x04 SpendMasp` or `0x14 FinishResumableSpend` (`55 B` compact memo). Rust, Swift and Kotlin do the same with `seal_bearer_funding_memo` / `audrenSealBearerFundingMemo`. Never fund a link with the raw `rho` its record carries: without the memo neither the sender's scan nor the person who opens the link finds the note, and the scan hands out the same index again. For standalone one-off links outside your seed, use `createBearerClaimLink(mint)` and persist `created.link` before broadcasting.
- **Inspect & Redeem:** `inspectBearerClaimLink(linkOrUrl, ledger)` recovers all unspent bearer notes via direct `gMA` sync; spend them into the recipient's Vault using `created.wallet` via Gateway or direct self-pay.

---

## 7. Scoped Transaction View Keys (`audtx1…`), Audit Bundles & Zero-TX Proof Permissions

Start with **least privilege** whenever an auditor, accountant, counterparty, or venue needs to verify something about a shielded Vault—never share a permanent viewing key just to prove a single payment or temporary threshold:

1. **Scoped Single-TX View Key (`audtx1…` — 1 transaction only):**
   Encode any `PaymentReceiptEnvelope` into a pasteable BIP-350 Bech32m key (`encodeTxViewKey` in TS, `PaymentReceipt::encode_tx_view_key` in Rust, `audrenEncodeTxViewKey` in Swift/Kotlin) or a zero-server-leak URL fragment (`https://audren.xyz/demo/?mode=permissions&view=verify#verify=audtx1…`). Contains ONLY `(cluster, epoch, globalPos, amount, mint, ownerPk, rho, [invRef, txSignature, programId])` — **zero `spendSk` and zero `nk`**. Verifiers check it directly against Solana consensus via **2–4 direct RPC reads** (the `8,256 B` `LeafPage` PDA + the token's `AssetVault`, whose stored mint must be the receipt's + mint account metadata for non-SOL tokens + optional `StealthDir` if verifying a registered Solana recipient; no Gateway, no full-pool sync, and it still works after the note is spent). They do not learn your Vault balance, your private payments, or when funds are spent next. They do learn the Vault's `ownerPk`, which is the same in every receipt and which public deposits (`0x03`) publish with their amount, so they can tell that those belong to the same Vault. Note that `txSignature` is optional unverified metadata, and verification always pins `expectedProgramId` to canonical `DEFAULT_PROGRAM_ID` unless explicitly overridden.
2. **Multi-TX Audit Bundle (`audren-disclosure-bundle/v1` — chosen subset only):**
   Export up to `256` chosen receipts with `createSelectiveDisclosureBundle({ label, receipts })` and verify directly against Solana by batch-fetching only the unique `LeafPage` PDAs (up to `100` pages per `getMultipleAccounts` batch) plus the `AssetVault` and mint account of each token (`verifySelectiveDisclosureBundleOnChain`) with automatic duplicate-position & duplicate-commitment rejection and per-mint totals.
3. **Zero-TX Proof Permissions (`audren-permission/v2` — minimum balance without exact amount):**
   Use `WalletPermissionController` (`approveGrant`, `answerRequest`, `revokeGrant`) and `PermissionProofVerifier` (`registerGrant`, `issueRequest`, `verifyPresentation`, `verifyPresentationAgainstRpc`) to generate and verify recipient-bound, purpose-bound, expiring, cadence-limited, revocable threshold proofs (`>= $X` unspent against live `MaspPool` + `ImtShard` state) in **0 Solana transactions**. Each balance proof covers **at most `2` unspent notes** (`SUITE_1IN_UNION` for 1 note or `SUITE_2IN_UNION` for a 2-note sum; consolidate first if funds span 3+ notes). Protocol/SDK bounds: `MAX_DISCLOSURE_BUNDLE_RECEIPTS = 256`, `MAX_PROOF_ENVELOPE_BYTES = 256 KiB` (`262,144 B`), `MAX_OPEN_REQUESTS_PER_GRANT = 256`, and `DEFAULT_MAX_PROOF_TTL_SEC = 3,600 s` (1 hour). Off-chain selective disclosures and Mode 3 proofs stay available under both `PAUSE_SOFT` and `PAUSE_HARD`, as does permissionless `0x16 PinCheckpoint`.
   The relying party states its own terms: `registerGrant(grant, { mint, minAmount, recipient, purpose?, cluster?, programId?, epoch?, snapshotKind?, historicalSnapshot?, singleUse?, maxProofTtlSec? })` refuses (`PermissionGrantRejectedError`) any grant that names another program, cluster, pool, token or recipient, a lower threshold, a past snapshot the verifier did not ask for, reusable proofs, a proof lifetime above `maxProofTtlSec` (default one hour), or a `purpose` above 1,024 bytes. It also drops grants that have ended; `removeGrant` drops one without an end. Only requests the verifier issued itself (`issueRequest` / `registerIssuedRequest`) are accepted, and `verifyPresentation` takes the verifier's own current slot (`latestSlot`), against which proof expiry is judged, and the on-chain vault of the token (`assetVaults`, from `readAssetVaults`), because the proof names its token only by a 62-bit id; `verifyPresentationAgainstRpc` reads both itself. The pool, its nullifier shards and the clock must come from one moment, or a spent note and its change both count: use `fetchFinalizedPoolSnapshot`, which needs an RPC client with `getMultipleAccountsRich` (`SolanaRpcClient` has it). A verdict holds at `verified.snapshotSlot` and says nothing about spends after it; a live snapshot more than `DEFAULT_MAX_SNAPSHOT_AGE_SLOTS = 3,000` slots old is refused unless you pass another `maxSnapshotAgeSlots`. A verifier object remembers which proofs it accepted. If you run several or restart, insert the verdict's `useKeys` in one transaction into a shared table with a unique key before you grant anything, treat an existing key as already used, and load the stored keys with `registerUsed` on start. A successful verdict returns `verified` — the exact cluster, program, token, threshold, recipient, snapshot slot and `scopeId` that were proven. The wallet chooses the scope, so if you use scopes, pass `expectedScopeId`. Rust (`PermissionProofVerifier::register_grant(grant, &GrantExpectations)`, `register_issued_request`, `verify_presentation`) and the mobile SDKs (`audrenVerifyMode3Presentation(expectations: …)`) apply the same rules. A proof can only be verified for a note whose nullifier shard account already exists on chain: a missing shard account is a rejection, never an empty shard. The use keys are the same in every SDK: Rust returns `use_keys` and takes them back with `register_used`; the mobile call keeps no state, returns `useKeys` and takes the stored ones as `usedKeys`.
4. **One-Front-Door Auditor Verifier (`verifyAudrenDisclosure`):**
   Accepts ANY Audren disclosure (`audtx1…`, `#verify=audtx1…`, `PaymentReceiptEnvelope` JSON, `SelectiveDisclosureBundle` JSON, `audivk1…`, or `audfvk1…`) and verifies it directly against Solana RPC with zero mode-picking, default `DEFAULT_PROGRAM_ID` pinning, and zero Gateway dependency:
   ```ts
   import { SolanaRpcClient, verifyAudrenDisclosure } from "@audren-xyz/sdk";

   const rpc = new SolanaRpcClient("https://api.mainnet-beta.solana.com");
   const verdict = await verifyAudrenDisclosure(pastedKeyOrBundle, rpc, {
     expectedRecipientAddress: merchantAudAddress, // recommended: checks that the payment or viewing key is this recipient's
   });
   ```
   `ok` for a viewing key (`verdict.kind === "viewing_key"`) means that the key could be read and is the expected recipient's, not that anything was paid; with `expectedMint` or `expectedMinAmount` a viewing key is refused. The spent status and balance of an `audfvk1…` key are only its holder's claim (`spentStatusTrust: "holder_claimed"`): ask for a threshold proof (point 3) when you need proof of current holdings.
   > **Why Gateways never verify `audtx1…` (and RPC metadata scope):** Sending a private transaction view key to a Gateway would reveal `(amount, mint, ownerPk, rho, globalPos)` to the relay operator. Direct client-side RPC verification avoids third-party Gateways entirely (your chosen Solana RPC provider still observes IP/timing, the queried 256-note `LeafPage` PDA, the mint address and its `AssetVault`, and any optional `StealthDir` lookup).

---

## 7b. Using a Gateway Without Trusting It

A Gateway is a convenience relayer anyone can run, so the SDK treats everything it says as a claim to check:

- **Fees.** `AudrenGatewayClient.quote(body, { amountAtomic })` throws `GatewayFeeError` when the quoted fee is in a different token than the one being moved, is above `0.05 SOL` (SOL/WSOL) or `10` units of a USD stablecoin, or — for any other token — is more than `10%` of `amountAtomic` (which stays local and is never sent). Tune the ceilings with `feePolicy`, or pass `enforceFeePolicy: false` and judge the fee yourself with `evaluateGatewayFee`. A payment that is the first to need a shared ledger account can be charged its rent (`ledgerOpenRentLamports`) once the Gateway's daily allowance for it is used up; send `newImtShards: ledger.imt.countNewShards(nullifiers)` with the quote request so that you never pay for a nullifier shard that is already open.
- **Settlement.** A Gateway's `"confirmed"` or `"failed"` is recorded, never believed. After handing over a proof, ask Solana: `findNullifiersOnChain(rpc, [nf], { sinceNfCount })` reads only the pool and the tail `NullifierPage`s and returns `{ spent, nfCount, asOfSlot }`. "It can no longer land" means `asOfSlot > validUntilSlot` with the nullifier still absent. `reconcilePendingOperations(ops, spentNullifiers, { asOfSlot, hasLeafCommitment, oneLedger, cardNextTaps })` applies the same rules to a journal: an operation is confirmed only when its nullifier is spent **and** its own output commitments are on chain (`outputCommitmentsHex` + `hasLeafCommitment`), or when its Spending Card's `next_tap` is exactly one past the tap it signed; it is failed only when that can no longer happen. `asOfSlot` is the lowest slot any of the evidence was read at. Set `oneLedger` only when the spent set and the leaves come from the same synced ledger: two separate reads can straddle the payment, so a missing output proves nothing until the proof has expired. Pass `"closed"` for a card that has been closed; its unsettled taps become `"outcome_unknown"`. A state reached from chain evidence is marked `settledBy: "chain"` and never changes again.
- **Ledger pages.** `syncLedgerFromGateway(client, { rpc })` pins the program and epoch and reads `MaspPool`, `PoolConfig` and `CheckpointRing` from your RPC. Leaf and nullifier pages are verified against `MaspPool` and `ImtShard` roots from your RPC, and covered `CompactMemoPage` / `CiphertextPage` prefixes are verified against rolling SHA-256 chain heads in `PoolConfig`; mutable active pages and any uncovered records are fetched directly from your RPC. Without `{ rpc }`, Gateway reads are self-consistency checks only. Even with RPC anchoring, a dishonest RPC supplying both anchors and pages can still present a stale or forked view, providers can refuse service, and commitments cannot force a sender to encrypt a usable memo. Persist `ledger.floors()` after each verified sync and pass it back as `floors`: an older view of the same epoch (pool counters or `PoolConfig` page pointers) is refused with `StaleLedgerSnapshotError`.
- **What an RPC can learn from a spend.** A spend names the pool state it was proven against (`target_seq`) in public instruction data. An RPC that serves one wallet an older but genuine state can recognise that wallet's spend by it. `floors` limits how far back it can go; an RPC you run yourself removes the question.
- **Swap routes: what an aggregator learns.** The escrow address is a fixed function of the note's nullifier. An aggregator that knew it could recognise the note when it is spent later, also when the swap was never opened and the note went into an unrelated private payment. The built-in adapters therefore never send it. They ask with a throwaway address, then move the finished route to the escrow and its token accounts on your device, and every check runs on the result. A route whose instruction data names the throwaway address or one of its accounts cannot be moved: it is refused and the next candidate is tried. A route tied to the address in a way that is not recognisable fails its test run, or without one its settlement, which returns the input after the ticket expires. An aggregator can still link a swap that *is* opened to its request, by the route and the amount. A custom adapter gets a throwaway address in an `"auto"` race and the real one when its route is built. If your adapter does the same as the built-in ones, set `capabilities.keepsUserAuthorityPrivate: true`. Otherwise the plan lists it in `escrowAddressSharedWith`; if you then abandon the swap, send the note to yourself before using it for a payment.
- **Swap routes: what is checked before the input is locked.** An aggregator's quote is only a claim. Pass `rpc` to `planPrivateSwap`: it simulates each route against the current chain state, drops one that delivers less than its minimum, and lets a race be won by the output a route demonstrated. A route whose quote is no higher than the best output demonstrated so far is not tested, so one that would pay more than it quotes can be passed over. The RPC sees the route and the amount but not the escrow address. `outputCheck` in the result says whether the route was tested, and why not. The endpoint must allow `getSlotLeader` and `simulateTransaction`. The transfer fee of a Token-2022 output is read from its mint and taken off the minimum, also when no test can run; without `rpc`, pass it as `outFeeAtomic`. Without `rpc` a quote is ranked last only when at least two other aggregators agree with each other and contradict it. A test run is no promise: a price can move, or liquidity can be withdrawn, before the settlement, which then fails and leaves the input locked until the ticket expires.
- **Swap routes: accounts and hashes.** The ticket fixes a hash of the route's accounts and of their writable flags, and the settlement has to match it. The planner marks what the settlement itself makes writable: the escrow's two token accounts, and the input or output mint when it is a Token-2022 one. Pass `inputTokenProgram` and `outputTokenProgram`; `outerWritablePubkeys` is only for further accounts that your own transaction makes writable. A custom adapter receives the complete set as `req.outerWritablePubkeys`, runs its accounts through `normalizeRouterAccountsForHash` with it, and hashes the result with `hashRouterSpec`. Every plan, built-in or custom, is refused when its hashes do not match its data and accounts, when it does not list the escrow, or when it lists an account that the settlement uses itself. With `rpc`, `planPrivateSwap` also refuses any account that the Audren program owns.
- **Swap routes through another token.** Some routers hold that token in accounts of their own; others need a token account of the escrow for it. The plan lists such an account in `intermediateEscrowAtas`; create it before the settlement. Nothing closes it afterwards, and `requireNoIntermediateEscrowAtas` refuses a route that needs one. The account is recognised by the tokens that the quote and the setup instructions name. When they name none, only the test run finds that it is missing, so pass `rpc`.
- **Swap routes for a Spending Card (`0x12`).** Pass the card's address as `userAuthority` and the token account that receives the output as `dstAta`, to `swapInstructions` or `fetchJupiterSwapRoute`. Aggregators build for the associated token accounts of the address they are given, but a card's tokens sit in its `cardAtaPda` account: the planner puts that account and `dstAta` in their place before it hashes. `dstAta` must not belong to the card, which the program refuses (`7125`), and neither may an account for another token on the way.
- **Price impact.** `priceImpactPct` is a decimal string in percentage points, or `"unknown"` when the provider reported none. A positive number is a loss (bloXroute and Titan do not document their sign). Show `"unknown"` as not reported, never as zero.
- **Vaults with a deposit attester.** With `rpc`, `planPrivateSwap` also stops before any aggregator is asked when the destination vault needs a co-signer and `dstDepositAttester` was not given. The message names the key. The attester signs the settlement, which costs up to one account and 97 bytes: `planPrivateSwap` counts them from the vault it read and returns the key as `dstDepositAttester`, to pass on to the instruction builders. Give it to `checkDefiSettlementTxFit` yourself when you call that directly.
- **Router programs.** `allowedRouterPrograms`, in the `AudrenSwapRouter` configuration or on a request, binds every adapter, custom ones included; an empty list admits none, and `allowUnverifiedRouter` does not lift a list. Without either option built-in adapters are held to their known routers and custom adapters may use any program.
- **Transport.** Every Gateway, RPC and aggregator response is read under a deadline and a size ceiling, redirects are refused, and remote error text is sanitised and truncated before it reaches an `Error` message.

---

## 8. On-Chain Program CPI (`#![no_std]` `audren-cpi`) & 1-TX Inbound DeFi Settlement (`DEP_FLAG_HAS_DEFI_DST = 0x04`)

Solana programs (such as trading vaults, DEXs, or lending protocols) can settle trade proceeds straight into Audren's shielded pool in the **same transaction** as a swap via `#![no_std]` `crates/audren-cpi`:

- **Standard deposits (`cpi_deposit_sol`, `cpi_deposit_token`):** Shield SOL, SPL, or compatible Token-2022 tokens with optional `55 B` encrypted `SelfBackup` (`DEP_FLAG_HAS_SB55 = 0x01`, passing either both memo payload and `CompactMemoPage`, or neither — incomplete memo args fail closed with `InvalidArgument`). `cpi_deposit_sol_attested` and `cpi_deposit_token_attested` also take the co-signer of a vault with a `deposit_attester`.
- **Program check:** every helper refuses an `audren_program` other than the official program (`IncorrectProgramId`), because your PDA signs these CPIs as a writable account. If you build the CPI yourself from the wire encoders, for example for a deployment of your own, make that check in your program.
- **1-TX Variable-Output DeFi-to-MASP Settlement (`cpi_deposit_sol_defi_dst`, `cpi_deposit_token_defi_dst`, `encode_deposit_with_defi_dst` / `encode_deposit_defi_dst_into`, TS `ixDepositMasp({ defiDst })`):** Sets `DEP_FLAG_HAS_DEFI_DST = 0x04` (`105 B` wire payload `[0x03, 0x04, gross_amount(8 LE), owner_pk(32), rho(32), defi_nonce(12), view_tag(3), mask_16(16)]`). Mutually exclusive ONLY with `DEP_FLAG_HAS_SB55 = 0x01` (`0x04 | 0x02 = 0x06` combining `HAS_DEFI_DST` + `1,166 B` X-Wing mail = `1,271 B` total is valid on-chain via `encode_deposit_defi_dst_into`).
  - **Account order & writability:** Both CPI helpers take leading `audren_program_id: &Address` before accounts. `cpi_deposit_sol_defi_dst` takes `9` accounts (`10` with optional `deposit_attester: Option<&AccountView>`): `[depositor(SW), masp_pool(W), root_hist(W), pool_config(W), asset_vault(W), vault_auth(W), sys_prog(R), leaf_page(W), memo_page(W), (deposit_attester(S))?]`. `cpi_deposit_token_defi_dst` takes `13` accounts (`14` with attester): `[depositor(SW), masp_pool(W), root_hist(W), pool_config(W), asset_vault(W), vault_auth(R), sys_prog(R), user_ata(W), vault_ata(W), mint(R), token_prog(R), leaf_page(W), memo_page(W), (deposit_attester(S))?]` (`pool_config` must be writable; `vault_auth` is writable for SOL and readonly for SPL/Token-2022). Arguments after accounts: `(gross_amount: u64, owner_pk: &[u8; 32], rho: &[u8; 32], defi_nonce: &[u8; 12], view_tag: &[u8; 3], mask_16: &[u8; 16], signers: &[Signer])`.
  - **User derivation & cold-seed recovery (`deriveDefiEphemeral` / `wallet.derive_defi_ephemeral(defi_nonce)`):** Derive `defi_view_key = SHA256("AUDR-DEFI-VK|" || self_backup_key)`, `ephem_sk = digest_from_seed("AUDR-DEFI-SK|", SHA256("AUDR-DEFI-SK-SEED|" || spend_sk_32 || defi_nonce_12))`, and `okm = HKDF-SHA256(ikm = defi_view_key, salt = defi_nonce_12, info = "AUDREN-DEFI-EPHEM|", len = 134)` -> `(ephem_nk, dst_rho, refund_rho, mask_dst, mask_ref, view_tag_dst, view_tag_ref)` and `ephem_pk = H_PK(ephem_sk, ephem_nk)`. Pass `(ephem_pk, dst_rho, defi_nonce, view_tag_dst, mask_dst)` to the CPI caller. On-chain, Audren measures exact post-transfer-fee `net_credit`, mints `cm = Poseidon2(ephem_pk, dst_rho, net_credit, asset_id)`, and writes a `55 B` `CompactMemoPage` record (`flags = MEMO_FLAG_DEFI_DST = 2`, `view_tag = view_tag_dst`, payload `[defi_nonce(12), (net_credit_le8 || asset_id_u32x2_le) XOR mask_dst(16), 0u8; 27]`). Cold-seed sync (`wallet.recoverFromLedger` / `openDefiDynMemo`) re-derives `(ephem_sk, ephem_nk, ephem_pk, dst_rho, view_tag_dst, mask_dst)` from `(spend_sk, defi_view_key, defi_nonce)`, unmasks `(amount, asset_id)`, and authenticates against `LeafPage[global_pos]`. *(Watch-only `audfvk1…` has `defi_view_key` so it can unmask amounts as unauthenticated hints excluded from `unspent`.)*
- **Zero-Allocation Wire Encoders (`--no-default-features`):** Pure stack encoders `encode_deposit_bare`, `encode_deposit_with_sb55`, `encode_deposit_with_defi_dst`, `encode_deposit_defi_dst_into`, `encode_register_stealth_dir`, `encode_init_page`, and `encode_pin_checkpoint`, verified E2E via `tests/mock-cpi-caller/`.

---

## 9. Zero-SDK Raw Solana Integration (Direct RPC + Published IDLs)

You do **not** need `@audren-xyz/sdk`, `audren-client`, or any Gateway to talk to `AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt`:

1. **Read live pool state over standard Solana RPC:** Fetch `PoolConfig` (`["audren_cfg", epoch_u32_le]`), `MaspPool` (`["audren_masp", epoch_u32_le]`, reading `next_seq` at byte offset `16..20` and `nf_count` at `32..36`), and sequential pages (`LeafPage`, `NullifierPage`, `CompactMemoPage`, `CiphertextPage`) via `getMultipleAccounts` (or optionally fetch raw public pages from any community Gateway's `GET /v1/ledger/pages`, verifying leaf and nullifier pages against on-chain `MaspPool`/`ImtShard` roots and covered memo/mail prefixes against `PoolConfig` rolling SHA-256 heads at `[176..256]`, while reading mutable active pages and uncovered records from your trusted RPC).
2. **Verify a Single-TX View Key (`audtx1…`) or Payment Receipt with zero SDK:** Fetch the single `8,256 B` `LeafPage` (`AUDRLFP1`) PDA `["audren_leaf", epoch_u32_le, floor(global_pos / 256)_u32_le]` via `getAccountInfo`, verify `owner == program_id`, `magic == "AUDRLFP1"`, `epoch`/`page_id`, and `local_slot < count`, then compare the 32-byte commitment at byte offset `64 + (global_pos % 256) * 32` against `Poseidon2(owner_pk, rho, amount, asset_id)`. Then read the token's `AssetVault` (`["audren_avlt", epoch_u32_le, asset_id[0]_u32_le, asset_id[1]_u32_le]`) and require `mint_key` (`32..64`, all zero for Native SOL) to be the receipt's mint: the 62-bit `asset_id` alone does not identify a token.
3. **Recover Cards, Claim Links & Open DeFi Escrows with zero SDK:**
   - **Spending Cards (`AUDRCRD1`, 288 B):** Read `card_id` (`8..40`), `wots_root` (`40..72`), `asset_kind` (`72`), `mint_key` (`80..112`), `tok_prog_key` (`112..144`), `recovery_root` (`144..176`), `reclaim_dest` (`176..208`), and `inactivity_slots` (`208..216`). **Canonical `mint_key` rule (no WSOL fallback):** for Native SOL (`asset_kind = 0`), `canonMint32` is ALWAYS **`[0u8; 32]`** (never `WSOL_MINT`); for SPL (`1`) and Token-2022 (`2`), `canonMint32` is the 32-byte mint pubkey. Match ownership locally with 3 per-nonce SHA-256 hashes + 1 per `(card, nonce)` (card numbers are below `1,000,000` on Mainnet, `1,000,000` to `1,999,999` on Devnet and from `2,000,000` up on a local validator; ignore other numbers, because a card signature is valid on every cluster. Before you sign anything for a card, also rebuild its key tree and require its root to equal `wots_root`: anyone can copy the other fields): `cardSeed = SHA256("AUDR-CARD-SEED|" || seed || nonce_u64_le)`, `recSeed = SHA256("AUDR-CARD-RECOVER|" || seed || nonce_u64_le)`, `nonce32 = SHA256("AUDR-CARD-NONCE|" || nonce_u64_le)`, `cardId = SHA256("AUDR-CARD-ID||" || cardSeed || recSeed || nonce32 || asset_kind || canonMint32 || reclaim_dest || inactivity_slots_u64_le)`. Derive `configHash = SHA256("AUDR-CARD-CFG|" || asset_kind || canonMint32 || wots_root || recovery_root || reclaim_dest || inactivity_slots_u64_le)` and `cardPda = PDA(["audren_crd", cardId, configHash])`. Always verify `recovery_root` (`144..176`) derived from `recSeed` AND `wots_root` (`40..72`) derived from `cardSeed` before trusting or funding a discovered card.
   - **Seed-Derived Outbound Claim Links:** Derive `bearerSeed = SHA256("AUDR-BEARER-SENDER-V2|" || program_id_32 || cluster_len_u16_le || cluster_utf8 || epoch_u32_le || master_seed_32 || link_index_u64_le)` and scan `CompactMemoPage` entries using `selfBackupKey = SHA256("AUDR-SELF-BK|" || SHA256("AUDR-BEARER-ID|" || bearerSeed))`.
   - **Open / Expired Private DeFi Tickets (`AUDRTKT1`, 480 B):** Fetch every open ticket with `getProgramAccounts` (`dataSize: 480`, `memcmp` of the magic at offset `0`), then compare each ticket's `nf1` (`56..88`) with the nullifiers of your spent notes on your own machine. Do not ask an RPC for the ticket PDAs of your nullifiers: that tells it which spent notes are yours. Read `swap_in_amount` (`16..24`), `min_out` (`24..32`), and `expiry_slot` (`32..40`) — timeout refund (`0x0E mode=1`) unlocks permissionlessly when `current_slot > expiry_slot`.
4. **Derive canonical PDAs:** All 19 `audren_*` seeds are declared in `idl/audren.codama.json` and `crates/audren-core/src/lib.rs`.
5. **Construct instruction data & conditional account lists:**
   - Every instruction starts with its 1-byte tag (`0x01..=0x16`), followed by little-endian fields (variable-length tails for memos, proofs, and router CPI payloads).
   - **Conditional account ordering (`0x03 DepositMasp`):** The base IDL account list shows Native SOL (`depositor`, `maspPool`, `rootHist`, `poolConfig` [writable if attaching a memo/mail], `assetVault`, `vaultAuth` [writable for SOL], `systemProgram`, `leafPage`, `[compactMemoPage]`, `[ciphertextPage]`, `[depositAttester]`). For **SPL / Token-2022 (`asset_kind = 1` or `2`)**, insert the 4 token accounts immediately after `systemProgram` and before `leafPage`: `[userAta (writable), vaultAta (writable), mint (readonly), tokenProgram]`.
   - **Mandatory `256 KiB` heap frame:** Any transaction calling `0x04`, `0x05`, `0x0D`, `0x13`, or `0x14` MUST request `heapSize = 262_144` bytes (via `ComputeBudget::RequestHeapFrame` or Tx v1 `config.heapSize`).
6. **Sign, submit & recover:** Submit with any Solana RPC client (`@solana/kit`, `@solana/web3.js`, `solana-client`, or raw JSON-RPC). Private spend instructions (`0x04`/`0x05`/`0x0D`/`0x13`/`0x14`) additionally require a compatible SmallWood+GKR prover (`audren_prover.wasm` or native `audren-prover`).

See [`audren-xyz/examples`](https://github.com/audren-xyz/examples) (`raw-zero-sdk.mjs` plus Rust, TypeScript, Swift, and Kotlin examples) for runnable code.

---

## 10. Upgrading from `1.25.0`

Stored seeds, notes, Cards, claim links, tickets and receipts stay valid, and the on-chain account layouts are unchanged. Most of what follows is a check that used to be missing, so code that compiled before may now need one more input, and a result that said `ok` may now say why it is not.

### All languages

- **Proofs, receipts and view keys need the token's `AssetVault`.** The 62-bit `asset_id` does not identify a token on its own. Without the vault the check fails.
- **Card numbers belong to a cluster:** below `1,000,000` on Mainnet, `1,000,000` to `1,999,999` on Devnet, from `2,000,000` on a local validator. An unknown cluster name is an error. A test-cluster Card opened under an older number is no longer listed: reclaim it with the version that opened it.
- **Proof snapshots older than `3,000` slots are refused** (`snapshot_too_old`); change it with `maxSnapshotAgeSlots` / `max_snapshot_age_slots`.
- **A swap into a vault with a deposit attester needs the attester's signature at settlement.** `planPrivateSwap` stops before anything is locked if you do not name it in `dstDepositAttester`.

### TypeScript

| Before | Now |
|---|---|
| `verifyMode3ThresholdProof`, `verifyPresentation`, `verifySelectiveDisclosureBundle` and receipt checks without vaults | Pass `assetVaults`: from `readAssetVaults(rpc, { mints })`, or from `fetchFinalizedPoolSnapshot(rpc, { shardIds, mints })`. `verifyPresentationAgainstRpc` and `verifyAudrenDisclosure` read them for you. |
| `fetchFinalizedPoolSnapshot` with a reader that has only `getAccountInfo` | The reader needs `getMultipleAccountsRich`, so that all accounts come from one slot. `SolanaRpcClient` has it. |
| A verifier that forgets used proofs on restart | Store `useKeys` of each accepted verdict and pass them to `registerUsed` after a restart. `removeGrant` ends a grant; a grant past its end is dropped. `purpose` is limited to `1,024` UTF-8 bytes. |
| `RecoveredOutgoingContactChannel.firstContactNote` could be `null` | A channel is returned only with its first note. `repeatPayments` carry `createdBy: "either_side"`, because both sides hold the channel key: do not show them as proof of who paid. `complete: false` means payments may be missing. Payments on channels you opened to the same recipient before are in `earlierChannels`. Pay on the channel only when `recipientCanFollow` is `true`, else make a new first contact: the recipient's scan would not reach the payment. |
| A scan result without a completeness mark | Read `channelScan.complete`, `recipientChecked` and `warnings`, and show them. |
| `priceImpactPct` with a sign that depended on the aggregator | A string where a positive number is a loss, or `"unknown"`. |
| `planPrivateSwap` trusting the best quote | Pass `rpc` to have routes test-run; read `outputCheck`. A wrong `outputTokenProgram`, an unknown Token-2022 fee (`outFeeAtomic`), wrong router hashes, and routes through Audren's own accounts are refused before anything is locked. |
| Card swap routes without a destination | Pass `dstAta`, an account that is not the Card's. |
| A Card signer that signs for any Card | A signer from `deriveSpendingCard` signs only for its own Card address and return address. Pass `programId` for a deployment of your own. |

### Rust `audren-client`

- `verify_on_chain`, `verify_against_leaf_page` and `verify_presentation` take `asset_vaults: &[ParsedAssetVault]`. `Mode3Expectations.asset_id` is now `mint`.
- `verify_presentation` returns `PermissionVerdict { scope_id, use_keys }`. Store `use_keys` and pass them to `register_used` after a restart; this replaces `replay_state` / `restore_replay_state`.
- `derive_spending_card` returns `SpendingCard`, which signs only for its own address and return address; its `sign_reclaim` returns a `Result`. Call `.for_program(&program_id)` for a deployment of your own.
- `sign_card_cold_reclaim_fast` is gone: match the Card account, then call `MatchedCardAccount::sign_cold_reclaim(&program_id)`.
- `cluster_card_nonce_offset` returns a `Result`.
- Scans return `ScannedChannels` with `complete`; they accept the old rotation count or `ChannelScanLimits`. `repeat_payments` holds `ContactChannelRepeatPayment` instead of tuples, `first_contact_note` the payment that opened the channel, and `earlier_channels` the channels opened to the same recipient before. Pay on the channel only when `recipient_can_follow` is `true`, else make a new first contact.

### Swift and Kotlin

- `audrenVerifyPaymentReceipt`, `audrenVerifyTxViewKeyLeafPage` and `audrenVerifyMode3Presentation` take `assetVaultData`; `audrenVerifySelectiveDisclosureBundle` takes `assetVaults`.
- `audrenCardSignColdReclaimFast` refuses every call. Use `audrenCardSignColdReclaim` with the Card's account data and address.
- `audrenVerifyMode3Presentation` returns `useKeys`: store them and pass them back as `usedKeys`.
- `audrenVerifyMode3Presentation` without a `scopeId` accepts any scope and returns the one that was proven. Pass `scopeId: 1` for the old behaviour.
- `audrenGmaRecoverWallet` returns `channelScanComplete`. When it is `false`, call again with `maxChannelTrials` set to `channelTrialsNeeded`.

### On-chain programs with `audren-cpi`

The helpers refuse any program address other than Audren's. To deposit into a vault with an attester, use `cpi_deposit_sol_attested` or `cpi_deposit_token_attested`.
